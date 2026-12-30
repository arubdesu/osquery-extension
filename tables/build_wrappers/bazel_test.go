package build_wrappers

import (
	"encoding/json"
	"fmt"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"

	"github.com/osquery/osquery-go/plugin/table"

	"github.com/macadmins/osquery-extension/pkg/devclients"
	"github.com/macadmins/osquery-extension/pkg/fsscan"
	"github.com/macadmins/osquery-extension/pkg/projectscan"
	"github.com/macadmins/osquery-extension/pkg/testutil"
	"github.com/macadmins/osquery-extension/pkg/utils"
)

const wrapperScript = "#!/bin/sh\nexec \"$BAZEL_REAL\" \"$@\"\n"

// bazelRows runs the table over one home and returns its Bazel rows and every warning.
func bazelRows(t *testing.T, home string) ([]map[string]string, string) {
	t.Helper()
	rows := run(t, roster(map[string]string{"alice": home}), table.QueryContext{})
	var got []map[string]string
	for _, r := range rows {
		if r["tool"] == toolBazel {
			got = append(got, r)
		}
	}
	return got, strings.Join(warnings(rows), "\n")
}

// TestBazeliskProjectRow: a workspace root with .bazelversion and tools/bazel is one row with the
// version, the default host for a release and the wrapper's SHA-256, complete. On Windows, where
// Bazelisk refuses to run an extensionless tools/bazel, the wrapper is undecided and the row
// incomplete, as TestBazelWrapperWindows checks.
func TestBazeliskProjectRow(t *testing.T) {
	home, project := projectWith(t, map[string]string{bazelVersionFile: "7.4.1\n", "MODULE.bazel": "",
		bazelWrapperFile: wrapperScript})
	executableWrapper(t, project)
	rows, warned := bazelRows(t, home)
	wantWarned, wrapperHash, complete := "", sha256Hex(wrapperScript), "1"
	if bazelGOOS == "windows" {
		wantWarned, wrapperHash, complete = "tools/bazel: "+warnSentences[warnBazelWrapperUndecided], "", "0"
	}
	if len(rows) != 1 || warned != wantWarned {
		t.Fatalf("rows = %v, warnings = %s", rows, warned)
	}
	want := map[string]string{"version": "7.4.1", "distribution_host": "releases.bazel.build",
		"distribution_url_credential": "0", "distribution_sha256_recorded": "0",
		"distribution_type": "", "wrapper_file_sha256": wrapperHash, "installed": "",
		"source": "project", "source_file": ".bazelversion", "scan_complete": complete}
	for column, value := range want {
		if rows[0][column] != value {
			t.Errorf("%s = %q, want %q", column, rows[0][column], value)
		}
	}
	t.Logf("project row: %v", rows[0])
}

// executableWrapper gives the project's tools/bazel an execute bit, which Bazelisk requires
// except on Windows.
func executableWrapper(t *testing.T, project string) {
	t.Helper()
	if err := os.Chmod(filepath.Join(project, filepath.FromSlash(bazelWrapperFile)), 0o755); err != nil {
		t.Fatal(err)
	}
}

// TestBazeliskrcLayers: the nearest .bazeliskrc comes before ~/.bazeliskrc key by key, an empty
// value falls through to the next layer, and the URL's host and credential are reported.
func TestBazeliskrcLayers(t *testing.T) {
	sum := strings.Repeat("ab", 32)
	home, _ := projectWith(t, map[string]string{bazelVersionFile: "7.4.1\n", "WORKSPACE": "",
		bazeliskrcFile: "# comment\nUSE_BAZEL_VERSION=\n BAZELISK_BASE_URL = https://user:pw@mirror.corp.example.com:8443/bazel\n"})
	testutil.WriteFile(t, filepath.Join(home, bazeliskrcFile), "USE_BAZEL_VERSION=8.0.0\n"+
		"BAZELISK_VERIFY_SHA256="+sum+"\nBAZELISK_NOJDK=1\nBAZELISK_BASE_URL=https://other.example.com\n")
	rows, warned := bazelRows(t, home)
	if len(rows) != 1 || warned != "" {
		t.Fatalf("rows = %v, warnings = %s", rows, warned)
	}
	want := map[string]string{"version": "8.0.0", "distribution_host": "mirror.corp.example.com:8443",
		"distribution_url_credential": "1", "distribution_sha256_recorded": "1",
		"distribution_sha256": sum, "distribution_type": "nojdk", "wrapper_file_sha256": "",
		"scan_complete": "1"}
	for column, value := range want {
		if rows[0][column] != value {
			t.Errorf("%s = %q, want %q", column, rows[0][column], value)
		}
	}
}

// TestBazelVersionReadersDiffer: a carriage return Bazelisk removes and Bazel's launcher keeps
// leaves the version unreported and the row incomplete, with the host Bazelisk uses.
func TestBazelVersionReadersDiffer(t *testing.T) {
	home, _ := projectWith(t, map[string]string{bazelVersionFile: "7.4.1\r\n", "MODULE.bazel": ""})
	rows, warned := bazelRows(t, home)
	if len(rows) != 1 || rows[0]["version"] != "" || rows[0]["distribution_host"] != "releases.bazel.build" ||
		rows[0]["scan_complete"] != "0" || !strings.Contains(warned, ".bazelversion: Bazelisk and Bazel's") {
		t.Fatalf("rows = %v, warnings = %s", rows, warned)
	}
}

// TestBazelVersionReadersDifferRepoOnly: at a project root with only REPO.bazel, which Bazel's
// launcher does not look for, the launcher does not read this .bazelversion, so its first line is
// not compared, and the version Bazelisk reads is reported.
func TestBazelVersionReadersDifferRepoOnly(t *testing.T) {
	home, _ := projectWith(t, map[string]string{bazelVersionFile: "7.4.1\r\n", "REPO.bazel": ""})
	rows, warned := bazelRows(t, home)
	if len(rows) != 1 || rows[0]["version"] != "7.4.1" || rows[0]["scan_complete"] != "1" ||
		strings.Contains(warned, ".bazelversion: Bazelisk and Bazel's") {
		t.Fatalf("rows = %v, warnings = %s", rows, warned)
	}
	// A WORKSPACE directory is a marker to the launcher's -e, though not to Bazelisk.
	home, _ = projectWith(t, map[string]string{bazelVersionFile: "7.4.1\r\n", "REPO.bazel": "",
		"WORKSPACE/BUILD": ""})
	rows, warned = bazelRows(t, home)
	if len(rows) != 1 || rows[0]["version"] != "" || !strings.Contains(warned, ".bazelversion: Bazelisk and Bazel's") {
		t.Fatalf("WORKSPACE directory: rows = %v, warnings = %s", rows, warned)
	}
}

// TestBazelVersionForms: each form versions.Parse reads goes to its repository, a relative one or
// a commit has no version, and a form Bazelisk fails on, or a local binary, is counted.
func TestBazelVersionForms(t *testing.T) {
	for _, test := range []struct{ spec, version, host string }{
		{"7.4.1", "7.4.1", "releases.bazel.build"},
		{"7.4.1rc2", "7.4.1rc2", "releases.bazel.build"},
		{"7.4.1-corp_1", "7.4.1-corp_1", "releases.bazel.build"},
		{"9.0.0-pre.20250101.1", "9.0.0-pre.20250101.1", "releases.bazel.build"},
		{"latest", "", "releases.bazel.build"},
		{"latest-2", "", "releases.bazel.build"},
		{"7.x", "", "releases.bazel.build"},
		{"last_rc", "", "releases.bazel.build"},
		{"rolling", "", "releases.bazel.build"},
		{"bazelbuild/7.4.1", "7.4.1", "releases.bazel.build"},
		{"someone/7.4.1", "7.4.1", "github.com"},
		{"someone/latest", "", "github.com"},
		{strings.Repeat("a1", 20), "", "storage.googleapis.com"},
		{"last_green", "", "storage.googleapis.com"},
	} {
		version, host, failed := readBazelVersionSpec(rcValue{text: test.spec})
		if failed || version != test.version || host != test.host {
			t.Errorf("%q = %q %q %v", test.spec, version, host, failed)
		}
	}
	for _, spec := range []string{"7.4.1 ", "someone/last_rc", "someone/last_green", "a/b/c", "~/bin/bazel",
		"7", "latest-99999999999999999999", "99999999999999999999.x", "myfork%zz/7.4.1", "my\x01fork/latest",
		"my fork/7.4.1"} {
		if _, _, failed := readBazelVersionSpec(rcValue{text: spec}); !failed {
			t.Errorf("%q is not refused", spec)
		}
	}
	if _, _, failed := readBazelVersionSpec(rcValue{text: testutil.AbsPath("opt", "bazel")}); !failed {
		t.Error("an absolute path is not refused")
	}
}

// TestBazelFallbackVersion: an empty first line takes USE_BAZEL_FALLBACK_VERSION, latest by
// default, and an error mode makes Bazelisk refuse to run.
func TestBazelFallbackVersion(t *testing.T) {
	for _, test := range []struct {
		fallback string
		failed   bool
		spec     string
	}{{"", false, "latest"}, {"warn:7.4.1", false, "7.4.1"}, {"7.4.1", false, "7.4.1"},
		{"silent:", false, "latest"}, {"error:7.4.1", true, ""}, {"loud:7.4.1", true, ""}} {
		layer := bazeliskrc{}
		if test.fallback != "" {
			layer[keyFallbackVersion] = rcValue{text: test.fallback}
		}
		config := bazelConfig{layers: []bazeliskrc{layer}, unread: []bool{false}}
		spec, known, failed := bazelVersionSpec(config, bazelVersionLine{})
		if !known || failed != test.failed || spec.text != test.spec {
			t.Errorf("%q = %v %v %v", test.fallback, spec, known, failed)
		}
	}
}

// TestBazeliskrcNotModeledSettings: a setting that skips or moves the wrapper, or moves the
// cache, is counted, the wrapper is not reported, and the row is incomplete.
func TestBazeliskrcNotModeledSettings(t *testing.T) {
	home, _ := projectWith(t, map[string]string{bazelVersionFile: "7.4.1", "MODULE.bazel": "",
		bazelWrapperFile: wrapperScript, bazeliskrcFile: "BAZELISK_SKIP_WRAPPER=1\nBAZELISK_HOME=/x\n"})
	rows, warned := bazelRows(t, home)
	if len(rows) != 1 || rows[0]["wrapper_file_sha256"] != "" || rows[0]["scan_complete"] != "0" ||
		rows[0]["version"] != "7.4.1" ||
		!strings.Contains(warned, ".bazeliskrc: the .bazeliskrc settings") || !strings.Contains(warned, "count=2") {
		t.Fatalf("rows = %v, warnings = %s", rows, warned)
	}
}

// TestBazelWrapperUndecided: without a workspace marker at the project root, or with a wrapper
// Bazelisk tries before tools/bazel, the wrapper is not reported.
func TestBazelWrapperUndecided(t *testing.T) {
	for name, files := range map[string]map[string]string{
		"no marker": {bazelVersionFile: "7.4.1", bazelWrapperFile: wrapperScript},
		"arch wrapper": {bazelVersionFile: "7.4.1", "MODULE.bazel": "", bazelWrapperFile: wrapperScript,
			bazelWrapperCandidates(runtime.GOOS)[0]: wrapperScript},
	} {
		home, project := projectWith(t, files)
		// Bazelisk runs an earlier candidate on macOS and Linux only when it has an execute bit.
		earlier := filepath.Join(project, filepath.FromSlash(bazelWrapperCandidates(runtime.GOOS)[0]))
		if err := os.Chmod(earlier, 0o755); err != nil && !os.IsNotExist(err) {
			t.Fatal(err)
		}
		rows, warned := bazelRows(t, home)
		if len(rows) != 1 || rows[0]["wrapper_file_sha256"] != "" || rows[0]["scan_complete"] != "0" ||
			!strings.Contains(warned, "tools/bazel: which tools/bazel wrapper") {
			t.Errorf("%s: rows = %v, warnings = %s", name, rows, warned)
		}
	}
	home, _ := projectWith(t, map[string]string{bazelVersionFile: "7.4.1", "REPO.bazel": ""})
	if rows, warned := bazelRows(t, home); len(rows) != 1 || rows[0]["scan_complete"] != "1" || warned != "" {
		t.Errorf("no wrapper: rows = %v, warnings = %s", rows, warned)
	}
}

// TestBazelDownloadURLs: a format URL with a placeholder in its host, both URLs at once, and a
// version Bazelisk cannot parse have no host, counted in values_dropped.
func TestBazelDownloadURLs(t *testing.T) {
	if host, _, ok := formatURLHost(rcValue{text: "https://mirror.example.com/%v/bazel-%v-%o-%m%e?h=%h%%25"},
		rcValue{}); !ok || host != "mirror.example.com" {
		t.Errorf("format host = %q %v", host, ok)
	}
	for _, format := range []string{"https://%o.example.com/x", "https://mirror.example.com/%q", "https://x/%",
		"ftp://mirror.example.com/x", "https://[::1]/x"} {
		if host, _, ok := formatURLHost(rcValue{text: format}, rcValue{}); ok {
			t.Errorf("%q = %q", format, host)
		}
	}
	for name, rc := range map[string]string{
		"both":    "BAZELISK_BASE_URL=https://a.example.com\nBAZELISK_FORMAT_URL=https://b.example.com/%v",
		"version": "USE_BAZEL_VERSION=7.4",
		"format":  "BAZELISK_FORMAT_URL=https://%o.example.com/%v",
	} {
		home, _ := projectWith(t, map[string]string{bazelVersionFile: "7.4.1", "MODULE.bazel": "",
			bazeliskrcFile: rc})
		rows, warned := bazelRows(t, home)
		if len(rows) != 1 || rows[0]["distribution_host"] != "" || rows[0]["scan_complete"] != "0" ||
			!strings.Contains(warned, ".bazeliskrc: values in this file") {
			t.Errorf("%s: rows = %v, warnings = %s", name, rows, warned)
		}
	}
}

// TestBazelURLSchemeCase: an http or https scheme in any case gives the host, as net/url
// lowercases the scheme before Bazelisk requests the URL.
func TestBazelURLSchemeCase(t *testing.T) {
	for name, rc := range map[string]string{
		"base":   "BAZELISK_BASE_URL=HTTPS://mirror.example.com",
		"mixed":  "BAZELISK_BASE_URL=HtTp://mirror.example.com",
		"format": "BAZELISK_FORMAT_URL=HTTPS://mirror.example.com/%v/bazel-%v-%o-%m%e",
	} {
		home, _ := projectWith(t, map[string]string{bazelVersionFile: "7.4.1", "MODULE.bazel": "",
			bazeliskrcFile: rc})
		rows, warned := bazelRows(t, home)
		if len(rows) != 1 || rows[0]["distribution_host"] != "mirror.example.com" ||
			rows[0]["version"] != "7.4.1" || rows[0]["scan_complete"] != "1" || warned != "" {
			t.Errorf("%s: rows = %v, warnings = %s", name, rows, warned)
		}
	}
	if authority := urlAuthority("HTTPS://%h@mirror.example.com/x"); authority != "%h@mirror.example.com" {
		t.Errorf("authority = %q", authority)
	}
}

// TestUnreadHomeBazeliskrc: when ~/.bazeliskrc was not read, only the values the nearest
// .bazeliskrc settles are reported.
func TestUnreadHomeBazeliskrc(t *testing.T) {
	project := &bazelProject{version: bazelVersionLine{text: "7.4.1"},
		nearest: bazeliskrc{keyUseBazelVersion: {text: "8.0.0"}}}
	entry, result := resolveBazel(wrapperEntry{Tool: toolBazel, Source: sourceProject, Bazel: project}, nil)
	if entry.Version != "8.0.0" || entry.Host != "" || entry.DistributionSHA256Recorded != "" ||
		!entry.URLCredentialUnknown || result.complete || !result.configUnread {
		t.Errorf("entry = %+v, result = %+v", entry, result)
	}
	published := publish(row{Entry: entry})
	if published["distribution_url_credential"] != "" || published["distribution_sha256_recorded"] != "" {
		t.Errorf("published = %v", published)
	}
}

// TestHomeBazeliskrcReadTwice: when the nearest .bazeliskrc is ~/.bazeliskrc, which the home scan
// reads again, two reads that differ leave the settings unread, and two that agree settle the row.
func TestHomeBazeliskrcReadTwice(t *testing.T) {
	home := t.TempDir()
	if err := os.MkdirAll(filepath.Join(home, "src", "app"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(home, bazeliskrcFile), []byte("USE_BAZEL_VERSION=7.4.1\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	always := func() bool { return true }
	if notFile, atHome := nearestRcNotFile(home, fsscan.ClassNone, filepath.Join("src", "app"), always); notFile || !atHome {
		t.Errorf("home rc: notFile = %v, atHome = %v", notFile, atHome)
	}
	if err := os.WriteFile(filepath.Join(home, "src", bazeliskrcFile), nil, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, atHome := nearestRcNotFile(home, fsscan.ClassNone, filepath.Join("src", "app"), always); atHome {
		t.Error("closer rc: atHome = true")
	}
	first := bazeliskrc{keyUseBazelVersion: {text: "7.4.1"}}
	for name, test := range map[string]struct {
		second  bazeliskrc
		version string
		unread  bool
	}{
		"changed":   {bazeliskrc{keyBaseURL: {text: "https://mirror.example.com"}}, "", true},
		"unchanged": {bazeliskrc{keyUseBazelVersion: {text: "7.4.1"}}, "7.4.1", false},
	} {
		project := &bazelProject{version: bazelVersionLine{text: "8.0.0"}, nearest: first, nearestAtHome: true}
		entry, result := resolveBazel(wrapperEntry{Tool: toolBazel, Source: sourceProject, Bazel: project},
			&bazelHome{settings: test.second})
		if entry.Version != test.version || result.configUnread != test.unread || result.complete == test.unread {
			t.Errorf("%s: entry = %+v, result = %+v", name, entry, result)
		}
	}
}

// TestHomeBazeliskrcLinkReadTwice: ~/.bazeliskrc as a symbolic link to a file in the home, which
// the project scan and the home scan each follow and read, gets the two-read check too.
func TestHomeBazeliskrcLinkReadTwice(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("creating a symbolic link needs a privilege the test account may not have")
	}
	home := t.TempDir()
	for _, dir := range []string{filepath.Join("src", "app"), "dotfiles"} {
		if err := os.MkdirAll(filepath.Join(home, dir), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(home, "dotfiles", "bazeliskrc"), []byte("USE_BAZEL_VERSION=7.4.1\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join("dotfiles", "bazeliskrc"), filepath.Join(home, bazeliskrcFile)); err != nil {
		t.Fatal(err)
	}
	always := func() bool { return true }
	if notFile, atHome := nearestRcNotFile(home, fsscan.ClassNone, filepath.Join("src", "app"), always); notFile || !atHome {
		t.Errorf("home rc link: notFile = %v, atHome = %v", notFile, atHome)
	}
}

// TestBazelMeasuredIsNotShorter: the row the output cap measures is at least as long as any row
// settling can give.
func TestBazelMeasuredIsNotShorter(t *testing.T) {
	project := &bazelProject{version: bazelVersionLine{text: "7.4.1"}}
	pending := row{Entry: wrapperEntry{Tool: toolBazel, Source: sourceProject, SourceFile: bazelVersionFile,
		Bazel: project}}
	home := &bazelHome{settings: bazeliskrc{
		keyUseBazelVersion: {text: "9.0.0-pre.20250101.1"},
		keyBaseURL:         {text: "https://" + strings.Repeat("a", 63) + "." + strings.Repeat("b", 63) + ":65535/x"},
		keyVerifySHA256:    {text: strings.Repeat("A", 64)}, keyNojdk: {text: "1"}}}
	settled, _ := resolveBazel(pending.Entry, home)
	measuredJSON, _ := json.Marshal(measured(pending))
	settledJSON, _ := json.Marshal(publish(row{Entry: settled}))
	if len(measuredJSON) < len(settledJSON) {
		t.Errorf("measured %d < settled %d", len(measuredJSON), len(settledJSON))
	}
}

// TestBazelMeasuredCoversFindings: the row the output cap measures for a Bazelisk project row is
// at least as long as the settled row and every finding settling adds after it, so the findings
// cannot take the output past maxOutputBytes.
func TestBazelMeasuredCoversFindings(t *testing.T) {
	project := &bazelProject{version: bazelVersionLine{text: "not a version"}, readersDiffer: true,
		wrapperUndecided: true, nearest: bazeliskrc{keyBazeliskHome: {text: "x"},
			keyBaseURL: {text: "ftp://mirror.example.com"}}}
	pending := row{User: "alice", UID: "501", UserID: "501", Home: "/Users/alice",
		ProjectPath: "/Users/alice/" + strings.Repeat("p", 1000),
		Entry:       wrapperEntry{Tool: toolBazel, Source: sourceProject, SourceFile: bazelVersionFile, Bazel: project}}
	homes := map[string]*bazelHome{homeKey(fsscan.UserHome{ID: pending.UserID}.OwnerID(), pending.Home): {}}
	settled := settleBazelRows([]row{pending}, homes)
	if len(settled) < 5 {
		t.Fatalf("settling gave %d rows, want the row and at least 4 findings: %+v", len(settled), settled)
	}
	output := 0
	for _, r := range settled {
		published, _ := json.Marshal(publish(r))
		output += len(published) + 1
	}
	measuredJSON, _ := json.Marshal(measured(pending))
	if len(measuredJSON) < output {
		t.Errorf("measured %d < settled output %d over %d rows", len(measuredJSON), output, len(settled))
	}
}

// TestBazeliskCacheRows: each mapping file is one home row, installed when the binary it names is
// a regular file, the origin directory never reported, and the legacy layout counted.
func TestBazeliskCacheRows(t *testing.T) {
	folder := bazeliskFolderFor(runtime.GOOS)
	downloads := filepath.ToSlash(filepath.Dir(folder))
	binary := "bazel"
	if runtime.GOOS == "windows" {
		binary += ".exe"
	}
	present, missing := strings.Repeat("1", 64), strings.Repeat("2", 64)
	origin := "https---mirror-corp-example-com-bazel"
	home := filepath.Join(t.TempDir(), "alice")
	homeLayout(t, home, map[string]string{
		folder + "/bazelbuild/bazel-7.4.1-" + runtime.GOOS + "-arm64":                           present,
		folder + "/" + origin + "/bazel_nojdk-8.0.0-" + runtime.GOOS + "-x86_64":                missing,
		folder + "/bazelbuild/bazel-" + strings.Repeat("c", 40) + "-" + runtime.GOOS + "-arm64": present,
		folder + "/bazelbuild/bazel-7.0.0-" + runtime.GOOS + "-arm64":                           present + "\n",
		folder + "/bazelbuild/notes.txt":                                                        "x",
		downloads + "/sha256/" + present + "/bin/" + binary:                                     "binary",
		downloads + "/bazelbuild/bazel-6.0.0-" + runtime.GOOS + "-arm64/bin/" + binary:          "old",
		downloads + "/_tmp": "/",
	})
	rows, warned := bazelRows(t, home)
	var got []string
	for _, r := range rows {
		got = append(got, strings.Join([]string{r["distribution_name"], r["version"], r["distribution_type"],
			r["distribution_hash"], r["installed"], r["source_file"], r["scan_complete"]}, " "))
	}
	slices.Sort(got)
	name := func(prefix string) string { return prefix + "-" + runtime.GOOS }
	want := []string{
		name("bazel-"+strings.Repeat("c", 40)) + "-arm64   " + present + " 1 " + folder + " 1",
		name("bazel-7.0.0") + "-arm64 7.0.0    " + folder + " 0",
		name("bazel-7.4.1") + "-arm64 7.4.1  " + present + " 1 " + folder + " 1",
		name("bazel_nojdk-8.0.0") + "-x86_64 8.0.0 nojdk " + missing + " 0 " + folder + " 1",
	}
	slices.Sort(want)
	if !slices.Equal(got, want) {
		t.Errorf("rows =\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
	for _, text := range []string{"values in this file, or names on disk", "count=1",
		"a distribution directory in this folder has a marker", "Bazelisk 1.17.0 and earlier downloaded"} {
		if !strings.Contains(warned, text) {
			t.Errorf("warnings lack %q: %s", text, warned)
		}
	}
	if strings.Contains(warned, "mirror") {
		t.Errorf("an origin directory is reported: %s", warned)
	}
	for _, r := range rows {
		for _, value := range r {
			if strings.Contains(value, "mirror") {
				t.Errorf("an origin directory is reported: %v", r)
			}
		}
	}
	t.Logf("home rows: %v", rows)
}

// TestBazeliskSharedHome: two accounts that share a home each settle their rows with their own
// read of ~/.bazeliskrc, so the account that does not own it does not mark the owner's rows
// unread, or lend them its settings.
func TestBazeliskSharedHome(t *testing.T) {
	home, _ := projectWith(t, map[string]string{bazelVersionFile: "7.4.1", "MODULE.bazel": ""})
	rcPath := filepath.Join(home, bazeliskrcFile)
	testutil.WriteFile(t, rcPath, "BAZELISK_BASE_URL=https://mirror.example.com\n")
	// An elevated administrator's files on Windows belong to the Administrators group, and a file
	// root owns on Unix, both of which pass the owner check for any account, so Bob would read it.
	if err := testutil.OwnAsTestAccount(home); err != nil {
		t.Logf("the fixture keeps the owner Windows gave it: %v", err)
	}
	if testutil.PrivilegedOwner(rcPath) {
		t.Skip("a privileged account owns the fixture, and a privileged owner passes the check")
	}
	uid, uuid := testutil.Account()
	var accounts []map[string]string
	// Bob's uid and uuid both differ from Alice's, as the uuid is the owner on Windows.
	for _, account := range [][3]string{{"alice", uid, uuid}, {"bob", "4242424", "S-1-5-21-1-2-3-4242424"}} {
		accounts = append(accounts, map[string]string{"uid": account[1], "uuid": account[2], "username": account[0],
			"directory": home, "shell": "/bin/zsh"})
	}
	rows := run(t, &utils.MockOsqueryClienter{Data: map[string][]map[string]string{fsscan.UsersQuery: accounts}},
		table.QueryContext{})
	aliceFound, bobRefused := false, false
	for _, r := range rows {
		switch {
		case r["user"] == "bob":
			// Bob cannot read Alice's files, so none of his rows has her settings, and his read of
			// ~/.bazeliskrc is reported as refused.
			if r["distribution_host"] == "mirror.example.com" {
				t.Errorf("bob's row has alice's settings: %v", r)
			}
			if strings.HasPrefix(r["warning"], bazeliskrcFile+": ") && strings.Contains(r["warning"], "owner_mismatch") {
				bobRefused = true
			}
		case r["tool"] == toolBazel && r["source"] == sourceProject && r["user"] == "alice":
			aliceFound = true
			if r["distribution_host"] != "mirror.example.com" || r["scan_complete"] != "1" {
				t.Errorf("alice's row = %v", r)
			}
		}
	}
	if !aliceFound || !bobRefused {
		t.Fatalf("alice's row %v, bob's refusal %v: %v", aliceFound, bobRefused, rows)
	}
}

// TestBazelDownloadURLParsing: a placeholder in the user information can move the host, and a URL
// net/url refuses, which Bazelisk cannot download from, has no host, counted. A secret %h puts in
// the URL makes it a credential.
func TestBazelDownloadURLParsing(t *testing.T) {
	for name, rc := range map[string]string{
		"placeholder in user information": "BAZELISK_FORMAT_URL=https://%h@good.example.com/bazel\nBAZELISK_VERIFY_SHA256=evil.example.com/",
		"bad escape in user information":  "BAZELISK_FORMAT_URL=https://user%%zz@good.example.com/bazel",
		"bad escape in base path":         "BAZELISK_BASE_URL=https://good.example.com/%zz",
		"control character in base path":  "BAZELISK_BASE_URL=https://good.example.com/a\x01b",
		"bad escape after expansion":      "BAZELISK_FORMAT_URL=https://good.example.com/%%zz/%v",
	} {
		home, _ := projectWith(t, map[string]string{bazelVersionFile: "7.4.1", "MODULE.bazel": "",
			bazeliskrcFile: rc})
		rows, warned := bazelRows(t, home)
		if len(rows) != 1 || rows[0]["distribution_host"] != "" || rows[0]["scan_complete"] != "0" ||
			!strings.Contains(warned, ".bazeliskrc: values in this file") {
			t.Errorf("%s: rows = %v, warnings = %s", name, rows, warned)
		}
	}
	home, _ := projectWith(t, map[string]string{bazelVersionFile: "7.4.1", "MODULE.bazel": "",
		bazeliskrcFile: "BAZELISK_FORMAT_URL=https://mirror.example.com/?%h\nBAZELISK_VERIFY_SHA256=token=opaqueSecret"})
	rows, _ := bazelRows(t, home)
	if len(rows) != 1 || rows[0]["distribution_url_credential"] != "1" {
		t.Errorf("secret through %%h: rows = %v", rows)
	}
	sum := strings.Repeat("ab", 32)
	home, _ = projectWith(t, map[string]string{bazelVersionFile: "7.4.1", "MODULE.bazel": "",
		bazeliskrcFile: "BAZELISK_FORMAT_URL=https://mirror.example.com/%v/%h\nBAZELISK_VERIFY_SHA256=" + sum})
	rows, warned := bazelRows(t, home)
	if len(rows) != 1 || rows[0]["distribution_url_credential"] != "0" ||
		rows[0]["distribution_host"] != "mirror.example.com" || rows[0]["scan_complete"] != "1" {
		t.Errorf("checksum through %%h: rows = %v, warnings = %s", rows, warned)
	}
}

// TestBazelHostWithFailedVersion: a URL setting gives no host when Bazelisk refuses the version or
// links a local binary, as it downloads nothing.
func TestBazelHostWithFailedVersion(t *testing.T) {
	for name, version := range map[string]string{"local binary": testutil.AbsPath("usr", "local", "bin", "bazel"),
		"unparsed": "7.4"} {
		home, _ := projectWith(t, map[string]string{bazelVersionFile: version, "MODULE.bazel": "",
			bazeliskrcFile: "BAZELISK_BASE_URL=https://mirror.example.com"})
		rows, warned := bazelRows(t, home)
		if len(rows) != 1 || rows[0]["distribution_host"] != "" || rows[0]["version"] != "" ||
			rows[0]["scan_complete"] != "0" || !strings.Contains(warned, ".bazelversion: values in this file") {
			t.Errorf("%s: rows = %v, warnings = %s", name, rows, warned)
		}
	}
}

// TestBazelVersionWithheld: a fixed version Bazelisk accepts and this table does not report is
// counted with no host, so the row is incomplete.
func TestBazelVersionWithheld(t *testing.T) {
	for name, version := range map[string]string{"long": "7.4.1-" + strings.Repeat("a", 60),
		"credential": "7.4.1-ghp_" + strings.Repeat("a", 36)} {
		home, _ := projectWith(t, map[string]string{bazelVersionFile: version, "MODULE.bazel": ""})
		rows, warned := bazelRows(t, home)
		if len(rows) != 1 || rows[0]["version"] != "" || rows[0]["distribution_host"] != "" ||
			rows[0]["scan_complete"] != "0" ||
			!strings.Contains(warned, ".bazelversion: values in this file") {
			t.Errorf("%s: rows = %v, warnings = %s", name, rows, warned)
		}
	}
}

// TestBazeliskCacheRowDropped: a mapping file whose version is not reported gives an incomplete
// row beside values_dropped.
func TestBazeliskCacheRowDropped(t *testing.T) {
	folder := bazeliskFolderFor(runtime.GOOS)
	downloads := filepath.ToSlash(filepath.Dir(folder))
	binary := "bazel"
	if runtime.GOOS == "windows" {
		binary += ".exe"
	}
	present := strings.Repeat("1", 64)
	home := filepath.Join(t.TempDir(), "alice")
	homeLayout(t, home, map[string]string{
		folder + "/bazelbuild/bazel-notaversion-" + runtime.GOOS + "-arm64": present,
		downloads + "/sha256/" + present + "/bin/" + binary:                 "binary",
	})
	rows, warned := bazelRows(t, home)
	if len(rows) != 1 || rows[0]["version"] != "" || rows[0]["installed"] != "1" || rows[0]["scan_complete"] != "0" ||
		!strings.Contains(warned, "count=1") {
		t.Errorf("rows = %v, warnings = %s", rows, warned)
	}
}

// TestBazeliskCacheRelativeMapping: a mapping name with a relative version, which Bazelisk
// resolves before it names a mapping file, is a file Bazelisk never writes or reads, so it gives
// no row and is counted.
func TestBazeliskCacheRelativeMapping(t *testing.T) {
	folder := bazeliskFolderFor(runtime.GOOS)
	downloads := filepath.ToSlash(filepath.Dir(folder))
	binary := "bazel"
	if runtime.GOOS == "windows" {
		binary += ".exe"
	}
	present := strings.Repeat("1", 64)
	for _, version := range []string{"latest", "latest-1", "7.x", "last_rc", "last_green", "rolling"} {
		home := filepath.Join(t.TempDir(), "alice")
		homeLayout(t, home, map[string]string{
			folder + "/bazelbuild/bazel-" + version + "-" + runtime.GOOS + "-arm64": present,
			downloads + "/sha256/" + present + "/bin/" + binary:                     "binary",
		})
		rows, warned := bazelRows(t, home)
		if len(rows) != 0 || !strings.Contains(warned, "count=1") {
			t.Errorf("%s: rows = %v, warnings = %s", version, rows, warned)
		}
	}
}

// TestBazeliskCacheMappingWord: a mapping file name whose patched release has a word the URL
// credential check looks for, such as key in monkey, is a name Bazelisk writes, so it is reported
// and the row is complete, while one with a known credential format is still withheld.
func TestBazeliskCacheMappingWord(t *testing.T) {
	folder := bazeliskFolderFor(runtime.GOOS)
	downloads := filepath.ToSlash(filepath.Dir(folder))
	binary := "bazel"
	if runtime.GOOS == "windows" {
		binary += ".exe"
	}
	present := strings.Repeat("1", 64)
	for _, test := range []struct{ version, name, complete string }{
		{"7.4.1-monkey", "bazel-7.4.1-monkey-" + runtime.GOOS + "-arm64", "1"},
		{"7.4.1rc1-turkey", "bazel_nojdk-7.4.1rc1-turkey-" + runtime.GOOS + "-arm64", "1"},
		{"7.4.1-ghp_" + strings.Repeat("a", 36), "", "0"},
	} {
		home := filepath.Join(t.TempDir(), "alice")
		file := "bazel-" + test.version + "-" + runtime.GOOS + "-arm64"
		if test.name != "" {
			file = test.name
		}
		homeLayout(t, home, map[string]string{
			folder + "/bazelbuild/" + file:                      present,
			downloads + "/sha256/" + present + "/bin/" + binary: "binary",
		})
		rows, warned := bazelRows(t, home)
		if len(rows) != 1 || rows[0]["distribution_name"] != test.name ||
			rows[0]["scan_complete"] != test.complete || (test.complete == "1") != (warned == "") {
			t.Errorf("%s: rows = %v, warnings = %s", test.version, rows, warned)
		}
	}
}

// TestBazeliskCacheForeignMapping: a mapping file another OS's Bazelisk wrote names a binary
// with that OS's name, bazel.exe on Windows and bazel elsewhere, so installed is NULL and counted.
func TestBazeliskCacheForeignMapping(t *testing.T) {
	folder := bazeliskFolderFor(runtime.GOOS)
	downloads := filepath.ToSlash(filepath.Dir(folder))
	foreign, binary := "windows", "bazel.exe"
	if runtime.GOOS == "windows" {
		foreign, binary = "linux", "bazel"
	}
	present := strings.Repeat("1", 64)
	home := filepath.Join(t.TempDir(), "alice")
	homeLayout(t, home, map[string]string{
		folder + "/bazelbuild/bazel-7.4.1-" + foreign + "-x86_64": present,
		downloads + "/sha256/" + present + "/bin/" + binary:       "binary",
	})
	rows, warned := bazelRows(t, home)
	if len(rows) != 1 || rows[0]["version"] != "7.4.1" || rows[0]["installed"] != "" ||
		rows[0]["scan_complete"] != "0" || !strings.Contains(warned, "count=1") {
		t.Errorf("rows = %v, warnings = %s", rows, warned)
	}
}

// TestBazelWrapperWindows: on Windows Bazelisk refuses to run tools/bazel without an extension,
// so its hash is not reported.
func TestBazelWrapperWindows(t *testing.T) {
	saved := bazelGOOS
	bazelGOOS = "windows"
	t.Cleanup(func() { bazelGOOS = saved })
	home, _ := projectWith(t, map[string]string{bazelVersionFile: "7.4.1", "MODULE.bazel": "",
		bazelWrapperFile: wrapperScript})
	rows, warned := bazelRows(t, home)
	if len(rows) != 1 || rows[0]["wrapper_file_sha256"] != "" || rows[0]["scan_complete"] != "0" ||
		!strings.Contains(warned, "tools/bazel: which tools/bazel wrapper") {
		t.Errorf("rows = %v, warnings = %s", rows, warned)
	}
}

// TestHomeBazeliskrcCloudPlaceholder: a ~/.bazeliskrc whose content a provider stores is a
// cloud placeholder warning, and the project row is incomplete.
func TestHomeBazeliskrcCloudPlaceholder(t *testing.T) {
	home, _ := projectWith(t, map[string]string{bazelVersionFile: "7.4.1", "MODULE.bazel": ""})
	testutil.WriteFile(t, filepath.Join(home, bazeliskrcFile), "USE_BAZEL_VERSION=8.0.0\n")
	saved := seams
	t.Cleanup(func() { seams = saved })
	seams.CloudPlaceholder = func(file *os.File) (bool, error) {
		return strings.HasSuffix(file.Name(), bazeliskrcFile), nil
	}
	rows, warned := bazelRows(t, home)
	if len(rows) != 1 || rows[0]["scan_complete"] != "0" ||
		!strings.Contains(warned, bazeliskrcFile+": "+warnSentences[projectscan.WarnSourceCloudPlaceholder]) {
		t.Errorf("rows = %v, warnings = %s", rows, warned)
	}
}

// TestBazelVersionReadersDifferRc: Bazel's launcher reads .bazelversion whatever .bazeliskrc sets,
// so a first line the two read differently withholds the version also when USE_BAZEL_VERSION or
// the fallback picks Bazelisk's.
func TestBazelVersionReadersDifferRc(t *testing.T) {
	for name, files := range map[string][2]string{
		"USE_BAZEL_VERSION": {"7.4.1\r\n", "USE_BAZEL_VERSION=8.0.0\n"},
		"fallback":          {"\r\n", "USE_BAZEL_FALLBACK_VERSION=7.4.1\n"},
	} {
		home, _ := projectWith(t, map[string]string{bazelVersionFile: files[0], "MODULE.bazel": "",
			bazeliskrcFile: files[1]})
		rows, warned := bazelRows(t, home)
		if len(rows) != 1 || rows[0]["version"] != "" || rows[0]["scan_complete"] != "0" ||
			!strings.Contains(warned, ".bazelversion: Bazelisk and Bazel's") {
			t.Errorf("%s: rows = %v, warnings = %s", name, rows, warned)
		}
	}
}

// TestBazeliskInstallerMapping: the mapping file of a completion installer, and the temporary file
// Bazelisk writes a mapping or installer file to before renaming it, with or without a number after
// .tmp, are skipped, with no row and no values_dropped.
func TestBazeliskInstallerMapping(t *testing.T) {
	folder := bazeliskFolderFor(runtime.GOOS)
	home := filepath.Join(t.TempDir(), "alice")
	homeLayout(t, home, map[string]string{
		folder + "/bazelbuild/bazel-7.4.1-" + runtime.GOOS + "-arm64":                    strings.Repeat("2", 64),
		folder + "/bazelbuild/bazel-7.4.1-installer-" + runtime.GOOS + "-arm64.sh":       strings.Repeat("3", 64),
		folder + "/bazelbuild/bazel-7.4.1-" + runtime.GOOS + "-arm64.tmp1234567890":      "",
		folder + "/bazelbuild/bazel-7.4.1-installer-" + runtime.GOOS + "-arm64.sh.tmp42": "",
		folder + "/bazelbuild/bazel-7.4.1-" + runtime.GOOS + "-arm64.tmp":                "",
	})
	rows, warned := bazelRows(t, home)
	if len(rows) != 1 || rows[0]["installed"] != "0" || rows[0]["scan_complete"] != "1" || warned != "" {
		t.Errorf("rows = %v, warnings = %s", rows, warned)
	}
}

// TestBazeliskLegacyOnly: a cache with only the legacy layout has its binaries counted, and a
// directory whose name is not a legacy binary directory's is not.
func TestBazeliskLegacyOnly(t *testing.T) {
	downloads := filepath.ToSlash(filepath.Dir(bazeliskFolderFor(runtime.GOOS)))
	home := filepath.Join(t.TempDir(), "alice")
	homeLayout(t, home, map[string]string{
		downloads + "/bazelbuild/bazel-6.0.0-" + runtime.GOOS + "-arm64/bin/bazel": "old",
		downloads + "/bazelbuild/bazel-notes/readme.txt":                           "x",
		downloads + "/bazelbuild/bazel-6.0.0-plan9-arm64/bin/bazel":                "x",
	})
	rows, warned := bazelRows(t, home)
	if len(rows) != 0 || !strings.Contains(warned, "Bazelisk 1.17.0 and earlier downloaded") ||
		!strings.Contains(warned, "count=1") {
		t.Errorf("rows = %v, warnings = %s", rows, warned)
	}
}

// TestBazelURLCredentialWithoutHost: a URL whose host is not reported, or whose other setting
// was not read, is still checked for a credential, a secret %h puts in it included.
func TestBazelURLCredentialWithoutHost(t *testing.T) {
	for name, rc := range map[string]string{
		"%h in the host":     "BAZELISK_FORMAT_URL=https://%h.mirror.example.com/bazel-%v\nBAZELISK_VERIFY_SHA256=alice:secret@evil.example.com",
		"IPv6 host":          "BAZELISK_FORMAT_URL=https://[::1]/bazel-%v?%h\nBAZELISK_VERIFY_SHA256=ghp_" + strings.Repeat("a", 36),
		"oversized checksum": "BAZELISK_FORMAT_URL=https://mirror.example.com/%h\nBAZELISK_VERIFY_SHA256=" + strings.Repeat("a", maxSettingLen+1),
	} {
		home, _ := projectWith(t, map[string]string{bazelVersionFile: "7.4.1", "MODULE.bazel": "",
			bazeliskrcFile: rc})
		rows, warned := bazelRows(t, home)
		if len(rows) != 1 || rows[0]["distribution_url_credential"] != "1" || rows[0]["distribution_host"] != "" ||
			rows[0]["scan_complete"] != "0" {
			t.Errorf("%s: rows = %v, warnings = %s", name, rows, warned)
		}
	}
	for name, nearest := range map[string]bazeliskrc{
		"base URL":           {keyBaseURL: {text: "https://user:pw@mirror.example.com"}},
		"format URL":         {keyFormatURL: {text: "https://user:pw@mirror.example.com/%v"}},
		"format URL with %h": {keyFormatURL: {text: "https://user:pw@mirror.example.com/%h"}},
	} {
		project := &bazelProject{version: bazelVersionLine{text: "7.4.1"}, nearest: nearest}
		entry, _ := resolveBazel(wrapperEntry{Tool: toolBazel, Source: sourceProject, Bazel: project}, nil)
		if published := publish(row{Entry: entry}); published["distribution_url_credential"] != "1" {
			t.Errorf("%s with ~/.bazeliskrc unread: %v", name, published)
		}
	}
}

// TestBazelWrapperDirectory: a tools/bazel directory, such as a Bazel package, is no wrapper, as
// Bazelisk skips a directory, so the row is complete with no wrapper hash, beside the scan's
// not_regular row about the directory.
func TestBazelWrapperDirectory(t *testing.T) {
	home, _ := projectWith(t, map[string]string{bazelVersionFile: "7.4.1\n", "MODULE.bazel": "",
		bazelWrapperFile + "/BUILD": ""})
	rows, warned := bazelRows(t, home)
	if len(rows) != 1 || rows[0]["version"] != "7.4.1" || rows[0]["wrapper_file_sha256"] != "" ||
		rows[0]["scan_complete"] != "1" || strings.Contains(warned, warnSentences[warnBazelWrapperUndecided]) {
		t.Errorf("rows = %v, warnings = %s", rows, warned)
	}
}

// TestBazelFormatURLCredentialExpanded: a format URL is checked as %h expands it beside a base URL
// and beside an unread layer, is NULL when an unread layer could set the checksum %h takes, and
// %%h takes no checksum.
func TestBazelFormatURLCredentialExpanded(t *testing.T) {
	base := rcValue{text: "https://mirror.example.com/bazel"}
	format := rcValue{text: "https://mirror.example.com/bazel?%h"}
	secret := rcValue{text: "token=opaqueSecret"}
	read := &bazelHome{settings: bazeliskrc{}}
	for name, test := range map[string]struct {
		nearest bazeliskrc
		home    *bazelHome
		want    string
	}{
		"beside a base URL":                  {bazeliskrc{keyBaseURL: base, keyFormatURL: format, keyVerifySHA256: secret}, read, "1"},
		"beside a base URL, checksum unread": {bazeliskrc{keyBaseURL: base, keyFormatURL: format}, nil, ""},
		"base URL unread":                    {bazeliskrc{keyFormatURL: format, keyVerifySHA256: secret}, nil, "1"},
		// USE_BAZEL_VERSION is set here, as a version an unread layer can set leaves the column NULL.
		"escaped %h, checksum unread": {bazeliskrc{keyBaseURL: base, keyUseBazelVersion: {text: "7.4.1"},
			keyFormatURL: {text: "https://mirror.example.com/bazel?%%h"}}, nil, "0"},
	} {
		project := &bazelProject{version: bazelVersionLine{text: "7.4.1"}, nearest: test.nearest}
		entry, _ := resolveBazel(wrapperEntry{Tool: toolBazel, Source: sourceProject, Bazel: project}, test.home)
		if published := publish(row{Entry: entry}); published["distribution_url_credential"] != test.want {
			t.Errorf("%s: distribution_url_credential = %q, want %q", name, published["distribution_url_credential"], test.want)
		}
	}
}

// TestBazelFormatURLUnusedChecksum: an oversized BAZELISK_VERIFY_SHA256 leaves the host of a
// format URL without %h, which Bazelisk requests before it compares the checksum, and is counted.
func TestBazelFormatURLUnusedChecksum(t *testing.T) {
	home, _ := projectWith(t, map[string]string{bazelVersionFile: "7.4.1", "MODULE.bazel": "",
		bazeliskrcFile: "BAZELISK_FORMAT_URL=https://mirror.example.com/%v\nBAZELISK_VERIFY_SHA256=" +
			strings.Repeat("a", maxSettingLen+1)})
	rows, warned := bazelRows(t, home)
	if len(rows) != 1 || rows[0]["distribution_host"] != "mirror.example.com" ||
		rows[0]["distribution_url_credential"] != "0" || rows[0]["scan_complete"] != "0" ||
		!strings.Contains(warned, "count=1") {
		t.Errorf("rows = %v, warnings = %s", rows, warned)
	}
}

// TestBazelFormatURLExpansionBound: a format URL that %h makes longer than the bound has no host,
// counts as a credential, and is not built.
func TestBazelFormatURLExpansionBound(t *testing.T) {
	format := rcValue{text: "https://mirror.example.com/" + strings.Repeat("%h", 1000)}
	checksum := rcValue{text: strings.Repeat("a", maxSettingLen)}
	host, credential, ok := formatURLHost(format, checksum)
	if ok || host != "" || !credential {
		t.Errorf("host = %q, credential = %v, ok = %v", host, credential, ok)
	}
	if raceEnabled || testing.Short() {
		return
	}
	if allocated := testingAllocatedBytes(func() { formatURLHost(format, checksum) }); allocated > 64<<10 {
		t.Errorf("allocated %d bytes", allocated)
	}
}

// TestBazelFormatURLEscapeVaries: a % escape that takes a character from %e, %m, %o or %v, whose
// text depends on the computer and the version, leaves no host, as net/url accepts it for some
// expansions only. %%41 and an escape from %h, whose text is known, keep it.
func TestBazelFormatURLEscapeVaries(t *testing.T) {
	for _, format := range []string{"https://mirror.example.com/%%A%eB", "https://mirror.example.com/%%%v",
		"https://mirror.example.com/x%%1%m", "https://mirror.example.com/%%4%o"} {
		if host, _, ok := formatURLHost(rcValue{text: format}, rcValue{}); ok {
			t.Errorf("%q = %q", format, host)
		}
	}
	for _, format := range []string{"https://mirror.example.com/%%41/%v", "https://mirror.example.com/%%%h/%v"} {
		if host, _, ok := formatURLHost(rcValue{text: format}, rcValue{text: "41"}); !ok ||
			host != "mirror.example.com" {
			t.Errorf("%q = %q %v", format, host, ok)
		}
	}
}

// TestBazelDroppedSettingSource: a value dropped from a .bazeliskrc is counted against
// .bazeliskrc, and one from .bazelversion against .bazelversion.
func TestBazelDroppedSettingSource(t *testing.T) {
	home, _ := projectWith(t, map[string]string{bazelVersionFile: "7.4.1", "MODULE.bazel": "",
		bazeliskrcFile: "BAZELISK_VERIFY_SHA256=not-a-checksum\n"})
	rows, warned := bazelRows(t, home)
	if len(rows) != 1 || rows[0]["version"] != "7.4.1" || rows[0]["scan_complete"] != "0" ||
		!strings.Contains(warned, ".bazeliskrc: values in this file") ||
		strings.Contains(warned, ".bazelversion: values in this file") {
		t.Errorf("rows = %v, warnings = %s", rows, warned)
	}
}

// TestBazeliskLegacyStoredElsewhere: a downloads folder or legacy origin directory on a network
// filesystem is reported and not listed, also when the cache has no metadata folder.
func TestBazeliskLegacyStoredElsewhere(t *testing.T) {
	downloads := filepath.Dir(bazeliskFolderFor(runtime.GOOS))
	for name, remote := range map[string]string{"downloads": downloads,
		"origin": filepath.Join(downloads, "bazelbuild")} {
		home := filepath.Join(t.TempDir(), "alice")
		homeLayout(t, home, map[string]string{
			filepath.ToSlash(downloads) + "/bazelbuild/bazel-6.0.0-" + runtime.GOOS + "-arm64/bin/bazel": "old",
		})
		saved := seams
		seams = projectscan.DefaultSeams()
		seams.ProbeProject = func(base, rel string) error {
			if rel == filepath.FromSlash(remote) {
				return fsscan.ErrNetworkFilesystem
			}
			return saved.ProbeProject(base, rel)
		}
		rows, warned := bazelRows(t, home)
		seams = saved
		if len(rows) != 0 || strings.Contains(warned, "Bazelisk 1.17.0 and earlier downloaded") ||
			!strings.Contains(warned, warnSentences[warnDistsElsewhere]) {
			t.Errorf("%s: rows = %v, warnings = %s", name, rows, warned)
		}
	}
}

// TestBazeliskLegacyTruncated: a legacy origin directory with more entries than the cap is
// reported as cut short beside the count it gives, with its own descriptive code rather than
// entries_truncated, which describes a folder whose rows are incomplete.
func TestBazeliskLegacyTruncated(t *testing.T) {
	downloads := filepath.ToSlash(filepath.Dir(bazeliskFolderFor(runtime.GOOS)))
	home := filepath.Join(t.TempDir(), "alice")
	layout := map[string]string{}
	for index := 0; index <= maxBazeliskLegacy; index++ {
		layout[fmt.Sprintf("%s/bazelbuild/bazel-6.0.%d-%s-arm64/bin/bazel", downloads, index, runtime.GOOS)] = "old"
	}
	homeLayout(t, home, layout)
	rows, warned := bazelRows(t, home)
	if len(rows) != 0 || !strings.Contains(warned, "count=1000") ||
		!strings.Contains(warned, warnSentences[warnBazeliskLegacyTruncated]) ||
		strings.Contains(warned, warnSentences[warnEntriesTruncated]) {
		t.Errorf("rows = %v, warnings = %s", rows, warned)
	}
}

// TestBazelFormatURLVersionExpanded: %v expands to the fixed version Bazelisk passes, so a URL
// that looks like a credential only with it counts as one, and with a relative version, which
// Bazelisk resolves from a release list, the column is NULL and counted when %v takes it. Without
// %v, a relative version with no fork leaves the URL known.
func TestBazelFormatURLVersionExpanded(t *testing.T) {
	for _, test := range []struct{ version, format, credential, complete, counted string }{
		{"7.4.1-token", "https://mirror.example.com/%v=opaque", "1", "1", ""},
		{"latest", "https://mirror.example.com/%v=opaque", "", "0", ".bazeliskrc: "},
		{"latest", "https://mirror.example.com/bazel-%o", "0", "1", ""},
		{"7.4.1", "https://mirror.example.com/%v=opaque", "0", "1", ""},
	} {
		home, _ := projectWith(t, map[string]string{bazelVersionFile: test.version, "MODULE.bazel": "",
			bazeliskrcFile: "BAZELISK_FORMAT_URL=" + test.format})
		rows, warned := bazelRows(t, home)
		if len(rows) != 1 || rows[0]["distribution_url_credential"] != test.credential ||
			rows[0]["scan_complete"] != test.complete || rows[0]["distribution_host"] != "mirror.example.com" ||
			(test.counted != "") != strings.Contains(warned, "count=1") ||
			(test.counted != "" && !strings.Contains(warned, test.counted)) {
			t.Errorf("%s %s: rows = %v, warnings = %s", test.version, test.format, rows, warned)
		}
	}
}

// TestBazeliskLegacyUnreadable: a downloads folder or legacy origin directory that cannot be
// probed is skipped from the count, and the mapping file rows stay complete with no warning about
// them.
func TestBazeliskLegacyUnreadable(t *testing.T) {
	folder := bazeliskFolderFor(runtime.GOOS)
	downloads := filepath.Dir(folder)
	binary := "bazel"
	if runtime.GOOS == "windows" {
		binary += ".exe"
	}
	present := strings.Repeat("1", 64)
	for _, unreadable := range []string{downloads, filepath.Join(downloads, "oldorigin")} {
		home := filepath.Join(t.TempDir(), "alice")
		homeLayout(t, home, map[string]string{
			folder + "/bazelbuild/bazel-7.4.1-" + runtime.GOOS + "-arm64":                               present,
			filepath.ToSlash(downloads) + "/sha256/" + present + "/bin/" + binary:                       "binary",
			filepath.ToSlash(downloads) + "/oldorigin/bazel-6.0.0-" + runtime.GOOS + "-arm64/bin/bazel": "old",
		})
		saved := seams
		seams = projectscan.DefaultSeams()
		seams.ProbeProject = func(base, rel string) error {
			if rel == unreadable {
				return fs.ErrPermission
			}
			return saved.ProbeProject(base, rel)
		}
		rows, warned := bazelRows(t, home)
		seams = saved
		if len(rows) != 1 || rows[0]["scan_complete"] != "1" || rows[0]["installed"] != "1" || warned != "" {
			t.Errorf("%s: rows = %v, warnings = %s", unreadable, rows, warned)
		}
	}
}

// TestBazelFormatURLRelativeVersionOversized: with a relative version, the host and the credential
// check expand %v to one placeholder, so a URL that is oversized with it has no host, counted, as it
// does with a fixed version.
func TestBazelFormatURLRelativeVersionOversized(t *testing.T) {
	format := "https://mirror.example.com/" + strings.Repeat("%m", 678) + "%v"
	for _, version := range []string{"latest", "7.4.1"} {
		home, _ := projectWith(t, map[string]string{bazelVersionFile: version, "MODULE.bazel": "",
			bazeliskrcFile: "BAZELISK_FORMAT_URL=" + format})
		rows, warned := bazelRows(t, home)
		if len(rows) != 1 || rows[0]["distribution_host"] != "" || rows[0]["distribution_url_credential"] != "1" ||
			rows[0]["scan_complete"] != "0" || warned != ".bazeliskrc: "+warnSentences[warnValuesDropped]+" [count=1]" {
			t.Errorf("%s: rows = %v, warnings = %s", version, rows, warned)
		}
	}
}

// TestBazelFormatURLForkCandidate: a fork's last_rc or last_green, which resolveFork refuses
// before anything is downloaded, is counted once, from .bazelversion, and %v in the format URL
// leaves the credential column known, as for other versions Bazelisk refuses.
func TestBazelFormatURLForkCandidate(t *testing.T) {
	for _, version := range []string{"myfork/last_rc", "myfork/last_green", "a/b/c"} {
		home, _ := projectWith(t, map[string]string{bazelVersionFile: version, "MODULE.bazel": "",
			bazeliskrcFile: "BAZELISK_FORMAT_URL=https://mirror.example.com/%v"})
		rows, warned := bazelRows(t, home)
		if len(rows) != 1 || rows[0]["distribution_url_credential"] != "0" || rows[0]["distribution_host"] != "" ||
			rows[0]["scan_complete"] != "0" || warned != ".bazelversion: "+warnSentences[warnValuesDropped]+" [count=1]" {
			t.Errorf("%s: rows = %v, warnings = %s", version, rows, warned)
		}
	}
}

// TestBazelFormatURLFallbackOversized: a USE_BAZEL_FALLBACK_VERSION longer than 2,048 bytes, which
// Bazelisk passes to %v as written, leaves the credential column NULL and counted, as the same
// value in USE_BAZEL_VERSION does.
func TestBazelFormatURLFallbackOversized(t *testing.T) {
	fallback := "7.4.1-ghp_" + strings.Repeat("a", maxSettingLen)
	for name, test := range map[string]struct{ rc, count string }{
		"alone":    {"USE_BAZEL_FALLBACK_VERSION=" + fallback, "2"},
		"silent":   {"USE_BAZEL_FALLBACK_VERSION=silent:" + fallback, "2"},
		"base URL": {"USE_BAZEL_FALLBACK_VERSION=" + fallback + "\nBAZELISK_BASE_URL=https://base.example.com", "2"},
	} {
		home, _ := projectWith(t, map[string]string{bazelVersionFile: "", "MODULE.bazel": "",
			bazeliskrcFile: test.rc + "\nBAZELISK_FORMAT_URL=https://mirror.example.com/%v"})
		rows, warned := bazelRows(t, home)
		if len(rows) != 1 || rows[0]["distribution_url_credential"] != "" || rows[0]["distribution_host"] != "" ||
			rows[0]["version"] != "" || rows[0]["scan_complete"] != "0" ||
			warned != ".bazeliskrc: "+warnSentences[warnValuesDropped]+" [count="+test.count+"]" {
			t.Errorf("%s: rows = %v, warnings = %s", name, rows, warned)
		}
	}
}

// TestBazelFormatURLPlatformExpanded: %o expands to this computer's operating system, as
// DetermineOperatingSystem gives it, so a URL that looks like a credential only with it counts as
// one, and when the credential check differs between the architectures %m can expand to, the
// column is NULL and counted.
func TestBazelFormatURLPlatformExpanded(t *testing.T) {
	osCredential := "1"
	if runtime.GOOS == "linux" {
		osCredential = "0"
	}
	for _, test := range []struct{ format, credential, complete string }{
		{"https://mirror.example.com/ghp_" + strings.Repeat("A", 14) + "%o", osCredential, "1"},
		{"https://mirror.example.com/ghp_" + strings.Repeat("A", 14) + "%m", "0", "1"},
		{"https://mirror.example.com/ghp_" + strings.Repeat("A", 15) + "%m", "", "0"},
		{"https://mirror.example.com/ghp_" + strings.Repeat("A", 17) + "%m", "1", "1"},
		{"https://mirror.example.com/bazel-%v-%o-%m%e", "0", "1"},
	} {
		home, _ := projectWith(t, map[string]string{bazelVersionFile: "7.4.1", "MODULE.bazel": "",
			bazeliskrcFile: "BAZELISK_FORMAT_URL=" + test.format})
		rows, warned := bazelRows(t, home)
		if len(rows) != 1 || rows[0]["distribution_url_credential"] != test.credential ||
			rows[0]["scan_complete"] != test.complete || rows[0]["distribution_host"] != "mirror.example.com" ||
			(test.complete == "0") != (warned == ".bazeliskrc: "+warnSentences[warnValuesDropped]+" [count=1]") {
			t.Errorf("%s: rows = %v, warnings = %s", test.format, rows, warned)
		}
	}
}

// TestFormatPlatforms: %e is .exe only on Windows, and %m is either architecture.
func TestFormatPlatforms(t *testing.T) {
	for goos, suffix := range map[string]string{"darwin": "", "linux": "", "windows": ".exe"} {
		got := platformsFor(goos)
		if len(got) != 2 || got[0] != (formatPlatform{goos, "x86_64", suffix}) ||
			got[1] != (formatPlatform{goos, "arm64", suffix}) {
			t.Errorf("%s: %v", goos, got)
		}
	}
}

// TestBazeliskrcProbeStopsWithTheBudget: the upward .bazeliskrc probe checks the budget before
// each directory, and a probe the budget stops reports the settings unread rather than absent.
func TestBazeliskrcProbeStopsWithTheBudget(t *testing.T) {
	home := filepath.Join(t.TempDir(), "alice")
	projectRel := filepath.Join("a", "b", "app")
	testutil.WriteFile(t, filepath.Join(home, projectRel, bazelVersionFile), "7.4.1\n")
	testutil.WriteFile(t, filepath.Join(home, projectRel, "MODULE.bazel"), "")
	values := make([]parsed, bazeliskrcIndex+1)
	values[bazelVersionIndex] = parsed{present: true, bazelVersion: bazelVersionLine{text: "7.4.1"}}
	for _, remains := range []bool{true, false} {
		checks := 0
		scanner := newScanner(map[string]*bazelHome{}, func() bool { checks++; return remains })
		scanner.Observe(home, fsscan.ClassNone, projectRel)
		rows := scanner.Build(devclients.Project{Rel: projectRel}, values)
		if len(rows) != 1 || rows[0].Entry.Bazel == nil || rows[0].Entry.Bazel.nearestUnread == remains ||
			checks == 0 {
			t.Errorf("budget %v: %d checks, rows = %+v", remains, checks, rows)
		}
	}
}

// TestBazelVersionURLCredential: Bazelisk puts the fixed version in the URL it downloads from
// BAZELISK_BASE_URL or its default repositories, the fork in the default GitHub download URL, and
// a relative version's fork in the GitHub release list URL, so a fork or version that looks like a
// credential sets the credential column even though neither is reported, and a fork's relative
// version, resolved from a response, or a version longer than the setting bound leaves it NULL
// whatever URL setting is set. A relative version with no fork comes from bazelbuild's own release
// list and leaves it known. A version Bazelisk refuses requests no URL, and a base URL replaces
// the fork's download URL.
func TestBazelVersionURLCredential(t *testing.T) {
	token := "ghp_" + strings.Repeat("a", 36)
	base := bazeliskrc{keyBaseURL: {text: "https://mirror.example.com/bazel"}}
	read := &bazelHome{settings: bazeliskrc{}}
	for name, test := range map[string]struct {
		version bazelVersionLine
		nearest bazeliskrc
		want    string
	}{
		"version, default repository": {bazelVersionLine{text: "7.4.1-" + token}, nil, "1"},
		"version, base URL":           {bazelVersionLine{text: "7.4.1-" + token}, base, "1"},
		"candidate, base URL":         {bazelVersionLine{text: "7.4.1rc1-" + token}, base, "1"},
		"fork, default repository":    {bazelVersionLine{text: token + "/7.4.1"}, nil, "1"},
		"fork, latest":                {bazelVersionLine{text: token + "/latest"}, nil, "1"},
		"oversized, default":          {bazelVersionLine{oversized: true}, nil, ""},
		"oversized, base URL":         {bazelVersionLine{oversized: true}, base, ""},
		"fork, refused last_rc":       {bazelVersionLine{text: token + "/last_rc"}, nil, "0"},
		"fork, base URL":              {bazelVersionLine{text: token + "/7.4.1"}, base, "0"},
		"fork, latest, base URL":      {bazelVersionLine{text: token + "/latest"}, base, "1"},
		"fork, latest, format URL": {bazelVersionLine{text: token + "/latest"},
			bazeliskrc{keyFormatURL: {text: "https://mirror.example.com/bazel"}}, "1"},
		"version, format URL without %v": {bazelVersionLine{text: "7.4.1-" + token},
			bazeliskrc{keyFormatURL: {text: "https://mirror.example.com/bazel"}}, "0"},
		"plain version, base URL": {bazelVersionLine{text: "7.4.1"}, base, "0"},
		"relative fork, default":  {bazelVersionLine{text: "corp/latest"}, nil, ""},
		"relative fork, base URL": {bazelVersionLine{text: "corp/latest"}, base, ""},
		"latest, default":         {bazelVersionLine{text: "latest"}, nil, "0"},
		"bazelbuild latest":       {bazelVersionLine{text: "bazelbuild/latest"}, nil, "0"},
		"rolling, base URL":       {bazelVersionLine{text: "rolling"}, base, "0"},
		"last_rc, default":        {bazelVersionLine{text: "last_rc"}, nil, "0"},
		"track, format URL without %v": {bazelVersionLine{text: "7.x"},
			bazeliskrc{keyFormatURL: {text: "https://mirror.example.com/bazel"}}, "0"},
		"relative fork, format URL without %v": {bazelVersionLine{text: "corp/7.x"},
			bazeliskrc{keyFormatURL: {text: "https://mirror.example.com/bazel"}}, ""},
		"oversized, format URL without %v": {bazelVersionLine{oversized: true},
			bazeliskrc{keyFormatURL: {text: "https://mirror.example.com/bazel"}}, ""},
		"oversized, both URL settings": {bazelVersionLine{oversized: true},
			bazeliskrc{keyBaseURL: {text: "https://a.example.com"}, keyFormatURL: {text: "https://b.example.com/bazel"}}, ""},
		"long plain version": {bazelVersionLine{text: "7.4.1-" + strings.Repeat("a", maxBazelVersionLen)}, nil, "0"},
	} {
		project := &bazelProject{version: test.version, nearest: test.nearest}
		entry, result := resolveBazel(wrapperEntry{Tool: toolBazel, Source: sourceProject, Bazel: project}, read)
		published := publish(row{Entry: entry})
		if published["distribution_url_credential"] != test.want {
			t.Errorf("%s: row = %v", name, published)
		}
		if test.want == "" && result.complete {
			t.Errorf("%s: complete", name)
		}
	}
}

// TestBazelUnknownVersionURLCredential: with both URL settings in the project's .bazeliskrc and
// ~/.bazeliskrc unread, the version can come from USE_BAZEL_VERSION there, and a relative fork
// version sends its fork to the GitHub release list before Bazelisk refuses the two settings, so
// the credential column is NULL.
func TestBazelUnknownVersionURLCredential(t *testing.T) {
	nearest := bazeliskrc{keyBaseURL: {text: "https://a.example.com"},
		keyFormatURL: {text: "https://b.example.com/bazel"}}
	project := &bazelProject{version: bazelVersionLine{text: "7.4.1"}, nearest: nearest}
	entry, result := resolveBazel(wrapperEntry{Tool: toolBazel, Source: sourceProject, Bazel: project}, nil)
	published := publish(row{Entry: entry})
	if published["distribution_url_credential"] != "" || result.complete {
		t.Errorf("row = %v, complete = %v", published, result.complete)
	}
}

// TestBazelLatestNoForkComplete: `latest` with no fork, which Bazelisk resolves from bazelbuild's
// own release list, with no URL setting gives a credential column of 0 and a complete row, as the
// default Bazelisk setup requests no URL with text from this computer.
func TestBazelLatestNoForkComplete(t *testing.T) {
	home, _ := projectWith(t, map[string]string{bazelVersionFile: "latest", "MODULE.bazel": ""})
	rows, warned := bazelRows(t, home)
	if len(rows) != 1 || rows[0]["distribution_url_credential"] != "0" || rows[0]["scan_complete"] != "1" ||
		strings.Contains(warned, warnSentences[warnValuesDropped]) {
		t.Errorf("rows = %v, warnings = %s", rows, warned)
	}
}

// TestBazelNojdkDownloads: distribution_type is nojdk only where DetermineBazelFilename, which reads
// BAZELISK_NOJDK, names the file Bazelisk downloads. The default repository for commits and
// BAZELISK_FORMAT_URL do not use it, a refused version or pair of URL settings downloads nothing,
// and a layer that was not read could hold a setting that decides it.
func TestBazelNojdkDownloads(t *testing.T) {
	commit := strings.Repeat("a1", 20)
	base := bazeliskrc{keyBaseURL: {text: "https://mirror.example.com/bazel"}}
	format := bazeliskrc{keyFormatURL: {text: "https://mirror.example.com/bazel-%v-%o-%m%e"}}
	both := bazeliskrc{keyBaseURL: base[keyBaseURL], keyFormatURL: format[keyFormatURL]}
	for name, test := range map[string]struct {
		version  string
		urls     bazeliskrc
		unread   bool
		want     string
		complete bool
	}{
		"release":               {"7.4.1", nil, false, typeNojdk, true},
		"candidate":             {"7.4.1rc2", nil, false, typeNojdk, true},
		"rolling release":       {"9.0.0-pre.20250101.1", nil, false, typeNojdk, true},
		"latest":                {"latest", nil, false, typeNojdk, true},
		"rolling":               {"rolling", nil, false, typeNojdk, true},
		"fork":                  {"corp/7.4.1", nil, false, typeNojdk, true},
		"fork commit":           {"corp/" + commit, nil, false, typeNojdk, true},
		"commit":                {commit, nil, false, "", true},
		"bazelbuild commit":     {"bazelbuild/" + commit, nil, false, "", true},
		"last_green":            {"last_green", nil, false, "", true},
		"release, base URL":     {"7.4.1", base, false, typeNojdk, true},
		"commit, base URL":      {commit, base, false, typeNojdk, true},
		"last_green, base URL":  {"last_green", base, false, typeNojdk, true},
		"release, format URL":   {"7.4.1", format, false, "", true},
		"commit, format URL":    {commit, format, false, "", true},
		"both URL settings":     {"7.4.1", both, false, "", false},
		"local binary":          {"~/bin/bazel", nil, false, "", false},
		"refused version":       {"7.4", nil, false, "", false},
		"home file not read":    {"7.4.1", nil, true, "", false},
		"base URL, home unread": {"7.4.1", base, true, "", false},
	} {
		nearest := bazeliskrc{keyNojdk: {text: "1"}}
		maps.Copy(nearest, test.urls)
		project := &bazelProject{version: bazelVersionLine{text: test.version}, nearest: nearest}
		entry, result := resolveBazel(wrapperEntry{Tool: toolBazel, Source: sourceProject, Bazel: project},
			&bazelHome{settings: bazeliskrc{}, unread: test.unread})
		if got := publish(row{Entry: entry})["distribution_type"]; got != test.want || result.complete != test.complete {
			t.Errorf("%s: distribution_type %q complete %v, want %q %v", name, got, result.complete,
				test.want, test.complete)
		}
	}
}

// TestBazeliskCacheNojdkCommit: a bazel_nojdk mapping file for a commit under bazelbuild can name a
// binary with a JDK, from the default repository, so its type is withheld and counted. Under a
// fork's or base URL's directory, and for a release, the name's flavor is reported.
func TestBazeliskCacheNojdkCommit(t *testing.T) {
	folder := bazeliskFolderFor(runtime.GOOS)
	commit := strings.Repeat("c", 40)
	for _, test := range []struct{ origin, version, want, complete string }{
		{"bazelbuild", commit, "", "0"},
		{"corp", commit, typeNojdk, "1"},
		{"https---mirror-example-com", commit, typeNojdk, "1"},
		{"bazelbuild", "7.4.1", typeNojdk, "1"},
	} {
		home := filepath.Join(t.TempDir(), "alice")
		homeLayout(t, home, map[string]string{folder + "/" + test.origin + "/bazel_nojdk-" + test.version + "-" +
			runtime.GOOS + "-arm64": strings.Repeat("1", 64)})
		rows, warned := bazelRows(t, home)
		if len(rows) != 1 || rows[0]["distribution_type"] != test.want || rows[0]["scan_complete"] != test.complete ||
			(test.want == "") != strings.Contains(warned, warnSentences[warnValuesDropped]+" [count=1]") {
			t.Errorf("%s %s: rows = %v, warnings = %s", test.origin, test.version, rows, warned)
		}
	}
}

// TestBazeliskrcProbeNotMade: a scan stopped before Observe never looks for a .bazeliskrc that is
// not a regular file, which the upward search walks past, so the settings are unread.
func TestBazeliskrcProbeNotMade(t *testing.T) {
	values := make([]parsed, bazeliskrcIndex+1)
	values[bazelVersionIndex] = parsed{present: true, bazelVersion: bazelVersionLine{text: "7.4.1"}}
	values[bazeliskrcIndex] = parsed{present: true, bazeliskrc: bazeliskrc{keyUseBazelVersion: {text: "8.0.0"}}}
	scanner := newScanner(map[string]*bazelHome{}, func() bool { return true })
	rows := scanner.Build(devclients.Project{Rel: "app"}, values)
	if len(rows) != 1 || rows[0].Entry.Bazel == nil {
		t.Fatalf("rows = %+v", rows)
	}
	entry, result := resolveBazel(rows[0].Entry, &bazelHome{settings: bazeliskrc{}})
	if entry.Version != "" || !result.configUnread || result.complete {
		t.Errorf("version %q, result = %+v", entry.Version, result)
	}
}

// TestBazeliskrcProbeWithoutVersion: a .bazelversion the scan read that is absent when Observe
// looks, as it changed in between, has no .bazeliskrc looked at, so the settings are unread.
func TestBazeliskrcProbeWithoutVersion(t *testing.T) {
	home := filepath.Join(t.TempDir(), "alice")
	testutil.WriteFile(t, filepath.Join(home, "app", "MODULE.bazel"), "")
	values := make([]parsed, bazeliskrcIndex+1)
	values[bazelVersionIndex] = parsed{present: true, bazelVersion: bazelVersionLine{text: "7.4.1"}}
	values[bazeliskrcIndex] = parsed{present: true, bazeliskrc: bazeliskrc{keyUseBazelVersion: {text: "8.0.0"}}}
	scanner := newScanner(map[string]*bazelHome{}, func() bool { return true })
	scanner.Observe(home, fsscan.ClassNone, "app")
	rows := scanner.Build(devclients.Project{Rel: "app"}, values)
	if len(rows) != 1 || rows[0].Entry.Bazel == nil {
		t.Fatalf("rows = %+v", rows)
	}
	entry, result := resolveBazel(rows[0].Entry, &bazelHome{settings: bazeliskrc{}})
	if entry.Version != "" || !result.configUnread || result.complete {
		t.Errorf("version %q, result = %+v", entry.Version, result)
	}
}

// TestWrapperCreatedAfterRead: a tools/bazel the scan's read did not find and Observe does, as it
// was created in between, leaves the wrapper undecided when Bazelisk runs it. One that is absent, a
// directory or, except on Windows, without an execute bit is no wrapper, and the row is complete.
func TestWrapperCreatedAfterRead(t *testing.T) {
	for name, test := range map[string]struct {
		create    func(t *testing.T, project string)
		undecided bool
	}{
		"executable": {func(t *testing.T, project string) {
			testutil.WriteFile(t, filepath.Join(project, filepath.FromSlash(bazelWrapperFile)), wrapperScript)
			executableWrapper(t, project)
		}, true},
		"absent": {func(*testing.T, string) {}, false},
		"directory": {func(t *testing.T, project string) {
			testutil.WriteFile(t, filepath.Join(project, filepath.FromSlash(bazelWrapperFile), "BUILD"), "")
		}, false},
		"no execute bit": {func(t *testing.T, project string) {
			testutil.WriteFile(t, filepath.Join(project, filepath.FromSlash(bazelWrapperFile)), wrapperScript)
		}, bazelGOOS == "windows"},
	} {
		t.Run(name, func(t *testing.T) {
			home := filepath.Join(t.TempDir(), "alice")
			project := filepath.Join(home, "app")
			testutil.WriteFile(t, filepath.Join(project, "MODULE.bazel"), "")
			testutil.WriteFile(t, filepath.Join(project, bazelVersionFile), "7.4.1\n")
			test.create(t, project)
			values := make([]parsed, bazeliskrcIndex+1)
			values[bazelVersionIndex] = parsed{present: true, bazelVersion: bazelVersionLine{text: "7.4.1"}}
			scanner := newScanner(map[string]*bazelHome{}, func() bool { return true })
			scanner.Observe(home, fsscan.ClassNone, "app")
			rows := scanner.Build(devclients.Project{Rel: "app"}, values)
			if len(rows) != 1 || rows[0].Entry.Bazel == nil {
				t.Fatalf("rows = %+v", rows)
			}
			entry, result := resolveBazel(rows[0].Entry, &bazelHome{settings: bazeliskrc{}})
			if rows[0].Entry.Bazel.wrapperUndecided != test.undecided || result.complete == test.undecided ||
				entry.JarSHA256 != "" {
				t.Errorf("undecided %v, wrapper %q, result = %+v", rows[0].Entry.Bazel.wrapperUndecided,
					entry.JarSHA256, result)
			}
		})
	}
}

// TestBazeliskBinariesStoredElsewhere: a downloads/sha256 folder on a network filesystem the home
// is not on is probed once and no binary in it is opened, so installed is NULL on each row. One that
// cannot be probed gives the same rows, with its own finding.
func TestBazeliskBinariesStoredElsewhere(t *testing.T) {
	folder := bazeliskFolderFor(runtime.GOOS)
	content := filepath.Join(filepath.Dir(filepath.FromSlash(folder)), "sha256")
	binary := "bazel"
	if runtime.GOOS == "windows" {
		binary += ".exe"
	}
	first, second := strings.Repeat("1", 64), strings.Repeat("2", 64)
	for name, test := range map[string]struct {
		failure error
		code    warnCode
	}{
		"network":  {fsscan.ErrNetworkFilesystem, warnDistsElsewhere},
		"unprobed": {fs.ErrPermission, projectscan.WarnSourceUnreadable},
	} {
		home := filepath.Join(t.TempDir(), "alice")
		homeLayout(t, home, map[string]string{
			folder + "/bazelbuild/bazel-7.4.1-" + runtime.GOOS + "-arm64": first,
			folder + "/bazelbuild/bazel-8.0.0-" + runtime.GOOS + "-arm64": second,
			filepath.ToSlash(content) + "/" + first + "/bin/" + binary:    "binary",
			filepath.ToSlash(content) + "/" + second + "/bin/" + binary:   "binary",
		})
		probes := 0
		saved := seams
		seams = projectscan.DefaultSeams()
		seams.ProbeProject = func(base, rel string) error {
			if rel == content {
				probes++
				return test.failure
			}
			return saved.ProbeProject(base, rel)
		}
		rows, warned := bazelRows(t, home)
		seams = saved
		if len(rows) != 2 || probes != 1 || !strings.Contains(warned, warnSentences[test.code]) ||
			!strings.Contains(warned, warnSentences[warnInstallUndecided]+" [count=2]") {
			t.Errorf("%s: %d probes, rows = %v, warnings = %s", name, probes, rows, warned)
		}
		for _, r := range rows {
			if r["installed"] != "" || r["scan_complete"] != "0" || r["distribution_hash"] == "" {
				t.Errorf("%s: row = %v", name, r)
			}
		}
	}
}
