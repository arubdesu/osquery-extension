package rust_packages

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/osquery/osquery-go/plugin/table"

	"github.com/macadmins/osquery-extension/pkg/devclients"
	"github.com/macadmins/osquery-extension/pkg/projectscan"
	"github.com/macadmins/osquery-extension/pkg/testutil"
)

// The install record keys the tests use.
const (
	ripgrepKey = "ripgrep 14.1.1 (registry+https://github.com/rust-lang/crates.io-index)"
	gitKey     = "tool 0.2.0 (git+https://github.com/example/tool?tag=v0.2.0#0123456789abcdef0123456789abcdef01234567)"
	pathKey    = "local-tool 0.1.0 (path+file:///Users/alice/src/local-tool)"
)

// installInfo is a .crates2.json InstallInfo as Cargo writes it.
func installInfo(bins, features string, profile string) string {
	return `{"version_req":null,"bins":[` + bins + `],"features":[` + features +
		`],"all_features":false,"no_default_features":true,"profile":"` + profile +
		`","target":"aarch64-apple-darwin","rustc":"rustc 1.91.0"}`
}

// TestInstallRecordKeys: each key is read as Cargo's PackageId deserializer reads one, and a key
// Cargo refuses makes the record malformed.
func TestInstallRecordKeys(t *testing.T) {
	record := "[v1]\n\"" + ripgrepKey + "\" = [\"rg\", \"rg\"]\n\"" + gitKey + "\" = [\"tool\", \"atool\"]\n\"" +
		pathKey + "\" = []\n"
	installs, result := parseInstallRecord([]byte(record))
	if result.Malformed || result.Dropped+result.DroppedValues+result.Unchecked != 0 || len(installs) != 3 {
		t.Fatalf("installs = %+v, result = %+v, want three clean packages", installs, result)
	}
	byName := map[string]lockEntry{}
	for _, install := range installs {
		byName[install.entry.Name] = install.entry
	}
	for name, want := range map[string]struct {
		version, kind, host, bins string
	}{
		"ripgrep":    {"14.1.1", kindRemote, "github.com", "rg"},
		"tool":       {"0.2.0", kindGit, "github.com", "atool,tool"},
		"local-tool": {"0.1.0", kindLocal, "", ""},
	} {
		got := byName[name]
		if got.Version != want.version || got.Kind != want.kind || got.Host != want.host ||
			strings.Join(got.Binaries, ",") != want.bins || !got.BinariesKnown || !got.Installed {
			t.Errorf("%s = %+v, want %+v", name, got, want)
		}
	}
	for _, refused := range []string{
		"[v1]\n\"ripgrep 14.1.1\" = [\"rg\"]\n",
		"[v1]\n\"ripgrep 14.01.1 (registry+https://github.com/rust-lang/crates.io-index)\" = [\"rg\"]\n",
		"[v1]\n\"ripgrep 14.1.1 registry+https://github.com/rust-lang/crates.io-index\" = [\"rg\"]\n",
		"[v1]\n\"ripgrep 14.1.1 (svn+https://example.com/repo)\" = [\"rg\"]\n",
		"[v1]\n\"" + ripgrepKey + "\" = \"rg\"\n",
		"[v1]\n\"" + ripgrepKey + "\" = [1]\n",
		"[v2]\n\"" + ripgrepKey + "\" = [\"rg\"]\n",
		"v1 = 1\n",
		" \n",
		"[v1]\n\"" + ripgrepKey + "\" = [\"\xff\"]\n",
	} {
		if installs, result := parseInstallRecord([]byte(refused)); !result.Malformed || installs != nil {
			t.Errorf("%q: result = %+v, want malformed", refused, result)
		}
	}
	if installs, result := parseInstallRecord(nil); installs != nil || result.Malformed {
		t.Errorf("an empty record = %+v, want no packages", result)
	}
	if installs, result := parseInstallRecord([]byte("other = 1\n[v1]\n")); len(installs) != 0 || result.Malformed {
		t.Errorf("an empty v1 table = %+v, want no packages and other keys ignored", result)
	}
}

// TestInstallRecordChecks: names and executables outside their grammar are dropped and counted,
// keys Cargo reads as one PackageId are one package with no executables reported, and keys that
// may be one have none reported.
func TestInstallRecordChecks(t *testing.T) {
	record := "[v1]\n" +
		"\"bad.name 1.0.0 (registry+https://github.com/rust-lang/crates.io-index)\" = [\"x\"]\n" +
		"\"" + ripgrepKey + "\" = [\"rg\", \"../rg\"]\n" +
		"\"fd-find 10.2.0 (registry+https://github.com/rust-lang/crates.io-index)\" = [\"fd\"]\n" +
		"\"fd-find 10.2.0 (registry+https://github.com/rust-lang/crates.io-index/)\" = [\"fdfind\"]\n"
	installs, result := parseInstallRecord([]byte(record))
	if result.Malformed || result.Dropped != 1 || result.DroppedValues != 1 || result.Unchecked != 1 ||
		len(installs) != 2 {
		t.Fatalf("installs = %+v, result = %+v", installs, result)
	}
	for _, install := range installs {
		switch install.entry.Name {
		case "ripgrep":
			if strings.Join(install.entry.Binaries, ",") != "rg" {
				t.Errorf("ripgrep binaries = %v, want the valid one", install.entry.Binaries)
			}
		case "fd-find":
			if install.entry.BinariesKnown {
				t.Errorf("fd-find = %+v, want its executables not established", install.entry)
			}
		}
	}
	unchecked := "[v1]\n\"fd-find 10.2.0 (registry+ftp://example.com/index)\" = [\"fd\"]\n" +
		"\"fd-find 10.2.0 (registry+https://github.com/rust-lang/crates.io-index)\" = [\"fd\"]\n"
	installs, result = parseInstallRecord([]byte(unchecked))
	if len(installs) != 2 || result.Unchecked != 3 || installs[0].entry.BinariesKnown ||
		installs[1].entry.BinariesKnown {
		t.Errorf("installs = %+v, result = %+v, want both listed without executables", installs, result)
	}
}

// TestInstallDetailsAsCargoReadsThem: the fields serde requires, the types it takes and what it
// refuses, and the values Cargo may refuse.
func TestInstallDetailsAsCargoReadsThem(t *testing.T) {
	valid := `{"installs":{"` + ripgrepKey + `":` + installInfo(`"rg"`, `"pcre2"`, "release") + `},"future":[1,{"a":null}]}`
	details := parseInstallDetails([]byte(valid))
	record, found := details.Records[ripgrepKey]
	if details.Malformed || details.Unchecked || !found || record.profile != "release" ||
		record.target != "aarch64-apple-darwin" || !slices.Equal(record.features, []string{"pcre2"}) ||
		record.allFeatures || !record.noDefaultFeatures || record.dropped {
		t.Fatalf("details = %+v, want the record read", details)
	}
	if details := parseInstallDetails(nil); details.Malformed || details.Unchecked || len(details.Records) != 0 {
		t.Errorf("an empty file = %+v, want an empty record", details)
	}
	info := installInfo(`"rg"`, ``, "release")
	for name, refused := range map[string]string{
		"whitespace only":      " ",
		"not an object":        `[]`,
		"no installs":          `{}`,
		"installs null":        `{"installs":null}`,
		"installs twice":       `{"installs":{},"installs":{}}`,
		"content after":        `{"installs":{}} {}`,
		"byte order mark":      "\xef\xbb\xbf{\"installs\":{}}",
		"not UTF-8":            "{\"installs\":{},\"x\":\"\xff\"}",
		"key Cargo refuses":    `{"installs":{"ripgrep 14.1.1":` + info + `}}`,
		"missing profile":      `{"installs":{"` + ripgrepKey + `":{"bins":[],"features":[],"all_features":false,"no_default_features":false}}}`,
		"profile twice":        `{"installs":{"` + ripgrepKey + `":{"bins":[],"features":[],"all_features":false,"no_default_features":false,"profile":"a","profile":"b"}}}`,
		"boolean as string":    `{"installs":{"` + ripgrepKey + `":{"bins":[],"features":[],"all_features":"no","no_default_features":false,"profile":"a"}}}`,
		"bins not strings":     `{"installs":{"` + ripgrepKey + `":{"bins":[1],"features":[],"all_features":false,"no_default_features":false,"profile":"a"}}}`,
		"target a number":      `{"installs":{"` + ripgrepKey + `":{"bins":[],"features":[],"all_features":false,"no_default_features":false,"profile":"a","target":1}}}`,
		"info an array":        `{"installs":{"` + ripgrepKey + `":[]}}`,
		"truncated":            `{"installs":{`,
		"profile null":         `{"installs":{"` + ripgrepKey + `":{"bins":[],"features":[],"all_features":false,"no_default_features":false,"profile":null}}}`,
		"features object":      `{"installs":{"` + ripgrepKey + `":{"bins":[],"features":{},"all_features":false,"no_default_features":false,"profile":"a"}}}`,
		"invalid json literal": `{"installs":{},"x":NaN}`,
	} {
		if details := parseInstallDetails([]byte(refused)); !details.Malformed {
			t.Errorf("%s: details = %+v, want malformed", name, details)
		}
	}
	deep := `{"installs":{},"x":` + strings.Repeat("[", maxDetailsDepth+1) + strings.Repeat("]", maxDetailsDepth+1) + `}`
	for name, doubtful := range map[string]string{
		"surrogate escape":  `{"installs":{},"x":"\ud800"}`,
		"a low surrogate":   `{"installs":{},"x":"\udc00\ud800"}`,
		"a broken pair":     `{"installs":{},"x":"\ud83d\u0041"}`,
		"a pair after \\\\": `{"installs":{},"x":"\\\ud800"}`,
		"number too large":  `{"installs":{},"x":1e400}`,
		"deep nesting":      deep,
	} {
		if details := parseInstallDetails([]byte(doubtful)); !details.Unchecked || details.Malformed {
			t.Errorf("%s: details = %+v, want unchecked", name, details)
		}
	}
	// A surrogate pair is one character, and an escaped backslash before a u is no escape.
	for name, valid := range map[string]string{
		"a surrogate pair":         `{"installs":{},"x":"\ud83d\ude00"}`,
		"an escaped backslash":     `{"installs":{},"x":"\\ud800"}`,
		"an escape of a character": `{"installs":{},"x":"\u00e9\n"}`,
	} {
		if details := parseInstallDetails([]byte(valid)); details.Unchecked || details.Malformed {
			t.Errorf("%s: details = %+v, want it read", name, details)
		}
	}
	optional := `{"installs":{"` + ripgrepKey + `":{"bins":[],"features":["a","a"],"all_features":true,"no_default_features":false,"profile":"dist"}}}`
	if record := parseInstallDetails([]byte(optional)).Records[ripgrepKey]; record.target != "" ||
		!record.allFeatures || !slices.Equal(record.features, []string{"a"}) || record.profile != "dist" {
		t.Errorf("record = %+v, want the optional fields absent and features as a set", record)
	}
	dropped := `{"installs":{"` + ripgrepKey + `":` + strings.Replace(installInfo(`"rg"`, `"ok","x/../y"`, "release"),
		"aarch64-apple-darwin", "/path/to/spec.json", 1) + `}}`
	if record := parseInstallDetails([]byte(dropped)).Records[ripgrepKey]; !record.dropped ||
		record.target != "" || record.profile != "release" || !slices.Equal(record.features, []string{"ok"}) {
		t.Errorf("record = %+v, want the target and one feature dropped", record)
	}
}

// TestRound7InstallValues: an explicitly empty target and a feature that combines `dep:` with
// `/`, which matches neither form FeatureValue's Display writes, are dropped and counted, while
// a null target and the four feature forms are kept.
func TestRound7InstallValues(t *testing.T) {
	record := func(features, target string) detailRecord {
		data := `{"installs":{"` + ripgrepKey + `":` + strings.Replace(installInfo(`"rg"`, features, "release"),
			`"aarch64-apple-darwin"`, target, 1) + `}}`
		return parseInstallDetails([]byte(data)).Records[ripgrepKey]
	}
	if got := record(`"a"`, `""`); !got.dropped || got.target != "" {
		t.Errorf("an empty target: record = %+v, want it dropped", got)
	}
	if got := record(`"a"`, `null`); got.dropped || got.target != "" {
		t.Errorf("a null target: record = %+v, want nothing dropped", got)
	}
	for _, feature := range []string{"dep:foo?/bar", "dep:foo/bar", "dep:"} {
		if got := record(`"a","`+feature+`"`, `null`); !got.dropped || !slices.Equal(got.features, []string{"a"}) {
			t.Errorf("%s: record = %+v, want the feature dropped", feature, got)
		}
	}
	if got := record(`"a","dep:foo","foo/bar","foo?/bar"`, `null`); got.dropped || len(got.features) != 4 {
		t.Errorf("the four forms: record = %+v, want all kept", got)
	}
}

// TestInstallDetailsMatchByPackageID: a record matches a package when Cargo reads its key as the
// same PackageId, a record .crates.toml does not list is ignored, as sync_v1 removes it, and a
// package with several matching records or a record that may match has no details.
func TestInstallDetailsMatchByPackageID(t *testing.T) {
	record := "[v1]\n\"" + ripgrepKey + "\" = [\"rg\"]\n\"" + gitKey + "\" = [\"tool\"]\n" +
		"\"fd-find 10.2.0 (registry+https://github.com/rust-lang/crates.io-index)\" = [\"fd\"]\n"
	installs, _ := parseInstallRecord([]byte(record))
	info := installInfo(`"x"`, `"f"`, "release")
	details := parseInstallDetails([]byte(`{"installs":{` +
		`"ripgrep 14.1.1 (registry+https://github.com/rust-lang/crates.io-index/)":` + installInfo(`"rg","rg"`, `"f"`, "release") + `,` +
		`"bat 0.24.0 (registry+https://github.com/rust-lang/crates.io-index)":` + info + `,` +
		`"fd-find 10.2.0 (registry+https://github.com/rust-lang/crates.io-index)":` + info + `,` +
		`"fd-find 10.2.0 (registry+https://github.com/rust-lang/crates.io-index/)":` + info + `}}`))
	if details.Malformed || details.Unchecked {
		t.Fatalf("details = %+v", details)
	}
	unmatched, dropped := matchDetails(installs, details.Records)
	if unmatched != 1 || dropped != 0 {
		t.Errorf("unmatched = %d, dropped = %d, want fd-find's two records unmatched", unmatched, dropped)
	}
	for _, install := range installs {
		want := install.entry.Name == "ripgrep"
		if install.entry.Details != want {
			t.Errorf("%s details = %v, want %v", install.entry.Name, install.entry.Details, want)
		}
	}
	for _, install := range installs {
		if got := install.entry; got.Name == "ripgrep" && strings.Join(got.Binaries, ",") != "rg" {
			t.Errorf("ripgrep binaries = %v, want .crates.toml's, which sync_v1 keeps", got.Binaries)
		}
	}
}

// TestInstallDetailsCargoDidNotRecord: a record in the form InstallInfo::from_v1 writes, for a
// package .crates.toml lists and .crates2.json did not, gives no build details, as Cargo did not
// know them, and a .crates2.json key with a source outside the allowlist that no installed
// package has is counted, as Cargo reads it before it removes the record.
func TestInstallDetailsCargoDidNotRecord(t *testing.T) {
	installs, _ := parseInstallRecord([]byte("[v1]\n\"" + ripgrepKey + "\" = [\"rg\"]\n"))
	migrated := `{"version_req":null,"bins":["rg"],"features":[],"all_features":false,"no_default_features":false,"profile":"release","target":null,"rustc":null}`
	details := parseInstallDetails([]byte(`{"installs":{"` + ripgrepKey + `":` + migrated + `}}`))
	if unmatched, _ := matchDetails(installs, details.Records); unmatched != 0 || installs[0].entry.Details {
		t.Errorf("a migrated record: %+v, want no build details", installs[0].entry)
	}
	for name, change := range map[string][2]string{
		"a target":    {`"target":null`, `"target":"aarch64-apple-darwin"`},
		"a rustc":     {`"rustc":null`, `"rustc":"rustc 1.91.0"`},
		"a profile":   {`"profile":"release"`, `"profile":"dev"`},
		"a feature":   {`"features":[]`, `"features":["a"]`},
		"a flag":      {`"all_features":false`, `"all_features":true`},
		"another key": {`"rustc":null`, `"rustc":null,"other":1`},
	} {
		installs, _ := parseInstallRecord([]byte("[v1]\n\"" + ripgrepKey + "\" = [\"rg\"]\n"))
		details := parseInstallDetails([]byte(`{"installs":{"` + ripgrepKey + `":` +
			strings.Replace(migrated, change[0], change[1], 1) + `}}`))
		if matchDetails(installs, details.Records); !installs[0].entry.Details {
			t.Errorf("%s: %+v, want build details", name, installs[0].entry)
		}
	}
	details = parseInstallDetails([]byte(`{"installs":{"` + ripgrepKey + `":` + installInfo(`"rg"`, "", "release") +
		`,"stale 1.0.0 (registry+http://bad host/)":` + installInfo(`"s"`, "", "release") + `}}`))
	if details.Malformed || details.Unchecked || uncheckedDetails(details.Records) != 1 {
		t.Errorf("an unchecked key no package has: %+v, want it counted", details)
	}
}

// TestInstallKeysComparedAsCargoDoes: an install record key is compared with a .crates2.json key
// as SourceId compares them, so a percent-encoded path is a different package from the decoded
// one, a percent-encoded git query name is decoded, and github.com is canonical whatever its port.
func TestInstallKeysComparedAsCargoDoes(t *testing.T) {
	info := installInfo(`"tool"`, `"foreign"`, "debug")
	for name, pair := range map[string]struct {
		v1, v2 string
		match  bool
	}{
		"an encoded separator": {"tool 1.0.0 (git+https://code.example/r%2Fx)", "tool 1.0.0 (git+https://code.example/r/x)", false},
		"an encoded letter":    {"tool 1.0.0 (git+https://code.example/a%61)", "tool 1.0.0 (git+https://code.example/aa)", false},
		"an encoded query name": {"tool 1.0.0 (git+https://code.example/r?%62ranch=dev)",
			"tool 1.0.0 (git+https://code.example/r)", false},
		"an encoded branch name": {"tool 1.0.0 (git+https://code.example/r?%62ranch=dev)",
			"tool 1.0.0 (git+https://code.example/r?branch=dev)", true},
		"github.com with a port": {"tool 1.0.0 (git+http://github.com:8080/Org/Repo)",
			"tool 1.0.0 (git+https://github.com:8080/org/repo)", true},
		"escape case on github.com": {"tool 1.0.0 (git+https://github.com/foo/bar%2Egit)",
			"tool 1.0.0 (git+https://github.com/foo/bar%2egit)", true},
	} {
		installs, result := parseInstallRecord([]byte("[v1]\n\"" + pair.v1 + "\" = [\"tool\"]\n"))
		details := parseInstallDetails([]byte(`{"installs":{"` + pair.v2 + `":` + info + `}}`))
		unmatched, _ := matchDetails(installs, details.Records)
		if result.Unchecked != 0 || details.Malformed || len(installs) != 1 || unmatched != 0 ||
			installs[0].entry.Details != pair.match {
			t.Errorf("%s: installs = %+v, unmatched = %d, want details %v", name, installs, unmatched, pair.match)
		}
	}
	// Two .crates.toml keys that are one package on github.com whatever the port are one row.
	installs, result := parseInstallRecord([]byte("[v1]\n\"tool 1.0.0 (git+http://github.com:8080/Org/Repo)\" = [\"a\"]\n" +
		"\"tool 1.0.0 (git+https://github.com:8080/org/repo)\" = [\"b\"]\n"))
	if len(installs) != 1 || installs[0].entry.BinariesKnown || result.Unchecked != 1 {
		t.Errorf("one package in two keys: installs = %+v, result = %+v, want one row with no executables", installs, result)
	}
	// Two keys whose github.com paths differ only in an escape's case are one row.
	installs, result = parseInstallRecord([]byte("[v1]\n\"demo 1.0.0 (git+https://github.com/foo/bar%2Egit)\" = [\"a\"]\n" +
		"\"demo 1.0.0 (git+https://github.com/foo/bar%2egit)\" = [\"b\"]\n"))
	if len(installs) != 1 || installs[0].entry.BinariesKnown || result.Unchecked != 1 {
		t.Errorf("escape case on github.com: installs = %+v, result = %+v, want one row with no executables", installs, result)
	}
	// Two keys that are one package with different hosts have no host.
	installs, result = parseInstallRecord([]byte("[v1]\n\"foo 1.0.0 (git+http://github.com:443/org/foo)\" = [\"foo\"]\n" +
		"\"foo 1.0.0 (git+https://github.com/org/foo)\" = [\"foo\"]\n"))
	if len(installs) != 1 || installs[0].entry.Host != "" || installs[0].entry.BinariesKnown || result.Unchecked != 1 {
		t.Errorf("one package at two hosts: installs = %+v, result = %+v, want one row with no host", installs, result)
	}
	// Keys that differ by an encoded separator are two packages.
	installs, result = parseInstallRecord([]byte("[v1]\n\"foo 1.0.0 (git+https://example.com/a/b)\" = [\"a\"]\n" +
		"\"foo 1.0.0 (git+https://example.com/a%2Fb)\" = [\"b\"]\n"))
	if len(installs) != 2 || result.Unchecked != 0 {
		t.Errorf("two packages: installs = %+v, result = %+v, want two rows", installs, result)
	}
}

// TestRealInstallRecords: each real install record lists its package with the executables,
// profile, target and features it records.
func TestRealInstallRecords(t *testing.T) {
	for _, fixture := range []struct {
		dir, name, version, host, bins, features, target string
	}{
		{"cavefish-circom", "circom", "2.1.9", "github.com", "circom", "", "aarch64-unknown-linux-gnu"},
		{"zkool2-zebrad", "zebrad", "5.0.0", "github.com", "zebrad", "internal-miner", "aarch64-apple-darwin"},
	} {
		dir := filepath.Join("testdata", "real", "install-record", fixture.dir)
		recordData, err := os.ReadFile(filepath.Join(dir, installRecordFile))
		if err != nil {
			t.Fatal(err)
		}
		detailsData, err := os.ReadFile(filepath.Join(dir, installDetailsFile))
		if err != nil {
			t.Fatal(err)
		}
		installs, result := parseInstallRecord(recordData)
		details := parseInstallDetails(detailsData)
		if len(fileFindings(result)) != 0 || details.Malformed || details.Unchecked || len(installs) != 1 {
			t.Fatalf("%s: installs = %+v, result = %+v, details = %+v", fixture.dir, installs, result, details)
		}
		if unmatched, dropped := matchDetails(installs, details.Records); unmatched+dropped != 0 {
			t.Errorf("%s: unmatched = %d, dropped = %d", fixture.dir, unmatched, dropped)
		}
		got := publish(row{Entry: installs[0].entry, SourceFile: installRecordFile})
		for column, want := range map[string]string{
			"package_name": fixture.name, "version": fixture.version, "source": sourceInstalled,
			"resolved_kind": kindGit, "resolved_host": fixture.host, "binaries": fixture.bins,
			"install_profile": "release", "install_target": fixture.target,
			"install_features": fixture.features, "install_all_features": "0",
			"install_no_default_features": "0", "checksum_recorded": "", "lockfile_version": "",
		} {
			if got[column] != want {
				t.Errorf("%s: %s = %q, want %q", fixture.dir, column, got[column], want)
			}
		}
	}
}

// cargoHome writes a .crates.toml and, when details is not empty, a .crates2.json in the home's
// .cargo, and records no project.
func cargoHome(t *testing.T, record, details string) string {
	t.Helper()
	home := filepath.Join(t.TempDir(), "alice")
	testutil.WriteFile(t, filepath.Join(home, cargoHomeDir, installRecordFile), record)
	if details != "" {
		testutil.WriteFile(t, filepath.Join(home, cargoHomeDir, installDetailsFile), details)
	}
	claudeList(t, home)
	return home
}

// TestAnInstallRecordThatChangesIsNotPaired: .crates.toml and .crates2.json are read again after
// the first reads, each after a budget check, and either one that changed in between, as during a
// cargo install, gives its packages no build details, marks them incomplete and is one row about
// that file, while unchanged files keep the details. A stop before the second read of
// .crates2.json leaves the packages without details and incomplete.
func TestAnInstallRecordThatChangesIsNotPaired(t *testing.T) {
	record := "[v1]\n\"" + ripgrepKey + "\" = [\"rg\"]\n"
	details := `{"installs":{"` + ripgrepKey + `":` + installInfo(`"rg"`, `"f"`, "debug") + `}}`
	const stop = "stop"
	for _, changed := range []string{"", installRecordFile, installDetailsFile, stop} {
		home := cargoHome(t, record, details)
		calls := 0
		scope := projectscan.HomeScope{Home: home, Owner: ownerID(), Wanted: func(string) bool { return true },
			Continue: func() bool {
				// The fourth check is before the files are read again, the fifth between them.
				switch calls++; {
				case calls == 4 && changed == installRecordFile:
					testutil.WriteFile(t, filepath.Join(home, cargoHomeDir, installRecordFile),
						record+"\"bat 0.24.0 (registry+https://github.com/rust-lang/crates.io-index)\" = [\"bat\"]\n")
				case calls == 4 && changed == installDetailsFile:
					// A reinstall with the same executables leaves .crates.toml as it was.
					testutil.WriteFile(t, filepath.Join(home, cargoHomeDir, installDetailsFile),
						`{"installs":{"`+ripgrepKey+`":`+installInfo(`"rg"`, `"f"`, "release")+`}}`)
				case calls == 5 && changed == stop:
					return false
				}
				return true
			}}
		rows := installedRows(scope)
		var detailed, complete bool
		ripgreps, warnings, warnedFile := 0, 0, ""
		for _, r := range rows {
			if r.Entry.Name == "ripgrep" {
				ripgreps++
				detailed, complete = r.Entry.Details, r.ScanComplete
			}
			if r.Warning.Code == warnInstallRecordChanged {
				warnings++
				warnedFile = r.SourceFile
			}
		}
		wantWarnings, wantFile, wantCalls := 0, "", 5
		switch changed {
		case installRecordFile:
			wantWarnings, wantFile, wantCalls = 1, changed, 4
		case installDetailsFile:
			wantWarnings, wantFile = 1, changed
		}
		if ripgreps != 1 || detailed != (changed == "") || complete != (changed == "") ||
			warnings != wantWarnings || warnedFile != wantFile || calls != wantCalls {
			t.Errorf("changed %q: %d ripgrep rows, details %v, complete %v, %d change warnings about %q, %d checks, want one ripgrep row with details and completeness %v, %d warnings and %d checks",
				changed, ripgreps, detailed, complete, warnings, warnedFile, calls, changed == "", wantWarnings, wantCalls)
		}
	}
}

// TestAnEmptyInstallRecordIsReadAgain: a .crates.toml read with no package, as during Cargo's save
// after it empties the file, is read again after a budget check, and one that has packages by then
// is one rust_install_record_changed row, while one still empty lists nothing.
func TestAnEmptyInstallRecordIsReadAgain(t *testing.T) {
	for _, filled := range []bool{false, true} {
		home := cargoHome(t, "", "")
		calls := 0
		scope := projectscan.HomeScope{Home: home, Owner: ownerID(), Wanted: func(string) bool { return true },
			Continue: func() bool {
				if calls++; calls == 4 && filled {
					testutil.WriteFile(t, filepath.Join(home, cargoHomeDir, installRecordFile),
						"[v1]\n\""+ripgrepKey+"\" = [\"rg\"]\n")
				}
				return true
			}}
		rows := installedRows(scope)
		warnings, warnedFile := 0, ""
		for _, r := range rows {
			if r.Warning.Code == warnInstallRecordChanged {
				warnings++
				warnedFile = r.SourceFile
			}
		}
		wantRows, wantWarnings, wantFile := 0, 0, ""
		if filled {
			wantRows, wantWarnings, wantFile = 1, 1, installRecordFile
		}
		if len(rows) != wantRows || warnings != wantWarnings || warnedFile != wantFile || calls != 4 {
			t.Errorf("filled %v: %d rows, %d change warnings about %q, %d checks, want %d rows, %d warnings about %q and 4 checks",
				filled, len(rows), warnings, warnedFile, calls, wantRows, wantWarnings, wantFile)
		}
	}
}

// TestAMissingDetailsFileThatCannotBeReadLaterIsAChange: a .crates2.json missing on the first read
// that is past the size cap on the second read is a change, so the packages are incomplete with
// one rust_install_record_changed row about it, while one still missing keeps them complete.
func TestAMissingDetailsFileThatCannotBeReadLaterIsAChange(t *testing.T) {
	record := "[v1]\n\"" + ripgrepKey + "\" = [\"rg\"]\n"
	for _, appears := range []bool{false, true} {
		home := cargoHome(t, record, "")
		calls := 0
		scope := projectscan.HomeScope{Home: home, Owner: ownerID(), Wanted: func(string) bool { return true },
			Continue: func() bool {
				if calls++; calls == 4 && appears {
					testutil.WriteFile(t, filepath.Join(home, cargoHomeDir, installDetailsFile),
						strings.Repeat(" ", maxInstallRecordSize+1))
				}
				return true
			}}
		rows := installedRows(scope)
		ripgreps, complete, warnings, warnedFile := 0, false, 0, ""
		for _, r := range rows {
			if r.Entry.Name == "ripgrep" {
				ripgreps++
				complete = r.ScanComplete
			}
			if r.Warning.Code != "" {
				warnings++
				if r.Warning.Code == warnInstallRecordChanged {
					warnedFile = r.SourceFile
				}
			}
		}
		wantWarnings, wantFile := 0, ""
		if appears {
			wantWarnings, wantFile = 1, installDetailsFile
		}
		if ripgreps != 1 || complete == appears || warnings != wantWarnings || warnedFile != wantFile {
			t.Errorf("appears %v: %d ripgrep rows, complete %v, %d warnings, change warning about %q, want one row complete %v and %d warnings about %q",
				appears, ripgreps, complete, warnings, warnedFile, !appears, wantWarnings, wantFile)
		}
	}
}

// TestInstalledRowsReachTheTable: an installed package is one row with .cargo as project_path,
// a .crates2.json Cargo refuses leaves the packages listed without details and incomplete, a
// .crates.toml Cargo refuses lists nothing, and a project_path constraint selects .cargo.
func TestInstalledRowsReachTheTable(t *testing.T) {
	record := "[v1]\n\"" + ripgrepKey + "\" = [\"rg\"]\n"
	details := `{"installs":{"` + ripgrepKey + `":` + installInfo(`"rg"`, `"pcre2"`, "release") + `}}`
	home := cargoHome(t, record, details)
	cargo := filepath.Join(home, cargoHomeDir)
	rows := run(t, roster(map[string]string{"alice": home}), table.QueryContext{})
	if len(rows) != 1 {
		t.Fatalf("rows = %v, want one installed row", rows)
	}
	for column, want := range map[string]string{
		"package_name": "ripgrep", "version": "14.1.1", "source": sourceInstalled,
		"source_file": installRecordFile, "lockfile_version": "", "resolved_kind": kindRemote,
		"resolved_host": "github.com", "checksum_recorded": "", "checksum": "", "binaries": "rg",
		"install_profile": "release", "install_target": "aarch64-apple-darwin",
		"install_features": "pcre2", "install_all_features": "0", "install_no_default_features": "1",
		"project_path": cargo, "user": "alice", "scan_complete": "1", "warning": "",
	} {
		if got := rows[0][column]; got != want {
			t.Errorf("%s = %q, want %q", column, got, want)
		}
	}
	if len(rows[0]) != len(RustPackagesColumns()) {
		t.Errorf("a row has %d columns, the schema %d", len(rows[0]), len(RustPackagesColumns()))
	}

	home = cargoHome(t, record, `{"installs":{}`)
	rows = run(t, roster(map[string]string{"alice": home}), table.QueryContext{})
	if got := packages(rows); len(got) != 1 || len(warnings(rows)) != 1 ||
		!strings.HasPrefix(warnings(rows)[0], installDetailsFile+": ") {
		t.Fatalf("rows = %v, want the package and a warning about .crates2.json", rows)
	}
	for _, r := range rows {
		if r["package_name"] != "" && (r["scan_complete"] != "0" || r["install_profile"] != "" ||
			r["install_all_features"] != "" || r["binaries"] != "rg") {
			t.Errorf("row = %v, want it incomplete with its executables and no build details", r)
		}
	}

	// A .crates2.json key with a source outside the allowlist that no installed package has may
	// make Cargo refuse the file, so the rows are incomplete and have no build details.
	home = cargoHome(t, record, `{"installs":{"`+ripgrepKey+`":`+installInfo(`"rg"`, `"pcre2"`, "release")+
		`,"stale 1.0.0 (registry+http://bad host/)":`+installInfo(`"s"`, "", "release")+`}}`)
	rows = run(t, roster(map[string]string{"alice": home}), table.QueryContext{})
	if got := warnings(rows); len(packages(rows)) != 1 || len(got) != 1 ||
		!strings.HasPrefix(got[0], installDetailsFile+": "+warnSentences[warnValuesUnchecked]) {
		t.Errorf("rows = %v, want the package and a values_unchecked warning about .crates2.json", rows)
	}
	for _, r := range rows {
		if r["package_name"] != "" && (r["scan_complete"] != "0" || r["install_profile"] != "" ||
			r["install_features"] != "" || r["binaries"] != "rg") {
			t.Errorf("row = %v, want it incomplete with its executables and no build details", r)
		}
	}

	home = cargoHome(t, "[v1]\n\"ripgrep 14.1.1\" = [\"rg\"]\n", details)
	rows = run(t, roster(map[string]string{"alice": home}), table.QueryContext{})
	if len(packages(rows)) != 0 || len(rows) != 1 ||
		!strings.Contains(rows[0]["warning"], warnSentences[warnInstallRecordMalformed]) ||
		rows[0]["project_path"] != filepath.Join(home, cargoHomeDir) {
		t.Errorf("rows = %v, want one malformed warning about .crates.toml", rows)
	}

	home = cargoHome(t, record, "")
	if rows := run(t, roster(map[string]string{"alice": home}), onPath(filepath.Join(home, cargoHomeDir))); len(packages(rows)) != 1 ||
		len(rows) != 1 || rows[0]["install_profile"] != "" || rows[0]["scan_complete"] != "1" {
		t.Errorf("rows = %v, want the package, with no .crates2.json and so no build details", rows)
	}
	if rows := run(t, roster(map[string]string{"alice": home}), onPath(filepath.Join(home, "elsewhere"))); len(packages(rows)) != 0 {
		t.Errorf("rows = %v, want .cargo not read for another path", rows)
	}
	empty := filepath.Join(t.TempDir(), "bob")
	claudeList(t, empty)
	if rows := run(t, roster(map[string]string{"bob": empty}), table.QueryContext{}); len(rows) != 0 {
		t.Errorf("rows = %v, want nothing for a home with no .cargo", rows)
	}
}

// TestTheCargoFolderIsNotAProject: a home's .cargo that a client records, or a project_path
// constraint names, gives its install record's rows alone, though it has a lock file and a manifest
// at its root, and a project inside it is still listed.
func TestTheCargoFolderIsNotAProject(t *testing.T) {
	home := cargoHome(t, "[v1]\n\""+ripgrepKey+"\" = [\"rg\"]\n", "")
	cargo := filepath.Join(home, cargoHomeDir)
	inside := filepath.Join(cargo, "registry", "src", "svc")
	testutil.WriteFile(t, filepath.Join(cargo, cargoLockFile), cargoLock(registryPackage("stray", "1.0.0")))
	testutil.WriteFile(t, filepath.Join(cargo, cargoManifestFile), "not TOML")
	testutil.WriteFile(t, filepath.Join(inside, cargoLockFile), cargoLock(registryPackage("idna", "1.0.3")))
	claudeList(t, home, cargo, inside)
	for name, testCase := range map[string]struct {
		constraint table.QueryContext
		inside     int
	}{"recorded": {table.QueryContext{}, 1}, "named": {onPath(cargo), 0}} {
		installed, listedInside := 0, 0
		for _, r := range run(t, roster(map[string]string{"alice": home}), testCase.constraint) {
			switch {
			case r["project_path"] == inside && r["package_name"] == "idna":
				listedInside++
			case r["project_path"] == inside:
				// The project has no Cargo.toml, which is a row about it.
			case r["project_path"] == cargo && r["package_name"] == "ripgrep" &&
				r["source_file"] == installRecordFile && r["scan_complete"] == "1":
				installed++
			default:
				t.Errorf("%s: row %v, want the install record's rows alone", name, r)
			}
		}
		if installed != 1 || listedInside != testCase.inside {
			t.Errorf("%s: %d installed rows and %d inside, want 1 and %d", name, installed, listedInside, testCase.inside)
		}
	}
}

// TestALongCargoFolderCanBeNamed: a project_path constraint that names a home's .cargo whose path is
// longer than devclients.MaxProjectPathLen gives the rows an unconstrained query lists there.
func TestALongCargoFolderCanBeNamed(t *testing.T) {
	// The home is just short of the limit, as macOS opens no longer path, with /var's link followed,
	// and its files are written through os.Root, by names relative to it.
	home, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	for want := devclients.MaxProjectPathLen - len(cargoHomeDir); len(home) < want; {
		segment := min(200, want-len(home)-1)
		// One byte left over would be room for a separator alone.
		if want-len(home)-1-segment == 1 {
			segment--
		}
		home += string(filepath.Separator) + strings.Repeat("a", segment)
	}
	if err := os.MkdirAll(home, 0o755); err != nil {
		t.Skipf("a home of %d bytes cannot be created: %v", len(home), err)
	}
	root, err := os.OpenRoot(home)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = root.Close() }()
	if err := root.Mkdir(cargoHomeDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := root.WriteFile(filepath.Join(cargoHomeDir, installRecordFile),
		[]byte("[v1]\n\""+ripgrepKey+"\" = [\"rg\"]\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	cargo := home + string(filepath.Separator) + cargoHomeDir
	if len(cargo) <= devclients.MaxProjectPathLen {
		t.Fatalf("%d bytes, want more than %d", len(cargo), devclients.MaxProjectPathLen)
	}
	for name, constraint := range map[string]table.QueryContext{"unconstrained": {}, "named": onPath(cargo)} {
		rows := run(t, roster(map[string]string{"alice": home}), constraint)
		if len(rows) != 1 || rows[0]["package_name"] != "ripgrep" || rows[0]["project_path"] != cargo {
			t.Errorf("%s: rows = %v, want ripgrep alone", name, rows)
		}
	}
}

// TestRound4InstallRecords: two .crates.toml keys whose sources rust-url parses to one URL are one
// row, and a .crates2.json with any key outside the URL allowlist gives no package build details,
// whatever package the key names, as Cargo may refuse the whole file for it.
func TestRound4InstallRecords(t *testing.T) {
	installs, result := parseInstallRecord([]byte("[v1]\n\"tool 1.0.0 (registry+https://example.com:443/index)\" = [\"a\"]\n" +
		"\"tool 1.0.0 (registry+https://example.com/index)\" = [\"b\"]\n" +
		"\"tool 1.0.0 (registry+https://example.com/./index)\" = [\"c\"]\n"))
	if len(installs) != 1 || installs[0].entry.BinariesKnown || result.Unchecked == 0 {
		t.Errorf("one URL in three keys: installs = %+v, result = %+v, want one row with no executables", installs, result)
	}
	const bat = "bat 0.24.0 (registry+https://github.com/rust-lang/crates.io-index)"
	const badRipgrep = "ripgrep 14.1.1 (registry+https://EXAMPLE.com/a/)"
	want := map[string][]string{
		"an unchecked key of another listed package": {"bat", "ripgrep"},
		"the same unchecked key in both files":       {"ripgrep"},
	}
	for name, files := range map[string][2]string{
		"an unchecked key of another listed package": {"[v1]\n\"" + ripgrepKey + "\" = [\"rg\"]\n\"" + bat + "\" = [\"bat\"]\n",
			`{"installs":{"` + bat + `":` + installInfo(`"bat"`, `"fast"`, "debug") + `,"` + badRipgrep + `":` +
				installInfo(`"rg"`, "", "release") + `}}`},
		"the same unchecked key in both files": {"[v1]\n\"" + badRipgrep + "\" = [\"rg\"]\n",
			`{"installs":{"` + badRipgrep + `":` + installInfo(`"rg"`, "", "debug") + `}}`},
	} {
		rows := run(t, roster(map[string]string{"alice": cargoHome(t, files[0], files[1])}), table.QueryContext{})
		warned := slices.ContainsFunc(warnings(rows), func(warning string) bool {
			return strings.HasPrefix(warning, installDetailsFile+": "+warnSentences[warnValuesUnchecked])
		})
		var names []string
		for _, r := range rows {
			if r["package_name"] != "" {
				names = append(names, r["package_name"])
			}
		}
		slices.Sort(names)
		if !slices.Equal(names, want[name]) || !warned {
			t.Errorf("%s: packages = %v, warned = %v, want %v and an unchecked .crates2.json value", name,
				names, warned, want[name])
		}
		for _, r := range rows {
			if r["package_name"] != "" && (r["install_profile"] != "" || r["install_features"] != "") || !warned {
				t.Errorf("%s: rows = %v, want no build details and an unchecked .crates2.json value", name, rows)
				break
			}
		}
	}
}

// TestAnInstallKeyWithAnEmptyHost: rust-url refuses an https URL with an empty host, so Cargo
// refuses a .crates.toml with such a key and the file lists nothing, while a key rust-url reads
// with a host, through extra slashes, is listed and counted as unchecked.
func TestAnInstallKeyWithAnEmptyHost(t *testing.T) {
	for _, source := range []string{"registry+https://:::/bad", "registry+https://", "git+https://user@/o/r",
		"registry+HTTP://:80/index"} {
		installs, result := parseInstallRecord([]byte("[v1]\n\"tool 1.0.0 (" + source + ")\" = [\"tool\"]\n"))
		if len(installs) != 0 || !result.Malformed {
			t.Errorf("%s: installs = %+v, result = %+v, want the file malformed", source, installs, result)
		}
	}
	installs, result := parseInstallRecord([]byte("[v1]\n\"tool 1.0.0 (registry+https:///example.com/index)\" = [\"tool\"]\n"))
	if len(installs) != 1 || result.Malformed || result.Unchecked != 1 {
		t.Errorf("extra slashes: installs = %+v, result = %+v, want one row, unchecked", installs, result)
	}
}

// TestInstallKeysMergeTransitively: a key equal to one key by its canonical source and to another
// by the URL rust-url parses joins all three into one row, as Cargo's map keeps one PackageId.
func TestInstallKeysMergeTransitively(t *testing.T) {
	installs, result := parseInstallRecord([]byte("[v1]\n" +
		"\"foo 1.0.0 (registry+https://EXAMPLE.COM/a/)\" = [\"a\"]\n" +
		"\"foo 1.0.0 (registry+https://example.com/a)\" = [\"b\"]\n" +
		"\"foo 1.0.0 (registry+https://example.com/a/)\" = [\"c\"]\n"))
	if len(installs) != 1 || installs[0].entry.BinariesKnown || result.Unchecked == 0 {
		t.Errorf("installs = %+v, result = %+v, want one row with no executables", installs, result)
	}
}

// TestAnUndecidedInstallKeyWithholdsTheGroupsHosts: a .crates.toml key with a source this table
// does not canonicalize, such as a backslash rust-url rewrites, may be one PackageId with another
// key of its name and version, whose entry Cargo's map may have written over, so no key of the
// group has a host or executables.
func TestAnUndecidedInstallKeyWithholdsTheGroupsHosts(t *testing.T) {
	installs, result := parseInstallRecord([]byte("[v1]\n" +
		"\"tool 1.0.0 (registry+https://example.com/a\\\\b)\" = [\"a\"]\n" +
		"\"tool 1.0.0 (registry+https://example.com/a/b)\" = [\"b\"]\n"))
	if len(installs) != 2 || result.Unchecked < 2 {
		t.Fatalf("installs = %+v, result = %+v, want two rows, both counted", installs, result)
	}
	for _, install := range installs {
		if install.entry.Host != "" || install.entry.BinariesKnown {
			t.Errorf("install = %+v, want no host and no executables", install)
		}
	}
}

// TestInstallDetailsListingFewerExecutables: a .crates2.json record whose executables differ from
// the ones .crates.toml lists may describe an earlier build, as when a later install saved
// .crates.toml and not .crates2.json, or a Cargo before 1.41 removed one executable and reinstalled
// another, so the package has no build details and is counted. The same set, in any order or
// repeated, matches.
func TestInstallDetailsListingFewerExecutables(t *testing.T) {
	const key = "tool 1.0.0 (registry+https://github.com/rust-lang/crates.io-index)"
	installs, _ := parseInstallRecord([]byte("[v1]\n\"" + key + "\" = [\"a\", \"b\"]\n"))
	for bins, want := range map[string]bool{`"a"`: false, `"a","b"`: true, `"b","a","a"`: true, `"a","b","c"`: false} {
		attempt := slices.Clone(installs)
		details := parseInstallDetails([]byte(`{"installs":{"` + key + `":` + installInfo(bins, `"f"`, "debug") + `}}`))
		unmatched, _ := matchDetails(attempt, details.Records)
		wantUnmatched := 1
		if want {
			wantUnmatched = 0
		}
		if attempt[0].entry.Details != want || unmatched != wantUnmatched {
			t.Errorf("record bins %s: details = %v, unmatched = %d, want details %v", bins,
				attempt[0].entry.Details, unmatched, want)
		}
	}
}

// TestInstallDetailsOfAnotherCommit: a .crates2.json record of a git package at another commit, as a
// Cargo that saved only .crates.toml after a reinstall leaves it, is one PackageId to Cargo and
// describes another build, so it gives no build details and is counted.
func TestInstallDetailsOfAnotherCommit(t *testing.T) {
	const source = "tool 1.0.0 (git+https://github.com/example/tool"
	first, second := strings.Repeat("a", 40), strings.Repeat("b", 40)
	for name, testCase := range map[string]struct {
		record, details string
		want            bool
	}{
		"the same commit":             {source + "#" + first + ")", source + "#" + first + ")", true},
		"the same commit, a .git URL": {source + "#" + first + ")", source + ".git#" + first + ")", true},
		"another commit":              {source + "#" + second + ")", source + "#" + first + ")", false},
		"another commit of a branch": {source + "?branch=dev#" + second + ")",
			source + "?branch=dev#" + first + ")", false},
		"an empty commit in one": {source + ")", source + "#)", false},
		"no commit in either":    {source + ")", source + ")", true},
		"no commit in one":       {source + "#" + first + ")", source + ")", false},
	} {
		installs, _ := parseInstallRecord([]byte("[v1]\n\"" + testCase.record + "\" = [\"tool\"]\n"))
		details := parseInstallDetails([]byte(`{"installs":{"` + testCase.details + `":` +
			installInfo(`"tool"`, `"f"`, "debug") + `}}`))
		unmatched, _ := matchDetails(installs, details.Records)
		if len(installs) != 1 || installs[0].entry.Details != testCase.want || (unmatched == 0) != testCase.want {
			t.Errorf("%s: installs = %+v, unmatched = %d, want details %v", name, installs, unmatched, testCase.want)
		}
	}
}

// TestInstallDetailsMissingADroppedExecutable: an executable .crates.toml lists that the binaries
// column drops, such as a name past maxBinaryLen, is still one the .crates2.json record must list,
// so a record with only the kept names has no build details.
func TestInstallDetailsMissingADroppedExecutable(t *testing.T) {
	const key = "tool 1.0.0 (registry+https://github.com/rust-lang/crates.io-index)"
	long := strings.Repeat("x", maxBinaryLen+1)
	installs, result := parseInstallRecord([]byte("[v1]\n\"" + key + "\" = [\"a\", \"" + long + "\"]\n"))
	if len(installs) != 1 || strings.Join(installs[0].entry.Binaries, ",") != "a" || result.DroppedValues != 1 {
		t.Fatalf("installs = %+v, result = %+v, want binaries a and one dropped value", installs, result)
	}
	for bins, want := range map[string]bool{`"a"`: false, `"a","` + long + `"`: true} {
		attempt := slices.Clone(installs)
		details := parseInstallDetails([]byte(`{"installs":{"` + key + `":` + installInfo(bins, `"f"`, "debug") + `}}`))
		unmatched, _ := matchDetails(attempt, details.Records)
		wantUnmatched := 1
		if want {
			wantUnmatched = 0
		}
		if attempt[0].entry.Details != want || unmatched != wantUnmatched {
			t.Errorf("record bins %.20s: details = %v, unmatched = %d, want details %v", bins,
				attempt[0].entry.Details, unmatched, want)
		}
	}
}

// TestMergedInstallKeysCountDroppedValuesOnce: two keys Cargo reads as one package, both with a
// user name in their source, are one row counted once for its source, and an executable dropped
// from a list the row does not report is not counted, as the row's executables are withheld and
// counted in values_unchecked instead.
func TestMergedInstallKeysCountDroppedValuesOnce(t *testing.T) {
	installs, result := parseInstallRecord([]byte("[v1]\n" +
		"\"demo 1.0.0 (registry+https://alice@example.com/index)\" = [\"bad/bin\"]\n" +
		"\"demo 1.0.0 (registry+https://alice@example.com/index/)\" = [\"good\"]\n"))
	if len(installs) != 1 || installs[0].entry.BinariesKnown || result.Unchecked != 1 || result.DroppedValues != 1 {
		t.Errorf("installs = %+v, result = %+v, want one row, one unchecked and one dropped", installs, result)
	}
}
