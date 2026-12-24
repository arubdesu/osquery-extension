package build_wrappers

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"io"
	"maps"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"sort"
	"strconv"
	"strings"
	"testing"

	"github.com/osquery/osquery-go/plugin/table"

	"github.com/macadmins/osquery-extension/pkg/devclients"
	"github.com/macadmins/osquery-extension/pkg/fsscan"
	"github.com/macadmins/osquery-extension/pkg/projectscan"
	"github.com/macadmins/osquery-extension/pkg/testutil"
	"github.com/macadmins/osquery-extension/pkg/utils"
)

// wantUID is the uid column the test account reports.
var wantUID, _ = testutil.Account()

// wantUserID is the user_id column the test account reports: its uuid SID on Windows, else its
// uid.
var wantUserID = func() string {
	uid, uuid := testutil.Account()
	if uuid != "" {
		return uuid
	}
	return uid
}()

// roster answers the users query with one login account per home, each the account running the
// test, which owns the files under it.
func roster(homes map[string]string) utils.OsqueryClienter {
	names := make([]string, 0, len(homes))
	for name := range homes {
		names = append(names, name)
	}
	sort.Strings(names)
	var rows []map[string]string
	uid, uuid := testutil.Account()
	for _, name := range names {
		rows = append(rows, map[string]string{"uid": uid, "uuid": uuid, "username": name,
			"directory": homes[name], "shell": "/bin/zsh"})
	}
	return &utils.MockOsqueryClienter{Data: map[string][]map[string]string{fsscan.UsersQuery: rows}}
}

func run(t *testing.T, clienter utils.OsqueryClienter, qc table.QueryContext) []map[string]string {
	t.Helper()
	rows, err := generate(context.Background(), qc, clienter)
	if err != nil {
		t.Fatal(err)
	}
	return rows
}

func onPath(paths ...string) table.QueryContext {
	var constraints []table.Constraint
	for _, path := range paths {
		constraints = append(constraints, table.Constraint{Operator: table.OperatorEquals, Expression: path})
	}
	return table.QueryContext{Constraints: map[string]table.ConstraintList{"project_path": {Constraints: constraints}}}
}

// claudeList writes a ~/.claude.json recording the given project directories.
func claudeList(t testing.TB, home string, projects ...string) {
	t.Helper()
	var entries []string
	for _, project := range projects {
		entries = append(entries, strconv.Quote(project)+`:{"lastSessionFirstPrompt":"never read"}`)
	}
	testutil.WriteFile(t, filepath.Join(home, ".claude.json"), `{"projects":{`+strings.Join(entries, ",")+`}}`)
}

// projectWith writes a project containing the given files and records it in Claude Code's list.
func projectWith(t *testing.T, files map[string]string) (home, project string) {
	t.Helper()
	home = filepath.Join(t.TempDir(), "alice")
	project = filepath.Join(home, "app")
	for name, content := range files {
		testutil.WriteFile(t, filepath.Join(project, filepath.FromSlash(name)), content)
	}
	claudeList(t, home, project)
	return home, project
}

func listed(rows []map[string]string) []map[string]string {
	var out []map[string]string
	for _, r := range rows {
		if r["warning"] == "" {
			out = append(out, r)
		}
	}
	return out
}

func warnings(rows []map[string]string) []string {
	var out []string
	for _, r := range rows {
		if r["warning"] != "" {
			out = append(out, r["warning"])
		}
	}
	return out
}

func sha256Hex(content string) string {
	sum := sha256.Sum256([]byte(content))
	return hex.EncodeToString(sum[:])
}

const (
	gradleProperties = "distributionBase=GRADLE_USER_HOME\ndistributionPath=wrapper/dists\n" +
		"distributionUrl=https\\://services.gradle.org/distributions/gradle-8.5-bin.zip\n" +
		"validateDistributionUrl=true\nzipStoreBase=GRADLE_USER_HOME\nzipStorePath=wrapper/dists\n"
	mavenProperties = "wrapperVersion=3.3.4\ndistributionType=only-script\n" +
		"distributionUrl=https://repo.maven.apache.org/maven2/org/apache/maven/apache-maven/3.9.6/apache-maven-3.9.6-bin.zip\n"
	// syntheticJar stands in for a wrapper jar: only its bytes are hashed.
	syntheticJar = "PK\x03\x04 synthetic wrapper jar for tests"
)

// TestListsProjectWrappers: a project with both wrappers has one row each, with every column the
// table reports.
func TestListsProjectWrappers(t *testing.T) {
	skipWithoutMD5(t)
	home, project := projectWith(t, map[string]string{gradlePropertiesFile: gradleProperties,
		gradleJarFile: syntheticJar, mavenPropertiesFile: mavenProperties})
	rows := run(t, roster(map[string]string{"alice": home}), table.QueryContext{})
	got := listed(rows)
	if len(got) != 2 || len(warnings(rows)) != 0 {
		t.Fatalf("rows = %v", rows)
	}
	want := []map[string]string{{
		"tool": "gradle", "version": "8.5", "distribution_version": "", "distribution_type": "bin",
		"distribution_name": "gradle-8.5-bin", "distribution_host": "services.gradle.org", "distribution_url_credential": "0",
		"distribution_hash": gradle85Hash, "distribution_sha256_recorded": "0", "distribution_sha256": "",
		"validate_distribution_url": "1", "wrapper_file_sha256": sha256Hex(syntheticJar),
		"wrapper_sha256_recorded": "", "wrapper_sha256": "", "wrapper_version": "", "installed": "",
		"source": "project", "source_file": gradlePropertiesFile, "project_path": project,
		"user": "alice", "uid": wantUID, "user_id": wantUserID, "scan_complete": "1", "warning": "",
	}, {
		"tool": "maven", "version": "3.9.6", "distribution_version": "", "distribution_type": "bin",
		"distribution_name": "apache-maven-3.9.6-bin", "distribution_host": "repo.maven.apache.org", "distribution_url_credential": "0",
		"distribution_hash": "", "distribution_sha256_recorded": "0", "distribution_sha256": "",
		"validate_distribution_url": "", "wrapper_file_sha256": "", "wrapper_sha256_recorded": "0",
		"wrapper_sha256": "", "wrapper_version": "3.3.4", "installed": "", "source": "project",
		"source_file": mavenPropertiesFile, "project_path": project, "user": "alice",
		"uid": wantUID, "user_id": wantUserID, "scan_complete": "1", "warning": "",
	}}
	// Every column of the schema is compared on both rows, empty ones included.
	for index, wanted := range want {
		for _, column := range BuildWrappersColumns() {
			value, named := wanted[column.Name]
			if !named {
				t.Errorf("row %d: the test names no value for column %s", index, column.Name)
			}
			// A key the row lacks reads as "", so its presence is checked apart from its value.
			gotValue, present := got[index][column.Name]
			if !present {
				t.Errorf("row %d has no column %s", index, column.Name)
			}
			if gotValue != value {
				t.Errorf("row %d column %s = %q, want %q", index, column.Name, gotValue, value)
			}
		}
		if len(got[index]) != len(BuildWrappersColumns()) || len(wanted) != len(got[index]) {
			t.Errorf("row %d has %d columns, the test %d and the schema %d", index, len(got[index]), len(wanted),
				len(BuildWrappersColumns()))
		}
	}
}

// TestAJarNotReadMakesTheRowIncomplete: a jar over the size cap is a finding about the jar, and
// the wrapper row beside it is listed without a jar hash, incomplete.
func TestAJarNotReadMakesTheRowIncomplete(t *testing.T) {
	skipWithoutMD5(t)
	home, _ := projectWith(t, map[string]string{gradlePropertiesFile: gradleProperties,
		gradleJarFile: strings.Repeat("x", maxFileSize+1)})
	rows := run(t, roster(map[string]string{"alice": home}), table.QueryContext{})
	got := listed(rows)
	if len(got) != 1 || got[0]["wrapper_file_sha256"] != "" || got[0]["scan_complete"] != "0" {
		t.Fatalf("rows = %v", rows)
	}
	found := warnings(rows)
	if len(found) != 1 || !strings.HasPrefix(found[0], gradleJarFile+": "+warnSentences[projectscan.WarnSourceTooLarge]) {
		t.Errorf("warnings = %v", found)
	}
}

// TestARefusedFileIsAWarningRow: a properties file the wrapper refuses lists nothing and says so.
func TestARefusedFileIsAWarningRow(t *testing.T) {
	home, project := projectWith(t, map[string]string{gradlePropertiesFile: "distributionBase=GRADLE_USER_HOME\n"})
	rows := run(t, roster(map[string]string{"alice": home}), table.QueryContext{})
	if len(listed(rows)) != 0 || len(rows) != 1 || rows[0]["project_path"] != project ||
		rows[0]["warning"] != gradlePropertiesFile+": "+warnSentences[warnPropertiesRefused] {
		t.Errorf("rows = %v", rows)
	}
}

// homeLayout writes the distribution folders of a home: each path, relative to the home, is a
// file with that content, or a directory when the content is "/".
func homeLayout(t *testing.T, home string, layout map[string]string) {
	t.Helper()
	for rel, content := range layout {
		path := filepath.Join(home, filepath.FromSlash(rel))
		if content == "/" {
			if err := os.MkdirAll(path, 0o755); err != nil {
				t.Fatal(err)
			}
			continue
		}
		testutil.WriteFile(t, path, content)
	}
}

// jarWith returns a zip with one entry, as a distribution's jar.
func jarWith(t *testing.T, name, content string) string {
	t.Helper()
	var buffer bytes.Buffer
	archive := zip.NewWriter(&buffer)
	file, err := archive.Create(name)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := file.Write([]byte(content)); err != nil {
		t.Fatal(err)
	}
	if err := archive.Close(); err != nil {
		t.Fatal(err)
	}
	return buffer.String()
}

// stockM2Conf is bin/m2.conf as the Maven 3.9.0 to 3.9.16 archives have it, with CRLF line ends.
var stockM2Conf = strings.ReplaceAll(`main is org.apache.maven.cli.MavenCli from plexus.core

set maven.conf default ${maven.home}/conf

[plexus.core]
load       ${maven.conf}/logging
optionally ${maven.home}/lib/ext/redisson/*.jar
optionally ${maven.home}/lib/ext/hazelcast/*.jar
optionally ${maven.home}/lib/ext/*.jar
load       ${maven.home}/lib/*.jar
`, "\n", "\r\n")

// withMavenClassPath adds the directories a stock Maven 3.9 distribution has and Maven requires
// on its class path, boot with the launcher jar and conf/logging, beside each bin/m2.conf in
// layout that has neither under it, and returns layout.
func withMavenClassPath(t *testing.T, layout map[string]string) map[string]string {
	t.Helper()
	var homes []string
	for rel := range layout {
		if home, found := strings.CutSuffix(rel, "bin/m2.conf"); found {
			homes = append(homes, home)
		}
	}
	launcher := jarWith(t, "org/codehaus/plexus/classworlds/launcher/Launcher.class", "class")
	for _, home := range homes {
		for dir, file := range map[string][2]string{
			"boot":         {"plexus-classworlds-2.9.0.jar", launcher},
			"conf/logging": {"simplelogger.properties", "org.slf4j.simpleLogger.defaultLogLevel=info\n"},
		} {
			if !slices.ContainsFunc(slices.Collect(maps.Keys(layout)), func(rel string) bool {
				return rel == home+dir || strings.HasPrefix(rel, home+dir+"/")
			}) {
				layout[home+dir+"/"+file[0]] = file[1]
			}
		}
	}
	return layout
}

// gradleLib is the lib directory of an extracted Gradle distribution: the launcher jar, and a
// base-services jar whose receipt states version.
func gradleLib(t *testing.T, dir, base, version string) map[string]string {
	receipt := "baseVersion=" + base + "\nversionNumber=" + version + "\n"
	return map[string]string{
		dir + "/lib/gradle-launcher-" + base + ".jar":      "",
		dir + "/lib/gradle-base-services-" + base + ".jar": jarWith(t, gradleReceiptEntry, receipt),
	}
}

// TestListsDistributionsInTheHome: each URL directory of the Gradle and Maven folders is a home
// row, installed as the wrapper would decide, with the folder as project_path and the version its
// files state. A custom name lists no version and stays complete, a directory name outside the
// hash grammar lists no hash, counted in values_dropped, and names or files that state different
// versions list none of those, counted in distribution_version_differs.
func TestListsDistributionsInTheHome(t *testing.T) {
	home := filepath.Join(t.TempDir(), "alice")
	g, m := ".gradle/wrapper/dists/", ".m2/wrapper/dists/"
	// only-mvnw.cmd names its directory with the URL's SHA-256.
	cmdHash := strings.Repeat("0a", 32)
	layout := map[string]string{
		g + "gradle-8.5-bin/" + gradle85Hash + "/gradle-8.5-bin.zip.ok":      "",
		g + "gradle-8.5-bin/" + gradle85Hash + "/gradle-8.5-bin.zip.lck":     "",
		g + "gradle-8.6-all/abc123/gradle-8.6-all.zip.part":                  "partial",
		g + "gradle-8.4-bin/def456/gradle-8.4-bin.zip.ok":                    "",
		g + "corp-gradle-8.5-a1b2/ghi789/corp-gradle-8.5-a1b2.zip.ok":        "",
		g + "gradle-8.5-bin/NOT_A_HASH/gradle-8.5":                           "/",
		g + "gradle-8.7-bin/jkl012/gradle-8.7-bin.zip.ok":                    "",
		g + "gradle-8.7-bin/jkl012/gradle-8.7/lib":                           "/",
		g + "gradle-8.8-bin/mno345/gradle-8.8-bin.zip.ok":                    "",
		m + "apache-maven-3.9.6-bin/1a2b3c4d/apache-maven-3.9.6-bin.zip":     "zip",
		m + "apache-maven-3.9.6-bin/1a2b3c4d/apache-maven-3.9.6/bin/m2.conf": stockM2Conf,
		m + "apache-maven-3.9.6-bin/1a2b3c4d/apache-maven-3.9.6/lib/maven-core-3.9.6.jar": jarWith(t,
			mavenBuildEntry, "version=3.9.6\n"),
		m + "apache-maven-3.9.9/7f8e9d0c/bin/mvn":    "#!/bin/sh",
		m + "apache-maven-3.9.9/7f8e9d0c/lib":        "/",
		m + "apache-maven-3.9.9/7f8e9d0c/mvnw.url":   "https://never.read.example.com/",
		m + "corp-maven/" + cmdHash + "/bin/mvn.cmd": "@echo off",
		m + "corp-maven/" + cmdHash + "/bin/m2.conf": stockM2Conf,
		m + "corp-maven/" + cmdHash + "/lib/maven-core-3.9.11.jar": jarWith(t, mavenBuildEntry,
			"version=3.9.11\n"),
	}
	for _, lib := range []map[string]string{
		gradleLib(t, g+"gradle-8.5-bin/"+gradle85Hash+"/gradle-8.5", "8.5", "8.5"),
		// The name states 8.4 and the files 8.3.
		gradleLib(t, g+"gradle-8.4-bin/def456/gradle-8.3", "8.3", "8.3"),
		gradleLib(t, g+"corp-gradle-8.5-a1b2/ghi789/gradle-8.5", "8.5", "8.5"),
		// The directory states 8.8 and the receipt 8.9.
		gradleLib(t, g+"gradle-8.8-bin/mno345/gradle-8.8", "8.8", "8.9"),
	} {
		maps.Copy(layout, lib)
	}
	homeLayout(t, home, withMavenClassPath(t, layout))
	rows := run(t, roster(map[string]string{"alice": home}), table.QueryContext{})
	var got []string
	for _, r := range listed(rows) {
		got = append(got, strings.Join([]string{r["tool"], r["version"], r["distribution_version"],
			r["distribution_type"], r["distribution_name"], r["distribution_hash"], r["installed"],
			r["scan_complete"], r["source"], r["source_file"]}, " "))
		folder := filepath.Join(home, filepath.FromSlash(r["source_file"]))
		if r["project_path"] != folder {
			t.Errorf("project_path %q, want the folder %q", r["project_path"], folder)
		}
		if r["distribution_host"] != "" || r["distribution_url_credential"] != "" {
			t.Errorf("a home row reports a URL column: %v", r)
		}
	}
	want := []string{
		// The name states 8.4 and the files 8.3, so neither is reported.
		"gradle   bin gradle-8.4-bin def456 1 0 home .gradle/wrapper/dists",
		"gradle   bin gradle-8.8-bin mno345 1 0 home .gradle/wrapper/dists",
		"gradle  8.5  corp-gradle-8.5-a1b2 ghi789 1 1 home .gradle/wrapper/dists",
		// No wrapper names a directory NOT_A_HASH, so whether one reuses it is not known.
		"gradle 8.5  bin gradle-8.5-bin   0 home .gradle/wrapper/dists",
		"gradle 8.5 8.5 bin gradle-8.5-bin " + gradle85Hash + " 1 1 home .gradle/wrapper/dists",
		"gradle 8.6  all gradle-8.6-all abc123 0 1 home .gradle/wrapper/dists",
		// Without the launcher jar Gradle does not reuse the directory.
		"gradle 8.7  bin gradle-8.7-bin jkl012 0 1 home .gradle/wrapper/dists",
		// The only-script mvnw names its directory from the text past the URL's last /, query
		// included, so a name outside the official rule is not reported.
		"maven  3.9.11   " + cmdHash + " 1 0 home .m2/wrapper/dists",
		"maven 3.9.6 3.9.6 bin apache-maven-3.9.6-bin 1a2b3c4d 1 1 home .m2/wrapper/dists",
		// A root, which only-mvnw reuses and the jar, from an archive with no top directory,
		// fails on.
		"maven 3.9.9   apache-maven-3.9.9 7f8e9d0c  0 home .m2/wrapper/dists",
	}
	sort.Strings(got)
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Errorf("home rows:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
	found := strings.Join(warnings(rows), "\n")
	for _, code := range []warnCode{warnValuesDropped, warnVersionDiffers} {
		if !strings.Contains(found, ".gradle/wrapper/dists: "+warnSentences[code]) {
			t.Errorf("no %s warning in %v", code, found)
		}
	}
	if strings.Contains(strings.Join(warnings(rows), ""), "never.read") {
		t.Error("the contents of mvnw.url are in a warning")
	}

	// A project_path constraint naming one folder lists only that folder.
	savedSubdirs, savedNames := listSubdirNames, listDirNames
	t.Cleanup(func() { listSubdirNames, listDirNames = savedSubdirs, savedNames })
	var listings []string
	listSubdirNames = func(base, rel string, limit int) ([]string, int, bool, error) {
		listings = append(listings, filepath.ToSlash(rel))
		return savedSubdirs(base, rel, limit)
	}
	listDirNames = func(base, rel string, limit int) ([]string, bool, error) {
		listings = append(listings, filepath.ToSlash(rel))
		return savedNames(base, rel, limit)
	}
	rows = run(t, roster(map[string]string{"alice": home}), onPath(filepath.Join(home, ".m2", "wrapper", "dists")))
	if len(listings) == 0 {
		t.Error("the constrained scan listed nothing")
	}
	for _, rel := range listings {
		if strings.HasPrefix(rel, ".gradle") {
			t.Errorf("the Gradle folder was listed for a constraint naming the Maven one: %s", rel)
		}
	}
	for _, r := range listed(rows) {
		if r["tool"] == "gradle" {
			t.Errorf("the Gradle folder was read for a constraint naming the Maven one: %v", r)
		}
	}
	if len(listed(rows)) != 3 {
		t.Errorf("rows = %v, want the three Maven rows", rows)
	}
}

// TestDistributionFilesThatDoNotSettleAVersion: two receipt jars, a jar that is not a zip, a
// receipt jar without the receipt, and a Maven core jar whose name states another version list no
// distribution_version, and two launcher jars leave the distribution not reused, as Gradle does.
func TestDistributionFilesThatDoNotSettleAVersion(t *testing.T) {
	home := filepath.Join(t.TempDir(), "alice")
	g, m := ".gradle/wrapper/dists/", ".m2/wrapper/dists/"
	receipt := jarWith(t, gradleReceiptEntry, "baseVersion=8.5\nversionNumber=8.5\n")
	homeLayout(t, home, map[string]string{
		g + "gradle-8.5-bin/aaa111/gradle-8.5-bin.zip.ok":                         "",
		g + "gradle-8.5-bin/aaa111/gradle-8.5/lib/gradle-launcher-8.5.jar":        "",
		g + "gradle-8.5-bin/aaa111/gradle-8.5/lib/gradle-base-services-8.5.jar":   receipt,
		g + "gradle-8.5-bin/aaa111/gradle-8.5/lib/gradle-base-services-8.5.1.jar": receipt,
		g + "gradle-8.5-bin/bbb222/gradle-8.5-bin.zip.ok":                         "",
		g + "gradle-8.5-bin/bbb222/gradle-8.5/lib/gradle-launcher-8.5.jar":        "",
		g + "gradle-8.5-bin/bbb222/gradle-8.5/lib/gradle-base-services-8.5.jar":   "not a zip",
		g + "gradle-8.5-bin/ccc333/gradle-8.5-bin.zip.ok":                         "",
		g + "gradle-8.5-bin/ccc333/gradle-8.5/lib/gradle-launcher-8.5.jar":        "",
		g + "gradle-8.5-bin/ccc333/gradle-8.5/lib/gradle-launcher-8.5-extra.jar":  "",
		g + "gradle-8.5-bin/ccc333/gradle-8.5/lib/gradle-base-services-8.5.jar":   jarWith(t, "other", ""),
		m + "apache-maven-3.9.6/1a0b0c0d/bin/mvn":                                 "#!/bin/sh",
		m + "apache-maven-3.9.6/1a0b0c0d/lib/maven-core-3.9.5.jar": jarWith(t, mavenBuildEntry,
			"version=3.9.6\n"),
	})
	rows := run(t, roster(map[string]string{"alice": home}), table.QueryContext{})
	var got []string
	for _, r := range listed(rows) {
		got = append(got, strings.Join([]string{r["distribution_hash"], r["version"],
			r["distribution_version"], r["installed"], r["scan_complete"]}, " "))
	}
	sort.Strings(got)
	// aaa111's receipt jars are named 8.5 and 8.5.1, which state different versions.
	want := []string{"1a0b0c0d    0", "aaa111   1 0", "bbb222 8.5  1 0", "ccc333 8.5  0 1"}
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Errorf("rows:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
	found := strings.Join(warnings(rows), "\n")
	for _, code := range []warnCode{warnInstallUndecided, warnVersionDiffers} {
		if !strings.Contains(found, warnSentences[code]) {
			t.Errorf("no %s warning in %v", code, found)
		}
	}
}

// TestASymbolicLinkMarkerIsUndecided: Gradle's File.isFile follows a link and this scan does not,
// so a .ok marker that is a link leaves installed NULL and the row incomplete.
func TestASymbolicLinkMarkerIsUndecided(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("creating a symbolic link needs a privilege the test account may not have")
	}
	home := filepath.Join(t.TempDir(), "alice")
	hashDir := filepath.Join(home, ".gradle", "wrapper", "dists", "gradle-8.5-bin", gradle85Hash)
	homeLayout(t, home, map[string]string{
		".gradle/wrapper/dists/gradle-8.5-bin/" + gradle85Hash + "/gradle-8.5/lib/gradle-launcher-8.5.jar": "",
		"elsewhere.ok": "",
	})
	if err := os.Symlink(filepath.Join(home, "elsewhere.ok"), filepath.Join(hashDir, "gradle-8.5-bin.zip.ok")); err != nil {
		t.Fatal(err)
	}
	rows := run(t, roster(map[string]string{"alice": home}), table.QueryContext{})
	got := listed(rows)
	if len(got) != 1 || got[0]["installed"] != "" || got[0]["scan_complete"] != "0" ||
		!strings.Contains(strings.Join(warnings(rows), ""), warnSentences[warnInstallUndecided]) {
		t.Errorf("rows = %v", rows)
	}
}

// TestADistributionFolderIsNotAProject: a dists folder, or Bazelisk's metadata folder, that a
// client records or a project_path constraint names gives its home rows alone, even with a
// wrapper properties file or .bazelversion at its root.
func TestADistributionFolderIsNotAProject(t *testing.T) {
	mapping := "bazelbuild/bazel-7.4.1-" + runtime.GOOS + "-arm64"
	for _, folder := range []struct{ rel, distribution, stored, version, file, content string }{
		{gradleDistsFolder, "gradle-8.5-bin/5t9huq95ubn472n8rpzujfbqh", "/", "8.5", gradlePropertiesFile, gradleProperties},
		{mavenDistsFolder, "apache-maven-3.9.6-bin/86516310", "/", "3.9.6", mavenPropertiesFile, mavenProperties},
		{bazeliskFolderFor(runtime.GOOS), mapping, strings.Repeat("1", 64), "7.4.1", bazelVersionFile, "8.0.0"},
	} {
		home := filepath.Join(t.TempDir(), "alice")
		path := filepath.Join(home, filepath.FromSlash(folder.rel))
		homeLayout(t, home, map[string]string{folder.rel + "/" + folder.distribution: folder.stored})
		testutil.WriteFile(t, filepath.Join(path, filepath.FromSlash(folder.file)), folder.content)
		claudeList(t, home, path)
		for name, constraint := range map[string]table.QueryContext{"recorded": {}, "named": onPath(path)} {
			found := 0
			for _, r := range run(t, roster(map[string]string{"alice": home}), constraint) {
				if r["source"] == sourceProject || r["warning"] != "" && !strings.HasPrefix(r["warning"], folder.rel+": ") {
					t.Errorf("%s %s: row %v, want the folder's home rows alone", name, folder.rel, r)
				}
				if r["project_path"] == path && r["source"] == sourceHome && r["version"] == folder.version {
					found++
				}
			}
			if found != 1 {
				t.Errorf("%s %s: %d rows for the distribution, want 1", name, folder.rel, found)
			}
		}
	}
}

// TestALongDistributionFolderCanBeNamed: a project_path constraint that names a dists folder, or
// Bazelisk's metadata folder, longer than devclients.MaxProjectPathLen, as project_path reports
// it, gives the rows an unconstrained query gives.
func TestALongDistributionFolderCanBeNamed(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("a home this long is past what Windows opens by path")
	}
	// The home is short enough to open by its absolute path on macOS, whose limit is 1,024 bytes
	// with the terminating NUL, and each folder in it is longer.
	const homeLen = devclients.MaxProjectPathLen - 10
	home := t.TempDir()
	for homeLen-len(home) > 202 {
		home = filepath.Join(home, strings.Repeat("a", 200))
	}
	home = filepath.Join(home, strings.Repeat("a", homeLen-len(home)-1))
	if err := os.MkdirAll(home, 0o755); err != nil {
		t.Fatal(err)
	}
	root, err := os.OpenRoot(home)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = root.Close() }()
	for folder, distribution := range map[string]string{
		gradleDistsFolder: "gradle-8.5-bin/5t9huq95ubn472n8rpzujfbqh",
		mavenDistsFolder:  "apache-maven-3.9.6-bin/86516310",
	} {
		if err := root.MkdirAll(filepath.Join(folder, distribution), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	metadata := bazeliskFolderFor(runtime.GOOS)
	if err := root.MkdirAll(filepath.Join(metadata, "bazelbuild"), 0o755); err != nil {
		t.Fatal(err)
	}
	mapping := filepath.Join(metadata, "bazelbuild", "bazel-7.4.1-"+runtime.GOOS+"-arm64")
	if err := root.WriteFile(mapping, []byte(strings.Repeat("1", 64)), 0o644); err != nil {
		t.Fatal(err)
	}
	for _, folder := range []string{gradleDistsFolder, mavenDistsFolder, metadata} {
		path := filepath.Join(home, folder)
		var want []map[string]string
		for _, r := range run(t, roster(map[string]string{"alice": home}), table.QueryContext{}) {
			if r["project_path"] == path {
				want = append(want, r)
			}
		}
		got := run(t, roster(map[string]string{"alice": home}), onPath(path))
		if len(listed(want)) != 1 || !slices.EqualFunc(got, want, maps.Equal[map[string]string, map[string]string]) {
			t.Errorf("%s, %d bytes: named rows %v, want the unconstrained %v", folder, len(path), got, want)
		}
	}
}

// TestAFolderBehindALinkIsReported: a distribution folder that is a symbolic link is a finding,
// not an empty folder.
func TestAFolderBehindALinkIsReported(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("creating a symbolic link needs a privilege the test account may not have")
	}
	home := filepath.Join(t.TempDir(), "alice")
	homeLayout(t, home, map[string]string{"real-dists/gradle-8.5-bin/abc/gradle-8.5": "/", ".gradle/wrapper": "/"})
	if err := os.Symlink(filepath.Join(home, "real-dists"), filepath.Join(home, ".gradle", "wrapper", "dists")); err != nil {
		t.Fatal(err)
	}
	rows := run(t, roster(map[string]string{"alice": home}), table.QueryContext{})
	if len(listed(rows)) != 0 || strings.Join(warnings(rows), "") !=
		".gradle/wrapper/dists: "+warnSentences[projectscan.WarnSourceLinkRefused] {
		t.Errorf("rows = %v", rows)
	}
}

// homeRows runs the table on a home with the given layout and returns each listed row's columns,
// joined by spaces and sorted, and the warnings.
func homeRows(t *testing.T, layout map[string]string, columns ...string) ([]string, string) {
	t.Helper()
	home := filepath.Join(t.TempDir(), "alice")
	homeLayout(t, home, layout)
	return homeRowsIn(t, home, columns...)
}

func homeRowsIn(t *testing.T, home string, columns ...string) ([]string, string) {
	t.Helper()
	rows := run(t, roster(map[string]string{"alice": home}), table.QueryContext{})
	var got []string
	for _, r := range listed(rows) {
		var values []string
		for _, column := range columns {
			values = append(values, r[column])
		}
		got = append(got, strings.Join(values, " "))
	}
	sort.Strings(got)
	return got, strings.Join(warnings(rows), "\n")
}

// TestMavenLayouts: a bin directory is the only-script layout, which only-mvnw reuses whatever it
// holds, a jar layout reuses its one directory when the archive is beside it, and that
// directory's files are read whatever its name.
func TestMavenLayouts(t *testing.T) {
	m := ".m2/wrapper/dists/"
	core := func(version string) string { return jarWith(t, mavenBuildEntry, "version="+version+"\n") }
	got, _ := homeRows(t, withMavenClassPath(t, map[string]string{
		// The jar's one directory is named bin, and its files state 3.9.6.
		m + "apache-maven-3.9.6-bin/1a1a1a1a/apache-maven-3.9.6-bin.zip":                  "zip",
		m + "apache-maven-3.9.6-bin/1a1a1a1a/bin/lib/maven-core-3.9.6.jar":                core("3.9.6"),
		m + "apache-maven-3.9.6-bin/1a1a1a1a/bin/bin/m2.conf":                             stockM2Conf,
		m + "apache-maven-3.9.6-bin/2b2b2b2b/bin":                                         "/",
		m + "apache-maven-3.9.6-bin/2b2b2b2b/lib/maven-core-9.9.9.jar":                    core("9.9.9"),
		m + "apache-maven-3.9.6-bin/2b2b2b2b/apache-maven-3.9.6/lib/maven-core-3.9.6.jar": core("3.9.6"),
		// No file of the jar's is there: the archive can be in another zipStorePath, and
		// only-mvnw can have moved part of a distribution, so installed is NULL.
		m + "apache-maven-3.9.6-bin/3c3c3c3c/apache-maven-3.9.6/lib/maven-core-3.9.6.jar": core("3.9.6"),
		m + "apache-maven-3.9.6-bin/3c3c3c3c/apache-maven-3.9.6/bin/m2.conf":              stockM2Conf,
		// A tar.gz names the directory apache-maven-3.9.6-bin.tar.
		m + "apache-maven-3.9.6-bin.tar/4d4d4d4d/apache-maven-3.9.6-bin.tar.gz": "tgz",
		m + "apache-maven-3.9.6-bin.tar/4d4d4d4d/apache-maven-3.9.6/lib":        "/",
		// The jar runs its one directory whatever its name, so a Maven archive whose top
		// directory is named like mvnd still states the Maven version.
		m + "corp-maven/6f6f6f6f/corp-maven.zip":                             "zip",
		m + "corp-maven/6f6f6f6f/maven-mvnd-custom/lib/maven-core-3.9.6.jar": core("3.9.6"),
		m + "corp-maven/6f6f6f6f/maven-mvnd-custom/bin/m2.conf":              stockM2Conf,
		// An mvnd distribution the only-script mvnw moved into place.
		m + "maven-mvnd-1.0.2-darwin-aarch64/5e5e5e5e/bin/mvnd.sh": "#!/bin/sh",
		m + "maven-mvnd-1.0.2-darwin-aarch64/5e5e5e5e/mvn/bin":     "/",
	}), "distribution_name", "distribution_hash", "distribution_version", "installed", "scan_complete")
	// A name outside the official rule, such as corp-maven or the tar.gz directory
	// apache-maven-3.9.6-bin.tar, is not reported, so its row is incomplete.
	want := []string{
		" 4d4d4d4d  1 0",
		" 6f6f6f6f 3.9.6 1 0",
		"apache-maven-3.9.6-bin 1a1a1a1a 3.9.6 1 1",
		// A root, whose files state 9.9.9: only-mvnw reuses it and the jar fails on it.
		"apache-maven-3.9.6-bin 2b2b2b2b   0",
		"apache-maven-3.9.6-bin 3c3c3c3c 3.9.6  0",
		"maven-mvnd-1.0.2-darwin-aarch64 5e5e5e5e   0",
	}
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Errorf("rows:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
}

// TestMavenPartFileIsUndecided: the jar downloads to <archive>.part and renames it when the
// download ends, so for the directory corp-maven a corp-maven.part file is either an unfinished
// download of the extensionless URL corp-maven, which the jar downloads again, or the archive of
// a URL ending in corp-maven.part, which it reuses. installed is NULL. The extensionless archive
// itself, and one with another extension, install it. The custom name is not reported, so every
// row is incomplete.
func TestMavenPartFileIsUndecided(t *testing.T) {
	m := ".m2/wrapper/dists/corp-maven/"
	home := filepath.Join(t.TempDir(), "alice")
	homeLayout(t, home, map[string]string{
		m + "1a1a1a1a/corp-maven.part":  "partial",
		m + "1a1a1a1a/corp-maven-3.9.6": "/",
		m + "2b2b2b2b/corp-maven":       "archive",
		m + "2b2b2b2b/corp-maven-3.9.6": "/",
		m + "3c3c3c3c/corp-maven.zip":   "zip",
		m + "3c3c3c3c/corp-maven-3.9.6": "/",
	})
	got, found := homeRowsIn(t, home, "distribution_hash", "installed", "scan_complete")
	if strings.Join(got, ",") != "1a1a1a1a  0,2b2b2b2b 1 0,3c3c3c3c 1 0" ||
		strings.Count(found, warnSentences[warnInstallUndecided]) != 1 {
		t.Errorf("rows = %v, warnings = %s", got, found)
	}
}

// TestMavenArchiveDirectory: a directory at the archive's name, corp-maven.zip or corp-maven alone,
// is the archive of that URL, which the jar reuses, or the top directory another archive unpacks
// to, which can be in another zipStorePath. It is not a file the jar writes, so only-mvnw can run
// against it as well. installed is NULL and the custom name is not reported.
func TestMavenArchiveDirectory(t *testing.T) {
	home := filepath.Join(t.TempDir(), "alice")
	homeLayout(t, home, map[string]string{
		".m2/wrapper/dists/corp-maven/1a1a1a1a/corp-maven.zip/lib": "/",
		".m2/wrapper/dists/corp-maven/2b2b2b2b/corp-maven/lib":     "/",
	})
	got, found := homeRowsIn(t, home, "distribution_hash", "installed", "scan_complete")
	if strings.Join(got, ",") != "1a1a1a1a  0,2b2b2b2b  0" ||
		!strings.Contains(found, warnSentences[warnInstallUndecided]+" [count=2]") ||
		!strings.Contains(found, warnSentences[warnValuesDropped]+" [count=2]") {
		t.Errorf("rows = %v, warnings = %s", got, found)
	}
}

// TestMavenLinksAreUndecided: an archive that is a symbolic link, which the jar follows and this
// scan does not, leaves installed NULL. A command that is one does not, as only-mvnw.cmd reuses
// the directory without looking at it.
func TestMavenLinksAreUndecided(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("creating a symbolic link needs a privilege the test account may not have")
	}
	home := filepath.Join(t.TempDir(), "alice")
	m := filepath.Join(home, ".m2", "wrapper", "dists")
	long := strings.Repeat("a", 64)
	homeLayout(t, home, map[string]string{
		".m2/wrapper/dists/apache-maven-3.9.6/" + long + "/bin":                "/",
		".m2/wrapper/dists/apache-maven-3.9.6/" + long + "/lib":                "/",
		".m2/wrapper/dists/apache-maven-3.9.6-bin/2b2b2b2b/apache-maven-3.9.6": "/",
		"elsewhere": "",
	})
	for _, link := range []string{"apache-maven-3.9.6/" + long + "/bin/mvn.cmd",
		"apache-maven-3.9.6-bin/2b2b2b2b/apache-maven-3.9.6-bin.zip"} {
		if err := os.Symlink(filepath.Join(home, "elsewhere"), filepath.Join(m, filepath.FromSlash(link))); err != nil {
			t.Fatal(err)
		}
	}
	got, found := homeRowsIn(t, home, "distribution_hash", "installed", "scan_complete")
	if strings.Join(got, ",") != "2b2b2b2b  0,"+long+" 1 1" ||
		!strings.Contains(found, warnSentences[warnInstallUndecided]+" [count=1]") {
		t.Errorf("rows = %v, warnings = %s", got, found)
	}
}

// TestGradleVersionsThatDisagree: when the name and the files state different versions neither
// is reported, a receipt whose baseVersion or jar name disagrees with its versionNumber lists no
// version, and a file whose name only looks like a receipt jar does not make the jar ambiguous.
func TestGradleVersionsThatDisagree(t *testing.T) {
	g := ".gradle/wrapper/dists/gradle-8.5-bin/"
	layout := map[string]string{}
	add := func(hash, dir, jar, receipt string) {
		name := "gradle-" + strings.TrimPrefix(dir, "gradle-") + "-bin"
		if !strings.HasPrefix(dir, "gradle-8.6") {
			name = "gradle-8.5-bin"
		}
		g = ".gradle/wrapper/dists/" + name + "/"
		layout[g+hash+"/"+name+".zip.ok"] = ""
		base := strings.TrimSuffix(strings.TrimPrefix(jar, "gradle-base-services-"), ".jar")
		layout[g+hash+"/"+dir+"/lib/gradle-launcher-"+base+".jar"] = ""
		layout[g+hash+"/"+dir+"/lib/"+jar] = jarWith(t, gradleReceiptEntry, receipt)
	}
	add("aaa111", "gradle-8.5.1", "gradle-base-services-8.5.1.jar", "baseVersion=8.5.1\nversionNumber=8.5.1\n")
	add("bbb222", "gradle-8.5", "gradle-base-services-8.4.jar", "baseVersion=8.4\nversionNumber=8.5\n")
	add("ccc333", "gradle-8.5", "gradle-base-services-8.4.jar", "versionNumber=8.5\n")
	add("ddd444", "gradle-8.5", "gradle-base-services-8.5.jar", "baseVersion=8.5\nversionNumber=8.5\n")
	add("eee555", "gradle-8.6-rc-1", "gradle-base-services-8.6.jar", "baseVersion=8.6\nversionNumber=8.6-rc-1\n")
	// Gradle's cleanup matches the receipt jar with `-\d.+.jar$`, whose last . is any character
	// but a line terminator, so a second name ending in Xjar is a second receipt and gives no
	// version, and one with a carriage return is not a receipt.
	add("fff666", "gradle-8.5", "gradle-base-services-8.5.jar", "baseVersion=8.5\nversionNumber=8.5\n")
	layout[".gradle/wrapper/dists/gradle-8.5-bin/fff666/gradle-8.5/lib/gradle-base-services-8.5Xjar"] =
		jarWith(t, gradleReceiptEntry, "baseVersion=8.4\nversionNumber=8.4\n")
	add("ggg777", "gradle-8.5", "gradle-base-services-8.5.jar", "baseVersion=8.5\nversionNumber=8.5\n")
	// Windows refuses a carriage return in a file name.
	if runtime.GOOS != "windows" {
		layout[".gradle/wrapper/dists/gradle-8.5-bin/ggg777/gradle-8.5/lib/gradle-base-services-8.4\r.jar"] = ""
	}
	// Gradle loads its receipt as a class path resource, so a later receipt jar that states another
	// versionNumber leaves the version unreported, and one that states the same keeps it.
	add("hhh888", "gradle-8.6-rc-1", "gradle-base-services-8.6.jar", "baseVersion=8.6\nversionNumber=8.6-rc-1\n")
	layout[".gradle/wrapper/dists/gradle-8.6-rc-1-bin/hhh888/gradle-8.6-rc-1/lib/gradle-version-info-8.6.jar"] =
		jarWith(t, gradleReceiptEntry, "baseVersion=8.6\nversionNumber=8.6-rc-2\n")
	add("iii999", "gradle-8.6-rc-1", "gradle-base-services-8.6.jar", "baseVersion=8.6\nversionNumber=8.6-rc-1\n")
	layout[".gradle/wrapper/dists/gradle-8.6-rc-1-bin/iii999/gradle-8.6-rc-1/lib/gradle-core-8.6.jar"] =
		jarWith(t, gradleReceiptEntry, "baseVersion=8.6\nversionNumber=8.6-rc-1\n")
	// Every receipt passes the same checks as the first: a later receipt whose baseVersion
	// disagrees with its versionNumber, or whose jar's name states another version, leaves the
	// version unreported.
	add("jjj000", "gradle-8.5", "gradle-base-services-8.5.jar", "baseVersion=8.5\nversionNumber=8.5\n")
	layout[".gradle/wrapper/dists/gradle-8.5-bin/jjj000/gradle-8.5/lib/gradle-core-8.5.jar"] =
		jarWith(t, gradleReceiptEntry, "baseVersion=8.4\nversionNumber=8.5\n")
	add("kkk000", "gradle-8.5", "gradle-base-services-8.5.jar", "baseVersion=8.5\nversionNumber=8.5\n")
	layout[".gradle/wrapper/dists/gradle-8.5-bin/kkk000/gradle-8.5/lib/gradle-core-8.5-corp.jar"] =
		jarWith(t, gradleReceiptEntry, "baseVersion=8.5\nversionNumber=8.5\n")
	got, found := homeRows(t, layout, "distribution_hash", "version", "distribution_version", "installed",
		"scan_complete")
	want := []string{"aaa111   1 0", "bbb222   1 0", "ccc333   1 0", "ddd444 8.5 8.5 1 1",
		"eee555 8.6-rc-1 8.6-rc-1 1 1", "fff666 8.5  1 0", "ggg777 8.5 8.5 1 1", "hhh888   1 0",
		"iii999 8.6-rc-1 8.6-rc-1 1 1", "jjj000   1 0", "kkk000   1 0"}
	if strings.Join(got, "\n") != strings.Join(want, "\n") || !strings.Contains(found, warnSentences[warnVersionDiffers]+" [count=6]") ||
		!strings.Contains(found, warnSentences[warnInstallUndecided]+" [count=1]") {
		t.Errorf("rows:\n%s\nwant:\n%s\nwarnings: %s", strings.Join(got, "\n"), strings.Join(want, "\n"), found)
	}
}

// TestGradleReceiptDiffersAndLaterUnread: a receipt that disagrees with its jar's name and a later
// candidate that is not a zip count in both distribution_version_differs and
// distribution_install_undecided.
func TestGradleReceiptDiffersAndLaterUnread(t *testing.T) {
	dir := ".gradle/wrapper/dists/gradle-8.5-bin/aaa111/"
	got, found := homeRows(t, map[string]string{
		dir + "gradle-8.5-bin.zip.ok":                  "",
		dir + "gradle-8.5/lib/gradle-launcher-8.5.jar": "",
		dir + "gradle-8.5/lib/gradle-base-services-8.5.jar": jarWith(t, gradleReceiptEntry,
			"baseVersion=8.4\nversionNumber=8.5\n"),
		dir + "gradle-8.5/lib/gradle-core-8.5.jar": "not a zip",
	}, "distribution_hash", "version", "distribution_version", "installed", "scan_complete")
	if strings.Join(got, ",") != "aaa111   1 0" ||
		!strings.Contains(found, warnSentences[warnVersionDiffers]+" [count=1]") ||
		!strings.Contains(found, warnSentences[warnInstallUndecided]+" [count=1]") {
		t.Errorf("rows = %v, warnings = %s", got, found)
	}
}

// TestVersionedCopyOfTheVersionFile: Java 9 and later load a multi-release jar's copy of a class
// path resource for their release in place of the base entry, so a receipt or build.properties
// with a copy under META-INF/versions/ lists no distribution_version, counted in
// distribution_install_undecided, and installed stays as the layout decides.
func TestVersionedCopyOfTheVersionFile(t *testing.T) {
	multiRelease := func(entries ...string) string {
		var buffer bytes.Buffer
		archive := zip.NewWriter(&buffer)
		for index := 0; index+1 < len(entries); index += 2 {
			file, err := archive.Create(entries[index])
			if err != nil {
				t.Fatal(err)
			}
			if _, err := file.Write([]byte(entries[index+1])); err != nil {
				t.Fatal(err)
			}
		}
		if err := archive.Close(); err != nil {
			t.Fatal(err)
		}
		return buffer.String()
	}
	g := ".gradle/wrapper/dists/gradle-8.5-bin/"
	m := ".m2/wrapper/dists/apache-maven-3.9.6-bin/"
	layout := map[string]string{}
	for hash, versioned := range map[string]string{
		"aaa111": "META-INF/versions/9/" + gradleReceiptEntry,
		"bbb222": "meta-inf/Versions/21/" + gradleReceiptEntry,
		"ccc333": "META-INF/MANIFEST.MF",
	} {
		layout[g+hash+"/gradle-8.5-bin.zip.ok"] = ""
		layout[g+hash+"/gradle-8.5/lib/gradle-launcher-8.5.jar"] = ""
		layout[g+hash+"/gradle-8.5/lib/gradle-base-services-8.5.jar"] = multiRelease(
			"META-INF/MANIFEST.MF", "Multi-Release: true\n",
			gradleReceiptEntry, "baseVersion=8.5\nversionNumber=8.5\n",
			versioned, "baseVersion=8.6\nversionNumber=8.6\n")
	}
	layout[m+"1a1a1a1a/apache-maven-3.9.6-bin.zip"] = "zip"
	layout[m+"1a1a1a1a/apache-maven-3.9.6/bin/mvn"] = "#!/bin/sh"
	layout[m+"1a1a1a1a/apache-maven-3.9.6/lib/maven-core-3.9.6.jar"] = multiRelease(
		mavenBuildEntry, "version=3.9.6\n", "META-INF/versions/11/"+mavenBuildEntry, "version=3.9.7\n")
	got, found := homeRows(t, layout, "distribution_hash", "version", "distribution_version", "installed",
		"scan_complete")
	want := []string{"1a1a1a1a 3.9.6  1 0", "aaa111 8.5  1 0", "bbb222 8.5  1 0", "ccc333 8.5 8.5 1 1"}
	if strings.Join(got, "\n") != strings.Join(want, "\n") ||
		!strings.Contains(found, warnSentences[warnInstallUndecided]+" [count=2]") ||
		!strings.Contains(found, warnSentences[warnInstallUndecided]+" [count=1]") {
		t.Errorf("rows:\n%s\nwant:\n%s\nwarnings: %s", strings.Join(got, "\n"), strings.Join(want, "\n"), found)
	}
}

// TestTrailingSlashCopyOfTheVersionFile: ZipFile.getEntry returns the entry named with a / after
// the name when the jar has no entry of the exact name, and reads its data, so a receipt or
// build.properties entry with a / after it, at the base or under META-INF/versions/, lists no
// distribution_version, counted in distribution_install_undecided. A directory entry of another
// name, as real jars have, changes nothing.
func TestTrailingSlashCopyOfTheVersionFile(t *testing.T) {
	// Go's zip writer writes no data for a name ending in /, so each such entry is written with
	// ~ in place of its last character and renamed in the archive's bytes.
	slashJar := func(entries ...string) string {
		var buffer bytes.Buffer
		archive := zip.NewWriter(&buffer)
		for index := 0; index+1 < len(entries); index += 2 {
			name := entries[index]
			if strings.HasSuffix(name, "/") && entries[index+1] != "" {
				name = strings.TrimSuffix(name, "/") + "~"
			}
			file, err := archive.Create(name)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := file.Write([]byte(entries[index+1])); err != nil {
				t.Fatal(err)
			}
		}
		if err := archive.Close(); err != nil {
			t.Fatal(err)
		}
		return strings.ReplaceAll(buffer.String(), "properties~", "properties/")
	}
	g := ".gradle/wrapper/dists/gradle-8.5-bin/"
	m := ".m2/wrapper/dists/apache-maven-3.9.6-bin/"
	layout := map[string]string{}
	for hash, jar := range map[string]string{
		"ddd444": slashJar(gradleReceiptEntry+"/", "baseVersion=8.4\nversionNumber=8.4\n"),
		"eee555": slashJar("META-INF/MANIFEST.MF", "Multi-Release: true\n",
			gradleReceiptEntry, "baseVersion=8.5\nversionNumber=8.5\n",
			"META-INF/versions/17/"+gradleReceiptEntry+"/", "baseVersion=8.6\nversionNumber=8.6\n"),
		"fff666": slashJar("org/gradle/", "", gradleReceiptEntry, "baseVersion=8.5\nversionNumber=8.5\n"),
	} {
		layout[g+hash+"/gradle-8.5-bin.zip.ok"] = ""
		layout[g+hash+"/gradle-8.5/lib/gradle-launcher-8.5.jar"] = ""
		layout[g+hash+"/gradle-8.5/lib/gradle-base-services-8.5.jar"] = jar
	}
	layout[m+"2b2b2b2b/apache-maven-3.9.6-bin.zip"] = "zip"
	layout[m+"2b2b2b2b/apache-maven-3.9.6/bin/mvn"] = "#!/bin/sh"
	layout[m+"2b2b2b2b/apache-maven-3.9.6/lib/maven-core-3.9.6.jar"] = slashJar("META-INF/MANIFEST.MF",
		"Multi-Release: true\n", mavenBuildEntry, "version=3.9.6\n",
		"META-INF/versions/17/"+mavenBuildEntry+"/", "version=3.8.1\n")
	got, found := homeRows(t, layout, "distribution_hash", "version", "distribution_version", "installed",
		"scan_complete")
	want := []string{"2b2b2b2b 3.9.6  1 0", "ddd444 8.5  1 0", "eee555 8.5  1 0", "fff666 8.5 8.5 1 1"}
	if strings.Join(got, "\n") != strings.Join(want, "\n") ||
		!strings.Contains(found, warnSentences[warnInstallUndecided]+" [count=2]") ||
		!strings.Contains(found, warnSentences[warnInstallUndecided]+" [count=1]") {
		t.Errorf("rows:\n%s\nwant:\n%s\nwarnings: %s", strings.Join(got, "\n"), strings.Join(want, "\n"), found)
	}
}

// TestJarJavaRefusesLeavesTheVersionUndecided: Java checks every entry of a jar's central
// directory when it opens the jar, so an entry beside the version file with the encryption flag
// set, a compression method other than stored or deflated, a name or comment that is not UTF-8,
// or an extra field Java 21 refuses lists no distribution_version, counted in
// distribution_install_undecided. An entry with a UTF-8 name and well-formed extra blocks, as real
// jars have, changes nothing.
func TestJarJavaRefusesLeavesTheVersionUndecided(t *testing.T) {
	// jarBeside returns a jar with the version file entry, content, and another entry, header.
	jarBeside := func(entry, content string, header zip.FileHeader) string {
		var buffer bytes.Buffer
		archive := zip.NewWriter(&buffer)
		archive.RegisterCompressor(99, func(out io.Writer) (io.WriteCloser, error) { return nopWriteCloser{out}, nil })
		for _, file := range []zip.FileHeader{{Name: entry, Method: zip.Deflate}, header} {
			writer, err := archive.CreateHeader(&file)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := writer.Write([]byte(content)); err != nil {
				t.Fatal(err)
			}
		}
		if err := archive.Close(); err != nil {
			t.Fatal(err)
		}
		return buffer.String()
	}
	zip64 := func(size int, first uint64) []byte {
		block := binary.LittleEndian.AppendUint16(binary.LittleEndian.AppendUint16(nil, 1), uint16(size))
		block = binary.LittleEndian.AppendUint64(block, first)
		return append(block, make([]byte, size-8)...)
	}
	g := ".gradle/wrapper/dists/gradle-8.5-bin/"
	m := ".m2/wrapper/dists/apache-maven-3.9.6-bin/"
	receipt := "baseVersion=8.5\nversionNumber=8.5\n"
	layout := map[string]string{}
	for hash, header := range map[string]zip.FileHeader{
		"aaa111": {Name: "other.bin", Method: 99},
		"bbb222": {Name: "other.bin", Method: zip.Store, Flags: 1},
		"ccc333": {Name: "other\xff.bin", Method: zip.Store},
		"ddd444": {Name: "other.bin", Method: zip.Store, Comment: "\xff"},
		"eee555": {Name: "other.bin", Method: zip.Store, Extra: zip64(12, 0)},
		"fff666": {Name: "other.bin", Method: zip.Store, Extra: zip64(8, 1<<63)},
		"ggg777": {Name: "other.bin", Method: zip.Store, Extra: []byte{0x99, 0x99, 0x10, 0x00, 0x00}},
		"hhh888": {Name: "caf\u00e9.bin", Method: zip.Store,
			Extra: append([]byte{0xfe, 0xca, 0x00, 0x00}, zip64(8, 5)...)},
	} {
		layout[g+hash+"/gradle-8.5-bin.zip.ok"] = ""
		layout[g+hash+"/gradle-8.5/lib/gradle-launcher-8.5.jar"] = ""
		layout[g+hash+"/gradle-8.5/lib/gradle-base-services-8.5.jar"] = jarBeside(gradleReceiptEntry, receipt, header)
	}
	layout[m+"2b2b2b2b/apache-maven-3.9.6-bin.zip"] = "zip"
	layout[m+"2b2b2b2b/apache-maven-3.9.6/bin/mvn"] = "#!/bin/sh"
	layout[m+"2b2b2b2b/apache-maven-3.9.6/lib/maven-core-3.9.6.jar"] = jarBeside(mavenBuildEntry, "version=3.9.6\n",
		zip.FileHeader{Name: "other.bin", Method: 99})
	got, found := homeRows(t, layout, "distribution_hash", "version", "distribution_version", "installed",
		"scan_complete")
	want := []string{"2b2b2b2b 3.9.6  1 0", "aaa111 8.5  1 0", "bbb222 8.5  1 0", "ccc333 8.5  1 0",
		"ddd444 8.5  1 0", "eee555 8.5  1 0", "fff666 8.5  1 0", "ggg777 8.5  1 0", "hhh888 8.5 8.5 1 1"}
	if strings.Join(got, "\n") != strings.Join(want, "\n") ||
		!strings.Contains(found, warnSentences[warnInstallUndecided]+" [count=7]") ||
		!strings.Contains(found, warnSentences[warnInstallUndecided]+" [count=1]") {
		t.Errorf("rows:\n%s\nwant:\n%s\nwarnings: %s", strings.Join(got, "\n"), strings.Join(want, "\n"), found)
	}
}

// nopWriteCloser writes its entry's bytes as they are, for a compression method Java does not
// read.
type nopWriteCloser struct{ io.Writer }

func (nopWriteCloser) Close() error { return nil }

// TestGradleReceiptResultIgnoresJarOrder: an unreadable earlier candidate does not hide a later
// receipt, so a later receipt that disagrees with its jar's name, or one that states another
// version than the directory's name, counts in distribution_version_differs and empties version,
// whichever jar comes first.
func TestGradleReceiptResultIgnoresJarOrder(t *testing.T) {
	g := ".gradle/wrapper/dists/gradle-8.5-bin/"
	layout := map[string]string{}
	for hash, jars := range map[string][2]string{
		"aaa111": {"not a zip", "baseVersion=8.4\nversionNumber=8.5\n"},
		"bbb222": {"baseVersion=8.5\nversionNumber=8.5-rc-1\n", "not a zip"},
	} {
		dir := g + hash + "/gradle-8.5/lib/"
		layout[g+hash+"/gradle-8.5-bin.zip.ok"] = ""
		layout[dir+"gradle-launcher-8.5.jar"] = ""
		for i, name := range []string{"gradle-base-services-8.5.jar", "gradle-core-8.5.jar"} {
			if jars[i] == "not a zip" {
				layout[dir+name] = jars[i]
			} else {
				layout[dir+name] = jarWith(t, gradleReceiptEntry, jars[i])
			}
		}
	}
	// An earlier receipt that states another full version than the names, with a later jar that
	// is not a zip, empties version as well.
	rc := ".gradle/wrapper/dists/gradle-8.6-rc-2-bin/ccc333/"
	layout[rc+"gradle-8.6-rc-2-bin.zip.ok"] = ""
	layout[rc+"gradle-8.6-rc-2/lib/gradle-launcher-8.6.jar"] = ""
	layout[rc+"gradle-8.6-rc-2/lib/gradle-base-services-8.6.jar"] = jarWith(t, gradleReceiptEntry,
		"baseVersion=8.6\nversionNumber=8.6-rc-1\n")
	layout[rc+"gradle-8.6-rc-2/lib/gradle-version-info-8.6.jar"] = "not a zip"
	got, found := homeRows(t, layout, "distribution_hash", "version", "distribution_version", "installed",
		"scan_complete")
	if strings.Join(got, ",") != "aaa111   1 0,bbb222   1 0,ccc333   1 0" ||
		!strings.Contains(found, warnSentences[warnVersionDiffers]+" [count=3]") ||
		!strings.Contains(found, warnSentences[warnInstallUndecided]+" [count=3]") {
		t.Errorf("rows = %v, warnings = %s", got, found)
	}
}

// TestGradleUnreadContent: a lib that is a symbolic link is counted once, and a URL directory whose
// listing refused a link and has no marker or lock is undecided, since its files were not read
// and its marker can be in another zipStorePath.
func TestGradleUnreadContent(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("creating a symbolic link needs a privilege the test account may not have")
	}
	home := filepath.Join(t.TempDir(), "alice")
	g := filepath.Join(home, ".gradle", "wrapper", "dists", "gradle-8.5-bin")
	homeLayout(t, home, map[string]string{
		".gradle/wrapper/dists/gradle-8.5-bin/aaa111/gradle-8.5-bin.zip.ok": "",
		".gradle/wrapper/dists/gradle-8.5-bin/aaa111/gradle-8.5":            "/",
		".gradle/wrapper/dists/gradle-8.5-bin/bbb222/gradle-8.5":            "/",
		"real-lib": "/",
	})
	for link, target := range map[string]string{"aaa111/gradle-8.5/lib": "real-lib", "bbb222/extra": "real-lib"} {
		if err := os.Symlink(filepath.Join(home, target), filepath.Join(g, filepath.FromSlash(link))); err != nil {
			t.Fatal(err)
		}
	}
	got, found := homeRowsIn(t, home, "distribution_hash", "installed", "scan_complete")
	if strings.Join(got, ",") != "aaa111  0,bbb222  0" ||
		!strings.Contains(found, warnSentences[warnInstallUndecided]+" [count=2]") {
		t.Errorf("rows = %v, warnings = %s", got, found)
	}
}

// TestALibThatIsAFile: Gradle finds no launcher in a lib that is a regular file, so the
// distribution is installed 0 and its row complete.
func TestALibThatIsAFile(t *testing.T) {
	got, found := homeRows(t, map[string]string{
		".gradle/wrapper/dists/gradle-8.5-bin/aaa111/gradle-8.5-bin.zip.ok": "",
		".gradle/wrapper/dists/gradle-8.5-bin/aaa111/gradle-8.5/lib":        "a file",
	}, "distribution_hash", "installed", "scan_complete")
	if strings.Join(got, ",") != "aaa111 0 1" || found != "" {
		t.Errorf("rows = %v, warnings = %s", got, found)
	}
}

// TestADistributionStoredElsewhereIsDescriptive: a URL directory on a network filesystem is
// reported and not read, and the rows that were read stay complete.
func TestADistributionStoredElsewhereIsDescriptive(t *testing.T) {
	home := filepath.Join(t.TempDir(), "alice")
	g := ".gradle/wrapper/dists/gradle-8.5-bin/"
	layout := map[string]string{g + "aaa111/gradle-8.5-bin.zip.part": "", g + "bbb222/gradle-8.5-bin.zip.part": ""}
	homeLayout(t, home, layout)
	saved := seams
	t.Cleanup(func() { seams = saved })
	seams = projectscan.DefaultSeams()
	remote := filepath.Join(filepath.FromSlash(g), "bbb222")
	seams.ProbeProject = func(base, rel string) error {
		if rel == remote {
			return fsscan.ErrNetworkFilesystem
		}
		return saved.ProbeProject(base, rel)
	}
	got, found := homeRowsIn(t, home, "distribution_hash", "installed", "scan_complete")
	if strings.Join(got, ",") != "aaa111 0 1" || !strings.Contains(found, warnSentences[warnDistsElsewhere]) {
		t.Errorf("rows = %v, warnings = %s", got, found)
	}
}

// TestScriptLayoutNameFromAQuery: the only-script mvnw names its directory from the text past the
// URL's last /, so for https://h/a.zip?token=/private123-bin.zip it creates private123. A name
// outside the official rule is not reported and is counted in values_dropped, in the jar's layout
// too, as the script can move a directory with those files into place, and when the script's
// command is gone. A root is installed NULL, as only-mvnw reuses it and the jar fails
// on it.
func TestScriptLayoutNameFromAQuery(t *testing.T) {
	got, found := homeRows(t, map[string]string{
		".m2/wrapper/dists/private123/d860c766/bin/mvn":         "#!/bin/sh",
		".m2/wrapper/dists/private123/d860c766/lib":             "/",
		".m2/wrapper/dists/private456/aabbccdd/bin/other":       "#!/bin/sh",
		".m2/wrapper/dists/private456/aabbccdd/lib":             "/",
		".m2/wrapper/dists/corp-maven/1b1b1b1b/corp-maven.zip":  "zip",
		".m2/wrapper/dists/corp-maven/1b1b1b1b/corp-maven/lib":  "/",
		".m2/wrapper/dists/apache-maven-3.9.6/1a1a1a1a/bin/mvn": "#!/bin/sh",
		".m2/wrapper/dists/apache-maven-3.9.6/1a1a1a1a/lib":     "/",
	}, "distribution_name", "distribution_hash", "installed", "scan_complete")
	if strings.Join(got, ",") != " 1b1b1b1b 1 0, aabbccdd  0, d860c766  0,apache-maven-3.9.6 1a1a1a1a  0" ||
		!strings.Contains(found, warnSentences[warnValuesDropped]+" [count=3]") ||
		strings.Contains(found, "private123") || strings.Contains(found, "private456") {
		t.Errorf("rows = %v, warnings = %s", got, found)
	}
}

// TestGradleMarkerNamesTheArchive: Gradle opens `<file>.ok` for the URL's file name, which the
// lock `<file>.lck` names, so a marker for another file name does not prove installation, and a
// name the directory's name cannot be derived from never does.
func TestGradleMarkerNamesTheArchive(t *testing.T) {
	layout := map[string]string{}
	for hash, files := range map[string][]string{
		"aaa111": {"gradle-8.5-bin.zip.lck", "gradle-8.5-bin.ok"},
		"bbb222": {"gradle-8.5-bin.zip.lck", "gradle-8.5-bin.rar.ok"},
		"ccc333": {"gradle-8.5-bin.zip.lck", "gradle-8.5-bin.zip.ok"},
		// Without a lock, any file name the directory's name derives from counts.
		"ddd444": {"gradle-8.5-bin.rar.ok"},
		// The lock Gradle opens is named with a lowercase .lck, so on a case-sensitive
		// filesystem another case is not a lock.
		"eee555": {"gradle-8.5-bin.rar.LCK", "gradle-8.5-bin.zip.ok"},
		// Each lock names a URL that used the directory, so a marker for one and not the other
		// leaves installed undecided, and markers for both install it.
		"fff666": {"gradle-8.5-bin.zip.lck", "gradle-8.5-bin.rar.lck", "gradle-8.5-bin.rar.ok"},
		"ggg777": {"gradle-8.5-bin.zip.lck", "gradle-8.5-bin.rar.lck", "gradle-8.5-bin.rar.ok", "gradle-8.5-bin.zip.ok"},
	} {
		dir := ".gradle/wrapper/dists/gradle-8.5-bin/" + hash + "/"
		for _, file := range files {
			layout[dir+file] = ""
		}
		maps.Copy(layout, gradleLib(t, dir+"gradle-8.5", "8.5", "8.5"))
	}
	// The jar names the directory by removing the archive's extension, from its last dot, so the
	// archive for apache-maven-3.9.6-bin has an extension, and a file of that exact name, which
	// would be named apache-maven-3.9, is not it. With no file of the jar's, its archive can be
	// in another zipStorePath, so installed is NULL.
	layout[".m2/wrapper/dists/apache-maven-3.9.6-bin/1a1a1a1a/apache-maven-3.9.6-bin"] = "no extension"
	layout[".m2/wrapper/dists/apache-maven-3.9.6-bin/1a1a1a1a/apache-maven-3.9.6"] = "/"
	home := filepath.Join(t.TempDir(), "alice")
	homeLayout(t, home, layout)
	upperLock := "1"
	if _, err := os.Stat(filepath.Join(home, ".gradle/wrapper/dists/gradle-8.5-bin/eee555/gradle-8.5-bin.rar.lck")); err == nil {
		upperLock = "0"
	}
	got, _ := homeRowsIn(t, home, "distribution_hash", "installed")
	if strings.Join(got, ",") != "1a1a1a1a ,aaa111 0,bbb222 0,ccc333 1,ddd444 1,eee555 "+upperLock+",fff666 ,ggg777 1" {
		t.Errorf("rows = %v", got)
	}
}

// caseInsensitive reports whether the filesystem under dir matches names in any case.
func caseInsensitive(t *testing.T, dir string) bool {
	testutil.WriteFile(t, filepath.Join(dir, "probe"), "")
	_, err := os.Stat(filepath.Join(dir, "PROBE"))
	return err == nil
}

// TestCaseOfMarkerAndCommand: the marker is opened by the path Java opens, so a filesystem that
// matches names in any case decides, as it does for Gradle. On a case-sensitive one there is then
// no marker and no lock, so the marker can be in another zipStorePath and installed is NULL.
// only-mvnw reuses a directory whatever its bin holds and the jar fails on one with BIN beside
// lib, so BIN/MVN is installed NULL on either filesystem.
func TestCaseOfMarkerAndCommand(t *testing.T) {
	home := filepath.Join(t.TempDir(), "alice")
	layout := map[string]string{
		".gradle/wrapper/dists/gradle-8.5-bin/aaa111/gradle-8.5-bin.zip.OK": "",
		".m2/wrapper/dists/apache-maven-3.9.6/1a1a1a1a/BIN/MVN":             "#!/bin/sh",
		".m2/wrapper/dists/apache-maven-3.9.6/1a1a1a1a/lib":                 "/",
	}
	maps.Copy(layout, gradleLib(t, ".gradle/wrapper/dists/gradle-8.5-bin/aaa111/gradle-8.5", "8.5", "8.5"))
	homeLayout(t, home, layout)
	want := ""
	if caseInsensitive(t, home) {
		want = "1"
	}
	got, _ := homeRowsIn(t, home, "distribution_hash", "installed")
	if strings.Join(got, ",") != "1a1a1a1a ,aaa111 "+want {
		t.Errorf("rows = %v, want installed %s", got, want)
	}
}

// TestMvndLayouts: only-mvnw reuses a directory with bin whatever command it holds and the jar
// fails on a root, so bin/mvn under a maven-mvnd- name is installed NULL, a custom maven-mvnd-
// name is mvnd with no version, and a jar layout whose one directory is named mvn is read as
// Maven.
func TestMvndLayouts(t *testing.T) {
	m := ".m2/wrapper/dists/"
	got, _ := homeRows(t, withMavenClassPath(t, map[string]string{
		m + "maven-mvnd-1.0.2-linux-amd64/394eba24/bin/mvn":              "#!/bin/sh",
		m + "maven-mvnd-1.0.2-linux-amd64/394eba24/lib":                  "/",
		m + "maven-mvnd-corp-linux-amd64/1a0b0c0d/bin/mvnd.sh":           "#!/bin/sh",
		m + "maven-mvnd-corp-linux-amd64/1a0b0c0d/mvn/bin":               "/",
		m + "apache-maven-3.9.6-bin/1b1b1b1b/apache-maven-3.9.6-bin.zip": "zip",
		m + "apache-maven-3.9.6-bin/1b1b1b1b/mvn/lib/maven-core-3.9.6.jar": jarWith(t, mavenBuildEntry,
			"version=3.9.6\n"),
		m + "apache-maven-3.9.6-bin/1b1b1b1b/mvn/bin/m2.conf": stockM2Conf,
	}), "distribution_hash", "tool", "version", "distribution_version", "installed")
	want := []string{"1a0b0c0d mvnd   ", "1b1b1b1b maven 3.9.6 3.9.6 1", "394eba24 mvnd 1.0.2  "}
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Errorf("rows:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
}

// TestMvndNameWithMavenFiles: the jar runs Maven's launcher whatever the name, so a maven-mvnd-
// directory whose files are Maven's, a maven-core jar or an apache-maven- top directory whatever
// version it states, states two tools and lists no tool or version, whether the jar or a script
// laid it out. An mvnd distribution, whose Maven is in mvn, stays mvnd.
func TestMvndNameWithMavenFiles(t *testing.T) {
	m := ".m2/wrapper/dists/"
	core := func(version string) string { return jarWith(t, mavenBuildEntry, "version="+version+"\n") }
	got, warns := homeRows(t, map[string]string{
		m + "maven-mvnd-corp/1c1c1c1c/maven-mvnd-corp.zip":                         "zip",
		m + "maven-mvnd-corp/1c1c1c1c/apache-maven-3.9.6/lib/maven-core-3.9.6.jar": core("3.9.6"),
		m + "maven-mvnd-1.0.2-bin/2d2d2d2d/maven-mvnd-1.0.2-bin.zip":               "zip",
		m + "maven-mvnd-1.0.2-bin/2d2d2d2d/maven-corp/lib/maven-core-3.9.6.jar":    core("3.9.6"),
		m + "maven-mvnd-1.0.2-bin/3e3e3e3e/maven-mvnd-1.0.2-bin.zip":               "zip",
		m + "maven-mvnd-1.0.2-bin/3e3e3e3e/maven-mvnd-1.0.2-darwin-aarch64/mvn/lib/maven-core-3.9.9.jar": core(
			"3.9.9"),
		m + "maven-mvnd-1.0.2-bin/1a1a1a1a/maven-mvnd-1.0.2-bin.zip": "zip",
		m + "maven-mvnd-1.0.2-bin/1a1a1a1a/apache-maven-corp/README": "text",
		m + "maven-mvnd-1.0.2-bin/4f4f4f4f/bin/mvn":                  "#!/bin/sh",
		m + "maven-mvnd-1.0.2-bin/4f4f4f4f/lib/maven-core-3.9.6.jar": core("3.9.6"),
	}, "distribution_hash", "tool", "version", "distribution_type", "distribution_version", "installed",
		"scan_complete")
	want := []string{
		"1a1a1a1a     1 0",
		"1c1c1c1c     1 0",
		"2d2d2d2d     1 0",
		"3e3e3e3e mvnd 1.0.2 bin  1 1",
		"4f4f4f4f      0",
	}
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Errorf("rows:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
	if !strings.Contains(warns, warnSentences[warnVersionDiffers]+" [count=4]") {
		t.Errorf("warnings = %q, want distribution_version_differs counting four distributions", warns)
	}
}

// TestMvndNameWithMavenFilesUndecided: a maven-mvnd- directory with Maven's files, one of which
// cannot be read, such as a second maven-core jar, states two tools and leaves the version
// undecided, so it counts in both warnings.
func TestMvndNameWithMavenFilesUndecided(t *testing.T) {
	m := ".m2/wrapper/dists/"
	core := func(version string) string { return jarWith(t, mavenBuildEntry, "version="+version+"\n") }
	got, warns := homeRows(t, map[string]string{
		m + "maven-mvnd-1.0.2-bin/2b2b2b2b/maven-mvnd-1.0.2-bin.zip":            "zip",
		m + "maven-mvnd-1.0.2-bin/2b2b2b2b/maven-corp/lib/maven-core-3.9.6.jar": core("3.9.6"),
		m + "maven-mvnd-1.0.2-bin/2b2b2b2b/maven-corp/lib/maven-core-3.9.7.jar": core("3.9.7"),
	}, "distribution_hash", "tool", "version", "distribution_version", "scan_complete")
	if want := "2b2b2b2b    0"; strings.Join(got, "\n") != want {
		t.Errorf("rows = %q, want %q", strings.Join(got, "\n"), want)
	}
	for _, code := range []warnCode{warnVersionDiffers, warnInstallUndecided} {
		if !strings.Contains(warns, warnSentences[code]+" [count=1]") {
			t.Errorf("warnings = %q, want %s counting one distribution", warns, code)
		}
	}
}

// TestMavenCoreJarWithALineFeed: Maven loads every lib/*.jar, so a maven-core jar whose name has
// a line feed is a second core beside maven-core-3.9.6.jar, which leaves the version unreported,
// and alone its name states no version, which differs from its build.properties.
func TestMavenCoreJarWithALineFeed(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Windows refuses a line feed in a file name")
	}
	m := ".m2/wrapper/dists/apache-maven-3.9.6-bin/"
	core := func(version string) string { return jarWith(t, mavenBuildEntry, "version="+version+"\n") }
	got, warns := homeRows(t, map[string]string{
		m + "1a2b3c4d/apache-maven-3.9.6-bin.zip":                    "zip",
		m + "1a2b3c4d/apache-maven-3.9.6/lib/maven-core-3.9.6.jar":   core("3.9.6"),
		m + "1a2b3c4d/apache-maven-3.9.6/lib/maven-core-3.9.7\n.jar": core("3.9.7"),
		m + "2b3c4d5e/apache-maven-3.9.6-bin.zip":                    "zip",
		m + "2b3c4d5e/apache-maven-3.9.6/lib/maven-core-3.9.6\n.jar": core("3.9.6"),
	}, "distribution_hash", "distribution_version", "installed", "scan_complete")
	if want := "1a2b3c4d  1 0\n2b3c4d5e  1 0"; strings.Join(got, "\n") != want {
		t.Errorf("rows = %q, want %q", strings.Join(got, "\n"), want)
	}
	for _, code := range []warnCode{warnInstallUndecided, warnVersionDiffers} {
		if !strings.Contains(warns, warnSentences[code]+" [count=1]") {
			t.Errorf("warnings = %q, want %s counting one distribution", warns, code)
		}
	}
}

// TestMavenClassPathCopies: Maven reads the first build.properties on its class path, the
// launcher jar in boot, which the realm's parent class loader has, then conf/logging and every
// lib/ext/redisson, lib/ext/hazelcast, lib/ext and lib *.jar, so a copy anywhere but the
// maven-core jar, an entry there that cannot be read, or more jars than the read cap leaves the
// version unreported. A boot entry is any name that starts with plexus-classworlds- in any case,
// as mvn.cmd takes any such file, U+017F for s included. A stock distribution, with the stock bin/m2.conf, other jars in lib
// and boot and only README.txt files, simplelogger.properties and plexus-classworlds.license beside them, and a
// .JAR name in lib, which Maven does not load, keep it, and so does a manifest without
// Class-Path. A jar whose manifest has Class-Path, in any case, or that has META-INF/INDEX.LIST
// may add a jar with a copy, so it leaves the version unreported as well. So does such a maven-core
// jar, as Java skips a jar whose Class-Path manifest is malformed, which leaves Maven without
// maven-core, while a maven-core manifest without Class-Path keeps the version. Java 21 also skips
// a jar whose manifest has Multi-Release: true and a malformed main section, so such a manifest in
// maven-core, the launcher or another lib jar leaves the version unreported, while a well-formed
// one keeps it.
func TestMavenClassPathCopies(t *testing.T) {
	m := ".m2/wrapper/dists/apache-maven-3.9.6-bin/"
	copyJar := jarWith(t, mavenBuildEntry, "version=3.9.7\n")
	jarOf := func(entries ...string) string {
		var buffer bytes.Buffer
		archive := zip.NewWriter(&buffer)
		for index := 0; index+1 < len(entries); index += 2 {
			file, err := archive.Create(entries[index])
			if err != nil {
				t.Fatal(err)
			}
			if _, err := file.Write([]byte(entries[index+1])); err != nil {
				t.Fatal(err)
			}
		}
		if err := archive.Close(); err != nil {
			t.Fatal(err)
		}
		return buffer.String()
	}
	layout := map[string]string{}
	stock := func(hash string) string {
		home := m + hash + "/apache-maven-3.9.6/"
		layout[m+hash+"/apache-maven-3.9.6-bin.zip"] = "zip"
		layout[home+"lib/maven-core-3.9.6.jar"] = jarWith(t, mavenBuildEntry, "version=3.9.6\n")
		layout[home+"lib/maven-embedder-3.9.6.jar"] = jarWith(t, "org/apache/maven/cli/MavenCli.class", "class")
		layout[home+"lib/guava-33.2.1-jre.jar"] = jarOf("META-INF/MANIFEST.MF",
			"Manifest-Version: 1.0\r\nBundle-SymbolicName: com.google.guava\r\n",
			"com/google/common/base/Strings.class", "class")
		layout[home+"lib/jansi-native/README.txt"] = "native"
		layout[home+"conf/logging/simplelogger.properties"] = "org.slf4j.simpleLogger.defaultLogLevel=info\n"
		layout[home+"boot/plexus-classworlds-2.9.0.jar"] = jarWith(t, "org/codehaus/plexus/classworlds/launcher/Launcher.class", "class")
		layout[home+"boot/plexus-classworlds.license"] = "license"
		layout[home+"bin/m2.conf"] = stockM2Conf
		for _, dir := range []string{"lib/ext/", "lib/ext/redisson/", "lib/ext/hazelcast/"} {
			layout[home+dir+"README.txt"] = "readme"
		}
		return home
	}
	stock("1a1a1a1a")
	layout[stock("2b2b2b2b")+"conf/logging/org/apache/maven/messages/build.properties"] = "version=3.9.7\n"
	layout[stock("3c3c3c3c")+"lib/ext/corp.jar"] = copyJar
	layout[stock("4d4d4d4d")+"lib/ext/redisson/corp.jar"] = copyJar
	layout[stock("5e5e5e5e")+"lib/maven-core-.jar"] = copyJar
	layout[stock("6f6f6f6f")+"lib/corp.jar"] = copyJar
	layout[stock("7a7a7a7a")+"lib/ext/hazelcast/corp.jar"] = "not a zip"
	delete(layout, stock("8b8b8b8b")+"conf/logging/simplelogger.properties")
	layout[m+"8b8b8b8b/apache-maven-3.9.6/conf/logging"] = copyJar
	layout[stock("9c9c9c9c")+"lib/corp.JAR"] = copyJar
	layout[stock("adadadad")+"boot/plexus-classworlds-2.9.0.jar"] = copyJar
	layout[stock("bebebebe")+"boot/PLEXUS-CLASSWORLDS-2.8.0.jar.bak"] = "not a zip"
	layout[stock("cfcfcfcf")+"boot/plexu\u017f-classworlds-2.8.0.jar"] = copyJar
	layout[stock("d0d0d0d0")+"lib/corp.jar"] = jarOf("META-INF/MANIFEST.MF",
		"Manifest-Version: 1.0\r\nclass-path: corp/build.jar\r\n")
	layout[stock("e1e1e1e1")+"lib/ext/corp.jar"] = jarOf("META-INF/INDEX.LIST", "JarIndex-Version: 1.0\r\n")
	layout[stock("f2f2f2f2")+"boot/plexus-classworlds-2.9.0.jar"] = jarOf("meta-inf/Manifest.MF",
		"Manifest-Version: 1.0\r\nCLASS-PATH: ../lib/corp/build.jar\r\n")
	layout[stock("f3f3f3f3")+"lib/maven-core-3.9.6.jar"] = jarOf(mavenBuildEntry, "version=3.9.6\n",
		"META-INF/MANIFEST.MF", "Manifest-Version: 1.0\r\nClass-Path: extra.jar\r\nBrokenHeader\r\n")
	layout[stock("f4f4f4f4")+"lib/maven-core-3.9.6.jar"] = jarOf(mavenBuildEntry, "version=3.9.6\n",
		"META-INF/INDEX.LIST", "JarIndex-Version: 1.0\r\n")
	layout[stock("f5f5f5f5")+"lib/maven-core-3.9.6.jar"] = jarOf(mavenBuildEntry, "version=3.9.6\n",
		"META-INF/MANIFEST.MF", "Manifest-Version: 1.0\r\nImplementation-Version: 3.9.6\r\n")
	layout[stock("f6f6f6f6")+"lib/maven-core-3.9.6.jar"] = jarOf(mavenBuildEntry, "version=3.9.6\n",
		"META-INF/MANIFEST.MF", "Manifest-Version: 1.0\r\nMulti-Release: true\r\nBrokenHeader\r\n")
	layout[stock("f7f7f7f7")+"boot/plexus-classworlds-2.9.0.jar"] = jarOf("META-INF/MANIFEST.MF",
		"Manifest-Version: 1.0\r\nMULTI-RELEASE: TRUE\r\nMain Class: x\r\n")
	layout[stock("f8f8f8f8")+"lib/corp.jar"] = jarOf("META-INF/MANIFEST.MF", " misplaced\r\nMulti-Release: true\r\n")
	layout[stock("f9f9f9f9")+"lib/maven-core-3.9.6.jar"] = jarOf(mavenBuildEntry, "version=3.9.6\n",
		"META-INF/MANIFEST.MF", "Manifest-Version: 1.0\r\nMulti-Release: true\r\nCreated-By: Maven\r\n\r\n")
	got, warns := homeRows(t, layout, "distribution_hash", "distribution_version", "scan_complete")
	want := []string{"1a1a1a1a 3.9.6 1", "2b2b2b2b  0", "3c3c3c3c  0", "4d4d4d4d  0", "5e5e5e5e  0", "6f6f6f6f  0",
		"7a7a7a7a  0", "8b8b8b8b  0", "9c9c9c9c 3.9.6 1", "adadadad  0", "bebebebe  0", "cfcfcfcf  0",
		"d0d0d0d0  0", "e1e1e1e1  0", "f2f2f2f2  0", "f3f3f3f3  0", "f4f4f4f4  0", "f5f5f5f5 3.9.6 1",
		"f6f6f6f6  0", "f7f7f7f7  0", "f8f8f8f8  0", "f9f9f9f9 3.9.6 1"}
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Errorf("rows:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
	if !strings.Contains(warns, warnSentences[warnInstallUndecided]+" [count=18]") {
		t.Errorf("warnings = %q, want distribution_install_undecided counting eighteen distributions", warns)
	}
	// The stock distribution's jars past the read cap leave its version unreported.
	saved := maxClassPathBytes
	maxClassPathBytes = int64(len(layout[m+"1a1a1a1a/apache-maven-3.9.6/lib/guava-33.2.1-jre.jar"]))
	t.Cleanup(func() { maxClassPathBytes = saved })
	stockOnly := map[string]string{}
	for path, content := range layout {
		if strings.HasPrefix(path, m+"1a1a1a1a/") {
			stockOnly[path] = content
		}
	}
	if got, _ := homeRows(t, stockOnly, "distribution_hash", "distribution_version", "scan_complete"); strings.Join(got, "\n") != "1a1a1a1a  0" {
		t.Errorf("past the read cap: rows = %q, want the version unreported", strings.Join(got, "\n"))
	}
}

// TestMavenClassPathDirectories: with no boot directory, or no launcher jar in it, mvn passes its
// unexpanded glob as the class path, mvn.cmd keeps CLASSWORLDS_JAR from the environment and the
// wrapper jar throws, and with no conf/logging or no lib, ConfigurationParser throws, so the
// version is unreported, as it is when conf is a file. m2.conf loads the lib/ext directories
// optionally, so with none of them, or only lib/ext, the version is reported.
func TestMavenClassPathDirectories(t *testing.T) {
	m := ".m2/wrapper/dists/apache-maven-3.9.6-bin/"
	layout := map[string]string{}
	stock := func(hash string, coreJar bool) string {
		home := m + hash + "/apache-maven-3.9.6/"
		layout[m+hash+"/apache-maven-3.9.6-bin.zip"] = "zip"
		if coreJar {
			layout[home+"lib/maven-core-3.9.6.jar"] = jarWith(t, mavenBuildEntry, "version=3.9.6\n")
		}
		layout[home+"conf/logging/simplelogger.properties"] = "org.slf4j.simpleLogger.defaultLogLevel=info\n"
		layout[home+"boot/plexus-classworlds-2.9.0.jar"] = jarWith(t,
			"org/codehaus/plexus/classworlds/launcher/Launcher.class", "class")
		layout[home+"boot/plexus-classworlds.license"] = "license"
		layout[home+"bin/m2.conf"] = stockM2Conf
		for _, dir := range []string{"lib/ext/", "lib/ext/redisson/", "lib/ext/hazelcast/"} {
			layout[home+dir+"README.txt"] = "readme"
		}
		return home
	}
	stock("1a1a1a1a", true)
	home := stock("2b2b2b2b", true)
	delete(layout, home+"boot/plexus-classworlds-2.9.0.jar")
	delete(layout, home+"boot/plexus-classworlds.license")
	delete(layout, stock("3c3c3c3c", true)+"boot/plexus-classworlds-2.9.0.jar")
	delete(layout, stock("4d4d4d4d", true)+"conf/logging/simplelogger.properties")
	home = stock("5e5e5e5e", true)
	delete(layout, home+"conf/logging/simplelogger.properties")
	layout[home+"conf"] = "not a directory"
	home = stock("6f6f6f6f", true)
	for _, dir := range []string{"lib/ext/", "lib/ext/redisson/", "lib/ext/hazelcast/"} {
		delete(layout, home+dir+"README.txt")
	}
	home = stock("7a7a7a7a", true)
	for _, dir := range []string{"lib/ext/redisson/", "lib/ext/hazelcast/"} {
		delete(layout, home+dir+"README.txt")
	}
	home = stock("8b8b8b8b", false)
	for _, dir := range []string{"lib/ext/", "lib/ext/redisson/", "lib/ext/hazelcast/"} {
		delete(layout, home+dir+"README.txt")
	}
	got, warns := homeRows(t, layout, "distribution_hash", "version", "distribution_version", "scan_complete")
	want := []string{"1a1a1a1a 3.9.6 3.9.6 1", "2b2b2b2b 3.9.6  0", "3c3c3c3c 3.9.6  0", "4d4d4d4d 3.9.6  0",
		"5e5e5e5e 3.9.6  0", "6f6f6f6f 3.9.6 3.9.6 1", "7a7a7a7a 3.9.6 3.9.6 1", "8b8b8b8b 3.9.6  0"}
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Errorf("rows:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
	if !strings.Contains(warns, warnSentences[warnInstallUndecided]+" [count=5]") {
		t.Errorf("warnings = %q, want distribution_install_undecided counting five distributions", warns)
	}
}

// TestMavenConf: every Maven runner reads bin/m2.conf, which states the class path, so the version
// is reported only when the file has the stock 3.9 lines as ConfigurationParser reads them,
// whatever its line ends, blank and comment lines, and spaces and tabs around a line. Another
// directory on the class path, such as ${maven.conf}/alternate or ${maven.home}/extra/*.jar, the
// 3.8 configuration, the Maven 4 one, which loads ${user.home}/.m2/ext/*.jar, a file over 64 KiB,
// one that is not a regular file, and no file leave the version unreported.
func TestMavenConf(t *testing.T) {
	m := ".m2/wrapper/dists/"
	copyJar := jarWith(t, mavenBuildEntry, "version=3.9.7\n")
	launcher := jarWith(t, "org/codehaus/plexus/classworlds/launcher/Launcher.class", "class")
	layout := map[string]string{".m2/ext/override.jar": copyJar}
	dist := func(version, hash, conf string) string {
		root := m + "apache-maven-" + version + "-bin/" + hash + "/"
		home := root + "apache-maven-" + version + "/"
		layout[root+"apache-maven-"+version+"-bin.zip"] = "zip"
		layout[home+"lib/maven-core-"+version+".jar"] = jarWith(t, mavenBuildEntry, "version="+version+"\n")
		layout[home+"conf/logging/simplelogger.properties"] = "org.slf4j.simpleLogger.defaultLogLevel=info\n"
		layout[home+"boot/plexus-classworlds-2.9.0.jar"] = launcher
		if conf != "" {
			layout[home+"bin/m2.conf"] = conf
		}
		return home
	}
	libLine := "load       ${maven.home}/lib/*.jar"
	dist("3.9.6", "1a1a1a1a", stockM2Conf)
	dist("3.9.6", "2b2b2b2b", "# a comment\n\n"+strings.ReplaceAll(strings.ReplaceAll(stockM2Conf, "\r\n", " \t\r"),
		"[plexus.core]", "\t[plexus.core]"))
	layout[dist("3.9.6", "3c3c3c3c", strings.Replace(stockM2Conf, "${maven.conf}/logging", "${maven.conf}/alternate", 1))+
		"conf/alternate/org/apache/maven/messages/build.properties"] = "version=3.9.7\n"
	layout[dist("3.9.6", "4d4d4d4d", strings.Replace(stockM2Conf, libLine,
		"load       ${maven.home}/extra/*.jar\r\n"+libLine, 1))+"extra/override.jar"] = copyJar
	dist("3.9.6", "5e5e5e5e", "")
	dist("3.9.6", "6f6f6f6f", strings.NewReplacer("optionally ${maven.home}/lib/ext/redisson/*.jar\r\n", "",
		"optionally ${maven.home}/lib/ext/hazelcast/*.jar\r\n", "").Replace(stockM2Conf))
	dist("3.9.6", "7a7a7a7a", stockM2Conf+"#"+strings.Repeat("x", maxReceiptBytes)+"\r\n")
	layout[dist("3.9.6", "8b8b8b8b", "")+"bin/m2.conf"] = "/"
	dist("4.0.0-rc-7", "9c9c9c9c", strings.NewReplacer(
		"org.apache.maven.cli.MavenCli", "org.apache.maven.cling.MavenCling",
		"${maven.home}/conf\r\n", "${maven.home}/conf\r\nset maven.installation.conf default ${maven.conf}\r\n",
		"optionally ${maven.home}/lib/ext/*.jar\r\n",
		"optionally ${user.home}/.m2/ext/*.jar\r\noptionally ${maven.home}/lib/ext/*.jar\r\n",
		libLine, "load       ${maven.home}/lib/maven-*.jar\r\n"+libLine).Replace(stockM2Conf))
	got, warns := homeRows(t, layout, "distribution_hash", "distribution_version", "scan_complete")
	want := []string{"1a1a1a1a 3.9.6 1", "2b2b2b2b 3.9.6 1", "3c3c3c3c  0", "4d4d4d4d  0", "5e5e5e5e  0",
		"6f6f6f6f  0", "7a7a7a7a  0", "8b8b8b8b  0", "9c9c9c9c  0"}
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Errorf("rows:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
	if !strings.Contains(warns, warnSentences[warnInstallUndecided]+" [count=7]") {
		t.Errorf("warnings = %q, want distribution_install_undecided counting seven distributions", warns)
	}
}

// TestMavenCoreJarInTheReadCap: the maven-core jar and its build.properties count in the read cap
// for a distribution's version, with bin/m2.conf and the other class path files, so a cap one byte
// short of all of them leaves the version unreported.
func TestMavenCoreJarInTheReadCap(t *testing.T) {
	home := ".m2/wrapper/dists/apache-maven-3.9.6-bin/1a1a1a1a/"
	build := "version=3.9.6\n"
	core := jarWith(t, mavenBuildEntry, build)
	launcher := jarWith(t, "org/codehaus/plexus/classworlds/launcher/Launcher.class", "class")
	layout := map[string]string{
		home + "apache-maven-3.9.6-bin.zip":                              "zip",
		home + "apache-maven-3.9.6/lib/maven-core-3.9.6.jar":             core,
		home + "apache-maven-3.9.6/conf/logging/simplelogger.properties": "org.slf4j.simpleLogger.defaultLogLevel=info\n",
		home + "apache-maven-3.9.6/boot/plexus-classworlds-2.9.0.jar":    launcher,
		home + "apache-maven-3.9.6/bin/m2.conf":                          stockM2Conf,
	}
	saved := maxClassPathBytes
	t.Cleanup(func() { maxClassPathBytes = saved })
	all := int64(len(core) + len(build) + len(stockM2Conf) + len(launcher))
	for limit, want := range map[int64]string{all: "1a1a1a1a 3.9.6 1", all - 1: "1a1a1a1a  0"} {
		maxClassPathBytes = limit
		if got, _ := homeRows(t, layout, "distribution_hash", "distribution_version", "scan_complete"); strings.Join(got, "\n") != want {
			t.Errorf("cap %d of %d: rows = %q, want %q", limit, all, strings.Join(got, "\n"), want)
		}
	}
}

// TestMavenCoreJarOtherNames: Maven loads every lib/*.jar whatever its name, so with no
// maven-core-<version>.jar a jar of another name can hold the build.properties Maven reports.
// maven-core-.jar is a maven-core jar whose name states no version, so it differs from the version
// it holds. maven-core.jar or Maven-Core-3.9.6.jar with build.properties, and a bin/m2.conf other
// than the stock one, leave the version unreported. With no build.properties on the class path, or
// no bin/m2.conf, without which no runner starts Maven, the row lists no version and stays complete.
func TestMavenCoreJarOtherNames(t *testing.T) {
	m := ".m2/wrapper/dists/apache-maven-3.9.6-bin/"
	build := jarWith(t, mavenBuildEntry, "version=3.9.6\n")
	layout := map[string]string{}
	dist := func(hash, coreName, conf string) {
		home := m + hash + "/apache-maven-3.9.6/"
		layout[m+hash+"/apache-maven-3.9.6-bin.zip"] = "zip"
		layout[home+"lib/maven-embedder-3.9.6.jar"] = jarWith(t, "org/apache/maven/cli/MavenCli.class", "class")
		layout[home+"conf/logging/simplelogger.properties"] = "org.slf4j.simpleLogger.defaultLogLevel=info\n"
		layout[home+"boot/plexus-classworlds-2.9.0.jar"] = jarWith(t,
			"org/codehaus/plexus/classworlds/launcher/Launcher.class", "class")
		if coreName != "" {
			layout[home+"lib/"+coreName] = build
		}
		if conf != "" {
			layout[home+"bin/m2.conf"] = conf
		}
	}
	dist("1a1a1a1a", "maven-core-.jar", stockM2Conf)
	dist("2b2b2b2b", "maven-core.jar", stockM2Conf)
	dist("3c3c3c3c", "Maven-Core-3.9.6.jar", stockM2Conf)
	dist("4d4d4d4d", "", stockM2Conf)
	dist("5e5e5e5e", "maven-core.jar", "")
	dist("6f6f6f6f", "", strings.Replace(stockM2Conf, "${maven.conf}/logging", "${maven.conf}/alternate", 1))
	got, warns := homeRows(t, layout, "distribution_hash", "version", "distribution_version", "scan_complete")
	want := []string{"1a1a1a1a   0", "2b2b2b2b 3.9.6  0", "3c3c3c3c 3.9.6  0", "4d4d4d4d 3.9.6  1",
		"5e5e5e5e 3.9.6  1", "6f6f6f6f 3.9.6  0"}
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Errorf("rows:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
	for code, count := range map[warnCode]string{warnVersionDiffers: "1", warnInstallUndecided: "3"} {
		if !strings.Contains(warns, warnSentences[code]+" [count="+count+"]") {
			t.Errorf("warnings = %q, want %s counting %s", warns, code, count)
		}
	}
}

// TestMvndNameWithCustomMavenCoreUndecided: a maven-core jar whose name states no version in the
// grammar is still Maven's file, so an mvnd-named directory with two such jars, or one that is
// not a zip, counts in both warnings.
func TestMvndNameWithCustomMavenCoreUndecided(t *testing.T) {
	m := ".m2/wrapper/dists/maven-mvnd-1.0.2-bin/"
	core := jarWith(t, mavenBuildEntry, "version=3.9.6\n")
	got, warns := homeRows(t, map[string]string{
		m + "2b2b2b2b/maven-mvnd-1.0.2-bin.zip":            "zip",
		m + "2b2b2b2b/maven-corp/lib/maven-core-corp1.jar": core,
		m + "2b2b2b2b/maven-corp/lib/maven-core-corp2.jar": core,
		m + "3c3c3c3c/maven-mvnd-1.0.2-bin.zip":            "zip",
		m + "3c3c3c3c/maven-corp/lib/maven-core-corp.jar":  "not a zip",
	}, "distribution_hash", "tool", "version", "distribution_version", "scan_complete")
	if want := "2b2b2b2b    0\n3c3c3c3c    0"; strings.Join(got, "\n") != want {
		t.Errorf("rows = %q, want %q", strings.Join(got, "\n"), want)
	}
	for _, code := range []warnCode{warnVersionDiffers, warnInstallUndecided} {
		if !strings.Contains(warns, warnSentences[code]+" [count=2]") {
			t.Errorf("warnings = %q, want %s counting two distributions", warns, code)
		}
	}
}

// TestVersionStatementsWithoutAReceipt: a jar or top directory that states another version
// clears both versions whether or not a receipt is read, and a top directory whose name has no
// version, such as gradle-internal, states none.
func TestVersionStatementsWithoutAReceipt(t *testing.T) {
	g, m := ".gradle/wrapper/dists/gradle-8.5-bin/", ".m2/wrapper/dists/apache-maven-3.9.6-bin/"
	layout := map[string]string{}
	for _, hash := range []string{"aaa111", "bbb222", "ccc333", "ddd444", "eee555", "fff666"} {
		layout[g+hash+"/gradle-8.5-bin.zip.ok"] = ""
	}
	// A launcher named 8.4 beside an 8.5 receipt.
	maps.Copy(layout, gradleLib(t, g+"aaa111/gradle-8.5", "8.5", "8.5"))
	delete(layout, g+"aaa111/gradle-8.5/lib/gradle-launcher-8.5.jar")
	layout[g+"aaa111/gradle-8.5/lib/gradle-launcher-8.4.jar"] = ""
	// A core jar named 8.4 with its own receipt beside the base-services one.
	maps.Copy(layout, gradleLib(t, g+"bbb222/gradle-8.5", "8.5", "8.5"))
	layout[g+"bbb222/gradle-8.5/lib/gradle-core-8.4.jar"] = jarWith(t, gradleReceiptEntry, "baseVersion=8.4\nversionNumber=8.4\n")
	// gradle-8.4 under gradle-8.5-bin with no receipt.
	layout[g+"ccc333/gradle-8.4/lib/gradle-launcher-8.4.jar"] = ""
	// A top directory with no version in its name.
	maps.Copy(layout, gradleLib(t, g+"ddd444/gradle-internal", "8.5", "8.5"))
	// A launcher with a line break in its name, which Java's . does not match, beside the real
	// one and alone.
	maps.Copy(layout, gradleLib(t, g+"eee555/gradle-8.5", "8.5", "8.5"))
	if runtime.GOOS != "windows" {
		layout[g+"eee555/gradle-8.5/lib/gradle-launcher-a\rb.jar"] = ""
		layout[g+"fff666/gradle-8.5/lib/gradle-launcher-a\rb.jar"] = ""
	}
	layout[m+"1a1a1a1a/apache-maven-3.9.6-bin.zip"] = "zip"
	layout[m+"1a1a1a1a/apache-maven-3.9.5/bin"] = "/"
	got, found := homeRows(t, layout, "distribution_hash", "version", "distribution_version", "installed",
		"scan_complete")
	want := []string{"1a1a1a1a   1 0", "aaa111   1 0", "bbb222   1 0", "ccc333   1 0", "ddd444 8.5 8.5 1 1",
		"eee555 8.5 8.5 1 1", "fff666 8.5  0 1"}
	if strings.Join(got, "\n") != strings.Join(want, "\n") || !strings.Contains(found, warnSentences[warnVersionDiffers]) {
		t.Errorf("rows:\n%s\nwant:\n%s\nwarnings: %s", strings.Join(got, "\n"), strings.Join(want, "\n"), found)
	}
}

// TestJarVersionsWithoutAFullVersion: with no full version, jar names that state different full
// versions disagree even though their bases are one version.
func TestJarVersionsWithoutAFullVersion(t *testing.T) {
	for jars, want := range map[string]bool{"8.6,8.6-rc-1": true, "8.6-rc-1,8.6-rc-1": true,
		"8.6-rc-1,8.6-rc-2": false, "8.6-rc-1,8.6,8.6-rc-2": false, "8.6,8.7": false} {
		if got := versionsAgree(toolGradle, []string{"", "", ""}, strings.Split(jars, ",")); got != want {
			t.Errorf("%s: got %v, want %v", jars, got, want)
		}
	}
}

// stopAfter returns a HomeScope over home whose Continue returns false once stop reports true.
func stopAfter(home string, stop func() bool) projectscan.HomeScope {
	return projectscan.HomeScope{Home: home, Wanted: func(string) bool { return true },
		Continue: func() bool { return !stop() }}
}

// TestAStopBeforeAListing: a stop after the folder's probe lists nothing, and a stop inside a
// distribution directory counts none of its values as dropped, since its row is not listed.
func TestAStopBeforeAListing(t *testing.T) {
	home := filepath.Join(t.TempDir(), "alice")
	homeLayout(t, home, map[string]string{".gradle/wrapper/dists/gradle-8.5-bin/NOT_A_HASH/gradle-8.5": "/"})
	saved := listSubdirNames
	t.Cleanup(func() { listSubdirNames = saved })
	var listings []string
	listSubdirNames = func(base, rel string, limit int) ([]string, int, bool, error) {
		listings = append(listings, filepath.ToSlash(rel))
		return saved(base, rel, limit)
	}
	calls := 0
	rows := distributionRows(stopAfter(home, func() bool { calls++; return calls > 1 }))
	if len(rows) != 0 || len(listings) != 0 {
		t.Errorf("stop after the probe: rows %v, listings %v", rows, listings)
	}

	listings, calls = nil, 0
	rows = distributionRows(stopAfter(home, func() bool {
		hashesListed := slices.Contains(listings, ".gradle/wrapper/dists/gradle-8.5-bin")
		if hashesListed {
			calls++
		}
		return calls > 1
	}))
	for _, r := range rows {
		if r.Entry.Listed() || r.Warning.Code == warnValuesDropped {
			t.Errorf("stop inside a distribution: row %+v", r)
		}
	}
}

// TestAStopBeforeAClassPathListing: a stop after the maven-core jar is read lists none of the
// other directories on Maven's class path.
func TestAStopBeforeAClassPathListing(t *testing.T) {
	m := ".m2/wrapper/dists/apache-maven-3.9.6-bin/1a1a1a1a/"
	home := filepath.Join(t.TempDir(), "alice")
	homeLayout(t, home, map[string]string{
		m + "apache-maven-3.9.6-bin.zip":                              "zip",
		m + "apache-maven-3.9.6/lib/maven-core-3.9.6.jar":             jarWith(t, mavenBuildEntry, "version=3.9.6\n"),
		m + "apache-maven-3.9.6/conf/logging/simplelogger.properties": "org.slf4j.simpleLogger.defaultLogLevel=info\n",
		m + "apache-maven-3.9.6/lib/ext/README.txt":                   "readme",
	})
	saved := listDirNames
	t.Cleanup(func() { listDirNames = saved })
	var listings []string
	listDirNames = func(base, rel string, limit int) ([]string, bool, error) {
		listings = append(listings, filepath.ToSlash(rel))
		return saved(base, rel, limit)
	}
	// The first check after lib is listed is the one before the maven-core jar is read.
	calls := 0
	distributionRows(stopAfter(home, func() bool {
		if slices.Contains(listings, m+"apache-maven-3.9.6/lib") {
			calls++
		}
		return calls > 1
	}))
	for _, rel := range listings {
		if strings.Contains(rel, "/conf/") || strings.Contains(rel, "/lib/") {
			t.Errorf("listed %s after the stop", rel)
		}
	}
}

// TestAnUnreadLibKeepsTheTopDirectoryVersion: when lib cannot be listed, the top directory's name
// is still compared with the name's version, so gradle-8.4 under gradle-8.5-bin, or
// apache-maven-3.9.5 under apache-maven-3.9.6-bin, lists neither version and is counted in
// distribution_version_differs as well as distribution_install_undecided.
func TestAnUnreadLibKeepsTheTopDirectoryVersion(t *testing.T) {
	saved := listDirNames
	t.Cleanup(func() { listDirNames = saved })
	listDirNames = func(base, rel string, limit int) ([]string, bool, error) {
		if filepath.Base(rel) == "lib" {
			return nil, false, os.ErrPermission
		}
		return saved(base, rel, limit)
	}
	got, found := homeRows(t, map[string]string{
		".gradle/wrapper/dists/gradle-8.5-bin/aaa111/gradle-8.5-bin.zip.ok":            "",
		".gradle/wrapper/dists/gradle-8.5-bin/aaa111/gradle-8.4/lib":                   "/",
		".m2/wrapper/dists/apache-maven-3.9.6-bin/1a1a1a1a/apache-maven-3.9.6-bin.zip": "zip",
		".m2/wrapper/dists/apache-maven-3.9.6-bin/1a1a1a1a/apache-maven-3.9.5/lib":     "/",
	}, "distribution_hash", "version", "distribution_version", "scan_complete")
	if strings.Join(got, ",") != "1a1a1a1a   0,aaa111   0" ||
		!strings.Contains(found, warnSentences[warnVersionDiffers]+" [count=1]") ||
		!strings.Contains(found, warnSentences[warnInstallUndecided]+" [count=1]") {
		t.Errorf("rows = %v, warnings = %s", got, found)
	}
}

// TestAnUnreadLockIsUndecided: a lock that is a regular file and cannot be opened may be the one
// that names the marker, so a marker that counts only without it leaves installed NULL. Beside a
// regular lock, a marker no lock names does not count, so ccc333 is installed 0.
func TestAnUnreadLockIsUndecided(t *testing.T) {
	if runtime.GOOS == "windows" || os.Getuid() == 0 {
		t.Skip("a mode of 0 does not stop this account opening a file")
	}
	home := filepath.Join(t.TempDir(), "alice")
	g := ".gradle/wrapper/dists/gradle-8.5-bin/"
	layout := map[string]string{
		g + "aaa111/gradle-8.5-bin.zip.lck": "", g + "aaa111/gradle-8.5-bin.rar.ok": "",
		g + "bbb222/gradle-8.5-bin.zip.lck": "", g + "bbb222/gradle-8.5-bin.tar.lck": "",
		g + "bbb222/gradle-8.5-bin.tar.ok":  "",
		g + "ccc333/gradle-8.5-bin.zip.lck": "", g + "ccc333/gradle-8.5-bin.rar.lck": "",
		g + "ccc333/gradle-8.5-bin.tar.ok": "",
	}
	for _, hash := range []string{"aaa111", "bbb222", "ccc333"} {
		maps.Copy(layout, gradleLib(t, g+hash+"/gradle-8.5", "8.5", "8.5"))
	}
	homeLayout(t, home, layout)
	for _, lock := range []string{"aaa111/gradle-8.5-bin.zip.lck", "bbb222/gradle-8.5-bin.tar.lck",
		"ccc333/gradle-8.5-bin.rar.lck"} {
		path := filepath.Join(home, filepath.FromSlash(g+lock))
		if err := os.Chmod(path, 0); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.Chmod(path, 0o644) })
	}
	got, found := homeRowsIn(t, home, "distribution_hash", "installed", "scan_complete")
	if strings.Join(got, ",") != "aaa111  0,bbb222  0,ccc333 0 1" ||
		!strings.Contains(found, warnSentences[warnInstallUndecided]+" [count=2]") {
		t.Errorf("rows = %v, warnings = %s", got, found)
	}
}

// TestGradleDirectoryNoWrapperNames: Gradle names a URL directory with the URL's MD5 in base 36,
// with no leading zero, so a complete distribution under another name is no wrapper's, and
// installed is NULL with its hash dropped. A wrapper before 2.2 names it with the MD5 in base 32,
// so a 25-character one above the largest base-36 MD5, and a 26-character one no larger than an
// MD5, keep their hash, with installed still NULL.
func TestGradleDirectoryNoWrapperNames(t *testing.T) {
	g := ".gradle/wrapper/dists/gradle-8.5-bin/"
	layout := map[string]string{}
	// The base-32 MD5 of https://services.gradle.org/distributions/gradle-2.1-bin.zip?n=34.
	base32 := "r4kcb11ksjsblkbv053r858g9"
	// The same without the query, and the largest MD5 in base 32.
	base32Long, base32Max := "2pk0g2l49n2sbne636fhtlet6a", "7"+strings.Repeat("v", 25)
	for _, hash := range []string{"aaa111", "not-a-hash", "0abc", maxGradleHash, "f5lxx1zz5pnorynqglhzmsp34",
		base32, "w" + base32[1:], base32Long, base32Max, "8" + strings.Repeat("0", 25), "0" + base32Long[1:]} {
		layout[g+hash+"/gradle-8.5-bin.zip.lck"] = ""
		layout[g+hash+"/gradle-8.5-bin.zip.ok"] = ""
		maps.Copy(layout, gradleLib(t, g+hash+"/gradle-8.5", "8.5", "8.5"))
	}
	got, found := homeRows(t, layout, "distribution_hash", "distribution_version", "installed", "scan_complete")
	if strings.Join(got, ",") != strings.Repeat(" 8.5  0,", 6)+base32Long+" 8.5  0,"+base32Max+" 8.5  0,aaa111 8.5 1 1,"+maxGradleHash+" 8.5 1 1,"+
		base32+" 8.5  0" ||
		!strings.Contains(found, warnSentences[warnInstallUndecided]+" [count=9]") ||
		!strings.Contains(found, warnSentences[warnValuesDropped]+" [count=6]") {
		t.Errorf("rows = %q, warnings = %s", got, found)
	}
}

// TestAReadOnlyLockIsUndecided: Gradle opens the lock with RandomAccessFile(lockFile, "rw") before
// it checks the marker and stops when that fails, so a regular lock without the owner write bit
// beside a marker leaves installed NULL, and one with it is reused.
func TestAReadOnlyLockIsUndecided(t *testing.T) {
	home := filepath.Join(t.TempDir(), "alice")
	g := ".gradle/wrapper/dists/gradle-8.5-bin/"
	layout := map[string]string{
		g + "aaa111/gradle-8.5-bin.zip.lck": "", g + "aaa111/gradle-8.5-bin.zip.ok": "",
		g + "bbb222/gradle-8.5-bin.zip.lck": "", g + "bbb222/gradle-8.5-bin.zip.ok": "",
	}
	for _, hash := range []string{"aaa111", "bbb222"} {
		maps.Copy(layout, gradleLib(t, g+hash+"/gradle-8.5", "8.5", "8.5"))
	}
	homeLayout(t, home, layout)
	path := filepath.Join(home, filepath.FromSlash(g+"aaa111/gradle-8.5-bin.zip.lck"))
	if err := os.Chmod(path, 0o444); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(path, 0o644) })
	got, found := homeRowsIn(t, home, "distribution_hash", "installed", "scan_complete")
	if strings.Join(got, ",") != "aaa111  0,bbb222 1 1" ||
		!strings.Contains(found, warnSentences[warnInstallUndecided]+" [count=1]") {
		t.Errorf("rows = %v, warnings = %s", got, found)
	}
}

// TestMavenCoreJarNameOutsideTheGrammar: the maven-core jar whose build.properties is read must
// state its version in its name, even one outside the version grammar.
func TestMavenCoreJarNameOutsideTheGrammar(t *testing.T) {
	m := ".m2/wrapper/dists/apache-maven-3.9.6/1a1a1a1a/"
	got, found := homeRows(t, map[string]string{
		m + "bin/mvn":                       "#!/bin/sh",
		m + "lib/maven-core-3.8.1-corp.jar": jarWith(t, mavenBuildEntry, "version=3.9.6\n"),
	}, "distribution_hash", "version", "distribution_version", "installed", "scan_complete")
	if strings.Join(got, ",") != "1a1a1a1a    0" || !strings.Contains(found, warnSentences[warnVersionDiffers]) {
		t.Errorf("rows = %v, warnings = %s", got, found)
	}
}

// TestMavenTimestampedSnapshotHome: a snapshot archive named by its timestamped build has
// 4.1.0-SNAPSHOT inside it, which agrees with the name, and another snapshot version does not.
func TestMavenTimestampedSnapshotHome(t *testing.T) {
	m := ".m2/wrapper/dists/"
	snapshot := "apache-maven-4.1.0-20250710.120440-1"
	core := func(version string) string { return jarWith(t, mavenBuildEntry, "version="+version+"\n") }
	got, found := homeRows(t, withMavenClassPath(t, map[string]string{
		m + snapshot + "/1a1a1a1a/bin/mvn":                                                           "#!/bin/sh",
		m + snapshot + "/1a1a1a1a/lib/maven-core-4.1.0-SNAPSHOT.jar":                                 core("4.1.0-SNAPSHOT"),
		m + snapshot + "/1a1a1a1a/bin/m2.conf":                                                       stockM2Conf,
		m + snapshot + "-bin/2b2b2b2b/" + snapshot + "-bin.zip":                                      "zip",
		m + snapshot + "-bin/2b2b2b2b/apache-maven-4.1.0-SNAPSHOT/lib/maven-core-4.1.0-SNAPSHOT.jar": core("4.1.0-SNAPSHOT"),
		m + snapshot + "-bin/2b2b2b2b/apache-maven-4.1.0-SNAPSHOT/bin/m2.conf":                       stockM2Conf,
		m + snapshot + "/3c3c3c3c/bin/mvn":                                                           "#!/bin/sh",
		m + snapshot + "/3c3c3c3c/lib/maven-core-4.0.0-SNAPSHOT.jar":                                 core("4.0.0-SNAPSHOT"),
	}), "distribution_hash", "version", "distribution_version", "installed", "scan_complete")
	want := []string{"1a1a1a1a 4.1.0-20250710.120440-1 4.1.0-SNAPSHOT  0",
		"2b2b2b2b 4.1.0-20250710.120440-1 4.1.0-SNAPSHOT 1 1", "3c3c3c3c    0"}
	if strings.Join(got, "\n") != strings.Join(want, "\n") ||
		!strings.Contains(found, warnSentences[warnVersionDiffers]+" [count=1]") {
		t.Errorf("rows:\n%s\nwant:\n%s\nwarnings: %s", strings.Join(got, "\n"), strings.Join(want, "\n"), found)
	}
}

// TestMavenTimestampedSnapshotJarName: a maven-core jar named by its timestamped build agrees
// with its 4.1.0-SNAPSHOT receipt, and a jar named by another build still differs from the
// directory's name.
func TestMavenTimestampedSnapshotJarName(t *testing.T) {
	m := ".m2/wrapper/dists/"
	snapshot := "apache-maven-4.1.0-20250710.120440-1"
	core := jarWith(t, mavenBuildEntry, "version=4.1.0-SNAPSHOT\n")
	got, found := homeRows(t, withMavenClassPath(t, map[string]string{
		m + snapshot + "-bin/2b2b2b2b/" + snapshot + "-bin.zip":                                               "zip",
		m + snapshot + "-bin/2b2b2b2b/apache-maven-4.1.0-SNAPSHOT/lib/maven-core-4.1.0-20250710.120440-1.jar": core,
		m + snapshot + "-bin/2b2b2b2b/apache-maven-4.1.0-SNAPSHOT/bin/m2.conf":                                stockM2Conf,
		m + snapshot + "-bin/3c3c3c3c/" + snapshot + "-bin.zip":                                               "zip",
		m + snapshot + "-bin/3c3c3c3c/apache-maven-4.1.0-SNAPSHOT/lib/maven-core-4.1.0-20250711.000000-2.jar": core,
	}), "distribution_hash", "version", "distribution_version", "installed", "scan_complete")
	want := []string{"2b2b2b2b 4.1.0-20250710.120440-1 4.1.0-SNAPSHOT 1 1", "3c3c3c3c   1 0"}
	if strings.Join(got, "\n") != strings.Join(want, "\n") ||
		!strings.Contains(found, warnSentences[warnVersionDiffers]+" [count=1]") {
		t.Errorf("rows:\n%s\nwant:\n%s\nwarnings: %s", strings.Join(got, "\n"), strings.Join(want, "\n"), found)
	}
}

// TestMavenTimestampedSnapshotsDiffer: a timestamped snapshot equals only itself or the same base
// with -SNAPSHOT, so a directory named for one build whose jar states another is not complete.
func TestMavenTimestampedSnapshotsDiffer(t *testing.T) {
	m := ".m2/wrapper/dists/"
	snapshot := "apache-maven-4.1.0-20250710.120440-1"
	other := "4.1.0-20250711.000000-2"
	core := func(version string) string { return jarWith(t, mavenBuildEntry, "version="+version+"\n") }
	got, found := homeRows(t, withMavenClassPath(t, map[string]string{
		m + snapshot + "/1a1a1a1a/bin/mvn":                                                          "#!/bin/sh",
		m + snapshot + "/1a1a1a1a/lib/maven-core-" + other + ".jar":                                 core(other),
		m + snapshot + "-bin/2b2b2b2b/" + snapshot + "-bin.zip":                                     "zip",
		m + snapshot + "-bin/2b2b2b2b/apache-maven-" + other + "/lib/maven-core-4.1.0-SNAPSHOT.jar": core("4.1.0-SNAPSHOT"),
		m + snapshot + "/3c3c3c3c/bin/mvn":                                                          "#!/bin/sh",
		m + snapshot + "/3c3c3c3c/lib/maven-core-4.1.0-20250710.120440-1.jar":                       core("4.1.0-20250710.120440-1"),
		m + snapshot + "/3c3c3c3c/bin/m2.conf":                                                      stockM2Conf,
	}), "distribution_hash", "version", "distribution_version", "installed", "scan_complete")
	want := []string{"1a1a1a1a    0", "2b2b2b2b   1 0",
		"3c3c3c3c 4.1.0-20250710.120440-1 4.1.0-20250710.120440-1  0"}
	if strings.Join(got, "\n") != strings.Join(want, "\n") ||
		!strings.Contains(found, warnSentences[warnVersionDiffers]+" [count=2]") {
		t.Errorf("rows:\n%s\nwant:\n%s\nwarnings: %s", strings.Join(got, "\n"), strings.Join(want, "\n"), found)
	}
}

// TestAnUnreadMarkerBesideARegularOneIsUndecided: without a lock, the URL's file name is not
// known, so a marker that cannot be opened beside a regular one may be the one Gradle opens.
func TestAnUnreadMarkerBesideARegularOneIsUndecided(t *testing.T) {
	if runtime.GOOS == "windows" || os.Getuid() == 0 {
		t.Skip("a mode of 0 does not stop this account opening a file")
	}
	home := filepath.Join(t.TempDir(), "alice")
	g := ".gradle/wrapper/dists/gradle-8.5-bin/abc123/"
	layout := map[string]string{g + "gradle-8.5-bin.zip.ok": "", g + "gradle-8.5-bin.tar.ok": ""}
	maps.Copy(layout, gradleLib(t, g+"gradle-8.5", "8.5", "8.5"))
	homeLayout(t, home, layout)
	path := filepath.Join(home, filepath.FromSlash(g+"gradle-8.5-bin.tar.ok"))
	if err := os.Chmod(path, 0); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(path, 0o644) })
	got, found := homeRowsIn(t, home, "distribution_hash", "installed", "scan_complete")
	if strings.Join(got, ",") != "abc123  0" || !strings.Contains(found, warnSentences[warnInstallUndecided]+" [count=1]") {
		t.Errorf("rows = %v, warnings = %s", got, found)
	}
}

// TestALayoutGradleRejectsDecidesAnUndecidedMarker: Gradle downloads again when its URL directory
// does not have exactly one directory with one launcher jar in its lib, marker or not
// (Install.createDist and verifyDistributionRoot), so a listed layout like that is installed 0
// even when the marker is undecided.
func TestALayoutGradleRejectsDecidesAnUndecidedMarker(t *testing.T) {
	g := ".gradle/wrapper/dists/gradle-8.5-bin/"
	layout := map[string]string{}
	for _, hash := range []string{"aaa111", "bbb222", "ccc333", "ddd444"} {
		maps.Copy(layout, map[string]string{
			g + hash + "/gradle-8.5-bin.zip.lck": "", g + hash + "/gradle-8.5-bin.tar.lck": "",
			g + hash + "/gradle-8.5-bin.zip.ok": "",
		})
	}
	layout[g+"bbb222/gradle-8.5"] = "/"
	layout[g+"bbb222/extra"] = "/"
	layout[g+"ccc333/gradle-8.5/lib"] = "/"
	maps.Copy(layout, gradleLib(t, g+"ddd444/gradle-8.5", "8.5", "8.5"))
	got, found := homeRows(t, layout, "distribution_hash", "installed", "scan_complete")
	if strings.Join(got, ",") != "aaa111 0 1,bbb222 0 1,ccc333 0 1,ddd444  0" ||
		!strings.Contains(found, warnSentences[warnInstallUndecided]+" [count=1]") {
		t.Errorf("rows = %v, warnings = %s", got, found)
	}
}

// TestADirectoryGradleLockFails: RandomAccessFile(lockFile, "rw") refuses a directory on every
// platform, so with a directory as the only lock Gradle stops before it checks the marker or the
// layout, and the URL directory is installed 0 whatever it holds: a marker and nothing else, a
// launcher inside the lock, or the distribution's directory beside it. Beside a regular lock it
// is undecided, as the other URL's marker can still count.
func TestADirectoryGradleLockFails(t *testing.T) {
	g := ".gradle/wrapper/dists/gradle-8.5-bin/"
	layout := map[string]string{
		g + "aaa111/gradle-8.5-bin.zip.ok":  "",
		g + "aaa111/gradle-8.5-bin.zip.lck": "/",
		g + "bbb222/gradle-8.5-bin.zip.ok":  "",
		g + "ccc333/gradle-8.5-bin.zip.ok":  "",
		g + "ccc333/gradle-8.5-bin.zip.lck": "/",
		g + "ddd444/gradle-8.5-bin.zip.ok":  "",
		g + "ddd444/gradle-8.5-bin.zip.lck": "/",
		g + "ddd444/gradle-8.5-bin.tar.ok":  "",
		g + "ddd444/gradle-8.5-bin.tar.lck": "",
	}
	maps.Copy(layout, gradleLib(t, g+"bbb222/gradle-8.5-bin.zip.lck", "8.5", "8.5"))
	maps.Copy(layout, gradleLib(t, g+"ccc333/gradle-8.5", "8.5", "8.5"))
	maps.Copy(layout, gradleLib(t, g+"ddd444/gradle-8.5-bin.zip.lck", "8.5", "8.5"))
	got, found := homeRows(t, layout, "distribution_hash", "installed", "scan_complete")
	if strings.Join(got, ",") != "aaa111 0 1,bbb222 0 1,ccc333 0 1,ddd444  0" ||
		!strings.Contains(found, warnSentences[warnInstallUndecided]+" [count=1]") {
		t.Errorf("rows = %v, warnings = %s", got, found)
	}
}

// TestMavenHashSelectsTheScript: only-mvnw.cmd names a URL directory with 64 hex digits and reuses
// it whenever it is a directory, and the only-script mvnw and the jar name theirs with at most 8,
// so every 64-digit directory is installed whatever it holds, and a bin directory beside lib with
// only a .cmd command at 8 digits is a root, which only-mvnw reuses and the jar fails on.
func TestMavenHashSelectsTheScript(t *testing.T) {
	m := ".m2/wrapper/dists/"
	long := func(digit string) string { return strings.Repeat(digit, 64) }
	got, _ := homeRows(t, map[string]string{
		m + "apache-maven-3.9.6/" + long("a") + "/bin/mvn":                        "#!/bin/sh",
		m + "apache-maven-3.9.6/" + long("b") + "/bin/mvn.cmd":                    "@echo off",
		m + "apache-maven-3.9.6/1a1a1a1a/bin/mvn.cmd":                             "@echo off",
		m + "apache-maven-3.9.6/1a1a1a1a/lib":                                     "/",
		m + "apache-maven-3.9.6-bin/" + long("c") + "/apache-maven-3.9.6-bin.zip": "zip",
		m + "apache-maven-3.9.6-bin/" + long("c") + "/apache-maven-3.9.6":         "/",
		m + "maven-mvnd-1.0.2-windows-amd64/" + long("d") + "/bin/mvnd.sh":        "#!/bin/sh",
		m + "maven-mvnd-1.0.2-windows-amd64/" + long("e") + "/bin/mvnd.cmd":       "@echo off",
	}, "distribution_hash", "installed", "scan_complete")
	want := []string{"1a1a1a1a  0", long("a") + " 1 1", long("b") + " 1 1", long("c") + " 1 1",
		long("d") + " 1 1", long("e") + " 1 1"}
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Errorf("rows:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
}

// TestUndecidedWarningsSayWhatTheRowHas: the undecided properties warning says the credential
// column is NULL without a credential in a script's URL, as the row has it, and the undecided
// install warning covers files this table reads but that do not settle the answer, such as a
// receipt jar that is not a zip, not only links and read failures.
func TestUndecidedWarningsSayWhatTheRowHas(t *testing.T) {
	parsedFile := parseMaven([]byte("# a\\\n\\\\\ndistributionUrl=" + mavenURL + "\n"))
	if !parsedFile.Value.entry.URLCredentialUnknown || len(parsedFile.Findings) == 0 ||
		parsedFile.Findings[0].Code != warnPropertiesUndecided ||
		!strings.Contains(warnSentences[warnPropertiesUndecided], "NULL otherwise") {
		t.Errorf("undecided properties: %+v, %q", parsedFile, warnSentences[warnPropertiesUndecided])
	}
	g := ".gradle/wrapper/dists/gradle-8.5-bin/abc123/"
	got, found := homeRows(t, map[string]string{
		g + "gradle-8.5-bin.zip.ok":                       "",
		g + "gradle-8.5/lib/gradle-launcher-8.5.jar":      "",
		g + "gradle-8.5/lib/gradle-base-services-8.5.jar": "not a zip",
	}, "distribution_hash", "installed", "scan_complete")
	if strings.Join(got, ",") != "abc123 1 0" || !strings.Contains(found, warnSentences[warnInstallUndecided]) ||
		!strings.Contains(warnSentences[warnInstallUndecided], "not a zip") {
		t.Errorf("rows = %v, warnings = %s", got, found)
	}
}

// TestGradleMarkerInAnotherZipStore: Gradle keeps the lock and the .ok marker beside the archive,
// in zipStorePath, which a project can set apart from distributionPath. A directory with no lock
// does not show where its marker is, so one Gradle would accept is undecided without a marker,
// and one it rejects is 0. A lock shows the marker belongs here, so without it the row is 0.
func TestGradleMarkerInAnotherZipStore(t *testing.T) {
	g := ".gradle/wrapper/dists/gradle-8.5-bin/"
	layout := map[string]string{
		g + "bbb222/gradle-8.5-bin.zip.lck": "",
		g + "ccc333/gradle-8.5/lib":         "/",
	}
	maps.Copy(layout, gradleLib(t, g+"aaa111/gradle-8.5", "8.5", "8.5"))
	maps.Copy(layout, gradleLib(t, g+"bbb222/gradle-8.5", "8.5", "8.5"))
	got, found := homeRows(t, layout, "distribution_hash", "installed", "scan_complete")
	if strings.Join(got, ",") != "aaa111  0,bbb222 0 1,ccc333 0 1" ||
		!strings.Contains(found, warnSentences[warnInstallUndecided]+" [count=1]") {
		t.Errorf("rows = %v, warnings = %s", got, found)
	}
}

// TestEveryColumnDeclaresHowOsqueryUsesIt: user and project_path, the constraints the scan narrows
// by, are indexed only, and every other column is optimized only (see BuildWrappersColumns), so a
// column added with neither option or with both fails here.
func TestEveryColumnDeclaresHowOsqueryUsesIt(t *testing.T) {
	narrowing := map[string]bool{"user": true, "project_path": true}
	found := 0
	for _, column := range BuildWrappersColumns() {
		want := table.NewColumn(column.Name, column.Type, table.OptimizedColumn())
		if narrowing[column.Name] {
			found++
			want = table.NewColumn(column.Name, column.Type, table.IndexColumn())
		}
		if column != want {
			t.Errorf("%s column = %+v, want %+v", column.Name, column, want)
		}
	}
	if found != len(narrowing) {
		t.Errorf("found %d of the user and project_path columns, want %d", found, len(narrowing))
	}
}
