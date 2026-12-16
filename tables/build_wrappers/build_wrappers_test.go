package build_wrappers

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"testing"

	"github.com/osquery/osquery-go/plugin/table"

	"github.com/macadmins/osquery-extension/pkg/fsscan"
	"github.com/macadmins/osquery-extension/pkg/projectscan"
	"github.com/macadmins/osquery-extension/pkg/testutil"
	"github.com/macadmins/osquery-extension/pkg/utils"
)

// wantUID is the uid column the test account reports.
var wantUID, _ = testutil.Account()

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
		if r["tool"] != "" {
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
	home, project := projectWith(t, map[string]string{gradlePropertiesFile: gradleProperties,
		gradleJarFile: syntheticJar, mavenPropertiesFile: mavenProperties})
	rows := run(t, roster(map[string]string{"alice": home}), table.QueryContext{})
	got := listed(rows)
	if len(got) != 2 || len(warnings(rows)) != 0 {
		t.Fatalf("rows = %v", rows)
	}
	want := []map[string]string{{
		"tool": "gradle", "version": "8.5", "distribution_type": "bin",
		"distribution_host": "services.gradle.org", "distribution_url_credential": "0",
		"distribution_hash": gradle85Hash, "distribution_sha256_recorded": "0", "distribution_sha256": "",
		"validate_distribution_url": "1", "wrapper_jar_sha256": sha256Hex(syntheticJar),
		"wrapper_sha256_recorded": "", "wrapper_sha256": "", "wrapper_version": "", "installed": "",
		"source": "project", "source_file": gradlePropertiesFile, "project_path": project,
		"user": "alice", "uid": wantUID, "scan_complete": "1", "warning": "",
	}, {
		"tool": "maven", "version": "3.9.6", "distribution_type": "bin",
		"distribution_host": "repo.maven.apache.org", "distribution_url_credential": "0",
		"distribution_hash": "", "distribution_sha256_recorded": "0", "distribution_sha256": "",
		"validate_distribution_url": "", "wrapper_jar_sha256": "", "wrapper_sha256_recorded": "0",
		"wrapper_sha256": "", "wrapper_version": "3.3.4", "installed": "", "source": "project",
		"source_file": mavenPropertiesFile, "project_path": project, "user": "alice",
		"uid": wantUID, "scan_complete": "1", "warning": "",
	}}
	for index, wanted := range want {
		for column, value := range wanted {
			if got[index][column] != value {
				t.Errorf("row %d column %s = %q, want %q", index, column, got[index][column], value)
			}
		}
	}
	if len(got[0]) != len(BuildWrappersColumns()) {
		t.Errorf("a row has %d columns, the schema %d", len(got[0]), len(BuildWrappersColumns()))
	}
}

// TestAJarNotReadMakesTheRowIncomplete: a jar over the size cap is a finding about the jar, and
// the wrapper row beside it is listed without a jar hash, incomplete.
func TestAJarNotReadMakesTheRowIncomplete(t *testing.T) {
	home, _ := projectWith(t, map[string]string{gradlePropertiesFile: gradleProperties,
		gradleJarFile: strings.Repeat("x", maxFileSize+1)})
	rows := run(t, roster(map[string]string{"alice": home}), table.QueryContext{})
	got := listed(rows)
	if len(got) != 1 || got[0]["wrapper_jar_sha256"] != "" || got[0]["scan_complete"] != "0" {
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

// TestListsDistributionsInTheHome: each URL directory of the Gradle and Maven folders is a home
// row, installed as the wrapper would decide, with the folder as project_path. A custom name
// lists no version, a directory name outside the hash grammar no hash, both counted in
// values_dropped, and a Gradle 8.4 name over a gradle-8.3 directory no version.
func TestListsDistributionsInTheHome(t *testing.T) {
	home := filepath.Join(t.TempDir(), "alice")
	g, m := ".gradle/wrapper/dists/", ".m2/wrapper/dists/"
	homeLayout(t, home, map[string]string{
		g + "gradle-8.5-bin/" + gradle85Hash + "/gradle-8.5-bin.zip.ok":  "",
		g + "gradle-8.5-bin/" + gradle85Hash + "/gradle-8.5-bin.zip.lck": "",
		g + "gradle-8.5-bin/" + gradle85Hash + "/gradle-8.5/lib":         "/",
		g + "gradle-8.6-all/abc123/gradle-8.6-all.zip.part":              "partial",
		g + "gradle-8.4-bin/def456/gradle-8.4-bin.zip.ok":                "",
		g + "gradle-8.4-bin/def456/gradle-8.3":                           "/",
		g + "corp-gradle/ghi789/corp-gradle.zip.ok":                      "",
		g + "corp-gradle/ghi789/gradle-8.5":                              "/",
		g + "gradle-8.5-bin/NOT_A_HASH/gradle-8.5":                       "/",
		m + "apache-maven-3.9.6-bin/1a2b3c4d/apache-maven-3.9.6-bin.zip": "zip",
		m + "apache-maven-3.9.6-bin/1a2b3c4d/apache-maven-3.9.6/bin":     "/",
		m + "apache-maven-3.9.9/7f8e9d0c/bin":                            "/",
		m + "apache-maven-3.9.9/7f8e9d0c/lib":                            "/",
		m + "apache-maven-3.9.9/7f8e9d0c/mvnw.url":                       "https://never.read.example.com/",
	})
	rows := run(t, roster(map[string]string{"alice": home}), table.QueryContext{})
	var got []string
	for _, r := range listed(rows) {
		got = append(got, strings.Join([]string{r["tool"], r["version"], r["distribution_type"],
			r["distribution_hash"], r["installed"], r["scan_complete"], r["source"], r["source_file"]}, " "))
		folder := filepath.Join(home, filepath.FromSlash(r["source_file"]))
		if r["project_path"] != folder {
			t.Errorf("project_path %q, want the folder %q", r["project_path"], folder)
		}
		if r["distribution_host"] != "" || r["distribution_url_credential"] != "" {
			t.Errorf("a home row reports a URL column: %v", r)
		}
	}
	want := []string{
		"gradle   ghi789 1 0 home .gradle/wrapper/dists",
		"gradle  bin def456 1 0 home .gradle/wrapper/dists",
		"gradle 8.5 bin  0 0 home .gradle/wrapper/dists",
		"gradle 8.5 bin " + gradle85Hash + " 1 1 home .gradle/wrapper/dists",
		"gradle 8.6 all abc123 0 1 home .gradle/wrapper/dists",
		"maven 3.9.6 bin 1a2b3c4d 1 1 home .m2/wrapper/dists",
		"maven 3.9.9  7f8e9d0c 1 1 home .m2/wrapper/dists",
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
		t.Error("mvnw.url was read")
	}

	// A project_path constraint naming one folder reads only that folder.
	rows = run(t, roster(map[string]string{"alice": home}), onPath(filepath.Join(home, ".m2", "wrapper", "dists")))
	for _, r := range listed(rows) {
		if r["tool"] == "gradle" {
			t.Errorf("the Gradle folder was read for a constraint naming the Maven one: %v", r)
		}
	}
	if len(listed(rows)) != 2 {
		t.Errorf("rows = %v, want the two Maven rows", rows)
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
		".gradle/wrapper/dists/gradle-8.5-bin/" + gradle85Hash + "/gradle-8.5/lib": "/",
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
