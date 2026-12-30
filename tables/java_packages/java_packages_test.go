package java_packages

import (
	"context"
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"
	"testing"

	"github.com/osquery/osquery-go/plugin/table"

	"github.com/macadmins/osquery-extension/pkg/fsscan"
	"github.com/macadmins/osquery-extension/pkg/testutil"
	"github.com/macadmins/osquery-extension/pkg/utils"
)

// wantUID is the uid column the test account reports.
var wantUID, _ = testutil.Account()

// ownerID is the owner the test account's files have, in the form the scan's reads take: the
// whole SID on Windows and the uid on POSIX.
func ownerID() string {
	uid, uuid := testutil.Account()
	if uuid != "" {
		return uuid
	}
	return uid
}

// roster answers the users query with one login account per home, each the account running the
// test, because the files under its home belong to that account.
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

type unreachable struct{}

func (unreachable) NewOsqueryClient() (utils.OsqueryClient, error) {
	return nil, errors.New("no socket")
}

func run(t *testing.T, clienter utils.OsqueryClienter, qc table.QueryContext) []map[string]string {
	t.Helper()
	rows, err := generate(context.Background(), qc, clienter)
	if err != nil {
		t.Fatal(err)
	}
	return rows
}

// equals is a query context with an equality constraint on each column to each value.
func equals(columns map[string][]string) table.QueryContext {
	qc := table.QueryContext{Constraints: map[string]table.ConstraintList{}}
	for column, values := range columns {
		var constraints []table.Constraint
		for _, value := range values {
			constraints = append(constraints, table.Constraint{Operator: table.OperatorEquals, Expression: value})
		}
		qc.Constraints[column] = table.ConstraintList{Constraints: constraints}
	}
	return qc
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
	project = filepath.Join(home, "service")
	for name, content := range files {
		testutil.WriteFile(t, filepath.Join(project, name), content)
	}
	claudeList(t, home, project)
	return home, project
}

// packages returns "<group>:<artifact>:<version> <source_file> <runs_at_build>" for each package row.
func packages(rows []map[string]string) []string {
	var out []string
	for _, r := range rows {
		if r["group_id"] != "" && r["warning"] == "" {
			out = append(out, r["group_id"]+":"+r["artifact_id"]+":"+r["version"]+" "+r["source_file"]+
				" "+r["runs_at_build"])
		}
	}
	sort.Strings(out)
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

// TestListsLockfilesAndCache: a recorded project's three lock files and the home's cache are
// listed under the account, with every column the table reports.
func TestListsLockfilesAndCache(t *testing.T) {
	home, project := projectWith(t, map[string]string{
		projectLockfile:     header + log4jGroup + ":log4j-core:2.17.1=compileClasspath,runtimeClasspath\nempty=\n",
		buildscriptLockfile: header + pluginID + ":" + pluginID + pluginMarkerSuffix + ":" + pluginVersion + "=classpath\n",
		settingsLockfile:    header + "org.example:settings-plugin:1.0=classpath\n",
	})
	cacheFile(t, home, log4jGroup, "log4j-core", "2.17.1", jarSHA1Dir, "log4j-core-2.17.1.jar")
	cacheFile(t, home, pluginID, pluginID+pluginMarkerSuffix, pluginVersion, strippedSHA1,
		pluginID+pluginMarkerSuffix+"-"+pluginVersion+".pom")
	rows := run(t, roster(map[string]string{"alice": home}), table.QueryContext{})
	want := []string{
		pluginID + ":" + pluginID + pluginMarkerSuffix + ":" + pluginVersion + " " + cacheFolder + " 1",
		pluginID + ":" + pluginID + pluginMarkerSuffix + ":" + pluginVersion + " " + buildscriptLockfile + " 1",
		log4jGroup + ":log4j-core:2.17.1 " + cacheFolder + " ",
		log4jGroup + ":log4j-core:2.17.1 " + projectLockfile + " ",
		"org.example:settings-plugin:1.0 " + settingsLockfile + " 1",
	}
	if got := packages(rows); !slices.Equal(got, want) || len(warnings(rows)) != 0 {
		t.Fatalf("rows = %q, warnings %q, want %q", got, warnings(rows), want)
	}
	cachePath := filepath.Join(home, filepath.FromSlash(cacheFolder))
	for _, testCase := range []struct {
		source string
		want   map[string]string
	}{
		{projectLockfile, map[string]string{"group_id": log4jGroup, "artifact_id": "log4j-core",
			"version": "2.17.1", "configurations": "compileClasspath,runtimeClasspath",
			"source": sourceLockfile, "runs_at_build": "", "file_name": "", "file_sha1": "",
			"project_path": project}},
		{cacheFolder, map[string]string{"group_id": log4jGroup, "artifact_id": "log4j-core",
			"version": "2.17.1", "configurations": "", "source": sourceCache, "runs_at_build": "",
			"file_name": "log4j-core-2.17.1.jar", "file_sha1": jarSHA1Dir, "project_path": cachePath}},
	} {
		for _, r := range rows {
			if r["source_file"] != testCase.source || r["group_id"] != log4jGroup {
				continue
			}
			testCase.want["user"], testCase.want["uid"], testCase.want["user_id"] = "alice", wantUID, ownerID()
			testCase.want["scan_complete"], testCase.want["warning"] = "1", ""
			for column, value := range testCase.want {
				if r[column] != value {
					t.Errorf("%s row: %s = %q, want %q", testCase.source, column, r[column], value)
				}
			}
			if len(r) != len(JavaPackagesColumns()) {
				t.Errorf("a row has %d columns, the schema %d", len(r), len(JavaPackagesColumns()))
			}
		}
	}
}

// TestFindingsReachTheTable: a malformed lock file is one warning row and lists nothing, while
// the project's other lock files stay listed and complete.
func TestFindingsReachTheTable(t *testing.T) {
	home, _ := projectWith(t, map[string]string{
		projectLockfile:     "g:m:1=a\nbroken\n",
		buildscriptLockfile: "g:m:1=classpath\nbad/group:m:1=classpath\n",
	})
	rows := run(t, roster(map[string]string{"alice": home}), table.QueryContext{})
	got := warnings(rows)
	want := []string{
		projectLockfile + ": " + warnSentences[warnLockfileMalformed] + " [line=2]",
		buildscriptLockfile + ": " + warnSentences[warnEntriesDropped] + " [count=1]",
	}
	if !slices.Equal(got, want) {
		t.Errorf("warnings = %q, want %q", got, want)
	}
	for _, r := range rows {
		if r["warning"] == "" && (r["source_file"] != buildscriptLockfile || r["scan_complete"] != "0") {
			t.Errorf("row %v", r)
		}
	}
}

// TestCoordinateConstraintKeepsWarnings: under a group_id and artifact_id constraint a diagnostic
// row is returned once with a named group and module, so SQLite keeps it, and a listed
// row is returned as it is.
func TestCoordinateConstraintKeepsWarnings(t *testing.T) {
	rows := run(t, unreachable{}, equals(map[string][]string{"group_id": {log4jGroup, "bad/group"},
		"artifact_id": {"log4j-core", "log4j-api"}}))
	var got []string
	for _, r := range rows {
		got = append(got, r["group_id"]+":"+r["artifact_id"])
	}
	want := []string{log4jGroup + ":log4j-api"}
	if !slices.Equal(got, want) {
		t.Errorf("rows = %q, want %q", got, want)
	}
	if rows := run(t, unreachable{}, equals(map[string][]string{"group_id": {""}})); len(rows) != 1 ||
		rows[0]["group_id"] != "" {
		t.Errorf("group_id = '' rows = %v", rows)
	}
}

// TestCoordinateConstraintMatchesWithoutCase: the table does not learn the query's collation, so
// group_id = 'org.example' lists a cache group named Org.Example, under its own name, for SQLite
// to keep under COLLATE NOCASE, and a value with trailing spaces lists it for COLLATE RTRIM.
func TestCoordinateConstraintMatchesWithoutCase(t *testing.T) {
	home := filepath.Join(t.TempDir(), "alice")
	cacheFile(t, home, "Org.Example", "lib", "1.0", jarSHA1Dir, "lib-1.0.jar")
	for _, named := range []string{"org.example", "ORG.EXAMPLE  "} {
		rows := run(t, roster(map[string]string{"alice": home}), equals(map[string][]string{"group_id": {named}}))
		want := []string{"Org.Example:lib:1.0 " + cacheFolder + " "}
		if got := packages(rows); !slices.Equal(got, want) || len(warnings(rows)) != 0 {
			t.Errorf("group_id = %q: rows = %q, warnings %q, want %q", named, got, warnings(rows), want)
		}
	}
}

// TestCoordinateConstraintInACredentialFormatMatchesWithoutCase: a value that only the credential
// check refuses, such as an access key ID, lists a cache group named the same in lowercase, which
// passes the check, for SQLite to keep under COLLATE NOCASE.
func TestCoordinateConstraintInACredentialFormatMatchesWithoutCase(t *testing.T) {
	keyID := "AKIA" + strings.Repeat("ABCD", 4)
	group := strings.ToLower(keyID)
	home := filepath.Join(t.TempDir(), "alice")
	cacheFile(t, home, group, "lib", "1.0", jarSHA1Dir, "lib-1.0.jar")
	rows := run(t, roster(map[string]string{"alice": home}), equals(map[string][]string{"group_id": {keyID}}))
	want := []string{group + ":lib:1.0 " + cacheFolder + " "}
	if got := packages(rows); !slices.Equal(got, want) || len(warnings(rows)) != 0 {
		t.Errorf("rows = %q, warnings %q, want %q", got, warnings(rows), want)
	}
}

// TestCoordinateConstraintLabelsWithTheValueEveryTermNames: osquery passes an IN term's values
// and an = term's value on the same column as one list, so group_id IN ('A', 'Org.Example') AND
// group_id = 'Org.Example' names Org.Example twice, and a diagnostic row reports it, which both
// terms keep, not A.
func TestCoordinateConstraintLabelsWithTheValueEveryTermNames(t *testing.T) {
	home := filepath.Join(t.TempDir(), "alice")
	cacheFile(t, home, "Org.Example", "lib", "1.0", jarSHA1Dir, "lib-1.0.jar")
	cacheFile(t, home, "Org.Example", "lib", "1.0", strippedSHA1, "bad name.jar")
	rows := run(t, roster(map[string]string{"alice": home}), equals(map[string][]string{
		"group_id": {"A", "Org.Example", "Org.Example"}}))
	var kept []string
	for _, r := range rows {
		if r["group_id"] == "Org.Example" {
			kept = append(kept, r["file_name"]+" "+r["scan_complete"]+" "+r["warning"])
		}
	}
	want := []string{"lib-1.0.jar 0 ", " 0 " + cacheFolder + ": " + warnSentences[warnEntriesDropped] + " [count=1]"}
	if !slices.Equal(kept, want) {
		t.Errorf("rows SQLite keeps = %q, want %q", kept, want)
	}
}

// collates reports whether SQLite's built-in collation keeps left = right. The values are ASCII,
// so strings.EqualFold folds as NOCASE does.
func collates(collation, left, right string) bool {
	switch collation {
	case "NOCASE":
		return strings.EqualFold(left, right)
	case "RTRIM":
		return strings.TrimRight(left, " ") == strings.TrimRight(right, " ")
	}
	return left == right
}

// TestCoordinateLabelPassesEveryTerm: the label of a diagnostic row passes every = and IN term
// osquery passes on the column, under the collation each term uses, or is empty when the values
// osquery passes, which say neither the term nor the collation, leave more than one value
// possible. Each reviewer's query is one case, on group_id and on artifact_id.
func TestCoordinateLabelPassesEveryTerm(t *testing.T) {
	type term struct {
		collation string
		values    []string
	}
	cases := []struct {
		name  string
		terms []term
		label string
		// unconstrained is set when the empty value or spaces alone can pass every term, so the
		// whole cache is listed.
		unconstrained bool
	}{
		{name: "an IN list with an empty value, and an = term (Sol)",
			terms: []term{{"BINARY", []string{"", "Z"}}, {"BINARY", []string{"Z"}}}, label: "Z"},
		{name: "a value with trailing spaces that sorts first (Gemini)",
			terms: []term{{"BINARY", []string{"com.example.a ", log4jGroup}}}, label: log4jGroup},
		{name: "two IN lists under BINARY (CodeRabbit)",
			terms: []term{{"BINARY", []string{"A", "B"}}, {"BINARY", []string{"a", "B"}}}, label: "B"},
		{name: "an IN list and an = term",
			terms: []term{{"BINARY", []string{"A", "Org.Example"}}, {"BINARY", []string{"Org.Example"}}},
			label: "Org.Example"},
		{name: "one IN list", terms: []term{{"NOCASE", []string{"B", "A"}}}, label: "A"},
		{name: "a value with trailing spaces under RTRIM", terms: []term{{"RTRIM", []string{"A  "}}}, label: "A"},
		{name: "an empty value in every IN list",
			terms: []term{{"BINARY", []string{"", "A"}}, {"BINARY", []string{"", "B"}}}, unconstrained: true},
		{name: "NOCASE IN lists that BINARY on either changes (Sol)",
			terms: []term{{"NOCASE", []string{"A", "Z"}}, {"NOCASE", []string{"B", "z"}}}},
		{name: "two NOCASE IN lists (CodeRabbit)",
			terms: []term{{"NOCASE", []string{"A", "B"}}, {"NOCASE", []string{"b", "C"}}}},
		{name: "three NOCASE IN lists (CodeRabbit)", terms: []term{{"NOCASE", []string{"A", "B"}},
			{"NOCASE", []string{"a", "B"}}, {"NOCASE", []string{"a", "C"}}}},
		{name: "= 'A' AND = 'a' COLLATE NOCASE, which osquery passes as the reverse does",
			terms: []term{{"BINARY", []string{"A"}}, {"NOCASE", []string{"a"}}}},
		{name: "values outside the grammar in a larger group (Gemini)",
			terms: []term{{"BINARY", []string{"bad/1", "BAD/1", log4jGroup}}}, label: log4jGroup},
		{name: "a value with trailing spaces and a value outside the grammar under RTRIM (Gemini)",
			terms: []term{{"RTRIM", []string{log4jGroup + " ", "bad/1"}}}, label: log4jGroup},
		{name: "a space and a value outside the grammar under RTRIM (Gemini)",
			terms: []term{{"RTRIM", []string{" ", "bad/1"}}}, unconstrained: true},
		{name: "a group with fewer values than a value is named under RTRIM (Gemini)",
			terms: []term{{"RTRIM", []string{log4jGroup + " ", "com.other"}}, {"RTRIM", []string{log4jGroup + " "}}},
			label: log4jGroup},
		{name: "a space named twice and a group named once under RTRIM (Gemini)",
			terms: []term{{"RTRIM", []string{" ", log4jGroup}}, {"RTRIM", []string{" "}}}, unconstrained: true},
		{name: "an empty value beside two spellings of a group (Gemini, CodeRabbit)",
			terms: []term{{"BINARY", []string{"Org.Example", "org.example", ""}}}, unconstrained: true},
		{name: "an empty value beside a value with trailing spaces (Gemini)",
			terms: []term{{"BINARY", []string{log4jGroup, log4jGroup + " ", ""}}}, label: log4jGroup,
			unconstrained: true},
		{name: "a space in each term beside a group under RTRIM (Gemini)",
			terms: []term{{"RTRIM", []string{" ", log4jGroup}}, {"RTRIM", []string{"  "}}}, unconstrained: true},
		{name: "an empty value and a space in two IN lists",
			terms: []term{{"BINARY", []string{"", "A"}}, {"BINARY", []string{" ", "A"}}}, label: "A",
			unconstrained: true},
	}
	for _, testCase := range cases {
		var values []string
		for _, term := range testCase.terms {
			values = append(values, term.values...)
		}
		for _, column := range []string{"group_id", "artifact_id"} {
			folded, label := namedCoordinates(equals(map[string][]string{column: values}), column)
			if label != testCase.label || (folded == nil) != testCase.unconstrained {
				t.Errorf("%s on %s: label %q, list %q, want %q, unconstrained %v", testCase.name, column,
					label, folded, testCase.label, testCase.unconstrained)
				continue
			}
			for _, term := range testCase.terms {
				if label != "" && !slices.ContainsFunc(term.values, func(value string) bool {
					return collates(term.collation, label, value)
				}) {
					t.Errorf("%s on %s: label %q fails %s IN %q", testCase.name, column, label,
						term.collation, term.values)
				}
			}
		}
	}
}

// TestCoordinateConstraintWithAnEmptyValueKeepsWarnings: a group_id IN list of an empty value and
// Z, with group_id = 'Z', returns the diagnostic row of a dropped name labeled Z, which both terms
// keep.
func TestCoordinateConstraintWithAnEmptyValueKeepsWarnings(t *testing.T) {
	home := filepath.Join(t.TempDir(), "alice")
	cacheFile(t, home, "Z", "lib", "1", "1", "bad name.jar")
	rows := run(t, roster(map[string]string{"alice": home}), equals(map[string][]string{"group_id": {"", "Z", "Z"}}))
	want := []string{"Z " + cacheFolder + ": " + warnSentences[warnEntriesDropped] + " [count=1]"}
	var got []string
	for _, r := range rows {
		got = append(got, r["group_id"]+" "+r["warning"])
	}
	if !slices.Equal(got, want) {
		t.Errorf("rows = %q, want %q", got, want)
	}
}

// TestCoordinateConstraintOutsideTheGrammarKeepsWarnings: a named value that no folder's name can
// match keeps neither a label from the diagnostic row nor the cache from being listed. A space
// and bad/1 list the whole cache, and the row keeps an empty group_id, which RTRIM matches to the
// space.
func TestCoordinateConstraintOutsideTheGrammarKeepsWarnings(t *testing.T) {
	home := filepath.Join(t.TempDir(), "alice")
	cacheFile(t, home, log4jGroup, "log4j-core", "2.17.1", strippedSHA1, "bad name.jar")
	for _, testCase := range []struct {
		named []string
		label string
	}{
		{named: []string{"bad/1", "BAD/1", log4jGroup}, label: log4jGroup},
		{named: []string{" ", "bad/1"}},
	} {
		rows := run(t, roster(map[string]string{"alice": home}), equals(map[string][]string{"group_id": testCase.named}))
		want := []string{testCase.label + " " + cacheFolder + ": " + warnSentences[warnEntriesDropped] + " [count=1]"}
		var got []string
		for _, result := range rows {
			got = append(got, result["group_id"]+" "+result["warning"])
		}
		if !slices.Equal(got, want) {
			t.Errorf("group_id IN %q: rows = %q, want %q", testCase.named, got, want)
		}
	}
}

// TestCoordinateConstraintWithAnEmptyValueListsEveryFolder: when the empty value or spaces alone
// can pass every term, SQLite keeps a diagnostic row about any folder, so the whole cache is
// listed, and the row about a folder the query does not name is returned with the label, or with
// an empty value when there is none.
func TestCoordinateConstraintWithAnEmptyValueListsEveryFolder(t *testing.T) {
	home := filepath.Join(t.TempDir(), "alice")
	cacheFile(t, home, "org.example", "lib", "1.0", jarSHA1Dir, "lib-1.0.jar")
	cacheFile(t, home, "com.other", "other", "1.0", strippedSHA1, "bad name.jar")
	dropped := cacheFolder + ": " + warnSentences[warnEntriesDropped] + " [count=1]"
	listed := "org.example:lib lib-1.0.jar"
	for _, testCase := range []struct {
		column string
		named  []string
		want   []string
	}{
		{"group_id", []string{"Org.Example", "org.example", ""}, []string{listed, ": " + dropped}},
		{"group_id", []string{" ", "org.example", "  "}, []string{listed, ": " + dropped}},
		{"group_id", []string{"", "A", " ", "A"}, []string{listed, "A: " + dropped}},
		{"artifact_id", []string{"Lib", "lib", ""}, []string{listed, ": " + dropped}},
	} {
		rows := run(t, roster(map[string]string{"alice": home}), equals(map[string][]string{
			testCase.column: testCase.named}))
		var got []string
		for _, result := range rows {
			got = append(got, result["group_id"]+":"+result["artifact_id"]+" "+result["file_name"]+result["warning"])
		}
		if !slices.Equal(got, testCase.want) {
			t.Errorf("%s IN %q: rows = %q, want %q", testCase.column, testCase.named, got, testCase.want)
		}
	}
}

// TestCoordinateConstraintDoesNotMultiplyWarnings: a query naming hundreds of groups and modules
// gets each diagnostic row once, not once for each named pair.
func TestCoordinateConstraintDoesNotMultiplyWarnings(t *testing.T) {
	var groups, modules []string
	for index := range 320 {
		groups = append(groups, "g"+strconv.Itoa(index))
		modules = append(modules, "m"+strconv.Itoa(index))
	}
	rows := run(t, unreachable{}, equals(map[string][]string{"group_id": groups, "artifact_id": modules}))
	if len(rows) != 1 || rows[0]["warning"] == "" {
		t.Errorf("%d rows, want the one diagnostic row", len(rows))
	}
}

// TestNamedCacheWithoutTheNamedGroupIsEmpty: naming a home's files-2.1 folder with a group that
// is not in it returns nothing, as naming a project whose lock files do not list it does, rather
// than a row saying the folder has no lock files.
func TestNamedCacheWithoutTheNamedGroupIsEmpty(t *testing.T) {
	home := filepath.Join(t.TempDir(), "alice")
	cacheFile(t, home, "com.foo", "bar", "1.0", jarSHA1Dir, "bar-1.0.jar")
	cachePath := filepath.Join(home, filepath.FromSlash(cacheFolder))
	rows := run(t, roster(map[string]string{"alice": home}), equals(map[string][]string{
		"project_path": {cachePath}, "group_id": {"org.apache"}}))
	if len(rows) != 0 {
		t.Errorf("rows = %v, want none", rows)
	}
	rows = run(t, roster(map[string]string{"alice": home}), equals(map[string][]string{
		"project_path": {cachePath}, "group_id": {"com.foo"}}))
	if got := packages(rows); len(got) != 1 || len(warnings(rows)) != 0 {
		t.Errorf("rows = %q, warnings %q", got, warnings(rows))
	}
}

// TestCacheFolderIsNotAProject: a lock file in a home's files-2.1 folder, which Gradle never
// writes, lists nothing, whether a query names the folder or a client records it, and the folder
// returns the cache's rows alone.
func TestCacheFolderIsNotAProject(t *testing.T) {
	home := filepath.Join(t.TempDir(), "alice")
	cacheFile(t, home, "com.foo", "bar", "1.0", jarSHA1Dir, "bar-1.0.jar")
	cachePath := filepath.Join(home, filepath.FromSlash(cacheFolder))
	testutil.WriteFile(t, filepath.Join(cachePath, projectLockfile), "demo:wrong:2=runtimeClasspath\n")
	testutil.WriteFile(t, filepath.Join(cachePath, buildscriptLockfile), "broken\n")
	claudeList(t, home, cachePath)
	want := []string{"com.foo:bar:1.0 " + cacheFolder + " "}
	for _, qc := range []table.QueryContext{equals(map[string][]string{"project_path": {cachePath}}), {}} {
		rows := run(t, roster(map[string]string{"alice": home}), qc)
		if got := packages(rows); !slices.Equal(got, want) || len(warnings(rows)) != 0 {
			t.Errorf("constraints %v: rows = %q, warnings %q, want %q", qc.Constraints, got, warnings(rows), want)
		}
	}
}

// TestCacheFolderIsReportedOnce: a recorded or named files-2.1 folder that cannot be opened is one
// row about the cache, with no row about a project that could not be opened.
func TestCacheFolderIsReportedOnce(t *testing.T) {
	home := filepath.Join(t.TempDir(), "alice")
	cacheFile(t, home, "com.foo", "bar", "1.0", jarSHA1Dir, "bar-1.0.jar")
	cachePath := filepath.Join(home, filepath.FromSlash(cacheFolder))
	claudeList(t, home, cachePath)
	original := seams
	t.Cleanup(func() { seams = original })
	seams.ProbeProject = func(probed, rel string) error {
		if rel == filepath.FromSlash(cacheFolder) {
			return fs.ErrPermission
		}
		return original.ProbeProject(probed, rel)
	}
	for _, qc := range []table.QueryContext{equals(map[string][]string{"project_path": {cachePath}}), {}} {
		rows := run(t, roster(map[string]string{"alice": home}), qc)
		if got := warnings(rows); len(rows) != 1 || len(got) != 1 ||
			!strings.HasPrefix(got[0], cacheFolder+": "+warnSentences[warnCacheUnreadable]) {
			t.Errorf("constraints %v: rows = %v, want one gradle_cache_unreadable row", qc.Constraints, rows)
		}
	}
}

// TestLockfileInTheCacheLeavesTheRowCap: the lock files in a recorded files-2.1 folder are not
// read, so their entries leave the row cap to the cache's files.
func TestLockfileInTheCacheLeavesTheRowCap(t *testing.T) {
	home := filepath.Join(t.TempDir(), "alice")
	cacheFile(t, home, "com.foo", "bar", "1.0", jarSHA1Dir, "bar-1.0.jar")
	cachePath := filepath.Join(home, filepath.FromSlash(cacheFolder))
	testutil.WriteFile(t, filepath.Join(cachePath, projectLockfile), "g:a:1=x\ng:b:1=x\ng:c:1=x\n")
	claudeList(t, home, cachePath)
	original := scanner.MaxRows
	t.Cleanup(func() { scanner.MaxRows = original })
	scanner.MaxRows = 2
	rows := run(t, roster(map[string]string{"alice": home}), table.QueryContext{})
	if len(rows) != 1 || rows[0]["file_name"] != "bar-1.0.jar" || rows[0]["scan_complete"] != "1" {
		t.Errorf("rows = %v, want the cached file alone, complete", rows)
	}
}

// TestNamedCacheInAnUnreadHomeKeepsItsRow: naming a home's files-2.1 folder with a group, when
// the home could not be read or the query stopped before it, keeps the project_path_without_rows
// row, the one row with the named path, so the query does not read as "not in the cache".
func TestNamedCacheInAnUnreadHomeKeepsItsRow(t *testing.T) {
	home := filepath.Join(t.TempDir(), "alice")
	cacheFile(t, home, "org.apache", "log4j-core", "2.17.1", jarSHA1Dir, "log4j-core-2.17.1.jar")
	cachePath := filepath.Join(home, filepath.FromSlash(cacheFolder))
	qc := equals(map[string][]string{"project_path": {cachePath}, "group_id": {"org.apache"}})
	// kept is the rows SQLite's filter keeps.
	kept := func(rows []map[string]string) []string {
		var out []string
		for _, r := range rows {
			if r["project_path"] == cachePath && r["group_id"] == "org.apache" {
				out = append(out, r["warning"])
			}
		}
		return out
	}
	original := seams
	t.Cleanup(func() { seams = original })
	seams.ProbeProject = func(probed, rel string) error {
		if rel == "." {
			return fs.ErrPermission
		}
		return original.ProbeProject(probed, rel)
	}
	if got := kept(run(t, roster(map[string]string{"alice": home}), qc)); len(got) != 1 ||
		!strings.Contains(got[0], "matches the project_path this query names") {
		t.Errorf("unreadable home: kept %q, want the project_path_without_rows row", got)
	}
	seams = original
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	rows, err := generate(ctx, qc, roster(map[string]string{"alice": home}))
	if err != nil {
		t.Fatal(err)
	}
	if got := kept(rows); len(got) == 0 {
		t.Errorf("cancelled query: kept nothing, want a row with the named path")
	}
}

// TestNamedCacheBesideAnUnreadableProjectIsEmpty: naming a home's files-2.1 folder with a group
// it has no file of, beside a named project directory that could not be opened, returns only the
// project's row. The project's row has an empty project_path but says nothing about the cache,
// which was read in full.
func TestNamedCacheBesideAnUnreadableProjectIsEmpty(t *testing.T) {
	home := filepath.Join(t.TempDir(), "alice")
	cacheFile(t, home, "com.foo", "bar", "1.0", jarSHA1Dir, "bar-1.0.jar")
	other := filepath.Join(home, "other")
	if err := os.MkdirAll(other, 0o755); err != nil {
		t.Fatal(err)
	}
	cachePath := filepath.Join(home, filepath.FromSlash(cacheFolder))
	original := seams
	t.Cleanup(func() { seams = original })
	seams.ProbeProject = func(probed, rel string) error {
		if rel == "other" {
			return fs.ErrPermission
		}
		return original.ProbeProject(probed, rel)
	}
	rows := run(t, roster(map[string]string{"alice": home}), equals(map[string][]string{
		"project_path": {cachePath, other}, "group_id": {"org.apache"}}))
	unreadable := false
	for _, r := range rows {
		if r["project_path"] == cachePath {
			t.Errorf("row for the cache: %q", r["warning"])
		}
		unreadable = unreadable || strings.Contains(r["warning"], "could not be opened")
	}
	if !unreadable {
		t.Errorf("rows = %v, want the project_directory_unreadable row", rows)
	}
}

// TestAccountNameWithACredentialIsWithheld: an account whose name contains a known credential
// format has user empty on its rows, which keep uid and user_id, and one account_name_dropped row
// reports it.
func TestAccountNameWithACredentialIsWithheld(t *testing.T) {
	home := filepath.Join(t.TempDir(), "alice")
	cacheFile(t, home, "g", "m", "1", jarSHA1Dir, "m-1.jar")
	name := "ghp_" + strings.Repeat("A1b2C3d4E5", 3) + "f6G7h8"
	rows := run(t, roster(map[string]string{name: home}), table.QueryContext{})
	var got []string
	for _, r := range rows {
		if r["user"] != "" || r["uid"] != wantUID || r["user_id"] != ownerID() {
			t.Errorf("row user = %q, uid = %q, user_id = %q", r["user"], r["uid"], r["user_id"])
		}
		got = append(got, r["group_id"]+" "+r["warning"])
	}
	want := []string{"g ", " " + warnSentences[warnAccountNameDropped]}
	if !slices.Equal(got, want) {
		t.Errorf("rows = %q, want %q", got, want)
	}
}

// TestCacheElsewhereIsOneRow: a cache whose folder is stored by a cloud provider is one warning
// row and is not listed.
func TestCacheElsewhereIsOneRow(t *testing.T) {
	home := filepath.Join(t.TempDir(), "alice")
	cacheFile(t, home, "g", "m", "1", jarSHA1Dir, "m-1.jar")
	original := seams
	t.Cleanup(func() { seams = original })
	seams.UnderCloudStorage = func(rel string) bool { return strings.HasPrefix(filepath.ToSlash(rel), ".gradle") }
	rows := run(t, roster(map[string]string{"alice": home}), table.QueryContext{})
	if got := warnings(rows); len(got) != 1 || !strings.HasPrefix(got[0], cacheFolder+": "+warnSentences[warnCacheElsewhere]) {
		t.Errorf("warnings = %q", got)
	}
	if len(packages(rows)) != 0 {
		t.Errorf("rows = %v", rows)
	}
}

// TestExampleOutput shows the rows the README's example query returns, with placeholders for the
// account and paths, when JAVA_PACKAGES_EXAMPLE is set.
func TestExampleOutput(t *testing.T) {
	if os.Getenv("JAVA_PACKAGES_EXAMPLE") == "" {
		t.Skip("set JAVA_PACKAGES_EXAMPLE to print the example output")
	}
	home, _ := projectWith(t, map[string]string{
		projectLockfile: header + log4jGroup + ":log4j-core:2.17.1=compileClasspath,runtimeClasspath\nempty=\n",
	})
	cacheFile(t, home, log4jGroup, "log4j-core", "2.17.1", jarSHA1Dir, "log4j-core-2.17.1.jar")
	rows := run(t, roster(map[string]string{"alice": home}), equals(map[string][]string{
		"group_id": {log4jGroup}, "artifact_id": {"log4j-core"}}))
	for _, r := range rows {
		for column, value := range r {
			r[column] = strings.ReplaceAll(value, home, "/Users/alice")
		}
		r["uid"], r["user_id"] = "501", "501"
	}
	out, err := json.MarshalIndent(rows, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	t.Log(string(out))
}

// TestEveryColumnDeclaresHowOsqueryUsesIt: user and project_path are indexed only. group_id and
// artifact_id, which the scan also narrows by, are indexed and optimized, so an IN list of
// packages is one scan. Every other column is optimized only (see JavaPackagesColumns), so a
// column added with neither option or with both fails here.
func TestEveryColumnDeclaresHowOsqueryUsesIt(t *testing.T) {
	narrowing := map[string]bool{"user": true, "project_path": true, "group_id": true, "artifact_id": true}
	wholeList := map[string]bool{"group_id": true, "artifact_id": true}
	found := 0
	for _, column := range JavaPackagesColumns() {
		want := table.NewColumn(column.Name, column.Type, table.OptimizedColumn())
		if narrowing[column.Name] {
			found++
			want = table.NewColumn(column.Name, column.Type, table.IndexColumn())
		}
		if wholeList[column.Name] {
			want = table.NewColumn(column.Name, column.Type, table.IndexColumn(), table.OptimizedColumn())
		}
		if column != want {
			t.Errorf("%s column = %+v, want %+v", column.Name, column, want)
		}
	}
	if found != len(narrowing) {
		t.Errorf("found %d of the user, project_path, group_id and artifact_id columns, want %d", found, len(narrowing))
	}
}
