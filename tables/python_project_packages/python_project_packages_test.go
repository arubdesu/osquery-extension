package python_project_packages

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"
	"testing"

	"github.com/osquery/osquery-go/plugin/table"

	"github.com/macadmins/osquery-extension/pkg/fsscan"
	"github.com/macadmins/osquery-extension/pkg/projectscan"
	"github.com/macadmins/osquery-extension/pkg/testutil"
	"github.com/macadmins/osquery-extension/pkg/tomlscan"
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

// roster answers the users query with one login account per home. Every account is the account
// running the test, because the files under its home belong to that account and a different
// identity would make the table refuse them.
func roster(homes map[string]string) utils.OsqueryClienter {
	names := make([]string, 0, len(homes))
	for name := range homes {
		names = append(names, name)
	}
	sort.Strings(names)
	var rows []map[string]string
	uid, uuid := testutil.Account()
	for _, name := range names {
		rows = append(rows, map[string]string{
			"uid": uid, "uuid": uuid, "username": name,
			"directory": homes[name], "shell": "/bin/zsh",
		})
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

// The hashes the test lock files record.
const (
	sdistHash = "sha256:a3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
	wheelHash = "sha256:b3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
)

// uvRoot is the project's own package in a uv.lock, declaring requests and, in its dev group,
// pytest.
const uvRoot = "[[package]]\nname = \"app\"\nversion = \"0.1.0\"\nsource = { editable = \".\" }\n" +
	"dependencies = [{ name = \"requests\" }]\n\n[package.dev-dependencies]\n" +
	"dev = [{ name = \"pytest\" }]\n\n"

// uvRegistry is a registry package with an sdist and one wheel.
func uvRegistry(name, version string) string {
	return "[[package]]\nname = \"" + name + "\"\nversion = \"" + version + "\"\n" +
		"source = { registry = \"https://pypi.org/simple\" }\n" +
		"sdist = { url = \"https://files.pythonhosted.org/" + name + ".tar.gz\", hash = \"" + sdistHash + "\" }\n" +
		"wheels = [{ url = \"https://files.pythonhosted.org/" + strings.ReplaceAll(name, "-", "_") + "-" + version + "-py3-none-any.whl\", hash = \"" + wheelHash + "\" }]\n\n"
}

// uvLock is a uv.lock with the given packages after its header.
func uvLock(packages ...string) string {
	return "version = 1\nrevision = 3\nrequires-python = \">=3.11\"\n\n" + strings.Join(packages, "")
}

// packages returns "<name>@<version> <source_file>" for each package row.
func packages(rows []map[string]string) []string {
	var out []string
	for _, r := range rows {
		if r["package_name"] != "" {
			out = append(out, r["package_name"]+"@"+r["version"]+" "+r["source_file"])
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

// TestListsPackagesFromARecordedProject: a recorded project's lock file is listed under the
// account that recorded it, with every column the table reports, and the project's own package is
// not listed.
func TestListsPackagesFromARecordedProject(t *testing.T) {
	home, project := projectWith(t, map[string]string{uvLockFile: uvLock(uvRoot,
		uvRegistry("requests", "2.32.3"), uvRegistry("pytest", "8.3.3"), uvRegistry("idna", "3.10"))})
	other := filepath.Join(home, "notes")
	testutil.WriteFile(t, filepath.Join(other, "README"), "no lock file")
	claudeList(t, home, project, other, filepath.Join(home, "deleted"))

	rows := run(t, roster(map[string]string{"alice": home}), table.QueryContext{})
	byName := map[string]map[string]string{}
	for _, r := range rows {
		byName[r["package_name"]] = r
	}
	if len(rows) != 3 || byName["app"] != nil {
		t.Fatalf("rows = %v, want the three dependencies, not the project, and no warning", rows)
	}
	for column, want := range map[string]string{
		"package_name": "requests", "version": "2.32.3", "relationship": relationshipDirectRoot,
		"dependency_type": dependencyTypeProd, "dependency_groups": "", "source": sourceLockfile,
		"source_file": uvLockFile, "lockfile_version": "1", "resolved_kind": kindRemote,
		"resolved_host": "pypi.org", "artifact_kinds": artifactKindsBoth, "hashes_recorded": "1",
		"hash_count": "2", "hashes": sdistHash + "," + wheelHash, "project_path": project,
		"user": "alice", "uid": wantUID, "user_id": ownerID(), "scan_complete": "1", "warning": "",
	} {
		if got := byName["requests"][column]; got != want {
			t.Errorf("%s = %q, want %q", column, got, want)
		}
	}
	if len(byName["requests"]) != len(PythonProjectPackagesColumns()) {
		t.Errorf("a row has %d columns, the schema %d", len(byName["requests"]),
			len(PythonProjectPackagesColumns()))
	}
	if got := byName["pytest"]; got["dependency_type"] != dependencyTypeDev ||
		got["dependency_groups"] != "dev" || got["relationship"] != relationshipDirectRoot {
		t.Errorf("dev group row = %v", got)
	}
	if got := byName["idna"]; got["relationship"] != relationshipIndirect || got["dependency_type"] != "" {
		t.Errorf("indirect row = %v", got)
	}
}

// TestFileFindingsReachTheTable: each reason a lock file's listing is short is one warning row
// about the file, and the package rows beside it are marked incomplete.
func TestFileFindingsReachTheTable(t *testing.T) {
	var many strings.Builder
	for index := range maxEntriesPerFile + 1 {
		many.WriteString("[[package]]\nname = \"p" + strconv.Itoa(index) +
			"\"\nversion = \"1.0\"\nsource = { registry = \"https://pypi.org/simple\" }\n")
	}
	for _, testCase := range []struct {
		name    string
		content string
		code    projectscan.Code
		listed  int
	}{
		{"malformed", uvLock(uvRegistry("idna", "3.10")) + "[[package]\n", warnLockfileMalformed, 0},
		{"unsupported", "version = 2\n" + uvRegistry("idna", "3.10"), warnLockfileUnsupported, 0},
		{"too many values", "version = 1\na = [" + strings.Repeat("1,", tomlscan.MaxValues) + "1]\n",
			warnLockfileTooManyValues, 0},
		{"misread", uvLock(uvRegistry("idna", "3.10")) + "[note]\nalias.package = \"real\"\nalias.\"\" = []\n",
			warnLockfileMisread, 0},
		{"form unmodeled", strings.Replace(uvLock(uvRegistry("idna", "3.10")), "\n\n", "\nmanifest = [[\"app\"]]\n\n", 1),
			warnLockfileFormUnmodeled, 0},
		{"a dropped package", uvLock(uvRegistry("idna", "3.10"), uvRegistry(strings.Repeat("a", maxNameLen+1), "1.0")),
			warnEntriesDropped, 1},
		{"a dropped value", uvLock(uvRegistry("idna", "3.10"),
			strings.Replace(uvRegistry("six", "1.16.0"), "https://pypi.org/simple",
				"https://user:secret@pypi.corp.example.com/simple", 1)), warnValuesDropped, 2},
		{"too many packages", uvLock(many.String()), warnEntriesTruncated, maxEntriesPerFile},
		{"an oversized file", strings.Repeat("#", maxLockfileSize+1), projectscan.WarnSourceTooLarge, 0},
	} {
		t.Run(testCase.name, func(t *testing.T) {
			home, _ := projectWith(t, map[string]string{uvLockFile: testCase.content})
			rows := run(t, roster(map[string]string{"alice": home}), table.QueryContext{})
			got := warnings(rows)
			if len(got) != 1 || !strings.HasPrefix(got[0], uvLockFile+": "+warnSentences[testCase.code]) {
				t.Fatalf("warnings = %v, want one %s about the lock file", got, testCase.code)
			}
			if listed := len(packages(rows)); listed != testCase.listed {
				t.Errorf("%d packages listed, want %d", listed, testCase.listed)
			}
			for _, r := range rows {
				if r["scan_complete"] != "0" {
					t.Errorf("a row of an incomplete lock file reads scan_complete = 1: %v", r)
				}
			}
		})
	}
}

// TestAnUnsureGitURLReachesTheTable: a uv git URL outside the allowlist is listed without a
// host, with a values_unchecked warning, and its rows read scan_complete = 0.
func TestAnUnsureGitURLReachesTheTable(t *testing.T) {
	home, _ := projectWith(t, map[string]string{uvLockFile: uvLock("[[package]]\nname = \"demo\"\n" +
		"version = \"1.0.0\"\nsource = { git = \"https:github.com/o/r#" + strings.Repeat("a", 40) +
		"\" }\n")})
	rows := run(t, roster(map[string]string{"alice": home}), table.QueryContext{})
	unchecked := false
	for _, warning := range warnings(rows) {
		// An empty sentence would let the unclassified fallback pass (CodeRabbit).
		unchecked = unchecked || (warnSentences[warnValuesUnchecked] != "" && strings.HasPrefix(warning,
			uvLockFile+": "+warnSentences[warnValuesUnchecked]))
	}
	if got := packages(rows); !unchecked || len(got) != 1 {
		t.Fatalf("rows = %v, want demo and a values_unchecked warning", rows)
	}
	for _, row := range rows {
		if row["scan_complete"] != "0" || row["resolved_host"] != "" {
			t.Errorf("row = %v, want scan_complete = 0 and no host", row)
		}
	}
}

// TestACraftedValueNeverReachesAColumn: a credential in a lock file is dropped before it reaches
// any column, including the warning.
func TestACraftedValueNeverReachesAColumn(t *testing.T) {
	token := "ghp_" + strings.Repeat("A1b2", 9)
	home, _ := projectWith(t, map[string]string{uvLockFile: uvLock(uvRegistry("idna", "3.10"),
		uvRegistry("pkg-"+token, "1.0"),
		strings.Replace(uvRegistry("six", "1.16.0"), "https://pypi.org/simple",
			"https://"+token+"@pypi.corp.example.com/simple", 1))})
	rows := run(t, roster(map[string]string{"alice": home}), table.QueryContext{})
	encoded, err := json.Marshal(rows)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(encoded), "ghp_") {
		t.Errorf("a credential reached the output: %s", encoded)
	}
	if got := packages(rows); len(got) != 2 {
		t.Errorf("packages = %v, want idna and six", got)
	}
	for _, r := range rows {
		if r["package_name"] == "six" && r["resolved_host"] != "pypi.corp.example.com" {
			t.Errorf("six = %v, want its host kept and the userinfo withheld", r)
		}
	}
}

// TestRosterFailures: an unreachable roster and a requested account that does not exist are
// reported rather than answered with no rows.
func TestRosterFailures(t *testing.T) {
	rows := run(t, unreachable{}, table.QueryContext{})
	if len(rows) != 1 || !strings.HasPrefix(rows[0]["warning"], warnSentences[projectscan.WarnRosterUnreachable]) {
		t.Errorf("rows = %v, want one roster_unreachable", rows)
	}
	home, _ := projectWith(t, map[string]string{uvLockFile: uvLock(uvRegistry("idna", "3.10"))})
	rows = run(t, roster(map[string]string{"alice": home}), table.QueryContext{Constraints: map[string]table.ConstraintList{
		"user": {Constraints: []table.Constraint{{Operator: table.OperatorEquals, Expression: "nobody"}}}}})
	if len(rows) != 1 || rows[0]["user"] != "nobody" ||
		!strings.HasPrefix(rows[0]["warning"], warnSentences[projectscan.WarnAccountNotInRoster]) {
		t.Errorf("rows = %v, want one account_not_in_roster for nobody", rows)
	}
}

// TestANamedProjectIsReadAlone: a project_path constraint reads the named directory whether or
// not a client recorded it, and a named path with no lock file, or with a lock file that lists no
// packages, says so, naming both possibilities.
func TestANamedProjectIsReadAlone(t *testing.T) {
	home := filepath.Join(t.TempDir(), "alice")
	named := filepath.Join(home, "terminal-only")
	empty := filepath.Join(home, "empty")
	noPackages := filepath.Join(home, "no-packages")
	testutil.WriteFile(t, filepath.Join(named, uvLockFile), uvLock(uvRegistry("idna", "3.10")))
	testutil.WriteFile(t, filepath.Join(empty, "README"), "x")
	testutil.WriteFile(t, filepath.Join(noPackages, uvLockFile), uvLock(
		"[[package]]\nname = \"app\"\nversion = \"0.1.0\"\nsource = { editable = \".\" }\n"))

	rows := run(t, roster(map[string]string{"alice": home}), onPath(named, empty, noPackages))
	if got := packages(rows); len(got) != 1 || got[0] != "idna@3.10 uv.lock" {
		t.Errorf("packages = %v, want the named project's", got)
	}
	flagged := map[string]bool{}
	for _, r := range rows {
		if r["warning"] == "" {
			continue
		}
		flagged[r["project_path"]] = true
		// Checked against the words themselves, not the catalog that produced them.
		if r["warning"] != warnSentences[projectscan.WarnNamedPathNoRows] ||
			!strings.Contains(r["warning"], "no uv.lock") ||
			!strings.Contains(r["warning"], "list no packages") {
			t.Errorf("warning for %q = %q, want project_path_without_rows naming a missing lock "+
				"file and one that lists no packages", r["project_path"], r["warning"])
		}
	}
	if len(flagged) != 2 || !flagged[empty] || !flagged[noPackages] {
		t.Errorf("warnings for %v, want one each for %q and %q", flagged, empty, noPackages)
	}
}

// TestTheRowCapIsReported: past the row cap a user's remaining packages are cut, the project it
// stops in keeps what fits and is marked incomplete, and the next user is told.
func TestTheRowCapIsReported(t *testing.T) {
	aliceHome, _ := projectWith(t, map[string]string{uvLockFile: uvLock(uvRegistry("idna", "3.10"),
		uvRegistry("six", "1.16.0"))})
	bobHome, _ := projectWith(t, map[string]string{uvLockFile: uvLock(uvRegistry("idna", "3.10"))})
	found := scanner.DiscoverWithin(context.Background(),
		roster(map[string]string{"alice": aliceHome, "bob": bobHome}), nil, nil,
		projectscan.Limits{Rows: 1, Bytes: maxOutputBytes})
	var rows []map[string]string
	for _, r := range found {
		rows = append(rows, publish(r))
	}
	if got := packages(rows); len(got) != 1 {
		t.Errorf("packages = %v, want one", got)
	}
	got := warnings(rows)
	sort.Strings(got)
	if len(got) != 2 || !strings.HasPrefix(got[0], warnSentences[projectscan.WarnRowLimitPreHome]) ||
		!strings.HasPrefix(got[1], warnSentences[projectscan.WarnRowLimitInHome]) {
		t.Errorf("warnings = %v, want row_limit_reached_during_home and _before_home", got)
	}
	for _, r := range rows {
		if r["package_name"] != "" && r["scan_complete"] != "0" {
			t.Errorf("a row kept from the project the cap stopped in is complete: %v", r)
		}
	}
}

// TestTheByteCapMeasuresThePublishedRow: the estimate is at least the encoded row, including the
// hashes, and a cap below one row keeps none.
func TestTheByteCapMeasuresThePublishedRow(t *testing.T) {
	home, _ := projectWith(t, map[string]string{uvLockFile: uvLock(uvRegistry("idna", "3.10"))})
	account := fsscan.UserHome{Name: "alice", UID: wantUID, ID: ownerID(), Path: home}
	unlimited := scanner.DiscoverWithin(context.Background(), roster(map[string]string{"alice": home}), nil, nil,
		projectscan.Limits{Rows: maxRows, Bytes: maxOutputBytes})
	if len(unlimited) != 1 {
		t.Fatalf("rows = %+v, want one", unlimited)
	}
	encoded, err := json.Marshal(publish(unlimited[0]))
	if err != nil {
		t.Fatal(err)
	}
	size := scanner.RowBytes(unlimited[0], account)
	if size < len(encoded) || size > len(encoded)+len(encoded)/4 {
		t.Errorf("RowBytes = %d for %d encoded bytes", size, len(encoded))
	}
	found := scanner.DiscoverWithin(context.Background(), roster(map[string]string{"alice": home}), nil, nil,
		projectscan.Limits{Rows: maxRows, Bytes: size - 1})
	var rows []map[string]string
	for _, r := range found {
		rows = append(rows, publish(r))
	}
	got := warnings(rows)
	if len(packages(rows)) != 0 || len(got) != 1 || !strings.HasPrefix(got[0], warnSentences[projectscan.WarnOutputSizeInHome]) {
		t.Errorf("rows = %v, want no package and one output_size_reached_during_home", rows)
	}
}

// TestProjectsStoredElsewhereAreCounted: a project in a cloud provider's folder and one a network
// filesystem hosts are counted and not read, and a lock file whose content is not on this disk is
// a finding about that file. The local project is listed and stays complete.
func TestProjectsStoredElsewhereAreCounted(t *testing.T) {
	home := filepath.Join(t.TempDir(), "alice")
	local := filepath.Join(home, "local")
	cloudFolder := filepath.Join(home, "cloud")
	network := filepath.Join(home, "network")
	evicted := filepath.Join(home, "evicted")
	for _, project := range []string{local, cloudFolder, network, evicted} {
		testutil.WriteFile(t, filepath.Join(project, uvLockFile), uvLock(uvRegistry("idna", "3.10")))
	}
	claudeList(t, home, local, cloudFolder, network, evicted)

	saved := seams
	t.Cleanup(func() { seams = saved })
	seams.UnderCloudStorage = func(rel string) bool { return rel == "cloud" }
	seams.ProbeProject = func(base, rel string) error {
		if rel == "network" {
			return fsscan.ErrNetworkFilesystem
		}
		return saved.ProbeProject(base, rel)
	}
	seams.CloudPlaceholder = func(file *os.File) (bool, error) {
		return filepath.Dir(file.Name()) == evicted, nil
	}

	rows := run(t, roster(map[string]string{"alice": home}), table.QueryContext{})
	if got := packages(rows); len(got) != 1 {
		t.Errorf("packages = %v, want only the local project's", got)
	}
	got := warnings(rows)
	sort.Strings(got)
	if len(got) != 3 || !strings.HasPrefix(got[0], warnSentences[projectscan.WarnProjectOnNetworkFS]) ||
		!strings.HasPrefix(got[1], warnSentences[projectscan.WarnProjectInCloudStorage]) ||
		!strings.HasPrefix(got[2], uvLockFile+": "+warnSentences[projectscan.WarnSourceCloudPlaceholder]) {
		t.Errorf("warnings = %v, want a network row, a cloud row and a placeholder row", got)
	}
	for _, r := range rows {
		if r["package_name"] != "" && r["scan_complete"] != "1" {
			t.Errorf("a descriptive count marked the local project incomplete: %v", r)
		}
	}
}

// TestACancelledQueryAfterTheRosterReportsEachAccount: a query cancelled after the roster is read
// reports each account with a cancelled_before_home row with its uid.
func TestACancelledQueryAfterTheRosterReportsEachAccount(t *testing.T) {
	home, _ := projectWith(t, map[string]string{uvLockFile: uvLock(uvRegistry("idna", "3.10"))})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	clienter := &utils.CancelAfterQueryClienter{Inner: roster(map[string]string{"alice": home}), Cancel: cancel}
	rows, err := generate(ctx, table.QueryContext{}, clienter)
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 1 || !strings.HasPrefix(rows[0]["warning"], warnSentences[projectscan.WarnCancelledPreHome]) ||
		rows[0]["user"] != "alice" || rows[0]["uid"] != wantUID {
		t.Errorf("rows = %v, want one cancelled_before_home row for alice with uid %s", rows, wantUID)
	}
}

// TestTheAccountAndPathColumnsAreIndexed: user and project_path are the constraints the scan
// narrows by, so they are declared as indexed and optimized columns, and uid is optimized only.
func TestTheAccountAndPathColumnsAreIndexed(t *testing.T) {
	want := map[string]table.ColumnDefinition{
		"user":         table.TextColumn("user", table.IndexColumn(), table.OptimizedColumn()),
		"project_path": table.TextColumn("project_path", table.IndexColumn(), table.OptimizedColumn()),
		"uid":          table.BigIntColumn("uid", table.OptimizedColumn()),
	}
	found := 0
	for _, column := range PythonProjectPackagesColumns() {
		if expected, ok := want[column.Name]; ok {
			found++
			if column != expected {
				t.Errorf("%s column = %+v, want %+v", column.Name, column, expected)
			}
		}
	}
	if found != len(want) {
		t.Errorf("found %d of the user, project_path and uid columns, want %d", found, len(want))
	}
}

// TestSourceSentencesNamePyproject: the scan reads pyproject.toml as it reads a lock file, so a
// sentence about one file the scan refused names it among the files it may be (Gemini).
func TestSourceSentencesNamePyproject(t *testing.T) {
	for _, code := range []warnCode{projectscan.WarnSourceLinkRefused, projectscan.WarnSourceTooLarge,
		projectscan.WarnSourceUnreadable} {
		if !strings.Contains(warnSentences[code], "lock file, Pipfile or pyproject.toml") {
			t.Errorf("%s: %q does not name pyproject.toml", code, warnSentences[code])
		}
	}
}

// TestEveryWarningHasASentence: every code in the catalog renders as its sentence, so none can
// reach the warning column as the unclassified fallback, and none speaks of another table.
func TestEveryWarningHasASentence(t *testing.T) {
	for code, sentence := range warnSentences {
		if sentence == "" || !strings.HasPrefix(projectscan.Warning{Code: code}.Render(warnSentences), sentence) {
			t.Errorf("%s does not render as its sentence", code)
		}
		if strings.ContainsAny(sentence, "{}") || strings.Contains(sentence, "module") ||
			strings.Contains(sentence, "npm") || strings.Contains(sentence, "Terraform") {
			t.Errorf("%s speaks of another table: %q", code, sentence)
		}
	}
	for _, code := range []warnCode{warnLockfileMalformed, warnLockfileUnsupported,
		warnLockfileTooManyValues, warnLockfileNumberUnreadable, warnLockfileSyncRefused, warnEntriesTruncated,
		warnEntriesDropped, warnValuesDropped, warnValuesUnchecked, warnPipfileTooManyValues,
		warnPipfileNumberUnreadable, warnPipfileRedefinition, warnLockfileMisread, warnPipfileMisread,
		warnLockfileFormUnmodeled} {
		if warnSentences[code] == "" {
			t.Errorf("%s has no sentence", code)
		}
	}
}

// TestPublicationRules covers each column rule that publish applies.
func TestPublicationRules(t *testing.T) {
	r := publish(row{UserID: "not-an-id", Entry: lockEntry{Name: "bad name", Version: "1.0",
		SourceFile: "../x", LockfileVersion: "one", Relationship: "direct", DependencyType: "peer",
		Groups: []string{"dev", "bad group"}, Kind: "svn", Host: "Example.COM",
		HashesRecorded: true, Hashes: []string{"sha256:short", wheelHash}}})
	for _, column := range []string{"user_id", "package_name", "version", "source_file", "source",
		"lockfile_version", "relationship", "dependency_type", "resolved_kind", "resolved_host"} {
		if r[column] != "" {
			t.Errorf("%s = %q, a value outside its form was reported", column, r[column])
		}
	}
	if r["dependency_groups"] != "dev" || r["hash_count"] != "1" || r["hashes"] != wheelHash ||
		r["hashes_recorded"] != "1" {
		t.Errorf("groups %q, hashes %q (%q), want only the well-formed ones", r["dependency_groups"],
			r["hashes"], r["hash_count"])
	}
	finding := projectscan.Warning{Code: projectscan.WarnSourceUnreadable}
	rendered := finding.Render(warnSentences)
	if got := publish(row{SourceFile: uvLockFile, Warning: finding}); got["warning"] != uvLockFile+": "+rendered ||
		got["source"] != "" {
		t.Errorf("a finding about the lock file = %v, want the file prefix and no source", got)
	}
	home := filepath.Join(t.TempDir(), "alice")
	if got := publish(row{Home: home, ProjectPath: filepath.Join(home, "repo --token=opaque")})["project_path"]; got !=
		filepath.Join(home, "repo --token=[REDACTED]") {
		t.Errorf("project_path = %q, want the credential assignment redacted", got)
	}
}

// TestEachLockFileHasItsOwnRows: a project's lock files are each listed, told apart by
// source_file, and a finding about one leaves the other's rows complete.
func TestEachLockFileHasItsOwnRows(t *testing.T) {
	poetry := poetryLock("2.1", poetryPackage("requests", "2.32.3", `groups = ["main"]`, poetryFiles))
	pipenv := `{"_meta": {"hash": {}, "requires": {}, "pipfile-spec": 6, "sources": [{"name": "pypi", "url": "https://pypi.org/simple"}]},` +
		` "default": {"requests": {"version": "==2.32.3", "index": "pypi"}}, "develop": {}}`
	home, _ := projectWith(t, map[string]string{uvLockFile: uvLock(uvRegistry("requests", "2.32.3")),
		poetryLockFile: poetry, pipenvLockFile: pipenv})
	rows := run(t, roster(map[string]string{"alice": home}), table.QueryContext{})
	if got := packages(rows); len(got) != 3 || got[0] != "requests@2.32.3 Pipfile.lock" ||
		got[1] != "requests@2.32.3 poetry.lock" || got[2] != "requests@2.32.3 uv.lock" {
		t.Errorf("packages = %v, want one row from each lock file", got)
	}
	for _, r := range rows {
		if r["source_file"] == poetryLockFile && (r["lockfile_version"] != "2.1" ||
			r["dependency_groups"] != "main" || r["relationship"] != "") {
			t.Errorf("poetry row = %v", r)
		}
		if r["source_file"] == pipenvLockFile && (r["lockfile_version"] != "6" ||
			r["dependency_groups"] != "default" || r["resolved_host"] != "pypi.org") {
			t.Errorf("pipenv row = %v", r)
		}
	}

	home, _ = projectWith(t, map[string]string{poetryLockFile: poetryLock("2.1",
		poetryPackage("requests", "2.32.3", `groups = ["main"]`, poetryFiles)) + "tool-note = 1e999\n"})
	rows = run(t, roster(map[string]string{"alice": home}), table.QueryContext{})
	unreadable := warnings(rows)
	if len(unreadable) != 1 || !strings.HasPrefix(unreadable[0],
		poetryLockFile+": "+warnSentences[warnLockfileNumberUnreadable]) || len(packages(rows)) != 0 {
		t.Errorf("warnings = %v, want one python_lockfile_number_unreadable about poetry.lock", unreadable)
	}

	// A Pipfile.lock with a null develop, which pipenv sync refuses and pipenv install rewrites,
	// lists its packages with a row of its own, and its rows are incomplete.
	home, _ = projectWith(t, map[string]string{uvLockFile: uvLock(uvRegistry("idna", "3.10")),
		pipenvLockFile: `{"_meta": {"hash": {}, "requires": {}, "pipfile-spec": 6, "sources": [` +
			`{"name": "pypi", "url": "https://pypi.org/simple"}]}, "default": {"requests": ` +
			`{"version": "==2.32.3"}}, "develop": null}`})
	rows = run(t, roster(map[string]string{"alice": home}), table.QueryContext{})
	refused := warnings(rows)
	if len(refused) != 1 || !strings.HasPrefix(refused[0], pipenvLockFile+": "+warnSentences[warnLockfileSyncRefused]) ||
		len(packages(rows)) != 2 {
		t.Errorf("warnings = %v, packages = %v, want one python_lockfile_sync_refused about Pipfile.lock "+
			"and both packages", refused, packages(rows))
	}
	for _, r := range rows {
		if r["package_name"] != "" && (r["scan_complete"] == "1") != (r["source_file"] == uvLockFile) {
			t.Errorf("row = %v, want only the Pipfile.lock row incomplete", r)
		}
	}

	// With two sources, the listing for the Pipfile's setting takes the place of the first one, and
	// the row and the incomplete rows stay, whatever the Pipfile says and with none.
	for _, pipfile := range []string{"", "[pipenv]\n", "[pipenv]\ninstall_search_all_sources = true\n", "[["} {
		files := map[string]string{pipenvLockFile: `{"_meta": {"hash": {}, "requires": {}, ` +
			`"pipfile-spec": 6, "sources": [{"name": "pypi", "url": "https://pypi.org/simple"}, ` +
			`{"name": "corp", "url": "https://corp.example/simple"}]}, "default": null, "develop": ` +
			`{"requests": {"version": "==2.32.3", "index": "corp"}}}`}
		if pipfile != "" {
			files[pipfileFile] = pipfile
		}
		home, _ = projectWith(t, files)
		rows = run(t, roster(map[string]string{"alice": home}), table.QueryContext{})
		noted := slices.ContainsFunc(warnings(rows), func(warning string) bool {
			return strings.HasPrefix(warning, pipenvLockFile+": "+warnSentences[warnLockfileSyncRefused])
		})
		if !noted || len(packages(rows)) != 1 || slices.ContainsFunc(rows, func(r map[string]string) bool {
			return r["package_name"] != "" && r["scan_complete"] != "0"
		}) {
			t.Errorf("Pipfile %q: %v, want requests incomplete and python_lockfile_sync_refused",
				pipfile, rows)
		}
	}

	home, _ = projectWith(t, map[string]string{uvLockFile: uvLock(uvRegistry("idna", "3.10")),
		poetryLockFile: "[[package]\n"})
	rows = run(t, roster(map[string]string{"alice": home}), table.QueryContext{})
	got := warnings(rows)
	if len(got) != 1 || !strings.HasPrefix(got[0], poetryLockFile+": "+warnSentences[warnLockfileMalformed]) {
		t.Errorf("warnings = %v, want one python_lockfile_malformed about poetry.lock", got)
	}
	if listed := packages(rows); len(listed) != 1 || listed[0] != "idna@3.10 "+uvLockFile {
		t.Errorf("packages = %v, want idna from uv.lock only", listed)
	}
	for _, r := range rows {
		if r["package_name"] != "" && r["scan_complete"] != "1" {
			t.Errorf("a malformed poetry.lock marked the uv.lock row incomplete: %v", r)
		}
	}
}

// TestPipfileSearchAllSources: a named index's host in a Pipfile.lock with several sources is
// reported only when the Pipfile beside it was read and leaves `install_search_all_sources` off,
// and is otherwise withheld and counted, with a row about a Pipfile that could not be parsed. A
// lock file with one source reports its host for a package pipenv's lookup reaches whatever the
// Pipfile says, and for any other only when the Pipfile sets the setting, as pipenv then skips
// the lookup, and a uv.lock beside them keeps its own completeness.
func TestPipfileSearchAllSources(t *testing.T) {
	lock := func(sources string) string {
		return `{"_meta": {"hash": {}, "requires": {}, "pipfile-spec": 6, "sources": [` + sources + `]}, "default": ` +
			`{"requests": {"version": "==2.32.3", "index": "pypi"}}, "develop": {}}`
	}
	two := lock(`{"name": "pypi", "url": "https://pypi.org/simple"}, ` +
		`{"name": "corp", "url": "https://pypi.corp.example.com/simple"}`)
	one := lock(`{"name": "pypi", "url": "https://pypi.org/simple"}`)
	userinfo := lock(`{"name": "pypi", "url": "https://user@pypi.org/simple"}, ` +
		`{"name": "corp", "url": "https://pypi.corp.example.com/simple"}`)
	misnamed := lock(`{"name": "other", "url": "https://pypi.org/simple"}`)
	off := "[pipenv]\ninstall_search_all_sources = false\n"
	for name, testCase := range map[string]struct {
		lock, pipfile string
		host          string
		warnings      []string
	}{
		// The userinfo dropped with the setting off counts as many values as the host withheld
		// with it on.
		"userinfo, setting off":           {userinfo, off, "pypi.org", []string{"values"}},
		"userinfo, malformed":             {userinfo, "[pipenv\n", "", []string{"unusable", "values"}},
		"setting off":                     {two, off, "pypi.org", nil},
		"no pipenv table":                 {two, "[packages]\nrequests = \"*\"\n", "pypi.org", nil},
		"setting on":                      {two, "[pipenv]\ninstall_search_all_sources = true\n", "", []string{"values"}},
		"setting a string":                {two, "[pipenv]\ninstall_search_all_sources = \"false\"\n", "", []string{"values"}},
		"no Pipfile":                      {two, "", "", []string{"values"}},
		"malformed":                       {two, "[pipenv\n", "", []string{"unusable", "values"}},
		"one source":                      {one, "", "pypi.org", nil},
		"too large":                       {two, strings.Repeat("#", maxLockfileSize+1), "", []string{"values", "large"}},
		"one source, on":                  {one, "[pipenv]\ninstall_search_all_sources = true\n", "pypi.org", nil},
		"one misnamed source, on":         {misnamed, "[pipenv]\ninstall_search_all_sources = true\n", "pypi.org", nil},
		"one misnamed source, off":        {misnamed, off, "", []string{"values"}},
		"one misnamed source, no Pipfile": {misnamed, "", "", []string{"values"}},
		"one misnamed source, malformed":  {misnamed, "[pipenv\n", "", []string{"unusable", "values"}},
	} {
		files := map[string]string{pipenvLockFile: testCase.lock, uvLockFile: uvLock(
			"[[package]]\nname = \"six\"\nversion = \"1.16.0\"\nsource = { registry = \"https://pypi.org/simple\" }\n")}
		if testCase.pipfile != "" {
			files[pipfileFile] = testCase.pipfile
		}
		home, _ := projectWith(t, files)
		rows := run(t, roster(map[string]string{"alice": home}), table.QueryContext{})
		var want []string
		for _, code := range testCase.warnings {
			switch code {
			case "values":
				want = append(want, pipenvLockFile+": "+warnSentences[warnValuesDropped])
			case "large":
				want = append(want, pipfileFile+": "+warnSentences[projectscan.WarnSourceTooLarge])
			case "unusable":
				want = append(want, pipfileFile+": "+warnSentences[projectscan.WarnSourceUnusable])
			}
		}
		got := warnings(rows)
		if len(got) != len(want) {
			t.Errorf("%s: warnings = %v, want %d", name, got, len(want))
		}
		for index := range min(len(got), len(want)) {
			if !strings.HasPrefix(got[index], want[index]) {
				t.Errorf("%s: warning %q, want %q", name, got[index], want[index])
			}
		}
		complete := "1"
		if len(testCase.warnings) > 0 {
			complete = "0"
		}
		found := map[string]int{}
		for _, r := range rows {
			found[r["package_name"]]++
			switch r["package_name"] {
			case "requests":
				// A package pipenv's lookup does not reach has no kind.
				kind := kindRemote
				if testCase.lock == misnamed && testCase.host == "" {
					kind = ""
				}
				if r["resolved_host"] != testCase.host || r["resolved_kind"] != kind ||
					r["scan_complete"] != complete {
					t.Errorf("%s: row = %v, want host %q", name, r, testCase.host)
				}
			case "six":
				if r["source_file"] != uvLockFile || r["scan_complete"] != "1" {
					t.Errorf("%s: uv.lock row = %v, want complete", name, r)
				}
			}
		}
		if found["requests"] != 1 || found["six"] != 1 {
			t.Errorf("%s: rows %v, want one requests and one six", name, found)
		}
	}
}

// TestPipfileSearchAllTruncation: a Pipfile.lock's truncation is the one of the listing the
// Pipfile selects, so copies of each pin in `default` and `develop` from two indexes, which fill
// the row cap with the setting off and are one row each with it on, are not truncated with it on.
func TestPipfileSearchAllTruncation(t *testing.T) {
	var built strings.Builder
	built.WriteString(`{"_meta": {"hash": {}, "requires": {}, "pipfile-spec": 6, "sources": [{"name": "pypi", "url": ` +
		`"https://pypi.org/simple"}, {"name": "corp", "url": "https://pypi.corp.example.com/simple"}]}`)
	for _, category := range [][2]string{{"default", "pypi"}, {"develop", "corp"}} {
		built.WriteString(`, "` + category[0] + `": {`)
		for index := range maxEntriesPerFile/2 + 1 {
			if index > 0 {
				built.WriteString(", ")
			}
			built.WriteString(`"p` + strconv.Itoa(index) + `": {"version": "==1.0", "index": "` +
				category[1] + `"}`)
		}
		built.WriteString("}")
	}
	built.WriteString("}")
	home, _ := projectWith(t, map[string]string{pipenvLockFile: built.String(),
		pipfileFile: "[pipenv]\ninstall_search_all_sources = true\n"})
	rows := run(t, roster(map[string]string{"alice": home}), table.QueryContext{})
	listed := 0
	for _, r := range rows {
		if r["package_name"] != "" {
			listed++
		}
	}
	for _, warning := range warnings(rows) {
		if strings.Contains(warning, warnSentences[warnEntriesTruncated][:20]) {
			t.Errorf("warning %q with every row listed", warning)
		}
	}
	if listed != maxEntriesPerFile/2+1 {
		t.Errorf("%d rows, want %d", listed, maxEntriesPerFile/2+1)
	}
}

// TestPoetryLegacyHostCountedPerRow: two rows of one name, version and host, kept apart by their
// hashes, each have their withheld host counted, one of them already for the credential in its
// url (Gemini).
func TestPoetryLegacyHostCountedPerRow(t *testing.T) {
	record := func(url, digit string) string {
		return "[[package]]\nname = \"demo\"\nversion = \"1.0\"\ndescription = \"\"\noptional = false\n" +
			"python-versions = \">=3.9\"\ngroups = [\"main\"]\nfiles = [{file = \"demo-1.0.tar.gz\", " +
			"hash = \"sha256:" + strings.Repeat(digit, 64) + "\"}]\n\n[package.source]\ntype = \"legacy\"\n" +
			"url = \"" + url + "\"\nreference = \"corp\"\n\n"
	}
	lock := record("https://alice@pypi.corp.example.com/simple", "a") +
		record("https://pypi.corp.example.com/simple", "b") +
		"[metadata]\nlock-version = \"2.1\"\npython-versions = \">=3.9\"\ncontent-hash = \"abc\"\n"
	home, _ := projectWith(t, map[string]string{poetryLockFile: lock})
	rows := run(t, roster(map[string]string{"alice": home}), table.QueryContext{})
	want := poetryLockFile + ": " + warnSentences[warnValuesDropped] + " [count=2]"
	if got := warnings(rows); len(got) != 1 || got[0] != want {
		t.Errorf("warnings = %v, want %q", got, want)
	}
	listed := 0
	for _, r := range rows {
		if r["package_name"] == "demo" {
			listed++
			if r["resolved_host"] != "" {
				t.Errorf("row = %v, want the host withheld", r)
			}
		}
	}
	if listed != 2 {
		t.Errorf("%d demo rows, want two", listed)
	}
}

// TestPoetryLegacyHostFromPyproject: Poetry 2.5.3 installs a `legacy` package from the source its
// `reference` names in pyproject.toml's `[[tool.poetry.source]]`, so the lock file's host is
// reported only when pyproject.toml lists its sources in a strict form Poetry reads and the one
// source the reference names has the lock file's URL, with `/` trimmed from the end, and is
// otherwise withheld and counted, as is a project whose name or version Poetry refuses (CodeRabbit,
// Grok, Gemini).
func TestPoetryLegacyHostFromPyproject(t *testing.T) {
	lockWith := func(source string) string {
		return "[[package]]\nname = \"demo\"\nversion = \"1.0\"\ndescription = \"\"\noptional = false\n" +
			"python-versions = \">=3.9\"\ngroups = [\"main\"]\nfiles = []\n\n[package.source]\n" +
			source + "\n\n" +
			"[metadata]\nlock-version = \"2.1\"\npython-versions = \">=3.9\"\ncontent-hash = \"abc\"\n"
	}
	corpSource := "type = \"legacy\"\nurl = \"https://pypi.corp.example.com/simple\"\nreference = \"corp\""
	lock := lockWith(corpSource)
	source := func(fields string) string {
		return "[tool.poetry]\npackage-mode = false\n\n[[tool.poetry.source]]\n" + fields + "\n"
	}
	corp := `name = "corp"` + "\n" + `url = "https://pypi.corp.example.com/simple"`
	for name, testCase := range map[string]struct {
		pyproject string
		host      string
	}{
		"matching source":                        {source(corp + "\npriority = \"supplemental\""), "pypi.corp.example.com"},
		"name in another case":                   {source(`name = "Corp"` + "\n" + `url = "https://pypi.corp.example.com/simple/"`), "pypi.corp.example.com"},
		"inline source list":                     {"[tool.poetry]\npackage-mode = false\nsource = [{ name = \"corp\", url = \"https://pypi.corp.example.com/simple\" }]\n", "pypi.corp.example.com"},
		"package mode, no name":                  {"[tool.poetry]\nsource = [{ name = \"corp\", url = \"https://pypi.corp.example.com/simple\" }]\n", ""},
		"package mode, project name and version": {"[project]\nname = \"app\"\nversion = \"1.0\"\n\n[tool.poetry]\n\n[[tool.poetry.source]]\n" + corp + "\n", "pypi.corp.example.com"},
		"package mode, no version":               {"[tool.poetry]\nname = \"app\"\n\n[[tool.poetry.source]]\n" + corp + "\n", ""},
		"package mode, empty version":            {"[project]\nname = \"app\"\nversion = \"\"\n\n[tool.poetry]\nversion = \"\"\n\n[[tool.poetry.source]]\n" + corp + "\n", ""},
		"package mode not a boolean":             {"[tool.poetry]\npackage-mode = 0\n\n[[tool.poetry.source]]\n" + corp + "\n", ""},
		"no package mode, project with no name":  {"[project]\n[tool.poetry]\npackage-mode = false\n\n[[tool.poetry.source]]\n" + corp + "\n", ""},
		"no package mode, project name only":     {"[project]\nname = \"app\"\n\n[tool.poetry]\npackage-mode = false\n\n[[tool.poetry.source]]\n" + corp + "\n", "pypi.corp.example.com"},
		"no package mode, empty version":         {"[tool.poetry]\npackage-mode = false\nversion = \"\"\n\n[[tool.poetry.source]]\n" + corp + "\n", ""},
		"no package mode, name not a string":     {"[tool.poetry]\npackage-mode = false\nname = 123\n\n[[tool.poetry.source]]\n" + corp + "\n", ""},
		"project version empty":                  {"[project]\nname = \"app\"\nversion = \"\"\n\n[tool.poetry]\nversion = \"1.0\"\n\n[[tool.poetry.source]]\n" + corp + "\n", ""},
		"project with no name":                   {"[project]\nversion = \"1.0\"\n\n[tool.poetry]\nname = \"app\"\n\n[[tool.poetry.source]]\n" + corp + "\n", ""},
		"project name not a name":                {"[project]\nname = \"bad name!\"\nversion = \"1.0\"\n\n[tool.poetry]\n\n[[tool.poetry.source]]\n" + corp + "\n", ""},
		"version not PEP 440":                    {"[tool.poetry]\nname = \"app\"\nversion = \"not-a-ver\"\n\n[[tool.poetry.source]]\n" + corp + "\n", ""},
		"poetry name and version":                {"[tool.poetry]\nname = \"app\"\nversion = \"v1.0.post1\"\n\n[[tool.poetry.source]]\n" + corp + "\n", "pypi.corp.example.com"},
		"project dependencies not an array":      {"[project]\nname = \"app\"\nversion = \"1.0\"\ndependencies = 42\n\n[[tool.poetry.source]]\n" + corp + "\n", ""},
		"project dependencies":                   {"[project]\nname = \"app\"\nversion = \"1.0\"\ndependencies = [\"demo==1.0\"]\n\n[[tool.poetry.source]]\n" + corp + "\n", ""},
		"project requires-python not a string":   {"[project]\nname = \"app\"\nversion = \"1.0\"\nrequires-python = 42\n\n[[tool.poetry.source]]\n" + corp + "\n", ""},
		"project description not a string":       {"[project]\nname = \"app\"\nversion = \"1.0\"\ndescription = 42\n\n[[tool.poetry.source]]\n" + corp + "\n", ""},
		"project description":                    {"[project]\nname = \"app\"\nversion = \"1.0\"\ndescription = \"An app\"\n\n[[tool.poetry.source]]\n" + corp + "\n", "pypi.corp.example.com"},
		"project description with a line feed":   {"[project]\nname = \"app\"\nversion = \"1.0\"\ndescription = \"a\\nb\"\n\n[[tool.poetry.source]]\n" + corp + "\n", "pypi.corp.example.com"},
		"poetry description with a line feed":    {"[tool.poetry]\nname = \"app\"\nversion = \"1.0\"\ndescription = \"a\\nb\"\n\n[[tool.poetry.source]]\n" + corp + "\n", ""},
		"poetry dependencies":                    {"[tool.poetry]\nname = \"app\"\nversion = \"1.0\"\n\n[tool.poetry.dependencies]\npython = \"^3.9\"\n\n[[tool.poetry.source]]\n" + corp + "\n", ""},
		"dependency groups":                      {"dependency-groups = {}\n\n[tool.poetry]\nname = \"app\"\nversion = \"1.0\"\n\n[[tool.poetry.source]]\n" + corp + "\n", ""},
		"other tables Poetry does not read":      {"[build-system]\nrequires = 1\n\n[tool.ruff]\nline-length = \"x\"\n\n[tool.poetry]\nname = \"app\"\nversion = \"1.0\"\n\n[[tool.poetry.source]]\n" + corp + "\n", "pypi.corp.example.com"},
		"project version past the int limit":     {"[project]\nname = \"app\"\nversion = \"1." + strings.Repeat("9", 4301) + "\"\n\n[[tool.poetry.source]]\n" + corp + "\n", ""},
		"poetry version past 640 digits":         {"[tool.poetry]\nname = \"app\"\nversion = \"1.0+" + strings.Repeat("1", 641) + "\"\n\n[[tool.poetry.source]]\n" + corp + "\n", ""},
		"version of 640 digits":                  {"[tool.poetry]\nname = \"app\"\nversion = \"1." + strings.Repeat("1", 640) + "\"\n\n[[tool.poetry.source]]\n" + corp + "\n", "pypi.corp.example.com"},
		"second source, empty url":               {source(corp) + "\n[[tool.poetry.source]]\nname = \"other\"\nurl = \"\"\n", ""},
		"second source, no scheme":               {source(corp) + "\n[[tool.poetry.source]]\nname = \"other\"\nurl = \"x.example.com/simple\"\n", ""},
		"second source, space in url":            {source(corp) + "\n[[tool.poetry.source]]\nname = \"other\"\nurl = \"https://x.example.com/a b\"\n", ""},
		"second source, open bracket":            {source(corp) + "\n[[tool.poetry.source]]\nname = \"other\"\nurl = \"http://[::1\"\n", ""},
		"second source, IPv4 in brackets":        {source(corp) + "\n[[tool.poetry.source]]\nname = \"other\"\nurl = \"http://[127.0.0.1]/simple\"\n", ""},
		"second source, file url":                {source(corp) + "\n[[tool.poetry.source]]\nname = \"other\"\nurl = \"file:///srv/simple\"\n", "pypi.corp.example.com"},
		"project not a table":                    {"project = 1\n\n[tool.poetry]\npackage-mode = false\n\n[[tool.poetry.source]]\n" + corp + "\n", ""},
		"no pyproject.toml":                      {"", ""},
		"no sources":                             {"[tool.poetry]\npackage-mode = false\n", ""},
		"another host":                           {source(`name = "corp"` + "\n" + `url = "https://mirror.example.com/simple"`), ""},
		"another name":                           {source(`name = "other"` + "\n" + `url = "https://pypi.corp.example.com/simple"`), ""},
		"unknown key":                            {source(corp + "\nverify_ssl = true"), ""},
		"unknown priority":                       {source(corp + "\npriority = \"default\""), ""},
		"two sources alike":                      {source(corp) + "\n[[tool.poetry.source]]\nname = \"CORP\"\nurl = \"https://x.example.com/simple\"\n", ""},
		"source with no url":                     {source(`name = "corp"`), ""},
		"byte order mark":                        {"\xef\xbb\xbf" + source(corp), ""},
		"not TOML":                               {"[tool.poetry\n", ""},
		"source as one table":                    {"[tool.poetry.source]\nname = \"corp\"\nurl = \"https://pypi.corp.example.com/simple\"\n", ""},
		"url with credentials":                   {source(`name = "corp"` + "\n" + `url = "https://user:pass@pypi.corp.example.com/simple"`), ""},
		"another path":                           {source(`name = "corp"` + "\n" + `url = "https://pypi.corp.example.com/other"`), ""},
		"another scheme":                         {source(`name = "corp"` + "\n" + `url = "http://pypi.corp.example.com/simple"`), ""},
		"slashes trimmed":                        {source(`name = "corp"` + "\n" + `url = "https://pypi.corp.example.com/simple///"`), "pypi.corp.example.com"},
		"empty name":                             {source(corp) + "\n[[tool.poetry.source]]\nname = \"\"\nurl = \"https://x.example.com/simple\"\n", ""},
		"name past ASCII":                        {source(corp) + "\n[[tool.poetry.source]]\nname = \"caf\u00e9\"\n", ""},
		"pypi with a url":                        {source(corp) + "\n[[tool.poetry.source]]\nname = \"PyPI\"\nurl = \"https://x.example.com/simple\"\n", ""},
		"pypi and corp explicit": {source(corp+"\npriority = \"explicit\"") +
			"\n[[tool.poetry.source]]\nname = \"pypi\"\npriority = \"explicit\"\n", ""},
		"corp explicit only": {source(corp + "\npriority = \"explicit\""), "pypi.corp.example.com"},
		"pypi primary":       {source(corp+"\npriority = \"explicit\"") + "\n[[tool.poetry.source]]\nname = \"pypi\"\n", "pypi.corp.example.com"},
		"no reference":       {source(`name = ""` + "\n" + `url = "https://pypi.corp.example.com/simple"`), ""},
	} {
		// The lock record with no reference is withheld whatever pyproject.toml says, so it
		// has no pyproject.toml row either.
		readUnconfirmed := map[string]struct{}{"no sources": {}, "another host": {}, "another name": {},
			"url with credentials": {}, "another path": {}, "another scheme": {}, "no reference": {}}
		files := map[string]string{poetryLockFile: lock}
		if name == "no reference" {
			files[poetryLockFile] = lockWith("type = \"legacy\"\nurl = \"https://pypi.corp.example.com/simple\"")
		}
		if testCase.pyproject != "" {
			files["pyproject.toml"] = testCase.pyproject
		}
		home, _ := projectWith(t, files)
		rows := run(t, roster(map[string]string{"alice": home}), table.QueryContext{})
		var want []string
		complete := "1"
		if testCase.host == "" {
			want = []string{poetryLockFile + ": " + warnSentences[warnValuesDropped]}
			complete = "0"
			// A pyproject.toml read in the form the table checks that still does not confirm
			// the host has no row of its own, and one outside that form is reported.
			if _, confirmable := readUnconfirmed[name]; !confirmable && testCase.pyproject != "" {
				want = append(want, pyprojectFile+": "+warnSentences[projectscan.WarnSourceUnusable])
			}
		}
		got := warnings(rows)
		matched := len(got) == len(want)
		for _, prefix := range want {
			matched = matched && slices.ContainsFunc(got, func(warning string) bool {
				return strings.HasPrefix(warning, prefix)
			})
		}
		if !matched {
			t.Errorf("%s: warnings = %v, want %v", name, got, want)
		}
		listed := 0
		for _, r := range rows {
			if r["package_name"] != "demo" {
				continue
			}
			listed++
			if r["resolved_host"] != testCase.host || r["resolved_kind"] != kindRemote ||
				r["scan_complete"] != complete {
				t.Errorf("%s: row = %v, want host %q", name, r, testCase.host)
			}
		}
		if listed != 1 {
			t.Errorf("%s: %d demo rows, want one", name, listed)
		}
	}
}

// TestPyprojectUnusableOnlyWhenItWithholds: a pyproject.toml this table does not read in the form
// it checks is reported only when it withholds a poetry.lock host, so a lock file with no
// `legacy` package beside it has no warning row (CodeRabbit).
func TestPyprojectUnusableOnlyWhenItWithholds(t *testing.T) {
	lock := "[[package]]\nname = \"demo\"\nversion = \"1.0\"\ndescription = \"\"\noptional = false\n" +
		"python-versions = \">=3.9\"\ngroups = [\"main\"]\nfiles = []\n\n" +
		"[metadata]\nlock-version = \"2.1\"\npython-versions = \">=3.9\"\ncontent-hash = \"abc\"\n"
	home, _ := projectWith(t, map[string]string{poetryLockFile: lock, pyprojectFile: "[tool.poetry\n"})
	rows := run(t, roster(map[string]string{"alice": home}), table.QueryContext{})
	if got := warnings(rows); len(got) != 0 {
		t.Errorf("warnings = %v, want none", got)
	}
}

// TestPyprojectUnusableOnlyWhenItCouldConfirm: a pyproject.toml this table does not read is
// reported only when a pyproject.toml could have confirmed a host it withholds, so a poetry.lock
// `legacy` record that no pyproject.toml confirms, one with no, an empty, a non-ASCII or a PyPI
// reference, or two records of one name, version and host whose one source has two urls, has
// only its values_dropped row (Gemini).
func TestPyprojectUnusableOnlyWhenItCouldConfirm(t *testing.T) {
	lockWith := func(sources ...string) string {
		var packages string
		for index, source := range sources {
			packages += "[[package]]\nname = \"demo\"\nversion = \"1.0\"\ndescription = \"\"\noptional = false\n" +
				"python-versions = \">=3.9\"\ngroups = [\"main\"]\nfiles = [{file = \"demo-1.0-py3-none-any.whl\", " +
				"hash = \"sha256:" + strings.Repeat(strconv.Itoa(index+1), 64) + "\"}]\n\n[package.source]\n" +
				"type = \"legacy\"\n" + source + "\n\n"
		}
		return packages + "[metadata]\nlock-version = \"2.1\"\npython-versions = \">=3.9\"\ncontent-hash = \"abc\"\n"
	}
	corp := "url = \"https://pypi.corp.example.com/simple\"\nreference = \"corp\""
	for name, testCase := range map[string]struct {
		lock   string
		report bool
	}{
		"confirmable":                {lockWith(corp), true},
		"no reference":               {lockWith("url = \"https://pypi.corp.example.com/simple\""), false},
		"empty reference":            {lockWith("url = \"https://pypi.corp.example.com/simple\"\nreference = \"\""), false},
		"reference not a string":     {lockWith("url = \"https://pypi.corp.example.com/simple\"\nreference = 1"), false},
		"reference past ASCII":       {lockWith("url = \"https://pypi.corp.example.com/simple\"\nreference = \"caf\u00e9\""), false},
		"PyPI reference":             {lockWith("url = \"https://pypi.corp.example.com/simple\"\nreference = \"PyPI\""), false},
		"one source, two urls":       {lockWith(corp, "url = \"https://pypi.corp.example.com/other\"\nreference = \"CORP\""), false},
		"one source, slashes differ": {lockWith(corp, "url = \"https://pypi.corp.example.com/simple//\"\nreference = \"CORP\""), true},
	} {
		home, _ := projectWith(t, map[string]string{poetryLockFile: testCase.lock, pyprojectFile: "[tool.poetry\n"})
		rows := run(t, roster(map[string]string{"alice": home}), table.QueryContext{})
		got := warnings(rows)
		reported := slices.ContainsFunc(got, func(warning string) bool {
			return strings.HasPrefix(warning, pyprojectFile+": ")
		})
		dropped := slices.ContainsFunc(got, func(warning string) bool {
			return strings.HasPrefix(warning, poetryLockFile+": "+warnSentences[warnValuesDropped])
		})
		if reported != testCase.report || !dropped {
			t.Errorf("%s: warnings = %v, want the pyproject.toml row %v and values_dropped", name, got,
				testCase.report)
		}
	}
}

// TestPoetryLegacyConfirmedOncePerKey: rows of one name, version and host, kept apart by their
// hashes, have each key's records confirmed once, so 2,000 records whose uppercase reference
// each confirmation lowers allocate in proportion to the records, not their square (Sol).
func TestPoetryLegacyConfirmedOncePerKey(t *testing.T) {
	if raceEnabled {
		t.Skip("the race detector inflates allocation, so the run without it checks this")
	}
	const count = 2000
	url := "https://pypi.corp.example.com/simple"
	key := poetryLegacyKey("demo", "1.0", "pypi.corp.example.com")
	legacy := poetryLegacySources{checks: map[string][]poetryLegacyCheck{}}
	entries := make([]lockEntry, count)
	for index := range entries {
		legacy.checks[key] = append(legacy.checks[key],
			poetryLegacyCheck{reference: strings.Repeat("A", 200), url: url, valid: true})
		entries[index] = lockEntry{Name: "demo", Version: "1.0", Kind: kindRemote,
			Host: "pypi.corp.example.com"}
	}
	sources := pyprojectSources{read: true, urls: map[string]string{strings.Repeat("a", 200): url}}
	allocations := testing.AllocsPerRun(1, func() {
		kept, dropped, _ := legacy.withhold(entries, sources)
		if dropped != 0 || kept[0].Host == "" {
			t.Fatalf("dropped %d, host %q, want the host confirmed", dropped, kept[0].Host)
		}
	})
	if allocations > 4*count {
		t.Errorf("%.0f allocations for %d records, want at most %d", allocations, count, 4*count)
	}
}

// TestPyprojectSourceURLTrimmedOnce: a source URL's final `/` are removed when pyproject.toml is
// read, so confirming each of many packages against a URL ending in a long run of `/` does not
// scan the run again per package (Sol).
func TestPyprojectSourceURLTrimmedOnce(t *testing.T) {
	url := "https://pypi.corp.example.com/simple"
	sources := parsePyproject([]byte("[tool.poetry]\npackage-mode = false\n\n[[tool.poetry.source]]\n" +
		"name = \"corp\"\nurl = \"" + url + strings.Repeat("/", 4096) + "\"\n"))
	if !sources.read || sources.urls["corp"] != url {
		t.Fatalf("read %v, corp url of %d bytes, want %q", sources.read, len(sources.urls["corp"]), url)
	}
	check := poetryLegacyCheck{reference: "corp", url: url + "/", valid: true}
	if !check.confirms(sources) {
		t.Errorf("%+v does not confirm %q", check, url)
	}
}

// TestPoetryLegacyHostOnlyOnRemoteRows: a git record with the name, version and host of an
// unconfirmed `legacy` record keeps its host, as Poetry looks up no pyproject.toml source for it,
// and a git row whose url credential was already counted does not offset the legacy row's count
// (Gemini, Grok).
func TestPoetryLegacyHostOnlyOnRemoteRows(t *testing.T) {
	record := func(source string) string {
		return "[[package]]\nname = \"demo\"\nversion = \"1.0\"\ndescription = \"\"\noptional = false\n" +
			"python-versions = \">=3.9\"\ngroups = [\"main\"]\nfiles = []\n\n[package.source]\n" + source + "\n\n"
	}
	legacySource := "type = \"legacy\"\nurl = \"https://index.example.com/simple\"\nreference = \"corp\""
	gitSource := func(user string) string {
		return "type = \"git\"\nurl = \"https://" + user + "index.example.com/demo.git\"\nreference = \"main\"\n" +
			"resolved_reference = \"0123456789abcdef0123456789abcdef01234567\""
	}
	meta := "[metadata]\nlock-version = \"2.1\"\npython-versions = \">=3.9\"\ncontent-hash = \"abc\"\n"
	for name, testCase := range map[string]struct {
		git, gitHost string
		count        string
	}{
		"git row":                 {gitSource(""), "index.example.com", "1"},
		"git row with a password": {gitSource("alice:secret@"), "index.example.com", "2"},
	} {
		home, _ := projectWith(t, map[string]string{poetryLockFile: record(legacySource) + record(testCase.git) + meta})
		rows := run(t, roster(map[string]string{"alice": home}), table.QueryContext{})
		want := poetryLockFile + ": " + warnSentences[warnValuesDropped] + " [count=" + testCase.count + "]"
		if got := warnings(rows); len(got) != 1 || got[0] != want {
			t.Errorf("%s: warnings = %v, want %q", name, got, want)
		}
		hosts := map[string]string{}
		for _, r := range rows {
			if r["package_name"] == "demo" {
				hosts[r["resolved_kind"]] = r["resolved_host"]
			}
		}
		if len(hosts) != 2 || hosts[kindRemote] != "" || hosts["git"] != testCase.gitHost {
			t.Errorf("%s: hosts by kind = %v, want remote withheld and git %q", name, hosts, testCase.gitHost)
		}
	}
}
