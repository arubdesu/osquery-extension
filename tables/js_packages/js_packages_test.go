package js_packages

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"reflect"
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

// minimalLock is a version 3 package-lock.json with one package.
func minimalLock(name, version string) string {
	return `{"lockfileVersion": 3, "packages": {"": {"dependencies": {"` + name + `": "^1"}},
	  "node_modules/` + name + `": {"version": "` + version + `", "resolved": "https://registry.npmjs.org/` +
		name + `/-/` + name + `-` + version + `.tgz", "integrity": "` + integrityA + `"}}}`
}

// projectWith writes a project containing the given files and records it in Claude Code's list.
func projectWith(t *testing.T, files map[string]string) (home, project string) {
	t.Helper()
	home = filepath.Join(t.TempDir(), "alice")
	project = filepath.Join(home, "web")
	for name, content := range files {
		testutil.WriteFile(t, filepath.Join(project, name), content)
	}
	claudeList(t, home, project)
	return home, project
}

// TestListsPackagesFromARecordedProject: a recorded project's lockfile is listed under the
// account that recorded it, with every column the table reports.
func TestListsPackagesFromARecordedProject(t *testing.T) {
	home, project := projectWith(t, map[string]string{packageLockFile: npmV3})
	other := filepath.Join(home, "notes")
	testutil.WriteFile(t, filepath.Join(other, "README"), "no lockfile")
	claudeList(t, home, project, other, filepath.Join(home, "deleted"))

	rows := run(t, roster(map[string]string{"alice": home}), table.QueryContext{})
	if len(rows) != 10 || len(warnings(rows)) != 0 {
		t.Fatalf("rows = %d, warnings %v, want the ten packages and no warning for a project without a lockfile",
			len(rows), warnings(rows))
	}
	byName := map[string]map[string]string{}
	for _, r := range rows {
		byName[r["package_name"]] = r
	}
	for column, want := range map[string]string{
		"package_name": "lodash", "version": "4.17.21", "relationship": "direct_root",
		"dependency_type": "prod", "source": "lockfile", "source_file": packageLockFile, "lockfile_version": "3", "resolved_kind": "remote",
		"resolved_host": "registry.npmjs.org", "patched": "0", "has_install_script": "0",
		"project_path": project, "user": "alice", "uid": wantUID,
		"user_id": ownerID(), "integrity_recorded": "1", "integrity": integrityA, "scan_complete": "1", "warning": "",
	} {
		if got := byName["lodash"][column]; got != want {
			t.Errorf("%s = %q, want %q", column, got, want)
		}
	}
	if len(byName["lodash"]) != len(JSPackagesColumns()) {
		t.Errorf("a row has %d columns, the schema %d", len(byName["lodash"]), len(JSPackagesColumns()))
	}
	if got := byName["@scope/pkg"]["resolved_host"]; got != "npm.corp.example.com:8443" {
		t.Errorf("private registry host = %q", got)
	}
	if got := byName["typescript"]; got["dependency_type"] != "dev" || got["relationship"] != "direct_root" {
		t.Errorf("a dev dependency = %v", got)
	}
}

// TestEveryFormatIsReadFromTheRoot: each lockfile name is read by its own parser, a project with
// several lockfiles lists each with its source_file, and a shrinkwrap is an npm lockfile.
func TestEveryFormatIsReadFromTheRoot(t *testing.T) {
	home, _ := projectWith(t, map[string]string{
		packageLockFile: minimalLock("from-npm", "1.0.0"),
		shrinkwrapFile:  minimalLock("from-shrinkwrap", "1.0.0"),
		pnpmLockFile:    "lockfileVersion: '9.0'\npackages:\n  from-pnpm@1.0.0:\n    resolution: {integrity: " + integrityA + "}\n",
		yarnLockFile:    "# yarn lockfile v1\n\nfrom-yarn@^1:\n  version \"1.0.0\"\n",
		bunLockFile:     `{"lockfileVersion": 1, "workspaces": {"": {}}, "packages": {"from-bun": ["from-bun@1.0.0", "", {}, ""]}}`,
	})
	rows := run(t, roster(map[string]string{"alice": home}), table.QueryContext{})
	want := []string{"from-bun@1.0.0 bun.lock", "from-npm@1.0.0 package-lock.json",
		"from-pnpm@1.0.0 pnpm-lock.yaml", "from-shrinkwrap@1.0.0 npm-shrinkwrap.json", "from-yarn@1.0.0 yarn.lock"}
	if got := packages(rows); strings.Join(got, ",") != strings.Join(want, ",") || len(warnings(rows)) != 0 {
		t.Errorf("packages = %v, warnings %v, want %v", got, warnings(rows), want)
	}
	for _, r := range rows {
		if r["scan_complete"] != "1" {
			t.Errorf("a clean project has an incomplete row: %v", r)
		}
	}
}

// TestAPackageInTwoLockfilesIsARowForEach: source_file tells the rows apart.
func TestAPackageInTwoLockfilesIsARowForEach(t *testing.T) {
	home, _ := projectWith(t, map[string]string{
		packageLockFile: minimalLock("shared", "1.0.0"),
		yarnLockFile:    "# yarn lockfile v1\n\nshared@^1:\n  version \"1.0.0\"\n",
	})
	rows := run(t, roster(map[string]string{"alice": home}), table.QueryContext{})
	if got := packages(rows); len(got) != 2 || got[0] != "shared@1.0.0 package-lock.json" || got[1] != "shared@1.0.0 yarn.lock" {
		t.Errorf("packages = %v", got)
	}
}

// TestAFileDependencyIsListedAsLocal: a project with a `file:../external` dependency and no
// workspaces lists the linked package as local, and its rows are complete.
func TestAFileDependencyIsListedAsLocal(t *testing.T) {
	home, _ := projectWith(t, map[string]string{packageLockFile: `{"lockfileVersion": 3, "packages": {
	  "": {"dependencies": {"review-external": "file:../external"}},
	  "node_modules/review-external": {"resolved": "../external", "link": true},
	  "../external": {"name": "review-external", "version": "1.0.0"}}}`})
	rows := run(t, roster(map[string]string{"alice": home}), table.QueryContext{})
	if len(rows) != 1 || rows[0]["package_name"] != "review-external" || rows[0]["resolved_kind"] != "local" ||
		rows[0]["resolved_host"] != "" || rows[0]["relationship"] != "direct_root" || rows[0]["scan_complete"] != "1" {
		t.Errorf("rows = %v, want review-external, local and complete", rows)
	}
}

// TestFileFindingsReachTheTable: each reason a lockfile's listing is short is one warning row
// about the file, and the package rows beside it are marked incomplete.
func TestFileFindingsReachTheTable(t *testing.T) {
	var many strings.Builder
	many.WriteString(`{"lockfileVersion": 3, "packages": {`)
	for index := range maxEntriesPerFile + 1 {
		if index > 0 {
			many.WriteString(",")
		}
		many.WriteString(`"node_modules/p` + strconv.Itoa(index) + `": {"version": "1.0.0"}`)
	}
	many.WriteString("}}")
	for _, testCase := range []struct {
		name      string
		file      string
		content   string
		code      projectscan.Code
		listed    int
		detailed  string
		completed bool
	}{
		{"malformed npm", packageLockFile, `{"lockfileVersion": 3, "packages": {`, warnLockfileMalformed, 0, "", false},
		{"malformed with a line", packageLockFile, "{\n\"a\": }", warnLockfileMalformed, 0, "line=2", false},
		{"an unsupported npm version", packageLockFile, `{"lockfileVersion": 7}`, warnLockfileUnsupported, 0, "", false},
		{"an unsupported pnpm version", pnpmLockFile, "lockfileVersion: '12.0'\n", warnLockfileUnsupported, 0, "", false},
		{"a malformed yarn.lock", yarnLockFile, "not a lockfile:\n  version 1\n", warnLockfileMalformed, 0, "", false},
		{"a yarn.lock tab Yarn's readers disagree on", yarnLockFile,
			"__metadata:\n  version: 8\n\n\"a@npm:^1.0.0\":\n  version: 1.0.0\n  resolution: \"a@npm:1.0.0\"\n\tdependencies:\n",
			warnLockfileTabAmbiguous, 0, "line=7", false},
		{"an unterminated bun.lock comment", bunLockFile, `{"lockfileVersion": 1, /*`, warnLockfileMalformed, 0, "", false},
		{"a dropped entry", packageLockFile, `{"lockfileVersion": 3, "packages": {"node_modules/ok": {"version": "1.0.0"},
		  "node_modules/bad": {"version": "git+https://example.com/x.git"}}}`, warnEntriesDropped, 1, "count=1", false},
		{"a dropped value", packageLockFile, `{"lockfileVersion": 3, "packages": {"node_modules/ok": {"version": "1.0.0",
		  "resolved": "https://user:pw@example.com/x.tgz"}}}`, warnValuesDropped, 1, "count=1", false},
		{"a trailing comment", yarnLockFile, "# yarn lockfile v1\n\na@^1.0.0: # header\n  version \"1.0.0\" # v\n" +
			"  resolved \"https://registry.yarnpkg.com/a/-/a-1.0.0.tgz\"\n", warnCommentUnchecked, 1, "count=2", false},
		{"a devEngines range not evaluated", manifestFile, `{"packageManager": "pnpm@9.1.0", ` +
			`"devEngines": {"packageManager": {"name": "pnpm", "version": "v9"}}}`, warnEnginesUnchecked, 1, "", false},
		{"too many packages", packageLockFile, many.String(), warnEntriesTruncated, maxEntriesPerFile,
			"limit=" + strconv.Itoa(maxEntriesPerFile), false},
		{"an oversized file", packageLockFile, strings.Repeat(" ", maxLockfileSize+1), projectscan.WarnSourceTooLarge, 0, "", false},
	} {
		t.Run(testCase.name, func(t *testing.T) {
			home, _ := projectWith(t, map[string]string{testCase.file: testCase.content})
			rows := run(t, roster(map[string]string{"alice": home}), table.QueryContext{})
			got := warnings(rows)
			if len(got) != 1 || !strings.HasPrefix(got[0], testCase.file+": "+warnSentences[testCase.code]) ||
				!strings.Contains(got[0], testCase.detailed) {
				t.Fatalf("warnings = %v, want one %s about %s with %q", got, testCase.code, testCase.file, testCase.detailed)
			}
			if listed := len(packages(rows)); listed != testCase.listed {
				t.Errorf("%d packages listed, want %d", listed, testCase.listed)
			}
			for _, r := range rows {
				if r["scan_complete"] != "0" {
					t.Errorf("a row of an incomplete project reads scan_complete = 1: %v", r)
					break
				}
				// The warning prefix names the file, and source_file is empty, as the README says.
				if r["warning"] != "" && (r["source_file"] != "" || r["source"] != "") {
					t.Errorf("a diagnostic row has source_file %q and source %q", r["source_file"], r["source"])
				}
			}
		})
	}
}

// TestAFindingInOneLockfileLeavesTheOthersComplete: scan_complete describes the row's own
// lockfile, so a malformed lockfile beside a good one leaves the good one's rows complete, and the
// project has the diagnostic row about the malformed one. A finding about a lockfile that lists
// packages marks only that lockfile's rows.
func TestAFindingInOneLockfileLeavesTheOthersComplete(t *testing.T) {
	home, _ := projectWith(t, map[string]string{
		packageLockFile: minimalLock("good", "1.0.0"),
		pnpmLockFile:    "lockfileVersion: '9.0'\n\tpackages:\n",
	})
	rows := run(t, roster(map[string]string{"alice": home}), table.QueryContext{})
	if got := packages(rows); len(got) != 1 || got[0] != "good@1.0.0 package-lock.json" {
		t.Errorf("packages = %v", got)
	}
	for _, r := range rows {
		if want := map[bool]string{true: "1", false: "0"}[r["package_name"] != ""]; r["scan_complete"] != want {
			t.Errorf("row = %v, want scan_complete = %s", r, want)
		}
	}
	if got := warnings(rows); len(got) != 1 || !strings.HasPrefix(got[0], "pnpm-lock.yaml: "+warnSentences[warnLockfileMalformed]) {
		t.Errorf("warnings = %v", got)
	}

	home, _ = projectWith(t, map[string]string{
		packageLockFile: minimalLock("good", "1.0.0"),
		yarnLockFile:    "# yarn lockfile v1\n\nbad@^1:\n  version \"not-a-version\"\n\nok@^1:\n  version \"1.0.0\"\n",
	})
	rows = run(t, roster(map[string]string{"alice": home}), table.QueryContext{})
	for _, r := range rows {
		want := "0"
		if r["source_file"] == packageLockFile {
			want = "1"
		}
		if r["scan_complete"] != want {
			t.Errorf("row = %v, want scan_complete = %s", r, want)
		}
	}
	if got := packages(rows); len(got) != 2 {
		t.Errorf("packages = %v, want good and ok", got)
	}
}

// TestACraftedValueNeverReachesAColumn: a credential in a lockfile is dropped before it reaches
// any column, including the warning.
func TestACraftedValueNeverReachesAColumn(t *testing.T) {
	token := "ghp_" + strings.Repeat("A1b2", 9)
	home, _ := projectWith(t, map[string]string{packageLockFile: `{"lockfileVersion": 3, "packages": {
	  "node_modules/` + token + `": {"version": "1.0.0"},
	  "node_modules/leaky": {"version": "1.0.0", "resolved": "https://user:hunter2@registry.example.com/leaky.tgz?token=` + token + `"},
	  "node_modules/viaquery": {"version": "1.0.0", "resolved": "https://registry.example.com/x.tgz?_authToken=opaque"},
	  "node_modules/ok": {"version": "1.0.0"}}}`})
	rows := run(t, roster(map[string]string{"alice": home}), table.QueryContext{})
	encoded, err := json.Marshal(rows)
	if err != nil {
		t.Fatal(err)
	}
	for _, leak := range []string{"ghp_", "hunter2", "_authToken", "opaque", "token="} {
		if strings.Contains(string(encoded), leak) {
			t.Errorf("%q reached the output: %s", leak, encoded)
		}
	}
	if got := packages(rows); len(got) != 3 {
		t.Errorf("packages = %v, want leaky, viaquery and ok listed", got)
	}
	// The values_dropped sentence promises the packages are listed and a location's kind and host
	// are still reported. The test checks it against the words themselves and the rows.
	dropped := 0
	for _, r := range rows {
		if strings.HasPrefix(r["warning"], packageLockFile+": "+warnSentences[warnValuesDropped]) {
			dropped++
		}
	}
	if dropped != 1 {
		t.Errorf("%d values_dropped rows, want 1", dropped)
	}
	for _, r := range rows {
		switch {
		case r["package_name"] == "viaquery" && (r["resolved_kind"] != "remote" || r["resolved_host"] != "registry.example.com"):
			t.Errorf("a location with a query lost its kind or host: %v", r)
		case strings.HasPrefix(r["warning"], packageLockFile+": "+warnSentences[warnValuesDropped]):
			if !strings.Contains(r["warning"], "the packages are listed without them") ||
				!strings.Contains(r["warning"], "kind and host are still reported") || !strings.Contains(r["warning"], "count=2") {
				t.Errorf("values_dropped = %q", r["warning"])
			}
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
	home, _ := projectWith(t, map[string]string{packageLockFile: minimalLock("a", "1.0.0")})
	rows = run(t, roster(map[string]string{"alice": home}), table.QueryContext{Constraints: map[string]table.ConstraintList{
		"user": {Constraints: []table.Constraint{{Operator: table.OperatorEquals, Expression: "nobody"}}}}})
	if len(rows) != 1 || rows[0]["user"] != "nobody" ||
		!strings.HasPrefix(rows[0]["warning"], warnSentences[projectscan.WarnAccountNotInRoster]) {
		t.Errorf("rows = %v, want one account_not_in_roster for nobody", rows)
	}
}

// TestANamedProjectIsReadAlone: a project_path constraint reads the named directory whether or
// not a client recorded it, and a named path with no lockfile says so.
func TestANamedProjectIsReadAlone(t *testing.T) {
	home := filepath.Join(t.TempDir(), "alice")
	named := filepath.Join(home, "terminal-only")
	empty := filepath.Join(home, "empty")
	testutil.WriteFile(t, filepath.Join(named, pnpmLockFile), "lockfileVersion: '9.0'\npackages:\n  a@1.0.0:\n")
	testutil.WriteFile(t, filepath.Join(empty, "README"), "x")

	rows := run(t, roster(map[string]string{"alice": home}), onPath(named, empty))
	if got := packages(rows); len(got) != 1 || got[0] != "a@1.0.0 pnpm-lock.yaml" {
		t.Errorf("packages = %v, want the named project's", got)
	}
	got := warnings(rows)
	// Checked against the words themselves, not the catalog that produced them.
	if len(got) != 1 || got[0] != warnSentences[projectscan.WarnNamedPathNoRows] ||
		!strings.Contains(got[0], "no package-lock.json, npm-shrinkwrap.json, pnpm-lock.yaml, yarn.lock, bun.lock or install record") ||
		!strings.Contains(got[0], "its lockfiles and install records list no packages or were not read") {
		t.Errorf("warnings = %v, want one project_path_without_rows naming every lockfile", got)
	}
}

// TestTheRowCapIsReported: past the row cap a user's remaining packages are cut, the project it
// stops in keeps what fits and is marked incomplete, and the next user is told.
func TestTheRowCapIsReported(t *testing.T) {
	aliceHome, _ := projectWith(t, map[string]string{packageLockFile: `{"lockfileVersion": 3, "packages": {
	  "node_modules/a": {"version": "1.0.0"}, "node_modules/b": {"version": "1.0.0"}}}`})
	bobHome, _ := projectWith(t, map[string]string{packageLockFile: minimalLock("c", "1.0.0")})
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

// TestTheByteCapMeasuresThePublishedRow: the estimate is at least the encoded row, and a cap
// below one row keeps none.
func TestTheByteCapMeasuresThePublishedRow(t *testing.T) {
	home, _ := projectWith(t, map[string]string{packageLockFile: npmV3})
	account := fsscan.UserHome{Name: "alice", UID: wantUID, ID: ownerID(), Path: home}
	unlimited := scanner.DiscoverWithin(context.Background(), roster(map[string]string{"alice": home}), nil, nil,
		projectscan.Limits{Rows: maxRows, Bytes: maxOutputBytes})
	if len(unlimited) != 10 {
		t.Fatalf("rows = %d, want ten", len(unlimited))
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
		projectscan.Limits{Rows: maxRows, Bytes: 1})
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
// filesystem stores are counted and not read, and a lockfile whose content is not on this disk is
// a finding about that file. The local project is listed and stays complete.
func TestProjectsStoredElsewhereAreCounted(t *testing.T) {
	home := filepath.Join(t.TempDir(), "alice")
	local := filepath.Join(home, "local")
	cloudFolder := filepath.Join(home, "cloud")
	network := filepath.Join(home, "network")
	evicted := filepath.Join(home, "evicted")
	for _, project := range []string{local, cloudFolder, network, evicted} {
		testutil.WriteFile(t, filepath.Join(project, packageLockFile), minimalLock("a", "1.0.0"))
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
		return strings.Contains(file.Name(), "evicted"), nil
	}

	rows := run(t, roster(map[string]string{"alice": home}), table.QueryContext{})
	if got := packages(rows); len(got) != 1 {
		t.Errorf("packages = %v, want only the local project's", got)
	}
	got := warnings(rows)
	sort.Strings(got)
	if len(got) != 3 || got[0] != packageLockFile+": "+warnSentences[projectscan.WarnSourceCloudPlaceholder] ||
		!strings.HasPrefix(got[1], warnSentences[projectscan.WarnProjectOnNetworkFS]) ||
		!strings.Contains(got[1], "count=1") || !strings.HasPrefix(got[2], warnSentences[projectscan.WarnProjectInCloudStorage]) ||
		!strings.Contains(got[2], "count=1") {
		t.Errorf("warnings = %v, want the evicted lockfile's row, one network row and one cloud row, each with count=1", got)
	}
	for _, r := range rows {
		if r["package_name"] != "" && r["scan_complete"] != "1" {
			t.Errorf("a descriptive count marked the local project incomplete: %v", r)
		}
	}
}

// TestACancelledQueryAfterTheRosterReportsEachAccount: a query cancelled after the roster is
// read reports each account with a cancelled_before_home row that has its uid.
func TestACancelledQueryAfterTheRosterReportsEachAccount(t *testing.T) {
	home, _ := projectWith(t, map[string]string{packageLockFile: minimalLock("a", "1.0.0")})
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

// TestACancelledQueryReportsCancellationWithoutAnAccount: once the context is done the roster
// read fails, and the answer is a cancelled_before_home row with no account rather than a
// roster failure.
func TestACancelledQueryReportsCancellationWithoutAnAccount(t *testing.T) {
	home, _ := projectWith(t, map[string]string{packageLockFile: minimalLock("a", "1.0.0")})
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	rows, err := generate(ctx, table.QueryContext{}, roster(map[string]string{"alice": home}))
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 1 || !strings.HasPrefix(rows[0]["warning"], warnSentences[projectscan.WarnCancelledPreHome]) ||
		rows[0]["user"] != "" || rows[0]["uid"] != "" || rows[0]["user_id"] != "" {
		t.Errorf("rows = %v, want one cancelled_before_home row with no account", rows)
	}
}

// TestTheAccountAndPathColumnsAreIndexed: user and project_path are the constraints the scan
// narrows by, so they are declared as indexed and optimized columns.
func TestTheAccountAndPathColumnsAreIndexed(t *testing.T) {
	want := table.TextColumn("user", table.IndexColumn(), table.OptimizedColumn())
	wantPath := table.TextColumn("project_path", table.IndexColumn(), table.OptimizedColumn())
	wantUID := table.BigIntColumn("uid", table.OptimizedColumn())
	found := 0
	for _, column := range JSPackagesColumns() {
		switch column.Name {
		case "user":
			found++
			if column != want {
				t.Errorf("user column = %+v, want %+v", column, want)
			}
		case "project_path":
			found++
			if column != wantPath {
				t.Errorf("project_path column = %+v, want %+v", column, wantPath)
			}
		case "uid":
			found++
			if column != wantUID {
				t.Errorf("uid column = %+v, want %+v", column, wantUID)
			}
		}
	}
	if found != 3 {
		t.Errorf("found %d of the user, project_path and uid columns, want 3", found)
	}
}

// TestABinaryBunLockfileIsCounted: a bun.lockb is never read, and the projects that have one are
// counted in one warning. A bun.lock beside it is still listed, and the count does not mark a
// project incomplete.
func TestABinaryBunLockfileIsCounted(t *testing.T) {
	home := filepath.Join(t.TempDir(), "alice")
	onlyBinary := filepath.Join(home, "binary")
	both := filepath.Join(home, "both")
	plain := filepath.Join(home, "plain")
	directory := filepath.Join(home, "directory")
	testutil.WriteFile(t, filepath.Join(onlyBinary, bunBinaryFile), "#!/usr/bin/env bun\nbinary")
	testutil.WriteFile(t, filepath.Join(both, bunBinaryFile), "binary")
	testutil.WriteFile(t, filepath.Join(both, bunLockFile), `{"lockfileVersion": 1, "workspaces": {"": {}}, "packages": {"a": ["a@1.0.0", "", {}, ""]}}`)
	testutil.WriteFile(t, filepath.Join(plain, "README"), "x")
	testutil.WriteFile(t, filepath.Join(directory, bunBinaryFile, "inside"), "x")
	claudeList(t, home, onlyBinary, both, plain, directory)

	rows := run(t, roster(map[string]string{"alice": home}), table.QueryContext{})
	got := warnings(rows)
	if len(got) != 1 || !strings.HasPrefix(got[0], warnSentences[warnBinaryBunLockfile]) || !strings.Contains(got[0], "count=2") ||
		!strings.HasPrefix(got[0], "recorded projects have a binary bun.lockb") ||
		!strings.Contains(got[0], "the packages of a bun.lock beside it are listed") {
		t.Errorf("warnings = %v, want one descriptive bun_lockb_unsupported row with count=2", got)
	}
	if got := packages(rows); len(got) != 1 || got[0] != "a@1.0.0 bun.lock" {
		t.Errorf("packages = %v", got)
	}
	for _, r := range rows {
		if r["package_name"] != "" && r["scan_complete"] != "1" {
			t.Errorf("a bun.lockb count marked a package row incomplete: %v", r)
		}
	}
}

// TestACloudHeldBinaryBunLockfileIsCountedUnopened: a bun.lockb a storage provider stores, or one
// that is there and that a check refuses to open, is counted without being opened, and a missing
// one or one that is not a regular file is not.
func TestACloudHeldBinaryBunLockfileIsCountedUnopened(t *testing.T) {
	home := filepath.Join(t.TempDir(), "alice")
	project := filepath.Join(home, "proj")
	testutil.WriteFile(t, filepath.Join(project, bunBinaryFile), "binary")
	claudeList(t, home, project)
	saved := openBunBinary
	t.Cleanup(func() { openBunBinary = saved })
	for _, refusal := range []error{fsscan.ErrCloudPlaceholder, fs.ErrPermission, fsscan.ErrOwnerMismatch} {
		openBunBinary = func(base, rel string) (*os.File, error) { return nil, refusal }
		rows := run(t, roster(map[string]string{"alice": home}), table.QueryContext{})
		if got := warnings(rows); len(got) != 1 || !strings.Contains(got[0], "count=1") {
			t.Errorf("%v: warnings = %v, want one bun_lockb_unsupported row with count=1", refusal, got)
		}
	}
	for _, refusal := range []error{fs.ErrNotExist, fsscan.ErrNotRegular} {
		openBunBinary = func(base, rel string) (*os.File, error) { return nil, refusal }
		if got := warnings(run(t, roster(map[string]string{"alice": home}), table.QueryContext{})); len(got) != 0 {
			t.Errorf("%v: warnings = %v, want none", refusal, got)
		}
	}
}

// TestEveryWarningHasASentence: every code in the catalog renders as its sentence, so none can
// reach the warning column as the unclassified fallback, and every code this table reports is
// in it.
func TestEveryWarningHasASentence(t *testing.T) {
	for code, sentence := range warnSentences {
		if sentence == "" || !strings.HasPrefix(projectscan.Warning{Code: code}.Render(warnSentences), sentence) {
			t.Errorf("%s does not render as its sentence", code)
		}
	}
	for _, code := range []warnCode{warnLockfileMalformed, warnLockfileUnsupported,
		warnLockfileTabAmbiguous, warnManifestMalformed, warnEnginesUnchecked, warnBinaryBunLockfile,
		warnEntriesTruncated, warnWorkspacesTruncated, warnEntriesDropped, warnPnpmModulesUnread,
		warnPnpScriptUnread, warnPnpDataMissing, warnValuesDropped, warnCommentUnchecked,
		projectscan.WarnSourceUnreadable,
		projectscan.WarnSourceLinkRefused, projectscan.WarnSourceTooLarge, projectscan.WarnProjectRefused,
		projectscan.WarnSourceUserspaceFS, projectscan.WarnSourceCloudPlaceholder} {
		if warnSentences[code] == "" {
			t.Errorf("%s has no sentence", code)
		}
	}
	for code, sentence := range warnSentences {
		if strings.ContainsAny(sentence, "{}") || strings.Contains(sentence, "module") ||
			strings.Contains(sentence, "go.mod") || strings.Contains(sentence, "lock file") {
			t.Errorf("%s speaks of another table: %q", code, sentence)
		}
	}
}

// TestPublicationRules covers each column rule that publish applies.
func TestPublicationRules(t *testing.T) {
	r := publish(row{UserID: "not-an-id", Entry: lockEntry{
		Name: "bad name", Version: "v1", SourceFile: "../x", LockfileVersion: "latest",
		Relationship: "maybe", DependencyType: "weird", Kind: "ftp", Host: "user:pw@host",
		InstallScript: "true", Patched: "yes", Integrity: "sha512-short"}})
	for _, column := range []string{"user_id", "package_name", "version", "relationship", "dependency_type",
		"source", "source_file", "lockfile_version", "resolved_kind", "resolved_host", "patched",
		"has_install_script", "integrity"} {
		if r[column] != "" {
			t.Errorf("%s = %q, a value outside its form was reported", column, r[column])
		}
	}
	if got := publish(row{Entry: lockEntry{Host: "Registry.NPMJS.org"}})["resolved_host"]; got != "" {
		t.Errorf("a host not in lowercase was reported as %q", got)
	}
	token := "ghp_" + strings.Repeat("A1b2", 9)
	if got := publish(row{Entry: lockEntry{Name: token, Version: "1.0.0"}}); got["package_name"] != "" || got["version"] != "" {
		t.Errorf("a name containing a token was reported: %v", got)
	}
	if got := publish(row{Entry: lockEntry{Host: token + ".example.com"}})["resolved_host"]; got != "" {
		t.Errorf("a host containing a token was reported: %q", got)
	}
	finding := projectscan.Warning{Code: projectscan.WarnSourceUnreadable}
	rendered := finding.Render(warnSentences)
	if got := publish(row{SourceFile: yarnLockFile, Warning: finding})["warning"]; got != yarnLockFile+": "+rendered {
		t.Errorf("a finding about yarn.lock = %q, want the file prefix", got)
	}
	if got := publish(row{SourceFile: "../x", Warning: finding})["warning"]; got != rendered {
		t.Errorf("a file name outside the closed set was reported as a prefix: %q", got)
	}
	home := filepath.Join(t.TempDir(), "alice")
	if got := publish(row{Home: home, ProjectPath: filepath.Join(home, "repo --token=opaque")})["project_path"]; got !=
		filepath.Join(home, "repo --token=[REDACTED]") {
		t.Errorf("project_path = %q, want the credential assignment redacted", got)
	}
	if got := publish(row{Home: home, ProjectPath: filepath.Join(filepath.Dir(home), "bob", "x")})["project_path"]; got != "" {
		t.Errorf("a project outside the home was reported as %q", got)
	}
	full := publish(row{Entry: lockEntry{Name: "a", Version: "1.0.0", SourceFile: bunLockFile, LockfileVersion: "1",
		Relationship: relationshipDirectWorkspace, DependencyType: dependencyTypePeer, Kind: kindGit,
		Host: "github.com:22", Patched: patchedYes, InstallScript: installScriptYes,
		IntegrityRecorded: true, Integrity: integrityA}})
	for column, want := range map[string]string{"package_name": "a", "version": "1.0.0", "source": "lockfile", "source_file": "bun.lock",
		"lockfile_version": "1", "relationship": "direct_workspace", "dependency_type": "peer",
		"resolved_kind": "git",
		"resolved_host": "github.com:22", "patched": "1", "has_install_script": "1",
		"integrity_recorded": "1", "integrity": integrityA} {
		if full[column] != want {
			t.Errorf("%s = %q, want %q", column, full[column], want)
		}
	}
}

// TestACloudHeldLockfileBesideALocalOneIsAFinding: a second lockfile whose content a cloud
// storage provider stores is one warning about that file, and the local lockfile's packages are listed complete.
func TestACloudHeldLockfileBesideALocalOneIsAFinding(t *testing.T) {
	home, _ := projectWith(t, map[string]string{packageLockFile: minimalLock("lodash", "4.17.21"),
		yarnLockFile: "# yarn lockfile v1\n"})
	saved := seams
	t.Cleanup(func() { seams = saved })
	seams.CloudPlaceholder = func(file *os.File) (bool, error) {
		return filepath.Base(file.Name()) == yarnLockFile, nil
	}
	rows := run(t, roster(map[string]string{"alice": home}), table.QueryContext{})
	if got := packages(rows); !reflect.DeepEqual(got, []string{"lodash@4.17.21 " + packageLockFile}) {
		t.Errorf("packages = %v, want lodash", got)
	}
	if got := warnings(rows); !reflect.DeepEqual(got,
		[]string{yarnLockFile + ": " + warnSentences[projectscan.WarnSourceCloudPlaceholder]}) {
		t.Errorf("warnings = %v, want one about the cloud-held yarn.lock", got)
	}
	for _, r := range rows {
		if r["package_name"] != "" && r["scan_complete"] != "1" {
			t.Errorf("the local lockfile's row is incomplete: %v", r)
		}
	}
}

// TestThePinnedPackageManagerIsAManifestRow: a project's package.json packageManager is a row with
// source manifest beside its lockfile's rows, and a package.json that is not JSON is a warning row
// that leaves the lockfile's rows complete.
func TestThePinnedPackageManagerIsAManifestRow(t *testing.T) {
	home, project := projectWith(t, map[string]string{packageLockFile: minimalLock("lodash", "4.17.21"),
		manifestFile: `{"name": "web", "packageManager": "pnpm@9.1.0+sha256.` + strings.Repeat("0a", 32) + `"}`})
	rows := run(t, roster(map[string]string{"alice": home}), table.QueryContext{})
	var manifest map[string]string
	for _, r := range rows {
		if r["source_file"] == manifestFile {
			manifest = r
		}
	}
	for column, want := range map[string]string{"package_name": "pnpm", "version": "9.1.0",
		"relationship": "direct_root", "dependency_type": "package_manager", "source": "manifest",
		"lockfile_version": "", "resolved_kind": "remote", "resolved_host": "", "patched": "0",
		"has_install_script": "", "integrity_recorded": "1", "integrity": "", "project_path": project,
		"scan_complete": "1", "warning": ""} {
		if got := manifest[column]; got != want {
			t.Errorf("%s = %q, want %q", column, got, want)
		}
	}
	if got := packages(rows); len(got) != 2 || len(warnings(rows)) != 0 {
		t.Errorf("packages = %v, warnings %v, want the lockfile's and the manifest's", got, warnings(rows))
	}

	home, _ = projectWith(t, map[string]string{packageLockFile: minimalLock("lodash", "4.17.21"),
		manifestFile: `{"packageManager": "pnpm@9.1.0",`})
	rows = run(t, roster(map[string]string{"alice": home}), table.QueryContext{})
	for _, r := range rows {
		if r["source_file"] == packageLockFile && r["scan_complete"] != "1" {
			t.Errorf("lockfile row %v, want it complete", r)
		}
	}
	if got := warnings(rows); len(got) != 1 ||
		!strings.HasPrefix(got[0], manifestFile+": "+warnSentences[warnManifestMalformed]) {
		t.Errorf("warnings = %q, want the one %s warning", got, warnManifestMalformed)
	}
	if got, want := packages(rows), []string{"lodash@4.17.21 " + packageLockFile}; !reflect.DeepEqual(got, want) {
		t.Errorf("packages = %v, want %v", got, want)
	}
	for _, r := range rows {
		if r["package_name"] == "lodash" && r["scan_complete"] != "1" {
			t.Errorf("lodash row %v, want it complete", r)
		}
	}
}

// TestCorepackDownloadsAreInstalledRows: each finished download in Corepack's default install
// folders is an installed row for the account, with the folder as project_path, whether or not
// the account records any project. A version directory without .corepack is passed over, and a
// name, a hash or a .corepack this table cannot read is a finding about that folder.
func TestCorepackDownloadsAreInstalledRows(t *testing.T) {
	home := filepath.Join(t.TempDir(), "alice")
	folders := corepackFolders()
	current, legacy := filepath.Join(home, folders[0]), filepath.Join(home, folders[1])
	marker := func(folder, name, version, content string) {
		testutil.WriteFile(t, filepath.Join(folder, name, version, corepackMarkerFile), content)
	}
	marker(current, "yarn", "4.5.0", `{"locator": {"name": "yarn", "reference": "4.5.0"}, "bin": {}, "hash": "sha512.`+
		strings.Repeat("ab", 64)+`"}`)
	testutil.WriteFile(t, filepath.Join(current, "pnpm", "9.1.0", "package.json"), `{}`)
	marker(legacy, "pnpm", "8.6.0", `{"hash": "sha512.ABC"}`)
	marker(legacy, "yarn", "https%3A%2F%2Fexample.com%2Fyarn.js", `{"hash": "sha512.`+strings.Repeat("ab", 64)+`"}`)
	marker(legacy, "npm", "10.0.0", `not json`)

	rows := run(t, roster(map[string]string{"alice": home}), table.QueryContext{})
	byVersion := map[string]map[string]string{}
	var legacyWarnings []string
	for _, r := range rows {
		if r["package_name"] != "" {
			byVersion[r["package_name"]+"@"+r["version"]] = r
		} else if r["project_path"] == legacy {
			legacyWarnings = append(legacyWarnings, r["warning"])
		}
	}
	for column, want := range map[string]string{"source": "installed", "source_file": corepackMarkerFile,
		"project_path": current, "relationship": "", "dependency_type": "package_manager",
		"resolved_kind": "remote", "integrity_recorded": "1", "integrity": "", "patched": "0",
		"scan_complete": "1", "user": "alice"} {
		if got := byVersion["yarn@4.5.0"][column]; got != want {
			t.Errorf("yarn@4.5.0 %s = %q, want %q", column, got, want)
		}
	}
	if got := byVersion["pnpm@8.6.0"]; got["project_path"] != legacy || got["integrity_recorded"] != "1" ||
		got["scan_complete"] != "0" {
		t.Errorf("pnpm@8.6.0 = %v, want the legacy folder, recorded and incomplete", got)
	}
	// Counted before indexing, so a version listed twice is not hidden by the map.
	if got := packages(rows); len(byVersion) != 2 || len(got) != 2 {
		t.Errorf("rows = %v, want yarn@4.5.0 and pnpm@8.6.0 once each", got)
	}
	sort.Strings(legacyWarnings)
	wantPrefixes := []string{".corepack: entries in this", ".corepack: this lockfile or install record could not",
		".corepack: values in this"}
	if len(legacyWarnings) != len(wantPrefixes) {
		t.Fatalf("legacy folder warnings = %q, want %d", legacyWarnings, len(wantPrefixes))
	}
	for index, prefix := range wantPrefixes {
		if !strings.HasPrefix(legacyWarnings[index], prefix) {
			t.Errorf("warning %q, want it to start %q", legacyWarnings[index], prefix)
		}
	}

	rows = run(t, roster(map[string]string{"alice": home}), onPath(current))
	if got := packages(rows); len(got) != 1 || got[0] != "yarn@4.5.0 .corepack" || len(warnings(rows)) != 0 {
		t.Errorf("project_path = the current folder: packages %v, warnings %q", got, warnings(rows))
	}
}

// TestCorepackRowsFollowTheScope: a folder a project_path constraint does not name is not read,
// and a stop for the budget leaves the folder being read incomplete and the next unread.
func TestCorepackRowsFollowTheScope(t *testing.T) {
	home := filepath.Join(t.TempDir(), "alice")
	folders := corepackFolders()
	current, legacy := filepath.Join(home, folders[0]), filepath.Join(home, folders[1])
	for _, version := range []string{"4.5.0", "4.6.0"} {
		testutil.WriteFile(t, filepath.Join(current, "yarn", version, corepackMarkerFile), `{}`)
	}
	testutil.WriteFile(t, filepath.Join(legacy, "yarn", "1.22.22", corepackMarkerFile), `{}`)
	reads := 0
	scope := projectscan.HomeScope{Home: home, Wanted: func(dir string) bool { return dir == current },
		Continue: func() bool { reads++; return true }}
	rows := corepackRows(scope)
	if len(rows) != 2 || rows[0].ProjectPath != current || !rows[0].ScanComplete || reads != 11 {
		t.Errorf("only the current folder wanted: rows %+v, %d reads, want its two rows complete and 11 reads",
			rows, reads)
	}
	// Room for the folder's probe, each manager's probe and listing, and one version's probe and
	// .corepack read.
	reads = 0
	scope.Wanted = func(string) bool { return true }
	scope.Continue = func() bool { reads++; return reads <= 9 }
	rows = corepackRows(scope)
	if len(rows) != 1 || rows[0].Entry.Version != "4.5.0" || rows[0].ScanComplete {
		t.Errorf("stopped after one read: rows %+v, want 4.5.0 incomplete and nothing from the legacy folder", rows)
	}
}

// TestAStrictPnpmPatchIsPatchedWhenTheSettingsAreRead: a pnpm 9.0 patch whose lockfile selector is
// the exact name and version reads 1 when package.json, and pnpm-workspace.yaml when there is one,
// are read and leave ignorePatchFailures unset or false. A name-only selector, a hash the selector
// does not record, the setting true, a settings file not read, or a snapshot pnpm may install as
// optional leaves it NULL.
func TestAStrictPnpmPatchIsPatchedWhenTheSettingsAreRead(t *testing.T) {
	var many strings.Builder
	for index := range maxRecordsPerFile {
		fmt.Fprintf(&many, "  p%d@1.0.0:\n", index)
	}
	manyEmptySelectors := many.String()
	lock := func(selector, hash string) string {
		return "lockfileVersion: '9.0'\n\npatchedDependencies:\n  " + selector + ":\n    hash: " + hash +
			"\n    path: patches/a.patch\n\npackages:\n\n  a@1.0.0:\n    resolution: {integrity: " +
			integrityA + "}\n\nsnapshots:\n\n  a@1.0.0(patch_hash=abc): {}\n"
	}
	for name, test := range map[string]struct {
		files map[string]string
		want  string
	}{
		"exact, no setting": {map[string]string{pnpmLockFile: lock("a@1.0.0", "abc"), manifestFile: `{}`}, "1"},
		// A single document that starts with `---` is the lockfile, not pnpm 11's setup document.
		"one document after ---": {map[string]string{pnpmLockFile: "---\n" + lock("a@1.0.0", "abc"), manifestFile: `{}`}, "1"},
		// pnpm writes a selector's hash and path together (PatchFile in lockfile/types at v10.33.0).
		"selector with no path": {map[string]string{pnpmLockFile: strings.Replace(lock("a@1.0.0", "abc"), "    path: patches/a.patch\n", "", 1), manifestFile: `{}`}, ""},
		"path only a comment":   {map[string]string{pnpmLockFile: strings.Replace(lock("a@1.0.0", "abc"), "    path: patches/a.patch\n", "    path: # none\n", 1), manifestFile: `{}`}, ""},
		"path null":             {map[string]string{pnpmLockFile: strings.Replace(lock("a@1.0.0", "abc"), "    path: patches/a.patch\n", "    path: null\n", 1), manifestFile: `{}`}, ""},
		"path tilde":            {map[string]string{pnpmLockFile: strings.Replace(lock("a@1.0.0", "abc"), "    path: patches/a.patch\n", "    path: ~\n", 1), manifestFile: `{}`}, ""},
		"path quoted empty":     {map[string]string{pnpmLockFile: strings.Replace(lock("a@1.0.0", "abc"), "    path: patches/a.patch\n", "    path: ''\n", 1), manifestFile: `{}`}, ""},
		"path false":            {map[string]string{pnpmLockFile: strings.Replace(lock("a@1.0.0", "abc"), "    path: patches/a.patch\n", "    path: false\n", 1), manifestFile: `{}`}, ""},
		"path true":             {map[string]string{pnpmLockFile: strings.Replace(lock("a@1.0.0", "abc"), "    path: patches/a.patch\n", "    path: true\n", 1), manifestFile: `{}`}, ""},
		"path number":           {map[string]string{pnpmLockFile: strings.Replace(lock("a@1.0.0", "abc"), "    path: patches/a.patch\n", "    path: 42\n", 1), manifestFile: `{}`}, ""},
		"path flow list":        {map[string]string{pnpmLockFile: strings.Replace(lock("a@1.0.0", "abc"), "    path: patches/a.patch\n", "    path: []\n", 1), manifestFile: `{}`}, ""},
		"path flow map":         {map[string]string{pnpmLockFile: strings.Replace(lock("a@1.0.0", "abc"), "    path: patches/a.patch\n", "    path: {}\n", 1), manifestFile: `{}`}, ""},
		// pnpm writes a selector as a block mapping, so a hash on its line has no path.
		"inline hash":         {map[string]string{pnpmLockFile: strings.Replace(strings.Replace(lock("a@1.0.0", "abc"), "  a@1.0.0:\n    hash: abc\n", "  a@1.0.0: abc\n", 1), "    path: patches/a.patch\n", "", 1), manifestFile: `{}`}, ""},
		"inline flow mapping": {map[string]string{pnpmLockFile: strings.Replace(strings.Replace(lock("a@1.0.0", "abc"), "  a@1.0.0:\n    hash: abc\n", "  a@1.0.0: {hash: abc, path: patches/a.patch}\n", 1), "    path: patches/a.patch\n", "", 1), manifestFile: `{}`}, ""},
		"hash null":           {map[string]string{pnpmLockFile: strings.Replace(lock("a@1.0.0", "abc"), "    hash: abc\n", "    hash: null\n", 1), manifestFile: `{}`}, ""},
		"hash number":         {map[string]string{pnpmLockFile: strings.Replace(lock("a@1.0.0", "abc"), "    hash: abc\n", "    hash: 123\n", 1), manifestFile: `{}`}, ""},
		"hash flow":           {map[string]string{pnpmLockFile: strings.Replace(lock("a@1.0.0", "abc"), "    hash: abc\n", "    hash: {}\n", 1), manifestFile: `{}`}, ""},
		// js-yaml folds a deeper line into the hash, so its value is not the one on its line.
		"hash continued":          {map[string]string{pnpmLockFile: strings.Replace(lock("a@1.0.0", "abc"), "    hash: abc\n", "    hash: abc\n      def\n", 1), manifestFile: `{}`}, ""},
		"field at three spaces":   {map[string]string{pnpmLockFile: strings.Replace(lock("a@1.0.0", "abc"), "    path: patches/a.patch\n", "    path: patches/a.patch\n   extra: x\n", 1), manifestFile: `{}`}, ""},
		"path quoted null":        {map[string]string{pnpmLockFile: strings.Replace(lock("a@1.0.0", "abc"), "    path: patches/a.patch\n", "    path: 'null'\n", 1), manifestFile: `{}`}, "1"},
		"path with a comment":     {map[string]string{pnpmLockFile: strings.Replace(lock("a@1.0.0", "abc"), "    path: patches/a.patch\n", "    path: patches/a.patch # note\n", 1), manifestFile: `{}`}, "1"},
		"selector with a comment": {map[string]string{pnpmLockFile: strings.Replace(lock("a@1.0.0", "abc"), "  a@1.0.0:\n", "  a@1.0.0: # note\n", 1), manifestFile: `{}`}, "1"},
		// Selectors with no fields past the record cap still leave a pathless one unknown.
		"pathless after many empty selectors": {map[string]string{pnpmLockFile: strings.Replace(strings.Replace(lock("a@1.0.0", "abc"), "    path: patches/a.patch\n", "", 1), "patchedDependencies:\n", "patchedDependencies:\n"+manyEmptySelectors, 1), manifestFile: `{}`}, ""},
		// A selector the repeat check could not track proves nothing, as a repeat of it would pass.
		"repeated past the selector cap": {map[string]string{pnpmLockFile: strings.Replace(lock("a@1.0.0", "abc"), "patchedDependencies:\n", "patchedDependencies:\n"+manyEmptySelectors+"  a@1.0.0:\n    hash: abc\n    path: patches/a.patch\n", 1), manifestFile: `{}`}, ""},
		"exact, setting false":           {map[string]string{pnpmLockFile: lock("a@1.0.0", "abc"), manifestFile: `{"pnpm": {"ignorePatchFailures": false}}`, pnpmWorkspaceFile: "packages:\n  - '.'\nignorePatchFailures: false\n"}, "1"},
		"name only":                      {map[string]string{pnpmLockFile: lock("a", "abc"), manifestFile: `{}`}, ""},
		"range":                          {map[string]string{pnpmLockFile: lock("a@^1.0.0", "abc"), manifestFile: `{}`}, ""},
		"another hash":                   {map[string]string{pnpmLockFile: lock("a@1.0.0", "def"), manifestFile: `{}`}, ""},
		"package.json setting":           {map[string]string{pnpmLockFile: lock("a@1.0.0", "abc"), manifestFile: `{"pnpm": {"ignorePatchFailures": true}}`}, ""},
		// pnpm picks the keys it knows from package.json's pnpm field before it expands ${...}
		// (getOptionsFromRootManifest at v10.7.0 and v10.33.0), so such a key is not the setting.
		"package.json key with an environment variable": {map[string]string{pnpmLockFile: lock("a@1.0.0", "abc"), manifestFile: `{"pnpm": {"ignorePatchFailures": false, "${FOO:-ignorePatchFailures}": true}}`}, "1"},
		"workspace setting":                             {map[string]string{pnpmLockFile: lock("a@1.0.0", "abc"), manifestFile: `{}`, pnpmWorkspaceFile: "ignorePatchFailures: true\n"}, ""},
		// pnpm 10's config copies the workspace file's keys over package.json's, and its install
		// spreads package.json's set keys back over them (installDeps.ts and recursive.ts at
		// v10.33.0), so a disagreement is not settled by either file alone.
		"workspace false over package.json true": {map[string]string{pnpmLockFile: lock("a@1.0.0", "abc"), manifestFile: `{"pnpm": {"ignorePatchFailures": true}}`, pnpmWorkspaceFile: "ignorePatchFailures: false\n"}, ""},
		"workspace null over package.json true":  {map[string]string{pnpmLockFile: lock("a@1.0.0", "abc"), manifestFile: `{"pnpm": {"ignorePatchFailures": true}}`, pnpmWorkspaceFile: "packages: []\nignorePatchFailures:\n"}, ""},
		"workspace true over package.json false": {map[string]string{pnpmLockFile: lock("a@1.0.0", "abc"), manifestFile: `{"pnpm": {"ignorePatchFailures": false}}`, pnpmWorkspaceFile: "ignorePatchFailures: true\n"}, ""},
		"workspace without the key":              {map[string]string{pnpmLockFile: lock("a@1.0.0", "abc"), manifestFile: `{"pnpm": {"ignorePatchFailures": true}}`, pnpmWorkspaceFile: "packages: []\n"}, ""},
		"workspace in flow style":                {map[string]string{pnpmLockFile: lock("a@1.0.0", "abc"), manifestFile: `{}`, pnpmWorkspaceFile: "{packages: ['.']}\n"}, ""},
		"no package.json":                        {map[string]string{pnpmLockFile: lock("a@1.0.0", "abc")}, ""},
		// pnpm skips a dependency it installs as optional when its build, the patch included,
		// fails (buildDependency in build-modules at v10.33.0), so the patch may not have applied.
		"optional snapshot": {map[string]string{pnpmLockFile: strings.Replace(lock("a@1.0.0", "abc"),
			"(patch_hash=abc): {}", "(patch_hash=abc):\n    optional: true", 1), manifestFile: `{}`}, ""},
		"optional in flow style": {map[string]string{pnpmLockFile: strings.Replace(lock("a@1.0.0", "abc"),
			"(patch_hash=abc): {}", "(patch_hash=abc): {optional: true}", 1), manifestFile: `{}`}, ""},
		"one snapshot optional": {map[string]string{pnpmLockFile: lock("a@1.0.0", "abc") +
			"\n  a@1.0.0(patch_hash=abc)(b@1.0.0):\n    optional: true\n", manifestFile: `{}`}, ""},
		// pnpm reads `optional` as JavaScript truthiness, after merging the packages entry
		// into the snapshot (convertToLockfileObject at v9.15.9 and v10.33.0).
		"optional quoted false": {map[string]string{pnpmLockFile: strings.Replace(lock("a@1.0.0", "abc"),
			"(patch_hash=abc): {}", "(patch_hash=abc):\n    optional: \"false\"", 1), manifestFile: `{}`}, ""},
		"optional on an explicit key's line": {map[string]string{pnpmLockFile: strings.Replace(lock("a@1.0.0", "abc"),
			"  a@1.0.0(patch_hash=abc): {}", "  ? a@1.0.0(patch_hash=abc)\n  : {optional: true}", 1), manifestFile: `{}`}, ""},
		"optional on the packages entry": {map[string]string{pnpmLockFile: strings.Replace(lock("a@1.0.0", "abc"),
			"}\n\nsnapshots:", "}\n    optional: true\n\nsnapshots:", 1), manifestFile: `{}`}, ""},
		// pnpm writes `optional: true` only and a snapshot's flow value as `{}` only, so any
		// `optional`, false or a zero included, and any other flow mapping leave it NULL.
		"optional false in flow style": {map[string]string{pnpmLockFile: strings.Replace(lock("a@1.0.0", "abc"),
			"(patch_hash=abc): {}", "(patch_hash=abc): {optional: false}", 1), manifestFile: `{}`}, ""},
		"another field in flow style": {map[string]string{pnpmLockFile: strings.Replace(lock("a@1.0.0", "abc"),
			"(patch_hash=abc): {}", "(patch_hash=abc): {dev: true}", 1), manifestFile: `{}`}, ""},
		"optional false on an explicit key's line": {map[string]string{pnpmLockFile: strings.Replace(lock("a@1.0.0", "abc"),
			"  a@1.0.0(patch_hash=abc): {}", "  ? a@1.0.0(patch_hash=abc)\n  : {optional: false, dev: true}", 1), manifestFile: `{}`}, ""},
		// A value on the line after `optional:` may be true, and a `packages:` field, which
		// overrides the snapshot's (Object.assign in convertToLockfileObject), is read the same.
		"optional on the next line": {map[string]string{pnpmLockFile: strings.Replace(lock("a@1.0.0", "abc"),
			"(patch_hash=abc): {}", "(patch_hash=abc):\n    optional:\n      true", 1), manifestFile: `{}`}, ""},
		"packages optional on the next line": {map[string]string{pnpmLockFile: strings.Replace(lock("a@1.0.0", "abc"),
			"}\n\nsnapshots:", "}\n    optional:\n      true\n\nsnapshots:", 1), manifestFile: `{}`}, ""},
		"packages false over snapshot true": {map[string]string{pnpmLockFile: strings.Replace(strings.Replace(lock("a@1.0.0", "abc"),
			"}\n\nsnapshots:", "}\n    optional: false\n\nsnapshots:", 1), "(patch_hash=abc): {}", "(patch_hash=abc):\n    optional: true", 1), manifestFile: `{}`}, ""},
		"optional zero":         {map[string]string{pnpmLockFile: strings.Replace(lock("a@1.0.0", "abc"), "(patch_hash=abc): {}", "(patch_hash=abc):\n    optional: 0", 1), manifestFile: `{}`}, ""},
		"optional empty string": {map[string]string{pnpmLockFile: strings.Replace(lock("a@1.0.0", "abc"), "(patch_hash=abc): {}", "(patch_hash=abc):\n    optional: ''", 1), manifestFile: `{}`}, ""},
		"optional with a YAML escape": {map[string]string{pnpmLockFile: strings.Replace(lock("a@1.0.0", "abc"),
			"(patch_hash=abc): {}", "(patch_hash=abc):\n    \"\\x6fptional\": true", 1), manifestFile: `{}`}, ""},
		"optional false": {map[string]string{pnpmLockFile: strings.Replace(lock("a@1.0.0", "abc"),
			"(patch_hash=abc): {}", "(patch_hash=abc):\n    optional: false", 1), manifestFile: `{}`}, ""},
		"package.json malformed": {map[string]string{pnpmLockFile: lock("a@1.0.0", "abc"), manifestFile: `{`}, ""},
		// js-yaml sets a mapping's indentation from its first line, so fields at six spaces are
		// read, and a layout pnpm does not write leaves the snapshot's optional state unknown.
		"snapshot fields at three spaces": {map[string]string{pnpmLockFile: strings.Replace(lock("a@1.0.0", "abc"),
			"(patch_hash=abc): {}", "(patch_hash=abc):\n   optional: true", 1), manifestFile: `{}`}, ""},
		"packages fields at three spaces": {map[string]string{pnpmLockFile: strings.Replace(lock("a@1.0.0", "abc"),
			"  a@1.0.0:\n    resolution: {integrity: "+integrityA+"}\n", "  a@1.0.0:\n   resolution: {integrity: "+integrityA+"}\n   optional: true\n", 1), manifestFile: `{}`}, ""},
		"snapshot fields at six spaces": {map[string]string{pnpmLockFile: strings.Replace(lock("a@1.0.0", "abc"),
			"(patch_hash=abc): {}", "(patch_hash=abc):\n      optional: true", 1), manifestFile: `{}`}, ""},
		"packages fields at six spaces": {map[string]string{pnpmLockFile: strings.Replace(lock("a@1.0.0", "abc"),
			"  a@1.0.0:\n    resolution: {integrity: "+integrityA+"}\n", "  a@1.0.0:\n      resolution: {integrity: "+integrityA+"}\n      optional: true\n", 1), manifestFile: `{}`}, ""},
		// Two packages entries merged into one row are strict only when each is, in either order.
		"a merged copy optional after": {map[string]string{pnpmLockFile: strings.Replace(lock("a@1.0.0", "abc"),
			"}\n\nsnapshots:", "}\n\n  /a@1.0.0:\n    resolution: {integrity: "+integrityA+"}\n    optional: true\n\nsnapshots:", 1), manifestFile: `{}`}, ""},
		"a merged copy optional before": {map[string]string{pnpmLockFile: strings.Replace(lock("a@1.0.0", "abc"),
			"packages:\n\n  a@1.0.0:\n", "packages:\n\n  /a@1.0.0:\n    resolution: {integrity: "+integrityA+"}\n    optional: true\n\n  a@1.0.0:\n", 1), manifestFile: `{}`}, ""},
		// Forms pnpm does not write, which js-yaml reads as false or as true, leave it NULL.
		"a field key in quotes": {map[string]string{pnpmLockFile: strings.Replace(lock("a@1.0.0", "abc"),
			"(patch_hash=abc): {}", "(patch_hash=abc):\n    'dependencies':\n      b: 1.0.0", 1), manifestFile: `{}`}, ""},
		"a packages field key in quotes": {map[string]string{pnpmLockFile: strings.Replace(lock("a@1.0.0", "abc"),
			"}\n\nsnapshots:", "}\n    \"dev\": false\n\nsnapshots:", 1), manifestFile: `{}`}, ""},
		"a block snapshot": {map[string]string{pnpmLockFile: strings.Replace(lock("a@1.0.0", "abc"),
			"(patch_hash=abc): {}", "(patch_hash=abc):\n    dependencies:\n      b: 1.0.0", 1), manifestFile: `{}`}, "1"},
		"optional after a comma with no space": {map[string]string{pnpmLockFile: strings.Replace(lock("a@1.0.0", "abc"),
			"(patch_hash=abc): {}", "(patch_hash=abc): {dev: true,optional: true}", 1), manifestFile: `{}`}, ""},
		"optional after a nested mapping": {map[string]string{pnpmLockFile: strings.Replace(lock("a@1.0.0", "abc"),
			"(patch_hash=abc): {}", "(patch_hash=abc): {dependencies: {},optional: true}", 1), manifestFile: `{}`}, ""},
		"optional 0.00":  {map[string]string{pnpmLockFile: strings.Replace(lock("a@1.0.0", "abc"), "(patch_hash=abc): {}", "(patch_hash=abc):\n    optional: 0.00", 1), manifestFile: `{}`}, ""},
		"optional 0e0":   {map[string]string{pnpmLockFile: strings.Replace(lock("a@1.0.0", "abc"), "(patch_hash=abc): {}", "(patch_hash=abc):\n    optional: 0e0", 1), manifestFile: `{}`}, ""},
		"optional 00":    {map[string]string{pnpmLockFile: strings.Replace(lock("a@1.0.0", "abc"), "(patch_hash=abc): {}", "(patch_hash=abc):\n    optional: 00", 1), manifestFile: `{}`}, ""},
		"optional 0x0_0": {map[string]string{pnpmLockFile: strings.Replace(lock("a@1.0.0", "abc"), "(patch_hash=abc): {}", "(patch_hash=abc):\n    optional: 0x0_0", 1), manifestFile: `{}`}, ""},
		"optional .0":    {map[string]string{pnpmLockFile: strings.Replace(lock("a@1.0.0", "abc"), "(patch_hash=abc): {}", "(patch_hash=abc):\n    optional: {.0: x}", 1), manifestFile: `{}`}, ""},
		"optional 0_":    {map[string]string{pnpmLockFile: strings.Replace(lock("a@1.0.0", "abc"), "(patch_hash=abc): {}", "(patch_hash=abc):\n    optional: 0_", 1), manifestFile: `{}`}, ""},
		"optional 0.0e-5 in flow style": {map[string]string{pnpmLockFile: strings.Replace(lock("a@1.0.0", "abc"),
			"(patch_hash=abc): {}", "(patch_hash=abc): {optional: -0.0e-5}", 1), manifestFile: `{}`}, ""},
	} {
		t.Run(name, func(t *testing.T) {
			home, _ := projectWith(t, test.files)
			rows := run(t, roster(map[string]string{"alice": home}), table.QueryContext{})
			var got []string
			for _, r := range rows {
				if r["source_file"] == pnpmLockFile && r["package_name"] == "a" {
					got = append(got, r["patched"])
				}
			}
			if !reflect.DeepEqual(got, []string{test.want}) {
				t.Errorf("patched = %q, want %q", got, test.want)
			}
		})
	}
}

// TestAParentPnpmWorkspaceIsRead: pnpm finds the nearest pnpm-workspace.yaml at or above the
// project and reads the settings from it and from the package.json beside it (findWorkspaceDir,
// and rootProjectManifestDir in @pnpm/config, at v9.15.9 and v10.33.0). The table searches as far
// as the home, home included, through the checks a project's own file passes, and a name pnpm
// refuses, nearest, leaves the patch unknown, because pnpm fails there.
func TestAParentPnpmWorkspaceIsRead(t *testing.T) {
	lock := "lockfileVersion: '9.0'\n\npatchedDependencies:\n  a@1.0.0:\n    hash: abc\n" +
		"    path: patches/a.patch\n\npackages:\n\n  a@1.0.0:\n    resolution: {integrity: " +
		integrityA + "}\n\nsnapshots:\n\n  a@1.0.0(patch_hash=abc): {}\n"
	const ignoring, plain = "ignorePatchFailures: true\n", "packages:\n  - web\n"
	// Paths are relative to the directory that contains the home, alice.
	base := map[string]string{"alice/mono/web/" + pnpmLockFile: lock, "alice/mono/web/" + manifestFile: `{}`}
	with := func(files map[string]string) map[string]string {
		merged := map[string]string{}
		for path, content := range base {
			merged[path] = content
		}
		for path, content := range files {
			merged[path] = content
		}
		return merged
	}
	cases := map[string]struct {
		files map[string]string
		setup func(t *testing.T, root string)
		want  string
	}{
		"no workspace":                {files: base, want: "1"},
		"parent workspace":            {files: with(map[string]string{"alice/mono/" + pnpmWorkspaceFile: plain, "alice/mono/" + manifestFile: `{}`}), want: "1"},
		"parent workspace setting":    {files: with(map[string]string{"alice/mono/" + pnpmWorkspaceFile: ignoring, "alice/mono/" + manifestFile: `{}`}), want: ""},
		"parent package.json setting": {files: with(map[string]string{"alice/mono/" + pnpmWorkspaceFile: plain, "alice/mono/" + manifestFile: `{"pnpm": {"ignorePatchFailures": true}}`}), want: ""},
		// pnpm reads the workspace root's package.json, and a per-project install, which writes a
		// member's own lockfile, the member's too (recursive.ts at v10.33.0).
		"project package.json setting under a workspace": {files: with(map[string]string{"alice/mono/web/" + manifestFile: `{"pnpm": {"ignorePatchFailures": true}}`, "alice/mono/" + pnpmWorkspaceFile: plain + "sharedWorkspaceLockfile: false\n", "alice/mono/" + manifestFile: `{}`}), want: ""},
		// A per-project install spreads the project's own .npmrc over its options, any key
		// camelCased (readLocalConfig, and recursive.ts at v10.33.0), so under a workspace a
		// project .npmrc may set ignorePatchFailures. It is not read, as it can hold credentials.
		"project .npmrc under a workspace":     {files: with(map[string]string{"alice/mono/web/.npmrc": "ignore-patch-failures=true\n", "alice/mono/" + pnpmWorkspaceFile: plain, "alice/mono/" + manifestFile: `{}`}), want: ""},
		"project .npmrc in the workspace root": {files: with(map[string]string{"alice/mono/web/.npmrc": "registry=https://example.com/\n", "alice/mono/web/" + pnpmWorkspaceFile: plain}), want: ""},
		// Without a workspace a project .npmrc can still name lockfile-dir, which moves the
		// package.json pnpm reads settings from (rootProjectManifestDir in config/config at
		// v10.33.0), so any project .npmrc leaves the patch NULL.
		"project .npmrc with no workspace": {files: with(map[string]string{"alice/mono/web/.npmrc": "lockfile-dir=../settings\n", "alice/mono/settings/" + manifestFile: `{"pnpm": {"ignorePatchFailures": true}}`}), want: ""},
		// npm-conf 3.0.2, which pnpm 10.33.0 uses, loads the workspace directory's .npmrc too
		// (workspace-prefix), and its lockfile-dir moves the package.json read for settings.
		"workspace .npmrc above the project": {files: with(map[string]string{"alice/mono/.npmrc": "lockfile-dir=settings\n", "alice/mono/settings/" + manifestFile: `{"pnpm": {"ignorePatchFailures": true}}`, "alice/mono/" + pnpmWorkspaceFile: plain, "alice/mono/" + manifestFile: `{}`}), want: ""},
		"workspace .npmrc that is a directory": {setup: func(t *testing.T, root string) {
			if err := os.MkdirAll(filepath.Join(root, "alice", "mono", ".npmrc"), 0o755); err != nil {
				t.Fatal(err)
			}
		}, files: with(map[string]string{"alice/mono/" + pnpmWorkspaceFile: plain, "alice/mono/" + manifestFile: `{}`}), want: "1"},
		"parent workspace without package.json": {files: with(map[string]string{"alice/mono/" + pnpmWorkspaceFile: plain}), want: ""},
		"parent workspace not read":             {files: with(map[string]string{"alice/mono/" + pnpmWorkspaceFile: "{packages: [web]}\n", "alice/mono/" + manifestFile: `{}`}), want: ""},
		"parent workspace malformed":            {files: with(map[string]string{"alice/mono/" + pnpmWorkspaceFile: "a: 1\na: 2\n", "alice/mono/" + manifestFile: `{}`}), want: ""},
		"workspace at the home":                 {files: with(map[string]string{"alice/" + pnpmWorkspaceFile: ignoring, "alice/" + manifestFile: `{}`}), want: ""},
		"workspace above the home":              {files: with(map[string]string{pnpmWorkspaceFile: ignoring, manifestFile: `{}`}), want: "1"},
		"refused name above the home":           {files: with(map[string]string{".pnpm-workspace.yaml": plain}), want: "1"},
		"nearest workspace wins":                {files: with(map[string]string{"alice/mono/" + pnpmWorkspaceFile: plain, "alice/mono/" + manifestFile: `{}`, "alice/" + pnpmWorkspaceFile: ignoring, "alice/" + manifestFile: `{}`}), want: "1"},
		"project workspace wins":                {files: with(map[string]string{"alice/mono/web/" + pnpmWorkspaceFile: plain, "alice/mono/" + pnpmWorkspaceFile: ignoring, "alice/mono/" + manifestFile: `{}`}), want: "1"},
		"refused name at the project":           {files: with(map[string]string{"alice/mono/web/pnpm-workspace.yml": plain}), want: ""},
		// find-up tries pnpm-workspace.yaml first in each directory.
		"workspace beside a refused name":      {files: with(map[string]string{"alice/mono/web/" + pnpmWorkspaceFile: plain, "alice/mono/web/pnpm-workspaces.yaml": plain}), want: "1"},
		"refused name nearer than a workspace": {files: with(map[string]string{"alice/mono/.pnpm-workspaces.yml": plain, "alice/" + pnpmWorkspaceFile: plain, "alice/" + manifestFile: `{}`}), want: ""},
		// find-up matches files only, so a directory with one of the names is passed over.
		"refused name that is a directory": {setup: func(t *testing.T, root string) {
			if err := os.MkdirAll(filepath.Join(root, "alice", "mono", "pnpm-workspace.yml"), 0o755); err != nil {
				t.Fatal(err)
			}
		}, files: base, want: "1"},
		// A pnpm-workspace.yaml at the project that is a directory is passed over too.
		"project workspace that is a directory": {setup: func(t *testing.T, root string) {
			if err := os.MkdirAll(filepath.Join(root, "alice", "mono", "web", pnpmWorkspaceFile), 0o755); err != nil {
				t.Fatal(err)
			}
		}, files: with(map[string]string{"alice/mono/" + pnpmWorkspaceFile: plain, "alice/mono/" + manifestFile: `{}`}), want: "1"},
		"parent workspace a hard link": {setup: func(t *testing.T, root string) {
			testutil.WriteFile(t, filepath.Join(root, "alice", "other.yaml"), plain)
			if err := os.Link(filepath.Join(root, "alice", "other.yaml"), filepath.Join(root, "alice", "mono", pnpmWorkspaceFile)); err != nil {
				t.Fatal(err)
			}
		}, files: with(map[string]string{"alice/mono/" + manifestFile: `{}`}), want: ""},
		// A link whose target is not there is not a file to find-up, which looks further up, so
		// the strict workspace at the home is the one read.
		"dangling link then a workspace above": {setup: func(t *testing.T, root string) {
			// Checked on POSIX, where the scan refuses the link with O_NOFOLLOW. Windows link
			// handling is the next case's.
			if runtime.GOOS == "windows" {
				t.Skip("POSIX link handling")
			}
			if err := os.Symlink("missing.yaml", filepath.Join(root, "alice", "mono", pnpmWorkspaceFile)); err != nil {
				t.Fatal(err)
			}
		}, files: with(map[string]string{"alice/mono/" + manifestFile: `{}`, "alice/" + pnpmWorkspaceFile: plain, "alice/" + manifestFile: `{}`}), want: "1"},
		// Whether the search goes on past such a link or stops at it, a non-strict workspace at the
		// home gives NULL, which runs on Windows too, where the link may be refused differently.
		"dangling link then a non-strict workspace above": {setup: func(t *testing.T, root string) {
			if err := os.Symlink("missing.yaml", filepath.Join(root, "alice", "mono", pnpmWorkspaceFile)); err != nil {
				if runtime.GOOS == "windows" {
					t.Skip("cannot create a symbolic link:", err)
				}
				t.Fatal(err)
			}
		}, files: with(map[string]string{"alice/mono/" + manifestFile: `{}`, "alice/" + pnpmWorkspaceFile: ignoring, "alice/" + manifestFile: `{}`}), want: ""},
	}
	for _, name := range []string{"pnpm-workspaces.yaml", "pnpm-workspaces.yml", "pnpm-workspace.yml",
		".pnpm-workspace.yaml", ".pnpm-workspace.yml", ".pnpm-workspaces.yaml", ".pnpm-workspaces.yml"} {
		cases["refused name "+name] = struct {
			files map[string]string
			setup func(t *testing.T, root string)
			want  string
		}{files: with(map[string]string{"alice/mono/" + name: plain, "alice/" + pnpmWorkspaceFile: plain, "alice/" + manifestFile: `{}`}), want: ""}
	}
	for name, test := range cases {
		t.Run(name, func(t *testing.T) {
			root := t.TempDir()
			home := filepath.Join(root, "alice")
			for path, content := range test.files {
				testutil.WriteFile(t, filepath.Join(root, filepath.FromSlash(path)), content)
			}
			if test.setup != nil {
				test.setup(t, root)
			}
			claudeList(t, home, filepath.Join(home, "mono", "web"))
			rows := run(t, roster(map[string]string{"alice": home}), table.QueryContext{})
			var got []string
			for _, r := range rows {
				if r["source_file"] == pnpmLockFile && r["package_name"] == "a" {
					got = append(got, r["patched"])
				}
			}
			if !reflect.DeepEqual(got, []string{test.want}) {
				t.Errorf("patched = %q, want %q", got, test.want)
			}
		})
	}
}

// TestARecordedParentWithAWorkspaceDirectory: a recorded project whose pnpm-workspace.yaml is a
// directory does not end the search for a member below it, which reads the home's workspace, as
// pnpm's find-up passes over a directory, whether or not the parent is recorded too.
func TestARecordedParentWithAWorkspaceDirectory(t *testing.T) {
	for _, recordParent := range []bool{false, true} {
		root := t.TempDir()
		home := filepath.Join(root, "alice")
		testutil.WriteFile(t, filepath.Join(home, "mono", "web", pnpmLockFile), "lockfileVersion: '9.0'\n\n"+
			"patchedDependencies:\n  a@1.0.0:\n    hash: abc\n    path: patches/a.patch\n\npackages:\n\n"+
			"  a@1.0.0:\n    resolution: {integrity: "+integrityA+"}\n\nsnapshots:\n\n  a@1.0.0(patch_hash=abc): {}\n")
		testutil.WriteFile(t, filepath.Join(home, "mono", "web", manifestFile), `{}`)
		testutil.WriteFile(t, filepath.Join(home, "mono", manifestFile), `{}`)
		if err := os.MkdirAll(filepath.Join(home, "mono", pnpmWorkspaceFile), 0o755); err != nil {
			t.Fatal(err)
		}
		testutil.WriteFile(t, filepath.Join(home, pnpmWorkspaceFile), "packages: [mono/*]\n")
		testutil.WriteFile(t, filepath.Join(home, manifestFile), `{}`)
		projects := []string{filepath.Join(home, "mono", "web")}
		if recordParent {
			projects = append(projects, filepath.Join(home, "mono"))
		}
		claudeList(t, home, projects...)
		var got []string
		for _, r := range run(t, roster(map[string]string{"alice": home}), table.QueryContext{}) {
			if r["source_file"] == pnpmLockFile && r["package_name"] == "a" {
				got = append(got, r["patched"])
			}
		}
		if !reflect.DeepEqual(got, []string{"1"}) {
			t.Errorf("parent recorded %v: patched = %q, want 1", recordParent, got)
		}
	}
}

// TestAHomeProjectWithAWorkspaceDirectory: a pnpm-workspace.yaml directory in a home recorded as a
// project is passed over whether or not a project sorted before it searched the home first, as
// Gemini found on d9d46f9 with `-other`, which sorts before `.`.
func TestAHomeProjectWithAWorkspaceDirectory(t *testing.T) {
	for _, other := range []bool{false, true} {
		home := filepath.Join(t.TempDir(), "alice")
		testutil.WriteFile(t, filepath.Join(home, pnpmLockFile), "lockfileVersion: '9.0'\n\n"+
			"patchedDependencies:\n  a@1.0.0:\n    hash: abc\n    path: patches/a.patch\n\npackages:\n\n"+
			"  a@1.0.0:\n    resolution: {integrity: "+integrityA+"}\n\nsnapshots:\n\n  a@1.0.0(patch_hash=abc): {}\n")
		testutil.WriteFile(t, filepath.Join(home, manifestFile), `{}`)
		if err := os.MkdirAll(filepath.Join(home, pnpmWorkspaceFile), 0o755); err != nil {
			t.Fatal(err)
		}
		projects := []string{home}
		if other {
			testutil.WriteFile(t, filepath.Join(home, "-other", manifestFile), `{}`)
			projects = append(projects, filepath.Join(home, "-other"))
		}
		claudeList(t, home, projects...)
		var got []string
		for _, r := range run(t, roster(map[string]string{"alice": home}), table.QueryContext{}) {
			if r["source_file"] == pnpmLockFile && r["package_name"] == "a" {
				got = append(got, r["patched"])
			}
		}
		if !reflect.DeepEqual(got, []string{"1"}) {
			t.Errorf("-other recorded %v: patched = %q, want 1", other, got)
		}
	}
}

// TestAParentPnpmWorkspaceNameMatchesAsTheFilesystemDoes: pnpm looks a name up by stat, so on a
// case-insensitive filesystem PNPM-WORKSPACE.YAML is its workspace file and on a case-sensitive one
// it is not, and the table finds it the same way.
func TestAParentPnpmWorkspaceNameMatchesAsTheFilesystemDoes(t *testing.T) {
	root := t.TempDir()
	home := filepath.Join(root, "alice")
	testutil.WriteFile(t, filepath.Join(home, "mono", "web", pnpmLockFile), "lockfileVersion: '9.0'\n\n"+
		"patchedDependencies:\n  a@1.0.0:\n    hash: abc\n    path: patches/a.patch\n\npackages:\n\n"+
		"  a@1.0.0:\n    resolution: {integrity: "+integrityA+"}\n\nsnapshots:\n\n  a@1.0.0(patch_hash=abc): {}\n")
	testutil.WriteFile(t, filepath.Join(home, "mono", "web", manifestFile), `{}`)
	testutil.WriteFile(t, filepath.Join(home, "mono", "PNPM-WORKSPACE.YAML"), "ignorePatchFailures: true\n")
	testutil.WriteFile(t, filepath.Join(home, "mono", manifestFile), `{}`)
	_, err := os.Stat(filepath.Join(home, "mono", pnpmWorkspaceFile))
	want := "1"
	if err == nil {
		want = ""
	}
	claudeList(t, home, filepath.Join(home, "mono", "web"))
	var got []string
	for _, r := range run(t, roster(map[string]string{"alice": home}), table.QueryContext{}) {
		if r["source_file"] == pnpmLockFile && r["package_name"] == "a" {
			got = append(got, r["patched"])
		}
	}
	if !reflect.DeepEqual(got, []string{want}) {
		t.Errorf("patched = %q, want %q (case-insensitive filesystem: %v)", got, want, err == nil)
	}
}

// TestPnpmWorkspaceFindingNamesTheFile: a finding about pnpm-workspace.yaml, such as one past the
// size cap, starts with the file's name, as one about node_modules/.modules.yaml does.
func TestPnpmWorkspaceFindingNamesTheFile(t *testing.T) {
	for _, file := range []string{pnpmModulesFile, pnpmWorkspaceFile} {
		published := publish(row{SourceFile: file, Warning: projectscan.Warning{Code: warnLockfileMalformed}})
		if want := file + ": " + warnSentences[warnLockfileMalformed]; published["warning"] != want {
			t.Errorf("%s: warning %q, want %q", file, published["warning"], want)
		}
	}
}

// TestPnpmWorkspaceKeysAreCapped: past maxRecordsPerFile distinct top-level keys, which are kept
// to find a repeat, the file counts as not read, so memory stays bounded.
func TestPnpmWorkspaceKeysAreCapped(t *testing.T) {
	var data strings.Builder
	for index := range maxRecordsPerFile + 1 {
		data.WriteString("k" + strconv.Itoa(index) + ": 1\n")
	}
	if parsePnpmWorkspace([]byte(data.String())).PatchFailuresUnset {
		t.Error("a file past the key cap read as unset")
	}
}

// TestParsePnpmWorkspaceSetting: ignorePatchFailures is read as unset only when it is absent or
// false or null as js-yaml reads them, in the block style pnpm writes.
func TestParsePnpmWorkspaceSetting(t *testing.T) {
	for data, want := range map[string]bool{
		"":                                  true,
		"packages:\n  - 'a'\n":              true,
		"ignorePatchFailures: False # no\n": true,
		// A backslash in a comment after a quoted key's value is not in the key.
		"'extra': x # a\\b\n": true,
		// pnpm 10.33.0 refuses a manifest whose packages is set and not a list of non-empty
		// strings (assertValidWorkspaceManifestPackages in workspace/read-manifest).
		"packages: true\n":             false,
		"packages: apps\n":             false,
		"packages: {}\n":               false,
		"packages: [a, '']\n":          false,
		"packages: [a, 1]\n":           false,
		"packages: [a,, b]\n":          false,
		"packages: [, a]\n":            false,
		"packages:\n  - a\n  - null\n": false,
		"packages:\n  a: b\n":          false,
		"packages:\n  - - a\n":         false,
		"packages: false\n":            true,
		"packages: ~\n":                true,
		// pnpm 10.33.0 requires catalog to be null or a mapping of strings, and catalogs to be null
		// or a mapping of such mappings (catalogs.ts in workspace/read-manifest).
		"catalog: true\nignorePatchFailures: false\n": false,
		"catalog: []\n":                                false,
		"catalog: x\n":                                 false,
		"catalog:\n  a: false\n":                       false,
		"catalog:\n  a:\n":                             false,
		"catalog:\n  a: 1\n":                           false,
		"catalog:\n  - a\n":                            false,
		"catalog:\n  a: ^1.0.0 # pin\n  'b': '2'\n":    true,
		"catalog: {}\n":                                true,
		"catalog: ~\n":                                 true,
		"catalog:\n":                                   true,
		"catalogs: []\n":                               false,
		"catalogs: true\n":                             false,
		"catalogs:\n  react: x\n":                      false,
		"catalogs:\n  react:\n":                        false,
		"catalogs:\n  react:\n  vue: {}\n":             false,
		"catalogs:\n  react:\n    a: false\n":          false,
		"catalogs:\n  react:\n    - a\n":               false,
		"catalogs:\n  react:\n    a: ^18\n  vue: {}\n": true,
		"catalogs:\n":                                  true,
		"packages: # members\n  - a\n":                 true,
		"packages: [a] # members\n":                    true,
		"packages:\n":                                  true,
		"packages: ['apps/*', libs]\n":                 true,
		"packages:\n  - 'apps/*'\n  - libs\n":          true,
		// pnpm writes an override's selector as a plain key, spaces included, as js-yaml reads it.
		"overrides:\n  path-to-regexp@>=4.0.0 <6.3.0: ^6.3.0\n": true,
		"overrides:\n  a@>=1  <2: ^2\n":                         true,
		"overrides:\n  a@1 : ^2\n":                              true,
		"overrides:\n  a@1 #x: ^2\n":                            false,
		// js-yaml's white space is a space or a tab, so a no-break space is a value.
		"ignorePatchFailures:\n  \u00a0\n":       false,
		"ignorePatchFailures: false\n  \u00a0\n": false,
		// js-yaml ends a comment at a CR alone, and so does this reading.
		"# settings\rignorePatchFailures: true\n":                  false,
		"ignorePatchFailures: ~\n":                                 true,
		"ignorePatchFailures:\n\npackages: []\n":                   true,
		"'ignorePatchFailures': true\n":                            false,
		"ignorePatchFailures: 'false'\n":                           false,
		"ignorePatchFailures:\n  true\n":                           false,
		"ignorePatchFailures: false\nignorePatchFailures: false\n": false,
		"<<: *base\n":                      false,
		"---\nignorePatchFailures: true\n": false,
		"---\npackages:\n  - '.'\nignorePatchFailures: false\n": true,
		"# a\n--- # b\nignorePatchFailures: false\n":            true,
		"---\n  ignorePatchFailures: false\n":                   false,
		"---\npackages: []\n---\nignorePatchFailures: false\n":  false,
		"--- {}\n": false, "...\n": false, "\t---\nignorePatchFailures: false\n": false,
		"\tignorePatchFailures: false\n":                      false,
		"  packages:\n    - a\n  ignorePatchFailures: true\n": false,
		"ignorePatchFailures: false\n  more\n":                false,
		"ignorePatchFailures: ~\n  more\n":                    false,
		"\"\\x69gnorePatchFailures\": true\n":                 false,
		"${FOO:-ignorePatchFailures}: true\n":                 false,
		// readFlowCollection needs a `,` or a closer after a nested collection, js-yaml 4.1.0
		// refuses an empty entry, and storeMappingPair refuses a key repeated in one mapping.
		"custom: [[a] b]\nignorePatchFailures: false\n":                         false,
		"custom: [[a], b]\nignorePatchFailures: false\n":                        false,
		"custom: [a,,b]\nignorePatchFailures: false\n":                          false,
		"custom: [,a]\nignorePatchFailures: false\n":                            false,
		"custom: [a,b,]\nignorePatchFailures: false\n":                          false,
		"custom: {a: 1, a: 2}\nignorePatchFailures: false\n":                    false,
		"custom:\n  a: 1\n  a: 2\nignorePatchFailures: false\n":                 false,
		"custom:\n  a: 1\n  'a': 2\nignorePatchFailures: false\n":               false,
		"custom:\n  - a: 1\n    a: 2\nignorePatchFailures: false\n":             false,
		"custom:\n  a:\n    b: 1\n  c:\n    b: 2\nignorePatchFailures: false\n": true,
		"custom:\n  - a: 1\n  - a: 2\nignorePatchFailures: false\n":             true,
		"custom:\n  1: a\n  1.0: b\nignorePatchFailures: false\n":               false,
		"custom:\n  null: a\n  ~: b\nignorePatchFailures: false\n":              false,
		// js-yaml 4.1.0 refuses a line under a scalar sequence entry, a key at a sequence's
		// level or a sequence at a mapping's, an indicator, alias, anchor or tag starting a flow
		// entry, which this reading does not follow, and a second `...`.
		"a:\n  - 1\n    b: 2\nignorePatchFailures: false\n":           false,
		"a:\n  -\n  b: 1\nignorePatchFailures: false\n":               false,
		"a:\n  b: 1\n  - c\nignorePatchFailures: false\n":             false,
		"a:\n  -\n    b: 1\n   c: 2\nignorePatchFailures: false\n":    false,
		"a:\n  b: 1\n  c\nignorePatchFailures: false\n":               false,
		"a:\n  - b: 1\n    c: 2\n  - d\nignorePatchFailures: false\n": true,
		"a:\n  -\n    b: 1\n    c: 2\nignorePatchFailures: false\n":   true,
		"a:\n  - - b\n    - c\nignorePatchFailures: false\n":          true,
		"packages: [- a]\nignorePatchFailures: false\n":               false,
		"packages: [*a]\nignorePatchFailures: false\n":                false,
		"packages: [&a b]\nignorePatchFailures: false\n":              false,
		"packages: [-a, -1]\nignorePatchFailures: false\n":            false,
		"ignorePatchFailures: false\n...\n...\n":                      false,
		// A quoted key with `$`, which pnpm may expand to the setting, a line dedented from an
		// empty value to no open level, a control character, which js-yaml refuses, and more
		// levels than maxNestingDepth are not read.
		// js-yaml refuses a tab after a `-` before a nested mapping or sequence, and this reading
		// refuses a tab there before any item.
		"a:\n  -\tb: 1\nignorePatchFailures: false\n":                                false,
		"a:\n  - \tb: 1\nignorePatchFailures: false\n":                               false,
		"a:\n  -\t- b\nignorePatchFailures: false\n":                                 false,
		"'${MISSING:-ignorePatchFailures}': true\n":                                  false,
		"\"${A}\": true\n":                                                           false,
		"custom:\n  a:\n    b:\n   c: 1\nignorePatchFailures: false\n":               false,
		"custom:\n  a:\n    b:\n  c: 1\nignorePatchFailures: false\n":                true,
		"custom: \"a\x00b\"\nignorePatchFailures: false\n":                           false,
		"custom: a\x01b\nignorePatchFailures: false\n":                               false,
		"# a\x00\nignorePatchFailures: false\n":                                      false,
		"custom: a\xc2\x85b\nignorePatchFailures: false\n":                           false,
		"custom: \xff\nignorePatchFailures: false\n":                                 false,
		"custom: é\nignorePatchFailures: false\n":                                    true,
		"custom:\n  " + strings.Repeat("- ", 40) + "x\nignorePatchFailures: false\n": false,
		"custom:\n  " + strings.Repeat("- ", 20) + "x\nignorePatchFailures: false\n": true,
		"ignorePatchFailures: # default\n":                                           true,
		"packages: [}\n":                                                             false, "packages: {]\n": false,
		"packages: ['packages/a # b']\nignorePatchFailures: false\n": true,
		"custom: \"a # b\"\nignorePatchFailures: false\n":            true,
		"custom: 'it''s # x' # c\n":                                  true,
		"packages:\n  - [\n":                                         false,
		"packages:\n  - 'a\n":                                        false,
		"extra:\n  - 'a'\n  - [b, c] # x\n":                          true,
		"extra:\n  a: {x: [1}\n":                                     false,
		// js-yaml 4.1.0 reads a quote inside a flow plain scalar as text, a comment right after a
		// flow collection and after any spaces past `---` or `...`, and refuses a value starting
		// with `]`, a mapping on the value's line, and an escape YAML does not define.
		"packages: [it's]\n": true, "packages: [1]#comment\n": false,
		"---  # comment\npackages:\n  - a\n": true, "packages: [a]\n...  # c\n": true,
		"packages: [it's, ']\n": false, "packages: [\"a\\z\"]\n": false,
		"packages: ]\n": false, "packages: a: b\n": false, "packages: a:\n": false,
		// readFlowCollection needs a comma between entries, a leading `---` takes a comment with
		// no space before it (readDocument), and `...` needs a space first (testDocumentSeparator).
		"packages: [\"a\" \"b\"]\n": false, "packages: [\"a\", \"b\"]\n": true,
		"---#comment\nignorePatchFailures: false\n": true, "packages: []\n...#c\n": false,
		// js-yaml 4.1.0 refuses a key starting with an indicator or empty, a value starting
		// with a sequence or explicit key indicator, a tab in a nested line's indentation, a
		// comment inside a flow collection, and a line between levels or under a scalar.
		": a\n": false, "]: a\n": false, ",a: b\n": false, "packages: - a\n": false, "packages: ? a\n": false,
		"packages:\n \t- a\n": false, "packages:\n  -\t[\n": false, "packages: [[a]#c]\n": false,
		"custom: foo\n  bar: baz\nignorePatchFailures: false\n":          false,
		"packages:\n  - a\n - b\nignorePatchFailures: false\n":           false,
		"extra:\n  a:\n    b: 1\n  c: 2\nignorePatchFailures: false\n":   true,
		"catalog:\n  a:\n    b: 1\n  c: 2\nignorePatchFailures: false\n": false,
		"extra:\n  - name: a\n    dir: b\nignorePatchFailures: false\n":  true,
		"packages: []\npackages: []\nignorePatchFailures: false\n":       false,
		"packages: []\n'packages': []\n":                                 false,
		"ignorePatchFailures:\t# c\n":                                    true,
		"ignorePatchFailures: false\n...\n":                              true,
		"ignorePatchFailures: false\n... # c\n":                          true,
		"ignorePatchFailures: false\n...\nignorePatchFailures: true\n":   false,
		"...\nignorePatchFailures: false\n":                              false,
		"packages: [\n":                                                  false,
		"packages: ['.', \"b]\"] # c\nignorePatchFailures: false\n":      true,
		"packages: {a: [1, 2]}\n":                                        false,
		"packages: [a, [b]\n":                                            false,
		"packages: \"a\n":                                                false,
		"packages: 'a' x\n":                                              false,
		"# a\n\n  ignorePatchFailures: false\n":                          false,
	} {
		if got := parsePnpmWorkspace([]byte(data)).PatchFailuresUnset; got != want {
			t.Errorf("%q: unset = %v, want %v", data, got, want)
		}
	}
}

// TestCorepackFolderIsNotProbedAfterAStop: a stop before a folder leaves it unprobed, so a
// network mount is not touched after a cancellation, and no row is made for it.
func TestCorepackFolderIsNotProbedAfterAStop(t *testing.T) {
	home := filepath.Join(t.TempDir(), "alice")
	saved := seams
	t.Cleanup(func() { seams = saved })
	probes := 0
	seams.ProbeProject = func(string, string) error {
		probes++
		return fsscan.ErrNetworkFilesystem
	}
	scope := projectscan.HomeScope{Home: home, Wanted: func(string) bool { return true },
		Continue: func() bool { return false }}
	if rows := corepackRows(scope); len(rows) != 0 || probes != 0 {
		t.Errorf("rows %+v, %d probes, want none of either", rows, probes)
	}
}

// TestCorepackFolderOnAnotherFilesystemIsNotListed: a Corepack folder on a network filesystem
// the home is not on is probed as a project's directory is and not listed, with a finding, so a
// stalled mount is not enumerated.
func TestCorepackFolderOnAnotherFilesystemIsNotListed(t *testing.T) {
	home := filepath.Join(t.TempDir(), "alice")
	current := filepath.Join(home, corepackFolders()[0])
	testutil.WriteFile(t, filepath.Join(current, "yarn", "4.5.0", corepackMarkerFile), `{}`)
	saved := seams
	t.Cleanup(func() { seams = saved })
	listed := false
	seams.ProbeProject = func(base, rel string) error {
		if rel == corepackFolders()[0] {
			return fsscan.ErrNetworkFilesystem
		}
		return saved.ProbeProject(base, rel)
	}
	rows := run(t, roster(map[string]string{"alice": home}), table.QueryContext{})
	var found []string
	for _, r := range rows {
		if r["project_path"] == current {
			listed = listed || r["package_name"] != ""
			found = append(found, r["warning"])
		}
	}
	if listed || len(found) != 1 || !strings.HasPrefix(found[0], ".corepack: this Corepack folder is stored") ||
		!strings.Contains(found[0], "reason=network_filesystem") {
		t.Errorf("listed %v, rows %q, want one stored-elsewhere finding and no version", listed, found)
	}
}

// TestCorepackManagerOnAnotherFilesystemIsNotListed: a package manager's directory under a local
// Corepack folder that is on a network filesystem the home is not on is not listed, with a
// finding, and the other managers are still read.
func TestCorepackManagerOnAnotherFilesystemIsNotListed(t *testing.T) {
	home := filepath.Join(t.TempDir(), "alice")
	current := filepath.Join(home, corepackFolders()[0])
	testutil.WriteFile(t, filepath.Join(current, "yarn", "4.5.0", corepackMarkerFile), `{}`)
	testutil.WriteFile(t, filepath.Join(current, "pnpm", "9.0.0", corepackMarkerFile), `{}`)
	saved := seams
	t.Cleanup(func() { seams = saved })
	seams.ProbeProject = func(base, rel string) error {
		if rel == filepath.Join(corepackFolders()[0], "yarn") {
			return fsscan.ErrNetworkFilesystem
		}
		return saved.ProbeProject(base, rel)
	}
	rows := run(t, roster(map[string]string{"alice": home}), table.QueryContext{})
	var names, found []string
	for _, r := range rows {
		if r["project_path"] != current {
			continue
		}
		if r["package_name"] != "" {
			names = append(names, r["package_name"]+" "+r["scan_complete"])
		} else {
			found = append(found, r["warning"])
		}
	}
	if !reflect.DeepEqual(names, []string{"pnpm 0"}) || len(found) != 1 ||
		!strings.Contains(found[0], "reason=network_filesystem") {
		t.Errorf("packages %q, warnings %q, want pnpm alone and one stored-elsewhere finding", names, found)
	}
}

// TestCorepackVersionOnAnotherFilesystemIsNotRead: a version directory on a network filesystem
// the home is not on, under a local manager directory, has its .corepack left unread, with a
// finding, and the manager's other versions are still read.
func TestCorepackVersionOnAnotherFilesystemIsNotRead(t *testing.T) {
	home := filepath.Join(t.TempDir(), "alice")
	current := filepath.Join(home, corepackFolders()[0])
	for _, version := range []string{"4.5.0", "4.6.0"} {
		testutil.WriteFile(t, filepath.Join(current, "yarn", version, corepackMarkerFile), `{}`)
	}
	saved := seams
	t.Cleanup(func() { seams = saved })
	seams.ProbeProject = func(base, rel string) error {
		if rel == filepath.Join(corepackFolders()[0], "yarn", "4.5.0") {
			return fsscan.ErrNetworkFilesystem
		}
		return saved.ProbeProject(base, rel)
	}
	rows := corepackRows(projectscan.HomeScope{Home: home, Wanted: func(string) bool { return true },
		Continue: func() bool { return true }})
	var versions []string
	elsewhere := 0
	for _, r := range rows {
		if r.Entry.Version != "" {
			versions = append(versions, r.Entry.Version)
		}
		if r.Warning.Code == warnCorepackElsewhere {
			elsewhere++
		}
	}
	if !reflect.DeepEqual(versions, []string{"4.6.0"}) || elsewhere != 1 {
		t.Errorf("rows %+v, want 4.6.0 alone and one stored-elsewhere finding", rows)
	}
}

// TestCorepackManagerIsNotListedAfterAStop: a stop for the budget during a manager directory's
// probe, which can stall on a mount, leaves the directory unlisted.
func TestCorepackManagerIsNotListedAfterAStop(t *testing.T) {
	home := filepath.Join(t.TempDir(), "alice")
	current := filepath.Join(home, corepackFolders()[0])
	testutil.WriteFile(t, filepath.Join(current, "yarn", "4.5.0", corepackMarkerFile), `{}`)
	saved := seams
	t.Cleanup(func() { seams = saved })
	stop, probedVersion := false, false
	seams.ProbeProject = func(base, rel string) error {
		stop = stop || rel == filepath.Join(corepackFolders()[0], "yarn")
		probedVersion = probedVersion || strings.HasSuffix(rel, "4.5.0")
		return saved.ProbeProject(base, rel)
	}
	savedList := listSubdirNames
	t.Cleanup(func() { listSubdirNames = savedList })
	listedAfterStop := false
	listSubdirNames = func(base, rel string, limit int) ([]string, int, bool, error) {
		listedAfterStop = listedAfterStop || stop
		return savedList(base, rel, limit)
	}
	rows := corepackRows(projectscan.HomeScope{Home: home, Wanted: func(string) bool { return true },
		Continue: func() bool { return !stop }})
	if probedVersion || listedAfterStop || len(rows) != 0 {
		t.Errorf("rows %+v, version probed %v, listed after the stop %v, want nothing listed",
			rows, probedVersion, listedAfterStop)
	}
}

// TestCorepackNullHashIsCounted: a `.corepack` whose hash is null has a value that is not a
// digest, which is counted as other non-string hashes are and makes integrity_recorded 1, and one
// with no hash has nothing to count or record.
func TestCorepackNullHashIsCounted(t *testing.T) {
	home := t.TempDir()
	for content, want := range map[string]bool{`{"hash": null}`: true, `{"hash": 5}`: true, `{}`: false} {
		testutil.WriteFile(t, filepath.Join(home, "yarn", "4.5.0", corepackMarkerFile), content)
		// The owner check takes the uid on POSIX and the whole SID on Windows, as OwnerID gives.
		owner, sid := testutil.Account()
		if runtime.GOOS == "windows" {
			owner = sid
		}
		found, finding, finished := corepackVersion(home, owner, filepath.Join("yarn", "4.5.0"), "yarn", "4.5.0")
		// A hash present in any form is recorded, as one in an unread form is.
		if !finished || finding != nil || found.checksumUnread != want || found.checksumOnly != want {
			t.Errorf("%s: finished %v, finding %v, unread %v, recorded %v, want both %v", content,
				finished, finding, found.checksumUnread, found.checksumOnly, want)
		}
	}
}

// TestCorepackProbeFailureIsNotRead: a manager's or a version's directory whose storage probe fails
// for a reason other than its storage is not listed or read, with a finding, as the folder's is.
func TestCorepackProbeFailureIsNotRead(t *testing.T) {
	home := filepath.Join(t.TempDir(), "alice")
	current := filepath.Join(home, corepackFolders()[0])
	testutil.WriteFile(t, filepath.Join(current, "yarn", "4.5.0", corepackMarkerFile), `{}`)
	testutil.WriteFile(t, filepath.Join(current, "pnpm", "9.0.0", corepackMarkerFile), `{}`)
	testutil.WriteFile(t, filepath.Join(current, "npm", "10.0.0", corepackMarkerFile), `{}`)
	saved := seams
	t.Cleanup(func() { seams = saved })
	seams.ProbeProject = func(base, rel string) error {
		if rel == filepath.Join(corepackFolders()[0], "yarn") ||
			rel == filepath.Join(corepackFolders()[0], "npm", "10.0.0") {
			return fs.ErrPermission
		}
		return saved.ProbeProject(base, rel)
	}
	rows := run(t, roster(map[string]string{"alice": home}), table.QueryContext{})
	var names, found []string
	for _, r := range rows {
		if r["project_path"] != current {
			continue
		}
		if r["package_name"] != "" {
			names = append(names, r["package_name"]+" "+r["scan_complete"])
		} else {
			found = append(found, r["warning"])
		}
	}
	// The two findings are the same warning, so they are one row.
	if !reflect.DeepEqual(names, []string{"pnpm 0"}) || len(found) != 1 ||
		!strings.Contains(found[0], "reason=denied") {
		t.Errorf("packages %q, warnings %q, want pnpm alone and one denied finding", names, found)
	}
}
