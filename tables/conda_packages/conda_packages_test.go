package conda_packages

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/osquery/osquery-go/plugin/table"

	"github.com/macadmins/osquery-extension/pkg/fsscan"
	"github.com/macadmins/osquery-extension/pkg/projectscan"
	"github.com/macadmins/osquery-extension/pkg/testutil"
	"github.com/macadmins/osquery-extension/pkg/utils"
)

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
		rows = append(rows, map[string]string{"uid": uid, "uuid": uuid, "username": name,
			"directory": homes[name], "shell": "/bin/zsh"})
	}
	return &utils.MockOsqueryClienter{Data: map[string][]map[string]string{fsscan.UsersQuery: rows}}
}

// noSystem points the system locations at a root with nothing in it for one test.
func noSystem(t *testing.T) {
	t.Helper()
	empty := t.TempDir()
	saved := systemLocations
	systemLocations = func() (string, []string, error) { return empty, []string{"opt/miniconda3"}, nil }
	t.Cleanup(func() { systemLocations = saved })
}

func run(t *testing.T, clienter utils.OsqueryClienter, qc table.QueryContext) []map[string]string {
	t.Helper()
	rows, err := generate(context.Background(), qc, clienter)
	if err != nil {
		t.Fatal(err)
	}
	return rows
}

func constrained(column string, values ...string) table.QueryContext {
	var constraints []table.Constraint
	for _, value := range values {
		constraints = append(constraints, table.Constraint{Operator: table.OperatorEquals, Expression: value})
	}
	return table.QueryContext{Constraints: map[string]table.ConstraintList{column: {Constraints: constraints}}}
}

// writeClaudeProjects writes a Claude Code configuration in home that records each project,
// encoded as JSON, so a path that needs escaping stays valid.
func writeClaudeProjects(t *testing.T, home string, projects ...string) {
	t.Helper()
	recorded := make(map[string]struct{}, len(projects))
	for _, project := range projects {
		recorded[project] = struct{}{}
	}
	data, err := json.Marshal(map[string]any{"projects": recorded})
	if err != nil {
		t.Fatal(err)
	}
	testutil.WriteFile(t, filepath.Join(home, ".claude.json"), string(data))
}

// writeRecord writes a package record conda would read into an environment's conda-meta.
func writeRecord(t *testing.T, env, name, version, build string) {
	t.Helper()
	path := filepath.Join(env, condaMetaDir, name+"-"+version+"-"+build+".json")
	testutil.WriteFile(t, path,
		`{"name": "`+name+`", "version": "`+version+`", "build": "`+build+`", "build_number": 0,
		  "channel": "https://conda.anaconda.org/conda-forge", "subdir": "osx-arm64",
		  "url": "https://conda.anaconda.org/conda-forge/osx-arm64/`+name+`.conda", "files": []}`)
	backdate(t, path)
}

// backdate sets the modification time of the file at path an hour back, so a history a test
// writes after it is later on a file system with coarse times too, where a record with the
// history's time keeps no linked_by.
func backdate(t *testing.T, path string) {
	t.Helper()
	earlier := time.Now().Add(-time.Hour)
	if err := os.Chtimes(path, earlier, earlier); err != nil {
		t.Fatal(err)
	}
}

// packages returns "<name>@<version> <source> <linked_by> <scan_complete>" for each package row.
func packages(rows []map[string]string) []string {
	var out []string
	for _, r := range rows {
		if r["package_name"] != "" {
			out = append(out, r["package_name"]+"@"+r["version"]+" "+r["source"]+" "+
				r["linked_by"]+" "+r["scan_complete"])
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
	sort.Strings(out)
	return out
}

// TestListsHomeEnvironments: a base location, an environment in its envs directory, one in
// ~/.conda/envs and one environments.txt records are each listed once, under the first way they
// were found, with every column the table reports. A prefix outside the home and a line that is
// not an absolute path are counted, and a directory with no conda-meta lists nothing.
func TestListsHomeEnvironments(t *testing.T) {
	noSystem(t)
	home := filepath.Join(t.TempDir(), "alice")
	base := filepath.Join(home, "miniforge3")
	writeRecord(t, base, "openssl", "3.4.0", "h39f12f2_0")
	testutil.WriteFile(t, filepath.Join(base, historyFile), "==> 2026-12-01 16:40:02 <==\n"+
		createdFirst+"# cmd: /opt/miniforge3/bin/micromamba install openssl\n# conda version: 3.8.0\n"+
		"+conda-forge/osx-arm64::openssl-3.4.0-h39f12f2_0\n")
	writeRecord(t, filepath.Join(base, envsDir, "ml"), "libblas", "3.9.0", "26_osxarm64_openblas")
	writeRecord(t, filepath.Join(home, ".conda", "envs", "tools"), "ripgrep", "14.1.1", "h0716509_0")
	recorded := filepath.Join(home, "code", "proj", ".conda")
	writeRecord(t, recorded, "nodejs", "22.11.0", "h08fde81_0")
	testutil.WriteFile(t, filepath.Join(home, "miniconda3", "README"), "not an environment")
	outside := filepath.Join(filepath.Dir(home), "bob", "env")
	testutil.WriteFile(t, filepath.Join(home, ".conda", "environments.txt"),
		strings.Join([]string{base, recorded, outside, "relative/env", "# comment", ""}, "\n"))
	rows := run(t, roster(map[string]string{"alice": home}), table.QueryContext{})
	want := []string{"libblas@3.9.0 home_location  1", "nodejs@22.11.0 environments_list  1",
		"openssl@3.4.0 home_location mamba 1", "ripgrep@14.1.1 home_location  1"}
	if got := packages(rows); !reflect.DeepEqual(got, want) {
		t.Errorf("packages = %q, want %q", got, want)
	}
	if got := warnings(rows); len(got) != 2 ||
		!strings.Contains(got[0], "outside this account's home") || !strings.HasSuffix(got[0], "[count=1]") ||
		!strings.Contains(got[1], "not usable absolute paths, so those environments are not read [count=1]") {
		t.Errorf("warnings = %q, want one outside the home and one malformed", got)
	}
	uid, uuid := testutil.Account()
	// user_id is the account's uuid where osquery reports one, the SID on Windows, and its uid
	// elsewhere.
	userID := uuid
	if userID == "" {
		userID = uid
	}
	for _, r := range rows {
		if r["package_name"] != "openssl" {
			continue
		}
		want := map[string]string{"package_name": "openssl", "version": "3.4.0", "build": "h39f12f2_0",
			"build_number": "0", "channel": "https://conda.anaconda.org/conda-forge",
			"subdir": "osx-arm64", "url_kind": "remote", "url_host": "conda.anaconda.org", "md5": "",
			"sha256": "", "linked_by": "mamba", "has_link_scripts": "0", "environment_path": base, "source": "home_location",
			"source_file": "conda-meta/openssl-3.4.0-h39f12f2_0.json", "project_path": base,
			"user": "alice", "uid": utils.PublishedUID(uid), "user_id": userID,
			"scan_complete": "1", "warning": ""}
		if !reflect.DeepEqual(r, want) {
			t.Errorf("openssl row = %v, want %v", r, want)
		}
	}
}

// pixiMarkerJSON is the EnvironmentFile pixi writes as conda-meta/pixi.
const pixiMarkerJSON = `{"manifest_path": "/Users/alice/app/pixi.toml", "environment_name": "default",
  "pixi_version": "0.87.0", "environment_lock_file_hash": "0000000000000000"}`

// TestListsPixiEnvironmentsInProjects: a recorded project's .pixi/envs environments are listed
// with the project as project_path, and pixi's marker leaves linked_by empty, whether or not
// conda added a revision.
func TestListsPixiEnvironmentsInProjects(t *testing.T) {
	noSystem(t)
	home := filepath.Join(t.TempDir(), "alice")
	project := filepath.Join(home, "app")
	fresh := filepath.Join(project, ".pixi", "envs", "default")
	writeRecord(t, fresh, "cuda-version", "12.6", "h7480c83_3")
	testutil.WriteFile(t, filepath.Join(fresh, condaMetaDir, pixiMarker), pixiMarkerJSON)
	testutil.WriteFile(t, filepath.Join(fresh, historyFile), "// not relevant for pixi but for `conda run -p`")
	changed := filepath.Join(project, ".pixi", "envs", "test")
	writeRecord(t, changed, "pytest", "8.3.4", "pyhd8ed1ab_1")
	testutil.WriteFile(t, filepath.Join(changed, condaMetaDir, pixiMarker), pixiMarkerJSON)
	testutil.WriteFile(t, filepath.Join(changed, historyFile), "==> 2026-12-01 16:40:02 <==\n"+
		createdFirst+"# cmd: conda install -p . pytest\n# conda version: 26.11.0\n+conda-forge/noarch::pytest-8.3.4-pyhd8ed1ab_1\n")
	writeClaudeProjects(t, home, project)
	rows := run(t, roster(map[string]string{"alice": home}), table.QueryContext{})
	want := []string{"cuda-version@12.6 project  1", "pytest@8.3.4 project  1"}
	if got := packages(rows); !reflect.DeepEqual(got, want) {
		t.Errorf("packages = %q, want %q", got, want)
	}
	for _, r := range rows {
		if r["package_name"] == "cuda-version" && (r["project_path"] != project || r["environment_path"] != fresh) {
			t.Errorf("row = %v, want project_path %s and environment_path %s", r, project, fresh)
		}
	}
	rows = run(t, roster(map[string]string{"alice": home}), constrained("project_path", project))
	if got := packages(rows); !reflect.DeepEqual(got, want) || len(warnings(rows)) != 0 {
		t.Errorf("project_path = the project: %q, %q, want %q and no warning", got, warnings(rows), want)
	}
}

// TestEnvironmentFindingsMarkItIncomplete: a record conda skips, one it cannot read, a dropped
// value and a symbolic link each leave the environment's rows incomplete beside a finding naming
// conda-meta, and a missing history leaves linked_by empty.
func TestEnvironmentFindingsMarkItIncomplete(t *testing.T) {
	noSystem(t)
	home := filepath.Join(t.TempDir(), "alice")
	env := filepath.Join(home, ".conda", "envs", "broken")
	writeRecord(t, env, "zlib", "1.3.1", "h8359307_2")
	testutil.WriteFile(t, filepath.Join(env, condaMetaDir, "zlib-1.3.0-h0_0.json"),
		`{"name": "zlib", "version": "1.3.1", "build": "h8359307_2"}`)
	testutil.WriteFile(t, filepath.Join(env, condaMetaDir, "xz-5.6.3-h0_0.json"), `{"name": "xz",`)
	testutil.WriteFile(t, filepath.Join(env, condaMetaDir, "tk-8.6.13-h0_0.json"),
		`{"name": "tk", "version": "8.6.13", "build": "h0_0", "build_number": 0, "subdir": "osx-arm64",
		  "md5": "NOTHEX"}`)
	rows := run(t, roster(map[string]string{"alice": home}), table.QueryContext{})
	want := []string{"tk@8.6.13 home_location  0", "zlib@1.3.1 home_location  0"}
	if got := packages(rows); !reflect.DeepEqual(got, want) {
		t.Errorf("packages = %q, want %q", got, want)
	}
	got := warnings(rows)
	if len(got) != 3 || !strings.HasPrefix(got[0], "conda-meta: package records") ||
		!strings.Contains(strings.Join(got, "\n"), "conda skips as malformed, so they are not listed [count=1]") ||
		!strings.Contains(strings.Join(got, "\n"), "not UTF-8 JSON objects") ||
		!strings.Contains(strings.Join(got, "\n"), "values in this environment's package records") {
		t.Errorf("warnings = %q, want ignored, unparsed and dropped values", got)
	}
	if runtime.GOOS == "windows" {
		return
	}
	linked := filepath.Join(home, "miniforge3")
	if err := os.Symlink(env, linked); err != nil {
		t.Fatal(err)
	}
	rows = run(t, roster(map[string]string{"alice": home}), constrained("project_path", linked))
	if got := warnings(rows); len(got) != 1 || !strings.Contains(got[0], "symbolic link") {
		t.Errorf("a symlinked base: warnings = %q, want one refused link", got)
	}
}

// TestSystemLocations: a system location and its envs are listed with no user, read once per
// query, not read for a query a user constraint narrows, and a project_path constraint naming one
// is answered without the outside-homes warning.
func TestSystemLocations(t *testing.T) {
	root := t.TempDir()
	saved := systemLocations
	systemLocations = func() (string, []string, error) {
		return root, []string{filepath.Join("opt", "miniconda3")}, nil
	}
	t.Cleanup(func() { systemLocations = saved })
	ownedByTest(t)
	base := filepath.Join(root, "opt", "miniconda3")
	writeRecord(t, base, "conda", "26.11.0", "py312hca03da5_0")
	shared := filepath.Join(base, envsDir, "shared")
	writeRecord(t, shared, "r-base", "4.4.2", "h7b4e2f8_0")
	home := filepath.Join(t.TempDir(), "alice")
	if err := os.MkdirAll(home, 0o755); err != nil {
		t.Fatal(err)
	}
	clienter := roster(map[string]string{"alice": home, "bob": home})
	rows := run(t, clienter, table.QueryContext{})
	want := []string{"conda@26.11.0 system_location  1", "r-base@4.4.2 system_location  1"}
	if got := packages(rows); !reflect.DeepEqual(got, want) {
		t.Errorf("packages = %q, want %q", got, want)
	}
	for _, r := range rows {
		if r["package_name"] == "r-base" && (r["user"] != "" || r["environment_path"] != shared ||
			r["project_path"] != shared) {
			t.Errorf("r-base row = %v, want no user and the environment as both paths", r)
		}
	}
	if rows := run(t, clienter, constrained("user", "alice")); len(packages(rows)) != 0 {
		t.Errorf("user = alice: %q, want no system rows", packages(rows))
	}
	rows = run(t, clienter, constrained("project_path", shared))
	if got := packages(rows); !reflect.DeepEqual(got, want[1:]) || len(warnings(rows)) != 0 {
		t.Errorf("project_path = shared: %q, %q, want r-base and no warning", got, warnings(rows))
	}
}

// TestSystemRowsKeepWithinTheCaps: system rows past what the accounts left of the row cap are not
// listed, the kept rows of the environment the cap cut are incomplete, and the cap is reported.
func TestSystemRowsKeepWithinTheCaps(t *testing.T) {
	entry := func(env, name string) row {
		return row{Home: "/", ProjectPath: env, ScanComplete: true,
			Entry: condaEntry{Name: name, Version: "1.0", Build: "0", Environment: env}}
	}
	rows := []row{entry("/opt/a", "one"), entry("/opt/b", "two"), entry("/opt/b", "three")}
	kept, trimmed := keepWithin(rows, projectscan.Limits{Rows: 2, Bytes: 1 << 20})
	if len(kept) != 3 || !kept[0].ScanComplete || kept[1].ScanComplete ||
		kept[2].Warning.Code != warnSystemRowLimit {
		t.Errorf("kept = %+v, want one, two incomplete and the row cap", kept)
	}
	if _, cut := trimmed["/opt/b"]; !cut || len(trimmed) != 1 {
		t.Errorf("trimmed = %v, want only /opt/b", trimmed)
	}
	kept, _ = keepWithin(rows, projectscan.Limits{Rows: 10, Bytes: 10})
	if len(kept) != 1 || kept[0].Warning.Code != warnSystemOutputSize {
		t.Errorf("kept = %+v, want only the output size cap", kept)
	}
}

// TestAStopLeavesTheEnvironmentIncomplete: an environment is listed in full when the budget allows,
// and a stop after its first record leaves that row incomplete and reports the stop.
func TestAStopLeavesTheEnvironmentIncomplete(t *testing.T) {
	noSystem(t)
	home := filepath.Join(t.TempDir(), "alice")
	env := filepath.Join(home, ".conda", "envs", "many")
	for index := range 3 {
		writeRecord(t, env, "p"+strconv.Itoa(index), "1.0", "0")
	}
	rows, stopped := environmentRows(home, "", fsscan.ClassNone,
		environment{rel: filepath.Join(".conda", "envs", "many"), abs: env, source: sourceHomeLocation},
		func() bool { return true }, &identities{}, &budget{rows: maxRows, bytes: maxOutputBytes})
	if stopped || len(rows) != 3 {
		t.Fatalf("rows = %+v, stopped %v, want three listed", rows, stopped)
	}
	calls := 0
	rows, stopped = environmentRows(home, "", fsscan.ClassNone,
		environment{rel: filepath.Join(".conda", "envs", "many"), abs: env, source: sourceHomeLocation},
		func() bool { calls++; return calls <= 8 }, &identities{}, &budget{rows: maxRows, bytes: maxOutputBytes})
	if !stopped || len(rows) != 1 || rows[0].ScanComplete {
		t.Errorf("stopped after one record: rows = %+v, stopped %v, want one incomplete row", rows, stopped)
	}
}

// TestAStopKeepsTheFindingsCollected: a stop after the history was read, before pixi's marker,
// keeps the history's finding rather than dropping it with the environment's rows.
func TestAStopKeepsTheFindingsCollected(t *testing.T) {
	noSystem(t)
	home := filepath.Join(t.TempDir(), "alice")
	env := filepath.Join(home, ".conda", "envs", "e")
	writeRecord(t, env, "openssl", "3.4.0", "h39f12f2_0")
	testutil.WriteFile(t, filepath.Join(env, historyFile), "==> 2026-12-01 16:40:02 <==\n\xff\n")
	calls := 0
	rows, stopped := environmentRows(home, "", fsscan.ClassNone,
		environment{rel: filepath.Join(".conda", "envs", "e"), abs: env, source: sourceHomeLocation},
		func() bool { calls++; return calls <= 6 }, &identities{}, &budget{rows: maxRows, bytes: maxOutputBytes})
	if !stopped || len(rows) != 1 || rows[0].Warning.Code != warnHistoryUndecided {
		t.Errorf("rows = %+v, stopped %v, want the history finding and the stop", rows, stopped)
	}
}

// TestAStopAfterTheSecondListingSkipsTheCondaMetaOpen: the time budget and cancellation are
// checked before conda-meta is opened again for its identity after the second listing, so a stop
// that comes during that listing leaves the rows incomplete with the stop as the reason, and a
// conda-meta replaced by one with the same record names is not opened to find it.
func TestAStopAfterTheSecondListingSkipsTheCondaMetaOpen(t *testing.T) {
	noSystem(t)
	// runOnce replaces conda-meta once its record, opened again, is closed, the last read before
	// the second listing, and stops at the stopAt-th check after that, or never for 0.
	runOnce := func(stopAt int) ([]row, bool, int) {
		home := filepath.Join(t.TempDir(), "alice")
		env := filepath.Join(home, ".conda", "envs", "e")
		meta := filepath.Join(env, condaMetaDir)
		writeRecord(t, env, "openssl", "3.4.0", "h39f12f2_0")
		opened, after := 0, 0
		onReadClosed(t, func(name string) {
			if name == "openssl-3.4.0-h39f12f2_0.json" {
				if opened++; opened == 2 {
					data, err := os.ReadFile(filepath.Join(meta, name))
					if err != nil {
						t.Error(err)
					}
					if err := os.Rename(meta, filepath.Join(env, "conda-meta.old")); err != nil {
						t.Error(err)
					}
					testutil.WriteFile(t, filepath.Join(meta, name), string(data))
				}
			}
		})
		rows, stopped := environmentRows(home, "", fsscan.ClassNone,
			environment{rel: filepath.Join(".conda", "envs", "e"), abs: env, source: sourceHomeLocation},
			func() bool {
				if opened < 2 {
					return true
				}
				after++
				return after != stopAt
			}, &identities{}, &budget{rows: maxRows, bytes: maxOutputBytes})
		return rows, stopped, after
	}
	rows, stopped, after := runOnce(0)
	changed := false
	for _, r := range rows {
		changed = changed || r.Warning.Code == warnRecordsChanged
	}
	if stopped || !changed || after != 3 {
		t.Fatalf("full run: rows = %+v, stopped %v, %d checks after the reopen, want the replaced "+
			"conda-meta counted and checks before the second listing, conda-meta's open and the "+
			"environment's open", rows, stopped, after)
	}
	// A stop at the second check after the reopen, as when the budget ends during the second
	// listing, leaves conda-meta unopened.
	rows, stopped, _ = runOnce(2)
	for _, r := range rows {
		if r.Warning.Code == warnRecordsChanged || r.ScanComplete {
			t.Errorf("stopped after the second listing: row %+v, want no change counted and every row incomplete", r)
		}
	}
	if !stopped {
		t.Errorf("stopped after the second listing: not stopped")
	}
}

// TestEveryColumnDeclaresHowOsqueryUsesIt: user and project_path, the constraints the scan narrows
// by, are indexed only, and every other column is optimized only (see CondaPackagesColumns), so a
// column added with neither option or with both fails here.
func TestEveryColumnDeclaresHowOsqueryUsesIt(t *testing.T) {
	narrowing := map[string]bool{"user": true, "project_path": true}
	found := 0
	for _, column := range CondaPackagesColumns() {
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
