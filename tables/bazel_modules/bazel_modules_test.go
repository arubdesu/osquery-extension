package bazel_modules

import (
	"context"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"testing"

	"github.com/osquery/osquery-go/plugin/table"

	"github.com/macadmins/osquery-extension/pkg/fsscan"
	"github.com/macadmins/osquery-extension/pkg/testutil"
	"github.com/macadmins/osquery-extension/pkg/utils"
)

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

// projectWith writes a project with a MODULE.bazel.lock and records it in Claude Code's list.
func projectWith(t *testing.T, lock string) (home, project string) {
	t.Helper()
	home = filepath.Join(t.TempDir(), "alice")
	project = filepath.Join(home, "app")
	testutil.WriteFile(t, filepath.Join(project, lockFile), lock)
	testutil.WriteFile(t, filepath.Join(home, ".claude.json"),
		`{"projects":{`+strconv.Quote(project)+`:{}}}`)
	return home, project
}

func run(t *testing.T, home string) []map[string]string {
	t.Helper()
	rows, err := generate(context.Background(), table.QueryContext{}, roster(map[string]string{"alice": home}))
	if err != nil {
		t.Fatal(err)
	}
	return rows
}

// TestRealLockfile11: this repository's own lock file, written by Bazel 7.4.1, lists Bazel's
// default modules, with the versions resolution considered and did not select.
func TestRealLockfile11(t *testing.T) {
	data, err := os.ReadFile(filepath.Join("testdata", "real", "lockfile-11", "osquery-extension", lockFile))
	if err != nil {
		t.Fatal(err)
	}
	home, project := projectWith(t, string(data))
	rows := run(t, home)
	selected, considered := 0, 0
	var example []string
	for _, r := range rows {
		if r["warning"] != "" || r["scan_complete"] != "1" || r["project_path"] != project ||
			r["lockfile_version"] != "11" || r["registry_host"] != "bcr.bazel.build" ||
			(r["selected"] == "1") != (r["yanked"] == "0") || (r["selected"] == "0") != (r["yanked"] == "") ||
			r["source_file"] != lockFile || r["module_file_sha256"] == "" {
			t.Errorf("row = %v", r)
		}
		if r["selected"] == "1" {
			selected++
			if r["source_json_sha256"] == "" {
				t.Errorf("selected row without source.json hash: %v", r)
			}
		} else {
			considered++
		}
		if r["module_name"] == "abseil-cpp" || r["module_name"] == "protobuf" {
			example = append(example, r["module_name"]+" "+r["version"]+" "+r["selected"])
		}
	}
	if selected != 18 || considered != 20 {
		t.Errorf("selected %d, considered %d", selected, considered)
	}
	want := "abseil-cpp 20210324.2 0\nabseil-cpp 20211102.0 1\nprotobuf 21.7 1\nprotobuf 3.19.0 0\nprotobuf 3.19.6 0"
	if got := strings.Join(example, "\n"); got != want {
		t.Errorf("example =\n%s", got)
	}
	t.Logf("first row: %v", rows[0])
}

// TestFileFindingsReachTheTable: a malformed, unsupported or unmodeled lock file is a warning row
// that names the file and lists nothing, and dropped values are counted beside the rows.
func TestFileFindingsReachTheTable(t *testing.T) {
	for text, want := range map[string]string{
		`{"lockFileVersion": 11,`: "MODULE.bazel.lock: this MODULE.bazel.lock is not a JSON object",
		lockWith("6", "", ""):     "MODULE.bazel.lock: this MODULE.bazel.lock has a lockFileVersion other than 11",
		`{"lockFileVersion": 28, "registryFileHashes": {"https://bcr.bazel.build/modules/rules_go/0.50.1/source.json": "` +
			sumA + `"}, "moduleExtensions": {"not a label": {}}}`: "MODULE.bazel.lock: this MODULE.bazel.lock has moduleExtensions",
	} {
		home, _ := projectWith(t, text)
		rows := run(t, home)
		if len(rows) != 1 || !strings.HasPrefix(rows[0]["warning"], want) || rows[0]["scan_complete"] != "0" ||
			rows[0]["module_name"] != "" {
			t.Errorf("rows = %v", rows)
		}
	}
	home, _ := projectWith(t, lockWith("28", `"https://r.example.com/modules/a/1.0/MODULE.bazel": "not found",
		"https://r.example.com/elsewhere": "not found"`, ""))
	rows := run(t, home)
	if len(rows) != 2 || rows[0]["module_name"] != "a" || rows[0]["scan_complete"] != "0" ||
		!strings.Contains(rows[1]["warning"], "count=1") {
		t.Errorf("rows = %v", rows)
	}
}

// TestRepeatedKeyWarning: the warning about a lock file with one key twice in a JSON object names
// that cause.
func TestRepeatedKeyWarning(t *testing.T) {
	const url = `"https://bcr.bazel.build/modules/a/1.0/MODULE.bazel": "` + sumA + `"`
	home, _ := projectWith(t, lockWith("28", url+","+url, ""))
	rows := run(t, home)
	if len(rows) != 1 || !strings.Contains(rows[0]["warning"], "or has a key twice in one JSON object") ||
		rows[0]["module_name"] != "" || rows[0]["scan_complete"] != "0" {
		t.Errorf("rows = %v", rows)
	}
}

// TestPublicationRules: a value outside its grammar never reaches a column, whatever the entry
// has.
func TestPublicationRules(t *testing.T) {
	columns := publish(row{Entry: moduleEntry{Name: "Bad Name", Version: "1.0", RegistryHost: "user@host",
		ModuleFileSHA256: "zz", SourceJSONSHA256: strings.Repeat("A", 64), Yanked: "2", LockfileVersion: 99}})
	for _, column := range []string{"module_name", "version", "registry_host", "module_file_sha256",
		"source_json_sha256", "yanked", "lockfile_version"} {
		if columns[column] != "" {
			t.Errorf("%s = %q", column, columns[column])
		}
	}
}

// TestYankedCapReachesTheTable: past the yanked cap, the lock file is a warning row with the cap
// and lists nothing.
func TestYankedCapReachesTheTable(t *testing.T) {
	var keys []string
	for index := range 10001 {
		keys = append(keys, `"m@`+strconv.Itoa(index)+`": "x"`)
	}
	home, _ := projectWith(t, lockWith("28", `"https://r/modules/m/1.0/MODULE.bazel": "not found"`,
		strings.Join(keys, ",")))
	rows := run(t, home)
	if len(rows) != 1 || !strings.Contains(rows[0]["warning"], "more yanked versions than this scan reads") ||
		!strings.Contains(rows[0]["warning"], "limit=10000") {
		t.Errorf("rows = %v", rows)
	}
}

// TestColumnOptions: every column is either indexed or optimized, never both and never neither. The
// columns the scan narrows by are indexed, so osquery passes each named value, and are not
// optimized, as osquery 5.14 through 5.24.0 drops an optimized IN list on a rescan. Every other
// column is optimized, which keeps osquery from indexing it.
func TestColumnOptions(t *testing.T) {
	narrowed := map[string]bool{"project_path": true, "user": true}
	for _, column := range BazelModulesColumns() {
		if column.Index == column.Optimized {
			t.Errorf("%s: index %v, optimized %v, want one of them", column.Name, column.Index, column.Optimized)
		}
		if column.Index != narrowed[column.Name] {
			t.Errorf("%s: index %v, want %v", column.Name, column.Index, narrowed[column.Name])
		}
		delete(narrowed, column.Name)
	}
	if len(narrowed) != 0 {
		t.Errorf("columns not in the schema: %v", narrowed)
	}
}

// TestColumnOrder: the hashes come right after the account's columns, before scan_complete.
func TestColumnOrder(t *testing.T) {
	var names []string
	for _, column := range BazelModulesColumns() {
		names = append(names, column.Name)
	}
	want := "module_name version selected yanked registry_host source_file lockfile_version project_path " +
		"user uid user_id module_file_sha256 source_json_sha256 scan_complete warning"
	if got := strings.Join(names, " "); got != want {
		t.Errorf("columns = %s\nwant      %s", got, want)
	}
}
