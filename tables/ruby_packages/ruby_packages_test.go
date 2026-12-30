package ruby_packages

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"reflect"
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

// init leaves the system gem directories out of every test, which would otherwise read this
// host's. TestSystemGemDirectories substitutes directories of its own.
func init() {
	systemRoots = func() []systemRoot { return nil }
}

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
		rows = append(rows, map[string]string{
			"uid": uid, "uuid": uuid, "username": name, "directory": homes[name], "shell": "/bin/zsh",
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

// packages returns "<name>@<version>-<platform> <source_file>" for each gem row.
func packages(rows []map[string]string) []string {
	var out []string
	for _, r := range rows {
		if r["package_name"] != "" {
			out = append(out, r["package_name"]+"@"+r["version"]+"-"+r["platform"]+" "+r["source_file"])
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

// minimalLock is a lockfile with one gem from rubygems.org.
func minimalLock(name, version string) string {
	return gemSection("    "+name+" ("+version+")") + "PLATFORMS\n  ruby\n\nDEPENDENCIES\n  " + name +
		"\n\nBUNDLED WITH\n   4.0.3\n"
}

// lockPackages is packages' form of each gem the lockfiles among files pin, so a test can require
// a lockfile's rows before it checks their completeness.
func lockPackages(files map[string]string) []string {
	var out []string
	for _, file := range projectFiles {
		if data, ok := files[file]; ok {
			for _, entry := range parseLockfile([]byte(data)).Entries {
				out = append(out, entry.Name+"@"+entry.Version+"-"+entry.Platform+" "+file)
			}
		}
	}
	sort.Strings(out)
	return out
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

// fullLock has a gem with two platform variants and checksums, a gem from git, and a PATH gem.
const fullLock = `GIT
  remote: https://github.com/rails/arel.git
  revision: 5db56a513286814991c4a1ba3ed7a0e7b4b4f4f0
  specs:
    arel (8.0.0)

PATH
  remote: .
  specs:
    web (0.1.0)
      rack (>= 2)

GEM
  remote: https://rubygems.org/
  specs:
    nokogiri (1.16.0)
    nokogiri (1.16.0-arm64-darwin)
    rack (3.0.8)

PLATFORMS
  arm64-darwin
  ruby

DEPENDENCIES
  arel!
  nokogiri (~> 1.16)
  web!

CHECKSUMS
  arel (8.0.0)
  nokogiri (1.16.0) ` + nokoSum + `
  nokogiri (1.16.0-arm64-darwin) ` + otherSum + `
  rack (3.0.8) ` + rackSum + `
  web (0.1.0)

BUNDLED WITH
   4.0.3
`

// TestListsGemsFromARecordedProject: a recorded project's lockfile is listed under the account
// that recorded it, with every column the table reports.
func TestListsGemsFromARecordedProject(t *testing.T) {
	home, project := projectWith(t, map[string]string{gemfileLockFile: fullLock, gemfileFile: "never read"})
	rows := run(t, roster(map[string]string{"alice": home}), table.QueryContext{})
	want := []string{"arel@8.0.0-ruby Gemfile.lock", "nokogiri@1.16.0-arm64-darwin Gemfile.lock",
		"nokogiri@1.16.0-ruby Gemfile.lock", "rack@3.0.8-ruby Gemfile.lock", "web@0.1.0-ruby Gemfile.lock"}
	if got := packages(rows); !reflect.DeepEqual(got, want) || len(warnings(rows)) != 0 || len(rows) != len(want) {
		t.Fatalf("packages = %v, warnings %v, want %v", got, warnings(rows), want)
	}
	byKey := map[string]map[string]string{}
	for _, r := range rows {
		byKey[r["package_name"]+"-"+r["platform"]] = r
		if len(r) != len(RubyPackagesColumns()) {
			t.Errorf("a row has %d columns, the schema %d", len(r), len(RubyPackagesColumns()))
		}
	}
	for column, want := range map[string]string{
		"package_name": "nokogiri", "version": "1.16.0", "platform": "arm64-darwin",
		"relationship": "direct_root", "source": "lockfile", "source_file": gemfileLockFile,
		"bundler_version": "4.0.3", "resolved_kind": "remote", "resolved_host": "rubygems.org",
		"checksum_recorded": "1", "checksum": otherSum, "project_path": project, "user": "alice",
		"uid": wantUID, "user_id": ownerID(), "scan_complete": "1", "warning": "",
		"extension_built": "", "has_extensions": "",
	} {
		if got := byKey["nokogiri-arm64-darwin"][column]; got != want {
			t.Errorf("%s = %q, want %q", column, got, want)
		}
	}
	for key, want := range map[string][4]string{
		"arel-ruby": {"direct_root", "git", "github.com", "0"},
		"web-ruby":  {"direct_root", "local", "", "0"},
		"rack-ruby": {"direct_workspace", "remote", "rubygems.org", "1"},
	} {
		r := byKey[key]
		if got := [4]string{r["relationship"], r["resolved_kind"], r["resolved_host"], r["checksum_recorded"]}; got != want {
			t.Errorf("%s: %v, want %v", key, got, want)
		}
	}
}

// TestTheLockfileBundlerDoesNotReadIsMarked: Gemfile.lock beside a gems.rb, or with no Gemfile,
// and gems.locked with no gems.rb, are listed as incomplete with a ruby_lockfile_not_selected
// row, and the lockfile Bundler reads is complete.
func TestTheLockfileBundlerDoesNotReadIsMarked(t *testing.T) {
	sentence := warnSentences[warnLockfileNotSelected]
	for name, testCase := range map[string]struct {
		files      map[string]string
		unselected []string
	}{
		"Gemfile":           {map[string]string{gemfileFile: "", gemfileLockFile: minimalLock("a", "1.0")}, nil},
		"no Gemfile":        {map[string]string{gemfileLockFile: minimalLock("a", "1.0")}, []string{gemfileLockFile}},
		"gems.rb":           {map[string]string{gemsRBFile: "", gemsLockedFile: minimalLock("a", "1.0")}, nil},
		"gems.locked alone": {map[string]string{gemsLockedFile: minimalLock("a", "1.0")}, []string{gemsLockedFile}},
		"gems.rb and Gemfile": {map[string]string{gemsRBFile: "", gemfileFile: "",
			gemfileLockFile: minimalLock("a", "1.0"), gemsLockedFile: minimalLock("b", "1.0")},
			[]string{gemfileLockFile}},
		"gems.rb and both lockfiles": {map[string]string{gemsRBFile: "",
			gemfileLockFile: minimalLock("a", "1.0"), gemsLockedFile: minimalLock("b", "1.0")},
			[]string{gemfileLockFile}},
		"Gemfile and gems.locked": {map[string]string{gemfileFile: "",
			gemfileLockFile: minimalLock("a", "1.0"), gemsLockedFile: minimalLock("b", "1.0")},
			[]string{gemsLockedFile}},
	} {
		home, _ := projectWith(t, testCase.files)
		rows := run(t, roster(map[string]string{"alice": home}), table.QueryContext{})
		if got, want := packages(rows), lockPackages(testCase.files); len(want) == 0 || !reflect.DeepEqual(got, want) {
			t.Errorf("%s: packages = %v, want %v", name, got, want)
		}
		var want []string
		for _, file := range testCase.unselected {
			want = append(want, file+": "+sentence)
		}
		if got := warnings(rows); !reflect.DeepEqual(got, want) {
			t.Errorf("%s: warnings = %v, want %v", name, got, want)
		}
		for _, r := range rows {
			unselected := false
			for _, file := range testCase.unselected {
				unselected = unselected || r["source_file"] == file
			}
			if want := map[bool]string{true: "0", false: "1"}[unselected || r["warning"] != ""]; r["scan_complete"] != want {
				t.Errorf("%s: row %v, want scan_complete = %s", name, r, want)
			}
		}
	}
}

// TestFindingsReachTheTable: each reason a lockfile's listing is short is one row naming the file,
// and the file's gems are incomplete. A malformed file lists no gem.
func TestFindingsReachTheTable(t *testing.T) {
	for name, testCase := range map[string]struct {
		lock   string
		code   warnCode
		detail string
		listed int
	}{
		"malformed":        {gemSection("    a (1.0)") + "<<<<<<< HEAD\n", warnLockfileMalformed, "", 0},
		"unsupported":      {minimalLock("a", "1.0") + "", warnLockfileUnsupported, "", 0},
		"layout unread":    {"GEM\n  remote: https://rubygems.org/\n    a (1.0)\n", warnLockfileLayoutUnread, "line=3", 0},
		"lines unread":     {minimalLock("a", "1.0") + "FUTURE\n  b (1.0)\n", warnLockfileLinesUnread, "count=1", 1},
		"entries dropped":  {gemSection("    a (1.0)", "    b c (1.0)"), warnEntriesDropped, "count=1", 1},
		"values unchecked": {"GEM\n  remote: https://Gems.Example.com/\n  specs:\n    a (1.0)\n\n", warnValuesUnchecked, "count=1", 1},
		"remote undecided": {"GEM\n  remote: s3://bucket/gems/\n  specs:\n    a (1.0)\n\n", warnLockfileRemoteUndecided, "count=1", 1},
	} {
		lock := testCase.lock
		if name == "unsupported" {
			lock = strings.Replace(lock, "4.0.3", "5.0.0", 1)
		}
		home, _ := projectWith(t, map[string]string{gemfileFile: "", gemfileLockFile: lock})
		rows := run(t, roster(map[string]string{"alice": home}), table.QueryContext{})
		got := warnings(rows)
		if len(got) != 1 || !strings.HasPrefix(got[0], gemfileLockFile+": "+warnSentences[testCase.code]) ||
			!strings.Contains(got[0], testCase.detail) {
			t.Errorf("%s: warnings = %v, want one %s with %q", name, got, testCase.code, testCase.detail)
		}
		if listed := packages(rows); len(listed) != testCase.listed {
			t.Errorf("%s: packages = %v, want %d", name, listed, testCase.listed)
		}
		for _, r := range rows {
			if r["scan_complete"] != "0" {
				t.Errorf("%s: row %v is complete", name, r)
			}
		}
	}
}

// TestNarrowingByProjectPath: a project_path constraint reads that project's lockfile only.
func TestNarrowingByProjectPath(t *testing.T) {
	home := filepath.Join(t.TempDir(), "alice")
	one, two := filepath.Join(home, "one"), filepath.Join(home, "two")
	testutil.WriteFile(t, filepath.Join(one, gemfileLockFile), minimalLock("a", "1.0"))
	testutil.WriteFile(t, filepath.Join(one, gemfileFile), "")
	testutil.WriteFile(t, filepath.Join(two, gemfileLockFile), minimalLock("b", "1.0"))
	testutil.WriteFile(t, filepath.Join(two, gemfileFile), "")
	claudeList(t, home, one, two)
	rows := run(t, roster(map[string]string{"alice": home}), onPath(two))
	if got := packages(rows); !reflect.DeepEqual(got, []string{"b@1.0-ruby Gemfile.lock"}) {
		t.Errorf("packages = %v, want only the named project's", got)
	}
}

// TestAnUnreachableRosterIsOneRow: without the users table the scan reports one row.
func TestAnUnreachableRosterIsOneRow(t *testing.T) {
	rows := run(t, unreachable{}, table.QueryContext{})
	if len(rows) != 1 || !strings.HasPrefix(rows[0]["warning"], warnSentences[projectscan.WarnRosterUnreachable]) {
		t.Errorf("rows = %v, want one roster_unreachable row", rows)
	}
}

// TestReadmeWarningSentencesMatchTheCatalog: the README's warning code tables give each code's
// sentence as warnings.go renders it, so a query can match the sentence the README gives.
func TestReadmeWarningSentencesMatchTheCatalog(t *testing.T) {
	readme, err := os.ReadFile("README.md")
	if err != nil {
		t.Fatal(err)
	}
	checked := 0
	for _, line := range strings.Split(string(readme), "\n") {
		cells := strings.Split(line, " | ")
		if len(cells) != 3 || !strings.HasPrefix(cells[0], "| `") || !strings.HasSuffix(cells[0], "`") {
			continue
		}
		code := warnCode(strings.Trim(strings.TrimPrefix(cells[0], "| "), "`"))
		sentence, known := warnSentences[code]
		if !known || strings.HasPrefix(cells[1], "as in ") {
			continue
		}
		checked++
		if cells[1] != sentence {
			t.Errorf("README sentence for %s:\n%s\nwarnings.go:\n%s", code, cells[1], sentence)
		}
	}
	if checked == 0 {
		t.Fatal("no warning sentences found in README.md")
	}
}

// TestRemoteUndecidedSentenceClaimsNoRefusal: Bundler 4.1.2 reads many remotes outside the read
// forms, such as `git+ssh://git@github.com/rack/rack.git`, which `Gem::URI` parses as
// `Gem::URI::Generic` with its host, so the sentence says the table does not check them rather
// than that Bundler may refuse each one.
func TestRemoteUndecidedSentenceClaimsNoRefusal(t *testing.T) {
	sentence := warnSentences[warnLockfileRemoteUndecided]
	if strings.Contains(sentence, "may refuse") || !strings.Contains(sentence, "does not check") ||
		!strings.Contains(sentence, "reads others as written") {
		t.Errorf("ruby_lockfile_remote_undecided sentence: %s", sentence)
	}
}

// TestEveryColumnDeclaresHowOsqueryUsesIt: user and project_path, the constraints the scan narrows
// by, are indexed only, and every other column is optimized only (see RubyPackagesColumns), so a
// column added with neither option or with both fails here.
func TestEveryColumnDeclaresHowOsqueryUsesIt(t *testing.T) {
	narrowing := map[string]bool{"user": true, "project_path": true}
	found := 0
	for _, column := range RubyPackagesColumns() {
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
