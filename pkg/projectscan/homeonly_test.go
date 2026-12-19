package projectscan

import (
	"context"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"

	"github.com/macadmins/osquery-extension/pkg/devclients"
	"github.com/macadmins/osquery-extension/pkg/fsscan"
	"github.com/macadmins/osquery-extension/pkg/testutil"
)

// homeOnlyScanner lists the names a home's marker file has, read by HomeRows rather than from
// recorded projects, with ProjectPath set to the home. called counts the HomeRows calls.
func homeOnlyScanner(called *int) Scanner[testEntry, struct{}, []string] {
	scan := fixtureScanner()
	scan.Files, scan.Parse, scan.Build = nil, nil, nil
	scan.HomeRows = func(scope HomeScope) []Row[testEntry, struct{}] {
		*called++
		if !scope.Wanted(scope.Home) || !scope.Continue() {
			return nil
		}
		data, err := os.ReadFile(filepath.Join(scope.Home, fixtureFile))
		if err != nil {
			return []Row[testEntry, struct{}]{{ProjectPath: scope.Home,
				Warning: Warning{Code: WarnSourceUnreadable}}}
		}
		var rows []Row[testEntry, struct{}]
		for _, name := range strings.Fields(string(data)) {
			rows = append(rows, Row[testEntry, struct{}]{ProjectPath: scope.Home,
				Entry: testEntry{Name: name}, ScanComplete: true})
		}
		return rows
	}
	return scan
}

// TestAScannerThatReadsNoProjectReadsOnlyHomeRows: a Scanner with no Files, Nearest, Stat,
// Observe, Expand or ProjectRows reads no project list, so a recorded project and an unreadable
// list add nothing, and its HomeRows, called once per home, are the home's rows, labeled with the
// account and capped as project rows are.
func TestAScannerThatReadsNoProjectReadsOnlyHomeRows(t *testing.T) {
	home := filepath.Join(t.TempDir(), "alice")
	testutil.WriteFile(t, filepath.Join(home, fixtureFile), "one two three")
	// A recorded project whose rows would appear if the project scan ran, and a list that would
	// give a finding if it were read.
	testutil.WriteFile(t, filepath.Join(home, "svc", fixtureFile), "project")
	testutil.WriteFile(t, filepath.Join(home, ".claude.json"),
		`{"projects":{`+strconv.Quote(filepath.Join(home, "svc"))+`:{}}}`)
	testutil.WriteFile(t, filepath.Join(home, ".codex", "config.toml"), "not = [toml")
	called := 0
	roster := fixtureRoster(map[string]string{"alice": home})
	found := homeOnlyScanner(&called).DiscoverAll(context.Background(), roster, nil, nil)
	if called != 1 || len(found) != 3 {
		t.Fatalf("called %d, rows = %+v, want one call and three rows", called, found)
	}
	for _, r := range found {
		if r.User != "alice" || r.Home != home || r.ProjectPath != home || !r.ScanComplete {
			t.Errorf("row = %+v, want a complete row for alice in %s", r, home)
		}
	}

	// A project_path constraint applies to the rows' ProjectPath.
	called = 0
	found = homeOnlyScanner(&called).DiscoverAll(context.Background(), roster, nil,
		map[string]struct{}{home: {}})
	if called != 1 || len(found) != 3 {
		t.Errorf("project_path = the home: called %d, rows = %+v, want one call and three rows",
			called, found)
	}

	found = homeOnlyScanner(&called).DiscoverWithin(context.Background(), roster, nil, nil,
		Limits{Rows: 2, Bytes: 1 << 20})
	codes := rowWarnings(found)
	if len(found) != 3 || found[0].ScanComplete || found[1].ScanComplete || len(codes) != 1 ||
		codes[0] != WarnRowLimitInHome || found[2].Home != home {
		t.Errorf("capped rows = %+v, want two incomplete rows and %s", found, WarnRowLimitInHome)
	}

	if os.Getuid() == 0 || runtime.GOOS == "windows" {
		t.Skip("the unreadable home relies on POSIX permissions, which root bypasses")
	}
	locked := filepath.Join(t.TempDir(), "alice")
	if err := os.Mkdir(locked, 0o000); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(locked, 0o755) })
	called = 0
	found = homeOnlyScanner(&called).DiscoverAll(context.Background(),
		fixtureRoster(map[string]string{"alice": locked}), nil, nil)
	if called != 0 || len(found) != 1 || found[0].Warning.Code != WarnHomeUnreadable {
		t.Errorf("called %d, rows = %+v, want no call and one %s row", called, found,
			WarnHomeUnreadable)
	}
}

// TestAHomeOnlyScannerReportsAStop: a stop HomeRows meets through Continue is reported once for
// the home.
func TestAHomeOnlyScannerReportsAStop(t *testing.T) {
	home := filepath.Join(t.TempDir(), "alice")
	testutil.WriteFile(t, filepath.Join(home, fixtureFile), "one")
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	called := 0
	scan := homeOnlyScanner(&called)
	homeRows := scan.HomeRows
	scan.HomeRows = func(scope HomeScope) []Row[testEntry, struct{}] {
		cancel()
		return homeRows(scope)
	}
	found := scan.DiscoverAll(ctx, fixtureRoster(map[string]string{"alice": home}), nil, nil)
	if codes := rowWarnings(found); called != 1 || len(found) != 1 || len(codes) != 1 ||
		codes[0] != WarnCancelledInHome {
		t.Errorf("called %d, rows = %+v, want one %s row", called, found, WarnCancelledInHome)
	}
}

// TestAScannerWithOnlyAProjectHookReadsProjects: a Scanner with no Files that reads in projects
// through ProjectRows, Expand or Observe still reads the project lists.
func TestAScannerWithOnlyAProjectHookReadsProjects(t *testing.T) {
	home, project := fixtureHome(t, "one")
	roster := fixtureRoster(map[string]string{"alice": home})
	for name, configure := range map[string]func(*Scanner[testEntry, struct{}, []string], *[]string){
		"ProjectRows": func(scan *Scanner[testEntry, struct{}, []string], seen *[]string) {
			scan.ProjectRows = func(scope ProjectScope, _ [][]string) []Row[testEntry, struct{}] {
				*seen = append(*seen, scope.Project.Abs)
				return nil
			}
		},
		"Expand": func(scan *Scanner[testEntry, struct{}, []string], seen *[]string) {
			scan.Expand = func(scope ProjectScope, values [][]string) [][]string {
				*seen = append(*seen, scope.Project.Abs)
				return values
			}
		},
		"Observe": func(scan *Scanner[testEntry, struct{}, []string], seen *[]string) {
			scan.Observe = func(home string, _ fsscan.ErrClass, rel string) bool {
				*seen = append(*seen, filepath.Join(home, rel))
				return false
			}
		},
	} {
		scan := fixtureScanner()
		scan.Files, scan.Parse = nil, nil
		scan.Build = func(_ devclients.Project, _ [][]string) []Row[testEntry, struct{}] { return nil }
		var seen []string
		configure(&scan, &seen)
		scan.DiscoverAll(context.Background(), roster, nil, nil)
		if len(seen) != 1 || seen[0] != project {
			t.Errorf("%s: projects seen %q, want %s", name, seen, project)
		}
	}
}
