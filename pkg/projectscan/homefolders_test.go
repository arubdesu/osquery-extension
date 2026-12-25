package projectscan

import (
	"context"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/macadmins/osquery-extension/pkg/devclients"
	"github.com/macadmins/osquery-extension/pkg/testutil"
)

// cacheScanner lists one complete row in each home's .cache folder, beside the fixture's projects.
func cacheScanner() Scanner[testEntry, struct{}, []string] {
	scan := fixtureScanner()
	scan.HomeFolders = []string{".cache"}
	scan.HomeRows = func(scope HomeScope) []Row[testEntry, struct{}] {
		cache := filepath.Join(scope.Home, ".cache")
		if !scope.Wanted(cache) || !scope.Continue() {
			return nil
		}
		return []Row[testEntry, struct{}]{{ProjectPath: cache, Entry: testEntry{Name: "cached"},
			ScanComplete: true}}
	}
	return scan
}

// TestAHomeFolderIsNotAProject: a folder HomeFolders names gives HomeRows' rows alone when a client
// records it and when a project_path constraint names it, and a project inside it is still listed.
func TestAHomeFolderIsNotAProject(t *testing.T) {
	home := filepath.Join(t.TempDir(), "alice")
	cache := filepath.Join(home, ".cache")
	inside := filepath.Join(cache, "svc")
	testutil.WriteFile(t, filepath.Join(cache, fixtureFile), "stray bad")
	testutil.WriteFile(t, filepath.Join(inside, fixtureFile), "one")
	testutil.WriteFile(t, filepath.Join(home, ".claude.json"),
		`{"projects":{`+strconv.Quote(cache)+`:{},`+strconv.Quote(inside)+`:{}}}`)
	roster := fixtureRoster(map[string]string{"alice": home})
	scan := cacheScanner()

	found := scan.DiscoverAll(context.Background(), roster, nil, nil)
	if len(found) != 2 || found[0].Entry.Name != "one" || found[0].ProjectPath != inside ||
		found[1].Entry.Name != "cached" || found[1].ProjectPath != cache {
		t.Errorf("recorded: rows = %+v, want the project inside the folder and the folder's own row", found)
	}
	found = scan.DiscoverAll(context.Background(), roster, nil, map[string]struct{}{cache: {}})
	if len(found) != 1 || found[0].Entry.Name != "cached" {
		t.Errorf("named: rows = %+v, want the folder's own row alone", found)
	}
}

// TestAHomeFolderInAnotherCaseIsNotAProject: where the disk ignores case, the folder recorded in
// another case is the same one and is not a project. Where it does not, it is another folder and is.
func TestAHomeFolderInAnotherCaseIsNotAProject(t *testing.T) {
	home := filepath.Join(t.TempDir(), "alice")
	testutil.WriteFile(t, filepath.Join(home, ".cache", fixtureFile), "stray")
	other := filepath.Join(home, ".Cache")
	_, err := os.Stat(other)
	want := 1
	if err != nil {
		testutil.WriteFile(t, filepath.Join(other, fixtureFile), "stray")
		want = 2
	}
	testutil.WriteFile(t, filepath.Join(home, ".claude.json"), `{"projects":{`+strconv.Quote(other)+`:{}}}`)
	found := cacheScanner().DiscoverAll(context.Background(),
		fixtureRoster(map[string]string{"alice": home}), nil, nil)
	if len(found) != want || found[len(found)-1].Entry.Name != "cached" {
		t.Errorf("rows = %+v, want %d with the folder's own last", found, want)
	}
	named := cacheScanner().DiscoverAll(context.Background(),
		fixtureRoster(map[string]string{"alice": home}), nil, map[string]struct{}{other: {}})
	if len(named) != 1 || named[0].Entry.Name != "stray" || named[0].ProjectPath != other {
		t.Errorf("named in another case: rows = %+v, want the file in it under that spelling", named)
	}
}

// TestALongHomeFolderCanBeNamed: a project_path constraint that names a HomeFolders path longer than
// devclients.MaxProjectPathLen gets the rows an unconstrained query lists there, a row saying why
// when there are none, and the roster's failure when it cannot be read. Another path as long gets
// no row.
func TestALongHomeFolderCanBeNamed(t *testing.T) {
	home := filepath.Join(t.TempDir(), "alice")
	testutil.WriteFile(t, filepath.Join(home, "svc", fixtureFile), "one")
	roster := fixtureRoster(map[string]string{"alice": home})
	// The folder is long rather than the home, which must be one the test can create. HomeRows
	// here reads nothing on disk.
	folder := filepath.Join(strings.Repeat("a", devclients.MaxProjectPathLen), "cache")
	cache := filepath.Join(home, folder)
	scan := fixtureScanner()
	scan.HomeFolders = []string{folder}
	listed := true
	scan.HomeRows = func(scope HomeScope) []Row[testEntry, struct{}] {
		if !listed || !scope.Wanted(cache) || !scope.Continue() {
			return nil
		}
		return []Row[testEntry, struct{}]{{ProjectPath: cache, Entry: testEntry{Name: "cached"},
			ScanComplete: true}}
	}
	if found := scan.DiscoverAll(context.Background(), roster, nil, nil); len(found) != 1 ||
		found[0].ProjectPath != cache {
		t.Fatalf("unconstrained: rows = %+v, want the folder's row", found)
	}
	named := map[string]struct{}{cache: {}}
	if found := scan.DiscoverAll(context.Background(), roster, nil, named); len(found) != 1 ||
		found[0].Entry.Name != "cached" || !found[0].ScanComplete {
		t.Errorf("named: rows = %+v, want the folder's row alone", found)
	}
	listed = false
	found := scan.DiscoverAll(context.Background(), roster, nil, named)
	if len(found) != 1 || found[0].Warning.Code != WarnNamedPathNoRows || found[0].ProjectPath != cache {
		t.Errorf("named and empty: rows = %+v, want one %s", found, WarnNamedPathNoRows)
	}
	cancelled, cancel := context.WithCancel(context.Background())
	cancel()
	found = scan.DiscoverAll(cancelled, roster, nil, named)
	if len(found) != 1 || found[0].Warning.Code != WarnCancelledPreHome || found[0].ProjectPath != cache {
		t.Errorf("cancelled before the roster: rows = %+v, want one %s", found, WarnCancelledPreHome)
	}
	other := map[string]struct{}{filepath.Join(home, strings.Repeat("a", devclients.MaxProjectPathLen)): {}}
	if found := scan.DiscoverAll(context.Background(), roster, nil, other); len(found) != 0 {
		t.Errorf("another long path: rows = %+v, want none", found)
	}
}
