package projectscan

import (
	"context"
	"path/filepath"
	"strconv"
	"testing"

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
