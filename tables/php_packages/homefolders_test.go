package php_packages

import (
	"context"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"testing"

	"github.com/osquery/osquery-go/plugin/table"

	"github.com/macadmins/osquery-extension/pkg/devclients"
	"github.com/macadmins/osquery-extension/pkg/testutil"
)

// composerHomeFiles writes a Composer home that is a whole Composer project: composer.json,
// composer.lock, composer.phar and an install record.
func composerHomeFiles(t *testing.T, dir string) {
	t.Helper()
	testutil.WriteFile(t, filepath.Join(dir, manifestFile), allowInstallers)
	testutil.WriteFile(t, filepath.Join(dir, lockFile), lockWith(monologEntry))
	testutil.WriteFile(t, filepath.Join(dir, pharFile), "phar")
	testutil.WriteFile(t, filepath.Join(dir, filepath.FromSlash(installedDefaultFile)),
		installedWith(nil, installersEntry))
}

// TestAComposerHomeIsNotAProject: each Composer home the global rows list has its lock file,
// composer.phar and install record listed once each under its own path, with no warning, whether
// no client records it, one does or a project_path constraint names it.
func TestAComposerHomeIsNotAProject(t *testing.T) {
	folders := map[string]bool{xdgComposerDir: true, dotComposerDir: false}
	if runtime.GOOS == "windows" {
		folders = map[string]bool{windowsComposerDir: false}
	}
	for folder, xdg := range folders {
		withSystemXDG(t, xdg)
		home := filepath.Join(t.TempDir(), "alice")
		path := filepath.Join(home, folder)
		composerHomeFiles(t, path)
		for _, test := range []struct {
			name       string
			recorded   []string
			constraint table.QueryContext
		}{{"not recorded", nil, table.QueryContext{}}, {"recorded", []string{path}, table.QueryContext{}},
			{"named", nil, onPath(path)}} {
			claudeList(t, home, test.recorded...)
			rows, err := generate(context.Background(), test.constraint, roster(map[string]string{"alice": home}))
			if err != nil {
				t.Fatal(err)
			}
			listed := map[string]int{}
			for _, r := range rows {
				if r["project_path"] != path || r["scan_complete"] != "1" {
					t.Errorf("%s %s: row %v", test.name, folder, r)
				}
				listed[r["source_file"]]++
			}
			want := map[string]int{lockFile: 1, pharFile: 1, installedDefaultFile: 1}
			if !reflect.DeepEqual(listed, want) {
				t.Errorf("%s %s: rows for each file %v, want %v", test.name, folder, listed, want)
			}
		}
	}
}

// TestAComposerHomeFindingIsReportedOnce: a Composer home whose composer.lock Composer refuses, or
// whose composer.json is unusable, has each finding once under its path, recorded or not.
func TestAComposerHomeFindingIsReportedOnce(t *testing.T) {
	home := filepath.Join(t.TempDir(), "alice")
	path := filepath.Join(home, composerHomeRel())
	composerHomeFiles(t, path)
	testutil.WriteFile(t, filepath.Join(path, manifestFile), `{`)
	testutil.WriteFile(t, filepath.Join(path, lockFile), `{}`)
	for _, recorded := range [][]string{nil, {path}} {
		claudeList(t, home, recorded...)
		rows := run(t, roster(map[string]string{"alice": home}), table.QueryContext{})
		for _, want := range []string{lockFile + ": " + warnSentences[warnLockfileMalformed],
			manifestFile + ": " + warnSentences[warnSettingsUnusable]} {
			count := 0
			for _, got := range warnings(rows) {
				if strings.HasPrefix(got, want) {
					count++
				}
			}
			if count != 1 {
				t.Errorf("recorded %v: %q reported %d times in %q", recorded, want, count, warnings(rows))
			}
		}
	}
}

// TestALeftoverDotComposerIsStillAProject: with /etc/xdg a directory and .config/composer present,
// Composer never uses .composer as its home and the global rows do not list it, so one a client
// recorded or the query names keeps its rows as an ordinary project.
func TestALeftoverDotComposerIsStillAProject(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Windows has one Composer home")
	}
	withSystemXDG(t, true)
	home := filepath.Join(t.TempDir(), "alice")
	path := filepath.Join(home, dotComposerDir)
	composerHomeFiles(t, path)
	testutil.WriteFile(t, filepath.Join(home, xdgComposerDir, manifestFile), `{}`)
	claudeList(t, home, path)
	for name, constraint := range map[string]table.QueryContext{"recorded": {}, "named": onPath(path)} {
		rows, err := generate(context.Background(), constraint, roster(map[string]string{"alice": home}))
		if err != nil {
			t.Fatal(err)
		}
		if got := packages(rows); len(got) != 2 {
			t.Errorf("%s: packages = %v, want the lock file's and the install record's", name, got)
		}
	}
}

// TestALongComposerHomeCanBeNamed: a project_path constraint that names a Composer home longer than
// a project path can be gets the rows an unconstrained query lists there.
func TestALongComposerHomeCanBeNamed(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("a Windows path this long needs a prefix the roster does not have")
	}
	home := t.TempDir()
	// The home itself is short enough for macOS to open and its Composer home is not.
	for length := devclients.MaxProjectPathLen - len(dotComposerDir); len(home) < length; {
		part := min(200, length-len(home)-1)
		if part < 1 {
			break
		}
		home = filepath.Join(home, strings.Repeat("a", part))
	}
	if err := os.MkdirAll(home, 0o700); err != nil {
		t.Fatal(err)
	}
	root, err := os.OpenRoot(home)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = root.Close() })
	record := filepath.Join(dotComposerDir, filepath.FromSlash(installedDefaultFile))
	if err := root.MkdirAll(filepath.Dir(record), 0o700); err != nil {
		t.Fatal(err)
	}
	for file, content := range map[string]string{record: installedWith(nil, installersEntry),
		filepath.Join(dotComposerDir, manifestFile): allowInstallers,
		filepath.Join(dotComposerDir, lockFile):     lockWith(monologEntry)} {
		if err := root.WriteFile(file, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	path := filepath.Join(home, dotComposerDir)
	if len(path) <= devclients.MaxProjectPathLen {
		t.Fatalf("the Composer home path has %d bytes", len(path))
	}
	for name, constraint := range map[string]table.QueryContext{"unconstrained": {}, "named": onPath(path)} {
		rows := run(t, roster(map[string]string{"alice": home}), constraint)
		if got := packages(rows); len(got) != 2 {
			t.Errorf("%s: packages = %v, warnings %q", name, got, warnings(rows))
		}
	}
}
