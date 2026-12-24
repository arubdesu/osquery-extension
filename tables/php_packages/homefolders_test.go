package php_packages

import (
	"context"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"slices"
	"strings"
	"testing"

	"github.com/osquery/osquery-go/plugin/table"

	"github.com/macadmins/osquery-extension/pkg/devclients"
	"github.com/macadmins/osquery-extension/pkg/projectscan"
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

// TestAStopAtEachCheckEndsTheComposerHomes: whichever budget check stops homeRows, the directory it
// was reading has no complete row, the directories before it have the rows of a scan that did not
// stop, the ones after it have none, and the budget is not checked again. A project's scan that kept
// the home's install record changes none of it.
func TestAStopAtEachCheckEndsTheComposerHomes(t *testing.T) {
	savedKey := samePathKey
	t.Cleanup(func() { samePathKey = savedKey })
	const lower, upper = "appdata/roaming/composer", "APPDATA/ROAMING/COMPOSER"
	for _, test := range []struct {
		name string
		// folders are the directories homeRows lists, in its order.
		folders []string
		named   bool
		noLock  bool
		kept    bool
		listed  bool
	}{
		{name: "whole home", folders: []string{composerHomeRel()}},
		{name: "whole home, record kept", folders: []string{composerHomeRel()}, kept: true},
		{name: "no lock file", folders: []string{composerHomeRel()}, noLock: true},
		{name: "no lock file, record kept", folders: []string{composerHomeRel()}, noLock: true, kept: true},
		{name: "files listed by a project's scan", folders: []string{composerHomeRel()}, listed: true},
		{name: "files listed by a project's scan, record kept", folders: []string{composerHomeRel()},
			listed: true, kept: true},
		{name: "undecided", folders: []string{xdgComposerDir, dotComposerDir}},
		{name: "undecided, no lock file", folders: []string{xdgComposerDir, dotComposerDir}, noLock: true},
		{name: "two spellings", folders: []string{upper, lower}, named: true},
		{name: "two spellings, no lock file", folders: []string{upper, lower}, named: true, noLock: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			if runtime.GOOS == "windows" && len(test.folders) > 1 {
				t.Skip("Windows has one Composer home, which both spellings name")
			}
			withSystemXDG(t, false)
			home := filepath.Join(t.TempDir(), "alice")
			var filter map[string]struct{}
			samePathKey = savedKey
			if test.named {
				samePathKey, filter = strings.ToLower, map[string]struct{}{}
			}
			var paths []string
			for _, folder := range test.folders {
				path := filepath.Join(home, filepath.FromSlash(folder))
				paths = append(paths, path)
				composerHomeFiles(t, path)
				if test.noLock {
					if err := os.Remove(filepath.Join(path, lockFile)); err != nil {
						t.Fatal(err)
					}
				}
				if test.named {
					filter[path] = struct{}{}
				}
			}
			wanted := func(dir string) bool { _, found := filter[dir]; return filter == nil || found }
			// scan returns each directory's rows and the number of budget checks, the first
			// allowed of which let the read go on.
			scan := func(allowed int) (map[string][]row, int) {
				states, calls := &homeStates{}, 0
				if test.kept {
					states.stateFor(home, ownerID(), "", reading).globalRecord(home, ownerID(), "", reading)
				}
				if test.listed {
					states.stateFor(home, ownerID(), "", reading).listed = map[string]bool{paths[0]: true}
				}
				listed := map[string][]row{}
				for _, r := range homeRows(states, projectRows(states, wanted, filter == nil), filter)(
					projectscan.HomeScope{Home: home, Owner: ownerID(), Wanted: wanted,
						Continue: func() bool { calls++; return calls <= allowed }}) {
					listed[r.ProjectPath] = append(listed[r.ProjectPath], r)
				}
				return listed, calls
			}
			whole, needed := scan(1 << 20)
			if needed == 0 {
				t.Error("the budget is never checked")
			}
			for _, path := range paths {
				if len(whole[path]) == 0 {
					t.Fatalf("%s has no row in a scan that did not stop", path)
				}
				if complete := completeRows(whole[path]); complete == 0 && !strings.HasPrefix(test.name, "undecided") {
					t.Fatalf("%s has no complete row in a scan that did not stop: %+v", path, whole[path])
				}
			}
			for allowed := range max(needed, 1) {
				listed, calls := scan(allowed)
				if calls != allowed+1 {
					t.Errorf("%d checks allowed: %d made", allowed, calls)
				}
				// The directory being read is the first without the rows of a whole scan.
				reading := 0
				for reading < len(paths) && reflect.DeepEqual(listed[paths[reading]], whole[paths[reading]]) {
					reading++
				}
				if reading == len(paths) {
					t.Errorf("%d checks allowed: the rows of a scan that did not stop", allowed)
					continue
				}
				if completeRows(listed[paths[reading]]) != 0 {
					t.Errorf("%d checks allowed: complete rows in %+v", allowed, listed[paths[reading]])
				}
				for _, path := range paths[reading+1:] {
					if len(listed[path]) != 0 {
						t.Errorf("%d checks allowed: rows after the stop %+v", allowed, listed[path])
					}
				}
			}
		})
	}
}

// completeRows counts the rows with ScanComplete.
func completeRows(rows []row) int {
	complete := 0
	for _, r := range rows {
		if r.ScanComplete {
			complete++
		}
	}
	return complete
}

// TestAnUnlistedComposerHomeIsReportedUnderTheNamedSpelling: a project_path constraint that names the
// Windows Composer home in another letter case gets the finding the home's own spelling gets, once,
// when the home was not read or could not be determined.
func TestAnUnlistedComposerHomeIsReportedUnderTheNamedSpelling(t *testing.T) {
	saved := samePathKey
	samePathKey = strings.ToLower
	t.Cleanup(func() { samePathKey = saved })
	unread := projectscan.Warning{Code: warnHomeUnread}
	for _, test := range []struct {
		name  string
		state homeState
		files bool
		want  projectscan.Warning
	}{
		{"unread", homeState{unsure: true, layer: opaqueLayer, dirs: []composerHome{{
			rel: windowsComposerDir, exists: true, unread: true, finding: unread}}}, false, unread},
		{"undetermined", homeState{unsure: true, layer: opaqueLayer, undetermined: true}, false,
			undeterminedFinding},
		{"undetermined with a lock file", homeState{unsure: true, layer: opaqueLayer, undetermined: true,
			findings: []fileFinding{{homeConfigFile, undeterminedFinding}}}, true, undeterminedFinding},
	} {
		home := filepath.Join(t.TempDir(), "alice")
		named := filepath.Join(home, "appdata", "roaming", "composer")
		if test.files {
			composerHomeFiles(t, named)
		}
		filter := map[string]struct{}{named: {}}
		wanted := func(dir string) bool { return dir == named }
		states := &homeStates{accounts: map[string]*homeState{home + "\x00" + ownerID(): &test.state}}
		count := 0
		for _, r := range homeRows(states, projectRows(states, wanted, false), filter)(projectscan.HomeScope{
			Home: home, Owner: ownerID(), Wanted: wanted, Continue: reading}) {
			if r.ProjectPath == named && r.Warning == test.want {
				count++
			}
			if r.ScanComplete && r.SourceFile != pharFile {
				t.Errorf("%s: complete row %+v", test.name, r)
			}
		}
		if count != 1 {
			t.Errorf("%s: the finding is reported %d times, want once", test.name, count)
		}
	}
}

// TestEachNamedSpellingOfAComposerHomeListsItsInstallRecord: a project_path constraint that names the
// Composer home in its own spelling and in another letter case lists the lock file and the install
// record under both, as it does when it names one, and an unconstrained query lists them once.
func TestEachNamedSpellingOfAComposerHomeListsItsInstallRecord(t *testing.T) {
	for _, lock := range []bool{true, false} {
		home := filepath.Join(t.TempDir(), "alice")
		own := filepath.Join(home, composerHomeRel())
		other := filepath.Join(home, strings.ToUpper(composerHomeRel()))
		composerHomeFiles(t, own)
		want := []string{installedDefaultFile, pharFile}
		if lock {
			want = []string{lockFile, installedDefaultFile, pharFile}
		} else if err := os.Remove(filepath.Join(own, lockFile)); err != nil {
			t.Fatal(err)
		}
		if _, err := os.Stat(other); err != nil {
			t.Skip("this filesystem tells letter case apart")
		}
		claudeList(t, home, other)
		for _, test := range []struct {
			name       string
			constraint table.QueryContext
			paths      []string
		}{{"both named", onPath(own, other), []string{own, other}}, {"one named", onPath(other), []string{other}}} {
			rows := run(t, roster(map[string]string{"alice": home}), test.constraint)
			listed := map[string][]string{}
			for _, r := range rows {
				if r["scan_complete"] != "1" {
					t.Errorf("%s, lock file %v: row %v", test.name, lock, r)
				}
				listed[r["project_path"]] = append(listed[r["project_path"]], r["source_file"])
			}
			for _, path := range test.paths {
				slices.Sort(listed[path])
				if !slices.Equal(listed[path], slices.Sorted(slices.Values(want))) {
					t.Errorf("%s, lock file %v: %s has rows for %q, want %q", test.name, lock, path,
						listed[path], want)
				}
			}
			if len(listed) != len(test.paths) {
				t.Errorf("%s, lock file %v: rows under %d paths", test.name, lock, len(listed))
			}
		}
		records := 0
		for _, r := range run(t, roster(map[string]string{"alice": home}), table.QueryContext{}) {
			if r["source_file"] == installedDefaultFile {
				records++
			}
		}
		if records != 1 {
			t.Errorf("no constraint, lock file %v: the install record is listed %d times", lock, records)
		}
	}
}

// TestAnUnreadUndecidedHomeIsReportedAsBoth: when which Composer home Composer uses is undecided, one
// that was not read has php_composer_home_unread and php_composer_home_undecided once each under its
// path, listed with the other home or named alone, and from a project's scan of it.
func TestAnUnreadUndecidedHomeIsReportedAsBoth(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Windows has one Composer home")
	}
	home := filepath.Join(t.TempDir(), "alice")
	outside := t.TempDir()
	xdg, dot := filepath.Join(home, xdgComposerDir), filepath.Join(home, dotComposerDir)
	if err := os.MkdirAll(filepath.Dir(xdg), 0o700); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{xdg, dot} {
		if err := os.Symlink(outside, path); err != nil {
			t.Fatal(err)
		}
	}
	claudeList(t, home)
	for _, test := range []struct {
		constraint table.QueryContext
		paths      []string
	}{{table.QueryContext{}, []string{xdg, dot}}, {onPath(xdg), []string{xdg}}, {onPath(dot), []string{dot}}} {
		rows := run(t, roster(map[string]string{"alice": home}), test.constraint)
		if len(rows) != 2*len(test.paths) {
			t.Errorf("%d rows for %q: %q", len(rows), test.paths, warnings(rows))
		}
		for _, path := range test.paths {
			for _, code := range []projectscan.Code{warnHomeUnread, warnHomeUndecided} {
				count := 0
				for _, r := range rows {
					if r["project_path"] == path && strings.HasPrefix(r["warning"], warnSentences[code]) {
						count++
					}
				}
				if count != 1 {
					t.Errorf("%s: %s reported %d times in %q", path, code, count, warnings(rows))
				}
			}
		}
	}
	states := &homeStates{}
	withSystemXDG(t, false)
	rows := projectRows(states, func(string) bool { return false }, false)(projectscan.ProjectScope{
		Home: home, Owner: ownerID(), Project: devclients.Project{Rel: dotComposerDir, Abs: dot},
		Continue: reading}, make([]parseResult, len(sourceFiles)))
	if !hasWarningRow(rows, "", warnHomeUnread) || !hasWarningRow(rows, "", warnHomeUndecided) || len(rows) != 2 {
		t.Errorf("project rows %+v", rows)
	}
}

// TestAnUnwantedSpellingIsNotRead: a spelling of the Windows Composer home the scan lists no row
// under, such as one past the project path length, is neither read nor checked against the budget.
func TestAnUnwantedSpellingIsNotRead(t *testing.T) {
	saved := samePathKey
	samePathKey = strings.ToLower
	t.Cleanup(func() { samePathKey = saved })
	withSystemXDG(t, false)
	home := filepath.Join(t.TempDir(), "alice")
	named := filepath.Join(home, "appdata", "roaming", "composer")
	composerHomeFiles(t, named)
	filter := map[string]struct{}{named: {}}
	for _, wanted := range []bool{false, true} {
		states, checks := &homeStates{}, 0
		rows := homeRows(states, projectRows(states, func(string) bool { return false }, false), filter)(
			projectscan.HomeScope{Home: home, Owner: ownerID(),
				Wanted:   func(path string) bool { return wanted && path == named },
				Continue: func() bool { checks++; return true }})
		if (checks > 0) != wanted || (len(rows) > 0) != wanted {
			t.Errorf("wanted %v: %d checks, %d rows", wanted, checks, len(rows))
		}
	}
}
