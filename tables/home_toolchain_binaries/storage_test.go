package home_toolchain_binaries

import (
	"context"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/macadmins/osquery-extension/pkg/fsscan"
	"github.com/macadmins/osquery-extension/pkg/testutil"
)

// TestADirectoryOnAServerIsNotReadFromALocalHome: a directory on a network or userspace filesystem
// the home is not on is not listed, and its row has the reason. The home's other directories are,
// and so is that directory when the home is on the same kind of filesystem.
func TestADirectoryOnAServerIsNotReadFromALocalHome(t *testing.T) {
	home := filepath.Join(t.TempDir(), "alice")
	tool, local := filepath.Join(home, "go", "bin", "tool"), filepath.Join(home, ".local", "bin", "local")
	node := filepath.Join(home, filepath.FromSlash(nvmVersionsDir), "v22.11.0", "bin", "node")
	for _, path := range []string{tool, local, node} {
		testutil.WriteFile(t, path, "#!/bin/sh\n")
		makeExecutable(t, path)
	}
	uid, id := testutil.Account()
	if runtime.GOOS != "windows" {
		id = uid
	}
	account := fsscan.UserHome{Path: home, ID: id, UID: uid}
	remote := []string{"go/bin", nvmVersionsDir}
	if runtime.GOOS == "windows" {
		remote = remote[:1] // nvm's directory is not read there
	}
	for class, storage := range map[fsscan.ErrClass]error{
		fsscan.ClassNetworkFilesystem:   fsscan.ErrNetworkFilesystem,
		fsscan.ClassUserspaceFilesystem: fsscan.ErrUserspaceFilesystem,
	} {
		for _, dir := range remote {
			for _, homeToo := range []bool{false, true} {
				state := newQueryState(nil, testSeams(), runtime.GOOS)
				probe := state.seams.ProbeProject
				state.seams.ProbeProject = func(base, rel string) error {
					if homeToo || filepath.ToSlash(rel) == dir {
						return storage
					}
					return probe(base, rel)
				}
				names, refused := map[string]bool{}, fsscan.ErrClass("")
				for _, r := range scanHome(context.Background(), state, account, farDeadline()) {
					names[r.Entry.Name] = true
					if r.Warning.Code == warnDirectoryUnreadable && r.Entry.Directory == dir {
						refused = r.Warning.Class
					}
				}
				read := names["tool"]
				if dir == nvmVersionsDir {
					read = names["node"]
				}
				if read != homeToo || !names["local"] || (refused == class) == homeToo {
					t.Errorf("%s on %s, the home too %v: names %v, refused %q", dir, class, homeToo, names,
						refused)
				}
			}
		}
	}
}

// always lets every read go on.
func always() bool { return true }

// TestADirectoryIsNotListedOnceItsCheckTookTheTime: the storage check opens a directory, which can
// take the rest of the time budget, and nothing is listed after that.
func TestADirectoryIsNotListedOnceItsCheckTookTheTime(t *testing.T) {
	home := filepath.Join(t.TempDir(), "alice")
	testutil.WriteFile(t, filepath.Join(home, "go", "bin", "not a name"), "x")
	testutil.WriteFile(t, filepath.Join(home, filepath.FromSlash(nvmVersionsDir), "other", "x"), "x")
	state := newQueryState(nil, testSeams(), runtime.GOOS)
	never := func() bool { return false }
	if rows, stopped := state.directoryRows(fsscan.UserHome{Path: home}, fsscan.ClassNone, never, "go/bin"); len(rows) != 0 ||
		!stopped {
		t.Errorf("rows = %+v, stopped %v, want none and stopped", rows, stopped)
	}
	if dirs, finding := state.nodeVersionDirs(home, fsscan.ClassNone, never); len(dirs) != 0 || !finding.Empty() {
		t.Errorf("versions = %v, finding %+v, want none", dirs, finding)
	}
}
