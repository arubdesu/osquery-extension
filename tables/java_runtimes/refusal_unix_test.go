//go:build unix

package java_runtimes

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/macadmins/osquery-extension/pkg/fsscan"
	"github.com/macadmins/osquery-extension/pkg/projectscan"
	"github.com/macadmins/osquery-extension/pkg/testutil"
)

// intellij is the folder the refusal tests read, with the tool homes.
var intellij = location{kind: locationIntelliJ, folder: ".jdks", homes: toolHomes}

// readFolder reads one location in home as the scan does for the test account.
func readFolder(t *testing.T, home string, loc location) []row {
	t.Helper()
	rd := reader{base: home, home: true, proceed: func() bool { return true }}
	rows, _ := rd.read(loc)
	return rows
}

// TestAHardLinkedReleaseFileIsRefused: a hard link passes every path check, so a release file
// with more than one link is refused and reported, and nothing of it is listed.
func TestAHardLinkedReleaseFileIsRefused(t *testing.T) {
	root := t.TempDir()
	home := filepath.Join(root, "alice")
	elsewhere := filepath.Join(root, "elsewhere")
	testutil.WriteFile(t, elsewhere, zuluRelease)
	if err := os.MkdirAll(filepath.Join(home, ".jdks", "a"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Link(elsewhere, filepath.Join(home, ".jdks", "a", releaseFile)); err != nil {
		t.Skipf("hard links unavailable here: %v", err)
	}
	rows := readFolder(t, home, intellij)
	if len(rows) != 1 || rows[0].Entry.Found || rows[0].Warning.Code != projectscan.WarnProjectRefused ||
		rows[0].Warning.Class != fsscan.ClassHardLink || rows[0].SourceFile != releaseFile {
		t.Errorf("rows %+v, want one project_read_refused about the release file", rows)
	}
}

// TestLinksAreReadNeverFollowed: a link to a directory beside it, by a relative or an absolute
// path, is an alias and passed over, as mise's and jabba's are. A link out of the folder is not
// followed, and is counted, marking the folder's rows incomplete. A runtime home that is a link,
// as mise's Contents/Home is, is passed over when the release file is at the directory itself.
func TestLinksAreReadNeverFollowed(t *testing.T) {
	root := t.TempDir()
	home := filepath.Join(root, "alice")
	folder := filepath.Join(home, ".jdks")
	testutil.WriteFile(t, filepath.Join(folder, "17.0.2", releaseFile), zuluRelease)
	if err := os.Symlink(filepath.Join(folder, "17.0.2"), filepath.Join(folder, "17.0.2", "Contents")); err != nil {
		t.Skipf("symlinks unavailable here: %v", err)
	}
	for link, target := range map[string]string{"17": "./17.0.2",
		"default": filepath.Join(folder, "17.0.2")} {
		if err := os.Symlink(target, filepath.Join(folder, link)); err != nil {
			t.Fatal(err)
		}
	}
	rows := readFolder(t, home, intellij)
	if len(rows) != 1 || !rows[0].ScanComplete || rows[0].Entry.JavaHome != filepath.Join(folder, "17.0.2") {
		t.Fatalf("aliases only: rows %+v, want the one runtime, complete", rows)
	}

	outside := filepath.Join(root, "shared-jdk")
	testutil.WriteFile(t, filepath.Join(outside, releaseFile), zuluRelease)
	if err := os.Symlink(outside, filepath.Join(folder, "local")); err != nil {
		t.Fatal(err)
	}
	rows = readFolder(t, home, intellij)
	if len(rows) != 2 || rows[0].ScanComplete || rows[1].Warning.Code != warnLinksNotFollowed ||
		rows[1].Warning.Count != 1 {
		t.Errorf("a link out of the folder: rows %+v, want the runtime incomplete and one link counted", rows)
	}
}

// TestALinkedReleaseFileIsNotRead: a release file that is a link is not followed, and the entry
// is counted as a link not followed, not as a directory with no release file.
func TestALinkedReleaseFileIsNotRead(t *testing.T) {
	root := t.TempDir()
	home := filepath.Join(root, "alice")
	outside := filepath.Join(root, "bob-release")
	testutil.WriteFile(t, outside, zuluRelease)
	if err := os.MkdirAll(filepath.Join(home, ".jdks", "a"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(home, ".jdks", "a", releaseFile)); err != nil {
		t.Skipf("symlinks unavailable here: %v", err)
	}
	rows := readFolder(t, home, intellij)
	if len(rows) != 1 || rows[0].Warning.Code != warnLinksNotFollowed {
		t.Errorf("rows %+v, want one java_runtime_links_not_followed", rows)
	}
}

// TestALinkedFolderIsAFinding: a home folder that is a link is not listed, and the refusal is
// reported.
func TestALinkedFolderIsAFinding(t *testing.T) {
	root := t.TempDir()
	home := filepath.Join(root, "alice")
	testutil.WriteFile(t, filepath.Join(root, "jdks", "a", releaseFile), zuluRelease)
	if err := os.MkdirAll(home, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(root, "jdks"), filepath.Join(home, ".jdks")); err != nil {
		t.Skipf("symlinks unavailable here: %v", err)
	}
	rows := readFolder(t, home, intellij)
	if len(rows) != 1 || rows[0].Warning.Code != warnFolderUnreadable ||
		rows[0].Warning.Class != fsscan.ClassRefusedPath {
		t.Errorf("rows %+v, want one java_folder_unreadable with reason refused_path", rows)
	}
}

// TestAReleaseFileOwnedByAnotherAccountIsRefused: a release file under a home whose account does
// not own it is refused and reported. Under the account that owns it the runtime is listed, so
// the refusal is the owner check and not the fixture.
func TestAReleaseFileOwnedByAnotherAccountIsRefused(t *testing.T) {
	home := filepath.Join(t.TempDir(), "alice")
	release := filepath.Join(home, ".jdks", "a", releaseFile)
	testutil.WriteFile(t, release, zuluRelease)
	if testutil.PrivilegedOwner(release) {
		t.Skip("a privileged account owns the fixture, and a privileged owner passes the check")
	}
	mine, _ := testutil.Account()
	rd := reader{base: home, owner: mine + "1", home: true, proceed: func() bool { return true }}
	rows, _ := rd.read(intellij)
	if len(rows) != 1 || rows[0].Warning.Code != projectscan.WarnProjectRefused ||
		rows[0].Warning.Class != fsscan.ClassOwnerMismatch {
		t.Errorf("rows %+v, want one project_read_refused with reason owner_mismatch", rows)
	}
	rd.owner = mine
	if rows, _ := rd.read(intellij); len(rows) != 1 || !rows[0].Entry.Found {
		t.Errorf("under the owner: rows %+v, want the runtime", rows)
	}
}
