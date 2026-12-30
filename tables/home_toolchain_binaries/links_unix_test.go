//go:build unix

package home_toolchain_binaries

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/macadmins/osquery-extension/pkg/fsscan"
	"github.com/macadmins/osquery-extension/pkg/testutil"
)

func symlink(t *testing.T, target, link string) {
	t.Helper()
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
}

// TestSymbolicLinks: a link to a file in the same home, written relative or absolute, is
// followed and describes that file. A link out of the home is not followed and keeps its text. A
// dangling link, and a link to a link, are listed without following. A link whose text contains a
// credential format is listed with the text dropped and counted.
func TestSymbolicLinks(t *testing.T) {
	home := filepath.Join(t.TempDir(), "alice")
	bin := filepath.Join(home, ".local", "bin")
	versions := filepath.Join(home, ".local", "share", "tool", "versions")
	release := "#!/bin/sh\necho release\n"
	testutil.WriteFile(t, filepath.Join(versions, "1.2.3"), release)
	// Not executable: a link's target is described whatever its mode.
	if err := os.Chmod(filepath.Join(versions, "1.2.3"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(bin, 0o755); err != nil {
		t.Fatal(err)
	}
	symlink(t, "../share/tool/versions/1.2.3", filepath.Join(bin, "relative"))
	symlink(t, filepath.Join(versions, "1.2.3"), filepath.Join(bin, "absolute"))
	symlink(t, "/usr/bin/true", filepath.Join(bin, "outside"))
	symlink(t, "../share/tool/versions/9.9.9", filepath.Join(bin, "dangling"))
	symlink(t, "relative", filepath.Join(bin, "chained"))
	secret := "../share/ghp_" + strings.Repeat("a1", 18)
	symlink(t, secret, filepath.Join(bin, "secret"))

	named := byName(query(t, home, nil))
	for name, want := range map[string]map[string]string{
		"relative": {"link_status": linkFollowed, "link_target": "../share/tool/versions/1.2.3",
			"sha256": sha256Of(release), "format": formatScript, "scan_complete": "1"},
		"absolute": {"link_status": linkFollowed, "sha256": sha256Of(release), "scan_complete": "1"},
		"outside": {"link_status": linkNotFollowed, "link_target": "/usr/bin/true", "sha256": "",
			"size": "", "scan_complete": "1"},
		"dangling": {"link_status": linkDangling, "sha256": "", "scan_complete": "1"},
		"chained":  {"link_status": linkNotFollowed, "link_target": "relative", "sha256": ""},
		"secret": {"link_target": "", "scan_complete": "0",
			"warning": warnSentences[warnValuesDropped] + " [count=1]"},
	} {
		published := named[".local/bin/"+name]
		if published == nil {
			t.Errorf("no row for %s", name)
			continue
		}
		if published["type"] != typeSymlink {
			t.Errorf("%s: type = %q, want symlink", name, published["type"])
		}
		for column, value := range want {
			if published[column] != value {
				t.Errorf("%s: %s = %q, want %q", name, column, published[column], value)
			}
		}
	}
}

// TestSkippedEntries: a regular file with no execute bit, a directory and a FIFO are not listed.
func TestSkippedEntries(t *testing.T) {
	home := filepath.Join(t.TempDir(), "alice")
	bin := filepath.Join(home, ".local", "bin")
	testutil.WriteFile(t, filepath.Join(bin, "env"), "export PATH\n")
	if err := os.Mkdir(filepath.Join(bin, "subdir"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := mkfifo(filepath.Join(bin, "pipe")); err != nil {
		t.Fatal(err)
	}
	if named := byName(query(t, home, nil)); len(named) != 0 {
		t.Errorf("rows = %v, want none", named)
	}
}

// TestASymlinkedDirectoryIsNotFollowed: a toolchain directory that is a link, as a dotfile
// manager makes, is reported as unreadable and nothing in it is listed.
func TestASymlinkedDirectoryIsNotFollowed(t *testing.T) {
	home := filepath.Join(t.TempDir(), "alice")
	elsewhere := t.TempDir()
	testutil.WriteFile(t, filepath.Join(elsewhere, "tool"), "#!/bin/sh\n")
	makeExecutable(t, filepath.Join(elsewhere, "tool"))
	if err := os.MkdirAll(home, 0o755); err != nil {
		t.Fatal(err)
	}
	symlink(t, elsewhere, filepath.Join(home, "bin"))
	rows := query(t, home, nil)
	if named := byName(rows); len(named) != 0 {
		t.Errorf("rows = %v, want none listed through the link", named)
	}
	if warning := warnings(rows)["bin"]; warning != warnSentences[warnDirectoryUnreadable]+
		" [reason="+string(fsscan.ClassRefusedPath)+"]" {
		t.Errorf("bin warning = %q, want %s with reason=refused_path", warning, warnDirectoryUnreadable)
	}
}

// TestAFileOwnedByAnotherAccountIsNotRead: under a roster identity that does not own the files,
// a binary is listed with file_unreadable and reason=owner_mismatch, and nothing read from it.
func TestAFileOwnedByAnotherAccountIsNotRead(t *testing.T) {
	home := filepath.Join(t.TempDir(), "alice")
	path := filepath.Join(home, "go", "bin", "tool")
	testutil.WriteFile(t, path, "#!/bin/sh\n")
	makeExecutable(t, path)
	if testutil.PrivilegedOwner(path) {
		t.Skip("a privileged account owns the fixture, and a privileged owner passes the check")
	}
	uid, _ := testutil.Account()
	other := "1" + uid
	rows, err := generate(t.Context(), emptyQuery(), roster(home, other, ""), testSeams(), "")
	if err != nil {
		t.Fatal(err)
	}
	published := byName(rows)["go/bin/tool"]
	if published == nil || published["sha256"] != "" || published["format"] != "" ||
		published["warning"] != warnSentences[warnFileUnreadable]+" [reason=owner_mismatch]" {
		t.Errorf("row = %v, want tool listed unread with reason=owner_mismatch", published)
	}
}

// TestNoLinkIsFollowedOnWindows: with Windows' rules, a link to a file in the home is listed as
// not followed, with no text and no warning, because pkg/fsscan has no link reader there.
func TestNoLinkIsFollowedOnWindows(t *testing.T) {
	home := filepath.Join(t.TempDir(), "alice")
	testutil.WriteFile(t, filepath.Join(home, ".local", "share", "tool"), "#!/bin/sh\n")
	if err := os.MkdirAll(filepath.Join(home, ".local", "bin"), 0o755); err != nil {
		t.Fatal(err)
	}
	symlink(t, "../share/tool", filepath.Join(home, ".local", "bin", "tool"))
	account := fsscan.UserHome{Name: "alice", Path: home}
	account.UID, _ = testutil.Account()
	account.ID = account.UID
	rows := listDir(newQueryState(nil, testSeams(), "windows"), account, fsscan.ClassNone,
		".local/bin")
	if len(rows) != 1 || rows[0].Entry.LinkStatus != linkNotFollowed || rows[0].Entry.LinkTarget != "" ||
		!rows[0].Warning.Empty() || !rows[0].ScanComplete {
		t.Errorf("rows = %+v, want one complete link not followed, with no text", rows)
	}
}

// TestALinkRemovedSinceTheListingIsSkipped: a link whose text cannot be read because it no
// longer exists is skipped, as a removed file is, rather than reported as unreadable.
func TestALinkRemovedSinceTheListingIsSkipped(t *testing.T) {
	home := filepath.Join(t.TempDir(), "alice")
	if err := os.MkdirAll(filepath.Join(home, ".local", "bin"), 0o755); err != nil {
		t.Fatal(err)
	}
	account := fsscan.UserHome{Name: "alice", Path: home}
	account.UID, _ = testutil.Account()
	account.ID = account.UID
	removed := fsscan.ListedEntry{Name: "gone", Kind: os.ModeSymlink}
	if found, listed := newQueryState(nil, testSeams(), "linux").inspectEntry(account,
		fsscan.ClassNone, ".local/bin", removed); listed {
		t.Errorf("row = %+v, want the removed link skipped", found)
	}
}

// TestALinkRepointedWhileItsTargetIsReadIsReportedChanged: a link repointed after its text is
// read, while the target its old text names is open, would pair the old text with that target's
// content. The link is checked again after the target is read, so the row is
// file_changed_during_read with no link or file columns. A link left alone is followed.
func TestALinkRepointedWhileItsTargetIsReadIsReportedChanged(t *testing.T) {
	for _, repoint := range []bool{true, false} {
		home := filepath.Join(t.TempDir(), "alice")
		link := filepath.Join(home, ".local", "bin", "tool")
		testutil.WriteFile(t, filepath.Join(home, ".local", "share", "a"), "#!/bin/sh\necho a\n")
		testutil.WriteFile(t, filepath.Join(home, ".local", "share", "b"), "#!/bin/sh\necho b\n")
		if err := os.MkdirAll(filepath.Dir(link), 0o755); err != nil {
			t.Fatal(err)
		}
		symlink(t, "../share/a", link)
		seams := testSeams()
		opened := 0
		seams.CloudPlaceholder = func(*os.File) (bool, error) {
			opened++
			if repoint && opened == 1 {
				if err := os.Remove(link); err != nil {
					return false, err
				}
				if err := os.Symlink("../share/b", link); err != nil {
					return false, err
				}
			}
			return false, nil
		}
		rows, err := generate(t.Context(), emptyQuery(), roster(home, "", ""), seams, "")
		if err != nil {
			t.Fatal(err)
		}
		published := byName(rows)[".local/bin/tool"]
		if published == nil {
			t.Fatalf("repoint %v: no row for tool, rows = %v", repoint, rows)
		}
		want := map[string]string{"link_status": linkFollowed, "link_target": "../share/a",
			"sha256": sha256Of("#!/bin/sh\necho a\n"), "scan_complete": "1", "warning": ""}
		if repoint {
			want = map[string]string{"link_status": "", "link_target": "", "sha256": "",
				"format": "", "scan_complete": "0", "warning": warnSentences[warnFileChanged]}
		}
		for column, value := range want {
			if published[column] != value {
				t.Errorf("repoint %v: %s = %q, want %q", repoint, column, published[column], value)
			}
		}
	}
}
