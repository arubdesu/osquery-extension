//go:build unix

package fsscan

import (
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"syscall"
	"testing"
)

// TestListEntriesUnder lists every entry with its type and owner read without following a link,
// sorted, reports a listing past the limit as truncated, is silent for an absent directory, and
// refuses a directory reached through a symlink.
func TestListEntriesUnder(t *testing.T) {
	base := t.TempDir()
	bin := filepath.Join(base, ".local", "bin")
	if err := os.MkdirAll(filepath.Join(bin, "nested"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(bin, "tool"), []byte("x"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("/elsewhere/other", filepath.Join(bin, "alias")); err != nil {
		t.Fatal(err)
	}
	if err := syscall.Mkfifo(filepath.Join(bin, "pipe"), 0o644); err != nil {
		t.Fatal(err)
	}
	entries, truncated, err := ListEntriesUnder(base, filepath.Join(".local", "bin"), 10)
	if err != nil || truncated {
		t.Fatalf("ListEntriesUnder: truncated=%v err=%v", truncated, err)
	}
	want := []struct {
		name string
		kind os.FileMode
	}{{"alias", os.ModeSymlink}, {"nested", os.ModeDir}, {"pipe", os.ModeNamedPipe}, {"tool", 0}}
	if len(entries) != len(want) {
		t.Fatalf("entries = %v, want %d", entries, len(want))
	}
	owner := strconv.Itoa(os.Getuid())
	for index, entry := range entries {
		if entry.Name != want[index].name || entry.Kind != want[index].kind || entry.Owner != owner {
			t.Errorf("entry %d = %s %v owner %q, want %s %v owner %s", index, entry.Name,
				entry.Kind, entry.Owner, want[index].name, want[index].kind, owner)
		}
	}

	entries, truncated, err = ListEntriesUnder(base, filepath.Join(".local", "bin"), 2)
	if err != nil || !truncated || len(entries) != 2 {
		t.Errorf("limit 2: %d entries, truncated=%v err=%v, want 2 and truncated", len(entries),
			truncated, err)
	}

	if entries, _, err := ListEntriesUnder(base, "absent", 10); err != nil || entries != nil {
		t.Errorf("absent directory: %v %v, want nothing and no error", entries, err)
	}

	empty := filepath.Join(base, "empty")
	if err := os.Mkdir(empty, 0o755); err != nil {
		t.Fatal(err)
	}
	if entries, _, err := ListEntriesUnder(base, "empty", 10); err != nil || entries == nil ||
		len(entries) != 0 {
		t.Errorf("empty directory: %v %v, want an empty listing", entries, err)
	}

	if err := os.Symlink(bin, filepath.Join(base, "linked")); err != nil {
		t.Fatal(err)
	}
	if _, _, err := ListEntriesUnder(base, "linked", 10); ClassifyError(err) != ClassRefusedPath {
		t.Errorf("symlinked directory: err = %v, want a refusal", err)
	}
}

// TestOpenGuardedUnder returns an open regular file with no size cap, and refuses a FIFO, a file
// owned by another account, a symlink at the last component, and an evicted file.
func TestOpenGuardedUnder(t *testing.T) {
	base := t.TempDir()
	content := make([]byte, 4096)
	if err := os.WriteFile(filepath.Join(base, "big"), content, 0o755); err != nil {
		t.Fatal(err)
	}
	file, info, err := OpenGuardedUnder(base, "big", ReadOpts{MaxSize: 1})
	if err != nil {
		t.Fatalf("OpenGuardedUnder: %v", err)
	}
	if info.Size() != int64(len(content)) {
		t.Errorf("size = %d, want %d", info.Size(), len(content))
	}
	_ = file.Close()

	if err := syscall.Mkfifo(filepath.Join(base, "pipe"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, _, err := OpenGuardedUnder(base, "pipe", ReadOpts{}); !errors.Is(err, ErrNotRegular) {
		t.Errorf("FIFO: err = %v, want ErrNotRegular", err)
	}

	other := strconv.Itoa(os.Getuid() + 1)
	if os.Getuid() == 0 {
		t.Log("running as root, whose files pass every owner check; skipping the owner case")
	} else if _, _, err := OpenGuardedUnder(base, "big", ReadOpts{OwnerUID: other}); !errors.Is(err,
		ErrOwnerMismatch) {
		t.Errorf("another account's file: err = %v, want ErrOwnerMismatch", err)
	}

	if err := os.Symlink("big", filepath.Join(base, "alias")); err != nil {
		t.Fatal(err)
	}
	if _, _, err := OpenGuardedUnder(base, "alias", ReadOpts{}); ClassifyError(err) != ClassRefusedPath {
		t.Errorf("symlink: err = %v, want a refusal", err)
	}

	evicted := func(*os.File) (bool, error) { return true, nil }
	if _, _, err := OpenGuardedUnder(base, "big", ReadOpts{CloudPlaceholder: evicted}); !errors.Is(err,
		ErrCloudPlaceholder) {
		t.Errorf("evicted file: err = %v, want ErrCloudPlaceholder", err)
	}
}

// TestFollowLinkText decides about link text already read exactly as FollowLink decides about the
// link: a target in the base is followed, one outside it is declined, and one whose directory is
// missing is absent.
func TestFollowLinkText(t *testing.T) {
	base := t.TempDir()
	if err := os.MkdirAll(filepath.Join(base, ".local", "share", "tool"), 0o755); err != nil {
		t.Fatal(err)
	}
	checks := LinkChecks{UnderCloudStorage: func(string) bool { return false }}
	relDir := filepath.Join(".local", "bin")
	for text, want := range map[string]struct {
		target string
		result LinkResult
	}{
		"../share/tool/1.0": {filepath.Join(".local", "share", "tool", "1.0"), LinkFollowed},
		filepath.Join(base, ".local", "share", "tool", "1.0"): {
			filepath.Join(".local", "share", "tool", "1.0"), LinkFollowed},
		"/usr/local/bin/tool":   {"", LinkDeclined},
		"../../../outside":      {"", LinkDeclined},
		"../missing/dir/target": {"", LinkAbsent},
	} {
		target, result := FollowLinkText(base, ClassNone, relDir, text, checks)
		if target != want.target || result != want.result {
			t.Errorf("FollowLinkText(%q) = %q %v, want %q %v", text, target, result, want.target,
				want.result)
		}
	}
}

// TestListEntriesUnderReportsADeniedStat: a directory that can be read but not searched lists
// its names and refuses fstatat on each with EACCES, which is an error, not an empty listing.
func TestListEntriesUnderReportsADeniedStat(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root's fstatat is not refused")
	}
	base := t.TempDir()
	dir := filepath.Join(base, "bin")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "tool"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(dir, 0o400); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(dir, 0o700) })
	entries, _, err := ListEntriesUnder(base, "bin", 16)
	if !errors.Is(err, syscall.EACCES) || len(entries) != 0 {
		t.Errorf("ListEntriesUnder = %v, %v, want EACCES", entries, err)
	}
}
