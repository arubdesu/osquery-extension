//go:build !windows

package java_packages

import (
	"os"
	"path/filepath"
	"slices"
	"syscall"
	"testing"
)

// TestCacheLinksAreNotFollowed: a symbolic link for a module or a file is a finding and is not
// followed, and the rows of the folder it is in are incomplete. A cache folder that is itself a
// link is one finding and lists nothing.
func TestCacheLinksAreNotFollowed(t *testing.T) {
	home := t.TempDir()
	cacheFile(t, home, "g", "real", "1", jarSHA1Dir, "real-1.jar")
	cacheFile(t, home, "g", "files", "1", jarSHA1Dir, "files-1.jar")
	group := filepath.Join(home, filepath.FromSlash(cacheFolder), "g")
	if err := os.Symlink(filepath.Join(group, "real"), filepath.Join(group, "linked")); err != nil {
		t.Fatal(err)
	}
	hashDir := filepath.Join(group, "files", "1", jarSHA1Dir)
	if err := os.Symlink(filepath.Join(hashDir, "files-1.jar"), filepath.Join(hashDir, "files-1.pom")); err != nil {
		t.Fatal(err)
	}
	listed, findings := cacheSummary(cacheRows(homeScope(home), nil, nil))
	want := []string{"g:files:1 files-1.jar " + jarSHA1Dir + " false", "g:real:1 real-1.jar " + jarSHA1Dir + " false"}
	if !slices.Equal(listed, want) || !slices.Equal(findings, []string{string(warnCacheLinks)}) {
		t.Errorf("rows = %q, findings %q, want %q", listed, findings, want)
	}

	linkedHome := t.TempDir()
	if err := os.Symlink(filepath.Join(home, ".gradle"), filepath.Join(linkedHome, ".gradle")); err != nil {
		t.Fatal(err)
	}
	listed, findings = cacheSummary(cacheRows(homeScope(linkedHome), nil, nil))
	if listed != nil || !slices.Equal(findings, []string{string(warnCacheLinks)}) {
		t.Errorf("linked .gradle: rows = %q, findings %q", listed, findings)
	}
}

// TestCacheSpecialEntriesAreCounted: a FIFO among a group's modules, or in a version folder, is
// counted in gradle_cache_links, and the rows of the folder it is in are incomplete.
func TestCacheSpecialEntriesAreCounted(t *testing.T) {
	for _, at := range []string{"g", filepath.Join("g", "m", "1")} {
		home := t.TempDir()
		cacheFile(t, home, "g", "m", "1", jarSHA1Dir, "m-1.jar")
		if err := syscall.Mkfifo(filepath.Join(home, filepath.FromSlash(cacheFolder), at, "pipe"), 0o600); err != nil {
			t.Fatal(err)
		}
		listed, findings := cacheSummary(cacheRows(homeScope(home), nil, nil))
		want := []string{"g:m:1 m-1.jar " + jarSHA1Dir + " false"}
		if !slices.Equal(listed, want) || !slices.Equal(findings, []string{string(warnCacheLinks)}) {
			t.Errorf("FIFO in %s: rows = %q, findings %q, want %q", at, listed, findings, want)
		}
	}
}

// TestCacheUnsearchableFolderIsAFinding: a group folder the account can list but not search is
// a finding, not a group with no modules.
func TestCacheUnsearchableFolderIsAFinding(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root searches every folder")
	}
	home := t.TempDir()
	cacheFile(t, home, "g", "m", "1", jarSHA1Dir, "m-1.jar")
	group := filepath.Join(home, filepath.FromSlash(cacheFolder), "g")
	if err := os.Chmod(group, 0o400); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(group, 0o700) })
	listed, findings := cacheSummary(cacheRows(homeScope(home), nil, nil))
	if listed != nil || !slices.Equal(findings, []string{string(warnCacheUnreadable)}) {
		t.Errorf("rows = %q, findings %q, want one gradle_cache_unreadable", listed, findings)
	}
}

// TestCacheUnreadableFolderMarksItsParent: a version folder that cannot be listed leaves its
// module's other versions incomplete, as the module folder was not read in full.
func TestCacheUnreadableFolderMarksItsParent(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root lists every folder")
	}
	home := t.TempDir()
	cacheFile(t, home, "g", "m", "1.0", jarSHA1Dir, "m-1.0.jar")
	cacheFile(t, home, "g", "m", "2.0", jarSHA1Dir, "m-2.0.jar")
	cacheFile(t, home, "h", "m", "1.0", jarSHA1Dir, "m-1.0.jar")
	version := filepath.Join(home, filepath.FromSlash(cacheFolder), "g", "m", "2.0")
	if err := os.Chmod(version, 0); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(version, 0o700) })
	listed, findings := cacheSummary(cacheRows(homeScope(home), nil, nil))
	want := []string{"g:m:1.0 m-1.0.jar " + jarSHA1Dir + " false", "h:m:1.0 m-1.0.jar " + jarSHA1Dir + " true"}
	if !slices.Equal(listed, want) || !slices.Equal(findings, []string{string(warnCacheUnreadable)}) {
		t.Errorf("rows = %q, findings %q, want %q", listed, findings, want)
	}
}
