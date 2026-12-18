package ruby_packages

import (
	"os"
	"path/filepath"
	"reflect"
	"testing"
)

// TestListedKindSkipsAProviderFile: Go gives a Windows reparse point that is not a symbolic link
// os.ModeIrregular, including a regular file WOF compressed or a storage provider holds, such as a
// Cloud Files (OneDrive) or ProjFS file. Such a file is the file it holds, so a listing skips it
// rather than counting it as a refused link, and a junction, a symbolic link and a provider's
// directory stay links.
func TestListedKindSkipsAProviderFile(t *testing.T) {
	const (
		recallOnOpen       = 0x40000
		recallOnDataAccess = 0x400000
	)
	for _, testCase := range []struct {
		name       string
		mode       os.FileMode
		attributes uint32
		want       os.FileMode
	}{
		{"a regular file", 0o644, 0x20, 0},
		{"a directory", os.ModeDir | 0o755, fileAttributeDirectory, os.ModeDir},
		{"a WOF-compressed file", os.ModeIrregular | 0o644, 0x20, 0},
		{"a synced provider file", os.ModeIrregular | 0o644, 0, 0},
		{"a dehydrated provider file", os.ModeIrregular | 0o644, recallOnDataAccess, 0},
		{"a provider file recalled on open", os.ModeIrregular | 0o644, recallOnOpen, 0},
		{"a junction", os.ModeIrregular | 0o755, fileAttributeDirectory, os.ModeIrregular},
		{"a provider directory", os.ModeIrregular | os.ModeDir | 0o755, fileAttributeDirectory,
			os.ModeIrregular | os.ModeDir},
		{"a symbolic link", os.ModeSymlink | 0o777, 0, os.ModeSymlink},
		{"a directory symbolic link", os.ModeSymlink | 0o777, fileAttributeDirectory, os.ModeSymlink},
	} {
		if got := listedKind(testCase.mode, testCase.attributes); got != testCase.want {
			t.Errorf("%s: listedKind = %v, want %v", testCase.name, got, testCase.want)
		}
	}
}

// TestAShortReadDoesNotEndTheListing: on Linux, File.ReadDir counts an entry that vanishes before
// its lstat against the count it was asked for and leaves it out, so a read can return no more
// entries than the cap while the directory holds more. listEntries reads on until io.EOF, so a
// directory past the cap is reported as truncated. The fake leaves out the first entry of the
// first read, as if it vanished.
func TestAShortReadDoesNotEndTheListing(t *testing.T) {
	saved := readDirEntries
	t.Cleanup(func() { readDirEntries = saved })
	base := t.TempDir()
	for _, name := range []string{"a", "b", "c", "d", "e"} {
		if err := os.MkdirAll(filepath.Join(base, "specs", name), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	calls := 0
	readDirEntries = func(dir *os.File, n int) ([]os.DirEntry, error) {
		entries, err := saved(dir, n)
		calls++
		if calls == 1 && len(entries) > 0 {
			entries = entries[1:]
		}
		return entries, err
	}
	dirs, links, truncated, err := listEntries(base, "specs", 3)
	if err != nil || !truncated || len(dirs) != 3 || len(links) != 0 {
		t.Errorf("dirs %v, links %v, truncated %v, err %v, want 3 directories and truncated",
			dirs, links, truncated, err)
	}
	readDirEntries = saved
	dirs, _, truncated, err = listEntries(base, "specs", 5)
	if want := []string{"a", "b", "c", "d", "e"}; err != nil || truncated || !reflect.DeepEqual(dirs, want) {
		t.Errorf("dirs %v, truncated %v, err %v, want %v and not truncated", dirs, truncated, err, want)
	}
}
