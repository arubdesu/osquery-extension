package ruby_packages

import (
	"os"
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
