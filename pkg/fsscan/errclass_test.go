package fsscan

import (
	"os"
	"path/filepath"
	"testing"
)

// The benign half of the classification, pinned on its own because the cost of getting it
// wrong is asymmetric. A failure wrongly called expected-absent disappears from the table
// with no warning attached; a nil error wrongly called expected-absent would make a
// successful read look like a missing file.
func TestIsExpectedAbsent(t *testing.T) {
	dir := t.TempDir()
	_, err := os.Open(filepath.Join(dir, "missing"))
	if !IsExpectedAbsent(err) {
		t.Errorf("ENOENT should be expected-absent: %v", err)
	}
	if IsExpectedAbsent(nil) {
		t.Errorf("nil error must not be expected-absent")
	}
}

// The reparse tags, from winnt.h, that the tests name and the rule does not.
const (
	tagMountPoint  = 0xA0000003 // IO_REPARSE_TAG_MOUNT_POINT, a junction
	tagSymlink     = 0xA000000C // IO_REPARSE_TAG_SYMLINK
	tagLXSymlink   = 0xA000001D // IO_REPARSE_TAG_LX_SYMLINK, a WSL symbolic link
	tagHSM         = 0xC0000004 // IO_REPARSE_TAG_HSM
	tagAppExecLink = 0x8000001B // IO_REPARSE_TAG_APPEXECLINK
	tagProjFS      = 0x9000001C // IO_REPARSE_TAG_PROJFS
	tagCloudOne    = 0x9000101A // IO_REPARSE_TAG_CLOUD_1
)

// TestProviderReparsePoint: of the components Windows reports as reparse points, a provider's --
// a provider's directory, a Cloud Files or WOF-compressed file, or anything with a recall or
// offline attribute -- is told apart from a link by the mode Go derives and the attributes and tag
// Lstat returns. A junction is a directory without os.ModeDir, so it stays a link, and so does a
// WSL symbolic link, which has no directory attribute.
func TestProviderReparsePoint(t *testing.T) {
	for _, tc := range []struct {
		name       string
		mode       os.FileMode
		attributes uint32
		tag        uint32
		want       bool
	}{
		{"ordinary file", 0o666, 0, 0, false},
		{"ordinary directory", os.ModeDir | 0o777, fileAttributeDirectory, 0, false},
		{"symbolic link", os.ModeSymlink | 0o666, 0, tagSymlink, false},
		{"junction", os.ModeIrregular | 0o666, fileAttributeDirectory, tagMountPoint, false},
		{"provider directory", os.ModeIrregular | os.ModeDir | 0o777, fileAttributeDirectory, tagCloudOne, true},
		{"ProjFS directory", os.ModeIrregular | os.ModeDir | 0o777, fileAttributeDirectory, tagProjFS, true},
		{"synced provider file", os.ModeIrregular | 0o666, 0, tagCloudOne, true},
		{"synced file with the unnumbered tag", os.ModeIrregular | 0o666, 0, reparseTagCloud, true},
		{"WOF-compressed file", os.ModeIrregular | 0o666, 0, reparseTagWOF, true},
		{"WSL symbolic link", os.ModeIrregular | 0o666, 0, tagLXSymlink, false},
		{"app execution alias", os.ModeIrregular | 0o666, 0, tagAppExecLink, false},
		{"file whose tag is unknown", os.ModeIrregular | 0o666, 0, 0, false},
		{"dehydrated provider file", os.ModeIrregular | 0o666, fileAttributeRecallOnDataAccess, tagCloudOne, true},
		{"file an HSM moved offline", os.ModeIrregular | 0o666, fileAttributeOffline, tagHSM, true},
		{"directory to be listed on open", os.ModeIrregular | os.ModeDir | 0o777,
			fileAttributeDirectory | fileAttributeRecallOnOpen, tagCloudOne, true},
		{"directory-shaped reparse point moved offline", os.ModeIrregular | 0o666,
			fileAttributeDirectory | fileAttributeOffline, 0, true},
	} {
		if got := providerReparsePoint(tc.mode, tc.attributes, tc.tag); got != tc.want {
			t.Errorf("%s: providerReparsePoint = %v, want %v", tc.name, got, tc.want)
		}
	}
}

// TestListedKind: a listing skips a Cloud Files or WOF-compressed file as the file it holds, and
// keeps the type of a junction, a symbolic link, WSL's included, a provider's directory and any
// other reparse point, which it counts as refused links.
func TestListedKind(t *testing.T) {
	for _, tc := range []struct {
		name       string
		mode       os.FileMode
		attributes uint32
		tag        uint32
		want       os.FileMode
	}{
		{"ordinary file", 0o666, 0, 0, 0},
		{"ordinary directory", os.ModeDir | 0o777, fileAttributeDirectory, 0, os.ModeDir},
		{"symbolic link", os.ModeSymlink | 0o666, 0, tagSymlink, os.ModeSymlink},
		{"junction", os.ModeIrregular | 0o666, fileAttributeDirectory, tagMountPoint, os.ModeIrregular},
		{"synced provider file", os.ModeIrregular | 0o666, 0, tagCloudOne, 0},
		{"WOF-compressed file", os.ModeIrregular | 0o666, 0, reparseTagWOF, 0},
		{"WSL symbolic link", os.ModeIrregular | 0o666, 0, tagLXSymlink, os.ModeIrregular},
		{"WSL symbolic link marked offline", os.ModeIrregular | 0o666, fileAttributeOffline, tagLXSymlink, os.ModeIrregular},
		{"ProjFS file", os.ModeIrregular | 0o666, 0, tagProjFS, os.ModeIrregular},
		{"file whose tag is unknown", os.ModeIrregular | 0o666, 0, 0, os.ModeIrregular},
		{"dehydrated provider file", os.ModeIrregular | 0o666, fileAttributeRecallOnOpen, tagCloudOne, 0},
		{"provider directory", os.ModeIrregular | os.ModeDir | 0o777, fileAttributeDirectory, tagCloudOne,
			os.ModeIrregular | os.ModeDir},
	} {
		if got := listedKind(tc.mode, tc.attributes, tc.tag); got != tc.want {
			t.Errorf("%s: listedKind = %v, want %v", tc.name, got, tc.want)
		}
	}
}
