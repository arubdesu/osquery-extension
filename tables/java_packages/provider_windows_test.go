package java_packages

import (
	"io/fs"
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"
)

// listedInfo is the os.FileInfo of an irregular listing entry, with the attributes Sys returns
// and the ReparseTag field listedReparseTag reads.
type listedInfo struct {
	ReparseTag uint32
	attributes uint32
}

func (info *listedInfo) Name() string       { return "m-1.jar" }
func (info *listedInfo) Size() int64        { return 0 }
func (info *listedInfo) Mode() fs.FileMode  { return fs.ModeIrregular }
func (info *listedInfo) ModTime() time.Time { return time.Time{} }
func (info *listedInfo) IsDir() bool        { return false }
func (info *listedInfo) Sys() any {
	return &syscall.Win32FileAttributeData{FileAttributes: info.attributes}
}

// listedEntry is an irregular directory entry whose Info is info.
type listedEntry struct{ info *listedInfo }

func (entry listedEntry) Name() string               { return entry.info.Name() }
func (entry listedEntry) IsDir() bool                { return false }
func (entry listedEntry) Type() fs.FileMode          { return fs.ModeIrregular }
func (entry listedEntry) Info() (fs.FileInfo, error) { return entry.info, nil }

// TestProviderFileReadsTheListedTag: a WSL symbolic link, a reparse point without the directory
// attribute, is not a file a storage provider placed, and a WOF-compressed or Cloud Files file is.
func TestProviderFileReadsTheListedTag(t *testing.T) {
	for _, testCase := range []struct {
		name string
		tag  uint32
		want bool
	}{
		{"WSL symbolic link", 0xA000001D, false},
		{"WOF-compressed file", 0x80000017, true},
		{"Cloud Files file", 0x9000101A, true},
	} {
		entry := listedEntry{&listedInfo{ReparseTag: testCase.tag,
			attributes: syscall.FILE_ATTRIBUTE_REPARSE_POINT}}
		if got := providerFile(entry); got != testCase.want {
			t.Errorf("%s: providerFile = %v, want %v", testCase.name, got, testCase.want)
		}
	}
}

// TestListedReparseTagReadsTheListing: an entry os.File's ReadDir returns has the ReparseTag
// field listedReparseTag reads, so a Go release without it fails here rather than counting every
// provider's file with the links.
func TestListedReparseTagReadsTheListing(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "m-1.jar"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	entries, err := os.ReadDir(dir)
	if err != nil || len(entries) != 1 {
		t.Fatalf("ReadDir = %d entries, %v", len(entries), err)
	}
	info, err := entries[0].Info()
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := listedReparseTag(info); !ok {
		t.Errorf("listedReparseTag(%T) found no ReparseTag field", info)
	}
}
