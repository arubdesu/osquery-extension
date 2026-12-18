//go:build windows

package ruby_packages

import (
	"os"
	"syscall"
)

// entryKind is the type of a listed entry, read with its Windows file attributes through
// listedKind, so a regular file stored as a reparse point is not counted as a link. The
// information comes from the directory listing, as fsscan's entryStat reads it. An entry that
// cannot be read has its listed type.
func entryKind(entry os.DirEntry) os.FileMode {
	info, err := entry.Info()
	if err != nil {
		return entry.Type()
	}
	var attributes uint32
	if data, ok := info.Sys().(*syscall.Win32FileAttributeData); ok {
		attributes = data.FileAttributes
	}
	return listedKind(info.Mode(), attributes)
}
