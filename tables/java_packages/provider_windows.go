package java_packages

import (
	"io/fs"
	"syscall"
)

// providerFile reports whether an entry Go gives os.ModeIrregular is a file a storage provider
// placed, such as a WOF-compressed or Cloud Files file, rather than a junction. Go gives
// os.ModeIrregular to every reparse point other than a symbolic link, a socket or a deduplicated
// file, and a junction always has the directory attribute.
func providerFile(entry fs.DirEntry) bool {
	info, err := entry.Info()
	if err != nil {
		return false
	}
	data, ok := info.Sys().(*syscall.Win32FileAttributeData)
	return ok && data.FileAttributes&syscall.FILE_ATTRIBUTE_DIRECTORY == 0
}
