package java_packages

import (
	"io/fs"
	"reflect"
	"syscall"
)

// providerFile reports whether an entry Go gives os.ModeIrregular is a file a storage provider
// placed, a WOF-compressed or Cloud Files file, from the attributes and reparse tag the directory
// listing gave it. Go gives os.ModeIrregular to every reparse point other than a symbolic link, a
// socket or a deduplicated file (os/types_windows.go at go1.27.3), a junction and a WSL symbolic
// link included, and a WSL symbolic link has no directory attribute, so the tag decides.
func providerFile(entry fs.DirEntry) bool {
	info, err := entry.Info()
	if err != nil {
		return false
	}
	data, ok := info.Sys().(*syscall.Win32FileAttributeData)
	if !ok {
		return false
	}
	tag, ok := listedReparseTag(info)
	return ok && providerEntry(data.FileAttributes, tag)
}

// listedReparseTag is the reparse tag of info, which a directory listing returned. os.File's
// ReadDir on Windows keeps the tag each entry's listing record gives in the ReparseTag field of
// the os.FileInfo it returns (os/dir_windows.go and os/types_windows.go at go1.27.3), which Sys
// leaves out and no exported method returns. When info has no such field, ok is false, and the
// entry is counted with the links.
func listedReparseTag(info fs.FileInfo) (tag uint32, ok bool) {
	value := reflect.ValueOf(info)
	if value.Kind() != reflect.Pointer || value.IsNil() || value.Elem().Kind() != reflect.Struct {
		return 0, false
	}
	field := value.Elem().FieldByName("ReparseTag")
	if !field.IsValid() || field.Kind() != reflect.Uint32 {
		return 0, false
	}
	return uint32(field.Uint()), true
}
