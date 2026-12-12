//go:build darwin || linux

package home_toolchain_binaries

import (
	"os"
	"syscall"
)

// fileID identifies a file's content for the inspection cache: the device and inode, the size,
// and the modification and status change times in nanoseconds.
type fileID struct {
	device, inode, size, modified, changed int64
}

// fileIdentity reads a file's identity from what fstat reported for its descriptor.
func fileIdentity(info os.FileInfo) (fileID, bool) {
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return fileID{}, false
	}
	return fileID{
		device:   int64(stat.Dev),
		inode:    int64(stat.Ino),
		size:     stat.Size,
		modified: info.ModTime().UnixNano(),
		changed:  changeTime(stat),
	}, true
}
