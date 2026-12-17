//go:build darwin || linux

package home_toolchain_binaries

import (
	"os"
	"strconv"
	"syscall"
	"time"
)

// fileID identifies a file's content for the inspection cache: the device and inode, the size,
// and the modification and status change times as the filesystem reports them, in seconds and
// nanoseconds.
type fileID struct {
	device, inode, size int64
	modified, changed   syscall.Timespec
}

// fileIdentity reads a file's identity from what fstat reported for its descriptor.
func fileIdentity(info os.FileInfo) (fileID, bool) {
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return fileID{}, false
	}
	modified, changed := statTimes(stat)
	return fileID{device: int64(stat.Dev), inode: int64(stat.Ino), size: stat.Size,
		modified: modified, changed: changed}, true
}

// fileOwner is the owner's uid in decimal that fstat reported for a file's descriptor, as
// fsscan.ListedEntry.Owner gives it.
func fileOwner(info os.FileInfo) (string, bool) {
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return "", false
	}
	return strconv.FormatUint(uint64(stat.Uid), 10), true
}

// settledBefore reports whether both of the file's times are more than settleWindow before
// start. A write after start sets the status change time to the time of the write, which then
// differs from the identity's, so a settled identity cannot match a file rewritten later, even
// with the same size and within one tick of the filesystem's clock.
func (id fileID) settledBefore(start time.Time) bool {
	limit := start.Add(-settleWindow)
	return time.Unix(id.modified.Unix()).Before(limit) && time.Unix(id.changed.Unix()).Before(limit)
}
