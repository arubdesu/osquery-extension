//go:build !windows

package conda_packages

import (
	"os"
	"syscall"
)

// identityKey is the device and inode a directory's information states, which the filesystem
// gives each directory once, so identities finds a directory read before in one map lookup. The
// open directory is not needed here. ok is false when the information has no stat_t, and
// identities then compares with os.SameFile.
func identityKey(_ *os.File, info os.FileInfo) (key [3]uint64, ok bool) {
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return key, false
	}
	// Dev is an int32 on Darwin and a uint64 on Linux.
	return [3]uint64{uint64(stat.Dev), uint64(stat.Ino), 0}, true
}
