//go:build unix

package ruby_packages

import (
	"os"
	"strconv"
	"syscall"
)

// dirOwner returns the uid of a system directory's owner, the owner its gem files must have
// besides root, when it is a directory and not a symbolic link.
func dirOwner(path string) (string, bool) {
	info, err := os.Lstat(path)
	if err != nil || !info.IsDir() {
		return "", false
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return "", false
	}
	return strconv.FormatUint(uint64(stat.Uid), 10), true
}
