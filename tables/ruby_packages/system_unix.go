//go:build unix

package ruby_packages

import (
	"errors"
	"io/fs"
	"os"
	"strconv"
	"syscall"
)

// dirOwner returns the uid of a system directory's owner, the owner its gem files must have
// besides root, when it is a directory and not a symbolic link. err is set when it could not be
// inspected for another reason than its absence, or a file on its path, such as a parent the
// querying account cannot search.
func dirOwner(path string) (owner string, ok bool, err error) {
	info, err := os.Lstat(path)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) || errors.Is(err, syscall.ENOTDIR) {
			return "", false, nil
		}
		return "", false, err
	}
	if !info.IsDir() {
		return "", false, nil
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return "", false, nil
	}
	return strconv.FormatUint(uint64(stat.Uid), 10), true, nil
}
