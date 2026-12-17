//go:build !windows

package conda_packages

import (
	"errors"
	"os"
	"syscall"

	"github.com/macadmins/osquery-extension/pkg/fsscan"
)

// openRootDir opens root, a directory, as fsscan opens the base of a path it reads beneath: with
// O_NOFOLLOW, so a symbolic link swapped in for root is refused rather than followed, and with
// O_DIRECTORY, so a file, a FIFO included, is refused rather than opened, which for a FIFO would
// block until a writer opens it. O_NONBLOCK keeps the open from blocking on anything else. macOS
// reports ENOTDIR for a symbolic link opened with O_DIRECTORY and O_NOFOLLOW, which is reported
// as the ELOOP a refused link gets elsewhere, and a file that is not a directory is reported as
// not regular.
func openRootDir(root string) (*os.File, error) {
	fd, err := syscall.Open(root,
		syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK|syscall.O_CLOEXEC, 0)
	if err == nil {
		return os.NewFile(uintptr(fd), root), nil
	}
	if errors.Is(err, syscall.ENOTDIR) {
		err = fsscan.ErrNotRegular
		if info, statErr := os.Lstat(root); statErr == nil && info.Mode()&os.ModeSymlink != 0 {
			err = syscall.ELOOP
		}
	}
	return nil, &os.PathError{Op: "open", Path: root, Err: err}
}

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
