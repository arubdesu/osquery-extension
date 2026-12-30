//go:build unix

package nix_packages

import (
	"os"
	"strconv"
	"syscall"

	"golang.org/x/sys/unix"

	"github.com/macadmins/osquery-extension/pkg/fsscan"
)

// readOwnedLink reads the target of the symbolic link name in relDir, which is relative to base,
// and the uid that owns the link. relDir is opened by fsscan.OpenBeneath, with a symbolic link
// refused at every component, and the link's owner and target are both read relative to that
// open directory. An open directory does not stop its entries being replaced, so the link is
// stat'ed before and after its target is read, and a link whose device, inode, owner, size or
// change time differs between the two, or whose size is not the target's length, is refused with
// EAGAIN rather than given the other link's owner. pkg/fsscan reads a link's target and not its
// owner, so the owner is read here. A name that is not a symbolic link fails with EINVAL, as
// fsscan.ReadLinkBeneath fails.
func readOwnedLink(base, relDir, name string) (string, string, error) {
	dir, err := fsscan.OpenBeneath(base, relDir)
	if err != nil {
		return "", "", err
	}
	defer func() { _ = dir.Close() }()
	var before, after unix.Stat_t
	if err := unix.Fstatat(int(dir.Fd()), name, &before, unix.AT_SYMLINK_NOFOLLOW); err != nil {
		return "", "", &os.PathError{Op: "fstatat", Path: name, Err: err}
	}
	if before.Mode&unix.S_IFMT != unix.S_IFLNK {
		return "", "", &os.PathError{Op: "readlinkat", Path: name, Err: syscall.EINVAL}
	}
	linkStatHook()
	// A target longer than the buffer is an error rather than truncated, because a truncated
	// target names a different file.
	buf := make([]byte, 4096)
	size, err := unix.Readlinkat(int(dir.Fd()), name, buf)
	if err != nil {
		return "", "", &os.PathError{Op: "readlinkat", Path: name, Err: err}
	}
	if size >= len(buf) {
		return "", "", &os.PathError{Op: "readlinkat", Path: name, Err: syscall.ENAMETOOLONG}
	}
	if err := unix.Fstatat(int(dir.Fd()), name, &after, unix.AT_SYMLINK_NOFOLLOW); err != nil {
		return "", "", &os.PathError{Op: "fstatat", Path: name, Err: err}
	}
	if before.Dev != after.Dev || before.Ino != after.Ino || before.Uid != after.Uid ||
		before.Size != after.Size || before.Ctim != after.Ctim || int64(size) != after.Size {
		return "", "", &os.PathError{Op: "readlinkat", Path: name, Err: syscall.EAGAIN}
	}
	return string(buf[:size]), strconv.FormatUint(uint64(before.Uid), 10), nil
}
