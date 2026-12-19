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
// open directory, so they describe the same entry. pkg/fsscan reads a link's target and not its
// owner, so the owner is read here. A name that is not a symbolic link fails with EINVAL, as
// fsscan.ReadLinkBeneath fails.
func readOwnedLink(base, relDir, name string) (string, string, error) {
	dir, err := fsscan.OpenBeneath(base, relDir)
	if err != nil {
		return "", "", err
	}
	defer func() { _ = dir.Close() }()
	var stat unix.Stat_t
	if err := unix.Fstatat(int(dir.Fd()), name, &stat, unix.AT_SYMLINK_NOFOLLOW); err != nil {
		return "", "", &os.PathError{Op: "fstatat", Path: name, Err: err}
	}
	if stat.Mode&unix.S_IFMT != unix.S_IFLNK {
		return "", "", &os.PathError{Op: "readlinkat", Path: name, Err: syscall.EINVAL}
	}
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
	return string(buf[:size]), strconv.FormatUint(uint64(stat.Uid), 10), nil
}
