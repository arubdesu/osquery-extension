//go:build !windows

package conda_packages

import (
	"strconv"
	"syscall"

	"github.com/macadmins/osquery-extension/pkg/fsscan"
)

// systemOwner returns the account a system location's files must belong to, and whether the
// location is there: the owner of its directory, opened with symbolic links refused, as root or
// the account that installed it owns it. Only root can create a directory at these locations, or
// an administrator through Homebrew, whose prefix one account owns. A file in it owned by another
// account is refused as a home's would be, and root's files are read whatever the owner.
func systemOwner(root, rel string) (string, bool) {
	dir, err := fsscan.OpenBeneath(root, rel)
	if err != nil {
		return "", false
	}
	defer func() { _ = dir.Close() }()
	info, err := dir.Stat()
	if err != nil || !info.IsDir() {
		return "", false
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return "", false
	}
	return strconv.FormatUint(uint64(stat.Uid), 10), true
}
