//go:build !windows

package conda_packages

import (
	"errors"
	"strconv"
	"syscall"

	"github.com/macadmins/osquery-extension/pkg/fsscan"
)

// errNoOwner is a stat that reports no owner, which a Unix filesystem always reports.
var errNoOwner = errors.New("conda_packages: the location's owner is not reported")

// systemOwner returns the account a system location's files must belong to, and whether the
// location is there: the owner of its directory, opened with symbolic links refused, as root or
// the account that installed it owns it. Only root can create a directory at these locations, or
// an administrator through Homebrew, whose prefix one account owns. A file in it owned by another
// account is refused as a home's would be, and root's files are read whatever the owner.
//
// An absent location, or one that is not a directory, is not there, and is silent. A failure to
// open or stat one that is there is returned, so it is reported rather than taken for absence.
func systemOwner(root, rel string) (owner string, present bool, err error) {
	dir, err := fsscan.OpenBeneath(root, rel)
	if absent(err) {
		return "", false, nil
	}
	if err != nil {
		return "", false, err
	}
	defer func() { _ = dir.Close() }()
	info, err := dir.Stat()
	if err != nil {
		return "", false, err
	}
	if !info.IsDir() {
		return "", false, nil
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return "", false, errNoOwner
	}
	return strconv.FormatUint(uint64(stat.Uid), 10), true, nil
}
