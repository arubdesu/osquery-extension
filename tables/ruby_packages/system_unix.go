//go:build unix

package ruby_packages

import (
	"strconv"
	"strings"
	"syscall"

	"github.com/macadmins/osquery-extension/pkg/fsscan"
)

// systemBase is the directory a system gem directory's path is opened from, one component at a
// time with symbolic links refused, so a link in any folder above the fixed path is refused as
// one below it is.
const systemBase = "/"

// dirOwner returns the uid of a system directory's owner, the owner its gem files must have
// besides root, when it is a directory. It is opened from systemBase with a symbolic link in any
// component refused, so the owner is that of the directory opened. err is set when it could not
// be inspected for another reason than its absence or a file on its path: a symbolic link on the
// path, or a parent the querying account cannot search.
func dirOwner(path string) (owner string, ok bool, err error) {
	dir, err := fsscan.OpenBeneath(systemBase, strings.TrimPrefix(path, systemBase))
	if err != nil {
		if fsscan.ClassifyError(err) == fsscan.ClassAbsent || fsscan.IsNotDirectory(err) {
			return "", false, nil
		}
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
		return "", false, nil
	}
	return strconv.FormatUint(uint64(stat.Uid), 10), true, nil
}
