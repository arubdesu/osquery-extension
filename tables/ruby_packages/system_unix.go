//go:build unix

package ruby_packages

import (
	"path/filepath"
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
//
// A variable so tests can give a directory another owner than the account running them.
var dirOwner = func(path string) (owner string, ok bool, err error) {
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

// groupInstalls reports whether every directory from root down to dir, both absolute, can be
// written by root's group and not by every account, so only its owner, that group's members and
// root can have put a file in dir. Each is opened with a symbolic link in any component refused.
func groupInstalls(root, dir string) bool {
	const groupWrite, otherWrite = 0o020, 0o002
	below, err := filepath.Rel(root, dir)
	if err != nil {
		return false
	}
	var group uint32
	path := root
	for index, component := range append([]string{""}, strings.Split(below, "/")...) {
		path = filepath.Join(path, component)
		opened, err := fsscan.OpenBeneath(systemBase, strings.TrimPrefix(path, systemBase))
		if err != nil {
			return false
		}
		info, err := opened.Stat()
		_ = opened.Close()
		if err != nil || !info.IsDir() {
			return false
		}
		stat, ok := info.Sys().(*syscall.Stat_t)
		if !ok || stat.Mode&groupWrite == 0 || stat.Mode&otherWrite != 0 || index > 0 && stat.Gid != group {
			return false
		}
		group = stat.Gid
	}
	return true
}
