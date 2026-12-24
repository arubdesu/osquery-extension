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

// The permission bits the group rule looks at.
const groupWrite, otherWrite = 0o020, 0o002

// groupInstalls returns root's group when every directory from root down to dir, both absolute,
// belongs to it and can be written by it and not by every account, so only its owner, that group's
// members and root can have put a file in dir. Each is opened with a symbolic link in any component
// refused.
func groupInstalls(root, dir string) (group uint32, ok bool) {
	below, err := filepath.Rel(root, dir)
	if err != nil {
		return 0, false
	}
	path := root
	for index, component := range append([]string{""}, strings.Split(below, "/")...) {
		path = filepath.Join(path, component)
		opened, err := fsscan.OpenBeneath(systemBase, strings.TrimPrefix(path, systemBase))
		if err != nil {
			return 0, false
		}
		info, err := opened.Stat()
		_ = opened.Close()
		if err != nil || !info.IsDir() {
			return 0, false
		}
		stat, ok := info.Sys().(*syscall.Stat_t)
		if !ok || stat.Mode&groupWrite == 0 || stat.Mode&otherWrite != 0 || index > 0 && stat.Gid != group {
			return 0, false
		}
		group = stat.Gid
	}
	return group, true
}

// groupFileOwner returns the uid of the owner of the file at path, absolute, when the file is one a
// member of group installed (groupInstalled). The file is opened with a symbolic link in any
// component refused, and is not read.
func groupFileOwner(path string, group uint32) (owner string, ok bool) {
	opened, err := fsscan.OpenBeneath(systemBase, strings.TrimPrefix(path, systemBase))
	if err != nil {
		return "", false
	}
	defer func() { _ = opened.Close() }()
	info, err := opened.Stat()
	if err != nil {
		return "", false
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok || !groupInstalled(uint32(stat.Mode), stat.Gid, group) {
		return "", false
	}
	return strconv.FormatUint(uint64(stat.Uid), 10), true
}

// groupInstalled reports whether a file with this mode and group in a directory of group's is as a
// member's install leaves it: of the directory's group, which a new file takes from a directory with
// the setgid bit on Linux and from any directory on macOS, and not writable by every account.
func groupInstalled(mode, fileGroup, group uint32) bool {
	return fileGroup == group && mode&otherWrite == 0
}
