//go:build !windows

package conda_packages

import (
	"os"
	"strconv"
	"syscall"

	"github.com/macadmins/osquery-extension/pkg/fsscan"
)

// descriptorRefusal returns why an open file must not be read for owner, or nil, with the
// refusals seams.ReadOpts asks fsscan.ReadProjectFile to make, from the open file and the
// information its fstat gave, so no second lookup by name can answer about another file: a file
// with more than one link, as a hard link to another account's file passes every path check, a
// file owned by an account other than owner or root, and a file on a userspace filesystem, whose
// read a userspace process serves. owner "" skips the owner check, as fsscan does.
func descriptorRefusal(file *os.File, info os.FileInfo, owner string) error {
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return fsscan.ErrNotRegular
	}
	// Nlink is a uint16 on Darwin and a uint64 on Linux.
	if uint64(stat.Nlink) > 1 {
		return fsscan.ErrHardLink
	}
	if owner != "" && stat.Uid != 0 && strconv.FormatUint(uint64(stat.Uid), 10) != owner {
		return fsscan.ErrOwnerMismatch
	}
	return userspaceFilesystem(file)
}
