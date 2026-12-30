//go:build darwin

package fsscan

import (
	"fmt"
	"os"
	"regexp"

	"golang.org/x/sys/unix"
)

// mntExtFSKit is MNT_EXT_FSKIT in <sys/mount.h>, which x/sys does not have: the filesystem is an
// FSKit extension, a process of its own. macOS sets it from 14.0 on.
const mntExtFSKit = 0x2

// onFSKitService reports whether a filesystem is an FSKit extension's whose content is not a disk,
// such as the one Xcode mounts for a connected device. macOS marks it MNT_LOCAL all the same. Its own
// extensions for FAT and exFAT disks have the flag too, and are mounted from a disk, which the mount
// table names as /dev/disk4s1 or msdos://disk4s1/NAME.
func onFSKitService(stat *unix.Statfs_t) bool {
	return stat.Flags&unix.MNT_LOCAL != 0 && stat.Flags_ext&mntExtFSKit != 0 &&
		!fromDisk.MatchString(unix.ByteSliceToString(stat.Mntfromname[:]))
}

var fromDisk = regexp.MustCompile(`^(?:/dev/|[a-z0-9]+://)disk[0-9]`)

// fileOnUserspaceFilesystem reports why the open file must not be read, or nil. It is decided from
// the descriptor, as on Linux. A failed fstatfs is not evidence of anything, and a filesystem that
// is not marked local is onNetworkFilesystem's.
func fileOnUserspaceFilesystem(file *os.File) error {
	var stat unix.Statfs_t
	if err := unix.Fstatfs(int(file.Fd()), &stat); err != nil {
		return nil
	}
	if onFSKitService(&stat) {
		return fmt.Errorf("%w: FSKit", ErrUserspaceFilesystem)
	}
	return nil
}
