//go:build darwin

package fsscan

import (
	"testing"

	"golang.org/x/sys/unix"
)

// TestMountsFromStats: a mount without MNT_LOCAL is refused, an FSKit one is refused as a userspace
// filesystem although it has MNT_LOCAL unless it is a disk, and an autofs trigger is marked as an automount.
func TestMountsFromStats(t *testing.T) {
	stat := func(kind, point string, flags, extended uint32) unix.Statfs_t {
		var entry unix.Statfs_t
		copy(entry.Fstypename[:], kind)
		copy(entry.Mntonname[:], point)
		entry.Flags, entry.Flags_ext = flags, extended
		return entry
	}
	disk := stat("exfat", "/Users/alice/stick", unix.MNT_LOCAL, mntExtFSKit)
	copy(disk.Mntfromname[:], "/dev/disk4s1")
	named := stat("msdos", "/Users/alice/card", unix.MNT_LOCAL, mntExtFSKit)
	copy(named.Mntfromname[:], "msdos://disk5s1/CARD")
	mounts := mountsFromStats([]unix.Statfs_t{stat("apfs", "/", unix.MNT_LOCAL, unix.MNT_EXT_ROOT_DATA_VOL),
		stat("autofs", "/Users/alice/nas", 0, 0), stat("nfs", "/Users/alice/nas", 0, 0),
		stat("smbfs", "/Users/alice/team share", 0, 0),
		disk, named, stat("devicefs", "/Users/alice/Library/Developer/CoreDevice/DeviceFS", unix.MNT_LOCAL, mntExtFSKit)})
	want := []mount{{point: "/"}, {point: "/Users/alice/nas", automount: true},
		{point: "/Users/alice/nas", refused: ErrNetworkFilesystem},
		{point: "/Users/alice/team share", refused: ErrNetworkFilesystem},
		{point: "/Users/alice/stick"}, {point: "/Users/alice/card"},
		{point: "/Users/alice/Library/Developer/CoreDevice/DeviceFS", refused: ErrUserspaceFilesystem}}
	if len(mounts) != len(want) {
		t.Fatalf("mounts = %+v, want %+v", mounts, want)
	}
	for index, entry := range want {
		if mounts[index] != entry {
			t.Errorf("mount %d = %+v, want %+v", index, mounts[index], entry)
		}
	}
}
