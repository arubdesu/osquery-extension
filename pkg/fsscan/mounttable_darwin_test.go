//go:build darwin

package fsscan

import (
	"errors"
	"testing"

	"golang.org/x/sys/unix"
)

// TestMountsFromStats: a mount without MNT_LOCAL is refused, and an autofs trigger, which has no
// MNT_LOCAL whatever it mounts, is left out.
func TestMountsFromStats(t *testing.T) {
	stat := func(kind, point string, flags uint32) unix.Statfs_t {
		var entry unix.Statfs_t
		copy(entry.Fstypename[:], kind)
		copy(entry.Mntonname[:], point)
		entry.Flags = flags
		return entry
	}
	mounts := mountsFromStats([]unix.Statfs_t{stat("apfs", "/", unix.MNT_LOCAL),
		stat("autofs", "/Users/alice/nas", 0), stat("nfs", "/Users/alice/nas", 0),
		stat("autofs", "/Users/alice/waiting", 0), stat("smbfs", "/Users/alice/team share", 0)})
	want := []mount{{"/", nil}, {"/Users/alice/nas", ErrNetworkFilesystem}, {"/Users/alice/team share", ErrNetworkFilesystem}}
	if len(mounts) != len(want) {
		t.Fatalf("mounts = %+v, want %+v", mounts, want)
	}
	for index, entry := range want {
		if mounts[index].point != entry.point || !errors.Is(mounts[index].refused, entry.refused) {
			t.Errorf("mount %d = %+v, want %+v", index, mounts[index], entry)
		}
	}
}
