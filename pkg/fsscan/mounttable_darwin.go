//go:build darwin

package fsscan

import "golang.org/x/sys/unix"

// systemMounts lists the mounted filesystems from what the kernel already has. MNT_NOWAIT asks no
// filesystem for its current state, so a mount whose server is gone does not block it. A list that
// fills its buffer can be cut short, and the mount it lacks could be the one a directory is on, so
// it is not used.
func systemMounts() []mount {
	count, err := unix.Getfsstat(nil, unix.MNT_NOWAIT)
	if err != nil || count <= 0 {
		return nil
	}
	// Room for a filesystem mounted between the two calls.
	stats := make([]unix.Statfs_t, count+16)
	if count, err = unix.Getfsstat(stats, unix.MNT_NOWAIT); err != nil || count >= len(stats) {
		return nil
	}
	return mountsFromStats(stats[:count])
}

// mountsFromStats turns getfsstat's entries into the mount table. A mount that is not marked
// MNT_LOCAL, and an FSKit one that is not a disk, is refused by the rules onNetworkFilesystem and
// fileOnUserspaceFilesystem apply to an open directory.
func mountsFromStats(stats []unix.Statfs_t) []mount {
	mounts := make([]mount, 0, len(stats))
	for index := range stats {
		entry := mount{point: unix.ByteSliceToString(stats[index].Mntonname[:])}
		switch {
		case unix.ByteSliceToString(stats[index].Fstypename[:]) == autofsType:
			entry.automount = true
		case stats[index].Flags&unix.MNT_LOCAL == 0:
			entry.refused = ErrNetworkFilesystem
		case onFSKitService(&stats[index]):
			entry.refused = ErrUserspaceFilesystem
		}
		mounts = append(mounts, entry)
	}
	return mounts
}
