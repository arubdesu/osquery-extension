package fsscan

import (
	"errors"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"
)

// mount is one entry of the kernel's mount table: where it is mounted, and the error a probe of a
// directory on it gives, or nil for storage that is opened. An autofs trigger is left out of the
// table. What it mounts is an entry of its own at the same mount point, and until then opening the
// directory is what tells where it is stored.
type mount struct {
	point   string
	refused error
}

// mountTable returns the kernel's mount table, or nil when it cannot be read. Tests substitute it,
// because a test cannot mount a filesystem.
var mountTable = (&mountCache{read: systemMounts}).table

// mountCacheAge is how long one read of the mount table is used. A query asks about each project
// and some folders in it, and on a Linux host with hundreds of container mounts one read takes
// milliseconds. A mount made since the last read is left for the probe, which decides it.
const mountCacheAge = time.Second

// mountCache is the mount table as last read. Queries can run at the same time, so it is locked.
type mountCache struct {
	read   func() []mount
	mutex  sync.Mutex
	mounts []mount
	readAt time.Time
}

// table returns the mount table, read again when the last read is older than mountCacheAge.
func (cache *mountCache) table() []mount {
	cache.mutex.Lock()
	defer cache.mutex.Unlock()
	if cache.readAt.IsZero() || time.Since(cache.readAt) >= mountCacheAge {
		cache.mounts = cache.read()
		cache.readAt = time.Now()
	}
	return cache.mounts
}

// refusedByMount reports why rel, a directory relative to home, is not opened, or nil when the
// mount table does not decide it. Opening a directory on a mount whose server is gone blocks until
// the server returns, and nothing can interrupt it, while the kernel answers this from memory.
//
// Only a mount inside the home is refused, and only one stored unlike the home. A home that is on a
// network or userspace filesystem itself is where its user works, so what is stored the same way
// in it is left for the probe. The table is compared by path, exactly, so a path that spells the
// mount point in another case, or that reaches it through a link above the home, is left for the
// probe too.
//
// Whether a directory below the mount exists is not known, so a missing one is refused as well.
func refusedByMount(home, rel string) error {
	mounts := mountTable()
	above, at := mountAt(mounts, filepath.Clean(home)), mountAt(mounts, filepath.Join(home, rel))
	if at.point == above.point || errors.Is(at.refused, above.refused) {
		return nil
	}
	return at.refused
}

// mountAt returns the mount path is on: the one with the deepest mount point at or above it, or
// the zero mount when there is none. Several can share that mount point, and the table's order does
// not always say which is on top, so unless all of them are refused alike, none is.
func mountAt(mounts []mount, path string) mount {
	var found mount
	for _, entry := range mounts {
		below := strings.TrimSuffix(entry.point, string(filepath.Separator)) + string(filepath.Separator)
		if path != entry.point && !strings.HasPrefix(path, below) {
			continue
		}
		switch {
		case len(entry.point) > len(found.point):
			found = entry
		case len(entry.point) == len(found.point) && !errors.Is(entry.refused, found.refused):
			found.refused = nil
		}
	}
	return found
}

// autofsType is the name of the automounter's filesystem in both platforms' tables.
const autofsType = "autofs"

// parseMountInfo reads Linux's /proc/self/mountinfo, described in proc_pid_mountinfo(5). Fields are
// separated by one space. The fifth is the mount point, in which the kernel writes a space, tab,
// newline and backslash as three-digit octal escapes and every other byte as it is, so other white
// space, such as a no-break space, is part of the name. Any number of optional fields follow the
// sixth, up to a field that is a hyphen, and the filesystem type is the field after it. A line in
// another form is left out.
func parseMountInfo(data []byte) []mount {
	var mounts []mount
	for line := range strings.Lines(string(data)) {
		fields := strings.Split(strings.TrimSuffix(line, "\n"), " ")
		for index := 6; index+1 < len(fields); index++ {
			if fields[index] != "-" {
				continue
			}
			if fields[index+1] != autofsType {
				mounts = append(mounts, mount{point: unescapeMountPoint(fields[4]),
					refused: refusedType(fields[index+1])})
			}
			break
		}
	}
	return mounts
}

// refusedType is the error a probe gives for a directory on a Linux filesystem type, by the name
// the mount table has for it: the network filesystems networkFilesystemMagic names, and FUSE,
// which virtiofs is built on. A directory on any other type is left for the probe.
func refusedType(name string) error {
	switch name {
	case "nfs", "nfs4", "cifs", "smb3", "smbfs", "ceph", "afs":
		return ErrNetworkFilesystem
	case "fuse", "fuseblk", "virtiofs":
		return ErrUserspaceFilesystem
	}
	if strings.HasPrefix(name, "fuse.") || strings.HasPrefix(name, "fuseblk.") {
		return ErrUserspaceFilesystem
	}
	return nil
}

// unescapeMountPoint replaces each backslash and three octal digits with the byte they give.
func unescapeMountPoint(field string) string {
	if !strings.Contains(field, `\`) {
		return field
	}
	var point strings.Builder
	for index := 0; index < len(field); index++ {
		if field[index] == '\\' && index+3 < len(field) {
			if value, err := strconv.ParseUint(field[index+1:index+4], 8, 8); err == nil {
				point.WriteByte(byte(value))
				index += 3
				continue
			}
		}
		point.WriteByte(field[index])
	}
	return point.String()
}
