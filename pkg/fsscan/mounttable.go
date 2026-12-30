package fsscan

import (
	"errors"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/text/cases"
	"golang.org/x/text/unicode/norm"
)

// mount is one entry of the kernel's mount table: where it is mounted, and the error a probe of a
// directory on it gives, or nil for storage that is opened. automount marks an autofs trigger. What
// it mounts is an entry of its own, at the same mount point or below it.
type mount struct {
	point     string
	refused   error
	automount bool
	// id and parent are Linux's numbers for the mount and the one it is mounted on, or 0.
	id, parent int
	// key is point as mountKey spells it on this system, kept with the cached table.
	key string
}

// errNotMounted means a directory is on an automount with nothing mounted on it. Opening it would
// make the system mount it, which can wait for a server, so what it is stored on is not known.
var errNotMounted = errors.New("fsscan: directory is on an automount that is not mounted")

// mountTable returns the kernel's mount table, or nil when it cannot be read. Tests substitute it,
// because a test cannot mount a filesystem.
var mountTable = (&mountCache{read: systemMounts}).table

// mountCacheAge is how long one read of the mount table is used. A query asks about each project
// and some folders in it, and on a Linux host with hundreds of container mounts one read takes
// milliseconds. A mount made since the last read is left for the probe, which decides it, and what an
// automount mounted since then is reported as not mounted.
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
		for index := range cache.mounts {
			cache.mounts[index].key = mountKey(runtime.GOOS, cache.mounts[index].point)
		}
		cache.readAt = time.Now()
	}
	return cache.mounts
}

// refusedByMount reports why rel, a directory relative to home, is not opened, or nil when the
// mount table does not decide it. Opening a directory on a mount whose server is gone blocks until
// the server returns, and nothing can interrupt it, while the kernel answers this from memory.
// Opening an automount with nothing mounted on it makes the system mount it first.
//
// Only a mount inside the home is refused, and only one stored unlike the home. A home that is on a
// network or userspace filesystem itself is where its user works, so what is stored the same way
// in it is left for the probe. The table is compared by path, as mountKey spells it, so a path that
// reaches the mount through a link above the home is left for the probe too.
//
// Whether a directory below the mount exists is not known, so a missing one is refused as well.
func refusedByMount(home, rel string) error {
	return refusedByMountFor(runtime.GOOS, mountTable(), home, rel)
}

// refusedByMountFor takes the OS as a parameter so every host tests each system's spellings. On a
// folder with several mounts each one has to be let through, because the table's order does not
// always say which is on top.
func refusedByMountFor(goos string, mounts []mount, home, rel string) error {
	homePoint, above := mountsAt(goos, mounts, cleanFor(goos, home))
	point, at := mountsAt(goos, mounts, cleanFor(goos, home+separatorFor(goos)+rel))
	if slices.ContainsFunc(at, func(entry mount) bool { return errors.Is(entry.refused, errNotMounted) }) {
		return errNotMounted
	}
	if point == homePoint {
		return nil
	}
	for _, entry := range at {
		if entry.refused != nil && !slices.ContainsFunc(above, func(home mount) bool {
			return errors.Is(entry.refused, home.refused)
		}) {
			return entry.refused
		}
	}
	return nil
}

// refusedFileMount is refusedByMount for rel, a file below the project at projectRel, both relative
// to home, when something is mounted on the file itself or on a folder between the two. A mount on the
// project or above it is for the probe of the project.
func refusedFileMount(home, projectRel, rel string) error {
	mounts := mountTable()
	point, at := mountsAt(runtime.GOOS, mounts, filepath.Join(home, rel))
	// A project can be a folder an automounter made, with other names in it not mounted.
	if slices.ContainsFunc(at, func(entry mount) bool { return errors.Is(entry.refused, errNotMounted) }) {
		return errNotMounted
	}
	if len(point) <= len(mountKey(runtime.GOOS, filepath.Join(home, projectRel))) {
		return nil
	}
	return refusedByMountFor(runtime.GOOS, mounts, home, rel)
}

// homeNotMounted reports whether home is on an automount with nothing mounted on it, so looking at
// the home would make the system mount it.
func homeNotMounted(home string) bool {
	_, at := mountsAt(runtime.GOOS, mountTable(), cleanFor(runtime.GOOS, home))
	return slices.ContainsFunc(at, func(entry mount) bool { return errors.Is(entry.refused, errNotMounted) })
}

// mountsAt returns the mounts path is on, those with the deepest mount point at or above it, and
// that point as mountKey spells it. An automount with nothing mounted over it is the only one, and is
// refused as not mounted.
func mountsAt(goos string, mounts []mount, path string) (point string, found []mount) {
	key := mountKey(goos, path)
	var triggers []mount
	// inside is what is mounted below path.
	var inside []mount
	for _, entry := range mounts {
		entryPoint := entry.key
		if entryPoint == "" {
			entryPoint = mountKey(goos, entry.point)
		}
		if !entry.automount && len(entryPoint) > len(key) && atOrBelow(entryPoint, key, separatorFor(goos)) {
			inside = append(inside, entry)
		}
		if len(entryPoint) < len(point) || !atOrBelow(key, entryPoint, separatorFor(goos)) {
			continue
		}
		if len(entryPoint) > len(point) {
			point, found, triggers = entryPoint, nil, nil
		}
		if entry.automount {
			triggers = append(triggers, entry)
			continue
		}
		found = append(found, entry)
	}
	// An automounter can mount several shares below a name of its map, or below its own mount point,
	// and none on it. That is then a folder it has already made, which opens with no mount.
	if slices.ContainsFunc(triggers, func(trigger mount) bool {
		return covered(trigger, inside, mounts)
	}) {
		return point, found
	}
	if slices.ContainsFunc(triggers, func(trigger mount) bool { return !covered(trigger, found, triggers) }) {
		found = []mount{{point: point, refused: errNotMounted, automount: true}}
	}
	return point, found
}

// atOrBelow reports whether key is point or a path in it.
func atOrBelow(key, point, separator string) bool {
	return strings.HasPrefix(key, point) && (len(key) == len(point) || strings.HasSuffix(point, separator) ||
		key[len(point)] == separator[0])
}

// covered reports whether one of others, the mounts at an automount's own point beside its triggers,
// is mounted over it: the one it is mounted on, and so on, leads to the automount. Another one is
// below it, or hidden by a mount above both. Only Linux's table says what each is mounted on, and
// elsewhere any is taken for what the automount mounted.
func covered(trigger mount, others, triggers []mount) bool {
	if trigger.id == 0 {
		return len(others) > 0
	}
	stack := slices.Concat(others, triggers)
	return slices.ContainsFunc(others, func(other mount) bool {
		// A table can give no more steps than it has mounts here.
		for range stack {
			if other.parent == trigger.id {
				return true
			}
			index := slices.IndexFunc(stack, func(next mount) bool { return next.id == other.parent })
			if index < 0 {
				return false
			}
			other = stack[index]
		}
		return false
	})
}

// dataVolume is where macOS mounts the volume with the users' files. A folder such as /Users is the
// same one as /System/Volumes/Data/Users, and the table can have either name for a mount in it.
const dataVolume = "/System/Volumes/Data"

// mountKey is the spelling a path and a mount point are compared in. macOS opens a folder by its
// name in any case and in either form of an accent, on the default filesystem, so there the key
// folds both and leaves out dataVolume. On a case-sensitive volume a folder whose name differs from
// a mount's only in case is taken for it, and is then reported rather than read. Elsewhere the key
// is the path.
func mountKey(goos, path string) string {
	if goos != "darwin" {
		return path
	}
	key := norm.NFD.String(cases.Fold().String(norm.NFD.String(path)))
	if rest, onData := strings.CutPrefix(key, strings.ToLower(dataVolume)); onData && (rest == "" || rest[0] == '/') {
		return "/" + strings.TrimPrefix(rest, "/")
	}
	return key
}

// autofsType is the name of the automounter's filesystem in both platforms' tables.
const autofsType = "autofs"

// parseMountInfo reads Linux's /proc/self/mountinfo, described in proc_pid_mountinfo(5). Fields are
// separated by one space. The first two are the mount's number and its parent's. The fifth is the
// mount point, in which the kernel writes a space, tab,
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
			id, _ := strconv.Atoi(fields[0])
			parent, _ := strconv.Atoi(fields[1])
			mounts = append(mounts, mount{id: id, parent: parent, point: unescapeMountPoint(fields[4]),
				refused: refusedType(fields[index+1]), automount: fields[index+1] == autofsType})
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
