package projectscan

import (
	"context"
	"path/filepath"
	"time"

	"github.com/macadmins/osquery-extension/pkg/devclients"
	"github.com/macadmins/osquery-extension/pkg/fsscan"
)

// nearestDir is what one directory gave the upward search for Nearest: whether the search ends
// there, and the file as read there, marked unread when the storage checks refuse the directory.
type nearestDir[F any] struct {
	ends bool
	file sourceFile[F]
}

// nearestFile returns Nearest as read in the first directory, from the project root up, that ends
// the search: one that has the file, or one the storage checks refuse, where the file is marked
// unread. With no such directory it is the zero sourceFile, as an absent file is. It reports false,
// with the file marked unread, when the time budget or a cancellation stopped it. dirs caches each
// directory's result for the home scan.
func (scan Scanner[E, P, F]) nearestFile(ctx context.Context, deadline time.Time, home,
	owner string, homeStorage fsscan.ErrClass, project devclients.Project,
	dirs map[string]nearestDir[F]) (sourceFile[F], bool) {
	for _, dir := range ancestorDirs(project.Rel) {
		cached, seen := dirs[dir]
		if !seen {
			var finished bool
			if fsscan.BudgetRemains(ctx, deadline) {
				cached, finished = scan.nearestAt(ctx, deadline, home, owner, homeStorage, dir,
					dir == project.Rel)
			}
			if !finished {
				return sourceFile[F]{unread: true}, false
			}
			dirs[dir] = cached
		}
		if cached.ends {
			return cached.file, true
		}
	}
	return sourceFile[F]{}, true
}

// nearestAt looks for Nearest in one directory. A directory above the project root first passes
// the storage checks a project's directory passes, and one they refuse ends the search unread,
// since whether it has the file is not known. The budget is checked again after the probe, which
// can be slow on a network filesystem, before its result is weighed, so a probe a stop cut short is
// not taken for a refusal, and before the file is read. It reports false when that stopped it, with
// nothing to cache.
func (scan Scanner[E, P, F]) nearestAt(ctx context.Context, deadline time.Time, home,
	owner string, homeStorage fsscan.ErrClass, dir string,
	root bool) (nearestDir[F], bool) {
	refused := nearestDir[F]{ends: true, file: sourceFile[F]{unread: true}}
	seams := scan.seams()
	if !root && dir != "." {
		if seams.UnderCloudStorage(dir) {
			return refused, true
		}
		probed := seams.ProbeProject(home, dir)
		if !fsscan.BudgetRemains(ctx, deadline) {
			return nearestDir[F]{}, false
		}
		switch storage := fsscan.ClassifyError(probed); storage {
		case fsscan.ClassNone:
		case fsscan.ClassNetworkFilesystem, fsscan.ClassUserspaceFilesystem:
			if storage != homeStorage {
				return refused, true
			}
		default:
			return refused, true
		}
	}
	if !entryAt(home, filepath.Join(dir, scan.Nearest)) {
		return nearestDir[F]{}, true
	}
	// The open can stall too, so the budget is checked again before the read.
	if !fsscan.BudgetRemains(ctx, deadline) {
		return nearestDir[F]{}, false
	}
	file := scan.readSource(home, owner, homeStorage, devclients.Project{Rel: dir}, scan.Nearest)
	return nearestDir[F]{ends: file.recorded(), file: file}, true
}

// recorded reports whether a read found the file: read, refused with a finding, a link not
// followed or stored with a cloud provider, rather than absent.
func (file sourceFile[F]) recorded() bool {
	return file.present || len(file.findings) > 0 || file.linkRefused || file.cloudStored
}

// entryAt reports whether rel, beneath home, is an entry nearestAt tries to read: anything but an
// absent name or a directory, device or FIFO, which the search passes over. It is opened as a
// source file is, symlinks refused at every component, and not read. One it cannot open or inspect,
// a link included, counts, and the read decides: a link to nothing is passed over.
func entryAt(home, rel string) bool {
	file, err := fsscan.OpenBeneath(home, rel)
	if err != nil {
		return !fsscan.IsNotDirectory(err) && fsscan.ClassifyError(err) != fsscan.ClassAbsent
	}
	defer func() { _ = file.Close() }()
	info, err := file.Stat()
	return err != nil || info.Mode().IsRegular()
}

// ancestorDirs lists the directories an upward search from rel, relative to the home, visits:
// rel, then each parent up to the home, ".". A path the home does not contain, absolute or
// leading with "..", is searched at itself only. On Windows a volume or UNC share root is never
// reached, since the walk ends at the home, which is below one.
func ancestorDirs(rel string) []string {
	if rel != "." && !filepath.IsLocal(rel) {
		return []string{rel}
	}
	dirs := []string{rel}
	for rel != "." {
		rel = filepath.Dir(rel)
		dirs = append(dirs, rel)
	}
	return dirs
}
