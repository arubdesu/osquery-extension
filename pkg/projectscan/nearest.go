package projectscan

import (
	"context"
	"path/filepath"
	"slices"
	"time"

	"github.com/macadmins/osquery-extension/pkg/devclients"
	"github.com/macadmins/osquery-extension/pkg/fsscan"
)

// Nearest describes a file a tool finds by searching upward from the directory it runs in, as
// pnpm finds pnpm-workspace.yaml: the nearest directory, at or above the project root, that has
// File or one of Refused. The tool's search goes on to the filesystem root, and the scan's stops
// at the account's home, home included, so a file above the home is not read. A project root the
// home does not contain is searched at itself only. Each directory is probed, and its files read,
// once per home scan, through the checks a project's own files pass, so projects that share a
// parent cost one search of it.
//
// Each name is opened as written, so it matches as the filesystem matches it: on a
// case-insensitive volume, such as the default APFS and NTFS ones, PNPM-WORKSPACE.YAML is
// pnpm-workspace.yaml, as the tool's stat finds it, and on a case-sensitive one it is not. A
// directory, device or FIFO with one of the names is passed over, as the tool looks for files.
type Nearest struct {
	// File is the file read in the nearest directory. A link named File that the scan follows to
	// nothing is passed over, as a stat of it fails for the tool.
	File string
	// With are read beside File in that directory, or at the project root when no directory up to
	// the home has File or a Refused name, as pnpm reads package.json from its workspace
	// directory, or from the project's own without one.
	With []string
	// Refused are names the tool stops at and fails, as pnpm does at pnpm-workspace.yml. One in
	// the nearest directory, with no File there, ends the search with nothing read. Any entry
	// with the name that is not a directory, device or FIFO counts, a link whatever it names.
	Refused []string
	// Stat are names opened in the directory that has File, to see whether they are there, and
	// never read, as Scanner.Stat does at the project root, such as the .npmrc pnpm loads from
	// its workspace directory. With no directory that has File, each is reported not there.
	Stat []string
}

// nearestDir is what one directory gave the upward search: whether the search ends there, and
// File, then each of With once read, then each of Stat once looked for, there.
type nearestDir[F any] struct {
	found, refused bool
	files          []sourceFile[F]
}

// nearestFiles returns File, then With, from the nearest directory, each marked unread when the
// search ended at a Refused name or a directory the storage checks refuse, then one for each of
// Stat, marked unread when it is there or the search ended so. It reports false when
// the time budget or a cancellation stopped it. files are the project's own files, which the
// project root's directory reuses for a name Files lists at the root. dirs caches each
// directory's result for the home scan.
func (scan Scanner[E, P, F]) nearestFiles(ctx context.Context, deadline time.Time, home,
	owner string, homeStorage fsscan.ErrClass, project devclients.Project, files []sourceFile[F],
	dirs map[string]*nearestDir[F]) ([]sourceFile[F], bool) {
	names := append([]string{scan.Nearest.File}, scan.Nearest.With...)
	where, state := project.Rel, (*nearestDir[F])(nil)
	for _, dir := range ancestorDirs(project.Rel) {
		cached, seen := dirs[dir]
		if !seen {
			if !fsscan.BudgetRemains(ctx, deadline) {
				return nil, false
			}
			var finished bool
			cached, finished = scan.nearestAt(ctx, deadline, home, owner, homeStorage, dir,
				dir == project.Rel, files)
			if !finished {
				return nil, false
			}
			dirs[dir] = cached
		}
		if cached.refused {
			unread := make([]sourceFile[F], len(names)+len(scan.Nearest.Stat))
			for index := range unread {
				unread[index].unread = true
			}
			return unread, true
		}
		if cached.found {
			where, state = dir, cached
			break
		}
	}
	if state == nil {
		// No directory had File, so With is read at the project root, which nearestAt probed.
		state = dirs[project.Rel]
	}
	for index := len(state.files); index < len(names); index++ {
		// A root read that found nothing is not reused, as the file can have appeared since, and
		// it is read again.
		if root := slices.Index(scan.Files, names[index]); where == project.Rel && root >= 0 &&
			files[root].recorded() {
			state.files = append(state.files, files[root])
			continue
		}
		if !fsscan.BudgetRemains(ctx, deadline) {
			return nil, false
		}
		state.files = append(state.files, scan.readSource(home, owner, homeStorage,
			devclients.Project{Rel: where}, names[index]))
	}
	for index := len(state.files) - len(names); index < len(scan.Nearest.Stat); index++ {
		if !fsscan.BudgetRemains(ctx, deadline) {
			return nil, false
		}
		there := state.found && entryAt(home, filepath.Join(where, scan.Nearest.Stat[index]))
		state.files = append(state.files, sourceFile[F]{unread: there})
	}
	return state.files, true
}

// nearestAt probes one directory for File and the Refused names, in that order, as the tool tries
// them. A directory above the project root first passes the storage checks a project's directory
// passes, and one they refuse ends the search unread, since whether it has File is not known. The
// budget is checked again after the probe, which can be slow on a network filesystem, before its
// result is weighed, so a probe a stop cut short is not taken for a refusal, and before anything
// is opened, and it reports false when that stopped it, with nothing to cache.
func (scan Scanner[E, P, F]) nearestAt(ctx context.Context, deadline time.Time, home,
	owner string, homeStorage fsscan.ErrClass, dir string, root bool,
	files []sourceFile[F]) (*nearestDir[F], bool) {
	seams := scan.seams()
	if !root && dir != "." {
		if seams.UnderCloudStorage(dir) {
			return &nearestDir[F]{refused: true}, true
		}
		// A probe that a stop cut short can fail for that reason, so the budget is checked
		// before its result ends the search as refused.
		probed := seams.ProbeProject(home, dir)
		if !fsscan.BudgetRemains(ctx, deadline) {
			return nil, false
		}
		switch storage := fsscan.ClassifyError(probed); storage {
		case fsscan.ClassNone:
		case fsscan.ClassNetworkFilesystem, fsscan.ClassUserspaceFilesystem:
			if storage != homeStorage {
				return &nearestDir[F]{refused: true}, true
			}
		default:
			return &nearestDir[F]{refused: true}, true
		}
	}
	// At the project root a name Files lists was read already, and is reused, but only for an
	// entry the search stops at: a directory with the name has a finding there, and is passed
	// over here as everywhere else. A read that found nothing is not reused, as the file can have
	// appeared since, and it is read again.
	var file sourceFile[F]
	if entryAt(home, filepath.Join(dir, scan.Nearest.File)) {
		if index := slices.Index(scan.Files, scan.Nearest.File); root && index >= 0 &&
			files[index].recorded() {
			file = files[index]
		} else if !fsscan.BudgetRemains(ctx, deadline) {
			// The open can stall too, so the budget is checked again before the read.
			return nil, false
		} else {
			file = scan.readSource(home, owner, homeStorage, devclients.Project{Rel: dir},
				scan.Nearest.File)
		}
	}
	if file.recorded() {
		return &nearestDir[F]{found: true, files: []sourceFile[F]{file}}, true
	}
	for _, name := range scan.Nearest.Refused {
		// Reading File can stall as the probe can, so the budget is checked before each open.
		if !fsscan.BudgetRemains(ctx, deadline) {
			return nil, false
		}
		if entryAt(home, filepath.Join(dir, name)) {
			return &nearestDir[F]{refused: true}, true
		}
	}
	return &nearestDir[F]{files: []sourceFile[F]{{}}}, true
}

// recorded reports whether a read found the file: read, refused with a finding, a link not
// followed or stored with a cloud provider, rather than absent.
func (file sourceFile[F]) recorded() bool {
	return file.present || len(file.findings) > 0 || file.linkRefused || file.cloudStored
}

// entryAt reports whether rel, beneath home, is an entry an upward search stops at: anything but
// an absent name or a directory, device or FIFO. It is opened as a source file is, symlinks
// refused at every component, and not read. One it cannot open or inspect, a link included,
// counts, as there is no telling what it is.
func entryAt(home, rel string) bool {
	file, err := fsscan.OpenBeneath(home, rel)
	if err != nil {
		return !fsscan.IsNotDirectory(err) && fsscan.ClassifyError(err) != fsscan.ClassAbsent
	}
	defer func() { _ = file.Close() }()
	info, err := file.Stat()
	return err != nil || info.Mode().IsRegular()
}

// statEntry looks for each of Scanner.Stat. Tests replace it to stop the scan during a look.
var statEntry = entryAt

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
