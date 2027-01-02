package projectscan

import (
	"cmp"
	"context"
	"slices"
	"time"

	"github.com/macadmins/osquery-extension/pkg/devclients"
	"github.com/macadmins/osquery-extension/pkg/fsscan"
)

// DiscoverHome lists the rows for every recorded project of one account. Each project's rows
// carry their own scan_complete, and a problem finding the projects is a warning row for the
// account. remaining is what the query can still return.
//
// pathFilter is the set of paths a `project_path =` constraint names, or nil. With one, the
// named paths inside this home are the projects, and no list is read; a home that contains none
// of them is not opened at all.
func (scan Scanner[E, P, F]) DiscoverHome(ctx context.Context, account fsscan.UserHome,
	deadline time.Time, remaining, limits Limits, pathFilter map[string]struct{}) []Row[E, P] {
	home, owner := account.Path, account.OwnerID()
	seams := scan.seams()
	var out []Row[E, P]
	note := func(w Warning) { out = append(out, Row[E, P]{Home: home, Warning: w}) }
	// uncounted reports a finding about one project under its own path when the query names it, so
	// the filter keeps the reason, and says whether it did. Otherwise the caller counts it.
	uncounted := func(project devclients.Project, w Warning) bool {
		if pathFilter == nil {
			return false
		}
		w.Count = 1
		out = append(out, Row[E, P]{Home: home, ProjectPath: project.Abs, Warning: w})
		return true
	}

	// A string comparison, before anything is opened.
	var named []string
	if pathFilter != nil {
		for path := range pathFilter {
			if namedPathIn(home, path) {
				named = append(named, path)
			}
		}
		if len(named) == 0 {
			return nil
		}
		slices.Sort(named)
	}

	// The home is opened once, by the same probe as a project, with symlinks refused. A home this
	// process cannot open, such as root's when osqueryi runs as a user, would otherwise produce
	// one row per client list, each saying the list could not be read; one row says what an
	// operator needs, that the account was not inspected. mcp_servers makes the same check.
	//
	// Where the home is stored also decides which projects count as stored elsewhere. A home on a
	// network filesystem, as in many managed fleets, is where its user works, and its client lists
	// are read there anyway, so its projects on that kind of filesystem are read too.
	homeStorage := fsscan.ClassifyError(seams.ProbeProject(home, "."))
	switch homeStorage {
	case fsscan.ClassNone, fsscan.ClassNetworkFilesystem, fsscan.ClassUserspaceFilesystem:
	default:
		w := Warning{Code: WarnHomeUnreadable, Class: homeStorage}
		if pathFilter == nil {
			note(w)
		}
		for _, path := range named {
			out = append(out, Row[E, P]{Home: home, ProjectPath: path, Warning: w})
		}
		return out
	}

	// stop reports what ended the scan before rest, the project it was in first. A query that names
	// paths gets it under each of them, since it is why each has no rows or only some.
	stop := func(w Warning, rest []devclients.Project) {
		if pathFilter == nil {
			note(w)
			return
		}
		for _, project := range rest {
			out = append(out, Row[E, P]{Home: home, ProjectPath: project.Abs, Warning: w})
		}
	}

	collector := devclients.NewCollector(home, devclients.MaxProjects)
	// Projects, and .code-workspace files, stored somewhere other than this machine's disk,
	// counted by the class that said so: a cloud provider's folder or content, a network
	// filesystem or a userspace one.
	storedElsewhere := map[fsscan.ErrClass]int{}
	if pathFilter != nil {
		// A named path goes through the same containment and caps a recorded one does.
		for _, path := range named {
			collector.Add(path, devclients.OriginQuery, false)
		}
	} else if !scan.AddRecordedProjects(ctx, account, homeStorage, deadline, collector,
		storedElsewhere, note) {
		return out
	}

	refusals := collector.Refusals()
	if refusals.Outside > 0 {
		note(Warning{Code: WarnProjectOutsideHome, Count: refusals.Outside})
	}
	if refusals.Remote > 0 {
		note(Warning{Code: WarnProjectRemoteOrigin, Count: refusals.Remote})
	}
	if refusals.Malformed > 0 {
		note(Warning{Code: WarnProjectMalformed, Count: refusals.Malformed})
	}
	if refusals.Truncated {
		note(Warning{Code: WarnProjectListTruncated, Count: len(collector.Projects()),
			Limit: devclients.MaxProjects})
	}

	// Sorted by path, so the row order depends on the filesystem rather than on which client
	// recorded a project first.
	projects := append([]devclients.Project(nil), collector.Projects()...)
	slices.SortFunc(projects, func(a, b devclients.Project) int { return cmp.Compare(a.Rel, b.Rel) })
	var used Limits
	observed := 0
	// Project directories that exist and could not be opened, counted by why, so a directory
	// macOS denies without Full Disk Access is one count rather than a row for each source file
	// that was never reached.
	dirUnreadable := map[fsscan.ErrClass]int{}
	linked := 0
	// nothing is why a directory has no row: no file this table reads is there, or none lists
	// anything.
	nothing := map[string]fsscan.ErrClass{}
	spelled := spellings{}
	// elsewhere counts a project stored somewhere this scan does not read.
	elsewhere := func(project devclients.Project, class fsscan.ErrClass) {
		if !uncounted(project, Warning{Code: storedElsewhereCode[class]}) {
			storedElsewhere[class]++
		}
	}
	for position, project := range projects {
		// The checks run in order of cost, each at the first point it can be answered. The
		// cloud-folder rule is a string comparison on the recorded path.
		if seams.UnderCloudStorage(project.Rel) {
			elsewhere(project, fsscan.ClassCloudPlaceholder)
			continue
		}
		if !fsscan.BudgetRemains(ctx, deadline) {
			stop(Warning{Code: budgetCode(ctx)}, projects[position:])
			break
		}
		// One directory open per project. A network mount is decided here, before any file in
		// it is opened. A missing directory, or a file in its place, is skipped too, with the
		// same silence the file reads would give it. A symbolic link on the way to it is not
		// followed and is counted, because the project it stands for exists as far as its user can
		// tell. Any other failure to open it is counted once by class rather than left for each read.
		probeErr := seams.ProbeProject(home, project.Rel)
		switch storage := fsscan.ClassifyError(probeErr); {
		// A directory a provider holds, which on Windows the probe reports from its reparse
		// point, is counted with the cloud folders rather than as unreadable.
		case storage == fsscan.ClassCloudPlaceholder:
			elsewhere(project, storage)
			continue
		case storage == fsscan.ClassNetworkFilesystem && homeStorage != storage:
			elsewhere(project, storage)
			continue
		case storage == fsscan.ClassUserspaceFilesystem && homeStorage != storage:
			elsewhere(project, storage)
			continue
		case storage == fsscan.ClassAbsent, fsscan.IsNotDirectory(probeErr):
			nothing[project.Abs] = fsscan.ClassAbsent
			continue
		case storage == fsscan.ClassRefusedPath:
			if !uncounted(project, Warning{Code: WarnProjectLinked}) {
				linked++
			}
			continue
		case storage != fsscan.ClassNone && storage != fsscan.ClassNetworkFilesystem &&
			storage != fsscan.ClassUserspaceFilesystem:
			if !uncounted(project, Warning{Code: WarnProjectDirUnreadable, Class: storage}) {
				dirUnreadable[storage]++
			}
			continue
		}
		// A query that names both spellings of one directory keeps both, since each is a path its
		// filter keeps.
		if pathFilter == nil && spelled.repeats(home, project.Rel) {
			continue
		}
		files := make([]sourceFile[F], len(scan.Files))
		stopped, partial := false, false
		for index, file := range scan.Files {
			// Checked before each file rather than each project, so one project's second file
			// is not read after the budget has run out. What the first file yielded is still
			// listed, marked incomplete, because the project's other file was not read.
			if !fsscan.BudgetRemains(ctx, deadline) {
				stop(Warning{Code: budgetCode(ctx)}, projects[position:])
				stopped, partial = true, index > 0
				break
			}
			files[index] = scan.readSource(home, owner, homeStorage, project, file)
			if files[index].cloudStored {
				break
			}
		}
		cloudStored := false
		for _, file := range files {
			cloudStored = cloudStored || file.cloudStored
		}
		if cloudStored {
			// A source file whose content is not on this disk: the project is stored with its
			// provider, and a partial listing from the other file would misdescribe it.
			elsewhere(project, fsscan.ClassCloudPlaceholder)
			continue
		}
		// One file refused as a symbolic link beside a readable other file: the readable file's
		// rows are published, marked incomplete, with a finding naming the refused file. Without
		// it, go.sum rows beside a refused go.mod would read as versions go.mod does not require.
		// A scanner that reports every refused link needs no sibling.
		for index := range files {
			if !files[index].linkRefused {
				continue
			}
			report := scan.ReportRefusedLink
			for other := range files {
				report = report || (other != index &&
					(files[other].present || len(files[other].findings) > 0))
			}
			if report {
				files[index].findings = append(files[index].findings, Warning{Code: WarnSourceLinkRefused})
			}
		}
		// A related file at the root that is only counted, such as a go.work: counted whether or
		// not the root has the files read, since without them the project would look as if it
		// had nothing to list.
		if !stopped && scan.Observe != nil {
			if !fsscan.BudgetRemains(ctx, deadline) {
				stop(Warning{Code: budgetCode(ctx)}, projects[position:])
				stopped = true
			} else if scan.Observe(home, homeStorage, project.Rel) &&
				!uncounted(project, Warning{Code: scan.ObserveCode}) {
				observed++
			}
		}
		rows := scan.projectRows(home, project, files)
		if partial {
			for index := range rows {
				rows[index].ScanComplete = false
			}
		}
		size := scan.outputBytes(rows, account)
		if used.Rows+scan.listedRows(rows) > remaining.Rows || used.Bytes+size > remaining.Bytes {
			// Keep what fits, report the limit that was reached, and stop. The kept rows of this
			// project are marked incomplete; the rows of projects before it are unchanged.
			room := Limits{Rows: remaining.Rows - used.Rows, Bytes: remaining.Bytes - used.Bytes}
			kept, byRows, byBytes := scan.keepListedRows(rows, room, account)
			out = append(out, kept...)
			if byRows {
				stop(Warning{Code: WarnRowLimitInHome, Limit: int64(limits.Rows)}, projects[position:])
			}
			if byBytes {
				stop(Warning{Code: WarnOutputSizeInHome, Limit: int64(limits.Bytes)}, projects[position:])
			}
			break
		}
		if len(rows) == 0 && !stopped {
			present, refused := false, false
			for _, file := range files {
				present, refused = present || file.present, refused || file.linkRefused
			}
			switch {
			case present:
				nothing[project.Abs] = ClassEmpty
			case !refused:
				nothing[project.Abs] = fsscan.ClassAbsent
			}
		}
		used.Rows += scan.listedRows(rows)
		used.Bytes += size
		out = append(out, rows...)
		if stopped {
			break
		}
	}
	// Counted rather than listed, like projects outside the home: where a project is stored
	// defines what a table reads, so these leave scan_complete alone.
	for _, class := range []fsscan.ErrClass{fsscan.ClassCloudPlaceholder,
		fsscan.ClassNetworkFilesystem, fsscan.ClassUserspaceFilesystem} {
		if count := storedElsewhere[class]; count > 0 {
			note(Warning{Code: storedElsewhereCode[class], Count: count})
		}
	}
	if linked > 0 {
		note(Warning{Code: WarnProjectLinked, Count: linked})
	}
	if observed > 0 {
		note(Warning{Code: scan.ObserveCode, Count: observed})
	}
	classes := make([]fsscan.ErrClass, 0, len(dirUnreadable))
	for class := range dirUnreadable {
		classes = append(classes, class)
	}
	slices.Sort(classes)
	for _, class := range classes {
		note(Warning{Code: WarnProjectDirUnreadable, Count: dirUnreadable[class], Class: class})
	}
	for _, path := range named {
		if class := nothing[path]; class != "" && !slices.ContainsFunc(out, func(r Row[E, P]) bool {
			return r.ProjectPath == path
		}) {
			out = append(out, Row[E, P]{Home: home, ProjectPath: path, NamedPath: true,
				Warning: Warning{Code: WarnNamedPathNoRows, Class: class}})
		}
	}
	return out
}

// storedElsewhereCode is the finding for each place a project can be stored that is not read.
var storedElsewhereCode = map[fsscan.ErrClass]Code{
	fsscan.ClassCloudPlaceholder:    WarnProjectInCloudStorage,
	fsscan.ClassNetworkFilesystem:   WarnProjectOnNetworkFS,
	fsscan.ClassUserspaceFilesystem: WarnProjectOnUserspaceFS,
}

// projectRows turns a project's parsed files into rows: the table's listed rows, followed by the
// findings about each file in order, one diagnostic row each. A finding about any file marks
// every listed row for the project incomplete, because each row's columns can come from several
// files. A file that is absent is not a finding: a project with no go.sum has rows with empty
// go.sum columns, and they are complete.
func (scan Scanner[E, P, F]) projectRows(home string, project devclients.Project,
	files []sourceFile[F]) []Row[E, P] {
	values := make([]F, len(files))
	complete, findings := true, 0
	for index, file := range files {
		values[index] = file.value
		if len(file.findings) > 0 {
			complete = false
			findings += len(file.findings)
		}
	}
	listed := scan.Build(project, values)
	rows := make([]Row[E, P], 0, len(listed)+findings)
	for _, r := range listed {
		r.Home, r.ProjectPath, r.ScanComplete = home, project.Abs, complete
		rows = append(rows, r)
	}
	for index, file := range files {
		for _, w := range file.findings {
			rows = append(rows, Row[E, P]{Home: home, ProjectPath: project.Abs,
				SourceFile: scan.Files[index], Warning: w})
		}
	}
	return rows
}
