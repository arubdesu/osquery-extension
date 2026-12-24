package ruby_packages

import (
	"path/filepath"

	"github.com/macadmins/osquery-extension/pkg/devclients"
	"github.com/macadmins/osquery-extension/pkg/fsscan"
	"github.com/macadmins/osquery-extension/pkg/projectscan"
)

// Discovery reads the projects each client recorded for an account, then the Bundler lockfiles at
// each project root, Gemfile.lock and gems.locked, and looks for gems.rb and Gemfile beside them
// without reading either, since a Gemfile is Ruby code. It never walks a directory tree. See
// pkg/devclients for why the project lists replace a walk, and the table README for what that
// costs. The scan itself is pkg/projectscan's, and this file supplies what is specific to Bundler.
//
// Only the project root is read. Bundler finds its Gemfile by searching from the working
// directory up, gems.rb before Gemfile in each directory (SharedHelpers#find_gemfile and
// #search_up at v4.1.2), and names the lockfile after it: gems.locked beside gems.rb, and
// Gemfile.lock beside Gemfile (#default_lockfile). A Gemfile can name another lockfile with its
// `lockfile` method, and BUNDLE_GEMFILE or BUNDLE_LOCKFILE, in the environment or a .bundle/config,
// another Gemfile or lockfile, which this table does not read.

// Files read at each project root, in the order they are read, and the files only looked for.
const (
	gemfileLockFile = "Gemfile.lock"
	gemsLockedFile  = "gems.locked"
	gemsRBFile      = "gems.rb"
	gemfileFile     = "Gemfile"
)

// projectFiles are the lockfiles read in a project, in order. .bundle/config, for the BUNDLE_PATH
// installed gems are read from, is read by installedProjectRows, after its directory's storage is
// checked.
var projectFiles = []string{gemfileLockFile, gemsLockedFile}

// maxLockfileSize bounds the read of one lockfile. rubygems/rubygems.org's Gemfile.lock, among the
// larger public ones, is 62 KB, so 8 MiB is far past any Bundler writes. The size cap bounds the
// bytes read, maxEntriesPerFile the rows a file can produce, and maxRecordsPerFile the names and
// checksums a parse keeps.
const maxLockfileSize = 8 << 20

// maxRows bounds the gem rows one query returns across every account, so a host where users
// control many large lockfiles cannot grow the extension's memory without limit. Reaching it is
// reported, and the gem rows kept from the project it stops in are marked incomplete.
const maxRows = 100000

// maxOutputBytes bounds the bytes of gem rows one query returns across every account, as maxRows
// bounds their number.
const maxOutputBytes = 64 << 20

// seams are the storage checks the scan makes, a variable so tests can substitute them: a
// network mount and a cloud placeholder cannot be created in a test.
var seams = projectscan.DefaultSeams()

// row is one gem, or one diagnostic, before publish converts it. A diagnostic row about one
// lockfile sets it as SourceFile.
type row = projectscan.Row[lockEntry, struct{}]

// scanner is the scan of the lockfiles at each recorded project's root.
var scanner = projectscan.Scanner[lockEntry, struct{}, parseResult]{
	Files:          projectFiles,
	MaxFileSize:    maxLockfileSize,
	MaxRows:        maxRows,
	MaxOutputBytes: maxOutputBytes,
	// A lockfile refused as a symbolic link is reported even beside no readable one: a project
	// that keeps its lockfile behind a link would otherwise read as one with no gems.
	ReportRefusedLink: true,
	// Each row comes from one lockfile, so its scan_complete describes that file alone.
	CompletePerSource: true,
	Seams:             func() projectscan.Seams { return seams },
	Parse:             parseFile,
	Build:             buildRows,
	// A lockfile with a finding is marked.
	Noted:   func(value parseResult) parseResult { value.Noted = true; return value },
	Publish: publish,
	// The gems installed in each home's gem directories, and in each project's, and which
	// lockfile Bundler run at the root reads, which depends on gems.rb and Gemfile.
	HomeRows:    installedHomeRows,
	HomeFolders: homeFolders(),
	ProjectRows: func(scope projectscan.ProjectScope, values []parseResult) []row {
		return append(selectionRows(scope, values), installedProjectRows(scope)...)
	},
}

// parseFile parses one lockfile read in full. Each reason the file's listing is short is one
// finding, which becomes one diagnostic row.
func parseFile(file string, data []byte) projectscan.Parsed[parseResult] {
	result := parseLockfile(data)
	switch {
	case result.Unsupported:
		return projectscan.Parsed[parseResult]{Unusable: true,
			Findings: []projectscan.Warning{{Code: warnLockfileUnsupported}}}
	case result.Malformed:
		return projectscan.Parsed[parseResult]{Unusable: true,
			Findings: []projectscan.Warning{{Code: warnLockfileMalformed, Line: result.ErrorLine}}}
	case result.LayoutUnread:
		return projectscan.Parsed[parseResult]{Unusable: true,
			Findings: []projectscan.Warning{{Code: warnLockfileLayoutUnread, Line: result.ErrorLine}}}
	}
	var findings []projectscan.Warning
	if result.Truncated {
		limit := int64(maxEntriesPerFile)
		if result.RecordCapReached {
			limit = maxRecordsPerFile
		}
		findings = append(findings, projectscan.Warning{Code: warnEntriesTruncated, Limit: limit})
	}
	if result.Dropped > 0 {
		findings = append(findings, projectscan.Warning{Code: warnEntriesDropped, Count: result.Dropped})
	}
	if result.DroppedValues > 0 {
		findings = append(findings,
			projectscan.Warning{Code: warnValuesDropped, Count: result.DroppedValues})
	}
	if result.Unchecked > 0 {
		findings = append(findings, projectscan.Warning{Code: warnValuesUnchecked, Count: result.Unchecked})
	}
	if result.UndecidedRemotes > 0 {
		findings = append(findings,
			projectscan.Warning{Code: warnLockfileRemoteUndecided, Count: result.UndecidedRemotes})
	}
	if result.UnreadLines > 0 {
		findings = append(findings,
			projectscan.Warning{Code: warnLockfileLinesUnread, Count: result.UnreadLines})
	}
	for index := range result.Entries {
		result.Entries[index].SourceFile = file
	}
	result.Present = true
	return projectscan.Parsed[parseResult]{Value: result, Findings: findings}
}

// buildRows lists one row per gem in each of a project's lockfiles, in the order of projectFiles.
// A gem both lockfiles pin is a row for each, because source_file says where each came from.
// selectionRows then marks a lockfile Bundler run at the root does not read.
func buildRows(_ devclients.Project, files []parseResult) []row {
	var rows []row
	for index, name := range projectFiles {
		for _, entry := range files[index].Entries {
			rows = append(rows, row{Entry: entry, SourceFile: name})
		}
	}
	return rows
}

// presence is what a look for gems.rb or Gemfile found.
type presence int

const (
	// absent is no entry, or a directory, device or other entry that is not a regular file,
	// which Bundler's File.file? check does not take for a Gemfile.
	absent presence = iota
	// present is a regular file.
	present
	// undecided is a symbolic link, which this table does not follow, or an entry it could not
	// open, so whether File.file? takes it is not known.
	undecided
)

// lookFor opens a name at the project root, never reading it, to see whether Bundler would take
// it for a Gemfile. stopped reports that the budget ran out before it was opened.
func lookFor(scope projectscan.ProjectScope, name string) (found presence, stopped bool) {
	if !scope.Continue() {
		return undecided, true
	}
	file, err := fsscan.OpenBeneath(scope.Home, filepath.Join(scope.Project.Rel, name))
	if err != nil {
		if fsscan.ClassifyError(err) == fsscan.ClassAbsent || fsscan.IsNotDirectory(err) {
			return absent, false
		}
		return undecided, false
	}
	defer func() { _ = file.Close() }()
	info, err := file.Stat()
	switch {
	case err != nil:
		return undecided, false
	case info.Mode().IsRegular():
		return present, false
	}
	return absent, false
}

// selectionRows marks each lockfile Bundler run at the root does not read, Gemfile.lock beside a
// gems.rb or with no Gemfile and gems.locked with no gems.rb, with a ruby_lockfile_not_selected
// row, and each one whose selection depends on a gems.rb or Gemfile that is a symbolic link or
// could not be opened with a ruby_lockfile_selection_undecided row. Either row marks the
// lockfile's gem rows incomplete, as they may not be what Bundler uses. Gemfile.lock is taken as
// read only when gems.rb is absent both before and after the Gemfile is found. A stop for the time budget
// or a cancellation before either is opened leaves both rows out, as the scan marks every row of
// the project incomplete for it.
func selectionRows(scope projectscan.ProjectScope, files []parseResult) []row {
	if !files[0].Present && !files[1].Present {
		return nil
	}
	gemsRB, stopped := lookFor(scope, gemsRBFile)
	if stopped {
		return nil
	}
	gemfile := absent
	if gemsRB != present {
		if gemfile, stopped = lookFor(scope, gemfileFile); stopped {
			return nil
		}
	}
	if gemsRB == absent && gemfile == present {
		// gems.rb is looked for again, so a gems.rb created with the Gemfile between the two
		// opens, as a checkout does, is not read as absent beside a Gemfile it was never absent
		// beside. The second result decides, with the Gemfile present beside it.
		if gemsRB, stopped = lookFor(scope, gemsRBFile); stopped {
			return nil
		}
	}
	// Gemfile.lock is read when there is no gems.rb and there is a Gemfile, and gems.locked when
	// there is a gems.rb. With no Gemfile, Gemfile.lock is not read whatever gems.rb is.
	decisions := map[string]presence{gemsLockedFile: gemsRB, gemfileLockFile: absent}
	switch {
	case gemsRB == present, gemfile == absent:
	case gemsRB == undecided || gemfile == undecided:
		decisions[gemfileLockFile] = undecided
	case gemfile == present:
		decisions[gemfileLockFile] = present
	}
	var rows []row
	for index, name := range projectFiles {
		if !files[index].Present {
			continue
		}
		switch decisions[name] {
		case absent:
			rows = append(rows, row{SourceFile: name, Incomplete: true,
				Warning: projectscan.Warning{Code: warnLockfileNotSelected}})
		case undecided:
			rows = append(rows, row{SourceFile: name, Incomplete: true,
				Warning: projectscan.Warning{Code: warnLockfileSelectionUndecided}})
		}
	}
	return rows
}
