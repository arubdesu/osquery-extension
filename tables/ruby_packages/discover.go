package ruby_packages

import (
	"slices"

	"github.com/macadmins/osquery-extension/pkg/devclients"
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

// projectFiles are the lockfiles read in a project, in order, scanFiles every file read at the
// root, the lockfiles and then .bundle/config, for the BUNDLE_PATH installed gems are read from,
// and lookedFor the names only opened to see whether they are there.
var (
	projectFiles = []string{gemfileLockFile, gemsLockedFile}
	scanFiles    = append(append([]string(nil), projectFiles...), bundleConfigFile)
	lookedFor    = []string{gemsRBFile, gemfileFile}
)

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
	Files:          scanFiles,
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
	// A looked-for name that is there is marked, as is a lockfile with a finding.
	Noted:   func(value parseResult) parseResult { value.Noted = true; return value },
	Publish: publish,
	Stat:    lookedFor,
	// The gems installed in each home's gem directories, and in each project's.
	HomeRows:    installedHomeRows,
	ProjectRows: installedProjectRows,
}

// parseFile parses one lockfile read in full. Each reason the file's listing is short is one
// finding, which becomes one diagnostic row.
func parseFile(file string, data []byte) projectscan.Parsed[parseResult] {
	if file == bundleConfigFile {
		bundlePath, unread := parseBundleConfig(data)
		parsed := projectscan.Parsed[parseResult]{Value: parseResult{Present: true,
			BundlePath: bundlePath, ConfigUnread: unread}}
		if unread {
			parsed.Findings = []projectscan.Warning{{Code: warnBundleConfigUnread}}
		}
		return parsed
	}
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
// A gem both lockfiles pin is a row for each, because source_file says where each came from. A
// lockfile Bundler run at the root does not read, Gemfile.lock beside a gems.rb or with no
// Gemfile, and gems.locked with no gems.rb, has a diagnostic row of its own, and its rows are
// marked incomplete, as they may not be what Bundler uses.
func buildRows(_ devclients.Project, files []parseResult) []row {
	gemsRB := files[len(scanFiles)+slices.Index(lookedFor, gemsRBFile)].Noted
	gemfile := files[len(scanFiles)+slices.Index(lookedFor, gemfileFile)].Noted
	var rows []row
	for index, name := range projectFiles {
		file := files[index]
		notSelected := file.Present && ((name == gemfileLockFile && (gemsRB || !gemfile)) ||
			(name == gemsLockedFile && !gemsRB))
		for _, entry := range file.Entries {
			rows = append(rows, row{Entry: entry, SourceFile: name, Incomplete: notSelected})
		}
		if notSelected {
			rows = append(rows, row{SourceFile: name, Incomplete: true,
				Warning: projectscan.Warning{Code: warnLockfileNotSelected}})
		}
	}
	return rows
}
