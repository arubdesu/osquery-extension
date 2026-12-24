package java_packages

import (
	"path/filepath"

	"github.com/macadmins/osquery-extension/pkg/devclients"
	"github.com/macadmins/osquery-extension/pkg/projectscan"
)

// Discovery reads the projects each client recorded for an account, then the Gradle lock files at
// each project root, and then each home's Gradle cache (cache.go). It never walks a directory
// tree. See pkg/devclients for why the project lists replace a walk, and the table README for
// what that costs. The scan itself is pkg/projectscan's, and this file supplies what is specific
// to Gradle.
//
// Gradle writes the lock files in each project's directory, so a subproject's lock files are read
// only when a client records the subproject itself.

// projectFiles are the files read in a project, in order.
var projectFiles = []string{projectLockfile, buildscriptLockfile, settingsLockfile}

// maxLockfileSize bounds the read of one lock file. A large project's is under 100 KB.
const maxLockfileSize = 4 << 20

// maxRows bounds the package rows one query returns across every account, so a host where users
// control many large lock files or caches cannot grow the extension's memory without limit.
// Reaching it is reported, and the package rows kept from the project or cache it stops in are
// marked incomplete.
const maxRows = 100000

// maxOutputBytes bounds the bytes of package rows one query returns across every account, as
// maxRows bounds their number.
const maxOutputBytes = 64 << 20

// seams are the storage checks the scan makes, a variable so tests can substitute them: a
// network mount and a cloud placeholder cannot be created in a test.
var seams = projectscan.DefaultSeams()

// row is one package, or one diagnostic, before publish converts it. A diagnostic row about one
// lock file sets it as SourceFile.
type row = projectscan.Row[packageEntry, struct{}]

// scanner is the scan of the lock files at each recorded project's root. generate adds the cache
// listing as HomeRows, narrowed to the groups and modules the query names.
var scanner = projectscan.Scanner[packageEntry, struct{}, lockResult]{
	Files:          projectFiles,
	MaxFileSize:    maxLockfileSize,
	MaxRows:        maxRows,
	MaxOutputBytes: maxOutputBytes,
	// A lock file refused as a symbolic link is reported, so the project does not read as one
	// with no packages.
	ReportRefusedLink: true,
	// Each row comes from one lock file, so its scan_complete describes that file alone.
	CompletePerSource: true,
	Seams:             func() projectscan.Seams { return seams },
	Parse:             parseFile,
	Build:             buildRows,
	Publish:           publish,
	// The Gradle cache is HomeRows' alone. Gradle writes no lock file there, so a client that
	// records the folder, or a query that names it, does not make it a project.
	HomeFolders: []string{filepath.FromSlash(cacheFolder)},
}

// parseFile parses one lock file read in full. Each reason the file's listing is short is one
// finding, which becomes one diagnostic row.
func parseFile(file string, data []byte) projectscan.Parsed[lockResult] {
	result := parseLockfile(data)
	if result.Malformed {
		return projectscan.Parsed[lockResult]{Unusable: true,
			Findings: []projectscan.Warning{{Code: warnLockfileMalformed, Line: result.ErrorLine}}}
	}
	var findings []projectscan.Warning
	if result.Truncated {
		findings = append(findings, projectscan.Warning{Code: warnEntriesTruncated,
			Limit: maxEntriesPerFile})
	}
	if result.Dropped > 0 {
		findings = append(findings, projectscan.Warning{Code: warnEntriesDropped, Count: result.Dropped})
	}
	if result.DroppedValues > 0 {
		findings = append(findings, projectscan.Warning{Code: warnValuesDropped,
			Count: result.DroppedValues})
	}
	for index := range result.Entries {
		result.Entries[index].SourceFile = file
	}
	return projectscan.Parsed[lockResult]{Value: result, Findings: findings}
}

// buildRows lists one row per entry in each of a project's lock files.
func buildRows(_ devclients.Project, files []lockResult) []row {
	var rows []row
	for _, file := range files {
		for _, entry := range file.Entries {
			rows = append(rows, row{Entry: entry, SourceFile: entry.SourceFile})
		}
	}
	return rows
}
