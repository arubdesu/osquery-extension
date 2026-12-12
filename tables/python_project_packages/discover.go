package python_project_packages

import (
	"github.com/macadmins/osquery-extension/pkg/devclients"
	"github.com/macadmins/osquery-extension/pkg/projectscan"
)

// Discovery reads the projects each client recorded for an account, then the known lock files at
// each project root: uv.lock, poetry.lock and Pipfile.lock. It never walks a directory tree. See pkg/devclients for why the
// project lists replace a walk, and the table README for what that costs. The scan itself is
// pkg/projectscan's, and this file supplies what is specific to Python lock files.
//
// Only the project root is read. A uv workspace's lock file at its root already lists the
// packages of every member, and Poetry and pipenv write one lock file per project.

// Lock files read at each project root, in the order they are read.
const (
	uvLockFile     = "uv.lock"
	poetryLockFile = "poetry.lock"
	pipenvLockFile = "Pipfile.lock"
)

// lockfiles are the files read in a project, in order.
var lockfiles = []string{uvLockFile, poetryLockFile, pipenvLockFile}

// maxLockfileSize bounds the read of one lock file. apache/airflow's uv.lock, among the largest
// public ones, is 3.3 MB. The size cap bounds the bytes read, maxTOMLValues what a TOML decode
// builds from them, maxRecordsPerFile the records a parse reads, and maxEntriesPerFile the rows a
// file can produce.
const maxLockfileSize = 8 << 20

// maxRows bounds the package rows one query returns across every account, so a host where users
// control many large lock files cannot grow the extension's memory without limit. Reaching it is
// reported, and the package rows kept from the project it stops in are marked incomplete.
const maxRows = 100000

// maxOutputBytes bounds the bytes of package rows one query returns across every account, as
// maxRows bounds their number. A package with a wheel for every platform reports a hundred hashes,
// about 7 KB, so the byte cap can bind before the row cap.
const maxOutputBytes = 64 << 20

// seams are the storage checks the scan makes, a variable so tests can substitute them: a
// network mount and a cloud placeholder cannot be created in a test.
var seams = projectscan.DefaultSeams()

// row is one package, or one diagnostic, before publish converts it. A diagnostic row about one
// lock file sets it as SourceFile.
type row = projectscan.Row[lockEntry, struct{}]

// scanner is the scan of the lock files at each recorded project's root.
var scanner = projectscan.Scanner[lockEntry, struct{}, parseResult]{
	Files:          lockfiles,
	MaxFileSize:    maxLockfileSize,
	MaxRows:        maxRows,
	MaxOutputBytes: maxOutputBytes,
	// A lock file refused as a symbolic link is reported even beside no readable one: a project
	// that keeps its lock file behind a link would otherwise read as one with no packages.
	ReportRefusedLink: true,
	// Each row comes from one lock file, so its scan_complete describes that file alone.
	CompletePerSource: true,
	Seams:             func() projectscan.Seams { return seams },
	Parse:             parseFile,
	Build:             buildRows,
	Publish:           publish,
}

// parseFile parses one lock file read in full, by its name. Each reason the file's listing is
// short is one finding, which becomes one diagnostic row.
func parseFile(file string, data []byte) projectscan.Parsed[parseResult] {
	var result parseResult
	switch file {
	case uvLockFile:
		result = parseUV(data)
	case poetryLockFile:
		result = parsePoetry(data)
	case pipenvLockFile:
		result = parsePipenv(data)
	}
	switch {
	case result.Malformed:
		return projectscan.Parsed[parseResult]{Unusable: true,
			Findings: []projectscan.Warning{{Code: warnLockfileMalformed, Line: result.ErrorLine}}}
	case result.Unsupported:
		return projectscan.Parsed[parseResult]{Unusable: true,
			Findings: []projectscan.Warning{{Code: warnLockfileUnsupported}}}
	case result.TooManyValues:
		return projectscan.Parsed[parseResult]{Unusable: true,
			Findings: []projectscan.Warning{{Code: warnLockfileTooManyValues,
				Limit: int64(result.ValueLimit)}}}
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
	for index := range result.Entries {
		result.Entries[index].SourceFile = file
	}
	return projectscan.Parsed[parseResult]{Value: result, Findings: findings}
}

// buildRows lists one row per package in each of a project's lock files, in the order of
// lockfiles. A package two of a project's lock files pin is a row for each, because source_file
// says where each came from.
func buildRows(_ devclients.Project, files []parseResult) []row {
	var rows []row
	for _, file := range files {
		for _, entry := range file.Entries {
			rows = append(rows, row{Entry: entry, SourceFile: entry.SourceFile})
		}
	}
	return rows
}
