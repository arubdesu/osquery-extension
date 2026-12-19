package bazel_modules

import (
	"github.com/macadmins/osquery-extension/pkg/devclients"
	"github.com/macadmins/osquery-extension/pkg/projectscan"
)

// Discovery reads the projects each client recorded for an account, then one known file in
// each: MODULE.bazel.lock at the project root, where Bazel writes it beside MODULE.bazel at the
// workspace root. It never walks a directory tree. See pkg/devclients for why the project lists
// replace a walk. The scan itself is pkg/projectscan's, and this file supplies what is specific to
// Bazel.

// lockFile is the source file read in each project.
const lockFile = "MODULE.bazel.lock"

// maxLockFileSize bounds the read of one lock file. Its module extension records make a large
// project's lock file a few MiB, so 16 MiB is several times that.
const maxLockFileSize = 16 << 20

// maxRows bounds the module rows one query returns across every account, and maxOutputBytes
// their bytes. A row takes about 600 bytes with a project path.
const (
	maxRows        = 50000
	maxOutputBytes = 64 << 20
)

// seams are the storage checks the scan makes, a variable so tests can substitute them.
var seams = projectscan.DefaultSeams()

// row is one module version, or one diagnostic, before publish converts it.
type row = projectscan.Row[moduleEntry, struct{}]

// scanner is the scan of MODULE.bazel.lock at each recorded project's root.
var scanner = projectscan.Scanner[moduleEntry, struct{}, lockResult]{
	Files:          []string{lockFile},
	MaxFileSize:    maxLockFileSize,
	MaxRows:        maxRows,
	MaxOutputBytes: maxOutputBytes,
	// A lock file refused as a symbolic link is the project's only source, so it is reported.
	ReportRefusedLink: true,
	Seams:             func() projectscan.Seams { return seams },
	Parse:             parseFile,
	Build:             buildRows,
	Publish:           publish,
}

// parseFile parses one lock file read in full. Each reason its listing is short is one finding.
func parseFile(_ string, data []byte) projectscan.Parsed[lockResult] {
	result := parseLock(data)
	switch {
	case result.Malformed:
		return projectscan.Parsed[lockResult]{Unusable: true,
			Findings: []projectscan.Warning{{Code: warnLockMalformed}}}
	case result.Unsupported:
		return projectscan.Parsed[lockResult]{Unusable: true,
			Findings: []projectscan.Warning{{Code: warnLockVersionUnsupported}}}
	case result.NotModeled:
		return projectscan.Parsed[lockResult]{Unusable: true,
			Findings: []projectscan.Warning{{Code: warnLockNotModeled}}}
	case result.YankedTruncated:
		return projectscan.Parsed[lockResult]{Unusable: true,
			Findings: []projectscan.Warning{{Code: warnYankedTruncated, Limit: maxYankedPerFile}}}
	}
	var findings []projectscan.Warning
	if result.RecordsTruncated {
		findings = append(findings, projectscan.Warning{Code: warnEntriesTruncated, Limit: maxRecordsPerFile})
	}
	if result.Truncated {
		findings = append(findings, projectscan.Warning{Code: warnEntriesTruncated, Limit: maxEntriesPerFile})
	}
	if result.Dropped > 0 {
		findings = append(findings, projectscan.Warning{Code: warnValuesDropped, Count: result.Dropped})
	}
	return projectscan.Parsed[lockResult]{Value: result, Findings: findings}
}

// buildRows lists one row per module version in a project's lock file.
func buildRows(_ devclients.Project, files []lockResult) []row {
	rows := make([]row, 0, len(files[0].Entries))
	for _, entry := range files[0].Entries {
		rows = append(rows, row{Entry: entry})
	}
	return rows
}
