package nix_packages

import (
	"path/filepath"

	"github.com/macadmins/osquery-extension/pkg/devclients"
	"github.com/macadmins/osquery-extension/pkg/fsscan"
	"github.com/macadmins/osquery-extension/pkg/projectscan"
)

// Discovery reads the projects each client recorded for an account, then flake.lock at each
// project root, then the Nix profiles directory in the account's home. The system profiles in
// /nix/var/nix/profiles, outside every home, are read by system.go after every account. It never
// walks a directory tree. See pkg/devclients for why the project lists replace a walk, and the
// table README for what that costs. The scan itself is pkg/projectscan's, and this file supplies
// what is specific to Nix.

// The files this table reads.
const (
	lockFile        = "flake.lock"
	manifestFile    = "manifest.json"
	manifestNixFile = "manifest.nix"
)

// maxLockFileSize bounds the read of one flake.lock. A lock file with a few dozen inputs is a few
// kilobytes, so 4 MiB is far past anything Nix writes.
const maxLockFileSize = 4 << 20

// maxRows and maxOutputBytes bound the rows, and their bytes, one query returns across every
// account and the system profiles.
const (
	maxRows        = 20000
	maxOutputBytes = 32 << 20
)

// seams are the storage checks the scan makes, a variable so tests can substitute them.
var seams = projectscan.DefaultSeams()

// row is one listed entry, or one diagnostic, before publish converts it.
type row = projectscan.Row[nixEntry, struct{}]

// scanner reads flake.lock at each recorded project's root, then each home's profiles.
var scanner = projectscan.Scanner[nixEntry, struct{}, lockResult]{
	Files:             []string{lockFile},
	MaxFileSize:       maxLockFileSize,
	MaxRows:           maxRows,
	MaxOutputBytes:    maxOutputBytes,
	ReportRefusedLink: true,
	CompletePerSource: true,
	Seams:             func() projectscan.Seams { return seams },
	Parse:             parseFile,
	Build:             buildRows,
	Publish:           publish,
	HomeRows:          homeRows,
	HomeFolders:       []string{homeProfilesRel},
}

// parseFile parses one flake.lock read in full. Each reason its listing is short is one finding.
func parseFile(_ string, data []byte) projectscan.Parsed[lockResult] {
	result := parseLock(data)
	var refusal warnCode
	switch {
	case result.Malformed:
		refusal = warnLockMalformed
	case result.Unsupported:
		refusal = warnLockUnsupported
	case result.VersionUnmodeled:
		refusal = warnLockVersionUnmodeled
	case result.Unmodeled:
		refusal = warnLockUnmodeled
	}
	if refusal != "" {
		return projectscan.Parsed[lockResult]{Unusable: true,
			Findings: []projectscan.Warning{{Code: refusal, Line: result.ErrorLine}}}
	}
	var findings []projectscan.Warning
	if result.Unchecked > 0 {
		findings = append(findings, projectscan.Warning{Code: warnValuesUnchecked, Count: result.Unchecked})
	}
	if result.Truncated {
		findings = append(findings, projectscan.Warning{Code: warnEntriesTruncated, Limit: maxEntriesPerFile})
	}
	if result.Dropped > 0 {
		findings = append(findings, projectscan.Warning{Code: warnEntriesDropped, Count: result.Dropped})
	}
	if result.DroppedValues > 0 {
		findings = append(findings, projectscan.Warning{Code: warnValuesDropped, Count: result.DroppedValues})
	}
	return projectscan.Parsed[lockResult]{Value: result, Findings: findings}
}

// buildRows lists one row per input a project's flake.lock locks.
func buildRows(_ devclients.Project, files []lockResult) []row {
	rows := make([]row, 0, len(files[0].Entries))
	for _, entry := range files[0].Entries {
		rows = append(rows, row{Entry: entry, SourceFile: lockFile})
	}
	return rows
}

// homeRows lists the profiles in an account's ~/.local/state/nix/profiles: a generation row for
// each, and a row for each store path its manifest.json lists. A directory stored on a network or
// userspace filesystem the home is not on is reported and not read. The shared scanner fits the
// rows to the output caps only after this returns, so reading stops once the listed rows read
// pass either cap on their own, which leaves rows past it for the scanner to cut, report and mark
// incomplete.
func homeRows(scope projectscan.HomeScope) []row {
	dir := filepath.Join(scope.Home, homeProfilesRel)
	// A spent budget or a cancellation opens nothing, and the scan reports the stop.
	if !scope.Wanted(dir) || !scope.Continue() {
		return nil
	}
	probeErr := seams.ProbeProject(scope.Home, homeProfilesRel)
	switch class := fsscan.ClassifyError(probeErr); {
	case class == fsscan.ClassAbsent, fsscan.IsNotDirectory(probeErr):
		return nil
	case class == fsscan.ClassNone, class == scope.Storage:
	default:
		return []row{{ProjectPath: dir, Warning: projectscan.Warning{Code: warnProfileDirUnreadable,
			Class: class}}}
	}
	// sizer measures a row as scanner does. scanner holds homeRows, so it cannot be used here.
	sizer := projectscan.Scanner[nixEntry, struct{}, lockResult]{Publish: publish}
	var listed, size int
	overCap := func() bool { return listed > maxRows || size > maxOutputBytes }
	admit := func(found []row) []row {
		for _, r := range found {
			if r.Entry.Listed() {
				listed++
				size += sizer.RowBytes(r, fsscan.UserHome{})
			}
		}
		return found
	}
	reader := profileReader{base: scope.Home, rel: homeProfilesRel, dir: dir, owner: scope.Owner,
		readManifests: true, home: scope.Home, admit: admit,
		proceed: func() bool { return !overCap() && scope.Continue() }}
	rows, _, _ := reader.read()
	return rows
}
