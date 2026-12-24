package rust_packages

import (
	"bytes"

	"github.com/macadmins/osquery-extension/pkg/devclients"
	"github.com/macadmins/osquery-extension/pkg/projectscan"
)

// Discovery reads the projects each client recorded for an account, then the Cargo.lock at each
// project root. It never walks a directory tree. See pkg/devclients for why the project lists
// replace a walk, and the table README for what that costs. The scan itself is pkg/projectscan's,
// and this file supplies what is specific to Cargo.
//
// Cargo.lock is looked for only at the project root. A workspace's Cargo.lock at its root lists the
// packages of every member, and a member directory recorded on its own, below the workspace root,
// has no Cargo.lock. Beside a Cargo.lock with packages, expandProject reads the root's Cargo.toml
// and the member and path dependency manifests it names below the root (relate.go and manifest.go).

// projectFiles are the files read in a project, in order.
var projectFiles = []string{cargoLockFile, cargoManifestFile}

// maxLockfileSize bounds the read of one Cargo.lock. The largest public ones, of workspaces with
// about 1,500 packages, are under 1 MB. The size cap bounds the bytes read, tomlscan.MaxValues
// what a TOML decode builds from them, maxRecordsPerFile the records a parse reads, and
// maxEntriesPerFile the rows a file can produce.
const maxLockfileSize = 8 << 20

// maxRows bounds the package rows one query returns across every account, so a host where users
// control many large lock files cannot grow the extension's memory without limit. Reaching it is
// reported, and the package rows kept from the project it stops in are marked incomplete.
const maxRows = 100000

// maxOutputBytes bounds the bytes of package rows one query returns across every account, as
// maxRows bounds their number.
const maxOutputBytes = 64 << 20

// seams are the storage checks the scan makes, a variable so tests can substitute them: a
// network mount and a cloud placeholder cannot be created in a test.
var seams = projectscan.DefaultSeams()

// row is one package, or one diagnostic, before publish converts it. A diagnostic row about one
// lock file sets it as SourceFile.
type row = projectscan.Row[lockEntry, struct{}]

// scanner is the scan of the Cargo.lock at each recorded project's root.
var scanner = projectscan.Scanner[lockEntry, struct{}, parseResult]{
	Files:          projectFiles,
	MaxFileSize:    maxLockfileSize,
	MaxRows:        maxRows,
	MaxOutputBytes: maxOutputBytes,
	// A lock file refused as a symbolic link is reported: there is no other file it could be
	// reported beside, and the project would otherwise read as one with no packages.
	ReportRefusedLink: true,
	// Each row comes from one lock file, so its scan_complete describes that file alone.
	CompletePerSource: true,
	Seams:             func() projectscan.Seams { return seams },
	Parse:             parseFile,
	Build:             buildRows,
	Publish:           publish,
	// A Cargo.toml the scan has a finding about is marked, so buildRows can tell it from an absent one.
	Noted: func(value parseResult) parseResult { value.Noted = true; return value },
	// The member manifests the root Cargo.toml names are read beside a lock file.
	Expand: expandProject,
	// Each home's `cargo install` record lists the packages installed for the account.
	HomeRows:    installedRows,
	HomeFolders: []string{cargoHomeDir},
}

// parseFile parses one lock file read in full. Each reason the file's listing is short is one
// finding, which becomes one diagnostic row.
func parseFile(file string, data []byte) projectscan.Parsed[parseResult] {
	// A Cargo.toml is parsed only beside a lock file, by expandProject.
	if file == cargoManifestFile {
		return projectscan.Parsed[parseResult]{Value: parseResult{manifestData: bytes.Clone(data),
			manifestPresent: true}}
	}
	result := parseCargo(data)
	switch {
	case result.Malformed:
		return projectscan.Parsed[parseResult]{Unusable: true,
			Findings: []projectscan.Warning{{Code: warnLockfileMalformed, Line: result.ErrorLine}}}
	case result.Unsupported:
		return projectscan.Parsed[parseResult]{Unusable: true,
			Findings: []projectscan.Warning{{Code: warnLockfileUnsupported}}}
	case result.NumberUnreadable:
		return projectscan.Parsed[parseResult]{Unusable: true,
			Findings: []projectscan.Warning{{Code: warnLockfileNumberUnreadable,
				Line: result.ErrorLine}}}
	case result.Misread:
		return projectscan.Parsed[parseResult]{Unusable: true,
			Findings: []projectscan.Warning{{Code: warnLockfileDecoderDiffers}}}
	case result.TooManyValues:
		return projectscan.Parsed[parseResult]{Unusable: true,
			Findings: []projectscan.Warning{{Code: warnLockfileTooManyValues,
				Limit: int64(result.ValueLimit)}}}
	}
	findings := fileFindings(result)
	for index := range result.Entries {
		result.Entries[index].SourceFile = file
	}
	return projectscan.Parsed[parseResult]{Value: result, Findings: findings}
}

// fileFindings returns one finding for each reason a file's listing is short.
func fileFindings(result parseResult) []projectscan.Warning {
	var findings []projectscan.Warning
	if result.Truncated {
		limit := int64(maxEntriesPerFile)
		if result.RecordCapReached {
			limit = maxRecordsPerFile
		}
		findings = append(findings, projectscan.Warning{Code: warnEntriesTruncated, Limit: limit})
	}
	for _, counted := range []struct {
		code  warnCode
		count int
	}{
		{warnEntriesDropped, result.Dropped},
		{warnValuesDropped, result.DroppedValues},
		{warnValuesUnchecked, result.Unchecked},
	} {
		if counted.count > 0 {
			findings = append(findings, projectscan.Warning{Code: counted.code, Count: counted.count})
		}
	}
	if result.ChecksumsIgnored {
		findings = append(findings, projectscan.Warning{Code: warnChecksumsIgnored})
	}
	return findings
}

// buildRows lists one row per package in a project's Cargo.lock, leaving out the workspace members
// when the manifests establish them, and one row for each finding about the manifests. Every row
// is incomplete when the manifests did not establish the relationships, and a row is when its
// dependency type is undecided.
func buildRows(_ devclients.Project, files []parseResult) []row {
	lock := files[0]
	var rows []row
	for _, entry := range lock.Entries {
		if lock.related && entry.member {
			continue
		}
		rows = append(rows, row{Entry: entry, SourceFile: entry.SourceFile,
			Incomplete: !lock.related || entry.typeUnknown || entry.buildWithheld})
	}
	for _, finding := range lock.manifestFindings {
		rows = append(rows, row{SourceFile: cargoManifestFile, Warning: finding})
	}
	return rows
}
