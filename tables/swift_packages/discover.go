package swift_packages

import (
	"path/filepath"

	"github.com/macadmins/osquery-extension/pkg/devclients"
	"github.com/macadmins/osquery-extension/pkg/projectscan"
)

// Discovery reads the projects each client recorded for an account, then two known files at each
// root: Package.resolved and the workspace state SwiftPM keeps in its scratch directory,
// .build/workspace-state.json (Workspace.DefaultLocations.scratchDirectory in
// Sources/Workspace/Workspace+Configuration.swift at swift-6.4.4-RELEASE). It never walks a
// directory tree. On macOS it also lists the account's Xcode DerivedData directory and reads each
// project directory's record of the Xcode project it builds (deriveddata.go). The scan itself is
// pkg/projectscan's, and this file supplies what is specific to SwiftPM.

// The files a row or a finding is about, as the source_file column and a warning's prefix name
// them. The Xcode project's Package.resolved is named by its path below the project or workspace,
// whose own name the user chose.
const (
	fileResolved            = "Package.resolved"
	fileProjectState        = ".build/workspace-state.json"
	fileDerivedState        = "SourcePackages/workspace-state.json"
	fileXcodeprojResolved   = "*.xcodeproj/project.xcworkspace/xcshareddata/swiftpm/Package.resolved"
	fileXcworkspaceResolved = "*.xcworkspace/xcshareddata/swiftpm/Package.resolved"
	fileInfoPlist           = "info.plist"
)

// projectFiles are the files read at each recorded project's root, in the order Build sees them.
var projectFiles = []string{fileResolved, fileProjectState}

// The source column's values.
const (
	sourceResolved  = "resolved"
	sourceInstalled = "installed"
	sourceArtifact  = "artifact"
)

// Bounds on what one query reads and returns.
const (
	// maxFileSize bounds the read of one Package.resolved or workspace state. SwiftPM writes a few
	// hundred bytes per package, so 4 MiB is far past any real project.
	maxFileSize = 4 << 20
	// maxEntriesPerFile bounds the rows one file produces. A file with more is truncated and
	// reported.
	maxEntriesPerFile = 5000
	// maxArtifactTypes bounds the types one artifact bundle reports. SwiftPM knows five.
	maxArtifactTypes = 8
	// maxRows and maxOutputBytes bound the package rows one query returns across every account,
	// so a host where users control many large files cannot grow the extension's memory without
	// limit. Reaching either is reported, and the rows kept from the project it stops in are
	// marked incomplete.
	maxRows        = 20000
	maxOutputBytes = 32 << 20
)

// entry is one package row: a pin, a dependency SwiftPM checked out or downloaded, or a binary
// artifact. The zero value is the entry of a diagnostic row.
type entry struct {
	Identity, Name              string
	Version, Branch, Revision   string
	Source, State, Kind, Host   string
	ArtifactTarget              string
	ArtifactKind, ArtifactTypes string
	ArtifactChecksum            string
	FileVersion, InstallPath    string
}

// Listed reports whether the entry describes a package.
func (e entry) Listed() bool { return e.Identity != "" }

// parseResult is what a parser made of one file.
type parseResult struct {
	Entries     []entry
	FileVersion string
	// Malformed is a file SwiftPM refuses, Unsupported a version this table does not read, and
	// FormUnsupported a document outside the narrow JSON form. Each lists nothing.
	Malformed, Unsupported, FormUnsupported bool
	// Truncated is a file with more entries than maxEntriesPerFile.
	Truncated bool
	// Dropped counts the entries not listed, DroppedValues the values not reported for a grammar
	// or the credential check, and UncheckedValues the locations in a form this table does not
	// read a host from, or of a local pin that are not an absolute path.
	Dropped, DroppedValues, UncheckedValues int
	// stringKinds and objectKinds are whether a version 7 workspace state has an artifact kind
	// written as a string, as SwiftPM 6.1 writes it, and as an object, as 6.2 and later do. Only the
	// parser uses them.
	stringKinds, objectKinds bool
}

// seams are the storage checks the scan makes, a variable so tests can substitute them: a
// network mount and a cloud placeholder cannot be created in a test.
var seams = projectscan.DefaultSeams()

// row is one package row, or one diagnostic, before publish converts it.
type row = projectscan.Row[entry, struct{}]

// scanner is the scan of each recorded project's files and of the account's DerivedData.
var scanner = projectscan.Scanner[entry, struct{}, parseResult]{
	Files:             projectFiles,
	MaxFileSize:       maxFileSize,
	MaxRows:           maxRows,
	MaxOutputBytes:    maxOutputBytes,
	CompletePerSource: true,
	ReportRefusedLink: true,
	Seams:             func() projectscan.Seams { return seams },
	Parse:             parseFile,
	Build:             buildRows,
	Publish:           publish,
	HomeRows:          derivedDataRows,
	HomeFolders:       derivedDataFolders(),
}

// parseFile parses one file read in full.
func parseFile(file string, data []byte) projectscan.Parsed[parseResult] {
	return parsed(isResolved(file), parse(isResolved(file), data))
}

// isResolved reports whether a source file is a Package.resolved rather than a workspace state.
func isResolved(file string) bool {
	switch file {
	case fileResolved, fileXcodeprojResolved, fileXcworkspaceResolved:
		return true
	}
	return filepath.Base(file) == fileResolved
}

// parse runs the parser for a Package.resolved or a workspace state.
func parse(resolved bool, data []byte) parseResult {
	if resolved {
		return parseResolved(data)
	}
	return parseState(data)
}

// parsed turns a parser's result into the value and findings the scan keeps. Each reason a
// file's listing is short is one finding, which becomes one diagnostic row.
func parsed(resolved bool, result parseResult) projectscan.Parsed[parseResult] {
	malformed, unsupported := warnStateMalformed, warnStateUnsupported
	if resolved {
		malformed, unsupported = warnResolvedMalformed, warnResolvedUnsupported
	}
	switch {
	case result.Malformed:
		return projectscan.Parsed[parseResult]{Unusable: true,
			Findings: []projectscan.Warning{{Code: malformed}}}
	case result.Unsupported:
		return projectscan.Parsed[parseResult]{Unusable: true,
			Findings: []projectscan.Warning{{Code: unsupported}}}
	case result.FormUnsupported:
		return projectscan.Parsed[parseResult]{Unusable: true,
			Findings: []projectscan.Warning{{Code: warnFormUnsupported}}}
	}
	var findings []projectscan.Warning
	if result.Truncated {
		findings = append(findings,
			projectscan.Warning{Code: warnEntriesTruncated, Limit: maxEntriesPerFile})
	}
	if result.Dropped > 0 {
		findings = append(findings, projectscan.Warning{Code: warnEntriesDropped, Count: result.Dropped})
	}
	if result.DroppedValues > 0 {
		findings = append(findings,
			projectscan.Warning{Code: warnValuesDropped, Count: result.DroppedValues})
	}
	if result.UncheckedValues > 0 {
		findings = append(findings,
			projectscan.Warning{Code: warnValuesUnchecked, Count: result.UncheckedValues})
	}
	return projectscan.Parsed[parseResult]{Value: result, Findings: findings}
}

// buildRows lists one row per pin in a project's Package.resolved, and one per dependency and
// artifact in its .build/workspace-state.json.
func buildRows(project devclients.Project, files []parseResult) []row {
	installPath := filepath.Join(project.Abs, ".build")
	var rows []row
	for index, file := range projectFiles {
		for _, found := range files[index].Entries {
			if file == fileProjectState {
				found.InstallPath = installPath
			}
			rows = append(rows, row{Entry: found, SourceFile: file})
		}
	}
	return rows
}
