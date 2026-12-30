package python_project_packages

import (
	"fmt"
	"maps"
	"slices"
	"strconv"
	"strings"

	"github.com/macadmins/osquery-extension/pkg/devclients"
	"github.com/macadmins/osquery-extension/pkg/projectscan"
)

// Discovery reads the projects each client recorded for an account, then the known lock files at
// each project root, uv.lock, poetry.lock and Pipfile.lock, and the Pipfile, whose `[pipenv]`
// table says which sources pipenv installs from. It never walks a directory tree. See pkg/devclients for why the
// project lists replace a walk, and the table README for what that costs. The scan itself is
// pkg/projectscan's, and this file supplies what is specific to Python lock files.
//
// Only the project root is read. A uv workspace's lock file at its root already lists the
// packages of every member, and Poetry and pipenv write one lock file per project.

// Files read at each project root, in the order they are read.
const (
	uvLockFile     = "uv.lock"
	poetryLockFile = "poetry.lock"
	pipenvLockFile = "Pipfile.lock"
	pipfileFile    = "Pipfile"
	pyprojectFile  = "pyproject.toml"
)

// projectFiles are the files read in a project, in order.
var projectFiles = []string{uvLockFile, poetryLockFile, pipenvLockFile, pipfileFile, pyprojectFile}

// projectFile is what a project's file gives: a lock file's listing, a Pipfile's setting, the
// `legacy` source references of a poetry.lock's packages, or a pyproject.toml's Poetry sources.
type projectFile struct {
	parseResult
	legacy    poetryLegacySources
	pyproject pyprojectSources
}

// maxLockfileSize bounds the read of one lock file, and of a Pipfile or pyproject.toml. apache/airflow's uv.lock, among the largest
// public ones, is 3.3 MB. The size cap bounds the bytes read, tomlscan.MaxValues what a TOML decode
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
var scanner = projectscan.Scanner[lockEntry, struct{}, projectFile]{
	Files:          projectFiles,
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
// short is one finding, which becomes one diagnostic row. A Pipfile lists nothing, and what it
// says, a problem reading it included, matters only to the Pipfile.lock beside it, so buildRows
// reports it there. A pyproject.toml lists nothing either, and a problem reading it withholds
// the poetry.lock hosts it would confirm, which buildRows reports. The dropped values of a Pipfile.lock and of a
// poetry.lock depend on those files, so buildRows counts them too.
func parseFile(file string, data []byte) projectscan.Parsed[projectFile] {
	switch file {
	case pipfileFile:
		return projectscan.Parsed[projectFile]{Value: projectFile{parseResult: parsePipfileResult(data)}}
	case pyprojectFile:
		return projectscan.Parsed[projectFile]{Value: projectFile{pyproject: parsePyproject(data)}}
	}
	var result parseResult
	var legacy poetryLegacySources
	switch file {
	case uvLockFile:
		result = parseUV(data)
	case poetryLockFile:
		result, legacy = parsePoetryLegacy(data)
	case pipenvLockFile:
		result = parsePipenv(data)
	}
	switch {
	case result.Malformed:
		return projectscan.Parsed[projectFile]{Unusable: true,
			Findings: []projectscan.Warning{{Code: warnLockfileMalformed, Line: result.ErrorLine}}}
	case result.Unsupported:
		return projectscan.Parsed[projectFile]{Unusable: true,
			Findings: []projectscan.Warning{{Code: warnLockfileUnsupported}}}
	case result.NumberUnreadable:
		return projectscan.Parsed[projectFile]{Unusable: true,
			Findings: []projectscan.Warning{{Code: warnLockfileNumberUnreadable,
				Line: result.ErrorLine}}}
	case result.TooManyValues:
		return projectscan.Parsed[projectFile]{Unusable: true,
			Findings: []projectscan.Warning{{Code: warnLockfileTooManyValues,
				Limit: int64(result.ValueLimit)}}}
	case result.Misread:
		return projectscan.Parsed[projectFile]{Unusable: true,
			Findings: []projectscan.Warning{{Code: warnLockfileMisread}}}
	case result.FormUnmodeled:
		return projectscan.Parsed[projectFile]{Unusable: true,
			Findings: []projectscan.Warning{{Code: warnLockfileFormUnmodeled}}}
	}
	var findings []projectscan.Warning
	// A Pipfile.lock's truncation and dropped entries are those of the listing buildRows selects.
	if file != pipenvLockFile {
		findings = listingFindings(result)
	}
	if result.SyncRefused {
		findings = append(findings, projectscan.Warning{Code: warnLockfileSyncRefused})
	}
	if result.Unchecked > 0 {
		findings = append(findings, projectscan.Warning{Code: warnValuesUnchecked, Count: result.Unchecked})
	}
	if result.DroppedValues > 0 && file != pipenvLockFile && file != poetryLockFile {
		findings = append(findings,
			projectscan.Warning{Code: warnValuesDropped, Count: result.DroppedValues})
	}
	for _, listed := range []*parseResult{&result, result.SearchAll, result.SearchUnknown} {
		for index := 0; listed != nil && index < len(listed.Entries); index++ {
			listed.Entries[index].SourceFile = file
		}
	}
	return projectscan.Parsed[projectFile]{Value: projectFile{parseResult: result, legacy: legacy},
		Findings: findings}
}

// listingFindings returns the findings of a listing's truncation and dropped entries.
func listingFindings(result parseResult) []projectscan.Warning {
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
	return findings
}

// buildRows lists one row per package in each of a project's lock files, in the order of
// projectFiles. A package two of a project's lock files pin is a row for each, because source_file
// says where each came from. A Pipfile.lock with several sources is listed with every index host
// withheld unless the Pipfile beside it was read and leaves `install_search_all_sources` off, with
// a kind only for a package both settings install when the setting is not known, one with one
// source lists each index package from it only when the Pipfile was read and sets it, with either
// the dependency type and groups are withheld and counted where the two settings give them
// differently and the setting is not known, and the
// selected listing's truncation, dropped entries and dropped values are diagnostic rows that mark
// its rows incomplete, as a finding would. A
// Pipfile that could not be parsed is a diagnostic row of its own when the setting it would give
// changes any row or finding. A
// Pipfile the scan could not read has its finding from the scan, and a missing one has none. A
// poetry.lock package with a `legacy` source keeps its host only when the pyproject.toml beside it
// was read and names its source with a URL of that host, and is otherwise withheld and counted
// with the poetry.lock's other dropped values. A pyproject.toml the scan read and this table did
// not read in the form it checks is a `source_unusable` row of its own when that withheld a host
// whose poetry.lock records a pyproject.toml could confirm.
func buildRows(_ devclients.Project, files []projectFile) []row {
	var rows, notes []row
	pipfile := files[slices.Index(projectFiles, pipfileFile)]
	setting := pipfile.Pipfile
	pyproject := files[slices.Index(projectFiles, pyprojectFile)].pyproject
	// A Pipfile this scan did not decode is reported, with the reason, when the setting it would
	// give changes a package's kind or host, or how many values are withheld.
	refusal := map[pipfileSetting]projectscan.Warning{
		pipfileUnusable:         {Code: projectscan.WarnSourceUnusable},
		pipfileTooManyValues:    {Code: warnPipfileTooManyValues, Limit: int64(pipfile.ValueLimit)},
		pipfileNumberUnreadable: {Code: warnPipfileNumberUnreadable, Line: pipfile.ErrorLine},
		pipfileRedefinition:     {Code: warnPipfileRedefinition, Line: pipfile.ErrorLine},
		pipfileMisread:          {Code: warnPipfileMisread},
	}
	for index, read := range files {
		file := read.parseResult
		if projectFiles[index] == poetryLockFile {
			entries, withheld, confirmable := read.legacy.withhold(file.Entries, pyproject)
			dropped := file.DroppedValues + withheld
			for _, entry := range entries {
				rows = append(rows, row{Entry: entry, SourceFile: entry.SourceFile,
					Incomplete: dropped > 0})
			}
			if dropped > 0 {
				notes = append(notes, row{SourceFile: poetryLockFile,
					Warning: projectscan.Warning{Code: warnValuesDropped, Count: dropped}})
			}
			// A pyproject.toml the scan read and this table did not read in the form it
			// checks is reported when that withheld a host a pyproject.toml could have
			// confirmed, and not when the poetry.lock record alone withholds it.
			if pyproject.present && !pyproject.read && confirmable {
				notes = append(notes, row{SourceFile: pyprojectFile,
					Warning: projectscan.Warning{Code: projectscan.WarnSourceUnusable}})
			}
			continue
		}
		if projectFiles[index] != pipenvLockFile {
			for _, entry := range file.Entries {
				rows = append(rows, row{Entry: entry, SourceFile: entry.SourceFile})
			}
			continue
		}
		selected := file
		switch {
		case setting == pipfileOn && file.SearchAll != nil:
			selected = *file.SearchAll
		case setting != pipfileOff && setting != pipfileOn && file.SearchAll != nil:
			// With one source the listing with the setting off is reported in its place, and
			// a package naming an index the lookup does not reach still makes the two settings
			// give other dependency types or groups, so both are compared either way.
			if file.SearchUnknown != nil {
				selected = *file.SearchUnknown
			}
			var withheld int
			selected.Entries, withheld = pipenvWithholdUnsettled(selected.Entries,
				file.Entries, file.SearchAll.Entries)
			selected.DroppedValues += withheld
		}
		// The Pipfile would give the listing with the setting off or on, so it is reported when
		// either of those differs from the listing reported in its place in any row or finding.
		if warning, refused := refusal[setting]; refused && file.SearchAll != nil &&
			(pipenvListingsDiffer(file, *file.SearchAll) || pipenvListingsDiffer(file, selected)) {
			notes = append(notes, row{SourceFile: pipfileFile, Warning: warning})
		}
		file = selected
		findings := listingFindings(file)
		for _, entry := range file.Entries {
			rows = append(rows, row{Entry: entry, SourceFile: entry.SourceFile,
				Incomplete: file.DroppedValues > 0 || len(findings) > 0})
		}
		for _, finding := range findings {
			notes = append(notes, row{SourceFile: pipenvLockFile, Warning: finding})
		}
		if file.DroppedValues > 0 {
			notes = append(notes, row{SourceFile: pipenvLockFile,
				Warning: projectscan.Warning{Code: warnValuesDropped, Count: file.DroppedValues}})
		}
	}
	return append(rows, notes...)
}

// pipenvListingsDiffer reports whether two listings of a Pipfile.lock report anything
// differently: a row's name, version, kind, host, dependency type, groups or hashes, how many rows
// there are, or the truncation, dropped entries and dropped values. Rows are compared as a
// multiset, so a setting that only moves a kind or a hash list from one row of a package to
// another still differs.
func pipenvListingsDiffer(first, second parseResult) bool {
	if first.DroppedValues != second.DroppedValues || first.Dropped != second.Dropped ||
		first.Truncated != second.Truncated || first.RecordCapReached != second.RecordCapReached ||
		first.Unchecked != second.Unchecked || len(first.Entries) != len(second.Entries) {
		return true
	}
	// rows counts each row by everything it reports.
	rows := make(map[string]int, len(first.Entries))
	for _, entry := range first.Entries {
		rows[pipenvRowText(entry)]++
	}
	for _, entry := range second.Entries {
		text := pipenvRowText(entry)
		if rows[text] == 0 {
			return true
		}
		rows[text]--
	}
	return false
}

// pipenvRowText is everything a Pipfile.lock row reports, each part length-prefixed.
func pipenvRowText(entry lockEntry) string {
	var built strings.Builder
	write := func(part string) { fmt.Fprintf(&built, "%d:%s", len(part), part) }
	write(entry.Name)
	write(entry.Version)
	write(entry.Kind)
	write(entry.Host)
	write(entry.DependencyType)
	write(entry.Relationship)
	write(strconv.FormatBool(entry.HashesRecorded))
	write(strconv.Itoa(int(entry.ArtifactKinds)))
	write(strconv.Itoa(len(entry.Groups)))
	for _, group := range entry.Groups {
		write(group)
	}
	write(strconv.Itoa(len(entry.Hashes)))
	for _, hash := range entry.Hashes {
		write(hash)
	}
	return built.String()
}

// pipenvWithholdUnsettled returns a listing for an unknown setting with the dependency type and
// groups withheld from each package version whose rows have other dependency types or groups with
// the setting off than with it on, as a package without hashes that names one index in one
// category and another index in another is two rows with it off and one with it on, and how many
// values it withheld. The listing is copied before it is changed.
func pipenvWithholdUnsettled(unknown, off, on []lockEntry) ([]lockEntry, int) {
	// declarations maps each name and version to the set of dependency type and groups pairs its
	// rows have.
	declarations := func(entries []lockEntry) map[[2]string]map[[2]string]struct{} {
		set := make(map[[2]string]map[[2]string]struct{}, len(entries))
		for _, entry := range entries {
			key := [2]string{entry.Name, entry.Version}
			if set[key] == nil {
				set[key] = map[[2]string]struct{}{}
			}
			set[key][[2]string{entry.DependencyType, strings.Join(entry.Groups, ",")}] = struct{}{}
		}
		return set
	}
	offSet, onSet := declarations(off), declarations(on)
	var withheld int
	var copied []lockEntry
	for index, entry := range unknown {
		key := [2]string{entry.Name, entry.Version}
		if maps.Equal(offSet[key], onSet[key]) {
			continue
		}
		if copied == nil {
			copied = slices.Clone(unknown)
		}
		if entry.DependencyType != "" {
			copied[index].DependencyType = ""
			withheld++
		}
		if len(entry.Groups) > 0 {
			copied[index].Groups = nil
			withheld++
		}
	}
	if copied == nil {
		return unknown, 0
	}
	return copied, withheld
}
