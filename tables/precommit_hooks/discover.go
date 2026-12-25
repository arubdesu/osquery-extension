package precommit_hooks

import (
	"github.com/macadmins/osquery-extension/pkg/devclients"
	"github.com/macadmins/osquery-extension/pkg/fsscan"
	"github.com/macadmins/osquery-extension/pkg/projectscan"
	"path/filepath"
)

// Discovery reads the projects each client recorded for an account, then one known file in
// each: .pre-commit-config.yaml at the project root. It then reads pre-commit's per-user cache at
// its default location, as cache.go describes. It never walks a directory tree. See pkg/devclients for why the
// project lists replace a walk, and the table README for what that costs. The scan itself is
// pkg/projectscan's, and this file supplies what is specific to pre-commit.
//
// Only the project root is read. pre-commit reads the configuration at the root of the git
// repository it runs in (C.CONFIG_FILE in pre_commit/constants.py), unless --config names
// another file. at_repository_root says whether the project's folder has a .git.

// configFile is the source file read in each project.
const configFile = ".pre-commit-config.yaml"

// maxConfigFileSize bounds the read of one configuration. pre-commit's own is about 1 KiB and a
// large monorepo's tens of KiB. The YAML parser builds a tree of the whole document, and a
// crafted file at the cap has the parse allocate up to about 860 bytes for each of its bytes,
// about 108 MiB, so the cap is lower than the lock file tables use, and maxEntriesPerFile bounds
// the rows the bytes read can produce.
const maxConfigFileSize = 128 << 10

// maxRows bounds the hook rows one scan returns across every account, so a host where users
// control many large configurations cannot grow the extension's memory without limit. Reaching
// it is reported, and the hook rows kept from the project it stops in are marked incomplete.
const maxRows = 50000

// maxOutputBytes bounds the bytes of hook rows one scan returns across every account, as
// maxRows bounds their number. A row takes about 500 bytes with a project path.
const maxOutputBytes = 32 << 20

// The source column: a configuration's hook, or a hook repository in pre-commit's cache.
const (
	sourceConfig = "config"
	sourceCache  = "cache"
)

// hookEntry is one hook a configuration lists, or one hook environment, or hook repository with
// none, in pre-commit's cache. The zero value, apart from CachePath, is a diagnostic row.
type hookEntry struct {
	Source          string
	HookID          string
	RepoKind        string
	RepoHost        string
	Rev             string
	Commit          string
	Language        string
	LanguageVersion string
	// CachePath is the clone's directory, on a cache row and on a warning row about the clone.
	CachePath string
}

// projectInfo is what a configuration row says about its project. A cache row and a warning row
// have the zero value.
type projectInfo struct {
	// AtRepositoryRoot is "1" when the project's folder has an entry named .git, "0" when it has
	// none, and empty when the lookup failed or did not run.
	AtRepositoryRoot string
}

// Listed reports whether the entry describes a hook or a cached hook repository.
func (entry hookEntry) Listed() bool { return entry.Source != "" }

// seams are the storage checks the scan makes, a variable so tests can substitute them: a network
// mount and a cloud placeholder cannot be created in a test.
var seams = projectscan.DefaultSeams()

// row is one hook, or one diagnostic, before publish converts it. A diagnostic row about one file
// sets it as SourceFile.
type row = projectscan.Row[hookEntry, projectInfo]

// scanner is the scan of .pre-commit-config.yaml at each recorded project's root, and of
// pre-commit's cache in each home.
var scanner = projectscan.Scanner[hookEntry, projectInfo, configResult]{
	Files:          []string{configFile},
	MaxFileSize:    maxConfigFileSize,
	MaxRows:        maxRows,
	MaxOutputBytes: maxOutputBytes,
	// A configuration refused as a symbolic link is the project's only source, so it is reported.
	ReportRefusedLink: true,
	Seams:             func() projectscan.Seams { return seams },
	Parse:             parseFile,
	Expand:            expandRepositoryRoot,
	Build:             buildRows,
	Publish:           publish,
	HomeRows:          cacheRows,
	// The store itself is never a project. A clone in it can be one, when it is recorded or named.
	HomeFolders: []string{cacheRel},
}

// parseFile parses one configuration read in full. Each reason the file's listing is short is
// one finding, which becomes one diagnostic row.
func parseFile(_ string, data []byte) projectscan.Parsed[configResult] {
	result := parseConfig(data)
	if result.Malformed {
		return projectscan.Parsed[configResult]{Unusable: true,
			Findings: []projectscan.Warning{{Code: warnConfigMalformed, Line: result.ErrorLine}}}
	}
	if result.ByteOrderMarks > 0 {
		return projectscan.Parsed[configResult]{Unusable: true, Findings: []projectscan.Warning{
			{Code: warnByteOrderMark, Count: result.ByteOrderMarks, Line: result.ByteOrderMarkLine}}}
	}
	if result.UnreadableYAML > 0 {
		return projectscan.Parsed[configResult]{Unusable: true, Findings: []projectscan.Warning{
			{Code: warnUnreadableYAML, Count: result.UnreadableYAML, Line: result.UnreadableYAMLLine}}}
	}
	if result.Undecided {
		return projectscan.Parsed[configResult]{Unusable: true,
			Findings: []projectscan.Warning{{Code: warnMergeOrder}}}
	}
	var findings []projectscan.Warning
	if result.Truncated {
		findings = append(findings,
			projectscan.Warning{Code: warnEntriesTruncated, Limit: int64(result.TruncatedLimit)})
	}
	if result.Dropped > 0 {
		findings = append(findings, projectscan.Warning{Code: warnEntriesDropped, Count: result.Dropped})
	}
	if result.DroppedValues > 0 {
		findings = append(findings,
			projectscan.Warning{Code: warnValuesDropped, Count: result.DroppedValues})
	}
	if result.Ambiguous > 0 {
		findings = append(findings, projectscan.Warning{Code: warnMergeOrder, Count: result.Ambiguous})
	}
	return projectscan.Parsed[configResult]{Value: result, Findings: findings}
}

// expandRepositoryRoot looks for .git in the folder of a project whose configuration lists hooks.
func expandRepositoryRoot(scope projectscan.ProjectScope, files []configResult) []configResult {
	if len(files[0].Entries) > 0 && scope.Continue() {
		files[0].Project.AtRepositoryRoot, files[0].RootFailure = atRepositoryRoot(scope.Home, scope.Project.Rel)
	}
	return files
}

// atRepositoryRoot returns "1" when the folder at projectRel, relative to home, has an entry named
// .git, "0" when it has none, and otherwise why that is not known. Each folder from the home down is
// opened in the one before it with links refused. A .git that is not opened, such as a link or one
// nobody may read, is looked for in the folder, which on Windows lists the folder's names.
func atRepositoryRoot(home, projectRel string) (string, fsscan.ErrClass) {
	entry, err := fsscan.OpenBeneath(home, filepath.Join(projectRel, ".git"))
	if err == nil {
		_ = entry.Close()
		return "1", fsscan.ClassNone
	}
	if fsscan.ClassifyError(err) == fsscan.ClassAbsent {
		return "0", fsscan.ClassNone
	}
	found, err := fsscan.EntryExistsBeneath(home, projectRel, ".git")
	switch {
	case err != nil:
		return "", fsscan.ClassifyError(err)
	case found:
		return "1", fsscan.ClassNone
	}
	return "0", fsscan.ClassNone
}

// buildRows lists one row per hook in a project's configuration, each with the project's
// at_repository_root, and a warning row when that is not known because the lookup failed.
func buildRows(_ devclients.Project, files []configResult) []row {
	file := files[0]
	rows := make([]row, 0, len(file.Entries)+1)
	for _, entry := range file.Entries {
		rows = append(rows, row{Entry: entry, Project: file.Project,
			Incomplete: file.RootFailure != fsscan.ClassNone})
	}
	if file.RootFailure != fsscan.ClassNone {
		rows = append(rows, row{Warning: projectscan.Warning{Code: warnRootUndecided,
			Class: file.RootFailure}})
	}
	return rows
}
