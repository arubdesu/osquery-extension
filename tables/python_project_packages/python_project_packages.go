// Package python_project_packages implements the python_project_packages table: one row per
// package a project on this host pins in a uv.lock, poetry.lock or Pipfile.lock at its root.
//
// It is an inventory of the lock files the Python project managers write. It does not resolve
// packages or contact an index, and its hashes are what the file states, not a verification of
// any installed content. Core osquery's python_packages reads the metadata of what is installed in
// site-packages directories, while this table reads what a project's lock file pins, which exists
// before an install and after the environment is gone. The name says project because core's
// python_packages already reads installed packages, and a project's lock file is what this table
// adds.
//
// A row establishes what a lock file states, not what is installed: a lock file can lag
// pyproject.toml or the Pipfile, a project can be installed from another lock file, and a package
// can be pinned and not present. A row is therefore a candidate for a package advisory, rather than
// proof that the version is in use. Confirm it by reading the lock file, as Poetry and pipenv can
// run code from the project.
//
// Credential handling. Every column has a value from a closed set, an integer, a value checked
// against the Python package name, version, group, host or hash grammar, the account's name and
// identifiers as osquery's users table reports them, or the project path. The fetch location in a
// lock file is reported as a kind and a host only, so its userinfo, path, query and fragment never
// reach a column. A query uv does not write, a password, a user name other than git or a known
// credential format in a location is counted as a dropped value. The project path is the one
// value with no grammar, because a user names their directories. It is redacted for known token
// formats and credential-named assignments and must be absolute, clean and inside the home it was
// found in, or it is emptied. A directory a user names after an opaque secret still reaches the
// column, which the table README states. A value containing a known credential format is dropped
// at parse time. The warning rows about a path a project_path constraint names contain that path
// as the query wrote it: the query writer's text, not a byte a scanned account chose.
package python_project_packages

import (
	"context"
	"strconv"
	"strings"

	"github.com/osquery/osquery-go/plugin/table"

	"github.com/macadmins/osquery-extension/pkg/projectscan"
	"github.com/macadmins/osquery-extension/pkg/utils"
	"github.com/macadmins/osquery-extension/pkg/valuecheck"
)

// PythonProjectPackagesColumns returns the table schema. The columns run in the order go_modules
// uses: the package, how the lock file records the project's dependence on it, where it is
// fetched from and the kinds of files it records, the kind of record and the file it comes from,
// the project and user it was found for, what the lock file records to verify it, and whether the
// project's listing is complete.
//
// The scan narrows by project_path and user, so they have IndexColumn. OptimizedColumn alone keeps
// osquery from indexing every other column, as --extensions_default_index does one with no
// options: an index on a column the scan does not narrow by costs one full scan per value in an
// IN list.
func PythonProjectPackagesColumns() []table.ColumnDefinition {
	return []table.ColumnDefinition{
		// The name as the lock file writes it, not normalized, and the version it pins.
		table.TextColumn("package_name", table.OptimizedColumn()),
		table.TextColumn("version", table.OptimizedColumn()),
		// direct_root when the project's root package declares the package, direct_workspace when
		// only another workspace member does, indirect when the lock file records the declarations
		// and it is neither, and empty when the file cannot say (poetry.lock, Pipfile.lock).
		table.TextColumn("relationship", table.OptimizedColumn()),
		// prod, dev or optional where the file records it, otherwise empty.
		table.TextColumn("dependency_type", table.OptimizedColumn()),
		// The dependency groups or categories the file assigns the package to, as written,
		// separated by commas.
		table.TextColumn("dependency_groups", table.OptimizedColumn()),
		// remote (an index or an http or https URL), git or local, and the host the file fetches
		// the package from when it records one.
		table.TextColumn("resolved_kind", table.OptimizedColumn()),
		table.TextColumn("resolved_host", table.OptimizedColumn()),
		// What the file records for the files an install of a registry package uses, which says
		// whether an install from it runs the package's build backend: wheel (wheels only, never
		// built), sdist (a source archive and no wheel, built on every install), sdist,wheel
		// (built where no recorded wheel matches the platform), or empty for a package not from a
		// registry, where the file does not say, or where the value was withheld.
		table.TextColumn("artifact_kinds", table.OptimizedColumn()),
		// What the row's package record comes from: lockfile on every package row, empty on a
		// diagnostic row.
		table.TextColumn("source", table.OptimizedColumn()),
		// The lock file the row came from, and the format version it declares.
		table.TextColumn("source_file", table.OptimizedColumn()),
		table.TextColumn("lockfile_version", table.OptimizedColumn()),
		// Not OptimizedColumn: osquery 5.14 through 5.24.0 drops an optimized IN list when it
		// rescans the table (osquery#9230), so rows about a value the query names would be missing.
		table.TextColumn("project_path", table.IndexColumn()),
		table.TextColumn("user", table.IndexColumn()),
		// Matches the uid of core osquery's per-user tables, so `JOIN users USING (uid)` works. On
		// Windows osquery fills it with the last part of the SID, which two accounts can share,
		// while user_id is the whole SID.
		table.BigIntColumn("uid", table.OptimizedColumn()),
		// The whole SID on Windows, where uid is only its last part, and the uid on macOS and Linux.
		table.TextColumn("user_id", table.OptimizedColumn()),
		// 1 when the file has a hash for any of the package's files. hash_count is the number in
		// the form `<algorithm>:<hex digest>`, and hashes lists them separated by commas.
		// recorded = 1 with a count of 0 is a list this table could not use.
		table.IntegerColumn("hashes_recorded", table.OptimizedColumn()),
		table.IntegerColumn("hash_count", table.OptimizedColumn()),
		table.TextColumn("hashes", table.OptimizedColumn()),
		// 1 when the lock file the row comes from was read in full with nothing left out, such as
		// an entry dropped or a value not reported, and the scan of its project was not stopped
		// partway. The project's other lock files do not affect it. 0 on every diagnostic row.
		table.IntegerColumn("scan_complete", table.OptimizedColumn()),
		table.TextColumn("warning", table.OptimizedColumn()),
	}
}

// PythonProjectPackagesGenerate generates the table's rows.
func PythonProjectPackagesGenerate(ctx context.Context, queryContext table.QueryContext,
	socketPath string) ([]map[string]string, error) {
	return generate(ctx, queryContext,
		utils.SocketClienter(socketPath))
}

// generate is PythonProjectPackagesGenerate with the osquery client injected, so tests drive it
// through a mock. main.go registers the table through utils.RecoverPanics, so a panic here
// becomes an error for the query rather than ending the extension process.
func generate(ctx context.Context, queryContext table.QueryContext,
	clienter utils.OsqueryClienter) ([]map[string]string, error) {
	userFilter, pathFilter := projectscan.Filters(queryContext)
	found := scanner.DiscoverAll(ctx, clienter, userFilter, pathFilter)
	rows := make([]map[string]string, 0, len(found))
	for _, r := range found {
		rows = append(rows, publish(r))
	}
	return rows, nil
}

// The closed sets checked before a row is reported: the file a warning or a row is about, and the
// relationship, dependency_type and resolved_kind columns, and artifact_kinds in artifacts.go.
// Every value comes from a constant in this package, and the check makes that a fact rather than
// a claim.
var (
	allowedSourceFiles   = setOf(projectFiles...)
	allowedRelationships = setOf(relationshipDirectRoot, relationshipDirectWorkspace,
		relationshipIndirect)
	allowedDependencyTypes = setOf(dependencyTypeProd, dependencyTypeDev, dependencyTypeOptional)
	allowedKinds           = setOf(kindRemote, kindGit, kindLocal)
)

// sourceLockfile is the source column's value on every package row.
const sourceLockfile = "lockfile"

// setOf returns a set with the given members.
func setOf(members ...string) map[string]struct{} {
	set := make(map[string]struct{}, len(members))
	for _, member := range members {
		set[member] = struct{}{}
	}
	return set
}

// publish converts a row to the strings osquery receives, applying each column's rule.
func publish(r row) map[string]string {
	// Each package column is checked again against its grammar, which the parser already
	// applied, so its form is a fact at the point the row is reported. The columns every table of
	// this kind shares follow the rules in projectscan.PublishBase.
	published := projectscan.PublishBase(r, warnSentences, allowedSourceFiles)
	entry := r.Entry
	published["package_name"], published["version"] = "", ""
	if validName(entry.Name) && validVersion(entry.Version) {
		published["package_name"], published["version"] = entry.Name, entry.Version
	}
	published["relationship"] = projectscan.ClosedValue(entry.Relationship, allowedRelationships)
	published["dependency_type"] = projectscan.ClosedValue(entry.DependencyType,
		allowedDependencyTypes)
	groups := make([]string, 0, len(entry.Groups))
	for _, group := range entry.Groups {
		if validGroup(group) {
			groups = append(groups, group)
		}
	}
	published["dependency_groups"] = strings.Join(groups, ",")
	published["source_file"] = projectscan.ClosedValue(entry.SourceFile, allowedSourceFiles)
	published["source"] = ""
	if published["source_file"] != "" && entry.Listed() {
		published["source"] = sourceLockfile
	}
	published["lockfile_version"] = ""
	if validLockfileVersion(entry.LockfileVersion) {
		published["lockfile_version"] = entry.LockfileVersion
	}
	published["resolved_kind"] = projectscan.ClosedValue(entry.Kind, allowedKinds)
	published["resolved_host"] = ""
	if valuecheck.ValidHost(entry.Host, pythonHost) {
		published["resolved_host"] = entry.Host
	}
	published["artifact_kinds"] = projectscan.ClosedValue(entry.ArtifactKinds.String(),
		allowedArtifactKinds)
	hashes := make([]string, 0, len(entry.Hashes))
	for _, hash := range entry.Hashes {
		if validHash(hash) {
			hashes = append(hashes, hash)
		}
	}
	published["hashes_recorded"] = utils.BoolToIntString(entry.HashesRecorded)
	published["hash_count"] = strconv.Itoa(len(hashes))
	published["hashes"] = strings.Join(hashes, ",")
	return published
}
