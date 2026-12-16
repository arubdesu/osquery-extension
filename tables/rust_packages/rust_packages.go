// Package rust_packages implements the rust_packages table: one row per package a project on this
// host pins in a Cargo.lock at its root.
//
// It is an inventory of the lock files Cargo writes. It does not resolve packages or contact a
// registry, and its checksums are what the file states, not a verification of any downloaded
// content. Core osquery has no table for Rust packages. The name says rust rather than cargo
// because the rows are Rust packages, as js_packages names the language its several package
// managers serve, and Cargo is the one tool that writes them.
//
// A row establishes what a lock file states, not what is built: a lock file can lag Cargo.toml, a
// project can be built from another lock file, and a package can be pinned for a target or
// feature that is never built. A row is therefore a candidate for a package advisory, to confirm
// with Cargo in that project, rather than proof that the version is in use.
//
// Credential handling. Every column has a value from a closed set, an integer, a value checked
// against the Rust package name, version, host or checksum grammar, the account's name and
// identifiers as osquery's users table reports them, or the project path. A source in a lock file
// is reported as a kind and a host only, so its userinfo, path, query and fragment never reach a
// column. A query a git reference does not explain, a password, a user name other than git or a
// known credential format in a source is counted as a dropped value. The project path is the one
// value with no grammar, because a user names their directories. It is redacted for known token
// formats and credential-named assignments and must be absolute, clean and inside the home it was
// found in, or it is emptied. A directory a user names after an opaque secret still reaches the
// column, which the table README states. A value containing a known credential format is dropped
// at parse time. The warning rows about a path a project_path constraint names contain that path
// as the query wrote it: the query writer's text, not a byte a scanned account chose.
package rust_packages

import (
	"context"

	"github.com/osquery/osquery-go/plugin/table"

	"github.com/macadmins/osquery-extension/pkg/projectscan"
	"github.com/macadmins/osquery-extension/pkg/utils"
)

// RustPackagesColumns returns the table schema. The columns run in the order js_packages uses:
// the package, how the lock file records the project's dependence on it, the kind of record and
// the file it comes from, where it is fetched from, what the lock file records to verify it, the
// project and user it was found for, and whether the project's listing is complete.
func RustPackagesColumns() []table.ColumnDefinition {
	return []table.ColumnDefinition{
		// The name as the lock file writes it, and the version it pins.
		table.TextColumn("package_name"),
		table.TextColumn("version"),
		// Always empty: a Cargo.lock writes workspace members and path dependencies alike, with no
		// source, and records no declarations, so it cannot say which packages the project
		// declares. The column is kept so a query can combine this table with js_packages and
		// python_project_packages.
		table.TextColumn("relationship"),
		// What the row's package record comes from: lockfile on every package row, empty on a
		// diagnostic row.
		table.TextColumn("source"),
		// The lock file the row came from, and the format version Cargo reads it as: 3 or 4 as
		// the file declares, 1 or 2 for a file with no version, empty when which of the two Cargo
		// reads depends on the workspace.
		table.TextColumn("source_file"),
		table.TextColumn("lockfile_version"),
		// remote (a registry), git or local (a package on this disk, or a registry on this disk),
		// and the host of the registry index or git repository when the file records one.
		table.TextColumn("resolved_kind"),
		table.TextColumn("resolved_host"),
		// 1 when the file has a checksum Cargo keeps for the package, 0 when it has none, and NULL
		// when whether Cargo keeps one depends on the workspace. checksum is the SHA-256 digest of
		// the package's .crate file in lowercase hexadecimal. recorded = 1 with no checksum is a
		// value this table could not use.
		table.IntegerColumn("checksum_recorded"),
		table.TextColumn("checksum"),
		table.TextColumn("project_path", table.IndexColumn(), table.OptimizedColumn()),
		table.TextColumn("user", table.IndexColumn(), table.OptimizedColumn()),
		// Matches the uid of core osquery's per-user tables, so `JOIN users USING (uid)` works. On
		// Windows osquery fills it with the last part of the SID, which two accounts can share,
		// while user_id is the whole SID. OptimizedColumn alone keeps osquery from indexing it, as
		// --extensions_default_index does a column with no options: the scan does not narrow by
		// uid, so an index would make `JOIN users USING (uid)` one full scan per users row, where
		// SQLite otherwise matches uid after one scan.
		table.BigIntColumn("uid", table.OptimizedColumn()),
		// The whole SID on Windows, where uid is only its last part, and the uid on macOS and Linux.
		table.TextColumn("user_id"),
		// 1 when the lock file the row comes from was read in full with nothing left out, such as
		// an entry dropped or a value not reported, and the scan of its project was not stopped
		// partway. 0 on every diagnostic row.
		table.IntegerColumn("scan_complete"),
		table.TextColumn("warning"),
	}
}

// RustPackagesGenerate generates the table's rows.
func RustPackagesGenerate(ctx context.Context, queryContext table.QueryContext,
	socketPath string) ([]map[string]string, error) {
	return generate(ctx, queryContext, utils.SocketClienter(socketPath))
}

// generate is RustPackagesGenerate with the osquery client injected, so tests drive it through a
// mock. main.go registers the table through utils.RecoverPanics, so a panic here becomes an error
// for the query rather than ending the extension process.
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
// resolved_kind column. Every value comes from a constant in this package, and the check makes
// that a fact rather than a claim.
var (
	allowedSourceFiles = setOf(projectFiles...)
	allowedKinds       = setOf(kindRemote, kindGit, kindLocal)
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
	published["relationship"] = ""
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
	if validHost(entry.Host) && published["resolved_kind"] != kindLocal {
		published["resolved_host"] = entry.Host
	}
	published["checksum_recorded"] = ""
	if published["package_name"] != "" && !entry.ChecksumUnknown {
		published["checksum_recorded"] = utils.BoolToIntString(entry.ChecksumRecorded)
	}
	published["checksum"] = ""
	if validChecksum(entry.Checksum) && entry.ChecksumRecorded && !entry.ChecksumUnknown {
		published["checksum"] = entry.Checksum
	}
	return published
}
