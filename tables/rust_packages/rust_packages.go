// Package rust_packages implements the rust_packages table: one row per package a project on this
// host pins in a Cargo.lock at its root, and one per package `cargo install` recorded in a home's
// .cargo, with the executables it installed and how it was built.
//
// It is an inventory of the files Cargo writes. It does not resolve packages or contact a
// registry, and its checksums are what the file states, not a verification of any downloaded
// content. Core osquery has no table for Rust packages. The name says rust rather than cargo
// because the rows are Rust packages, as js_packages names the language its several package
// managers serve, and Cargo is the one tool that writes them.
//
// A lock file row establishes what a lock file states, not what is built: a lock file can lag
// Cargo.toml, a project can be built from another lock file, and a package can be pinned for a
// target or feature that is never built. A row is therefore a candidate for a package advisory,
// rather than proof that the version is in use. Confirm it by reading the lock file, as a Cargo
// command can run a program the project chooses. An installed row establishes what Cargo recorded
// it installed, not that the executables are still on disk unchanged.
//
// Credential handling. Every column has a value from a closed set, an integer, a value checked
// against the Rust package name, version, host, checksum, executable, profile, target or
// feature grammar, the account's name and identifiers as osquery's users table reports them, or
// the project path. A source in a lock file or install record is reported as a kind and a host
// only, so its userinfo, path, query and fragment never reach a column. A query a git reference
// does not explain, a password, a user name other than git or a known credential format in a
// source is counted as a dropped value. The project path is the one
// value with no grammar, because a user names their directories. It is redacted for known token
// formats and credential-named assignments and must be absolute, clean and inside the home it was
// found in, or it is emptied. A directory a user names after an opaque secret still reaches the
// column, which the table README states. A value containing a known credential format is dropped
// at parse time. The warning rows about a path a project_path constraint names contain that path
// as the query wrote it: the query writer's text, not a byte a scanned account chose.
package rust_packages

import (
	"context"
	"slices"
	"strings"

	"github.com/osquery/osquery-go/plugin/table"

	"github.com/macadmins/osquery-extension/pkg/projectscan"
	"github.com/macadmins/osquery-extension/pkg/utils"
	"github.com/macadmins/osquery-extension/pkg/valuecheck"
)

// RustPackagesColumns returns the table schema. The columns run in the order go_modules uses:
// the package, how the lock file records the project's dependence on it, where it is fetched
// from, whether it runs code at build, what an install put on disk and how it was built, the kind
// of record and the file it comes from, the project and user it was found for, what the lock file
// records to verify it, and whether the project's listing is complete.
//
// The scan narrows by project_path and user, so they have IndexColumn. OptimizedColumn alone keeps
// osquery from indexing every other column, as --extensions_default_index does one with no
// options: an index on a column the scan does not narrow by costs one full scan per value in an
// IN list.
func RustPackagesColumns() []table.ColumnDefinition {
	return []table.ColumnDefinition{
		// The name as the lock file writes it, and the version it pins.
		table.TextColumn("package_name", table.OptimizedColumn()),
		table.TextColumn("version", table.OptimizedColumn()),
		// On a lock file row: direct_root when the root package declares the package,
		// direct_workspace when only another workspace member does, and indirect otherwise. Empty
		// when the manifests do not establish it, and on an installed row.
		table.TextColumn("relationship", table.OptimizedColumn()),
		// For a package a workspace member declares: prod, optional, build or dev, from the
		// manifest tables that declare it, the first of these when there are several. Empty for an
		// indirect package and when the manifests do not establish it.
		table.TextColumn("dependency_type", table.OptimizedColumn()),
		// remote (a registry), git or local (a package on this disk, or a registry on this disk),
		// and the host of the registry index or git repository when the file records one.
		table.TextColumn("resolved_kind", table.OptimizedColumn()),
		table.TextColumn("resolved_host", table.OptimizedColumn()),
		// On a lock file row of a crates.io package: 1 when the package's Cargo.toml, extracted in
		// the home's .cargo, gives it a build script or makes it a proc-macro library, code Cargo
		// runs on this computer while it builds the project, 0 when it gives neither, and NULL when
		// no such manifest was read or it does not establish either. NULL on every other row.
		table.IntegerColumn("runs_at_build", table.OptimizedColumn()),
		// On an installed row: the executables .crates.toml records the install put in the install
		// root's bin folder, sorted and joined by commas, empty when which list Cargo reads is not
		// established. Then how .crates2.json records the package was built: the profile, the
		// target triple when recorded, the features named with --features, sorted and joined by
		// commas, and whether --all-features and --no-default-features were given. These are empty,
		// and the two integers NULL, when .crates2.json has no record Cargo keeps for the package,
		// and on every lock file row.
		table.TextColumn("binaries", table.OptimizedColumn()),
		table.TextColumn("install_profile", table.OptimizedColumn()),
		table.TextColumn("install_target", table.OptimizedColumn()),
		table.TextColumn("install_features", table.OptimizedColumn()),
		table.IntegerColumn("install_all_features", table.OptimizedColumn()),
		table.IntegerColumn("install_no_default_features", table.OptimizedColumn()),
		// What the row's package record comes from: lockfile for a project's Cargo.lock, installed
		// for a package .crates.toml in a home's .cargo lists, empty on a diagnostic row.
		table.TextColumn("source", table.OptimizedColumn()),
		// The lock file the row came from, and the format version Cargo reads it as: 3 or 4 as
		// the file declares, 1 or 2 for a file with no version, empty when which of the two Cargo
		// reads depends on the workspace.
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
		// 1 when the file has a checksum Cargo keeps for the package, 0 when it has none, and NULL
		// when whether Cargo keeps one depends on the workspace. checksum is the SHA-256 digest of
		// the package's .crate file in lowercase hexadecimal. recorded = 1 with no checksum is a
		// value this table could not use.
		table.IntegerColumn("checksum_recorded", table.OptimizedColumn()),
		table.TextColumn("checksum", table.OptimizedColumn()),
		// 1 when the lock file the row comes from was read in full with nothing left out, such as
		// an entry dropped or a value not reported, and the scan of its project was not stopped
		// partway. 0 on every diagnostic row.
		table.IntegerColumn("scan_complete", table.OptimizedColumn()),
		table.TextColumn("warning", table.OptimizedColumn()),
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
	allowedSourceFiles = setOf(append(slices.Clone(projectFiles), installRecordFile,
		installDetailsFile)...)
	allowedKinds           = setOf(kindRemote, kindGit, kindLocal)
	allowedRelationships   = setOf(relationshipDirectRoot, relationshipDirectWorkspace, relationshipIndirect)
	allowedDependencyTypes = setOf(dependencyTypeProd, dependencyTypeOptional, dependencyTypeBuild,
		dependencyTypeDev)
)

// The source column's values on a lock file row and an installed row.
const (
	sourceLockfile  = "lockfile"
	sourceInstalled = "installed"
)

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
	published["source_file"] = projectscan.ClosedValue(entry.SourceFile, allowedSourceFiles)
	published["source"] = ""
	switch {
	case published["source_file"] == "" || !entry.Listed():
	case entry.Installed && published["source_file"] == installRecordFile:
		published["source"] = sourceInstalled
	case !entry.Installed && published["source_file"] == cargoLockFile:
		published["source"] = sourceLockfile
	}
	published["relationship"], published["dependency_type"] = "", ""
	if published["source"] == sourceLockfile {
		published["relationship"] = projectscan.ClosedValue(entry.Relationship, allowedRelationships)
		published["dependency_type"] = projectscan.ClosedValue(entry.DependencyType, allowedDependencyTypes)
	}
	published["lockfile_version"] = ""
	if validLockfileVersion(entry.LockfileVersion) && !entry.Installed {
		published["lockfile_version"] = entry.LockfileVersion
	}
	published["resolved_kind"] = projectscan.ClosedValue(entry.Kind, allowedKinds)
	published["resolved_host"] = ""
	if valuecheck.ValidHost(entry.Host, cargoHost) && published["resolved_kind"] != kindLocal {
		published["resolved_host"] = entry.Host
	}
	published["runs_at_build"] = ""
	if published["source"] == sourceLockfile && published["package_name"] != "" && entry.BuildKnown {
		published["runs_at_build"] = utils.BoolToIntString(entry.RunsAtBuild)
	}
	published["checksum_recorded"] = ""
	if published["package_name"] != "" && !entry.ChecksumUnknown {
		published["checksum_recorded"] = utils.BoolToIntString(entry.ChecksumRecorded)
	}
	published["checksum"] = ""
	if validChecksum(entry.Checksum) && entry.ChecksumRecorded && !entry.ChecksumUnknown {
		published["checksum"] = entry.Checksum
	}
	publishInstall(published, entry)
	return published
}

// publishInstall sets the install columns, each checked again against its grammar: a list is
// reported only when every member passes.
func publishInstall(published map[string]string, entry lockEntry) {
	for _, column := range []string{"binaries", "install_profile", "install_target",
		"install_features", "install_all_features", "install_no_default_features"} {
		published[column] = ""
	}
	if published["source"] != sourceInstalled {
		return
	}
	if entry.BinariesKnown && len(entry.Binaries) <= maxBinaries &&
		!slices.ContainsFunc(entry.Binaries, func(name string) bool { return !validBinary(name) }) {
		published["binaries"] = strings.Join(entry.Binaries, ",")
	}
	if !entry.Details {
		return
	}
	if validProfile(entry.Profile) {
		published["install_profile"] = entry.Profile
	}
	if validTarget(entry.Target) {
		published["install_target"] = entry.Target
	}
	if entry.FeaturesKnown && len(entry.Features) <= maxFeatures &&
		!slices.ContainsFunc(entry.Features, func(name string) bool { return !validFeature(name) }) {
		published["install_features"] = strings.Join(entry.Features, ",")
	}
	published["install_all_features"] = utils.BoolToIntString(entry.AllFeatures)
	published["install_no_default_features"] = utils.BoolToIntString(entry.NoDefaultFeatures)
}
