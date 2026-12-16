// Package ruby_packages implements the ruby_packages table: one row per gem a Bundler lockfile at
// the root of a project on this host pins, Gemfile.lock or gems.locked.
//
// It is an inventory of the lockfiles Bundler writes. It does not resolve gems, contact a gem
// server or run Ruby, and its checksums are what the file states, not a verification of any
// installed gem. No core osquery table reads gems: this table reads what a project's lockfile pins,
// which exists before `bundle install` and after the installed gems are gone.
//
// A row establishes what a lockfile states, not what is installed: a lockfile can lag the Gemfile,
// a project can be installed from another lockfile, and a lockfile lists a variant of a gem for
// every platform it was resolved for, while an install picks the one for its own platform. A row
// is therefore a candidate for a gem advisory, to confirm with Bundler in that project, rather
// than proof that the version is in use.
//
// The file is read as Bundler::LockfileParser reads it at Bundler 4.1.2, and a file Bundler raises
// an error for lists nothing. A Gemfile and a .gemspec are Ruby code and are never read.
//
// Credential handling. Every column has a value from a closed set, an integer, a value checked
// against the RubyGems name, version, platform, host or checksum grammar, the account's name and
// identifiers as osquery's users table reports them, or the project path. A section's remote is
// reported as a kind and a host only, so its userinfo, path, query and fragment never reach a
// column. A user other than git, a password, a query or a known credential format in a remote is
// counted as a dropped value. The project path is the one value with no grammar, because a user
// names their directories, and it is checked as every table of this family checks it
// (projectscan.PublishedPath).
package ruby_packages

import (
	"context"

	"github.com/osquery/osquery-go/plugin/table"

	"github.com/macadmins/osquery-extension/pkg/projectscan"
	"github.com/macadmins/osquery-extension/pkg/utils"
)

// RubyPackagesColumns returns the table schema. The columns run in the order js_packages uses:
// the gem, how the lockfile records the project's dependence on it, the kind of record and the
// file it comes from, where it is fetched from, what the lockfile records to verify it, the
// project and user it was found for, and whether the file's listing is complete.
func RubyPackagesColumns() []table.ColumnDefinition {
	return []table.ColumnDefinition{
		table.TextColumn("package_name"),
		table.TextColumn("version"),
		// The platform of the spec, `ruby` for a gem with none, or a platform such as
		// `arm64-darwin` or `x86_64-linux-gnu`, as Gem::Platform#to_s writes it. Each platform
		// variant the lockfile pins is a row of its own.
		table.TextColumn("platform"),
		// direct_root when the lockfile's DEPENDENCIES lists the gem, direct_workspace when only
		// a gem from a PATH section declares it, indirect when the file has DEPENDENCIES and it is
		// neither, and empty when the file has none or a cap leaves it unknown.
		table.TextColumn("relationship"),
		// lockfile for every gem row, and empty on a diagnostic row.
		table.TextColumn("source"),
		// The lockfile the row came from, and the Bundler version its BUNDLED WITH section records.
		table.TextColumn("source_file"),
		table.TextColumn("bundler_version"),
		// remote for a GEM section with http or https servers, git, local for a PATH section or a
		// file gem server, or plugin for a PLUGIN SOURCE section, and the host of a GEM section's
		// one server or a GIT section's repository when it is in the URL allowlist.
		table.TextColumn("resolved_kind"),
		table.TextColumn("resolved_host"),
		// 1 when the lockfile's CHECKSUMS section records a checksum for the gem, 0 when it has a
		// CHECKSUMS section that records none, as for a gem from git or a path, and NULL when the
		// file has no CHECKSUMS section, which Bundler before 2.5 never writes. checksum is the
		// sha256 checksum as `sha256=<hex>`.
		table.IntegerColumn("checksum_recorded"),
		table.TextColumn("checksum"),
		table.TextColumn("project_path", table.IndexColumn(), table.OptimizedColumn()),
		table.TextColumn("user", table.IndexColumn(), table.OptimizedColumn()),
		// Matches the uid of core osquery's per-user tables, so `JOIN users USING (uid)` works. On
		// Windows osquery fills it with the last part of the SID, which two accounts can share,
		// while user_id is the whole SID. OptimizedColumn alone keeps osquery from indexing it: the
		// scan does not narrow by uid.
		table.BigIntColumn("uid", table.OptimizedColumn()),
		// The whole SID on Windows, where uid is only its last part, and the uid on macOS and Linux.
		table.TextColumn("user_id"),
		// 1 when the lockfile the row comes from was read in full with nothing left out, Bundler
		// run at the project root reads it, and the scan of its project was not stopped partway.
		// 0 on every diagnostic row.
		table.IntegerColumn("scan_complete"),
		table.TextColumn("warning"),
	}
}

// RubyPackagesGenerate generates the table's rows.
func RubyPackagesGenerate(ctx context.Context, queryContext table.QueryContext,
	socketPath string) ([]map[string]string, error) {
	return generate(ctx, queryContext, utils.SocketClienter(socketPath))
}

// generate is RubyPackagesGenerate with the osquery client injected, so tests drive it through a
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

// The closed sets checked before a row is reported. Every value comes from a constant in this
// package, and the check makes that a fact rather than a claim.
var (
	allowedSourceFiles   = map[string]struct{}{gemfileLockFile: {}, gemsLockedFile: {}}
	allowedRelationships = map[string]struct{}{relationshipDirectRoot: {},
		relationshipDirectWorkspace: {}, relationshipIndirect: {}}
	allowedKinds     = map[string]struct{}{kindRemote: {}, kindGit: {}, kindLocal: {}, kindPlugin: {}}
	allowedChecksums = map[string]struct{}{checksumYes: {}, checksumNo: {}}
)

// sourceLockfile is the source column's value for a gem a lockfile pins.
const sourceLockfile = "lockfile"

// publish converts a row to the strings osquery receives, applying each column's rule.
func publish(r row) map[string]string {
	// Each gem column is checked again against its grammar, which the parser already applied, so
	// its form is a fact at the point the row is reported. The columns every table of this kind
	// shares follow the rules in projectscan.PublishBase.
	published := projectscan.PublishBase(r, warnSentences, allowedSourceFiles)
	entry := r.Entry
	published["package_name"], published["version"], published["platform"] = "", "", ""
	if validName(entry.Name) && validVersion(entry.Version) && validPlatform(entry.Platform) {
		published["package_name"], published["version"] = entry.Name, entry.Version
		published["platform"] = entry.Platform
	}
	published["relationship"] = projectscan.ClosedValue(entry.Relationship, allowedRelationships)
	published["source_file"] = projectscan.ClosedValue(entry.SourceFile, allowedSourceFiles)
	published["source"] = ""
	if published["source_file"] != "" && entry.Listed() {
		published["source"] = sourceLockfile
	}
	published["bundler_version"] = ""
	if validVersion(entry.BundlerVersion) {
		published["bundler_version"] = entry.BundlerVersion
	}
	published["resolved_kind"] = projectscan.ClosedValue(entry.Kind, allowedKinds)
	published["resolved_host"] = ""
	if validHost(entry.Host) {
		published["resolved_host"] = entry.Host
	}
	published["checksum_recorded"] = projectscan.ClosedValue(entry.ChecksumRecorded, allowedChecksums)
	published["checksum"] = ""
	if validChecksum(entry.Checksum) {
		published["checksum"] = entry.Checksum
	}
	return published
}
