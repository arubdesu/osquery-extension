// Package ruby_packages implements the ruby_packages table: one row per gem a Bundler lockfile at
// the root of a project on this host pins, Gemfile.lock or gems.locked, and one per gem installed
// in a gem directory this table reads: in each home, a version manager's Rubies in it, each
// recorded project, and the system directories of macOS's, Homebrew's, the Linux distributions'
// and other shared Rubies.
//
// A lockfile row, source = 'lockfile', establishes what a lockfile states, not what is installed:
// a lockfile can lag the Gemfile, a project can be installed from another lockfile, and a
// lockfile lists a variant of a gem for every platform it was resolved for, while an install
// picks the one for its own platform. An installed row, source = 'installed', establishes that a
// gem's specification is in a gem directory, which is where RubyGems loads the gem's code from,
// with gem_dir naming the directory. Neither runs Ruby, resolves gems or contacts a gem server.
//
// The lockfile is read as Bundler::LockfileParser reads it at Bundler 4.1.2, and a file Bundler
// raises an error for lists nothing. An installed gem is read from the stub comment lines of its
// gem specification, as Gem::StubSpecification reads them at RubyGems 4.1.2. The file is loaded
// into memory up to its size cap, and the Ruby code below the stub lines is never parsed or run.
// A Gemfile, gems.rb and a project's own .gemspec are Ruby code and are never read.
//
// Credential handling. Every column has a value from a closed set, an integer, a value checked
// against the RubyGems name, version, platform, host or checksum grammar, the account's name and
// identifiers as osquery's users table reports them, the project path, or a gem directory. A
// section's remote is reported as a kind and a host only, so its userinfo, path, query and
// fragment never reach a column. A user other than git, a password, a query or a known credential
// format in a remote is counted as a dropped value. The project path and a gem directory in a
// home are the values with no grammar, because a user names their directories, and are checked
// as every table of this family checks a path (projectscan.PublishedPath). A system gem
// directory is checked against a path grammar. .bundle/config can contain gem server
// credentials, and only BUNDLE_PATH is kept from it.
package ruby_packages

import (
	"context"
	"time"

	"github.com/osquery/osquery-go/plugin/table"

	"github.com/macadmins/osquery-extension/pkg/fsscan"
	"github.com/macadmins/osquery-extension/pkg/projectscan"
	"github.com/macadmins/osquery-extension/pkg/utils"
)

// RubyPackagesColumns returns the table schema. The columns run in the order go_modules uses:
// the gem, how the lockfile records the project's dependence on it, where it is fetched from,
// whether its native extension was built and whether it has one, the kind of record, the file and
// gem directory it comes from and the Bundler version the lockfile records, the project and user
// it was found for, what the lockfile records to verify it, and whether the file's listing is
// complete.
//
// The scan narrows by project_path and user, so they have IndexColumn. OptimizedColumn alone keeps
// osquery from indexing every other column, as --extensions_default_index does one with no
// options: an index on a column the scan does not narrow by costs one full scan per value in an
// IN list.
func RubyPackagesColumns() []table.ColumnDefinition {
	return []table.ColumnDefinition{
		table.TextColumn("package_name", table.OptimizedColumn()),
		table.TextColumn("version", table.OptimizedColumn()),
		// The platform of the spec, `ruby` for a gem with none, or a platform such as
		// `arm64-darwin` or `x86_64-linux-gnu`, as Gem::Platform#to_s writes it. Each platform
		// variant the lockfile pins is a row of its own.
		table.TextColumn("platform", table.OptimizedColumn()),
		// direct_root when the lockfile's DEPENDENCIES lists the gem, direct_workspace when only
		// a gem from a PATH section declares it, indirect when the file has DEPENDENCIES and it is
		// neither, and empty when the file has none or a cap leaves it unknown.
		table.TextColumn("relationship", table.OptimizedColumn()),
		// remote for a GEM section with http or https servers, git, local for a PATH section or a
		// file gem server, or plugin for a PLUGIN SOURCE section, and the host of a GEM section's
		// one server or a GIT section's repository when it is in the URL allowlist.
		table.TextColumn("resolved_kind", table.OptimizedColumn()),
		table.TextColumn("resolved_host", table.OptimizedColumn()),
		// On an installed row, 1 when the gem lists native extensions and RubyGems' build marker,
		// gem.build_complete, is in the gem directory's extensions for it, 0 when it lists some and
		// none is, and NULL when it lists none, is a default gem, or the marker could not be looked
		// for. NULL on a lockfile row.
		table.IntegerColumn("extension_built", table.OptimizedColumn()),
		// On an installed row, 1 when the gem's stub line of extensions names at least one native
		// extension, which RubyGems builds when it installs a gem that is not a default gem, and 0
		// when it names none. NULL on a lockfile row, as a lockfile does not record extensions:
		// platform there tells the source gem, ruby, from a precompiled platform gem.
		table.IntegerColumn("has_extensions", table.OptimizedColumn()),
		// lockfile for a gem a lockfile pins, installed for one a gem directory has, and empty on a
		// diagnostic row.
		table.TextColumn("source", table.OptimizedColumn()),
		// The lockfile the row came from, or for an installed gem specifications or
		// specifications/default, the directory of the gem directory its specification is in, and
		// the gem directory, empty on a lockfile row.
		table.TextColumn("source_file", table.OptimizedColumn()),
		table.TextColumn("gem_dir", table.OptimizedColumn()),
		// The Bundler version the lockfile's BUNDLED WITH section records.
		table.TextColumn("bundler_version", table.OptimizedColumn()),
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
		// 1 when the lockfile's CHECKSUMS section records a checksum for the gem, or for a
		// content-addressed gem with none there each of its CONTENT ADDRESSES lines does, 0 when
		// it has a CHECKSUMS section that records none, as for a gem from git or a path, and NULL
		// when the file has no CHECKSUMS section, which Bundler before 2.5 never writes, or only
		// some of a gem's content addresses have one. checksum is the sha256 checksum as
		// `sha256=<hex>`.
		table.IntegerColumn("checksum_recorded", table.OptimizedColumn()),
		table.TextColumn("checksum", table.OptimizedColumn()),
		// 1 when the lockfile the row comes from was read in full with nothing left out, Bundler
		// run at the project root reads it, and the scan of its project was not stopped partway.
		// 0 on every diagnostic row.
		table.IntegerColumn("scan_complete", table.OptimizedColumn()),
		table.TextColumn("warning", table.OptimizedColumn()),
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
	deadline := time.Now().Add(fsscan.WalkTimeout())
	found := scanner.DiscoverAll(ctx, clienter, userFilter, pathFilter)
	rows := make([]map[string]string, 0, len(found))
	var used projectscan.Limits
	for _, r := range found {
		published := publish(r)
		rows = append(rows, published)
		if r.Entry.Listed() {
			used.Rows++
			used.Bytes += publishedBytes(published)
		}
	}
	// The system gem directories belong to no account and no project, so a query that names
	// either does not read them. They get what the accounts' rows leave of the query's caps.
	if userFilter == nil && pathFilter == nil {
		room := projectscan.Limits{Rows: collectCaps.Rows - used.Rows, Bytes: collectCaps.Bytes - used.Bytes}
		for _, r := range systemRows(ctx, deadline, room) {
			rows = append(rows, publish(r))
		}
	}
	return rows, nil
}

// publishedBytes is what a published row takes in the output, measured as projectscan.RowBytes
// measures it: two braces, a comma between columns, and each column's name and value at its
// JSONWidth, with their quotes and a colon.
func publishedBytes(published map[string]string) int {
	total := 2
	if len(published) > 1 {
		total += len(published) - 1
	}
	for column, value := range published {
		total += projectscan.JSONWidth(column) + projectscan.JSONWidth(value) + 5
	}
	return total
}

// The closed sets checked before a row is reported. Every value comes from a constant in this
// package, and the check makes that a fact rather than a claim.
var (
	allowedSourceFiles = map[string]struct{}{gemfileLockFile: {}, gemsLockedFile: {},
		bundleConfigFile: {}, specDir: {}, defaultSpecDir: {}}
	allowedRelationships = map[string]struct{}{relationshipDirectRoot: {},
		relationshipDirectWorkspace: {}, relationshipIndirect: {}}
	allowedKinds     = map[string]struct{}{kindRemote: {}, kindGit: {}, kindLocal: {}, kindPlugin: {}}
	allowedChecksums = map[string]struct{}{checksumYes: {}, checksumNo: {}}
)

// The source column's values: a gem a lockfile pins, and one a gem directory has.
const (
	sourceLockfile  = "lockfile"
	sourceInstalled = "installed"
)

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
		published["source"] = map[bool]string{false: sourceLockfile, true: sourceInstalled}[entry.Installed]
	}
	published["gem_dir"] = ""
	switch {
	case entry.SystemDir:
		published["gem_dir"] = publishedSystemDir(entry.GemDir)
	case entry.Installed:
		published["gem_dir"] = projectscan.PublishedPath(entry.GemDir, r.Home)
	}
	published["extension_built"] = projectscan.ClosedValue(entry.ExtensionBuilt, allowedChecksums)
	published["has_extensions"] = projectscan.ClosedValue(entry.HasExtensions, allowedChecksums)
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
