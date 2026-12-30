// Package php_packages implements the php_packages table: one row per package a recorded
// project's or a Composer home's composer.lock pins, one per package the project's Composer install record lists, one
// per package each Composer home's global install record lists, and one per composer.phar
// present at a project root or in a Composer home.
//
// It is an inventory of the files Composer writes. It never runs Composer or PHP, does not
// resolve packages or contact a repository, and its checksums are what the file states, not a
// verification of installed content. A row is a candidate for a package advisory, rather than
// proof that the version is in use. Confirm it by reading the file it names, or by the SHA-256 of
// a composer.phar, as a Composer command can run code the project chooses.
//
// A package of type composer-plugin or composer-installer is PHP code Composer loads and runs on
// every Composer command once it is installed and allowed (PluginManager::registerPackage in
// src/Composer/Plugin/PluginManager.php at composer/composer 2.11.4), and a global plugin runs in
// every project (PluginManager::loadInstalledPlugins). composer_plugin and plugin_allowed report
// both facts.
//
// Credential handling. Every column has a value from a closed set, an integer, a value checked
// against its grammar and the credential check, the account's name and identifiers as osquery's
// users table reports them, or the project path. A location is reported as a kind and a host
// only. The project path is redacted for known token formats and must be absolute, clean and
// inside the home it was found in, or it is emptied.
package php_packages

import (
	"context"

	"github.com/osquery/osquery-go/plugin/table"

	"github.com/macadmins/osquery-extension/pkg/projectscan"
	"github.com/macadmins/osquery-extension/pkg/utils"
	"github.com/macadmins/osquery-extension/pkg/valuecheck"
)

// PHPPackagesColumns returns the table schema, in the order go_modules uses: the package, how
// the project depends on it, where it is fetched from, whether it is a plugin and whether it runs,
// the commit it pins, the kind of record and the file it comes from, the project and user it was
// found for, what the file records to verify it, and whether the listing is complete.
//
// The scan narrows by project_path and user, so they have IndexColumn. OptimizedColumn alone keeps
// osquery from indexing every other column, as --extensions_default_index does one with no
// options: an index on a column the scan does not narrow by costs one full scan per value in an
// IN list.
func PHPPackagesColumns() []table.ColumnDefinition {
	return []table.ColumnDefinition{
		table.TextColumn("package_name", table.OptimizedColumn()),
		// The version as written, such as v6.4.3 or dev-main, empty when it is a number or a boolean.
		table.TextColumn("version", table.OptimizedColumn()),
		// The package type as written, such as library, composer-plugin or wordpress-plugin, empty
		// when the entry has none, which Composer reads as library.
		table.TextColumn("package_type", table.OptimizedColumn()),
		// Empty in this version: only composer.json records what the root package requires, and
		// its require and require-dev are not read.
		table.TextColumn("relationship", table.OptimizedColumn()),
		// prod or dev, from packages or packages-dev in a lock file and dev-package-names in an
		// install record, and empty when the file does not record it.
		table.TextColumn("dependency_type", table.OptimizedColumn()),
		// remote, git or local, and the host of the recorded URL a fresh install with the merged
		// settings takes first: the dist URL's, else the source URL's. The URL itself is never
		// reported.
		table.TextColumn("resolved_kind", table.OptimizedColumn()),
		table.TextColumn("resolved_host", table.OptimizedColumn()),
		// 1 when package_type is composer-plugin or composer-installer, in any case, 0 for any
		// other type or none, which Composer reads as library, NULL when the entry has a type
		// this table withholds and on composer.phar rows.
		table.IntegerColumn("composer_plugin", table.OptimizedColumn()),
		// On a plugin row, 1 when the merged allow-plugins allows the package, 0 when it denies it,
		// NULL when Composer would ask or stop instead, as when no pattern matches or neither
		// settings file sets allow-plugins, or when it depends on a file that could not be read
		// or modeled. NULL on every other row.
		table.IntegerColumn("plugin_allowed", table.OptimizedColumn()),
		// The source reference, or the dist reference when there is no source: a commit ID of 40 or
		// 64 hexadecimal digits, or a tag or Subversion path such as 8.x-1.5 or tags/1.16.1, which
		// can be moved to other content.
		table.TextColumn("reference", table.OptimizedColumn()),
		// lockfile, installed or phar.
		table.TextColumn("source", table.OptimizedColumn()),
		table.TextColumn("source_file", table.OptimizedColumn()),
		// The Plugin API version of the Composer that wrote a lock file.
		table.TextColumn("plugin_api_version", table.OptimizedColumn()),
		// Not OptimizedColumn: osquery 5.14 through 5.24.0 drops an optimized IN list when it
		// rescans the table (osquery#9230), so rows about a value the query names would be missing.
		table.TextColumn("project_path", table.IndexColumn()),
		table.TextColumn("user", table.IndexColumn()),
		// Matches the uid of core osquery's per-user tables.
		table.BigIntColumn("uid", table.OptimizedColumn()),
		table.TextColumn("user_id", table.OptimizedColumn()),
		// 1 when the dist records a shasum, and the SHA-1 itself.
		table.IntegerColumn("checksum_recorded", table.OptimizedColumn()),
		table.TextColumn("checksum", table.OptimizedColumn()),
		// The SHA-256 of a composer.phar present at the project root.
		table.TextColumn("phar_sha256", table.OptimizedColumn()),
		// 1 when the file the row comes from was read in full with nothing left out and the scan
		// of its project was not stopped. 0 on every diagnostic row.
		table.IntegerColumn("scan_complete", table.OptimizedColumn()),
		table.TextColumn("warning", table.OptimizedColumn()),
	}
}

// PHPPackagesGenerate generates the table's rows.
func PHPPackagesGenerate(ctx context.Context, queryContext table.QueryContext,
	socketPath string) ([]map[string]string, error) {
	return generate(ctx, queryContext, utils.SocketClienter(socketPath))
}

// generate is PHPPackagesGenerate with the osquery client injected, so tests drive it through a
// mock.
func generate(ctx context.Context, queryContext table.QueryContext,
	clienter utils.OsqueryClienter) ([]map[string]string, error) {
	userFilter, pathFilter := projectscan.Filters(queryContext)
	found := newScanner(pathFilter).DiscoverAll(ctx, clienter, userFilter, pathFilter)
	rows := make([]map[string]string, 0, len(found))
	for _, r := range found {
		rows = append(rows, publish(r))
	}
	return rows, nil
}

// The source column's values.
const (
	sourceLockfile  = "lockfile"
	sourceInstalled = "installed"
	sourcePhar      = "phar"
)

// The closed sets checked before a row is reported.
var (
	allowedSourceFiles = map[string]struct{}{manifestFile: {}, lockFile: {}, pharFile: {},
		homeConfigFile: {}, authFile: {}, installedDefaultFile: {}, installedOtherFile: {}}
	allowedSources = map[string]string{lockFile: sourceLockfile, pharFile: sourcePhar,
		installedDefaultFile: sourceInstalled, installedOtherFile: sourceInstalled}
	allowedDependencyTypes = map[string]struct{}{dependencyProd: {}, dependencyDev: {}}
	allowedKinds           = map[string]struct{}{kindRemote: {}, kindGit: {}, kindLocal: {}}
	allowedFlags           = map[string]struct{}{"0": {}, "1": {}}
)

// publish converts a row to the strings osquery receives, checking each package column against
// its grammar again so its form is a fact at the point the row is reported.
func publish(r row) map[string]string {
	published := projectscan.PublishBase(r, warnSentences, allowedSourceFiles)
	entry := r.Entry
	check := func(value string, valid func(string) bool) string {
		if value != "" && valid(value) {
			return value
		}
		return ""
	}
	published["package_name"] = check(entry.Name, validName)
	published["version"] = check(entry.Version, validVersion)
	published["package_type"] = check(entry.Type, validType)
	published["relationship"] = ""
	published["dependency_type"] = projectscan.ClosedValue(entry.DependencyType,
		allowedDependencyTypes)
	published["source_file"] = ""
	published["source"] = ""
	if entry.Listed() {
		published["source_file"] = projectscan.ClosedValue(entry.SourceFile, allowedSourceFiles)
		published["source"] = allowedSources[published["source_file"]]
	}
	published["plugin_api_version"] = check(entry.PluginAPIVersion, validPluginAPI)
	published["resolved_kind"] = projectscan.ClosedValue(entry.Kind, allowedKinds)
	published["resolved_host"] = check(entry.Host, func(host string) bool {
		return valuecheck.ValidHost(host, composerHost)
	})
	published["composer_plugin"], published["plugin_allowed"] = "", ""
	if entry.Listed() {
		published["composer_plugin"] = entry.plugin()
		if published["composer_plugin"] == "1" {
			published["plugin_allowed"] = projectscan.ClosedValue(entry.PluginAllowed, allowedFlags)
		}
	}
	published["reference"] = check(entry.Reference, validReference)
	published["checksum_recorded"] = projectscan.ClosedValue(entry.ChecksumRecorded, allowedFlags)
	published["checksum"] = check(entry.Checksum, validChecksum)
	published["phar_sha256"] = check(entry.PharSHA256, validPharSHA256)
	return published
}
