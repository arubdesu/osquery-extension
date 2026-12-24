// Package bazel_modules implements the bazel_modules table: one row per registry module version a
// recorded project's MODULE.bazel.lock records.
//
// Bazel resolves a project's modules from a registry and runs the selected modules' module
// extensions and repository rules, Starlark code that downloads and runs tools during a fetch.
// The lock file records the SHA-256 of each registry file Bazel fetched: the MODULE.bazel of every
// version resolution considered, and the source.json of each version it selected. A row says
// which module versions a lock file pins, not what a build fetched: the lock file can lag
// MODULE.bazel, and dependencies a WORKSPACE file declares, modules with a non-registry override,
// and the lock file's module extension records are not read.
//
// Core osquery has no Bazel reader. The table never runs Bazel and never contacts a registry.
//
// Credential handling. Every column has a value from a closed set, an integer, a value checked
// against the module name, version, host or SHA-256 grammar, the account's name and identifiers
// as osquery's users table reports them, or the project path. Of a registry URL only the host is
// reported. The project path has no grammar, because a user names their directories. It is
// redacted for known token formats and must be absolute, clean and inside the home it was found
// in, or it is emptied.
package bazel_modules

import (
	"context"
	"strconv"

	"github.com/osquery/osquery-go/plugin/table"

	"github.com/macadmins/osquery-extension/pkg/projectscan"
	"github.com/macadmins/osquery-extension/pkg/utils"
)

// BazelModulesColumns returns the table schema.
func BazelModulesColumns() []table.ColumnDefinition {
	// OptimizedColumn alone keeps osquery from indexing a column, as --extensions_default_index does
	// one with no options. The scan does not narrow by these columns, so an index would cost one
	// full scan per value in an IN list.
	return []table.ColumnDefinition{
		// The module's name and the version, as the registry file URLs name them.
		table.TextColumn("module_name", table.OptimizedColumn()),
		table.TextColumn("version", table.OptimizedColumn()),
		// 1 when the lock file records this version's source.json, with a hash or as not found,
		// which Bazel fetches only for the version resolution selected, and 0 when it records
		// only the MODULE.bazel.
		// NULL when the registry file hashes were cut short before a source.json was read.
		table.IntegerColumn("selected", table.OptimizedColumn()),
		// 1 when selectedYankedVersions lists this version and it is selected, which the project
		// allows although the registry yanked it, NULL when it is not selected or a key there
		// could not be read.
		table.IntegerColumn("yanked", table.OptimizedColumn()),
		// The host of the registry, empty for a file: registry or a URL this table does not read.
		table.TextColumn("registry_host", table.OptimizedColumn()),
		// The SHA-256 the lock file records for the version's MODULE.bazel and source.json, empty
		// when it records the file as not found or has no hash for it.
		table.TextColumn("module_file_sha256", table.OptimizedColumn()),
		table.TextColumn("source_json_sha256", table.OptimizedColumn()),
		// MODULE.bazel.lock, relative to the project.
		table.TextColumn("source_file", table.OptimizedColumn()),
		// The lock file's lockFileVersion.
		table.IntegerColumn("lockfile_version", table.OptimizedColumn()),
		// Not OptimizedColumn: osquery 5.14 through 5.24.0 drops an optimized IN list when it rescans
		// the table (osquery#9230), and the rows for a named value would be missing.
		table.TextColumn("project_path", table.IndexColumn()),
		table.TextColumn("user", table.IndexColumn()),
		// Matches the uid of core osquery's per-user tables, so `JOIN users USING (uid)` works.
		table.BigIntColumn("uid", table.OptimizedColumn()),
		// The whole SID on Windows, where uid is only its last part, and the uid on macOS and Linux.
		table.TextColumn("user_id", table.OptimizedColumn()),
		// 1 when the project's lock file was read in full with nothing left out. 0 on every
		// diagnostic row.
		table.IntegerColumn("scan_complete", table.OptimizedColumn()),
		table.TextColumn("warning", table.OptimizedColumn()),
	}
}

// BazelModulesGenerate generates the table's rows.
func BazelModulesGenerate(ctx context.Context, queryContext table.QueryContext,
	socketPath string) ([]map[string]string, error) {
	return generate(ctx, queryContext, utils.SocketClienter(socketPath))
}

// generate is BazelModulesGenerate with the osquery client injected, so tests drive it through a
// mock.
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

var (
	allowedSourceFiles = map[string]struct{}{lockFile: {}}
	allowedBits        = map[string]struct{}{"1": {}, "0": {}}
)

// publish converts a row to the strings osquery receives, checking each value against its grammar
// again, which the parser already applied, so its form is a fact at the point the row is reported.
func publish(r row) map[string]string {
	columns := projectscan.PublishBase(r, warnSentences, allowedSourceFiles)
	entry := r.Entry
	for _, column := range []string{"module_name", "version", "selected", "yanked", "registry_host",
		"module_file_sha256", "source_json_sha256", "source_file", "lockfile_version"} {
		columns[column] = ""
	}
	if !entry.Listed() {
		return columns
	}
	if validModuleName(entry.Name) && validVersion(entry.Version) {
		columns["module_name"], columns["version"] = entry.Name, entry.Version
	}
	if !entry.SelectedUnknown {
		columns["selected"] = utils.BoolToIntString(entry.Selected)
	}
	columns["yanked"] = projectscan.ClosedValue(entry.Yanked, allowedBits)
	if validHost(entry.RegistryHost) {
		columns["registry_host"] = entry.RegistryHost
	}
	if lowerSHA256Re.MatchString(entry.ModuleFileSHA256) {
		columns["module_file_sha256"] = entry.ModuleFileSHA256
	}
	if lowerSHA256Re.MatchString(entry.SourceJSONSHA256) {
		columns["source_json_sha256"] = entry.SourceJSONSHA256
	}
	columns["source_file"] = lockFile
	if readLockfileVersion(entry.LockfileVersion) {
		columns["lockfile_version"] = strconv.Itoa(entry.LockfileVersion)
	}
	return columns
}
