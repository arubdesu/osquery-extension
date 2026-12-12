// Package precommit_hooks implements the precommit_hooks table: one row per hook a project on this
// host lists in its .pre-commit-config.yaml.
//
// It is an inventory of what pre-commit's configuration pins. It does not run pre-commit or git,
// contact a repository, or read or run the executables in a hook environment.
//
// A row establishes what a configuration states, not what ran: pre-commit runs only where a user
// installed its git hook or runs it by hand, and the configuration can change before the next run.
//
// Core osquery has no pre-commit reader.
//
// Credential handling. Every column has a value from a closed set, a value checked against the
// hook id, revision, language version or host grammar, the account's name and identifiers as
// osquery's users table reports them, or the project path. A repository location is reported as a
// kind and a host only, so its user information, path, query and fragment never reach a column.
// The project path is the one value with no grammar, because a user names their directories. It is
// redacted for known token formats and credential-named assignments and must
// be absolute, clean and inside the home it was found in, or it is emptied. A value containing a
// known credential format is dropped at parse time. The warning rows about a path a project_path
// constraint names contain that path as the query wrote it: the query writer's text, not a byte a
// scanned account chose.
package precommit_hooks

import (
	"context"

	"github.com/osquery/osquery-go/plugin/table"

	"github.com/macadmins/osquery-extension/pkg/projectscan"
	"github.com/macadmins/osquery-extension/pkg/utils"
)

// PrecommitHooksColumns returns the table schema. The columns run in the order the other project
// tables use: the hook and the repository that provides it, what it runs with, the project and
// user it was found for, and whether the project's configuration was read in full.
func PrecommitHooksColumns() []table.ColumnDefinition {
	return []table.ColumnDefinition{
		table.TextColumn("hook_id"),
		// How pre-commit fetches the hook repository, remote (http or https), git (ssh), file, or
		// local or meta for hooks that need no repository, and the host it fetches from.
		table.TextColumn("repo_kind"),
		table.TextColumn("repo_host"),
		// The revision the configuration pins, as written.
		table.TextColumn("rev"),
		// The language and language_version the configuration writes for the hook, empty when it
		// takes the hook repository's.
		table.TextColumn("language"),
		table.TextColumn("language_version"),
		table.TextColumn("project_path", table.IndexColumn(), table.OptimizedColumn()),
		table.TextColumn("user", table.IndexColumn(), table.OptimizedColumn()),
		// Matches the uid of core osquery's per-user tables, so `JOIN users USING (uid)` works. On
		// Windows osquery fills it with the last part of the SID, which two accounts can share, and
		// user_id is the whole SID. OptimizedColumn alone keeps osquery from indexing it, as
		// --extensions_default_index does a column with no options: the scan does not narrow by
		// uid, so an index would make `JOIN users USING (uid)` one full scan per users row, where
		// SQLite otherwise matches uid after one scan.
		table.BigIntColumn("uid", table.OptimizedColumn()),
		// The whole SID on Windows, where uid is only its last part, and the uid on macOS and Linux.
		table.TextColumn("user_id"),
		// 1 when the project's configuration was read in full. 0 on every diagnostic row.
		table.IntegerColumn("scan_complete"),
		table.TextColumn("warning"),
	}
}

// PrecommitHooksGenerate generates the table's rows.
func PrecommitHooksGenerate(ctx context.Context, queryContext table.QueryContext,
	socketPath string) ([]map[string]string, error) {
	return generate(ctx, queryContext, utils.SocketClienter(socketPath))
}

// generate is PrecommitHooksGenerate with the osquery client injected, so tests drive it through
// a mock. main.go registers the table through utils.RecoverPanics, so a panic here becomes an
// error for the query rather than ending the extension process.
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

// The closed sets checked before a row is reported: the file a warning is about, and the kind and
// language columns. Each value comes from a constant in this package, and the check makes that a
// fact rather than a claim.
var (
	allowedSourceFiles = map[string]struct{}{configFile: {}}
	allowedKinds       = map[string]struct{}{kindRemote: {}, kindGit: {}, kindFile: {},
		kindLocal: {}, kindMeta: {}}
)

// publish converts a row to the strings osquery receives, applying each column's rule.
func publish(r row) map[string]string {
	// Each column is checked again against its grammar, which the parser already applied, so its
	// form is a fact at the point the row is reported. The columns every table of this kind shares
	// follow the rules in projectscan.PublishBase.
	published := projectscan.PublishBase(r, warnSentences, allowedSourceFiles)
	entry := r.Entry
	published["hook_id"], published["rev"] = "", ""
	published["repo_host"], published["language_version"] = "", ""
	if validHookID(entry.HookID) {
		published["hook_id"] = entry.HookID
	}
	if validRev(entry.Rev) {
		published["rev"] = entry.Rev
	}
	if validHost(entry.RepoHost) {
		published["repo_host"] = entry.RepoHost
	}
	if validLanguageVersion(entry.LanguageVersion) {
		published["language_version"] = entry.LanguageVersion
	}
	published["repo_kind"] = projectscan.ClosedValue(entry.RepoKind, allowedKinds)
	published["language"] = projectscan.ClosedValue(entry.Language, languages)
	return published
}
