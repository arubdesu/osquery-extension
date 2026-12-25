// Package precommit_hooks implements the precommit_hooks table: one row per hook a project on this
// host lists in its .pre-commit-config.yaml, and one per hook environment, or hook repository with
// none, in each account's pre-commit cache.
//
// It is an inventory of what pre-commit's configuration pins and what pre-commit has cloned and
// installed. It does not run pre-commit or git, contact a repository, or read or run the
// executables in a hook environment.
//
// A configuration row establishes what a configuration states, not what ran: pre-commit runs only
// where a user installed its git hook or runs it by hand, and the configuration can change before
// the next run. A cache row establishes that pre-commit cloned a repository at a revision for this
// account, and installed the environment it names, not that a configuration still uses it.
// `pre-commit gc` removes clones no recorded configuration uses.
//
// Core osquery has no pre-commit reader.
//
// Credential handling. Every column has a value from a closed set, a value checked against the
// hook id, revision, language version, host or commit grammar, the account's name and identifiers
// as osquery's users table reports them, or a path. A repository location is reported as a kind
// and a host only, so its user information, path, query and fragment never reach a column. The
// project path and the clone path are the values with no grammar, because a user names their
// directories. Each is redacted for known token formats and credential-named assignments and must
// be absolute, clean and inside the home it was found in, or it is emptied. A value containing a
// known credential format is dropped at parse time. The warning rows about a path a project_path
// constraint names contain that path as the query wrote it: the query writer's text, not a byte a
// scanned account chose.
package precommit_hooks

import (
	"context"
	"path/filepath"

	"github.com/osquery/osquery-go/plugin/table"

	"github.com/macadmins/osquery-extension/pkg/projectscan"
	"github.com/macadmins/osquery-extension/pkg/utils"
	"github.com/macadmins/osquery-extension/pkg/valuecheck"
)

// PrecommitHooksColumns returns the table schema. The columns run in the order the other project
// tables use: the hook and the repository that provides it, what it runs with, where it was found
// and for which user, and whether the row's file was read in full.
//
// The scan narrows by project_path and user, so they have IndexColumn. OptimizedColumn alone keeps
// osquery from indexing every other column, as --extensions_default_index does one with no
// options: an index on a column the scan does not narrow by costs one full scan per value in an
// IN list.
func PrecommitHooksColumns() []table.ColumnDefinition {
	return []table.ColumnDefinition{
		// The hook's id, empty on a cache row: the cache records repositories, not hooks.
		table.TextColumn("hook_id", table.OptimizedColumn()),
		// How pre-commit fetches the hook repository, remote (http or https), git (ssh), file, or
		// local or meta for hooks that need no repository, and the host the configured location
		// names, before git applies any url.<base>.insteadOf rewrite, which can fetch from
		// another host.
		table.TextColumn("repo_kind", table.OptimizedColumn()),
		table.TextColumn("repo_host", table.OptimizedColumn()),
		// The revision the configuration pins, as written, or that pre-commit fetched into the
		// cache, as git names it, so `refs/heads/main` in a configuration is `main` on its cache
		// row, and on a cache row the commit it checked out.
		table.TextColumn("rev", table.OptimizedColumn()),
		table.TextColumn("commit_id", table.OptimizedColumn()),
		// The language and language_version a configuration writes for the hook, empty when it
		// takes the hook repository's, or those of a cached hook environment.
		table.TextColumn("language", table.OptimizedColumn()),
		table.TextColumn("language_version", table.OptimizedColumn()),
		// config for a configuration's hook, cache for a repository in pre-commit's cache.
		table.TextColumn("source", table.OptimizedColumn()),
		// The clone's directory in pre-commit's cache, on a cache row and a warning about it.
		table.TextColumn("cache_path", table.OptimizedColumn()),
		// Not OptimizedColumn: osquery 5.14 through 5.24.0 drops an optimized IN list when it
		// rescans the table (osquery#9230), so rows about a value the query names would be missing.
		table.TextColumn("project_path", table.IndexColumn()),
		// 1 when the project's folder has an entry named .git, 0 when it has none, and NULL on a
		// cache row, on a warning row and when that could not be checked: an INTEGER column osquery
		// has no value for is NULL, never an empty string. pre-commit reads the configuration at the
		// top of the git repository it runs in, unless --config names another.
		table.IntegerColumn("at_repository_root", table.OptimizedColumn()),
		table.TextColumn("user", table.IndexColumn()),
		// Matches the uid of core osquery's per-user tables, so `JOIN users USING (uid)` works. On
		// Windows osquery fills it with the last part of the SID, which two accounts can share, and
		// user_id is the whole SID.
		table.BigIntColumn("uid", table.OptimizedColumn()),
		// The whole SID on Windows, where uid is only its last part, and the uid on macOS and Linux.
		table.TextColumn("user_id", table.OptimizedColumn()),
		// 1 when the row's own files were read in full: the project's configuration, or the clone's
		// git files and directory. 0 on every diagnostic row.
		table.IntegerColumn("scan_complete", table.OptimizedColumn()),
		table.TextColumn("warning", table.OptimizedColumn()),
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

// The closed sets checked before a row is reported: the file a warning is about, and the source,
// kind and language columns. Each value comes from a constant in this package, and the check
// makes that a fact rather than a claim.
var (
	allowedSourceFiles = map[string]struct{}{configFile: {}, fetchHeadFile: {}, headFile: {},
		gitConfigFile: {}}
	allowedSources = map[string]struct{}{sourceConfig: {}, sourceCache: {}}
	allowedKinds   = map[string]struct{}{kindRemote: {}, kindGit: {}, kindFile: {},
		kindLocal: {}, kindMeta: {}}
	allowedAtRepositoryRoot = map[string]struct{}{"0": {}, "1": {}}
)

// publish converts a row to the strings osquery receives, applying each column's rule.
func publish(r row) map[string]string {
	// Each column is checked again against its grammar, which the parser already applied, so its
	// form is a fact at the point the row is reported. The columns every table of this kind shares
	// follow the rules in projectscan.PublishBase.
	published := projectscan.PublishBase(r, warnSentences, allowedSourceFiles)
	entry := r.Entry
	published["hook_id"], published["rev"], published["commit_id"] = "", "", ""
	published["repo_host"], published["language_version"] = "", ""
	if validHookID(entry.HookID) {
		published["hook_id"] = entry.HookID
	}
	if validRev(entry.Rev) {
		published["rev"] = entry.Rev
	}
	if commitRe.MatchString(entry.Commit) {
		published["commit_id"] = entry.Commit
	}
	if valuecheck.ValidHost(entry.RepoHost, precommitHost) {
		published["repo_host"] = entry.RepoHost
	}
	if validLanguageVersion(entry.LanguageVersion) {
		published["language_version"] = entry.LanguageVersion
	}
	published["repo_kind"] = projectscan.ClosedValue(entry.RepoKind, allowedKinds)
	published["language"] = projectscan.ClosedValue(entry.Language, languages)
	published["source"] = projectscan.ClosedValue(entry.Source, allowedSources)
	published["at_repository_root"] = projectscan.ClosedValue(r.Project.AtRepositoryRoot,
		allowedAtRepositoryRoot)
	published["cache_path"] = publishedCachePath(entry.CachePath, r.Home)
	return published
}

// publishedCachePath applies the project path's rule to a clone's directory, and also requires
// its last component to be a name pre-commit gives a clone.
func publishedCachePath(path, home string) string {
	if !cloneNameRe.MatchString(filepath.Base(path)) {
		return ""
	}
	return projectscan.PublishedPath(path, home)
}
