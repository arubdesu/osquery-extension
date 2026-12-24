// Package java_packages implements the java_packages table: one row per module a project on this
// host locks in a Gradle lock file at its root, and one per file Gradle downloaded into a home's
// Gradle cache, with the SHA-1 Gradle names its folder after.
//
// It is an inventory of the files Gradle writes. It never runs Gradle, Java or a build script,
// never contacts a repository and never opens or hashes a cached file, so a cache row's SHA-1 is
// what Gradle computed when it downloaded the file, not a verification. Core osquery has no table
// for Java dependencies. The name says java rather than gradle because the rows are Maven
// coordinates, as js_packages and rust_packages name the language, and Maven's local repository
// can be a later source.
//
// A lock file row establishes what a lock file states, not what a build resolved: Gradle uses a
// lock file only for configurations the build locks, and a lock file can lag the build scripts. A
// cache row establishes that Gradle downloaded the file for this account, not that any build on
// this computer still uses it.
//
// Credential handling. Every column has a value from a closed set, a value checked against the
// group, module, version, lock ID, file name or SHA-1 grammar, the account's name and identifiers
// as osquery's users table reports them, or the project path. A value containing a known
// credential format is dropped and counted, an account's name included. The project path is the one value with no grammar,
// because a user names their directories. It is redacted for known token formats and
// credential-named assignments and must be absolute, clean and inside the home it was found in,
// or it is emptied. The warning rows about a path a project_path constraint names contain that
// path as the query wrote it, and those under a group_id or artifact_id constraint contain a
// group and module it names: the query writer's text, not a byte a scanned account chose.
package java_packages

import (
	"context"
	"path/filepath"
	"slices"
	"sort"
	"strings"

	"github.com/osquery/osquery-go/plugin/table"

	"github.com/macadmins/osquery-extension/pkg/projectscan"
	"github.com/macadmins/osquery-extension/pkg/redact"
	"github.com/macadmins/osquery-extension/pkg/utils"
)

// JavaPackagesColumns returns the table schema. The columns run in the order rust_packages uses:
// the package, how the lock file records the project's dependence on it, the kind of record and
// the file it comes from, whether it runs at build, what identifies the downloaded file, the
// project and user it was found for, and whether the listing is complete.
//
// The scan narrows by project_path, user, group_id and artifact_id, so they have IndexColumn, and
// group_id and artifact_id have OptimizedColumn too, so a list of packages is one scan.
// OptimizedColumn alone keeps osquery from indexing every other column, as
// --extensions_default_index does one with no options: an index on a column the scan does not
// narrow by costs one full scan per value in an IN list.
func JavaPackagesColumns() []table.ColumnDefinition {
	return []table.ColumnDefinition{
		// The module's group and name, as the lock file or the cache folders write them. A
		// group_id or artifact_id constraint narrows the cache listing to the folders it names
		// and labels the diagnostic rows with a value it names (see generate).
		// These two alone have both options, since a query for a long list of packages is the
		// likely one: OptimizedColumn passes a whole IN list to one scan, where IndexColumn alone
		// is one scan and one copy of the diagnostic rows for each value. The cost is on osquery
		// 5.14 through 5.24.0, which drops the list when it rescans the table (osquery#9230). A
		// later scan then reads the whole cache, so it can reach a cap before a named group and
		// miss its packages, and its diagnostic rows have no label, so SQLite drops the warning.
		// The README gives the form of the query that is one scan and keeps the list.
		table.TextColumn("group_id", table.IndexColumn(), table.OptimizedColumn()),
		table.TextColumn("artifact_id", table.IndexColumn(), table.OptimizedColumn()),
		// The exact version the lock file pins or the cache folder names.
		table.TextColumn("version", table.OptimizedColumn()),
		// On a lock file row: the lock IDs the entry is locked for, which are configuration
		// names, sorted and joined by commas, such as compileClasspath,runtimeClasspath. Empty
		// when one is outside the lock ID grammar, and on a cache row.
		table.TextColumn("configurations", table.OptimizedColumn()),
		// What the row comes from: lockfile for a project's lock file, cache for a file in the
		// home's Gradle cache, empty on a diagnostic row.
		table.TextColumn("source", table.OptimizedColumn()),
		// The lock file the row came from, relative to the project, or
		// .gradle/caches/modules-2/files-2.1, relative to the home.
		table.TextColumn("source_file", table.OptimizedColumn()),
		// 1 on a row of a buildscript- or settings- lock file, which lock the classpath Gradle
		// loads build logic from, and on a cache row of a plugin marker module, <id>:<id>.gradle.plugin,
		// which the plugins {} block resolves. NULL on every other row, as the table does not
		// establish whether the module runs at build.
		table.IntegerColumn("runs_at_build", table.OptimizedColumn()),
		// On a cache row: the file's name, such as log4j-core-2.17.1.jar, and the SHA-1 of its
		// content as its folder's name states it, 40 lowercase hexadecimal digits with the
		// leading zeros Gradle removes restored. Empty on a lock file row.
		table.TextColumn("file_name", table.OptimizedColumn()),
		table.TextColumn("file_sha1", table.OptimizedColumn()),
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
		// 1 when the lock file the row comes from was read in full with nothing left out, or,
		// on a cache row, when every folder that contains the file was listed in full, and the
		// scan was not stopped partway. 0 on every diagnostic row.
		table.IntegerColumn("scan_complete", table.OptimizedColumn()),
		table.TextColumn("warning", table.OptimizedColumn()),
	}
}

// JavaPackagesGenerate generates the table's rows.
func JavaPackagesGenerate(ctx context.Context, queryContext table.QueryContext,
	socketPath string) ([]map[string]string, error) {
	return generate(ctx, queryContext, utils.SocketClienter(socketPath))
}

// generate is JavaPackagesGenerate with the osquery client injected, so tests drive it through a
// mock. main.go registers the table through utils.RecoverPanics, so a panic here becomes an error
// for the query rather than ending the extension process.
//
// A group_id or artifact_id constraint narrows the cache listing to the folders it names. SQLite
// applies the constraint to every row the generator returns, so a diagnostic row, whose group_id
// and artifact_id are empty, is returned once with the group and module that namedCoordinates
// chooses, which every term osquery passes keeps, and the query still shows why its answer may be
// short. When no value is certain to pass every term, the column stays empty, and it is empty
// on every diagnostic row of a query without either constraint. One copy, not one
// for each named pair, keeps the rows returned within the scan's caps whatever the number of
// values the query names.
func generate(ctx context.Context, queryContext table.QueryContext,
	clienter utils.OsqueryClienter) ([]map[string]string, error) {
	userFilter, pathFilter := projectscan.Filters(queryContext)
	groups, groupLabel := namedCoordinates(queryContext, "group_id")
	modules, moduleLabel := namedCoordinates(queryContext, "artifact_id")
	scan := scanner
	scan.HomeRows = func(scope projectscan.HomeScope) []row { return cacheRows(scope, groups, modules) }
	found := scan.DiscoverAll(ctx, clienter, userFilter, pathFilter)
	// unread is the accounts whose cache may not have been read in full: a home that could not
	// be read, or a stop for the time budget, a cancellation or an output cap. A finding about
	// another project in the home, such as one that could not be opened, also has an empty
	// project_path but leaves the cache read.
	unread := map[string]struct{}{}
	for _, r := range found {
		if _, stop := homeUnreadCodes[r.Warning.Code]; stop && r.ProjectPath == "" {
			unread[r.User] = struct{}{}
		}
	}
	rows := make([]map[string]string, 0, len(found))
	emit := func(published map[string]string) {
		if published["warning"] != "" {
			if (groups != nil && len(groups) == 0) || (modules != nil && len(modules) == 0) {
				return
			}
			published["group_id"], published["artifact_id"] = groupLabel, moduleLabel
		}
		rows = append(rows, published)
	}
	// withheld is the accounts whose name publish withheld, each reported once by its
	// identifiers.
	var withheld []row
	seen := map[[2]string]struct{}{}
	for _, r := range found {
		if _, homeFinding := unread[r.User]; !homeFinding && narrowedCacheWithoutRows(r, groups, modules) {
			continue
		}
		published := publish(r)
		if account := [2]string{r.UID, r.UserID}; r.User != "" && published["user"] == "" {
			if _, reported := seen[account]; !reported {
				seen[account] = struct{}{}
				withheld = append(withheld, row{UID: r.UID, UserID: r.UserID,
					Warning: projectscan.Warning{Code: warnAccountNameDropped}})
			}
		}
		emit(published)
	}
	for _, r := range withheld {
		emit(publish(r))
	}
	return rows, nil
}

// homeUnreadCodes is the scan's warning codes after which a home's files-2.1 folder may not
// have been read in full.
var homeUnreadCodes = map[projectscan.Code]struct{}{
	projectscan.WarnHomeUnreadable:         {},
	projectscan.WarnBudgetExhaustedPreHome: {},
	projectscan.WarnBudgetExhaustedInHome:  {},
	projectscan.WarnCancelledPreHome:       {},
	projectscan.WarnCancelledInHome:        {},
	projectscan.WarnRowLimitPreHome:        {},
	projectscan.WarnRowLimitInHome:         {},
	projectscan.WarnOutputSizePreHome:      {},
	projectscan.WarnOutputSizeInHome:       {},
}

// narrowedCacheWithoutRows reports whether r is the project_path_without_rows row for a home's
// files-2.1 folder that a project_path constraint names, under a group_id or artifact_id
// constraint. A cache that was read and has no file of the named groups and modules, or that is
// absent, has no row to return, and a cache that was not read in full returns its own warning
// rows, so the row would only say the folder has no lock files. generate keeps the row for an
// account whose home was not read or whose scan stopped, as that finding's project_path is
// empty and the row is then the only one with the named path.
func narrowedCacheWithoutRows(r row, groups, modules []string) bool {
	return (groups != nil || modules != nil) && r.Warning.Code == projectscan.WarnNamedPathNoRows &&
		r.Home != "" && r.ProjectPath == filepath.Join(r.Home, filepath.FromSlash(cacheFolder))
}

// namedCoordinates returns the values equality constraints on column name that a row can have,
// as foldName compares them, sorted, and the value a diagnostic row reports in the column. It
// returns nil when the query does not constrain the column to equality, or when the empty value
// and values of spaces alone are named at least as many times as any one value is, so that every
// term can keep a diagnostic row's own empty value, and the diagnostic rows of every folder are
// returned. The label still applies then, as a term can name a space where a row's empty value
// fails it under BINARY. A value that
// differs only in ASCII case from no name in the grammar once its trailing spaces are removed
// matches no folder by any collation foldName covers, so a constraint that names only such values
// gives an empty list, and the cache is not listed. A value that only the credential check
// refuses is in the list, as NOCASE can match it to a folder whose name passes.
//
// osquery passes each = term on the column, and each value of an IN list, to the table as one
// equality constraint, without the term it came from or the collation that compares it
// (xBestIndex and xFilter in osquery/sql/virtual_table.cpp at 5.24.1). The label is a value that
// every term keeps whenever a row can pass them all, under BINARY, NOCASE or RTRIM:
//
//   - A term keeps a row only when it names a value of the row's group, the values foldName makes
//     equal to the row's, so there are at most as many terms as values named in that group.
//   - SQLite builds an IN list into an index, which has each value once, so a term names a value
//     at most once, and a value named as many times as there are terms is named by every term.
//
// So a value without trailing spaces is the label when every value named in its group is that
// value once trailing spaces are removed, and the value itself is named at least as many times as
// the values of any other group. A row of another group that passes every term then passes terms
// that each name the label, and a row of the label's group passes a term only through the label
// or, under RTRIM, the label with trailing spaces, which the label passes too. A value that
// foldName makes equal to no name in the grammar, such as bad/1, matches no row, so it is in no
// group, and group_id IN ('bad/1', 'BAD/1', 'A') labels A. There are at least as many terms as
// the most times one value is named, so a group with fewer values named has none in some term,
// and no row of it passes every term, so it is left out of both conditions:
// group_id COLLATE RTRIM IN ('A ', 'B') AND group_id COLLATE RTRIM = 'A ' gives B once and A twice,
// and labels A.
// group_id IN ('A', 'B') AND group_id = 'B' gives A once and B twice, and labels B. The first such
// value in sorted order is the label. When there is none, no value is certain to pass every term,
// as the table does not see the collations: group_id = 'A' AND group_id COLLATE NOCASE = 'a' keeps
// only A, and the reverse only a, so the label is empty and SQLite drops the diagnostic rows.
func namedCoordinates(queryContext table.QueryContext, column string) (folded []string, label string) {
	if utils.EqualityConstraints(queryContext, column) == nil {
		return nil, ""
	}
	// named counts each value as the query wrote it. A group is the values foldName makes equal,
	// with the number named and the one spelling they have once trailing spaces are removed, or
	// mixed when they have more than one.
	type group struct {
		size     int
		spelling string
		mixed    bool
	}
	named := map[string]int{}
	groups := map[string]*group{}
	// fewestTerms is the most times one value is named, which no term names twice.
	var fewestTerms int
	for _, constraint := range queryContext.Constraints[column].Constraints {
		value := constraint.Expression
		named[value]++
		fewestTerms = max(fewestTerms, named[value])
		trimmed := strings.TrimRight(value, " ")
		if trimmed != "" && !foldableCoordinate(trimmed) {
			continue
		}
		entry := groups[foldName(value)]
		if entry == nil {
			entry = &group{spelling: trimmed}
			groups[foldName(value)] = entry
		}
		entry.size++
		entry.mixed = entry.mixed || trimmed != entry.spelling
	}
	// The two largest groups give the largest group other than any one group. A group with fewer
	// values than fewestTerms has no row that passes every term.
	var largest, second int
	var largestKey string
	var candidates []string
	for key, entry := range groups {
		if entry.size < fewestTerms {
			continue
		}
		switch {
		case entry.size > largest:
			largest, second, largestKey = entry.size, largest, key
		case entry.size > second:
			second = entry.size
		}
		if !entry.mixed && (entry.spelling == "" || validCoordinate(entry.spelling)) {
			candidates = append(candidates, entry.spelling)
		}
	}
	sort.Strings(candidates)
	for _, candidate := range candidates {
		other := largest
		if foldName(candidate) == largestKey {
			other = second
		}
		if named[candidate] >= other {
			label = candidate
			break
		}
	}
	// A diagnostic row's own value is empty. When the empty value and values of spaces alone are
	// named at least as many times as any one value is, every term can name one of them, and SQLite
	// can keep the diagnostic row of any folder, so the whole cache is listed.
	if empty := groups[""]; empty != nil && empty.size >= fewestTerms {
		return nil, label
	}
	folded = []string{}
	for value := range named {
		if trimmed := strings.TrimRight(value, " "); trimmed != "" && foldableCoordinate(trimmed) {
			folded = append(folded, foldName(trimmed))
		}
	}
	slices.Sort(folded)
	return slices.Compact(folded), label
}

// allowedSourceFiles is the closed set of the files a warning or a row is about. Every value comes
// from a constant in this package, and the check makes that a fact rather than a claim.
var allowedSourceFiles = setOf(append(slices.Clone(projectFiles), cacheFolder)...)

// The source column's values on a lock file row and a cache row.
const (
	sourceLockfile = "lockfile"
	sourceCache    = "cache"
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
	// An account name is osquery's, and has no grammar, but one containing a known credential
	// format is withheld like any other value. uid and user_id still identify the account, and
	// generate reports the account once in account_name_dropped.
	if redact.ContainsDistinctiveToken(published["user"]) {
		published["user"] = ""
	}
	entry := r.Entry
	for _, column := range []string{"group_id", "artifact_id", "version", "configurations",
		"source", "runs_at_build", "file_name", "file_sha1"} {
		published[column] = ""
	}
	published["source_file"] = projectscan.ClosedValue(entry.SourceFile, allowedSourceFiles)
	if !entry.Listed() || published["source_file"] == "" || !validCoordinate(entry.Group) ||
		!validCoordinate(entry.Artifact) || !validVersion(entry.Version) {
		return published
	}
	published["group_id"], published["artifact_id"], published["version"] =
		entry.Group, entry.Artifact, entry.Version
	switch {
	case entry.Cache && published["source_file"] == cacheFolder:
		published["source"] = sourceCache
		if entry.Artifact == entry.Group+pluginMarkerSuffix {
			published["runs_at_build"] = "1"
		}
		if validFileName(entry.FileName) && sha1Re.MatchString(entry.SHA1) {
			published["file_name"], published["file_sha1"] = entry.FileName, entry.SHA1
		}
	case !entry.Cache && published["source_file"] != cacheFolder:
		published["source"] = sourceLockfile
		if published["source_file"] != projectLockfile {
			published["runs_at_build"] = "1"
		}
		if entry.ConfigurationsKnown && len(entry.Configurations) <= maxLockIDs &&
			!slices.ContainsFunc(entry.Configurations, func(id string) bool { return !validLockID(id) }) {
			published["configurations"] = strings.Join(entry.Configurations, ",")
		}
	}
	return published
}
