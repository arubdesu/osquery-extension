// Package nix_packages implements the nix_packages table: one row per store path a Nix profile's
// manifest lists, one per profile's current generation, and one per input a project's flake.lock
// locks.
//
// It reads what Nix wrote and never runs nix, nix-env or a profile's activation script. A
// profile row says what the profile's current manifest lists, and a lockfile row what a lock file
// pins, which `nix develop`, `nix run` and `nix build` fetch and evaluate; neither is proof that a
// store path is in use.
//
// Core osquery has no Nix reader.
//
// Credential handling. Every column has a value from a closed set, an integer, a value checked
// against a grammar (store paths, names, versions, revisions, refs, hashes, hosts and attribute
// paths), the account's name and identifiers as osquery's users table reports them, or a
// directory: the project path, under the rule every project table applies, or a profiles
// directory, which is a fixed path in the home or one of the system profiles directories. A
// value containing a known credential format is dropped and counted. A URL is never reported,
// only its host.
package nix_packages

import (
	"context"
	"regexp"
	"strings"
	"time"

	"github.com/osquery/osquery-go/plugin/table"

	"github.com/macadmins/osquery-extension/pkg/fsscan"
	"github.com/macadmins/osquery-extension/pkg/projectscan"
	"github.com/macadmins/osquery-extension/pkg/utils"
	"github.com/macadmins/osquery-extension/pkg/valuecheck"
)

// NixPackagesColumns returns the table schema. The columns run in the order go_modules uses: the
// package or input, the profile and element it is in, what the manifest or lock records for it
// and where it is fetched from, the kind of record and the file it comes from, the project and
// user it was found for, the NAR hash the lock records, and whether the listing is complete.
//
// The scan narrows by project_path and user, so they have IndexColumn. OptimizedColumn alone keeps
// osquery from indexing every other column, as --extensions_default_index does one with no
// options: an index on a column the scan does not narrow by costs one full scan per value in an
// IN list.
func NixPackagesColumns() []table.ColumnDefinition {
	return []table.ColumnDefinition{
		// The package name and version from a store path's name, as `nix profile list` derives
		// them, on profile rows. A generation row's name is the profile's. A lockfile row's name
		// is the input's, and its version is empty.
		table.TextColumn("name", table.OptimizedColumn()),
		table.TextColumn("version", table.OptimizedColumn()),
		// The profile a profile or generation row belongs to, as its link in the profiles
		// directory is named.
		table.TextColumn("profile", table.OptimizedColumn()),
		// The element's key in a version 3 manifest.
		table.TextColumn("element_name", table.OptimizedColumn()),
		// The element's attrPath on a profile row, and the input's path from the root, its names
		// joined by `/`, on a lockfile row.
		table.TextColumn("attr_path", table.OptimizedColumn()),
		table.TextColumn("store_path", table.OptimizedColumn()),
		// Whether the element's files are linked into the profile, and its priority, on profile
		// rows.
		table.IntegerColumn("active", table.OptimizedColumn()),
		table.IntegerColumn("priority", table.OptimizedColumn()),
		// The current generation's number, and 1 for the profile the account's user profile link
		// names, on generation rows.
		table.BigIntColumn("generation", table.OptimizedColumn()),
		table.IntegerColumn("default_profile", table.OptimizedColumn()),
		// The fetcher type of the flake an element or input comes from, the host it is fetched
		// from (never the URL), owner/repo on a forge, and what the lock records.
		table.TextColumn("input_type", table.OptimizedColumn()),
		table.TextColumn("source_host", table.OptimizedColumn()),
		table.TextColumn("repo", table.OptimizedColumn()),
		table.TextColumn("rev", table.OptimizedColumn()),
		table.TextColumn("ref", table.OptimizedColumn()),
		table.BigIntColumn("last_modified", table.OptimizedColumn()),
		// direct for an input the root names, indirect otherwise, and 0 for an input with
		// `flake = false`, on lockfile rows.
		table.TextColumn("relationship", table.OptimizedColumn()),
		table.IntegerColumn("is_flake", table.OptimizedColumn()),
		// profile, generation or lockfile.
		table.TextColumn("source", table.OptimizedColumn()),
		// flake.lock or manifest.json, and the version it declares.
		table.TextColumn("source_file", table.OptimizedColumn()),
		table.IntegerColumn("format_version", table.OptimizedColumn()),
		// The project on a lockfile row and the profiles directory on a profile or generation
		// row.
		// Not OptimizedColumn: osquery 5.14 through 5.24.0 drops an optimized IN list when it
		// rescans the table (osquery#9230), so rows about a value the query names would be missing.
		table.TextColumn("project_path", table.IndexColumn()),
		table.TextColumn("user", table.IndexColumn()),
		// Matches the uid of core osquery's per-user tables, so `JOIN users USING (uid)` works.
		table.BigIntColumn("uid", table.OptimizedColumn()),
		table.TextColumn("user_id", table.OptimizedColumn()),
		// The narHash the lock records for the flake an element or input comes from.
		table.TextColumn("nar_hash", table.OptimizedColumn()),
		// 1 when the row's own file, or its own links, were read in full with nothing left out.
		// 0 on every diagnostic row.
		table.IntegerColumn("scan_complete", table.OptimizedColumn()),
		table.TextColumn("warning", table.OptimizedColumn()),
	}
}

// NixPackagesGenerate generates the table's rows.
func NixPackagesGenerate(ctx context.Context, queryContext table.QueryContext,
	socketPath string) ([]map[string]string, error) {
	return generate(ctx, queryContext, utils.SocketClienter(socketPath))
}

// generate is NixPackagesGenerate with the osquery client injected, so tests drive it through a
// mock. The accounts are read first, then the system profiles, within their own time budget and in
// what the output caps leave. A project_path constraint naming a system profiles directory is
// answered by the system pass and not given to the account scan, which would report it as outside
// every home.
func generate(ctx context.Context, queryContext table.QueryContext,
	clienter utils.OsqueryClienter) ([]map[string]string, error) {
	userFilter, pathFilter := projectscan.Filters(queryContext)
	homePaths, systemPaths := pathFilter, map[string]struct{}(nil)
	if pathFilter != nil {
		homePaths, systemPaths = map[string]struct{}{}, map[string]struct{}{}
		for path := range pathFilter {
			if isSystemPath(path) {
				systemPaths[path] = struct{}{}
			} else {
				homePaths[path] = struct{}{}
			}
		}
	}
	// A constraint that names only system directories reads no account.
	var found []row
	if pathFilter == nil || len(homePaths) > 0 {
		found = scanner.DiscoverAll(ctx, clienter, userFilter, homePaths)
	}
	if pathFilter == nil || len(systemPaths) > 0 {
		room := projectscan.Limits{Rows: maxRows, Bytes: maxOutputBytes}
		for _, r := range found {
			switch r.Warning.Code {
			case projectscan.WarnRowLimitPreHome, projectscan.WarnRowLimitInHome:
				room.Rows = 0
			case projectscan.WarnOutputSizePreHome, projectscan.WarnOutputSizeInHome:
				room.Bytes = 0
			}
			if r.Entry.Listed() {
				room.Rows--
				room.Bytes -= scanner.RowBytes(r, fsscan.UserHome{Name: r.User, UID: r.UID, ID: r.UserID})
			}
		}
		system := systemRows(systemScope{ctx: ctx, deadline: time.Now().Add(fsscan.WalkTimeout()),
			clienter: clienter, userFilter: userFilter, wanted: systemPaths, room: room})
		found = append(found, scopeDiagnostics(system, userFilter, systemPaths)...)
	}
	rows := make([]map[string]string, 0, len(found))
	for _, r := range found {
		rows = append(rows, publish(r))
	}
	return rows, nil
}

// The closed sets checked before a row is reported.
var (
	allowedSourceFiles = map[string]struct{}{lockFile: {}, manifestFile: {}, manifestNixFile: {}}
	allowedSources     = map[string]struct{}{sourceProfile: {}, sourceGeneration: {}, sourceLockfile: {}}
	allowedTypes       = map[string]struct{}{typeGitHub: {}, typeGitLab: {}, typeSourcehut: {},
		typeGit: {}, typeHg: {}, typeTarball: {}, typeFile: {}, typePath: {}}
	allowedRelationships = map[string]struct{}{relationshipDirect: {}, relationshipIndirect: {}}
	allowedFlags         = map[string]struct{}{"0": {}, "1": {}}
	priorityRe           = regexp.MustCompile(`^(0|-?[1-9][0-9]{0,9})$`)
	versionNameRe        = regexp.MustCompile(`^[A-Za-z0-9+._?=-]{1,211}$`)
)

// publish converts a row to the strings osquery receives, applying each column's rule. Each value
// is checked again against its grammar, which the reader already applied, so its form is a fact
// at the point the row is reported.
func publish(r row) map[string]string {
	published := projectscan.PublishBase(r, warnSentences, allowedSourceFiles)
	if r.Home == "" && !r.NamedPath {
		published["project_path"] = publishedSystemPath(r.ProjectPath)
	}
	entry := r.Entry
	check := func(value string, valid bool) string {
		if valid {
			return value
		}
		return ""
	}
	published["source"] = projectscan.ClosedValue(entry.Source, allowedSources)
	published["name"] = check(entry.Name, entry.Name != "" && versionNameRe.MatchString(entry.Name) &&
		valuecheck.CredentialFree(entry.Name))
	published["version"] = check(entry.Version, entry.Version != "" &&
		versionNameRe.MatchString(entry.Version) && valuecheck.CredentialFree(entry.Version))
	published["profile"] = check(entry.Profile, profileNameRe.MatchString(entry.Profile) &&
		valuecheck.CredentialFree(entry.Profile))
	published["element_name"] = check(entry.ElementName, validAttrPath(entry.ElementName))
	published["attr_path"] = check(entry.AttrPath, publishedAttrPath(entry))
	published["store_path"] = check(entry.StorePath, publishedStorePath(entry.StorePath))
	published["active"] = projectscan.ClosedValue(entry.Active, allowedFlags)
	published["priority"] = check(entry.Priority, priorityRe.MatchString(entry.Priority))
	published["generation"] = check(entry.Generation, generationFits(entry.Generation))
	published["default_profile"] = projectscan.ClosedValue(entry.DefaultProfile, allowedFlags)
	published["input_type"] = projectscan.ClosedValue(entry.InputType, allowedTypes)
	published["source_host"] = check(entry.SourceHost, entry.SourceHost != "" &&
		(valuecheck.ValidHost(entry.SourceHost, valuecheck.HostRules{URL: true}) ||
			valuecheck.ValidHost(entry.SourceHost, valuecheck.HostRules{})))
	published["repo"] = check(entry.Repo, publishedRepo(entry.Repo))
	published["rev"] = check(entry.Rev, revRe.MatchString(entry.Rev))
	published["ref"] = check(entry.Ref, entry.Ref != "" && validRef(entry.Ref))
	published["nar_hash"] = check(entry.NarHash, validNarHash(entry.NarHash) &&
		valuecheck.CredentialFree(entry.NarHash))
	published["last_modified"] = check(entry.LastModified, integerRe.MatchString(entry.LastModified))
	published["relationship"] = projectscan.ClosedValue(entry.Relationship, allowedRelationships)
	published["is_flake"] = projectscan.ClosedValue(entry.IsFlake, allowedFlags)
	published["source_file"] = ""
	if entry.Listed() && entry.Source != sourceGeneration {
		published["source_file"] = projectscan.ClosedValue(r.SourceFile, allowedSourceFiles)
	}
	published["format_version"] = check(entry.FormatVersion, integerRe.MatchString(entry.FormatVersion))
	return published
}

// publishedStorePath reports whether a store path can be reported: a valid base name directly in
// the store directory.
func publishedStorePath(path string) bool {
	if len(path) <= len(storeDir)+1 || path[:len(storeDir)+1] != storeDir+"/" {
		return false
	}
	base := path[len(storeDir)+1:]
	return validStoreBase(base) && valuecheck.CredentialFree(base)
}

// publishedAttrPath reports whether a row's attr_path can be reported: an input path on a
// lockfile row and an attrPath otherwise.
func publishedAttrPath(entry nixEntry) bool {
	if entry.Source == sourceLockfile {
		return entry.AttrPath != "" && validInputPath(strings.Split(entry.AttrPath, "/"), entry.AttrPath)
	}
	return validAttrPath(entry.AttrPath)
}

// publishedRepo reports whether an owner/repo can be reported.
func publishedRepo(repo string) bool {
	for index := 0; index < len(repo); index++ {
		if repo[index] == '/' {
			return validOwnerRepo(repo[:index], repo[index+1:])
		}
	}
	return false
}
