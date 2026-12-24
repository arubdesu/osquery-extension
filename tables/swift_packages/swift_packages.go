// Package swift_packages implements the swift_packages table: one row per package a project on
// this host pins in a Package.resolved, per package SwiftPM checked out or downloaded for it as
// its workspace state records, and per binary artifact the workspace state records, for projects
// built with SwiftPM and, on macOS, with Xcode.
//
// It is an inventory of the files SwiftPM writes. It does not run swift, xcodebuild or git, read
// a Package.swift, which is Swift code, or read a checkout's files. Its checksums are what the
// file states, not a verification of any downloaded content. Core osquery has no Swift Package
// Manager reader.
//
// A resolved row establishes what a Package.resolved states, which the next resolve fetches and
// whose plugins and macros the next build runs. An installed or artifact row establishes what
// SwiftPM recorded it checked out or downloaded beside the workspace state, not that the files
// are still there unchanged.
//
// Credential handling. Every column has a value from a closed set, an integer, a value checked
// against the package identity, name, version, branch, revision, target, checksum or host
// grammar, the account's name and identifiers as osquery's users table reports them, the project
// path or the install path. A location is reported as a kind and a host only, so its userinfo,
// path, query and fragment never reach a column, and a password, a user name other than git, a
// query, a fragment or a known credential format in one is counted as a dropped value. The
// project path and the install path have no grammar, because a user names their directories.
// Each is redacted for known token formats and credential-named assignments and must be absolute,
// clean and inside the home it was found in, or it is emptied. A directory a user names after an
// opaque secret still reaches those columns, which the table README states. A value containing a
// known credential format is dropped at parse time. The warning rows about a path a project_path
// constraint names contain that path as the query wrote it: the query writer's text, not a byte a
// scanned account chose.
package swift_packages

import (
	"context"
	"regexp"
	"strings"

	"github.com/osquery/osquery-go/plugin/table"

	"github.com/macadmins/osquery-extension/pkg/projectscan"
	"github.com/macadmins/osquery-extension/pkg/utils"
)

// SwiftPackagesColumns returns the table schema. The columns run in the order go_modules uses:
// the package, its state, where it is fetched from, its artifact, the kind of record and the file
// it comes from, the project and user it was found for, the artifact's checksum, and whether the
// file's listing is complete.
//
// The scan narrows by project_path and user, so they have IndexColumn. OptimizedColumn alone keeps
// osquery from indexing every other column, as --extensions_default_index does one with no
// options: an index on a column the scan does not narrow by costs one full scan per value in an IN
// list.
func SwiftPackagesColumns() []table.ColumnDefinition {
	return []table.ColumnDefinition{
		// SwiftPM's identity for the package, as the file records it or, for a version 1 pin, as
		// SwiftPM derives it from the location. package_name is the name a version 1 pin or the
		// workspace state records, empty otherwise.
		table.TextColumn("package_identity", table.OptimizedColumn()),
		table.TextColumn("package_name", table.OptimizedColumn()),
		// What the record pins or checked out: a version, a branch, and the commit. Each is
		// empty when the record has none.
		table.TextColumn("version", table.OptimizedColumn()),
		table.TextColumn("branch", table.OptimizedColumn()),
		table.TextColumn("revision", table.OptimizedColumn()),
		// On an installed row, how SwiftPM has the package: checkout, registry_download, local,
		// edited or custom.
		table.TextColumn("state", table.OptimizedColumn()),
		// remote (a git repository), local (a repository or directory on this disk) or registry,
		// and the host of a remote location. A registry pin records no location.
		table.TextColumn("resolved_kind", table.OptimizedColumn()),
		table.TextColumn("resolved_host", table.OptimizedColumn()),
		// On an artifact row: the binary target's name, xcframework, artifacts_archive or unknown,
		// and the artifact bundle's types SwiftPM keeps joined by commas, such as executable, which
		// a plugin runs at build.
		table.TextColumn("artifact_target", table.OptimizedColumn()),
		table.TextColumn("artifact_kind", table.OptimizedColumn()),
		table.TextColumn("artifact_types", table.OptimizedColumn()),
		// resolved for a Package.resolved pin, installed for a dependency the workspace state
		// records, artifact for a binary artifact it records. Empty on a diagnostic row.
		table.TextColumn("source", table.OptimizedColumn()),
		// The file the row came from, relative to project_path, or, for a workspace state in
		// DerivedData, to install_path, and the format version the file declares.
		table.TextColumn("source_file", table.OptimizedColumn()),
		table.TextColumn("file_version", table.OptimizedColumn()),
		// On an installed or artifact row, the directory the workspace state is in: the
		// project's .build, or Xcode's DerivedData directory for the project.
		table.TextColumn("install_path", table.OptimizedColumn()),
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
		// On an artifact row, the checksum the workspace state records.
		table.TextColumn("artifact_checksum", table.OptimizedColumn()),
		// 1 when the file the row comes from was read in full with nothing left out, such as an
		// entry dropped or a value not reported, and the scan of its project was not stopped
		// partway. 0 on every diagnostic row.
		table.IntegerColumn("scan_complete", table.OptimizedColumn()),
		table.TextColumn("warning", table.OptimizedColumn()),
	}
}

// SwiftPackagesGenerate generates the table's rows.
func SwiftPackagesGenerate(ctx context.Context, queryContext table.QueryContext,
	socketPath string) ([]map[string]string, error) {
	return generate(ctx, queryContext, utils.SocketClienter(socketPath))
}

// generate is SwiftPackagesGenerate with the osquery client injected, so tests drive it through a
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
	allowedSourceFiles = setOf(fileResolved, fileProjectState, fileDerivedState,
		fileXcodeprojResolved, fileXcworkspaceResolved, fileInfoPlist)
	allowedSources       = setOf(sourceResolved, sourceInstalled, sourceArtifact)
	allowedStates        = setOf(stateCheckout, stateRegistryDownload, stateLocal, stateEdited, stateCustom)
	allowedKinds         = setOf(kindRemote, kindLocal, kindRegistry)
	allowedArtifactKinds = setOf(artifactXCFramework, artifactArchive, artifactUnknown)
	allowedFileVersions  = setOf("1", "2", "3", "5", "6", "7")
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
	for _, column := range []string{"package_identity", "package_name", "version", "branch",
		"revision", "source", "state", "resolved_kind", "resolved_host", "artifact_target",
		"artifact_kind", "artifact_types", "artifact_checksum", "source_file", "file_version",
		"install_path"} {
		published[column] = ""
	}
	if !entry.Listed() || !valid(entry.Identity, identityRe) {
		return published
	}
	published["package_identity"] = entry.Identity
	published["package_name"] = checked(entry.Name, nameRe)
	if checkVersion(entry.Version) == versionReported {
		published["version"] = entry.Version
	}
	published["branch"] = checked(entry.Branch, branchRe)
	published["revision"] = checked(entry.Revision, revisionRe)
	published["source"] = projectscan.ClosedValue(entry.Source, allowedSources)
	published["source_file"] = projectscan.ClosedValue(r.SourceFile, allowedSourceFiles)
	published["file_version"] = projectscan.ClosedValue(entry.FileVersion, allowedFileVersions)
	published["resolved_kind"] = projectscan.ClosedValue(entry.Kind, allowedKinds)
	if published["resolved_kind"] == kindRemote {
		if validHost(entry.Host) {
			published["resolved_host"] = checked(entry.Host, hostRe)
		}
	}
	switch published["source"] {
	case sourceInstalled:
		published["state"] = projectscan.ClosedValue(entry.State, allowedStates)
	case sourceArtifact:
		published["artifact_target"] = checked(entry.ArtifactTarget, targetRe)
		published["artifact_kind"] = projectscan.ClosedValue(entry.ArtifactKind, allowedArtifactKinds)
		published["artifact_types"] = publishedTypes(entry.ArtifactTypes)
		published["artifact_checksum"] = checked(entry.ArtifactChecksum, checksumRe)
	}
	if published["source"] == sourceInstalled || published["source"] == sourceArtifact {
		published["install_path"] = projectscan.PublishedPath(entry.InstallPath, r.Home)
	}
	return published
}

// checked returns a value that matches its grammar and the credential check, and "" otherwise.
func checked(value string, grammar *regexp.Regexp) string {
	if value != "" && valid(value, grammar) {
		return value
	}
	return ""
}

// publishedTypes returns a comma-joined list of artifact types each SwiftPM keeps, and ""
// otherwise.
func publishedTypes(types string) string {
	if types == "" {
		return ""
	}
	parts := strings.Split(types, ",")
	if len(parts) > maxArtifactTypes {
		return ""
	}
	for _, part := range parts {
		if !artifactTypes[part] {
			return ""
		}
	}
	return types
}
