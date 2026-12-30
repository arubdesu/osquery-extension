// Package conda_packages implements the conda_packages table: one row per package installed in a
// conda environment on this host, read from the package record conda, mamba, micromamba or pixi
// wrote into the environment's conda-meta directory when it linked the package.
//
// A conda environment contains executable code of any language: Python and R packages, and
// compilers, CUDA, OpenSSL and other native libraries. A package can include link scripts, and a
// row does not establish that one ran. Core osquery's python_packages reads the .dist-info and
// .egg-info metadata of the Python packages in a site-packages directory, so it lists the Python
// packages of some conda environments and none of their other packages. This table lists every
// package an environment's records state, whatever its language, and never runs conda or any other
// tool.
//
// A row establishes what the environment's record states was linked into it, as conda reads it,
// which is what conda list reports. A package removed by hand, or changed by a tool that does
// not write conda-meta, such as pip, leaves the record as it was, so a row is a candidate for a
// package advisory, rather than proof that the version is in use. Confirm it by reading the
// environment's files, as running a program from the environment runs the environment's own code.
//
// Credential handling. Every column has a value from a closed set, an integer, a value checked
// against the conda package name, version, build, subdir, channel, host or digest grammar, the
// account's name and identifiers as osquery's users table reports them, or a path. The record's
// download URL is reported as a kind and a host only, so its user information, path, query and
// fragment never reach a column, and its auth field is never read. A channel is reported as the
// record writes it only when it is a name or an http or https URL with none of user information,
// a query, a fragment, `/t/` anywhere or a `t` segment, where an anaconda.org token goes, and is
// otherwise counted as a dropped value. The project and environment paths have no grammar, because a user names
// their directories, and follow the rule pkg/projectscan applies to project_path. The warning
// rows about a path a project_path constraint names contain that path as the query wrote it, and
// only a path pkg/projectscan reads for, which redaction leaves unchanged, gets one here.
package conda_packages

import (
	"context"
	"time"

	"github.com/osquery/osquery-go/plugin/table"

	"github.com/macadmins/osquery-extension/pkg/fsscan"
	"github.com/macadmins/osquery-extension/pkg/projectscan"
	"github.com/macadmins/osquery-extension/pkg/utils"
)

// CondaPackagesColumns returns the table schema. The columns run in the order go_modules uses:
// the package, where it was fetched from, the tool that linked it and whether it has link
// scripts, the environment and how it was found, the record it comes from, the project and user
// it was found for, the digests the record states, and whether the environment's listing is
// complete.
//
// The scan narrows by project_path and user, so they have IndexColumn. OptimizedColumn alone keeps
// osquery from indexing every other column, as --extensions_default_index does one with no
// options: an index on a column the scan does not narrow by costs one full scan per value in an
// IN list.
func CondaPackagesColumns() []table.ColumnDefinition {
	return []table.ColumnDefinition{
		table.TextColumn("package_name", table.OptimizedColumn()),
		table.TextColumn("version", table.OptimizedColumn()),
		// The build string, such as `py312h7e3f9b1_0`, and the build number. Together with the
		// name, version, channel and subdir they identify one package file in a channel.
		table.TextColumn("build", table.OptimizedColumn()),
		table.BigIntColumn("build_number", table.OptimizedColumn()),
		// The channel as the record writes it, or its legacy schannel, a name such as
		// `conda-forge` or an http or https URL, empty when the record has none, the unknown
		// channel, or a local channel, and the subdir, such as `osx-arm64` or `noarch`.
		table.TextColumn("channel", table.OptimizedColumn()),
		table.TextColumn("subdir", table.OptimizedColumn()),
		// remote for a lowercase http or https download URL with a host this table reports, local
		// for a file:/// URL, and the host of a remote one. The URL itself is never reported.
		table.TextColumn("url_kind", table.OptimizedColumn()),
		table.TextColumn("url_host", table.OptimizedColumn()),
		// mamba (mamba 2 or micromamba) when the environment's conda-meta/history establishes
		// that libmamba last linked this exact package, and empty when it does not, which
		// includes every package in a pixi environment and every package whose last line conda's
		// History class wrote. See the table README for the rule.
		table.TextColumn("linked_by", table.OptimizedColumn()),
		// 1 when the record's files list names a pre-link, post-link or pre-unlink script for the
		// package, `bin/.<name>-<action>.sh` or `Scripts/.<name>-<action>.bat`, which conda and
		// mamba run when they link or unlink it, 0 when the list was read and names none, and
		// empty when the record has no list or one this table does not read. The scripts are not
		// opened. See the table README.
		table.IntegerColumn("has_link_scripts", table.OptimizedColumn()),
		// The environment's directory, its prefix.
		table.TextColumn("environment_path", table.OptimizedColumn()),
		// How the environment was found: environments_list for a prefix
		// ~/.conda/environments.txt records, home_location for a fixed location in the home,
		// project for an environment in a recorded project's .pixi/envs or
		// .pixi/solve-group-envs, and system_location for a fixed location outside every home.
		table.TextColumn("source", table.OptimizedColumn()),
		// The package record the row comes from, `conda-meta/<name>-<version>-<build>.json`,
		// relative to environment_path.
		table.TextColumn("source_file", table.OptimizedColumn()),
		// The recorded project for a project environment, or the environment when a project_path
		// constraint names it, and the environment itself otherwise.
		//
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
		// The digests the record states for the package file, as lowercase hexadecimal, empty
		// when it states none. They are what the file states, not a verification of the files on
		// disk.
		table.TextColumn("md5", table.OptimizedColumn()),
		table.TextColumn("sha256", table.OptimizedColumn()),
		// 1 when the environment the row comes from was read in full with nothing left out, such
		// as a record not listed or a value not reported, and the scan was not stopped partway.
		// 0 on every diagnostic row.
		table.IntegerColumn("scan_complete", table.OptimizedColumn()),
		table.TextColumn("warning", table.OptimizedColumn()),
	}
}

// CondaPackagesGenerate generates the table's rows.
func CondaPackagesGenerate(ctx context.Context, queryContext table.QueryContext,
	socketPath string) ([]map[string]string, error) {
	return generate(ctx, queryContext, utils.SocketClienter(socketPath))
}

// generate is CondaPackagesGenerate with the osquery client injected, so tests drive it through a
// mock. main.go registers the table through utils.RecoverPanics, so a panic here becomes an error
// for the query rather than ending the extension process.
//
// The accounts are scanned first, then the system locations, within what the accounts left of the
// output caps and the time budget, which starts here. A query a user constraint narrows reads no
// system location, as its rows have no user and the constraint would remove them.
func generate(ctx context.Context, queryContext table.QueryContext,
	clienter utils.OsqueryClienter) ([]map[string]string, error) {
	deadline := time.Now().Add(fsscan.WalkTimeout())
	userFilter, pathFilter := projectscan.Filters(queryContext)
	q := newQuery(pathFilter)
	q.ctx = ctx
	scan := scanner
	scan.ProjectRows, scan.HomeRows = q.projectRows, q.homeRows
	found := scan.DiscoverAll(ctx, clienter, userFilter, pathFilter)
	if userFilter == nil {
		remaining := projectscan.Limits{Rows: scanner.MaxRows, Bytes: scanner.MaxOutputBytes}
		for _, r := range found {
			if r.Entry.Listed() {
				remaining.Rows--
				remaining.Bytes -= scanner.RowBytes(r, fsscan.UserHome{Name: r.User, UID: r.UID,
					ID: r.UserID})
			}
			// A cap the accounts reached leaves nothing of it for the system rows, though a row
			// shorter than the one that did not fit could fit in what is left.
			switch r.Warning.Code {
			case projectscan.WarnRowLimitPreHome, projectscan.WarnRowLimitInHome:
				remaining.Rows = 0
			case projectscan.WarnOutputSizePreHome, projectscan.WarnOutputSizeInHome:
				remaining.Bytes = 0
			}
		}
		q.accountPaths, q.accountNoRows = make(map[string]struct{}), make(map[string]struct{})
		for _, r := range found {
			switch {
			case r.ProjectPath != "" && !r.NamedPath:
				q.accountPaths[r.ProjectPath] = struct{}{}
			case r.NamedPath && r.Warning.Code == projectscan.WarnNamedPathNoRows:
				q.accountNoRows[r.ProjectPath] = struct{}{}
			}
		}
		system, read := q.systemRows(ctx, deadline, remaining)
		found = append(withoutSystemAnswered(found, read, system), system...)
	}
	q.stopsBeforeHome(found)
	rows := make([]map[string]string, 0, len(found))
	for _, r := range found {
		rows = append(rows, publish(r))
	}
	return rows, nil
}

// withoutSystemAnswered drops the account rows the system rows answer instead: the rows saying a
// path a project_path constraint names is in no scanned home, for each system location the scan
// read, and the rows saying no package row matches a named path, for each path a system package
// row has as its project_path, such as a system location in a home at /opt that the account scan
// does not read. Every other account finding at such a path is kept.
func withoutSystemAnswered(found []row, read map[string]struct{}, system []row) []row {
	listed := make(map[string]struct{})
	for _, r := range system {
		if r.Entry.Listed() {
			listed[r.ProjectPath] = struct{}{}
		}
	}
	kept := found[:0]
	for _, r := range found {
		if _, answered := read[r.ProjectPath]; answered && r.NamedPath &&
			r.Warning.Code == projectscan.WarnNamedPathOutsideHomes {
			continue
		}
		if _, hasRows := listed[r.ProjectPath]; hasRows && r.NamedPath &&
			r.Warning.Code == projectscan.WarnNamedPathNoRows {
			continue
		}
		kept = append(kept, r)
	}
	return kept
}

// condaEntry is one package an environment's record states, or the environment a diagnostic row
// is about.
type condaEntry struct {
	Name, Version, Build string
	// BuildNumber is the record's build_number as a decimal integer, or "" when it has none.
	BuildNumber      string
	Channel, Subdir  string
	URLKind, URLHost string
	MD5, SHA256      string
	LinkedBy         string
	// LinkScripts is "1" or "0", or "" when the record's file list was not read or the value is
	// withheld, see linkScripts.
	LinkScripts string
	// Environment is the environment's prefix, and Source how it was found.
	Environment, Source string
	// RecordFile is the record's name in conda-meta.
	RecordFile string
}

// Listed reports whether the entry is a package rather than the environment of a diagnostic row.
func (entry condaEntry) Listed() bool { return entry.Name != "" }

// row is one package, or one diagnostic, before publish converts it. A diagnostic row about one
// file sets it as SourceFile, relative to the environment, or to the home for the environments
// list.
type row = projectscan.Row[condaEntry, struct{}]

// The closed sets checked before a row is reported: the file a warning is about, and the source,
// url_kind and linked_by columns. Every value comes from a constant in this package, and the
// check makes that a fact rather than a claim.
var (
	allowedSourceFiles = map[string]struct{}{condaMetaDir: {}, historyFile: {},
		pixiMarkerFile: {}, environmentsListFile: {}}
	allowedSources = map[string]struct{}{sourceEnvironmentsList: {}, sourceHomeLocation: {},
		sourceProject: {}, sourceSystemLocation: {}}
	allowedKinds    = map[string]struct{}{kindRemote: {}, kindLocal: {}}
	allowedLinkedBy = map[string]struct{}{linkedByMamba: {}}
	// allowedLinkScripts is has_link_scripts' values, see linkScripts.
	allowedLinkScripts = map[string]struct{}{"0": {}, "1": {}}
)

// publish converts a row to the strings osquery receives, applying each column's rule.
func publish(r row) map[string]string {
	// Each package column is checked again against its grammar, which the parser already applied,
	// so its form is a fact at the point the row is reported. The columns every table of this kind
	// shares follow the rules in projectscan.PublishBase.
	published := projectscan.PublishBase(r, warnSentences, allowedSourceFiles)
	entry := r.Entry
	published["package_name"], published["version"], published["build"] = "", "", ""
	published["source_file"] = ""
	// The three are checked joined as well, as source_file joins them, so a credential format
	// only their joined form spells is not reported in pieces.
	if validName(entry.Name) && validVersion(entry.Version) && validBuild(entry.Build) &&
		credentialFree(entry.Name+"-"+entry.Version+"-"+entry.Build+".json") {
		published["package_name"], published["version"] = entry.Name, entry.Version
		published["build"] = entry.Build
		if entry.RecordFile == entry.Name+"-"+entry.Version+"-"+entry.Build+".json" &&
			validRecordFile(entry.RecordFile) {
			published["source_file"] = condaMetaDir + "/" + entry.RecordFile
		}
	}
	published["build_number"] = ""
	if numberRe.MatchString(entry.BuildNumber) {
		published["build_number"] = entry.BuildNumber
	}
	published["channel"] = ""
	if validChannel(entry.Channel) {
		published["channel"] = entry.Channel
	}
	published["subdir"] = ""
	if validSubdir(entry.Subdir) {
		published["subdir"] = entry.Subdir
	}
	published["url_kind"] = projectscan.ClosedValue(entry.URLKind, allowedKinds)
	published["url_host"] = ""
	if validHost(entry.URLHost) {
		published["url_host"] = entry.URLHost
	}
	published["md5"], published["sha256"] = "", ""
	if len(entry.MD5) == 32 && hexRe.MatchString(entry.MD5) {
		published["md5"] = entry.MD5
	}
	if len(entry.SHA256) == 64 && hexRe.MatchString(entry.SHA256) {
		published["sha256"] = entry.SHA256
	}
	published["linked_by"] = projectscan.ClosedValue(entry.LinkedBy, allowedLinkedBy)
	published["has_link_scripts"] = projectscan.ClosedValue(entry.LinkScripts, allowedLinkScripts)
	published["environment_path"] = projectscan.PublishedPath(entry.Environment, r.Home)
	published["source"] = projectscan.ClosedValue(entry.Source, allowedSources)
	return published
}
