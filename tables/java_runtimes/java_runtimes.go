// Package java_runtimes implements the java_runtimes table: one row per Java runtime, a JDK or
// a JRE, installed at a location this table knows, read from the release file at the top of the
// runtime's home and, for a macOS bundle, the bundle's Info.plist.
//
// The locations are the system folders installers and packages use, the JetBrains Runtime
// bundled in JetBrains IDEs, and, in each account's home, the folders IntelliJ IDEA, Gradle's
// toolchain provisioning, SDKMAN, asdf, mise and jabba download runtimes to. The table lists the
// folders and reads files at fixed paths below each entry. It never walks a directory tree, and it
// never runs a runtime: `java -version` would execute the code this table inventories. Core
// osquery has no table for this.
//
// A row establishes what the runtime's release file states. The build writes the file when it
// makes the image, and nothing on the computer updates it, so a runtime patched in place by
// replacing its files would still read as the version it was built as.
//
// Credential handling. Every column has a value from a closed set, an integer, a value checked
// against its grammar, the account's name and identifiers as osquery's users table reports them,
// or a path. location_path is one of the fixed folders this table reads, under the home it was
// found in for an account's folder, and java_home adds directory names checked against a grammar
// to it. The home part of both is redacted for known token formats, as a project path is in the
// other tables built on pkg/projectscan. A value containing a known credential format is dropped
// at parse time and counted.
package java_runtimes

import (
	"context"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"time"

	"github.com/osquery/osquery-go/plugin/table"

	"github.com/macadmins/osquery-extension/pkg/fsscan"
	"github.com/macadmins/osquery-extension/pkg/projectscan"
	"github.com/macadmins/osquery-extension/pkg/utils"
)

// maxRows bounds the runtime rows one query returns across every account and the system
// locations, far more than any computer has, so a host where users create many directories
// cannot grow the extension's memory without limit.
const maxRows = 10000

// maxOutputBytes bounds the bytes of runtime rows one query returns, as maxRows bounds their
// number. A row takes about a kilobyte.
const maxOutputBytes = 16 << 20

// runtimeEntry is what one listed row describes. A finding about one runtime has its Location
// and JavaHome and is not Found.
type runtimeEntry struct {
	Found                       bool
	Location, JavaHome          string
	Vendor, VendorVersion       string
	JavaVersion, RuntimeVersion string
	OSName, OSArch              string
	BundleID, BundleVersion     string
}

// Listed reports whether the entry is a runtime rather than a finding.
func (entry runtimeEntry) Listed() bool { return entry.Found }

// row is one listed runtime or one finding.
type row = projectscan.Row[runtimeEntry, struct{}]

// scanner reads no project: the runtimes in each home are its HomeRows, and the system locations
// are read by generate.
var scanner = projectscan.Scanner[runtimeEntry, struct{}, struct{}]{
	MaxRows:        maxRows,
	MaxOutputBytes: maxOutputBytes,
	Seams:          func() projectscan.Seams { return seams },
	HomeRows:       homeRows,
	Publish:        publish,
}

// JavaRuntimesColumns returns the table schema: the runtime, where it is, what its bundle says,
// the account whose home it was found in, and whether its listing is complete.
//
// The scan narrows by user, so it has IndexColumn. OptimizedColumn alone keeps osquery from
// indexing every other column, as --extensions_default_index does one with no options: an index on
// a column the scan does not narrow by costs one full scan per value in an IN list.
func JavaRuntimesColumns() []table.ColumnDefinition {
	return []table.ColumnDefinition{
		// IMPLEMENTOR and IMPLEMENTOR_VERSION, such as "Azul Systems, Inc." and Zulu21.32+17-CA.
		table.TextColumn("vendor", table.OptimizedColumn()),
		table.TextColumn("vendor_version", table.OptimizedColumn()),
		// JAVA_VERSION, such as 21.0.2 or 1.8.0_392, and JAVA_RUNTIME_VERSION, such as
		// 21.0.2+13-LTS, which JDK 8 builds do not write.
		table.TextColumn("java_version", table.OptimizedColumn()),
		table.TextColumn("runtime_version", table.OptimizedColumn()),
		// OS_NAME and OS_ARCH, the platform the runtime was built for.
		table.TextColumn("os_name", table.OptimizedColumn()),
		table.TextColumn("os_arch", table.OptimizedColumn()),
		// CFBundleIdentifier and CFBundleVersion from a macOS bundle's Contents/Info.plist.
		table.TextColumn("bundle_identifier", table.OptimizedColumn()),
		table.TextColumn("bundle_version", table.OptimizedColumn()),
		// The runtime's home, the directory its release file is in.
		table.TextColumn("java_home", table.OptimizedColumn()),
		// system, app_bundled, intellij, gradle, sdkman, asdf, mise or jabba, and the folder read.
		table.TextColumn("location", table.OptimizedColumn()),
		table.TextColumn("location_path", table.OptimizedColumn()),
		// Not OptimizedColumn: osquery 5.14 through 5.24.0 drops an optimized IN list when it
		// rescans the table (osquery#9230), so rows about a value the query names would be missing.
		table.TextColumn("user", table.IndexColumn()),
		// Matches the uid of core osquery's per-user tables, so `JOIN users USING (uid)` works.
		table.BigIntColumn("uid", table.OptimizedColumn()),
		// The whole SID on Windows, where uid is only its last part, and the uid on macOS and Linux.
		table.TextColumn("user_id", table.OptimizedColumn()),
		// 1 when the runtime's release file, and its Info.plist where there is one, were read in
		// full with nothing left out, and its folder was listed in full. 0 on every finding row.
		table.IntegerColumn("scan_complete", table.OptimizedColumn()),
		table.TextColumn("warning", table.OptimizedColumn()),
	}
}

// JavaRuntimesGenerate generates the table's rows.
func JavaRuntimesGenerate(ctx context.Context, queryContext table.QueryContext,
	socketPath string) ([]map[string]string, error) {
	return generate(ctx, queryContext, utils.SocketClienter(socketPath))
}

// generate is JavaRuntimesGenerate with the osquery client injected, so tests drive it through a
// mock. The accounts' homes are read first, and then the system locations, within their own time
// budget and in what the output caps leave. A `user =` constraint skips the system locations,
// whose rows belong to no account and which SQLite would filter out.
func generate(ctx context.Context, queryContext table.QueryContext,
	clienter utils.OsqueryClienter) ([]map[string]string, error) {
	userFilter, _ := projectscan.Filters(queryContext)
	found := scanner.DiscoverAll(ctx, clienter, userFilter, nil)
	if userFilter == nil {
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
		system := systemRows(ctx, time.Now().Add(fsscan.WalkTimeout()))
		found = append(found, fitSystemRows(system, room)...)
	}
	rows := make([]map[string]string, 0, len(found))
	for _, r := range found {
		rows = append(rows, publish(r))
	}
	return rows, nil
}

// fitSystemRows keeps every finding and the listed system rows that fit room, in order, stopping
// at the first that does not. The kept rows of the folder it stops in are marked incomplete, and
// the limit it reached is reported.
func fitSystemRows(rows []row, room projectscan.Limits) []row {
	kept := make([]row, 0, len(rows))
	byRows, byBytes := false, false
	cutFolder := ""
	for _, r := range rows {
		if r.Entry.Listed() {
			if byRows || byBytes {
				continue
			}
			size := scanner.RowBytes(r, fsscan.UserHome{})
			if room.Rows <= 0 || size > room.Bytes {
				byRows, byBytes, cutFolder = room.Rows <= 0, size > room.Bytes, r.ProjectPath
				continue
			}
			room.Rows--
			room.Bytes -= size
		}
		kept = append(kept, r)
	}
	for index := range kept {
		if cutFolder != "" && kept[index].ProjectPath == cutFolder {
			kept[index].ScanComplete = false
		}
	}
	if byRows {
		kept = append(kept, row{Warning: projectscan.Warning{Code: warnSystemRowLimit,
			Limit: maxRows}})
	}
	if byBytes {
		kept = append(kept, row{Warning: projectscan.Warning{Code: warnSystemOutputSize,
			Limit: maxOutputBytes}})
	}
	return kept
}

// The closed sets checked before a row is reported: the file a warning is about and the location
// column.
var (
	allowedSourceFiles = map[string]struct{}{releaseFile: {}, plistFile: {}}
	allowedLocations   = map[string]struct{}{locationSystem: {}, locationBundled: {},
		locationIntelliJ: {}, locationGradle: {}, locationSDKMAN: {}, locationAsdf: {},
		locationMise: {}, locationJabba: {}}
)

// publish converts a row to the strings osquery receives, applying each column's rule. Each value
// is checked again against its grammar, which the parser already applied, so its form is a fact
// at the point the row is reported.
func publish(r row) map[string]string {
	published := projectscan.PublishBase(r, warnSentences, allowedSourceFiles)
	// This table has no project: the folder read is location_path.
	delete(published, "project_path")
	entry := r.Entry
	for column, value := range map[string]struct {
		text    string
		grammar *regexp.Regexp
	}{
		"vendor":            {entry.Vendor, vendorGrammar},
		"vendor_version":    {entry.VendorVersion, vendorVersionGrammar},
		"java_version":      {entry.JavaVersion, javaVersionGrammar},
		"runtime_version":   {entry.RuntimeVersion, runtimeVersionGrammar},
		"os_name":           {entry.OSName, osNameGrammar},
		"os_arch":           {entry.OSArch, osArchGrammar},
		"bundle_identifier": {entry.BundleID, bundleIDGrammar},
		"bundle_version":    {entry.BundleVersion, bundleVersionGrammar},
	} {
		published[column] = ""
		if validValue(value.text, value.grammar) {
			published[column] = value.text
		}
	}
	published["location"] = projectscan.ClosedValue(entry.Location, allowedLocations)
	published["location_path"] = publishedFolder(r)
	published["java_home"] = publishedHome(r, published["location_path"])
	return published
}

// publishedFolder is the location_path of a row: a home folder under PublishedPath's rule, or a
// system folder when it is one of the folders this table reads on this platform, and "" otherwise.
func publishedFolder(r row) string {
	if r.ProjectPath == "" {
		return ""
	}
	if r.Home != "" {
		return projectscan.PublishedPath(r.ProjectPath, r.Home)
	}
	root, ok := systemRoot()
	if !ok {
		return ""
	}
	for _, loc := range systemLocations(runtime.GOOS) {
		if r.ProjectPath == filepath.Join(root, loc.folder) {
			return r.ProjectPath
		}
	}
	return ""
}

// publishedHome is the java_home of a row: the reported folder and the directories below it,
// each a name in nameGrammar, and "" when the folder is not reported or a name is not in it.
func publishedHome(r row, folder string) string {
	if folder == "" || r.Entry.JavaHome == "" {
		return ""
	}
	rel, err := filepath.Rel(r.ProjectPath, r.Entry.JavaHome)
	if err != nil || rel == "." {
		return ""
	}
	for _, name := range strings.Split(rel, string(filepath.Separator)) {
		if !validName(name) {
			return ""
		}
	}
	return filepath.Join(folder, rel)
}
