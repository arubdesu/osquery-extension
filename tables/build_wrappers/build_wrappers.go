// Package build_wrappers implements the build_wrappers table of build wrappers, which today
// covers the Gradle and Maven wrappers and Bazelisk: one row per Gradle or Maven wrapper a project
// on this host configures, from gradle/wrapper/gradle-wrapper.properties and
// .mvn/wrapper/maven-wrapper.properties at its root, one per project with .bazelversion at its
// root, and one per Gradle, Maven, mvnd or Bazel distribution a wrapper downloaded into the
// account's home, under ~/.gradle/wrapper/dists, ~/.m2/wrapper/dists and Bazelisk's cache.
//
// gradlew and mvnw run a jar or script committed to the project, which downloads a build tool
// distribution from the URL the properties file names into the account's home and runs it. A
// project row says what a project's wrapper downloads and from which host, whether the file pins
// the distribution's SHA-256, and the SHA-256 of the committed wrapper jar. A home row says which
// distributions are on disk, whether the wrapper finished installing each, and the version each
// one's own files state, read from a file in one of its jars without extracting it. The table never
// runs a wrapper, a build tool or Java, never contacts a host, and never hashes a distribution.
//
// Credential handling. Every column has a value from a closed set, an integer, a value checked
// against a version, host, hash, name or SHA-256 grammar, the account's name and identifiers as
// osquery's users table reports them, or the project path. Of a distribution URL the host is
// reported, and only when the URL is in a form this table reads as java.net.URI does, and the
// distribution's name, the file name without its extension, only when it is in a narrow grammar
// with no known credential format and no credential word. Its user information, query and
// fragment and the rest of its path never reach a column, and distribution_url_credential says
// whether any part looked like a credential. A home row's project_path is the distribution
// folder. The project path has no grammar, because a user names their directories. It is redacted for known
// token formats and must be absolute, clean and inside the home it was found in, or it is
// emptied.
package build_wrappers

import (
	"context"
	"math"
	"strings"
	"time"

	"github.com/osquery/osquery-go/plugin/table"

	"github.com/macadmins/osquery-extension/pkg/fsscan"
	"github.com/macadmins/osquery-extension/pkg/projectscan"
	"github.com/macadmins/osquery-extension/pkg/utils"
)

// The source column's values.
const (
	sourceProject = "project"
	sourceHome    = "home"
)

// wrapperEntry is one wrapper a project configures or one distribution in a home. Its string
// fields for an INTEGER column are "1", "0" or empty, which osquery reports as NULL.
type wrapperEntry struct {
	Tool, Version, DistributionVersion string
	// ToolUnknown is set on a Maven project row when the readers may take names that state
	// different tools, maven or mvnd, and on a home row with an mvnd name whose files are Maven's,
	// so the tool column is empty while the row is still listed.
	ToolUnknown                        bool
	DistributionType, DistributionName string
	Host, Hash                         string
	URLCredential                      bool
	// URLCredentialUnknown is set when a reader may request a URL this table cannot read, so
	// distribution_url_credential is NULL unless another reading has a credential.
	URLCredentialUnknown       bool
	DistributionSHA256Recorded string
	DistributionSHA256         string
	ValidateURL                string
	JarSHA256                  string
	WrapperSHA256Recorded      string
	WrapperSHA256              string
	WrapperVersion             string
	Installed                  string
	Source, SourceFile         string
	// Bazel is set on a Bazelisk project row until generate settles it with ~/.bazeliskrc.
	Bazel *bazelProject
}

// Listed reports whether the entry describes a wrapper or distribution.
func (entry wrapperEntry) Listed() bool { return entry.Tool != "" }

// BuildWrappersColumns returns the table schema. The columns run in the order go_modules uses:
// the tool and the distribution's version and name, what the file sets for it and whether a home
// row is installed, the kind of record, the file and the project it comes from, the user it was
// found for, the hashes (the Gradle directory name and the checksums of the distribution and the
// jar), and whether the listing is complete.
//
// The scan narrows by project_path and user, so they have IndexColumn. OptimizedColumn alone keeps
// osquery from indexing every other column, as --extensions_default_index does one with no
// options: an index on a column the scan does not narrow by costs one full scan per value in an IN
// list.
func BuildWrappersColumns() []table.ColumnDefinition {
	return []table.ColumnDefinition{
		// gradle, maven or mvnd, empty on a Maven project row whose readers may choose different
		// tools.
		table.TextColumn("tool", table.OptimizedColumn()),
		// The version the distribution's file or directory name states, empty when the name does
		// not follow the tool's naming rule.
		table.TextColumn("version", table.OptimizedColumn()),
		// On a home row, the version the downloaded distribution's own files state, empty when
		// they state none or disagree.
		table.TextColumn("distribution_version", table.OptimizedColumn()),
		// bin or all for Gradle, bin for a Maven or mvnd name with -bin, otherwise empty.
		table.TextColumn("distribution_type", table.OptimizedColumn()),
		// The distribution's file name without its extension, as the wrapper jar names its
		// directory. The only-script mvnw also removes -bin from the name of its directory.
		table.TextColumn("distribution_name", table.OptimizedColumn()),
		// The host of distributionUrl, with its port when it has one. Empty on a home row.
		table.TextColumn("distribution_host", table.OptimizedColumn()),
		// 1 when distributionUrl has user information anywhere in it, a known credential format or
		// a parameter named like a credential, 0 when it has none, NULL on a home row.
		table.IntegerColumn("distribution_url_credential", table.OptimizedColumn()),
		// Gradle's validateDistributionUrl as Boolean.parseBoolean reads it, NULL when unset.
		table.IntegerColumn("validate_distribution_url", table.OptimizedColumn()),
		// Maven's wrapperVersion, as the wrapper plugin wrote it.
		table.TextColumn("wrapper_version", table.OptimizedColumn()),
		// On a home row, 1 when the wrapper finished installing the distribution and reuses it,
		// and 0 when it does not. NULL on a project row.
		table.IntegerColumn("installed", table.OptimizedColumn()),
		// project or home.
		table.TextColumn("source", table.OptimizedColumn()),
		// The properties file of a project row, or the dists folder of a home row, relative to
		// the project or the home.
		table.TextColumn("source_file", table.OptimizedColumn()),
		// Not OptimizedColumn: osquery 5.14 through 5.24.0 drops an optimized IN list when it
		// rescans the table (osquery#9230), so rows about a value the query names would be missing.
		table.TextColumn("project_path", table.IndexColumn()),
		table.TextColumn("user", table.IndexColumn()),
		// Matches the uid of core osquery's per-user tables, so `JOIN users USING (uid)` works.
		table.BigIntColumn("uid", table.OptimizedColumn()),
		// The whole SID on Windows, where uid is only its last part, and the uid on macOS and Linux.
		table.TextColumn("user_id", table.OptimizedColumn()),
		// The name of the directory the Gradle wrapper keeps the distribution in, which it
		// derives from the URL, on a Gradle project row, and the directory's name on a home row.
		table.TextColumn("distribution_hash", table.OptimizedColumn()),
		table.IntegerColumn("distribution_sha256_recorded", table.OptimizedColumn()),
		table.TextColumn("distribution_sha256", table.OptimizedColumn()),
		// The SHA-256 of the committed wrapper jar, empty when there is none.
		table.TextColumn("wrapper_file_sha256", table.OptimizedColumn()),
		// Maven's wrapperSha256Sum, which the mvnw scripts check the jar they download against.
		table.IntegerColumn("wrapper_sha256_recorded", table.OptimizedColumn()),
		table.TextColumn("wrapper_sha256", table.OptimizedColumn()),
		// 1 when the row's own file or folder was read in full with nothing left out, and the
		// scan of its project was not stopped partway. 0 on every diagnostic row.
		table.IntegerColumn("scan_complete", table.OptimizedColumn()),
		table.TextColumn("warning", table.OptimizedColumn()),
	}
}

// BuildWrappersGenerate generates the table's rows.
func BuildWrappersGenerate(ctx context.Context, queryContext table.QueryContext,
	socketPath string) ([]map[string]string, error) {
	return generate(ctx, queryContext, utils.SocketClienter(socketPath))
}

// generate is BuildWrappersGenerate with the osquery client injected, so tests drive it
// through a mock. main.go registers the table through utils.RecoverPanics.
func generate(ctx context.Context, queryContext table.QueryContext,
	clienter utils.OsqueryClienter) ([]map[string]string, error) {
	userFilter, pathFilter := projectscan.Filters(queryContext)
	homes := map[string]*bazelHome{}
	// The scan sets its own deadline from the same budget just after this one, so this one
	// passes first.
	deadline := time.Now().Add(fsscan.WalkTimeout())
	budget := func() bool { return fsscan.BudgetRemains(ctx, deadline) }
	found := newScanner(homes, budget).DiscoverAll(ctx, clienter, userFilter, pathFilter)
	rows := make([]map[string]string, 0, len(found))
	for _, r := range settleBazelRows(found, homes) {
		rows = append(rows, publish(r))
	}
	return rows, nil
}

// settleBazelRows settles each Bazelisk project row with its own account's ~/.bazeliskrc, and adds
// the findings about it after it. A home whose rows were not read, because a cap, the time
// budget or a cancellation stopped the projects first, leaves the values ~/.bazeliskrc can set
// unreported.
func settleBazelRows(found []row, homes map[string]*bazelHome) []row {
	out := make([]row, 0, len(found))
	for _, r := range found {
		if r.Entry.Bazel == nil {
			out = append(out, r)
			continue
		}
		owner := fsscan.UserHome{ID: r.UserID}.OwnerID()
		entry, result := resolveBazel(r.Entry, homes[homeKey(owner, r.Home)])
		r.Entry = entry
		r.ScanComplete = r.ScanComplete && result.complete
		out = append(out, r)
		for _, finding := range bazelFindings(result) {
			out = append(out, findingRow(r, finding))
		}
	}
	return out
}

// bazelFinding is a finding settling adds after a Bazelisk project row, and the file it is about.
type bazelFinding struct {
	file    string
	warning projectscan.Warning
}

// bazelFindings are the findings about a settled Bazelisk project row, in order.
func bazelFindings(result bazelResolution) []bazelFinding {
	var findings []bazelFinding
	note := func(file string, w projectscan.Warning) {
		findings = append(findings, bazelFinding{file: file, warning: w})
	}
	if result.readersDiffer {
		note(bazelVersionFile, projectscan.Warning{Code: warnBazelReadersDiffer})
	}
	if result.dropped > 0 {
		note(bazelVersionFile, projectscan.Warning{Code: warnValuesDropped, Count: result.dropped})
	}
	if result.droppedSettings > 0 {
		note(bazeliskrcFile, projectscan.Warning{Code: warnValuesDropped, Count: result.droppedSettings})
	}
	if result.notModeled > 0 {
		note(bazeliskrcFile, projectscan.Warning{Code: warnBazeliskrcNotModeled, Count: result.notModeled})
	}
	if result.wrapperUndecided {
		note(bazelWrapperFile, projectscan.Warning{Code: warnBazelWrapperUndecided})
	}
	if result.configUnread {
		note(bazeliskrcFile, projectscan.Warning{Code: warnBazeliskrcUnread})
	}
	return findings
}

// findingRow is the diagnostic row of a finding about the Bazelisk project row r.
func findingRow(r row, finding bazelFinding) row {
	return row{User: r.User, UID: r.UID, UserID: r.UserID, Home: r.Home, ProjectPath: r.ProjectPath,
		NamedPath: r.NamedPath, SourceFile: finding.file, Warning: finding.warning}
}

// widestBazelFindings is every finding settling can add, each count at its widest, for the output
// cap: the cap counts no diagnostic row, and these are added after it is applied.
var widestBazelFindings = bazelFindings(bazelResolution{readersDiffer: true, dropped: math.MaxInt,
	droppedSettings: math.MaxInt, notModeled: math.MaxInt, wrapperUndecided: true, configUnread: true})

// The widest value of each column a Bazelisk project row's settings can fill: a version, a host
// and port, a SHA-256 and a distribution type.
var bazelMeasureWidths = map[string]int{"version": maxBazelVersionLen,
	"distribution_host": maxHostLen + len(":65535"), "distribution_sha256": 64,
	"wrapper_file_sha256": 64, "distribution_type": len(typeNojdk),
	"distribution_url_credential": 1, "distribution_sha256_recorded": 1}

// measured is publish for the output cap. A Bazelisk project row is settled after the cap is
// applied, so each column its settings fill is measured at its widest, and the settled row is
// never longer than the one measured. Its warning column is lengthened by every finding settling
// can add after it, each as a JSON object with a comma, so those rows count against the cap too.
func measured(r row) map[string]string {
	columns := publish(r)
	if r.Entry.Bazel != nil {
		for column, width := range bazelMeasureWidths {
			if len(columns[column]) < width {
				columns[column] = strings.Repeat("0", width)
			}
		}
		findings := 0
		for _, finding := range widestBazelFindings {
			findings += jsonObjectBytes(publish(findingRow(r, finding))) + 1
		}
		columns["warning"] += strings.Repeat("0", findings)
	}
	return columns
}

// jsonObjectBytes is the most bytes columns can take as a JSON object, as projectscan's RowBytes
// counts them.
func jsonObjectBytes(columns map[string]string) int {
	total := 2 + max(len(columns)-1, 0)
	for column, value := range columns {
		total += projectscan.JSONWidth(column) + projectscan.JSONWidth(value) + 5
	}
	return total
}

// The closed sets checked before a row is reported. Every value comes from a constant in this
// package, and the check makes that a fact rather than a claim.
var (
	allowedSourceFiles = map[string]struct{}{gradlePropertiesFile: {}, gradleJarFile: {},
		mavenPropertiesFile: {}, mavenJarFile: {}, gradleDistsFolder: {}, mavenDistsFolder: {},
		bazelVersionFile: {}, bazeliskrcFile: {}, bazelWrapperFile: {}, bazeliskMacFolder: {},
		bazeliskLinuxFolder: {}, bazeliskWindowsFolder: {}}
	allowedTools   = map[string]struct{}{toolGradle: {}, toolMaven: {}, toolMvnd: {}, toolBazel: {}}
	allowedTypes   = map[string]struct{}{typeBin: {}, typeAll: {}, typeNojdk: {}}
	allowedSources = map[string]struct{}{sourceProject: {}, sourceHome: {}}
	allowedBits    = map[string]struct{}{"1": {}, "0": {}}
)

// publish converts a row to the strings osquery receives, checking each value against its
// grammar again, which the parser already applied, so its form is a fact at the point the row is
// reported.
func publish(r row) map[string]string {
	columns := projectscan.PublishBase(r, warnSentences, allowedSourceFiles)
	entry := r.Entry
	columns["tool"] = ""
	if !entry.ToolUnknown {
		columns["tool"] = projectscan.ClosedValue(entry.Tool, allowedTools)
	}
	columns["version"] = ""
	if validVersion(entry.Tool, entry.Version) {
		columns["version"] = entry.Version
	}
	columns["distribution_version"] = ""
	if validVersion(entry.Tool, entry.DistributionVersion) {
		columns["distribution_version"] = entry.DistributionVersion
	}
	columns["distribution_type"] = projectscan.ClosedValue(entry.DistributionType, allowedTypes)
	columns["distribution_name"] = ""
	if validDistributionName(entry.DistributionName) ||
		(entry.Tool == toolBazel && entry.Source == sourceHome && validBazelMappingName(entry.DistributionName)) {
		columns["distribution_name"] = entry.DistributionName
	}
	columns["distribution_host"] = ""
	if _, ok := javaServerHost(entry.Host); ok && entry.Tool != toolBazel {
		columns["distribution_host"] = entry.Host
	} else if entry.Tool == toolBazel && validBazelHost(entry.Host) {
		columns["distribution_host"] = entry.Host
	}
	columns["distribution_hash"] = ""
	if validHash(entry.Tool, entry.Hash) {
		columns["distribution_hash"] = entry.Hash
	}
	columns["distribution_sha256"], columns["wrapper_sha256"] = "", ""
	if sha256Re.MatchString(entry.DistributionSHA256) {
		columns["distribution_sha256"] = entry.DistributionSHA256
	}
	if sha256Re.MatchString(entry.WrapperSHA256) {
		columns["wrapper_sha256"] = entry.WrapperSHA256
	}
	columns["wrapper_file_sha256"] = ""
	if lowerSHA256Re.MatchString(entry.JarSHA256) {
		columns["wrapper_file_sha256"] = entry.JarSHA256
	}
	columns["wrapper_version"] = ""
	if mavenVersionRe.MatchString(entry.WrapperVersion) {
		columns["wrapper_version"] = entry.WrapperVersion
	}
	columns["validate_distribution_url"] = projectscan.ClosedValue(entry.ValidateURL, allowedBits)
	columns["installed"] = projectscan.ClosedValue(entry.Installed, allowedBits)
	columns["source"] = projectscan.ClosedValue(entry.Source, allowedSources)
	columns["source_file"] = projectscan.ClosedValue(entry.SourceFile, allowedSourceFiles)
	// The project-only integer columns are NULL on a home row and a diagnostic row.
	columns["distribution_url_credential"] = ""
	columns["distribution_sha256_recorded"] = ""
	columns["wrapper_sha256_recorded"] = ""
	if columns["source"] == sourceProject {
		if entry.URLCredential || !entry.URLCredentialUnknown {
			columns["distribution_url_credential"] = utils.BoolToIntString(entry.URLCredential)
		}
		// A Maven key the readers disagree on leaves its recorded column NULL.
		columns["distribution_sha256_recorded"] = projectscan.ClosedValue(
			entry.DistributionSHA256Recorded, allowedBits)
		if entry.Tool != toolGradle {
			columns["wrapper_sha256_recorded"] = projectscan.ClosedValue(entry.WrapperSHA256Recorded,
				allowedBits)
		}
	}
	return columns
}
