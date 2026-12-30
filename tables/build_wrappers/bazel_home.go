package build_wrappers

import (
	"path/filepath"
	"regexp"

	"github.com/macadmins/osquery-extension/pkg/fsscan"
	"github.com/macadmins/osquery-extension/pkg/projectscan"
	"github.com/macadmins/osquery-extension/pkg/redact"
)

// Bazelisk v1.18.0 and later keep each downloaded Bazel binary in their cache by content, and
// record which binary each version is (downloadBazelIfNecessary in core/core.go at v1.31.0):
//
//   - <cache>/bazelisk/downloads/metadata/<origin>/<flavor>-<version>-<os>-<arch> is a mapping
//     file containing the SHA-256 of the binary in lowercase hex, written after a download.
//     <flavor> is bazel, or bazel_nojdk with BAZELISK_NOJDK, <os> is darwin, linux or windows and
//     <arch> is x86_64 or arm64 (platforms.DetermineBazelFilename).
//   - <cache>/bazelisk/downloads/sha256/<sha256>/bin/bazel, bazel.exe on Windows, is the binary.
//     Bazelisk reuses it when the mapping file can be read and os.Stat finds the binary it names,
//     and downloads it again otherwise.
//
// <cache> is Go's os.UserCacheDir: ~/Library/Caches on macOS, $XDG_CACHE_HOME or ~/.cache on
// Linux and %LocalAppData% on Windows, read here as AppData/Local in the profile. <origin> is the
// fork's name, bazelbuild for upstream, or BAZELISK_BASE_URL with every character other than a
// letter or digit replaced by - (dirForURL), so it is never reported. BAZELISK_HOME, and
// BAZELISK_HOME_<OS>, move the cache, and exist only in the configuration of the run that used
// them, so only the default cache is read.
//
// Bazelisk v1.17.0 and earlier kept binaries in <cache>/bazelisk/downloads/<origin>/<flavor>-...
// /bin/bazel, which later releases do not read. Those directories are counted, not listed.

// The metadata folder of the default cache on each operating system, relative to the home.
const (
	bazeliskMacFolder     = "Library/Caches/bazelisk/downloads/metadata"
	bazeliskLinuxFolder   = ".cache/bazelisk/downloads/metadata"
	bazeliskWindowsFolder = "AppData/Local/bazelisk/downloads/metadata"
)

// bazeliskFolderFor is the metadata folder Bazelisk uses on goos.
func bazeliskFolderFor(goos string) string {
	switch goos {
	case "darwin":
		return bazeliskMacFolder
	case "windows":
		return bazeliskWindowsFolder
	}
	return bazeliskLinuxFolder
}

// The caps on what reading the cache lists: origin directories, mapping files in one, and
// entries in the downloads folder and in each legacy origin.
const (
	maxBazeliskOrigins  = 1000
	maxBazeliskMappings = 1000
	maxBazeliskLegacy   = 1000
)

// maxMappingFileSize bounds the read of a mapping file, which contains 64 characters.
const maxMappingFileSize = 4096

// bazeliskMappingRe is the name of a mapping file: the flavor, the version, the operating system
// and the architecture.
var bazeliskMappingRe = regexp.MustCompile(`^(bazel|bazel_nojdk)-(.+)-(darwin|linux|windows)-(x86_64|arm64)$`)

// validBazelMappingName reports whether a mapping file name is reported as distribution_name: a
// name validDistributionName accepts, or one Bazelisk names from the flavor, OS and architecture,
// which bazeliskMappingRe allows only as fixed words, and a version checked as the version column
// is, a fixed version validBazelVersion accepts or a commit, with no known credential format in
// the name. That second form is not checked for the credential words a name taken from a URL is,
// as a patched release Bazelisk accepts, such as 7.4.1-monkey, can contain one.
func validBazelMappingName(name string) bool {
	if validDistributionName(name) {
		return true
	}
	match := bazeliskMappingRe.FindStringSubmatch(name)
	if match == nil || !distributionNameRe.MatchString(name) || redact.Secret(name) != name ||
		redact.ContainsDistinctiveToken(name) {
		return false
	}
	return validBazelVersion(match[2]) || bazelCommitRe.MatchString(match[2])
}

// bazeliskInstallerRe is the name of the mapping file Bazelisk writes for the installer script it
// downloads for `bazel completion` (downloadCompletionScriptIfNecessary,
// platforms.DetermineBazelInstallerFilename), which names no Bazel binary and is skipped.
var bazeliskInstallerRe = regexp.MustCompile(`^bazel-.+-installer-(darwin|linux|windows)-(x86_64|arm64)\.sh$`)

// bazeliskTempRe is the name of the file atomicWriteFile creates beside a mapping file and
// renames to it, which is skipped when the name is a mapping or installer file's: <name>.tmp and a
// random number from os.CreateTemp(parent, <name>.tmp) at v1.31.0, and <name>.tmp, which
// atomicWriteFile writes at v1.18.0.
var bazeliskTempRe = regexp.MustCompile(`^(.+)\.tmp[0-9]*$`)

// bazeliskLegacyRe is the name of a directory Bazelisk v1.17.0 and earlier created per binary:
// the flavor, the version, the operating system and the architecture
// (platforms.DetermineBazelFilename at v1.17.0), counted whether or not it still holds bin/bazel.
var bazeliskLegacyRe = regexp.MustCompile(`^bazel(?:_nojdk)?-.+-(?:darwin|linux|windows)-(?:x86_64|arm64)$`)

// readHomeBazeliskrc reads ~/.bazeliskrc, which Bazelisk reads after the nearest .bazeliskrc, and
// returns what it gave and a diagnostic row about it when it exists and could not be read. A
// stop before the read leaves it unread with no row, as the scan reports the stop.
func readHomeBazeliskrc(scope projectscan.HomeScope) (bazelHome, []row) {
	if !scope.Continue() {
		return bazelHome{unread: true}, nil
	}
	opts := seams.ReadOpts(maxFileSize, scope.Owner)
	data, err := fsscan.ReadProjectFile(scope.Home, ".", bazeliskrcFile, opts)
	if fsscan.ClassifyError(err) == fsscan.ClassRefusedPath {
		data, err = fsscan.ReadLinkTarget(scope.Home, scope.Storage, ".", bazeliskrcFile, opts,
			seams.LinkChecks(), err)
	}
	if err == nil {
		return bazelHome{settings: parseBazeliskrc(data)}, nil
	}
	if fsscan.ClassifyError(err) == fsscan.ClassAbsent || fsscan.IsNotDirectory(err) {
		return bazelHome{}, nil
	}
	note := row{ProjectPath: scope.Home, SourceFile: bazeliskrcFile, Warning: listFailure(err)}
	// listFailure names a cloud placeholder and a refused link, and ReadFailure the size cap.
	class := fsscan.ClassifyError(err)
	if class != fsscan.ClassCloudPlaceholder && class != fsscan.ClassRefusedPath {
		if failure, report := projectscan.ReadFailure(err, maxFileSize); report {
			note.Warning = failure
		}
	}
	return bazelHome{unread: true}, []row{note}
}

// readBazelisk lists the cache's metadata folder: one row per mapping file in each origin
// directory, then the legacy directories beside the metadata folder, counted.
func (scan *folderScan) readBazelisk(rel string) {
	if scan.stopped = !scan.scope.Continue(); scan.stopped {
		return
	}
	origins, links, truncated, err := listSubdirNames(scan.scope.Home, rel, maxBazeliskOrigins)
	if err != nil {
		scan.shared = append(scan.shared, listFailure(err))
		return
	}
	scan.listingFindings(links, truncated, maxBazeliskOrigins)
	downloads := filepath.Dir(rel)
	cacheRoot := filepath.Dir(downloads)
	for _, origin := range origins {
		if scan.stopped = !scan.scope.Continue(); scan.stopped {
			return
		}
		originRel := filepath.Join(rel, origin)
		if scan.elsewhere(originRel) {
			continue
		}
		if scan.stopped = !scan.scope.Continue(); scan.stopped {
			return
		}
		names, truncated, err := listDirNames(scan.scope.Home, originRel, maxBazeliskMappings)
		if err != nil {
			scan.shared = append(scan.shared, listFailure(err))
			continue
		}
		if truncated {
			scan.shared = append(scan.shared,
				projectscan.Warning{Code: warnEntriesTruncated, Limit: maxBazeliskMappings})
		}
		for _, name := range names {
			scan.inspectMapping(cacheRoot, originRel, origin, name)
			if scan.stopped {
				return
			}
		}
	}
	scan.countLegacy(downloads)
}

// bazeliskTempFile reports whether name is the temporary file Bazelisk writes a mapping or
// installer file to before it renames it.
func bazeliskTempFile(name string) bool {
	match := bazeliskTempRe.FindStringSubmatch(name)
	return match != nil && (bazeliskMappingRe.MatchString(match[1]) || bazeliskInstallerRe.MatchString(match[1]))
}

// inspectMapping reads one entry of an origin directory. An installer's mapping file and the
// temporary file of a mapping or installer file are skipped,
// and another name outside the mapping grammar, or a mapping name with a relative version, is a
// file Bazelisk never writes, and is counted in values_dropped. The row's installed is 1 when the
// mapping file contains a SHA-256 in the form Bazelisk writes and the binary it names is a regular
// file, 0 when that binary is absent, and NULL, counted in distribution_install_undecided, when
// the mapping file or the binary is a symbolic link, cannot be read or opened, is not a regular
// file, or the content is in another form, when the folder of binaries is stored elsewhere or
// cannot be probed, and for a Windows mapping outside Windows or the other way, whose binary has
// another name. distribution_type is nojdk when the mapping file's name says so, except for a commit
// under bazelbuild, counted in values_dropped.
func (scan *folderScan) inspectMapping(cacheRoot, originRel, origin, name string) {
	match := bazeliskMappingRe.FindStringSubmatch(name)
	if match == nil {
		if !bazeliskInstallerRe.MatchString(name) && !bazeliskTempFile(name) {
			scan.dropped++
		}
		return
	}
	if _, relative, _, _ := parseBazelVersion(match[2]); relative {
		// downloadBazel names a mapping file after the version ResolveVersion returns, never a
		// relative one such as latest or 7.x, so Bazelisk never writes or reads this file.
		scan.dropped++
		return
	}
	entry := wrapperEntry{Tool: toolBazel, Source: sourceHome, SourceFile: scan.folder.rel}
	// A value counted in values_dropped leaves the row incomplete, as on a Gradle or Maven row.
	partial := false
	switch {
	case match[1] != "bazel_nojdk":
	case origin == bazelUpstream && bazelCommitRe.MatchString(match[2]):
		// BAZELISK_NOJDK names the mapping file, but the default repository for commits has only
		// the binary with a JDK, and BAZELISK_FORMAT_URL, whose downloads are recorded under
		// bazelbuild too, names its own file, so which binary this is is not known.
		scan.dropped++
		partial = true
	default:
		entry.DistributionType = typeNojdk
	}
	if validBazelMappingName(name) {
		entry.DistributionName = name
	} else {
		scan.dropped++
		partial = true
	}
	switch version := match[2]; {
	case validBazelVersion(version):
		entry.Version = version
	case bazelCommitRe.MatchString(version):
		// A commit has no version to report.
	default:
		scan.dropped++
		partial = true
	}
	if scan.stopped = !scan.scope.Continue(); scan.stopped {
		return
	}
	data, err := fsscan.ReadProjectFile(scan.scope.Home, originRel, name,
		seams.ReadOpts(maxMappingFileSize, scan.scope.Owner))
	switch {
	case err != nil && (fsscan.ClassifyError(err) == fsscan.ClassAbsent || fsscan.IsNotDirectory(err)):
		// Removed since the listing, or a directory with the name, which Bazelisk cannot read.
		return
	case err != nil || !lowerSHA256Re.Match(data):
		scan.unsure++
		partial = true
	case (match[3] == "windows") != (bazelGOOS == "windows"):
		// Bazelisk names the binary bazel.exe on Windows and bazel elsewhere, for the OS it runs
		// on, which wrote this mapping, so the binary this OS would look for is not the one named.
		entry.Hash = string(data)
		scan.unsure++
		partial = true
	default:
		entry.Hash = string(data)
		// The folder of binaries is probed once, before the first is opened, as each origin directory
		// is before it is listed.
		content := filepath.Join(cacheRoot, "downloads", "sha256")
		binary := "bazel"
		if bazelGOOS == "windows" {
			binary += ".exe"
		}
		if !scan.contentProbed {
			if scan.stopped = !scan.scope.Continue(); scan.stopped {
				return
			}
			scan.contentElsewhere = scan.elsewhere(content)
			scan.contentProbed = true
		}
		if scan.contentElsewhere {
			scan.unsure++
			partial = true
			break
		}
		mode, found, undecided := scan.probeEntry(filepath.Join(content, entry.Hash, "bin", binary))
		if scan.stopped {
			return
		}
		switch {
		case undecided || (found && !mode.IsRegular()):
			scan.unsure++
			partial = true
		default:
			entry.Installed = installedBit(found)
		}
	}
	scan.entries = append(scan.entries, entry)
	scan.partial = append(scan.partial, partial)
}

// countLegacy counts the binary directories Bazelisk v1.17.0 and earlier created in the downloads
// folder, under any directory other than metadata, sha256 and _tmp, by name, without opening
// bin/bazel in each. The count is descriptive: no later Bazelisk runs what they hold. The downloads folder and each origin
// directory are probed before they are listed, as the metadata folder is, so one stored elsewhere
// is reported and not enumerated, and one that cannot be probed is skipped (legacyElsewhere).
func (scan *folderScan) countLegacy(downloads string) {
	if scan.stopped = !scan.scope.Continue(); scan.stopped {
		return
	}
	if scan.legacyElsewhere(downloads) {
		return
	}
	if scan.stopped = !scan.scope.Continue(); scan.stopped {
		return
	}
	origins, _, truncated, err := listSubdirNames(scan.scope.Home, downloads, maxBazeliskLegacy)
	if err != nil {
		return
	}
	legacy := 0
	for _, origin := range origins {
		if origin == "metadata" || origin == "sha256" || origin == "_tmp" {
			continue
		}
		originRel := filepath.Join(downloads, origin)
		if scan.stopped = !scan.scope.Continue(); scan.stopped {
			return
		}
		if scan.legacyElsewhere(originRel) {
			continue
		}
		if scan.stopped = !scan.scope.Continue(); scan.stopped {
			return
		}
		names, _, cut, err := listSubdirNames(scan.scope.Home, originRel, maxBazeliskLegacy)
		if err != nil {
			continue
		}
		truncated = truncated || cut
		for _, name := range names {
			if bazeliskLegacyRe.MatchString(name) {
				legacy++
			}
		}
	}
	if legacy > 0 {
		scan.descriptive = append(scan.descriptive,
			projectscan.Warning{Code: warnBazeliskLegacy, Count: legacy})
	}
	if truncated {
		// The count is descriptive, so a listing cut short leaves the mapping file rows complete.
		scan.descriptive = append(scan.descriptive,
			projectscan.Warning{Code: warnBazeliskLegacyTruncated, Limit: maxBazeliskLegacy})
	}
}

// legacyElsewhere probes the downloads folder or a legacy origin directory as elsewhere does, and
// reports whether it is not listed. As the count is descriptive, a probe that fails is skipped, as
// a listing that fails is, and leaves the mapping file rows complete.
func (scan *folderScan) legacyElsewhere(rel string) bool {
	shared := len(scan.shared)
	skip := scan.elsewhere(rel)
	scan.shared = scan.shared[:shared]
	return skip
}
