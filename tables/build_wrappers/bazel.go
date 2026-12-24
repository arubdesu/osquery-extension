package build_wrappers

import (
	"bytes"
	"maps"
	"net/url"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"

	"github.com/macadmins/osquery-extension/pkg/projectscan"
	"github.com/macadmins/osquery-extension/pkg/redact"
)

// Bazelisk is a launcher installed as `bazel`. It reads the Bazel version and its download
// settings from files in the project and the home, downloads that Bazel into the account's cache
// and runs it, or runs the project's tools/bazel wrapper instead. Everything here follows
// Bazelisk v1.31.0:
//
//   - The version is USE_BAZEL_VERSION from the configuration, or else the first line of the
//     nearest .bazelversion at or above the directory Bazelisk runs in, or else
//     USE_BAZEL_FALLBACK_VERSION (GetBazelVersion in core/core.go, ws.FindFile in ws/ws.go). The
//     first line is what bufio.Scanner's ScanLines returns: the text up to the first line feed,
//     without one carriage return before it.
//   - The configuration is the environment, then the nearest .bazeliskrc at or above that
//     directory, then ~/.bazeliskrc, and a key's value is the first of these that sets it to
//     something other than an empty string (MakeDefaultConfig, config.Layered in
//     config/config.go). A .bazeliskrc is split on line feeds. A line whose first character is #
//     is a comment, a line with no = is skipped, and the rest is split on the first =, with
//     strings.TrimSpace applied to both sides. A later line replaces an earlier one with the same
//     key (parseFileConfig).
//   - The download host is the one BAZELISK_FORMAT_URL or BAZELISK_BASE_URL names, or, with
//     neither, releases.bazel.build for a release, release candidate or rolling release,
//     github.com for a fork, written fork/version, and storage.googleapis.com for a commit
//     (ResolveVersion in core/repositories.go, repositories/gcs.go, repositories/github.go).
//   - BAZELISK_VERIFY_SHA256 is the SHA-256 the downloaded binary must have, and BAZELISK_NOJDK
//     set to anything but 0 selects the binary without a bundled JDK (downloadBazelIfNecessary,
//     platforms.DetermineBazelFilename).
//   - Before running Bazel, Bazelisk runs the first of tools/bazel.<os>-<arch>, tools/bazel.<arch>
//     and tools/bazel, with .exe added on Windows, then tools/bazel.ps1, tools/bazel.bat and
//     tools/bazel there, at the workspace root, the nearest directory with MODULE.bazel,
//     REPO.bazel, WORKSPACE.bazel or WORKSPACE, that is not a directory and, except on Windows,
//     has an execute bit (maybeDelegateToWrapperFromDir, ws.FindWorkspaceRoot).
//
// A project row is listed for a project with .bazelversion at its root. The nearest .bazeliskrc
// comes from projectscan's upward search, which stops at the home, and ~/.bazeliskrc is read with
// the home rows, so the row's values are settled in generate once both are known.

// The files read in each project for Bazelisk, relative to the project root.
const (
	bazelVersionFile = ".bazelversion"
	bazeliskrcFile   = ".bazeliskrc"
	bazelWrapperFile = "tools/bazel"
)

// toolBazel is the tool column of a Bazelisk row.
const toolBazel = "bazel"

// bazelUpstream is the fork Bazelisk reads a version with no fork as, versions.BazelUpstream.
const bazelUpstream = "bazelbuild"

// bazelCommitHost is the host of Bazelisk's default repository for commits.
const bazelCommitHost = "storage.googleapis.com"

// typeNojdk is the distribution_type of the Bazel binary without a bundled JDK.
const typeNojdk = "nojdk"

// The .bazeliskrc keys the table reads. The keys in notModeledKeys move the cache or change the
// wrapper Bazelisk runs, which the table does not follow, so a row whose configuration sets one
// describes the defaults and is incomplete.
const (
	keyUseBazelVersion  = "USE_BAZEL_VERSION"
	keyFallbackVersion  = "USE_BAZEL_FALLBACK_VERSION"
	keyBaseURL          = "BAZELISK_BASE_URL"
	keyFormatURL        = "BAZELISK_FORMAT_URL"
	keyVerifySHA256     = "BAZELISK_VERIFY_SHA256"
	keyNojdk            = "BAZELISK_NOJDK"
	keyBazeliskHome     = "BAZELISK_HOME"
	keyWrapperDirectory = "BAZELISK_WRAPPER_DIRECTORY"
	keySkipWrapper      = "BAZELISK_SKIP_WRAPPER"
)

// keyBazeliskHomeOS is the BAZELISK_HOME_<OS> key getBazeliskHome reads before BAZELISK_HOME, for
// the operating system Bazelisk runs on, which is this one.
var keyBazeliskHomeOS = keyBazeliskHome + "_" + strings.ToUpper(runtime.GOOS)

var (
	bazeliskrcKeys = map[string]struct{}{keyUseBazelVersion: {}, keyFallbackVersion: {},
		keyBaseURL: {}, keyFormatURL: {}, keyVerifySHA256: {}, keyNojdk: {}, keyBazeliskHome: {},
		keyBazeliskHomeOS: {}, keyWrapperDirectory: {}, keySkipWrapper: {}}
	notModeledKeys = []string{keyBazeliskHome, keyBazeliskHomeOS, keyWrapperDirectory, keySkipWrapper}
)

// maxSettingLen bounds a .bazeliskrc value the table keeps. A longer one is kept as oversized,
// which counts as set and is never reported.
const maxSettingLen = maxURLLen

// maxBazelVersionLen bounds the version this table reports.
const maxBazelVersionLen = 64

// The version forms of versions.Parse in Bazelisk v1.31.0 (versions/versions.go), in the order it
// tries them. Go's regexp is the one Bazelisk uses, so each matches exactly what Bazelisk's does.
var (
	bazelReleaseRe        = regexp.MustCompile(`^(\d+)\.\d+\.\d+$`)
	bazelTrackRe          = regexp.MustCompile(`^(\d+)\.(x|\*)$`)
	bazelPatchRe          = regexp.MustCompile(`^(\d+\.\d+\.\d+)-([\w\d]+)$`)
	bazelLatestRe         = regexp.MustCompile(`^latest(?:-(?P<offset>\d+))?$`)
	bazelCandidateRe      = regexp.MustCompile(`^(\d+\.\d+\.\d+)rc(\d+)$`)
	bazelCandidatePatchRe = regexp.MustCompile(`^(\d+\.\d+\.\d+)rc(\d+)-([\w\d]+)$`)
	bazelCommitRe         = regexp.MustCompile(`^[a-z0-9]{40}$`)
	bazelRollingRe        = regexp.MustCompile(`^\d+\.0\.0-pre\.\d{8}(\.\d+){1,2}$`)
)

// bazelVersionKind is which download repository versions.Parse sends a version to.
type bazelVersionKind int

const (
	bazelVersionInvalid bazelVersionKind = iota
	bazelVersionLTS
	bazelVersionCommit
	bazelVersionRolling
)

// parseBazelVersion is versions.Parse: the repository a version goes to, whether it is relative,
// so that the version that runs is decided at run time, and whether it is a fixed version this
// table reports. A track whose number does not fit an int is refused, as strconv.Atoi refuses it.
func parseBazelVersion(version string) (kind bazelVersionKind, relative, candidate, exact bool) {
	switch {
	case bazelReleaseRe.MatchString(version):
		return bazelVersionLTS, false, false, true
	case bazelTrackRe.MatchString(version):
		if !fitsInt(bazelTrackRe.FindStringSubmatch(version)[1]) {
			return bazelVersionInvalid, false, false, false
		}
		return bazelVersionLTS, true, false, false
	case bazelPatchRe.MatchString(version):
		return bazelVersionLTS, false, false, true
	case bazelLatestRe.MatchString(version):
		if offset := bazelLatestRe.FindStringSubmatch(version)[1]; offset != "" && !fitsInt(offset) {
			return bazelVersionInvalid, false, false, false
		}
		return bazelVersionLTS, true, false, false
	case bazelCandidateRe.MatchString(version), bazelCandidatePatchRe.MatchString(version):
		return bazelVersionLTS, false, true, true
	case version == "last_rc":
		return bazelVersionLTS, true, true, false
	case bazelCommitRe.MatchString(version):
		return bazelVersionCommit, false, false, false
	case version == "last_green":
		return bazelVersionCommit, true, false, false
	case bazelRollingRe.MatchString(version):
		return bazelVersionRolling, false, false, true
	case version == "rolling":
		return bazelVersionRolling, true, false, false
	}
	return bazelVersionInvalid, false, false, false
}

// fitsInt reports whether a run of ASCII digits is a number strconv.Atoi accepts on a 64-bit
// computer, where int has 64 bits.
func fitsInt(digits string) bool {
	trimmed := strings.TrimLeft(digits, "0")
	const maxInt = "9223372036854775807"
	return len(trimmed) < len(maxInt) || (len(trimmed) == len(maxInt) && trimmed <= maxInt)
}

// validBazelVersion reports whether version is one this table reports: a fixed release, release
// candidate, patched release or rolling release, as Bazelisk names them, of at most
// maxBazelVersionLen bytes and with no known credential format.
func validBazelVersion(version string) bool {
	if len(version) > maxBazelVersionLen || redact.ContainsDistinctiveToken(version) {
		return false
	}
	_, _, _, exact := parseBazelVersion(version)
	return exact
}

// bazelVersionLine is what the table kept of a .bazelversion file: its first line as Bazelisk
// reads it.
type bazelVersionLine struct {
	text      string
	oversized bool
}

// parseBazelVersionFile reads the first line of .bazelversion as bufio.Scanner's ScanLines
// returns it, and notes when Bazel's packaged launcher, scripts/packages/bazel.sh at Bazel 9.3.3,
// reads it differently. The launcher reads it with `read -r`, which keeps a carriage return, drops
// NUL bytes and removes leading and trailing spaces and tabs. The finding is reported when the row
// is settled, wherever Bazelisk takes the version from, as the launcher does not read .bazeliskrc.
func parseBazelVersionFile(data []byte) projectscan.Parsed[parsed] {
	raw := data
	if end := bytes.IndexByte(raw, '\n'); end >= 0 {
		raw = raw[:end]
	}
	line := bytes.TrimSuffix(raw, []byte("\r"))
	differ := bytes.HasSuffix(raw, []byte("\r")) || bytes.IndexByte(raw, 0) >= 0 ||
		len(bytes.Trim(line, " \t")) != len(line)
	value := bazelVersionLine{oversized: len(line) > maxSettingLen}
	if !value.oversized {
		value.text = string(line)
	}
	return projectscan.Parsed[parsed]{Value: parsed{present: true, bazelVersion: value,
		bazelReadersDiffer: differ}}
}

// bazeliskrc is what the table kept of a .bazeliskrc: the value of each key it reads, after the
// last line that sets it.
type bazeliskrc map[string]rcValue

// rcValue is one .bazeliskrc value, or oversized when it is longer than maxSettingLen.
type rcValue struct {
	text      string
	oversized bool
}

// set reports whether Bazelisk takes the value, which it does for anything but an empty string.
func (value rcValue) set() bool { return value.text != "" || value.oversized }

// parseBazeliskrc reads a .bazeliskrc as parseFileConfig does, keeping the keys the table reads.
// Values are copied, so the file's bytes are not kept.
func parseBazeliskrc(data []byte) bazeliskrc {
	settings := bazeliskrc{}
	for rest := data; len(rest) > 0; {
		line := rest
		if end := bytes.IndexByte(rest, '\n'); end >= 0 {
			line, rest = rest[:end], rest[end+1:]
		} else {
			rest = nil
		}
		if bytes.HasPrefix(line, []byte("#")) {
			continue
		}
		keyPart, valuePart, found := bytes.Cut(line, []byte("="))
		if !found {
			continue
		}
		key := string(bytes.TrimSpace(keyPart))
		if _, wanted := bazeliskrcKeys[key]; !wanted {
			continue
		}
		value := bytes.TrimSpace(valuePart)
		if len(value) > maxSettingLen {
			settings[key] = rcValue{oversized: true}
			continue
		}
		settings[key] = rcValue{text: string(value)}
	}
	return settings
}

// bazelProject is what a Bazelisk project row needs from its project's files until ~/.bazeliskrc
// is known: the first line of .bazelversion, the nearest .bazeliskrc, and the tools/bazel wrapper.
type bazelProject struct {
	version bazelVersionLine
	// readersDiffer is set when Bazel's launcher reads .bazelversion differently.
	readersDiffer bool
	// nearest is the nearest .bazeliskrc, nil when there is none up to the home, and
	// nearestUnread is set when one was found and could not be read.
	nearest       bazeliskrc
	nearestUnread bool
	// nearestAtHome is set when the nearest .bazeliskrc is ~/.bazeliskrc, which the home scan
	// reads again.
	nearestAtHome bool
	// wrapperSHA256 is the SHA-256 of tools/bazel when Bazelisk runs it, if it is executable, and
	// wrapperUndecided is set when which wrapper Bazelisk runs, or whether it runs one, is not known.
	wrapperSHA256    string
	wrapperUndecided bool
}

// bazelHome is what the table read of an account's ~/.bazeliskrc: its settings, or unread when
// it could not be read.
type bazelHome struct {
	settings bazeliskrc
	unread   bool
}

// bazelConfig is Bazelisk's layered configuration without the environment: the nearest
// .bazeliskrc, then ~/.bazeliskrc. A layer that could not be read leaves every key that no layer
// before it sets unknown.
type bazelConfig struct {
	layers []bazeliskrc
	unread []bool
}

// get returns the value Bazelisk takes for key and whether it is known.
func (config bazelConfig) get(key string) (rcValue, bool) {
	for index, layer := range config.layers {
		if config.unread[index] {
			return rcValue{}, false
		}
		if value := layer[key]; value.set() {
			return value, true
		}
	}
	return rcValue{}, true
}

// bazelResolution is what settling a project row gave: the findings to report beside it and
// whether the row is complete.
type bazelResolution struct {
	// dropped counts the values dropped from .bazelversion, and droppedSettings those from the
	// .bazeliskrc files.
	dropped, droppedSettings, notModeled int
	wrapperUndecided                     bool
	configUnread                         bool
	readersDiffer                        bool
	complete                             bool
}

// resolveBazel settles a Bazelisk project row's values from its project's files and the account's
// ~/.bazeliskrc, home being nil when that was not read. A value that depends on a setting that
// could not be read is not reported, and the row is incomplete. A value Bazelisk would fail on,
// such as a version it cannot parse, is counted in values_dropped.
func resolveBazel(entry wrapperEntry, home *bazelHome) (wrapperEntry, bazelResolution) {
	project := entry.Bazel
	entry.Bazel = nil
	result := bazelResolution{complete: true}
	homeLayer := bazelHome{unread: true}
	if home != nil {
		homeLayer = *home
	}
	// When the nearest .bazeliskrc is ~/.bazeliskrc and its two reads differ, the file changed
	// between them, so which revision Bazelisk reads is not known, and the settings are unread.
	nearestUnread := project.nearestUnread || (project.nearestAtHome && !homeLayer.unread &&
		!maps.Equal(project.nearest, homeLayer.settings))
	config := bazelConfig{layers: []bazeliskrc{project.nearest, homeLayer.settings},
		unread: []bool{nearestUnread, homeLayer.unread}}
	result.configUnread = nearestUnread || homeLayer.unread
	unknown := func() { result.complete = false }

	for _, key := range notModeledKeys {
		value, known := config.get(key)
		if !known {
			unknown()
		} else if value.set() {
			result.notModeled++
			result.complete = false
		}
	}

	// The version and, from its form, the default host.
	// Bazel's packaged launcher reads .bazelversion whatever .bazeliskrc sets, as it reads only
	// the environment's USE_BAZEL_VERSION, so a first line the two read differently withholds the
	// version wherever Bazelisk takes it from.
	spec, specKnown, versionFailed := bazelVersionSpec(config, project.version)
	result.readersDiffer = project.readersDiffer
	if result.readersDiffer {
		result.complete = false
	}
	expansion, expansionKnown := formatVersion(spec, specKnown)
	defaultHost := ""
	if specKnown {
		var version string
		if !versionFailed {
			version, defaultHost, versionFailed = readBazelVersionSpec(spec)
		}
		if versionFailed && versionFromFile(config, project.version) {
			result.dropped++
		} else if versionFailed {
			result.droppedSettings++
		} else if version != "" && !result.readersDiffer {
			entry.Version = version
		}
	} else {
		unknown()
	}

	// The download host and whether its URL looks like a credential.
	base, baseKnown := config.get(keyBaseURL)
	format, formatKnown := config.get(keyFormatURL)
	formatCredential, formatCredentialUnknown := false, false
	if formatKnown {
		formatCredential, formatCredentialUnknown = formatURLCredential(format, config, expansion, expansionKnown)
	}
	switch {
	case !baseKnown || !formatKnown:
		// A setting that was read and looks like a credential is reported as one.
		entry.URLCredential = (baseKnown && rcCredential(base)) || formatCredential
		entry.URLCredentialUnknown = true
		unknown()
	case base.set() && format.set():
		// Bazelisk refuses both at once when it downloads.
		entry.URLCredential = rcCredential(base) || formatCredential
		entry.URLCredentialUnknown = formatCredentialUnknown
		if formatCredentialUnknown {
			unknown()
		}
		result.droppedSettings++
	case format.set():
		// Both URL settings are known and the base URL is not set, so every layer was read and
		// BAZELISK_VERIFY_SHA256 is known.
		checksum, _ := config.get(keyVerifySHA256)
		host, _, _, ok := formatURLHostWith(format, checksum, expansion)
		entry.URLCredential = formatCredential
		entry.URLCredentialUnknown = formatCredentialUnknown
		if formatCredentialUnknown {
			// Every layer was read, so only %v with a relative version, or %m when the architectures
			// give different results, leaves it unknown.
			result.droppedSettings++
		}
		if ok {
			entry.Host = host
		} else {
			result.droppedSettings++
		}
	case base.set():
		entry.URLCredential = rcCredential(base)
		host, ok := baseURLHost(base)
		if ok {
			entry.Host = host
		} else {
			result.droppedSettings++
		}
	case specKnown && !versionFailed:
		entry.Host = defaultHost
	case !specKnown:
		unknown()
	}
	if specKnown {
		// resolveFork lists a fork's releases from a GitHub URL with the fork in it before any
		// download, and DownloadFromBaseURL and the default repositories put the version, and the
		// default fork repository the fork, in the URL they request, so either can make the
		// request a credential. A fork's relative version is resolved from a response before any
		// download whatever URL setting is set, so the URLs it requests are not all known.
		downloads := baseKnown && formatKnown && !format.set()
		credential, credentialUnknown := versionURLCredential(spec, downloads, !base.set())
		entry.URLCredential = entry.URLCredential || credential
		if credentialUnknown && !entry.URLCredential && !entry.URLCredentialUnknown {
			entry.URLCredentialUnknown = true
			if versionFromFile(config, project.version) {
				result.dropped++
			} else {
				result.droppedSettings++
			}
		}
	} else {
		// A version that is not known can be a relative fork version, whose release list URL has
		// the fork in it whatever URL setting is set. The row is already incomplete.
		entry.URLCredentialUnknown = true
	}
	if !specKnown || versionFailed {
		// Bazelisk downloads nothing for a version it refuses or a local binary, and a version
		// that is not known can be either.
		entry.Host = ""
	}

	// The pinned SHA-256 of the binary.
	if checksum, known := config.get(keyVerifySHA256); !known {
		unknown()
	} else {
		result.droppedSettings += readChecksum(checksum.text, checksum.set(),
			&entry.DistributionSHA256Recorded, &entry.DistributionSHA256)
	}

	// The binary flavor, where platforms.DetermineBazelFilename names the file Bazelisk downloads: from
	// BAZELISK_BASE_URL, releases.bazel.build or a fork's GitHub release. The default repository for
	// commits has only the binary with a JDK, and BAZELISK_FORMAT_URL names its own file. A version
	// or URL setting that is not known, or that Bazelisk refuses, is counted above.
	if nojdk, known := config.get(keyNojdk); !known {
		unknown()
	} else if nojdk.set() && nojdk.text != "0" && specKnown && !versionFailed && baseKnown && formatKnown &&
		!format.set() && (base.set() || defaultHost != bazelCommitHost) {
		entry.DistributionType = typeNojdk
	}

	// The wrapper, which the settings above can skip or move.
	skip, skipKnown := config.get(keySkipWrapper)
	directory, directoryKnown := config.get(keyWrapperDirectory)
	switch {
	case !skipKnown || !directoryKnown:
		unknown()
	case skip.set() || directory.set():
	case project.wrapperUndecided:
		result.wrapperUndecided = true
		unknown()
	default:
		entry.JarSHA256 = project.wrapperSHA256
	}
	if result.dropped > 0 || result.droppedSettings > 0 {
		result.complete = false
	}
	return entry, result
}

// versionURLCredential reports whether the text Bazelisk puts in a URL it requests looks like a
// credential: the fork of a relative version, which resolveFork puts in the GitHub release list
// URL whatever URL setting is set, and, when downloads is set, so that Bazelisk downloads from
// BAZELISK_BASE_URL or its default repositories, the fixed version or commit, which every such
// download URL contains, and the fork, when fromFork is set as no base URL replaces the GitHub
// download URL. It is unknown, whatever URL setting is set, for a version longer than
// maxSettingLen, which the table does not keep, and for a fork's relative version, which
// resolveFork resolves with requests that take text from a response (the GitHub Link header)
// before any download, and which a download URL then contains as resolved. A relative version
// with no fork is known: resolveLTS, resolveCommit and resolveRolling take it from bazelbuild's
// own lists (GCS, or github.com/bazelbuild/bazel), whose release versions and commits hold no
// text from this computer, and the URL settings are checked on their own. A version Bazelisk
// refuses before it downloads, or a local binary, requests no URL.
func versionURLCredential(spec rcValue, downloads, fromFork bool) (credential, unknown bool) {
	if spec.oversized {
		return false, true
	}
	text := spec.text
	if text == "" || strings.HasPrefix(text, "~") || filepath.IsAbs(text) {
		return false, false
	}
	fork, value := "", text
	if before, after, found := strings.Cut(text, "/"); found {
		fork, value = before, after
	}
	kind, relative, candidate, _ := parseBazelVersion(value)
	isFork := fork != "" && fork != bazelUpstream
	if kind == bazelVersionInvalid || (isFork && relative && (candidate || kind == bazelVersionCommit)) {
		return false, false
	}
	forkInURL := isFork && (relative || (downloads && fromFork))
	return (forkInURL && urlCredential(fork)) || (downloads && !relative && urlCredential(value)), isFork && relative
}

// versionFromFile reports whether Bazelisk takes the version from .bazelversion, as
// bazelVersionSpec does, when the configuration is known.
func versionFromFile(config bazelConfig, line bazelVersionLine) bool {
	value, _ := config.get(keyUseBazelVersion)
	return !value.set() && (line.text != "" || line.oversized)
}

// bazelVersionSpec is the version text Bazelisk takes, whether it is known, and whether Bazelisk
// refuses to choose one.
func bazelVersionSpec(config bazelConfig, line bazelVersionLine) (spec rcValue, known, failed bool) {
	value, known := config.get(keyUseBazelVersion)
	if !known {
		return rcValue{}, false, false
	}
	if value.set() {
		return value, true, false
	}
	if line.text != "" || line.oversized {
		return rcValue(line), true, false
	}
	fallback, known := config.get(keyFallbackVersion)
	if !known {
		return rcValue{}, false, false
	}
	if fallback.oversized {
		// Kept oversized, so formatVersion leaves %v unknown, and readBazelVersionSpec drops it.
		return rcValue{oversized: true}, true, false
	}
	// USE_BAZEL_FALLBACK_VERSION is <mode>:<version>, or a version alone in silent mode, and an
	// empty version is latest. error refuses to run, and only warn and silent are modes.
	mode, version, found := strings.Cut(fallback.text, ":")
	if !found {
		mode, version = "silent", mode
	}
	if version == "" {
		version = "latest"
	}
	if mode != "warn" && mode != "silent" {
		return rcValue{}, true, true
	}
	return rcValue{text: version}, true, false
}

// readBazelVersionSpec reads the version text Bazelisk takes: the version to report, empty for a
// relative one or a commit, the host Bazelisk downloads it from when no URL is set, and whether
// Bazelisk fails on it or this table does not report it. A path, absolute or starting with ~, names a local binary Bazelisk links
// and never downloads, which this table does not model, so it is counted as failed.
func readBazelVersionSpec(spec rcValue) (version, host string, failed bool) {
	text := spec.text
	if spec.oversized || text == "" || strings.HasPrefix(text, "~") || filepath.IsAbs(text) {
		return "", "", true
	}
	parts := strings.Split(text, "/")
	fork, value := "", parts[0]
	switch len(parts) {
	case 1:
	case 2:
		fork, value = parts[0], parts[1]
	default:
		return "", "", true
	}
	kind, relative, candidate, exact := parseBazelVersion(value)
	isFork := fork != "" && fork != bazelUpstream
	switch {
	case kind == bazelVersionInvalid:
		return "", "", true
	case isFork && relative && (candidate || kind == bazelVersionCommit):
		// resolveFork refuses last_rc and last_green.
		return "", "", true
	case isFork && !bazelForkRe.MatchString(fork):
		// Bazelisk puts the fork in a GitHub URL, which DownloadBinary and the release list
		// request take when net/url parses it, such as with a space or +, and refuse otherwise,
		// such as with an invalid % escape. A fork outside the characters of a GitHub account
		// name is not modeled, counted with no version or host.
		return "", "", true
	case isFork:
		host = "github.com"
	case kind == bazelVersionCommit:
		host = bazelCommitHost
	default:
		host = "releases.bazel.build"
	}
	if exact {
		if !validBazelVersion(value) {
			// A fixed version this table does not report, too long or with a known credential
			// format, is counted, and its host is withheld with it, as for a version Bazelisk
			// refuses, so the row is not complete.
			return "", "", true
		}
		version = value
	}
	return version, host, false
}

// bazelForkRe is the fork names this table reads: letters, digits, _, . and -, which net/url
// parses in a URL path whatever surrounds them.
var bazelForkRe = regexp.MustCompile(`^[A-Za-z0-9_.-]+$`)

// rcCredential reports whether a URL setting looks like a credential. An oversized value does.
func rcCredential(value rcValue) bool {
	return value.oversized || urlCredential(value.text)
}

// bazelHostRe is the host grammar of a Bazelisk download URL this table reports: DNS labels of
// letters, digits and hyphens, and an optional port, which net/url parses as written.
var bazelHostRe = regexp.MustCompile(
	`^[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?)*(?::[0-9]{1,5})?$`)

// validBazelHost reports whether host is in bazelHostRe, at most maxHostLen bytes before its
// port, with a port no larger than 65535 and no known credential format.
func validBazelHost(host string) bool {
	if !bazelHostRe.MatchString(host) || redact.ContainsDistinctiveToken(host) {
		return false
	}
	name, port, hasPort := strings.Cut(host, ":")
	if len(name) > maxHostLen {
		return false
	}
	return !hasPort || (len(port) < 5 || port <= "65535")
}

// baseURLHost is the host net/url reads from BAZELISK_BASE_URL followed by /<version>/<file>, as
// DownloadFromBaseURL requests it: the authority after http:// or https:// up to the first /, ?
// or #, without any user information. Schemes in any case, and hosts in validBazelHost, are
// read, and only from a URL net/url parses, as DownloadBinary refuses one it cannot.
func baseURLHost(value rcValue) (string, bool) {
	if value.oversized {
		return "", false
	}
	host, ok := urlAuthorityHost(value.text)
	if !ok || !parsesWithHost(value.text+"/0.0.0/bazel-0.0.0-linux-x86_64", host) {
		return "", false
	}
	return host, true
}

// formatURLHost is the host of BAZELISK_FORMAT_URL, read as baseURLHost reads a base URL, and
// whether the URL looks like a credential, as written or as BuildURLFromFormat makes it with
// checksum for %h and fixed text for the other placeholders, an oversized checksum that %h puts in
// it included. The host is read when every % placeholder is one BuildURLFromFormat accepts, none
// is in the authority, user information included, so the host is the same whatever they expand
// to, %h is not an oversized checksum, no % escape takes a character from %e, %m, %o or %v, whose
// text depends on the computer and the version, and net/url parses the expanded URL. The
// credential check does not depend on the host.
func formatURLHost(value, checksum rcValue) (host string, credential, ok bool) {
	host, credential, _, ok = formatURLHostWith(value, checksum, placeholderVersion)
	return host, credential, ok
}

// placeholderVersion is the text %v expands to when the version Bazelisk passes is not known.
const placeholderVersion = "0.0.0"

// formatURLHostWith is formatURLHost with version for %v, expanded for each of formatPlatforms.
// The host is read only when it is read from every expansion, a URL oversized in any expansion
// counts as a credential, and credentialVaries is set when the credential check otherwise gives
// different results for them, credential being false then.
func formatURLHostWith(value, checksum rcValue, version string) (host string, credential, credentialVaries, ok bool) {
	if value.oversized {
		return "", true, false, false
	}
	text := value.text
	host, ok = urlAuthorityHost(text)
	if strings.Contains(urlAuthority(text), "%") {
		ok = false
	}
	oversized, writtenCredential := false, urlCredential(text)
	for index, platform := range formatPlatforms {
		expanded := expandFormatURL(text, checksum.text, version, platform)
		expandedCredential := writtenCredential || (expanded.usesChecksum && checksum.oversized) ||
			expanded.oversized || (expanded.ok && urlCredential(expanded.text))
		oversized = oversized || expanded.oversized
		if index == 0 {
			credential = expandedCredential
		} else if expandedCredential != credential {
			credentialVaries = true
		}
		if !expanded.ok || expanded.oversized || expanded.escapeVaries ||
			(expanded.usesChecksum && checksum.oversized) || (ok && !parsesWithHost(expanded.text, host)) {
			ok = false
		}
	}
	switch {
	case oversized:
		credential, credentialVaries = true, false
	case credentialVaries:
		credential = false
	}
	if !ok {
		return "", credential, credentialVaries, false
	}
	return host, credential, credentialVaries, true
}

// formatPlatform is the text BuildURLFromFormat puts for %o, %m and %e.
type formatPlatform struct{ os, arch, suffix string }

// formatPlatforms are the expansions of %o, %m and %e that Bazelisk on this computer can make:
// this operating system (DetermineOperatingSystem), .exe for %e on Windows
// (DetermineExecutableFilenameSuffix), and either architecture for %m (DetermineArchitecture), as
// an x86_64 Bazelisk runs on an arm64 Mac and DarwinFallback gives x86_64 for a version before
// 4.1.0.
var formatPlatforms = platformsFor(runtime.GOOS)

// platformsFor is formatPlatforms for the operating system goos.
func platformsFor(goos string) []formatPlatform {
	suffix := ""
	if goos == "windows" {
		suffix = ".exe"
	}
	return []formatPlatform{{goos, "x86_64", suffix}, {goos, "arm64", suffix}}
}

// formatURLCredential reports whether a format URL setting looks like a credential, as written
// or as expanded with BAZELISK_VERIFY_SHA256 for %h and version for %v, as formatURLHostWith
// checks it, and unknown when the URL does not look like a credential and either %h is in it and
// BAZELISK_VERIFY_SHA256 comes from a layer that was not read, or %v is in it and versionKnown is
// false, as Bazelisk resolves a relative version from a release list this table does not read,
// version being the placeholder then. It is also unknown when the credential check gives different
// results for the architectures %m can expand to.
func formatURLCredential(format rcValue, config bazelConfig, version string, versionKnown bool) (credential, unknown bool) {
	if !format.set() {
		return false, false
	}
	checksum, checksumKnown := config.get(keyVerifySHA256)
	if !checksumKnown {
		checksum = rcValue{}
	}
	_, credential, credentialVaries, _ := formatURLHostWith(format, checksum, version)
	if credentialVaries {
		return false, true
	}
	if credential || format.oversized {
		return credential, false
	}
	expanded := expandFormatURL(format.text, "", version, formatPlatforms[0])
	return false, (!checksumKnown && expanded.usesChecksum) || (!versionKnown && expanded.usesVersion)
}

// formatVersion is the text Bazelisk passes to %v in BAZELISK_FORMAT_URL, and whether it is known:
// a fixed version or a commit as written, without its fork. A relative version, which Bazelisk
// resolves from a release list, an oversized one, and a version that is not known are not known,
// and the placeholder stands for them, so the host and the credential check expand one URL.
// A version Bazelisk refuses, a fork's last_rc or last_green included, or a local binary, expands
// to nothing Bazelisk requests, so the placeholder stands for it. A fixed version this table does not report, which Bazelisk downloads,
// is as written.
func formatVersion(spec rcValue, specKnown bool) (string, bool) {
	if !specKnown || spec.oversized {
		return placeholderVersion, false
	}
	value, fork := spec.text, ""
	if before, after, found := strings.Cut(value, "/"); found {
		fork, value = before, after
	}
	kind, relative, candidate, _ := parseBazelVersion(value)
	isFork := fork != "" && fork != bazelUpstream
	switch {
	case kind == bazelVersionInvalid || strings.HasPrefix(spec.text, "~") || filepath.IsAbs(spec.text):
		return placeholderVersion, true
	case isFork && relative && (candidate || kind == bazelVersionCommit):
		// resolveFork refuses last_rc and last_green before anything is downloaded.
		return placeholderVersion, true
	case relative:
		return placeholderVersion, false
	}
	return value, true
}

// expandedFormat is a format URL as expandFormatURL makes it.
type expandedFormat struct {
	text string
	// usesChecksum is set when %h is in the format, oversized when the URL would be longer than
	// maxExpandedURLLen, so it is not made, and ok when every placeholder is one
	// BuildURLFromFormat accepts.
	usesChecksum, oversized, ok bool
	// usesVersion is set when %v is in the format.
	usesVersion bool
	// escapeVaries is set when a % in the URL is followed, within the two characters an escape
	// takes, by text that %e, %m, %o or %v puts there, which can be empty, so whether net/url
	// accepts the escape depends on what they expand to.
	escapeVaries bool
}

// expandFormatURL is BuildURLFromFormat with checksum for %h, version for %v and platform for %o,
// %m and %e.
func expandFormatURL(text, checksum, version string, platform formatPlatform) expandedFormat {
	result := expandedFormat{ok: true}
	length := 0
	for index := 0; index < len(text); index++ {
		if text[index] != '%' || index+1 == len(text) {
			length++
			continue
		}
		index++
		switch text[index] {
		case 'h':
			result.usesChecksum = true
			length += len(checksum)
		case 'v':
			result.usesVersion = true
			length += len(version)
		case 'e':
			length += len(platform.suffix)
		case 'm':
			length += len(platform.arch)
		case 'o':
			length += len(platform.os)
		case '%':
			length++
		}
	}
	if length > maxExpandedURLLen {
		result.oversized = true
		return result
	}
	var builder strings.Builder
	// varies[position] is set when placeholder text, or the place where empty placeholder text
	// goes, is at that position of the URL.
	varies := make([]bool, length+1)
	for index := 0; index < len(text); index++ {
		if text[index] != '%' {
			builder.WriteByte(text[index])
			continue
		}
		index++
		if index == len(text) {
			result.ok = false
			return result
		}
		start := builder.Len()
		switch text[index] {
		case 'e':
			builder.WriteString(platform.suffix)
		case 'h':
			builder.WriteString(checksum)
			start = -1
		case 'm':
			builder.WriteString(platform.arch)
		case 'o':
			builder.WriteString(platform.os)
		case 'v':
			builder.WriteString(version)
		case '%':
			builder.WriteByte('%')
			start = -1
		default:
			result.ok = false
			return result
		}
		if start >= 0 {
			varies[start] = true
			for position := start; position < builder.Len(); position++ {
				varies[position] = true
			}
		}
	}
	result.text = builder.String()
	end := len(result.text)
	for position := 0; position < end; position++ {
		if result.text[position] == '%' && (varies[min(position+1, end)] || varies[min(position+2, end)]) {
			result.escapeVaries = true
		}
	}
	return result
}

// maxExpandedURLLen bounds the format URL the table expands, which %h can make longer than the
// setting. A longer one has no host and counts as a credential, as an oversized setting does.
const maxExpandedURLLen = 2 * maxURLLen

// parsesWithHost reports whether net/url parses text, as DownloadBinary does before it requests
// it, with host as its host.
func parsesWithHost(text, host string) bool {
	parsed, err := url.Parse(text)
	return err == nil && parsed.Host == host
}

// urlAuthority is the authority of an http or https URL: the text after the scheme up to the first
// /, ? or #, user information included.
func urlAuthority(text string) string {
	rest, _ := cutHTTPScheme(text)
	if end := strings.IndexAny(rest, "/?#"); end >= 0 {
		rest = rest[:end]
	}
	return rest
}

// cutHTTPScheme returns text after an http:// or https:// prefix in any case, as net/url
// lowercases the scheme, and whether text has one. Otherwise it returns text unchanged.
func cutHTTPScheme(text string) (string, bool) {
	for _, scheme := range []string{"https://", "http://"} {
		if len(text) >= len(scheme) && strings.EqualFold(text[:len(scheme)], scheme) {
			return text[len(scheme):], true
		}
	}
	return text, false
}

// urlAuthorityHost reads the host of an http or https URL as net/url does for the forms
// validBazelHost accepts.
func urlAuthorityHost(text string) (string, bool) {
	rest, found := cutHTTPScheme(text)
	if !found {
		return "", false
	}
	if end := strings.IndexAny(rest, "/?#"); end >= 0 {
		rest = rest[:end]
	}
	if at := strings.LastIndexByte(rest, '@'); at >= 0 {
		rest = rest[at+1:]
	}
	if strings.ContainsRune(rest, '%') || !validBazelHost(rest) {
		return "", false
	}
	return rest, true
}

// bazelWrapperCandidates are the names, relative to the workspace root, that Bazelisk tries
// before tools/bazel on this operating system, for either architecture it can be built for.
// tools/bazel itself is read and hashed.
func bazelWrapperCandidates(goos string) []string {
	ext := ""
	if goos == "windows" {
		ext = ".exe"
	}
	var names []string
	for _, arch := range []string{"arm64", "x86_64"} {
		names = append(names, bazelWrapperFile+"."+goos+"-"+arch+ext)
	}
	for _, arch := range []string{"arm64", "x86_64"} {
		names = append(names, bazelWrapperFile+"."+arch+ext)
	}
	if goos == "windows" {
		names = append(names, bazelWrapperFile+".exe", bazelWrapperFile+".ps1", bazelWrapperFile+".bat")
	}
	return names
}

// bazelWorkspaceFiles are the names ws.FindWorkspaceRoot looks for.
var bazelWorkspaceFiles = []string{"MODULE.bazel", "REPO.bazel", "WORKSPACE.bazel", "WORKSPACE"}
