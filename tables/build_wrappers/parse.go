package build_wrappers

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"unicode/utf16"
	"unicode/utf8"

	"github.com/macadmins/osquery-extension/pkg/projectscan"
)

// The keys this table reads from a wrapper properties file.
const (
	keyDistributionURL    = "distributionUrl"
	keyDistributionSHA256 = "distributionSha256Sum"
	keyValidateURL        = "validateDistributionUrl"
	keyWrapperSHA256      = "wrapperSha256Sum"
	keyWrapperVersion     = "wrapperVersion"
	keyNetworkTimeout     = "networkTimeout"
	keyRetries            = "retries"
	keyRetryBackOff       = "retryBackOffMs"
	keyDistributionPath   = "distributionPath"
	keyZipStorePath       = "zipStorePath"
	keyDistributionBase   = "distributionBase"
	keyZipStoreBase       = "zipStoreBase"
	keyURLRoot            = "urlRoot"
	keyDistributionName   = "distributionName"
	keyDistributionVer    = "distributionVersion"
	keyDistributionClass  = "distributionClassifier"
)

// The distributionBase and zipStoreBase values PathAssembler.getBaseDir accepts, compared as
// written with String.equals, from Gradle 1.0 to v9.9.4 and from maven-wrapper-0.1.0 to 3.3.4:
// the tool's user home and the project.
const (
	baseProject    = "PROJECT"
	baseGradleHome = "GRADLE_USER_HOME"
	baseMavenHome  = "MAVEN_USER_HOME"
)

// gradleNumberKeys are the settings the Gradle wrapper reads with Integer.parseInt at v9.9.4
// (WrapperExecutor.getProperty), which throws for a value that is not a number. networkTimeout
// is read from Gradle 7.6, and retries and retryBackOffMs from Gradle 9.5, and earlier wrappers
// ignore them.
var gradleNumberKeys = []string{keyNetworkTimeout, keyRetries, keyRetryBackOff}

// gradleURLParts are the settings Gradle wrappers up to 2.14.1 build the URL from when
// distributionUrl is not set (readDistroUrlDeprecatedWay in WrapperExecutor at v1.0 to v2.14.1).
// From v3.0.0 the wrapper throws instead.
var gradleURLParts = []string{keyURLRoot, keyDistributionName, keyDistributionVer, keyDistributionClass}

var (
	gradleKeys = map[string]struct{}{keyDistributionURL: {}, keyDistributionSHA256: {},
		keyValidateURL: {}, keyNetworkTimeout: {}, keyRetries: {}, keyRetryBackOff: {},
		keyDistributionBase: {}, keyZipStoreBase: {}, keyDistributionPath: {}, keyZipStorePath: {},
		keyURLRoot: {}, keyDistributionName: {}, keyDistributionVer: {}, keyDistributionClass: {}}
	mavenKeys = map[string]struct{}{keyDistributionURL: {}, keyDistributionSHA256: {},
		keyWrapperSHA256: {}, keyWrapperVersion: {}, keyDistributionPath: {}, keyZipStorePath: {},
		keyDistributionBase: {}, keyZipStoreBase: {}}
	// portablePathRe is a path every system accepts in Paths.get, with no drive: ASCII letters,
	// digits, ., _, -, /, \ and spaces.
	portablePathRe = regexp.MustCompile(`^[A-Za-z0-9._/\\ -]*$`)
)

// The tool column's values.
const (
	toolGradle = "gradle"
	toolMaven  = "maven"
	toolMvnd   = "mvnd"
)

// The distribution_type column's values: Gradle's binary-only and complete distributions, and
// the binary distribution Maven and mvnd name with -bin.
const (
	typeBin = "bin"
	typeAll = "all"
)

// The version grammars, each the forms the project's releases have: Gradle's releases, release
// candidates, milestones and nightly snapshots (8.5, 8.6-rc-1, 8.6-milestone-1,
// 8.6-20231120230000+0000), with at most one of a qualifier and a nightly stamp, and 1.0-milestone-2a and 1.0-milestone-8a, the published Gradle
// versions outside those forms (services.gradle.org/distributions), Maven's releases and pre-releases (3.9.6, 4.0.0-rc-4,
// 4.0.0-alpha-13, 3.9.7-SNAPSHOT, and a timestamped snapshot build, 4.1.0-20250710.120440-1,
// which names a snapshot archive and which the only-script mvnw supports at
// maven-wrapper-3.3.4) and mvnd's (1.0.2, 2.0.0-rc-3, 1.0-m8-m39). A name with a
// version outside these is a custom distribution, whose version this table does not report.
var (
	gradleVersionRe = regexp.MustCompile(
		`^([0-9]+\.[0-9]+(\.[0-9]+)?(-(rc|milestone)-[0-9]+|-[0-9]{14}\+[0-9]{4})?|1\.0-milestone-[28]a)$`)
	mavenVersionRe = regexp.MustCompile(
		`^[0-9]+(\.[0-9]+){0,3}(-(alpha|beta|rc|RC|M)-?[0-9]+)?(-SNAPSHOT|-[0-9]{8}\.[0-9]{6}-[0-9]+)?$`)
	// mavenSnapshotBuildRe is the timestamp and build number of a Maven snapshot archive's
	// version, which the files inside it state as -SNAPSHOT.
	mavenSnapshotBuildRe = regexp.MustCompile(`-[0-9]{8}\.[0-9]{6}-[0-9]+$`)
	mvndVersionRe        = regexp.MustCompile(
		`^[0-9]+\.[0-9]+(\.[0-9]+)?(-(m[0-9]+|alpha-[0-9]+|beta-[0-9]+|rc-[0-9]+))*$`)
	sha256Re = regexp.MustCompile(`^[0-9a-fA-F]{64}$`)
)

// mvndPlatforms are the platform suffixes the only-script mvnw and mvnw.cmd put in an mvnd
// distribution's name, and the ones mvnd publishes, at maven-wrapper-3.3.4.
var mvndPlatforms = []string{"darwin-amd64", "darwin-aarch64", "linux-amd64", "linux-aarch64",
	"windows-amd64"}

// distribution is a tool, version and type read from a distribution's name.
type distribution struct {
	tool, version, kind string
}

// gradleDistribution reads the directory name PathAssembler gives a distribution at Gradle
// v9.9.4: the last segment of the URL's path with the text from its last dot removed
// (removeExtension), which for an official distribution is gradle-<version>-<bin|all>. ok is
// false for any other name.
func gradleDistribution(name string) (distribution, bool) {
	rest, found := strings.CutPrefix(name, "gradle-")
	if !found {
		return distribution{}, false
	}
	for _, kind := range []string{typeBin, typeAll} {
		if version, found := strings.CutSuffix(rest, "-"+kind); found &&
			gradleVersionRe.MatchString(version) {
			return distribution{toolGradle, version, kind}, true
		}
	}
	return distribution{}, false
}

// gradleDistName is PathAssembler.removeExtension at Gradle v9.9.4.
func gradleDistName(segment string) string {
	if dot := strings.LastIndex(segment, "."); dot >= 0 {
		return segment[:dot]
	}
	return segment
}

// mavenDistName is the name the Maven wrapper jar gives a distribution's directory at
// maven-wrapper-3.3.4: the URL's file name with the text from its last dot removed, when the dot
// is not the first character (PathAssembler.removeExtension).
func mavenDistName(segment string) string {
	if dot := strings.LastIndex(segment, "."); dot > 0 {
		return segment[:dot]
	}
	return segment
}

// mavenDistribution reads a Maven or mvnd distribution's name, with no extension:
// apache-maven-<version>-bin, the name the wrapper jar gives its directory and the name of the
// file, apache-maven-<version>, the name the only-script mvnw gives it with -bin removed,
// maven-mvnd-<version>-bin, and maven-mvnd-<version>-<platform>, the name the only-script
// mvnw gives an mvnd distribution for the platform it runs on. ok is false for any other name.
func mavenDistribution(name string) (distribution, bool) {
	if rest, found := strings.CutPrefix(name, "apache-maven-"); found {
		if version, bin := strings.CutSuffix(rest, "-"+typeBin); bin && mavenVersionRe.MatchString(version) {
			return distribution{toolMaven, version, typeBin}, true
		}
		if mavenVersionRe.MatchString(rest) {
			return distribution{toolMaven, rest, ""}, true
		}
		return distribution{}, false
	}
	rest, found := strings.CutPrefix(name, "maven-mvnd-")
	if !found {
		return distribution{}, false
	}
	if version, bin := strings.CutSuffix(rest, "-"+typeBin); bin && mvndVersionRe.MatchString(version) {
		return distribution{toolMvnd, version, typeBin}, true
	}
	for _, platform := range mvndPlatforms {
		if version, found := strings.CutSuffix(rest, "-"+platform); found &&
			mvndVersionRe.MatchString(version) {
			return distribution{toolMvnd, version, ""}, true
		}
	}
	return distribution{}, false
}

// mavenURLDistribution reads the file name at the end of a Maven distributionUrl's path:
// apache-maven-<version>-bin.zip or .tar.gz, maven-mvnd-<version>-bin.zip and
// maven-mvnd-<version>-<platform>.zip or .tar.gz. mvnd publishes no -bin archive, and the scripts
// rewrite a -bin.zip name to the platform's .zip.
func mavenURLDistribution(segment string) (distribution, bool) {
	if name, found := strings.CutSuffix(segment, ".zip"); found {
		found, ok := mavenDistribution(name)
		// The URL names the file, which is the -bin one: the name without -bin is only the
		// script's directory.
		if ok && (found.tool == toolMvnd || found.kind == typeBin) {
			return found, true
		}
	}
	if name, found := strings.CutSuffix(segment, ".tar.gz"); found {
		// A Maven name with -bin, or an mvnd name with a platform.
		if found, ok := mavenDistribution(name); ok && (found.tool == toolMaven) == (found.kind == typeBin) {
			return found, true
		}
	}
	return distribution{}, false
}

// mvndPrefix starts the file name for which the only-script mvnw and mvnw.cmd run mvnd rather
// than Maven, whatever follows it.
const mvndPrefix = "maven-mvnd-"

// parsed is what the parser kept of one source file.
type parsed struct {
	entry wrapperEntry
	// present is set on a properties file that was read, and jarSHA256 on a jar that was read.
	present   bool
	jarSHA256 string
	// bazelVersion is the first line of a .bazelversion, and bazelReadersDiffer is set when Bazel's
	// packaged launcher reads it differently. bazeliskrc is what a .bazeliskrc sets.
	bazelVersion       bazelVersionLine
	bazelReadersDiffer bool
	bazeliskrc         bazeliskrc
	// noted is set by Noted on a file with a finding, or one a stop left unread.
	noted bool
}

// parseFile parses one source file read in full, by its path.
func parseFile(file string, data []byte) projectscan.Parsed[parsed] {
	switch file {
	case gradleJarFile, mavenJarFile, bazelWrapperFile:
		sum := sha256.Sum256(data)
		return projectscan.Parsed[parsed]{Value: parsed{present: true,
			jarSHA256: hex.EncodeToString(sum[:])}}
	case bazelVersionFile:
		return parseBazelVersionFile(data)
	case bazeliskrcFile:
		return projectscan.Parsed[parsed]{Value: parsed{present: true, bazeliskrc: parseBazeliskrc(data)}}
	case gradlePropertiesFile:
		return parseGradle(data)
	default:
		return parseMaven(data)
	}
}

// refusedOrUndecided is the result for a properties file Java refuses or reads two ways.
func refusedOrUndecided(status propertiesStatus) projectscan.Parsed[parsed] {
	code := warnPropertiesRefused
	if status == propertiesUndecided {
		code = warnPropertiesUndecided
	}
	return projectscan.Parsed[parsed]{Unusable: true, Findings: []projectscan.Warning{{Code: code}}}
}

// parseGradle reads gradle-wrapper.properties as WrapperExecutor does at Gradle v9.9.4. A file
// without distributionUrl is refused, as readDistroUrl throws, unless it sets all of
// gradleURLParts, which is undecided, as earlier wrappers read the URL from those. One with a base
// that baseRefused reports is refused, as every wrapper release throws on it. distributionPath and zipStorePath
// are read as pathsStatus reads them. A file with a number setting that
// Integer.parseInt may refuse is undecided, as the wrapper releases that read the setting throw
// and the earlier ones ignore it. The number accepted is an optional sign and ASCII digits within
// the int range, which every Java release reads alike. parseInt also accepts digits outside
// ASCII, which are undecided here and not modeled.
func parseGradle(data []byte) projectscan.Parsed[parsed] {
	values, status := readProperties(data, gradleKeys)
	if status != propertiesRead {
		return refusedOrUndecided(status)
	}
	rawURL, hasURL := values[keyDistributionURL]
	deprecated := !hasURL && setsAll(values, gradleURLParts)
	if !hasURL && !deprecated || baseRefused(values, baseGradleHome) {
		return refusedOrUndecided(propertiesRefused)
	}
	// A path every wrapper refuses refuses the file whatever the other settings are.
	status = pathsStatus(values)
	if deprecated && status == propertiesRead {
		status = propertiesUndecided
	}
	for _, key := range gradleNumberKeys {
		if setting, set := values[key]; set && status == propertiesRead {
			if _, err := strconv.ParseInt(setting, 10, 32); err != nil {
				status = propertiesUndecided
			}
		}
	}
	if status != propertiesRead {
		return refusedOrUndecided(status)
	}
	entry := wrapperEntry{Tool: toolGradle, Source: sourceProject, SourceFile: gradlePropertiesFile}
	dropped := 0
	url := readURL(rawURL)
	entry.URLCredential = url.credential
	entry.Host = url.host
	if url.oversized || (url.hierarchical && url.host == "") {
		dropped++
	}
	entry.Hash = url.gradleHash
	// A hash MD5 cannot compute here is not a problem with the URL, so it is not counted with the
	// values the URL's form drops.
	var findings []projectscan.Warning
	if url.gradleHashUnavailable {
		findings = append(findings, projectscan.Warning{Code: warnHashUnavailable})
	} else if entry.Hash == "" {
		dropped++
	}
	// A name the stock rule does not read, such as a private mirror's, lists no version, which is
	// not a misreading.
	name := gradleDistName(url.segment)
	if found, ok := gradleDistribution(name); ok && url.parsed {
		entry.Version, entry.DistributionType = found.version, found.kind
	}
	dropped += readDistributionName(url, url.segment, name, &entry)
	checksum, set := values[keyDistributionSHA256]
	dropped += readChecksum(checksum, set, &entry.DistributionSHA256Recorded, &entry.DistributionSHA256)
	// Boolean.parseBoolean: true in any case is true, and anything else false. Gradle 8.3 and
	// later default it to true when it is absent, and earlier wrappers do not read it.
	if setting, set := values[keyValidateURL]; set {
		entry.ValidateURL = "0"
		if strings.EqualFold(setting, "true") {
			entry.ValidateURL = "1"
		}
	}
	return projectscan.Parsed[parsed]{Value: parsed{entry: entry, present: true},
		Findings: append(droppedFinding(dropped), findings...)}
}

// setsAll reports whether values has every one of keys, with any value.
func setsAll(values map[string]string, keys []string) bool {
	for _, key := range keys {
		if _, set := values[key]; !set {
			return false
		}
	}
	return true
}

// readDistributionName sets the entry's distribution name when the URL was read and the name can
// be reported, and returns 1 when a URL with a path has a name that is not reported. The segment
// the name comes from is checked as well, because removing its extension can cut a credential,
// such as a JWT's signature, down to a part no credential format matches.
func readDistributionName(url distributionURL, segment, name string, entry *wrapperEntry) int {
	if url.parsed && validDistributionName(name) && !credentialLike(segment+"=") {
		entry.DistributionName = name
		return 0
	}
	if segment == "" && !url.segmentUnread {
		return 0
	}
	return 1
}

// readChecksum sets recorded to 1 when the checksum is set and 0 when it is not, and value when it
// is 64 hexadecimal digits, and returns 1 when a recorded value is not reported.
func readChecksum(checksum string, set bool, recorded, value *string) int {
	if !set {
		*recorded = "0"
		return 0
	}
	*recorded = "1"
	if sha256Re.MatchString(checksum) {
		*value = checksum
		return 0
	}
	return 1
}

// droppedFinding is the finding for values that were not reported, if any.
func droppedFinding(dropped int) []projectscan.Warning {
	if dropped == 0 {
		return nil
	}
	return []projectscan.Warning{{Code: warnValuesDropped, Count: dropped}}
}

// parseMaven reads maven-wrapper.properties. Three readers read it at maven-wrapper-3.3.4: the
// wrapper jar with Properties.load (WrapperExecutor), the mvnw shell scripts with a `while
// IFS="=" read -r key value` loop that removes every whitespace character from the value
// (only-mvnw, and mvnw for wrapperUrl and wrapperSha256Sum), and mvnw.cmd with PowerShell's
// ConvertFrom-StringData, and with FOR /F for wrapperSha256Sum. A value is reported only when the
// jar's reading and the scripts' agree and the line that sets it is one PowerShell reads the same
// way: the key once, followed by = and no backslash. Any other key the table reads is counted in
// maven_wrapper_readers_differ and not reported, and a recorded column for it is NULL. A
// distributionUrl set only on a last line with no line feed is reported: only-mvnw's loop does not
// see it and stops with an error, so every reader that runs a distribution reads the same URL. A
// file in
// which no reader finds a distributionUrl that is not empty is refused, as the scripts stop and
// the jar resolves an empty one to the wrapper's own directory, whose listing it cannot unzip. A
// file Java refuses or reads two ways in which a script finds a distributionUrl is listed with
// every key counted as one the readers disagree on, because the only-script mvnw runs without Java.
func parseMaven(data []byte) projectscan.Parsed[parsed] {
	values, javaStatus := readProperties(data, mavenKeys)
	status := javaStatus
	if status == propertiesRead {
		status = pathsStatus(values)
		// The jar reads distributionUrl first and throws when it is not set (readDistroUrl in
		// WrapperExecutor at maven-wrapper-0.1.0, 0.5.6, 3.1.0 and 3.3.4). It resolves an empty one
		// to the wrapper's own directory, whose file name listing (FileURLConnection) is what
		// Installer.createDist downloads at 3.3.4 and fails to unzip. So a path setting it may
		// refuse never decides a file with no URL or an empty one.
		if baseRefused(values, baseMavenHome) ||
			status == propertiesUndecided && values[keyDistributionURL] == "" {
			status = propertiesRefused
		}
	}
	scriptsFindURL := shellMayFindValue(data, keyDistributionURL) || powerShellFindsValue(data, keyDistributionURL)
	if status != propertiesRead {
		if !scriptsFindURL {
			return refusedOrUndecided(status)
		}
		// A file Java refuses runs no jar. One that every Java release reads one way, with a path
		// setting the jar may refuse, runs the jar with that reading's URL or not at all, so that
		// URL is checked with the scripts'. One Java releases read differently runs the jar with a
		// URL this table does not read, so no credential in the scripts' readings leaves the
		// column NULL.
		javaURL, javaSet := "", false
		if status == propertiesUndecided && javaStatus == propertiesRead {
			javaURL, javaSet = values[keyDistributionURL]
		}
		entry := wrapperEntry{Tool: toolMaven, Source: sourceProject, SourceFile: mavenPropertiesFile,
			URLCredential:        readingsCredential(data, javaURL, javaSet),
			URLCredentialUnknown: javaStatus == propertiesUndecided, ToolUnknown: mayChooseMvnd(data, true)}
		findings := refusedOrUndecided(status).Findings
		findings = append(findings, projectscan.Warning{Code: warnReadersDiffer, Count: len(mavenCheckedKeys)})
		return projectscan.Parsed[parsed]{Value: parsed{entry: entry, present: true}, Findings: findings}
	}
	if values[keyDistributionURL] == "" && !scriptsFindURL {
		return refusedOrUndecided(propertiesRefused)
	}
	differ := 0
	// agreed returns a key's value and whether it is set, and ok when every reader reads it so.
	agreed := func(key string) (value string, set, ok bool) {
		javaValue, javaSet := values[key]
		// mvnw stops at the first wrapperSha256Sum, and only-mvnw takes the last of its keys.
		lines := data
		if key == keyDistributionURL && len(data) > 0 && data[len(data)-1] != '\n' {
			// only-mvnw stops when it finds no URL, so a URL it misses only for the line feed at the
			// end of the file is compared as it would read it with one. It runs with no checksum
			// when it misses that, so no other key is read so. A carriage return at the end is no
			// line feed to only-mvnw either, and the other readers drop it.
			lines = append(slices.Clip(data), '\n')
		}
		shellValue, shellSet, decided := shellReading(lines, key, key == keyWrapperSHA256)
		ok = decided && javaSet == shellSet && javaValue == shellValue && powerShellPlain(data, key, javaSet)
		if key == keyWrapperSHA256 {
			cmdValue, cmdSet, cmdDecided := forFReading(data, key)
			ok = ok && cmdDecided && cmdSet == javaSet && cmdValue == javaValue
		}
		if !ok {
			differ++
			return "", false, false
		}
		return javaValue, javaSet, true
	}
	entry := wrapperEntry{Tool: toolMaven, Source: sourceProject, SourceFile: mavenPropertiesFile}
	dropped := 0
	if rawURL, _, ok := agreed(keyDistributionURL); ok {
		url := readMavenURL(rawURL)
		entry.URLCredential = url.credential
		entry.Host = url.host
		// A URL with an authority and no reported host, and one whose file name this table
		// cannot take as the jar does, such as a relative path or one with a byte outside ASCII
		// before its last segment, which lists no name or version, each count once. A URL past
		// the length cap counts once, as nothing of it is read.
		if url.oversized || (url.hierarchical && url.host == "") {
			dropped++
		}
		if !url.oversized && url.mavenSegment == "" {
			dropped++
		}
		// The scripts choose mvnd by the text past the URL's last /, as written, and the jar
		// takes its file name from the decoded path and runs Maven's launcher whatever the name
		// (BootstrapMainStarter). For %6Daven-mvnd-1.0.2-bin.zip the jar requests and names the
		// mvnd archive that the scripts run as Maven, and for a query that ends in maven-mvnd-
		// the scripts run mvnd from a Maven archive, so the names state different tools, and
		// neither the tool, its version nor the jar's name is reported. Without the jar's file
		// name, which is counted as dropped above, there is nothing to compare.
		jarMvnd := strings.HasPrefix(url.mavenSegment, mvndPrefix)
		switch {
		case !url.parsed || url.mavenSegment == "":
			// The jar's file name is not known, so a URL that may name mvnd has no tool.
			entry.ToolUnknown = mayChooseMvnd([]byte(rawURL), false)
		case jarMvnd != strings.HasPrefix(rawURL[strings.LastIndex(rawURL, "/")+1:], mvndPrefix):
			entry.ToolUnknown = true
			differ++
		default:
			if jarMvnd {
				entry.Tool = toolMvnd
			}
			if found, ok := mavenURLDistribution(url.mavenSegment); ok {
				entry.Tool, entry.Version, entry.DistributionType = found.tool, found.version, found.kind
			}
			dropped += readDistributionName(url, url.mavenSegment, mavenDistName(url.mavenSegment), &entry)
		}
	} else {
		// The credential column describes the URL, so every reader's value counts.
		javaURL, javaSet := values[keyDistributionURL]
		entry.URLCredential = readingsCredential(data, javaURL, javaSet)
		entry.ToolUnknown = mayChooseMvnd(data, true)
	}
	// Every Maven reader that runs on an empty checksum treats it as none and skips the check
	// (Installer, only-mvnw, only-mvnw.cmd and mvnw), so an empty one is not recorded. The
	// jar-based mvnw.cmd sets an empty wrapperSha256Sum with SET WRAPPER_SHA_256_SUM=, which
	// removes the variable, so its unquoted IF NOT %WRAPPER_SHA_256_SUM%=="" is a syntax error and
	// the script stops before it runs Maven.
	if checksum, set, ok := agreed(keyDistributionSHA256); ok {
		dropped += readChecksum(checksum, set && checksum != "", &entry.DistributionSHA256Recorded,
			&entry.DistributionSHA256)
	}
	if checksum, set, ok := agreed(keyWrapperSHA256); ok {
		dropped += readChecksum(checksum, set && checksum != "", &entry.WrapperSHA256Recorded,
			&entry.WrapperSHA256)
	}
	// wrapperVersion is what the wrapper plugin wrote. No wrapper reads it, so the jar's reading
	// is used.
	if version, set := values[keyWrapperVersion]; set {
		if mavenVersionRe.MatchString(version) {
			entry.WrapperVersion = version
		} else {
			dropped++
		}
	}
	findings := droppedFinding(dropped)
	if differ > 0 {
		findings = append(findings, projectscan.Warning{Code: warnReadersDiffer, Count: differ})
	}
	return projectscan.Parsed[parsed]{Value: parsed{entry: entry, present: true}, Findings: findings}
}

// baseRefused reports whether PathAssembler.getBaseDir throws for the distributionBase or
// zipStoreBase the file sets: any value other than home, the tool's user home, or PROJECT, as
// written. Every wrapper release reads both keys and calls it on each run before it reuses a
// distribution (Install.createDist and Installer.createDist), and the scripts read neither.
func baseRefused(values map[string]string, home string) bool {
	for _, key := range []string{keyDistributionBase, keyZipStoreBase} {
		if base, set := values[key]; set && base != home && base != baseProject {
			return true
		}
	}
	return false
}

// pathsStatus is how a wrapper reads distributionPath and zipStorePath. The Maven wrapper jar
// passes them to Paths.get as it loads the file at maven-wrapper-3.3.4 (WrapperExecutor). The
// Gradle wrapper at v9.9.4 builds java.io.File paths from them (PathAssembler) and on each run
// converts them with File.toPath, for the lock's directory beside the archive
// (ExclusiveFileAccessManager) and for each file it unpacks (Install.unzip), and a distribution
// directory whose path the system refuses is never a directory it reuses. Both throw for a path
// the system refuses. A NUL character is refused: UnixPath.checkNotNul refuses it, and
// WindowsPathParser refuses every character below U+0020, at jdk-21-ga, and java.io.File marks a
// path with one invalid (UnixFileSystem.isInvalid), on which the file operations of earlier
// wrappers fail. A path in the form portablePath reads is read, and any other path is undecided.
// A path that starts with a drive, such as C:\g\dists or C:dists, is undecided for both tools.
// The Gradle wrapper, and the Maven wrapper jar from 0.1.0 to 0.5.6 and at 3.1.0, pass the setting
// to new File(File, String), which on Windows puts it after the base directory's path, dropping
// only a leading slash or two (WinNTFileSystem.resolve at jdk-21-ga), so the path has a colon after
// its first segment, which macOS and Linux read as part of a name. Gradle's File.toPath refuses it
// there (WindowsPathParser), and so does java.io.File under a Java release whose
// jdk.io.File.enableADS default is false, such as 17.0.3 (WinNTFileSystem.isInvalid), where the
// Maven jar's downloads and unpacking fail. The Maven jar from 3.1.1 to 3.3.4 resolves the path
// with Path.resolve, and the table does not read the jar's release.
func pathsStatus(values map[string]string) propertiesStatus {
	status := propertiesRead
	for _, key := range []string{keyDistributionPath, keyZipStorePath} {
		path, set := values[key]
		switch {
		case !set:
		case strings.IndexByte(path, 0) >= 0:
			return propertiesRefused
		case !portablePath(path):
			status = propertiesUndecided
		}
	}
	return status
}

// portablePath reports whether Paths.get accepts path on every system at jdk-21-ga and every
// wrapper puts it under its base directory: the characters of portablePathRe, so no drive, with
// no space at the end of a segment and no two slashes at the start, which WindowsPathParser refuses or reads as a
// UNC path that must name a host and a share. Any other character can be one WindowsPathParser refuses,
// below U+0020 or one of <>:"|?*, or one the file name encoding cannot represent, which
// UnixPath.encode refuses, and is not modeled.
func portablePath(path string) bool {
	if len(path) >= 2 && strings.IndexByte(`/\`, path[0]) >= 0 && strings.IndexByte(`/\`, path[1]) >= 0 {
		return false
	}
	return portablePathRe.MatchString(path) && !strings.Contains(path+"/", " /") &&
		!strings.Contains(path, " \\")
}

// mayChooseMvnd reports whether a Maven reader may choose mvnd from text, a distributionUrl or
// a whole file whose readers disagree on it. It is conservative, so the tool is left empty
// whenever a reading could spell mvnd: text has mvnd in any case once NUL bytes, backslashes and
// whitespace are removed, as a shell drops NUL bytes and trims whitespace, Java drops the
// backslash of an escape such as \m and joins a continuation, or text has an escape that can
// spell a letter, a percent sign, which can start an escape the jar decodes once Java joins a
// continuation or applies a backslash escape after it, or a backslash before u, x or an octal
// digit, NUL bytes between them skipped, which Java or PowerShell decode, or a byte outside
// ASCII, which can be a byte order mark that makes PowerShell decode UTF-16 or UTF-32, or white
// space a reader removes by its locale or encoding. In a whole file, wholeFile set, a comment
// line is skipped: one ended by a line feed, with no carriage return before its end, whose first
// character after spaces, tabs and form feeds is # or !, after a line that does not end in a
// backslash. Every reader reads it as a comment or as a key that is not distributionUrl. A
// distributionUrl value is not a line of the file, so one that starts with # or ! is read whole:
// the scripts take the text past its last / as the file name.
func mayChooseMvnd(text []byte, wholeFile bool) bool {
	plain := make([]byte, 0, len(text))
	continued := false
	for rest := text; len(rest) > 0; {
		var line []byte
		line, rest = nextLine(rest)
		body := bytes.TrimSuffix(line, []byte("\r"))
		start := bytes.TrimLeft(body, " \t\f")
		comment := wholeFile && !continued && len(start) > 0 && (start[0] == '#' || start[0] == '!') &&
			bytes.IndexByte(body, '\r') < 0
		continued = bytes.HasSuffix(body, []byte("\\"))
		if comment {
			continue
		}
		for index, char := range line {
			switch {
			case char >= utf8.RuneSelf:
				return true
			case char == '%':
				// Any percent sign, as a continuation or an escape between it and its hex
				// digits can still make a percent escape that the jar decodes.
				return true
			case char == '\\':
				next := index + 1
				for next < len(line) && line[next] == 0 {
					next++
				}
				if next < len(line) && strings.IndexByte("uUxX01234567", line[next]) >= 0 {
					return true
				}
			case char == 0 || strings.IndexByte(" \t\n\r\v\f", char) >= 0:
			case 'A' <= char && char <= 'Z':
				plain = append(plain, char+'a'-'A')
			default:
				plain = append(plain, char)
			}
		}
	}
	return bytes.Contains(plain, []byte("mvnd"))
}

// mavenCheckedKeys are the keys parseMaven checks every reader for.
var mavenCheckedKeys = []string{keyDistributionURL, keyDistributionSHA256, keyWrapperSHA256}

// readingsCredential reports whether any reader's distributionUrl looks like a credential: the
// jar's, each line ended by a line feed that the scripts' loop reads as the key, with its NUL
// bytes removed, as written and with its whitespace removed as trim removes it, any of them with a
// byte outside ASCII counting as a credential, and each value
// ConvertFrom-StringData reads for a name that is the key in any case, or in a file read in the
// ANSI code page may be (ansiMayBeKey), with its backslash escapes applied, any of them in a file
// read in the ANSI code page with a backslash after a byte outside ASCII counting as a
// credential. Only those
// values are checked, each distinct one once, so a comment or another key does not set the
// column, and the check costs no more than the values do.
func readingsCredential(data []byte, javaValue string, javaSet bool) bool {
	checked := map[string]struct{}{}
	// credential checks a value no reader's value so far equals, each in constant time. The
	// lookup converts nothing, so only a value that is checked is copied.
	credential := func(value []byte, text string) bool {
		if text == "" {
			if _, seen := checked[string(value)]; seen {
				return false
			}
			text = string(value)
		} else if _, seen := checked[text]; seen {
			return false
		}
		checked[text] = struct{}{}
		return urlCredential(text)
	}
	if javaSet && javaValue != "" && credential(nil, javaValue) {
		return true
	}
	// The scripts' loop does not see a last line without a line feed.
	for rest := data; bytes.IndexByte(rest, '\n') >= 0; {
		var line []byte
		line, rest = nextLine(rest)
		line = withoutNUL(line)
		lineKey, value, _ := bytes.Cut(line, []byte("="))
		if string(lineKey) != keyDistributionURL || len(value) == 0 {
			continue
		}
		// `tr -d '[:space:]'` removes the white space of the locale, which in a UTF-8 locale
		// includes characters such as U+2003, so ?to<U+2003>ken=x is requested as ?token=x.
		// Which bytes outside ASCII a locale classes as white space is not modeled: any of them
		// may join a credential, so the column is 1.
		if !ascii(value) || credential(value, "") {
			return true
		}
		if trimmed := withoutSpace(value); len(trimmed) != len(value) && credential(trimmed, "") {
			return true
		}
	}
	text, _ := powerShellText(data)
	ansi := powerShellANSI(data)
	for rest := text; len(rest) > 0; {
		var line []byte
		line, rest = nextLine(rest)
		if powerShellComment(line) {
			continue
		}
		name, value, hasEquals := bytes.Cut(line, []byte("="))
		if !hasEquals || !asciiEqualFold(powerShellTrim(name, ansi), keyDistributionURL) &&
			(!ansi || !ansiMayBeKey(name, keyDistributionURL)) {
			continue
		}
		value = powerShellTrim(value, ansi)
		if len(value) > 0 && credential(value, "") {
			return true
		}
		// A double-byte ANSI code page can read a backslash after a byte outside ASCII as the
		// second byte of a character, so a backslash after it starts an escape that unescape
		// reads as a literal one: code page 932 reads 95 5C 5C x40 as U+8868 and @. Which bytes
		// form such pairs is not modeled, so such a value is 1.
		if ansi && backslashAfterNonASCII(value) {
			return true
		}
		if bytes.IndexByte(value, '\\') >= 0 && credential(nil, unescape(value)) {
			return true
		}
	}
	return false
}

// unescape applies the backslash escapes of Regex.Unescape, \uXXXX, \xXX, an octal escape of one
// to three digits, the control escapes such as \n, \cJ and \c\, and a backslash before another
// character, for the credential check only. A control character can end a URL parameter.
func unescape(value []byte) string {
	var out strings.Builder
	out.Grow(len(value))
	for index := 0; index < len(value); index++ {
		if value[index] != '\\' || index+1 == len(value) {
			out.WriteByte(value[index])
			continue
		}
		index++
		if control, found := regexControlEscapes[value[index]]; found {
			out.WriteByte(control)
			continue
		}
		// RegexParser.ScanControl takes any character from @ to _ or from a to z after \c, so
		// \c\ is 0x1C and the backslash after the c starts no other escape.
		if value[index] == 'c' && index+1 < len(value) &&
			(value[index+1] >= '@' && value[index+1] <= '_' || value[index+1] >= 'a' && value[index+1] <= 'z') {
			index++
			out.WriteByte(value[index]&^0x20 - '@')
			continue
		}
		digits := 0
		switch value[index] {
		case 'u':
			digits = 4
		case 'x':
			digits = 2
		}
		if digits > 0 && index+digits < len(value) && onlyChars(string(value[index+1:index+1+digits]), hexDigits) {
			code, _ := strconv.ParseUint(string(value[index+1:index+1+digits]), 16, 16)
			out.WriteRune(rune(code))
			index += digits
			continue
		}
		code, end := 0, index
		for ; end < len(value) && end < index+3 && value[end] >= '0' && value[end] <= '7'; end++ {
			code = code*8 + int(value[end]-'0')
		}
		if end > index {
			out.WriteByte(byte(code))
			index = end - 1
			continue
		}
		out.WriteByte(value[index])
	}
	return out.String()
}

// regexUnescapeThrows reports whether Regex.Unescape certainly throws on value, a value
// ConvertFrom-StringData read (RegexParser.Unescape, ScanCharEscape, ScanHex and ScanControl in
// .NET Framework): a backslash before u or x not followed by four or two hexadecimal digits,
// before c at the end or not followed by a character from @ to _ or from a to z, or before an
// ASCII letter, digit or underscore that starts no other escape, such as \d, \8 or \_, which
// IsWordChar matches. A backslash before a character outside ASCII throws only when that character
// is a word character, which depends on the decoding, so it decides nothing, and the escapes after
// it are still checked, as Regex.Unescape throws at the first escape it refuses. In a reading of
// the ANSI code page (ansi), a double-byte code page can read a backslash as the second byte of a
// character, so a value with a byte outside ASCII decides nothing.
func regexUnescapeThrows(value []byte, ansi bool) bool {
	if ansi && !ascii(value) {
		return false
	}
	for index := 0; index < len(value); index++ {
		if value[index] != '\\' {
			continue
		}
		index++
		if index == len(value) {
			return false
		}
		char := value[index]
		switch {
		case char == 'u' || char == 'x':
			digits := 2
			if char == 'u' {
				digits = 4
			}
			if index+digits >= len(value) || !onlyChars(string(value[index+1:index+1+digits]), hexDigits) {
				return true
			}
			index += digits
		case char == 'c':
			if index+1 == len(value) {
				return true
			}
			if next := value[index+1]; (next < '@' || next > '_') && (next < 'a' || next > 'z') {
				return true
			}
			index++
		case char >= '0' && char <= '7':
			// ScanOctal reads up to three octal digits.
			last := min(index+2, len(value)-1)
			for index < last && value[index+1] >= '0' && value[index+1] <= '7' {
				index++
			}
		case regexControlEscapes[char] != 0, char >= utf8.RuneSelf:
		case char >= 'a' && char <= 'z' || char >= 'A' && char <= 'Z' || char >= '0' && char <= '9' || char == '_':
			return true
		}
	}
	return false
}

// regexControlEscapes are Regex.Unescape's escapes of one letter for a control character.
var regexControlEscapes = map[byte]byte{'a': 0x07, 'b': '\b', 'e': 0x1b, 'f': '\f', 'n': '\n', 'r': '\r',
	't': '\t', 'v': '\v'}

// withoutNUL is line without its NUL bytes, which a shell's read drops, and line itself when it
// has none.
func withoutNUL(line []byte) []byte {
	if bytes.IndexByte(line, 0) < 0 {
		return line
	}
	return bytes.ReplaceAll(line, []byte{0}, nil)
}

// withoutSpace is value with every whitespace character removed, as the scripts' trim removes
// them, and value itself when it has none.
func withoutSpace(value []byte) []byte {
	if !bytes.ContainsAny(value, " \t\n\r\v\f") {
		return value
	}
	return bytes.Map(func(char rune) rune {
		if strings.ContainsRune(" \t\n\r\v\f", char) {
			return -1
		}
		return char
	}, value)
}

// shellMayFindValue reports whether a shell may finish reading key with a value that is not
// empty once whitespace is removed. A shell drops a NUL byte or ends the line at it (shellReading
// names which), so each reading is followed through every line ended by a line feed to its last
// line that is the key: dropping, the line without its NUL bytes, and ending, the line up to its
// first NUL byte. A line without a NUL byte is the same line in both. Each line that a reading
// takes as the key sets that reading's value, so a later empty assignment clears an earlier
// value, under either reading. Only ASCII whitespace is removed, so a value of a byte outside
// ASCII, which `tr` may class as whitespace by locale, counts as a value that may be found.
func shellMayFindValue(data []byte, key string) bool {
	dropped, ended := false, false
	for rest := data; bytes.IndexByte(rest, '\n') >= 0; {
		var line []byte
		line, rest = nextLine(rest)
		nul := bytes.IndexByte(line, 0)
		if nul < 0 {
			if lineKey, value, _ := bytes.Cut(line, []byte("=")); string(lineKey) == key {
				dropped = len(withoutSpace(value)) > 0
				ended = dropped
			}
			continue
		}
		if lineKey, value, _ := bytes.Cut(withoutNUL(line), []byte("=")); string(lineKey) == key {
			dropped = len(withoutSpace(value)) > 0
		}
		if lineKey, value, _ := bytes.Cut(line[:nul], []byte("=")); string(lineKey) == key {
			ended = len(withoutSpace(value)) > 0
		}
	}
	return dropped || ended
}

// hexDigits are the characters of a \uXXXX escape.
const hexDigits = "0123456789abcdefABCDEF"

// shellKey is the key the scripts' `IFS="=" read -r key value` reads from line: the text before
// its first =, or all of it when it has none.
func shellKey(line []byte) string {
	lineKey, _, _ := bytes.Cut(line, []byte("="))
	return string(lineKey)
}

// nextLine splits data at its first line feed.
func nextLine(data []byte) (line, rest []byte) {
	if end := bytes.IndexByte(data, '\n'); end >= 0 {
		return data[:end], data[end+1:]
	}
	return data, nil
}

// shellReading reads key as the mvnw scripts' loop does: each line ended by a newline, a line
// without one at the end of the file being one `read` returns false for and the loop does not
// see, split at its first =, and the key compared as it is. The value is what follows the first
// =, with every whitespace character removed (trim, `tr -d '[:space:]'`), and the last line that
// sets the key wins, or the first when first is set, as mvnw's loop for wrapperSha256Sum breaks
// at it. decided is false when the shells may read the line differently: a value that starts or
// ends with =, which POSIX shells split differently, a byte outside ASCII, which `tr` classes by
// locale, or a NUL byte in a line whose key is the key once its NUL bytes are dropped or once the
// line ends at its first NUL, since shells do one or the other: dash, ksh93 and bash 4.3 and
// later drop it, and bash 3.2.57, which is /bin/sh on macOS and runs the scripts' #!/bin/sh,
// ends the line at it, so `distributionUrl<NUL>Backup=x` there sets an empty distributionUrl and
// `wrapperSha256Sum<NUL>=x` an empty wrapperSha256Sum, which skips the check. A NUL in a line
// that is another key either way, such as distributionUrlBackup, decides nothing for this one.
func shellReading(data []byte, key string, first bool) (value string, set, decided bool) {
	decided = true
	for len(data) > 0 {
		end := bytes.IndexByte(data, '\n')
		if end < 0 {
			break
		}
		line := data[:end]
		data = data[end+1:]
		if nul := bytes.IndexByte(line, 0); nul >= 0 && (shellKey(withoutNUL(line)) == key || shellKey(line[:nul]) == key) {
			decided = false
		}
		lineKey, rest, _ := bytes.Cut(line, []byte("="))
		if string(lineKey) != key {
			continue
		}
		trimmed := bytes.TrimRight(rest, " \t\r\v\f")
		if bytes.HasPrefix(rest, []byte("=")) || bytes.HasSuffix(trimmed, []byte("=")) ||
			bytes.IndexByte(rest, 0) >= 0 || !ascii(rest) {
			decided = false
		}
		value = string(withoutSpace(rest))
		set = true
		if first {
			break
		}
	}
	return value, set, decided
}

// forFReading reads key as mvnw.cmd's `FOR /F "usebackq tokens=1,2 delims=="` loop does at
// maven-wrapper-3.3.4: each line without its carriage return, = at its start skipped, the first
// token up to the next =, and the second token after the run of = that follows, up to the next =
// or the end of the line. A line whose first token is the key, compared as it is, sets the value
// to the second token, and the last one wins. A blank line, and one whose first token starts with
// FOR's end-of-line character ;, are skipped. A second token of two double quotes leaves the value
// unset: mvnw.cmd starts from SET WRAPPER_SHA_256_SUM="" and checks the jar only IF NOT
// %WRAPPER_SHA_256_SUM%=="", so that value skips the check. cmd.exe's handling of a NUL byte
// in FOR /F input is not documented: it can end the file there, end the line there or drop it.
// A file with a NUL byte is read each of those ways, and decided is false when they differ, as a
// NUL byte on an earlier line can hide a later wrapperSha256Sum.
func forFReading(data []byte, key string) (value string, set, decided bool) {
	nul := bytes.IndexByte(data, 0)
	if nul < 0 {
		value, set = forFLines(data, key)
		return value, set, true
	}
	value, set = forFLines(data[:nul], key)
	cut := make([]byte, 0, len(data)+1)
	for rest := data; len(rest) > 0; {
		var line []byte
		line, rest = nextLine(rest)
		if end := bytes.IndexByte(line, 0); end >= 0 {
			line = line[:end]
		}
		cut = append(append(cut, line...), '\n')
	}
	cutValue, cutSet := forFLines(cut, key)
	droppedValue, droppedSet := forFLines(withoutNUL(data), key)
	return value, set, cutValue == value && cutSet == set && droppedValue == value && droppedSet == set
}

// forFLines is the FOR /F loop forFReading describes over data without NUL bytes.
func forFLines(data []byte, key string) (value string, set bool) {
	for rest := data; len(rest) > 0; {
		var line []byte
		line, rest = nextLine(rest)
		line = bytes.TrimSuffix(line, []byte("\r"))
		line = bytes.TrimLeft(line, "=")
		if len(line) == 0 || line[0] == ';' {
			continue
		}
		token, after, _ := bytes.Cut(line, []byte("="))
		if string(token) != key {
			continue
		}
		second, _, _ := bytes.Cut(bytes.TrimLeft(after, "="), []byte("="))
		value, set = string(second), string(second) != `""`
		if !set {
			value = ""
		}
	}
	return value, set
}

// utf8BOM is the byte order mark Get-Content removes from the start of a file.
var utf8BOM = []byte("\xef\xbb\xbf")

// powerShellText is the text Get-Content -Raw reads from the file, as UTF-8: the file without a
// UTF-8 byte order mark, or the file decoded from UTF-16 or UTF-32 when it starts with that
// encoding's byte order mark, which Get-Content detects (about_Character_Encoding).
// transcoded is set for the second, which neither the jar nor the scripts read as PowerShell does.
func powerShellText(data []byte) (text []byte, transcoded bool) {
	switch {
	case bytes.HasPrefix(data, []byte("\xff\xfe\x00\x00")):
		return decodeUTF32(data[4:], binary.LittleEndian), true
	case bytes.HasPrefix(data, []byte("\x00\x00\xfe\xff")):
		return decodeUTF32(data[4:], binary.BigEndian), true
	case bytes.HasPrefix(data, []byte("\xff\xfe")):
		return decodeUTF16(data[2:], binary.LittleEndian), true
	case bytes.HasPrefix(data, []byte("\xfe\xff")):
		return decodeUTF16(data[2:], binary.BigEndian), true
	}
	return bytes.TrimPrefix(data, utf8BOM), false
}

// powerShellANSI reports whether the file starts with no byte order mark Get-Content detects.
// only-mvnw.cmd runs powershell.exe, Windows PowerShell 5.1, whose Get-Content reads such a file
// in the system's ANSI code page (Encoding.Default on .NET Framework), where PowerShell 7 reads
// it as UTF-8.
func powerShellANSI(data []byte) bool {
	for _, bom := range [][]byte{utf8BOM, []byte("\xff\xfe"), []byte("\xfe\xff"), []byte("\x00\x00\xfe\xff")} {
		if bytes.HasPrefix(data, bom) {
			return false
		}
	}
	return true
}

// powerShellTrim removes the whitespace String.Trim removes from text PowerShell read, as UTF-8.
// In a file read in the ANSI code page (ansi) it also removes the byte 0xA0, which every
// single-byte Windows ANSI code page decodes as U+00A0, a character String.Trim removes. The
// UTF-8 whitespace that PowerShell 7 trims is removed as well, so a line counts as setting a key
// when either version reads it so.
func powerShellTrim(text []byte, ansi bool) []byte {
	for {
		trimmed := bytes.TrimSpace(text)
		for ansi && len(trimmed) > 0 && trimmed[0] == 0xa0 {
			trimmed = trimmed[1:]
		}
		for ansi && len(trimmed) > 0 && trimmed[len(trimmed)-1] == 0xa0 {
			trimmed = trimmed[:len(trimmed)-1]
		}
		if len(trimmed) == len(text) {
			return trimmed
		}
		text = trimmed
	}
}

func decodeUTF16(data []byte, order binary.ByteOrder) []byte {
	units := make([]uint16, 0, len(data)/2)
	for index := 0; index+1 < len(data); index += 2 {
		units = append(units, order.Uint16(data[index:]))
	}
	return []byte(string(utf16.Decode(units)))
}

func decodeUTF32(data []byte, order binary.ByteOrder) []byte {
	var out []byte
	for index := 0; index+3 < len(data); index += 4 {
		out = utf8.AppendRune(out, rune(order.Uint32(data[index:])))
	}
	return out
}

// powerShellPlain reports whether key is set by one line that mvnw.cmd reads as the other readers
// do. only-mvnw.cmd reads the file with Get-Content -Raw, which removes a leading byte order mark
// and decodes UTF-16 and UTF-32, and ConvertFrom-StringData, which trims each name and value,
// matches names in any case, refuses a name set twice and a line without =, and unescapes
// backslashes. The line must be the key as written at the start of the line, with no byte order
// mark before it, followed by =, with no backslash, and no other line may have a name that,
// trimmed, is the key in any case. A file without the key in any case is plain. In a file
// PowerShell decodes, which the other readers read as ISO-8859-1 or bytes, any line setting the
// key makes it not plain, and so does javaSet, the jar setting it, since bytes the jar reads as
// an ASCII line PowerShell decodes as other characters or as part of a comment. In a file read in
// the ANSI code page, so does a line whose name ansiMayBeKey reports. A comment line, which
// powerShellComment reports, is skipped, as every reader reads it as a comment or another name.
func powerShellPlain(data []byte, key string, javaSet bool) bool {
	if text, transcoded := powerShellText(data); transcoded {
		if javaSet {
			return false
		}
		for rest := text; len(rest) > 0; {
			var line []byte
			line, rest = nextLine(rest)
			if name, _, hasEquals := bytes.Cut(line, []byte("=")); hasEquals &&
				asciiEqualFold(bytes.TrimSpace(name), key) {
				return false
			}
		}
		return true
	}
	count, ansi := 0, powerShellANSI(data)
	for rest, first := data, true; len(rest) > 0; first = false {
		var line []byte
		line, rest = nextLine(rest)
		read := line
		if first {
			read = bytes.TrimPrefix(line, utf8BOM)
		}
		if powerShellComment(read) {
			continue
		}
		name, _, hasEquals := bytes.Cut(read, []byte("="))
		if !asciiEqualFold(powerShellTrim(name, ansi), key) {
			if ansi && ansiMayBeKey(name, key) {
				return false
			}
			continue
		}
		count++
		written, _, _ := bytes.Cut(line, []byte("="))
		if !hasEquals || string(written) != key || bytes.IndexByte(line, '\\') >= 0 {
			return false
		}
	}
	return count <= 1
}

// powerShellComment reports whether ConvertFrom-StringData skips line as a comment in every
// decoding: its first byte other than ASCII whitespace is #. It skips a line whose trimmed text
// starts with #, and ASCII whitespace and # are single-byte characters in UTF-8 and in every
// Windows ANSI code page, so each decoding trims to the # (ConvertFrom-StringData.cs).
func powerShellComment(line []byte) bool {
	trimmed := bytes.TrimLeft(line, " \t\n\v\f\r")
	return len(trimmed) > 0 && trimmed[0] == '#'
}

// powerShellFindsValue reports whether ConvertFrom-StringData, as only-mvnw.cmd runs it, reads a
// value for key that is not empty: a line whose trimmed name is the key in any case, set once, in
// a file with no line it refuses for lacking = or starting with it. A name set twice elsewhere,
// which it also refuses, is not checked, so a file it refuses can be listed, with its values
// counted as readers that differ and not reported. A file with no byte order mark is read twice,
// as a single-byte ANSI code page decodes it and as UTF-8, each with its own whitespace, and the
// value is found when either reading finds it, so a file the two readings disagree on, such as
// one with the line <0xC2 0xA0>=x, which UTF-8 reads as a line that starts with = and
// Windows-1252 as the name Â, is listed with its values counted as readers that differ. In the
// ANSI reading, a line whose name ansiMayBeKey reports, such as <0x81 0x40>distributionUrl=x, may
// give the value, and a line without = that starts with a byte outside ASCII may be blank or a
// comment, as a double-byte code page can read those bytes as whitespace.
func powerShellFindsValue(data []byte, key string) bool {
	text, _ := powerShellText(data)
	if powerShellANSI(data) && powerShellReadingFinds(text, key, true) {
		return true
	}
	return powerShellReadingFinds(text, key, false)
}

// powerShellReadingFinds is powerShellFindsValue for one decoding of text: a single-byte ANSI code
// page when ansi is set, whose whitespace ansiTrim removes, and UTF-8 otherwise, whose whitespace
// bytes.TrimSpace removes.
func powerShellReadingFinds(text []byte, key string, ansi bool) bool {
	trim := bytes.TrimSpace
	if ansi {
		trim = ansiTrim
	}
	// found is whether the one line that is the key has a value, and mayFind whether a line that
	// ansiMayBeKey reports does.
	found, mayFind, count := false, false, 0
	for rest := text; len(rest) > 0; {
		var line []byte
		line, rest = nextLine(rest)
		line = trim(line)
		if len(line) == 0 || line[0] == '#' {
			continue
		}
		name, value, hasEquals := bytes.Cut(line, []byte("="))
		// ConvertFrom-StringData throws on a line whose = is missing or its first character. A
		// double-byte ANSI code page can read the bytes at the start of a line as whitespace, so
		// in that reading a line without = that starts with a byte outside ASCII may be blank or a
		// comment, and decides nothing.
		if !hasEquals && ansi && line[0] >= utf8.RuneSelf {
			continue
		}
		if !hasEquals || len(name) == 0 {
			return false
		}
		exact := asciiEqualFold(trim(name), key)
		if !exact && (!ansi || !ansiMayBeKey(name, key)) {
			continue
		}
		// Regex.Unescape drops a backslash at the end of the trimmed value, so a value that is
		// only a backslash is empty (RegexParser.Unescape in .NET Framework), and every other
		// value that Regex.Unescape accepts keeps a character. A value it throws on gives
		// ConvertFrom-StringData no value at all.
		value = trim(value)
		hasValue := len(value) > 0 && string(value) != `\` && !regexUnescapeThrows(value, ansi)
		if exact {
			count++
			found = hasValue
		} else {
			mayFind = mayFind || hasValue
		}
	}
	// Beside a line that is the key, a line that may be the key is either another name or a
	// second one, which ConvertFrom-StringData refuses, so it finds no value the key's line does
	// not give it.
	return found && count == 1 || mayFind && count == 0
}

// ansiTrim removes the bytes String.Trim removes from text a single-byte Windows ANSI code page
// decodes, one character per byte: ASCII whitespace and 0xA0, a no-break space in every such code
// page. Every other byte outside ASCII decodes to a character String.Trim keeps there.
func ansiTrim(text []byte) []byte {
	isSpace := func(char byte) bool { return char == ' ' || char >= '\t' && char <= '\r' || char == 0xa0 }
	for len(text) > 0 && isSpace(text[0]) {
		text = text[1:]
	}
	for len(text) > 0 && isSpace(text[len(text)-1]) {
		text = text[:len(text)-1]
	}
	return text
}

// ansiMayBeKey reports whether name, from a line of a file PowerShell reads in the ANSI code page,
// may be key once ConvertFrom-StringData trims it, though powerShellTrim does not make it key: a
// name with a byte outside ASCII that contains key with its ASCII letters in any case. The
// double-byte ANSI code pages of Chinese, Japanese and Korean system locales decode pairs of bytes
// to characters String.Trim removes, such as 81 40, U+3000 in code page 932, whose second byte is
// the ASCII @, so which bytes around the key are whitespace is not modeled.
func ansiMayBeKey(name []byte, key string) bool {
	if ascii(name) {
		return false
	}
	for start := 0; start+len(key) <= len(name); start++ {
		if asciiEqualFold(name[start:start+len(key)], key) {
			return true
		}
	}
	return false
}

// backslashAfterNonASCII reports whether text has a backslash right after a byte outside ASCII,
// which a double-byte code page can read as one character.
func backslashAfterNonASCII(text []byte) bool {
	for index := 1; index < len(text); index++ {
		if text[index] == '\\' && text[index-1] >= utf8.RuneSelf {
			return true
		}
	}
	return false
}

// ascii reports whether text has only ASCII bytes.
func ascii(text []byte) bool {
	for _, char := range text {
		if char >= 0x80 {
			return false
		}
	}
	return true
}

// asciiEqualFold reports whether name is key with ASCII letters in either case, as
// StringComparer.OrdinalIgnoreCase, which the hashtable ConvertFrom-StringData returns uses,
// compares a name with an ASCII key: no character outside ASCII upper-cases to an ASCII letter in
// ordinal casing, so U+017F, which Unicode case folding equates with s, does not match it.
func asciiEqualFold(name []byte, key string) bool {
	if len(name) != len(key) {
		return false
	}
	for index := range len(name) {
		if lowerASCII(name[index]) != lowerASCII(key[index]) {
			return false
		}
	}
	return true
}

func lowerASCII(char byte) byte {
	if char >= 'A' && char <= 'Z' {
		return char + 'a' - 'A'
	}
	return char
}
