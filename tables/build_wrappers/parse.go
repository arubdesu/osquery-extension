package build_wrappers

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"regexp"
	"strings"

	"github.com/macadmins/osquery-extension/pkg/projectscan"
)

// The keys this table reads from a wrapper properties file.
const (
	keyDistributionURL    = "distributionUrl"
	keyDistributionSHA256 = "distributionSha256Sum"
	keyValidateURL        = "validateDistributionUrl"
	keyWrapperSHA256      = "wrapperSha256Sum"
	keyWrapperVersion     = "wrapperVersion"
)

var (
	gradleKeys = map[string]struct{}{keyDistributionURL: {}, keyDistributionSHA256: {},
		keyValidateURL: {}}
	mavenKeys = map[string]struct{}{keyDistributionURL: {}, keyDistributionSHA256: {},
		keyWrapperSHA256: {}, keyWrapperVersion: {}}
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
// 8.6-20231120230000+0000), Maven's releases and pre-releases (3.9.6, 4.0.0-rc-4,
// 4.0.0-alpha-13, 3.9.7-SNAPSHOT) and mvnd's (1.0.2, 2.0.0-rc-3, 1.0-m8-m39). A name with a
// version outside these is a custom distribution, whose version this table does not report.
var (
	gradleVersionRe = regexp.MustCompile(
		`^[0-9]+\.[0-9]+(\.[0-9]+)?(-(rc|milestone|preview)-[0-9]+)?(-[0-9]{14}\+[0-9]{4})?$`)
	mavenVersionRe = regexp.MustCompile(
		`^[0-9]+(\.[0-9]+){0,3}(-(alpha|beta|rc|RC|M)-?[0-9]+)?(-SNAPSHOT)?$`)
	mvndVersionRe = regexp.MustCompile(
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
// maven-mvnd-<version>-<platform>.zip.
func mavenURLDistribution(segment string) (distribution, bool) {
	for _, extension := range []string{".zip", ".tar.gz"} {
		if name, found := strings.CutSuffix(segment, extension); found {
			found, ok := mavenDistribution(name)
			// The URL names the file, which is the -bin one: the name without -bin is only the
			// script's directory.
			if ok && (found.tool == toolMvnd || found.kind == typeBin) {
				return found, true
			}
		}
	}
	return distribution{}, false
}

// parsed is what the parser kept of one source file.
type parsed struct {
	entry wrapperEntry
	// present is set on a properties file that was read, and jarSHA256 on a jar that was read.
	present   bool
	jarSHA256 string
	// noted is set by Noted on a file with a finding, or one a stop left unread.
	noted bool
}

// parseFile parses one source file read in full, by its path.
func parseFile(file string, data []byte) projectscan.Parsed[parsed] {
	switch file {
	case gradleJarFile, mavenJarFile:
		sum := sha256.Sum256(data)
		return projectscan.Parsed[parsed]{Value: parsed{jarSHA256: hex.EncodeToString(sum[:])}}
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
// without distributionUrl is refused, as readDistroUrl throws.
func parseGradle(data []byte) projectscan.Parsed[parsed] {
	values, status := readProperties(data, gradleKeys)
	if status != propertiesRead {
		return refusedOrUndecided(status)
	}
	rawURL, hasURL := values[keyDistributionURL]
	if !hasURL {
		return refusedOrUndecided(propertiesRefused)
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
	if entry.Hash == "" {
		dropped++
	}
	// A name the stock rule does not read, such as a private mirror's, lists no version, which is
	// not a misreading.
	name := gradleDistName(url.segment)
	if found, ok := gradleDistribution(name); ok && url.parsed {
		entry.Version, entry.DistributionType = found.version, found.kind
	}
	dropped += readDistributionName(url, name, &entry)
	dropped += readChecksum(values, keyDistributionSHA256, &entry.DistributionSHA256Recorded,
		&entry.DistributionSHA256)
	// Boolean.parseBoolean: true in any case is true, and anything else false. Gradle 8.3 and
	// later default it to true when it is absent, and earlier wrappers do not read it.
	if setting, set := values[keyValidateURL]; set {
		entry.ValidateURL = "0"
		if strings.EqualFold(setting, "true") {
			entry.ValidateURL = "1"
		}
	}
	return projectscan.Parsed[parsed]{Value: parsed{entry: entry, present: true},
		Findings: droppedFinding(dropped)}
}

// readDistributionName sets the entry's distribution name when the URL was read and the name can
// be reported, and returns 1 when a URL with a path has a name that is not reported. The segment
// the name comes from is checked as well, because removing its extension can cut a credential,
// such as a JWT's signature, down to a part no credential format matches.
func readDistributionName(url distributionURL, name string, entry *wrapperEntry) int {
	if url.parsed && validDistributionName(name) && !credentialLike(url.segment+"=") {
		entry.DistributionName = name
		return 0
	}
	if url.segment == "" {
		return 0
	}
	return 1
}

// readChecksum sets recorded when values has key, and value when it is 64 hexadecimal digits,
// and returns 1 when a recorded value is not reported.
func readChecksum(values map[string]string, key string, recorded *bool, value *string) int {
	checksum, set := values[key]
	if !set {
		return 0
	}
	*recorded = true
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
// ConvertFrom-StringData. A value is reported only when the jar's reading and the scripts' agree
// and the line that sets it is one PowerShell reads the same way: the key once, followed by = and
// no backslash. Any other key the table reads is counted in maven_wrapper_readers_differ and not
// reported. A file in which neither the jar nor the scripts find distributionUrl is refused, as
// both stop.
func parseMaven(data []byte) projectscan.Parsed[parsed] {
	values, status := readProperties(data, mavenKeys)
	if status != propertiesRead {
		return refusedOrUndecided(status)
	}
	differ := 0
	agreed := func(key string) (string, bool) {
		javaValue, javaSet := values[key]
		shellValue, shellSet, decided := shellReading(data, key)
		if !decided || javaSet != shellSet || javaValue != shellValue || !powerShellPlain(data, key) {
			differ++
			return "", false
		}
		return javaValue, javaSet
	}
	_, javaURL := values[keyDistributionURL]
	shellURL, shellSet, _ := shellReading(data, keyDistributionURL)
	if !javaURL && (!shellSet || shellURL == "") {
		return refusedOrUndecided(propertiesRefused)
	}
	entry := wrapperEntry{Tool: toolMaven, Source: sourceProject, SourceFile: mavenPropertiesFile}
	dropped := 0
	if rawURL, ok := agreed(keyDistributionURL); ok {
		url := readURL(rawURL)
		entry.URLCredential = url.credential
		entry.Host = url.host
		if url.oversized || (url.hierarchical && url.host == "") {
			dropped++
		}
		if found, ok := mavenURLDistribution(url.segment); ok && url.parsed {
			entry.Tool, entry.Version, entry.DistributionType = found.tool, found.version, found.kind
		}
		dropped += readDistributionName(url, mavenDistName(url.segment), &entry)
	} else {
		// The credential column describes the text, so any reading of it counts.
		entry.URLCredential = credentialLike(string(data)) || shellURLHasUserinfo(data)
	}
	checksums := map[string]string{}
	for _, key := range []string{keyDistributionSHA256, keyWrapperSHA256} {
		if value, ok := agreed(key); ok {
			checksums[key] = value
		}
	}
	dropped += readChecksum(checksums, keyDistributionSHA256, &entry.DistributionSHA256Recorded,
		&entry.DistributionSHA256)
	dropped += readChecksum(checksums, keyWrapperSHA256, &entry.WrapperSHA256Recorded,
		&entry.WrapperSHA256)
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

// shURLHasUserinfo reports whether any line of the file has an @ in what follows a ://, so a
// credential in a distributionUrl the readers disagree on still sets the credential column.
func shellURLHasUserinfo(data []byte) bool {
	for _, line := range bytes.Split(data, []byte("\n")) {
		if _, after, found := bytes.Cut(line, []byte("://")); found {
			end := bytes.IndexAny(after, "/?#")
			if end < 0 {
				end = len(after)
			}
			if bytes.IndexByte(after[:end], '@') >= 0 {
				return true
			}
		}
	}
	return false
}

// shellReading reads key as the mvnw scripts' loop does: each line ended by a newline, a line
// without one at the end of the file being one `read` returns false for and the loop does not
// see, split at its first =, and the key compared as it is. The value is what follows the first
// =, with every whitespace character removed (trim, `tr -d '[:space:]'`), and the last line that
// sets the key wins. decided is false when the shells may read the line differently: a value
// that starts or ends with =, which POSIX shells split differently, a NUL byte, or a byte outside
// ASCII, which `tr` classes by locale.
func shellReading(data []byte, key string) (value string, set, decided bool) {
	decided = true
	for len(data) > 0 {
		end := bytes.IndexByte(data, '\n')
		if end < 0 {
			break
		}
		line := data[:end]
		data = data[end+1:]
		lineKey, rest, _ := bytes.Cut(line, []byte("="))
		if string(lineKey) != key {
			continue
		}
		trimmed := bytes.TrimRight(rest, " \t\r\v\f")
		if bytes.HasPrefix(rest, []byte("=")) || bytes.HasSuffix(trimmed, []byte("=")) ||
			bytes.IndexByte(rest, 0) >= 0 || !ascii(rest) {
			decided = false
		}
		value = string(bytes.Map(func(char rune) rune {
			if strings.ContainsRune(" \t\n\r\v\f", char) {
				return -1
			}
			return char
		}, rest))
		set = true
	}
	return value, set, decided
}

// powerShellPlain reports whether key is set by one line that ConvertFrom-StringData reads as the
// other readers do: the key at the start of the line, followed by =, with no backslash, which
// ConvertFrom-StringData unescapes, and no other line whose name, trimmed, is the key, which it
// refuses as a duplicate. A file without the key is plain.
func powerShellPlain(data []byte, key string) bool {
	count := 0
	for _, line := range bytes.Split(data, []byte("\n")) {
		name, _, hasEquals := bytes.Cut(line, []byte("="))
		if !hasEquals || string(bytes.TrimSpace(name)) != key {
			continue
		}
		count++
		if string(name) != key || bytes.IndexByte(line, '\\') >= 0 {
			return false
		}
	}
	return count <= 1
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
