package java_runtimes

import (
	"bytes"
	"regexp"
	"strings"
	"unicode/utf8"

	"github.com/micromdm/plist"

	"github.com/macadmins/osquery-extension/pkg/redact"
)

// A JDK 9 or later build writes the release file at the top of each image it makes, one
// `KEY="value"` line each: SOURCE, IMPLEMENTOR (the --with-vendor-name configure option, "N/A"
// unless set), IMPLEMENTOR_VERSION (the --with-vendor-version-string option, which configure
// limits to printable characters with no space), JAVA_VERSION_DATE, JAVA_RUNTIME_VERSION (the
// full version string, such as 21.0.2+13-LTS), OS_NAME, OS_ARCH and LIBC (create-info-file in
// make/ReleaseFile.gmk in openjdk/jdk at jdk-25-ga). jlink then adds JAVA_VERSION, the version
// of java.base without its pre-release and build parts, and MODULES, and writes the keys sorted,
// with any a --release-info option adds, whose values it writes as given, so a vendor's key can
// be unquoted (ReleaseInfoPlugin.java). The OpenJDK 8 build writes only JAVA_VERSION, as
// 1.8.0_<update>, OS_NAME, OS_VERSION, OS_ARCH, with the legacy architecture names, SOURCE and,
// on some platforms, SUN_ARCH_ABI (create-info-file in jdk/make/Images.gmk in openjdk/jdk8u at
// jdk8u522-b03). Vendors add keys of their own to both.

// releaseFile is the file a runtime's home has, and the source_file of a finding about it.
const releaseFile = "release"

// plistFile is the macOS bundle's property list, beside its Contents/Home.
const plistFile = "Info.plist"

// maxReleaseSize bounds the read of one release file: a dozen keys and a MODULES list of about
// seventy module names, a few kilobytes.
const maxReleaseSize = 64 << 10

// maxPlistSize bounds the read of one bundle's Info.plist, a few kilobytes.
const maxPlistSize = 256 << 10

// maxReleaseLines bounds the lines read in one release file.
const maxReleaseLines = 1000

// release is what this table keeps of a release file and an Info.plist.
type release struct {
	vendor, vendorVersion, javaVersion, runtimeVersion, osName, osArch string
	bundleID, bundleVersion                                            string
	// unread counts lines not in the KEY=value form, and dropped values the reported keys had
	// that fail their grammar, appear twice with different values, or contain a credential.
	unread, dropped int
	// legacy is a JAVA_VERSION in the JDK 8 form, 1.<feature>..., and noVersion a file with none.
	legacy, noVersion bool
}

// releaseLine is the form of one line: a key in the build's upper-case form, and a value quoted
// with no quote inside, as the build writes it, or unquoted with no quote, as jlink writes a
// --release-info value it was given unquoted.
var releaseLine = regexp.MustCompile(`^([A-Z][A-Z0-9_]{0,63})=(?:"([^"]*)"|([^"]*))$`)

// The grammars of the reported values. Each is checked when the file is parsed and again when the
// row is reported. IMPLEMENTOR is free text a vendor configures, such as "Azul Systems, Inc.", so
// its grammar is the printable characters company names use. IMPLEMENTOR_VERSION is printable
// with no space, as configure requires. JAVA_VERSION is a version number, with JDK 8's _<update>
// and an early-access suffix allowed. JAVA_RUNTIME_VERSION is the JEP 223 version string, or JDK
// 8's 1.8.0_<update>-b<build>. An Info.plist's bundle identifier is reverse-DNS, as Apple
// requires, and its version a dotted version with the characters vendors add.
var (
	vendorGrammar         = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9 .,&()'/+_-]{0,79}$`)
	vendorVersionGrammar  = regexp.MustCompile(`^[!#-~]{1,80}$`)
	javaVersionGrammar    = regexp.MustCompile(`^[0-9]{1,4}(\.[0-9]{1,6}){0,5}(_[0-9]{1,4})?(-[A-Za-z0-9.]{1,16})?$`)
	runtimeVersionGrammar = regexp.MustCompile(`^[0-9]{1,4}[0-9A-Za-z.+_-]{0,79}$`)
	osNameGrammar         = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9_]{0,31}$`)
	osArchGrammar         = regexp.MustCompile(`^[a-z0-9_]{1,32}$`)
	bundleIDGrammar       = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9.-]{0,154}$`)
	bundleVersionGrammar  = regexp.MustCompile(`^[0-9A-Za-z][0-9A-Za-z.+_-]{0,63}$`)
)

// reportedKeys maps each release key this table reports to the grammar its value must match.
var reportedKeys = map[string]*regexp.Regexp{
	"IMPLEMENTOR":          vendorGrammar,
	"IMPLEMENTOR_VERSION":  vendorVersionGrammar,
	"JAVA_VERSION":         javaVersionGrammar,
	"JAVA_RUNTIME_VERSION": runtimeVersionGrammar,
	"OS_NAME":              osNameGrammar,
	"OS_ARCH":              osArchGrammar,
}

// validValue reports whether value matches grammar and contains no known credential format.
func validValue(value string, grammar *regexp.Regexp) bool {
	return grammar.MatchString(value) && redact.Secret(value) == value
}

// parseRelease reads a release file. ok is false for content that is not text, invalid UTF-8 or
// a NUL byte, or has more lines than this table reads, which is not a release file the build
// wrote, and nothing of it is used. A blank line is passed over. A line in neither of the two
// forms is counted in unread, and a reported key's value that fails its grammar, or a key that
// appears twice with different values, which a reader could take either way, is counted in
// dropped and not reported.
func parseRelease(data []byte) (found release, ok bool) {
	if !utf8.Valid(data) || bytes.IndexByte(data, 0) >= 0 {
		return release{}, false
	}
	lines := strings.Split(string(data), "\n")
	if len(lines) > maxReleaseLines {
		return release{}, false
	}
	values := map[string]string{}
	conflicting := map[string]bool{}
	for _, line := range lines {
		// A Windows build's file can end its lines with CR LF.
		line = strings.TrimSuffix(line, "\r")
		if strings.TrimSpace(line) == "" {
			continue
		}
		match := releaseLine.FindStringSubmatch(line)
		if match == nil {
			found.unread++
			continue
		}
		key, value := match[1], match[2]+match[3]
		if _, reported := reportedKeys[key]; !reported {
			continue
		}
		if previous, seen := values[key]; seen && previous != value {
			conflicting[key] = true
		}
		values[key] = value
	}
	fields := map[string]*string{"IMPLEMENTOR": &found.vendor,
		"IMPLEMENTOR_VERSION": &found.vendorVersion, "JAVA_VERSION": &found.javaVersion,
		"JAVA_RUNTIME_VERSION": &found.runtimeVersion, "OS_NAME": &found.osName,
		"OS_ARCH": &found.osArch}
	for key, field := range fields {
		value, present := values[key]
		if !present {
			continue
		}
		if conflicting[key] || !validValue(value, reportedKeys[key]) {
			found.dropped++
			continue
		}
		*field = value
	}
	_, hasVersion := values["JAVA_VERSION"]
	found.noVersion = !hasVersion
	found.legacy = strings.HasPrefix(found.javaVersion, "1.")
	return found, true
}

// bundleInfo is the part of an Info.plist this table reads.
type bundleInfo struct {
	Identifier any `plist:"CFBundleIdentifier"`
	Version    any `plist:"CFBundleVersion"`
}

// parsePlist reads a bundle's identifier and version into found, and reports whether the data is
// a property list. A value that is not a string, or fails its grammar, is counted in dropped.
func parsePlist(data []byte, found *release) bool {
	var info bundleInfo
	if err := plist.Unmarshal(data, &info); err != nil {
		return false
	}
	for _, field := range []struct {
		raw     any
		grammar *regexp.Regexp
		into    *string
	}{
		{info.Identifier, bundleIDGrammar, &found.bundleID},
		{info.Version, bundleVersionGrammar, &found.bundleVersion},
	} {
		if field.raw == nil {
			continue
		}
		text, isString := field.raw.(string)
		if !isString || !validValue(text, field.grammar) {
			found.dropped++
			continue
		}
		*field.into = text
	}
	return true
}
