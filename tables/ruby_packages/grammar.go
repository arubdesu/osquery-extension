package ruby_packages

import (
	"encoding/base64"
	"encoding/hex"
	"net/netip"
	"regexp"
	"strconv"
	"strings"

	"github.com/macadmins/osquery-extension/pkg/redact"
)

// This file ports the RubyGems and Bundler rules a Gemfile.lock value is read with, at RubyGems
// and Bundler 4.1.2 (the v4.1.2 tag of rubygems/rubygems): Gem::Version, Gem::Requirement,
// Gem::Platform, Bundler::Checksum.from_lock, and the gem name rule of Gem::SpecificationPolicy.
// Each function names the Ruby code it follows. None allocates on a line it only checks, so a
// file at the size cap is read within the allocation bound the tests set.

// rubySpace reports whether a byte is in Ruby's `\s` class: space, tab, line feed, vertical tab,
// form feed and carriage return. Ruby's `\s` is ASCII only.
func rubySpace(char byte) bool {
	return char == ' ' || char == '\t' || char == '\n' || char == '\v' || char == '\f' || char == '\r'
}

// trimRubySpace removes `\s` from both ends, as `\A\s*` and `\s*\z` around a pattern allow.
func trimRubySpace(text string) string {
	start, end := 0, len(text)
	for start < end && rubySpace(text[start]) {
		start++
	}
	for end > start && rubySpace(text[end-1]) {
		end--
	}
	return text[start:end]
}

// rubyStrip is Ruby 3.4's String#strip, which removes NUL as well as `\s` from both ends.
func rubyStrip(text string) string {
	start, end := 0, len(text)
	for start < end && (rubySpace(text[start]) || text[start] == 0) {
		start++
	}
	for end > start && (rubySpace(text[end-1]) || text[end-1] == 0) {
		end--
	}
	return text[start:end]
}

// versionPatternRe is Gem::Version::VERSION_PATTERN, anchored. Its atomic group, `(?>...)`,
// matches what a plain group does here, because each repetition starts with a dot and runs to the
// next character that is not a letter or digit.
var versionPatternRe = regexp.MustCompile(`^[0-9]+(\.[0-9a-zA-Z]+)*(-[0-9A-Za-z-]+(\.[0-9A-Za-z-]+)*)?$`)

// versionCorrect is Gem::Version.correct?: an empty or blank string, or VERSION_PATTERN with `\s`
// around it. Gem::Version.new raises ArgumentError for any other string.
func versionCorrect(text string) bool {
	trimmed := trimRubySpace(text)
	return trimmed == "" || versionPatternRe.MatchString(trimmed)
}

// gemVersionString is Gem::Version#to_s for a string versionCorrect accepts: "0" for none or a
// blank one, and otherwise the string stripped with each `-` written as `.pre.`. It allocates only
// for a version with a `-`, which a spec line's version, read up to the first `-`, never has.
func gemVersionString(text string, present bool) string {
	trimmed := rubyStrip(text)
	if !present || trimmed == "" {
		return "0"
	}
	if strings.IndexByte(trimmed, '-') >= 0 {
		return strings.ReplaceAll(trimmed, "-", ".pre.")
	}
	return trimmed
}

// requirementValid is Gem::Requirement.parse for one string: Gem::Requirement::PATTERN, an
// optional operator and a version with `\s` around and between them. An operator of two
// characters is tried first, because a version starts with a digit, so `>=` read as `>` never
// matches.
func requirementValid(text string) bool {
	text = trimRubySpace(text)
	switch {
	case strings.HasPrefix(text, "!="), strings.HasPrefix(text, ">="),
		strings.HasPrefix(text, "<="), strings.HasPrefix(text, "~>"):
		text = text[2:]
	case strings.HasPrefix(text, "="), strings.HasPrefix(text, ">"), strings.HasPrefix(text, "<"):
		text = text[1:]
	}
	text = trimRubySpace(text)
	return text != "" && versionPatternRe.MatchString(text)
}

// requirementsValid checks the requirement list of a DEPENDENCIES line or a spec's dependency
// line as Bundler builds it: `version.split(",").each(&:strip!)`, then Gem::Requirement.new,
// which parses each part. Ruby's split drops trailing empty fields, so an empty list, or one of
// only commas, is no requirement, and an empty field before another raises.
func requirementsValid(version string, present bool) bool {
	if !present {
		return true
	}
	version = strings.TrimRight(version, ",")
	for version != "" {
		part, rest, _ := strings.Cut(version, ",")
		if !requirementValid(rubyStrip(part)) {
			return false
		}
		version = rest
	}
	return true
}

// appendPlatform appends Gem::Platform.new(text).to_s to buf and reports whether the platform is
// Gem::Platform::RUBY, which `ruby`, an empty string and no platform are. It follows
// Gem::Platform#initialize for a string at v4.1.2: trailing dashes removed, a cpu and an os split
// at the first dash, a cpu matching `i\d86` read as x86, and the os read by the first of its
// patterns that matches. The caller refuses `current`, which Gem::Platform.new reads as the
// running computer's platform.
func appendPlatform(buf []byte, text string, present bool) ([]byte, bool) {
	if !present || text == "" || text == "ruby" {
		return append(buf, "ruby"...), true
	}
	arch := strings.TrimRight(text, "-")
	cpu, osText, hasOS := strings.Cut(arch, "-")
	cpuNil := arch == ""
	cpuName := cpu
	if !cpuNil && i86(cpu) {
		cpuName = "x86"
	}
	osNil := false
	if !hasOS {
		// The legacy form with no dash: the whole string is the os, and there is no cpu.
		osText, osNil, cpuNil = cpu, arch == "", true
	}
	osName, osVersion, versionNil := "unknown", "", true
	if !osNil {
		var mswinCPU bool
		osName, osVersion, versionNil, mswinCPU = platformOS(osText)
		if mswinCPU && cpuNil {
			cpuName, cpuNil = "x86", false
		}
	}
	separator := ""
	if !cpuNil {
		buf = append(buf, cpuName...)
		separator = "-"
	}
	buf = append(buf, separator...)
	buf = append(buf, osName...)
	if !versionNil {
		buf = append(buf, separator...)
		buf = append(buf, osVersion...)
	}
	return buf, false
}

// i86 reports whether a cpu matches `i\d86` anywhere, as Gem::Platform's cpu check does.
func i86(cpu string) bool {
	for index := 0; index+4 <= len(cpu); index++ {
		if cpu[index] == 'i' && isDigit(cpu[index+1]) && cpu[index+2] == '8' && cpu[index+3] == '6' {
			return true
		}
	}
	return false
}

func isDigit(char byte) bool { return char >= '0' && char <= '9' }

// isWord reports whether a byte is in Ruby's `\w` class, which is ASCII only.
func isWord(char byte) bool {
	return isDigit(char) || char == '_' || (char >= 'a' && char <= 'z') || (char >= 'A' && char <= 'Z')
}

// runEnd returns the end of the run of bytes from start that keep returns true for.
func runEnd(text string, start int, keep func(byte) bool) int {
	for start < len(text) && keep(text[start]) {
		start++
	}
	return start
}

// optionalDash skips one `-` at index, as `-?` does when a match follows it in every case.
func optionalDash(text string, index int) int {
	if index < len(text) && text[index] == '-' {
		return index + 1
	}
	return index
}

// digitsAfter reads `-?(\d+)?` after the end of a literal: the digits, or none.
func digitsAfter(text string, end int) (string, bool) {
	start := optionalDash(text, end)
	stop := runEnd(text, start, isDigit)
	return text[start:stop], stop == start
}

// dottedDigitsAfter reads `-?(\d+(?:\.\d+)*)?` after the end of a literal.
func dottedDigitsAfter(text string, end int) (string, bool) {
	start := optionalDash(text, end)
	stop := runEnd(text, start, isDigit)
	if stop == start {
		return "", true
	}
	for stop+1 < len(text) && text[stop] == '.' && isDigit(text[stop+1]) {
		stop = runEnd(text, stop+1, isDigit)
	}
	return text[start:stop], false
}

// wordAfter reads `-?(\w+)?` after the end of a literal.
func wordAfter(text string, end int) (string, bool) {
	start := optionalDash(text, end)
	stop := runEnd(text, start, isWord)
	return text[start:stop], stop == start
}

// pointDigitsAfter reads `-?(\d+\.\d+)?` after the end of a literal.
func pointDigitsAfter(text string, end int) (string, bool) {
	start := optionalDash(text, end)
	whole := runEnd(text, start, isDigit)
	if whole == start || whole+1 >= len(text) || text[whole] != '.' || !isDigit(text[whole+1]) {
		return "", true
	}
	stop := runEnd(text, whole+1, isDigit)
	return text[start:stop], false
}

// platformOS reads an os as Gem::Platform#initialize's case statement does, in its order, and
// returns the os, its version (versionNil when the pattern captured none) and, for mswin, whether
// a 32-bit mswin sets the cpu to x86 when there is none.
func platformOS(osText string) (name, version string, versionNil, mswinCPU bool) {
	after := func(literal string) (int, bool) {
		index := strings.Index(osText, literal)
		return index + len(literal), index >= 0
	}
	if end, found := after("aix"); found {
		version, versionNil = digitsAfter(osText, end)
		return "aix", version, versionNil, false
	}
	if strings.Contains(osText, "cygwin") {
		return "cygwin", "", true, false
	}
	if end, found := after("darwin"); found {
		version, versionNil = digitsAfter(osText, end)
		return "darwin", version, versionNil, false
	}
	if osText == "macruby" {
		return "macruby", "", true, false
	}
	if strings.HasPrefix(osText, "macruby") {
		version, versionNil = dottedDigitsAfter(osText, len("macruby"))
		return "macruby", version, versionNil, false
	}
	if end, found := after("freebsd"); found {
		version, versionNil = digitsAfter(osText, end)
		return "freebsd", version, versionNil, false
	}
	if osText == "java" || osText == "jruby" {
		return "java", "", true, false
	}
	if strings.HasPrefix(osText, "java") {
		version, versionNil = dottedDigitsAfter(osText, len("java"))
		return "java", version, versionNil, false
	}
	// `^dalvik-?(\d+)?$` matches only when the rest is a dash and digits, either optional.
	if rest, found := strings.CutPrefix(osText, "dalvik"); found {
		digits := strings.TrimPrefix(rest, "-")
		if runEnd(digits, 0, isDigit) == len(digits) {
			return "dalvik", digits, digits == "", false
		}
	}
	if osText == "dotnet" {
		return "dotnet", "", true, false
	}
	if strings.HasPrefix(osText, "dotnet") {
		version, versionNil = dottedDigitsAfter(osText, len("dotnet"))
		return "dotnet", version, versionNil, false
	}
	if end, found := after("linux"); found {
		version, versionNil = wordAfter(osText, end)
		return "linux", version, versionNil, false
	}
	if strings.Contains(osText, "mingw32") {
		return "mingw32", "", true, false
	}
	if end, found := after("mingw"); found {
		version, versionNil = wordAfter(osText, end)
		return "mingw", version, versionNil, false
	}
	// `(mswin\d+)(?:[_-](\d+))?`: the first mswin followed by a digit.
	for from := 0; ; {
		index := strings.Index(osText[from:], "mswin")
		if index < 0 {
			break
		}
		start := from + index
		digits := runEnd(osText, start+len("mswin"), isDigit)
		if digits == start+len("mswin") {
			from = start + 1
			continue
		}
		name = osText[start:digits]
		version, versionNil = "", true
		if digits+1 < len(osText) && (osText[digits] == '_' || osText[digits] == '-') &&
			isDigit(osText[digits+1]) {
			version, versionNil = osText[digits+1:runEnd(osText, digits+1, isDigit)], false
		}
		return name, version, versionNil, strings.HasSuffix(name, "32")
	}
	if strings.Contains(osText, "netbsdelf") {
		return "netbsdelf", "", true, false
	}
	if end, found := after("openbsd"); found {
		version, versionNil = pointDigitsAfter(osText, end)
		return "openbsd", version, versionNil, false
	}
	if end, found := after("solaris"); found {
		version, versionNil = pointDigitsAfter(osText, end)
		return "solaris", version, versionNil, false
	}
	if strings.Contains(osText, "wasi") {
		return "wasi", "", true, false
	}
	// `^(\w+_platform)-?(\d+)?`: the greedy `\w+` makes the capture end at the last `_platform`
	// inside the leading run of word characters.
	word := runEnd(osText, 0, isWord)
	if last := strings.LastIndex(osText[:word], "_platform"); last >= 1 {
		version, versionNil = digitsAfter(osText, last+len("_platform"))
		return osText[:last+len("_platform")], version, versionNil, false
	}
	return "unknown", "", true, false
}

// checksumDigest is what Bundler::Checksum.from_lock reads one CHECKSUMS entry as: the text
// stripped and split at the first `=` into an algorithm and a digest, each of which may be absent
// (nil in Ruby), with a sha256 digest in base64 rewritten as hexadecimal by to_hexdigest. ok is
// false when from_lock raises: a sha256 entry with no digest, whose to_hexdigest calls match? on
// nil, or with a digest that is neither 64 hexadecimal digits nor 43 base64 characters and
// padding that Ruby's strict `m0` decoding reads.
type checksumDigest struct {
	algorithm, digest       string
	algorithmNil, digestNil bool
	// written is the digest as the file writes it, and reportable is true for a sha256 digest
	// written as 64 lowercase hexadecimal digits, the one form this table reports.
	written    string
	reportable bool
	// withheld is set for a sha256 digest another entry of the same store also spells, in a form
	// other than this one's reportable or not, so a spelling is not reported.
	withheld bool
}

// base64DigestRe is to_hexdigest's base64 check, `\A[-0-9a-z_+/]{43}={0,2}\z` with /i.
var base64DigestRe = regexp.MustCompile(`^[-0-9A-Za-z_+/]{43}={0,2}$`)

// hexDigestRe is to_hexdigest's hexadecimal check, `\A[0-9a-f]{64}\z` with /i.
var hexDigestRe = regexp.MustCompile(`^[0-9A-Fa-f]{64}$`)

// strictBase64 refuses padding bits that are not zero and a length that is not a multiple of
// four, as Ruby's `unpack1("m0")` does.
var strictBase64 = base64.StdEncoding.Strict()

// readChecksum reads one comma-separated CHECKSUMS entry. hexBuf receives a base64 digest's
// hexadecimal form, so a check allocates nothing, and the caller copies it only to keep it.
func readChecksum(entry string, hexBuf *[64]byte) (checksumDigest, bool) {
	stripped := rubyStrip(entry)
	if stripped == "" {
		return checksumDigest{algorithmNil: true, digestNil: true}, true
	}
	algorithm, digest, hasDigest := strings.Cut(stripped, "=")
	read := checksumDigest{algorithm: algorithm, digest: digest, digestNil: !hasDigest,
		written: digest}
	if algorithm != "sha256" {
		return read, true
	}
	switch {
	case !hasDigest:
		return read, false
	case hexDigestRe.MatchString(digest):
		read.reportable = strings.Trim(digest, "0123456789abcdef") == ""
		return read, true
	case base64DigestRe.MatchString(digest):
		var standard [45]byte
		for index := range len(digest) {
			char := digest[index]
			switch char {
			case '-':
				char = '+'
			case '_':
				char = '/'
			}
			standard[index] = char
		}
		var decoded [34]byte
		size, err := strictBase64.Decode(decoded[:], standard[:len(digest)])
		// The pattern leaves 44 characters ending in one `=` as the one length m0 reads, which
		// decodes to 32 bytes.
		if err != nil || size != 32 {
			return read, false
		}
		// unpack1("H*") of what m0 decoded.
		hex.Encode(hexBuf[:size*2], decoded[:size])
		read.digest = string(hexBuf[:size*2])
		return read, true
	}
	return read, false
}

// The caps on reported values. A value over its cap is dropped and counted like one outside its
// grammar, never truncated, so nothing reported differs from what the file states.
const (
	maxNameLen     = 128
	maxVersionLen  = 128
	maxPlatformLen = 64
	maxHostLen     = 253
)

// The grammars of the reported values. They are narrower than what Bundler reads, so free text
// cannot reach a column: a value Bundler reads and these refuse is dropped and counted.
var (
	// The gem name rule of Gem::SpecificationPolicy#validate_name: letters, digits, `.`, `-` and
	// `_`, at least one letter, and not starting with `.`, `-` or `_`.
	nameRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]*$`)
	// A version as Bundler writes one on a spec line: VERSION_PATTERN without the `-` part, which
	// Gem::Version#to_s writes as `.pre.`.
	reportedVersionRe = regexp.MustCompile(`^[0-9]+(\.[0-9A-Za-z]+)*$`)
	// A platform as Gem::Platform#to_s writes one: lowercase letters, digits and `_` in parts
	// joined by `-`, which may have dots, as `x86_64-openbsd-6.2` and macOS's own Ruby's
	// `universal.arm64e-darwin-23` do, and as a platform with no cpu such as `java1.8` does. The
	// first part has a dot only between other characters.
	platformRe = regexp.MustCompile(`^[a-z0-9_]+(\.[a-z0-9_]+)*(-[a-z0-9_.]+)*$`)
	// A DNS name in lowercase or an IPv4 address, with an optional port.
	hostRe = regexp.MustCompile(`^[a-z0-9]([a-z0-9.-]{0,251}[a-z0-9])?(:[0-9]{1,5})?$`)
	// A checksum as Bundler writes one.
	checksumRe = regexp.MustCompile(`^sha256=[0-9a-f]{64}$`)
)

// credentialFree reports whether no value contains a known credential format that ordinary names
// do not share (redact.ContainsDistinctiveToken).
func credentialFree(values ...string) bool {
	for _, value := range values {
		if redact.ContainsDistinctiveToken(value) {
			return false
		}
	}
	return true
}

// validName reports whether a gem name can be reported.
func validName(name string) bool {
	return len(name) <= maxNameLen && nameRe.MatchString(name) &&
		strings.ContainsAny(name, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ") &&
		credentialFree(name)
}

// validVersion reports whether a version can be reported.
func validVersion(version string) bool {
	return len(version) <= maxVersionLen && reportedVersionRe.MatchString(version) &&
		credentialFree(version)
}

// validPlatform reports whether a platform can be reported: `ruby`, or Gem::Platform#to_s's form.
func validPlatform(platform string) bool {
	return len(platform) <= maxPlatformLen && platformRe.MatchString(platform) &&
		credentialFree(platform)
}

// validChecksum reports whether a checksum can be reported.
func validChecksum(checksum string) bool { return checksumRe.MatchString(checksum) }

// validHost reports whether a host can be reported: hostRe's characters, each label 1 to 63
// characters with a letter or digit at both ends and none starting with `xn--`, a port from 1 to
// 65535, and an IPv4 address only in dotted-decimal form.
func validHost(host string) bool {
	if len(host) > maxHostLen+6 || !hostRe.MatchString(host) || !credentialFree(host) {
		return false
	}
	name, port, hasPort := strings.Cut(host, ":")
	if number, err := strconv.Atoi(port); hasPort && (err != nil || number < 1 || number > 65535) {
		return false
	}
	labels := strings.Split(name, ".")
	for _, label := range labels {
		if label == "" || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' ||
			strings.HasPrefix(label, "xn--") {
			return false
		}
	}
	last := labels[len(labels)-1]
	if strings.Trim(last, "0123456789") != "" {
		return true
	}
	address, err := netip.ParseAddr(name)
	return err == nil && address.Is4() && address.String() == name
}
