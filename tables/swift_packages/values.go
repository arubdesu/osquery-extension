package swift_packages

import (
	"net/netip"
	"regexp"
	"runtime"
	"strconv"
	"strings"

	"github.com/macadmins/osquery-extension/pkg/redact"
)

// The grammars a reported value must match. A value that fails is dropped and counted, never
// rewritten.
var (
	// identityRe is a package identity as SwiftPM derives one from a location (the last path
	// component with .git removed, lowercased, PackageIdentityParser in
	// Sources/PackageModel/PackageIdentity.swift) or a registry identity, scope.name. SwiftPM
	// decodes an identity in Package.resolved and the workspace state as any string and compares
	// identities without regard to case. A local package's identity is its directory's name, and
	// Flutter names a plugin's directory by the plugin and its version, build number included, such
	// as image_picker_ios-0.8.13+6.
	identityRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._+-]{0,127}$`)
	// nameRe is a package name, the name a version 1 pin or the workspace state records.
	nameRe = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9._+-]{0,127}$`)
	// versionRe is a version in the form TSCUtility's Version(versionString:) reads it and its
	// description writes it back: three decimal identifiers with no leading zero, then optional
	// pre-release and build identifiers of ASCII letters, digits and `-`, each part separated by
	// `.`, at most maxVersionLen bytes in all. A version Version reads that its description
	// writes differently, such as 01.2.3, or a longer one, is dropped.
	versionRe = regexp.MustCompile(`^(0|[1-9][0-9]{0,17})\.(0|[1-9][0-9]{0,17})\.(0|[1-9][0-9]{0,17})` +
		`(-[0-9A-Za-z.-]*)?(\+[0-9A-Za-z.-]*)?$`)
	// versionReadRe is a version Version(versionString:) reads (Sources/TSCUtility/Version.swift
	// in swift-tools-support-core at swift-6.4.4-RELEASE): ASCII, three identifiers of decimal
	// digits before the first `-` or `+`, then identifiers of letters, digits and `-`. Each core
	// identifier must fit in an Int, which 18 digits always does.
	versionReadRe = regexp.MustCompile(`^[0-9]{1,18}\.[0-9]{1,18}\.[0-9]{1,18}` +
		`(-[0-9A-Za-z.-]*)?(\+[0-9A-Za-z.-]*)?$`)
	// versionCoreRe is the core of a version, the text before the first `-` or `+`.
	versionCoreRe = regexp.MustCompile(`^[^-+]*`)
	// revisionRe is a git commit, SHA-1 or SHA-256, in lowercase hexadecimal as git writes it.
	revisionRe = regexp.MustCompile(`^([0-9a-f]{40}|[0-9a-f]{64})$`)
	// branchRe is a branch name of the characters git allows that are common in branch names.
	branchRe = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9._/+-]{0,254}$`)
	// targetRe is a binary target's name.
	targetRe = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9._-]{0,127}$`)
	// checksumRe is an artifact's checksum, the SHA-256 digest SwiftPM computes, in lowercase
	// hexadecimal.
	checksumRe = regexp.MustCompile(`^[0-9a-f]{64}$`)
	// hostRe is a host name of lowercase ASCII letters, digits, `-` and `.`, with an optional port.
	hostRe = regexp.MustCompile(`^[a-z0-9]([a-z0-9.-]{0,251}[a-z0-9])?(:[0-9]{1,5})?$`)
	// userRe and pathRe are the user and path of a location this table reads a host from.
	userRe = regexp.MustCompile(`^[A-Za-z0-9._-]{1,64}$`)
	pathRe = regexp.MustCompile(`^[A-Za-z0-9._~/-]*$`)
)

// maxVersionLen bounds a reported version, as go_modules, js_packages and terraform_providers
// bound theirs.
const maxVersionLen = 128

// valid reports whether a value matches its grammar and contains no known credential format.
func valid(value string, grammar *regexp.Regexp) bool {
	return grammar.MatchString(value) && !redact.ContainsDistinctiveToken(value)
}

// versionVerdict says what SwiftPM and this table make of a version string.
type versionVerdict int

const (
	// versionReported is a version SwiftPM reads and writes back as it is, which is reported.
	versionReported versionVerdict = iota
	// versionNotReported is a version SwiftPM reads, which this table does not report: one its
	// description writes differently, one longer than maxVersionLen, one with a known credential
	// format, or one whose core does not fit the digits this table checks.
	versionNotReported
	// versionRefused is a version SwiftPM certainly refuses, so the file is malformed.
	versionRefused
)

// checkVersion decides a version string. Version(versionString:) refuses a string that is not
// ASCII, whose core, the text before the first `-` or `+`, is not three `.`-separated
// identifiers that Int reads, or whose other identifiers have a character that is not a letter,
// a digit or `-`, a second `+` included.
func checkVersion(version string) versionVerdict {
	switch {
	case len(version) <= maxVersionLen && valid(version, versionRe):
		return versionReported
	case versionReadRe.MatchString(version):
		return versionNotReported
	}
	for _, char := range []byte(version) {
		if char >= 0x80 || (char != '.' && char != '-' && char != '+' && (char < '0' || char > '9') &&
			(char < 'a' || char > 'z') && (char < 'A' || char > 'Z')) {
			return versionRefused
		}
	}
	core := strings.Split(versionCoreRe.FindString(version), ".")
	if len(core) != 3 {
		return versionRefused
	}
	for _, identifier := range core {
		// Int refuses an empty identifier, one with a character that is not a digit, and one
		// past Int.max, the largest a 64-bit Int reads.
		if _, err := strconv.ParseInt(identifier, 10, 64); err != nil ||
			strings.Trim(identifier, "0123456789") != "" {
			return versionRefused
		}
	}
	// Build metadata runs from the first `+` to the end, so a second `+` is a character
	// Version refuses in it.
	if strings.Count(version, "+") > 1 {
		return versionRefused
	}
	// Three numeric identifiers too long for this table's check, which Int still reads.
	return versionNotReported
}

// derivedIdentity is the identity SwiftPM derives from a version 1 pin's repositoryURL
// (PackageIdentityParser.computeDefaultName in Sources/PackageModel/PackageIdentity.swift): the
// text after the last `/`, a trailing `/` passed over, with a .git suffix removed, lowercased.
// Only an ASCII location is derived, so lowercasing it is the same in Swift and Go. On Windows
// SwiftPM also splits at `\`, so a location there with one is not derived.
func derivedIdentity(location string) (string, bool) {
	if windowsPaths && strings.Contains(location, `\`) {
		return "", false
	}
	for _, char := range []byte(location) {
		if char >= 0x80 {
			return "", false
		}
	}
	end := strings.TrimSuffix(location, "/")
	last := end[strings.LastIndexByte(end, '/')+1:]
	return strings.ToLower(strings.TrimSuffix(last, ".git")), true
}

// hostVerdict says what this table makes of a remote location.
type hostVerdict int

const (
	// hostRead is a location in a form this table reads, whose host is reported.
	hostRead hostVerdict = iota
	// hostUnchecked is a location in a form this table does not read, so no host is reported.
	hostUnchecked
	// hostDropped is a location with a password, a user name other than git, a query, a fragment
	// or a known credential format, so no host is reported.
	hostDropped
)

// locationHost reads the host of a git or download location in the forms this table reads:
// https://host/path, http://host/path, ssh://[git@]host/path, git://host/path, and the scp form
// git@host:path, each host with an optional port and the path of plain characters. Any other
// form is hostUnchecked, and git decides it by rules this table does not model.
func locationHost(location string) (string, hostVerdict) {
	if redact.ContainsDistinctiveToken(location) || strings.ContainsAny(location, "?#") {
		return "", hostDropped
	}
	scheme, rest, hasScheme := strings.Cut(location, "://")
	if !hasScheme {
		// The scp form: user@host:path, with no `/` before the `:`.
		userHost, path, ok := strings.Cut(location, ":")
		user, host, hasUser := strings.Cut(userHost, "@")
		if !ok || !hasUser || strings.Contains(userHost, "/") {
			return "", hostUnchecked
		}
		if user != "git" {
			if userRe.MatchString(user) {
				return "", hostDropped
			}
			return "", hostUnchecked
		}
		if !validHost(host) || strings.Contains(host, ":") || !pathRe.MatchString(path) {
			return "", hostUnchecked
		}
		return host, hostRead
	}
	switch scheme {
	case "https", "http", "ssh", "git":
	default:
		return "", hostUnchecked
	}
	authority, path, _ := strings.Cut(rest, "/")
	// The user information runs to the last `@` in the authority, as URL parsers read it.
	if at := strings.LastIndexByte(authority, '@'); at >= 0 {
		if scheme != "ssh" || authority[:at] != "git" {
			return "", hostDropped
		}
		authority = authority[at+1:]
	}
	if !validHost(authority) || !pathRe.MatchString(path) {
		return "", hostUnchecked
	}
	return authority, hostRead
}

// validHost reports whether a host is reported as git and Foundation's URL loading use it: hostRe's
// characters, each dot-separated label 1 to 63 bytes with a letter or digit at both ends, as a DNS
// name has, no label that starts with `xn--`, which a URL parser decodes with its own IDNA rules, a
// port, when there is one, from 1 to 65535 with no leading zero, and an IPv4 address in dotted
// decimal when the last label is a number. libcurl's URL parser and inet_aton read `127.1`,
// `0x7f.0.0.1` and `2130706433` as 127.0.0.1, and libcurl reads the port `0443` as 443, so a host
// written so connects to one this table would not report. The same rule as js_packages'
// validHost, with both of its URL and getaddrinfo cases applied.
func validHost(host string) bool {
	if !hostRe.MatchString(host) {
		return false
	}
	name, port, hasPort := strings.Cut(host, ":")
	if hasPort {
		number, err := strconv.Atoi(port)
		if err != nil || number < 1 || number > 65535 || port[0] == '0' {
			return false
		}
	}
	labels := strings.Split(name, ".")
	for _, label := range labels {
		if label == "" || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' ||
			strings.HasPrefix(label, "xn--") {
			return false
		}
	}
	// A last label of digits, or `0x` and hexadecimal digits, makes the host an address.
	last := labels[len(labels)-1]
	if strings.Trim(last, "0123456789") != "" &&
		(!strings.HasPrefix(last, "0x") || strings.Trim(last[2:], "0123456789abcdef") != "") {
		return true
	}
	address, err := netip.ParseAddr(name)
	return err == nil && address.Is4() && address.String() == name
}

// windowsPaths is whether SwiftPM on this system reads paths by Windows rules.
var windowsPaths = runtime.GOOS == "windows"

// checkAbsolutePath checks a path Basics.AbsolutePath(validating:) reads, which SwiftPM refuses a
// local package, a local path or an artifact path not being. On macOS and Linux it is a path
// whose first Character is `/` (UNIXPath in Sources/TSCBasic/Path.swift switches on path.first),
// and anything else is errMalformed. A `/` followed by a non-ASCII byte is errUnsupported, since a
// combining mark there joins the `/` into a Character that is not `/`. On Windows, WindowsPath in
// Sources/TSCBasic/Path.swift (swift-tools-support-core at swift-6.4.4-RELEASE) converts the path
// with fileSystemRepresentation and asks PathIsRelativeW, which this table models only for a
// drive letter, a colon and a backslash. A path there starting with `\` or `/`, or with a colon
// second, is errUnsupported, and any other is errMalformed.
func checkAbsolutePath(path string) error {
	if !windowsPaths {
		switch {
		case slashThenNonASCII(path):
			return errUnsupported
		case strings.HasPrefix(path, "/"):
			return nil
		}
		return errMalformed
	}
	switch {
	case len(path) >= 3 && (path[0] >= 'A' && path[0] <= 'Z' || path[0] >= 'a' && path[0] <= 'z') &&
		path[1] == ':' && path[2] == '\\':
		return nil
	case strings.HasPrefix(path, `\`), strings.HasPrefix(path, "/"), len(path) >= 2 && path[1] == ':':
		return errUnsupported
	}
	return errMalformed
}

// slashThenNonASCII reports whether a path starts with `/` and a non-ASCII byte. Swift reads the
// first Character of such a path as `/` only when the code point after it does not extend the
// grapheme cluster, which this table does not model.
func slashThenNonASCII(path string) bool {
	return len(path) >= 2 && path[0] == '/' && path[1] >= 0x80
}
