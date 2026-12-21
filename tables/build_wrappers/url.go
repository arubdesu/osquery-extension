package build_wrappers

import (
	"crypto/md5" //nolint:gosec // Gradle names a distribution's directory by the MD5 of its URL.
	"math/big"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/macadmins/osquery-extension/pkg/redact"
)

// distributionURL is what this table reports of a distributionUrl: the host, whether a part of
// it looks like a credential, the directory name the Gradle wrapper derives from it, and the last
// segment of its path, from which the version is read. The rest of the URL is never kept.
type distributionURL struct {
	// host is the host, and the port when the URL has one, when the URL is in the form readURL
	// reads exactly as java.net.URI does, and empty otherwise.
	host string
	// hierarchical is set when the URL has a scheme and an authority, so it names a host.
	hierarchical bool
	// credential is set when the URL has user information anywhere, a known credential format, or a
	// parameter whose name is a credential word, wherever it is.
	credential bool
	// gradleHash is the directory name the Gradle wrapper derives from the URL, or empty when
	// readURL cannot derive it exactly.
	gradleHash string
	// gradleHashUnavailable is set when the URL is one the name can be derived from, but MD5 is
	// not available in this process, as with GODEBUG=fips140=only.
	gradleHashUnavailable bool
	// segment is the last segment of the path, percent-decoded as URI.getPath decodes it, or
	// empty when the path cannot be read exactly. It is the file name the Gradle wrapper takes.
	segment string
	// mavenSegment is the file name the Maven wrapper jar takes from the path: the last segment
	// after trailing slashes are removed, as Paths.get removes them, or empty when the jar cannot
	// take one or takes one that ends in a slash.
	mavenSegment string
	// segmentUnread is set when the last segment of the path has an escape percentDecode refuses,
	// so the file name is not read.
	segmentUnread bool
	// parsed is set when the URL is in the form readURL reads exactly.
	parsed bool
	// oversized is set when the URL is longer than maxURLLen, so nothing but the credential bit
	// is read from it.
	oversized bool
}

// The characters of each part of a URL that readURL accepts. Each is a subset of the characters
// java.net.URI (RFC 2396 with its own additions) accepts in that part and that the constructor
// Download.safeUri calls never quotes, so a URL of these characters is the same string after
// URI parses it and safeUri rebuilds it without its user information. The query and fragment
// accept [ and ], which java.net.URI adds to RFC 2396's reserved characters. A percent sign
// followed by two hexadecimal digits is accepted in a path, query, fragment and user
// information, and makes the Gradle directory name underivable, because getPath decodes it and
// the constructor quotes the result differently. A fragment is checked against the query's
// characters, and makes the directory name underivable as well.
const (
	alphanumeric  = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
	unreserved    = alphanumeric + "-_.!~*'()"
	pathChars     = unreserved + ";:@&=+$,/"
	queryChars    = pathChars + "?[]"
	userinfoChars = unreserved + ";:&=+$,"
	schemeChars   = alphanumeric + "+-."
)

// maxURLLen bounds the distributionUrl this table reads. Longer values are counted as dropped.
const maxURLLen = 2048

// maxHostLen is the longest host name a DNS resolver accepts, without the root's trailing dot.
const maxHostLen = 253

// credentialWords are the parameter names, in any case, that make a URL's credential column 1.
var credentialWords = []string{"token", "secret", "password", "passwd", "pwd", "auth", "key",
	"sig", "credential", "session", "jwt", "bearer"}

// readURL reads a Gradle distributionUrl. Only what the fields of distributionURL name is kept.
func readURL(raw string) distributionURL {
	return parseURL(raw, true)
}

// readMavenURL reads a Maven distributionUrl, for which no Gradle directory name is derived.
func readMavenURL(raw string) distributionURL {
	return parseURL(raw, false)
}

// parseURL reads a distributionUrl, and derives the Gradle directory name when gradle is set.
// A URL with no authority, such as file:///tmp/a.zip, has a path and no host.
func parseURL(raw string, gradle bool) distributionURL {
	var result distributionURL
	result.credential = urlCredential(raw)
	if raw == "" {
		return result
	}
	if len(raw) > maxURLLen {
		result.oversized = true
		return result
	}
	scheme, rest, found := strings.Cut(raw, ":")
	if !found || scheme == "" || !onlyChars(scheme, schemeChars) || !isLetter(scheme[0]) {
		// No scheme: the wrappers resolve the value as a path beside the properties file. Its file
		// name is kept only to count it as withheld, as parsed stays unset.
		if gradle {
			result.segment = relativeArchive(raw)
		}
		return result
	}
	authority, hasAuthority := "", strings.HasPrefix(rest, "//")
	switch {
	case hasAuthority:
		rest = rest[2:]
		authorityEnd := strings.IndexAny(rest, "/?#")
		if authorityEnd < 0 {
			authorityEnd = len(rest)
		}
		authority, rest = rest[:authorityEnd], rest[authorityEnd:]
	case !strings.HasPrefix(rest, "/"):
		// An opaque URI, such as mailto:x, has no path for the wrappers to read.
		return result
	}
	result.hierarchical = authority != ""
	host, written := "", ""
	if authority != "" {
		if strings.Contains(authority, "@") {
			result.credential = true
		}
		var ok bool
		if host, written, ok = javaAuthority(authority); !ok {
			return result
		}
	}
	// java.net.URI ends the fragment at the first #, and the query at the first ? before it.
	rest, fragment, hasFragment := strings.Cut(rest, "#")
	path, query, hasQuery := strings.Cut(rest, "?")
	if !onlyCharsOrEscapes(path, pathChars) || !onlyCharsOrEscapes(query, queryChars) ||
		!onlyCharsOrEscapes(fragment, queryChars) {
		return result
	}
	segment, ok := percentDecode(path[lastSegmentStart(path):])
	if !ok {
		// java.net.URI accepts the escape, so the host is the one the URL names.
		result.host, result.segmentUnread = host, true
		return result
	}
	result.host, result.segment, result.parsed = host, segment, true
	// PathAssembler in the Maven wrapper jar passes a file: URL to Paths.get, which refuses one
	// with an authority, a query or a fragment, and any other URL's getPath.
	if decoded, ok := percentDecode(path); ok && (scheme != "file" || (authority == "" && !hasQuery && !hasFragment)) &&
		!windowsPathDiffers(decoded, scheme == "file") &&
		!(scheme == "file" && strings.HasPrefix(raw, "file:///") && unixNameEndsInSlash(path, decoded)) {
		trimmed := strings.TrimRight(decoded, "/")
		result.mavenSegment = trimmed[strings.LastIndex(trimmed, "/")+1:]
	}
	// safeUri keeps the scheme, host, port, path, query and fragment, and drops the user
	// information. Without a host it writes no authority, which is not derived here.
	if gradle && written != "" && !hasFragment && !strings.Contains(path+query, "%") {
		rebuilt := scheme + "://" + written + path
		if hasQuery {
			rebuilt += "?" + query
		}
		result.gradleHash = gradleURLHash(rebuilt)
		result.gradleHashUnavailable = result.gradleHash == ""
	}
	return result
}

// urlCredential reports whether a distributionUrl, as written or with its percent escapes
// decoded, looks like a credential: getQuery and getPath decode the escapes before safeUri
// writes the URL back, so ?%74oken=x is requested as ?token=x.
func urlCredential(raw string) bool {
	if credentialLike(raw) || userinfoLike(raw) {
		return true
	}
	if strings.Contains(raw, "%") {
		decoded := decodeEscapes(raw)
		return credentialLike(decoded) || userinfoLike(decoded)
	}
	return false
}

// decodeEscapes decodes every percent escape of two hexadecimal digits in text and keeps every
// other byte, for the credential check only.
func decodeEscapes(text string) string {
	decoded := make([]byte, 0, len(text))
	for index := 0; index < len(text); index++ {
		if text[index] == '%' && index+2 < len(text) && isHex(text[index+1]) && isHex(text[index+2]) {
			decoded = append(decoded, hexValue(text[index+1])<<4|hexValue(text[index+2]))
			index += 2
			continue
		}
		decoded = append(decoded, text[index])
	}
	return string(decoded)
}

// relativeArchive returns the file name a distributionUrl with no scheme states, or empty when it
// states none. Gradle resolves such a value as new File(dir, getSchemeSpecificPart()).toURI()
// (WrapperDistributionUrlConverter), and File.toURI adds a trailing / when the path is a
// directory when the build runs, after which PathAssembler takes an empty file name, so the
// name is never reported and only counts as withheld. A value with a %, ?, #, :, a leading // or
// a trailing / states no file name here.
func relativeArchive(raw string) string {
	if !onlyChars(raw, pathChars) || strings.Contains(raw, ":") || strings.HasPrefix(raw, "//") {
		return ""
	}
	segment := raw[strings.LastIndex(raw, "/")+1:]
	if segment == "." || segment == ".." {
		return ""
	}
	return segment
}

// lastSegmentStart is where the last segment of a path onlyCharsOrEscapes accepted starts, after
// its last / or %2F: URI.getPath decodes %2F to a / before PathAssembler finds the last one.
func lastSegmentStart(path string) int {
	start := strings.LastIndex(path, "/") + 1
	for index := start; index+2 < len(path); index++ {
		if path[index] == '%' && path[index+1] == '2' && (path[index+2] == 'F' || path[index+2] == 'f') {
			start = index + 3
		}
	}
	return start
}

// userinfoLike reports whether text has user information anywhere in it, by a conservative rule
// that may report user information where there is none and never misses it: an @ in what follows
// any // up to the next /, ? or #, which is the user information of the URL or of a URL inside
// its path, query or fragment, with or without a scheme, as a network-path reference such as
// //user@host has one, or an @ after a : that has text before it, both in one part
// between /, ?, # and line breaks, as user:password@host has. Those are the only separators,
// because user information can contain every other character java.net.URI accepts in a query,
// including , ; & = + and $, so user:pa;ss@host and a=1,user:pass@host are user information. A
// URL in a query value is sent to the URL's own host as written, so its password reaches that
// host whichever reader runs.
func userinfoLike(text string) bool {
	for rest := text; ; {
		_, after, found := strings.Cut(rest, "//")
		if !found {
			break
		}
		authority := after
		if end := strings.IndexAny(after, "/?#"); end >= 0 {
			authority = after[:end]
		}
		if strings.IndexByte(authority, '@') >= 0 {
			return true
		}
		rest = after
	}
	for rest := text; rest != ""; {
		part := rest
		if end := strings.IndexAny(rest, "/?#\n\r"); end >= 0 {
			part, rest = rest[:end], rest[end+1:]
		} else {
			rest = ""
		}
		if colon := strings.IndexByte(part, ':'); colon > 0 && strings.IndexByte(part[colon+1:], '@') >= 0 {
			return true
		}
	}
	return false
}

// gradleURLHash is PathAssembler.getHash at Gradle v9.9.4: the MD5 of the UTF-8 string, as an
// unsigned number in base 36 with no leading zeros. It is empty when MD5 is not available, as
// with GODEBUG=fips140=only, where Write fails and Sum panics.
func gradleURLHash(url string) string {
	digest := md5.New() //nolint:gosec // Gradle's own directory name, not a security use.
	if _, err := digest.Write([]byte(url)); err != nil {
		return ""
	}
	return new(big.Int).SetBytes(digest.Sum(nil)).Text(36)
}

// unixNameEndsInSlash reports whether Paths.get on macOS and Linux takes a file name that ends in
// a slash from the path of a URL written as file:///, given as written and decoded, at jdk-21-ga.
// UnixUriUtils.fromUri removes one / from the end of the path as written, decodes the rest and
// removes only the slashes that follow another, so a path that ends in two slashes once decoded,
// or in %2F, keeps one, and UnixPath.getFileName returns it with the name. Windows removes every
// slash at the end (WindowsPathParser). fromUri passes a file: URL not written as file:/// to
// java.io.File, which removes every slash at the end as well, so only this form differs.
func unixNameEndsInSlash(path, decoded string) bool {
	return strings.HasSuffix(decoded, "//") || strings.EqualFold(path[max(0, len(path)-3):], "%2F")
}

// windowsPathDiffers reports whether Paths.get on Windows refuses a decoded path, or takes another
// file name from it than on macOS and Linux, at jdk-21-ga (WindowsPathParser): a character below
// U+0020 or one of <>:"|?*, a segment that ends in a space, a backslash, which separates segments
// there, or a leading //, which starts a UNC path. WindowsUriSupport.fromUri removes the / before
// a file: URL's drive, as in /C:/, so /C://a is the absolute path C:\a there. A drive without a
// / after it, as in /C:name, is the drive-relative path C:name, whose file name on Windows is
// name, and a drive with nothing after its slashes, as in /C: or /C:/, is a root with no file
// name, so both differ.
func windowsPathDiffers(path string, file bool) bool {
	if strings.HasPrefix(path, "//") {
		return true
	}
	if file && len(path) > 2 && path[0] == '/' && isLetter(path[1]) && path[2] == ':' {
		path = path[3:]
		if !strings.HasPrefix(path, "/") || strings.TrimLeft(path, "/") == "" {
			return true
		}
	}
	for index := 0; index < len(path); index++ {
		if path[index] < 0x20 || strings.IndexByte(`<>:"|?*\`, path[index]) >= 0 {
			return true
		}
	}
	return strings.Contains(path+"/", " /")
}

// regNameChars are the characters of a registry-based authority (reg_name) in java.net.URI.
const regNameChars = unreserved + "$,;:@&=+"

// javaAuthority reads an authority as parseAuthority does at jdk-21-ga. It returns the host and
// port this table reports, the host and port safeUri writes back, and false when java.net.URI
// refuses the URL. An authority of registry-name characters that does not parse as a server is
// registry-based: getHost is null, and getPath still returns the path the wrappers read. [ and ]
// are not registry-name characters, so an authority with either parses as a server with an IPv6
// literal, or java.net.URI refuses it. getHost returns an IPv6 literal with its brackets and
// scope, and safeUri writes it back as written. It is not reported.
func javaAuthority(authority string) (host, written string, ok bool) {
	if strings.ContainsAny(authority, "[]") {
		written, ok = javaIPv6Server(authority)
		return "", written, ok
	}
	if !javaRegName(authority) {
		return "", "", false
	}
	hostPort := authority
	if _, afterUserinfo, hasUserinfo := strings.Cut(authority, "@"); hasUserinfo {
		hostPort = afterUserinfo
	}
	if host, ok := javaServerHost(hostPort); ok {
		return host, host, true
	}
	return "", "", true
}

// javaRegName reports whether every character of authority is one parseAuthority accepts in a
// registry name: regNameChars, a percent escape of two hexadecimal digits, or, as scanEscape
// allows, a character above U+0080 that is neither a space (Character.isSpaceChar) nor a
// control character (Character.isISOControl).
func javaRegName(authority string) bool {
	for index, char := range authority {
		switch {
		case char < utf8.RuneSelf:
			if char == '%' {
				if !onlyCharsOrEscapes(authority[index:min(index+3, len(authority))], "") {
					return false
				}
			} else if strings.IndexByte(regNameChars, byte(char)) < 0 {
				return false
			}
		case char <= 0x80 || unicode.IsControl(char) || unicode.In(char, unicode.Zs, unicode.Zl, unicode.Zp):
			return false
		}
	}
	return true
}

// javaIPv6Server returns [address]:port as safeUri writes it back when parseServer reads authority
// as user information, an IPv6 literal with an optional scope of letters, digits, _ and ., and a
// port, and false when it does not. User information is checked as javaRegName checks a registry
// name, which, without the @ the cut removes, is what parseServer accepts in user information.
func javaIPv6Server(authority string) (string, bool) {
	if userinfo, afterUserinfo, hasUserinfo := strings.Cut(authority, "@"); hasUserinfo {
		if !javaRegName(userinfo) {
			return "", false
		}
		authority = afterUserinfo
	}
	end := strings.IndexByte(authority, ']')
	if !strings.HasPrefix(authority, "[") || end < 0 {
		return "", false
	}
	address, scope, hasScope := strings.Cut(authority[1:end], "%")
	if !javaIPv6(address) || hasScope && (scope == "" || !onlyChars(scope, alphanumeric+"_.")) {
		return "", false
	}
	written := authority[:end+1]
	switch rest := authority[end+1:]; {
	case rest == "" || rest == ":":
	case rest[0] == ':':
		port, ok := javaPort(rest[1:])
		if !ok {
			return "", false
		}
		written += ":" + port
	default:
		return "", false
	}
	return written, true
}

// javaIPv6 reports whether text is an address parseIPv6Reference reads: groups of one to four
// hexadecimal digits separated by :, with at most one ::, optionally ending in an IPv4 address
// scanIPv4Address reads, making 16 bytes without :: and fewer with it.
func javaIPv6(text string) bool {
	head, tail, compressed := strings.Cut(text, "::")
	if compressed && strings.Contains(tail, "::") {
		return false
	}
	bytes := 0
	// part reads groups separated by single colons, and an IPv4 address only as the last.
	part := func(groups string, last bool) bool {
		if groups == "" {
			return true
		}
		fields := strings.Split(groups, ":")
		for index, field := range fields {
			if last && index == len(fields)-1 && strings.Contains(field, ".") {
				if !onlyChars(field, "0123456789.") || !javaIPv4(field) {
					return false
				}
				bytes += 4
				continue
			}
			if field == "" || len(field) > 4 || !onlyChars(field, "0123456789abcdefABCDEF") {
				return false
			}
			bytes += 2
		}
		return true
	}
	if !compressed {
		return part(head, true) && bytes == 16
	}
	return part(head, false) && part(tail, true) && bytes < 16
}

// javaPort returns a port as java.net.URI reads it with Integer.parseInt and safeUri writes it
// back, and false for one java.net.URI refuses.
func javaPort(port string) (string, bool) {
	number, err := strconv.ParseInt(port, 10, 32)
	if err != nil || !onlyChars(port, "0123456789") {
		return "", false
	}
	return strconv.FormatInt(number, 10), true
}

// javaServerHost returns host[:port] as safeUri writes them back when java.net.URI parses
// authority as a server-based authority at jdk-21-ga (parseServer): four dot-separated runs of
// digits that each read as at most 255, leading zeros included (scanIPv4Address), or a host name
// whose labels are letters, digits and inner hyphens and whose last label starts with a letter
// when there are several, with one trailing dot allowed (parseHostname). getHost returns either
// as written. java.net.URI reads the port with Integer.parseInt, so leading zeros are dropped, a
// port up to 2147483647 is read, and an empty port is no port, as safeUri writes them. A name of
// digits and dots that is not an IPv4 address is read as a host name, so one numeric label, such
// as 123, is a host.
func javaServerHost(authority string) (string, bool) {
	name, port, hasPort := strings.Cut(authority, ":")
	hostPort := name
	if hasPort && port != "" {
		written, ok := javaPort(port)
		if !ok {
			return "", false
		}
		hostPort = name + ":" + written
	}
	if name == "" || len(strings.TrimSuffix(name, ".")) > maxHostLen || redact.Secret(name) != name {
		return "", false
	}
	if onlyChars(name, "0123456789.") && javaIPv4(name) {
		return hostPort, true
	}
	labels := strings.Split(strings.TrimSuffix(name, "."), ".")
	for _, label := range labels {
		if label == "" || len(label) > 63 || !onlyChars(label, alphanumeric+"-") ||
			label[0] == '-' || label[len(label)-1] == '-' {
			return "", false
		}
	}
	if len(labels) > 1 && !isLetter(labels[len(labels)-1][0]) {
		return "", false
	}
	return hostPort, true
}

// javaIPv4 reports whether name, of digits and dots, is an IPv4 address scanIPv4Address reads:
// four runs of digits separated by dots, each at most 255 as Integer.parseInt reads it.
// parseServer reads any other name with parseHostname.
func javaIPv4(name string) bool {
	parts := strings.Split(name, ".")
	if len(parts) != 4 {
		return false
	}
	for _, part := range parts {
		number, err := strconv.ParseInt(part, 10, 32)
		if part == "" || err != nil || number > 255 {
			return false
		}
	}
	return true
}

// credentialLike reports whether any part of a URL looks like a credential: a known credential
// format or credential-named assignment, as pkg/redact finds them, or a name before any = whose
// text contains a credential word. The name of each = is the text after the previous ?, &, ;, /,
// #, = or line break, so a separator this table does not know, such as the , in ?a=1,token=x, is
// part of the name and its credential word is still found. A line break ends a name, so a comment
// above a line in a whole file is not read as part of its key. User information is checked by
// userinfoLike.
func credentialLike(raw string) bool {
	if redact.Secret(raw) != raw || redact.ContainsDistinctiveToken(raw) {
		return true
	}
	start := 0
	for index := 0; index < len(raw); index++ {
		switch raw[index] {
		case '=':
			name := strings.ToLower(raw[start:index])
			for _, word := range credentialWords {
				if strings.Contains(name, word) {
					return true
				}
			}
			start = index + 1
		case '?', '&', ';', '/', '#', '\n', '\r':
			start = index + 1
		}
	}
	return false
}

// onlyChars reports whether every byte of text is in allowed.
func onlyChars(text, allowed string) bool {
	for index := 0; index < len(text); index++ {
		if strings.IndexByte(allowed, text[index]) < 0 {
			return false
		}
	}
	return true
}

// onlyCharsOrEscapes reports whether text is bytes of allowed and percent escapes of two
// hexadecimal digits, as java.net.URI requires of an escape.
func onlyCharsOrEscapes(text, allowed string) bool {
	for index := 0; index < len(text); index++ {
		if text[index] == '%' {
			if index+2 >= len(text) || !isHex(text[index+1]) || !isHex(text[index+2]) {
				return false
			}
			index += 2
			continue
		}
		if strings.IndexByte(allowed, text[index]) < 0 {
			return false
		}
	}
	return true
}

// percentDecode decodes the escapes of a path segment onlyCharsOrEscapes accepted. A decoded byte
// outside ASCII is refused: URI.getPath decodes escapes as UTF-8, and no name this table reads
// has one. A decoded NUL is refused: Paths.get, in the Maven wrapper jar, and java.io.File, for
// Gradle's archive, lock and marker, refuse a path with one.
func percentDecode(segment string) (string, bool) {
	if !strings.Contains(segment, "%") {
		return segment, true
	}
	decoded := make([]byte, 0, len(segment))
	for index := 0; index < len(segment); index++ {
		if segment[index] != '%' {
			decoded = append(decoded, segment[index])
			continue
		}
		value := hexValue(segment[index+1])<<4 | hexValue(segment[index+2])
		if value == 0 || value >= 0x80 {
			return "", false
		}
		decoded = append(decoded, value)
		index += 2
	}
	return string(decoded), true
}

func isLetter(char byte) bool {
	return (char >= 'a' && char <= 'z') || (char >= 'A' && char <= 'Z')
}

func isHex(char byte) bool {
	return (char >= '0' && char <= '9') || (char >= 'a' && char <= 'f') || (char >= 'A' && char <= 'F')
}

func hexValue(char byte) byte {
	switch {
	case char >= '0' && char <= '9':
		return char - '0'
	case char >= 'a' && char <= 'f':
		return char - 'a' + 10
	default:
		return char - 'A' + 10
	}
}
