package build_wrappers

import (
	"crypto/md5" //nolint:gosec // Gradle names a distribution's directory by the MD5 of its URL.
	"math/big"
	"net/netip"
	"strconv"
	"strings"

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
	// credential is set when the URL has user information, a known credential format, or a
	// parameter whose name is a credential word, wherever it is.
	credential bool
	// gradleHash is the directory name the Gradle wrapper derives from the URL, or empty when
	// readURL cannot derive it exactly.
	gradleHash string
	// segment is the last segment of the path, percent-decoded as URI.getPath decodes it, or
	// empty when the path cannot be read exactly.
	segment string
	// parsed is set when the URL is in the form readURL reads exactly.
	parsed bool
}

// The characters of each part of a URL that readURL accepts. Each is a subset of the characters
// java.net.URI (RFC 2396 with its own additions) accepts in that part and that the constructor
// Download.safeUri calls never quotes, so a URL of these characters is the same string after
// URI parses it and safeUri rebuilds it without its user information. A percent sign followed
// by two hexadecimal digits is accepted in a path, query and user information, and makes the
// Gradle directory name underivable, because getPath decodes it and the constructor quotes the
// result differently. A fragment is not read either.
const (
	alphanumeric  = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
	unreserved    = alphanumeric + "-_.!~*'()"
	pathChars     = unreserved + ";:@&=+$,/"
	queryChars    = pathChars + "?"
	userinfoChars = unreserved + ";:&=+$,"
	schemeChars   = alphanumeric + "+-."
)

// maxURLLen bounds the distributionUrl this table reads. Longer values are counted as dropped.
const maxURLLen = 2048

// maxHostLen is the longest host name a DNS resolver accepts.
const maxHostLen = 253

// credentialWords are the parameter names, in any case, that make a URL's credential column 1.
var credentialWords = []string{"token", "secret", "password", "passwd", "pwd", "auth", "key",
	"sig", "credential", "session", "jwt", "bearer"}

// readURL reads a distributionUrl. Only what the fields of distributionURL name is kept.
func readURL(raw string) distributionURL {
	var result distributionURL
	result.credential = credentialLike(raw)
	if raw == "" || len(raw) > maxURLLen {
		return result
	}
	scheme, rest, found := strings.Cut(raw, ":")
	if !found || scheme == "" || !onlyChars(scheme, schemeChars) || !isLetter(scheme[0]) {
		// No scheme: the wrappers resolve the value as a path beside the properties file.
		return result
	}
	if !strings.HasPrefix(rest, "//") {
		return result
	}
	rest = rest[2:]
	authorityEnd := strings.IndexAny(rest, "/?#")
	if authorityEnd < 0 {
		authorityEnd = len(rest)
	}
	authority, rest := rest[:authorityEnd], rest[authorityEnd:]
	result.hierarchical = authority != ""
	if userinfo, hostPort, hasUserinfo := strings.Cut(authority, "@"); hasUserinfo {
		result.credential = true
		if !onlyCharsOrEscapes(userinfo, userinfoChars) {
			return result
		}
		authority = hostPort
	}
	host, ok := javaServerHost(authority)
	if !ok {
		return result
	}
	path, rest, hasQuery := strings.Cut(rest, "?")
	query, hasFragment := "", false
	if hasQuery {
		query, _, hasFragment = strings.Cut(rest, "#")
	} else {
		path, _, hasFragment = strings.Cut(path, "#")
	}
	if !onlyCharsOrEscapes(path, pathChars) || !onlyCharsOrEscapes(query, queryChars) {
		return result
	}
	segment, ok := percentDecode(path[strings.LastIndex(path, "/")+1:])
	if !ok {
		return result
	}
	result.host, result.segment, result.parsed = host, segment, true
	// safeUri keeps the scheme, host, port, path, query and fragment, and drops the user
	// information.
	if !hasFragment && !strings.Contains(path+query, "%") {
		rebuilt := scheme + "://" + host + path
		if hasQuery {
			rebuilt += "?" + query
		}
		result.gradleHash = gradleURLHash(rebuilt)
	}
	return result
}

// gradleURLHash is PathAssembler.getHash at Gradle v9.9.4: the MD5 of the UTF-8 string, as an
// unsigned number in base 36 with no leading zeros.
func gradleURLHash(url string) string {
	sum := md5.Sum([]byte(url)) //nolint:gosec // Gradle's own directory name, not a security use.
	return new(big.Int).SetBytes(sum[:]).Text(36)
}

// javaServerHost returns host[:port] when java.net.URI parses authority as a server-based
// authority with this host and port and safeUri writes them back unchanged: a dotted-decimal
// IPv4 address with no leading zeros, or a host name whose labels are letters, digits and inner
// hyphens and whose last label starts with a letter when there are several (parseHostname), with
// no trailing dot, and a port from 1 to 65535 with no leading zero. An IPv6 literal is not
// read.
func javaServerHost(authority string) (string, bool) {
	name, port, hasPort := strings.Cut(authority, ":")
	if hasPort {
		number, err := strconv.Atoi(port)
		if err != nil || port[0] == '0' || number < 1 || number > 65535 || !onlyChars(port, "0123456789") {
			return "", false
		}
	}
	if name == "" || len(name) > maxHostLen || redact.Secret(name) != name {
		return "", false
	}
	if address, err := netip.ParseAddr(name); err == nil {
		return authority, address.Is4() && address.String() == name
	}
	labels := strings.Split(name, ".")
	for _, label := range labels {
		if label == "" || len(label) > 63 || !onlyChars(label, alphanumeric+"-") ||
			label[0] == '-' || label[len(label)-1] == '-' {
			return "", false
		}
	}
	if len(labels) > 1 && !isLetter(labels[len(labels)-1][0]) {
		return "", false
	}
	if len(labels) == 1 && onlyChars(name, "0123456789") {
		return "", false
	}
	return authority, true
}

// credentialLike reports whether any part of a URL looks like a credential: a known credential
// format or credential-named assignment, as pkg/redact finds them, or a `name=` parameter in the
// path or query whose name contains a credential word. User information is checked by readURL.
func credentialLike(raw string) bool {
	if redact.Secret(raw) != raw || redact.ContainsDistinctiveToken(raw) {
		return true
	}
	lower := strings.ToLower(raw)
	for _, part := range strings.FieldsFunc(lower, func(char rune) bool {
		return char == '?' || char == '&' || char == ';' || char == '/' || char == '#'
	}) {
		name, _, assignment := strings.Cut(part, "=")
		if !assignment {
			continue
		}
		for _, word := range credentialWords {
			if strings.Contains(name, word) {
				return true
			}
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
// has one.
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
		if value >= 0x80 {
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
