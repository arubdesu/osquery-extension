package valuecheck

import (
	"net/netip"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

// MaxHostLen is the longest host name ValidHost reports, the longest DNS name. A port adds up to
// six bytes.
const MaxHostLen = 253

// hostRe is a DNS name in lowercase or an IPv4 address, with an optional port. An IPv6 literal is
// not a host ValidHost reports, and a host in another case is dropped rather than lowercased.
var hostRe = regexp.MustCompile(`^[a-z0-9]([a-z0-9.-]{0,251}[a-z0-9])?(:[0-9]{1,5})?$`)

// HostRules says how the tool that fetches from a host reads it. The zero value is the reading
// of git, ssh and curl, which resolve a host with getaddrinfo, with a label starting `xn--`
// refused.
type HostRules struct {
	// URL reads the host as the WHATWG URL parser does for an http or https location: a host
	// whose last label is a number, digits or `0x` and hexadecimal digits, is an IPv4 address,
	// so `127.1` and `0x7f.0.0.1` are 127.0.0.1. Without it the host is an address only when
	// every label is a number (inet_aton, which getaddrinfo and libcurl use), so `build.0xabc`
	// is a DNS name.
	URL bool
	// Punycode reports a label starting `xn--` as written. Without it such a label is refused, as
	// a URL parser checks it with its own IDNA implementation and can refuse it.
	Punycode bool
	// RefuseZeroLedPort refuses a port written with a leading zero, such as `:080`, which a tool
	// such as urllib3 reads as port 80, so the host as written is not the one it connects to.
	RefuseZeroLedPort bool
}

// ValidHost reports whether a fetch host can be reported as the tool uses it: hostRe's
// characters, at most MaxHostLen bytes before a port, no known credential format, each
// dot-separated label 1 to 63 characters with a letter or digit at both ends, as a DNS name has,
// no label starting `xn--` unless rules.Punycode is set, a port, when there is one, from 1 to
// 65535, with no leading zero when rules.RefuseZeroLedPort is set, and, for a host the rules
// read as an IPv4 address, the dotted-decimal form, four parts from 0 to 255 with no leading
// zero, which is the only form that names the address the tool connects to as written.
func ValidHost(host string, rules HostRules) bool {
	if len(host) > MaxHostLen+6 || !hostRe.MatchString(host) || !CredentialFree(host) {
		return false
	}
	name, port, hasPort := strings.Cut(host, ":")
	if number, err := strconv.Atoi(port); hasPort && (err != nil || number < 1 || number > 65535 ||
		rules.RefuseZeroLedPort && port[0] == '0') {
		return false
	}
	labels := strings.Split(name, ".")
	for _, label := range labels {
		if label == "" || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' ||
			!rules.Punycode && strings.HasPrefix(label, "xn--") {
			return false
		}
	}
	// Any label that is not a number makes the host a name, for getaddrinfo.
	named := slices.ContainsFunc(labels, func(label string) bool { return !numberLabel(label) })
	if (rules.URL && !numberLabel(labels[len(labels)-1])) || (!rules.URL && named) {
		return true
	}
	address, err := netip.ParseAddr(name)
	return err == nil && address.Is4() && address.String() == name
}

// numberLabel reports whether a host label is a number as inet_aton, curl's ipv4_normalize and
// the WHATWG URL parser read one: decimal digits, which includes octal with a leading 0, or `0x`
// and hexadecimal digits. hostRe has already refused uppercase letters.
func numberLabel(label string) bool {
	hexadecimal := strings.HasPrefix(label, "0x") && strings.Trim(label[2:], "0123456789abcdef") == ""
	return hexadecimal || strings.Trim(label, "0123456789") == ""
}

// Locate returns a host that passes ValidHost, and reports clean, or returns an empty host and
// false when it fails, an uppercase host or an IPv6 literal included. The caller still reports
// the location's kind, and counts the host as withheld.
func Locate(host string, clean bool, rules HostRules) (string, bool) {
	if !ValidHost(host, rules) {
		return "", false
	}
	return host, clean
}
