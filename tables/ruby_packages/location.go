package ruby_packages

import (
	"net/netip"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

// A source's remote is reported as a kind and a host only, and only for a URL in a small
// allowlist that Bundler's URI parser and git read as written. Any other remote has its host
// withheld and is counted in Unchecked, because those readers rewrite or refuse URLs by rules this
// table does not port. User information, a query or a known credential format in a remote is
// counted in DroppedValues, and the host is still reported when the URL is in the allowlist.

// gemLocation reads a GEM section's remotes. One http or https remote is remote with its host, a
// file remote local, and a remote in another scheme has no kind. Several remotes, which Bundler
// before 2.2 wrote for every global gem server, have the kind they share and no host, because the
// file does not say which server a gem came from.
func gemLocation(remotes []remoteValue) (kind, host string, dropped, unchecked bool) {
	if len(remotes) == 0 {
		return "", "", false, false
	}
	// Bundler adds each remote once, after normalize_uri appends a slash to one that does not
	// end with one (Source::Rubygems#add_remote and URINormalizer.normalize_suffix), so a remote
	// repeated with or without the slash is one server.
	var distinct []remoteValue
	for _, remote := range remotes {
		remote.text = normalizeSuffix(remote.text)
		if !slices.Contains(distinct, remote) {
			distinct = append(distinct, remote)
		}
	}
	remotes = distinct
	kinds := map[string]bool{}
	for _, remote := range remotes {
		scheme, _, _ := cutScheme(remote.text)
		remoteKind := ""
		switch strings.ToLower(scheme) {
		case "http", "https":
			remoteKind = kindRemote
		case "file":
			remoteKind = kindLocal
		}
		kinds[remoteKind] = true
		user, _ := urlUserinfo(remote.text)
		if user != "" || !credentialFree(remote.text) || strings.Contains(remote.text, "?") {
			dropped = true
		}
		_, remoteHost, plain := plainURL(remote.text, false, gemSchemes)
		if !plain {
			unchecked = true
		}
		if len(remotes) == 1 && plain && remoteKind == kindRemote {
			host = remoteHost
		}
	}
	if len(kinds) == 1 {
		for only := range kinds {
			kind = only
		}
	}
	return kind, host, dropped, unchecked
}

// normalizeSuffix is URINormalizer.normalize_suffix with its default trailing slash: a remote
// that does not end with a slash has one appended.
func normalizeSuffix(remote string) string {
	if strings.HasSuffix(remote, "/") {
		return remote
	}
	return remote + "/"
}

// uriRefused reports a GEM remote Gem::URI's RFC 3986 parser raises InvalidURIError for, by
// characters alone: one that is not ASCII, or before the first `?` or `#` a character no part of
// a URI before its query has, or after the first `#` one a fragment does not have, or a `%` not
// before two hexadecimal digits in either (RFC3986_Parser#split at v4.1.2). A query takes any
// character but `#`. It is checked on the remote normalize_uri parses, normalizeSuffix's.
func uriRefused(remote string) bool {
	for index := range len(remote) {
		if remote[index] >= 0x80 {
			return true
		}
	}
	head, fragment, hasFragment := remote, "", false
	if end := strings.IndexAny(remote, "?#"); end >= 0 {
		head = remote[:end]
		_, fragment, hasFragment = strings.Cut(remote[end:], "#")
	}
	return strings.Trim(head, uriHeadChars) != "" || !plainEscapes(head) ||
		(hasFragment && (strings.Trim(fragment, uriFragmentChars) != "" || !plainEscapes(fragment)))
}

// authorityRefused reports, for a GEM remote with `//` after its scheme, the authority and path
// RFC3986_Parser#split refuses at v4.1.2, which uriRefused's characters alone allow: more than one
// `@`, `[` or `]` in the user information, the path, or a host that is not in brackets, a port
// that is not digits, or a host in brackets with no `]` or with anything but a port after it. A
// host in brackets is checked against the IP-literal rule: an IPv6 address that net/netip reads,
// with no zone, which the rule has no form for, or an IPvFuture address, is read. Any other is
// undecided, as this table does not port the rule's IPv6 grammar, so the file is not read. It is
// checked on the remote normalize_uri parses, normalizeSuffix's.
func authorityRefused(remote string) (refused, undecided bool) {
	_, rest, found := cutScheme(remote)
	if !found || !strings.HasPrefix(rest, "//") {
		return false, false
	}
	rest = rest[2:]
	authority, after := rest, ""
	if end := strings.IndexAny(rest, "/?#"); end >= 0 {
		authority, after = rest[:end], rest[end:]
	}
	// path-abempty's segments have no brackets, and a query takes any character but `#`.
	path := after
	if end := strings.IndexAny(after, "?#"); end >= 0 {
		path = after[:end]
	}
	if strings.ContainsAny(path, "[]") || strings.Count(authority, "@") > 1 {
		return true, false
	}
	hostPort := authority
	if userinfo, after, hasUser := strings.Cut(authority, "@"); hasUser {
		if strings.ContainsAny(userinfo, "[]") {
			return true, false
		}
		hostPort = after
	}
	var port string
	if strings.HasPrefix(hostPort, "[") {
		end := strings.IndexByte(hostPort, ']')
		if end < 0 {
			return true, false
		}
		literal, tail := hostPort[1:end], hostPort[end+1:]
		if tail != "" && tail[0] != ':' {
			return true, false
		}
		port = strings.TrimPrefix(tail, ":")
		if strings.Trim(port, "0123456789") != "" {
			return true, false
		}
		if address, err := netip.ParseAddr(literal); err == nil && address.Is6() &&
			!strings.Contains(literal, "%") {
			return false, false
		}
		return false, !ipvFutureRe.MatchString(literal)
	}
	host, port, _ := strings.Cut(hostPort, ":")
	return strings.ContainsAny(host, "[]") || strings.Trim(port, "0123456789") != "", false
}

// ipvFutureRe is RFC3986_Parser's IPvFuture: a lowercase v, hexadecimal digits, a dot and one or
// more of its characters.
var ipvFutureRe = regexp.MustCompile(`^v[0-9A-Fa-f]+\.[!$&-.0-9:;=A-Z_a-z~]+$`)

// uriHeadChars are the characters a URI's scheme, authority and path can have in Gem::URI's
// RFC3986_URI, `[` and `]` of an IP literal among them, and uriFragmentChars a fragment's.
const (
	uriHeadChars     = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-._~!$&'()*+,;=:@/%[]"
	uriFragmentChars = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-._~!$&'()*+,;=:@/?%"
)

// gitLocation reads a GIT section's remote: an http, https, ssh or git URL, or the scp-like
// `user@host:path` git reads as ssh, in the allowlist, has its host, and the scp-like `host:path`
// with no user is unchecked, and a local repository, a
// path with no colon or a `file:///` URL in the allowlist, has none. A file URL with an authority
// or outside the allowlist is unchecked, with its user information checked as for any URL. A user other than git, a password, a query or a
// known credential format is counted as dropped.
func gitLocation(remote string) (host string, dropped, unchecked bool) {
	dropped = !credentialFree(remote) || strings.Contains(remote, "?")
	if !strings.Contains(remote, ":") {
		return "", dropped, false
	}
	if strings.Contains(remote, "://") {
		user, hasPassword := urlUserinfo(remote)
		dropped = dropped || hasPassword || (user != "" && user != "git")
		_, host, plain := plainURL(remote, false, gitSchemes)
		return host, dropped, !plain
	}
	user, host, plain := scpLocation(remote)
	dropped = dropped || (user != "" && user != "git")
	return host, dropped, !plain
}

// urlUserinfo returns the user of a `scheme://` URL's authority and whether it has a password.
func urlUserinfo(location string) (user string, hasPassword bool) {
	_, rest, found := strings.Cut(location, "://")
	if !found {
		return "", false
	}
	authority := rest
	if end := strings.IndexAny(rest, "/?#"); end >= 0 {
		authority = rest[:end]
	}
	at := strings.LastIndexByte(authority, '@')
	if at < 0 {
		return "", false
	}
	user, _, hasPassword = strings.Cut(authority[:at], ":")
	if user == "" {
		// User information with no user, such as `:token@`, still hides a credential.
		user = ":"
	}
	return user, hasPassword
}

// The schemes each section's allowlist admits.
var (
	gemSchemes = map[string]bool{"http": true, "https": true, "file": true}
	gitSchemes = map[string]bool{"http": true, "https": true, "ssh": true, "git": true, "file": true}
)

// plainURL reads a URL in the allowlist and returns its scheme and its host with the port, when it
// has one. It is a lowercase scheme from schemes and `://`, optional user information before an
// `@`, except for git, a user and, except for ssh, a password, of plainUserChars and not empty, a host of
// lowercase ASCII letters, digits, `-` and `.` whose last label starts with a letter and that
// validHost accepts, so no `%`, IDNA label or IP address, a port with no leading zero that is not
// the scheme's default, and a path of plainPathChars from a `/`, with no `//` and no dot segment,
// or `file:///` and such a path, with no host. When extras is true a query and a fragment of
// plainExtraChars may follow.
func plainURL(location string, extras bool, schemes map[string]bool) (scheme, host string, ok bool) {
	scheme, rest, found := strings.Cut(location, "://")
	if !found || !schemes[scheme] {
		return "", "", false
	}
	authority, path, hasPath := strings.Cut(rest, "/")
	if !hasPath {
		return "", "", false
	}
	path = "/" + path
	path, fragment, hasFragment := strings.Cut(path, "#")
	path, query, hasQuery := strings.Cut(path, "?")
	if (hasQuery || hasFragment) && !extras {
		return "", "", false
	}
	if strings.Trim(path, plainPathChars) != "" || strings.Trim(query, plainExtraChars) != "" ||
		strings.Trim(fragment, plainExtraChars) != "" || !plainPath(path) ||
		!plainEscapes(query) || !plainEscapes(fragment) {
		return "", "", false
	}
	if scheme == "file" {
		return scheme, "", authority == ""
	}
	if userinfo, after, hasUser := strings.Cut(authority, "@"); hasUser {
		user, password, hasPassword := strings.Cut(userinfo, ":")
		// git's native transport passes the whole authority to the resolver, user information
		// included (get_host_and_port in connect.c), so it is not the host's name.
		if scheme == "git" || user == "" || strings.Trim(user, plainUserChars) != "" || (hasPassword &&
			(password == "" || scheme == "ssh" || strings.Trim(password, plainUserChars) != "")) {
			return "", "", false
		}
		authority = after
	}
	if !plainHost(authority, scheme) {
		return "", "", false
	}
	return scheme, authority, true
}

// plainHost reports whether a host, with an optional port, is in the allowlist.
func plainHost(authority, scheme string) bool {
	// validHost refuses a longer one, and checking first bounds the split below by the host cap
	// rather than by the file.
	if len(authority) > maxHostLen+6 {
		return false
	}
	name, port, hasPort := strings.Cut(authority, ":")
	if hasPort {
		number, err := strconv.Atoi(port)
		if err != nil || port == "" || port[0] == '0' || strings.Trim(port, "0123456789") != "" ||
			(scheme == "http" && number == 80) || (scheme == "https" && number == 443) ||
			(scheme == "ssh" && number == 22) || (scheme == "git" && number == 9418) {
			return false
		}
	}
	labels := strings.Split(name, ".")
	last := labels[len(labels)-1]
	return strings.Trim(name, "abcdefghijklmnopqrstuvwxyz0123456789-.") == "" && last != "" &&
		last[0] >= 'a' && last[0] <= 'z' && validHost(authority)
}

// scpLocation reads git's scp-like form, `user@host:path`, in the allowlist: a user of
// plainUserChars, a host plainHost accepts with no port, and a path of plainPathChars, relative
// to the remote user's home or absolute, with no `//` and no dot segment. git clone reads a remote
// that names a local repository as that repository before it reads a colon as ssh's
// (builtin/clone.c, get_repo_path), so `host:path` with no user, a relative path a project can
// hold, as well as a host, has its host withheld.
func scpLocation(remote string) (user, host string, ok bool) {
	address, path, _ := strings.Cut(remote, ":")
	// A single letter before the colon is a drive letter to git on Windows, where `c:/src/rack`
	// is a local path, so its host is withheld.
	if len(address) == 1 && isLetter(address[0]) {
		return "", "", false
	}
	at := strings.LastIndexByte(address, '@')
	if at < 0 {
		return "", "", false
	}
	user, address = address[:at], address[at+1:]
	if user == "" || strings.Trim(user, plainUserChars) != "" {
		return ":", "", false
	}
	rooted := path
	if !strings.HasPrefix(path, "/") {
		rooted = "/" + path
	}
	if path == "" || strings.Trim(path, plainPathChars) != "" || !plainPath(rooted) ||
		!plainHost(address, "ssh") || strings.Contains(address, ":") {
		return user, "", false
	}
	return user, address, true
}

// plainUserChars are the characters of a user or a password in the allowlist.
const plainUserChars = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_.~-"

// plainPathChars are the characters of a path in the allowlist.
const plainPathChars = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_%~.-+/$"

// plainExtraChars are the characters of a query or a fragment in the allowlist.
const plainExtraChars = plainPathChars + "=&"

// plainPath reports whether a path of plainPathChars has no `//`, no dot segment in any spelling
// a URL parser decodes, and a `%` only before two hexadecimal digits.
func plainPath(path string) bool {
	if strings.Contains(path, "//") {
		return false
	}
	for segment := range strings.SplitSeq(path, "/") {
		switch strings.ToLower(segment) {
		case ".", "..", "%2e", ".%2e", "%2e.", "%2e%2e":
			return false
		}
	}
	return plainEscapes(path)
}

// plainEscapes reports whether each `%` of a text is before two hexadecimal digits.
func plainEscapes(text string) bool {
	for index := strings.IndexByte(text, '%'); index >= 0; index = strings.IndexByte(text, '%') {
		if len(text) < index+3 ||
			strings.Trim(text[index+1:index+3], "0123456789abcdefABCDEF") != "" {
			return false
		}
		text = text[index+3:]
	}
	return true
}

// isLetter reports whether a byte is an ASCII letter.
func isLetter(char byte) bool { return (char >= 'a' && char <= 'z') || (char >= 'A' && char <= 'Z') }
