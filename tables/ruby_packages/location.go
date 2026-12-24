package ruby_packages

import (
	"regexp"
	"slices"
	"strconv"
	"strings"
)

// A GEM or GIT remote is read only in the forms gemRemoteModeled and gitRemoteModeled accept. A
// source with any other remote is listed with no host, and the remote is counted in
// UndecidedRemotes, as Gem::URI raises for some such remotes, reads some as another host and
// reads others as written, which is not checked. A source's remote is then reported as a kind and
// a host only,
// and the host only for a URL in a smaller allowlist that Bundler's URI parser and git read as
// written. A remote in the read forms outside the allowlist has its host withheld and is counted in
// Unchecked. User information, a query in a GIT remote or a known credential format in a remote is
// counted in DroppedValues, and the host is still reported when the URL is in the allowlist.

// gemLocation reads a GEM section's remotes. One http or https remote is remote with its host and
// a file remote local. Several remotes, which Bundler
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
		if user != "" || !credentialFree(remote.text) {
			dropped = true
		}
		_, remoteHost, plain := plainURL(withoutScopes(remote.text), false, gemSchemes)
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

// withoutScopes returns a GEM remote with the `@` that starts a path segment removed, as in
// `https://gem.coop/@team/`, so plainURL, whose path has no `@`, reads the rest. An `@` left
// elsewhere in the path, or one alone in its segment, is refused there, as the `//` it leaves is.
// RFC3986_Parser's user information and host have no `/`, so an `@` after the authority's `/` is
// in the path whatever follows it, and Bundler connects to the host before it. A remote whose host
// has a port or no dot is returned as it is, so `https://alice:1234/@gems.example/`, which may be
// a password with a `/` in it and which Gem::URI reads as the host alice and the port 1234, has
// its host withheld rather than part of the password reported.
func withoutScopes(remote string) string {
	scheme, rest, _ := strings.Cut(remote, "://")
	authority, path, hasPath := strings.Cut(rest, "/")
	host := authority[strings.LastIndexByte(authority, '@')+1:]
	if !hasPath || !strings.Contains(path, "@") || strings.Contains(host, ":") ||
		!strings.Contains(host, ".") {
		return remote
	}
	return scheme + "://" + authority + strings.ReplaceAll("/"+path, "/@", "/")
}

// normalizeSuffix is URINormalizer.normalize_suffix with its default trailing slash: a remote
// that does not end with a slash has one appended.
func normalizeSuffix(remote string) string {
	if strings.HasSuffix(remote, "/") {
		return remote
	}
	return remote + "/"
}

// gemRemoteModeled reports whether a GEM remote, as normalize_uri parses it after
// normalizeSuffix, is in the small set of forms this table reads without porting Gem::URI: a
// lowercase `http://` or `https://`, optional user information of modeledUserChars before one `@`,
// with each `%` before two hexadecimal digits, as RFC3986_Parser's USERINFO reads it, a host of
// modeledRegNameChars with each `%` before two hexadecimal digits, as HOST's reg-name reads it, or
// a plain IPv6 address in brackets that ipv6Literal accepts, an optional port of one or more
// digits, and a path of modeledPathChars from a `/`, with each `%` before two hexadecimal digits,
// which RFC3986_Parser reads as an escape in a path segment, then an optional `?` and a query with no
// `#` that queryRefused accepts, which may follow the authority with no path, or `file:///` and
// such a path with no query. Gem::URI parses each of them into an absolute URI, with a host for
// http and https, and raises for none of them. Any other remote is not decided, as Gem::URI
// raises for some of them by rules this table does not port.
func gemRemoteModeled(remote string) bool {
	shaped, query := gemRemoteShape(remote)
	return shaped && !queryRefused(query)
}

// gemRemoteRefused reports whether Gem::URI raises for a GEM remote, as normalize_uri parses it
// after normalizeSuffix, that is in the forms gemRemoteModeled reads but for a query that
// queryRefused refuses. Gem::URI::Generic#initialize calls query= for such a remote after every
// other setter accepted its part, so the raise is certain.
func gemRemoteRefused(remote string) bool {
	shaped, query := gemRemoteShape(remote)
	return shaped && queryRefused(query)
}

// gemRemoteShape reports whether a GEM remote is in the forms gemRemoteModeled reads, leaving
// out the check of its query, and returns the query, which is empty when there is none.
func gemRemoteShape(remote string) (shaped bool, query string) {
	scheme, rest, found := strings.Cut(remote, "://")
	if !found {
		return false, ""
	}
	// RFC3986_URI's query is every character up to a `#`, and Gem::URI has already refused a
	// remote with a byte that is not ASCII. No character of user information, host, port or path
	// is a `?`, so the first one starts the query.
	rest, query, hasQuery := strings.Cut(rest, "?")
	if strings.Contains(query, "#") {
		return false, ""
	}
	authority, path, hasPath := strings.Cut(rest, "/")
	if (!hasPath && !hasQuery) || strings.Trim(path, modeledPathChars) != "" || !plainEscapes(path) {
		return false, ""
	}
	switch scheme {
	case "file":
		return authority == "" && !hasQuery, query
	case "http", "https":
	default:
		return false, ""
	}
	if userinfo, after, hasUser := strings.Cut(authority, "@"); hasUser {
		if strings.Trim(userinfo, modeledUserChars) != "" || !plainEscapes(userinfo) {
			return false, ""
		}
		authority = after
	}
	host, port, hasPort := strings.Cut(authority, ":")
	if strings.HasPrefix(authority, "[") {
		end := strings.IndexByte(authority, ']')
		if end < 0 || !ipv6Literal(authority[:end+1]) {
			return false, ""
		}
		after := authority[end+1:]
		port, hasPort = strings.CutPrefix(after, ":")
		return (after == "" || hasPort) &&
			(!hasPort || (port != "" && strings.Trim(port, "0123456789") == "")), query
	}
	return host != "" && strings.Trim(host, modeledRegNameChars) == "" && plainEscapes(host) &&
		(!hasPort || (port != "" && strings.Trim(port, "0123456789") == "")), query
}

// queryDeleted deletes the bytes Gem::URI::Generic#query= does. It is one for the package, as a
// replacer allocates its tables again for each one made, and a lockfile has many remotes.
var queryDeleted = strings.NewReplacer("\t", "", "\r", "", "\n", "")

// queryRefused reports whether Gem::URI::Generic#query= at RubyGems 4.1.2 raises
// InvalidURIError for a query: it deletes each tab, carriage return and line feed, then raises
// when `/(%\H\H)/n` matches, a `%` followed by two bytes that are not hexadecimal digits. A `%`
// with one hexadecimal digit after it, as in `%2Z`, or with fewer than two bytes after it, is
// accepted.
func queryRefused(query string) bool {
	query = queryDeleted.Replace(query)
	for index := 0; index+2 < len(query); index++ {
		if query[index] == '%' && !isHexDigit(query[index+1]) && !isHexDigit(query[index+2]) {
			return true
		}
	}
	return false
}

// isHexDigit reports whether a byte is an ASCII hexadecimal digit, as Ruby's `\h` matches one.
func isHexDigit(char byte) bool {
	return (char >= '0' && char <= '9') || (char >= 'a' && char <= 'f') || (char >= 'A' && char <= 'F')
}

// maxIPv6Literal is the length of the longest bracketed IPv6 address, as
// `[ffff:ffff:ffff:ffff:ffff:ffff:255.255.255.255]`.
const maxIPv6Literal = 47

// ipv6LiteralRe is `[`, an IPv6address as Gem::URI::RFC3986_Parser::HOST at RubyGems 4.1.2
// matches one, and `]`. HOST's `\h{1,4}?::` before four groups is a reluctant quantifier in Ruby,
// which needs at least one digit, so `[::1:2:3:4:5:6]` is not matched, as Gem::URI does not.
var ipv6LiteralRe = func() *regexp.Regexp {
	h16 := `[0-9A-Fa-f]{1,4}`
	octet := `(?:[1-9][0-9]|1[0-9]{2}|2[0-4][0-9]|25[0-5]|[0-9])`
	ls32 := `(?:` + h16 + `:` + h16 + `|` + octet + `\.` + octet + `\.` + octet + `\.` + octet + `)`
	forms := []string{
		`(?:` + h16 + `:){6}` + ls32,
		`::(?:` + h16 + `:){5}` + ls32,
		h16 + `::(?:` + h16 + `:){4}` + ls32,
		`(?:(?:` + h16 + `:)?` + h16 + `)?::(?:` + h16 + `:){3}` + ls32,
		`(?:(?:` + h16 + `:){0,2}` + h16 + `)?::(?:` + h16 + `:){2}` + ls32,
		`(?:(?:` + h16 + `:){0,3}` + h16 + `)?::` + h16 + `:` + ls32,
		`(?:(?:` + h16 + `:){0,4}` + h16 + `)?::` + ls32,
		`(?:(?:` + h16 + `:){0,5}` + h16 + `)?::` + h16,
		`(?:(?:` + h16 + `:){0,6}` + h16 + `)?::`,
	}
	return regexp.MustCompile(`^\[(?:` + strings.Join(forms, "|") + `)\]$`)
}()

// ipv6Literal reports whether a bracketed host is a plain IPv6 address Gem::URI reads, with no
// zone and not IPvFuture.
func ipv6Literal(host string) bool {
	return len(host) <= maxIPv6Literal && ipv6LiteralRe.MatchString(host)
}

// gitRemoteModeled reports whether a GIT remote is in the forms this table reads, where
// URICredentialsFilter.credential_filtered_uri either finds the file, or Gem::URI parses the remote
// into a Generic, HTTP, HTTPS or File URI or raises the InvalidURIError it rescues, so it never
// raises: a path with no colon or with a `/` before its first colon, which Gem::URI reads as a
// relative reference with no scheme or refuses with InvalidURIError, git's scp-like form with an
// `@` before the first colon, a single letter and a colon, which is a Windows drive, git's
// scp-like `host:path` with no user, whose host of ASCII letters, digits, `-` and `.` Gem::URI
// either reads as a scheme with no class of its own, which makes a Generic URI, or refuses as a
// scheme with the InvalidURIError the filter rescues, or an http, https, ssh, git or file scheme
// in any case and `://`, as Gem::URI.for finds a scheme's class whatever its case, so `HTTPS://`
// makes the same HTTPS URI as `https://`. A host that names another scheme Gem::URI has a class
// for, in any case, is not read, as some of those classes raise other errors, such as MailTo's
// InvalidComponentError for `mailto:`, which the filter does not rescue. Any other remote is not
// decided.
func gitRemoteModeled(remote string) bool {
	colon := strings.IndexByte(remote, ':')
	if localPath(remote) || strings.Contains(remote[:colon], "@") ||
		(colon == 1 && isLetter(remote[0])) {
		return true
	}
	if host := remote[:colon]; host != "" && strings.Trim(host, modeledHostChars) == "" &&
		!uriSchemes[strings.ToUpper(host)] {
		return true
	}
	scheme, _, found := strings.Cut(remote, "://")
	return found && gitSchemes[strings.ToLower(scheme)]
}

// uriSchemes are the schemes Gem::URI 4.1.2 has a class for (Gem::URI.scheme_list), in uppercase,
// as Gem::URI.for looks a scheme up whatever its case. Neither Bundler nor RubyGems registers
// another.
var uriSchemes = map[string]bool{"FILE": true, "FTP": true, "HTTP": true, "HTTPS": true,
	"LDAP": true, "LDAPS": true, "MAILTO": true, "WS": true, "WSS": true}

// asciiOnly reports whether a text has only ASCII bytes, which RFC3986_Parser#split raises
// InvalidURIError for otherwise, before it reads any part of the URI.
func asciiOnly(text string) bool {
	for index := range len(text) {
		if text[index] >= 0x80 {
			return false
		}
	}
	return true
}

// localPath reports whether git reads a remote as a local path rather than an scp-like address:
// one with no colon, or with a `/` before its first colon (url_is_local_not_ssh in git's path.c).
func localPath(remote string) bool {
	colon := strings.IndexByte(remote, ':')
	slash := strings.IndexByte(remote, '/')
	return colon < 0 || (slash >= 0 && slash < colon)
}

// modeledPathChars are the characters of a path in the forms gemRemoteModeled reads, the
// characters of RFC3986_Parser's SEG and `%`, modeledUserChars those of user information there,
// USERINFO's and `%`, modeledRegNameChars those of a host there, HOST's reg-name and `%`, and
// modeledHostChars a host's in git's scp-like form with no user that gitRemoteModeled reads.
const (
	modeledPathChars = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-._~!$&'()*+,;=:@/%"
	modeledUserChars = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-._~!$&'()*+,;=:%"
	modeledHostChars = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-."
	// modeledRegNameChars has no `:`, so the first one after a host starts its port.
	modeledRegNameChars = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-._~!$&'()*+,;=%"
)

// gitLocation reads a GIT section's remote: an http, https, ssh or git URL, or the scp-like
// `user@host:path` git reads as ssh, in the allowlist, has its host, and the scp-like `host:path`
// with no user is unchecked, and a local repository, a path with no colon or with a `/` before its
// first colon, or a `file:///` URL in the allowlist, has none. A file URL with an authority or outside the allowlist is unchecked, with
// its user information checked as for any URL. A remote is read as a URL only when its first colon
// starts `://` and no `@` comes before it, so the user of a remote with an `@` before its first
// colon, as in `alice@host:http://repo.git` or `alice@host://repo.git`, is checked as the scp-like
// form's, whatever `://` follows. A user other than git, a password, a query or a known
// credential format is counted as dropped.
func gitLocation(remote string) (host string, dropped, unchecked bool) {
	dropped = !credentialFree(remote) || strings.Contains(remote, "?")
	if localPath(remote) {
		return "", dropped, false
	}
	colon := strings.IndexByte(remote, ':')
	if strings.HasPrefix(remote[colon:], "://") && !strings.Contains(remote[:colon], "@") {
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
