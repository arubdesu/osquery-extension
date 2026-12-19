package precommit_hooks

import (
	"net/url"
	"regexp"
	"runtime"
	"strconv"
	"strings"

	"github.com/macadmins/osquery-extension/pkg/redact"
)

// The kinds of hook repository location, a closed set. pre-commit clones any location git
// accepts (git.init_repo and Store.clone in pre-commit 4.7.0), and `local` and `meta` name hooks
// that need no clone.
const (
	kindRemote = "remote" // http or https
	kindGit    = "git"    // ssh, git, or an scp-like user@host:path address
	kindFile   = "file"   // a file: URL or a path on this computer
	kindLocal  = "local"  // repo: local, hooks defined in the configuration
	kindMeta   = "meta"   // repo: meta, pre-commit's own checks
)

var (
	// A DNS name in lowercase or an IPv4 address, with an optional port. An IPv6 literal is not a
	// host this table reports, and a host in another case is dropped rather than lowercased.
	hostRe = regexp.MustCompile(`^[a-z0-9]([a-z0-9.-]{0,251}[a-z0-9])?(:[0-9]{1,5})?$`)
	// A URL scheme as git's is_url reads one: a letter or digit, then letters, digits, `+`, `.`
	// and `-` (is_urlschemechar in url.c).
	schemeRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9+.-]*$`)
	// A user before a host's `@`: letters, digits, `.`, `_` and `-`, not starting with `-`, which
	// git refuses as an ssh option (looks_like_command_line_option in connect.c).
	userRe = regexp.MustCompile(`^[A-Za-z0-9._][A-Za-z0-9._-]*$`)
	// A password in an http or https URL, in the characters RFC 3986 leaves unreserved.
	passwordRe = regexp.MustCompile(`^[A-Za-z0-9._~-]*$`)
	// A port as written, with no sign, blank or leading zero.
	portRe = regexp.MustCompile(`^[1-9][0-9]{0,4}$`)
)

// windowsDrivePath reports whether git for Windows reads a location as a path because it starts
// with a drive and a colon: url_is_local_not_ssh in connect.c takes one with a colon and no `/`
// before it as a path only when has_dos_drive_prefix and is_valid_path accept it, and as an
// scp-like address otherwise. A `\` is not a separator there, so `\\server\share:x` is an scp-like
// address and `\\server\share\hooks`, with no colon, a path. win32_has_dos_drive_prefix
// (compat/win32/path-utils.c) takes any ASCII character, or any one UTF-8 character, followed
// by a colon, though repoLocation reports only a letter as a drive, and is_valid_win32_path
// (compat/mingw.c) refuses the rest of the path when a component is a reserved device name, ends
// in a space or a period other than `.` and `..`, or contains `:`, `<`, `>`, `"`, `|`, `?`, `*`
// or a control character.
func windowsDrivePath(raw string) bool {
	drive := 0
	switch {
	case raw == "":
		return false
	case raw[0] < 0x80:
		drive = 1
	default:
		for drive = 1; drive < 4 && drive < len(raw) && raw[drive] >= 0x80; drive++ {
		}
	}
	if drive >= len(raw) || raw[drive] != ':' {
		return false
	}
	for _, component := range strings.FieldsFunc(raw[drive+1:], func(char rune) bool {
		return char == '/' || char == '\\'
	}) {
		if !validWin32Component(component) {
			return false
		}
	}
	return true
}

// asciiLetter reports whether char is an ASCII letter.
func asciiLetter(char byte) bool {
	return char >= 'A' && char <= 'Z' || char >= 'a' && char <= 'z'
}

// validWin32Component reports whether is_valid_win32_path accepts one path component.
func validWin32Component(component string) bool {
	for index := 0; index < len(component); index++ {
		if char := component[index]; char < 0x20 || strings.IndexByte(`:<>"|?*`, char) >= 0 {
			return false
		}
	}
	if last := component[len(component)-1]; (last == ' ' || last == '.') &&
		strings.Trim(component, ".") != "" || len(component) > 2 && strings.Trim(component, ".") == "" {
		return false
	}
	// A reserved name, optionally followed by spaces, ends the component or comes before a `.`.
	name := strings.ToUpper(component)
	if end := strings.IndexByte(name, '.'); end >= 0 {
		name = name[:end]
	}
	name = strings.TrimRight(name, " ")
	switch {
	case name == "AUX", name == "CON", name == "NUL", name == "PRN", name == "CONIN$",
		name == "CONOUT$":
		return false
	case len(name) == 4 && name[3] >= '1' && name[3] <= '9' && name[:3] == "COM",
		len(name) == 4 && name[3] >= '0' && name[3] <= '9' && name[:3] == "LPT":
		return false
	}
	return true
}

// onWindows is whether the table runs on Windows, where git reads a location by Windows rules. A
// variable so tests can read a location as on either.
var onWindows = runtime.GOOS == "windows"

// credentialFree reports whether no value contains a known credential format. The grammars admit
// letters, digits and a few punctuation marks, which a token is made of, so the grammar alone does
// not keep a token out. The check uses only the formats ordinary names do not share
// (redact.ContainsDistinctiveToken). A value that matches is dropped and counted, never reported
// rewritten.
func credentialFree(values ...string) bool {
	for _, value := range values {
		if redact.ContainsDistinctiveToken(value) {
			return false
		}
	}
	return true
}

// validHookID reports whether a hook id can be reported. The length check runs first, so the
// grammar and credential checks never scan an oversized value.
func validHookID(id string) bool {
	return len(id) <= maxHookIDLen && hookIDRe.MatchString(id) && credentialFree(id)
}

// validRev reports whether a revision can be reported. A `..` or `//` is refused as git refuses
// it in a ref name.
func validRev(rev string) bool {
	return len(rev) <= maxRevLen && revRe.MatchString(rev) && !strings.Contains(rev, "..") &&
		!strings.Contains(rev, "//") && !strings.HasSuffix(rev, "/") && credentialFree(rev)
}

// validLanguageVersion reports whether a language version can be reported.
func validLanguageVersion(version string) bool {
	return len(version) <= maxLanguageVersionLen && languageVersionRe.MatchString(version) &&
		credentialFree(version)
}

// validHost reports whether a repository host can be reported: hostRe's characters, each
// dot-separated label 1 to 63 characters with a letter or digit at both ends, as a DNS name has,
// and a port, when there is one, from 1 to 65535. A host whose labels are all numbers is reported
// only as a dotted-decimal IPv4 address (canonicalIPv4).
func validHost(host string) bool {
	if len(host) > maxHostLen+6 || !hostRe.MatchString(host) || !credentialFree(host) {
		return false
	}
	name, port, hasPort := strings.Cut(host, ":")
	if number, err := strconv.Atoi(port); hasPort && (err != nil || number < 1 || number > 65535) {
		return false
	}
	numeric := true
	for rest := name; ; {
		var label string
		label, rest, _ = strings.Cut(rest, ".")
		if label == "" || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		numeric = numeric && numberLabel(label)
		if rest == "" {
			return !numeric || canonicalIPv4(name)
		}
	}
}

// numberLabel reports whether a host label is a number as inet_aton and curl's ipv4_normalize
// read one: decimal digits, octal with a leading 0, or hexadecimal after 0x.
func numberLabel(label string) bool {
	digits := strings.TrimPrefix(label, "0x")
	if digits == "" {
		return label == "0x"
	}
	for index := range len(digits) {
		char := digits[index]
		if !(char >= '0' && char <= '9' || len(digits) != len(label) && char >= 'a' && char <= 'f') {
			return false
		}
	}
	return true
}

// canonicalIPv4 reports whether an address is four decimal parts from 0 to 255 with no leading
// zero. git hands a host to curl or ssh as written, and both read one with fewer parts, an octal
// or hexadecimal part or a single number as an IPv4 address too, so 127.1 is 127.0.0.1 and
// 10.0.0.010 is 10.0.0.8. Only the dotted-decimal text names the address it connects to.
func canonicalIPv4(address string) bool {
	parts := strings.Split(address, ".")
	if len(parts) != 4 {
		return false
	}
	for _, part := range parts {
		number, err := strconv.Atoi(part)
		if err != nil || number > 255 || strconv.Itoa(number) != part {
			return false
		}
	}
	return true
}

// location is what a repository location says: how pre-commit fetches it and the host it is
// fetched from.
type location struct {
	Kind, Host string
}

// repoLocation reads a configuration's or a clone's repository location as a kind and a host.
// Nothing else of it is reported: its path names a repository, and its user information, query or
// fragment can contain a credential. clean is false when the location has something that could be
// a credential, which is withheld either way: a password, a user name other than git, a query, or
// a known credential format, or when the location is too long to read or has a host or scheme
// this table does not report. The host is still returned when it is valid, because it never
// contains the secret.
func repoLocation(raw string) (location, bool) {
	switch raw {
	case repoLocal:
		return location{Kind: kindLocal}, true
	case repoMeta:
		return location{Kind: kindMeta}, true
	}
	// An empty location, which pre-commit accepts as a string, names no kind git fetches, and
	// neither does one with a NUL, which Python refuses in the git command pre-commit runs.
	if raw == "" || len(raw) > maxRepoLen || strings.IndexByte(raw, 0) >= 0 {
		return location{}, false
	}
	clean := credentialFree(raw)
	scheme, rest, hasColon := strings.Cut(raw, ":")
	// git hands a location that starts with a scheme, or with nothing, and `::` to the remote
	// helper of that name, and the text after the `::` to the helper (transport_get in
	// transport.c). git-remote-http and git-remote-https fetch that text as an http or https URL,
	// so another `::` in it is not read, and any other helper names a location this table does
	// not report.
	if inner, isHelper := strings.CutPrefix(rest, ":"); isHelper &&
		(scheme == "" || schemeRe.MatchString(scheme)) {
		_, innerRest, _ := strings.Cut(inner, ":")
		if (scheme != "http" && scheme != "https") || !strings.HasPrefix(innerRest, "//") {
			return location{}, false
		}
		if found, innerClean := repoLocation(inner); found.Kind == kindRemote {
			return found, innerClean
		}
		return location{}, false
	}
	isURL := schemeRe.MatchString(scheme) && strings.HasPrefix(rest, "//")
	// git connects to a location it does not read as a URL by reading the text before its first
	// `://` as a protocol, which it refuses (parse_connect_url and get_protocol in connect.c), so
	// such a path names nothing git fetches, unless it is a bundle file, which this table cannot
	// tell apart.
	if !isURL && strings.Contains(raw, "://") {
		return location{}, false
	}
	if strings.HasPrefix(raw, "/") {
		return location{Kind: kindFile}, clean
	}
	// git reads a URL only when the text before the first colon is a scheme and `//` follows
	// the colon (is_url in url.c).
	// git checks for a URL and a helper before it reads a location as a path or an scp-like
	// address (transport_get in transport.c, parse_connect_url in connect.c), so on Windows
	// `c://host/repo` names the helper git-remote-c rather than a drive.
	if !isURL {
		// git reads a location as a path when a `/` comes before its first colon
		// (url_is_local_not_ssh in connect.c), so `./x:y` is a path and `.host:path` an
		// scp-like address. git for Windows also reads a drive and a colon as a path.
		if onWindows && windowsDrivePath(raw) && !asciiLetter(raw[0]) {
			// A drive that is not a letter, such as `1:` or `é:`, names no drive Windows has,
			// and a NUL ends the argument git is given, so neither kind nor host is reported.
			return location{}, false
		}
		if !hasColon || strings.Contains(scheme, "/") || (onWindows && windowsDrivePath(raw)) {
			// A relative path, which git.init_repo makes absolute when it is a directory.
			return location{Kind: kindFile}, clean
		}
		// git refuses any location that starts with `rsync:` (transport_get), and git
		// versions differ in the prefixes they treat specially, so text before the colon that
		// could be a scheme name, a letter or digit followed by letters, digits, `+` and `-`
		// with no `.` or `@`, gives neither kind nor host. A host name with a `.`, or a user
		// and `@`, is read as an scp-like address.
		if schemeRe.MatchString(scheme) && !strings.Contains(scheme, ".") {
			return location{}, false
		}
		return scpLocation(raw, clean)
	}
	// git matches the scheme as written and hands any other spelling, such as `HTTPS`, to the
	// remote helper of that name (transport_get in transport.c).
	var kind string
	switch scheme {
	case "http", "https":
		kind = kindRemote
	case "ssh", "git", "git+ssh", "ssh+git":
		kind = kindGit
	case "file":
		kind = kindFile
	default:
		return location{}, false
	}
	authority := rest[2:]
	clean = clean && !strings.Contains(authority, "?")
	switch kind {
	case kindFile:
		// A file URL is a path on this computer, so its host is not reported. git refuses a file
		// URL with no `/` after the `//`, such as `file://` or `file://host`, as it has no path
		// (parse_connect_url in connect.c), so the kind is kept and the location counted.
		clean = clean && strings.Contains(authority, "/")
		parsed, err := url.Parse(raw)
		if err != nil {
			return location{Kind: kind}, false
		}
		clean = clean && !parsed.ForceQuery
		if parsed.User != nil {
			_, hasPassword := parsed.User.Password()
			clean = clean && !hasPassword && parsed.User.Username() == "git"
		}
		return location{Kind: kindFile}, clean
	case kindRemote:
		// curl and git's credential_from_url end the host at the first `/`, `?` or `#`.
		if end := strings.IndexAny(authority, "/?#"); end >= 0 {
			authority = authority[:end]
		}
		return authorityLocation(kind, authority, true, true, clean)
	}
	// git decodes every `%` escape in an ssh or git URL before it reads the host, finds a `[` to
	// remove after the first `@[` anywhere in the text (url_decode and host_end in
	// parse_connect_url, connect.c), and refuses a URL with no `/` after the host, so a URL with a
	// `%`, a bracket or no path has no host this table reports.
	path := strings.IndexByte(authority, '/')
	if path < 0 || strings.ContainsAny(authority, "%[]") {
		return location{Kind: kindGit}, false
	}
	// git connects to a git URL's host as written, a user included (git_connect_git), and passes
	// an ssh URL's user and host to ssh, which splits them at the `@` (fill_ssh_args).
	return authorityLocation(kindGit, authority[:path], scheme != "git", false, clean)
}

// scpLocation reads an scp-like address, which git reads as ssh (parse_connect_url in
// connect.c). git refuses one with `://` in it, as it reads the text before that as a scheme. The
// host ends at the first colon, and git finds a `[` to remove after the first `@[` anywhere in the
// text (host_end), so an address with a bracket has no host this table reports.
func scpLocation(raw string, clean bool) (location, bool) {
	if strings.Contains(raw, "://") {
		return location{}, false
	}
	if strings.ContainsAny(raw, "[]") {
		return location{Kind: kindGit}, false
	}
	return authorityLocation(kindGit, raw[:strings.IndexByte(raw, ':')], true, false, clean)
}

// authorityLocation reads the host and port of a URL's authority, or of the text before an
// scp-like address's colon, in the one form whose host every reader agrees on: an optional user
// (with a password only where passwords is true) made of userRe's characters and one `@`, a
// host, and an optional port of one to five digits with no leading zero. Any other form, such as a
// second `@`, a `#` in the user, an empty port or a signed port, gives no host and is counted,
// because git, ssh and curl each split such text their own way (get_host_and_port in connect.c
// reads a port after the first colon of the whole text). git connects as git, and a user other
// than git or a password makes the location not clean.
func authorityLocation(kind, authority string, users, passwords, clean bool) (location, bool) {
	userInfo, hostPort, hasUser := strings.Cut(authority, "@")
	if !hasUser {
		hostPort = authority
	} else {
		user, password, hasPassword := strings.Cut(userInfo, ":")
		if !users || !userRe.MatchString(user) ||
			(hasPassword && (!passwords || !passwordRe.MatchString(password))) {
			return location{Kind: kind}, false
		}
		clean = clean && !hasPassword && user == "git"
	}
	if _, port, hasPort := strings.Cut(hostPort, ":"); hasPort && !portRe.MatchString(port) {
		return location{Kind: kind}, false
	}
	return locate(kind, hostPort, clean)
}

// locate builds the location for a host. A host that fails its check, an uppercase one or an
// IPv6 literal included, is left out and counted, and the kind is still reported.
func locate(kind, host string, clean bool) (location, bool) {
	if !validHost(host) {
		return location{Kind: kind}, false
	}
	return location{Kind: kind, Host: host}, clean
}
