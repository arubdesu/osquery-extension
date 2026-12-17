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
	// A drive letter and a colon, which git on Windows reads as a path on that drive, relative to
	// its current directory there when no separator follows (has_dos_drive_prefix in
	// url_is_local_not_ssh, git's connect.c), and elsewhere as an scp-like host.
	driveRe = regexp.MustCompile(`^[A-Za-z]:`)
)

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
// and a port, when there is one, from 1 to 65535.
func validHost(host string) bool {
	if len(host) > maxHostLen+6 || !hostRe.MatchString(host) || !credentialFree(host) {
		return false
	}
	name, port, hasPort := strings.Cut(host, ":")
	if number, err := strconv.Atoi(port); hasPort && (err != nil || number < 1 || number > 65535) {
		return false
	}
	for rest := name; ; {
		var label string
		label, rest, _ = strings.Cut(rest, ".")
		if label == "" || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		if rest == "" {
			return true
		}
	}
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
	// An empty location, which pre-commit accepts as a string, names no kind git fetches.
	if raw == "" || len(raw) > maxRepoLen {
		return location{}, false
	}
	clean := credentialFree(raw)
	// git reads a location as a path when a `/` comes before its first colon
	// (url_is_local_not_ssh in connect.c), so `./x:y` is a path and `.host:path` an scp-like
	// address.
	if (onWindows && (driveRe.MatchString(raw) || strings.HasPrefix(raw, `\`))) ||
		strings.HasPrefix(raw, "/") {
		return location{Kind: kindFile}, clean
	}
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
	// git reads a URL only when the text before the first colon is a scheme and `//` follows
	// the colon (is_url in url.c).
	if !schemeRe.MatchString(scheme) || !strings.HasPrefix(rest, "//") {
		if !hasColon || strings.Contains(scheme, "/") {
			// A relative path, which git.init_repo makes absolute when it is a directory.
			return location{Kind: kindFile}, clean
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
	if hostText := rest[2:]; kind == kindGit &&
		(strings.HasPrefix(hostText, "[") || strings.Contains(hostText, "@[")) {
		return bracketedURLLocation(scheme, hostText, clean)
	}
	parsed, err := url.Parse(raw)
	if err != nil {
		return location{Kind: kind}, false
	}
	clean = clean && parsed.RawQuery == "" && !parsed.ForceQuery
	if parsed.User != nil {
		_, hasPassword := parsed.User.Password()
		clean = clean && !hasPassword && parsed.User.Username() == "git"
	}
	// A file URL is a path on this computer, so its host is not reported.
	if kind == kindFile {
		return location{Kind: kindFile}, clean
	}
	return locate(kind, parsed.Host, clean)
}

// scpLocation reads an scp-like address, which git reads as ssh (parse_connect_url in
// connect.c). git refuses one with `://` in it, as it reads the text before that as a scheme. The
// host ends at the first colon, or at the first colon after a `]` that closes a `[` at the start
// or after the first `@[` (unbracket).
func scpLocation(raw string, clean bool) (location, bool) {
	if strings.Contains(raw, "://") {
		return location{}, false
	}
	userHost, after, bracketed := unbracket(raw)
	if !bracketed {
		userHost, after = raw[:strings.IndexByte(raw, ':')], ""
	} else if pathStart := strings.IndexByte(after, ':'); pathStart >= 0 {
		after = after[:pathStart]
	} else {
		// git finds no path.
		return location{Kind: kindGit}, false
	}
	return sshLocation(userHost, after, clean)
}

// bracketedURLLocation reads the host of an ssh or git URL whose host and port, the text after
// the `://`, start with a `[` or have an `@[`. git reads such a URL itself, not as a URL parser
// does: it removes the brackets (unbracket), and the host and port end at the first `/` after the
// `]` (parse_connect_url in connect.c). ssh then splits a user from the host (sshLocation), and git
// connects to a git URL's host as it is, so a git URL with a user or with a colon left in the host
// has no host this table reports. A `?` anywhere in the text is read as a query. git decodes `%` escapes before it reads the URL, so a host and
// port with a `%` in it is not reported.
func bracketedURLLocation(scheme, hostText string, clean bool) (location, bool) {
	userHost, after, bracketed := unbracket(hostText)
	pathStart := strings.IndexByte(after, '/')
	if !bracketed || pathStart < 0 {
		// git finds no path.
		return location{Kind: kindGit}, false
	}
	after = after[:pathStart]
	clean = clean && !strings.Contains(hostText, "?")
	if strings.Contains(userHost+after, "%") {
		return location{Kind: kindGit}, false
	}
	if scheme != "git" {
		return sshLocation(userHost, after, clean)
	}
	if strings.ContainsAny(userHost, "@:") {
		return location{Kind: kindGit}, false
	}
	if port, found := portAfter(after); found {
		return locate(kindGit, userHost+":"+port, clean)
	}
	return locate(kindGit, userHost, clean)
}

// unbracket removes the `[` at the start of text, or after its first `@[`, and the first `]`
// after it, as git does before it reads a host (host_end in connect.c). git reads the text from
// the `[` on, so the text before the `@` and the brackets is kept as a user, and returns what is
// after the `]` separately, as after. bracketed is false when text has no such `[` and `]`.
func unbracket(text string) (userHost, after string, bracketed bool) {
	start := 0
	if at := strings.Index(text, "@["); at >= 0 {
		start = at + 1
	}
	if !strings.HasPrefix(text[start:], "[") {
		return text, "", false
	}
	end := strings.IndexByte(text[start:], ']')
	if end < 0 {
		return text, "", false
	}
	end += start
	return text[:start] + text[start+1:end], text[end+1:], true
}

// portAfter returns the port in the text after a `]`: a number below 65536 after its first colon
// (get_host_and_port in connect.c). git keeps none of the rest of that text as the host.
func portAfter(after string) (string, bool) {
	if _, port, found := strings.Cut(after, ":"); found && isPort(port) {
		return port, true
	}
	return "", false
}

// sshLocation reads the host ssh connects to from the user and host git passes it, with the text
// that came after a `]` git removed. A port follows the first colon of that text, and otherwise
// the first colon in the host when the rest is a number below 65536 (get_port in connect.c), and
// ssh splits what remains into a user and a host at its last `@`. So
// `[git@example.com:2222]:org/repo` has the host `example.com:2222`, and the host of
// `[git@2001:db8::1]:org/repo`, an IPv6 address, is not reported.
func sshLocation(userHost, after string, clean bool) (location, bool) {
	port, found := portAfter(after)
	if !found {
		if before, rest, hasColon := strings.Cut(userHost, ":"); hasColon && isPort(rest) {
			userHost, port, found = before, rest, true
		}
	}
	at := strings.LastIndexByte(userHost, '@')
	user, host := userHost[:max(at, 0)], userHost[at+1:]
	if strings.Contains(host, ":") {
		return location{Kind: kindGit}, false
	}
	if found {
		host += ":" + port
	}
	return locate(kindGit, host, clean && (at < 0 || user == "git"))
}

// isPort reports whether text is a port number as git's get_port reads one, in ASCII digits.
func isPort(text string) bool {
	number, err := strconv.Atoi(text)
	return err == nil && text[0] >= '0' && text[0] <= '9' && number < 65536
}

// locate builds the location for a host. A host that fails its check, an uppercase one or an
// IPv6 literal included, is left out and counted, and the kind is still reported.
func locate(kind, host string, clean bool) (location, bool) {
	if !validHost(host) {
		return location{Kind: kind}, false
	}
	return location{Kind: kind, Host: host}, clean
}
