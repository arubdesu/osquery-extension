package rust_packages

import (
	"net/netip"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/macadmins/osquery-extension/pkg/projectscan"
	"github.com/macadmins/osquery-extension/pkg/redact"
)

// lockEntry is one package a Cargo.lock pins: the name and version the file records, where it is
// fetched from and the checksum it records. A row establishes what the lock file states, not what
// is built or installed.
type lockEntry struct {
	Name    string
	Version string
	// SourceFile is the file the entry came from, and LockfileVersion the format version Cargo
	// reads it as: "3" or "4" as the file declares, "1" or "2" for a file with no version, or ""
	// when which of the two Cargo reads depends on the workspace.
	SourceFile      string
	LockfileVersion string
	// Kind is remote for a package from a registry, git, or local for a package on this disk: a
	// workspace member, a path dependency or a package from a registry on this disk. Host is the
	// host of the registry index or git repository, with a port when it has one. It is not set for
	// a local kind.
	Kind string
	Host string
	// ChecksumRecorded is true when the file has a checksum Cargo keeps for the package, whether
	// or not it is in the form this table reports. Checksum is the SHA-256 digest in lowercase
	// hexadecimal, as Cargo writes it.
	ChecksumRecorded bool
	Checksum         string
	// ChecksumUnknown is true when whether Cargo keeps a checksum for the package depends on the
	// workspace, so checksum_recorded is NULL.
	ChecksumUnknown bool
	// Installed is true for a package Cargo's install record in a home lists, whose
	// SourceFile is .crates.toml.
	Installed bool
	// Binaries are the executables .crates.toml records for an installed package, sorted, and
	// BinariesKnown is false when which list Cargo reads is not established.
	Binaries      []string
	BinariesKnown bool
	// Details is true when .crates2.json records how the package was installed, in Profile,
	// Target (empty when the record has none), Features (FeaturesKnown is false for a list past its
	// cap), AllFeatures and NoDefaultFeatures.
	Details           bool
	Profile           string
	Target            string
	Features          []string
	FeaturesKnown     bool
	AllFeatures       bool
	NoDefaultFeatures bool
	// Relationship and DependencyType are set for a lock file entry when the project's manifests
	// establish them. member is set for a workspace member, which is not listed, and record is the
	// entry's index among the lock file's records.
	Relationship   string
	DependencyType string
	member         bool
	record         int
	// RunsAtBuild is true when the package's extracted manifest gives it a build script or makes it
	// a proc-macro library, and BuildKnown is false when no manifest establishes either.
	// buildWithheld is set when the package manifest cap or the budget left the manifest unread, or
	// readBuildManifests withheld its verdict, which makes the row incomplete.
	RunsAtBuild   bool
	BuildKnown    bool
	buildWithheld bool
	// typeUnknown is set when the manifests leave the dependency type undecided.
	typeUnknown bool
	// sourceOrder orders entries that tie on every reported sort key: the canonical source Cargo
	// compares, or the source as written when it has none. It is never reported.
	sourceOrder string
}

// Listed reports whether the entry names a package, which a diagnostic row's does not.
func (entry lockEntry) Listed() bool { return entry.Name != "" }

// parseResult is what one lock file yielded.
type parseResult struct {
	Entries []lockEntry
	// Dropped counts entries that are not listed: a name or version outside its grammar, longer
	// than this table reports or containing a known credential format, a package recorded with a
	// version Cargo refuses that Cargo skips when the workspace no longer has it, or a package a
	// `[replace]` table replaces.
	Dropped int
	// DroppedValues counts, once for each listed entry, a source and a checksum that had a value
	// fail its check, where the package is still listed.
	DroppedValues int
	// Unchecked counts the listed entries whose source is outside the URL allowlist, the
	// dependency edges, replacements, unused patches and metadata keys with such a source, which
	// Cargo may refuse or read differently, and each package several records name, whose checksum
	// is not reported.
	Unchecked int
	// ChecksumsIgnored is true when the file records checksums in `[metadata]` and Cargo reads it
	// as format 2 or later, or may, in which case Cargo discards every checksum the file records,
	// so none is reported.
	ChecksumsIgnored bool
	// Truncated is true when the file has more packages than maxEntriesPerFile or more records
	// than maxRecordsPerFile, and RecordCapReached is true for the second.
	Truncated        bool
	RecordCapReached bool
	// ErrorLine is the line of the first syntax error, or 0 when it is not known. It is set only
	// with Malformed or NumberUnreadable.
	ErrorLine int
	// Malformed is true when Cargo refuses the file. Nothing is listed from it. Unsupported is true
	// when the file declares a format version this table does not read, and TooManyValues when it
	// is past one of the TOML pre-scan's limits, and nothing is listed from either.
	Malformed     bool
	Unsupported   bool
	TooManyValues bool
	// NumberUnreadable is true when the file has a number BurntSushi/toml refuses as out of range,
	// so nothing is listed from it. ErrorLine is set with it.
	NumberUnreadable bool
	// ValueLimit is the limit TooManyValues reached: maxTOMLDepth, maxTOMLKeyDots, maxTOMLValues or
	// maxTOMLDecodeBytes.
	ValueLimit int
	// records are the lock file's package records, which the manifests are matched to.
	records []cargoRecord
	// checksumWork counts the `[metadata]` keys and records assignChecksums visits in its
	// format 1 matching, which the tests bound to show the work is linear.
	checksumWork int
	// recordsUnread is true when a package record is written as an array, which is not read.
	recordsUnread bool
	// manifestData is a Cargo.toml as read, parsed only beside a lock file, and manifestPresent
	// is set when one was read. Noted is set on a file the scan has a finding about.
	manifestData    []byte
	manifestPresent bool
	Noted           bool
	// related is set when the manifests established each entry's relationship and which entries
	// are members, and manifestFindings are the findings about the manifests.
	related          bool
	manifestFindings []projectscan.Warning
}

// maxEntriesPerFile bounds the packages, and so the rows, one lock file contributes. A large
// workspace's Cargo.lock pins about 1,500.
const maxEntriesPerFile = 10000

// maxRecordsPerFile bounds the package records a parse reads from one file, before any is checked
// or dropped.
const maxRecordsPerFile = 2 * maxEntriesPerFile

// The caps on reported values. A value over a cap is dropped and counted like one outside the
// grammar, never truncated.
const (
	maxNameLen     = 128
	maxVersionLen  = 128
	maxLocationLen = 2048
	maxHostLen     = 253
)

// The values of the resolved_kind column.
const (
	kindRemote = "remote"
	kindGit    = "git"
	kindLocal  = "local"
)

// The grammars of the reported values. They are narrower than what Cargo accepts where free text
// could otherwise reach a column: a value Cargo accepts and these refuse is dropped and counted,
// never reported altered.
var (
	// A package name of ASCII letters, digits, `_` and `-`, not starting with `-`. Cargo checks a
	// name when it reads a manifest, not a lock file, and crates.io accepts only these characters.
	nameRe = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9_-]*$`)
	// A version as the semver crate Cargo uses reads one (`Version::from_str`): three numbers with
	// no leading zero, a pre-release of dot-separated identifiers, where a numeric one has no
	// leading zero, and build metadata of dot-separated identifiers.
	versionRe = regexp.MustCompile(`^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)` +
		`(-(0|[1-9][0-9]*|[0-9]*[A-Za-z-][0-9A-Za-z-]*)(\.(0|[1-9][0-9]*|[0-9]*[A-Za-z-][0-9A-Za-z-]*))*)?` +
		`(\+[0-9A-Za-z-]+(\.[0-9A-Za-z-]+)*)?$`)
	// A DNS name in lowercase or an IPv4 address, with an optional port.
	hostRe = regexp.MustCompile(`^[a-z0-9]([a-z0-9.-]{0,251}[a-z0-9])?(:[0-9]{1,5})?$`)
	// A checksum as Cargo writes one: a SHA-256 digest in lowercase hexadecimal.
	checksumRe = regexp.MustCompile(`^[0-9a-f]{64}$`)
	// The format versions this table reports.
	lockfileVersionRe = regexp.MustCompile(`^[1-4]$`)
	// A URL scheme followed by its colon, which a URL needs before rust-url reads it.
	schemeRe = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9+.-]*:`)
)

// credentialFree reports whether no value contains a known credential format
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

// semverVersion reports whether Cargo reads a version: versionRe, and three numbers that each fit
// in 64 bits, as the semver crate refuses one that overflows.
func semverVersion(version string) bool {
	match := versionRe.FindStringSubmatch(version)
	if match == nil {
		return false
	}
	for _, number := range match[1:4] {
		if _, err := strconv.ParseUint(number, 10, 64); err != nil {
			return false
		}
	}
	return true
}

// validName reports whether a package name can be reported. The length check runs first, so the
// grammar and credential checks never scan an oversized value.
func validName(name string) bool {
	return len(name) <= maxNameLen && nameRe.MatchString(name) && credentialFree(name)
}

// validVersion reports whether a package version can be reported.
func validVersion(version string) bool {
	return len(version) <= maxVersionLen && semverVersion(version) && credentialFree(version)
}

// validChecksum reports whether a checksum can be reported.
func validChecksum(checksum string) bool {
	return checksumRe.MatchString(checksum) && credentialFree(checksum)
}

// validLockfileVersion reports whether a format version can be reported.
func validLockfileVersion(version string) bool {
	return lockfileVersionRe.MatchString(version)
}

// validHost reports whether a fetch host can be reported as Cargo uses it: hostRe's characters,
// each dot-separated label 1 to 63 characters with a letter or digit at both ends, no label that
// starts with `xn--`, which rust-url checks with its own IDNA implementation and can refuse, an
// address in the dotted-decimal form URL parsers write when the last label is a number, as
// `127.1` and `0x7f.0.0.1` are read as 127.0.0.1, and a port, when there is one, from 1 to 65535.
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
	// A last label of digits, or `0x` and hexadecimal digits, makes the host an IPv4 address.
	last := labels[len(labels)-1]
	hexadecimal := strings.HasPrefix(last, "0x") && strings.Trim(last[2:], "0123456789abcdef") == ""
	if strings.Trim(last, "0123456789") != "" && !hexadecimal {
		return true
	}
	address, err := netip.ParseAddr(name)
	return err == nil && address.Is4() && address.String() == name
}

// plainURL reads a URL in the allowlist, the forms rust-url reads and writes back as written, and
// returns its scheme and its host with the port, when it has one, and reports whether it is one.
// Only a URL in it has its host reported, and Cargo decides any other by rules this table does not
// port. It is `http`, `https` or `ssh` and `://`, optional user information before an `@`, a user
// and, for http and https, a password, of plainUserChars and not empty, a host of lowercase ASCII
// letters, digits, `-` and `.` whose last label starts with a letter and that validHost accepts,
// so no `%`, IDNA label or IP address, a port with no leading zero that is not the scheme's
// default, and a path of plainPathChars from a `/`, with no `//` and no dot segment, or `file:///`
// and such a path, with no host. When extras is true a query and a fragment of plainExtraChars,
// with a `%` only before two hexadecimal digits, may follow, the forms of a git reference and
// commit.
func plainURL(location string, extras bool) (scheme, host string, ok bool) {
	scheme, rest, found := strings.Cut(location, "://")
	switch scheme {
	case "http", "https", "ssh", "file":
	default:
		return "", "", false
	}
	authority, path, found2 := strings.Cut(rest, "/")
	if !found || !found2 {
		return "", "", false
	}
	path = "/" + path
	path, fragment, hasFragment := strings.Cut(path, "#")
	path, query, hasQuery := strings.Cut(path, "?")
	if (hasQuery || hasFragment) && !extras {
		return "", "", false
	}
	// A file URL may start its path with a Windows drive letter and a colon, which rust-url keeps
	// as written.
	if scheme == "file" && len(path) >= 4 && path[2] == ':' && path[3] == '/' &&
		strings.ContainsRune(asciiLetters, rune(path[1])) {
		path = path[3:]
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
		if user == "" || strings.Trim(user, plainUserChars) != "" || (hasPassword &&
			(password == "" || scheme == "ssh" || strings.Trim(password, plainUserChars) != "")) {
			return "", "", false
		}
		authority = after
	}
	name, port, hasPort := strings.Cut(authority, ":")
	if hasPort {
		number, err := strconv.Atoi(port)
		if err != nil || port[0] == '0' || strings.Trim(port, "0123456789") != "" ||
			(scheme == "http" && number == 80) || (scheme == "https" && number == 443) {
			return "", "", false
		}
	}
	labels := strings.Split(name, ".")
	last := labels[len(labels)-1]
	if strings.Trim(name, "abcdefghijklmnopqrstuvwxyz0123456789-.") != "" || last == "" ||
		last[0] < 'a' || last[0] > 'z' || !validHost(authority) {
		return "", "", false
	}
	return scheme, authority, true
}

// asciiLetters are the ASCII letters, which a Windows drive letter is one of.
const asciiLetters = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"

// plainUserChars are the characters of a user or a password in the allowlist, which rust-url does
// not percent-encode.
const plainUserChars = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_.~-"

// plainPathChars are the characters of a path in the allowlist, none of which rust-url
// percent-encodes in a path.
const plainPathChars = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_%~.-+/$"

// plainExtraChars are the characters of a query or a fragment in the allowlist: plainPathChars,
// `=` and `&`, none of which rust-url percent-encodes there.
const plainExtraChars = plainPathChars + "=&"

// plainPath reports whether a path of plainPathChars is in the allowlist: no empty segment after
// its leading `/` other than a last one, so no `//`, no dot segment, `.` or `..` in any spelling
// rust-url decodes, and a `%` only before two hexadecimal digits (plainEscapes).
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

// secretFree reports whether the broad credential check, redact.Secret, leaves a part unchanged.
func secretFree(part string) bool { return redact.Secret(part) == part }

// The source kinds Cargo reads (`TomlLockfileSourceId::new`), the text before a source's first `+`.
const (
	sourceGit      = "git"
	sourceRegistry = "registry"
	sourceSparse   = "sparse"
	sourcePath     = "path"
)

// source is what a Cargo.lock source string says: how the package is fetched, the host it is
// fetched from, and how Cargo compares it with another source.
type source struct {
	// Kind and Host are the reported resolved_kind and resolved_host.
	Kind, Host string
	// Path is true for a `path+` source, which Cargo reads as a package on this disk.
	Path bool
	// Prefix is the kind before the first `+`: git, registry, sparse or path. SourceId::cmp
	// compares the kind first, so two sources with different prefixes are never one source.
	Prefix string
	// Key is the source as Cargo's SourceId compares it: the kind, a git source's reference, and
	// the canonical URL (`CanonicalUrl::new`). It is set only for a source in the allowlist.
	Key string
	// Refused is true when Cargo refuses the source: no `+`, a kind it does not read, no URL
	// scheme where rust-url needs one, or an http or https URL with an empty host.
	Refused bool
	// Unchecked is true when the URL is outside the allowlist, so Cargo may refuse it or read it
	// differently, and no host is reported.
	Unchecked bool
	// Clean is false when part of the source was withheld that could be a credential: a known
	// credential format anywhere in it, a password, a user name other than git, or a query a git
	// reference does not explain.
	Clean bool
}

// emptySpecialHost reports whether rust-url refuses a URL as an http or https URL with an empty
// host (ParseError::EmptyHost): after it strips leading and trailing C0 controls and spaces and
// removes tabs and newlines, and skips every `/` and `\` after the scheme, as the special
// authority states do, the host, which ends at `:`, `/`, `?`, `#` or `\` and follows the last
// `@` before them, is empty.
func emptySpecialHost(location string) bool {
	scheme, after, found := strings.Cut(urlText(location), ":")
	if !found || (!strings.EqualFold(scheme, "http") && !strings.EqualFold(scheme, "https")) {
		return false
	}
	after = strings.TrimLeft(after, `/\`)
	if end := strings.IndexAny(after, `/?#\`); end >= 0 {
		after = after[:end]
	}
	if at := strings.LastIndexByte(after, '@'); at >= 0 {
		after = after[at+1:]
	}
	return after == "" || after[0] == ':'
}

// urlText is a URL as rust-url reads it: with leading and trailing C0 controls and spaces
// stripped, and tabs and newlines removed.
func urlText(location string) string {
	return strings.Map(func(char rune) rune {
		if char == '\t' || char == '\n' || char == '\r' {
			return -1
		}
		return char
	}, strings.TrimFunc(location, func(char rune) bool { return char <= ' ' }))
}

// readSource reads a source string as Cargo does: the kind before the first `+`, and a URL after
// it, or, for a sparse registry, the whole string, `sparse+` included, as one URL.
func readSource(raw string) source {
	kind, rest, found := strings.Cut(raw, "+")
	if !found {
		return source{Refused: true}
	}
	text := rest
	switch kind {
	case sourceGit, sourceRegistry, sourcePath:
	case sourceSparse:
		text = raw
	default:
		return source{Refused: true}
	}
	// rust-url parses a text with no scheme, once it strips leading and trailing C0 controls and
	// spaces and removes tabs and newlines, as a relative URL, which it refuses with no base.
	if !schemeRe.MatchString(urlText(text)) {
		return source{Refused: true}
	}
	// Cargo parses the URL after the kind with Url::parse for every kind but sparse
	// (TomlLockfileSourceId::new), so an http or https URL with an empty host is refused for a
	// path source too.
	if kind != sourceSparse && emptySpecialHost(rest) {
		return source{Refused: true}
	}
	read := source{Kind: kindRemote, Clean: credentialFree(raw), Prefix: kind}
	switch kind {
	case sourceGit:
		read.Kind = kindGit
	case sourcePath:
		read.Kind, read.Path = kindLocal, true
	}
	// A registry on this disk is local whether or not its URL is in the allowlist, as rust-url
	// reads the scheme case-insensitively, after it strips leading C0 controls and spaces and
	// removes tabs and newlines.
	scheme := strings.Map(func(char rune) rune {
		if char == '\t' || char == '\n' || char == '\r' {
			return -1
		}
		return char
	}, strings.TrimLeftFunc(rest, func(char rune) bool { return char <= ' ' }))
	if location, _, _ := strings.Cut(scheme, ":"); kind != sourceGit && strings.EqualFold(location, "file") {
		read.Kind = kindLocal
	}
	if len(raw) > maxLocationLen {
		read.Unchecked, read.Clean = true, false
		return read
	}
	scheme, host, ok := plainURL(rest, kind == sourceGit)
	if !ok || (kind == sourcePath && scheme != "file") {
		read.Unchecked = true
		return read
	}
	if scheme == "file" && kind != sourceGit {
		read.Kind = kindLocal
	}
	read.Host = host
	parsed, err := url.Parse(rest)
	if err != nil {
		read.Unchecked, read.Host = true, ""
		return read
	}
	if parsed.User != nil {
		_, hasPassword := parsed.User.Password()
		if hasPassword || parsed.User.Username() != "git" {
			read.Clean = false
		}
	}
	if parsed.RawQuery != "" {
		query, err := url.ParseQuery(parsed.RawQuery)
		if err != nil || !secretFree(parsed.RawQuery) {
			read.Clean = false
		}
		for name := range query {
			switch name {
			case "branch", "ref", "rev", "tag":
			default:
				read.Clean = false
			}
		}
	}
	if !secretFree(parsed.Fragment) {
		read.Clean = false
	}
	key, decided := sourceKey(kind, rest)
	if !decided {
		read.Unchecked, read.Host = true, ""
		return read
	}
	read.Key = key
	return read
}

// gitReference returns a git source's reference as `GitReference::from_query` reads it from
// `query_pairs`: the last `branch` or `ref` (both a branch), `rev` or `tag` pair in the order
// they are written, or "" for the default branch. Each name and value is decoded as
// form_urlencoded decodes it, `+` as a space and then each `%` escape, so `%62ranch` names a
// branch. It reports false when a decoded name or value is not UTF-8, which rust-url replaces
// with U+FFFD by rules this table does not port.
func gitReference(rawQuery string) (string, bool) {
	decode := func(text string) (string, bool) {
		decoded, err := url.QueryUnescape(text)
		return decoded, err == nil && utf8.ValidString(decoded)
	}
	reference := ""
	for pair := range strings.SplitSeq(rawQuery, "&") {
		if pair == "" {
			continue
		}
		rawName, rawValue, _ := strings.Cut(pair, "=")
		name, nameOK := decode(rawName)
		value, valueOK := decode(rawValue)
		if !nameOK || !valueOK {
			return "", false
		}
		switch name {
		case "branch", "ref":
			reference = "branch " + strconv.Quote(value)
		case "rev", "tag":
			reference = name + " " + strconv.Quote(value)
		}
	}
	return reference, true
}

// sourceKey returns a source in the allowlist in the form Cargo's SourceId compares
// (`SourceId::cmp`): its kind, a git source's reference, and the canonical URL
// (`CanonicalUrl::new`), which has no query or fragment for git, so not the commit, and no
// trailing `/` on the path, and, for a URL whose scheme has no `+`, on github.com, whatever the
// port, the https scheme, where 443 is the default port, and a lowercase path, and no `.git` at
// the end of the path. The path is compared as written, its `%` escapes included, as rust-url
// keeps them. It reports false when the result is not decided here: a git reference that does
// not decode to UTF-8, or a `.git` whose removal leaves a last segment that is empty, a dot
// segment, or has a `%`, which Cargo's re-encoding changes.
func sourceKey(kind, location string) (string, bool) {
	scheme, rest, _ := strings.Cut(location, "://")
	authority, path, _ := strings.Cut(rest, "/")
	path, _, _ = strings.Cut("/"+path, "#")
	path, query, _ := strings.Cut(path, "?")
	reference := ""
	if kind == sourceGit {
		var decoded bool
		if reference, decoded = gitReference(query); !decoded {
			return "", false
		}
	}
	if kind == sourceSparse {
		scheme = "sparse+" + scheme
	}
	path = strings.TrimSuffix(path, "/")
	if !strings.Contains(scheme, "+") {
		hostPort := authority
		if at := strings.LastIndexByte(authority, '@'); at >= 0 {
			hostPort = authority[at+1:]
		}
		if host, port, _ := strings.Cut(hostPort, ":"); host == "github.com" {
			scheme, path = "https", strings.ToLower(path)
			if port == "443" {
				authority = strings.TrimSuffix(authority, ":443")
			}
		}
		if trimmed, chopped := strings.CutSuffix(path, ".git"); chopped {
			path = trimmed
			// Cargo pushes the segment back with PathSegmentsMut::push, which encodes its `%` as
			// `%25`, and skips a segment of "." or "..", so a segment with either is not compared.
			switch last := path[strings.LastIndexByte(path, '/')+1:]; {
			case last == "", last == ".", last == "..", strings.Contains(last, "%"):
				return "", false
			}
		}
	}
	return kind + "\x00" + reference + "\x00" + scheme + "://" + authority + path, true
}

// urlIdentity returns a `registry+` or `git+` source with an http or https URL in a form two
// sources share only when rust-url parses their URLs to one URL, which Cargo compares
// (`PartialEq for TomlLockfileSourceId`), for the rewrites this table follows: rust-url strips
// leading and trailing C0 controls and spaces and removes tabs and newlines, lowercases the
// scheme and the host, reads the port as a number and drops an empty port or the scheme's default
// one, an empty path is `/`, and it removes `.` and `..` path segments, with `%2e` in either case
// read as a dot in a segment of only dots. Each step is one rust-url takes for every such URL, so
// two sources with one identity are one URL to Cargo, or one of them is refused, and Cargo
// refuses the file either way. It reports false for a source it does not decide: another kind or
// scheme, a backslash, a host that is not ASCII or has `%` or brackets, or a port that is not a
// number up to 65535. A record beside another of its name, version and kind with a source
// neither this nor the allowlist decides may be one package ID with it, so both sources are
// unchecked.
func urlIdentity(raw string) (string, bool) {
	kind, rest, found := strings.Cut(raw, "+")
	if !found || (kind != sourceRegistry && kind != sourceGit) {
		return "", false
	}
	text := strings.Map(func(char rune) rune {
		if char == '\t' || char == '\n' || char == '\r' {
			return -1
		}
		return char
	}, strings.TrimFunc(rest, func(char rune) bool { return char <= ' ' }))
	schemeText, after, found := strings.Cut(text, "://")
	scheme := strings.ToLower(schemeText)
	if !found || (scheme != "http" && scheme != "https") || strings.Contains(text, `\`) || !isASCII(text) {
		return "", false
	}
	end := strings.IndexAny(after, "/?#")
	if end < 0 {
		end = len(after)
	}
	authority, tail := after[:end], after[end:]
	userinfo, hostPort := "", authority
	if at := strings.LastIndexByte(authority, '@'); at >= 0 {
		userinfo, hostPort = authority[:at+1], authority[at+1:]
	}
	host, port, hasPort := strings.Cut(hostPort, ":")
	if host == "" || strings.ContainsAny(host, "%[]") {
		return "", false
	}
	host = strings.ToLower(host)
	// rust-url reads the port as a number, so leading zeros go, refuses one that is not digits or
	// is past 65535, and drops an empty port and the scheme's default one (`parse_port`).
	if hasPort && port != "" {
		if strings.Trim(port, "0123456789") != "" {
			return "", false
		}
		digits := strings.TrimLeft(port, "0")
		if len(digits) > 5 {
			return "", false
		}
		number := 0
		if digits != "" {
			number, _ = strconv.Atoi(digits)
		}
		if number > 65535 {
			return "", false
		}
		if !(scheme == "https" && number == 443 || scheme == "http" && number == 80) {
			host += ":" + strconv.Itoa(number)
		}
	}
	pathEnd := strings.IndexAny(tail, "?#")
	if pathEnd < 0 {
		pathEnd = len(tail)
	}
	path, suffix := tail[:pathEnd], tail[pathEnd:]
	if path == "" {
		path = "/"
	}
	// A `..` segment removes the one before it, and a `.` or `..` last segment leaves a trailing
	// `/`, as the URL standard's path state does.
	segments := strings.Split(path[1:], "/")
	kept := make([]string, 0, len(segments))
	for index, segment := range segments {
		last := index == len(segments)-1
		// rust-url reads `%2e`, in either case, as a dot in a segment that is only dots, and keeps
		// it as written in any other segment (`parse_path`).
		switch dots := strings.ToLower(segment); dots {
		case "..", "%2e%2e", "%2e.", ".%2e":
			if len(kept) > 0 {
				kept = kept[:len(kept)-1]
			}
			fallthrough
		case ".", "%2e":
			if last {
				kept = append(kept, "")
			}
		default:
			kept = append(kept, segment)
		}
	}
	return kind + "+" + scheme + "://" + userinfo + host + "/" + strings.Join(kept, "/") + suffix, true
}

// recordsMissing reports whether a package record of the lock file was not read, past the record
// cap or written as an array, so it may be any package, a replacement's target or a member
// included.
func (result parseResult) recordsMissing() bool {
	return result.RecordCapReached || result.recordsUnread
}

// finish returns the result with its entries sorted by name, version, kind, host and source, so the
// order depends on the file's content and not on the order of its records.
func finish(result parseResult) parseResult {
	entries := result.Entries
	sort.SliceStable(entries, func(first, second int) bool {
		left, right := entries[first], entries[second]
		if left.Name != right.Name {
			return left.Name < right.Name
		}
		if left.Version != right.Version {
			return left.Version < right.Version
		}
		if left.Kind != right.Kind {
			return left.Kind < right.Kind
		}
		if left.Host != right.Host {
			return left.Host < right.Host
		}
		return left.sourceOrder < right.sourceOrder
	})
	return result
}
