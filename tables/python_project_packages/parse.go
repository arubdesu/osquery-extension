package python_project_packages

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"net/netip"
	"net/url"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"

	"github.com/BurntSushi/toml"

	"github.com/macadmins/osquery-extension/pkg/redact"
	"unicode/utf8"
)

// lockEntry is one package a lock file pins: the name and version the file records, where it is
// fetched from, the file hashes it records, and what the file says about how the project depends
// on it. A row establishes what the lock file states, not what is installed in an environment.
type lockEntry struct {
	Name    string
	Version string
	// SourceFile is the lock file the entry came from, and LockfileVersion the format version it
	// declares, such as "1" for uv, "2.1" for Poetry or "6" for Pipfile.lock.
	SourceFile      string
	LockfileVersion string
	// Relationship is direct_root when the project's root package declares the package,
	// direct_workspace when only another workspace member declares it, indirect when the lock
	// file records the declarations and this is not one, and empty when the file cannot say.
	Relationship string
	// DependencyType is prod, dev or optional where the lock file records it, and empty otherwise.
	DependencyType string
	// Groups are the dependency groups or categories the file assigns the package to, as written,
	// sorted and without repeats.
	Groups []string
	// Kind is remote for a package fetched from an index or an http or https URL, git, or local
	// for a path on this disk. Host is the host of the fetch location when the file records one,
	// with a port when it has one. It is not set for a local kind.
	Kind string
	Host string
	// HashesRecorded is true when the file has a hash for any of the package's files, whether or
	// not it is in a form this table reports. Hashes are the ones in the form `<algorithm>:<hex
	// digest>`, in the order the file writes them, without repeats.
	HashesRecorded bool
	// ArtifactKinds is what the file records for the files an install of the package uses, none
	// where the file does not say or the value was withheld.
	ArtifactKinds artifactKinds
	Hashes        []string
}

// Listed reports whether the entry names a package, which a diagnostic row's does not.
func (entry lockEntry) Listed() bool { return entry.Name != "" }

// parseResult is what one lock file yielded.
type parseResult struct {
	Entries []lockEntry
	// Dropped counts entries that are not listed: a name or version outside its grammar, longer
	// than this table reports or containing a known credential format, or an entry that is not
	// structured as the format writes one.
	Dropped int
	// DroppedValues counts, once for each listed entry, a location, a hash list, a group list and
	// artifact kinds that had a value fail its check, where the package is still listed.
	DroppedValues int
	// Truncated is true when the file has more packages than maxEntriesPerFile or more records or
	// declared names than maxRecordsPerFile, and RecordCapReached is true for the second.
	Truncated        bool
	RecordCapReached bool
	// ErrorLine is the line of the first syntax error, or 0 when it is not known. It is set only
	// with Malformed or NumberUnreadable.
	ErrorLine int
	// Malformed is true when the file is not a lock file the tool that wrote it reads. Nothing is
	// listed from it. Unsupported is true when the file declares a format version this parser does
	// not read, and TooManyValues when a TOML file nests deeper than maxTOMLDepth, has a key with
	// more dots than maxTOMLKeyDots, more keys, values and tables than maxTOMLValues, or would
	// allocate more than maxTOMLDecodeBytes to decode, or a JSON file nests deeper than
	// maxJSONDepth, and nothing is listed from either.
	Malformed     bool
	Unsupported   bool
	TooManyValues bool
	// NumberUnreadable is true when a TOML file has a number BurntSushi/toml refuses as out of
	// range, past float64 or int64, which Python's tomllib reads and uv reads in a key it ignores
	// or as an unsigned 64-bit number, or a Pipfile.lock has a `NaN` or `Infinity` Python's json
	// reads, so nothing is listed from it. ErrorLine is set with it. The decoder stops at the
	// first error, so the part of the file after the number is not checked, and a later syntax
	// error is reported only once the number is changed.
	NumberUnreadable bool
	// ValueLimit is the limit TooManyValues reached: maxTOMLDepth, maxTOMLKeyDots, maxTOMLValues,
	// maxTOMLDecodeBytes for what the decode would allocate, or maxJSONDepth.
	ValueLimit int
	// SearchAll is a Pipfile.lock listed as pipenv installs it when the Pipfile sets
	// `install_search_all_sources`: with several sources, every index host withheld, and with one,
	// every index package from it. SearchUnknown, for several sources, is the listing when the
	// setting is not known: every index host withheld, and a kind only for a package both settings
	// install, as a package whose source pipenv's lookup does not reach stops the install when the
	// setting is off. With one source, the listing for an unknown setting is the one for off.
	SearchAll     *parseResult
	SearchUnknown *parseResult
	// Pipfile is what a Pipfile says of `install_search_all_sources`.
	Pipfile pipfileSetting
	// SyncRefused is true for a Pipfile.lock `pipenv sync` refuses and a plain `pipenv install`
	// rewrites before it reads it: a `_meta` Python reads as false, or a null `default` or
	// `develop`. Its packages are listed from the file as read, without the sources `pipenv install`
	// may take from the Pipfile into a rewritten `_meta`.
	SyncRefused bool
	// Unchecked counts values the tool reads that this table does not check, a uv.lock
	// `dependency-metadata` requirement with a URL and a poetry.lock 2.1 marker string, so the
	// tool may refuse the file while its packages are listed.
	Unchecked int
}

// maxEntriesPerFile bounds the packages, and so the rows, one lock file contributes. A large
// project's lock file pins about a thousand.
const maxEntriesPerFile = 10000

// maxRecordsPerFile bounds the raw records a parser reads from one file, before any is checked,
// merged or dropped: package records, and separately the dependency names a root or workspace
// member declares.
const maxRecordsPerFile = 4 * maxEntriesPerFile

// maxTOMLValues bounds the keys, key parts, array elements, inline tables and table headers a TOML
// lock file may have before it is decoded. The decoder builds the whole document in memory, at up
// to about 960 bytes of allocation for each of them, and maxTOMLDecodeBytes bounds the rest.
// apache/airflow's uv.lock, 3.3 MB with 1,006 packages, has about 122,800.
const maxTOMLValues = 150000

// maxTOMLDepth bounds the arrays and inline tables a TOML lock file nests, checked before it is
// decoded, because the decoder recurses once per level. uv and Poetry nest four deep.
const maxTOMLDepth = 32

// maxTOMLKeyDots bounds the dots in one key or table header of a TOML lock file, checked before it
// is decoded, because the decoder's allocation for a key grows with the square of its parts. uv
// and Poetry write at most two.
const maxTOMLKeyDots = 8

// The caps on reported values. A value over a cap is dropped and counted like one outside the
// grammar, never truncated.
const (
	maxNameLen       = 214
	maxVersionLen    = 128
	maxLocationLen   = 2048
	maxHostLen       = 253
	maxGroupLen      = 128
	maxGroupsPerItem = 64
	// maxHashesPerEntry bounds the hashes one package reports. A package with a wheel for every
	// platform records about a hundred.
	maxHashesPerEntry = 1024
)

// The values of the closed-set columns.
const (
	relationshipDirectRoot      = "direct_root"
	relationshipDirectWorkspace = "direct_workspace"
	relationshipIndirect        = "indirect"

	dependencyTypeProd     = "prod"
	dependencyTypeDev      = "dev"
	dependencyTypeOptional = "optional"

	kindRemote = "remote"
	kindGit    = "git"
	kindLocal  = "local"
)

// The grammars of the reported values. They are narrower than what the tools accept where free
// text could otherwise reach a column: a value they accept and these refuse is dropped and
// counted, never reported altered.
var (
	// A project name as PEP 508 defines it: letters, digits, `.`, `_` and `-`, starting and ending
	// with a letter or digit.
	nameRe = regexp.MustCompile(`^([A-Za-z0-9]|[A-Za-z0-9][A-Za-z0-9._-]*[A-Za-z0-9])$`)
	// A version in any spelling PEP 440 accepts, as the packaging library's VERSION_PATTERN reads
	// it, without the surrounding white space it also strips.
	versionRe = regexp.MustCompile(`^(?i)v?([0-9]+!)?[0-9]+(\.[0-9]+)*` +
		`([-_.]?(alpha|a|beta|b|preview|pre|c|rc)[-_.]?[0-9]*)?` +
		`((-[0-9]+)|([-_.]?(post|rev|r)[-_.]?[0-9]*))?` +
		`([-_.]?dev[-_.]?[0-9]*)?` +
		`(\+[a-z0-9]+([-_.][a-z0-9]+)*)?$`)
	// The same pattern with the parts pep440Key normalizes captured: epoch, release, pre-release
	// letter and number, post-release number in either spelling, development number and local
	// label.
	versionPartsRe = regexp.MustCompile(`^(?i)v?(?:([0-9]+)!)?([0-9]+(?:\.[0-9]+)*)` +
		`(?:[-_.]?(alpha|a|beta|b|preview|pre|c|rc)[-_.]?([0-9]*))?` +
		`(?:-([0-9]+)|[-_.]?(post|rev|r)[-_.]?([0-9]*))?` +
		`(?:[-_.]?(dev)[-_.]?([0-9]*))?` +
		`(?:\+([a-z0-9]+(?:[-_.][a-z0-9]+)*))?$`)
	// A DNS name in lowercase or an IPv4 address, with an optional port.
	hostRe = regexp.MustCompile(`^[a-z0-9]([a-z0-9.-]{0,251}[a-z0-9])?(:[0-9]{1,5})?$`)
	// The format version a lock file declares: one or two numbers.
	lockfileVersionRe = regexp.MustCompile(`^[0-9]{1,3}(\.[0-9]{1,3})?$`)
	// scp-like git addresses: user@host:owner/repo or user@host:/path, where the user part may
	// include a password.
	scpRe = regexp.MustCompile(`^([^/@]+)@([A-Za-z0-9.-]+):([^/]|/[^/])`)
	// A file hash: an algorithm and its digest in hexadecimal, either case.
	hashRe = regexp.MustCompile(`^([a-z0-9]+):([0-9A-Fa-f]+)$`)
)

// hashHexLengths are the digest lengths, in hexadecimal digits, of the algorithms a lock file's
// hash can name. blake2b is the 256-bit form PyPI and uv name blake2b.
var hashHexLengths = map[string]int{
	"md5": 32, "sha1": 40, "sha224": 56, "sha256": 64, "sha384": 96, "sha512": 128, "blake2b": 64,
}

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

// validName reports whether a package name can be reported. The length check runs first, so the
// grammar and credential checks never scan an oversized value.
func validName(name string) bool {
	return len(name) <= maxNameLen && nameRe.MatchString(name) && credentialFree(name)
}

// validVersion reports whether a package version can be reported.
func validVersion(version string) bool {
	return len(version) <= maxVersionLen && asciiOnly(version) && versionRe.MatchString(version) &&
		credentialFree(version)
}

// asciiOnly reports whether text is ASCII, as Go's `(?i)` also matches the Kelvin sign to `k` and
// the long s to `s`, which no reported version has.
func asciiOnly(text string) bool {
	for index := 0; index < len(text); index++ {
		if text[index] >= 0x80 {
			return false
		}
	}
	return true
}

// validGroup reports whether a dependency group or category name can be reported. Poetry and
// Pipfile.lock accept any name, and PEP 735 group names follow the project name grammar, which
// this check applies to all three.
func validGroup(group string) bool {
	return len(group) <= maxGroupLen && nameRe.MatchString(group) && credentialFree(group)
}

// validHash reports whether a file hash can be reported: a known algorithm and a hexadecimal
// digest of the length it produces.
func validHash(hash string) bool {
	if len(hash) > 140 {
		return false
	}
	match := hashRe.FindStringSubmatch(hash)
	return match != nil && hashHexLengths[match[1]] == len(match[2]) && credentialFree(hash)
}

// validHost reports whether a fetch host can be reported as the tools use it: hostRe's characters,
// each dot-separated label 1 to 63 characters with a letter or digit at both ends, no label that
// starts with `xn--`, which each tool checks with its own IDNA implementation and can refuse, an
// address in the dotted-decimal form URL parsers write when the last label is a number, as
// `127.1` and `0x7f.0.0.1` are read as 127.0.0.1, and a port, when there is one, from 1 to 65535
// with no leading zero, as urllib3 reads `:080` as port 80 (zeroLedPort).
func validHost(host string) bool {
	if len(host) > maxHostLen+6 || !hostRe.MatchString(host) || !credentialFree(host) {
		return false
	}
	name, port, hasPort := strings.Cut(host, ":")
	if number, err := strconv.Atoi(port); hasPort && (err != nil || number < 1 || number > 65535 ||
		port[0] == '0') {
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

// plainURL reads a URL in the allowlist, the forms uv's URL parser (rust-url) and Poetry's
// `ParsedUrl.parse` read alike and write back as written, and returns its scheme and its host with
// the port, when it has one, and reports whether it is one. Only a URL in it has its host reported
// as the tool uses it, and the parsers decide each other one by rules this table does not port.
// It is `http`, `https` or `ssh` and `://`, optional user information before an `@`, a user and,
// for http and https, a password, of plainUserChars and not empty, a host of lowercase ASCII
// letters, digits, `-` and `.` whose last label starts with a letter and that validHost accepts,
// so no `%`, IDNA label or IP address, a port with no leading zero that is not the scheme's
// default, and a path of plainPathChars from a `/`, with no `//` and no dot segment, or `file:///`
// and such a path, with no host. When extras is true a query and a fragment of plainExtraChars,
// with a `%` only before two hexadecimal digits, may follow, the forms uv reads a git commit and
// reference from.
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
	last := name[strings.LastIndexByte(name, '.')+1:]
	if strings.Trim(name, "abcdefghijklmnopqrstuvwxyz0123456789-.") != "" || last == "" ||
		last[0] < 'a' || last[0] > 'z' || !validHost(authority) {
		return "", "", false
	}
	return scheme, authority, true
}

// plainUserChars are the characters of a user or a password in the allowlist, which rust-url does
// not percent-encode and Poetry's `USER` pattern reads.
const plainUserChars = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_.~-"

// plainPathChars are the characters of a path in the allowlist: those of Poetry's `PATH`, with
// `\w` in ASCII and no `\`, none of which rust-url percent-encodes in a path.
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

// validLockfileVersion reports whether a declared format version can be reported.
func validLockfileVersion(version string) bool {
	return lockfileVersionRe.MatchString(version) && credentialFree(version)
}

// resolution is what a lock file's fetch location says: how the package is fetched and the host
// it is fetched from.
type resolution struct {
	Kind, Host string
}

// remoteLocation reads a URL location as a kind and a host. A `git+` scheme, or git, ssh or an
// scp-style address, is git, and http and https are remote. ok is false when anything is
// withheld that could be a credential: a value longer than this table reads, a known credential
// format anywhere in it, a query string, a password or a user name other than git. The host is
// still returned when it is valid, because it never contains the secret. A fragment is ignored
// without being counted, because it names a revision or a digest. A value in a scheme this table
// does not know has no kind, and is ok unless it has a known credential format. allowQuery, when
// set, decides whether a query is one the format writes, such as uv's `?rev=` on a git location,
// which is then not counted.
func remoteLocation(raw string, allowQuery func(url.Values) bool) (resolution, bool) {
	if raw == "" {
		return resolution{}, true
	}
	if len(raw) > maxLocationLen {
		// A location longer than this table reads still has the kind of a `file:` or `git+file:`
		// scheme, so a caller that reads every other kind as remote does not read it as remote.
		scheme, _, _ := strings.Cut(raw[:min(len(raw), len("git+file:"))], ":")
		switch {
		case strings.EqualFold(scheme, "file"):
			return resolution{Kind: kindLocal}, false
		case strings.EqualFold(scheme, "git+file"):
			return resolution{Kind: kindGit}, false
		}
		return resolution{}, false
	}
	clean := credentialFree(raw)
	scheme, _, hasScheme := strings.Cut(raw, ":")
	scheme = strings.ToLower(scheme)
	// A URL with `//` never matches, as the user part has no `/`. A `file:` value is a URL even
	// with an `@` and a later `:`, such as `file:user@host:pkg.whl`, and so is a `git+file:` value.
	local := scheme == "file" || scheme == "git+file"
	if match := scpRe.FindStringSubmatch(raw); match != nil && !local {
		// Only the `git` user is the address's form, and any other user or a password is counted.
		return locate(kindGit, match[2], clean && match[1] == "git" && !strings.Contains(raw, "?"))
	}
	if !hasScheme {
		return resolution{}, clean
	}
	kind, target := kindRemote, raw
	if after, found := strings.CutPrefix(scheme, "git+"); found {
		scheme, kind, target = after, kindGit, raw[len("git+"):]
	}
	switch scheme {
	case "git", "ssh":
		kind = kindGit
	case "http", "https":
	case "file":
		// A `file:` location is on this disk, and a `git+file:` one is a repository on this disk,
		// which is git. Neither reports a host. A query the format writes, such as uv's on a local
		// git source, is not counted, and any other query or any userinfo is.
		if kind != kindGit {
			kind = kindLocal
		}
		parsed, err := url.Parse(target)
		if err != nil {
			return resolution{Kind: kind}, clean && !strings.Contains(raw, "?") && !hasUserinfo(target)
		}
		return resolution{Kind: kind}, clean && parsed.User == nil && queryClean(parsed, allowQuery)
	default:
		// Another scheme, such as Subversion's `svn://`, reports no host, and its userinfo and any
		// query are counted.
		beforeFragment, _, _ := strings.Cut(target, "#")
		return resolution{}, clean && !hasUserinfo(target) && !strings.Contains(beforeFragment, "?")
	}
	if zeroLedPort(target) {
		return resolution{}, false
	}
	parsed, err := url.Parse(target)
	if err != nil {
		// A location Go's parser refuses, such as one with pipenv's `${USER}` placeholders in its
		// userinfo, still names its host after the last `@` of its authority, and is not clean.
		return locate(kind, authorityHost(target), false)
	}
	urlClean := queryClean(parsed, allowQuery)
	if parsed.User != nil {
		_, hasPassword := parsed.User.Password()
		if hasPassword || parsed.User.Username() != "git" || !secretFree(parsed.User.String()) {
			urlClean = false
		}
	}
	return locate(kind, parsed.Host, clean && urlClean)
}

// queryClean reports whether a URL has no query, or only one that allowQuery accepts and the
// broad credential check leaves unchanged.
func queryClean(parsed *url.URL, allowQuery func(url.Values) bool) bool {
	if parsed.ForceQuery || !secretFree(parsed.RawQuery) {
		return false
	}
	if parsed.RawQuery == "" {
		return true
	}
	query, err := url.ParseQuery(parsed.RawQuery)
	return err == nil && allowQuery != nil && allowQuery(query)
}

// zeroLedPort reports whether a URL's authority has a port that starts with `0`, such as
// `example.com:080`. urllib3's `parse_url`, which pip fetches with, stores the port as an integer
// and fetches port 80, so the host as written is not the one fetched, and the kind and host of
// such a location are withheld rather than rewritten.
func zeroLedPort(location string) bool {
	host := authorityHost(location)
	colon := strings.LastIndexByte(host, ':')
	return colon >= 0 && !strings.Contains(host[colon:], "]") && strings.HasPrefix(host[colon+1:], "0")
}

// authorityHost returns the host and port of a URL's authority, without the userinfo before its
// last `@`, or "" when it has none. It is also "" for an authority with a `\`, which urllib3's
// parser, which pip fetches with, reads as the end of the authority, and Python's urlsplit and
// git do not, so which host is fetched is not known.
func authorityHost(location string) string {
	authority := urlAuthority(location)
	if strings.IndexByte(authority, '\\') >= 0 {
		return ""
	}
	return authority[strings.LastIndexByte(authority, '@')+1:]
}

// hasUserinfo reports whether a URL's authority has userinfo before an `@`.
func hasUserinfo(location string) bool {
	return strings.Contains(urlAuthority(location), "@")
}

// urlAuthority returns a URL's authority: the part after the `//` that directly follows its
// scheme's `:`, up to the first `/`, `?` or `#`, or "" when the scheme is not followed by `//`, so
// a `//` later in the path is never read as one.
func urlAuthority(location string) string {
	_, rest, _ := strings.Cut(location, ":")
	rest, found := strings.CutPrefix(rest, "//")
	if !found {
		return ""
	}
	if end := strings.IndexAny(rest, "/?#"); end >= 0 {
		rest = rest[:end]
	}
	return rest
}

// localLocation is a path on this disk, which reports a kind and no host, and is ok unless it is
// longer than this table reads or has a known credential format.
func localLocation(raw string) (resolution, bool) {
	return resolution{Kind: kindLocal}, len(raw) <= maxLocationLen && credentialFree(raw)
}

// secretFree reports whether the broad credential check, redact.Secret, leaves a part unchanged.
func secretFree(part string) bool { return redact.Secret(part) == part }

// locate builds the resolution for a host. A host that fails its check, an uppercase one or an
// IPv6 literal included, is left out and counted, and the kind is still reported.
func locate(kind, host string, clean bool) (resolution, bool) {
	if !validHost(host) {
		return resolution{Kind: kind}, false
	}
	return resolution{Kind: kind, Host: host}, clean
}

// candidate is what a format's parser read for one entry, with its hashes and groups already
// checked.
type candidate struct {
	name, version string
	// location is how the package is fetched, already read by the format's rules, and
	// locationOK is false when part of it was withheld. identity is the location as written,
	// which tells apart two artifacts with the same name and version from different git commits,
	// URLs or directories. index is the index a package came from, which tells apart two with no
	// hash that passes, served by two indexes on one host. Neither is reported.
	location       resolution
	locationOK     bool
	identity       string
	index          string
	hashes         checkedList
	relationship   string
	dependencyType string
	groups         checkedList
	// declarationWithheld is true when a declaration that may or may not name this package would
	// change its relationship, dependency type or groups, which are then not reported.
	// relationshipWithheld and typeWithheld are true when that cleared the relationship or the
	// dependency type, which another record of the entry then does not decide unless it is the
	// highest.
	declarationWithheld  bool
	relationshipWithheld bool
	typeWithheld         bool
	// unchecked is true when the tool may refuse the file over one of the package's values that
	// this table does not check.
	unchecked bool
	// artifactKinds is what the package's record gives for the artifact_kinds column, and
	// artifactsWithheld is true when the file records one this table does not decide.
	artifactKinds     artifactKinds
	artifactsWithheld bool
}

// checkedList is a list of hashes or group names after their checks: the values that pass, each
// copied, whether any value was dropped, and whether the file had any value at all. For hashes,
// key is a digest of the sorted values, so two records with the same hashes in another order are
// one artifact. A parser checks a list once and can give it to many candidates, which only read
// it.
type checkedList struct {
	values   []string
	dropped  bool
	recorded bool
	key      string
}

// checkHashes returns the hashes that pass their check, in file order and without repeats, each
// copied. A digest is compared by its bytes, so one written in either case is one hash, and the
// first spelling is kept. Past maxHashesPerEntry the rest are not reported and the list counts
// as dropped, while the key that tells two artifacts apart covers every valid hash.
func checkHashes(raw []string) checkedList {
	checked := checkedList{recorded: len(raw) > 0}
	// The map grows with the valid hashes only, so a long list of invalid ones allocates none.
	seen := map[string]struct{}{}
	var keys []string
	for _, hash := range raw {
		if !validHash(hash) {
			checked.dropped = true
			continue
		}
		key := strings.ToLower(hash)
		if _, repeat := seen[key]; repeat {
			continue
		}
		// The key covers every valid hash, so two lists that differ only past the reported
		// ones are told apart.
		seen[key] = struct{}{}
		keys = append(keys, key)
		if len(checked.values) == maxHashesPerEntry {
			checked.dropped = true
			continue
		}
		checked.values = append(checked.values, strings.Clone(hash))
	}
	if len(checked.values) > 0 {
		sorted := slices.Sorted(slices.Values(keys))
		sum := sha256.Sum256([]byte(strings.Join(sorted, ",")))
		checked.key = string(sum[:])
	}
	return checked
}

// checkGroups returns the group names that pass their check, sorted, without repeats and each
// copied. Past maxGroupsPerItem distinct names the rest are not kept and the list counts as
// dropped, and the names kept are the first in sorted order, so the result does not depend on the
// order of the records that give them.
func checkGroups(raw []string) checkedList {
	checked := checkedList{recorded: len(raw) > 0}
	var valid []string
	for _, group := range raw {
		if !validGroup(group) {
			checked.dropped = true
			continue
		}
		valid = append(valid, group)
	}
	slices.Sort(valid)
	valid = slices.Compact(valid)
	if len(valid) > maxGroupsPerItem {
		valid, checked.dropped = valid[:maxGroupsPerItem], true
	}
	for _, group := range valid {
		checked.values = append(checked.values, strings.Clone(group))
	}
	return checked
}

// unionGroups returns two checked group lists as one: the sorted union of their names, at most
// maxGroupsPerItem of them, dropped when either was or when the union is over the cap. A name in
// both counts once against the cap.
func unionGroups(first, second checkedList) checkedList {
	union := checkedList{dropped: first.dropped || second.dropped,
		recorded: first.recorded || second.recorded}
	switch {
	case len(second.values) == 0:
		union.values = first.values
	case len(first.values) == 0:
		union.values = second.values
	default:
		union.values = slices.Compact(slices.Sorted(slices.Values(slices.Concat(first.values,
			second.values))))
	}
	if len(union.values) > maxGroupsPerItem {
		union.values, union.dropped = union.values[:maxGroupsPerItem], true
	}
	return union
}

// The value classes a listed entry counts once each when one of its values is dropped.
const (
	droppedLocation = iota
	droppedHashes
	droppedGroups
	droppedDeclaration
	droppedArtifacts
	droppedClasses
)

// collector gathers a file's entries: it applies every grammar, the credential check and the
// per-file cap, and merges two records of one artifact into one entry. counted has, for each
// entry, the value classes already counted in DroppedValues.
type collector struct {
	result          parseResult
	lockfileVersion string
	byKey           map[string]int
	counted         [][droppedClasses]bool
	declared        []entryDeclaration
}

// entryDeclaration is whether a record of an entry withheld its relationship or dependency type.
type entryDeclaration struct {
	relationshipWithheld, typeWithheld bool
	// artifacts is the kinds the first record that gave them gave, with artifactsGiven set once
	// one has, and artifactsWithheld set when a record withheld them or two records gave
	// different ones. The flags share the byte, so the struct stays three bytes for each entry.
	artifacts artifactKinds
}

// The flags of entryDeclaration.artifacts, above the bits of any kinds.
const (
	artifactsGiven artifactKinds = 1 << (6 + iota)
	artifactsWithheld
)

// newCollector returns a collector for a file of the given format version, which is copied, as a
// value the decoder returns can be part of the whole file, which a row would otherwise keep in
// memory until the query ends.
func newCollector(lockfileVersion string) *collector {
	return &collector{lockfileVersion: strings.Clone(lockfileVersion), byKey: make(map[string]int)}
}

// drop counts an entry that is not listed. Past the per-file cap nothing more is counted, as
// nothing more is listed.
func (gathered *collector) drop() {
	if !gathered.result.Truncated {
		gathered.result.Dropped++
	}
}

// countDropped counts each value class of an entry that had a value dropped, once for the entry
// whichever of its records the value came from.
func (gathered *collector) countDropped(index int, dropped [droppedClasses]bool) {
	for class, isDropped := range dropped {
		if isDropped && !gathered.counted[index][class] {
			gathered.counted[index][class] = true
			gathered.result.DroppedValues++
		}
	}
}

// add checks a candidate and lists it. An entry is one artifact: the name, version, kind, host,
// the location as written and the set of hashes that pass their check. Two records of one
// artifact, as Pipfile.lock writes a package in both `default` and `develop`, are one entry, which
// takes the most direct relationship, the broadest dependency type, or none when a record withheld
// it and no record gives direct_root or prod, every group up to the cap, the first record's hash
// order, hashes_recorded when any record has a hash, and the artifact kinds when every record
// gives the same ones. A dropped value is counted once for a listed entry: its location, its hash
// list, its group list and its artifact kinds, each once, whichever record it came from. Once the
// file is truncated a record of a listed entry is still merged into it, and a record of another
// entry is not listed.
func (gathered *collector) add(found candidate) {
	if !validName(found.name) || !validVersion(found.version) {
		gathered.drop()
		return
	}
	location := found.location
	if location.Kind == kindLocal {
		location.Host = ""
	}
	identity := ""
	if found.identity == "" && len(found.hashes.values) == 0 {
		found.identity = found.index
	}
	if found.identity != "" {
		sum := sha256.Sum256([]byte(found.identity))
		identity = string(sum[:])
	}
	key := strings.Join([]string{found.name, found.version, location.Kind, location.Host, identity,
		found.hashes.key}, "\x00")
	index, seen := gathered.byKey[key]
	if !seen && (gathered.result.Truncated || len(gathered.result.Entries) >= maxEntriesPerFile) {
		gathered.result.Truncated = true
		return
	}
	if !seen {
		// A value read from the file can be part of a longer string, which a listed entry would
		// otherwise keep in memory until the query ends, so each is copied.
		index = len(gathered.result.Entries)
		gathered.byKey[key] = index
		gathered.result.Entries = append(gathered.result.Entries, lockEntry{
			Name: strings.Clone(found.name), Version: strings.Clone(found.version),
			LockfileVersion: gathered.lockfileVersion, Kind: location.Kind,
			Host: strings.Clone(location.Host), ArtifactKinds: found.artifactKinds,
			Hashes: found.hashes.values})
		gathered.counted = append(gathered.counted, [droppedClasses]bool{})
		gathered.declared = append(gathered.declared, entryDeclaration{})
	}
	merged := &gathered.result.Entries[index]
	// A record that withheld its relationship or dependency type may have had any, so once one
	// has, the entry reports only the highest, which a record that gives it decides.
	declared := &gathered.declared[index]
	declared.relationshipWithheld = declared.relationshipWithheld || found.relationshipWithheld
	declared.typeWithheld = declared.typeWithheld || found.typeWithheld
	if relationshipRank[found.relationship] > relationshipRank[merged.Relationship] {
		merged.Relationship = found.relationship
	}
	if dependencyTypeRank[found.dependencyType] > dependencyTypeRank[merged.DependencyType] {
		merged.DependencyType = found.dependencyType
	}
	if declared.relationshipWithheld && merged.Relationship != relationshipDirectRoot {
		merged.Relationship = ""
	}
	if declared.typeWithheld && merged.DependencyType != dependencyTypeProd {
		merged.DependencyType = ""
	}
	// A record that withheld its artifact kinds, or gives other ones than another record of the
	// entry gives, leaves the entry's withheld, counted once, in whichever order the records come.
	conflict := false
	if !found.artifactsWithheld {
		given := declared.artifacts &^ artifactsWithheld
		conflict = given&artifactsGiven != 0 && given != found.artifactKinds|artifactsGiven
		if given&artifactsGiven == 0 {
			declared.artifacts |= found.artifactKinds | artifactsGiven
		}
	}
	artifactsDropped := conflict || found.artifactsWithheld
	if artifactsDropped {
		declared.artifacts |= artifactsWithheld
	}
	merged.ArtifactKinds = declared.artifacts &^ (artifactsGiven | artifactsWithheld)
	if declared.artifacts&artifactsWithheld != 0 {
		merged.ArtifactKinds = 0
	}
	groups := unionGroups(checkedList{values: merged.Groups}, found.groups)
	merged.Groups = groups.values
	merged.HashesRecorded = merged.HashesRecorded || found.hashes.recorded
	gathered.countDropped(index, [droppedClasses]bool{droppedLocation: !found.locationOK,
		droppedHashes: found.hashes.dropped, droppedGroups: groups.dropped,
		droppedDeclaration: found.declarationWithheld, droppedArtifacts: artifactsDropped})
}

// The order in which a merged entry's relationship and dependency type are chosen: a package any
// record of which the root declares is direct_root, then direct_workspace and indirect, and one
// any record of which is a production dependency is prod, before optional and dev.
var (
	relationshipRank = map[string]int{"": 0, relationshipIndirect: 1, relationshipDirectWorkspace: 2,
		relationshipDirectRoot: 3}
	dependencyTypeRank = map[string]int{"": 0, dependencyTypeDev: 1, dependencyTypeOptional: 2,
		dependencyTypeProd: 3}
)

// finish returns the result with its entries sorted by name, version, kind and host, so the order
// depends on the file's content and not on map iteration.
func (gathered *collector) finish() parseResult {
	entries := gathered.result.Entries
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
		return left.Host < right.Host
	})
	return gathered.result
}

// recordBudget counts the raw records and declared names a parser has read from one file, with
// spent set when either ran out and recordsSpent when records did.
type recordBudget struct {
	records, names      int
	spent, recordsSpent bool
}

// record reports whether one more package record may be read.
func (budget *recordBudget) record() bool {
	if budget.records >= maxRecordsPerFile {
		budget.spent, budget.recordsSpent = true, true
		return false
	}
	budget.records++
	return true
}

// name reports whether one more declared name may be kept.
func (budget *recordBudget) name() bool {
	if budget.names >= maxRecordsPerFile {
		budget.spent = true
		return false
	}
	budget.names++
	return true
}

// mark records in result that the file had more records or names than were read.
func (budget *recordBudget) mark(result *parseResult) {
	if budget.spent {
		result.Truncated, result.RecordCapReached = true, true
	}
}

// pep440Key returns a version in one spelling for every spelling PEP 440 defines as equal, as uv's
// `Version` compares them: no leading `v`, numbers without leading zeros, trailing zeros of the
// release dropped, `alpha`, `beta`, `c`, `pre` and `preview` as `a`, `b` and `rc`, an implicit
// pre-release, post-release or development number as 0, and the local label in lowercase with `.`
// separators. A value that is not a version is returned as written.
func pep440Key(version string) string {
	parts := versionPartsRe.FindStringSubmatch(version)
	if parts == nil {
		return version
	}
	number := func(digits string) string {
		trimmed := strings.TrimLeft(digits, "0")
		if trimmed == "" {
			return "0"
		}
		return trimmed
	}
	// The key is written a segment at a time, so a long release or local label is not copied into
	// a slice. A run of zero release segments is written only when a nonzero one follows, so the
	// trailing zeros are dropped, while the first segment is always kept.
	// The key is at most a few bytes longer than the version: an implicit epoch or number, and
	// `.post` for `-`, are the most it adds.
	var key strings.Builder
	key.Grow(len(version) + 32)
	key.WriteString(number(parts[1]))
	key.WriteByte('!')
	first, zeros := true, 0
	for segment := range strings.SplitSeq(parts[2], ".") {
		segment = number(segment)
		switch {
		case first:
			key.WriteString(segment)
			first = false
		case segment == "0":
			zeros++
		default:
			for range zeros {
				key.WriteString(".0")
			}
			key.WriteByte('.')
			key.WriteString(segment)
			zeros = 0
		}
	}
	if parts[3] != "" {
		letter := map[string]string{"alpha": "a", "a": "a", "beta": "b", "b": "b"}[strings.ToLower(parts[3])]
		if letter == "" {
			letter = "rc"
		}
		key.WriteString(letter + number(parts[4]))
	}
	switch {
	case parts[5] != "":
		key.WriteString(".post" + number(parts[5]))
	case parts[6] != "":
		key.WriteString(".post" + number(parts[7]))
	}
	if parts[8] != "" {
		key.WriteString(".dev" + number(parts[9]))
	}
	if parts[10] != "" {
		separator := byte('+')
		// A local segment of digits that fits 64 bits compares as a number, and any other as
		// text, leading zeros kept (`parse_local` in crates/uv-pep440/src/version.rs).
		for segment := range strings.FieldsFuncSeq(strings.ToLower(parts[10]), func(char rune) bool {
			return char == '-' || char == '_' || char == '.'
		}) {
			// The digit check comes first, so a letter segment costs no conversion error.
			if asciiDigits(segment) {
				if _, err := strconv.ParseUint(segment, 10, 64); err == nil {
					segment = number(segment)
				}
			}
			key.WriteByte(separator)
			key.WriteString(segment)
			separator = '.'
		}
	}
	return key.String()
}

// asciiDigits reports whether text is one or more ASCII digits.
func asciiDigits(text string) bool {
	if text == "" {
		return false
	}
	for index := 0; index < len(text); index++ {
		if text[index] < '0' || text[index] > '9' {
			return false
		}
	}
	return true
}

// tomlLimits scans a TOML document once, outside strings and comments, and returns the first limit
// it passes, or 0: maxTOMLDepth when its arrays and inline tables nest deeper, maxTOMLKeyDots when
// a dotted key has more dots, and maxTOMLValues when it has more keys, key parts, array
// separators, inline tables and table headers, counting `=`, `.`, `,`, `[` and `{`. It runs
// before the document is decoded, so a crafted file is refused in one linear pass that keeps
// nothing. The decoder builds a table for each part of a dotted key or table header and walks the
// key's path again for each part, so the dots are both counted and bounded per key. A dot in a
// number or a date counts too, which uv and Poetry do not write outside strings. A multi-line
// string's closing delimiter is the last three quotes of a run of three to five, as TOML allows
// one or two quotes before it, so a bracket after it is counted. A single-line string ends at its
// closing quote or at the end of the line, so a bracket the scan wrongly takes as inside an
// unclosed string is one the decoder refuses anyway.
func tomlLimits(data []byte) int {
	depth, values, keyDots := 0, 0, 0
	for index := 0; index < len(data); index++ {
		char := data[index]
		switch char {
		case '#':
			for index < len(data) && data[index] != '\n' {
				index++
			}
			keyDots = 0
		case '"', '\'':
			index = skipTOMLString(data, index)
		case '[', '{':
			depth++
			values++
			keyDots = 0
			if depth > maxTOMLDepth {
				return maxTOMLDepth
			}
		case ']', '}':
			if depth > 0 {
				depth--
			}
			keyDots = 0
		case '=', ',':
			values++
			keyDots = 0
		case '\n':
			keyDots = 0
		case '.':
			values++
			keyDots++
			if keyDots > maxTOMLKeyDots {
				return maxTOMLKeyDots
			}
		}
		if values > maxTOMLValues {
			return maxTOMLValues
		}
	}
	return 0
}

// maxTOMLDecodeBytes bounds what decoding a TOML lock file may allocate, as tomlDecodeBytes
// estimates it before the file is decoded. The estimate is an upper bound on what BurntSushi/toml
// v1.6.0 allocates, so no file that passes allocates more. apache/airflow's uv.lock, 3.3 MB and
// the largest of 42 real lock files measured, is estimated at about 120 MiB and allocates about
// 52 MiB to decode.
const maxTOMLDecodeBytes = 256 << 20

// What the decoder allocates, as tomlDecodeBytes charges it. Every key, table header, inline table
// and value array makes the decoder build its full path, the parts above it and its own, as a new
// string, sized at 25 bytes a part, up to 32 with the allocator's size classes, and grown as it is
// written (`Key.String`), up to about six
// times the path's bytes when long parts outgrow that size, and up to 24 times for the bytes of a
// quoted part, which is escaped again, up to three times as long for a TOML 1.1 `\e`, and copied.
// Each also copies the path into slices of 16 bytes a part, and makes map entries, maps and slices
// of a fixed size. A value costs by its kind: a date or time is tried against up to seven layouts,
// each failure an error, a float is split and rewritten, and a bare word other than a number is
// collected rune by rune, four bytes each, and named in an error.
const (
	tomlPartBytes        = 32
	tomlPathByteCost     = 6
	tomlQuotedByteCost   = 24
	tomlSliceBytes       = 64
	tomlEscapedByteCost  = 8
	tomlFileByteCost     = 5
	tomlBaseBytes        = 16 << 10
	tomlLineBytes        = 32
	tomlHeaderBytes      = 1000
	tomlKeyBytes         = 900
	tomlInlineTableBytes = 700
	tomlArrayBytes       = 200
	tomlElementBytes     = 64
	tomlScalarBytes      = 128
	tomlFloatBytes       = 192
	tomlDatetimeBytes    = 1024
	tomlValueByteCost    = 16
	tomlWordByteCost     = 48
	tomlFloatByteCost    = 80
)

// tomlPath is a key path as the decoder's string building costs it: the bytes it allocates to
// build the path once, and its parts.
type tomlPath struct{ cost, parts int }

// tomlDecodeBytes scans a TOML document once, outside strings and comments, and returns an upper
// bound on what BurntSushi/toml v1.6.0 allocates to decode it, or a number above
// maxTOMLDecodeBytes as soon as the bound passes it. It follows the decoder's parser
// (`parser.topLevel`, `valueArray`, `valueInlineTable`, `addContext`, `setValue` and `setType`),
// which builds a path's string each time it records or looks up a key:
//   - a table header with k parts: once for its type and up to four times for each part above
//     it, which it marks as an implied table, looks up and unmarks, so 4k-3 times.
//   - a key with m parts, under the header, inline table or array it is in: the same 4m-3 times.
//   - an inline table or value array directly after its key: four times, once to mark it and
//     three times when the key's value replaces the mark, and once as an element of an array.
//
// Each adds tomlSliceBytes a part for the path's slices and a fixed size for its maps and entries.
// The file is copied about five times as it is read, and split into lines for an error's
// position, a basic string with a backslash, and every multi-line basic string, is rebuilt as its
// escapes are replaced, and each value is charged by its kind (tomlValueBytes). It runs after
// tomlLimits, which bounds the nesting it follows. A table header is a `[` or `[[` at the start of
// a line outside any value.
func tomlDecodeBytes(data []byte) int {
	var contexts []tomlPath
	// inArray is, for each context, whether it is a value array, whose elements are values, or an
	// inline table, whose entries start with a key.
	var inArray []bool
	var header, lastKey tomlPath
	// blank counts the white space outside strings since keyStart or headerStart, which is not
	// part of the key the decoder builds.
	keyStart, dots, quoted, blank := 0, 0, 0, 0
	lines := bytes.Count(data, []byte("\n"))
	total := tomlBaseBytes + tomlFileByteCost*len(data) + tomlLineBytes*lines
	lineStart, afterEquals, inHeader, headerStart, valueStart := true, false, false, 0, false
	context := func() tomlPath {
		if len(contexts) == 0 {
			return header
		}
		return contexts[len(contexts)-1]
	}
	// path is the cost of the key or header from start to end, with its dots and quoted bytes.
	path := func(start, end int) tomlPath {
		bare := max(end-start-quoted-blank, 0)
		return tomlPath{tomlPathByteCost*bare + tomlQuotedByteCost*quoted +
			tomlPartBytes*(dots+1), dots + 1}
	}
	// charge adds a path built times times, and its slices: a key or header of k parts, built
	// 4k-3 times, copies its context into up to three new slices for each implied table
	// (`addImplicitContext`) and three more for itself.
	charge := func(at tomlPath, times int) {
		total += times*at.cost + tomlSliceBytes*(1+times/4)*at.parts
	}
	// open charges a value array or inline table, built four times directly after its key and
	// once as an element of an array, and makes its path the context of the values inside it.
	open := func(fixed int, array bool) {
		at, times := context(), 1
		if afterEquals {
			at, times = lastKey, 4
		}
		total += fixed
		charge(at, times)
		contexts, inArray = append(contexts, at), append(inArray, array)
		afterEquals, valueStart = false, array
	}
	closeContext := func() {
		if len(contexts) > 0 {
			contexts, inArray = contexts[:len(contexts)-1], inArray[:len(inArray)-1]
		}
		valueStart = false
	}
	for index := 0; index < len(data) && total <= maxTOMLDecodeBytes; index++ {
		switch char := data[index]; char {
		case ' ', '\t', '\r':
			blank++
			continue
		case '\n':
			blank++
			if len(contexts) == 0 {
				keyStart, dots, quoted, blank = index+1, 0, 0, 0
			}
			lineStart, afterEquals = true, false
			continue
		case '#':
			// A comment is not part of the key the decoder builds, as white space is not.
			start := index
			for index+1 < len(data) && data[index+1] != '\n' {
				index++
			}
			blank += index - start + 1
			continue
		case '"', '\'':
			end := skipTOMLString(data, index)
			length := min(end+1, len(data)) - index
			quoted += length
			multiline := bytes.HasPrefix(data[index:], []byte(`"""`))
			if char == '"' && (multiline || bytes.IndexByte(data[index:index+length], '\\') >= 0) {
				total += tomlEscapedByteCost * length
			}
			if valueStart {
				total += tomlScalarBytes
			}
			index, afterEquals, valueStart = end, false, false
		case '[':
			if len(contexts) == 0 && lineStart {
				inHeader = true
				if index+1 < len(data) && data[index+1] == '[' {
					index++
				}
				headerStart, dots, quoted, blank = index+1, 0, 0, 0
			} else {
				open(tomlArrayBytes, true)
			}
		case ']':
			if inHeader {
				header, inHeader = path(headerStart, index), false
				total += tomlHeaderBytes
				charge(header, 4*dots+1)
				if index+1 < len(data) && data[index+1] == ']' {
					index++
				}
			} else {
				closeContext()
			}
		case '{':
			open(tomlInlineTableBytes, false)
			keyStart, dots, quoted, blank = index+1, 0, 0, 0
		case '}':
			closeContext()
		case ',':
			total += tomlElementBytes
			keyStart, dots, quoted, blank = index+1, 0, 0, 0
			afterEquals = false
			valueStart = len(inArray) > 0 && inArray[len(inArray)-1]
		case '.':
			dots++
			afterEquals = false
		case '=':
			own, above := path(keyStart, index+1), context()
			lastKey = tomlPath{above.cost + own.cost, above.parts + own.parts}
			total += tomlKeyBytes
			charge(lastKey, 4*dots+1)
			afterEquals, valueStart = true, true
		default:
			if valueStart {
				// A bare value: a number, date, time, boolean or a word the decoder refuses. A
				// date or time runs on through spaces, as the lexer reads one (`lexDatetime`).
				end := index
				if tomlDatetime(data[index:]) {
					for end < len(data) && (data[end] >= '0' && data[end] <= '9' ||
						bytes.IndexByte([]byte("-:Tt .Zz+"), data[end]) >= 0) {
						end++
					}
				}
				for end < len(data) && bytes.IndexByte([]byte(" \t\r\n,]}#"), data[end]) < 0 {
					end++
				}
				total += tomlValueBytes(data[index:end])
				index, valueStart = end-1, false
			}
			afterEquals = false
		}
		lineStart = false
	}
	return total
}

// tomlDatetime reports whether a bare value is read as a date or time: digits followed by a `-`
// or `:` (`lexNumberOrDate`).
func tomlDatetime(value []byte) bool {
	digits := 0
	for digits < len(value) && value[digits] >= '0' && value[digits] <= '9' {
		digits++
	}
	return digits > 0 && digits < len(value) && (value[digits] == '-' || value[digits] == ':')
}

// tomlValueBytes returns what the decoder allocates for one bare value, by its kind as the lexer
// reads it: a word starting with a letter, which is `true`, `false`, `inf` or `nan` or an error
// that collects it rune by rune, a date or time, a float, which has a `.`, an exponent or a
// letter, and an integer. The bytes it is charged for are an upper bound on the token the lexer
// reads, as a scan to the next space or delimiter, or through spaces for a date or time.
func tomlValueBytes(token []byte) int {
	first, length := token[0], len(token)
	switch {
	case first >= 'a' && first <= 'z' || first >= 'A' && first <= 'Z' || first >= 0x80:
		return tomlFloatBytes + tomlWordByteCost*length
	case tomlDatetime(token):
		return tomlDatetimeBytes + tomlWordByteCost*length
	case bytes.ContainsAny(token, ".eEinaf"):
		return tomlFloatBytes + tomlFloatByteCost*length
	}
	return tomlScalarBytes + tomlValueByteCost*length
}

// skipTOMLString returns the index of the last byte of the string that starts at index: a basic
// string, with backslash escapes, or a literal string, each single-line or multi-line.
func skipTOMLString(data []byte, index int) int {
	quote := data[index]
	escapes := quote == '"'
	if index+2 < len(data) && data[index+1] == quote && data[index+2] == quote {
		for position := index + 3; position < len(data); position++ {
			if escapes && data[position] == '\\' {
				position++
				continue
			}
			if data[position] != quote {
				continue
			}
			run := 0
			for position+run < len(data) && data[position+run] == quote {
				run++
			}
			if run >= 3 {
				return position + run - 1
			}
			position += run - 1
		}
		return len(data)
	}
	for position := index + 1; position < len(data); position++ {
		switch data[position] {
		case '\\':
			if escapes {
				position++
			}
		case quote, '\n':
			return position
		}
	}
	return len(data)
}

// decodeTOML checks a TOML lock file's nesting, value count and estimated decode allocation and
// decodes it into a generic document, or returns the result that refuses it: not TOML, or a
// date-time offset the tools refuse (tomlDatetimes), is malformed, with the line of the first
// syntax error or of that value, a number past the decoder's range is NumberUnreadable, and a
// file past a pre-scan limit or the estimate is TooManyValues. A second of 60 and a date or
// date-time in year 0000 are refused, as Python's tomllib, tomli and tomlkit refuse them. When
// tomlDatetimes stops at maxTOMLDepth, the decoder's refusal is returned when it refuses the file,
// and the file is TooManyValues when the decoder accepts it or when the stopped scan had begun a
// leap second copy.
func decodeTOML(data []byte) (map[string]any, parseResult, bool) {
	document, _, refused, ok := decodeTOMLKeys(data, false)
	return document, refused, ok
}

// decodeTOMLKeys is decodeTOML that also returns the decoder's metadata, whose key list is in
// document order, and, when leapSeconds is set, reads a second of 60 as uv's toml_datetime does.
func decodeTOMLKeys(data []byte, leapSeconds bool) (map[string]any, toml.MetaData, parseResult, bool) {
	// uv, Poetry and pipenv read the file as UTF-8 and refuse other bytes, which a UTF-16 byte
	// order mark is. The decoder reads past a leading UTF-8 mark (`parser.parse`), as uv's TOML
	// lexer does, so the scans start where it does, and a table header after the mark is at the
	// start of a line.
	if !utf8.Valid(data) {
		return nil, toml.MetaData{}, parseResult{Malformed: true}, false
	}
	// TOML ends a line with LF or CRLF only, and uv's toml crate and Poetry's tomllib refuse a
	// carriage return that is not part of CRLF anywhere in a file, while the decoder ends a
	// comment at one and the scans below do not, so such a file is refused before either runs.
	// A syntax error on an earlier line comes first in the tools' report and is not looked for,
	// so the line is given only when the carriage return is on the first line.
	if at := bareCR(data); at >= 0 {
		refused := parseResult{Malformed: true}
		if bytes.IndexByte(data[:at], '\n') < 0 {
			refused.ErrorLine = 1
		}
		return nil, toml.MetaData{}, refused, false
	}
	scanned := bytes.TrimPrefix(data, utf8BOM)
	// A file past a limit may still be one the tool reads, so it is never called malformed.
	if limit := tomlLimits(scanned); limit != 0 {
		return nil, toml.MetaData{}, parseResult{TooManyValues: true, ValueLimit: limit}, false
	}
	cost := tomlDecodeBytes(scanned)
	if cost > maxTOMLDecodeBytes {
		return nil, toml.MetaData{}, parseResult{TooManyValues: true, ValueLimit: maxTOMLDecodeBytes}, false
	}
	// The decoder takes an offset hour of 24 and a minute of 60, which every tool refuses, and,
	// for uv.lock, refuses a leap second that uv takes, so it reads a copy where such a second is
	// 59, which costs one more copy of the file. The mark, if any, is put back in front of the
	// copy, so that a second mark after it is still refused, as the decoder skips only one, which
	// costs a second copy.
	refusedAt, copied, passed := tomlDatetimes(scanned, leapSeconds)
	source := data
	if copied != nil {
		copies := len(copied)
		if len(scanned) != len(data) {
			copies += len(data)
		}
		if cost+copies > maxTOMLDecodeBytes {
			return nil, toml.MetaData{}, parseResult{TooManyValues: true, ValueLimit: maxTOMLDecodeBytes}, false
		}
		// A scan that stopped at a limit did not rewrite the leap seconds after it.
		if passed != 0 {
			return nil, toml.MetaData{}, parseResult{TooManyValues: true, ValueLimit: passed}, false
		}
		source = copied
		if len(scanned) != len(data) {
			source = append(data[:len(data)-len(scanned):len(data)-len(scanned)], copied...)
		}
	}
	refusedLine := 0
	if refusedAt >= 0 {
		refusedLine = 1 + bytes.Count(scanned[:refusedAt], []byte("\n"))
	}
	var document map[string]any
	meta, err := toml.Decode(string(source), &document)
	if err != nil {
		result := parseResult{Malformed: true}
		var parseErr toml.ParseError
		if errors.As(err, &parseErr) {
			result.ErrorLine = parseErr.Position.Line
			// At the end of the input the lexer reports the last byte as the error's start and,
			// for an error such as an escape cut short, the line before the one it is on
			// (`errorPrevLine`), so the line is taken from that byte, which the decoder counts
			// from past the byte order mark.
			if start := parseErr.Position.Start; start == len(scanned)-1 {
				result.ErrorLine = 1 + bytes.Count(scanned[:start], []byte("\n"))
			}
			// The decoder stops at the first error, so the file up to the number is TOML.
			if strings.HasSuffix(parseErr.Message, " is out of range for int64") ||
				strings.HasSuffix(parseErr.Message, " is out of range for float64") {
				result.Malformed, result.NumberUnreadable = false, true
			}
		}
		// A refused offset before the error is the one the tool refuses the file at. Beside a
		// number the decoder cannot read, which the tool reads, the file is refused, but the
		// decoder has not read the text after the number, which may have a syntax error the tool
		// stops at first, so a refused offset on or after the number's line gives no line.
		switch {
		case refusedLine > 0 && (result.ErrorLine == 0 || refusedLine < result.ErrorLine):
			result = parseResult{Malformed: true, ErrorLine: refusedLine}
		case refusedLine > 0 && result.NumberUnreadable:
			result = parseResult{Malformed: true}
		}
		return nil, meta, result, false
	}
	// A scan that stopped at a limit did not read the rest of a document the decoder accepts.
	if passed != 0 {
		return nil, meta, parseResult{TooManyValues: true, ValueLimit: passed}, false
	}
	if refusedLine > 0 {
		return nil, meta, parseResult{Malformed: true, ErrorLine: refusedLine}, false
	}
	return document, meta, parseResult{}, true
}

// bareCR returns the offset of the first carriage return in data that is not followed by a line
// feed, or -1 when there is none.
func bareCR(data []byte) int {
	for offset := 0; ; {
		index := bytes.IndexByte(data[offset:], '\r')
		if index < 0 {
			return -1
		}
		offset += index
		if offset+1 == len(data) || data[offset+1] != '\n' {
			return offset
		}
		offset++
	}
}

// tableList returns a TOML value that is an array of tables, written as `[[name]]` sections or as
// an inline array of inline tables, and reports whether it is one. An absent value is an empty
// list.
func tableList(value any) ([]map[string]any, bool) {
	switch typed := value.(type) {
	case nil:
		return nil, true
	case []map[string]any:
		return typed, true
	case []any:
		tables := make([]map[string]any, 0, len(typed))
		for _, element := range typed {
			table, ok := element.(map[string]any)
			if !ok {
				return nil, false
			}
			tables = append(tables, table)
		}
		return tables, true
	}
	return nil, false
}

// stringList returns a TOML or JSON array of strings, and reports whether it is one. An absent
// value is an empty list.
func stringList(value any) ([]string, bool) {
	switch typed := value.(type) {
	case nil:
		return nil, true
	case []any:
		values := make([]string, 0, len(typed))
		for _, element := range typed {
			text, ok := element.(string)
			if !ok {
				return nil, false
			}
			values = append(values, text)
		}
		return values, true
	}
	return nil, false
}

// optionalString returns a value that is a string or absent, and reports whether it is one.
func optionalString(value any) (string, bool) {
	if value == nil {
		return "", true
	}
	text, ok := value.(string)
	return text, ok
}
