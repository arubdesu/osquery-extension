package bazel_modules

import (
	"bytes"
	"encoding/json"
	"hash/maphash"
	"math"
	"net/netip"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/macadmins/osquery-extension/pkg/redact"
)

// MODULE.bazel.lock is read as Bazel 7.2.0 to 10.0.0rc5 read it (BazelLockFileFunction.java,
// BazelLockFileValue.java and GsonTypeAdapterUtil.java in
// src/main/java/com/google/devtools/build/lib/bazel/bzlmod at 9.3.3, checked against 7.2.0,
// 8.9.0, 10.0.0rc4, 10.0.0rc5 and 11.0.0-pre.20261206.2):
//
//   - Bazel finds the version with the regular expression "lockFileVersion":\s*(\d+) on the
//     file's text and parses the digits with Integer.parseInt. A file with no match, or another
//     version than the Bazel's own, is ignored. A version that does not fit an int, or JSON Gson
//     cannot read into BazelLockFileValue, fails the build. Lock file version 11 is Bazel 7.2.0's,
//     28 is 8.9.0's, 9.3.3's and 10.0.0rc4's, 31 is 10.0.0rc5's, and 30 is the one
//     11.0.0-pre.20261028.2 to 11.0.0-pre.20261206.2 write. Bazel never compares that version with
//     the top-level lockFileVersion, which Gson reads with JsonReader.nextInt.
//   - registryFileHashes maps the URL of each registry file Bazel fetched to its SHA-256, 64 hex
//     digits in either case, or to "not found" when the file did not exist. Any other value fails
//     the build (OptionalChecksumTypeAdapter, DownloadCache.KeyType.SHA256), and so does a key
//     that appears twice, which Gson's map adapter refuses.
//   - A module's file URLs are <registry>/modules/<name>/<version>/MODULE.bazel and
//     .../source.json, with a / added after the registry only when it does not end with one
//     (IndexRegistry.constructUrl). Bazel fetches the source.json only of the version resolution
//     selected, as tryGetYankedVersionsFromLockfile's comment states, and the MODULE.bazel of every
//     version it considered.
//   - selectedYankedVersions maps <name>@<version> to the reason a selected version was yanked,
//     for versions the project allows. A key ModuleKey.fromString cannot parse fails the build.
//   - A missing or null registryFileHashes, selectedYankedVersions, moduleExtensions, facts or
//     factsVersions is an empty map. Gson's map adapter also reads a map from an array of
//     [key, value] arrays (MapTypeAdapterFactory.Adapter.read in Gson 2.9.0, which 7.2.0 pins,
//     and 2.11.0, which 9.3.3 pins), which Bazel never writes and this table does not read.
//
// Strict JSON is required, as encoding/json reads it. Gson's lenient reader also accepts forms
// Bazel never writes, such as comments, which this table reports as malformed.

// The lock file versions read: Bazel 7.2.0's to 10.0.0rc4's, 11 to 28, then 30, which the main
// branch writes from 19e27739ad, with non-ASCII text in facts encoded another way, and 31, which
// 10.0.0rc5 writes, with a map or an array for the repo names in moduleExtensionMetadata
// (GsonTypeAdapterUtil.REPO_NAME_MAPPING_TYPE_ADAPTER). This table checks neither difference. No
// Bazel writes 29, and 32, which the main branch writes from 9fa6df1b28, is in no release.
const (
	minLockfileVersion      = 11
	lastContiguousVersion   = 28
	elevenPrereleaseVersion = 30
	maxLockfileVersion      = 31
)

// readLockfileVersion reports whether this table reads lock files of version.
func readLockfileVersion(version int) bool {
	return (version >= minLockfileVersion && version <= lastContiguousVersion) ||
		version == elevenPrereleaseVersion || version == maxLockfileVersion
}

// buildMetadataVersion is the lock file version Bazel 7.2, whose Version keeps the build part in
// toString and equals, and 7.3 and 7.4, whose Version leaves it out, both write. A registry file
// URL with a build part, which only 7.2 writes, is counted in values_dropped.
const buildMetadataVersion = 11

// lastIntIdentifierVersion is the last lock file version a Bazel that parses a digits-only version
// identifier with Integer.parseInt writes: Bazel 7.2.0 to 7.5.0 write 11, 13 and, with
// --incompatible_use_plus_in_repo_names, 14, and 8.0.0 to 8.1.1 write 12, 16 and 18. Bazel 7.6 and
// 8.2.0 and later parse it with Long.parseUnsignedLong (Version.java), and so does every build
// that writes 20 or later, as the main branch moved to Long.parseUnsignedLong while it wrote 16.
const lastIntIdentifierVersion = 18

// maxEntriesPerFile bounds the module versions listed from one lock file, and maxRecordsPerFile
// the registry file hashes read from it.
const (
	maxEntriesPerFile = 10000
	maxRecordsPerFile = 4 * maxEntriesPerFile
)

// maxYankedPerFile bounds the selectedYankedVersions keys read from one lock file. Past it,
// whether two keys name one module version, which Bazel refuses, is not checked, so the file lists
// nothing.
const maxYankedPerFile = maxEntriesPerFile

// maxVersionLen and maxURLLen bound a version and a registry file URL this table reads.
const (
	maxVersionLen = 128
	maxURLLen     = 2048
	maxHostLen    = 253
)

// notFound is the hash value Bazel writes for a registry file that did not exist.
const notFound = "not found"

var (
	// lockfileVersionRe is LOCKFILE_VERSION_PATTERN, with Java's \s and \d, which match ASCII only.
	lockfileVersionRe = regexp.MustCompile(`"lockFileVersion":[ \t\n\x0B\f\r]*([0-9]+)`)
	// moduleNameRe is RepositoryName.VALID_MODULE_NAME.
	moduleNameRe = regexp.MustCompile(`^[a-z]([a-z0-9._-]*[a-z0-9])?$`)
	// moduleVersionRe is Version.PATTERN with the dot-separated identifiers it requires to be non-empty,
	// without a build part, which Version.toString leaves out of a URL. versionKeyRe allows one.
	moduleVersionRe = regexp.MustCompile(`^[a-zA-Z0-9]+(\.[a-zA-Z0-9]+)*(-[a-zA-Z0-9-]+(\.[a-zA-Z0-9-]+)*)?$`)
	versionKeyRe    = regexp.MustCompile(`^([a-zA-Z0-9.]+(?:-[a-zA-Z0-9.-]+)?)(?:\+[a-zA-Z0-9.-]+)?$`)
	hexSHA256Re     = regexp.MustCompile(`^[0-9a-fA-F]{64}$`)
	lowerSHA256Re   = regexp.MustCompile(`^[0-9a-f]{64}$`)
	hostRe          = regexp.MustCompile(
		`^[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?)*(?::[0-9]{1,5})?$`)
)

// nullableMembers are the BazelLockFileValue members that auto-value-gson 1.3.1's generated
// reader skips when null, as every other null member, leaving the empty map BazelLockFileValue's
// builder sets (BazelLockFileValue.java at 7.2.0, 8.7.0 and 9.3.3, AutoValueGsonExtension.java at
// 1.3.1). Members a version's reader does not have are skipped whatever their value.
var nullableMembers = []string{"registryFileHashes", "selectedYankedVersions", "moduleExtensions", "facts",
	"factsVersions"}

// moduleEntry is one registry module version a lock file records.
type moduleEntry struct {
	Name, Version string
	Selected      bool
	// SelectedUnknown is set when registryFileHashes was cut at maxRecordsPerFile with no
	// source.json read for this version, which may be past the cut.
	SelectedUnknown  bool
	Yanked           string
	RegistryHost     string
	ModuleFileSHA256 string
	SourceJSONSHA256 string
	LockfileVersion  int
}

// Listed reports whether the entry describes a module version.
func (entry moduleEntry) Listed() bool { return entry.Name != "" }

// lockResult is what the parser made of one lock file.
type lockResult struct {
	Entries     []moduleEntry
	Malformed   bool
	Unsupported bool
	NotModeled  bool
	// YankedTruncated is set when selectedYankedVersions has more keys than maxYankedPerFile.
	YankedTruncated bool
	Version         int
	Dropped         int
	// Truncated is set when more module versions than maxEntriesPerFile were found, and
	// RecordsTruncated when registryFileHashes has more members than maxRecordsPerFile.
	Truncated        bool
	RecordsTruncated bool
}

// parseLock reads a MODULE.bazel.lock.
func parseLock(data []byte) lockResult {
	if !json.Valid(data) {
		return lockResult{Malformed: true}
	}
	unique, readAlike := uniqueKeys(data)
	if !readAlike {
		return lockResult{NotModeled: true}
	}
	if !unique {
		return lockResult{Malformed: true}
	}
	var top map[string]json.RawMessage
	if json.Unmarshal(data, &top) != nil || top == nil {
		return lockResult{Malformed: true}
	}
	// BazelLockFileValue's type adapter skips a null member, and its builder sets each of these
	// maps to an empty one, so a null member reads as a missing one.
	for _, member := range nullableMembers {
		if bytes.Equal(bytes.TrimSpace(top[member]), []byte("null")) {
			delete(top, member)
		}
	}
	version, digits, ok := lockfileVersion(data)
	if !ok {
		return lockResult{Malformed: true}
	}
	if !readLockfileVersion(version) {
		// Bazel 7.2.0 to 10.0.0rc5 ignore the file before Gson reads it, whatever the top-level
		// lockFileVersion is.
		return lockResult{Unsupported: true, Version: version}
	}
	switch topVersionForm(top["lockFileVersion"], digits) {
	case versionRefused:
		return lockResult{Malformed: true}
	case versionOther:
		return lockResult{NotModeled: true, Version: version}
	}
	result := lockResult{Version: version}
	yanked, yankedKnown, ok := readYanked(top["selectedYankedVersions"], &result)
	if result.YankedTruncated {
		return lockResult{YankedTruncated: true, Version: version}
	}
	if !ok && result.NotModeled {
		return lockResult{NotModeled: true, Version: version}
	}
	if !ok {
		return lockResult{Malformed: true}
	}
	modules, ok := readRegistryHashes(top["registryFileHashes"], &result)
	if !ok && result.NotModeled {
		return lockResult{NotModeled: true, Version: version}
	}
	if !ok {
		return lockResult{Malformed: true}
	}
	if !modeledExtensions(top["moduleExtensions"], version) || !modeledFactsVersions(top["factsVersions"], version) ||
		!modeledFacts(top["facts"], version) {
		return lockResult{NotModeled: true, Version: version}
	}
	keys := make([]moduleKey, 0, len(modules))
	for key := range modules {
		keys = append(keys, key)
	}
	sort.Slice(keys, func(i, j int) bool {
		if keys[i].name != keys[j].name {
			return keys[i].name < keys[j].name
		}
		if keys[i].version != keys[j].version {
			return keys[i].version < keys[j].version
		}
		return keys[i].registry < keys[j].registry
	})
	for _, key := range keys {
		if len(result.Entries) == maxEntriesPerFile {
			result.Truncated = true
			break
		}
		entry := *modules[key]
		entry.Name, entry.Version, entry.LockfileVersion = key.name, key.version, version
		entry.SelectedUnknown = result.RecordsTruncated && !entry.Selected
		// selectedYankedVersions lists only selected versions, by name and version and not by
		// registry, so it says nothing about a version in a registry it was not selected from.
		entry.Yanked = ""
		if yankedKnown && entry.Selected {
			if _, found := yanked[nameVersion{key.name, key.version}]; found {
				entry.Yanked = "1"
			} else {
				entry.Yanked = "0"
			}
		}
		result.Entries = append(result.Entries, entry)
	}
	return result
}

// lockfileVersion is the version Bazel reads, the first match of LOCKFILE_VERSION_PATTERN, and
// its digits. ok is false when there is no match, which Bazel ignores, or the match does not fit an
// int, which Integer.parseInt refuses.
func lockfileVersion(data []byte) (version int, digits []byte, ok bool) {
	match := lockfileVersionRe.FindSubmatch(data)
	if match == nil {
		return 0, nil, false
	}
	parsed, err := strconv.ParseInt(string(match[1]), 10, 32)
	if err != nil {
		return 0, nil, false
	}
	return int(parsed), match[1], true
}

// versionForm is what Gson makes of the top-level lockFileVersion beside the digits Bazel finds.
type versionForm int

const (
	// versionSame is an integer in the same digits, which Gson reads as the same value.
	versionSame versionForm = iota
	// versionOther is a value Gson reads, or can read, as an int, which this table does not model.
	versionOther
	// versionRefused is a value nextInt refuses, which fails the read.
	versionRefused
)

// topVersionForm reads the top-level lockFileVersion, raw, as Gson reads BazelLockFileValue's int
// with JsonReader.nextInt (Gson 2.9.0, which Bazel 7.2.0 uses, and 2.11.0, which 9.3.3 uses),
// beside digits, the first match of LOCKFILE_VERSION_PATTERN. It is versionOther when absent or
// null, which the generated reader skips, leaving the builder's LOCK_FILE_VERSION, when a number
// whose value is an integer that fits an int in other digits, such as 28.0, 28e0 or another
// integer, and when a string, whose text nextInt parses with Integer.parseInt or else
// Double.parseDouble, which this table does not check. Another number, an object, an array and a
// boolean are versionRefused.
func topVersionForm(raw json.RawMessage, digits []byte) versionForm {
	trimmed := bytes.TrimSpace(raw)
	switch {
	case bytes.Equal(trimmed, digits):
		return versionSame
	case len(trimmed) == 0 || trimmed[0] == '"' || bytes.Equal(trimmed, []byte("null")):
		return versionOther
	case jsonNumber(trimmed):
		// nextInt refuses a long past an int, and reads any other number with Double.parseDouble,
		// refusing one that is not an integer in an int's range. ParseFloat rounds as parseDouble
		// does, and gives an infinity past a double's range, which is outside an int's.
		value, _ := strconv.ParseFloat(string(trimmed), 64)
		if value == math.Trunc(value) && value >= math.MinInt32 && value <= math.MaxInt32 {
			return versionOther
		}
	}
	return versionRefused
}

// moduleKey is one module version in one registry.
type moduleKey struct{ registry, name, version string }

// nameVersion is a module version in any registry.
type nameVersion struct{ name, version string }

// readRegistryHashes reads registryFileHashes into one entry per module version, and reports
// false for a value Bazel refuses. An absent member lists nothing. An array, which Gson's map
// adapter reads as [key, value] pairs, and a JSON number for a hash, which Gson's nextString reads
// as its text, set NotModeled and report false.
func readRegistryHashes(raw json.RawMessage, result *lockResult) (map[moduleKey]*moduleEntry, bool) {
	modules := map[moduleKey]*moduleEntry{}
	if raw == nil {
		return modules, true
	}
	if jsonArray(raw) {
		result.NotModeled = true
		return modules, false
	}
	records := 0
	ok := forEachMember(raw, func(key string, value json.RawMessage) bool {
		var hash string
		if jsonNumber(value) {
			result.NotModeled = true
			return false
		}
		if value[0] != '"' || json.Unmarshal(value, &hash) != nil {
			return false
		}
		if hash != notFound && !hexSHA256Re.MatchString(hash) {
			return false
		}
		records++
		if records > maxRecordsPerFile {
			result.RecordsTruncated = true
			return true
		}
		readRegistryFile(key, hash, modules, result)
		return true
	})
	return modules, ok
}

// readRegistryFile records one registry file hash. A key outside the module file forms, other
// than the registry's own bazel_registry.json, is counted in values_dropped.
func readRegistryFile(key, hash string, modules map[moduleKey]*moduleEntry, result *lockResult) {
	if len(key) > maxURLLen {
		result.Dropped++
		return
	}
	// The file name is MODULE.bazel or source.json, never both, as in .../source.json/MODULE.bazel.
	rest, isModuleFile := strings.CutSuffix(key, "/MODULE.bazel")
	isSourceJSON := false
	if !isModuleFile {
		rest, isSourceJSON = strings.CutSuffix(key, "/source.json")
	}
	if !isModuleFile && !isSourceJSON {
		if !strings.HasSuffix(key, "/bazel_registry.json") {
			result.Dropped++
		}
		return
	}
	versionStart := strings.LastIndexByte(rest, '/')
	if versionStart < 0 {
		result.Dropped++
		return
	}
	version := rest[versionStart+1:]
	rest = rest[:versionStart]
	nameStart := strings.LastIndexByte(rest, '/')
	if nameStart < 0 {
		result.Dropped++
		return
	}
	name := rest[nameStart+1:]
	// IndexRegistry.constructUrl puts a / between the registry and modules, so a registry that
	// ends in modules, such as a host named so, is not cut short.
	registry, isModules := strings.CutSuffix(rest[:nameStart+1], "/modules/")
	// A ? or # before modules puts the module path in a query or fragment, which constructUrl
	// never does, and modules right after :// is the URL's authority, which only a registry of
	// <scheme>:// with no authority gives, a URI Bazel refuses. A file: registry with no / after
	// the scheme is an opaque URI, whose getPath is null, which RegistryFactoryImpl refuses. So
	// does a registry with no scheme or one other than http, https and file, and this table reads
	// only https://, http:// and file: as written.
	if !isModules || !modeledScheme(registry) || strings.ContainsAny(registry, "?#") ||
		strings.HasSuffix(rest[:nameStart+1], "://modules/") || opaqueFileRegistry(registry) ||
		!validModuleName(name) || !validVersion(version) {
		result.Dropped++
		return
	}
	id := moduleKey{registry: registry, name: name, version: version}
	entry := modules[id]
	if entry == nil {
		entry = &moduleEntry{}
		host, hostOK := registryHost(registry)
		if !hostOK {
			result.Dropped++
		}
		entry.RegistryHost = host
		modules[id] = entry
	}
	sum := ""
	switch {
	case hash == notFound:
	case lowerSHA256Re.MatchString(hash):
		sum = hash
	default:
		// Bazel accepts uppercase hex, and this table reports only the lowercase form it writes.
		result.Dropped++
	}
	if isSourceJSON {
		entry.Selected, entry.SourceJSONSHA256 = true, sum
	} else {
		entry.ModuleFileSHA256 = sum
	}
}

// validModuleName reports whether name is in VALID_MODULE_NAME with no known credential format.
func validModuleName(name string) bool {
	return moduleNameRe.MatchString(name) && !redact.ContainsDistinctiveToken(name)
}

// validVersion reports whether version is a normalized Version, as a registry file URL has it,
// with each digits-only identifier small enough for Long.parseUnsignedLong.
func validVersion(version string) bool {
	return len(version) <= maxVersionLen && parseableVersion(version) &&
		!redact.ContainsDistinctiveToken(version)
}

// parseableVersion reports whether Version.parse accepts a normalized version: identifiers that
// are not empty, and digits-only ones that fit an unsigned long. Version.parse splits the release
// from the prerelease at the first -, and each of them only at dots, so a - inside the prerelease
// belongs to an identifier.
func parseableVersion(version string) bool {
	if !moduleVersionRe.MatchString(version) {
		return false
	}
	return numericIdentifiersFit(version, 64)
}

// numericIdentifiersFit reports whether each digits-only identifier of a normalized version fits
// an unsigned integer of bits bits. Version.parse splits the release from the prerelease at the
// first -, and each of them only at dots.
func numericIdentifiersFit(version string, bits int) bool {
	release, prerelease, _ := strings.Cut(version, "-")
	return identifiersFit(release, bits) && (prerelease == "" || identifiersFit(prerelease, bits))
}

// identifiersFit reports whether each digits-only identifier of part, split at dots, fits an
// unsigned integer of bits bits, walking the identifiers without collecting them.
func identifiersFit(part string, bits int) bool {
	for more := true; more; {
		var identifier string
		identifier, part, more = strings.Cut(part, ".")
		if strings.Trim(identifier, "0123456789") == "" {
			if _, err := strconv.ParseUint(identifier, 10, bits); err != nil {
				return false
			}
		}
	}
	return true
}

// modeledScheme reports whether registry starts with https://, http:// or file:, the schemes
// RegistryFactoryImpl.createRegistry accepts, in the lowercase form Bazel writes.
func modeledScheme(registry string) bool {
	return strings.HasPrefix(registry, "https://") || strings.HasPrefix(registry, "http://") ||
		strings.HasPrefix(registry, "file:")
}

// opaqueFileRegistry reports whether registry is a file: URI with neither nothing nor / after
// file:, which java.net.URI reads as opaque, with no path.
func opaqueFileRegistry(registry string) bool {
	rest, isFile := strings.CutPrefix(registry, "file:")
	return isFile && rest != "" && !strings.HasPrefix(rest, "/")
}

// registryHost is the host of a registry URL, the authority after https:// or http:// up to the
// first /, and whether it is reported: a file: registry with no authority, or the authority
// localhost, has no host and counts as reported, unless its path can name a network share.
// User information, a file:// authority other than localhost, which the JDK's file handler that
// HttpConnector uses fetches from that host over FTP, any other scheme, and a host outside hostRe
// are not reported.
func registryHost(registry string) (string, bool) {
	if path, isFile := strings.CutPrefix(registry, "file:"); isFile {
		if rest, hasAuthority := strings.CutPrefix(path, "//"); hasAuthority {
			authority := rest
			path = ""
			if end := strings.IndexByte(rest, '/'); end >= 0 {
				authority, path = rest[:end], rest[end:]
			}
			if authority != "" && !strings.EqualFold(authority, "localhost") {
				return "", false
			}
		}
		return "", !sharePath(path)
	}
	var rest string
	switch {
	case strings.HasPrefix(registry, "https://"):
		rest = registry[len("https://"):]
	case strings.HasPrefix(registry, "http://"):
		rest = registry[len("http://"):]
	default:
		return "", false
	}
	if end := strings.IndexAny(rest, "/?#"); end >= 0 {
		rest = rest[:end]
	}
	if !validHost(rest) {
		return "", false
	}
	return rest, true
}

// sharePath reports whether the path of a file: registry with no authority, or the authority
// localhost, can start with two separators once IndexRegistry.constructUrl appends /modules/...:
// the path / itself, or a / followed by /, \ or a % escape, such as %2F or %5C. On Windows, the
// JDK's file handler decodes such a path and turns / into \, and the result is a UNC path to the
// host after the two separators. The rule is the same on every operating system, as a lock file
// can be copied between them, so the host is withheld everywhere.
func sharePath(path string) bool {
	return path == "/" || (len(path) >= 2 && path[0] == '/' && strings.IndexByte(`/\%`, path[1]) >= 0)
}

// validHost reports whether host is in hostRe, at most maxHostLen bytes before its port, with a
// port no larger than 65535, no known credential format and no label that starts with xn--, which
// shows an internationalized name only encoded. When every label is a number, decimal or 0x and one
// or more hexadecimal digits, it must be an IPv4 address in dotted decimal. Bazel passes the host as
// written to the JDK's InetAddress, which reads 127.1 as 127.0.0.1 and 010.0.0.1 as 10.0.0.1
// (IPAddressUtil.textToNumericFormatV4) and, as of JDK 21, refuses 0x7f.0.0.1
// (validateNumericFormatV4), so those are not addresses as written. Any other host, such as
// build.0xabc or 0x.1, is a DNS name to it.
func validHost(host string) bool {
	if !hostRe.MatchString(host) || redact.ContainsDistinctiveToken(host) {
		return false
	}
	name, port, hasPort := strings.Cut(host, ":")
	if len(name) > maxHostLen || (hasPort && len(port) == 5 && port > "65535") {
		return false
	}
	numbers := true
	for label := range strings.SplitSeq(strings.ToLower(name), ".") {
		if strings.HasPrefix(label, "xn--") {
			return false
		}
		digits, hexadecimal := strings.CutPrefix(label, "0x")
		numbers = numbers && ((hexadecimal && digits != "" && strings.Trim(digits, "0123456789abcdef") == "") ||
			strings.Trim(label, "0123456789") == "")
	}
	if !numbers {
		return true
	}
	address, err := netip.ParseAddr(name)
	return err == nil && address.Is4()
}

// readYanked reads selectedYankedVersions into the module versions it lists, and whether every
// key was read, so that yanked is decided. It reports false for a value Bazel refuses: a key with
// no @, a version Version.parse refuses, a value that is not a string, a number or a boolean, and
// two keys ModuleKey.fromString reads as one, such as <root> and @_. A digits-only identifier
// past an int up to lastIntIdentifierVersion, which some Bazels that write each of those versions
// refuse, sets NotModeled, and so do two version 11 keys that differ only in a build part, which
// Bazel 7.2 reads as two and 7.3 as one, unless every Bazel refuses the file for another key, such
// as the same version text twice (a@1.0+b and a@1.0+b@extra). A key with a second @, which
// fromString ignores past it, is counted in values_dropped and leaves yanked undecided. A number,
// which Gson's nextString reads as its text, or a boolean, which Gson's own String adapter reads as
// text in Bazel 8.6.0 and earlier, which register no other, sets NotModeled and reports false, and
// so does an array in place of the object, which Gson's map adapter reads as [key, value] pairs.
func readYanked(raw json.RawMessage, result *lockResult) (map[nameVersion]struct{}, bool, bool) {
	yanked := map[nameVersion]struct{}{}
	if raw == nil {
		return yanked, true, true
	}
	if jsonArray(raw) {
		result.NotModeled = true
		return yanked, false, false
	}
	// written has each key's name and version with a version 11 key's build part kept, as Bazel 7.2
	// compares them. builds is set when two keys differ only in that part.
	written, builds := map[nameVersion]struct{}{}, false
	known, keys := true, 0
	ok := forEachMember(raw, func(key string, value json.RawMessage) bool {
		if keys++; keys > maxYankedPerFile {
			result.YankedTruncated = true
			return false
		}
		if jsonNumber(value) || value[0] == 't' || value[0] == 'f' {
			result.NotModeled = true
			return false
		}
		if value[0] != '"' {
			return false
		}
		// <root>, @_ and @ are all ModuleKey.ROOT, so two of them are one key twice.
		if key == "<root>" {
			key = "@"
		}
		name, rest, hasAt := strings.Cut(key, "@")
		if !hasAt {
			return false
		}
		version, _, secondAt := strings.Cut(rest, "@")
		build := ""
		if version != "_" && version != "" {
			match := versionKeyRe.FindStringSubmatch(version)
			if match == nil || !parseableVersion(match[1]) {
				return false
			}
			if result.Version <= lastIntIdentifierVersion && !numericIdentifiersFit(match[1], 31) {
				// Bazel 7.2.0 to 7.5.0 and 8.0.0 to 8.1.1 parse a digits-only identifier with
				// Integer.parseInt, and later ones with Long.parseUnsignedLong.
				result.NotModeled = true
				return false
			}
			if match[1] != version && result.Version == buildMetadataVersion {
				// Bazel 7.2 compares versions with their build part and 7.3 without it, and both
				// write lock file version 11, so which module version the key names is not known.
				known = false
				result.Dropped++
				build = version[len(match[1]):]
			}
			version = match[1]
		}
		if version == "_" {
			version = ""
		}
		// The same text twice is one key twice to every Bazel. Two keys that differ in a build part,
		// such as a@1.0 and a@1.0+b, are two module versions to Bazel 7.2 and one to 7.3 and 7.4,
		// which refuse the file.
		entry, asWritten := nameVersion{name, version}, nameVersion{name, version + build}
		if _, repeated := written[asWritten]; repeated {
			return false
		}
		written[asWritten] = struct{}{}
		if _, repeated := yanked[entry]; repeated {
			builds = true
		}
		yanked[entry] = struct{}{}
		if secondAt {
			known = false
			result.Dropped++
		}
		return true
	})
	if ok && builds {
		result.NotModeled = true
		return yanked, false, false
	}
	return yanked, known, ok
}

// jsonArray reports whether raw, a valid JSON value, is an array.
func jsonArray(raw json.RawMessage) bool {
	trimmed := bytes.TrimLeft(raw, " \t\r\n")
	return len(trimmed) > 0 && trimmed[0] == '['
}

// jsonNumber reports whether value, a valid JSON value, is a number.
func jsonNumber(value json.RawMessage) bool {
	return value[0] == '-' || (value[0] >= '0' && value[0] <= '9')
}

// forEachMember calls visit with each member of a JSON object in order, and reports false when
// raw is not an object or visit returns false. raw is valid JSON that uniqueKeys accepted.
func forEachMember(raw json.RawMessage, visit func(key string, value json.RawMessage) bool) bool {
	decoder := json.NewDecoder(bytes.NewReader(raw))
	token, err := decoder.Token()
	if err != nil || token != json.Delim('{') {
		return false
	}
	for decoder.More() {
		token, err := decoder.Token()
		key, isKey := token.(string)
		if err != nil || !isKey {
			return false
		}
		var value json.RawMessage
		if decoder.Decode(&value) != nil || !visit(key, value) {
			return false
		}
	}
	return true
}

// maxSmallObject is the number of keys an object's keys are compared with one by one before they
// go into a map.
const maxSmallObject = 32

// keyLevel is one open object or array in uniqueKeys: the hashes of an object's keys so far.
type keyLevel struct {
	object bool
	small  []uint64
	large  map[uint64]struct{}
}

// uniqueKeys reports whether no JSON object in data has a key twice, compared after unescaping.
// Gson refuses a map key twice and reads a member twice into a record, where the first value can
// fail, and Bazel never writes one, so a file with one is malformed. data is valid JSON. Keys are
// compared by a 64-bit hash, so the memory is a few words per key.
//
// readAlike is false, and unique not decided, when a key is not valid UTF-8 or escapes a UTF-16
// surrogate. Bazel decodes the file with Java's UTF-8 decoder and Gson keeps a lone surrogate,
// while Go replaces each with U+FFFD in its own way, so two such keys can be one key to one
// reader and two to the other.
func uniqueKeys(data []byte) (unique, readAlike bool) {
	seed := maphash.MakeSeed()
	var stack []keyLevel
	expectKey := false
	for index := 0; index < len(data); index++ {
		switch data[index] {
		case '{', '[':
			object := data[index] == '{'
			if len(stack) < cap(stack) {
				stack = stack[:len(stack)+1]
				top := &stack[len(stack)-1]
				top.object, top.small, top.large = object, top.small[:0], nil
			} else {
				stack = append(stack, keyLevel{object: object})
			}
			expectKey = object
		case '}', ']':
			stack = stack[:len(stack)-1]
			expectKey = false
		case ',':
			expectKey = len(stack) > 0 && stack[len(stack)-1].object
		case '"':
			end, escaped := index+1, false
			for data[end] != '"' {
				if data[end] == '\\' {
					escaped = true
					end++
				}
				end++
			}
			if expectKey {
				key := data[index+1 : end]
				if !utf8.Valid(key) || (escaped && surrogateEscape(key)) {
					return false, false
				}
				if escaped {
					var text string
					if json.Unmarshal(data[index:end+1], &text) != nil {
						return false, true
					}
					key = []byte(text)
				}
				if !stack[len(stack)-1].add(maphash.Bytes(seed, key)) {
					return false, true
				}
				expectKey = false
			}
			index = end
		}
	}
	return true, true
}

// surrogateEscape reports whether the raw text of a JSON string, between its quotes, has a \u
// escape of a UTF-16 surrogate, D800 to DFFF.
func surrogateEscape(raw []byte) bool {
	for index := 0; index < len(raw)-1; index++ {
		if raw[index] != '\\' {
			continue
		}
		index++
		if raw[index] == 'u' && index+2 < len(raw) && (raw[index+1] == 'd' || raw[index+1] == 'D') &&
			strings.IndexByte("89abcdefABCDEF", raw[index+2]) >= 0 {
			return true
		}
	}
	return false
}

// add records a key's hash in the object, and reports false when it is there already.
func (level *keyLevel) add(hash uint64) bool {
	if level.large != nil {
		if _, repeated := level.large[hash]; repeated {
			return false
		}
		level.large[hash] = struct{}{}
		return true
	}
	if slices.Contains(level.small, hash) {
		return false
	}
	level.small = append(level.small, hash)
	if len(level.small) > maxSmallObject {
		level.large = make(map[uint64]struct{}, 2*len(level.small))
		for _, seen := range level.small {
			level.large[seen] = struct{}{}
		}
	}
	return true
}
