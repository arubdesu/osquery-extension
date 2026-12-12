package python_project_packages

import (
	"maps"
	"math"
	"net/netip"
	"net/url"
	"regexp"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

// uv.lock is TOML that uv writes and reads with its own schema (`LockWire`, `PackageWire`,
// `SourceWire` and `DependencyWire` in uv's crates/uv-lock/src/lock/mod.rs at 0.13.14). Its
// `version` is 1 in every uv release that writes the file, and uv refuses another
// (`LockParseError::UnsupportedVersion`). Its `revision`, 0 when absent and 5 at uv 0.13.14,
// marks changes uv declares backwards compatible: a uv that knows an older revision reads a newer
// one and ignores the fields it does not know, so any revision is read.

// uvVersion is the one `version` uv writes and reads.
const uvVersion = 1

// The source kinds of a uv package, in the order uv's untagged `SourceWire` tries them, so a
// source table with two of the keys is read as the first, as uv reads it.
var uvSourceKeys = []string{"registry", "git", "url", "path", "directory", "editable", "virtual"}

// uvHashHexLengths are the algorithms uv's `HashDigest` reads and their digest lengths in
// hexadecimal digits. uv refuses any other hash in the file (`HashDigest::from_str` in
// crates/uv-pypi-types/src/simple_json.rs).
var uvHashHexLengths = map[string]int{
	"md5": 32, "sha256": 64, "sha384": 96, "sha512": 128, "blake2b": 64,
}

// uvGitQueryKeys are the query parameters uv writes on a git source, read by `GitSource::from_url`
// for the requested reference, a subdirectory, an archive's path in the repository and Git LFS.
// Such a query is the format's, not a credential, so it is not counted when its values pass the
// credential check.
var uvGitQueryKeys = map[string]struct{}{
	"tag": {}, "branch": {}, "rev": {}, "subdirectory": {}, "path": {}, "lfs": {},
}

// uvPackage is one `[[package]]` table, read before any value is checked.
type uvPackage struct {
	name, version string
	// sourceKind and sourceValue are the source's key and value, and sourceSubdirectory the
	// `subdirectory` of a `url` source, the directory of the archive uv builds the package from,
	// after a NUL when present, as uv tells an absent subdirectory from an empty one.
	sourceKind, sourceValue, sourceSubdirectory string
	hashes                                      []string
	// sections are the package's declarations: `dependencies`, each extra of
	// `optional-dependencies` and each group of `dev-dependencies`.
	sections []uvSection
	// unchecked counts the package's wheel file names and metadata requirements this table cannot
	// tell uv reads.
	unchecked int
}

// uvSection is one list of dependencies a package or the manifest declares, with the dependency
// type and the group it gives.
type uvSection struct {
	dependencyType, group string
	dependencies          []uvDependency
}

// uvDependency is one dependency a section names. version and the source are set when the name
// alone does not pick one package, as uv writes them when the file has two packages of that name
// (`write_package_id` in crates/uv-lock/src/lock/serialize.rs).
type uvDependency struct {
	name, version                               string
	sourceKind, sourceValue, sourceSubdirectory string
	// edge is a package dependency's extras and marker, which with the package it names tell
	// apart two edges, and which uvKey leaves out.
	edge string
	// selective is true for a manifest requirement with a marker, a source, or a registry's
	// specifier, index or conflict, which may select some of the packages of its name and not
	// others. uvKey leaves it out.
	selective bool
	// sourceID numbers a package's source in an ID, which then has no source value or
	// subdirectory, so a map keyed by IDs never hashes a long source for each lookup.
	sourceID int
}

// parseUV parses a uv.lock. A file that is not TOML, or whose structure uv's schema refuses, is
// malformed, and one whose `version` is not 1 is unsupported.
func parseUV(data []byte) parseResult {
	document, refused, ok := decodeTOML(data)
	if !ok {
		return refused
	}
	malformed := parseResult{Malformed: true}
	// uv reads `version` and `revision` as unsigned 32-bit numbers and requires a string
	// `requires-python` (`LockWire`).
	version, ok := document["version"].(int64)
	if !ok || version < 0 || version > math.MaxUint32 {
		return malformed
	}
	if version != uvVersion {
		return parseResult{Unsupported: true}
	}
	if revision, present := document["revision"]; present {
		if number, ok := revision.(int64); !ok || number < 0 || number > math.MaxUint32 {
			return malformed
		}
	}
	// uv reads `requires-python` as version specifiers (`RequiresPython`).
	if requiresPython, ok := document["requires-python"].(string); !ok ||
		!uvSpecifiers(requiresPython) {
		return malformed
	}
	// uv reads `distribution` as an alias of `package`, the name uv 0.2 wrote, and refuses a file
	// with both.
	packagesValue, hasPackage := document["package"]
	if legacy, hasLegacy := document["distribution"]; hasLegacy {
		if hasPackage {
			return malformed
		}
		packagesValue = legacy
	}
	tables, ok := tableList(packagesValue)
	if !ok {
		return malformed
	}
	unchecked := 0
	if !uvLockNames(document, &unchecked) {
		return malformed
	}
	var budget recordBudget
	manifestSections, members, ok := readUVManifest(document["manifest"], &budget, &unchecked)
	if !ok {
		return malformed
	}
	packages := make([]uvPackage, 0, min(len(tables), maxRecordsPerFile))
	for _, table := range tables {
		if !budget.record() {
			break
		}
		read, ok := readUVPackage(table, members, &budget)
		if !ok {
			return malformed
		}
		packages = append(packages, read)
		unchecked += read.unchecked
	}
	resolver := newUVResolver(packages)
	// A git URL this table does not serialize as uv does may name a package in another spelling,
	// or be another spelling of a package of the same name and version, so whether uv reads the
	// file is not known when a dependency names no package or such a package has a twin. With
	// every package record read, the declarations kept before the name budget ran out are
	// checked, as a dependency resolves against the packages alone.
	if !budget.recordsSpent {
		checked := resolver.check(packages)
		switch {
		case checked == uvCheckRefused:
			return malformed
		case checked == uvCheckUnsure || uvGitTwin(packages, resolver):
			unchecked++
		}
	}
	gathered := newCollector(strconv.FormatInt(version, 10))
	listUVPackages(gathered, packages, manifestSections, members, resolver, !budget.spent)
	budget.mark(&gathered.result)
	result := gathered.finish()
	result.Unchecked = unchecked
	return result
}

// uvGitTwin reports whether a package's git source is a URL uvGitKey does not serialize and
// another git package has its name and version, which may be the same URL in another spelling.
func uvGitTwin(packages []uvPackage, resolver uvResolver) bool {
	// gitVersions counts the git packages of each name and version, and risky marks those with
	// one this table does not serialize.
	gitVersions, risky := map[[2]string]int{}, map[[2]string]bool{}
	for index, read := range packages {
		if read.sourceKind != "git" {
			continue
		}
		key := [2]string{resolver.own[index].name, resolver.own[index].version}
		gitVersions[key]++
		if _, serialized := uvGitKey(read.sourceValue); !serialized {
			risky[key] = true
		}
	}
	for key := range risky {
		if gitVersions[key] > 1 {
			return true
		}
	}
	return false
}

// uvResolver finds the package a dependency names as uv's `PackageIdForDependency::unwire` does:
// by name alone when one package has that name, and with a source, and a version unless the
// source is a source tree, when several do or none does, with the version and source of the one
// package of that name filled in where the dependency leaves them out. Each package's ID is
// computed once, with its source numbered (intern), so a dependency that leaves its source out
// costs what its own text costs however long the source it inherits.
type uvResolver struct {
	own     []uvDependency
	count   map[string]int
	only    map[string]uvDependency
	sources map[uvSourceKey]int
}

// uvSourceKey is a package's source as uvKey compares it.
type uvSourceKey struct {
	kind, value, subdirectory string
}

// newUVResolver computes each package's ID.
func newUVResolver(packages []uvPackage) uvResolver {
	resolver := uvResolver{own: make([]uvDependency, len(packages)),
		count: make(map[string]int, len(packages)), only: make(map[string]uvDependency, len(packages)),
		sources: make(map[uvSourceKey]int, len(packages))}
	for index, read := range packages {
		own := resolver.intern(uvKey(uvDependency{name: read.name, version: read.version,
			sourceKind: read.sourceKind, sourceValue: read.sourceValue,
			sourceSubdirectory: read.sourceSubdirectory}), true)
		resolver.own[index] = own
		resolver.count[own.name]++
		resolver.only[own.name] = own
	}
	return resolver
}

// intern replaces a key's source with its number, numbering a new one when add is set. A source
// no package has keeps its value, and so equals no package's ID.
func (resolver uvResolver) intern(id uvDependency, add bool) uvDependency {
	key := uvSourceKey{id.sourceKind, id.sourceValue, id.sourceSubdirectory}
	number, found := resolver.sources[key]
	if !found {
		if !add {
			return id
		}
		number = len(resolver.sources) + 1
		resolver.sources[key] = number
	}
	id.sourceValue, id.sourceSubdirectory, id.sourceID = "", "", number
	return id
}

// resolve returns the ID a dependency names, and reports whether uv reads the dependency as one.
func (resolver uvResolver) resolve(dependency uvDependency) (uvDependency, bool) {
	name := pep503Name(dependency.name)
	count := resolver.count[name]
	if count != 1 {
		explicit := dependency.sourceKind != "" &&
			(dependency.version != "" || uvSourceTree(dependency.sourceKind))
		return resolver.intern(uvKey(dependency), false), explicit
	}
	id := resolver.only[name]
	if dependency.version != "" {
		id.version = pep440Key(uvTrimVersion(dependency.version))
	}
	if dependency.sourceKind != "" {
		source := uvKey(uvDependency{sourceKind: dependency.sourceKind,
			sourceValue: dependency.sourceValue, sourceSubdirectory: dependency.sourceSubdirectory})
		id.sourceKind, id.sourceValue, id.sourceSubdirectory, id.sourceID = source.sourceKind,
			source.sourceValue, source.sourceSubdirectory, 0
		id = resolver.intern(id, false)
	}
	return id, true
}

// check reports whether every dependency a package declares names a package in the file, as
// `Lock::new` refuses an unrecognized dependency, whether no two packages have one ID
// (`DuplicatePackage`), and whether no section lists one edge twice, the same package with the
// same extras and marker (`DuplicateDependency`, `DuplicateOptionalDependency` and
// `DuplicateDevDependency`). uv compares markers by meaning, and two marker strings are compared
// here as written, so an edge repeated with the same marker text is refused, and one repeated
// with other marker text is unsure, as uv compares the markers after `requires-python`, where
// two can be equal. It runs only when every package record was read, as one past the limit can
// be the package a declaration names. The manifest's requirements are specifiers, not package
// names, so they are not checked.
func (resolver uvResolver) check(packages []uvPackage) int {
	ids := make(map[uvDependency]struct{}, len(packages))
	for _, own := range resolver.own {
		if _, duplicate := ids[own]; duplicate {
			return uvCheckRefused
		}
		ids[own] = struct{}{}
	}
	// risky names the packages with a git URL uvGitKey does not serialize, which a dependency
	// may name in another spelling, and gitTargets the name and version of each git package.
	risky, gitTargets := map[string]bool{}, map[string]bool{}
	for index, read := range packages {
		if read.sourceKind != "git" {
			continue
		}
		own := resolver.own[index]
		gitTargets[own.name+"\x00"+own.version] = true
		if _, serialized := uvGitKey(read.sourceValue); !serialized {
			risky[own.name] = true
		}
	}
	result := uvCheckRead
	type edge struct {
		id   uvDependency
		edge string
	}
	for _, read := range packages {
		for _, section := range read.sections {
			edges := make(map[edge]struct{}, len(section.dependencies))
			// markers is the marker text of each package and set of extras the section names.
			markers := make(map[edge]string, len(section.dependencies))
			for _, dependency := range section.dependencies {
				id, ok := resolver.resolve(dependency)
				if _, found := ids[id]; !ok || !found {
					// Only a git source the dependency names may be another spelling of one the
					// file has, of a git package of its name and version. Any other dependency
					// uv refuses whatever a git URL serializes to.
					_, serialized := uvGitKey(dependency.sourceValue)
					if !ok || dependency.sourceKind != "git" || !gitTargets[id.name+"\x00"+id.version] ||
						(!risky[pep503Name(dependency.name)] && serialized) {
						return uvCheckRefused
					}
					result = uvCheckUnsure
					continue
				}
				if _, repeated := edges[edge{id, dependency.edge}]; repeated {
					return uvCheckRefused
				}
				edges[edge{id, dependency.edge}] = struct{}{}
				extras, marker, _ := strings.Cut(dependency.edge, "\x00")
				if seen, found := markers[edge{id, extras}]; found && seen != marker {
					result = uvCheckUnsure
				}
				markers[edge{id, extras}] = marker
			}
		}
	}
	return result
}

// The answers check gives: every dependency names a package, one does not and uv refuses the
// file, or one names no package only as this table compares a git URL uvGitKey does not
// serialize, as written.
const (
	uvCheckRead = iota
	uvCheckRefused
	uvCheckUnsure
)

// uvWheelVersion returns the version in a wheel's file name, which uv takes from its url's last
// path segment, its path's last component or its filename, in that order, and reports whether uv
// reads the wheel (`TryFrom<WheelWire> for Wheel`). A `filename` beside a url or path is read as
// a wheel file name too (`WheelWire`).
func uvWheelVersion(wheel map[string]any) (string, bool, bool) {
	// Each of the three that is present is a string, as uv reads them as typed values.
	for _, key := range []string{"url", "path", "filename"} {
		if _, ok := optionalString(wheel[key]); !ok {
			return "", false, false
		}
	}
	filename, hasFilename := wheel["filename"].(string)
	_, ok, filenameUnchecked := uvWheelFilename(filename)
	if hasFilename && !ok {
		return "", false, false
	}
	name := filename
	if location, isURL := wheel["url"].(string); isURL {
		location, _, _ = strings.Cut(location, "#")
		location, _, _ = strings.Cut(location, "?")
		name = location[strings.LastIndexByte(location, '/')+1:]
		if decoded, err := url.PathUnescape(name); err == nil {
			name = decoded
		}
	} else if path, isPath := wheel["path"].(string); isPath {
		var named bool
		if name, named = rustFileName(path, backslashSeparates); !named {
			return "", false, false
		}
	} else if !hasFilename {
		return "", false, false
	}
	version, ok, unchecked := uvWheelFilename(name)
	return version, ok, unchecked || (hasFilename && filenameUnchecked)
}

// rustFileName returns a path's last component as Rust's `Path::file_name` reads it, and reports
// whether there is one: empty and `.` components are skipped, and a path that ends in `..`, a root
// or a prefix has none. On Windows, where backslashSeparates, `\` separates components too, and a
// leading drive (`C:`) or UNC server and share (`\\server\share`) is a prefix. Windows' verbatim
// and device prefixes (`\\?\`, `\\.\`) are read as a UNC server and share.
func rustFileName(path string, backslashSeparates bool) (string, bool) {
	separator := func(char rune) bool { return char == '/' || (backslashSeparates && char == '\\') }
	if backslashSeparates {
		switch {
		case len(path) >= 2 && path[1] == ':' && strings.ContainsRune(
			"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ", rune(path[0])):
			path = path[2:]
		case strings.HasPrefix(path, `\\`):
			parts := strings.FieldsFunc(path[2:], separator)
			path = strings.Join(parts[min(2, len(parts)):], "/")
		}
	}
	var last string
	for part := range strings.FieldsFuncSeq(path, separator) {
		if part != "." {
			last = part
		}
	}
	return last, last != "" && last != ".."
}

// uvWheelFilename returns the version in a wheel file name and reports whether uv reads the name
// (`WheelFilename::parse` in crates/uv-distribution-filename/src/wheel.rs): a name ending `.whl`
// whose stem has five to seven `-`-separated parts, a package name, a version, an optional build
// tag, a Python tag, an ABI tag, a platform tag and an optional variant label. With six parts the
// third is a build tag when it starts with a digit. A build tag starts with a digit, its leading
// digits fit 64 bits, and the rest is ASCII letters, digits, `_` and `.`. A variant label is
// lowercase ASCII letters, digits, `_` and `.`. The Python tag does not start with a digit, and
// each tag is `.`-separated parts of ASCII letters, digits and `_`. With five parts and no `.` in
// the tags, uv first tries its own readers of known tags, whose numbers Rust parses with an
// optional leading `+`, and refuses a `+` otherwise. This table does not port those readers, so
// such a tag with a `+` is reported as unchecked, the third result.
func uvWheelFilename(name string) (string, bool, bool) {
	stem, isWheel := strings.CutSuffix(name, ".whl")
	parts := strings.Split(stem, "-")
	if !isWheel || len(parts) < 5 || len(parts) > 7 || !nameRe.MatchString(parts[0]) ||
		!uvPEP440(parts[1]) {
		return "", false, false
	}
	var build, variant string
	hasBuild, hasVariant := false, false
	tags := parts[2:]
	startsWithDigit := func(part string) bool { return part != "" && part[0] >= '0' && part[0] <= '9' }
	switch {
	case len(parts) == 7:
		build, tags, variant, hasBuild, hasVariant = parts[2], parts[3:6], parts[6], true, true
	case len(parts) == 6 && startsWithDigit(parts[2]):
		build, tags, hasBuild = parts[2], parts[3:], true
	case len(parts) == 6:
		tags, variant, hasVariant = parts[2:5], parts[5], true
	}
	if hasBuild {
		digits := strings.TrimLeft(build, "0123456789")
		number := build[:len(build)-len(digits)]
		if _, err := strconv.ParseUint(number, 10, 64); err != nil ||
			strings.Trim(digits, uvTagCharacters+".") != "" {
			return "", false, false
		}
	}
	if hasVariant &&
		(variant == "" || strings.Trim(variant, "abcdefghijklmnopqrstuvwxyz0123456789_.") != "") {
		return "", false, false
	}
	if startsWithDigit(tags[0]) {
		return "", false, false
	}
	joined := strings.Join(tags, "-")
	small := len(parts) == 5 && !strings.Contains(joined, ".")
	unchecked := false
	for _, tag := range tags {
		for part := range strings.SplitSeq(tag, ".") {
			if part != "" && small && strings.Contains(part, "+") &&
				strings.Trim(part, uvTagCharacters+"+") == "" {
				unchecked = true
				continue
			}
			if part == "" || strings.Trim(part, uvTagCharacters) != "" {
				return "", false, false
			}
		}
	}
	return parts[1], true, unchecked
}

// uvTagCharacters are the characters of a wheel tag's parts.
const uvTagCharacters = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_"

// uvPEP440 reports whether uv's `Version` parser reads a value (`Parser::parse_pattern` in
// crates/uv-pep440/src/version.rs): a PEP 440 version, matched case-insensitively, after ASCII
// white space is trimmed from both ends, with no number past uvVersionNumbers' limit.
func uvPEP440(version string) bool {
	trimmed := uvTrimVersion(version)
	// uv's parser compares bytes, so a letter outside ASCII is refused.
	return asciiOnly(trimmed) && versionPartsRe.MatchString(trimmed) && uvVersionNumbers(trimmed)
}

// uvTrimVersion trims the white space uv's version parser skips, Rust's ASCII white space.
func uvTrimVersion(version string) string { return strings.Trim(version, " \t\n\f\r") }

// uvVersionNumbers reports whether each number of a version's epoch, release, pre-release,
// post-release and development parts is below 2^64-1, as uv's parser refuses a larger one and
// 2^64-1 itself (`parse_number` in crates/uv-pep440/src/version.rs). A number in the local label
// past that range is read as text, and a version this table does not read as PEP 440 is not
// checked here.
func uvVersionNumbers(version string) bool {
	parts := versionPartsRe.FindStringSubmatch(version)
	if parts == nil {
		return true
	}
	numbers := append(strings.Split(parts[2], "."), parts[1], parts[4], parts[5], parts[7], parts[9])
	for _, digits := range numbers {
		if digits == "" {
			continue
		}
		if number, err := strconv.ParseUint(digits, 10, 64); err != nil || number == math.MaxUint64 {
			return false
		}
	}
	return true
}

// uvKey is a package or dependency as uv compares them: its name normalized as PEP 503 defines
// it (`PackageName`), its version as PEP 440 defines equal versions, so `1.0` and `1.0.0` are one
// version, a git source by the URL rust-url serializes (uvGitKey), and a path, a source tree's, a
// local registry's or a subdirectory, by its components.
func uvKey(dependency uvDependency) uvDependency {
	dependency.edge, dependency.selective = "", false
	dependency.name = pep503Name(dependency.name)
	dependency.version = pep440Key(uvTrimVersion(dependency.version))
	isURL := dependency.sourceKind == "registry" && uvRegistryURL(dependency.sourceValue)
	if dependency.sourceKind == "git" {
		dependency.sourceValue, _ = uvGitKey(dependency.sourceValue)
	}
	if dependency.sourceKind != "git" && dependency.sourceKind != "url" && !isURL {
		dependency.sourceValue = uvPathKey(dependency.sourceValue)
	}
	if subdirectory, present := strings.CutPrefix(dependency.sourceSubdirectory, "\x00"); present {
		dependency.sourceSubdirectory = "\x00" + uvPathKey(subdirectory)
	}
	return dependency
}

// uvPathKey is a path as uv compares two (`PortablePathBuf`, compared by Rust's `Path`
// components): "." is the empty path, and otherwise empty parts and `.` parts after the first
// are not parts, while a leading `/` or `.` and every `..` are kept.
func uvPathKey(path string) string {
	if path == "." {
		return ""
	}
	var parts []string
	for index, part := range strings.Split(path, "/") {
		if part == "" || (part == "." && index > 0) {
			continue
		}
		parts = append(parts, part)
	}
	key := strings.Join(parts, "/")
	if strings.HasPrefix(path, "/") {
		key = "/" + key
	}
	return key
}

// uvGitKey returns a git source's URL as rust-url serializes it, which uv keeps and compares
// (`Source::Git(UrlString::from(url), ...)` after `SafeUrl::parse`), and reports whether this
// table serializes it as rust-url does. The scheme and a special scheme's host are lowercased,
// `http` and `https` read any run of slashes or backslashes before the host, a special scheme's
// `\` is `/`, an empty or default port is dropped and a port's leading zeros are removed, dot
// segments are removed, and an empty special path is `/`. The query and fragment are kept as
// written. A URL with a byte past ASCII, a space or control character, a character rust-url
// percent-encodes, a `%` or a number in the host, an IDNA label, an IPv6 address, user
// information with an empty part or another character, or a `file` URL with a host or a drive
// letter is not one this table serializes.
func uvGitKey(location string) (string, bool) {
	scheme, rest, _ := strings.Cut(location, ":")
	scheme = strings.ToLower(scheme)
	for _, char := range []byte(rest) {
		if char <= ' ' || char >= 0x7f || strings.IndexByte("\"<>^`{}", char) >= 0 {
			return location, false
		}
	}
	special := scheme != "ssh"
	beforeFragment, fragment, hasFragment := strings.Cut(rest, "#")
	body, query, hasQuery := strings.Cut(beforeFragment, "?")
	if special {
		body = strings.ReplaceAll(body, `\`, "/")
		if hasQuery && strings.Contains(query, "'") {
			return location, false
		}
	}
	var authority string
	hasAuthority := false
	switch {
	case scheme == "http" || scheme == "https":
		authority, hasAuthority = strings.TrimLeft(body, "/"), true
	default:
		authority, hasAuthority = strings.CutPrefix(body, "//")
		// rust-url reads a `file` URL with no `//` as a path below an empty host.
		if scheme == "file" && !hasAuthority {
			authority, hasAuthority = "/"+strings.TrimPrefix(body, "/"), true
		}
	}
	path := body
	if hasAuthority {
		path = ""
		if end := strings.IndexByte(authority, '/'); end >= 0 {
			authority, path = authority[:end], authority[end:]
		}
	}
	var built strings.Builder
	built.WriteString(scheme + ":")
	if hasAuthority {
		built.WriteString("//")
		// rust-url takes the host after the last `@` and percent-encodes an `@` before it.
		if strings.Count(authority, "@") > 1 {
			return location, false
		}
		userinfo, host, hasUser := strings.Cut(authority, "@")
		if !hasUser {
			userinfo, host = "", authority
		}
		if hasUser {
			user, password, hasPassword := strings.Cut(userinfo, ":")
			// rust-url percent-encodes a `:` in the password.
			if user == "" || (hasPassword && (password == "" || strings.Contains(password, ":"))) ||
				strings.Trim(userinfo,
					"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-._~!$&'()*+,%:") != "" {
				return location, false
			}
			built.WriteString(userinfo + "@")
		}
		host, port, hasPort := strings.Cut(host, ":")
		switch {
		case scheme == "file":
			if host != "" || hasPort || hasUser {
				return location, false
			}
		case special:
			host = strings.ToLower(host)
			if !uvPlainHostRe.MatchString(host) || strings.Contains(host, "xn--") {
				return location, false
			}
			labels := strings.Split(strings.TrimSuffix(host, "."), ".")
			if strings.Trim(labels[len(labels)-1], "0123456789") == "" ||
				strings.HasPrefix(labels[len(labels)-1], "0x") {
				return location, false
			}
		default:
			if host == "" || strings.ContainsAny(host, "%[]") {
				return location, false
			}
		}
		built.WriteString(host)
		if hasPort && port != "" {
			number, err := strconv.Atoi(port)
			if err != nil {
				return location, false
			}
			if !(scheme == "http" && number == 80) && !(scheme == "https" && number == 443) {
				built.WriteString(":" + strconv.Itoa(number))
			}
		}
	}
	// rust-url keeps a Windows drive letter in a `file` path through dot-segment removal and trims
	// the slashes before a `file` path that starts with `//`, which this table does not follow.
	if scheme == "file" && (len(path) >= 3 && path[0] == '/' && (path[2] == ':' || path[2] == '|') ||
		slices.ContainsFunc(strings.Split(path, "/"), func(segment string) bool {
			return len(segment) == 2 && (segment[1] == ':' || segment[1] == '|') &&
				('a' <= segment[0]|0x20 && segment[0]|0x20 <= 'z')
		})) {
		return location, false
	}
	if hasAuthority || strings.HasPrefix(path, "/") {
		path = uvDotSegments(path, special)
	}
	if scheme == "file" && strings.HasPrefix(path, "//") {
		return location, false
	}
	// rust-url writes `/.` before a path that starts with `//` in a URL with no host, so that the
	// path is not read back as a host.
	if !hasAuthority && strings.HasPrefix(path, "//") {
		path = "/." + path
	}
	if special && path == "" {
		path = "/"
	}
	built.WriteString(path)
	if hasQuery {
		built.WriteString("?" + query)
	}
	if hasFragment {
		built.WriteString("#" + fragment)
	}
	return built.String(), true
}

// uvPlainHostRe is a host of ASCII letters, digits and `-` in labels separated by single dots,
// with an optional final dot, which rust-url and its IDNA mapping keep as written in lowercase.
var uvPlainHostRe = regexp.MustCompile(`^[a-z0-9-]+(?:\.[a-z0-9-]+)*\.?$`)

// pep503Name is a name as PEP 503 normalizes it: in lowercase, with each run of `-`, `_` and `.`
// replaced by one `-`.
func pep503Name(name string) string {
	var normalized strings.Builder
	normalized.Grow(len(name))
	separator := false
	for _, char := range []byte(strings.ToLower(name)) {
		if char == '-' || char == '_' || char == '.' {
			separator = true
			continue
		}
		if separator {
			normalized.WriteByte('-')
			separator = false
		}
		normalized.WriteByte(char)
	}
	if separator {
		normalized.WriteByte('-')
	}
	return normalized.String()
}

// uvOwnership reports whether a package is the project's root, the package whose source is
// `editable = "."` or `virtual = "."` or the member whose source is `directory = "."`, as uv's
// `Lock::root` finds it, and whether it is the project's own code: the root or a workspace member
// whose source is a source tree.
func uvOwnership(read uvPackage, members map[string]struct{}) (root, own bool) {
	_, member := members[pep503Name(read.name)]
	atRoot := read.sourceValue == "." || read.sourceValue == ""
	root = (atRoot && (read.sourceKind == "editable" || read.sourceKind == "virtual")) ||
		(member && read.sourceKind == "directory" && atRoot)
	return root, root || (member && uvSourceTree(read.sourceKind))
}

// uvSourceTree reports whether a source kind is a source tree, whose version can be dynamic.
func uvSourceTree(kind string) bool {
	return kind == "directory" || kind == "editable" || kind == "virtual"
}

// readUVManifest reads the `[manifest]` table: the workspace members, and the requirements and
// dependency groups of a workspace root that has no `[project]` table, which are the root's
// declarations.
func readUVManifest(value any, budget *recordBudget,
	unchecked *int) ([]uvSection, map[string]struct{}, bool) {
	members := map[string]struct{}{}
	if value == nil {
		return nil, members, true
	}
	manifest, ok := value.(map[string]any)
	if !ok {
		return nil, nil, false
	}
	names, ok := stringList(manifest["members"])
	if !ok {
		return nil, nil, false
	}
	for _, name := range names {
		if !nameRe.MatchString(name) {
			return nil, nil, false
		}
		members[pep503Name(name)] = struct{}{}
	}
	var sections []uvSection
	requirements, ok := readUVDependencies(manifest["requirements"], true, budget, unchecked)
	if !ok {
		return nil, nil, false
	}
	sections = append(sections, uvSection{dependencyType: dependencyTypeProd,
		dependencies: requirements})
	groups, ok := readUVSections(manifest["dependency-groups"], dependencyTypeDev, true, true,
		budget, unchecked)
	if !ok {
		return nil, nil, false
	}
	return append(sections, groups...), members, true
}

// readUVPackage reads one `[[package]]` table and reports whether uv's schema accepts it. The
// declarations of the project's own packages, the root and the workspace members, are charged to
// the declared-name budget, and those of every other package, which only the resolution check
// reads, are not.
func readUVPackage(table map[string]any, members map[string]struct{},
	budget *recordBudget) (uvPackage, bool) {
	var read uvPackage
	var ok bool
	// uv refuses a file with a package, dependency or member name, or an extra or group name, that
	// is not a name its grammar accepts (`PackageName`, `ExtraName` and `GroupName` in
	// crates/uv-normalize), which nameRe matches.
	if read.name, ok = table["name"].(string); !ok || !nameRe.MatchString(read.name) ||
		!uvPackageNames(table, &read.unchecked) {
		return read, false
	}
	// uv parses a present `version` as a PEP 440 version, which an empty string is not, and
	// refuses a number in it past uvVersionNumbers' limit.
	if read.version, ok = optionalString(table["version"]); !ok ||
		(read.version == "" && table["version"] != nil) ||
		(read.version != "" && !uvPEP440(read.version)) {
		return read, false
	}
	if read.sourceKind, read.sourceValue, read.sourceSubdirectory, ok = readUVSource(
		table["source"]); !ok {
		return read, false
	}
	if uvSourceUnsure(read.sourceKind, read.sourceValue) {
		read.unchecked++
	}
	if _, own := uvOwnership(read, members); !own {
		budget = nil
	}
	// uv refuses a registry package with no version (`LockErrorKind::MissingPackageVersion`).
	if read.sourceKind == "registry" && read.version == "" {
		return read, false
	}
	// uv refuses a git package whose `path` names neither a wheel nor a source archive
	// (`InvalidGitPath` in `PackageWire::unwire`).
	if read.sourceKind == "git" && !uvGitArchivePath(read.sourceValue) {
		return read, false
	}
	if sdist, present := table["sdist"]; present {
		fields, ok := sdist.(map[string]any)
		if !ok {
			return read, false
		}
		if read.hashes, ok = appendUVHash(read.hashes, fields["hash"]); !ok {
			return read, false
		}
		for _, key := range []string{"url", "path"} {
			if _, ok := optionalString(fields[key]); !ok {
				return read, false
			}
		}
		ok, unchecked := uvArtifactMetadata(fields)
		if !ok {
			return read, false
		}
		if unchecked {
			read.unchecked++
		}
	}
	wheels, ok := tableList(table["wheels"])
	if !ok {
		return read, false
	}
	hashRule, needsHash := uvWheelHashRule(read.sourceKind, read.sourceValue)
	for _, wheel := range wheels {
		// uv names a wheel by its url, path or filename, and refuses one with none
		// (`TryFrom<WheelWire> for Wheel`).
		version, named, unchecked := uvWheelVersion(wheel)
		if !named {
			return read, false
		}
		if unchecked {
			read.unchecked++
		}
		// uv refuses a wheel whose version differs from the package's, with or without the
		// wheel's local label (`InconsistentVersions` in `PackageWire::unwire`).
		locked, whole := pep440Key(uvTrimVersion(read.version)), pep440Key(uvTrimVersion(version))
		withoutLocal, _, _ := strings.Cut(whole, "+")
		if read.version != "" && locked != whole && locked != withoutLocal {
			return read, false
		}
		if read.hashes, ok = appendUVHash(read.hashes, wheel["hash"]); !ok {
			return read, false
		}
		metadataOK, metadataUnchecked := uvArtifactMetadata(wheel)
		if !metadataOK {
			return read, false
		}
		if metadataUnchecked {
			read.unchecked++
		}
		if _, hashed := wheel["hash"]; hashRule && hashed != needsHash {
			return read, false
		}
	}
	dependencies, ok := readUVDependencies(table["dependencies"], false, budget, &read.unchecked)
	if !ok {
		return read, false
	}
	read.sections = append(read.sections, uvSection{dependencyType: dependencyTypeProd,
		dependencies: dependencies})
	extras, ok := readUVSections(table["optional-dependencies"], dependencyTypeOptional, false, false,
		budget, &read.unchecked)
	if !ok {
		return read, false
	}
	read.sections = append(read.sections, extras...)
	// uv reads `dependency-groups` as an alias of `dev-dependencies`, and refuses a package with
	// both.
	groupsValue, hasDev := table["dev-dependencies"]
	if alias, hasAlias := table["dependency-groups"]; hasAlias {
		if hasDev {
			return read, false
		}
		groupsValue = alias
	}
	groups, ok := readUVSections(groupsValue, dependencyTypeDev, true, false, budget,
		&read.unchecked)
	if !ok {
		return read, false
	}
	read.sections = append(read.sections, groups...)
	return read, true
}

// uvArtifactMetadata reports whether uv reads an sdist's or wheel's `size`, an unsigned 64-bit
// integer, and `upload-time`, a jiff `Timestamp`, and whether that is unchecked. A size is a
// TOML integer of at least 0. A timestamp in the form uv writes, `YYYY-MM-DDTHH:MM:SS` with an
// optional fraction of up to nine digits and `Z`, is read when its date and time exist. jiff reads
// other forms too, and a TOML date and time is passed to it as a value this table does not
// follow, so either is unchecked.
func uvArtifactMetadata(fields map[string]any) (ok, unchecked bool) {
	if size, present := fields["size"]; present {
		if number, isInteger := size.(int64); !isInteger || number < 0 {
			return false, false
		}
	}
	// serde reads `upload_time` as an alias of `upload-time`, and refuses both at once as a
	// duplicate field.
	uploaded, present := fields["upload-time"]
	alias, aliasPresent := fields["upload_time"]
	switch {
	case present && aliasPresent:
		return false, false
	case aliasPresent:
		uploaded, present = alias, true
	}
	if !present {
		return true, false
	}
	// jiff reads a timestamp from a string only, so a TOML date and time or a number is refused.
	text, isString := uploaded.(string)
	if !isString {
		return false, false
	}
	if !uvTimestampRe.MatchString(text) || text[17:19] == "60" {
		return true, true
	}
	parsed, err := time.Parse(time.RFC3339Nano, text)
	return err == nil && parsed.Unix() <= uvTimestampMax, false
}

// uvTimestampMax is the second of jiff's `Timestamp::MAX`, 9999-12-30T22:00:00.999999999Z, past
// which jiff refuses a timestamp.
const uvTimestampMax = 253402207200

// backslashSeparates is true where `\` separates the parts of a path, which is Windows only.
var backslashSeparates = runtime.GOOS == "windows"

// uvTimestampRe is the timestamp form uv writes.
var uvTimestampRe = regexp.MustCompile(`^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(?:\.[0-9]{1,9})?Z$`)

// uvGitArchivePath reports whether a git source's last `path` query pair, when it has one, names
// a file with an extension `DistExtension::from_path` reads (crates/uv-distribution-filename/src/
// extension.rs): `whl`, `zip`, `tar`, `tgz`, `tbz`, `txz` or `tlz` as written, or `gz`, `bz2`,
// `xz`, `lz`, `lzma` or `zst` after a stem whose own extension is `tar` in any case, each as
// Rust's `Path::extension` reads the last component's name.
func uvGitArchivePath(location string) bool {
	rest, _, _ := strings.Cut(location, "#")
	_, query, _ := strings.Cut(rest, "?")
	path, present := "", false
	for pair := range strings.SplitSeq(query, "&") {
		key, value, _ := strings.Cut(pair, "=")
		if formValue(key) == "path" {
			path, present = formValue(value), true
		}
	}
	return !present || uvDistExtension(path, backslashSeparates)
}

// uvDistExtension reports whether a path's last component, as Rust's `Path::file_name` reads it,
// has an extension `DistExtension::from_path` reads.
func uvDistExtension(path string, backslashSeparates bool) bool {
	name, named := rustFileName(path, backslashSeparates)
	extension := func(name string) (stem, extension string, found bool) {
		dot := strings.LastIndexByte(name, '.')
		if dot <= 0 {
			return name, "", false
		}
		return name[:dot], name[dot+1:], true
	}
	stem, last, found := extension(name)
	if !named || !found {
		return false
	}
	switch last {
	case "whl", "zip", "tar", "tgz", "tbz", "txz", "tlz":
		return true
	case "gz", "bz2", "xz", "lz", "lzma", "zst":
		_, inner, innerFound := extension(stem)
		return innerFound && strings.EqualFold(inner, "tar")
	}
	return false
}

// uvLockNames reports whether every name uv reads outside the packages, in fields the table does
// not otherwise read, is one uv's name grammar accepts, as uv refuses the file otherwise: the
// `conflicts` items, the `[options]` per-package settings and the `[manifest]` default groups,
// group settings, constraints, overrides, exclusions, build constraints and dependency metadata.
func uvLockNames(document map[string]any, unchecked *int) bool {
	if value, present := document["conflicts"]; present && !uvConflicts(value) {
		return false
	}
	for _, key := range []string{"resolution-markers", "supported-markers", "required-markers"} {
		if !uvMarkerList(document[key]) {
			return false
		}
	}
	if value, present := document["options"]; present {
		options, ok := value.(map[string]any)
		if !ok || !uvNameKeys(options["prerelease-package"]) ||
			!uvNameKeys(options["exclude-newer-package"]) {
			return false
		}
	}
	manifest, ok := document["manifest"].(map[string]any)
	if !ok {
		return true
	}
	if !uvDefaultGroups(manifest["default-groups"]) ||
		!uvGroupRequiresPython(manifest["group-requires-python"]) {
		return false
	}
	for _, key := range []string{"constraints", "build-constraints"} {
		if !uvRequirementList(manifest[key], unchecked) {
			return false
		}
	}
	// A list of tables may be written as an array of tables, which the decoder returns as a list
	// of tables, and uv reads either.
	overrides, ok := uvList(manifest["overrides"])
	if !ok {
		return false
	}
	for _, entry := range overrides {
		// An override is a table read as a package override, and failing that as a requirement
		// (`Override` in crates/uv-configuration/src/overrides.rs), so it is refused here only
		// when it fails as both.
		table, ok := entry.(map[string]any)
		listed := func(value any) bool { return uvRequirementList(value, unchecked) }
		if !ok || (!uvRequirementNames(table, unchecked) && !uvScoped(table, listed)) {
			return false
		}
	}
	excludes, ok := uvList(manifest["excludes"])
	if !ok {
		return false
	}
	for _, entry := range excludes {
		// An exclusion is a name, or a table of a package and the names it excludes
		// (`ExcludeDependency` in crates/uv-configuration/src/excludes.rs).
		name, isName := entry.(string)
		table, isTable := entry.(map[string]any)
		if (isName && !nameRe.MatchString(name)) || (isTable && !uvScoped(table, uvNames)) ||
			(!isName && !isTable) {
			return false
		}
	}
	metadata, ok := tableList(manifest["dependency-metadata"])
	if !ok {
		return false
	}
	for _, static := range metadata {
		// `StaticMetadata` in crates/uv-distribution-types/src/dependency_metadata.rs, with
		// `deny_unknown_fields`, `provides-extras` an alias of `provides-extra`, which serde
		// refuses together, and `requires-dist` PEP 508 strings.
		for key := range static {
			switch key {
			case "name", "version", "requires-dist", "requires-python", "provides-extra",
				"provides-extras":
			default:
				return false
			}
		}
		extras, hasExtra := static["provides-extra"]
		if alias, hasAlias := static["provides-extras"]; hasAlias {
			if hasExtra {
				return false
			}
			extras = alias
		}
		name, ok := static["name"].(string)
		requires, listed := stringList(static["requires-dist"])
		version, isVersion := optionalString(static["version"])
		requiresPython, isSpecifiers := optionalString(static["requires-python"])
		if !ok || !nameRe.MatchString(name) || !uvNames(extras) || !listed || !isVersion ||
			(static["version"] != nil && !uvPEP440(version)) || !isSpecifiers ||
			(static["requires-python"] != nil && !uvSpecifiers(requiresPython)) {
			return false
		}
		for _, requirement := range requires {
			url, ok := pep508Requirement(requirement)
			if !ok {
				return false
			}
			if url {
				*unchecked++
			}
		}
	}
	return true
}

// uvList returns a TOML array, an array of tables included, and reports whether the value is
// one or absent.
func uvList(value any) ([]any, bool) {
	switch typed := value.(type) {
	case nil:
		return nil, true
	case []any:
		return typed, true
	case []map[string]any:
		list := make([]any, 0, len(typed))
		for _, table := range typed {
			list = append(list, table)
		}
		return list, true
	}
	return nil, false
}

// uvPackageNames reports whether a package's names that the table does not otherwise read are
// ones uv's name grammar accepts: its `[package.metadata]` requirements, extras and groups, its
// default groups and its group settings (`PackageWire` and `PackageMetadataWire`).
func uvPackageNames(table map[string]any, unchecked *int) bool {
	if !uvDefaultGroups(table["default-groups"]) || !uvGroupRequiresPython(table["group-requires-python"]) ||
		!uvMarkerList(table["resolution-markers"]) {
		return false
	}
	value, present := table["metadata"]
	if !present {
		return true
	}
	metadata, ok := value.(map[string]any)
	if !ok || !uvRequirementList(metadata["requires-dist"], unchecked) ||
		!uvNames(metadata["provides-extras"]) {
		return false
	}
	// `dependency-groups` is an alias of `requires-dev`, and serde refuses a table with both.
	groups, hasDev := metadata["requires-dev"]
	if alias, hasAlias := metadata["dependency-groups"]; hasAlias {
		if hasDev {
			return false
		}
		groups = alias
	}
	return uvRequirementTable(groups, unchecked)
}

// uvConflicts reports whether uv reads a `conflicts` value (`Conflicts`, `ConflictSet` and
// `ConflictItemWire` in crates/uv-pypi-types/src/conflicts.rs): a list of sets, each a list of at
// least two different items, each a table with only `package`, `extra` and `group`, a `package`,
// and not both an `extra` and a `group`, every one of them a name.
func uvConflicts(value any) bool {
	sets, ok := value.([]any)
	if !ok {
		return false
	}
	for _, set := range sets {
		items, ok := tableList(set)
		if !ok {
			return false
		}
		distinct := map[string]struct{}{}
		for _, item := range items {
			identity, ok := uvConflictItem(item)
			if !ok {
				return false
			}
			distinct[identity] = struct{}{}
		}
		if len(distinct) < 2 {
			return false
		}
	}
	return true
}

// uvConflictItem returns the normalized identity of a conflict item (`ConflictItem`, read through
// `ConflictItemWire`) and reports whether uv reads it: a table with only `package`, `extra` and
// `group`, a `package`, and not both an `extra` and a `group`, every one of them a name.
func uvConflictItem(item map[string]any) (string, bool) {
	for key := range item {
		if key != "package" && key != "extra" && key != "group" {
			return "", false
		}
	}
	name, ok := item["package"].(string)
	_, hasExtra := item["extra"]
	_, hasGroup := item["group"]
	if !ok || !nameRe.MatchString(name) || (hasExtra && hasGroup) {
		return "", false
	}
	identity := pep503Name(name)
	for _, key := range []string{"extra", "group"} {
		if part, present := item[key]; present {
			text, ok := part.(string)
			if !ok || !nameRe.MatchString(text) {
				return "", false
			}
			identity += "\x00" + key + "\x00" + pep503Name(text)
		}
	}
	return identity, true
}

// uvScoped reports whether a table is a package-scoped override or exclusion: only `package` and
// `dependencies`, a `package` table with only a `name`, which is a name, and a `version`, and
// `dependencies` that the given check accepts.
func uvScoped(table map[string]any, dependencies func(any) bool) bool {
	for key := range table {
		if key != "package" && key != "dependencies" {
			return false
		}
	}
	target, ok := table["package"].(map[string]any)
	if !ok {
		return false
	}
	for key := range target {
		if key != "name" && key != "version" {
			return false
		}
	}
	// The package's `version` is uv's `Option<Version>`.
	if value, present := target["version"]; present {
		if version, isString := value.(string); !isString || !uvPEP440(version) {
			return false
		}
	}
	name, ok := target["name"].(string)
	listed, present := table["dependencies"]
	return ok && nameRe.MatchString(name) && present && dependencies(listed)
}

// uvRequirementTable reports whether a table keyed by group names, with lists of requirements as
// values, has names uv's grammar accepts throughout.
func uvRequirementTable(value any, unchecked *int) bool {
	if value == nil {
		return true
	}
	table, ok := value.(map[string]any)
	if !ok || !uvNameKeys(table) {
		return false
	}
	for _, requirements := range table {
		if !uvRequirementList(requirements, unchecked) {
			return false
		}
	}
	return true
}

// uvRequirementList reports whether a value is a list of requirement tables whose names uv's
// grammar accepts (uvRequirementNames).
func uvRequirementList(value any, unchecked *int) bool {
	tables, ok := tableList(value)
	if !ok {
		return false
	}
	for _, table := range tables {
		if !uvRequirementNames(table, unchecked) {
			return false
		}
	}
	return true
}

// uvRequirementNames reports whether a requirement table has a `name`, and `extras` and `groups`
// when present, that uv's grammar accepts, and a `marker`, when present, that uv's marker parser
// reads as a dependency's (`Requirement` in crates/uv-distribution-types/src/requirement.rs,
// `MarkerTree::deserialize_dependency`), and a source uv reads (uvRequirementSpecifier), counting
// one this table does not decide in unchecked.
func uvRequirementNames(table map[string]any, unchecked *int) bool {
	name, ok := table["name"].(string)
	if !ok || !nameRe.MatchString(name) || !uvNames(table["extras"]) || !uvNames(table["groups"]) ||
		!uvMarker(table["marker"], false) {
		return false
	}
	ok, unsure := uvRequirementSpecifier(table)
	if ok && unsure {
		*unchecked++
	}
	return ok
}

// uvRequirementSpecifier reports whether uv reads a requirement's `specifier`. A requirement's
// source is an untagged enum flattened into it (`RequirementSourceWire`), whose registry form,
// with `specifier`, is tried after the git, url, path, directory, editable and virtual forms, so
// the specifier is read only when none of them matches: a string for each key, and for url a
// `subdirectory` that is absent or a string. The git form takes any string, and uv then refuses
// the file when it is not a git URL (`TryFrom<RequirementSourceWire>`), checked as a package's
// git source is but with the commit fragment optional (uvGitURL), and unchecked when rust-url's
// domain checks decide (uvHostUnsure). A url's path and a path must end in an extension
// `DistExtension::from_path` reads (uvDirectURL, uvDistExtension). The registry form's `index` is
// a URL, and its `conflict` a conflict item (uvConflictItem). The second result reports a source
// this table does not decide.
func uvRequirementSpecifier(table map[string]any) (ok, unchecked bool) {
	for _, key := range []string{"git", "url", "path", "directory", "editable", "virtual"} {
		location, isString := table[key].(string)
		// The url form also has an optional `subdirectory` path, and fails without a string one.
		if _, subdirectoryOK := optionalString(table["subdirectory"]); isString &&
			(key != "url" || subdirectoryOK) {
			switch key {
			case "git":
				location = uvURLInput(location)
				if !uvGitURL(location, false) || !uvGitArchivePath(location) {
					return false, false
				}
				return true, uvHostUnsure(location)
			case "url":
				// A url rust-url refuses fails the form, and the later forms are tried.
				decided, archive := uvDirectURL(location)
				return archive || !decided, !decided
			case "path":
				return uvDistExtension(location, backslashSeparates), false
			}
			return true, false
		}
	}
	// The registry form also has an optional `index` URL and an optional `conflict` item, so an
	// index that is not a string, or that rust-url refuses, or a conflict uv does not read as an
	// item, fails it, and with it every form.
	specifier, ok := optionalString(table["specifier"])
	index, indexOK := optionalString(table["index"])
	if !ok || !indexOK || !uvSpecifiers(specifier) {
		return false, false
	}
	if conflict, present := table["conflict"]; present {
		item, isTable := conflict.(map[string]any)
		if _, itemOK := uvConflictItem(item); !isTable || !itemOK {
			return false, false
		}
	}
	if table["index"] == nil {
		return true, false
	}
	decided, parsed := uvIndexURL(index)
	return parsed || !decided, !decided
}

// uvIndexURL reports whether this table decides whether rust-url parses a URL, and if so whether
// it does: one with no scheme is refused, as there is no base URL, and an http or https URL is
// read when its authority is one uv's URL parser accepts (uvAuthority) and no host rust-url's
// domain checks decide (uvHostUnsure). Another scheme is not decided.
func uvIndexURL(location string) (decided, parsed bool) {
	location = uvURLInput(location)
	if !uvSchemeRe.MatchString(location) {
		return true, false
	}
	scheme, rest, _ := strings.Cut(location, ":")
	scheme = strings.ToLower(scheme)
	if (scheme != "http" && scheme != "https") || uvHostUnsure(location) {
		return false, false
	}
	return true, uvAuthority(scheme, rest)
}

// uvSchemeRe is a URL scheme as rust-url reads one, before its `:`.
var uvSchemeRe = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9+.-]*:`)

// uvDirectURL reports whether this table decides how uv reads a requirement's url, an http or
// https URL whose authority uv's URL parser accepts (uvAuthority) with no host rust-url's domain
// checks decide and no dot segment in its path, and if so whether the path's last part has an
// extension `DistExtension::from_path` reads. rust-url reads `\` as `/` in these URLs, and its
// percent-encoding changes no extension.
func uvDirectURL(location string) (decided, archive bool) {
	location = uvURLInput(location)
	scheme, rest, found := strings.Cut(location, ":")
	scheme = strings.ToLower(scheme)
	if !found || (scheme != "http" && scheme != "https") || !uvAuthority(scheme, rest) ||
		uvHostUnsure(location) {
		return false, false
	}
	rest = strings.TrimLeft(rest, `/\`)
	path := rest[strings.IndexAny(rest+"/", `/\?#`):]
	path, _, _ = strings.Cut(path, "?")
	path, _, _ = strings.Cut(path, "#")
	path = strings.ReplaceAll(path, `\`, "/")
	for part := range strings.SplitSeq(path, "/") {
		switch strings.ToLower(part) {
		case ".", "..", "%2e", ".%2e", "%2e.", "%2e%2e":
			return false, false
		}
	}
	return true, uvDistExtension(path, false)
}

// uvHostUnsure reports whether an http, https or file URL's host is one rust-url's domain checks
// decide: with a `%`, a character outside ASCII or an `xn--` label, which it decodes and passes
// through IDNA, which this table does not port. As in uvAuthority, `\` is a `/`, http and https
// read the host after any run of slashes, and file reads one only after `//`, and reads an empty
// one or a Windows drive letter there as a path.
func uvHostUnsure(location string) bool {
	scheme, rest, _ := strings.Cut(location, ":")
	rest = strings.ReplaceAll(rest, `\`, "/")
	switch strings.ToLower(scheme) {
	case "http", "https":
		rest = strings.TrimLeft(rest, "/")
	case "file":
		var found bool
		if rest, found = strings.CutPrefix(rest, "//"); !found {
			return false
		}
	default:
		return false
	}
	authority := rest[:strings.IndexAny(rest+"/", "/?#")]
	if len(authority) == 2 && (authority[1] == ':' || authority[1] == '|') &&
		authority[0]|0x20 >= 'a' && authority[0]|0x20 <= 'z' && strings.EqualFold(scheme, "file") {
		return false
	}
	host := authority[strings.LastIndexByte(authority, '@')+1:]
	if strings.ContainsFunc(host, func(char rune) bool { return char == '%' || char > 0x7f }) {
		return true
	}
	for label := range strings.SplitSeq(strings.ToLower(host), ".") {
		if strings.HasPrefix(label, "xn--") {
			return true
		}
	}
	return false
}

// uvGroupRequiresPython reports whether a `group-requires-python` table has group names for keys
// and version specifiers for values (`GroupMetadata`).
func uvGroupRequiresPython(value any) bool {
	if !uvNameKeys(value) {
		return false
	}
	table, _ := value.(map[string]any)
	for _, specifiers := range table {
		if text, ok := specifiers.(string); !ok || !uvSpecifiers(text) {
			return false
		}
	}
	return true
}

// uvSpecifiers reports whether uv reads a list of version specifiers (`VersionSpecifiers::from_str`
// in crates/uv-pep440/src/version_specifier.rs): an empty string, or one specifier, or several
// separated by commas, each read by uvSpecifier.
func uvSpecifiers(text string) bool {
	if text == "" {
		return true
	}
	for specifier := range strings.SplitSeq(text, ",") {
		if !uvSpecifier(specifier) {
			return false
		}
	}
	return true
}

// uvSpecifier reports whether uv reads one version specifier (`VersionSpecifier::from_str`,
// `from_pattern` and `from_version`): after white space, an operator, `==`, `!=`, `<`, `<=`, `>`,
// `>=`, `~=` or `===`, then after white space a version up to the next white space, then only
// white space. The version is a version uv's parser reads, or a release with a trailing `.*` after
// `==` or `!=`. A local label is refused after `<`, `<=`, `>`, `>=` and `~=`, and `~=` needs two
// release numbers. `===` takes a version as the others do.
func uvSpecifier(specifier string) bool {
	rest := strings.TrimLeftFunc(specifier, unicode.IsSpace)
	operatorEnd := strings.IndexFunc(rest, func(char rune) bool { return !strings.ContainsRune("=!~<>", char) })
	if operatorEnd < 0 {
		operatorEnd = len(rest)
	}
	operator := rest[:operatorEnd]
	rest = strings.TrimLeftFunc(rest[operatorEnd:], unicode.IsSpace)
	versionEnd := strings.IndexFunc(rest, unicode.IsSpace)
	if versionEnd < 0 {
		versionEnd = len(rest)
	}
	version := rest[:versionEnd]
	if strings.TrimLeftFunc(rest[versionEnd:], unicode.IsSpace) != "" || version == "" {
		return false
	}
	switch operator {
	case "==", "!=", "<", "<=", ">", ">=", "~=", "===":
	default:
		return false
	}
	if release, star := strings.CutSuffix(version, ".*"); star {
		parts := uvWildcardRe.FindStringSubmatch(release)
		return parts != nil && (operator == "==" || operator == "!=") && uvVersionNumbers(release)
	}
	parts := versionPartsRe.FindStringSubmatch(version)
	if parts == nil || !asciiOnly(version) || !uvVersionNumbers(version) {
		return false
	}
	local := strings.Contains(version, "+")
	switch operator {
	case "<", "<=", ">", ">=":
		return !local
	case "~=":
		return !local && strings.Contains(parts[2], ".")
	}
	return true
}

// uvWildcardRe matches the version before a trailing `.*`: an optional `v` and epoch and a
// release, as uv's parser reads a wildcard only right after the release.
var uvWildcardRe = regexp.MustCompile(`^(?i)v?(?:[0-9]+!)?[0-9]+(?:\.[0-9]+)*$`)

// pep508Requirement reports whether uv's PEP 508 parser reads a requirement string
// (`parse_pep508_requirement` in crates/uv-pep508/src/lib.rs), and whether it is the `name @ url`
// form, whose URL this table does not read. After the name and extras (pep508NameEnd) and white
// space comes `@` and a URL, a parenthesized list of version specifiers, a list of them starting
// with an operator character and ending at `;` or the end, or nothing. A list may end in a comma.
// After white space, `;` starts a marker that runs to the end, read as a dependency's, and after a
// parenthesized list a `#` starts text uv ignores. With nothing after the name, a name that looks
// like an archive (`.whl`, `.zip`, `.tgz`, `.tar` or `.tar.gz`) is refused.
func pep508Requirement(requirement string) (url, ok bool) {
	name, rest, ok := pep508NameEnd(requirement)
	if !ok {
		return false, false
	}
	rest = strings.TrimLeftFunc(rest, unicode.IsSpace)
	// specifierList reads a comma-separated list, which may end in a comma after one specifier.
	specifierList := func(list string) bool {
		parts := strings.Split(list, ",")
		if len(parts) > 1 && strings.TrimFunc(parts[len(parts)-1], unicode.IsSpace) == "" {
			parts = parts[:len(parts)-1]
		}
		for _, part := range parts {
			if !uvSpecifier(part) {
				return false
			}
		}
		return true
	}
	parenthesized := false
	switch {
	case strings.HasPrefix(rest, "@"):
		return true, true
	case strings.HasPrefix(rest, "("):
		list, after, closed := strings.Cut(strings.TrimLeftFunc(rest[1:], unicode.IsSpace), ")")
		if !closed || !specifierList(list) {
			return false, false
		}
		rest, parenthesized = after, true
	case rest != "" && strings.ContainsRune("<=>~!", rune(rest[0])):
		list, _, _ := strings.Cut(rest, ";")
		if !specifierList(list) {
			return false, false
		}
		rest = rest[len(list):]
	case rest == "" || rest[0] == ';':
		extension := name[strings.LastIndexByte(name, '.')+1:]
		if strings.Contains(name, ".") && (extension == "whl" || extension == "zip" ||
			extension == "tgz" || extension == "tar" || strings.HasSuffix(name, ".tar.gz")) {
			return false, false
		}
	default:
		return false, false
	}
	rest = strings.TrimLeftFunc(rest, unicode.IsSpace)
	if marker, found := strings.CutPrefix(rest, ";"); found {
		return false, pep508Marker(marker, false)
	}
	return false, rest == "" || (parenthesized && rest[0] == '#')
}

// uvMarkerList reports whether a value is absent or a list of markers uv's marker parser reads as
// environment selectors (`SimplifiedMarkerTree`, read with `MarkerTree::deserialize_environment`).
func uvMarkerList(value any) bool {
	markers, ok := stringList(value)
	if !ok {
		return false
	}
	for _, marker := range markers {
		if !pep508Marker(marker, true) {
			return false
		}
	}
	return true
}

// uvMarker reports whether a value is absent or a marker string uv's marker parser reads, as an
// environment selector or as a dependency's.
func uvMarker(value any, environment bool) bool {
	if value == nil {
		return true
	}
	marker, ok := value.(string)
	return ok && pep508Marker(marker, environment)
}

// uvDefaultGroups reports whether uv reads a `default-groups` value: absent, the string `all`, or
// a list of group names (`DefaultGroups` in crates/uv-normalize/src/group_name.rs).
func uvDefaultGroups(value any) bool {
	if text, ok := value.(string); ok {
		return text == "all"
	}
	return uvNames(value)
}

// uvNames reports whether a value is absent or a list of strings that uv's name grammar accepts.
func uvNames(value any) bool {
	names, ok := stringList(value)
	if !ok {
		return false
	}
	for _, name := range names {
		if !nameRe.MatchString(name) {
			return false
		}
	}
	return true
}

// uvNameKeys reports whether a value is absent or a table whose keys uv's name grammar accepts.
func uvNameKeys(value any) bool {
	if value == nil {
		return true
	}
	table, ok := value.(map[string]any)
	if !ok {
		return false
	}
	for name := range table {
		if !nameRe.MatchString(name) {
			return false
		}
	}
	return true
}

// pep508Names reports whether uv's PEP 508 parser reads the name and extras that begin a
// requirement string (`parse_name` and `parse_extras_cursor` in crates/uv-pep508/src/lib.rs):
// after any white space, a name of letters, digits, `-`, `_` and `.` that starts and ends with a
// letter or digit, then after any white space an optional `[`, a comma-separated list of such
// names with white space around them, and `]`. The rest of the string is not read.
func pep508Names(requirement string) bool {
	_, _, ok := pep508NameEnd(requirement)
	return ok
}

// pep508NameEnd reads the name and extras that begin a requirement string as pep508Names does,
// and returns the name, the text after them and whether uv's parser reads them.
func pep508NameEnd(requirement string) (name, after string, ok bool) {
	// readName returns the run of name characters at its start, the text after it, and whether
	// the run is a name, which nameRe matches.
	readName := func(text string) (string, string, bool) {
		end := strings.IndexFunc(text, func(char rune) bool {
			return !(char < 0x80 && (char == '-' || char == '_' || char == '.' ||
				unicode.IsLetter(char) || unicode.IsDigit(char)))
		})
		if end < 0 {
			end = len(text)
		}
		return text[:end], text[end:], nameRe.MatchString(text[:end])
	}
	name, rest, ok := readName(strings.TrimLeftFunc(requirement, unicode.IsSpace))
	if !ok {
		return "", "", false
	}
	afterName := rest
	rest, open := strings.CutPrefix(strings.TrimLeftFunc(rest, unicode.IsSpace), "[")
	if !open {
		return name, afterName, true
	}
	rest = strings.TrimLeftFunc(rest, unicode.IsSpace)
	for first := true; ; first = false {
		if closed, found := strings.CutPrefix(rest, "]"); found {
			return name, closed, true
		}
		if !first {
			if rest, ok = strings.CutPrefix(rest, ","); !ok {
				return "", "", false
			}
			rest = strings.TrimLeftFunc(rest, unicode.IsSpace)
		}
		var named bool
		if _, rest, named = readName(rest); !named {
			return "", "", false
		}
		if next, _ := utf8.DecodeRuneInString(rest); rest != "" && next != ',' && next != ']' &&
			!unicode.IsSpace(next) {
			return "", "", false
		}
		rest = strings.TrimLeftFunc(rest, unicode.IsSpace)
	}
}

// readUVSource reads a package's or a dependency's `source` table as its kind and value, and for
// a `url` source its `subdirectory`, and reports whether uv's schema accepts it: a table with one
// of uvSourceKeys, read in that order, whose value is a string, for git the commit uv locked, and
// a `subdirectory` that is a string when present (`SourceWire::Direct`).
func readUVSource(value any) (kind, location, subdirectory string, ok bool) {
	source, isTable := value.(map[string]any)
	if !isTable {
		return "", "", "", false
	}
	// serde tries each form in turn and takes the first whose fields have the types it reads,
	// ignoring the keys it does not know, and only then checks a git URL, so a git form uv
	// refuses is not passed over.
	for _, key := range uvSourceKeys {
		found, isString := source[key].(string)
		if !isString {
			continue
		}
		if key == "url" {
			var subdirectoryOK bool
			if subdirectory, subdirectoryOK = optionalString(source["subdirectory"]); !subdirectoryOK {
				continue
			}
			if _, present := source["subdirectory"]; present {
				subdirectory = "\x00" + subdirectory
			}
		}
		kind, location = key, found
		break
	}
	// uv parses a git source with rust-url, which first removes each tab and newline and trims
	// control characters and spaces from both ends, so the cleaned string is the source.
	if kind == "git" {
		location = uvURLInput(location)
	}
	if kind == "" || (kind == "git" && !uvGitSource(location)) {
		return "", "", "", false
	}
	return kind, location, subdirectory, true
}

// uvSourceUnsure reports whether rust-url may refuse a package's source that this table reads:
// a git source, which uv parses when it reads the file, with a host its domain checks decide
// (uvHostUnsure), or an http, https or file url source, which uv parses when it installs the
// package (`to_dist`), with such a host or an authority uv's URL parser refuses (uvAuthority).
func uvSourceUnsure(kind, location string) bool {
	switch kind {
	case "git":
		return uvHostUnsure(location)
	case "url":
		location = uvURLInput(location)
		scheme, rest, _ := strings.Cut(location, ":")
		switch scheme = strings.ToLower(scheme); scheme {
		case "http", "https", "file":
			return !uvAuthority(scheme, rest) || uvHostUnsure(location)
		}
	}
	return false
}

// uvURLInput is a URL as rust-url's `Input::new` reads it: with leading and trailing control
// characters and spaces trimmed and each tab, line feed and carriage return removed.
func uvURLInput(location string) string {
	location = strings.TrimFunc(location, func(char rune) bool { return char <= ' ' })
	return strings.Map(func(char rune) rune {
		if char == '\t' || char == '\n' || char == '\r' {
			return -1
		}
		return char
	}, location)
}

// uvGitSource reports whether uv reads a git source (the git arm of `SourceWire`, with
// `GitSource::from_url` and `GitUrl::from_fields` in crates/uv-git-types/src/lib.rs): an http,
// https, ssh or file URL, the commit uv locked as its fragment, and a requested `rev` that, when
// it is itself a full commit, is that commit (`RevisionMismatch`). As uv reads the query, the last
// of `tag`, `branch` and `rev` is the requested reference. The URL's authority must be one uv's
// URL parser accepts (`InvalidGitSourceUrl`).
func uvGitSource(location string) bool {
	return uvGitURL(location, true)
}

// uvGitURL is uvGitSource with the commit fragment required, as for a package's source, or
// optional, as for a manifest requirement, whose fragment, when present, is still a commit
// (`GitOid::from_str`).
func uvGitURL(location string, commitRequired bool) bool {
	rest, fragment, found := strings.Cut(location, "#")
	if (commitRequired || found) && !uvCommit(fragment) {
		return false
	}
	scheme, after, hasScheme := strings.Cut(rest, ":")
	scheme = strings.ToLower(scheme)
	switch scheme {
	case "http", "https", "ssh", "file":
	default:
		return false
	}
	if !hasScheme || !uvAuthority(scheme, after) || uvAmbiguousCredentials(scheme, after) {
		return false
	}
	_, query, _ := strings.Cut(rest, "?")
	revision, isRevision := "", false
	for pair := range strings.SplitSeq(query, "&") {
		key, value, _ := strings.Cut(pair, "=")
		switch formValue(key) {
		case "tag", "branch":
			isRevision = false
		case "rev":
			revision, isRevision = formValue(value), true
		}
	}
	return !found || !isRevision || !uvCommit(revision) || strings.EqualFold(revision, fragment)
}

// uvWheelHashRule reports whether uv requires a package's wheels to have or to lack a hash, and
// which (`Source::requires_hash`, checked in `Lock::new`): a url or path source requires one, a git
// source requires one when its query has a `path` pair (`GitSource::from_url`) and otherwise
// refuses one, a directory, editable or virtual source refuses one, and a registry source allows
// either.
func uvWheelHashRule(kind, location string) (rule, needsHash bool) {
	switch kind {
	case "url", "path":
		return true, true
	case "directory", "editable", "virtual":
		return true, false
	case "git":
		rest, _, _ := strings.Cut(location, "#")
		_, query, _ := strings.Cut(rest, "?")
		for pair := range strings.SplitSeq(query, "&") {
			key, _, _ := strings.Cut(pair, "=")
			if formValue(key) == "path" {
				return true, true
			}
		}
		return true, false
	}
	return false, false
}

// uvAmbiguousCredentials reports whether uv refuses a URL as one whose credentials are ambiguous
// (`SafeUrl::reject_ambiguous_credentials` in crates/uv-redacted/src/lib.rs): a scheme other than
// `file`, no password, and a path, after rust-url removes its dot segments (uvDotSegments), with a
// `:`, not followed by `//`, and a later `@`.
func uvAmbiguousCredentials(scheme, rest string) bool {
	if scheme == "file" {
		return false
	}
	rest, _, _ = strings.Cut(rest, "?")
	authority, path := "", rest
	if scheme == "ssh" {
		if after, found := strings.CutPrefix(rest, "//"); found {
			authority, path = after, ""
			if end := strings.IndexByte(after, '/'); end >= 0 {
				authority, path = after[:end], after[end:]
			}
		}
	} else {
		authority = strings.TrimLeft(strings.ReplaceAll(rest, `\`, "/"), "/")
		path = ""
		if end := strings.IndexByte(authority, '/'); end >= 0 {
			authority, path = authority[:end], authority[end:]
		}
	}
	if at := strings.LastIndex(authority, "@"); at >= 0 {
		if _, password, _ := strings.Cut(authority[:at], ":"); password != "" {
			return false
		}
	}
	path = uvDotSegments(path, scheme != "ssh")
	// A colon not followed by `//` that comes before the last `@`, found in one pass.
	last := strings.LastIndexByte(path, '@')
	for index := 0; index < last; index++ {
		if path[index] == ':' && !strings.HasPrefix(path[index+1:], "//") {
			return true
		}
	}
	return false
}

// uvDotSegments is a path as the WHATWG path state leaves it: a path that does not start with `/`
// is opaque and kept, and otherwise a `.` segment, `%2e` in any case included, is dropped and a
// `..` segment drops the one before it, each leaving an empty last segment when it is last. A
// special scheme's `\` separates segments too.
func uvDotSegments(path string, special bool) string {
	if special {
		path = strings.ReplaceAll(path, `\`, "/")
	}
	if !strings.HasPrefix(path, "/") {
		return path
	}
	segments := strings.Split(path[1:], "/")
	kept := make([]string, 0, len(segments))
	for index, segment := range segments {
		last := index == len(segments)-1
		switch strings.ToLower(segment) {
		case "..", ".%2e", "%2e.", "%2e%2e":
			if len(kept) > 0 {
				kept = kept[:len(kept)-1]
			}
		case ".", "%2e":
		default:
			kept = append(kept, segment)
			continue
		}
		if last {
			kept = append(kept, "")
		}
	}
	return "/" + strings.Join(kept, "/")
}

// uvAuthority reports whether the part of a URL after its scheme has an authority the WHATWG URL
// parser uv uses (rust-url) accepts. `http`, `https` and `file` are special schemes: `\` is a
// `/`, `http` and `https` read the authority after any run of slashes, even none, and need a
// host, and `file` reads a host only after `//`, with no user information or port, and reads a
// Windows drive letter there as a path. A special host is checked as `Host::parse_cow` does
// (uvSpecialHost). `ssh` reads an authority only after `//`, whose host has none of the
// characters an opaque host refuses (`parse_opaque_cow`). A bracketed host is an IPv6 address
// with no zone, a port is at most 65535, and a port or user information needs a host. The
// authority ends at the first `/`, `?` or `#`.
func uvAuthority(scheme, rest string) bool {
	special := scheme != "ssh"
	if special {
		rest = strings.ReplaceAll(rest, `\`, "/")
	}
	authority, found := strings.CutPrefix(rest, "//")
	if scheme == "http" || scheme == "https" {
		authority, found = strings.TrimLeft(rest, "/"), true
	}
	if !found {
		return true
	}
	if end := strings.IndexAny(authority, "/?#"); end >= 0 {
		authority = authority[:end]
	}
	if scheme == "file" {
		drive := len(authority) == 2 && (authority[0]|0x20 >= 'a' && authority[0]|0x20 <= 'z') &&
			(authority[1] == ':' || authority[1] == '|')
		if drive || authority == "" {
			return true
		}
		if strings.Contains(authority, "@") ||
			(strings.Contains(authority, ":") && !strings.HasPrefix(authority, "[")) {
			return false
		}
	}
	hasUser := strings.Contains(authority, "@")
	host := authority[strings.LastIndex(authority, "@")+1:]
	port, hasPort := "", false
	if strings.HasPrefix(host, "[") {
		closing := strings.Index(host, "]")
		if closing < 0 {
			return false
		}
		address, err := netip.ParseAddr(host[1:closing])
		if err != nil || !address.Is6() || address.Zone() != "" {
			return false
		}
		host, port = host[:closing+1], host[closing+1:]
		if port != "" && !strings.HasPrefix(port, ":") {
			return false
		}
		port, hasPort = strings.CutPrefix(port, ":")
		if scheme == "file" && hasPort {
			return false
		}
	} else {
		host, port, hasPort = strings.Cut(host, ":")
		if special && host != "" && !uvSpecialHost(host) {
			return false
		}
		if !special && strings.ContainsAny(host, "\x00 #<>@[\\]^|") {
			return false
		}
	}
	if (hasPort || hasUser) && host == "" {
		return false
	}
	if port != "" {
		number, err := strconv.Atoi(port)
		if err != nil || number < 0 || number > 65535 || strings.TrimLeft(port, "0123456789") != "" {
			return false
		}
	}
	return host != "" || (scheme != "http" && scheme != "https")
}

// uvSpecialHost reports whether rust-url's `Host::parse_cow` accepts a host of a special scheme
// that is not bracketed: percent-decoded, it has no control character, space, `#`, `%`, `/`,
// `:`, `<`, `>`, `?`, `@`, `[`, `\`, `]`, `^` or `|`, and when its last label is a number it is
// an IPv4 address the WHATWG IPv4 parser accepts. A host with a byte past ASCII is accepted
// without the IDNA mapping uv applies to it.
func uvSpecialHost(host string) bool {
	if decoded, err := url.PathUnescape(host); err == nil {
		host = decoded
	}
	for _, char := range []byte(host) {
		if char <= 0x20 || char == 0x7f || strings.IndexByte("#%/:<>?@[\\]^|", char) >= 0 {
			return false
		}
	}
	labels := strings.Split(host, ".")
	if len(labels) > 1 && labels[len(labels)-1] == "" {
		labels = labels[:len(labels)-1]
	}
	// A last label of digits, even ones that are not a number, such as `08`, or one the IPv4
	// number parser reads, makes the host an address (`ends_in_a_number`).
	last := labels[len(labels)-1]
	if _, isNumber := uvIPv4Number(last); !isNumber && (last == "" || strings.Trim(last, "0123456789") != "") {
		return true
	}
	if len(labels) > 4 {
		return false
	}
	for index, label := range labels {
		number, isNumber := uvIPv4Number(label)
		limit := uint64(255)
		if index == len(labels)-1 {
			limit = 1<<(8*(5-len(labels))) - 1
		}
		if !isNumber || number > limit {
			return false
		}
	}
	return true
}

// uvIPv4Number reads one part of an IPv4 address as the WHATWG IPv4 number parser does: hexadecimal
// after `0x`, octal after a leading `0`, and decimal otherwise.
func uvIPv4Number(part string) (uint64, bool) {
	base := 10
	switch {
	case len(part) >= 2 && (part[:2] == "0x" || part[:2] == "0X"):
		part, base = part[2:], 16
		if part == "" {
			return 0, true
		}
	case len(part) >= 2 && part[0] == '0':
		part, base = part[1:], 8
	}
	digits := map[int]string{8: "01234567", 10: "0123456789", 16: "0123456789abcdefABCDEF"}[base]
	if part == "" || strings.Trim(part, digits) != "" {
		return 0, false
	}
	number, err := strconv.ParseUint(part, base, 64)
	if err != nil {
		// Only a number past 64 bits fails here, which is past every limit.
		return math.MaxUint64, true
	}
	return number, true
}

// uvCommit reports whether a value is a commit as uv's `GitOid` reads it: 40 hexadecimal digits,
// a SHA-1 object name.
func uvCommit(value string) bool {
	if len(value) != 40 {
		return false
	}
	for _, char := range []byte(value) {
		if !strings.ContainsRune("0123456789abcdefABCDEF", rune(char)) {
			return false
		}
	}
	return true
}

// formValue decodes one part of a query as uv's URL parser does, or returns it as written when it
// has an invalid escape, which that parser keeps.
func formValue(part string) string {
	if decoded, err := url.QueryUnescape(part); err == nil {
		return decoded
	}
	return part
}

// appendUVHash appends a distribution's hash, when it has one, and reports whether uv reads it.
func appendUVHash(hashes []string, value any) ([]string, bool) {
	if value == nil {
		return hashes, true
	}
	hash, ok := value.(string)
	if !ok {
		return hashes, false
	}
	algorithm, digest, found := strings.Cut(hash, ":")
	length, known := uvHashHexLengths[algorithm]
	if !found || !known || length != len(digest) || strings.Contains(digest, ":") {
		return hashes, false
	}
	for _, char := range []byte(digest) {
		if !strings.ContainsRune("0123456789abcdefABCDEF", rune(char)) {
			return hashes, false
		}
	}
	return append(hashes, hash), true
}

// readUVSections reads a table whose keys are extras or groups and whose values are dependency
// lists, or the manifest's requirement lists. A group's name is kept as the section's group, and
// an extra's is not.
func readUVSections(value any, dependencyType string, named, requirements bool,
	budget *recordBudget, unchecked *int) ([]uvSection, bool) {
	if value == nil {
		return nil, true
	}
	table, ok := value.(map[string]any)
	if !ok {
		return nil, false
	}
	sections := make([]uvSection, 0, len(table))
	// The names are read in sorted order, so the declared-name budget runs out at the same place
	// for the same file.
	for _, name := range slices.Sorted(maps.Keys(table)) {
		dependencies, ok := readUVDependencies(table[name], requirements, budget, unchecked)
		if !ok || !nameRe.MatchString(name) {
			return nil, false
		}
		section := uvSection{dependencyType: dependencyType, dependencies: dependencies}
		if named {
			section.group = name
		}
		sections = append(sections, section)
	}
	return sections, true
}

// readUVDependencies reads a list of dependency tables, each with a name and, when the name alone
// does not pick a package, a version and a source. The manifest's requirements are uv's
// `Requirement`, which has its source's keys beside its name and ignores keys it does not know,
// so only their name is read. Past the declared-name budget the rest are not kept.
func readUVDependencies(value any, requirements bool,
	budget *recordBudget, unchecked *int) ([]uvDependency, bool) {
	tables, ok := tableList(value)
	if !ok {
		return nil, false
	}
	dependencies := make([]uvDependency, 0, len(tables))
	for _, table := range tables {
		var dependency uvDependency
		if dependency.name, ok = table["name"].(string); !ok || !nameRe.MatchString(dependency.name) {
			return nil, false
		}
		// A requirement's `extras` and `groups`, and a dependency's `extra`, are names.
		// A dependency's `marker` is a `SimplifiedMarkerTree`, an environment selector.
		if (requirements && !uvRequirementNames(table, unchecked)) ||
			(!requirements && (!uvNames(table["extra"]) || !uvMarker(table["marker"], true))) {
			return nil, false
		}
		if requirements {
			// A marker, a source or a registry's specifier, index or conflict may select some
			// of the packages of a name. `Requirement` ignores the keys it does not know.
			for _, key := range []string{"marker", "git", "url", "path", "directory", "editable",
				"virtual", "specifier", "index", "conflict"} {
				if _, present := table[key]; present {
					dependency.selective = true
				}
			}
			if budget == nil || budget.name() {
				dependencies = append(dependencies, dependency)
			}
			continue
		}
		// As for a package, a present version is a PEP 440 version, which an empty string is not.
		if dependency.version, ok = optionalString(table["version"]); !ok ||
			(dependency.version == "" && table["version"] != nil) ||
			(dependency.version != "" && !uvPEP440(dependency.version)) {
			return nil, false
		}
		if source, present := table["source"]; present {
			if dependency.sourceKind, dependency.sourceValue, dependency.sourceSubdirectory,
				ok = readUVSource(source); !ok {
				return nil, false
			}
			if dependency.sourceKind == "git" && uvHostUnsure(dependency.sourceValue) {
				*unchecked++
			}
		}
		// uv reads `extra` as a set of normalized names, and an absent `marker` as no marker.
		extras, _ := stringList(table["extra"])
		for index, extra := range extras {
			extras[index] = pep503Name(extra)
		}
		slices.Sort(extras)
		marker, _ := table["marker"].(string)
		dependency.edge = strings.Join(slices.Compact(extras), ",") + "\x00" + marker
		if budget == nil || budget.name() {
			dependencies = append(dependencies, dependency)
		}
	}
	return dependencies, true
}

// listUVPackages lists every package that is not the project's own code, with the relationship
// and dependency type the declarations of the root and the workspace members give it. The root is
// the package whose source is `editable = "."` or `virtual = "."`, or the member whose source is
// `directory = "."`, as uv's `Lock::root` finds it, and the manifest's requirements and groups are
// its declarations too. A workspace member, named in `[manifest] members`, and the root are not
// listed. A dependency names a package by its name, and by its version and source as well when the
// name alone does not pick one, and each form is matched as written. A package with no version, a
// source tree whose version is dynamic, is skipped without a count. When complete is false, a
// record or declaration was past a limit, so only a direct_root relationship and a prod type,
// which nothing raises, are given, and no groups.
func listUVPackages(gathered *collector, packages []uvPackage, manifest []uvSection,
	members map[string]struct{}, resolver uvResolver, complete bool) {
	// declaration is what every declaration of one dependency key gives, gathered once, so
	// attributing it to the packages it names costs the same however often it is declared.
	type declaration struct {
		relationship, dependencyType string
		groups                       map[string]struct{}
		checked                      *checkedList
	}
	declared := map[uvDependency]*declaration{}
	// uncertain contains, by name, the manifest requirements that select by a marker, a specifier or
	// a source among several packages of their name. uv matches such a requirement to the
	// packages its marker and specifier select, which this table does not evaluate, so it may
	// declare some of them and not others.
	uncertain := map[uvDependency]*declaration{}
	// ids are the packages' IDs. A package's dependency that names none of them is one the file
	// check let through only as a git URL uvGitKey does not serialize may be another spelling of a
	// package's, so it may declare any package of its name.
	ids := make(map[uvDependency]bool, len(resolver.own))
	for _, own := range resolver.own {
		ids[own] = true
	}
	// A package's dependency is declared for the one package it names, and a manifest
	// requirement, a specifier, for every package of its name.
	declare := func(sections []uvSection, relationship string, requirements bool) {
		for _, section := range sections {
			for _, dependency := range section.dependencies {
				key, resolved := resolver.resolve(dependency)
				if requirements || !resolved {
					key = resolver.intern(uvKey(dependency), false)
				}
				target := declared
				switch {
				case requirements && dependency.selective && resolver.count[key.name] > 1:
					// Kept by name, as each package of the name is looked up by its name.
					target, key = uncertain, uvDependency{name: key.name}
				case !requirements && !ids[key]:
					target, key = uncertain, uvDependency{name: key.name}
				}
				each, seen := target[key]
				if !seen {
					each = &declaration{groups: map[string]struct{}{}}
					target[key] = each
				}
				if relationshipRank[relationship] > relationshipRank[each.relationship] {
					each.relationship = relationship
				}
				if dependencyTypeRank[section.dependencyType] > dependencyTypeRank[each.dependencyType] {
					each.dependencyType = section.dependencyType
				}
				if section.group != "" {
					each.groups[section.group] = struct{}{}
				}
			}
		}
	}
	declare(manifest, relationshipDirectRoot, true)
	own := make([]bool, len(packages))
	known := len(members) > 0 || len(declared) > 0 || len(uncertain) > 0
	for index, read := range packages {
		var root bool
		root, own[index] = uvOwnership(read, members)
		switch {
		case root:
			declare(read.sections, relationshipDirectRoot, false)
			known = true
		case own[index]:
			declare(read.sections, relationshipDirectWorkspace, false)
			known = true
		}
	}
	for index, read := range packages {
		if gathered.result.Truncated {
			return
		}
		if own[index] || read.version == "" {
			continue
		}
		found := candidate{name: read.name, version: read.version, hashes: checkHashes(read.hashes)}
		found.location, found.locationOK, found.identity = uvLocation(read)
		if read.sourceKind == "registry" {
			found.index = read.sourceValue
		}
		if known {
			found.relationship = relationshipIndirect
		}
		for _, key := range []uvDependency{{name: resolver.own[index].name}, resolver.own[index]} {
			each, seen := declared[key]
			if !seen {
				continue
			}
			if relationshipRank[each.relationship] > relationshipRank[found.relationship] {
				found.relationship = each.relationship
			}
			if dependencyTypeRank[each.dependencyType] > dependencyTypeRank[found.dependencyType] {
				found.dependencyType = each.dependencyType
			}
			if each.checked == nil {
				checked := checkGroups(slices.Collect(maps.Keys(each.groups)))
				each.checked = &checked
			}
			found.groups = unionGroups(found.groups, *each.checked)
		}
		// A declaration that may not name this package is reported only where it changes nothing:
		// a relationship or dependency type it would raise, and a group it would add, are left
		// out and counted.
		if each, seen := uncertain[uvDependency{name: resolver.own[index].name}]; seen {
			if relationshipRank[each.relationship] > relationshipRank[found.relationship] {
				found.relationship, found.declarationWithheld = "", true
			}
			if dependencyTypeRank[each.dependencyType] > dependencyTypeRank[found.dependencyType] {
				found.dependencyType, found.declarationWithheld = "", true
			}
			for group := range each.groups {
				if !slices.Contains(found.groups.values, group) {
					found.declarationWithheld = true
				}
			}
		}
		// A record or declaration past a limit may declare this package too, which can raise its
		// relationship or dependency type and add groups, so only the highest of each is kept.
		if !complete {
			if found.relationship != relationshipDirectRoot {
				found.relationship = ""
			}
			if found.dependencyType != dependencyTypeProd {
				found.dependencyType = ""
			}
			found.groups = checkGroups(nil)
		}
		gathered.add(found)
	}
}

// uvLocation reads a package's source as a kind and a host, with the source as written as its
// identity, except for a registry, whose packages are told apart by host and hashes, and by the
// registry when no hash passes.
func uvLocation(read uvPackage) (resolution, bool, string) {
	switch read.sourceKind {
	case "registry":
		if uvRegistryURL(read.sourceValue) {
			// A `git+`, `hg+`, `svn+` or `bzr+` scheme is still an index URL, at its transport.
			// rust-url reads such a scheme as not special, so it has a host only after `//`, and
			// a `\` or a run of slashes is not rewritten.
			value := uvSpecialSlashes(uvURLInput(read.sourceValue))
			if scheme, rest, _ := strings.Cut(value, ":"); strings.Contains(scheme, "+") {
				_, transport, _ := strings.Cut(scheme, "+")
				value = transport + ":" + rest
				if transport != "file" && !strings.HasPrefix(rest, "//") {
					return resolution{Kind: kindRemote}, false, ""
				}
			}
			location, ok := remoteLocation(value, nil)
			if location.Kind != kindLocal {
				location.Kind = kindRemote
			}
			return location, ok, ""
		}
		location, ok := localLocation(read.sourceValue)
		return location, ok, ""
	case "git":
		location, ok := remoteLocation(uvSpecialSlashes(read.sourceValue), uvGitQuery)
		location.Kind = kindGit
		return location, ok, read.sourceValue
	case "url":
		// uv fetches the archive at the URL as rust-url reads it.
		location, ok := remoteLocation(uvSpecialSlashes(uvURLInput(read.sourceValue)), nil)
		// The subdirectory, after a NUL when present, tells apart packages built from one archive.
		return location, ok, read.sourceValue + read.sourceSubdirectory
	}
	location, ok := localLocation(read.sourceValue)
	return location, ok, read.sourceValue
}

// uvRegistryURL reports whether uv reads a registry source as a URL, which it does when the
// value, with control characters and spaces trimmed from both ends, starts with a scheme uv knows,
// matched case-sensitively, and otherwise reads as a path to a local index (`RegistrySourceWire`,
// with `split_scheme` and `Scheme::parse` in crates/uv-pep508/src/verbatim_url.rs).
func uvRegistryURL(value string) bool {
	value = strings.TrimFunc(value, func(char rune) bool { return char <= ' ' })
	scheme, _, found := strings.Cut(value, ":")
	letters := "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ"
	if !found || scheme == "" || !strings.ContainsRune(letters, rune(scheme[0])) ||
		strings.Trim(scheme, letters+"0123456789+-.") != "" {
		return false
	}
	// `Scheme::parse` reads `git+` and any transport after it as git.
	_, known := uvRegistrySchemes[scheme]
	return known || strings.HasPrefix(scheme, "git+")
}

// uvRegistrySchemes are the schemes `Scheme::parse` knows besides `git+` and a transport.
var uvRegistrySchemes = map[string]struct{}{"file": {}, "http": {}, "https": {},
	"bzr+http": {}, "bzr+https": {}, "bzr+ssh": {}, "bzr+sftp": {}, "bzr+ftp": {}, "bzr+lp": {},
	"bzr+file": {}, "hg+file": {}, "hg+http": {}, "hg+https": {}, "hg+ssh": {},
	"hg+static-http": {}, "svn+ssh": {}, "svn+http": {}, "svn+https": {}, "svn+svn": {},
	"svn+file": {}}

// uvSpecialSlashes writes an `http` or `https` URL with `//` after its scheme and `/` for `\`, as
// uv's URL parser reads one with any run of slashes or backslashes there, and returns any other
// value as written.
func uvSpecialSlashes(location string) string {
	scheme, rest, _ := strings.Cut(location, ":")
	if lower := strings.ToLower(scheme); lower != "http" && lower != "https" {
		return location
	}
	rest = strings.ReplaceAll(rest, `\`, "/")
	return scheme + "://" + strings.TrimLeft(rest, "/")
}

// uvGitQuery reports whether a git source's query has only the parameters uv writes.
func uvGitQuery(query url.Values) bool {
	for key, values := range query {
		if _, known := uvGitQueryKeys[key]; !known {
			return false
		}
		for _, value := range values {
			if !secretFree(value) || !credentialFree(value) {
				return false
			}
		}
	}
	return true
}

// markerKind is what an unquoted marker value names, or a quoted string.
type markerKind int

const (
	markerQuoted markerKind = iota
	markerVersion
	markerString
	markerExtra
	markerList
)

// markerValue is one side of a marker expression: its kind, for a list which list, whether it is
// a wheel variant marker, and a quoted string's text.
type markerValue struct {
	kind    markerKind
	key     string
	variant bool
	text    string
}

// markerKeys are the marker names uv's parser knows (`MarkerValue::from_str` in
// crates/uv-pep508/src/marker/tree.rs), by kind.
var markerKeys = map[string]markerKind{
	"implementation_name": markerString, "implementation_version": markerVersion,
	"os_name": markerString, "os.name": markerString, "platform_machine": markerString,
	"platform.machine": markerString, "platform_python_implementation": markerString,
	"platform.python_implementation": markerString, "python_implementation": markerString,
	"platform_release": markerString, "platform_system": markerString,
	"platform_version": markerString, "platform.version": markerString,
	"python_full_version": markerVersion, "python_version": markerVersion,
	"sys_platform": markerString, "sys.platform": markerString, "variant_label": markerString,
	"variant_namespaces": markerList, "variant_features": markerList,
	"variant_properties": markerList, "extras": markerList, "dependency_groups": markerList,
	"extra": markerExtra,
}

// pep508Marker reports whether uv's marker parser reads a marker string without an error
// (`parse_markers_cursor_with_context` and the functions it calls in
// crates/uv-pep508/src/marker/parse.rs), as an environment selector, which refuses the wheel
// variant markers, or as a dependency's. An expression is `and` and `or` joined terms, each a
// parenthesized expression or a value, an operator and a value, read iteratively so a deep nesting
// costs no stack. A version that does not parse, a comparison of two markers or two strings, and
// the other comparisons uv ignores with a warning are accepted, as uv accepts them.
func pep508Marker(marker string, environment bool) bool {
	rest, depth := marker, 0
	space := func() { rest = strings.TrimLeftFunc(rest, unicode.IsSpace) }
	for {
		space()
		if after, open := strings.CutPrefix(rest, "("); open {
			rest, depth = after, depth+1
			continue
		}
		var ok bool
		if rest, ok = markerExpression(rest, environment); !ok {
			return false
		}
		for {
			space()
			// The next word, up to white space or `(`, is `and` or `or`.
			word := ""
			for _, operator := range []string{"and", "or"} {
				after, found := strings.CutPrefix(rest, operator)
				next, _ := utf8.DecodeRuneInString(after)
				if found && (after == "" || unicode.IsSpace(next) || next == '(') {
					word, rest = operator, after
				}
			}
			if word != "" {
				break
			}
			if depth == 0 {
				return rest == ""
			}
			if rest, ok = strings.CutPrefix(rest, ")"); !ok {
				return false
			}
			depth--
		}
	}
}

// markerExpression reads one value, operator and value at the start of text, after any white
// space, and returns the text after it and whether uv's parser reads it without an error
// (`parse_marker_key_op_value`).
func markerExpression(text string, environment bool) (string, bool) {
	text = strings.TrimLeftFunc(text, unicode.IsSpace)
	left, text, ok := markerSide(text, environment)
	if !ok {
		return "", false
	}
	text = strings.TrimLeftFunc(text, unicode.IsSpace)
	operator, text, ok := markerOperator(text)
	if !ok {
		return "", false
	}
	text = strings.TrimLeftFunc(text, unicode.IsSpace)
	right, text, ok := markerSide(text, environment)
	if !ok {
		return "", false
	}
	membership := operator == "in" || operator == "not in"
	switch {
	case (left.variant && right.kind != markerQuoted) || (right.variant && left.kind != markerQuoted):
		return "", false
	case (left.key == "variant_label" || right.key == "variant_label") &&
		operator != "==" && operator != "!=" && !membership:
		return "", false
	case left.kind == markerList:
		return "", false
	case left.kind == markerQuoted && right.kind == markerList:
		if !membership {
			return "", false
		}
		parts := strings.Split(left.text, "::")
		switch right.key {
		case "variant_namespaces":
			return text, variantComponent(left.text, false)
		case "variant_features":
			return text, len(parts) == 2 &&
				variantComponent(strings.TrimRightFunc(parts[0], unicode.IsSpace), false) &&
				variantComponent(strings.TrimLeftFunc(parts[1], unicode.IsSpace), false)
		case "variant_properties":
			return text, len(parts) == 3 &&
				variantComponent(strings.TrimRightFunc(parts[0], unicode.IsSpace), false) &&
				variantComponent(strings.TrimFunc(parts[1], unicode.IsSpace), false) &&
				variantComponent(strings.TrimLeftFunc(parts[2], unicode.IsSpace), true)
		}
	}
	return text, true
}

// markerSide reads a marker value at the start of text: a string in single or double quotes, or a
// run up to white space, `>`, `=`, `<`, `!`, `~` or `)` that is a marker name, which as an
// environment selector is not a wheel variant marker (`parse_marker_value`).
func markerSide(text string, environment bool) (markerValue, string, bool) {
	if text == "" {
		return markerValue{}, "", false
	}
	if quote := text[0]; quote == '"' || quote == '\'' {
		closing := strings.IndexByte(text[1:], quote)
		if closing < 0 {
			return markerValue{}, "", false
		}
		return markerValue{kind: markerQuoted, text: text[1 : 1+closing]}, text[2+closing:], true
	}
	end := strings.IndexFunc(text, func(char rune) bool {
		return unicode.IsSpace(char) || strings.ContainsRune("><=!~)", char)
	})
	if end < 0 {
		end = len(text)
	}
	key := text[:end]
	kind, known := markerKeys[key]
	value := markerValue{kind: kind, key: key, variant: key == "variant_label" ||
		key == "variant_namespaces" || key == "variant_features" || key == "variant_properties"}
	return value, text[end:], known && !(environment && value.variant)
}

// markerOperator reads a marker operator at the start of text: `in`, `not`, white space and `in`,
// or one of `==`, `!=`, `>`, `>=`, `<`, `<=` and `~=` (`parse_marker_operator`).
func markerOperator(text string) (string, string, bool) {
	var end int
	if first, _ := utf8.DecodeRuneInString(text); text != "" && unicode.IsLetter(first) {
		end = strings.IndexFunc(text, func(char rune) bool {
			return unicode.IsSpace(char) || char == '\'' || char == '"'
		})
	} else {
		end = strings.IndexFunc(text, func(char rune) bool { return !strings.ContainsRune("<=>~!", char) })
	}
	if end < 0 {
		end = len(text)
	}
	operator, rest := text[:end], text[end:]
	switch operator {
	case "==", "!=", ">", ">=", "<", "<=", "~=", "in":
		return operator, rest, true
	case "not":
		next, size := utf8.DecodeRuneInString(rest)
		if rest == "" || !unicode.IsSpace(next) {
			return "", "", false
		}
		rest, found := strings.CutPrefix(strings.TrimLeftFunc(rest[size:], unicode.IsSpace), "in")
		return "not in", rest, found
	}
	return "", "", false
}

// variantComponent reports whether a wheel variant namespace, feature or, with periods, value is
// one uv accepts: lowercase ASCII letters, digits and `_` (`valid_component` in
// crates/uv-normalize/src/variant.rs).
func variantComponent(component string, periods bool) bool {
	return component != "" && strings.Trim(component, "abcdefghijklmnopqrstuvwxyz0123456789_"+
		map[bool]string{true: ".", false: ""}[periods]) == ""
}
