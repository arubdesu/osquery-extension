package python_project_packages

import (
	"maps"
	"math"
	"net/netip"
	"net/url"
	"slices"
	"strconv"
	"strings"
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
	if _, ok := document["requires-python"].(string); !ok {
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
	var budget recordBudget
	manifestSections, members, ok := readUVManifest(document["manifest"], &budget)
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
	}
	if !budget.spent && !uvDependenciesResolve(packages) {
		return malformed
	}
	gathered := newCollector(strconv.FormatInt(version, 10))
	listUVPackages(gathered, packages, manifestSections, members)
	budget.mark(&gathered.result)
	return gathered.finish()
}

// uvDependenciesResolve reports whether every dependency a package declares names a package as
// uv's `PackageIdForDependency::unwire` requires: by name alone when one package has that name,
// and with a source, and a version unless the source is a source tree, when several do or none
// does. The package it names, with the version and source of the one package of that name filled
// in where the dependency leaves them out, must be in the file, as `Lock::new` refuses an
// unrecognized dependency, and no two packages may have one ID. It runs only when every record and
// declaration was read, as one past a limit can be the package a declaration names. The
// manifest's requirements are specifiers, not package names, so they are not checked.
func uvDependenciesResolve(packages []uvPackage) bool {
	id := func(name, version, kind, value, subdirectory string) uvDependency {
		return uvKey(uvDependency{name, version, kind, value, subdirectory})
	}
	count := make(map[string]int, len(packages))
	only := make(map[string]uvPackage, len(packages))
	ids := make(map[uvDependency]struct{}, len(packages))
	for _, read := range packages {
		name := pep503Name(read.name)
		count[name]++
		only[name] = read
		// Two packages with one name, version and source are one ID twice, which uv refuses
		// (`DuplicatePackage`).
		own := id(read.name, read.version, read.sourceKind, read.sourceValue, read.sourceSubdirectory)
		if _, duplicate := ids[own]; duplicate {
			return false
		}
		ids[own] = struct{}{}
	}
	for _, read := range packages {
		for _, section := range read.sections {
			for _, dependency := range section.dependencies {
				explicit := dependency.sourceKind != "" &&
					(dependency.version != "" || uvSourceTree(dependency.sourceKind))
				name := pep503Name(dependency.name)
				if count[name] != 1 && !explicit {
					return false
				}
				version, kind := dependency.version, dependency.sourceKind
				value, subdirectory := dependency.sourceValue, dependency.sourceSubdirectory
				if count[name] == 1 {
					named := only[name]
					if version == "" {
						version = named.version
					}
					if kind == "" {
						kind, value, subdirectory = named.sourceKind, named.sourceValue,
							named.sourceSubdirectory
					}
				}
				if _, found := ids[id(dependency.name, version, kind, value, subdirectory)]; !found {
					return false
				}
			}
		}
	}
	return true
}

// uvWheelVersion returns the version in a wheel's file name, which uv takes from its url's last
// path segment, its path's last component or its filename, in that order, and reports whether uv
// reads the name as a wheel's (`TryFrom<WheelWire> for Wheel`): a name ending `.whl` with five to
// seven `-`-separated parts, the second a version. The tags in the other parts are not checked.
func uvWheelVersion(wheel map[string]any) (string, bool) {
	// Each of the three that is present is a string, as uv reads them as typed values.
	for _, key := range []string{"url", "path", "filename"} {
		if _, ok := optionalString(wheel[key]); !ok {
			return "", false
		}
	}
	var name string
	if location, isURL := wheel["url"].(string); isURL {
		location, _, _ = strings.Cut(location, "#")
		location, _, _ = strings.Cut(location, "?")
		name = location[strings.LastIndexByte(location, '/')+1:]
		if decoded, err := url.PathUnescape(name); err == nil {
			name = decoded
		}
	} else if path, isPath := wheel["path"].(string); isPath {
		name = path[strings.LastIndexByte(path, '/')+1:]
	} else if name, isPath = wheel["filename"].(string); !isPath {
		return "", false
	}
	stem, isWheel := strings.CutSuffix(name, ".whl")
	parts := strings.Split(stem, "-")
	if !isWheel || len(parts) < 5 || len(parts) > 7 || !versionPartsRe.MatchString(parts[1]) ||
		!uvVersionNumbers(parts[1]) {
		return "", false
	}
	return parts[1], true
}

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
// version, and a path, a source tree's, a local registry's or a subdirectory, by its components.
func uvKey(dependency uvDependency) uvDependency {
	dependency.name = pep503Name(dependency.name)
	dependency.version = pep440Key(dependency.version)
	_, _, isURL := strings.Cut(dependency.sourceValue, "://")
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
func readUVManifest(value any, budget *recordBudget) ([]uvSection, map[string]struct{}, bool) {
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
	requirements, ok := readUVDependencies(manifest["requirements"], true, budget)
	if !ok {
		return nil, nil, false
	}
	sections = append(sections, uvSection{dependencyType: dependencyTypeProd,
		dependencies: requirements})
	groups, ok := readUVSections(manifest["dependency-groups"], dependencyTypeDev, true, true,
		budget)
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
	if read.name, ok = table["name"].(string); !ok || !nameRe.MatchString(read.name) {
		return read, false
	}
	// uv parses a present `version` as a PEP 440 version, which an empty string is not, and
	// refuses a number in it past uvVersionNumbers' limit.
	if read.version, ok = optionalString(table["version"]); !ok ||
		(read.version == "" && table["version"] != nil) || !uvVersionNumbers(read.version) {
		return read, false
	}
	if read.sourceKind, read.sourceValue, read.sourceSubdirectory, ok = readUVSource(
		table["source"]); !ok {
		return read, false
	}
	if _, own := uvOwnership(read, members); !own {
		budget = nil
	}
	// uv refuses a registry package with no version (`LockErrorKind::MissingPackageVersion`).
	if read.sourceKind == "registry" && read.version == "" {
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
	}
	wheels, ok := tableList(table["wheels"])
	if !ok {
		return read, false
	}
	for _, wheel := range wheels {
		// uv names a wheel by its url, path or filename, and refuses one with none
		// (`TryFrom<WheelWire> for Wheel`).
		version, named := uvWheelVersion(wheel)
		if !named {
			return read, false
		}
		// uv refuses a wheel whose version differs from the package's, with or without the
		// wheel's local label (`InconsistentVersions` in `PackageWire::unwire`).
		locked, whole := pep440Key(read.version), pep440Key(version)
		withoutLocal, _, _ := strings.Cut(whole, "+")
		if read.version != "" && locked != whole && locked != withoutLocal {
			return read, false
		}
		if read.hashes, ok = appendUVHash(read.hashes, wheel["hash"]); !ok {
			return read, false
		}
	}
	dependencies, ok := readUVDependencies(table["dependencies"], false, budget)
	if !ok {
		return read, false
	}
	read.sections = append(read.sections, uvSection{dependencyType: dependencyTypeProd,
		dependencies: dependencies})
	extras, ok := readUVSections(table["optional-dependencies"], dependencyTypeOptional, false, false,
		budget)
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
	groups, ok := readUVSections(groupsValue, dependencyTypeDev, true, false, budget)
	if !ok {
		return read, false
	}
	read.sections = append(read.sections, groups...)
	return read, true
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
	for _, key := range uvSourceKeys {
		if found, present := source[key]; present {
			if location, ok = found.(string); !ok {
				return "", "", "", false
			}
			kind = key
			break
		}
	}
	// uv parses a git source with rust-url, which first removes each tab and newline and trims
	// control characters and spaces from both ends, so the cleaned string is the source.
	if kind == "git" {
		location = uvURLInput(location)
	}
	if kind == "" || (kind == "git" && !uvGitSource(location)) {
		return "", "", "", false
	}
	if kind == "url" {
		if subdirectory, ok = optionalString(source["subdirectory"]); !ok {
			return "", "", "", false
		}
		if _, present := source["subdirectory"]; present {
			subdirectory = "\x00" + subdirectory
		}
	}
	return kind, location, subdirectory, true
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
	rest, fragment, found := strings.Cut(location, "#")
	if !found || !uvCommit(fragment) {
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
	return !isRevision || !uvCommit(revision) || strings.EqualFold(revision, fragment)
}

// uvAmbiguousCredentials reports whether uv refuses a URL as one whose credentials are ambiguous
// (`SafeUrl::reject_ambiguous_credentials` in crates/uv-redacted/src/lib.rs): a scheme other than
// `file`, no password, and a path with a `:`, not followed by `//`, and a later `@`.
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
	for {
		colon := strings.IndexByte(path, ':')
		if colon < 0 {
			return false
		}
		path = path[colon+1:]
		if !strings.HasPrefix(path, "//") && strings.Contains(path, "@") {
			return true
		}
	}
}

// uvAuthority reports whether the part of a URL after its scheme has an authority the WHATWG URL
// parser uv uses (rust-url) accepts. `http`, `https` and `file` are special schemes: `\` is a
// `/`, `http` and `https` read the authority after any run of slashes, even none, and need a
// host, and `file` reads a host only after `//`, with no user information or port, and reads a
// Windows drive letter there as a path. A special host is checked as `Host::parse_cow` does
// (uvSpecialHost). `ssh` reads an authority only after `//`, whose host has none of the
// characters an opaque host refuses (`parse_opaque_cow`). A bracketed host is an IPv6 address
// with no zone, a port is at most 65535, and a port or user information needs a host.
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
	if end := strings.IndexAny(authority, "/?"); end >= 0 {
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
	budget *recordBudget) ([]uvSection, bool) {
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
		dependencies, ok := readUVDependencies(table[name], requirements, budget)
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
	budget *recordBudget) ([]uvDependency, bool) {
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
		if requirements {
			if budget == nil || budget.name() {
				dependencies = append(dependencies, dependency)
			}
			continue
		}
		// As for a package, a present version is a PEP 440 version, which an empty string is not.
		if dependency.version, ok = optionalString(table["version"]); !ok ||
			(dependency.version == "" && table["version"] != nil) ||
			!uvVersionNumbers(dependency.version) {
			return nil, false
		}
		if source, present := table["source"]; present {
			if dependency.sourceKind, dependency.sourceValue, dependency.sourceSubdirectory,
				ok = readUVSource(source); !ok {
				return nil, false
			}
		}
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
// source tree whose version is dynamic, is skipped without a count.
func listUVPackages(gathered *collector, packages []uvPackage, manifest []uvSection,
	members map[string]struct{}) {
	// declaration is what every declaration of one dependency key gives, gathered once, so
	// attributing it to the packages it names costs the same however often it is declared.
	type declaration struct {
		relationship, dependencyType string
		groups                       map[string]struct{}
		checked                      *checkedList
	}
	declared := map[uvDependency]*declaration{}
	declare := func(sections []uvSection, relationship string) {
		for _, section := range sections {
			for _, dependency := range section.dependencies {
				key := uvKey(dependency)
				each, seen := declared[key]
				if !seen {
					each = &declaration{groups: map[string]struct{}{}}
					declared[key] = each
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
	declare(manifest, relationshipDirectRoot)
	own := make([]bool, len(packages))
	known := len(members) > 0 || len(declared) > 0
	for index, read := range packages {
		var root bool
		root, own[index] = uvOwnership(read, members)
		switch {
		case root:
			declare(read.sections, relationshipDirectRoot)
			known = true
		case own[index]:
			declare(read.sections, relationshipDirectWorkspace)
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
		source := uvDependency{name: read.name, sourceKind: read.sourceKind,
			sourceValue: read.sourceValue, sourceSubdirectory: read.sourceSubdirectory}
		versioned := source
		versioned.version = read.version
		for _, key := range []uvDependency{{name: read.name},
			{name: read.name, version: read.version}, source, versioned} {
			each, seen := declared[uvKey(key)]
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
		gathered.add(found)
	}
}

// uvLocation reads a package's source as a kind and a host, with the source as written as its
// identity, except for a registry, whose packages are told apart by host and hashes, and by the
// registry when no hash passes.
func uvLocation(read uvPackage) (resolution, bool, string) {
	switch read.sourceKind {
	case "registry":
		// uv reads a registry with a URL scheme as a URL and anything else as a path to a local
		// index (`RegistrySourceWire`).
		if scheme, _, found := strings.Cut(read.sourceValue, "://"); found && scheme != "" {
			location, ok := remoteLocation(read.sourceValue, nil)
			return location, ok, ""
		}
		location, ok := localLocation(read.sourceValue)
		return location, ok, ""
	case "git":
		location, ok := remoteLocation(uvSpecialSlashes(read.sourceValue), uvGitQuery)
		location.Kind = kindGit
		return location, ok, read.sourceValue
	case "url":
		location, ok := remoteLocation(read.sourceValue, nil)
		// The subdirectory, after a NUL when present, tells apart packages built from one archive.
		return location, ok, read.sourceValue + read.sourceSubdirectory
	}
	location, ok := localLocation(read.sourceValue)
	return location, ok, read.sourceValue
}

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
