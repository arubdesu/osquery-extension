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
	// `subdirectory` of a `url` source, the directory of the archive uv builds the package from.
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
		count[read.name]++
		only[read.name] = read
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
				if count[dependency.name] != 1 && !explicit {
					return false
				}
				version, kind := dependency.version, dependency.sourceKind
				value, subdirectory := dependency.sourceValue, dependency.sourceSubdirectory
				if count[dependency.name] == 1 {
					named := only[dependency.name]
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

// uvKey is a package or dependency as uv compares them: its version as PEP 440 defines equal
// versions, so `1.0` and `1.0.0` are one version, and a source tree at "." the same as at "".
func uvKey(dependency uvDependency) uvDependency {
	dependency.version = pep440Key(dependency.version)
	if dependency.sourceValue == "." {
		dependency.sourceValue = ""
	}
	return dependency
}

// uvOwnership reports whether a package is the project's root, the package whose source is
// `editable = "."` or `virtual = "."` or the member whose source is `directory = "."`, as uv's
// `Lock::root` finds it, and whether it is the project's own code: the root or a workspace member
// whose source is a source tree.
func uvOwnership(read uvPackage, members map[string]struct{}) (root, own bool) {
	_, member := members[read.name]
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
		members[name] = struct{}{}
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
	if read.name, ok = table["name"].(string); !ok {
		return read, false
	}
	// uv parses a present `version` as a PEP 440 version, which an empty string is not.
	if read.version, ok = optionalString(table["version"]); !ok ||
		(read.version == "" && table["version"] != nil) {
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
		_, hasURL := wheel["url"].(string)
		_, hasPath := wheel["path"].(string)
		_, hasFilename := wheel["filename"].(string)
		if !hasURL && !hasPath && !hasFilename {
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
	if kind == "" || (kind == "git" && !uvGitSource(location)) {
		return "", "", "", false
	}
	if kind == "url" {
		if subdirectory, ok = optionalString(source["subdirectory"]); !ok {
			return "", "", "", false
		}
	}
	return kind, location, subdirectory, true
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
	scheme, _, _ := strings.Cut(rest, ":")
	switch strings.ToLower(scheme) {
	case "http", "https", "ssh", "file":
	default:
		return false
	}
	if !uvAuthority(strings.ToLower(scheme), rest[len(scheme)+1:]) {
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

// uvAuthority reports whether the part of a URL after its scheme has an authority the WHATWG URL
// parser uv uses accepts (rust-url's `Host::parse_cow` and `parse_opaque_cow`): a bracketed IPv6
// address with no zone, a host with none of the characters a host refuses, a port of at most 65535
// that follows a host, and, for `http` and `https`, a host.
func uvAuthority(scheme, rest string) bool {
	authority, found := strings.CutPrefix(rest, "//")
	if !found {
		return scheme != "http" && scheme != "https"
	}
	if end := strings.IndexAny(authority, "/?"); end >= 0 {
		authority = authority[:end]
	}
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
	} else {
		host, port, hasPort = strings.Cut(host, ":")
		if strings.ContainsAny(host, "\x00 #<>@[\\]^|") {
			return false
		}
	}
	if hasPort && host == "" {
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
		if !ok {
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
		if dependency.name, ok = table["name"].(string); !ok {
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
			(dependency.version == "" && table["version"] != nil) {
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
		location, ok := remoteLocation(read.sourceValue, uvGitQuery)
		location.Kind = kindGit
		return location, ok, read.sourceValue
	case "url":
		location, ok := remoteLocation(read.sourceValue, nil)
		identity := read.sourceValue
		if read.sourceSubdirectory != "" {
			identity += "\x00" + read.sourceSubdirectory
		}
		return location, ok, identity
	}
	location, ok := localLocation(read.sourceValue)
	return location, ok, read.sourceValue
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
