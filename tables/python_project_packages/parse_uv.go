package python_project_packages

import (
	"maps"
	"math"
	"net/url"
	"regexp"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/BurntSushi/toml"

	"github.com/macadmins/osquery-extension/pkg/tomlscan"
	"github.com/macadmins/osquery-extension/pkg/valuecheck"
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
	// artifactKinds is what the package's sdist, wheels and source give for the artifact_kinds
	// column, and artifactsDecided is false when this table does not decide it (uvArtifacts).
	artifactKinds    artifactKinds
	artifactsDecided bool
	// unmodeled is set when the package's sdist or a wheel is written as an array uv may read
	// (uvStructArray), which gives its hashes and artifact kinds in a form this table does not
	// read.
	unmodeled bool
}

// uvSection is one list of dependencies a package or the manifest declares, with the dependency
// type and the group it gives. contested is set when another key of its table normalizes to its
// name and which of the two uv keeps is not known (readUVSections), so its dependencies may
// declare nothing, and contestedName is then that normalized name.
type uvSection struct {
	dependencyType, group string
	dependencies          []uvDependency
	contested             bool
	contestedName         string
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
	// others. marked is true for a manifest requirement with a marker, which uv leaves out of
	// the resolution when no environment it resolves for meets the marker, so it may select no
	// package even when the file has one of its name. uvKey leaves both out.
	selective, marked bool
	// sourceID numbers a package's source in an ID, which then has no source value or
	// subdirectory, and versionID numbers a package's nonempty version, which the ID then leaves
	// out, so a map keyed by IDs never hashes a long source or version for each lookup, and a
	// key built from an ID never copies one.
	sourceID, versionID int
}

// parseUV parses a uv.lock. A file that is not TOML, or whose structure uv's schema refuses, is
// malformed, one whose `version` is not 1 is unsupported, and one uv may read with a manifest,
// sdist or wheel in an array form this table does not read (uvStructArray) is FormUnmodeled.
func parseUV(data []byte) parseResult {
	document, meta, refused, ok := decodeTOMLKeys(data, uvTOML)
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
	packagesKey := "package"
	if legacy, hasLegacy := document["distribution"]; hasLegacy {
		if hasPackage {
			return malformed
		}
		packagesValue, packagesKey = legacy, "distribution"
	}
	tables, ok := tomlscan.TableList(packagesValue)
	if !ok {
		return malformed
	}
	order := &uvKeyOrder{meta: &meta, array: packagesKey, count: len(tables)}
	unchecked := 0
	// uv reads `requires-preview-features` as a set of strings, and refuses a file that names a
	// preview it does not know or that its settings do not enable (`check_preview_features`), so
	// a file that names one is counted as unchecked.
	previews, ok := stringList(document["requires-preview-features"])
	if !ok {
		return malformed
	}
	if len(previews) > 0 {
		unchecked++
	}
	// uv reads `[options]` and `[manifest]` written as a date or time as absent (uvDatetime).
	for _, key := range []string{"options", "manifest"} {
		if uvDatetime(document[key]) {
			delete(document, key)
		}
	}
	// uv reads `[manifest]` written as an array too (uvStructArray): an empty one as no manifest,
	// and another one in a form this table does not read, whose members and declarations decide
	// which packages are the project's own and how each one is declared.
	unmodeled := false
	switch uvStructArray(document["manifest"]) {
	case uvArrayEmpty:
		delete(document, "manifest")
	case uvArrayUnmodeled:
		unmodeled = true
		delete(document, "manifest")
	}
	if !uvLockNames(document, &unchecked) {
		return malformed
	}
	var budget recordBudget
	manifestSections, members, ok := readUVManifest(document["manifest"], order, &budget, &unchecked)
	if !ok {
		return malformed
	}
	rootless := uvRootlessManifest(document["manifest"])
	packages := make([]uvPackage, 0, min(len(tables), maxRecordsPerFile))
	for _, table := range tables {
		if !budget.record() {
			break
		}
		read, ok := readUVPackage(table, members, order.element(len(packages)), &budget)
		if !ok {
			return malformed
		}
		packages = append(packages, read)
		unchecked += read.unchecked
		unmodeled = unmodeled || read.unmodeled
	}
	resolver := newUVResolver(packages)
	// A git URL outside the allowlist (uvGitKey) may name a package in another spelling,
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
	// A file uv refuses for another reason is malformed, and one it may read with a value in a
	// form this table does not read lists nothing.
	if unmodeled {
		return parseResult{FormUnmodeled: true}
	}
	gathered := newCollector(strconv.FormatInt(version, 10))
	listUVPackages(gathered, packages, manifestSections, members, rootless, resolver, !budget.spent)
	budget.mark(&gathered.result)
	result := gathered.finish()
	result.Unchecked = unchecked
	return result
}

// uvGitTwin reports whether a package's git source is a URL outside the allowlist (uvGitKey) and
// another git package has its name and version, which may be the same URL in another spelling.
func uvGitTwin(packages []uvPackage, resolver uvResolver) bool {
	// gitVersions counts the git packages of each name and version, and risky marks those with
	// one outside the allowlist.
	gitVersions, risky := map[uvTarget]int{}, map[uvTarget]bool{}
	for index, read := range packages {
		if read.sourceKind != "git" {
			continue
		}
		key := resolver.own[index].target("")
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

// uvTarget is a package's or a dependency's name, version and source kind, which an ID gives,
// with the version as its number when interned (uvDependency.versionID).
type uvTarget struct {
	name, version string
	versionID     int
	kind          string
}

// target returns an ID's name and version with kind.
func (id uvDependency) target(kind string) uvTarget {
	return uvTarget{name: id.name, version: id.version, versionID: id.versionID, kind: kind}
}

// uvResolver finds the package a dependency names as uv's `PackageIdForDependency::unwire` does:
// by name alone when one package has that name, and with a source, and a version unless the
// source is a source tree, when several do or none does, with the version and source of the one
// package of that name filled in where the dependency leaves them out. Each package's ID is
// computed once, with its source numbered (intern), so a dependency that leaves its source out
// costs what its own text costs however long the source it inherits, and so is each nonempty
// version.
type uvResolver struct {
	own      []uvDependency
	count    map[string]int
	only     map[string]uvDependency
	sources  map[uvSourceKey]int
	versions map[string]int
}

// uvSourceKey is a package's source as uvKey compares it.
type uvSourceKey struct {
	kind, value, subdirectory string
}

// newUVResolver computes each package's ID.
func newUVResolver(packages []uvPackage) uvResolver {
	resolver := uvResolver{own: make([]uvDependency, len(packages)),
		count: make(map[string]int, len(packages)), only: make(map[string]uvDependency, len(packages)),
		sources: make(map[uvSourceKey]int, len(packages)), versions: make(map[string]int, len(packages))}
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

// intern replaces a key's source and nonempty version, each not yet numbered, with its number,
// numbering a new one when add is set. A source or version no package has keeps its value, and
// so equals no package's ID. An empty version keeps its value, so an ID with no version equals
// a key built with none.
func (resolver uvResolver) intern(id uvDependency, add bool) uvDependency {
	if id.sourceID == 0 {
		key := uvSourceKey{id.sourceKind, id.sourceValue, id.sourceSubdirectory}
		number, found := resolver.sources[key]
		if !found && add {
			number, found = len(resolver.sources)+1, true
			resolver.sources[key] = number
		}
		if found {
			id.sourceValue, id.sourceSubdirectory, id.sourceID = "", "", number
		}
	}
	if id.versionID == 0 && id.version != "" {
		number, found := resolver.versions[id.version]
		if !found && add {
			number, found = len(resolver.versions)+1, true
			resolver.versions[id.version] = number
		}
		if found {
			id.version, id.versionID = "", number
		}
	}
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
		id.version, id.versionID = pep440Key(uvTrimVersion(dependency.version)), 0
	}
	if dependency.sourceKind != "" {
		source := uvKey(uvDependency{sourceKind: dependency.sourceKind,
			sourceValue: dependency.sourceValue, sourceSubdirectory: dependency.sourceSubdirectory})
		id.sourceKind, id.sourceValue, id.sourceSubdirectory, id.sourceID = source.sourceKind,
			source.sourceValue, source.sourceSubdirectory, 0
	}
	return resolver.intern(id, false), true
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
	// risky has the name and version of each package with a git URL outside the allowlist
	// (uvGitKey), which a dependency on that name and version may name in another spelling, and
	// gitTargets the name and version of each git package.
	risky, gitTargets := map[uvTarget]bool{}, map[uvTarget]bool{}
	for index, read := range packages {
		if read.sourceKind != "git" {
			continue
		}
		own := resolver.own[index]
		gitTargets[own.target("")] = true
		if _, serialized := uvGitKey(read.sourceValue); !serialized {
			risky[own.target("")] = true
		}
	}
	result := uvCheckRead
	// A path with a Windows prefix is compared with uv's only as written, so a duplicate package
	// uv finds may not be found here. Each target map has the name, version and source kind, and
	// the name and kind, of packages: prefixedTargets of each with such a path, kindTargets of
	// every one, and looseTargets of each whose path starts with two separators, which Rust reads
	// as no prefix when the UNC server or share is empty (`parse_prefix`), so `///vendor/demo` is
	// `/vendor/demo` there. A dependency with a `:` path may name in another spelling only a
	// prefixed package, as a path with no `:` and no two leading separators has no prefix
	// component to equal one, one with two leading separators any package of its name, version
	// and kind, and one with neither prefix only a package with two leading separators.
	prefixedTargets, kindTargets, looseTargets := map[uvTarget]bool{}, map[uvTarget]bool{},
		map[uvTarget]bool{}
	for index, read := range packages {
		own := resolver.own[index]
		keys := []uvTarget{own.target(read.sourceKind), {name: own.name, kind: read.sourceKind}}
		prefix := uvPathPrefix(read.sourceKind, read.sourceValue, read.sourceSubdirectory)
		for _, key := range keys {
			kindTargets[key] = true
			prefixedTargets[key] = prefixedTargets[key] || prefix != uvPrefixNone
			looseTargets[key] = looseTargets[key] || prefix == uvPrefixLoose
		}
		if prefix != uvPrefixNone {
			result = uvCheckUnsure
		}
	}
	type edge struct {
		id   uvDependency
		edge string
	}
	for _, read := range packages {
		// contested is, for each type and name of the package's contested sections, whether
		// every section of that name has a dependency uv refuses, so uv refuses the file
		// whichever of them it keeps.
		contested := map[[2]string]bool{}
		for _, section := range read.sections {
			refused := false
			edges := make(map[edge]struct{}, len(section.dependencies))
			// markers is the marker text of each package and set of extras the section names.
			markers := make(map[edge]string, len(section.dependencies))
			for _, dependency := range section.dependencies {
				// A contested section (uvSection) may be one uv drops, so what would refuse the
				// file leaves it unsure.
				answer := func() int {
					answer := uvCheckRead
					id, ok := resolver.resolve(dependency)
					if _, found := ids[id]; !ok || !found {
						// Only a git source the dependency names may be another spelling of one
						// the file has, of a git package of its name and version, and so may a
						// path with a Windows prefix, of a package of its name, version and kind
						// with one. Any other dependency uv refuses whatever a git URL or path is
						// written as.
						target := id.target(dependency.sourceKind)
						switch uvPathPrefix(dependency.sourceKind, dependency.sourceValue,
							dependency.sourceSubdirectory) {
						case uvPrefixLoose:
							if !ok || !kindTargets[target] {
								return uvCheckRefused
							}
							return uvCheckUnsure
						case uvPrefixDrive:
							if !ok || !prefixedTargets[target] {
								return uvCheckRefused
							}
							return uvCheckUnsure
						}
						if ok && looseTargets[target] {
							return uvCheckUnsure
						}
						_, serialized := uvGitKey(dependency.sourceValue)
						if !ok || dependency.sourceKind != "git" || !gitTargets[id.target("")] ||
							(!risky[id.target("")] && serialized) {
							return uvCheckRefused
						}
						return uvCheckUnsure
					}
					if _, repeated := edges[edge{id, dependency.edge}]; repeated {
						return uvCheckRefused
					}
					edges[edge{id, dependency.edge}] = struct{}{}
					extras, marker, _ := strings.Cut(dependency.edge, "\x00")
					if seen, found := markers[edge{id, extras}]; found && seen != marker {
						answer = uvCheckUnsure
					}
					markers[edge{id, extras}] = marker
					return answer
				}()
				switch {
				case answer == uvCheckRefused && !section.contested:
					return uvCheckRefused
				case answer != uvCheckRead:
					refused = refused || answer == uvCheckRefused
					result = uvCheckUnsure
				}
			}
			if section.contested {
				key := [2]string{section.dependencyType, section.contestedName}
				all, seen := contested[key]
				contested[key] = refused && (all || !seen)
			}
		}
		for _, all := range contested {
			if all {
				return uvCheckRefused
			}
		}
	}
	return result
}

// The answers check gives: every dependency names a package, one does not and uv refuses the
// file, or one names no package only as this table compares a git URL outside the allowlist
// (uvGitKey) as written.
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
	filenameVersion, ok, filenameUnchecked := uvWheelFilename(filename)
	if hasFilename && !ok {
		return "", false, false
	}
	location, isURL := wheel["url"].(string)
	path, isPath := wheel["path"].(string)
	// A wheel named by its filename alone has the version already read, and one with no name is
	// refused.
	if !isURL && !isPath {
		return filenameVersion, hasFilename, filenameUnchecked
	}
	var name string
	if isURL {
		location, _, _ = strings.Cut(location, "#")
		location, _, _ = strings.Cut(location, "?")
		name = location[strings.LastIndexByte(location, '/')+1:]
		if decoded, err := url.PathUnescape(name); err == nil {
			name = decoded
		}
	} else {
		var named, unsure bool
		if name, named, unsure = rustFileName(path, backslashSeparates); !named {
			return "", false, false
		}
		// The version of a wheel whose name is unsure is not known.
		if unsure {
			return "", true, true
		}
	}
	version, ok, unchecked := uvWheelFilename(name)
	return version, ok, unchecked || (hasFilename && filenameUnchecked)
}

// rustFileName returns a path's last component as Rust's `Path::file_name` reads it, and reports
// whether there is one and whether that is unsure: empty and `.` components are skipped, and a
// path that ends in `..`, a root or a prefix has none. On Windows, where backslashSeparates, `\`
// separates components too, and a leading drive (`C:`) is a prefix. A Windows path with two
// leading separators may start with a UNC, verbatim or device prefix this table does not port
// (`parse_prefix`), which may be the whole path, so it is unsure.
func rustFileName(path string, backslashSeparates bool) (string, bool, bool) {
	separator := func(char rune) bool { return char == '/' || (backslashSeparates && char == '\\') }
	if backslashSeparates {
		switch {
		case uvTwoSeparators(path):
			return "", true, true
		case len(path) >= 2 && path[1] == ':' && strings.ContainsRune(
			"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ", rune(path[0])):
			path = path[2:]
		}
	}
	var last string
	for part := range strings.FieldsFuncSeq(path, separator) {
		if part != "." {
			last = part
		}
	}
	return last, last != "" && last != "..", false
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
// such a tag with a `+` is reported as unchecked, the third result, and so is a variant label and
// a tag ending in `.`.
func uvWheelFilename(name string) (string, bool, bool) {
	stem, isWheel := strings.CutSuffix(name, ".whl")
	// Eight parts at most are split off, so a name of many `-` is refused without a slice of them.
	parts := strings.SplitN(stem, "-", 8)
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
	// `Lock::new` adds the wheel-variants preview for a wheel with a variant label, which uv
	// refuses unless its settings enable it (`check_preview_features`).
	unchecked := hasVariant
	for _, tag := range tags {
		// uv's splitter yields no empty part after a final `.` (`MemchrSplitter`), and each part
		// it yields must be a nonempty run of tag characters (`parse_large_tag_component`), so it reads `py3.`
		// and refuses `py3..`. Such a tag is unchecked, and its parts before the final `.` are
		// checked as any tag's.
		if strings.HasSuffix(tag, ".") {
			unchecked = true
			tag = tag[:len(tag)-1]
		}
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
// past that range is read as text. The version is one versionPartsRe matches, where a letter or
// separator stands between any two of those numbers, so each run of digits before the local label
// is one number, and they are read without a submatch slice or a conversion error.
func uvVersionNumbers(version string) bool {
	head, _, _ := strings.Cut(version, "+")
	for index := 0; index < len(head); {
		if head[index] < '0' || head[index] > '9' {
			index++
			continue
		}
		end := index
		for end < len(head) && head[end] >= '0' && head[end] <= '9' {
			end++
		}
		if number, err := strconv.ParseUint(head[index:end], 10, 64); err != nil ||
			number == math.MaxUint64 {
			return false
		}
		index = end
	}
	return true
}

// uvRelease returns the release of a version versionPartsRe matches: after an optional `v` and
// epoch, the numbers and the dots between them. No part after the release starts with a dot
// and a digit, so the release is the longest such run.
func uvRelease(version string) string {
	rest := strings.TrimLeft(version, "vV")
	if bang := strings.IndexByte(rest, '!'); bang >= 0 {
		rest = rest[bang+1:]
	}
	end := 0
	for end < len(rest) {
		digits := end
		for digits < len(rest) && rest[digits] >= '0' && rest[digits] <= '9' {
			digits++
		}
		if digits == end {
			break
		}
		end = digits
		if end+1 < len(rest) && rest[end] == '.' && rest[end+1] >= '0' && rest[end+1] <= '9' {
			end++
			continue
		}
		break
	}
	return rest[:end]
}

// uvKey is a package or dependency as uv compares them: its name normalized as PEP 503 defines
// it (`PackageName`), its version as PEP 440 defines equal versions, so `1.0` and `1.0.0` are one
// version, a git source by the URL rust-url writes back (uvGitKey), and a path, a source tree's, a
// local registry's or a subdirectory, by its components.
func uvKey(dependency uvDependency) uvDependency {
	dependency.edge, dependency.selective, dependency.marked = "", false, false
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
// are not parts, while a leading `/` or `.` and every `..` are kept. On Windows `\` separates
// parts too, and a path that may start with a prefix, a drive or a UNC share, which this table
// does not port, is compared only as written (uvPathPrefixed).
func uvPathKey(path string) string {
	if path == "." {
		return ""
	}
	if backslashSeparates {
		if uvWindowsPrefix(path) {
			return "\x00" + path
		}
		path = strings.ReplaceAll(path, `\`, "/")
	}
	// The parts are read one at a time and written to a key no longer than the path, so a long
	// path is not split into a slice.
	var key strings.Builder
	key.Grow(len(path))
	if strings.HasPrefix(path, "/") {
		key.WriteByte('/')
	}
	first, written := true, false
	for part := range strings.SplitSeq(path, "/") {
		skip := part == "" || (part == "." && !first)
		first = false
		if skip {
			continue
		}
		if written {
			key.WriteByte('/')
		}
		key.WriteString(part)
		written = true
	}
	return key.String()
}

// uvWindowsPrefix reports whether a Windows path may start with a prefix as Rust reads one: it
// has a `:`, or starts with two separators.
func uvWindowsPrefix(path string) bool {
	return strings.Contains(path, ":") || uvTwoSeparators(path)
}

// The prefixes uvPathPrefix tells apart.
const (
	uvPrefixNone = iota
	// uvPrefixDrive is a path with a `:` and not two leading separators.
	uvPrefixDrive
	// uvPrefixLoose is a path with two leading separators, which may have a prefix or none.
	uvPrefixLoose
)

// uvPathPrefix returns which prefix a source's path, its value or a `url` source's
// `subdirectory`, may start with on Windows, where uvPathKey compares such a path only as
// written.
func uvPathPrefix(kind, value, subdirectory string) int {
	switch kind {
	case "git", "":
		return uvPrefixNone
	case "url":
		var present bool
		if value, present = strings.CutPrefix(subdirectory, "\x00"); !present {
			return uvPrefixNone
		}
	case "registry":
		if uvRegistryURL(value) {
			return uvPrefixNone
		}
	}
	switch {
	case !backslashSeparates || !uvWindowsPrefix(value):
		return uvPrefixNone
	case uvTwoSeparators(value):
		return uvPrefixLoose
	}
	return uvPrefixDrive
}

// uvTwoSeparators reports whether a Windows path starts with two separators.
func uvTwoSeparators(path string) bool {
	separator := func(char byte) bool { return char == '/' || char == '\\' }
	return len(path) > 1 && separator(path[0]) && separator(path[1])
}

// uvGitKey returns a git source's URL as uv compares it, by the URL rust-url writes back
// (`Source::Git(UrlString::from(url), ...)` after `SafeUrl::parse`), and reports whether that is
// known: a URL in the allowlist (uvPlainGit) is written back as written, and another is returned
// as written and is not known.
func uvGitKey(location string) (string, bool) {
	return location, uvPlainGit(location)
}

// uvPlainGit reports whether a git URL is in the allowlist, with a query and a fragment
// (plainURL).
func uvPlainGit(location string) bool {
	_, _, ok := plainURL(location, true)
	return ok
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
func readUVManifest(value any, order *uvKeyOrder, budget *recordBudget,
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
		order.manifest("dependency-groups"), budget, unchecked)
	if !ok {
		return nil, nil, false
	}
	return append(sections, groups...), members, true
}

// uvRootlessManifest reports whether `[manifest]` has requirements or dependency groups, which uv
// 0.13.14 writes only for a lock file with no package at the root: requirements for a script,
// whose lock file is not uv.lock, and dependency groups for a workspace root with no `[project]`
// table (`Workspace::requirements` and `Workspace::workspace_dependency_groups` in
// crates/uv-workspace/src/workspace.rs).
func uvRootlessManifest(value any) bool {
	manifest, _ := value.(map[string]any)
	requirements := 0
	switch typed := manifest["requirements"].(type) {
	case []any:
		requirements = len(typed)
	case []map[string]any:
		requirements = len(typed)
	}
	groups, _ := manifest["dependency-groups"].(map[string]any)
	return requirements > 0 || len(groups) > 0
}

// readUVPackage reads one `[[package]]` table and reports whether uv's schema accepts it. The
// declarations of the project's own packages, the root and the workspace members, are charged to
// the declared-name budget, and those of every other package, which only the resolution check
// reads, are not.
func readUVPackage(table map[string]any, members map[string]struct{}, order uvElementOrder,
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
	if read.sourceKind == "git" {
		archive, unsure := uvGitArchivePath(read.sourceValue)
		if !archive {
			return read, false
		}
		if unsure {
			read.unchecked++
		}
	}
	// uv reads an sdist or a wheel written as an array too (uvStructArray), which this table does
	// not read, so the package's hashes and artifact kinds are not known.
	sdist, present := table["sdist"]
	// uv reads an sdist written as a date or time as one with no field (uvDatetime).
	if uvDatetime(sdist) {
		sdist = map[string]any{}
	}
	if present && uvStructArray(sdist) == uvArrayUnmodeled {
		read.unmodeled, present = true, false
	}
	if present {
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
	wheels, arrays, ok := uvStructTables(table["wheels"])
	if !ok {
		return read, false
	}
	if arrays > 0 {
		read.unmodeled = true
	}
	hashRule, needsHash := uvWheelHashRule(read.sourceKind, read.sourceValue)
	// The locked version is normalized once, as a long one can equal many short wheel versions.
	locked := pep440Key(uvTrimVersion(read.version))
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
		// wheel's local label (`InconsistentVersions` in `PackageWire::unwire`), unless
		// `UV_SKIP_WHEEL_FILENAME_CHECK` is set, which the lock file does not show.
		whole := pep440Key(uvTrimVersion(version))
		withoutLocal, _, _ := strings.Cut(whole, "+")
		if read.version != "" && version != "" && locked != whole && locked != withoutLocal {
			read.unchecked++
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
	// A present sdist entry is a table or an array, as checked above.
	sdistTable, _ := sdist.(map[string]any)
	read.artifactKinds, read.artifactsDecided = uvArtifacts(read, sdistTable, wheels)
	dependencies, ok := readUVDependencies(table["dependencies"], false, budget, &read.unchecked)
	if !ok {
		return read, false
	}
	read.sections = append(read.sections, uvSection{dependencyType: dependencyTypeProd,
		dependencies: dependencies})
	extras, ok := readUVSections(table["optional-dependencies"], dependencyTypeOptional, false, false,
		order.table("optional-dependencies"), budget, &read.unchecked)
	if !ok {
		return read, false
	}
	read.sections = append(read.sections, extras...)
	// uv reads `dependency-groups` as an alias of `dev-dependencies`, and refuses a package with
	// both.
	groupsValue, hasDev := table["dev-dependencies"]
	groupsKey := "dev-dependencies"
	if alias, hasAlias := table["dependency-groups"]; hasAlias {
		if hasDev {
			return read, false
		}
		groupsValue, groupsKey = alias, "dependency-groups"
	}
	groups, ok := readUVSections(groupsValue, dependencyTypeDev, true, false,
		order.table(groupsKey), budget, &read.unchecked)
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

// uvOptionValues are the values uv reads for the enum fields of `ResolverOptionsWire`, each
// kebab-case (`ResolutionMode`, `PrereleaseMode` and `ForkStrategy` in crates/uv-configuration).
var uvOptionValues = map[string][]string{
	"resolution-mode": {"highest", "lowest", "lowest-direct"},
	"prerelease-mode": {"disallow", "allow", "if-necessary", "explicit", "if-necessary-or-explicit"},
	"fork-strategy":   {"fewest", "requires-python"},
}

// uvOptionEnums reports whether each enum field of `[options]` that is present, and each
// `prerelease-package` value, is one uv reads as one of its values (uvUnitEnum).
func uvOptionEnums(options map[string]any) bool {
	for key, values := range uvOptionValues {
		value, present := options[key]
		if present && !uvUnitEnum(value, values, key != "prerelease-mode") {
			return false
		}
	}
	modes, _ := options["prerelease-package"].(map[string]any)
	for _, mode := range modes {
		if !uvUnitEnum(mode, uvOptionValues["prerelease-mode"], false) {
			return false
		}
	}
	return true
}

// uvUnitEnum reports whether serde reads a value as one of a unit enum's variants: the variant's
// name as a string, or a table whose one key is the name and whose value is an empty table. The
// toml crate's own reader (`TableEnumDeserializer::unit_variant`) also takes an empty array there,
// which emptyArray allows, while the fields of `PrereleaseWire`, which `ResolverOptionsWire`
// flattens, are read through serde's `ContentDeserializer`, which refuses it.
func uvUnitEnum(value any, values []string, emptyArray bool) bool {
	if text, isString := value.(string); isString {
		return slices.Contains(values, text)
	}
	table, isTable := value.(map[string]any)
	if !isTable || len(table) != 1 {
		return false
	}
	for name, inner := range table {
		innerTable, isInnerTable := inner.(map[string]any)
		innerArray, isInnerArray := inner.([]any)
		empty := (isInnerTable && len(innerTable) == 0) ||
			(emptyArray && isInnerArray && len(innerArray) == 0)
		return empty && slices.Contains(values, name)
	}
	return false
}

// uvExcludeNewerOverrides reports whether each `exclude-newer-package` value is one uv's
// `ExcludeNewerOverride` reader may accept: a string, `false` or a table. It refuses `true`, a
// number and an array.
func uvExcludeNewerOverrides(options map[string]any) bool {
	overrides, _ := options["exclude-newer-package"].(map[string]any)
	for _, override := range overrides {
		switch typed := override.(type) {
		case bool:
			if typed {
				return false
			}
		case int64, float64, []any, []map[string]any:
			return false
		}
	}
	return true
}

// uvOptionsUnchecked reports whether `[options]` has a field this table does not check:
// `minimum-libc-version`, an `exclude-newer` that is not a string in the timestamp form uv writes
// (uvTimestamp), an `exclude-newer-span` that is not one in the duration form uv writes
// (uvWrittenSpan), and an `exclude-newer-package` value that is not `false`, such a timestamp or
// the table uv writes for a duration, `{ timestamp = "...", span = "..." }` with both in those
// forms, as `ExcludeNewerValue` also reads dates, other durations and a table with no span. The
// options say which releases a new resolution may pick and change nothing in the packages the file
// lists, so one uv reads needs no further check (`ExcludeNewerWire`).
func uvOptionsUnchecked(options map[string]any) bool {
	_, libc := options["minimum-libc-version"]
	overrides, _ := options["exclude-newer-package"].(map[string]any)
	for _, override := range overrides {
		table, isTable := override.(map[string]any)
		written := isTable && len(table) == 2 && uvTimestamp(table["timestamp"]) &&
			uvWrittenSpan(table["span"])
		if override != false && !written && !uvTimestamp(override) {
			return true
		}
	}
	excluded, present := options["exclude-newer"]
	span, hasSpan := options["exclude-newer-span"]
	return libc || (present && !uvTimestamp(excluded)) || (hasSpan && !uvWrittenSpan(span))
}

// uvTimestamp reports whether a value is a string in the timestamp form uv writes that jiff reads
// (uvArtifactMetadata).
func uvTimestamp(value any) bool {
	text, isString := value.(string)
	ok, unchecked := uvArtifactMetadata(map[string]any{"upload-time": text})
	return isString && ok && !unchecked
}

// uvWrittenSpan reports whether a value is a string in the form uv 0.13.14 writes a duration in
// (`ExcludeNewerSpan`'s `Display` in crates/uv-distribution-types/src/exclude_newer.rs, which is
// jiff 0.2.38's `print_span_impl` in crates/jiff/src/fmt/temporal/printer.rs): an optional `-`, as
// for `7 days ago`, `P`, weeks and days, then `T` and hours, minutes and seconds, in that order,
// at least one of them and none twice. Each number has at most six digits, below jiff's limit for
// every unit, the lowest of which is 1,043,497 weeks, and jiff checks each unit alone, not their
// sum (`DurationUnits::to_span` in crates/jiff/src/fmt/util.rs). uv refuses years and months in a setting, so it writes neither, and jiff refuses a
// `P` or `T` with nothing after it.
func uvWrittenSpan(value any) bool {
	text, isString := value.(string)
	return isString && uvSpanRe.MatchString(text) && !strings.HasSuffix(text, "P") &&
		!strings.HasSuffix(text, "T")
}

// uvSpanRe is the duration form uvWrittenSpan describes, and also `P` and a final `T`.
var uvSpanRe = regexp.MustCompile(`^-?P(?:[0-9]{1,6}W)?(?:[0-9]{1,6}D)?` +
	`(?:T(?:[0-9]{1,6}H)?(?:[0-9]{1,6}M)?(?:[0-9]{1,6}(?:\.[0-9]{1,9})?S)?)?$`)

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
func uvGitArchivePath(location string) (bool, bool) {
	path, present := uvGitPath(location)
	if !present {
		return true, false
	}
	return uvDistExtension(path, backslashSeparates)
}

// uvGitPath returns the value of a git source's last `path` query pair, the archive in the
// repository uv installs, and reports whether there is one.
func uvGitPath(location string) (string, bool) {
	rest, _, _ := strings.Cut(location, "#")
	_, query, _ := strings.Cut(rest, "?")
	path, present := "", false
	for pair := range strings.SplitSeq(query, "&") {
		key, value, _ := strings.Cut(pair, "=")
		if formValue(key) == "path" {
			path, present = formValue(value), true
		}
	}
	return path, present
}

// uvDistExtension reports whether a path's last component, as Rust's `Path::file_name` reads it,
// has an extension `DistExtension::from_path` reads, and whether the component is unsure, when
// the path is accepted.
func uvDistExtension(path string, backslashSeparates bool) (bool, bool) {
	name, named, unsure := rustFileName(path, backslashSeparates)
	if unsure {
		return true, true
	}
	extension := func(name string) (stem, extension string, found bool) {
		dot := strings.LastIndexByte(name, '.')
		if dot <= 0 {
			return name, "", false
		}
		return name[:dot], name[dot+1:], true
	}
	stem, last, found := extension(name)
	if !named || !found {
		return false, false
	}
	switch last {
	case "whl", "zip", "tar", "tgz", "tbz", "txz", "tlz":
		return true, false
	case "gz", "bz2", "xz", "lz", "lzma", "zst":
		_, inner, innerFound := extension(stem)
		return innerFound && strings.EqualFold(inner, "tar"), false
	}
	return false, false
}

// uvLockNames reports whether every name uv reads outside the packages, in fields the table does
// not otherwise read, is one uv's name grammar accepts, as uv refuses the file otherwise: the
// `conflicts` items, the `[options]` per-package settings and the `[manifest]` default groups,
// group settings, constraints, overrides, exclusions, build constraints and dependency metadata.
func uvLockNames(document map[string]any, unchecked *int) bool {
	if value, present := document["conflicts"]; present && !uvConflicts(value, unchecked) {
		return false
	}
	for _, key := range []string{"resolution-markers", "supported-markers", "required-markers"} {
		if !uvMarkerList(document[key], unchecked) {
			return false
		}
	}
	if value, present := document["options"]; present {
		options, ok := value.(map[string]any)
		if !ok || !uvNameKeys(options["prerelease-package"]) ||
			!uvNameKeys(options["exclude-newer-package"]) || !uvOptionEnums(options) ||
			!uvExcludeNewerOverrides(options) {
			return false
		}
		if uvOptionsUnchecked(options) {
			*unchecked++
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
	// A build constraint's `hashes`, when present, is a list of strings
	// (`NameRequirementSpecification` in crates/uv-distribution-types/src/specified_requirement.rs).
	buildConstraints, _ := tomlscan.TableList(manifest["build-constraints"])
	for _, table := range buildConstraints {
		if hashes, present := table["hashes"]; present {
			list, ok := hashes.([]any)
			if !ok {
				return false
			}
			for _, hash := range list {
				if _, ok := hash.(string); !ok {
					return false
				}
			}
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
		if !ok || (!uvRequirementNames(table, unchecked) && !uvScoped(table, listed, unchecked)) {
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
		if (isName && !nameRe.MatchString(name)) || (isTable && !uvScoped(table, uvNames, unchecked)) ||
			(!isName && !isTable) {
			return false
		}
	}
	// An entry written as an array, which uv also reads (uvStructArray), is counted.
	metadata, arrays, ok := uvStructTables(manifest["dependency-metadata"])
	if !ok {
		return false
	}
	*unchecked += arrays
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
			unsure, ok := pep508Requirement(requirement)
			if !ok {
				return false
			}
			if unsure {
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

// uvDatetime reports whether a value is a TOML date or time. The toml crate 1.1.8 gives serde a
// date or time as a table whose one key is a private field (`ValueDeserializer::deserialize_any`
// in src/de/deserializer/value.rs, `DatetimeDeserializer` in toml_datetime 1.1.3's src/de.rs),
// so a struct that does not deny unknown fields and fills each missing field with a default or
// `None` (`expr_is_missing` in serde_derive 1.0.229's src/de.rs, serde's `missing_field`) reads
// it as an empty table: `ResolverOptionsWire`, `ResolverManifest`, `PackageMetadataWire` and an
// sdist's fields. Each other struct uv reads where this table reads a table has a required field
// or denies unknown fields, a table keyed by names refuses the private key as a name, and a list
// refuses a table, so uv refuses a date or time there.
func uvDatetime(value any) bool {
	_, isDatetime := value.(time.Time)
	return isDatetime
}

// uvArrayForm is how uv reads a value written as a TOML array where its schema has a struct that
// serde's derive also reads from a sequence, each element as the next field in declaration order
// (`visit_seq` in serde_derive 1.0.229's `de/struct_.rs`, which the toml crate 1.1.8's
// `ArrayDeserializer` and serde's `ContentDeserializer` call for an array): `ResolverManifest`,
// `PackageMetadataWire`, an sdist's fields, `WheelWire`, `ConflictItemWire`, `StaticMetadata`
// and a package override's or exclusion's target. A struct with a flattened field or in an
// untagged enum, such as `PackageWire`, `DependencyWire`, `SourceWire`, `Requirement` and
// `ResolverOptionsWire`, has no `visit_seq`, so uv refuses an array there.
type uvArrayForm int

const (
	// uvArrayNone is a value that is not an array.
	uvArrayNone uvArrayForm = iota
	// uvArrayEmpty is an empty array, every field missing, which serde fills with each field's
	// default and refuses for a field with none.
	uvArrayEmpty
	// uvArrayRefused is an array whose first element is a table, which the first field of none
	// of those structs reads.
	uvArrayRefused
	// uvArrayUnmodeled is any other array, which this table does not read field by field.
	uvArrayUnmodeled
)

// uvStructArray returns how uv reads a value where its schema has a struct it also reads from an
// array (uvArrayForm).
func uvStructArray(value any) uvArrayForm {
	switch typed := value.(type) {
	case []map[string]any:
		if len(typed) == 0 {
			return uvArrayEmpty
		}
		return uvArrayRefused
	case []any:
		if len(typed) == 0 {
			return uvArrayEmpty
		}
		if _, isTable := typed[0].(map[string]any); isTable {
			return uvArrayRefused
		}
		return uvArrayUnmodeled
	}
	return uvArrayNone
}

// uvStructTables returns the tables of a list whose elements are structs uv also reads from an
// array (uvStructArray), leaving out each element in the form this table does not read, and
// reports how many it left out and whether every other element is a table.
func uvStructTables(value any) ([]map[string]any, int, bool) {
	list, isList := value.([]any)
	arrays := 0
	for _, element := range list {
		if uvStructArray(element) == uvArrayUnmodeled {
			arrays++
		}
	}
	if !isList || arrays == 0 {
		tables, ok := tomlscan.TableList(value)
		return tables, 0, ok
	}
	kept := make([]any, 0, len(list)-arrays)
	for _, element := range list {
		if uvStructArray(element) != uvArrayUnmodeled {
			kept = append(kept, element)
		}
	}
	tables, ok := tomlscan.TableList(kept)
	return tables, arrays, ok
}

// uvPackageNames reports whether a package's names that the table does not otherwise read are
// ones uv's name grammar accepts: its `[package.metadata]` requirements, extras and groups, its
// default groups and its group settings (`PackageWire` and `PackageMetadataWire`).
func uvPackageNames(table map[string]any, unchecked *int) bool {
	if !uvDefaultGroups(table["default-groups"]) || !uvGroupRequiresPython(table["group-requires-python"]) ||
		!uvMarkerList(table["resolution-markers"], unchecked) {
		return false
	}
	value, present := table["metadata"]
	// uv reads `metadata` written as an array too (uvStructArray), an empty one as no metadata,
	// and another one is counted, and one written as a date or time as no metadata (uvDatetime).
	switch uvStructArray(value) {
	case uvArrayEmpty:
		return true
	case uvArrayUnmodeled:
		*unchecked++
		return true
	}
	if !present || uvDatetime(value) {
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
// and not both an `extra` and a `group`, every one of them a name. An item written as an array,
// which uv also reads (uvStructArray), is counted in unchecked, and may be any item.
func uvConflicts(value any, unchecked *int) bool {
	sets, ok := value.([]any)
	if !ok {
		return false
	}
	for _, set := range sets {
		items, arrays, ok := uvStructTables(set)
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
		if len(distinct)+arrays < 2 {
			return false
		}
		if arrays > 0 {
			*unchecked++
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
// `dependencies` that the given check accepts. A `package` written as an array, which uv also
// reads (uvStructArray), is counted in unchecked.
func uvScoped(table map[string]any, dependencies func(any) bool, unchecked *int) bool {
	for key := range table {
		if key != "package" && key != "dependencies" {
			return false
		}
	}
	if uvStructArray(table["package"]) == uvArrayUnmodeled {
		listed, present := table["dependencies"]
		if !present || !dependencies(listed) {
			return false
		}
		*unchecked++
		return true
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
	tables, ok := tomlscan.TableList(value)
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
	ok, _ := uvRequirementRead(table, unchecked)
	return ok
}

// uvRequirementRead is uvRequirementNames that also reports whether uv reads the requirement in
// its registry form, which uvRequirementSpecifier tells apart.
func uvRequirementRead(table map[string]any, unchecked *int) (ok, registry bool) {
	name, ok := table["name"].(string)
	if !ok || !nameRe.MatchString(name) || !uvNames(table["extras"]) || !uvNames(table["groups"]) ||
		!uvMarker(table["marker"], false, unchecked) {
		return false, false
	}
	ok, unsure, registry := uvRequirementSpecifier(table)
	if ok && unsure {
		*unchecked++
	}
	return ok, registry
}

// uvRequirementSpecifier reports whether uv reads a requirement's `specifier`. A requirement's
// source is an untagged enum flattened into it (`RequirementSourceWire`), whose registry form,
// with `specifier`, is tried after the git, url, path, directory, editable and virtual forms, so
// the specifier is read only when none of them matches: a string for each key, and for url a
// `subdirectory` that is absent or a string. The git form takes any string, and uv then refuses
// the file when it is not a git URL (`TryFrom<RequirementSourceWire>`), checked as a package's
// git source is but with the commit fragment optional (uvGitURL), and unchecked outside the
// allowlist (uvPlainGit). A url's path and a path must end in an extension
// `DistExtension::from_path` reads (uvDirectURL, uvDistExtension). The registry form's `index` is
// a URL, and its `conflict` a conflict item (uvConflictItem). The second result reports a source
// this table does not decide, and the third whether the registry form is the one read.
func uvRequirementSpecifier(table map[string]any) (ok, unchecked, registry bool) {
	for _, key := range []string{"git", "url", "path", "directory", "editable", "virtual"} {
		location, isString := table[key].(string)
		// The url form also has an optional `subdirectory` path, and fails without a string one.
		if _, subdirectoryOK := optionalString(table["subdirectory"]); isString &&
			(key != "url" || subdirectoryOK) {
			switch key {
			case "git":
				location = uvURLInput(location)
				archive, unsure := uvGitArchivePath(location)
				if !uvGitURL(location, false) || !archive {
					return false, false, false
				}
				return true, unsure || !uvPlainGit(location), false
			case "url":
				// A url rust-url refuses fails the form, and the later forms are tried. One with
				// no scheme rust-url refuses for certain, as it has no base to join it to.
				if !uvSchemeRe.MatchString(uvURLInput(location)) {
					continue
				}
				decided, archive := uvDirectURL(location)
				return archive || !decided, !decided, false
			case "path":
				ok, unsure := uvDistExtension(location, backslashSeparates)
				return ok, unsure, false
			}
			return true, false, false
		}
	}
	// The registry form also has an optional `index` URL and an optional `conflict` item, so an
	// index that is not a string, or that rust-url refuses, or a conflict uv does not read as an
	// item, fails it, and with it every form.
	specifier, ok := optionalString(table["specifier"])
	index, indexOK := optionalString(table["index"])
	if !ok || !indexOK || !uvSpecifiers(specifier) {
		return false, false, true
	}
	// A conflict written as an array, which uv also reads (uvStructArray), is not decided.
	arrayConflict := false
	if conflict, present := table["conflict"]; present {
		item, isTable := conflict.(map[string]any)
		arrayConflict = uvStructArray(conflict) == uvArrayUnmodeled
		if _, itemOK := uvConflictItem(item); !arrayConflict && (!isTable || !itemOK) {
			return false, false, true
		}
	}
	if table["index"] == nil {
		return true, arrayConflict, true
	}
	decided, parsed := uvIndexURL(index)
	return parsed || !decided, !decided || arrayConflict, true
}

// uvIndexURL reports whether this table decides whether rust-url parses a URL, and if so whether
// it does: one with no scheme is refused, as there is no base URL, and an http or https URL in
// the allowlist (plainURL) is read, as is a `file:///` one there, which uv writes for an index in a
// folder and reads as a path (`IndexUrl::from`), which cannot fail. Another is not decided. The
// value is only checked: a requirement's `index` is never reported, so a folder's path, which can
// name a user, reaches no column.
func uvIndexURL(location string) (decided, parsed bool) {
	location = uvURLInput(location)
	if !uvSchemeRe.MatchString(location) {
		return true, false
	}
	scheme, _, ok := plainURL(location, true)
	plain := ok && (scheme == "http" || scheme == "https" || scheme == "file")
	return plain, plain
}

// uvSchemeRe is a URL scheme as rust-url reads one, before its `:`.
var uvSchemeRe = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9+.-]*:`)

// uvDirectURL reports whether this table decides how uv reads a requirement's url, an http or
// https URL in the allowlist (plainURL), and if so whether the path's last part has an extension
// `DistExtension::from_path` reads.
func uvDirectURL(location string) (decided, archive bool) {
	location = uvURLInput(location)
	scheme, _, ok := plainURL(location, true)
	if !ok || (scheme != "http" && scheme != "https") {
		return false, false
	}
	path, _, _ := strings.Cut(location[len(scheme)+len("://"):], "?")
	path, _, _ = strings.Cut(path, "#")
	// plainURL requires a `/` after the host, so a URL with none, which rust-url gives the path
	// `/`, is not decided there, and is not decided here either.
	slash := strings.IndexByte(path, '/')
	if slash < 0 {
		return false, false
	}
	// Outside Windows a path is never unsure.
	archive, _ = uvDistExtension(path[slash:], false)
	return true, archive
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
	// One match without submatches, so a long list of specifiers allocates nothing for each.
	if !asciiOnly(version) || !versionPartsRe.MatchString(version) || !uvVersionNumbers(version) {
		return false
	}
	local := strings.Contains(version, "+")
	switch operator {
	case "<", "<=", ">", ">=":
		return !local
	case "~=":
		return !local && strings.Contains(uvRelease(version), ".")
	}
	return true
}

// uvWildcardRe matches the version before a trailing `.*`: an optional `v` and epoch and a
// release, as uv's parser reads a wildcard only right after the release.
var uvWildcardRe = regexp.MustCompile(`^(?i)v?(?:[0-9]+!)?[0-9]+(?:\.[0-9]+)*$`)

// pep508Requirement reports whether uv's PEP 508 parser reads a requirement string
// (`parse_pep508_requirement` in crates/uv-pep508/src/lib.rs), and whether it is the `name @ url`
// form, whose URL this table does not read, or has a marker nested deeper than uvMarkerDepth. After the name and extras (pep508NameEnd) and white
// space comes `@` and a URL, a parenthesized list of version specifiers, a list of them starting
// with an operator character and ending at `;` or the end, or nothing. A list may end in a comma.
// After white space, `;` starts a marker that runs to the end, read as a dependency's, and after a
// parenthesized list a `#` starts text uv ignores. An `@` with no URL after it is refused. With
// nothing after the name, a name that looks like an archive (`.whl`, `.zip`, `.tgz`, `.tar` or
// `.tar.gz`) is refused.
func pep508Requirement(requirement string) (unsure, ok bool) {
	name, rest, ok := pep508NameEnd(requirement)
	if !ok {
		return false, false
	}
	rest = strings.TrimLeftFunc(rest, unicode.IsSpace)
	// specifierList reads a comma-separated list, which may end in a comma after one specifier.
	// The parts are read one at a time, each checked once the next is known, so a long list is
	// not split into a slice and a bad part stops the read.
	specifierList := func(list string) bool {
		previous, count := "", 0
		for part := range strings.SplitSeq(list, ",") {
			if count > 0 && !uvSpecifier(previous) {
				return false
			}
			previous, count = part, count+1
		}
		return (count > 1 && strings.TrimFunc(previous, unicode.IsSpace) == "") || uvSpecifier(previous)
	}
	parenthesized := false
	switch {
	case strings.HasPrefix(rest, "@"):
		// `parse_url` skips white space, line breaks included, and refuses an empty URL.
		if strings.TrimLeftFunc(rest[1:], unicode.IsSpace) == "" {
			return false, false
		}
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
		ok, deep := pep508Marker(marker, false)
		return deep, ok
	}
	return false, rest == "" || (parenthesized && rest[0] == '#')
}

// uvMarkerList reports whether a value is absent or a list of markers uv's marker parser reads as
// environment selectors (`SimplifiedMarkerTree`, read with `MarkerTree::deserialize_environment`),
// counting each one nested deeper than uvMarkerDepth in unchecked.
func uvMarkerList(value any, unchecked *int) bool {
	markers, ok := stringList(value)
	if !ok {
		return false
	}
	for _, marker := range markers {
		if !uvMarker(marker, true, unchecked) {
			return false
		}
	}
	return true
}

// uvMarker reports whether a value is absent or a marker string uv's marker parser reads, as an
// environment selector or as a dependency's, counting one nested deeper than uvMarkerDepth in
// unchecked.
func uvMarker(value any, environment bool, unchecked *int) bool {
	if value == nil {
		return true
	}
	marker, ok := value.(string)
	if !ok {
		return false
	}
	ok, deep := pep508Marker(marker, environment)
	if deep {
		*unchecked++
	}
	return ok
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
			return char >= 0x80 || (char != '-' && char != '_' && char != '.' &&
				!unicode.IsLetter(char) && !unicode.IsDigit(char))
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

// uvSourceUnsure reports whether a package's source is a URL outside the allowlist (plainURL),
// whose host this table withholds and which rust-url may refuse: a git source, which uv parses
// when it reads the file, a url source, which uv parses when it installs the package (`to_dist`),
// or a registry source uv reads as a URL, an http, https or file index.
func uvSourceUnsure(kind, location string) bool {
	switch {
	case kind == "git":
		return !uvPlainGit(location)
	case kind == "url" || (kind == "registry" && uvRegistryURL(location)):
		scheme, _, ok := plainURL(location, kind == "url")
		return !ok || scheme == "ssh"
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
// of `tag`, `branch` and `rev` is the requested reference.
func uvGitSource(location string) bool {
	return uvGitURL(location, true)
}

// uvGitURL is uvGitSource with the commit fragment required, as for a package's source, or
// optional, as for a manifest requirement, whose fragment, when present, is still a commit
// (`GitOid::from_str`). What it refuses uv refuses for certain: a missing or malformed commit, a
// scheme uv does not fetch git from, and, in a URL in the allowlist, a requested commit that is not
// the locked one.
func uvGitURL(location string, commitRequired bool) bool {
	rest, fragment, found := strings.Cut(location, "#")
	if (commitRequired || found) && !uvCommit(fragment) {
		return false
	}
	scheme, _, hasScheme := strings.Cut(rest, ":")
	scheme = strings.ToLower(scheme)
	switch scheme {
	case "http", "https", "ssh", "file":
	default:
		return false
	}
	// rust-url decides the rest of a URL outside the allowlist, which is counted as unchecked.
	if !hasScheme || !uvPlainGit(location) {
		return hasScheme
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

// formValue decodes one part of a query as uv's URL parser does (`form_urlencoded::parse`): a `+`
// is a space, each `%` before two hexadecimal digits is the byte they name, any other `%` is kept
// as written, and bytes that are not UTF-8 are replaced, as `decode_utf8_lossy` does.
func formValue(part string) string {
	var decoded strings.Builder
	for index := 0; index < len(part); index++ {
		char := part[index]
		switch {
		case char == '+':
			decoded.WriteByte(' ')
		case char == '%' && index+2 < len(part):
			// ParseUint with base 16 reads two hexadecimal digits only, with no sign or prefix.
			if value, err := strconv.ParseUint(part[index+1:index+3], 16, 8); err == nil {
				decoded.WriteByte(byte(value))
				index += 2
				continue
			}
			decoded.WriteByte(char)
		default:
			decoded.WriteByte(char)
		}
	}
	return strings.ToValidUTF8(decoded.String(), "\uFFFD")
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
// an extra's is not. uv reads the keys into a map keyed by the normalized name, in document
// order, so of two keys that normalize to one name the later one replaces the earlier, whose list
// uv still reads and then drops (checked with uv 0.13.14). Such an earlier list is checked as uv
// reads it, values uv may refuse included, and not kept. When the document order is not known (uvKeyOrder), every list of
// such a name is kept as contested and the file is counted as unchecked.
func readUVSections(value any, dependencyType string, named, requirements bool,
	position func(string) (int, bool), budget *recordBudget, unchecked *int) ([]uvSection, bool) {
	if value == nil {
		return nil, true
	}
	table, ok := value.(map[string]any)
	if !ok {
		return nil, false
	}
	names := slices.Sorted(maps.Keys(table))
	dropped, contested := uvReplacedKeys(names, position)
	if len(contested) > 0 {
		*unchecked++
	}
	sections := make([]uvSection, 0, len(table))
	// The names are read in sorted order, so the declared-name budget runs out at the same place
	// for the same file.
	for _, name := range names {
		if !nameRe.MatchString(name) {
			return nil, false
		}
		if dropped[name] {
			if _, ok := readUVDependencies(table[name], requirements, nil, unchecked); !ok {
				return nil, false
			}
			continue
		}
		dependencies, ok := readUVDependencies(table[name], requirements, budget, unchecked)
		if !ok {
			return nil, false
		}
		section := uvSection{dependencyType: dependencyType, dependencies: dependencies,
			contested: contested[name]}
		if section.contested {
			section.contestedName = pep503Name(name)
		}
		if named {
			section.group = name
		}
		sections = append(sections, section)
	}
	return sections, true
}

// uvReplacedKeys returns, of keys that normalize to one name, those a later key replaces, or,
// when position does not know where each is, every one of them as contested.
func uvReplacedKeys(names []string, position func(string) (int, bool)) (dropped,
	contested map[string]bool) {
	byName := make(map[string][]string, len(names))
	for _, name := range names {
		normalized := pep503Name(name)
		byName[normalized] = append(byName[normalized], name)
	}
	for _, spellings := range byName {
		if len(spellings) < 2 {
			continue
		}
		last, lastAt, known := "", -1, true
		for _, spelling := range spellings {
			at, found := position(spelling)
			known = known && found
			if at > lastAt {
				last, lastAt = spelling, at
			}
		}
		for _, spelling := range spellings {
			switch {
			case !known:
				if contested == nil {
					contested = map[string]bool{}
				}
				contested[spelling] = true
			case spelling != last:
				if dropped == nil {
					dropped = map[string]bool{}
				}
				dropped[spelling] = true
			}
		}
	}
	return dropped, contested
}

// uvKeyOrder finds where each key of a package's or the manifest's extras or groups table first
// appears in the document. It reads the decoder's key list, which is in document order, once and
// only when a table has two keys that normalize to one name. A package is told apart by counting
// the `[[package]]` headers, so the order is not known when the packages are written another way,
// such as an inline array, and the count differs from the packages decoded, while the manifest's
// keys, which no other path has, keep their order.
type uvKeyOrder struct {
	meta      *toml.MetaData
	array     string
	count     int
	positions map[uvKeyPath]int
	read      bool
	known     bool
}

// uvKeyPath is a key of an extras or groups table: the package's index, or -1 for the manifest,
// the table's key and the key itself.
type uvKeyPath struct {
	element     int
	table, name string
}

// uvElementOrder is uvKeyOrder for one package.
type uvElementOrder struct {
	order   *uvKeyOrder
	element int
}

// element returns the order of the package at index.
func (order *uvKeyOrder) element(index int) uvElementOrder {
	return uvElementOrder{order: order, element: index}
}

// table returns where each key of the package's table first appears.
func (element uvElementOrder) table(key string) func(string) (int, bool) {
	return func(name string) (int, bool) {
		return element.order.position(uvKeyPath{element.element, key, name})
	}
}

// manifest returns where each key of the manifest's table first appears.
func (order *uvKeyOrder) manifest(key string) func(string) (int, bool) {
	return func(name string) (int, bool) {
		return order.position(uvKeyPath{-1, key, name})
	}
}

// position returns where a key first appears, and reports whether that is known.
func (order *uvKeyOrder) position(path uvKeyPath) (int, bool) {
	if !order.read {
		order.read = true
		order.index()
	}
	// The manifest's keys are told apart by their path alone, so their order does not depend on
	// how the packages are written.
	if !order.known && path.element >= 0 {
		return 0, false
	}
	at, found := order.positions[path]
	return at, found
}

// index reads the decoder's key list once.
func (order *uvKeyOrder) index() {
	order.positions = map[uvKeyPath]int{}
	element, headers := -1, true
	if order.meta.IsDefined(order.array) && order.meta.Type(order.array) != "ArrayHash" {
		headers = false
	}
	for at, key := range order.meta.Keys() {
		var path uvKeyPath
		switch {
		case len(key) == 1 && key[0] == order.array:
			element++
			continue
		case len(key) == 3 && key[0] == order.array && element >= 0:
			path = uvKeyPath{element, key[1], key[2]}
		case len(key) == 3 && key[0] == "manifest":
			path = uvKeyPath{-1, key[1], key[2]}
		default:
			continue
		}
		if _, seen := order.positions[path]; !seen {
			order.positions[path] = at
		}
	}
	order.known = headers && element+1 == order.count
}

// readUVDependencies reads a list of dependency tables, each with a name and, when the name alone
// does not pick a package, a version and a source. The manifest's requirements are uv's
// `Requirement`, which has its source's keys beside its name and ignores keys it does not know,
// so only their name is read. Past the declared-name budget the rest are not kept.
func readUVDependencies(value any, requirements bool,
	budget *recordBudget, unchecked *int) ([]uvDependency, bool) {
	tables, ok := tomlscan.TableList(value)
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
		registry := false
		if requirements {
			if ok, registry = uvRequirementRead(table, unchecked); !ok {
				return nil, false
			}
		} else if !uvNames(table["extra"]) || !uvMarker(table["marker"], true, unchecked) {
			return nil, false
		}
		if requirements {
			// A marker, the source form uv reads (uvRequirementSpecifier), or in the registry
			// form a specifier, index or conflict, may select some of the packages of a name. A
			// source key whose form fails, such as a url with no scheme, leaves the registry
			// form, and `Requirement` ignores the keys it does not know.
			// `VersionSpecifiers::from_str` reads an empty specifier as the empty set, which
			// selects nothing, as an absent one does.
			dependency.selective = !registry
			for _, key := range []string{"marker", "specifier", "index", "conflict"} {
				if value, present := table[key]; present && (key != "specifier" || value != "") {
					dependency.selective = true
				}
			}
			_, dependency.marked = table["marker"]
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
			if dependency.sourceKind == "git" && !uvPlainGit(dependency.sourceValue) {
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
// listed. The root is not decided with several packages that may be the root, a package at
// `editable = "."` or `virtual = "."` that uv's `Lock::new` does not count as a workspace member,
// or a root beside manifest requirements or dependency groups (rootless), as the project the file
// is for decides which one is the root and which ones uv installs as pinned packages, so each
// such package that is not a member is left out and counted, and its declarations and the
// manifest's are contested. A dependency names a package by its name, and by its version and source as well when the
// name alone does not pick one, and each form is matched as written. A package with no version, a
// source tree whose version is dynamic, is skipped without a count. When complete is false, a
// record or declaration was past a limit, so only a direct_root relationship and a prod type,
// which nothing raises, are given, and no groups.
func listUVPackages(gathered *collector, packages []uvPackage, manifest []uvSection,
	members map[string]struct{}, rootless bool, resolver uvResolver, complete bool) {
	// declaration is what every declaration of one dependency key gives, gathered once, so
	// attributing it to the packages it names costs the same however often it is declared.
	type declaration struct {
		relationship, dependencyType string
		groups                       map[string]struct{}
		checked                      *checkedList
	}
	declared := map[uvDependency]*declaration{}
	// uncertain contains, by name, the manifest requirements that select by a marker, a specifier or
	// a source among several packages of their name, and those with a marker, which may select
	// none. uv matches such a requirement to the
	// packages its marker and specifier select, which this table does not evaluate, so it may
	// declare some of them and not others.
	uncertain := map[uvDependency]*declaration{}
	// ids are the packages' IDs. A package's dependency that names none of them is one the file
	// check let through only as a git URL outside the allowlist (uvGitKey) may be another
	// spelling of a package's, so it may declare any package of its name.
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
				case section.contested:
					// A contested section (uvSection) may be one uv drops, so it may declare
					// nothing, and is kept by name.
					target, key = uncertain, uvDependency{name: key.name}
				case requirements && dependency.selective &&
					(resolver.count[key.name] > 1 || dependency.marked):
					// Kept by name, as each package of the name is looked up by its name.
					target, key = uncertain, uvDependency{name: key.name}
				case !requirements && !ids[key]:
					// check lets such an edge through only as a git URL or a Windows path
					// compared as written may be another spelling of a package's, so it may name
					// only the packages of its name, version and source kind, and a source tree
					// edge with no version any of its name and source kind.
					target, key = uncertain, uvDependency{name: key.name, version: key.version,
						versionID: key.versionID, sourceKind: key.sourceKind}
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
	// uv's `Lock::root` takes the first of several packages that may be the root, in its sorted
	// order, and the project the file is for decides which one an install uses, so with more
	// than one, each one's declarations are kept as contested, and what they would raise is
	// withheld and counted.
	roots := 0
	for _, read := range packages {
		if root, _ := uvOwnership(read, members); root {
			roots++
		}
	}
	// uv 0.13.14 writes manifest requirements and dependency groups only for a lock file with no
	// package at the root (uvRootlessManifest), so beside a root the project the file is for
	// decides whether they are its declarations, and they are contested too.
	if roots > 0 && rootless {
		manifest = slices.Clone(manifest)
		for each := range manifest {
			manifest[each].contested = true
		}
	}
	declare(manifest, relationshipDirectRoot, true)
	own := make([]bool, len(packages))
	known := len(members) > 0 || len(declared) > 0 || len(uncertain) > 0
	// competing is, for each package, whether it may be the root when the root is not decided,
	// and is not a workspace member, so uv may install it as a pinned package.
	competing := make([]bool, len(packages))
	for index, read := range packages {
		var root bool
		root, own[index] = uvOwnership(read, members)
		_, member := members[pep503Name(read.name)]
		// uv's `Lock::new` counts a package at `editable = "."` or `virtual = "."` as a workspace
		// member only when `[manifest] members` names it or is empty, and uv writes every
		// package at the root as a member, so one outside a nonempty member list, and a root
		// beside manifest requirements or dependency groups, may be a pinned package of a
		// project with another root.
		undecided := root && (roots > 1 || rootless || (len(members) > 0 && !member))
		competing[index] = undecided && !member
		switch {
		case undecided:
			contested := slices.Clone(read.sections)
			for each := range contested {
				contested[each].contested = true
			}
			declare(contested, relationshipDirectRoot, false)
			known = true
		case root:
			declare(read.sections, relationshipDirectRoot, false)
			known = true
		case own[index]:
			declare(read.sections, relationshipDirectWorkspace, false)
			known = true
		}
	}
	// Past the entry cap the collector still merges a record of an already-listed artifact and
	// refuses a new one, so every record is offered to it.
	for index, read := range packages {
		if competing[index] && read.version != "" {
			// The project the file is for decides whether it is the root or a package uv
			// installs, so it is left out and counted.
			gathered.drop()
			continue
		}
		if own[index] || read.version == "" {
			continue
		}
		found := candidate{name: read.name, version: read.version, hashes: checkHashes(read.hashes),
			artifactKinds: read.artifactKinds, artifactsWithheld: !read.artifactsDecided}
		found.location, found.locationOK, found.identity = uvLocation(read)
		if read.sourceKind == "registry" {
			// The collector keys a package with no hash that passes by its index, which is kept
			// apart from a directory, path or other source written with the same value.
			found.index = "registry\x00" + read.sourceValue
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
		ownID := resolver.own[index]
		for _, key := range []uvDependency{{name: ownID.name},
			{name: ownID.name, version: ownID.version, versionID: ownID.versionID,
				sourceKind: ownID.sourceKind},
			{name: ownID.name, sourceKind: ownID.sourceKind}} {
			each, seen := uncertain[key]
			if !seen {
				continue
			}
			if relationshipRank[each.relationship] > relationshipRank[found.relationship] {
				found.relationship, found.declarationWithheld = "", true
				found.relationshipWithheld = true
			}
			if dependencyTypeRank[each.dependencyType] > dependencyTypeRank[found.dependencyType] {
				found.dependencyType, found.declarationWithheld, found.typeWithheld = "", true, true
			}
			// The groups are distinct and found has at most maxGroupsPerItem, so the loop stops
			// after at most that many and one more.
			for group := range each.groups {
				if found.declarationWithheld {
					break
				}
				if !slices.Contains(found.groups.values, group) {
					found.declarationWithheld = true
				}
			}
		}
		// A record or declaration past a limit may declare this package too, which can raise its
		// relationship or dependency type and add groups, so only the highest of each is kept.
		if !complete {
			if found.relationship != relationshipDirectRoot {
				found.relationship, found.relationshipWithheld = "", true
			}
			if found.dependencyType != dependencyTypeProd {
				found.dependencyType, found.typeWithheld = "", true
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
	var location resolution
	var ok bool
	identity := read.sourceValue
	switch {
	case read.sourceKind == "registry" && uvRegistryURL(read.sourceValue):
		// A `git+`, `hg+`, `svn+` or `bzr+` scheme is still an index URL, local only at `file`.
		value := uvURLInput(read.sourceValue)
		if scheme, rest, _ := strings.Cut(value, ":"); strings.Contains(scheme, "+") {
			_, transport, _ := strings.Cut(scheme, "+")
			value = transport + ":" + rest
		}
		location, ok = remoteLocation(value, nil)
		if location.Kind != kindLocal {
			location.Kind = kindRemote
		}
		identity = ""
	case read.sourceKind == "git":
		location, ok = remoteLocation(read.sourceValue, uvGitQuery)
		location.Kind = kindGit
	case read.sourceKind == "url":
		// uv fetches the archive at the URL as rust-url reads it. The subdirectory, after a NUL
		// when present, tells apart packages built from one archive, and the URL's length comes
		// first, as a URL may itself end in a NUL and a subdirectory's name.
		location, ok = remoteLocation(uvURLInput(read.sourceValue), nil)
		identity = strconv.Itoa(len(read.sourceValue)) + ":" + read.sourceValue +
			read.sourceSubdirectory
		// uv reads a `url` source as an archive at the URL, never as a repository
		// (`Source::Direct` in crates/uv-lock/src/lock/mod.rs), so a `git+`, `git:`, `ssh:` or
		// scp-like form, which remoteLocation reads as git, has no kind and no host, as another
		// scheme has none.
		if location.Kind == kindGit {
			location = resolution{}
		}
	default:
		location, ok = localLocation(read.sourceValue)
		if read.sourceKind == "registry" {
			identity = ""
		}
		return location, ok && !uvSourceNUL(read), identity
	}
	// A URL outside the allowlist may name another host as rust-url reads it.
	if uvSourceUnsure(read.sourceKind, read.sourceValue) {
		location.Host = ""
	}
	if uvSourceNUL(read) {
		location.Host, ok = "", false
	}
	return location, ok, identity
}

// uvSourceNUL reports whether a package's source value or subdirectory has a NUL byte, or a git
// source has `%00`, which uv decodes in a `subdirectory` query value. uv keeps
// both as strings when it reads the file (`PortablePathBuf`, `UrlString`), and a NUL byte fails
// the file system call that takes a path or is fetched as `%00` in a URL, so the host is
// withheld and counted.
func uvSourceNUL(read uvPackage) bool {
	return strings.ContainsRune(read.sourceValue, 0) ||
		(read.sourceKind == "git" && strings.Contains(read.sourceValue, "%00")) ||
		strings.ContainsRune(strings.TrimPrefix(read.sourceSubdirectory, "\x00"), 0)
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

// uvGitQuery reports whether a git source's query has only the parameters uv writes.
func uvGitQuery(query url.Values) bool {
	for key, values := range query {
		if _, known := uvGitQueryKeys[key]; !known {
			return false
		}
		for _, value := range values {
			if !secretFree(value) || !valuecheck.CredentialFree(value) {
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

// uvMarkerDepth is the parenthesis depth up to which uv certainly reads a marker its grammar
// accepts. uv 0.13.14's marker parser recurses once for each group with no limit
// (`parse_marker_expr` in crates/uv-pep508/src/marker/parse.rs), and uv parses a lock file on its
// `main2` thread, whose stack is 4 MiB on every platform unless `UV_STACK_SIZE` or `RUST_MIN_STACK`
// sets 1 MiB or more (`min_stack_size` in crates/uv-threads/src/lib.rs), so whether uv reads a
// deeper marker or overflows its stack depends on the environment. uv 0.14.0 refuses a group past
// this depth (`MAX_DEPTH` in the same file).
const uvMarkerDepth = 32

// pep508Marker reports whether uv's marker parser reads a marker string without an error
// (`parse_markers_cursor_with_context` and the functions it calls in
// crates/uv-pep508/src/marker/parse.rs), as an environment selector, which refuses the wheel
// variant markers, or as a dependency's, and whether one it reads nests deeper than
// uvMarkerDepth, where uv's stack size decides. An expression is `and` and `or` joined terms,
// each a parenthesized expression or a value, an operator and a value, read iteratively so a deep
// nesting costs no stack. A version that does not parse, a comparison of two markers or two
// strings, and the other comparisons uv ignores with a warning are accepted, as uv accepts them.
func pep508Marker(marker string, environment bool) (ok, deep bool) {
	rest, depth := marker, 0
	space := func() { rest = strings.TrimLeftFunc(rest, unicode.IsSpace) }
	for {
		space()
		if after, open := strings.CutPrefix(rest, "("); open {
			rest, depth = after, depth+1
			deep = deep || depth > uvMarkerDepth
			continue
		}
		if rest, ok = markerExpression(rest, environment); !ok {
			return false, false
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
				return rest == "", deep && rest == ""
			}
			if rest, ok = strings.CutPrefix(rest, ")"); !ok {
				return false, false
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
		// At most four parts are split off, as three is the most any key takes.
		parts := strings.SplitN(left.text, "::", 4)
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
	return value, text[end:], known && (!environment || !value.variant)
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
