package python_project_packages

import (
	"bytes"
	"fmt"
	"maps"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/macadmins/osquery-extension/pkg/tomlscan"
	"github.com/macadmins/osquery-extension/pkg/valuecheck"
)

// poetry.lock is TOML that Poetry writes and reads with its `Locker` (src/poetry/packages/
// locker.py at 2.5.3). `_get_lock_data` parses `lock-version` with poetry-core's `Version.parse`,
// reads the file when `>=1,<3` allows that version (`_READ_VERSION_RANGE`), and refuses a file
// with none or with another version. A Poetry release writes 1.0 (Poetry 1.0.10), 1.1 (1.1 to
// 1.2), 2.0 (1.3 to 1.8) and 2.1 (2.0 and later), `Locker._VERSION` at each release tag.

// poetryReleaseVersionRe is the lock-version form this table compares: one to four numbers of one
// to three ASCII digits joined by dots, the form validLockfileVersion reports.
var poetryReleaseVersionRe = regexp.MustCompile(`^[0-9]{1,3}(?:\.[0-9]{1,3}){0,3}$`)

// poetryLockVersion reads a lock-version as Poetry 2.5.3 does. read is whether `_get_lock_data`
// reads the file, and groups whether `is_locked_groups_and_markers` then reads each package's
// `groups`, which it does for a version at or above 2.1. poetry-core 2.5.0 compares a version of
// numbers only by its numbers with trailing zeros dropped (`Release._compare_key` in
// src/poetry/core/version/pep440/segments.py), so `2.1.0` is read as 2.1 and `1.2` as 1.1 is.
// unmodeled is whether the version is in another form `Version.parse` may read, such as
// `2.1.post1`, `v2.1` or one with white space around it, which this table does not compare.
func poetryLockVersion(version string) (read, groups, unmodeled bool) {
	if !poetryReleaseVersionRe.MatchString(version) {
		parsed, _ := poetryPackageVersion(version)
		return false, false, parsed
	}
	var numbers [4]int
	for index, part := range strings.Split(version, ".") {
		numbers[index], _ = strconv.Atoi(part)
	}
	read = numbers[0] >= 1 && numbers[0] < 3
	groups = numbers[0] > 2 || (numbers[0] == 2 && numbers[1] >= 1)
	return read, groups, false
}

// poetryMainGroup is the group Poetry installs by default. Poetry defines every other group as one
// only development needs, and the `category` Poetry 1.4 and earlier wrote names it too.
const poetryMainGroup = "main"

// poetryNoFiles are the source types whose packages Poetry gives no files when the package has no
// `files` list of its own (`Locker._get_locked_package`).
var poetryNoFiles = map[string]struct{}{"git": {}, "directory": {}, "url": {}}

// parsePoetry parses a poetry.lock. A file that is not TOML, or that Poetry fails to read, is
// malformed, one whose lock-version is missing or one Poetry refuses is unsupported, and one whose
// lock-version is in a form this table does not compare is unmodeled (poetryLockVersion).
func parsePoetry(data []byte) parseResult {
	result, _ := parsePoetryLegacy(data)
	return result
}

// parsePoetryLegacy is parsePoetry that also returns the `legacy` source references of the
// packages whose host it reports, which buildRows checks against pyproject.toml.
func parsePoetryLegacy(data []byte) (parseResult, poetryLegacySources) {
	var legacy poetryLegacySources
	// Poetry decodes the file as UTF-8 with no byte order mark (`tomllib.load`), so a leading
	// mark is a character its TOML parser refuses.
	if bytes.HasPrefix(data, utf8BOM) {
		return parseResult{Malformed: true}, legacy
	}
	document, refused, ok := decodeTOML(data)
	if !ok {
		return refused, legacy
	}
	malformed := parseResult{Malformed: true}
	metadata, ok := document["metadata"].(map[string]any)
	if !ok {
		return malformed, legacy
	}
	versionValue, present := metadata["lock-version"]
	if !present {
		return parseResult{Unsupported: true}, legacy
	}
	version, ok := versionValue.(string)
	if !ok {
		return malformed, legacy
	}
	read, lockedGroups, unmodeled := poetryLockVersion(version)
	switch {
	case unmodeled:
		return parseResult{FormUnmodeled: true}, legacy
	case !read:
		return parseResult{Unsupported: true}, legacy
	}
	// lock-version 1.0 and 1.1 keep each package's files under [metadata.files], keyed by name.
	// Poetry indexes it by name only for a package that needs it, so one that is not a table
	// fails only such a package (poetrySharedFiles.hashes).
	sharedFiles, _ := metadata["files"].(map[string]any)
	// `locked_repository` reads `lock_data["package"]`, which must be present, and returns no
	// packages for a value Python reads as false. `locked_packages`, which lock-version 2.1 runs,
	// iterates it, which a number or boolean fails, while an empty string or table gives nothing.
	packagesValue, present := document["package"]
	if !present {
		return malformed, legacy
	}
	tables, ok := tomlscan.TableList(packagesValue)
	if !ok {
		switch typed := packagesValue.(type) {
		case string, map[string]any:
			ok = !pythonTrue(typed)
		case bool, int64, float64:
			ok = !pythonTrue(typed) && !lockedGroups
		}
		if !ok {
			return malformed, legacy
		}
	}
	// `Installer._do_install` reads each name in a top-level `extras` with `canonicalize_name`, so
	// it is a table, a list of strings or a string.
	switch extras := document["extras"].(type) {
	case nil, map[string]any, string:
	case []any:
		for _, extra := range extras {
			if _, isString := extra.(string); !isString {
				return malformed, legacy
			}
		}
	default:
		return malformed, legacy
	}
	gathered := newCollector(version)
	var budget recordBudget
	cache := poetrySharedFiles{files: sharedFiles, byName: map[string]*poetryNameFiles{}}
	if sharedFiles != nil {
		cache.names = map[string]int{}
		for _, table := range tables {
			if name, isText := table["name"].(string); isText {
				cache.names[name]++
			}
		}
	}
	unchecked := 0
	forms := map[string]uint8{}
	emptiness := int64(poetryEmptinessBudget)
	keyed := newPoetryPackages()
	// pending holds lock-version 2.1 records and their tables until every record's dependencies
	// are read.
	type pendingRecord struct {
		record poetryRecord
		table  map[string]any
	}
	var pending []pendingRecord
	for _, table := range tables {
		if !budget.record() {
			break
		}
		record, ok := readPoetryPackage(table, lockedGroups, &cache, &emptiness, forms)
		if !ok {
			return malformed, legacy
		}
		legacy.note(table, record.found)
		if lockedGroups {
			pending = append(pending, pendingRecord{record, table})
			continue
		}
		if record.found.unchecked {
			unchecked++
		}
		// `locked_repository` keeps every record, so equal records are merged as artifacts.
		gathered.add(record.found)
	}
	// Poetry 2.5.3's installer builds `locked_repository`, which parses every record's dependency
	// markers, before `locked_packages` parses each record's group markers, a replaced one's too,
	// in file order, so the marker forms the group markers see include every dependency's.
	for _, each := range pending {
		record := each.record
		parsed, flagged := poetryMarkerStrings(each.table["markers"], record.groups, forms)
		if !parsed {
			return malformed, legacy
		}
		record.found.unchecked = record.found.unchecked || flagged
		if record.found.unchecked {
			unchecked++
		}
		record.key = poetryKeyOf(each.table, record.found.name, record.found.version)
		keyed.add(record)
	}
	for _, found := range keyed.candidates() {
		gathered.add(found)
	}
	budget.mark(&gathered.result)
	legacy.countLocations(gathered)
	result := gathered.finish()
	result.Unchecked = unchecked
	return result, legacy
}

// readPoetryPackage reads one `[[package]]` table, returns its groups as Poetry reads them, and
// reports whether Poetry reads it: a string name, version and python-versions, an optional key,
// groups in lock-version 2.1, and the source fields Poetry parses (poetrySource). Its file hashes
// come from its own `files` or, failing that, from [metadata.files]. Poetry 2.5.3 stores
// `optional`, `files` and the source's other fields without checking them
// (`Locker._get_locked_package`) and never reads `category`, so a value of another type is
// read past, and the column it would give is withheld and counted.
func readPoetryPackage(table map[string]any, lockedGroups bool,
	cache *poetrySharedFiles, emptiness *int64, forms map[string]uint8) (poetryRecord, bool) {
	var record poetryRecord
	found := &record.found
	var ok bool
	if found.name, ok = table["name"].(string); !ok {
		return record, false
	}
	if found.version, ok = table["version"].(string); !ok {
		return record, false
	}
	// Poetry parses the version (`Package._set_version`) and `python-versions`
	// (`Package.python_versions`, which also refuses an empty constraint) of every package.
	versionOK, versionUnchecked := poetryPackageVersion(found.version)
	pythonVersions, ok := table["python-versions"].(string)
	if !ok || !versionOK {
		return record, false
	}
	pythonOK, pythonUnchecked := poetryPythonConstraint(pythonVersions, emptiness, true)
	if !pythonOK {
		return record, false
	}
	found.unchecked = versionUnchecked || pythonUnchecked
	// `Installer._do_install` calls `locked_repository` for every lock-version, which calls
	// `.items()` on a package's `dependencies` and on an `extras` Python reads as true.
	if _, isTable := table["dependencies"].(map[string]any); !isTable && table["dependencies"] != nil {
		return record, false
	}
	if _, isTable := table["extras"].(map[string]any); !isTable && pythonTrue(table["extras"]) {
		return record, false
	}
	dependenciesOK, dependenciesUnchecked := poetryDependencies(table, forms, emptiness)
	if !dependenciesOK {
		return record, false
	}
	found.unchecked = found.unchecked || dependenciesUnchecked
	// `package.optional = info["optional"]` needs the key and keeps any value.
	optionalValue, present := table["optional"]
	if !present {
		return record, false
	}
	optional, optionalKnown := optionalValue.(bool)
	source, typed, ok := poetrySource(table["source"])
	if !ok {
		return record, false
	}
	if sourceTable, isTable := table["source"].(map[string]any); isTable {
		// With no `files` of its own, `_get_locked_package` looks the source type up in a set,
		// which fails for a list or table. `PackageSpecification.__hash__` hashes the type, url
		// and subdirectory of a source whose type Python reads as true, which fails for a list or
		// table too: lock-version 2.1's `locked_packages` hashes every package, and an earlier
		// lock-version's re-resolution may hash it, which this table does not follow.
		if _, hasFiles := table["files"]; !hasFiles && poetryUnhashable(sourceTable["type"]) {
			return record, false
		}
		if pythonTrue(sourceTable["type"]) && (poetryUnhashable(sourceTable["type"]) ||
			poetryUnhashable(sourceTable["url"]) || poetryUnhashable(sourceTable["subdirectory"])) {
			if lockedGroups {
				return record, false
			}
			found.unchecked = true
		}
	}
	found.location, found.locationOK, found.identity = poetryLocation(source)
	if !typed {
		// A type or url of another type is kept by Poetry, which may then fetch the package from
		// anywhere or fail to, so the kind and host are withheld and counted.
		found.location, found.locationOK = resolution{}, false
		found.identity = source.identity
	}
	// A NUL byte in a url or subdirectory Poetry fetches, clones or builds from, which it does
	// not refuse when it reads the file, fails the path or process call that takes it, so the
	// host is withheld and counted.
	if strings.ContainsRune(source.url, 0) || strings.ContainsRune(source.subdirectory, 0) {
		found.location.Host, found.locationOK = "", false
	}
	// `PackageSpecification` parses a git source's URL with `ParsedUrl.parse` and keeps the URL
	// `ParsedUrl.url` writes, and Poetry fetches an index or an archive at its URL, so a URL
	// outside the allowlist, whose host may differ or which Poetry may refuse, has its host
	// withheld and is counted as unchecked, and poetryLocation already left out the kind of a
	// `legacy` or `url` one. Poetry fetches a package whose source type is empty from its
	// default source, and one of a type outside these from the source its reference names, and
	// reads neither one's URL.
	if typed && source.url != "" && (source.kind == "git" || source.kind == "legacy" ||
		source.kind == "url") {
		plain := false
		if source.kind == "git" {
			_, plain = poetryPlainGit(source.url)
		} else if scheme, _, ok := plainURL(source.url, false); ok {
			plain = scheme == "http" || scheme == "https"
		}
		if !plain {
			found.location.Host, found.unchecked = "", true
		}
	}
	if source.kind == "legacy" {
		found.index = source.url
	}
	if files, present := table["files"]; present {
		found.hashes = poetryOwnHashes(files)
	} else if _, none := poetryNoFiles[source.kind]; !none {
		var sharedUnchecked bool
		if found.hashes, ok, sharedUnchecked = cache.hashes(found.name,
			source.kind == "file"); !ok {
			return record, false
		}
		found.unchecked = found.unchecked || sharedUnchecked
	}
	found.artifactKinds, found.artifactsWithheld = poetryArtifacts(table, source, typed, cache,
		found.name, found.version)
	var groups []string
	categoryKnown := true
	if lockedGroups {
		if groups, ok = poetryGroups(table["groups"]); !ok ||
			!poetryMarkers(table["markers"], groups) {
			return record, false
		}
	} else if category, present := table["category"]; present {
		var text string
		if text, categoryKnown = category.(string); categoryKnown {
			groups = []string{text}
		}
	}
	record.groups, record.optional, record.optionalKnown = groups, optional, optionalKnown
	poetryDependencyType(found, groups, lockedGroups, optional, optionalKnown)
	// A category of another type gives no group this table can report.
	if !categoryKnown {
		found.groups = checkedList{dropped: true}
		found.dependencyType, found.declarationWithheld, found.typeWithheld = "", true, true
	}
	return record, true
}

// poetryDependencyType sets a package's groups and the dependency type they and its `optional`
// give: prod for the main group, optional for a main-group package Poetry marks optional, dev
// for any other group, and withheld for a main-group package whose `optional` is not a boolean,
// which may be prod or optional.
func poetryDependencyType(found *candidate, groups []string, lockedGroups bool, optional,
	optionalKnown bool) {
	found.groups = checkGroups(groups)
	found.dependencyType, found.declarationWithheld, found.typeWithheld = "", false, false
	// Poetry 2.1 reads groups with `canonicalize_name`, so `Main` is the main group. Python lowers
	// the dotted capital I to two characters, where Go gives one.
	main := slices.Contains(groups, poetryMainGroup)
	if lockedGroups {
		main = slices.ContainsFunc(groups, func(group string) bool {
			return !strings.Contains(group, "\u0130") && pep503Name(group) == poetryMainGroup
		})
	}
	if main {
		found.dependencyType = dependencyTypeProd
	}
	if found.dependencyType == "" && len(groups) > 0 {
		found.dependencyType = dependencyTypeDev
	}
	if optional && found.dependencyType == dependencyTypeProd {
		found.dependencyType = dependencyTypeOptional
	}
	if !optionalKnown && found.dependencyType == dependencyTypeProd {
		found.dependencyType, found.declarationWithheld, found.typeWithheld = "", true, true
	}
}

// poetryGroups returns a lock-version 2.1 package's groups as `set(info["groups"])` in
// `Locker.locked_packages` reads them, and reports whether Poetry reads them: the key is required,
// a list's items must be strings, which `canonicalize_name` then reads, a table gives its keys and
// a string its characters, and a value Python cannot iterate fails.
func poetryGroups(value any) ([]string, bool) {
	switch typed := value.(type) {
	case []any:
		return stringList(typed)
	case []map[string]any:
		return nil, len(typed) == 0
	case map[string]any:
		return slices.Sorted(maps.Keys(typed)), true
	case string:
		seen := map[rune]struct{}{}
		var groups []string
		for _, character := range typed {
			if _, repeat := seen[character]; !repeat {
				seen[character] = struct{}{}
				groups = append(groups, string(character))
			}
		}
		return groups, true
	}
	return nil, false
}

// poetryMarkers reports whether Poetry reads a package's `markers` for its groups
// (`Locker.locked_packages`): a string, or a table whose value for each group is a string or a
// scalar Python reads as false, which Poetry takes as any marker. `parse_marker` is cached by its
// argument (`functools.cache`), so a list or table, empty or not, fails as unhashable. Poetry
// reads nothing when the package has no groups. Each marker string it reads is checked by
// poetryMarkerStrings.
func poetryMarkers(value any, groups []string) bool {
	if _, isString := value.(string); isString || value == nil || len(groups) == 0 {
		return true
	}
	markers, isTable := value.(map[string]any)
	if !isTable {
		return false
	}
	for _, group := range groups {
		marker, present := markers[group]
		switch marker.(type) {
		case string:
		case []any, []map[string]any, map[string]any:
			return false
		default:
			if present && pythonTrue(marker) {
				return false
			}
		}
	}
	return true
}

// poetryMarkerStrings reports whether `Locker.locked_packages` parses each marker string it
// reads with poetry-core's `parse_marker` (poetryMarker): a string `markers` once for each of the
// package's groups, and a table's value for each of them, so nothing when it has no groups, and
// whether that depends on what this table cannot see. Poetry reads the groups as a set and
// caches `parse_marker`, so each distinct string is read once. forms is poetryMarkerShared's, for
// the strings of the packages before this one.
func poetryMarkerStrings(value any, groups []string, forms map[string]uint8) (parsed, unchecked bool) {
	if len(groups) == 0 {
		return true, false
	}
	markers := []any{value}
	if table, isTable := value.(map[string]any); isTable {
		markers = markers[:0]
		seen := map[string]bool{}
		for _, group := range groups {
			if !seen[group] {
				seen[group] = true
				markers = append(markers, table[group])
			}
		}
	}
	read := map[string]bool{}
	for _, marker := range markers {
		if text, isString := marker.(string); isString && !read[text] {
			read[text] = true
			ok, flagged := poetryMarkerShared(text, forms)
			if !ok {
				return false, false
			}
			unchecked = unchecked || flagged
		}
	}
	return true, unchecked
}

// poetryHashes returns the `hash` of each file that has a string one, and reports whether every
// hash is a string. A hash that is present and empty is kept, so it is counted as a dropped value.
func poetryHashes(files []map[string]any) ([]string, bool) {
	var hashes []string
	allText := true
	for _, file := range files {
		value, present := file["hash"]
		if !present {
			continue
		}
		hash, ok := value.(string)
		if !ok {
			allText = false
			continue
		}
		hashes = append(hashes, hash)
	}
	return hashes, allText
}

// poetryOwnHashes returns the checked hashes of a package's own `files`, which Poetry keeps
// without checking and reads only to install that package, compared against the hashes of the
// archive it fetches. A hash that is not a string, or a value that is not a list of tables, gives
// no hash this table can report, so it is dropped and counted.
func poetryOwnHashes(value any) checkedList {
	files, ok := tomlscan.TableList(value)
	if !ok {
		return checkedList{dropped: true}
	}
	raw, allText := poetryHashes(files)
	checked := checkHashes(raw)
	if !allText {
		checked.dropped, checked.recorded = true, true
	}
	return checked
}

// poetrySharedFiles is the [metadata.files] of lock-version 1.0 and 1.1, keyed by package name,
// with each name's list read and checked at most once, however many package records have that
// name.
type poetrySharedFiles struct {
	files  map[string]any
	byName map[string]*poetryNameFiles
	// names counts the package records of each name, when the file has [metadata.files].
	names map[string]int
}

// poetryNameFiles is one name's shared file list: whether Poetry reads it, its files, the files
// grouped by their `file` name, and the checked hashes of all of them and of each file name.
type poetryNameFiles struct {
	ok bool
	// unnamed is set when an element has no `file`, which Poetry's filter for a `file` source
	// fails on (`item["file"] == filename` in `Locker._get_locked_package`).
	unnamed bool
	// hashed is set when an element has a `hash`.
	hashed bool
	all    []map[string]any
	// listed is whether the value is a list of tables, or an empty value Poetry iterates as one.
	listed bool
	whole  *checkedList
	// wholeOK is whether each hash of the list is a string.
	wholeOK bool
}

// hashes returns the checked hashes of a name's shared files, and reports whether Poetry reads
// them, the name has a list and each element is a table, and whether that is unchecked. An index
// package takes every file, whose hashes must be strings. A `file` source takes the files whose
// `file` is the name of its path after Poetry resolves it on the disk, so each element needs a
// `file`, and when any has a hash, which hashes Poetry takes is not known here: they are withheld
// and counted, and one that is not a string, which may be one Poetry takes, is unchecked. Such a
// source records a hash when any element has one, as the name Poetry resolves its path to, which
// a symbolic link can change, is not known here.
func (shared *poetrySharedFiles) hashes(name string, file bool) (checkedList, bool, bool) {
	files, seen := shared.byName[name]
	if !seen {
		files = &poetryNameFiles{}
		shared.byName[name] = files
		// Poetry indexes [metadata.files] by name, which fails when the name is missing. An
		// index package keeps the value without checking it, so one that is not a list of tables
		// has no hashes this table can report. A `file` source iterates it and reads each item's
		// `file`, which fails unless it is a list of tables or an empty string or table.
		if listed, present := shared.files[name]; present {
			files.ok = true
			if files.all, files.listed = tomlscan.TableList(listed); !files.listed &&
				!pythonTrue(listed) {
				switch listed.(type) {
				case string, map[string]any:
					files.listed = true
				}
			}
		}
		for _, each := range files.all {
			_, named := each["file"]
			_, hashed := each["hash"]
			files.unnamed = files.unnamed || !named
			files.hashed = files.hashed || hashed
		}
	}
	if !files.ok || (file && (files.unnamed || !files.listed)) {
		return checkedList{}, false, false
	}
	if !files.listed {
		return checkedList{dropped: true}, true, false
	}
	if files.whole == nil {
		raw, ok := poetryHashes(files.all)
		whole := checkHashes(raw)
		if !ok {
			whole.dropped, whole.recorded = true, true
		}
		files.whole, files.wholeOK = &whole, ok
	}
	if !file {
		return *files.whole, true, false
	}
	if !files.hashed {
		return checkedList{}, true, false
	}
	return checkedList{recorded: true, dropped: true}, true, !files.wholeOK
}

// poetryPackageSource is a package's [package.source] table, with reference the commit a git
// source checks out, and identity every field Poetry compares, each as written.
type poetryPackageSource struct {
	kind, url, reference, subdirectory, identity string
}

// poetryUnhashable reports whether Python fails to hash a TOML value: an array or a table.
func poetryUnhashable(value any) bool {
	switch value.(type) {
	case []any, []map[string]any, map[string]any:
		return true
	}
	return false
}

// poetryIdentityText writes a source field as written, so two fields that differ give two texts:
// a string as itself, after one more U+0001 when it starts with one, and another value as U+0001
// and its Go syntax, which tells a string in a list from a number.
func poetryIdentityText(value any) string {
	if text, isText := value.(string); isText {
		if strings.HasPrefix(text, "\x01") {
			return "\x01" + text
		}
		return text
	}
	if value == nil {
		return ""
	}
	return "\x01" + fmt.Sprintf("%#v", value)
}

// poetryIdentityFields writes the fields of a source identity, each after its length in bytes
// and a colon, so no character of a field, such as a `#` or a NUL in a subdirectory or a
// reference, moves the boundary between two fields and makes two sources one identity.
func poetryIdentityFields(fields ...string) string {
	var identity strings.Builder
	for _, field := range fields {
		identity.WriteString(strconv.Itoa(len(field)))
		identity.WriteByte(':')
		identity.WriteString(field)
	}
	return identity.String()
}

// poetrySource reads a package's [package.source] table, which Poetry reads with `.get`, so it must
// be a table, and reports whether its type and url are strings or absent and whether Poetry reads
// it (`Locker._get_locked_package` and poetry-core 2.5.0's `PackageSpecification`). A `file` or
// `directory` source's url is joined to the lock file's directory and resolved, which fails unless
// it is a string with no NUL byte, and a git source's url Python reads as true is parsed with `ParsedUrl.parse`, which
// fails unless it is a string. Poetry keeps every other field as written, so a reference or
// subdirectory of another type tells packages apart by its value as written.
func poetrySource(value any) (source poetryPackageSource, typed, ok bool) {
	if value == nil {
		return source, true, true
	}
	table, isTable := value.(map[string]any)
	if !isTable {
		return source, false, false
	}
	typed = true
	var requested string
	for key, field := range map[string]*string{"type": &source.kind, "url": &source.url,
		"resolved_reference": &source.reference, "reference": &requested,
		"subdirectory": &source.subdirectory} {
		text, isText := optionalString(table[key])
		if !isText {
			text = poetryIdentityText(table[key])
			if key == "type" || key == "url" {
				typed, text = false, ""
			}
		} else if key != "type" && key != "url" {
			text = poetryIdentityText(text)
		}
		*field = text
	}
	referenceKey := "reference"
	if _, resolved := table["resolved_reference"]; resolved {
		referenceKey = "resolved_reference"
	}
	source.identity = "\x01" + poetryIdentityFields(poetryIdentityText(table["type"]),
		poetryIdentityText(table["url"]), poetryIdentityText(table["subdirectory"]),
		poetryIdentityText(table[referenceKey]))
	_, urlIsText := table["url"].(string)
	switch source.kind {
	case "file", "directory":
		// `joinpath(url).resolve()` raises ValueError for a NUL byte in the url, as
		// `os.lstat` refuses it and `os.path.realpath` ignores only OSError.
		if !urlIsText || strings.ContainsRune(source.url, 0) {
			return source, typed, false
		}
	case "git":
		if !urlIsText && pythonTrue(table["url"]) {
			return source, typed, false
		}
	}
	// Poetry 1.0 writes the commit it resolved as `reference`, and later versions as
	// `resolved_reference`, keeping `reference` for the one requested. Poetry 2.5.3 checks out
	// `resolved_reference or reference` (`Executor._prepare_git_archive`), so a
	// `resolved_reference` Python reads as false, such as "", false or 0, leaves `reference` as
	// the commit.
	if !pythonTrue(table["resolved_reference"]) {
		source.reference = requested
	}
	return source, typed, true
}

// poetryLocation reads a package's source as a kind and a host, with the source as written as its
// identity: for git with the URL as poetryGitURL writes it and the commit it checks out, and with the
// subdirectory Poetry builds the package from, which is never reported. A package with no source comes from PyPI or the source
// Poetry treats as primary, which the file does not name.
func poetryLocation(source poetryPackageSource) (resolution, bool, string) {
	identity := poetryIdentityFields(source.kind, source.url, source.subdirectory)
	switch source.kind {
	case "":
		// `Chooser._get_repository` fetches a package whose source type is empty from PyPI or
		// the first source, and `PackageSpecification` compares no other field of its source.
		return resolution{Kind: kindRemote}, true, ""
	case "git":
		location, ok := remoteLocation(source.url, nil)
		location.Kind = kindGit
		return location, ok && valuecheck.CredentialFree(source.reference),
			poetryIdentityFields(source.kind, poetryGitURL(source.url), source.subdirectory,
				source.reference)
	case "legacy", "url":
		// Poetry downloads a `url` source with requests (`Executor._download_link`), which
		// fetches only http and https, and records a `legacy` source's index URL, so a URL
		// outside the allowlist or of another scheme, such as `git+https:` or `ssh:`, has
		// neither kind nor host, as the kind remoteLocation reads from it may be git. The
		// caller counts it as unchecked, as it does a git URL outside the allowlist, and a query,
		// a password, a user other than git or a credential in it is counted as dropped too. A
		// missing or empty url gives no location: Poetry installs a `legacy` package from the
		// source its reference names, which the file does not locate, so it is withheld and
		// counted.
		if source.url == "" {
			return resolution{}, false, poetryLegacyIdentity(source.kind, identity)
		}
		if scheme, _, plain := plainURL(source.url, false); !plain ||
			(scheme != "http" && scheme != "https") {
			_, clean := remoteLocation(source.url, nil)
			return resolution{}, clean, poetryLegacyIdentity(source.kind, identity)
		}
		location, ok := remoteLocation(source.url, nil)
		return location, ok, poetryLegacyIdentity(source.kind, identity)
	case "file", "directory":
		location, ok := localLocation(source.url)
		return location, ok, identity
	}
	// Poetry installs a source of any other type from the source its `reference` names
	// (`Chooser._get_repository`), never from its url, so it has neither kind nor host.
	return resolution{}, false, identity
}

// poetryLegacyIdentity returns the identity of a `legacy` or `url` source: none for `legacy`,
// whose index URL is the row's index, and the source as written for `url`.
func poetryLegacyIdentity(kind, identity string) string {
	if kind == "legacy" {
		return ""
	}
	return identity
}
