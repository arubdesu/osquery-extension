package python_project_packages

import (
	"bytes"
	"path/filepath"
	"slices"
	"strings"
)

// poetry.lock is TOML that Poetry writes and reads with its `Locker` (src/poetry/packages/
// locker.py at 2.5.3). Poetry reads a `lock-version` from 1 to below 3 and refuses a file with
// none. This table reads the versions a Poetry release writes, `Locker._VERSION` at each release
// tag: 1.0 from Poetry 1.0.10, 1.1 from 1.1 to 1.2, 2.0 from 1.3 to 1.8, and 2.1 from 2.0.

// poetryVersions are the lock-version values a Poetry release writes.
var poetryVersions = map[string]struct{}{"1.0": {}, "1.1": {}, "2.0": {}, "2.1": {}}

// poetryGroupsVersion is the first lock-version that writes each package's `groups`, which Poetry
// then requires (`Locker.locked_packages`).
const poetryGroupsVersion = "2.1"

// poetryMainGroup is the group Poetry installs by default. Poetry defines every other group as one
// only development needs, and the `category` Poetry 1.4 and earlier wrote names it too.
const poetryMainGroup = "main"

// poetryNoFiles are the source types whose packages Poetry gives no files when the package has no
// `files` list of its own (`Locker._get_locked_package`).
var poetryNoFiles = map[string]struct{}{"git": {}, "directory": {}, "url": {}}

// parsePoetry parses a poetry.lock. A file that is not TOML, or that Poetry fails to read, is
// malformed, and one whose lock-version is missing or not one a Poetry release writes is
// unsupported.
func parsePoetry(data []byte) parseResult {
	// Poetry decodes the file as UTF-8 with no byte order mark (`tomllib.load`), so a leading
	// mark is a character its TOML parser refuses.
	if bytes.HasPrefix(data, utf8BOM) {
		return parseResult{Malformed: true}
	}
	document, refused, ok := decodeTOML(data)
	if !ok {
		return refused
	}
	malformed := parseResult{Malformed: true}
	metadata, ok := document["metadata"].(map[string]any)
	if !ok {
		return malformed
	}
	versionValue, present := metadata["lock-version"]
	if !present {
		return parseResult{Unsupported: true}
	}
	version, ok := versionValue.(string)
	if !ok {
		return malformed
	}
	if _, known := poetryVersions[version]; !known {
		return parseResult{Unsupported: true}
	}
	// lock-version 1.0 and 1.1 keep each package's files under [metadata.files], keyed by name.
	// Poetry indexes it by name only for a package that needs it, so one that is not a table
	// fails only such a package (poetrySharedFiles.hashes).
	sharedFiles, _ := metadata["files"].(map[string]any)
	tables, ok := tableList(document["package"])
	if !ok || document["package"] == nil {
		return malformed
	}
	// `Installer._do_install` reads each name in a top-level `extras` with `canonicalize_name`, so
	// it is a table, a list of strings or a string.
	switch extras := document["extras"].(type) {
	case nil, map[string]any, string:
	case []any:
		for _, extra := range extras {
			if _, isString := extra.(string); !isString {
				return malformed
			}
		}
	default:
		return malformed
	}
	gathered := newCollector(version)
	var budget recordBudget
	cache := poetrySharedFiles{files: sharedFiles, byName: map[string]*poetryNameFiles{}}
	unchecked := 0
	forms := map[string]uint8{}
	emptiness := int64(poetryEmptinessBudget)
	for _, table := range tables {
		if !budget.record() {
			break
		}
		found, ok := readPoetryPackage(table, version, &cache, &emptiness, forms)
		if !ok {
			return malformed
		}
		if version == poetryGroupsVersion {
			groups, _ := stringList(table["groups"])
			parsed, flagged := poetryMarkerStrings(table["markers"], groups, forms)
			if !parsed {
				return malformed
			}
			found.unchecked = found.unchecked || flagged
		}
		if found.unchecked {
			unchecked++
		}
		gathered.add(found)
	}
	budget.mark(&gathered.result)
	result := gathered.finish()
	result.Unchecked = unchecked
	return result
}

// readPoetryPackage reads one `[[package]]` table and reports whether Poetry reads it: a string
// name, version and python-versions, a boolean optional, groups in lock-version 2.1, and its file
// hashes from its own `files` or, failing that, from [metadata.files].
func readPoetryPackage(table map[string]any, version string,
	cache *poetrySharedFiles, emptiness *int64, forms map[string]uint8) (candidate, bool) {
	var found candidate
	var ok bool
	if found.name, ok = table["name"].(string); !ok {
		return found, false
	}
	if found.version, ok = table["version"].(string); !ok {
		return found, false
	}
	// Poetry parses the version (`Package._set_version`) and `python-versions`
	// (`Package.python_versions`, which also refuses an empty constraint) of every package.
	versionOK, versionUnchecked := poetryPackageVersion(found.version)
	pythonVersions, ok := table["python-versions"].(string)
	if !ok || !versionOK {
		return found, false
	}
	pythonOK, pythonUnchecked := poetryPythonConstraint(pythonVersions, emptiness, true)
	if !pythonOK {
		return found, false
	}
	found.unchecked = versionUnchecked || pythonUnchecked
	// `Installer._do_install` calls `locked_repository` for every lock-version, which calls
	// `.items()` on a package's `dependencies` and on an `extras` Python reads as true.
	if _, isTable := table["dependencies"].(map[string]any); !isTable && table["dependencies"] != nil {
		return found, false
	}
	if _, isTable := table["extras"].(map[string]any); !isTable && pythonTrue(table["extras"]) {
		return found, false
	}
	dependenciesOK, dependenciesUnchecked := poetryDependencies(table, forms, emptiness)
	if !dependenciesOK {
		return found, false
	}
	found.unchecked = found.unchecked || dependenciesUnchecked
	optional, ok := table["optional"].(bool)
	if !ok {
		return found, false
	}
	source, ok := poetrySource(table["source"])
	if !ok {
		return found, false
	}
	found.location, found.locationOK, found.identity = poetryLocation(source)
	// `PackageSpecification` parses a git source's URL with `ParsedUrl.parse` and keeps the URL
	// `ParsedUrl.url` writes, and Poetry fetches an index or an archive at its URL, so a URL
	// outside the allowlist, whose host may differ or which Poetry may refuse, has its host
	// withheld and is counted as unchecked.
	if source.url != "" && source.kind != "file" && source.kind != "directory" {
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
	files, ok := tableList(table["files"])
	if !ok {
		return found, false
	}
	if table["files"] != nil {
		var hashes []string
		if hashes, ok = poetryHashes(files); !ok {
			return found, false
		}
		found.hashes = checkHashes(hashes)
	} else if _, none := poetryNoFiles[source.kind]; !none {
		var sharedUnchecked bool
		if found.hashes, ok, sharedUnchecked = cache.hashes(found.name, source.kind == "file",
			source.url); !ok {
			return found, false
		}
		found.unchecked = found.unchecked || sharedUnchecked
	}
	var groups []string
	if version == poetryGroupsVersion {
		if groups, ok = stringList(table["groups"]); !ok || table["groups"] == nil ||
			!poetryMarkers(table["markers"], groups) {
			return found, false
		}
	} else if category, present := table["category"]; present {
		text, ok := category.(string)
		if !ok {
			return found, false
		}
		groups = []string{text}
	}
	found.groups = checkGroups(groups)
	// Poetry 2.1 reads groups with `canonicalize_name`, so `Main` is the main group. Python lowers
	// the dotted capital I to two characters, where Go gives one.
	main := slices.Contains(groups, poetryMainGroup)
	if version == poetryGroupsVersion {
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
	return found, true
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

// poetryHashes returns the `hash` of each file that has one, and reports whether each is a
// string. A hash that is present and empty is kept, so it is counted as a dropped value.
func poetryHashes(files []map[string]any) ([]string, bool) {
	var hashes []string
	for _, file := range files {
		value, present := file["hash"]
		if !present {
			continue
		}
		hash, ok := value.(string)
		if !ok {
			return nil, false
		}
		hashes = append(hashes, hash)
	}
	return hashes, true
}

// poetrySharedFiles is the [metadata.files] of lock-version 1.0 and 1.1, keyed by package name,
// with each name's list read and checked at most once, however many package records have that
// name.
type poetrySharedFiles struct {
	files  map[string]any
	byName map[string]*poetryNameFiles
}

// poetryNameFiles is one name's shared file list: whether Poetry reads it, its files, the files
// grouped by their `file` name, and the checked hashes of all of them and of each file name.
type poetryNameFiles struct {
	ok bool
	// unnamed is set when an element has no `file`, which Poetry's filter for a `file` source
	// fails on (`item["file"] == filename` in `Locker._get_locked_package`).
	unnamed bool
	// hashed is set when an element has a `hash`, and hashedNames lists the `file` of each
	// element with a `hash`.
	hashed      bool
	hashedNames map[string]struct{}
	all         []map[string]any
	whole       *checkedList
	// wholeOK is whether each hash of the list is a string.
	wholeOK bool
}

// hashes returns the checked hashes of a name's shared files, and reports whether Poetry reads
// them, the name has a list and each element is a table, and whether that is unchecked. An index
// package takes every file, whose hashes must be strings. A `file` source takes the files whose
// `file` is the name of its path after Poetry resolves it on the disk, so each element needs a
// `file`, and when any has a hash, which hashes Poetry takes is not known here: they are withheld
// and counted, and one that is not a string, which may be one Poetry takes, is unchecked. Such a
// source records a hash when an element whose `file` is the name of its path as written has one.
func (shared *poetrySharedFiles) hashes(name string, file bool, path string) (checkedList, bool,
	bool) {
	files, seen := shared.byName[name]
	if !seen {
		files = &poetryNameFiles{}
		shared.byName[name] = files
		if listed, present := shared.files[name]; present {
			files.all, files.ok = tableList(listed)
		}
		for _, each := range files.all {
			_, named := each["file"]
			_, hashed := each["hash"]
			files.unnamed = files.unnamed || !named
			files.hashed = files.hashed || hashed
			if fileName, isText := each["file"].(string); isText && hashed {
				if files.hashedNames == nil {
					files.hashedNames = map[string]struct{}{}
				}
				files.hashedNames[fileName] = struct{}{}
			}
		}
	}
	if !files.ok || (file && files.unnamed) {
		return checkedList{}, false, false
	}
	if files.whole == nil {
		raw, ok := poetryHashes(files.all)
		whole := checkHashes(raw)
		files.whole, files.wholeOK = &whole, ok
	}
	if !file {
		return *files.whole, files.wholeOK, false
	}
	if !files.hashed {
		return checkedList{}, true, false
	}
	// Poetry takes the name of the resolved path. Its `.` and `..` parts are resolved here as
	// written, without the symbolic links Poetry follows on the disk, and a path that leaves
	// `.` or `..` names a directory this table does not know, so no element is taken as its
	// own. filepath splits on `\` only on Windows, as Python's Path does, and gives the
	// separator alone for a root.
	cleaned := filepath.Clean(path)
	fileName := filepath.Base(cleaned)
	_, recorded := files.hashedNames[fileName]
	recorded = recorded && fileName != "." && fileName != ".." &&
		fileName != string(filepath.Separator)
	return checkedList{recorded: recorded, dropped: true}, true, !files.wholeOK
}

// poetryPackageSource is a package's [package.source] table, with reference the commit a git
// source resolved.
type poetryPackageSource struct {
	kind, url, reference, subdirectory string
}

// poetrySource reads a package's [package.source] table: its type, url, resolved reference and
// subdirectory, each a string when present, and a url for a `file` or `directory` source, which
// Poetry joins to the lock file's directory (`Locker._get_locked_package`) and fails without.
func poetrySource(value any) (poetryPackageSource, bool) {
	var source poetryPackageSource
	if value == nil {
		return source, true
	}
	table, isTable := value.(map[string]any)
	if !isTable {
		return source, false
	}
	var requested string
	for key, field := range map[string]*string{"type": &source.kind, "url": &source.url,
		"resolved_reference": &source.reference, "reference": &requested,
		"subdirectory": &source.subdirectory} {
		text, ok := optionalString(table[key])
		if !ok {
			return source, false
		}
		*field = text
	}
	// Poetry 1.0 writes the commit it resolved as `reference`, and later versions as
	// `resolved_reference`, keeping `reference` for the one requested.
	if _, resolved := table["resolved_reference"]; !resolved {
		source.reference = requested
	}
	_, hasURL := table["url"]
	return source, hasURL || (source.kind != "file" && source.kind != "directory")
}

// poetryLocation reads a package's source as a kind and a host, with the source as written as its
// identity: for git with the commit it resolved, and with the subdirectory Poetry builds the
// package from, which is never reported. A package with no source comes from PyPI or the source
// Poetry treats as primary, which the file does not name.
func poetryLocation(source poetryPackageSource) (resolution, bool, string) {
	identity := source.url
	if source.subdirectory != "" {
		identity += "\x00" + source.subdirectory
	}
	switch source.kind {
	case "":
		if source.url == "" {
			return resolution{Kind: kindRemote}, true, ""
		}
	case "git":
		location, ok := remoteLocation(source.url, nil)
		location.Kind = kindGit
		return location, ok && credentialFree(source.reference),
			identity + "#" + source.reference
	case "legacy":
		location, ok := remoteLocation(source.url, nil)
		return location, ok, ""
	case "file", "directory":
		location, ok := localLocation(source.url)
		return location, ok, identity
	}
	location, ok := remoteLocation(source.url, nil)
	return location, ok, identity
}
