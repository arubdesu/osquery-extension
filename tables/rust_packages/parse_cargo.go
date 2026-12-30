package rust_packages

import (
	"math"
	"slices"
	"strconv"
	"strings"
)

// Cargo.lock is read as Cargo 0.101.0 (Rust 1.100) reads it: `TomlLockfile` in
// crates/cargo-util-schemas/src/lockfile.rs for the structure, `into_resolve` in
// src/resolver/encode.rs for what Cargo makes of it, and `SourceId::from_url` in
// src/workspace/source_id.rs for sources. A file Cargo refuses there is malformed. Cargo ignores
// keys it does not know, so this table does too.
//
// Format versions. A file with `version = 3` or `version = 4` is read as that version. A file
// with no version is format 1 or 2, which Cargo tells apart by what the file contains: a package
// with a `checksum`, a dependency edge with no version, or one with no source that names a
// package from a registry or git, makes it format 2. Cargo 0.101.0 refuses every other version,
// except 5, which only a nightly Cargo run with `-Znext-lockfile-bump` reads, so any other
// version is reported as unsupported rather than malformed.
//
// Packages with no source. Cargo writes no source for a package on this disk: a workspace member
// or a path dependency. Which of those a package is, and whether the workspace still has it, is
// in Cargo.toml, which this table does not read. Cargo skips a package with no source that the
// workspace no longer has, and that can change whether a file with no version is format 1 or 2,
// so the version and the checksums such a file records are reported only when every reading of
// its packages with no source agrees.

// cargoLockFile is the file read at each project root.
const cargoLockFile = "Cargo.lock"

// cargoRecord is one package record of a Cargo.lock as Cargo deserializes it
// (`TomlLockfileDependency`), with its source read.
type cargoRecord struct {
	name, version string
	// hasSource is false for a package on this disk, which Cargo writes with no source.
	hasSource   bool
	sourceText  string
	source      source
	hasChecksum bool
	checksum    string
	// dependencies are the record's edges, and replace the package a `[replace]` table puts in its
	// place, when it has one.
	dependencies []packageID
	hasReplace   bool
	replace      packageID
}

// packageID is a dependency edge, a `[replace]` target or a `[metadata]` checksum key as Cargo
// reads it (`TomlLockfilePackageId::from_str`): a name, then an optional version and an optional
// source in parentheses, separated by single spaces.
type packageID struct {
	name, version string
	hasVersion    bool
	hasSource     bool
	source        source
}

// readPackageID reads a package ID, and reports false when Cargo refuses it: a third part that is
// not in parentheses or a source Cargo refuses.
func readPackageID(text string) (packageID, bool) {
	parts := strings.SplitN(text, " ", 3)
	id := packageID{name: parts[0]}
	if len(parts) > 1 {
		id.version, id.hasVersion = parts[1], true
	}
	if len(parts) > 2 {
		inner, opened := strings.CutPrefix(parts[2], "(")
		inner, closed := strings.CutSuffix(inner, ")")
		if !opened || !closed {
			return packageID{}, false
		}
		id.hasSource, id.source = true, readSource(inner)
		if id.source.Refused {
			return packageID{}, false
		}
	}
	return id, true
}

// readRecord reads one package record, and reports false when Cargo refuses it: a missing or
// non-string name or version, a source, checksum or replace that is not a string, dependencies
// that are not an array of strings, an ID Cargo refuses, or a source Cargo refuses.
func readRecord(table map[string]any) (cargoRecord, bool) {
	var record cargoRecord
	name, nameOK := table["name"].(string)
	version, versionOK := table["version"].(string)
	sourceText, sourceOK := optionalString(table["source"])
	checksum, checksumOK := optionalString(table["checksum"])
	replace, replaceOK := optionalString(table["replace"])
	edges, edgesOK := stringList(table["dependencies"])
	if !nameOK || !versionOK || !sourceOK || !checksumOK || !replaceOK || !edgesOK {
		return record, false
	}
	record.name, record.version = name, version
	if _, present := table["source"]; present {
		record.hasSource, record.sourceText, record.source = true, sourceText, readSource(sourceText)
		if record.source.Refused {
			return record, false
		}
	}
	_, record.hasChecksum = table["checksum"]
	record.checksum = checksum
	for _, edge := range edges {
		id, ok := readPackageID(edge)
		if !ok {
			return record, false
		}
		record.dependencies = append(record.dependencies, id)
	}
	if _, present := table["replace"]; present {
		id, ok := readPackageID(replace)
		if !ok {
			return record, false
		}
		record.hasReplace, record.replace = true, id
	}
	return record, true
}

// nameVersion is a package name and version as a map key, and nameVersionSource one with a source
// key or kind, with their parts kept apart, since a TOML string may hold any character, NUL
// included, so no separator keeps two of them from being one key.
type nameVersion struct{ name, version string }

type nameVersionSource struct{ name, version, source string }

// cargoGraph counts a file's packages the way `lookup_id` in `into_resolve` finds them, so a
// lookup can be decided for every reading of the packages with no source. Cargo keeps one package
// for each PackageId, a name, a version and a SourceId, and SourceId compares a source's kind,
// git reference and canonical URL and not a git commit (`SourceId::cmp`), so records whose sources
// have the same source.Key are one package. A source outside the allowlist has no key, and may be
// the same package as any other with its name and version, or a package of its own.
type cargoGraph struct {
	// byName counts, for each name, the packages Cargo always keeps (with a source) and all of
	// them.
	byName map[string][2]int
	// byVersion counts, for each name and version, the packages with a source that is not a path,
	// those with a `path+` source, and those with no source.
	byVersion map[nameVersion]*versionCounts
}

// versionCounts counts the records of one name and version: those with a source that is not a
// path, those with a `path+` source, each as the distinct keys and the records with no key, and
// those with no source, and whether one with no source has a checksum.
type versionCounts struct {
	remote, path   keyCounts
	absent         int
	absentChecksum bool
}

// keyCounts counts records by their sources' distinct keys, and the ones with no key, each by
// source kind, the text before the first `+`. SourceId compares the kind before the URL
// (`SourceId::cmp`), so a record with no key may be the same package only as another of its kind.
type keyCounts struct {
	keys map[string]bool
	// keyedKinds counts the distinct keys of each kind, and unkeyed the records with no key.
	keyedKinds, unkeyed map[string]int
	unkeyedTotal        int
}

func (counts *keyCounts) add(kind, key string) {
	if key == "" {
		if counts.unkeyed == nil {
			counts.unkeyed = map[string]int{}
		}
		counts.unkeyed[kind]++
		counts.unkeyedTotal++
		return
	}
	if counts.keys == nil {
		counts.keys, counts.keyedKinds = map[string]bool{}, map[string]int{}
	}
	if !counts.keys[key] {
		counts.keys[key] = true
		counts.keyedKinds[kind]++
	}
}

// distinct returns the fewest and most distinct packages the records are, since a record with no
// key may be the same package as another of its kind or one of its own.
func (counts keyCounts) distinct() (fewest, most int) {
	fewest, most = len(counts.keys), len(counts.keys)+counts.unkeyedTotal
	for kind := range counts.unkeyed {
		if counts.keyedKinds[kind] == 0 {
			fewest++
		}
	}
	return fewest, most
}

func newCargoGraph(records []cargoRecord) cargoGraph {
	graph := cargoGraph{byName: make(map[string][2]int), byVersion: make(map[nameVersion]*versionCounts)}
	for _, record := range records {
		counts := graph.byName[record.name]
		if record.hasSource {
			counts[0]++
		}
		counts[1]++
		graph.byName[record.name] = counts
		key := nameVersion{record.name, record.version}
		versions := graph.byVersion[key]
		if versions == nil {
			versions = &versionCounts{}
			graph.byVersion[key] = versions
		}
		switch {
		case !record.hasSource:
			versions.absent++
			versions.absentChecksum = versions.absentChecksum || record.hasChecksum
		case record.source.Path:
			versions.path.add(sourceGroup(record).source, record.source.Key)
		default:
			versions.remote.add(sourceGroup(record).source, record.source.Key)
		}
	}
	return graph
}

// marksFormat2 reports whether looking up an ID makes Cargo read a file with no version as format
// 2, in every reading of the packages with no source (certain) and in some (possible). Cargo
// raises the format when an ID with no version names a package it keeps, and when an ID with a
// version and no source names exactly one package it keeps, from a registry or git. fromKept is
// whether Cargo always reads the ID: a record with a source, or a `[metadata]` key, as opposed to
// a record with no source, which Cargo skips when the workspace no longer has it.
func (graph cargoGraph) marksFormat2(id packageID, fromKept bool) (certain, possible bool) {
	if !id.hasVersion {
		counts := graph.byName[id.name]
		return fromKept && counts[0] > 0, counts[1] > 0
	}
	if id.hasSource {
		return false, false
	}
	counts := graph.byVersion[nameVersion{id.name, id.version}]
	if counts == nil {
		return false, false
	}
	fewest, most := counts.remote.distinct()
	paths := len(counts.path.keys) + counts.path.unkeyedTotal
	return fromKept && fewest == 1 && most == 1 && paths == 0 && counts.absent == 0,
		fewest <= 1 && most >= 1 && paths == 0
}

// parseCargo parses a Cargo.lock.
func parseCargo(data []byte) parseResult {
	document, refused, ok := decodeTOML(data)
	if !ok {
		return refused
	}
	declared := ""
	if value, present := document["version"]; present {
		number, isInteger := value.(int64)
		switch {
		case !isInteger || number < 0 || number > math.MaxUint32:
			return parseResult{Malformed: true}
		case number != 3 && number != 4:
			return parseResult{Unsupported: true}
		}
		declared = strconv.FormatInt(number, 10)
	}

	// A record written as an array, which isArray says is undecided, is not read, and is counted in
	// unreadRecords, unless shortRecord says Cargo refuses it.
	var tables []map[string]any
	unreadRecords := 0
	if root, present := document["root"]; present {
		table, isTable := root.(map[string]any)
		switch {
		case isTable:
			tables = append(tables, table)
		case isArray(root) && !shortRecord(root):
			unreadRecords++
		default:
			return parseResult{Malformed: true}
		}
	}
	packageTables, arrays, isList := recordList(document["package"])
	if !isList {
		return parseResult{Malformed: true}
	}
	unreadRecords += arrays
	tables = append(tables, packageTables...)
	var result parseResult
	if len(tables) > maxRecordsPerFile {
		tables = tables[:maxRecordsPerFile]
		result.Truncated, result.RecordCapReached = true, true
	}
	// A record that is not read may be any package, as one past the record cap may, so the file's
	// format, checksums and replacements are decided as for a file past the cap.
	result.Unchecked += unreadRecords
	result.recordsUnread = unreadRecords > 0
	unread := result.recordsMissing()

	records := make([]cargoRecord, 0, len(tables))
	// recordIdentity is a record's package ID as Cargo compares it for duplicates, with its parts
	// kept apart, since a TOML string may hold any character, NUL included. byURL marks the form
	// urlIdentity gives, so a source as written and a parsed URL never compare equal.
	type recordIdentity struct {
		name, version, source string
		hasSource, byURL      bool
	}
	seen := make(map[recordIdentity]struct{}, len(tables))
	// sameKind counts, for each name, version and source kind, the records with a source, and
	// undecided marks the ones with a record whose source is outside the allowlist. urlIdentity
	// decides only whether rust-url parses two sources to one URL, not whether SourceId::cmp, after
	// CanonicalUrl::new, compares them equal, so such a record may be one package ID with another.
	sameKind, undecided := map[nameVersionSource]int{}, map[nameVersionSource]bool{}
	for _, table := range tables {
		record, readable := readRecord(table)
		if !readable {
			return parseResult{Malformed: true}
		}
		// Cargo refuses two records with the same name, version and source, compared as written
		// for a source in the allowlist, which is the only kind whose comparison is decided here.
		identity := recordIdentity{name: record.name, version: record.version, source: record.sourceText,
			hasSource: record.hasSource}
		if _, repeat := seen[identity]; repeat {
			return parseResult{Malformed: true}
		}
		seen[identity] = struct{}{}
		// rust-url reads some sources written differently as one URL, which Cargo compares, so a
		// second record with one is the same package ID too.
		parsed, decided := urlIdentity(record.sourceText)
		if record.hasSource && decided {
			identity = recordIdentity{name: record.name, version: record.version, source: parsed,
				hasSource: true, byURL: true}
			if _, repeat := seen[identity]; repeat {
				return parseResult{Malformed: true}
			}
			seen[identity] = struct{}{}
		}
		if record.hasSource {
			group := sourceGroup(record)
			sameKind[group]++
			undecided[group] = undecided[group] || record.source.Key == ""
		}
		// Cargo reads the version of every package it keeps, and asserts that a replaced package
		// has no dependencies.
		if record.hasSource && (!semverVersion(record.version) ||
			(record.hasReplace && table["dependencies"] != nil)) {
			return parseResult{Malformed: true}
		}
		if record.hasReplace && table["dependencies"] != nil {
			result.Unchecked++
		}
		// rust-url may refuse an edge's source outside the allowlist, and Cargo with it.
		for _, id := range append(slices.Clone(record.dependencies), record.replace) {
			if id.hasSource && id.source.Unchecked {
				result.Unchecked++
			}
		}
		records = append(records, record)
	}
	if !readPatches(document, &result) {
		return parseResult{Malformed: true}
	}
	keys, metadataOK := readMetadataKeys(document["metadata"])
	if !metadataOK {
		return parseResult{Malformed: true}
	}

	graph := newCargoGraph(records)
	certain, possible := declared != "", declared != ""
	mark := func(id packageID, fromKept bool) {
		isCertain, isPossible := graph.marksFormat2(id, fromKept)
		certain, possible = certain || isCertain, possible || isPossible
	}
	for _, record := range records {
		if record.hasChecksum {
			certain, possible = certain || record.hasSource, true
		}
		for _, edge := range record.dependencies {
			mark(edge, record.hasSource)
		}
		if record.hasReplace {
			mark(record.replace, record.hasSource)
		}
	}
	for _, key := range keys {
		mark(key.id, true)
		if key.id.hasSource && key.id.source.Unchecked {
			result.Unchecked++
		}
	}
	lockfileVersion := declared
	if declared == "" && !unread {
		lockfileVersion = undeclaredVersion(data, graph, certain, possible)
	}

	checksums := assignChecksums(records, keys, certain, possible, unread, &result)
	// Records Cargo reads as one PackageId are one package, which Cargo builds once, and listed
	// once. Which record's checksum Cargo keeps for it depends on the order and form of the
	// records, so none is reported.
	// A replacement or a withheld source on any record of one identity applies to all of them,
	// whatever their order, as Cargo keys a replacement by the PackageId.
	edges := newEdgeIndex(records)
	// A record with no source, or one outside the allowlist, has the zero identity, which no
	// record with a key has.
	recordIdentities := make([]nameVersionSource, len(records))
	replacedIdentities, uncleanIdentities := map[nameVersionSource]bool{}, map[nameVersionSource]bool{}
	for index, record := range records {
		if !record.hasSource || record.source.Key == "" {
			continue
		}
		identity := nameVersionSource{record.name, record.version, record.source.Key}
		recordIdentities[index] = identity
		replacedIdentities[identity] = replacedIdentities[identity] || replaced(record, edges, unread)
		uncleanIdentities[identity] = uncleanIdentities[identity] || !record.source.Clean
	}
	identities := map[nameVersionSource]int{}
	merged, checksumDroppedAt := map[int]bool{}, map[int]bool{}
	for index, record := range records {
		identity := recordIdentities[index]
		if replaced(record, edges, unread) || replacedIdentities[identity] || !validName(record.name) {
			result.Dropped++
			continue
		}
		// A package with no source and a version Cargo refuses is skipped when the workspace no
		// longer has it, and refuses the file otherwise, so it is not listed either way.
		if !validVersion(record.version) {
			result.Dropped++
			continue
		}
		if identity != (nameVersionSource{}) {
			if at, seen := identities[identity]; seen {
				merged[at] = true
				if result.Entries[at].Host != record.source.Host {
					result.Entries[at].Host = ""
				}
				if dirs, _ := sourceDirs(result.Entries[at].buildSource); len(dirs) == 0 {
					result.Entries[at].buildSource = record.sourceText
				}
				continue
			}
		}
		// Past the cap no package is added, but a later record of a listed one is still merged
		// with it above.
		if len(result.Entries) >= maxEntriesPerFile {
			result.Truncated = true
			continue
		}
		if identity != (nameVersionSource{}) {
			identities[identity] = len(result.Entries)
		}
		entry := lockEntry{Name: strings.Clone(record.name), Version: strings.Clone(record.version),
			LockfileVersion: lockfileVersion, Kind: kindLocal, record: index,
			buildSource: record.sourceText}
		sourceDropped, sameUndecided := false, false
		if record.hasSource {
			entry.Kind, entry.Host = record.source.Kind, strings.Clone(record.source.Host)
			entry.sourceOrder = strings.Clone(record.sourceText)
			if record.source.Key != "" {
				entry.sourceOrder = strings.Clone(record.source.Key)
			}
			sourceDropped = !record.source.Clean || uncleanIdentities[identity]
			// A record beside one of its name, version and kind whose source is not decided may be
			// the same package ID, which Cargo then refuses or reads as one package with the
			// checksum of whichever record comes last, so neither its source nor its checksum is
			// checked.
			group := sourceGroup(record)
			sameUndecided = sameKind[group] > 1 && undecided[group]
			if record.source.Unchecked || sameUndecided {
				entry.Host = ""
				result.Unchecked++
			}
			// sourceKey reads `http://github.com:443` and `https://github.com` as one source, so
			// a record that was not read may merge with this one and clear its host, as the merge
			// above does when the hosts differ.
			if unread && !strings.HasPrefix(record.sourceText, sourceSparse+"+") &&
				(entry.Host == "github.com" || entry.Host == "github.com:443") {
				entry.Host = ""
			}
		}
		entry.sourceUndecided = sameUndecided || unread
		checksum := checksums[index]
		if sameUndecided {
			checksum = checksumFor{unknown: true}
		}
		// Cargo skips a record with no source, its checksum included, when the workspace has no
		// path package of its name (into_resolve's get_source_id), which the lock file does not
		// say, so a checksum on one is not established. Cargo writes none for a path package.
		if !record.hasSource && checksum.recorded && !checksum.unknown {
			checksum = checksumFor{unknown: true}
			result.Unchecked++
		}
		entry.ChecksumRecorded, entry.ChecksumUnknown = checksum.recorded, checksum.unknown
		checksumDropped := false
		if checksum.recorded {
			if validChecksum(checksum.value) {
				entry.Checksum = strings.Clone(checksum.value)
			} else {
				checksumDropped = true
				checksumDroppedAt[len(result.Entries)] = true
			}
		}
		for _, dropped := range []bool{sourceDropped, checksumDropped} {
			if dropped {
				result.DroppedValues++
			}
		}
		result.Entries = append(result.Entries, entry)
	}
	// A merged package's checksum is withheld as unknown, whichever record came first, so a
	// checksum the first record failed its check with is not also counted as dropped.
	for at := range merged {
		entry := &result.Entries[at]
		entry.ChecksumRecorded, entry.Checksum, entry.ChecksumUnknown = false, "", true
		entry.sourceUndecided = true
		result.Unchecked++
		if checksumDroppedAt[at] {
			result.DroppedValues--
		}
	}
	result.records = records
	return finish(result)
}

// sourceGroup returns a record's name, version and source kind, the text before the first `+`,
// which Cargo compares with the URL (`PartialEq for TomlLockfileSourceId`), so only records of one
// group can be one package ID.
func sourceGroup(record cargoRecord) nameVersionSource {
	kind, _, _ := strings.Cut(record.sourceText, "+")
	return nameVersionSource{record.name, record.version, kind}
}

// replaced reports whether Cargo builds another package in a record's place: the record has a
// `replace` and the file may have the package it names. Cargo applies a replacement only when
// `lookup_id` finds its target, so a record whose target is certainly absent is built itself.
// When capped is set the records past the cap were not read and any of them may be the target,
// so every record with a `replace` may be replaced.
func replaced(record cargoRecord, edges edgeIndex, capped bool) bool {
	return record.hasReplace && (capped || !edges.absent(record.replace))
}

// undeclaredVersion returns the format a file with no version is read as: "2" when every reading
// of its packages with no source makes it format 2, "1" when none does, and "" when they differ.
// Cargo also reads a format 1 file as format 2 when it ends with exactly one newline and it keeps
// exactly one package, as a file Cargo writes for a project with no dependencies has nothing else
// that says which format it is. Cargo applies that rule after it has read the `[metadata]`
// checksums, so it does not discard them.
//
// When only some readings make the file format 2 (possible), the others are the readings in which
// Cargo skips every package with no source and a checksum, since a checksum on a package Cargo
// keeps makes the file format 2. When every one of those readings keeps exactly one package and
// the file ends with exactly one newline, the newline rule makes them format 2 too, so the file is
// format 2 in every reading.
func undeclaredVersion(data []byte, graph cargoGraph, certain, possible bool) string {
	if certain {
		return "2"
	}
	text := string(data)
	oneNewline := strings.HasSuffix(text, "\n") && !strings.HasSuffix(text, "\n\n")
	// Cargo counts the packages it keeps, one for each PackageId. Between fewest and most are
	// kept, depending on the workspace, which may no longer have a package with no source, and on
	// whether a source outside the allowlist is the same as another. quiet is the most in the
	// readings that skip every package with no source and a checksum.
	fewest, most, quiet := 0, 0, 0
	for _, counts := range graph.byVersion {
		remoteFewest, remoteMost := counts.remote.distinct()
		pathFewest, pathMost := counts.path.distinct()
		fewest += remoteFewest + pathFewest
		most += remoteMost + pathMost + counts.absent
		quiet += remoteMost + pathMost
		if !counts.absentChecksum {
			quiet += counts.absent
		}
	}
	switch {
	case possible && oneNewline && fewest == 1 && quiet == 1:
		return "2"
	case possible:
		return ""
	case !oneNewline:
		return "1"
	case fewest == 1 && most == 1:
		return "2"
	case fewest > 1 || most < 1:
		return "1"
	}
	return ""
}

// metadataKey is a `[metadata]` checksum entry: the package ID after `checksum ` and the value.
type metadataKey struct {
	id    packageID
	value string
}

// readMetadataKeys reads the `[metadata]` table, which Cargo deserializes as a map of strings to
// strings, and returns its checksum entries in key order, as Cargo's BTreeMap iterates them. It
// reports false when Cargo refuses the table: a value that is not a string, or a checksum key
// whose ID Cargo refuses. A date or time in place of the table has no checksum.
func readMetadataKeys(value any) ([]metadataKey, bool) {
	// A date or time, which isDatetime says Cargo reads as one entry whose key does not start with
	// `checksum `, has no checksum.
	if value == nil || isDatetime(value) {
		return nil, true
	}
	table, isTable := value.(map[string]any)
	if !isTable {
		return nil, false
	}
	names := make([]string, 0, len(table))
	for name, entry := range table {
		if _, isString := entry.(string); !isString {
			return nil, false
		}
		names = append(names, name)
	}
	slices.Sort(names)
	var keys []metadataKey
	for _, name := range names {
		text, isChecksum := strings.CutPrefix(name, "checksum ")
		if !isChecksum {
			continue
		}
		id, ok := readPackageID(text)
		if !ok {
			return nil, false
		}
		keys = append(keys, metadataKey{id: id, value: table[name].(string)})
	}
	return keys, true
}

// readPatches checks the `[patch]` table's unused patches, which are not listed, as Cargo reads
// them: `unused` must be an array of package records, and Cargo reads the version of each one with
// a source. It reports false when Cargo refuses the table, and counts each source outside the
// allowlist in an unused patch, its dependency edges and its replacement, and each unused patch
// with no source and a version the semver crate refuses, in result.Unchecked. A `patch` or an
// unused patch written as an array, which isArray says is undecided, is not read and is counted
// there too, except the arrays Cargo refuses: a `patch` with no element 0 or one that is not an
// array, and an unused patch shortRecord says is short.
func readPatches(document map[string]any, result *parseResult) bool {
	value, present := document["patch"]
	if !present {
		return true
	}
	table, isTable := value.(map[string]any)
	switch {
	case isArray(value):
		// TomlLockfilePatch's derived visit_seq reads element 0 as `unused`, a list, and refuses
		// an array with no element 0 or with one that is not an array.
		first, hasFirst := firstElement(value)
		if !hasFirst || !isArray(first) {
			return false
		}
		result.Unchecked++
		return true
	case !isTable:
		return false
	}
	unused, present := table["unused"]
	if !present {
		return false
	}
	patches, arrays, isList := recordList(unused)
	if !isList {
		return false
	}
	result.Unchecked += arrays
	for _, patch := range patches {
		record, readable := readRecord(patch)
		if !readable || (record.hasSource && !semverVersion(record.version)) {
			return false
		}
		// rust-url reads every source of an unused patch, its edges' and replacement's too.
		for _, id := range append(slices.Clone(record.dependencies), record.replace) {
			if id.hasSource && id.source.Unchecked {
				result.Unchecked++
			}
		}
		if record.hasSource && record.source.Unchecked {
			result.Unchecked++
		}
		// Cargo reads the version of an unused patch with no source when the workspace has a path
		// package of its name (`get_source_id`), and refuses the file if the semver crate refuses
		// it, and skips the patch otherwise.
		if !record.hasSource && !semverVersion(record.version) {
			result.Unchecked++
		}
	}
	return true
}

// checksumFor is the checksum Cargo keeps for one record: whether it has one and its value.
type checksumFor struct {
	recorded bool
	value    string
	// unknown is true when whether Cargo keeps a checksum for the record depends on the workspace.
	unknown bool
}

// assignChecksums returns the checksum Cargo keeps for each record. A file with no checksum in
// `[metadata]` keeps each package's own `checksum`. One with checksums there that Cargo reads as
// format 2 or later keeps none (`checksums.drain()`), and one it reads as format 1 keeps the
// `[metadata]` value of the key that names each package, where `<none>` is no checksum. When
// which of those applies depends on the workspace, or the file was not read to its end, no
// checksum is reported and each is unknown. When which package a key names depends on the
// workspace, each record it may name is unknown. result.ChecksumsIgnored is
// set in every case where Cargo discards, or may discard, a checksum the file records.
func assignChecksums(records []cargoRecord, keys []metadataKey, certain, possible, truncated bool,
	result *parseResult) []checksumFor {
	checksums := make([]checksumFor, len(records))
	if len(keys) == 0 {
		// A record past the record cap may be another record of a listed package, which leaves
		// its checksum to the order of the records, so a file not read to its end reports none.
		for index, record := range records {
			if truncated {
				checksums[index] = checksumFor{unknown: true}
				continue
			}
			checksums[index] = checksumFor{recorded: record.hasChecksum, value: record.checksum}
		}
		return checksums
	}
	result.ChecksumsIgnored = true
	// unknown marks every record unknown, for a file whose checksums depend on the workspace.
	unknown := func() []checksumFor {
		for index := range checksums {
			checksums[index].unknown = true
		}
		return checksums
	}
	if certain {
		return checksums
	}
	if possible || truncated {
		return unknown()
	}
	// In a format 1 file every key that names a package names it by its name, version and source,
	// as Cargo writes them. A key with a part missing, or with a source outside the allowlist or
	// on this disk, is matched by rules that depend on the workspace.
	byKey := make(map[nameVersionSource][]int, len(records))
	names, versions := make(map[string]bool, len(records)), make(map[nameVersion]bool, len(records))
	for index, record := range records {
		names[record.name], versions[nameVersion{record.name, record.version}] = true, true
		if record.hasSource && !record.source.Path && !record.source.Unchecked {
			key := nameVersionSource{record.name, record.version, record.source.Key}
			byKey[key] = append(byKey[key], index)
		}
	}
	// A record with a source outside the allowlist may be the package a key with its name and
	// version names, so whether Cargo keeps a checksum for it is not decided.
	// SourceId::cmp compares the source kind first, so only a key with the record's kind can name it.
	keyed := make(map[nameVersionSource]bool, len(keys))
	for _, key := range keys {
		keyed[nameVersionSource{key.id.name, key.id.version, key.id.source.Prefix}] = true
	}
	for index, record := range records {
		if record.hasSource && !record.source.Path && record.source.Unchecked &&
			keyed[nameVersionSource{record.name, record.version, record.source.Prefix}] {
			checksums[index].unknown = true
		}
	}
	assigned := make(map[int]checksumFor)
	// ambiguous holds the names, or the names and versions, of keys matched by rules that depend
	// on the workspace, each followed by the key's source kind when it has a source, since
	// SourceId::cmp compares the kind first and a `path+` key cannot name a registry record. The
	// records they may name are marked in one pass after the keys, so the work is linear in
	// records and keys.
	ambiguous := make(map[ambiguity]bool)
	for _, key := range keys {
		result.checksumWork++
		id := key.id
		// lookup_id finds no package for a key whose name, or name and version, no record has,
		// so Cargo skips the key whatever its source.
		if !names[id.name] || (id.hasVersion && !versions[nameVersion{id.name, id.version}]) {
			continue
		}
		if !id.hasVersion || !id.hasSource || id.source.Path || id.source.Unchecked {
			// lookup_id can name only a record with the key's name, and its version when the key
			// has one, so only those records' checksums depend on the workspace. A file this
			// function reaches is format 1 in every reading, so the key does not change the format.
			ambiguous[ambiguityKey(id.name, id.version, id.hasVersion, id.hasSource, id.source.Prefix)] = true
			continue
		}
		matchKey := nameVersionSource{id.name, id.version, id.source.Key}
		matches := byKey[matchKey]
		switch len(matches) {
		case 0:
			continue
		case 1:
		default:
			// Two records Cargo treats as one source leave which one a key names to a hash map,
			// which decides nothing for records of another name, version or source. The group is
			// decided once and removed, so a later key that names it visits none of its records.
			for _, index := range matches {
				result.checksumWork++
				checksums[index].unknown = true
			}
			delete(byKey, matchKey)
			continue
		}
		found := checksumFor{}
		if key.value != "<none>" {
			found = checksumFor{recorded: true, value: key.value}
		}
		assigned[matches[0]] = found
	}
	if len(ambiguous) > 0 {
		for index, record := range records {
			result.checksumWork++
			// A record with no source is a path package to Cargo (get_source_id).
			kind := sourcePath
			if record.hasSource {
				kind = record.source.Prefix
			}
			if ambiguous[ambiguityKey(record.name, "", false, false, "")] ||
				ambiguous[ambiguityKey(record.name, record.version, true, false, "")] ||
				ambiguous[ambiguityKey(record.name, "", false, true, kind)] ||
				ambiguous[ambiguityKey(record.name, record.version, true, true, kind)] {
				checksums[index].unknown = true
			}
		}
	}
	result.ChecksumsIgnored = slices.ContainsFunc(checksums, func(checksum checksumFor) bool {
		return checksum.unknown
	})
	// A record a key matched by rules that depend on the workspace stays unknown, whichever key
	// Cargo reads last.
	for index, found := range assigned {
		if !checksums[index].unknown {
			checksums[index] = found
		}
	}
	return checksums
}

// ambiguity is the key assignChecksums marks for a checksum key matched by rules that depend on the
// workspace, and looks up for each record: the name, the version when the key has one, and the
// source kind when the key has a source.
type ambiguity struct {
	name, version, kind   string
	hasVersion, hasSource bool
}

func ambiguityKey(name, version string, hasVersion, hasSource bool, kind string) ambiguity {
	key := ambiguity{name: name, hasVersion: hasVersion, hasSource: hasSource}
	if hasVersion {
		key.version = version
	}
	if hasSource {
		key.kind = kind
	}
	return key
}

// lockRecordFields is the number of fields of Cargo 0.101.0's TomlLockfileDependency (name,
// version, source, checksum, dependencies, replace), none with a serde default.
const lockRecordFields = 6

// shortRecord reports whether a package record written as an array has fewer elements than
// TomlLockfileDependency has fields. Its derived visit_seq takes the fields by position, and a
// field with no serde default, an Option one included, has no value past the array's end, so
// serde refuses it (invalid_length in serde_derive's expr_is_missing_seq).
func shortRecord(value any) bool {
	switch typed := value.(type) {
	case []any:
		return len(typed) < lockRecordFields
	case []map[string]any:
		return len(typed) < lockRecordFields
	}
	return false
}

// recordList is structList for a list of package records, and reports false when one written as
// an array is one shortRecord says Cargo refuses.
func recordList(value any) (tables []map[string]any, arrays int, ok bool) {
	tables, arrays, ok = structList(value)
	if !ok || arrays == 0 {
		return tables, arrays, ok
	}
	for _, element := range value.([]any) {
		if shortRecord(element) {
			return nil, 0, false
		}
	}
	return tables, arrays, true
}

// firstElement returns element 0 of a TOML array, and reports whether it has one.
func firstElement(value any) (any, bool) {
	switch typed := value.(type) {
	case []any:
		if len(typed) > 0 {
			return typed[0], true
		}
	case []map[string]any:
		if len(typed) > 0 {
			return typed[0], true
		}
	}
	return nil, false
}
