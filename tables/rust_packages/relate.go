package rust_packages

import (
	"errors"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/macadmins/osquery-extension/pkg/fsscan"
	"github.com/macadmins/osquery-extension/pkg/projectscan"
)

// errStoredElsewhere is a member directory the storage checks refused, which is not read.
var errStoredElsewhere = errors.New("member directory stored elsewhere")

// expandProject is the scanner's Expand: beside a lock file with entries, it reads the root
// Cargo.toml and the member manifests it names, and sets each entry's relationship and
// dependency type and whether it is a workspace member. Before it lists a directory below the
// project root or reads a manifest in one, it probes the directory as a Nearest search probes
// one above the root: one in a cloud storage provider's folder, or on a network or userspace
// filesystem the home is not on, is refused and not read, and the budget is checked again after
// the probe.
func expandProject(scope projectscan.ProjectScope, values []parseResult) []parseResult {
	if len(values) < 2 || len(values[0].Entries) == 0 {
		return values
	}
	state := &readerState{}
	probed := map[string]error{}
	probe := func(dir string) error {
		if dir == "." {
			return nil
		}
		if err, done := probed[dir]; done {
			return err
		}
		err := probeMemberDir(scope, filepath.Join(scope.Project.Rel, dir), state)
		probed[dir] = err
		return err
	}
	reader := workspaceReader{
		read: func(rel string) ([]byte, error) {
			if err := probe(filepath.Dir(rel)); err != nil {
				return nil, err
			}
			data, err := fsscan.ReadProjectFile(scope.Home, scope.Project.Rel, rel,
				seams.ReadOpts(maxLockfileSize, scope.Owner))
			if class := storedElsewhere(err, scope.Storage); class != fsscan.ClassNone &&
				state.refusal == fsscan.ClassNone {
				state.refusal = class
			}
			return data, err
		},
		list: func(rel string) ([]string, int, bool, error) {
			if err := probe(filepath.Clean(rel)); err != nil {
				return nil, 0, false, err
			}
			return fsscan.ListSubdirNames(scope.Home, filepath.Join(scope.Project.Rel, rel), maxListingEntries)
		},
		more:  scope.Continue,
		root:  filepath.Join(scope.Home, scope.Project.Rel),
		state: state,
	}
	relate(&values[0], values[1], reader)
	readBuildManifests(scope, &values[0])
	return values
}

// storedElsewhere returns the class of a member manifest read the storage checks refused: a cloud
// placeholder, or a file on a network or userspace filesystem the home is not on. A directory probe
// passes while the file in it can still be refused. It returns fsscan.ClassNone for any other
// result.
func storedElsewhere(err error, homeStorage fsscan.ErrClass) fsscan.ErrClass {
	if err == nil {
		return fsscan.ClassNone
	}
	switch class := fsscan.ClassifyError(err); class {
	case fsscan.ClassCloudPlaceholder:
		return class
	case fsscan.ClassNetworkFilesystem, fsscan.ClassUserspaceFilesystem:
		if class != homeStorage {
			return class
		}
	}
	return fsscan.ClassNone
}

// probeMemberDir checks the storage of one directory, relative to the home, as nearestAt in
// pkg/projectscan checks a directory above a project. A refusal is recorded in state, and a stop
// of the budget after the probe too. Any other failure is left for the read, which reports it.
func probeMemberDir(scope projectscan.ProjectScope, dir string, state *readerState) error {
	refuse := func(class fsscan.ErrClass) error {
		if state.refusal == fsscan.ClassNone {
			state.refusal = class
		}
		return errStoredElsewhere
	}
	if seams.UnderCloudStorage(dir) {
		return refuse(fsscan.ClassCloudPlaceholder)
	}
	switch storage := fsscan.ClassifyError(seams.ProbeProject(scope.Home, dir)); storage {
	case fsscan.ClassCloudPlaceholder:
		return refuse(storage)
	case fsscan.ClassNetworkFilesystem, fsscan.ClassUserspaceFilesystem:
		if storage != scope.Storage {
			return refuse(storage)
		}
	}
	if !scope.Continue() {
		state.halted = true
		return errStoredElsewhere
	}
	return nil
}

// relate sets the lock file's relationships from the manifests. Two members with one name are not
// resolved. Each workspace member is matched to the one package record with no source and its
// name and version, and a `path+` record of its name and version, which may be the member
// itself, is not resolved. Each edge of a member's record names a package the member declares, whose requirement and source select it
// (declarationsMatch): direct_root when the member is the root package,
// otherwise direct_workspace, and every other package is indirect. The member's manifest gives
// the package's dependency type from the tables that declare it. Where the manifests leave the
// members or an edge undecided, nothing is set and a finding says why. A root manifest the scan
// has a finding about has no finding here, as the scan's says why.
func relate(lock *parseResult, manifestFile parseResult, reader workspaceReader) {
	unresolved := func() {
		lock.manifestFindings = append(lock.manifestFindings,
			projectscan.Warning{Code: warnManifestUnresolved})
	}
	switch {
	case manifestFile.Noted || lock.recordsMissing():
		return
	case !manifestFile.manifestPresent:
		unresolved()
		return
	}
	root, verdict := parseManifest(manifestFile.manifestData)
	switch verdict {
	case manifestMalformed:
		lock.manifestFindings = append(lock.manifestFindings,
			projectscan.Warning{Code: warnManifestMalformed})
		return
	case manifestUnresolved:
		unresolved()
		return
	}
	found := findMembers(root, reader)
	switch {
	case found.stopped, reader.state != nil && reader.state.halted:
		return
	case reader.state != nil && reader.state.refusal != fsscan.ClassNone:
		lock.manifestFindings = append(lock.manifestFindings,
			projectscan.Warning{Code: warnMemberStoredElsewhere, Class: reader.state.refusal})
		return
	case found.verdict != manifestRead:
		unresolved()
		return
	}
	records := lock.records
	if compatibleVersions(records) {
		unresolved()
		return
	}
	byName := make(map[string][]int, len(records))
	for index, record := range records {
		byName[record.name] = append(byName[record.name], index)
	}
	isMember := make([]bool, len(records))
	memberRecords := make([]int, len(found.members))
	// Cargo refuses two members with one package name (validate_unique_names).
	memberNames := make(map[string]bool, len(found.members))
	for index, workspaceMember := range found.members {
		manifest := workspaceMember.manifest
		if memberNames[manifest.name] {
			unresolved()
			return
		}
		memberNames[manifest.name] = true
		version := manifest.version
		if manifest.versionInherited {
			version = root.workspaceVersion
		}
		match, matches := -1, 0
		for _, candidate := range byName[manifest.name] {
			if !records[candidate].hasSource && records[candidate].version == version {
				match, matches = candidate, matches+1
			}
		}
		if version == "" || matches != 1 || isMember[match] {
			unresolved()
			return
		}
		// A `path+` record of the member's name and version may name the member itself, which
		// Cargo merges with its record when the path is the member's directory
		// (resolver/encode.rs), so it is not resolved.
		for _, candidate := range byName[manifest.name] {
			if records[candidate].hasSource && records[candidate].source.Path &&
				records[candidate].version == version {
				unresolved()
				return
			}
		}
		isMember[match], memberRecords[index] = true, match
	}

	index := newEdgeIndex(records)
	relationships := make([]string, len(records))
	declared := make([]map[string]bool, len(records))
	typeUnknown := make([]bool, len(records))
	for position, workspaceMember := range found.members {
		record := records[memberRecords[position]]
		// targets lists the packages the member's edges name, with the name the member declares
		// each by, and perName counts the edges by that name, a workspace member's included.
		type target struct {
			record int
			name   string
		}
		var targets []target
		var edgeRecords []int
		perName := map[string]int{}
		for _, edge := range record.dependencies {
			found := index.resolve(edge)
			if found < 0 {
				unresolved()
				return
			}
			// A manifest with [replace] is not resolved, so a replaced package means the lock file
			// lags the manifests.
			if replaced(records[found], index, lock.recordsMissing()) {
				unresolved()
				return
			}
			name := records[found].name
			perName[name]++
			edgeRecords = append(edgeRecords, found)
			if !isMember[found] {
				targets = append(targets, target{record: found, name: name})
			}
		}
		relationship := relationshipDirectWorkspace
		if workspaceMember.dir == "." {
			relationship = relationshipDirectRoot
		}
		kindsByName := declaredKinds(workspaceMember.manifest)
		// Cargo writes the lock file from a resolve of every feature and platform, so each package
		// the member declares has an edge from it to a package its requirement and source select,
		// and each edge is to such a package. Anything else means the lock file lags the manifest,
		// and the relationships are not established. Each member's match may take up to
		// maxMatchWork comparisons, so the budget is checked before each one, and a stop sets
		// nothing, as a stop while finding the members does.
		if !reader.more() {
			return
		}
		if !declarationsMatch(workspaceMember.manifest.deps, edgeRecords, records) {
			unresolved()
			return
		}
		for _, dependency := range targets {
			if relationships[dependency.record] != relationshipDirectRoot {
				relationships[dependency.record] = relationship
			}
			kinds := kindsByName[dependency.name]
			// A name the member declares in tables of different kinds, which its edges resolve to
			// several packages, cannot be split between them.
			if len(kinds) == 0 || (perName[dependency.name] > 1 && len(kinds) > 1) {
				typeUnknown[dependency.record] = true
				continue
			}
			if declared[dependency.record] == nil {
				declared[dependency.record] = map[string]bool{}
			}
			for kind := range kinds {
				declared[dependency.record][kind] = true
			}
		}
	}

	unknownTypes := 0
	for index := range lock.Entries {
		entry := &lock.Entries[index]
		if isMember[entry.record] {
			entry.member = true
			continue
		}
		entry.Relationship = relationships[entry.record]
		if entry.Relationship == "" {
			entry.Relationship = relationshipIndirect
		}
		// prod outranks every other type, so a member that proves it settles the type whatever
		// another member leaves ambiguous.
		if typeUnknown[entry.record] && !declared[entry.record][dependencyTypeProd] {
			entry.typeUnknown = true
			unknownTypes++
			continue
		}
		for _, kind := range []string{dependencyTypeProd, dependencyTypeOptional, dependencyTypeBuild,
			dependencyTypeDev} {
			if declared[entry.record][kind] {
				entry.DependencyType = kind
				break
			}
		}
	}
	lock.related = true
	if unknownTypes > 0 {
		lock.manifestFindings = append(lock.manifestFindings,
			projectscan.Warning{Code: warnDependencyTypeUnresolved, Count: unknownTypes})
	}
}

// compatibleVersions reports whether two records with a source have one name, one source and two
// versions in one semver compatibility class: the major version, or the minor below 1.0.0, or the
// patch below 0.1.0. Cargo's resolver activates one version per name, source and class
// (ActivationsKey in src/resolver/types.rs), so it never writes such a lock file, and a manifest
// that requires both cannot be resolved. A source with no comparison key may be any source of
// its kind, the text before the `+`, so it is compared with every record of that kind, keyed or
// not, which can only report more lock files. A record with no source is a package on this disk,
// whose source is its own directory, and is not compared.
func compatibleVersions(records []cargoRecord) bool {
	type kindClass struct {
		version string
		differs bool
		unkeyed bool
	}
	// nameSourceClass is a name, a source kind or key, and a compatibility class, kept apart.
	type nameSourceClass struct{ name, source, class string }
	seen := make(map[nameSourceClass]string, len(records))
	byKind := make(map[nameSourceClass]*kindClass, len(records))
	for _, record := range records {
		if !record.hasSource {
			continue
		}
		version, parsed := parseSemVersion(record.version)
		if !parsed {
			continue
		}
		class := "major " + strconv.FormatUint(version.major, 10)
		switch {
		case version.major == 0 && version.minor != 0:
			class = "minor " + strconv.FormatUint(version.minor, 10)
		case version.major == 0:
			class = "patch " + strconv.FormatUint(version.patch, 10)
		}
		kind, _, _ := strings.Cut(record.sourceText, "+")
		kindKey := nameSourceClass{record.name, kind, class}
		group := byKind[kindKey]
		if group == nil {
			group = &kindClass{version: record.version}
			byKind[kindKey] = group
		}
		group.differs = group.differs || group.version != record.version
		group.unkeyed = group.unkeyed || record.source.Key == ""
		if group.differs && group.unkeyed {
			return true
		}
		if record.source.Key == "" {
			continue
		}
		key := nameSourceClass{record.name, record.source.Key, class}
		if other, found := seen[key]; found && other != record.version {
			return true
		}
		seen[key] = record.version
	}
	return false
}

// declaredKinds returns, for each package a manifest declares, its dependency types: prod, or
// optional for an optional one, from [dependencies], build and dev from their tables, in any
// [target] table too.
func declaredKinds(manifest cargoManifest) map[string]map[string]bool {
	kinds := map[string]map[string]bool{}
	for _, dep := range manifest.deps {
		kind := dep.kind
		if kind == dependencyTypeProd && dep.optional {
			kind = dependencyTypeOptional
		}
		if kinds[dep.pkg] == nil {
			kinds[dep.pkg] = map[string]bool{}
		}
		kinds[dep.pkg][kind] = true
	}
	return kinds
}

// edgeIndex finds the record a dependency edge names in constant time: the records by name and
// version, by name, version and source key, the path packages by name and version, the versions
// of each name, the versions of each name with a record that has a source, which Cargo always
// keeps, the names and versions with a record whose source has no key, and the records of each
// name and version counted by kind as cargoGraph counts them.
type edgeIndex struct {
	byVersion       map[nameVersion][]int
	byKey           map[nameVersionSource][]int
	paths           map[nameVersion][]int
	versions        map[string]map[string]bool
	sourcedVersions map[string]map[string]bool
	unkeyed         map[nameVersion]bool
	counts          map[nameVersion]*versionCounts
}

func newEdgeIndex(records []cargoRecord) edgeIndex {
	index := edgeIndex{byVersion: map[nameVersion][]int{}, byKey: map[nameVersionSource][]int{},
		paths: map[nameVersion][]int{}, versions: map[string]map[string]bool{},
		sourcedVersions: map[string]map[string]bool{}, unkeyed: map[nameVersion]bool{},
		counts: newCargoGraph(records).byVersion}
	for position, record := range records {
		identity := nameVersion{record.name, record.version}
		index.byVersion[identity] = append(index.byVersion[identity], position)
		if index.versions[record.name] == nil {
			index.versions[record.name] = map[string]bool{}
		}
		index.versions[record.name][record.version] = true
		if record.hasSource {
			if index.sourcedVersions[record.name] == nil {
				index.sourcedVersions[record.name] = map[string]bool{}
			}
			index.sourcedVersions[record.name][record.version] = true
		}
		if !record.hasSource || record.source.Path {
			index.paths[identity] = append(index.paths[identity], position)
		}
		switch {
		case !record.hasSource:
		case record.source.Key == "":
			index.unkeyed[identity] = true
		default:
			key := nameVersionSource{record.name, record.version, record.source.Key}
			index.byKey[key] = append(index.byKey[key], position)
		}
	}
	return index
}

// absent reports whether no record can be the one an ID names, so lookup_id finds none: no record
// has its name, or its version, or, for a source in the allowlist that is not a path, where every
// record of that name and version with a source has a key, its source key. A `path+` source may
// name a record with no source, whose path Cargo takes from the workspace, so it is absent only
// when no record has its name and version. An ID with no version names nothing when two versions
// of its name have a record with a source, as lookup_id finds no package when its name has more
// than one version, and Cargo keeps every record with a source. A record with no source may be
// skipped, so it does not count toward the two. When one version has a record with a source,
// keeping a record with no source of another version gives two versions and skipping it leaves
// the one, so the ID names nothing when that version names nothing for an ID with no source.
func (index edgeIndex) absent(id packageID) bool {
	if len(index.versions[id.name]) == 0 {
		return true
	}
	if !id.hasVersion {
		sourced := index.sourcedVersions[id.name]
		if len(sourced) != 1 {
			return len(sourced) > 1
		}
		only := ""
		for version := range sourced {
			only = version
		}
		return index.sourcelessAbsent(nameVersion{id.name, only})
	}
	identity := nameVersion{id.name, id.version}
	if len(index.byVersion[identity]) == 0 {
		return true
	}
	if !id.hasSource {
		return index.sourcelessAbsent(identity)
	}
	return !id.source.Path && id.source.Key != "" && !index.unkeyed[identity] &&
		len(index.byKey[nameVersionSource{id.name, id.version, id.source.Key}]) == 0
}

// sourcelessAbsent reports whether an ID with no source names no package of one name and version
// in every reading of the records with no source, as lookup_id finds none: two path packages,
// which `path+` records with two distinct keys always are, or no path package and more than one
// package, which records from a registry or git with two distinct keys and no `path+` record or
// record with no source, which Cargo may keep as a path package, are.
func (index edgeIndex) sourcelessAbsent(identity nameVersion) bool {
	counts := index.counts[identity]
	if counts == nil {
		return true
	}
	pathFewest, pathMost := counts.path.distinct()
	remoteFewest, _ := counts.remote.distinct()
	return pathFewest >= 2 || (pathMost == 0 && counts.absent == 0 && remoteFewest >= 2)
}

// resolve returns the record a dependency edge names, as lookup_id finds it: the one record with
// the edge's name, its version when it has one, and its source when it has one, compared as
// SourceId compares them. An edge with no source names the one path package, a record with no
// source or a `path+` one, when there is one, as path dependencies are written with no source,
// and otherwise the one record. It returns -1 when no record or several match, or when a source
// this table does not canonicalize could match.
func (index edgeIndex) resolve(id packageID) int {
	version := id.version
	if !id.hasVersion {
		versions := index.versions[id.name]
		if len(versions) != 1 {
			return -1
		}
		for only := range versions {
			version = only
		}
	}
	identity := nameVersion{id.name, version}
	matches := index.byVersion[identity]
	if id.hasSource {
		if id.source.Key == "" || index.unkeyed[identity] {
			return -1
		}
		matches = index.byKey[nameVersionSource{id.name, version, id.source.Key}]
	} else if paths := index.paths[identity]; len(paths) > 0 {
		matches = paths
	}
	if len(matches) != 1 {
		return -1
	}
	return matches[0]
}
