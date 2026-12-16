package rust_packages

import (
	"path/filepath"

	"github.com/macadmins/osquery-extension/pkg/fsscan"
	"github.com/macadmins/osquery-extension/pkg/projectscan"
)

// expandProject is the scanner's Expand: beside a lock file with entries, it reads the root
// Cargo.toml and the member manifests it names, and sets each entry's relationship and
// dependency type and whether it is a workspace member.
func expandProject(scope projectscan.ProjectScope, values []parseResult) []parseResult {
	if len(values) < 2 || len(values[0].Entries) == 0 {
		return values
	}
	reader := workspaceReader{
		read: func(rel string) ([]byte, error) {
			return fsscan.ReadProjectFile(scope.Home, scope.Project.Rel, rel,
				seams.ReadOpts(maxLockfileSize, scope.Owner))
		},
		list: func(rel string) ([]string, int, bool, error) {
			return fsscan.ListSubdirNames(scope.Home, filepath.Join(scope.Project.Rel, rel), maxListingEntries)
		},
		more: scope.Continue,
		root: filepath.Join(scope.Home, scope.Project.Rel),
	}
	relate(&values[0], values[1], reader)
	return values
}

// relate sets the lock file's relationships from the manifests. Each workspace member is matched
// to the one package record with no source and its name and version. Each edge of a member's
// record names a package the member declares: direct_root when the member is the root package,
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
	case manifestFile.Noted || lock.RecordCapReached:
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
	if found.stopped {
		return
	}
	if found.verdict != manifestRead {
		unresolved()
		return
	}
	records := lock.records
	byName := make(map[string][]int, len(records))
	for index, record := range records {
		byName[record.name] = append(byName[record.name], index)
	}
	isMember := make([]bool, len(records))
	memberRecords := make([]int, len(found.members))
	for index, workspaceMember := range found.members {
		manifest := workspaceMember.manifest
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
		isMember[match], memberRecords[index] = true, match
	}

	relationships := make([]string, len(records))
	declared := make([]map[string]bool, len(records))
	typeUnknown := make([]bool, len(records))
	for index, workspaceMember := range found.members {
		record := records[memberRecords[index]]
		// targets lists the packages the member's edges name, and perName counts them by name.
		var targets []int
		perName := map[string]int{}
		for _, edge := range record.dependencies {
			target := resolveEdge(records, byName, edge)
			if target < 0 {
				unresolved()
				return
			}
			if !isMember[target] {
				targets = append(targets, target)
				perName[records[target].name]++
			}
		}
		relationship := relationshipDirectWorkspace
		if workspaceMember.dir == "." {
			relationship = relationshipDirectRoot
		}
		for _, target := range targets {
			if relationships[target] != relationshipDirectRoot {
				relationships[target] = relationship
			}
			kinds := declaredKinds(workspaceMember.manifest, records[target].name)
			// A name the member declares in tables of different kinds, which its edges resolve to
			// several packages, cannot be split between them.
			if len(kinds) == 0 || (perName[records[target].name] > 1 && len(kinds) > 1) {
				typeUnknown[target] = true
				continue
			}
			if declared[target] == nil {
				declared[target] = map[string]bool{}
			}
			for kind := range kinds {
				declared[target][kind] = true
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
		if typeUnknown[entry.record] {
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

// declaredKinds returns the dependency types of a manifest's declarations of a package: prod, or
// optional for an optional one, from [dependencies], build and dev from their tables, in any
// [target] table too.
func declaredKinds(manifest cargoManifest, name string) map[string]bool {
	kinds := map[string]bool{}
	for _, dep := range manifest.deps {
		if dep.pkg != name {
			continue
		}
		kind := dep.kind
		if kind == dependencyTypeProd && dep.optional {
			kind = dependencyTypeOptional
		}
		kinds[kind] = true
	}
	return kinds
}

// resolveEdge returns the record a dependency edge names, as lookup_id finds it: the one record
// with the edge's name, its version when it has one, and its source when it has one, compared as
// SourceId compares them. It returns -1 when no record or several match, or when a source this
// table does not canonicalize could match.
func resolveEdge(records []cargoRecord, byName map[string][]int, id packageID) int {
	found := -1
	for _, index := range byName[id.name] {
		record := records[index]
		if id.hasVersion && record.version != id.version {
			continue
		}
		if id.hasSource {
			if !record.hasSource {
				continue
			}
			if id.source.Key == "" || record.source.Key == "" {
				return -1
			}
			if id.source.Key != record.source.Key {
				continue
			}
		}
		if found >= 0 {
			return -1
		}
		found = index
	}
	return found
}
