package js_packages

import (
	"slices"
	"strings"
)

// bunPeer is a required peer a workspace declares: the name, the `packages` key the declaration
// matches by the tree, and the range as text, with a catalog's range in place of its `catalog:`.
// unmatched marks a `catalog:` range with no entry, which no version satisfies. own marks a peer
// that the root or a linked member also lists in `dependencies` or `devDependencies`, and not in
// `optionalDependencies`.
type bunPeer struct {
	name, key, rangeText string
	unmatched, own       bool
}

// bunCopies has, for each name a required peer has, the versions of the registry entries of that
// name, without build metadata, which Bun's semver equality leaves out.
type bunCopies map[string]map[string]bool

// bunPeerCopies starts the set of copies for the names peers have.
func bunPeerCopies(peers []bunPeer) bunCopies {
	copies := make(bunCopies, len(peers))
	for _, peer := range peers {
		copies[peer.name] = nil
	}
	return copies
}

// add records a registry entry when a required peer has its name.
func (copies bunCopies) add(name, version string) {
	versions, wanted := copies[name]
	if !wanted {
		return
	}
	if versions == nil {
		versions = make(map[string]bool)
		copies[name] = versions
	}
	version, _, _ = strings.Cut(version, "+")
	versions[version] = true
}

// bunPeerCheck decides whether Bun binds each required peer to the package at the key the table
// matches it to. The answers of one name's versions, sorted, and of each distinct peer are kept, so
// many members with one peer cost one check, and work bounds the comparisons of ranges with
// versions, past which a peer is undecided.
type bunPeerCheck struct {
	copies   bunCopies
	packages map[string][]byte
	// members has the version of each member by name, empty when it has none.
	members map[string]string
	work    int64
	sorted  map[string][]bunVersion
	checked map[bunPeer]bool
}

// bound reports whether Bun binds the peer to the package at its key, or, when a member has its
// name, to code of the project's own that the table does not list.
//
// Bun's reader binds a required peer of the root or a member to a member of that name whose version
// the range satisfies, then to the highest version of that name in the file that satisfies it, and
// only then to the key the tree gives (linked_member, resolve_peer_dep_version_based and own_peer
// in bun.lock.rs, and `package_index`, ordered by descending version, in lockfile.rs at
// bun-v1.4.5). It gives a peer whose name an `overrides` rule has to the tree at once. It then lays
// out node_modules, which binds a peer to the workspace's own dependency of that name when that
// satisfies the range (HoistDependencyResult::Served in Tree.rs). So the tree's key is the answer
// when no version satisfies the range, when the highest that does is the one there, and when the
// workspace depends on the one there itself and it is in range. A peer Bun binds anywhere else is
// not read.
//
// A member is linked only with the setting `linkWorkspacePackages`, which the file does not record,
// so a peer a member satisfies is read only when no registry entry has the name.
func (check *bunPeerCheck) bound(peer bunPeer) bool {
	answer, known := check.checked[peer]
	if !known {
		answer = check.decide(peer)
		check.checked[peer] = answer
	}
	return answer
}

func (check *bunPeerCheck) decide(peer bunPeer) bool {
	name, spec := bunResolution(bunIdentifier(check.packages[peer.key]))
	at, versions := string(spec), check.copies[peer.name]
	memberVersion, isMember := check.members[peer.name]
	// With no registry entry of the name, the peer binds to the member or to the key, and the two
	// are one unless the entry at the key is an alias of another package or a source.
	if len(versions) == 0 && (!isMember || at == "" || strings.HasPrefix(at, "workspace:")) {
		return true
	}
	if !isMember && len(versions) == 1 && string(name) == peer.name && versions[at] {
		return true
	}
	parsed, read := parseBunRange(peer.rangeText)
	if peer.unmatched {
		parsed, read = bunRange{distTag: true}, true
	}
	if !read {
		return false
	}
	if isMember {
		linked, known := parsed.star()
		if version, versioned := parseBunVersion(memberVersion); !linked && known && memberVersion != "" {
			if known = versioned; versioned {
				linked, known = parsed.satisfiedBy(version)
			}
		}
		if linked || !known {
			return false
		}
	}
	atVersion, atRead := parseBunVersion(at)
	atRead = atRead && string(name) == peer.name
	for _, version := range check.versions(peer.name) {
		if check.work -= int64(parsed.bounds) + 1; check.work < 0 {
			return false
		}
		satisfied, known := parsed.satisfiedBy(version)
		switch {
		case !known:
			return false
		case !satisfied:
			continue
		case atRead && version == atVersion:
			return true
		}
		inRange, _ := parsed.satisfiedBy(atVersion)
		return peer.own && atRead && inRange
	}
	return true
}

// versions returns the versions of the registry entries of a name, highest first, one with a
// pre-release after the version of the same numbers.
func (check *bunPeerCheck) versions(name string) []bunVersion {
	if sorted, done := check.sorted[name]; done {
		return sorted
	}
	var sorted []bunVersion
	for text := range check.copies[name] {
		// A version past JavaScript's largest safe integer is listed by its text alone, so it
		// stands for the highest version here, which leaves a peer that reaches it undecided.
		version, read := parseBunVersion(text)
		if !read {
			version = bunVersion{numbers: bunNumbers{maxSafeInteger, 0, 0}}
		}
		sorted = append(sorted, version)
	}
	slices.SortFunc(sorted, func(left, right bunVersion) int {
		if order := right.numbers.compare(left.numbers); order != 0 || left.pre == right.pre {
			return order
		}
		if left.pre {
			return 1
		}
		return -1
	})
	check.sorted[name] = sorted
	return sorted
}
