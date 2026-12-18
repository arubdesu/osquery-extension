package rust_packages

import (
	"strconv"
	"strings"
)

// maxMatchWork bounds the requirement comparisons declarationsMatch makes for one member, so a
// manifest with thousands of renamed declarations of one package cannot hold the scan. Reaching it
// leaves the relationships unresolved.
const maxMatchWork = 1 << 22

// matchWorkSeen, when set, is given the work each declarationsMatch did, so a test can bound it
// rather than the time it took.
var matchWorkSeen func(work int)

// cratesIOKey is crates.io's source key, the source Cargo writes in a lock file for a dependency
// with no `path`, `git` or `registry` key.
var cratesIOKey, _ = sourceKey(sourceRegistry, "https://github.com/rust-lang/crates.io-index")

// declaredSource returns the source key a declaration selects, compared with a record's as
// SourceId compares them: "path" for a path dependency, whose package the lock file writes with no
// source, the git URL's key with the declared reference, or crates.io. It reports false for a git
// URL sourceKey does not decide.
func declaredSource(dep manifestDep) (string, bool) {
	switch {
	case dep.hasPath:
		return "path", true
	case dep.git != "":
		key, decided := sourceKey(sourceGit, dep.git)
		if !decided {
			return "", false
		}
		parts := strings.SplitN(key, "\x00", 3)
		return parts[0] + "\x00" + dep.gitRef + "\x00" + parts[2], true
	}
	return cratesIOKey, true
}

// exactKey is a name, a source key and a version with no build metadata, which one exact
// requirement and one version share only when the requirement matches the version.
func exactKey(name, source string, major, minor, patch uint64, pre []string) string {
	return name + "\x00" + source + "\x00" + strconv.FormatUint(major, 10) + "." +
		strconv.FormatUint(minor, 10) + "." + strconv.FormatUint(patch, 10) + "-" + strings.Join(pre, ".")
}

// declarationsMatch reports whether a member's declarations and its lock record's edges agree as
// Cargo's resolver leaves them: each declaration has an edge to a package of its name whose source
// is the one it declares and whose version its requirement matches, and each edge is to a package
// such a declaration selects. A path dependency on a workspace member selects only the member's
// version. A declaration with no requirement, a git dependency with no `version`, or a path
// dependency outside the members with none, matches any version. An exact requirement of a full
// version is looked up, and any other is compared with each package of its name, at most
// maxMatchWork comparisons in all. Each declaration selects one package, so the edges of one name
// must each be selected by a declaration of their own (assignEdges), while several declarations
// may select one edge. It also reports false when two declarations that select one package give it
// different names (aliasOf), which Cargo refuses ("depends on crate ... multiple times with
// different names", Resolve::extern_crate_name_and_dep_name).
func declarationsMatch(deps []manifestDep, edges []int, records []cargoRecord) bool {
	work := 0
	if matchWorkSeen != nil {
		defer func() { matchWorkSeen(work) }()
	}
	declarations := map[string][]declaration{}
	// exactDeclarations is the declarations of each exact key, by their index in declarations,
	// and nonExact the others of each name, so a scan over one name's declarations for an edge
	// never visits an exact declaration.
	exactDeclarations := map[string][]int{}
	nonExact := map[string][]int{}
	// exactAliases is the name the exact declarations of each exact key give the package, and
	// mixedAliases the package names declared by more than one name.
	exactAliases := map[string]string{}
	aliases := map[string]string{}
	mixedAliases := map[string]bool{}
	for _, dep := range deps {
		source, decided := declaredSource(dep)
		if !decided {
			return false
		}
		item := declaration{source: source, anyVersion: !dep.hasReq, version: dep.targetVersion,
			alias: aliasOf(dep)}
		if dep.hasReq {
			if item.comparators, decided = parseRequirement(dep.req); !decided {
				return false
			}
			if only := item.comparators; len(only) == 1 && only[0].op == opExact && only[0].hasPatch &&
				item.version == "" {
				item.exact = exactKey(dep.pkg, source, only[0].major, only[0].minor, only[0].patch, only[0].pre)
				if alias, seen := exactAliases[item.exact]; seen && alias != item.alias {
					return false
				}
				exactAliases[item.exact] = item.alias
			}
		}
		if alias, seen := aliases[dep.pkg]; seen && alias != item.alias {
			mixedAliases[dep.pkg] = true
		}
		aliases[dep.pkg] = item.alias
		if item.exact != "" {
			exactDeclarations[item.exact] = append(exactDeclarations[item.exact], len(declarations[dep.pkg]))
		} else {
			nonExact[dep.pkg] = append(nonExact[dep.pkg], len(declarations[dep.pkg]))
		}
		declarations[dep.pkg] = append(declarations[dep.pkg], item)
	}
	edgesByName := map[string][]edge{}
	exactEdges := map[string]bool{}
	for _, index := range edges {
		record := records[index]
		item := edge{source: "path"}
		if record.hasSource {
			if item.source = record.source.Key; item.source == "" {
				return false
			}
		}
		version, parsed := parseSemVersion(record.version)
		if !parsed {
			return false
		}
		item.version, item.raw = version, record.version
		item.exact = exactKey(record.name, item.source, version.major, version.minor, version.patch, version.pre)
		exactEdges[item.exact] = true
		edgesByName[record.name] = append(edgesByName[record.name], item)
	}
	matches := func(item declaration, target edge) bool {
		work++
		return item.source == target.source && (item.version == "" || item.version == target.raw) &&
			(item.anyVersion || requirementMatches(item.comparators, target.version))
	}
	for name, items := range declarations {
		for _, item := range items {
			if item.exact != "" {
				if !exactEdges[item.exact] {
					return false
				}
				continue
			}
			found := false
			for _, target := range edgesByName[name] {
				if found = matches(item, target); found || work > maxMatchWork {
					break
				}
			}
			if !found || work > maxMatchWork {
				return false
			}
		}
	}
	for name, targets := range edgesByName {
		for _, target := range targets {
			if len(exactDeclarations[target.exact]) > 0 {
				continue
			}
			found := false
			for _, at := range nonExact[name] {
				if found = matches(declarations[name][at], target); found || work > maxMatchWork {
					break
				}
			}
			if !found || work > maxMatchWork {
				return false
			}
		}
		if len(targets) > 1 && !assignEdges(targets, declarations[name], exactDeclarations, nonExact[name],
			matches, &work) {
			return false
		}
	}
	// For a package declared by more than one name, the declarations that select each of its
	// edges must give it one name.
	for name := range mixedAliases {
		for _, target := range edgesByName[name] {
			alias, selected := exactAliases[target.exact]
			for _, at := range nonExact[name] {
				item := declarations[name][at]
				selects := matches(item, target)
				if work > maxMatchWork {
					return false
				}
				if !selects {
					continue
				}
				if selected && item.alias != alias {
					return false
				}
				alias, selected = item.alias, true
			}
		}
	}
	return true
}

// declaration is one dependency declaration as declarationsMatch compares it, and edge one edge of
// the member's lock record.
type declaration struct {
	source      string
	anyVersion  bool
	comparators []comparator
	exact       string
	version     string
	alias       string
}

type edge struct {
	source  string
	version semVersion
	raw     string
	exact   string
}

// assignEdges reports whether each of one name's edges can be given a declaration of its own
// that selects it, by augmenting paths (Kuhn's algorithm). A declaration selects one package, so
// two edges of one name need two declarations, as `rand = ">=0.7, <0.9"` alone cannot have
// selected both rand 0.7.3 and rand 0.8.5. Each candidate visited counts toward work, and passing
// maxMatchWork reports false, so the search allocates at most in proportion to the work cap.
func assignEdges(targets []edge, items []declaration, exactDeclarations map[string][]int, nonExact []int,
	matches func(declaration, edge) bool, work *int) bool {
	// Each edge's candidates are the exact declarations of its exact key, shared with every edge
	// of that key rather than copied, so edges of one key cost no allocation per declaration, and
	// the non-exact declarations that match it.
	shared := make([][]int, len(targets))
	own := make([][]int, len(targets))
	for at, target := range targets {
		shared[at] = exactDeclarations[target.exact]
		for _, index := range nonExact {
			if matches(items[index], target) {
				own[at] = append(own[at], index)
			}
			if *work > maxMatchWork {
				return false
			}
		}
	}
	// owner is the edge each declaration is assigned to, plus one, and visited the attempt that
	// last visited it, so neither grows with the work.
	owner := make([]int, len(items))
	visited := make([]int, len(items))
	attempt := 0
	var augment func(at int) bool
	// try visits one candidate of edge at, and reports whether it was assigned, and false in
	// within when the work cap stopped the search.
	try := func(at, index int) (assigned, within bool) {
		if *work++; *work > maxMatchWork {
			return false, false
		}
		if visited[index] == attempt {
			return false, true
		}
		visited[index] = attempt
		if holder := owner[index] - 1; holder < 0 || augment(holder) {
			owner[index] = at + 1
			return true, true
		}
		return false, *work <= maxMatchWork
	}
	augment = func(at int) bool {
		for _, list := range [2][]int{shared[at], own[at]} {
			for _, index := range list {
				if assigned, within := try(at, index); assigned || !within {
					return assigned
				}
			}
		}
		return false
	}
	for at := range targets {
		attempt++
		if !augment(at) || *work > maxMatchWork {
			return false
		}
	}
	return true
}

// aliasOf is the name a declaration gives its package where Resolve::extern_crate_name_and_dep_name
// compares them: a declaration with a `package` key gives the key it is written under, with `-`
// replaced by `_`, and one without gives the crate name of the package's library. That name is in
// the package's own manifest, which the scan reads for a path dependency (libName), so such a
// declaration gives it, and every other declaration without a `package` key has the one alias "",
// which differs from every explicit name.
func aliasOf(dep manifestDep) string {
	switch {
	case dep.renamed:
		return "=" + strings.ReplaceAll(dep.key, "-", "_")
	case dep.libName != "":
		return "=" + strings.ReplaceAll(dep.libName, "-", "_")
	}
	return ""
}
