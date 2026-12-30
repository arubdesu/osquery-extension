package rust_packages

import (
	"path"
	"path/filepath"
	"slices"
	"strconv"
	"strings"

	"github.com/macadmins/osquery-extension/pkg/fsscan"
)

// A Cargo.lock records which packages a workspace resolved, and each package record of a
// workspace member lists the packages its manifest declares, as dependency edges, but not which
// records are members, nor whether a declaration is a normal, dev or build dependency. The
// project root's Cargo.toml and the members' manifests say both. They are read as Cargo 0.101.0
// reads them: TomlManifest in crates/cargo-util-schemas/src/manifest/mod.rs, and find_members,
// find_path_deps, members_paths and is_excluded in src/workspace/workspace.rs.

// cargoManifestFile is the manifest read at the project root and in each workspace member.
const cargoManifestFile = "Cargo.toml"

// The caps on reading a workspace: member manifests read, directory listings for member globs,
// and entries read in one listing. Reaching one leaves the workspace unresolved.
const (
	maxMembers         = 256
	maxMemberListings  = 64
	maxListingEntries  = 1000
	defaultMemberValue = "0.0.0"
	// maxGlobWork bounds the steps of expanding members patterns in one workspace, each step one
	// pattern character matched against one name character, one byte copied to join a literal
	// component or a matched name to a directory, or one byte of a path hashed to look it up in
	// the exclude and members entries, so a crafted pattern or path cannot hold the scan between
	// budget checks or the paths it keeps.
	maxGlobWork = 1 << 24
	// excludedCheckEvery is how many bytes excluded hashes between budget checks.
	excludedCheckEvery = 1 << 16
)

// The values of the dependency_type column, in the order a package declared several ways takes
// the first: a normal dependency, an optional normal one, a build dependency and a dev
// dependency.
const (
	dependencyTypeProd     = "prod"
	dependencyTypeOptional = "optional"
	dependencyTypeBuild    = "build"
	dependencyTypeDev      = "dev"
)

// The values of the relationship column.
const (
	relationshipDirectRoot      = "direct_root"
	relationshipDirectWorkspace = "direct_workspace"
	relationshipIndirect        = "indirect"
)

// manifestVerdict is how a manifest was read: as Cargo reads it, refused by Cargo, or in a form
// this table does not resolve.
type manifestVerdict int

const (
	manifestRead manifestVerdict = iota
	manifestUnresolved
	manifestMalformed
)

// worse returns the more severe of two verdicts.
func worse(first, second manifestVerdict) manifestVerdict { return max(first, second) }

// manifestDep is one dependency a manifest declares.
type manifestDep struct {
	// key is the dependency's name in the manifest, and pkg the package it names: its `package`
	// key, or the key. For an inherited dependency pkg is set from [workspace.dependencies].
	key, pkg string
	// kind is dependencyTypeProd, dependencyTypeBuild or dependencyTypeDev, from its table.
	kind     string
	optional bool
	// inherited is set for `workspace = true`.
	inherited bool
	// path is a path dependency's path as written, relative to the manifest's directory, or to the
	// workspace root for an inherited one.
	path    string
	hasPath bool
	// source is the dependency's source as written, which Cargo requires to be the same for every
	// declaration of one key.
	source string
	// req is the version requirement, when hasReq is set, and git and gitRef the git URL and its
	// reference, `branch "main"` for example, as gitReference writes one, or "" for the default
	// branch. An inherited dependency takes them from [workspace.dependencies].
	req         string
	hasReq      bool
	git, gitRef string
	// renamed is set for a dependency with a `package` key, its own or, for an inherited one,
	// [workspace.dependencies]'s.
	renamed bool
	// targetVersion is the version of the package a path dependency names, and libName its
	// library's name (libNameOf), from the manifest in its directory, set by findMembers.
	targetVersion, libName string
	// targetDir is a path dependency's directory relative to the project root (resolvePath), set
	// by findMembers.
	targetDir string
}

// cargoManifest is what this table reads of a Cargo.toml.
type cargoManifest struct {
	// hasPackage is set for a manifest with [package] (or its old name, [project]), whose name
	// and version are read. versionInherited is set for `version.workspace = true`, and an absent
	// version is defaultMemberValue, with versionAbsent set.
	hasPackage                      bool
	name, version                   string
	versionInherited, versionAbsent bool
	// edition and rustVersion are the package's own, empty when absent, and inherits the keys it
	// takes from [workspace.package], which findMembers checks the workspace defines.
	edition, rustVersion string
	inherits             []string
	// workspaceKey is set when [package] names its workspace root (`package.workspace`).
	workspaceKey bool
	// hasWorkspace is set for a manifest with [workspace], whose members, exclude, inherited
	// package keys and dependencies are read.
	hasWorkspace     bool
	members, exclude []string
	workspaceVersion string
	workspacePackage map[string]any
	workspaceDeps    map[string]manifestDep
	deps             []manifestDep
	// libName is `lib.name`, empty when absent.
	libName string
}

// topLevelTables are the manifest tables this table takes, and virtualRefused the ones Cargo
// refuses in a manifest with no package (TomlManifest::requires_package).
var (
	topLevelTables = map[string]bool{
		"package": true, "project": true, "workspace": true, "dependencies": true,
		"dev-dependencies": true, "build-dependencies": true, "target": true, "features": true,
		"profile": true, "lib": true, "bin": true,
	}
	virtualRefused = []string{"badges", "features", "lib", "bin", "example", "test", "bench",
		"dependencies", "dev-dependencies", "dev_dependencies", "build-dependencies",
		"build_dependencies", "target", "lints", "hints"}
	dependencyTables = map[string]string{"dependencies": dependencyTypeProd,
		"dev-dependencies": dependencyTypeDev, "build-dependencies": dependencyTypeBuild}
)

// parseManifest reads a Cargo.toml in the subset described in manifest_check.go. A TOML error, a
// manifest with neither [package] nor [workspace], a section Cargo refuses in a manifest with no
// package, and a value of a type Cargo's deserializer refuses are manifestMalformed. Anything
// outside the subset, and a file the decoder does not read as Cargo does (past a limit, with a
// number past its range, or Misread), is manifestUnresolved.
func parseManifest(data []byte) (cargoManifest, manifestVerdict) {
	document, refused, ok := decodeTOML(data)
	if !ok {
		if refused.Malformed {
			return cargoManifest{}, manifestMalformed
		}
		return cargoManifest{}, manifestUnresolved
	}
	var manifest cargoManifest
	verdict := manifestRead
	packageValue, hasPackage := document["package"]
	_, hasProject := document["project"]
	workspaceValue, hasWorkspace := document["workspace"]
	switch {
	case !hasPackage && !hasProject && !hasWorkspace:
		return manifest, manifestMalformed
	case !hasPackage && !hasProject:
		for _, name := range virtualRefused {
			if _, present := document[name]; present {
				return manifest, manifestMalformed
			}
		}
	case hasPackage && hasProject:
		// Cargo deserializes both as TomlPackage, so a [project] that is not a table, such as
		// `project = false`, is refused even though [package] is the one read.
		_, projectVerdict := structTable(document["project"])
		verdict = worse(manifestUnresolved, projectVerdict)
	case hasProject:
		packageValue, hasPackage = document["project"], true
	}
	// A table outside the subset leaves the manifest unresolved, and the tables in it are still
	// read, so a value Cargo refuses in one makes it malformed, whatever else it has.
	for key := range document {
		if !topLevelTables[key] {
			verdict = worse(verdict, manifestUnresolved)
		}
	}
	if hasPackage {
		verdict = worse(verdict, readPackageTable(packageValue, &manifest))
	}
	if hasWorkspace {
		verdict = worse(verdict, readWorkspaceTable(workspaceValue, &manifest))
	}
	if verdict == manifestMalformed {
		return manifest, verdict
	}
	if manifest.hasWorkspace && manifest.workspaceKey {
		// Cargo refuses `package.workspace` beside [workspace].
		return manifest, manifestMalformed
	}
	verdict = worse(verdict, readDependencyTables(document, &manifest.deps))
	if targets, present := document["target"]; present {
		platforms, isTable := targets.(map[string]any)
		if !isTable {
			return manifest, manifestMalformed
		}
		for platform, value := range platforms {
			// A platform is a TomlPlatform, a derived struct.
			tables, platformVerdict := structTable(value)
			if platformVerdict == manifestMalformed {
				return manifest, manifestMalformed
			}
			verdict = worse(verdict, worse(platformVerdict, checkPlatform(platform)))
			for name := range tables {
				if dependencyTables[name] == "" {
					verdict = worse(verdict, manifestUnresolved)
				}
			}
			verdict = worse(verdict, readDependencyTables(tables, &manifest.deps))
		}
	}
	if lib, isTable := document["lib"].(map[string]any); isTable {
		manifest.libName, _ = lib["name"].(string)
	}
	verdict = worse(verdict, checkSections(document, manifest, hasProject))
	return manifest, verdict
}

// checkSections checks what parseManifest does not read: Cargo's rules across keys, [features],
// [profile], [lib] and [[bin]].
func checkSections(document map[string]any, manifest cargoManifest, hasProject bool) manifestVerdict {
	verdict := manifestRead
	// Cargo refuses a resolver in both [package] and [workspace], and [project] from the 2024
	// edition on. A key declared in several tables must name one source in each.
	packageTable, _ := document["package"].(map[string]any)
	if hasProject {
		packageTable, _ = document["project"].(map[string]any)
	}
	workspaceTable, _ := document["workspace"].(map[string]any)
	_, packageResolver := packageTable["resolver"]
	_, workspaceResolver := workspaceTable["resolver"]
	inheritedEdition := slices.Contains(manifest.inherits, "edition")
	legacy := !inheritedEdition && manifest.edition != "2024"
	if packageResolver && workspaceResolver || hasProject && !legacy {
		verdict = manifestUnresolved
	}
	// Cargo compares the SourceIds after workspace inheritance, and a path dependency's has its
	// path normalized (paths::normalize_path), so `tmp/../foo` and `foo` are one source, and a git
	// dependency's its URL made canonical, so `foo` and `foo.git` are too. An
	// inherited declaration is compared with the others by memberFinder.add, which resolves it.
	sources := map[string]string{}
	for _, dep := range manifest.deps {
		if dep.inherited {
			continue
		}
		source := directSource(dep)
		if seen, found := sources[dep.key]; found && seen != source {
			verdict = manifestUnresolved
		}
		sources[dep.key] = source
	}
	features, present := document["features"]
	if !present {
		features = map[string]any{}
	}
	verdict = worse(verdict, checkFeatures(features, manifest.deps))
	if profiles, present := document["profile"]; present {
		verdict = worse(verdict, checkProfiles(profiles))
	}
	if lib, present := document["lib"]; present {
		verdict = worse(verdict, checkTarget(lib, "lib", nil))
	}
	if bins, present := document["bin"]; present {
		// Each binary is a TomlTarget, a derived struct.
		list, arrays, isList := structList(bins)
		if !isList {
			return manifestMalformed
		}
		if arrays > 0 {
			verdict = worse(verdict, manifestUnresolved)
		}
		seen := map[string]bool{}
		for _, bin := range list {
			verdict = worse(verdict, checkTarget(bin, "bin", seen))
		}
	}
	return verdict
}

// directSource is the source a declaration that is not inherited names, as checkSections compares
// it: a path after normalize_path, a git source by its canonical URL and reference, as SourceId
// compares them (declaredSource), or as written when sourceKey does not decide it.
func directSource(dep manifestDep) string {
	if dep.hasPath && relativePath(dep.path, true) {
		return "path " + path.Clean(dep.path)
	}
	if dep.git != "" {
		if key, decided := declaredSource(dep); decided {
			return key
		}
	}
	return dep.source
}

// inheritedSourcesAgree reports whether every key a manifest declares both with `workspace = true`
// and without names one source in each, after inheritance, as Cargo compares them: only a
// crates.io declaration on each side is decided, and any other pair, such as two path
// dependencies whose paths are relative to different directories, is not.
func inheritedSourcesAgree(deps []manifestDep, workspaceDeps map[string]manifestDep) bool {
	inherited := map[string]bool{}
	for _, dep := range deps {
		if dep.inherited {
			inherited[dep.key] = true
		}
	}
	for _, dep := range deps {
		if dep.inherited || !inherited[dep.key] {
			continue
		}
		if directSource(dep) != "registry" || workspaceDeps[dep.key].source != "registry" {
			return false
		}
	}
	return true
}

// Each check below takes the worst verdict of every key, rather than returning at the first key
// outside the subset, so the verdict does not depend on the order Go iterates a map in.

// readPackageTable reads [package]: a name in the package name grammar, a version that is a
// semantic version, `{ workspace = true }` or absent, `package.workspace`, any `metadata`, and the
// keys packageFields names, each its value or `{ workspace = true }` for one inheritableFields
// names. Cargo refuses `publish` other than false or an empty list without a version, after
// inheritance, which packageResolved checks (`version.is_none() && publish != Some(vec![])` in
// Cargo 0.101.0 `src/workspace/parser/mod.rs`).
func readPackageTable(value any, manifest *cargoManifest) manifestVerdict {
	table, verdict := structTable(value)
	if table == nil {
		return verdict
	}
	name, isString := table["name"].(string)
	if !isString {
		return manifestMalformed
	}
	verdict = checkName(name)
	manifest.hasPackage, manifest.name, manifest.version = true, name, defaultMemberValue
	for key, field := range table {
		inherit, isTable := field.(map[string]any)
		switch {
		case key == "name", key == "metadata":
		case key == "workspace":
			manifest.workspaceKey = true
			verdict = worse(verdict, stringV(field))
		case isTable && inheritableFields[key]:
			// TomlInheritedField's deserializer requires `workspace`, and WorkspaceValue takes
			// only true, so any other table is refused. Other keys beside it are ignored by Cargo
			// and outside the subset.
			if inherit["workspace"] != true {
				return manifestMalformed
			}
			if len(inherit) != 1 {
				verdict = worse(verdict, manifestUnresolved)
				continue
			}
			manifest.inherits = append(manifest.inherits, key)
			if key == "version" {
				manifest.version, manifest.versionInherited = "", true
			}
		case key == "version":
			version, isString := field.(string)
			// Cargo trims the version before it parses it (InheritableSemverVersion).
			if version = strings.TrimSpace(version); !isString || !semverVersion(version) {
				return manifestMalformed
			}
			manifest.version = version
		case packageFields[key] == nil:
			verdict = worse(verdict, manifestUnresolved)
		default:
			verdict = worse(verdict, packageFields[key](field))
		}
	}
	manifest.edition, _ = table["edition"].(string)
	manifest.rustVersion, _ = table["rust-version"].(string)
	if _, hasVersion := table["version"]; !hasVersion {
		manifest.versionAbsent = true
		publish, present := table["publish"]
		if present && !slices.Contains(manifest.inherits, "publish") && !notPublished(publish) {
			verdict = worse(verdict, manifestUnresolved)
		}
	}
	return verdict
}

// readWorkspaceTable reads [workspace]: members and exclude as arrays of strings, a resolver, any
// `metadata`, the keys [workspace.package] may give members and [workspace.dependencies].
func readWorkspaceTable(value any, manifest *cargoManifest) manifestVerdict {
	table, verdict := structTable(value)
	if table == nil {
		return verdict
	}
	manifest.hasWorkspace = true
	for key, field := range table {
		var ok bool
		switch key {
		case "members":
			manifest.members, ok = stringList(field)
			verdict = worse(verdict, verdictOf(ok))
		case "exclude":
			manifest.exclude, ok = stringList(field)
			verdict = worse(verdict, verdictOf(ok))
		case "resolver":
			verdict = worse(verdict, resolverV(field))
		case "metadata":
		case "package":
			verdict = worse(verdict, readWorkspacePackage(field, manifest))
		case "dependencies":
			entries, isTable := field.(map[string]any)
			if !isTable {
				return manifestMalformed
			}
			manifest.workspaceDeps = make(map[string]manifestDep, len(entries))
			for key, entry := range entries {
				dep := manifestDep{key: key, pkg: key}
				verdict = worse(verdict, worse(checkName(key), readDependency(entry, &dep, true)))
				manifest.workspaceDeps[key] = dep
			}
		default:
			verdict = worse(verdict, manifestUnresolved)
		}
	}
	return verdict
}

// readWorkspacePackage reads [workspace.package]: the keys inheritableFields names, each of the
// type [package] requires.
func readWorkspacePackage(value any, manifest *cargoManifest) manifestVerdict {
	table, verdict := structTable(value)
	if table == nil {
		return verdict
	}
	manifest.workspacePackage = table
	for key, field := range table {
		switch {
		case key == "version":
			version, isString := field.(string)
			if !isString || !semverVersion(version) {
				return manifestMalformed
			}
			manifest.workspaceVersion = version
		case inheritableFields[key]:
			verdict = worse(verdict, packageFields[key](field))
		default:
			verdict = worse(verdict, manifestUnresolved)
		}
	}
	return verdict
}

// readDependencyTables reads the dependency tables of a manifest or of one [target] platform:
// dependencies, dev-dependencies and build-dependencies.
func readDependencyTables(tables map[string]any, into *[]manifestDep) manifestVerdict {
	verdict := manifestRead
	for name, kind := range dependencyTables {
		value, present := tables[name]
		if !present {
			continue
		}
		entries, isTable := value.(map[string]any)
		if !isTable {
			return manifestMalformed
		}
		for key, entry := range entries {
			dep := manifestDep{key: key, pkg: key, kind: kind}
			verdict = worse(verdict, worse(checkName(key), readDependency(entry, &dep, false)))
			// Cargo refuses an optional dev dependency.
			if dep.optional && kind == dependencyTypeDev {
				verdict = worse(verdict, manifestUnresolved)
			}
			*into = append(*into, dep)
		}
	}
	return verdict
}

// readDependency reads one dependency: a version requirement, `{ workspace = true }` with
// `features`, `optional` and `default-features`, outside [workspace.dependencies], or a table of
// `version`, `path`, `git` and one of `branch`, `tag` and `rev`, `features`, `default-features`,
// `package` and, outside [workspace.dependencies], `optional`. It needs a version, a path or a
// git URL, and not both of the last two, as Cargo requires. Any other key, `registry` and
// `artifact` included, is unresolved.
func readDependency(entry any, dep *manifestDep, inWorkspace bool) manifestVerdict {
	table, isTable := entry.(map[string]any)
	if !isTable {
		text, isString := entry.(string)
		switch {
		case isDatetime(entry):
			// Cargo reads a date or time as a table of one key it does not know, as isDatetime
			// says, and then decides on a dependency with no source.
			return manifestUnresolved
		case !isString:
			return manifestMalformed
		case !versionRequirement(text):
			return manifestUnresolved
		}
		dep.source, dep.req, dep.hasReq = "registry", text, true
		return manifestRead
	}
	verdict := manifestRead
	if workspace, inherits := table["workspace"]; inherits && !inWorkspace {
		if workspace != true {
			return manifestUnresolved
		}
		for key, value := range table {
			switch key {
			case "workspace":
			case "features":
				verdict = worse(verdict, checkDepFeatures(value))
			case "optional", "default-features":
				verdict = worse(verdict, boolV(value))
			default:
				verdict = worse(verdict, manifestUnresolved)
			}
		}
		dep.inherited, dep.pkg, dep.source = true, "", "inherited"
		dep.optional = table["optional"] == true
		return verdict
	}
	references := 0
	for key, value := range table {
		text, isString := value.(string)
		switch key {
		case "version":
			if isString && !versionRequirement(text) {
				verdict = worse(verdict, manifestUnresolved)
			}
			dep.req, dep.hasReq = text, true
		case "path":
			dep.path, dep.hasPath = text, true
		case "git":
			if isString && !gitURL(text) {
				verdict = worse(verdict, manifestUnresolved)
			}
		case "branch", "tag", "rev":
			references++
		case "package":
			if isString {
				dep.pkg, dep.renamed = text, true
				verdict = worse(verdict, checkName(text))
			}
		case "features":
			verdict = worse(verdict, checkDepFeatures(value))
			continue
		case "optional":
			if inWorkspace {
				verdict = worse(verdict, manifestUnresolved)
			}
			fallthrough
		case "default-features":
			flag, isBool := value.(bool)
			verdict = worse(verdict, verdictOf(isBool))
			dep.optional = dep.optional || key == "optional" && flag
			continue
		default:
			verdict = worse(verdict, manifestUnresolved)
			continue
		}
		verdict = worse(verdict, verdictOf(isString))
	}
	_, hasVersion := table["version"]
	git, hasGit := table["git"].(string)
	switch {
	case !hasVersion && !dep.hasPath && !hasGit, dep.hasPath && hasGit, references > 1,
		references > 0 && !hasGit:
		return worse(verdict, manifestUnresolved)
	case dep.hasPath:
		dep.source = "path " + dep.path
	case hasGit:
		dep.source, dep.git = "git "+git, git
		for _, key := range []string{"branch", "tag", "rev"} {
			if reference, present := table[key].(string); present {
				dep.source += " " + key + " " + reference
				dep.gitRef = key + " " + strconv.Quote(reference)
			}
		}
	default:
		dep.source = "registry"
	}
	return verdict
}

// checkDepFeatures checks a dependency's `features`: a list of strings, each a feature name, so
// no `/` or `dep:`, which Cargo refuses there.
func checkDepFeatures(value any) manifestVerdict {
	features, isList := stringList(value)
	if !isList {
		return manifestMalformed
	}
	for _, feature := range features {
		if !featureNameRe.MatchString(feature) {
			return manifestUnresolved
		}
	}
	return manifestRead
}

// workspaceReader reads the files of one project: a file relative to the project root, the
// directories in one, and whether the budget allows another read. root is the project's
// absolute path, which an absolute path dependency is compared with.
type workspaceReader struct {
	read func(rel string) ([]byte, error)
	list func(rel string) (names []string, links int, truncated bool, err error)
	more func() bool
	root string
	// state, when set, records why the storage checks refused a read.
	state *readerState
}

// readerState is what the storage checks of one project's reads found: the class of the first
// directory they refused, and whether the budget stopped them.
type readerState struct {
	refusal fsscan.ErrClass
	halted  bool
}

// member is one workspace member: its directory relative to the project root, as a clean
// slash-separated path, "." for the root, and its manifest.
type member struct {
	dir      string
	manifest cargoManifest
}

// workspaceResult is the members found, or why they were not.
type workspaceResult struct {
	members []member
	verdict manifestVerdict
	// stopped is set when the budget ran out, which the scan reports.
	stopped bool
}

// findMembers finds a workspace's members as find_members does. A root manifest with no
// [workspace] has itself as its only member. Otherwise each `members` pattern is expanded, then
// each member's path dependencies inside the root are members too, and so are the root's own,
// skipping a path `exclude` covers that no `members` entry starts.
func findMembers(root cargoManifest, reader workspaceReader) workspaceResult {
	if !root.hasWorkspace {
		// A root package that names its workspace root elsewhere is that workspace's member.
		if root.workspaceKey {
			return workspaceResult{verdict: manifestUnresolved}
		}
		// An inherited dependency or key needs a workspace, and Cargo refuses one without. A path
		// dependency's path is checked as a member's is, though it is no member here, and its
		// manifest is read for the package it names, as for a member's path dependency in add.
		targets := map[string]cargoManifest{".": root}
		for index, dep := range root.deps {
			if dep.inherited {
				return workspaceResult{verdict: manifestUnresolved}
			}
			if !dep.hasPath {
				continue
			}
			target, outside, ok := resolvePath(reader.root, ".", dep.path)
			if !ok || outside {
				return workspaceResult{verdict: manifestUnresolved}
			}
			found, read := targets[target]
			if !read {
				if len(targets) > maxMembers {
					return workspaceResult{verdict: manifestUnresolved}
				}
				if !reader.more() {
					return workspaceResult{verdict: manifestUnresolved, stopped: true}
				}
				data, err := reader.read(filepath.Join(filepath.FromSlash(target), cargoManifestFile))
				if err != nil {
					return workspaceResult{verdict: manifestUnresolved}
				}
				var verdict manifestVerdict
				if found, verdict = parseManifest(data); verdict != manifestRead {
					return workspaceResult{verdict: manifestUnresolved}
				}
				targets[target] = found
			}
			// A version the dependency inherits is from a workspace this table does not read. Cargo
			// reads the manifest in full (PathSource::read_package), so a key or dependency it
			// inherits, from a workspace root Cargo looks for above the dependency, and an edition
			// its rust-version is too old for, which Cargo refuses, leave the root unresolved too.
			if !found.hasPackage || found.name != dep.pkg || found.versionInherited || found.version == "" ||
				!packageResolved(found, cargoManifest{}) ||
				slices.ContainsFunc(found.deps, func(child manifestDep) bool { return child.inherited }) {
				return workspaceResult{verdict: manifestUnresolved}
			}
			dep.targetVersion, dep.libName, dep.targetDir = found.version, libNameOf(found), target
			root.deps[index] = dep
		}
		if !packageResolved(root, cargoManifest{}) {
			return workspaceResult{verdict: manifestUnresolved}
		}
		// Cargo resolves the normal and build dependencies of the root's path dependencies, which
		// are not members, so their own path dependencies that this table read are edges too.
		graph := map[string][]string{".": pathEdges(".", root.deps)}
		for dir, found := range targets {
			if dir == "." {
				continue
			}
			for _, dep := range found.deps {
				if !dep.hasPath || dep.kind == dependencyTypeDev {
					continue
				}
				if next, outside, ok := resolvePath(reader.root, dir, dep.path); ok && !outside {
					if _, read := targets[next]; read {
						graph[dir] = append(graph[dir], next)
					}
				}
			}
		}
		if pathCycle(graph) {
			return workspaceResult{verdict: manifestUnresolved}
		}
		return workspaceResult{members: []member{{dir: ".", manifest: root}}}
	}
	for _, entry := range append(slices.Clone(root.members), root.exclude...) {
		if !workspacePath(entry) {
			return workspaceResult{verdict: manifestUnresolved}
		}
	}
	finder := memberFinder{root: root, reader: reader, seen: map[string]bool{},
		excludes: prefixSet(root.exclude), memberPrefixes: prefixSet(root.members)}
	for _, pattern := range root.members {
		dirs, verdict, stopped := finder.expand(pattern)
		if stopped || verdict != manifestRead {
			return workspaceResult{verdict: worse(verdict, manifestUnresolved), stopped: stopped}
		}
		for _, dir := range dirs {
			if !finder.add(dir, false) {
				return finder.result()
			}
		}
	}
	finder.add(".", false)
	if !finder.stopped && finder.verdict == manifestRead {
		graph := make(map[string][]string, len(finder.members))
		for _, workspaceMember := range finder.members {
			graph[workspaceMember.dir] = pathEdges(workspaceMember.dir, workspaceMember.manifest.deps)
		}
		if pathCycle(graph) {
			finder.verdict = manifestUnresolved
		}
	}
	return finder.result()
}

// pathEdges returns the directories of the path dependencies in deps, declared in dir, that
// Cargo's check_cycles (src/resolver/mod.rs) follows: normal and build dependencies, in
// [target] tables too (Dependency::is_transitive), and any path dependency on dir itself, a dev
// dependency included, which this table does not read further.
func pathEdges(dir string, deps []manifestDep) []string {
	var edges []string
	for _, dep := range deps {
		if dep.hasPath && (dep.kind != dependencyTypeDev || dep.targetDir == dir) {
			edges = append(edges, dep.targetDir)
		}
	}
	return edges
}

// pathCycle reports whether graph, from a directory to the directories of its path
// dependencies, has a cycle, a directory's edge to itself included. Cargo refuses a resolve with
// one ("cyclic package dependency", check_cycles in src/resolver/mod.rs). Each directory and edge
// is visited once.
func pathCycle(graph map[string][]string) bool {
	const onPath, finished = 1, 2
	state := make(map[string]int, len(graph))
	type frame struct {
		dir  string
		next int
	}
	for start := range graph {
		if state[start] != 0 {
			continue
		}
		state[start] = onPath
		stack := []frame{{dir: start}}
		for len(stack) > 0 {
			top := &stack[len(stack)-1]
			if top.next == len(graph[top.dir]) {
				state[top.dir] = finished
				stack = stack[:len(stack)-1]
				continue
			}
			child := graph[top.dir][top.next]
			top.next++
			switch state[child] {
			case onPath:
				return true
			case 0:
				state[child] = onPath
				stack = append(stack, frame{dir: child})
			}
		}
	}
	return false
}

// memberFinder is the state of one findMembers.
type memberFinder struct {
	root    cargoManifest
	reader  workspaceReader
	seen    map[string]bool
	members []member
	// manifests is each member directory's manifest, stored before its path dependencies are
	// followed.
	manifests map[string]cargoManifest
	// reads counts the member manifests read, which the root's is not, so the cap is the same
	// whether or not a member's path dependency reaches the root before the last member.
	reads    int
	listings int
	verdict  manifestVerdict
	stopped  bool
	// excludes and memberPrefixes are the exclude and members entries, globWork the glob steps
	// taken, and lookups the entries excluded looked up.
	excludes, memberPrefixes map[string]bool
	globWork, lookups        int
}

// workspacePath reports whether a members or exclude entry is one this table compares as Cargo
// does: plain relative segments (relativePath) with no `..`, `**` or Cargo.toml segment. Cargo
// joins the entry to the root with Path::join and compares it with the member's Cargo.toml path by
// Path::starts_with, which keeps `.` segments, repeated and trailing separators and `..`, so such
// an entry is not compared as written, the glob crate refuses a `**` that is not a whole segment,
// and an exclude can match a Cargo.toml segment.
func workspacePath(entry string) bool {
	if !relativePath(entry, false) {
		return false
	}
	for segment := range strings.SplitSeq(entry, "/") {
		if strings.Contains(segment, "**") || strings.EqualFold(segment, cargoManifestFile) {
			return false
		}
	}
	return true
}

// prefixSet returns entries as a set.
func prefixSet(entries []string) map[string]bool {
	set := make(map[string]bool, len(entries))
	for _, entry := range entries {
		set[entry] = true
	}
	return set
}

// inheritedForms narrows the [workspace.package] values a member may inherit for the keys whose
// inheritance Cargo normalizes: `readme = false` is no readme to Cargo, so inheriting it fails
// (InheritableFields::readme), and a readme is inherited only as a string.
var inheritedForms = map[string]valueCheck{"readme": stringV}

// notPublished reports whether a `publish` value is one Cargo takes beside an absent version:
// false or an empty list.
func notPublished(value any) bool {
	list, isList := value.([]any)
	return value == false || isList && len(list) == 0
}

// packageResolved reports whether each key a package inherits is one workspace's [workspace.package]
// defines, which Cargo requires, in the form inheritedForms takes, and its edition and
// rust-version, its own or inherited, are ones editionAllows takes. An inherited `publish` beside
// an absent version must be one notPublished takes.
func packageResolved(manifest, workspace cargoManifest) bool {
	edition, rustVersion := manifest.edition, manifest.rustVersion
	for _, key := range manifest.inherits {
		value, defined := workspace.workspacePackage[key]
		if !defined || inheritedForms[key] != nil && inheritedForms[key](value) != manifestRead {
			return false
		}
		switch key {
		case "publish":
			if manifest.versionAbsent && !notPublished(value) {
				return false
			}
		case "edition":
			edition, _ = value.(string)
		case "rust-version":
			rustVersion, _ = value.(string)
		}
	}
	return editionAllows(edition, rustVersion)
}

func (finder *memberFinder) result() workspaceResult {
	if finder.stopped || finder.verdict != manifestRead {
		return workspaceResult{verdict: worse(finder.verdict, manifestUnresolved), stopped: finder.stopped}
	}
	return workspaceResult{members: finder.members}
}

// add makes the manifest in dir a member, as find_path_deps does, and follows its path
// dependencies. It reports false once the search cannot go on.
func (finder *memberFinder) add(dir string, pathDep bool) bool {
	if finder.seen[dir] {
		return true
	}
	excluded, ok := finder.excluded(dir)
	if !ok {
		return false
	}
	if excluded {
		return true
	}
	finder.seen[dir] = true
	manifest := finder.root
	if dir != "." {
		finder.reads++
		if finder.reads > maxMembers {
			finder.verdict = manifestUnresolved
			return false
		}
		if !finder.reader.more() {
			finder.stopped = true
			return false
		}
		data, err := finder.reader.read(filepath.Join(filepath.FromSlash(dir), cargoManifestFile))
		if err != nil {
			finder.verdict = manifestUnresolved
			return false
		}
		var verdict manifestVerdict
		manifest, verdict = parseManifest(data)
		if verdict != manifestRead || manifest.hasWorkspace || manifest.workspaceKey {
			finder.verdict = manifestUnresolved
			return false
		}
	}
	if finder.manifests == nil {
		finder.manifests = map[string]cargoManifest{}
	}
	finder.manifests[dir] = manifest
	if !manifest.hasPackage {
		return true
	}
	if !packageResolved(manifest, finder.root) {
		finder.verdict = manifestUnresolved
		return false
	}
	for index, dep := range manifest.deps {
		if dep.inherited {
			inherited, found := finder.root.workspaceDeps[dep.key]
			if !found {
				finder.verdict = manifestUnresolved
				return false
			}
			dep.pkg, dep.path, dep.hasPath = inherited.pkg, inherited.path, inherited.hasPath
			dep.req, dep.hasReq, dep.git, dep.gitRef = inherited.req, inherited.hasReq, inherited.git, inherited.gitRef
			dep.renamed = inherited.renamed
			manifest.deps[index] = dep
		}
	}
	if !inheritedSourcesAgree(manifest.deps, finder.root.workspaceDeps) {
		finder.verdict = manifestUnresolved
		return false
	}
	for index, dep := range manifest.deps {
		base := dir
		if dep.inherited {
			base = "."
		}
		if !dep.hasPath {
			continue
		}
		// Cargo makes a path dependency outside the root a member when its own manifest names this
		// root with `package.workspace` (find_path_deps and find_root), which this table does not
		// read, so the members are not established.
		target, outside, ok := resolvePath(finder.reader.root, base, dep.path)
		if !ok || outside {
			finder.verdict = manifestUnresolved
			return false
		}
		if !finder.add(target, true) {
			return false
		}
		// Cargo resolves a path dependency to the package in that directory's manifest
		// (PathSource), so it names that package and selects only its version. One whose
		// directory is excluded is read by Cargo and not by this table, and one whose directory
		// has no package, or a package of another name, is one Cargo refuses.
		found, read := finder.manifests[target]
		if !read || !found.hasPackage || found.name != dep.pkg {
			finder.verdict = manifestUnresolved
			return false
		}
		dep.targetVersion, dep.libName, dep.targetDir = found.version, libNameOf(found), target
		if found.versionInherited {
			dep.targetVersion = finder.root.workspaceVersion
		}
		if dep.targetVersion == "" {
			finder.verdict = manifestUnresolved
			return false
		}
		manifest.deps[index] = dep
	}
	finder.members = append(finder.members, member{dir: dir, manifest: manifest})
	return true
}

// libNameOf is the name of a package's library as Cargo names its target: `lib.name`, or the
// package name with `-` replaced by `_`.
func libNameOf(manifest cargoManifest) string {
	if manifest.libName != "" {
		return manifest.libName
	}
	return strings.ReplaceAll(manifest.name, "-", "_")
}

// resolvePath returns a path dependency's directory relative to the project root, as a clean
// slash-separated path, lexically as normalize_path does, or reports it outside the root. Cargo
// makes an outside path a workspace member only when its manifest names the workspace root with
// `package.workspace`, which needs that manifest read. A path that is not plain relative segments (relativePath, `..`
// allowed) is not resolved, nor is one whose `..` segments go above the filesystem root, where
// normalize_path stops, nor one that leaves the root and comes back into it, which Cargo
// compares by the root's absolute path. The comparison folds case, so a path that may come back
// into the root on a case-insensitive filesystem is not resolved either.
func resolvePath(root, base, path string) (dir string, outside, ok bool) {
	if !relativePath(path, true) {
		return "", false, false
	}
	depth, lowest := 0, 0
	if base != "." {
		depth = strings.Count(base, "/") + 1
	}
	rootName := filepath.Base(root)
	for segment := range strings.SplitSeq(path, "/") {
		switch {
		case segment == "..":
			depth--
			lowest = min(lowest, depth)
		case depth == -1 && (root == "" || strings.EqualFold(segment, rootName)):
			// In the root's parent, the root's own name goes back into it.
			return "", false, false
		default:
			depth++
		}
	}
	if lowest == 0 {
		return path2slash(base, path), false, true
	}
	if root == "" {
		// With no root to compare, only a path that stays in the root's parent is decided.
		if lowest < -1 {
			return "", false, false
		}
		return "", true, true
	}
	// The root's own depth below the filesystem root bounds how far `..` may go.
	rootPath := filepath.Clean(root)
	parts := strings.FieldsFunc(rootPath[len(filepath.VolumeName(rootPath)):], func(char rune) bool {
		return char == filepath.Separator || char == '/'
	})
	if -lowest > len(parts) {
		return "", false, false
	}
	joined := filepath.Clean(filepath.Join(rootPath, filepath.FromSlash(base), filepath.FromSlash(path)))
	if strings.EqualFold(joined, rootPath) ||
		len(joined) > len(rootPath) && strings.EqualFold(joined[:len(rootPath)+1], rootPath+string(filepath.Separator)) {
		return "", false, false
	}
	return "", true, true
}

// path2slash joins a slash-separated directory and a relative path and cleans the result.
func path2slash(base, path string) string {
	return filepath.ToSlash(filepath.Clean(filepath.Join(filepath.FromSlash(base), filepath.FromSlash(path))))
}

// excluded reports whether `exclude` covers dir and no `members` entry, as written, starts it,
// comparing whole path components as Path::starts_with does. Each of dir's leading paths, itself
// included, is looked up, and each lookup hashes the whole leading path, so the bytes hashed count
// toward the glob work bound, and the budget is checked every excludedCheckEvery bytes. It reports
// false in ok once the search cannot go on: past the bound the workspace is unresolved, and a
// stopped budget stops the search.
func (finder *memberFinder) excluded(dir string) (excluded, ok bool) {
	covered := func(prefixes map[string]bool) (bool, bool) {
		if len(prefixes) == 0 {
			return false, true
		}
		for prefix := dir; ; {
			finder.lookups++
			before := finder.globWork
			finder.globWork += len(prefix) + 1
			if finder.globWork > maxGlobWork {
				finder.verdict = manifestUnresolved
				return false, false
			}
			if before/excludedCheckEvery != finder.globWork/excludedCheckEvery && !finder.reader.more() {
				finder.stopped = true
				return false, false
			}
			if prefixes[prefix] {
				return true, true
			}
			slash := strings.LastIndexByte(prefix, '/')
			if slash < 0 {
				return false, true
			}
			prefix = prefix[:slash]
		}
	}
	inExclude, ok := covered(finder.excludes)
	if !ok || !inExclude {
		return false, ok
	}
	inMembers, ok := covered(finder.memberPrefixes)
	return !inMembers, ok
}

// expand returns the directories a `members` pattern names, as members_paths does with the glob
// crate: a component with `*` or `?` matches the names of the directories in its parent, `*`
// matching a leading dot too, and a pattern with neither names one path. A pattern workspacePath
// refuses, a character class or `{`, no match, a link among the directories a component could
// match, or a listing past its cap is not resolved: Cargo either refuses the
// workspace or reads it in a way this table does not follow.
func (finder *memberFinder) expand(pattern string) ([]string, manifestVerdict, bool) {
	if !workspacePath(pattern) || strings.ContainsAny(pattern, "[]{}") {
		return nil, manifestUnresolved, false
	}
	dirs := []string{"."}
	wildcard := false
	for component := range strings.SplitSeq(pattern, "/") {
		if !strings.ContainsAny(component, "*?") && wildcard {
			kept, verdict, stopped := finder.existing(dirs, component)
			if stopped || verdict != manifestRead {
				return nil, verdict, stopped
			}
			dirs = kept
			continue
		}
		if !strings.ContainsAny(component, "*?") {
			// Each join copies the path, so its bytes count toward the bound as glob steps do.
			for index, dir := range dirs {
				finder.globWork += len(dir) + len(component) + 1
				if finder.globWork > maxGlobWork {
					return nil, manifestUnresolved, false
				}
				dirs[index] = joinSlash(dir, component)
			}
			continue
		}
		wildcard = true
		var next []string
		for _, dir := range dirs {
			names, verdict, stopped := finder.listDir(dir)
			if stopped || verdict != manifestRead {
				return nil, verdict, stopped
			}
			for _, name := range names {
				finder.globWork += (len(component) + 1) * (len(name) + 1)
				if finder.globWork > maxGlobWork {
					return nil, manifestUnresolved, false
				}
				if globMatch(component, name) {
					// The join copies the path, so its bytes count as a literal join's do.
					finder.globWork += len(dir) + len(name) + 1
					if finder.globWork > maxGlobWork {
						return nil, manifestUnresolved, false
					}
					next = append(next, joinSlash(dir, name))
				}
			}
		}
		dirs = next
	}
	if wildcard && len(dirs) == 0 {
		return nil, manifestUnresolved, false
	}
	return dirs, manifestRead, false
}

// listDir lists the directories in dir, one of at most maxMemberListings for the workspace, after
// the budget allows it. A link beside them, a listing past its cap or one that fails is
// unresolved.
func (finder *memberFinder) listDir(dir string) ([]string, manifestVerdict, bool) {
	finder.listings++
	if finder.listings > maxMemberListings {
		return nil, manifestUnresolved, false
	}
	if !finder.reader.more() {
		return nil, manifestRead, true
	}
	names, links, truncated, err := finder.reader.list(filepath.FromSlash(dir))
	if err != nil || links > 0 || truncated {
		return nil, manifestUnresolved, false
	}
	return names, manifestRead, false
}

// existing joins a literal component after a wildcard to each of dirs that has a directory of
// that name, as the glob crate yields only paths that exist and Cargo keeps only directories
// (members_paths), and drops the others. A listed name that differs from the component only in
// case, which a case-insensitive filesystem opens as the component, or a component that is not
// ASCII, which such a filesystem may also normalize, is unresolved when no name is the component
// as written.
func (finder *memberFinder) existing(dirs []string, component string) ([]string, manifestVerdict, bool) {
	var kept []string
	for _, dir := range dirs {
		names, verdict, stopped := finder.listDir(dir)
		if stopped || verdict != manifestRead {
			return nil, verdict, stopped
		}
		found, folded := false, false
		for _, name := range names {
			finder.globWork += len(name) + 1
			if finder.globWork > maxGlobWork {
				return nil, manifestUnresolved, false
			}
			found = found || name == component
			folded = folded || strings.EqualFold(name, component)
		}
		switch {
		case found:
			finder.globWork += len(dir) + len(component) + 1
			if finder.globWork > maxGlobWork {
				return nil, manifestUnresolved, false
			}
			kept = append(kept, joinSlash(dir, component))
		case folded || !isASCII(component):
			return nil, manifestUnresolved, false
		}
	}
	return kept, manifestRead, false
}

// joinSlash joins a slash-separated directory and a name.
func joinSlash(dir, name string) string {
	if dir == "." {
		return name
	}
	return dir + "/" + name
}

// globMatch reports whether name matches a component of `*` (any run of characters) and `?` (one
// character) and literal characters, case-sensitively, as the glob crate's default options do.
func globMatch(pattern, name string) bool {
	nameRunes := []rune(name)
	// matches[i] is whether the pattern so far matches the first i characters of the name. The
	// two rows are reused for each pattern character.
	matches := make([]bool, len(nameRunes)+1)
	next := make([]bool, len(nameRunes)+1)
	matches[0] = true
	for _, char := range pattern {
		clear(next)
		switch char {
		case '*':
			next[0] = matches[0]
			for index := 1; index <= len(nameRunes); index++ {
				next[index] = next[index-1] || matches[index]
			}
		default:
			for index := 1; index <= len(nameRunes); index++ {
				next[index] = matches[index-1] && (char == '?' || char == nameRunes[index-1])
			}
		}
		matches, next = next, matches
	}
	return matches[len(nameRunes)]
}
