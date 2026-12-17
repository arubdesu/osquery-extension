package rust_packages

import (
	"path/filepath"
	"slices"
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
	// pattern character matched against one name character or one byte copied to join a literal
	// component to a directory, so a crafted pattern cannot hold the scan between budget checks.
	maxGlobWork = 1 << 24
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
}

// workspaceDep is one [workspace.dependencies] entry: the package it names and its path.
type workspaceDep struct {
	pkg     string
	path    string
	hasPath bool
}

// cargoManifest is what this table reads of a Cargo.toml.
type cargoManifest struct {
	// hasPackage is set for a manifest with [package] (or its old name, [project]), whose name
	// and version are read. versionInherited is set for `version.workspace = true`, and an absent
	// version is defaultMemberValue.
	hasPackage       bool
	name, version    string
	versionInherited bool
	// workspaceKey is set when [package] names its workspace root (`package.workspace`).
	workspaceKey bool
	// hasWorkspace is set for a manifest with [workspace], whose members, exclude, inherited
	// version and dependencies are read.
	hasWorkspace     bool
	members, exclude []string
	workspaceVersion string
	workspaceDeps    map[string]workspaceDep
	deps             []manifestDep
}

// parseManifest reads a Cargo.toml. A TOML error or a value of a type Cargo's deserializer
// refuses is manifestMalformed, and a value whose effect this table does not resolve, such as a
// path base or an unstable dependency kind, is manifestUnresolved.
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
	packageValue, present := document["package"]
	if project, both := document["project"]; present && both {
		// Cargo deserializes both and reads [package], so [project] must have its types too, though
		// only the table Cargo reads needs a name.
		verdict = worse(verdict, readPackageTable(project, &cargoManifest{}, false))
	} else if !present {
		packageValue, present = project, both
	}
	if present {
		verdict = worse(verdict, readPackageTable(packageValue, &manifest, true))
	}
	if value, present := document["workspace"]; present {
		verdict = worse(verdict, readWorkspaceTable(value, &manifest))
	}
	switch {
	case !manifest.hasPackage && !manifest.hasWorkspace:
		return manifest, manifestMalformed
	// Cargo refuses `package.workspace` beside [workspace].
	case manifest.hasWorkspace && manifest.workspaceKey:
		return manifest, manifestMalformed
	}
	// A virtual manifest may not have dependency tables (requires_package).
	if !manifest.hasPackage {
		for _, name := range []string{"dependencies", "dev-dependencies", "dev_dependencies",
			"build-dependencies", "build_dependencies", "target"} {
			if _, present := document[name]; present {
				return manifest, manifestMalformed
			}
		}
	}
	verdict = worse(verdict, readDependencyTables(document, &manifest.deps))
	if targets, present := document["target"]; present {
		platforms, isTable := targets.(map[string]any)
		if !isTable {
			return manifest, manifestMalformed
		}
		for _, platform := range platforms {
			tables, isTable := platform.(map[string]any)
			if !isTable {
				return manifest, manifestMalformed
			}
			verdict = worse(verdict, readDependencyTables(tables, &manifest.deps))
		}
	}
	return manifest, worse(verdict, checkManifest(document, manifest.deps))
}

// readPackageTable reads [package]: a name in the package name grammar, required when
// requireName is set, and a version that is a semantic version, `{ workspace = true }` or absent.
func readPackageTable(value any, manifest *cargoManifest, requireName bool) manifestVerdict {
	table, isTable := value.(map[string]any)
	if !isTable {
		return manifestMalformed
	}
	verdict := manifestRead
	nameValue, named := table["name"]
	name, isString := nameValue.(string)
	switch {
	case named && !isString, !named && requireName:
		return manifestMalformed
	case named:
		if verdict = checkName(name); verdict == manifestMalformed {
			return verdict
		}
	}
	manifest.hasPackage, manifest.name, manifest.version = true, name, defaultMemberValue
	switch version := table["version"].(type) {
	case nil:
	case string:
		// Cargo trims the version before it parses it (InheritableSemverVersion).
		version = strings.TrimSpace(version)
		if !semverVersion(version) {
			return manifestMalformed
		}
		manifest.version = version
	case map[string]any:
		if inherit, isBool := version["workspace"].(bool); !isBool || !inherit {
			return manifestMalformed
		}
		manifest.version, manifest.versionInherited = "", true
	default:
		return manifestMalformed
	}
	_, manifest.workspaceKey = table["workspace"]
	return verdict
}

// readWorkspaceTable reads [workspace]: members and exclude as arrays of strings, the inherited
// version and the inherited dependencies.
func readWorkspaceTable(value any, manifest *cargoManifest) manifestVerdict {
	table, isTable := value.(map[string]any)
	if !isTable {
		return manifestMalformed
	}
	manifest.hasWorkspace = true
	var membersOK, excludeOK bool
	manifest.members, membersOK = stringList(table["members"])
	manifest.exclude, excludeOK = stringList(table["exclude"])
	if !membersOK || !excludeOK {
		return manifestMalformed
	}
	if inheritable, present := table["package"]; present {
		fields, isTable := inheritable.(map[string]any)
		if !isTable {
			return manifestMalformed
		}
		switch version := fields["version"].(type) {
		case nil:
		case string:
			if !semverVersion(version) {
				return manifestMalformed
			}
			manifest.workspaceVersion = version
		default:
			return manifestMalformed
		}
	}
	dependencies, present := table["dependencies"]
	if !present {
		return manifestRead
	}
	entries, isTable := dependencies.(map[string]any)
	if !isTable {
		return manifestMalformed
	}
	manifest.workspaceDeps = make(map[string]workspaceDep, len(entries))
	verdict := manifestRead
	for key, entry := range entries {
		dep := manifestDep{key: key}
		verdict = worse(verdict, checkName(key))
		switch typed := entry.(type) {
		case string:
			dep.pkg = key
			if !versionRequirement(typed) {
				verdict = worse(verdict, manifestUnresolved)
			}
		case map[string]any:
			verdict = worse(verdict, readDetailedDep(typed, &dep))
			// Cargo refuses an optional or public workspace dependency.
			if typed["optional"] == true || typed["public"] == true {
				return manifestMalformed
			}
		default:
			return manifestMalformed
		}
		manifest.workspaceDeps[key] = workspaceDep{pkg: dep.pkg, path: dep.path, hasPath: dep.hasPath}
	}
	return verdict
}

// readDependencyTables reads the dependency tables of a manifest or of one [target] platform:
// dependencies, dev-dependencies and build-dependencies, each read in place of its old
// underscored name when both are present, as Cargo reads them. Cargo deserializes both, so the
// one it does not read must have the types it requires too.
func readDependencyTables(tables map[string]any, into *[]manifestDep) manifestVerdict {
	verdict := manifestRead
	for _, kinds := range []struct {
		names []string
		kind  string
	}{
		{[]string{"dependencies"}, dependencyTypeProd},
		{[]string{"dev-dependencies", "dev_dependencies"}, dependencyTypeDev},
		{[]string{"build-dependencies", "build_dependencies"}, dependencyTypeBuild},
	} {
		read := false
		for _, name := range kinds.names {
			value, present := tables[name]
			if !present {
				continue
			}
			if read {
				var ignored []manifestDep
				verdict = worse(verdict, readDependencyTable(value, kinds.kind, &ignored))
				continue
			}
			verdict, read = worse(verdict, readDependencyTable(value, kinds.kind, into)), true
		}
	}
	return verdict
}

// readDependencyTable reads one dependency table. An entry is a version string, a table with
// `workspace = true`, which inherits from [workspace.dependencies], or a detailed table.
func readDependencyTable(value any, kind string, into *[]manifestDep) manifestVerdict {
	entries, isTable := value.(map[string]any)
	if !isTable {
		return manifestMalformed
	}
	verdict := manifestRead
	for key, entry := range entries {
		dep := manifestDep{key: key, pkg: key, kind: kind}
		verdict = worse(verdict, checkName(key))
		switch typed := entry.(type) {
		case string:
			if !versionRequirement(typed) {
				verdict = worse(verdict, manifestUnresolved)
			}
		case map[string]any:
			workspace, inheritsKey := typed["workspace"]
			inherit, isBool := workspace.(bool)
			switch {
			case inheritsKey && !isBool:
				// Cargo reads it as a detailed dependency whose source this table does not follow.
				verdict = worse(verdict, manifestUnresolved)
				if !fieldTypesOK(typed, detailedFields) {
					return manifestMalformed
				}
			case isBool && !inherit:
				return manifestMalformed
			case isBool:
				// Cargo refuses `builtin` beside `workspace = true`.
				if _, builtin := typed["builtin"]; builtin || !fieldTypesOK(typed, inheritedFields) {
					return manifestMalformed
				}
				dep.inherited, dep.pkg = true, ""
				dep.optional, _ = optionalBool(typed["optional"])
			default:
				verdict = worse(verdict, readDetailedDep(typed, &dep))
			}
		default:
			return manifestMalformed
		}
		// Cargo refuses an optional dev dependency.
		if dep.optional && kind == dependencyTypeDev {
			verdict = worse(verdict, manifestUnresolved)
		}
		*into = append(*into, dep)
	}
	return verdict
}

// readDetailedDep reads a detailed dependency's package, optional and path keys. A path base, a
// path beside a git repository, and the unstable builtin and artifact keys are not resolved.
func readDetailedDep(table map[string]any, dep *manifestDep) manifestVerdict {
	dep.pkg = dep.key
	verdict := manifestRead
	if !fieldTypesOK(table, detailedFields) {
		return manifestMalformed
	}
	verdict = worse(verdict, checkDetailedValues(table))
	if verdict == manifestMalformed {
		return verdict
	}
	if value, present := table["package"]; present {
		name, isString := value.(string)
		if !isString {
			return manifestMalformed
		}
		dep.pkg = name
	}
	optional, ok := optionalBool(table["optional"])
	if !ok {
		return manifestMalformed
	}
	dep.optional = optional
	if value, present := table["path"]; present {
		path, isString := value.(string)
		if !isString {
			return manifestMalformed
		}
		dep.path, dep.hasPath = path, true
		if _, git := table["git"]; git {
			verdict = worse(verdict, manifestUnresolved)
		}
	}
	for _, unresolved := range []string{"base", "builtin", "artifact"} {
		if _, present := table[unresolved]; present {
			verdict = worse(verdict, manifestUnresolved)
		}
	}
	return verdict
}

// fieldType is the type Cargo's deserializer requires of a dependency key.
type fieldType int

const (
	fieldString fieldType = iota
	fieldBool
	fieldStrings
	fieldStringOrStrings
	fieldTrue
)

// detailedFields and inheritedFields are the keys of TomlDetailedDependency and
// TomlInheritedDependency in crates/cargo-util-schemas/src/manifest/mod.rs and their types. Other
// keys are any value, as Cargo only warns about them.
var (
	detailedFields = map[string]fieldType{
		"version": fieldString, "registry": fieldString, "registry-index": fieldString,
		"path": fieldString, "base": fieldString, "git": fieldString, "branch": fieldString,
		"tag": fieldString, "rev": fieldString, "builtin": fieldTrue, "features": fieldStrings,
		"optional": fieldBool, "default-features": fieldBool, "default_features": fieldBool,
		"package": fieldString, "public": fieldBool, "artifact": fieldStringOrStrings,
		"lib": fieldBool, "target": fieldString,
	}
	inheritedFields = map[string]fieldType{
		"workspace": fieldBool, "features": fieldStrings, "default-features": fieldBool,
		"default_features": fieldBool, "optional": fieldBool, "public": fieldBool,
	}
)

// fieldTypesOK reports whether each key of a dependency table that fields names has the type
// Cargo requires.
func fieldTypesOK(table map[string]any, fields map[string]fieldType) bool {
	for key, value := range table {
		want, known := fields[key]
		if !known {
			continue
		}
		ok := false
		switch want {
		case fieldString:
			_, ok = value.(string)
		case fieldBool:
			_, ok = value.(bool)
		case fieldTrue:
			ok = value == true
		case fieldStrings:
			_, ok = stringList(value)
		case fieldStringOrStrings:
			_, isString := value.(string)
			_, isList := stringList(value)
			ok = isString || isList
		}
		if !ok {
			return false
		}
	}
	return true
}

// optionalBool returns a value that is a boolean or absent, and reports whether it is one.
func optionalBool(value any) (bool, bool) {
	if value == nil {
		return false, true
	}
	flag, ok := value.(bool)
	return flag, ok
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
		// An inherited dependency needs a workspace, and Cargo refuses one without.
		for _, dep := range root.deps {
			if dep.inherited {
				return workspaceResult{verdict: manifestUnresolved}
			}
		}
		return workspaceResult{members: []member{{dir: ".", manifest: root}}}
	}
	for _, entry := range append(slices.Clone(root.members), root.exclude...) {
		if !plainWorkspacePath(entry) {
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
	return finder.result()
}

// memberFinder is the state of one findMembers.
type memberFinder struct {
	root     cargoManifest
	reader   workspaceReader
	seen     map[string]bool
	members  []member
	listings int
	verdict  manifestVerdict
	stopped  bool
	// excludes and memberPrefixes are the exclude and members entries as clean slash-separated
	// paths, and globWork the glob steps taken.
	excludes, memberPrefixes map[string]bool
	globWork                 int
}

// plainWorkspacePath reports whether a members or exclude entry is a relative path whose clean
// form Cargo compares as this table does. Cargo joins the entry to the root with Path::join, which
// an absolute, root-relative or drive path replaces or changes, and compares it with
// Path::starts_with, which does not resolve `..`, and it compares an exclude with the member's
// Cargo.toml path, so a Cargo.toml component can match. The glob crate refuses a `**` that is not
// a whole component and a run of three `*`, and a backslash is a separator only on Windows. An
// entry with any of those is not resolved.
func plainWorkspacePath(entry string) bool {
	native := filepath.FromSlash(entry)
	switch {
	case strings.HasPrefix(entry, "/"), strings.ContainsRune(entry, '\\'), filepath.IsAbs(native),
		filepath.VolumeName(native) != "", len(entry) >= 2 && entry[1] == ':':
		return false
	}
	for component := range strings.SplitSeq(entry, "/") {
		if component == ".." || strings.Contains(component, "**") ||
			strings.EqualFold(component, cargoManifestFile) {
			return false
		}
	}
	return true
}

// prefixSet returns paths as clean slash-separated paths.
func prefixSet(entries []string) map[string]bool {
	set := make(map[string]bool, len(entries))
	for _, entry := range entries {
		set[filepath.ToSlash(filepath.Clean(filepath.FromSlash(entry)))] = true
	}
	return set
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
	if pathDep && (dir == ".." || strings.HasPrefix(dir, "../")) {
		return true
	}
	if finder.excluded(dir) {
		return true
	}
	finder.seen[dir] = true
	manifest := finder.root
	if dir != "." {
		if len(finder.seen) > maxMembers {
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
	if !manifest.hasPackage {
		return true
	}
	for index, dep := range manifest.deps {
		base := dir
		if dep.inherited {
			inherited, found := finder.root.workspaceDeps[dep.key]
			if !found {
				finder.verdict = manifestUnresolved
				return false
			}
			dep.pkg, dep.path, dep.hasPath, base = inherited.pkg, inherited.path, inherited.hasPath, "."
			manifest.deps[index] = dep
		}
		if !dep.hasPath {
			continue
		}
		target, ok := finder.resolve(base, dep.path)
		if !ok {
			finder.verdict = manifestUnresolved
			return false
		}
		if !finder.add(target, true) {
			return false
		}
	}
	finder.members = append(finder.members, member{dir: dir, manifest: manifest})
	return true
}

// resolve returns a path dependency's directory relative to the project root, as a clean
// slash-separated path, lexically as normalize_path does. An absolute path is made relative to
// the project's absolute path.
func (finder *memberFinder) resolve(base, path string) (string, bool) {
	native := filepath.FromSlash(path)
	if filepath.IsAbs(native) {
		rel, err := filepath.Rel(finder.reader.root, native)
		if err != nil {
			return "", false
		}
		return filepath.ToSlash(filepath.Clean(rel)), true
	}
	return filepath.ToSlash(filepath.Clean(filepath.Join(filepath.FromSlash(base), native))), true
}

// excluded reports whether `exclude` covers dir and no `members` entry, as written, starts it,
// comparing whole path components as Path::starts_with does.
func (finder *memberFinder) excluded(dir string) bool {
	// Each of dir's leading paths, itself included, is looked up, so the work is its depth.
	covered := func(prefixes map[string]bool) bool {
		if prefixes["."] {
			return true
		}
		for prefix := dir; ; {
			if prefixes[prefix] {
				return true
			}
			slash := strings.LastIndexByte(prefix, '/')
			if slash < 0 {
				return false
			}
			prefix = prefix[:slash]
		}
	}
	return covered(finder.excludes) && !covered(finder.memberPrefixes)
}

// expand returns the directories a `members` pattern names, as members_paths does with the glob
// crate: a component with `*` or `?` matches the names of the directories in its parent, `*`
// matching a leading dot too, and a pattern with neither names one path. A pattern with no
// match, `**`, a character class, `..`, an absolute path, a link among the directories a
// component could match, or a listing past its cap is not resolved: Cargo either refuses the
// workspace or reads it in a way this table does not follow.
func (finder *memberFinder) expand(pattern string) ([]string, manifestVerdict, bool) {
	native := filepath.FromSlash(pattern)
	if pattern == "" || filepath.IsAbs(native) || strings.ContainsAny(pattern, "[]{}\\") {
		return nil, manifestUnresolved, false
	}
	dirs := []string{"."}
	wildcard := false
	for _, component := range strings.FieldsFunc(filepath.ToSlash(native), func(char rune) bool {
		return char == '/'
	}) {
		switch {
		case component == ".":
			continue
		case component == ".." || component == "**":
			return nil, manifestUnresolved, false
		case !strings.ContainsAny(component, "*?"):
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
			for _, name := range names {
				finder.globWork += (len(component) + 1) * (len(name) + 1)
				if finder.globWork > maxGlobWork {
					return nil, manifestUnresolved, false
				}
				if globMatch(component, name) {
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
