package rust_packages

import (
	"fmt"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"sort"
	"strconv"
	"strings"
	"testing"

	"github.com/osquery/osquery-go/plugin/table"

	"github.com/macadmins/osquery-extension/pkg/fsscan"
	"github.com/macadmins/osquery-extension/pkg/projectscan"
	"github.com/macadmins/osquery-extension/pkg/testutil"
)

// memoryReader reads a project from a map of slash-separated paths to contents. links names the
// directories whose listing has a link, and budget is how many reads and listings are allowed.
func memoryReader(files map[string]string, links map[string]bool, budget int) workspaceReader {
	return workspaceReader{
		read: func(rel string) ([]byte, error) {
			content, found := files[filepath.ToSlash(rel)]
			if !found {
				return nil, fs.ErrNotExist
			}
			return []byte(content), nil
		},
		list: func(rel string) ([]string, int, bool, error) {
			dir := filepath.ToSlash(rel)
			prefix := dir + "/"
			if dir == "." {
				prefix = ""
			}
			seen := map[string]bool{}
			for path := range files {
				rest, found := strings.CutPrefix(path, prefix)
				if !found {
					continue
				}
				if name, _, nested := strings.Cut(rest, "/"); nested {
					seen[name] = true
				}
			}
			var names []string
			for name := range seen {
				names = append(names, name)
			}
			sort.Strings(names)
			linked := 0
			if links[dir] {
				linked = 1
			}
			return names, linked, false, nil
		},
		more: func() bool {
			budget--
			return budget >= 0
		},
		root: "/home/alice/project",
	}
}

// directoryReader reads a project from a directory on disk.
func directoryReader(root string) workspaceReader {
	return workspaceReader{
		read: func(rel string) ([]byte, error) { return os.ReadFile(filepath.Join(root, rel)) },
		list: func(rel string) ([]string, int, bool, error) {
			entries, err := os.ReadDir(filepath.Join(root, rel))
			var names []string
			for _, entry := range entries {
				if entry.IsDir() {
					names = append(names, entry.Name())
				}
			}
			return names, 0, false, err
		},
		more: func() bool { return true },
		root: root,
	}
}

// related parses a lock file, relates it to the manifests the reader has, and returns the
// result, with "<name>@<version>" mapped to "<relationship>/<dependency type>" for each listed
// entry.
func related(t *testing.T, lockData string, reader workspaceReader) (parseResult, map[string]string) {
	t.Helper()
	lock := parseCargo([]byte(lockData))
	if lock.Malformed {
		t.Fatalf("lock file malformed")
	}
	manifest, err := reader.read(cargoManifestFile)
	manifestFile := parseResult{manifestData: manifest, manifestPresent: err == nil}
	relate(&lock, manifestFile, reader)
	out := map[string]string{}
	for _, entry := range lock.Entries {
		if !lock.related || !entry.member {
			out[entry.Name+"@"+entry.Version] = entry.Relationship + "/" + entry.DependencyType
		}
	}
	return lock, out
}

// lockPackage is a lock file package record with a source when source is set, and edges.
func lockPackage(name, version, source string, edges ...string) string {
	record := "[[package]]\nname = \"" + name + "\"\nversion = \"" + version + "\"\n"
	if source != "" {
		record += "source = \"" + source + "\"\n"
	}
	if len(edges) > 0 {
		record += "dependencies = [\n \"" + strings.Join(edges, "\",\n \"") + "\",\n]\n"
	}
	return record + "\n"
}

// TestManifestReading: the tables and keys a manifest declares dependencies in, as Cargo reads
// them, and what Cargo refuses or this table does not resolve.
func TestManifestReading(t *testing.T) {
	manifest, verdict := parseManifest([]byte(`[package]
name = "app"
version.workspace = true

[dependencies]
serde = "1"
json = { package = "serde_json", version = "1", optional = true }
local = { path = "../local" }
shared.workspace = true

[dev-dependencies]
tempfile = "3"

[build-dependencies]
cc = "1"

[target.'cfg(unix)'.dependencies]
libc = "0.2"

[target.'cfg(windows)'.build-dependencies]
winres = "0.1"

[workspace]
members = ["crates/*"]
exclude = ["crates/old"]
package = { version = "2.1.0" }
dependencies = { shared = { path = "shared", package = "shared-core" } }
`))
	if verdict != manifestRead || !manifest.hasPackage || manifest.name != "app" ||
		!manifest.versionInherited || manifest.workspaceVersion != "2.1.0" || !manifest.hasWorkspace ||
		strings.Join(manifest.members, ",") != "crates/*" || strings.Join(manifest.exclude, ",") != "crates/old" ||
		manifest.workspaceDeps["shared"].pkg != "shared-core" || manifest.workspaceDeps["shared"].path != "shared" {
		t.Fatalf("manifest = %+v, verdict = %d", manifest, verdict)
	}
	got := map[string]string{}
	for _, dep := range manifest.deps {
		got[dep.key] = dep.pkg + " " + dep.kind
		if dep.optional {
			got[dep.key] += " optional"
		}
		if dep.inherited {
			got[dep.key] += " inherited"
		}
		if dep.hasPath {
			got[dep.key] += " " + dep.path
		}
	}
	want := map[string]string{
		"serde": "serde prod", "json": "serde_json prod optional", "local": "local prod ../local",
		"shared": " prod inherited", "tempfile": "tempfile dev", "cc": "cc build", "libc": "libc prod",
		"winres": "winres build",
	}
	if len(got) != len(want) {
		t.Errorf("deps = %v, want %v", got, want)
	}
	for key, value := range want {
		if got[key] != value {
			t.Errorf("%s = %q, want %q", key, got[key], value)
		}
	}
	// Cargo trims the package version before it parses it.
	if manifest, verdict := parseManifest([]byte("[package]\nname = \"a\"\nversion = \" 1.0.0 \"\n")); verdict != manifestRead ||
		manifest.version != "1.0.0" {
		t.Errorf("a padded version = %+v, %d, want 1.0.0", manifest, verdict)
	}
	if manifest, verdict := parseManifest([]byte("[project]\nname = \"old\"\n")); verdict != manifestRead ||
		manifest.name != "old" || manifest.version != defaultMemberValue {
		t.Errorf("[project] = %+v, %d, want read as [package] with the default version", manifest, verdict)
	}
	for name, malformed := range map[string]string{
		"not TOML":                  "[package\n",
		"neither table":             "[dependencies]\nserde = \"1\"\n",
		"name missing":              "[package]\nversion = \"1.0.0\"\n",
		"version not semver":        "[package]\nname = \"a\"\nversion = \"1.0\"\n",
		"dependency a number":       "[package]\nname = \"a\"\n[dependencies]\nb = 1\n",
		"members not strings":       "[workspace]\nmembers = [1]\n",
		"package not string":        "[package]\nname = \"a\"\n[dependencies]\nb = { version = \"1\", package = 1 }\n",
		"target not a table":        "target = 1\n[package]\nname = \"a\"\n",
		"version not a string":      "[package]\nname = \"app\"\nversion = \"0.1.0\"\n[dependencies]\nidna = { version = false }\n",
		"features a string":         "[package]\nname = \"a\"\n[dependencies]\nb = { version = \"1\", features = \"x\" }\n",
		"git a number":              "[package]\nname = \"a\"\n[dependencies]\nb = { git = 1 }\n",
		"inherited bad opt":         "[package]\nname = \"a\"\n[dependencies]\nb = { workspace = true, optional = 1 }\n",
		"inherited features":        "[package]\nname = \"a\"\n[dependencies]\nb = { workspace = true, features = [1] }\n",
		"virtual with dependencies": "[workspace]\nmembers = [\"a\"]\n[dependencies]\nfoo = \"1.0\"\n",
		"virtual with target":       "[workspace]\n[target.'cfg(unix)'.dependencies]\nfoo = \"1.0\"\n",
		"virtual with features":     "[workspace]\nmembers = [\"member\"]\n[features]\nfoo = []\n",
		"virtual with lib":          "[workspace]\n[lib]\nname = \"invalid\"\n",
		"virtual with lints":        "[workspace]\n[lints.rust]\nunsafe_code = \"deny\"\n",
		"workspace key and table":   "[package]\nname = \"a\"\nversion = \"0.1.0\"\nworkspace = \"..\"\n[workspace]\n",
	} {
		if _, verdict := parseManifest([]byte(malformed)); verdict != manifestMalformed {
			t.Errorf("%s: verdict = %d, want malformed", name, verdict)
		}
	}
	for name, unresolved := range map[string]string{
		"path base":                     "[package]\nname = \"a\"\n[dependencies]\nb = { path = \"b\", base = \"x\" }\n",
		"optional dev":                  "[package]\nname = \"a\"\n[dev-dependencies]\nb = { version = \"1\", optional = true }\n",
		"path and git":                  "[package]\nname = \"a\"\n[dependencies]\nb = { path = \"b\", git = \"https://example.com/b\" }\n",
		"artifact":                      "[package]\nname = \"a\"\n[dependencies]\nb = { version = \"1\", artifact = \"bin\" }\n",
		"workspace a string":            "[package]\nname = \"a\"\n[dependencies]\nb = { workspace = \"yes\" }\n",
		"workspace false":               "[package]\nname = \"a\"\n[dependencies]\nb = { workspace = false }\n",
		"builtin":                       "[package]\nname = \"a\"\n[dependencies]\nb = { builtin = true }\n",
		"underscored table":             "[package]\nname = \"a\"\n[dev_dependencies]\nb = \"1\"\n",
		"package and project":           "[package]\nname = \"a\"\n[project]\nname = \"a\"\n",
		"optional workspace dependency": "[workspace]\n[workspace.dependencies]\nfoo = { version = \"1.0\", optional = true }\n",
	} {
		if _, verdict := parseManifest([]byte(unresolved)); verdict != manifestUnresolved {
			t.Errorf("%s: verdict = %d, want unresolved", name, verdict)
		}
	}
}

// TestGlobMatch: `*` and `?` as the glob crate matches one component.
func TestGlobMatch(t *testing.T) {
	for _, match := range []struct {
		pattern, name string
		want          bool
	}{
		{"*", "core", true}, {"*", ".hidden", true}, {"c*", "core", true}, {"c*", "Core", false},
		{"*-cli", "app-cli", true}, {"*-cli", "app-cli2", false}, {"a?c", "abc", true},
		{"a?c", "ac", false}, {"*a*b*", "xaxbx", true}, {"*a*b*", "xbxa", false},
	} {
		if got := globMatch(match.pattern, match.name); got != match.want {
			t.Errorf("globMatch(%q, %q) = %v, want %v", match.pattern, match.name, got, match.want)
		}
	}
}

// TestWorkspaceMembers: members patterns, exclude, members by path dependency, and what is not
// resolved.
func TestWorkspaceMembers(t *testing.T) {
	member := func(name string, deps string) string {
		return "[package]\nname = \"" + name + "\"\nversion = \"0.1.0\"\n" + deps
	}
	files := map[string]string{
		"crates/core/Cargo.toml":  member("core", "[dependencies]\nutil = { path = \"../../util\" }\n"),
		"crates/cli/Cargo.toml":   member("cli", "[dependencies]\ncore = { path = \"../core\" }\n"),
		"crates/old/Cargo.toml":   member("old", ""),
		"util/Cargo.toml":         member("util", ""),
		"tools/gen/Cargo.toml":    member("gen", ""),
		"tools/gen/src/main.rs":   "",
		"docs/README/placeholder": "",
	}
	root, _ := parseManifest([]byte("[workspace]\nmembers = [\"crates/*\", \"tools/gen\"]\nexclude = [\"crates/old\"]\n"))
	found := findMembers(root, memoryReader(files, nil, 100))
	var dirs []string
	for _, workspaceMember := range found.members {
		dirs = append(dirs, workspaceMember.dir)
	}
	sort.Strings(dirs)
	if found.verdict != manifestRead || strings.Join(dirs, ",") != "crates/cli,crates/core,tools/gen,util" {
		t.Errorf("members = %v, verdict = %d, want the glob's, the literal one and a path dependency, "+
			"not the excluded one nor the root", dirs, found.verdict)
	}
	for name, pattern := range map[string]string{
		"double star":     "crates/**",
		"character class": "crates/[ab]*",
		"parent":          "../other",
		"no match":        "nothing/*",
		"missing literal": "crates/absent",
		"backslash":       "crates\\\\*",
	} {
		root, _ := parseManifest([]byte("[workspace]\nmembers = [\"" + pattern + "\"]\n"))
		if found := findMembers(root, memoryReader(files, nil, 100)); found.verdict != manifestUnresolved {
			t.Errorf("%s: verdict = %d, want unresolved", name, found.verdict)
		}
	}
	root, _ = parseManifest([]byte("[workspace]\nmembers = [\"crates/*\"]\n"))
	if found := findMembers(root, memoryReader(files, map[string]bool{"crates": true}, 100)); found.verdict != manifestUnresolved {
		t.Errorf("a link beside the directories a glob matches: verdict = %d, want unresolved", found.verdict)
	}
	if found := findMembers(root, memoryReader(files, nil, 1)); !found.stopped {
		t.Errorf("a budget that runs out: %+v, want stopped", found)
	}
	// A path dependency outside the root is a member when its own manifest names this root with
	// package.workspace, which is not read.
	outside := maps.Clone(files)
	outside["util/Cargo.toml"] = member("util", "[dependencies]\noutside = { path = \"../../elsewhere\" }\n")
	if found := findMembers(root, memoryReader(outside, nil, 100)); found.verdict != manifestUnresolved {
		t.Errorf("an outside path dependency: verdict = %d, want unresolved", found.verdict)
	}
	standalone, _ := parseManifest([]byte(member("app", "[dependencies]\nlocal = { path = \"local\" }\n")))
	withLocal := maps.Clone(files)
	withLocal["local/Cargo.toml"] = member("local", "")
	if found := findMembers(standalone, memoryReader(withLocal, nil, 100)); len(found.members) != 1 ||
		found.members[0].dir != "." {
		t.Errorf("a package with no [workspace] = %+v, want itself as the only member", found)
	}
}

// TestRelationships: direct_root, direct_workspace and indirect from the members' lock file
// edges, the dependency type from the manifest tables, members left out, a path dependency that
// is no member listed, and what leaves the relationships unresolved.
func TestRelationships(t *testing.T) {
	lockData := cargoLock(
		lockPackage("app", "1.0.0", "", "core", "json-x", "serde", "tempfile", "cc"),
		lockPackage("core", "1.0.0", "", "libc", "serde"),
		registryPackage("json-x", "1.0.0"),
		registryPackage("serde", "1.0.200"),
		registryPackage("tempfile", "3.10.0"),
		registryPackage("cc", "1.0.90"),
		registryPackage("libc", "0.2.150"),
		registryPackage("memchr", "2.7.0"),
	)
	files := map[string]string{
		cargoManifestFile: `[package]
name = "app"
version = "1.0.0"

[workspace]
members = ["core"]

[dependencies]
core = { path = "core" }
json = { package = "json-x", version = "1", optional = true }
serde = "1"

[dev-dependencies]
tempfile = "3"
serde = "1"

[build-dependencies]
cc = "1"
`,
		"core/Cargo.toml": "[package]\nname = \"core\"\nversion = \"1.0.0\"\n[target.'cfg(unix)'.dependencies]\nlibc = \"0.2\"\n[dev-dependencies]\nserde = \"1\"\n",
	}
	lock, got := related(t, lockData, memoryReader(files, nil, 100))
	want := map[string]string{
		"json-x@1.0.0":  "direct_root/optional",
		"serde@1.0.200": "direct_root/prod", "tempfile@3.10.0": "direct_root/dev",
		"cc@1.0.90": "direct_root/build", "libc@0.2.150": "direct_workspace/prod",
		"memchr@2.7.0": "indirect/",
	}
	if !lock.related || len(lock.manifestFindings) != 0 || len(got) != len(want) {
		t.Fatalf("related = %v, findings = %v, rows = %v", lock.related, lock.manifestFindings, got)
	}
	for name, value := range want {
		if got[name] != value {
			t.Errorf("%s = %q, want %q", name, got[name], value)
		}
	}

	undeclared := map[string]string{cargoManifestFile: "[package]\nname = \"app\"\nversion = \"1.0.0\"\n" +
		"[workspace]\nmembers = [\"core\"]\n[dependencies]\ncore = { path = \"core\" }\n",
		"core/Cargo.toml": files["core/Cargo.toml"]}
	// An edge the manifest does not declare means the lock file lags it.
	lock, got = related(t, lockData, memoryReader(undeclared, nil, 100))
	if lock.related || got["serde@1.0.200"] != "/" || len(lock.manifestFindings) != 1 ||
		lock.manifestFindings[0].Code != warnManifestUnresolved {
		t.Errorf("rows = %v, findings = %v, want the undeclared edges unresolved", got, lock.manifestFindings)
	}

	for name, project := range map[string]map[string]string{
		"no manifest":     {},
		"member missing":  {cargoManifestFile: files[cargoManifestFile]},
		"lock lags":       {cargoManifestFile: strings.Replace(files[cargoManifestFile], "1.0.0", "1.1.0", 1), "core/Cargo.toml": files["core/Cargo.toml"]},
		"malformed":       {cargoManifestFile: "[package\n"},
		"inherited alone": {cargoManifestFile: "[package]\nname = \"app\"\nversion = \"1.0.0\"\n[dependencies]\nserde.workspace = true\n"},
	} {
		lock, got := related(t, lockData, memoryReader(project, nil, 100))
		if lock.related || len(lock.manifestFindings) != 1 || got["app@1.0.0"] != "/" {
			t.Errorf("%s: related = %v, findings = %v, rows = %v, want unresolved with every package listed",
				name, lock.related, lock.manifestFindings, got)
		}
	}

	renamedTwice := cargoLock(
		lockPackage("app", "1.0.0", "", "rand 0.7.3", "rand 0.8.5"),
		registryPackage("rand", "0.7.3"), registryPackage("rand", "0.8.5"))
	_, got = related(t, renamedTwice, memoryReader(map[string]string{cargoManifestFile: "[package]\n" +
		"name = \"app\"\nversion = \"1.0.0\"\n[dependencies]\nrand = \"0.8\"\n[dev-dependencies]\n" +
		"rand07 = { package = \"rand\", version = \"0.7\" }\n"}, nil, 100))
	if got["rand@0.7.3"] != "direct_root/" || got["rand@0.8.5"] != "direct_root/" {
		t.Errorf("rows = %v, want no type for a name declared as prod and dev at two versions", got)
	}
}

// TestInheritedSourcesAreComparedAfterInheritance: Cargo compares a key's sources after workspace
// inheritance, so an inherited crates.io declaration beside a direct one is one source and the
// project is related, while an inherited path dependency beside a crates.io declaration of the
// same key is not decided and stays unresolved.
func TestInheritedSourcesAreComparedAfterInheritance(t *testing.T) {
	lockData := cargoLock(lockPackage("app", "1.0.0", "", "serde"), registryPackage("serde", "1.0.200"))
	manifest := func(workspaceDep string) string {
		return "[package]\nname = \"app\"\nversion = \"1.0.0\"\n[workspace]\n[workspace.dependencies]\n" +
			"serde = " + workspaceDep + "\n[dependencies]\nserde = { workspace = true }\n[build-dependencies]\nserde = \"1\"\n"
	}
	lock, got := related(t, lockData, memoryReader(map[string]string{cargoManifestFile: manifest(`"1"`)}, nil, 100))
	if !lock.related || !strings.HasPrefix(got["serde@1.0.200"], "direct_root/") {
		t.Errorf("crates.io on both sides: related = %v, rows = %v, findings = %v, want related", lock.related, got,
			lock.manifestFindings)
	}
	lock, got = related(t, lockData, memoryReader(map[string]string{cargoManifestFile: manifest(`{ path = "serde" }`),
		"serde/Cargo.toml": "[package]\nname = \"serde\"\nversion = \"1.0.200\"\n"}, nil, 100))
	if lock.related || len(lock.manifestFindings) != 1 || lock.manifestFindings[0].Code != warnManifestUnresolved {
		t.Errorf("a path beside crates.io: related = %v, rows = %v, findings = %v, want unresolved", lock.related, got,
			lock.manifestFindings)
	}
}

// TestDeclarationsSelectOnePackageEach: one declaration selects one package, so a requirement two
// locked versions both match cannot have selected both, and the lock file lags the manifest, while
// two declarations may share one package. An explicit alias equal to the library's name is the
// name the plain declaration gives it, and one that differs is refused.
func TestDeclarationsSelectOnePackageEach(t *testing.T) {
	twoVersions := cargoLock(lockPackage("app", "1.0.0", "", "rand 0.7.3", "rand 0.8.5"),
		registryPackage("rand", "0.7.3"), registryPackage("rand", "0.8.5"))
	manifest := func(deps string) workspaceReader {
		return memoryReader(map[string]string{cargoManifestFile: "[package]\nname = \"app\"\nversion = \"1.0.0\"\n" + deps}, nil, 100)
	}
	if lock, got := related(t, twoVersions, manifest("[dependencies]\nrand = \">=0.7, <0.9\"\n")); lock.related {
		t.Errorf("one declaration, two versions: rows = %v, want unresolved", got)
	}
	if lock, got := related(t, twoVersions, manifest("[dependencies]\nrand = \"0.8\"\n[dev-dependencies]\n"+
		"rand07 = { package = \"rand\", version = \"0.7\" }\n")); !lock.related {
		t.Errorf("two declarations, two versions: rows = %v, findings = %v, want related", got, lock.manifestFindings)
	}
	oneVersion := cargoLock(lockPackage("app", "1.0.0", "", "rand"), registryPackage("rand", "0.8.5"))
	if lock, got := related(t, oneVersion, manifest("[dependencies]\nrand = \"0.8\"\n[dev-dependencies]\nrand = \">=0.7\"\n")); !lock.related {
		t.Errorf("two declarations, one version: rows = %v, findings = %v, want related", got, lock.manifestFindings)
	}

	local := cargoLock(lockPackage("app", "1.0.0", "", "dep"), lockPackage("dep", "1.0.0", ""))
	for lib, want := range map[string]bool{"": true, "[lib]\nname = \"dep\"\n": true, "[lib]\nname = \"other\"\n": false} {
		lock, got := related(t, local, memoryReader(map[string]string{
			cargoManifestFile: "[package]\nname = \"app\"\nversion = \"1.0.0\"\n[dependencies]\ndep = { path = \"dep\" }\n" +
				"[dev-dependencies]\ndep = { package = \"dep\", path = \"dep\" }\n",
			"dep/Cargo.toml": "[package]\nname = \"dep\"\nversion = \"1.0.0\"\n" + lib}, nil, 100))
		if lock.related != want {
			t.Errorf("an explicit alias beside a library %q: related = %v, rows = %v, findings = %v, want %v", lib,
				lock.related, got, lock.manifestFindings, want)
		}
	}
}

// TestTheBudgetIsCheckedBeforeEachMemberMatch: a budget that runs out during one member's
// declaration match starts no other member's match and sets no relationships.
func TestTheBudgetIsCheckedBeforeEachMemberMatch(t *testing.T) {
	lockData := cargoLock(
		lockPackage("app", "1.0.0", "", "core", "serde"),
		lockPackage("core", "1.0.0", "", "libc"),
		registryPackage("serde", "1.0.200"),
		registryPackage("libc", "0.2.150"),
	)
	files := map[string]string{
		cargoManifestFile: "[package]\nname = \"app\"\nversion = \"1.0.0\"\n[workspace]\nmembers = [\"core\"]\n" +
			"[dependencies]\ncore = { path = \"core\" }\nserde = \"1\"\n",
		"core/Cargo.toml": "[package]\nname = \"core\"\nversion = \"1.0.0\"\n[dependencies]\nlibc = \"0.2\"\n",
	}
	matches := 0
	saved := matchWorkSeen
	matchWorkSeen = func(int) { matches++ }
	defer func() { matchWorkSeen = saved }()
	reader := memoryReader(files, nil, 100)
	reader.more = func() bool { return matches == 0 }
	lock, got := related(t, lockData, reader)
	if matches != 1 || lock.related || got["serde@1.0.200"] != "/" || got["libc@0.2.150"] != "/" ||
		len(lock.manifestFindings) != 0 {
		t.Errorf("%d matches, related %v, rows %v, findings %v, want one match and nothing set", matches,
			lock.related, got, lock.manifestFindings)
	}
}

// TestExactDeclarationsStayOutOfTheEdgeScans: thousands of exact declarations of one package under
// different names take work proportional to them, as the scans for each edge visit only the
// declarations that are not exact.
func TestExactDeclarationsStayOutOfTheEdgeScans(t *testing.T) {
	work := func(count int) int {
		deps := make([]manifestDep, 0, count)
		records := make([]cargoRecord, 0, count)
		edges := make([]int, 0, count)
		for number := range count {
			version := "1.0." + strconv.Itoa(number)
			deps = append(deps, manifestDep{key: "alias" + strconv.Itoa(number), pkg: "dep", kind: dependencyTypeProd,
				source: "registry", req: "=" + version, hasReq: true, renamed: true})
			lock := parseCargo([]byte(cargoLock(registryPackage("dep", version))))
			records = append(records, lock.records[0])
			edges = append(edges, number)
		}
		total := 0
		saved := matchWorkSeen
		matchWorkSeen = func(work int) { total += work }
		defer func() { matchWorkSeen = saved }()
		if !declarationsMatch(deps, edges, records) {
			t.Fatalf("%d exact declarations do not match", count)
		}
		return total
	}
	// Each edge has one exact declaration of its own, which the assignment visits once.
	for _, count := range []int{2000, 20000} {
		if got := work(count); got < count || got > 2*count {
			t.Errorf("matching %d exact declarations took %d steps, want %d to %d", count, got, count, 2*count)
		}
	}
}

// TestExactDeclarationsOfOneVersionAllocateWithinTheWorkCap: thousands of exact declarations of
// one version beside as many edges to it, distinguished only by build metadata, which exact
// requirements ignore, stop at the work cap without copying the declarations for each edge.
func TestExactDeclarationsOfOneVersionAllocateWithinTheWorkCap(t *testing.T) {
	const count = 4096
	deps := make([]manifestDep, 0, count)
	packages := make([]string, 0, count)
	edges := make([]int, 0, count)
	for number := range count {
		deps = append(deps, manifestDep{key: "foo", pkg: "foo", kind: dependencyTypeProd, source: "registry",
			req: "=1.0.0", hasReq: true})
		packages = append(packages, registryPackage("foo", "1.0.0+b"+strconv.Itoa(number)))
		edges = append(edges, number)
	}
	records := parseCargo([]byte(cargoLock(packages...))).records
	if len(records) != count {
		t.Fatalf("%d records, want %d", len(records), count)
	}
	var before, after runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&before)
	matched := declarationsMatch(deps, edges, records)
	runtime.ReadMemStats(&after)
	// The edges need one declaration each, which assignEdges cannot settle within the cap, so
	// the relationships are left unresolved, as before. Copying the declarations for each edge
	// allocated 134 MiB. The race detector drops the regexp package's pooled matchers, so the
	// bound does not apply under it.
	allocated := after.TotalAlloc - before.TotalAlloc
	if matched || (!raceEnabled && allocated > 32<<20) {
		t.Errorf("matched %v after allocating %d MiB, want unresolved within 32 MiB", matched, allocated>>20)
	}
}

// TestRefusedPackageFieldTablesAreMalformed: Cargo refuses a table for a [package] key that does
// not take one, such as `build = {}`, and a table for an inheritable key whose `workspace` is not
// true (TomlInheritedField, WorkspaceValue), while `{ workspace = true }` with another key, which
// Cargo reads, is outside the subset.
func TestRefusedPackageFieldTablesAreMalformed(t *testing.T) {
	const pkg = "[package]\nname = \"app\"\n"
	for text, want := range map[string]manifestVerdict{
		pkg + "build = {}\n":                                manifestMalformed,
		pkg + "resolver = { workspace = true }\n":           manifestMalformed,
		pkg + "version = { workspace = \"yes\" }\n":         manifestMalformed,
		pkg + "edition = { workspace = \"yes\" }\n":         manifestMalformed,
		pkg + "license = { other = 1 }\n":                   manifestMalformed,
		pkg + "license = { workspace = true, other = 1 }\n": manifestUnresolved,
		pkg + "links = {}\n":                                manifestUnresolved,
	} {
		if _, verdict := parseManifest([]byte(text)); verdict != want {
			t.Errorf("%q: verdict %d, want %d", text, verdict, want)
		}
	}
}

// TestAProvenProdTypeSurvivesAnotherMembersAmbiguity: one member declares rand 0.8 as a normal
// dependency, and another declares rand 0.7 and 0.8 in tables of different kinds, which cannot be
// split between its two edges. prod outranks every other type, so rand 0.8.5 is prod, and only
// rand 0.7.3 has no type and is counted.
func TestAProvenProdTypeSurvivesAnotherMembersAmbiguity(t *testing.T) {
	lockData := cargoLock(lockPackage("a", "0.1.0", "", "rand 0.8.5"),
		lockPackage("b", "0.1.0", "", "rand 0.7.3", "rand 0.8.5"),
		registryPackage("rand", "0.7.3"), registryPackage("rand", "0.8.5"))
	lock, got := related(t, lockData, memoryReader(map[string]string{
		cargoManifestFile: "[workspace]\nmembers = [\"a\", \"b\"]\n",
		"a/Cargo.toml":    "[package]\nname = \"a\"\nversion = \"0.1.0\"\n[dependencies]\nrand = \"0.8\"\n",
		"b/Cargo.toml": "[package]\nname = \"b\"\nversion = \"0.1.0\"\n[dependencies]\nrand = \"0.7\"\n" +
			"[dev-dependencies]\nrand = \"0.8\"\n",
	}, nil, 100))
	if !lock.related || got["rand@0.8.5"] != "direct_workspace/prod" || got["rand@0.7.3"] != "direct_workspace/" ||
		len(lock.manifestFindings) != 1 || lock.manifestFindings[0].Code != warnDependencyTypeUnresolved ||
		lock.manifestFindings[0].Count != 1 {
		t.Errorf("rows = %v, findings = %v, want rand 0.8.5 prod and rand 0.7.3 counted", got, lock.manifestFindings)
	}
}

// TestALiteralAfterAWildcardMustExist: the glob crate yields only paths that exist, so for
// `groups/*/widget` a group with no widget directory is no member, while a widget directory with
// no manifest, and a name that differs only in case, which a case-insensitive filesystem opens,
// leave the workspace unresolved.
func TestALiteralAfterAWildcardMustExist(t *testing.T) {
	lockData := cargoLock(lockPackage("app", "1.0.0", "", "widget"), lockPackage("widget", "1.0.0", "", "serde"),
		registryPackage("serde", "1.0.200"))
	files := func(extra map[string]string) map[string]string {
		project := map[string]string{
			cargoManifestFile: "[package]\nname = \"app\"\nversion = \"1.0.0\"\n[workspace]\nmembers = [\"groups/*/widget\"]\n" +
				"[dependencies]\nwidget = { path = \"groups/a/widget\" }\n",
			"groups/a/widget/Cargo.toml": "[package]\nname = \"widget\"\nversion = \"1.0.0\"\n[dependencies]\nserde = \"1\"\n",
			"groups/b/README.md":         "",
		}
		maps.Copy(project, extra)
		return project
	}
	lock, got := related(t, lockData, memoryReader(files(nil), nil, 100))
	if !lock.related || got["serde@1.0.200"] != "direct_workspace/prod" || len(lock.manifestFindings) != 0 {
		t.Errorf("a group with no widget: related = %v, rows = %v, findings = %v, want related", lock.related, got,
			lock.manifestFindings)
	}
	for name, extra := range map[string]map[string]string{
		"a widget with no manifest": {"groups/b/widget/src/lib.rs": ""},
		"a widget in another case":  {"groups/b/Widget/Cargo.toml": "[package]\nname = \"widget\"\nversion = \"1.0.0\"\n"},
	} {
		if lock, got := related(t, lockData, memoryReader(files(extra), nil, 100)); lock.related {
			t.Errorf("%s: rows = %v, want unresolved", name, got)
		}
	}
}

// TestRelationshipEdgeCases: a member's edge to a workspace member counts with the name it
// shares, so a renamed registry package of that name declared in another kind of table has no
// type, a replaced dependency is not resolved, and relating thousands of renamed declarations
// takes work proportional to them.
func TestRelationshipEdgeCases(t *testing.T) {
	memberAndRegistry := cargoLock(
		lockPackage("app", "0.1.0", "", "util 0.1.0", "util 0.2.0 ("+cratesIO+")"),
		lockPackage("util", "0.1.0", ""),
		registryPackage("util", "0.2.0"))
	lock, got := related(t, memberAndRegistry, memoryReader(map[string]string{
		cargoManifestFile: "[package]\nname = \"app\"\nversion = \"0.1.0\"\n[workspace]\nmembers = [\"crates/util\"]\n" +
			"[dependencies]\nutil = { path = \"crates/util\" }\n[dev-dependencies]\n" +
			"util_ext = { package = \"util\", version = \"0.2.0\" }\n",
		"crates/util/Cargo.toml": "[package]\nname = \"util\"\nversion = \"0.1.0\"\n",
	}, nil, 100))
	if !lock.related || got["util@0.2.0"] != "direct_root/" || len(lock.manifestFindings) != 1 ||
		lock.manifestFindings[0].Code != warnDependencyTypeUnresolved {
		t.Errorf("a member and a registry package of one name: rows = %v, findings = %v, want no type, counted",
			got, lock.manifestFindings)
	}

	commit := strings.Repeat("a", 40)
	replaced := cargoLock(
		lockPackage("app", "0.1.0", "", "idna 1.0.3 ("+cratesIO+")"),
		"[[package]]\nname = \"idna\"\nversion = \"1.0.3\"\nsource = \""+cratesIO+"\"\n"+
			"replace = \"idna 1.0.3 (git+https://code.example/idna#"+commit+")\"\n\n",
		lockPackage("idna", "1.0.3", "git+https://code.example/idna#"+commit))
	// [replace] is outside the manifest subset, and a replaced package with a manifest that has
	// none means the lock file lags it, so both leave every row unrelated.
	for name, manifest := range map[string]string{
		"with [replace]": "[package]\nname = \"app\"\nversion = \"0.1.0\"\n[dependencies]\nidna = \"1\"\n" +
			"[replace]\n\"idna:1.0.3\" = { git = \"https://code.example/idna\" }\n",
		"without [replace]": "[package]\nname = \"app\"\nversion = \"0.1.0\"\n[dependencies]\nidna = \"1\"\n",
	} {
		lock, got = related(t, replaced, memoryReader(map[string]string{cargoManifestFile: manifest}, nil, 100))
		if lock.related || got["idna@1.0.3"] != "/" || len(lock.manifestFindings) != 1 ||
			lock.manifestFindings[0].Code != warnManifestUnresolved {
			t.Errorf("a replaced dependency, %s: rows = %v, findings = %v, want unresolved", name, got,
				lock.manifestFindings)
		}
	}

	// A manifest Cargo refuses establishes nothing: the root package is listed and no row has a
	// relationship.
	refused := cargoLock(lockPackage("app", "0.1.0", "", "idna"), registryPackage("idna", "1.0.3"))
	lock, got = related(t, refused, memoryReader(map[string]string{cargoManifestFile: "[package]\n" +
		"name = \"app\"\nversion = \"0.1.0\"\n[dependencies]\nidna = { version = false }\n"}, nil, 100))
	if lock.related || got["app@0.1.0"] != "/" || got["idna@1.0.3"] != "/" || len(lock.manifestFindings) != 1 ||
		lock.manifestFindings[0].Code != warnManifestMalformed {
		t.Errorf("a manifest Cargo refuses: rows = %v, findings = %v, want it malformed", got, lock.manifestFindings)
	}
	// A root package that names its workspace root elsewhere is not resolved.
	lock, _ = related(t, refused, memoryReader(map[string]string{cargoManifestFile: "[package]\n" +
		"name = \"app\"\nversion = \"0.1.0\"\nworkspace = \"..\"\n[dependencies]\nidna = \"1\"\n"}, nil, 100))
	if lock.related || len(lock.manifestFindings) != 1 || lock.manifestFindings[0].Code != warnManifestUnresolved {
		t.Errorf("a root package with package.workspace: findings = %v, want unresolved", lock.manifestFindings)
	}

	work := func(count int) int {
		var manifest, edges, records strings.Builder
		manifest.WriteString("[package]\nname = \"app\"\nversion = \"0.1.0\"\n[dependencies]\n")
		for number := range count {
			// Each version is its own compatibility class, as Cargo activates one version per class.
			version := strconv.Itoa(number+1) + ".0.0"
			fmt.Fprintf(&manifest, "alias%d = { package = \"dep\", version = \"=%s\" }\n", number, version)
			fmt.Fprintf(&edges, " \"dep %s\",\n", version)
			records.WriteString(registryPackage("dep", version))
		}
		data := cargoLock("[[package]]\nname = \"app\"\nversion = \"0.1.0\"\ndependencies = [\n"+
			edges.String()+"]\n\n", records.String())
		total := 0
		saved := matchWorkSeen
		matchWorkSeen = func(work int) { total += work }
		defer func() { matchWorkSeen = saved }()
		lock, got := related(t, data, memoryReader(map[string]string{cargoManifestFile: manifest.String()}, nil, 100))
		if !lock.related || len(got) != count || got["dep@1.0.0"] != "direct_root/prod" {
			t.Fatalf("%d renamed declarations: related = %v, findings = %v", count, lock.related, lock.manifestFindings)
		}
		return total
	}
	for _, count := range []int{1000, 8000} {
		if got := work(count); got < count || got > 2*count {
			t.Errorf("relating %d declarations took %d steps, want %d to %d", count, got, count, 2*count)
		}
	}
}

// TestCompatibleVersionsOfOnePackageAreUnresolved: Cargo's resolver activates one version per
// name, source and semver compatibility class (ActivationsKey in Cargo 0.101.0
// src/resolver/types.rs), so a lock file with two such versions is not one Cargo resolved, and its
// relationships are not established. Versions in different classes are.
func TestCompatibleVersionsOfOnePackageAreUnresolved(t *testing.T) {
	for name, test := range map[string]struct {
		versions []string
		want     bool
	}{
		"one major":         {[]string{"1.0.0", "1.0.1"}, false},
		"one minor below 1": {[]string{"0.2.0", "0.2.1"}, false},
		"build metadata":    {[]string{"1.0.0+a", "1.0.0+b"}, false},
		// A pre-release has its version's class too, and the resolver drops a candidate whose
		// ActivationsKey is taken by another version (RemainingCandidates::next in
		// src/resolver/mod.rs), whatever the requirement matches.
		"two pre-releases":              {[]string{"1.0.0-alpha.1", "1.0.0-alpha.2"}, false},
		"a pre-release and its release": {[]string{"1.0.0-alpha.1", "1.0.0"}, false},
		"two majors":                    {[]string{"1.0.0", "2.0.0"}, true},
		"two minors below 1":            {[]string{"0.1.0", "0.2.0"}, true},
		"two patches below 0.1":         {[]string{"0.0.1", "0.0.2"}, true},
	} {
		var manifest strings.Builder
		manifest.WriteString("[package]\nname = \"app\"\nversion = \"0.1.0\"\n[dependencies]\n")
		var edges, records []string
		for number, version := range test.versions {
			fmt.Fprintf(&manifest, "alias%d = { package = \"dep\", version = \"=%s\" }\n", number, version)
			edges = append(edges, "dep "+version)
			records = append(records, registryPackage("dep", version))
		}
		data := cargoLock(append([]string{lockPackage("app", "0.1.0", "", edges...)}, records...)...)
		lock, got := related(t, data, memoryReader(map[string]string{cargoManifestFile: manifest.String()}, nil, 100))
		unresolvedFound := len(lock.manifestFindings) == 1 && lock.manifestFindings[0].Code == warnManifestUnresolved
		if lock.related != test.want || (!test.want && !unresolvedFound) {
			t.Errorf("%s: related = %v, rows = %v, findings = %v, want related %v", name, lock.related, got,
				lock.manifestFindings, test.want)
		}
	}
}

// TestAnUnkeyedSourceIsComparedWithAKeyedSourceOfItsKind: a source outside the URL allowlist may
// be the same SourceId as a keyed source of its kind (rust-url lowercases the scheme and the
// host), so two compatible versions from the two leave the lock file unresolved.
func TestAnUnkeyedSourceIsComparedWithAKeyedSourceOfItsKind(t *testing.T) {
	data := cargoLock(lockPackage("app", "0.1.0", "", "dep 1.0.0"), registryPackage("dep", "1.0.0"),
		lockPackage("dep", "1.0.1", "registry+HTTPS://GITHUB.COM/rust-lang/crates.io-index"))
	lock, got := related(t, data, memoryReader(map[string]string{cargoManifestFile: "[package]\n" +
		"name = \"app\"\nversion = \"0.1.0\"\n[dependencies]\ndep = \"1.0\"\n"}, nil, 100))
	unresolvedFound := false
	for _, finding := range lock.manifestFindings {
		unresolvedFound = unresolvedFound || finding.Code == warnManifestUnresolved
	}
	if lock.related || !unresolvedFound {
		t.Errorf("related = %v, rows = %v, findings = %v, want unresolved", lock.related, got, lock.manifestFindings)
	}
}

// TestRealManifests: the relationships of the real lock files that have their manifests beside
// them.
func TestRealManifests(t *testing.T) {
	for _, fixture := range []struct {
		dir     string
		entries int
		want    map[string]string
	}{
		{"cargo-lock-v3/hyperfine", 153, map[string]string{
			"clap@4.2.4": "direct_root/prod", "atty@0.2.14": "direct_root/prod",
			"approx@0.5.1": "direct_root/dev", "clap_complete@4.2.0": "direct_root/build",
			"libc@0.2.142": "direct_root/prod", "nix@0.26.2": "direct_root/prod",
			"memchr@2.5.0": "indirect/",
		}},
		{"cargo-lock-v4/buildrules-gitcrates", 7, map[string]string{
			"thiserror@2.0.12": "direct_workspace/prod", "serde_derive@1.0.228": "direct_workspace/prod",
			"syn@2.0.119": "indirect/",
		}},
	} {
		dir := filepath.Join("testdata", "real", fixture.dir)
		data, err := os.ReadFile(filepath.Join(dir, cargoLockFile))
		if err != nil {
			t.Fatal(err)
		}
		lock, got := related(t, string(data), directoryReader(dir))
		if !lock.related || len(lock.manifestFindings) != 0 || len(got) != fixture.entries {
			t.Errorf("%s: related = %v, findings = %v, %d rows, want %d", fixture.dir, lock.related,
				lock.manifestFindings, len(got), fixture.entries)
		}
		for name, value := range fixture.want {
			if got[name] != value {
				t.Errorf("%s: %s = %q, want %q", fixture.dir, name, got[name], value)
			}
		}
	}
}

// TestWorkspaceReachesTheTable: a workspace on disk is read through the scan: its members are
// left out, its packages carry their relationship, and an unreadable member is one warning row.
func TestWorkspaceReachesTheTable(t *testing.T) {
	lockData := cargoLock(lockPackage("app", "1.0.0", "", "idna"), lockPackage("core", "1.0.0", "", "serde"),
		registryPackage("idna", "1.0.3"), registryPackage("serde", "1.0.200"))
	home, project := projectWith(t, map[string]string{cargoLockFile: lockData,
		cargoManifestFile: "[package]\nname = \"app\"\nversion = \"1.0.0\"\n[workspace]\nmembers = [\"crates/*\"]\n" +
			"[dependencies]\nidna = \"1\"\n"})
	testutil.WriteFile(t, filepath.Join(project, "crates", "core", cargoManifestFile),
		"[package]\nname = \"core\"\nversion = \"1.0.0\"\n[dependencies]\nserde = \"1\"\n")
	rows := run(t, roster(map[string]string{"alice": home}), table.QueryContext{})
	got := map[string]string{}
	for _, r := range rows {
		got[r["package_name"]] = r["relationship"] + "/" + r["dependency_type"] + "/" + r["scan_complete"]
	}
	if len(rows) != 2 || got["idna"] != "direct_root/prod/1" || got["serde"] != "direct_workspace/prod/1" {
		t.Errorf("rows = %v, want the two dependencies, complete, and no member", got)
	}

	if err := os.Remove(filepath.Join(project, "crates", "core", cargoManifestFile)); err != nil {
		t.Fatal(err)
	}
	testutil.WriteFile(t, filepath.Join(project, "crates", "core", "README"), "")
	rows = run(t, roster(map[string]string{"alice": home}), table.QueryContext{})
	if got := packages(rows); len(got) != 4 || len(warnings(rows)) != 1 ||
		!strings.HasPrefix(warnings(rows)[0], cargoManifestFile+": "+warnSentences[warnManifestUnresolved]) {
		t.Errorf("rows = %v, want every package listed and one unresolved warning", rows)
	}
	for _, r := range rows {
		if r["package_name"] != "" && (r["scan_complete"] != "0" || r["relationship"] != "") {
			t.Errorf("row = %v, want it incomplete with no relationship", r)
		}
	}
}

// TestMemberReadsPassTheStorageChecks: a member directory, or one a members pattern lists, on a
// network or userspace filesystem the home is not on, or in a cloud storage provider's folder, is
// probed before it is read and refused, and the rows have no relationship, are incomplete and
// have a warning that says why.
func TestMemberReadsPassTheStorageChecks(t *testing.T) {
	lockData := cargoLock(lockPackage("app", "1.0.0", "", "idna"), lockPackage("member", "1.0.0", "", "serde"),
		registryPackage("idna", "1.0.3"), registryPackage("serde", "1.0.200"))
	for name, layout := range map[string]struct{ members, dir, refused string }{
		"a member":          {`["member"]`, "member", "member"},
		"a members pattern": {`["crates/*"]`, "crates/member", "crates"},
	} {
		home, project := projectWith(t, map[string]string{cargoLockFile: lockData,
			cargoManifestFile: "[package]\nname = \"app\"\nversion = \"1.0.0\"\n[workspace]\nmembers = " +
				layout.members + "\n[dependencies]\nidna = \"1\"\n"})
		testutil.WriteFile(t, filepath.Join(project, filepath.FromSlash(layout.dir), cargoManifestFile),
			"[package]\nname = \"member\"\nversion = \"1.0.0\"\n[dependencies]\nserde = \"1\"\n")
		rel, err := filepath.Rel(home, project)
		if err != nil {
			t.Fatal(err)
		}
		for refusal, set := range map[string]func(saved projectscan.Seams, probes *[]string){
			"network": func(saved projectscan.Seams, probes *[]string) {
				seams.ProbeProject = func(base, dir string) error {
					*probes = append(*probes, dir)
					if dir == filepath.Join(rel, layout.refused) {
						return fsscan.ErrNetworkFilesystem
					}
					return saved.ProbeProject(base, dir)
				}
			},
			"cloud": func(saved projectscan.Seams, probes *[]string) {
				seams.UnderCloudStorage = func(dir string) bool {
					*probes = append(*probes, dir)
					return dir == filepath.Join(rel, layout.refused)
				}
			},
		} {
			saved := seams
			t.Cleanup(func() { seams = saved })
			var probes []string
			set(saved, &probes)
			rows := run(t, roster(map[string]string{"alice": home}), table.QueryContext{})
			seams = saved
			if !slices.Contains(probes, filepath.Join(rel, layout.refused)) {
				t.Errorf("%s, %s: probes = %v, want the directory probed", name, refusal, probes)
			}
			if got := warnings(rows); len(packages(rows)) != 4 || len(got) != 1 ||
				!strings.HasPrefix(got[0], cargoManifestFile+": "+warnSentences[warnMemberStoredElsewhere]) {
				t.Errorf("%s, %s: rows = %v, want every package and one storage warning", name, refusal, rows)
			}
			for _, r := range rows {
				if r["package_name"] != "" && (r["scan_complete"] != "0" || r["relationship"] != "") {
					t.Errorf("%s, %s: row = %v, want it incomplete with no relationship", name, refusal, r)
				}
			}
		}
	}
}

// TestMembersPatternWorkIsBounded: a long members pattern matched against a directory of long
// names takes bounded glob work, and a pattern past the bound leaves the workspace unresolved, and
// many exclude entries checked against every directory patterns list take a number of lookups
// proportional to the directories' depth, not to the entries.
func TestMembersPatternWorkIsBounded(t *testing.T) {
	files := map[string]string{}
	for number := range maxListingEntries {
		files[fmt.Sprintf("%0100d/Cargo.toml", number)] = "[package]\nname = \"m\"\n"
	}
	root := cargoManifest{hasWorkspace: true, members: []string{strings.Repeat("*a", 40000)}}
	finder := memberFinder{root: root, reader: memoryReader(files, nil, 100), seen: map[string]bool{}}
	if _, verdict, _ := finder.expand(root.members[0]); verdict != manifestUnresolved || finder.globWork > maxGlobWork+len(root.members[0])*101 {
		t.Errorf("a long pattern: verdict = %d after %d steps, want unresolved within the bound", verdict, finder.globWork)
	}
	// Every listed directory is excluded, so each of the 60 patterns checks all 1,000 again.
	excludes := make([]string, 0, 50000+maxListingEntries)
	for number := range 50000 {
		excludes = append(excludes, fmt.Sprintf("x/%d", number))
	}
	files = map[string]string{}
	for number := range maxListingEntries {
		files[fmt.Sprintf("%d/Cargo.toml", number)] = "[package]\nname = \"m\"\nversion = \"1.0.0\"\n"
		excludes = append(excludes, strconv.Itoa(number))
	}
	patterns := make([]string, 60)
	for index := range patterns {
		patterns[index] = "*"
	}
	root = cargoManifest{hasWorkspace: true, members: patterns, exclude: excludes}
	if found := findMembers(root, memoryReader(files, nil, 100000)); found.verdict != manifestRead || len(found.members) != 0 {
		t.Errorf("many excludes: %+v, want no member", found)
	}
	// Each directory looks up its leading paths in the excludes and the members entries, whatever
	// the number of entries.
	finder = memberFinder{excludes: prefixSet(excludes), memberPrefixes: prefixSet(patterns)}
	for number := range maxListingEntries {
		finder.excluded("a/b/" + strconv.Itoa(number))
	}
	if finder.lookups > 2*3*maxListingEntries {
		t.Errorf("many excludes: %d lookups for %d directories three deep, want at most %d", finder.lookups,
			maxListingEntries, 2*3*maxListingEntries)
	}
}

// TestExcludedHashingIsBounded: looking up each leading path of a deep path dependency in the
// exclude entries hashes every leading path, so the bytes hashed count toward the glob work bound,
// which leaves the workspace unresolved once passed, and the budget is checked while they are
// hashed, which stops the search.
func TestExcludedHashingIsBounded(t *testing.T) {
	dir := strings.TrimSuffix(strings.Repeat("a/", 5000), "/")
	files := map[string]string{dir + "/Cargo.toml": "[package]\nname = \"x\"\nversion = \"1.0.0\"\n"}
	root := cargoManifest{hasWorkspace: true, exclude: []string{"zz"}}
	finder := memberFinder{root: root, reader: memoryReader(files, nil, 1000), seen: map[string]bool{},
		excludes: prefixSet(root.exclude), memberPrefixes: prefixSet(root.members)}
	finder.add(dir, true)
	if finder.verdict != manifestUnresolved || finder.stopped || finder.globWork > maxGlobWork+len(dir)+1 {
		t.Errorf("deep path: verdict = %d, stopped = %v after %d bytes hashed, want unresolved within %d",
			finder.verdict, finder.stopped, finder.globWork, maxGlobWork+len(dir)+1)
	}
	finder = memberFinder{root: root, reader: memoryReader(files, nil, 1), seen: map[string]bool{},
		excludes: prefixSet(root.exclude), memberPrefixes: prefixSet(root.members)}
	finder.add(dir, true)
	if !finder.stopped || finder.globWork > 3*excludedCheckEvery {
		t.Errorf("deep path, budget spent: stopped = %v after %d bytes hashed, want stopped within %d",
			finder.stopped, finder.globWork, 3*excludedCheckEvery)
	}
}

// TestWorkspacePathsThisTableDoesNotResolve: a members or exclude entry that Cargo joins to the
// root in a way that Path::starts_with or the glob crate reads differently from a clean relative
// path leaves the workspace unresolved: a `..` component, an absolute, root-relative or
// drive-relative path, a backslash, a `**` in a component, and a Cargo.toml file.
func TestWorkspacePathsThisTableDoesNotResolve(t *testing.T) {
	files := map[string]string{
		"crates/ab/Cargo.toml":  "[package]\nname = \"ab\"\nversion = \"0.1.0\"\n",
		"crates/old/Cargo.toml": "[package]\nname = \"old\"\nversion = \"0.1.0\"\n",
	}
	for name, entries := range map[string][2]string{
		"a ** in a component":          {`"crates/a**"`, ""},
		"a ** after a name":            {`"crates/**b"`, ""},
		"three stars":                  {`"crates/***"`, ""},
		"a root-relative member":       {`"/crates/ab"`, ""},
		"a drive-relative member":      {`"C:crates/ab"`, ""},
		"a member file":                {`"crates/ab/Cargo.toml"`, ""},
		"an exclude with ..":           {`"crates/*"`, `"crates/old/../old"`},
		"an exclude through ..":        {`"crates/*"`, `"foo/../crates/old"`},
		"an exclude of ..":             {`"crates/*"`, `"crates/.."`},
		"an absolute exclude":          {`"crates/*"`, `"/home/alice/project/crates/old"`},
		"an exclude file":              {`"crates/*"`, `"crates/old/Cargo.toml"`},
		"a drive exclude":              {`"crates/*"`, `"C:/crates/old"`},
		"a backslash in an exclude":    {`"crates/*"`, `"crates\\old"`},
		"a ** in an exclude":           {`"crates/*"`, `"crates/**"`},
		"an exclude with ./":           {`"crates/*"`, `"./crates/old"`},
		"an exclude with a trailing /": {`"crates/*"`, `"crates/old/"`},
		"an exclude with a . segment":  {`"crates/*"`, `"crates/./old"`},
		"an exclude with a doubled /":  {`"crates/*"`, `"crates//old"`},
		"an exclude of .":              {`"crates/*"`, `"."`},
		"an empty exclude":             {`"crates/*"`, `""`},
		"a member with a trailing /":   {`"crates/ab/"`, ""},
		"a member of .":                {`".", "crates/ab"`, ""},
	} {
		text := "[workspace]\nmembers = [" + entries[0] + "]\n"
		if entries[1] != "" {
			text += "exclude = [" + entries[1] + "]\n"
		}
		root, verdict := parseManifest([]byte(text))
		if verdict != manifestRead {
			t.Fatalf("%s: manifest verdict %d", name, verdict)
		}
		if found := findMembers(root, memoryReader(files, nil, 100)); found.verdict != manifestUnresolved {
			t.Errorf("%s: %+v, want unresolved", name, found)
		}
	}
	// A plain relative exclude still excludes.
	root, _ := parseManifest([]byte("[workspace]\nmembers = [\"crates/*\"]\nexclude = [\"crates/old\"]\n"))
	if found := findMembers(root, memoryReader(files, nil, 100)); found.verdict != manifestRead ||
		len(found.members) != 1 || found.members[0].dir != "crates/ab" {
		t.Errorf("a clean exclude: %+v, want crates/ab alone", found)
	}
}

// TestLiteralMemberComponentsCountAsGlobWork: joining a long literal suffix to every directory a
// wildcard matched counts toward the glob work bound, so it is unresolved and not copied without
// limit.
func TestLiteralMemberComponentsCountAsGlobWork(t *testing.T) {
	files := map[string]string{}
	for number := range 10 {
		files[fmt.Sprintf("d%d/Cargo.toml", number)] = "[package]\nname = \"m\"\n"
	}
	finder := memberFinder{reader: memoryReader(files, nil, 100), seen: map[string]bool{}}
	if _, verdict, stopped := finder.expand("*" + strings.Repeat("/a", 3000)); verdict != manifestUnresolved || stopped {
		t.Errorf("a long literal suffix: verdict %d, stopped %v, work %d, want unresolved", verdict, stopped, finder.globWork)
	}
}

// TestManifestValuesCargoRefusesOrThisTableDoesNotCheck: a value serde refuses in any table Cargo
// deserializes, and an ASCII package or dependency name outside Cargo's grammar, is malformed, and
// a value this table does not check strictly, feature names and references, [target] keys and
// [patch] names included, is unresolved, so neither establishes relationships. A shadowed [project] with no name is read, as Cargo reads it.
func TestManifestValuesCargoRefusesOrThisTableDoesNotCheck(t *testing.T) {
	const pkg = "[package]\nname = \"app\"\nversion = \"0.1.0\"\n"
	for text, want := range map[string]manifestVerdict{
		"[package]\nname = \"1app\"\n":                                             manifestMalformed,
		"[package]\nname = \"a.b\"\n":                                              manifestMalformed,
		"[package]\nname = \"café\"\n":                                             manifestUnresolved,
		pkg + "edition = 2018\n":                                                   manifestMalformed,
		pkg + "edition = \"2027\"\n":                                               manifestUnresolved,
		pkg + "authors = \"alice\"\n":                                              manifestMalformed,
		pkg + "rust-version = 1\n":                                                 manifestMalformed,
		pkg + "rust-version = true\n":                                              manifestMalformed,
		"[workspace]\n[workspace.package]\nrust-version = 1.7\n":                   manifestMalformed,
		pkg + "rust-version = \"1.70-beta\"\n":                                     manifestUnresolved,
		pkg + "resolver = 2\n":                                                     manifestMalformed,
		pkg + "cargo-features = [\"x\"]\n":                                         manifestUnresolved,
		pkg + "publish = \"no\"\n":                                                 manifestMalformed,
		pkg + "[dependencies]\n1idna = \"1\"\n":                                    manifestMalformed,
		pkg + "[dependencies]\nidna = \"not a version\"\n":                         manifestUnresolved,
		pkg + "[dependencies]\nidna = { version = \"1\", registry = \"corp\" }\n":  manifestUnresolved,
		pkg + "[dependencies]\nidna = { version = \"1\", package = \"9x\" }\n":     manifestMalformed,
		pkg + "[features]\n\"+bad\" = []\n":                                        manifestUnresolved,
		pkg + "[features]\na = \"b\"\n":                                            manifestMalformed,
		pkg + "[features]\na = [1]\n":                                              manifestMalformed,
		pkg + "[features]\na = 1\n":                                                manifestMalformed,
		pkg + "[features]\n\"+bad\" = []\nm = { enables = [] }\nz = [\"x\", 2]\n":  manifestMalformed,
		pkg + "[features]\nm = { enables = [] }\n":                                 manifestUnresolved,
		pkg + "[profile.release]\ncodegen-units = \"8\"\n":                         manifestMalformed,
		pkg + "[profile.release]\ncodegen-units = -1\n":                            manifestMalformed,
		pkg + "[profile.release]\ncodegen-units = 4294967296\n":                    manifestMalformed,
		pkg + "[profile.release]\ncodegen-units = 0\n":                             manifestUnresolved,
		pkg + "[profile.release]\nlto = 1\n":                                       manifestMalformed,
		pkg + "[profile.release]\nlto = \"maybe\"\n":                               manifestUnresolved,
		pkg + "[profile.release]\nstrip = []\n":                                    manifestMalformed,
		pkg + "[profile.release]\nstrip = \"all\"\n":                               manifestUnresolved,
		pkg + "[profile.release]\ndebug = []\n":                                    manifestMalformed,
		pkg + "[profile.release]\ndebug = 3\n":                                     manifestMalformed,
		pkg + "[profile.release]\ndebug = \"2\"\n":                                 manifestMalformed,
		pkg + "[profile.release]\nopt-level = false\n":                             manifestMalformed,
		pkg + "[profile.release]\nopt-level = \"3\"\n":                             manifestMalformed,
		pkg + "[profile.release]\nopt-level = 4\n":                                 manifestUnresolved,
		pkg + "[profile.custom]\ninherits = \"release\"\n[profile.dev]\nlto = 1\n": manifestMalformed,
		pkg + "[profile.release]\ncodegen-units = 8\nlto = \"thin\"\nstrip = true\ndebug = \"limited\"\nopt-level = \"s\"\n": manifestRead,
		pkg + "[features]\na = [\"missing\"]\n":                                                                               manifestUnresolved,
		pkg + "[dependencies]\nidna = \"1\"\n[features]\na = [\"dep:idna\"]\n":                                                manifestUnresolved,
		pkg + "[dependencies]\nidna = \"1\"\n[features]\na = [\"idna?/std\"]\n":                                               manifestUnresolved,
		pkg + "[dev-dependencies]\nidna = \"1\"\n[features]\na = [\"idna/std\"]\n":                                            manifestRead,
		pkg + "[dev-dependencies]\nidna = \"1\"\n[features]\na = [\"idna?/std\"]\n":                                           manifestUnresolved,
		pkg + "edition = \"2024\"\n[dependencies]\nidna = { version = \"1\", optional = true }\n[features]\na = [\"idna\"]\n": manifestRead,
		"[workspace]\nresolver = 2\n":                                                                                         manifestMalformed,
		"[workspace]\nresolver = \"4\"\n":                                                                                     manifestUnresolved,
		"[workspace]\n[workspace.package]\nauthors = \"alice\"\n":                                                             manifestMalformed,
		"[workspace]\n[workspace.dependencies]\n1idna = \"1\"\n":                                                              manifestMalformed,
		pkg + "[[bin]]\npath = \"src/main.rs\"\n":                                                                             manifestUnresolved,
		pkg + "[lib]\ntest = \"yes\"\n":                                                                                       manifestMalformed,
		pkg + "[profile.custom]\ninherits = \"release\"\n":                                                                    manifestUnresolved,
		pkg + "[profile.fast]\ninherits = \"release\"\ncodegen-units = \"8\"\n":                                               manifestMalformed,
		pkg + "[profile.fast]\ninherits = \"release\"\ncodegen-units = 8\n":                                                   manifestUnresolved,
		pkg + "[profile]\nfast = 1\n":                                                                                         manifestMalformed,
		pkg + "[profile.release]\nincremental = \"no\"\n":                                                                     manifestMalformed,
		pkg + "[profile.release]\nrustflags = [\"-C\"]\n":                                                                     manifestUnresolved,
		pkg + "[lints.rust]\nunsafe_code = \"loud\"\n":                                                                        manifestUnresolved,
		pkg + "[target.'cfg(unix'.dependencies]\nlibc = \"0.2\"\n":                                                            manifestUnresolved,
		pkg + "[target.'bad target'.dependencies]\nlibc = \"0.2\"\n":                                                          manifestUnresolved,
		pkg + "[patch.corp]\nidna = { path = \"idna\" }\n":                                                                    manifestUnresolved,
		pkg + "[patch.crates-io]\n1idna = { path = \"idna\" }\n":                                                              manifestUnresolved,
		pkg + "license = { workspace = false }\n":                                                                             manifestMalformed,
		pkg + "[project]\ndescription = \"legacy\"\n":                                                                         manifestUnresolved,
		pkg + "edition = \"2024\"\n[project]\ndescription = \"legacy\"\n":                                                     manifestUnresolved,
		"[project]\nname = \"app\"\n":                                                                                         manifestRead,
		pkg + "edition = \"2021\"\nrust-version = \"1.70\"\nlicense = \"MIT\"\n[lib]\nname = \"app_lib\"\n" +
			"[[bin]]\nname = \"app-cli\"\n[dependencies]\nidna = { version = \">= 1.0, < 2\", optional = true }\n" +
			"serde = { version = \"1.0.1-rc.1\", features = [\"derive\"] }\n[features]\ndefault = [\"idna\"]\n" +
			"s = [\"serde/std\", \"idna?/std\"]\n[target.'cfg(all(unix, not(target_os = \"macos\")))'.dependencies]\n" +
			"libc = \"0.2.*\"\n[profile.release]\nlto = \"thin\"\nopt-level = \"z\"\ndebug = 1\n" +
			"[profile.dev]\nopt-level = 3\n": manifestRead,
	} {
		if _, verdict := parseManifest([]byte(text)); verdict != want {
			t.Errorf("%q: verdict %d, want %d", text, verdict, want)
		}
	}
	// A manifest Cargo refuses fills no relationship.
	lock, got := related(t, cargoLock(lockPackage("app", "1.0.0", "", "idna"), registryPackage("idna", "1.0.3")),
		memoryReader(map[string]string{cargoManifestFile: "[package]\nname = \"app\"\nversion = \"1.0.0\"\n" +
			"edition = 2018\n[dependencies]\nidna = \"1.0.3\"\n"}, nil, 100))
	if lock.related || got["idna@1.0.3"] != "/" || len(lock.manifestFindings) != 1 ||
		lock.manifestFindings[0].Code != warnManifestMalformed {
		t.Errorf("an integer edition: rows = %v, findings = %v, want it malformed", got, lock.manifestFindings)
	}
}

// TestAMemberFileStoredElsewhereIsReportedAsOne: a member manifest the read refuses as a cloud
// placeholder, or as on a userspace filesystem unlike the home's, in a directory the probe passed,
// is reported as stored elsewhere, not as unresolved.
func TestAMemberFileStoredElsewhereIsReportedAsOne(t *testing.T) {
	for err, want := range map[error]fsscan.ErrClass{
		fmt.Errorf("read: %w", fsscan.ErrCloudPlaceholder):    fsscan.ClassCloudPlaceholder,
		fmt.Errorf("read: %w", fsscan.ErrUserspaceFilesystem): fsscan.ClassUserspaceFilesystem,
		fs.ErrNotExist: fsscan.ClassNone,
	} {
		if got := storedElsewhere(err, fsscan.ClassNone); got != want {
			t.Errorf("%v: class %v, want %v", err, got, want)
		}
	}
	if got := storedElsewhere(fsscan.ErrUserspaceFilesystem, fsscan.ClassUserspaceFilesystem); got != fsscan.ClassNone {
		t.Errorf("a userspace filesystem the home is on: class %v, want none", got)
	}

	home, project := projectWith(t, map[string]string{
		cargoLockFile: cargoLock(lockPackage("app", "1.0.0", "", "idna"), lockPackage("member", "1.0.0", ""),
			registryPackage("idna", "1.0.3")),
		cargoManifestFile: "[package]\nname = \"app\"\nversion = \"1.0.0\"\n[workspace]\nmembers = [\"member\"]\n" +
			"[dependencies]\nidna = \"1\"\n"})
	memberFile := filepath.Join(project, "member", cargoManifestFile)
	testutil.WriteFile(t, memberFile, "[package]\nname = \"member\"\nversion = \"1.0.0\"\n")
	saved := seams
	t.Cleanup(func() { seams = saved })
	seams.CloudPlaceholder = func(file *os.File) (bool, error) {
		return strings.HasSuffix(file.Name(), filepath.Join("member", cargoManifestFile)), nil
	}
	rows := run(t, roster(map[string]string{"alice": home}), table.QueryContext{})
	seams = saved
	if got := warnings(rows); len(got) != 1 ||
		!strings.HasPrefix(got[0], cargoManifestFile+": "+warnSentences[warnMemberStoredElsewhere]) {
		t.Errorf("a member manifest that is a cloud placeholder: warnings = %v, want it stored elsewhere", got)
	}
}

// TestManifestsOutsideTheSubsetAreUnresolved: each manifest here is one Cargo refuses, or reads by
// a rule this table does not port, and that the round 2 check read as complete. Each leaves every
// row unrelated and incomplete with one rust_manifest_unresolved row.
func TestManifestsOutsideTheSubsetAreUnresolved(t *testing.T) {
	const pkg = "[package]\nname = \"app\"\nversion = \"0.1.0\"\n"
	const idna = "[dependencies]\nidna = \"1\"\n"
	lockData := cargoLock(lockPackage("app", "0.1.0", "", "idna"), registryPackage("idna", "1.0.3"))
	for name, manifest := range map[string]string{
		"an inherited key the workspace lacks":               pkg + "authors.workspace = true\n" + idna + "[workspace]\n",
		"inherited lints":                                    pkg + idna + "[workspace]\n[lints]\nworkspace = true\n",
		"a leading zero in a pre-release":                    pkg + "[dependencies]\nidna = \"1.0.0-01\"\n",
		"a git URL with a bad port":                          pkg + "[dependencies]\nidna = { git = \"https://example.com:bad/repo\" }\n",
		"a git URL with a user":                              pkg + "[dependencies]\nidna = { git = \"https://git@example.com/repo\" }\n",
		"feature metadata":                                   "cargo-features = [\"feature-metadata\"]\n" + pkg + idna + "[features]\nfoo = { enables = [], doc = \"x\" }\n",
		"a namespaced name":                                  "[package]\nname = \"org::app\"\nversion = \"0.1.0\"\n" + idna,
		"a resolver in both tables":                          pkg + "resolver = \"2\"\n" + idna + "[workspace]\nresolver = \"2\"\n",
		"[patch] and [replace]":                              pkg + idna + "[patch.crates-io]\n[replace]\n",
		"a dependency with no source":                        pkg + "[dependencies]\nidna = {}\n",
		"a branch without git":                               pkg + "[dependencies]\nidna = { version = \"1\", branch = \"main\" }\n",
		"a branch and a tag":                                 pkg + "[dependencies]\nidna = { git = \"https://example.com/idna\", branch = \"main\", tag = \"v1\" }\n",
		"an underscored key":                                 pkg + "edition = \"2024\"\n[dependencies]\nidna = { version = \"1\", default_features = false }\n",
		"an unused optional dependency":                      pkg + "[dependencies]\nidna = { version = \"1\", optional = true }\n[features]\nidna = []\n",
		"default-members":                                    pkg + idna + "[workspace]\ndefault-members = [\"missing\"]\n",
		"not with a trailing comma":                          pkg + "[target.'cfg(not(unix,))'.dependencies]\nidna = \"1\"\n",
		"lints":                                              pkg + idna + "[lints.rust]\n\"rust::unsafe_code\" = \"deny\"\n",
		"default-run":                                        pkg + "default-run = \"missing\"\nautobins = false\n" + idna,
		"a rust-version below the edition's":                 pkg + "edition = \"2024\"\nrust-version = \"1.56\"\n" + idna,
		"an inherited workspace dependency in the workspace": pkg + idna + "[workspace]\n[workspace.dependencies]\nserde = { workspace = true }\n",
		"a key with two sources":                             pkg + idna + "[target.'cfg(unix)'.dependencies]\nidna = { path = \"idna\" }\n",
		"links":                                              pkg + "links = \"z\"\n" + idna,
		"a library crate type":                               pkg + idna + "[lib]\ncrate-type = [\"dylib\", \"cdylib\"]\n",
		"two binaries of one name":                           pkg + idna + "[[bin]]\nname = \"tool\"\n[[bin]]\nname = \"tool\"\n",
		"a binary named build":                               pkg + idna + "[[bin]]\nname = \"build\"\n",
		"a custom profile":                                   pkg + idna + "[profile.custom]\ninherits = \"release\"\n",
		"a [workspace] key outside the subset":               pkg + idna + "[workspace]\n[workspace.lints.rust]\nunsafe_code = \"deny\"\n",
	} {
		lock, got := related(t, lockData, memoryReader(map[string]string{cargoManifestFile: manifest}, nil, 100))
		if lock.related || got["idna@1.0.3"] != "/" || len(lock.manifestFindings) != 1 ||
			lock.manifestFindings[0].Code != warnManifestUnresolved {
			t.Errorf("%s: rows = %v, findings = %v, want unresolved", name, got, lock.manifestFindings)
		}
	}
	// Cargo refuses `publish` other than false without a version.
	if _, verdict := parseManifest([]byte("[package]\nname = \"app\"\npublish = true\n" + idna)); verdict != manifestUnresolved {
		t.Errorf("publish without a version: verdict %d, want unresolved", verdict)
	}
}

// TestImplicitFeaturesInEveryEdition: build_feature_map in Cargo 0.101.0 adds an implicit feature
// for each optional dependency no feature key and no `dep:` names, with no edition check, so a
// 2024 manifest that uses one, or leaves an optional dependency unreferenced, is read as an older
// edition's is, and one that also names the dependency with `dep:` has no implicit feature.
func TestImplicitFeaturesInEveryEdition(t *testing.T) {
	pkg := "[package]\nname = \"app\"\nversion = \"0.1.0\"\n"
	optional := "[dependencies]\nidna = { version = \"1\", optional = true }\n"
	lockData := cargoLock(lockPackage("app", "0.1.0", "", "idna"), registryPackage("idna", "1.0.3"))
	for _, edition := range []string{"2021", "2024"} {
		head := pkg + "edition = \"" + edition + "\"\n" + optional
		for name, manifest := range map[string]string{
			"an implicit feature":       head + "[features]\ndefault = [\"idna\"]\n",
			"no [features]":             head,
			"a feature of another name": head + "[features]\na = []\n",
		} {
			lock, got := related(t, lockData, memoryReader(map[string]string{cargoManifestFile: manifest}, nil, 100))
			if !lock.related || got["idna@1.0.3"] != relationshipDirectRoot+"/"+dependencyTypeOptional {
				t.Errorf("%s, edition %s: rows = %v, findings = %v, want idna direct and optional", name, edition,
					got, lock.manifestFindings)
			}
		}
		if _, verdict := parseManifest([]byte(head + "[features]\na = [\"dep:idna\"]\nb = [\"idna\"]\n")); verdict != manifestUnresolved {
			t.Errorf("dep: and the implicit feature, edition %s: verdict %d, want unresolved", edition, verdict)
		}
	}
}

// TestPathDependenciesThisTableDoesNotResolve: a path dependency that is not plain relative
// segments, or that leaves the project root and comes back into it, which Cargo compares by the
// root's absolute path, leaves the workspace unresolved, and one that leaves it for a sibling is
// no member.
func TestPathDependenciesThisTableDoesNotResolve(t *testing.T) {
	lockData := cargoLock(lockPackage("app", "0.1.0", "", "sub"), lockPackage("sub", "0.1.0", "", "idna"),
		registryPackage("idna", "1.0.3"))
	// Each directory a path below names lexically has the member's manifest, so only the path
	// decides.
	sub := "[package]\nname = \"sub\"\nversion = \"0.1.0\"\n[dependencies]\nidna = \"1\"\n"
	files := map[string]string{"sub/Cargo.toml": sub, "a/sub/Cargo.toml": sub, "C:sub/Cargo.toml": sub,
		`sub\x/Cargo.toml`: sub}
	for name, path := range map[string]string{
		"above the root and back":     "../project/sub",
		"an absolute path":            "/home/alice/project/sub",
		"a Windows drive":             "C:sub",
		"a backslash":                 `sub\\x`,
		"a trailing separator":        "sub/",
		"a . segment":                 "./sub",
		"a doubled separator":         "a//sub",
		"far above the root and back": "../../alice/project/sub",
	} {
		files[cargoManifestFile] = "[package]\nname = \"app\"\nversion = \"0.1.0\"\n[workspace]\n" +
			"[dependencies]\nsub = { path = \"" + path + "\" }\n"
		lock, got := related(t, lockData, memoryReader(files, nil, 100))
		if lock.related || got["idna@1.0.3"] != "/" || len(lock.manifestFindings) != 1 ||
			lock.manifestFindings[0].Code != warnManifestUnresolved {
			t.Errorf("%s: rows = %v, findings = %v, want unresolved", name, got, lock.manifestFindings)
		}
	}
	files[cargoManifestFile] = "[package]\nname = \"app\"\nversion = \"0.1.0\"\n[workspace]\n" +
		"[dependencies]\nsub = { path = \"sub\" }\nother = { path = \"../other\" }\n"
	lockData = cargoLock(lockPackage("app", "0.1.0", "", "sub", "other"), lockPackage("sub", "0.1.0", "", "idna"),
		lockPackage("other", "0.2.0", ""), registryPackage("idna", "1.0.3"))
	// The sibling is a member when its own manifest names this root with package.workspace, which
	// is outside the project and not read, so the members are not established.
	lock, got := related(t, lockData, memoryReader(files, nil, 100))
	if lock.related || got["idna@1.0.3"] != "/" || got["other@0.2.0"] != "/" || len(lock.manifestFindings) != 1 ||
		lock.manifestFindings[0].Code != warnManifestUnresolved {
		t.Errorf("a member and a sibling: rows = %v, findings = %v, want unresolved", got, lock.manifestFindings)
	}
}

// TestMembersWithOneNameAreUnresolved: Cargo refuses a workspace with two members of one package
// name, whatever their versions.
func TestMembersWithOneNameAreUnresolved(t *testing.T) {
	lockData := cargoLock(lockPackage("dup", "0.1.0", "", "idna"), lockPackage("dup", "0.2.0", ""),
		registryPackage("idna", "1.0.3"))
	lock, got := related(t, lockData, memoryReader(map[string]string{
		cargoManifestFile: "[workspace]\nmembers = [\"a\", \"b\"]\n",
		"a/Cargo.toml":    "[package]\nname = \"dup\"\nversion = \"0.1.0\"\n[dependencies]\nidna = \"1\"\n",
		"b/Cargo.toml":    "[package]\nname = \"dup\"\nversion = \"0.2.0\"\n",
	}, nil, 100))
	if lock.related || got["idna@1.0.3"] != "/" || len(lock.manifestFindings) != 1 ||
		lock.manifestFindings[0].Code != warnManifestUnresolved {
		t.Errorf("rows = %v, findings = %v, want unresolved", got, lock.manifestFindings)
	}
}

// TestInheritedPackageKeysTheWorkspaceDefines: a key a member inherits that [workspace.package]
// defines is read, and the edition and rust-version are checked with their inherited values.
func TestInheritedPackageKeysTheWorkspaceDefines(t *testing.T) {
	lockData := cargoLock(lockPackage("app", "0.1.0", "", "idna"), registryPackage("idna", "1.0.3"))
	for workspacePackage, want := range map[string]bool{
		"authors = [\"alice\"]\nedition = \"2021\"\nrust-version = \"1.70\"\n": true,
		"authors = [\"alice\"]\nedition = \"2024\"\nrust-version = \"1.70\"\n": false,
		"edition = \"2021\"\nrust-version = \"1.70\"\n":                        false,
	} {
		lock, got := related(t, lockData, memoryReader(map[string]string{cargoManifestFile: "[package]\n" +
			"name = \"app\"\nversion = \"0.1.0\"\nauthors.workspace = true\nedition.workspace = true\n" +
			"rust-version.workspace = true\n[dependencies]\nidna = \"1\"\n[workspace]\n[workspace.package]\n" +
			workspacePackage}, nil, 100))
		if lock.related != want || (want && got["idna@1.0.3"] != "direct_root/prod") {
			t.Errorf("%q: related = %v, rows = %v, findings = %v, want related %v", workspacePackage,
				lock.related, got, lock.manifestFindings, want)
		}
	}
}

// TestManifestNamesAndTablesCargoMayAccept: a feature-metadata table and a namespaced name, which
// unstable features read, are unresolved, not malformed.
func TestManifestNamesAndTablesCargoMayAccept(t *testing.T) {
	for _, text := range []string{
		"cargo-features = [\"feature-metadata\"]\n[package]\nname = \"app\"\n[features]\nfoo = { enables = [] }\n",
		"cargo-features = [\"open-namespaces\"]\n[package]\nname = \"org::app\"\n",
		"[package]\nname = \"app\"\n[features]\nfoo = { enables = [] }\n",
		"[package]\nname = \"org::app\"\n",
	} {
		if _, verdict := parseManifest([]byte(text)); verdict != manifestUnresolved {
			t.Errorf("%q: verdict %d, want unresolved", text, verdict)
		}
	}
}

// TestRound4ManifestNarrowing: forms the allowlist read as complete that Cargo refuses or reads by
// rules this table does not port, each unresolved now: a path dependency whose `..` segments go
// above the filesystem root, where normalize_path stops, and back into the project, a path
// dependency that is not plain relative segments in a workspace of one, a bare `*` beside another
// comparator or more comparators than the cap, and an `auto` target key.
func TestRound4ManifestNarrowing(t *testing.T) {
	sub := "[package]\nname = \"sub\"\nversion = \"0.1.0\"\n[dependencies]\nidna = \"1\"\n"
	member := func(path string) string {
		return "[package]\nname = \"m\"\nversion = \"0.1.0\"\n[dependencies]\nsub = { path = \"" + path + "\" }\n"
	}
	lockData := cargoLock(lockPackage("m", "0.1.0", "", "sub"), lockPackage("sub", "0.1.0", "", "idna"),
		registryPackage("idna", "1.0.3"))
	for name, path := range map[string]string{
		"above the filesystem root and back": "../../../../a/ws/sub",
		"to the filesystem root and back":    "../../../a/ws/sub",
	} {
		reader := memoryReader(map[string]string{cargoManifestFile: "[workspace]\nmembers = [\"m\"]\n",
			"m/Cargo.toml": member(path), "sub/Cargo.toml": sub}, nil, 100)
		reader.root = "/a/ws"
		lock, got := related(t, lockData, reader)
		if lock.related || got["idna@1.0.3"] != "/" || len(lock.manifestFindings) != 1 ||
			lock.manifestFindings[0].Code != warnManifestUnresolved {
			t.Errorf("%s: rows = %v, findings = %v, want unresolved", name, got, lock.manifestFindings)
		}
	}
	lockData = cargoLock(lockPackage("app", "0.1.0", "", "idna"), registryPackage("idna", "1.0.3"))
	const pkg = "[package]\nname = \"app\"\nversion = \"0.1.0\"\n"
	for name, manifest := range map[string]string{
		"an empty path in a workspace of one":    pkg + "[dependencies]\nidna = { path = \"\" }\n",
		"a . segment in a workspace of one":      pkg + "[dependencies]\nidna = { path = \"./idna\" }\n",
		"an absolute path in a workspace of one": pkg + "[dependencies]\nidna = { path = \"/srv/idna\" }\n",
		"a path back into the root":              pkg + "[dependencies]\nidna = { path = \"../project/idna\" }\n",
		"a bare * after a comparator":            pkg + "[dependencies]\nidna = \">=1.0, *\"\n",
		"a bare * before a comparator":           pkg + "[dependencies]\nidna = \"*, >=1\"\n",
		"a bare * in a table":                    pkg + "[dependencies]\nidna = { version = \"<2, *\" }\n",
		"more comparators than the cap": pkg + "[dependencies]\nidna = \"" +
			strings.Repeat(">=1.0, ", 16) + "<2\"\n",
		"autobins":                  pkg + "autobins = false\n[dependencies]\nidna = \"1\"\n",
		"every auto key false":      pkg + "autolib = false\nautobins = false\nautoexamples = false\nautotests = false\nautobenches = false\n[dependencies]\nidna = \"1\"\n",
		"autotests beside a binary": pkg + "autotests = true\n[dependencies]\nidna = \"1\"\n[[bin]]\nname = \"tool\"\n",
	} {
		lock, got := related(t, lockData, memoryReader(map[string]string{cargoManifestFile: manifest}, nil, 100))
		if lock.related || got["idna@1.0.3"] != "/" || len(lock.manifestFindings) != 1 ||
			lock.manifestFindings[0].Code != warnManifestUnresolved {
			t.Errorf("%s: rows = %v, findings = %v, want unresolved", name, got, lock.manifestFindings)
		}
	}
	for _, requirement := range []string{"*", " * ", ">=1, <2", "1.*", strings.Repeat("1, ", 15) + "1"} {
		lock, got := related(t, lockData, memoryReader(map[string]string{cargoManifestFile: pkg +
			"[dependencies]\nidna = \"" + requirement + "\"\n"}, nil, 100))
		if !lock.related || got["idna@1.0.3"] != "direct_root/prod" {
			t.Errorf("%q: rows = %v, findings = %v, want idna direct", requirement, got, lock.manifestFindings)
		}
	}
}

// TestManifestVerdictDoesNotDependOnKeyOrder: a manifest with a value Cargo refuses beside a key
// outside the subset is malformed on every parse, whatever order Go iterates its tables in.
func TestManifestVerdictDoesNotDependOnKeyOrder(t *testing.T) {
	const pkg = "[package]\nname = \"app\"\nversion = \"0.1.0\"\n"
	for _, text := range []string{
		"[package]\nname = \"app\"\nversion = 123\nauthors = { workspace = false }\n",
		pkg + "[profile]\ndev = \"bad\"\ncustom = {}\n",
		pkg + "[profile.dev]\ndebug-assertions = \"x\"\nunknown = 1\n",
		pkg + "[dependencies]\nidna = { version = \"1\", optional = \"yes\", registry = \"x\" }\n",
		pkg + "[dependencies]\nidna = { workspace = true, optional = \"yes\", registry = \"x\" }\n",
		pkg + "[lib]\ntest = \"no\"\ncrate-type = [\"rlib\"]\n",
		pkg + "[[bin]]\nname = \"build\"\ntest = \"no\"\n",
	} {
		for range 200 {
			if _, verdict := parseManifest([]byte(text)); verdict != manifestMalformed {
				t.Errorf("%q: verdict %d, want malformed", text, verdict)
				break
			}
		}
	}
}

// TestMatchedMemberPathsCountAsGlobWork: copying each name a wildcard matched onto a long
// directory counts toward the glob work bound, as a literal join does, so the paths a pattern
// keeps are bounded too.
func TestMatchedMemberPathsCountAsGlobWork(t *testing.T) {
	files := map[string]string{}
	long := strings.Repeat("d", 90000)
	for number := range 200 {
		files[fmt.Sprintf("%s/%d/Cargo.toml", long, number)] = "[package]\nname = \"m\"\n"
	}
	finder := memberFinder{reader: memoryReader(files, nil, 100), seen: map[string]bool{}}
	if _, verdict, stopped := finder.expand("*/*"); verdict != manifestUnresolved || stopped {
		t.Errorf("200 names under a long directory: verdict %d, stopped %v, work %d, want unresolved", verdict,
			stopped, finder.globWork)
	}
}

// TestAReplacementOnThisDisk: a `replace` that names a package with no source through a `path+`
// source may be applied, as Cargo takes that package's path from the workspace, so the replaced
// package is dropped and counted, and the manifests leave every row unrelated.
func TestAReplacementOnThisDisk(t *testing.T) {
	lockData := "version = 3\n\n" +
		lockPackage("app", "0.1.0", "", "bar 1.0.0", "foo 1.0.0") +
		lockPackage("bar", "1.0.0", "") +
		"[[package]]\nname = \"foo\"\nversion = \"1.0.0\"\nsource = \"" + cratesIO + "\"\n" +
		"replace = \"bar 1.0.0 (path+file:///Users/alice/app/bar)\"\n"
	result := parseText(lockData)
	if _, listed := entryNamed(result, "foo"); listed || result.Dropped != 1 {
		t.Errorf("parsed: %+v, want foo dropped as replaced", result)
	}
	project := map[string]string{cargoManifestFile: "[package]\n" +
		"name = \"app\"\nversion = \"0.1.0\"\nedition = \"2021\"\n[dependencies]\nbar = { path = \"bar\" }\n" +
		"foo = \"1.0\"\n", "bar/Cargo.toml": "[package]\nname = \"bar\"\nversion = \"1.0.0\"\n"}
	lock, got := related(t, lockData, memoryReader(project, nil, 100))
	if lock.related || got["bar@1.0.0"] != "/" || len(lock.manifestFindings) != 1 ||
		lock.manifestFindings[0].Code != warnManifestUnresolved {
		t.Errorf("related: rows = %v, findings = %v, want unresolved", got, lock.manifestFindings)
	}
	// The same project without the replacement is related, so the replacement alone leaves it
	// unresolved above.
	unreplaced := strings.Replace(lockData, "replace = \"bar 1.0.0 (path+file:///Users/alice/app/bar)\"\n", "", 1)
	if lock, got := related(t, unreplaced, memoryReader(project, nil, 100)); !lock.related ||
		got["foo@1.0.0"] != "direct_root/prod" || len(lock.manifestFindings) != 0 {
		t.Errorf("without the replacement: rows = %v, findings = %v, want related", got, lock.manifestFindings)
	}
}

// TestATableOutsideTheSubsetDoesNotHideAValueCargoRefuses: the verdict is the worst across every
// table, so a value of a type Cargo refuses is malformed beside a table outside the subset, and a
// manifest that only has such a table is unresolved.
func TestATableOutsideTheSubsetDoesNotHideAValueCargoRefuses(t *testing.T) {
	for text, want := range map[string]manifestVerdict{
		"[package]\nname = \"app\"\nversion = \"0.1.0\"\nedition = 2018\n[lints.rust]\nunsafe_code = \"forbid\"\n":                manifestMalformed,
		"[package]\nname = \"app\"\nversion = \"0.1.0\"\nedition = \"2018\"\n[lints.rust]\nunsafe_code = \"forbid\"\n":            manifestUnresolved,
		"[package]\nname = \"app\"\nversion = \"0.1.0\"\n[project]\nname = \"app\"\n[dependencies]\nidna = { version = false }\n": manifestMalformed,
		"[package]\nname = \"app\"\nversion = \"0.1.0\"\nresolver = \"2\"\n[workspace]\nresolver = \"2\"\n[bin]\nname = \"x\"\n":  manifestMalformed,
	} {
		if _, verdict := parseManifest([]byte(text)); verdict != want {
			t.Errorf("%q: verdict %v, want %v", text, verdict, want)
		}
	}
}

// TestADeclarationWithNoLockEdge: a package the manifest declares that the member's record has no
// edge to means the lock file lags the manifest, so it is unresolved rather than indirect.
func TestADeclarationWithNoLockEdge(t *testing.T) {
	lockData := cargoLock(
		lockPackage("app", "0.1.0", "", "serde_json 1.0.0 ("+cratesIO+")"),
		lockPackage("serde_json", "1.0.0", cratesIO, "memchr 2.7.0 ("+cratesIO+")"),
		lockPackage("memchr", "2.7.0", cratesIO))
	manifest := "[package]\nname = \"app\"\nversion = \"0.1.0\"\n[dependencies]\nserde_json = \"1\"\n"
	lock, got := related(t, lockData, memoryReader(map[string]string{cargoManifestFile: manifest}, nil, 100))
	if !lock.related || got["memchr@2.7.0"] != "indirect/" || got["serde_json@1.0.0"] != "direct_root/prod" {
		t.Errorf("agreeing files: rows = %v, findings = %v, want memchr indirect", got, lock.manifestFindings)
	}
	lock, got = related(t, lockData, memoryReader(map[string]string{cargoManifestFile: manifest +
		"memchr = \"2\"\n"}, nil, 100))
	if lock.related || got["memchr@2.7.0"] != "/" || len(lock.manifestFindings) != 1 ||
		lock.manifestFindings[0].Code != warnManifestUnresolved {
		t.Errorf("a declaration with no edge: rows = %v, findings = %v, want unresolved", got, lock.manifestFindings)
	}
}

// TestRound6ManifestNarrowing: forms the allowlist read as complete, or as malformed, that Cargo
// refuses or reads by rules this table does not port, each unresolved now: `build = true` or a
// list, a feature that lists itself, and a member inheriting `readme = false`. Features that reach
// each other through others are complete, as Cargo's require_feature stops at one it has enabled.
// `all()` and `any()` with no expression are complete, since cargo-platform's Parser::expr reads
// them, and so is a plain `r`, which its Tokenizer reads as an ordinary identifier, while
// `r#custom` stays unresolved.
func TestRound6ManifestNarrowing(t *testing.T) {
	lockData := cargoLock(lockPackage("app", "0.1.0", "", "idna"), registryPackage("idna", "1.0.3"))
	const pkg = "[package]\nname = \"app\"\nversion = \"0.1.0\"\n"
	const dep = "[dependencies]\nidna = \"1\"\n"
	for name, manifest := range map[string]string{
		"build = true":          pkg + "build = true\n" + dep,
		"build as a list":       "cargo-features = [\"multiple-build-scripts\"]\n" + pkg + "build = [\"a.rs\", \"b.rs\"]\n" + dep,
		"build as a list alone": pkg + "build = [\"a.rs\"]\n" + dep,
		"cfg(all(,))":           pkg + "[target.'cfg(all(,))'.dependencies]\nidna = \"1\"\n",
		"cfg(any(unix,,))":      pkg + "[target.'cfg(any(unix,,))'.dependencies]\nidna = \"1\"\n",
		"cfg(r#custom)":         pkg + "[target.'cfg(r#custom)'.dependencies]\nidna = \"1\"\n",
		"a feature on itself":   pkg + "[features]\ndefault = [\"default\"]\n" + dep,
		"inheriting readme = false": pkg + "readme.workspace = true\n" + dep +
			"[workspace]\n[workspace.package]\nreadme = false\n",
	} {
		lock, got := related(t, lockData, memoryReader(map[string]string{cargoManifestFile: manifest}, nil, 100))
		if lock.related || got["idna@1.0.3"] != "/" || len(lock.manifestFindings) != 1 ||
			lock.manifestFindings[0].Code != warnManifestUnresolved {
			t.Errorf("%s: rows = %v, findings = %v, want unresolved", name, got, lock.manifestFindings)
		}
	}
	// The forms Cargo reads stay complete.
	for name, manifest := range map[string]string{
		"build = false":            pkg + "build = false\n" + dep,
		"build as a path":          pkg + "build = \"build.rs\"\n" + dep,
		"cfg(all(unix,))":          pkg + "[target.'cfg(all(unix,))'.dependencies]\nidna = \"1\"\n",
		"cfg(all())":               pkg + "[target.'cfg(all())'.dependencies]\nidna = \"1\"\n",
		"cfg(any())":               pkg + "[target.'cfg(any())'.dependencies]\nidna = \"1\"\n",
		"cfg(not(any()))":          pkg + "[target.'cfg(not(any()))'.dependencies]\nidna = \"1\"\n",
		"cfg(any(unix, windows))":  pkg + "[target.'cfg(any(unix, windows))'.dependencies]\nidna = \"1\"\n",
		"cfg(r)":                   pkg + "[target.'cfg(r)'.dependencies]\nidna = \"1\"\n",
		"cfg(any(r, r = \"x\"))":   pkg + "[target.'cfg(any(r, r = \"x\"))'.dependencies]\nidna = \"1\"\n",
		"features in a chain":      pkg + "[features]\ndefault = [\"a\"]\na = [\"b\"]\nb = []\n" + dep,
		"a two-feature cycle":      pkg + "[features]\na = [\"b\"]\nb = [\"a\"]\n" + dep,
		"a cycle past a feature":   pkg + "[features]\ndefault = [\"a\"]\na = [\"b\"]\nb = [\"c\"]\nc = [\"a\"]\n" + dep,
		"inheriting a readme path": pkg + "readme.workspace = true\n" + dep + "[workspace]\n[workspace.package]\nreadme = \"README.md\"\n",
	} {
		lock, got := related(t, lockData, memoryReader(map[string]string{cargoManifestFile: manifest}, nil, 100))
		if !lock.related || got["idna@1.0.3"] != "direct_root/prod" {
			t.Errorf("%s: rows = %v, findings = %v, want idna direct", name, got, lock.manifestFindings)
		}
	}
	// A build value of a type serde refuses is still malformed.
	if _, verdict := parseManifest([]byte(pkg + "build = 1\n")); verdict != manifestMalformed {
		t.Errorf("build = 1: verdict %d, want malformed", verdict)
	}
	if _, verdict := parseManifest([]byte(pkg + "build = [1]\n")); verdict != manifestMalformed {
		t.Errorf("build = [1]: verdict %d, want malformed", verdict)
	}
}

// TestRequirementMatching: requirements match versions as the semver crate's matches_req does,
// pre-releases included.
func TestRequirementMatching(t *testing.T) {
	for _, test := range []struct {
		requirement, version string
		want                 bool
	}{
		{"1.2.3", "1.9.0", true}, {"1.2.3", "1.2.2", false}, {"1.2.3", "2.0.0", false},
		{"1.2.3", "1.2.3-alpha", false}, {"1.0.0", "1.0.0+build", true}, {">1.0.0", "1.0.0+build", false},
		{">=1.2.3-alpha", "1.2.3-beta", true}, {">=1.2.3-alpha", "1.2.4-beta", false},
		{"*", "1.0.0", true}, {"*", "1.0.0-alpha", false}, {" * ", "0.1.0", true},
		{"^0.2.3", "0.2.9", true}, {"^0.2.3", "0.3.0", false}, {"^0.0.3", "0.0.4", false}, {"^0.0.3", "0.0.3", true},
		{"0.2", "0.2.9", true}, {"0.2", "0.3.0", false}, {"0", "0.9.0", true}, {"0.0", "0.1.0", false},
		{"~1.2", "1.2.9", true}, {"~1.2", "1.3.0", false}, {"~1.2.3", "1.2.2", false}, {"~1", "1.9.0", true},
		{"<1.2", "1.1.9", true}, {"<1.2", "1.2.0", false}, {"<=1.2", "1.2.7", true}, {"< 2", "1.9.9", true},
		{"=1.2", "1.2.5", true}, {"=1.2.3", "1.2.4", false}, {"= 1.2.3", "1.2.3", true},
		{"1.*", "1.9.0", true}, {"1.*", "2.0.0", false}, {"1.2.*", "1.2.7", true}, {"1.2.*", "1.3.0", false},
		{">=1.0, <1.5", "1.4.9", true}, {">=1.0, <1.5", "1.5.0", false},
		{"^1.2.3-alpha.1", "1.2.3-alpha.beta", true}, {"^1.2.3-alpha.1", "1.2.3-alpha", false},
		{"^1.2.3-alpha.2", "1.2.3-alpha.10", true}, {"^1.2.3-alpha.10", "1.2.3-alpha.2", false},
		{"^1.2.3-alpha", "1.2.3", true}, {"=1.2.3-rc.1", "1.2.3-rc.1", true}, {"=1.2.3-rc.1", "1.2.3", false},
		{"=1.0.228+vendor.1", "1.0.228", true}, {"=1.0.228+vendor.1", "1.0.229", false},
		{"^1.2.3-rc.1+b-1.002", "1.2.3-rc.1", true}, {">= 1.2.3+x, <2", "1.9.0", true},
	} {
		comparators, parsed := parseRequirement(test.requirement)
		version, versionParsed := parseSemVersion(test.version)
		if !parsed || !versionParsed {
			t.Errorf("%q, %q: not parsed", test.requirement, test.version)
			continue
		}
		if got := requirementMatches(comparators, version); got != test.want {
			t.Errorf("%q matches %q = %v, want %v", test.requirement, test.version, got, test.want)
		}
	}
}

// TestDeclarationsMatchTheLockFile: a declaration whose requirement or source does not select the
// package its edge names, an edge no declaration selects, and a path dependency whose requirement
// does not match the package's version each mean the lock file lags the manifest, and leave the
// relationships unresolved.
func TestDeclarationsMatchTheLockFile(t *testing.T) {
	commit := strings.Repeat("a", 40)
	const pkg = "[package]\nname = \"app\"\nversion = \"0.1.0\"\n"
	registry := cargoLock(lockPackage("app", "0.1.0", "", "serde"), registryPackage("serde", "1.0.200"))
	git := cargoLock(lockPackage("app", "0.1.0", "", "serde"),
		lockPackage("serde", "1.0.200", "git+https://github.com/org/serde?branch=dev#"+commit))
	path := cargoLock(lockPackage("app", "0.1.0", "", "sub"), lockPackage("sub", "0.1.0", ""))
	stale := cargoLock(lockPackage("app", "0.1.0", "", "serde", "idna"), registryPackage("serde", "1.0.200"),
		registryPackage("idna", "1.0.3"))
	for name, test := range map[string]struct{ lock, manifest string }{
		"an exact requirement another version":  {registry, pkg + "[dependencies]\nserde = \"=1.0.219\"\n"},
		"a caret requirement above the version": {registry, pkg + "[dependencies]\nserde = \"1.1\"\n"},
		"a requirement in a table":              {registry, pkg + "[dependencies]\nserde = { version = \"2\" }\n"},
		"git declared, registry locked":         {registry, pkg + "[dependencies]\nserde = { git = \"https://github.com/org/serde\" }\n"},
		"registry declared, git locked":         {git, pkg + "[dependencies]\nserde = \"1\"\n"},
		"another branch":                        {git, pkg + "[dependencies]\nserde = { git = \"https://github.com/org/serde\", branch = \"main\" }\n"},
		"another repository":                    {git, pkg + "[dependencies]\nserde = { git = \"https://github.com/org/serde2\", branch = \"dev\" }\n"},
		"a path requirement the version fails":  {path, pkg + "[dependencies]\nsub = { path = \"sub\", version = \"0.2\" }\n"},
		"path declared, registry locked":        {registry, pkg + "[dependencies]\nserde = { path = \"serde\" }\n"},
		"an edge no declaration selects":        {stale, pkg + "[dependencies]\nserde = \"1\"\n"},
		"an inherited requirement the version fails": {registry, pkg + "[dependencies]\nserde.workspace = true\n" +
			"[workspace]\n[workspace.dependencies]\nserde = \"=1.0.219\"\n"},
	} {
		lock, got := related(t, test.lock, memoryReader(pathPackages(test.manifest), nil, 100))
		if lock.related || len(lock.manifestFindings) != 1 || lock.manifestFindings[0].Code != warnManifestUnresolved {
			t.Errorf("%s: rows = %v, findings = %v, want unresolved", name, got, lock.manifestFindings)
		}
	}
	for name, test := range map[string]struct{ lock, manifest, row, want string }{
		"a caret requirement":  {registry, pkg + "[dependencies]\nserde = \"1.0.100\"\n", "serde@1.0.200", "direct_root/prod"},
		"an exact requirement": {registry, pkg + "[dependencies]\nserde = \"=1.0.200\"\n", "serde@1.0.200", "direct_root/prod"},
		"a range":              {registry, pkg + "[dev-dependencies]\nserde = \">=1.0, <2\"\n", "serde@1.0.200", "direct_root/dev"},
		"a wildcard":           {registry, pkg + "[dependencies]\nserde = \"1.0.*\"\n", "serde@1.0.200", "direct_root/prod"},
		"a git branch":         {git, pkg + "[dependencies]\nserde = { git = \"https://github.com/Org/Serde.git\", branch = \"dev\" }\n", "serde@1.0.200", "direct_root/prod"},
		"a git branch and version": {git, pkg + "[dependencies]\nserde = { git = \"https://github.com/org/serde\", branch = \"dev\", version = \"1\" }\n",
			"serde@1.0.200", "direct_root/prod"},
		"a path with no version": {path, pkg + "[dependencies]\nsub = { path = \"sub\" }\n", "sub@0.1.0", "direct_root/prod"},
		"a path with a version":  {path, pkg + "[dependencies]\nsub = { path = \"sub\", version = \"0.1\" }\n", "sub@0.1.0", "direct_root/prod"},
		"an inherited requirement": {registry, pkg + "[dependencies]\nserde.workspace = true\n[workspace]\n[workspace.dependencies]\nserde = \"=1.0.200\"\n",
			"serde@1.0.200", "direct_root/prod"},
	} {
		lock, got := related(t, test.lock, memoryReader(pathPackages(test.manifest), nil, 100))
		if !lock.related || got[test.row] != test.want {
			t.Errorf("%s: rows = %v, findings = %v, want %s %s", name, got, lock.manifestFindings, test.row, test.want)
		}
	}
}

// TestAnExcludeCoversTheDirectoriesUnderIt: Cargo's is_excluded compares by Path::starts_with, so
// an exclude entry covers every directory under it, and a members entry as written that starts a
// directory keeps it a member.
func TestAnExcludeCoversTheDirectoriesUnderIt(t *testing.T) {
	member := func(name string) string {
		return "[package]\nname = \"" + name + "\"\nversion = \"0.1.0\"\n"
	}
	files := map[string]string{
		"crates/keep/pkg/Cargo.toml":    member("pkg"),
		"crates/skip/nested/Cargo.toml": member("nested"),
		"crates/skipper/x/Cargo.toml":   member("x"),
	}
	for members, want := range map[string]string{
		`"crates/*/*"`:                       "crates/keep/pkg,crates/skipper/x",
		`"crates/*/*", "crates/skip/nested"`: "crates/keep/pkg,crates/skip/nested,crates/skipper/x",
	} {
		root, _ := parseManifest([]byte("[workspace]\nmembers = [" + members + "]\nexclude = [\"crates/skip\"]\n"))
		found := findMembers(root, memoryReader(files, nil, 100))
		var dirs []string
		for _, workspaceMember := range found.members {
			dirs = append(dirs, workspaceMember.dir)
		}
		sort.Strings(dirs)
		if found.verdict != manifestRead || strings.Join(dirs, ",") != want {
			t.Errorf("members %s: %v, verdict %d, want %s", members, dirs, found.verdict, want)
		}
	}
}

// TestAnEdgeWithNoSourceNamesThePathPackage: lookup_id in Cargo 0.101.0 resolves an edge with no
// source to the one path package of its name and version, beside a registry package with them, so
// the member's path dependency is direct and the registry package another package reaches is
// indirect. Two path packages of one name and version leave the edge unresolved.
func TestAnEdgeWithNoSourceNamesThePathPackage(t *testing.T) {
	const manifest = "[package]\nname = \"app\"\nversion = \"0.1.0\"\n[dependencies]\nserde = { path = \"vendor/serde\" }\nidna = \"1\"\n"
	lockData := cargoLock(lockPackage("app", "0.1.0", "", "idna", "serde 1.0.200"),
		lockPackage("idna", "1.0.3", cratesIO, "serde 1.0.200 ("+cratesIO+")"),
		lockPackage("serde", "1.0.200", ""), registryPackage("serde", "1.0.200"))
	lock, got := related(t, lockData, memoryReader(map[string]string{cargoManifestFile: manifest,
		"vendor/serde/Cargo.toml": "[package]\nname = \"serde\"\nversion = \"1.0.200\"\n"}, nil, 100))
	if !lock.related || got["idna@1.0.3"] != "direct_root/prod" {
		t.Fatalf("rows = %v, findings = %v, want relationships", got, lock.manifestFindings)
	}
	pathRows, registryRows := 0, 0
	for _, entry := range lock.Entries {
		switch {
		case entry.Name != "serde":
		case entry.Kind == "local" && entry.Host == "" && entry.Relationship == "direct_root":
			pathRows++
		case entry.Kind == "remote" && entry.Host == "github.com" && entry.Relationship == "indirect":
			registryRows++
		default:
			t.Errorf("%+v, want the path serde direct_root or the registry serde indirect", entry)
		}
	}
	if pathRows != 1 || registryRows != 1 {
		t.Errorf("%d path serde rows and %d registry serde rows, want one of each: %+v", pathRows, registryRows,
			lock.Entries)
	}
	twoPaths := cargoLock(lockPackage("app", "0.1.0", "", "idna", "serde 1.0.200"),
		lockPackage("idna", "1.0.3", cratesIO, "serde 1.0.200 ("+cratesIO+")"),
		lockPackage("serde", "1.0.200", ""), lockPackage("serde", "1.0.200", "path+file:///srv/serde"),
		registryPackage("serde", "1.0.200"))
	pathRecords := 0
	for _, record := range parseCargo([]byte(twoPaths)).records {
		if record.name == "serde" && (!record.hasSource || record.source.Path) {
			pathRecords++
		}
	}
	if pathRecords != 2 {
		t.Fatalf("two path packages: %d path records parsed, want 2", pathRecords)
	}
	// The path manifest the first case reads is there too, so only the second path record can
	// leave the edge unresolved.
	if lock, got := related(t, twoPaths, memoryReader(map[string]string{cargoManifestFile: manifest,
		"vendor/serde/Cargo.toml": "[package]\nname = \"serde\"\nversion = \"1.0.200\"\n"}, nil, 100)); lock.related {
		t.Errorf("two path packages: rows = %v, want unresolved", got)
	}
}

// TestOneDependencyInSeveralTablesComparesNormalizedPaths: Cargo compares a name's SourceIds across
// its dependency tables, and a path dependency's path is normalized first, so `tmp/../sub` and
// `sub` are one source, and `other` is another.
func TestOneDependencyInSeveralTablesComparesNormalizedPaths(t *testing.T) {
	const pkg = "[package]\nname = \"app\"\nversion = \"0.1.0\"\n[dependencies]\nsub = { path = \"sub\" }\n"
	for second, want := range map[string]manifestVerdict{
		"tmp/../sub": manifestRead,
		"sub":        manifestRead,
		"other":      manifestUnresolved,
	} {
		if _, verdict := parseManifest([]byte(pkg + "[build-dependencies]\nsub = { path = \"" + second + "\" }\n")); verdict != want {
			t.Errorf("sub and %s: verdict %v, want %v", second, verdict, want)
		}
	}
}

// TestOneDependencyInSeveralTablesComparesCanonicalGitURLs: Cargo compares a name's git sources by
// their canonical URL and reference, so `serde` and `serde.git` are one source and the
// relationships are set, and another repository, branch or kind of reference is another source.
func TestOneDependencyInSeveralTablesComparesCanonicalGitURLs(t *testing.T) {
	const first = "git = \"https://github.com/org/serde.git\", branch = \"dev\""
	source := "git+https://github.com/org/serde.git?branch=dev#" + strings.Repeat("a", 40)
	lockData := cargoLock(lockPackage("app", "0.1.0", "", "serde"), lockPackage("serde", "1.0.200", source))
	for second, want := range map[string]bool{
		first: true,
		"git = \"https://github.com/org/serde\", branch = \"dev\"":      true,
		"git = \"https://github.com/Org/Serde/\", branch = \"dev\"":     true,
		"git = \"https://github.com/org/serde\"":                        false,
		"git = \"https://github.com/org/serde\", branch = \"main\"":     false,
		"git = \"https://github.com/org/serde\", tag = \"dev\"":         false,
		"git = \"https://github.com/other/serde\", branch = \"dev\"":    false,
		"git = \"https://example.com/org/serde.git\", branch = \"dev\"": false,
		"version = \"1\"": false,
	} {
		manifest := "[package]\nname = \"app\"\nversion = \"0.1.0\"\n[dependencies]\nserde = { " + first +
			" }\n[build-dependencies]\nserde = { " + second + " }\n"
		if _, verdict := parseManifest([]byte(manifest)); (verdict == manifestRead) != want {
			t.Errorf("%s: verdict %v, want read %v", second, verdict, want)
		}
		lock, got := related(t, lockData, memoryReader(map[string]string{cargoManifestFile: manifest}, nil, 100))
		if lock.related != want || want && got["serde@1.0.200"] != "direct_root/prod" {
			t.Errorf("%s: rows = %v, related %v, want %v", second, got, lock.related, want)
		}
	}
}

// TestAFeatureNamedForItsDependency: `serde = ["dep:serde", "serde/std"]` enables the optional
// dependency and one of its features, which Cargo reads, so it is no feature on itself.
func TestAFeatureNamedForItsDependency(t *testing.T) {
	lockData := cargoLock(lockPackage("app", "0.1.0", "", "serde"), registryPackage("serde", "1.0.200"))
	manifest := "[package]\nname = \"app\"\nversion = \"0.1.0\"\nedition = \"2021\"\n" +
		"[dependencies]\nserde = { version = \"1\", optional = true }\n[features]\nserde = [\"dep:serde\", \"serde/std\"]\n"
	lock, got := related(t, lockData, memoryReader(map[string]string{cargoManifestFile: manifest}, nil, 100))
	if !lock.related || got["serde@1.0.200"] != "direct_root/optional" {
		t.Errorf("rows = %v, findings = %v, want serde direct and optional", got, lock.manifestFindings)
	}
}

// TestDeclarationsThatNameOnePackageTwice: Cargo refuses two declarations that select one package
// under different names, compared with `-` replaced by `_` (extern_crate_name_and_dep_name), so
// the relationships are not established, and `a-b` beside `a_b` is one name.
func TestDeclarationsThatNameOnePackageTwice(t *testing.T) {
	lockData := cargoLock(lockPackage("app", "0.1.0", "", "dep"), lockPackage("dep", "1.0.0", ""))
	const pkg = "[package]\nname = \"app\"\nversion = \"0.1.0\"\n[dependencies]\n"
	for name, test := range map[string]struct {
		declarations string
		related      bool
	}{
		"two names": {"a = { package = \"dep\", path = \"dep\" }\nb = { package = \"dep\", path = \"dep\" }\n", false},
		"renamed and not": {"dep = { path = \"dep\" }\n[dev-dependencies]\n" +
			"b = { package = \"dep\", path = \"dep\" }\n", false},
		"exact versions": {"a = { package = \"dep\", path = \"dep\", version = \"=1.0.0\" }\n" +
			"b = { package = \"dep\", path = \"dep\", version = \"=1.0.0\" }\n", false},
		"one name normalized": {"a-b = { package = \"dep\", path = \"dep\" }\n[dev-dependencies]\n" +
			"a_b = { package = \"dep\", path = \"dep\" }\n", true},
	} {
		lock, got := related(t, lockData, memoryReader(map[string]string{cargoManifestFile: pkg + test.declarations,
			"dep/Cargo.toml": "[package]\nname = \"dep\"\nversion = \"1.0.0\"\n"}, nil, 100))
		if lock.related != test.related {
			t.Errorf("%s: related = %v, rows = %v, findings = %v, want related = %v", name, lock.related, got,
				lock.manifestFindings, test.related)
		}
		if !test.related && (got["dep@1.0.0"] != "/" || len(lock.manifestFindings) != 1 ||
			lock.manifestFindings[0].Code != warnManifestUnresolved) {
			t.Errorf("%s: rows = %v, findings = %v, want unresolved", name, got, lock.manifestFindings)
		}
	}
}

// TestMemberPathDependenciesSelectTheMember: a path dependency on a workspace member selects the
// package in the member's manifest, so an edge to another version of its name, a declaration of
// another name, or a path to an excluded directory or one with no package leaves the
// relationships unresolved.
func TestMemberPathDependenciesSelectTheMember(t *testing.T) {
	const root = "[workspace]\nmembers = [\"crates/a\", \"crates/b\"]\n"
	const memberB = "[package]\nname = \"b\"\nversion = \"1.0.0\"\n"
	memberA := func(declaration string) string {
		return "[package]\nname = \"a\"\nversion = \"0.1.0\"\n[dependencies]\n" + declaration + "\n"
	}
	for name, test := range map[string]struct {
		lock    string
		files   map[string]string
		related bool
	}{
		"edge to the member": {
			cargoLock(lockPackage("a", "0.1.0", "", "b"), lockPackage("b", "1.0.0", "")),
			map[string]string{cargoManifestFile: root, "crates/a/Cargo.toml": memberA("b = { path = \"../b\" }"),
				"crates/b/Cargo.toml": memberB}, true},
		"edge to another version": {
			cargoLock(lockPackage("a", "0.1.0", "", "b 2.0.0"), lockPackage("b", "1.0.0", ""), lockPackage("b", "2.0.0", "")),
			map[string]string{cargoManifestFile: root, "crates/a/Cargo.toml": memberA("b = { path = \"../b\" }"),
				"crates/b/Cargo.toml": memberB}, false},
		"another name": {
			cargoLock(lockPackage("a", "0.1.0", "", "ghost"), lockPackage("b", "1.0.0", ""), lockPackage("ghost", "0.1.0", "")),
			map[string]string{cargoManifestFile: root, "crates/a/Cargo.toml": memberA("ghost = { path = \"../b\" }"),
				"crates/b/Cargo.toml": memberB}, false},
		"the virtual root": {
			cargoLock(lockPackage("a", "0.1.0", "", "ghost"), lockPackage("b", "1.0.0", ""), lockPackage("ghost", "0.1.0", "")),
			map[string]string{cargoManifestFile: root, "crates/a/Cargo.toml": memberA("ghost = { path = \"../..\" }"),
				"crates/b/Cargo.toml": memberB}, false},
		"an excluded directory": {
			cargoLock(lockPackage("a", "0.1.0", "", "c"), lockPackage("c", "2.0.0", "")),
			map[string]string{cargoManifestFile: "[workspace]\nmembers = [\"crates/a\"]\nexclude = [\"crates/c\"]\n",
				"crates/a/Cargo.toml": memberA("c = { path = \"../c\" }"),
				"crates/c/Cargo.toml": "[package]\nname = \"c\"\nversion = \"1.0.0\"\n"}, false},
	} {
		lock, got := related(t, test.lock, memoryReader(test.files, nil, 100))
		if lock.related != test.related {
			t.Errorf("%s: related = %v, rows = %v, findings = %v, want related = %v", name, lock.related, got,
				lock.manifestFindings, test.related)
		}
		if !test.related && (len(lock.manifestFindings) != 1 || lock.manifestFindings[0].Code != warnManifestUnresolved) {
			t.Errorf("%s: findings = %v, want unresolved", name, lock.manifestFindings)
		}
	}
}

// pathPackages is a project with a root manifest and the manifests of the path packages `sub`
// 0.1.0 and `serde` 1.0.200 beside it.
func pathPackages(manifest string) map[string]string {
	return map[string]string{cargoManifestFile: manifest,
		"sub/Cargo.toml":   "[package]\nname = \"sub\"\nversion = \"0.1.0\"\n",
		"serde/Cargo.toml": "[package]\nname = \"serde\"\nversion = \"1.0.200\"\n"}
}

// TestPathDependenciesOfAWorkspaceOfOne: a path dependency of a root package with no [workspace]
// selects the package in its directory's manifest, so an edge to another version of its name is
// unresolved, and so is a dependency whose manifest is missing, has no package or another name,
// inherits its version, is outside the project or is past the budget.
func TestPathDependenciesOfAWorkspaceOfOne(t *testing.T) {
	const root = "[package]\nname = \"app\"\nversion = \"0.1.0\"\n[dependencies]\ndep = { path = \"dep\" }\n"
	lockData := cargoLock(lockPackage("app", "0.1.0", "", "dep"), lockPackage("dep", "2.0.0", ""))
	dep := func(body string) map[string]string {
		return map[string]string{cargoManifestFile: root, "dep/Cargo.toml": body}
	}
	lock, got := related(t, lockData, memoryReader(dep("[package]\nname = \"dep\"\nversion = \"2.0.0\"\n"), nil, 100))
	if !lock.related || got["dep@2.0.0"] != "direct_root/prod" {
		t.Errorf("the manifest's version: rows = %v, findings = %v, want dep direct", got, lock.manifestFindings)
	}
	for name, test := range map[string]struct {
		files  map[string]string
		budget int
	}{
		"another version":      {dep("[package]\nname = \"dep\"\nversion = \"1.0.0\"\n"), 100},
		"no manifest":          {map[string]string{cargoManifestFile: root}, 100},
		"no package":           {dep("[workspace]\n"), 100},
		"another name":         {dep("[package]\nname = \"other\"\nversion = \"2.0.0\"\n"), 100},
		"an inherited version": {dep("[package]\nname = \"dep\"\nversion.workspace = true\n"), 100},
		"past the budget":      {dep("[package]\nname = \"dep\"\nversion = \"2.0.0\"\n"), 0},
		"an edition its rust-version is too old for": {dep("[package]\nname = \"dep\"\nversion = \"2.0.0\"\n" +
			"edition = \"2024\"\nrust-version = \"1.50\"\n"), 100},
		"an inherited key": {dep("[package]\nname = \"dep\"\nversion = \"2.0.0\"\nedition.workspace = true\n"), 100},
		"an inherited dependency": {dep("[package]\nname = \"dep\"\nversion = \"2.0.0\"\n[dependencies]\n" +
			"serde.workspace = true\n"), 100},
	} {
		lock, got := related(t, lockData, memoryReader(test.files, nil, test.budget))
		if lock.related || got["dep@2.0.0"] != "/" {
			t.Errorf("%s: rows = %v, findings = %v, want unresolved", name, got, lock.manifestFindings)
		}
	}
	outside, _ := parseManifest([]byte("[package]\nname = \"app\"\nversion = \"0.1.0\"\n[dependencies]\ndep = { path = \"../dep\" }\n"))
	if found := findMembers(outside, memoryReader(map[string]string{"../dep/Cargo.toml": "[package]\nname = \"dep\"\n"}, nil, 100)); found.verdict != manifestUnresolved {
		t.Errorf("a path outside the project: %+v, want unresolved", found)
	}
}

// TestManifestStructsWrittenAsArrays: the toml crate hands an array where Cargo deserializes a
// derived struct to the struct's visit_seq, so Cargo may accept `release = []`, which is
// unresolved rather than malformed, while another type there is still malformed.
func TestManifestStructsWrittenAsArrays(t *testing.T) {
	const pkg = "[package]\nname = \"app\"\nversion = \"0.1.0\"\n"
	for text, want := range map[string]manifestVerdict{
		pkg + "[profile]\nrelease = []\n":                                       manifestUnresolved,
		pkg + "[profile]\nrelease = [3]\n":                                      manifestUnresolved,
		"profile = []\n" + pkg:                                                  manifestUnresolved,
		pkg + "[[profile.release]]\nlto = true\n":                               manifestUnresolved,
		pkg + "[target]\n\"x86_64-unknown-linux-gnu\" = [{}, {}, {}, {}, {}]\n": manifestUnresolved,
		"lib = []\n" + pkg:                                                      manifestUnresolved,
		"bin = [[\"app\"]]\n" + pkg:                                             manifestUnresolved,
		"package = [\"app\", \"0.1.0\"]\n":                                      manifestUnresolved,
		"workspace = [[]]\n":                                                    manifestUnresolved,
		"[workspace]\npackage = []\n":                                           manifestUnresolved,
		pkg + "[profile]\nrelease = 3\n":                                        manifestMalformed,
		pkg + "[target]\n\"x86_64-unknown-linux-gnu\" = 1\n":                    manifestMalformed,
		"lib = \"app\"\n" + pkg:                                                 manifestMalformed,
		"bin = [\"app\"]\n" + pkg:                                               manifestMalformed,
		"package = \"app\"\n":                                                   manifestMalformed,
	} {
		if _, verdict := parseManifest([]byte(text)); verdict != want {
			t.Errorf("%q: verdict %d, want %d", text, verdict, want)
		}
	}
	lock, got := related(t, cargoLock(lockPackage("app", "0.1.0", "", "serde"), registryPackage("serde", "1.0.219")),
		memoryReader(map[string]string{cargoManifestFile: pkg + "[dependencies]\nserde = \"1\"\n[profile]\nrelease = []\n"}, nil, 100))
	if lock.related || got["serde@1.0.219"] != "/" || len(lock.manifestFindings) != 1 ||
		lock.manifestFindings[0].Code != warnManifestUnresolved {
		t.Errorf("a profile written as an array: rows = %v, findings = %v, want unresolved", got, lock.manifestFindings)
	}
}

// TestAPathRecordOfAMemberIsNotResolved: a `path+` record with a workspace member's name and
// version may be the member itself, which Cargo merges with the member's record, so the
// relationships are not established rather than the record listed as a complete indirect
// dependency.
func TestAPathRecordOfAMemberIsNotResolved(t *testing.T) {
	lockData := cargoLock(lockPackage("app", "0.1.0", ""),
		lockPackage("app", "0.1.0", "path+file:///home/alice/project"))
	lock, got := related(t, lockData, memoryReader(map[string]string{
		cargoManifestFile: "[package]\nname = \"app\"\nversion = \"0.1.0\"\n"}, nil, 100))
	if lock.related || len(lock.manifestFindings) != 1 || lock.manifestFindings[0].Code != warnManifestUnresolved {
		t.Errorf("related = %v, rows = %v, findings = %v, want unresolved", lock.related, got, lock.manifestFindings)
	}
}

// TestTheMemberCapCountsMemberManifests: maxMembers member manifests are read whether or not the
// first member's path dependency on the root package marks the root as seen before the last
// member, and one more is unresolved.
func TestTheMemberCapCountsMemberManifests(t *testing.T) {
	for _, count := range []int{maxMembers, maxMembers + 1} {
		files := map[string]string{}
		for index := range count {
			manifest := fmt.Sprintf("[package]\nname = \"m%03d\"\nversion = \"0.1.0\"\n", index)
			if index == 0 {
				manifest += "[dependencies]\napp = { path = \"../..\" }\n"
			}
			files[fmt.Sprintf("crates/m%03d/Cargo.toml", index)] = manifest
		}
		root, _ := parseManifest([]byte("[package]\nname = \"app\"\nversion = \"0.1.0\"\n[workspace]\nmembers = [\"crates/*\"]\n"))
		found := findMembers(root, memoryReader(files, nil, 1000))
		if want := count == maxMembers; (found.verdict == manifestRead) != want || want && len(found.members) != count+1 {
			t.Errorf("%d members: verdict %v, %d members found, want read %v", count, found.verdict, len(found.members), want)
		}
	}
}

// TestManifestDatetimesInPlaceOfAStruct: the toml crate hands a date or time to a derived struct
// as one key the struct does not know, so Cargo does not refuse one where it reads a struct or a
// dependency table, and the manifest is unresolved rather than malformed.
func TestManifestDatetimesInPlaceOfAStruct(t *testing.T) {
	const pkg = "[package]\nname = \"app\"\nversion = \"0.1.0\"\n"
	for text, want := range map[string]manifestVerdict{
		pkg + "[profile]\ndev = 1979-05-27T07:32:00Z\n":               manifestUnresolved,
		"profile = 1979-05-27\n" + pkg:                                manifestUnresolved,
		"lib = 07:32:00\n" + pkg:                                      manifestUnresolved,
		"workspace = 1979-05-27\n" + pkg:                              manifestUnresolved,
		pkg + "[target]\n\"x86_64-unknown-linux-gnu\" = 1979-05-27\n": manifestUnresolved,
		pkg + "[dependencies]\nserde = 1979-05-27\n":                  manifestUnresolved,
		pkg + "[features]\ndefault = 1979-05-27\n":                    manifestMalformed,
		"bin = [1979-05-27]\n" + pkg:                                  manifestMalformed,
		pkg + "[profile]\ndev = 3\n":                                  manifestMalformed,
	} {
		if _, verdict := parseManifest([]byte(text)); verdict != want {
			t.Errorf("%q: verdict %d, want %d", text, verdict, want)
		}
	}
	lock, got := related(t, cargoLock(lockPackage("app", "0.1.0", "", "serde"), registryPackage("serde", "1.0.219")),
		memoryReader(map[string]string{cargoManifestFile: pkg + "[dependencies]\nserde = \"1\"\n[profile]\ndev = 1979-05-27T07:32:00Z\n"}, nil, 100))
	if lock.related || len(lock.manifestFindings) != 1 || lock.manifestFindings[0].Code != warnManifestUnresolved {
		t.Errorf("a date as a profile: rows = %v, findings = %v, want unresolved", got, lock.manifestFindings)
	}
}

// TestPublishBesideAnAbsentVersion: Cargo takes a package with no version when its `publish`,
// after inheritance, is false or an empty list (`version.is_none() && publish != Some(vec![])` in
// Cargo 0.101.0 `src/workspace/parser/mod.rs`), and the package's version is 0.0.0.
func TestPublishBesideAnAbsentVersion(t *testing.T) {
	lockData := cargoLock(lockPackage("app", "0.0.0", "", "idna"), registryPackage("idna", "1.0.3"))
	for name, testCase := range map[string]struct {
		pkg, workspacePackage string
		want                  bool
	}{
		"publish = false":                   {"publish = false\n", "", true},
		"publish = []":                      {"publish = []\n", "", true},
		"no publish":                        {"", "", true},
		"publish = true":                    {"publish = true\n", "", false},
		"publish = [\"crates-io\"]":         {"publish = [\"crates-io\"]\n", "", false},
		"publish inherited as false":        {"publish.workspace = true\n", "publish = false\n", true},
		"publish inherited as []":           {"publish.workspace = true\n", "publish = []\n", true},
		"publish inherited as true":         {"publish.workspace = true\n", "publish = true\n", false},
		"publish inherited as a registry":   {"publish.workspace = true\n", "publish = [\"crates-io\"]\n", false},
		"publish inherited and not defined": {"publish.workspace = true\n", "edition = \"2021\"\n", false},
	} {
		lock, got := related(t, lockData, memoryReader(map[string]string{cargoManifestFile: "[package]\n" +
			"name = \"app\"\n" + testCase.pkg + "[dependencies]\nidna = \"1\"\n[workspace]\n[workspace.package]\n" +
			testCase.workspacePackage}, nil, 100))
		if lock.related != testCase.want || (testCase.want && got["idna@1.0.3"] != "direct_root/prod") {
			t.Errorf("%s: related = %v, rows = %v, findings = %v, want related %v", name,
				lock.related, got, lock.manifestFindings, testCase.want)
		}
	}
}

// TestBuildMetadataOnARequirement: the semver crate checks build metadata after a full version and
// drops it, and Cargo only warns about it, so a requirement with it selects the same packages as
// one without. Build metadata after a partial version, or an empty identifier, is one the semver
// crate refuses.
func TestBuildMetadataOnARequirement(t *testing.T) {
	for _, requirement := range []string{"1.2+b", "1.2.3+", "1.2.3+a..b", "1.2.3+a_b", "1.*+b"} {
		if versionRequirement(requirement) {
			t.Errorf("%q: read, want refused", requirement)
		}
	}
	for _, requirement := range []string{"=1.0.228", "=1.0.228+vendor.1"} {
		lockData := cargoLock(lockPackage("app", "0.1.0", "", "serde"), registryPackage("serde", "1.0.228"))
		lock, got := related(t, lockData, memoryReader(map[string]string{
			cargoManifestFile: "[package]\nname = \"app\"\nversion = \"0.1.0\"\n[dependencies]\nserde = \"" + requirement + "\"\n",
		}, nil, 100))
		if !lock.related || got["serde@1.0.228"] != "direct_root/prod" || len(lock.manifestFindings) != 0 {
			t.Errorf("%q: rows = %v, findings = %v, want serde direct", requirement, got, lock.manifestFindings)
		}
	}
}

// TestLongNumericPrereleaseIdentifiers: the semver crate reads a numeric pre-release identifier of
// any length with no leading zero (`identifier` in parse.rs) and compares it as a number, so
// `>=1.0.0-1234567890` selects serde 1.0.228, while a leading zero is refused.
func TestLongNumericPrereleaseIdentifiers(t *testing.T) {
	if versionRequirement(">=1.0.0-01234567890") {
		t.Error("a leading zero: read, want refused")
	}
	lockData := cargoLock(lockPackage("app", "0.1.0", "", "serde"), registryPackage("serde", "1.0.228"))
	lock, got := related(t, lockData, memoryReader(map[string]string{
		cargoManifestFile: "[package]\nname = \"app\"\nversion = \"0.1.0\"\n[dependencies]\nserde = \">=1.0.0-1234567890\"\n",
	}, nil, 100))
	if !lock.related || got["serde@1.0.228"] != "direct_root/prod" || len(lock.manifestFindings) != 0 {
		t.Errorf("rows = %v, findings = %v, want serde direct", got, lock.manifestFindings)
	}
}

// TestPathDependencyCycles: Cargo refuses a resolve in which a package depends on itself through
// normal or build dependencies, in [target] tables too ("cyclic package dependency", check_cycles
// in src/resolver/mod.rs), so such a project leaves relationships unresolved. A dev dependency
// is not followed there (Dependency::is_transitive), so a dev cycle between two packages is read,
// while any path dependency of a package on itself is not.
func TestPathDependencyCycles(t *testing.T) {
	pkg := func(name, deps string) string {
		return "[package]\nname = \"" + name + "\"\nversion = \"0.1.0\"\n" + deps
	}
	self := "selfalias = { package = \"app\", path = \"src/..\" }\n"
	for name, want := range map[string]manifestVerdict{
		"normal":   manifestUnresolved,
		"build":    manifestUnresolved,
		"target":   manifestUnresolved,
		"dev":      manifestUnresolved,
		"no cycle": manifestRead,
	} {
		table := map[string]string{"normal": "", "build": "[build-dependencies]\n",
			"target": "[target.'cfg(unix)'.dependencies]\n", "dev": "[dev-dependencies]\n"}[name]
		deps := table + self
		if name == "no cycle" {
			deps = ""
		}
		files := map[string]string{"leaf/Cargo.toml": pkg("leaf", "")}
		for _, workspace := range []string{"", "[workspace]\n"} {
			root, _ := parseManifest([]byte(workspace + pkg("app", "[dependencies]\nleaf = { path = \"leaf\" }\n"+deps)))
			if found := findMembers(root, memoryReader(files, nil, 100)); found.verdict != want {
				t.Errorf("%s self-dependency, %q: verdict = %d, want %d", name, workspace, found.verdict, want)
			}
		}
	}
	for name, want := range map[string]manifestVerdict{
		"[dependencies]\n":                    manifestUnresolved,
		"[build-dependencies]\n":              manifestUnresolved,
		"[target.'cfg(unix)'.dependencies]\n": manifestUnresolved,
		"[dev-dependencies]\n":                manifestRead,
	} {
		files := map[string]string{"leaf/Cargo.toml": pkg("leaf", name+"app = { path = \"..\" }\n")}
		for _, workspace := range []string{"", "[workspace]\n"} {
			root, _ := parseManifest([]byte(workspace + pkg("app", "[dependencies]\nleaf = { path = \"leaf\" }\n")))
			if found := findMembers(root, memoryReader(files, nil, 100)); found.verdict != want {
				t.Errorf("%q back to the root, %q: verdict = %d, want %d", name, workspace, found.verdict, want)
			}
		}
	}
	lockData := cargoLock(lockPackage("app", "0.1.0", "", "app", "leaf"), lockPackage("leaf", "0.1.0", ""))
	lock, got := related(t, lockData, memoryReader(map[string]string{
		cargoManifestFile: pkg("app", "[dependencies]\n"+self+"leaf = { path = \"leaf\" }\n"),
		"leaf/Cargo.toml": pkg("leaf", ""),
	}, nil, 100))
	if lock.related || got["leaf@0.1.0"] != "/" {
		t.Errorf("a project Cargo refuses: rows = %v, related = %v, want relationships withheld", got, lock.related)
	}
}

// TestAProjectBesidePackageMustBeATable: Cargo 0.101.0 deserializes both `package` and `project`
// as TomlPackage, so a `project` that is not a table is refused even beside a valid [package],
// while a table there, or an array or date/time, which structTable leaves unresolved, keeps the
// manifest unresolved. A top-level table outside the subset does not lower a refused project to
// unresolved.
func TestAProjectBesidePackageMustBeATable(t *testing.T) {
	pkg := "[package]\nname = \"app\"\nversion = \"0.1.0\"\n"
	for text, want := range map[string]manifestVerdict{
		"project = false\n" + pkg:                manifestMalformed,
		"project = \"app\"\n" + pkg:              manifestMalformed,
		"project = []\n" + pkg:                   manifestUnresolved,
		"project = 1979-05-27\n" + pkg:           manifestUnresolved,
		pkg + "[project]\nname = \"app\"\n":      manifestUnresolved,
		pkg + "[project]\ndescription = \"x\"\n": manifestUnresolved,
		// A top-level table outside the subset keeps a refused project malformed.
		"project = false\n" + pkg + "[lints.rust]\nunsafe_code = \"forbid\"\n": manifestMalformed,
	} {
		if _, verdict := parseManifest([]byte(text)); verdict != want {
			t.Errorf("%q: verdict %v, want %v", text, verdict, want)
		}
	}
}
