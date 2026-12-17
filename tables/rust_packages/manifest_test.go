package rust_packages

import (
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"
	"testing"
	"time"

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

[dev_dependencies]
ignored = "1"

[build_dependencies]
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
		t.Errorf("deps = %v, want %v (dev_dependencies ignored beside dev-dependencies)", got, want)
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
		"not TOML":                      "[package\n",
		"neither table":                 "[dependencies]\nserde = \"1\"\n",
		"name missing":                  "[package]\nversion = \"1.0.0\"\n",
		"version not semver":            "[package]\nname = \"a\"\nversion = \"1.0\"\n",
		"workspace false":               "[package]\nname = \"a\"\n[dependencies]\nb = { workspace = false }\n",
		"dependency a number":           "[package]\nname = \"a\"\n[dependencies]\nb = 1\n",
		"members not strings":           "[workspace]\nmembers = [1]\n",
		"package not string":            "[package]\nname = \"a\"\n[dependencies]\nb = { package = 1 }\n",
		"target not a table":            "target = 1\n[package]\nname = \"a\"\n",
		"version not a string":          "[package]\nname = \"app\"\nversion = \"0.1.0\"\n[dependencies]\nidna = { version = false }\n",
		"features a string":             "[package]\nname = \"a\"\n[dependencies]\nb = { version = \"1\", features = \"x\" }\n",
		"git a number":                  "[package]\nname = \"a\"\n[dependencies]\nb = { git = 1 }\n",
		"builtin false":                 "[package]\nname = \"a\"\n[dependencies]\nb = { builtin = false }\n",
		"inherited bad opt":             "[package]\nname = \"a\"\n[dependencies]\nb = { workspace = true, optional = 1 }\n",
		"inherited features":            "[package]\nname = \"a\"\n[dependencies]\nb = { workspace = true, features = [1] }\n",
		"inherited builtin":             "[package]\nname = \"a\"\n[dependencies]\nb = { workspace = true, builtin = true }\n",
		"underscored ignored a number":  "[package]\nname = \"a\"\n[dev-dependencies]\nb = \"1\"\n[dev_dependencies]\nc = 1\n",
		"[project] beside [package]":    "[package]\nname = \"a\"\n[project]\nname = 1\n",
		"virtual with dependencies":     "[workspace]\nmembers = [\"a\"]\n[dependencies]\nfoo = \"1.0\"\n",
		"virtual with target":           "[workspace]\n[target.'cfg(unix)'.dependencies]\nfoo = \"1.0\"\n",
		"optional workspace dependency": "[workspace]\n[workspace.dependencies]\nfoo = { version = \"1.0\", optional = true }\n",
		"public workspace dependency":   "[workspace]\n[workspace.dependencies]\nfoo = { version = \"1.0\", public = true }\n",
		"workspace key and table":       "[package]\nname = \"a\"\nversion = \"0.1.0\"\nworkspace = \"..\"\n[workspace]\n",
	} {
		if _, verdict := parseManifest([]byte(malformed)); verdict != manifestMalformed {
			t.Errorf("%s: verdict = %d, want malformed", name, verdict)
		}
	}
	for name, unresolved := range map[string]string{
		"path base":          "[package]\nname = \"a\"\n[dependencies]\nb = { path = \"b\", base = \"x\" }\n",
		"optional dev":       "[package]\nname = \"a\"\n[dev-dependencies]\nb = { version = \"1\", optional = true }\n",
		"path and git":       "[package]\nname = \"a\"\n[dependencies]\nb = { path = \"b\", git = \"https://example.com/b\" }\n",
		"artifact":           "[package]\nname = \"a\"\n[dependencies]\nb = { version = \"1\", artifact = \"bin\" }\n",
		"workspace a string": "[package]\nname = \"a\"\n[dependencies]\nb = { workspace = \"yes\" }\n",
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
		"util/Cargo.toml":         member("util", "[dependencies]\noutside = { path = \"../../elsewhere\" }\n"),
		"tools/gen/Cargo.toml":    member("gen", ""),
		"tools/gen/src/main.rs":   "",
		"docs/README/placeholder": "",
	}
	root, _ := parseManifest([]byte("[workspace]\nmembers = [\"crates/*\", \"./tools/gen\"]\nexclude = [\"crates/old\"]\n"))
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
	standalone, _ := parseManifest([]byte(member("app", "[dependencies]\nlocal = { path = \"local\" }\n")))
	if found := findMembers(standalone, memoryReader(files, nil, 100)); len(found.members) != 1 ||
		found.members[0].dir != "." {
		t.Errorf("a package with no [workspace] = %+v, want itself as the only member", found)
	}
}

// TestRelationships: direct_root, direct_workspace and indirect from the members' lock file
// edges, the dependency type from the manifest tables, members left out, a path dependency that
// is no member listed, and what leaves the relationships unresolved.
func TestRelationships(t *testing.T) {
	lockData := cargoLock(
		lockPackage("app", "1.0.0", "", "core", "local", "json-x", "serde", "tempfile", "cc"),
		lockPackage("core", "1.0.0", "", "libc", "serde"),
		lockPackage("local", "0.3.0", ""),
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
local = { path = "../local" }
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
		"local@0.3.0": "direct_root/prod", "json-x@1.0.0": "direct_root/optional",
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
	lock, got = related(t, lockData, memoryReader(undeclared, nil, 100))
	if !lock.related || got["serde@1.0.200"] != "direct_root/" || len(lock.manifestFindings) != 1 ||
		lock.manifestFindings[0].Code != warnDependencyTypeUnresolved || lock.manifestFindings[0].Count != 5 {
		t.Errorf("rows = %v, findings = %v, want the undeclared edges with no type, counted", got, lock.manifestFindings)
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

// TestRelationshipEdgeCases: a member's edge to a workspace member counts with the name it
// shares, so a renamed registry package of that name declared in another kind of table has no
// type, a replaced dependency is direct through its replacement, which Cargo builds in its place,
// and relating thousands of renamed declarations takes time proportional to them.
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
	lock, got = related(t, replaced, memoryReader(map[string]string{
		cargoManifestFile: "[package]\nname = \"app\"\nversion = \"0.1.0\"\n[dependencies]\nidna = \"1\"\n" +
			"[replace]\n\"idna:1.0.3\" = { git = \"https://code.example/idna\" }\n",
	}, nil, 100))
	if !lock.related || got["idna@1.0.3"] != "direct_root/prod" || len(lock.manifestFindings) != 0 {
		t.Errorf("a replaced dependency: rows = %v, findings = %v, want its replacement direct_root/prod",
			got, lock.manifestFindings)
	}
	// The registry record is replaced and not listed, so the one idna entry is the git replacement.
	for _, entry := range lock.Entries {
		if entry.Name == "idna" && (entry.Kind != kindGit || entry.Relationship != relationshipDirectRoot) {
			t.Errorf("a replaced dependency: entry %+v, want only the git replacement, direct_root", entry)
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

	elapsed := func(count int) time.Duration {
		var manifest, edges, records strings.Builder
		manifest.WriteString("[package]\nname = \"app\"\nversion = \"0.1.0\"\n[dependencies]\n")
		for number := range count {
			version := "1.0." + strconv.Itoa(number)
			fmt.Fprintf(&manifest, "alias%d = { package = \"dep\", version = \"=%s\" }\n", number, version)
			fmt.Fprintf(&edges, " \"dep %s\",\n", version)
			records.WriteString(registryPackage("dep", version))
		}
		data := cargoLock("[[package]]\nname = \"app\"\nversion = \"0.1.0\"\ndependencies = [\n"+
			edges.String()+"]\n\n", records.String())
		start := time.Now()
		lock, got := related(t, data, memoryReader(map[string]string{cargoManifestFile: manifest.String()}, nil, 100))
		if !lock.related || len(got) != count || got["dep@1.0.0"] != "direct_root/prod" {
			t.Fatalf("%d renamed declarations: related = %v, findings = %v", count, lock.related, lock.manifestFindings)
		}
		return time.Since(start)
	}
	elapsed(500)
	small, large := elapsed(1000), elapsed(8000)
	if large > 20*small+50*time.Millisecond {
		t.Errorf("relating 8,000 declarations took %v, 1,000 took %v, want time proportional to them", large, small)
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
// names, and many exclude entries checked against every directory patterns list, take bounded
// time, and a pattern past the glob work bound leaves the workspace unresolved.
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
	start := time.Now()
	found := findMembers(root, memoryReader(files, nil, 100000))
	if elapsed := time.Since(start); elapsed > 2*time.Second || found.verdict != manifestRead || len(found.members) != 0 {
		t.Errorf("many excludes: %+v after %v, want no member, quickly", found, elapsed)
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
		"a ** in a component":       {`"crates/a**"`, ""},
		"a ** after a name":         {`"crates/**b"`, ""},
		"three stars":               {`"crates/***"`, ""},
		"a root-relative member":    {`"/crates/ab"`, ""},
		"a drive-relative member":   {`"C:crates/ab"`, ""},
		"a member file":             {`"crates/ab/Cargo.toml"`, ""},
		"an exclude with ..":        {`"crates/*"`, `"crates/old/../old"`},
		"an exclude through ..":     {`"crates/*"`, `"foo/../crates/old"`},
		"an exclude of ..":          {`"crates/*"`, `"crates/.."`},
		"an absolute exclude":       {`"crates/*"`, `"/home/alice/project/crates/old"`},
		"an exclude file":           {`"crates/*"`, `"crates/old/Cargo.toml"`},
		"a drive exclude":           {`"crates/*"`, `"C:/crates/old"`},
		"a backslash in an exclude": {`"crates/*"`, `"crates\\old"`},
		"a ** in an exclude":        {`"crates/*"`, `"crates/**"`},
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
	// A clean relative exclude still excludes.
	root, _ := parseManifest([]byte("[workspace]\nmembers = [\"crates/*\"]\nexclude = [\"./crates/old/\"]\n"))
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
		"[package]\nname = \"1app\"\n":                                            manifestMalformed,
		"[package]\nname = \"a.b\"\n":                                             manifestMalformed,
		"[package]\nname = \"café\"\n":                                            manifestUnresolved,
		pkg + "edition = 2018\n":                                                  manifestMalformed,
		pkg + "edition = \"2027\"\n":                                              manifestUnresolved,
		pkg + "authors = \"alice\"\n":                                             manifestMalformed,
		pkg + "rust-version = 1\n":                                                manifestUnresolved,
		pkg + "rust-version = \"1.70-beta\"\n":                                    manifestUnresolved,
		pkg + "resolver = 2\n":                                                    manifestMalformed,
		pkg + "cargo-features = [\"x\"]\n":                                        manifestUnresolved,
		pkg + "publish = \"no\"\n":                                                manifestMalformed,
		pkg + "[dependencies]\n1idna = \"1\"\n":                                   manifestMalformed,
		pkg + "[dependencies]\nidna = \"not a version\"\n":                        manifestUnresolved,
		pkg + "[dependencies]\nidna = { version = \"1\", registry = \"corp\" }\n": manifestUnresolved,
		pkg + "[dependencies]\nidna = { version = \"1\", package = \"9x\" }\n":    manifestMalformed,
		pkg + "[features]\n\"+bad\" = []\n":                                       manifestUnresolved,
		pkg + "[features]\na = \"b\"\n":                                           manifestMalformed,
		pkg + "[features]\na = [\"missing\"]\n":                                   manifestUnresolved,
		pkg + "[dependencies]\nidna = \"1\"\n[features]\na = [\"dep:idna\"]\n":    manifestUnresolved,
		pkg + "[dependencies]\nidna = \"1\"\n[features]\na = [\"idna?/std\"]\n":   manifestUnresolved,
		pkg + "edition = \"2024\"\n[dependencies]\nidna = { version = \"1\", optional = true }\n[features]\na = [\"idna\"]\n": manifestUnresolved,
		"[workspace]\nresolver = 2\n":                                     manifestMalformed,
		"[workspace]\nresolver = \"4\"\n":                                 manifestUnresolved,
		"[workspace]\n[workspace.package]\nauthors = \"alice\"\n":         manifestMalformed,
		"[workspace]\n[workspace.dependencies]\n1idna = \"1\"\n":          manifestMalformed,
		pkg + "[[bin]]\npath = \"src/main.rs\"\n":                         manifestUnresolved,
		pkg + "[lib]\ntest = \"yes\"\n":                                   manifestMalformed,
		pkg + "[profile.custom]\ninherits = \"release\"\n":                manifestUnresolved,
		pkg + "[profile.release]\nincremental = \"no\"\n":                 manifestMalformed,
		pkg + "[profile.release]\nrustflags = [\"-C\"]\n":                 manifestUnresolved,
		pkg + "[lints.rust]\nunsafe_code = \"loud\"\n":                    manifestUnresolved,
		pkg + "[target.'cfg(unix'.dependencies]\nlibc = \"0.2\"\n":        manifestUnresolved,
		pkg + "[target.'bad target'.dependencies]\nlibc = \"0.2\"\n":      manifestUnresolved,
		pkg + "[patch.corp]\nidna = { path = \"idna\" }\n":                manifestUnresolved,
		pkg + "[patch.crates-io]\n1idna = { path = \"idna\" }\n":          manifestUnresolved,
		pkg + "license = { workspace = false }\n":                         manifestUnresolved,
		pkg + "[project]\ndescription = \"legacy\"\n":                     manifestRead,
		pkg + "edition = \"2024\"\n[project]\ndescription = \"legacy\"\n": manifestUnresolved,
		"[project]\nname = \"app\"\n":                                     manifestRead,
		pkg + "edition = \"2021\"\nrust-version = \"1.70\"\nlicense = \"MIT\"\n[lib]\nname = \"app_lib\"\n" +
			"[[bin]]\nname = \"app-cli\"\n[dependencies]\nidna = { version = \">= 1.0, < 2\", optional = true }\n" +
			"serde = { version = \"1.0.1-rc.1\", features = [\"derive\"] }\n[features]\ndefault = [\"idna\"]\n" +
			"s = [\"serde/std\", \"idna?/std\"]\n[target.'cfg(all(unix, not(target_os = \"macos\")))'.dependencies]\n" +
			"libc = \"0.2.*\"\n[profile.release]\nlto = \"thin\"\nopt-level = \"z\"\ndebug = 1\n" +
			"[profile.dev.package.\"*\"]\nopt-level = 3\n[lints.rust]\nunsafe_code = { level = \"deny\", priority = -1 }\n" +
			"[lints.clippy]\nall = \"warn\"\n[patch.crates-io]\nidna = { path = \"../idna\" }\n": manifestRead,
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
