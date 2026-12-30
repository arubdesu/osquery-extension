package js_packages

import (
	"fmt"
	"maps"
	"reflect"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"
)

// pnpmNextHead is the start of a lockfile document of pnpm's next format.
const pnpmNextHead = "{\n\t\"lockfileVersion\": \"13.0\",\n\n"

// nextLock is a document of pnpm's next format with the given members after its version.
func nextLock(members string) string {
	return pnpmNextHead + members + "}\n"
}

// TestPnpmNextFormat: each way pnpm's next format writes a dependency, a resolution and a patch
// gives the rows of the 9.0 file that records the same install.
func TestPnpmNextFormat(t *testing.T) {
	const commit = "0123456789abcdef0123456789abcdef01234567"
	next := nextLock(`	"settings": {
		"autoInstallPeers": true,
		"peersSuffixMaxLength": 1000,
		"catalogs": {
			"default": {
				"by-catalog": {"specifier": "^1.0.0", "version": "1.2.0"},
				"catalog-alias": {"specifier": "npm:real-c@^3.0.0", "version": "3.1.0"},
			},
			"named": {
				"by-named": "2.0.0",
				"named-alias": "npm:@s/real-n@4.0.0",
			},
		},
		"overrides": {
			"x": "1.0.0",
		},
		"patchedDependencies": {
			"every": "` + strings.Repeat("a", 64) + `",
			"exact@1.0.0": "` + strings.Repeat("b", 64) + `",
			"ranged@^1.0.0": "` + strings.Repeat("c", 64) + `",
		},
		"ignoredOptionalDependencies": [
			"y",
		],
	},

	"projects": {
		".": {
			"dependencies": {
				"alias": "npm:real-a@1.0.0",
				"by-catalog": "catalog:",
				"by-named": "catalog:named",
				"by-range": {
					"specifier": "^5.0.0",
					"version": "5.1.0",
					"with": {"every": "1.0.0"},
				},
				"catalog-alias": "catalog:default",
				"exact": "1.0.0",
				"git-dep": {
					"specifier": "github:o/r",
					"version": "git+https://git.example.com/o/r.git#` + commit + `",
				},
				"injected": {
					"specifier": "workspace:*",
					"injected": true,
				},
				"linked": "workspace:^",
				"named-alias": "catalog:named",
				"other-name": "workspace:linked@*",
				"path": "link:../path",
				"tar": "https://codeload.example.com/tar.tgz",
			},
			"devDependencies": {
				"crate-tool": {
					"specifier": "crate:crate-tool@6.7.0",
					"version": "crate:6.7.0",
				},
				"node": "tool:24.0.0",
			},
			"optionalDependencies": {
				"ranged": {
					"specifier": "1.5.0",
					"optional": true,
				},
			},
		},

		"packages/injected": {},

		"packages/linked": {
			"name": "linked",
			"devDependencies": {
				"every": "1.0.0",
				"exact": "2.0.0",
			},
			"linkDirectory": true,
			"publishDirectory": "dist",
		},
	},

	"packages": {
		"@s/real-n@4.0.0": {
			"integrity": "` + integrityA + `",
		},

		"by-catalog@1.2.0": {
			"integrity": "` + integrityA + `",
			"engines": {"node": ">=18"},
			"cpu": ["x64"],
			"os": ["linux"],
			"libc": ["glibc"],
			"hasBin": true,
			"bundledDependencies": ["z"],
		},

		"by-named@2.0.0": {
			"integrity": "` + integrityA + `",
		},

		"by-range@5.1.0": {
			"integrity": "` + integrityA + `",
			"peerDependencies": {
				"every": {"specifier": "*", "version": "1.0.0"},
				"react": "^18.0.0",
			},
			"dependencies": {
				"unlisted": "1.0.0",
			},
			"snapshots": [
				{
					"id": "one",
					"optional": true,
				},
			],
			"unboundPeerDependencies": [
				"react",
			],
		},

		"crate-tool@crate:6.7.0": {
			"integrity": "` + integrityA + `",
		},

		"every@1.0.0": {
			"integrity": "` + integrityA + `",
		},

		"exact@1.0.0": {
			"integrity": "` + integrityA + `",
		},

		"exact@2.0.0": {
			"integrity": "` + integrityA + `",
			"revision": 2,
		},

		"git-dep@git+https://git.example.com/o/r.git#` + commit + `": {
			"resolution": {"commit": "` + commit + `", "repo": "https://git.example.com/o/r.git", "type": "git"},
			"version": "7.0.0",
		},

		"injected@file:packages/injected": {
			"dependencies": {},
		},

		"node@tool:24.0.0": {
			"resolution": {
				"type": "variations",
				"variants": [
					{
						"integrity": "` + integrityB + `",
						"resolution": {
							"archive": "tarball",
							"bin": {
								"node": "bin/node",
							},
							"type": "binary",
							"url": "https://nodejs.org/node.tar.gz",
						},
						"targets": [
							{
								"cpu": "arm64",
								"os": "darwin",
							},
						],
					},
				],
			},
			"version": "24.0.0",
			"hasBin": true,
		},

		"ranged@1.5.0": {
			"integrity": "` + integrityA + `",
			"optional": true,
		},

		"real-a@1.0.0": {
			"integrity": "` + integrityA + `",
		},

		"real-c@3.1.0": {
			"integrity": "` + integrityA + `",
		},

		"tar@https://codeload.example.com/tar.tgz": {
			"resolution": {"tarball": "https://codeload.example.com/tar.tgz"},
			"integrity": "` + integrityB + `",
			"version": "8.0.0",
		},
	},

	"time": {
		"exact@1.0.0": "2026-01-01T00:00:00.000Z",
	},
`)
	dependency := func(alias, version string) string {
		return "\n      '" + alias + "':\n        specifier: x\n        version: " + version
	}
	entry := func(key, body string) string { return "\n  '" + key + "':\n    resolution: " + body + "\n" }
	registry := "{integrity: " + integrityA + "}"
	gitKey := "git+https://git.example.com/o/r.git#" + commit
	today := "lockfileVersion: '9.0'\n\nimporters:\n\n  .:\n    dependencies:" + dependency("alias", "real-a@1.0.0") +
		dependency("by-catalog", "1.2.0") + dependency("by-named", "2.0.0") + dependency("by-range", "5.1.0(every@1.0.0)") +
		dependency("catalog-alias", "real-c@3.1.0") + dependency("exact", "1.0.0(patch_hash="+strings.Repeat("b", 64)+")") +
		dependency("git-dep", gitKey) + dependency("injected", "file:packages/injected") +
		dependency("linked", "link:packages/linked") + dependency("named-alias", "'@s/real-n@4.0.0'") +
		dependency("tar", "https://codeload.example.com/tar.tgz") + "\n    devDependencies:" +
		dependency("crate-tool", "crate:6.7.0") + dependency("node", "runtime:24.0.0") + "\n    optionalDependencies:" +
		dependency("ranged", "1.5.0") + "\n\n  packages/linked:\n    devDependencies:" + dependency("every", "1.0.0") +
		dependency("exact", "2.0.0") + "\n\npackages:\n" + entry("@s/real-n@4.0.0", registry) +
		entry("by-catalog@1.2.0", registry) + entry("by-named@2.0.0", registry) + entry("by-range@5.1.0", registry) +
		entry("crate-tool@crate:6.7.0", "{type: crate, integrity: "+integrityA+"}") + entry("every@1.0.0", registry) +
		entry("exact@1.0.0", registry) + entry("exact@2.0.0", registry) +
		entry("git-dep@"+gitKey, "{commit: "+commit+", repo: https://git.example.com/o/r.git, type: git}\n    version: 7.0.0") +
		entry("injected@file:packages/injected", "{directory: packages/injected, type: directory}") +
		entry("node@runtime:24.0.0", "\n      type: variations\n      variants:\n        - resolution:\n            integrity: "+
			integrityB+"\n            type: binary\n          targets:\n            - cpu: arm64\n              os: darwin\n"+
			"    version: 24.0.0") + entry("ranged@1.5.0", registry) + entry("real-a@1.0.0", registry) +
		entry("real-c@3.1.0", registry) + entry("tar@https://codeload.example.com/tar.tgz",
		"{integrity: "+integrityB+", tarball: https://codeload.example.com/tar.tgz}\n    version: 8.0.0")
	read, want := parsePnpm([]byte(next)), parsePnpm([]byte(today))
	clean(t, read)
	clean(t, want)
	if got, want := briefs(read), briefs(want); len(got) != 14 || !reflect.DeepEqual(got, want) {
		t.Errorf("%d entries %q\nwant %q", len(got), got, want)
	}
	patched := map[string]string{}
	for _, entry := range read.Entries {
		published := publish(row{Entry: entry})
		if published["lockfile_version"] != "13.0" {
			t.Errorf("%s: lockfile_version = %q", entry.Name, published["lockfile_version"])
		}
		if published["patched"] != "0" {
			patched[entry.Name+"@"+entry.Version] = published["patched"]
		}
	}
	// pnpm can install a patched package when the patch fails, so patched is NULL, as in 9.0.
	if want := map[string]string{"every@1.0.0": "", "exact@1.0.0": "", "ranged@1.5.0": ""}; !maps.Equal(patched, want) {
		t.Errorf("patched = %v, want %v", patched, want)
	}
	for name, written := range map[string]string{
		"CR LF":             strings.ReplaceAll(next, "\n", "\r\n"),
		"a byte order mark": "\ufeff" + next,
		"a setup document":  "---\nlockfileVersion: '9.0'\n\nimporters:\n\n  .:\n    configDependencies: {}\n\npackages: {}\n\nsnapshots: {}\n\n---\n" + next,
	} {
		result := parsePnpm([]byte(written))
		clean(t, result)
		if got, want := briefs(result), briefs(read); !reflect.DeepEqual(got, want) {
			t.Errorf("%s: %q, want %q", name, got, want)
		}
	}
}

// TestPnpmNextPatchOfAPrefixedVersion: a patch for an exact version is for a package from a named
// registry and for a tool, whose keys have a name or a scheme before the version, so `patched` is
// NULL for them as in the 9.0 file with their patch hash.
func TestPnpmNextPatchOfAPrefixedVersion(t *testing.T) {
	hash := strings.Repeat("a", 64)
	for name, testCase := range map[string]struct{ key, selector, want string }{
		"a named registry":     {"foo@work:1.0.0", "foo@1.0.0", ""},
		"a crate":              {"foo@crate:1.0.0", "foo@1.0.0", ""},
		"a runtime":            {"foo@tool:1.0.0", "foo@1.0.0", ""},
		"no prefix":            {"foo@1.0.0", "foo@1.0.0", ""},
		"another version":      {"foo@work:1.0.1", "foo@1.0.0", "0"},
		"a scoped name":        {"@s/foo@work:1.0.0", "@s/foo@1.0.0", ""},
		"another package name": {"foo@work:1.0.0", "bar@1.0.0", "0"},
	} {
		result := parsePnpm([]byte(nextLock("\t\"settings\": {\"patchedDependencies\": {\"" + testCase.selector + "\": \"" + hash +
			"\"}},\n\t\"packages\": {\n" + nextPackage(testCase.key) + "\t},\n")))
		clean(t, result)
		if len(result.Entries) != 1 {
			t.Errorf("%s: %d entries, want 1", name, len(result.Entries))
			continue
		}
		if got := publish(row{Entry: result.Entries[0]})["patched"]; got != testCase.want {
			t.Errorf("%s: patched = %q, want %q", name, got, testCase.want)
		}
	}
}

// nextPackage is a registry package's entry in pnpm's next format.
func nextPackage(key string) string {
	return "\t\t\"" + key + "\": {\"integrity\": \"" + integrityA + "\"},\n"
}

// TestPnpmNextFormsNotModeled: a document of pnpm's next format in a form pnpm does not write, or
// with a dependency whose package it does not name, lists nothing and is reported at its line.
func TestPnpmNextFormsNotModeled(t *testing.T) {
	setup := "---\nlockfileVersion: '9.0'\n\npackages: {}\n\n---\n"
	project := func(dependency string) string {
		return "\t\"projects\": {\".\": {\"dependencies\": {\n" + dependency + "\n}}},\n\t\"packages\": {\n" + nextPackage("foo@1.0.0") + "\t},\n"
	}
	packages := func(entry string) string { return "\t\"packages\": {\n" + entry + "},\n" }
	for name, testCase := range map[string]struct {
		members string
		line    int
	}{
		"a top-level key pnpm does not write": {"\t\"snapshots\": {},\n", 4},
		"packages before projects":            {"\t\"packages\": {},\n\t\"projects\": {},\n", 5},
		"an escaped slash":                    {packages("\"a\\/b@1.0.0\": {},\n"), 5},
		"a short escape pnpm does not write":  {packages("\"a\\b@1.0.0\": {},\n"), 5},
		"a range":                             {project("\"foo\": \"^1.0.0\""), 5},
		"a tag":                               {project("\"foo\": \"latest\""), 5},
		"a version of no package":             {project("\"foo\": {\"specifier\": \"^2.0.0\", \"version\": \"2.0.0\"}"), 5},
		"a dependency with no specifier":      {project("\"foo\": {\"version\": \"1.0.0\"}"), 5},
		"a false flag":                        {project("\"foo\": {\"specifier\": \"1.0.0\", \"injected\": false}"), 5},
		"an unknown catalog":                  {project("\"foo\": \"catalog:\""), 5},
		"a workspace name no project records": {project("\"foo\": \"workspace:*\""), 5},
		"a repeated dependency":               {project("\"foo\": \"1.0.0\",\n\"foo\": \"1.0.0\""), 6},
		"a peer group in a key":               {packages(nextPackage("foo@1.0.0(bar@1.0.0)")), 5},
		"a key with no version":               {packages(nextPackage("foo")), 5},
		"a repeated key":                      {packages(nextPackage("foo@1.0.0") + nextPackage("foo@1.0.0")), 6},
		"no integrity":                        {packages("\"foo@1.0.0\": {},\n"), 5},
		"a null entry":                        {packages("\"foo@1.0.0\": null,\n"), 5},
		"integrity in the resolution":         {packages("\"foo@1.0.0\": {\"resolution\": {\"integrity\": \"" + integrityA + "\"}},\n"), 5},
		"integrity beside a git source":       {packages("\"foo@git+x\": {\"resolution\": {\"commit\": \"a\", \"repo\": \"b\", \"type\": \"git\"}, \"integrity\": \"" + integrityA + "\"},\n"), 5},
		"a git source with no commit":         {packages("\"foo@git+x\": {\"resolution\": {\"repo\": \"b\", \"type\": \"git\"}},\n"), 5},
		"an unknown field":                    {packages("\"foo@1.0.0\": {\"integrity\": \"" + integrityA + "\", \"extra\": 1},\n"), 5},
		"no variants":                         {packages("\"foo@runtime:1.0.0\": {\"resolution\": {\"type\": \"variations\", \"variants\": []}},\n"), 5},
		"an alias catalog with no version":    {"\t\"settings\": {\"catalogs\": {\"default\": {\n\"foo\": \"npm:bar\"}}},\n", 5},
	} {
		if result := parsePnpm([]byte(setup + nextLock(testCase.members))); !unmodeled(result) ||
			len(result.Entries) != 0 || result.ErrorLine != testCase.line+strings.Count(setup, "\n") {
			t.Errorf("%s: %+v, want not modeled at line %d", name, result, testCase.line+strings.Count(setup, "\n"))
		}
	}
	// Two projects of one name, and one both linked and injected, give a `workspace:` specifier no
	// version (one_to_one in next_format_linked.rs and workspace_version in implied_version.rs).
	link := "\t\t\".\": {\"dependencies\": {\"foo\": \"workspace:*\"}},\n\t\t\"a\": {\"name\": \"foo\"},\n"
	for name, testCase := range map[string]struct {
		members string
		read    bool
	}{
		"one project":         {"\t\"projects\": {\n" + link + "\t},\n", true},
		"two projects":        {"\t\"projects\": {\n" + link + "\t\t\"b\": {\"name\": \"foo\"},\n\t},\n", false},
		"linked and injected": {"\t\"projects\": {\n" + link + "\t},\n\t\"packages\": {\"foo@file:a\": {}},\n", false},
	} {
		if result := parsePnpm([]byte(nextLock(testCase.members))); unmodeled(result) == testCase.read || result.Malformed {
			t.Errorf("%s: %+v, want read %v", name, result, testCase.read)
		}
	}
	// A document that is not JSON once its last commas are removed is malformed at its line, and
	// a form of the setup document the table does not read is reported at that document's line.
	for name, members := range map[string]string{
		"a missing colon":        "\t\"packages\" {},\n",
		"an unclosed document":   "\t\"packages\": {\n",
		"an empty element":       "\t\"packages\": {,},\n",
		"a line comment":         "\t// note\n",
		"a block comment":        "\t/* note */\n",
		"text after the closing": "}\n{\n",
	} {
		if result := parsePnpm([]byte(setup + nextLock(members))); !result.Malformed || len(result.Entries) != 0 {
			t.Errorf("%s: %+v, want malformed", name, result)
		}
	}
	bad := strings.Replace(setup, "packages: {}", "packages: 1", 1) + nextLock("")
	if result := parsePnpm([]byte(bad)); !unmodeled(result) || result.ErrorLine != 4 {
		t.Errorf("a setup document: %+v, want not modeled at line 4", result)
	}
}

// peakHeapInUse returns the most bytes of heap in use while work runs, above those before it, as
// sampled each millisecond.
func peakHeapInUse(work func()) uint64 {
	runtime.GC()
	var before runtime.MemStats
	runtime.ReadMemStats(&before)
	done, peak := make(chan struct{}), make(chan uint64)
	go func() {
		var most uint64
		for {
			var sample runtime.MemStats
			runtime.ReadMemStats(&sample)
			most = max(most, sample.HeapInuse)
			select {
			case <-done:
				peak <- most - min(most, before.HeapInuse)
				return
			case <-time.After(time.Millisecond):
			}
		}
	}()
	work()
	close(done)
	return <-peak
}

// TestPnpmNextRepeatedResolutionField: a resolution that repeats a field after more fields than the
// scanner checks for repeats is not modeled.
func TestPnpmNextRepeatedResolutionField(t *testing.T) {
	var fields strings.Builder
	for index := range maxRecordsPerFile {
		fmt.Fprintf(&fields, `"k%d": 1, `, index)
	}
	for _, repeat := range []int{2, 14} {
		resolution := `{` + fields.String() + `"type": "custom"` + strings.Repeat(`, "tarball": "x"`, repeat) + `}`
		result := parsePnpm([]byte(nextLock("\t\"packages\": {\n\"foo@1.0.0\": {\"resolution\": " + resolution + "},\n},\n")))
		if !result.FormUnmodeled || len(result.Entries) != 0 {
			t.Errorf("%d times: not modeled %v, %d entries, want not modeled and none", repeat, result.FormUnmodeled,
				len(result.Entries))
		}
	}
}

// TestPnpmNextWorkIsBounded: a document at the size cap, whichever part of it repeats or is long,
// allocates at most maxParseAllocation and has no more heap in use, and one past a cap is truncated
// with that cap's limit.
func TestPnpmNextWorkIsBounded(t *testing.T) {
	if raceEnabled {
		t.Skip("the race detector inflates allocation")
	}
	number := strconv.Itoa
	long, half := strings.Repeat("9", 1<<20), strings.Repeat("a", 7<<20)
	path := strings.Repeat("a", 4000)
	catalog := `"settings": {"catalogs": {"default": {"a": {"specifier": "1", "version": "1.0.` + long + `"}}}}, "projects": {`
	entry := `{"integrity": "` + integrityA + `"}`
	variant := `{"integrity": "` + integrityA + `", "resolution": {"archive": "tarball", "bin": "n", "type": "binary", "url": "u"}, "targets": [`
	runtimeStart := `"packages": {"node@runtime:24.0.0": {"resolution": {"type": "variations", "variants": [`
	runtimeEnd := `]}, "version": "24.0.0"}}}`
	target := func(int) string { return `{"cpu":"x64","os":"linux"}` }
	setup := func(size int) string {
		return "---\nlockfileVersion: '9.0'\n\nimporters:\n\n  .:\n    configDependencies: {}\n\npackages:\n\n" +
			"  a@1.0.0:\n    resolution: {integrity: " + integrityA + "}\n" + strings.Repeat("\n", size) + "\n---\n"
	}
	// each joins the records of 0 to maxRecordsPerFile.
	each := func(record func(index int) string) string {
		records := make([]string, maxRecordsPerFile)
		for index := range records {
			records[index] = record(index)
		}
		return strings.Join(records, ",")
	}
	named := func(value string) func(index int) string {
		return func(index int) string { return `"p` + number(index) + `":` + value }
	}
	for name, testCase := range map[string]struct {
		prefix, suffix string
		record         func(index int) string
		entries        int
		// limit is that of the truncation, 0 for a file not cut, or -1 for one not modeled.
		limit int64
	}{
		"packages": {`"packages": {`, "}}", func(index int) string {
			return `"p` + number(index) + `@1.0.0":{"integrity":"sha1-qUiQTy8PR5uPgZdpSzAYSw0u0cs="}`
		}, maxEntriesPerFile, maxRecordsPerFile},
		"every cap at once": {`"settings": {"catalogs": {"default": {` + each(named(`"1.0.0"`)) + `}}, "patchedDependencies": {` +
			each(func(index int) string { return `"p` + number(index) + `@1.0.0":"a"` }) + `}}, "projects": {` +
			each(func(index int) string {
				return `"` + number(index) + `": {"name": "` + number(index) + `", "dependencies": {"p` + number(index) + `": "catalog:"}}`
			}) + `}, "packages": {`, "}}", func(index int) string {
			return `"p` + number(index) + `@1.0.0":{"integrity":"sha1-qUiQTy8PR5uPgZdpSzAYSw0u0cs="}`
		}, maxEntriesPerFile, maxRecordsPerFile},
		"packages of a long key": {`"packages": {`, "}}", func(index int) string {
			return `"p` + number(index) + `@https://example.com/` + path + `":{"resolution":{"tarball":"u"},"version":"1.0.0"}`
		}, 679, maxPnpmNextText},
		"one package of a long key": {`"packages": {"p@` + half + `":` + entry, "}}", func(int) string { return "" }, 0, maxPnpmNextText},
		"packages with a resolution": {`"packages": {`, "}}", func(index int) string {
			return `"p` + number(index) + `@1.0.0":{"resolution":{"tarball":"u"}}`
		}, maxEntriesPerFile, maxRecordsPerFile},
		"packages with a patch": {`"settings": {"patchedDependencies": {"p0@1.0.0": "a"}}, "packages": {`, "}}", func(index int) string {
			return `"p` + number(index) + `@1.0.0":{"integrity":"sha1-qUiQTy8PR5uPgZdpSzAYSw0u0cs="}`
		}, maxEntriesPerFile, maxRecordsPerFile},
		"directories": {`"packages": {`, "}}", func(index int) string { return `"p` + number(index) + `@file:a":{}` },
			0, maxRecordsPerFile},
		"targets":       {runtimeStart + variant, "]}" + runtimeEnd, target, 1, 0},
		"empty targets": {runtimeStart + variant, "]}" + runtimeEnd, func(int) string { return "{}" }, 0, -1},
		"variants":      {runtimeStart, runtimeEnd, func(int) string { return variant + target(0) + "]}" }, 1, 0},
		"runtimes": {`"packages": {`, "}}", func(index int) string {
			return `"n` + number(index) + `@tool:24.0.0": {"resolution": {"type": "variations", "variants": [` + variant +
				target(0) + `]}]}, "version": "24.0.0"}`
		}, maxEntriesPerFile, maxRecordsPerFile},
		"patches": {`"settings": {"patchedDependencies": {`, "}}}", func(index int) string {
			return `"p` + number(index) + `":"a"`
		}, 0, -1},
		"patches of one package": {`"settings": {"patchedDependencies": {`, "}}}", func(index int) string {
			return `"p@1.0.` + number(index) + `":"a"`
		}, 0, -1},
		"catalog entries": {`"settings": {"catalogs": {"` + half + `": {`, "}}}}", func(index int) string {
			return `"` + number(index) + `":"1"`
		}, 0, -1},
		"named projects": {`"projects": {`, "}}", func(index int) string {
			return `"` + number(index) + `":{"name":"` + number(index) + `"}`
		}, 0, -1},
		"snapshots of one package": {`"packages": {"a@1.0.0": {"integrity": "` + integrityA + `", "snapshots": [`, "]}}}",
			func(int) string { return `{"a":{}}` }, 1, 0},
		"dependencies": {`"projects": {"a": {"name": "p", "dependencies": {`, "}}}}", func(index int) string {
			return `"p` + number(index) + `":"workspace:p@*"`
		}, 0, 0},
		"dependencies on packages": {`"projects": {"a": {"dependencies": {"p": "1.0.0"}}}, "packages": {"p@1.0.0": ` + entry +
			`}, "time": {`, "}}", func(index int) string { return `"` + number(index) + `":"t"` }, 1, 0},
		"dependencies of a mapping": {`"projects": {"a": {"name": "p", "dependencies": {`, "}}}}", func(index int) string {
			return `"p` + number(index) + `":{"specifier":"workspace:p@*"}`
		}, 0, 0},
		"projects of one long version": {catalog, `}, "packages": {"a@1.0.` + long + `": ` + entry + `}}`, func(index int) string {
			return `"` + number(index) + `": {"dependencies": {"a": "catalog:"}}`
		}, 0, -1},
		"links of one long path": {`"projects": {"a": {"dependencies": {`, `}}}}`, func(index int) string {
			return `"p` + number(index) + `":"link:` + path + `"`
		}, 0, 0},
		"packages of a long path": {`"projects": {"a": {"dependencies": {}}}, "packages": {`, "}}", func(index int) string {
			return `"p` + number(index) + `@file:` + path + `": {"version": "1.0.0"}`
		}, 514, maxPnpmNextText},
		"aliases of one long path": {`"projects": {"a": {"dependencies": {`,
			`}}}, "packages": {"p@file:` + path + `": {}, "a@1.0.0": ` + entry + `}}`,
			func(index int) string { return `"p` + number(index) + `":"workspace:p@*"` }, 1, 0},
	} {
		// The setup document is read before the other, with the same caps.
		for _, before := range []string{"", setup(1), setup(5 << 20)} {
			t.Run(fmt.Sprintf("%s, %d", name, len(before)), func(t *testing.T) {
				data := lockfileAtTheCap(before+pnpmNextHead+testCase.prefix, ",", testCase.suffix, testCase.record)
				if name == "one package of a long key" {
					data = []byte(before + pnpmNextHead + testCase.prefix + testCase.suffix)
				}
				result, allocated := allocatedBy(parsePnpm, data)
				peak := peakHeapInUse(func() { parsePnpm(data) })
				t.Logf("%d entries, %.1f MiB allocated, %.1f MiB of heap in use", len(result.Entries),
					float64(allocated)/(1<<20), float64(peak)/(1<<20))
				if peak > maxParseAllocation {
					t.Errorf("%d bytes of heap in use, want at most %d", peak, maxParseAllocation)
				}
				limit := result.TextLimit
				switch {
				case result.FormUnmodeled:
					limit = -1
				case result.RecordCapReached:
					limit = maxRecordsPerFile
				}
				// With a setup document either cap can be the first reached.
				if before != "" && testCase.limit > 0 && limit > 0 {
					limit = testCase.limit
				}
				if limit != testCase.limit || result.Truncated != (limit > 0) || result.Malformed ||
					before == "" && len(result.Entries) != testCase.entries {
					t.Errorf("%d entries, limit %d, truncated %v, malformed %v, want %d and %d", len(result.Entries), limit,
						result.Truncated, result.Malformed, testCase.entries, testCase.limit)
				}
				if allocated > maxParseAllocation {
					t.Errorf("allocated %d bytes, want at most %d", allocated, maxParseAllocation)
				}
			})
		}
	}
}

// TestPnpmNextDeclarationsOfManyMembers: 2,000 members that declare one package cost one declaration each, and
// a declaration of the root is kept apart from a member's.
func TestPnpmNextDeclarationsOfManyMembers(t *testing.T) {
	var projects strings.Builder
	for _, path := range append(slices.Collect(func(yield func(string) bool) {
		for index := range 2000 {
			if !yield(fmt.Sprintf("packages/p%d", index)) {
				return
			}
		}
	}), ".") {
		group := "devDependencies"
		if path == "." {
			group = "dependencies"
		}
		fmt.Fprintf(&projects, "\t\t%q: {%q: {\"foo\": \"1.0.0\"}},\n", path, group)
	}
	result := parsePnpm([]byte(nextLock("\t\"projects\": {\n" + projects.String() + "\t},\n\t\"packages\": {\n" + nextPackage("foo@1.0.0") + "\t},\n")))
	clean(t, result)
	if got, want := briefs(result), []string{"foo@1.0.0 direct_root/prod remote - ++"}; !reflect.DeepEqual(got, want) {
		t.Errorf("%q, want %q", got, want)
	}
}

// TestPnpmNextTextLimitIsReported: a document whose keys take more than maxPnpmNextText in the 9.0
// layout lists the packages that fit, each with its patch, and reports that limit.
func TestPnpmNextTextLimitIsReported(t *testing.T) {
	path := strings.Repeat("a", 8000)
	data := lockfileAtTheCap(pnpmNextHead+`"packages": {`, ",", "}}", func(index int) string {
		return `"p` + strconv.Itoa(index) + `@https://example.com/` + path + `":{"resolution":{"tarball":"u"},"version":"1.0.0"}`
	})
	parsed := parseFile(pnpmLockFile, data)
	if len(parsed.Findings) != 1 || parsed.Findings[0].Code != warnEntriesTruncated ||
		parsed.Findings[0].Limit != maxPnpmNextText {
		t.Errorf("findings %+v, want one %s with limit %d", parsed.Findings, warnEntriesTruncated, maxPnpmNextText)
	}
	if entries := parsed.Value.Entries; len(entries) == 0 || entries[0].Patched != patchedNo || parsed.Value.Dropped != 0 {
		t.Errorf("%d entries, %d dropped, want unpatched packages and none dropped", len(entries), parsed.Value.Dropped)
	}
}
