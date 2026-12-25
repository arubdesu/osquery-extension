package js_packages

import (
	"reflect"
	"strings"
	"testing"

	"github.com/osquery/osquery-go/plugin/table"
)

// ecosystems are a result's entries as `<name>@<version> <ecosystem>`, each published.
func ecosystems(result parseResult) []string {
	var got []string
	for _, entry := range result.Entries {
		published := publish(row{Entry: entry})
		got = append(got, published["package_name"]+"@"+published["version"]+" "+published["ecosystem"])
	}
	return got
}

// TestPnpmEcosystemOfEachKey: a package from npm, a named registry, git, a URL or a path is npm, a
// tool from outside npm has the scheme of its key, and a scheme that is none of these is counted
// and not listed, in pnpm-lock.yaml and lock.yaml at 9.0 and 13.0.
func TestPnpmEcosystemOfEachKey(t *testing.T) {
	registry := "    resolution: {integrity: " + integrityA + "}\n"
	version := registry + "    version: 1.0.0\n"
	for key, test := range map[string]struct{ body, want string }{
		"tool@1.0.0":                      {registry, "npm"},
		"'@scope/tool@1.0.0'":             {registry, "npm"},
		"tool@work:1.0.0":                 {registry, "npm"},
		"tool@https://example.com/t.tgz":  {version, "npm"},
		"tool@http://example.com:80/t.gz": {version, "npm"},
		"tool@file:t.tgz":                 {version, "npm"},
		"tool@git+https://example.com/o/r.git#0123456789abcdef0123456789abcdef01234567": {version, "npm"},
		"tool@git+ssh://git@example.com/o/r.git#0123456789abcdef":                       {version, "npm"},
		"tool@ssh://git@example.com/o/r.git#0123456789abcdef":                           {version, "npm"},
		"tool@git@example.com:o/r.git#0123456789abcdef":                                 {version, "npm"},
		"tool@runtime:1.0.0":              {version, "runtime"},
		"tool@tool:1.0.0":                 {version, "runtime"},
		"tool@crate:1.0.0":                {registry, "crate"},
		"tool@gh-release:Owner/r@1.0.0":   {version, "gh-release"},
		"tool@aqua:owner/r/tool@1.0.0":    {version, "aqua"},
		"tool@jsr:1.0.0":                  {registry, ""},
		"tool@custom:1.0.0":               {registry, ""},
		"tool@pkg:1.0.0":                  {registry, ""},
		"tool@catalog:1.0.0":              {registry, ""},
		"tool@new-place:owner/tool@1.0.0": {version, ""},
		"tool@Crate:owner/tool@1.0.0":     {version, ""},
	} {
		for _, declared := range []string{"9.0", "13.0"} {
			for name, parse := range map[string]func([]byte) parseResult{"pnpm-lock.yaml": parsePnpm,
				"lock.yaml": parsePnpmInstalled} {
				// A pnpm-lock.yaml at 13.0 is JSON, which TestPnpmNextEcosystem covers.
				if declared == "13.0" && name == "pnpm-lock.yaml" {
					continue
				}
				result := parse([]byte("lockfileVersion: '" + declared + "'\n\npackages:\n\n  " + key + ":\n" + test.body))
				if test.want == "" {
					if len(result.Entries) != 0 || result.Dropped != 1 {
						t.Errorf("%s %s %s: %q, %d dropped, want one dropped", name, declared, key,
							ecosystems(result), result.Dropped)
					}
					continue
				}
				if len(result.Entries) != 1 || result.Dropped != 0 {
					t.Errorf("%s %s %s: %d entries, %d dropped", name, declared, key, len(result.Entries), result.Dropped)
					continue
				}
				if got := publish(row{Entry: result.Entries[0]}); got["ecosystem"] != test.want ||
					got["version"] != "1.0.0" {
					t.Errorf("%s %s %s: ecosystem %q at %q, want %q", name, declared, key,
						got["ecosystem"], got["version"], test.want)
				}
			}
		}
	}
}

// TestPnpmNextEcosystem: the JSON document of 13.0 gives each tool its scheme, `runtime` for the
// `tool:` spelling pnpm 12.30 writes, and counts a scheme outside the set.
func TestPnpmNextEcosystem(t *testing.T) {
	result := parsePnpm([]byte(nextLock(`	"projects": {
		".": {},
	},

	"packages": {
		"kept@1.0.0": {
			"integrity": "` + integrityA + `",
		},

		"kept@crate:1.0.0": {
			"integrity": "` + integrityA + `",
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

		"odd@jsr:1.0.0": {
			"integrity": "` + integrityA + `",
		},

		"z3@gh-release:Z3Prover/z3@5.3.2": {
			"integrity": "` + integrityA + `",
			"version": "5.3.2",
		},
	},
`)))
	want := []string{"kept@1.0.0 npm", "kept@1.0.0 crate", "node@24.0.0 runtime", "z3@5.3.2 gh-release"}
	if got := ecosystems(result); !sameSet(got, want) || result.Dropped != 1 {
		t.Errorf("%q, %d dropped, %+v, want %q and one dropped", got, result.Dropped, result, want)
	}
}

// TestOldPnpmKeysAreNPM: before version 9 a key can start with a host and a port, and pnpm wrote no
// tools, so every package is npm.
func TestOldPnpmKeysAreNPM(t *testing.T) {
	result := parsePnpm([]byte("lockfileVersion: '6.0'\n\npackages:\n\n" +
		"  /foo@1.0.0:\n    resolution: {integrity: " + integrityA + "}\n    dev: false\n\n" +
		"  registry.example.com:8080/bar@1.0.0:\n    resolution: {integrity: " + integrityB +
		"}\n    name: bar\n    version: 1.0.0\n    dev: false\n"))
	if got, want := ecosystems(result), []string{"bar@1.0.0 npm", "foo@1.0.0 npm"}; !reflect.DeepEqual(got, want) ||
		result.Dropped != 0 {
		t.Errorf("%q, %d dropped, want %q", got, result.Dropped, want)
	}
}

// TestOneNameAndVersionInTwoEcosystemsIsTwoRows: the ecosystem is part of what makes an artifact,
// so a tool and an npm package that are the same in every other value stay apart, in one order.
func TestOneNameAndVersionInTwoEcosystemsIsTwoRows(t *testing.T) {
	want := []string{"z3@5.3.2 gh-release", "z3@5.3.2 npm"}
	for _, keys := range [][2]string{{"z3@5.3.2", "z3@gh-release:Z3Prover/z3@5.3.2"},
		{"z3@gh-release:Z3Prover/z3@5.3.2", "z3@5.3.2"}} {
		text := "lockfileVersion: '9.0'\n\npackages:\n"
		for _, key := range keys {
			text += "\n  " + key + ":\n    resolution: {integrity: " + integrityA + "}\n    version: 5.3.2\n"
		}
		if got := ecosystems(parsePnpm([]byte(text))); !reflect.DeepEqual(got, want) {
			t.Errorf("%q: %q, want %q", keys, got, want)
		}
	}
}

// TestPnpmToolsOfTwoRepositoriesAreTwoRows: a tool is named after the last segment of its aqua
// registry name, or its alias, so two repositories can give one name and version.
func TestPnpmToolsOfTwoRepositoriesAreTwoRows(t *testing.T) {
	keys := []string{"linter@gh-release:org-a/linter@1.0.0", "linter@gh-release:org-b/linter@1.0.0",
		"tool@aqua:org-a/tool@1.0.0", "tool@aqua:org-b/tool@1.0.0"}
	want := []string{"linter@1.0.0 gh-release", "linter@1.0.0 gh-release", "tool@1.0.0 aqua", "tool@1.0.0 aqua"}
	for name, text := range map[string]string{"9.0": toolLock(keys, "1.0.0"), "13.0": nextToolLock(keys, "1.0.0")} {
		if result := parsePnpm([]byte(text)); !reflect.DeepEqual(ecosystems(result), want) || result.Dropped != 0 {
			t.Errorf("%s: %q, %d dropped, want %q", name, ecosystems(result), result.Dropped, want)
		}
	}
}

// TestPnpmBinaryResolution: a package whose resolution is one download, which a custom resolver can
// give, has the host of its url, in 9.0 and 13.0. A url with a password is counted, and
// only its host is reported.
func TestPnpmBinaryResolution(t *testing.T) {
	lock := map[string]func(url string) string{
		"9.0": func(url string) string {
			return "lockfileVersion: '9.0'\n\npackages:\n\n  jq@gh-release:jqlang/jq@1.7.1:\n    resolution: {archive: tarball, bin: jq, integrity: " +
				integrityA + ", type: binary, url: '" + url + "'}\n    version: 1.7.1\n"
		},
		"9.0 block": func(url string) string {
			return "lockfileVersion: '9.0'\n\npackages:\n\n  jq@gh-release:jqlang/jq@1.7.1:\n    resolution:\n      archive: tarball\n" +
				"      bin: jq\n      integrity: " + integrityA + "\n      type: binary\n      url: '" + url + "'\n    version: 1.7.1\n"
		},
		"13.0": func(url string) string {
			return nextLock(`	"projects": {
		".": {},
	},

	"packages": {
		"jq@gh-release:jqlang/jq@1.7.1": {
			"resolution": {
				"archive": "tarball",
				"bin": {
					"jq": "jq",
				},
				"type": "binary",
				"url": "` + url + `",
			},
			"integrity": "` + integrityA + `",
			"version": "1.7.1",
		},
	},
`)
		},
	}
	for version, text := range lock {
		for url, want := range map[string]struct {
			host    string
			dropped int
		}{
			"https://github.com/jqlang/jq/releases/download/jq-1.7.1/jq.tar.gz": {"github.com", 0},
			"https://user:pw@downloads.example.com/jq.tar.gz":                   {"downloads.example.com", 1},
		} {
			result := parsePnpm([]byte(text(url)))
			if len(result.Entries) != 1 || result.Entries[0].Host != want.host || result.Entries[0].Kind != kindRemote ||
				result.Entries[0].Integrity != integrityA || result.DroppedValues != want.dropped {
				t.Errorf("%s %s: %+v, want host %q and %d values dropped", version, url, result, want.host, want.dropped)
			}
		}
	}
}

// TestPnpmCustomResolutionValues: a custom resolver's resolution can have a value of any type, which
// pnpm hands to the resolver's fetcher, so the package is listed, with an integrity that is no
// string recorded and dropped. The same value in a resolution of a type pnpm has withholds the file.
func TestPnpmCustomResolutionValues(t *testing.T) {
	for _, test := range []struct {
		fields   string
		recorded bool
		listed   bool
	}{
		{`"type": "custom:store", "url": null`, false, true},
		{`"url": 5, "type": "custom:store"`, false, true},
		{`"repo": false, "directory": null, "tarball": 1, "commit": 2, "path": true, "type": "custom:store"`, false, true},
		{`"integrity": null, "type": "custom:store"`, false, true},
		{`"integrity": 12, "type": "custom:store"`, true, true},
		{`"url": null, "type": 5`, false, false},
		{`"url": null, "type": ""`, false, false},
		{`"url": null, "tarball": "https://example.com/a.tgz"`, false, false},
		{`"url": 5, "type": "binary", "archive": "zip", "bin": "a"`, false, false},
		{`"repo": null, "type": "git", "commit": "abc"`, false, false},
	} {
		block := "      " + strings.ReplaceAll(test.fields, ", ", "\n      ")
		for name, text := range map[string]string{
			"9.0":       "lockfileVersion: '9.0'\n\npackages:\n\n  a@1.0.0:\n    resolution: {" + test.fields + "}\n",
			"9.0 block": "lockfileVersion: '9.0'\n\npackages:\n\n  a@1.0.0:\n    resolution:\n" + block + "\n",
			"13.0": nextLock("\t\"projects\": {\n\t\t\".\": {},\n\t},\n\n\t\"packages\": {\n\t\t\"a@1.0.0\": {\n\t\t\t\"resolution\": {" +
				test.fields + "},\n\t\t},\n\t},\n"),
		} {
			result := parsePnpm([]byte(text))
			if !test.listed {
				if !result.FormUnmodeled || len(result.Entries) != 0 {
					t.Errorf("%s {%s}: %+v, want the file withheld", name, test.fields, result)
				}
				continue
			}
			dropped := 0
			if test.recorded {
				dropped = 1
			}
			if len(result.Entries) != 1 || result.Entries[0].IntegrityRecorded != test.recorded ||
				result.Entries[0].Integrity != "" || result.Entries[0].Host != "" || result.DroppedValues != dropped {
				t.Errorf("%s {%s}: %+v, want a row with integrity recorded %t", name, test.fields, result, test.recorded)
			}
		}
	}
}

// TestPnpmToolVersions: a tool from the aqua registry or a GitHub release is listed at the version its
// release has, semantic or not, and one outside the grammar, or a runtime or a crate with no semantic
// version, is counted. An npm package's version is semantic whatever a tool's can be.
func TestPnpmToolVersions(t *testing.T) {
	for _, test := range []struct {
		key, version, want string
	}{
		{"yt-dlp@aqua:yt-dlp/yt-dlp@", "2026.03.17", "yt-dlp@2026.03.17 aqua"},
		{"jq@gh-release:jqlang/jq@", "1.7", "jq@1.7 gh-release"},
		{"jq@gh-release:jqlang/jq@", "jq-1.7_rc~1+2", "jq@jq-1.7_rc~1+2 gh-release"},
		{"tool@aqua:owner/tool@", "nightly", "tool@nightly aqua"},
		{"tool@aqua:owner/tool@", "99999999999999999999.0.0", "tool@99999999999999999999.0.0 aqua"},
		{"tool@aqua:owner/tool@", strings.Repeat("1", maxVersionLen), "tool@" + strings.Repeat("1", maxVersionLen) + " aqua"},
		{"tool@aqua:owner/tool@", strings.Repeat("1", maxVersionLen+1), ""},
		{"tool@aqua:owner/tool@", "ghp_" + strings.Repeat("a1B2", 9), ""},
		{"tool@aqua:owner/tool@", "1.7=x", ""},
		{"tool@aqua:owner/tool@", "..", ""},
		{"node@runtime:", "24.0", ""},
		{"tool@crate:", "1.7", ""},
	} {
		for name, text := range map[string]string{"9.0": toolLock([]string{test.key + test.version}, test.version),
			"13.0": nextToolLock([]string{test.key + test.version}, test.version)} {
			var want []string
			if test.want != "" {
				want = []string{test.want}
			}
			result := parsePnpm([]byte(text))
			if got := ecosystems(result); !reflect.DeepEqual(got, want) || result.Dropped != 1-len(want) {
				t.Errorf("%s %s%s: %q, %d dropped, %+v, want %q", name, test.key, test.version, got, result.Dropped, result, want)
			}
		}
	}
	if validEcosystemVersion(ecosystemNPM, "1.7") || validEcosystemVersion(ecosystemCrate, "1.7") {
		t.Error("1.7 is a version of an npm package or a crate")
	}
	declared := toolLock([]string{"jq@gh-release:jqlang/jq@1.7"}, "1.7")
	declared = strings.Replace(declared, "\npackages:", "\nimporters:\n\n  .:\n    devDependencies:\n      jq:\n"+
		"        specifier: gh-release:jqlang/jq@1.7\n        version: gh-release:jqlang/jq@1.7\n\npackages:", 1)
	if result := parsePnpm([]byte(declared)); len(result.Entries) != 1 ||
		result.Entries[0].Relationship != relationshipDirectRoot || result.Entries[0].DependencyType != "dev" {
		t.Errorf("a declared tool: %+v, want one direct dev row", result)
	}
}

// toolLock is a 9.0 lockfile with a tool of one download for each key.
func toolLock(keys []string, version string) string {
	text := "lockfileVersion: '9.0'\n\npackages:\n"
	for _, key := range keys {
		text += "\n  " + key + ":\n    resolution:\n      type: variations\n      variants:\n" +
			"        - resolution:\n            archive: tarball\n            bin: tool\n" +
			"            integrity: " + integrityA + "\n            type: binary\n" +
			"            url: https://example.com/tool.tar.gz\n" +
			"          targets:\n            - cpu: arm64\n              os: darwin\n" +
			"    version: '" + version + "'\n    hasBin: true\n"
	}
	return text
}

// nextToolLock is toolLock in the 13.0 format.
func nextToolLock(keys []string, version string) string {
	text := "\t\"projects\": {\n\t\t\".\": {},\n\t},\n\n\t\"packages\": {\n"
	for _, key := range keys {
		text += `		"` + key + `": {
			"resolution": {
				"type": "variations",
				"variants": [
					{
						"integrity": "` + integrityA + `",
						"resolution": {
							"archive": "tarball",
							"bin": "tool",
							"type": "binary",
							"url": "https://example.com/tool.tar.gz",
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
			"version": "` + version + `",
			"hasBin": true,
		},
`
	}
	return nextLock(text + "\t},\n")
}

// TestEveryOtherFormatIsNPM: an npm, Yarn, Bun, install record, package.json or Corepack row is npm,
// and a warning row has no ecosystem.
func TestEveryOtherFormatIsNPM(t *testing.T) {
	home, _ := projectWith(t, map[string]string{
		packageLockFile: minimalLock("from-npm", "1.0.0"),
		pnpmLockFile:    "lockfileVersion: '9.0'\npackages:\n  odd@jsr:1.0.0:\n    resolution: {integrity: " + integrityA + "}\n",
		yarnLockFile:    "# yarn lockfile v1\n\nfrom-yarn@^1:\n  version \"1.0.0\"\n",
		bunLockFile:     `{"lockfileVersion": 1, "workspaces": {"": {}}, "packages": {"from-bun": ["from-bun@1.0.0", "", {}, ""]}}`,
		pnpmInstalledLockFile: "lockfileVersion: '9.0'\n\npackages:\n\n  from-pnpm@1.0.0:\n    resolution: {integrity: " +
			integrityA + "}\n",
		manifestFile: `{"packageManager": "pnpm@9.1.0"}`})
	rows := run(t, roster(map[string]string{"alice": home}), table.QueryContext{})
	listed := map[string]bool{}
	for _, published := range rows {
		want := ""
		if published["package_name"] != "" {
			want, listed[published["source_file"]] = "npm", true
		}
		if published["ecosystem"] != want {
			t.Errorf("ecosystem = %q, want %q: %v", published["ecosystem"], want, published)
		}
	}
	if len(listed) != 5 || len(warnings(rows)) == 0 {
		t.Errorf("rows of %v, warnings %q, want five files and a warning", listed, warnings(rows))
	}
}

// sameSet reports whether two lists have the same members, each once.
func sameSet(got, want []string) bool {
	members := map[string]bool{}
	for _, member := range got {
		members[member] = true
	}
	for _, member := range want {
		if !members[member] {
			return false
		}
	}
	return len(got) == len(want) && len(members) == len(got)
}
