package js_packages

import (
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/osquery/osquery-go/plugin/table"

	"github.com/macadmins/osquery-extension/pkg/projectscan"
)

// denoLock5 is a version 5 deno.lock in the form Deno 2.9.10 writes: a package the project's
// deno.json declares, one its package.json declares under an alias, one a member declares, one a
// module imports in place, their dependencies, and a JSR package.
var denoLock5 = `{
  "version": "5",
  "specifiers": {
    "jsr:@std/assert@1": "1.0.13",
    "npm:chalk@^5.0.0": "5.4.1",
    "npm:react-dom@19": "19.1.0_react@19.1.0",
    "npm:react@19": "19.1.0",
    "npm:zod@3": "3.25.0"
  },
  "jsr": {
    "@std/assert@1.0.13": {
      "integrity": "ae0d31e41919b12c656c742b22522c32fb26ed0cba32975cb0de2a273cb68b29"
    }
  },
  "npm": {
    "chalk@5.4.1": {
      "integrity": "` + integrityA + `",
      "bin": true
    },
    "esbuild@0.25.0": {
      "integrity": "` + integrityA + `",
      "os": ["darwin"],
      "cpu": ["arm64"],
      "scripts": true
    },
    "react-dom@19.1.0_react@19.1.0": {
      "integrity": "` + integrityA + `",
      "dependencies": [
        "react",
        "scheduler"
      ],
      "optionalDependencies": [
        "bundler@npm:esbuild@0.25.0"
      ]
    },
    "react@19.1.0": {
      "integrity": "` + integrityA + `"
    },
    "scheduler@0.26.0": {
      "integrity": "` + integrityA + `",
      "tarball": "https://npm.example.com/scheduler/-/scheduler-0.26.0.tgz"
    },
    "zod@3.25.0": {
      "integrity": "` + integrityA + `"
    }
  },
  "remote": {
    "https://deno.land/std@0.200.0/fmt/colors.ts": "87544aa2bc91087bb37f9c077970c85bfb041b48e4c37356129d7b450a415b6f"
  },
  "workspace": {
    "dependencies": [
      "jsr:@std/assert@1",
      "npm:chalk@^5.0.0"
    ],
    "packageJson": {
      "dependencies": [
        "npm:react-dom@19"
      ]
    },
    "members": {
      "web": {
        "dependencies": [
          "npm:react@19"
        ]
      }
    }
  }
}
`

// denoRows renders each entry of a result as its name, version, relationship, kind and host.
func denoRows(result parseResult) []string {
	var rows []string
	for _, entry := range result.Entries {
		rows = append(rows, strings.Join([]string{entry.Name + "@" + entry.Version, entry.Relationship,
			entry.Kind, entry.Host}, " "))
	}
	return rows
}

// TestADenoLockIsListed: a deno.lock at a recorded project's root gives one lockfile row for each
// npm package, and its JSR packages are counted in a warning that leaves the rows incomplete.
func TestADenoLockIsListed(t *testing.T) {
	home, project := projectWith(t, map[string]string{denoLockFile: denoLock5})
	rows := run(t, roster(map[string]string{"alice": home}), table.QueryContext{})
	got := map[string]map[string]string{}
	for _, r := range rows {
		if r["package_name"] == "" {
			continue
		}
		got[r["package_name"]+"@"+r["version"]] = r
		if r["project_path"] != project || r["source"] != "lockfile" || r["source_file"] != "deno.lock" ||
			r["lockfile_version"] != "5" || r["integrity"] != integrityA || r["integrity_recorded"] != "1" ||
			r["patched"] != "0" || r["dependency_type"] != "" || r["scan_complete"] != "0" {
			t.Errorf("row = %v", r)
		}
	}
	for id, want := range map[string][4]string{
		"chalk@5.4.1":      {relationshipDirectRoot, kindRemote, "", ""},
		"react-dom@19.1.0": {relationshipDirectRoot, kindRemote, "", ""},
		"react@19.1.0":     {relationshipDirectWorkspace, kindRemote, "", ""},
		"esbuild@0.25.0":   {relationshipIndirect, kindRemote, "", "1"},
		"scheduler@0.26.0": {relationshipIndirect, kindRemote, "npm.example.com", ""},
		"zod@3.25.0":       {"", kindRemote, "", ""},
	} {
		r := got[id]
		if found := [4]string{r["relationship"], r["resolved_kind"], r["resolved_host"], r["has_install_script"]}; found != want {
			t.Errorf("%s = %q, want %q", id, found, want)
		}
	}
	if len(got) != 6 {
		t.Errorf("%d packages, want 6", len(got))
	}
	want := []string{"deno.lock: " + warnSentences[warnJSRUnlisted] + " [count=1]"}
	if found := warnings(rows); !reflect.DeepEqual(found, want) {
		t.Errorf("warnings = %q, want %q", found, want)
	}

	npmOnly := strings.Replace(strings.Replace(denoLock5, `    "jsr:@std/assert@1": "1.0.13",
`, "", 1), denoLock5[strings.Index(denoLock5, `  "jsr": {`):strings.Index(denoLock5, `  "npm": {`)], "", 1)
	npmOnly = strings.Replace(npmOnly, `      "jsr:@std/assert@1",
`, "", 1)
	home, _ = projectWith(t, map[string]string{denoLockFile: npmOnly})
	rows = run(t, roster(map[string]string{"alice": home}), table.QueryContext{})
	if len(rows) != 6 || len(warnings(rows)) != 0 || rows[0]["scan_complete"] != "1" {
		t.Errorf("with no JSR package: %v, want six complete rows", rows)
	}
}

// TestDenoLockVersions: each version Deno 2.9.10 reads is read in the layout its writer gave it,
// the first format, a map of module URLs, lists nothing, and a version Deno refuses is unsupported.
func TestDenoLockVersions(t *testing.T) {
	entry := `{"integrity": "` + integrityA + `", "dependencies": `
	for name, test := range map[string]struct {
		data string
		want []string
		jsr  int
	}{
		"2": {data: `{"version": "2", "remote": {"https://example.com/mod.ts": "00"}, "npm": {
			"specifiers": {"chalk@4": "chalk@4.1.2", "kleur": "kleur@4.1.5"},
			"packages": {"chalk@4.1.2": ` + entry + `{"colors": "ansi-styles@4.3.0"}},
			"ansi-styles@4.3.0": ` + entry + `{}}, "kleur@4.1.5": ` + entry + `{}}}}}`,
			want: []string{"ansi-styles@4.3.0 indirect remote ", "chalk@4.1.2  remote ", "kleur@4.1.5  remote "}},
		"3": {data: `{"version": "3", "packages": {
			"specifiers": {"npm:chalk@4": "npm:chalk@4.1.2", "jsr:@std/fs@1": "jsr:@std/fs@1.0.0"},
			"jsr": {"@std/fs@1.0.0": {"integrity": "00"}},
			"npm": {"chalk@4.1.2": ` + entry + `{"ansi-styles": "ansi-styles@4.3.0"}},
			"ansi-styles@4.3.0": ` + entry + `{}}}}, "redirects": {}, "remote": {},
			"workspace": {"dependencies": ["npm:chalk@4"]}}`,
			want: []string{"ansi-styles@4.3.0 indirect remote ", "chalk@4.1.2 direct_root remote "}, jsr: 1},
		"4": {data: `{"version": "4", "specifiers": {"npm:chalk@4": "4.1.2"},
			"npm": {"chalk@4.1.2": ` + entry + `["ansi-styles"]}, "ansi-styles@4.3.0": {"integrity": "` + integrityA + `"}},
			"workspace": {"packageJson": {"dependencies": ["npm:chalk@4"]}}}`,
			want: []string{"ansi-styles@4.3.0 indirect remote ", "chalk@4.1.2 direct_root remote "}},
		"5 empty": {data: `{"version": "5"}`},
		"first":   {data: `{"https://example.com/mod.ts": "00"}`},
	} {
		result := parseDeno([]byte(test.data))
		if result.Malformed || result.Unsupported || result.FormUnmodeled || result.JSRPackages != test.jsr ||
			!reflect.DeepEqual(denoRows(result), test.want) {
			t.Errorf("version %s: %+v, want %q", name, result, test.want)
		}
	}
	for _, version := range []string{"1", "6", "", "05", "5.0", "latest"} {
		if result := parseDeno([]byte(`{"version": "` + version + `"}`)); !result.Unsupported {
			t.Errorf("version %q: %+v, want unsupported", version, result)
		}
	}
}

// TestDenoLockFormsNotRead: a file serde_json refuses is malformed, and one in a form no Deno
// writer emits, or whose references Deno refuses, is not modeled, with the line.
func TestDenoLockFormsNotRead(t *testing.T) {
	npm := func(entries string) string { return "{\"version\": \"5\",\n\"npm\": {\n" + entries + "}}" }
	plain := `{"integrity": "` + integrityA + `"}`
	deep := func(levels int) string {
		return `{"version": "5", "workspace": {"packageJson": {"overrides": ` +
			strings.Repeat("[", levels-3) + strings.Repeat("]", levels-3) + `}}}`
	}
	for name, test := range map[string]struct {
		data string
		want parseResult
	}{
		"not JSON":                {`{"version": "5",}`, parseResult{Malformed: true, ErrorLine: 1}},
		"an array":                {`[]`, parseResult{Malformed: true}},
		"a number in format 1":    {`{"https://example.com/mod.ts": 1}`, parseResult{Malformed: true}},
		"a numeric version":       {`{"version": 5}`, parseResult{Malformed: true}},
		"a lone surrogate":        {`{"version": "5", "remote": {"\ud800": "00"}}`, parseResult{Malformed: true}},
		"128 levels":              {deep(128), parseResult{Malformed: true}},
		"conflict markers":        {"{\n<<<<<<< HEAD\n\"version\": \"5\"}", parseResult{FormUnmodeled: true, ErrorLine: 2}},
		"an escaped version key":  {`{"\u0076ersion": "6"}`, parseResult{FormUnmodeled: true}},
		"an unknown section":      {"{\"version\": \"5\",\n\"extra\": {}}", parseResult{FormUnmodeled: true, ErrorLine: 2}},
		"an unknown field":        {npm(`"a@1.0.0": {"hasBin": true}`), parseResult{FormUnmodeled: true, ErrorLine: 3}},
		"a repeated key":          {npm("\"a@1.0.0\": " + plain + ",\n\"a@1.0.0\": " + plain), parseResult{FormUnmodeled: true, ErrorLine: 4}},
		"an escaped key":          {npm(`"\u0061@1.0.0": ` + plain), parseResult{FormUnmodeled: true, ErrorLine: 3}},
		"no version":              {npm(`"a": ` + plain), parseResult{FormUnmodeled: true, ErrorLine: 3}},
		"a range":                 {npm(`"a@^1.0.0": ` + plain), parseResult{FormUnmodeled: true, ErrorLine: 3}},
		"a peer two levels deep":  {npm(`"a@1.0.0__b@1.0.0": ` + plain), parseResult{FormUnmodeled: true, ErrorLine: 3}},
		"a missing dependency":    {npm(`"a@1.0.0": {"dependencies": ["b"]}`), parseResult{FormUnmodeled: true, ErrorLine: 3}},
		"an ambiguous dependency": {npm(`"a@1.0.0": {"dependencies": ["b"]}, "b@1.0.0": ` + plain + `, "b@2.0.0": ` + plain), parseResult{FormUnmodeled: true, ErrorLine: 3}},
		"a missing alias target":  {npm(`"a@1.0.0": {"dependencies": ["c@npm:b@1.0.0"]}`), parseResult{FormUnmodeled: true, ErrorLine: 3}},
		"a missing specifier":     {`{"version": "5", "specifiers": {"npm:a@1": "1.0.0"}}`, parseResult{FormUnmodeled: true, ErrorLine: 1}},
		"another scheme":          {`{"version": "5", "specifiers": {"file:a@1": "1.0.0"}}`, parseResult{FormUnmodeled: true, ErrorLine: 1}},
		"a JSR requirement no specifier has": {"{\"version\": \"5\", \"jsr\": {\"@a/b@1.0.0\": {\"integrity\": \"00\",\n\"dependencies\": [\"jsr:@a/c\"]}}}",
			parseResult{FormUnmodeled: true, ErrorLine: 2}},
		"a version 5 field in version 4": {`{"version": "4", "npm": {"a@1.0.0": {"scripts": true}}}`, parseResult{FormUnmodeled: true, ErrorLine: 1}},
	} {
		if result := parseDeno([]byte(test.data)); !reflect.DeepEqual(result, test.want) {
			t.Errorf("%s: %+v, want %+v", name, result, test.want)
		}
	}
	if result := parseDeno([]byte(deep(127))); result.Malformed || result.FormUnmodeled {
		t.Errorf("127 levels: %+v, want read", result)
	}
}

// TestDenoLockEntries: entries that differ in their peers are one package, a digest in hexadecimal
// is recorded and not reported, a linked directory is local only at the version it has, and a
// package whose name is declared by a requirement the file does not resolve has no relationship.
func TestDenoLockEntries(t *testing.T) {
	result := parseDeno([]byte(`{"version": "5", "specifiers": {"npm:a@1": "1.0.0_b@1.0.0"}, "npm": {
		"@scope/linked@1.0.0": {},
		"@scope/linked@2.0.0": {},
		"a@1.0.0_b@1.0.0": {"integrity": "` + integrityA + `", "dependencies": ["b@1.0.0"], "optionalPeers": ["b@1.0.0"]},
		"a@1.0.0_b@2.0.0__c@1.0.0": {"integrity": "` + integrityA + `", "dependencies": ["b@2.0.0"]},
		"b@1.0.0": {"integrity": "3c5e5bd0a3ed7bc3b4a6c0b3f0d8a1c2e4f60718"},
		"b@2.0.0": {"integrity": "` + integrityA + `", "dependencies": ["c"]},
		"c@1.0.0": {"integrity": "` + integrityA + `", "tarball": "https://user:pw@npm.example.com/c.tgz"}},
		"workspace": {"dependencies": ["npm:a@1", "npm:c@2"],
		"links": {"npm:@scope/linked@1.0.0": {"dependencies": ["npm:c@1"]}}}}`))
	want := []string{"@scope/linked@1.0.0 indirect local ", "@scope/linked@2.0.0 indirect remote ",
		"a@1.0.0 direct_root remote ", "b@1.0.0 indirect remote ", "b@2.0.0 indirect remote ",
		"c@1.0.0  remote npm.example.com"}
	if got := denoRows(result); !reflect.DeepEqual(got, want) {
		t.Fatalf("%q, want %q", got, want)
	}
	if sha1 := result.Entries[3]; sha1.Integrity != "" || !sha1.IntegrityRecorded {
		t.Errorf("a hexadecimal digest: %+v, want it recorded and not reported", sha1)
	}
	// Only c's location, which has a password, is counted.
	if result.DroppedValues != 1 || result.Dropped != 0 {
		t.Errorf("values dropped = %d, entries dropped = %d, want 1 and 0", result.DroppedValues, result.Dropped)
	}
}

// TestDenoLockCaps: a deno.lock with more records than one file is read for is truncated, and what
// parsing one allocates does not grow with the records past the cap.
func TestDenoLockCaps(t *testing.T) {
	lock := func(count int) []byte {
		var data strings.Builder
		data.WriteString(`{"version": "5", "npm": {"a@0.0.0": {}`)
		for number := 1; number < count; number++ {
			fmt.Fprintf(&data, `, "a@0.0.%d": {"dependencies": ["a@0.0.0"]}`, number)
		}
		data.WriteString(`}}`)
		return []byte(data.String())
	}
	if result := parseDeno(lock(maxEntriesPerFile)); result.Truncated || len(result.Entries) != maxEntriesPerFile {
		t.Errorf("at the cap: truncated = %v, %d entries", result.Truncated, len(result.Entries))
	}
	capped := lock(maxRecordsPerFile + 1)
	result, atCap := allocatedBy(parseDeno, capped)
	if !result.Truncated || len(result.Entries) != maxEntriesPerFile {
		t.Errorf("past the cap: truncated = %v, %d entries", result.Truncated, len(result.Entries))
	}
	if raceEnabled {
		return
	}
	if _, past := allocatedBy(parseDeno, lock(4*maxRecordsPerFile)); past > atCap+atCap/2 {
		t.Errorf("four times the records allocate %d bytes, and the cap %d", past, atCap)
	}
}

// TestRealDenoLockfiles: each real deno.lock lists its npm packages, one for each name and version,
// and counts its JSR packages.
func TestRealDenoLockfiles(t *testing.T) {
	for _, fixture := range []struct {
		realFixture
		jsr int
	}{
		// 41 records. Version 2 records no declarations, so what a requirement resolves to has no
		// relationship.
		{realFixture: realFixture{dir: "deno-v2/cdk-app", entries: 41, spots: []realSpot{
			{"aws-cdk", "2.95.1", "", "", kindRemote, "", ""},
			{"aws-cdk-lib", "2.95.1", "", "", kindRemote, "", ""},
			{"constructs", "10.2.70", relationshipIndirect, "", kindRemote, "", ""},
		}}},
		// 11 records. The project's deno.json declares only JSR packages, and one of them requires
		// chalk.
		{realFixture: realFixture{dir: "deno-v3/crayon", entries: 11, spots: []realSpot{
			{"chalk", "5.3.0", "", "", kindRemote, "", ""},
			{"supports-color", "7.2.0", relationshipIndirect, "", kindRemote, "", ""},
		}}, jsr: 4},
		{realFixture: realFixture{dir: "deno-v4/package-json-peers", entries: 23, spots: []realSpot{
			{"@rollup/plugin-commonjs", "28.0.6", relationshipDirectRoot, "", kindRemote, "", ""},
			{"rollup", "3.29.5", relationshipDirectRoot, "", kindRemote, "", ""},
			{"picomatch", "4.0.2", relationshipIndirect, "", kindRemote, "", ""},
		}}},
		// The member `apps/web` declares vite in its package.json.
		{realFixture: realFixture{dir: "deno-v5/workspace-scripts-tarballs", entries: 46, spots: []realSpot{
			{"vite", "8.2.2", relationshipDirectWorkspace, "", kindRemote, "", ""},
			{"fsevents", "2.3.3", relationshipIndirect, "", kindRemote, "", installScriptYes},
			{"@jsr/deno__loader", "0.5.0", relationshipIndirect, "", kindRemote, "npm.jsr.io", ""},
		}}, jsr: 2},
		// Only a linked directory declares valibot.
		{realFixture: realFixture{dir: "deno-v5/links", entries: 4, spots: []realSpot{
			{"assemblyscript", "0.28.20", relationshipDirectRoot, "", kindRemote, "", ""},
			{"valibot", "1.5.0", "", "", kindRemote, "", ""},
		}}, jsr: 4},
	} {
		t.Run(fixture.dir, func(t *testing.T) {
			data, err := os.ReadFile(filepath.Join("testdata", "real", filepath.FromSlash(fixture.dir), denoLockFile))
			if err != nil {
				t.Fatal(err)
			}
			var want []projectscan.Warning
			if fixture.jsr > 0 {
				want = []projectscan.Warning{{Code: warnJSRUnlisted, Count: fixture.jsr}}
			}
			parsed := parseFile(denoLockFile, data)
			if parsed.Unusable || len(parsed.Value.Entries) != fixture.entries ||
				!reflect.DeepEqual(parsed.Findings, want) {
				t.Fatalf("unusable = %v, %d entries, findings = %+v, want %d and %+v", parsed.Unusable,
					len(parsed.Value.Entries), parsed.Findings, fixture.entries, want)
			}
			for _, spot := range fixture.spots {
				checkRealSpot(t, parsed.Value.Entries, spot, patchedNo)
			}
		})
	}
}

// TestDenoLockSpecifierGrammar: a requirement in `specifiers` is read in every form Deno's npm
// range parser reads, as versions 2 and 3 have it the way the project wrote it, and one in
// `workspace` only in the form Deno prints, as Deno refuses the file otherwise.
func TestDenoLockSpecifierGrammar(t *testing.T) {
	lock := func(requirement, workspace string) []byte {
		return []byte(`{"version": "3", "packages": {"specifiers": {"npm:lodash` + requirement +
			`": "npm:lodash@4.17.21"}, "npm": {"lodash@4.17.21": {"integrity": "` + integrityA +
			`", "dependencies": {}}}}, "remote": {}, "workspace": {"dependencies": [` + workspace + `]}}`)
	}
	for _, requirement := range []string{"", "@", "@4", "@^4.x", "@4.X || 5.x", "@4.0.0 - 4.17.21",
		"@>= 4.0.0", "@^v4.0.0", "@v4.17.21", "@>=4.0.0, <5.0.0", "@>=4.0.0 && <5.0.0", "@~>4.17",
		"@^=4.0.0", "@>= ^4.0.0", "@04.017.021", "@4.17.21beta.1", "@^4||^3", "@latest", "@>=4.0.0-rc.1 <5"} {
		result := parseDeno(lock(requirement, ""))
		if want := []string{"lodash@4.17.21  remote "}; result.FormUnmodeled || !reflect.DeepEqual(denoRows(result), want) {
			t.Errorf("npm:lodash%s: %+v, want %q", requirement, result, want)
		}
	}
	for _, requirement := range []string{"@^", "@>=4.0.0 -", "@4 beta", "@git+ssh:x", "@>>4", "@4.0.0 -5.0.0"} {
		if result := parseDeno(lock(requirement, "")); !result.FormUnmodeled {
			t.Errorf("npm:lodash%s: %+v, want not modeled", requirement, result)
		}
	}
	if result := parseDeno(lock("@^4.x", `"npm:lodash@^4.x"`)); !result.FormUnmodeled {
		t.Errorf("a workspace requirement Deno does not print: %+v, want not modeled", result)
	}
}

// TestDenoLockVersion4Patches: Deno 2.2.12 records the directories a project patches packages with
// in version 4, and a package one replaces at the same version is local.
func TestDenoLockVersion4Patches(t *testing.T) {
	result := parseDeno([]byte(`{"version": "4", "specifiers": {"npm:a@1": "1.0.0", "npm:b@1": "1.0.0"}, "npm": {
		"a@1.0.0": {"integrity": "` + integrityA + `"}, "b@1.0.0": {"integrity": "` + integrityA + `"}},
		"workspace": {"dependencies": ["npm:a@1"], "patches": {"npm:a@1.0.0": {"dependencies": ["npm:b@1"],
		"peerDependencies": ["npm:b@1"], "peerDependenciesMeta": {"b": {"optional": true}}}}}}`))
	want := []string{"a@1.0.0 direct_root local ", "b@1.0.0  remote "}
	if got := denoRows(result); !reflect.DeepEqual(got, want) {
		t.Errorf("%+v, want %q", result, want)
	}
}
