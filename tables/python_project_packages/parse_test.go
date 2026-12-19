package python_project_packages

import (
	"fmt"
	"math/rand"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"
)

// byName indexes a result's entries by name and version.
func byName(result parseResult) map[string]lockEntry {
	entries := map[string]lockEntry{}
	for _, entry := range result.Entries {
		entries[entry.Name+"@"+entry.Version] = entry
	}
	return entries
}

// TestGrammars covers the name, version, group, hash and host checks.
func TestGrammars(t *testing.T) {
	for name, want := range map[string]bool{"a": true, "Django": true, "zope.interface": true,
		"typing_extensions": true, "a-b": true, "-a": false, "a-": false, "a b": false, "": false,
		"a/b": false, strings.Repeat("a", maxNameLen+1): false} {
		if validName(name) != want {
			t.Errorf("validName(%q) = %v, want %v", name, !want, want)
		}
	}
	for version, want := range map[string]bool{"1.0": true, "2026.12.1": true, "1.0rc1": true,
		"1.0.post1": true, "1.0.dev3": true, "2!1.0": true, "1.0+local.7": true, "v1.0": true,
		"1.0-1": true, "1.0.0-beta.1": true, "1.0a": true, "": false, "latest": false,
		"1.0 ": false, "1..0": false, "==1.0": false, "1.0+": false} {
		if validVersion(version) != want {
			t.Errorf("validVersion(%q) = %v, want %v", version, !want, want)
		}
	}
	for hash, want := range map[string]bool{sdistHash: true, strings.ToUpper(sdistHash[:7]) +
		sdistHash[7:]: false, "sha256:" + strings.Repeat("A", 64): true, "md5:" + strings.Repeat("0", 32): true,
		"sha256:" + strings.Repeat("0", 63): false, "sha999:00": false, "sha256:" + strings.Repeat("g", 64): false,
		"blake2b:" + strings.Repeat("0", 64): true, "blake2b:" + strings.Repeat("0", 128): false} {
		if validHash(hash) != want {
			t.Errorf("validHash(%q) = %v, want %v", hash, !want, want)
		}
	}
	for host, want := range map[string]bool{"pypi.org": true, "pypi.corp.example.com:8443": true,
		"PyPI.org": false, "pypi.org:0": false, "-a.org": false, "[::1]": false} {
		if validHost(host) != want {
			t.Errorf("validHost(%q) = %v, want %v", host, !want, want)
		}
	}
}

// TestUVVersionAndRevision: version 1 is read at any revision, another version is unsupported,
// and a version or revision that is not an unsigned 32-bit number, or a missing requires-python,
// is malformed, as uv's LockWire refuses it.
func TestUVVersionAndRevision(t *testing.T) {
	if result := parseUV([]byte("version = 1\n" + uvRoot + uvRegistry("requests", "2.32.3"))); !result.Malformed {
		t.Errorf("no requires-python: %+v, want malformed", result)
	}
	body := uvRoot + uvRegistry("requests", "2.32.3") + uvRegistry("pytest", "8.3.3")
	for header, want := range map[string]string{
		"version = 1\n":                        "read",
		"version = 1\nrevision = 99\n":         "read",
		"version = 2\n":                        "unsupported",
		"version = 0\n":                        "unsupported",
		"":                                     "malformed",
		"version = \"1\"\n":                    "malformed",
		"version = -1\n":                       "malformed",
		"version = 4294967296\n":               "malformed",
		"version = 1\nrevision = -1\n":         "malformed",
		"version = 1\nrevision = \"3\"\n":      "malformed",
		"version = 1\nrevision = 4294967296\n": "malformed",
	} {
		result := parseUV([]byte(header + "requires-python = \">=3.9\"\n" + body))
		got := "read"
		switch {
		case result.Malformed:
			got = "malformed"
		case result.Unsupported:
			got = "unsupported"
		}
		if got != want {
			t.Errorf("%q: %s, want %s", header, got, want)
		}
		if want == "read" && (len(result.Entries) != 2 || result.Entries[0].LockfileVersion != "1") {
			t.Errorf("%q: entries %+v, want pytest and requests at lockfile version 1", header,
				result.Entries)
		}
	}
}

// TestUVDistributionAlias: uv reads `[[distribution]]`, uv 0.2's name for `[[package]]`, and
// refuses a file with both.
func TestUVDistributionAlias(t *testing.T) {
	legacy := strings.ReplaceAll(uvLock(uvRoot, uvRegistry("requests", "2.32.3"), uvRegistry("pytest", "8.3.3")),
		"[[package]]", "[[distribution]]")
	legacy = strings.ReplaceAll(legacy, "[package.dev-dependencies]", "[distribution.dev-dependencies]")
	if result := parseUV([]byte(legacy)); result.Malformed || len(result.Entries) != 2 {
		t.Errorf("distribution tables: %+v, want pytest and requests listed", result)
	}
	both := uvLock(uvRegistry("requests", "2.32.3")) + strings.Replace(uvRegistry("idna", "3.10"),
		"[[package]]", "[[distribution]]", 1)
	if result := parseUV([]byte(both)); !result.Malformed {
		t.Errorf("package and distribution tables: %+v, want malformed", result)
	}
}

// TestUVStructureRefusals: a structure uv's schema refuses makes the file malformed, so nothing
// from it is listed.
func TestUVStructureRefusals(t *testing.T) {
	good := uvRegistry("requests", "2.32.3")
	// resolved completes uvRoot whose dependencies resolve, so a case built on it is refused for its change.
	resolved := uvRegistry("requests", "2.32.3") + uvRegistry("pytest", "8.3.3")
	if result := parseUV([]byte("version = 1\nrequires-python = \">=3.9\"\n" + uvRoot + resolved)); result.Malformed {
		t.Fatalf("the unchanged root: %+v, want read", result)
	}
	for name, content := range map[string]string{
		"not TOML":            good + "[[package]\n",
		"no name":             strings.Replace(good, "name = \"requests\"\n", "", 1),
		"a name not a string": strings.Replace(good, "name = \"requests\"", "name = 1", 1),
		"no source":           strings.Replace(good, "source = { registry = \"https://pypi.org/simple\" }\n", "", 1),
		"an unknown source":   strings.Replace(good, "{ registry = ", "{ svn = ", 1),
		"git without a commit": strings.Replace(good, "{ registry = \"https://pypi.org/simple\" }",
			"{ git = \"https://github.com/psf/requests.git?rev=main\" }", 1),
		"a short hash":         strings.Replace(good, sdistHash, "sha256:abc", 1),
		"an unknown algorithm": strings.Replace(good, sdistHash, "sha1:"+strings.Repeat("0", 40), 1),
		"a hash not a string":  strings.Replace(good, "hash = \""+sdistHash+"\"", "hash = 1", 1),
		"wheels not tables":    strings.Replace(good, "wheels = [{", "wheels = [1, {", 1),
		"package not tables":   "package = [1]\n",
		"both group spellings": uvRoot + "[package.dependency-groups]\ndev = []\n\n" + resolved,
		"a dependency without a name": strings.Replace(uvRoot, "{ name = \"requests\" }",
			"{ version = \"1\" }", 1) + resolved,
		"members not strings":                 "[manifest]\nmembers = [1]\n",
		"an unknown algorithm with no digest": strings.Replace(good, sdistHash, "unknown:", 1),
		"a url subdirectory not a string": strings.Replace(good, "{ registry = \"https://pypi.org/simple\" }",
			"{ url = \"https://files.example.com/a.tar.gz\", subdirectory = 1 }", 1),
		"a git+https source": strings.Replace(good, "{ registry = \"https://pypi.org/simple\" }",
			"{ git = \"git+https://github.com/o/r.git#"+strings.Repeat("a", 40)+"\" }", 1),
		"an scp-style git source": strings.Replace(good, "{ registry = \"https://pypi.org/simple\" }",
			"{ git = \"git@github.com:o/r.git#"+strings.Repeat("a", 40)+"\" }", 1),
		"a SHA-256 git commit": strings.Replace(good, "{ registry = \"https://pypi.org/simple\" }",
			"{ git = \"https://github.com/o/r.git#"+strings.Repeat("a", 64)+"\" }", 1),
		"a rev commit not the fragment": strings.Replace(good, "{ registry = \"https://pypi.org/simple\" }",
			"{ git = \"https://github.com/o/r.git?rev="+strings.Repeat("b", 40)+"#"+strings.Repeat("a", 40)+"\" }", 1),
		"a registry package with no version": good + strings.Replace(uvRegistry("idna", "3.10"),
			"version = \"3.10\"\n", "", 1),
		"a dependency source not a table": strings.Replace(uvRoot, "{ name = \"requests\" }",
			"{ name = \"requests\", source = \"pypi\" }", 1) + resolved,
	} {
		if result := parseUV([]byte("version = 1\nrequires-python = \">=3.9\"\n" + content)); !result.Malformed || len(result.Entries) != 0 {
			t.Errorf("%s: %+v, want malformed with nothing listed", name, result)
		}
	}
}

// TestUVWorkspaceRelationships: the root's declarations make a package direct_root, a member's
// direct_workspace, and every other package indirect. Members and the root are not listed, and a
// package with no version, a source tree whose version is dynamic, is skipped without a count.
func TestUVWorkspaceRelationships(t *testing.T) {
	content := uvLock("[manifest]\nmembers = [\"app\", \"lib\"]\n\n",
		"[[package]]\nname = \"app\"\nversion = \"0.1.0\"\nsource = { editable = \".\" }\n"+
			"dependencies = [{ name = \"lib\" }, { name = \"requests\" }]\n\n"+
			"[package.optional-dependencies]\nsocks = [{ name = \"pysocks\" }]\n\n",
		"[[package]]\nname = \"lib\"\nsource = { editable = \"packages/lib\" }\n"+
			"dependencies = [{ name = \"httpx\" }, { name = \"dynamic\" }]\n\n"+
			"[package.dev-dependencies]\ntest = [{ name = \"pytest\" }]\n\n",
		"[[package]]\nname = \"dynamic\"\nsource = { directory = \"../dynamic\" }\n\n",
		uvRegistry("requests", "2.32.3"), uvRegistry("httpx", "0.28.1"), uvRegistry("pytest", "8.3.3"),
		uvRegistry("pysocks", "1.7.1"), uvRegistry("idna", "3.10"))
	result := parseUV([]byte(content))
	entries := byName(result)
	if result.Malformed || result.Dropped != 0 || len(result.Entries) != 5 {
		t.Fatalf("result %+v, want the five registry packages and nothing dropped", result)
	}
	for key, want := range map[string][3]string{
		"requests@2.32.3": {relationshipDirectRoot, dependencyTypeProd, ""},
		"pysocks@1.7.1":   {relationshipDirectRoot, dependencyTypeOptional, ""},
		"httpx@0.28.1":    {relationshipDirectWorkspace, dependencyTypeProd, ""},
		"pytest@8.3.3":    {relationshipDirectWorkspace, dependencyTypeDev, "test"},
		"idna@3.10":       {relationshipIndirect, "", ""},
	} {
		entry := entries[key]
		if got := [3]string{entry.Relationship, entry.DependencyType,
			strings.Join(entry.Groups, ",")}; got != want {
			t.Errorf("%s = %v, want %v", key, got, want)
		}
	}

	// A workspace root with no [project] table declares through the manifest.
	virtual := uvLock("[manifest]\nmembers = [\"lib\"]\nrequirements = [{ name = \"requests\" }]\n\n"+
		"[manifest.dependency-groups]\nlint = [{ name = \"ruff\" }]\n\n",
		"[[package]]\nname = \"lib\"\nversion = \"1.0\"\nsource = { editable = \"lib\" }\n\n",
		uvRegistry("requests", "2.32.3"), uvRegistry("ruff", "0.8.0"))
	entries = byName(parseUV([]byte(virtual)))
	if got := entries["requests@2.32.3"]; got.Relationship != relationshipDirectRoot || got.DependencyType != dependencyTypeProd {
		t.Errorf("manifest requirement = %+v", got)
	}
	if got := entries["ruff@0.8.0"]; got.Relationship != relationshipDirectRoot || got.DependencyType != dependencyTypeDev ||
		strings.Join(got.Groups, ",") != "lint" {
		t.Errorf("manifest group = %+v", got)
	}
}

// TestUVLocations: each source kind reports its kind and host, uv's own git query is not a
// dropped value and any other query is, and userinfo is withheld with the host kept.
func TestUVLocations(t *testing.T) {
	commit := strings.Repeat("a", 40)
	source := func(name, value string) string {
		return "[[package]]\nname = \"" + name + "\"\nversion = \"1.0\"\nsource = " + value + "\n\n"
	}
	result := parseUV([]byte(uvLock(
		source("viagit", `{ git = "https://github.com/o/r.git?rev=main&subdirectory=pkg#`+commit+`" }`),
		source("viaarchive", `{ git = "https://github.com/o/r.git?rev=main&path=dist%2Fa-1.0.whl#`+commit+`" }`),
		source("localgit", `{ git = "file:///tmp/repo?subdirectory=sub&branch=main#`+commit+`" }`),
		source("gitsecret", `{ git = "https://alice:secret@github.com/o/r.git#`+commit+`" }`),
		source("badquery", `{ git = "https://github.com/o/r.git?token=abc#`+commit+`" }`),
		source("viassh", `{ git = "ssh://git@github.com/o/r.git#`+commit+`" }`),
		source("revcommit", `{ git = "https://github.com/o/r.git?rev=`+strings.ToUpper(commit)+`#`+commit+`" }`),
		source("revreplaced", `{ git = "https://github.com/o/r.git?rev=`+strings.Repeat("b", 40)+`&branch=main#`+commit+`" }`),
		source("viaurl", `{ url = "https://files.example.com/viaurl-1.0.tar.gz" }`),
		source("viapath", `{ path = "../wheels/viapath-1.0-py3-none-any.whl" }`),
		source("localindex", `{ registry = "../index" }`),
		source("private", `{ registry = "https://user:pass@pypi.corp.example.com/simple" }`),
		source("upper", `{ registry = "https://PyPI.org/simple" }`))))
	entries := byName(result)
	for key, want := range map[string][2]string{
		"viagit@1.0": {kindGit, "github.com"}, "badquery@1.0": {kindGit, "github.com"},
		"viaarchive@1.0": {kindGit, "github.com"}, "localgit@1.0": {kindGit, ""},
		"revcommit@1.0": {kindGit, "github.com"}, "revreplaced@1.0": {kindGit, "github.com"},
		"gitsecret@1.0": {kindGit, "github.com"},
		"viassh@1.0":    {kindGit, "github.com"}, "viaurl@1.0": {kindRemote, "files.example.com"},
		"viapath@1.0": {kindLocal, ""}, "localindex@1.0": {kindLocal, ""},
		"private@1.0": {kindRemote, "pypi.corp.example.com"}, "upper@1.0": {kindRemote, ""},
	} {
		if got := [2]string{entries[key].Kind, entries[key].Host}; got != want {
			t.Errorf("%s = %v, want %v", key, got, want)
		}
	}
	// The unknown query, the two userinfos and the uppercase host. The git, url and path packages
	// have no artifact kinds to count.
	if result.DroppedValues != 4 {
		t.Errorf("dropped values = %d, want 4", result.DroppedValues)
	}
}

// TestUVURLSourceNotGit: uv reads a `url` source as an archive at the URL, so a URL that would be
// a git location elsewhere has no kind and no host, rather than `git` (CodeRabbit).
func TestUVURLSourceNotGit(t *testing.T) {
	for _, location := range []string{"ssh://git@example.com/demo-1.0.tar.gz",
		"git+https://example.com/demo-1.0.tar.gz", "git@example.com:demo-1.0.tar.gz"} {
		result := parseUV([]byte(uvLock("[[package]]\nname = \"demo\"\nversion = \"1.0\"\n" +
			"source = { url = \"" + location + "\" }\nsdist = { hash = \"" + sdistHash + "\" }\n\n")))
		entry, listed := byName(result)["demo@1.0"]
		if result.Malformed || !listed || entry.Kind != "" || entry.Host != "" {
			t.Errorf("%s: %+v, want demo@1.0 with no kind or host", location, result)
		}
	}
	result := parseUV([]byte(uvLock("[[package]]\nname = \"demo\"\nversion = \"1.0\"\n" +
		"source = { url = \"https://files.example.com/demo-1.0.tar.gz\" }\nsdist = { hash = \"" + sdistHash + "\" }\n\n")))
	if entry := byName(result)["demo@1.0"]; entry.Kind != kindRemote || entry.Host != "files.example.com" {
		t.Errorf("https url source: %+v, want remote from files.example.com", result)
	}
}

// TestTOMLLimits: nesting and the value count are measured outside strings and comments, and a
// multi-line string that ends with extra quotes does not hide the brackets after it.
func TestTOMLLimits(t *testing.T) {
	deep := strings.Repeat("[", maxTOMLDepth+1)
	for name, testCase := range map[string]struct {
		document         string
		tooDeep, tooMany bool
	}{
		"nested arrays":            {"a = " + deep + strings.Repeat("]", maxTOMLDepth+1), true, false},
		"nested inline tables":     {"a = " + strings.Repeat("{b=", maxTOMLDepth+1), true, false},
		"brackets in a string":     {`a = "` + deep + `"`, false, false},
		"brackets in a literal":    {`a = '` + deep + `'`, false, false},
		"brackets in a comment":    {"# " + deep + "\na = 1", false, false},
		"an escaped quote":         {`a = "\"` + deep + `"`, false, false},
		"a multi-line string":      {"a = \"\"\"\n" + deep + "\n\"\"\"", false, false},
		"extra closing quotes":     {`a = ["""x""""` + deep, true, false},
		"extra literal quotes":     {`a = ['''x''''` + deep, true, false},
		"an unclosed basic string": {"a = \"" + deep + "\nb = " + deep, true, false},
		"many values":              {"a = [" + strings.Repeat("1,", maxTOMLValues) + "1]", false, true},
		"a long dotted key":        {"a" + strings.Repeat(".a", maxTOMLKeyDots+1) + " = 1", true, false},
		"a long table header":      {"[a" + strings.Repeat(".a", maxTOMLKeyDots+1) + "]", true, false},
		"dots in a quoted key":     {`"a` + strings.Repeat(".a", maxTOMLKeyDots+1) + `" = 1`, false, false},
		"many key parts":           {strings.Repeat("a.b = 1\n", maxTOMLValues/2+1), false, true},
		"many floats":              {"a = [" + strings.Repeat("1.5, ", maxTOMLKeyDots+1) + "1.5]", false, false},
	} {
		limit := tomlLimits([]byte(testCase.document))
		tooDeep := limit == maxTOMLDepth || limit == maxTOMLKeyDots
		tooMany := limit == maxTOMLValues
		if tooDeep != testCase.tooDeep || tooMany != testCase.tooMany {
			t.Errorf("%s: deep %v many %v, want %v %v", name, tooDeep, tooMany, testCase.tooDeep,
				testCase.tooMany)
		}
	}
	// A file nested far past the decoder's recursion is refused before it is decoded, as past a
	// limit of this scan, not malformed, and so is a valid key with more dots than the limit.
	for _, document := range []string{"a = " + strings.Repeat("[", 1<<20),
		"a" + strings.Repeat(".a", maxTOMLKeyDots+1) + " = 1\n"} {
		result := parseUV([]byte("version = 1\nrequires-python = \">=3.9\"\n" + document))
		if result.Malformed || !result.TooManyValues || result.ValueLimit == 0 {
			t.Errorf("%.20q: %+v, want past a limit", document, result)
		}
	}
}

// maxTestTime bounds the wall-clock checks of the tests that read crafted input. Each read takes
// well under a second, and one that grows with the square of an input this large takes far longer
// than the bound, so a loaded machine does not fail the check, and the test timeout catches a hang.
const maxTestTime = time.Minute

// checkElapsed fails the test when what took longer than maxTestTime since start. The race
// detector slows reads by a factor of several, so the check is skipped under it.
func checkElapsed(t *testing.T, what string, start time.Time) {
	t.Helper()
	if elapsed := time.Since(start); !raceEnabled && elapsed > maxTestTime {
		t.Errorf("%s: took %v, want at most %v", what, elapsed, maxTestTime)
	}
}

// TestPipenvNestingLimit: Python's json reads a Pipfile.lock nested past maxJSONDepth, so one
// nested 129 deep is past this scan's limit, not malformed, and one nested 127 deep beside the
// packages is read.
func TestPipenvNestingLimit(t *testing.T) {
	demo := `, "default": {"demo": {"version": "==1.0", "index": "pypi"}}`
	for depth, wantLimit := range map[int]bool{maxJSONDepth - 1: false, maxJSONDepth + 1: true} {
		// The top-level object and `_meta` are two levels, so the value under "x" nests depth-2
		// more.
		nested := strings.Repeat("[", depth-2) + strings.Repeat("]", depth-2)
		result := parsePipenv([]byte(`{"_meta": {"hash": {}, "requires": {}, "pipfile-spec": 6, "sources": [{"name": "pypi", ` +
			`"url": "https://pypi.org/simple"}], "x": ` + nested + `}` + demo + `}`))
		pastLimit := result.TooManyValues && result.ValueLimit == maxJSONDepth &&
			len(result.Entries) == 0
		if result.Malformed || pastLimit != wantLimit ||
			(!wantLimit && (result.TooManyValues || len(result.Entries) != 1)) {
			t.Errorf("%d deep: %+v, want past the limit %v", depth, result, wantLimit)
		}
	}
}

// allocatedBy reports the bytes a parse allocates.
func allocatedBy(parse func([]byte) parseResult, data []byte) (parseResult, uint64) {
	runtime.GC()
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	result := parse(data)
	runtime.ReadMemStats(&after)
	return result, after.TotalAlloc - before.TotalAlloc
}

// maxDecodeAllocation bounds the bytes one parse of a TOML lock file may allocate: what the
// decode estimate allows, as the estimate is an upper bound.
const maxDecodeAllocation = maxTOMLDecodeBytes

// TestTOMLDecodeIsBounded: a lock file just under the value cap and the decode estimate, made of
// the values and paths that cost the decoder most, allocates at most its estimate and the cap,
// and the entry cap bounds what is listed from it.
func TestTOMLDecodeIsBounded(t *testing.T) {
	number := strconv.Itoa
	packagesAtTheCap := func() string {
		var built strings.Builder
		built.WriteString("version = 1\nrequires-python = \">=3.9\"\n")
		for index := range maxTOMLValues/7 - 1 {
			built.WriteString("[[package]]\nname = \"p" + number(index) +
				"\"\nversion = \"1.0\"\nsource = { registry = \"r\" }\n")
		}
		return built.String()
	}
	// fit returns the largest count of repeated parts, each adding perValues to the value count,
	// that both the value cap and the decode estimate allow.
	fit := func(document func(int) string, perValues int) string {
		low, high := 1, maxTOMLValues/perValues-4
		for low < high {
			middle := (low + high + 1) / 2
			if tomlDecodeBytes([]byte(document(middle))) <= maxTOMLDecodeBytes {
				low = middle
			} else {
				high = middle - 1
			}
		}
		return document(low)
	}
	header := "version = 1\nrequires-python = \">=3.9\"\n"
	path := strings.Repeat(".a", maxTOMLKeyDots)
	// Keys or headers with the most dots the scan accepts, each dot a table the decoder builds,
	// with or without a long table name above the keys.
	dotted := func(line func(int) string, above string) func() string {
		return func() string {
			return fit(func(count int) string {
				var built strings.Builder
				built.WriteString(header + above)
				for index := range count {
					built.WriteString(line(index))
				}
				return built.String()
			}, maxTOMLKeyDots+1)
		}
	}
	dottedKey := func(index int) string { return "k" + number(index) + path + " = 1\n" }
	dottedHeader := func(index int) string { return "[k" + number(index) + path + "]\n" }
	// Repeated lines or elements under one table header, as many as the estimate allows.
	repeated := func(above string, item func(int) string, after string) func() string {
		return func() string {
			return fit(func(count int) string {
				var built strings.Builder
				built.WriteString(header + above)
				for index := range count {
					built.WriteString(item(index))
				}
				return built.String() + after
			}, 2)
		}
	}
	key := func(index int) string { return "k" + number(index) + " = 1\n" }
	emptyTable := func(int) string { return "{}, " }
	emptyArray := func(int) string { return "[], " }
	long := func(length int) string { return "[" + strings.Repeat("a", length) + "]\n" }
	dottedTables := ""
	for index := range 25 {
		dottedTables += "a" + number(index) + path + " = {"
	}
	// Keys in inline tables nested 25 deep under a header, each table's key with 8 dots, as many
	// as the estimate allows.
	nested := func() string {
		inner := "a" + path
		return fit(func(count int) string {
			var built strings.Builder
			built.WriteString(header + "[" + inner + "]\n")
			built.WriteString(strings.Repeat(inner+" = { ", 25))
			for index := range count {
				if index > 0 {
					built.WriteString(", ")
				}
				built.WriteString("k" + number(index) + " = 1")
			}
			return built.String() + strings.Repeat(" }", 25) + "\n"
		}, 2)
	}
	escapedTables := strings.Repeat(`"`+strings.Repeat(`\e`, 300)+`" = { `, 20)
	element := func(value string) func(int) string { return func(int) string { return value + ", " } }
	for name, build := range map[string]func() string{
		"distinct keys":                    repeated("", key, ""),
		"times in an array":                repeated("x = [", element("00:00"), "]\n"),
		"dates with offsets in an array":   repeated("x = [", element("2006-01-02t15:04+00:01"), "]\n"),
		"floats in an array":               repeated("x = [", element("-1.5e-300"), "]\n"),
		"keys under a name of \\e escapes": repeated("[\""+strings.Repeat(`\e`, 1<<13)+"\"]\n", key, ""),
		"empty tables under \\e-escaped keys": repeated("k = { "+escapedTables+"x = [", emptyTable,
			"]"+strings.Repeat("}", 20)+" }\n"),
		"a comment past 32 KiB": func() string { return header + "#" + strings.Repeat("a", 32768) },
		"a date with a long fraction": func() string {
			return header + "x = 2024-01-15 07:32:00." + strings.Repeat("9", 2_000_000) + "\n"
		},
		"dotted keys in nested dotted tables": func() string {
			return fit(func(count int) string {
				var built strings.Builder
				built.WriteString(header + "[a" + path + "]\n" + strings.Repeat("a"+path+"={", 30))
				for index := range count {
					if index > 0 {
						built.WriteString(",")
					}
					built.WriteString("a.a.a.a.a.a.a.a.k" + number(index) + "=1")
				}
				return built.String() + strings.Repeat("}", 30) + "\n"
			}, maxTOMLKeyDots+1)
		},
		"a multi-line string": func() string {
			return header + "x = \"\"\"" + strings.Repeat("a", 7<<20) + "\"\"\"\n"
		},
		"nested inline tables":           nested,
		"a long table name":              repeated(long(1<<18), key, ""),
		"keys under a header":            repeated(long(200), key, ""),
		"empty tables under a long name": repeated(long(1<<16)+"x = [", emptyTable, "]\n"),
		"empty arrays under a long key":  repeated(strings.Repeat("k", 1<<16)+" = [", emptyArray, "]\n"),
		"keys under a quoted name":       repeated("['"+strings.Repeat("\t", 1<<14)+"']\n", key, ""),
		"keys under an escaped name": repeated("[\""+strings.Repeat(`\"`, 1<<13)+"\"]\n", key,
			""),
		"empty tables under dotted keys": repeated("k = { "+dottedTables+"x = [", emptyTable,
			"]"+strings.Repeat("}", 25)+" }\n"),
		"dotted keys":    dotted(dottedKey, ""),
		"dotted headers": dotted(dottedHeader, ""),
		"dotted keys under a long table name": dotted(dottedKey,
			"["+strings.Repeat("h", 1700)+"]\n"),
		"inline tables": func() string {
			return "version = 1\nrequires-python = \">=3.9\"\na = [" + strings.Repeat("{},", maxTOMLValues/2-3) + "{}]\n"
		},
		"package records": packagesAtTheCap,
	} {
		data := []byte(build())
		start := time.Now()
		result, allocated := allocatedBy(parseUV, data)
		t.Logf("%s: %d bytes, %.1f MiB allocated, %v", name, len(data), float64(allocated)/(1<<20),
			time.Since(start))
		if result.TooManyValues || result.Malformed || result.Unsupported || result.NumberUnreadable {
			t.Errorf("%s: %+v, want it decoded just under the cap", name, result)
		}
		if !raceEnabled && allocated > maxDecodeAllocation {
			t.Errorf("%s: allocated %d bytes, want at most %d", name, allocated, maxDecodeAllocation)
		}
		// Listing package records allocates past decoding, which the estimate does not cover, and
		// the checks after decoding, the first use of a regular expression's matcher included,
		// allocate a small constant amount.
		if estimate := tomlDecodeBytes(data); !raceEnabled && name != "package records" &&
			allocated > uint64(estimate)+64<<10 {
			t.Errorf("%s: allocated %d bytes, estimated %d", name, allocated, estimate)
		}
		if name == "package records" && (len(result.Entries) != maxEntriesPerFile || !result.Truncated) {
			t.Errorf("package records: %d entries, truncated %v, want the entry cap", len(result.Entries),
				result.Truncated)
		}
	}
}

// TestTOMLDecodeBytesBoundsMalformed: a malformed lock file under the decode estimate allocates at
// most what the estimate allows before the decoder refuses it: long numbers, words and dates the
// TestTOMLKeyWhiteSpaceNotCharged: white space around a dotted key or header is not part of the
// key the decoder builds, so it costs only its bytes in the file.
func TestTOMLKeyWhiteSpaceNotCharged(t *testing.T) {
	padding := strings.Repeat(" ", 10000)
	for _, lines := range [][2]string{
		{"a.b.c.d.e.f.g.h = 1\n", padding + "a . b.c.d.e.f.g.h" + padding + "= 1\n"},
		{"[a.b.c.d]\nx = 1\n", "[" + padding + "a.b.c.d" + padding + "]\nx = 1\n"},
		{"t = { a.b.c = 1 }\n", "t = {" + padding + "a.b.c" + padding + "= 1 }\n"},
	} {
		plain, padded := tomlDecodeBytes([]byte(lines[0])), tomlDecodeBytes([]byte(lines[1]))
		if want := plain + tomlFileByteCost*(len(lines[1])-len(lines[0])); padded != want {
			t.Errorf("%q: %d, want %d", lines[1][:20], padded, want)
		}
	}
}

// lexer collects and parses, and the lines an error's position splits the file into.
func TestTOMLDecodeBytesBoundsMalformed(t *testing.T) {
	if raceEnabled {
		t.Skip("the race detector allocates for itself")
	}
	repeat := strings.Repeat
	for name, body := range map[string]string{
		"exponents":                     "x = 1" + repeat("e1", 1_000_000),
		"decimal points":                "x = -" + repeat("1.", 1_000_000),
		"a word":                        "x = " + repeat("a", 2_000_000),
		"a word after true":             "x = true" + repeat("a", 2_000_000),
		"a word of runes":               "x = " + repeat("é", 1_000_000),
		"a word in an array":            "x = [1, " + repeat("a", 2_000_000),
		"a word in a table":             "x = { y = " + repeat("a", 2_000_000),
		"dates":                         "x = " + repeat("2026-01-01T07:32:00Z", 100_000),
		"digits":                        "x = " + repeat("1", 2_000_000),
		"hexadecimal digits":            "x = 0x" + repeat("f", 2_000_000),
		"lines after an error":          "x = nope" + repeat("\n", 2_000_000),
		"lines before an error":         repeat("\n", 2_000_000) + "?",
		"an unclosed multi-line string": "x = \"\"\"" + repeat("a\n", 1_000_000),
		"a date and letters":            "x = 2026-01-02 " + repeat("t", 2_000_000),
		"digits after a dash":           "x = 1- " + repeat("1", 2_000_000),
		"letters after a dash":          "x = 1-" + repeat("t", 2_000_000),
		"spaces in a date":              "x = 2024-01-15" + repeat(" ", 2_000_000) + "07:32:00",
		"an exponent run and a colon":   "x = 1" + repeat("e1", 1_000_000) + ":",
	} {
		data := []byte("version = 1\nrequires-python = \">=3.9\"\n" + body + "\n")
		estimate := tomlDecodeBytes(data)
		result, allocated := allocatedBy(parseUV, data)
		// A run of dots past the key-dot limit is past a pre-scan limit, and a run of digits is a
		// number past the decoder's range.
		refused := result.Malformed || result.TooManyValues || result.NumberUnreadable
		if !refused || estimate > maxTOMLDecodeBytes || allocated > uint64(estimate) {
			t.Errorf("%s: malformed %v, %d bytes allocated, estimated %d", name, result.Malformed,
				allocated, estimate)
		}
	}
}

// tomlDocument writes random TOML documents that mix what costs the decoder most: table headers
// and arrays of tables, keys with up to 8 dots, bare and quoted parts from 1 byte to a long length,
// quoted parts of `\e` and tab escapes, nested inline tables, wide arrays of values, of one value,
// of empty inline tables, of empty arrays and of inline tables, and integers, floats, booleans,
// dates and times, and strings with escapes or on many lines.
type tomlDocument struct {
	random             *rand.Rand
	built              strings.Builder
	parts, long, width int
	limit              int
	// depth is how deep values nest, 6 or, for nested dotted inline tables, 30.
	depth int
	// flat writes keys of one part of at most 3 bytes and arrays of one value, so values cost
	// more than paths.
	flat bool
}

// part is a key part, unique in the document so no key is defined twice.
func (document *tomlDocument) part() string {
	document.parts++
	lengths := []int{1, 3, 8, 30, 200, document.long}
	if document.flat {
		lengths = lengths[:2]
	}
	length, unique := lengths[document.random.Intn(len(lengths))], strconv.Itoa(document.parts)
	switch document.random.Intn(4) {
	case 0:
		return `"` + strings.Repeat(`\e`, length) + unique + `"`
	case 1:
		return `"` + strings.Repeat(`\t`, length) + unique + `"`
	}
	return strings.Repeat("a", length) + unique
}

// tomlScalars are values of each kind the decoder reads differently.
var tomlScalars = []string{"1", "-9223372036854775808", "0x1f", "1_000", "1.5", "-1.5e-300",
	"1_000.000_1", "inf", "nan", "true", "false", "00:00", "07:32:00.123456789", "2006-01-02",
	"2006-01-02t15:04+00:01", "2006-01-02T15:04:05.999999999-07:00", "2006-01-02 15:04:05",
	"1979-05-27T07:32:00Z", "1979-05-27 07:32:00.999999", `"s\t"`, `"\e\e"`, "'s'", "\"\"\"\nline\nline\n\"\"\"", "'''\nline\n'''"}

func (document *tomlDocument) key() string {
	parts := make([]string, 1+document.random.Intn(maxTOMLKeyDots+1))
	if document.flat {
		parts = parts[:1]
	}
	for index := range parts {
		parts[index] = document.part()
	}
	return strings.Join(parts, ".")
}

func (document *tomlDocument) full() bool { return document.built.Len() > document.limit }

func (document *tomlDocument) value(depth int) {
	choice := document.random.Intn(7)
	if depth > document.depth || document.full() {
		choice = 0
	} else if document.flat {
		choice = document.random.Intn(5)
	}
	switch choice {
	case 0, 1:
		document.built.WriteString(tomlScalars[document.random.Intn(len(tomlScalars))])
	case 2, 3, 4:
		document.built.WriteString("[")
		element, scalar := document.random.Intn(5), tomlScalars[document.random.Intn(len(tomlScalars))]
		if document.flat {
			element = 3
		}
		for index := range document.random.Intn(document.width) {
			if document.full() {
				break
			}
			if index > 0 {
				document.built.WriteString(",")
			}
			switch element {
			case 0:
				document.built.WriteString("{}")
			case 1:
				document.built.WriteString("[]")
			case 2:
				document.inline(depth + 1)
			case 3:
				document.built.WriteString(scalar)
			default:
				document.value(depth + 1)
			}
		}
		document.built.WriteString("]")
	default:
		document.inline(depth + 1)
	}
}

func (document *tomlDocument) inline(depth int) {
	document.built.WriteString("{")
	for index := range document.random.Intn(4) {
		if document.full() {
			break
		}
		if index > 0 {
			document.built.WriteString(", ")
		}
		document.built.WriteString(document.key() + " = ")
		document.value(depth + 1)
	}
	document.built.WriteString("}")
}

func (document *tomlDocument) write(sections, keys int) []byte {
	for range sections {
		switch document.random.Intn(3) {
		case 0:
			document.built.WriteString("[" + document.key() + "]\n")
		case 1:
			document.built.WriteString("[[t" + strconv.Itoa(document.random.Intn(3)) + "]]\n")
		}
		for range 1 + document.random.Intn(keys) {
			if document.full() {
				break
			}
			document.built.WriteString(document.key() + " = ")
			document.value(0)
			document.built.WriteString("\n")
		}
	}
	return []byte(document.built.String())
}

// TestTOMLDecodeBytesBoundsTheDecoder: for random documents the decoder reads, what decoding
// allocates is at most what tomlDecodeBytes estimates.
func TestTOMLDecodeBytesBoundsTheDecoder(t *testing.T) {
	if raceEnabled {
		t.Skip("the race detector allocates for itself")
	}
	worst, decoded := 0.0, 0
	for seed := range 400 {
		random := rand.New(rand.NewSource(int64(seed)))
		document := &tomlDocument{random: random, long: []int{50, 2000, 1 << 16}[seed%3],
			width: []int{4, 64, 2048}[seed/3%3], limit: 128 << 10, flat: seed%4 == 3, depth: []int{6, 30}[seed/2%2]}
		data := document.write(1+random.Intn(20), 1+random.Intn(30))
		estimate := tomlDecodeBytes(data)
		if estimate > maxTOMLDecodeBytes {
			continue
		}
		result, allocated := allocatedBy(func(data []byte) parseResult {
			_, result, _ := decodeTOML(data)
			return result
		}, data)
		if result.Malformed || result.NumberUnreadable {
			t.Fatalf("seed %d: the document is not TOML the decoder reads: %+v", seed, result)
		}
		if result.TooManyValues {
			continue
		}
		decoded++
		worst = max(worst, float64(allocated)/float64(estimate))
		if allocated > uint64(estimate) {
			t.Errorf("seed %d: %d bytes allocated, estimated %d", seed, allocated, estimate)
		}
	}
	t.Logf("%d documents decoded, at most %.2f of the estimate allocated", decoded, worst)
	// 300 of the 400 decode, so a pre-scan that refuses most of them fails here.
	if decoded < 200 {
		t.Errorf("%d documents decoded, want at least 200", decoded)
	}
}

// TestUVDeclarationBudget: past maxRecordsPerFile declared names the rest are not kept and the
// file is truncated at the record cap, with its packages still listed.
func TestUVDeclarationBudget(t *testing.T) {
	var built strings.Builder
	// The manifest's requirements are charged to the budget, and are specifiers the resolution
	// check does not read, so the file is one uv reads.
	built.WriteString("version = 1\nrequires-python = \">=3.9\"\n[manifest]\nrequirements = [\n")
	for index := range maxRecordsPerFile + 1 {
		built.WriteString("{ name = \"d" + strconv.Itoa(index) + "\" },\n")
	}
	built.WriteString("]\n\n" + uvRegistry("idna", "3.10"))
	result := parseUV([]byte(built.String()))
	if !result.Truncated || !result.RecordCapReached || len(result.Entries) != 1 {
		t.Errorf("result: truncated %v at the record cap %v with %d entries, want idna and the cap",
			result.Truncated, result.RecordCapReached, len(result.Entries))
	}
	// A declaration past the budget may name idna, so its relationship is not reported.
	if len(result.Entries) == 1 && (result.Entries[0].Relationship != "" ||
		result.Entries[0].DependencyType != "") {
		t.Errorf("idna: %+v, want no relationship or dependency type", result.Entries[0])
	}
}

// TestUVDeclarationBudgetChecksKeptEdges: with every package record read, the edges kept before
// the declared-name budget runs out are still checked, so one naming no package is refused.
func TestUVDeclarationBudgetChecksKeptEdges(t *testing.T) {
	var built strings.Builder
	built.WriteString("version = 1\nrequires-python = \">=3.9\"\n[[package]]\nname = \"app\"\nsource = { virtual = \".\" }\ndependencies = [\n")
	for index := range maxRecordsPerFile + 1 {
		built.WriteString("{ name = \"d" + strconv.Itoa(index) + "\" },\n")
	}
	built.WriteString("]\n\n" + uvRegistry("idna", "3.10"))
	if result := parseUV([]byte(built.String())); !result.Malformed {
		t.Errorf("result: %+v, want malformed", result.Malformed)
	}
}

// TestUVManifestRequirementSources: uv reads a manifest requirement's url and path only with an
// extension `DistExtension::from_path` reads, and a url rust-url may refuse, or a git or url host
// whose IDNA checks decide, is unchecked, while a url with no scheme fails the url form and the
// registry form reads the requirement.
func TestUVManifestRequirementSources(t *testing.T) {
	for source, want := range map[string]string{
		`url = "https://example.com/README.txt"`:        "malformed",
		`url = "https://example.com/demo-1.0.tar.gz"`:   "read",
		`url = "https://example.com/demo-1.0.whl?x=1"`:  "read",
		`url = "https://example.com/demo-1.0.whl/"`:     "read",
		`url = "https://example.com/a/../demo-1.0.whl"`: "unchecked",
		`url = "not a url"`:                             "read",
		`url = "ftp://example.com/demo-1.0.whl"`:        "unchecked",
		`url = "https://xn--/demo-1.0.whl"`:             "unchecked",
		`path = "dist/README.txt"`:                      "malformed",
		`path = "dist/demo-1.0-py3-none-any.whl"`:       "read",
		`git = "https://github.com/o/r"`:                "read",
		`git = "https://xn--/o/r"`:                      "unchecked",
		`git = "https://%FF/o/r"`:                       "unchecked",
		`git = "https://\u200b/o/r"`:                    "unchecked",
	} {
		manifest := "[manifest]\nrequirements = [{ name = \"demo\", " + source + " }]\n\n"
		result := parseUV([]byte(uvLock(manifest, uvRegistry("demo", "1.0"))))
		got := "read"
		switch {
		case result.Malformed:
			got = "malformed"
		case result.Unchecked > 0:
			got = "unchecked"
		}
		if got != want {
			t.Errorf("%s: %s, want %s", source, got, want)
		}
	}
}

// TestUVDegenerateDirectURLs: a requirement url with a host and no path, or with `/` only in its
// query or fragment, is a URL this table does not decide, read without a panic from a manifest
// requirement, constraint and override and a package's `requires-dist`, and so unchecked, while a
// URL whose path is `/` has no extension `DistExtension::from_path` reads, which uv refuses.
func TestUVDegenerateDirectURLs(t *testing.T) {
	for _, url := range []string{"https://example.com", "https://example.com?x=1",
		"https://example.com#x", "https://example.com?x=/demo-1.0.whl",
		"https://example.com#/demo-1.0.whl", "https://u@example.com?/demo-1.0.whl", "https://",
		"https:///demo-1.0.whl", "https://example.com/"} {
		requirement := `{ name = "demo", url = "` + url + `" }`
		for name, section := range map[string][2]string{
			"requirement": {"[manifest]\nrequirements = [" + requirement + "]\n\n", ""},
			"constraint":  {"[manifest]\nconstraints = [" + requirement + "]\n\n", ""},
			"override":    {"[manifest]\noverrides = [" + requirement + "]\n\n", ""},
			"requires-dist": {"", "[[package]]\nname = \"app\"\nversion = \"0.1.0\"\n" +
				"source = { virtual = \".\" }\n[package.metadata]\nrequires-dist = [" + requirement +
				"]\n\n"},
		} {
			var result parseResult
			func() {
				defer func() {
					if recovered := recover(); recovered != nil {
						t.Errorf("%s %s: panic %v", name, url, recovered)
					}
				}()
				result = parseUV([]byte(uvLock(section[0], section[1], uvRegistry("demo", "1.0"))))
			}()
			want := "unchecked"
			if url == "https://example.com/" {
				want = "malformed"
			}
			if got := uvVerdict(result); got != want {
				t.Errorf("%s %s: %s, want %s", name, url, got, want)
			}
		}
	}
}

// TestUVCompetingImplicitRoots: with two packages at `virtual = "."`, uv's `Lock::root` takes the
// first in its sorted order and the project the file is for decides which an install uses, so
// neither one's dependencies are reported as direct_root, and each withheld relationship is
// counted. One root keeps its direct dependencies (CodeRabbit).
func TestUVCompetingImplicitRoots(t *testing.T) {
	root := func(name, dependency string) string {
		return "[[package]]\nname = \"" + name + "\"\nversion = \"0.1.0\"\nsource = { virtual = \".\" }\n" +
			"dependencies = [{ name = \"" + dependency + "\" }]\n\n"
	}
	both := parseUV([]byte(uvLock(root("app", "alpha"), root("tools", "bravo"),
		uvRegistry("alpha", "1.0"), uvRegistry("bravo", "1.0"))))
	for _, key := range []string{"alpha@1.0", "bravo@1.0"} {
		if entry, listed := byName(both)[key]; !listed || entry.Relationship != "" {
			t.Errorf("two roots, %s: relationship %q (listed %v), want listed with none: %+v", key,
				entry.Relationship, listed, both)
		}
	}
	if both.Malformed || both.DroppedValues != 2 {
		t.Errorf("two roots: %d dropped values (malformed %v), want 2", both.DroppedValues, both.Malformed)
	}
	one := parseUV([]byte(uvLock(root("app", "alpha"), uvRegistry("alpha", "1.0"))))
	if entry, listed := byName(one)["alpha@1.0"]; !listed || entry.Relationship != relationshipDirectRoot ||
		one.DroppedValues != 0 {
		t.Errorf("one root: relationship %q (listed %v), %d dropped, want direct_root and none",
			entry.Relationship, listed, one.DroppedValues)
	}
}

// TestUVCompetingRootsCounted: with more than one package that may be the root, uv installs the
// ones that are not the root as pinned packages, and the table does not read the project to tell
// which one is, so each competing root that is not a workspace member, and has a version, is left
// out and counted in entries_dropped instead of being skipped as the project's own code
// (Gemini). A member at `directory = "."` is the project's own code either way.
func TestUVCompetingRootsCounted(t *testing.T) {
	other := "[[package]]\nname = \"other\"\nversion = \"1.0.0\"\nsource = { editable = \".\" }\n\n"
	virtual := parseUV([]byte(uvLock("[[package]]\nname = \"app\"\nversion = \"0.1.0\"\n"+
		"source = { virtual = \".\" }\ndependencies = [{ name = \"other\" }]\n\n", other,
		uvRegistry("dep", "1.0.0"))))
	if _, listed := byName(virtual)["other@1.0.0"]; listed || virtual.Malformed || virtual.Dropped != 2 {
		t.Errorf("virtual and editable roots: %d dropped (other listed %v, malformed %v), want 2: %+v",
			virtual.Dropped, listed, virtual.Malformed, virtual)
	}
	member := parseUV([]byte(uvLock("[manifest]\nmembers = [\"app\"]\n\n",
		"[[package]]\nname = \"app\"\nversion = \"0.1.0\"\nsource = { directory = \".\" }\n\n", other)))
	if member.Malformed || member.Dropped != 1 || len(member.Entries) != 0 {
		t.Errorf("member and editable roots: %d dropped, %d listed (malformed %v), want 1 and 0",
			member.Dropped, len(member.Entries), member.Malformed)
	}
}

// TestUVGitDependencyNeedsGitCandidate: a dependency on a git URL this table does not serialize is
// unsure only when a git package of its name and version exists, as no spelling of a git URL
// names a registry package.
func TestUVGitDependencyNeedsGitCandidate(t *testing.T) {
	root := "[[package]]\nname = \"app\"\nversion = \"0.1.0\"\nsource = { editable = \".\" }\n" +
		"dependencies = [{ name = \"demo\", version = \"1.0\", source = { git = \"https://b\u00fccher.example/Repo#" +
		uvCommit40 + "\" } }]\n\n"
	if result := parseUV([]byte(uvLock(root, uvRegistry("demo", "1.0")))); !result.Malformed {
		t.Errorf("registry only: %+v, want malformed", result)
	}
	if result := parseUV([]byte(uvLock(root, uvGitPackage("demo", "https://example.com/repo")))); result.Malformed || result.Unchecked == 0 {
		t.Errorf("git package of the name: %+v, want unchecked", result)
	}
}

// TestUVEdgeMarkersComparedByMeaning: uv compares two edges' markers by meaning, after
// `requires-python`, so two edges to one package with one set of extras and different marker
// text may be one edge, and are unchecked.
func TestUVEdgeMarkersComparedByMeaning(t *testing.T) {
	for dependencies, want := range map[string]string{
		`{ name = "idna", marker = "os_name == 'nt'" }, { name = "idna", marker = 'os_name == "nt"' }`: "unchecked",
		`{ name = "idna", marker = "os_name == 'nt'" }, { name = "idna", marker = "os_name == 'nt'" }`: "malformed",
		`{ name = "idna", marker = "os_name == 'nt'" }, { name = "idna", extra = ["a"] }`:              "read",
	} {
		root := "[[package]]\nname = \"app\"\nversion = \"0.1.0\"\nsource = { editable = \".\" }\n" +
			"dependencies = [" + dependencies + "]\n\n"
		result := parseUV([]byte(uvLock(root, uvRegistry("idna", "3.10"))))
		got := "read"
		switch {
		case result.Malformed:
			got = "malformed"
		case result.Unchecked > 0:
			got = "unchecked"
		}
		if got != want {
			t.Errorf("%s: %s, want %s", dependencies, got, want)
		}
	}
}

// poetryPackage is a [[package]] table of a poetry.lock with the given extra lines.
func poetryPackage(name, version string, extra ...string) string {
	return "[[package]]\nname = \"" + name + "\"\nversion = \"" + version + "\"\ndescription = \"\"\n" +
		"optional = false\npython-versions = \">=3.9\"\n" + strings.Join(extra, "\n") + "\n\n"
}

// poetryFiles is a package's files list with one hash.
const poetryFiles = `files = [{file = "demo-1.0.tar.gz", hash = "` + sdistHash + `"}]`

// poetryFilesOf is a files list with one source archive named for the given package and version,
// whose artifact kinds this table reads as sdist.
func poetryFilesOf(name, version string) string {
	return `files = [{file = "` + name + "-" + version + `.tar.gz", hash = "` + sdistHash + `"}]`
}

// poetryLock is a poetry.lock of the given lock-version and packages.
func poetryLock(version string, packages ...string) string {
	return strings.Join(packages, "") + "[metadata]\nlock-version = \"" + version + "\"\n" +
		"python-versions = \">=3.9\"\ncontent-hash = \"abc\"\n"
}

// TestTOMLNumberOutOfRange: BurntSushi/toml refuses a number past float64 or int64, which Python's
// tomllib reads and uv 0.13.14 reads in a key it ignores, so such a lock file is unreadable here,
// not malformed.
func TestTOMLNumberOutOfRange(t *testing.T) {
	for _, number := range []string{"1e999", "-1e999", "9223372036854775808", "99999999999999999999",
		"0xffffffffffffffffff"} {
		poetry := parsePoetry([]byte(poetryLock("2.1", poetryPackage("requests", "2.32.3",
			`groups = ["main"]`, poetryFiles)) + "note = " + number + "\n"))
		if poetry.Malformed || !poetry.NumberUnreadable || poetry.ErrorLine == 0 ||
			len(poetry.Entries) != 0 {
			t.Errorf("poetry.lock with %s: %+v, want unreadable with a line", number, poetry)
		}
		uv := parseUV([]byte(uvLock(uvRegistry("idna", "3.10")) + "note = " + number + "\n"))
		if uv.Malformed || !uv.NumberUnreadable || uv.ErrorLine == 0 || len(uv.Entries) != 0 {
			t.Errorf("uv.lock with %s: %+v, want unreadable with a line", number, uv)
		}
	}
	// The control has a package, which must be listed with the file read (CodeRabbit).
	result := parsePoetry([]byte(poetryLock("2.1", poetryPackage("requests", "2.32.3",
		`groups = ["main"]`, poetryFiles)) + "note = 1e308\n"))
	if _, listed := byName(result)["requests@2.32.3"]; result.Malformed || result.NumberUnreadable || !listed {
		t.Errorf("1e308: %+v, want read with requests listed", result)
	}
}

// TestPoetryVersions: the lock-versions a Poetry release writes are read, a missing or other one
// is unsupported, and a file Poetry fails to read is malformed.
func TestPoetryVersions(t *testing.T) {
	body := poetryPackage("requests", "2.32.3", `groups = ["main"]`, poetryFiles)
	for name, testCase := range map[string]struct {
		content, want string
	}{
		"2.1": {poetryLock("2.1", body), "read"},
		"2.0": {poetryLock("2.0", body), "read"},
		"2.2": {poetryLock("2.2", body), "unsupported"},
		"1.0": {poetryLock("1.0", body), "read"},
		"1.0 shared files": {poetryLock("1.0", poetryPackage("requests", "2.32.3", `category = "main"`)) +
			"[metadata.files]\nrequests = [{file = \"requests-2.32.3.tar.gz\", hash = \"" + sdistHash +
			"\"}]\n", "read"},
		"1.1 shared files": {poetryLock("1.1", poetryPackage("requests", "2.32.3", `category = "main"`)) +
			"[metadata.files]\nrequests = [{file = \"requests-2.32.3.tar.gz\", hash = \"" + sdistHash +
			"\"}]\n", "read"},
		"0.9":             {poetryLock("0.9", body), "unsupported"},
		"no lock-version": {body + "[metadata]\ncontent-hash = \"abc\"\n", "unsupported"},
		"a number":        {body + "[metadata]\nlock-version = 2.1\n", "malformed"},
		"no metadata":     {body, "malformed"},
		"no packages":     {"[metadata]\nlock-version = \"2.1\"\n", "malformed"},
		"no optional": {poetryLock("2.1", strings.Replace(body, "optional = false\n", "", 1)),
			"malformed"},
		"no python-versions": {poetryLock("2.1", strings.Replace(body, "python-versions = \">=3.9\"\n",
			"", 1)), "malformed"},
		"2.1 with no groups": {poetryLock("2.1", strings.Replace(body, `groups = ["main"]`, "", 1)),
			"malformed"},
		"1.1 with no shared files": {poetryLock("1.1", poetryPackage("requests", "2.32.3")), "malformed"},
		"a hash not a string": {poetryLock("2.1", strings.Replace(body, `hash = "`+sdistHash+`"`,
			"hash = 1", 1)), "read"},
	} {
		result := parsePoetry([]byte(testCase.content))
		got := "read"
		switch {
		case result.Malformed:
			got = "malformed"
		case result.Unsupported:
			got = "unsupported"
		}
		if got != testCase.want {
			t.Errorf("%s: %s, want %s", name, got, testCase.want)
			continue
		}
		if got != "read" {
			continue
		}
		version, _, _ := strings.Cut(name, " ")
		hashes := []string{sdistHash}
		if name == "a hash not a string" {
			version, hashes = "2.1", nil
		}
		entry, listed := byName(result)["requests@2.32.3"]
		if !listed || len(result.Entries) != 1 || entry.LockfileVersion != version ||
			!slices.Equal(entry.Hashes, hashes) {
			t.Errorf("%s: %+v, want requests@2.32.3 from lock-version %s with its hash", name,
				result, version)
		}
	}
}

// TestPoetryColumns: groups, category and optional give the dependency type, the source gives the
// location, and lock-version 1.1's shared files give a package's hashes as Poetry reads them.
func TestPoetryColumns(t *testing.T) {
	commit := strings.Repeat("b", 40)
	result := parsePoetry([]byte(poetryLock("2.1",
		poetryPackage("requests", "2.32.3", `groups = ["main", "test"]`, poetryFilesOf("requests", "2.32.3")),
		poetryPackage("pytest", "8.3.3", `groups = ["test"]`, poetryFilesOf("pytest", "8.3.3")),
		poetryPackage("pysocks", "1.7.1", `groups = ["main"]`, poetryFilesOf("pysocks", "1.7.1")),
		poetryPackage("internal", "1.0", `groups = ["main"]`, `files = []`,
			"[package.source]\ntype = \"legacy\"\nurl = \"https://pypi.corp.example.com/simple\"\nreference = \"corp\""),
		poetryPackage("viagit", "1.0", `groups = ["main"]`, `files = []`,
			"[package.source]\ntype = \"git\"\nurl = \"git@github.com:o/r.git\"\nreference = \"main\"\nresolved_reference = \""+commit+"\""),
		poetryPackage("lib", "0.1.0", `groups = ["main"]`, `files = []`, "develop = true",
			"[package.source]\ntype = \"directory\"\nurl = \"../lib\""),
		poetryPackage("secret", "1.0", `groups = ["main"]`, `files = [{file = "secret-1.0.tar.gz", hash = "md5:short"}]`,
			"[package.source]\ntype = \"legacy\"\nurl = \"https://user:pass@pypi.corp.example.com/simple\""),
	)))
	entries := byName(result)
	for key, want := range map[string][4]string{
		"requests@2.32.3": {dependencyTypeProd, "main,test", kindRemote, ""},
		"pytest@8.3.3":    {dependencyTypeDev, "test", kindRemote, ""},
		"internal@1.0":    {dependencyTypeProd, "main", kindRemote, "pypi.corp.example.com"},
		"viagit@1.0":      {dependencyTypeProd, "main", kindGit, "github.com"},
		"lib@0.1.0":       {dependencyTypeProd, "main", kindLocal, ""},
		"secret@1.0":      {dependencyTypeProd, "main", kindRemote, "pypi.corp.example.com"},
	} {
		entry := entries[key]
		if got := [4]string{entry.DependencyType, strings.Join(entry.Groups, ","), entry.Kind,
			entry.Host}; got != want {
			t.Errorf("%s = %v, want %v", key, got, want)
		}
	}
	// The userinfo, the hash that is not a digest and the kinds it withholds.
	if result.DroppedValues != 3 || entries["secret@1.0"].HashesRecorded != true ||
		len(entries["secret@1.0"].Hashes) != 0 {
		t.Errorf("dropped values %d, secret %+v, want 3 and a recorded hash not reported",
			result.DroppedValues, entries["secret@1.0"])
	}

	optional := parsePoetry([]byte(poetryLock("2.1", strings.Replace(poetryPackage("pysocks", "1.7.1",
		`groups = ["main"]`, poetryFiles), "optional = false", "optional = true", 1))))
	if len(optional.Entries) != 1 || optional.Entries[0].DependencyType != dependencyTypeOptional {
		t.Errorf("an optional main package = %+v, want optional", optional.Entries)
	}

	// lock-version 1.1: a `file` source keeps only the shared file its URL names, and a category
	// gives the type.
	shared := poetryLock("1.1",
		poetryPackage("wheel", "1.0", `category = "dev"`,
			"[package.source]\ntype = \"file\"\nurl = \"dist/wheel-1.0-py3-none-any.whl\""),
		poetryPackage("requests", "2.32.3", `category = "main"`)) +
		"\n[metadata.files]\nwheel = [\n {file = \"wheel-1.0-py3-none-any.whl\", hash = \"" + sdistHash + "\"},\n" +
		" {file = \"wheel-1.0.tar.gz\", hash = \"" + wheelHash + "\"},\n]\n" +
		"requests = [\n {file = \"requests-2.32.3-py3-none-any.whl\", hash = \"" + sdistHash + "\"},\n {file = \"requests-2.32.3.tar.gz\", hash = \"" + wheelHash + "\"},\n]\n"
	sharedResult := parsePoetry([]byte(shared))
	entries = byName(sharedResult)
	// Poetry matches the shared files by the name of the path it resolves on the disk, so the
	// hashes are withheld and counted. A file source has no artifact kinds to count.
	if got := entries["wheel@1.0"]; len(got.Hashes) != 0 || !got.HashesRecorded ||
		got.DependencyType != dependencyTypeDev || got.Kind != kindLocal || sharedResult.DroppedValues != 1 {
		t.Errorf("file source = %+v, %d dropped, want its hashes withheld", got, sharedResult.DroppedValues)
	}
	if got := entries["requests@2.32.3"]; len(got.Hashes) != 2 || got.DependencyType != dependencyTypeProd {
		t.Errorf("index package = %+v, want both shared hashes", got)
	}
}

// TestPoetryLegacyURLWithheld: Poetry installs a `legacy` package from the source its reference
// names and keeps a `url` source's url as written, so a missing or empty url gives no location,
// which is withheld and counted in values_dropped, and a url outside the allowlist with a query,
// a password or a user other than git is counted in values_dropped as well as values_unchecked
// (Gemini). A clean url outside the allowlist is only unchecked.
func TestPoetryLegacyURLWithheld(t *testing.T) {
	for _, test := range []struct {
		name, source       string
		dropped, unchecked int
	}{
		{"legacy, no url", "type = \"legacy\"\nreference = \"corp\"", 1, 0},
		{"legacy, empty url", "type = \"legacy\"\nurl = \"\"\nreference = \"corp\"", 1, 0},
		{"url, empty url", "type = \"url\"\nurl = \"\"", 1, 0},
		{"legacy, query", "type = \"legacy\"\nurl = \"https://example.com/simple?token=secret\"\n" +
			"reference = \"corp\"", 1, 1},
		{"url, password", "type = \"url\"\nurl = \"git+https://user:pass@example.com/demo-1.0.tar.gz\"", 1, 1},
		{"url, clean outside the allowlist", "type = \"url\"\nurl = \"git+https://example.com/demo-1.0.tar.gz\"", 0, 1},
	} {
		result := parsePoetry([]byte(poetryLock("2.1", poetryPackage("demo", "1.0.0",
			`groups = ["main"]`, `files = []`, "[package.source]\n"+test.source))))
		entry, listed := byName(result)["demo@1.0.0"]
		if !listed || result.Malformed || entry.Kind != "" || entry.Host != "" ||
			result.DroppedValues != test.dropped || result.Unchecked != test.unchecked {
			t.Errorf("%s: kind %q host %q (listed %v, malformed %v), %d dropped and %d unchecked, "+
				"want no kind or host, %d and %d", test.name, entry.Kind, entry.Host, listed,
				result.Malformed, result.DroppedValues, result.Unchecked, test.dropped, test.unchecked)
		}
	}
}

// pipfileLock is a Pipfile.lock with the given _meta members and categories.
func pipfileLock(meta, categories string) string {
	return `{"_meta": {"hash": {"sha256": "x"}, ` + meta + `"requires": {}, "sources": [` +
		`{"name": "pypi", "url": "https://pypi.org/simple", "verify_ssl": true}, ` +
		`{"name": "corp", "url": "https://${USER}:${PASS}@pypi.corp.example.com/simple", "verify_ssl": true}, ` +
		`{"name": "localindex", "url": "file:///srv/simple", "verify_ssl": true}]}` +
		categories + "}"
}

// TestPipenvVersions: pipfile-spec 6 is read, another or none is unsupported, and a file pipenv
// fails to read is malformed.
func TestPipenvVersions(t *testing.T) {
	body := `, "default": {"requests": {"version": "==2.32.3", "index": "pypi"}}, "develop": {}`
	requires := func(value string) string {
		return `{"_meta": {"hash": {}, "pipfile-spec": 6, "sources": [{"name": "pypi", ` +
			`"url": "https://pypi.org/simple"}], "requires": ` + value + `}` + body + `}`
	}
	for name, testCase := range map[string]struct {
		content, want string
	}{
		"6":                 {pipfileLock(`"pipfile-spec": 6, `, body), "read"},
		"a byte order mark": {string(utf8BOM) + pipfileLock(`"pipfile-spec": 6, `, body), "read"},
		"5":                 {pipfileLock(`"pipfile-spec": 5, `, body), "unsupported"},
		"a string":          {pipfileLock(`"pipfile-spec": "6", `, body), "unsupported"},
		"none":              {pipfileLock("", body), "unsupported"},
		"no _meta":          {`{"default": {"requests": {"version": "==2.32.3"}}}`, "read"},
		"an empty _meta":    {`{"_meta": {}, "default": {"requests": {"version": "==2.32.3"}}}`, "read"},
		"no hash":           {`{"_meta": {"requires": {}, "pipfile-spec": 6, "sources": []}` + body + `}`, "malformed"},
		"no requires":       {`{"_meta": {"hash": null, "pipfile-spec": 6, "sources": []}` + body + `}`, "malformed"},
		"no sources":        {`{"_meta": {"hash": 1, "requires": {}, "pipfile-spec": 6}` + body + `}`, "malformed"},
		"requires null":     {requires(`null`), "malformed"},
		"requires a version number": {requires(`{"python_version": 3.12}`),
			"malformed"},
		"requires a full version": {requires(`{"python_version": "3.12", "python_full_version": null}`),
			"malformed"},
		"requires a version later": {requires(`{"python_version": 3, "python_version": "3.12"}`),
			"read"},
		"requires a string":        {requires(`"3.12"`), "read"},
		"requires a string naming": {requires(`"x python_version"`), "malformed"},
		"requires a list":          {requires(`["python", ["python_version"]]`), "read"},
		"requires a list naming":   {requires(`[1, "python_full_version"]`), "malformed"},
		"a _meta string":           {`{"_meta": "x", "default": {}}`, "malformed"},
		"6.0":                      {pipfileLock(`"pipfile-spec": 6.0, `, body), "read"},
		"a custom category string": {pipfileLock(`"pipfile-spec": 6, `, body+`, "docs": "x"`), "malformed"},
		"an array":                 {`[]`, "malformed"},
		"not JSON":                 {pipfileLock(`"pipfile-spec": 6, `, body) + ",", "malformed"},
		"an array too deep":        {strings.Repeat("[", maxJSONDepth+1) + strings.Repeat("]", maxJSONDepth+1), "malformed"},
		"an array too deep, cut":   {strings.Repeat("[", maxJSONDepth+1), "malformed"},
		"a category string":        {pipfileLock(`"pipfile-spec": 6, `, `, "default": "x"`), "malformed"},
		"a string then a category": {pipfileLock(`"pipfile-spec": 6, `, `, "default": [1, [2], {"a": 3}]`+body),
			"read"},
		"a category then an array": {pipfileLock(`"pipfile-spec": 6, `, body+`, "default": []`), "malformed"},
		"sources not a list": {`{"_meta": {"hash": {}, "requires": {}, "pipfile-spec": 6, "sources": {"pypi": {}}}, "default": {}}`,
			"malformed"},
		"a source with no url": {`{"_meta": {"hash": {}, "requires": {}, "pipfile-spec": 6, "sources": [{"name": "pypi"}]}, "default": {}}`,
			"malformed"},
		"sources null":            {`{"_meta": {"hash": {}, "requires": {}, "pipfile-spec": 6, "sources": null}` + body + `}`, "malformed"},
		"sources an empty object": {`{"_meta": {"hash": {}, "requires": {}, "pipfile-spec": 6, "sources": {}}` + body + `}`, "read"},
		"a url null": {`{"_meta": {"hash": {}, "requires": {}, "pipfile-spec": 6, "sources": [{"name": "pypi", "url": null}]}` + body + `}`,
			"malformed"},
		"a url a number": {`{"_meta": {"hash": {}, "requires": {}, "pipfile-spec": 6, "sources": [{"name": "pypi", "url": 1}]}` + body + `}`,
			"malformed"},
		"a source not an object": {`{"_meta": {"hash": {}, "requires": {}, "pipfile-spec": 6, "sources": [[1], {"url": "x"}]}` + body + `}`,
			"malformed"},
		"sources repeated": {`{"_meta": {"hash": {}, "requires": {}, "pipfile-spec": 6, "sources": null, "other": [1, {"a": 2}],` +
			` "sources": [{"name": "pypi", "url": "https://pypi.org/simple"}]}` + body + `}`, "read"},
	} {
		result := parsePipenv([]byte(testCase.content))
		got := "read"
		switch {
		case result.Malformed:
			got = "malformed"
		case result.Unsupported:
			got = "unsupported"
		case result.TooManyValues && result.ValueLimit == maxJSONDepth:
			got = "too many values"
		}
		if got != testCase.want {
			t.Errorf("%s: %s, want %s", name, got, testCase.want)
		}
		if got == "read" && len(result.Entries) != 1 {
			t.Errorf("%s: entries %+v, want requests", name, result.Entries)
		}
	}
}

// TestPipenvColumns: each kind of entry, categories, repeated keys and dropped values.
func TestPipenvColumns(t *testing.T) {
	commit := strings.Repeat("c", 40)
	result := parsePipenv([]byte(pipfileLock(`"pipfile-spec": 6, `,
		`, "default": {"requests": {"version": "==2.31.0"}, "requests": {"version": "==2.32.3", "index": "pypi", "hashes": ["`+sdistHash+`"]},`+
			` "internal": {"version": "==1.0", "index": "corp"},`+
			` "viagit": {"git": "https://github.com/o/r.git", "ref": "`+commit+`", "version": "==1.0"},`+
			` "nover": {"git": "https://github.com/o/s.git", "ref": "`+commit+`"},`+
			` "app": {"editable": true, "path": "."},`+
			` "wheel": {"file": "https://files.example.com/wheel-1.0.whl", "version": "==1.0"},`+
			` "vendored": {"path": "./vendor/vendored", "version": "==0.1"},`+
			` "ranged": {"version": ">=1.0"}, "broken": "x", "badtype": {"version": "==1.0", "markers": true},`+
			` "badhash": {"version": "==1.0", "hashes": ["sha256:nope"]},`+
			` "unpinned": {"index": "pypi"}, "bare": {}, "viahg": {"hg": "https://hg.example.com/r"},`+
			` "localfile": {"file": "file://user:secret@localhost/tmp/localfile-1.0.whl", "version": "==1.0"},`+
			` "fromlocal": {"version": "==1.0", "index": "localindex"}},`+
			` "develop": {"requests": {"version": "==2.32.3", "index": "pypi", "hashes": ["`+sdistHash+`"]}, "pytest": {"version": "==8.3.3"}},`+
			` "docs": {"sphinx": {"version": "==8.1.3"}},`+
			` "docs": {"mkdocs": {"version": "==1.6.1"}}`)))
	entries := byName(result)
	if _, replaced := entries["requests@2.31.0"]; replaced || entries["sphinx@8.1.3"].Name != "" {
		t.Errorf("a repeated package or category kept its earlier value: %+v", result.Entries)
	}
	// A package that names no index installs from the first source, pypi, and a package with a
	// SHA-256 hash, of sources both remote and local, has neither kind nor host.
	for key, want := range map[string][4]string{
		"requests@2.32.3": {dependencyTypeProd, "default,develop", "", ""},
		"internal@1.0":    {dependencyTypeProd, "default", kindRemote, "pypi.corp.example.com"},
		"viagit@1.0":      {dependencyTypeProd, "default", kindGit, "github.com"},
		"wheel@1.0":       {dependencyTypeProd, "default", kindRemote, "files.example.com"},
		"vendored@0.1":    {dependencyTypeProd, "default", kindLocal, ""},
		"pytest@8.3.3":    {dependencyTypeDev, "develop", kindRemote, "pypi.org"},
		"mkdocs@1.6.1":    {"", "docs", kindRemote, "pypi.org"},
		"badhash@1.0":     {dependencyTypeProd, "default", kindRemote, "pypi.org"},
		"localfile@1.0":   {dependencyTypeProd, "default", kindLocal, ""},
		"fromlocal@1.0":   {dependencyTypeProd, "default", kindLocal, ""},
	} {
		entry := entries[key]
		if got := [4]string{entry.DependencyType, strings.Join(entry.Groups, ","), entry.Kind,
			entry.Host}; got != want {
			t.Errorf("%s = %v, want %v", key, got, want)
		}
	}
	// ranged, broken, badtype, and unpinned and bare from an index with no version, are dropped,
	// nover, viahg and app are skipped without a count, and the corp source's userinfo, badhash's
	// hash, localfile's userinfo and the index of requests, whose SHA-256 hash pipenv's prefetch
	// can take from any of the sources, are dropped values.
	if len(result.Entries) != 10 || result.Dropped != 5 || result.DroppedValues != 4 {
		t.Errorf("%d entries, %d dropped, %d dropped values, want 10, 5 and 4", len(result.Entries),
			result.Dropped, result.DroppedValues)
	}
}

// TestPipenvRecordBudget: past maxRecordsPerFile packages the rest are read past and not kept, and
// the file is truncated at the record cap.
func TestPipenvRecordBudget(t *testing.T) {
	var built strings.Builder
	built.WriteString(`{"_meta": {"hash": {}, "requires": {}, "pipfile-spec": 6, "sources": []}, "default": {`)
	for index := range maxRecordsPerFile + 1 {
		if index > 0 {
			built.WriteString(",")
		}
		built.WriteString(`"p` + strconv.Itoa(index) + `": {"version": "==1.0"}`)
	}
	built.WriteString(`}}`)
	result, allocated := allocatedBy(parsePipenv, []byte(built.String()))
	if !result.Truncated || !result.RecordCapReached || len(result.Entries) != maxEntriesPerFile {
		t.Errorf("truncated %v at the record cap %v with %d entries, want the entry cap listed",
			result.Truncated, result.RecordCapReached, len(result.Entries))
	}
	if !raceEnabled && allocated > 64<<20 {
		t.Errorf("allocated %d bytes, want at most 64 MiB", allocated)
	}
}

// uvCommit40 is a commit uv reads as a git source's fragment.
const uvCommit40 = "0123456789abcdef0123456789abcdef01234567"

// uvGitPackage is a git package of a uv.lock at the given source URL, without its fragment.
func uvGitPackage(name, location string) string {
	return "[[package]]\nname = \"" + name + "\"\nversion = \"1.0\"\nsource = { git = \"" +
		location + "#" + uvCommit40 + "\" }\n\n"
}

// TestUVGitSourcesCompareParsed: uv parses a git source's URL and compares the URL it serializes,
// which for a URL in the allowlist is the URL as written, so a dependency naming another URL in
// it names another package, and a URL outside it, which may be another spelling of the same URL,
// is counted as unchecked rather than refused.
func TestUVGitSourcesCompareParsed(t *testing.T) {
	root := func(location string) string {
		return "[[package]]\nname = \"app\"\nversion = \"0.1.0\"\nsource = { editable = \".\" }\n" +
			"dependencies = [{ name = \"demo\", source = { git = \"" + location + "#" + uvCommit40 +
			"\" } }]\n\n"
	}
	versioned := func(version, location string) string {
		return strings.Replace(root(location), `name = "demo", `, `name = "demo", version = "`+version+`", `, 1)
	}
	for name, testCase := range map[string]struct {
		lock                 string
		malformed, unchecked bool
	}{
		"default port": {uvLock(root("https://example.com:443/repo?rev=v1"),
			uvGitPackage("demo", "https://example.com/repo?rev=v1")), false, true},
		"host case and slashes": {uvLock(root("HTTPS:/Example.COM/a/./b/../repo"),
			uvGitPackage("demo", "https://example.com/a/repo")), false, true},
		"ssh port zeros": {uvLock(root("ssh://git@example.com:022/repo"),
			uvGitPackage("demo", "ssh://git@example.com:22/repo")), false, true},
		"other path": {uvLock(root("https://example.com/other"),
			uvGitPackage("demo", "https://example.com/repo")), true, false},
		"other query spelling": {uvLock(root("https://example.com/repo?rev=%76"),
			uvGitPackage("demo", "https://example.com/repo?rev=v")), true, false},
		"duplicate": {uvLock(uvGitPackage("demo", "https://Example.com/repo"),
			uvGitPackage("demo", "https://example.com/repo")), false, true},
		"not serialized here": {uvLock(root("https://exämple.com/repo"),
			uvGitPackage("demo", "https://xn--exmple-cua.com/repo")), false, true},
		// A URL outside the allowlist on another version of the name cannot be the missing
		// version's package, so the dependency is refused (CodeRabbit), and one on the same
		// version leaves it unchecked.
		"risky URL on another version": {uvLock(versioned("1.0", "https://example.com/other"),
			uvGitPackage("demo", "https://example.com/one"),
			strings.Replace(uvGitPackage("demo", "https://Example.com/two"), `"1.0"`, `"2.0"`, 1)),
			true, false},
		"risky URL on the same version": {uvLock(versioned("2.0", "https://example.com/other"),
			uvGitPackage("demo", "https://example.com/one"),
			strings.Replace(uvGitPackage("demo", "https://Example.com/two"), `"1.0"`, `"2.0"`, 1)),
			false, true},
	} {
		result := parseUV([]byte(testCase.lock))
		if result.Malformed != testCase.malformed || (result.Unchecked > 0) != testCase.unchecked {
			t.Errorf("%s: malformed %v, %d unchecked, want %v, %v", name, result.Malformed,
				result.Unchecked, testCase.malformed, testCase.unchecked)
		}
	}
}

// TestUVArtifactFields: uv reads an sdist's and a wheel's `size` as an unsigned integer, its
// `url` and `path` as strings and its `upload-time` as a timestamp.
func TestUVArtifactFields(t *testing.T) {
	wheel := "{ url = \"https://files.example.com/demo-1.0-py3-none-any.whl\", hash = \"" +
		wheelHash + "\"%s }"
	sdist := "{ url = \"https://files.example.com/demo-1.0.tar.gz\", hash = \"" + sdistHash + "\"%s }"
	for extra, want := range map[string]string{
		"":                                       "read",
		", size = 0":                             "read",
		", size = 12345":                         "read",
		", size = -1":                            "malformed",
		", size = 1.5":                           "malformed",
		`, size = "1"`:                           "malformed",
		`, upload-time = "2024-08-30T19:00:00Z"`: "read",
		`, upload-time = "2024-08-30T19:00:00.123Z"`:                                   "read",
		`, upload-time = "2024-02-30T19:00:00Z"`:                                       "malformed",
		`, upload-time = "2024-08-30 19:00:00+02:00"`:                                  "unchecked",
		", upload-time = 2024-08-30T19:00:00Z":                                         "malformed",
		", upload-time = 123":                                                          "malformed",
		`, upload-time = "9999-12-30T22:00:00.999999999Z"`:                             "read",
		`, upload-time = "9999-12-30T22:00:01Z"`:                                       "malformed",
		`, upload_time = "2024-08-30T19:00:00Z"`:                                       "read",
		`, upload_time = "2024-02-30T19:00:00Z"`:                                       "malformed",
		`, upload_time = "2024-08-30 19:00:00+02:00"`:                                  "unchecked",
		`, upload-time = "2024-08-30T19:00:00Z", upload_time = "2024-08-30T19:00:00Z"`: "malformed",
	} {
		for _, kind := range []string{"wheel", "sdist"} {
			table := "[[package]]\nname = \"demo\"\nversion = \"1.0\"\n" +
				"source = { registry = \"https://pypi.org/simple\" }\n"
			if kind == "wheel" {
				table += "wheels = [" + strings.Replace(wheel, "%s", extra, 1) + "]\n"
			} else {
				table += "sdist = " + strings.Replace(sdist, "%s", extra, 1) + "\n"
			}
			result := parseUV([]byte(uvLock(table)))
			got := "read"
			switch {
			case result.Malformed:
				got = "malformed"
			case result.Unchecked > 0:
				got = "unchecked"
			}
			if got != want {
				t.Errorf("%s%s: %s, want %s", kind, extra, got, want)
			}
		}
	}
	if result := parseUV([]byte(uvLock("[[package]]\nname = \"demo\"\nversion = \"1.0\"\n" +
		"source = { registry = \"https://pypi.org/simple\" }\nsdist = { url = 1 }\n"))); !result.Malformed {
		t.Errorf("an sdist url that is not a string was read")
	}
}

// TestUVSourceVariants: uv reads a source as the first of its untagged forms whose fields have
// the types it reads, so a registry that is not a string falls through to a later form, and a git
// form whose URL uv refuses is not passed over.
func TestUVSourceVariants(t *testing.T) {
	for source, want := range map[string]bool{
		`{ registry = 1, directory = "../lib" }`: true,
		`{ registry = 1 }`:                       false,
		`{ git = 1, path = "../lib" }`:           true,
		`{ url = "https://example.com/a.tar.gz", subdirectory = 1, directory = "../lib" }`: true,
		`{ git = "https://example.com/repo", directory = "../lib" }`:                       false,
	} {
		lock := uvLock(uvRoot+uvRegistry("requests", "2.32.3")+uvRegistry("pytest", "8.3.3"),
			"[[package]]\nname = \"lib\"\nversion = \"1.0\"\nsource = "+source+"\n\n")
		if result := parseUV([]byte(lock)); result.Malformed == want {
			t.Errorf("%s: malformed %v, want read %v", source, result.Malformed, want)
		}
	}
}

// TestUVGitArchivePath: a git package's `path` names a wheel or source archive in the
// repository, and uv refuses one with another extension.
func TestUVGitArchivePath(t *testing.T) {
	for query, want := range map[string]bool{
		"":                           true,
		"?path=dist/demo-1.0.tar.gz": true,
		"?path=dist/demo-1.0.zip":    true,
		"?path=dist/demo-1.0.TAR.gz": true,
		"?path=README.md":            false,
		"?path=dist/.tar.gz":         false,
		"?path=dist/demo-1.0.WHL":    false,
		"?path=README.md&path=a.tgz": true,
	} {
		if result := parseUV([]byte(uvLock(uvGitPackage("demo", "https://example.com/repo"+query)))); result.Malformed == want {
			t.Errorf("%q: malformed %v, want read %v", query, result.Malformed, want)
		}
	}
}

// TestUVManifestDeclarationForks: a virtual workspace's requirement that selects by a marker, a
// specifier or a source, of a name two packages have, may declare only one of them, so neither
// takes the declaration's relationship, type or group, and each counts a dropped value. One that
// selects nothing, an empty specifier included, declares both.
func TestUVManifestDeclarationForks(t *testing.T) {
	member := "[[package]]\nname = \"member\"\nversion = \"0.1.0\"\nsource = { editable = \"member\" }\n" +
		"dependencies = [{ name = \"demo\", version = \"2.0\", source = { registry = \"https://pypi.org/simple\" } }]\n\n"
	// Each pin as relationship, dependency type and groups. A withheld requirement withholds the
	// root's attribution of both pins, and the member's of 2.0 too, as the root's may outrank it.
	withheld := map[string]string{"1.0": "  ", "2.0": " prod "}
	declared := map[string]string{"1.0": "direct_root dev lint", "2.0": "direct_root prod lint"}
	for requirement, want := range map[string]map[string]string{
		`{ name = "demo", marker = "sys_platform == 'linux'" }`: withheld,
		`{ name = "demo", specifier = ">=1,<2" }`:               withheld,
		`{ name = "demo", index = "https://pypi.org/simple" }`:  withheld,
		`{ name = "demo" }`: declared,
		// uv's Requirement ignores a key it does not know, so it selects nothing.
		`{ name = "demo", version = "" }`: declared,
		// An empty specifier is the empty set uv reads for an absent one (CodeRabbit).
		`{ name = "demo", specifier = "" }`: declared,
	} {
		lock := "version = 1\nrevision = 3\nrequires-python = \">=3.11\"\n\n[manifest]\n" +
			"members = [\"member\"]\n\n[manifest.dependency-groups]\nlint = [" + requirement + "]\n\n" +
			member + uvRegistry("demo", "1.0") + uvRegistry("demo", "2.0")
		result := parseUV([]byte(lock))
		if result.Malformed {
			t.Fatalf("%s: malformed", requirement)
		}
		entries := byName(result)
		for version, wantPin := range want {
			entry, listed := entries["demo@"+version]
			got := entry.Relationship + " " + entry.DependencyType + " " + strings.Join(entry.Groups, ",")
			if !listed || got != wantPin {
				t.Errorf("%s: demo %s listed %v as %q, want %q", requirement, version, listed, got, wantPin)
			}
		}
		if wantDropped := map[bool]int{true: 2}[want["1.0"] == "  "]; result.DroppedValues != wantDropped {
			t.Errorf("%s: %d dropped values, want %d", requirement, result.DroppedValues, wantDropped)
		}
	}
}

// TestPoetryPackageVersions: Poetry parses each package's `version` (`Package`) and
// `python-versions`, which must not be empty (`Package.python_versions`), and fails the file on
// either.
func TestPoetryPackageVersions(t *testing.T) {
	for _, testCase := range []struct{ version, python, want string }{
		{"2.32.3", ">=3.8,<4", "read"},
		{"2.32.3", "*", "read"},
		{"2.32.3", ">=2.7, !=3.0.*, !=3.1.*", "read"},
		{"2.32.3", "^3.8", "read"},
		{"2.32.3", "^3.8,!=3.9", "unchecked"},
		{"2.32.3", ">=3.12+K", "read"},
		{"2.32.3", ">=3.8 || <2", "read"},
		{"2.32.3", "not-a-constraint", "malformed"},
		{"2.32.3", ">=3.9,<3.8", "malformed"},
		{"2.32.3", ">=3.8,<3.8", "malformed"},
		{"2.32.3", "==3.8,!=3.8.*", "malformed"},
		{"2.32.3", ">=3.8,<3.9,!=3.8.*", "malformed"},
		{"2.32.3", ">=3.8,<3.10,!=3.8.*", "read"},
		{"2.32.3", ">=2.7, !=3.0.*, !=3.1.*, <4", "read"},
		{"2.32.3", ">3.8,<=3.8.0", "malformed"},
		{"2.32.3", ">3.8,<3.8.1,!=3.8.0.1", "read"},
		{"2.32.3", ">=3.8a1,<3.8", "unchecked"},
		{"2.32.3", "==3.8", "read"},
		{" 2.32.3\n", ">=3.8", "read"},
		{"2.32.3+\u212a", ">=3.8", "unchecked"},
		{"2.32.3+k", ">=3.8", "read"},
		{"not-a-version", ">=3.8", "malformed"},
		{"2.32.3", ">=3.12+\u212a", "unchecked"},
	} {
		table := "[[package]]\nname = \"requests\"\nversion = \"" + strings.ReplaceAll(testCase.version, "\n", `\n`) +
			"\"\ndescription = \"\"\noptional = false\npython-versions = \"" + testCase.python +
			"\"\ngroups = [\"main\"]\n" + poetryFiles + "\n\n"
		result := parsePoetry([]byte(poetryLock("2.1", table)))
		got := "read"
		switch {
		case result.Malformed:
			got = "malformed"
		case result.Unchecked > 0:
			got = "unchecked"
		}
		if got != testCase.want {
			t.Errorf("version %q, python-versions %q: %s, want %s", testCase.version,
				testCase.python, got, testCase.want)
		}
	}
}

// TestPipenvSelectedSource: pipenv takes the first repository key of `VCS_LIST` that is present,
// and `file` before `path`, whatever their values, and uses only that one.
func TestPipenvSelectedSource(t *testing.T) {
	lock := func(entries string) parseResult {
		return parsePipenv([]byte(`{"_meta": {"hash": {}, "requires": {}, "pipfile-spec": 6, "sources": [{"name": "pypi", ` +
			`"url": "https://pypi.org/simple"}]}, "default": {` + entries + `}}`))
	}
	both := parsePipenv([]byte(`{"_meta": {"hash": {}, "requires": {}, "pipfile-spec": 6, "sources": []}, ` +
		`"default": {"a": {"version": "==1.0", "file": "dist/a.whl", "path": "dist/b.whl"}}, ` +
		`"develop": {"a": {"version": "==1.0", "file": "dist/a.whl"}}}`))
	if len(both.Entries) != 1 || both.Entries[0].Kind != kindLocal {
		t.Errorf("file and path, and the same file: %+v, want one local entry", both.Entries)
	}
	empty := lock(`"a": {"version": "==1.0", "git": "", "svn": "https://svn.example.com/a"}`)
	if len(empty.Entries) != 1 || empty.Entries[0].Kind != "" || empty.DroppedValues != 1 {
		t.Errorf("an empty git key before svn: %+v, want no kind and one dropped value", empty)
	}
	svn := lock(`"a": {"version": "==1.0", "svn": "https://svn.example.com/a"}`)
	if len(svn.Entries) != 1 || svn.Entries[0].Host != "svn.example.com" {
		t.Errorf("svn alone: %+v, want its host", svn)
	}
	emptyFile := lock(`"a": {"version": "==1.0", "file": "", "path": "dist/b.whl"}`)
	if len(emptyFile.Entries) != 1 || emptyFile.Entries[0].Kind != "" || emptyFile.DroppedValues != 1 {
		t.Errorf("an empty file before path: %+v, want no kind and one dropped value", emptyFile)
	}
	// pipenv passes a path to pip as a file, so a URL in it is fetched from its host.
	remotePath := lock(`"a": {"version": "==1.0", "path": "https://packages.example.com/a-1.0-py3-none-any.whl"}`)
	if len(remotePath.Entries) != 1 || remotePath.Entries[0].Kind != kindRemote ||
		remotePath.Entries[0].Host != "packages.example.com" {
		t.Errorf("a URL in path: %+v, want remote at packages.example.com", remotePath.Entries)
	}
}

// TestUVFileGitURLs: rust-url reads a `file` URL with no `//` as a path with an empty host, so
// `file:/repo`, `file:repo` and `file:///repo` may be one git source. Such a spelling is outside
// the allowlist, so two packages with them are counted as unchecked, not refused.
func TestUVFileGitURLs(t *testing.T) {
	for _, spelling := range []string{"file:/repo", "file:repo", `file:\\repo`, "file:./repo"} {
		result := parseUV([]byte(uvLock(uvGitPackage("demo", spelling),
			uvGitPackage("demo", "file:///repo"))))
		if result.Malformed || result.Unchecked == 0 {
			t.Errorf("%s: %+v, want unchecked", spelling, result)
		}
	}
	// Spellings outside the allowlist are compared as written and flagged.
	for _, pair := range [][2]string{
		{"https://user:a:b@example.com/repo.git", "https://user:a%3Ab@example.com/repo.git"},
		{"ssh://a@b@example.com/repo.git", "ssh://a%40b@example.com/repo.git"},
		{"file:////a/b", "file:///a/b"},
	} {
		result := parseUV([]byte(uvLock(uvGitPackage("demo", pair[0]), uvGitPackage("demo", pair[1]))))
		if result.Malformed || result.Unchecked == 0 {
			t.Errorf("%s and %s: %+v, want unchecked", pair[0], pair[1], result)
		}
	}
	if result := parseUV([]byte(uvLock(uvGitPackage("demo", "file:/repo"),
		uvGitPackage("demo", "file:///other")))); result.Malformed || len(result.Entries) != 2 {
		t.Errorf("two repositories: %+v, want two rows", result)
	}
	dependent := "[[package]]\nname = \"app\"\nversion = \"1.0\"\n" +
		"source = { registry = \"https://pypi.org/simple\" }\ndependencies = [{ name = \"demo\", " +
		"source = { git = \"file:/repo#" + uvCommit40 + "\" } }]\n\n"
	if result := parseUV([]byte(uvLock(dependent, uvGitPackage("demo", "file:///repo")))); result.Malformed {
		t.Errorf("a dependency spelling file:/repo: %+v, want read", result)
	}
}

// TestUVUnrelatedGitURLKeepsRefusal: a dependency that names no package is refused whatever git
// URL another package has, and is unchecked only when an unserialized git URL may be the one it
// names.
func TestUVUnrelatedGitURLKeepsRefusal(t *testing.T) {
	missing := "[[package]]\nname = \"demo\"\nversion = \"1.0\"\n" +
		"source = { registry = \"https://pypi.org/simple\" }\ndependencies = [{ name = \"missing\" }]\n\n"
	unserialized := uvGitPackage("other", "https://bücher.example/repo")
	if result := parseUV([]byte(uvLock(missing, unserialized))); !result.Malformed {
		t.Errorf("unrelated git URL: %+v, want malformed", result)
	}
	named := "[[package]]\nname = \"demo\"\nversion = \"1.0\"\n" +
		"source = { registry = \"https://pypi.org/simple\" }\ndependencies = [{ name = \"other\", " +
		"version = \"1.0\", source = { git = \"https://b\u00fccher.example/Repo#" + uvCommit40 +
		"\" } }]\n\n"
	if result := parseUV([]byte(uvLock(named, unserialized, uvGitPackage("other",
		"https://example.com/repo")))); result.Malformed || result.Unchecked == 0 {
		t.Errorf("dependency on an unserialized git URL: %+v, want unchecked", result)
	}
}

// TestPoetryLegacyDependencyStructure: Poetry's `locked_repository` calls `.items()` on each
// package's `dependencies` and on a non-empty `extras`, for every lock-version, so another type
// is malformed.
func TestPoetryLegacyDependencyStructure(t *testing.T) {
	for extra, wantMalformed := range map[string]bool{
		"dependencies = 42":                    true,
		"dependencies = []":                    true,
		"dependencies = {idna = \">=3\"}":      false,
		"extras = 42":                          true,
		"extras = []":                          false,
		"extras = {socks = [\"PySocks\"]}":     false,
		"[package.dependencies]\nidna = \"*\"": false,
	} {
		for _, version := range []string{"2.0", "2.1"} {
			result := parsePoetry([]byte(poetryLock(version,
				poetryPackage("demo", "1.0", `groups = ["main"]`, "files = []", extra))))
			if result.Malformed != wantMalformed {
				t.Errorf("%s %q: malformed %v, want %v", version, extra, result.Malformed, wantMalformed)
			}
		}
	}
	for top, wantMalformed := range map[string]bool{"extras = 1\n": true, "extras = [1]\n": true,
		"extras = [\"a\"]\n": false, "[extras]\na = []\n": false} {
		result := parsePoetry([]byte(top + poetryLock("2.1",
			poetryPackage("demo", "1.0", `groups = ["main"]`, "files = []"))))
		if result.Malformed != wantMalformed {
			t.Errorf("top-level %q: malformed %v, want %v", top, result.Malformed, wantMalformed)
		}
	}
}

// TestPoetryPythonVersionsRound14: `<>` is equality in `parse_single_constraint`, and a number of
// more than 640 digits depends on the Python that runs Poetry and its digit limit.
func TestPoetryPythonVersionsRound14(t *testing.T) {
	for constraint, want := range map[string]string{
		"<>3.8,==3.8":                     "read",
		"<>3.8,=3.8":                      "read",
		"<>3.8, !=3.8":                    "malformed",
		"~2.7, ~3.8":                      "unchecked",
		"==3.8.*, ==3.9.*":                "unchecked",
		"~2.7 || ~3.8":                    "read",
		"^3.8, ^4.0":                      "unchecked",
		"~3.8, ~3.10":                     "unchecked",
		">=3.8.*, <=3.7.*":                "malformed",
		"<>3.8, <>3.9":                    "malformed",
		"<>3.8, >=3.8, <=3.8":             "read",
		">=3." + strings.Repeat("0", 641): "unchecked",
		"<>3.8,==3.9":                     "malformed",
		"<>3.8.*,>=3.8,<3.9":              "unchecked",
		">=1" + strings.Repeat("1", 4301): "unchecked",
		">=3.9":                           "read",
	} {
		table := strings.Replace(poetryPackage("demo", "1.0", `groups = ["main"]`, "files = []"),
			`python-versions = ">=3.9"`, `python-versions = "`+constraint+`"`, 1)
		result := parsePoetry([]byte(poetryLock("2.1", table)))
		got := "read"
		switch {
		case result.Malformed:
			got = "malformed"
		case result.Unchecked > 0:
			got = "unchecked"
		}
		if got != want {
			t.Errorf("%.40q: %s, want %s", constraint, got, want)
		}
	}
}

// TestPoetryEmptinessIsBounded: a python-versions constraint with thousands of exclusions is
// decided with bounded allocation, or is unchecked past the check's budget.
func TestPoetryEmptinessIsBounded(t *testing.T) {
	for _, testCase := range []struct {
		constraint, want string
	}{
		{">=1,<=2" + strings.Repeat(",!=1.1", 4000), "read"},
		{">=1,<=1" + strings.Repeat(",!=1", 4000), "malformed"},
		{">=1,<=1.0.0.1" + strings.Repeat(",!=1.0.0.1", 2000) + ",!=1", "read"},
		{">=1,<=1.0.5000,!=1.*" + distinct(",!=1.0.%d", 4000), "malformed"},
		{">=1,<1.6000" + distinct(",!=1.%d.*", 6000), "unchecked"},
		{">=1,<1.3000" + distinct(",!=1.%d.*", 3000), "malformed"},
		{">=1, <=2, !=1.*, !=2" + strings.Repeat(", !=1", 2000), "malformed"},
		{">=0, <=9" + strings.Repeat(", !=1", 5000), "read"},
	} {
		var before, after runtime.MemStats
		runtime.GC()
		runtime.ReadMemStats(&before)
		budget := int64(poetryEmptinessBudget)
		ok, unchecked := poetryPythonConstraint(testCase.constraint, &budget, true)
		runtime.ReadMemStats(&after)
		got := "read"
		switch {
		case !ok:
			got = "malformed"
		case unchecked:
			got = "unchecked"
		}
		if got != testCase.want {
			t.Errorf("%.30s: %s, want %s", testCase.constraint, got, testCase.want)
		}
		allocated := after.TotalAlloc - before.TotalAlloc
		if !raceEnabled && allocated > 8<<20 {
			t.Errorf("%.30s: allocated %d MiB, want at most 8", testCase.constraint, allocated>>20)
		}
		t.Logf("%.30s: %d KiB", testCase.constraint, allocated>>10)
	}
}

// TestPipenvHashesNull: pipenv joins an index package's `hashes` when the key is present, so null
// or a null item fails the requirement, and the package is dropped, while a repository package
// never reads them.
func TestPipenvHashesNull(t *testing.T) {
	for hashes, wantListed := range map[string]bool{
		`, "hashes": null`:   false,
		`, "hashes": [null]`: false,
		`, "hashes": []`:     true,
		``:                   true,
	} {
		// A valid sibling stays listed, so a dropped package is not a file read as malformed
		// (CodeRabbit).
		body := pipfileLock(`"pipfile-spec": 6, `,
			`, "default": {"demo": {"version": "==1.0", "index": "pypi"`+hashes+`}, `+
				`"sibling": {"version": "==2.0", "index": "pypi"}}`)
		result := parsePipenv([]byte(body))
		entries := byName(result)
		_, listed := entries["demo@1.0"]
		_, siblingListed := entries["sibling@2.0"]
		wantDropped := 0
		if !wantListed {
			wantDropped = 1
		}
		if listed != wantListed || !siblingListed || result.Malformed || result.Dropped != wantDropped {
			t.Errorf("%q: listed %v, sibling listed %v, %+v, want listed %v and %d dropped",
				hashes, listed, siblingListed, result, wantListed, wantDropped)
		}
	}
	body := pipfileLock(`"pipfile-spec": 6, `, `, "default": {"demo": {"version": "==1.0", `+
		`"git": "https://github.com/o/r.git", "ref": "abc", "hashes": null}}`)
	if _, listed := byName(parsePipenv([]byte(body)))["demo@1.0"]; !listed {
		t.Errorf("a git package with null hashes was not listed")
	}
}

// TestPipenvSourceVariables: pipenv expands environment variables in a source URL, so one whose
// scheme is not written out has no known kind, while a written scheme keeps its kind.
func TestPipenvSourceVariables(t *testing.T) {
	for location, wantKind := range map[string]string{
		"${PACKAGE_INDEX}":                     "",
		"$INDEX/simple":                        "",
		"https://${HOST}/simple":               kindRemote,
		"file:///srv/${NAME}":                  kindLocal,
		"https://pypi.corp.example.com/simple": kindRemote,
	} {
		body := `{"_meta": {"hash": {}, "requires": {}, "pipfile-spec": 6, "sources": [{"name": "only", "url": "` + location +
			`"}]}, "default": {"demo": {"version": "==1.0", "index": "only"}}}`
		result := parsePipenv([]byte(body))
		entry, listed := byName(result)["demo@1.0"]
		if !listed || entry.Kind != wantKind {
			t.Errorf("%s: listed %v, kind %q, want %q", location, listed, entry.Kind, wantKind)
		}
	}
}

// distinct is count copies of format, each with its own number.
func distinct(format string, count int) string {
	var built strings.Builder
	for index := range count {
		fmt.Fprintf(&built, format, index)
	}
	return built.String()
}

// TestVersionsAreASCII: Go's `(?i)` matches the Kelvin sign and the long s to ASCII letters, which
// no reported version and no version uv reads has.
func TestVersionsAreASCII(t *testing.T) {
	for version, want := range map[string]bool{"2.32.3+K": true, "2.32.3+K": false,
		"1.0.poſt1": false, "1.0.post1": true} {
		if got := validVersion(version); got != want {
			t.Errorf("validVersion(%q) = %v, want %v", version, got, want)
		}
		if got := uvPEP440(version); got != want {
			t.Errorf("uvPEP440(%q) = %v, want %v", version, got, want)
		}
	}
}

// TestPipenvNoVersionSourceKeys: pipenv selects a package's source by which keys are present, so
// an entry with no version is skipped without a count only when the value of the key it selects
// names a source, and is dropped when that value is empty or null, whatever a later key says.
func TestPipenvNoVersionSourceKeys(t *testing.T) {
	for entry, wantDropped := range map[string]bool{
		`{"git": ""}`:   true,
		`{"git": null}`: true,
		`{"file": ""}`:  true,
		`{"path": ""}`:  true,
		`{"git": null, "hg": "https://example.com/r"}`: true,
		`{"git": "", "path": "./local"}`:               true,
		`{"file": "", "path": "./local"}`:              true,
		`{"path": "./local"}`:                          false,
		`{"git": "https://example.com/r.git"}`:         false,
		`{"index": "pypi"}`:                            true,
	} {
		result := parsePipenv([]byte(pipfileLock(`"pipfile-spec": 6, `, `, "default": {"demo": `+entry+`}`)))
		if dropped := result.Dropped > 0; dropped != wantDropped || len(result.Entries) != 0 {
			t.Errorf("%s: %+v, want dropped %v and no rows", entry, result, wantDropped)
		}
	}
}

// TestUVUnresolvedRootEdge: a root dependency that names no package only as this table compares a
// git URL it does not serialize may name a package of its name, so that package's relationship
// is withheld and counted rather than reported as indirect.
func TestUVUnresolvedRootEdge(t *testing.T) {
	root := "[[package]]\nname = \"app\"\nversion = \"0.1.0\"\nsource = { editable = \".\" }\n" +
		"dependencies = [{ name = \"demo\", source = { git = \"https://exämple.com/repo#" +
		uvCommit40 + "\" } }, { name = \"idna\" }]\n\n"
	result := parseUV([]byte(uvLock(root, uvGitPackage("demo", "https://xn--exmple-cua.com/repo"),
		uvRegistry("idna", "3.10"), uvRegistry("other", "1.0"))))
	entries := byName(result)
	// demo must still be listed, so a dropped row's zero value cannot pass (CodeRabbit).
	if demo, listed := entries["demo@1.0"]; !listed || demo.Relationship != "" || result.DroppedValues == 0 {
		t.Errorf("demo: %+v (listed %v), %d dropped values, want listed with no relationship and a dropped value",
			demo, listed, result.DroppedValues)
	}
	if entries["idna@3.10"].Relationship != relationshipDirectRoot ||
		entries["other@1.0"].Relationship != relationshipIndirect {
		t.Errorf("idna %q, other %q, want direct_root and indirect",
			entries["idna@3.10"].Relationship, entries["other@1.0"].Relationship)
	}
}

// TestHashKeyIsComplete: two hash lists that share the reported first maxHashesPerEntry hashes
// and differ after them are different artifacts.
func TestHashKeyIsComplete(t *testing.T) {
	var shared []string
	for index := range maxHashesPerEntry {
		shared = append(shared, fmt.Sprintf("sha256:%064x", index))
	}
	first := checkHashes(append(slices.Clone(shared), fmt.Sprintf("sha256:%064x", 5000)))
	second := checkHashes(append(slices.Clone(shared), fmt.Sprintf("sha256:%064x", 6000)))
	if first.key == second.key || len(first.values) != maxHashesPerEntry || !first.dropped {
		t.Errorf("keys equal %v, %d values, dropped %v, want different keys, the cap and dropped",
			first.key == second.key, len(first.values), first.dropped)
	}
}

// TestPoetryMainGroupCase: Poetry canonicalizes group names, so `Main` is the main group.
func TestPoetryMainGroupCase(t *testing.T) {
	for groups, want := range map[string]string{`groups = ["Main"]`: dependencyTypeProd,
		`groups = ["MAIN", "dev"]`: dependencyTypeProd, `groups = ["dev"]`: dependencyTypeDev} {
		result := parsePoetry([]byte(poetryLock("2.1", poetryPackage("demo", "1.0", groups, "files = []"))))
		if len(result.Entries) != 1 || result.Entries[0].DependencyType != want {
			t.Errorf("%s: %+v, want %s", groups, result.Entries, want)
		}
	}
}

// TestPoetryEmptinessBudgetIsShared: the emptiness budget is shared by every branch and package
// of a file, so repeating an expensive branch costs no more than the budget.
func TestPoetryEmptinessBudgetIsShared(t *testing.T) {
	branch := ">=1,<1.5500" + distinct(",!=1.%d.*", 5500)
	constraint := strings.Repeat(branch+" || ", 20) + branch
	start := time.Now()
	table := strings.Replace(poetryPackage("demo", "1.0", `groups = ["main"]`, "files = []"),
		`python-versions = ">=3.9"`, `python-versions = "`+constraint+`"`, 1)
	result := parsePoetry([]byte(poetryLock("2.1", table, strings.Replace(table, "demo", "demo2", 1))))
	checkElapsed(t, "the file", start)
	if result.Malformed || result.Unchecked == 0 {
		t.Errorf("%+v, want read and unchecked past the budget", result)
	}
}

// TestUVSelectiveRequirementWithSource: a manifest requirement with a source among several
// packages of its name is withheld for each of them, as its marker or source may select any.
func TestUVSelectiveRequirementWithSource(t *testing.T) {
	manifest := "[manifest]\nrequirements = [{ name = \"demo\", marker = \"sys_platform == 'linux'\", " +
		"git = \"https://example.com/a\" }]\n\n"
	result := parseUV([]byte(uvLock(manifest, uvGitPackage("demo", "https://example.com/a"),
		strings.Replace(uvGitPackage("demo", "https://example.com/b"), "1.0", "2.0", 1))))
	// The requirement withholds attribution, not the locked packages.
	for _, pin := range []string{"demo@1.0", "demo@2.0"} {
		if _, listed := byName(result)[pin]; !listed {
			t.Errorf("%s not listed: %+v", pin, result)
		}
	}
	for _, entry := range result.Entries {
		if entry.Relationship == relationshipDirectRoot {
			t.Errorf("%s@%s: direct_root from a requirement that may not select it", entry.Name, entry.Version)
		}
	}
	if result.Malformed || result.DroppedValues == 0 {
		t.Errorf("%+v, want read with the declaration withheld", result)
	}
}

// TestUVGitPathStartsWithEmptySegment: rust-url writes `/.` before a path that starts with `//`
// in a URL with no host, so `ssh:/a/..//b` and `ssh://b` are two URLs, and a `file` path that
// starts with `//`, or has a Windows drive letter, after its dot segments are removed is written
// in other ways. Each is outside the allowlist, so it is flagged, not decided.
func TestUVGitPathStartsWithEmptySegment(t *testing.T) {
	root := func(location string) string {
		return "[[package]]\nname = \"app\"\nversion = \"0.1.0\"\nsource = { editable = \".\" }\n" +
			"dependencies = [{ name = \"demo\", version = \"1.0\", source = { git = \"" + location +
			"#" + uvCommit40 + "\" } }]\n\n"
	}
	for name, testCase := range map[string]struct {
		lock, want string
	}{
		"ssh dependency":         {uvLock(root("ssh:/a/..//b"), uvGitPackage("demo", "ssh://b")), "unchecked"},
		"ssh dependency, /.":     {uvLock(root("ssh:/a/..//b"), uvGitPackage("demo", "ssh:/.//b")), "unchecked"},
		"ssh packages":           {uvLock(uvGitPackage("demo", "ssh://b"), uvGitPackage("demo", "ssh:/.//b")), "unchecked"},
		"file packages":          {uvLock(uvGitPackage("demo", "file:///b"), uvGitPackage("demo", "file:///a/..//b")), "unchecked"},
		"file dependency":        {uvLock(root("file:///a/..//b"), uvGitPackage("demo", "file:///b")), "unchecked"},
		"file dependency, /.":    {uvLock(root("file:/.//b"), uvGitPackage("demo", "file:///b")), "unchecked"},
		"drive letter after ..":  {uvLock(root("file:///a/../C|/x"), uvGitPackage("demo", "file:///C:/x")), "unchecked"},
		"drive letter before ..": {uvLock(root("file:///a/../C:/../x"), uvGitPackage("demo", "file:///x")), "unchecked"},
	} {
		result := parseUV([]byte(testCase.lock))
		got := "read"
		switch {
		case result.Malformed:
			got = "malformed"
		case result.Unchecked > 0:
			got = "unchecked"
		}
		if got != testCase.want {
			t.Errorf("%s: %s %+v, want %s", name, got, result, testCase.want)
		}
		if name == "ssh packages" && len(result.Entries) != 2 {
			t.Errorf("%s: %d rows, want 2", name, len(result.Entries))
		}
	}
}

// TestUVInvalidDependencyBesideUnserializedGit: a dependency uv refuses whatever a git URL
// serializes to is malformed even when its name has a git URL this table does not serialize.
func TestUVInvalidDependencyBesideUnserializedGit(t *testing.T) {
	root := func(dependency string) string {
		return "[[package]]\nname = \"app\"\nversion = \"0.1.0\"\nsource = { editable = \".\" }\n" +
			"dependencies = [" + dependency + "]\n\n"
	}
	unserialized := uvGitPackage("demo", "https://127.0.0.1/o/r")
	registry := "[[package]]\nname = \"demo\"\nversion = \"2.0\"\n" +
		"source = { registry = \"https://pypi.org/simple\" }\n\n"
	for name, lock := range map[string]string{
		"ambiguous": uvLock(root(`{ name = "demo" }`), unserialized, registry),
		"registry source": uvLock(root(`{ name = "demo", version = "1.0", `+
			`source = { registry = "https://pypi.org/simple" } }`), unserialized),
		"inherited source": uvLock(root(`{ name = "demo", version = "2.0" }`), unserialized),
	} {
		if result := parseUV([]byte(lock)); !result.Malformed {
			t.Errorf("%s: %+v, want malformed", name, result)
		}
	}
}

// TestPipenvRepositoryHashesUnread: pipenv's `requirement_from_lockfile` returns for a
// repository, file or path package before it reads `hashes`, so a value in any form never
// drops the package, and hashes_recorded reports that the file has them.
func TestPipenvRepositoryHashesUnread(t *testing.T) {
	hash := "sha256:" + strings.Repeat("a", 64)
	for _, fields := range []string{
		`"git": "https://github.com/o/r.git", "ref": "` + uvCommit40 + `", "hashes": ["` + hash + `"]`,
		`"file": "https://example.com/demo-1.0.whl", "hashes": ["bad"]`,
		`"path": "./demo", "hashes": {"a": 1}`,
		`"git": "https://github.com/o/r.git", "ref": "` + uvCommit40 + `", "hashes": 123`,
	} {
		body := pipfileLock(`"pipfile-spec": 6, `, `, "default": {"demo": {"version": "==1.0", `+
			fields+`}}`)
		result := parsePipenv([]byte(body))
		entry, listed := byName(result)["demo@1.0"]
		if !listed || !entry.HashesRecorded || result.Dropped != 0 {
			t.Errorf("%s: listed %v %+v, want listed with hashes recorded", fields, listed, result)
		}
	}
}

// TestPoetryEmptinessGeminiInput: 136 branches that each cost just under the budget are decided
// in bounded time across the file.
func TestPoetryEmptinessGeminiInput(t *testing.T) {
	branch := ">=0,<4701" + distinct(",!=%d.*", 4701)[len(",!=0.*"):] + ",!=0.*" +
		distinct(",!=0.%d", 2351)[len(",!=0.0"):]
	constraint := strings.Repeat(branch+" || ", 135) + branch
	start := time.Now()
	budget := int64(poetryEmptinessBudget)
	ok, unchecked := poetryPythonConstraint(constraint, &budget, true)
	checkElapsed(t, "the constraint", start)
	if !ok || !unchecked {
		t.Errorf("ok %v unchecked %v, want read and unchecked", ok, unchecked)
	}
}

// TestPoetryEmptinessLongReleases: a long release of zeros before a 1 bounds below many short
// releases, and many short spellings of an excluded 0, cost time linear in the
// constraint, both before and outside the budget, as releases are compared without trailing zeros.
func TestPoetryEmptinessLongReleases(t *testing.T) {
	long := ">=" + strings.Repeat("0.", 100000) + "1"
	// 40,000 distinct spellings of 0, each of 17 numbers 0 or 00.
	var spellings strings.Builder
	for count := range 40000 {
		spellings.WriteString(",!=")
		for bit := range 16 {
			spellings.WriteString(map[bool]string{false: "0.", true: "00."}[count>>bit&1 == 1])
		}
		spellings.WriteString("0")
	}
	for name, constraint := range map[string]string{
		"bounds":     long + strings.Repeat(",>=0", 40000),
		"exclusions": long + ",<2" + spellings.String(),
	} {
		start := time.Now()
		budget := int64(poetryEmptinessBudget)
		ok, unchecked := poetryPythonConstraint(constraint, &budget, true)
		checkElapsed(t, name, start)
		if !ok || unchecked {
			t.Errorf("%s: ok %v unchecked %v, want read", name, ok, unchecked)
		}
	}
}

// TestPoetryOrderedWildcard: `parse_single_constraint` reads `>=3.8.*` as `>=3.8`, as the ordered
// operators come before the wildcard in BASIC_CONSTRAINT's branch, so `>=3.8.*,<3.8` is empty.
func TestPoetryOrderedWildcard(t *testing.T) {
	for constraint, want := range map[string]string{">=3.8.*,<3.8": "empty", ">=3.8.*,<3.9": "read",
		"<3.8.*,>=3.8": "empty", ">3.8.*,<=3.8": "empty", "<=3.8.*,>=3.8": "read",
		"==3.8.*,<3.8": "unchecked"} {
		budget := int64(poetryEmptinessBudget)
		ok, unchecked := poetryPythonConstraint(constraint, &budget, true)
		got := map[bool]string{true: "read", false: "empty"}[ok]
		if ok && unchecked {
			got = "unchecked"
		}
		if got != want {
			t.Errorf("%s: %s, want %s", constraint, got, want)
		}
	}
}

// TestPoetryLongNumberOnlyInVersions: a run of more than 640 digits is unchecked in a comparison
// `SingleMarker` reads as a version, where `int` reads it, and read in a string comparison.
func TestPoetryLongNumberOnlyInVersions(t *testing.T) {
	digits := strings.Repeat("1", 641)
	nines, ones := strings.Repeat("9", 640), strings.Repeat("1", 640)
	for marker, wantUnchecked := range map[string]bool{
		`os_name == "` + digits + `"`:          false,
		`python_version == "3.` + digits + `"`: true,
		`platform_release == "` + digits + `"`: true,
		// poetry-core may add one to a release number, as for the upper bound of `~=` or `^`,
		// and a number of 640 nines then has 641 digits, so it is flagged with any operator.
		`python_version <= "3.` + nines + `"`: true,
		`python_version <= "3.` + ones + `"`:  false,
		`python_version ~= "` + nines + `.0"`: true,
	} {
		ok, unchecked := poetryMarker(marker)
		if !ok || unchecked != wantUnchecked {
			t.Errorf("%.40s: ok %v unchecked %v, want unchecked %v", marker, ok, unchecked,
				wantUnchecked)
		}
	}
	// The count is compared exactly, so two unchecked values for the supported constraint fail
	// (CodeRabbit).
	for constraint, wantUnchecked := range map[string]int{"^" + nines: 1, ">=" + ones: 0} {
		result := parsePoetry([]byte(poetryLock("2.1", strings.Replace(poetryPackage("foo", "1.0",
			`groups = ["main"]`, `files = []`), `">=3.9"`, `"`+constraint+`"`, 1))))
		if result.Malformed || len(result.Entries) != 1 || result.Unchecked != wantUnchecked {
			t.Errorf("python-versions %.12s...: malformed %v unchecked %d, want %d",
				constraint, result.Malformed, result.Unchecked, wantUnchecked)
		}
	}
}

// TestUVRequirementIndexURL: a registry requirement's `index` is a URL rust-url parses, so one
// with no scheme fails every form and the file, and one whose parse this table does not decide is
// unchecked.
func TestUVRequirementIndexURL(t *testing.T) {
	for index, want := range map[string]string{
		"not a url":                  "malformed",
		"":                           "malformed",
		"https://example.com/simple": "read",
		"foo:bar":                    "unchecked",
		"https://xn--/simple":        "unchecked",
		"./simple":                   "malformed",
		"https://256.0.0.1/simple":   "unchecked",
		"https://xn--a--/simple":     "unchecked",
		"https://example.com#top":    "unchecked",
		"https://example.com/s#top":  "read",
	} {
		manifest := "[manifest]\nrequirements = [{ name = \"idna\", index = \"" + index + "\" }]\n\n"
		if got := uvVerdict(parseUV([]byte(uvLock(manifest, uvRegistry("idna", "3.10"))))); got != want {
			t.Errorf("%q: %s, want %s", index, got, want)
		}
		metadata := "[package.metadata]\nrequires-dist = [{ name = \"x\", index = \"" + index + "\" }]\n\n"
		if got := uvVerdict(parseUV([]byte(uvLock(uvRegistry("idna", "3.10"), metadata)))); got != want {
			t.Errorf("%q in requires-dist: %s, want %s", index, got, want)
		}
	}
}

// uvVerdict is how a uv.lock is read: malformed, unsupported, past a limit, a number unreadable,
// read with nothing listed, unchecked, or read with its packages listed.
func uvVerdict(result parseResult) string {
	switch {
	case result.Malformed:
		return "malformed"
	case result.Unsupported:
		return "unsupported"
	case result.TooManyValues:
		return "too_many_values"
	case result.NumberUnreadable:
		return "number_unreadable"
	case len(result.Entries) == 0:
		return "nothing listed"
	case result.Unchecked > 0:
		return "unchecked"
	}
	return "read"
}

// TestUVRequirementConflict: a registry requirement's `conflict` is a `ConflictItem`, a table of a
// package name and at most one of an extra or a group name with no other key, and uv refuses the
// file when it is not one.
func TestUVRequirementConflict(t *testing.T) {
	for conflict, want := range map[string]string{
		`123`:                      "malformed",
		`{ package = "bad name" }`: "malformed",
		`{ package = "idna", extra = "a", group = "b" }`: "malformed",
		`{ package = "idna", bogus = "x" }`:              "malformed",
		`{ extra = "a" }`:                                "malformed",
		`{ package = "idna", extra = "a" }`:              "read",
		`{ package = "idna" }`:                           "read",
	} {
		manifest := "[manifest]\nrequirements = [{ name = \"idna\", conflict = " + conflict + " }]\n\n"
		if got := uvVerdict(parseUV([]byte(uvLock(manifest, uvRegistry("idna", "3.10"))))); got != want {
			t.Errorf("%s: %s, want %s", conflict, got, want)
		}
	}
}

// TestUVSourceHostUnsure: uv parses a package's or a dependency's git source with rust-url when it
// reads the file, and a package's url source when it installs it, so a host whose reading depends
// on rust-url's domain checks is counted as unchecked, and so is a url source's host rust-url
// refuses. A `file:` URL has a host only after `//`, so a path's first part is not one.
func TestUVSourceHostUnsure(t *testing.T) {
	versioned := func(source string) string {
		return "[[package]]\nname = \"foo\"\nversion = \"1.0\"\nsource = " + source + "\n\n"
	}
	for name, testCase := range map[string]struct {
		lock string
		want int
	}{
		"git xn-- host": {versioned(`{ git = "file://xn--a--/repo.git#` + uvCommit40 + `" }`), 1},
		"git versionless": {"[[package]]\nname = \"foo\"\nsource = { git = \"https://xn--a--/r.git#" +
			uvCommit40 + "\" }\n\n", 1},
		"git file path":    {versioned(`{ git = "file:///my%20dir/repo.git#` + uvCommit40 + `" }`), 0},
		"url refused host": {versioned(`{ url = "file://256.0.0.1/foo-1.0.whl" }`), 1},
		"url xn-- host":    {versioned(`{ url = "file://xn--a--/foo-1.0.whl" }`), 1},
		"url file path":    {versioned(`{ url = "file:///xn--dir/foo-1.0.whl" }`), 0},
		"git dependency": {"[[package]]\nname = \"app\"\nversion = \"0.1.0\"\nsource = { editable = " +
			"\".\" }\ndependencies = [{ name = \"foo\", source = { git = \"file://xn--a--/repo.git#" +
			uvCommit40 + "\" } }]\n\n" + versioned(`{ git = "file://xn--a--/repo.git#`+uvCommit40+`" }`), 2},
	} {
		result := parseUV([]byte(uvLock(testCase.lock)))
		if result.Malformed || result.Unchecked != testCase.want {
			t.Errorf("%s: %+v, want %d unchecked", name, result, testCase.want)
		}
	}
	for location, want := range map[string]string{
		"file:///my%20dir/repo.git":  "read",
		"file:///xn--dir/repo.git":   "read",
		"file:/xn--dir/repo.git":     "unchecked",
		"file://C:/xn--dir/repo.git": "unchecked",
		"file://xn--a--/repo.git":    "unchecked",
	} {
		manifest := "[manifest]\nrequirements = [{ name = \"idna\", git = \"" + location + "\" }]\n\n"
		if got := uvVerdict(parseUV([]byte(uvLock(manifest, uvRegistry("idna", "3.10"))))); got != want {
			t.Errorf("%s: %s, want %s", location, got, want)
		}
	}
}

// TestPoetryGitHostAsParsed: Poetry rewrites a git source's URL as `ParsedUrl.parse` reads it, so
// a URL outside the allowlist, such as `https://example.com`, whose host its patterns read as
// `example.c`, is withheld and counted as unchecked.
func TestPoetryGitHostAsParsed(t *testing.T) {
	for location, want := range map[string]string{"https://example.com": "",
		"https://github.com/o/r.git": "github.com", "git@github.com:o/r.git": "github.com"} {
		source := poetryPackage("demo", "1.0", "files = []", "[package.source]\ntype = \"git\"\n"+
			"url = \""+location+"\"\nresolved_reference = \""+strings.Repeat("a", 40)+"\"")
		result := parsePoetry([]byte(poetryLock("2.0", source)))
		if len(result.Entries) != 1 || result.Entries[0].Host != want ||
			(want == "") != (result.Unchecked > 0) {
			t.Errorf("%s: %+v, want host %q", location, result, want)
		}
	}
}

// TestUVInheritedSourceHashedOnce: many edges to one package with a long source cost time linear
// in the file, as a package's source is compared by a number, not hashed for each edge.
func TestUVInheritedSourceHashedOnce(t *testing.T) {
	var built strings.Builder
	built.WriteString("[[package]]\nname = \"app\"\nversion = \"0.1.0\"\nsource = { editable = \".\" }\ndependencies = [\n")
	for index := range 10000 {
		built.WriteString("{ name = \"idna\", extra = [\"e" + strconv.Itoa(index) + "\"] },\n")
	}
	built.WriteString("]\n\n[[package]]\nname = \"idna\"\nversion = \"3.10\"\nsource = { registry = " +
		"\"https://example.com/" + strings.Repeat("a", 4<<20) + "\" }\n\n")
	start := time.Now()
	result := parseUV([]byte(uvLock(built.String())))
	checkElapsed(t, "the file", start)
	if result.Malformed || len(result.Entries) != 1 {
		t.Errorf("result: %+v, want idna", result.Entries)
	}
}

// TestPoetryConstraintModes: `parse_constraint`, which a dependency's `python` and an extra's
// requirement are read with, lets pre-releases through where `parse_marker_version_constraint`,
// for `python-versions`, does not, so `!=1.*` and `!=2` beside `<=2` leave `2.dev0`, and an
// emptiness an exclusion decides is undecided there. One the bounds alone decide is empty in both.
func TestPoetryConstraintModes(t *testing.T) {
	for _, testCase := range []struct {
		constraint string
		marker     bool
		want       string
	}{
		{">=1, <=2, !=1.*, !=2", true, "empty"},
		{">=1, <=2, !=1.*, !=2", false, "unchecked"},
		{">=3.8,<3.8", false, "empty"},
		{">3.8,<=3.8", false, "empty"},
		{">=3.8,<3.9,!=3.8.1", false, "read"},
	} {
		budget := int64(poetryEmptinessBudget)
		ok, unchecked := poetryPythonConstraint(testCase.constraint, &budget, testCase.marker)
		got := map[bool]string{true: "read", false: "empty"}[ok]
		if ok && unchecked {
			got = "unchecked"
		}
		if got != testCase.want {
			t.Errorf("%s (marker %v): %s, want %s", testCase.constraint, testCase.marker, got,
				testCase.want)
		}
	}
}

// TestPoetryGitSourceURL: a git source's URL in the allowlist is reported, and another, which
// `PackageSpecification` may refuse or read with another host, is counted as unchecked.
func TestPoetryGitSourceURL(t *testing.T) {
	for location, want := range map[string]string{"https://github.com/o/r.git": "read",
		"git@github.com:repo": "unchecked", "https://example.com/o/r x": "unchecked",
		"https://example.com/o/r\u00e9": "unchecked"} {
		source := poetryPackage("demo", "1.0", "files = []", "[package.source]\ntype = \"git\"\n"+
			"url = \""+location+"\"\nreference = \"main\"\nresolved_reference = \""+
			strings.Repeat("a", 40)+"\"")
		result := parsePoetry([]byte(poetryLock("2.0", source)))
		got := "read"
		switch {
		case result.Malformed:
			got = "malformed"
		case result.Unchecked > 0:
			got = "unchecked"
		}
		if got != want {
			t.Errorf("%s: %s %+v, want %s", location, got, result, want)
		}
	}
}

// TestPoetryURLAndOtherSourceLocations: a `url` or `legacy` source is remote with its host only at
// an http or https URL in the allowlist, as Poetry downloads a `url` source with requests and
// never clones it, and any other URL, git-like ones included, has neither kind nor host and is
// counted as unchecked. A source of a type Poetry looks up by its reference has neither kind nor
// host, and its location and kinds are each counted in values_dropped (Gemini, Grok).
func TestPoetryURLAndOtherSourceLocations(t *testing.T) {
	source := func(kind, location string) string {
		return poetryPackage("demo", "1.0", `groups = ["main"]`, "files = []", "[package.source]\ntype = \""+kind+
			"\"\nurl = \""+location+"\"\nreference = \"corp\"")
	}
	for name, testCase := range map[string]struct {
		lock               string
		kind, host         string
		unchecked, dropped int
	}{
		"url https":        {source("url", "https://files.example.com/demo-1.0.tar.gz"), kindRemote, "files.example.com", 0, 0},
		"url git+https":    {source("url", "git+https://example.com/demo-1.0.tar.gz"), "", "", 1, 0},
		"url ssh":          {source("url", "ssh://git@example.com/demo-1.0.tar.gz"), "", "", 1, 0},
		"url scp-like":     {source("url", "git@example.com:demo-1.0.tar.gz"), "", "", 1, 0},
		"legacy https":     {source("legacy", "https://pypi.corp.example.com/simple"), kindRemote, "pypi.corp.example.com", 0, 0},
		"legacy git+https": {source("legacy", "git+https://pypi.corp.example.com/simple"), "", "", 1, 0},
		"legacy ssh":       {source("legacy", "ssh://git@pypi.corp.example.com/simple"), "", "", 1, 0},
		"pypi type":        {source("pypi", "https://pypi.org/simple"), "", "", 0, 2},
		"svn type":         {source("svn", "https://svn.example.com/x"), "", "", 0, 2},
		"vcs type ssh":     {source("vcs", "ssh://git@example.com/demo.git"), "", "", 0, 2},
	} {
		result := parsePoetry([]byte(poetryLock("2.1", testCase.lock)))
		entry, listed := byName(result)["demo@1.0"]
		if !listed || entry.Kind != testCase.kind || entry.Host != testCase.host ||
			result.Unchecked != testCase.unchecked || result.DroppedValues != testCase.dropped {
			t.Errorf("%s: %+v, want kind %q, host %q, %d unchecked and %d dropped", name, result,
				testCase.kind, testCase.host, testCase.unchecked, testCase.dropped)
		}
	}
}

// TestPoetrySharedFileHashesWithheld: a lock-version 1.1 `file` source with no hash among its
// shared files has none whatever its name, one whose shared file lacks `file` fails Poetry's
// match, and one with a hash that is not a string may fail it, so it is unchecked.
func TestPoetrySharedFileHashesWithheld(t *testing.T) {
	source := poetryPackage("wheel", "1.0", `category = "main"`,
		"[package.source]\ntype = \"file\"\nurl = \"dist/wheel-1.0-py3-none-any.whl\"")
	for files, want := range map[string]string{
		`[{file = "wheel-1.0-py3-none-any.whl"}]`:                             "read",
		`[{hash = "` + sdistHash + `"}]`:                                      "malformed",
		`[{file = "other.whl", hash = 5}]`:                                    "unchecked",
		`[{file = "wheel-1.0-py3-none-any.whl", hash = "` + sdistHash + `"}]`: "dropped",
	} {
		result := parsePoetry([]byte(poetryLock("1.1", source) + "\n[metadata.files]\nwheel = " + files + "\n"))
		got := "read"
		switch {
		case result.Malformed:
			got = "malformed"
		case result.Unchecked > 0:
			got = "unchecked"
		// A file source has no artifact kinds to count, so a dropped value is its hashes.
		case result.DroppedValues > 0:
			got = "dropped"
		}
		if got != want {
			t.Errorf("%s: %s %+v, want %s", files, got, result, want)
		}
	}
}

// TestUVManifestGitRequirement: uv parses a manifest requirement's `git` string as a git URL
// (`TryFrom<RequirementSourceWire>`), with a commit fragment optional, and refuses the file when
// it does not.
func TestUVManifestGitRequirement(t *testing.T) {
	for git, wantMalformed := range map[string]bool{
		"not-a-url":                            true,
		"https://github.com/o/r":               false,
		"https://github.com/o/r#" + uvCommit40: false,
		"https://github.com/o/r#abc":           true,
		"ftp://github.com/o/r":                 true,
		"https://github.com/o/r?path=pkg.txt":  true,
		"https://github.com/o/r?rev=" + strings.Repeat("b", 40) + "#" + uvCommit40: true,
	} {
		manifest := "[manifest]\nrequirements = [{ name = \"demo\", git = \"" + git + "\" }]\n\n"
		result := parseUV([]byte(uvLock(manifest, uvGitPackage("demo", "https://github.com/o/r"))))
		if result.Malformed != wantMalformed {
			t.Errorf("%s: malformed %v, want %v", git, result.Malformed, wantMalformed)
		}
	}
}

// TestUVPreviewFeatures: uv reads `requires-preview-features` as a set of strings and refuses a
// file that names a preview it does not know or that is not enabled, which depends on its
// settings, so a file that names one is unchecked.
func TestUVPreviewFeatures(t *testing.T) {
	for value, want := range map[string]string{"": "read", "requires-preview-features = []\n": "read",
		"requires-preview-features = 1\n": "malformed", "requires-preview-features = [1]\n": "malformed",
		"requires-preview-features = [\"wheel-variants\"]\n": "unchecked"} {
		lock := strings.Replace(uvLock(uvRegistry("idna", "3.10")), "requires-python",
			value+"requires-python", 1)
		if got := uvVerdict(parseUV([]byte(lock))); got != want {
			t.Errorf("%q: %s, want %s", value, got, want)
		}
	}
}

// TestUVLockedVersionNormalizedOnce: a long locked version, which a short wheel version can
// equal, is normalized once for its package, not once for each wheel.
func TestUVLockedVersionNormalizedOnce(t *testing.T) {
	var built strings.Builder
	built.WriteString("[[package]]\nname = \"demo\"\nversion = \"1" + strings.Repeat(".0", 1<<18) +
		"\"\nsource = { registry = \"https://pypi.org/simple\" }\nwheels = [\n")
	for range 20000 {
		built.WriteString("{ url = \"https://files.example.com/demo-1-py3-none-any.whl\" },\n")
	}
	built.WriteString("]\n\n")
	start := time.Now()
	result := parseUV([]byte(uvLock(built.String())))
	checkElapsed(t, "the file", start)
	// The version passes the wheel check and is past the length this table reports, so the
	// package is dropped by the collector and not by a refusal or a budget.
	if result.Malformed || result.TooManyValues || result.Truncated || result.Dropped != 1 {
		t.Errorf("%+v, want the file read and the package dropped once", result)
	}
}

// TestUVFormValue: uv decodes a query pair as `form_urlencoded::parse` does, each `%` and two
// hexadecimal digits on its own and any other `%` as written, so an invalid escape before a valid
// one leaves the valid one decoded.
func TestUVFormValue(t *testing.T) {
	for location, want := range map[string]string{
		"https://github.com/o/r.git?path=a%zz/pkg%2ewhl": "unchecked",
		"https://github.com/o/r.git?path=pkg%2ewhl":      "read",
		"https://github.com/o/r.git?path=a%zz/pkg%2etxt": "malformed",
	} {
		manifest := "[manifest]\nrequirements = [{ name = \"idna\", git = \"" + location + "\" }]\n\n"
		if got := uvVerdict(parseUV([]byte(uvLock(manifest, uvRegistry("idna", "3.10"))))); got != want {
			t.Errorf("%s: %s, want %s", location, got, want)
		}
	}
	for part, want := range map[string]string{"a%zz/pkg%2ewhl": "a%zz/pkg.whl", "a+b": "a b",
		"%": "%", "%4": "%4", "%41%": "A%"} {
		if got := formValue(part); got != want {
			t.Errorf("formValue(%q) = %q, want %q", part, got, want)
		}
	}
}

// TestPoetrySharedFileHashRecorded: a lock-version 1.1 `file` source reports hashes_recorded only
// when a shared file of its path's name has a hash, and its hashes stay withheld and counted.
func TestPoetrySharedFileHashRecorded(t *testing.T) {
	source := poetryPackage("wheel", "1.0", `category = "main"`,
		"[package.source]\ntype = \"file\"\nurl = \"dist/wheel-1.0-py3-none-any.whl\"")
	for files, want := range map[string]bool{
		`[{file = "wheel-2.0-py3-none-any.whl", hash = "` + sdistHash + `"}]`: false,
		`[{file = "wheel-1.0-py3-none-any.whl", hash = "` + sdistHash + `"}]`: true,
	} {
		result := parsePoetry([]byte(poetryLock("1.1", source) + "\n[metadata.files]\nwheel = " +
			files + "\n"))
		entry, listed := byName(result)["wheel@1.0"]
		// A file source has no artifact kinds to count.
		if !listed || entry.HashesRecorded != want || result.DroppedValues != 1 {
			t.Errorf("%s: %+v, want recorded %v and one dropped value", files, result, want)
		}
	}
}

// TestPipenvPipArgsDecodedOnce: the first spelling's `pip_args` is read once, however many other
// spellings of the name share it.
func TestPipenvPipArgsDecodedOnce(t *testing.T) {
	if raceEnabled {
		t.Skip("the race detector allocates for itself")
	}
	var built strings.Builder
	built.WriteString(`{"_meta": {"hash": {}, "requires": {}, "pipfile-spec": 6, "sources": [{"name": "pypi", "url": ` +
		`"https://pypi.org/simple"}]}, "default": {"abcdefghijkl": {"version": "==1.0", ` +
		`"pip_args": [` + strings.Repeat(`"x",`, 1<<18) + `"x"]}`)
	// Each other capitalization of abcdefghijkl is another key of one name.
	for index := 1; index < 4096; index++ {
		spelled := []byte("abcdefghijkl")
		for position := range spelled {
			if index>>position&1 == 1 {
				spelled[position] -= 'a' - 'A'
			}
		}
		built.WriteString(`, "` + string(spelled) + `": {"version": "==1.0"}`)
	}
	built.WriteString(`}}`)
	start := time.Now()
	result, allocated := allocatedBy(parsePipenv, []byte(built.String()))
	checkElapsed(t, "the file", start)
	if result.Malformed || len(result.Entries) != 4096 {
		t.Errorf("malformed %v with %d entries, want 4096", result.Malformed, len(result.Entries))
	}
	for _, entry := range result.Entries {
		if entry.Host != "" {
			t.Errorf("%s: host %q, want none", entry.Name, entry.Host)
		}
	}
	if allocated > 64<<20 {
		t.Errorf("%d bytes allocated, want at most 64 MiB", allocated)
	}
}

// TestPoetrySharedFileDirectoryName: a `file` source whose url ends in `.` names a directory
// Poetry resolves, so a shared element named `.` is not taken as its file.
func TestPoetrySharedFileDirectoryName(t *testing.T) {
	for _, location := range []string{".", "dist/..", "/", "dist/wheel/.."} {
		source := poetryPackage("wheel", "1.0", `category = "main"`,
			"[package.source]\ntype = \"file\"\nurl = \""+location+"\"")
		for _, file := range []string{".", "..", "/"} {
			result := parsePoetry([]byte(poetryLock("1.1", source) + "\n[metadata.files]\nwheel = " +
				`[{file = "` + file + `", hash = "` + sdistHash + `"}]` + "\n"))
			if entry, listed := byName(result)["wheel@1.0"]; !listed || entry.HashesRecorded {
				t.Errorf("%s, %s: %+v, want wheel@1.0 without hashes recorded", location, file, result)
			}
		}
	}
}

// TestPoetrySharedFileBackslashName: outside Windows `\` is an ordinary character of a file name,
// so a shared element named with one is the file source's own.
func TestPoetrySharedFileBackslashName(t *testing.T) {
	if backslashSeparates {
		t.Skip("`\\` separates path parts on Windows")
	}
	source := poetryPackage("demo", "1.0", `category = "main"`,
		"[package.source]\ntype = \"file\"\nurl = \"dist/demo\\\\archive-1.0.tar.gz\"")
	result := parsePoetry([]byte(poetryLock("1.1", source) + "\n[metadata.files]\ndemo = " +
		`[{file = "demo\\archive-1.0.tar.gz", hash = "` + sdistHash + `"}]` + "\n"))
	if entry, listed := byName(result)["demo@1.0"]; !listed || !entry.HashesRecorded {
		t.Errorf("%+v, want demo@1.0 with hashes recorded", result)
	}
}

// TestUVOptions: uv reads `[options]` as `ResolverOptionsWire`, so an enum field with a value uv
// does not read is malformed, as serde reads it in string or table form, a field this table does
// not check is unchecked, and an unknown key is ignored.
func TestUVOptions(t *testing.T) {
	for options, want := range map[string]string{
		`resolution-mode = "lowest-direct"`:                           "read",
		`resolution-mode = true`:                                      "malformed",
		`resolution-mode = "Highest"`:                                 "malformed",
		`prerelease-mode = "if-necessary-or-explicit"`:                "read",
		`prerelease-mode = "never"`:                                   "malformed",
		`fork-strategy = "fewest"`:                                    "read",
		`fork-strategy = 1`:                                           "malformed",
		`exclude-newer = "2025-01-01T00:00:00Z"`:                      "read",
		`exclude-newer = "2025-01-01"`:                                "unchecked",
		`exclude-newer-span = "P1D"`:                                  "unchecked",
		`minimum-libc-version = { glibc = "2.28" }`:                   "unchecked",
		`something-new = 1`:                                           "read",
		`resolution-mode = { highest = {} }`:                          "read",
		`resolution-mode = { lowest = [] }`:                           "read",
		`resolution-mode = { highest = { a = 1 } }`:                   "malformed",
		`resolution-mode = { Highest = {} }`:                          "malformed",
		`resolution-mode = {}`:                                        "malformed",
		`prerelease-mode = { allow = {} }`:                            "read",
		`prerelease-mode = { allow = [] }`:                            "malformed",
		`fork-strategy = { fewest = {}, x = {} }`:                     "malformed",
		"prerelease-package = { idna = \"allow\" }":                   "read",
		"prerelease-package = { idna = { allow = {} } }":              "read",
		"prerelease-package = { idna = \"never\" }":                   "malformed",
		"prerelease-package = { idna = 1 }":                           "malformed",
		"prerelease-package = { idna = { allow = [] } }":              "malformed",
		"exclude-newer-package = { idna = false }":                    "read",
		"exclude-newer-package = { idna = \"2025-01-01T00:00:00Z\" }": "read",
		"exclude-newer-package = { idna = \"P3D\" }":                  "unchecked",
		"exclude-newer-package = { idna = { timestamp = \"x\" } }":    "unchecked",
		"exclude-newer-package = { idna = 2025-01-01T00:00:00Z }":     "unchecked",
		"exclude-newer-package = { idna = 42 }":                       "malformed",
		"exclude-newer-package = { idna = 4.2 }":                      "malformed",
		"exclude-newer-package = { idna = true }":                     "malformed",
		"exclude-newer-package = { idna = [] }":                       "malformed",
	} {
		lock := uvLock("[options]\n"+options+"\n\n", uvRegistry("idna", "3.10"))
		if got := uvVerdict(parseUV([]byte(lock))); got != want {
			t.Errorf("%s: %s, want %s", options, got, want)
		}
	}
}

// TestPoetrySharedFilesNotATable: Poetry indexes `[metadata] files` by name only for a package
// with no `files` of its own, so a value that is not a table fails only such a package.
func TestPoetrySharedFilesNotATable(t *testing.T) {
	for _, files := range []string{`files = []`, `files = 5`} {
		inline := poetryLock("2.1", poetryPackage("demo", "1.0", `groups = ["main"]`, poetryFiles)) +
			files + "\n"
		shared := poetryLock("1.1", poetryPackage("demo", "1.0", `category = "main"`)) + files + "\n"
		if result := parsePoetry([]byte(inline)); result.Malformed || len(result.Entries) != 1 {
			t.Errorf("inline, %s: %+v, want demo read", files, result)
		}
		if result := parsePoetry([]byte(shared)); !result.Malformed {
			t.Errorf("shared, %s: %+v, want malformed", files, result)
		}
	}
}

// TestPoetrySharedFileDotParts: the `.` and `..` parts of a `file` source's url are resolved as
// written, so `dist/wheel-1.0-py3-none-any.whl/.` names that wheel.
func TestPoetrySharedFileDotParts(t *testing.T) {
	for _, location := range []string{"dist/wheel-1.0-py3-none-any.whl/.",
		"dist/other/../wheel-1.0-py3-none-any.whl"} {
		source := poetryPackage("wheel", "1.0", `category = "main"`,
			"[package.source]\ntype = \"file\"\nurl = \""+location+"\"")
		result := parsePoetry([]byte(poetryLock("1.1", source) + "\n[metadata.files]\nwheel = " +
			`[{file = "wheel-1.0-py3-none-any.whl", hash = "` + sdistHash + `"}]` + "\n"))
		if entry, listed := byName(result)["wheel@1.0"]; !listed || !entry.HashesRecorded {
			t.Errorf("%s: %+v, want wheel@1.0 with hashes recorded", location, result)
		}
	}
}

// TestPoetryFieldsPoetryKeeps: Poetry 2.5.3 keeps `optional`, `files` and the source's other
// fields without checking them and never reads `category`, and reads `groups` with Python's
// `set`, so a value of another type is listed, with the column it would give withheld and counted,
// while a value Poetry fails on still makes the file malformed.
func TestPoetryFieldsPoetryKeeps(t *testing.T) {
	hash := "sha256:" + strings.Repeat("0", 64)
	type want struct {
		malformed bool
		groups    []string
		depType   string
		kind      string
		host      string
		hashes    []string
		dropped   int
		unchecked int
	}
	urlSource := "[package.source]\ntype = \"url\"\nurl = \"https://example.com/foo-1.0.tar.gz\"\n"
	for name, testCase := range map[string]struct {
		lock string
		want want
	}{
		"subdirectory list in 2.1": {poetryLock("2.1", poetryPackage("foo", "1.0",
			`groups = ["main"]`, `files = []`, urlSource+"subdirectory = []")), want{malformed: true}},
		"subdirectory table in 2.1": {poetryLock("2.1", poetryPackage("foo", "1.0",
			`groups = ["main"]`, `files = []`, urlSource+"subdirectory = {}")), want{malformed: true}},
		"type list in 2.1": {poetryLock("2.1", poetryPackage("foo", "1.0", `groups = ["main"]`,
			`files = []`, "[package.source]\ntype = [1]\nurl = \"https://example.com/x\"")),
			want{malformed: true}},
		"legacy url list in 2.1": {poetryLock("2.1", poetryPackage("foo", "1.0",
			`groups = ["main"]`, `files = []`, "[package.source]\ntype = \"legacy\"\nurl = []")),
			want{malformed: true}},
		"empty type list with files in 2.1": {poetryLock("2.1", poetryPackage("foo", "1.0",
			`groups = ["main"]`, `files = []`, "[package.source]\ntype = []\nurl = []")),
			want{groups: []string{"main"}, depType: dependencyTypeProd, dropped: 1}},
		"subdirectory list with no type in 2.1": {poetryLock("2.1", poetryPackage("foo", "1.0",
			`groups = ["main"]`, `files = []`, "[package.source]\nurl = \"https://example.com/x\"\n"+
				"subdirectory = []")), want{groups: []string{"main"}, depType: dependencyTypeProd,
			kind: kindRemote}},
		"type list with shared files in 1.1": {poetryLock("1.1", poetryPackage("foo", "1.0",
			`category = "main"`, "[package.source]\ntype = [1]\nurl = \"https://example.com/x\"")) +
			"[metadata.files]\nfoo = []\n", want{malformed: true}},
		"empty type list with shared files in 1.1": {poetryLock("1.1", poetryPackage("foo", "1.0",
			`category = "main"`, "[package.source]\ntype = []")) + "[metadata.files]\nfoo = []\n",
			want{malformed: true}},
		"subdirectory list in 2.0": {poetryLock("2.0", poetryPackage("foo", "1.0",
			`category = "main"`, `files = []`, urlSource+"subdirectory = []")),
			want{groups: []string{"main"}, depType: dependencyTypeProd, kind: kindRemote,
				host: "example.com", unchecked: 1}},
		"url with no type": {poetryLock("2.1", poetryPackage("foo", "1.0", `groups = ["main"]`,
			`files = []`, "[package.source]\nurl = \"https://example.com/foo-1.0.tar.gz\"")),
			want{groups: []string{"main"}, depType: dependencyTypeProd, kind: kindRemote}},
		"url with an empty type": {poetryLock("2.1", poetryPackage("foo", "1.0",
			`groups = ["main"]`, `files = []`, "[package.source]\ntype = \"\"\n"+
				"url = \"ftp://user:secret@example.com/foo-1.0.tar.gz\"")),
			want{groups: []string{"main"}, depType: dependencyTypeProd, kind: kindRemote}},
		"optional 0": {poetryLock("2.1", strings.Replace(poetryPackage("foo", "1.0",
			`groups = ["main"]`, `files = []`), "optional = false", "optional = 0", 1)),
			want{groups: []string{"main"}, kind: kindRemote, dropped: 1}},
		"optional 0 in dev": {poetryLock("2.1", strings.Replace(poetryPackage("foo", "1.0",
			`groups = ["dev"]`, `files = []`), "optional = false", "optional = 0", 1)),
			want{groups: []string{"dev"}, depType: dependencyTypeDev, kind: kindRemote}},
		"groups table": {poetryLock("2.1", poetryPackage("foo", "1.0", `groups = { main = 1 }`,
			`files = []`)), want{groups: []string{"main"}, depType: dependencyTypeProd,
			kind: kindRemote}},
		"groups string": {poetryLock("2.1", poetryPackage("foo", "1.0", `groups = "main"`,
			`files = []`)), want{groups: []string{"a", "i", "m", "n"}, depType: dependencyTypeDev,
			kind: kindRemote}},
		"groups number": {poetryLock("2.1", poetryPackage("foo", "1.0", `groups = 1`,
			`files = []`)), want{malformed: true}},
		"groups list of numbers": {poetryLock("2.1", poetryPackage("foo", "1.0", `groups = [1]`,
			`files = []`)), want{malformed: true}},
		"category number": {poetryLock("2.0", poetryPackage("foo", "1.0", `category = 123`,
			`files = []`)), want{kind: kindRemote, dropped: 2}},
		"files number": {poetryLock("2.1", poetryPackage("foo", "1.0", `groups = ["main"]`,
			`files = 123`)), want{groups: []string{"main"}, depType: dependencyTypeProd,
			kind: kindRemote, dropped: 2}},
		"files hash number": {poetryLock("2.1", poetryPackage("foo", "1.0", `groups = ["main"]`,
			`files = [{file = "foo-1.0-py3-none-any.whl", hash = "`+hash+`"}, `+
				`{file = "foo-1.0.tar.gz", hash = 123}]`)), want{groups: []string{"main"},
			depType: dependencyTypeProd, kind: kindRemote, hashes: []string{hash}, dropped: 2}},
		"shared files number": {poetryLock("1.1", poetryPackage("foo", "1.0",
			`category = "main"`)) + "[metadata.files]\nfoo = 123\n", want{groups: []string{"main"},
			depType: dependencyTypeProd, kind: kindRemote, dropped: 2}},
		"shared hash number": {poetryLock("1.1", poetryPackage("foo", "1.0",
			`category = "main"`)) + "[metadata.files]\nfoo = [{file = \"foo-1.0.tar.gz\", hash = 123}]\n",
			want{groups: []string{"main"}, depType: dependencyTypeProd, kind: kindRemote, dropped: 2}},
		"shared files number for a file source": {poetryLock("1.1", poetryPackage("foo", "1.0",
			`category = "main"`, "[package.source]\ntype = \"file\"\nurl = \"foo-1.0.tar.gz\"")) +
			"[metadata.files]\nfoo = 123\n", want{malformed: true}},
		"legacy url number": {poetryLock("2.1", poetryPackage("foo", "1.0", `groups = ["main"]`,
			`files = []`, "[package.source]\ntype = \"legacy\"\nurl = 123")),
			want{groups: []string{"main"}, depType: dependencyTypeProd, dropped: 1}},
		"git url false": {poetryLock("2.1", poetryPackage("foo", "1.0", `groups = ["main"]`,
			`files = []`, "[package.source]\ntype = \"git\"\nurl = false")),
			want{groups: []string{"main"}, depType: dependencyTypeProd, dropped: 1}},
		"type number": {poetryLock("2.1", poetryPackage("foo", "1.0", `groups = ["main"]`,
			`files = []`, "[package.source]\ntype = 123\nurl = 456")),
			want{groups: []string{"main"}, depType: dependencyTypeProd, dropped: 1}},
		"subdirectory number": {poetryLock("2.1", poetryPackage("foo", "1.0", `groups = ["main"]`,
			`files = []`, "[package.source]\ntype = \"url\"\nurl = \"https://example.com/foo-1.0.tar.gz\"\n"+
				"subdirectory = 123")), want{groups: []string{"main"}, depType: dependencyTypeProd,
			kind: kindRemote, host: "example.com"}},
		"git url number": {poetryLock("2.1", poetryPackage("foo", "1.0", `groups = ["main"]`,
			`files = []`, "[package.source]\ntype = \"git\"\nurl = 1")), want{malformed: true}},
		"directory url number": {poetryLock("2.1", poetryPackage("foo", "1.0", `groups = ["main"]`,
			`files = []`, "[package.source]\ntype = \"directory\"\nurl = 1")), want{malformed: true}},
		"package empty table":  {"package = {}\n" + poetryLock("2.1"), want{}},
		"package false in 2.0": {"package = false\n" + poetryLock("2.0"), want{}},
		"package false in 2.1": {"package = false\n" + poetryLock("2.1"), want{malformed: true}},
	} {
		result := parsePoetry([]byte(testCase.lock))
		if result.Malformed != testCase.want.malformed {
			t.Errorf("%s: malformed %v, want %v", name, result.Malformed, testCase.want.malformed)
			continue
		}
		if testCase.want.malformed || strings.HasPrefix(name, "package ") {
			if len(result.Entries) != 0 {
				t.Errorf("%s: %+v, want no entries", name, result)
			}
			continue
		}
		found, listed := byName(result)["foo@1.0"]
		if !listed || !slices.Equal(found.Groups, testCase.want.groups) ||
			found.DependencyType != testCase.want.depType || found.Kind != testCase.want.kind ||
			found.Host != testCase.want.host || !slices.Equal(found.Hashes, testCase.want.hashes) ||
			result.DroppedValues != testCase.want.dropped || result.Unchecked != testCase.want.unchecked {
			t.Errorf("%s: %+v, want %+v", name, result, testCase.want)
		}
	}
}

// TestTOMLBareCarriageReturn: the scans end a comment only at a line feed, so a lock file with a
// carriage return that is not part of CRLF, which uv and Poetry refuse, is malformed before the
// scans and the decoder run, while CRLF is read. The line is given only for a carriage return on
// the first line, as the tools report an earlier syntax error first (CodeRabbit). BurntSushi/toml
// v1.6.0 refuses such a carriage return too, so this also holds if a later decoder does not. A
// Pipfile, which pipenv reads in Python's text mode, has such a carriage return read as a line
// feed, so the scans see what tomlkit parses, and a Pipfile with one is no longer unusable.
func TestTOMLBareCarriageReturn(t *testing.T) {
	deep := "x = " + strings.Repeat("[", maxTOMLDepth+8) + strings.Repeat("]", maxTOMLDepth+8) + "\n"
	for name, testCase := range map[string]struct {
		data      string
		malformed bool
		line      int
	}{
		"comment ended by CR":  {"version = 1\n# c\r" + deep, true, 0},
		"CR after an error":    {"a = ]\nb = 1\r\n# c\r", true, 0},
		"CR at end of file":    {"version = 1\r", true, 1},
		"CRLF":                 {"version = 1\r\n# c\r\nname = \"a\"\r\n", false, 0},
		"CR in a basic string": {"a = \"x\ry\"\n", true, 1},
	} {
		_, result, ok := decodeTOML([]byte(testCase.data))
		if result.Malformed != testCase.malformed || result.ErrorLine != testCase.line ||
			ok == testCase.malformed {
			t.Errorf("%s: %+v, ok %v, want malformed %v at line %d", name, result, ok,
				testCase.malformed, testCase.line)
		}
	}
	for name, testCase := range map[string]struct {
		data string
		want pipfileSetting
	}{
		"deep after a CR comment": {"# c\r" + deep, pipfileTooManyValues},
		"setting after CRs":       {"# c\r[pipenv]\rinstall_search_all_sources = true\r", pipfileOn},
		"CR CR LF":                {"[pipenv]\r\r\ninstall_search_all_sources = true\r\n", pipfileOn},
	} {
		if got := parsePipfile([]byte(testCase.data)); got != testCase.want {
			t.Errorf("Pipfile %s: %v, want %v", name, got, testCase.want)
		}
	}
}

// TestTOMLErrorLineAtEnd: the decoder reports an error at the end of the input, such as an escape
// cut short, on the line before the one it is on when the file has no final line feed, so the
// line is taken from the last byte (CodeRabbit). An error after a final line feed keeps its line.
func TestTOMLErrorLineAtEnd(t *testing.T) {
	for data, line := range map[string]int{
		"a = 1\nb = \"x\\":             2,
		"a = \"x\\":                    1,
		"\xef\xbb\xbfa = 1\nb = \"x\\": 2,
		"a = 1\nb = \"x":               2,
		"a = 1\nb =\n":                 2,
		"a = 1\n\nb = \"x\\u00\"\n":    3,
	} {
		_, result, ok := decodeTOML([]byte(data))
		if ok || !result.Malformed || result.ErrorLine != line {
			t.Errorf("%q: %+v, want malformed at line %d", data, result, line)
		}
	}
}

// TestLeadingZeroPort: urllib3 reads a port with a leading zero as an integer, so pip fetches
// `example.com:080` on port 80, and the host as written is withheld with the kind and counted
// rather than rewritten, in a Pipfile.lock index and a `file` or `path` URL (Grok). uv's and
// Poetry's URL allowlist, plainURL, already refuses such a port.
func TestLeadingZeroPort(t *testing.T) {
	meta := func(url string) string {
		return `{"_meta": {"hash": {}, "requires": {}, "pipfile-spec": 6, "sources": [{"name": "pypi", ` +
			`"url": "` + url + `"}]}, "default": {`
	}
	for _, port := range []string{"080", "0443", "0080", "08080", "0"} {
		for name, data := range map[string]string{
			"index": meta("https://example.com:"+port+"/simple") + `"demo": {"version": "==1.0", "index": "pypi"}}}`,
			"file": meta("https://pypi.org/simple") + `"demo": {"file": "https://example.com:` + port +
				`/demo-1.0-py3-none-any.whl", "version": "==1.0"}}}`,
			"path": meta("https://pypi.org/simple") + `"demo": {"path": "https://example.com:` + port +
				`/demo-1.0-py3-none-any.whl", "version": "==1.0"}}}`,
		} {
			result := parsePipenv([]byte(data))
			entry, listed := byName(result)["demo@1.0"]
			if !listed || entry.Kind != "" || entry.Host != "" || result.DroppedValues != 1 {
				t.Errorf("%s :%s: %+v, want demo@1.0 with neither kind nor host and one dropped",
					name, port, result)
			}
		}
		if validHost("example.com:" + port) {
			t.Errorf("validHost accepts :%s", port)
		}
		if _, _, ok := plainURL("https://example.com:"+port+"/simple", false); ok {
			t.Errorf("plainURL accepts :%s", port)
		}
	}
	result := parsePipenv([]byte(meta("https://example.com:8080/simple") +
		`"demo": {"version": "==1.0", "index": "pypi"}}}`))
	if entry := byName(result)["demo@1.0"]; entry.Host != "example.com:8080" || result.DroppedValues != 0 {
		t.Errorf("port 8080: %+v, want its host", result)
	}
}

// TestPipenvDeepNotObjectNoLine: a Pipfile.lock whose top level is not an object and that nests
// past Go's decoder depth limit of 10,000 is valid JSON with no syntax error line, so it is
// malformed with no `line=`, NaN or not (Gemini).
func TestPipenvDeepNotObjectNoLine(t *testing.T) {
	for _, inner := range []string{"", "NaN", "1, ,"} {
		data := strings.Repeat("[", 10001) + inner + strings.Repeat("]", 10001)
		result := parsePipenv([]byte(data))
		if !result.Malformed || result.ErrorLine != 0 || len(result.Entries) != 0 {
			t.Errorf("%q: %+v, want malformed with no line", inner, result)
		}
	}
}
