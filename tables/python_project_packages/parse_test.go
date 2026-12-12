package python_project_packages

import (
	"runtime"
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
// and a version or revision of the wrong type is malformed, as uv's LockWire refuses it.
func TestUVVersionAndRevision(t *testing.T) {
	body := uvRoot + uvRegistry("requests", "2.32.3")
	for header, want := range map[string]string{
		"version = 1\n":                   "read",
		"version = 1\nrevision = 99\n":    "read",
		"version = 2\n":                   "unsupported",
		"version = 0\n":                   "unsupported",
		"":                                "malformed",
		"version = \"1\"\n":               "malformed",
		"version = 1\nrevision = -1\n":    "malformed",
		"version = 1\nrevision = \"3\"\n": "malformed",
	} {
		result := parseUV([]byte(header + body))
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
		if want == "read" && (len(result.Entries) != 1 || result.Entries[0].LockfileVersion != "1") {
			t.Errorf("%q: entries %+v, want requests at lockfile version 1", header, result.Entries)
		}
	}
}

// TestUVDistributionAlias: uv reads `[[distribution]]`, uv 0.2's name for `[[package]]`, and
// refuses a file with both.
func TestUVDistributionAlias(t *testing.T) {
	legacy := strings.ReplaceAll(uvLock(uvRoot, uvRegistry("requests", "2.32.3")), "[[package]]", "[[distribution]]")
	legacy = strings.ReplaceAll(legacy, "[package.dev-dependencies]", "[distribution.dev-dependencies]")
	if result := parseUV([]byte(legacy)); result.Malformed || len(result.Entries) != 1 {
		t.Errorf("distribution tables: %+v, want requests listed", result)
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
	for name, content := range map[string]string{
		"not TOML":            uvLock(good) + "[[package]\n",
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
		"both group spellings": uvRoot + "[package.dependency-groups]\ndev = []\n",
		"a dependency without a name": strings.Replace(uvRoot, "{ name = \"requests\" }",
			"{ version = \"1\" }", 1),
		"members not strings": "[manifest]\nmembers = [1]\n",
	} {
		if result := parseUV([]byte("version = 1\n" + content)); !result.Malformed || len(result.Entries) != 0 {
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
		source("badquery", `{ git = "https://github.com/o/r.git?token=abc#`+commit+`" }`),
		source("viassh", `{ git = "ssh://git@github.com/o/r.git#`+commit+`" }`),
		source("viaurl", `{ url = "https://files.example.com/viaurl-1.0.tar.gz" }`),
		source("viapath", `{ path = "../wheels/viapath-1.0-py3-none-any.whl" }`),
		source("localindex", `{ registry = "../index" }`),
		source("private", `{ registry = "https://user:pass@pypi.corp.example.com/simple" }`),
		source("upper", `{ registry = "https://PyPI.org/simple" }`))))
	entries := byName(result)
	for key, want := range map[string][2]string{
		"viagit@1.0": {kindGit, "github.com"}, "badquery@1.0": {kindGit, "github.com"},
		"viassh@1.0": {kindGit, "github.com"}, "viaurl@1.0": {kindRemote, "files.example.com"},
		"viapath@1.0": {kindLocal, ""}, "localindex@1.0": {kindLocal, ""},
		"private@1.0": {kindRemote, "pypi.corp.example.com"}, "upper@1.0": {kindRemote, ""},
	} {
		if got := [2]string{entries[key].Kind, entries[key].Host}; got != want {
			t.Errorf("%s = %v, want %v", key, got, want)
		}
	}
	// The unknown query, the userinfo and the uppercase host.
	if result.DroppedValues != 3 {
		t.Errorf("dropped values = %d, want 3", result.DroppedValues)
	}
}

// TestTOMLShape: nesting and the value count are measured outside strings and comments, and a
// multi-line string that ends with extra quotes does not hide the brackets after it.
func TestTOMLShape(t *testing.T) {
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
	} {
		tooDeep, tooMany := tomlShape([]byte(testCase.document))
		if tooDeep != testCase.tooDeep || tooMany != testCase.tooMany {
			t.Errorf("%s: deep %v many %v, want %v %v", name, tooDeep, tooMany, testCase.tooDeep,
				testCase.tooMany)
		}
	}
	// A file nested far past the decoder's recursion is refused before it is decoded.
	if result := parseUV([]byte("version = 1\na = " + strings.Repeat("[", 1<<20))); !result.Malformed {
		t.Errorf("deep file: %+v, want malformed", result)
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

// maxDecodeAllocation bounds the bytes one parse of a TOML lock file may allocate. The decoder
// builds the whole document, so its allocation follows the number of keys, values and tables,
// which maxTOMLValues bounds, at up to about 850 bytes each when every key is distinct.
const maxDecodeAllocation = 160 << 20

// TestTOMLDecodeIsBoundedByTheValueCap: a lock file just under the value cap, made of the values
// that cost the decoder most, allocates a bounded amount, and the entry cap bounds what is listed
// from it. An inline table counts its brace and its comma, and a package record seven values.
func TestTOMLDecodeIsBoundedByTheValueCap(t *testing.T) {
	number := strconv.Itoa
	keys := func() string {
		var built strings.Builder
		built.WriteString("version = 1\n")
		for index := range maxTOMLValues - 1 {
			built.WriteString("k" + number(index) + " = 1\n")
		}
		return built.String()
	}
	packagesAtTheCap := func() string {
		var built strings.Builder
		built.WriteString("version = 1\n")
		for index := range maxTOMLValues/7 - 1 {
			built.WriteString("[[package]]\nname = \"p" + number(index) +
				"\"\nversion = \"1.0\"\nsource = { registry = \"r\" }\n")
		}
		return built.String()
	}
	for name, build := range map[string]func() string{
		"distinct keys":   keys,
		"inline tables":   func() string { return "version = 1\na = [" + strings.Repeat("{},", maxTOMLValues/2-3) + "{}]\n" },
		"package records": packagesAtTheCap,
	} {
		data := []byte(build())
		start := time.Now()
		result, allocated := allocatedBy(parseUV, data)
		t.Logf("%s: %d bytes, %.1f MiB allocated, %v", name, len(data), float64(allocated)/(1<<20),
			time.Since(start))
		if result.TooManyValues {
			t.Errorf("%s: refused for its value count, want it just under the cap", name)
		}
		if !raceEnabled && allocated > maxDecodeAllocation {
			t.Errorf("%s: allocated %d bytes, want at most %d", name, allocated, maxDecodeAllocation)
		}
		if name == "package records" && (len(result.Entries) != maxEntriesPerFile || !result.Truncated) {
			t.Errorf("package records: %d entries, truncated %v, want the entry cap", len(result.Entries),
				result.Truncated)
		}
	}
}

// TestUVDeclarationBudget: past maxRecordsPerFile declared names the rest are not kept and the
// file is truncated at the record cap, with its packages still listed.
func TestUVDeclarationBudget(t *testing.T) {
	var built strings.Builder
	built.WriteString("version = 1\n[[package]]\nname = \"app\"\nsource = { virtual = \".\" }\ndependencies = [\n")
	for index := range maxRecordsPerFile + 1 {
		built.WriteString("{ name = \"d" + strconv.Itoa(index) + "\" },\n")
	}
	built.WriteString("]\n\n" + uvRegistry("idna", "3.10"))
	result := parseUV([]byte(built.String()))
	if !result.Truncated || !result.RecordCapReached || len(result.Entries) != 1 {
		t.Errorf("result: truncated %v at the record cap %v with %d entries, want idna and the cap",
			result.Truncated, result.RecordCapReached, len(result.Entries))
	}
}
