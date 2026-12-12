package python_project_packages

import (
	"strconv"
	"strings"
	"testing"
)

// TestMergedGroupsAreCapped: an artifact that 65 categories list is one entry with the first 64
// group names and one dropped value, while one that 65 records list under 64 distinct names is
// not counted.
func TestMergedGroupsAreCapped(t *testing.T) {
	categories := func(count int, name func(int) string) string {
		var built strings.Builder
		for index := range count {
			built.WriteString(`, "` + name(index) + `": {"demo": {"version": "==1.0"}}`)
		}
		return built.String()
	}
	over := parsePipenv([]byte(pipfileLock(`"pipfile-spec": 6, `, categories(maxGroupsPerItem+1,
		func(index int) string { return "c" + strconv.Itoa(index) }))))
	if len(over.Entries) != 1 || len(over.Entries[0].Groups) != maxGroupsPerItem || over.DroppedValues != 1 {
		t.Errorf("65 groups: %d entries, %d groups, %d dropped values, want 1, 64 and 1",
			len(over.Entries), len(over.Entries[0].Groups), over.DroppedValues)
	}
	// Python's json keeps the last of a repeated key, so a repeat is written as another spelling
	// of an existing name: the 65th record repeats a group through Poetry's own list instead.
	groups := make([]string, 0, maxGroupsPerItem+1)
	for index := range maxGroupsPerItem {
		groups = append(groups, `"g`+strconv.Itoa(index)+`"`)
	}
	groups = append(groups, `"g0"`)
	repeated := parsePoetry([]byte(poetryLock("2.1", poetryPackage("demo", "1.0",
		"groups = ["+strings.Join(groups, ", ")+"]", poetryFiles))))
	if len(repeated.Entries) != 1 || len(repeated.Entries[0].Groups) != maxGroupsPerItem ||
		repeated.DroppedValues != 0 {
		t.Errorf("64 distinct groups and a repeat: %+v, want 64 groups and nothing dropped", repeated)
	}
}

// TestHashOrderDoesNotSplitAnArtifact: the same hashes in another order are one artifact, which
// keeps the first record's order.
func TestHashOrderDoesNotSplitAnArtifact(t *testing.T) {
	result := parsePipenv([]byte(pipfileLock(`"pipfile-spec": 6, `,
		`, "default": {"demo": {"version": "==1.0", "hashes": ["`+sdistHash+`", "`+wheelHash+`"]}},`+
			` "develop": {"demo": {"version": "==1.0", "hashes": ["`+wheelHash+`", "`+sdistHash+`"]}}`)))
	if len(result.Entries) != 1 || strings.Join(result.Entries[0].Groups, ",") != "default,develop" ||
		strings.Join(result.Entries[0].Hashes, ",") != sdistHash+","+wheelHash {
		t.Errorf("entries %+v, want one with both groups in the first record's hash order", result.Entries)
	}
}

// TestMergedRecordsKeepDroppedValues: a record with no hashes and one with only a hash that fails
// its check are one entry, which has hashes_recorded and one dropped value in either order.
func TestMergedRecordsKeepDroppedValues(t *testing.T) {
	without := `"demo": {"version": "==1.0"}`
	invalid := `"demo": {"version": "==1.0", "hashes": ["sha256:nope"]}`
	for name, pair := range map[string][2]string{"invalid last": {without, invalid},
		"invalid first": {invalid, without}} {
		result := parsePipenv([]byte(pipfileLock(`"pipfile-spec": 6, `,
			`, "default": {`+pair[0]+`}, "develop": {`+pair[1]+`}`)))
		if len(result.Entries) != 1 || !result.Entries[0].HashesRecorded || result.DroppedValues != 1 {
			t.Errorf("%s: entries %+v, %d dropped values, want one entry with a recorded hash and 1",
				name, result.Entries, result.DroppedValues)
		}
	}
	// A value class counts once for an entry, however many of its records drop it.
	result := parsePipenv([]byte(pipfileLock(`"pipfile-spec": 6, `,
		`, "default": {`+invalid+`}, "develop": {`+invalid+`}, "docs": {`+invalid+`}`)))
	if len(result.Entries) != 1 || result.DroppedValues != 1 {
		t.Errorf("three invalid records: %+v, want one entry and 1 dropped value", result)
	}
}

// TestUVDependencySource: when two packages share a name and version, a dependency that names a
// source picks only the package from that source.
func TestUVDependencySource(t *testing.T) {
	registry := func(host string) string {
		return "[[package]]\nname = \"demo\"\nversion = \"1.0\"\nsource = { registry = \"https://" +
			host + "/simple\" }\n\n"
	}
	result := parseUV([]byte(uvLock("[[package]]\nname = \"app\"\nversion = \"0.1.0\"\n"+
		"source = { virtual = \".\" }\ndependencies = [{ name = \"demo\", version = \"1.0\", "+
		"source = { registry = \"https://a.example.com/simple\" } }]\n\n",
		registry("a.example.com"), registry("b.example.com"))))
	relationships := map[string]string{}
	for _, entry := range result.Entries {
		relationships[entry.Host] = entry.Relationship
	}
	if len(result.Entries) != 2 || relationships["a.example.com"] != relationshipDirectRoot ||
		relationships["b.example.com"] != relationshipIndirect {
		t.Errorf("relationships by host %v, want a direct_root and b indirect", relationships)
	}
}

// TestUVRepeatedDeclarationsAreBounded: a name declared many times, pinned by many records, costs
// one aggregation, not a pass over every declaration for every record.
func TestUVRepeatedDeclarationsAreBounded(t *testing.T) {
	const count = 10000
	var built strings.Builder
	built.WriteString("version = 1\nrequires-python = \">=3.9\"\n[[package]]\nname = \"app\"\nsource = { virtual = \".\" }\n" +
		"[package.dev-dependencies]\ndev = [\n")
	for range count {
		built.WriteString("{ name = \"demo\" },\n")
	}
	built.WriteString("]\n\n")
	for index := range count {
		built.WriteString("[[package]]\nname = \"demo\"\nversion = \"1." + strconv.Itoa(index) +
			"\"\nsource = { registry = \"https://pypi.org/simple\" }\n\n")
	}
	result, allocated := allocatedBy(parseUV, []byte(built.String()))
	if len(result.Entries) != count || result.Entries[0].Relationship != relationshipDirectRoot ||
		strings.Join(result.Entries[0].Groups, ",") != "dev" {
		t.Errorf("%d entries, first %+v, want every demo direct_root in dev", len(result.Entries),
			result.Entries[0])
	}
	if !raceEnabled && allocated > maxDecodeAllocation {
		t.Errorf("allocated %d bytes, want at most %d", allocated, maxDecodeAllocation)
	}
}

// TestUVGroupOrderIsDeterministic: when the declared-name budget runs out, the groups are read
// in sorted order, so the same file always keeps the same declarations.
func TestUVGroupOrderIsDeterministic(t *testing.T) {
	var built strings.Builder
	built.WriteString("version = 1\nrequires-python = \">=3.9\"\n[[package]]\nname = \"app\"\nsource = { virtual = \".\" }\n" +
		"[package.dev-dependencies]\na = [{ name = \"target\" }]\nb = [\n")
	for index := range maxRecordsPerFile {
		built.WriteString("{ name = \"d" + strconv.Itoa(index) + "\" },\n")
	}
	built.WriteString("]\n\n" + uvRegistry("target", "1.0"))
	data := []byte(built.String())
	for attempt := range 8 {
		result := parseUV(data)
		if len(result.Entries) != 1 || result.Entries[0].Relationship != relationshipDirectRoot ||
			!result.RecordCapReached {
			t.Fatalf("attempt %d: %+v, want target direct_root at the record cap", attempt, result.Entries)
		}
	}
}

// TestPoetrySubdirectoryIsIdentity: two git packages from one commit in different subdirectories
// are two entries.
func TestPoetrySubdirectoryIsIdentity(t *testing.T) {
	commit := strings.Repeat("d", 40)
	source := func(subdirectory string) string {
		return "[package.source]\ntype = \"git\"\nurl = \"https://github.com/o/r.git\"\n" +
			"resolved_reference = \"" + commit + "\"\nsubdirectory = \"" + subdirectory + "\""
	}
	result := parsePoetry([]byte(poetryLock("2.1",
		poetryPackage("demo", "1.0", `groups = ["main"]`, `files = []`, source("one")),
		poetryPackage("demo", "1.0", `groups = ["dev"]`, `files = []`, source("two")))))
	if len(result.Entries) != 2 {
		t.Errorf("entries %+v, want one for each subdirectory", result.Entries)
	}
	for _, entry := range result.Entries {
		if entry.Host != "github.com" || len(entry.Groups) != 1 {
			t.Errorf("entry %+v, want the host and one group", entry)
		}
	}
}

// TestPoetrySharedFilesAreReadOnce: lock-version 1.1 records that share a name read its
// [metadata.files] list once, so the list's length and the record count do not multiply.
func TestPoetrySharedFilesAreReadOnce(t *testing.T) {
	const records, files = 5000, 20000
	var built strings.Builder
	for index := range records {
		built.WriteString(poetryPackage("demo", "1."+strconv.Itoa(index), `category = "main"`))
	}
	built.WriteString("[metadata]\nlock-version = \"1.1\"\npython-versions = \"*\"\n" +
		"content-hash = \"abc\"\n\n[metadata.files]\ndemo = [\n")
	for range files {
		built.WriteString(" {file = \"demo.whl\", hash = \"" + sdistHash + "\"},\n")
	}
	built.WriteString("]\n")
	result, allocated := allocatedBy(parsePoetry, []byte(built.String()))
	if len(result.Entries) != records || len(result.Entries[0].Hashes) != 1 {
		t.Errorf("%d entries, first %+v, want every record with the one shared hash",
			len(result.Entries), result.Entries[0])
	}
	if !raceEnabled && allocated > maxDecodeAllocation {
		t.Errorf("allocated %d bytes, want at most %d", allocated, maxDecodeAllocation)
	}
}

// TestPoetryEmptyHash: a hash that is present and empty is recorded and dropped, and a file with
// no hash is neither.
func TestPoetryEmptyHash(t *testing.T) {
	result := parsePoetry([]byte(poetryLock("2.1",
		poetryPackage("empty", "1.0", `groups = ["main"]`, `files = [{file = "a", hash = ""}]`),
		poetryPackage("none", "1.0", `groups = ["main"]`, `files = [{file = "a"}]`))))
	entries := byName(result)
	if !entries["empty@1.0"].HashesRecorded || entries["none@1.0"].HashesRecorded ||
		result.DroppedValues != 1 {
		t.Errorf("entries %+v, %d dropped values, want empty recorded and dropped, none neither",
			result.Entries, result.DroppedValues)
	}
}

// TestPipenvMetaIsStreamed: an 8 MiB `_meta` of sources, valid or not, or of keys, is read in one
// pass without a value kept for each element.
func TestPipenvMetaIsStreamed(t *testing.T) {
	const size = 8 << 20
	for name, testCase := range map[string]struct {
		prefix, element, last string
		malformed             bool
	}{
		"sources with no url": {`"sources": [`, `{},`, `{}]`, true},
		"sources":             {`"sources": [`, `{"name": "s", "url": ""},`, `{"url": ""}]`, false},
		"keys":                {``, `"k": 0,`, `"k": 0`, false},
	} {
		data := []byte(`{"_meta": {"pipfile-spec": 6, ` + testCase.prefix +
			strings.Repeat(testCase.element, size/len(testCase.element)) + testCase.last +
			`}, "default": {"demo": {"version": "==1.0", "index": "s"}}}`)
		result, allocated := allocatedBy(parsePipenv, data)
		t.Logf("%s: %.1f MiB allocated", name, float64(allocated)/(1<<20))
		if result.Malformed != testCase.malformed {
			t.Errorf("%s: %+v, want malformed %v", name, result, testCase.malformed)
		}
		if !raceEnabled && allocated > 64<<20 {
			t.Errorf("%s: allocated %d bytes, want at most 64 MiB", name, allocated)
		}
	}
}
