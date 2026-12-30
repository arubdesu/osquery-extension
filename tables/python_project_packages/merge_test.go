package python_project_packages

import (
	"encoding/json"
	"fmt"
	"maps"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/macadmins/osquery-extension/pkg/devclients"
	"github.com/macadmins/osquery-extension/pkg/projectscan"
	"github.com/macadmins/osquery-extension/pkg/tomlscan"
)

// TestMergedGroupsAreCapped: an artifact that 65 categories list is one entry with the first 64
// group names and one dropped value, while one that 65 records list under 64 distinct names is
// not counted.
func TestMergedGroupsAreCapped(t *testing.T) {
	categories := func(count int, name func(int) string) string {
		var built strings.Builder
		for index := range count {
			built.WriteString(`, "` + name(index) + `": {"demo": {"version": "==1.0", "index": "pypi"}}`)
		}
		return built.String()
	}
	over := parsePipenv([]byte(pipfileLock(`"pipfile-spec": 6, `, categories(maxGroupsPerItem+1,
		func(index int) string { return "c" + strconv.Itoa(index) }))))
	if len(over.Entries) != 1 {
		t.Fatalf("65 groups: %d entries, want 1", len(over.Entries))
	}
	// The first 64 names in sorted order are kept, so c9, the last, is the one left out.
	kept := make([]string, 0, maxGroupsPerItem+1)
	for index := range maxGroupsPerItem + 1 {
		kept = append(kept, "c"+strconv.Itoa(index))
	}
	slices.Sort(kept)
	kept = kept[:maxGroupsPerItem]
	if !slices.Equal(over.Entries[0].Groups, kept) || over.DroppedValues != 1 {
		t.Errorf("65 groups: %v, %d dropped values, want %v and 1", over.Entries[0].Groups,
			over.DroppedValues, kept)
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
	without := `"demo": {"version": "==1.0", "index": "pypi"}`
	invalid := `"demo": {"version": "==1.0", "index": "pypi", "hashes": ["sha256:nope"]}`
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

// TestUVRepeatedDeclarationsAreBounded: a name declared many times costs one aggregation, and a
// name declared alone while many records have it is malformed, as uv refuses it, with what either
// allocates bounded.
func TestUVRepeatedDeclarationsAreBounded(t *testing.T) {
	const count = 10000
	build := func(records int) []byte {
		var built strings.Builder
		built.WriteString("version = 1\nrequires-python = \">=3.9\"\n[[package]]\nname = \"app\"\n" +
			"source = { virtual = \".\" }\n[package.dev-dependencies]\ndev = [\n")
		// Each edge has its own marker, as uv refuses one edge twice in a list.
		for index := range count {
			built.WriteString("{ name = \"demo\", marker = \"python_full_version >= '3." +
				strconv.Itoa(index) + "'\" },\n")
		}
		built.WriteString("]\n\n")
		for index := range records {
			built.WriteString("[[package]]\nname = \"demo\"\nversion = \"1." + strconv.Itoa(index) +
				"\"\nsource = { registry = \"https://pypi.org/simple\" }\n\n")
		}
		return []byte(built.String())
	}
	result, allocated := allocatedBy(parseUV, build(1))
	if len(result.Entries) != 1 || result.Entries[0].Relationship != relationshipDirectRoot ||
		strings.Join(result.Entries[0].Groups, ",") != "dev" {
		t.Errorf("one record: %+v, want demo direct_root in dev", result.Entries)
	}
	if !raceEnabled && allocated > maxDecodeAllocation {
		t.Errorf("one record: allocated %d bytes, want at most %d", allocated, maxDecodeAllocation)
	}
	result, allocated = allocatedBy(parseUV, build(count))
	if !result.Malformed || len(result.Entries) != 0 {
		t.Errorf("many records: %+v, want malformed", result)
	}
	if !raceEnabled && allocated > maxDecodeAllocation {
		t.Errorf("many records: allocated %d bytes, want at most %d", allocated, maxDecodeAllocation)
	}
}

// TestUVUncertainGroupsAreBounded: a declaration with many groups that may name any of many
// records is checked against each record until one group is missing, so a file whose groups
// declare a name thousands of records have reads about as fast as one whose groups declare a
// name one record has. Before the check stopped, the first took about 16 times as long.
func TestUVUncertainGroupsAreBounded(t *testing.T) {
	if raceEnabled {
		t.Skip("the race detector changes the timing")
	}
	const count = 9000
	build := func(declared string) []byte {
		prefix := strings.Repeat("g", 110)
		var built strings.Builder
		built.WriteString("version = 1\nrequires-python = \">=3.9\"\n\n[manifest.dependency-groups]\n")
		for index := range count {
			built.WriteString(prefix + "s" + strconv.Itoa(index) + " = [{ name = \"" + declared +
				"\", marker = \"os_name == 'posix'\" }]\n")
		}
		for index := range maxGroupsPerItem {
			built.WriteString(prefix + "p" + strconv.Itoa(index) + " = [{ name = \"" + declared +
				"\" }]\n")
		}
		built.WriteString("\n[[package]]\nname = \"b\"\nversion = \"1.0\"\n" +
			"source = { registry = \"https://pypi.org/simple\" }\n")
		for index := range count {
			built.WriteString("\n[[package]]\nname = \"a\"\nversion = \"" + strconv.Itoa(index+1) +
				".0\"\nsource = { registry = \"https://pypi.org/simple\" }\n")
		}
		return []byte(built.String())
	}
	timed := func(data []byte) time.Duration {
		start := time.Now()
		if result := parseUV(data); len(result.Entries) != count+1 {
			t.Fatalf("%d entries, want %d", len(result.Entries), count+1)
		}
		return time.Since(start)
	}
	// The two files are read in turn, three times each, and the shortest read of each is kept,
	// so one slow read, or a busy runner during one part of the test, does not fail it
	// (CodeRabbit).
	manyData, oneData := build("a"), build("b")
	many, one := time.Duration(1<<63-1), time.Duration(1<<63-1)
	for range 3 {
		many, one = min(many, timed(manyData)), min(one, timed(oneData))
	}
	t.Logf("%v with %d records, %v with one", many, count, one)
	if many > 5*one {
		t.Errorf("%v with %d records, more than five times the %v with one", many, count, one)
	}
}

// TestUVDependencyResolution: a declaration that does not pick one package as uv reads it, or
// picks one the file does not have, makes the file malformed, and one that names its version and
// source is read.
func TestUVDependencyResolution(t *testing.T) {
	root := func(dependency string) string {
		return "[[package]]\nname = \"app\"\nversion = \"0.1.0\"\nsource = { virtual = \".\" }\n" +
			"dependencies = [" + dependency + "]\n\n"
	}
	two := uvRegistry("sphinx", "8.0.0") + uvRegistry("sphinx", "9.0.4")
	tree := "[[package]]\nname = \"tree\"\nsource = { directory = \"tree\" }\n\n"
	for name, testCase := range map[string]struct {
		content   string
		malformed bool
	}{
		"a name two packages have": {root(`{ name = "sphinx" }`) + two, true},
		"a version without source": {root(`{ name = "sphinx", version = "9.0.4" }`) + two, true},
		"a source without version": {root(`{ name = "sphinx", source = { registry = "https://pypi.org/simple" } }`) + two, true},
		"a name no package has":    {root(`{ name = "missing" }`), true},
		"a version and source":     {root(`{ name = "sphinx", version = "9.0.4", source = { registry = "https://pypi.org/simple" } }`) + two, false},
		"an explicit missing tree": {root(`{ name = "tree", source = { directory = "tree" } }`), true},
		"an explicit tree":         {root(`{ name = "tree", source = { directory = "tree" } }`) + tree, false},
		"a name one package has":   {root(`{ name = "sphinx" }`) + uvRegistry("sphinx", "9.0.4"), false},
		"a version no package has": {root(`{ name = "sphinx", version = "2.0.0" }`) + uvRegistry("sphinx", "9.0.4"), true},
		"an explicit missing name": {root(`{ name = "ghost", version = "1.0.0", source = { registry = "https://pypi.org/simple" } }`) + uvRegistry("sphinx", "9.0.4"), true},
		"one package twice":        {root(`{ name = "sphinx", version = "9.0.4", source = { registry = "https://pypi.org/simple" } }`) + uvRegistry("sphinx", "9.0.4") + uvRegistry("sphinx", "9.0.4.0"), true},
		"another source":           {root(`{ name = "sphinx", source = { registry = "https://other.example/simple" } }`) + uvRegistry("sphinx", "9.0.4"), true},
	} {
		result := parseUV([]byte(uvLock(testCase.content)))
		if result.Malformed != testCase.malformed {
			t.Errorf("%s: %+v, want malformed %v", name, result, testCase.malformed)
		}
	}
}

// TestUVGroupOrderIsDeterministic: when the declared-name budget runs out, the groups are read
// in sorted order, so the same file always keeps the same declarations.
func TestUVGroupOrderIsDeterministic(t *testing.T) {
	var built strings.Builder
	// The manifest's groups are specifiers the resolution check does not read, so the file is one
	// uv reads.
	built.WriteString("version = 1\nrequires-python = \">=3.9\"\n[manifest.dependency-groups]\n" +
		"a = [{ name = \"target\" }]\nb = [\n")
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

// TestPoetryScpLikeGitIsSSH: `PackageSpecification` keeps a git URL as `ParsedUrl.url` writes it,
// so a lock-version 1.1 or 2.0 record with the scp-like URL `git@github.com:o/r.git` and one with
// the `ssh://git@github.com/o/r.git` Poetry writes it as are one package, and one entry.
func TestPoetryScpLikeGitIsSSH(t *testing.T) {
	commit := strings.Repeat("d", 40)
	source := func(url string) string {
		return "[package.source]\ntype = \"git\"\nurl = \"" + url + "\"\nreference = \"main\"\n" +
			"resolved_reference = \"" + commit + "\""
	}
	for _, version := range []string{"1.1", "2.0"} {
		result := parsePoetry([]byte(poetryLock(version,
			poetryPackage("demo", "1.0", `category = "main"`, source("git@github.com:o/r.git")),
			poetryPackage("demo", "1.0", `category = "dev"`, source("ssh://git@github.com/o/r.git")))))
		if result.Malformed || result.DroppedValues != 0 || result.Unchecked != 0 ||
			len(result.Entries) != 1 {
			t.Errorf("%s: %+v, want one complete entry", version, result)
			continue
		}
		if entry := result.Entries[0]; entry.Kind != kindGit || entry.Host != "github.com" ||
			entry.DependencyType != dependencyTypeProd || strings.Join(entry.Groups, ",") != "dev,main" {
			t.Errorf("%s: entry %+v, want git from github.com, prod, groups dev,main", version, entry)
		}
	}
}

// TestPoetryGitIdentityFields: a `#`, a NUL or a colon in a git subdirectory or reference does not
// make two sources one identity, as Poetry compares each field on its own
// (`PackageSpecification.is_same_source_as`). A NUL in the subdirectory withholds the host
// (TestLocationNUL).
func TestPoetryGitIdentityFields(t *testing.T) {
	source := func(subdirectory, reference string) string {
		return "[package.source]\ntype = \"git\"\nurl = \"https://github.com/o/r.git\"\n" +
			"reference = \"" + reference + "\"\nsubdirectory = \"" + subdirectory + "\""
	}
	for name, sources := range map[string][2]string{
		"hash":  {source("a#b", "c"), source("a", "b#c")},
		"nul":   {source(`a\u0000b`, "c"), source("a", `b\u0000c`)},
		"colon": {source("1:a", "c"), source("1", ":ac")},
	} {
		result := parsePoetry([]byte(poetryLock("2.1",
			poetryPackage("demo", "1.0", `groups = ["main"]`, `files = []`, sources[0]),
			poetryPackage("demo", "1.0", `groups = ["test"]`, `files = []`, sources[1]))))
		if result.Malformed || len(result.Entries) != 2 {
			t.Errorf("%s: %+v, want one entry for each source", name, result)
			continue
		}
		for _, entry := range result.Entries {
			wantHost := "github.com"
			if name == "nul" && len(entry.Groups) == 1 && entry.Groups[0] == "main" {
				wantHost = ""
			}
			if len(entry.Groups) != 1 || entry.Host != wantHost {
				t.Errorf("%s: entry %+v, want host %q and one group", name, entry, wantHost)
			}
		}
	}
}

// TestPoetrySourceFieldsByType: a source field of another type tells packages apart from a
// string that prints the same, as Poetry compares them as written.
func TestPoetrySourceFieldsByType(t *testing.T) {
	urlSource := "[package.source]\ntype = \"url\"\nurl = \"https://example.com/demo-1.0.tar.gz\"\n"
	gitSource := "[package.source]\ntype = \"git\"\nurl = \"https://github.com/o/r.git\"\n"
	for name, sources := range map[string][2]string{
		"subdirectory": {urlSource + "subdirectory = 1", urlSource + `subdirectory = "\u00011"`},
		"untyped url":  {"[package.source]\ntype = 123\nurl = 1", "[package.source]\ntype = 123\nurl = \"1\""},
		"git commit": {gitSource + "resolved_reference = 1\nreference = \"a\"",
			gitSource + `resolved_reference = "\u00011"` + "\nreference = \"b\""},
	} {
		result := parsePoetry([]byte(poetryLock("2.1",
			poetryPackage("demo", "1.0", `groups = ["main"]`, `files = []`, sources[0]),
			poetryPackage("demo", "1.0", `groups = ["dev"]`, `files = []`, sources[1]))))
		if result.Malformed || len(result.Entries) != 2 {
			t.Errorf("%s: %+v, want one entry for each source", name, result)
			continue
		}
		for _, entry := range result.Entries {
			if len(entry.Groups) != 1 {
				t.Errorf("%s: entry %+v, want one group", name, entry)
			}
		}
	}
}

// TestPoetryLockedPackagesReplace: lock-version 2.1 is read by `Locker.locked_packages`, a dict
// keyed by `Package`, so a later record equal to an earlier one by `Package.__eq__` replaces the
// earlier one's groups and keeps its source, files and `optional`, and a record whose equality
// this table cannot decide withholds the groups and dependency type it may change.
func TestPoetryLockedPackagesReplace(t *testing.T) {
	git := func(url, fields string) string {
		return "[package.source]\ntype = \"git\"\nurl = \"" + url + "\"\n" + fields
	}
	optional := func(record string) string {
		return strings.Replace(record, "optional = false", "optional = true", 1)
	}
	hash := func(digit string) string {
		return `files = [{file = "demo-1.0.tar.gz", hash = "sha256:` + strings.Repeat(digit, 64) + `"}]`
	}
	// A want key is the name, and after `@` a tag, or `=` and the version the row must have.
	type want struct {
		groups, dependencyType, hash string
	}
	for name, testCase := range map[string]struct {
		packages []string
		want     map[string]want
		dropped  int
	}{
		"later group replaces": {[]string{
			poetryPackage("demo", "1.0", `groups = ["main"]`, `files = []`),
			poetryPackage("demo", "1.0", `groups = ["test"]`, `files = []`)},
			map[string]want{"demo": {"test", dependencyTypeDev, ""}}, 0},
		"canonical name and equal version": {[]string{
			poetryPackage("Foo_Bar", "1", `groups = ["main"]`, `files = []`),
			poetryPackage("foo.bar", "1.0.0", `groups = ["dev"]`, `files = []`)},
			map[string]want{"Foo_Bar": {"dev", dependencyTypeDev, ""}}, 0},
		// poetry-core normalizes only a phase label in lowercase, so one with a capital letter
		// is another version, and two spelled alike with capitals are one.
		"capital pre-release label": {[]string{
			poetryPackage("demo", "1.0A1", `groups = ["main"]`, `files = []`),
			poetryPackage("demo", "1.0a1", `groups = ["dev"]`, `files = []`)},
			map[string]want{"demo@=1.0A1": {"main", dependencyTypeProd, ""}, "demo@=1.0a1": {"dev", dependencyTypeDev, ""}}, 0},
		"capital development label": {[]string{
			poetryPackage("demo", "1.0DEV", `groups = ["main"]`, `files = []`),
			poetryPackage("demo", "1.0dev0", `groups = ["dev"]`, `files = []`)},
			map[string]want{"demo@=1.0DEV": {"main", dependencyTypeProd, ""}, "demo@=1.0dev0": {"dev", dependencyTypeDev, ""}}, 0},
		"capital post-release label": {[]string{
			poetryPackage("demo", "1.0.POST1", `groups = ["main"]`, `files = []`),
			poetryPackage("demo", "1.0.post1", `groups = ["dev"]`, `files = []`)},
			map[string]want{"demo@=1.0.POST1": {"main", dependencyTypeProd, ""}, "demo@=1.0.post1": {"dev", dependencyTypeDev, ""}}, 0},
		"capital labels spelled alike": {[]string{
			poetryPackage("demo", "1.0A1", `groups = ["main"]`, `files = []`),
			poetryPackage("demo", "1.0.A01", `groups = ["dev"]`, `files = []`)},
			map[string]want{"demo": {"dev", dependencyTypeDev, ""}}, 0},
		"alias and implicit post-release": {[]string{
			poetryPackage("demo", "1.0preview1-2", `groups = ["main"]`, `files = []`),
			poetryPackage("demo", "1.0rc1.post2", `groups = ["dev"]`, `files = []`)},
			map[string]want{"demo": {"dev", dependencyTypeDev, ""}}, 0},
		// A version this table does not decide does not withhold the groups of a package whose
		// source type differs, as `is_same_source_as` compares the types first.
		"source type before undecided version": {[]string{
			poetryPackage("demo", "1.0+18446744073709551616", `groups = ["main"]`, `files = []`,
				git("https://github.com/o/r.git", `resolved_reference = "abc"`)),
			poetryPackage("demo", "1.0", `groups = ["dev"]`, `files = []`)},
			map[string]want{"demo@1": {"main", dependencyTypeProd, ""}, "demo@2": {"dev", dependencyTypeDev, ""}}, 0},
		"first files and optional": {[]string{
			optional(poetryPackage("demo", "1.0", `groups = ["dev"]`, hash("a"))),
			poetryPackage("demo", "1.0", `groups = ["main"]`, hash("b"))},
			map[string]want{"demo": {"main", dependencyTypeOptional, "a"}}, 0},
		"git commit decides": {[]string{
			poetryPackage("demo", "1.0", `groups = ["main"]`, `files = []`,
				git("https://github.com/o/r.git", `reference = "main"`+"\nresolved_reference = \"abc\"")),
			poetryPackage("demo", "1.0", `groups = ["dev"]`, `files = []`,
				git("https://github.com/o/r.git", `reference = "v1"`+"\nresolved_reference = \"abc\""))},
			map[string]want{"demo": {"", "", ""}}, 2},
		"first equal key in order": {[]string{
			poetryPackage("demo", "1.0", `groups = ["main"]`, hash("a"),
				git("https://github.com/o/r.git", `reference = "abc"`)),
			poetryPackage("other", "1.0", `groups = ["main"]`, `files = []`),
			poetryPackage("demo", "1.0", `groups = ["dev"]`, hash("b"),
				git("https://github.com/o/r.git", `reference = "abd"`)),
			poetryPackage("demo", "1.0", `groups = ["test"]`, hash("c"),
				git("https://github.com/o/r.git", `reference = "ab"`))},
			map[string]want{"demo@a": {"", "", "a"}, "demo@b": {"", "", "b"}, "demo@c": {"", "", "c"},
				"other": {"main", dependencyTypeProd, ""}}, 6},
		// Gemini 3: a record equal to a withheld one, whose own key is not known, gives no other
		// record its groups, and every record of the name and version keeps its hash row.
		"prefix after a withheld record": {[]string{
			poetryPackage("demo", "1.0", `groups = ["dev"]`, hash("0"),
				"[package.source]\ntype = \"legacy\"\nurl = \"https://example.com/simple\"\nreference = \"ab\"\nresolved_reference = 1970-01-01T00:00:00Z"),
			poetryPackage("demo", "1.0", `groups = ["dev"]`, hash("1"),
				"[package.source]\ntype = \"legacy\"\nurl = \"https://example.com/simple\"\nreference = \"xy\"\nresolved_reference = 1970-01-01T00:00:00Z"),
			poetryPackage("demo", "1.0", `groups = ["dev"]`, hash("2"),
				"[package.source]\ntype = \"legacy\"\nurl = \"https://example.com/simple\"\nreference = \"xz\""),
			poetryPackage("demo", "1.0", `groups = ["main"]`, hash("3"),
				"[package.source]\ntype = \"legacy\"\nurl = \"https://example.com/simple\"\nreference = \"x\"")},
			map[string]want{"demo@0": {"", "", "0"}, "demo@1": {"", "", "1"}, "demo@2": {"", "", "2"},
				"demo@3": {"", "", "3"}}, 8},
		"equal commits, merged hash row kept": {[]string{
			poetryPackage("demo", "1.0", `groups = ["dev"]`, hash("a"),
				git("https://github.com/o/r.git", `reference = "ab"`+"\nresolved_reference = \"c1\"")),
			poetryPackage("demo", "1.0", `groups = ["main"]`, hash("b"),
				git("https://github.com/o/r.git", `reference = "x"`+"\nresolved_reference = \"c1\"")),
			poetryPackage("demo", "1.0", `groups = ["main"]`, hash("c"),
				git("https://github.com/o/r.git", `reference = "x"`))},
			map[string]want{"demo@a": {"", "", "a"}, "demo@b": {"", "", "b"}, "demo@c": {"", "", "c"}}, 6},
		"empty and missing subdirectory": {[]string{
			poetryPackage("demo", "1.0", `groups = ["main"]`, `files = []`,
				"[package.source]\ntype = \"url\"\nurl = \"https://example.com/demo-1.0.tar.gz\""),
			poetryPackage("demo", "1.0", `groups = ["test"]`, `files = []`,
				"[package.source]\ntype = \"url\"\nurl = \"https://example.com/demo-1.0.tar.gz\"\nsubdirectory = \"\"")},
			// A url source has no artifact kinds, so nothing is counted.
			map[string]want{"demo": {"main,test", dependencyTypeProd, ""}}, 0},
		// Each record has its own hash, so a row listed twice in place of the other fails
		// (CodeRabbit).
		"git urls written differently": {[]string{
			poetryPackage("demo", "1.0", `groups = ["main"]`, hash("a"),
				git("https://github.com/o/r.git", `resolved_reference = "abc"`)),
			poetryPackage("demo", "1.0", `groups = ["test"]`, hash("b"),
				git("https://github.com//o/r.git", `resolved_reference = "abc"`))},
			map[string]want{"demo@a": {"", "", "a"}, "demo@b": {"", "", "b"}}, 4},
		// A later record certainly equal to the first replaces its groups again, whatever an
		// undecided record between them did.
		"certain replacement after an undecided one": {[]string{
			poetryPackage("demo", "1.0", `groups = ["main"]`, hash("a"),
				git("https://github.com/o/a.git", `resolved_reference = "abc"`)),
			poetryPackage("demo", "1.0", `groups = ["dev"]`, hash("b"),
				git("https://github.com//o/b.git", `resolved_reference = "abc"`)),
			poetryPackage("demo", "1.0", `groups = ["test"]`, hash("c"),
				git("https://github.com/o/a.git", `resolved_reference = "abc"`))},
			map[string]want{"demo@a": {"test", dependencyTypeDev, "a"}, "demo@b": {"", "", "b"}}, 2},
		// `PackageSpecification` keeps a git url as `ParsedUrl.url` writes it, so two urls in the
		// allowlist are compared that way: a scp-like url and the `ssh://` url it is written as
		// are one package, and two other urls are two (Gemini).
		"scp-like and ssh git urls": {[]string{
			poetryPackage("demo", "1.0", `groups = ["main"]`, hash("a"),
				git("git@github.com:o/r.git", `resolved_reference = "abc"`)),
			poetryPackage("demo", "1.0", `groups = ["dev"]`, hash("b"),
				git("ssh://git@github.com/o/r.git", `resolved_reference = "abc"`))},
			map[string]want{"demo@a": {"dev", dependencyTypeDev, "a"}}, 0},
		"git urls in the allowlist that differ": {[]string{
			poetryPackage("demo", "1.0", `groups = ["main"]`, hash("a"),
				git("https://github.com/o/a.git", `resolved_reference = "abc"`)),
			poetryPackage("demo", "1.0", `groups = ["dev"]`, hash("b"),
				git("https://github.com/o/b.git", `resolved_reference = "abc"`))},
			map[string]want{"demo@a": {"main", dependencyTypeProd, "a"},
				"demo@b": {"dev", dependencyTypeDev, "b"}}, 0},
		"scp-like git url and one outside the allowlist": {[]string{
			poetryPackage("demo", "1.0", `groups = ["main"]`, hash("a"),
				git("git@github.com:o/r.git", `resolved_reference = "abc"`)),
			poetryPackage("demo", "1.0", `groups = ["dev"]`, hash("b"),
				git("ssh://git@GitHub.com/o/r.git", `resolved_reference = "abc"`))},
			// The second host is withheld too, as its url is outside the allowlist.
			map[string]want{"demo@a": {"", "", "a"}, "demo@b": {"", "", "b"}}, 5},
		"directory urls written differently": {[]string{
			poetryPackage("demo", "1.0", `groups = ["main"]`, hash("a"),
				"[package.source]\ntype = \"directory\"\nurl = \"demo\""),
			poetryPackage("demo", "1.0", `groups = ["test"]`, hash("b"),
				"[package.source]\ntype = \"directory\"\nurl = \"./demo\"")},
			map[string]want{"demo@a": {"", "", "a"}, "demo@b": {"", "", "b"}}, 4},
		// `is_same_source_as` is false for subdirectories or references that differ whatever the
		// urls compare as, so a url written differently does not withhold the groups (CodeRabbit).
		"git urls written differently, subdirectories differ": {[]string{
			poetryPackage("demo", "1.0", `groups = ["main"]`, hash("a"),
				git("https://github.com/o/r.git", "subdirectory = \"alpha\"\nresolved_reference = \"abc\"")),
			poetryPackage("demo", "1.0", `groups = ["test"]`, hash("b"),
				git("https://github.com//o/r.git", "subdirectory = \"beta\"\nresolved_reference = \"abc\""))},
			map[string]want{"demo@a": {"main", dependencyTypeProd, "a"},
				"demo@b": {"test", dependencyTypeDev, "b"}}, 0},
		"git urls written differently, references differ": {[]string{
			poetryPackage("demo", "1.0", `groups = ["main"]`, hash("a"),
				git("https://github.com/o/r.git", `reference = "main"`)),
			poetryPackage("demo", "1.0", `groups = ["test"]`, hash("b"),
				git("https://github.com//o/r.git", `reference = "v1"`))},
			map[string]want{"demo@a": {"main", dependencyTypeProd, "a"},
				"demo@b": {"test", dependencyTypeDev, "b"}}, 0},
		"directory urls written differently, subdirectories differ": {[]string{
			poetryPackage("demo", "1.0", `groups = ["main"]`, hash("a"),
				"[package.source]\ntype = \"directory\"\nurl = \"demo\"\nsubdirectory = \"alpha\""),
			poetryPackage("demo", "1.0", `groups = ["test"]`, hash("b"),
				"[package.source]\ntype = \"directory\"\nurl = \"./demo\"\nsubdirectory = \"beta\"")},
			map[string]want{"demo@a": {"main", dependencyTypeProd, "a"},
				"demo@b": {"test", dependencyTypeDev, "b"}}, 0},
		"directory urls written differently, one subdirectory missing": {[]string{
			poetryPackage("demo", "1.0", `groups = ["main"]`, hash("a"),
				"[package.source]\ntype = \"directory\"\nurl = \"demo\""),
			poetryPackage("demo", "1.0", `groups = ["test"]`, hash("b"),
				"[package.source]\ntype = \"directory\"\nurl = \"./demo\"\nsubdirectory = \"\"")},
			map[string]want{"demo@a": {"main", dependencyTypeProd, "a"},
				"demo@b": {"test", dependencyTypeDev, "b"}}, 0},
	} {
		result := parsePoetry([]byte(poetryLock("2.1", testCase.packages...)))
		if result.Malformed || len(result.Entries) != len(testCase.want) ||
			result.DroppedValues != testCase.dropped {
			t.Errorf("%s: %+v, want %d entries and %d dropped values", name, result,
				len(testCase.want), testCase.dropped)
			continue
		}
		// Each row matches one expectation of its name, and each expectation is matched once.
		used := map[string]bool{}
		for _, entry := range result.Entries {
			matched := ""
			for key, expected := range testCase.want {
				keyName, tag, _ := strings.Cut(key, "@")
				version, versioned := strings.CutPrefix(tag, "=")
				// The whole list is compared with the whole digest, so a later record's hash
				// appended to the first record's, or another digest, fails (CodeRabbit).
				var wantHashes []string
				if expected.hash != "" {
					wantHashes = []string{"sha256:" + strings.Repeat(expected.hash, 64)}
				}
				hashOK := slices.Equal(entry.Hashes, wantHashes)
				if keyName == entry.Name && !used[key] && (!versioned ||
					entry.Version == version) &&
					strings.Join(entry.Groups, ",") == expected.groups &&
					entry.DependencyType == expected.dependencyType && hashOK {
					matched = key
					break
				}
			}
			if matched == "" {
				t.Errorf("%s: entry %+v, want one of %+v", name, entry, testCase.want)
			}
			used[matched] = true
		}
	}
}

// TestMergeKeepsWithheldType: a record whose dependency type is withheld may be prod, so an entry
// it merges into reports a narrower type from another record as withheld, and prod as prod.
// lock-version 2.0 is read by `locked_repository`, which keeps both records.
func TestMergeKeepsWithheldType(t *testing.T) {
	withheld := strings.Replace(poetryPackage("foo", "1.0", `category = "main"`, `files = []`),
		"optional = false", "optional = 0", 1)
	for name, testCase := range map[string]struct {
		packages []string
		want     string
	}{
		"optional before": {[]string{strings.Replace(poetryPackage("foo", "1.0", `category = "main"`,
			`files = []`), "optional = false", "optional = true", 1), withheld}, ""},
		"dev after": {[]string{withheld, poetryPackage("foo", "1.0", `category = "dev"`,
			`files = []`)}, ""},
		"prod after": {[]string{withheld, poetryPackage("foo", "1.0", `category = "main"`,
			`files = []`)}, dependencyTypeProd},
	} {
		result := parsePoetry([]byte(poetryLock("2.0", testCase.packages...)))
		if len(result.Entries) != 1 || result.Entries[0].DependencyType != testCase.want ||
			result.DroppedValues != 1 {
			t.Errorf("%s: %+v, want one entry with dependency type %q", name, result, testCase.want)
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
	if len(result.Entries) != records {
		t.Fatalf("%d entries, want %d", len(result.Entries), records)
	}
	if len(result.Entries[0].Hashes) != 1 {
		t.Errorf("first %+v, want the one shared hash", result.Entries[0])
	}
	if !raceEnabled && allocated > maxDecodeAllocation {
		t.Errorf("allocated %d bytes, want at most %d", allocated, maxDecodeAllocation)
	}
}

// TestPoetryEmptyHash: a hash that is present and empty is recorded and dropped, and a file with
// no hash is neither. Each withholds its package's kinds, as Poetry matches neither, counted too.
func TestPoetryEmptyHash(t *testing.T) {
	result := parsePoetry([]byte(poetryLock("2.1",
		poetryPackage("empty", "1.0", `groups = ["main"]`, `files = [{file = "empty-1.0.tar.gz", hash = ""}]`),
		poetryPackage("none", "1.0", `groups = ["main"]`, `files = [{file = "none-1.0.tar.gz"}]`))))
	// Both rows are required, so a missing row's zero values cannot pass, and neither has kinds
	// (CodeRabbit).
	entries := byName(result)
	empty, emptyListed := entries["empty@1.0"]
	none, noneListed := entries["none@1.0"]
	if !emptyListed || !noneListed || !empty.HashesRecorded || none.HashesRecorded ||
		empty.ArtifactKinds != 0 || none.ArtifactKinds != 0 || result.DroppedValues != 3 {
		t.Errorf("entries %+v, %d dropped values, want empty recorded and dropped, none neither, "+
			"both listed without kinds", result.Entries, result.DroppedValues)
	}
}

// TestPipenvMetaIsStreamed: an 8 MiB `_meta` of sources, valid or not, or of keys, is read in one
// pass without a value kept for each element.
func TestPipenvMetaIsStreamed(t *testing.T) {
	if raceEnabled {
		t.Skip("the race detector inflates allocation, so the run without it checks these")
	}
	const size = 8 << 20
	for name, testCase := range map[string]struct {
		prefix, element, last string
		malformed             bool
	}{
		"sources with no url": {`"sources": [`, `{},`, `{}]`, true},
		"sources":             {`"sources": [`, `{"name": "s", "url": ""},`, `{"name": "t", "url": ""}]`, false},
		"keys":                {`"sources": [], `, `"k": 0,`, `"k": 0`, false},
		"hash keys":           {`"sources": [], "hash": {`, `"k": 0,`, `"sha256": 1}`, false},
		"hash sha256 object":  {`"sources": [], "hash": {"sha256": {`, `"k": 0,`, `"k": 0}}`, false},
	} {
		data := []byte(`{"_meta": {"hash": {}, "requires": {}, "pipfile-spec": 6, ` + testCase.prefix +
			strings.Repeat(testCase.element, size/len(testCase.element)) + testCase.last +
			`}, "default": {"demo": {"version": "==1.0", "index": "s"}}}`)
		result, allocated := allocatedBy(parsePipenv, data)
		t.Logf("%s: %.1f MiB allocated", name, float64(allocated)/(1<<20))
		if result.Malformed != testCase.malformed {
			t.Errorf("%s: %+v, want malformed %v", name, result, testCase.malformed)
		}
		if allocated > 64<<20 {
			t.Errorf("%s: allocated %d bytes, want at most 64 MiB", name, allocated)
		}
	}
}

// TestPipenvCustomCategoryNotAnObject: plette's `Lockfile.validate` checks every top-level key
// other than `_meta` as a category, so a custom category that is not an object, `null` included,
// makes the file malformed, unless a later value of that key is an object, while a null `default`
// is one a plain `pipenv install` rewrites as empty.
func TestPipenvCustomCategoryNotAnObject(t *testing.T) {
	for categories, malformed := range map[string]bool{
		`, "docs": "x"`:             false,
		`, "lint": [1]`:             false,
		`, "docs": null`:            false,
		`, "default": null`:         true,
		`, "docs": "x", "docs": {}`: true,
		`, "docs": {}, "docs": 1`:   false,
	} {
		result := parsePipenv([]byte(pipfileLock(`"pipfile-spec": 6, `,
			`, "default": {"requests": {"version": "==2.32.3"}}`+categories)))
		if result.Malformed == malformed {
			t.Errorf("%s: %+v, want malformed %v", categories, result, !malformed)
		}
	}
}

// TestPipenvFileURLWithoutSlashes: a `file:` value with no `//` is still read as a URL, so it is
// local and its query is counted.
func TestPipenvFileURLWithoutSlashes(t *testing.T) {
	result := parsePipenv([]byte(pipfileLock(`"pipfile-spec": 6, `,
		`, "default": {"pkg": {"version": "==1.0", "file": "file:vendor/pkg-1.0.whl?token=abc"},`+
			` "drive": {"version": "==1.0", "file": "C:/vendor/drive-1.0.whl"}}`)))
	entries := byName(result)
	if entries["pkg@1.0"].Kind != kindLocal || entries["drive@1.0"].Kind != kindLocal ||
		result.DroppedValues != 1 {
		t.Errorf("%+v, want both local and the query counted", result)
	}
}

// TestPipenvSourceNameRepeatedNull: a source whose last `name` is null fails plette's `Source`
// schema, as pipenv's JSON reader keeps the last of a repeated key.
func TestPipenvSourceNameRepeatedNull(t *testing.T) {
	result := parsePipenv([]byte(`{"_meta": {"hash": {}, "requires": {}, "pipfile-spec": 6, "sources": [` +
		`{"name": "pypi", "name": null, "url": "https://evil.example/simple"}, ` +
		`{"name": "pypi", "url": "https://pypi.org/simple"}]}, ` +
		`"default": {"requests": {"version": "==2.32.3", "index": "pypi"}}}`))
	if !result.Malformed {
		t.Errorf("%+v, want malformed", result)
	}
}

// TestPipenvRepositories: a pinned Mercurial, Subversion or Bazaar entry reports its URL's host
// when it is an `http` or `https` URL and counts its credentials whatever its scheme, a
// repository field that is not a string drops the entry, an empty one with no version drops the
// entry, and a subdirectory is part of a repository's identity. An https repository with user
// information and an `svn://` one are outside the version control allowlist, so their kind and
// host are withheld and counted.
func TestPipenvRepositories(t *testing.T) {
	const commit = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	result := parsePipenv([]byte(pipfileLock(`"pipfile-spec": 6, `,
		`, "default": {"pkg": {"hg": "https://alice:secret@hg.example.com/repo", "version": "==1.0"},`+
			` "svnpkg": {"svn": "svn://alice@svn.example.com/repo", "version": "==1.0"},`+
			` "emptyhg": {"hg": ""}, "badhg": {"hg": 123},`+
			` "sub": {"git": "https://github.com/o/r.git", "ref": "`+commit+`", "subdirectory": "a", "version": "==1.0"}},`+
			` "develop": {"sub": {"git": "https://github.com/o/r.git", "ref": "`+commit+`", "subdirectory": "b", "version": "==1.0"}}`)))
	subs := 0
	for _, entry := range result.Entries {
		if entry.Name == "sub" {
			subs++
		}
	}
	// Both repositories stay listed with their location withheld, so a missing row's zero
	// values cannot pass (CodeRabbit).
	entries := byName(result)
	for _, key := range []string{"pkg@1.0", "svnpkg@1.0"} {
		if entry, listed := entries[key]; !listed || entry.Kind != "" || entry.Host != "" {
			t.Errorf("%s: listed %v as %+v, want listed with kind and host withheld", key, listed, entry)
		}
	}
	if result.DroppedValues != 2 || result.Dropped != 2 || subs != 2 {
		t.Errorf("%+v, want two values and two entries dropped, two sub", result)
	}
}

// TestSCPAddressUsers: an scp-like address reports its host whatever its user, and is clean only
// with the `git` user and no password.
func TestSCPAddressUsers(t *testing.T) {
	for raw, wantClean := range map[string]bool{
		"git@github.com:o/r.git":          true,
		"alice:secret@github.com:o/r.git": false,
		"deploy@github.com:o/r.git":       false,
		"git@github.com:/srv/r.git":       true,
		"alice:secret@github.com:/srv/r":  false,
	} {
		location, clean := remoteLocation(raw, nil)
		if location.Kind != kindGit || location.Host != "github.com" || clean != wantClean {
			t.Errorf("remoteLocation(%q) = %+v, %v, want git from github.com, clean %v", raw,
				location, clean, wantClean)
		}
	}
}

// TestLocationSchemes: a `file:` or `git+file:` value with an `@` and a later `:` is a local URL,
// not an scp-like address, and a query on a URL of a scheme this reader does not know is counted.
func TestLocationSchemes(t *testing.T) {
	for raw, want := range map[string]struct {
		kind  string
		clean bool
	}{
		"file:alice@example.com:pkg-1.0.0.whl":    {kindLocal, true},
		"git+file:alice@example.com:repo":         {kindGit, true},
		"svn://svn.example.com/repo?token=secret": {"", false},
		"svn://svn.example.com/repo#frag?x":       {"", true},
	} {
		location, clean := remoteLocation(raw, nil)
		if location.Kind != want.kind || location.Host != "" || clean != want.clean {
			t.Errorf("remoteLocation(%q) = %+v, %v, want kind %q, clean %v", raw, location, clean,
				want.kind, want.clean)
		}
	}
}

// TestUVGitSourceAuthority: a git source whose URL uv's parser accepts is read, and one it refuses,
// with no `:` after its scheme, a `file` host with a port, user information or an IPv4 address past
// range, an `https` host that is not a valid IPv4 address but ends in a number or has a forbidden
// character once percent-decoded, no host for https, an unclosed bracket, a bracketed value that
// is not an IPv6 address, a second port, a port with no host, a space in the host or a port past
// 65535, is outside the allowlist, so it is refused or counted as unchecked, never read as is. A
// lock with each refused source is malformed, or lists the package with its host withheld and
// counts the source as unchecked.
func TestUVGitSourceAuthority(t *testing.T) {
	commit := strings.Repeat("a", 40)
	for location, want := range map[string]bool{
		"https://github.com/o/r#" + commit:              true,
		"https://[::1]:8080/r#" + commit:                true,
		"ssh://git@github.com:22/o/r#" + commit:         true,
		"file:///srv/r#" + commit:                       true,
		"https://#" + commit:                            false,
		"https://user@/r#" + commit:                     false,
		"https://[bad/r#" + commit:                      false,
		"http://host:99999/r#" + commit:                 false,
		"http://host:8a/r#" + commit:                    false,
		"https://github.com:443:80/o/r#" + commit:       false,
		"https://[]/o/r#" + commit:                      false,
		"https://[notipv6]/o/r#" + commit:               false,
		"https://[127.0.0.1]/o/r#" + commit:             false,
		"https://[fe80::1%25eth0]/o/r#" + commit:        false,
		"ssh://:22/o/r#" + commit:                       false,
		"ssh://git@:/o/r#" + commit:                     false,
		"https://git hub.com/o/r#" + commit:             false,
		"ssh://git@host:/o/r#" + commit:                 true,
		"http#" + commit:                                false,
		"HTTPS#" + commit:                               false,
		"ssh#" + commit:                                 false,
		"file#" + commit:                                false,
		"file://localhost:8080/srv/r#" + commit:         false,
		"file://user@localhost/srv/r#" + commit:         false,
		"file://256.256.256.256/srv/r#" + commit:        false,
		"file://localhost/srv/r#" + commit:              true,
		"file://C:/srv/r#" + commit:                     true,
		"https://256.1.1.1/o/r#" + commit:               false,
		"https://1.2.3.4.5/o/r#" + commit:               false,
		"https://git%20hub.com/o/r#" + commit:           false,
		"https://a%2fb/o/r#" + commit:                   false,
		"https://%zz.example/o/r#" + commit:             false,
		"https://git\x01hub.com/o/r#" + commit:          false,
		"https://127.1/o/r#" + commit:                   true,
		"https://0x7f.1/o/r#" + commit:                  true,
		"https://1.2.3.04/o/r#" + commit:                true,
		"https://1.2.3.4./o/r#" + commit:                true,
		"https:github.com/o/r#" + commit:                true,
		"https:/github.com/o/r#" + commit:               true,
		"https://github.com\\o\\r#" + commit:            true,
		"ssh:github.com/o/r#" + commit:                  true,
		"https://1.08/repo#" + commit:                   false,
		"https://foo.08/repo#" + commit:                 false,
		"https://foo.8/repo#" + commit:                  false,
		"file://[::1]@host/repo#" + commit:              false,
		"ssh://user@/repo#" + commit:                    false,
		"ssh://@/repo#" + commit:                        false,
		"ssh://git@/o/r#" + commit:                      false,
		"https://1.2.3.08/o/r#" + commit:                false,
		"https://08/o/r#" + commit:                      false,
		"file://1.2.3.08/o/r#" + commit:                 false,
		"https://user/name:password@domain/a#" + commit: false,
		"ssh://git@host/a:b@c#" + commit:                false,
		"https:/x/a:b@c#" + commit:                      false,
		"https://u:p@host/a:b@c#" + commit:              true,
		"https://u:@host/a:b@c#" + commit:               false,
		"https://host/a://b@c#" + commit:                true,
		"file:///srv/a:b@c#" + commit:                   true,
		"https://h/a:b/../@c#" + commit:                 true,
		"https://h/a:b/%2E%2e/@c#" + commit:             true,
		"https://h/a:b/..\\@c#" + commit:                true,
		"ssh://git@host/a:b/../@c#" + commit:            true,
		"https://h/a/./b:c@d#" + commit:                 false,
		"https://h/a:b/c/../@d#" + commit:               false,
	} {
		got := uvGitSource(location)
		if (want && !got) || (!want && got && uvPlainGit(location)) {
			t.Errorf("uvGitSource(%q) = %v, allowlist %v, want read %v", location, got,
				uvPlainGit(location), want)
		}
		if want {
			continue
		}
		var quoted strings.Builder
		for _, char := range location {
			switch {
			case char == '\\' || char == '"':
				quoted.WriteString(`\` + string(char))
			case char < ' ' || char == 0x7f:
				quoted.WriteString(`\u00` + strconv.FormatInt(int64(char)>>4, 16) +
					strconv.FormatInt(int64(char)&15, 16))
			default:
				quoted.WriteRune(char)
			}
		}
		result := parseUV([]byte(uvLock("[[package]]\nname = \"demo\"\nversion = \"1.0.0\"\n" +
			"source = { git = \"" + quoted.String() + "\" }\n\n")))
		entry, listed := byName(result)["demo@1.0.0"]
		if !result.Malformed && (!listed || entry.Host != "" || result.Unchecked < 1) {
			t.Errorf("parseUV with git source %q: %+v, want malformed or demo with its host "+
				"withheld and counted as unchecked", location, result)
		}
	}
}

// TestUVGitSourceInputCleaning: uv's URL parser removes tabs and newlines and trims control
// characters and spaces from both ends of a git source, so such a source is listed with its host,
// and a dependency that names it without them names the same package.
func TestUVGitSourceInputCleaning(t *testing.T) {
	commit := strings.Repeat("a", 40)
	for _, written := range []string{`https://exa\tmple.com/o/r#` + commit,
		` https://example.com/o/r\n#` + commit, `\u0001https://example.com/o/\rr#` + commit + ` `} {
		result := parseUV([]byte(uvLock("[[package]]\nname = \"app\"\nversion = \"0.1.0\"\n"+
			"source = { virtual = \".\" }\ndependencies = [{ name = \"demo\", source = { git = "+
			"\"https://example.com/o/r#"+commit+"\" } }]\n\n",
			"[[package]]\nname = \"demo\"\nversion = \"1.0.0\"\nsource = { git = \""+written+
				"\" }\n\n")))
		entry := byName(result)["demo@1.0.0"]
		if result.Malformed || entry.Host != "example.com" ||
			entry.Relationship != relationshipDirectRoot {
			t.Errorf("%s: %+v, want demo direct_root from example.com", written, result)
		}
	}
}

// TestUVNamesUVRefuses: uv refuses a file with a package, dependency or member name, or an extra
// or group name, its name grammar does not accept, so such a file is malformed, while a name uv
// accepts that the table does not report is dropped and counted.
func TestUVNamesUVRefuses(t *testing.T) {
	root := func(extra string) string {
		return "[[package]]\nname = \"app\"\nversion = \"0.1.0\"\nsource = { virtual = \".\" }\n" +
			extra + "\n"
	}
	for name, lock := range map[string]string{
		"package":    uvLock(uvRegistry("idna", "3.10"), uvRegistry("-pkg", "1.0")),
		"dependency": uvLock(root("dependencies = [{ name = \"idna_\" }]\n"), uvRegistry("idna", "3.10")),
		"member":     uvLock("[manifest]\nmembers = [\"app.\"]\n\n", root(""), uvRegistry("idna", "3.10")),
		"requirement": uvLock("[manifest]\nrequirements = [{ name = \"\" }]\n\n", root(""),
			uvRegistry("idna", "3.10")),
		"extra": uvLock(root("\n[package.optional-dependencies]\n\"a b\" = [{ name = \"idna\" }]\n"),
			uvRegistry("idna", "3.10")),
		"group": uvLock(root("\n[package.dev-dependencies]\n\"_dev\" = [{ name = \"idna\" }]\n"),
			uvRegistry("idna", "3.10")),
	} {
		if result := parseUV([]byte(lock)); !result.Malformed || len(result.Entries) != 0 {
			t.Errorf("%s: %+v, want malformed", name, result)
		}
	}
	result := parseUV([]byte(uvLock(uvRegistry("idna", "3.10"),
		uvRegistry(strings.Repeat("a", maxNameLen+1), "1.0"))))
	if result.Malformed || len(result.Entries) != 1 || result.Dropped != 1 {
		t.Errorf("%+v, want idna listed and one package dropped", result)
	}
}

// TestUVNamesInUnreadFields: uv refuses a file with a name outside its grammar in a field the
// table does not otherwise read, and a malformed `conflicts` set, so such a file is malformed.
func TestUVNamesInUnreadFields(t *testing.T) {
	lock := func(top, extra string) string {
		return "version = 1\nrequires-python = \">=3.12\"\n" + top + "\n\n[[package]]\nname = \"app\"\n" +
			"version = \"0.1.0\"\nsource = { virtual = \".\" }\n" + extra + "\n\n" +
			uvRegistry("idna", "3.10")
	}
	for name, testCase := range map[string]struct {
		top, extra string
		malformed  bool
	}{
		"valid": {`conflicts = [[{ package = "app", extra = "a" }, { package = "app", group = "b" }]]` +
			"\n[options]\nprerelease-package = { idna = \"allow\" }\n[manifest]\n" +
			`default-groups = ["dev"]` + "\n" + `constraints = [{ name = "idna", extras = ["x"] }]` + "\n" +
			`overrides = [{ package = { name = "idna" }, dependencies = [{ name = "six" }] }, { name = "six" }]` +
			"\n" + `excludes = ["six", { package = { name = "idna" }, dependencies = ["six"] }]` + "\n" +
			`dependency-metadata = [{ name = "six", requires-dist = [" idna [ a , b ] >=1", "x"] }]`,
			`dependencies = [{ name = "idna", extra = ["socks"] }]` + "\ndefault-groups = \"all\"\n" +
				"[package.metadata]\n" + `requires-dist = [{ name = "idna", extras = ["socks"] }]` + "\n" +
				`provides-extras = ["a"]` + "\n[package.metadata.requires-dev]\n" + `dev = [{ name = "idna" }]`,
			false},
		"dependency extra":            {"", `dependencies = [{ name = "idna", extra = ["-socks"] }]`, true},
		"provides-extras":             {"", "[package.metadata]\n" + `provides-extras = ["a_"]`, true},
		"requires-dist":               {"", "[package.metadata]\n" + `requires-dist = [{ name = ".idna" }]`, true},
		"requirement group":           {"", "[package.metadata]\n" + `requires-dist = [{ name = "idna", groups = ["a b"] }]`, true},
		"requires-dev key":            {"", "[package.metadata.requires-dev]\n" + `"-dev" = []`, true},
		"requires-dev and alias":      {"", "[package.metadata]\nrequires-dev = {}\ndependency-groups = {}", true},
		"package default-groups":      {"", `default-groups = ["dev", "_x"]`, true},
		"default-groups string":       {"", `default-groups = "dev"`, true},
		"group-requires-python":       {"", "[package.group-requires-python]\n" + `"x-" = ">=3"`, true},
		"conflict package":            {`conflicts = [[{ package = "-app", extra = "a" }, { package = "app", extra = "b" }]]`, "", true},
		"conflict extra":              {`conflicts = [[{ package = "app", extra = "a." }, { package = "app", extra = "b" }]]`, "", true},
		"conflict one item":           {`conflicts = [[{ package = "app", extra = "a" }, { package = "App", extra = "A" }]]`, "", true},
		"conflict no package":         {`conflicts = [[{ extra = "a" }, { package = "app", extra = "b" }]]`, "", true},
		"conflict both":               {`conflicts = [[{ package = "app", extra = "a", group = "g" }, { package = "app" }]]`, "", true},
		"conflict unknown key":        {`conflicts = [[{ package = "app", marker = "x" }, { package = "app", extra = "b" }]]`, "", true},
		"prerelease-package":          {"[options]\nprerelease-package = { \"idna-\" = \"allow\" }", "", true},
		"exclude-newer-package":       {"[options]\nexclude-newer-package = { \"_idna\" = \"2024-01-01T00:00:00Z\" }", "", true},
		"manifest default-groups":     {"[manifest]\ndefault-groups = [\"-\"]", "", true},
		"constraint":                  {"[manifest]\n" + `constraints = [{ name = "idna", extras = ["x-"] }]`, "", true},
		"build-constraint":            {"[manifest]\n" + `build-constraints = [{ name = "set uptools" }]`, "", true},
		"build-constraint hashes":     {"[manifest]\n" + `build-constraints = [{ name = "wheel", hashes = 1 }]`, "", true},
		"build-constraint hash item":  {"[manifest]\n" + `build-constraints = [{ name = "wheel", hashes = [1] }]`, "", true},
		"build-constraint hash list":  {"[manifest]\n" + `build-constraints = [{ name = "wheel", hashes = ["sha256:00"] }]`, "", false},
		"override string":             {"[manifest]\n" + `overrides = ["six"]`, "", true},
		"override both fail":          {"[manifest]\n" + `overrides = [{ package = { name = "idna" }, dependencies = [{ name = "-six" }] }]`, "", true},
		"exclude name":                {"[manifest]\n" + `excludes = ["six_"]`, "", true},
		"exclude table":               {"[manifest]\n" + `excludes = [{ package = { name = "idna" }, dependencies = ["-six"] }]`, "", true},
		"metadata name":               {"[manifest]\n" + `dependency-metadata = [{ name = "-six" }]`, "", true},
		"metadata requires-dist":      {"[manifest]\n" + `dependency-metadata = [{ name = "six", requires-dist = ["idna-"] }]`, "", true},
		"metadata extras":             {"[manifest]\n" + `dependency-metadata = [{ name = "six", requires-dist = ["idna[a,]"] }]`, "", true},
		"manifest requirement extras": {"[manifest]\n" + `requirements = [{ name = "idna", extras = ["."] }]`, "", true},
	} {
		result := parseUV([]byte(lock(testCase.top, testCase.extra)))
		if result.Malformed != testCase.malformed {
			t.Errorf("%s: %+v, want malformed %v", name, result, testCase.malformed)
		}
	}
}

// TestPEP508Names: the name and extras that begin a PEP 508 string are read as uv's parser reads
// them, and the rest is not.
func TestPEP508Names(t *testing.T) {
	for requirement, want := range map[string]bool{
		"idna": true, "  idna>=1": true, "idna [a, b.c ] ; x": true, "idna[]": true, "idna @ x": true,
		"": false, "-idna": false, "idna-": false, "idna-[a]": false, "idna[,a]": false,
		"idna[a b]": false, "idna[a": false, "idna[a,": false, "idna[a-]": false, "idna[a!]": false,
		"idna[a]junk": true, "id\u00e9na": true, "\u00e9idna": false,
	} {
		if got := pep508Names(requirement); got != want {
			t.Errorf("pep508Names(%q) = %v, want %v", requirement, got, want)
		}
	}
}

// TestUVManifestRequirements: the manifest's requirements are uv's Requirement, which ignores a
// key it does not know, so an empty `version` there is read and the name is declared.
func TestUVManifestRequirements(t *testing.T) {
	result := parseUV([]byte(uvLock("[manifest]\nmembers = [\"app\"]\nrequirements = "+
		"[{ name = \"requests\", specifier = \">=2\", version = \"\" }]\n\n",
		uvRegistry("requests", "2.32.3"))))
	if entry := byName(result)["requests@2.32.3"]; result.Malformed ||
		entry.Relationship != relationshipDirectRoot {
		t.Errorf("%+v, want requests direct_root", result)
	}
}

// TestUVVersionEquality: a dependency's version names the package whose version PEP 440 defines as
// equal, as uv compares them, and a source tree at "." is the one at "".
func TestUVVersionEquality(t *testing.T) {
	for version, want := range map[string]string{
		"1.0": "0!1", "1.0.0": "0!1", "v01.2": "0!1.2", "1!2.0": "1!2", "1.0ALPHA1": "0!1a1",
		"1.0-preview.2": "0!1rc2", "1.0c": "0!1rc0", "1.0-1": "0!1.post1", "1.0.rev": "0!1.post0",
		"1.0_DEV-3": "0!1.dev3", "1.0+Ubuntu-01": "0!1+ubuntu.1", "x": "x", "": "",
	} {
		if got := pep440Key(version); got != want {
			t.Errorf("pep440Key(%q) = %q, want %q", version, got, want)
		}
	}
	result := parseUV([]byte(uvLock("[[package]]\nname = \"app\"\nversion = \"0.1.0\"\n"+
		"source = { virtual = \".\" }\ndependencies = [{ name = \"sphinx\", version = \"9.0.4.0\", "+
		"source = { registry = \"https://pypi.org/simple\" } }, { name = \"tree\", source = "+
		"{ directory = \".\" } }]\n\n", uvRegistry("sphinx", "8.0.0"), uvRegistry("sphinx", "9.0.4"),
		"[[package]]\nname = \"tree\"\nversion = \"1.0\"\nsource = { directory = \"\" }\n\n")))
	entries := byName(result)
	if result.Malformed || entries["sphinx@9.0.4"].Relationship != relationshipDirectRoot ||
		entries["sphinx@8.0.0"].Relationship != relationshipIndirect ||
		entries["tree@1.0"].Relationship != relationshipDirectRoot {
		t.Errorf("%+v, want sphinx 9.0.4 and tree direct_root", result)
	}
}

// TestUVURLSubdirectory: two packages from different subdirectories of one archive are two
// entries, and a dependency naming one subdirectory picks only that package.
func TestUVURLSubdirectory(t *testing.T) {
	archive := func(subdirectory string) string {
		return "[[package]]\nname = \"foo\"\nversion = \"1.0\"\nsource = { url = " +
			"\"https://files.example.com/repo.tar.gz\", subdirectory = \"" + subdirectory + "\" }\n\n"
	}
	root := "[[package]]\nname = \"app\"\nversion = \"0.1.0\"\n" +
		"source = { virtual = \".\" }\ndependencies = [{ name = \"foo\", version = \"1.0\", source = " +
		"{ url = \"https://files.example.com/repo.tar.gz\", subdirectory = \"one\" } }]\n\n"
	// Entries are in file order, so the direct one is at the position of `one` in either order.
	for _, order := range [][2]string{{"one", "two"}, {"two", "one"}} {
		result := parseUV([]byte(uvLock(root, archive(order[0]), archive(order[1]))))
		direct := slices.Index(order[:], "one")
		if result.Malformed || len(result.Entries) != 2 ||
			result.Entries[direct].Relationship != "direct_root" ||
			result.Entries[1-direct].Relationship != "indirect" {
			t.Errorf("order %v: %+v, want the one subdirectory direct_root", order, result)
		}
	}
}

// TestUVOtherPackagesDoNotSpendTheNameBudget: a dependency package that sorts before the root and
// declares more names than the budget keeps does not truncate the root's declarations.
func TestUVOtherPackagesDoNotSpendTheNameBudget(t *testing.T) {
	var many strings.Builder
	// Each extra lists each of 100 packages once, as uv refuses one edge twice in a list.
	const targets = 100
	many.WriteString("[[package]]\nname = \"aaa\"\nversion = \"1.0\"\n" +
		"source = { registry = \"https://pypi.org/simple\" }\n\n[package.optional-dependencies]\n")
	for group := range maxRecordsPerFile/targets + 1 {
		many.WriteString("e" + strconv.Itoa(group) + " = [")
		for target := range targets {
			many.WriteString("{ name = \"t" + strconv.Itoa(target) + "\" },")
		}
		many.WriteString("]\n")
	}
	many.WriteString("\n")
	for target := range targets {
		many.WriteString("[[package]]\nname = \"t" + strconv.Itoa(target) + "\"\nversion = \"1.0\"\n" +
			"source = { registry = \"https://pypi.org/simple\" }\n\n")
	}
	result := parseUV([]byte(uvLock(many.String(), uvRoot, uvRegistry("requests", "2.32.3"),
		uvRegistry("pytest", "8.3.3"))))
	relationships := map[string]string{}
	for _, entry := range result.Entries {
		relationships[entry.Name] = entry.Relationship
	}
	if result.Malformed || result.Truncated || relationships["requests"] != relationshipDirectRoot {
		t.Errorf("%+v, want requests direct_root and nothing truncated", result)
	}
}

// TestUVEmptyVersion: uv parses a present version as a PEP 440 version, so an empty one makes the
// file malformed whatever the package's source.
func TestUVEmptyVersion(t *testing.T) {
	result := parseUV([]byte(uvLock("[[package]]\nname = \"demo\"\nversion = \"\"\n" +
		"source = { url = \"https://example.com/demo.tar.gz\" }\n\n")))
	if !result.Malformed {
		t.Errorf("%+v, want malformed", result)
	}
}

// TestTOMLByteOrderMark: a UTF-8 byte order mark the decoder reads past does not hide the table
// header after it from the decode estimate, and the other pre-scan limits apply after it too. uv
// reads a uv.lock after a UTF-8 mark, Poetry refuses a poetry.lock with one, and a UTF-16 mark is
// not UTF-8, which every tool refuses.
func TestTOMLByteOrderMark(t *testing.T) {
	var body strings.Builder
	body.WriteString("[" + strings.Repeat("a", 1<<16) + "]\n")
	for index := range 2000 {
		body.WriteString("k" + strconv.Itoa(index) + " = 1\n")
	}
	mark := "\xef\xbb\xbf"
	if result := parseUV([]byte(mark + body.String())); !result.TooManyValues ||
		result.ValueLimit != tomlscan.MaxDecodeBytes {
		t.Errorf("a mark and a long table name: %+v, want too many values", result)
	}
	if result := parseUV([]byte(mark + "a.b.c.d.e.f.g.h.i.j = 1\n")); result.Malformed ||
		result.ValueLimit != tomlscan.MaxKeyDots {
		t.Errorf("a mark and a dotted key: %+v, want past the key-dot limit", result)
	}
	uvContent := uvLock(uvRegistry("requests", "2.32.3"))
	poetryContent := poetryLock("2.1", poetryPackage("requests", "2.32.3", `groups = ["main"]`,
		poetryFiles))
	if result := parseUV([]byte(mark + uvContent)); result.Malformed || len(result.Entries) != 1 {
		t.Errorf("uv.lock after a UTF-8 mark: %+v, want requests", result)
	}
	if result := parsePoetry([]byte(poetryContent)); result.Malformed || len(result.Entries) != 1 {
		t.Errorf("poetry.lock: %+v, want requests", result)
	}
	if result := parsePoetry([]byte(mark + poetryContent)); !result.Malformed {
		t.Errorf("poetry.lock after a UTF-8 mark: %+v, want malformed", result)
	}
	for _, utf16 := range []string{"\xff\xfe", "\xfe\xff"} {
		if result := parseUV([]byte(utf16 + uvContent)); !result.Malformed {
			t.Errorf("uv.lock after %q: %+v, want malformed", utf16, result)
		}
		if result := parsePoetry([]byte(utf16 + poetryContent)); !result.Malformed {
			t.Errorf("poetry.lock after %q: %+v, want malformed", utf16, result)
		}
	}
}

// TestUVDependencyEmptyVersion: a dependency's present version is a PEP 440 version too, so an
// empty one makes the file malformed.
func TestUVDependencyEmptyVersion(t *testing.T) {
	result := parseUV([]byte(uvLock("[[package]]\nname = \"app\"\nversion = \"0.1.0\"\n"+
		"source = { virtual = \".\" }\ndependencies = [{ name = \"requests\", version = \"\" }]\n\n",
		uvRegistry("requests", "2.32.3"))))
	if !result.Malformed || len(result.Entries) != 0 {
		t.Errorf("%+v, want malformed", result)
	}
}

// TestPipenvVCSOrder: an entry with several repositories is read from the first in pipenv's
// VCS_LIST, git, svn, hg, bzr.
func TestPipenvVCSOrder(t *testing.T) {
	result := parsePipenv([]byte(pipfileLock(`"pipfile-spec": 6, `,
		`, "default": {"pkg": {"hg": "https://hg.example.com/r", "svn": "https://svn.example.com/r",`+
			` "version": "==1.0"}}`)))
	if entry := byName(result)["pkg@1.0"]; entry.Host != "svn.example.com" {
		t.Errorf("%+v, want pkg from svn.example.com", result)
	}
}

// TestPipenvMetaHashForm: plette accepts any `_meta.hash`, while pipenv's `Lockfile.hash` and
// `do_install_dependencies` read `_meta["hash"].get("sha256")` and take the last six characters
// of a true one, so a plain `pipenv install` fails on a hash that is not an object and a default
// `pipenv sync` also on a `sha256` such as a number. A hash outside pipenv's own form, an object
// whose last `sha256` is a string or absent, is counted in `values_unchecked` in every listing,
// with the packages listed.
func TestPipenvMetaHashForm(t *testing.T) {
	for hash, unchecked := range map[string]bool{
		`{"sha256": "x"}`: false, `{}`: false, `{"md5": 1}`: false,
		`{"sha256": 1, "sha256": "x"}`: false, `{"sha256": "x", "sha256": 1}`: true,
		`null`: true, `"x"`: true, `[]`: true, `["x"]`: true, `1`: true, `true`: true,
		`{"sha256": 12345678}`: true, `{"sha256": true}`: true, `{"sha256": {"a": 1}}`: true,
		`{"sha256": 1e999}`: true, `{"sha256": 1}`: true,
		// pipenv reads these, and only the form it writes is checked.
		`{"sha256": null}`: true, `{"sha256": [1]}`: true,
	} {
		result := parsePipenv([]byte(`{"_meta": {"hash": ` + hash + `, "pipfile-spec": 6, ` +
			`"requires": {}, "sources": [{"name": "pypi", "url": "https://pypi.org/simple", ` +
			`"verify_ssl": true}]}, "default": {"requests": {"version": "==2.32.3"}}, "develop": {}}`))
		want := 0
		if unchecked {
			want = 1
		}
		if result.Malformed || len(result.Entries) != 1 || result.Unchecked != want ||
			result.SearchAll == nil || result.SearchAll.Unchecked != want {
			t.Errorf("%s: %+v, want requests listed and %d unchecked in each listing", hash, result, want)
		}
	}
	// The last `hash` is the one pipenv reads.
	for meta, want := range map[string]int{`"hash": null, "hash": {}`: 0, `"hash": {}, "hash": null`: 1} {
		result := parsePipenv([]byte(`{"_meta": {` + meta + `, "pipfile-spec": 6, "requires": {}, ` +
			`"sources": []}, "default": {"demo": {"version": "==1.0"}}, "develop": {}}`))
		if result.Malformed || len(result.Entries) != 1 || result.Unchecked != want {
			t.Errorf("%s: %+v, want demo listed and %d unchecked", meta, result, want)
		}
	}
	// The count is a finding, so the file's rows are incomplete.
	parsed := parseFile(pipenvLockFile, []byte(`{"_meta": {"hash": null, "pipfile-spec": 6, `+
		`"requires": {}, "sources": []}, "default": {"demo": {"version": "==1.0"}}, "develop": {}}`))
	if parsed.Unusable || !slices.ContainsFunc(parsed.Findings, func(finding projectscan.Warning) bool {
		return finding.Code == warnValuesUnchecked && finding.Count == 1
	}) {
		t.Errorf("%+v, want a %s finding with count 1", parsed, warnValuesUnchecked)
	}
}

// TestPipenvPaddedEmptyMeta: pipenv's own `Lockfile.load`, which a plain `pipenv install` runs
// before plette checks the file, rewrites a `_meta` Python reads as false, an empty object or array
// however much whitespace it has included, from the Pipfile, as it does an absent one, while
// `pipenv sync` refuses it, so the packages are listed as with no `_meta` and the file is noted,
// as one with no `_meta` is. A `_meta` Python reads as true that plette refuses stays malformed.
func TestPipenvPaddedEmptyMeta(t *testing.T) {
	absent := parsePipenv([]byte(`{"default": {"requests": {"version": "==2.32.3"}}}`))
	for meta, repaired := range map[string]bool{"{" + strings.Repeat(" ", 100) + "}": true,
		"[" + strings.Repeat(" ", 100) + "]": true, "null": true, "0": true, "0.0": true, `""`: true,
		"false": true, `{"hash": {}}`: false, "[1]": false, "1": false, `"x"`: false} {
		result := parsePipenv([]byte(`{"_meta": ` + meta +
			`, "default": {"requests": {"version": "==2.32.3"}}}`))
		listed := len(result.Entries) == 1 && !result.Malformed && result.SyncRefused
		if repaired != listed || repaired == result.Malformed {
			t.Errorf("%q: %+v, want listed and noted %v", meta, result, repaired)
		}
		// The rewritten file is listed and noted as a file with no `_meta` is.
		if repaired && (!absent.SyncRefused || len(absent.Entries) != 1 ||
			absent.DroppedValues != result.DroppedValues) {
			t.Errorf("%q: %+v, want the listing of a file with no _meta, %+v", meta, result, absent)
		}
	}
}

// TestPipenvAbsentMetaSyncRefused: plette passes a Pipfile.lock with no `_meta`, and a default
// `pipenv sync` or `pipenv install --ignore-pipfile` then fails on `lockfile["_meta"]` in
// `do_install_dependencies`, while a plain `pipenv install` builds a `_meta` from the Pipfile, so
// the packages are listed with a `python_lockfile_sync_refused` finding, which makes the rows
// incomplete when no value is withheld, as with a git package only.
func TestPipenvAbsentMetaSyncRefused(t *testing.T) {
	data := []byte(`{"default": {"demo": {"git": "https://example.com/org/demo.git", ` +
		`"version": "==1.0.0"}}, "develop": {}}`)
	result := parsePipenv(data)
	if entry := byName(result)["demo@1.0.0"]; result.Malformed || len(result.Entries) != 1 ||
		!result.SyncRefused || result.DroppedValues != 0 || result.Unchecked != 0 ||
		entry.Kind != kindGit || entry.Host != "example.com" {
		t.Errorf("%+v, want demo listed from git at example.com, nothing withheld, and noted", result)
	}
	parsed := parseFile(pipenvLockFile, data)
	if parsed.Unusable || !slices.ContainsFunc(parsed.Findings, func(finding projectscan.Warning) bool {
		return finding.Code == warnLockfileSyncRefused
	}) {
		t.Errorf("%+v, want a %s finding", parsed, warnLockfileSyncRefused)
	}
}

// TestPipenvNullRequiredCategory: a plain `pipenv install` rewrites a null `default` or `develop`
// as an empty category before plette checks the file, while `pipenv sync` refuses it, so the file
// is listed and noted, a later object value of the key replaces the null, and a file plette refuses
// for another reason stays malformed.
func TestPipenvNullRequiredCategory(t *testing.T) {
	pin := `{"demo": {"version": "==1.0"}}`
	for categories, want := range map[string]struct {
		entries             int
		malformed, repaired bool
	}{
		`"default": null`:                                   {0, false, true},
		`"develop": null, "default": ` + pin:                {1, false, true},
		`"default": null, "default": ` + pin:                {1, false, false},
		`"default": ` + pin + `, "default": null`:           {0, false, true},
		`"default": null, "docs": null`:                     {0, true, false},
		`"default": null, "develop": {"demo": {"x": 1}}`:    {0, true, false},
		`"docs": null`:                                      {0, true, false},
		`"default": null, "develop": ` + pin + `, "x": "y"`: {0, true, false},
	} {
		result := parsePipenv([]byte(`{"_meta": {"hash": {}, "requires": {}, "pipfile-spec": 6, "sources": []}, ` +
			categories + `}`))
		if len(result.Entries) != want.entries || result.Malformed != want.malformed ||
			result.SyncRefused != want.repaired {
			t.Errorf("%s: %+v, want %d entries, malformed %v, noted %v", categories, result,
				want.entries, want.malformed, want.repaired)
		}
	}
	// The note is a finding of its own, so the file's rows are incomplete.
	parsed := parseFile(pipenvLockFile, []byte(`{"_meta": {"hash": {}, "requires": {}, "pipfile-spec": 6, `+
		`"sources": []}, "default": null, "develop": `+pin+`}`))
	if parsed.Unusable || !slices.ContainsFunc(parsed.Findings, func(finding projectscan.Warning) bool {
		return finding.Code == warnLockfileSyncRefused
	}) {
		t.Errorf("%+v, want a %s finding", parsed, warnLockfileSyncRefused)
	}
}

// TestIndexesOnOneHost: packages of one name and version from two indexes on one host, with no
// hash to tell their artifacts apart, are two rows, in each format, and one with a hash is told
// apart by its hashes alone.
func TestIndexesOnOneHost(t *testing.T) {
	uvPackage := func(index string) string {
		return "[[package]]\nname = \"demo\"\nversion = \"1.0\"\nsource = { registry = " +
			"\"https://packages.example.com/" + index + "/simple\" }\nsdist = { url = " +
			"\"https://packages.example.com/" + index + "/demo-1.0.tar.gz\" }\n\n"
	}
	root := "[[package]]\nname = \"app\"\nversion = \"0.1.0\"\nsource = { virtual = \".\" }\n" +
		"dependencies = [{ name = \"demo\", version = \"1.0\", source = { registry = " +
		"\"https://packages.example.com/a/simple\" } }]\n\n"
	uv := parseUV([]byte(uvLock(root, uvPackage("a"), uvPackage("b"))))
	poetryPackageFrom := func(index string) string {
		return poetryPackage("demo", "1.0", `groups = ["main"]`, "files = []",
			"[package.source]\ntype = \"legacy\"\nurl = \"https://packages.example.com/"+index+
				"/simple\"\nreference = \""+index+"\"")
	}
	poetry := parsePoetry([]byte(poetryLock("2.1", poetryPackageFrom("a"), poetryPackageFrom("b"))))
	pipenv := parsePipenv([]byte(`{"_meta": {"hash": {}, "requires": {}, "pipfile-spec": 6, "sources": [` +
		`{"name": "a", "url": "https://packages.example.com/a/simple"}, ` +
		`{"name": "b", "url": "https://packages.example.com/b/simple"}]}, ` +
		`"default": {"demo": {"version": "==1.0", "index": "a"}}, ` +
		`"develop": {"demo": {"version": "==1.0", "index": "b"}}}`))
	for name, result := range map[string]parseResult{"uv": uv, "poetry": poetry, "pipenv": pipenv} {
		if result.Malformed || len(result.Entries) != 2 {
			t.Errorf("%s: %+v, want two rows", name, result)
		}
	}
	hashed := parsePipenv([]byte(`{"_meta": {"hash": {}, "requires": {}, "pipfile-spec": 6, "sources": [` +
		`{"name": "a", "url": "https://packages.example.com/a/simple"}, ` +
		`{"name": "b", "url": "https://packages.example.com/b/simple"}]}, ` +
		`"default": {"demo": {"version": "==1.0", "index": "a", "hashes": ["` + sdistHash + `"]}}, ` +
		`"develop": {"demo": {"version": "==1.0", "index": "b", "hashes": ["` + sdistHash + `"]}}}`))
	if len(hashed.Entries) != 1 {
		t.Errorf("hashed: %+v, want one row", hashed)
	}
}

// TestPoetryLocalSourceURL: a `file` or `directory` source with no url is malformed, as Poetry
// joins the url to the lock file's directory, and one with a url, or a package with no source,
// is read.
func TestPoetryLocalSourceURL(t *testing.T) {
	for source, wantMalformed := range map[string]bool{
		"[package.source]\ntype = \"directory\"":                    true,
		"[package.source]\ntype = \"file\"":                         true,
		"[package.source]\ntype = \"directory\"\nurl = \"../demo\"": false,
		"[package.source]\ntype = \"file\"\nurl = \"demo-1.0.whl\"": false,
		"": false,
	} {
		result := parsePoetry([]byte(poetryLock("2.1",
			poetryPackage("demo", "1.0", `groups = ["main"]`, "files = []", source))))
		if result.Malformed != wantMalformed || (!wantMalformed && len(result.Entries) != 1) {
			t.Errorf("%q: %+v, want malformed %v", source, result, wantMalformed)
		}
	}
}

// TestUVWheelName: a wheel with none of url, path and filename is malformed, as uv names every
// wheel by one of them, and a wheel with any one is read. From a URL index uv installs only a
// wheel with a url, and fails on one with a path or filename alone (`MissingUrl`), so that
// package's kinds are withheld and counted (CodeRabbit).
func TestUVWheelName(t *testing.T) {
	for wheel, want := range map[string]struct {
		malformed bool
		kinds     artifactKinds
	}{
		`{ hash = "` + wheelHash + `" }`: {malformed: true},
		`{ url = "https://files.pythonhosted.org/demo-1.0-py3-none-any.whl", hash = "` + wheelHash + `" }`: {kinds: artifactWheel},
		`{ path = "demo-1.0-py3-none-any.whl", hash = "` + wheelHash + `" }`:                               {},
		`{ filename = "demo-1.0-py3-none-any.whl", hash = "` + wheelHash + `" }`:                           {},
	} {
		result := parseUV([]byte(uvLock("[[package]]\nname = \"demo\"\nversion = \"1.0\"\n" +
			"source = { registry = \"https://pypi.org/simple\" }\nwheels = [" + wheel + "]\n\n")))
		if result.Malformed != want.malformed {
			t.Errorf("%s: %+v, want malformed %v", wheel, result, want.malformed)
			continue
		}
		if want.malformed {
			continue
		}
		wantDropped := 0
		if want.kinds == 0 {
			wantDropped = 1
		}
		entry, listed := byName(result)["demo@1.0"]
		if !listed || entry.ArtifactKinds != want.kinds || result.DroppedValues != wantDropped {
			t.Errorf("%s: %+v, want demo@1.0 listed with kinds %q and %d dropped", wheel, result,
				want.kinds, wantDropped)
		}
	}
}

// TestPipenvLargeNumbers: a number past float64's range, which Python reads as infinity, is read
// past where pipenv does not use it, in `_meta` and a package, and a category's value that is not
// an object is still malformed.
func TestPipenvLargeNumbers(t *testing.T) {
	for name, testCase := range map[string]struct {
		meta, categories string
		wantDropped      int
		wantMalformed    bool
	}{
		"in _meta":             {`"pipfile-spec": 6, "x": 1e400, "y": [1e400, {"z": -1e400}], `, "", 0, false},
		"a custom category":    {`"pipfile-spec": 6, `, `, "docs": 1e400`, 0, true},
		"a package field":      {`"pipfile-spec": 6, `, `, "docs": {"x": {"version": "==1.0", "skip_resolver": 1e400}}`, 0, false},
		"the default category": {`"pipfile-spec": 6, `, `, "default": 1e400`, 0, true},
	} {
		result := parsePipenv([]byte(pipfileLock(testCase.meta,
			`, "develop": {"requests": {"version": "==2.32.3", "index": "pypi"}}`+testCase.categories)))
		if result.Malformed != testCase.wantMalformed || result.Dropped != testCase.wantDropped {
			t.Errorf("%s: %+v, want malformed %v, %d dropped", name, result, testCase.wantMalformed,
				testCase.wantDropped)
		}
	}
}

// TestPipenvReplacedPastTheCap: a pin whose later value for the same name is past the record cap
// is not listed, as pipenv reads the later value.
func TestPipenvReplacedPastTheCap(t *testing.T) {
	var built strings.Builder
	built.WriteString(`{"_meta": {"hash": {}, "requires": {}, "pipfile-spec": 6, "sources": []}, "default": {"demo": {"version": "==1.0"}`)
	for index := range maxRecordsPerFile - 1 {
		built.WriteString(`, "p` + strconv.Itoa(index) + `": {"version": "==1.0"}`)
	}
	built.WriteString(`, "demo": {"version": "==2.0"}}}`)
	result := parsePipenv([]byte(built.String()))
	if _, listed := byName(result)["demo@1.0"]; listed || !result.Truncated {
		t.Errorf("demo@1.0 listed %v, truncated %v, want it withheld from a truncated result",
			listed, result.Truncated)
	}
}

// TestUVGitSourceSchemeOnly: a git source that is a scheme name with no `:` is malformed, not a
// panic, and an `https` source with no slashes after its scheme, outside the allowlist, is listed
// with its host withheld and counted as unchecked.
func TestUVGitSourceSchemeOnly(t *testing.T) {
	commit := strings.Repeat("a", 40)
	for _, scheme := range []string{"http", "https", "ssh", "file"} {
		result := parseUV([]byte(uvLock("[[package]]\nname = \"demo\"\nversion = \"1.0.0\"\n" +
			"source = { git = \"" + scheme + "#" + commit + "\" }\n\n")))
		if !result.Malformed {
			t.Errorf("%s: %+v, want malformed", scheme, result)
		}
	}
	result := parseUV([]byte(uvLock("[[package]]\nname = \"demo\"\nversion = \"1.0.0\"\n" +
		"source = { git = \"https:github.com/o/r#" + commit + "\" }\n\n")))
	if entry, listed := byName(result)["demo@1.0.0"]; result.Malformed || !listed ||
		entry.Host != "" || result.Unchecked != 1 {
		t.Errorf("%+v, want demo with its host withheld", result)
	}
}

// TestUVNameNormalization: uv compares names as PEP 503 normalizes them, so a dependency on
// `my-dep` names `My_Dep`, two packages `My_Dep` and `my-dep` at one version and source are one
// package twice, and a member `my-pkg` is the package `My_Pkg`.
func TestUVNameNormalization(t *testing.T) {
	registry := func(name string) string {
		return "[[package]]\nname = \"" + name + "\"\nversion = \"1.0.0\"\n" +
			"source = { registry = \"https://pypi.org/simple\" }\n\n"
	}
	root := "[[package]]\nname = \"demo\"\nversion = \"0.1.0\"\nsource = { virtual = \".\" }\n" +
		"dependencies = [{ name = \"my-dep\" }]\n\n"
	resolved := parseUV([]byte(uvLock(root, registry("My_Dep"))))
	if entry := byName(resolved)["My_Dep@1.0.0"]; resolved.Malformed ||
		entry.Relationship != relationshipDirectRoot {
		t.Errorf("resolved: %+v, want My_Dep direct_root", resolved)
	}
	if twice := parseUV([]byte(uvLock(registry("My_Dep"), registry("my-dep")))); !twice.Malformed {
		t.Errorf("twice: %+v, want malformed", twice)
	}
	member := parseUV([]byte(uvLock("[manifest]\nmembers = [\"my-pkg\"]\n\n"+
		"[[package]]\nname = \"My_Pkg\"\nversion = \"0.1.0\"\nsource = { editable = \"packages/my-pkg\" }\n"+
		"dependencies = [{ name = \"dep\" }]\n\n", registry("dep"))))
	entries := byName(member)
	if _, listed := entries["My_Pkg@0.1.0"]; listed || member.Malformed ||
		entries["dep@1.0.0"].Relationship != relationshipDirectWorkspace {
		t.Errorf("member: %+v, want My_Pkg not listed and dep direct_workspace", member)
	}
}

// TestUVURLSubdirectoryForms: a url source's subdirectory "." is the one at "", as uv reads paths, and
// an absent subdirectory differs from an empty one.
func TestUVURLSubdirectoryForms(t *testing.T) {
	archive := "https://example.com/a.tar.gz"
	dependency := func(subdirectory string) string {
		return "[[package]]\nname = \"demo\"\nversion = \"0.1.0\"\nsource = { virtual = \".\" }\n" +
			"dependencies = [{ name = \"dep\", version = \"1.0.0\", source = { url = \"" + archive + "\"" +
			subdirectory + " } }]\n\n"
	}
	locked := func(subdirectory string) string {
		return "[[package]]\nname = \"dep\"\nversion = \"1.0.0\"\nsource = { url = \"" + archive + "\"" +
			subdirectory + " }\n\n"
	}
	dot := parseUV([]byte(uvLock(dependency(`, subdirectory = "."`), locked(`, subdirectory = ""`))))
	if entry := byName(dot)["dep@1.0.0"]; dot.Malformed || entry.Relationship != relationshipDirectRoot {
		t.Errorf("dot: %+v, want dep direct_root", dot)
	}
	if empty := parseUV([]byte(uvLock(dependency(`, subdirectory = ""`), locked("")))); !empty.Malformed {
		t.Errorf("empty against absent: %+v, want malformed", empty)
	}
	if both := parseUV([]byte(uvLock(locked(""), locked(`, subdirectory = ""`)))); both.Malformed ||
		len(both.Entries) != 2 {
		t.Errorf("absent and empty: %+v, want two rows", both)
	}
}

// TestUVVersionNumbers: a version number of 2^64-1 or more is malformed, as uv's parser refuses
// it, in a package or a dependency, and a local label's number is not checked.
func TestUVVersionNumbers(t *testing.T) {
	for version, wantMalformed := range map[string]bool{
		"18446744073709551614.0":       false,
		"18446744073709551615.0":       true,
		"18446744073709551616.0":       true,
		"1.0.post18446744073709551615": true,
		"1.0+18446744073709551616":     false,
	} {
		result := parseUV([]byte(uvLock(uvRegistry("demo", version))))
		if result.Malformed != wantMalformed {
			t.Errorf("%s: %+v, want malformed %v", version, result, wantMalformed)
		}
	}
	dependency := parseUV([]byte(uvLock("[[package]]\nname = \"app\"\nversion = \"0.1.0\"\n"+
		"source = { virtual = \".\" }\ndependencies = [{ name = \"demo\", version = "+
		"\"18446744073709551616\" }]\n\n", uvRegistry("demo", "1.0"))))
	if !dependency.Malformed {
		t.Errorf("dependency: %+v, want malformed", dependency)
	}
}

// TestHostsAsUsed: a host outside the allowlist, a non-ASCII or `xn--` name, an IP address in any
// form or a last label that starts with a digit, is withheld and counted with the row kept, and a
// name in it is reported.
func TestHostsAsUsed(t *testing.T) {
	commit := strings.Repeat("a", 40)
	for host, wantReported := range map[string]bool{
		"bücher.example":        false,
		"xn--bcher-kva.example": false,
		"xn--zz.example":        false,
		"127.1":                 false,
		"0x7f.0.0.1":            false,
		"1.2.3.04":              false,
		"127.0.0.1":             false,
		"git.example.com":       true,
		"pkgs.example.1a":       false,
	} {
		result := parseUV([]byte(uvLock("[[package]]\nname = \"demo\"\nversion = \"1.0.0\"\n" +
			"source = { git = \"https://" + host + "/o/r#" + commit + "\" }\n\n")))
		entry, listed := byName(result)["demo@1.0.0"]
		if !listed {
			t.Errorf("%s: %+v, want demo listed", host, result)
		}
		reported := entry.Host == host && result.DroppedValues == 0 && result.Unchecked == 0
		dropped := entry.Host == "" && result.DroppedValues+result.Unchecked >= 1
		if result.Malformed || (wantReported && !reported) || (!wantReported && !dropped) {
			t.Errorf("%s: %+v, want reported %v", host, result, wantReported)
		}
	}
}

// TestPipenvDefaultSource: a pin that names no index installs from the lock file's first source
// when pipenv can read that source's name, and a named index from the source pipenv's lookup
// finds. A pin whose source this table cannot tell, as the lookup finds none, or the lock file has
// no sources and pipenv reads the Pipfile's, is withheld with no kind and counted.
func TestPipenvDefaultSource(t *testing.T) {
	lock := func(sources, pin string) parseResult {
		return parsePipenv([]byte(`{"_meta": {"hash": {}, "requires": {}, "pipfile-spec": 6, "sources": [` + sources + `]}, ` +
			`"default": {"demo": ` + pin + `}}`))
	}
	local := lock(`{"name": "local", "url": "file:///srv/simple"}`, `{"version": "==1.0"}`)
	if entry := byName(local)["demo@1.0"]; entry.Kind != kindLocal || local.DroppedValues != 0 {
		t.Errorf("one local source: %+v, want local", local)
	}
	one := lock(`{"name": "corp", "url": "https://pypi.example.com/simple"}`, `{"version": "==1.0"}`)
	if entry := byName(one)["demo@1.0"]; entry.Host != "pypi.example.com" || one.DroppedValues != 0 {
		t.Errorf("one source: %+v, want pypi.example.com", one)
	}
	two := `{"name": "corp", "url": "https://pypi.example.com/simple"}, ` +
		`{"name": "pypi", "url": "https://pypi.org/simple"}`
	several := lock(two, `{"version": "==1.0"}`)
	if entry := byName(several)["demo@1.0"]; entry.Host != "pypi.example.com" ||
		several.DroppedValues != 0 {
		t.Errorf("several sources: %+v, want the first, pypi.example.com", several)
	}
	for name, withheld := range map[string]parseResult{
		"no sources":                lock(``, `{"version": "==1.0"}`),
		"no sources, a named index": lock(``, `{"version": "==1.0", "index": "pypi"}`),
		"an index no source names":  lock(two, `{"version": "==1.0", "index": "other"}`),
	} {
		if entry := byName(withheld)["demo@1.0"]; entry.Name == "" || entry.Kind != "" ||
			entry.Host != "" || withheld.DroppedValues != 1 {
			t.Errorf("%s: %+v, want no kind or host and one dropped value", name, withheld)
		}
	}
	named := lock(two, `{"version": "==1.0", "index": "pypi"}`)
	if entry := byName(named)["demo@1.0"]; entry.Host != "pypi.org" || named.DroppedValues != 0 {
		t.Errorf("named index: %+v, want pypi.org", named)
	}
}

// TestAuthorityAfterScheme: a host is read only from the `//` right after a URL's scheme, so a
// `//` later in a path Go's parser refuses names no host.
func TestAuthorityAfterScheme(t *testing.T) {
	result := parsePipenv([]byte(pipfileLock(`"pipfile-spec": 6, `,
		`, "default": {"demo": {"version": "==1.0", "file": "https:/dist%ZZ//mirror.example/demo-1.0.whl"}}`)))
	if entry, listed := byName(result)["demo@1.0"]; result.Malformed || !listed || entry.Host != "" {
		t.Errorf("%+v, want demo@1.0 with no host", result)
	}
}

// TestUVWheelVersion: a wheel whose file name has another version than its package, unless they
// match without the wheel's local label, is counted as unchecked, as uv refuses it unless
// UV_SKIP_WHEEL_FILENAME_CHECK is set, and a name that is not a wheel's is malformed.
func TestUVWheelVersion(t *testing.T) {
	for wheel, want := range map[string]string{
		"demo-1.0-py3-none-any.whl":         "read",
		"demo-1.0.0-py3-none-any.whl":       "read",
		"demo-1.0+local.1-py3-none-any.whl": "read",
		"demo-2.0-py3-none-any.whl":         "unchecked",
		"demo-1.0.whl":                      "malformed",
		"demo-1.0-py3-none-any.zip":         "malformed",
		"":                                  "malformed",
	} {
		result := parseUV([]byte(uvLock("[[package]]\nname = \"demo\"\nversion = \"1.0\"\n" +
			"source = { registry = \"https://pypi.org/simple\" }\nwheels = [{ url = " +
			"\"https://files.example.com/" + wheel + "\", hash = \"" + wheelHash + "\" }]\n\n")))
		got := "read"
		switch {
		case result.Malformed:
			got = "malformed"
		case result.Unchecked > 0:
			got = "unchecked"
		}
		if got != want || (want != "malformed" && len(result.Entries) != 1) {
			t.Errorf("%s: %+v, want %s", wheel, result, want)
		}
	}
}

// TestPipenvCategoryBudget: each category is a record, so past the record cap empty categories
// truncate the file, and a later value of a kept category still replaces its pins.
func TestPipenvCategoryBudget(t *testing.T) {
	var built strings.Builder
	built.WriteString(`{"_meta": {"hash": {}, "requires": {}, "pipfile-spec": 6, "sources": []}, "default": {"demo": {"version": "==1.0"}}`)
	for index := range maxRecordsPerFile {
		built.WriteString(`, "c` + strconv.Itoa(index) + `": {}`)
	}
	built.WriteString(`, "default": {"demo": {"version": "==2.0"}}}`)
	result := parsePipenv([]byte(built.String()))
	if _, listed := byName(result)["demo@1.0"]; listed || !result.Truncated || !result.RecordCapReached {
		t.Errorf("demo@1.0 listed %v, truncated %v, record cap %v, want a truncated result without it",
			listed, result.Truncated, result.RecordCapReached)
	}
}

// TestPipenvPythonLiteralListIsNotDecoded: a top level that is not an object, with a NaN, is
// refused as malformed with no line and without decoding its items.
func TestPipenvPythonLiteralListIsNotDecoded(t *testing.T) {
	data := []byte("[NaN" + strings.Repeat(",{}", 1<<20) + "]")
	result, allocated := allocatedBy(parsePipenv, data)
	if !result.Malformed || result.NumberUnreadable || result.ErrorLine != 0 || len(result.Entries) != 0 {
		t.Errorf("%+v, want malformed with no line", result)
	}
	if limit := uint64(4*len(data)) + 1<<20; !raceEnabled && allocated > limit {
		t.Errorf("allocated %d bytes for a %d-byte file, want at most %d", allocated, len(data), limit)
	}
}

// TestPipenvPythonLiterals: Python's json reads `NaN`, `Infinity` and `-Infinity`, so a file that
// is JSON with them has a number this scan does not read and lists nothing, while the words in a
// string are text, and a file Python's json refuses is malformed.
func TestPipenvPythonLiterals(t *testing.T) {
	demo := `, "default": {"demo": {"version": "==1.0", "index": "pypi"}}`
	for value, want := range map[string]string{
		`NaN`: "unreadable", `Infinity`: "unreadable", `-Infinity`: "unreadable",
		`[1, NaN, {"a": -Infinity}]`: "unreadable", `"NaN Infinity"`: "read",
		`-NaN`: "malformed", `+Infinity`: "malformed", `NaNa`: "malformed", `nan`: "malformed",
		`[NaN,]`: "malformed", `1NaN`: "malformed", `[1 NaN]`: "malformed", `{NaN: 1}`: "malformed",
		`{"a":NaN}`: "unreadable",
	} {
		result := parsePipenv([]byte(pipfileLock(`"pipfile-spec": 6,`+"\n"+`"x": `+value+`, `, demo)))
		// Each verdict requires its exact flags and row count, so an unexpected flag beside a
		// listed row is not read as "read" (CodeRabbit).
		got := "inconsistent"
		switch {
		case result.Malformed && !result.NumberUnreadable && len(result.Entries) == 0:
			got = "malformed"
		case !result.Malformed && result.NumberUnreadable && result.ErrorLine == 2 &&
			len(result.Entries) == 0:
			got = "unreadable"
		case !result.Malformed && !result.NumberUnreadable && len(result.Entries) == 1:
			got = "read"
		}
		if got != want {
			t.Errorf("%s: %s, want %s", value, got, want)
		}
	}
	// pipenv fails on a top level that is not an object, as on `[0]`.
	for _, document := range []string{`NaN`, ` Infinity`, `-Infinity`, `[NaN]`, "\n[1, {\"a\": NaN}]"} {
		if result := parsePipenv([]byte(document)); !result.Malformed || result.NumberUnreadable {
			t.Errorf("%q: %+v, want malformed", document, result)
		}
	}
}

// TestPipenvErrorLineCountsCarriageReturns: pipenv opens `Pipfile.lock` in Python's text mode,
// which reads a carriage return that is not part of CRLF as a line break, so it advances the line
// reported for a `NaN` and for a syntax error, while CRLF counts once, and a file cut short is
// refused at its end, past a line break that ends it, as Python's json reports it (CodeRabbit).
func TestPipenvErrorLineCountsCarriageReturns(t *testing.T) {
	for document, want := range map[string]struct {
		unreadable bool
		line       int
	}{
		"{\r\"bad\": NaN}":            {true, 2},
		"{\r\n\"bad\": NaN}":          {true, 2},
		"{\r\r\n\"bad\": NaN}":        {true, 3},
		"{\n\r\"bad\": NaN}":          {true, 3},
		"{\r\"bad\": tru}":            {false, 2},
		"{\r\n\"bad\": tru}":          {false, 2},
		"{\r\r\"a\": NaN,\r\"b\": x}": {false, 4},
		"{\n":                         {false, 2},
		"{\r\n":                       {false, 2},
		"{\r":                         {false, 2},
		"{\"a\": 1\n\n":               {false, 3},
		"{\"a\": tru":                 {false, 1},
		"{\"a":                        {false, 1},
		"\n\n":                        {false, 3},
	} {
		result := parsePipenv([]byte(document))
		if result.NumberUnreadable != want.unreadable || result.Malformed == want.unreadable ||
			result.ErrorLine != want.line || len(result.Entries) != 0 {
			t.Errorf("%q: %+v, want number unreadable %v on line %d", document, result,
				want.unreadable, want.line)
		}
	}
}

// TestPipenvLongIntegers: Python's json reads an integer longer than its digit limit, which can
// be as low as 640 digits, only when the limit is raised, so such an integer is unchecked and the packages are still listed, while
// a float of any length and digits in a string are read.
func TestPipenvLongIntegers(t *testing.T) {
	demo := `, "default": {"demo": {"version": "==1.0", "index": "pypi"}}`
	digits := func(count int) string { return "1" + strings.Repeat("0", count-1) }
	for value, want := range map[string]int{
		digits(640): 0, digits(641): 1, digits(4301): 1, "-" + digits(641): 1, `"` + digits(4301) + `"`: 0,
		digits(4301) + ".5": 0, digits(4301) + "e2": 0, "0." + digits(5000): 0,
		"[" + digits(4301) + ", " + digits(4301) + "]": 2,
	} {
		result := parsePipenv([]byte(pipfileLock(`"pipfile-spec": 6, "x": `+value+`, `, demo)))
		if result.Malformed || result.Unchecked != want || len(result.Entries) != 1 {
			t.Errorf("%.12s (%d bytes): malformed %v, %d unchecked, %d entries, want %d unchecked",
				value, len(value), result.Malformed, result.Unchecked, len(result.Entries), want)
		}
		// The Pipfile setting does not change what is unchecked, so every listing counts it.
		if result.SearchAll == nil || result.SearchAll.Unchecked != want ||
			result.SearchUnknown == nil || result.SearchUnknown.Unchecked != want {
			t.Errorf("%.12s (%d bytes): search-all or unknown-setting listing, want %d unchecked in each",
				value, len(value), want)
		}
	}
}

// TestPipenvInvalidUTF8: a byte that is not UTF-8, even in a value pipenv does not use, is
// malformed, as pipenv decodes the file as strict UTF-8, and a byte order mark is read.
func TestPipenvInvalidUTF8(t *testing.T) {
	body := pipfileLock(`"pipfile-spec": 6, "x": "`+"\xff"+`", `,
		`, "default": {"demo": {"version": "==1.0", "index": "pypi"}}`)
	if result := parsePipenv([]byte(body)); !result.Malformed {
		t.Errorf("%+v, want malformed", result)
	}
	valid := "\xef\xbb\xbf" + pipfileLock(`"pipfile-spec": 6, "x": "é", `,
		`, "default": {"demo": {"version": "==1.0", "index": "pypi"}}`)
	if result := parsePipenv([]byte(valid)); result.Malformed || len(result.Entries) != 1 {
		t.Errorf("%+v, want demo listed", result)
	}
}

// TestPoetryReferenceAsCommit: Poetry 1.0 writes the commit a git source resolved as `reference`,
// so two records of one repository at two commits are two rows.
func TestPoetryReferenceAsCommit(t *testing.T) {
	git := func(commit string) string {
		return poetryPackage("demo", "1.0", "category = \"main\"",
			"[package.source]\ntype = \"git\"\nurl = \"https://github.com/o/r.git\"\nreference = \""+
				commit+"\"")
	}
	result := parsePoetry([]byte(poetryLock("1.0", git(strings.Repeat("a", 40)),
		git(strings.Repeat("b", 40))) + "\n[metadata.files]\ndemo = []\n"))
	if result.Malformed || len(result.Entries) != 2 {
		t.Errorf("%+v, want two rows", result)
	}
}

// TestPoetryFalseResolvedReference: Poetry 2.5.3 checks out `resolved_reference or reference`
// (`Executor._prepare_git_archive`), so a `resolved_reference` Python reads as false leaves the
// `reference` as the commit: two records with two references are two rows, each with its own
// groups, and two with one reference are one row, in every lock-version.
func TestPoetryFalseResolvedReference(t *testing.T) {
	git := func(group, version, reference, resolved string) string {
		groups := `category = "` + group + `"`
		if version == "2.1" {
			groups = `groups = ["` + group + `"]`
		}
		return poetryPackage("demo", "1.0", groups, `files = []`,
			"[package.source]\ntype = \"git\"\nurl = \"https://github.com/o/r.git\"\nreference = \""+
				reference+"\"\nresolved_reference = "+resolved)
	}
	for _, version := range []string{"1.1", "2.0", "2.1"} {
		for _, resolved := range []string{`""`, `false`, `0`, `[]`} {
			name := version + " " + resolved
			apart := parsePoetry([]byte(poetryLock(version, git("main", version, "main", resolved),
				git("dev", version, "v1", resolved))))
			got := map[string]string{}
			for _, entry := range apart.Entries {
				got[strings.Join(entry.Groups, ",")] = entry.DependencyType + " " + entry.Host
			}
			if apart.Malformed || apart.DroppedValues != 0 || len(apart.Entries) != 2 ||
				got["main"] != dependencyTypeProd+" github.com" ||
				got["dev"] != dependencyTypeDev+" github.com" {
				t.Errorf("%s, two references: %+v, want a main and a dev row", name, apart)
			}
			together := parsePoetry([]byte(poetryLock(version, git("main", version, "main", resolved),
				git("dev", version, "main", `""`))))
			if together.Malformed || len(together.Entries) != 1 {
				t.Errorf("%s, one reference: %+v, want one row", name, together)
			}
		}
	}
}

// TestUVPathComponents: uv compares a path by its components, so a dependency on `vendor/./demo`
// names the package at `vendor/demo`, while `..` and a leading `.` are kept.
func TestUVPathComponents(t *testing.T) {
	root := func(path string) string {
		return "[[package]]\nname = \"app\"\nversion = \"0.1.0\"\nsource = { virtual = \".\" }\n" +
			"dependencies = [{ name = \"demo\", source = { directory = \"" + path + "\" } }]\n\n"
	}
	locked := "[[package]]\nname = \"demo\"\nversion = \"1.0\"\nsource = { directory = \"vendor/demo\" }\n\n"
	for path, wantMalformed := range map[string]bool{
		"vendor/./demo": false, "vendor//demo/": false, "vendor/demo": false,
		"vendor/../vendor/demo": true, "./vendor/demo": true, "vendor/demo/.": false,
	} {
		result := parseUV([]byte(uvLock(root(path), locked)))
		if result.Malformed != wantMalformed {
			t.Errorf("%s: %+v, want malformed %v", path, result, wantMalformed)
		}
	}
}

// TestUVWheelFieldTypes: a wheel's url, path or filename that is present and not a string is
// malformed, even beside a valid one, as uv reads each as a typed value.
func TestUVWheelFieldTypes(t *testing.T) {
	for wheel, wantMalformed := range map[string]bool{
		`{ url = 123, filename = "demo-1.0-py3-none-any.whl" }`:   true,
		`{ path = true, filename = "demo-1.0-py3-none-any.whl" }`: true,
		`{ filename = "" }`:                                     true,
		`{ filename = "demo-1.0-py3-none-any.whl" }`:            false,
		`{ filename = "not-a-wheel" }`:                          true,
		`{ url = "https://files.example.com/demo-1.0.tar.gz" }`: true,
		`{ url = 1, filename = "demo-1.0-py3-none-any.whl" }`:   true,
	} {
		result := parseUV([]byte(uvLock("[[package]]\nname = \"demo\"\nversion = \"1.0\"\n" +
			"source = { registry = \"https://pypi.org/simple\" }\nwheels = [" + wheel + "]\n\n")))
		if result.Malformed != wantMalformed {
			t.Errorf("%s: %+v, want malformed %v", wheel, result, wantMalformed)
		}
	}
}

// TestUVLocalSegmentsPastRange: a local label's number past 64 bits is text with its leading
// zeros, so two versions that differ only there are two packages, as uv reads them.
func TestUVLocalSegmentsPastRange(t *testing.T) {
	result := parseUV([]byte(uvLock(uvRegistry("pkg", "1.0+00018446744073709551616"),
		uvRegistry("pkg", "1.0+18446744073709551616"))))
	if result.Malformed || len(result.Entries) != 2 {
		t.Errorf("%+v, want two rows", result)
	}
	if pep440Key("1.0+0018446744073709551615") != "0!1+18446744073709551615" {
		t.Errorf("a local number in range keeps its leading zeros: %s",
			pep440Key("1.0+0018446744073709551615"))
	}
}

// TestPoetrySharedFileWithoutName: a lock-version 1.1 `file` package whose shared files have an
// element with no `file` is malformed, as Poetry's filter for it fails.
func TestPoetrySharedFileWithoutName(t *testing.T) {
	body := poetryPackage("pkg", "1.0.0", "category = \"main\"",
		"[package.source]\ntype = \"file\"\nurl = \"dist/pkg-1.0.0-py3-none-any.whl\"")
	for files, wantMalformed := range map[string]bool{
		`[{hash = "` + sdistHash + `"}]`:                                      true,
		`[{file = "pkg-1.0.0-py3-none-any.whl", hash = "` + sdistHash + `"}]`: false,
	} {
		result := parsePoetry([]byte(poetryLock("1.1", body) + "\n[metadata.files]\npkg = " + files + "\n"))
		if result.Malformed != wantMalformed {
			t.Errorf("%s: %+v, want malformed %v", files, result, wantMalformed)
		}
	}
}

// TestParsePipfile: `install_search_all_sources` is read as Python's truth test of what the TOML
// parser returns, and a Pipfile pipenv fails on is unusable.
func TestParsePipfile(t *testing.T) {
	setting := func(value string) string { return "[pipenv]\ninstall_search_all_sources = " + value + "\n" }
	for content, want := range map[string]pipfileSetting{
		"":                                     pipfileOff,
		"[packages]\nsix = \"*\"\n":            pipfileOff,
		"[pipenv]\nallow_prereleases = true\n": pipfileOff,
		setting("true"):                        pipfileOn,
		setting("false"):                       pipfileOff,
		setting(`"false"`):                     pipfileOn,
		setting(`""`):                          pipfileOff,
		setting("0"):                           pipfileOff,
		setting("2"):                           pipfileOn,
		setting("-0.0"):                        pipfileOff,
		setting("nan"):                         pipfileOn,
		setting("[]"):                          pipfileOff,
		setting("[0]"):                         pipfileOn,
		setting("{}"):                          pipfileOff,
		setting("{ a = 1 }"):                   pipfileOn,
		setting("00:00:00"):                    pipfileOn,
		setting("1979-05-27"):                  pipfileOn,
		"pipenv.install_search_all_sources = true\n":      pipfileOn,
		"\xef\xbb\xbf" + setting("true"):                  pipfileOn,
		"pipenv = 1\n":                                    pipfileUnusable,
		"[[pipenv]]\ninstall_search_all_sources = true\n": pipfileUnusable,
		"[pipenv\n":                  pipfileUnusable,
		setting("true") + "# \xff\n": pipfileUnusable,
		"\xff\xfe" + setting("true"): pipfileUnusable,
		"a = [" + strings.Repeat("1,", tomlscan.MaxValues) + "1]\n": pipfileTooManyValues,
	} {
		if got := parsePipfile([]byte(content)); got != want {
			t.Errorf("parsePipfile(%.60q) = %d, want %d", content, got, want)
		}
	}
}

// TestPipenvSearchAllListing: with several sources, the listing for a Pipfile that sets
// `install_search_all_sources` withholds every index host and counts each, and gives the kind
// every source has, or none when they differ. With one source, it is the listing only a Pipfile
// that sets it gives.
func TestPipenvSearchAllListing(t *testing.T) {
	lock := func(sources string) parseResult {
		return parsePipenv([]byte(`{"_meta": {"hash": {}, "requires": {}, "pipfile-spec": 6, "sources": [` + sources + `]}, ` +
			`"default": {"requests": {"version": "==2.32.3", "index": "pypi"}, ` +
			`"six": {"version": "==1.16.0"}}, "develop": {}}`))
	}
	remote := lock(`{"name": "pypi", "url": "https://pypi.org/simple"}, {"name": "b", "url": "https://b.example/simple"}`)
	mixed := lock(`{"name": "pypi", "url": "https://pypi.org/simple"}, {"name": "b", "url": "file:///srv/simple"}`)
	single := lock(`{"name": "pypi", "url": "https://pypi.org/simple"}`)
	if single.SearchUnknown != nil || single.SearchAll == nil || byName(single)["requests@2.32.3"].Host != "pypi.org" ||
		byName(single)["six@1.16.0"].Host != "pypi.org" ||
		byName(*single.SearchAll)["requests@2.32.3"].Host != "pypi.org" {
		t.Errorf("one source: %+v, want both from pypi.org and a listing for the setting on only", single)
	}
	if byName(remote)["requests@2.32.3"].Host != "pypi.org" || remote.DroppedValues != 0 ||
		byName(remote)["six@1.16.0"].Host != "pypi.org" || remote.SearchAll == nil {
		t.Fatalf("several sources, setting off: %+v, want both from pypi.org, the first", remote)
	}
	all := *remote.SearchAll
	if entry := byName(all)["requests@2.32.3"]; entry.Host != "" || entry.Kind != kindRemote ||
		all.DroppedValues != 2 {
		t.Errorf("several remote sources, setting on: %+v, want both withheld and remote", all)
	}
	if mixed.SearchAll == nil {
		t.Fatalf("remote and local sources: %+v, want a listing for the setting on", mixed)
	}
	if entry := byName(*mixed.SearchAll)["requests@2.32.3"]; entry.Host != "" || entry.Kind != "" {
		t.Errorf("remote and local sources, setting on: %+v, want no kind or host", entry)
	}
}

// TestPipenvSearchAllEmptyExtraSource: `prepare_pip_source_args` and `prefetch_wheels` skip an
// extra source with no URL, so with the setting on pip is given the first source alone and every
// index package's host is known, while a first source with no URL still stops the install.
func TestPipenvSearchAllEmptyExtraSource(t *testing.T) {
	hash := "sha256:" + strings.Repeat("a", 64)
	lock := func(sources string) parseResult {
		return parsePipenv([]byte(`{"_meta": {"hash": {}, "requires": {}, "pipfile-spec": 6, "sources": [` +
			sources + `]}, "default": {"requests": {"version": "==2.31.0", "hashes": ["` + hash +
			`"]}}, "develop": {}}`))
	}
	extra := lock(`{"name": "pypi", "url": "https://pypi.org/simple"}, {"name": "empty", "url": ""}`)
	if extra.SearchAll == nil {
		t.Fatalf("%+v, want a listing for the setting on", extra)
	}
	if extra.SearchUnknown == nil {
		t.Fatalf("%+v, want a listing for the setting not known", extra)
	}
	for name, listing := range map[string]parseResult{"off": extra, "on": *extra.SearchAll,
		"not known": *extra.SearchUnknown} {
		if entry := byName(listing)["requests@2.31.0"]; entry.Host != "pypi.org" ||
			entry.Kind != kindRemote || listing.DroppedValues != 0 {
			t.Errorf("setting %s: %+v, want requests from pypi.org", name, listing)
		}
	}
	first := lock(`{"name": "empty", "url": ""}, {"name": "pypi", "url": "https://pypi.org/simple"}`)
	if first.SearchAll == nil || byName(*first.SearchAll)["requests@2.31.0"].Kind != "" {
		t.Errorf("a first source with no URL, setting on: %+v, want no kind", first.SearchAll)
	}
}

// TestPipenvNamedLocalLine: pip reads a `file` or `path` that does not look like a path and is
// not an archive, or an archive with an `@` after a part that does not look like a path, as a
// requirement from an index, so it is not local and its location is withheld.
func TestPipenvNamedLocalLine(t *testing.T) {
	for value, local := range map[string]bool{
		"demo==1.0":            false,
		"demo":                 false,
		"demo-1.0.tar.zip":     false,
		"demo @ demo-1.0.whl":  false,
		"..whl":                true,
		"./demo":               true,
		"vendor/demo":          true,
		`vendor\\demo`:         false,
		"demo-1.0.tar.gz":      true,
		"demo-1.0.TAR.LZ":      true,
		"demo-1.0.whl[extra]":  true,
		"./x@demo-1.0.whl":     true,
		".hidden/demo-1.0.whl": true,
	} {
		for _, key := range []string{"path", "file"} {
			result := parsePipenv([]byte(`{"_meta": {"hash": {}, "requires": {}, "pipfile-spec": 6, ` +
				`"sources": [{"name": "pypi", "url": "https://pypi.org/simple"}]}, "default": {"demo": ` +
				`{"version": "==1.0", "` + key + `": "` + value + `"}}}`))
			entry, listed := byName(result)["demo@1.0"]
			if !listed || (entry.Kind == kindLocal) != local ||
				(!local && (entry.Kind != "" || result.DroppedValues != 1)) {
				t.Errorf("%s %q: %+v, want local %v", key, value, result, local)
			}
		}
	}
}

// TestPipenvLocalLineAsPipReads: pip reads a `file` or `path` from the requirements file pipenv
// writes, which may cut or expand it or read options from it, and reads a value that looks like a
// path as a requirement when it is not a directory, so only a value pip reads as a path is local,
// a URL pip reads, after the spaces it strips, is remote, and another is withheld and counted.
func TestPipenvLocalLineAsPipReads(t *testing.T) {
	const withheld = "withheld"
	for value, want := range map[string]string{
		`"demo @ git+https://evil.example/repo.git"`:                  withheld,
		`"demo==1.0; os_name != 'a/b'"`:                               withheld,
		`"demo==1.0 # /foo"`:                                          withheld,
		`"demo===1/2"`:                                                withheld,
		`"-e git+https://evil.example/repo.git#egg=demo"`:             withheld,
		`"./demo -e git+https://evil.example/repo.git"`:               withheld,
		`"${REPO_URL}/pkg"`:                                           withheld,
		`"./demo\\"`:                                                  withheld,
		`"./de\nmo"`:                                                  withheld,
		`" https://evil.example/demo-1.0-py3-none-any.whl"`:           "evil.example",
		`"git+https://evil.example/repo.git"`:                         "evil.example",
		`"git://github.com/o/r"`:                                      kindLocal,
		`"./vendor/demo"`:                                             kindLocal,
		`" ./vendor/demo "`:                                           kindLocal,
		`"./vendor/demo#egg=demo"`:                                    withheld,
		`"demo.whl", "extras": ["a] @ https://evil.example/d.whl #"]`: withheld,
		`"./demo", "extras": ["socks"]`:                               kindLocal,
		`"./demo", "extras": [".ssl"]`:                                withheld,
	} {
		result := parsePipenv([]byte(`{"_meta": {"hash": {}, "requires": {}, "pipfile-spec": 6, ` +
			`"sources": [{"name": "pypi", "url": "https://pypi.org/simple"}]}, "default": {"demo": ` +
			`{"version": "==1.0", "path": ` + value + `}}}`))
		entry, listed := byName(result)["demo@1.0"]
		got := entry.Kind
		switch {
		case entry.Kind == "" && result.DroppedValues == 1:
			got = withheld
		case entry.Kind == kindRemote || entry.Kind == kindGit:
			got = entry.Host
		}
		if !listed || got != want {
			t.Errorf("path %s: %+v, want %s", value, result, want)
		}
	}
}

// TestPipenvDependencyGroupsMarker: `_pip_marker` parses a `markers` string with
// "dependency_groups" with packaging's `Marker`, which stops pipenv on a marker it refuses, and
// drops the `markers` when an `or` branch has only group conditions, which leaves a true
// `os_markers` that is not a string to be joined alone, which fails. A marker whose quoted
// string `ast.literal_eval` reads by rules this table does not follow is listed and counted in
// values_unchecked, as is a kept `markers` beside a true `os_markers` that is not a string, which
// pip refuses unless it leaves the markers out.
func TestPipenvDependencyGroupsMarker(t *testing.T) {
	deep := strings.Repeat("(", 101) + "'dev' in dependency_groups" + strings.Repeat(")", 101)
	for fields, want := range map[string]string{
		`"markers": "'dev' in dependency_groups", "os_markers": 123`:                                                   "dropped",
		`"markers": "'dev' in dependency_groups or os_name == 'nt'", "os_markers": 123`:                                "dropped",
		`"markers": "os_name == 'nt' and ('dev' in dependency_groups or 'a' in dependency_groups)", "os_markers": 123`: "unchecked",
		`"markers": "(('dev' in dependency_groups)) or os_name == 'nt'", "os_markers": true`:                           "dropped",
		`"markers": "not a marker dependency_groups"`:                                                                  "dropped",
		`"markers": "dependency_groups"`:                                                                               "dropped",
		`"markers": "'dev' in dependency_groups and"`:                                                                  "dropped",
		`"markers": "'dev' not  in dependency_groups"`:                                                                 "listed",
		`"markers": "'dev' in dependency_groups and python_version >= '3.10'", "os_markers": 123`:                      "unchecked",
		`"markers": "'dev' in dependency_groups"`:                                                                      "listed",
		`"markers": "'dev' in dependency_groups", "os_markers": "os_name == 'nt'"`:                                     "listed",
		`"markers": "\t'dev'\tnot in\tdependency_groups ", "os_markers": 123`:                                          "dropped",
		`"markers": "os_name == 'a\\\\b' and 'dev' in dependency_groups"`:                                              "unchecked",
		`"markers": "os_name == 'a\\\\b' and 'dev' in dependency_groups and"`:                                          "dropped",
		`"markers": "` + deep + `"`:                                                                                    "unchecked",
		// `ast.literal_eval` refuses a raw line break or NUL inside a quoted string (CodeRabbit).
		`"markers": "'de\nv' in dependency_groups"`: "dropped",
		// A `\` before a line feed continues the line, so Python may read the string (CodeRabbit).
		`"markers": "'de\\\nv' in dependency_groups"`:     "unchecked",
		`"markers": "'de\\\r\nv' in dependency_groups"`:   "unchecked",
		`"markers": "'de\\\u0000v' in dependency_groups"`: "dropped",
		`"markers": "'de\rv' in dependency_groups"`:       "dropped",
		`"markers": "'de\u0000v' in dependency_groups"`:   "dropped",
		`"markers": "'de\u000bv' in dependency_groups"`:   "unchecked",
		// Conditions left after the group ones are written into the line with `str(Marker)`, where pip's
		// requirements file reader reads ` -b` as an option (Gemini).
		`"markers": "os_name == 'a -b' and 'dev' in dependency_groups"`: "unchecked",
		`"markers": "os_name == 'dependency_groups -b'"`:                "unchecked",
		`"markers": "'a -b' in dependency_groups"`:                      "listed",
		`"markers": "'x' in extras and 'dev' in dependency_groups"`:     "unchecked",
		`"markers": "'x' in extras or 'dev' in dependency_groups"`:      "listed",
		// simplify drops a parenthesized group that is true for the group, so its `extras`
		// condition is never evaluated, while one inside a kept group is (CodeRabbit).
		`"markers": "os_name == 'posix' and ('dev' in extras or 'dev' in dependency_groups)"`:  "listed",
		`"markers": "os_name == 'posix' and ('dev' in extras and 'dev' in dependency_groups)"`: "unchecked",
		`"markers": "os_name == 'posix' and ('a\\b' in extras or 'dev' in dependency_groups)"`: "unchecked",
	} {
		result := parsePipenv([]byte(`{"_meta": {"hash": {}, "requires": {}, "pipfile-spec": 6, ` +
			`"sources": [{"name": "pypi", "url": "https://pypi.org/simple"}]}, "default": {"demo": ` +
			`{"version": "==1.0", ` + fields + `}}}`))
		got := "listed"
		switch {
		case len(result.Entries) == 0 && result.Dropped == 1:
			got = "dropped"
		case len(result.Entries) == 1 && result.Unchecked == 1:
			got = "unchecked"
		case len(result.Entries) != 1 || result.Unchecked != 0 || result.Dropped != 0:
			got = "other"
		}
		if got != want {
			t.Errorf("%s: %+v, want %s", fields, result, want)
		}
	}
}

// TestPipenvMarkersBothTrue: `requirement_from_lockfile` writes each of a `markers` and an
// `os_markers` that Python reads as true as `f"({part})"` before joining them, which reads any
// type, so an entry with both is listed, while one alone that is not a string fails the join.
// `_pip_marker` reads a true `markers` first, and fails on a number or boolean, and on a list or
// object that names "dependency_groups". A listed entry with a true marker that is not a string is
// outside the version control allowlist, so its kind and host are withheld and counted.
func TestPipenvMarkersBothTrue(t *testing.T) {
	for fields, listed := range map[string]bool{
		`"markers": "sys_platform == 'linux'", "os_markers": 1`:                 true,
		`"markers": 1, "os_markers": "sys_platform == 'linux'"`:                 false,
		`"markers": 1, "os_markers": 1`:                                         false,
		`"markers": true, "os_markers": 1`:                                      false,
		`"markers": ["os_name"], "os_markers": 1`:                               true,
		`"markers": {"a": 1}, "os_markers": 1`:                                  true,
		`"markers": ["dependency_groups"], "os_markers": 1`:                     false,
		`"markers": {"dependency_groups": 1}, "os_markers": 1`:                  false,
		`"markers": "os_name == 'nt'", "os_markers": "sys_platform == 'linux'"`: true,
		`"markers": 1`:                   false,
		`"markers": 1, "os_markers": ""`: false,
		`"os_markers": [1]`:              false,
	} {
		result := parsePipenv([]byte(`{"_meta": {"hash": {}, "requires": {}, "pipfile-spec": 6, ` +
			`"sources": []}, "default": {"foo": {"version": "==1.0.0", "git": ` +
			`"https://github.com/org/repo.git", "editable": true, ` + fields + `}}, "develop": {}}`))
		entry, found := byName(result)["foo@1.0.0"]
		located := !strings.Contains(fields, ": 1") && !strings.Contains(fields, ": [") &&
			!strings.Contains(fields, ": {")
		if found != listed || (listed && result.Dropped != 0) || (!listed && result.Dropped != 1) ||
			(listed && located && (entry.Kind != kindGit || entry.Host != "github.com")) ||
			(listed && !located && (entry.Kind != "" || entry.Host != "" || result.DroppedValues != 1)) {
			t.Errorf("%s: %+v, want listed %v", fields, result, listed)
		}
	}
}

// TestPEP508Marker: a marker is read as uv's marker parser reads it, refusing only what it
// refuses with an error, and accepting the comparisons it ignores with a warning.
func TestPEP508Marker(t *testing.T) {
	for marker, want := range map[string][2]bool{ // {as an environment selector, as a dependency's}
		"":    {false, false},
		"   ": {false, false},
		`python_full_version >= '3.12' and sys_platform == "linux"`:                               {true, true},
		`(python_version < "3.10" or (extra == 'a' and os_name != "nt")) and 'x' in sys_platform`: {true, true},
		`python_version not  in '3.8 3.9'`:                                                        {true, true},
		`python_version notin '3.8'`:                                                              {false, false},
		`python_version not`:                                                                      {false, false},
		`python_version not'in' '3'`:                                                              {false, false},
		`python_version === '3'`:                                                                  {false, false},
		`python_version => '3'`:                                                                   {false, false},
		`python_version '3'`:                                                                      {false, false},
		`python_version >= 'nonsense'`:                                                            {true, true},
		`python_version >= sys_platform`:                                                          {true, true},
		`'a' == 'b'`:                                                                              {true, true},
		`sys_platform ~= 'linux'`:                                                                 {true, true},
		`extra == "-bad"`:                                                                         {true, true},
		`'-bad' in extras`:                                                                        {true, true},
		`implementation == 'cpython'`:                                                             {false, false},
		`os.name == 'nt'`:                                                                         {true, true},
		`extras in 'a'`:                                                                           {false, false},
		`'a' == extras`:                                                                           {false, false},
		`sys_platform == extras`:                                                                  {true, true},
		`python_version >= '3.12`:                                                                 {false, false},
		`(python_version >= '3.12'`:                                                               {false, false},
		`python_version >= '3.12')`:                                                               {false, false},
		`python_version >= '3.12' and`:                                                            {false, false},
		`python_version >= '3.12' andx sys_platform == 'linux'`:                                   {false, false},
		`python_version >= '3.12' xor sys_platform == 'linux'`:                                    {false, false},
		`python_version >= '3.12'and(sys_platform == 'linux')`:                                    {true, true},
		`variant_label == 'cpu'`:                                                                  {false, true},
		`variant_label >= 'cpu'`:                                                                  {false, false},
		`variant_label == sys_platform`:                                                           {false, false},
		`'cpu' in variant_namespaces`:                                                             {false, true},
		`'Cpu' in variant_namespaces`:                                                             {false, false},
		`'ns :: feat' in variant_features`:                                                        {false, true},
		`'ns::feat::x' in variant_features`:                                                       {false, false},
		`'ns :: feat :: 1.2' in variant_properties`:                                               {false, true},
		`'ns :: feat :: 1-2' in variant_properties`:                                               {false, false},
		`'cpu' == variant_namespaces`:                                                             {false, false},
		strings.Repeat("(", 100000) + "os_name == 'nt'" + strings.Repeat(")", 100000): {true, true},
	} {
		for index, environment := range []bool{true, false} {
			if got, _ := pep508Marker(marker, environment); got != want[index] {
				t.Errorf("pep508Marker(%.60q, environment %v) = %v, want %v", marker, environment,
					got, want[index])
			}
		}
	}
}

// TestUVMarkersAndStaticMetadata: a marker uv's parser refuses, in a dependency, a requirement or
// a list of markers, and a dependency-metadata table with a key uv does not know, or both
// spellings of `provides-extra`, make the file malformed.
func TestUVMarkersAndStaticMetadata(t *testing.T) {
	lock := func(top, extra string) string {
		return "version = 1\nrequires-python = \">=3.12\"\n" + top + "\n\n[[package]]\nname = \"app\"\n" +
			"version = \"0.1.0\"\nsource = { virtual = \".\" }\n" + extra + "\n\n" +
			uvRegistry("idna", "3.10")
	}
	for name, testCase := range map[string]struct {
		top, extra string
		malformed  bool
	}{
		"valid": {`resolution-markers = ["python_full_version >= '3.13'"]` + "\n[manifest]\n" +
			`requirements = [{ name = "idna", marker = "variant_label == 'cpu'" }]` + "\n" +
			`dependency-metadata = [{ name = "six", version = "1", requires-python = ">=3", provides-extra = ["a"] }]`,
			`dependencies = [{ name = "idna", marker = "sys_platform == 'linux'" }]`, false},
		"dependency marker":          {"", `dependencies = [{ name = "idna", marker = "sys_platform = 'linux'" }]`, true},
		"dependency variant marker":  {"", `dependencies = [{ name = "idna", marker = "variant_label == 'cpu'" }]`, true},
		"dependency marker type":     {"", `dependencies = [{ name = "idna", marker = 1 }]`, true},
		"requirement marker":         {"[manifest]\n" + `requirements = [{ name = "idna", marker = "(os_name == 'nt'" }]`, "", true},
		"metadata requirement":       {"", "[package.metadata]\n" + `requires-dist = [{ name = "idna", marker = "nope == 'x'" }]`, true},
		"resolution-markers":         {`resolution-markers = ["python_version >"]`, "", true},
		"supported-markers":          {`supported-markers = ["variant_label == 'x'"]`, "", true},
		"package resolution-markers": {"", `resolution-markers = ["os_name == 'nt' or"]`, true},
		"metadata unknown key":       {"[manifest]\n" + `dependency-metadata = [{ name = "six", requires = [] }]`, "", true},
		"metadata both extras":       {"[manifest]\n" + `dependency-metadata = [{ name = "six", provides-extra = [], provides-extras = [] }]`, "", true},
		"metadata extra name":        {"[manifest]\n" + `dependency-metadata = [{ name = "six", provides-extra = ["-a"] }]`, "", true},
	} {
		result := parseUV([]byte(lock(testCase.top, testCase.extra)))
		if result.Malformed != testCase.malformed {
			t.Errorf("%s: %+v, want malformed %v", name, result, testCase.malformed)
		}
	}
}

// TestUVMarkerNestingUnchecked: uv 0.13.14 reads a marker nested past uvMarkerDepth only when its
// stack is large enough, so a file with one in any marker uv parses lists its packages with the
// marker counted in values_unchecked, while one nested to that depth, or groups side by side, is
// read as complete, and a deep marker uv's grammar refuses makes the file malformed.
func TestUVMarkerNestingUnchecked(t *testing.T) {
	lock := func(top, extra string) string {
		return "version = 1\nrequires-python = \">=3.12\"\n" + top + "\n\n[[package]]\nname = \"app\"\n" +
			"version = \"0.1.0\"\nsource = { virtual = \".\" }\n" + extra + "\n\n" +
			uvRegistry("idna", "3.10")
	}
	nested := func(depth int, inner string) string {
		return strings.Repeat("(", depth) + inner + strings.Repeat(")", depth)
	}
	places := map[string]func(marker string) (top, extra string){
		"dependency marker": func(marker string) (string, string) {
			return "", `dependencies = [{ name = "idna", marker = "` + marker + `" }]`
		},
		"requirement marker": func(marker string) (string, string) {
			return "[manifest]\n" + `requirements = [{ name = "idna", marker = "` + marker + `" }]`, ""
		},
		"metadata requirement marker": func(marker string) (string, string) {
			return "", "[package.metadata]\n" + `requires-dist = [{ name = "idna", marker = "` + marker + `" }]`
		},
		"dependency-metadata requires-dist": func(marker string) (string, string) {
			return "[manifest]\n" + `dependency-metadata = [{ name = "six", requires-dist = ["idna ; ` +
				marker + `"] }]`, ""
		},
		"resolution-markers": func(marker string) (string, string) {
			return `resolution-markers = ["` + marker + `"]`, ""
		},
		"supported-markers": func(marker string) (string, string) {
			return `supported-markers = ["` + marker + `"]`, ""
		},
		"required-markers": func(marker string) (string, string) {
			return `required-markers = ["` + marker + `"]`, ""
		},
		"package resolution-markers": func(marker string) (string, string) {
			return "", `resolution-markers = ["` + marker + `"]`
		},
	}
	for place, build := range places {
		for name, testCase := range map[string]struct {
			marker    string
			malformed bool
			unchecked int
		}{
			"32 deep":        {nested(32, `os_name == 'nt'`), false, 0},
			"side by side":   {strings.Repeat(`(os_name == 'nt') or `, 64) + `os_name == 'nt'`, false, 0},
			"33 deep":        {nested(33, `os_name == 'nt'`), false, 1},
			"2500 deep":      {nested(2500, `os_name == 'nt'`), false, 1},
			"2500 deep, bad": {nested(2500, `os_name = 'nt'`), true, 0},
		} {
			top, extra := build(testCase.marker)
			result := parseUV([]byte(lock(top, extra)))
			_, listed := byName(result)["idna@3.10"]
			if result.Malformed != testCase.malformed || result.Unchecked != testCase.unchecked ||
				listed == testCase.malformed {
				t.Errorf("%s, %s: malformed %v, unchecked %d, idna listed %v, want malformed %v, unchecked %d",
					place, name, result.Malformed, result.Unchecked, listed, testCase.malformed,
					testCase.unchecked)
			}
		}
	}
}

// TestUVMarkerDepth: a marker uv's grammar accepts is deep when its groups nest past
// uvMarkerDepth at any point, and a marker uv's grammar refuses is refused at any depth.
func TestUVMarkerDepth(t *testing.T) {
	nested := func(depth int, inner string) string {
		return strings.Repeat("(", depth) + inner + strings.Repeat(")", depth)
	}
	for name, testCase := range map[string]struct {
		marker   string
		ok, deep bool
	}{
		"flat":              {`os_name == 'nt'`, true, false},
		"at the depth":      {nested(uvMarkerDepth, `os_name == 'nt'`), true, false},
		"past the depth":    {nested(uvMarkerDepth+1, `os_name == 'nt'`), true, true},
		"past it then back": {nested(uvMarkerDepth+1, `os_name == 'nt'`) + ` or os_name == 'nt'`, true, true},
		"groups side by side": {strings.Repeat(`(os_name == 'nt') or `, 2*uvMarkerDepth) +
			`os_name == 'nt'`, true, false},
		"nested through and": {strings.Repeat(`os_name == 'nt' and (`, uvMarkerDepth+1) +
			`os_name == 'nt'` + strings.Repeat(")", uvMarkerDepth+1), true, true},
		"deep and refused":  {nested(2500, `os_name = 'nt'`), false, false},
		"deep and unclosed": {strings.Repeat("(", 2500) + `os_name == 'nt'`, false, false},
	} {
		if ok, deep := pep508Marker(testCase.marker, true); ok != testCase.ok || deep != testCase.deep {
			t.Errorf("%s: pep508Marker = %v, %v, want %v, %v", name, ok, deep, testCase.ok, testCase.deep)
		}
	}
}

// TestUVWheelHashRule: uv requires a hash on each wheel of a url or path package, and of a git
// package whose query has a `path` pair, refuses one on a directory, editable or virtual
// package's wheel and on any other git package's, and allows either on a registry package's.
func TestUVWheelHashRule(t *testing.T) {
	commit := strings.Repeat("c", 40)
	git := func(query string) string {
		return `{ git = "https://github.com/o/r` + query + `#` + commit + `" }`
	}
	for source, needsHash := range map[string]string{
		`{ registry = "https://pypi.org/simple" }`:          "either",
		`{ url = "https://files.example.com/demo.tar.gz" }`: "yes",
		`{ path = "dist/demo-1.0.tar.gz" }`:                 "yes",
		git("?path=sub/demo.tar.gz"):                        "yes",
		git("?p%61th=sub.tar.gz"):                           "yes",
		git("?rev=" + commit):                               "no",
		git(""):                                             "no",
		`{ directory = "demo" }`:                            "no",
		`{ editable = "demo" }`:                             "no",
		`{ virtual = "demo" }`:                              "no",
	} {
		for _, hashed := range []bool{true, false} {
			wheel := `{ filename = "demo-1.0-py3-none-any.whl" }`
			if hashed {
				wheel = `{ filename = "demo-1.0-py3-none-any.whl", hash = "` + wheelHash + `" }`
			}
			result := parseUV([]byte(uvLock("[[package]]\nname = \"demo\"\nversion = \"1.0\"\n" +
				"source = " + source + "\nwheels = [" + wheel + "]\n\n")))
			wantMalformed := (needsHash == "yes" && !hashed) || (needsHash == "no" && hashed)
			if result.Malformed != wantMalformed {
				t.Errorf("%s, hash %v: %+v, want malformed %v", source, hashed, result, wantMalformed)
			}
		}
	}
}

// TestPoetryMarkerTypes: Poetry 2.1 reads a package's `markers` as a string, or as a table whose
// value for each of the package's groups is a string or a value Python reads as false, and fails
// on any other, unless the package has no groups.
func TestPoetryMarkerTypes(t *testing.T) {
	for markers, wantMalformed := range map[string]bool{
		``:                                    false,
		`markers = "python_version >= '3.9'"`: false,
		`markers = { main = "sys_platform == 'linux'" }`: false,
		`markers = { main = "*", other = 1 }`:            false,
		`markers = { main = false }`:                     false,
		`markers = { main = 0 }`:                         false,
		`markers = { main = [] }`:                        true,
		`markers = { main = {} }`:                        true,
		`markers = {}`:                                   false,
		`markers = { main = 1 }`:                         true,
		`markers = { main = true }`:                      true,
		`markers = { main = ["x"] }`:                     true,
		`markers = { main = 1979-05-27 }`:                true,
		`markers = 1`:                                    true,
		`markers = ["python_version >= '3.9'"]`:          true,
		`markers = false`:                                true,
	} {
		for _, groups := range []string{`groups = ["main"]`, `groups = []`} {
			result := parsePoetry([]byte(poetryLock("2.1", poetryPackage("requests", "2.32.3",
				groups, markers, poetryFiles))))
			want := wantMalformed && groups != `groups = []`
			if result.Malformed != want {
				t.Errorf("%s, %s: %+v, want malformed %v", markers, groups, result, want)
			}
		}
	}
}

// TestUVVersionsUVRefuses: uv reads every package's, dependency's and `dependency-metadata`
// version with its PEP 440 parser, which trims ASCII white space and refuses anything else, so
// a version outside it makes the file malformed, the root's included, while a padded version uv
// reads is the same version, dropped and counted when listed.
func TestUVVersionsUVRefuses(t *testing.T) {
	root := func(version string) string {
		return "[[package]]\nname = \"app\"\nversion = \"" + version + "\"\nsource = { virtual = \".\" }\n" +
			"dependencies = [{ name = \"idna\" }]\n\n"
	}
	for name, content := range map[string]string{
		"a root version": uvLock(root("not-a-version"), uvRegistry("idna", "3.10")),
		"a listed version": uvLock(root("0.1.0"), uvRegistry("idna", "3.10"),
			"[[package]]\nname = \"six\"\nversion = \"1.16.0.\"\nsource = { registry = \"https://pypi.org/simple\" }\n\n"),
		"a metadata version": uvLock("[[manifest.dependency-metadata]]\nname = \"idna\"\nversion = \"x\"\n\n", uvRegistry("idna", "3.10")),
		"an empty metadata version": uvLock("[[manifest.dependency-metadata]]\nname = \"idna\"\nversion = \"\"\n\n",
			uvRegistry("idna", "3.10")),
		"a vertical tab": uvLock(root(`\u000b0.1.0`), uvRegistry("idna", "3.10")),
	} {
		if result := parseUV([]byte(content)); !result.Malformed || len(result.Entries) != 0 {
			t.Errorf("%s: %+v, want malformed", name, result)
		}
	}
	padded := parseUV([]byte(uvLock(root(" 0.1.0\t"), strings.Replace(uvRegistry("idna", "3.10"),
		"version = \"3.10\"", "version = \"3.10\\n\"", 1),
		"[[manifest.dependency-metadata]]\nname = \"six\"\nversion = \" 1.0 \"\n\n")))
	if padded.Malformed || padded.Dropped != 1 || len(padded.Entries) != 0 {
		t.Errorf("padded versions: %+v, want read with idna dropped", padded)
	}
}

// TestUVWheelFilenames: uv reads a wheel's file name, and a `filename` beside its url, as a wheel
// file name: a package name, a version, an optional build tag, three tags and an optional
// variant label.
func TestUVWheelFilenames(t *testing.T) {
	for filename, wantMalformed := range map[string]bool{
		"idna-3.10-py3-none-any.whl":                      false,
		"IDNA-3.10-py3-none-any.whl":                      false,
		"idna-3.10-1-py3-none-any.whl":                    false,
		"idna-3.10-1abc_.x-py3-none-any.whl":              false,
		"idna-3.10-py3-none-any-x86_64_v3.whl":            false,
		"idna-3.10-1-py3-none-any-x86_64_v3.whl":          false,
		"idna-3.10-py2.py3-none-any.whl":                  false,
		"idna-3.10-cp312-cp312-manylinux_2_17_x86_64.whl": false,
		"idna-3.10-py3+1-none-any.whl":                    false,
		"bad!name-3.10-py3-none-any.whl":                  true,
		"-3.10-py3-none-any.whl":                          true,
		"idna-3.10-x-py3-none-any.whl":                    false,
		"idna-3.10-1-py3-none-any-X86.whl":                true,
		"idna-3.10--py3-none-any-v.whl":                   true,
		"idna-3.10-18446744073709551616-py3-none-any.whl": true,
		"idna-3.10-1!-py3-none-any.whl":                   true,
		"idna-3.10-py3-none-any-.whl":                     true,
		"idna-3.10-3py-none-any.whl":                      true,
		"idna-3.10-py3..py2-none-any.whl":                 true,
		"idna-3.10-py3-none-an!y.whl":                     true,
		"idna-3.10-py3+1.py2-none-any.whl":                true,
		"idna-3.10-1-py3+1-none-any.whl":                  true,
		"idna-3.10-py3--any.whl":                          true,
	} {
		for _, wheel := range []string{
			`{ filename = "` + filename + `" }`,
			`{ url = "https://files.example.com/idna-3.10-py3-none-any.whl", filename = "` + filename + `" }`,
			`{ url = "https://files.example.com/` + strings.ReplaceAll(filename, "!", "%21") + `" }`,
		} {
			result := parseUV([]byte(uvLock("[[package]]\nname = \"idna\"\nversion = \"3.10\"\n" +
				"source = { registry = \"https://pypi.org/simple\" }\nwheels = [" + wheel + "]\n\n")))
			if result.Malformed != wantMalformed {
				t.Errorf("%s: %+v, want malformed %v", wheel, result, wantMalformed)
			}
		}
	}
}

// TestUVManifestArraysOfTables: uv reads `overrides` and `excludes` written as arrays of tables.
func TestUVManifestArraysOfTables(t *testing.T) {
	for name, manifest := range map[string]string{
		"overrides": "[[manifest.overrides]]\nname = \"idna\"\n\n",
		"excludes":  "[[manifest.excludes]]\npackage = { name = \"idna\" }\ndependencies = [\"foo\"]\n\n",
	} {
		result := parseUV([]byte(uvLock(manifest, uvRegistry("idna", "3.10"))))
		if result.Malformed || len(result.Entries) != 1 {
			t.Errorf("%s: %+v, want idna", name, result)
		}
		bad := strings.Replace(manifest, "\"idna\"", "\"bad!\"", 1)
		if result := parseUV([]byte(uvLock(bad, uvRegistry("idna", "3.10")))); !result.Malformed {
			t.Errorf("%s with a bad name: %+v, want malformed", name, result)
		}
	}
}

// TestUVRegistryScheme: uv reads a registry source as a URL when it starts with a scheme uv
// knows, matched case-sensitively, and as a path to a local index otherwise. An `http` or `https`
// URL, a registry's or a `url` source's, with no `//` after its scheme or with a space before it,
// is outside the allowlist, so its host is withheld and counted as unchecked.
func TestUVRegistryScheme(t *testing.T) {
	for source, want := range map[string][2]string{
		`{ registry = "https:pypi.org/simple" }`:               {kindRemote, ""},
		`{ registry = "https:\\pypi.org/simple" }`:             {kindRemote, ""},
		`{ registry = " https://pypi.org/simple" }`:            {kindRemote, ""},
		`{ registry = "https://pypi.org/simple" }`:             {kindRemote, "pypi.org"},
		`{ registry = "HTTPS://pypi.org/simple" }`:             {kindLocal, ""},
		`{ registry = "ftp://pypi.org/simple" }`:               {kindLocal, ""},
		`{ registry = "file:///srv/simple" }`:                  {kindLocal, ""},
		`{ registry = "../simple" }`:                           {kindLocal, ""},
		`{ url = "https:files.example.com/idna-3.10.tar.gz" }`: {kindRemote, ""},
	} {
		result := parseUV([]byte(uvLock("[[package]]\nname = \"idna\"\nversion = \"3.10\"\nsource = " +
			source + "\nsdist = { url = \"https://files.pythonhosted.org/idna-3.10.tar.gz\", hash = \"" +
			sdistHash + "\" }\n\n")))
		entry := byName(result)["idna@3.10"]
		if got := [2]string{entry.Kind, entry.Host}; got != want ||
			(want[1] != "" && result.DroppedValues != 0) || (want[0] == kindRemote && (want[1] == "") != (result.Unchecked == 1)) {
			t.Errorf("%s: %+v, want %v", source, result, want)
		}
	}
}

// TestUVDuplicateEdges: uv refuses a section that lists one edge twice, the same package with
// the same extras and marker, and reads two edges to one package that differ in either.
func TestUVDuplicateEdges(t *testing.T) {
	root := func(dependencies string) string {
		return "[[package]]\nname = \"app\"\nversion = \"0.1.0\"\nsource = { virtual = \".\" }\n" +
			"dependencies = [" + dependencies + "]\n\n[package.dev-dependencies]\n" +
			"dev = [{ name = \"idna\" }]\n\n"
	}
	for dependencies, wantMalformed := range map[string]bool{
		`{ name = "idna" }, { name = "idna" }`:                                                         true,
		`{ name = "idna" }, { name = "IDNA", version = "3.10" }`:                                       true,
		`{ name = "idna", extra = ["a", "b"] }, { name = "idna", extra = ["b", "a"] }`:                 true,
		`{ name = "idna", extra = ["a"] }, { name = "idna", extra = ["a", "A"] }`:                      true,
		`{ name = "idna", marker = "os_name == 'nt'" }, { name = "idna", marker = "os_name == 'nt'" }`: true,
		`{ name = "idna" }, { name = "idna", extra = ["a"] }`:                                          false,
		`{ name = "idna" }, { name = "idna", marker = "os_name == 'nt'" }`:                             false,
		`{ name = "idna" }`: false,
	} {
		result := parseUV([]byte(uvLock(root(dependencies), uvRegistry("idna", "3.10"))))
		if result.Malformed != wantMalformed {
			t.Errorf("%s: %+v, want malformed %v", dependencies, result, wantMalformed)
		}
	}
}

// TestUVSourceTreeEdgeAttribution: a dependency on a source tree with no version names the
// package with no version, so another version from the same directory is not declared by it.
func TestUVSourceTreeEdgeAttribution(t *testing.T) {
	result := parseUV([]byte(uvLock(
		"[[package]]\nname = \"app\"\nversion = \"0.1.0\"\nsource = { virtual = \".\" }\n"+
			"dependencies = [{ name = \"tree\", source = { directory = \"tree\" } }]\n\n",
		"[[package]]\nname = \"tree\"\nsource = { directory = \"tree\" }\n\n",
		"[[package]]\nname = \"tree\"\nversion = \"1.0\"\nsource = { directory = \"tree\" }\n\n")))
	entry := byName(result)["tree@1.0"]
	if result.Malformed || entry.Name == "" || entry.Relationship != relationshipIndirect {
		t.Errorf("%+v, want tree@1.0 indirect", result)
	}
}

// TestUVInheritedSourceIsBounded: many dependencies that name a package with a long path by name
// alone cost what their own text costs, not the path once for each.
func TestUVInheritedSourceIsBounded(t *testing.T) {
	var built strings.Builder
	built.WriteString("version = 1\nrequires-python = \">=3.9\"\n[[package]]\nname = \"demo\"\n" +
		"version = \"1.0\"\nsource = { directory = \"" + strings.Repeat("a/", 1<<20) + "x\" }\n\n")
	for index := range 2000 {
		built.WriteString("[[package]]\nname = \"p" + strconv.Itoa(index) + "\"\nversion = \"1.0\"\n" +
			"source = { registry = \"https://pypi.org/simple\" }\ndependencies = [{ name = \"demo\" }]\n\n")
	}
	start := time.Now()
	result, allocated := allocatedBy(parseUV, []byte(built.String()))
	if result.Malformed || len(result.Entries) != 2001 {
		t.Fatalf("%d entries, malformed %v, want 2001", len(result.Entries), result.Malformed)
	}
	if !raceEnabled && allocated > 256<<20 {
		t.Errorf("allocated %d bytes, want at most 256 MiB", allocated)
	}
	checkElapsed(t, "the file", start)
}

// TestHashCaseDoesNotSplitAnArtifact: one digest written in either case is one hash, so two
// records of it are one entry, which keeps the first spelling.
func TestHashCaseDoesNotSplitAnArtifact(t *testing.T) {
	upper := "sha256:" + strings.ToUpper(strings.TrimPrefix(sdistHash, "sha256:"))
	result := parsePipenv([]byte(`{"_meta": {"hash": {}, "requires": {}, "pipfile-spec": 6, "sources": [{"name": "pypi", ` +
		`"url": "https://pypi.org/simple"}]}, "default": {"demo": {"version": "==1.0", "hashes": ["` +
		sdistHash + `"]}}, "develop": {"demo": {"version": "==1.0", "hashes": ["` + upper + `"]}}}`))
	if len(result.Entries) != 1 || strings.Join(result.Entries[0].Hashes, ",") != sdistHash {
		t.Errorf("entries %+v, want one with the first spelling", result.Entries)
	}
}

// TestRustFileName: a wheel path's file name is its last component as Rust reads it.
func TestRustFileName(t *testing.T) {
	for path, want := range map[string]string{
		"dist/demo.whl": "demo.whl", "dist/demo.whl/.": "demo.whl", "dist//demo.whl/": "demo.whl",
		"./demo.whl": "demo.whl", "demo.whl": "demo.whl", ".": "", "/": "", "dist/..": "", "": "",
		`dist\demo.whl`: `dist\demo.whl`,
	} {
		if got, ok, unsure := rustFileName(path, false); unsure || ok != (want != "") ||
			(ok && got != want) {
			t.Errorf("rustFileName(%q) = %q, %v, want %q", path, got, ok, want)
		}
	}
	for path, want := range map[string]string{
		`dist\demo.whl`: "demo.whl", `C:demo.whl`: "demo.whl", `C:\dist\demo.whl\.`: "demo.whl",
		`C:`: "",
	} {
		if got, ok, unsure := rustFileName(path, true); unsure || ok != (want != "") ||
			(ok && got != want) {
			t.Errorf("Windows rustFileName(%q) = %q, %v, want %q", path, got, ok, want)
		}
	}
	// A path with two leading separators may start with a prefix that is the whole path, or none.
	for _, path := range []string{`\\server\share`, `\\server\share\demo.whl`, "//server/demo.whl",
		`\\?\UNC\server\demo.whl`, `\\demo.whl`, "///demo.whl"} {
		if _, ok, unsure := rustFileName(path, true); !ok || !unsure {
			t.Errorf("Windows rustFileName(%q) = %v, %v, want unsure", path, ok, unsure)
		}
	}
	result := parseUV([]byte(uvLock("[[package]]\nname = \"demo\"\nversion = \"1.0\"\n" +
		"source = { path = \"dist/demo-1.0-py3-none-any.whl\" }\n" +
		"wheels = [{ path = \"dist/demo-1.0-py3-none-any.whl/.\", hash = \"" + wheelHash + "\" }]\n\n")))
	if result.Malformed || len(result.Entries) != 1 {
		t.Errorf("a wheel path ending in /.: %+v, want demo", result)
	}
}

// TestPipenvExplicitIndex: an `index` key is the name pipenv looks up, an empty string or null
// included, and only an absent one means the first source. A source with an empty URL stops
// pipenv's install from it, so its packages have no kind and are counted.
func TestPipenvExplicitIndex(t *testing.T) {
	lock := func(sources, pin string) parseResult {
		return parsePipenv([]byte(`{"_meta": {"hash": {}, "requires": {}, "pipfile-spec": 6, "sources": [` + sources + `]}, ` +
			`"default": {"demo": ` + pin + `}}`))
	}
	corp := `{"name": "corp", "url": "https://pypi.corp.example.com/simple"}`
	for name, testCase := range map[string]struct {
		result parseResult
		host   string
	}{
		"an empty index":       {lock(corp, `{"version": "==1.0", "index": ""}`), ""},
		"a null index":         {lock(corp, `{"version": "==1.0", "index": null}`), ""},
		"a source named empty": {lock(`{"name": "", "url": "https://e.example/simple"}, `+corp, `{"version": "==1.0", "index": ""}`), "e.example"},
		"no index":             {lock(corp, `{"version": "==1.0"}`), "pypi.corp.example.com"},
		"an empty URL":         {lock(`{"name": "corp", "url": ""}`, `{"version": "==1.0"}`), ""},
	} {
		entry := byName(testCase.result)["demo@1.0"]
		withheld, dropped := testCase.host == "", 0
		if withheld {
			dropped = 1
		}
		if entry.Name == "" || entry.Host != testCase.host || (withheld && entry.Kind != "") ||
			testCase.result.DroppedValues != dropped {
			t.Errorf("%s: %+v, want host %q", name, testCase.result, testCase.host)
		}
	}
}

// TestPipenvPrefetch: with several sources, a package with a SHA-256 hash pipenv's prefetch can
// match may be fetched from any source whose cached index page lists it, so its host is withheld
// and counted, while one with no such hash, or from a lock file with one source, keeps its host.
func TestPipenvPrefetch(t *testing.T) {
	two := `{"name": "pypi", "url": "https://pypi.org/simple"}, ` +
		`{"name": "corp", "url": "https://pypi.corp.example.com/simple"}`
	one := `{"name": "corp", "url": "https://pypi.corp.example.com/simple"}`
	upper := "sha256:" + strings.ToUpper(strings.TrimPrefix(sdistHash, "sha256:"))
	for name, testCase := range map[string]struct {
		sources, hashes string
		host            string
	}{
		"several sources, a SHA-256 hash":    {two, `"` + sdistHash + `"`, ""},
		"several sources, an uppercase hash": {two, `"` + upper + `"`, "pypi.corp.example.com"},
		"several sources, a SHA-512 hash": {two, `"sha512:` + strings.Repeat("a", 128) + `"`,
			"pypi.corp.example.com"},
		"one source, a SHA-256 hash": {one, `"` + sdistHash + `"`, "pypi.corp.example.com"},
	} {
		result := parsePipenv([]byte(`{"_meta": {"hash": {}, "requires": {}, "pipfile-spec": 6, "sources": [` + testCase.sources +
			`]}, "default": {"demo": {"version": "==1.0", "index": "corp", "hashes": [` +
			testCase.hashes + `]}}}`))
		entry := byName(result)["demo@1.0"]
		withheld := 0
		if testCase.host == "" {
			withheld = 1
		}
		if entry.Host != testCase.host || (testCase.host == "" && entry.Kind != kindRemote) ||
			result.DroppedValues != withheld {
			t.Errorf("%s: %+v, want host %q and %d dropped", name, result, testCase.host, withheld)
		}
	}
}

// TestPipenvNoBinaryPrefetch: pipenv passes `--no-binary` with the names of a category's
// `no_binary` packages, so pip takes no prefetched wheel for one and it keeps its named index,
// unless a name in that list is one pip may read as another value, such as `:none:`.
func TestPipenvNoBinaryPrefetch(t *testing.T) {
	two := `{"name": "pypi", "url": "https://pypi.org/simple"}, ` +
		`{"name": "corp", "url": "https://pypi.corp.example.com/simple"}`
	for name, testCase := range map[string]struct {
		fields, others, host string
	}{
		"no_binary":                      {`, "no_binary": true`, ``, "pypi.corp.example.com"},
		"no_binary string":               {`, "no_binary": "yes"`, ``, "pypi.corp.example.com"},
		"no_binary false":                {`, "no_binary": false`, ``, ""},
		"no_binary, :none:":              {`, "no_binary": true`, `, ":none:": {"version": "==1.0", "no_binary": true}`, ""},
		"no_binary, :none: past float64": {`, "no_binary": true`, `, ":none:": {"file": "x", "no_binary": 1e999}`, ""},
		"no_binary, :none: list":         {`, "no_binary": true`, `, ":none:": {"file": "x", "no_binary": [1e999]}`, ""},
		"no_binary past float64":         {`, "no_binary": 1e999`, ``, "pypi.corp.example.com"},
		"no_binary tiny":                 {`, "no_binary": 1e-999`, ``, ""},
		"no_binary on another spelling": {``, `, "DEMO": {"version": "==2.0", "no_binary": true}`,
			"pypi.corp.example.com"},
		// A name that is not one matches no package and is skipped (Grok), while a part pip
		// splits off at a comma is read as pip reads it.
		"no_binary, not a name":     {`, "no_binary": true`, `, "demo-": {"version": "==1.0", "no_binary": true}`, "pypi.corp.example.com"},
		"no_binary, name list":      {``, `, "x,demo": {"version": "==1.0", "no_binary": true}`, "pypi.corp.example.com"},
		"no_binary, :none: in list": {`, "no_binary": true`, `, "x,:none:": {"version": "==1.0", "no_binary": true}`, ""},
	} {
		result := parsePipenv([]byte(`{"_meta": {"hash": {}, "requires": {}, "pipfile-spec": 6, "sources": [` + two +
			`]}, "default": {"demo": {"version": "==1.0", "index": "corp", "hashes": ["` +
			sdistHash + `"]` + testCase.fields + `}` + testCase.others + `}}`))
		entry := byName(result)["demo@1.0"]
		if entry.Host != testCase.host || entry.Kind != kindRemote {
			t.Errorf("%s: %+v, want host %q", name, result, testCase.host)
		}
	}
}

// TestPipenvNoBinaryNames: a `no_binary` list that starts with `-`, which pip refuses, or has a
// part outside ASCII, which Python's `lower` may turn into a listed name, is not known. A line
// split withholds those categories' hosts anyway, so they are checked here directly.
func TestPipenvNoBinaryNames(t *testing.T) {
	entry := func(name string) pipenvEntry {
		return pipenvEntry{name: name, fields: map[string]json.RawMessage{"no_binary": json.RawMessage("true")}}
	}
	for name, want := range map[string]string{
		"demo":   "demo",
		"demo-":  "",
		"a,Demo": "a,demo",
		"-x":     "unknown",
		"Kemo":   "unknown",
		":all:":  "unknown",
	} {
		names := pipenvNoBinary([]pipenvEntry{entry(name)}, false)
		got := "unknown"
		if names != nil {
			got = strings.Join(slices.Sorted(maps.Keys(names)), ",")
		}
		if got != want {
			t.Errorf("%q: %q, want %q", name, got, want)
		}
	}
}

// TestPipenvNoBinaryDecodedOnce: a large `no_binary` list costs no more than the same list in a
// key no check reads, as its truth is read from its first token.
func TestPipenvNoBinaryDecodedOnce(t *testing.T) {
	items := strings.Repeat("1,", 500000) + "1"
	document := func(key string) []byte {
		return []byte(`{"_meta": {"hash": {}, "requires": {}, "pipfile-spec": 6, "sources": [{"name": "a", "url": ` +
			`"https://a.example/simple"}, {"name": "b", "url": "https://b.example/simple"}]}, ` +
			`"default": {"demo": {"version": "==1.0", "` + key + `": [` + items + `]}}}`)
	}
	// plette accepts `skip_resolver` and no check reads it, so the control lists demo too.
	control, baseline := allocatedBy(parsePipenv, document("skip_resolver"))
	result, allocated := allocatedBy(parsePipenv, document("no_binary"))
	for name, listing := range map[string]parseResult{"control": control, "no_binary": result} {
		if _, listed := byName(listing)["demo@1.0"]; !listed || len(listing.Entries) != 1 {
			t.Fatalf("%s: %+v, want demo", name, listing)
		}
	}
	t.Logf("%d MiB, %d MiB with the list unread", allocated>>20, baseline>>20)
	if !raceEnabled && allocated > baseline*3/2 {
		t.Errorf("%d MiB, %d MiB with the list unread", allocated>>20, baseline>>20)
	}
}

// TestPipenvStringEntry: `requirement_from_lockfile` reads a string entry as `name==value`, so a
// version is a pin from the first source, and another string is dropped.
func TestPipenvStringEntry(t *testing.T) {
	for value, want := range map[string]string{`"1.2.3"`: "demo@1.2.3", `"*"`: "", `""`: "",
		`"==1.2.3"`: "", `"1.0.*"`: "", `"1.2.3 ; os_name == 'nt'"`: ""} {
		result := parsePipenv([]byte(`{"_meta": {"hash": {}, "requires": {}, "pipfile-spec": 6, "sources": [{"name": "pypi", ` +
			`"url": "https://pypi.org/simple"}]}, "default": {"demo": ` + value + `}}`))
		listed := byName(result)
		switch {
		case want != "" && (listed[want].Host != "pypi.org" || result.Dropped != 0):
			t.Errorf("%s: %+v, want %s from pypi.org", value, result, want)
		case want == "" && (len(result.Entries) != 0 || result.Dropped != 1):
			t.Errorf("%s: %+v, want dropped", value, result)
		}
	}
}

// TestPipenvFieldTypes: `requirement_from_lockfile` joins a truthy `markers` or `os_markers` as
// text and a present `extras` as a list of strings, so another type fails its requirement and the
// entry is dropped, and plette refuses an `extras` that is not a list, so the file is malformed.
func TestPipenvFieldTypes(t *testing.T) {
	for fields, want := range map[string]string{
		`"version": "==3.10", "markers": true`:                                   "dropped",
		`"version": "==3.10", "os_markers": 1`:                                   "dropped",
		`"version": "==3.10", "markers": ["os_name == 'nt'"]`:                    "dropped",
		`"version": "==3.10", "markers": false`:                                  "listed",
		`"version": "==3.10", "markers": "os_name == 'nt'"`:                      "listed",
		`"version": "==3.10", "extras": [1]`:                                     "dropped",
		`"version": "==3.10", "markers": 1e999`:                                  "dropped",
		`"version": "==3.10", "os_markers": [1e999]`:                             "dropped",
		`"version": "==3.10", "extras": 1e999`:                                   "malformed",
		`"version": "==3.10", "extras": [1e999]`:                                 "dropped",
		`"version": "==3.10", "extras": {"a": 1e999}`:                            "malformed",
		`"version": "==3.10", "extras": null`:                                    "malformed",
		`"version": "==3.10", "extras": ["socks"]`:                               "listed",
		`"version": "==3.10", "extras": "socks"`:                                 "malformed",
		`"version": "==3.10", "file": "https://e.example/i.whl", "extras": null`: "malformed",
		`"version": "==3.10", "file": "https://e.example/i.whl", "extras": [1]`:  "dropped",
	} {
		result := parsePipenv([]byte(`{"_meta": {"hash": {}, "requires": {}, "pipfile-spec": 6, "sources": [{"name": "pypi", ` +
			`"url": "https://pypi.org/simple"}]}, "default": {"idna": {` + fields + `}}}`))
		got := "other"
		switch {
		case result.Malformed && len(result.Entries) == 0:
			got = "malformed"
		case result.Malformed:
		case len(result.Entries) == 1 && result.Dropped == 0:
			got = "listed"
		case len(result.Entries) == 0 && result.Dropped == 1:
			got = "dropped"
		}
		if got != want {
			t.Errorf("%s: %s %+v, want %s", fields, got, result, want)
		}
	}
}

// TestPipenvRequiredCategoryPastCap: past the record cap, a category that is not an object, or has
// an entry plette refuses, still makes the file malformed, as plette validates every category,
// while a null `default` is one a plain `pipenv install` rewrites as empty.
func TestPipenvRequiredCategoryPastCap(t *testing.T) {
	var built strings.Builder
	built.WriteString(`{"_meta": {"hash": {}, "requires": {}, "pipfile-spec": 6, "sources": []}`)
	for index := range maxRecordsPerFile {
		built.WriteString(`, "c` + strconv.Itoa(index) + `": {}`)
	}
	for value, wantMalformed := range map[string]bool{`[]`: true, `null`: false, `{}`: false,
		`{"a": {"version": 1}}`: true, `{"a": {"x": 1}}`: true, `{"a": "1.0"}`: false,
		`{"a": 1, "a": {"version": "==1.0"}}`: false, `{"a": {}, "a": null}`: true} {
		result := parsePipenv([]byte(built.String() + `, "default": ` + value + `}`))
		if result.Malformed != wantMalformed {
			t.Errorf("default %s: malformed %v, want %v", value, result.Malformed, wantMalformed)
		}
	}
}

// TestUVWheelPlusUnchecked: a five-part wheel name whose tags have no `.` and a `+` is read by
// uv's readers of known tags, which this table does not port, so the file is listed and the name
// counted as unchecked, while any other wheel name with a `+` in a tag is malformed. A tag ending
// in `.`, which uv 0.13.14's splitter reads without an empty last part, is unchecked too, and
// one whose parts before that `.` uv refuses, such as `py3..`, is malformed (CodeRabbit).
func TestUVWheelPlusUnchecked(t *testing.T) {
	for filename, want := range map[string]string{
		"idna-3.10-py3-none-any.whl":       "read",
		"idna-3.10-py3+1-none-any.whl":     "unchecked",
		"idna-3.10-py+3-none-any.whl":      "unchecked",
		"idna-3.10-py3+1.py2-none-any.whl": "malformed",
		"idna-3.10-1-py3+1-none-any.whl":   "malformed",
		"idna-3.10-py3.-none-any.whl":      "unchecked",
		"idna-3.10-py3-none.-any.whl":      "unchecked",
		"idna-3.10-py3-none-any..whl":      "unchecked",
		"idna-3.10-py3.py2.-none-any.whl":  "unchecked",
		"idna-3.10-py3..-none-any.whl":     "malformed",
		"idna-3.10-py$.-none-any.whl":      "malformed",
		"idna-3.10-py3-none-.-any.whl":     "malformed",
		"idna-3.10-.py3-none-any.whl":      "malformed",
	} {
		result := parseUV([]byte(uvLock("[[package]]\nname = \"idna\"\nversion = \"3.10\"\n" +
			"source = { registry = \"https://pypi.org/simple\" }\nwheels = [{ filename = \"" +
			filename + "\" }]\n\n")))
		got := "read"
		switch {
		case result.Malformed:
			got = "malformed"
		case result.Unchecked == 1 && len(result.Entries) == 1:
			got = "unchecked"
		case result.Unchecked != 0, len(result.Entries) != 1:
			got = "miscounted"
		}
		if got != want {
			t.Errorf("%s: %s (%+v), want %s", filename, got, result, want)
		}
	}
}

// TestUVRegistryVCSScheme: uv reads a registry with a `git+`, `hg+`, `svn+` or `bzr+` scheme as
// an index URL, so it is remote, or local at a `file:` transport. Such a URL is outside the
// allowlist, so no host is reported and it is counted as unchecked.
func TestUVRegistryVCSScheme(t *testing.T) {
	for registry, want := range map[string][2]string{
		"git+https://example.com/simple": {kindRemote, ""},
		"hg+https://example.com/simple":  {kindRemote, ""},
		"svn+http://example.com/simple":  {kindRemote, ""},
		"bzr+https://example.com/simple": {kindRemote, ""},
		"git+ssh://example.com/simple":   {kindRemote, ""},
		"git+file:///srv/simple":         {kindLocal, ""},
	} {
		result := parseUV([]byte(uvLock("[[package]]\nname = \"idna\"\nversion = \"3.10\"\n" +
			"source = { registry = \"" + registry + "\" }\nsdist = { hash = \"" + sdistHash + "\" }\n\n")))
		entry := byName(result)["idna@3.10"]
		if got := [2]string{entry.Kind, entry.Host}; got != want || result.Unchecked != 1 {
			t.Errorf("%s: %+v, want %v", registry, result, want)
		}
	}
}

// TestUVSpecifier: one version specifier is read as uv's `VersionSpecifier::from_str` reads it.
func TestUVSpecifier(t *testing.T) {
	for specifier, want := range map[string]bool{
		">=3.9": true, " >= 3.9 ": true, "==1.*": true, "!=1.0.*": true, "==v1!2.*": true,
		"==1.0+local": true, "!=1.0+local": true, "~=1.0": true, "===1.0": true, "<3": true,
		">=1.0.post1.dev1": true,
		"":                 false, ">=": false, "=>3": false, "=1": false, "<>1": false, "1.0": false,
		"~=1": false, "~=1.0+local": false, "<1.0+local": false, ">=1.0+local": false,
		">=1.*": false, "~=1.0.*": false, "===1.*": false, "==1.0+local.*": false,
		"==1.0a1.*": false, "== 1.0 x": false, "===foo": false, ">=1.0.": false,
	} {
		if got := uvSpecifier(specifier); got != want {
			t.Errorf("uvSpecifier(%q) = %v, want %v", specifier, got, want)
		}
	}
	for specifiers, want := range map[string]bool{
		"": true, ">=3.9,<4": true, ">=3.9, <4": true, ">=3.9,": false, ",": false, " ": false,
	} {
		if got := uvSpecifiers(specifiers); got != want {
			t.Errorf("uvSpecifiers(%q) = %v, want %v", specifiers, got, want)
		}
	}
}

// TestPEP508Requirement: a requirement string is read as uv's `parse_pep508_requirement` reads
// it, and the `name @ url` form is reported.
func TestPEP508Requirement(t *testing.T) {
	for requirement, want := range map[string][2]bool{
		"idna":                                {false, true},
		"idna>=1":                             {false, true},
		"idna (>=1, <2)":                      {false, true},
		"idna (>=1,)":                         {false, true},
		"idna >=1,<2,":                        {false, true},
		"idna[a] >=1 ; python_version >= '3'": {false, true},
		"idna (>=1) # comment":                {false, true},
		"idna.tar.gz>=1":                      {false, true},
		"idna @ https://example.com/idna.whl": {true, true},
		"idna[a]@file:///srv/idna":            {true, true},
		"idna,":                               {false, false},
		"idna @":                              {false, false},
		"idna @ \n\t":                         {false, false},
		"idna (,)":                            {false, false},
		"idna (>=1":                           {false, false},
		"idna >=1 # comment":                  {false, false},
		"idna; nope == 'x'":                   {false, false},
		"idna >=1.*":                          {false, false},
		"idna x":                              {false, false},
		"idna.whl":                            {false, false},
		"idna.tar.gz":                         {false, false},
		"idna.zip ; os_name == 'nt'":          {false, false},
		"idna ; " + strings.Repeat("(", uvMarkerDepth) + "os_name == 'nt'" +
			strings.Repeat(")", uvMarkerDepth): {false, true},
		"idna ; " + strings.Repeat("(", uvMarkerDepth+1) + "os_name == 'nt'" +
			strings.Repeat(")", uvMarkerDepth+1): {true, true},
	} {
		unsure, ok := pep508Requirement(requirement)
		if got := [2]bool{unsure, ok}; got != want {
			t.Errorf("pep508Requirement(%q) = %v, want %v", requirement, got, want)
		}
	}
}

// TestUVSpecifierFields: uv refuses a file with a version specifier it does not read in
// `requires-python`, `group-requires-python`, a dependency-metadata `requires-python` or
// `requires-dist` entry, or a requirement's `specifier` it reads, and lists a file with a
// `name @ url` requires-dist entry, whose URL is not checked.
func TestUVSpecifierFields(t *testing.T) {
	lock := func(requiresPython, top, extra string) string {
		return "version = 1\nrequires-python = \"" + requiresPython + "\"\n" + top +
			"\n\n[[package]]\nname = \"app\"\nversion = \"0.1.0\"\nsource = { virtual = \".\" }\n" +
			extra + "\n\n" + uvRegistry("idna", "3.10")
	}
	for name, testCase := range map[string]struct {
		requiresPython, top, extra string
		malformed                  bool
		unchecked                  int
	}{
		"valid": {">=3.12,<4", "[manifest]\n" + `requirements = [{ name = "idna", specifier = ">=1" }]` +
			"\n" + `dependency-metadata = [{ name = "six", requires-python = ">=3", requires-dist = ["idna (>=1) ; os_name == 'nt'"] }]`,
			"[package.metadata]\n" + `requires-dist = [{ name = "idna", specifier = "==3.*" }]` +
				"\n[package.group-requires-python]\n" + `dev = ">=3.12"`, false, 0},
		"requires-python":                {">=3.12,", "", "", true, 0},
		"requires-python empty":          {"", "", "", false, 0},
		"group-requires-python":          {">=3.12", "", "[package.group-requires-python]\n" + `dev = ">=3,<"`, true, 0},
		"manifest group-requires-python": {">=3.12", "[manifest.group-requires-python]\n" + `dev = ">=3,<"`, "", true, 0},
		"metadata requires-python":       {">=3.12", "[manifest]\n" + `dependency-metadata = [{ name = "six", requires-python = "=>3" }]`, "", true, 0},
		"manifest specifier":             {">=3.12", "[manifest]\n" + `requirements = [{ name = "idna", specifier = ">=1.*" }]`, "", true, 0},
		"specifier beside a url": {">=3.12", "[manifest]\n" +
			`requirements = [{ name = "idna", url = "https://example.com/idna.whl", specifier = ">=1.*" }]`, "", false, 0},
		"requires-dist specifier": {">=3.12", "", "[package.metadata]\n" + `requires-dist = [{ name = "idna", specifier = "~=1" }]`, true, 0},
		"metadata list":           {">=3.12", "[manifest]\n" + `dependency-metadata = [{ name = "six", requires-dist = ["idna (>=1"] }]`, "", true, 0},
		"metadata marker":         {">=3.12", "[manifest]\n" + `dependency-metadata = [{ name = "six", requires-dist = ["idna; nope == 'x'"] }]`, "", true, 0},
		"metadata url": {">=3.12", "[manifest]\n" +
			`dependency-metadata = [{ name = "six", requires-dist = ["idna @ https://example.com/idna.whl", "x @ y"] }]`, "", false, 2},
	} {
		result := parseUV([]byte(lock(testCase.requiresPython, testCase.top, testCase.extra)))
		if result.Malformed != testCase.malformed || result.Unchecked != testCase.unchecked ||
			(!result.Malformed && len(result.Entries) != 1) {
			t.Errorf("%s: %+v, want malformed %v, %d unchecked", name, result, testCase.malformed, testCase.unchecked)
		}
	}
}

// TestPoetryMarkerStrings: a Poetry 2.1 marker string poetry-core refuses makes the file
// malformed, for the package's groups only, as `Locker.locked_packages` parses nothing else, and
// one it reads is listed as complete. Markers nested past 100 levels or with a number past 640
// digits are counted as unchecked.
func TestPoetryMarkerStrings(t *testing.T) {
	deep := strings.Repeat("(", 101) + `os_name == "nt"` + strings.Repeat(")", 101)
	for _, testCase := range []struct {
		version, groups, markers string
		malformed                bool
		unchecked                int
	}{
		{"2.1", `["main", "dev"]`, ``, false, 0},
		{"2.1", `["main", "dev"]`, `markers = "*"`, false, 0},
		{"2.1", `["main", "dev"]`, `markers = "<empty>"`, false, 0},
		{"2.1", `["main", "dev"]`, `markers = "python_version >= '3.9'"`, false, 0},
		{"2.1", `["main", "dev"]`, `markers = { main = "*", dev = "os_name == 'nt'" }`, false, 0},
		{"2.1", `["main", "dev"]`, `markers = "python_version >= 'nonsense'"`, true, 0},
		{"2.1", `["main", "dev"]`, `markers = { main = "*", dev = "'a' == 'b'" }`, true, 0},
		{"2.1", `["main", "dev"]`, `markers = { main = "*", other = "'a' == 'b'" }`, false, 0},
		{"2.1", `[]`, `markers = "'a' == 'b'"`, false, 0},
		{"2.1", `["main"]`, `markers = { other = "python_version >= '3.9'" }`, false, 0},
		{"2.1", `["main"]`, `markers = '` + deep + `'`, false, 1},
		{"2.1", `["main"]`, `markers = "python_version >= '3.` + strings.Repeat("1", 4301) + `'"`, false, 1},
		{"2.0", `["main", "dev"]`, `markers = "'a' == 'b'"`, false, 0},
	} {
		result := parsePoetry([]byte(poetryLock(testCase.version, poetryPackage("requests", "2.32.3",
			"groups = "+testCase.groups, testCase.markers, poetryFilesOf("requests", "2.32.3")))))
		if result.Malformed != testCase.malformed || result.Unchecked != testCase.unchecked {
			t.Errorf("%s %s %.80s: %+v, want malformed %v, %d unchecked", testCase.version,
				testCase.groups, testCase.markers, result, testCase.malformed, testCase.unchecked)
		}
		// A marker Poetry reads leaves the package listed, with nothing dropped (CodeRabbit).
		if !testCase.malformed && (len(result.Entries) != 1 || result.Entries[0].Name != "requests" ||
			result.Entries[0].Version != "2.32.3" || result.DroppedValues != 0) {
			t.Errorf("%s %s %.80s: %+v, want requests 2.32.3 listed with nothing dropped",
				testCase.version, testCase.groups, testCase.markers, result)
		}
	}
}

// TestPoetryMarkerStringsOnce: Poetry reads a package's groups as a set and caches
// `parse_marker`, so a group named many times, or many groups with one marker string, read the
// marker once, and a conjunction of 5,000 comparisons, past what poetryWorkExpands allows, is
// counted once.
func TestPoetryMarkerStringsOnce(t *testing.T) {
	marker := strings.TrimSuffix(strings.Repeat(`os_name == "nt" and `, 5000), " and ")
	repeated := strings.TrimSuffix(strings.Repeat(`"main", `, 20000), ", ")
	var names []string
	for index := range 20000 {
		names = append(names, strconv.Quote("g"+strconv.Itoa(index)))
	}
	for _, lock := range []string{
		poetryPackage("requests", "2.32.3", "groups = ["+repeated+"]",
			`markers = { main = '`+marker+`' }`, poetryFiles),
		poetryPackage("requests", "2.32.3", "groups = ["+strings.Join(names, ", ")+"]",
			`markers = '`+marker+`'`, poetryFiles),
	} {
		start := time.Now()
		result := parsePoetry([]byte(poetryLock("2.1", lock)))
		if result.Malformed || result.Unchecked != 1 || len(result.Entries) != 1 {
			t.Errorf("%+v, want one package and one value unchecked", result)
		}
		checkElapsed(t, "the file", start)
	}
}

// TestPipenvSearchAllMerges: with `install_search_all_sources` the index a package names does not
// tell two apart, so one package in two categories, one naming an index and one not, is one row.
// With the setting not known the named index still may, so they are two rows, whose dependency
// type and groups the setting decides, so they are withheld and counted, and the unusable Pipfile
// has a row of its own. Every source is a local index with nothing withheld, so the kind is the
// whole location.
func TestPipenvSearchAllMerges(t *testing.T) {
	lock := parsePipenv([]byte(`{"_meta": {"hash": {}, "requires": {}, "pipfile-spec": 6, "sources": [` +
		`{"name": "first", "url": "file:///wheels/a"}, {"name": "second", "url": "file:///wheels/b"}]}, ` +
		`"default": {"demo": {"version": "==1.0.0"}}, ` +
		`"develop": {"demo": {"version": "==1.0.0", "index": "second"}}}`))
	for setting, want := range map[pipfileSetting][]string{
		pipfileOn: {kindLocal},
		pipfileUnusable: {kindLocal, kindLocal, string(projectscan.WarnSourceUnusable),
			string(warnValuesDropped)},
	} {
		files := make([]projectFile, len(projectFiles))
		files[slices.Index(projectFiles, pipenvLockFile)] = projectFile{parseResult: lock}
		files[slices.Index(projectFiles, pipfileFile)] = projectFile{parseResult: parseResult{Pipfile: setting}}
		var got []string
		for _, built := range buildRows(devclients.Project{}, files) {
			if built.Warning.Code != "" {
				got = append(got, string(built.Warning.Code))
			} else {
				got = append(got, built.Entry.Kind)
			}
		}
		if !slices.Equal(got, want) {
			t.Errorf("setting %d: rows %v, want %v", setting, got, want)
		}
	}
}

// TestPipenvPipArgs: pipenv adds a package's `pip_args` to pip's command line, where they may name
// another source, so an index package with a list of strings there has its source withheld and
// counted, pipenv ignores a list with an item that is not a string, and plette refuses a value
// that is not a list, so the file is malformed.
func TestPipenvPipArgs(t *testing.T) {
	for _, pipArgs := range []string{`"--index-url https://other.example/simple"`, `""`, `null`,
		`1`, `{"a": "b"}`} {
		result := parsePipenv([]byte(`{"_meta": {"hash": {}, "requires": {}, "pipfile-spec": 6, "sources": [` +
			`{"name": "pypi", "url": "https://pypi.org/simple"}]}, "default": {"requests": ` +
			`{"version": "==2.32.3", "pip_args": ` + pipArgs + `}}, "develop": {}}`))
		if !result.Malformed {
			t.Errorf("pip_args %s: %+v, want malformed", pipArgs, result)
		}
	}
	for pipArgs, withheld := range map[string]bool{
		`["--index-url https://other.example/simple"]`: true,
		`["--pre"]`:       true,
		`[]`:              false,
		`["--pre", null]`: false,
		`["--pre", 1]`:    false,
	} {
		result := parsePipenv([]byte(`{"_meta": {"hash": {}, "requires": {}, "pipfile-spec": 6, "sources": [` +
			`{"name": "pypi", "url": "https://pypi.org/simple"}]}, "default": {"requests": ` +
			`{"version": "==2.32.3", "pip_args": ` + pipArgs + `}}, "develop": {}}`))
		entry := byName(result)["requests@2.32.3"]
		if got := entry.Host == "" && entry.Kind == "" && result.DroppedValues == 1; got != withheld ||
			(!withheld && entry.Host != "pypi.org") {
			t.Errorf("pip_args %s: %+v, want withheld %v", pipArgs, result, withheld)
		}
	}
}

// TestUVScopedVersion: uv reads the `version` of a scoped override's or exclusion's package as a
// version (`PackageOverrideTarget` and `PackageExclusionTarget`), so a value it does not read
// makes the file malformed.
func TestUVScopedVersion(t *testing.T) {
	for version, wantMalformed := range map[string]bool{
		`"1.0"`: false, `" 1.0 "`: false, `"not-a-version"`: true, `""`: true, `123`: true,
	} {
		for _, manifest := range []string{
			`overrides = [{ package = { name = "idna", version = ` + version + ` }, dependencies = [] }]`,
			`excludes = [{ package = { name = "idna", version = ` + version + ` }, dependencies = ["six"] }]`,
		} {
			result := parseUV([]byte(uvLock("[manifest]\n"+manifest+"\n\n", uvRegistry("idna", "3.10"))))
			if result.Malformed != wantMalformed {
				t.Errorf("%s: %+v, want malformed %v", manifest, result, wantMalformed)
			}
		}
	}
}

// TestPipenvEmptySourceURLs: pip is never given a source with an empty URL, so it does not
// count toward the kind every source has, the setting on with such a first source stops the
// install, and a prefetched package naming such a source has no kind.
func TestPipenvEmptySourceURLs(t *testing.T) {
	hash := `"sha256:` + strings.Repeat("a", 64) + `"`
	for name, testCase := range map[string]struct {
		sources, entry string
		on             bool
		kind           string
	}{
		"two empty, setting on":    {`{"name": "a", "url": ""}, {"name": "b", "url": ""}`, `{"version": "==2.32.3"}`, true, ""},
		"local and empty, on":      {`{"name": "a", "url": "file:///srv/simple"}, {"name": "b", "url": ""}`, `{"version": "==2.32.3"}`, true, kindLocal},
		"empty first, on":          {`{"name": "a", "url": ""}, {"name": "b", "url": "https://b.example/simple"}`, `{"version": "==2.32.3", "index": "b"}`, true, ""},
		"prefetched, empty source": {`{"name": "a", "url": "https://a.example/simple"}, {"name": "b", "url": ""}`, `{"version": "==2.32.3", "index": "b", "hashes": [` + hash + `]}`, false, ""},
	} {
		result := parsePipenv([]byte(`{"_meta": {"hash": {}, "requires": {}, "pipfile-spec": 6, "sources": [` + testCase.sources +
			`]}, "default": {"requests": ` + testCase.entry + `}, "develop": {}}`))
		if testCase.on {
			if result.SearchAll == nil {
				t.Errorf("%s: %+v, want a listing for the setting on", name, result)
				continue
			}
			result = *result.SearchAll
		}
		entry, listed := byName(result)["requests@2.32.3"]
		if !listed || entry.Kind != testCase.kind || entry.Host != "" {
			t.Errorf("%s: listed %v %+v, want kind %q and no host", name, listed, entry,
				testCase.kind)
		}
	}
}

// TestPipenvUnknownSetting: with several sources and the setting not known, a package whose
// source pipenv's lookup does not reach, which stops the install when the setting is off, has no
// kind, while one it reaches has the kind every source has.
func TestPipenvUnknownSetting(t *testing.T) {
	result := parsePipenv([]byte(`{"_meta": {"hash": {}, "requires": {}, "pipfile-spec": 6, "sources": [` +
		`{"name": "a", "url": "https://a.example/simple"}, {"name": "b", "url": "https://b.example/simple"}]}, ` +
		`"default": {"requests": {"version": "==2.32.3", "index": "missing"}, ` +
		`"six": {"version": "==1.16.0", "index": "b"}}, "develop": {}}`))
	if result.SearchUnknown == nil {
		t.Fatalf("%+v, want a listing for an unknown setting", result)
	}
	unknown := byName(*result.SearchUnknown)
	if unknown["requests@2.32.3"].Kind != "" || unknown["six@1.16.0"].Kind != kindRemote ||
		unknown["six@1.16.0"].Host != "" || result.SearchUnknown.DroppedValues != 2 {
		t.Errorf("%+v, want requests with no kind and six remote, both withheld", *result.SearchUnknown)
	}
	if result.SearchAll == nil {
		t.Fatalf("%+v, want a listing for the setting on", result)
	}
	if byName(*result.SearchAll)["requests@2.32.3"].Kind != kindRemote {
		t.Errorf("%+v, want requests remote with the setting on", *result.SearchAll)
	}
}

// TestUVRegistryVCSOpaque: a `git+https:` or `https:` registry with no `//` is outside the
// allowlist, so no host is reported and the value is counted.
func TestUVRegistryVCSOpaque(t *testing.T) {
	for registry, want := range map[string]string{
		"git+https:example.com/simple":   "",
		"git+https://example.com/simple": "",
		"https:example.com/simple":       "",
	} {
		result := parseUV([]byte(uvLock("[[package]]\nname = \"idna\"\nversion = \"3.10\"\n" +
			"source = { registry = \"" + registry + "\" }\nsdist = { hash = \"" + sdistHash + "\" }\n\n")))
		entry := byName(result)["idna@3.10"]
		if entry.Kind != kindRemote || entry.Host != want || result.DroppedValues+result.Unchecked == 0 {
			t.Errorf("%s: %+v, want remote at %q", registry, result, want)
		}
	}
}

// TestUVRequirementSourceForms: a requirement's url form fails with a `subdirectory` that is not a
// string or a url with no scheme, and the registry form with an `index` that is not a string, so
// the specifier is read in the first cases and the file refused in the last.
func TestUVRequirementSourceForms(t *testing.T) {
	for requirement, wantMalformed := range map[string]bool{
		`{ name = "idna", url = "https://example.com/idna.whl", subdirectory = 123, specifier = "not-valid" }`:   true,
		`{ name = "idna", url = "https://example.com/idna.whl", subdirectory = "sub", specifier = "not-valid" }`: false,
		`{ name = "idna", specifier = ">=1", index = 1 }`:                                                        true,
		`{ name = "idna", specifier = ">=1", index = "https://pypi.org/simple" }`:                                false,
		`{ name = "idna", url = "not a url", specifier = "not-valid" }`:                                          true,
		`{ name = "idna", url = "not a url", specifier = ">=1" }`:                                                false,
		`{ name = "idna", url = "https://example.com/idna.whl", specifier = "not-valid" }`:                       false,
	} {
		result := parseUV([]byte(uvLock("[manifest]\nrequirements = ["+requirement+"]\n\n", uvRegistry("idna", "3.10"))))
		if result.Malformed != wantMalformed || (!wantMalformed && strings.Contains(requirement,
			"not a url") && result.Unchecked != 0) {
			t.Errorf("%s: %+v, want malformed %v", requirement, result, wantMalformed)
		}
	}
}

// TestPipenvPipArgsFromFirstSpelling: `_pip_args_for_dependency` takes a package's `pip_args` from
// the first entry of its category whose name normalizes to its own, so a spelling with no
// `pip_args` after one with them has its index withheld, and one after an entry with none keeps it.
func TestPipenvPipArgsFromFirstSpelling(t *testing.T) {
	two := `{"name": "pypi", "url": "https://pypi.org/simple"}, ` +
		`{"name": "corp", "url": "https://pypi.corp.example.com/simple"}`
	pin := func(version, extra string) string {
		return `{"version": "==` + version + `", "index": "corp"` + extra + `}`
	}
	args, corp := "--index-url https://other.example/simple", "pypi.corp.example.com"
	for name, testCase := range map[string]struct {
		entries, host string
	}{
		"twin with pip_args first": {`"my_pkg": ` + pin("1.0", `, "pip_args": ["`+args+`"]`) +
			`, "my-pkg": ` + pin("2.0", ""), ""},
		"twin with pip_args after": {`"my-pkg": ` + pin("2.0", "") + `, "my.pkg": ` +
			pin("1.0", `, "pip_args": ["`+args+`"]`), corp},
		"twin not an object first": {`"MY_PKG": "1.0", "my-pkg": ` + pin("2.0", ""), corp},
	} {
		result := parsePipenv([]byte(`{"_meta": {"hash": {}, "requires": {}, "pipfile-spec": 6, "sources": [` + two +
			`]}, "default": {` + testCase.entries + `}}`))
		entry, listed := byName(result)["my-pkg@2.0"]
		if !listed || entry.Host != testCase.host {
			t.Errorf("%s: %+v, want my-pkg@2.0 from %q", name, result, testCase.host)
		}
	}
}

// TestPipenvUnreadHashesAreRecorded: pipenv does not read the hashes of a package from a
// repository, file or path, so they never fail the entry, and hashes_recorded still reports them.
func TestPipenvUnreadHashesAreRecorded(t *testing.T) {
	file := `"file": "https://files.example.com/demo-1.0.tar.gz"`
	for name, testCase := range map[string]struct {
		hashes         string
		recorded       bool
		count, dropped int
	}{
		"valid":       {`["` + sdistHash + `"]`, true, 1, 0},
		"empty":       {`[]`, false, 0, 0},
		"null":        {`null`, false, 0, 0},
		"not a list":  {`"` + sdistHash + `"`, true, 0, 1},
		"null inside": {`["` + sdistHash + `", null]`, true, 1, 1},
	} {
		result := parsePipenv([]byte(`{"_meta": {"hash": {}, "requires": {}, "pipfile-spec": 6, "sources": []}, ` +
			`"default": {"demo": {"version": "==1.0", ` + file + `, "hashes": ` +
			testCase.hashes + `}}}`))
		entry, listed := byName(result)["demo@1.0"]
		if !listed || entry.HashesRecorded != testCase.recorded ||
			len(entry.Hashes) != testCase.count || result.DroppedValues != testCase.dropped {
			t.Errorf("%s: %+v, want recorded %v, %d hashes, %d dropped", name, result,
				testCase.recorded, testCase.count, testCase.dropped)
		}
	}
}

// TestUVMarkedRequirementOnOnePackage: a manifest requirement with a marker may be one uv keeps
// out of the resolution, as when the marker and requires-python are disjoint, so even with one
// package of its name its relationship, type and group are withheld and counted.
func TestUVMarkedRequirementOnOnePackage(t *testing.T) {
	marked := `{ name = "demo", specifier = "<2", marker = "python_full_version < '3.12'" }`
	for requirement, want := range map[string][4]string{
		marked:                                 {"", "", "", "1"},
		`{ name = "demo", specifier = ">=2" }`: {relationshipDirectRoot, dependencyTypeDev, "dev", "0"},
	} {
		content := strings.Replace(uvLock("[manifest]\nrequirements = [{ name = \"parent\" }]\n\n"+
			"[manifest.dependency-groups]\ndev = ["+requirement+"]\n\n",
			"[[package]]\nname = \"parent\"\nversion = \"1.0\"\nsource = { registry = "+
				"\"https://pypi.org/simple\" }\ndependencies = [{ name = \"demo\" }]\n\n",
			uvRegistry("demo", "2.0")), "requires-python = \">=3.11\"",
			"requires-python = \">=3.12\"", 1)
		result := parseUV([]byte(content))
		entry, listed := byName(result)["demo@2.0"]
		got := [4]string{entry.Relationship, entry.DependencyType, strings.Join(entry.Groups, ","),
			strconv.Itoa(result.DroppedValues)}
		if result.Malformed || !listed || got != want {
			t.Errorf("%s: %v %+v, want %v", requirement, got, result, want)
		}
	}
}

// TestPipenvPipArgsFromAnEarlierLine: `_pip_args_for_dependency` also takes `pip_args` from an
// earlier entry of the category whose requirement line is the package's, which this table does
// not build, so a package after any entry with `pip_args` pipenv uses has neither kind nor host.
// An index entry's key is not always the name its line starts with, so one such as `foo[extra]`
// or `fo` with a `version` of `o==1.0` may write a later package's line (Sol, Gemini).
func TestPipenvPipArgsFromAnEarlierLine(t *testing.T) {
	args := `"pip_args": ["--index-url", "https://other.example/simple"]`
	foo := `"foo": {"version": "==1.0"}`
	for name, testCase := range map[string]struct {
		entries, host string
		dropped       int
	}{
		"path alias before":  {`"alias": {"path": "foo==1.0", ` + args + `}, ` + foo, "", 1},
		"index entry before": {`"bar": {"version": "==2.0", ` + args + `}, ` + foo, "", 2},
		"extras key before": {`"foo[extra]": {"version": "==1.0", ` + args + `}, "foo": {"version": "==1.0", ` +
			`"extras": ["extra"]}`, "", 1},
		"split version before": {`"fo": {"version": "o==1.0", ` + args + `}, ` + foo, "", 1},
		"repository entry before": {`"bar": {"version": "==2.0", "git": "https://x.example/r", ` + args + `}, ` + foo,
			"", 1},
		"file entry before": {`"alias": {"file": "foo==1.0", ` + args + `}, ` + foo, "", 1},
		"alias after":       {foo + `, "alias": {"path": "foo==1.0", ` + args + `}`, "pypi.org", 0},
		"ignored pip_args": {`"alias": {"path": "foo==1.0", "pip_args": [1]}, ` + foo,
			"pypi.org", 0},
	} {
		result := parsePipenv([]byte(`{"_meta": {"hash": {}, "requires": {}, "pipfile-spec": 6, "sources": [{"name": "pypi", ` +
			`"url": "https://pypi.org/simple"}]}, "default": {` + testCase.entries + `}}`))
		entry, listed := byName(result)["foo@1.0"]
		if !listed || entry.Host != testCase.host || result.DroppedValues != testCase.dropped {
			t.Errorf("%s: %+v, want foo@1.0 from %q with %d dropped", name, result, testCase.host,
				testCase.dropped)
		}
	}
}

// TestPipenvPipArgsTwinPastTheBudget: a first spelling whose later value is past the record
// budget may have any pip_args, so its other spellings have neither kind nor host.
func TestPipenvPipArgsTwinPastTheBudget(t *testing.T) {
	for _, old := range []string{`[]`, `[1]`, `["--pre", null]`} {
		var built strings.Builder
		built.WriteString(`{"_meta": {"hash": {}, "requires": {}, "pipfile-spec": 6, "sources": [{"name": "pypi", "url": ` +
			`"https://pypi.org/simple"}]}, "default": {"a": {"version": "==1.0", "pip_args": ` + old +
			`}, "A": {"version": "==1.0"}`)
		for index := range maxRecordsPerFile {
			built.WriteString(`, "p` + strconv.Itoa(index) + `": {"version": "==1.0"}`)
		}
		built.WriteString(`, "a": {"version": "==1.0", "pip_args": ["--index-url x"]}}}`)
		result := parsePipenv([]byte(built.String()))
		if entry, listed := byName(result)["A@1.0"]; !listed || entry.Host != "" {
			t.Errorf("%s: listed %v %+v, want A@1.0 with no host", old, listed, entry)
		}
	}
}

// TestPipenvPipArgsNamesOutsideASCII: Python lowers U+0130 to two characters, so `İdna` is not a
// spelling of `idna` to pipenv, and idna's own pip_args apply.
func TestPipenvPipArgsNamesOutsideASCII(t *testing.T) {
	result := parsePipenv([]byte(`{"_meta": {"hash": {}, "requires": {}, "pipfile-spec": 6, "sources": [{"name": "pypi", ` +
		`"url": "https://pypi.org/simple"}]}, "default": {"İdna": {"version": "==1.0"}, ` +
		`"idna": {"version": "==1.0", "pip_args": ["--index-url https://other.example/simple"]}}}`))
	if entry, listed := byName(result)["idna@1.0"]; !listed || entry.Host != "" {
		t.Errorf("listed %v %+v, want idna@1.0 with no host", listed, entry)
	}
}

// TestPipenvPinnedNullLocation: pipenv joins a selected `file` or `path` of null into the
// requirement line, and splits a selected repository URL of null as bytes, which both raise, so
// such a pin is dropped. An empty location gives a line, so those pins are listed without one.
func TestPipenvPinnedNullLocation(t *testing.T) {
	for fields, wantDropped := range map[string]bool{
		`"file": null`:                    true,
		`"path": null`:                    true,
		`"file": null, "path": "./local"`: true,
		`"file": ""`:                      false,
		`"path": ""`:                      false,
		`"git": null`:                     true,
		`"svn": null`:                     true,
		`"hg": null`:                      true,
		`"bzr": null`:                     true,
		`"git": ""`:                       false,
	} {
		result := parsePipenv([]byte(pipfileLock(`"pipfile-spec": 6, `,
			`, "default": {"demo": {"version": "==1.0", `+fields+`}}`)))
		_, listed := byName(result)["demo@1.0"]
		if (result.Dropped == 1) != wantDropped || listed == wantDropped {
			t.Errorf("%s: %+v, want dropped %v", fields, result, wantDropped)
		}
	}
}

// TestUVWindowsPathComponents: uv compares path sources by Rust's `Path` components, which split
// on `\` too on Windows, so `vendor\demo` names the package at `vendor/demo` there and not
// elsewhere. A path that may start with a Windows prefix is compared only as written, so a
// spelling that differs is unsure.
func TestUVWindowsPathComponents(t *testing.T) {
	saved := backslashSeparates
	t.Cleanup(func() { backslashSeparates = saved })
	lock := func(dependency, locked string) string {
		return uvLock("[[package]]\nname = \"app\"\nversion = \"0.1.0\"\nsource = { editable = \".\" }\n"+
			"dependencies = [{ name = \"demo\", source = { directory = '"+dependency+"' } }]\n\n",
			"[[package]]\nname = \"demo\"\nversion = \"1.0\"\nsource = { directory = '"+locked+"' }\n\n")
	}
	for _, testCase := range []struct {
		windows            bool
		dependency, locked string
		malformed          bool
		unchecked          int
	}{
		{false, `vendor\demo`, "vendor/demo", true, 0},
		{true, `vendor\demo`, "vendor/demo", false, 0},
		{true, `vendor\\demo\.`, "vendor/demo", false, 0},
		{true, `C:\vendor\demo`, "C:/vendor/demo", false, 1},
		{true, `\\server\share\demo`, "//server/share/demo", false, 1},
		{true, `C:/vendor/demo`, "C:/vendor/demo", false, 1},
	} {
		backslashSeparates = testCase.windows
		result := parseUV([]byte(lock(testCase.dependency, testCase.locked)))
		if result.Malformed != testCase.malformed || (!result.Malformed &&
			result.Unchecked != testCase.unchecked) {
			t.Errorf("%v %s, %s: %+v, want malformed %v and %d unchecked", testCase.windows,
				testCase.dependency, testCase.locked, result, testCase.malformed, testCase.unchecked)
		}
	}
}

// TestUVWindowsPrefixedEdge: on Windows a path edge that may start with a prefix is compared
// only as written, so it may name the packages of its name and source kind, whose relationship
// it would raise is withheld, while an edge uv refuses as it leaves out a version it needs is
// malformed whatever its path.
func TestUVWindowsPrefixedEdge(t *testing.T) {
	saved := backslashSeparates
	t.Cleanup(func() { backslashSeparates = saved })
	backslashSeparates = true
	root := func(source string) string {
		return "[[package]]\nname = \"app\"\nversion = \"0.1.0\"\nsource = { virtual = \".\" }\n" +
			"dependencies = [{ name = \"demo\", source = { " + source + " } }]\n\n"
	}
	pin := func(version, source string) string {
		return "[[package]]\nname = \"demo\"\nversion = \"" + version + "\"\nsource = { " + source +
			" }\n\n"
	}
	for name, lock := range map[string]string{
		"one": uvLock(root(`directory = 'C:\vendor\demo'`), pin("1.0", `directory = "C:/vendor/demo"`)),
		"versionless": uvLock(root(`directory = 'C:\vendor\demo'`),
			pin("1.0", `directory = "C:/vendor/demo"`), pin("2.0", `directory = "C:/other/demo"`)),
	} {
		result := parseUV([]byte(lock))
		for _, entry := range result.Entries {
			if entry.Relationship != "" || entry.DependencyType != "" {
				t.Errorf("%s: %+v, want the relationship withheld", name, result)
			}
		}
		if result.Malformed || len(result.Entries) == 0 || result.DroppedValues == 0 {
			t.Errorf("%s: %+v, want packages listed and values dropped", name, result)
		}
	}
	paths := uvLock(root(`path = 'C:\dist\demo-1.0.tar.gz'`),
		pin("1.0", `path = "C:/dist/demo-1.0.tar.gz"`), pin("2.0", `path = "C:/dist/demo-2.0.tar.gz"`))
	if result := parseUV([]byte(paths)); !result.Malformed {
		t.Errorf("path edge with no version: %+v, want malformed", result)
	}
	for name, lock := range map[string]string{
		"no package":   uvLock(root(`directory = 'C:\foo'`), uvRegistry("idna", "3.10")),
		"plain target": uvLock(root(`directory = 'C:\vendor\demo'`), pin("1.0", `directory = "vendor/demo"`)),
		"other kind":   uvLock(root(`editable = 'C:\vendor\demo'`), pin("1.0", `directory = "C:/vendor/demo"`)),
		"other version": strings.Replace(uvLock(root(`directory = 'C:\vendor\demo'`),
			pin("1.0", `directory = "C:/vendor/demo"`)), `name = "demo", source`, `name = "demo", version = "2.0", source`, 1),
	} {
		if result := parseUV([]byte(lock)); !result.Malformed {
			t.Errorf("%s: %+v, want malformed", name, result)
		}
	}
	versioned := strings.Replace(paths, `name = "demo", source`, `name = "demo", version = "1.0", source`, 1)
	if result := parseUV([]byte(versioned)); result.Malformed || result.Unchecked == 0 {
		t.Errorf("path edge with a version: %+v, want read and unchecked", result)
	}
}

// TestUVWindowsLoosePrefix: on Windows Rust reads a path with two leading separators as no prefix
// when the UNC server or share is empty, so `///vendor/demo` may be `/vendor/demo`, and a `url`
// source's `subdirectory` is a path too. Such paths are unsure, never malformed.
func TestUVWindowsLoosePrefix(t *testing.T) {
	saved := backslashSeparates
	t.Cleanup(func() { backslashSeparates = saved })
	backslashSeparates = true
	root := func(source string) string {
		return "[[package]]\nname = \"app\"\nversion = \"0.1.0\"\nsource = { virtual = \".\" }\n" +
			"dependencies = [{ name = \"demo\", source = { " + source + " } }]\n\n"
	}
	pin := func(source, extra string) string {
		return "[[package]]\nname = \"demo\"\nversion = \"1.0\"\nsource = { " + source + " }\n" +
			extra + "\n"
	}
	archive := `url = "https://example.com/demo-1.0.tar.gz"`
	sdist := "sdist = { hash = \"" + sdistHash + "\" }\n"
	for name, testCase := range map[string]struct {
		lock      string
		malformed bool
	}{
		"loose edge":       {uvLock(root(`directory = "///vendor/demo"`), pin(`directory = "/vendor/demo"`, "")), false},
		"loose target":     {uvLock(root(`directory = "/vendor/demo"`), pin(`directory = "///vendor/demo"`, "")), false},
		"loose other kind": {uvLock(root(`directory = "///vendor/demo"`), pin(`editable = "/vendor/demo"`, "")), true},
		"plain other path": {uvLock(root(`directory = "/vendor/demo"`), pin(`directory = "/other/demo"`, "")), true},
		"url subdirectory": {uvLock(root(archive+`, subdirectory = 'C:\sub'`), pin(archive+`, subdirectory = "C:/sub"`, sdist)), false},
		"url duplicate": {uvLock(pin(archive+`, subdirectory = "C:/sub"`, sdist),
			pin(archive+`, subdirectory = 'C:\sub'`, sdist)), false},
		"UNC wheel": {uvLock(pin(`path = "dist/demo-1.0-py3-none-any.whl"`,
			"wheels = [{ path = \"//server/demo-1.0-py3-none-any.whl\", hash = \""+wheelHash+"\" }]")), false},
		"shareless wheel": {uvLock(pin(`path = "dist/demo-1.0-py3-none-any.whl"`,
			"wheels = [{ path = '\\\\demo-1.0-py3-none-any.whl', hash = \""+wheelHash+"\" }]")), false},
	} {
		result := parseUV([]byte(testCase.lock))
		if result.Malformed != testCase.malformed || (!result.Malformed &&
			(result.Unchecked == 0 || len(result.Entries) == 0)) {
			t.Errorf("%s: %+v, want malformed %v, or packages listed and unchecked", name, result,
				testCase.malformed)
		}
	}
}

// TestUVUnresolvedEdgeKeepsItsVersion: a root edge that names no package only as a git URL may be
// another spelling names a git package of its name and version, so a registry package of that
// name at another version keeps its indirect relationship.
func TestUVUnresolvedEdgeKeepsItsVersion(t *testing.T) {
	root := "[[package]]\nname = \"app\"\nversion = \"0.1.0\"\nsource = { editable = \".\" }\n" +
		"dependencies = [{ name = \"demo\", version = \"1.0\", source = { git = " +
		"\"https://exämple.com/repo#" + uvCommit40 + "\" } }]\n\n"
	result := parseUV([]byte(uvLock(root, uvGitPackage("demo", "https://xn--exmple-cua.com/repo"),
		uvRegistry("demo", "2.0"))))
	entries := byName(result)
	if entry, listed := entries["demo@1.0"]; result.Malformed || !listed || entry.Relationship != "" {
		t.Errorf("demo@1.0: %+v, want it listed with no relationship", result)
	}
	if entry, listed := entries["demo@2.0"]; !listed || entry.Relationship != relationshipIndirect {
		t.Errorf("demo@2.0: %+v, want indirect", result)
	}
}

// TestPipenvLineRenamed: pipenv reads a package's name from its requirement line, which it cuts at
// `--index` and reads as a file when it ends in an archive extension, so such a package may take
// another entry's index or `pip_args`, or none, and its location is withheld.
func TestPipenvLineRenamed(t *testing.T) {
	two := `{"name": "pypi", "url": "https://pypi.org/simple"}, ` +
		`{"name": "corp", "url": "https://pypi.corp.example.com/simple"}`
	for entry, want := range map[string]string{
		`"foo--index-bar": {"version": "==1.0", "index": "corp"}`:                                              "",
		`"foo-bar": {"version": "==1.0+a.zip", "index": "corp"}`:                                               "",
		`"foo-bar": {"version": "==1.0", "index": "corp", "markers": "os_name == ' -i x'"}`:                    "",
		`"foo-bar": {"version": "==1.0+cpu", "index": "corp"}`:                                                 "pypi.corp.example.com",
		`"foo": {"version": "==1.0", "index": "corp", "extras": ["a]@file:///tmp/foo-1.0-py3-none-any.whl#"]}`: "",
		`"foo": {"version": "==1.0", "index": "corp", "extras": ["@ bar+"]}`:                                   "",
		`"foo": {"version": "==1.0", "index": "corp", "extras": ["a b"]}`:                                      "",
		`"foo": {"version": "==1.0", "index": "corp", "markers": "os_name == '${X}'"}`:                         "",
		`"foo": {"version": "==1.0", "index": "corp", "extras": ["socks", "Sock_s.2"]}`:                        "pypi.corp.example.com",
		`"foo": {"version": "==1.0", "index": "corp", "extras": []}`:                                           "pypi.corp.example.com",
		// pip's requirement parser refuses an extra that is not a PEP 508 name (CodeRabbit).
		`"foo": {"version": "==1.0", "index": "corp", "extras": [".ssl"]}`: "",
		`"foo": {"version": "==1.0", "index": "corp", "extras": ["ssl-"]}`: "",
	} {
		result := parsePipenv([]byte(`{"_meta": {"hash": {}, "requires": {}, "pipfile-spec": 6, "sources": [` + two +
			`]}, "default": {` + entry + `}}`))
		wantDropped := 0
		if want == "" {
			wantDropped = 1
		}
		if len(result.Entries) != 1 || result.Entries[0].Host != want ||
			result.DroppedValues != wantDropped {
			t.Errorf("%s: %+v, want host %q and %d dropped values", entry, result, want, wantDropped)
		}
	}
}

// TestPipenvOrdinaryMarker: pipenv joins a `markers` without "dependency_groups", and any
// `os_markers`, into the requirement line as written, and pip refuses the line when packaging does
// not parse the marker, unless it leaves the marker out or does not parse it, as for an editable
// repository, a marker starting with `-` or one of only white space, so a marker this table does
// not parse is listed and counted as unchecked, never dropped (Gemini). So are two true parts of
// which one is not a string, which pipenv joins as `(True) and (...)`, which pip refuses.
func TestPipenvOrdinaryMarker(t *testing.T) {
	for fields, want := range map[string]struct{ listed, unchecked bool }{
		`"markers": "python_version >= '3.8'"`:                                                  {true, false},
		`"markers": "python_version >="`:                                                        {true, true},
		`"os_markers": "python_version >="`:                                                     {true, true},
		`"markers": "os_name == 'a.whl"`:                                                        {true, true},
		`"markers": "(os_name == 'a'", "os_markers": "os_name == 'b')"`:                         {true, true},
		`"markers": "os_name == 'a'", "os_markers": "sys_platform == 'x'"`:                      {true, false},
		`"markers": "python_version >= #"`:                                                      {true, true},
		`"markers": "os_name == 'a' --hash=sha256:00"`:                                          {true, true},
		`"markers": "--hash=sha256:00"`:                                                         {true, true},
		`"markers": "   "`:                                                                      {true, true},
		`"markers": "not a valid marker", "git": "https://example.com/r.git", "editable": true`: {true, true},
		`"markers": "os_name == 'posix'", "os_markers": true`:                                   {true, true},
		`"markers": [1], "os_markers": "os_name == 'posix'"`:                                    {true, true},
		`"markers": ""`: {true, false},
		// pip evaluates a kept marker in packaging's "metadata" context, which raises for `extras`,
		// `dependency_groups`, a second quoted string and `~=` or `===` outside a version (Gemini).
		`"markers": "'dev' in extras"`:               {true, true},
		`"os_markers": "'dev' in dependency_groups"`: {true, true},
		`"markers": "'a' == 'b'"`:                    {true, true},
		`"markers": "os_name ~= 'posix'"`:            {true, true},
		`"markers": "python_version === '3.8'"`:      {true, true},
		// `Specifier` reads `~=` before a release of two or more numbers, and `_eval_op` raises for
		// what it does not read.
		`"markers": "python_version ~= '3.7'"`:                                  {true, false},
		`"os_markers": "python_full_version ~= '3.7.1' and os_name == 'posix'"`: {true, false},
		`"markers": "'dev' in dependency_groups and python_version ~= '3.7'"`:   {true, false},
		`"markers": "python_version ~= '3'"`:                                    {true, true},
		`"markers": "python_version ~= '3.*'"`:                                  {true, true},
		`"markers": "python_version ~= '3.7.*'"`:                                {true, true},
		`"markers": "python_version ~= '3.7+local'"`:                            {true, true},
		`"markers": "python_version ~= ''"`:                                     {true, true},
		`"markers": "python_version ~= os_name"`:                                {true, true},
		`"markers": "'3.7' ~= python_version"`:                                  {true, true},
		`"markers": "platform_release ~= '3.7'"`:                                {true, true},
		`"markers": "sys_platform ~= '3.7'"`:                                    {true, true},
		`"markers": "python_version ~= '3.` + strings.Repeat("7", 641) + `'"`:   {true, true},
		`"markers": "extra == 'dev'"`:                                           {true, false},
		`"markers": "'linux' in sys_platform"`:                                  {true, false},
		// packaging's `Version` converts each number with `int`, which refuses more digits than
		// Python's limit from 3.11 on, 4,300 by default and as low as 640, so a quoted string with
		// a run of more than 640 digits is unchecked (Gemini, Sol, CodeRabbit).
		`"markers": "python_version == '` + strings.Repeat("9", 641) + `'"`:                                 {true, true},
		`"markers": "python_version == '` + strings.Repeat("9", 640) + `'"`:                                 {true, false},
		`"os_markers": "'3.` + strings.Repeat("0", 4301) + `' < python_full_version"`:                       {true, true},
		`"markers": "python_version == '3.10+` + strings.Repeat("1", 4301) + `'"`:                           {true, true},
		`"markers": "'dev' in dependency_groups and python_version == '` + strings.Repeat("9", 4301) + `'"`: {true, true},
	} {
		result := parsePipenv([]byte(`{"_meta": {"hash": {}, "requires": {}, "pipfile-spec": 6, "sources": [` +
			`{"name": "pypi", "url": "https://pypi.org/simple"}]}, "default": {"foo": {"version": "==1.0", ` +
			fields + `}}}`))
		listed := len(result.Entries) == 1
		wantDropped := 1
		if want.listed {
			wantDropped = 0
		}
		if result.Malformed || listed != want.listed || result.Dropped != wantDropped ||
			(result.Unchecked > 0) != want.unchecked {
			t.Errorf("%s: %+v, want listed %v and unchecked %v", fields, result, want.listed, want.unchecked)
		}
	}
}

// TestPipenvMarkerOnDroppedEntry: an entry dropped for another field is counted in
// entries_dropped only, not also for its marker in values_unchecked, while an unversioned file
// entry pipenv writes, which is not listed, still has its marker counted (Gemini).
func TestPipenvMarkerOnDroppedEntry(t *testing.T) {
	for fields, want := range map[string]struct{ dropped, unchecked int }{
		`"file": null, "version": "==1.0", "markers": "not a marker"`:    {1, 0},
		`"version": ">=1.0", "markers": "not a marker"`:                  {1, 0},
		`"markers": "not a marker"`:                                      {1, 0},
		`"version": "==1.0", "markers": "bad \ud800"`:                    {1, 0},
		`"file": "https://example.com/x.whl", "markers": "not a marker"`: {0, 1},
		// A name or version that fails its check drops the entry too (Gemini).
		`"version": "==bad version", "markers": "not a marker"`:              {1, 0},
		`"name": "bad name!", "version": "==1.0", "markers": "not a marker"`: {1, 0},
	} {
		name := "foo"
		if strings.HasPrefix(fields, `"name": "bad name!", `) {
			name, fields = "bad name!", strings.TrimPrefix(fields, `"name": "bad name!", `)
		}
		result := parsePipenv([]byte(`{"_meta": {"hash": {}, "requires": {}, "pipfile-spec": 6, "sources": [` +
			`{"name": "pypi", "url": "https://pypi.org/simple"}]}, "default": {"` + name + `": {` + fields + `}}}`))
		if result.Malformed || len(result.Entries) != 0 || result.Dropped != want.dropped ||
			result.Unchecked != want.unchecked {
			t.Errorf("%s: %+v, want %d dropped and %d unchecked", fields, result, want.dropped, want.unchecked)
		}
	}
}

// TestPipenvLineSplits: pipenv writes a category's requirement lines to one requirements file,
// so a line that may add an option line, such as `-i`, withholds the index of every package of
// the category, and a single source is no exception.
func TestPipenvLineSplits(t *testing.T) {
	two := `{"name": "pypi", "url": "https://pypi.org/simple"}, ` +
		`{"name": "corp", "url": "https://pypi.corp.example.com/simple"}`
	taker := `"bar": {"version": "==2.0", "index": "corp"}`
	for other, want := range map[string]string{
		`"foo": {"version": "==1.0", "hashes": ["` + sdistHash + `\n-i https://evil.example.com/simple"]}`: "",
		`"foo": {"version": "==1.0", "markers": "os_name == 'a'\r-f /tmp/evil"}`:                           "",
		`"foo": {"version": "==1.0", "markers": "os_name == 'a'\u2028-f /tmp/evil"}`:                       "",
		`"foo": {"version": "==1.0", "markers": "os_name == '\u00c5'"}`:                                    "",
		`"foo": {"version": "==1.0\\"}`:                                                                    "",
		`"-i https://evil.example.com/simple": {"version": "==1.0"}`:                                       "",
		`"foo": {"git": "https://github.com/o/r", "ref": "main\n-i https://evil.example.com/simple"}`:      "",
		`"foo": {"path": "-i https://evil.example.com/simple #.zip"}`:                                      "",
		`"": {"version": "-i https://evil.example.com/simple #.zip"}`:                                      "",
		`"foo": "1.0 --index-url https://evil.example.com/simple"`:                                         "pypi.corp.example.com",
		`"foo": {"version": "==1.0", "markers": "os_name == 'a'"}`:                                         "pypi.corp.example.com",
	} {
		for _, category := range []string{`"default": {` + other + `, ` + taker + `}`,
			`"default": {` + taker + `}, "develop": {` + other + `}`} {
			result := parsePipenv([]byte(`{"_meta": {"hash": {}, "requires": {}, "pipfile-spec": 6, "sources": [` + two + `]}, ` +
				category + `}`))
			wantHere := want
			if strings.Contains(category, "develop") {
				wantHere = "pypi.corp.example.com"
			}
			if entry, listed := byName(result)["bar@2.0"]; !listed || entry.Host != wantHere {
				t.Errorf("%s: %+v, want bar@2.0 with host %q", category, result, wantHere)
			}
		}
	}
	path := parsePipenv([]byte(`{"_meta": {"hash": {}, "requires": {}, "pipfile-spec": 6, "sources": [{"name": "pypi", ` +
		`"url": "https://pypi.org/simple"}]}, "default": {"foo": {"path": ` +
		`"-i https://evil.example.com/simple #.zip"}, "bar": {"version": "==2.0"}}}`))
	if entry, listed := byName(path)["bar@2.0"]; !listed || entry.Host != "" {
		t.Errorf("single source, path option line: %+v, want bar@2.0 with no host", path)
	}
	text := parsePipenv([]byte(`{"_meta": {"hash": {}, "requires": {}, "pipfile-spec": 6, "sources": [{"name": "pypi", ` +
		`"url": "https://pypi.org/simple"}]}, "default": {"foo": "1.0\n-i https://evil.example.com", ` +
		`"bar": {"version": "==2.0"}}}`))
	if entry, listed := byName(text)["bar@2.0"]; !listed || entry.Host != "" || text.Dropped != 1 {
		t.Errorf("string entry: %+v, want bar@2.0 with no host and foo dropped", text)
	}
	single := parsePipenv([]byte(`{"_meta": {"hash": {}, "requires": {}, "pipfile-spec": 6, "sources": [{"name": "pypi", ` +
		`"url": "https://pypi.org/simple"}]}, "default": {"foo": {"version": "==1.0", ` +
		`"extras": ["a]@file:///tmp/foo-1.0-py3-none-any.whl#"]}}}`))
	if entry, listed := byName(single)["foo@1.0"]; !listed || entry.Host != "" {
		t.Errorf("single source: %+v, want foo@1.0 with no host", single)
	}
}

// TestPipenvLossyDecode: Go reads an unpaired surrogate escape as U+FFFD, which Python keeps, so
// an index with U+FFFD is not matched to a source, and an entry with U+FFFD in its category or
// requirement line, which pipenv fails to write, is dropped.
func TestPipenvLossyDecode(t *testing.T) {
	sources := `{"name": "\ud800", "url": "https://first.example.com/simple"}, ` +
		`{"name": "\ufffd", "url": "https://second.example.com/simple"}`
	for _, index := range []string{`\ufffd`, `\ud800`} {
		result := parsePipenv([]byte(`{"_meta": {"hash": {}, "requires": {}, "pipfile-spec": 6, "sources": [` + sources +
			`]}, "default": {"foo": {"version": "==1.0", "index": "` + index + `"}}}`))
		if entry, listed := byName(result)["foo@1.0"]; !listed || entry.Host != "" ||
			result.DroppedValues == 0 {
			t.Errorf("index %s: %+v, want foo@1.0 with no host and values dropped", index, result)
		}
	}
	one := `{"name": "pypi", "url": "https://pypi.org/simple"}`
	for name, categories := range map[string]string{
		"name":     `"default": {"f\ud800oo": {"version": "==1.0"}}`,
		"markers":  `"default": {"foo": {"version": "==1.0", "markers": "os_name == '\udc00'"}}`,
		"category": `"default": {}, "\ud800": {"foo": {"version": "==1.0"}}`,
		// pipenv writes the line of a path package with no version too.
		"pinless path": `"default": {"foo": {"path": "./f\ud800oo"}}`,
	} {
		result := parsePipenv([]byte(`{"_meta": {"hash": {}, "requires": {}, "pipfile-spec": 6, "sources": [` + one + `]}, ` +
			categories + `}`))
		if result.Malformed || len(result.Entries) != 0 || result.Dropped != 1 {
			t.Errorf("%s: %+v, want the entry dropped", name, result)
		}
	}
}

// TestPipenvLossyKeys: Python keeps each unpaired surrogate escape and U+FFFD apart in a key, so
// categories and packages whose keys Go decodes alike stay apart, and none replaces another.
func TestPipenvLossyKeys(t *testing.T) {
	meta := `{"_meta": {"hash": {}, "requires": {}, "pipfile-spec": 6, "sources": [{"name": "pypi", "url": "https://pypi.org/simple"}]}, `
	for name, testCase := range map[string]struct {
		categories string
		dropped    int
	}{
		"U+FFFD category": {`"default": {"ok": {"version": "==1.0"}}, "\ufffd": {"bar": {"version": "==2.0"}}, "\ud800": {}`, 1},
		"package names":   {`"default": {"ok": {"version": "==1.0"}, "\ud800": {"version": "==1.0"}, "\ud801": {"version": "==1.0"}}`, 2},
	} {
		result := parsePipenv([]byte(meta + testCase.categories + `}`))
		if _, listed := byName(result)["ok@1.0"]; !listed || result.Dropped != testCase.dropped {
			t.Errorf("%s: %+v, want ok@1.0 and %d dropped", name, result, testCase.dropped)
		}
	}
	// A later key Go decodes alike does not replace a category plette refuses.
	if result := parsePipenv([]byte(meta + `"default": {}, "\ud800": "not-an-object", "\ud801": {}}`)); !result.Malformed {
		t.Errorf("%+v, want malformed", result)
	}
	for raw, want := range map[string]string{
		`\ud800`: "\xed\xa0\x80", `\udc00x`: "\xed\xb0\x80x", `\ud83d\ude00`: "\U0001f600",
		`\ufffd`: "\ufffd", `a\"\\\/\n`: "a\"\\/\n", `\ud800\u0041`: "\xed\xa0\x80A",
	} {
		if got := pipenvWTF8([]byte(raw)); got != want {
			t.Errorf("pipenvWTF8(%s) = %q, want %q", raw, got, want)
		}
	}
}

// TestPipenvSurrogateOutsideLine: only the fields a package's requirement line joins for its
// source are checked for U+FFFD, so a surrogate in a field the line leaves out drops nothing.
func TestPipenvSurrogateOutsideLine(t *testing.T) {
	for _, entry := range []string{
		`{"git": "https://github.com/o/r", "version": "==1.0", "hashes": ["\ud800"]}`,
		`{"version": "==1.0", "ref": "\ud800"}`,
		`{"file": "https://example.com/demo-1.0.tar.gz", "path": "\ud800", "version": "==1.0"}`,
	} {
		result := parsePipenv([]byte(`{"_meta": {"hash": {}, "requires": {}, "pipfile-spec": 6, "sources": [{"name": "pypi", ` +
			`"url": "https://pypi.org/simple"}]}, "default": {"demo": ` + entry + `}}`))
		if _, listed := byName(result)["demo@1.0"]; !listed || result.Dropped != 0 {
			t.Errorf("%s: %+v, want demo@1.0 listed", entry, result)
		}
	}
}

// TestPipenvNumberOverflow: Python reads a JSON number past float64's range as infinite, so such
// a number beside a string pipenv joins into a line or prefetches with does not hide the string.
func TestPipenvNumberOverflow(t *testing.T) {
	two := `{"name": "pypi", "url": "https://pypi.org/simple"}, ` +
		`{"name": "corp", "url": "https://pypi.corp.example.com/simple"}`
	for name, category := range map[string]string{
		"extras item": `"foo": {"version": "==1.0", "index": "corp", "skip_resolver": [1e999], ` +
			`"extras": ["a] @ https://files.example/foo-1.0-py3-none-any.whl#"]}`,
		"prefetch key": `"foo": {"file": "https://example.com/foo-1.0.tar.gz", "version": "==1.0", ` +
			`"hashes": {"` + sdistHash + `": 1e999}}, "FOO": {"version": "==1.0", "index": "corp"}`,
		"prefetch item": `"foo": {"file": "https://example.com/foo-1.0.tar.gz", "version": "==1.0", ` +
			`"hashes": [1e999, "` + sdistHash + `"]}, "FOO": {"version": "==1.0", "index": "corp"}`,
	} {
		result := parsePipenv([]byte(`{"_meta": {"hash": {}, "requires": {}, "pipfile-spec": 6, "sources": [` + two + `]}, ` +
			`"default": {` + category + `}}`))
		for _, entry := range result.Entries {
			if entry.Host == "pypi.corp.example.com" {
				t.Errorf("%s: %+v, want the corp host withheld", name, result)
			}
		}
		if len(result.Entries) == 0 {
			t.Errorf("%s: %+v, want packages listed", name, result)
		}
		// The prefetched wheel may be the one FOO installs, so FOO is listed with no host.
		if strings.HasPrefix(name, "prefetch") {
			if entry, listed := byName(result)["FOO@1.0"]; !listed || entry.Host != "" {
				t.Errorf("%s: FOO %+v (listed %v), want listed with no host", name, entry, listed)
			}
		}
	}
}

// TestPipenvPrefetchSharedByName: pipenv passes one category's prefetched wheels to every pip
// install of that category with `--find-links`, so a package with no hash whose name a hashed
// package of the category has may install the prefetched wheel, and its host is withheld.
func TestPipenvPrefetchSharedByName(t *testing.T) {
	two := `{"name": "pypi", "url": "https://pypi.org/simple"}, ` +
		`{"name": "corp", "url": "https://pypi.corp.example.com/simple"}`
	hashed := `"foo": {"version": "==1.0", "index": "pypi", "hashes": ["` + sdistHash + `"]}`
	for name, testCase := range map[string]struct {
		categories, host string
	}{
		"same category":    {`"default": {` + hashed + `, "FOO": {"version": "==2.0", "index": "corp"}}`, ""},
		"other category":   {`"default": {` + hashed + `}, "develop": {"FOO": {"version": "==2.0", "index": "corp"}}`, "pypi.corp.example.com"},
		"other name":       {`"default": {` + hashed + `, "bar": {"version": "==2.0", "index": "corp"}}`, "pypi.corp.example.com"},
		"no_binary taker":  {`"default": {` + hashed + `, "FOO": {"version": "==2.0", "index": "corp", "no_binary": true}}`, "pypi.corp.example.com"},
		"file, mixed list": {`"default": {"foo": {"file": "https://example.com/foo-1.0.tar.gz", "version": "==1.0", "hashes": [123, "` + sdistHash + `"]}, "FOO": {"version": "==2.0", "index": "corp"}}`, ""},
		"file, object":     {`"default": {"foo": {"file": "https://example.com/foo-1.0.tar.gz", "version": "==1.0", "hashes": {"` + sdistHash + `": 1}}, "FOO": {"version": "==2.0", "index": "corp"}}`, ""},
		"file, numbers":    {`"default": {"foo": {"file": "https://example.com/foo-1.0.tar.gz", "version": "==1.0", "hashes": [123]}, "FOO": {"version": "==2.0", "index": "corp"}}`, "pypi.corp.example.com"},
	} {
		result := parsePipenv([]byte(`{"_meta": {"hash": {}, "requires": {}, "pipfile-spec": 6, "sources": [` + two + `]}, ` +
			testCase.categories + `}`))
		entry, listed := byName(result)["FOO@2.0"]
		if !listed {
			entry, listed = byName(result)["bar@2.0"]
		}
		if !listed || entry.Host != testCase.host {
			t.Errorf("%s: %+v, want host %q", name, result, testCase.host)
		}
	}
}

// TestUVWheelVariantPreview: `Lock::new` adds the wheel-variants preview for a wheel whose file
// name has a variant label, and uv refuses such a file unless its settings enable the preview, so
// the file is unchecked.
func TestUVWheelVariantPreview(t *testing.T) {
	for filename, want := range map[string]string{
		"idna-3.10-py3-none-any-x86_64_v3.whl":   "unchecked",
		"idna-3.10-1-py3-none-any-x86_64_v3.whl": "unchecked",
		"idna-3.10-1-py3-none-any.whl":           "read",
	} {
		result := parseUV([]byte(uvLock("[[package]]\nname = \"idna\"\nversion = \"3.10\"\n" +
			"source = { registry = \"https://pypi.org/simple\" }\nwheels = [{ filename = \"" +
			filename + "\" }]\n\n")))
		if got := uvVerdict(result); got != want {
			t.Errorf("%s: %s, want %s", filename, got, want)
		}
	}
}

// TestPipfilePastALimitIsNotUnusable: a Pipfile refused only because it is past a scan limit, has
// a number this scan's decoder refuses, defines a key or table twice in an order pipenv's
// tomlkit 0.15.0 may read, such as `a.b = 1`, `[a.c]` and then `[a]`, or has TOML this scan's
// decoder reads differently from pipenv, may be one pipenv reads, so when the setting it would
// give changes a package's kind or host, its row names that reason with its limit or line, not
// source_unusable, and the listing is the one for an unknown setting.
func TestPipfilePastALimitIsNotUnusable(t *testing.T) {
	lock := parsePipenv([]byte(`{"_meta": {"hash": {}, "requires": {}, "pipfile-spec": 6, "sources": [` +
		`{"name": "first", "url": "https://a.example/simple"}, {"name": "second", "url": "https://b.example/simple"}]}, ` +
		`"default": {"demo": {"version": "==1.0.0", "index": "second"}}}`))
	for content, want := range map[string]projectscan.Warning{
		"a = [" + strings.Repeat("1,", tomlscan.MaxValues) + "1]\n": {Code: warnPipfileTooManyValues,
			Limit: tomlscan.MaxValues},
		"[pipenv]\ninstall_search_all_sources = false\nx = 99999999999999999999\n": {
			Code: warnPipfileNumberUnreadable, Line: 3},
		"[pipenv\n": {Code: projectscan.WarnSourceUnusable},
		"pipenv.install_search_all_sources = false\n[pipenv.note]\n[pipenv]\n": {
			Code: warnPipfileRedefinition, Line: 3},
		"[pipenv]\ninstall_search_all_sources = false\nnote.a = 1\nnote.\"\" = []\n": {Code: warnPipfileMisread},
		"[pipenv]\ninstall_search_all_sources = false\n":                             {},
	} {
		files := make([]projectFile, len(projectFiles))
		files[slices.Index(projectFiles, pipenvLockFile)] = projectFile{parseResult: lock}
		files[slices.Index(projectFiles, pipfileFile)] = parseFile(pipfileFile, []byte(content)).Value
		var got []projectscan.Warning
		hosts := []string{}
		for _, built := range buildRows(devclients.Project{}, files) {
			if built.Warning.Code != "" && built.SourceFile == pipfileFile {
				got = append(got, built.Warning)
			}
			if built.Warning.Code == "" && built.Entry.Name == "demo" {
				hosts = append(hosts, built.Entry.Host)
			}
		}
		// A refused Pipfile leaves the setting unknown, so the host is withheld. A Pipfile with
		// the setting off gives the host of the source the package names.
		wantHost := ""
		if want.Code == "" {
			wantHost = "b.example"
		}
		if (want.Code == "" && len(got) != 0) || (want.Code != "" && (len(got) != 1 || got[0] != want)) ||
			!slices.Equal(hosts, []string{wantHost}) {
			t.Errorf("%.40q: warnings %+v, demo hosts %q, want %+v and host %q", content, got, hosts,
				want, wantHost)
		}
	}
}

// TestPipfileByteOrderMarks: pipenv decodes a Pipfile as `utf-8-sig`, which removes one leading
// byte order mark, and tomllib refuses a second one, so only a file with one mark is read.
func TestPipfileByteOrderMarks(t *testing.T) {
	body := "[pipenv]\ninstall_search_all_sources = true\n"
	for content, want := range map[string]pipfileSetting{
		body:                                pipfileOn,
		"\xef\xbb\xbf" + body:               pipfileOn,
		"\xef\xbb\xbf\xef\xbb\xbf" + body:   pipfileUnusable,
		"\xef\xbb\xbf\n\xef\xbb\xbf" + body: pipfileUnusable,
	} {
		if got := parsePipfile([]byte(content)); got != want {
			t.Errorf("%q: setting %d, want %d", content, got, want)
		}
	}
}

// TestLongFileLocationKind: a `file:` location longer than this table reads is still local, in a
// uv registry and a Pipfile.lock index, and a Pipfile.lock repository at a long `file:` location,
// with no scheme, or at `svn://` is outside the version control allowlist and has no kind.
func TestLongFileLocationKind(t *testing.T) {
	long := "file:///" + strings.Repeat("a", maxLocationLen)
	uv := parseUV([]byte(uvLock("[[package]]\nname = \"demo\"\nversion = \"1.0\"\n" +
		"source = { registry = \"" + long + "\" }\n\n")))
	if entry := byName(uv)["demo@1.0"]; entry.Kind != kindLocal || entry.Host != "" {
		t.Errorf("uv: %+v, want demo local", uv)
	}
	pipenv := func(sources, entry string) parseResult {
		return parsePipenv([]byte(`{"_meta": {"hash": {}, "requires": {}, "pipfile-spec": 6, "sources": [` + sources +
			`]}, "default": {"demo": ` + entry + `}}`))
	}
	index := pipenv(`{"name": "a", "url": "`+long+`"}`, `{"version": "==1.0", "index": "a"}`)
	if entry := byName(index)["demo@1.0"]; entry.Kind != kindLocal || index.DroppedValues != 1 {
		t.Errorf("pipenv index: %+v, want demo local with the location counted", index)
	}
	listed := pipenv(`{"name": "a", "url": "`+long+`"}, {"name": "b", "url": "file:///srv/simple"}`,
		`{"version": "==1.0", "index": "b"}`)
	if listed.SearchAll == nil {
		t.Errorf("pipenv search-all: %+v, want a listing for the setting on", listed)
	} else if entry := byName(*listed.SearchAll)["demo@1.0"]; entry.Kind != kindLocal {
		t.Errorf("pipenv search-all: %+v, want demo local", *listed.SearchAll)
	}
	for _, repository := range []string{"hg:" + long, "hg:/srv/repo", "svn:svn://svn.example.com/repo"} {
		vcs, url, _ := strings.Cut(repository, ":")
		result := pipenv("", `{"`+vcs+`": "`+url+`", "version": "==1.0"}`)
		if entry, listed := byName(result)["demo@1.0"]; !listed || entry.Kind != "" || entry.Host != "" ||
			result.DroppedValues != 1 {
			t.Errorf("pipenv %.20s: listed %v %+v, want no kind and a dropped value", repository,
				listed, entry)
		}
	}
}

// TestPipenvVersionControlAllowlist: a Pipfile.lock repository entry, or a `file` or `path` with a
// `{vcs}+` prefix, reports its kind and host only for `{vcs}+http://`, `https://` or `ssh://`, with
// the prefix that matches the key or, for a key, none, a host and path of printable ASCII,
// user information only for `ssh`, a `ref` and `subdirectory` of plain characters, extras that are
// PEP 508 names and markers pip's requirements file reading keeps. Anything else is withheld and
// counted, and a `file` or `path` without the prefix keeps its own reading.
func TestPipenvVersionControlAllowlist(t *testing.T) {
	type want struct {
		kind, host string
		dropped    int
	}
	withheld := want{"", "", 1}
	for entry, expected := range map[string]want{
		// The allowlisted forms.
		`"git": "https://evil.example/org/repo.git"`:                        {kindGit, "evil.example", 0},
		`"git": "git+https://evil.example/repo"`:                            {kindGit, "evil.example", 0},
		`"git": "ssh://git@evil.example/org/repo.git", "ref": "v1.0/x_y-z"`: {kindGit, "evil.example", 0},
		`"git": "git+ssh://alice@evil.example/repo"`:                        {kindGit, "evil.example", 1},
		`"git": "http://evil.example:8080/repo", "subdirectory": "src/pkg"`: {kindGit, "evil.example:8080", 0},
		`"hg": "hg+https://evil.example/repo"`:                              {kindRemote, "evil.example", 0},
		`"svn": "svn+ssh://evil.example/repo"`:                              {kindRemote, "evil.example", 0},
		`"svn": "https://evil.example/repo"`:                                {kindRemote, "evil.example", 0},
		`"bzr": "bzr+https://evil.example/repo"`:                            {kindRemote, "evil.example", 0},
		`"path": "hg+https://evil.example/repo"`:                            {kindRemote, "evil.example", 0},
		`"file": "bzr+ssh://evil.example/repo"`:                             {kindRemote, "evil.example", 0},
		`"file": "git+https://evil.example/repo"`:                           {kindGit, "evil.example", 0},
		`"git": "https://evil.example/repo", "extras": ["socks", "a.b-c"]`:  {kindGit, "evil.example", 0},
		`"git": "https://evil.example/repo", "markers": "os_name == 'nt'"`:  {kindGit, "evil.example", 0},
		`"git": "https://evil.example/repo", "ref": false`:                  {kindGit, "evil.example", 0},
		// Git's scp shorthand, in any backend, with or without a ref (Sol 1, Grok).
		`"hg": "git@repo.example:org/demo"`:                   withheld,
		`"svn": "git@repo.example:org/demo"`:                  withheld,
		`"git": "git@github.com:org/repo.git"`:                withheld,
		`"git": "git@github.com:org/repo.git", "ref": "main"`: withheld,
		`"git": "git+git@github.com:org/repo.git"`:            withheld,
		`"file": "git+git@github.com:org/repo.git"`:           withheld,
		// `file:` repositories, which pipenv rewrites (Grok), and schemeless values.
		`"git": "git+file:///tmp/repo"`:  withheld,
		`"file": "git+file:/tmp/repo"`:   withheld,
		`"path": "hg+file:///tmp/repo"`:  withheld,
		`"hg": "hg+file:///tmp/repo"`:    withheld,
		`"hg": "/srv/repo"`:              withheld,
		`"git": "evil.example/repo.git"`: withheld,
		// White space and control bytes that urlparse strips (Gemini 1).
		`"git": " https://evil.example/repo"`:      withheld,
		`"hg": "ht\ttps://evil.example/repo"`:      withheld,
		`"hg": " file:///tmp/repo"`:                withheld,
		`"git": "https://evil.example/re\npo"`:     withheld,
		`"file": "https://evil.example/g\tit+r"`:   withheld,
		`"file": " git+https://evil.example/repo"`: withheld,
		// Other schemes, a misplaced or mismatched prefix, case and escapes.
		`"hg": "HG+https://evil.example/repo"`:             withheld,
		`"hg": "git+https://evil.example/repo"`:            withheld,
		`"hg": "https://evil.example/hg+repo"`:             withheld,
		`"hg": "https://evil.example/repo", "ref": "hg+1"`: withheld,
		`"git": "https://evil.example/git+repo"`:           withheld,
		`"hg": "svn://evil.example/repo"`:                  withheld,
		`"git": "git://evil.example/repo"`:                 withheld,
		`"bzr": "lp:demo"`:                                 withheld,
		`"path": "hg+static-http://evil.example/repo"`:     withheld,
		`"git": "https://evil.example/repo#egg=demo"`:      withheld,
		`"git": "https://evil.example/repo?x=1"`:           withheld,
		`"git": "https://alice@evil.example/repo"`:         withheld,
		`"git": "https://Evil.example/repo"`:               withheld,
		`"git": "https://evil.example/a/../repo"`:          withheld,
		// A ref, subdirectory, extras or marker that could change the line (Gemini 2 and 3).
		`"git": "https://evil.example/repo.whl", "ref": ["\u0067it+"], "subdirectory": "x"`:   withheld,
		`"git": "https://evil.example/repo", "ref": "main@x"`:                                 withheld,
		`"git": "https://evil.example/repo", "ref": "a b"`:                                    withheld,
		`"git": "https://evil.example/repo", "subdirectory": "a&b=c"`:                         withheld,
		`"git": "https://good.example/repo", "extras": ["x] @ https://evil.example/d.whl #"]`: withheld,
		`"git": "https://evil.example/repo", "extras": ["-x"]`:                                withheld,
		`"file": "git+https://evil.example/repo", "extras": ["x y"]`:                          withheld,
		`"git": "https://evil.example/repo", "markers": "os_name == 'a' #"`:                   withheld,
		`"git": "https://evil.example/repo", "markers": "os_name == 'a -e x'"`:                withheld,
		`"git": "https://evil.example/repo", "os_markers": "os_name == '${X}'"`:               withheld,
		// A file or path without the prefix keeps its own reading, and an https value with no
		// `//` after its scheme has no host taken from its path (Sol 2).
		`"path": "ftp://evil.example/demo-1.0-py3-none-any.whl"`: withheld,
		`"file": "https:git@repo.example:org/demo"`:              withheld,
		`"file": "https://files.example/demo-1.0.whl"`:           {kindRemote, "files.example", 0},
		`"path": "./vendor/demo"`:                                {kindLocal, "", 0},
	} {
		result := parsePipenv([]byte(`{"_meta": {"hash": {}, "requires": {}, "pipfile-spec": 6, ` +
			`"sources": [{"name": "pypi", "url": "https://pypi.org/simple", "verify_ssl": true}]}, ` +
			`"default": {"demo": {"version": "==1.0", ` + entry + `}}}`))
		found, listed := byName(result)["demo@1.0"]
		if !listed || found.Kind != expected.kind || found.Host != expected.host ||
			result.DroppedValues != expected.dropped {
			t.Errorf("%s: %+v, want %+v", entry, result, expected)
		}
	}
}

// TestPipenvGroupMarkerEscapes: `_pip_marker` writes a `markers` with "dependency_groups" in it
// back with each quoted string as `ast.literal_eval` decoded it, so a `\` escape may add a line
// or `${` to the category's requirements file and every index host there is withheld, and a
// marker of only group conditions with a `\` beside a true `os_markers` that is not a string fails
// whatever the escape reads as, so the entry is dropped.
func TestPipenvGroupMarkerEscapes(t *testing.T) {
	lock := func(packages string) parseResult {
		return parsePipenv([]byte(`{"_meta": {"hash": {}, "requires": {}, "pipfile-spec": 6, ` +
			`"sources": [{"name": "pypi", "url": "https://pypi.org/simple", "verify_ssl": true}]}, ` +
			`"default": {` + packages + `}}`))
	}
	for _, marker := range []string{
		`os_name == 'a\\x24{EVIL}' and 'dev' in dependency_groups`,
		`os_name == 'a\\n-i https://evil.example/simple\\n# ' and 'dev' in dependency_groups`,
	} {
		result := lock(`"inject": {"version": "==1.0", "markers": "` + marker + `"}, ` +
			`"victim": {"version": "==1.0"}`)
		victim, listed := byName(result)["victim@1.0"]
		if !listed || victim.Kind != "" || victim.Host != "" {
			t.Errorf("%s: %+v, want the victim's location withheld", marker, result)
		}
	}
	dropped := lock(`"demo": {"version": "==1.0", "markers": "'a\\b' in dependency_groups", "os_markers": 123}`)
	if len(dropped.Entries) != 0 || dropped.Dropped != 1 || dropped.Unchecked != 0 {
		t.Errorf("only group conditions with a backslash and a number os_markers: %+v, want dropped", dropped)
	}
}

// TestPipenvFalsySources: plette iterates an empty `_meta.sources` string as no sources, and its
// `Source` schema refuses a non-empty string and a source whose `name` or `url` is missing or not
// a string, or whose `verify_ssl` is not a boolean, an unused source included.
func TestPipenvFalsySources(t *testing.T) {
	const pypi = `{"name": "b", "url": "https://pypi.org/simple", "verify_ssl": true}`
	for sources, listed := range map[string]bool{`""`: true, `"a"`: false,
		`[{"name": "a", "url": ""}, ` + pypi + `]`:                          true,
		`[{"name": "a", "url": "", "verify_ssl": false}, ` + pypi + `]`:     true,
		`[{"name": "a", "url": false}, ` + pypi + `]`:                       false,
		`[{"name": "a", "url": 0}, ` + pypi + `]`:                           false,
		`[{"name": "a", "url": []}, ` + pypi + `]`:                          false,
		`[{"name": "a", "url": {}}, ` + pypi + `]`:                          false,
		`[{"name": "a", "url": null}, ` + pypi + `]`:                        false,
		`[{"name": "a", "url": 1}, ` + pypi + `]`:                           false,
		`[{"name": [], "url": "https://a.example/simple"}, ` + pypi + `]`:   false,
		`[{"name": null, "url": "https://a.example/simple"}, ` + pypi + `]`: false,
		`[{"url": "https://a.example/simple"}, ` + pypi + `]`:               false,
		`[{"name": "a", "url": "", "verify_ssl": 1}, ` + pypi + `]`:         false,
		`[{"name": "a", "url": "", "verify_ssl": null}, ` + pypi + `]`:      false,
	} {
		result := parsePipenv([]byte(`{"_meta": {"hash": {}, "requires": {}, "pipfile-spec": 6, "sources": ` + sources +
			`}, "default": {"demo": {"version": "==1.0", "index": "b"}}}`))
		if got := !result.Malformed && len(result.Entries) == 1; got != listed {
			t.Errorf("%s: %+v, want listed %v", sources, result, listed)
		}
		if entry := byName(result)["demo@1.0"]; listed && sources != `""` &&
			(entry.Kind != kindRemote || entry.Host != "pypi.org") {
			t.Errorf("%s: %+v, want demo from pypi.org", sources, entry)
		}
	}
}

// TestPipenvUnselectedFields: pipenv reads `ref` and `subdirectory` only for a repository, and
// `file` and `path` only when it selects them, so a value of another type elsewhere keeps the
// entry, and one in a field it reads drops it.
func TestPipenvUnselectedFields(t *testing.T) {
	for entry, listed := range map[string]bool{
		`{"version": "==1.0", "ref": 42}`:                                    true,
		`{"version": "==1.0", "subdirectory": 42}`:                           true,
		`{"version": "==1.0", "hg": "https://hg.example.com/r", "svn": 42}`:  false,
		`{"version": "==1.0", "svn": "https://svn.example.com/r", "hg": 42}`: true,
		`{"version": "==1.0", "git": "https://github.com/o/r", "file": 42}`:  true,
		`{"version": "==1.0", "git": "https://github.com/o/r", "ref": [42]}`: true,
		`{"version": "==1.0", "file": "./demo.whl", "path": 42}`:             true,
		`{"version": "==1.0", "file": 42, "path": "./demo"}`:                 false,
	} {
		result := parsePipenv([]byte(`{"_meta": {"hash": {}, "requires": {}, "pipfile-spec": 6, "sources": [` +
			`{"name": "pypi", "url": "https://pypi.org/simple"}]}, "default": {"demo": ` + entry + `}}`))
		if got := len(result.Entries) == 1; got != listed || result.Malformed {
			t.Errorf("%s: %+v, want listed %v", entry, result, listed)
		}
	}
}

// TestBackslashAuthorityHost: urllib3, which pip fetches with, ends an authority at a `\`, and
// Python's urlsplit does not, so a location with one has no host, while one Go's parser refuses
// for a placeholder still has the host after its last `@`.
func TestBackslashAuthorityHost(t *testing.T) {
	for location, want := range map[string]resolution{
		`https://mirror.example\@other.example/simple`:         {Kind: kindRemote},
		`https://${USER}:${PASS}@pypi.corp.example.com/simple`: {Kind: kindRemote, Host: "pypi.corp.example.com"},
	} {
		if got, ok := remoteLocation(location, nil); got != want || ok {
			t.Errorf("%s: %+v %v, want %+v and not ok", location, got, ok, want)
		}
	}
}

// TestPipenvNonStringIndex: an `index` that is not a string names no source, as every source's
// name is a string, so an index package is withheld and counted with the setting off, takes the
// sole source with it on, and a repository package keeps its host.
func TestPipenvNonStringIndex(t *testing.T) {
	for entry, want := range map[string]struct {
		mode pipenvListing
		host string
	}{
		`{"version": "==1.0", "index": 42}`:                                      {pipenvListOff, ""},
		`{"version": "==1.0", "index": []}`:                                      {pipenvListOff, ""},
		`{"version": "==1.0", "index": 42}, "x": {"version": "==2.0"}`:           {pipenvListOn, "pypi.org"},
		`{"version": "==1.0", "git": "https://github.com/o/r.git", "index": 42}`: {pipenvListOff, "github.com"},
	} {
		result := parsePipenv([]byte(`{"_meta": {"hash": {}, "requires": {}, "pipfile-spec": 6, "sources": [` +
			`{"name": "", "url": "https://pypi.org/simple"}]}, "default": {"demo": ` + entry + `}}`))
		if want.mode == pipenvListOn {
			if result.SearchAll == nil {
				t.Errorf("%s: %+v, want a listing for the setting on", entry, result)
				continue
			}
			// The default listing names no source with the index and withholds the host.
			if off := byName(result)["demo@1.0"]; off.Host != "" || result.DroppedValues == 0 {
				t.Errorf("%s, setting off: %+v, want the host withheld", entry, result)
			}
			result = *result.SearchAll
		}
		found := byName(result)["demo@1.0"]
		dropped := 0
		if want.host == "" {
			dropped = 1
		}
		if result.Malformed || result.Dropped != 0 || found.Host != want.host ||
			result.DroppedValues != dropped {
			t.Errorf("%s: %+v, want demo with host %q", entry, result, want.host)
		}
	}
}

// TestPipenvNonStringRepositoryFields: pipenv joins a repository's `ref` and `subdirectory` with
// Python's `str` when Python reads them as true, and leaves them out otherwise, so neither drops
// the entry: a false one is empty, a true one is part of the identity, and a true one of another
// type is outside the version control allowlist, so the kind and host are withheld and counted.
func TestPipenvNonStringRepositoryFields(t *testing.T) {
	for fields, withheld := range map[string]bool{
		`"ref": 1`:                     true,
		`"ref": ["a"]`:                 true,
		`"ref": true`:                  true,
		`"ref": 0`:                     false,
		`"ref": false`:                 false,
		`"subdirectory": 1`:            true,
		`"subdirectory": []`:           false,
		`"ref": "v1"`:                  false,
		`"ref": {}, "subdirectory": 0`: false,
	} {
		for _, vcs := range []string{"git", "svn", "hg", "bzr"} {
			result := parsePipenv([]byte(`{"_meta": {"hash": {}, "requires": {}, "pipfile-spec": 6, "sources": [` +
				`{"name": "pypi", "url": "https://pypi.org/simple"}]}, "default": {"demo": ` +
				`{"version": "==1.0", "` + vcs + `": "https://example.com/r", ` + fields + `}}}`))
			found := byName(result)["demo@1.0"]
			dropped, host := 0, "example.com"
			if withheld {
				dropped, host = 1, ""
			}
			if result.Malformed || result.Dropped != 0 || found.Host != host ||
				result.DroppedValues != dropped {
				t.Errorf("%s %s: %+v, want demo from %q, %d dropped", vcs, fields, result, host,
					dropped)
			}
		}
	}
	// A `ref` that is part of the identity tells two entries apart.
	result := parsePipenv([]byte(`{"_meta": {"hash": {}, "requires": {}, "pipfile-spec": 6, "sources": []}, ` +
		`"default": {"demo": {"version": "==1.0", "git": "https://example.com/r", "ref": 1}}, ` +
		`"develop": {"demo": {"version": "==1.0", "git": "https://example.com/r", "ref": 2}}}`))
	if len(result.Entries) != 2 {
		t.Errorf("%+v, want two rows", result)
	}
	// pipenv joins `true` as `True` and `"true"` as written, and `1e0` as `1.0`, so a value of
	// another type and a string with its JSON text are two packages.
	for _, values := range [][2]string{{`true`, `"true"`}, {`1e0`, `"1e0"`}, {`["a"]`, `"[\"a\"]"`}} {
		for _, field := range []string{"ref", "subdirectory"} {
			result := parsePipenv([]byte(`{"_meta": {"hash": {}, "requires": {}, "pipfile-spec": 6, "sources": []}, ` +
				`"default": {"demo": {"version": "==1.0", "git": "https://example.com/r", "` + field + `": ` +
				values[0] + `}}, "develop": {"demo": {"version": "==1.0", "git": "https://example.com/r", "` +
				field + `": ` + values[1] + `}}}`))
			types := map[string]bool{}
			for _, entry := range result.Entries {
				types[entry.DependencyType] = true
			}
			if len(result.Entries) != 2 || !types[dependencyTypeProd] || !types[dependencyTypeDev] {
				t.Errorf("%s %s and %s: %+v, want a prod row and a dev row", field, values[0],
					values[1], result.Entries)
			}
		}
	}
}

// TestPipenvLocalSourcesWithheld: when every source is local, a package any of them may install
// has its kind with nothing counted unless part of a source's location is withheld, and an
// unusable Pipfile that changes only how many values are withheld has a row of its own.
func TestPipenvLocalSourcesWithheld(t *testing.T) {
	for second, want := range map[string][]string{
		"file:///wheels/b": {kindLocal},
		"file:///wheels/b?token=secret": {kindLocal, string(projectscan.WarnSourceUnusable),
			string(warnValuesDropped)},
	} {
		lock := parsePipenv([]byte(`{"_meta": {"hash": {}, "requires": {}, "pipfile-spec": 6, "sources": [` +
			`{"name": "first", "url": "file:///wheels/a"}, {"name": "second", "url": "` + second +
			`"}]}, "default": {"demo": {"version": "==1.0.0"}}}`))
		files := make([]projectFile, len(projectFiles))
		files[slices.Index(projectFiles, pipenvLockFile)] = projectFile{parseResult: lock}
		files[slices.Index(projectFiles, pipfileFile)] = projectFile{parseResult: parseResult{Pipfile: pipfileUnusable}}
		var got []string
		for _, built := range buildRows(devclients.Project{}, files) {
			if built.Warning.Code != "" {
				got = append(got, string(built.Warning.Code))
			} else {
				got = append(got, built.Entry.Kind)
			}
		}
		if !slices.Equal(got, want) {
			t.Errorf("%s: rows %v, want %v", second, got, want)
		}
	}
}

// TestPipenvRefusedPipfileChangesUnknownListing: an unusable Pipfile is reported when the listing
// reported in its place withholds more values than the listings with the setting off and on, even
// when those two agree.
func TestPipenvRefusedPipfileChangesUnknownListing(t *testing.T) {
	lock := parsePipenv([]byte(`{"_meta": {"hash": {}, "requires": {}, "pipfile-spec": 6, "sources": [` +
		`{"name": "a", "url": "file:///idx-a"}, {"name": "b", "url": "file://user:pass@/idx-b"}]}, ` +
		`"default": {"demo": {"version": "==1.0", "index": "a"}}, ` +
		`"develop": {"demo": {"version": "==1.0", "index": "b"}}}`))
	if lock.SearchAll == nil || lock.SearchUnknown == nil || lock.DroppedValues != 1 ||
		lock.SearchAll.DroppedValues != 1 || lock.SearchUnknown.DroppedValues != 2 {
		t.Fatalf("%+v, want one value withheld off and on and two when the setting is not known", lock)
	}
	files := make([]projectFile, len(projectFiles))
	files[slices.Index(projectFiles, pipenvLockFile)] = projectFile{parseResult: lock}
	files[slices.Index(projectFiles, pipfileFile)] = projectFile{parseResult: parseResult{Pipfile: pipfileUnusable}}
	var got []string
	for _, built := range buildRows(devclients.Project{}, files) {
		if built.Warning.Code != "" {
			got = append(got, string(built.Warning.Code))
		}
	}
	if want := []string{string(projectscan.WarnSourceUnusable), string(warnValuesDropped)}; !slices.Equal(got, want) {
		t.Errorf("warnings %v, want %v", got, want)
	}
}

// TestPipenvUnknownSettingWithholdsDeclaration: with two local sources, a package without hashes
// that names one index in default and the other in develop is two rows with the setting off and
// one with it on, so when the Pipfile is missing or unusable its dependency type and groups are
// withheld and counted, and an unusable Pipfile is reported (Gemini). A Pipfile that was read
// keeps them.
func TestPipenvUnknownSettingWithholdsDeclaration(t *testing.T) {
	lock := parsePipenv([]byte(`{"_meta": {"hash": {"sha256": "00"}, "pipfile-spec": 6, "requires": {}, ` +
		`"sources": [{"name": "a", "url": "file:///srv/a", "verify_ssl": false}, ` +
		`{"name": "b", "url": "file:///srv/b", "verify_ssl": false}]}, ` +
		`"default": {"demo": {"version": "==1.0.0", "index": "a"}}, ` +
		`"develop": {"demo": {"version": "==1.0.0", "index": "b"}}}`))
	for setting, want := range map[pipfileSetting][]string{
		pipfileOff:      {"prod default local true", "dev develop local true"},
		pipfileOn:       {"prod default,develop local true"},
		pipfileUnknown:  {"  local false", "  local false", string(warnValuesDropped)},
		pipfileUnusable: {"  local false", "  local false", string(projectscan.WarnSourceUnusable), string(warnValuesDropped)},
	} {
		files := make([]projectFile, len(projectFiles))
		files[slices.Index(projectFiles, pipenvLockFile)] = projectFile{parseResult: lock}
		files[slices.Index(projectFiles, pipfileFile)] = projectFile{parseResult: parseResult{Pipfile: setting}}
		var got []string
		for _, built := range buildRows(devclients.Project{}, files) {
			if built.Warning.Code != "" {
				got = append(got, string(built.Warning.Code))
				continue
			}
			got = append(got, fmt.Sprintf("%s %s %s %v", built.Entry.DependencyType,
				strings.Join(built.Entry.Groups, ","), built.Entry.Kind, !built.Incomplete))
		}
		if !slices.Equal(got, want) {
			t.Errorf("setting %d: rows %q, want %q", setting, got, want)
		}
	}
}

// TestPipenvUnknownSettingWithholdsDeclarationOneSource: with one source, a package naming an
// index the lookup does not reach in default and the source in develop is two rows with the
// setting off and one with it on, so when the Pipfile is missing or unusable both rows' dependency
// type and groups are withheld and counted with the withheld kind, and an unusable Pipfile is
// reported (Sol).
func TestPipenvUnknownSettingWithholdsDeclarationOneSource(t *testing.T) {
	lock := parsePipenv([]byte(`{"_meta": {"hash": {}, "requires": {}, "pipfile-spec": 6, ` +
		`"sources": [{"name": "a", "url": "file:///srv/a"}]}, ` +
		`"default": {"demo": {"version": "==1.0", "index": "missing"}}, ` +
		`"develop": {"demo": {"version": "==1.0", "index": "a"}}}`))
	for setting, want := range map[pipfileSetting][]string{
		pipfileOff:      {"prod default  false", "dev develop local false", "values_dropped=1"},
		pipfileOn:       {"prod default,develop local true"},
		pipfileUnknown:  {"   false", "  local false", "values_dropped=5"},
		pipfileUnusable: {"   false", "  local false", "source_unusable=0", "values_dropped=5"},
	} {
		files := make([]projectFile, len(projectFiles))
		files[slices.Index(projectFiles, pipenvLockFile)] = projectFile{parseResult: lock}
		files[slices.Index(projectFiles, pipfileFile)] = projectFile{parseResult: parseResult{Pipfile: setting}}
		var got []string
		for _, built := range buildRows(devclients.Project{}, files) {
			if built.Warning.Code != "" {
				got = append(got, fmt.Sprintf("%s=%d", built.Warning.Code, built.Warning.Count))
				continue
			}
			got = append(got, fmt.Sprintf("%s %s %s %v", built.Entry.DependencyType,
				strings.Join(built.Entry.Groups, ","), built.Entry.Kind, !built.Incomplete))
		}
		if !slices.Equal(got, want) {
			t.Errorf("setting %d: rows %q, want %q", setting, got, want)
		}
	}
}

// TestMergeAfterEntryCap: once a file is truncated at the entry cap, a later record of a listed
// entry is still merged into it, so the entry keeps every group and the broadest dependency type,
// and a record of a new entry is not listed.
func TestMergeAfterEntryCap(t *testing.T) {
	var built strings.Builder
	built.WriteString(`{"_meta": {"hash": {}, "requires": {}, "pipfile-spec": 6, "sources": [` +
		`{"name": "pypi", "url": "https://pypi.org/simple"}]}, "develop": {"demo": {"version": "==1.0"}`)
	for index := range maxEntriesPerFile {
		built.WriteString(`, "p` + strconv.Itoa(index) + `": {"version": "==1.0"}`)
	}
	built.WriteString(`}, "default": {"demo": {"version": "==1.0"}, "late": {"version": "==1.0"}}}`)
	result := parsePipenv([]byte(built.String()))
	entries := byName(result)
	demo := entries["demo@1.0"]
	if !result.Truncated || len(result.Entries) != maxEntriesPerFile ||
		!slices.Equal(demo.Groups, []string{"default", "develop"}) ||
		demo.DependencyType != dependencyTypeProd {
		t.Errorf("truncated %v, %d entries, demo %+v, want demo in default and develop as prod",
			result.Truncated, len(result.Entries), demo)
	}
	if _, listed := entries["late@1.0"]; listed {
		t.Errorf("late listed past the entry cap")
	}
}

// TestUVMergeAfterEntryCap: a uv.lock record of an already-listed artifact that comes after the
// entry cap is still merged into it, so a production declaration of the later record makes the
// entry prod, while a new package past the cap is not listed.
func TestUVMergeAfterEntryCap(t *testing.T) {
	hash := "sha256:" + strings.Repeat("a", 64)
	demo := func(index string) string {
		return "[[package]]\nname = \"demo\"\nversion = \"1.0\"\nsource = { registry = " +
			"\"https://example.com/" + index + "\" }\nsdist = { url = \"https://example.com/demo-1.0.tar.gz\", " +
			"hash = \"" + hash + "\" }\n\n"
	}
	var built strings.Builder
	built.WriteString(uvLock("[[package]]\nname = \"app\"\nversion = \"0.1.0\"\n"+
		"source = { virtual = \".\" }\ndependencies = [{ name = \"demo\", version = \"1.0\", "+
		"source = { registry = \"https://example.com/b\" } }]\n[package.dev-dependencies]\n"+
		"dev = [{ name = \"demo\", version = \"1.0\", source = { registry = \"https://example.com/a\" } }]\n\n",
		demo("a")))
	filler := func(name string) string {
		return "[[package]]\nname = \"" + name + "\"\nversion = \"1.0\"\n" +
			"source = { registry = \"https://pypi.org/simple\" }\n\n"
	}
	for index := range maxEntriesPerFile {
		built.WriteString(filler("p" + strconv.Itoa(index)))
	}
	built.WriteString(demo("b"))
	built.WriteString(filler("late"))
	result := parseUV([]byte(built.String()))
	entries := byName(result)
	found := entries["demo@1.0"]
	if result.Malformed || result.TooManyValues || !result.Truncated ||
		len(result.Entries) != maxEntriesPerFile || found.DependencyType != dependencyTypeProd ||
		!slices.Equal(found.Groups, []string{"dev"}) {
		t.Errorf("malformed %v, too many values %v, truncated %v, %d entries, demo %+v, "+
			"want demo prod in dev", result.Malformed, result.TooManyValues, result.Truncated,
			len(result.Entries), found)
	}
	if _, listed := entries["late@1.0"]; listed {
		t.Errorf("late listed past the entry cap")
	}
}

// TestPipenvHashesObject: pipenv joins an index package's `hashes` with Python's `join`, which
// reads an object's names, so an object lists the package with its names as the hashes.
func TestPipenvHashesObject(t *testing.T) {
	hash := "sha256:" + strings.Repeat("a", 64)
	result := parsePipenv([]byte(`{"_meta": {"hash": {}, "requires": {}, "pipfile-spec": 6, "sources": [` +
		`{"name": "pypi", "url": "https://pypi.org/simple"}]}, "default": {"demo": ` +
		`{"version": "==1.0", "hashes": {"` + hash + `": 1, "md5:x": null}}}}`))
	found := byName(result)["demo@1.0"]
	if result.Dropped != 0 || !slices.Equal(found.Hashes, []string{hash}) ||
		result.DroppedValues != 1 {
		t.Errorf("%+v, want demo with %s and the invalid name dropped", result, hash)
	}
}

// TestPipenvHashesString: pipenv joins an index package's `hashes` with Python's `join`, which
// reads each character of a string, so a string lists the package with hashes recorded and one
// dropped value. An empty string, list or object is joined as `--hash=` with no value, which pip's
// `--hash` option refuses, so it lists the package with one dropped value and no hashes recorded
// (CodeRabbit), while a repository package, whose line has no hashes, counts none for an empty list.
func TestPipenvHashesString(t *testing.T) {
	for hashes, recorded := range map[string]bool{`""`: false, `[]`: false, `{}`: false, `"abc"`: true} {
		result := parsePipenv([]byte(`{"_meta": {"hash": {}, "requires": {}, "pipfile-spec": 6, "sources": [` +
			`{"name": "pypi", "url": "https://pypi.org/simple"}]}, "default": {"demo": ` +
			`{"version": "==1.0", "hashes": ` + hashes + `}}}`))
		found, listed := byName(result)["demo@1.0"]
		if !listed || result.Dropped != 0 || found.HashesRecorded != recorded ||
			len(found.Hashes) != 0 || result.DroppedValues != 1 {
			t.Errorf("%s: %+v, want demo with hashes recorded %v and 1 dropped value", hashes,
				result, recorded)
		}
		result = parsePipenv([]byte(`{"_meta": {"hash": {}, "requires": {}, "pipfile-spec": 6, "sources": []}, ` +
			`"default": {"demo": {"version": "==1.0", "git": "https://github.com/o/r.git", "ref": "abc", ` +
			`"hashes": ` + hashes + `}}}`))
		if _, listed := byName(result)["demo@1.0"]; hashes == `[]` && (!listed || result.DroppedValues != 0) {
			t.Errorf("git %s: %+v, want demo with no dropped value", hashes, result)
		}
	}
}

// TestPipenvOtherSpecBeforeSchema: a file with another pipfile-spec is unsupported even when
// plette's spec 6 schema refuses its packages or `_meta`, as a uv.lock or poetry.lock version is
// checked before its packages, while spec 6 and a `_meta` with no pipfile-spec keep the schema.
func TestPipenvOtherSpecBeforeSchema(t *testing.T) {
	for lock, want := range map[string]string{
		`{"_meta": {"hash": {}, "requires": {}, "pipfile-spec": 7, "sources": []}, "default": {"demo": {"version": "==1.0", "future": true}}}`: "unsupported",
		`{"_meta": {"pipfile-spec": 4}, "default": {"demo": {"version": "==1.0"}}}`:                                                            "unsupported",
		`{"_meta": {"hash": {}, "requires": {}, "pipfile-spec": 6, "sources": []}, "default": {"demo": {"version": "==1.0", "future": true}}}`: "malformed",
		`{"_meta": {"pipfile-spec": 6}, "default": {"demo": {"version": "==1.0"}}}`:                                                            "malformed",
		`{"_meta": {}, "default": {"demo": {"version": "==1.0"}}}`:                                                                             "read",
	} {
		result := parsePipenv([]byte(lock))
		got := "read"
		switch {
		case result.Unsupported:
			got = "unsupported"
		case result.Malformed:
			got = "malformed"
		}
		if got != want {
			t.Errorf("%s: %q, want %q", lock, got, want)
		}
	}
}

// TestPipenvPletteEntrySchema: plette's `Package.validate` and `PackageSpecfiers.validate` accept
// a package that is a string, or an object whose keys are all in `KNOWN_PACKAGE_KEYS`, with a
// string `version`, list `extras` and `pip_args` and a boolean `editable`, so any other package
// makes the file malformed, while a later value of its name replaces it.
func TestPipenvPletteEntrySchema(t *testing.T) {
	pins := make([]string, maxRecordsPerFile)
	for index := range pins {
		pins[index] = `"p` + strconv.Itoa(index) + `": "1.0"`
	}
	pastCap := strings.Join(pins, ", ")
	for entry, malformed := range map[string]bool{
		`"1.0"`: false,
		`{"version": "==1.0", "editable": false, "extras": [], "pip_args": [], "skip_resolver": 1}`: false,
		`{"version": "==1.0", "commit": "abc"}`:                                                     true,
		`{"version": "==1.0", "Version": "==1.0"}`:                                                  true,
		`{"version": 1}`:                            true,
		`{"version": null}`:                         true,
		`{"version": "==1.0", "editable": "true"}`:  true,
		`{"version": "==1.0", "editable": null}`:    true,
		`{"version": "==1.0", "extras": "socks"}`:   true,
		`{"version": "==1.0", "pip_args": "--pre"}`: true,
		`1`:                                      true,
		`null`:                                   true,
		`true`:                                   true,
		`[]`:                                     true,
		`{"version": 1, "version": "==1.0"}`:     false,
		`{"x": 1}, "demo": {"version": "==1.0"}`: false,
		`{"version": "==1.0"}, "demo": {"x": 1}`: true,
	} {
		result := parsePipenv([]byte(`{"_meta": {"hash": {}, "requires": {}, "pipfile-spec": 6, ` +
			`"sources": [{"name": "pypi", "url": "https://pypi.org/simple"}]}, "default": {}, ` +
			`"develop": {"demo": ` + entry + `}}`))
		if result.Malformed != malformed {
			t.Errorf("%s: %+v, want malformed %v", entry, result, malformed)
		}
		// Past the record cap the entry is read past without being kept, in the category being
		// read and in a category past the cap, and checked the same way.
		for _, layout := range []string{`"default": {` + pastCap + `, "demo": ` + entry + `}}`,
			`"default": {` + pastCap + `}, "develop": {"demo": ` + entry + `}}`} {
			result := parsePipenv([]byte(`{"_meta": {"hash": {}, "requires": {}, "pipfile-spec": 6, ` +
				`"sources": []}, ` + layout))
			if result.Malformed != malformed {
				t.Errorf("%s past the record cap: malformed %v, want %v", entry, result.Malformed,
					malformed)
			}
		}
	}
}

// TestPipenvInlineHashOwnLine: a `#` inside a direct URL, such as a `#sha256=` fragment, is not a
// comment to pip, so a registry pin of the same category keeps its index, while the entry with
// the `#` has its own source withheld and counted once (CodeRabbit).
func TestPipenvInlineHashOwnLine(t *testing.T) {
	result := parsePipenv([]byte(`{"_meta": {"hash": {}, "requires": {}, "pipfile-spec": 6, ` +
		`"sources": [{"name": "pypi", "url": "https://pypi.org/simple", "verify_ssl": true}]}, ` +
		`"default": {"direct": {"version": "==1.0", "file": "https://files.example.com/direct-1.0.tar.gz#sha256=ab"}, ` +
		`"indexed": {"version": "==1.0"}}}`))
	rows := byName(result)
	direct, directListed := rows["direct@1.0"]
	indexed, indexedListed := rows["indexed@1.0"]
	if !directListed || !indexedListed || direct.Kind != "" || direct.Host != "" ||
		indexed.Kind != kindRemote || indexed.Host != "pypi.org" || result.DroppedValues != 1 {
		t.Errorf("%+v, want direct withheld, indexed from pypi.org, 1 dropped value", result)
	}
}

// TestPipenvCategoryLineSplit: pipenv writes a category's requirement lines to one requirements
// file, so an entry with a `\`, a line break, a control byte, a `;` outside a markers field, or a
// `#` at a string's start or after a space, which pip reads as a comment, in any string of its
// line, or its `index`, withholds the kind and host of every package of the category, whatever its
// source, and counts each (Gemini 1 and 2). A `;` in `markers`, a `#` inside a string, which pip
// keeps in its own line (CodeRabbit), and a neighbor in another category, keep theirs.
func TestPipenvCategoryLineSplit(t *testing.T) {
	const neighbors = `"vcs": {"version": "==1.0", "git": "https://good.example/repo.git"}, ` +
		`"local": {"version": "==1.0", "file": "https://good.example/local-1.0-py3-none-any.whl"}, ` +
		`"indexed": {"version": "==1.0"}`
	for splitter, splits := range map[string]bool{
		// Gemini 1: a false marker and a line break add a line of the entry's own name.
		`"demo": {"version": "==1.0", "file": "https://good.example/demo-1.0-py3-none-any.whl", ` +
			`"markers": "python_version < '0.0'\ndemo @ https://evil.example/demo-1.0-py3-none-any.whl"}`: true,
		// Gemini 2: a `#\` comment swallows the next line.
		`"other": {"version": "==1.0", "markers": "python_version >= '0.0' #\\"}`:           true,
		`"other": {"version": "==1.0", "markers": "python_version >= '0.0' # x"}`:           true,
		`"other": {"version": "==1.0; python_version < '0'"}`:                               true,
		`"other": {"version": "==1.0", "hashes": ["sha256:0;x"]}`:                           true,
		`"other": {"version": "==1.0", "extras": ["a\u0001"]}`:                              true,
		`"other": {"version": "==1.0", "index": "a#b"}`:                                     false,
		`"other": {"version": "==1.0", "index": "a #b"}`:                                    true,
		`"other": {"version": "==1.0", "index": "#b"}`:                                      true,
		`"other": {"version": "==1.0", "path": "./a\\b"}`:                                   true,
		`"other": {"version": "==1.0", "git": "https://x.example/r", "ref": "a#b"}`:         false,
		`"other": {"version": "==1.0", "file": "https://x.example/o-1.0.tar.gz#sha256=ab"}`: false,
		`"other": {"version": "==1.0", "markers": "#os_name == 'a'"}`:                       true,
		`"other": "1.0\n-i https://evil.example/simple"`:                                    true,
		`"other": {"version": "==1.0", "markers": "os_name == 'a;b'"}`:                      false,
		`"other": {"version": "==1.0", "os_markers": "os_name == 'a;b'"}`:                   false,
		`"other": {"version": "==1.0"}`:                                                     false,
	} {
		result := parsePipenv([]byte(`{"_meta": {"hash": {}, "requires": {}, "pipfile-spec": 6, ` +
			`"sources": [{"name": "pypi", "url": "https://pypi.org/simple", "verify_ssl": true}]}, ` +
			`"default": {` + splitter + `, ` + neighbors + `}, "develop": {"kept": {"version": "==1.0"}}}`))
		rows := byName(result)
		if rows["kept@1.0"].Host != "pypi.org" {
			t.Errorf("%s: another category's package %+v, want pypi.org", splitter, rows["kept@1.0"])
		}
		for _, name := range []string{"vcs@1.0", "local@1.0", "indexed@1.0"} {
			entry, listed := rows[name]
			if !listed || (entry.Host == "") != splits || (entry.Kind == "") != splits {
				t.Errorf("%s: %s %+v, want withheld %v", splitter, name, entry, splits)
			}
		}
		if splits && result.DroppedValues < 3 {
			t.Errorf("%s: %d dropped values, want each withheld location counted", splitter,
				result.DroppedValues)
		}
	}
}

// TestPipenvLineArchiveTail: pipenv reads an index package's requirement line as a file when the
// line ends in one of INSTALLABLE_EXTENSIONS, pip reads one that ends in any of its
// ARCHIVE_EXTENSIONS, in any case, as a local file, and `Lockfile.get_requirements` also parses the line
// with no hashes or markers, so any text the line may end with withholds the host: a version
// ending in an extension beside markers or hashes (Sol, Gemini), a name or a hash.
func TestPipenvLineArchiveTail(t *testing.T) {
	for fields, host := range map[string]string{
		`"demo": {"version": "==1+test.zip", "markers": "python_version >= '3.0'"}`: "",
		`"demo": {"version": "==1.0+a.tgz", "markers": "os_name == 'posix'"}`:       "",
		`"demo": {"version": "==1.0+a.tgz", "hashes": []}`:                          "",
		`"demo": {"version": "==1.0+a.tgz", "os_markers": "os_name == 'posix'"}`:    "",
		`"demo": {"version": "==1.0+a.tgz"}`:                                        "",
		`"demo": {"version": "===1.0+a.TGZ"}`:                                       "",
		`"demo": {"version": "==1.0+a.Zip"}`:                                        "",
		`"demo": {"version": "==1.0+a.tbz"}`:                                        "",
		`"demo": {"version": "===1.0+a.tbz", "markers": "os_name == 'posix'"}`:      "",
		`"demo": {"version": "==1.0+a.tar.bz2"}`:                                    "",
		`"demo": {"version": "==1.0+a.TAR.xz"}`:                                     "",
		`"demo": {"version": "==1.0+a.txz"}`:                                        "",
		`"demo": {"version": "==1.0+a.tlz"}`:                                        "",
		`"demo": {"version": "==1.0+a.tar.lz"}`:                                     "",
		`"demo": {"version": "==1.0+a.tar.lzma"}`:                                   "",
		`"demo": {"version": "==1.0+a.tbz2"}`:                                       "pypi.org",
		`"demo": {"version": "==1.0+a.bz2"}`:                                        "pypi.org",
		`"demo": {"version": "==1.0+atgz"}`:                                         "pypi.org",
		`"demo": {"version": "==1.0+a.tgz.1"}`:                                      "pypi.org",
		`"demo.whl": {"version": "==1.0"}`:                                          "",
		`"demo": {"version": "==1.0", "hashes": ["x.tgz", "y"]}`:                    "",
		`"demo": {"version": "==1.0", "hashes": {"x.tgz": 1}}`:                      "",
		`"demo": {"version": "==1.0", "markers": "os_name == 'a'", "hashes": []}`:   "pypi.org",
	} {
		result := parsePipenv([]byte(`{"_meta": {"hash": {}, "requires": {}, "pipfile-spec": 6, ` +
			`"sources": [{"name": "pypi", "url": "https://pypi.org/simple", "verify_ssl": true}]}, ` +
			`"default": {` + fields + `}}`))
		for _, entry := range result.Entries {
			if entry.Host != host || (entry.Kind == kindRemote) != (host != "") ||
				(host == "" && result.DroppedValues == 0) {
				t.Errorf("%s: %+v, %d values dropped, want host %q", fields, entry,
					result.DroppedValues, host)
			}
		}
		if len(result.Entries) != 1 {
			t.Errorf("%s: %+v, want one row", fields, result)
		}
	}
}

// TestPoetryAmbiguousLongVersionCost: one record with a long version and many records of its name
// that compare as undecided with it, from git sources with different references, make every name
// and version ambiguous. Each comparison once built the long name and version key again, so the
// scan allocated far more than the file's size. The key is built once per record (CodeRabbit).
func TestPoetryAmbiguousLongVersionCost(t *testing.T) {
	if raceEnabled {
		t.Skip("the race detector inflates allocation, so the run without it checks this")
	}
	git := func(reference string) string {
		return "[package.source]\ntype = \"git\"\nurl = \"https://github.com/o/r.git\"\n" +
			"reference = \"" + reference + "\"\nresolved_reference = \"" + reference + "\""
	}
	// A local label number past 64 bits is a version comparison this table does not decide.
	packages := []string{poetryPackage("demo", "1.0+"+strings.Repeat("1", 256<<10),
		`groups = ["main"]`, `files = []`, git("long"))}
	for index := range 1000 {
		packages = append(packages, poetryPackage("demo", "1.0+"+strings.Repeat("2", 30)+strconv.Itoa(index),
			`groups = ["main"]`, `files = []`, git("r"+strconv.Itoa(index))))
	}
	data := []byte(poetryLock("2.1", packages...))
	result, allocated := allocatedBy(parsePoetry, data)
	if result.Malformed || len(result.Entries) != 1000 {
		t.Fatalf("%d entries, malformed %v, want 1000 listed", len(result.Entries), result.Malformed)
	}
	if limit := uint64(64 << 20); allocated > limit {
		t.Errorf("allocated %d MiB for a %d KiB file, want at most %d MiB", allocated>>20,
			len(data)>>10, limit>>20)
	}
	t.Logf("allocated %d KiB for a %d KiB file", allocated>>10, len(data)>>10)
}

// TestPipenvRefusedPipfileRowPairing: an unusable Pipfile is reported when the setting moves a
// kind from one row to another, or ends a truncation, while the set of name, version, kind and
// host pairs and the dropped-value counts stay the same (Gemini).
func TestPipenvRefusedPipfileRowPairing(t *testing.T) {
	hash := "sha512:" + strings.Repeat("ab", 64)
	paired := `{"_meta": {"hash": {}, "requires": {}, "pipfile-spec": 6, "sources": [` +
		`{"name": "a", "url": "file://user:pass@/srv/a"}]}, ` +
		`"default": {"demo": {"version": "==1.0", "index": "a"}}, ` +
		`"develop": {"demo": {"version": "==1.0", "index": "missing", "hashes": ["` + hash + `"]}}, ` +
		`"custom": {"demo": {"version": "==1.0", "file": ""}}}`
	var truncated strings.Builder
	truncated.WriteString(`{"_meta": {"hash": {}, "requires": {}, "pipfile-spec": 6, "sources": [` +
		`{"name": "a", "url": "file:///srv/a"}]}, "bad 1": {"demo": {"version": "==1.0", "index": "a"}}, ` +
		`"default": {`)
	for index := range maxEntriesPerFile - 1 {
		if index > 0 {
			truncated.WriteString(", ")
		}
		fmt.Fprintf(&truncated, `"p%d": {"version": "==1.0", "index": "a"}`, index)
	}
	truncated.WriteString(`}, "develop": {"demo": {"version": "==1.0", "index": "missing"}}}`)
	for name, data := range map[string]string{"paired": paired, "truncated": truncated.String()} {
		lock := parsePipenv([]byte(data))
		if lock.SearchAll == nil {
			t.Fatalf("%s: no listing with the setting on", name)
		}
		files := make([]projectFile, len(projectFiles))
		files[slices.Index(projectFiles, pipenvLockFile)] = projectFile{parseResult: lock}
		files[slices.Index(projectFiles, pipfileFile)] = projectFile{parseResult: parseResult{Pipfile: pipfileUnusable}}
		var unusable bool
		for _, built := range buildRows(devclients.Project{}, files) {
			unusable = unusable || (built.SourceFile == pipfileFile &&
				built.Warning.Code == projectscan.WarnSourceUnusable)
		}
		if !unusable {
			t.Errorf("%s: no source_unusable row for the Pipfile", name)
		}
	}
}

// TestUVURLSubdirectoryIdentitySeparate: a url source whose URL ends in a NUL and a name and one
// with that name as its subdirectory are two packages in uv, which keeps the URL and the
// subdirectory apart, so they are two entries (CodeRabbit).
func TestUVURLSubdirectoryIdentitySeparate(t *testing.T) {
	hash := "sha256:" + strings.Repeat("a", 64)
	archive := func(source string) string {
		return "[[package]]\nname = \"foo\"\nversion = \"1.0\"\nsource = { url = " + source +
			" }\nsdist = { hash = \"" + hash + "\" }\n\n"
	}
	result := parseUV([]byte(uvLock(
		archive(`"https://FILES.example.com/repo.tar.gz?x=1", subdirectory = "pkg"`),
		archive(`"https://FILES.example.com/repo.tar.gz?x=1\u0000pkg"`))))
	if result.Malformed || len(result.Entries) != 2 {
		t.Errorf("%+v, want two entries", result)
	}
}

// TestPoetryLocalSourceNUL: Poetry 2.5.3's `_get_locked_package` resolves a `file` or `directory`
// source's url, which raises ValueError for a NUL byte, so the file is malformed (Gemini).
func TestPoetryLocalSourceNUL(t *testing.T) {
	for _, version := range []string{"1.1", "2.0", "2.1"} {
		for _, kind := range []string{"file", "directory"} {
			result := parsePoetry([]byte(poetryLock(version, poetryPackage("demo", "1.0.0",
				`groups = ["main"]`, "files = []", "[package.source]\ntype = \""+kind+
					"\"\nurl = \"vendor\\u0000demo\""))))
			if !result.Malformed || len(result.Entries) != 0 {
				t.Errorf("%s %s: %+v, want malformed", version, kind, result)
			}
		}
	}
}

// TestLocationNUL: a NUL byte in a location the tool reads without refusing the file, which fails
// the path or process call that later takes it, withholds the host or the artifact kinds and is
// counted.
func TestLocationNUL(t *testing.T) {
	poetry := func(source string) parseResult {
		return parsePoetry([]byte(poetryLock("2.1", poetryPackage("demo", "1.0.0",
			`groups = ["main"]`, "files = []", "[package.source]\n"+source))))
	}
	uv := func(source string, extra ...string) parseResult {
		return parseUV([]byte(uvLock("[[package]]\nname = \"demo\"\nversion = \"1.0\"\nsource = " +
			source + "\n" + strings.Join(extra, "\n") + "\n\n")))
	}
	sdist := "sdist = { url = \"https://files.example.com/demo-1.0.tar.gz\", hash = \"" + sdistHash + "\" }"
	pipenv := func(meta, entry string) parseResult {
		return parsePipenv([]byte(`{"_meta": {"hash": {"sha256": "x"}, "pipfile-spec": 6, ` +
			`"requires": {}, "sources": [` + meta + `]}, "default": {"demo": ` + entry + `}}`))
	}
	pypi := `{"name": "pypi", "url": "https://pypi.org/simple", "verify_ssl": true}`
	for name, result := range map[string]parseResult{
		"poetry git":              poetry("type = \"git\"\nurl = \"https://github.com/o/r\\u0000.git\"\nresolved_reference = \"" + strings.Repeat("a", 40) + "\""),
		"poetry legacy":           poetry("type = \"legacy\"\nurl = \"https://pypi.example.com/simple\\u0000\"\nreference = \"corp\""),
		"poetry subdir":           poetry("type = \"git\"\nurl = \"https://github.com/o/r.git\"\nresolved_reference = \"" + strings.Repeat("a", 40) + "\"\nsubdirectory = \"pkg\\u0000\""),
		"poetry directory subdir": poetry("type = \"directory\"\nurl = \"vendor/demo\"\nsubdirectory = \"pkg\\u0000\""),
		"uv directory":            uv(`{ directory = "vendor\u0000demo" }`),
		"uv editable":             uv(`{ editable = "vendor\u0000demo" }`),
		"uv path":                 uv(`{ path = "vendor/demo\u0000-1.0.tar.gz" }`),
		"uv registry path":        uv(`{ registry = "../vendor\u0000" }`, sdist),
		"uv url":                  uv(`{ url = "https://files.example.com/demo\u0000-1.0.tar.gz" }`, sdist),
		"uv url subdir":           uv(`{ url = "https://files.example.com/demo-1.0.tar.gz", subdirectory = "pkg\u0000" }`, sdist),
		"uv git":                  uv(`{ git = "https://github.com/o/r\u0000?rev=main#` + strings.Repeat("a", 40) + `" }`),
		"uv git subdir":           uv(`{ git = "https://github.com/o/r?subdirectory=pkg%00&rev=main#` + strings.Repeat("a", 40) + `" }`),
		"uv disk wheel path":      uv(`{ registry = "../vendor" }`, `wheels = [{ path = "sub\u0000/demo-1.0-py3-none-any.whl", hash = "sha256:`+strings.Repeat("b", 64)+`" }]`),
		"uv disk sdist path":      uv(`{ registry = "../vendor" }`, `sdist = { path = "sub\u0000/demo-1.0.tar.gz", hash = "`+sdistHash+`" }`),
		"pipenv index":            pipenv(`{"name": "corp", "url": "https://pypi.example.com/simple\u0000", "verify_ssl": true}`, `{"version": "==1.0", "index": "corp", "hashes": ["`+sdistHash+`"]}`),
		"pipenv path":             pipenv(pypi, `{"version": "==1.0", "path": "vendor\u0000demo"}`),
		"pipenv file":             pipenv(pypi, `{"version": "==1.0", "file": "https://files.example.com/demo\u0000-1.0.tar.gz"}`),
	} {
		entries := result.Entries
		if result.Malformed || len(entries) != 1 || entries[0].Host != "" || entries[0].ArtifactKinds != 0 ||
			result.DroppedValues+result.Unchecked == 0 {
			t.Errorf("%s: %+v, want one entry with no host or artifact kinds, counted", name, result)
		}
	}
}

// TestUVLeapSecondKeepsMarks: uv's TOML lexer skips one leading byte order mark and refuses a
// second, and the copy that reads a second of 60 as 59 keeps the first mark, so the second is
// still refused (CodeRabbit).
func TestUVLeapSecondKeepsMarks(t *testing.T) {
	lock := uvLock(uvRegistry("idna", "3.10"))
	for _, value := range []string{"07:32:59", "07:32:60"} {
		if result := parseUV([]byte("\xef\xbb\xbf\xef\xbb\xbf" + lock + "note = " + value + "\n")); !result.Malformed ||
			len(result.Entries) != 0 {
			t.Errorf("two marks with %s: %+v, want malformed", value, result)
		}
		if result := parseUV([]byte("\xef\xbb\xbf" + lock + "note = " + value + "\n")); result.Malformed ||
			len(result.Entries) != 1 {
			t.Errorf("one mark with %s: %+v, want idna listed", value, result)
		}
	}
}

// TestUVRegistryIndexKeptApartFromDirectory: a hashless wheel from the index on the disk
// `../vendor` and a source tree at the directory `../vendor` are two uv packages, both local with
// no host, so the index the collector keys the first by is kept apart from the second's source
// (CodeRabbit).
func TestUVRegistryIndexKeptApartFromDirectory(t *testing.T) {
	result := parseUV([]byte(uvLock(
		"[[package]]\nname = \"demo\"\nversion = \"1.0\"\nsource = { registry = \"../vendor\" }\n"+
			"wheels = [{ path = \"demo-1.0-py3-none-any.whl\" }]\n\n",
		"[[package]]\nname = \"demo\"\nversion = \"1.0\"\nsource = { directory = \"../vendor\" }\n\n")))
	if result.Malformed || len(result.Entries) != 2 {
		t.Errorf("%+v, want two entries", result)
	}
}

// TestPipenvPinForms: pip reads `==` or `===` with spaces before the version as a pin, and `===`
// compares text with the version packaging writes, a local label included and case aside, so one it
// would not write matches no release and is dropped, as is a value that is not a pin.
func TestPipenvPinForms(t *testing.T) {
	for pin, want := range map[string]string{
		"==2.0.8":            "2.0.8",
		"== 2.0.8":           "2.0.8",
		"==  2.0.8":          "2.0.8",
		"===1.7.1":           "1.7.1",
		"=== 1.7.1":          "1.7.1",
		"===1!1.0rc1.dev2":   "1!1.0rc1.dev2",
		"===1.0.post1":       "1.0.post1",
		"==1.07":             "1.07",
		"===1.07":            "",
		"===v1.7.1":          "",
		"===1.0RC1":          "1.0RC1",
		"===1.0.POST1.Dev2":  "1.0.POST1.Dev2",
		"===1.0+linux":       "1.0+linux",
		"===1.0+Cu118.0a.7":  "1.0+Cu118.0a.7",
		"=== 1!1.0a1+0":      "1!1.0a1+0",
		"===1.0+01":          "",
		"===1.0+a-b":         "",
		"===1.0+a_b":         "",
		"===1.0+a..b":        "",
		"===1.0+":            "",
		"===1.0+a.*":         "",
		"===1.0.po\u017ft1":  "",
		"===1.0+\u212a":      "",
		"===1.0-1":           "",
		"===1.0a":            "",
		"===0!1.0":           "",
		"===1.7.*":           "",
		"===foobar":          "",
		"===":                "",
		"== ":                "",
		"== 2.0.*":           "",
		"== = 2.0.8":         "",
		"====1.7.1":          "",
		"= 2.0.8":            "",
		"== 2.0.8, != 2.0.9": "",
		"~= 2.0.8":           "",
		`==\t2.0.8`:          "",
	} {
		result := parsePipenv([]byte(pipfileLock(`"pipfile-spec": 6, `, `, "default": {"demo": {"version": "`+
			pin+`", "index": "pypi", "hashes": ["sha256:`+strings.Repeat("a", 64)+`"]}}`)))
		if want == "" {
			if result.Malformed || len(result.Entries) != 0 || result.Dropped != 1 {
				t.Errorf("%q: %+v, want demo dropped", pin, result)
			}
			continue
		}
		if _, listed := byName(result)["demo@"+want]; !listed || result.Dropped != 0 {
			t.Errorf("%q: %+v, want demo %s", pin, result, want)
		}
	}
	// A string entry is written as `demo=={value}`, so its value has no operator of its own.
	for _, value := range []string{"=1.7.1", " 1.7.1", "==1.7.1"} {
		result := parsePipenv([]byte(pipfileLock(`"pipfile-spec": 6, `, `, "default": {"demo": "`+value+`"}`)))
		if len(result.Entries) != 0 || result.Dropped != 1 {
			t.Errorf("string %q: %+v, want demo dropped", value, result)
		}
	}
}

// TestPipenvRawExpansionHost: pipenv expands a source URL's variables without encoding them where
// Python's `urlsplit` raises, so one may name another host, and the host is withheld and counted.
// Where `urlsplit` reads the URL, or the URL has no variable, the host as written is the one used.
func TestPipenvRawExpansionHost(t *testing.T) {
	for location, want := range map[string]string{
		"https://a$BAR]@pypi.org/simple":          "",
		"https://[user]:${PASS}@pypi.org/simple":  "",
		"https://a\u2100$BAR@pypi.org/simple":     "",
		"https://a\uff20$BAR@pypi.org/simple":     "",
		"https://${USER}:${PASS}@pypi.org/simple": "pypi.org",
		"https://$USER@pypi.org/simple":           "pypi.org",
		"https://user:pass]@pypi.org/simple":      "pypi.org",
		"https://a\u2100@pypi.org/simple":         "pypi.org",
	} {
		result := parsePipenv([]byte(`{"_meta": {"hash": {}, "requires": {}, "pipfile-spec": 6, "sources": [` +
			`{"name": "corp", "url": "` + location + `"}]}, "default": {"demo": {"version": "==1.0"}}}`))
		found, listed := byName(result)["demo@1.0"]
		if !listed || found.Kind != kindRemote || found.Host != want || result.DroppedValues != 1 {
			t.Errorf("%s: %+v, want kind remote, host %q and one value counted", location, result, want)
		}
	}
}
