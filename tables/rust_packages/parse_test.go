package rust_packages

import (
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"
)

// parseText parses a Cargo.lock given as text.
func parseText(text string) parseResult { return parseCargo([]byte(text)) }

// entryNamed returns the listed entry with a name, and reports whether there is one.
func entryNamed(result parseResult, name string) (lockEntry, bool) {
	for _, entry := range result.Entries {
		if entry.Name == name {
			return entry, true
		}
	}
	return lockEntry{}, false
}

// TestFormatVersions: version 3 and 4 are read as declared, any other number Cargo 0.101.0 does
// not read on its stable channel is unsupported, and a value Cargo cannot deserialize as an
// unsigned 32-bit number is malformed.
func TestFormatVersions(t *testing.T) {
	body := registryPackage("idna", "1.0.3")
	for declared, want := range map[string]string{
		"3": "read", "4": "read", "0x4": "read", "1": "unsupported", "2": "unsupported",
		"5": "unsupported", "7": "unsupported", "4294967295": "unsupported", "-1": "malformed",
		"4294967296": "malformed", "4.0": "malformed", `"4"`: "malformed", "true": "malformed",
	} {
		result := parseText("version = " + declared + "\n\n" + body)
		got := "read"
		switch {
		case result.Malformed:
			got = "malformed"
		case result.Unsupported:
			got = "unsupported"
		}
		if got != want {
			t.Errorf("version = %s: %s, want %s", declared, got, want)
		}
		if got == "read" {
			entry, _ := entryNamed(result, "idna")
			if entry.LockfileVersion != "4" && entry.LockfileVersion != "3" {
				t.Errorf("version = %s: lockfile_version %q", declared, entry.LockfileVersion)
			}
		}
	}
}

// TestSources: each source kind Cargo writes is read as a kind and a host, and a package with no
// source is local.
func TestSources(t *testing.T) {
	commit := strings.Repeat("c", 40)
	for source, want := range map[string][2]string{
		cratesIO:                          {kindRemote, "github.com"},
		"sparse+https://index.crates.io/": {kindRemote, "index.crates.io"},
		"sparse+https://crates.corp.example.com:8443/api/":     {kindRemote, "crates.corp.example.com:8443"},
		"git+https://github.com/o/r#" + commit:                 {kindGit, "github.com"},
		"git+https://github.com/o/r?branch=main#" + commit:     {kindGit, "github.com"},
		"git+https://github.com/o/r?tag=v1.0.0#" + commit:      {kindGit, "github.com"},
		"git+https://github.com/o/r?rev=abc123#" + commit:      {kindGit, "github.com"},
		"git+ssh://git@git.corp.example.com/o/r.git#" + commit: {kindGit, "git.corp.example.com"},
		"git+file:///srv/repos/r#" + commit:                    {kindGit, ""},
		"registry+file:///srv/index":                           {kindLocal, ""},
		"path+file:///home/alice/crates/demo":                  {kindLocal, ""},
	} {
		result := parseText(cargoLock("[[package]]\nname = \"demo\"\nversion = \"1.0.0\"\nsource = " +
			strconv.Quote(source) + "\n"))
		entry, found := entryNamed(result, "demo")
		if !found || entry.Kind != want[0] || entry.Host != want[1] || result.DroppedValues != 0 ||
			result.Unchecked != 0 {
			t.Errorf("%s: %+v, want %v", source, result, want)
		}
	}
	result := parseText(cargoLock(appPackage, registryPackage("idna", "1.0.3")))
	if entry, _ := entryNamed(result, "app"); entry.Kind != kindLocal || entry.Host != "" {
		t.Errorf("a package with no source = %+v, want local", entry)
	}
}

// TestSourcesCargoRefuses: a source with no `+`, a kind Cargo does not read, or no URL scheme
// where rust-url needs one makes the file malformed, as does such a source in a dependency edge,
// a `[replace]` target or a `[metadata]` key, and an edge whose third part is not in parentheses.
func TestSourcesCargoRefuses(t *testing.T) {
	for _, source := range []string{"https://github.com/o/r", "hg+https://example.com/r",
		"registry+github.com/rust-lang/crates.io-index", "registry+", "sparse+index", ""} {
		result := parseText(cargoLock("[[package]]\nname = \"demo\"\nversion = \"1.0.0\"\nsource = " +
			strconv.Quote(source) + "\n"))
		if !result.Malformed {
			t.Errorf("%q: %+v, want malformed", source, result)
		}
	}
	for name, edge := range map[string]string{
		"a bare third part": "demo 1.0.0 registry+https://x/", "an unclosed source": "demo 1.0.0 (registry+https://x/",
		"a refused source": "demo 1.0.0 (nope)", "empty parentheses": "demo 1.0.0 ()",
	} {
		result := parseText(cargoLock(registryPackage("demo", "1.0.0"),
			"[[package]]\nname = \"app\"\nversion = \"0.1.0\"\ndependencies = ["+strconv.Quote(edge)+"]\n"))
		if !result.Malformed {
			t.Errorf("%s: %+v, want malformed", name, result)
		}
	}
	result := parseText("[metadata]\n\"checksum demo 1.0.0 (nope)\" = \"x\"\n\n" + registryPackage("demo", "1.0.0"))
	if !result.Malformed {
		t.Errorf("a refused metadata key: %+v, want malformed", result)
	}
}

// TestSourceChecks: a password, a user other than git, a credential or an unexplained query is a
// dropped value with the host still reported, and a URL outside the allowlist is listed with no
// host and counted as unchecked.
func TestSourceChecks(t *testing.T) {
	commit := strings.Repeat("c", 40)
	for source, want := range map[string]struct {
		host               string
		dropped, unchecked int
	}{
		"git+https://user:secret@git.corp.example.com/o/r#" + commit:    {"git.corp.example.com", 1, 0},
		"git+https://alice@git.corp.example.com/o/r#" + commit:          {"git.corp.example.com", 1, 0},
		"git+https://git.corp.example.com/o/r?token=x#" + commit:        {"git.corp.example.com", 1, 0},
		"git+https://git.corp.example.com/o/r?branch=a&lfs=x#" + commit: {"git.corp.example.com", 1, 0},
		"registry+https://GitHub.com/rust-lang/crates.io-index":         {"", 0, 1},
		"registry+https://example.com/index?token=x":                    {"", 0, 1},
		"git+https://example.com:443/o/r#" + commit:                     {"", 0, 1},
		"git+https://xn--bcher-kva.example/o/r#" + commit:               {"", 0, 1},
		"git+git://example.com/o/r#" + commit:                           {"", 0, 1},
		"registry+https://example.com/a/../index":                       {"", 0, 1},
		"path+https://example.com/x":                                    {"", 0, 1},
	} {
		result := parseText(cargoLock("[[package]]\nname = \"demo\"\nversion = \"1.0.0\"\nsource = " +
			strconv.Quote(source) + "\n"))
		entry, found := entryNamed(result, "demo")
		if !found || entry.Host != want.host || result.DroppedValues != want.dropped ||
			result.Unchecked != want.unchecked {
			t.Errorf("%s: %+v, want host %q, %d dropped, %d unchecked", source, result, want.host,
				want.dropped, want.unchecked)
		}
	}
}

// TestRecordsCargoRefuses: a structure, a duplicate or a version Cargo refuses makes the file
// malformed, and a package with no source and a version Cargo refuses is dropped, as Cargo skips
// it when the workspace no longer has it and refuses the file otherwise.
func TestRecordsCargoRefuses(t *testing.T) {
	demo := "[[package]]\nname = \"demo\"\nversion = \"1.0.0\"\n"
	for name, text := range map[string]string{
		"no name":                          cargoLock("[[package]]\nversion = \"1.0.0\"\n"),
		"no version":                       cargoLock("[[package]]\nname = \"demo\"\n"),
		"a numeric name":                   cargoLock("[[package]]\nname = 1\nversion = \"1.0.0\"\n"),
		"a numeric checksum":               cargoLock(demo + "checksum = 1\n"),
		"dependencies of numbers":          cargoLock(demo + "dependencies = [1]\n"),
		"a dependency string":              cargoLock(demo + "dependencies = \"idna\"\n"),
		"package as a table":               "version = 4\n[package]\nname = \"demo\"\nversion = \"1.0.0\"\n",
		"root as a string":                 "root = \"demo\"\n",
		"a duplicate":                      cargoLock(registryPackage("idna", "1.0.3"), registryPackage("idna", "1.0.3")),
		"a duplicate path package":         cargoLock(demo, "\n"+demo),
		"a registry version Cargo refuses": cargoLock(registryPackage("idna", "1.0")),
		"a leading zero":                   cargoLock(registryPackage("idna", "01.0.0")),
		"a number past 64 bits":            cargoLock(registryPackage("idna", "18446744073709551616.0.0")),
		"a replaced package with dependencies": cargoLock(strings.Replace(registryPackage("idna", "1.0.3"),
			"\n\n", "\nreplace = \"other\"\ndependencies = []\n\n", 1)),
		"metadata of a number":      "[metadata]\nx = 1\n\n" + demo,
		"metadata as a string":      "metadata = \"x\"\n\n" + demo,
		"a patch with no unused":    cargoLock(demo) + "\n[patch]\n",
		"an unused patch version":   cargoLock(demo) + "\n[[patch.unused]]\nname = \"p\"\nversion = \"1\"\nsource = \"" + cratesIO + "\"\n",
		"an unused patch structure": cargoLock(demo) + "\n[[patch.unused]]\nname = \"p\"\n",
		"not UTF-8":                 cargoLock(demo) + "# \xff\n",
	} {
		if result := parseText(text); !result.Malformed {
			t.Errorf("%s: %+v, want malformed", name, result)
		}
	}
	result := parseText(cargoLock(registryPackage("idna", "1.0.3"),
		"[[package]]\nname = \"demo\"\nversion = \"1.0\"\n\n",
		cargoLock()[0:0]+"[[patch.unused]]\nname = \"p\"\nversion = \"1\"\n"))
	if result.Malformed || result.Dropped != 1 || len(result.Entries) != 1 {
		t.Errorf("a path package with a version Cargo refuses: %+v, want it dropped", result)
	}
	result = parseText(cargoLock(registryPackage("idna", "1.0.3"), registryPackage("idna", "1.0.3+build"),
		strings.Replace(registryPackage("idna", "1.0.3"), cratesIO, "sparse+https://index.crates.io/", 1),
		"[[package]]\nname = \"extra\"\nversion = \"1.0.0\"\nfuture = \"a key Cargo ignores\"\n"))
	if result.Malformed || len(result.Entries) != 4 {
		t.Errorf("records that differ by version or source: %+v, want four entries", result)
	}
}

// TestReplacedPackagesAreDropped: a package a `[replace]` table replaces is not listed and is
// counted, and its replacement is listed as a package of its own.
func TestReplacedPackagesAreDropped(t *testing.T) {
	result := parseText(cargoLock(strings.Replace(registryPackage("idna", "1.0.3"), "checksum = \""+
		testChecksum+"\"\n", "replace = \"idna 1.0.3 (git+https://github.com/o/idna#"+strings.Repeat("a", 40)+")\"\n", 1),
		"[[package]]\nname = \"idna\"\nversion = \"1.0.3\"\nsource = \"git+https://github.com/o/idna#"+
			strings.Repeat("a", 40)+"\"\n"))
	if result.Malformed || result.Dropped != 1 || len(result.Entries) != 1 || result.Entries[0].Kind != kindGit {
		t.Errorf("result = %+v, want the git replacement listed and the replaced package dropped", result)
	}
}

// TestUndeclaredFormats: a file with no version is format 2 when a package with a source has a
// checksum, a dependency edge with no version names a package Cargo keeps, or an edge with a
// version and no source names exactly one package from a registry or git, format 1 when nothing
// does, and neither when only a reading of the packages with no source decides it.
func TestUndeclaredFormats(t *testing.T) {
	plain := strings.Replace(registryPackage("idna", "1.0.3"), "checksum = \""+testChecksum+"\"\n", "", 1)
	six := strings.Replace(registryPackage("six", "1.16.0"), "checksum = \""+testChecksum+"\"\n", "", 1)
	app := func(edges ...string) string {
		quoted := make([]string, 0, len(edges))
		for _, edge := range edges {
			quoted = append(quoted, strconv.Quote(edge))
		}
		return "[[package]]\nname = \"app\"\nversion = \"0.1.0\"\ndependencies = [" +
			strings.Join(quoted, ", ") + "]\n\n"
	}
	sixWithEdge := func(edge string) string {
		return strings.Replace(six, "\n\n", "\ndependencies = ["+strconv.Quote(edge)+"]\n\n", 1)
	}
	for name, testCase := range map[string]struct {
		text, want string
	}{
		"a format 1 file":                {plain + six + app("idna 1.0.3 ("+cratesIO+")") + "\n", "1"},
		"a registry checksum":            {registryPackage("idna", "1.0.3") + six + "\n", "2"},
		"a path package's checksum only": {plain + six + "[[package]]\nname = \"app\"\nversion = \"0.1.0\"\nchecksum = \"x\"\n\n", ""},
		"a short edge from a registry package to a registry package": {plain + sixWithEdge("idna") + "\n", "2"},
		"a short edge from a path package":                           {plain + six + app("idna") + "\n", ""},
		"a versioned edge from a registry package":                   {plain + sixWithEdge("idna 1.0.3") + "\n", "2"},
		"a versioned edge to a path package": {plain + strings.Replace(six, "\n\n",
			"\ndependencies = [\"app 0.1.0\"]\n\n", 1) + app() + "\n", "1"},
		"a short edge to a path package only": {plain + strings.Replace(six, "\n\n",
			"\ndependencies = [\"app\"]\n\n", 1) + app() + "\n", ""},
		"one registry package and one newline":  {strings.TrimSuffix(plain, "\n"), "2"},
		"one registry package and two newlines": {plain + "\n", "1"},
		"one path package and one newline":      {strings.TrimSuffix(app(), "\n"), ""},
		"two registry packages and one newline": {plain + strings.TrimSuffix(six, "\n"), "1"},
	} {
		result := parseText(testCase.text)
		if result.Malformed || len(result.Entries) == 0 {
			t.Errorf("%s: %+v", name, result)
			continue
		}
		if got := result.Entries[0].LockfileVersion; got != testCase.want {
			t.Errorf("%s: lockfile_version %q, want %q", name, got, testCase.want)
		}
	}
}

// TestMetadataChecksums: a format 1 file keeps the `[metadata]` checksum of the key that names
// each package, `<none>` is no checksum, and a file with checksums there that Cargo reads as
// format 2 or later keeps none, while one whose format depends on the workspace reports no
// checksum and NULL for whether it has one.
func TestMetadataChecksums(t *testing.T) {
	plain := func(name, version string) string {
		return strings.Replace(registryPackage(name, version), "checksum = \""+testChecksum+"\"\n", "", 1)
	}
	other := strings.Repeat("b", 64)
	metadata := "[metadata]\n\"checksum idna 1.0.3 (" + cratesIO + ")\" = \"" + testChecksum + "\"\n" +
		"\"checksum six 1.16.0 (registry+https://github.com/rust-lang/crates.io-index/)\" = \"<none>\"\n" +
		"\"checksum gone 1.0.0 (" + cratesIO + ")\" = \"" + other + "\"\n" +
		"\"other\" = \"preserved\"\n"
	result := parseText(plain("idna", "1.0.3") + plain("six", "1.16.0") + metadata)
	idna, _ := entryNamed(result, "idna")
	six, _ := entryNamed(result, "six")
	if result.ChecksumsIgnored || idna.LockfileVersion != "1" || !idna.ChecksumRecorded ||
		idna.Checksum != testChecksum || six.ChecksumRecorded || six.ChecksumUnknown {
		t.Errorf("format 1: %+v", result)
	}

	result = parseText(registryPackage("idna", "1.0.3") + plain("six", "1.16.0") + metadata)
	idna, _ = entryNamed(result, "idna")
	if !result.ChecksumsIgnored || idna.LockfileVersion != "2" || idna.ChecksumRecorded || idna.ChecksumUnknown {
		t.Errorf("format 2 with metadata: %+v, want every checksum discarded", result)
	}
	result = parseText("version = 3\n" + metadata + "\n" + registryPackage("idna", "1.0.3"))
	if idna, _ = entryNamed(result, "idna"); !result.ChecksumsIgnored || idna.ChecksumRecorded || idna.ChecksumUnknown {
		t.Errorf("format 3 with metadata: %+v, want every checksum discarded", result)
	}
	result = parseText(plain("idna", "1.0.3") + plain("six", "1.16.0") +
		"[[package]]\nname = \"app\"\nversion = \"0.1.0\"\ndependencies = [\"idna\"]\n\n" + metadata)
	if idna, _ = entryNamed(result, "idna"); !result.ChecksumsIgnored || !idna.ChecksumUnknown || idna.LockfileVersion != "" {
		t.Errorf("a format that depends on the workspace: %+v, want checksums unknown", result)
	}
	// A key with no source names a path package when the workspace has it, and nothing otherwise.
	result = parseText(plain("idna", "1.0.3") + "[[package]]\nname = \"app\"\nversion = \"0.1.0\"\n\n" +
		"[metadata]\n\"checksum app 0.1.0\" = \"" + testChecksum + "\"\n\n")
	if idna, _ = entryNamed(result, "idna"); !result.ChecksumsIgnored || !idna.ChecksumUnknown || idna.LockfileVersion != "1" {
		t.Errorf("a key with no source: %+v, want checksums unknown", result)
	}
	// A key with a version and no source that names one registry package makes the file format 2.
	result = parseText(plain("idna", "1.0.3") + "[metadata]\n\"checksum idna 1.0.3\" = \"" + testChecksum + "\"\n")
	if idna, _ = entryNamed(result, "idna"); !result.ChecksumsIgnored || idna.ChecksumUnknown || idna.LockfileVersion != "2" {
		t.Errorf("a short key: %+v, want every checksum discarded", result)
	}
}

// TestChecksumChecks: a checksum that is not a lowercase SHA-256 digest is a dropped value, with
// checksum_recorded still set.
func TestChecksumChecks(t *testing.T) {
	for _, checksum := range []string{strings.ToUpper(testChecksum), "abc", "", testChecksum + "0"} {
		result := parseText(cargoLock(strings.Replace(registryPackage("idna", "1.0.3"), testChecksum, checksum, 1)))
		entry, _ := entryNamed(result, "idna")
		if result.DroppedValues != 1 || !entry.ChecksumRecorded || entry.Checksum != "" {
			t.Errorf("%q: %+v, want a dropped checksum", checksum, result)
		}
	}
}

// TestRootTable: the `[root]` table of the earliest format 1 files is a package.
func TestRootTable(t *testing.T) {
	result := parseText("[root]\nname = \"app\"\nversion = \"0.1.0\"\ndependencies = [\n \"idna 1.0.3 (" +
		cratesIO + ")\",\n]\n\n" + strings.Replace(registryPackage("idna", "1.0.3"), "checksum = \""+testChecksum+"\"\n", "", 1))
	if _, found := entryNamed(result, "app"); !found || len(result.Entries) != 2 || result.Entries[0].LockfileVersion != "1" {
		t.Errorf("result = %+v, want the root and idna in format 1", result)
	}
}

// TestRecordAndEntryCaps: past the record cap nothing more is read, and past the entry cap
// nothing more is listed, and both are reported as truncated.
func TestRecordAndEntryCaps(t *testing.T) {
	var built strings.Builder
	built.WriteString("version = 4\n")
	for index := range maxEntriesPerFile + 5 {
		built.WriteString(registryPackage("p"+strconv.Itoa(index), "1.0.0"))
	}
	result := parseText(built.String())
	if !result.Truncated || result.RecordCapReached || len(result.Entries) != maxEntriesPerFile {
		t.Errorf("entry cap: %d entries, truncated %v", len(result.Entries), result.Truncated)
	}
	built.Reset()
	built.WriteString("version = 4\n")
	for index := range maxRecordsPerFile + 1 {
		built.WriteString("[[package]]\nname = \"p" + strconv.Itoa(index) + "\"\nversion = \"x\"\n")
	}
	result = parseText(built.String())
	if !result.Truncated || !result.RecordCapReached || result.Dropped != maxRecordsPerFile {
		t.Errorf("record cap: dropped %d, truncated %v, record cap %v", result.Dropped,
			result.Truncated, result.RecordCapReached)
	}
}

// TestTOMLRefusals: a file that is not TOML is malformed with its line, a number past the
// decoder's range is unreadable, and a file past a pre-scan limit is past the limit, never
// malformed.
func TestTOMLRefusals(t *testing.T) {
	if result := parseText("version = 4\n\n[[package]\n"); !result.Malformed || result.ErrorLine < 3 {
		t.Errorf("not TOML: %+v", result)
	}
	if result := parseText("version = 4\nx = 99999999999999999999\n"); !result.NumberUnreadable {
		t.Errorf("a number past int64: %+v", result)
	}
	for name, testCase := range map[string]struct {
		text  string
		limit int
	}{
		"deep":     {"x = " + strings.Repeat("[", maxTOMLDepth+1) + strings.Repeat("]", maxTOMLDepth+1), maxTOMLDepth},
		"dotted":   {"a" + strings.Repeat(".a", maxTOMLKeyDots+1) + " = 1\n", maxTOMLKeyDots},
		"too many": {"x = [" + strings.Repeat("1,", maxTOMLValues) + "1]\n", maxTOMLValues},
	} {
		result := parseText("version = 4\n" + testCase.text)
		if !result.TooManyValues || result.ValueLimit != testCase.limit || result.Malformed {
			t.Errorf("%s: %+v, want the limit %d", name, result, testCase.limit)
		}
	}
	if result := parseText("\xEF\xBB\xBF[[package]]\nname = \"demo\"\nversion = \"1.0.0\"\n"); result.Malformed ||
		len(result.Entries) != 1 {
		t.Errorf("a byte order mark: %+v, want it read past", result)
	}
}

// TestGitReferences: a git source's reference is the last branch, ref, rev or tag pair in the
// order written, and two sources Cargo compares as one have one key.
func TestGitReferences(t *testing.T) {
	for query, want := range map[string]string{
		"": "", "branch=a": "branch=a", "ref=a": "branch=a", "tag=v1&branch=b": "branch=b",
		"branch=b&tag=v1": "tag=v1", "rev=x&other=y": "rev=x", "branch=a%2Fb": "branch=a/b",
	} {
		if got := gitReference(query); got != want {
			t.Errorf("%q: %q, want %q", query, got, want)
		}
	}
	same := [][2]string{
		{"git+https://github.com/O/R.git?branch=a#1", "git+https://github.com/o/r/?branch=a#2"},
		{"registry+https://example.com/index/", "registry+https://example.com/index"},
	}
	for _, pair := range same {
		if first, second := readSource(pair[0]), readSource(pair[1]); first.Key == "" || first.Key != second.Key {
			t.Errorf("%q and %q: keys %q and %q, want one", pair[0], pair[1], first.Key, second.Key)
		}
	}
	if readSource("git+https://github.com/o/r?branch=a").Key == readSource("git+https://github.com/o/r?tag=a").Key ||
		readSource("sparse+https://example.com/index/").Key == readSource("registry+https://example.com/index/").Key {
		t.Error("two sources Cargo tells apart have one key")
	}
}

// maxTestTime bounds how long one parse in these tests may take, so a quadratic case fails here
// rather than on a host.
const maxTestTime = time.Minute

// allocatedBy reports the bytes a parse allocates.
func allocatedBy(data []byte) (parseResult, uint64) {
	runtime.GC()
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	result := parseCargo(data)
	runtime.ReadMemStats(&after)
	return result, after.TotalAlloc - before.TotalAlloc
}

// TestTOMLDecodeIsBounded: a lock file just under the value cap and the decode estimate, made of
// the values and paths that cost the decoder most, allocates at most the estimate's cap, and the
// record and entry caps bound what is listed from it. python_project_packages tests the estimate
// itself against random documents, as it is the same function.
func TestTOMLDecodeIsBounded(t *testing.T) {
	if raceEnabled {
		t.Skip("the race detector allocates for itself")
	}
	number := strconv.Itoa
	header := "version = 4\n"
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
	repeated := func(above string, item func(int) string, after string, perValues int) func() string {
		return func() string {
			return fit(func(count int) string {
				var built strings.Builder
				built.WriteString(header + above)
				for index := range count {
					built.WriteString(item(index))
				}
				return built.String() + after
			}, perValues)
		}
	}
	path := strings.Repeat(".a", maxTOMLKeyDots)
	for name, build := range map[string]func() string{
		"distinct keys": repeated("", func(index int) string { return "k" + number(index) + " = 1\n" }, "", 2),
		"dotted keys": repeated("", func(index int) string { return "k" + number(index) + path + " = 1\n" },
			"", maxTOMLKeyDots+1),
		"dotted headers": repeated("", func(index int) string { return "[k" + number(index) + path + "]\n" },
			"", maxTOMLKeyDots+1),
		"keys under a long table name": repeated("["+strings.Repeat("a", 1<<18)+"]\n",
			func(index int) string { return "k" + number(index) + " = 1\n" }, "", 2),
		"floats in an array": repeated("x = [", func(int) string { return "-1.5e-300, " }, "]\n", 2),
		"package records": repeated("", func(index int) string {
			return "[[package]]\nname = \"p" + number(index) + "\"\nversion = \"1.0.0\"\nsource = \"" + cratesIO +
				"\"\ndependencies = [\"a\", \"b\"]\n"
		}, "", 8),
	} {
		data := []byte(build())
		start := time.Now()
		result, allocated := allocatedBy(data)
		t.Logf("%s: %d bytes, %.1f MiB allocated, %v", name, len(data), float64(allocated)/(1<<20),
			time.Since(start))
		if result.TooManyValues || result.Malformed || result.Unsupported {
			t.Errorf("%s: %+v, want it decoded just under the cap", name, result)
		}
		if allocated > maxTOMLDecodeBytes {
			t.Errorf("%s: allocated %d bytes, want at most %d", name, allocated, maxTOMLDecodeBytes)
		}
		if elapsed := time.Since(start); elapsed > maxTestTime {
			t.Errorf("%s: took %v, want at most %v", name, elapsed, maxTestTime)
		}
		if name == "package records" && (!result.Truncated || len(result.Entries) != maxEntriesPerFile) {
			t.Errorf("package records: %d entries, truncated %v, want the entry cap", len(result.Entries),
				result.Truncated)
		}
	}
}
