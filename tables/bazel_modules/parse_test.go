package bazel_modules

import (
	"fmt"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"testing"
)

const (
	sumA = "7cd0312e064fde87c8d1cd79ba06c876bd23630c83466e9500321be55c96ace2"
	sumB = "70390338f7a5106231d20620712f7cccb659cd0e9d073d1991c038eb9fc57589"
)

// lockWith is a lock file with the given version, registryFileHashes members and
// selectedYankedVersions members.
func lockWith(version, hashes, yanked string) string {
	return `{
  "lockFileVersion": ` + version + `,
  "registryFileHashes": {` + hashes + `},
  "selectedYankedVersions": {` + yanked + `},
  "moduleExtensions": {}
}
`
}

// summary is "<name>@<version> selected yanked host module source" for each entry.
func summary(result lockResult) []string {
	var out []string
	for _, entry := range result.Entries {
		out = append(out, fmt.Sprintf("%s@%s %v %s %s %s %s", entry.Name, entry.Version, entry.Selected,
			entry.Yanked, entry.RegistryHost, entry.ModuleFileSHA256, entry.SourceJSONSHA256))
	}
	return out
}

// TestParseLock: a version with a source.json hash is selected, one with only a MODULE.bazel hash
// is not, a not found file has no hash, bazel_registry.json is no module, and a yanked version
// that the project allows is marked.
func TestParseLock(t *testing.T) {
	result := parseLock([]byte(lockWith("28", `
    "https://bcr.bazel.build/bazel_registry.json": "`+sumA+`",
    "https://bcr.bazel.build/modules/abseil-cpp/20210324.2/MODULE.bazel": "`+sumA+`",
    "https://bcr.bazel.build/modules/abseil-cpp/20211102.0/MODULE.bazel": "`+sumA+`",
    "https://bcr.bazel.build/modules/abseil-cpp/20211102.0/source.json": "`+sumB+`",
    "https://corp.example.com:8443/registry/modules/zlib/1.3.1.bcr.3/MODULE.bazel": "not found",
    "https://corp.example.com:8443/registry/modules/zlib/1.3.1.bcr.3/source.json": "`+sumB+`"`,
		`"zlib@1.3.1.bcr.3+build": "CVE"`)))
	want := []string{
		"abseil-cpp@20210324.2 false  bcr.bazel.build " + sumA + " ",
		"abseil-cpp@20211102.0 true 0 bcr.bazel.build " + sumA + " " + sumB,
		"zlib@1.3.1.bcr.3 true 1 corp.example.com:8443  " + sumB,
	}
	if got := summary(result); strings.Join(got, "\n") != strings.Join(want, "\n") || result.Dropped != 0 ||
		result.Version != 28 {
		t.Errorf("got %+v\n%s", result, strings.Join(got, "\n"))
	}
}

// TestParseLockMalformed: what Bazel refuses, and what is not strict JSON or has no version both
// readers take, lists nothing.
func TestParseLockMalformed(t *testing.T) {
	for name, text := range map[string]string{
		"not json":         `{"lockFileVersion": 11,`,
		"array":            `[]`,
		"no version":       `{"registryFileHashes": {}}`,
		"space before :":   `{"lockFileVersion" : 11}`,
		"string version":   `{"lockFileVersion": "11"}`,
		"version too big":  `{"lockFileVersion": 99999999999}`,
		"fraction":         `{"lockFileVersion": 28.5}`,
		"long past int":    `{"x": {"lockFileVersion": 28}, "lockFileVersion": 2147483648}`,
		"past double":      `{"x": {"lockFileVersion": 28}, "lockFileVersion": 1e400}`,
		"object version":   `{"x": {"lockFileVersion": 28}, "lockFileVersion": {}}`,
		"boolean version":  `{"x": {"lockFileVersion": 28}, "lockFileVersion": true}`,
		"comment":          "// c\n" + lockWith("11", "", ""),
		"bad hash":         lockWith("11", `"https://r/modules/a/1/MODULE.bazel": "abc"`, ""),
		"null hash":        lockWith("11", `"https://r/modules/a/1/MODULE.bazel": null`, ""),
		"repeated key":     lockWith("11", `"https://r/modules/a/1/MODULE.bazel": "not found", "https://r/modules/a/1/MODULE.bazel": "not found"`, ""),
		"hashes not map":   `{"lockFileVersion": 11, "registryFileHashes": "x"}`,
		"yanked not map":   `{"lockFileVersion": 11, "selectedYankedVersions": true}`,
		"yanked no @":      lockWith("11", "", `"a": "x"`),
		"yanked bad":       lockWith("11", "", `"a@1..0": "x"`),
		"yanked repeated":  lockWith("11", "", `"<root>": "x", "@_": "y"`),
		"yanked build v13": lockWith("13", "", `"a@1.0": "x", "a@1.0+b": "y"`),
		"yanked object":    lockWith("11", "", `"a@1.0": {}`),
	} {
		if result := parseLock([]byte(text)); !result.Malformed || len(result.Entries) != 0 {
			t.Errorf("%s: %+v", name, result)
		}
	}
}

// TestParseLockVersionFormsNotModeled: a top-level lockFileVersion that Gson's nextInt reads, or
// can read, in other digits than the first match of Bazel's pattern, or none, which Bazel never
// compares with that match, lists nothing, with bazel_lockfile_not_modeled.
func TestParseLockVersionFormsNotModeled(t *testing.T) {
	hashes := `"registryFileHashes": {"https://r.example.com/modules/a/1.0/source.json": "not found"}`
	for name, text := range map[string]string{
		"zero fraction":       `{"lockFileVersion": 28.0, ` + hashes + `}`,
		"exponent":            `{"lockFileVersion": 28E+0, ` + hashes + `}`,
		"nested first, other": `{"x": {"lockFileVersion": 28}, "lockFileVersion": 11, ` + hashes + `}`,
		"nested first, none":  `{"x": {"lockFileVersion": 28}, ` + hashes + `}`,
		"nested first, null":  `{"x": {"lockFileVersion": 28}, "lockFileVersion": null, ` + hashes + `}`,
		"nested first, text":  `{"x": {"lockFileVersion": 28}, "lockFileVersion": "28", ` + hashes + `}`,
	} {
		result := parseLock([]byte(text))
		if !result.NotModeled || result.Malformed || len(result.Entries) != 0 || result.Version != 28 {
			t.Errorf("%s: %+v", name, result)
		}
	}
}

// TestParseLockFirstMatchUnsupported: a first match of Bazel's pattern this table does not read is
// unsupported whatever the top-level lockFileVersion, as Bazel 7.2.0 to 10.0.0rc5 ignore the file
// before Gson reads it.
func TestParseLockFirstMatchUnsupported(t *testing.T) {
	for name, text := range map[string]string{
		"fraction":     `{"lockFileVersion": 5.5}`,
		"nested first": `{"x": {"lockFileVersion": 5}, "lockFileVersion": 28}`,
	} {
		if result := parseLock([]byte(text)); !result.Unsupported || result.Malformed || result.Version != 5 {
			t.Errorf("%s: %+v", name, result)
		}
	}
}

// TestParseLockArrayMapsNotModeled: registryFileHashes or selectedYankedVersions written as an
// array, which Gson's map adapter reads as [key, value] pairs and Bazel never writes, lists
// nothing, with bazel_lockfile_not_modeled.
func TestParseLockArrayMapsNotModeled(t *testing.T) {
	source := `"https://r.example.com/modules/a/1.0/source.json": "not found"`
	for name, text := range map[string]string{
		"hashes pairs": `{"lockFileVersion": 28, "registryFileHashes": [` +
			`["https://r.example.com/modules/a/1.0/source.json", "not found"]]}`,
		"hashes empty": `{"lockFileVersion": 11, "registryFileHashes": []}`,
		"yanked pairs": `{"lockFileVersion": 28, "registryFileHashes": {` + source +
			`}, "selectedYankedVersions": [["a@1.0", "CVE"]]}`,
		"yanked empty": `{"lockFileVersion": 28, "registryFileHashes": {` + source +
			`}, "selectedYankedVersions": [ ]}`,
	} {
		result := parseLock([]byte(text))
		if !result.NotModeled || result.Malformed || len(result.Entries) != 0 || result.Version == 0 {
			t.Errorf("%s: %+v", name, result)
		}
	}
}

// TestParseLockYankedOtherRegistry: a version selectedYankedVersions lists has yanked NULL in a
// registry it was not selected from, as the map lists only selected versions.
func TestParseLockYankedOtherRegistry(t *testing.T) {
	result := parseLock([]byte(lockWith("28", `
    "https://reg.corp.example.com/modules/foo/1.0.0/MODULE.bazel": "not found",
    "https://bcr.bazel.build/modules/foo/1.0.0/MODULE.bazel": "`+sumA+`",
    "https://bcr.bazel.build/modules/foo/1.0.0/source.json": "`+sumA+`"`, `"foo@1.0.0": "CVE-2026-0001"`)))
	want := []string{"foo@1.0.0 true 1 bcr.bazel.build " + sumA + " " + sumA, "foo@1.0.0 false  reg.corp.example.com  "}
	if got := summary(result); strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Errorf("rows\n%s", strings.Join(got, "\n"))
	}
}

// TestParseLockNullMaps: a null registryFileHashes or selectedYankedVersions is an empty map, as
// BazelLockFileValue's type adapter skips a null member and its builder sets an empty map.
func TestParseLockNullMaps(t *testing.T) {
	hashes := `"https://bcr.bazel.build/modules/zlib/1.3.1/source.json": "` + sumA + `"`
	result := parseLock([]byte(`{"lockFileVersion": 28, "registryFileHashes": {` + hashes +
		`}, "selectedYankedVersions": null, "moduleExtensions": null, "facts": null, "factsVersions": null}`))
	if got := summary(result); result.Malformed || result.NotModeled || len(got) != 1 ||
		got[0] != "zlib@1.3.1 true 0 bcr.bazel.build  "+sumA {
		t.Errorf("null yanked: %+v", result)
	}
	result = parseLock([]byte(`{"lockFileVersion": 11, "registryFileHashes": null, "moduleExtensions": {}}`))
	if result.Malformed || result.NotModeled || len(result.Entries) != 0 {
		t.Errorf("null hashes: %+v", result)
	}
}

// TestParseLockVersions: 11 to 28, 30 and 31 are read, anything else is unsupported.
func TestParseLockVersions(t *testing.T) {
	for version, unsupported := range map[string]bool{"6": true, "10": true, "11": false, "16": false,
		"28": false, "29": true, "30": false, "31": false, "32": true} {
		if result := parseLock([]byte(lockWith(version, "", ""))); result.Unsupported != unsupported ||
			result.Malformed {
			t.Errorf("%s: %+v", version, result)
		}
	}
}

// TestParseLockDroppedValues: a key outside the module file forms, a name outside
// VALID_MODULE_NAME, a version outside Version, an uppercase hash and an unread registry host are
// counted, and a second @ in a yanked key leaves yanked undecided.
func TestParseLockDroppedValues(t *testing.T) {
	result := parseLock([]byte(lockWith("11", `
    "https://r.example.com/modules/a/metadata.json": "not found",
    "https://r.example.com/modules/Upper/1.0/MODULE.bazel": "not found",
    "https://r.example.com/modules/b/1..0/MODULE.bazel": "not found",
    "https://r.example.com/modules/c/99999999999999999999999/MODULE.bazel": "not found",
    "https://r.example.com/x/d/1.0/MODULE.bazel": "not found",
    "https://r.example.com/modules/e/1.0/MODULE.bazel": "`+strings.ToUpper(sumA)+`",
    "https://user:pw@r.example.com/modules/f/1.0/MODULE.bazel": "not found",
    "file:///srv/registry/modules/g/1.0/source.json": "not found"`,
		`"e@1.0@x": "y"`)))
	want := []string{"e@1.0 false  r.example.com  ", "f@1.0 false    ", "g@1.0 true    "}
	if got := summary(result); strings.Join(got, "\n") != strings.Join(want, "\n") || result.Dropped != 8 {
		t.Errorf("dropped %d\n%s", result.Dropped, strings.Join(got, "\n"))
	}
}

// TestParseLockTruncated: past the entry cap, versions are not listed and the file says so.
func TestParseLockTruncated(t *testing.T) {
	var members []string
	for index := range maxEntriesPerFile + 1 {
		members = append(members, fmt.Sprintf(`"https://r/modules/m/%d/MODULE.bazel": "not found"`, index))
	}
	result := parseLock([]byte(lockWith("11", strings.Join(members, ","), "")))
	if !result.Truncated || len(result.Entries) != maxEntriesPerFile {
		t.Errorf("truncated %v, %d entries", result.Truncated, len(result.Entries))
	}
}

// TestParseFileRecordsTruncated: past the registry file hash cap, with fewer module versions than
// the entry cap, the finding names the hash cap.
func TestParseFileRecordsTruncated(t *testing.T) {
	members := []string{`"https://r/modules/m/1.0/MODULE.bazel": "not found"`}
	for index := range maxRecordsPerFile {
		members = append(members, fmt.Sprintf(`"https://r%d.example/bazel_registry.json": "not found"`, index))
	}
	parsed := parseFile(lockFile, []byte(lockWith("28", strings.Join(members, ","), "")))
	if len(parsed.Findings) != 1 || parsed.Findings[0].Code != warnEntriesTruncated ||
		parsed.Findings[0].Limit != maxRecordsPerFile || len(parsed.Value.Entries) != 1 {
		t.Errorf("%+v, %d entries", parsed.Findings, len(parsed.Value.Entries))
	}
	// The source.json of m 1.0 can be past the cut, so selected is not known.
	if entries := parsed.Value.Entries; len(entries) != 1 || publish(row{Entry: entries[0]})["selected"] != "" {
		t.Errorf("selected decided past the cut: %+v", entries)
	}
}

// TestParseLockAllocations: a lock file at the size cap made of registry file hashes allocates a
// bounded multiple of its size.
func TestParseLockAllocations(t *testing.T) {
	if raceEnabled || testing.Short() {
		t.Skip("allocation bound does not apply under -race or -short")
	}
	var builder strings.Builder
	builder.WriteString(`{"lockFileVersion": 28, "moduleExtensions": {}, "registryFileHashes": {`)
	for index := 0; builder.Len() < maxLockFileSize-200; index++ {
		if index > 0 {
			builder.WriteString(",")
		}
		fmt.Fprintf(&builder, `"https://r/modules/m%d/1.0/MODULE.bazel": "%s"`, index, sumA)
	}
	builder.WriteString("}}")
	data := []byte(builder.String())
	var before, after runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&before)
	result := parseLock(data)
	runtime.ReadMemStats(&after)
	if allocated := after.TotalAlloc - before.TotalAlloc; allocated > 12*uint64(len(data)) {
		t.Errorf("allocated %d bytes for %d", allocated, len(data))
	}
	if !result.Truncated {
		t.Error("not truncated")
	}
}

// TestParseLockModulesComponent: modules is a whole path component, so a host or a directory
// ending in modules is not read as the registry before it.
func TestParseLockModulesComponent(t *testing.T) {
	result := parseLock([]byte(lockWith("28", `
    "https://bcr.bazel.buildmodules/foo/1.0/MODULE.bazel": "`+sumA+`",
    "https://r.example/notmodules/a/1.0/MODULE.bazel": "`+sumA+`",
    "https://r.example/registry/modules/b/1.0/MODULE.bazel": "`+sumA+`"`, "")))
	want := []string{"b@1.0 false  r.example " + sumA + " "}
	if got := summary(result); strings.Join(got, "\n") != strings.Join(want, "\n") || result.Dropped != 2 {
		t.Errorf("dropped %d\n%s", result.Dropped, strings.Join(got, "\n"))
	}
}

// TestParseLockModulesAuthority: modules as the URL's authority, and an opaque file: registry,
// are no module file, and are counted, while a file registry at the root still is one.
func TestParseLockModulesAuthority(t *testing.T) {
	result := parseLock([]byte(lockWith("28", `
    "file://modules/foo/1.0/MODULE.bazel": "`+sumA+`",
    "https://modules/bar/1.0/MODULE.bazel": "`+sumA+`",
    "file:///modules/baz/1.0/MODULE.bazel": "`+sumA+`",
    "file:/modules/qux/1.0/MODULE.bazel": "`+sumA+`",
    "file:opaque/modules/quux/1.0/MODULE.bazel": "`+sumA+`"`, "")))
	want := []string{"baz@1.0 false   " + sumA + " ", "qux@1.0 false   " + sumA + " "}
	if got := summary(result); strings.Join(got, "\n") != strings.Join(want, "\n") || result.Dropped != 3 {
		t.Errorf("dropped %d\n%s", result.Dropped, strings.Join(got, "\n"))
	}
}

// TestParseLockFileRegistryAuthority: a file:// registry with an authority other than localhost,
// which the JDK fetches from that host, has no host and is counted, user information included,
// while file:///, file://localhost/ and file:/ registries are local and complete.
func TestParseLockFileRegistryAuthority(t *testing.T) {
	result := parseLock([]byte(lockWith("28", `
    "file://example.com/reg/modules/a/1.0/source.json": "`+sumA+`",
    "file://user:secret@example.com/reg/modules/b/1.0/source.json": "`+sumA+`",
    "file:///reg/modules/c/1.0/source.json": "`+sumA+`",
    "file://localhost/reg/modules/d/1.0/source.json": "`+sumA+`",
    "file://LocalHost/reg/modules/e/1.0/source.json": "`+sumA+`",
    "file:/reg/modules/f/1.0/source.json": "`+sumA+`"`, "")))
	want := []string{"a@1.0 true 0   " + sumA, "b@1.0 true 0   " + sumA, "c@1.0 true 0   " + sumA,
		"d@1.0 true 0   " + sumA, "e@1.0 true 0   " + sumA, "f@1.0 true 0   " + sumA}
	if got := summary(result); strings.Join(got, "\n") != strings.Join(want, "\n") || result.Dropped != 2 {
		t.Errorf("dropped %d\n%s", result.Dropped, strings.Join(got, "\n"))
	}
}

// TestParseLockFileRegistryShare: a file: registry with no authority, or localhost, whose path
// starts with two separators, written or as a % escape, names a network share on Windows, so it
// has no host and is counted on every operating system.
func TestParseLockFileRegistryShare(t *testing.T) {
	result := parseLock([]byte(lockWith("28", `
    "file:////share.example/s/modules/a/1.0/source.json": "`+sumA+`",
    "file://localhost//share.example/s/modules/b/1.0/source.json": "`+sumA+`",
    "file:////modules/c/1.0/source.json": "`+sumA+`",
    "file:///%2Fshare.example/s/modules/d/1.0/source.json": "`+sumA+`",
    "file:/%5Cshare.example/s/modules/e/1.0/source.json": "`+sumA+`",
    "file:///reg/modules/f/1.0/source.json": "`+sumA+`"`, "")))
	want := []string{"a@1.0 true 0   " + sumA, "b@1.0 true 0   " + sumA, "c@1.0 true 0   " + sumA,
		"d@1.0 true 0   " + sumA, "e@1.0 true 0   " + sumA, "f@1.0 true 0   " + sumA}
	if got := summary(result); strings.Join(got, "\n") != strings.Join(want, "\n") || result.Dropped != 5 {
		t.Errorf("dropped %d\n%s", result.Dropped, strings.Join(got, "\n"))
	}
}

// TestParseLockRegistryHostForms: a registry host with an xn-- label, or one that is a number the
// JDK reads as another address or refuses, is withheld and counted, and the row stays. An address
// in dotted decimal, and a name with a number in it, are reported as written.
func TestParseLockRegistryHostForms(t *testing.T) {
	for host, reported := range map[string]bool{
		"xn--bcher-kva.example": false, "r.XN--P1AI": false, "xn--bcher-kva.example:8443": false,
		"127.1": false, "127.1:8080": false, "2130706433": false, "0x7f.0.0.1": false, "0X7F.0.0.1": false,
		"0x7f000001": false, "1.2.3.04": false, "010.0.0.1": false, "256.0.0.1": false, "1.2.3.4.5": false,
		"127.0.0.1": true, "10.0.0.8:8080": true, "build.0xabc": true, "1.2.3.example": true,
		"3com.example": true, "r.123": true, "a-xn--b.example": true, "0xyz.1": true,
		"0x": true, "0x.1": true, "1.0x": true, "0X.1": true, "0x:8443": true,
	} {
		result := parseLock([]byte(lockWith("28",
			`"https://`+host+`/modules/a/1.0/source.json": "`+sumA+`"`, "")))
		want, dropped := "a@1.0 true 0   "+sumA, 1
		if reported {
			want, dropped = "a@1.0 true 0 "+host+"  "+sumA, 0
		}
		if got := summary(result); len(got) != 1 || got[0] != want || result.Dropped != dropped {
			t.Errorf("%s: dropped %d, %v, want %q", host, result.Dropped, got, want)
		}
		entry := moduleEntry{Name: "a", Version: "1.0", RegistryHost: host}
		if got := publish(row{Entry: entry})["registry_host"]; (got == host) != reported {
			t.Errorf("publish %s = %q", host, got)
		}
	}
}

// TestParseLockRegistryScheme: a registry with no scheme, or one other than https://, http:// and
// file:, which RegistryFactoryImpl refuses, is no module file, and is counted.
func TestParseLockRegistryScheme(t *testing.T) {
	result := parseLock([]byte(lockWith("28", `
    "relative/modules/foo/1.0/source.json": "`+sumA+`",
    "/abs/modules/bar/1.0/source.json": "`+sumA+`",
    "ftp://r.example/modules/baz/1.0/source.json": "`+sumA+`",
    "HTTPS://r.example/modules/qux/1.0/source.json": "`+sumA+`",
    "https://r.example/modules/ok/1.0/source.json": "`+sumA+`"`, "")))
	want := []string{"ok@1.0 true 0 r.example  " + sumA}
	if got := summary(result); strings.Join(got, "\n") != strings.Join(want, "\n") || result.Dropped != 4 {
		t.Errorf("dropped %d\n%s", result.Dropped, strings.Join(got, "\n"))
	}
}

// TestParseLockCredentialModuleName: a module name in VALID_MODULE_NAME with a known credential
// format is counted, not listed.
func TestParseLockCredentialModuleName(t *testing.T) {
	result := parseLock([]byte(lockWith("28", `
    "https://bcr.bazel.build/modules/github_pat_aaaaaaaaaaaaaaaaaaaaaaaaa/1.0/MODULE.bazel": "`+sumA+`",
    "https://bcr.bazel.build/modules/ghp_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa/1.0/MODULE.bazel": "`+sumA+`"`, "")))
	if len(result.Entries) != 0 || result.Dropped != 2 {
		t.Errorf("dropped %d\n%s", result.Dropped, strings.Join(summary(result), "\n"))
	}
}

// TestParseLockPrereleaseHyphen: a - inside a prerelease identifier keeps it one identifier, so
// its digits are not read as a number of their own.
func TestParseLockPrereleaseHyphen(t *testing.T) {
	result := parseLock([]byte(lockWith("28", `
    "https://bcr.bazel.build/modules/foo/1.0-rc-18446744073709551616/MODULE.bazel": "`+sumA+`"`,
		`"foo@1.0.0-rc-99999999999999999999": "yanked"`)))
	want := []string{"foo@1.0-rc-18446744073709551616 false  bcr.bazel.build " + sumA + " "}
	if got := summary(result); result.Malformed || strings.Join(got, "\n") != strings.Join(want, "\n") ||
		result.Dropped != 0 {
		t.Errorf("got %+v\n%s", result, strings.Join(got, "\n"))
	}
}

// TestParseLockOneFileName: a URL ending in both file names is no module file, and is counted.
func TestParseLockOneFileName(t *testing.T) {
	result := parseLock([]byte(lockWith("28", `
    "https://bcr.bazel.build/modules/foo/1.0/source.json/MODULE.bazel": "`+sumA+`"`, "")))
	if len(result.Entries) != 0 || result.Dropped != 1 {
		t.Errorf("dropped %d\n%s", result.Dropped, strings.Join(summary(result), "\n"))
	}
}

// TestParseLockRegistryForms: a port above 65535 is no host, and a module path in a query or a
// fragment is no module file.
func TestParseLockRegistryForms(t *testing.T) {
	result := parseLock([]byte(lockWith("28", `
    "https://bcr.bazel.build:99999/modules/foo/1.0.0/MODULE.bazel": "`+sumA+`",
    "https://bcr.bazel.build?x=/modules/bar/1.0.0/MODULE.bazel": "`+sumA+`",
    "https://bcr.bazel.build#/modules/baz/1.0.0/MODULE.bazel": "`+sumA+`"`, "")))
	want := []string{"foo@1.0.0 false   " + sumA + " "}
	if got := summary(result); strings.Join(got, "\n") != strings.Join(want, "\n") || result.Dropped != 3 {
		t.Errorf("dropped %d\n%s", result.Dropped, strings.Join(got, "\n"))
	}
}

// TestParseLockRootKeys: <root> and @_ are both the root module's key, which Bazel refuses twice.
func TestParseLockRootKeys(t *testing.T) {
	for _, yanked := range []string{`"<root>": "a", "@_": "b"`, `"@": "a", "<root>": "b"`} {
		result := parseLock([]byte(lockWith("28", `
    "https://bcr.bazel.build/modules/foo/1.0.0/MODULE.bazel": "`+sumA+`"`, yanked)))
		if !result.Malformed {
			t.Errorf("%s: %+v", yanked, result)
		}
	}
}

// TestParseLockDuplicateKeys: a key twice in any object, after unescaping, makes the file
// malformed, as Gson reads the first value too and Bazel never writes one.
func TestParseLockDuplicateKeys(t *testing.T) {
	for name, data := range map[string]string{
		"top level": `{"lockFileVersion": 28, "registryFileHashes": {"https://bcr.bazel.build/modules/a/1.0/MODULE.bazel": "bad-hash"}, ` +
			`"registryFileHashes": {"https://bcr.bazel.build/modules/b/1.0/MODULE.bazel": "` + sumA + `"}, ` +
			`"selectedYankedVersions": {}, "moduleExtensions": {}}`,
		"escaped": `{"lockFileVersion": 28, "registryFileHashes": {}, "selectedYankedVersions": {}, ` +
			`"moduleExtensions": {"//:e.bzl%e": {"general": {"generatedRepoSpecs": {}, "generatedRepo\u0053pecs": {}}}}}`,
	} {
		if result := parseLock([]byte(data)); !result.Malformed {
			t.Errorf("%s: %+v", name, result)
		}
	}
	same := `{"lockFileVersion": 28, "registryFileHashes": {}, "selectedYankedVersions": {}, ` +
		`"moduleExtensions": {"//:e.bzl%e": {"general": {"a": {"x": 1}, "b": {"x": [{"x": "\"x\""}, {"x": 2}]}}}}}`
	if result := parseLock([]byte(same)); result.Malformed {
		t.Errorf("one key in several objects: %+v", result)
	}
}

// TestParseLockKeysReadDifferently: a key that is not valid UTF-8, or escapes a UTF-16
// surrogate, lists nothing, as Java's decoder and Gson can make two such keys one where Go does
// not, or the other way.
func TestParseLockKeysReadDifferently(t *testing.T) {
	hashes := `"https://bcr.bazel.build/modules/rules_go/0.50.1/source.json": "` + sumA + `"`
	for name, keys := range map[string]string{
		"invalid bytes":            "\"\xff/bazel_registry.json\": \"not found\", \"\xfe/bazel_registry.json\": \"not found\"",
		"one invalid byte":         "\"\xff/bazel_registry.json\": \"not found\"",
		"lone surrogates":          `"\ud800/bazel_registry.json": "not found", "\udc00/bazel_registry.json": "not found"`,
		"uppercase surrogate":      `"\uDBFF/bazel_registry.json": "not found"`,
		"invalid byte beside fffd": "\"\xff\": \"not found\", \"\\ufffd\": \"not found\"",
	} {
		result := parseLock([]byte(lockWith("28", hashes+", "+keys, "")))
		if !result.NotModeled || len(result.Entries) != 0 {
			t.Errorf("%s: %+v", name, result)
		}
	}
	for name, keys := range map[string]string{
		"escaped backslash before u": `"\\ud800/bazel_registry.json": "not found"`,
		"replacement character":      `"\ufffd/bazel_registry.json": "not found"`,
	} {
		result := parseLock([]byte(lockWith("28", hashes+", "+keys, "")))
		if result.NotModeled || result.Malformed || len(result.Entries) != 1 {
			t.Errorf("%s: %+v", name, result)
		}
	}
}

// TestParseLockKeyCheckAllocations: a file at the size cap of small objects, or of one object
// with many keys, allocates a bounded multiple of its size while its keys are compared.
func TestParseLockKeyCheckAllocations(t *testing.T) {
	if raceEnabled || testing.Short() {
		t.Skip("allocation bound does not apply under -race or -short")
	}
	for name, member := range map[string]func(int) string{
		"small objects": func(int) string { return `{"a":0}` },
		"many keys":     func(index int) string { return fmt.Sprintf(`"%x":0`, index) },
	} {
		var builder strings.Builder
		builder.WriteString(`{"x":[`)
		if name == "many keys" {
			builder.WriteString(`{`)
		}
		for index := 0; builder.Len() < maxLockFileSize-200; index++ {
			if index > 0 {
				builder.WriteString(",")
			}
			builder.WriteString(member(index))
		}
		if name == "many keys" {
			builder.WriteString(`}`)
		}
		builder.WriteString("]}")
		data := []byte(builder.String())
		var before, after runtime.MemStats
		runtime.GC()
		runtime.ReadMemStats(&before)
		parseLock(data)
		runtime.ReadMemStats(&after)
		if allocated := after.TotalAlloc - before.TotalAlloc; allocated > 12*uint64(len(data)) {
			t.Errorf("%s: allocated %d bytes for %d", name, allocated, len(data))
		}
	}
}

// digests are the two digests of a module extension record, as Bazel writes them.
const digests = `"bzlTransitiveDigest": "PjIds3feoYE8SGbbIq2SFTZy3zmxeO2tQevJZNDo7iY=", ` +
	`"usagesDigest": "+hz7IHWN6A1oVJJWNDB6yZRG+RYhF76wAYItpAeIUIg="`

// fields are the digests and the recorded inputs a module extension record of the lock file
// version has, as Bazel writes them, without generatedRepoSpecs.
func fields(version string) string {
	if number, _ := strconv.Atoi(version); number >= 26 {
		return digests + `, "recordedInputs": []`
	}
	return digests + `, "recordedFileInputs": {}, "recordedDirentsInputs": {}, "envVariables": {}`
}

// TestParseLockExtensions: moduleExtensions outside the modeled form lists nothing, and so does a
// record without a member its LockFileModuleExtension or RepoSpec requires. A missing or null
// moduleExtensions, which Bazel reads as an empty map, is modeled.
func TestParseLockExtensions(t *testing.T) {
	hashes := `"https://bcr.bazel.build/modules/rules_go/0.50.1/source.json": "` + sumA + `"`
	lock := func(version, extensions string) []byte {
		text := `{"lockFileVersion": ` + version + `, "registryFileHashes": {` + hashes + `}`
		if extensions != "" {
			text += `, "moduleExtensions": ` + extensions
		}
		return []byte(text + "}")
	}
	spec := `{"repoRuleId": "@@rules_go+//go/private:sdk.bzl%go_download_sdk_rule", "attributes": {"x": [1, {"y": null}]}}`
	modeled := `{"@@rules_go+//go:extensions.bzl%go_sdk": {"general": {` + fields("28") + `, ` +
		`"generatedRepoSpecs": {"go_sdk": ` + spec + `}}, "os:osx,arch:aarch64": {` + fields("28") + `, "generatedRepoSpecs": {}}}, ` +
		`"//:ext.bzl%root_ext": {"os:linux": {` + fields("28") + `, "generatedRepoSpecs": {}}}}`
	for name, data := range map[string][]byte{
		"array":                lock("28", "[]"),
		"null repo specs":      lock("28", `{"//:e.bzl%e": {"general": {`+fields("28")+`, "generatedRepoSpecs": null}}}`),
		"no repo specs":        lock("28", `{"//:e.bzl%e": {"general": {`+fields("28")+`}}}`),
		"null extension":       lock("28", `{"//:e.bzl%e": {"general": null}}`),
		"no rule id":           lock("28", `{"//:e.bzl%e": {"general": {`+fields("28")+`, "generatedRepoSpecs": {"r": {"attributes": {}}}}}}`),
		"null rule id":         lock("28", `{"//:e.bzl%e": {"general": {`+fields("28")+`, "generatedRepoSpecs": {"r": {"repoRuleId": null}}}}}`),
		"not a label":          lock("28", `{"e.bzl%e": {}}`),
		"isolation key":        lock("28", `{"//:e.bzl%e%k": {}}`),
		"no name":              lock("28", `{"//:e.bzl": {}}`),
		"other factors":        lock("28", `{"//:e.bzl%e": {"foo": {`+fields("28")+`, "generatedRepoSpecs": {}}}}`),
		"factors out of order": lock("28", `{"//:e.bzl%e": {"arch:x,os:y": {`+fields("28")+`, "generatedRepoSpecs": {}}}}`),
		"version 11 label":     lock("11", `{"not a label": {}}`),
		"repo named dot":       lock("28", `{"@@.//a:b.bzl%e": {"general": {`+fields("28")+`, "generatedRepoSpecs": {}}}}`),
		"repo named dot dot":   lock("11", `{"@@..//a:b.bzl%e": {"general": {`+fields("11")+`, "generatedRepoSpecs": {}}}}`),
		"tilde in version 28":  lock("28", `{"@@foo~//a:b.bzl%e": {"general": {`+fields("28")+`, "generatedRepoSpecs": {}}}}`),
		"leading tilde":        lock("11", `{"@@~foo//a:b.bzl%e": {"general": {`+fields("11")+`, "generatedRepoSpecs": {}}}}`),
		"plus in version 11":   lock("11", `{"@@foo+//a:b.bzl%e": {"general": {`+fields("11")+`, "generatedRepoSpecs": {}}}}`),
		"tilde in version 12":  lock("12", `{"@@apple_support~//crosstool:setup.bzl%e": {"general": {`+fields("12")+`, "generatedRepoSpecs": {}}}}`),
		"tilde in version 14":  lock("14", `{"@@apple_support~//crosstool:setup.bzl%e": {"general": {`+fields("14")+`, "generatedRepoSpecs": {}}}}`),
		"plus in version 15":   lock("15", `{"@@rules_foo+//:ext.bzl%ext": {"general": {`+fields("15")+`, "generatedRepoSpecs": {}}}}`),
		"main repo twice": lock("28", `{"//:e.bzl%e": {"general": {`+fields("28")+`, "generatedRepoSpecs": {}}}, `+
			`"@@//:e.bzl%e": {"general": {`+fields("28")+`, "generatedRepoSpecs": {}}}}`),
		"relative rule label": lock("28", `{"//:e.bzl%e": {"general": {`+fields("28")+
			`, "generatedRepoSpecs": {"r": {"repoRuleId": "relative:r.bzl%r"}}}}}`),
		"tilde rule label": lock("28", `{"//:e.bzl%e": {"general": {`+fields("28")+
			`, "generatedRepoSpecs": {"r": {"repoRuleId": "@@a~//:r.bzl%r"}}}}}`),
		"version 24 relative rule label": lock("24", `{"//:e.bzl%e": {"general": {`+fields("24")+
			`, "generatedRepoSpecs": {"r": {"repoRuleId": "relative:r.bzl%r"}}}}}`),
		"version 16 tilde rule label": lock("16", `{"//:e.bzl%e": {"general": {`+fields("16")+
			`, "generatedRepoSpecs": {"r": {"repoRuleId": "@@a~//:r.bzl%r"}}}}}`),
		"version 18 no rule id": lock("18", `{"//:e.bzl%e": {"general": {`+fields("18")+
			`, "generatedRepoSpecs": {"r": {"attributes": {}}}}}}`),
		"bad digest": lock("28", `{"//:e.bzl%e": {"general": {"bzlTransitiveDigest": "!", `+
			`"usagesDigest": "", "generatedRepoSpecs": {}}}}`),
		"version 11 bad digest": lock("11", `{"//:e.bzl%e": {"general": {"bzlTransitiveDigest": "", `+
			`"usagesDigest": "abc"}}}`),
		"number digest":            lock("11", `{"//:e.bzl%e": {"general": {"bzlTransitiveDigest": 1, "usagesDigest": ""}}}`),
		"no digest":                lock("11", `{"//:e.bzl%e": {"general": {"bzlTransitiveDigest": ""}}}`),
		"version 11 null":          lock("11", `{"//:e.bzl%e": {"general": null}}`),
		"version 11 number":        lock("11", `{"//:e.bzl%e": {"general": 123}}`),
		"version 11 array":         lock("11", `{"//:e.bzl%e": {"general": []}}`),
		"version 16 no repo specs": lock("16", `{"//:e.bzl%e": {"general": {`+fields("16")+`}}}`),
		"version 24 no repo specs": lock("24", `{"//:e.bzl%e": {"general": {`+fields("24")+`}}}`),
		"version 11 no repo specs": lock("11", `{"//:e.bzl%e": {"general": {`+fields("11")+`}}}`),
		"version 11 null repo specs": lock("11", `{"//:e.bzl%e": {"general": {`+fields("11")+
			`, "generatedRepoSpecs": null}}}`),
		"version 11 text repo specs": lock("11", `{"//:e.bzl%e": {"general": {`+fields("11")+
			`, "generatedRepoSpecs": "bad"}}}`),
		"version 11 null repo spec": lock("11", `{"//:e.bzl%e": {"general": {`+fields("11")+
			`, "generatedRepoSpecs": {"r": null}}}}`),
		"version 11 no rule class": lock("11", `{"//:e.bzl%e": {"general": {`+fields("11")+
			`, "generatedRepoSpecs": {"r": {"bzlFile": "@@x//:y.bzl", "attributes": {}}}}}}`),
		"version 11 no attributes": lock("11", `{"//:e.bzl%e": {"general": {`+fields("11")+
			`, "generatedRepoSpecs": {"r": {"ruleClassName": "z"}}}}}`),
		"version 28 array attributes": lock("28", `{"//:e.bzl%e": {"general": {`+fields("28")+
			`, "generatedRepoSpecs": {"r": {"repoRuleId": "@@//:r.bzl%r", "attributes": []}}}}}`),
		"version 11 text attributes": lock("11", `{"//:e.bzl%e": {"general": {`+fields("11")+
			`, "generatedRepoSpecs": {"r": {"ruleClassName": "z", "attributes": "a"}}}}}`),
		"version 28 null attributes": lock("28", `{"//:e.bzl%e": {"general": {`+fields("28")+
			`, "generatedRepoSpecs": {"r": {"repoRuleId": "@@//:r.bzl%r", "attributes": null}}}}}`),
		"version 11 no recorded inputs": lock("11", `{"//:e.bzl%e": {"general": {`+digests+
			`, "generatedRepoSpecs": {}}}}`),
		"version 11 null env variables": lock("11", `{"//:e.bzl%e": {"general": {`+digests+
			`, "recordedFileInputs": {}, "recordedDirentsInputs": {}, "envVariables": null, "generatedRepoSpecs": {}}}}`),
		"version 11 inputs of version 28": lock("11", `{"//:e.bzl%e": {"general": {`+fields("28")+
			`, "generatedRepoSpecs": {}}}}`),
		"version 11 repo mapping object": lock("11", `{"//:e.bzl%e": {"general": {`+fields("11")+
			`, "recordedRepoMappingEntries": {}, "generatedRepoSpecs": {}}}}`),
		"version 28 no recorded inputs": lock("28", `{"//:e.bzl%e": {"general": {`+digests+
			`, "generatedRepoSpecs": {}}}}`),
		"version 28 recorded inputs object": lock("28", `{"//:e.bzl%e": {"general": {`+digests+
			`, "recordedInputs": {}, "generatedRepoSpecs": {}}}}`),
		"version 28 built-in rule": lock("28", `{"//:e.bzl%e": {"general": {`+fields("28")+
			`, "generatedRepoSpecs": {"r": {"repoRuleId": "local_repository", "attributes": {}}}}}}`),
		"version 26 built-in rule": lock("26", `{"//:e.bzl%e": {"general": {`+fields("26")+
			`, "generatedRepoSpecs": {"r": {"repoRuleId": "local_repository", "attributes": {}}}}}}`),
		"version 25 record": lock("25", `{"//:e.bzl%e": {"general": {`+fields("28")+`, "generatedRepoSpecs": {}}}}`),
	} {
		if result := parseLock(data); !result.NotModeled || len(result.Entries) != 0 {
			t.Errorf("%s: %+v", name, result)
		}
	}
	for name, data := range map[string][]byte{
		"version 28": lock("28", modeled),
		"version 11": lock("11", `{"@@apple_support~//crosstool:setup.bzl%apple_cc_configure_extension": `+
			`{"general": {`+fields("11")+`, "generatedRepoSpecs": {"r": {"bzlFile": "@@x//:y.bzl", "ruleClassName": "z", "attributes": {}}}}}}`),
		"version 12": lock("12", `{"@@rules_go+//go:extensions.bzl%go_sdk": {"general": {`+fields("12")+`, "generatedRepoSpecs": {}}}}`),
		"version 13": lock("13", `{"@@apple_support~//crosstool:setup.bzl%e": {"general": {`+fields("13")+`, "generatedRepoSpecs": {}}}}`),
		"version 14": lock("14", `{"@@rules_foo+//:ext.bzl%ext": {"general": {`+fields("14")+`, "generatedRepoSpecs": {}}}}`),
		"version 24": lock("24", `{"//:e.bzl%e": {"general": {`+fields("24")+
			`, "generatedRepoSpecs": {"r": {"repoRuleId": "@@rules_foo+//:r.bzl%r", "attributes": {}}}}}}`),
		"version 12 rule fields": lock("12", `{"//:e.bzl%e": {"general": {`+fields("12")+
			`, "generatedRepoSpecs": {"r": {"bzlFile": "@@x//:y.bzl", "ruleClassName": "z", "attributes": {}}}}}}`),
		"empty":                 lock("28", "{}"),
		"missing":               lock("28", ""),
		"null":                  lock("28", "null"),
		"version 11 null":       lock("11", "null"),
		"version 25 no records": lock("25", "{}"),
		"version 24 null repo mapping": lock("24", `{"//:e.bzl%e": {"general": {`+fields("24")+
			`, "recordedRepoMappingEntries": null, "generatedRepoSpecs": {}}}}`),
		"huge attribute": lock("28", `{"//:e.bzl%e": {"general": {`+fields("28")+
			`, "generatedRepoSpecs": {"r": {"repoRuleId": "@@//:r.bzl%r", "attributes": {"a": 1e400}}}}}}`),
		"version 11 optional fields": lock("11", `{"//:e.bzl%e": {"general": {`+fields("11")+
			`, "recordedRepoMappingEntries": [["a~", "b", "b"]], "moduleExtensionMetadata": {"x": 1}, `+
			`"generatedRepoSpecs": {"r": {"bzlFile": null, "ruleClassName": "z", "attributes": {"a": 1}}}}}}`),
		"version 24 built-in rule": lock("24", `{"//:e.bzl%e": {"general": {`+fields("24")+
			`, "generatedRepoSpecs": {"r": {"repoRuleId": "local_repository", "attributes": {}}}}}}`),
	} {
		if result := parseLock(data); result.NotModeled || result.Malformed || len(result.Entries) != 1 {
			t.Errorf("%s: %+v", name, result)
		}
	}
}

// TestParseLockVersionsPast28: Bazel 11.0.0-pre.20261028.2, which writes version 30, and 10.0.0rc5,
// which writes 31, read an extension record, facts and factsVersions as 28's readers do, and accept
// a map of repo names in moduleExtensionMetadata.
func TestParseLockVersionsPast28(t *testing.T) {
	record := `{"@@rules_x+//:e.bzl%e": {"general": {` + fields("28") + `, "generatedRepoSpecs": {"r": ` +
		`{"repoRuleId": "@@rules_x+//:r.bzl%r", "attributes": {}}}, "moduleExtensionMetadata": ` +
		`{"explicitRootModuleDirectDeps": {"local": "exported"}, "useAllRepos": "NO", "reproducible": false}}}}`
	for _, version := range []string{"30", "31"} {
		lock := func(extensions, facts, factsVersions string) []byte {
			return []byte(`{"lockFileVersion": ` + version + `, "registryFileHashes": ` +
				`{"https://bcr.bazel.build/modules/a/1.0/source.json": "` + sumA + `"}, "moduleExtensions": ` +
				extensions + `, "facts": ` + facts + `, "factsVersions": ` + factsVersions + `}`)
		}
		if result := parseLock(lock(record, `{"//:e.bzl%e": {}}`, `{"//:e.bzl%e": 1}`)); len(result.Entries) != 1 ||
			strconv.Itoa(result.Entries[0].LockfileVersion) != version {
			t.Errorf("%s: %+v", version, result)
		} else if columns := publish(row{Entry: result.Entries[0]}); columns["lockfile_version"] != version {
			t.Errorf("%s: lockfile_version = %q", version, columns["lockfile_version"])
		}
		for name, data := range map[string][]byte{
			"version 24 inputs": lock(`{"//:e.bzl%e": {"general": {`+fields("24")+`, "generatedRepoSpecs": {}}}}`, "{}", "{}"),
			"built-in rule": lock(`{"//:e.bzl%e": {"general": {`+fields("28")+
				`, "generatedRepoSpecs": {"r": {"repoRuleId": "local_repository", "attributes": {}}}}}}`, "{}", "{}"),
			"array fact":        lock("{}", `{"//:e.bzl%e": []}`, "{}"),
			"text fact version": lock("{}", "{}", `{"//:e.bzl%e": "1"}`),
		} {
			if result := parseLock(data); !result.NotModeled || len(result.Entries) != 0 {
				t.Errorf("%s, %s: %+v", version, name, result)
			}
		}
	}
}

// TestParseLockLabelSegments: a package or target path segment can start with a dot, + or -, as
// LabelValidator allows, in an extension ID, a facts key and a rule ID, and one of only dots, which it
// refuses in a package, lists nothing.
func TestParseLockLabelSegments(t *testing.T) {
	lock := func(id, rule, fact string) []byte {
		return []byte(`{"lockFileVersion": 28, "registryFileHashes": ` +
			`{"https://bcr.bazel.build/modules/a/1.0/source.json": "` + sumA + `"}, "moduleExtensions": {"` + id +
			`%e": {"general": {` + fields("28") + `, "generatedRepoSpecs": {"r": {"repoRuleId": "` + rule +
			`%r", "attributes": {}}}}}}, "facts": {"` + fact + `%e": {}}}`)
	}
	const plain = "//ci:e.bzl"
	for label, modeled := range map[string]bool{
		"//.ci:e.bzl": true, "@@rules_x+//tools/.ci:e.bzl": true, "//..ci/x:e.bzl": true, "//-ci/+x:e.bzl": true,
		"//:.ci/e.bzl": true, "//ci:.e.bzl": true, "//:e.bzl": true,
		"//.:e.bzl": false, "//..:e.bzl": false, "//...:e.bzl": false, "//ci/..:e.bzl": false, "//ci/./x:e.bzl": false,
		"//:..": false, "//:../e.bzl": false, "//:./e.bzl": false, "//:ci/../e.bzl": false, "//.ci/:e.bzl": false,
		"///.ci:e.bzl": false, "//ci//x:e.bzl": false,
	} {
		for place, data := range map[string][]byte{"extension ID": lock(label, plain, plain),
			"rule ID": lock(plain, label, plain), "facts key": lock(plain, plain, label)} {
			result := parseLock(data)
			if result.NotModeled == modeled || result.Malformed || (len(result.Entries) == 1) != modeled {
				t.Errorf("%s %s: %+v", place, label, result)
			}
		}
	}
}

// TestParseLockIsolationKeys: an extension ID with the isolation key Bazel writes for the root module
// or a module with a non-registry override is read in moduleExtensions, facts and factsVersions, with
// the separator IsolationKey.fromString splits at in the Bazels that write the version, and any other
// key lists nothing.
func TestParseLockIsolationKeys(t *testing.T) {
	hashes := `"https://bcr.bazel.build/modules/a/1.0/source.json": "` + sumA + `"`
	lock := func(version, extensions, facts, factsVersions string) []byte {
		return []byte(`{"lockFileVersion": ` + version + `, "registryFileHashes": {` + hashes +
			`}, "moduleExtensions": ` + extensions + `, "facts": ` + facts + `, "factsVersions": ` + factsVersions + `}`)
	}
	record := func(version string) string {
		return `{"general": {` + fields(version) + `, "generatedRepoSpecs": {}}}`
	}
	for _, test := range []struct {
		version, key string
		modeled      bool
	}{
		{"11", "<root>~crates", true}, {"11", "<root>+crates", false},
		{"12", "<root>~crates", false}, {"12", "<root>+crates", false},
		{"13", "<root>~crates", true}, {"13", "tool_x@_~crates", true}, {"13", "tool_x@_+crates", false},
		{"14", "tool_x@_~crates", true}, {"14", "tool_x@_+crates", false},
		{"15", "<root>~crates", false}, {"15", "<root>+crates", false},
		{"16", "<root>+crates", true}, {"16", "<root>~crates", false},
		{"18", "tool_x@_+crates", true}, {"24", "tool_x@_+crates", true}, {"26", "<root>+crates", true},
		{"28", "<root>+crates", true}, {"28", "tool_x@_+crates", true}, {"28", "<root>~crates", false},
		{"30", "<root>+crates", true}, {"31", "<root>+crates", true}, {"31", "<root>~crates", false},
		{"28", "", false}, {"28", "<root>", false}, {"28", "<root>+", false}, {"28", "+crates", false},
		{"28", "@_+crates", false}, {"28", "tool_x@1.0+crates", false}, {"28", "tool_x@+crates", false},
		{"28", "tool_x+crates", false}, {"28", "Tool@_+crates", false}, {"28", "<root>+1x", false},
		{"28", "<root>+crates+more", false}, {"28", "<root>+crates%more", false}, {"28", "<other>+crates", false},
	} {
		id := `{"//ext:e.bzl%e%` + test.key + `": `
		places := map[string][]byte{"moduleExtensions": lock(test.version, id+record(test.version)+"}", "{}", "{}")}
		if number, _ := strconv.Atoi(test.version); number >= firstFactsVersion {
			places["facts"] = lock(test.version, "{}", id+"{}}", "{}")
			if number >= firstFactsVersionsVersion {
				places["factsVersions"] = lock(test.version, "{}", "{}", id+"1}")
			}
		}
		for place, data := range places {
			result := parseLock(data)
			if result.NotModeled == test.modeled || result.Malformed || (len(result.Entries) == 1) != test.modeled {
				t.Errorf("version %s %s %q: %+v", test.version, place, test.key, result)
			}
		}
	}
}

// TestParseLockIsolatedBesidePlain: one extension with and without an isolation key is two IDs, so
// the file is read and its rows are those of the same file with neither, and an ID with one key
// written both with and without @@ is one ID twice, which lists nothing.
func TestParseLockIsolatedBesidePlain(t *testing.T) {
	hashes := `"https://bcr.bazel.build/modules/a/1.0/MODULE.bazel": "` + sumA + `", ` +
		`"https://bcr.bazel.build/modules/a/1.1/MODULE.bazel": "` + sumB + `", ` +
		`"https://bcr.bazel.build/modules/a/1.1/source.json": "` + sumA + `"`
	lock := func(ids ...string) lockResult {
		var records, facts, versions []string
		for _, id := range ids {
			records = append(records, `"`+id+`": {"general": {`+fields("28")+`, "generatedRepoSpecs": {}}}`)
			facts = append(facts, `"`+id+`": {"k": "v"}`)
			versions = append(versions, `"`+id+`": 1`)
		}
		return parseLock([]byte(`{"lockFileVersion": 28, "registryFileHashes": {` + hashes +
			`}, "selectedYankedVersions": {"a@1.1": "bad"}, "moduleExtensions": {` + strings.Join(records, ", ") +
			`}, "facts": {` + strings.Join(facts, ", ") + `}, "factsVersions": {` + strings.Join(versions, ", ") + `}}`))
	}
	want := summary(lock())
	if len(want) != 2 {
		t.Fatalf("no extensions: %v", want)
	}
	for _, ids := range [][]string{
		{"//ext:e.bzl%e", "//ext:e.bzl%e%<root>+crates"},
		{"@@rules_x+//:e.bzl%e", "@@rules_x+//:e.bzl%e%<root>+crates", "@@rules_x+//:e.bzl%e%<root>+more",
			"@@rules_x+//:e.bzl%e%tool_x@_+crates"},
	} {
		if result := lock(ids...); result.NotModeled || result.Dropped != 0 || !slices.Equal(summary(result), want) {
			t.Errorf("%v: %+v", ids, result)
		}
	}
	if result := lock("//ext:e.bzl%e%<root>+crates", "@@//ext:e.bzl%e%<root>+crates"); !result.NotModeled {
		t.Errorf("one ID twice: %+v", result)
	}
}

// TestParseLockFactsVersions: from lock file version 28, a factsVersions value Gson refuses or that
// is outside the modeled form lists nothing, and other versions' readers skip the member.
func TestParseLockFactsVersions(t *testing.T) {
	hashes := `"https://bcr.bazel.build/modules/rules_go/0.50.1/source.json": "` + sumA + `"`
	lock := func(version, factsVersions string) []byte {
		return []byte(`{"lockFileVersion": ` + version + `, "registryFileHashes": {` + hashes +
			`}, "moduleExtensions": {}, "factsVersions": ` + factsVersions + `}`)
	}
	for name, data := range map[string][]byte{
		"string value":    lock("28", `{"//:x.bzl%ext": "1"}`),
		"fraction":        lock("28", `{"//:x.bzl%ext": 1.5}`),
		"null value":      lock("28", `{"//:x.bzl%ext": null}`),
		"object value":    lock("28", `{"//:x.bzl%ext": {}}`),
		"too large":       lock("28", `{"//:x.bzl%ext": 2147483648}`),
		"not a label":     lock("28", `{"not_a_label": 1}`),
		"main repo twice": lock("28", `{"//:x.bzl%ext": 1, "@@//:x.bzl%ext": 2}`),
		"array":           lock("28", `[]`),
	} {
		if result := parseLock(data); !result.NotModeled || len(result.Entries) != 0 {
			t.Errorf("%s: %+v", name, result)
		}
	}
	for name, data := range map[string][]byte{
		"empty":      lock("28", `{}`),
		"null":       lock("28", `null`),
		"integers":   lock("28", `{"//:x.bzl%ext": 0, "@@rules_go+//go:extensions.bzl%go_sdk": -2147483648}`),
		"version 26": lock("26", `{"not_a_label": "1"}`),
	} {
		if result := parseLock(data); result.NotModeled || result.Malformed || len(result.Entries) != 1 {
			t.Errorf("%s: %+v", name, result)
		}
	}
}

// TestParseLockFacts: from lock file version 22, a facts member Gson or FactsAdapter refuses, or
// outside the modeled form, lists nothing, and earlier versions' readers skip the member.
func TestParseLockFacts(t *testing.T) {
	hashes := `"https://bcr.bazel.build/modules/rules_go/0.50.1/source.json": "` + sumA + `"`
	lock := func(version, facts string) []byte {
		return []byte(`{"lockFileVersion": ` + version + `, "registryFileHashes": {` + hashes +
			`}, "moduleExtensions": {}, "facts": ` + facts + `}`)
	}
	nested := func(depth int) string {
		return strings.Repeat(`[`, depth) + `1` + strings.Repeat(`]`, depth)
	}
	for name, data := range map[string][]byte{
		"not a label":     lock("28", `{"not_a_label": {}}`),
		"array":           lock("28", `[]`),
		"main repo twice": lock("28", `{"//:a.bzl%ext": {}, "@@//:a.bzl%ext": {}}`),
		"number value":    lock("28", `{"//:a.bzl%ext": 123}`),
		"null value":      lock("24", `{"//:a.bzl%ext": null}`),
		"array value":     lock("22", `{"//:a.bzl%ext": []}`),
		"too deep":        lock("28", `{"//:a.bzl%ext": {"k": `+nested(7)+`}}`),
	} {
		if result := parseLock(data); !result.NotModeled || len(result.Entries) != 0 {
			t.Errorf("%s: %+v", name, result)
		}
	}
	for name, data := range map[string][]byte{
		"empty":        lock("28", `{}`),
		"null":         lock("28", `null`),
		"facts":        lock("28", `{"@@rules_go+//go:extensions.bzl%go_sdk": {"k": [1, "a", null, {"x": 1.5}]}}`),
		"deepest":      lock("28", `{"//:a.bzl%ext": {"k": `+nested(6)+`}}`),
		"version 18":   lock("18", `{"not_a_label": 1}`),
		"huge integer": lock("28", `{"//:a.bzl%ext": {"k": 1`+strings.Repeat("0", 310)+`}}`),
	} {
		if result := parseLock(data); result.NotModeled || result.Malformed || len(result.Entries) != 1 {
			t.Errorf("%s: %+v", name, result)
		}
	}
}

// TestNotModeledSentenceNamesFacts: the bazel_lockfile_not_modeled sentence names facts and
// factsVersions, which also give the code.
func TestNotModeledSentenceNamesFacts(t *testing.T) {
	if sentence := warnSentences[warnLockNotModeled]; !strings.Contains(sentence, "facts or factsVersions") {
		t.Errorf("sentence = %q", sentence)
	}
}

// TestParseLockExtensionAllocations: a lock file at the size cap made of module extension records
// allocates a bounded multiple of its size.
func TestParseLockExtensionAllocations(t *testing.T) {
	if raceEnabled || testing.Short() {
		t.Skip("allocation bound does not apply under -race or -short")
	}
	var builder strings.Builder
	builder.WriteString(`{"lockFileVersion": 28, "moduleExtensions": {"//:e.bzl%e": {"general": {` + fields("28") + `, "generatedRepoSpecs": {`)
	for index := 0; builder.Len() < maxLockFileSize-200; index++ {
		if index > 0 {
			builder.WriteString(",")
		}
		fmt.Fprintf(&builder, `"r%d": {"repoRuleId": "//:r.bzl%%r", "attributes": {"a": [1, "b"]}}`, index)
	}
	builder.WriteString("}}}}}")
	data := []byte(builder.String())
	var before, after runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&before)
	result := parseLock(data)
	runtime.ReadMemStats(&after)
	if allocated := after.TotalAlloc - before.TotalAlloc; allocated > 12*uint64(len(data)) {
		t.Errorf("allocated %d bytes for %d", allocated, len(data))
	}
	if result.NotModeled || result.Malformed {
		t.Errorf("result %+v", result)
	}
}

// TestParseLockVersion11BuildPart: in a version 11 file, a yanked key with a build part names a
// version Bazel 7.2 and 7.3 read differently, so yanked is NULL, counted, and a URL with one is
// counted. Version 28 compares without the build part.
func TestParseLockVersion11BuildPart(t *testing.T) {
	hashes := `"https://bcr.bazel.build/modules/a/1.0/MODULE.bazel": "` + sumA + `",
    "https://bcr.bazel.build/modules/b/1.0+build/MODULE.bazel": "` + sumA + `"`
	result := parseLock([]byte(lockWith("11", hashes, `"a@1.0+build": "CVE"`)))
	want := []string{"a@1.0 false  bcr.bazel.build " + sumA + " "}
	if got := summary(result); strings.Join(got, "\n") != strings.Join(want, "\n") || result.Dropped != 2 {
		t.Errorf("dropped %d\n%s", result.Dropped, strings.Join(got, "\n"))
	}
	selected := hashes + `, "https://bcr.bazel.build/modules/a/1.0/source.json": "` + sumA + `"`
	result = parseLock([]byte(lockWith("28", selected, `"a@1.0+build": "CVE"`)))
	if got := summary(result); len(got) != 1 || got[0] != "a@1.0 true 1 bcr.bazel.build "+sumA+" "+sumA {
		t.Errorf("version 28: %s", strings.Join(got, "\n"))
	}
	// Bazel 7.2 reads keys that differ in a build part as two module versions, 7.3 as one.
	for _, yanked := range []string{`"a@1.0": "x", "a@1.0+b": "y"`, `"a@1.0+b": "x", "a@1.0": "y"`,
		`"a@1.0+b": "x", "a@1.0+c": "y"`} {
		if result := parseLock([]byte(lockWith("11", hashes, yanked))); !result.NotModeled || result.Malformed ||
			len(result.Entries) != 0 {
			t.Errorf("%s: %+v", yanked, result)
		}
	}
	// Every Bazel that writes version 11 reads the same version text twice as one key twice, a key
	// that differs from both only in its build part included.
	for _, yanked := range []string{`"a@1.0+b": "x", "a@1.0+b@extra": "y"`, `"a@1.0+b@extra": "x", "a@1.0+b": "y"`,
		`"a@1.0": "x", "a@1.0@extra": "y"`, `"a@1.0+b": "x", "a@1.0": "y", "a@1.0+b@extra": "z"`,
		`"a@1.0+b": "x", "a@1.0": "y", "a@1.0@extra": "z"`} {
		if result := parseLock([]byte(lockWith("11", hashes, yanked))); result.NotModeled || !result.Malformed ||
			len(result.Entries) != 0 {
			t.Errorf("%s: %+v", yanked, result)
		}
	}
	// No Bazel that writes version 28 compares the build part, so keys that differ in it are one key twice.
	if result := parseLock([]byte(lockWith("28", hashes, `"a@1.0+b": "x", "a@1.0+c": "y"`))); result.NotModeled ||
		!result.Malformed {
		t.Errorf("version 28: %+v", result)
	}
}

// TestParseLockYankedAllocations: a lock file at the size cap made of yanked versions allocates a
// bounded multiple of its size, and lists nothing past the yanked cap.
func TestParseLockYankedAllocations(t *testing.T) {
	if raceEnabled || testing.Short() {
		t.Skip("allocation bound does not apply under -race or -short")
	}
	var builder strings.Builder
	builder.WriteString(`{"lockFileVersion": 28, "moduleExtensions": {}, "registryFileHashes": ` +
		`{"https://r/modules/m/1.0/MODULE.bazel": "not found"}, "selectedYankedVersions": {`)
	for index := 0; builder.Len() < maxLockFileSize-200; index++ {
		if index > 0 {
			builder.WriteString(",")
		}
		fmt.Fprintf(&builder, `"m@%d":"x"`, index)
	}
	builder.WriteString("}}")
	data := []byte(builder.String())
	var before, after runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&before)
	result := parseLock(data)
	runtime.ReadMemStats(&after)
	if allocated := after.TotalAlloc - before.TotalAlloc; allocated > 12*uint64(len(data)) {
		t.Errorf("allocated %d bytes for %d", allocated, len(data))
	}
	if len(result.Entries) != 0 {
		t.Errorf("%d entries listed past the yanked cap", len(result.Entries))
	}
}

// TestParseLockLongYankedKeyAllocations: one selectedYankedVersions key at the size cap, made of
// @ separators or of dot-separated identifiers, allocates a bounded multiple of its size.
func TestParseLockLongYankedKeyAllocations(t *testing.T) {
	if raceEnabled || testing.Short() {
		t.Skip("allocation bound does not apply under -race or -short")
	}
	room := maxLockFileSize - 300
	for name, key := range map[string]string{
		"separators":  "m@1" + strings.Repeat("@", room),
		"identifiers": "m@1" + strings.Repeat(".1", room/2),
	} {
		data := []byte(`{"lockFileVersion": 28, "moduleExtensions": {}, "registryFileHashes": ` +
			`{"https://r/modules/m/1.0/source.json": "not found"}, "selectedYankedVersions": {"` + key + `": "x"}}`)
		var before, after runtime.MemStats
		runtime.GC()
		runtime.ReadMemStats(&before)
		parseLock(data)
		runtime.ReadMemStats(&after)
		if allocated := after.TotalAlloc - before.TotalAlloc; allocated > 12*uint64(len(data)) {
			t.Errorf("%s: allocated %d bytes for %d", name, allocated, len(data))
		}
	}
}

// TestParseLockNumbersNotModeled: a JSON number where Bazel reads a string with nextString, which
// reads it as its text, and a boolean yanked reason, which Gson's own String adapter reads as text,
// list nothing, with bazel_lockfile_not_modeled, not malformed.
func TestParseLockNumbersNotModeled(t *testing.T) {
	source := `"https://bcr.bazel.build/modules/a/1.0/source.json": "` + sumA + `"`
	for name, text := range map[string]string{
		"number yanked reason":  lockWith("28", source, `"a@1.0": 123`),
		"boolean yanked reason": lockWith("11", source, `"a@1.0": true`),
		"number hash": lockWith("28", source+`, "https://bcr.bazel.build/modules/a/1.0/MODULE.bazel": `+
			strings.Repeat("1", 64), ""),
	} {
		if result := parseLock([]byte(text)); !result.NotModeled || result.Malformed || len(result.Entries) != 0 ||
			result.Version == 0 {
			t.Errorf("%s: %+v", name, result)
		}
	}
}

// TestParseLockYankedPastInt: up to lock file version 18, a digits-only identifier past an int in a
// selectedYankedVersions key, which Bazels that parse it with Integer.parseInt refuse, lists
// nothing, with bazel_lockfile_not_modeled, and one that fits an int, or a prerelease identifier
// with a -, which is not digits-only, is read. From version 20, whose every reader parses it with
// Long.parseUnsignedLong, it is read.
func TestParseLockYankedPastInt(t *testing.T) {
	source := `"https://bcr.bazel.build/modules/a/1.0/source.json": "` + sumA + `"`
	for _, key := range []string{"a@2147483648", "a@1.0-2147483648", "a@1.2147483648.0"} {
		for _, version := range []string{"11", "12", "13", "14", "16", "18"} {
			result := parseLock([]byte(lockWith(version, source, `"`+key+`": "bad"`)))
			if !result.NotModeled || len(result.Entries) != 0 {
				t.Errorf("%s in %s: %+v", key, version, result)
			}
		}
	}
	for _, key := range []string{"a@2147483647", "a@1.0-rc-2147483648"} {
		if result := parseLock([]byte(lockWith("16", source, `"`+key+`": "bad"`))); result.NotModeled ||
			result.Malformed || len(result.Entries) != 1 {
			t.Errorf("%s: %+v", key, result)
		}
	}
	big := `"https://bcr.bazel.build/modules/foo/202604011200/source.json": "` + sumA + `"`
	for _, version := range []string{"20", "24", "26", "28"} {
		result := parseLock([]byte(lockWith(version, big, `"foo@202604011200": "bad"`)))
		if got := summary(result); result.NotModeled || result.Malformed || len(got) != 1 ||
			got[0] != "foo@202604011200 true 1 bcr.bazel.build  "+sumA {
			t.Errorf("version %s: %+v", version, result)
		}
	}
}
