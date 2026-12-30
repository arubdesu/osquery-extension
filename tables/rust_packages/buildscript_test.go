package rust_packages

import (
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"math/bits"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/osquery/osquery-go/plugin/table"

	"github.com/macadmins/osquery-extension/pkg/devclients"
	"github.com/macadmins/osquery-extension/pkg/fsscan"
	"github.com/macadmins/osquery-extension/pkg/projectscan"
	"github.com/macadmins/osquery-extension/pkg/testutil"
)

// stableShortHash is Cargo 0.101.0's `short_hash` of a SourceId: rustc-stable-hash 0.1.2's
// StableSipHasher128, SipHash-1-3 with 128-bit output and zero keys, finished as `l*3 + h`, over
// the SourceKind discriminant written as one byte (write_isize below 0xFF), then the canonical
// URL's serialization and 0xFF (`str::hash`), and the u64 written as little-endian hex (`to_hex`).
func stableShortHash(kind byte, canonicalURL string) string {
	msg := append(append([]byte{kind}, canonicalURL...), 0xff)
	v0, v1 := uint64(0x736f6d6570736575), uint64(0x646f72616e646f6d^0xee)
	v2, v3 := uint64(0x6c7967656e657261), uint64(0x7465646279746573)
	round := func() {
		v0 += v1
		v2 += v3
		v1, v3 = bits.RotateLeft64(v1, 13)^v0, bits.RotateLeft64(v3, 16)^v2
		v0 = bits.RotateLeft64(v0, 32)
		v2 += v1
		v0 += v3
		v1, v3 = bits.RotateLeft64(v1, 17)^v2, bits.RotateLeft64(v3, 21)^v0
		v2 = bits.RotateLeft64(v2, 32)
	}
	length := len(msg)
	for ; len(msg) >= 8; msg = msg[8:] {
		word := binary.LittleEndian.Uint64(msg)
		v3 ^= word
		round()
		v0 ^= word
	}
	var tail [8]byte
	copy(tail[:], msg)
	last := uint64(length&0xff)<<56 | binary.LittleEndian.Uint64(tail[:])
	v3 ^= last
	round()
	v0 ^= last
	v2 ^= 0xee
	round()
	round()
	round()
	low := v0 ^ v1 ^ v2 ^ v3
	v1 ^= 0xdd
	round()
	round()
	round()
	high := v0 ^ v1 ^ v2 ^ v3
	var out [8]byte
	binary.LittleEndian.PutUint64(out[:], low*3+high)
	return hex.EncodeToString(out[:])
}

// TestAPackageOfTwoSourcesHasNoVerdict: a crates.io record that is, or may be, one package with
// another record has its verdict withheld, whatever the records' order, though Cargo extracts both
// into one directory, and one beside a record of another package keeps its verdict. With no .cargo
// nothing is counted.
func TestAPackageOfTwoSourcesHasNoVerdict(t *testing.T) {
	home := t.TempDir()
	extracted(t, home, 0, "demo", "1.0.0", cargoOKContent, map[string]string{
		cargoManifestFile: generated("[package]\nname = \"demo\"\nversion = \"1.0.0\"\nbuild = false\n")})
	record := func(source string) string {
		return strings.Replace(registryPackage("demo", "1.0.0"), cratesIO, source, 1)
	}
	for name, test := range map[string]struct {
		first, second string
		known         bool
		withheld      int
	}{
		"one record":            {record(cratesIO), "", true, 0},
		"a trailing slash":      {record(cratesIO), record(cratesIO + "/"), false, 1},
		"a source not decided":  {record(cratesIO), record("registry+https://GITHUB.com/rust-lang/crates.io-index/"), false, 1},
		"another registry":      {record(cratesIO), record("registry+https://example.com/index"), true, 0},
		"no source as Cargo's":  {record(cratesIO + "/"), record("registry+http://github.com/rust-lang/crates.io-index"), false, 0},
		"a record not read":     {record(cratesIO), "", false, 1},
		"a sparse registry too": {record(cratesIO), record("sparse+https://index.crates.io/"), true, 0},
		"a git package too":     {record(cratesIO), record("git+https://github.com/example/demo#" + strings.Repeat("a", 40)), true, 0},
	} {
		for _, records := range [][]string{{test.first, test.second}, {test.second, test.first}} {
			text := cargoLock(records...)
			if name == "a record not read" {
				text = "package = [[\"x\", \"1.0.0\", \"\", \"\", [], \"\"], { name = \"demo\", version = \"1.0.0\", source = \"" + cratesIO + "\" }]\n"
			}
			lock := parseCargo([]byte(text))
			readBuildManifests(testScope(home, 100), &lock)
			known, withheld := false, 0
			for _, entry := range lock.Entries {
				known = known || entry.BuildKnown
				if entry.buildWithheld {
					withheld++
				}
			}
			if len(lock.Entries) == 0 || known != test.known || withheld != test.withheld {
				t.Errorf("%s: entries = %+v, known %v and %d withheld, want %v and %d", name, lock.Entries,
					known, withheld, test.known, test.withheld)
			}
		}
	}
	lock := parseCargo([]byte(cargoLock(record(cratesIO), record(cratesIO+"/"))))
	readBuildManifests(testScope(t.TempDir(), 100), &lock)
	if len(lock.Entries) != 1 || lock.Entries[0].buildWithheld || len(lock.manifestFindings) != 0 {
		t.Errorf("no .cargo: entries = %+v, findings = %v, want nothing counted", lock.Entries, lock.manifestFindings)
	}
}

// TestCratesIOSourceDirectories: the port reproduces the short hashes in Cargo 0.101.0's
// `test_stable_hash` (src/workspace/source_id.rs), where SourceKind::Registry is discriminant 2
// and SparseRegistry 3, and gives the two crates.io directories readBuildManifests opens.
func TestCratesIOSourceDirectories(t *testing.T) {
	for _, test := range []struct {
		kind      byte
		url, want string
	}{
		{2, "https://github.com/rust-lang/crates.io-index", "25cdd57fae9f0462"},
		{2, "https://my-crates.io/", "b2d65deb64f05373"},
		{2, "https://your-crates.io/", "755952de063f5dc4"},
		{3, "sparse+https://my-crates.io", "327cfdbd92dd81e1"},
		{3, "sparse+https://your-crates.io", "64a713b6a6fb7055"},
	} {
		if got := stableShortHash(test.kind, test.url); got != test.want {
			t.Errorf("%d %s: %s, want %s", test.kind, test.url, got, test.want)
		}
	}
	want := []string{"index.crates.io-" + stableShortHash(3, "sparse+https://index.crates.io/"),
		"github.com-" + stableShortHash(2, "https://github.com/rust-lang/crates.io-index")}
	if fmt.Sprint(cratesIOSourceDirs) != fmt.Sprint(want) {
		t.Errorf("cratesIOSourceDirs = %v, want %v", cratesIOSourceDirs, want)
	}
	want = []string{"index.crates.io-" + olderShortHash(3, "sparse+https://index.crates.io/"),
		"github.com-" + olderShortHash(2, "https://github.com/rust-lang/crates.io-index")}
	if fmt.Sprint(olderCratesIOSourceDirs) != fmt.Sprint(want) {
		t.Errorf("olderCratesIOSourceDirs = %v, want %v", olderCratesIOSourceDirs, want)
	}
}

// olderShortHash is the `short_hash` of a SourceId in Cargo 1.84 and earlier: std's SipHasher,
// SipHash-2-4 with 64-bit output and zero keys, over the SourceKind discriminant written as eight
// little-endian bytes (`write_isize`), then the URL's serialization and 0xFF (`str::hash`), and
// the u64 written as little-endian hex. It gives `github.com-1ecc6299db9ec823`, the git index
// directory every Cargo before 1.85 used.
func olderShortHash(kind byte, url string) string {
	msg := append(append([]byte{kind, 0, 0, 0, 0, 0, 0, 0}, url...), 0xff)
	v0, v1 := uint64(0x736f6d6570736575), uint64(0x646f72616e646f6d)
	v2, v3 := uint64(0x6c7967656e657261), uint64(0x7465646279746573)
	round := func() {
		v0 += v1
		v2 += v3
		v1, v3 = bits.RotateLeft64(v1, 13)^v0, bits.RotateLeft64(v3, 16)^v2
		v0 = bits.RotateLeft64(v0, 32)
		v2 += v1
		v0 += v3
		v1, v3 = bits.RotateLeft64(v1, 17)^v2, bits.RotateLeft64(v3, 21)^v0
		v2 = bits.RotateLeft64(v2, 32)
	}
	length := len(msg)
	for ; len(msg) >= 8; msg = msg[8:] {
		word := binary.LittleEndian.Uint64(msg)
		v3 ^= word
		round()
		round()
		v0 ^= word
	}
	var tail [8]byte
	copy(tail[:], msg)
	last := uint64(length&0xff)<<56 | binary.LittleEndian.Uint64(tail[:])
	v3 ^= last
	round()
	round()
	v0 ^= last
	v2 ^= 0xff
	for range 4 {
		round()
	}
	var out [8]byte
	binary.LittleEndian.PutUint64(out[:], v0^v1^v2^v3)
	return hex.EncodeToString(out[:])
}

// TestACopyOnlyInAnOlderCargoDirectoryWithholds: a package extracted only in a directory Cargo
// 1.84 and earlier use, the sparse one or the git one, has runs_at_build NULL, reads incomplete
// and is counted, as a toolchain pinned to such a version builds from it. A package with a copy
// in a current directory keeps its verdict beside an older copy, and one with no copy anywhere
// keeps NULL without the count.
func TestACopyOnlyInAnOlderCargoDirectoryWithholds(t *testing.T) {
	names := []string{"absent", "oldgit", "oldsparse", "both"}
	older := func(home string, dir int, name string) {
		testutil.WriteFile(t, filepath.Join(home, cargoHomeDir, "registry", "src", olderCratesIOSourceDirs[dir],
			name+"-1.0.0", cargoOKFile), cargoOKContent)
	}
	got, warnings := runsAtBuildRows(t, names, func(home string) {
		older(home, 0, "oldsparse")
		older(home, 1, "oldgit")
		older(home, 0, "both")
		extracted(t, home, 0, "both", "1.0.0", cargoOKContent, map[string]string{
			cargoManifestFile: generated("[package]\nname = \"both\"\nversion = \"1.0.0\"\nbuild = false\n")})
	})
	want := map[string]string{"absent": "/1", "oldgit": "/0", "oldsparse": "/0", "both": "0/1"}
	if fmt.Sprint(got) != fmt.Sprint(want) {
		t.Errorf("runs_at_build/scan_complete = %v, want %v", got, want)
	}
	if count := unreadCount(warnings); count != "[count=2]" {
		t.Errorf("warnings = %q, want %s counting 2", warnings, warnBuildManifestsUnread)
	}
}

// TestManifestBuildVerdict: a build script and a proc-macro library are read as Cargo reads them
// from a normalized manifest, an explicit build script path and build.rs leave the verdict to
// their file, and a manifest for another package or any build setting outside the forms the
// table decides is withheld, even beside one that gives 1.
func TestManifestBuildVerdict(t *testing.T) {
	const pkg = "[package]\nname = \"demo\"\nversion = \"1.0.0\"\n"
	const off = pkg + "build = false\n"
	for text, want := range map[string]manifestBuild{
		pkg:                                        {verdict: buildNone, script: buildScriptFile},
		off:                                        {verdict: buildNone},
		pkg + "build = \"build.rs\"\n":             {verdict: buildWithheld, script: "build.rs", scriptRequired: true},
		pkg + "build = \"src/build.rs\"\n":         {verdict: buildWithheld, script: "src/build.rs", scriptRequired: true},
		pkg + "build = \".hidden\"\n":              {verdict: buildWithheld, script: ".hidden", scriptRequired: true},
		pkg + "build = true\n":                     {verdict: buildWithheld},
		pkg + "build = [\"a.rs\", \"b.rs\"]\n":     {verdict: buildWithheld},
		pkg + "build = [\"build.rs\"]\n":           {verdict: buildWithheld},
		pkg + "build = []\n":                       {verdict: buildWithheld},
		pkg + "build = \"\"\n":                     {verdict: buildWithheld},
		pkg + "build = \"/\"\n":                    {verdict: buildWithheld},
		pkg + "build = \"/build.rs\"\n":            {verdict: buildWithheld},
		pkg + "build = \".\"\n":                    {verdict: buildWithheld},
		pkg + "build = \"..\"\n":                   {verdict: buildWithheld},
		pkg + "build = \"a/..\"\n":                 {verdict: buildWithheld},
		pkg + "build = \"a//build.rs\"\n":          {verdict: buildWithheld},
		pkg + "build = \"a\\\\build.rs\"\n":        {verdict: buildWithheld},
		pkg + "build = 1\n":                        {verdict: buildWithheld},
		pkg + "metabuild = [\"helper\"]\n":         {verdict: buildWithheld},
		off + "metabuild = \"helper\"\n":           {verdict: buildWithheld},
		off + "build-script = \"x.rs\"\n":          {verdict: buildWithheld},
		off + "cargo-features = [\"x\"]\n":         {verdict: buildWithheld},
		"cargo-features = [\"metabuild\"]\n" + off: {verdict: buildWithheld},
		off + "[project]\nname = \"demo\"\n":       {verdict: buildWithheld},
		"[project]\nname = \"demo\"\nversion = \"1.0.0\"\nbuild = false\n":                     {verdict: buildWithheld},
		off + "edition = \"2021\"\nautolib = false\n[package.metadata]\nx = 1\n":               {verdict: buildNone},
		off + "[lib]\nproc-macro = true\n":                                                     {verdict: buildRuns},
		pkg + "[lib]\nproc-macro = true\n":                                                     {verdict: buildRuns},
		off + "[lib]\nproc-macro = false\n":                                                    {verdict: buildNone},
		off + "[lib]\ncrate-type = [\"proc-macro\"]\n":                                         {verdict: buildRuns},
		off + "[lib]\ncrate-type = [\"proc-macro\"]\nproc-macro = false\n":                     {verdict: buildWithheld},
		off + "[lib]\ncrate-type = [\"proc-macro\"]\nproc-macro = true\n":                      {verdict: buildWithheld},
		off + "[lib]\ncrate-type = [\"procmacro\"]\n":                                          {verdict: buildWithheld},
		off + "[lib]\ncrate-type = [\"rlib\"]\n":                                               {verdict: buildNone},
		off + "[lib]\ncrate-type = [\"lib\", \"staticlib\", \"cdylib\"]\nproc-macro = false\n": {verdict: buildNone},
		off + "[lib]\ncrate-type = [\"dylib\", \"cdylib\"]\n":                                  {verdict: buildWithheld},
		off + "[lib]\ncrate-type = [\"rlib\", \"rlib\"]\n":                                     {verdict: buildWithheld},
		off + "[lib]\ncrate-type = [\"bin\"]\n":                                                {verdict: buildWithheld},
		off + "[lib]\ncrate-type = [\"Lib\"]\n":                                                {verdict: buildWithheld},
		off + "[lib]\ncrate-type = []\n":                                                       {verdict: buildWithheld},
		off + "[lib]\ncrate-type = \"rlib\"\n":                                                 {verdict: buildWithheld},
		off + "[lib]\ncrate-type = [\"proc-macro\", \"rlib\"]\n":                               {verdict: buildWithheld},
		off + "[lib]\nproc-macro = true\ncrate-type = [\"rlib\"]\n":                            {verdict: buildWithheld},
		off + "[lib]\nproc_macro = true\n":                                                     {verdict: buildWithheld},
		off + "[lib]\ncrate_type = [\"rlib\"]\n":                                               {verdict: buildWithheld},
		off + "[lib]\nplugin = true\n":                                                         {verdict: buildWithheld},
		off + "[lib]\nproc-macro = \"yes\"\n":                                                  {verdict: buildWithheld},
		off + "[lib]\nproc-macro = true\npath = 1\n":                                           {verdict: buildWithheld},
		off + "[lib]\nname = \"a-b\"\n":                                                        {verdict: buildWithheld},
		off + "[lib]\nname = \"\"\n":                                                           {verdict: buildWithheld},
		off + "[lib]\nname = \"demo\"\npath = \"src/lib.rs\"\ntest = false\n":                  {verdict: buildNone},
		"lib = [1]\n" + off:                                                                    {verdict: buildWithheld},
		pkg + "build = \"build.rs\"\n[lib]\nproc_macro = true\n":                               {verdict: buildWithheld},
		pkg + "[lib]\npath = \"src/lib.rs\"\n":                                                 {verdict: buildNone, script: buildScriptFile},
		"[package]\nname = \"other\"\nversion = \"1.0.0\"\nbuild = false\n":                    {verdict: buildWithheld},
		"[package]\nname = \"demo\"\nversion = \"1.0.1\"\nbuild = false\n":                     {verdict: buildWithheld},
		"[package\n": {verdict: buildWithheld},
	} {
		if got := manifestBuildVerdict([]byte(generated(text)), "demo", "1.0.0"); got != want {
			t.Errorf("%q: %+v, want %+v", text, got, want)
		}
	}
}

// extracted writes a package's extracted source under a home's crates.io directory, dir 0 for
// the sparse one and 1 for the git one, with a `.cargo-ok` of ok and the given files.
func extracted(t *testing.T, home string, dir int, name, version, ok string, files map[string]string) string {
	t.Helper()
	base := filepath.Join(home, cargoHomeDir, "registry", "src", cratesIOSourceDirs[dir], name+"-"+version)
	testutil.WriteFile(t, filepath.Join(base, cargoOKFile), ok)
	for file, content := range files {
		testutil.WriteFile(t, filepath.Join(base, file), content)
	}
	return base
}

// TestRunsAtBuildReachesTheTable: a crates.io package's extracted Cargo.toml, in the sparse or
// the git registry's directory, gives runs_at_build, and a package with no extracted source, a
// stale `.cargo-ok` or another source has NULL. The stale copy is counted, which
// TestEveryCopyWithoutAVerdictIsCounted checks, as every row here is incomplete already.
func TestRunsAtBuildReachesTheTable(t *testing.T) {
	names := []string{"buildrs", "gitproto", "macro", "missing", "plain", "stale", "explicit"}
	var records []string
	edges := []string{}
	declared := ""
	for _, name := range names {
		records = append(records, registryPackage(name, "1.0.0"))
		edges = append(edges, name)
		declared += name + " = \"1\"\n"
	}
	records = append(records, lockPackage("app", "0.1.0", "", edges...),
		lockPackage("other", "1.0.0", "registry+https://example.com/index"))
	declared += "other = { version = \"1\", registry = \"corp\" }\n"
	home, _ := projectWith(t, map[string]string{cargoLockFile: cargoLock(records...),
		cargoManifestFile: "[package]\nname = \"app\"\nversion = \"0.1.0\"\n[dependencies]\n" + declared})
	manifest := func(name, extra string) string {
		return generated("[package]\nname = \"" + name + "\"\nversion = \"1.0.0\"\n" + extra)
	}
	extracted(t, home, 0, "buildrs", "1.0.0", cargoOKContent, map[string]string{
		cargoManifestFile: manifest("buildrs", ""), buildScriptFile: "fn main() {}\n"})
	extracted(t, home, 1, "gitproto", "1.0.0", cargoOKContent, map[string]string{
		cargoManifestFile: manifest("gitproto", "build = false\n")})
	extracted(t, home, 0, "macro", "1.0.0", cargoOKContent, map[string]string{
		cargoManifestFile: manifest("macro", "build = false\n[lib]\nproc-macro = true\n")})
	extracted(t, home, 0, "plain", "1.0.0", cargoOKContent, map[string]string{
		cargoManifestFile: manifest("plain", "")})
	extracted(t, home, 0, "stale", "1.0.0", "ok", map[string]string{
		cargoManifestFile: manifest("stale", "build = \"build.rs\"\n")})
	extracted(t, home, 0, "explicit", "1.0.0", cargoOKContent, map[string]string{
		cargoManifestFile: manifest("explicit", "build = \"src/build.rs\"\n"), "src/build.rs": "fn main() {}\n"})
	rows := run(t, roster(map[string]string{"alice": home}), table.QueryContext{})
	got := map[string]string{}
	for _, r := range rows {
		got[r["package_name"]] = r["runs_at_build"] + "/" + r["scan_complete"]
	}
	delete(got, "")
	want := map[string]string{"app": "/0", "buildrs": "1/0", "gitproto": "0/0", "macro": "1/0", "missing": "/0",
		"plain": "0/0", "stale": "/0", "explicit": "1/0", "other": "/0"}
	// The registry dependency leaves the manifest unresolved, so every row is incomplete for
	// that reason alone, the root package is listed, and runs_at_build does not depend on the
	// relationships.
	if fmt.Sprint(got) != fmt.Sprint(want) {
		t.Errorf("runs_at_build/scan_complete = %v, want %v", got, want)
	}
}

// TestRunsAtBuildLeavesCompleteRowsComplete: with established relationships, a package with and
// one without an extracted manifest are both complete.
func TestRunsAtBuildLeavesCompleteRowsComplete(t *testing.T) {
	home, _ := projectWith(t, map[string]string{cargoLockFile: cargoLock(lockPackage("app", "0.1.0", "", "a", "b"),
		registryPackage("a", "1.0.0"), registryPackage("b", "1.0.0")),
		cargoManifestFile: "[package]\nname = \"app\"\nversion = \"0.1.0\"\n[dependencies]\na = \"1\"\nb = \"1\"\n"})
	extracted(t, home, 0, "a", "1.0.0", cargoOKContent, map[string]string{
		cargoManifestFile: generated("[package]\nname = \"a\"\nversion = \"1.0.0\"\nbuild = \"build.rs\"\n"),
		buildScriptFile:   "fn main() {}\n"})
	rows := run(t, roster(map[string]string{"alice": home}), table.QueryContext{})
	got := map[string]string{}
	for _, r := range rows {
		got[r["package_name"]] = r["runs_at_build"] + "/" + r["scan_complete"]
	}
	if len(rows) != 2 || got["a"] != "1/1" || got["b"] != "/1" {
		t.Errorf("rows = %v, want a 1 and b NULL, both complete", got)
	}
}

// TestWithheldVerdictsAreIncompleteAndCounted: a package whose sparse and git copies disagree, and
// one whose manifest has a build setting outside the forms the table decides, have runs_at_build
// NULL, read incomplete, and are counted, while copies that agree and a package with one copy keep
// their verdicts and stay complete.
func TestWithheldVerdictsAreIncompleteAndCounted(t *testing.T) {
	names := []string{"agree", "differ", "metabuild", "procmacro", "single"}
	records := []string{lockPackage("app", "0.1.0", "", names...)}
	declared := ""
	for _, name := range names {
		records = append(records, registryPackage(name, "1.0.0"))
		declared += name + " = \"1\"\n"
	}
	home, _ := projectWith(t, map[string]string{cargoLockFile: cargoLock(records...),
		cargoManifestFile: "[package]\nname = \"app\"\nversion = \"0.1.0\"\n[dependencies]\n" + declared})
	manifest := func(name, extra string) map[string]string {
		return map[string]string{cargoManifestFile: generated("[package]\nname = \"" + name + "\"\nversion = \"1.0.0\"\n" + extra)}
	}
	extracted(t, home, 0, "agree", "1.0.0", cargoOKContent, manifest("agree", "build = false\n"))
	extracted(t, home, 1, "agree", "1.0.0", cargoOKContent, manifest("agree", "build = false\n"))
	extracted(t, home, 0, "differ", "1.0.0", cargoOKContent, manifest("differ", "build = false\n"))
	// The git copy has its build script, so each copy gives a value, and only their disagreement
	// withholds the package.
	differ := manifest("differ", "build = \"build.rs\"\n")
	differ[buildScriptFile] = "fn main() {}\n"
	extracted(t, home, 1, "differ", "1.0.0", cargoOKContent, differ)
	extracted(t, home, 0, "metabuild", "1.0.0", cargoOKContent, manifest("metabuild", "metabuild = [\"helper\"]\n"))
	extracted(t, home, 0, "procmacro", "1.0.0", cargoOKContent,
		manifest("procmacro", "build = false\n[lib]\ncrate-type = [\"procmacro\"]\n"))
	single := manifest("single", "build = \"build.rs\"\n")
	single[buildScriptFile] = "fn main() {}\n"
	extracted(t, home, 1, "single", "1.0.0", cargoOKContent, single)
	rows := run(t, roster(map[string]string{"alice": home}), table.QueryContext{})
	got := map[string]string{}
	for _, r := range rows {
		got[r["package_name"]] = r["runs_at_build"] + "/" + r["scan_complete"]
		if r["package_name"] == "" {
			got[""] = r["warning"]
		}
	}
	want := map[string]string{"agree": "0/1", "differ": "/0", "metabuild": "/0", "procmacro": "/0", "single": "1/1"}
	for name, value := range want {
		if got[name] != value {
			t.Errorf("%s: runs_at_build/scan_complete = %q, want %q", name, got[name], value)
		}
	}
	if !strings.HasPrefix(got[""], "Cargo.toml: the extracted Cargo.toml") || !strings.HasSuffix(got[""], " [count=3]") {
		t.Errorf("warning = %q, want %s counting 3 with no limit", got[""], warnBuildManifestsUnread)
	}
}

// TestALinkedBuildScriptIsNotFollowed: Cargo takes a link to a file as build.rs, and the read
// refuses links, so the package's runs_at_build is NULL rather than 0, and it is counted.
func TestALinkedBuildScriptIsNotFollowed(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("symbolic links need a privilege on Windows")
	}
	home := t.TempDir()
	base := extracted(t, home, 0, "demo", "1.0.0", cargoOKContent, map[string]string{
		cargoManifestFile: generated("[package]\nname = \"demo\"\nversion = \"1.0.0\"\n"), "real.rs": "fn main() {}\n"})
	if err := os.Symlink(filepath.Join(base, "real.rs"), filepath.Join(base, buildScriptFile)); err != nil {
		t.Fatal(err)
	}
	lock := parseCargo([]byte(cargoLock(registryPackage("demo", "1.0.0"))))
	readBuildManifests(testScope(home, 100), &lock)
	if entry := lock.Entries[0]; entry.BuildKnown || !entry.buildWithheld || len(lock.manifestFindings) != 1 {
		t.Errorf("entry = %+v, findings = %v, want runs_at_build withheld and counted", entry, lock.manifestFindings)
	}
}

// testScope is a project scope in home with a budget of reads.
func testScope(home string, budget int) projectscan.ProjectScope {
	return projectscan.ProjectScope{Home: home, Owner: ownerID(), Project: devclients.Project{Rel: "project"},
		Continue: func() bool {
			budget--
			return budget >= 0
		}}
}

// TestPackageManifestsAreCapped: past maxPackageManifests packages, the rest are not read, are
// marked, and one finding counts them with the cap, and a budget that runs out leaves the rest
// unread and counted the same way, without the cap. The cap is every package one lock file lists.
func TestPackageManifestsAreCapped(t *testing.T) {
	if maxPackageManifests != maxEntriesPerFile {
		t.Fatalf("maxPackageManifests = %d, want the per-file package cap %d", maxPackageManifests, maxEntriesPerFile)
	}
	saved := maxPackageManifests
	maxPackageManifests = 4
	t.Cleanup(func() { maxPackageManifests = saved })
	home := t.TempDir()
	var records []string
	for index := range maxPackageManifests + 2 {
		name := fmt.Sprintf("p%03d", index)
		records = append(records, registryPackage(name, "1.0.0"))
		extracted(t, home, 0, name, "1.0.0", cargoOKContent, map[string]string{
			cargoManifestFile: generated("[package]\nname = \"" + name + "\"\nversion = \"1.0.0\"\nbuild = false\n")})
	}
	lock := parseCargo([]byte(cargoLock(records...)))
	readBuildManifests(testScope(home, 1<<20), &lock)
	known, capped := 0, 0
	for _, entry := range lock.Entries {
		if entry.BuildKnown && !entry.RunsAtBuild {
			known++
		}
		if entry.buildWithheld {
			capped++
		}
	}
	if known != maxPackageManifests || capped != 2 || len(lock.manifestFindings) != 1 ||
		lock.manifestFindings[0] != (projectscan.Warning{Code: warnBuildManifestsUnread, Count: 2,
			Limit: int64(maxPackageManifests)}) {
		t.Errorf("known = %d, capped = %d, findings = %v, want %d, 2 and one count with the cap", known,
			capped, lock.manifestFindings, maxPackageManifests)
	}
	// The probe, then the sparse copy's directory probe, its `.cargo-ok` identity, its bytes,
	// Cargo.toml and the identity again, the git copy's directory probe, and the sparse copy's
	// identity checked again after it.
	lock = parseCargo([]byte(cargoLock(records[:3]...)))
	readBuildManifests(testScope(home, 8), &lock)
	if !lock.Entries[0].BuildKnown || lock.Entries[1].BuildKnown || !lock.Entries[1].buildWithheld ||
		!lock.Entries[2].buildWithheld || len(lock.manifestFindings) != 1 ||
		lock.manifestFindings[0] != (projectscan.Warning{Code: warnBuildManifestsUnread, Count: 2}) {
		t.Errorf("a short budget: %+v, findings = %v, want the first read and two counted", lock.Entries,
			lock.manifestFindings)
	}
	lock = parseCargo([]byte(cargoLock(records[:2]...)))
	readBuildManifests(testScope(home, 0), &lock)
	if lock.Entries[0].BuildKnown || len(lock.manifestFindings) != 1 || lock.manifestFindings[0].Count != 2 {
		t.Errorf("no budget: %+v, findings = %v, want both counted", lock.Entries, lock.manifestFindings)
	}
	// A budget that runs out on the last package the cap allows reads one package fewer than the
	// cap, so the count has no limit. With only git copies each package takes eight budget checks:
	// the sparse directory probe, the git directory probe, its `.cargo-ok` identity, its bytes,
	// Cargo.toml and the identity again, the sparse copy's absence checked again, and the git
	// copy's identity checked once more after it.
	gitHome := t.TempDir()
	for index := range maxPackageManifests {
		name := fmt.Sprintf("p%03d", index)
		extracted(t, gitHome, 1, name, "1.0.0", cargoOKContent, map[string]string{
			cargoManifestFile: generated("[package]\nname = \"" + name + "\"\nversion = \"1.0.0\"\nbuild = false\n")})
	}
	lock = parseCargo([]byte(cargoLock(records[:maxPackageManifests]...)))
	readBuildManifests(testScope(gitHome, 1+8*(maxPackageManifests-1)), &lock)
	if len(lock.manifestFindings) != 1 ||
		lock.manifestFindings[0] != (projectscan.Warning{Code: warnBuildManifestsUnread, Count: 1}) {
		t.Errorf("a budget out on the last package: findings = %v, want one counted with no limit",
			lock.manifestFindings)
	}
}

// BenchmarkBuildManifestsAtTheCap reads a project whose lock file lists maxPackageManifests
// crates.io packages, every one extracted, half with `build = false` and half with no
// `package.build` and a build.rs, so half the packages take a third read.
func BenchmarkBuildManifestsAtTheCap(b *testing.B) {
	home := b.TempDir()
	records := make([]string, 0, maxPackageManifests)
	for index := range maxPackageManifests {
		name := fmt.Sprintf("crate%05d", index)
		records = append(records, registryPackage(name, "1.0.0"))
		base := filepath.Join(home, cargoHomeDir, "registry", "src", cratesIOSourceDirs[0], name+"-1.0.0")
		if err := os.MkdirAll(base, 0o755); err != nil {
			b.Fatal(err)
		}
		manifest := benchManifest(name, index%2 == 0)
		files := map[string]string{cargoOKFile: cargoOKContent, cargoManifestFile: manifest}
		if index%2 == 1 {
			files[buildScriptFile] = "fn main() {}\n"
		}
		for file, content := range files {
			if err := os.WriteFile(filepath.Join(base, file), []byte(content), 0o644); err != nil {
				b.Fatal(err)
			}
		}
	}
	data := []byte(cargoLock(records...))
	b.ReportAllocs()
	b.ResetTimer()
	for range b.N {
		b.StopTimer()
		lock := parseCargo(data)
		b.StartTimer()
		readBuildManifests(testScope(home, 1<<30), &lock)
		if len(lock.manifestFindings) != 0 || !lock.Entries[0].BuildKnown {
			b.Fatalf("findings = %v, entry = %+v", lock.manifestFindings, lock.Entries[0])
		}
	}
}

// benchManifest is a normalized Cargo.toml of the size `cargo package` writes for a small crate,
// about 1.3 KB, with `build = false` when explicit is set.
func benchManifest(name string, explicit bool) string {
	build := ""
	if explicit {
		build = "build = false\n"
	}
	return "# THIS FILE IS AUTOMATICALLY GENERATED BY CARGO\n#\n# When uploading crates to the registry Cargo will " +
		"automatically\n# \"normalize\" Cargo.toml files for maximal compatibility\n\n[package]\nedition = \"2021\"\n" +
		"rust-version = \"1.70\"\nname = \"" + name + "\"\nversion = \"1.0.0\"\nauthors = [\"Example <a@example.com>\"]\n" +
		build + "autolib = false\nautobins = false\nautoexamples = false\nautotests = false\nautobenches = false\n" +
		"description = \"A crate used to measure reading extracted manifests.\"\nreadme = \"README.md\"\n" +
		"keywords = [\"bench\", \"cargo\"]\ncategories = [\"development-tools\"]\nlicense = \"MIT OR Apache-2.0\"\n" +
		"repository = \"https://github.com/example/" + name + "\"\n\n[features]\ndefault = [\"std\"]\nstd = []\n" +
		"alloc = []\n\n[lib]\nname = \"" + name + "\"\npath = \"src/lib.rs\"\n\n[dependencies.serde]\n" +
		"version = \"1.0.200\"\nfeatures = [\"derive\"]\noptional = true\n\n[dependencies.libc]\nversion = \"0.2\"\n" +
		"default-features = false\n\n[dev-dependencies.proptest]\nversion = \"1\"\n\n[build-dependencies.cc]\n" +
		"version = \"1.0\"\n\n[target.'cfg(unix)'.dependencies.nix]\nversion = \"0.29\"\n"
}

// runsAtBuildRows runs the table on a project whose root package depends on each of names from
// crates.io, after setup writes their extracted copies in the home, and returns each package's
// runs_at_build and scan_complete, joined by `/`, and the project's warning rows.
func runsAtBuildRows(t *testing.T, names []string, setup func(home string)) (map[string]string, []string) {
	t.Helper()
	records := []string{lockPackage("app", "0.1.0", "", names...)}
	declared := ""
	for _, name := range names {
		records = append(records, registryPackage(name, "1.0.0"))
		declared += name + " = \"1\"\n"
	}
	home, _ := projectWith(t, map[string]string{cargoLockFile: cargoLock(records...),
		cargoManifestFile: "[package]\nname = \"app\"\nversion = \"0.1.0\"\n[dependencies]\n" + declared})
	setup(home)
	got := map[string]string{}
	var warnings []string
	for _, r := range run(t, roster(map[string]string{"alice": home}), table.QueryContext{}) {
		if r["package_name"] == "" {
			warnings = append(warnings, r["warning"])
			continue
		}
		got[r["package_name"]] = r["runs_at_build"] + "/" + r["scan_complete"]
	}
	return got, warnings
}

// unreadCount returns the count of the rust_build_manifests_unread warning among warnings, or
// "" when there is none.
func unreadCount(warnings []string) string {
	for _, warning := range warnings {
		if strings.HasPrefix(warning, "Cargo.toml: the extracted Cargo.toml") {
			return warning[strings.LastIndex(warning, " ")+1:]
		}
	}
	return ""
}

// TestEveryCopyWithoutAVerdictIsCounted: a package with an extracted copy that is withheld or
// establishes nothing has runs_at_build NULL, reads incomplete and is counted, whatever its other
// copy says and in either order: a copy outside the allowlist beside a stale `.cargo-ok`, a
// `[project]` manifest with no `[package]`, a Cargo.toml that cannot be read and a build.rs the
// reads refuse. A package with no extracted copy keeps NULL without the count.
func TestEveryCopyWithoutAVerdictIsCounted(t *testing.T) {
	names := []string{"absent", "brokenbuild", "legacy", "plain", "sparsemeta", "gitmeta", "unreadable"}
	manifest := func(name, extra string) map[string]string {
		return map[string]string{cargoManifestFile: generated("[package]\nname = \"" + name + "\"\nversion = \"1.0.0\"\n" + extra)}
	}
	got, warnings := runsAtBuildRows(t, names, func(home string) {
		extracted(t, home, 0, "plain", "1.0.0", cargoOKContent, manifest("plain", "build = false\n"))
		extracted(t, home, 0, "sparsemeta", "1.0.0", cargoOKContent, manifest("sparsemeta", "metabuild = [\"helper\"]\n"))
		extracted(t, home, 1, "sparsemeta", "1.0.0", "ok", manifest("sparsemeta", "build = false\n"))
		extracted(t, home, 0, "gitmeta", "1.0.0", "ok", manifest("gitmeta", "build = false\n"))
		extracted(t, home, 1, "gitmeta", "1.0.0", cargoOKContent, manifest("gitmeta", "metabuild = [\"helper\"]\n"))
		extracted(t, home, 0, "legacy", "1.0.0", cargoOKContent, map[string]string{
			cargoManifestFile: generated("[project]\nname = \"legacy\"\nversion = \"1.0.0\"\nbuild = \"build.rs\"\n")})
		base := extracted(t, home, 0, "unreadable", "1.0.0", cargoOKContent, nil)
		if err := os.MkdirAll(filepath.Join(base, cargoManifestFile), 0o755); err != nil {
			t.Fatal(err)
		}
		base = extracted(t, home, 0, "brokenbuild", "1.0.0", cargoOKContent, manifest("brokenbuild", ""))
		testutil.WriteFile(t, filepath.Join(base, "real.rs"), "fn main() {}\n")
		if err := os.Link(filepath.Join(base, "real.rs"), filepath.Join(base, buildScriptFile)); err != nil {
			t.Fatal(err)
		}
	})
	want := map[string]string{"absent": "/1", "brokenbuild": "/0", "legacy": "/0", "plain": "0/1",
		"sparsemeta": "/0", "gitmeta": "/0", "unreadable": "/0"}
	if fmt.Sprint(got) != fmt.Sprint(want) {
		t.Errorf("runs_at_build/scan_complete = %v, want %v", got, want)
	}
	if count := unreadCount(warnings); count != "[count=5]" {
		t.Errorf("warnings = %q, want %s counting 5", warnings, warnBuildManifestsUnread)
	}
}

// TestManifestBuildVerdictTypesAndLinks: a `[package]` or `[lib]` value of a type Cargo's
// deserializer refuses, a key Cargo refuses without `cargo-features`, `default-run`, a
// `rust-version` the edition refuses and `links` with no build script are withheld, while the
// same manifests with values Cargo takes keep their verdicts. `links` with no `package.build`
// leaves the build script to build.rs.
func TestManifestBuildVerdictTypesAndLinks(t *testing.T) {
	const off = "[package]\nname = \"demo\"\nversion = \"1.0.0\"\nbuild = false\n"
	const pkg = "[package]\nname = \"demo\"\nversion = \"1.0.0\"\n"
	for text, want := range map[string]manifestBuild{
		off + "links = \"foo\"\n":                                     {verdict: buildWithheld},
		off + "links = \"foo\"\n[lib]\nproc-macro = true\n":           {verdict: buildWithheld},
		pkg + "links = \"foo\"\n":                                     {verdict: buildNone, script: buildScriptFile, scriptRequired: true},
		pkg + "links = \"foo\"\n[lib]\nproc-macro = true\n":           {verdict: buildRuns, script: buildScriptFile, scriptRequired: true},
		pkg + "links = \"foo\"\nbuild = \"build.rs\"\n":               {verdict: buildWithheld, script: "build.rs", scriptRequired: true},
		pkg + "links = \"foo\"\nbuild = true\n":                       {verdict: buildWithheld},
		off + "links = 1\n":                                           {verdict: buildWithheld},
		off + "[lib]\ntest = \"no\"\n":                                {verdict: buildWithheld},
		off + "[lib]\ntest = false\nharness = false\ndoc = true\n":    {verdict: buildNone},
		off + "[lib]\nfilename = 1\n":                                 {verdict: buildWithheld},
		off + "[lib]\nrequired-features = \"a\"\n":                    {verdict: buildWithheld},
		off + "[lib]\nedition = \"2021\"\n":                           {verdict: buildNone},
		off + "[lib]\nedition = \"2030\"\n":                           {verdict: buildWithheld},
		off + "autolib = \"no\"\n":                                    {verdict: buildWithheld},
		off + "exclude = \"x\"\n":                                     {verdict: buildWithheld},
		off + "publish = [\"a\", 1]\n":                                {verdict: buildWithheld},
		off + "publish = false\nreadme = false\nkeywords = [\"a\"]\n": {verdict: buildNone},
		off + "edition = 2021\n":                                      {verdict: buildWithheld},
		off + "edition = \"2030\"\n":                                  {verdict: buildWithheld},
		off + "edition = \"2021\"\nrust-version = \"1.56\"\n":         {verdict: buildNone},
		off + "edition = \"2021\"\nrust-version = \"1.40\"\n":         {verdict: buildWithheld},
		off + "rust-version = 1.7\n":                                  {verdict: buildWithheld},
		off + "resolver = \"2\"\n":                                    {verdict: buildNone},
		off + "resolver = \"4\"\n":                                    {verdict: buildWithheld},
		off + "description.workspace = true\n":                        {verdict: buildWithheld},
		off + "default-run = \"tool\"\n":                              {verdict: buildWithheld},
		off + "im-a-teapot = true\n":                                  {verdict: buildWithheld},
		off + "default-target = \"x86_64-unknown-linux-gnu\"\n":       {verdict: buildWithheld},
		off + "forced-target = \"x86_64-unknown-linux-gnu\"\n":        {verdict: buildWithheld},
		off + "[package.metadata]\nx = [1, \"a\"]\n":                  {verdict: buildNone},
	} {
		if got := manifestBuildVerdict([]byte(generated(text)), "demo", "1.0.0"); got != want {
			t.Errorf("%q: %+v, want %+v", text, got, want)
		}
	}
}

// TestRefusedExtractedManifestsAreWithheld: an extracted manifest Cargo refuses, as a `links`
// with `build = false`, a `links` with neither `package.build` nor build.rs, or a `[lib]` value of
// the wrong type, has runs_at_build NULL, reads incomplete and is counted, and a `links` with a
// build.rs gives 1.
func TestRefusedExtractedManifestsAreWithheld(t *testing.T) {
	names := []string{"badtype", "linked", "linkedbuildrs", "linkednobuild"}
	manifest := func(name, extra string) map[string]string {
		return map[string]string{cargoManifestFile: generated("[package]\nname = \"" + name + "\"\nversion = \"1.0.0\"\n" + extra)}
	}
	got, warnings := runsAtBuildRows(t, names, func(home string) {
		extracted(t, home, 0, "linked", "1.0.0", cargoOKContent, manifest("linked", "links = \"foo\"\nbuild = false\n"))
		extracted(t, home, 0, "badtype", "1.0.0", cargoOKContent,
			manifest("badtype", "build = false\n[lib]\ntest = \"no\"\n"))
		extracted(t, home, 0, "linkednobuild", "1.0.0", cargoOKContent, manifest("linkednobuild", "links = \"foo\"\n"))
		files := manifest("linkedbuildrs", "links = \"foo\"\n")
		files[buildScriptFile] = "fn main() {}\n"
		extracted(t, home, 0, "linkedbuildrs", "1.0.0", cargoOKContent, files)
	})
	want := map[string]string{"badtype": "/0", "linked": "/0", "linkedbuildrs": "1/1", "linkednobuild": "/0"}
	if fmt.Sprint(got) != fmt.Sprint(want) {
		t.Errorf("runs_at_build/scan_complete = %v, want %v", got, want)
	}
	if count := unreadCount(warnings); count != "[count=3]" {
		t.Errorf("warnings = %q, want %s counting 3", warnings, warnBuildManifestsUnread)
	}
}

// TestAMarkerReplacedDuringTheReadsWithholds: when the `.cargo-ok` read first is removed, or
// replaced by one with the same bytes, while the extraction's files are read, as when Cargo
// removes and extracts the package again, the package is withheld and counted, while an
// extraction left as it is keeps its verdict.
func TestAMarkerReplacedDuringTheReadsWithholds(t *testing.T) {
	for change, wantKnown := range map[string]bool{"none": true, "removed": false, "replaced": false} {
		home := t.TempDir()
		base := extracted(t, home, 0, "demo", "1.0.0", cargoOKContent, map[string]string{
			cargoManifestFile: generated("[package]\nname = \"demo\"\nversion = \"1.0.0\"\nbuild = false\n")})
		saved := seams
		t.Cleanup(func() { seams = saved })
		seams.CloudPlaceholder = func(file *os.File) (bool, error) {
			if change != "none" && strings.HasSuffix(file.Name(), filepath.Join("demo-1.0.0", cargoManifestFile)) {
				// The new marker is written before the old one goes, so the two are distinct
				// files on any filesystem, which a removal and a new file need not be.
				marker := filepath.Join(base, cargoOKFile)
				if change == "replaced" {
					testutil.WriteFile(t, marker+".new", cargoOKContent)
					if err := os.Rename(marker+".new", marker); err != nil {
						t.Error(err)
					}
				} else if err := os.Remove(marker); err != nil {
					t.Error(err)
				}
			}
			return false, nil
		}
		lock := parseCargo([]byte(cargoLock(registryPackage("demo", "1.0.0"))))
		readBuildManifests(testScope(home, 100), &lock)
		seams = saved
		entry := lock.Entries[0]
		if entry.BuildKnown != wantKnown || entry.buildWithheld == wantKnown || len(lock.manifestFindings) != map[bool]int{true: 0, false: 1}[wantKnown] {
			t.Errorf("%s: entry = %+v, findings = %v, want known %v", change, entry, lock.manifestFindings, wantKnown)
		}
	}
}

// TestAMarkerReplacedAfterItsReadWithholds: a `.cargo-ok` replaced by another file with the same
// bytes right after its bytes were read differs from the identity taken before the read, so the
// package is withheld and counted rather than compared with the replacement.
func TestAMarkerReplacedAfterItsReadWithholds(t *testing.T) {
	home := t.TempDir()
	base := extracted(t, home, 0, "demo", "1.0.0", cargoOKContent, map[string]string{
		cargoManifestFile: generated("[package]\nname = \"demo\"\nversion = \"1.0.0\"\nbuild = false\n")})
	saved := seams
	t.Cleanup(func() { seams = saved })
	replaced := false
	seams.CloudPlaceholder = func(file *os.File) (bool, error) {
		if !replaced && strings.HasSuffix(file.Name(), filepath.Join("demo-1.0.0", cargoOKFile)) {
			replaced = true
			// The replacement has the same valid bytes, so only its identity tells it apart, which
			// an identity taken after the read would not. The open marker is moved aside before the
			// new one takes its name, as Windows may refuse a rename over a file that is open, and
			// the reads open files with FILE_SHARE_DELETE, which lets the open file itself be moved.
			marker := filepath.Join(base, cargoOKFile)
			testutil.WriteFile(t, marker+".new", cargoOKContent)
			if err := os.Rename(marker, marker+".old"); err != nil {
				t.Error(err)
			}
			if err := os.Rename(marker+".new", marker); err != nil {
				t.Error(err)
			}
		}
		return false, nil
	}
	lock := parseCargo([]byte(cargoLock(registryPackage("demo", "1.0.0"))))
	readBuildManifests(testScope(home, 100), &lock)
	if entry := lock.Entries[0]; !replaced || entry.BuildKnown || !entry.buildWithheld || len(lock.manifestFindings) != 1 {
		t.Errorf("replaced %v, entry = %+v, findings = %v, want withheld and counted", replaced, entry,
			lock.manifestFindings)
	}
}

// TestTheBudgetIsCheckedBeforeTheLastMarkerOpen: a budget that runs out after the manifest is
// read stops the reads before `.cargo-ok` is opened again, so the package is left unread and
// counted, while one more check gives the verdict. The lock file names the sparse source, so only
// the sparse directory is looked up, and the last check before a verdict is the one before that
// open rather than one before a lookup of the git directory.
func TestTheBudgetIsCheckedBeforeTheLastMarkerOpen(t *testing.T) {
	// The .cargo probe, the directory probe, the `.cargo-ok` identity, its bytes, Cargo.toml and
	// the last `.cargo-ok` open.
	for budget, wantKnown := range map[int]bool{5: false, 6: true} {
		home := t.TempDir()
		extracted(t, home, 0, "demo", "1.0.0", cargoOKContent, map[string]string{
			cargoManifestFile: generated("[package]\nname = \"demo\"\nversion = \"1.0.0\"\nbuild = false\n")})
		lock := parseCargo([]byte(cargoLock(lockPackage("demo", "1.0.0", cratesIOSparseSource))))
		readBuildManifests(testScope(home, budget), &lock)
		entry := lock.Entries[0]
		if entry.BuildKnown != wantKnown || entry.buildWithheld == wantKnown || entry.RunsAtBuild ||
			len(lock.manifestFindings) != map[bool]int{true: 0, false: 1}[wantKnown] {
			t.Errorf("budget %d: entry = %+v, findings = %v, want known %v", budget, entry, lock.manifestFindings,
				wantKnown)
		}
	}
}

// TestAnExtractionOnOtherStorageIsNotRead: a package directory under a .cargo the probe passes,
// on a network filesystem the home is not on, as a mount inside .cargo is, is probed before its
// `.cargo-ok` is opened, and is not read, so the package is withheld and counted, while a
// directory on the home's own kind of storage is read.
func TestAnExtractionOnOtherStorageIsNotRead(t *testing.T) {
	home := t.TempDir()
	extracted(t, home, 0, "demo", "1.0.0", cargoOKContent, map[string]string{
		cargoManifestFile: generated("[package]\nname = \"demo\"\nversion = \"1.0.0\"\nbuild = false\n")})
	saved := seams
	t.Cleanup(func() { seams = saved })
	opened := false
	seams.CloudPlaceholder = func(file *os.File) (bool, error) {
		opened = true
		return false, nil
	}
	seams.ProbeProject = func(base, rel string) error {
		if strings.Contains(filepath.ToSlash(rel), registrySrcDir) {
			return fsscan.ErrNetworkFilesystem
		}
		return nil
	}
	for _, storage := range []fsscan.ErrClass{fsscan.ClassNone, fsscan.ClassNetworkFilesystem} {
		opened = false
		scope := testScope(home, 100)
		scope.Storage = storage
		lock := parseCargo([]byte(cargoLock(registryPackage("demo", "1.0.0"))))
		readBuildManifests(scope, &lock)
		entry, read := lock.Entries[0], storage == fsscan.ClassNetworkFilesystem
		if opened != read || entry.BuildKnown != read || entry.buildWithheld == read ||
			len(lock.manifestFindings) != map[bool]int{true: 0, false: 1}[read] {
			t.Errorf("home storage %q: opened %v, entry = %+v, findings = %v, want read %v", storage, opened,
				entry, lock.manifestFindings, read)
		}
	}
}

// TestAnInconclusiveExtractionProbeWithholds: a package directory whose probe fails without
// establishing its storage, by an I/O error, a denial or a refused origin, has no `.cargo-ok`
// opened, so a copy that would give a verdict is withheld and counted, and a copy found absent
// earlier whose second probe fails is not taken as still absent.
func TestAnInconclusiveExtractionProbeWithholds(t *testing.T) {
	gitBase := extractionBase(cratesIOSourceDirs[1], "demo", "1.0.0")
	sparseBase := extractionBase(cratesIOSourceDirs[0], "demo", "1.0.0")
	for _, failure := range []error{errors.New("probe failed"), fs.ErrPermission, fsscan.ErrUnsupportedOrigin} {
		for _, copyProbed := range []string{"read", "absent"} {
			home := t.TempDir()
			extracted(t, home, 1, "demo", "1.0.0", cargoOKContent, map[string]string{
				cargoManifestFile: generated("[package]\nname = \"demo\"\nversion = \"1.0.0\"\nbuild = false\n")})
			saved := seams
			t.Cleanup(func() { seams = saved })
			sparseProbes := 0
			seams.ProbeProject = func(base, rel string) error {
				switch {
				case copyProbed == "read" && rel == gitBase:
					return failure
				case copyProbed == "absent" && rel == sparseBase:
					// The first probe finds the sparse copy absent, and the one before the verdict
					// fails.
					if sparseProbes++; sparseProbes > 1 {
						return failure
					}
				}
				return saved.ProbeProject(base, rel)
			}
			lock := parseCargo([]byte(cargoLock(registryPackage("demo", "1.0.0"))))
			readBuildManifests(testScope(home, 100), &lock)
			seams = saved
			entry := lock.Entries[0]
			if entry.BuildKnown || !entry.buildWithheld || len(lock.manifestFindings) != 1 {
				t.Errorf("%v on the %s copy: entry = %+v, findings = %v, want withheld and counted", failure,
					copyProbed, entry, lock.manifestFindings)
			}
		}
	}
}

// TestAnExplicitBuildScriptDirectoryIsProbed: the directory of a build script the manifest names
// in a subdirectory is probed before the script is opened, as a mount inside the extraction is not
// one the probe of the extraction sees, so a script on a network filesystem the home is not on, or
// one whose directory probe fails, is not opened and the package is withheld and counted, while a
// script on the home's own kind of storage runs at build.
func TestAnExplicitBuildScriptDirectoryIsProbed(t *testing.T) {
	scriptDir := filepath.Join(extractionBase(cratesIOSourceDirs[0], "demo", "1.0.0"), "scripts")
	for name, failure := range map[string]error{
		"local": nil, "network": fsscan.ErrNetworkFilesystem, "failed": errors.New("probe failed"),
	} {
		home := t.TempDir()
		extracted(t, home, 0, "demo", "1.0.0", cargoOKContent, map[string]string{
			cargoManifestFile:  generated("[package]\nname = \"demo\"\nversion = \"1.0.0\"\nbuild = \"scripts/build.rs\"\n"),
			"scripts/build.rs": "fn main() {}\n"})
		saved := seams
		t.Cleanup(func() { seams = saved })
		probed, opened := false, false
		seams.ProbeProject = func(base, rel string) error {
			if rel == scriptDir {
				probed = true
				return failure
			}
			return saved.ProbeProject(base, rel)
		}
		seams.CloudPlaceholder = func(file *os.File) (bool, error) {
			opened = opened || strings.HasSuffix(filepath.ToSlash(file.Name()), "scripts/build.rs")
			return false, nil
		}
		lock := parseCargo([]byte(cargoLock(registryPackage("demo", "1.0.0"))))
		readBuildManifests(testScope(home, 100), &lock)
		seams = saved
		entry, read := lock.Entries[0], failure == nil
		if !probed || opened != read || entry.BuildKnown != read || entry.RunsAtBuild != read ||
			entry.buildWithheld == read || len(lock.manifestFindings) != map[bool]int{true: 0, false: 1}[read] {
			t.Errorf("%s: probed %v, opened %v, entry = %+v, findings = %v, want read %v", name, probed, opened,
				entry, lock.manifestFindings, read)
		}
	}
}

// TestARefusedCargoHomeWithholdsAndCounts: a .cargo the storage checks refuse, in a cloud storage
// provider's folder or on a network filesystem the home is not on, is not read, so every package
// it would be read for is withheld and counted, while a home with no .cargo marks nothing, as it
// holds no extraction.
func TestARefusedCargoHomeWithholdsAndCounts(t *testing.T) {
	for _, refusal := range []string{"cloud", "network", "absent"} {
		home := t.TempDir()
		if refusal != "absent" {
			extracted(t, home, 0, "demo", "1.0.0", cargoOKContent, map[string]string{
				cargoManifestFile: generated("[package]\nname = \"demo\"\nversion = \"1.0.0\"\nbuild = false\n")})
		}
		saved := seams
		t.Cleanup(func() { seams = saved })
		seams.UnderCloudStorage = func(rel string) bool { return refusal == "cloud" && rel == cargoHomeDir }
		seams.ProbeProject = func(base, rel string) error {
			if refusal == "network" && rel == cargoHomeDir {
				return fsscan.ErrNetworkFilesystem
			}
			return saved.ProbeProject(base, rel)
		}
		lock := parseCargo([]byte(cargoLock(registryPackage("demo", "1.0.0"), registryPackage("other", "1.0.0"))))
		readBuildManifests(testScope(home, 100), &lock)
		seams = saved
		withheld := refusal != "absent"
		want := []projectscan.Warning(nil)
		if withheld {
			want = []projectscan.Warning{{Code: warnBuildManifestsUnread, Count: 2}}
		}
		for _, entry := range lock.Entries {
			if entry.BuildKnown || entry.buildWithheld != withheld {
				t.Errorf("%s: entry = %+v, want withheld %v", refusal, entry, withheld)
			}
		}
		if fmt.Sprint(lock.manifestFindings) != fmt.Sprint(want) {
			t.Errorf("%s: findings = %v, want %v", refusal, lock.manifestFindings, want)
		}
	}
}

// TestAnEarlierCopyReextractedDuringTheLaterReadWithholds: both copies say no build script when
// each is read, but the sparse copy is extracted again with one while the git copy is read, so the
// copies on disk differ. The sparse copy's `.cargo-ok` is checked again after the git copy is
// read, so the package is withheld and counted rather than given the verdict of copies that were
// never on disk together.
func TestAnEarlierCopyReextractedDuringTheLaterReadWithholds(t *testing.T) {
	home := t.TempDir()
	noScript := map[string]string{
		cargoManifestFile: generated("[package]\nname = \"demo\"\nversion = \"1.0.0\"\nbuild = false\n")}
	sparse := extracted(t, home, 0, "demo", "1.0.0", cargoOKContent, noScript)
	extracted(t, home, 1, "demo", "1.0.0", cargoOKContent, noScript)
	saved := seams
	t.Cleanup(func() { seams = saved })
	reextracted := false
	seams.CloudPlaceholder = func(file *os.File) (bool, error) {
		gitManifest := filepath.Join(cratesIOSourceDirs[1], "demo-1.0.0", cargoManifestFile)
		if !reextracted && strings.HasSuffix(file.Name(), gitManifest) {
			reextracted = true
			testutil.WriteFile(t, filepath.Join(sparse, cargoManifestFile),
				generated("[package]\nname = \"demo\"\nversion = \"1.0.0\"\n"))
			testutil.WriteFile(t, filepath.Join(sparse, buildScriptFile), "fn main() {}\n")
			// The new marker is written before the old one goes, so the two are distinct files on
			// any filesystem, which a removal and a new file need not be.
			marker := filepath.Join(sparse, cargoOKFile)
			testutil.WriteFile(t, marker+".new", cargoOKContent)
			if err := os.Rename(marker+".new", marker); err != nil {
				t.Error(err)
			}
		}
		return false, nil
	}
	lock := parseCargo([]byte(cargoLock(registryPackage("demo", "1.0.0"))))
	readBuildManifests(testScope(home, 100), &lock)
	if entry := lock.Entries[0]; !reextracted || entry.BuildKnown || !entry.buildWithheld || len(lock.manifestFindings) != 1 {
		t.Errorf("reextracted %v, entry = %+v, findings = %v, want withheld and counted", reextracted, entry,
			lock.manifestFindings)
	}
}

// TestACopyThatChangesAfterItsCheckWithholds: the sparse copy says no build script when it is read
// and the git copy is absent. When the sparse copy is extracted again with a build script while
// the git copy is looked up, the sparse copy's `.cargo-ok` is checked again after that lookup, so
// the package is withheld and counted, while copies left as they are keep their verdict.
func TestACopyThatChangesAfterItsCheckWithholds(t *testing.T) {
	for _, change := range []bool{false, true} {
		home := t.TempDir()
		sparse := extracted(t, home, 0, "demo", "1.0.0", cargoOKContent, map[string]string{
			cargoManifestFile: generated("[package]\nname = \"demo\"\nversion = \"1.0.0\"\nbuild = false\n")})
		saved := seams
		t.Cleanup(func() { seams = saved })
		reextracted := false
		seams.ProbeProject = func(base, rel string) error {
			gitBase := filepath.Join(cratesIOSourceDirs[1], "demo-1.0.0")
			if change && !reextracted && strings.HasSuffix(rel, gitBase) {
				reextracted = true
				testutil.WriteFile(t, filepath.Join(sparse, cargoManifestFile),
					generated("[package]\nname = \"demo\"\nversion = \"1.0.0\"\n"))
				testutil.WriteFile(t, filepath.Join(sparse, buildScriptFile), "fn main() {}\n")
				marker := filepath.Join(sparse, cargoOKFile)
				testutil.WriteFile(t, marker+".new", cargoOKContent)
				if err := os.Rename(marker+".new", marker); err != nil {
					t.Error(err)
				}
			}
			return saved.ProbeProject(base, rel)
		}
		lock := parseCargo([]byte(cargoLock(registryPackage("demo", "1.0.0"))))
		readBuildManifests(testScope(home, 100), &lock)
		seams = saved
		entry := lock.Entries[0]
		if reextracted != change || entry.BuildKnown == change || entry.buildWithheld != change ||
			entry.RunsAtBuild || len(lock.manifestFindings) != map[bool]int{false: 0, true: 1}[change] {
			t.Errorf("reextracted %v: entry = %+v, findings = %v, want withheld %v", change, entry,
				lock.manifestFindings, change)
		}
	}
}

// TestACopyThatAppearsAfterItWasFoundAbsentWithholds: the sparse copy is absent when it is looked
// up and the git copy says no build script. When a sparse copy with a build script appears while
// the git copy is read, the sparse copy's absence is checked again after that read, so the
// package is withheld and counted, while a sparse copy that stays absent leaves the git copy's
// verdict.
func TestACopyThatAppearsAfterItWasFoundAbsentWithholds(t *testing.T) {
	for _, appear := range []bool{false, true} {
		home := t.TempDir()
		extracted(t, home, 1, "demo", "1.0.0", cargoOKContent, map[string]string{
			cargoManifestFile: generated("[package]\nname = \"demo\"\nversion = \"1.0.0\"\nbuild = false\n")})
		saved := seams
		t.Cleanup(func() { seams = saved })
		appeared := false
		seams.CloudPlaceholder = func(file *os.File) (bool, error) {
			gitManifest := filepath.Join(cratesIOSourceDirs[1], "demo-1.0.0", cargoManifestFile)
			if appear && !appeared && strings.HasSuffix(file.Name(), gitManifest) {
				appeared = true
				extracted(t, home, 0, "demo", "1.0.0", cargoOKContent, map[string]string{
					cargoManifestFile: generated("[package]\nname = \"demo\"\nversion = \"1.0.0\"\n"),
					buildScriptFile:   "fn main() {}\n"})
			}
			return false, nil
		}
		lock := parseCargo([]byte(cargoLock(registryPackage("demo", "1.0.0"))))
		readBuildManifests(testScope(home, 100), &lock)
		seams = saved
		entry := lock.Entries[0]
		if appeared != appear || entry.BuildKnown == appear || entry.buildWithheld != appear ||
			entry.RunsAtBuild || len(lock.manifestFindings) != map[bool]int{false: 0, true: 1}[appear] {
			t.Errorf("appeared %v: entry = %+v, findings = %v, want withheld %v", appear, entry,
				lock.manifestFindings, appear)
		}
	}
}

// TestACancellationDuringTheLastAbsenceCheckWithholds: the sparse copy's directory exists with no
// `.cargo-ok` and the git copy says no build script. When the scan is cancelled while the sparse
// directory is probed again before the verdict, the budget is checked before its `.cargo-ok` is
// opened, so the package is withheld and counted, while a scan that is not cancelled keeps the git
// copy's verdict.
func TestACancellationDuringTheLastAbsenceCheckWithholds(t *testing.T) {
	for _, cancel := range []bool{false, true} {
		home := t.TempDir()
		sparseBase := extractionBase(cratesIOSourceDirs[0], "demo", "1.0.0")
		if err := os.MkdirAll(filepath.Join(home, sparseBase), 0o755); err != nil {
			t.Fatal(err)
		}
		extracted(t, home, 1, "demo", "1.0.0", cargoOKContent, map[string]string{
			cargoManifestFile: generated("[package]\nname = \"demo\"\nversion = \"1.0.0\"\nbuild = false\n")})
		saved := seams
		t.Cleanup(func() { seams = saved })
		probes, cancelled := 0, false
		seams.ProbeProject = func(base, rel string) error {
			err := saved.ProbeProject(base, rel)
			if strings.HasSuffix(rel, sparseBase) {
				if probes++; probes == 2 && cancel {
					cancelled = true
				}
			}
			return err
		}
		scope := testScope(home, 100)
		scope.Continue = func() bool { return !cancelled }
		lock := parseCargo([]byte(cargoLock(registryPackage("demo", "1.0.0"))))
		readBuildManifests(scope, &lock)
		seams = saved
		entry := lock.Entries[0]
		if probes != 2 || entry.BuildKnown == cancel || entry.buildWithheld != cancel || entry.RunsAtBuild ||
			len(lock.manifestFindings) != map[bool]int{false: 0, true: 1}[cancel] {
			t.Errorf("cancelled %v: probes = %d, entry = %+v, findings = %v, want withheld %v", cancel, probes,
				entry, lock.manifestFindings, cancel)
		}
	}
}

// TestALaterCopyChangedBeforeAnAbsenceRecheckWithholds: the sparse copy is absent when it is
// looked up and the git copy says no build script. A sparse copy with a build script appears while
// the git copy is read, and when the sparse directory is probed again before the verdict, the git
// copy is extracted again with a build script and the sparse copy is removed. The git copy's
// `.cargo-ok` is checked once more after that absence check, so the package is withheld and
// counted, while copies left as they are keep the git copy's verdict.
func TestALaterCopyChangedBeforeAnAbsenceRecheckWithholds(t *testing.T) {
	for _, change := range []bool{false, true} {
		home := t.TempDir()
		git := extracted(t, home, 1, "demo", "1.0.0", cargoOKContent, map[string]string{
			cargoManifestFile: generated("[package]\nname = \"demo\"\nversion = \"1.0.0\"\nbuild = false\n")})
		sparseBase := extractionBase(cratesIOSourceDirs[0], "demo", "1.0.0")
		saved := seams
		t.Cleanup(func() { seams = saved })
		appeared, swapped := false, false
		seams.CloudPlaceholder = func(file *os.File) (bool, error) {
			gitManifest := filepath.Join(cratesIOSourceDirs[1], "demo-1.0.0", cargoManifestFile)
			if change && !appeared && strings.HasSuffix(file.Name(), gitManifest) {
				appeared = true
				extracted(t, home, 0, "demo", "1.0.0", cargoOKContent, map[string]string{
					cargoManifestFile: generated("[package]\nname = \"demo\"\nversion = \"1.0.0\"\n"),
					buildScriptFile:   "fn main() {}\n"})
			}
			return false, nil
		}
		probes := 0
		seams.ProbeProject = func(base, rel string) error {
			if strings.HasSuffix(rel, sparseBase) {
				if probes++; probes == 2 && change {
					swapped = true
					testutil.WriteFile(t, filepath.Join(git, cargoManifestFile),
						generated("[package]\nname = \"demo\"\nversion = \"1.0.0\"\n"))
					testutil.WriteFile(t, filepath.Join(git, buildScriptFile), "fn main() {}\n")
					marker := filepath.Join(git, cargoOKFile)
					testutil.WriteFile(t, marker+".new", cargoOKContent)
					if err := os.Rename(marker+".new", marker); err != nil {
						t.Error(err)
					}
					if err := os.RemoveAll(filepath.Join(home, sparseBase)); err != nil {
						t.Error(err)
					}
				}
			}
			return saved.ProbeProject(base, rel)
		}
		lock := parseCargo([]byte(cargoLock(registryPackage("demo", "1.0.0"))))
		readBuildManifests(testScope(home, 100), &lock)
		seams = saved
		entry := lock.Entries[0]
		if swapped != change || probes != 2 || entry.BuildKnown == change || entry.buildWithheld != change ||
			entry.RunsAtBuild || len(lock.manifestFindings) != map[bool]int{false: 0, true: 1}[change] {
			t.Errorf("changed %v: probes = %d, entry = %+v, findings = %v, want withheld %v", change, probes,
				entry, lock.manifestFindings, change)
		}
	}
}
