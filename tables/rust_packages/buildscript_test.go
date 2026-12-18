package rust_packages

import (
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"math/bits"
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/osquery/osquery-go/plugin/table"

	"github.com/macadmins/osquery-extension/pkg/devclients"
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
}

// TestManifestBuildVerdict: a build script and a proc-macro library are read as Cargo reads them
// from a normalized manifest, and anything Cargo refuses or reads otherwise is unknown.
func TestManifestBuildVerdict(t *testing.T) {
	const pkg = "[package]\nname = \"demo\"\nversion = \"1.0.0\"\n"
	for text, want := range map[string]struct {
		verdict buildVerdict
		check   bool
	}{
		pkg:                                    {buildUnknown, true},
		pkg + "build = false\n":                {buildNone, false},
		pkg + "build = \"build.rs\"\n":         {buildRuns, false},
		pkg + "build = true\n":                 {buildRuns, false},
		pkg + "build = [\"a.rs\", \"b.rs\"]\n": {buildRuns, false},
		pkg + "build = []\n":                   {buildUnknown, false},
		pkg + "build = \"\"\n":                 {buildUnknown, false},
		pkg + "build = 1\n":                    {buildUnknown, false},
		pkg + "build = false\n[lib]\nproc-macro = true\n":                          {buildRuns, false},
		pkg + "[lib]\nproc-macro = true\n":                                         {buildRuns, false},
		pkg + "build = false\n[lib]\nproc-macro = false\n":                         {buildNone, false},
		pkg + "build = false\n[lib]\ncrate-type = [\"proc-macro\"]\n":              {buildRuns, false},
		pkg + "build = false\n[lib]\ncrate-type = [\"rlib\"]\n":                    {buildNone, false},
		pkg + "build = false\n[lib]\ncrate-type = [\"proc-macro\", \"rlib\"]\n":    {buildUnknown, false},
		pkg + "build = false\n[lib]\nproc-macro = true\ncrate-type = [\"rlib\"]\n": {buildUnknown, false},
		pkg + "build = false\n[lib]\nproc_macro = true\n":                          {buildUnknown, false},
		pkg + "build = false\n[lib]\nproc-macro = \"yes\"\n":                       {buildUnknown, false},
		pkg + "build = \"build.rs\"\n[lib]\nproc_macro = true\n":                   {buildRuns, false},
		pkg + "[lib]\npath = \"src/lib.rs\"\n":                                     {buildUnknown, true},
		"[package]\nname = \"other\"\nversion = \"1.0.0\"\nbuild = false\n":        {buildUnknown, false},
		"[package]\nname = \"demo\"\nversion = \"1.0.1\"\nbuild = false\n":         {buildUnknown, false},
		"[package\n": {buildUnknown, false},
	} {
		verdict, check := manifestBuildVerdict([]byte(text), "demo", "1.0.0")
		if verdict != want.verdict || check != want.check {
			t.Errorf("%q: verdict %d, check %v, want %d, %v", text, verdict, check, want.verdict, want.check)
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
// stale `.cargo-ok` or another source has NULL. None of these makes a row incomplete.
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
		return "[package]\nname = \"" + name + "\"\nversion = \"1.0.0\"\n" + extra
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
		cargoManifestFile: manifest("explicit", "build = \"src/build.rs\"\n")})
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
		cargoManifestFile: "[package]\nname = \"a\"\nversion = \"1.0.0\"\nbuild = \"build.rs\"\n"})
	rows := run(t, roster(map[string]string{"alice": home}), table.QueryContext{})
	got := map[string]string{}
	for _, r := range rows {
		got[r["package_name"]] = r["runs_at_build"] + "/" + r["scan_complete"]
	}
	if len(rows) != 2 || got["a"] != "1/1" || got["b"] != "/1" {
		t.Errorf("rows = %v, want a 1 and b NULL, both complete", got)
	}
}

// TestALinkedBuildScriptIsNotFollowed: Cargo takes a link to a file as build.rs, and the read
// refuses links, so the package's runs_at_build is NULL rather than 0.
func TestALinkedBuildScriptIsNotFollowed(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("symbolic links need a privilege on Windows")
	}
	home := t.TempDir()
	base := extracted(t, home, 0, "demo", "1.0.0", cargoOKContent, map[string]string{
		cargoManifestFile: "[package]\nname = \"demo\"\nversion = \"1.0.0\"\n", "real.rs": "fn main() {}\n"})
	if err := os.Symlink(filepath.Join(base, "real.rs"), filepath.Join(base, buildScriptFile)); err != nil {
		t.Fatal(err)
	}
	lock := parseCargo([]byte(cargoLock(registryPackage("demo", "1.0.0"))))
	readBuildManifests(testScope(home, 100), &lock)
	if entry := lock.Entries[0]; entry.BuildKnown {
		t.Errorf("entry = %+v, want runs_at_build unknown", entry)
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
			cargoManifestFile: "[package]\nname = \"" + name + "\"\nversion = \"1.0.0\"\nbuild = false\n"})
	}
	lock := parseCargo([]byte(cargoLock(records...)))
	readBuildManifests(testScope(home, 1<<20), &lock)
	known, capped := 0, 0
	for _, entry := range lock.Entries {
		if entry.BuildKnown && !entry.RunsAtBuild {
			known++
		}
		if entry.buildCapped {
			capped++
		}
	}
	if known != maxPackageManifests || capped != 2 || len(lock.manifestFindings) != 1 ||
		lock.manifestFindings[0] != (projectscan.Warning{Code: warnBuildManifestsUnread, Count: 2,
			Limit: int64(maxPackageManifests)}) {
		t.Errorf("known = %d, capped = %d, findings = %v, want %d, 2 and one count with the cap", known,
			capped, lock.manifestFindings, maxPackageManifests)
	}
	lock = parseCargo([]byte(cargoLock(records[:3]...)))
	readBuildManifests(testScope(home, 3), &lock)
	if !lock.Entries[0].BuildKnown || lock.Entries[1].BuildKnown || !lock.Entries[1].buildCapped ||
		!lock.Entries[2].buildCapped || len(lock.manifestFindings) != 1 ||
		lock.manifestFindings[0] != (projectscan.Warning{Code: warnBuildManifestsUnread, Count: 2}) {
		t.Errorf("a short budget: %+v, findings = %v, want the first read and two counted", lock.Entries,
			lock.manifestFindings)
	}
	lock = parseCargo([]byte(cargoLock(records[:2]...)))
	readBuildManifests(testScope(home, 0), &lock)
	if lock.Entries[0].BuildKnown || len(lock.manifestFindings) != 1 || lock.manifestFindings[0].Count != 2 {
		t.Errorf("no budget: %+v, findings = %v, want both counted", lock.Entries, lock.manifestFindings)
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
