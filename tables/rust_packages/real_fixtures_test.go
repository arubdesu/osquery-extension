package rust_packages

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// realFixture is one unmodified Cargo.lock under testdata/real and what it must list. Each count
// is the file's package records, as every one is listed, the project's own included.
type realFixture struct {
	dir             string
	entries         int
	lockfileVersion string
	spots           []realSpot
}

// realSpot is one listed row checked against the file. The name and version find the row.
type realSpot struct {
	name, version, kind, host string
	recorded                  bool
	checksumPrefix            string
}

// realLockfiles are the lock files of testdata/real.
var realLockfiles = []realFixture{
	// 52 packages: hyperfine and 51 from crates.io, whose checksums are keys of `[metadata]`, as
	// Cargo writes format 1.
	{dir: "cargo-lock-v1/hyperfine", entries: 52, lockfileVersion: "1",
		spots: []realSpot{
			{"aho-corasick", "0.6.4", kindRemote, "github.com", true, "d6531d44"},
			{"hyperfine", "0.4.0", kindLocal, "", false, ""},
		}},
	// 90 packages: hyperfine and 89 from crates.io with a checksum each and no version line.
	{dir: "cargo-lock-v2/hyperfine", entries: 90, lockfileVersion: "2",
		spots: []realSpot{
			{"aho-corasick", "0.7.18", kindRemote, "github.com", true, "1e37cfd5"},
			{"hyperfine", "1.12.0", kindLocal, "", false, ""},
		}},
	// 154 packages, two versions of ahash among them, each named by its version in the edges.
	{dir: "cargo-lock-v3/hyperfine", entries: 154, lockfileVersion: "3",
		spots: []realSpot{
			{"ahash", "0.7.6", kindRemote, "github.com", true, "fcb51a06"},
			{"ahash", "0.8.3", kindRemote, "github.com", true, "2c99f64d"},
			{"hyperfine", "1.16.1", kindLocal, "", false, ""},
		}},
	// 60 packages: the project, 57 from crates.io and two from a sparse registry on Azure DevOps.
	{dir: "cargo-lock-v4/azure-iot-window", entries: 60, lockfileVersion: "4",
		spots: []realSpot{
			{"wasm_graph_sdk", "1.1.3", kindRemote, "pkgs.dev.azure.com", true, "fb177883"},
			{"window", "0.0.1", kindLocal, "", false, ""},
			{"anyhow", "1.0.100", kindRemote, "github.com", true, "a23eb6b1"},
		}},
	// 8 packages: the project, four from crates.io, and three from git pinned with `?rev=`, which
	// record no checksum.
	{dir: "cargo-lock-v4/buildrules-gitcrates", entries: 8, lockfileVersion: "4",
		spots: []realSpot{
			{"serde_derive", "1.0.228", kindGit, "github.com", false, ""},
			{"thiserror", "2.0.12", kindGit, "github.com", false, ""},
			{"gdemo", "0.1.0", kindLocal, "", false, ""},
			{"proc-macro2", "1.0.107", kindRemote, "github.com", true, "985e7ec9"},
		}},
}

// TestRealLockfiles: each real Cargo.lock is read with no finding, lists every package it
// records, and reports the spot rows as the file states them.
func TestRealLockfiles(t *testing.T) {
	for _, fixture := range realLockfiles {
		data, err := os.ReadFile(filepath.Join("testdata", "real", fixture.dir, cargoLockFile))
		if err != nil {
			t.Fatal(err)
		}
		parsed := parseFile(cargoLockFile, data)
		if parsed.Unusable || len(parsed.Findings) != 0 {
			t.Errorf("%s: unusable %v, findings %+v", fixture.dir, parsed.Unusable, parsed.Findings)
			continue
		}
		entries := parsed.Value.Entries
		if len(entries) != fixture.entries || len(entries) != strings.Count(string(data), "[[package]]") {
			t.Errorf("%s: %d entries, want %d", fixture.dir, len(entries), fixture.entries)
		}
		for _, entry := range entries {
			if entry.LockfileVersion != fixture.lockfileVersion || entry.SourceFile != cargoLockFile ||
				entry.ChecksumUnknown {
				t.Errorf("%s: %+v, want format %s", fixture.dir, entry, fixture.lockfileVersion)
			}
			if entry.Kind == kindRemote && (!entry.ChecksumRecorded || entry.Checksum == "") {
				t.Errorf("%s: a registry package with no checksum: %+v", fixture.dir, entry)
			}
		}
		for _, spot := range fixture.spots {
			found := false
			for _, entry := range entries {
				if entry.Name != spot.name || entry.Version != spot.version {
					continue
				}
				found = true
				if entry.Kind != spot.kind || entry.Host != spot.host || entry.ChecksumRecorded != spot.recorded ||
					!strings.HasPrefix(entry.Checksum, spot.checksumPrefix) ||
					(spot.checksumPrefix == "") != (entry.Checksum == "") {
					t.Errorf("%s: %+v, want %+v", fixture.dir, entry, spot)
				}
			}
			if !found {
				t.Errorf("%s: %s %s is not listed", fixture.dir, spot.name, spot.version)
			}
		}
	}
}
