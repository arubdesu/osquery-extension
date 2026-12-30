package ruby_packages

import (
	"os"
	"path/filepath"
	"testing"
)

// realFixture is one unmodified lockfile under testdata/real and what it must list. entries is
// the file's specs less the ones a later spec of the same full name replaces, of which these
// files have none, and kinds, platforms and relationships count the rows by each value.
type realFixture struct {
	dir           string
	bundler       string
	entries       int
	kinds         map[string]int
	relationships map[string]int
	// checksums counts the rows with checksum_recorded 1, and noChecksum the rows with 0. Every
	// other row has it NULL.
	checksums, noChecksum int
	spots                 []realSpot
}

// realSpot is one listed row checked against the file. Every field is exact, and "" expects an
// empty value.
type realSpot struct {
	name, version, platform, relationship, kind, host, checksum string
}

// realLockfiles are the lockfiles of testdata/real.
var realLockfiles = []realFixture{
	// Four GIT sections, a PATH section for the rails gems, and three platforms with no
	// CHECKSUMS section, so checksum_recorded is NULL on every row.
	{dir: "bundler-1.15/rails", bundler: "1.15.0", entries: 159,
		kinds:         map[string]int{kindGit: 4, kindLocal: 10, kindRemote: 145},
		relationships: map[string]int{relationshipDirectRoot: 65, relationshipDirectWorkspace: 25, relationshipIndirect: 69},
		spots: []realSpot{
			{"arel", "8.0.0", "ruby", relationshipDirectRoot, kindGit, "github.com", ""},
			{"rails", "5.2.0.alpha", "ruby", relationshipDirectRoot, kindLocal, "", ""},
			{"rack", "2.0.3", "ruby", relationshipDirectWorkspace, kindRemote, "rubygems.org", ""},
			{"nokogiri", "1.7.1", "x64-mingw32", relationshipDirectRoot, kindRemote, "rubygems.org", ""},
			{"ffi", "1.9.17", "x86-mingw32", relationshipIndirect, kindRemote, "rubygems.org", ""},
		}},
	// Three GIT sections and java, mingw and darwin variants.
	{dir: "bundler-2.2/rails", bundler: "2.2.16", entries: 225,
		kinds:         map[string]int{kindGit: 3, kindLocal: 13, kindRemote: 209},
		relationships: map[string]int{relationshipDirectRoot: 81, relationshipDirectWorkspace: 34, relationshipIndirect: 110},
		spots: []realSpot{
			{"activerecord-jdbcmysql-adapter", "61.0", "java", relationshipDirectRoot, kindRemote, "rubygems.org", ""},
			{"nokogiri", "1.11.3", "x86_64-darwin", relationshipDirectRoot, kindRemote, "rubygems.org", ""},
			{"activesupport", "7.0.0.alpha", "ruby", relationshipDirectWorkspace, kindLocal, "", ""},
		}},
	// A CHECKSUMS section: every GEM spec has a checksum, and the PATH specs have none.
	{dir: "bundler-4.0/rails", bundler: "4.0.12", entries: 269,
		kinds:         map[string]int{kindLocal: 14, kindRemote: 255},
		relationships: map[string]int{relationshipDirectRoot: 95, relationshipDirectWorkspace: 46, relationshipIndirect: 128},
		checksums:     255, noChecksum: 14,
		spots: []realSpot{
			{"nokogiri", "1.19.6", "arm64-darwin", relationshipDirectRoot, kindRemote, "rubygems.org",
				"sha256=0a89005ba8cf40c7bd580f4c0873f5f11e5866a99e364764fb59ac6516f560d0"},
			{"rake", "13.3.0", "ruby", relationshipDirectWorkspace, kindRemote, "rubygems.org",
				"sha256=96f5092d786ff412c62fde76f793cc0541bd84d2eb579caa529aa8a059934493"},
			{"rails", "8.2.0.alpha", "ruby", relationshipDirectRoot, kindLocal, "", ""},
		}},
	// Two GEM sections, a private server's and rubygems.org's, a dependency pinned to its source
	// with `!`, RUBY VERSION and musl variants.
	{dir: "bundler-4.1/rubygems.org", bundler: "4.1.0", entries: 358,
		kinds:         map[string]int{kindRemote: 358},
		relationships: map[string]int{relationshipDirectRoot: 142, relationshipIndirect: 216},
		checksums:     358,
		spots: []realSpot{
			{"avo-advanced", "3.34.6", "ruby", relationshipDirectRoot, kindRemote, "packager.dev", "*"},
			{"rack", "3.2.9", "ruby", relationshipDirectRoot, kindRemote, "rubygems.org",
				"sha256=8235c1d08f0c461bedcff4413bbeba888173e5b09e1332ae951c98f0ee460dcc"},
			{"nokogiri", "1.19.7", "aarch64-linux-musl", relationshipIndirect, kindRemote, "rubygems.org", "*"},
		}},
}

// TestRealLockfiles: each real lockfile is listed in full with no finding, with its counts and
// spot rows as the file states them. Bundler 2.6.9 lists the same specs, platforms and source
// kinds for each.
func TestRealLockfiles(t *testing.T) {
	for _, fixture := range realLockfiles {
		data, err := os.ReadFile(filepath.Join("testdata", "real", fixture.dir, gemfileLockFile))
		if err != nil {
			t.Fatal(err)
		}
		parsed := parseFile(gemfileLockFile, data)
		if parsed.Unusable || len(parsed.Findings) != 0 {
			t.Errorf("%s: unusable %v, findings %v", fixture.dir, parsed.Unusable, parsed.Findings)
			continue
		}
		result := parsed.Value
		if len(result.Entries) != fixture.entries {
			t.Errorf("%s: %d entries, want %d", fixture.dir, len(result.Entries), fixture.entries)
		}
		kinds, relationships := map[string]int{}, map[string]int{}
		checksums, noChecksum := 0, 0
		byKey := map[string]lockEntry{}
		for _, entry := range result.Entries {
			kinds[entry.Kind]++
			relationships[entry.Relationship]++
			switch entry.ChecksumRecorded {
			case checksumYes:
				checksums++
			case checksumNo:
				noChecksum++
			}
			if entry.BundlerVersion != fixture.bundler || entry.SourceFile != gemfileLockFile {
				t.Errorf("%s: %s has bundler_version %q, source_file %q", fixture.dir, brief(entry),
					entry.BundlerVersion, entry.SourceFile)
			}
			byKey[entry.Name+" "+entry.Version+" "+entry.Platform] = entry
		}
		if !mapsEqual(kinds, fixture.kinds) || !mapsEqual(relationships, fixture.relationships) {
			t.Errorf("%s: kinds %v, relationships %v, want %v and %v", fixture.dir, kinds, relationships,
				fixture.kinds, fixture.relationships)
		}
		if checksums != fixture.checksums || noChecksum != fixture.noChecksum {
			t.Errorf("%s: checksum_recorded 1 on %d rows and 0 on %d, want %d and %d", fixture.dir,
				checksums, noChecksum, fixture.checksums, fixture.noChecksum)
		}
		for _, spot := range fixture.spots {
			entry, found := byKey[spot.name+" "+spot.version+" "+spot.platform]
			if !found {
				t.Errorf("%s: no row for %+v", fixture.dir, spot)
				continue
			}
			if entry.Relationship != spot.relationship || entry.Kind != spot.kind ||
				entry.Host != spot.host || (spot.checksum != "*" && entry.Checksum != spot.checksum) {
				t.Errorf("%s: row %s, want %+v", fixture.dir, brief(entry), spot)
			}
		}
	}
}

func mapsEqual(got, want map[string]int) bool {
	if len(got) != len(want) {
		return false
	}
	for key, count := range want {
		if got[key] != count {
			return false
		}
	}
	return true
}
