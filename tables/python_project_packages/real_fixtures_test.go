package python_project_packages

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// realFixture is one unmodified lock file under testdata/real, the name parseFile reads it as,
// and what it must list. Each count is derived from the file: its package records, less the
// project's own packages and the ones the format says are not listed.
type realFixture struct {
	dir     string
	source  string
	entries int
	spots   []realSpot
	// absent are names the file records that are never listed.
	absent []string
}

// realSpot is one listed row checked against the file. The name, version and kind find the row,
// so they are exact. Any other field of `*` is not checked, and "" expects an empty value.
type realSpot struct {
	name, version, kind, host, relationship, dependencyType, groups string
	hashes                                                          int
}

// realLockfiles are the lock files of testdata/real.
var realLockfiles = []realFixture{
	// 110 packages: the editable root, pydantic, and 109 dependencies, one of them from git with
	// uv's `?rev=main` query and its commit. The file has no revision, which uv reads as 0.
	// email-validator is in the `email` extra and the `dev` group, so it is optional, and pytest is
	// in the `all` and `testing` groups. The git package records no hash.
	{dir: "uv-1-revision-0/pydantic-workspace", source: uvLockFile, entries: 109,
		spots: []realSpot{
			{"annotated-types", "0.7.0", kindRemote, "pypi.org", relationshipDirectRoot,
				dependencyTypeProd, "", 2},
			{"email-validator", "2.2.0", kindRemote, "pypi.org", relationshipDirectRoot,
				dependencyTypeOptional, "dev", 2},
			{"pytest", "8.3.3", kindRemote, "pypi.org", relationshipDirectRoot, dependencyTypeDev,
				"all,testing", 2},
			{"pydantic-extra-types", "2.10.0", kindGit, "github.com", "*", "*", "*", 0},
		},
		absent: []string{"pydantic"}},
	// 69 packages: the editable root and 68 dependencies, every one in a dependency group.
	{dir: "uv-1-revision-2/itsdangerous", source: uvLockFile, entries: 68,
		absent: []string{"itsdangerous"}},
	// 68 packages: the editable root and 67 dependencies.
	{dir: "uv-1-revision-3/markupsafe", source: uvLockFile, entries: 67,
		absent: []string{"markupsafe"}},
	// 74 packages: the editable root and 73 dependencies. Two versions of sphinx are both in the
	// docs group, each named by its version because the name alone does not pick one, and pytest
	// is in three groups.
	{dir: "uv-1-revision-5/click", source: uvLockFile, entries: 73,
		spots: []realSpot{
			{"sphinx", "9.0.4", kindRemote, "pypi.org", relationshipDirectRoot, dependencyTypeDev,
				"docs", 2},
			{"sphinx", "9.1.0", kindRemote, "pypi.org", relationshipDirectRoot, dependencyTypeDev,
				"docs", 2},
			{"pytest", "9.0.2", kindRemote, "pypi.org", relationshipDirectRoot, dependencyTypeDev,
				"tests,tests-random,typing", 2},
			{"colorama", "0.4.6", kindRemote, "pypi.org", relationshipIndirect, "", "", 2},
		},
		absent: []string{"click"}},
}

func TestRealLockfiles(t *testing.T) {
	for _, fixture := range realLockfiles {
		t.Run(fixture.dir, func(t *testing.T) {
			data, err := os.ReadFile(filepath.Join("testdata", "real", filepath.FromSlash(fixture.dir),
				fixture.source))
			if err != nil {
				t.Fatal(err)
			}
			parsed := parseFile(fixture.source, data)
			if parsed.Unusable || len(parsed.Findings) != 0 {
				t.Fatalf("unusable = %v, findings = %+v, want none", parsed.Unusable, parsed.Findings)
			}
			if got := len(parsed.Value.Entries); got != fixture.entries {
				t.Errorf("entries = %d, want %d", got, fixture.entries)
			}
			for _, spot := range fixture.spots {
				checkRealSpot(t, parsed.Value.Entries, spot)
			}
			for _, entry := range parsed.Value.Entries {
				for _, name := range fixture.absent {
					if entry.Name == name {
						t.Errorf("%s@%s is listed, want it absent", entry.Name, entry.Version)
					}
				}
				if entry.Version == "" || entry.SourceFile != fixture.source {
					t.Errorf("entry %+v has no version or the wrong source file", entry)
				}
			}
		})
	}
}

// checkRealSpot finds the entry with the spot's name, version and kind, and compares the rest.
func checkRealSpot(t *testing.T, entries []lockEntry, spot realSpot) {
	t.Helper()
	matches := func(want, got string) bool { return want == "*" || want == got }
	for _, entry := range entries {
		if entry.Name != spot.name || entry.Version != spot.version || entry.Kind != spot.kind {
			continue
		}
		if !matches(spot.host, entry.Host) || !matches(spot.relationship, entry.Relationship) ||
			!matches(spot.dependencyType, entry.DependencyType) ||
			!matches(spot.groups, strings.Join(entry.Groups, ",")) || len(entry.Hashes) != spot.hashes {
			t.Errorf("entry %+v, want %+v", entry, spot)
		}
		return
	}
	t.Errorf("no entry %s@%s with kind %q", spot.name, spot.version, spot.kind)
}
