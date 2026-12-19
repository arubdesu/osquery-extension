package python_project_packages

import (
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/macadmins/osquery-extension/pkg/projectscan"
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
	// unchecked is the count of a values_unchecked finding, the file's only finding when set.
	unchecked int
	// artifacts counts the listed entries by artifact_kinds value, "" included, derived from the
	// file's sdist, wheels, files and sources, and artifactSpots has the value of named entries.
	artifacts     map[string]int
	artifactSpots map[string]string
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
		absent: []string{"pydantic"},
		// mkdocs-exclude records only an sdist, and the git package, which is not from a
		// registry, has no kinds.
		artifacts: map[string]int{artifactKindsBoth: 107, artifactKindsSdist: 1, "": 1},
		artifactSpots: map[string]string{"mkdocs-exclude@1.0.2": artifactKindsSdist,
			"pydantic-extra-types@2.10.0": "",
			"annotated-types@0.7.0":       artifactKindsBoth}},
	// 69 packages: the editable root and 68 dependencies, every one in a dependency group.
	{dir: "uv-1-revision-2/itsdangerous", source: uvLockFile, entries: 68,
		absent: []string{"itsdangerous"}, artifacts: map[string]int{artifactKindsBoth: 68}},
	// 68 packages: the editable root and 67 dependencies. tox-uv records only a wheel.
	{dir: "uv-1-revision-3/markupsafe", source: uvLockFile, entries: 67,
		absent:        []string{"markupsafe"},
		artifacts:     map[string]int{artifactKindsBoth: 66, artifactKindsWheel: 1},
		artifactSpots: map[string]string{"tox-uv@1.36.1": artifactKindsWheel}},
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
		absent:        []string{"click"},
		artifacts:     map[string]int{artifactKindsBoth: 72, artifactKindsWheel: 1},
		artifactSpots: map[string]string{"tox-uv@1.34.0": artifactKindsWheel}},
	// 84 packages from PyPI, each with a `category`, and their hashes under [metadata.files]. No
	// name has two records, so each takes its name's files, and three names list only an sdist.
	{dir: "poetry-1.1/poetry", source: poetryLockFile, entries: 84,
		spots: []realSpot{
			{"cachecontrol", "0.12.11", kindRemote, "", "", dependencyTypeProd, "main", 2},
			{"pytest", "7.1.3", kindRemote, "", "", dependencyTypeDev, "dev", 2},
		},
		artifacts: map[string]int{artifactKindsBoth: 81, artifactKindsSdist: 3},
		artifactSpots: map[string]string{"httpretty@1.1.4": artifactKindsSdist,
			"dulwich@0.20.46": artifactKindsSdist, "flatdict@4.0.1": artifactKindsSdist}},
	// 82 packages from PyPI, each with a `category` and its own `files`, as Poetry 1.4 writes.
	{dir: "poetry-2.0/poetry-category", source: poetryLockFile, entries: 82,
		spots: []realSpot{
			{"cachecontrol", "0.12.11", kindRemote, "", "", dependencyTypeProd, "main", 2},
			{"pytest", "7.2.1", kindRemote, "", "", dependencyTypeDev, "dev", 2},
		},
		artifacts:     map[string]int{artifactKindsBoth: 81, artifactKindsSdist: 1},
		artifactSpots: map[string]string{"httpretty@1.1.4": artifactKindsSdist}},
	// 71 packages with no `category`, as Poetry 1.5 to 1.8 write, one of them from git with no
	// files.
	{dir: "poetry-2.0/poetry", source: poetryLockFile, entries: 71,
		spots: []realSpot{
			{"cachecontrol", "0.14.0", kindRemote, "", "", "", "", 2},
			{"poetry-core", "2.0.0.dev0", kindGit, "github.com", "", "", "", 0},
		},
		artifacts: map[string]int{artifactKindsBoth: 69, artifactKindsSdist: 1, "": 1},
		artifactSpots: map[string]string{"poetry-core@2.0.0.dev0": "",
			"httpretty@1.1.4": artifactKindsSdist}},
	// 77 packages, each with its `groups`. mypy has a wheel for every platform.
	// 19 packages have a marker string, which this table does not check against Poetry's grammar.
	{dir: "poetry-2.1/poetry", source: poetryLockFile, entries: 77, unchecked: 0,
		spots: []realSpot{
			{"cachecontrol", "0.14.4", kindRemote, "", "", dependencyTypeProd, "main", 2},
			{"mypy", "2.4.1", kindRemote, "", "", dependencyTypeDev, "typing", 52},
			{"pytest", "9.2.0", kindRemote, "", "", dependencyTypeDev, "github-actions,test", 2},
		},
		artifacts:     map[string]int{artifactKindsBoth: 77},
		artifactSpots: map[string]string{"mypy@2.4.1": artifactKindsBoth}},
	// 8 default and 83 develop packages. Five are in both with the same version and hashes and
	// merge, so 86 are listed. pypi is the only source, so a package with an `index` naming it
	// and one without, such as certifi, which installs from the first source, both have its host.
	{dir: "pipfile-spec-6/pipenv", source: pipenvLockFile, entries: 86,
		spots: []realSpot{
			{"virtualenv", "21.15.1", kindRemote, "pypi.org", "", dependencyTypeProd, "default,develop", 2},
			{"requests", "2.34.2", kindRemote, "pypi.org", "", dependencyTypeDev, "develop", 2},
			{"certifi", "2026.10.23", kindRemote, "pypi.org", "", dependencyTypeDev, "develop", 2},
		},
		// A Pipfile.lock's hashes do not say which file each is for.
		artifacts: map[string]int{"": 86}},
	// 5 default and 5 develop packages, each from the pypi index.
	{dir: "pipfile-spec-6/pipenv-examples", source: pipenvLockFile, entries: 10,
		spots: []realSpot{
			{"requests", "2.33.0", kindRemote, "pypi.org", "", dependencyTypeProd, "default", 2},
			{"pytest", "9.0.3", kindRemote, "pypi.org", "", dependencyTypeDev, "develop", 2},
		},
		artifacts: map[string]int{"": 10}},
}

// TestRealRefusedLockfiles: a real file whose format this table does not read is refused with
// the finding that says so, and lists nothing.
func TestRealRefusedLockfiles(t *testing.T) {
	for dir, want := range map[string]warnCode{
		// Poetry 1.0.0 to 1.0.9 wrote no lock-version, and Poetry 2.5.3 refuses the file.
		"poetry-no-lock-version/poetry": warnLockfileUnsupported,
	} {
		data, err := os.ReadFile(filepath.Join("testdata", "refused", filepath.FromSlash(dir), poetryLockFile))
		if err != nil {
			t.Fatal(err)
		}
		parsed := parseFile(poetryLockFile, data)
		if !parsed.Unusable || len(parsed.Findings) != 1 || parsed.Findings[0].Code != want ||
			len(parsed.Value.Entries) != 0 {
			t.Errorf("%s: %+v, want unusable with %s", dir, parsed, want)
		}
	}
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
			var want []projectscan.Warning
			if fixture.unchecked > 0 {
				want = []projectscan.Warning{{Code: warnValuesUnchecked, Count: fixture.unchecked}}
			}
			if parsed.Unusable || !slices.Equal(parsed.Findings, want) {
				t.Fatalf("unusable = %v, findings = %+v, want %+v", parsed.Unusable, parsed.Findings, want)
			}
			if got := len(parsed.Value.Entries); got != fixture.entries {
				t.Errorf("entries = %d, want %d", got, fixture.entries)
			}
			for _, spot := range fixture.spots {
				checkRealSpot(t, parsed.Value.Entries, spot)
			}
			// Each spot is tracked by its key, so a second row of one spot cannot stand in for
			// another spot that is missing (CodeRabbit).
			artifacts, spotted := map[string]int{}, map[string]int{}
			for _, entry := range parsed.Value.Entries {
				artifacts[entry.ArtifactKinds.String()]++
				key := entry.Name + "@" + entry.Version
				want, isSpot := fixture.artifactSpots[key]
				if !isSpot {
					continue
				}
				spotted[key]++
				if entry.ArtifactKinds.String() != want {
					t.Errorf("%s artifact kinds = %q, want %q", key, entry.ArtifactKinds, want)
				}
			}
			for key := range fixture.artifactSpots {
				if spotted[key] != 1 {
					t.Errorf("artifact spot %s listed %d times, want once", key, spotted[key])
				}
			}
			if !maps.Equal(artifacts, fixture.artifacts) {
				t.Errorf("artifact kinds = %v, want %v", artifacts, fixture.artifacts)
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
