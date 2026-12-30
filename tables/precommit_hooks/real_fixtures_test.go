package precommit_hooks

import (
	"os"
	"path/filepath"
	"testing"
)

// realFixture is one unmodified configuration under testdata/real and what it must list. Each
// count is the number of hooks pre-commit 4.6.2's load_config reads from the file.
type realFixture struct {
	dir     string
	entries int
	spots   []hookSpot
}

var realConfigs = []realFixture{
	{dir: "pre-commit-config-3/pre-commit-self", entries: 14, spots: []hookSpot{
		{"trailing-whitespace", kindRemote, "github.com", "v6.0.0", "", ""},
		{"flake8", kindRemote, "github.com", "7.5.0", "", ""},
		{"mypy", kindRemote, "github.com", "v2.4.1", "", ""},
	}},
	{dir: "pre-commit-config-3/black", entries: 6, spots: []hookSpot{
		{"isort", kindRemote, "github.com", "9.0.2", "", ""},
		{"prettier", kindRemote, "github.com", "v3.9.10", "", ""},
	}},
	// The quoted revisions are read as the strings they are, and the local hooks keep the
	// language each writes.
	{dir: "pre-commit-config-3/pytest-local-hooks", entries: 19, spots: []hookSpot{
		{"ruff-check", kindRemote, "github.com", "v0.17.6", "", ""},
		{"pyproject-fmt", kindRemote, "github.com", "v2.12.1", "", ""},
		{"pylint", kindLocal, "", "", "unsupported", ""},
		{"rst", kindLocal, "", "", "python", ""},
		{"changelogs-rst", kindLocal, "", "", "fail", ""},
		{"py-deprecated", kindLocal, "", "", "pygrep", ""},
	}},
}

// TestRealConfigurations: each real configuration lists every hook pre-commit reads from it, and
// the spot-checked hooks with their values as written.
func TestRealConfigurations(t *testing.T) {
	for _, fixture := range realConfigs {
		data, err := os.ReadFile(filepath.Join("testdata", "real", fixture.dir, configFile))
		if err != nil {
			t.Fatal(err)
		}
		result := parseConfig(data)
		if result.Malformed || result.Truncated || result.Dropped != 0 || result.DroppedValues != 0 ||
			result.Ambiguous != 0 || result.Undecided || result.UnreadableYAML != 0 ||
			result.ByteOrderMarks != 0 || len(result.Entries) != fixture.entries {
			t.Errorf("%s: listed %d, result %+v, want %d hooks and no finding", fixture.dir,
				len(result.Entries), result, fixture.entries)
			continue
		}
		listed := map[hookSpot]bool{}
		for _, spot := range spotsOf(result) {
			listed[spot] = true
		}
		for _, spot := range fixture.spots {
			if !listed[spot] {
				t.Errorf("%s: %+v is not listed", fixture.dir, spot)
			}
		}
	}
}
