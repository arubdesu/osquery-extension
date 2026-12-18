package conda_packages

import (
	"io/fs"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/osquery/osquery-go/plugin/table"

	"github.com/macadmins/osquery-extension/pkg/testutil"
)

// The fixtures in testdata/home are synthetic: a package record is written per install and is not
// committed anywhere a permissively licensed copy could come from. Each follows the schema conda
// 26.11.0 reads (PackageRecord and PrefixRecord in conda/models/records.py, commit 9b0a02e), with
// the members conda writes for a record (miniforge3), libmamba writes (miniforge3/envs/ml, and the
// libmamba revision of miniforge3's history) and rattler writes for pixi
// (work/app/.pixi/envs/default, with pixi's marker and history line from
// crates/pixi_core/src/environment at pixi v0.87.0). Digests and sizes are placeholders.
// corp-tool's channel has an anaconda.org token, and its url one too.

// copyFixtureHome copies testdata/home into a temporary home, writes environments.txt with the
// copy's paths, and records work/app as a project.
func copyFixtureHome(t *testing.T) string {
	t.Helper()
	home := filepath.Join(t.TempDir(), "alice")
	source := filepath.Join("testdata", "home")
	err := filepath.WalkDir(source, func(path string, entry fs.DirEntry, walkErr error) error {
		if walkErr != nil || entry.IsDir() {
			return walkErr
		}
		data, readErr := os.ReadFile(path)
		if readErr != nil {
			return readErr
		}
		rel, _ := filepath.Rel(source, path)
		testutil.WriteFile(t, filepath.Join(home, rel), string(data))
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	// Each tool writes its history after the records it links, which the copy order does not.
	later := time.Now().Add(time.Minute)
	for _, history := range []string{filepath.Join("miniforge3", "conda-meta", "history"),
		filepath.Join("miniforge3", "envs", "ml", "conda-meta", "history")} {
		if err := os.Chtimes(filepath.Join(home, history), later, later); err != nil {
			t.Fatal(err)
		}
	}
	testutil.WriteFile(t, filepath.Join(home, ".conda", "environments.txt"), strings.Join([]string{
		filepath.Join(home, "miniforge3"), filepath.Join(home, "miniforge3", "envs", "ml"),
		filepath.Join(filepath.Dir(home), "shared", "env"), ""}, "\n"))
	project := filepath.Join(home, "work", "app")
	writeClaudeProjects(t, home, project)
	return home
}

// TestRealFixtureEnvironments: the fixture home's conda, libmamba and pixi environments are listed
// with the tool each history establishes, none for pixi's, a conda package followed by a libmamba
// revision has its tool withheld, the corp-tool channel's token is never
// reported and drops the channel, which withholds its tool, and its url's host is still reported.
// The channel conda writes, its base URL and the record's subdir, is reported without the subdir,
// and the channel name mamba 2 writes in the record and the history line establishes mamba.
func TestRealFixtureEnvironments(t *testing.T) {
	noSystem(t)
	home := copyFixtureHome(t)
	rows := run(t, roster(map[string]string{"alice": home}), table.QueryContext{})
	want := []string{
		"corp-tool@1.0.2 home_location  0",
		"cuda-version@12.6 project  1",
		"libblas@3.9.0 home_location mamba 1",
		"openssl@3.4.0 home_location  0",
		"python@3.12.7 home_location  0",
	}
	if got := packages(rows); !reflect.DeepEqual(got, want) {
		t.Errorf("packages = %q, want %q", got, want)
	}
	// openssl and python were linked by conda, and micromamba's later revision may have relinked
	// them without a line, so their linked_by is withheld and counted. corp-tool's channel is not
	// reported, as it has a token, so its line names no reported channel and is counted.
	if got := warnings(rows); len(got) != 4 ||
		!strings.HasPrefix(got[0], ".conda/environments.txt: ") ||
		!strings.HasPrefix(got[1], "conda-meta/history: packages in this environment were last linked by a history line that does not name") ||
		!strings.HasSuffix(got[1], "[count=1]") ||
		!strings.HasPrefix(got[2], "conda-meta/history: packages in this environment were last linked by a history revision followed by") ||
		!strings.HasSuffix(got[2], "[count=2]") ||
		!strings.HasPrefix(got[3], "conda-meta: values in this environment's package records") ||
		!strings.HasSuffix(got[3], "[count=1]") {
		t.Errorf("warnings = %q, want the outside prefix, corp-tool's line, the relinks and corp-tool's channel", got)
	}
	// The fixture's one credential is corp-tool's anaconda.org token, checked as that exact
	// value, so a temporary directory whose name holds a word such as TOKEN is not taken for it.
	fixture, err := os.ReadFile(filepath.Join("testdata", "home", "miniforge3", condaMetaDir,
		"corp-tool-1.0.2-0.json"))
	if err != nil || strings.Count(string(fixture), fixtureToken) != 2 {
		t.Fatalf("the corp-tool fixture does not state %s in its channel and url: %v", fixtureToken, err)
	}
	for _, r := range rows {
		for column, value := range r {
			if strings.Contains(value, fixtureToken) {
				t.Errorf("%s column reports the channel token: %q", column, value)
			}
		}
		switch r["package_name"] {
		case "corp-tool":
			if r["channel"] != "" || r["url_host"] != "conda.corp.example.com" || r["md5"] != "" {
				t.Errorf("corp-tool row = %v, want no channel and the url's host", r)
			}
		case "openssl", "python":
			if r["channel"] != "https://conda.anaconda.org/conda-forge" || r["url_host"] != "conda.anaconda.org" {
				t.Errorf("%s row = %v, want conda's channel without its subdir", r["package_name"], r)
			}
		case "libblas":
			if r["channel"] != "conda-forge" || r["build_number"] != "26" || r["linked_by"] != linkedByMamba ||
				r["environment_path"] != filepath.Join(home, "miniforge3", "envs", "ml") {
				t.Errorf("libblas row = %v, want libmamba 2's channel name, build number 26 and mamba", r)
			}
		case "cuda-version":
			if r["subdir"] != "noarch" || r["project_path"] != filepath.Join(home, "work", "app") {
				t.Errorf("cuda-version row = %v, want noarch in the project", r)
			}
		}
	}
}

// fixtureToken is the anaconda.org token in the corp-tool fixture's channel and url.
const fixtureToken = "tk-0123-4567"
