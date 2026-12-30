package python_project_packages

import (
	"encoding/json"
	"fmt"
	"math/rand/v2"
	"os"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/macadmins/osquery-extension/pkg/tomlscan"
)

// TestPoetryCoreRequirementCases runs poetry-core 2.5.0's own requirement cases, extracted from
// its tests into testdata/poetry_core_requirement_cases.json: each string tests/version/
// test_requirements.py passes to `Requirement`, read unless the test expects
// InvalidRequirementError, and each string tests/packages/test_dependency.py and test_main.py pass
// to `Dependency.create_from_pep_508`, with the exception each expects. A string with a URL after
// ` @ ` is unknown and unchecked, as this table does not port Poetry's URL and path handling, and
// any other case is unchecked only when it is listed in undecided (CodeRabbit).
func TestPoetryCoreRequirementCases(t *testing.T) {
	data, err := os.ReadFile("testdata/poetry_core_requirement_cases.json")
	if err != nil {
		t.Fatal(err)
	}
	var cases struct {
		Requirement [][2]string `json:"requirement"`
		PEP508      [][2]string `json:"pep508"`
	}
	if err := json.Unmarshal(data, &cases); err != nil {
		t.Fatal(err)
	}
	if len(cases.Requirement) != 30 || len(cases.PEP508) != 36 {
		t.Fatalf("%d and %d cases, want 30 and 36", len(cases.Requirement), len(cases.PEP508))
	}
	want := map[string]int{"ok": poetryRequirementRead,
		"InvalidRequirementError": poetryRequirementInvalid, "InvalidMarkerError": poetryRequirementError}
	// The cases without a direct reference that are unchecked: an `in` or `not in` comparison on a
	// version-like name (the merge cache), and a `~=` or `.*` python_version comparison that a dependency's marker rewrites.
	undecided := map[string]bool{
		`foo (>=1.2.3) ; "tegra" not in platform_release and python_version >= "3.10"`:   true,
		`requests (==2.18.0); python_version in '3.3 3.4 3.5'`:                           true,
		`requests (==2.18.0); python_version in '3.3, 3.4, 3.5'`:                         true,
		`requests (==2.18.0); python_version in '3.3|3.4|3.5'`:                           true,
		`jinja2 (>=2.7,<2.8); python_version not in "3.0,3.1,3.2" and extra == "export"`: true,
		`pathlib2 ; python_version == "3.4.*" or python_version < "3"`:                   true,
		`pathlib2 ; python_version ~= "3.4" or python_version < "3"`:                     true,
	}
	decided, urls := 0, 0
	for _, testCase := range append(cases.Requirement, cases.PEP508...) {
		text, expected := testCase[0], testCase[1]
		wanted, known := want[expected]
		if !known {
			t.Errorf("poetryRequirement(%q): unknown expected outcome %q", text, expected)
			continue
		}
		got, unchecked := poetryRequirement(text, map[string]uint8{}, new(int64(poetryEmptinessBudget)))
		// Each case with a direct reference, `name @ file:/.` too, which Poetry refuses, is
		// unknown and unchecked.
		switch url := strings.Contains(text, " @ "); {
		case url && (got != poetryRequirementUnknown || !unchecked):
			t.Errorf("poetryRequirement(%q) = %d, %v, want unknown and unchecked", text, got,
				unchecked)
		case url:
			urls++
		case got != wanted:
			t.Errorf("poetryRequirement(%q) = %d, want %d", text, got, wanted)
		case unchecked != undecided[text]:
			t.Errorf("poetryRequirement(%q) unchecked = %v, want %v", text, unchecked, undecided[text])
		case !unchecked:
			decided++
		}
	}
	if urls != 14 {
		t.Errorf("%d cases with a direct reference, want 14", urls)
	}
	if decided != 45 {
		t.Errorf("%d of %d decided without a flag, want 45", decided,
			len(cases.Requirement)+len(cases.PEP508))
	}
}

// TestPoetryDependencyStrings: Poetry's `Locker._get_locked_package` builds every dependency with
// `Factory.create_dependency` and every extra's requirement with `Dependency.create_from_pep_508`,
// for each lock-version, so a string either refuses makes the file malformed, and one this table
// does not decide is unchecked.
func TestPoetryDependencyStrings(t *testing.T) {
	for _, testCase := range []struct {
		extra, want string
	}{
		{`dependencies = {idna = ">=2.5,<4"}`, "read"},
		{`dependencies = {idna = "*"}`, "read"},
		{`dependencies = {idna = ">=1 || <0.5"}`, "read"},
		{`dependencies = {idna = ">=bar"}`, "malformed"},
		{`dependencies = {idna = ""}`, "malformed"},
		{`dependencies = {idna = 5}`, "unchecked"},
		{`dependencies = {idna = [">=1", {version = "<2", markers = "python_version < \"3.8\""}]}`, "read"},
		{`dependencies = {idna = [">=1", ">=x"]}`, "malformed"},
		{`dependencies = {idna = {version = ">=x"}}`, "malformed"},
		{`dependencies = {idna = {version = 1}}`, "unchecked"},
		{`dependencies = {idna = {version = ">=1", markers = "python_version <<"}}`, "malformed"},
		{`dependencies = {idna = {version = ">=1", markers = 5}}`, "malformed"},
		{`dependencies = {idna = {version = ">=1", markers = ""}}`, "read"},
		{`dependencies = {idna = {version = ">=1", markers = "sys_platform == \"win32\""}}`, "read"},
		{`dependencies = {idna = {version = ">=1", markers = "\"3.8\" <= python_version"}}`, "malformed"},
		{`dependencies = {idna = {version = ">=1", markers = "python_full_version <= \"3.11.0a6\""}}`, "read"},
		{`dependencies = {idna = {version = ">=1", markers = "python_version == \"3.8rc1\""}}`, "unchecked"},
		{`dependencies = {idna = {version = ">=1", markers = "python_version ~= \"3.8\""}}`, "unchecked"},
		{`dependencies = {idna = {version = ">=1", python = ">=3.8,<3.8"}}`, "malformed"},
		{`dependencies = {idna = {version = ">=1", python = ">=3.8"}}`, "read"},
		{`dependencies = {idna = {version = ">=1", python = "^3.8 || ~2.7"}}`, "read"},
		{`dependencies = {idna = {version = ">=1", python = ">=3.8rc1"}}`, "unchecked"},
		{`dependencies = {idna = {version = ">=1", python = 3}}`, "malformed"},
		{`dependencies = {idna = {version = ">=1", python = ""}}`, "read"},
		{`dependencies = {idna = {version = ">=1", platform = "linux"}}`, "read"},
		{`dependencies = {idna = {version = ">=1", platform = "!=win32"}}`, "read"},
		{`dependencies = {idna = {version = ">=1", platform = "linux || darwin"}}`, "unchecked"},
		{`dependencies = {idna = {version = ">=1", platform = ["linux"]}}`, "malformed"},
		{`dependencies = {idna = {version = ">=1", extras = ["socks"]}}`, "read"},
		{`dependencies = {idna = {version = ">=1", extras = "socks"}}`, "read"},
		{`dependencies = {idna = {version = ">=1", extras = []}}`, "read"},
		{`dependencies = {idna = {version = ">=1", extras = [1]}}`, "malformed"},
		{`dependencies = {idna = {version = ">=1", extras = 1}}`, "malformed"},
		{`dependencies = {idna = {path = "../idna"}}`, "unchecked"},
		{`dependencies = {idna = {path = 1}}`, "malformed"},
		{`dependencies = {idna = {file = "idna-1.0.whl"}}`, "unchecked"},
		{`dependencies = {idna = {file = ["idna-1.0.whl"]}}`, "malformed"},
		{`dependencies = {idna = {url = "https://example.com/idna-1.0.whl"}}`, "read"},
		{`dependencies = {idna = {url = "example.com/idna-1.0.whl"}}`, "malformed"},
		{`dependencies = {idna = {url = "https:///idna-1.0.whl"}}`, "malformed"},
		{`dependencies = {idna = {url = "https://[::1/idna-1.0.whl"}}`, "unchecked"},
		{`dependencies = {idna = {url = 1}}`, "malformed"},
		{`dependencies = {idna = {git = "https://github.com/o/r.git"}}`, "read"},
		{`dependencies = {idna = {git = "git@github.com:repo"}}`, "unchecked"},
		{`dependencies = {idna = {git = "git@github.com:org/repo"}}`, "read"},
		{`dependencies = {idna = {git = "https://example.com/o/r x"}}`, "unchecked"},
		{`dependencies = {idna = {git = "https://example.com/o/r\u00e9 x"}}`, "unchecked"},
		{`dependencies = {idna = {git = "https://example.com/o/r\u00e9"}}`, "unchecked"},
		{`dependencies = {idna = {git = "https://example.com/o/r.git#\u00e9"}}`, "unchecked"},
		{`dependencies = {idna = {git = false}}`, "read"},
		{`dependencies = {idna = {version = ">=1", markers = 'python_version >= "3.8a1"', python = ">=3.8.0"}}`, "unchecked"},
		{`dependencies = {idna = {version = ">=1", markers = 'python_version >= "3.8a1"', python = "*"}}`, "read"},
		{`dependencies = {idna = {version = ">=1", markers = 'python_version >= "3.8"', python = ">=3.8"}}`, "read"},
		{`dependencies = {idna = {version = ">=1", markers = "sys_platform in 'a \"x\"IN'", platform = "!=a"}}`, "unchecked"},
		{`dependencies = {idna = {version = ">=1", markers = "sys_platform in 'a \"x\"IN'"}}`, "read"},
		{`dependencies = {idna = {version = ">=1", markers = "sys_platform == 'linux'", platform = "!=a"}}`, "read"},
		{`dependencies = {idna = {git = 1}}`, "malformed"},
		{`dependencies = {idna = {git = ""}}`, "read"},
		{`extras = {socks = ["PySocks (>=1.5.6,!=1.5.7)"]}`, "read"},
		{`extras = {socks = ["async-timeout ; python_version < \"3.11\""]}`, "read"},
		{`extras = {socks = ["coverage[toml] (>=5.0.2)", "build[]"]}`, "read"},
		{`extras = {socks = ["foo (>=0.2,<0.1)"]}`, "read"},
		{`extras = {socks = ["foo (>=bar)"]}`, "malformed"},
		{`extras = {socks = ["foo!"]}`, "read"},
		{`extras = {socks = ["foo>=1 # a comment"]}`, "read"},
		{`extras = {socks = [""]}`, "malformed"},
		{`extras = {socks = ["foo\nbar"]}`, "malformed"},
		{`extras = {socks = ["idna\n(>=1)"]}`, "read"},
		{`extras = {socks = ["idna\n(>=x)"]}`, "malformed"},
		{`extras = {socks = ["foo[a]\n(>=1.0)"]}`, "read"},
		{`extras = {socks = ["foo\n\n(>=1.0)"]}`, "read"},
		{`extras = {socks = ["foo!\n(>=1.0)\n"]}`, "read"},
		{`extras = {socks = ["foo ==\u0661.*"]}`, "malformed"},
		{`extras = {socks = ["foo !=1.\u0662.*"]}`, "malformed"},
		{`extras = {socks = ["foo ==v\u0661.*"]}`, "malformed"},
		{`extras = {socks = ["foo (==\u0661.*) ; os_name == 'nt'"]}`, "malformed"},
		{`extras = {socks = ["foo >=bar,==\u0661.*"]}`, "read"},
		{`extras = {socks = ["foo ==\u0661"]}`, "read"},
		{`extras = {socks = ["demo (~=3.8,<3.8) ; python_version >= \"x\""]}`, "unchecked"},
		{`extras = {socks = ["demo (>=3.8) ; python_version >= \"x\""]}`, "malformed"},
		{`extras = {socks = ["demo @ https://example.com/demo.tar.gz ; python_version == \"banana\""]}`, "malformed"},
		{`extras = {socks = ["demo @ https://example.com/demo.tar.gz ; python_version == \"3.8\""]}`, "unchecked"},
		{`extras = {socks = ["demo @ https://example.com/demo.tar.gz ; python_version >= \"x\" and python_version in \"3.8\""]}`, "malformed"},
		{`extras = {socks = ["demo @ ftp://example.com/demo.tar.gz ; python_version == \"banana\""]}`, "unchecked"},
		{`dependencies = {idna = {version = "*", python = ">=1, <=2, !=1.*, !=2"}}`, "unchecked"},
		{`dependencies = {idna = {version = "*", python = ">=3.8,<=3.8,!=3.8"}}`, "malformed"},
		{`dependencies = {idna = {version = "*", python = ">=3.8,<=3.8.0,!=3.8.*"}}`, "malformed"},
		{`dependencies = {idna = {version = "*", python = ">=3.8,<3.9,!=3.8"}}`, "read"},
		{`dependencies = {idna = {version = "*", python = ">=3.8,<=3.8,!=3.8,V*.X"}}`, "malformed"},
		{`dependencies = {idna = {version = "*", python = ">=3.8,<3.8.1,!=3.8,v*.*"}}`, "unchecked"},
		{`extras = {socks = ["b>=1,<=2,!=1.*,!=2; os_name == 'a,'"]}`, "unchecked"},
		{`extras = {socks = ["b.whl>=1,<=2,!=1.*,!=2"]}`, "unchecked"},
		{`extras = {socks = ["b~=2.7,~=3.8; os_name == 'a,'"]}`, "unchecked"},
		{`extras = {socks = ["b==1.0a.*,==\u0661.*"]}`, "unchecked"},
		{`extras = {socks = ["b==1.0po\u017ft1,==\u0661.*"]}`, "unchecked"},
		{`extras = {socks = ["demo ; python_version in \"3.8\""]}`, "unchecked"},
		{`extras = {socks = ["demo ; python_version in \"3.8\" and python_version >= \"x\""]}`, "malformed"},
		{`extras = {socks = ["foo ; python_version >= \"x\""]}`, "malformed"},
		{`extras = {socks = ["enum34; extra == \":python_version < '3.4'\""]}`, "malformed"},
		{`extras = {socks = ["enum34; extra == \":python_version < \"3.4\"\""]}`, "read"},
		{`extras = {socks = ["foo @ https://example.com/foo-1.0.whl"]}`, "unchecked"},
		{`extras = {socks = ["foo.zip"]}`, "unchecked"},
		{`extras = {socks = [1]}`, "malformed"},
		{`extras = {socks = "ab"}`, "read"},
		{`extras = {socks = 5}`, "malformed"},
	} {
		lock := poetryLock("2.0", poetryPackage("demo", "1.0", testCase.extra, "files = []"))
		result := parsePoetry([]byte(lock))
		got := "read"
		switch {
		case result.Malformed:
			got = "malformed"
		case result.Unchecked > 0:
			got = "unchecked"
		}
		if got != testCase.want {
			t.Errorf("%s: %s, want %s", testCase.extra, got, testCase.want)
		}
		// A file that is read lists its package.
		if got != "malformed" && (len(result.Entries) != 1 || result.Entries[0].Name != "demo" ||
			result.Entries[0].Version != "1.0") {
			t.Errorf("%s: entries %+v, want demo 1.0", testCase.extra, result.Entries)
		}
	}
}

// TestPoetryDependencyMarkerExpansion: poetry-core 2.5.0's `create_dependency` builds a marker
// from `python` with `create_nested_marker` and `parse_marker`, and intersects the `markers`
// string with it and with the `platform` marker, and `intersection` runs `dnf` and then `cnf`. A
// dependency whose markers may expand past 4,096 clauses or terms on any of those steps is
// listed and counted in values_unchecked, while short ones are read (Gemini 4 Neon).
func TestPoetryDependencyMarkerExpansion(t *testing.T) {
	cnf := `(os_name == "a" or sys_platform == "b") and (platform_machine == "c" or ` +
		`platform_system == "d") and (implementation_name == "e" or platform_version == "f") and ` +
		`(platform_python_implementation == "g" or extra == "h")`
	var branches []string
	for index := 1; index <= 21; index++ {
		branches = append(branches, fmt.Sprintf(">=%d.0,<%d.2", index, index))
	}
	for _, testCase := range []struct {
		dependency    string
		wantUnchecked bool
	}{
		{fmt.Sprintf(`{version = "*", markers = '%s'}`, cnf), false},
		// Six parenthesized pairs of distinct names, which poetry-core 2.5.0 reads in 9.6 seconds
		// (Grok).
		{`{version = "*", markers = '(os_name == "v0a" or sys_platform == "v0b") and ` +
			`(sys_platform == "v1a" or platform_machine == "v1b") and (platform_machine == "v2a" or ` +
			`platform_system == "v2b") and (platform_system == "v3a" or platform_version == "v3b") ` +
			`and (platform_version == "v4a" or implementation_name == "v4b") and ` +
			`(implementation_name == "v5a" or platform_python_implementation == "v5b")'}`, true},
		{fmt.Sprintf(`{version = "*", markers = '%s', python = ">=3.8"}`, cnf), true},
		{fmt.Sprintf(`{version = "*", markers = '%s', platform = "linux"}`, cnf), true},
		{fmt.Sprintf(`{version = "*", python = "%s"}`, strings.Join(branches, " || ")), true},
		{fmt.Sprintf(`{version = "*", python = "%s"}`, strings.Join(branches[:2], " || ")), false},
		{`{version = "*", markers = 'os_name == "nt" or os_name == "posix"', python = ">=3.8", ` +
			`platform = "linux"}`, false},
		// The estimate does not repeat poetry-core's simplification, so two python ranges
		// intersected with an `or` are counted, which Poetry reads quickly.
		{`{version = "*", markers = 'os_name == "nt" or os_name == "posix"', ` +
			`python = ">=3.8,!=3.9.7"}`, true},
		{`{version = "*", markers = 'os_name == "nt" and sys_platform == "win32"', ` +
			`python = ">=3.8,<4"}`, false},
		// `*` is AnyMarker, which adds no comparison, but a MultiMarker's `intersect` with it
		// still runs `intersection` on the marker, so the marker is estimated alone. `markers =
		// "*"` no longer clears the estimate of the `python` and `platform` markers (CodeRabbit).
		{fmt.Sprintf(`{version = "*", markers = '%s', python = "*"}`, cnf), true},
		{fmt.Sprintf(`{version = "*", markers = '%s', platform = "*"}`, cnf), true},
		{`{version = "*", markers = 'os_name == "nt" or os_name == "posix"', python = "*", ` +
			`platform = "*"}`, false},
		{fmt.Sprintf(`{version = "*", markers = "*", python = "%s", platform = "linux"}`,
			strings.Join(branches[:2], " || ")), true},
	} {
		lock := poetryLock("2.0", poetryPackage("demo", "1.0",
			"dependencies = {idna = "+testCase.dependency+"}", "files = []"))
		result := parsePoetry([]byte(lock))
		if result.Malformed || (result.Unchecked > 0) != testCase.wantUnchecked ||
			len(result.Entries) != 1 || result.Entries[0].Name != "demo" {
			t.Errorf("%.80s: malformed %v unchecked %d entries %d, want unchecked %v",
				testCase.dependency, result.Malformed, result.Unchecked, len(result.Entries),
				testCase.wantUnchecked)
		}
	}
}

// TestPoetryDependenciesAreBounded: an extra whose value is a long string, each character of which
// Poetry reads as a requirement, and many dependencies with markers, cost bounded time and
// allocation.
func TestPoetryDependenciesAreBounded(t *testing.T) {
	var dependencies strings.Builder
	for index := range 20000 {
		dependencies.WriteString("d" + strconv.Itoa(index) + " = {version = \">=1,<2\", " +
			"markers = \"python_version < \\\"3.11\\\" and sys_platform == \\\"linux\\\"\"}\n")
	}
	table := poetryPackage("demo", "1.0", "files = []", "[package.extras]",
		"long = \""+strings.Repeat("ab", 8<<20)+"\"", "[package.dependencies]", dependencies.String())
	data := []byte(poetryLock("2.0", table))
	_, decoding := allocatedBy(func(data []byte) parseResult {
		decodeTOML(data)
		return parseResult{}
	}, data)
	start := time.Now()
	result, allocated := allocatedBy(parsePoetry, data)
	checkElapsed(t, "the file", start)
	if result.Malformed || result.Unchecked != 0 || len(result.Entries) != 1 {
		t.Errorf("%+v, want one package read", result)
	}
	// The decoded document is what the TOML decoder allocates, and the checks add to it.
	if !raceEnabled && allocated > decoding+32<<20 {
		t.Errorf("allocated %d MiB past decoding, want at most 32", (allocated-decoding)>>20)
	}
	t.Logf("%d MiB past decoding", (allocated-decoding)>>20)
}

// TestPoetryRefusedExtraKeepsNoMarker: poetry-core 2.5.0's `Requirement` refuses an empty
// constraint before it builds the marker, and a text lark refuses before either, and Poetry then
// reads the extra without a marker, so neither the marker's forms nor what it leaves unchecked
// count. A later package's marker with the other form of the same `in` comparison is read, and
// the file is complete.
func TestPoetryRefusedExtraKeepsNoMarker(t *testing.T) {
	for _, requirement := range []string{
		`dep>=2,<1 ; os_name in "a"`,
		`dep ; os_name in "a" and`,
	} {
		lock := poetryLock("2.1",
			poetryPackage("first", "1.0", `groups = ["main"]`, "extras = {test = ['"+requirement+"']}", "files = []"),
			poetryPackage("second", "1.0", `groups = ["main"]`, `markers = '"a" in os_name'`, "files = []"))
		result := parsePoetry([]byte(lock))
		if result.Malformed || result.Unchecked != 0 || len(result.Entries) != 2 {
			t.Errorf("%s: %+v, want both packages listed and the file complete", requirement, result)
		}
	}
}

// TestPoetryUncheckedURLKeepsMarker: `Requirement` may accept a URL outside the allowlist, such as
// an ftp one, and build the marker before Poetry's URL handling, so the extra's marker forms make
// a later package's marker with the other form of the same comparison unchecked (CodeRabbit).
func TestPoetryUncheckedURLKeepsMarker(t *testing.T) {
	for later, want := range map[string]int{`"a" in os_name`: 2, `"b" in os_name`: 1} {
		lock := poetryLock("2.1",
			poetryPackage("first", "1.0", `groups = ["main"]`,
				`extras = {test = ['demo @ ftp://example.com/demo.tar.gz ; os_name in "a"']}`, "files = []"),
			poetryPackage("second", "1.0", `groups = ["main"]`, `markers = '`+later+`'`, "files = []"))
		result := parsePoetry([]byte(lock))
		if result.Malformed || result.Unchecked != want || len(result.Entries) != 2 {
			t.Errorf("%s: %+v, want both packages listed and %d unchecked", later, result, want)
		}
	}
}

// TestPoetryUnsureConstraintKeepsNoMarker: a constraint with a part that raises ValueError, after
// a part only some releases read, fails in `parse_constraint` either way, before `Requirement`
// builds the marker, so the requirement is unchecked and its marker's forms do not make a later
// package's marker with the other form of the same comparison unchecked.
func TestPoetryUnsureConstraintKeepsNoMarker(t *testing.T) {
	lock := poetryLock("2.1",
		poetryPackage("first", "1.0", `groups = ["main"]`,
			"extras = {test = ['b==1.0a.*,==\u0661.* ; os_name in \"a\"']}", "files = []"),
		poetryPackage("second", "1.0", `groups = ["main"]`, `markers = '"a" in os_name'`, "files = []"))
	result := parsePoetry([]byte(lock))
	if result.Malformed || result.Unchecked != 1 || len(result.Entries) != 2 {
		t.Errorf("%+v, want both packages listed and only the requirement unchecked", result)
	}
}

// TestPoetryLongConstraintAllocation: a constraint of millions of parts, in a dependency's
// `python`, a package's `python-versions` or an extra's requirement, is read a part at a time, so
// parsing allocates at most the decode and the file's size again. Splitting it into slices
// several times, with a regular expression match per part, allocated about 25 to 40 times the
// decode estimate.
func TestPoetryLongConstraintAllocation(t *testing.T) {
	if raceEnabled {
		t.Skip("the race detector inflates allocation, so the run without it checks these")
	}
	lock := func(versions string, extra ...string) []byte {
		table := "[[package]]\nname = \"demo\"\nversion = \"1.0\"\ndescription = \"\"\noptional = false\n" +
			"python-versions = \"" + versions + "\"\ngroups = [\"main\"]\nfiles = []\n" + strings.Join(extra, "\n") + "\n\n"
		return []byte(table + "[metadata]\nlock-version = \"2.1\"\npython-versions = \">=3.9\"\ncontent-hash = \"abc\"\n")
	}
	parts := strings.TrimSuffix(strings.Repeat("1,", 3_000_000), ",")
	for name, data := range map[string][]byte{
		"python":          lock("*", "[package.dependencies]", `b = { version = "*", python = "`+parts+`" }`),
		"python-versions": lock(parts),
		"extras":          lock("*", "[package.extras]", `e = ["b `+strings.TrimSuffix(strings.Repeat("==1,", 1_500_000), ",")+`"]`),
	} {
		if len(data) > maxLockfileSize || tomlscan.CheckLimits(data, tomlscan.Options{}) != 0 {
			t.Fatalf("%s: past a limit", name)
		}
		_, decoding := allocatedBy(func(data []byte) parseResult {
			decodeTOML(data)
			return parseResult{}
		}, data)
		result, allocated := allocatedBy(parsePoetry, data)
		t.Logf("%s: %d bytes, %d MiB to decode, %d MiB to parse, %+v", name, len(data), decoding>>20,
			allocated>>20, result.Malformed)
		if len(result.Entries) != 1 {
			t.Errorf("%s: %+v, want the package listed", name, result)
		}
		if allocated > decoding+uint64(2*len(data)) {
			t.Errorf("%s: %d MiB past decoding, want at most %d", name, (allocated-decoding)>>20,
				2*len(data)>>20)
		}
	}
}

// TestPoetryPlainConstraintMatchesPattern: poetryPlainConstraint reads a constraint as the
// pattern it replaces does.
func TestPoetryPlainConstraintMatchesPattern(t *testing.T) {
	pattern := regexp.MustCompile(`^(<>|!=|>=?|<=?|==?|~=|\^|~)?[` + pySpace +
		`]*([0-9]{1,9}(?:\.[0-9]{1,9})*)(\.\*)?$`)
	pieces := []string{"", "<>", "!=", ">=", ">", "<=", "<", "==", "=", "~=", "^", "~", " ", "\t",
		"　", "1", "0", "123456789", "1234567890", ".", ".*", "*", "a", "-", "\n"}
	random := rand.New(rand.NewPCG(1, 2))
	for range 200000 {
		var built strings.Builder
		for range random.IntN(6) {
			built.WriteString(pieces[random.IntN(len(pieces))])
		}
		text := built.String()
		operator, numbers, suffix, ok := poetryPlainConstraint(text)
		match := pattern.FindStringSubmatch(text)
		if ok != (match != nil) || (ok && (operator != match[1] || numbers != match[2] || suffix != match[3])) {
			t.Fatalf("%q: %q %q %q %v, want %q", text, operator, numbers, suffix, ok, match)
		}
	}
}

// TestPoetryExtraPreReleaseBounds: an extra's requirement with one constraint, or with bounds whose
// releases strictly order, is read whatever its pre-release, development release or local part, as
// ordinary lock files have, and one whose emptiness depends on those parts, an epoch or an excluded
// prefix is counted.
func TestPoetryExtraPreReleaseBounds(t *testing.T) {
	for requirement, want := range map[string]int{
		"botocore[crt] (>=1.21.0,<2.0a0)":          0,
		"botocore[crt] (>=1.37.4,<2.0a.0)":         0,
		"black (==21.5b1)":                         0,
		"torch (==1.8.0+cpu)":                      0,
		"grpcio (>=1.33.2,<2.0dev)":                0,
		"grpcio (>=1.33.2,<2.0.dev0)":              0,
		"protobuf (>=3.19.5,<6.0.0.dev0,!=4.21.0)": 0,
		"demo (>=1.0rc1,<1.1)":                     0,
		"demo (==1.0a1.dev2 || ==2.0.0)":           0,
		// `parse_constraint` reads each of these as empty, which Poetry refuses.
		"demo (>=2.0a0,<2.0)":       1,
		"demo (>=2.0,<2.0.0a0)":     1,
		"demo (>=1!1.0,<2.0a0)":     1,
		"demo (>=3.0,<2.0a0)":       1,
		"demo (==1.0a1,==1.0a2)":    1,
		"demo (>=1.0,<1.1a0,~=2.0)": 1,
		// It reads these as not empty, by rules this table does not follow.
		"demo (>=1.0,<2.0a0,!=1.*)": 1,
		"demo (>=1!1.0,<1!2.0a0)":   1,
	} {
		table := poetryPackage("demo", "1.0", `groups = ["main"]`, poetryFilesOf("demo", "1.0"),
			"[package.extras]", `e = ["`+requirement+`"]`)
		result := parsePoetry([]byte(poetryLock("2.1", table)))
		if result.Malformed || len(result.Entries) != 1 || result.Unchecked != want {
			t.Errorf("%s: malformed %v, %d entries, %d unchecked, want 1 entry, %d unchecked",
				requirement, result.Malformed, len(result.Entries), result.Unchecked, want)
		}
	}
}
