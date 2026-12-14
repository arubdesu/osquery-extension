package python_project_packages

import (
	"encoding/json"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"
)

// TestPoetryCoreRequirementCases runs poetry-core 2.5.0's own requirement cases, extracted from
// its tests into testdata/poetry_core_requirement_cases.json: each string tests/version/
// test_requirements.py passes to `Requirement`, read unless the test expects
// InvalidRequirementError, and each string tests/packages/test_dependency.py and test_main.py pass
// to `Dependency.create_from_pep_508`, with the exception each expects. A string with a URL after
// ` @ ` is unknown and unchecked, as this table does not port Poetry's URL and path handling.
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
	decided, urls := 0, 0
	for _, testCase := range append(cases.Requirement, cases.PEP508...) {
		text, expected := testCase[0], testCase[1]
		got, unchecked := poetryRequirement(text, map[string]uint8{}, new(int64(poetryEmptinessBudget)))
		// Each case with a direct reference, `name @ file:/.` too, which Poetry refuses, is
		// unknown and unchecked.
		switch url := strings.Contains(text, " @ "); {
		case url && (got != poetryRequirementUnknown || !unchecked):
			t.Errorf("poetryRequirement(%q) = %d, %v, want unknown and unchecked", text, got,
				unchecked)
		case url:
			urls++
		case got != want[expected]:
			t.Errorf("poetryRequirement(%q) = %d, want %d", text, got, want[expected])
		case !unchecked:
			decided++
		}
	}
	if urls != 14 {
		t.Errorf("%d cases with a direct reference, want 14", urls)
	}
	t.Logf("%d of %d decided without a flag", decided, len(cases.Requirement)+len(cases.PEP508))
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
	if elapsed := time.Since(start); !raceEnabled && elapsed > 3*time.Second {
		t.Errorf("took %v", elapsed)
	}
	if result.Malformed || result.Unchecked != 0 || len(result.Entries) != 1 {
		t.Errorf("%+v, want one package read", result)
	}
	// The decoded document is what the TOML decoder allocates, and the checks add to it.
	if !raceEnabled && allocated > decoding+32<<20 {
		t.Errorf("allocated %d MiB past decoding, want at most 32", (allocated-decoding)>>20)
	}
	t.Logf("%d MiB past decoding", (allocated-decoding)>>20)
}
