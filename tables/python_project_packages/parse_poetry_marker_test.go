package python_project_packages

import (
	"encoding/json"
	"fmt"
	"os"
	"regexp"
	"runtime"
	"strings"
	"testing"
	"time"
)

// TestPoetryCoreMarkerCases runs poetry-core 2.5.0's own cases, extracted from its tests into
// testdata/poetry_core_marker_cases.json: each marker string in tests/version/test_markers.py,
// which parse_marker reads unless the test expects InvalidMarkerError, each constraint of
// tests/constraints/version/test_parse_constraint.py, with whether it is read with the PEP 440
// grammar and whether it is read, and each of tests/constraints/generic/test_main.py, with
// whether it is an extra's.
func TestPoetryCoreMarkerCases(t *testing.T) {
	data, err := os.ReadFile("testdata/poetry_core_marker_cases.json")
	if err != nil {
		t.Fatal(err)
	}
	var cases struct {
		Markers [][2]any `json:"markers"`
		Version [][3]any `json:"version"`
		Generic [][3]any `json:"generic"`
	}
	if err := json.Unmarshal(data, &cases); err != nil {
		t.Fatal(err)
	}
	if len(cases.Markers) != 345 || len(cases.Version) != 129 || len(cases.Generic) != 31 {
		t.Fatalf("%d, %d and %d cases, want 345, 129 and 31", len(cases.Markers),
			len(cases.Version), len(cases.Generic))
	}
	// Two platform_release versions that are not plain releases may be merged into one this table
	// does not build, so this case is read and flagged, and so is each read case with an `in` or
	// `not in` comparison on a version-like name, on either side.
	merged := `platform_release < '5.10.123-tegra' and platform_release >= '4.9.254-tegra'`
	versionIn := regexp.MustCompile(`(?:^|[\s(])(?:not )?in\s*(?:python_version|python_full_version|` +
		`platform_release|implementation_version)|(?:python_version|python_full_version|` +
		`platform_release|implementation_version)\s*(?:not )?in[\s'"]`)
	// Five `or`s of conjunctions give a conjunctive normal form whose `dnf` may build more than
	// poetryExpansionCap terms before poetry-core simplifies it, and five have two terms whose
	// widths let poetryWorkExpands estimate more work than it allows, so they are read and flagged.
	// poetry-core 2.5.0 reads each of the ten in under 0.1 seconds.
	expanded := map[int]bool{8: true, 190: true, 192: true, 328: true, 329: true, 330: true,
		331: true, 332: true, 339: true, 341: true}
	flagged := 0
	for index, testCase := range cases.Markers {
		marker, want := testCase[0].(string), testCase[1].(bool)
		wantUnchecked := want && (marker == merged || versionIn.MatchString(marker) || expanded[index])
		got, unchecked := poetryMarker(marker)
		if got != want || (got && unchecked != wantUnchecked) {
			t.Errorf("poetryMarker(%q) = %v, %v, want %v", marker, got, unchecked, want)
		}
		if got && unchecked {
			flagged++
		}
	}
	if flagged != 25 {
		t.Errorf("%d read cases flagged, want 25", flagged)
	}
	for _, testCase := range cases.Version {
		constraint, pep440, want := testCase[0].(string), testCase[1].(bool), testCase[2].(bool)
		if got, _ := poetryVersionConstraint(constraint, pep440); got != want {
			t.Errorf("poetryVersionConstraint(%q, %v) = %v, want %v", constraint, pep440, got, want)
		}
	}
	for _, testCase := range cases.Generic {
		constraint, extra, want := testCase[0].(string), testCase[1].(bool), testCase[2].(bool)
		if got, _ := poetryGenericConstraint(constraint, extra); got != want {
			t.Errorf("poetryGenericConstraint(%q, %v) = %v, want %v", constraint, extra, got, want)
		}
	}
}

// TestPoetryMarkerFromSource: cases derived from reading poetry-core 2.5.0's source
// (grammars/markers.lark, lark's common ESCAPED_STRING, SingleMarker, and the generic and version
// constraint parsers), not from its tests or a run of it.
func TestPoetryMarkerFromSource(t *testing.T) {
	for marker, want := range map[string]bool{
		`python_version >= "3.8"`:                    true,
		`python_version>="3.8"andos_name=="nt"`:      true,
		`python_versionin "3.8 3.9"`:                 true,
		`os_name == ''`:                              true,
		`os_name == 'a,,b'`:                          false,
		`'a' == 'b'`:                                 false,
		`python_version == python_full_version`:      false,
		`python_version === "3.8"`:                   false,
		`sys_platform === "linux"`:                   true,
		`python_version >= "nonsense"`:               false,
		`python_version >= "3.8, <4"`:                true,
		`python_version >= "3.8 || <2"`:              true,
		`python_full_version == "3.*"`:               false,
		`python_version == "3.*"`:                    true,
		`platform_release >= "5.10.0-1-amd64"`:       true,
		`python_version >= "5.10.0-1-amd64"`:         false,
		`extra == "a b"`:                             false,
		`extra == "a"`:                               true,
		`"3.8" in python_version`:                    true,
		`"3.8" >= python_version`:                    false,
		`'' in platform_release`:                     false,
		`"tegra" in platform_release`:                true,
		`os_name  ==  "nt"`:                          true,
		"os_name ==\n\"nt\"":                         false,
		`os_name == "a\"b"`:                          true,
		`os_name == "a\\"`:                           true,
		`(os_name == "nt" or (sys_platform == "x"))`: true,
		`(os_name == "nt"`:                           false,
		`os_name not  in "nt"`:                       false,
		`os_name not in "nt"`:                        true,
		`implementation_name == "cpython" and`:       false,
		`os_name == "nt" and extra`:                  false,
		`"nt" == os_name`:                            false,
		`"cpython" == implementation_name`:           false,
		`"linux" < sys_platform`:                     false,
		`"linux" not in sys_platform`:                true,
		`"a" in extra`:                               false,
		`extra == "x, 'a' in"`:                       false,
		`os_name == "x, 'a' in"`:                     true,
		`extra not in ''`:                            false,
		`os_name not in ''`:                          true,
		"extra in '\n'":                              true,
		`python_version == "DEV"`:                    false,
		`python_version == "Dev.*"`:                  false,
		`python_version == "dev"`:                    true,
	} {
		if got, _ := poetryMarker(marker); got != want {
			t.Errorf("poetryMarker(%q) = %v, want %v", marker, got, want)
		}
	}
}

// TestPoetryMarkerUnchecked: markers whose reading depends on the Python that runs Poetry, as
// packaging 26.3 matches a version possessively from Python 3.11.5 on, or on the simplification
// `parse_marker` does after it builds each comparison, which this table does not repeat.
func TestPoetryMarkerUnchecked(t *testing.T) {
	for marker, want := range map[string][2]bool{
		`python_version == "1.0a.*"`:                                                    {true, true},
		`python_full_version > "1.0post.*"`:                                             {true, true},
		`python_version != "1.0.dev.*"`:                                                 {true, true},
		`python_version in "1.0a"`:                                                      {true, true},
		`python_version == "1.0a1.*"`:                                                   {true, false},
		`python_version == "1.0a-.*"`:                                                   {true, false},
		`python_version == "dev.*"`:                                                     {true, false},
		`python_version >= "3.8a1" and python_full_version >= "3.8.0"`:                  {true, true},
		`python_version <= "3.8.*" and python_full_version >= "3.8.0"`:                  {true, true},
		`python_version > "3.*" and python_version < "3.9"`:                             {true, true},
		`python_version == "dev" or python_version >= "0"`:                              {true, true},
		`platform_release >= "5.10.0-1-amd64" and platform_release < "6"`:               {true, true},
		`python_version >= "3.8" and python_version < "4.0"`:                            {true, false},
		`python_version in "3.8 3.9" or python_full_version == "3.10.1"`:                {true, true},
		`python_version >= "3.8a1" and os_name == "nt"`:                                 {true, false},
		`python_version >= "3.8a1" or python_version >= "3.8a1"`:                        {true, false},
		`"tegra" in platform_release and platform_release >= "5.10.0-1-x"`:              {true, true},
		`python_version >= "3" and "3.8" in python_full_version`:                        {true, true},
		`python_version == "3" or "3.8" not in python_full_version`:                     {true, true},
		`"foo | bar" in platform_release and "foo" not in platform_release`:             {true, true},
		`"a" in platform_release and "b" not in platform_release`:                       {true, true},
		`"a" in platform_release or "b" in platform_release or "c" in platform_release`: {true, true},
		`os_name in 'a "x"IN' and os_name != "a"`:                                       {true, true},
		`sys.platform in 'a "x"IN' and sys_platform != "a"`:                             {true, true},
		`os_name in 'a "x"IN' and sys_platform != "a"`:                                  {true, false},
		`sys_platform == "win32" or sys_platform == "linux"`:                            {true, false},
		`platform_machine in "x86_64 AMD64" and platform_machine != "arm64"`:            {true, false},
		`extra == "a" or extra == "b c"`:                                                {false, false},
		`extra == "a" or extra == "b"`:                                                  {true, false},
		`"3" in python_full_version or python_version == "3.9.0"`:                       {true, true},
		`python_full_version in "3" and "3" in python_full_version`:                     {true, true},
		`os_name in "a" and "a" in os.name`:                                             {true, true},
		`os_name in "a" and "a" not in os_name`:                                         {true, false},
		`python_version in "3.8"`:                                                       {true, true},
		`python_full_version not in "3.8.1"`:                                            {true, true},
		`"tegra" in platform_release`:                                                   {true, true},
		`implementation_version in "3.8"`:                                               {true, true},
		`os_name in "nt posix"`:                                                         {true, false},
	} {
		if ok, unchecked := poetryMarker(marker); ok != want[0] || unchecked != want[1] {
			t.Errorf("poetryMarker(%q) = %v, %v, want %v, %v", marker, ok, unchecked, want[0], want[1])
		}
	}
}

// TestPoetryMarkerAllocation: a marker as long as the largest lock file this table reads, with a
// comparison of millions of values, is read with allocation proportional to its length.
func TestPoetryMarkerAllocation(t *testing.T) {
	if raceEnabled {
		t.Skip("the race detector inflates allocation, so the run without it checks these")
	}
	count := maxLockfileSize / 2
	for _, marker := range []string{
		`python_version in "` + strings.Repeat("1 ", count) + `1"`,
		`os_name in "` + strings.Repeat("a ", count) + `a"`,
		`python_version == "` + strings.Repeat("1|", count) + `1"`,
		`os_name == "` + strings.Repeat("a|", count) + `a"`,
	} {
		var before, after runtime.MemStats
		runtime.GC()
		runtime.ReadMemStats(&before)
		start := time.Now()
		ok, _ := poetryMarker(marker)
		checkElapsed(t, marker[:min(len(marker), 40)], start)
		runtime.ReadMemStats(&after)
		if !ok {
			t.Errorf("%.40s: refused", marker)
		}
		if allocated := after.TotalAlloc - before.TotalAlloc; allocated > 64<<20 {
			t.Errorf("%.40s: allocated %d MiB, want at most 64", marker, allocated>>20)
		}
		t.Logf("%.40s: %d MiB", marker, (after.TotalAlloc-before.TotalAlloc)>>20)
	}
}

// TestPoetryMarkerSharedForms: a comparison read with the string on the left in one package and
// on the right in a later one, or the reverse, leaves the later package unchecked, as Poetry's
// merge cache is shared, and other packages are not. An `in` or `not in` comparison on a
// version-like name is unchecked in every package.
func TestPoetryMarkerSharedForms(t *testing.T) {
	swapped := `markers = "\"a\" in os_name"`
	plain := `markers = "sys_platform == \"linux\" or os.name in \"a\""`
	other := `markers = "sys_platform == \"linux\" or os_name in \"b\""`
	version := `markers = "python_full_version in \"4\""`
	for name, testCase := range map[string]struct {
		first, second string
		want          int
	}{
		"swapped first": {swapped, plain, 1},
		"plain first":   {plain, swapped, 1},
		"no twin":       {swapped, other, 0},
		"version-like":  {swapped, version, 1},
	} {
		result := parsePoetry([]byte(poetryLock("2.1",
			poetryPackage("aaa", "1.0", `groups = ["main"]`, "files = []", testCase.first),
			poetryPackage("bbb", "1.0", `groups = ["main"]`, "files = []", testCase.second))))
		if result.Malformed || len(result.Entries) != 2 {
			t.Errorf("%s: %+v, want two rows", name, result)
		}
		if result.Unchecked != testCase.want {
			t.Errorf("%s: %d unchecked, want %d", name, result.Unchecked, testCase.want)
		}
	}
	// Poetry builds no comparison from a text lark refuses, so its forms leave a later text
	// checked, while one lark parses leaves it unchecked.
	for first, want := range map[string]bool{`os_name in "a" and`: false, `os_name in "a"`: true} {
		forms := map[string]uint8{}
		poetryMarkerShared(first, forms)
		if _, unchecked := poetryMarkerShared(`"a" in os_name`, forms); unchecked != want {
			t.Errorf("after %q: unchecked %v, want %v", first, unchecked, want)
		}
	}
	// The key trims white space at both ends, so every pair `SingleMarker._key` reads alike is
	// flagged, a value with a final line feed or of only white space included (Gemini), and a
	// pair Poetry tells apart by white space is flagged too.
	for pair, want := range map[[2]string]bool{
		{`os_name in " a"`, `"a" in os_name`}:  true,
		{`os_name in "a "`, `"a " in os_name`}: true,
		{"os_name in 'a\n'", `"a" in os_name`}: true,
		{`os_name in "   "`, `" " in os_name`}: true,
		{`os_name in "a"`, `" a" in os_name`}:  true,
		{`os_name in "a"`, `"a " in os_name`}:  true,
		{`os_name in "a"`, `"b" in os_name`}:   false,
	} {
		forms := map[string]uint8{}
		poetryMarkerShared(pair[0], forms)
		if _, unchecked := poetryMarkerShared(pair[1], forms); unchecked != want {
			t.Errorf("%q after %q: unchecked %v, want %v", pair[1], pair[0], unchecked, want)
		}
	}
	result := parsePoetry([]byte(poetryLock("2.1",
		poetryPackage("a", "1.0", `groups = ["main"]`, "files = []",
			`markers = "os_name in 'a\n' and os_name == 'ab'"`),
		poetryPackage("b", "1.0", `groups = ["main"]`, "files = []",
			`markers = '"a" in os_name and os_name == "ab"'`))))
	if result.Malformed || len(result.Entries) != 2 || result.Unchecked != 1 {
		t.Errorf("final line feed: %+v, want two rows and one unchecked", result)
	}
}

// TestPoetryDependencyMarkersFirst: Poetry 2.5.3's installer builds `locked_repository`, which
// parses every package's dependency markers, before `locked_packages` parses the group markers,
// so a group marker of an earlier package is read after a later package's dependency marker with
// the other form of the same comparison, and is unchecked.
func TestPoetryDependencyMarkersFirst(t *testing.T) {
	result := parsePoetry([]byte(poetryLock("2.1",
		poetryPackage("aaa", "1.0", `groups = ["main"]`, "files = []", `markers = '"a" in os_name'`),
		poetryPackage("bbb", "1.0", `groups = ["main"]`, "files = []",
			`markers = 'python_full_version in "4"'`,
			"[package.dependencies]\ndep = {version = \"*\", markers = 'os_name in \"a\"'}"))))
	if result.Malformed || len(result.Entries) != 2 || result.Unchecked != 2 {
		t.Errorf("%+v, want two rows and both unchecked", result)
	}
}

// TestPoetryMarkerIsBounded: a marker as deep or as long as the largest lock file this table reads
// is read without exhausting the stack or taking quadratic time.
func TestPoetryMarkerIsBounded(t *testing.T) {
	depth := maxLockfileSize
	deep := strings.Repeat("(", depth) + `os_name == "nt"` + strings.Repeat(")", depth)
	start := time.Now()
	if ok, unchecked := poetryMarker(deep); !ok || !unchecked {
		t.Errorf("a marker %d deep: %v, %v, want read and unchecked", depth, ok, unchecked)
	}
	spaces := `python_version == '` + strings.Repeat(" ", maxLockfileSize) + "\n\n'"
	if ok, _ := poetryMarker(spaces); ok {
		t.Errorf("a value of white space ending in two line feeds was read")
	}
	spaced := `os_name == '` + strings.Repeat(" ", maxLockfileSize) + "a\nb'"
	if ok, _ := poetryMarker(spaced); ok {
		t.Errorf("a value with a line feed after white space was read")
	}
	checkElapsed(t, "the markers", start)
}

// TestPoetryMarkerExpansion: poetry-core's `union` builds the product of the conjunctions of each
// `or` with `cnf`, and of the disjunctions of each `and` with `dnf`, before it simplifies, so a
// marker whose clauses or terms multiply past 4,096 is unchecked. Each `of` call compares its
// operands in pairs, and builds the `union` of what two terms do not share, so a marker whose
// operand count and term widths pass poetryWorkExpands is unchecked too: in poetry-core 2.5.0, six
// parenthesized pairs of distinct names take 9.6 seconds (Grok), an `or` of 1,024 `extra`
// comparisons 16 seconds, and the same `or` beside one comparison 16 seconds.
func TestPoetryMarkerExpansion(t *testing.T) {
	join := func(count int, format, separator string) string {
		var parts []string
		for index := range count {
			parts = append(parts, fmt.Sprintf(format, index, index))
		}
		return strings.Join(parts, separator)
	}
	pair := `os_name == "a%d" and sys_platform == "b%d"`
	choice := `(os_name == "a%d" or sys_platform == "b%d")`
	extras := join(512, `extra == "a%d" or extra == "b%d"`, " or ")
	grok := `(os_name == "v0a" or sys_platform == "v0b") and (sys_platform == "v1a" or ` +
		`platform_machine == "v1b") and (platform_machine == "v2a" or platform_system == "v2b") and ` +
		`(platform_system == "v3a" or platform_version == "v3b") and (platform_version == "v4a" or ` +
		`implementation_name == "v4b") and (implementation_name == "v5a" or ` +
		`platform_python_implementation == "v5b")`
	for marker, wantUnchecked := range map[string]bool{
		join(2, pair, " or "):  false,
		join(3, pair, " or "):  true,
		join(12, pair, " or "): true,
		`(os_name == "a" or os_name == "b") and sys_platform == "c"`: false,
		join(4, choice, " and "):  false,
		join(5, choice, " and "):  true,
		grok:                      true,
		join(13, choice, " and "): true,
		"(" + join(13, pair, " or ") + `) and os_name == "x"`: true,
		extras:                                true,
		`os_name == "x" and (` + extras + ")": true,
		strings.TrimSuffix(strings.Repeat(`os_name == "nt" and `, 256), " and "): false,
		strings.TrimSuffix(strings.Repeat(`os_name == "nt" or `, 256), " or "):   false,
		strings.TrimSuffix(strings.Repeat(`os_name == "nt" and `, 257), " and "): true,
		strings.TrimSuffix(strings.Repeat(`os_name == "nt" or `, 257), " or "):   true,
	} {
		ok, unchecked := poetryMarker(marker)
		if !ok || unchecked != wantUnchecked {
			t.Errorf("%.60s (%d bytes): ok %v unchecked %v, want unchecked %v", marker, len(marker),
				ok, unchecked, wantUnchecked)
		}
	}
}

// TestPoetryMarkerMembershipListWork: one rule charges every `in` or `not in` list. A class whose
// comparisons have more than poetryListItemCap items in all, counting each list item, each other
// comparison and each nested comparison as one, is unchecked: a list alone (Grok), nested, two
// lists (CodeRabbit) or a list beside a dependency's platform (Gemini). A long `in` list alone
// that Poetry reads quickly is an accepted false incomplete.
func TestPoetryMarkerMembershipListWork(t *testing.T) {
	list := func(from, to int) string {
		var items []string
		for index := from; index < to; index++ {
			items = append(items, fmt.Sprintf("n%d", index))
		}
		return strings.Join(items, " ")
	}
	for marker, want := range map[string]bool{
		`os_name in "` + list(0, 200) + `" and os_name in "` + list(100, 300) + `"`:            true,
		`os_name in "` + list(0, 100) + `" and os_name in "` + list(50, 150) + `"`:             false,
		`os_name in "` + list(0, 3) + `" and os_name in "` + list(1, 4) + `"`:                  false,
		`os_name in "` + list(0, 257) + `"`:                                                    true,
		`os_name in "` + list(0, 256) + `"`:                                                    false,
		`os_name not in "` + list(0, 257) + `"`:                                                true,
		`os_name not in "` + list(0, 256) + `"`:                                                false,
		`(sys_platform == "x" or os_name in "` + list(0, 257) + `") and python_version >= "3"`: true,
		`os_name not in "` + list(0, 300) + `"`:                                                true,
		`os_name not in "` + list(0, 200) + `"`:                                                false,
		`extra not in "` + list(0, 5000) + `"`:                                                 true,
	} {
		if ok, unchecked := poetryMarker(marker); !ok || unchecked != want {
			t.Errorf("%.60s: ok %v unchecked %v, want unchecked %v", marker, ok, unchecked, want)
		}
	}
	// A dependency's platform, `==` or `!=`, counts one item toward the cap.
	for _, testCase := range []struct {
		marker, platform string
		want             bool
	}{
		{`sys_platform in "` + list(0, 300) + `"`, "linux", true},
		{`sys_platform in "` + list(0, 256) + `"`, "==linux", true},
		{`sys_platform in "` + list(0, 255) + `"`, "==linux", false},
		{`sys_platform in "` + list(0, 300) + `"`, "!=linux", true},
		{`sys_platform in "` + list(0, 200) + `"`, "!=linux", false},
		{`sys_platform not in "` + list(0, 300) + `"`, "linux", true},
	} {
		var budget int64
		ok, unchecked := poetryDependencyTable(map[string]any{"version": "1.0",
			"markers": testCase.marker, "platform": testCase.platform}, map[string]uint8{}, &budget)
		if !ok || unchecked != testCase.want {
			t.Errorf("%.60s beside platform %s: ok %v unchecked %v, want unchecked %v",
				testCase.marker, testCase.platform, ok, unchecked, testCase.want)
		}
	}
}

// TestPoetryIntersectionOneWideTerm: `dnf` over a conjunction of one term still runs
// `MultiMarker.of` over its comparisons, so a term of 256 comparisons beside one more is past the
// cube bound, while 256 alone is not (CodeRabbit).
func TestPoetryIntersectionOneWideTerm(t *testing.T) {
	wide := poetryForms{clauses: 256, terms: 1, width: 1, cnfThenDNF: 1, termWidth: 256, size: 256}
	if poetryIntersectionExpands(wide) {
		t.Errorf("one term of 256 comparisons expands, want within the bound")
	}
	if !poetryIntersectionExpands(wide, poetryLeaf) {
		t.Errorf("one term of 257 comparisons is within the bound, want it to expand")
	}
}
