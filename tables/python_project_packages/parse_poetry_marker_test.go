package python_project_packages

import (
	"encoding/json"
	"os"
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
	for _, testCase := range cases.Markers {
		marker, want := testCase[0].(string), testCase[1].(bool)
		if got, unchecked := poetryMarker(marker); got != want || unchecked {
			t.Errorf("poetryMarker(%q) = %v, %v, want %v", marker, got, unchecked, want)
		}
	}
	for _, testCase := range cases.Version {
		constraint, pep440, want := testCase[0].(string), testCase[1].(bool), testCase[2].(bool)
		if got := poetryVersionConstraint(constraint, pep440); got != want {
			t.Errorf("poetryVersionConstraint(%q, %v) = %v, want %v", constraint, pep440, got, want)
		}
	}
	for _, testCase := range cases.Generic {
		constraint, extra, want := testCase[0].(string), testCase[1].(bool), testCase[2].(bool)
		if got := poetryGenericConstraint(constraint, extra); got != want {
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
	} {
		if got, _ := poetryMarker(marker); got != want {
			t.Errorf("poetryMarker(%q) = %v, want %v", marker, got, want)
		}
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
	if elapsed := time.Since(start); elapsed > 10*time.Second {
		t.Errorf("took %v", elapsed)
	}
}
