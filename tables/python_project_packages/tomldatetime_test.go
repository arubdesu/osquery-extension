package python_project_packages

import (
	"strings"
	"testing"
)

// refusedOffsets are date-time values with an offset hour past 23 or minute past 59, which Go's
// time package takes and toml_datetime 1.1.3, tomllib, tomli and tomlkit refuse.
var refusedOffsets = []string{"1979-05-27T07:32:00+24:00", "1979-05-27T07:32:00-24:00",
	"1979-05-27 07:32:00.5+23:60 ", "1979-05-27T07:32:00+00:60  # a comment"}

// acceptedOffsets are date-time values every tool and the decoder take.
var acceptedOffsets = []string{"1979-05-27T07:32:00+23:59", "1979-05-27 07:32:00.5-23:59  # a comment",
	"1979-05-27T07:32:00Z", "1979-05-27", "07:32:00"}

// TestTOMLDatetimeOffsetsRefused: an offset hour of 24 or a minute of 60 makes uv.lock and
// poetry.lock malformed at that value's line and the Pipfile unusable, as uv's toml_datetime
// (`Datetime::from_str`), Poetry's tomllib (`RE_DATETIME`) and pipenv's tomlkit
// (`RFC_3339_LOOSE`) and tomllib fallback refuse them, while an offset up to 23:59 is read.
func TestTOMLDatetimeOffsetsRefused(t *testing.T) {
	uv := uvLock(uvRegistry("idna", "3.10"))
	poetry := poetryLock("2.1", poetryPackage("requests", "2.32.3", `groups = ["main"]`, poetryFiles))
	for _, value := range refusedOffsets {
		for name, testCase := range map[string]struct {
			result parseResult
			line   int
		}{
			"uv.lock":     {parseUV([]byte(uv + "note = " + value + "\n")), strings.Count(uv, "\n") + 1},
			"poetry.lock": {parsePoetry([]byte(poetry + "note = " + value + "\n")), strings.Count(poetry, "\n") + 1},
			"uv.lock in an inline table": {parseUV([]byte(uv + "note = [1, { at = " + strings.TrimSpace(strings.Split(value, "#")[0]) + " }]\n")),
				strings.Count(uv, "\n") + 1},
		} {
			if !testCase.result.Malformed || testCase.result.ErrorLine != testCase.line || len(testCase.result.Entries) != 0 {
				t.Errorf("%s with %q: %+v, want malformed at line %d", name, value, testCase.result, testCase.line)
			}
		}
		if got := parsePipfile([]byte("stamp = " + value + "\n[pipenv]\ninstall_search_all_sources = true\n")); got != pipfileUnusable {
			t.Errorf("Pipfile with %q: %v, want unusable", value, got)
		}
	}
	for _, value := range acceptedOffsets {
		if result := parseUV([]byte(uv + "note = " + value + "\n")); result.Malformed || len(byName(result)) != 1 {
			t.Errorf("uv.lock with %q: %+v, want idna listed", value, result)
		}
		if result := parsePoetry([]byte(poetry + "note = " + value + "\n")); result.Malformed || len(byName(result)) != 1 {
			t.Errorf("poetry.lock with %q: %+v, want requests listed", value, result)
		}
		if got := parsePipfile([]byte("stamp = " + value + "\n[pipenv]\ninstall_search_all_sources = true\n")); got != pipfileOn {
			t.Errorf("Pipfile with %q: %v, want on", value, got)
		}
	}
	// A refused offset before a syntax error or an unreadable number is the line given, and a
	// syntax error before the offset keeps its own line.
	for data, line := range map[string]int{
		"a = 1979-05-27T07:32:00+24:00\nb = \n":                     1,
		"a = 1979-05-27T07:32:00+24:00\nb = 99999999999999999999\n": 1,
		"b = 99999999999999999999\na = 1979-05-27T07:32:00+24:00\n": 1,
		"b = \na = 1979-05-27T07:32:00+24:00\n":                     1,
		"a = 1\nb = \"x:60\"\nc = 1979-05-27T07:32:00+23:60\n":      3,
	} {
		if _, result, ok := decodeTOML([]byte(data)); ok || !result.Malformed || result.NumberUnreadable || result.ErrorLine != line {
			t.Errorf("%q: %+v, want malformed at line %d", data, result, line)
		}
	}
	// An offset-like text in a string, comment, key or header is not a value.
	for _, data := range []string{"a = \"1979-05-27T07:32:00+24:00\"\n", "a = 1 # 1979-05-27T07:32:00+24:00\n",
		"\"1979-05-27T07:32:00+24:00\" = 1\n", "[\"1979-05-27T07:32:00+24:00\"]\nb = 1\n",
		"a = '''\n1979-05-27T07:32:00+24:00\n'''\n"} {
		if _, result, ok := decodeTOML([]byte(data)); !ok {
			t.Errorf("%q: %+v, want read", data, result)
		}
	}
}

// TestTOMLLeapSecondPerTool: toml_datetime 1.1.3, which uv 0.13.14 reads uv.lock with, takes a
// second of 60 (`Datetime::from_str` refuses only a second past 60), which Go's time package
// refuses, so a uv.lock with one is read. tomllib, tomli and tomlkit build a Python `datetime` or
// `time`, which refuses a second of 60, so poetry.lock stays malformed and the Pipfile unusable.
// A second of 61 is refused everywhere, and a `:60` in a string, comment or key is never changed.
func TestTOMLLeapSecondPerTool(t *testing.T) {
	uv := uvLock(uvRegistry("idna", "3.10"))
	poetry := poetryLock("2.1", poetryPackage("requests", "2.32.3", `groups = ["main"]`, poetryFiles))
	for _, value := range []string{"1979-05-27T07:32:60Z", "1979-05-27 07:32:60.999+23:59", "1979-05-27t07:32:60z",
		"1979-05-27T07:32:60", "07:32:60", "07:32:60.5  # a comment", "[07:32:60, { b = 1979-05-27 07:32:60Z }]"} {
		if result := parseUV([]byte(uv + "note = " + value + "\n")); result.Malformed || len(byName(result)) != 1 {
			t.Errorf("uv.lock with %q: %+v, want idna listed", value, result)
		}
		line := strings.Count(poetry, "\n") + 1
		if result := parsePoetry([]byte(poetry + "note = " + value + "\n")); !result.Malformed || result.ErrorLine != line {
			t.Errorf("poetry.lock with %q: %+v, want malformed at line %d", value, result, line)
		}
		if got := parsePipfile([]byte("stamp = " + value + "\n[pipenv]\ninstall_search_all_sources = true\n")); got != pipfileUnusable {
			t.Errorf("Pipfile with %q: %v, want unusable", value, got)
		}
	}
	for _, value := range []string{"1979-05-27T07:32:61Z", "07:32:61", "1979-05-27T07:60:00Z", "1979-05-27T24:32:60Z"} {
		line := strings.Count(uv, "\n") + 1
		if result := parseUV([]byte(uv + "note = " + value + "\n")); !result.Malformed || result.ErrorLine != line {
			t.Errorf("uv.lock with %q: %+v, want malformed at line %d", value, result, line)
		}
	}
	unchanged := "a = \"07:32:60\"\nb = '1979-05-27T07:32:60Z' # 07:32:60\nc = \"\"\"\n07:32:60\n\"\"\"\n" +
		"\"07:32:60\" = 1\n[\"x:60\"]\nd = [ 1, \"07:32:60\" ]\n"
	if _, copied := tomlDatetimes([]byte(unchanged), true); copied != nil {
		t.Errorf("tomlDatetimes changed a string, comment or key: %q", copied)
	}
	data := "a = [07:32:60, { b = 1979-05-27 07:32:60Z }]\nc = \"07:32:60\"\n"
	if _, copied := tomlDatetimes([]byte(data), true); string(copied) != "a = [07:32:59, { b = 1979-05-27 07:32:59Z }]\nc = \"07:32:60\"\n" {
		t.Errorf("tomlDatetimes = %q", copied)
	}
	if _, copied := tomlDatetimes([]byte(data), false); copied != nil {
		t.Errorf("tomlDatetimes without leap seconds copied: %q", copied)
	}
}
