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
	// A refused offset before a syntax error or an unreadable number the tool reads is the line
	// given, and a syntax error before the offset keeps its own line. After an unreadable number,
	// whose following text the decoder has not read, the file is malformed with no line, as a
	// syntax error between them may be where the tool stops (Gemini).
	for data, line := range map[string]int{
		"a = 1979-05-27T07:32:00+24:00\nb = \n":                     1,
		"a = 1979-05-27T07:32:00+24:00\nb = 99999999999999999999\n": 1,
		"b = 99999999999999999999\na = 1979-05-27T07:32:00+24:00\n": 0,
		"b = 1e999\na = 1979-05-27T07:32:00+24:00\n":                0,
		"b = 1e999\nc = \"x\nd = 1979-05-27T07:32:00+24:00\n":       0,
		"b = [1e999, 1979-05-27T07:32:00+24:00]\n":                  0,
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
	if _, copied, _ := tomlDatetimes([]byte(unchanged), true); copied != nil {
		t.Errorf("tomlDatetimes changed a string, comment or key: %q", copied)
	}
	data := "a = [07:32:60, { b = 1979-05-27 07:32:60Z }]\nc = \"07:32:60\"\n"
	if _, copied, _ := tomlDatetimes([]byte(data), true); string(copied) != "a = [07:32:59, { b = 1979-05-27 07:32:59Z }]\nc = \"07:32:60\"\n" {
		t.Errorf("tomlDatetimes = %q", copied)
	}
	if _, copied, _ := tomlDatetimes([]byte(data), false); copied != nil {
		t.Errorf("tomlDatetimes without leap seconds copied: %q", copied)
	}
}

// TestTOMLYearZeroPerTool: tomllib and tomli (`match_to_datetime`) and tomlkit (`parse_rfc3339`)
// build a Python `date` or `datetime`, which refuses a year of 0000 (MINYEAR is 1), so a local or
// offset date or date-time in year 0000 makes poetry.lock malformed at that value's line and the
// Pipfile unusable. Go's time package and uv's toml_datetime 1.1.3 take it, so uv.lock is read.
func TestTOMLYearZeroPerTool(t *testing.T) {
	uv := uvLock(uvRegistry("idna", "3.10"))
	poetry := poetryLock("2.1", poetryPackage("requests", "2.32.3", `groups = ["main"]`, poetryFiles))
	for _, value := range []string{"0000-01-01", "0000-02-29", "0000-01-01T00:00:00Z", "0000-01-01 00:00:00",
		"0000-12-31t23:59:59.5-05:00  # a comment", "[1, { at = 0000-01-01T00:00:00 }]"} {
		if result := parseUV([]byte(uv + "note = " + value + "\n")); result.Malformed || len(byName(result)) != 1 {
			t.Errorf("uv.lock with %q: %+v, want idna listed", value, result)
		}
		line := strings.Count(poetry, "\n") + 1
		if result := parsePoetry([]byte(poetry + "note = " + value + "\n")); !result.Malformed || result.ErrorLine != line || len(result.Entries) != 0 {
			t.Errorf("poetry.lock with %q: %+v, want malformed at line %d", value, result, line)
		}
		if got := parsePipfile([]byte("stamp = " + value + "\n[pipenv]\ninstall_search_all_sources = true\n")); got != pipfileUnusable {
			t.Errorf("Pipfile with %q: %v, want unusable", value, got)
		}
	}
	// Year 0001, a time with no date, and 0000 in a string, comment or key are read.
	for _, data := range []string{"a = 0001-01-01\n", "a = 00:00:00\n", "a = \"0000-01-01\"\n", "a = 1 # 0000-01-01\n",
		"\"0000-01-01\" = 1\n"} {
		if _, result, ok := decodeTOML([]byte(data)); !ok {
			t.Errorf("%q: %+v, want read", data, result)
		}
	}
}

// TestTOMLTimeRefusedAfterAnUnreadableNumber: the decoder stops at a number past its range and
// never reaches a time after it, so a second of 60 or 61, an hour of 24 or a minute of 60 that the
// tool refuses after `1e999` makes the file malformed with no line, as a refused offset does,
// rather than a number the tool may accept. uv takes a second of 60, so that uv.lock stays a
// number the decoder does not read (Grok). A TOML 1.1 time with no seconds is refused the same way
// for an hour or minute out of range.
func TestTOMLTimeRefusedAfterAnUnreadableNumber(t *testing.T) {
	uv := uvLock(uvRegistry("idna", "3.10"))
	poetry := poetryLock("2.1", poetryPackage("requests", "2.32.3", `groups = ["main"]`, poetryFiles))
	numberLine := strings.Count(poetry, "\n") + 1
	for _, testCase := range []struct {
		value string
		leap  bool
	}{
		{"1979-05-27T07:32:60Z", true}, {"07:32:60", true}, {"1979-05-27T07:32:61Z", false}, {"07:32:61.5", false},
		{"1979-05-27 24:32:00", false}, {"07:60:00", false}, {"[1, { at = 1979-05-27T07:32:60+09:00 }]", true},
		// TOML 1.1 times with no seconds (Gemini).
		{"24:00", false}, {"07:60", false}, {"1979-05-27T24:00Z", false}, {"1979-05-27T07:60+09:00", false},
		{"1979-05-27 24:32", false},
	} {
		value, leap := testCase.value, testCase.leap
		tail := "n = 1e999\nbad = " + value + "\n"
		if result := parsePoetry([]byte(poetry + tail)); !result.Malformed || result.NumberUnreadable || result.ErrorLine != 0 {
			t.Errorf("poetry.lock with %q: %+v, want malformed with no line", value, result)
		}
		if got := parsePipfile([]byte(tail + "[pipenv]\ninstall_search_all_sources = true\n")); got != pipfileUnusable {
			t.Errorf("Pipfile with %q: %v, want unusable", value, got)
		}
		result := parseUV([]byte(uv + tail))
		if leap && (!result.NumberUnreadable || result.ErrorLine != strings.Count(uv, "\n")+1) {
			t.Errorf("uv.lock with %q: %+v, want the number unread at line %d", value, result, strings.Count(uv, "\n")+1)
		}
		if !leap && (!result.Malformed || result.NumberUnreadable || result.ErrorLine != 0) {
			t.Errorf("uv.lock with %q: %+v, want malformed with no line", value, result)
		}
	}
	// A refused second before the number is the line the decoder stops at, and a second the
	// tools take after it leaves the number unread at its line.
	if result := parsePoetry([]byte(poetry + "bad = 07:32:60\nn = 1e999\n")); !result.Malformed || result.ErrorLine != numberLine {
		t.Errorf("poetry.lock with the second first: %+v, want malformed at line %d", result, numberLine)
	}
	if result := parsePoetry([]byte(poetry + "n = 1e999\nok = 07:32:59\n")); !result.NumberUnreadable || result.ErrorLine != numberLine {
		t.Errorf("poetry.lock with a second of 59: %+v, want the number unread at line %d", result, numberLine)
	}
	for _, value := range []string{"23:59", "1979-05-27T23:59Z", "1979-05-27 00:00+09:00"} {
		if result := parsePoetry([]byte(poetry + "n = 1e999\nok = " + value + "\n")); !result.NumberUnreadable || result.ErrorLine != numberLine {
			t.Errorf("poetry.lock with %q: %+v, want the number unread at line %d", value, result, numberLine)
		}
	}
}
