package tomlscan

import (
	"reflect"
	"testing"
	"time"
)

// tomlCrateOptions are the options for a file the toml crate and toml_datetime read: uv.lock,
// Cargo.lock, Cargo.toml and .crates.toml.
var tomlCrateOptions = Options{StrictOffsets: true, LeapSeconds: true, RefuseRedefinitions: true}

// TestTomlCrateOptions: the refusal a file read with the toml crate's options gets where a check
// that runs after the decoder alone would give another result. A second byte order mark, a
// carriage return that is not part of CRLF, a refused offset before a syntax error or a number
// past the decoder's range, and an hour past 23 after such a number are each malformed, as the
// toml crate refuses each at parse time (`on_scalar` parses a date-time with toml_datetime, and
// toml_parser refuses a carriage return not followed by a line feed), while it keeps an integer
// as text until a field reads it. A leap second is read as seconds 59, a dotted key through an
// array of tables is read into its last table, and year 0000 is read.
func TestTomlCrateOptions(t *testing.T) {
	mark := "\xef\xbb\xbf"
	for name, testCase := range map[string]struct {
		document string
		want     Refusal
	}{
		"two marks":                    {mark + mark + "a = 1\n", Refusal{Malformed: true, ErrorLine: 1}},
		"a carriage return on line 1":  {"a = 1\r[b]\n", Refusal{Malformed: true, ErrorLine: 1}},
		"a carriage return on line 2":  {"a = 1\n# c\rb = 2\n", Refusal{Malformed: true}},
		"an offset before an error":    {"a = 1979-05-27T07:32:00+24:00\nb = 2\nc = = \n", Refusal{Malformed: true, ErrorLine: 1}},
		"an offset before a number":    {"a = 1979-05-27T07:32:00+24:00\nb = 99999999999999999999\n", Refusal{Malformed: true, ErrorLine: 1}},
		"an offset before a duplicate": {"a = 1979-05-27T07:32:00+24:00\na = 2\n", Refusal{Malformed: true, ErrorLine: 1}},
		"an hour after a number":       {"a = 99999999999999999999\nb = 25:00:00\n", Refusal{Malformed: true}},
		"a leap second after a number": {"a = 99999999999999999999\nb = 07:32:60\n", Refusal{NumberUnreadable: true, ErrorLine: 1}},
		"a redefinition":               {"a.b = 1\na = 2\n", Refusal{Malformed: true, ErrorLine: 2, Redefinition: true}},
	} {
		if _, refusal, ok := Decode([]byte(testCase.document), tomlCrateOptions); ok || refusal != testCase.want {
			t.Errorf("%s: %+v %v, want %+v", name, refusal, ok, testCase.want)
		}
	}
	for name, testCase := range map[string]struct {
		document string
		want     map[string]any
	}{
		"a leap second": {"a = 1979-05-27T07:32:60Z\n",
			map[string]any{"a": time.Date(1979, 5, 27, 7, 32, 59, 0, time.UTC)}},
		"a dotted key through an array of tables": {"[[a.b]]\n[a]\nb.c.d = 1\n",
			map[string]any{"a": map[string]any{"b": []map[string]any{{"c": map[string]any{"d": int64(1)}}}}}},
	} {
		document, refusal, ok := Decode([]byte(testCase.document), tomlCrateOptions)
		if !ok || !reflect.DeepEqual(document, testCase.want) {
			t.Errorf("%s: %v %+v %v, want %v", name, document, refusal, ok, testCase.want)
		}
	}
	if _, refusal, ok := Decode([]byte("a = 0000-01-01\n"), tomlCrateOptions); !ok {
		t.Errorf("year 0000: %+v, want read", refusal)
	}
}
