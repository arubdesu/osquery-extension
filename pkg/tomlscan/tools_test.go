package tomlscan

import (
	"reflect"
	"strings"
	"testing"
	"time"
)

// tomlCrateOptions are the options for a file the toml crate and toml_datetime read: uv.lock,
// Cargo.lock, Cargo.toml and .crates.toml.
var tomlCrateOptions = Options{StrictOffsets: true, LeapSeconds: true, RefuseRedefinitions: true,
	InlineEqualsBreaks: true}

// pythonOptions are the options python_project_packages reads poetry.lock with, as tomllib or
// tomli reads it, and the Pipfile with, as tomlkit or tomllib reads it in text mode.
var pythonOptions = map[string]Options{
	"poetry.lock": {StrictOffsets: true, RefuseYearZero: true, RefuseRedefinitions: true,
		RefuseDottedArrayTables: true, CRLFAsLF: true},
	"Pipfile": {StrictOffsets: true, RefuseYearZero: true, RefuseRedefinitions: true,
		RefuseDottedArrayTables: true, CRLFAsLF: true, UniversalNewlines: true},
}

// inlineBreaks are documents with a line end or comment inside an inline table between a key and
// `=` or between `=` and the value, which the decoder refuses at the line given, and the refusal
// the toml crate's options give each. toml_parser 1.1.3 reads a newline, white space or comment
// token in every state of an inline table (`on_inline_table_open`, parser/document.rs L996-L1004)
// and the toml crate skips each (`on_inline_table`, de/parser/inline_table.rs L77-L79), so the
// first seven are withheld. A line end before or after a dot, a `}` after `=`, a line end beside
// `=` outside an inline table, a syntax error on an earlier line, and a refused offset or a
// redefinition on an earlier line or before the line end on the same line, are malformed at their
// line, as toml_parser or the toml crate refuses each too, and a number past the decoder's range
// before it is unreadable. A redefinition after the line end is withheld, as the decoder does not
// read past its error.
var inlineBreaks = map[string]struct {
	document string
	line     int
	want     Refusal
}{
	"a line end after a key":            {"[dependencies]\nfoo = { version\n= \"1.0\" }\n", 2, Refusal{Misread: true}},
	"a line end after =":                {"[dependencies]\nfoo = { version =\n  \"1.0\" }\n", 2, Refusal{Misread: true}},
	"a comment after a key":             {"[dependencies]\nfoo = { version # c\n= \"1.0\" }\n", 2, Refusal{Misread: true}},
	"a comment after =":                 {"[dependencies]\nfoo = { version = # c\n\n\"1.0\" }\n", 2, Refusal{Misread: true}},
	"CRLF after =":                      {"[dependencies]\r\nfoo = { version =\r\n  \"1.0\" }\r\n", 2, Refusal{Misread: true}},
	"in an array, a quoted dotted key":  {"x = [{ a.\"b\"\n\n= 1 }]\n", 1, Refusal{Misread: true}},
	"in a nested inline table":          {"x = { a = 1, b = { c =\n[2] } }\n", 1, Refusal{Misread: true}},
	"a line end before a dot":           {"foo = { a\n.b = 1 }\n", 1, Refusal{Malformed: true, ErrorLine: 1}},
	"a line end after a dot":            {"foo = { a.\nb = 1 }\n", 1, Refusal{Malformed: true, ErrorLine: 1}},
	"a brace after =":                   {"x = { a =\n}\n", 1, Refusal{Malformed: true, ErrorLine: 1}},
	"outside an inline table":           {"a =\n1\nb\n= 2\n", 1, Refusal{Malformed: true, ErrorLine: 1}},
	"an error on an earlier line":       {"a = = 1\nx = { b\n= 2 }\n", 1, Refusal{Malformed: true, ErrorLine: 1}},
	"an offset on an earlier line":      {"t = 1979-05-27T07:32:00+24:00\nx = { b\n= 2 }\n", 2, Refusal{Malformed: true, ErrorLine: 1}},
	"an offset on the same line":        {"x = { t = 1979-05-27T07:32:00+24:00, b\n= 2 }\n", 1, Refusal{Malformed: true, ErrorLine: 1}},
	"a number on an earlier line":       {"n = 99999999999999999999\nx = { b\n= 2 }\n", 1, Refusal{NumberUnreadable: true, ErrorLine: 1}},
	"a redefinition on an earlier line": {"a.b = 1\na = 2\nx = { b\n= 2 }\n", 3, Refusal{Malformed: true, ErrorLine: 2}},
	"a redefinition on the same line":   {"x = { a.b = 1, a = 2, c\n= 3 }\n", 1, Refusal{Malformed: true, ErrorLine: 1}},
	"a redefinition on a later line":    {"x = { b\n= 2 }\na.b = 1\na = 2\n", 1, Refusal{Misread: true}},
}

// TestTomlCrateOptions: the refusal a file read with the toml crate's options gets where a check
// that runs after the decoder alone would give another result. A second byte order mark, a
// carriage return that is not part of CRLF, a refused offset before a syntax error or a number
// past the decoder's range, and an hour past 23 after such a number are each malformed, as the
// toml crate refuses each at parse time (`on_scalar` parses a date-time with toml_datetime, and
// toml_parser refuses a carriage return not followed by a line feed), while it keeps an integer
// as text until a field reads it. A leap second is read as seconds 59, a dotted key through an
// array of tables is read into its last table, and year 0000 is read. An empty quoted key as the
// last part of a dotted key, inside an inline table or after a table header is misread, as the
// decoder returns `alias = {version = "1.0"}` for the Cargo.toml dependency below, `x = [{"" = 1}]`
// for the array, and `"" = [{x = 1}]` for the array after `[a]`, where the toml crate
// (`descend_path` and `capture_key_value` in document.rs, `finish_value` in array.rs) and Cargo
// read every key and element. An empty key on its own before the first header and an empty middle
// or header part are read. A line end or comment beside an inline table's `=` is withheld, or
// keeps the refusal of an error before it (inlineBreaks), and line ends and comments between an
// inline table's pairs are read, as the decoder reads them too.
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
		"an empty key in a dotted key": {"[package]\nname = \"demo\"\nversion = \"0.1.0\"\n\n[dependencies]\n" +
			"alias.package = \"real\"\nalias.\"\" = []\nalias.version = \"1.0\"\n", Refusal{Misread: true}},
		"an empty literal key":          {"[dependencies]\nalias.package = \"real\"\nalias.'' = []\nalias.version = \"1.0\"\n", Refusal{Misread: true}},
		"an empty key in an array":      {"x = [{\"\" = 1}, 2]\n", Refusal{Misread: true}},
		"an empty key then a duplicate": {"a.\"\" = 1\na = 2\n", Refusal{Malformed: true, ErrorLine: 2, Redefinition: true}},
		"an empty key under a header":   {"[a]\n\"\" = [{ x = 1 }, 2]\n", Refusal{Misread: true}},
		"an empty key, nested arrays":   {"[a]\n\"\" = [[{ x = 1 }], [{ y = 2 }]]\n", Refusal{Misread: true}},
		"an empty key, a scalar":        {"[[a]]\n'' = 1\n", Refusal{Misread: true}},
	} {
		if _, refusal, ok := Decode([]byte(testCase.document), tomlCrateOptions); ok || refusal != testCase.want {
			t.Errorf("%s: %+v %v, want %+v", name, refusal, ok, testCase.want)
		}
	}
	for name, testCase := range inlineBreaks {
		if _, refusal, ok := Decode([]byte(testCase.document), tomlCrateOptions); ok || refusal != testCase.want {
			t.Errorf("%s: %+v %v, want %+v", name, refusal, ok, testCase.want)
		}
	}
	for name, testCase := range map[string]struct {
		document string
		want     map[string]any
	}{
		"line ends and comments between inline pairs": {"x = { a = 1, # c\n  b = [2,\n3] # d\n}\n",
			map[string]any{"x": map[string]any{"a": int64(1), "b": []any{int64(2), int64(3)}}}},
		"a leap second": {"a = 1979-05-27T07:32:60Z\n",
			map[string]any{"a": time.Date(1979, 5, 27, 7, 32, 59, 0, time.UTC)}},
		"a dotted key through an array of tables": {"[[a.b]]\n[a]\nb.c.d = 1\n",
			map[string]any{"a": map[string]any{"b": []map[string]any{{"c": map[string]any{"d": int64(1)}}}}}},
		"an empty key on its own": {"\"\" = [{ x = 1 }, 2]\n[a]\np = 1\n[a.b]\nc = 1\n",
			map[string]any{"": []any{map[string]any{"x": int64(1)}, int64(2)},
				"a": map[string]any{"p": int64(1), "b": map[string]any{"c": int64(1)}}}},
		"an empty middle or header part": {"a.\"\".b = []\na.\"\".c = 1\na.d = 2\n[e.''.f]\ng = 3\n[[h.\"\"]]\ni = 4\n",
			map[string]any{
				"a": map[string]any{"": map[string]any{"b": []any{}, "c": int64(1)}, "d": int64(2)},
				"e": map[string]any{"": map[string]any{"f": map[string]any{"g": int64(3)}}},
				"h": map[string]any{"": []map[string]any{{"i": int64(4)}}},
			}},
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

// TestPythonOptions: the option sets python_project_packages reads poetry.lock with, as tomllib
// or tomli reads it, and the Pipfile with, as tomlkit or tomllib reads it in text mode. An empty
// quoted key as the last part of a dotted key, inside an inline table or after a table header is
// misread, as the decoder drops the keys set before the empty key or the elements `"x"` and `"y"`
// below, where tomli 2.5.0 (`parse_key_part`, `key_value_rule` and `parse_array`) and tomlkit
// 0.15.0 (`_parse_quoted_key`, `_parse_array` and `Container.append`) read every key and element,
// in the Pipfile with a carriage return that is not part of CRLF read as a line feed too. A scalar
// after a header is withheld too, although the decoder reads it right. An empty key that is the
// only part of its key before the first header is read. A line end or comment beside an inline
// table's `=` keeps the decoder's malformed refusal at its line, as tomli 2.5.0
// (`parse_key_value_pair` skips only spaces and tabs around `=`) and tomlkit 0.15.0
// (`_parse_key_value` reads only spaces, tabs and `=` after the key) refuse it too.
func TestPythonOptions(t *testing.T) {
	poetry, pipfile := pythonOptions["poetry.lock"], pythonOptions["Pipfile"]
	lock := "[[package]]\nname = \"requests\"\nversion = \"2.32.3\"\n\n[package.dependencies]\n" +
		"urllib3.markers = \"python_version >= '3.8'\"\nurllib3.\"\" = []\nurllib3.version = \">=1.21.1\"\n"
	packages := "[packages]\nrequests.extras = [\"socks\"]\nrequests.'' = []\nrequests.version = \"*\"\n"
	for name, testCase := range map[string]struct {
		document string
		options  Options
	}{
		"poetry.lock":                  {lock, poetry},
		"poetry.lock, an inline table": {"[[package]]\nname = \"a\"\nfiles = [{\"\" = 1}, \"x\"]\n", poetry},
		"Pipfile":                      {packages, pipfile},
		"Pipfile, carriage returns":    {strings.ReplaceAll(packages, "\n", "\r"), pipfile},
		"poetry.lock, a header":        {"[[package]]\nname = \"a\"\n\"\" = [{ x = 1 }, \"y\"]\n", poetry},
		"Pipfile, a header":            {"[packages]\n\"\" = \"*\"\nrequests = \"*\"\n", pipfile},
		"Pipfile, a header and CRs":    {"[packages]\r'' = \"*\"\rrequests = \"*\"\r", pipfile},
	} {
		if _, refusal, ok := Decode([]byte(testCase.document), testCase.options); ok || refusal != (Refusal{Misread: true}) {
			t.Errorf("%s: %+v %v, want misread", name, refusal, ok)
		}
	}
	want := map[string]any{"": "*", "packages": map[string]any{"requests": "*"}}
	for name, testCase := range map[string]struct {
		document string
		options  Options
	}{
		"poetry.lock":               {"\"\" = \"*\"\n[packages]\nrequests = \"*\"\n", poetry},
		"Pipfile, carriage returns": {"'' = \"*\"\r[packages]\rrequests = \"*\"\r", pipfile},
	} {
		document, refusal, ok := Decode([]byte(testCase.document), testCase.options)
		if !ok || !reflect.DeepEqual(document, want) {
			t.Errorf("%s, an empty key on its own: %v %+v %v, want %v", name, document, refusal, ok, want)
		}
	}
	for file, options := range pythonOptions {
		for name, testCase := range inlineBreaks {
			want := testCase.want
			if want.Misread {
				want = Refusal{Malformed: true, ErrorLine: testCase.line}
			}
			if _, refusal, ok := Decode([]byte(testCase.document), options); ok || refusal != want {
				t.Errorf("%s, %s: %+v %v, want %+v", file, name, refusal, ok, want)
			}
		}
	}
}

// TestCRLFAsLF: under the python option sets a document with a CRLF inside a multi-line basic or
// literal string is misread, as tomli 2.5.0 and tomllib (`loads` writes each CRLF as a line feed
// before it parses, strings included) and Python's text mode, which pipenv reads the Pipfile in,
// give a line feed where the decoder keeps the CRLF, and so is one with a CRLF after a line-ending
// backslash, which the decoder drops too. In the Pipfile a carriage return before a CRLF is read as
// a line feed and the CRLF is still misread. A CRLF right after the opening quotes, which every
// reader trims, CRLF line ends outside multi-line strings, an escaped `\r\n` and three quotes in a
// comment or a single-line string are read. The toml crate's options and none read each document
// as the decoder does, as toml_parser 1.1.3 and 1.1.5 keep the CRLF (`decode_ml_basic_string` and
// `decode_ml_literal_string` in decoder/string.rs). Looking for a CRLF allocates nothing.
func TestCRLFAsLF(t *testing.T) {
	misread := map[string]string{
		"a basic string":                "x = \"\"\"a\r\nb\"\"\"\r\n",
		"a literal string":              "x = '''a\r\nb'''\r\n",
		"after a trimmed CRLF":          "x = \"\"\"\r\na\r\nb\r\n\"\"\"\r\n",
		"before the closing quotes":     "x = '''a\r\n'''\r\n",
		"before five closing quotes":    "x = \"\"\"a\r\n\"\"\"\"\"\r\n",
		"in an array":                   "[[package]]\r\nname = \"a\"\r\nfiles = [\"x\", '''y\r\nz''']\r\n",
		"in an inline table":            "x = { a = \"\"\"b\r\nc\"\"\" }\n",
		"in a file with LF line ends":   "a = 1\nx = '''a\r\nb'''\n",
		"after a line-ending backslash": "x = \"\"\"a \\\r\n  b\"\"\"\r\n",
	}
	for file, options := range pythonOptions {
		for name, document := range misread {
			if _, refusal, ok := Decode([]byte(document), options); ok || refusal != (Refusal{Misread: true}) {
				t.Errorf("%s, %s: %+v %v, want misread", file, name, refusal, ok)
			}
		}
	}
	if _, refusal, ok := Decode([]byte("x = '''a\r\r\nb'''\n"), pythonOptions["Pipfile"]); ok || refusal != (Refusal{Misread: true}) {
		t.Errorf("Pipfile, a carriage return before a CRLF: %+v %v, want misread", refusal, ok)
	}
	for name, testCase := range map[string]struct {
		document string
		want     string
	}{
		"a trimmed CRLF":           {"x = \"\"\"\r\nab\"\"\"\r\n", "ab"},
		"a trimmed literal CRLF":   {"x = '''\r\nab'''\r\n", "ab"},
		"CRLF line ends":           {"y = 1\r\nx = '''a\nb'''\r\n", "a\nb"},
		"an escaped CRLF":          {"x = \"a\\r\\nb\"\r\n", "a\r\nb"},
		"quotes in a comment":      {"# '''\r\nx = 'a'\r\n# '''\r\n", "a"},
		"quotes in a short string": {"x = \"'''\"\r\ny = '\"\"\"'\r\n", "'''"},
	} {
		for file, options := range pythonOptions {
			document, refusal, ok := Decode([]byte(testCase.document), options)
			if !ok || document["x"] != testCase.want {
				t.Errorf("%s, %s: %q %+v %v, want %q", file, name, document["x"], refusal, ok, testCase.want)
			}
		}
	}
	for _, options := range []Options{{}, tomlCrateOptions} {
		for name, document := range misread {
			if _, refusal, ok := Decode([]byte(document), options); !ok {
				t.Errorf("%s, %+v: %+v, want read", name, options, refusal)
			}
		}
		if document, refusal, ok := Decode([]byte(misread["a basic string"]), options); !ok || document["x"] != "a\r\nb" {
			t.Errorf("%+v: %q %+v %v, want \"a\\r\\nb\"", options, document["x"], refusal, ok)
		}
	}
	data := []byte("x = [" + strings.Repeat("'''\r\nab''', ", 10000) + "'''a\r\nb''']\r\n")
	if allocs := testing.AllocsPerRun(10, func() { CheckLimits(data, pythonOptions["poetry.lock"]) }); allocs != 0 {
		t.Errorf("CheckLimits: %v allocations, want 0", allocs)
	}
	if _, refusal, ok := Decode(data, pythonOptions["poetry.lock"]); ok || refusal != (Refusal{Misread: true}) {
		t.Errorf("10,000 strings: %+v %v, want misread", refusal, ok)
	}
}
