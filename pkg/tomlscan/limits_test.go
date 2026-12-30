package tomlscan

import (
	"runtime"
	"slices"
	"strconv"
	"strings"
	"testing"
)

// TestCheckLimits: nesting and the value count are measured outside strings and comments, and a
// multi-line string that ends with extra quotes does not hide the brackets after it.
func TestCheckLimits(t *testing.T) {
	deep := strings.Repeat("[", MaxDepth+1)
	for name, testCase := range map[string]struct {
		document         string
		tooDeep, tooMany bool
	}{
		"nested arrays":            {"a = " + deep + strings.Repeat("]", MaxDepth+1), true, false},
		"nested inline tables":     {"a = " + strings.Repeat("{b=", MaxDepth+1), true, false},
		"brackets in a string":     {`a = "` + deep + `"`, false, false},
		"brackets in a literal":    {`a = '` + deep + `'`, false, false},
		"brackets in a comment":    {"# " + deep + "\na = 1", false, false},
		"an escaped quote":         {`a = "\"` + deep + `"`, false, false},
		"a multi-line string":      {"a = \"\"\"\n" + deep + "\n\"\"\"", false, false},
		"extra closing quotes":     {`a = ["""x""""` + deep, true, false},
		"extra literal quotes":     {`a = ['''x''''` + deep, true, false},
		"an unclosed basic string": {"a = \"" + deep + "\nb = " + deep, true, false},
		"many values":              {"a = [" + strings.Repeat("1,", MaxValues) + "1]", false, true},
		"a long dotted key":        {"a" + strings.Repeat(".a", MaxKeyDots+1) + " = 1", true, false},
		"a long table header":      {"[a" + strings.Repeat(".a", MaxKeyDots+1) + "]", true, false},
		"dots in a quoted key":     {`"a` + strings.Repeat(".a", MaxKeyDots+1) + `" = 1`, false, false},
		"many key parts":           {strings.Repeat("a.b = 1\n", MaxValues/2+1), false, true},
		"many floats":              {"a = [" + strings.Repeat("1.5, ", MaxKeyDots+1) + "1.5]", false, false},
	} {
		limit := CheckLimits([]byte(testCase.document), Options{})
		tooDeep := limit == MaxDepth || limit == MaxKeyDots
		tooMany := limit == MaxValues
		if tooDeep != testCase.tooDeep || tooMany != testCase.tooMany {
			t.Errorf("%s: deep %v many %v, want %v %v", name, tooDeep, tooMany, testCase.tooDeep,
				testCase.tooMany)
		}
	}
}

// TestOptions: each option replaces its default, a zero option keeps it, and the refusal names
// the limit in effect.
func TestOptions(t *testing.T) {
	for name, testCase := range map[string]struct {
		document string
		options  Options
		want     int
	}{
		"depth":              {"a = [[[1]]]\n", Options{MaxDepth: 2}, 2},
		"key dots":           {"a.b.c = 1\n", Options{MaxKeyDots: 1}, 1},
		"values":             {"a = [1, 2, 3]\n", Options{MaxValues: 2}, 2},
		"decode bytes":       {"a = 1\n", Options{MaxDecodeBytes: 1024}, 1024},
		"defaults":           {"a.b.c = [[[1]]]\n", Options{}, 0},
		"one option changed": {"a.b.c = [[[1]]]\n", Options{MaxValues: 100}, 0},
	} {
		_, refusal, ok := Decode([]byte(testCase.document), testCase.options)
		if refusal.Limit != testCase.want || ok != (testCase.want == 0) || refusal.Malformed {
			t.Errorf("%s: %+v %v, want limit %d", name, refusal, ok, testCase.want)
		}
	}
}

// TestDecodeRefusals: a file past a limit is refused before it is decoded and is not malformed, a
// file that is not UTF-8 or not TOML is malformed, a number past the decoder's range is
// unreadable with its line, and a UTF-8 byte order mark is read past by the scans and the decoder.
func TestDecodeRefusals(t *testing.T) {
	var longHeader strings.Builder
	longHeader.WriteString("[" + strings.Repeat("a", 1<<16) + "]\n")
	for index := range 2000 {
		longHeader.WriteString("k" + strconv.Itoa(index) + " = 1\n")
	}
	mark := "\xef\xbb\xbf"
	for name, testCase := range map[string]struct {
		document         string
		want             Refusal
		decodedTopLevels []string
	}{
		"deep nesting":           {"a = " + strings.Repeat("[", 1<<20), Refusal{Limit: MaxDepth}, nil},
		"a long dotted key":      {"a" + strings.Repeat(".a", MaxKeyDots+1) + " = 1\n", Refusal{Limit: MaxKeyDots}, nil},
		"a mark and a long key":  {mark + "a.b.c.d.e.f.g.h.i.j = 1\n", Refusal{Limit: MaxKeyDots}, nil},
		"a mark and a long name": {mark + longHeader.String(), Refusal{Limit: MaxDecodeBytes}, nil},
		"not UTF-8":              {"a = 1\n# \xff\n", Refusal{Malformed: true}, nil},
		"a UTF-16 mark":          {"\xff\xfea = 1\n", Refusal{Malformed: true}, nil},
		"not TOML":               {"a = 1\nb = = 2\n", Refusal{Malformed: true, ErrorLine: 2}, nil},
		"an integer past int64":  {"a = 1\nb = 9223372036854775808\n", Refusal{NumberUnreadable: true, ErrorLine: 2}, nil},
		"a float past float64":   {"a = 1e999\n", Refusal{NumberUnreadable: true, ErrorLine: 1}, nil},
		"a mark":                 {mark + "[t]\na = 1\n", Refusal{}, []string{"t"}},
		"no mark":                {"[t]\na = 1\n", Refusal{}, []string{"t"}},
	} {
		document, refusal, ok := Decode([]byte(testCase.document), Options{})
		var keys []string
		for key := range document {
			keys = append(keys, key)
		}
		if refusal != testCase.want || ok != (testCase.decodedTopLevels != nil) ||
			!slices.Equal(keys, testCase.decodedTopLevels) {
			t.Errorf("%s: %+v %v %v, want %+v %v", name, refusal, ok, keys, testCase.want,
				testCase.decodedTopLevels)
		}
	}
}

// TestTableList: an array of tables in either spelling is a list of tables, an absent value is
// an empty list, and an array with another element or another value is not one.
func TestTableList(t *testing.T) {
	document, _, ok := Decode([]byte("inline = [{a = 1}, {b = 2}]\nmixed = [{a = 1}, 2]\n"+
		"text = \"x\"\n[[sections]]\na = 1\n[[sections]]\nb = 2\n"), Options{})
	if !ok {
		t.Fatal("the document is not decoded")
	}
	for key, want := range map[string]int{"inline": 2, "sections": 2, "absent": 0, "mixed": -1,
		"text": -1} {
		tables, isList := TableList(document[key])
		got := len(tables)
		if !isList {
			got = -1
		}
		if got != want {
			t.Errorf("%s: %d tables, want %d (-1 is not a list of tables)", key, got, want)
		}
	}
}

// TestBareCarriageReturn: the scans end a comment only at a line feed, so a file with a carriage
// return that is not part of CRLF, which uv and Poetry refuse, is malformed, with line 1 only when
// the carriage return is on the first line, before the scans and the decoder run, while CRLF is
// read. BurntSushi/toml v1.6.0 refuses such a carriage return too, so this also holds if a later
// decoder does not. With UniversalNewlines, as pipenv reads a Pipfile in Python's text mode, such a
// carriage return is read as a line feed first, so the scans see what tomlkit parses.
func TestBareCarriageReturn(t *testing.T) {
	deep := "x = " + strings.Repeat("[", MaxDepth+8) + strings.Repeat("]", MaxDepth+8) + "\n"
	for name, testCase := range map[string]struct {
		data      string
		lockFile  Refusal
		universal Refusal
		setting   bool
	}{
		"comment ended by CR": {"version = 1\n# c\r" + deep, Refusal{Malformed: true},
			Refusal{Limit: MaxDepth}, false},
		"CR at end of file": {"version = 1\r", Refusal{Malformed: true, ErrorLine: 1}, Refusal{}, false},
		"CRLF":              {"version = 1\r\n# c\r\nname = \"a\"\r\n", Refusal{}, Refusal{}, false},
		"CR in a basic string": {"a = \"x\ry\"\n", Refusal{Malformed: true, ErrorLine: 1},
			Refusal{Malformed: true, ErrorLine: 1}, false},
		"a mark and a CR": {"\xef\xbb\xbfa = 1\n\rb = 2\n", Refusal{Malformed: true},
			Refusal{}, false},
		"setting after CRs": {"# c\r[pipenv]\rinstall_search_all_sources = true\r",
			Refusal{Malformed: true, ErrorLine: 1}, Refusal{}, true},
		"CR CR LF": {"[pipenv]\r\r\ninstall_search_all_sources = true\r\n",
			Refusal{Malformed: true, ErrorLine: 1}, Refusal{}, true},
		"not UTF-8 after a CR": {"a = 1\r# \xff\n", Refusal{Malformed: true}, Refusal{Malformed: true},
			false},
	} {
		_, refusal, ok := Decode([]byte(testCase.data), Options{})
		if refusal != testCase.lockFile || ok != (testCase.lockFile == Refusal{}) {
			t.Errorf("%s: %+v, ok %v, want %+v", name, refusal, ok, testCase.lockFile)
		}
		document, refusal, ok := Decode([]byte(testCase.data), Options{UniversalNewlines: true})
		if refusal != testCase.universal || ok != (testCase.universal == Refusal{}) {
			t.Errorf("%s with universal newlines: %+v, ok %v, want %+v", name, refusal, ok,
				testCase.universal)
		}
		table, _ := document["pipenv"].(map[string]any)
		if setting, _ := table["install_search_all_sources"].(bool); setting != testCase.setting {
			t.Errorf("%s with universal newlines: setting %v, want %v", name, setting,
				testCase.setting)
		}
	}
	// The caller's bytes are not rewritten.
	data := []byte("a = 1\rb = 2\n")
	if _, _, ok := Decode(data, Options{UniversalNewlines: true}); !ok || string(data) != "a = 1\rb = 2\n" {
		t.Errorf("decoded %v, data %q, want it decoded and the data unchanged", ok, data)
	}
}

// TestErrorLineAtEnd: the decoder reports an error at the end of the input, such as an escape cut
// short, on the line before the one it is on when the file has no final line feed, so the line is
// taken from the last byte. An error after a final line feed keeps its line.
func TestErrorLineAtEnd(t *testing.T) {
	for data, line := range map[string]int{
		"a = 1\nb = \"x\\":             2,
		"a = \"x\\":                    1,
		"\xef\xbb\xbfa = 1\nb = \"x\\": 2,
		"a = 1\nb = \"x":               2,
		"a = 1\nb =\n":                 2,
		"a = 1\n\nb = \"x\\u00\"\n":    3,
	} {
		_, refusal, ok := Decode([]byte(data), Options{})
		if ok || refusal != (Refusal{Malformed: true, ErrorLine: line}) {
			t.Errorf("%q: %+v, want malformed at line %d", data, refusal, line)
		}
	}
}

// TestDecodeKeys: DecodeKeys returns the document Decode returns and the decoder's keys in
// document order, and no keys for a refused file.
func TestDecodeKeys(t *testing.T) {
	document, meta, refusal, ok := DecodeKeys([]byte("b = 1\n[a]\nc = 2\n"), Options{})
	var keys []string
	for _, key := range meta.Keys() {
		keys = append(keys, key.String())
	}
	if !ok || refusal != (Refusal{}) || len(document) != 2 ||
		!slices.Equal(keys, []string{"b", "a", "a.c"}) {
		t.Errorf("%v %+v %v %v, want b, a and a.c in order", document, refusal, ok, keys)
	}
	if _, meta, _, ok := DecodeKeys([]byte("a = 1\r"), Options{}); ok || len(meta.Keys()) != 0 {
		t.Errorf("a refused file: %v %v, want no keys", ok, meta.Keys())
	}
}

// TestCheckLimitsBareCarriageReturn: a direct caller of CheckLimits gets the limit Decode applies
// with UniversalNewlines, which reads a carriage return that is not part of CRLF as a line feed,
// so a comment or a single-line string ends at one and a key's dots are counted per line.
func TestCheckLimitsBareCarriageReturn(t *testing.T) {
	deep := strings.Repeat("[", MaxDepth+8) + strings.Repeat("]", MaxDepth+8) + "\n"
	for name, testCase := range map[string]struct {
		document string
		want     int
	}{
		"a comment ended by CR":         {"version = 1\n# c\rx = " + deep, MaxDepth},
		"a string ended by CR":          {"a = \"unclosed\rx = " + deep, MaxDepth},
		"dots on two lines split by CR": {"a.b.c.d.e.f\rg.h.i.j.k = 1\n", 0},
	} {
		for _, universal := range []bool{false, true} {
			if limit := CheckLimits([]byte(testCase.document), Options{UniversalNewlines: universal}); limit != testCase.want {
				t.Errorf("%s, universal newlines %v: limit %d, want %d", name, universal, limit,
					testCase.want)
			}
		}
	}
}

// TestBareCarriageReturnNoCopy: a carriage return that is not part of CRLF costs no copy of the
// input before the limits refuse it, for a direct caller of CheckLimits or EstimateDecodeBytes and
// for Decode with UniversalNewlines, so a large file the limits refuse allocates almost nothing.
func TestBareCarriageReturnNoCopy(t *testing.T) {
	data := []byte("a = [[\r#" + strings.Repeat("c", 8<<20))
	for name, refuses := range map[string]func() bool{
		"CheckLimits": func() bool { return CheckLimits(data, Options{MaxDepth: 1}) == 1 },
		"EstimateDecodeBytes": func() bool {
			return EstimateDecodeBytes(data, 1) > 1
		},
		"Decode with universal newlines": func() bool {
			_, refusal, ok := Decode(data, Options{MaxDepth: 1, UniversalNewlines: true})
			return !ok && refusal == Refusal{Limit: 1}
		},
	} {
		runtime.GC()
		var before, after runtime.MemStats
		runtime.ReadMemStats(&before)
		refused := refuses()
		runtime.ReadMemStats(&after)
		if allocated := after.TotalAlloc - before.TotalAlloc; !refused || allocated > 1<<20 {
			t.Errorf("%s: refused %v, allocated %d bytes, want it refused with under 1 MiB", name,
				refused, allocated)
		}
	}
}

// TestBareCarriageReturnOneCopy: with UniversalNewlines, a file with a carriage return that is not
// part of CRLF allocates what the same file with a line feed in its place allocates, as the decoder
// reads one copy of either, the copy EstimateDecodeBytes charges for, not a converted copy and a
// string made from it.
func TestBareCarriageReturnOneCopy(t *testing.T) {
	if raceEnabled {
		t.Skip("the race detector allocates for itself")
	}
	comment := "# " + strings.Repeat("c", 8<<20) + "\n"
	allocated := func(data string) uint64 {
		runtime.GC()
		var before, after runtime.MemStats
		runtime.ReadMemStats(&before)
		_, refusal, ok := Decode([]byte(data), Options{UniversalNewlines: true})
		runtime.ReadMemStats(&after)
		if !ok {
			t.Fatalf("%q: %+v, want it decoded", data[:6], refusal)
		}
		return after.TotalAlloc - before.TotalAlloc
	}
	lineFeed := allocated("a = 1\n" + comment)
	carriageReturn := allocated("a = 1\r" + comment)
	if carriageReturn > lineFeed+1<<20 {
		t.Errorf("allocated %d bytes with a carriage return, %d with a line feed, "+
			"want at most 1 MiB more", carriageReturn, lineFeed)
	}
}

// TestHeaderBracketsCountAsDepth: CheckLimits counts a table header's brackets as nesting, so
// `[[a]]` is two deep, and a line of more opening brackets than MaxDepth is a limit, not a file
// the decoder refuses, as python_project_packages reports it.
func TestHeaderBracketsCountAsDepth(t *testing.T) {
	for _, testCase := range []struct {
		document string
		options  Options
		want     int
	}{
		{"[[a]]\nx = 1\n", Options{MaxDepth: 1}, 1},
		{"[[a]]\nx = 1\n", Options{MaxDepth: 2}, 0},
		{strings.Repeat("[", MaxDepth+1) + "a" + strings.Repeat("]", MaxDepth+1) + "\n", Options{},
			MaxDepth},
	} {
		if limit := CheckLimits([]byte(testCase.document), testCase.options); limit != testCase.want {
			t.Errorf("%q, %+v: limit %d, want %d", testCase.document, testCase.options, limit,
				testCase.want)
		}
	}
}

// TestEmptyKeys: with any options, a document whose key/value pair has an empty basic or literal
// string as the last part of a dotted key, inside an inline table or after a table header is
// misread, as BurntSushi/toml v1.6.0 records the value's type on the table that contains the key
// (`setType`), which can replace that table or the array around it, and after a header drops the
// elements of an array with an inline table that are not inline tables. An empty key that is the
// only part of its key before the first table header, an empty first or middle key part, an empty
// header part and an empty string value are read, and a bracket at the start of a line in an array
// or a string is not a header. A syntax error, a redefinition and a limit come first. CheckLimits
// is unchanged.
func TestEmptyKeys(t *testing.T) {
	mark := "\xef\xbb\xbf"
	misread := map[string]string{
		"a key on its own under a header":      "[a]\np = 1\n\"\" = []\n[a.b]\nc = 1\n",
		"a key on its own in an array table":   "[[a]]\n'' = []\nx = 1\n[[a]]\n\"\" = 1\n",
		"an inline table value under a header": "[h]\n\"\" = {b = 1}\nc = 2\n",
		"an array with an inline table":        "[a]\n\"\" = [{ x = 1 }, 2]\n",
		"nested arrays with inline tables":     "[a]\n\"\" = [[{ x = 1 }], [{ y = 2 }]]\n",
		"a string and an inline table":         "[[a]]\n'' = [\"real\", { x = 1 }]\n",
		"a scalar under a header":              "[a]\n\"\" = 1\n",
		"a header after spaces":                "  \t[a]\n'' = 1\n",
		"a header with a comment":              "[a] # c\n\"\" = 1\n",
		"a header after keys":                  "b = 1\n[a]\nc = 2\n'' = \"x\"\n",
		"a header of one empty part, then one": "[\"\"]\n\"\" = 1\n",
		"a header, CRLF":                       "[a]\r\n\"\" = [{x = 1}, 2]\r\n",
		"a header after a byte order mark":     mark + "[a]\n\"\" = 1\n",
		"a header after a multi-line array":    "x = [\n  [1],\n]\n[a]\n\"\" = 1\n",
		"a dotted key, then another":           "[d]\nalias.package = \"real\"\nalias.\"\" = []\nalias.version = \"1.0\"\n",
		"a literal key":                        "[d]\nalias.package = \"real\"\nalias.'' = []\nalias.version = \"1.0\"\n",
		"a dotted key at the top":              "a.\"\" = 1\n",
		"spaces and a tab":                     "a . ''  \t= []\na.v = 2\n",
		"CRLF":                                 "a.\"\" = []\r\na.v = 2\r\n",
		"a byte order mark":                    mark + "a.\"\" = 1\n",
		"an empty first and last part":         "\"\".'' = []\n\"\".x = 1\n",
		"an inline table":                      "x = {\"\" = 1}\n",
		"an inline table in an array":          "x = [{\"\" = 1}, 2]\n",
		"an inline table in a nested array":    "x = [[{'' = 1}], 2]\n",
		"a dotted key in an inline table":      "t = {a.\"\" = [], a.b = 1}\n",
		"a nested inline table":                "t = {u = {'' = 1}, v = [3]}\n",
		"an inline table under a header":       "[[p]]\nx = [ { \"\" = 1 } , \"s\" ]\n",
		"a dotted key in an inline table key":  "x = [{a.\"\" = 1}, 2]\n",
	}
	read := map[string]string{
		"a key on its own at the top":          "\"\" = []\nb = 1\n",
		"an array with an inline table":        "\"\" = [{ x = 1 }, 2]\n[a]\nb = 1\n",
		"an inline table value":                "\"\" = {b = 1}\nc = 2\n",
		"after a multi-line array":             "x = [\n  [1],\n]\n\"\" = 1\n",
		"after a multi-line string":            "s = \"\"\"\n[x]\n\"\"\"\nt = '''\n[y]\n'''\n'' = 1\n",
		"a first part under a header":          "[a]\n\"\".b = 1\nc = \"\"\nd = ['', \"\"]\n",
		"a first part":                         "\"\".b = []\n\"\".c = 1\n",
		"a middle part":                        "a.\"\".b = []\na.''.c = 1\na.d = 2\n",
		"a header's last part":                 "[a.\"\"]\nx = []\n[a.b]\ny = 1\n",
		"a header's middle part":               "[a.''.b]\nx = []\n[a.\"\".c]\ny = 1\n",
		"an array header's last part":          "[[a.\"\"]]\nx = []\n[[a.\"\"]]\ny = 1\n",
		"an array header's middle part":        "[[a.\"\".b]]\nx = []\n",
		"a header of one empty part":           "[\"\"]\nx = 1\n[''.b]\ny = 2\n",
		"string values":                        "a = [\"\", '']\nb = \"\"\nc = {d = ''}\ne = [\"\" , '' ]\n",
		"text in comments and strings":         "# a.\"\" = 1\nb = \"x.\\\"\\\" = 1\"\nc = '''\na.\"\" = 1\n'''\n",
		"a key ending in an escaped quote":     "a.\"\\\"\" = 1\n",
		"a string value followed by a comment": "a = {b = \"\" } # = 1\n",
	}
	for _, options := range []Options{{}, tomlCrateOptions, {UniversalNewlines: true}} {
		for name, document := range misread {
			if _, refusal, ok := Decode([]byte(document), options); ok || refusal != (Refusal{Misread: true}) {
				t.Errorf("%s, %+v: %+v %v, want misread", name, options, refusal, ok)
			}
			if limit := CheckLimits([]byte(document), options); limit != 0 {
				t.Errorf("%s, %+v: CheckLimits %d, want 0", name, options, limit)
			}
		}
		for name, document := range read {
			if _, refusal, ok := Decode([]byte(document), options); !ok {
				t.Errorf("%s, %+v: %+v, want read", name, options, refusal)
			}
		}
	}
	for name, testCase := range map[string]struct {
		document string
		options  Options
		want     Refusal
	}{
		"a syntax error":  {"a.\"\" = 1\nb = = 2\n", Options{}, Refusal{Malformed: true, ErrorLine: 2}},
		"a redefinition":  {"x = {\"\" = 1}\nx.b = 2\n", tomlCrateOptions, Refusal{Malformed: true, ErrorLine: 2, Redefinition: true}},
		"a refused value": {"a.\"\" = 1\nb = 0000-01-01\n", Options{RefuseYearZero: true}, Refusal{Malformed: true, ErrorLine: 2}},
		"a limit":         {"a.\"\" = [[[1]]]\n", Options{MaxDepth: 2}, Refusal{Limit: 2}},
	} {
		if _, refusal, ok := Decode([]byte(testCase.document), testCase.options); ok || refusal != testCase.want {
			t.Errorf("%s: %+v %v, want %+v", name, refusal, ok, testCase.want)
		}
	}
}

// TestEmptyKeyScanAllocatesNothing: looking for an empty key costs CheckLimits no allocation,
// however many empty strings and spaces the document has, and the document is misread.
func TestEmptyKeyScanAllocatesNothing(t *testing.T) {
	data := []byte("a = [" + strings.Repeat("\"\"        , ", 10000) + "1]\nb.\"\"    = 1\n")
	if allocs := testing.AllocsPerRun(10, func() { CheckLimits(data, Options{}) }); allocs != 0 {
		t.Errorf("CheckLimits: %v allocations, want 0", allocs)
	}
	if _, refusal, ok := Decode(data, Options{}); ok || refusal != (Refusal{Misread: true}) {
		t.Errorf("%+v %v, want misread", refusal, ok)
	}
}

// TestSixClosingQuotes: a multi-line basic string closed by six quotes after an escaped backslash,
// which the decoder reads as ending in three quotes, is malformed at the sixth quote's line with
// any options, as toml_parser 1.1.3 and 1.1.5, tomllib, tomli and tomlkit refuse it there. A
// syntax error on an earlier line keeps the decoder's line, a later one gives the quotes' line,
// and on or after the line of a number past the decoder's range the file is malformed with no
// line. Five quotes, an escaped quote and five quotes, and six quotes in a comment or literal
// string are read, and six quotes the decoder refuses itself keep its refusal. With the toml
// crate's options a refused offset or a redefinition on an earlier line comes first, and a line
// end beside an inline table's `=` keeps the quotes' refusal after them and is withheld before.
func TestSixClosingQuotes(t *testing.T) {
	for _, options := range []Options{{}, tomlCrateOptions, pythonOptions["poetry.lock"], pythonOptions["Pipfile"]} {
		for name, testCase := range map[string]struct {
			document string
			want     Refusal
		}{
			"one line":                 {`a = """x\\""""""` + "\n", Refusal{Malformed: true, ErrorLine: 1}},
			"four backslashes":         {"a = 1\nb = \"\"\"\nline\nend" + `\\\\""""""` + "\n", Refusal{Malformed: true, ErrorLine: 4}},
			"CRLF":                     {`a = """x\\""""""` + "\r\nb = 1\r\n", Refusal{Malformed: true, ErrorLine: 1}},
			"in an array":              {`a = ["""x\\"""""", 1]` + "\n", Refusal{Malformed: true, ErrorLine: 1}},
			"a later syntax error":     {`a = """x\\""""""` + "\nb = = 1\n", Refusal{Malformed: true, ErrorLine: 1}},
			"an earlier syntax error":  {"b = = 1\n" + `a = """x\\""""""` + "\n", Refusal{Malformed: true, ErrorLine: 1}},
			"a later number":           {`a = """x\\""""""` + "\nn = 99999999999999999999\n", Refusal{Malformed: true, ErrorLine: 1}},
			"an earlier number":        {"n = 99999999999999999999\n" + `a = """x\\""""""` + "\n", Refusal{Malformed: true}},
			"refused by the decoder":   {`a = """x""""""` + "\n", Refusal{Malformed: true, ErrorLine: 1}},
			"seven after a backslash":  {`a = """x\\"""""""` + "\n", Refusal{Malformed: true, ErrorLine: 1}},
			"after a multi-line value": {"a = [\n  1,\n]\n" + `b = """x\\""""""` + "\n", Refusal{Malformed: true, ErrorLine: 4}},
		} {
			if _, refusal, ok := Decode([]byte(testCase.document), options); ok || refusal != testCase.want {
				t.Errorf("%s, %+v: %+v %v, want %+v", name, options, refusal, ok, testCase.want)
			}
			if limit := CheckLimits([]byte(testCase.document), options); limit != 0 {
				t.Errorf("%s: CheckLimits %d, want 0", name, limit)
			}
		}
		for name, testCase := range map[string]struct {
			document string
			want     string
		}{
			"five quotes":               {`a = """x\\"""""` + "\n", `x\""`},
			"an escaped quote and five": {`a = """x\""""""` + "\n", `x"""`},
			"in a comment":              {`# a = """x\\""""""` + "\na = '\"\"\"\"\"\"'\n", `""""""`},
			"in a multi-line literal":   {`a = '''x\\""""""'''` + "\n", `x\\""""""`},
		} {
			document, refusal, ok := Decode([]byte(testCase.document), options)
			if !ok || document["a"] != testCase.want {
				t.Errorf("%s, %+v: %q %+v %v, want %q", name, options, document["a"], refusal, ok, testCase.want)
			}
		}
	}
	for name, testCase := range map[string]struct {
		document string
		want     Refusal
	}{
		"an earlier refused offset": {"t = 1979-05-27T07:32:00+24:00\n" + `a = """x\\""""""` + "\n", Refusal{Malformed: true, ErrorLine: 1}},
		"an earlier redefinition":   {"a.b = 1\na = 2\n" + `c = """x\\""""""` + "\n", Refusal{Malformed: true, ErrorLine: 2, Redefinition: true}},
		"a later redefinition":      {`c = """x\\""""""` + "\na.b = 1\na = 2\n", Refusal{Malformed: true, ErrorLine: 1}},
		"an inline break after":     {`a = """x\\""""""` + "\nx = { b\n= 2 }\n", Refusal{Malformed: true, ErrorLine: 1}},
		"an inline break before":    {"x = { b\n= 2 }\n" + `a = """x\\""""""` + "\n", Refusal{Misread: true}},
	} {
		if _, refusal, ok := Decode([]byte(testCase.document), tomlCrateOptions); ok || refusal != testCase.want {
			t.Errorf("%s: %+v %v, want %+v", name, refusal, ok, testCase.want)
		}
	}
}
