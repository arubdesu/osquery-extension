package tomlscan

import (
	"runtime"
	"strconv"
	"strings"
	"testing"
)

// redefinitions are documents the toml crate 1.1.5 (Cargo) and 1.1.8 (uv 0.13.14), tomllib,
// tomli 2.5.0 and tomlkit 0.15.0 refuse as a key or table defined twice, with the line each
// refusal is reported at.
var redefinitions = map[string]struct {
	text string
	line int
}{
	"a key after a dotted key made it a table":  {"a.b = 1\na = 2\n", 2},
	"a dotted key extends an inline table":      {"note = { a = 1 }\nnote.b = 2\n", 2},
	"a header after a dotted key":               {"a.b = 1\n[a]\n", 2},
	"a header after a dotted key in a table":    {"[fruit]\napple.color = 1\n[fruit.apple]\n", 3},
	"a deeper header after a dotted key":        {"[fruit]\napple.taste.sweet = true\n[fruit.apple.taste]\n", 3},
	"a dotted key into a header's table":        {"[a.b]\nc = 1\n[a]\nb.d = 2\n", 4},
	"a list after a dotted key under its name":  {"[workspace]\nmembers.note = 1\nmembers = [\"crates/a\"]\n", 3},
	"a header naming an inline table":           {"a = { b = 1 }\n[a]\n", 2},
	"a header through an inline table":          {"a = { b = 1 }\n[a.c]\n", 2},
	"an array header naming a table":            {"[a]\n[[a]]\n", 2},
	"an array header naming an inline array":    {"a = [{ b = 1 }]\n[[a]]\n", 2},
	"a dotted key through a value":              {"a = 1\na.b = 2\n", 2},
	"a dotted key through an array":             {"a = [1]\na.b = 2\n", 2},
	"a quoted key equal to a bare one":          {"a.b = 1\n\"a\" = 2\n", 2},
	"an escaped key equal to a bare one":        {"a.b = 1\n\"\\u0061\" = 2\n", 2},
	"an inline key after an inline dotted key":  {"x = { a.b = 1, a = 2 }\n", 1},
	"an inline dotted key into an inline table": {"x = { a = { b = 1 }, a.c = 2 }\n", 1},
	"a nested inline table in an array":         {"x = [{ a.b = 1, a = 2 }]\n", 1},
	"an array table's dotted key":               {"[[p]]\nq.r = 1\nq = 2\n", 3},
}

// TestRedefinitionsRefused: each redefinition is found at its line, and is malformed at that line
// with RefuseRedefinitions. BurntSushi/toml v1.6.0 decodes all but four of them, which it refuses
// itself, and those it decodes are read without RefuseRedefinitions.
func TestRedefinitionsRefused(t *testing.T) {
	decoded := 0
	for name, testCase := range redefinitions {
		data := []byte(testCase.text)
		for _, dottedArrays := range []bool{false, true} {
			if at, end, _ := redefinition(data, Options{RefuseDottedArrayTables: dottedArrays}); at < 0 || end < at || 1+strings.Count(testCase.text[:at], "\n") != testCase.line {
				t.Errorf("%s: redefinition at offset %d with dottedArrays %t, want line %d", name, at,
					dottedArrays, testCase.line)
			}
		}
		_, refusal, ok := Decode(data, Options{})
		if ok {
			decoded++
			if _, refusal, ok := Decode(data, Options{RefuseRedefinitions: true}); ok || refusal != (Refusal{Malformed: true, ErrorLine: testCase.line, Redefinition: true}) {
				t.Errorf("%s: %+v, want malformed at line %d", name, refusal, testCase.line)
			}
		} else if !refusal.Malformed {
			t.Errorf("%s: the decoder refuses it as %+v, want malformed", name, refusal)
		}
	}
	if decoded != len(redefinitions)-4 {
		t.Errorf("the decoder reads %d of %d, want all but four", decoded, len(redefinitions))
	}
}

// TestDefinitionsRead: documents every one of those tools reads, from the TOML 1.1
// specification's examples of tables, dotted keys, inline tables and arrays of tables, are not
// refused.
func TestDefinitionsRead(t *testing.T) {
	for _, text := range []string{
		"[fruit]\napple.color = \"red\"\napple.taste.sweet = true\n[fruit.apple.texture]\nsmooth = true\n",
		"[x.y.z.w]\n[x]\n",
		"a.b = 1\n[a.c]\nd = 2\n",
		"[a]\nb.c = 1\n[a.b.d]\ne = 2\n",
		"name = \"Orange\"\nphysical.color = \"orange\"\nphysical.shape = \"round\"\nsite.\"google.com\" = true\n",
		"[dog.\"tater.man\"]\ntype.name = \"pug\"\n",
		"[ j . \"ʞ\" . 'l' ]\n# comment\n",
		"[[fruits]]\nname = \"apple\"\n[fruits.physical]\ncolor = \"red\"\n[[fruits.varieties]]\nname = \"x\"\n" +
			"[[fruits.varieties]]\nname = \"y\"\n[[fruits]]\nname = \"banana\"\n[[fruits.varieties]]\nname = \"z\"\n",
		"animal = { type.name = \"pug\" }\npoint = { x = 1, y = 2 }\n",
		"x = { a.b = 1, a.c = 2, d = [ { e = 1 }, { e = 2 } ] }\n",
		"x = {\n  a = 1, # comment\n  b = \"}\",\n}\n",
		"a = 1979-05-27 07:32:00Z\nb = [ 1979-05-27 , 2 ]\nc = 'lit # not a comment'\nd = \"\"\"\n[e]\n\"\"\"\n[e]\n",
		"\"\" = 1\n'quoted \"x\"' = 2\n\"\\x41\\e\" = 3\n",
		"\xef\xbb\xbfa = 1\r\n[b]\r\nc = 2\r\n",
	} {
		if _, refusal, ok := Decode([]byte(text), Options{RefuseRedefinitions: true}); !ok {
			t.Errorf("%q: %+v, want it read", text, refusal)
		}
	}
}

// TestDottedArrayTables: a dotted key whose path goes through an array of tables, which the toml
// crate 1.1.8 reads into the array's last table and tomllib, tomli 2.5.0 and tomlkit 0.15.0
// refuse (`Cannot redefine namespace`), is read without RefuseDottedArrayTables and malformed at
// its line with it. A dotted key inside an array's table and a header through an array are read
// either way.
func TestDottedArrayTables(t *testing.T) {
	strict := Options{RefuseRedefinitions: true, RefuseDottedArrayTables: true}
	for data, line := range map[string]int{
		"[[a.b]]\n[a]\nb.c.d = 1\n":                       3,
		"[[a.b]]\n[a.b.c.e]\n[a]\nb.c.d = 1\n":            4,
		"[[a.b]]\na.b.c.d = 1\n":                          0,
		"[[note.items]]\n[note]\nitems.child.value = 1\n": 3,
		"[[a]]\n[b]\n[[a]]\nx.y = 1\n[a.c]\nd.e = 1\n":    0,
		"[[a.b]]\nx.y = 1\n[a.b.c]\nd = 1\n":              0,
	} {
		if _, refusal, ok := Decode([]byte(data), Options{RefuseRedefinitions: true}); !ok {
			t.Errorf("%q: %+v without RefuseDottedArrayTables, want it read", data, refusal)
		}
		want := Refusal{}
		if line > 0 {
			want = Refusal{Malformed: true, ErrorLine: line, Redefinition: true}
		}
		if _, refusal, _ := Decode([]byte(data), strict); refusal != want {
			t.Errorf("%q: %+v with RefuseDottedArrayTables, want %+v", data, refusal, want)
		}
	}
}

// TestRedefinitionLine: a redefinition is reported at the line of its key or header, counted past
// a byte order mark and, with UniversalNewlines, at each carriage return that is not part of CRLF,
// and a refused date-time value before it is the line given instead. A file the decoder refuses on
// a later line is malformed at the redefinition's line, as tomllib, tomli and tomlkit refuse it
// there first, with Redefinition set only beside a number past the decoder's range, which those
// tools read. A file the decoder refuses on the same line or an earlier one, or on the line where
// the redefined key's value ends or inside it, keeps the decoder's refusal, as tomllib and tomli
// read a key's value before they check the key.
func TestRedefinitionLine(t *testing.T) {
	options := Options{StrictOffsets: true, RefuseRedefinitions: true, UniversalNewlines: true}
	for data, want := range map[string]Refusal{
		"\xef\xbb\xbfa.b = 1\na = 2\n":                            {Malformed: true, ErrorLine: 2, Redefinition: true},
		"# c\ra.b = 1\ra = 2\n":                                   {Malformed: true, ErrorLine: 3, Redefinition: true},
		"a.b = 1\nc = 1979-05-27T07:32:00+24:00\na = 2\n":         {Malformed: true, ErrorLine: 2},
		"a.b = 1\na = 2\nc = 1979-05-27T07:32:00+24:00\n":         {Malformed: true, ErrorLine: 2, Redefinition: true},
		"a.b = 1\na = 2\nc = \n":                                  {Malformed: true, ErrorLine: 2},
		"a.b = 1\na = 2\nc = 99999999999999999999\n":              {Malformed: true, ErrorLine: 2, Redefinition: true},
		"a.b = 1\na = 2\nc = 1\nc = 2\n":                          {Malformed: true, ErrorLine: 2},
		"a.b = 1\nc = 1979-05-27T07:32:00+24:00\na = 2\nd = \n":   {Malformed: true, ErrorLine: 2},
		"a.b = 1\na = 2 x\n":                                      {Malformed: true, ErrorLine: 2},
		"c = \na.b = 1\na = 2\n":                                  {Malformed: true, ErrorLine: 1},
		"a.b = 1\na = [\n1,\n]\nc = \n":                           {Malformed: true, ErrorLine: 2},
		"a.b = 1\na = '''\nx\n":                                   {Malformed: true, ErrorLine: 3},
		"a.b = 1\na = [\n1,\n] x\n":                               {Malformed: true, ErrorLine: 4},
		"c = 99999999999999999999\na.b = 1\na = 2\n":              {NumberUnreadable: true, ErrorLine: 1},
		"# a = 2\nx = 'a = 2'\na.b = 1\ny = '''\na = 2\n'''\n":    {},
		"a = { b = 1 } # a.c = 2\r[d]\re.f = 1\r[d.e.g]\rh = 2\n": {},
	} {
		if _, refusal, _ := Decode([]byte(data), options); refusal != want {
			t.Errorf("%q: %+v, want %+v", data, refusal, want)
		}
	}
}

// TestDefinitionScanAllocation: the definition scan keeps the keys of each table and only the
// last table of an array of tables, so it allocates less than EstimateDecodeBytes charges the
// decoder for the same document, for many keys in one table, many arrays of tables, inline tables
// and dotted keys at the limit.
func TestDefinitionScanAllocation(t *testing.T) {
	if raceEnabled {
		t.Skip("the race detector allocates for itself")
	}
	repeated := func(count int, line func(index int) string) []byte {
		var text strings.Builder
		for index := range count {
			text.WriteString(line(index))
		}
		return []byte(text.String())
	}
	path := strings.Repeat(".k", MaxKeyDots-1)
	for name, data := range map[string][]byte{
		"keys":           repeated(MaxValues/2, func(index int) string { return "k" + strconv.Itoa(index) + " = 1\n" }),
		"dotted keys":    repeated(MaxValues/(MaxKeyDots+2), func(index int) string { return "k" + strconv.Itoa(index) + path + " = 1\n" }),
		"arrays":         repeated(MaxValues/8, func(int) string { return "[[package]]\nname = \"a\"\nversion = \"1\"\n" }),
		"inline tables":  repeated(MaxValues/8, func(index int) string { return "k" + strconv.Itoa(index) + " = { a = { b = 1 } }\n" }),
		"dotted headers": repeated(MaxValues/(MaxKeyDots+2), func(index int) string { return "[k" + strconv.Itoa(index) + path + "]\n" }),
	} {
		if limit := CheckLimits(data, Options{}); limit != 0 {
			t.Fatalf("%s: past the limit %d", name, limit)
		}
		runtime.GC()
		var before, after runtime.MemStats
		runtime.ReadMemStats(&before)
		at, _, passed := redefinition(data, Options{RefuseDottedArrayTables: true})
		runtime.ReadMemStats(&after)
		allocated, estimate := after.TotalAlloc-before.TotalAlloc, EstimateDecodeBytes(data, MaxDecodeBytes)
		if at >= 0 || passed != 0 || allocated > uint64(estimate) {
			t.Errorf("%s: refused at %d, passed %d, allocated %d bytes, estimate %d, want it read within the estimate",
				name, at, passed, allocated, estimate)
		}
	}
}
