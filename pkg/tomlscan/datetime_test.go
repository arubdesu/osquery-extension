package tomlscan

import (
	"runtime"
	"strconv"
	"strings"
	"testing"
)

// The date-time options of the two kinds of tools: toml_datetime (uv, Cargo) and Python's
// tomllib, tomli and tomlkit (Poetry, pipenv).
var (
	tomlDatetimeOptions   = Options{StrictOffsets: true, LeapSeconds: true}
	pythonDatetimeOptions = Options{StrictOffsets: true, RefuseYearZero: true}
)

// TestStrictOffsets: an offset hour of 24 or a minute of 60, which the decoder takes, is malformed
// at its line with StrictOffsets, in a table, an array or an inline table, and read without it.
// An offset up to 23:59 is read, and offset-like text in a string, comment, key or header is not
// a value.
func TestStrictOffsets(t *testing.T) {
	for _, value := range []string{"1979-05-27T07:32:00+24:00", "1979-05-27T07:32:00-24:00",
		"1979-05-27 07:32:00.5+23:60 ", "1979-05-27T07:32:00+00:60  # a comment",
		"[1, { at = 1979-05-27T07:32:00+24:00 }]"} {
		data := []byte("a = 1\nnote = " + value + "\n")
		for _, options := range []Options{tomlDatetimeOptions, pythonDatetimeOptions} {
			if _, refusal, ok := Decode(data, options); ok || refusal != (Refusal{Malformed: true, ErrorLine: 2}) {
				t.Errorf("%q with %+v: %+v, want malformed at line 2", data, options, refusal)
			}
		}
		if _, refusal, ok := Decode(data, Options{}); !ok {
			t.Errorf("%q without StrictOffsets: %+v, want it read", data, refusal)
		}
	}
	for _, data := range []string{"a = 1979-05-27T07:32:00+23:59\n", "a = 1979-05-27 07:32:00.5-23:59  # a comment\n",
		"a = 1979-05-27T07:32:00Z\n", "a = 1979-05-27\n", "a = 07:32:00\n",
		"a = \"1979-05-27T07:32:00+24:00\"\n", "a = 1 # 1979-05-27T07:32:00+24:00\n",
		"\"1979-05-27T07:32:00+24:00\" = 1\n", "[\"1979-05-27T07:32:00+24:00\"]\nb = 1\n",
		"a = '''\n1979-05-27T07:32:00+24:00\n'''\n"} {
		if _, refusal, ok := Decode([]byte(data), pythonDatetimeOptions); !ok {
			t.Errorf("%q: %+v, want it read", data, refusal)
		}
	}
}

// TestRefusedDatetimeLine: a refused value before a syntax error or an unreadable number is the
// line given, a syntax error before the value keeps its own line, and a value after an unreadable
// number gives no line, as the decoder has not read the text between them.
func TestRefusedDatetimeLine(t *testing.T) {
	for data, line := range map[string]int{
		"a = 1979-05-27T07:32:00+24:00\nb = \n":                     1,
		"a = 1979-05-27T07:32:00+24:00\nb = 99999999999999999999\n": 1,
		"b = 99999999999999999999\na = 1979-05-27T07:32:00+24:00\n": 0,
		"b = \na = 1979-05-27T07:32:00+24:00\n":                     1,
		"a = 1\nb = \"x:60\"\nc = 1979-05-27T07:32:00+23:60\n":      3,
		"\xef\xbb\xbfa = 1\nb = 0000-01-01\n":                       2,
	} {
		if _, refusal, ok := Decode([]byte(data), pythonDatetimeOptions); ok || refusal != (Refusal{Malformed: true, ErrorLine: line}) {
			t.Errorf("%q: %+v, want malformed at line %d", data, refusal, line)
		}
	}
	// Without a date-time option an unreadable number stays NumberUnreadable.
	data := []byte("b = 99999999999999999999\na = 1979-05-27T07:32:00+24:00\n")
	if _, refusal, _ := Decode(data, Options{}); refusal != (Refusal{NumberUnreadable: true, ErrorLine: 1}) {
		t.Errorf("%q without options: %+v, want NumberUnreadable at line 1", data, refusal)
	}
}

// TestLeapSeconds: with LeapSeconds a second of 60 is read as toml_datetime reads it, from a copy
// with seconds 59, while the decoder alone refuses it. A second of 61, a minute of 60 and an hour
// of 24 stay refused, and a `:60` in a string, comment or key is never changed.
func TestLeapSeconds(t *testing.T) {
	for _, value := range []string{"1979-05-27T07:32:60Z", "1979-05-27 07:32:60.999+23:59", "1979-05-27t07:32:60z",
		"1979-05-27T07:32:60", "07:32:60", "07:32:60.5  # a comment", "[07:32:60, { b = 1979-05-27 07:32:60Z }]"} {
		data := []byte("a = 1\nnote = " + value + "\n")
		if _, refusal, ok := Decode(data, tomlDatetimeOptions); !ok {
			t.Errorf("%q with LeapSeconds: %+v, want it read", data, refusal)
		}
		if _, refusal, ok := Decode(data, pythonDatetimeOptions); ok || refusal != (Refusal{Malformed: true, ErrorLine: 2}) {
			t.Errorf("%q without LeapSeconds: %+v, want malformed at line 2", data, refusal)
		}
	}
	for _, value := range []string{"1979-05-27T07:32:61Z", "07:32:61", "1979-05-27T07:60:00Z", "1979-05-27T24:32:60Z"} {
		data := []byte("a = 1\nnote = " + value + "\n")
		if _, refusal, ok := Decode(data, tomlDatetimeOptions); ok || refusal != (Refusal{Malformed: true, ErrorLine: 2}) {
			t.Errorf("%q: %+v, want malformed at line 2", data, refusal)
		}
	}
	document, _, ok := Decode([]byte("a = 07:32:60\n"), tomlDatetimeOptions)
	if !ok || document["a"] == nil {
		t.Errorf("a leap second: %v %v, want a read", document, ok)
	}
	unchanged := "a = \"07:32:60\"\nb = '1979-05-27T07:32:60Z' # 07:32:60\nc = \"\"\"\n07:32:60\n\"\"\"\n" +
		"\"07:32:60\" = 1\n[\"x:60\"]\nd = [ 1, \"07:32:60\" ]\n"
	if _, copied, _ := scanValues([]byte(unchanged), tomlDatetimeOptions); copied != nil {
		t.Errorf("scanValues changed a string, comment or key: %q", copied)
	}
	data := "a = [07:32:60, { b = 1979-05-27 07:32:60Z }]\nc = \"07:32:60\"\n"
	if _, copied, _ := scanValues([]byte(data), tomlDatetimeOptions); string(copied) != "a = [07:32:59, { b = 1979-05-27 07:32:59Z }]\nc = \"07:32:60\"\n" {
		t.Errorf("scanValues = %q", copied)
	}
	if _, copied, _ := scanValues([]byte(data), pythonDatetimeOptions); copied != nil {
		t.Errorf("scanValues without LeapSeconds copied: %q", copied)
	}
}

// TestTimeRefusedAfterAnUnreadableNumber: the decoder stops at a number past its range and never
// reaches a time after it, so with StrictOffsets a second of 60 or 61, an hour of 24 or a minute
// of 60 that the tool refuses after `1e999` makes the file malformed with no line, rather than a
// number the tool may read. With LeapSeconds a second of 60 is taken, so the number stays
// unreadable at its line. A TOML 1.1 time with no seconds is refused the same way for an hour or
// minute out of range, and a time in range, or any time without StrictOffsets, leaves the number
// unreadable.
func TestTimeRefusedAfterAnUnreadableNumber(t *testing.T) {
	unreadable := Refusal{NumberUnreadable: true, ErrorLine: 2}
	for _, testCase := range []struct {
		value string
		leap  bool
	}{
		{"1979-05-27T07:32:60Z", true}, {"07:32:60", true}, {"1979-05-27T07:32:61Z", false}, {"07:32:61.5", false},
		{"1979-05-27 24:32:00", false}, {"07:60:00", false}, {"[1, { at = 1979-05-27T07:32:60+09:00 }]", true},
		{"24:00", false}, {"07:60", false}, {"1979-05-27T24:00Z", false}, {"1979-05-27T07:60+09:00", false},
		{"1979-05-27 24:32", false},
	} {
		data := []byte("a = 1\nn = 1e999\nbad = " + testCase.value + "\n")
		if _, refusal, ok := Decode(data, pythonDatetimeOptions); ok || refusal != (Refusal{Malformed: true}) {
			t.Errorf("%q without LeapSeconds: %+v, want malformed with no line", data, refusal)
		}
		want := Refusal{Malformed: true}
		if testCase.leap {
			want = unreadable
		}
		if _, refusal, ok := Decode(data, tomlDatetimeOptions); ok || refusal != want {
			t.Errorf("%q with LeapSeconds: %+v, want %+v", data, refusal, want)
		}
		if _, refusal, ok := Decode(data, Options{}); ok || refusal != unreadable {
			t.Errorf("%q without options: %+v, want %+v", data, refusal, unreadable)
		}
	}
	// A refused second before the number is the line the decoder stops at.
	if _, refusal, _ := Decode([]byte("a = 1\nbad = 07:32:60\nn = 1e999\n"), pythonDatetimeOptions); refusal != (Refusal{Malformed: true, ErrorLine: 2}) {
		t.Errorf("a second of 60 before the number: %+v, want malformed at line 2", refusal)
	}
	for _, value := range []string{"07:32:59", "23:59", "1979-05-27T23:59Z", "1979-05-27 00:00+09:00"} {
		data := []byte("a = 1\nn = 1e999\nok = " + value + "\n")
		if _, refusal, _ := Decode(data, pythonDatetimeOptions); refusal != unreadable {
			t.Errorf("%q: %+v, want %+v", data, refusal, unreadable)
		}
	}
}

// TestRefuseYearZero: a local or offset date or date-time in year 0000 is malformed at its line
// with RefuseYearZero, as Python's `date` and `datetime` refuse it, and read without it, as the
// decoder and toml_datetime take it. Year 0001, a time with no date, and 0000 in a string,
// comment or key are read.
func TestRefuseYearZero(t *testing.T) {
	for _, value := range []string{"0000-01-01", "0000-02-29", "0000-01-01T00:00:00Z", "0000-01-01 00:00:00",
		"0000-12-31t23:59:59.5-05:00  # a comment", "[1, { at = 0000-01-01T00:00:00 }]"} {
		data := []byte("a = 1\nnote = " + value + "\n")
		if _, refusal, ok := Decode(data, pythonDatetimeOptions); ok || refusal != (Refusal{Malformed: true, ErrorLine: 2}) {
			t.Errorf("%q: %+v, want malformed at line 2", data, refusal)
		}
		if _, refusal, ok := Decode(data, tomlDatetimeOptions); !ok {
			t.Errorf("%q without RefuseYearZero: %+v, want it read", data, refusal)
		}
	}
	for _, data := range []string{"a = 0001-01-01\n", "a = 00:00:00\n", "a = \"0000-01-01\"\n", "a = 1 # 0000-01-01\n",
		"\"0000-01-01\" = 1\n"} {
		if _, refusal, ok := Decode([]byte(data), pythonDatetimeOptions); !ok {
			t.Errorf("%q: %+v, want it read", data, refusal)
		}
	}
}

// TestDatetimesWithUniversalNewlines: with UniversalNewlines, the value scan reads a carriage
// return that is not part of CRLF as a line end in place, so each file gives what the same file
// with each such carriage return written as a line feed gives, a refused value's line included.
func TestDatetimesWithUniversalNewlines(t *testing.T) {
	for _, data := range []string{
		"# c\ra = 1979-05-27T07:32:00+24:00\n",
		"a = 1\rb = 0000-01-01\n",
		"a = \"x\rb = 0000-01-01\n",
		"a = 1\r\nb = 1\rc = [1,\r1979-05-27T07:32:00+00:60]\n",
		"a = 1\rb = 99999999999999999999\rc = 0000-01-01\r",
		"\xef\xbb\xbf# c\r\rd = 07:32:60\re = 1\n",
		"a = { b = 1 }\r# 0000-01-01\rc = 1\n",
	} {
		for _, options := range []Options{pythonDatetimeOptions, tomlDatetimeOptions} {
			converted := universalNewlines([]byte(data))
			universal := options
			universal.UniversalNewlines = true
			document, refusal, ok := Decode([]byte(data), universal)
			wantDocument, want, wantOK := Decode([]byte(converted), options)
			if refusal != want || ok != wantOK || len(document) != len(wantDocument) {
				t.Errorf("%q with %+v: %+v %v %v, want %+v %v %v", data, options, refusal, ok, document,
					want, wantOK, wantDocument)
			}
		}
	}
	data := []byte("# c\ra = 1979-05-27T07:32:00+24:00\n")
	if _, refusal, _ := Decode(data, Options{StrictOffsets: true, UniversalNewlines: true}); refusal != (Refusal{Malformed: true, ErrorLine: 2}) {
		t.Errorf("%q: %+v, want malformed at line 2", data, refusal)
	}
}

// TestDatetimeScanAllocation: the value scan allocates nothing for a file with no leap second,
// and a leap second costs one copy of the file, which is refused as past MaxDecodeBytes when the
// estimate plus the file's length is past it.
func TestDatetimeScanAllocation(t *testing.T) {
	if raceEnabled {
		t.Skip("the race detector allocates for itself")
	}
	var values strings.Builder
	for index := range 1000 {
		values.WriteString("[t" + strconv.Itoa(index) + "]\na = [1979-05-27T07:32:59Z, { b = 0001-01-01 }, \"07:32:60\"] # 07:32:60\n")
	}
	data := []byte(values.String() + "# " + strings.Repeat("c", 8<<20) + "\n")
	for name, options := range map[string]Options{"python": pythonDatetimeOptions, "toml_datetime": tomlDatetimeOptions} {
		runtime.GC()
		var before, after runtime.MemStats
		runtime.ReadMemStats(&before)
		refused, copied, _ := scanValues(data, options)
		runtime.ReadMemStats(&after)
		if allocated := after.TotalAlloc - before.TotalAlloc; refused >= 0 || copied != nil || allocated > 64<<10 {
			t.Errorf("%s: refused at %d, copied %v, allocated %d bytes, want nothing", name, refused,
				copied != nil, allocated)
		}
	}
	leap := append([]byte("a = 07:32:60\n"), data...)
	runtime.GC()
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	_, copied, _ := scanValues(leap, tomlDatetimeOptions)
	runtime.ReadMemStats(&after)
	if allocated := after.TotalAlloc - before.TotalAlloc; copied == nil || allocated > uint64(len(leap))+64<<10 {
		t.Errorf("a leap second: copied %v, allocated %d bytes, want one copy of %d", copied != nil,
			allocated, len(leap))
	}
	cost := EstimateDecodeBytes(leap, MaxDecodeBytes)
	for ceiling, want := range map[int]Refusal{cost + len(leap) - 1: {Limit: cost + len(leap) - 1}, cost + len(leap): {}} {
		if _, refusal, _ := Decode(leap, Options{LeapSeconds: true, MaxDecodeBytes: ceiling}); refusal != want {
			t.Errorf("a leap second under a ceiling of %d: %+v, want %+v", ceiling, refusal, want)
		}
	}
}

// TestLeapSecondCopyIsCharged: decoding a file with a leap second and a long comment with
// LeapSeconds allocates at most the decode estimate plus what the copies are charged: one file
// size for the copy, and a second when a leading byte order mark is put back in front of it. The
// ceiling MaxDecodeBytes refuses under is the estimate plus the copy, and the file again with a mark.
func TestLeapSecondCopyIsCharged(t *testing.T) {
	if raceEnabled {
		t.Skip("the race detector inflates allocation, so the run without it checks these")
	}
	body := "version = 1\nstamp = 1979-05-27T07:32:60Z\n#" + strings.Repeat("x", 4<<20) + "\n\n" +
		"[[package]]\nname = \"a\"\n[[package]]\nname = \"b\"\n[[package]]\nname = \"c\"\n"
	cost := EstimateDecodeBytes([]byte(body), MaxDecodeBytes)
	for _, testCase := range []struct {
		name   string
		prefix []byte
		copies int
	}{{"no mark", nil, 1}, {"byte order mark", utf8BOM, 2}} {
		data := append(append([]byte{}, testCase.prefix...), body...)
		charged := cost + testCase.copies*len(data)
		runtime.GC()
		var before, after runtime.MemStats
		runtime.ReadMemStats(&before)
		document, _, refusal, ok := DecodeKeys(data, tomlDatetimeOptions)
		runtime.ReadMemStats(&after)
		allocated := after.TotalAlloc - before.TotalAlloc
		if packages, _ := document["package"].([]map[string]any); !ok || len(packages) != 3 || allocated > uint64(charged) {
			t.Errorf("%s: %+v, %d bytes allocated, want decoded within the %d charged",
				testCase.name, refusal, allocated, charged)
		}
		limit := cost + len(body) + (testCase.copies-1)*len(data)
		for ceiling, want := range map[int]Refusal{limit - 1: {Limit: limit - 1}, limit: {}} {
			options := tomlDatetimeOptions
			options.MaxDecodeBytes = ceiling
			if _, refusal, _ := Decode(data, options); refusal != want {
				t.Errorf("%s under a ceiling of %d: %+v, want %+v", testCase.name, ceiling, refusal, want)
			}
		}
	}
}
