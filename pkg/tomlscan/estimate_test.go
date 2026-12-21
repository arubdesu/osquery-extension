package tomlscan

import (
	"math/rand"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"
)

// decodeAllocating decodes a document with the default options and reports the bytes the decode
// allocates.
func decodeAllocating(data []byte) (Refusal, bool, uint64) {
	runtime.GC()
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	_, refusal, ok := Decode(data, Options{})
	runtime.ReadMemStats(&after)
	return refusal, ok, after.TotalAlloc - before.TotalAlloc
}

// TestDecodeIsBounded: a document just under the value cap and the decode estimate, made of the
// values and paths that cost the decoder most, allocates at most its estimate and the cap.
func TestDecodeIsBounded(t *testing.T) {
	if raceEnabled {
		t.Skip("the race detector inflates allocation, so the run without it checks these")
	}
	number := strconv.Itoa
	// fit returns the largest count of repeated parts, each adding perValues to the value count,
	// that both the value cap and the decode estimate allow.
	fit := func(document func(int) string, perValues int) string {
		low, high := 1, MaxValues/perValues-4
		for low < high {
			middle := (low + high + 1) / 2
			if EstimateDecodeBytes([]byte(document(middle)), MaxDecodeBytes) <= MaxDecodeBytes {
				low = middle
			} else {
				high = middle - 1
			}
		}
		return document(low)
	}
	header := "version = 1\nrequires-python = \">=3.9\"\n"
	path := strings.Repeat(".a", MaxKeyDots)
	// Keys or headers with the most dots the scan accepts, each dot a table the decoder builds,
	// with or without a long table name above the keys.
	dotted := func(line func(int) string, above string) func() string {
		return func() string {
			return fit(func(count int) string {
				var built strings.Builder
				built.WriteString(header + above)
				for index := range count {
					built.WriteString(line(index))
				}
				return built.String()
			}, MaxKeyDots+1)
		}
	}
	dottedKey := func(index int) string { return "k" + number(index) + path + " = 1\n" }
	dottedHeader := func(index int) string { return "[k" + number(index) + path + "]\n" }
	// Repeated lines or elements under one table header, as many as the estimate allows.
	repeated := func(above string, item func(int) string, after string) func() string {
		return func() string {
			return fit(func(count int) string {
				var built strings.Builder
				built.WriteString(header + above)
				for index := range count {
					built.WriteString(item(index))
				}
				return built.String() + after
			}, 2)
		}
	}
	key := func(index int) string { return "k" + number(index) + " = 1\n" }
	emptyTable := func(int) string { return "{}, " }
	emptyArray := func(int) string { return "[], " }
	long := func(length int) string { return "[" + strings.Repeat("a", length) + "]\n" }
	dottedTables := ""
	for index := range 25 {
		dottedTables += "a" + number(index) + path + " = {"
	}
	// Keys in inline tables nested 25 deep under a header, each table's key with 8 dots, as many
	// as the estimate allows.
	nested := func() string {
		inner := "a" + path
		return fit(func(count int) string {
			var built strings.Builder
			built.WriteString(header + "[" + inner + "]\n")
			built.WriteString(strings.Repeat(inner+" = { ", 25))
			for index := range count {
				if index > 0 {
					built.WriteString(", ")
				}
				built.WriteString("k" + number(index) + " = 1")
			}
			return built.String() + strings.Repeat(" }", 25) + "\n"
		}, 2)
	}
	escapedTables := strings.Repeat(`"`+strings.Repeat(`\e`, 300)+`" = { `, 20)
	element := func(value string) func(int) string { return func(int) string { return value + ", " } }
	for name, build := range map[string]func() string{
		"distinct keys":                    repeated("", key, ""),
		"times in an array":                repeated("x = [", element("00:00"), "]\n"),
		"dates with offsets in an array":   repeated("x = [", element("2006-01-02t15:04+00:01"), "]\n"),
		"floats in an array":               repeated("x = [", element("-1.5e-300"), "]\n"),
		"keys under a name of \\e escapes": repeated("[\""+strings.Repeat(`\e`, 1<<13)+"\"]\n", key, ""),
		"empty tables under \\e-escaped keys": repeated("k = { "+escapedTables+"x = [", emptyTable,
			"]"+strings.Repeat("}", 20)+" }\n"),
		"a comment past 32 KiB": func() string { return header + "#" + strings.Repeat("a", 32768) },
		"a date with a long fraction": func() string {
			return header + "x = 2024-01-15 07:32:00." + strings.Repeat("9", 2_000_000) + "\n"
		},
		"dotted keys in nested dotted tables": func() string {
			return fit(func(count int) string {
				var built strings.Builder
				built.WriteString(header + "[a" + path + "]\n" + strings.Repeat("a"+path+"={", 30))
				for index := range count {
					if index > 0 {
						built.WriteString(",")
					}
					built.WriteString("a.a.a.a.a.a.a.a.k" + number(index) + "=1")
				}
				return built.String() + strings.Repeat("}", 30) + "\n"
			}, MaxKeyDots+1)
		},
		"a multi-line string": func() string {
			return header + "x = \"\"\"" + strings.Repeat("a", 7<<20) + "\"\"\"\n"
		},
		"nested inline tables":           nested,
		"a long table name":              repeated(long(1<<18), key, ""),
		"keys under a header":            repeated(long(200), key, ""),
		"empty tables under a long name": repeated(long(1<<16)+"x = [", emptyTable, "]\n"),
		"empty arrays under a long key":  repeated(strings.Repeat("k", 1<<16)+" = [", emptyArray, "]\n"),
		"keys under a quoted name":       repeated("['"+strings.Repeat("\t", 1<<14)+"']\n", key, ""),
		"keys under an escaped name": repeated("[\""+strings.Repeat(`\"`, 1<<13)+"\"]\n", key,
			""),
		"empty tables under dotted keys": repeated("k = { "+dottedTables+"x = [", emptyTable,
			"]"+strings.Repeat("}", 25)+" }\n"),
		"dotted keys":    dotted(dottedKey, ""),
		"dotted headers": dotted(dottedHeader, ""),
		"dotted keys under a long table name": dotted(dottedKey,
			"["+strings.Repeat("h", 1700)+"]\n"),
		"inline tables": func() string {
			return "version = 1\nrequires-python = \">=3.9\"\na = [" + strings.Repeat("{},", MaxValues/2-3) + "{}]\n"
		},
	} {
		data := []byte(build())
		start := time.Now()
		refusal, ok, allocated := decodeAllocating(data)
		t.Logf("%s: %d bytes, %.1f MiB allocated, %v", name, len(data), float64(allocated)/(1<<20),
			time.Since(start))
		if !ok {
			t.Errorf("%s: %+v, want it decoded just under the cap", name, refusal)
		}
		if allocated > MaxDecodeBytes {
			t.Errorf("%s: allocated %d bytes, want at most %d", name, allocated, MaxDecodeBytes)
		}
		if estimate := EstimateDecodeBytes(data, MaxDecodeBytes); allocated > uint64(estimate) {
			t.Errorf("%s: allocated %d bytes, estimated %d", name, allocated, estimate)
		}
	}
}

// TestDuplicateKeyReserve: a key or table defined twice under a long table name of `\e` escapes,
// whose path the decoder builds three more times and formats into its error before it stops,
// allocates at most the estimate with each tool's options, and a file whose estimate without the
// reserve is just under MaxDecodeBytes, which allocates past it to decode, is refused before it is
// decoded.
func TestDuplicateKeyReserve(t *testing.T) {
	name := `"` + strings.Repeat(`\e`, 21845) + `"`
	for label, document := range map[string]string{
		"a key under a header":           "[" + name + "]\na = 1\na = 2\n",
		"a key under an array of tables": "[[" + name + "]]\na = 1\na = 2\n",
		"a header":                       "[" + name + "]\n[" + name + "]\n",
		"a long key":                     name + " = 1\n" + name + " = 2\n",
	} {
		if raceEnabled {
			break
		}
		data := []byte(document)
		estimate := EstimateDecodeBytes(data, MaxDecodeBytes)
		for _, options := range []Options{{}, tomlCrateOptions, pythonOptions["poetry.lock"]} {
			runtime.GC()
			var before, after runtime.MemStats
			runtime.ReadMemStats(&before)
			_, refusal, ok := Decode(data, options)
			runtime.ReadMemStats(&after)
			if allocated := after.TotalAlloc - before.TotalAlloc; ok || !refusal.Malformed || allocated > uint64(estimate) {
				t.Errorf("%s, %+v: %+v, %d bytes allocated, estimated %d", label, options, refusal, allocated, estimate)
			}
		}
	}
	large := "#" + strings.Repeat("a", 5_800_000) + "\n[\"" + strings.Repeat(`\e`, 1398101) + "\"]\na = 1\na = 2\n"
	if _, refusal, ok := Decode([]byte(large), Options{}); ok || refusal != (Refusal{Limit: MaxDecodeBytes}) {
		t.Errorf("a duplicate under a 2.8 MB name: %+v, want past MaxDecodeBytes", refusal)
	}
}

// TestKeyWhiteSpaceNotCharged: white space around a dotted key or header is not part of the key
// the decoder builds, so it costs only its bytes in the file.
func TestKeyWhiteSpaceNotCharged(t *testing.T) {
	padding := strings.Repeat(" ", 10000)
	for _, lines := range [][2]string{
		{"a.b.c.d.e.f.g.h = 1\n", padding + "a . b.c.d.e.f.g.h" + padding + "= 1\n"},
		{"[a.b.c.d]\nx = 1\n", "[" + padding + "a.b.c.d" + padding + "]\nx = 1\n"},
		{"t = { a.b.c = 1 }\n", "t = {" + padding + "a.b.c" + padding + "= 1 }\n"},
	} {
		plain := EstimateDecodeBytes([]byte(lines[0]), MaxDecodeBytes)
		padded := EstimateDecodeBytes([]byte(lines[1]), MaxDecodeBytes)
		if want := plain + fileByteCost*(len(lines[1])-len(lines[0])); padded != want {
			t.Errorf("%q: %d, want %d", lines[1][:20], padded, want)
		}
	}
}

// TestEstimateInlineComment: a comment before a key in an inline table costs only its bytes and
// its line, not the key's path cost for every value under the key.
func TestEstimateInlineComment(t *testing.T) {
	comment := "# " + strings.Repeat("c", 32<<10) + "\n"
	values := "a = [" + strings.Repeat("{}, ", 1500) + "] }\n"
	plain := EstimateDecodeBytes([]byte("x = { "+values), MaxDecodeBytes)
	commented := EstimateDecodeBytes([]byte("x = { "+comment+values), MaxDecodeBytes)
	if want := plain + fileByteCost*len(comment) + lineBytes; commented != want {
		t.Errorf("estimate %d with the comment, want %d", commented, want)
	}
}

// TestEstimateBoundsMalformed: a malformed document under the decode estimate allocates at most
// what the estimate allows before the decoder refuses it: long numbers, words and dates the lexer
// collects and parses, and the lines an error's position splits the file into.
func TestEstimateBoundsMalformed(t *testing.T) {
	if raceEnabled {
		t.Skip("the race detector allocates for itself")
	}
	repeat := strings.Repeat
	for name, body := range map[string]string{
		"exponents":                     "x = 1" + repeat("e1", 1_000_000),
		"decimal points":                "x = -" + repeat("1.", 1_000_000),
		"a word":                        "x = " + repeat("a", 2_000_000),
		"a word after true":             "x = true" + repeat("a", 2_000_000),
		"a word of runes":               "x = " + repeat("é", 1_000_000),
		"a word in an array":            "x = [1, " + repeat("a", 2_000_000),
		"a word in a table":             "x = { y = " + repeat("a", 2_000_000),
		"dates":                         "x = " + repeat("2026-01-01T07:32:00Z", 100_000),
		"digits":                        "x = " + repeat("1", 2_000_000),
		"hexadecimal digits":            "x = 0x" + repeat("f", 2_000_000),
		"lines after an error":          "x = nope" + repeat("\n", 2_000_000),
		"lines before an error":         repeat("\n", 2_000_000) + "?",
		"an unclosed multi-line string": "x = \"\"\"" + repeat("a\n", 1_000_000),
		"a date and letters":            "x = 2026-01-02 " + repeat("t", 2_000_000),
		"digits after a dash":           "x = 1- " + repeat("1", 2_000_000),
		"letters after a dash":          "x = 1-" + repeat("t", 2_000_000),
		"spaces in a date":              "x = 2024-01-15" + repeat(" ", 2_000_000) + "07:32:00",
		"an exponent run and a colon":   "x = 1" + repeat("e1", 1_000_000) + ":",
	} {
		data := []byte("version = 1\nrequires-python = \">=3.9\"\n" + body + "\n")
		estimate := EstimateDecodeBytes(data, MaxDecodeBytes)
		refusal, ok, allocated := decodeAllocating(data)
		// A run of dots past the key-dot limit is past a pre-scan limit, and a run of digits is a
		// number past the decoder's range.
		if ok || estimate > MaxDecodeBytes || allocated > uint64(estimate) {
			t.Errorf("%s: %+v, %d bytes allocated, estimated %d", name, refusal, allocated,
				estimate)
		}
	}
}

// randomDocument writes random TOML documents that mix what costs the decoder most: table headers
// and arrays of tables, keys with up to 8 dots, bare and quoted parts from 1 byte to a long length,
// quoted parts of `\e` and tab escapes, nested inline tables, wide arrays of values, of one value,
// of empty inline tables, of empty arrays and of inline tables, and integers, floats, booleans,
// dates and times, and strings with escapes or on many lines.
type randomDocument struct {
	random             *rand.Rand
	built              strings.Builder
	parts, long, width int
	limit              int
	// depth is how deep values nest, 6 or, for nested dotted inline tables, 30.
	depth int
	// flat writes keys of one part of at most 3 bytes and arrays of one value, so values cost
	// more than paths.
	flat bool
}

// part is a key part, unique in the document so no key is defined twice.
func (document *randomDocument) part() string {
	document.parts++
	lengths := []int{1, 3, 8, 30, 200, document.long}
	if document.flat {
		lengths = lengths[:2]
	}
	length, unique := lengths[document.random.Intn(len(lengths))], strconv.Itoa(document.parts)
	switch document.random.Intn(4) {
	case 0:
		return `"` + strings.Repeat(`\e`, length) + unique + `"`
	case 1:
		return `"` + strings.Repeat(`\t`, length) + unique + `"`
	}
	return strings.Repeat("a", length) + unique
}

// scalarValues are values of each kind the decoder reads differently.
var scalarValues = []string{"1", "-9223372036854775808", "0x1f", "1_000", "1.5", "-1.5e-300",
	"1_000.000_1", "inf", "nan", "true", "false", "00:00", "07:32:00.123456789", "2006-01-02",
	"2006-01-02t15:04+00:01", "2006-01-02T15:04:05.999999999-07:00", "2006-01-02 15:04:05",
	"1979-05-27T07:32:00Z", "1979-05-27 07:32:00.999999", `"s\t"`, `"\e\e"`, "'s'", "\"\"\"\nline\nline\n\"\"\"", "'''\nline\n'''"}

func (document *randomDocument) key() string {
	parts := make([]string, 1+document.random.Intn(MaxKeyDots+1))
	if document.flat {
		parts = parts[:1]
	}
	for index := range parts {
		parts[index] = document.part()
	}
	return strings.Join(parts, ".")
}

func (document *randomDocument) full() bool { return document.built.Len() > document.limit }

func (document *randomDocument) value(depth int) {
	choice := document.random.Intn(7)
	if depth > document.depth || document.full() {
		choice = 0
	} else if document.flat {
		choice = document.random.Intn(5)
	}
	switch choice {
	case 0, 1:
		document.built.WriteString(scalarValues[document.random.Intn(len(scalarValues))])
	case 2, 3, 4:
		document.built.WriteString("[")
		element, scalar := document.random.Intn(5), scalarValues[document.random.Intn(len(scalarValues))]
		if document.flat {
			element = 3
		}
		for index := range document.random.Intn(document.width) {
			if document.full() {
				break
			}
			if index > 0 {
				document.built.WriteString(",")
			}
			switch element {
			case 0:
				document.built.WriteString("{}")
			case 1:
				document.built.WriteString("[]")
			case 2:
				document.inline(depth + 1)
			case 3:
				document.built.WriteString(scalar)
			default:
				document.value(depth + 1)
			}
		}
		document.built.WriteString("]")
	default:
		document.inline(depth + 1)
	}
}

func (document *randomDocument) inline(depth int) {
	document.built.WriteString("{")
	for index := range document.random.Intn(4) {
		if document.full() {
			break
		}
		if index > 0 {
			document.built.WriteString(", ")
		}
		document.built.WriteString(document.key() + " = ")
		document.value(depth + 1)
	}
	document.built.WriteString("}")
}

func (document *randomDocument) write(sections, keys int) []byte {
	for range sections {
		switch document.random.Intn(3) {
		case 0:
			document.built.WriteString("[" + document.key() + "]\n")
		case 1:
			document.built.WriteString("[[t" + strconv.Itoa(document.random.Intn(3)) + "]]\n")
		}
		for range 1 + document.random.Intn(keys) {
			if document.full() {
				break
			}
			document.built.WriteString(document.key() + " = ")
			document.value(0)
			document.built.WriteString("\n")
		}
	}
	return []byte(document.built.String())
}

// TestEstimateBoundsTheDecoder: for random documents the decoder reads, what decoding allocates
// is at most what EstimateDecodeBytes estimates.
func TestEstimateBoundsTheDecoder(t *testing.T) {
	if raceEnabled {
		t.Skip("the race detector allocates for itself")
	}
	worst, decoded := 0.0, 0
	for seed := range 400 {
		random := rand.New(rand.NewSource(int64(seed)))
		document := &randomDocument{random: random, long: []int{50, 2000, 1 << 16}[seed%3],
			width: []int{4, 64, 2048}[seed/3%3], limit: 128 << 10, flat: seed%4 == 3, depth: []int{6, 30}[seed/2%2]}
		data := document.write(1+random.Intn(20), 1+random.Intn(30))
		estimate := EstimateDecodeBytes(data, MaxDecodeBytes)
		if estimate > MaxDecodeBytes {
			continue
		}
		refusal, _, allocated := decodeAllocating(data)
		if refusal.Malformed || refusal.NumberUnreadable {
			t.Fatalf("seed %d: the document is not TOML the decoder reads: %+v", seed, refusal)
		}
		if refusal.Limit != 0 {
			continue
		}
		decoded++
		worst = max(worst, float64(allocated)/float64(estimate))
		if allocated > uint64(estimate) {
			t.Errorf("seed %d: %d bytes allocated, estimated %d", seed, allocated, estimate)
		}
	}
	t.Logf("%d documents decoded, at most %.2f of the estimate allocated", decoded, worst)
	// 300 of the 400 decode, so a pre-scan that refuses most of them fails here.
	if decoded < 200 {
		t.Errorf("%d documents decoded, want at least 200", decoded)
	}
}

// TestEstimateRefuses: the reported repeats of a long path above many keys, empty inline tables
// or empty arrays, of dates in an array, of long numbers, words and dates, of lines after an
// error, of digits after a dash, read as a date, and of dotted keys in nested dotted inline
// tables, are refused before they are decoded.
func TestEstimateRefuses(t *testing.T) {
	repeat, number := strings.Repeat, strconv.Itoa
	nestedKeys := func(count int) string {
		keys := make([]string, count)
		for index := range keys {
			keys[index] = "a.a.a.a.a.a.a.a.k" + number(index) + "=1"
		}
		return strings.Join(keys, ",")
	}
	keys := func(count int) string {
		var built strings.Builder
		for index := range count {
			built.WriteString("k" + number(index) + " = 1\n")
		}
		return built.String()
	}
	dotted := ""
	for index := range 25 {
		dotted += "a" + number(index) + ".b.c.d.e.f.g.h.i = {"
	}
	for name, document := range map[string]string{
		"keys under a long table name":   "[" + repeat("a", 1<<16) + "]\n" + keys(2000),
		"empty tables in an array":       "[" + repeat("a", 256<<10) + "]\nx = [" + repeat("{},", 2000) + "]\n",
		"empty tables under dotted keys": "k = { " + dotted + "x = [" + repeat("{},", 20000) + "]" + repeat("}", 25) + " }\n",
		"empty tables, 16 KB name":       "[" + repeat("a", 16384) + "]\nk = [" + repeat("{}, ", 20000) + "]\n",
		"empty tables, 64 KB name":       "[" + repeat("a", 65536) + "]\nk = [" + repeat("{}, ", 10000) + "]\n",
		"empty arrays under a long key":  repeat("k", 1<<16) + " = [" + repeat("[], ", 20000) + "]\n",
		"dates with offsets in an array": "a = [" + repeat("2006-01-02t15:04+00:01,", 148000) + "]\n",
		"exponents":                      "x = 1" + repeat("e1", 3_670_000),
		"a word":                         "x = " + repeat("a", 7_340_032),
		"dates":                          "x = " + repeat("2026-01-01T07:32:00Z", 350_000),
		"lines after an error":           "x = nope\n" + repeat("\n", 8_388_500),
		"lines before an error":          repeat("\n", 8<<20) + "?",
		"digits after a dash":            "x = 1- " + repeat("1", 8_200_000),
		"keys in nested dotted tables": "[a.a.a.a.a.a.a.a.a]\n" + repeat("a.a.a.a.a.a.a.a.a={", 30) +
			nestedKeys(645) + repeat("}", 30) + "\n",
	} {
		_, refusal, _ := Decode([]byte("version = 1\nrequires-python = \">=3.9\"\n"+document),
			Options{})
		if refusal.Limit != MaxDecodeBytes {
			t.Errorf("%s: %+v, want past the decode estimate", name, refusal)
		}
	}
}

// TestEstimateDirectCaller: a direct caller of EstimateDecodeBytes gets the estimate Decode
// computes, which skips a leading byte order mark, so a table header after it is still charged
// for every key under it, and reads a carriage return that is not part of CRLF as a line feed, so
// a comment, a single-line string and a line's key end at one, in place as in the converted file.
func TestEstimateDirectCaller(t *testing.T) {
	var document strings.Builder
	document.WriteString("[" + strings.Repeat("a", 1024) + "]\n")
	for index := range 100 {
		document.WriteString("k" + strconv.Itoa(index) + " = 1\n")
	}
	plain := document.String()
	for name, pair := range map[string][2]string{
		"a byte order mark":     {"\xef\xbb\xbf" + plain, plain},
		"a comment ended by CR": {"# c\r" + plain, "# c\n" + plain},
		"keys split by CR":      {strings.ReplaceAll(plain, "\n", "\r"), plain},
		"a string ended by CR":  {"s = \"x\ry = [1]\n" + plain, "s = \"x\ny = [1]\n" + plain},
		"CRLF and a bare CR":    {"a = 1\r\n\rb = 2\r\n" + plain, "a = 1\r\n\nb = 2\r\n" + plain},
		"a bare CR at the end":  {plain + "c = 1\r", plain + "c = 1\n"},
	} {
		got := EstimateDecodeBytes([]byte(pair[0]), MaxDecodeBytes)
		if want := EstimateDecodeBytes([]byte(pair[1]), MaxDecodeBytes); got != want {
			t.Errorf("%s: estimate %d, want %d", name, got, want)
		}
	}
}
