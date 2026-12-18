package rust_packages

import (
	"bytes"
	"errors"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/BurntSushi/toml"
)

// The TOML pre-scan and the bounded decode below are the ones python_project_packages applies to
// uv.lock and poetry.lock, with the same limits, so a Cargo.lock is refused for the same reasons
// and within the same memory bound. BurntSushi/toml builds the whole document and recurses once
// per nesting level with no limit of its own, so each limit is checked in a linear pass before the
// file is decoded.

// maxTOMLValues bounds the keys, key parts, array elements, inline tables and table headers a TOML
// lock file may have before it is decoded. The decoder builds the whole document in memory, at up
// to about 960 bytes of allocation for each of them, and maxTOMLDecodeBytes bounds the rest. A
// Cargo.lock has about ten for each package, so the cap is about 15,000 packages, ten times what
// the largest public Cargo.lock files pin.
const maxTOMLValues = 150000

// maxTOMLDepth bounds the arrays and inline tables a TOML lock file nests, checked before it is
// decoded, because the decoder recurses once per level. Cargo nests two deep.
const maxTOMLDepth = 32

// maxTOMLKeyDots bounds the dots in one key or table header of a TOML lock file, checked before it
// is decoded, because the decoder's allocation for a key grows with the square of its parts. Cargo
// writes at most one.
const maxTOMLKeyDots = 8

// utf8BOM is the UTF-8 byte order mark, which the decoder reads past at the start of a file.
var utf8BOM = []byte{0xEF, 0xBB, 0xBF}

// tomlLimits scans a TOML document once, outside strings and comments, and returns the first limit
// it passes, or 0: maxTOMLDepth when its arrays and inline tables nest deeper, maxTOMLKeyDots when
// a dotted key has more dots, and maxTOMLValues when it has more keys, key parts, array
// separators, inline tables and table headers, counting `=`, `.`, `,`, `[` and `{`. It runs
// before the document is decoded, so a crafted file is refused in one linear pass that keeps
// nothing. The decoder builds a table for each part of a dotted key or table header and walks the
// key's path again for each part, so the dots are both counted and bounded per key. A dot in a
// number or a date counts too, which Cargo does not write outside strings. A multi-line
// string's closing delimiter is the last three quotes of a run of three to five, as TOML allows
// one or two quotes before it, so a bracket after it is counted. A single-line string ends at its
// closing quote or at the end of the line, so a bracket the scan wrongly takes as inside an
// unclosed string is one the decoder refuses anyway.
func tomlLimits(data []byte) int {
	depth, values, keyDots := 0, 0, 0
	for index := 0; index < len(data); index++ {
		char := data[index]
		switch char {
		case '#':
			for index < len(data) && data[index] != '\n' {
				index++
			}
			keyDots = 0
		case '"', '\'':
			index = skipTOMLString(data, index)
		case '[', '{':
			depth++
			values++
			keyDots = 0
			if depth > maxTOMLDepth {
				return maxTOMLDepth
			}
		case ']', '}':
			if depth > 0 {
				depth--
			}
			keyDots = 0
		case '=', ',':
			values++
			keyDots = 0
		case '\n':
			keyDots = 0
		case '.':
			values++
			keyDots++
			if keyDots > maxTOMLKeyDots {
				return maxTOMLKeyDots
			}
		}
		if values > maxTOMLValues {
			return maxTOMLValues
		}
	}
	return 0
}

// maxTOMLDecodeBytes bounds what decoding a TOML lock file may allocate, as tomlDecodeBytes
// estimates it before the file is decoded. The estimate is an upper bound on what BurntSushi/toml
// v1.6.0 allocates, so no file that passes allocates more. A 3.3 MB lock file of about 120,000
// values is estimated at about 112 MiB and allocates about 52 MiB.
const maxTOMLDecodeBytes = 256 << 20

// What the decoder allocates, as tomlDecodeBytes charges it. Every key, table header, inline table
// and value array makes the decoder build its full path, the parts above it and its own, as a new
// string, sized at 25 bytes a part, up to 32 with the allocator's size classes, and grown as it is
// written (`Key.String`), up to about six
// times the path's bytes when long parts outgrow that size, and up to 24 times for the bytes of a
// quoted part, which is escaped again, up to three times as long for a TOML 1.1 `\e`, and copied.
// Each also copies the path into slices of 16 bytes a part, and makes map entries, maps and slices
// of a fixed size. A value costs by its kind: a date or time is tried against up to seven layouts,
// each failure an error, a float is split and rewritten, and a bare word other than a number is
// collected rune by rune, four bytes each, and named in an error.
const (
	tomlPartBytes        = 32
	tomlPathByteCost     = 6
	tomlQuotedByteCost   = 24
	tomlSliceBytes       = 64
	tomlEscapedByteCost  = 8
	tomlFileByteCost     = 5
	tomlBaseBytes        = 16 << 10
	tomlLineBytes        = 32
	tomlHeaderBytes      = 1000
	tomlKeyBytes         = 900
	tomlInlineTableBytes = 700
	tomlArrayBytes       = 200
	tomlElementBytes     = 64
	tomlScalarBytes      = 128
	tomlFloatBytes       = 192
	tomlDatetimeBytes    = 1024
	tomlValueByteCost    = 16
	tomlWordByteCost     = 48
	tomlFloatByteCost    = 80
)

// tomlPath is a key path as the decoder's string building costs it: the bytes it allocates to
// build the path once, and its parts.
type tomlPath struct{ cost, parts int }

// tomlDecodeBytes scans a TOML document once, outside strings and comments, and returns an upper
// bound on what BurntSushi/toml v1.6.0 allocates to decode it, or a number above
// maxTOMLDecodeBytes as soon as the bound passes it. It follows the decoder's parser
// (`parser.topLevel`, `valueArray`, `valueInlineTable`, `addContext`, `setValue` and `setType`),
// which builds a path's string each time it records or looks up a key:
//   - a table header with k parts: once for its type and up to four times for each part above
//     it, which it marks as an implied table, looks up and unmarks, so 4k-3 times.
//   - a key with m parts, under the header, inline table or array it is in: the same 4m-3 times.
//   - an inline table or value array directly after its key: four times, once to mark it and
//     three times when the key's value replaces the mark, and once as an element of an array.
//
// Each adds tomlSliceBytes a part for the path's slices and a fixed size for its maps and entries.
// The file is copied about five times as it is read, and split into lines for an error's
// position, a basic string with a backslash, and every multi-line basic string, is rebuilt as its
// escapes are replaced, and each value is charged by its kind (tomlValueBytes). It runs after
// tomlLimits, which bounds the nesting it follows. A table header is a `[` or `[[` at the start of
// a line outside any value.
func tomlDecodeBytes(data []byte) int {
	var contexts []tomlPath
	// inArray is, for each context, whether it is a value array, whose elements are values, or an
	// inline table, whose entries start with a key.
	var inArray []bool
	var header, lastKey tomlPath
	// blank counts the white space outside strings since keyStart or headerStart, which is not
	// part of the key the decoder builds.
	keyStart, dots, quoted, blank := 0, 0, 0, 0
	lines := bytes.Count(data, []byte("\n"))
	total := tomlBaseBytes + tomlFileByteCost*len(data) + tomlLineBytes*lines
	lineStart, afterEquals, inHeader, headerStart, valueStart := true, false, false, 0, false
	context := func() tomlPath {
		if len(contexts) == 0 {
			return header
		}
		return contexts[len(contexts)-1]
	}
	// path is the cost of the key or header from start to end, with its dots and quoted bytes.
	path := func(start, end int) tomlPath {
		bare := max(end-start-quoted-blank, 0)
		return tomlPath{tomlPathByteCost*bare + tomlQuotedByteCost*quoted +
			tomlPartBytes*(dots+1), dots + 1}
	}
	// charge adds a path built times times, and its slices: a key or header of k parts, built
	// 4k-3 times, copies its context into up to three new slices for each implied table
	// (`addImplicitContext`) and three more for itself.
	charge := func(at tomlPath, times int) {
		total += times*at.cost + tomlSliceBytes*(1+times/4)*at.parts
	}
	// open charges a value array or inline table, built four times directly after its key and
	// once as an element of an array, and makes its path the context of the values inside it.
	open := func(fixed int, array bool) {
		at, times := context(), 1
		if afterEquals {
			at, times = lastKey, 4
		}
		total += fixed
		charge(at, times)
		contexts, inArray = append(contexts, at), append(inArray, array)
		afterEquals, valueStart = false, array
	}
	closeContext := func() {
		if len(contexts) > 0 {
			contexts, inArray = contexts[:len(contexts)-1], inArray[:len(inArray)-1]
		}
		valueStart = false
	}
	for index := 0; index < len(data) && total <= maxTOMLDecodeBytes; index++ {
		switch char := data[index]; char {
		case ' ', '\t', '\r':
			blank++
			continue
		case '\n':
			blank++
			if len(contexts) == 0 {
				keyStart, dots, quoted, blank = index+1, 0, 0, 0
			}
			lineStart, afterEquals = true, false
			continue
		case '#':
			// A comment is charged once as file bytes, and is not part of a key that follows it
			// inside an inline table or array, which the decoder builds without it.
			start := index
			for index+1 < len(data) && data[index+1] != '\n' {
				index++
			}
			blank += index - start + 1
			continue
		case '"', '\'':
			end := skipTOMLString(data, index)
			length := min(end+1, len(data)) - index
			quoted += length
			multiline := bytes.HasPrefix(data[index:], []byte(`"""`))
			if char == '"' && (multiline || bytes.IndexByte(data[index:index+length], '\\') >= 0) {
				total += tomlEscapedByteCost * length
			}
			if valueStart {
				total += tomlScalarBytes
			}
			index, afterEquals, valueStart = end, false, false
		case '[':
			if len(contexts) == 0 && lineStart {
				inHeader = true
				if index+1 < len(data) && data[index+1] == '[' {
					index++
				}
				headerStart, dots, quoted, blank = index+1, 0, 0, 0
			} else {
				open(tomlArrayBytes, true)
			}
		case ']':
			if inHeader {
				header, inHeader = path(headerStart, index), false
				total += tomlHeaderBytes
				charge(header, 4*dots+1)
				if index+1 < len(data) && data[index+1] == ']' {
					index++
				}
			} else {
				closeContext()
			}
		case '{':
			open(tomlInlineTableBytes, false)
			keyStart, dots, quoted, blank = index+1, 0, 0, 0
		case '}':
			closeContext()
		case ',':
			total += tomlElementBytes
			keyStart, dots, quoted, blank = index+1, 0, 0, 0
			afterEquals = false
			valueStart = len(inArray) > 0 && inArray[len(inArray)-1]
		case '.':
			dots++
			afterEquals = false
		case '=':
			own, above := path(keyStart, index+1), context()
			lastKey = tomlPath{above.cost + own.cost, above.parts + own.parts}
			total += tomlKeyBytes
			charge(lastKey, 4*dots+1)
			afterEquals, valueStart = true, true
		default:
			if valueStart {
				// A bare value: a number, date, time, boolean or a word the decoder refuses. A
				// date or time runs on through spaces, as the lexer reads one (`lexDatetime`).
				end := index
				if tomlDatetime(data[index:]) {
					for end < len(data) && (data[end] >= '0' && data[end] <= '9' ||
						bytes.IndexByte([]byte("-:Tt .Zz+"), data[end]) >= 0) {
						end++
					}
				}
				for end < len(data) && bytes.IndexByte([]byte(" \t\r\n,]}#"), data[end]) < 0 {
					end++
				}
				total += tomlValueBytes(data[index:end])
				index, valueStart = end-1, false
			}
			afterEquals = false
		}
		lineStart = false
	}
	return total
}

// tomlDatetime reports whether a bare value is read as a date or time: digits followed by a `-`
// or `:` (`lexNumberOrDate`).
func tomlDatetime(value []byte) bool {
	digits := 0
	for digits < len(value) && value[digits] >= '0' && value[digits] <= '9' {
		digits++
	}
	return digits > 0 && digits < len(value) && (value[digits] == '-' || value[digits] == ':')
}

// tomlValueBytes returns what the decoder allocates for one bare value, by its kind as the lexer
// reads it: a word starting with a letter, which is `true`, `false`, `inf` or `nan` or an error
// that collects it rune by rune, a date or time, a float, which has a `.`, an exponent or a
// letter, and an integer. The bytes it is charged for are an upper bound on the token the lexer
// reads, as a scan to the next space or delimiter, or through spaces for a date or time.
func tomlValueBytes(token []byte) int {
	first, length := token[0], len(token)
	switch {
	case first >= 'a' && first <= 'z' || first >= 'A' && first <= 'Z' || first >= 0x80:
		return tomlFloatBytes + tomlWordByteCost*length
	case tomlDatetime(token):
		return tomlDatetimeBytes + tomlWordByteCost*length
	case bytes.ContainsAny(token, ".eEinaf"):
		return tomlFloatBytes + tomlFloatByteCost*length
	}
	return tomlScalarBytes + tomlValueByteCost*length
}

// skipTOMLString returns the index of the last byte of the string that starts at index: a basic
// string, with backslash escapes, or a literal string, each single-line or multi-line.
func skipTOMLString(data []byte, index int) int {
	quote := data[index]
	escapes := quote == '"'
	if index+2 < len(data) && data[index+1] == quote && data[index+2] == quote {
		for position := index + 3; position < len(data); position++ {
			if escapes && data[position] == '\\' {
				position++
				continue
			}
			if data[position] != quote {
				continue
			}
			run := 0
			for position+run < len(data) && data[position+run] == quote {
				run++
			}
			if run >= 3 {
				return position + run - 1
			}
			position += run - 1
		}
		return len(data)
	}
	for position := index + 1; position < len(data); position++ {
		switch data[position] {
		case '\\':
			if escapes {
				position++
			}
		case quote, '\n':
			return position
		}
	}
	return len(data)
}

// decodeTOML checks a TOML lock file's nesting, value count and estimated decode allocation and
// decodes it into a generic document, or returns the result that refuses it: not TOML, or a
// key or table defined twice as tomlRedefinition finds it, is malformed, with the line of the
// first syntax error or of that key, a number past the decoder's range is
// NumberUnreadable, and a file past a pre-scan limit or the estimate is TooManyValues.
func decodeTOML(data []byte) (map[string]any, parseResult, bool) {
	// Cargo reads the file as UTF-8 (`read_to_string` in `load_pkg_lockfile`) and refuses other
	// bytes, which a UTF-16 byte order mark is. The decoder reads past a leading UTF-8 mark
	// (`parser.parse`), as the toml crate Cargo uses does, so the scans start where it does, and a
	// table header after the mark is at the start of a line.
	if !utf8.Valid(data) {
		return nil, parseResult{Malformed: true}, false
	}
	scanned := bytes.TrimPrefix(data, utf8BOM)
	// The toml crate skips one mark (`Lexer::new` in toml_parser) and reads a second one as a bare
	// key, which it refuses, as a key is only letters, digits, `-` and `_`. The decoder would skip
	// the second mark too, so a file that starts with two is malformed before it is decoded.
	if bytes.HasPrefix(scanned, utf8BOM) {
		return nil, parseResult{Malformed: true, ErrorLine: 1}, false
	}
	// A file past a limit may still be one the tool reads, so it is never called malformed.
	if limit := tomlLimits(scanned); limit != 0 {
		return nil, parseResult{TooManyValues: true, ValueLimit: limit}, false
	}
	if tomlDecodeBytes(scanned) > maxTOMLDecodeBytes {
		return nil, parseResult{TooManyValues: true, ValueLimit: maxTOMLDecodeBytes}, false
	}
	// The decoder refuses a leap second, `:60`, that toml_datetime takes, so it reads a copy where
	// such a value has seconds 59. The mark, if any, is left off, as the decoder skips it.
	var document map[string]any
	if _, err := toml.Decode(string(tomlLeapSeconds(scanned)), &document); err != nil {
		result := parseResult{Malformed: true}
		var parseErr toml.ParseError
		if errors.As(err, &parseErr) {
			result.ErrorLine = parseErr.Position.Line
			// The decoder stops at the first error, so the file up to the number is TOML.
			if strings.HasSuffix(parseErr.Message, " is out of range for int64") ||
				strings.HasSuffix(parseErr.Message, " is out of range for float64") {
				result.Malformed, result.NumberUnreadable = false, true
			}
		}
		return nil, result, false
	}
	// The decoder accepts some keys and tables defined twice that the toml crate Cargo uses
	// refuses, so a decoded document is checked for them before it is taken as one Cargo reads.
	if line, refused := tomlRedefinition(scanned); refused {
		return nil, parseResult{Malformed: true, ErrorLine: line}, false
	}
	return document, parseResult{}, true
}

// isArray reports whether a TOML value is an array, written inline or as `[[name]]` sections.
// Where Cargo deserializes a derived struct, which a TOML table normally gives, the toml crate
// Cargo 0.101.0 uses, 1.1.5, hands an array to the struct's derived visit_seq
// (ArrayDeserializer::deserialize_struct in crates/toml/src/de/deserializer/array.rs), which reads
// the fields by position. Whether Cargo accepts one depends on each struct's fields, so this table
// reads such an array as undecided rather than refused.
func isArray(value any) bool {
	switch value.(type) {
	case []any, []map[string]any:
		return true
	}
	return false
}

// isDatetime reports whether a TOML value is a date, a time or both, which the decoder gives as a
// time.Time. The toml crate Cargo 0.101.0 uses, 1.1.5, hands one to the visitor's visit_map
// (ValueDeserializer::deserialize_any in crates/toml/src/de/deserializer/value.rs) as a map of one
// key, `$__toml_private_datetime`, to the value as a string (toml_datetime's DatetimeDeserializer).
// A map of strings, such as the lock file's `[metadata]`, reads that one entry, and a derived
// struct ignores the key and takes each field's default, so where Cargo deserializes a struct a
// date or time is not refused.
func isDatetime(value any) bool {
	_, isTime := value.(time.Time)
	return isTime
}

// structList returns the tables of a TOML array whose elements Cargo deserializes as derived
// structs, and counts the elements that are arrays, which isArray says are undecided. It reports
// false when the value is not an array or has an element that is neither. An absent value is an
// empty list.
func structList(value any) (tables []map[string]any, arrays int, ok bool) {
	switch typed := value.(type) {
	case nil:
		return nil, 0, true
	case []map[string]any:
		return typed, 0, true
	case []any:
		tables = make([]map[string]any, 0, len(typed))
		for _, element := range typed {
			if table, isTable := element.(map[string]any); isTable {
				tables = append(tables, table)
				continue
			}
			if !isArray(element) {
				return nil, 0, false
			}
			arrays++
		}
		return tables, arrays, true
	}
	return nil, 0, false
}

// stringList returns a TOML array of strings, and reports whether it is one. An absent value is
// an empty list.
func stringList(value any) ([]string, bool) {
	switch typed := value.(type) {
	case nil:
		return nil, true
	case []any:
		values := make([]string, 0, len(typed))
		for _, element := range typed {
			text, ok := element.(string)
			if !ok {
				return nil, false
			}
			values = append(values, text)
		}
		return values, true
	}
	return nil, false
}

// optionalString returns a value that is a string or absent, and reports whether it is one.
func optionalString(value any) (string, bool) {
	if value == nil {
		return "", true
	}
	text, ok := value.(string)
	return text, ok
}
