package tomlscan

import "bytes"

// What the decoder allocates, as EstimateDecodeBytes charges it. Every key, table header, inline
// table and value array makes the decoder build its full path, the parts above it and its own, as
// a new string, sized at 25 bytes a part, up to 32 with the allocator's size classes, and grown as
// it is written (`Key.String`), up to about six times the path's bytes when long parts outgrow
// that size, and up to 24 times for the bytes of a quoted part, which is escaped again, up to three
// times as long for a TOML 1.1 `\e`, and copied. Each also copies the path into slices of 16 bytes
// a part, and makes map entries, maps and slices of a fixed size. A value costs by its kind: a date
// or time is tried against up to seven layouts, each failure an error, a float is split and
// rewritten, and a bare word other than a number is collected rune by rune, four bytes each, and
// named in an error.
const (
	partBytes        = 32
	pathByteCost     = 6
	quotedByteCost   = 24
	sliceBytes       = 64
	escapedByteCost  = 8
	fileByteCost     = 5
	baseBytes        = 16 << 10
	lineBytes        = 32
	headerBytes      = 1000
	keyBytes         = 900
	inlineTableBytes = 700
	arrayBytes       = 200
	elementBytes     = 64
	scalarBytes      = 128
	floatBytes       = 192
	datetimeBytes    = 1024
	valueByteCost    = 16
	wordByteCost     = 48
	floatByteCost    = 80
	// duplicateBuilds is the builds of the costliest path charged once more for the document, for
	// the key or table defined twice the decoder stops at. `setValue` builds that key's path for
	// `isArray`, for `isImplicit` and for the error message (parse.go L635-L651), and `current`
	// builds its context's path for the error's last key (L111, L686-L693), then formats both into
	// strings. Three charged builds of the costliest path, each above what one build costs, cover
	// them, as TestDuplicateKeyReserve measures under a table name of `\e` escapes.
	duplicateBuilds = 3
)

// keyPath is a key path as the decoder's string building costs it: the bytes it allocates to
// build the path once, and its parts.
type keyPath struct{ cost, parts int }

// EstimateDecodeBytes scans a TOML document once, outside strings and comments, and returns an
// upper bound on what BurntSushi/toml v1.6.0 allocates to decode it, or a number above ceiling as
// soon as the bound passes it. It follows the decoder's parser
// (`parser.topLevel`, `valueArray`, `valueInlineTable`, `addContext`, `setValue` and `setType`),
// which builds a path's string each time it records or looks up a key:
//   - a table header with k parts: once for its type and up to four times for each part above
//     it, which it marks as an implied table, looks up and unmarks, so 4k-3 times.
//   - a key with m parts, under the header, inline table or array it is in: the same 4m-3 times.
//   - an inline table or value array directly after its key: four times, once to mark it and
//     three times when the key's value replaces the mark, and once as an element of an array.
//   - a key or table defined twice, which stops the decoder: three more times for the costliest
//     path, once for the document (duplicateBuilds).
//
// Each adds sliceBytes a part for the path's slices and a fixed size for its maps and entries.
// The file is copied about five times as it is read, and split into lines for an error's
// position, a basic string with a backslash, and every multi-line basic string, is rebuilt as its
// escapes are replaced, and each value is charged by its kind (valueBytes). The bound applies to a
// document CheckLimits accepts, as that check bounds the nesting it follows. A table header is a
// `[` or `[[` at the start of a line outside any value.
//
// A carriage return that is not part of CRLF ends a line, as a line feed does and as CheckLimits
// reads it, in place with no copy, so the estimate is the one for the file with each such carriage
// return written as a line feed. One leading UTF-8 byte order mark is skipped, as the decoder reads
// past it (`parser.parse`), so a table header after the mark is at the start of a line.
func EstimateDecodeBytes(data []byte, ceiling int) int {
	return estimateDecodeBytes(bytes.TrimPrefix(data, utf8BOM), ceiling)
}

// estimateDecodeBytes is EstimateDecodeBytes for a document with its byte order mark already
// skipped, as DecodeKeys passes it, so a second mark is scanned as the decoder reads it.
func estimateDecodeBytes(data []byte, ceiling int) int {
	var contexts []keyPath
	// inArray is, for each context, whether it is a value array, whose elements are values, or an
	// inline table, whose entries start with a key.
	var inArray []bool
	var header, lastKey keyPath
	// blank counts the white space outside strings since keyStart or headerStart, which is not
	// part of the key the decoder builds.
	keyStart, dots, quoted, blank := 0, 0, 0, 0
	lines := bytes.Count(data, []byte("\n")) + countBareCR(data)
	total := baseBytes + fileByteCost*len(data) + lineBytes*lines
	lineStart, afterEquals, inHeader, headerStart, valueStart := true, false, false, 0, false
	context := func() keyPath {
		if len(contexts) == 0 {
			return header
		}
		return contexts[len(contexts)-1]
	}
	// path is the cost of the key or header from start to end, with its dots and quoted bytes.
	path := func(start, end int) keyPath {
		bare := max(end-start-quoted-blank, 0)
		return keyPath{pathByteCost*bare + quotedByteCost*quoted +
			partBytes*(dots+1), dots + 1}
	}
	// charge adds a path built times times, and its slices: a key or header of k parts, built
	// 4k-3 times, copies its context into up to three new slices for each implied table
	// (`addImplicitContext`) and three more for itself. peak is the most one build costs.
	peak := 0
	charge := func(at keyPath, times int) {
		total += times*at.cost + sliceBytes*(1+times/4)*at.parts
		peak = max(peak, at.cost)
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
	for index := 0; index < len(data) && total+duplicateBuilds*peak <= ceiling; index++ {
		char := data[index]
		if char == '\r' && lineEnd(data, index) {
			char = '\n'
		}
		switch char {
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
			// A comment is not part of the key the decoder builds, as white space is not.
			start := index
			for index+1 < len(data) && !lineEnd(data, index+1) {
				index++
			}
			blank += index - start + 1
			continue
		case '"', '\'':
			end := skipString(data, index)
			length := min(end+1, len(data)) - index
			quoted += length
			multiline := bytes.HasPrefix(data[index:], []byte(`"""`))
			if char == '"' && (multiline || bytes.IndexByte(data[index:index+length], '\\') >= 0) {
				total += escapedByteCost * length
			}
			if valueStart {
				total += scalarBytes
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
				open(arrayBytes, true)
			}
		case ']':
			if inHeader {
				header, inHeader = path(headerStart, index), false
				total += headerBytes
				charge(header, 4*dots+1)
				if index+1 < len(data) && data[index+1] == ']' {
					index++
				}
			} else {
				closeContext()
			}
		case '{':
			open(inlineTableBytes, false)
			keyStart, dots, quoted, blank = index+1, 0, 0, 0
		case '}':
			closeContext()
		case ',':
			total += elementBytes
			keyStart, dots, quoted, blank = index+1, 0, 0, 0
			afterEquals = false
			valueStart = len(inArray) > 0 && inArray[len(inArray)-1]
		case '.':
			dots++
			afterEquals = false
		case '=':
			own, above := path(keyStart, index+1), context()
			lastKey = keyPath{above.cost + own.cost, above.parts + own.parts}
			total += keyBytes
			charge(lastKey, 4*dots+1)
			afterEquals, valueStart = true, true
		default:
			if valueStart {
				// A bare value: a number, date, time, boolean or a word the decoder refuses. A
				// date or time runs on through spaces, as the lexer reads one (`lexDatetime`).
				end := index
				if isDatetime(data[index:]) {
					for end < len(data) && (data[end] >= '0' && data[end] <= '9' ||
						bytes.IndexByte([]byte("-:Tt .Zz+"), data[end]) >= 0) {
						end++
					}
				}
				for end < len(data) && bytes.IndexByte([]byte(" \t\r\n,]}#"), data[end]) < 0 {
					end++
				}
				total += valueBytes(data[index:end])
				index, valueStart = end-1, false
			}
			afterEquals = false
		}
		lineStart = false
	}
	return total + duplicateBuilds*peak
}

// isDatetime reports whether a bare value is read as a date or time: digits followed by a `-`
// or `:` (`lexNumberOrDate`).
func isDatetime(value []byte) bool {
	digits := 0
	for digits < len(value) && value[digits] >= '0' && value[digits] <= '9' {
		digits++
	}
	return digits > 0 && digits < len(value) && (value[digits] == '-' || value[digits] == ':')
}

// valueBytes returns what the decoder allocates for one bare value, by its kind as the lexer
// reads it: a word starting with a letter, which is `true`, `false`, `inf` or `nan` or an error
// that collects it rune by rune, a date or time, a float, which has a `.`, an exponent or a
// letter, and an integer. The bytes it is charged for are an upper bound on the token the lexer
// reads, as a scan to the next space or delimiter, or through spaces for a date or time.
func valueBytes(token []byte) int {
	first, length := token[0], len(token)
	switch {
	case first >= 'a' && first <= 'z' || first >= 'A' && first <= 'Z' || first >= 0x80:
		return floatBytes + wordByteCost*length
	case isDatetime(token):
		return datetimeBytes + wordByteCost*length
	case bytes.ContainsAny(token, ".eEinaf"):
		return floatBytes + floatByteCost*length
	}
	return scalarBytes + valueByteCost*length
}
