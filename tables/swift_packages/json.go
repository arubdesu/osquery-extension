package swift_packages

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"regexp"
	"unicode/utf8"
)

// SwiftPM reads Package.resolved and workspace-state.json with Foundation's JSONDecoder
// (JSONDecoder.makeWithDefaults in Sources/Basics/JSON+Extensions.swift at swift-6.4.4-RELEASE),
// which matches a key exactly, ignores a key it does not decode, refuses a value of another type,
// and refuses null for a value that is not optional. This file reads the narrow form both files
// are written in: valid UTF-8 JSON with no byte order mark, no key repeated in any object, and
// integers written as decimal digits. A document outside that form, which Foundation may read
// differently from this reader, is not read.

// maxJSONDepth bounds the objects and arrays a file nests, checked before anything else. SwiftPM
// writes a workspace state 6 deep, an edited dependency's basedOn adding 3, and a
// Package.resolved 5 deep.
const maxJSONDepth = 16

// The ways a document or a value leaves what this table reads.
var (
	// errMalformed is a document SwiftPM certainly refuses: not JSON, or a value of a type or form
	// its decoder or the code after it refuses.
	errMalformed = errors.New("a file SwiftPM refuses")
	// errUnsupported is a document outside the narrow form this table reads, which SwiftPM may
	// read differently.
	errUnsupported = errors.New("a form this table does not read")
)

// integerRe is a JSON integer as SwiftPM's encoder writes one.
var integerRe = regexp.MustCompile(`^(0|-?[1-9][0-9]{0,8})$`)

// checkDocument checks that data is a JSON document in the narrow form, in one pass that keeps
// only the keys of the objects it is inside: errMalformed for one that is not JSON in a way
// Foundation's scanner refuses, and errUnsupported for a byte order mark, a NUL in the first four
// bytes, invalid UTF-8, nesting past maxJSONDepth, other JSON Go refuses (a trailing comma, or an
// invalid number or string in a member SwiftPM ignores), an unpaired surrogate escape or a key
// repeated in an object. Foundation reads a document whose first four bytes have a NUL as UTF-16 or UTF-32
// (JSONDecoder.withUTF8Representation in Sources/FoundationEssentials/JSON/JSONDecoder.swift in
// swift-foundation at swift-6.4.4-RELEASE), which is ASCII and valid UTF-8 to Go when its
// characters are ASCII.
func checkDocument(data []byte) error {
	if bytes.HasPrefix(data, []byte("\xef\xbb\xbf")) || bytes.IndexByte(data[:min(len(data), 4)], 0) >= 0 ||
		!utf8.Valid(data) {
		return errUnsupported
	}
	if tooDeep(data) {
		return errUnsupported
	}
	if !json.Valid(data) {
		if certainlyRefused(data) {
			return errMalformed
		}
		return errUnsupported
	}
	if unpairedSurrogate(data) {
		return errUnsupported
	}
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.UseNumber()
	// keys has the keys seen in each object the decoder is inside, nil for an array, and
	// expectKey whether the next string in the innermost object is a key.
	var keys []map[string]struct{}
	expectKey := false
	for {
		token, err := decoder.Token()
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			return errMalformed
		}
		inObject := len(keys) > 0 && keys[len(keys)-1] != nil
		switch value := token.(type) {
		case json.Delim:
			switch value {
			case '{':
				keys = append(keys, map[string]struct{}{})
				expectKey = true
				continue
			case '[':
				keys = append(keys, nil)
			default:
				keys = keys[:len(keys)-1]
			}
		case string:
			if inObject && expectKey {
				if _, seen := keys[len(keys)-1][value]; seen {
					return errUnsupported
				}
				keys[len(keys)-1][value] = struct{}{}
				expectKey = false
				continue
			}
		}
		// A value just ended, so the next string in an object is a key.
		expectKey = len(keys) > 0 && keys[len(keys)-1] != nil
	}
}

// tooDeep reports whether a JSON document nests objects and arrays deeper than maxJSONDepth,
// skipping brackets inside strings, so a crafted file nested thousands deep is refused in one
// linear pass rather than handed to the decoder.
func tooDeep(data []byte) bool {
	depth, inString, escaped := 0, false, false
	for _, char := range data {
		switch {
		case escaped:
			escaped = false
		case inString:
			switch char {
			case '\\':
				escaped = true
			case '"':
				inString = false
			}
		case char == '"':
			inString = true
		case char == '{' || char == '[':
			depth++
			if depth > maxJSONDepth {
				return true
			}
		case char == '}' || char == ']':
			if depth > 0 {
				depth--
			}
		}
	}
	return false
}

// certainlyRefused reports whether a document that is not valid JSON is one Foundation's
// JSONScanner (Sources/FoundationEssentials/JSON/JSONScanner.swift in swift-foundation at
// swift-6.4.4-RELEASE) refuses whatever the decoder reads from it: nothing but white space, a
// string with no closing quote, a `\u` with fewer than four bytes or a quote among them before the
// end (skipUnicodeHexSequence), a closing bracket that does not match the open one, a bracket left
// open, a byte outside a string that starts no token the scanner reads, or anything but white space
// after the top-level value (scan). The scanner skips strings and numbers without checking their
// characters (skipUTF8StringTillNextUnescapedQuote and skipNumber), checks them only as the decoder
// reads a value, and reads one trailing comma in an array or object, so any other document Go
// refuses may be one SwiftPM reads, its invalid part in a member it ignores.
func certainlyRefused(data []byte) bool {
	var open []byte
	started, closed := false, false
	for index := 0; index < len(data); index++ {
		char := data[index]
		switch {
		case char == ' ' || char == '\t' || char == '\n' || char == '\r':
			continue
		case closed:
			return true
		case char == '"':
			for index++; index < len(data) && data[index] != '"'; index++ {
				if data[index] != '\\' {
					continue
				}
				index++
				if index < len(data) && data[index] == 'u' {
					if index+4 >= len(data) || bytes.IndexByte(data[index+1:index+5], '"') >= 0 {
						return true
					}
					index += 4
				}
			}
			if index >= len(data) {
				return true
			}
		case char == '{' || char == '[':
			open = append(open, char)
		case char == '}' || char == ']':
			// `{` and `[` are two bytes below `}` and `]` in ASCII.
			if len(open) == 0 || open[len(open)-1] != char-2 {
				return true
			}
			open = open[:len(open)-1]
		case !bytes.ContainsRune([]byte(":,-+.eE0123456789truefalsn"), rune(char)):
			return true
		}
		started = true
		closed = len(open) == 0 && (char == '}' || char == ']')
	}
	return !started || len(open) > 0
}

// unpairedSurrogate reports whether a valid JSON document has a \u escape of a UTF-16 surrogate
// that is not a high surrogate followed by an escaped low surrogate. Go reads one as U+FFFD, and
// Foundation's JSONScanner (parseUnicodeSequence in
// Sources/FoundationEssentials/JSON/JSONScanner.swift in swift-foundation at swift-6.4.4-RELEASE)
// refuses one in a string it decodes.
func unpairedSurrogate(data []byte) bool {
	inString := false
	for index := 0; index < len(data); index++ {
		char := data[index]
		if !inString {
			inString = char == '"'
			continue
		}
		switch char {
		case '"':
			inString = false
		case '\\':
			unit, isUnicode := escapedUnit(data, index)
			switch {
			case !isUnicode:
				index++
			case unit >= 0xd800 && unit <= 0xdbff:
				low, isLow := escapedUnit(data, index+6)
				if !isLow || low < 0xdc00 || low > 0xdfff {
					return true
				}
				index += 11
			case unit >= 0xdc00 && unit <= 0xdfff:
				return true
			default:
				index += 5
			}
		}
	}
	return false
}

// escapedUnit reads the UTF-16 code unit of a \uXXXX escape starting at index, and reports false
// when there is none there.
func escapedUnit(data []byte, index int) (uint16, bool) {
	if index+6 > len(data) || data[index] != '\\' || data[index+1] != 'u' {
		return 0, false
	}
	var unit uint16
	for _, char := range data[index+2 : index+6] {
		var digit byte
		switch {
		case char >= '0' && char <= '9':
			digit = char - '0'
		case char >= 'a' && char <= 'f':
			digit = char - 'a' + 10
		case char >= 'A' && char <= 'F':
			digit = char - 'A' + 10
		default:
			return 0, false
		}
		unit = unit<<4 | uint16(digit)
	}
	return unit, true
}

// object is the members of one JSON object, each a slice of the document rather than a copy.
// The document passed checkDocument, so no key repeats.
type object map[string][]byte

// objectOf returns the members of the JSON object raw, and reports false when raw is not an
// object.
func objectOf(raw []byte) (object, bool) {
	index := space(raw, 0)
	if index >= len(raw) || raw[index] != '{' {
		return nil, false
	}
	members := object{}
	for index = space(raw, index+1); index < len(raw) && raw[index] != '}'; {
		keyEnd := skip(raw, index)
		var key string
		if json.Unmarshal(raw[index:keyEnd], &key) != nil {
			return nil, false
		}
		start := space(raw, space(raw, keyEnd)+1)
		end := skip(raw, start)
		members[key] = raw[start:end]
		index = space(raw, end)
		if index < len(raw) && raw[index] == ',' {
			index = space(raw, index+1)
		}
	}
	return members, true
}

// elements calls visit with each element of the JSON array raw until visit returns false, and
// reports false when raw is not an array.
func elements(raw []byte, visit func(element []byte) bool) bool {
	index := space(raw, 0)
	if index >= len(raw) || raw[index] != '[' {
		return false
	}
	for index = space(raw, index+1); index < len(raw) && raw[index] != ']'; {
		end := skip(raw, index)
		if !visit(raw[index:end]) {
			return true
		}
		index = space(raw, end)
		if index < len(raw) && raw[index] == ',' {
			index = space(raw, index+1)
		}
	}
	return true
}

// space returns the index of the first byte at or after index that is not JSON white space.
func space(data []byte, index int) int {
	for index < len(data) && (data[index] == ' ' || data[index] == '\t' || data[index] == '\n' ||
		data[index] == '\r') {
		index++
	}
	return index
}

// skip returns the index just past the valid JSON value that starts at index: a string to its
// closing quote, an object or array to its matching bracket, counting brackets outside strings,
// and a number or literal to the next delimiter.
func skip(data []byte, index int) int {
	depth, inString, escaped := 0, false, false
	for position := index; position < len(data); position++ {
		char := data[position]
		switch {
		case escaped:
			escaped = false
		case inString:
			switch char {
			case '\\':
				escaped = true
			case '"':
				inString = false
				if depth == 0 {
					return position + 1
				}
			}
		case char == '"':
			inString = true
		case char == '{' || char == '[':
			depth++
		case char == '}' || char == ']':
			if depth == 0 {
				return position
			}
			depth--
			if depth == 0 {
				return position + 1
			}
		case depth == 0 && (char == ',' || char == ' ' || char == '\t' || char == '\n' ||
			char == '\r'):
			return position
		}
	}
	return len(data)
}

// isNull reports whether a raw member is absent or null.
func isNull(raw []byte) bool {
	return raw == nil || string(raw) == "null"
}

// requiredString decodes a member the decoder reads as a String that is not optional: absent,
// null or another type is errMalformed.
func requiredString(members object, key string) (string, error) {
	raw := members[key]
	if isNull(raw) || raw[0] != '"' {
		return "", errMalformed
	}
	var value string
	if json.Unmarshal(raw, &value) != nil {
		return "", errMalformed
	}
	return value, nil
}

// optionalString decodes a member the decoder reads as a String that is optional: absent or null
// is not present, and another type is errMalformed.
func optionalString(members object, key string) (value string, present bool, err error) {
	if isNull(members[key]) {
		return "", false, nil
	}
	value, err = requiredString(members, key)
	return value, err == nil, err
}

// requiredObject returns a member the decoder reads as a keyed container that is not optional.
func requiredObject(members object, key string) (object, error) {
	value, ok := objectOf(members[key])
	if !ok {
		return nil, errMalformed
	}
	return value, nil
}

// fileVersion reads the top-level version both files start with, as SwiftPM's Version reader
// does: an Int that is not optional. A number the decoder may read as another Int, such as 2.0
// or 2e0, is errUnsupported.
func fileVersion(top object) (int, error) {
	raw := top["version"]
	switch {
	case isNull(raw), raw[0] == '"', raw[0] == '{', raw[0] == '[', raw[0] == 't', raw[0] == 'f':
		return 0, errMalformed
	case !integerRe.Match(raw):
		return 0, errUnsupported
	}
	version := 0
	if json.Unmarshal(raw, &version) != nil {
		return 0, errUnsupported
	}
	return version, nil
}
