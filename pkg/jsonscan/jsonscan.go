// Package jsonscan reads a JSON document in linear passes over its bytes: DeeperThan bounds its
// nesting before it is decoded, and Members, Elements and Member read an object's keys and an
// array's elements as slices of the document, so a table reads keys exactly as the tool that
// wrote the file does. A key matches only when it is the same bytes, and the last of a repeated
// key is the value kept, as npm's JSON.parse and PHP's json_decode keep it, where Go's
// encoding/json matches a struct field's key case-insensitively. A key with an unpaired UTF-16
// surrogate escape, such as `"\ud800"`, is refused (Key), as Go's encoding/json reads it as U+FFFD
// and so as the same name as `"\ufffd"`, where JSON.parse keeps the two apart and json_decode
// refuses the document.
//
// Every function but DeeperThan expects valid JSON, which the caller checks once for the whole
// file with json.Valid, so the scans only find where each value ends.
//
// No table in this repository calls the package on the branch that adds it. The tables that read
// JSON files switch from their own copies of this code on their own branches.
package jsonscan

import (
	"bytes"
	"encoding/json"
	"unicode/utf8"
)

// DeeperThan reports whether a JSON document nests objects and arrays deeper than limit,
// skipping brackets inside strings. It runs before the document is decoded, so a crafted file
// nested thousands deep is refused in one linear pass that keeps nothing rather than handed to
// the decoder. A tool that refuses a document at a depth, such as json_decode at 512, passes
// one less.
func DeeperThan(data []byte, limit int) bool {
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
			if depth > limit {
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

// Members calls visit with the key and the raw value of each member of the JSON object data, in
// order, until visit returns false, and reports false when data is not an object or has a key that
// Key refuses. Such a member is skipped and the others are visited, so a caller that lists the
// members withholds the object, and Member still finds the last member of a name. A value is a
// slice of data rather than a copy, so a member costs memory only when visit decodes it.
func Members(data []byte, visit func(key string, value []byte) bool) bool {
	index := Space(data, 0)
	if index >= len(data) || data[index] != '{' {
		return false
	}
	read := true
	for index = Space(data, index+1); index < len(data) && data[index] != '}'; {
		keyEnd := Skip(data, index)
		key, ok := Key(data[index:keyEnd])
		start := Space(data, Space(data, keyEnd)+1)
		end := Skip(data, start)
		switch {
		case !ok:
			read = false
		case !visit(key, data[start:end]):
			return read
		}
		index = Space(data, end)
		if index < len(data) && data[index] == ',' {
			index = Space(data, index+1)
		}
	}
	return read
}

// Key decodes a member's key, written with its quotes. A key with no escape and valid UTF-8 is
// its own text, which costs one copy and no decoder, so a file of many short members allocates in
// proportion to its keys. A key with an unpaired UTF-16 surrogate escape is refused: Go's
// encoding/json writes U+FFFD for it (`unquoteBytes`), so `"\ud800"` and `"\ufffd"` would be one
// name, while JSON.parse reads a `\u` escape as one code unit and keeps the two apart, and
// json_decode refuses it as JSON_ERROR_UTF16.
func Key(raw []byte) (string, bool) {
	if len(raw) >= 2 && raw[0] == '"' && raw[len(raw)-1] == '"' &&
		bytes.IndexByte(raw, '\\') < 0 && utf8.Valid(raw) {
		return string(raw[1 : len(raw)-1]), true
	}
	if !surrogatesPaired(raw) {
		return "", false
	}
	// The decoder runs before key is read: the order of a call and a variable in one return
	// statement is not specified.
	var key string
	err := json.Unmarshal(raw, &key)
	return key, err == nil
}

// surrogatesPaired reports whether every `\u` escape of a high surrogate in a JSON string is
// followed by a `\u` escape of a low surrogate, and no low surrogate escape stands alone, which
// are the pairs Go's encoding/json decodes as one rune. Every other escape is skipped whole.
func surrogatesPaired(raw []byte) bool {
	for index := 0; index < len(raw); index++ {
		if raw[index] != '\\' {
			continue
		}
		unit := escapedUnit(raw, index)
		switch {
		case unit >= 0xD800 && unit <= 0xDBFF:
			if low := escapedUnit(raw, index+6); low < 0xDC00 || low > 0xDFFF {
				return false
			}
			index += 11
		case unit >= 0xDC00 && unit <= 0xDFFF:
			return false
		default:
			index++
		}
	}
	return true
}

// escapedUnit returns the code unit of the `\u` escape at index in raw, or -1 when there is none.
func escapedUnit(raw []byte, index int) int {
	if index < 0 || index+6 > len(raw) || raw[index] != '\\' || raw[index+1] != 'u' {
		return -1
	}
	unit := 0
	for _, char := range raw[index+2 : index+6] {
		var digit byte
		switch {
		case char >= '0' && char <= '9':
			digit = char - '0'
		case char >= 'a' && char <= 'f':
			digit = char - 'a' + 10
		case char >= 'A' && char <= 'F':
			digit = char - 'A' + 10
		default:
			return -1
		}
		unit = unit<<4 | int(digit)
	}
	return unit
}

// Elements calls visit with each element of the JSON array data, as Members does for an object's
// members, and reports false when data is not an array.
func Elements(data []byte, visit func(element []byte) bool) bool {
	index := Space(data, 0)
	if index >= len(data) || data[index] != '[' {
		return false
	}
	for index = Space(data, index+1); index < len(data) && data[index] != ']'; {
		end := Skip(data, index)
		if !visit(data[index:end]) {
			return true
		}
		index = Space(data, end)
		if index < len(data) && data[index] == ',' {
			index = Space(data, index+1)
		}
	}
	return true
}

// Member returns the raw value of the last member named key in the JSON object data, as the
// decoder keeps the last of a repeated key, or nil when there is none. A member whose key Key
// refuses is skipped, as JSON.parse reads its name as a string with a lone surrogate, which no key
// in UTF-8 equals.
func Member(data []byte, key string) []byte {
	var found []byte
	Members(data, func(name string, value []byte) bool {
		if name == key {
			found = value
		}
		return true
	})
	return found
}

// Null reports whether a raw JSON value is absent or null, which a decoder leaves as the zero
// value and PHP's isset reads as unset.
func Null(value []byte) bool {
	return value == nil || bytes.Equal(value, []byte("null"))
}

// Space returns the index of the first byte at or after index that is not JSON whitespace.
func Space(data []byte, index int) int {
	for index < len(data) && (data[index] == ' ' || data[index] == '\t' || data[index] == '\n' ||
		data[index] == '\r') {
		index++
	}
	return index
}

// Skip returns the index just past the valid JSON value that starts at index: a string to its
// closing quote, an object or array to its matching bracket, counting brackets outside strings as
// DeeperThan does, and a number or literal to the next delimiter.
func Skip(data []byte, index int) int {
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
			// At depth 0 the bracket closes the container a number or literal is in.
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
