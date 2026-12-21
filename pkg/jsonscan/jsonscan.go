// Package jsonscan reads a JSON document in linear passes over its bytes: DeeperThan bounds its
// nesting before it is decoded, and Members, Elements and Member read an object's keys and an
// array's elements as slices of the document, so a table reads keys exactly as the tool that
// wrote the file does. A key matches only when it is the same bytes, and the last of a repeated
// key is the value kept, as npm's JSON.parse and PHP's json_decode keep it, where Go's
// encoding/json matches a struct field's key case-insensitively.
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
// order, until visit returns false, and reports false when data is not an object or a key does
// not decode. A value is a slice of data rather than a copy, so a member costs memory only when
// visit decodes it.
func Members(data []byte, visit func(key string, value []byte) bool) bool {
	index := Space(data, 0)
	if index >= len(data) || data[index] != '{' {
		return false
	}
	for index = Space(data, index+1); index < len(data) && data[index] != '}'; {
		keyEnd := Skip(data, index)
		key, ok := Key(data[index:keyEnd])
		if !ok {
			return false
		}
		start := Space(data, Space(data, keyEnd)+1)
		end := Skip(data, start)
		if !visit(key, data[start:end]) {
			return true
		}
		index = Space(data, end)
		if index < len(data) && data[index] == ',' {
			index = Space(data, index+1)
		}
	}
	return true
}

// Key decodes a member's key, written with its quotes. A key with no escape and valid UTF-8 is
// its own text, which costs one copy and no decoder, so a file of many short members allocates in
// proportion to its keys.
func Key(raw []byte) (string, bool) {
	if len(raw) >= 2 && raw[0] == '"' && raw[len(raw)-1] == '"' &&
		bytes.IndexByte(raw, '\\') < 0 && utf8.Valid(raw) {
		return string(raw[1 : len(raw)-1]), true
	}
	// The decoder runs before key is read: the order of a call and a variable in one return
	// statement is not specified.
	var key string
	err := json.Unmarshal(raw, &key)
	return key, err == nil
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
// decoder keeps the last of a repeated key, or nil when there is none.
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
