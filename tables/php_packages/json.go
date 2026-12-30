package php_packages

import (
	"bytes"
	"encoding/json"
	"math"
	"strconv"
	"unicode/utf8"

	"github.com/macadmins/osquery-extension/pkg/jsonscan"
)

// maxJSONDepth is PHP's json_decode default depth. The parser starts at depth 1 and refuses to
// open an array or object once the depth has reached it (php_json_parser_init_ex and
// PHP_JSON_DEPTH_INC in ext/json/json_parser.y at php-8.4.29), so 511 nested arrays and objects
// decode and 512 fail with JSON_ERROR_DEPTH. Composer's JsonFile::parseJson then returns null for
// the file, which no reader of a lock file or install record accepts.
const maxJSONDepth = 512

// phpJSONValid reports whether json_decode decodes data, as Composer 2.11.4's
// JsonFile::parseJson calls it: valid JSON (RFC 8259, which Go's json.Valid checks), valid UTF-8,
// which Go's json.Valid does not check inside a string and json_decode refuses with
// JSON_ERROR_UTF8, no unpaired UTF-16 surrogate escape, which json_decode refuses with
// JSON_ERROR_UTF16 and Go reads as U+FFFD, and fewer than maxJSONDepth nested arrays and objects:
// json_decode refuses a document at 512, so jsonscan.DeeperThan gets maxJSONDepth-1. Each check is
// one linear pass that keeps nothing. Every caller then reads the document's members with
// jsonscan, which matches a key only when it is the same bytes and keeps the last of a repeated
// key, as json_decode does, where Go's encoding/json matches a struct field's key
// case-insensitively.
func phpJSONValid(data []byte) bool {
	return utf8.Valid(data) && !jsonscan.DeeperThan(data, maxJSONDepth-1) && json.Valid(data) &&
		surrogatesPaired(data)
}

// surrogatesPaired reports whether every \u escape in a high surrogate's range is followed by
// one in a low surrogate's range, and no low surrogate escape stands alone. data is valid JSON,
// so a backslash outside a string does not occur.
func surrogatesPaired(data []byte) bool {
	pendingHigh := false
	for index := 0; index < len(data); index++ {
		if data[index] != '\\' {
			if pendingHigh {
				return false
			}
			continue
		}
		if index+1 >= len(data) {
			return !pendingHigh
		}
		if data[index+1] != 'u' || index+5 >= len(data) {
			if pendingHigh {
				return false
			}
			index++
			continue
		}
		unit, ok := hexUnit(data[index+2 : index+6])
		index += 5
		if !ok {
			return false
		}
		switch {
		case unit >= 0xD800 && unit <= 0xDBFF:
			if pendingHigh {
				return false
			}
			pendingHigh = true
		case unit >= 0xDC00 && unit <= 0xDFFF:
			if !pendingHigh {
				return false
			}
			pendingHigh = false
		default:
			if pendingHigh {
				return false
			}
		}
	}
	return !pendingHigh
}

// hexUnit decodes four hexadecimal digits.
func hexUnit(digits []byte) (uint16, bool) {
	var unit uint16
	for _, digit := range digits {
		unit <<= 4
		switch {
		case digit >= '0' && digit <= '9':
			unit |= uint16(digit - '0')
		case digit >= 'a' && digit <= 'f':
			unit |= uint16(digit-'a') + 10
		case digit >= 'A' && digit <= 'F':
			unit |= uint16(digit-'A') + 10
		default:
			return 0, false
		}
	}
	return unit, true
}

// jsonNULKey reports whether any object key in the JSON document data, at any depth, starts with
// the NUL character. json_decode refuses such a key when it decodes objects as objects
// (PHP_JSON_ERROR_INVALID_PROPERTY_NAME, ext/json/json_parser.y:269 at php-8.4.29), and accepts it
// in an associative array. data must be valid JSON, where a NUL in a string is the escape
// `\u0000`, so a key that starts with it is a string that starts with that escape and is followed
// by a colon.
func jsonNULKey(data []byte) bool {
	for index := 0; index < len(data); index++ {
		if data[index] != '"' {
			continue
		}
		nul := bytes.HasPrefix(data[index+1:], []byte(`\u0000`))
		end := jsonscan.Skip(data, index)
		if nul {
			if next := jsonscan.Space(data, end); next < len(data) && data[next] == ':' {
				return true
			}
		}
		index = end - 1
	}
	return false
}

// jsonInfinite reports whether a number json_decode keeps in the JSON document data, at any
// depth, is one it makes an infinite float, such as `1e400`, as zend_strtod rounds an overflow to
// infinity. json_encode refuses infinity, so JsonFile::validateJsonSchema's json_encode and
// json_decode round trip of the decoded document gives null, which the schema check refuses
// (JsonFile.php:258-262 at composer/composer 2.11.4). A number a later repeated key replaces is not
// in the decoded document, so it does not count. data must be valid JSON. A document with an
// infinite number anywhere is walked again along the values json_decode keeps, with the bytes it
// looks at bounded to a few times the document's size, and past that the number is taken as kept.
func jsonInfinite(data []byte) bool {
	if !anyInfinite(data) {
		return false
	}
	budget := 4*len(data) + 64
	infinite, decided := retainedInfinite(data[jsonscan.Space(data, 0):], &budget)
	return infinite || !decided
}

// anyInfinite reports whether any number in data, at any depth, is one json_decode makes
// infinite, a repeated key's earlier value included.
func anyInfinite(data []byte) bool {
	for index := 0; index < len(data); index++ {
		char := data[index]
		switch {
		case char == '"':
			index = jsonscan.Skip(data, index) - 1
		case char == '-' || char >= '0' && char <= '9':
			end := index
			for end < len(data) && bytes.IndexByte([]byte("+-.eE0123456789"), data[end]) >= 0 {
				end++
			}
			value, err := strconv.ParseFloat(string(data[index:end]), 64)
			if err != nil && math.IsInf(value, 0) {
				return true
			}
			index = end - 1
		}
	}
	return false
}

// maxInfiniteMembers bounds the members of one object retainedInfinite keeps track of because
// their values have an infinite number. Past it the object is undecided.
const maxInfiniteMembers = 1024

// retainedInfinite reports whether value, a JSON value, has an infinite number among the values
// json_decode keeps: each element of a list and the last value of each key of an object. decided
// is false when the walk looked at more bytes than budget allows, or an object has more than
// maxInfiniteMembers members with an infinite number. Elements are walked as they are found, and
// only an object's members with an infinite number are kept, so the storage does not grow with
// the number of elements or members.
func retainedInfinite(value []byte, budget *int) (infinite, decided bool) {
	if *budget -= len(value); *budget < 0 {
		return false, false
	}
	if len(value) == 0 {
		return false, true
	}
	switch value[0] {
	case '[':
		decided = true
		jsonscan.Elements(value, func(element []byte) bool {
			infinite, decided = retainedInfinite(element, budget)
			return !infinite && decided
		})
		return infinite, decided
	case '{':
		return retainedInfiniteMember(value, budget)
	default:
		return anyInfinite(value), true
	}
}

// retainedInfiniteMember is retainedInfinite for an object: the members whose values have an
// infinite number are found, the last of each key, those a later member with the same key
// replaces are set aside, and the rest are walked.
func retainedInfiniteMember(value []byte, budget *int) (infinite, decided bool) {
	type candidate struct {
		value    []byte
		position int
	}
	var candidates []candidate
	lastOf := map[string]int{}
	position, overflow := 0, false
	jsonscan.Members(value, func(key string, member []byte) bool {
		position++
		if !anyInfinite(member) {
			return true
		}
		if index, seen := lastOf[key]; seen {
			candidates[index] = candidate{member, position}
			return true
		}
		if len(lastOf) >= maxInfiniteMembers {
			overflow = true
			return false
		}
		lastOf[key] = len(candidates)
		candidates = append(candidates, candidate{member, position})
		return true
	})
	if overflow {
		return false, false
	}
	if len(candidates) == 0 {
		return false, true
	}
	if *budget -= len(value); *budget < 0 {
		return false, false
	}
	// A key's last member decides its value, so its last infinite member is kept only when no
	// member after it has its key.
	replaced := make([]bool, len(candidates))
	position = 0
	jsonscan.Members(value, func(key string, _ []byte) bool {
		position++
		if index, found := lastOf[key]; found && position > candidates[index].position {
			replaced[index] = true
		}
		return true
	})
	for index, member := range candidates {
		if replaced[index] {
			continue
		}
		if infinite, decided = retainedInfinite(member.value, budget); infinite || !decided {
			return infinite, decided
		}
	}
	return false, true
}

// jsonIsString reports whether a raw value is a JSON string, which json_decode makes a PHP string.
func jsonIsString(raw []byte) bool { return len(raw) > 0 && raw[0] == '"' }

// jsonString decodes a raw value that is a JSON string, and reports false for any other value.
func jsonString(raw []byte) (string, bool) {
	if len(raw) == 0 || raw[0] != '"' {
		return "", false
	}
	if bytes.IndexByte(raw, '\\') < 0 {
		return string(raw[1 : len(raw)-1]), true
	}
	var text string
	if err := json.Unmarshal(raw, &text); err != nil {
		return "", false
	}
	return text, true
}

// jsonText returns the characters of a raw value that is a JSON string, read in place when it has
// no escape and decoded otherwise, and reports false for any other value.
func jsonText(raw []byte) ([]byte, bool) {
	if !jsonIsString(raw) {
		return nil, false
	}
	if bytes.IndexByte(raw, '\\') < 0 {
		return raw[1 : len(raw)-1], true
	}
	text, ok := jsonString(raw)
	return []byte(text), ok
}

// phpArray is a JSON value json_decode turns into a PHP array: an object or an array. Its members
// are visited in order with their keys, an array's keys being empty.
func phpArray(raw []byte) bool {
	return len(raw) > 0 && (raw[0] == '{' || raw[0] == '[')
}

// phpEmptyArray reports whether a value is an empty object or array, which json_decode turns
// into the same empty PHP array.
func phpEmptyArray(raw []byte) bool {
	if !phpArray(raw) {
		return false
	}
	return jsonscan.Space(raw, 1) == len(raw)-1
}

// phpValues calls visit with each value of a PHP array, in order: an array's elements or an
// object's member values. Repeated object keys are visited once, at the first key's position with
// the last value, as json_decode stores them. At most limit object members are visited, and
// visit stops the walk by returning false. It reports false when raw is neither.
func phpValues(raw []byte, limit int, visit func(value []byte) bool) bool {
	if len(raw) > 0 && raw[0] == '[' {
		return jsonscan.Elements(raw, visit)
	}
	members, _, ok := orderedMembers(raw, limit)
	if !ok {
		return false
	}
	for _, entry := range members {
		if !visit(entry.value) {
			break
		}
	}
	return true
}

// member is one key of a decoded object with its value.
type member struct {
	key   string
	value []byte
}

// orderedMembers returns an object's members as json_decode stores them in a PHP array: in the
// order each key first appears, with the value of its last occurrence. It keeps at most limit
// keys, and reports exceeded when the object has more, so a crafted object cannot grow the map
// past the limit. The walk goes on past the limit, so a kept key repeated after it still takes
// its last value.
func orderedMembers(raw []byte, limit int) (members []member, exceeded, ok bool) {
	position := map[string]int{}
	ok = jsonscan.Members(raw, func(key string, value []byte) bool {
		if index, seen := position[key]; seen {
			members[index].value = value
			return true
		}
		if len(members) >= limit {
			exceeded = true
			return true
		}
		position[key] = len(members)
		members = append(members, member{key: key, value: value})
		return true
	})
	return members, exceeded, ok
}

// maxFailingKeys bounds the keys phpValuesAll tracks in one object whose value fails the check, so
// a crafted object cannot grow its map.
const maxFailingKeys = 64

// phpValuesAll reports whether check passes for every value of a JSON list or object as
// json_decode stores it, the last value of a repeated object key. decided is false when an object
// has more than maxFailingKeys keys with a failing value, so whether each last value passes is not
// known.
func phpValuesAll(raw []byte, check func(value []byte) bool) (all, decided bool) {
	if raw[0] == '[' {
		all = true
		jsonscan.Elements(raw, func(element []byte) bool {
			all = check(element)
			return all
		})
		return all, true
	}
	// lastPasses has each key that had a failing value, and whether its last value so far passes.
	// A key never in it has only passing values.
	var lastPasses map[string]bool
	decided = true
	jsonscan.Members(raw, func(key string, value []byte) bool {
		passes := check(value)
		if _, tracked := lastPasses[key]; tracked || !passes {
			if lastPasses == nil {
				lastPasses = map[string]bool{}
			}
			if !tracked && len(lastPasses) >= maxFailingKeys {
				decided = false
				return false
			}
			lastPasses[key] = passes
		}
		return true
	})
	if !decided {
		return false, false
	}
	all = true
	for _, passes := range lastPasses {
		all = all && passes
	}
	return all, true
}
