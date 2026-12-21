package rust_packages

import (
	"bytes"
	"time"
	"unicode/utf8"

	"github.com/macadmins/osquery-extension/pkg/tomlscan"
)

// cargoTOML is how Cargo 0.101.0 reads a TOML file, with the toml crate 1.1.5, toml_parser 1.1.3
// and toml_datetime 1.1.1: a date-time with an offset hour past 23 or minute past 59 is refused,
// a second of 60 is a leap second, a key or table defined twice is refused, and a line end or
// comment beside an inline table's `=` is read. pkg/tomlscan applies its default limits, the
// ones python_project_packages applies to uv.lock and poetry.lock.
var cargoTOML = tomlscan.Options{StrictOffsets: true, LeapSeconds: true, RefuseRedefinitions: true,
	InlineEqualsBreaks: true}

// twoMarks is two UTF-8 byte order marks.
var twoMarks = []byte("\xEF\xBB\xBF\xEF\xBB\xBF")

// decodeTOML decodes a Cargo.lock, Cargo.toml or .crates.toml with tomlscan.Decode, or returns the
// result that refuses it: a file Cargo refuses is malformed, with the line of the first error when
// it is known, a number past the decoder's range is NumberUnreadable, and a file past a limit is
// TooManyValues. A document the decoder reads differently from Cargo is malformed with no line.
func decodeTOML(data []byte) (map[string]any, parseResult, bool) {
	// The toml crate skips one mark (`Lexer::new` in toml_parser) and reads a second one as a bare
	// key, which it refuses at line 1. tomlscan.Decode refuses it there too, but only after its
	// limits and its carriage return check, which would refuse such a file for another reason or
	// without the line, so a UTF-8 file that starts with two marks is malformed before it is
	// decoded.
	if bytes.HasPrefix(data, twoMarks) && utf8.Valid(data) {
		return nil, parseResult{Malformed: true, ErrorLine: 1}, false
	}
	document, refusal, ok := tomlscan.Decode(data, cargoTOML)
	if ok {
		return document, parseResult{}, true
	}
	return nil, parseResult{Malformed: refusal.Malformed || refusal.Misread,
		NumberUnreadable: refusal.NumberUnreadable, ErrorLine: refusal.ErrorLine,
		TooManyValues: refusal.Limit != 0, ValueLimit: refusal.Limit}, false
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
