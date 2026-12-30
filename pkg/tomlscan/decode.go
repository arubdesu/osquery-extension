package tomlscan

import (
	"bytes"
	"errors"
	"strings"
	"unicode/utf8"

	"github.com/BurntSushi/toml"
)

// The default limits. A zero field of Options takes the one here.
const (
	// MaxDepth bounds the arrays and inline tables a file nests, because the decoder recurses
	// once per level. CheckLimits counts a table header's brackets as levels too, so `[[a]]` is
	// two. uv, Poetry and Cargo nest at most four deep.
	MaxDepth = 32
	// MaxKeyDots bounds the dots in one key or table header, because the decoder's allocation for
	// a key grows with the square of its parts. uv and Poetry write at most two, and Cargo one.
	MaxKeyDots = 8
	// MaxValues bounds the keys, key parts, array elements, inline tables and table headers a file
	// may have. The decoder allocates up to about 960 bytes for each of them, and MaxDecodeBytes
	// bounds the rest. apache/airflow's uv.lock, 3.3 MB with 1,006 packages, has about 122,800.
	MaxValues = 150000
	// MaxDecodeBytes bounds what decoding a file may allocate, as EstimateDecodeBytes estimates
	// it. apache/airflow's uv.lock, the largest of 42 real lock files measured, is estimated at
	// about 120 MiB and allocates about 52 MiB to decode.
	MaxDecodeBytes = 256 << 20
)

// Options sets the limits Decode applies, how it reads a carriage return, and which date-time
// values it refuses or reads as the tool that wrote the file does. A zero limit takes its default.
type Options struct {
	MaxDepth, MaxKeyDots, MaxValues, MaxDecodeBytes int
	// UniversalNewlines reads each carriage return that is not part of CRLF as a line feed, as
	// Python's text mode reads a file a tool opens as text, such as pipenv's Pipfile. The scans
	// read it as a line end in place, and the decoder gets a copy with each written as a line
	// feed. Without it such a carriage return makes the file malformed, as TOML ends a line with
	// LF or CRLF only. Text mode also reads CRLF as a line feed, which CRLFAsLF covers.
	UniversalNewlines bool
	// CRLFAsLF withholds as Refusal.Misread a document the decoder accepts with a CRLF inside a
	// multi-line basic or literal string, other than one right after the opening quotes, which
	// tomllib and tomli (`loads` writes each CRLF in the file as a line feed before it parses,
	// strings included) and Python's text mode read as a line feed, and the decoder and the toml
	// crate (uv, Cargo) keep in the string. A CRLF in the white space after a line-ending
	// backslash, which the decoder drops too, is withheld as well, as only the string's bytes are
	// checked.
	CRLFAsLF bool
	// StrictOffsets refuses a bare date-time value whose offset hour is past 23 or minute past 59,
	// which Go's time package and so the decoder take, and toml_datetime (uv, Cargo), tomllib,
	// tomli and tomlkit refuse. The file is malformed at the value's line. It also records a bare
	// time or date-time with an hour past 23, a minute past 59, or a second past 60, or of 60
	// without LeapSeconds, as refused. The decoder refuses those itself, but it stops at a number
	// past its range and never reaches a time after it, so such a file is still malformed, with
	// no line, rather than a number the tool may read.
	StrictOffsets bool
	// RefuseYearZero refuses a bare date or date-time in year 0000, which the decoder and
	// toml_datetime take, and tomllib, tomli and tomlkit refuse, as Python's MINYEAR is 1. The
	// file is malformed at the value's line.
	RefuseYearZero bool
	// LeapSeconds reads a bare local time or date-time with seconds 60 as toml_datetime (uv,
	// Cargo) does, as a leap second, where the decoder refuses it. The decoder reads a copy of the
	// file in which each such value has seconds 59, so the document has 59 there.
	LeapSeconds bool
	// RefuseRedefinitions refuses a document that defines a key or table twice in a way the toml
	// crate (uv, Cargo), tomllib, tomli and tomlkit refuse and the decoder accepts, such as
	// `a.b = 1` and then `a = 2` (redefinition). A document the decoder accepts is malformed at
	// the line of that key or header, and so is a file the decoder refuses on a line after the
	// one that key's value or that header ends on, as tomllib and tomli stop there first.
	RefuseRedefinitions bool
	// RefuseDottedArrayTables, with RefuseRedefinitions, also refuses a dotted key whose path
	// goes through an array of tables, such as `[[a.b]]`, `[a]` and then `b.c.d = 1`, which
	// tomllib, tomli and tomlkit refuse and the toml crate (uv, Cargo) and the decoder accept.
	RefuseDottedArrayTables bool
	// InlineEqualsBreaks withholds as Refusal.Misread, rather than malformed, a file the decoder
	// refuses on or after the line of a line end or comment inside an inline table between a key
	// and `=` or between `=` and the value, as in `{ version =` and then `"1.0" }` on the next
	// line, which the toml crate (uv, Cargo) accepts and the decoder, tomllib, tomli and tomlkit
	// refuse. A refused date-time value, or with RefuseRedefinitions a redefinition, on an earlier
	// line or the same line keeps the file malformed at that line, and a number past the decoder's
	// range before it keeps NumberUnreadable.
	InlineEqualsBreaks bool
}

// withDefaults returns the options with each zero field set to its default.
func (options Options) withDefaults() Options {
	for _, field := range []struct {
		value    *int
		fallback int
	}{{&options.MaxDepth, MaxDepth}, {&options.MaxKeyDots, MaxKeyDots},
		{&options.MaxValues, MaxValues}, {&options.MaxDecodeBytes, MaxDecodeBytes}} {
		if *field.value == 0 {
			*field.value = field.fallback
		}
	}
	return options
}

// Refusal is why Decode did not return a document. At most one of Malformed, NumberUnreadable,
// Misread and a non-zero Limit is set.
type Refusal struct {
	// Malformed is a file that is not UTF-8, has a carriage return that is not part of CRLF
	// without UniversalNewlines, has a multi-line basic string closed by six or more quotes, or
	// that the decoder refuses.
	Malformed bool
	// NumberUnreadable is a number the decoder refuses as past the range of int64 or float64.
	NumberUnreadable bool
	// ErrorLine is 1 for a carriage return that is not part of CRLF on the first line, or the
	// line of the decoder's error, set with Malformed or NumberUnreadable when it is known, and 0
	// otherwise. An error at the end of the input is on the line of the last byte.
	ErrorLine int
	// Redefinition is set with Malformed when the decoder accepts the file, or refuses it only
	// for a number past its range on a later line, and ErrorLine is the line of a key or table
	// defined twice (RefuseRedefinitions), with no refused date-time value before it, so a
	// caller whose tool reads some such documents, as tomlkit reads a header that reopens a table
	// dotted keys made after another header, can tell it apart.
	Redefinition bool
	// Limit is the limit the file passed, the value of the MaxDepth, MaxKeyDots, MaxValues or
	// MaxDecodeBytes option in effect, or 0.
	Limit int
	// Misread is a document the decoder reads differently from the tools that read these files,
	// which accept it: one the decoder accepts with a key/value pair whose last key part is an
	// empty basic or literal string, in a dotted key, inside an inline table or after a table
	// header, or without a key it read, such as a key in a later table of an array of tables
	// whose path an earlier table set to an array, or, with CRLFAsLF, with a CRLF inside a
	// multi-line string, each with no other refusal, or, with InlineEqualsBreaks, one the decoder
	// refuses on or after the line of a line end or comment beside an inline table's `=`. It is
	// neither malformed nor past a limit, and a caller reports it as withheld and counted.
	Misread bool
}

// utf8BOM is the UTF-8 byte order mark the decoder reads past at the start of a file.
var utf8BOM = []byte{0xEF, 0xBB, 0xBF}

// Decode checks a file's encoding, line ends, limits and estimated decode allocation and decodes
// it into a generic document, or returns the refusal and false.
func Decode(data []byte, options Options) (map[string]any, Refusal, bool) {
	document, _, refusal, ok := DecodeKeys(data, options)
	return document, refusal, ok
}

// DecodeKeys is Decode that also returns the decoder's metadata, whose key list is in document
// order.
//
// With UniversalNewlines the scans read each carriage return that is not part of CRLF as a line
// end in place, and the file is copied with each written as a line feed only once it passes the
// limits, just before the decoder reads it, so a file the limits refuse costs no copy. That copy
// is the string the decoder reads, which a file with no such carriage return is copied into too, so
// it costs no more than EstimateDecodeBytes charges.
//
// With StrictOffsets, RefuseYearZero or LeapSeconds, a scan of the values runs after the estimate
// and before the decoder. A value it refuses makes the file malformed at the value's line, or at
// the decoder's error line when that comes first. It also replaces a NumberUnreadable refusal,
// as the tool refuses the file at that value, with no line when the value is on or after the
// number's line, as the decoder has not read the text between them. With LeapSeconds and a value
// with seconds 60, the decoder reads a copy of the file, with the byte order mark kept in front,
// which is refused as past MaxDecodeBytes when the estimate plus the file's length is past it, or,
// with a byte order mark, which puts the mark back in front of the copy in a second buffer, the
// estimate plus twice the file's length.
//
// A multi-line basic string closed by six or more quotes, which the limits scan finds, makes the
// file malformed at the line of the sixth, as a refused date-time value does, whether or not the
// decoder reads it.
//
// With RefuseRedefinitions, a scan of the keys and headers runs after the value scan and before
// the decoder, and a document the decoder accepts that defines a key or table twice is malformed
// at the line of that key or header, or of a refused date-time value before it. A file the
// decoder refuses on a line after the one that key's value or that header ends on is malformed at
// the key or header's line too, unless a refused date-time value comes first, with Redefinition set
// when the decoder's error is a number past its range. A file the decoder refuses on that line or
// an earlier one keeps the decoder's refusal, as tomllib and tomli read a key's value before they
// check the key, and a point the scan cannot follow is a syntax error the decoder refuses itself.
//
// A document the decoder accepts with no other refusal, that has a key/value pair whose last key
// part is an empty basic or literal string, in a dotted key, inside an inline table or after a
// table header, which the limits scan finds, is Refusal.Misread, and so is one that lacks a key
// the decoder's metadata lists (keysKept), and, with CRLFAsLF, one with a CRLF inside a multi-line
// string, after the one right after the opening quotes if there is one, which the limits scan
// finds too (crlfInside).
//
// With InlineEqualsBreaks, a file the decoder refuses as malformed with a line is scanned once
// more for the first line end or comment inside an inline table between a key and `=` or between
// `=` and the value (inlineEqualsBreak), and is Refusal.Misread when the decoder's line is that
// line or a later one and no refused date-time value or redefinition is on an earlier line or the
// same line.
func DecodeKeys(data []byte, options Options) (map[string]any, toml.MetaData, Refusal, bool) {
	options = options.withDefaults()
	// Writing a carriage return as a line feed keeps the bytes UTF-8 or not, so the check reads
	// the caller's bytes.
	if !utf8.Valid(data) {
		return nil, toml.MetaData{}, Refusal{Malformed: true}, false
	}
	// TOML ends a line with LF or CRLF only, and uv's toml crate and Poetry's tomllib refuse a
	// carriage return that is not part of CRLF anywhere in a file, while the decoder ends a
	// comment at one and the scans below read it as a line end, so such a file is refused before
	// either runs unless the caller reads it as a line feed. A syntax error on an earlier line
	// comes first in the tools' report and is not looked for, so the line is given only when the
	// carriage return is on the first line.
	at := bareCR(data)
	if at >= 0 && !options.UniversalNewlines {
		refusal := Refusal{Malformed: true}
		if bytes.IndexByte(data[:at], '\n') < 0 {
			refusal.ErrorLine = 1
		}
		return nil, toml.MetaData{}, refusal, false
	}
	scanned := bytes.TrimPrefix(data, utf8BOM)
	limit, emptyKey, quotesAt, crlfString := checkLimits(scanned, options)
	if limit != 0 {
		return nil, toml.MetaData{}, Refusal{Limit: limit}, false
	}
	cost := estimateDecodeBytes(scanned, options.MaxDecodeBytes)
	if cost > options.MaxDecodeBytes {
		return nil, toml.MetaData{}, Refusal{Limit: options.MaxDecodeBytes}, false
	}
	// The date-time options read the values (scanValues). A leap second is read from a copy with
	// seconds 59, which costs one more copy of the file. The mark, if any, is put back in front of
	// the copy, so that a second mark after it is still refused, as the decoder skips only one,
	// which costs a second copy.
	refusedAt, copied, passed := -1, []byte(nil), 0
	if options.StrictOffsets || options.RefuseYearZero || options.LeapSeconds {
		refusedAt, copied, passed = scanValues(scanned, options)
		copies := len(copied)
		if copied != nil && len(scanned) != len(data) {
			copies += len(data)
		}
		if copied != nil && cost+copies > options.MaxDecodeBytes {
			return nil, toml.MetaData{}, Refusal{Limit: options.MaxDecodeBytes}, false
		}
		// A scan that stopped at a limit did not rewrite the leap seconds after it.
		if copied != nil && passed != 0 {
			return nil, toml.MetaData{}, Refusal{Limit: passed}, false
		}
	}
	// The definition scan runs before the decoder, so what it keeps is garbage by the time the
	// decoder allocates. For a file the decoder refuses only a key or header defined twice is used.
	redefinedAt, redefinedEnd := -1, -1
	if options.RefuseRedefinitions {
		var definitionsPassed int
		redefinedAt, redefinedEnd, definitionsPassed = redefinition(scanned, options)
		passed = max(passed, definitionsPassed)
	}
	// The decoder reads a string, so the file is copied once for it, with each carriage return
	// that is not part of CRLF written as a line feed when there is one. view is that string from
	// the offset scanned starts at, so an offset in scanned is one in view, and lines are counted
	// in it as the decoder counts them.
	source := data
	if copied != nil {
		source = copied
		if len(scanned) != len(data) {
			source = append(data[:len(data)-len(scanned):len(data)-len(scanned)], copied...)
		}
	}
	var text string
	if at >= 0 {
		text = universalNewlines(source)
	} else {
		text = string(source)
	}
	view := text[len(source)-len(scanned):]
	refusedLine := 0
	if refusedAt >= 0 {
		refusedLine = 1 + strings.Count(view[:refusedAt], "\n")
	}
	// Every tool refuses a multi-line basic string closed by six or more quotes at the sixth, which
	// the decoder may read, so the file is refused at its line as at a refused date-time value.
	if quotesAt >= 0 {
		quotesLine := 1 + strings.Count(view[:quotesAt], "\n")
		if refusedLine == 0 || quotesLine < refusedLine {
			refusedLine = quotesLine
		}
	}
	redefinedLine := 0
	if redefinedAt >= 0 {
		redefinedLine = 1 + strings.Count(view[:redefinedAt], "\n")
	}
	var document map[string]any
	meta, err := toml.Decode(text, &document)
	if err != nil {
		refusal := Refusal{Malformed: true}
		var parseErr toml.ParseError
		if errors.As(err, &parseErr) {
			refusal.ErrorLine = parseErr.Position.Line
			// At the end of the input the lexer reports the last byte as the error's start and,
			// for an error such as an escape cut short, the line before the one it is on
			// (`errorPrevLine`), so the line is taken from that byte, which the decoder counts
			// from past the byte order mark.
			if start := parseErr.Position.Start; start == len(view)-1 {
				refusal.ErrorLine = 1 + strings.Count(view[:start], "\n")
			}
			// The decoder stops at the first error, so the file up to the number is TOML.
			if strings.HasSuffix(parseErr.Message, " is out of range for int64") ||
				strings.HasSuffix(parseErr.Message, " is out of range for float64") {
				refusal.Malformed, refusal.NumberUnreadable = false, true
			}
		}
		// A key or header defined twice whose value ends on a line before the decoder's error,
		// which the decoder read past, is where tomllib and tomli refuse the file, unless a refused
		// date-time or six closing quotes come first. They check a key after they read its value,
		// so an error inside that value is theirs too, and the decoder's line stays. Beside a
		// number the decoder cannot read, the tools refuse the file only for the redefinition, so
		// Redefinition is set, as for a document the decoder accepts. A point the definition scan
		// cannot follow is not a redefinition, as the decoder refuses that syntax error itself.
		keyLine := 0
		if redefinedEnd >= 0 && 1+strings.Count(view[:redefinedEnd], "\n") < refusal.ErrorLine {
			keyLine = redefinedLine
		}
		firstLine, redefined := refusedLine, false
		if keyLine > 0 && (firstLine == 0 || keyLine < firstLine) {
			firstLine, redefined = keyLine, refusal.NumberUnreadable
		}
		// A refused date-time, six closing quotes or a redefinition before the error is where the
		// tool refuses the file. Beside a number the decoder cannot read, which the tool reads, the
		// file is refused, but the decoder has not read the text after the number, which may have a
		// syntax error the tool stops at first, so a refused date-time or six quotes on or after the
		// number's line gives no line.
		switch {
		case firstLine > 0 && (refusal.ErrorLine == 0 || firstLine < refusal.ErrorLine):
			refusal = Refusal{Malformed: true, ErrorLine: firstLine, Redefinition: redefined}
		case firstLine > 0 && refusal.NumberUnreadable:
			refusal = Refusal{Malformed: true}
		}
		// The toml crate reads past a line end or comment beside an inline table's `=`, where the
		// decoder stops, so it may accept the rest of the file. A refused date-time, six closing
		// quotes or a redefinition on an earlier line or on the same line, before the line end or
		// comment, is where it refuses the file, as a redefined key or header on the line of a
		// line end or comment comes before it.
		if redefinedEnd >= 0 && (firstLine == 0 || redefinedLine < firstLine) {
			firstLine = redefinedLine
		}
		if options.InlineEqualsBreaks && refusal.Malformed && refusal.ErrorLine > 0 {
			if at := inlineEqualsBreak(scanned); at >= 0 {
				breakLine := 1 + strings.Count(view[:at], "\n")
				if breakLine <= refusal.ErrorLine && (firstLine == 0 || breakLine < firstLine) {
					refusal = Refusal{Misread: true}
				}
			}
		}
		return nil, meta, refusal, false
	}
	// A scan that stopped at a limit did not read the rest of a document the decoder accepts.
	if passed != 0 {
		return nil, meta, Refusal{Limit: passed}, false
	}
	// A redefinition before a refused date-time value is the line the tool refuses the file at.
	redefined := false
	if redefinedLine > 0 && (refusedLine == 0 || redefinedLine < refusedLine) {
		refusedLine, redefined = redefinedLine, true
	}
	if refusedLine > 0 {
		return nil, meta, Refusal{Malformed: true, ErrorLine: refusedLine, Redefinition: redefined}, false
	}
	// For an empty last key part the decoder records the value's type on the table that contains
	// the key (`setType`), so a later dotted key through that table can replace it, and an array
	// with such an inline table, or with any inline table when it is the value of such a key after
	// a table header, can keep only its inline tables. A table replaced for a type an earlier
	// table of an array of tables recorded loses keys the decoder read (keysKept). A CRLF inside a
	// multi-line string is a line feed to tomllib, tomli and Python's text mode (CRLFAsLF).
	if emptyKey || crlfString || !keysKept(document, meta.Keys()) {
		return nil, meta, Refusal{Misread: true}, false
	}
	return document, meta, Refusal{}, true
}

// bareCR returns the offset of the first carriage return in data that is not followed by a line
// feed, or -1 when there is none.
func bareCR(data []byte) int {
	for offset := 0; ; {
		index := bytes.IndexByte(data[offset:], '\r')
		if index < 0 {
			return -1
		}
		offset += index
		if offset+1 == len(data) || data[offset+1] != '\n' {
			return offset
		}
		offset++
	}
}

// countBareCR returns the number of carriage returns in data that are not followed by a line
// feed, each of which ends a line as the scans read it.
func countBareCR(data []byte) int {
	count := 0
	for offset := 0; ; {
		at := bareCR(data[offset:])
		if at < 0 {
			return count
		}
		count++
		offset += at + 1
	}
}

// universalNewlines returns data as a string with each carriage return that is not part of CRLF
// written as a line feed, as Python's text mode reads it. It writes the string in one allocation,
// as `string(data)` does, so the decoder's input costs one copy of the file with or without such a
// carriage return, the one EstimateDecodeBytes charges for.
func universalNewlines(data []byte) string {
	var converted strings.Builder
	converted.Grow(len(data))
	for index, char := range data {
		if char == '\r' && (index+1 == len(data) || data[index+1] != '\n') {
			char = '\n'
		}
		converted.WriteByte(char)
	}
	return converted.String()
}

// TableList returns a decoded value that is an array of tables, written as `[[name]]` sections or
// as an inline array of inline tables, and reports whether it is one. An absent value is an empty
// list.
func TableList(value any) ([]map[string]any, bool) {
	switch typed := value.(type) {
	case nil:
		return nil, true
	case []map[string]any:
		return typed, true
	case []any:
		tables := make([]map[string]any, 0, len(typed))
		for _, element := range typed {
			table, ok := element.(map[string]any)
			if !ok {
				return nil, false
			}
			tables = append(tables, table)
		}
		return tables, true
	}
	return nil, false
}
