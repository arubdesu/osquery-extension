package tomlscan

import "bytes"

// CheckLimits scans a TOML document once, outside strings and comments, and returns the first
// limit of options it passes, or 0: MaxDepth when its brackets and braces nest deeper, MaxKeyDots
// when a dotted key has more dots, and MaxValues when it has more keys, key parts, array
// separators, inline tables and table headers, counting `=`, `.`, `,`, `[` and `{`. A zero field
// of options takes its default. The depth counts every `[` and `{` outside strings and comments,
// the brackets of a table header included, so `[[a]]` nests two deep and is refused with a
// MaxDepth of 1. A well-formed header's brackets close on its line, so only a MaxDepth below 2
// refuses one. The decoder builds a table for each part of a dotted key or table header and walks
// the key's path again for each part, so the dots are both counted and bounded per key. A dot in
// a number or a date counts too, which uv, Poetry and Cargo do not write outside strings. A
// multi-line string's closing delimiter is the last three quotes of a run of three to five, as
// TOML allows one or two quotes before it, so a bracket after it is counted. A single-line string
// ends at its closing quote or at the end of the line, so a bracket the scan wrongly takes as
// inside an unclosed string is one the decoder refuses anyway.
//
// A carriage return that is not part of CRLF ends a line, as a line feed does, whether or not
// options.UniversalNewlines is set, as Decode reads it with UniversalNewlines and the decoder
// ends a comment at one. The scan reads it in place and copies nothing, so its cost does not grow
// with such a carriage return. Without UniversalNewlines Decode refuses such a file as malformed
// before it checks the limits. A leading UTF-8 byte order mark has no byte the scan counts.
func CheckLimits(data []byte, options Options) int {
	limit, _, _, _ := checkLimits(data, options)
	return limit
}

// checkLimits is CheckLimits that also reports whether the document has a key/value pair whose
// last key part is an empty basic or literal string, in a dotted key, inside an inline table or
// after a table header, which Decode refuses as Refusal.Misread. It takes an empty single-line
// string followed by spaces or tabs and `=` as one when a dot of the same key comes before it, a
// bracket or brace is open, or a table header came before it, as in a document the decoder accepts
// a value is followed by a line end, `,`, `]`, `}` or a comment, and a table header's brackets
// close before any `=`. A table header is a `[` that no bracket or brace encloses and that only
// spaces and tabs come before on its line, as an array value comes after `=` on its key's line.
// The lookahead reads only the spaces and tabs after such a string, which the scan then reads
// again, so the scan stays linear and allocates nothing.
//
// It also returns the offset of the sixth quote of the first multi-line basic string closed by a
// run of six or more quotes, or -1. TOML allows at most two quotes before the closing three, and
// toml_parser 1.1.3 and 1.1.5 (`lex_ml_basic_string` closes the string after at most five),
// tomllib, tomli and tomlkit 0.15.0 (`_parse_string` refuses a run of six) refuse such a file at
// that quote. The decoder refuses one too, except six quotes after an escaped backslash, which it
// reads as the string's last three characters and its end (`lexMultilineString` takes a
// backslash before the run as the escape of its first quote), so Decode refuses that file itself.
//
// With options.CRLFAsLF it also reports whether a multi-line basic or literal string closed by a
// run of three or more quotes has a CRLF inside it (crlfInside), which makes a document the
// decoder accepts Refusal.Misread. It reads each such string once more only until it finds one.
func checkLimits(data []byte, options Options) (limit int, emptyKey bool, quotesAt int, crlfString bool) {
	options = options.withDefaults()
	depth, values, keyDots := 0, 0, 0
	header, lineStart := false, true
	quotesAt = -1
	for index := 0; index < len(data); index++ {
		char := data[index]
		atLineStart := lineStart
		lineStart = false
		switch char {
		case '#':
			for index < len(data) && !lineEnd(data, index) {
				index++
			}
			keyDots = 0
			lineStart = true
		case ' ', '\t':
			lineStart = atLineStart
		case '"', '\'':
			end, run := closeString(data, index)
			if quotesAt < 0 && char == '"' && run >= 6 {
				quotesAt = end - run + 6
			}
			if options.CRLFAsLF && !crlfString && run >= 3 {
				crlfString = crlfInside(data[index+3 : end-2])
			}
			if !emptyKey && (keyDots > 0 || depth > 0 || header) && end == index+1 &&
				end < len(data) && data[end] == char {
				emptyKey = assigned(data, end+1)
			}
			index = end
		case '[', '{':
			if char == '[' && depth == 0 && atLineStart {
				header = true
			}
			depth++
			values++
			keyDots = 0
			if depth > options.MaxDepth {
				return options.MaxDepth, emptyKey, quotesAt, crlfString
			}
		case ']', '}':
			if depth > 0 {
				depth--
			}
			keyDots = 0
		case '=', ',':
			values++
			keyDots = 0
		case '\n', '\r':
			keyDots = 0
			lineStart = lineEnd(data, index)
		case '.':
			values++
			keyDots++
			if keyDots > options.MaxKeyDots {
				return options.MaxKeyDots, emptyKey, quotesAt, crlfString
			}
		}
		if values > options.MaxValues {
			return options.MaxValues, emptyKey, quotesAt, crlfString
		}
	}
	return 0, emptyKey, quotesAt, crlfString
}

// crlf is the line end the decoder keeps inside a multi-line string and Python reads as a line
// feed.
var crlf = []byte{'\r', '\n'}

// crlfInside reports whether the text between a multi-line string's opening and closing quotes
// has a CRLF after the one right after the opening quotes, if any, which the decoder
// (`stripFirstNewline` in parse.go) and the tools trim. tomllib and tomli (`loads` in _parser.py)
// and Python's text mode read every other CRLF in the file as a line feed, strings included, and
// the decoder keeps it in the string unless it is in the white space after a line-ending
// backslash, which this does not look for.
func crlfInside(body []byte) bool {
	return bytes.Contains(bytes.TrimPrefix(body, crlf), crlf)
}

// assigned reports whether the bytes from index are spaces or tabs and then `=`, so that the key
// part before them is the last part of a key/value pair's key.
func assigned(data []byte, index int) bool {
	for index < len(data) && (data[index] == ' ' || data[index] == '\t') {
		index++
	}
	return index < len(data) && data[index] == '='
}

// skipString returns the index of the last byte of the string that starts at index: a basic
// string, with backslash escapes, or a literal string, each single-line or multi-line. A
// single-line string ends at its closing quote or at the end of its line (lineEnd).
func skipString(data []byte, index int) int {
	end, _ := closeString(data, index)
	return end
}

// closeString is skipString that also returns the number of quotes in the run that closes a
// multi-line string, three or more, or 0 for a single-line string or one with no end.
func closeString(data []byte, index int) (int, int) {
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
				return position + run - 1, run
			}
			position += run - 1
		}
		return len(data), 0
	}
	for position := index + 1; position < len(data); position++ {
		switch char := data[position]; {
		case char == '\\':
			if escapes {
				position++
			}
		case char == quote || lineEnd(data, position):
			return position, 0
		}
	}
	return len(data), 0
}

// lineEnd reports whether the byte at index ends a line: a line feed, or a carriage return that is
// not part of CRLF, which Python's text mode reads as a line feed (universalNewlines).
func lineEnd(data []byte, index int) bool {
	switch data[index] {
	case '\n':
		return true
	case '\r':
		return index+1 == len(data) || data[index+1] != '\n'
	}
	return false
}
