package tomlscan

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
	options = options.withDefaults()
	depth, values, keyDots := 0, 0, 0
	for index := 0; index < len(data); index++ {
		char := data[index]
		switch char {
		case '#':
			for index < len(data) && !lineEnd(data, index) {
				index++
			}
			keyDots = 0
		case '"', '\'':
			index = skipString(data, index)
		case '[', '{':
			depth++
			values++
			keyDots = 0
			if depth > options.MaxDepth {
				return options.MaxDepth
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
		case '.':
			values++
			keyDots++
			if keyDots > options.MaxKeyDots {
				return options.MaxKeyDots
			}
		}
		if values > options.MaxValues {
			return options.MaxValues
		}
	}
	return 0
}

// skipString returns the index of the last byte of the string that starts at index: a basic
// string, with backslash escapes, or a literal string, each single-line or multi-line. A
// single-line string ends at its closing quote or at the end of its line (lineEnd).
func skipString(data []byte, index int) int {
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
		switch char := data[position]; {
		case char == '\\':
			if escapes {
				position++
			}
		case char == quote || lineEnd(data, position):
			return position
		}
	}
	return len(data)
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
