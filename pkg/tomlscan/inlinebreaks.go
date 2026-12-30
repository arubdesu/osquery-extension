package tomlscan

// inlineFrames is how many nested brackets and braces inlineEqualsBreak tells apart, one bit each.
const inlineFrames = 64

// The places inlineEqualsBreak's scan can be at inside an inline table.
const (
	inlineNeedsKey = iota // after `{` or `,`, before a key
	inlineKey             // after a key part
	inlineDot             // after a dot in a key
	inlineValue           // after `=` and a value, or after a bracket or brace closes
)

// inlineEqualsBreak returns an offset on the line of the first line end or comment inside an
// inline table that is between a key and `=` or between `=` and the value, or -1 when there is
// none. toml_parser 1.1.3 accepts one there, as `on_inline_table_open` reads a newline, white
// space or comment token in every state before it reads `=` or the value, and the decoder refuses
// it (`lexKeyEnd`, `lexValue`). The line end or comment counts only when the next byte that is not
// a space, tab, line end or in a comment is `=` after a key, or is not `}`, `,`, `]` or `=` after
// `=`, as toml_parser refuses the rest. The scan returns -1 at the first line end or comment
// between a key and `=` or after `=` that does not count, or after a dot in a key, as the decoder
// refuses the file there and toml_parser refuses it too.
//
// The scan reads strings with skipString and comments to their line end, as CheckLimits does, and
// keeps one bit per open bracket or brace, up to inlineFrames, to know whether the innermost one
// is an inline table. A file that nests deeper has its offset at the bracket or brace past that
// depth, as the scan cannot tell. The lookahead after a key or `=` reads only what the scan reads
// again or returns at, so the scan is linear and allocates nothing.
func inlineEqualsBreak(data []byte) int {
	var braces uint64
	depth, place := 0, inlineValue
	for index := 0; index < len(data); index++ {
		char := data[index]
		inTable := depth > 0 && braces&(1<<(depth-1)) != 0
		switch {
		case char == ' ' || char == '\t':
		case char == '#' || char == '\n' || char == '\r':
			if inTable && place == inlineKey {
				if next, _ := skipBreaks(data, index); next < len(data) && data[next] == '=' {
					return index
				}
				return -1
			}
			if inTable && place == inlineDot {
				return -1
			}
			for char == '#' && index < len(data) && !lineEnd(data, index) {
				index++
			}
		case char == '"' || char == '\'':
			if inTable && place != inlineValue {
				place = inlineKey
			}
			index = skipString(data, index)
		case char == '[' || char == '{':
			if depth == inlineFrames {
				return index
			}
			braces &^= 1 << depth
			if char == '{' {
				braces |= 1 << depth
			}
			depth++
			place = inlineNeedsKey
		case char == ']' || char == '}':
			if depth > 0 {
				depth--
			}
			place = inlineValue
		case !inTable:
		case char == ',':
			place = inlineNeedsKey
		case char == '.' && place == inlineKey:
			place = inlineDot
		case char == '=':
			if place == inlineKey {
				next, broke := skipBreaks(data, index+1)
				if broke && next < len(data) && !valueEnd(data[next]) {
					return index
				}
				if broke {
					return -1
				}
			}
			place = inlineValue
		case place == inlineNeedsKey || place == inlineDot:
			place = inlineKey
		}
	}
	return -1
}

// skipBreaks returns the index of the first byte from index that is not a space, a tab, a line
// end or in a comment, and whether it passed a line end or a comment.
func skipBreaks(data []byte, index int) (int, bool) {
	broke := false
	for ; index < len(data); index++ {
		switch data[index] {
		case ' ', '\t':
		case '\n', '\r':
			broke = true
		case '#':
			broke = true
			for index+1 < len(data) && !lineEnd(data, index+1) {
				index++
			}
		default:
			return index, broke
		}
	}
	return index, broke
}

// valueEnd reports whether a byte ends an inline table's value or starts another key's, so that
// it cannot start the value after `=`.
func valueEnd(char byte) bool {
	return char == '}' || char == ',' || char == ']' || char == '='
}
