package precommit_hooks

import (
	"bytes"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"

	"gopkg.in/yaml.v3"
)

// yaml.v3 3.0.1, libyaml 0.2.5, which PyYAML's CSafeLoader uses, and PyYAML's pure-Python loader,
// which pre-commit uses when PyYAML has no libyaml, read tags, directives and tabs differently, and
// a pre-commit configuration needs none of them. So a file with any of them lists nothing and is
// reported with precommit_config_unreadable_yaml, the number of places and the line of the first,
// never as malformed:
//   - a directive: a line that starts with `%`, counted before yaml.v3 reads the file
//     (directiveLines).
//   - a tag: a `!` at the start of the file or after white space, a line break, `[`, `{`, `,` or
//     `:`, outside a comment and a quoted scalar (unreadableText).
//   - a tab outside a comment and a quoted scalar (unreadableText).
//
// When yaml.v3 loads the file, its quoted scalars, and its plain scalars on one line with a `!`,
// are found from yaml.v3's nodes (quotedSpans), and any node yaml.v3 gives a tag is withheld too.
// When yaml.v3 refuses the file, a quoted scalar is taken to start at a quote after white space,
// a line break, `[`, `{` or `,`, and the file is then checked for two escapes in a double-quoted
// scalar that libyaml and yaml.v3 refuse and the pure-Python loader reads: `\/`, read as `/`, and
// a `\u` or `\U` escape of a UTF-16 surrogate, read as that code point (refusalDisagreement).
//
// The scan is one pass over the text. A comment is a `#` at the start of a line or after white
// space, to the end of its line. Text in a block scalar or a plain scalar over more than one line
// is read as if it were outside one, so a file with a `!` or a tab in one is withheld too.

// span is the offsets of a scalar: a quoted one from its opening quote to after its closing one,
// or a plain one on one line, which plain is set for.
type span struct {
	start, end int
	plain      bool
}

// directiveLines returns the number of lines in data that start with `%`, and the line of the
// first, or 0 and 0. They are counted before yaml.v3 reads the file, because yaml.v3 copies a
// %TAG prefix into each tag that names its handle.
func directiveLines(data []byte) (count, line int) {
	first := -1
	for offset := 0; offset < len(data); {
		if data[offset] == '%' {
			if count++; first < 0 {
				first = offset
			}
		}
		end := bytes.IndexAny(data[offset:], lineBreaks)
		if end < 0 {
			break
		}
		_, size := utf8.DecodeRune(data[offset+end:])
		offset += end + size
	}
	if count == 0 {
		return 0, 0
	}
	return count, lineOf(data, first)
}

// unreadableText returns the number of tags and tabs outside comments and the quoted spans in
// data, and the line of the first, or 0 and 0. A plain span is checked for tabs only, as a `!`
// after its first character is text. When detect is set, spans is ignored and a quote after white
// space, a line break, `[`, `{` or `,` starts a quoted scalar.
func unreadableText(data []byte, spans []span, detect bool) (count, line int) {
	first := -1
	mark := func(offset int) {
		if count++; first < 0 {
			first = offset
		}
	}
	// blank is set after white space or a line break, and opener where a tag can start.
	blank, opener := true, true
	for offset := 0; offset < len(data); {
		for !detect && len(spans) > 0 && spans[0].start < offset {
			spans = spans[1:]
		}
		if !detect && len(spans) > 0 && spans[0].start == offset {
			if spans[0].plain {
				for index := offset; index < spans[0].end; index++ {
					if data[index] == '\t' {
						mark(index)
					}
				}
			}
			offset = spans[0].end
			spans = spans[1:]
			blank, opener = false, false
			continue
		}
		char, size := rune(data[offset]), 1
		if char >= utf8.RuneSelf {
			char, size = utf8.DecodeRune(data[offset:])
		}
		switch {
		case strings.ContainsRune(lineBreaks, char):
			blank, opener = true, true
			offset += size
			continue
		case char == '#' && blank:
			if end := bytes.IndexAny(data[offset:], lineBreaks); end >= 0 {
				offset += end
			} else {
				offset = len(data)
			}
			continue
		case detect && (char == '\'' || char == '"') && (blank || prevFlowStart(data, offset)):
			offset = quoteEnd(data, offset)
			blank, opener = false, false
			continue
		case char == '\t', char == '!' && opener:
			mark(offset)
		}
		blank = char == ' ' || char == '\t'
		opener = blank || strings.ContainsRune("[{,:", char)
		offset += size
	}
	if count == 0 {
		return 0, 0
	}
	return count, lineOf(data, first)
}

// prevFlowStart reports whether the character before offset is `[`, `{` or `,`.
func prevFlowStart(data []byte, offset int) bool {
	return offset > 0 && strings.IndexByte("[{,", data[offset-1]) >= 0
}

// quoteEnd returns the offset after the quoted scalar whose opening quote is at start, or the
// length of data when it is not closed. In a single-quoted scalar two quotes are one quote, and
// in a double-quoted one a backslash escapes the next character.
func quoteEnd(data []byte, start int) int {
	quote := data[start]
	for index := start + 1; index < len(data); index++ {
		switch data[index] {
		case quote:
			if quote == '\'' && index+1 < len(data) && data[index+1] == '\'' {
				index++
				continue
			}
			return index + 1
		case '\\':
			if quote == '"' {
				index++
			}
		}
	}
	return len(data)
}

// unreadable returns the number of places and the first line of the text unreadableText withholds
// in a document yaml.v3 loaded, with its quoted scalars found from its nodes, or else of the nodes
// yaml.v3 gives a tag, or 0 and 0.
func (build *construction) unreadable(root *yaml.Node) (count, line int) {
	if count, line = unreadableText(build.data, build.quotedSpans(root), false); count > 0 {
		return count, line
	}
	eachNode(root, func(node *yaml.Node) {
		if node.Style&yaml.TaggedStyle != 0 {
			if count++; count == 1 || node.Line < line {
				line = node.Line
			}
		}
	})
	return count, line
}

// quotedSpans returns the span of each quoted scalar under root, and of each plain one on one line
// with a `!` whose source is its value, in order. A scalar is placed at its anchor when it has one,
// which is skipped with any white space and comments after it. A scalar placed at a tag has no
// span, so the tag is found. Aliases are not followed, so each scalar is read once, and the spans
// do not overlap, so the scan is linear in the file.
func (build *construction) quotedSpans(root *yaml.Node) []span {
	var spans []span
	eachNode(root, func(node *yaml.Node) {
		quoted := node.Style&(yaml.SingleQuotedStyle|yaml.DoubleQuotedStyle) != 0
		if node.Kind != yaml.ScalarNode || (!quoted && (!plain(node) ||
			strings.IndexByte(node.Value, '!') < 0 || strings.ContainsAny(node.Value, lineBreaks))) {
			return
		}
		offset, ok := build.offsetOf(node.Line, node.Column)
		if !ok {
			return
		}
		text := build.data[offset:]
		if text[0] == '&' {
			text = skipSpace(text[bytesUntil(text, separators):])
		}
		start := len(build.data) - len(text)
		switch {
		case len(text) == 0 || text[0] == '!':
		case quoted && (text[0] == '\'' || text[0] == '"'):
			spans = append(spans, span{start: start, end: quoteEnd(build.data, start)})
		case !quoted && bytes.HasPrefix(text, []byte(node.Value)):
			spans = append(spans, span{start: start, end: start + len(node.Value), plain: true})
		}
	})
	slices.SortFunc(spans, func(left, right span) int { return left.start - right.start })
	return spans
}

// eachNode calls visit with each node under root, root included. Aliases are not followed.
// checkAnchors has bounded the depth.
func eachNode(root *yaml.Node, visit func(*yaml.Node)) {
	stack := []*yaml.Node{root}
	for len(stack) > 0 {
		node := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		if node == nil || node.Kind == yaml.AliasNode {
			continue
		}
		visit(node)
		stack = append(stack, node.Content...)
	}
}

// refusalDisagreement returns the number of places and the first line of the escapes in data that
// libyaml and yaml.v3 refuse and the pure-Python loader reads (refusedEscapes), when yaml.v3
// refused data, or 0 and 0. Each is rewritten, and the places count only when the rewritten file
// then loads and has no `\'` escape, which libyaml refuses too.
func refusalDisagreement(data []byte) (count, line int) {
	rewritten, places := refusedEscapes(data)
	if len(places) == 0 {
		return 0, 0
	}
	if document, err := loadDocument(rewritten); err == nil &&
		newConstruction(rewritten).checkEscapes(document) == nil {
		return len(places), lineOf(data, places[0])
	}
	return 0, 0
}

// refusedEscapes returns data with each `\/`, and each `\uXXXX` or `\UXXXXXXXX` escape of a
// code point from U+D800 to U+DFFF, whose backslash ends an odd run of backslashes rewritten as
// an escape both read, the same length, and the offset of each, or data and nil when there is
// none. `\/` becomes `\\` and a surrogate's hex digits become those of a space. Text outside a
// double-quoted scalar can look like such an escape, and the rewrite keeps it plain text there.
func refusedEscapes(data []byte) ([]byte, []int) {
	var places []int
	var rewritten []byte
	run := 0
	for offset, char := range data {
		if char == '\\' {
			run++
			continue
		}
		odd := run%2 == 1
		run = 0
		if !odd {
			continue
		}
		digits := map[byte]int{'u': 4, 'U': 8}[char]
		if char != '/' && (digits == 0 || !surrogateEscape(data[offset+1:], digits)) {
			continue
		}
		if rewritten == nil {
			rewritten = bytes.Clone(data)
		}
		places = append(places, offset-1)
		if char == '/' {
			rewritten[offset] = '\\'
			continue
		}
		copy(rewritten[offset+1:], strings.Repeat("0", digits-2)+"20")
	}
	if places == nil {
		return data, nil
	}
	return rewritten, places
}

// surrogateEscape reports whether text starts with digits hex digits naming a code point from
// U+D800 to U+DFFF.
func surrogateEscape(text []byte, digits int) bool {
	if len(text) < digits {
		return false
	}
	value, err := strconv.ParseUint(string(text[:digits]), 16, 32)
	return err == nil && value >= 0xD800 && value <= 0xDFFF
}

// lineOf returns the line, counted from 1, that offset is on.
func lineOf(data []byte, offset int) int {
	line := 1
	for _, char := range string(data[:offset]) {
		if strings.ContainsRune(lineBreaks, char) {
			line++
		}
	}
	return line
}
