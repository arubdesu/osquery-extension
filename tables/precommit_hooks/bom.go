package precommit_hooks

import (
	"bytes"
	"errors"
	"slices"
	"strings"
	"unicode/utf8"

	"gopkg.in/yaml.v3"
)

// A byte order mark after the first one is read as libyaml 0.2.5 reads it, which is what PyYAML's
// CSafeLoader uses. cfgv reads the file as UTF-8 text and keeps every mark in it. libyaml's reader
// drops a leading mark (yaml_parser_determine_encoding in reader.c), and its scanner skips a mark
// at the first column of any line between tokens and counts it as a column
// (yaml_parser_scan_to_next_token in scanner.c). Anywhere else a mark is an ordinary character: in
// a quoted scalar, a plain scalar or a block scalar it is part of the text, and at the first
// column of a line it ends a block scalar or a plain scalar in a block collection, whose lines
// must be indented.
//
// yaml.v3 3.0.1 does not read a mark as libyaml does: its is_bom looks at the start of its read
// buffer and not at the character being read, so it skips a mark at the first column of a later
// line only by chance, and skips the first character of a line whenever its buffer happens to
// start with a mark, which reads the rest of the file one character off. So no mark reaches
// yaml.v3. A mark at the first column of a line is replaced by a space, which yaml.v3 reads as
// libyaml reads the mark when it is between tokens, and any other mark by a placeholder character
// the file does not contain, which yaml.v3 reads as an ordinary character as libyaml reads the
// mark, and which is turned back into the mark in every scalar's value.
//
// A replaced mark at the first column is then checked against the document yaml.v3 read. It is
// between tokens when the line, after the space, white space and `- ` indicators, starts with a
// node, or is blank or a comment, and the scalar before it ends before the line. A mark inside a
// quoted scalar is text, so it is replaced by the placeholder and the file read again. Any other
// mark, such as one in a block scalar or after a plain scalar the line could continue, is one this
// table cannot read as libyaml does without reading the file differently, so the file lists
// nothing and is reported with the number of such lines, never refused.

const byteOrderMark = "\ufeff"

// markedText is a file with every byte order mark replaced.
type markedText struct {
	data []byte
	// lines has each line after the first that starts with a mark, in order. A mark at the start
	// of the first line, once a leading one is dropped, is always between tokens.
	lines []int
	// placeholder replaces the marks that are text, or is 0 when there are none.
	placeholder rune
}

// markBOMs replaces each byte order mark in data, after a leading one is dropped: one at the
// first column of a line in content by the placeholder, one elsewhere at the first column by a
// space, and any other by the placeholder. It returns false when no placeholder can be chosen.
// data is copied only when it has a mark.
func markBOMs(data []byte, content map[int]bool) (markedText, bool) {
	text := markedText{data: data}
	if !bytes.Contains(data, []byte(byteOrderMark)) {
		return text, true
	}
	if text.placeholder = placeholderFor(data); text.placeholder == 0 {
		return text, false
	}
	marked := make([]byte, 0, len(data))
	line, lineStart := 1, true
	for offset := 0; offset < len(data); {
		char, size := utf8.DecodeRune(data[offset:])
		offset += size
		switch {
		case char == '\ufeff' && lineStart && !content[line]:
			marked = append(marked, ' ')
			if line > 1 {
				text.lines = append(text.lines, line)
			}
		case char == '\ufeff':
			if lineStart && line > 1 {
				text.lines = append(text.lines, line)
			}
			marked = utf8.AppendRune(marked, text.placeholder)
		default:
			marked = utf8.AppendRune(marked, char)
		}
		lineStart = strings.ContainsRune(lineBreaks, char)
		if lineStart {
			line++
		}
	}
	text.data = marked
	return text, true
}

// placeholderFor returns a character data does not contain that yaml.v3 and libyaml read as an
// ordinary printable character, as they read a mark that is not skipped, or 0. Each is three
// bytes in UTF-8, as a mark is, and there are more of them than a file of maxConfigFileSize can
// contain.
func placeholderFor(data []byte) rune {
	var present [0x10000 / 64]uint64
	for _, char := range string(data) {
		if char < 0x10000 {
			present[char/64] |= 1 << (char % 64)
		}
	}
	for _, span := range [...][2]rune{{0xE000, 0xFFFD}, {0x0800, 0xD7FF}} {
		for char := span[0]; char <= span[1]; char++ {
			if char != '\ufeff' && char != '\u2028' && char != '\u2029' &&
				present[char/64]&(1<<(char%64)) == 0 {
				return char
			}
		}
	}
	return 0
}

// restoreMarks turns the placeholder back into a byte order mark in each scalar's value.
func restoreMarks(node *yaml.Node, placeholder rune) {
	if node == nil || placeholder == 0 {
		return
	}
	stack := []*yaml.Node{node}
	for len(stack) > 0 {
		node := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		node.Value = strings.ReplaceAll(node.Value, string(placeholder), byteOrderMark)
		stack = append(stack, node.Content...)
	}
}

// markVerdict is how a mark at the start of a line is read.
type markVerdict uint8

const (
	// markSkipped is a mark libyaml skips between tokens, as yaml.v3 skips the space.
	markSkipped markVerdict = iota
	// markText is a mark inside a quoted scalar, which libyaml reads as text.
	markText
	// markUnread is a mark this table cannot read as libyaml does.
	markUnread
)

// markReader checks the marks at the start of lines against the document yaml.v3 read from text.
type markReader struct {
	build *construction
	// starts has each node the document is written with, ordered by where it starts.
	starts []markedNode
	// quoteEnds has the line each quoted scalar checked ends on, or 0 when it is not closed.
	quoteEnds map[*yaml.Node]int
	// nextFilled caches the last line found to have text, for a run of blank lines.
	nextFilled int
}

// markedNode is a node and whether its parent is a block collection.
type markedNode struct {
	node  *yaml.Node
	block bool
}

// readMarks returns the verdict for each of text's lines, in order.
func readMarks(text markedText, root *yaml.Node) []markVerdict {
	reader := markReader{build: newConstruction(text.data), quoteEnds: map[*yaml.Node]int{}}
	reader.collect(root, false)
	slices.SortStableFunc(reader.starts, func(a, b markedNode) int {
		if a.node.Line != b.node.Line {
			return a.node.Line - b.node.Line
		}
		return a.node.Column - b.node.Column
	})
	verdicts := make([]markVerdict, len(text.lines))
	for index, line := range text.lines {
		verdicts[index] = reader.verdict(line)
	}
	return verdicts
}

// collect records node and every node under it, aliases as themselves.
func (reader *markReader) collect(node *yaml.Node, block bool) {
	reader.starts = append(reader.starts, markedNode{node: node, block: block})
	inner := (node.Kind == yaml.MappingNode || node.Kind == yaml.SequenceNode) &&
		node.Style&yaml.FlowStyle == 0
	for _, child := range node.Content {
		reader.collect(child, inner)
	}
}

// verdict reads the mark at the start of line.
func (reader *markReader) verdict(line int) markVerdict {
	index, _ := slices.BinarySearchFunc(reader.starts, line, func(start markedNode, line int) int {
		return start.node.Line - line
	})
	if index == 0 {
		return reader.lineVerdict(line, true)
	}
	before := reader.starts[index-1]
	node := before.node
	if node.Kind != yaml.ScalarNode || (node.Value == "" && plain(node)) {
		return reader.lineVerdict(line, true)
	}
	switch {
	case node.Style&(yaml.SingleQuotedStyle|yaml.DoubleQuotedStyle) != 0:
		end := reader.quoteEnd(node)
		switch {
		case end == 0:
			return markUnread
		case end >= line:
			return markText
		}
		return reader.lineVerdict(line, true)
	case node.Style&(yaml.LiteralStyle|yaml.FoldedStyle) != 0:
		// A block scalar ends at the mark. Only a node on the line shows yaml.v3 ended it there.
		return reader.lineVerdict(line, false)
	case before.block:
		// A plain scalar in a block collection ends at the mark. A blank line is not one yaml.v3
		// ends it at, so the next line with text must show it ended.
		if verdict := reader.lineVerdict(line, true); verdict != markSkipped || !reader.blank(line) {
			return verdict
		}
		next := reader.filledAfter(line)
		if next == 0 {
			return markSkipped
		}
		return reader.lineVerdict(next, true)
	case reader.endsOnItsLine(node):
		return reader.lineVerdict(line, true)
	}
	// In a flow collection or at the root a plain scalar takes the mark as text, unless an
	// indicator or a comment ended it on its line.
	return markUnread
}

// lineVerdict reads a line whose first character is between tokens in yaml.v3: skipped when,
// after white space and `- ` indicators, it starts with a node, or, when blankOK, it is blank or
// a comment.
func (reader *markReader) lineVerdict(line int, blankOK bool) markVerdict {
	text := reader.lineText(line)
	column := 1
	for {
		trimmed := bytes.TrimLeft(text, " \t")
		column += len(text) - len(trimmed)
		text = trimmed
		if len(text) == 0 || text[0] == '#' {
			if blankOK {
				return markSkipped
			}
			return markUnread
		}
		if reader.startsAt(line, column) {
			return markSkipped
		}
		if text[0] != '-' || (len(text) > 1 && text[1] != ' ') {
			return markUnread
		}
		text, column = text[1:], column+1
	}
}

// blank reports whether line has nothing but white space.
func (reader *markReader) blank(line int) bool {
	return len(bytes.TrimLeft(reader.lineText(line), " \t")) == 0
}

// filledAfter returns the first line after line with more than white space, or 0.
func (reader *markReader) filledAfter(line int) int {
	if reader.nextFilled > line {
		return reader.nextFilled
	}
	for next := line + 1; next <= len(reader.build.lineStarts); next++ {
		if !reader.blank(next) {
			reader.nextFilled = next
			return next
		}
	}
	reader.nextFilled = len(reader.build.lineStarts) + 1
	return 0
}

// lineText returns the text of line, counted from 1, without its line break.
func (reader *markReader) lineText(line int) []byte {
	build := reader.build
	if build.lineStarts == nil {
		build.indexLines()
	}
	if line < 1 || line > len(build.lineStarts) {
		return nil
	}
	text := build.data[build.lineStarts[line-1]:]
	return text[:bytesUntil(text, lineBreaks)]
}

// startsAt reports whether a node starts at line and column.
func (reader *markReader) startsAt(line, column int) bool {
	_, found := slices.BinarySearchFunc(reader.starts, [2]int{line, column},
		func(start markedNode, place [2]int) int {
			if start.node.Line != place[0] {
				return start.node.Line - place[0]
			}
			return start.node.Column - place[1]
		})
	return found
}

// lineAt returns the line, counted from 1, that offset is on.
func (reader *markReader) lineAt(offset int) int {
	build := reader.build
	if build.lineStarts == nil {
		build.indexLines()
	}
	line, found := slices.BinarySearch(build.lineStarts, offset)
	if found {
		line++
	}
	return line
}

// valueText returns the source from a node's text on, after its anchor and tag, or nil.
func (reader *markReader) valueText(node *yaml.Node) []byte {
	offset, ok := reader.build.offsetOf(node.Line, node.Column)
	if !ok {
		return nil
	}
	text := reader.build.data[offset:]
	for range 2 {
		if len(text) > 0 && (text[0] == '&' || text[0] == '!') {
			text = skipSpace(text[bytesUntil(text, separators):])
		}
	}
	return text
}

// quoteEnd returns the line a quoted scalar's closing quote is on, or 0 when it has none.
func (reader *markReader) quoteEnd(node *yaml.Node) int {
	if end, found := reader.quoteEnds[node]; found {
		return end
	}
	end := 0
	text := reader.valueText(node)
	quote := byte('\'')
	if node.Style&yaml.DoubleQuotedStyle != 0 {
		quote = '"'
	}
	if len(text) > 0 && text[0] == quote {
		line := reader.lineAt(len(reader.build.data) - len(text))
		for index := 1; index < len(text) && end == 0; index++ {
			char, size := utf8.DecodeRune(text[index:])
			if char == '\\' && quote == '"' && index+1 < len(text) {
				index++
				char, size = utf8.DecodeRune(text[index:])
			} else if char == '\'' && quote == '\'' && index+1 < len(text) && text[index+1] == '\'' {
				index++
				continue
			} else if rune(quote) == char {
				end = line
			}
			if strings.ContainsRune(lineBreaks, char) {
				line++
			}
			index += size - 1
		}
	}
	reader.quoteEnds[node] = end
	return end
}

// endsOnItsLine reports whether a plain scalar is all on its first line and is followed there by
// an indicator or a comment, so no line after it continues it.
func (reader *markReader) endsOnItsLine(node *yaml.Node) bool {
	text := reader.valueText(node)
	if !bytes.HasPrefix(text, []byte(node.Value)) {
		return false
	}
	rest := text[len(node.Value):]
	rest = rest[:bytesUntil(rest, lineBreaks)]
	return len(bytes.TrimLeft(rest, " \t")) > 0
}

// beforeNodes reports whether every line before line is blank, a comment, a directive or a
// document start, so a mark at the start of line is between tokens whatever follows it.
func beforeNodes(data []byte, line int) bool {
	before := true
	eachLine(data, func(_ int, text []byte) bool {
		if line--; line <= 0 {
			return false
		}
		trimmed := bytes.TrimLeft(text, " \t")
		if rest, start := bytes.CutPrefix(text, []byte("---")); start &&
			(len(rest) == 0 || rest[0] == ' ' || rest[0] == '\t') {
			trimmed = bytes.TrimLeft(rest, " \t")
		}
		before = len(trimmed) == 0 || trimmed[0] == '#' || text[0] == '%'
		return before
	})
	return before
}

// loadConfig loads the document from the text cfgv reads, with every byte order mark replaced and
// each replaced mark at the start of a line checked. It returns the data yaml.v3 read, or the
// result to report at once when a work limit is reached or a mark cannot be read as libyaml
// reads it. A syntax error before the first such mark is libyaml's too, as the text before it is
// the same.
func loadConfig(text []byte) ([]byte, *yaml.Node, *configResult, error) {
	content := map[int]bool{}
	for pass := 0; ; pass++ {
		marked, ok := markBOMs(text, content)
		if !ok {
			return nil, nil, &configResult{UnreadMarks: 1}, nil
		}
		data := asYAML11(marked.data)
		if tagPrefixBytes(data) > maxTagPrefixBytes {
			return nil, nil, &configResult{Truncated: true, TruncatedLimit: maxTagPrefixBytes}, nil
		}
		document, err := loadDocument(data)
		if len(marked.lines) == 0 {
			restoreMarks(document, marked.placeholder)
			return data, document, nil, err
		}
		unread := &configResult{UnreadMarks: len(marked.lines), UnreadMarkLine: marked.lines[0]}
		if err != nil {
			var malformed errMalformed
			if errors.As(err, &malformed) && malformed.line > 0 && (malformed.line < marked.lines[0] ||
				(beforeNodes(data, marked.lines[0]) &&
					(len(marked.lines) == 1 || malformed.line < marked.lines[1]))) {
				return data, nil, nil, err
			}
			return nil, nil, unread, nil
		}
		unread.UnreadMarks = 0
		var text []int
		for index, verdict := range readMarks(marked, document) {
			line := marked.lines[index]
			switch {
			case verdict == markUnread, (verdict == markText) != content[line] && pass > 0:
				if unread.UnreadMarks == 0 {
					unread.UnreadMarkLine = line
				}
				unread.UnreadMarks++
			case verdict == markText:
				text = append(text, line)
			}
		}
		if unread.UnreadMarks > 0 {
			return nil, nil, unread, nil
		}
		if len(text) == 0 || pass > 0 {
			restoreMarks(document, marked.placeholder)
			return data, document, nil, nil
		}
		// A mark inside a quoted scalar is text: the file is read again with it kept as text,
		// which moves no node, and each mark is checked again.
		for _, line := range text {
			content[line] = true
		}
	}
}
