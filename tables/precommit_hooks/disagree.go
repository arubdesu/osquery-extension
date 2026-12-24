package precommit_hooks

import (
	"bytes"
	"slices"
	"sort"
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
//     (directiveLines), but for a `%YAML 1.1` or `%YAML 1.2` that starts the document
//     (versionAsComment).
//   - a tag: a `!` at the start of the file or after white space, a line break, `[`, `{`, `,`, `:`
//     or `?`, outside a comment and a quoted scalar (unreadableText). In a flow collection all
//     three scanners read a `:` or `?` as an indicator with no white space after it, so a tag can
//     follow either directly, as in `{?! "<<": x}`.
//   - a tab outside a comment and a quoted scalar (unreadableText).
//
// When yaml.v3 loads the file, its quoted scalars, its block scalars' text (blockText) and its plain
// scalars on one line with a `!` are found from yaml.v3's nodes (quotedSpans), and any node yaml.v3 gives a tag is withheld too,
// as is a flow plain scalar ending with `:`, a block scalar header followed by `#`, an explicit
// key in a flow sequence, or a flow mapping's key directly after its `?` (nodeDisagreements).
// When yaml.v3 refuses the file, a quoted scalar is taken to start at a quote after white space, a
// line break, `[`, `{` or `,`, or after a `:` that follows a quoted scalar directly or after
// spaces, and the file is then checked for text yaml.v3 refuses and one of PyYAML's loaders reads
// (refusalDisagreement). Those two scans run only on a file that uses the constructs fallback.go
// models (refusedText).
//
// The scan is one pass over the text. A comment is a `#` at the start of a line or after white
// space, to the end of its line. When yaml.v3 loads the file, a `#` directly after a quoted
// scalar's closing quote, after a flow collection's `[`, `{`, `,`, `]` or `}`, or after a `:` or
// `?` that follows one of those directly in a flow collection, starts one too, as all three
// scanners skip a comment wherever the next token can start (scan_to_next_token in PyYAML's
// scanner.py, yaml_parser_scan_to_next_token in libyaml's scanner.c and yaml.v3's scannerc.go).
// The flow collections are found from yaml.v3's nodes (flowStarts). Inside one, all three end a
// plain scalar at `[`, `{`, `,`, `]` and `}`, and an anchor or alias name has none of them, so
// each one outside a comment and a quoted scalar is an indicator. A `#` after any other
// character, as in the plain scalar `x,#y` outside a flow collection, is text. Text in a
// plain scalar over more than one line, or in a block scalar blockText does not find, is read as if
// it were outside one, so a file with a tab in one, or a `!` in one where a tag can start, is
// withheld too.

// span is the offsets of a scalar: a quoted one from its opening quote to after its closing one,
// a plain one on one line, which plain is set for, or the lines of a block one's text, which block
// is set for.
type span struct {
	start, end   int
	plain, block bool
}

// versionAsComment returns data with a `%YAML 1.1` or `%YAML 1.2` line that starts its document
// made a comment, a copy of the same length, or data when it has none. PyYAML's pure-Python loader
// takes any 1.x version and libyaml 0.2.5 takes these two (process_directives in parser.py,
// yaml_parser_process_directives in parser.c), and the version changes nothing in what either
// constructs, while yaml.v3 refuses 1.2. The line must be exact, with only blank lines and comments
// before it and between it and a line that starts with `---`, and no NEL, LS or PS up to there. Any
// other directive is left for directiveLines.
func versionAsComment(data []byte) []byte {
	directive := -1
	for offset := 0; offset < len(data); {
		line := data[offset : offset+bytesUntil(data[offset:], "\n")]
		if bytes.ContainsAny(line, "\u0085\u2028\u2029") {
			return data
		}
		text := bytes.TrimLeft(line, " ")
		switch {
		case len(text) == 0 || text[0] == '#':
		case directive < 0 && (string(line) == "%YAML 1.1" || string(line) == "%YAML 1.2"):
			directive = offset
		case directive >= 0 && (string(line) == "---" || bytes.HasPrefix(line, []byte("--- "))):
			data = bytes.Clone(data)
			data[directive] = '#'
			return data
		default:
			return data
		}
		offset += len(line) + 1
	}
	return data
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

// unreadableText returns the number of tags and tabs outside comments and the quoted and block
// spans in data, and the line of the first, or 0 and 0. A plain span is checked for tabs only, as a `!`
// after its first character is text. flows is the offsets of the `[` and `{` that start flow
// collections, in order, after which a `#` directly after an indicator or a closing quote starts a
// comment too. When detect is set, spans and flows are ignored and a quote after white space, a
// line break, `[`, `{` or `,`, or after a `:` that follows a quoted scalar directly or after
// spaces, starts a quoted scalar (quoteStart).
func unreadableText(data []byte, spans []span, flows []int, detect bool) (count, line int) {
	first := -1
	mark := func(offset int) {
		if count++; first < 0 {
			first = offset
		}
	}
	// blank is set after white space or a line break, and opener where a tag can start. closed is
	// the offset after the last quoted scalar and any spaces after it. depth is the number of flow
	// collections open, and ended is set directly after a closing quote or a flow indicator, where
	// all three scanners start a comment at a `#`.
	blank, opener, closed, depth, ended := true, true, -1, 0, false
	for offset := 0; offset < len(data); {
		for !detect && len(spans) > 0 && spans[0].start < offset {
			spans = spans[1:]
		}
		for !detect && len(flows) > 0 && flows[0] < offset {
			flows = flows[1:]
		}
		if !detect && len(spans) > 0 && spans[0].start == offset {
			if spans[0].plain {
				for index := offset; index < spans[0].end; index++ {
					if data[index] == '\t' {
						mark(index)
					}
				}
			}
			// A plain scalar on one line is followed by white space, a line break or an indicator,
			// so only a quoted scalar can be followed directly by a `#`.
			ended = !spans[0].plain && !spans[0].block
			// A block scalar's text ends after a line break.
			blank, opener = spans[0].block, spans[0].block
			offset = spans[0].end
			spans = spans[1:]
			continue
		}
		char, size := rune(data[offset]), 1
		if char >= utf8.RuneSelf {
			char, size = utf8.DecodeRune(data[offset:])
		}
		switch {
		case strings.ContainsRune(lineBreaks, char):
			blank, opener, ended = true, true, false
			offset += size
			continue
		case char == '#' && (blank || ended):
			if end := bytes.IndexAny(data[offset:], lineBreaks); end >= 0 {
				offset += end
			} else {
				offset = len(data)
			}
			continue
		case detect && (char == '\'' || char == '"') && quoteStart(data, offset, blank, closed):
			offset = quoteEnd(data, offset)
			blank, opener, closed = false, false, offset
			continue
		case char == '\t', char == '!' && opener:
			mark(offset)
		}
		if char == ' ' && offset == closed {
			closed = offset + 1
		}
		// A `[` or `{` that flows names, or any inside a flow collection, opens one. In a flow
		// collection a `:` or `?` directly after an indicator or a closing quote is an indicator
		// too, as all three read either there as one with no white space after it.
		indicator := false
		switch {
		case (char == '[' || char == '{') && (depth > 0 || (len(flows) > 0 && flows[0] == offset)):
			depth, indicator = depth+1, true
		case (char == ']' || char == '}') && depth > 0:
			depth, indicator = depth-1, true
		case depth > 0:
			indicator = char == ',' || (ended && (char == ':' || char == '?'))
		}
		ended = indicator
		blank = char == ' ' || char == '\t'
		opener = blank || strings.ContainsRune("[{,:?", char)
		offset += size
	}
	if count == 0 {
		return 0, 0
	}
	return count, lineOf(data, first)
}

// quoteStart reports whether a quote at offset starts a quoted scalar when yaml.v3 refused the
// file: after white space or a line break, which blank is set for, or `[`, `{` or `,`, or after a
// `:` directly after a quoted scalar and any spaces after it, which ended at closed. In a flow
// collection such as `{"entry":"x"}` or `{"entry" :"x"}`, all three loaders read a `:` as a value
// indicator, so the quote after it starts the value. Outside one, `"a":"x"` is refused by all
// three, as a `:` there needs white space after it.
func quoteStart(data []byte, offset int, blank bool, closed int) bool {
	if blank || offset == 0 {
		return blank
	}
	previous := data[offset-1]
	return strings.IndexByte("[{,", previous) >= 0 || (previous == ':' && closed == offset-1)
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
	place := func(at int) {
		if count++; count == 1 || at < line {
			line = at
		}
	}
	spans, flows := build.quotedSpans(root), build.flowStarts(root)
	if count, line = unreadableText(build.data, spans, flows, false); count == 0 {
		eachNode(root, func(node *yaml.Node) {
			if node.Style&yaml.TaggedStyle != 0 {
				place(node.Line)
			}
		})
	}
	build.nodeDisagreements(root, false, place)
	return count, line
}

// nodeDisagreements calls place with the line of each untagged node under root that the loaders
// read differently, and that unreadableText does not find:
//   - a plain scalar in a flow collection whose value ends with `:`. yaml.v3 ends a plain scalar
//     at a `:` only before white space or a line break, so `{extra: b:}` is "extra": "b:" and
//     `{extra:}` has the key "extra:". libyaml refuses a `:` before `,`, `?`, `[`, `]`, `{` or `}`
//     in a flow plain scalar ("found unexpected ':'"), and the pure-Python loader ends the scalar
//     before it, refusing `{extra: b:}` and reading `{extra:}` as "extra": None.
//   - a block scalar whose header is followed by `#` with no space, such as `|#c`. yaml.v3 and
//     libyaml read the `#` as a comment, and the pure-Python loader refuses it ("expected
//     chomping or indentation indicators").
//   - a mapping in a flow sequence that starts at an explicit key's `?`, such as `[? a]` or
//     `[?,: v]`. When the next token is `:`, `,` or `]`, libyaml 0.2.5 and yaml.v3 consume it with
//     the empty key (yaml_parser_parse_flow_sequence_entry_mapping_key in parser.c), and the
//     pure-Python loader leaves it for the next state (parse_flow_sequence_entry_mapping_key in
//     parser.py), so `[?,: v]` loads in libyaml as [{None: "v"}] and is refused by the pure-Python
//     loader. Every explicit key in a flow sequence is withheld, as a configuration needs none.
//   - a key in a flow mapping that starts directly after an explicit key's `?`, such as
//     `{?&a b: c}` or `{?'b': c}`. All three scanners read a `?` in a flow collection as the
//     indicator whatever follows it (check_key in PyYAML's scanner.py, yaml_parser_fetch_next_token
//     in libyaml's and yaml.v3's scanners), so a tag, an anchor, an alias, a quote, a bracket or a
//     plain scalar can follow it directly. Only white space after the `?`, or the `,`, `:` or `}`
//     after an empty key, as in `{?, a: b}`, is read here, and a key that starts with `!` there is
//     a tag unreadableText finds.
//
// Aliases are not followed, so each node is read once. checkAnchors has bounded the depth, and
// the recursion allocates nothing, so a long flow sequence costs no stack of its items.
func (build *construction) nodeDisagreements(node *yaml.Node, inFlow bool, place func(line int)) {
	switch {
	case node == nil || node.Kind == yaml.AliasNode:
	case node.Kind != yaml.ScalarNode:
		inFlow = inFlow || node.Style&yaml.FlowStyle != 0
		flow := node.Style&yaml.FlowStyle != 0
		// A mapping in a flow sequence that starts at `?` is counted once, as a whole.
		flowMapping := flow && node.Kind == yaml.MappingNode && !build.explicitKey(node)
		for index, child := range node.Content {
			if (flow && node.Kind == yaml.SequenceNode && build.explicitKey(child)) ||
				(flowMapping && index%2 == 0 && build.keyAfterIndicator(child)) {
				place(child.Line)
			}
			build.nodeDisagreements(child, inFlow, place)
		}
	case node.Style&yaml.TaggedStyle != 0:
	case inFlow && plain(node) && strings.HasSuffix(node.Value, ":"):
		place(node.Line)
	case node.Style&(yaml.LiteralStyle|yaml.FoldedStyle) != 0 && build.headerComment(node):
		place(node.Line)
	}
}

// explicitKey reports whether node is a mapping whose source starts with `?`, which in a flow
// sequence is a mapping yaml.v3 starts at an explicit key's indicator. A mapping with an implicit
// key starts at its key, and an anchor or tag before `?` there is refused by all three loaders.
func (build *construction) explicitKey(node *yaml.Node) bool {
	if node == nil || node.Kind != yaml.MappingNode {
		return false
	}
	offset, ok := build.offsetOf(node.Line, node.Column)
	return ok && build.data[offset] == '?'
}

// keyAfterIndicator reports whether a flow mapping's key starts directly after a `?`, and is
// neither an empty key, which yaml.v3 places at the `,`, `:` or `}` after the `?`, nor a key
// starting with `!`. In a file yaml.v3 loads, a `?` right before a flow mapping's key is always
// the explicit key's indicator, as a plain scalar in a flow collection ends at a `?`.
func (build *construction) keyAfterIndicator(key *yaml.Node) bool {
	offset, ok := build.offsetOf(key.Line, key.Column)
	return ok && offset > 0 && build.data[offset-1] == '?' &&
		strings.IndexByte("!,:}", build.data[offset]) < 0
}

// headerComment reports whether a block scalar's header, after any anchor, is followed by `#`
// with no white space between them.
func (build *construction) headerComment(node *yaml.Node) bool {
	offset, ok := build.offsetOf(node.Line, node.Column)
	if !ok {
		return false
	}
	text := build.data[offset:]
	if text[0] == '&' {
		text = skipSpace(text[bytesUntil(text, separators):])
	}
	if len(text) == 0 || (text[0] != '|' && text[0] != '>') {
		return false
	}
	text = bytes.TrimLeft(text[1:], "+-123456789")
	return len(text) > 0 && text[0] == '#'
}

// quotedSpans returns the span of each quoted scalar under root, of each block scalar's text, and
// of each plain scalar on one line with a `!` whose source is its value, in order. A scalar is placed at its anchor when it has one,
// which is skipped with any white space and comments after it. A scalar placed at a tag has no
// span, so the tag is found. Aliases are not followed, so each scalar is read once, and the spans
// do not overlap, so the scan is linear in the file.
func (build *construction) quotedSpans(root *yaml.Node) []span {
	var spans []span
	eachNode(root, func(node *yaml.Node) {
		quoted := node.Style&(yaml.SingleQuotedStyle|yaml.DoubleQuotedStyle) != 0
		block := node.Style&(yaml.LiteralStyle|yaml.FoldedStyle) != 0
		if node.Kind != yaml.ScalarNode || (!quoted && !block && (!plain(node) ||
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
		case block:
			if from, end, found := blockText(build.data, start, node.Value); found {
				spans = append(spans, span{start: from, end: end, block: true})
			}
		case !quoted && bytes.HasPrefix(text, []byte(node.Value)):
			spans = append(spans, span{start: start, end: start + len(node.Value), plain: true})
		}
	})
	slices.SortFunc(spans, func(left, right span) int { return left.start - right.start })
	return spans
}

// blockText returns the offsets of the lines of a block scalar's text, from the line after its
// header, which starts at start, to the end of its last line. All three loaders take the first line
// with a character other than a space to set the indentation, and end the text before the next such
// line with fewer spaces before it, so every character between is text, a `!` or a tab included
// (scan_block_scalar in PyYAML's scanner.py, yaml_parser_scan_block_scalar in libyaml's scanner.c
// and yaml.v3's scannerc.go). A header with an indentation indicator, and a scalar whose value has
// only spaces and line breaks, which can end before that first line, are not found.
func blockText(data []byte, start int, value string) (from, end int, found bool) {
	header := start + bytesUntil(data[start:], lineBreaks)
	if len(strings.Trim(value, " "+lineBreaks)) == 0 || (data[start] != '|' && data[start] != '>') ||
		bytes.ContainsAny(data[start:min(start+3, header)], "123456789") {
		return 0, 0, false
	}
	indent := -1
	for offset := header; offset < len(data); {
		_, size := utf8.DecodeRune(data[offset:])
		offset += size
		if from == 0 {
			from, end = offset, offset
		}
		text := bytes.TrimLeft(data[offset:], " ")
		spaces := len(data) - offset - len(text)
		offset += spaces
		if first, _ := utf8.DecodeRune(text); len(text) > 0 && !strings.ContainsRune(lineBreaks, first) {
			if indent < 0 {
				indent = spaces
			}
			if spaces < indent {
				return from, end, true
			}
		}
		offset += bytesUntil(data[offset:], lineBreaks)
		_, size = utf8.DecodeRune(data[offset:])
		end = offset + size
	}
	return from, end, indent >= 0
}

// flowStarts returns the offset of the `[` or `{` that starts each flow collection under root, in
// order and once each, as a flow mapping of one pair in a flow sequence starts where its key does.
// A collection is placed at its anchor when it has one, which is skipped with any white space and
// comments after it. One placed at a tag has no offset, and a tag withholds the file anyway, as
// does a quoted scalar with no span, so the quoted scalars in each collection found are skipped
// whole. Aliases are not followed, so each collection is read once.
func (build *construction) flowStarts(root *yaml.Node) []int {
	var starts []int
	eachNode(root, func(node *yaml.Node) {
		if (node.Kind != yaml.SequenceNode && node.Kind != yaml.MappingNode) ||
			node.Style&yaml.FlowStyle == 0 {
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
		if len(text) > 0 && (text[0] == '[' || text[0] == '{') {
			starts = append(starts, len(build.data)-len(text))
		}
	})
	slices.Sort(starts)
	return slices.Compact(starts)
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

// maxSimpleKeyLen is the most characters PyYAML's loaders read in a mapping key with no `?` before
// it, and in the line a key is on up to its `:` (stale_possible_simple_keys in scanner.py).
const maxSimpleKeyLen = 1024

// withoutSlashEscapes returns data, which yaml.v3 refused, with the backslash of each `\/` escape in
// a double-quoted scalar removed, and the document yaml.v3 then loads, or nil and nil when it loads
// none. libyaml 0.2.5 and the pure-Python loader read the escape as `/`, so the text without the
// backslash is the same document to them, on the same lines. textRegions finds the scalars, which
// is a guess in a file outside the modeled set, so the document counts only when yaml.v3's nodes
// put every `/` that lost its backslash in a double-quoted scalar. A line with an escape that is
// longer than maxSimpleKeyLen could be a key only the shorter text is short enough for, so the file
// is left as it is.
func withoutSlashEscapes(data []byte) ([]byte, *yaml.Node) {
	_, escapes := refusedEscapes(data)
	if len(escapes) == 0 {
		return nil, nil
	}
	regions := textRegions(data)
	text := make([]byte, 0, len(data))
	// slashes is the offset in text of each `/` that lost its backslash.
	var slashes []int
	last, lineEnd := 0, 0
	for _, offset := range escapes {
		if found, ok := regionAt(regions, offset); data[offset+1] != '/' || !ok || !found.double {
			continue
		}
		if offset >= lineEnd {
			lineEnd = offset + bytesUntil(data[offset:], "\n")
			if lineEnd-bytes.LastIndexByte(data[:offset], '\n')-1 > maxSimpleKeyLen {
				return nil, nil
			}
		}
		text = append(text, data[last:offset]...)
		slashes = append(slashes, len(text))
		last = offset + 1
	}
	if len(slashes) == 0 {
		return nil, nil
	}
	text = append(text, data[last:]...)
	document, err := loadDocument(text)
	if err != nil {
		return nil, nil
	}
	spans := newConstruction(text).quotedSpans(document)
	for _, offset := range slashes {
		for len(spans) > 0 && spans[0].end <= offset {
			spans = spans[1:]
		}
		if len(spans) == 0 || spans[0].start >= offset || text[spans[0].start] != '"' ||
			spans[0].plain || spans[0].block {
			return nil, nil
		}
	}
	return text, document
}

// refusalDisagreement returns the number of places and the first line of the text in data that
// yaml.v3 refuses and one of PyYAML's loaders reads, when yaml.v3 refused data, or 0 and 0:
//   - an escape in a double-quoted scalar: `\/`, which yaml.v3 refuses and libyaml 0.2.5 and the
//     pure-Python loader read as `/`, in a file withoutSlashEscapes does not read, and a `\u` or `\U` escape of a UTF-16 surrogate, which
//     libyaml and yaml.v3 refuse and the pure-Python loader reads as that code point
//     (refusedEscapes).
//   - in a flow collection, a `?` after a character other than white space, a line break, `[`,
//     `{` or `,`, or after white space inside a plain scalar. yaml.v3 and the pure-Python loader
//     end a plain scalar there and refuse `[https://example.com/?a=b]` and `[a ?b]`, and libyaml
//     keeps the `?` in the scalar.
//   - in a flow collection, a `:` followed by `[` or `{`. libyaml and yaml.v3 refuse `{x:[1]}`,
//     and the pure-Python loader reads it as "x": [1].
//
// Each is rewritten, the `?` as `x` and the `:` with a space after it, and the places count only
// when the rewritten file then loads and has no `\'` escape, which libyaml refuses too, so the
// file is parsed once more at most, after the once withoutSlashEscapes can. A file with a `?` rewritten and also a surrogate escape or a
// `:` rewritten is one neither of PyYAML's loaders reads, so nothing counts and it is not parsed
// again. When the rewritten file nests past the 10,000 levels yaml.v3 reads, nothing counts and
// the limit is returned, as the file is not decided. Comments, quoted scalars and flow collections
// are found as unreadableText finds them when yaml.v3 refuses the file (flowMarks). An escape
// counts when it is in a double-quoted scalar (escapePlaces).
func refusalDisagreement(data []byte) (count, line, limit int) {
	regions := textRegions(data)
	rewritten, escapes := refusedEscapes(data)
	marks, colons := flowMarks(data, regions)
	if len(escapes)+len(marks)+len(colons) == 0 {
		return 0, 0, 0
	}
	places, surrogate := escapePlaces(data, regions, escapes, len(marks)+len(colons) > 0)
	// libyaml reads `\/` and a `?` in a flow plain scalar, and the pure-Python loader reads `\/`,
	// a surrogate escape and a `:` before a bracket, so a file with rewrites of both kinds is one
	// neither reads.
	if (surrogate || len(colons) > 0) && len(marks) > 0 {
		return 0, 0, 0
	}
	if len(marks) > 0 && len(escapes) == 0 {
		rewritten = bytes.Clone(data)
	}
	for _, offset := range marks {
		rewritten[offset] = 'x'
	}
	if len(colons) > 0 {
		spaced := make([]byte, 0, len(rewritten)+len(colons))
		last := 0
		for _, offset := range colons {
			spaced = append(append(spaced, rewritten[last:offset+1]...), ' ')
			last = offset + 1
		}
		rewritten = append(spaced, rewritten[last:]...)
	}
	document, err := loadDocument(rewritten)
	if limit := limitOf(err); limit > 0 {
		return 0, 0, limit
	}
	if err != nil || newConstruction(rewritten).checkEscapes(document) != nil {
		return 0, 0, 0
	}
	places = append(append(places, marks...), colons...)
	return len(places), lineOf(data, slices.Min(places)), 0
}

// escapePlaces returns the escapes refusalDisagreement counts, and whether one of them is a
// surrogate escape: those in a double-quoted scalar. When there is none and no `?` or `:` is
// rewritten, so an escape is what yaml.v3 refused, those outside a comment count, or all of them
// when every one is in a comment, as text outside a double-quoted scalar can look like an escape
// and the rewrite keeps it plain text there.
func escapePlaces(data []byte, regions []region, escapes []int, flowRewrites bool) ([]int, bool) {
	var places []int
	keep := func(want func(region, bool) bool) {
		for _, offset := range escapes {
			if found, ok := regionAt(regions, offset); want(found, ok) {
				places = append(places, offset)
			}
		}
	}
	keep(func(found region, ok bool) bool { return ok && found.double })
	if len(places) == 0 && !flowRewrites {
		keep(func(found region, ok bool) bool { return !ok || !found.comment })
		if len(places) == 0 {
			places = slices.Clone(escapes)
		}
	}
	surrogate := false
	for _, offset := range places {
		surrogate = surrogate || data[offset+1] != '/'
	}
	return places, surrogate
}

// flowMarks returns the offsets of each `?` and of each `:` refusalDisagreement rewrites, both
// outside regions and inside a flow collection, in order. A `[` or `{` outside regions opens a
// flow collection when it is at the start of the file or after white space, a line break, `[`,
// `{`, `,` or `:`, or is already inside one, and a `]` or `}` inside one closes it. A `:` after a
// quoted scalar, directly or after spaces, as in `{"d":[1]}` or `{"d" :[1]}`, is not rewritten, as
// all three loaders read it as a value indicator.
func flowMarks(data []byte, regions []region) (marks, colons []int) {
	// inPlain is set once a plain scalar in a flow collection has begun, and stays set across
	// white space and line breaks inside it, as libyaml continues the scalar there.
	depth, opener, closed, inPlain := 0, true, -1, false
	for offset := 0; offset < len(data); {
		if len(regions) > 0 && regions[0].start == offset {
			offset, opener, inPlain = regions[0].end, false, false
			if !regions[0].comment {
				closed = offset
			}
			regions = regions[1:]
			continue
		}
		char, size := rune(data[offset]), 1
		if char >= utf8.RuneSelf {
			char, size = utf8.DecodeRune(data[offset:])
		}
		switch {
		case (char == '[' || char == '{') && (opener || depth > 0):
			depth++
		case (char == ']' || char == '}') && depth > 0:
			depth--
		case char == '?' && depth > 0 && (!opener || inPlain):
			marks = append(marks, offset)
		case char == ':' && depth > 0 && offset != closed && offset+1 < len(data) &&
			(data[offset+1] == '[' || data[offset+1] == '{'):
			colons = append(colons, offset)
		}
		switch {
		case char == ' ' && offset == closed:
			closed = offset + 1
		case depth == 0 || strings.ContainsRune("[]{},", char):
			inPlain = false
		case char == ':' && flowValueIndicator(data[offset+1:]):
			inPlain = false
		case !strings.ContainsRune(separators, char) && (char != '?' || !opener):
			inPlain = true
		}
		opener = strings.ContainsRune(separators+"[{,:", char)
		offset += size
	}
	return marks, colons
}

// flowValueIndicator reports whether a `:` in a flow collection followed by after ends a plain
// scalar: at the end of the file, or before white space, a line break or a flow indicator.
func flowValueIndicator(after []byte) bool {
	if len(after) == 0 {
		return true
	}
	next, _ := utf8.DecodeRune(after)
	return strings.ContainsRune(separators+"[]{},", next)
}

// region is the offsets of a comment or a quoted scalar, which double is set for when it is
// double-quoted.
type region struct {
	start, end      int
	comment, double bool
}

// textRegions returns the comments and quoted scalars in data, in order, found as unreadableText
// finds them when detect is set.
func textRegions(data []byte) []region {
	var regions []region
	blank, closed := true, -1
	for offset := 0; offset < len(data); {
		char, size := rune(data[offset]), 1
		if char >= utf8.RuneSelf {
			char, size = utf8.DecodeRune(data[offset:])
		}
		switch {
		case strings.ContainsRune(lineBreaks, char):
			blank = true
			offset += size
			continue
		case char == '#' && blank:
			end := offset + bytesUntil(data[offset:], lineBreaks)
			regions = append(regions, region{start: offset, end: end, comment: true})
			offset = end
			continue
		case (char == '\'' || char == '"') && quoteStart(data, offset, blank, closed):
			end := quoteEnd(data, offset)
			regions = append(regions, region{start: offset, end: end, double: char == '"'})
			offset, blank, closed = end, false, end
			continue
		}
		if char == ' ' && offset == closed {
			closed = offset + 1
		}
		blank = char == ' ' || char == '\t'
		offset += size
	}
	return regions
}

// regionAt returns the region of regions that offset is in.
func regionAt(regions []region, offset int) (region, bool) {
	index := sort.Search(len(regions), func(index int) bool { return regions[index].end > offset })
	if index < len(regions) && regions[index].start <= offset {
		return regions[index], true
	}
	return region{}, false
}

// refusedEscapes returns data with each `\/`, and each `\uXXXX` or `\UXXXXXXXX` escape of a
// code point from U+D800 to U+DFFF, whose backslash ends an odd run of backslashes rewritten as
// an escape all three read, the same length, and the offset of each, or data and nil when there
// is none. `\/` becomes `\\` and a surrogate's hex digits become those of a space. Text outside a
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
