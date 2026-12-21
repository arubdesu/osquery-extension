package precommit_hooks

import (
	"bytes"
	"strings"
)

// When yaml.v3 refuses a file, the text scans in disagree.go (unreadableText with detect set and
// refusalDisagreement) decide whether one of PyYAML's loaders could still read it. Those scans
// find comments, quoted scalars and flow collections by the characters around them, which is
// exact only for a small set of constructs. modeled checks that the file uses only that set, and
// a file outside it is never reported as malformed when it has any text those scans look at
// (rawPlaces): it lists nothing and is counted as precommit_config_unreadable_yaml.
//
// The set, read line by line in block context and token by token in a flow collection:
//   - in block context, a line is blank, a comment, or starts at its indentation with `- `,
//     `? ` or `: ` indicators, then a quoted scalar, a flow collection or a plain scalar. A plain
//     scalar there is a key that ends at `: ` or a `:` at the end of the line on that line, or a
//     value after a key or an indicator that ends at the end of its line or at ` #`. A quoted
//     scalar or a flow collection is followed by nothing, a comment after white space, or `: `.
//   - a value's plain scalar does not continue on the next line: a line after it that is not
//     blank or a comment is indented no further than the key or indicator before the value.
//   - a plain scalar in block context has no quote after white space, `[`, `{` or `,`, and no
//     `[` or `{` after white space, `[`, `{`, `,` or `:`.
//   - in a flow collection, a token is a quoted scalar after white space, a line break, `[`, `{`,
//     `,` or a `:` that follows a quoted scalar directly or after spaces, a nested collection, or
//     a plain scalar that has no quote after white space. A quoted scalar or a nested collection
//     is followed by `,`, the closing bracket, or, after a quoted scalar on the same line, `:`.
//   - a comment starts after white space or a line break, never directly after `[`, `{`, `,`,
//     `]`, `}`, `:` or a closing quote, where all three loaders also start one.
//
// Outside the set are, among others: a tab, NEL, LS or PS anywhere, an anchor, alias or tag, a
// block scalar header (`|` or `>`), a document marker other than `---` or `...` at the start of a
// line, a plain scalar continued on another line, a quote after white space inside a plain
// scalar, a `?` that starts a flow token, a `:` that starts one without white space after it, a
// `-` followed by white space in a flow collection, and a `:` after a flow collection. In a flow
// sequence, libyaml 0.2.5 and yaml.v3 consume the `:`, `,` or `]` after an empty explicit key and
// the pure-Python loader does not (nodeDisagreements in disagree.go), so only the pure-Python
// loader reads `ci: {x: [? ]}`. The scan does not tell a flow sequence from a flow mapping, so
// every `?` that starts a flow token is outside the set.

// refusedText returns the number of places and the first line of the text that makes a file
// yaml.v3 refused one to withhold as precommit_config_unreadable_yaml, or 0 and 0 when the file is
// malformed, and the limit reached when the file is rewritten and then nests past what yaml.v3
// reads. A file outside the modeled set counts every place rawPlaces finds, and one inside it is
// checked by unreadableText and refusalDisagreement.
func refusedText(data []byte) (count, line, limit int) {
	if !modeled(data) {
		count, line = rawPlaces(data)
		return count, line, 0
	}
	if count, line = unreadableText(data, nil, nil, true); count > 0 {
		return count, line, 0
	}
	return refusalDisagreement(data)
}

// rawPlaces returns the number of places in data, read as plain text with no comments or
// scalars, where the text scans look for a disagreement, and the line of the first, or 0 and 0:
// a `!` at the start of the file or after white space, a line break, `[`, `{`, `,`, `:` or `?`, a
// tab, an escape refusedEscapes finds, a `?` after the first `[` or `{`, and a `:` followed by `[`
// or `{`. A file with none has nothing any of the scans would count, so yaml.v3's refusal stands.
func rawPlaces(data []byte) (count, line int) {
	_, escapes := refusedEscapes(data)
	first := -1
	if len(escapes) > 0 {
		count, first = len(escapes), escapes[0]
	}
	flow := false
	for offset, char := range data {
		place := false
		switch char {
		case '!':
			place = offset == 0 || strings.IndexByte(" \t\n[{,:?", data[offset-1]) >= 0 ||
				bytes.HasSuffix(data[:offset], []byte("\u0085")) ||
				bytes.HasSuffix(data[:offset], []byte(" ")) ||
				bytes.HasSuffix(data[:offset], []byte(" "))
		case '\t':
			place = true
		case '[', '{':
			flow = true
		case '?':
			place = flow
		case ':':
			place = offset+1 < len(data) && (data[offset+1] == '[' || data[offset+1] == '{')
		}
		if place {
			if count++; first < 0 || offset < first {
				first = offset
			}
		}
	}
	if count == 0 {
		return 0, 0
	}
	return count, lineOf(data, first)
}

// The states of modeled's scan.
const (
	modelLine       = iota // block context, at the start of a line
	modelBlockToken        // block context, where a token can start
	modelBlockPlain        // block context, in a plain scalar
	modelBlockAfter        // block context, after a quoted scalar or a flow collection
	modelFlowToken         // in a flow collection, where a token can start
	modelFlowPlain         // in a flow collection, in a plain scalar
	modelFlowAfter         // in a flow collection, after a quoted scalar or a nested collection
)

// modeled reports whether data uses only the constructs the text scans read exactly, the set
// described at the top of this file. It is one pass over the text.
func modeled(data []byte) bool {
	if bytes.ContainsAny(data, "\t\u0085  ") {
		return false
	}
	// ended reports whether offset is at the end of data, a space or a line feed.
	ended := func(offset int) bool {
		return offset >= len(data) || data[offset] == ' ' || data[offset] == '\n'
	}
	// blankBefore reports whether offset is at the start of data or after a space or a line feed.
	blankBefore := func(offset int) bool {
		return offset == 0 || data[offset-1] == ' ' || data[offset-1] == '\n'
	}
	// toLineEnd returns the offset of the line feed that ends the line offset is on, or the end.
	toLineEnd := func(offset int) int {
		return offset + bytesUntil(data[offset:], "\n")
	}
	state, depth, lineStart := modelLine, 0, 0
	// parent is the column a plain value's next line would have to pass to continue it, or -1
	// at the start of a line, where a plain scalar must be a key. open is set when the last line
	// that was not blank or a comment ended in a plain value, whose parent is openParent.
	parent, open, openParent := -1, false, 0
	// plainStart is the column the block plain scalar or quoted scalar or flow collection being
	// read started at, and plainParent is parent when it started.
	plainStart, plainParent := 0, -1
	// afterClose is set in modelFlowAfter after a nested collection, and broken after a line
	// break there.
	afterClose, broken := false, false
	quoted := func(offset int) int {
		end := quoteEnd(data, offset)
		if index := bytes.LastIndexByte(data[offset:end], '\n'); index >= 0 {
			lineStart = offset + index + 1
		}
		return end
	}
	for offset := 0; offset < len(data); {
		char := data[offset]
		switch state {
		case modelLine:
			indent := offset
			for indent < len(data) && data[indent] == ' ' {
				indent++
			}
			switch {
			case indent == len(data):
				return true
			case data[indent] == '\n':
				offset, lineStart = indent+1, indent+1
				continue
			case data[indent] == '#':
				open, offset = false, toLineEnd(indent)
				continue
			case open && indent-offset > openParent:
				return false
			}
			open, parent, state, offset = false, -1, modelBlockToken, indent
			if indent == lineStart && (bytes.HasPrefix(data[indent:], []byte("---")) ||
				bytes.HasPrefix(data[indent:], []byte("..."))) && ended(indent+3) {
				offset = indent + 3
			}
		case modelBlockToken:
			column := offset - lineStart
			switch {
			case char == ' ':
				offset++
			case char == '\n':
				offset, lineStart, state = offset+1, offset+1, modelLine
			case char == '#':
				offset = toLineEnd(offset)
			case strings.IndexByte("-?:", char) >= 0 && ended(offset+1):
				parent = column
				offset++
			case char == '\'' || char == '"':
				plainStart, state = column, modelBlockAfter
				offset = quoted(offset)
			case char == '[' || char == '{':
				plainStart, depth, state = column, 1, modelFlowToken
				offset++
			case strings.IndexByte("&*!|>%@`,]}", char) >= 0:
				return false
			default:
				plainStart, plainParent, state = column, parent, modelBlockPlain
				offset++
			}
		case modelBlockPlain:
			previous := data[offset-1]
			switch {
			case char == '\n':
				if plainParent < 0 {
					return false
				}
				open, openParent = true, plainParent
				offset, lineStart, state = offset+1, offset+1, modelLine
			case char == ':' && ended(offset+1):
				parent, state = plainStart, modelBlockToken
				offset++
			case char == '#' && previous == ' ':
				if plainParent < 0 {
					return false
				}
				state, offset = modelBlockToken, toLineEnd(offset)
			case (char == '\'' || char == '"') && strings.IndexByte(" [{,", previous) >= 0,
				(char == '[' || char == '{') && strings.IndexByte(" [{,:", previous) >= 0:
				return false
			default:
				offset++
			}
		case modelBlockAfter:
			switch {
			case char == ' ':
				offset++
			case char == '\n':
				offset, lineStart, state = offset+1, offset+1, modelLine
			case char == '#' && data[offset-1] == ' ':
				offset = toLineEnd(offset)
			case char == ':' && ended(offset+1):
				parent, state = plainStart, modelBlockToken
				offset++
			default:
				return false
			}
		case modelFlowToken:
			switch {
			case char == ' ':
				offset++
			case char == '\n':
				offset, lineStart = offset+1, offset+1
			case char == '#':
				if !blankBefore(offset) {
					return false
				}
				offset = toLineEnd(offset)
			case char == '[' || char == '{':
				depth++
				offset++
			case char == ']' || char == '}':
				if depth--; depth == 0 {
					state = modelBlockAfter
				} else {
					state, afterClose, broken = modelFlowAfter, true, false
				}
				offset++
			case char == ',':
				offset++
			case char == '\'' || char == '"':
				if offset > 0 && !blankBefore(offset) && strings.IndexByte("[{,:", data[offset-1]) < 0 {
					return false
				}
				state, afterClose, broken = modelFlowAfter, false, false
				offset = quoted(offset)
			case strings.IndexByte("?:&*!|>%@`", char) >= 0, char == '-' && ended(offset+1):
				return false
			default:
				state = modelFlowPlain
				offset++
			}
		case modelFlowPlain:
			switch {
			case strings.IndexByte(",[]{}", char) >= 0:
				state = modelFlowToken
			case char == ':' && (offset+1 == len(data) || strings.IndexByte(" \n,[]{}", data[offset+1]) >= 0):
				state = modelFlowToken
				offset++
			case char == '#' && blankBefore(offset):
				state, offset = modelFlowToken, toLineEnd(offset)
			case (char == '\'' || char == '"') && blankBefore(offset):
				return false
			case char == '\n':
				offset, lineStart = offset+1, offset+1
			default:
				offset++
			}
		case modelFlowAfter:
			switch {
			case char == ' ':
				offset++
			case char == '\n':
				broken = true
				offset, lineStart = offset+1, offset+1
			case char == '#':
				if !blankBefore(offset) {
					return false
				}
				offset = toLineEnd(offset)
			case char == ',':
				state = modelFlowToken
				offset++
			case char == ']' || char == '}':
				state = modelFlowToken
			case char == ':' && !afterClose && !broken:
				state = modelFlowToken
				offset++
			default:
				return false
			}
		}
	}
	return state != modelBlockPlain || plainParent >= 0
}
