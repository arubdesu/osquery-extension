package precommit_hooks

import (
	"bytes"
	"strconv"
	"unicode/utf8"
)

// yaml.v3 gives a node the tag `!!str` both for the standard tag tag:yaml.org,2002:str and for a
// tag whose text is `!!str`, and gives no tag for `!`. libyaml, which PyYAML's CSafeLoader uses,
// keeps the text: the handle `!!` is replaced by tag:yaml.org,2002: and percent escapes are
// decoded (yaml_parser_scan_tag and yaml_parser_scan_tag_uri in scanner.c,
// yaml_parser_parse_node in parser.c). So `!<%21!str>` or `!%21str` is the tag `!!str`, which no
// constructor takes, and `!<%21>` is the non-specific tag `!`. The tags here are read from the
// source as libyaml reads them. A file with a %TAG directive is withheld (withheldSyntax), so
// `!` and `!!` are the only handles with a prefix.

// eachPrologueLine calls visit with the offset and text of each line before the document: blank
// lines, comments and directives.
func eachPrologueLine(data []byte, visit func(offset int, line []byte)) {
	eachLine(data, func(offset int, line []byte) bool {
		trimmed := bytes.TrimLeft(line, " \t\r")
		if len(trimmed) == 0 || trimmed[0] == '#' {
			return true
		}
		if line[0] != '%' {
			return false
		}
		visit(offset, line)
		return true
	})
}

// eachLine calls visit with the offset and text of each line, each ended by any of the line
// breaks libyaml and yaml.v3 count, until visit returns false.
func eachLine(data []byte, visit func(offset int, line []byte) bool) {
	for offset := 0; offset < len(data); {
		end := bytes.IndexAny(data[offset:], lineBreaks)
		breakSize := 1
		if end < 0 {
			end = len(data) - offset
		} else {
			_, breakSize = utf8.DecodeRune(data[offset+end:])
		}
		if !visit(offset, data[offset:offset+end]) {
			return
		}
		offset += end + breakSize
	}
}

// expandTag returns the tag libyaml gives the tag token at the start of text: a verbatim tag
// decoded, `!` followed by no tag character the non-specific tag `!`, or a handle's prefix
// followed by the decoded suffix. It returns "" when text does not start with a tag or names a
// handle with no prefix.
func expandTag(text []byte) string {
	if len(text) == 0 || text[0] != '!' {
		return ""
	}
	if len(text) > 1 && text[1] == '<' {
		end := bytes.IndexByte(text, '>')
		if end < 0 {
			return ""
		}
		return decodeTagURI(text[2:end])
	}
	handle, suffixStart := "!", 1
	handleEnd := 1
	for handleEnd < len(text) && isWordChar(text[handleEnd]) {
		handleEnd++
	}
	if handleEnd < len(text) && text[handleEnd] == '!' {
		handle, suffixStart = string(text[:handleEnd+1]), handleEnd+1
	}
	suffixEnd := suffixStart
	for suffixEnd < len(text) && (isWordChar(text[suffixEnd]) ||
		bytes.IndexByte([]byte(tagURIMarks), text[suffixEnd]) >= 0) {
		suffixEnd++
	}
	suffix := decodeTagURI(text[suffixStart:suffixEnd])
	if handle == "!" && suffix == "" {
		return "!"
	}
	switch handle {
	case "!":
		return "!" + suffix
	case "!!":
		return "tag:yaml.org,2002:" + suffix
	}
	return ""
}

// tagURIMarks are the characters other than letters, digits, `_` and `-` that libyaml reads in a
// tag outside `!<...>`.
const tagURIMarks = ";/?:@&=+$.%!~*'()"

// isWordChar reports whether a byte is a letter, a digit, `_` or `-`, which libyaml reads in a
// tag handle (IS_ALPHA in yaml_private.h).
func isWordChar(char byte) bool {
	return (char >= '0' && char <= '9') || (char >= 'A' && char <= 'Z') ||
		(char >= 'a' && char <= 'z') || char == '_' || char == '-'
}

// decodeTagURI decodes the percent escapes in a tag. yaml.v3 has already refused
// an escape libyaml refuses.
func decodeTagURI(text []byte) string {
	if bytes.IndexByte(text, '%') < 0 {
		return string(text)
	}
	decoded := make([]byte, 0, len(text))
	for index := 0; index < len(text); index++ {
		if text[index] == '%' && index+2 < len(text) {
			if octet, err := strconv.ParseUint(string(text[index+1:index+3]), 16, 8); err == nil {
				decoded = append(decoded, byte(octet))
				index += 2
				continue
			}
		}
		decoded = append(decoded, text[index])
	}
	return string(decoded)
}
