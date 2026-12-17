package precommit_hooks

import (
	"bytes"
	"strconv"
	"strings"
	"unicode/utf8"
)

// yaml.v3 gives a node the tag `!!str` both for the standard tag tag:yaml.org,2002:str and for a
// tag whose text is `!!str`, and gives no tag for `!`. libyaml, which PyYAML's CSafeLoader uses,
// keeps the text: a handle is replaced by the prefix its %TAG directive names, `!` and `!!` by
// default, and percent escapes are decoded (yaml_parser_scan_tag and
// yaml_parser_scan_tag_uri in scanner.c, yaml_parser_parse_node in parser.c). So `!<%21!str>`,
// `!%21str`, or `!e!str` after `%TAG !e! !!`, is the tag `!!str`, which no constructor takes, and
// `!<%21>` is the non-specific tag `!`. The tags here are read from the source as libyaml reads
// them.

// tagPrefixes returns the prefix each tag handle stands for: `!` for `!` and tag:yaml.org,2002:
// for `!!`, unless a %TAG directive in the prologue names another, and each other handle a %TAG
// directive names. A prefix is percent-decoded as libyaml decodes it. yaml.v3 has already refused
// a directive libyaml refuses.
func tagPrefixes(data []byte) map[string]string {
	prefixes := map[string]string{"!": "!", "!!": "tag:yaml.org,2002:"}
	eachPrologueLine(data, func(_ int, line []byte) {
		if handle, prefix, ok := tagDirective(line); ok {
			prefixes[string(handle)] = decodeTagURI(prefix)
		}
	})
	return prefixes
}

// tagDirective returns the handle and the prefix a %TAG directive line names.
func tagDirective(line []byte) (handle, prefix []byte, ok bool) {
	if len(line) <= 4 || !bytes.HasPrefix(line, []byte("%TAG")) ||
		(line[4] != ' ' && line[4] != '\t') {
		return nil, nil, false
	}
	fields := bytes.FieldsFunc(line[4:], func(char rune) bool { return char == ' ' || char == '\t' })
	if len(fields) < 2 {
		return nil, nil, false
	}
	return fields[0], fields[1], true
}

// maxTagPrefixBytes bounds the %TAG prefix bytes the tags of one file can expand to. yaml.v3
// copies a handle's prefix into every tag that names the handle while it decodes, before any work
// budget applies, so a long prefix that many tags name would otherwise cost the prefix's length
// times the tags in memory.
const maxTagPrefixBytes = 1 << 21

// tagPrefixBytes returns at least the %TAG prefix bytes the tags of a file expand to: the longest
// prefix of any line that starts with a %TAG directive, a later document's included, times the
// `!` characters in the file, as every tag starts with one. It is 0 when there is no directive.
func tagPrefixBytes(data []byte) int {
	longest := 0
	eachLine(data, func(_ int, line []byte) bool {
		if _, prefix, ok := tagDirective(line); ok {
			longest = max(longest, len(prefix))
		}
		return true
	})
	if longest == 0 {
		return 0
	}
	return longest * bytes.Count(data, []byte("!"))
}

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
func expandTag(text []byte, prefixes map[string]string) string {
	if len(text) == 0 || text[0] != '!' {
		return ""
	}
	if len(text) > 1 && text[1] == '<' {
		end := bytes.IndexByte(text, '>')
		if end < 0 {
			return ""
		}
		return beforeNUL(decodeTagURI(text[2:end]))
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
	suffix := beforeNUL(decodeTagURI(text[suffixStart:suffixEnd]))
	if handle == "!" && suffix == "" {
		return "!"
	}
	prefix, named := prefixes[handle]
	if !named {
		return ""
	}
	return beforeNUL(prefix) + suffix
}

// beforeNUL returns a decoded tag part up to its first NUL, as libyaml measures each part with
// strlen when it joins them (parse_node in parser.c) and PyYAML reads the tag as a C string.
func beforeNUL(text string) string {
	if end := strings.IndexByte(text, 0); end >= 0 {
		return text[:end]
	}
	return text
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

// decodeTagURI decodes the percent escapes in a tag or %TAG prefix. yaml.v3 has already refused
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
