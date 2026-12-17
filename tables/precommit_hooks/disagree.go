package precommit_hooks

import (
	"bytes"
	"strings"
	"unicode/utf8"

	"gopkg.in/yaml.v3"
)

// The YAML constructs yaml.v3 3.0.1 reads differently from libyaml 0.2.5, which PyYAML's
// CSafeLoader uses, and those PyYAML's two loaders read differently from each other. A file with
// one lists nothing and is reported with precommit_config_unreadable_yaml, the number of places
// and the line of the first, never as malformed, because pre-commit loads it, or loads it with
// one loader.
//
// Tag and directive edges are not modeled. Before a file is parsed, it is withheld when its text
// has a tag followed by a tab, `,`, `]` or `}`, a non-specific tag that can be on an empty scalar,
// any %TAG directive, or a %YAML directive other than 1.1 or 1.2 (withheldSyntax). Some files that pre-commit loads, and some it refuses, are
// withheld with them.
//
// A file yaml.v3 refuses is then checked for `\/` in a double-quoted scalar, which libyaml reads
// as `/` and yaml.v3 refuses. Each `\/` whose backslash is not itself escaped is replaced by `\\`,
// the same length, which is a valid escape in a double-quoted scalar and plain text anywhere else,
// where neither character is an indicator, so every node keeps its place. When yaml.v3 then loads
// the file, the `\/` was what it refused.
//
// A file yaml.v3 loads is checked for:
//   - a node whose tag yaml.v3 reads differently from the source as libyaml reads it (sourceTag).
//   - a tag with a percent-decoded NUL, which libyaml ends at the NUL, as it joins the handle's
//     prefix and the suffix with strlen (parse_node in parser.c), and PyYAML's pure-Python loader,
//     which pre-commit uses when PyYAML has no libyaml, keeps whole, so `!!str%00x` is a string to
//     one loader and refused by the other.

// withheldSyntax returns the number of places and the first line of the tag and directive text
// this table does not read, or 0 and 0: a tag followed by a tab or by `,`, `]` or `}`, a
// non-specific tag followed by what bareNonSpecific takes, any line
// that starts with `%TAG`, and any line that starts with `%YAML` and is not `%YAML 1.1` or
// `%YAML 1.2`, followed by blanks and an optional comment. A tag is a `!` at the start of the
// file or after white space, a line break, `[`, `{`, `,` or `:`, and runs to the `>` of a
// verbatim `!<...>` or over the characters libyaml's yaml_parser_scan_tag_uri takes. Text in a
// comment or a scalar can look like a tag, and is withheld too.
func withheldSyntax(data []byte) (count, line int) {
	first := -1
	mark := func(offset int) {
		if count++; first < 0 || offset < first {
			first = offset
		}
	}
	eachLine(data, func(offset int, text []byte) bool {
		if bytes.HasPrefix(text, []byte("%TAG")) ||
			bytes.HasPrefix(text, []byte("%YAML")) && !readVersion(text[len("%YAML"):]) {
			mark(offset)
		}
		return true
	})
	for offset := 0; offset < len(data); offset++ {
		if data[offset] != '!' || !tagStarts(data[:offset]) {
			continue
		}
		end := offset + 1
		if end < len(data) && data[end] == '<' {
			for end++; end < len(data) && data[end] != '>' && verbatimChar(data[end]); end++ {
			}
			if end == len(data) || data[end] != '>' {
				offset = end - 1
				continue
			}
			end++
		} else {
			for end < len(data) && tagURIChar(data[end]) {
				end++
			}
		}
		if end < len(data) && strings.IndexByte("\t,]}", data[end]) >= 0 ||
			bareNonSpecific(data[offset:end], data[end:]) {
			mark(offset)
		}
		// The characters a tag takes are not the start of another.
		offset = end - 1
	}
	if count == 0 {
		return 0, 0
	}
	return count, lineOf(data, first)
}

// bareNonSpecific reports whether tag is the non-specific tag `!`, written `!`, `!<!>` or
// `!<%21>`, and after is spaces, optionally an anchor and spaces, and then a line break, the end
// of the file, a comment, `:` or a flow indicator that ends a node. Such a tag can be on an empty
// scalar, which CSafeLoader constructs as "" and PyYAML's pure-Python loader resolves as null
// (parse_node in parser.py), so a string value is one loader's and refused by the other.
func bareNonSpecific(tag, after []byte) bool {
	if expandTag(tag) != "!" {
		return false
	}
	after = bytes.TrimLeft(after, " \t")
	if len(after) > 0 && after[0] == '&' {
		after = bytes.TrimLeft(after[1+anchorLength(after[1:]):], " \t")
	}
	return len(after) == 0 || strings.IndexByte("#:,]}", after[0]) >= 0 ||
		bytesUntil(after, lineBreaks) == 0
}

// readVersion reports whether the text after `%YAML` is blanks, the version 1.1 or 1.2, and
// nothing after it but blanks and a comment.
func readVersion(text []byte) bool {
	version := bytes.TrimLeft(text, " \t")
	if len(version) == len(text) || !bytes.HasPrefix(version, []byte("1.1")) &&
		!bytes.HasPrefix(version, []byte("1.2")) {
		return false
	}
	rest := bytes.TrimLeft(version[3:], " \t")
	return len(rest) == 0 || rest[0] == '#'
}

// tagStarts reports whether a `!` after before starts a tag: before is empty or ends with white
// space, a line break, `[`, `{`, `,` or `:`.
func tagStarts(before []byte) bool {
	if len(before) == 0 {
		return true
	}
	char, _ := utf8.DecodeLastRune(before)
	return strings.ContainsRune(lineBreaks+" \t[{,:", char)
}

// refusalDisagreement returns the number of places and the first line of a `\/` escape in data,
// which yaml.v3 refused, or 0 and 0. Each `\/` is rewritten, and the places count only when the
// rewritten file then loads and has no `\'` escape, which libyaml refuses too.
func refusalDisagreement(data []byte) (count, line int) {
	rewritten, places := unescapedSlashes(data)
	if len(places) == 0 {
		return 0, 0
	}
	if document, err := loadDocument(rewritten); err == nil &&
		newConstruction(rewritten).checkEscapes(document) == nil {
		return len(places), lineOf(data, places[0])
	}
	return 0, 0
}

// unescapedSlashes returns data with each `\/` whose backslash ends an odd run of backslashes
// replaced by `\\`, and the offset of each, or data and nil when there is none.
func unescapedSlashes(data []byte) ([]byte, []int) {
	var places []int
	run := 0
	for offset, char := range data {
		switch {
		case char == '\\':
			run++
			continue
		case char == '/' && run%2 == 1:
			places = append(places, offset-1)
		}
		run = 0
	}
	if places == nil {
		return data, nil
	}
	rewritten := bytes.Clone(data)
	for _, offset := range places {
		rewritten[offset+1] = '\\'
	}
	return rewritten, places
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

// loadedDisagreement returns the number of nodes under root whose tag yaml.v3 reads differently
// from libyaml, or whose tag has a NUL, and the line of the first, or 0 and 0. Aliases are not
// followed, so each node is read once. checkAnchors has bounded the depth.
func (build *construction) loadedDisagreement(root *yaml.Node) (count, line int) {
	stack := []*yaml.Node{root}
	for len(stack) > 0 {
		node := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		if node.Kind == yaml.AliasNode {
			continue
		}
		stack = append(stack, node.Content...)
		if node.Style&yaml.TaggedStyle == 0 {
			continue
		}
		differs := strings.IndexByte(node.Tag, 0) >= 0
		if source := expandTag(build.tagText(node)); !differs && source != "" {
			differs = shortTag(source) != node.Tag
		}
		if differs {
			if count++; count == 1 || node.Line < line {
				line = node.Line
			}
		}
	}
	return count, line
}

// verbatimChar reports whether libyaml 0.2.5's yaml_parser_scan_tag_uri takes a character in a
// verbatim tag.
func verbatimChar(char byte) bool {
	return tagURIChar(char) || char == ',' || char == '[' || char == ']'
}

// tagURIChar reports whether libyaml 0.2.5's yaml_parser_scan_tag_uri takes a character in a tag
// that is not verbatim.
func tagURIChar(char byte) bool {
	return char >= '0' && char <= '9' || char >= 'A' && char <= 'Z' || char >= 'a' && char <= 'z' ||
		strings.IndexByte("_-;/?:@&=+$.!~*'()%", char) >= 0
}
