package precommit_hooks

import (
	"bytes"
	"regexp"
	"strings"

	"gopkg.in/yaml.v3"
)

// The YAML constructs yaml.v3 3.0.1 reads differently from libyaml 0.2.5, which PyYAML's
// CSafeLoader uses, and those PyYAML's two loaders read differently from each other. A file with
// one lists nothing and is reported with precommit_config_unreadable_yaml, the number of places
// and the line of the first, never as malformed, because pre-commit loads it, or loads it with
// one loader.
//
// Before a refusal is reported, a file yaml.v3 refuses is checked for:
//   - `\/` in a double-quoted scalar, which libyaml reads as `/` and yaml.v3 refuses. Each `\/`
//     whose backslash is not itself escaped is replaced by `\\`, the same length, which is a valid
//     escape in a double-quoted scalar and plain text anywhere else, where neither character is
//     an indicator, so every node keeps its place. When yaml.v3 then loads the file, the `\/` was
//     what it refused.
//   - a tag followed directly by `,`, such as `[!!str, ok]` in a file yaml.v3 then refuses, which
//     libyaml ends at the comma in a flow collection and yaml.v3 reads as part of the tag. libyaml
//     refuses any other character but white space there, so `{id: !}` is malformed. When yaml.v3
//     also loads the file with the `\/` replaced and a space before each such comma, the two were
//     what it refused.
//   - a `%TAG` prefix with `#` in it, such as `%TAG !e! !!#c`, which libyaml accepts and yaml.v3
//     refuses.
//
// A file yaml.v3 loads is checked for:
//   - a tag followed by a tab, which libyaml accepts and PyYAML's pure-Python loader refuses.
//   - a node whose tag yaml.v3 reads differently from the source as libyaml reads it (sourceTag),
//     such as `[!!str, ok]`, where yaml.v3 takes the comma into the tag.
//   - a tag with a percent-decoded NUL, which libyaml ends at the NUL, as it joins the handle's
//     prefix and the suffix with strlen (parse_node in parser.c), and PyYAML's pure-Python loader,
//     which pre-commit uses when PyYAML has no libyaml, keeps whole, so `!!str%00x` is a string to
//     one loader and refused by the other.

// tagCommaRe finds a tag as libyaml 0.2.5 scans one, `!` and the characters its
// yaml_parser_scan_tag_uri takes outside a verbatim tag, followed directly by `,`, which libyaml
// accepts after a tag in a flow collection and yaml.v3 3.0.1 reads as part of the tag. libyaml
// accepts no other character but white space and a line break there. A match can also be text in
// a comment or a scalar, so a match counts only when the file loads once every match has a space
// before its comma.
var tagCommaRe = regexp.MustCompile(`![0-9A-Za-z_\-;/?:@&=+$.!~*'()%]*,`)

// refusalDisagreement returns the number of places and the first line of a construct yaml.v3
// refuses and libyaml accepts in data, which yaml.v3 refused, or 0 and 0. Each `\/` is rewritten
// and each tag directly followed by a comma gets a space before the comma, and the places count
// only when the rewritten file then loads and has no `\'` escape, which libyaml refuses too.
func refusalDisagreement(data []byte) (count, line int) {
	rewritten, places := unescapedSlashes(data)
	first := -1
	if len(places) > 0 {
		first = places[0]
	}
	commas := tagCommaRe.FindAllIndex(rewritten, -1)
	if len(commas) > 0 {
		spaced := make([]byte, 0, len(rewritten)+len(commas))
		previous := 0
		for _, found := range commas {
			comma := found[1] - 1
			spaced = append(append(spaced, rewritten[previous:comma]...), ' ')
			previous = comma
			if first < 0 || found[0] < first {
				first = found[0]
			}
		}
		rewritten = append(spaced, rewritten[previous:]...)
	}
	if first >= 0 {
		if document, err := loadDocument(rewritten); err == nil &&
			newConstruction(rewritten).checkEscapes(document) == nil {
			return len(places) + len(commas), lineOf(data, first)
		}
	}
	eachPrologueLine(data, func(offset int, text []byte) {
		fields := bytes.Fields(text)
		if len(fields) >= 3 && string(fields[0]) == "%TAG" && bytes.Contains(fields[2], []byte("#")) {
			if count++; count == 1 {
				line = lineOf(data, offset)
			}
		}
	})
	return count, line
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
		if build.prefixes == nil {
			build.prefixes = tagPrefixes(build.data)
		}
		text := build.tagText(node)
		differs := strings.IndexByte(node.Tag, 0) >= 0 || tabAfterTag(text)
		if source := expandTag(text, build.prefixes); !differs && source != "" {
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

// tabAfterTag reports whether the tag text starts with is followed by a tab, which libyaml and
// yaml.v3 accept as the white space after a tag and PyYAML's pure-Python scanner refuses, as its
// scan_tag takes only a space or a line break there. The tag ends where libyaml's does: at the `>`
// of a verbatim tag, or at the first character yaml_parser_scan_tag_uri does not take.
func tabAfterTag(text []byte) bool {
	if len(text) == 0 || text[0] != '!' {
		return false
	}
	end := 1
	if len(text) > 1 && text[1] == '<' {
		closing := bytes.IndexByte(text, '>')
		if closing < 0 {
			return false
		}
		end = closing + 1
	} else {
		for end < len(text) && tagURIChar(text[end]) {
			end++
		}
	}
	return end < len(text) && text[end] == '\t'
}

// tagURIChar reports whether libyaml 0.2.5's yaml_parser_scan_tag_uri takes a character in a tag
// that is not verbatim.
func tagURIChar(char byte) bool {
	return char >= '0' && char <= '9' || char >= 'A' && char <= 'Z' || char >= 'a' && char <= 'z' ||
		strings.IndexByte("_-;/?:@&=+$.!~*'()%", char) >= 0
}
