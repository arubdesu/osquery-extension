package precommit_hooks

import (
	"regexp"
	"strconv"
	"strings"
	"unicode"

	"gopkg.in/yaml.v3"
)

// The checks in this file decide whether PyYAML's SafeConstructor (constructor.py at PyYAML 6.0.3)
// can construct a node, since yaml.load constructs every node of the document before pre-commit
// reads any, and a constructor that raises makes pre-commit refuse the file.

// The tags of YAML merge keys and of the `=` value key, which SafeConstructor resolves in a
// mapping key and has no constructor for elsewhere.
const (
	mergeTag = "!!merge"
	valueTag = "!!value"
)

// constructs reports whether SafeConstructor can construct a node written in the document, with
// isKey set for a mapping key. An explicit tag must be one SafeConstructor knows on a node of the
// kind its constructor reads, and a scalar's text must be one that constructor accepts. A plain
// scalar is typed by PyYAML's implicit resolvers, and the ones that can fail to construct are
// checked: an int with no digits after `0b` or `0x`, and a timestamp that is not a date. A plain
// `<<` or `=` is a merge or value key, which constructs only in a mapping key.
func constructs(node *yaml.Node, isKey bool) bool {
	tag := node.ShortTag()
	if isKey && tag == mergeTag {
		return true
	}
	switch node.Kind {
	case yaml.SequenceNode:
		switch tag {
		case "!!seq":
			return true
		case "!!omap", "!!pairs":
			// construct_yaml_omap and construct_yaml_pairs read a sequence of one-pair mappings.
			for _, item := range node.Content {
				if item = resolve(item); item == nil || item.Kind != yaml.MappingNode ||
					len(item.Content) != 2 {
					return false
				}
			}
			return true
		}
		return false
	case yaml.MappingNode:
		return tag == "!!map" || tag == "!!set"
	case yaml.ScalarNode:
	default:
		return false
	}
	if plain(node) {
		switch value := node.Value; {
		case value == "=" || value == "<<":
			return isKey && value == "="
		case yamlIntRe.MatchString(value) && !yamlFloatRe.MatchString(value):
			return pyYAMLInt(value)
		case yamlTimestampRe.MatchString(value):
			return pyYAMLTimestamp(value)
		}
		return true
	}
	if node.Style&yaml.TaggedStyle == 0 {
		return true
	}
	switch tag {
	case "!!str", "!!null":
		return true
	case valueTag:
		return isKey
	case "!!bool":
		_, known := pyYAMLBools[strings.ToLower(node.Value)]
		return known
	case "!!int":
		return pyYAMLInt(node.Value)
	case "!!float":
		return pyYAMLFloat(node.Value)
	case "!!timestamp":
		return pyYAMLTimestamp(node.Value)
	case "!!binary":
		return pyYAMLBinary(node.Value)
	}
	return false
}

// pyYAMLBools are the keys of SafeConstructor.bool_values, which construct_yaml_bool looks the
// lowercased text up in.
var pyYAMLBools = map[string]struct{}{
	"yes": {}, "no": {}, "true": {}, "false": {}, "on": {}, "off": {},
}

// pyYAMLInt reports whether construct_yaml_int accepts text: underscores removed, one sign, then
// 0, a 0b or 0x prefix, a leading 0 for octal, colon-separated base-60 parts, or decimal, each
// read by Python's int().
func pyYAMLInt(text string) bool {
	value := strings.ReplaceAll(text, "_", "")
	if value != "" && (value[0] == '-' || value[0] == '+') {
		value = value[1:]
	}
	switch {
	case value == "0":
		return true
	case strings.HasPrefix(value, "0b"):
		return pythonInt(value[2:], 2)
	case strings.HasPrefix(value, "0x"):
		return pythonInt(value[2:], 16)
	case value == "":
		return false
	case value[0] == '0':
		return pythonInt(value, 8)
	case strings.Contains(value, ":"):
		for part := range strings.SplitSeq(value, ":") {
			if !pythonInt(part, 10) {
				return false
			}
		}
		return true
	}
	return pythonInt(value, 10)
}

// pythonInt reports whether Python's int(text, base) accepts text: surrounding whitespace, one
// sign, the base's own prefix for 2, 8 and 16, then at least one digit of the base. Python also
// accepts digits from other scripts, which this does not.
func pythonInt(text string, base int) bool {
	text = strings.TrimFunc(text, unicode.IsSpace)
	if text != "" && (text[0] == '-' || text[0] == '+') {
		text = text[1:]
	}
	prefix := map[int]byte{2: 'b', 8: 'o', 16: 'x'}[base]
	if prefix != 0 && len(text) >= 2 && text[0] == '0' && text[1]|0x20 == prefix {
		text = text[2:]
	}
	if text == "" {
		return false
	}
	for index := 0; index < len(text); index++ {
		if digitValue(text[index]) >= base {
			return false
		}
	}
	return true
}

// digitValue is the value of an ASCII digit or letter as a digit in base 36, or 36 for any other
// byte.
func digitValue(char byte) int {
	switch {
	case char >= '0' && char <= '9':
		return int(char - '0')
	case char|0x20 >= 'a' && char|0x20 <= 'z':
		return int(char|0x20-'a') + 10
	}
	return 36
}

// pyYAMLFloat reports whether construct_yaml_float accepts text: underscores removed, lowercased,
// one sign, then .inf, .nan, colon-separated base-60 parts or one number, each read by Python's
// float().
func pyYAMLFloat(text string) bool {
	value := strings.ToLower(strings.ReplaceAll(text, "_", ""))
	if value != "" && (value[0] == '-' || value[0] == '+') {
		value = value[1:]
	}
	if value == ".inf" || value == ".nan" {
		return true
	}
	for part := range strings.SplitSeq(value, ":") {
		if !pythonFloat(part) {
			return false
		}
	}
	return true
}

// pythonFloat reports whether Python's float() accepts text. strconv.ParseFloat reads the same
// decimal forms, inf, infinity and nan, and also hexadecimal, which Python's float() refuses. A
// number out of range is infinity in Python, not an error.
func pythonFloat(text string) bool {
	text = strings.TrimFunc(text, unicode.IsSpace)
	if strings.ContainsAny(text, "xXpP") {
		return false
	}
	_, err := strconv.ParseFloat(text, 64)
	return err == nil || strings.Contains(err.Error(), strconv.ErrRange.Error())
}

// pyYAMLTimestampRe is SafeConstructor.timestamp_regexp, which construct_yaml_timestamp matches
// with re.match, so a final line break is allowed after it.
var pyYAMLTimestampRe = regexp.MustCompile(`^([0-9]{4})-([0-9][0-9]?)-([0-9][0-9]?)` +
	`(?:(?:[Tt]|[ \t]+)([0-9][0-9]?):([0-9]{2}):([0-9]{2})(?:\.[0-9]*)?` +
	`(?:[ \t]*(?:Z|[-+]([0-9][0-9]?)(?::([0-9]{2}))?))?)?\n?$`)

// pyYAMLTimestamp reports whether construct_yaml_timestamp accepts text: the pattern, then a date
// Python's datetime accepts, a time of day within one day, and a UTC offset under 24 hours.
func pyYAMLTimestamp(text string) bool {
	match := pyYAMLTimestampRe.FindStringSubmatch(text)
	if match == nil {
		return false
	}
	number := func(group int) int {
		value, _ := strconv.Atoi(match[group])
		return value
	}
	year, month, day := number(1), number(2), number(3)
	if year < 1 || month < 1 || month > 12 || day < 1 || day > daysIn(year, month) {
		return false
	}
	if match[4] != "" && (number(4) > 23 || number(5) > 59 || number(6) > 59) {
		return false
	}
	return number(7)*60+number(8) < 24*60
}

// daysIn is the number of days in a month of the proleptic Gregorian calendar.
func daysIn(year, month int) int {
	switch month {
	case 2:
		if year%4 == 0 && (year%100 != 0 || year%400 == 0) {
			return 29
		}
		return 28
	case 4, 6, 9, 11:
		return 30
	}
	return 31
}

// pyYAMLBinary reports whether construct_yaml_binary accepts text: ASCII, then
// base64.decodebytes, which skips characters outside the alphabet and padding between groups, and
// refuses a final group of one character, or of two or three not followed by enough padding
// (binascii.a2b_base64 in CPython 3.15).
func pyYAMLBinary(text string) bool {
	position, pads := 0, 0
	for index := 0; index < len(text); index++ {
		switch char := text[index]; {
		case char >= 0x80:
			return false
		case char == '=':
			pads++
		case char >= 'A' && char <= 'Z', char >= 'a' && char <= 'z', char >= '0' && char <= '9',
			char == '+', char == '/':
			pads = 0
			position = (position + 1) % 4
		}
	}
	return position == 0 || (position > 1 && position+pads >= 4)
}
