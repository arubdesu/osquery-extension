package precommit_hooks

import (
	"errors"
	"regexp"
	"strconv"
	"strings"
	"unicode"
)

// The checks in this file decide whether a scalar constructor of PyYAML's SafeConstructor
// (constructor.py at PyYAML 6.0.3) accepts a scalar's text.

// Tags SafeConstructor resolves and has no constructor for: a YAML merge key and the `=` value
// key, which it reads in a mapping key, and `!`, `&` or `*` with the tag `!`, which it never
// constructs.
const (
	mergeTag = "!!merge"
	valueTag = "!!value"
	yamlTag  = "!!yaml"
)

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
// sign, the base's own prefix for 2, 8 and 16, then at least one digit of the base, a decimal
// digit of any script included.
func pythonInt(text string, base int) bool {
	text = strings.TrimFunc(asciiDigits(text), unicode.IsSpace)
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
	// CPython refuses a conversion in a base that is not a power of two past
	// sys.get_int_max_str_digits(), 4,300 digits by default.
	return base != 10 || len(text) <= maxIntDigits
}

// asciiDigits rewrites each decimal digit of another script as its ASCII digit, as CPython's int()
// and float() do before parsing (_PyUnicode_TransformDecimalAndSpaceToASCII). Unicode lays out the
// decimal digits (category Nd) in runs of ten from zero, so a digit's value is its distance from
// the start of its run, modulo ten. The text is copied only when it has such a digit.
func asciiDigits(text string) string {
	if !strings.ContainsFunc(text, func(char rune) bool {
		return char >= 0x80 && unicode.IsDigit(char)
	}) {
		return text
	}
	return strings.Map(func(char rune) rune {
		if char < 0x80 || !unicode.IsDigit(char) {
			return char
		}
		run := rune(0)
		for unicode.IsDigit(char - run - 1) {
			run++
		}
		return '0' + run%10
	}, text)
}

// laterDigits are the decimal digits (category Nd) of Unicode 17.0, which CPython 3.15 uses, that
// Unicode 14.0, which CPython 3.11 uses, does not have (UNIDATA_VERSION in
// Modules/unicodedata_db.h). pre-commit 4.7.0 supports Python 3.11 and later, so int() and float()
// read these as digits on some supported releases and refuse them on others. Every other digit
// Go's table has is a digit on every supported release, which TestUnicodeVersion keeps true.
var laterDigits = &unicode.RangeTable{R32: []unicode.Range32{
	{Lo: 0x10D40, Hi: 0x10D49, Stride: 1}, {Lo: 0x116D0, Hi: 0x116E3, Stride: 1},
	{Lo: 0x11BF0, Hi: 0x11BF9, Stride: 1}, {Lo: 0x11DE0, Hi: 0x11DE9, Stride: 1},
	{Lo: 0x11F50, Hi: 0x11F59, Stride: 1}, {Lo: 0x16130, Hi: 0x16139, Stride: 1},
	{Lo: 0x16D70, Hi: 0x16D79, Stride: 1}, {Lo: 0x1CCF0, Hi: 0x1CCF9, Stride: 1},
	{Lo: 0x1E4F0, Hi: 0x1E4F9, Stride: 1}, {Lo: 0x1E5F1, Hi: 0x1E5FA, Stride: 1},
}}

// isLaterDigit reports whether a character is one of laterDigits. int() and float() refuse a text
// with a character that is not a digit, a space, a sign or part of the number's form, so a text
// accepted with such a digit is refused on a release whose Unicode lacks it, and a text refused
// with it is refused on every release.
func isLaterDigit(char rune) bool {
	return char >= 0x10000 && unicode.Is(laterDigits, char)
}

// maxIntDigits is CPython's default limit on the digits of a decimal integer conversion.
const maxIntDigits = 4300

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

// maxBase60Parts is the most colon-separated parts construct_yaml_float reads: it multiplies the
// first part's float by the integer 60^(parts-1), which Python converts to a float, and 60^174 is
// past the largest double, so OverflowError is raised.
const maxBase60Parts = 174

// pyYAMLFloat reports whether construct_yaml_float accepts text: underscores removed, lowercased,
// one sign, then .inf, .nan, at most maxBase60Parts colon-separated base-60 parts or one number,
// each read by Python's float(). Only ASCII letters are lowercased here. Python's str.lower()
// changes other letters too, but only the Kelvin sign becomes ASCII text, a k, which float() does
// not read, and U+0130 becomes i and U+0307, which float() refuses, where Go's strings.ToLower
// gives i alone.
func pyYAMLFloat(text string) bool {
	value := asciiLower(strings.ReplaceAll(text, "_", ""))
	if value != "" && (value[0] == '-' || value[0] == '+') {
		value = value[1:]
	}
	if value == ".inf" || value == ".nan" {
		return true
	}
	if strings.Count(value, ":") >= maxBase60Parts {
		return false
	}
	for part := range strings.SplitSeq(value, ":") {
		if !pythonFloat(part) {
			return false
		}
	}
	return true
}

// asciiLower lowercases the ASCII letters of text and leaves every other character as it is.
func asciiLower(text string) string {
	return strings.Map(func(char rune) rune {
		if char >= 'A' && char <= 'Z' {
			return char + 'a' - 'A'
		}
		return char
	}, text)
}

// pythonFloat reports whether Python's float() accepts text, a decimal digit of any script
// included. strconv.ParseFloat reads the same decimal forms, inf, infinity and nan, and also
// hexadecimal, which Python's float() refuses. A number out of range is infinity in Python, not
// an error.
func pythonFloat(text string) bool {
	text = strings.TrimFunc(asciiDigits(text), unicode.IsSpace)
	if strings.ContainsAny(text, "xXpP") {
		return false
	}
	// Python reads a signed nan, which strconv.ParseFloat refuses.
	if len(text) == 4 && (text[0] == '+' || text[0] == '-') && strings.EqualFold(text[1:], "nan") {
		return true
	}
	_, err := strconv.ParseFloat(text, 64)
	return err == nil || errors.Is(err, strconv.ErrRange)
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

// binaryDecoders reports whether construct_yaml_binary accepts text on current CPython releases
// and on earlier ones: ASCII, then base64.decodebytes, which skips characters outside the
// alphabet and refuses a final group of one character, or of two or three not followed by enough
// padding. Before CPython 3.13.13 and 3.14.4, which every 3.11 and 3.12 release is, the decoder
// stops at the first group of two or three characters followed by enough padding and ignores the
// rest. From those releases on it skips that padding and reads on (gh-145264).
func binaryDecoders(text string) (current, legacy bool) {
	position, pads := 0, 0
	for index := 0; index < len(text); index++ {
		switch char := text[index]; {
		case char >= 0x80:
			return false, false
		case char == '=':
			pads++
			if position > 1 && position+pads >= 4 {
				legacy = true
			}
		case char >= 'A' && char <= 'Z', char >= 'a' && char <= 'z', char >= '0' && char <= '9',
			char == '+', char == '/':
			pads = 0
			position = (position + 1) % 4
		}
	}
	current = position == 0 || (position > 1 && position+pads >= 4)
	return current, legacy || position == 0
}
