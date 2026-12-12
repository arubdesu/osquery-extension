package python_project_packages

import (
	"maps"
	"regexp"
	"slices"
	"strings"
)

// poetryMarker reports whether poetry-core 2.5.0's `parse_marker` reads a marker string without an
// error (src/poetry/core/version/markers.py), and whether the answer depends on what this table
// cannot see: a nesting deeper than poetryMarkerDepth, where Python's recursion limit decides, or
// a number of more than 4,300 digits, which `int` refuses on Python 3.11 and later only, a version
// packaging 26.3 matches differently from Python 3.11.5 on (poetrySingleVersion), or two version
// comparisons that `parse_marker` may merge, one of them not a plain release (poetryMergeClass).
// `<empty>`, an empty string and `*` are read without parsing. Anything else is lexed and parsed
// with the grammar in grammars/markers.lark, and each comparison is built as `SingleMarker` builds
// it.
func poetryMarker(marker string) (ok, unchecked bool) {
	if marker == "<empty>" || marker == "" || marker == "*" {
		return true, false
	}
	parser := poetryMarkerParser{text: marker, versions: map[string]map[string]bool{}}
	ok = parser.marker()
	for _, items := range parser.versions {
		if len(items) > 1 && slices.Contains(slices.Collect(maps.Values(items)), false) {
			parser.unchecked = true
		}
	}
	return ok, parser.unchecked || poetryLongNumber(marker)
}

// poetryMarkerDepth is the parenthesis depth past which Python's recursion limit, reached in
// `_compact_markers` and the simplification after it, may fail the read.
const poetryMarkerDepth = 100

// poetryLongNumber reports whether text has a run of more than 4,300 digits, which Python's
// `int` refuses from 3.11 on, and reads on 3.10, which Poetry 2.5.3 also supports.
func poetryLongNumber(text string) bool {
	run := 0
	for index := 0; index < len(text); index++ {
		if text[index] < '0' || text[index] > '9' {
			run = 0
		} else if run++; run > 4300 {
			return true
		}
	}
	return false
}

// poetryMarkerParser reads the grammar of markers.lark: `marker: _atom (BOOL_OP _atom)*`,
// `_atom: item | "(" marker ")"`, and `item` a marker name, an operator and a quoted string, in
// either order. lark's lexer skips spaces and tabs (WS_INLINE) between tokens, and no token needs
// a space after it, as no terminal is a prefix of one that can follow it. versions keeps each
// distinct version comparison by the names `parse_marker` merges it with, and whether its value is
// a plain release.
type poetryMarkerParser struct {
	text      string
	pos       int
	unchecked bool
	versions  map[string]map[string]bool
}

func (parser *poetryMarkerParser) skip() {
	for parser.pos < len(parser.text) &&
		(parser.text[parser.pos] == ' ' || parser.text[parser.pos] == '\t') {
		parser.pos++
	}
}

// marker reads the whole text with a count of open parentheses rather than recursion, as the
// grammar keeps no other state, so a deep nesting costs no stack.
func (parser *poetryMarkerParser) marker() bool {
	depth := 0
	for {
		// An atom: any number of `(`, then an item.
		parser.skip()
		for strings.HasPrefix(parser.text[parser.pos:], "(") {
			parser.pos++
			if depth++; depth > poetryMarkerDepth {
				parser.unchecked = true
			}
			parser.skip()
		}
		if !parser.item() {
			return false
		}
		// After an atom: any number of `)` closing open ones, then `and`, `or` or the end.
		for {
			parser.skip()
			if depth == 0 || !strings.HasPrefix(parser.text[parser.pos:], ")") {
				break
			}
			parser.pos++
			depth--
		}
		rest := parser.text[parser.pos:]
		switch {
		case strings.HasPrefix(rest, "and"):
			parser.pos += 3
		case strings.HasPrefix(rest, "or"):
			parser.pos += 2
		default:
			return depth == 0 && rest == ""
		}
	}
}

// poetryMarkerNames are MARKER_NAME's strings, and poetryMarkerOperators MARKER_OP's, each tried
// longest first, as lark orders a terminal's strings.
var (
	poetryMarkerNames = []string{"platform.python_implementation", "platform_python_implementation",
		"implementation_version", "python_implementation", "implementation_name",
		"python_full_version", "platform_release", "platform_version", "platform_machine",
		"platform.version", "platform.machine", "platform_system", "python_version",
		"sys_platform", "sys.platform", "os_name", "os.name", "extra"}
	poetryMarkerOperators = []string{"not in", "===", "==", ">=", "<=", "!=", "~=", "in", ">", "<"}
)

// item reads `MARKER_NAME MARKER_OP value` or `value MARKER_OP MARKER_NAME` and builds the
// comparison.
func (parser *poetryMarkerParser) item() bool {
	name, nameFirst := parser.token(poetryMarkerNames)
	var value string
	if !nameFirst {
		var ok bool
		if value, ok = parser.quoted(); !ok {
			return false
		}
	}
	parser.skip()
	operator, ok := parser.token(poetryMarkerOperators)
	if !ok {
		return false
	}
	parser.skip()
	if nameFirst {
		value, ok = parser.quoted()
	} else {
		name, ok = parser.token(poetryMarkerNames)
	}
	if !ok {
		return false
	}
	ok, unchecked := poetrySingleMarker(name, operator, value, !nameFirst)
	parser.unchecked = parser.unchecked || unchecked
	if class := poetryMergeClass(name, !nameFirst); ok && class != "" {
		if parser.versions[class] == nil {
			parser.versions[class] = map[string]bool{}
		}
		parser.versions[class][name+"\x00"+operator+"\x00"+value] = poetryPlainRelease(operator, value)
	}
	return ok
}

// poetryMergeClass returns the names a version comparison is merged with when `parse_marker`
// simplifies the marker (`_merge_single_markers`): python_version with python_full_version, and
// platform_release with itself when it is read as a version, or "" for a comparison it reads as a
// string.
func poetryMergeClass(name string, swapped bool) string {
	switch {
	case poetryPythonVersions[name]:
		return "python"
	case name == "platform_release" && !swapped:
		return name
	}
	return ""
}

// poetryPlainRelease reports whether a comparison's value is a release of numbers only, or a list
// of them for `in` and `not in`, with an operator other than `===` and `~=`. Merging two such
// comparisons builds and reads back only versions of the same kind. Merging others may build a
// marker `parse_marker` refuses, such as `>=3.8a1.0` from `python_version >= "3.8a1"` and
// `python_full_version >= "3.8.0"`, which this table does not repeat.
func poetryPlainRelease(operator, value string) bool {
	values := []string{value}
	switch operator {
	case "===", "~=":
		return false
	case "in", "not in":
		values = poetryValueSeparatorRe.Split(value, -1)
	}
	for _, item := range values {
		if !poetryReleaseOnlyRe.MatchString(item) {
			return false
		}
	}
	return true
}

var poetryReleaseOnlyRe = regexp.MustCompile(`^[0-9]+(?:\.[0-9]+)*$`)

func (parser *poetryMarkerParser) token(choices []string) (string, bool) {
	for _, choice := range choices {
		if strings.HasPrefix(parser.text[parser.pos:], choice) {
			parser.pos += len(choice)
			return choice, true
		}
	}
	return "", false
}

// quoted reads SINGLE_QUOTED_STRING, `'` and any run of other characters and `'`, or lark's
// ESCAPED_STRING, `"`, the shortest run with no line feed (`.*?`) whose closing `"` follows an
// even number of backslashes (`(?<!\\)(\\\\)*?`), and returns the text between the quotes as
// written, as `_compact_markers` takes `value[1:-1]` with no unescaping.
func (parser *poetryMarkerParser) quoted() (string, bool) {
	rest := parser.text[parser.pos:]
	switch {
	case strings.HasPrefix(rest, "'"):
		end := strings.IndexByte(rest[1:], '\'')
		if end < 0 {
			return "", false
		}
		parser.pos += end + 2
		return rest[1 : end+1], true
	case strings.HasPrefix(rest, `"`):
		backslashes := 0
		for index := 1; index < len(rest); index++ {
			switch rest[index] {
			case '\n':
				return "", false
			case '"':
				if backslashes%2 == 0 {
					parser.pos += index + 1
					return rest[1:index], true
				}
			}
			if rest[index] == '\\' {
				backslashes++
			} else {
				backslashes = 0
			}
		}
	}
	return "", false
}

// poetryVersionLike are the names `SingleMarker` reads as versions, and poetryPythonVersions the
// ones of them it also reads as versions when the string is on the left.
var (
	poetryVersionLike    = map[string]bool{"python_version": true, "python_full_version": true, "platform_release": true}
	poetryPythonVersions = map[string]bool{"python_version": true, "python_full_version": true}
)

// poetrySingleMarker reports whether `SingleMarker(name, constraint, swapped_name_value)` builds a
// comparison without an error, for the constraint `_compact_markers` gives it: `"value" op` when
// the string is on the left and `op value` otherwise, and whether that depends on the Python that
// runs Poetry.
func poetrySingleMarker(name, operator, value string, swapped bool) (ok, unchecked bool) {
	constraint := operator + " " + value
	if swapped {
		// _CONSTRAINT_RE_PATTERN_2, STR_CMP_CONSTRAINT: `in` or `not in` only, and `.+?` needs one
		// character and no line feed, and the only place its tail reaches the end is the closing
		// quote.
		constraint = `"` + value + `" ` + operator
		if (operator != "in" && operator != "not in") || value == "" ||
			strings.Contains(value, "\n") {
			return false, false
		}
	} else if operator, value, ok = poetryPattern1(operator, value); !ok {
		return false, false
	}
	inOperator := operator == "in" || operator == "not in"
	switch {
	case swapped && !poetryPythonVersions[name]:
		return poetryGenericConstraint(constraint, name == "extra"), false
	case poetryVersionLike[name]:
		if inOperator {
			var versions []string
			for _, item := range poetryValueSeparatorRe.Split(value, -1) {
				parts := strings.Split(item, ".")
				prefix := "=="
				if len(parts) <= 2 {
					parts = append(parts, "*")
					prefix = ""
				}
				if operator == "not in" {
					prefix = "!="
				}
				versions = append(versions, prefix+strings.Join(parts, "."))
			}
			glue := ", "
			if operator == "in" {
				glue = " || "
			}
			constraint = strings.Join(versions, glue)
		} else if name == "python_full_version" && !swapped {
			if precision := strings.Count(value, ".") + 1; precision < 3 {
				constraint += strings.Repeat(".0", 3-precision)
			}
		}
		return poetryVersionConstraint(constraint, name != "platform_release")
	}
	if inOperator {
		prefix, glue := "== ", " || "
		if operator == "not in" {
			prefix, glue = "!= ", ", "
		}
		values := poetryValueSeparatorRe.Split(value, -1)
		for index := range values {
			values[index] = prefix + values[index]
		}
		constraint = strings.Join(values, glue)
	}
	return poetryGenericConstraint(constraint, name == "extra"), false
}

// poetryPattern1 returns the operator and value `_CONSTRAINT_RE_PATTERN_1`,
// `(?i)^(?P<op>~=|!=|>=?|<=?|==?=?|not in |in )?\s*(?P<value>.+)$`, captures from `op value`. The
// operator matches, with the space after it for `in` and `not in`, then the longest run of white
// space that leaves a value of characters other than a line feed, before at most one final line
// feed, as Python's `$` matches there too. Where nothing is left after `in` or `not in`, the
// operator group matches nothing, so the operator is `==` and the value all of the text.
func poetryPattern1(operator, value string) (string, string, bool) {
	inOperator := operator == "in" || operator == "not in"
	rest := " " + value
	if inOperator {
		rest = value
	}
	if captured, ok := poetryPattern1Value(rest); ok {
		return operator, captured, true
	}
	if whole := strings.TrimSuffix(operator+" "+value, "\n"); inOperator &&
		!strings.Contains(whole, "\n") {
		return "==", whole, true
	}
	return "", "", false
}

// poetryPattern1Value returns the value of rest, the text after the operator.
func poetryPattern1Value(rest string) (string, bool) {
	spaces := len(rest) - len(strings.TrimLeftFunc(rest, pyIsSpace))
	// The value is the text without one final line feed, from the latest start within the white
	// space that leaves one character and no line feed, which is the one the regex tries first.
	text := strings.TrimSuffix(rest, "\n")
	skip := min(spaces, len(text)-1)
	for skip > 0 && !pyRuneBoundary(text, skip) {
		skip--
	}
	if skip < 0 || skip <= strings.LastIndexByte(text, '\n') {
		return "", false
	}
	return text[skip:], true
}

// pyRuneBoundary reports whether index starts a rune of text, as Python steps by character.
func pyRuneBoundary(text string, index int) bool {
	return index == len(text) || text[index] < 0x80 || text[index] >= 0xC0
}

// poetryValueSeparatorRe is `SingleMarker.VALUE_SEPARATOR_RE`, which splits an `in` value.
var poetryValueSeparatorRe = regexp.MustCompile(`[ ,|]+`)

// pySpace is Python's `\s` and `str.isspace` for a str: ASCII white space, the four information
// separators, and Unicode's other white space.
const pySpace = `\t\n\v\f\r\x1c-\x1f \x{85}\x{a0}\x{1680}\x{2000}-\x{200a}\x{2028}\x{2029}\x{202f}\x{205f}\x{3000}`

func pyIsSpace(char rune) bool {
	switch {
	case char >= '\t' && char <= '\r', char >= 0x1c && char <= 0x1f, char == ' ', char == 0x85,
		char == 0xa0, char == 0x1680, char >= 0x2000 && char <= 0x200a, char == 0x2028,
		char == 0x2029, char == 0x202f, char == 0x205f, char == 0x3000:
		return true
	}
	return false
}

// pyFullMatch reports whether an anchored pattern matches text with Python's `$`, which also
// matches before a final line feed.
func pyFullMatch(pattern *regexp.Regexp, text string) bool {
	if pattern.MatchString(text) {
		return true
	}
	trimmed, found := strings.CutSuffix(text, "\n")
	return found && pattern.MatchString(trimmed)
}

var (
	// poetryOrSplitRe and poetryAndSplitRe are the splits of the generic `_parse_constraint`.
	poetryOrSplitRe  = regexp.MustCompile(`[` + pySpace + `]*\|\|?[` + pySpace + `]*`)
	poetryAndSplitRe = regexp.MustCompile(`[` + pySpace + `]*,[` + pySpace + `]*`)
	// poetryBasicRe and poetryExtraRe are BASIC_CONSTRAINT and EXTRA_CONSTRAINT of
	// constraints/generic/parser.py.
	poetryBasicRe = regexp.MustCompile(`^(?:!=|==?=?)?[` + pySpace + `]*[^\n]+?[` + pySpace + `]*$`)
	poetryExtraRe = regexp.MustCompile(`^(?:!=|==?=?)?[` + pySpace + `]*[^` + pySpace + `]+?[` + pySpace + `]*$`)
)

// poetryGenericConstraint reports whether the generic `parse_constraint` or
// `parse_extra_constraint` reads a constraint: split on `|` or `||` and then on `,`, each part a
// quoted string compared with `in` or `not in` (STR_CMP_CONSTRAINT), or an optional `==`, `=`,
// `===` or `!=` and a value, with no white space in it for an extra.
func poetryGenericConstraint(constraint string, extra bool) bool {
	if constraint == "*" {
		return true
	}
	for _, or := range poetryOrSplitRe.Split(strings.TrimFunc(constraint, pyIsSpace), -1) {
		for _, part := range poetryAndSplitRe.Split(or, -1) {
			if operator, matched := poetryStringComparison(part); matched {
				// `Constraint` looks the operator up, so another spelling `(?i)` matched fails,
				// and `ExtraConstraint` allows `==` and `!=` only.
				if extra || (operator != "in" && operator != "not in") {
					return false
				}
				continue
			}
			pattern := poetryBasicRe
			if extra {
				pattern = poetryExtraRe
			}
			if !pyFullMatch(pattern, part) {
				return false
			}
		}
	}
	return true
}

// poetryStringComparison matches STR_CMP_CONSTRAINT,
// `(?ix)^(['"])(.+?)\1\s*(not\sin|in)$`, and returns the operator its lazy value leaves.
func poetryStringComparison(part string) (string, bool) {
	if part == "" || (part[0] != '"' && part[0] != '\'') {
		return "", false
	}
	for end := 2; end < len(part); end++ {
		if part[end-1] == '\n' {
			return "", false
		}
		if part[end] != part[0] {
			continue
		}
		tail := strings.TrimLeftFunc(part[end+1:], pyIsSpace)
		if trimmed, found := strings.CutSuffix(tail, "\n"); found && poetryInRe.MatchString(trimmed) {
			tail = trimmed
		}
		if poetryInRe.MatchString(tail) {
			return tail, true
		}
	}
	return "", false
}

// poetryInRe is `not\sin|in` with Python's case folding, where `i` also matches `ı` and `İ`.
var poetryInRe = regexp.MustCompile(`^(?:[nN][oO][tT][` + pySpace + `][iIıİ][nN]|[iIıİ][nN])$`)

// poetryVersion is packaging 26.3's VERSION_PATTERN, as poetry-core reads it with IGNORECASE: its
// letters ASCII only, matched here against text with ASCII letters lowered.
const poetryVersion = `v?(?:(?:[0-9]+!)?[0-9]+(?:\.[0-9]+)*` +
	`(?:[._-]?(?:alpha|a|beta|b|preview|pre|c|rc)[._-]?[0-9]*)?` +
	`(?:-[0-9]+|[._-]?(?:post|rev|r)[._-]?[0-9]*)?` +
	`(?:[._-]?dev[._-]?[0-9]*)?)(?:\+[a-z0-9]+(?:[._-][a-z0-9]+)*)?`

var (
	poetryAnyVersionRe  = regexp.MustCompile(`^v?[x*](?:\.[x*])*$`)
	poetryTildeRe       = regexp.MustCompile(`^~[` + pySpace + `]*` + poetryVersion + `$`)
	poetryTildePEP440Re = regexp.MustCompile(`^~=[` + pySpace + `]*` + poetryVersion + `$`)
	poetryCaretRe       = regexp.MustCompile(`^\^[` + pySpace + `]*` + poetryVersion + `$`)
	// poetryXRe is X_CONSTRAINT, compiled without IGNORECASE, so it is matched against the text
	// as written. Its `\d` also matches other scripts' digits, which `Version.parse` then refuses.
	poetryXRe          = regexp.MustCompile(`^(?:!=|==)?[` + pySpace + `]*v?[0-9]+(?:\.[0-9]+)?(?:\.[0-9]+)?(?:\.\*)+$`)
	poetryBasicVersion = regexp.MustCompile(`^(?:<>|!=|>=?|<=?|==?)?[` + pySpace + `]*` + poetryVersion + `(?:\.\*)?$`)
	// poetryDevRe is BASIC_CONSTRAINT's `dev`, which matches any case, matched as written, as
	// only `dev` itself is read as `0.0-dev` and `Version.parse` refuses another spelling.
	poetryDevRe     = regexp.MustCompile(`^(?:<>|!=|>=?|<=?|==?)?[` + pySpace + `]*dev(?:\.\*)?$`)
	poetryReleaseRe = regexp.MustCompile(`^(?:<>|!=|>=?|<=?|==?)?[` + pySpace + `]*[0-9]+(?:\.[0-9]+)*` +
		`(?:[+-]?[0-9a-z+-]+(?:\.[0-9a-z+-]+)*)?$`)
)

// poetryVersionConstraint reports whether `parse_marker_version_constraint` reads a constraint
// (constraints/version/parser.py): split on `|` or `||`, trailing commas removed, split on a comma
// or space between constraints, and each part one `parse_single_constraint` reads, with
// BASIC_RELEASE_CONSTRAINT as well when the name is `platform_release`, and whether that depends
// on the Python that runs Poetry.
func poetryVersionConstraint(constraint string, pep440 bool) (ok, unchecked bool) {
	if constraint == "*" {
		return true, false
	}
	for _, or := range poetryOrSplitRe.Split(strings.TrimFunc(constraint, pyIsSpace), -1) {
		or = strings.TrimRightFunc(strings.TrimRight(or, ","), pyIsSpace)
		for _, part := range poetryAndSplit(or) {
			ok, flagged := poetrySingleVersion(part, pep440)
			if !ok {
				return false, false
			}
			unchecked = unchecked || flagged
		}
	}
	return true, unchecked
}

// poetryAndSplit is `re.split(r"(?<!^)(?<![\^~=>< ,]) *(?<!-)[, ](?!-) *(?!,|$)", text)`.
func poetryAndSplit(text string) []string {
	var parts []string
	start := 0
	// separatorEnd returns the end of a separator starting at index, or -1.
	separatorEnd := func(index int) int {
		if index == 0 || strings.IndexByte("^~=>< ,", text[index-1]) >= 0 {
			return -1
		}
		spaces := len(text[index:]) - len(strings.TrimLeft(text[index:], " "))
		for before := spaces; before >= 0; before-- {
			at := index + before
			if at >= len(text) || text[at-1] == '-' || (text[at] != ',' && text[at] != ' ') ||
				(at+1 < len(text) && text[at+1] == '-') {
				continue
			}
			after := len(text[at+1:]) - len(strings.TrimLeft(text[at+1:], " "))
			for count := after; count >= 0; count-- {
				end := at + 1 + count
				if end < len(text) && text[end] != ',' && !(end == len(text)-1 && text[end] == '\n') {
					return end
				}
			}
		}
		return -1
	}
	for index := 0; index < len(text); index++ {
		if end := separatorEnd(index); end >= 0 {
			parts = append(parts, text[start:index])
			start, index = end, end-1
		}
	}
	return append(parts, text[start:])
}

// poetrySingleVersion reports whether `parse_single_constraint` reads one constraint, and whether
// that depends on the Python that runs Poetry: packaging 26.3's VERSION_PATTERN is possessive from
// Python 3.11.5 on, so a pre, post or dev label with no number takes the `.` of a `.*` after it,
// and BASIC_CONSTRAINT then refuses `1.0a.*`, which it reads on Python 3.10.
func poetrySingleVersion(part string, pep440 bool) (ok, unchecked bool) {
	lowered := strings.Map(func(char rune) rune {
		if char >= 'A' && char <= 'Z' {
			return char + 'a' - 'A'
		}
		return char
	}, part)
	if pyFullMatch(poetryAnyVersionRe, lowered) || pyFullMatch(poetryTildePEP440Re, lowered) ||
		pyFullMatch(poetryCaretRe, lowered) || pyFullMatch(poetryXRe, part) ||
		// TILDE_CONSTRAINT is `^~(?!=)\s*VERSION$`.
		(!strings.HasPrefix(lowered, "~=") && pyFullMatch(poetryTildeRe, lowered)) ||
		pyFullMatch(poetryDevRe, part) {
		return true, false
	}
	if pyFullMatch(poetryBasicVersion, lowered) {
		body, _ := strings.CutSuffix(lowered, "\n")
		prefix, wildcard := strings.CutSuffix(body, ".*")
		last := prefix[len(prefix)-1]
		return true, wildcard && !strings.Contains(prefix, "+") && last >= 'a' && last <= 'z'
	}
	if pep440 {
		return false, false
	}
	// RELEASE_PATTERN is matched with Unicode IGNORECASE, where `[0-9a-zA-Z+-]` also matches the
	// Kelvin sign, the long s, the dotless i and the dotted capital I.
	release := strings.NewReplacer("K", "k", "ſ", "s", "ı", "i", "İ", "i").Replace(lowered)
	return pyFullMatch(poetryReleaseRe, release), false
}
