package python_project_packages

import (
	"regexp"
	"strings"
)

// `Lockfile.get_requirements` (pipenv/utils/locking.py at v2026.12.6) passes an entry's `markers`
// to `_pip_marker`, which returns a string without "dependency_groups" as it is and otherwise
// parses it with the `Marker` of pip's vendored packaging, outside any `try`, so a marker it
// refuses stops pipenv. It then drops each condition on `dependency_groups`, and returns None
// when an `or` branch has nothing else, which leaves `os_markers` the only part
// `requirement_from_lockfile` joins. pipMarkerGroups reads a marker as packaging's
// `_parse_marker` does (packaging/_parser.py and _tokenizer.py, vendored there).

// The tokens of packaging's DEFAULT_RULES a marker reads, each matched at the start of the rest
// of the marker. A token always follows a character that is not a word character, or starts the
// marker, so `\b` before one reads the same as in Python.
var (
	pipMarkerQuoted   = regexp.MustCompile(`^(?:'[^']*'|"[^"]*")`)
	pipMarkerOperator = regexp.MustCompile(`^(?:===|==|~=|!=|<=|>=|<|>)`)
	pipMarkerBoolean  = regexp.MustCompile(`^\b(?:or|and)\b`)
	pipMarkerIn       = regexp.MustCompile(`^\bin\b`)
	pipMarkerNot      = regexp.MustCompile(`^\bnot\b`)
	pipMarkerVariable = regexp.MustCompile(`^\b(?:python_version|python_full_version|os[._]name|` +
		`sys[._]platform|platform_(?:release|system)|` +
		`platform[._](?:version|machine|python_implementation)|python_implementation|` +
		`implementation_(?:name|version)|extras?|dependency_groups)\b`)
	pipMarkerSpace = regexp.MustCompile(`^[ \t]+`)
)

// pipMarkerRelease is a quoted release of two or more numbers, which `Specifier` reads after `~=`.
var pipMarkerRelease = regexp.MustCompile(`^['"][0-9]+(?:\.[0-9]+)+['"]$`)

// pipMarkerDepth is the parenthesis depth past which this table does not decide a marker:
// packaging and `_pip_marker` recurse once or twice per level, and Python stops at its recursion
// limit, which depends on how deep pipenv already is.
const pipMarkerDepth = 100

// pipMarkerParser reads one marker. quotedUndecided is set for a quoted string with a `\` or a
// control character other than a tab, a line feed, a carriage return or NUL, which
// `ast.literal_eval` reads by rules this table does not follow, deep for nesting past
// pipMarkerDepth, and unevaluated for a condition other than a group one that pip's evaluation
// may refuse (item).
type pipMarkerParser struct {
	source                             string
	position                           int
	depth                              int
	quotedUndecided, deep, unevaluated bool
}

// pipMarkerGroups reports whether packaging's `Marker` parses a marker, whether `_pip_marker`
// then returns None, as an `or` branch has only conditions on `dependency_groups`, and whether
// this table decides both and, for a marker pip keeps, that pip evaluates it.
func pipMarkerGroups(marker string) (parsed, onlyGroups, decided bool) {
	parser := pipMarkerParser{source: marker}
	onlyGroups, parsed = parser.marker()
	parsed = parsed && parser.position == len(marker)
	onlyGroups = parsed && onlyGroups
	// A marker that fails to parse is refused whatever its quoted strings read as, and one of
	// only group conditions is dropped before pip evaluates it.
	return parsed, onlyGroups, !parser.deep &&
		(!parsed || !parser.quotedUndecided && (onlyGroups || !parser.unevaluated))
}

// match reads a token at the parser's position and reports whether it was there.
func (parser *pipMarkerParser) match(token *regexp.Regexp) (string, bool) {
	found := token.FindString(parser.source[parser.position:])
	if found == "" {
		return "", false
	}
	parser.position += len(found)
	return found, true
}

// marker reads `marker_atom (BOOLOP marker_atom)*` and reports whether `_pip_marker`'s simplify
// returns True for it, as one `or` branch keeps no term, and whether it parsed. simplify then
// removes the whole marker, so pip evaluates none of its conditions, and what they set in
// unevaluated is undone, while quotedUndecided stays, as packaging parses the whole marker first.
func (parser *pipMarkerParser) marker() (onlyGroups, ok bool) {
	branchEmpty := true
	unevaluated := parser.unevaluated
	for {
		atomGroups, atomOK := parser.atom()
		if !atomOK {
			return false, false
		}
		branchEmpty = branchEmpty && atomGroups
		operator, more := parser.match(pipMarkerBoolean)
		if !more {
			if onlyGroups || branchEmpty {
				parser.unevaluated = unevaluated
			}
			return onlyGroups || branchEmpty, true
		}
		if operator == "or" {
			onlyGroups = onlyGroups || branchEmpty
			branchEmpty = true
		}
	}
}

// atom reads `WS? (LEFT_PARENTHESIS WS? marker WS? RIGHT_PARENTHESIS | marker_item) WS?` and
// reports whether simplify drops it: a group in parentheses that simplifies to True, or a
// condition on `dependency_groups`.
func (parser *pipMarkerParser) atom() (dropped, ok bool) {
	parser.match(pipMarkerSpace)
	if strings.HasPrefix(parser.source[parser.position:], "(") {
		parser.position++
		parser.depth++
		if parser.depth > pipMarkerDepth {
			parser.deep = true
			return false, false
		}
		parser.match(pipMarkerSpace)
		dropped, ok = parser.marker()
		parser.match(pipMarkerSpace)
		parser.depth--
		if !ok || !strings.HasPrefix(parser.source[parser.position:], ")") {
			return false, false
		}
		parser.position++
	} else {
		dropped, ok = parser.item()
	}
	parser.match(pipMarkerSpace)
	return dropped, ok
}

// item reads `marker_var WS? marker_op WS? marker_var` and reports whether either variable is
// `dependency_groups`. pip evaluates a kept marker (`InstallRequirement.match_markers`) in
// packaging's "metadata" context, where `_evaluate_markers` reads every condition and raises for
// `extras` or a second quoted string, which it looks up as an environment name, and `_eval_op`
// raises for `~=` or `===` unless the variable takes a version and the right side is a valid
// specifier. `_eval_op` also reads a version variable's comparison with `Specifier` and
// `Version`, which convert each number with `int`, refused past Python's digit limit. This table
// reads one form of `~=`, `python_version` or `python_full_version` on the left of a release of
// two or more numbers (pipMarkerRelease), such as `python_version ~= '3.7'`, which `Specifier`
// always reads, while `~= '3'` is not a specifier and raises. Every other such condition other than
// a group one, which `_pip_marker` drops, sets unevaluated, and so does one with a quoted string that has a run of more than
// maxPythonIntDigits ASCII digits, whatever its variable and operator.
func (parser *pipMarkerParser) item() (group, ok bool) {
	start := parser.position
	left, ok := parser.variable()
	if !ok {
		return false, false
	}
	parser.match(pipMarkerSpace)
	operator := ""
	switch {
	case parser.matched(pipMarkerIn):
	case parser.matched(pipMarkerNot):
		if !parser.matched(pipMarkerSpace) || !parser.matched(pipMarkerIn) {
			return false, false
		}
	default:
		if operator, ok = parser.match(pipMarkerOperator); !ok {
			return false, false
		}
	}
	parser.match(pipMarkerSpace)
	rightStart := parser.position
	right, ok := parser.variable()
	compatible := operator == "~=" && (left == "python_version" || left == "python_full_version") &&
		pipMarkerRelease.MatchString(parser.source[rightStart:parser.position])
	group = left == "dependency_groups" || right == "dependency_groups"
	if ok && !group && (left == "extras" || right == "extras" || (left == "" && right == "") ||
		(operator == "~=" && !compatible) || operator == "===" ||
		longDigitRun(parser.source[start:parser.position], maxPythonIntDigits)) {
		parser.unevaluated = true
	}
	return group, ok
}

// matched reads a token and reports whether it was there.
func (parser *pipMarkerParser) matched(token *regexp.Regexp) bool {
	_, found := parser.match(token)
	return found
}

// variable reads `VARIABLE | QUOTED_STRING` and returns the variable's name, or "" for a string.
func (parser *pipMarkerParser) variable() (string, bool) {
	if name, found := parser.match(pipMarkerVariable); found {
		return name, true
	}
	quoted, found := parser.match(pipMarkerQuoted)
	if !found {
		return "", false
	}
	// packaging passes the quoted string to `ast.literal_eval` (`process_python_str`), which
	// refuses a NUL byte, and a line feed or carriage return, which ends a Python string
	// literal, unless a `\` before it continues the line, so a string with a line break and no
	// `\` fails the parse whatever else it has, and one with a `\` is left undecided below.
	if strings.ContainsRune(quoted, 0) ||
		(strings.ContainsAny(quoted, "\n\r") && !strings.Contains(quoted, "\\")) {
		return "", false
	}
	if strings.ContainsFunc(quoted, func(char rune) bool {
		return char == '\\' || (char < ' ' && char != '\t') || char == 0x7f
	}) {
		parser.quotedUndecided = true
	}
	return "", true
}

// longDigitRun reports whether text has a run of more than limit ASCII digits.
func longDigitRun(text string, limit int) bool {
	run := 0
	for index := 0; index < len(text); index++ {
		if text[index] < '0' || text[index] > '9' {
			run = 0
			continue
		}
		if run++; run > limit {
			return true
		}
	}
	return false
}
