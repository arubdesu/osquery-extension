package python_project_packages

import (
	"cmp"
	"iter"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

// poetryMarker reports whether poetry-core 2.5.0's `parse_marker` reads a marker string without an
// error (src/poetry/core/version/markers.py), and whether the answer depends on what this table
// cannot see: a nesting deeper than poetryMarkerDepth, where Python's recursion limit decides, or
// a version number of more than maxPythonIntDigits digits, which `int` may refuse on Python 3.11
// and later only, a version packaging 26.3 matches differently from Python 3.11.5 on (poetrySingleVersion), or
// comparisons that `parse_marker` may merge into one it reads back from text that can differ
// (poetryMergeClass).
// `<empty>`, an empty string and `*` are read without parsing. Anything else is lexed and parsed
// with the grammar in grammars/markers.lark, and each comparison is built as `SingleMarker` builds
// it.
func poetryMarker(marker string) (ok, unchecked bool) {
	return poetryMarkerShared(marker, map[string]uint8{})
}

// poetryMarkerShared is poetryMarker for one of the marker strings of a lock file, with forms the
// `in` and `not in` comparisons of the file's strings read before it. `_merge_single_markers`, `cnf`
// and `dnf` are cached for the whole Poetry process, and `SingleMarker` compares by name, operator
// and value, not whether the string is on the left, so a merge cached for `"3" in
// python_full_version` is reused for `python_full_version in "3"`, which has another constraint.
// A string that has a comparison whose other form the file has already read is unchecked.
func poetryMarkerShared(marker string, forms map[string]uint8) (ok, unchecked bool) {
	_, ok, unchecked, _ = poetryMarkerRead(marker, forms, false)
	return ok, unchecked
}

// poetryMarkerRead is poetryMarkerShared that also reports whether lark parses the text, as a
// comparison `SingleMarker` refuses fails only after the whole text is parsed. With dependency
// set, the marker is one a `Dependency` keeps, whose `marker` setter rewrites each python_version
// and python_full_version comparison as a version constraint (`normalize_python_version_markers`
// in packages/utils/utils.py) and parses it, so a comparison this table does not follow through
// that, one with the string on the left, another operator than `<`, `<=`, `>`, `>=`, `==` and
// `!=`, or a value that is not a release of numbers (with `.*` after `==` and `!=`), is unchecked.
// nested are the classes of simple comparisons `create_dependency` intersects the marker with,
// which merge with the marker's comparisons of the class as two of its own do, and each count
// as one item toward poetryListItemCap. estimate is the marker's poetryForms, zero for a marker
// `parse_marker` takes without parsing.
func poetryMarkerRead(marker string, forms map[string]uint8, dependency bool,
	nested ...string) (syntax, ok, unchecked bool, estimate poetryForms) {
	syntax, ok, unchecked, staged, estimate := poetryMarkerStage(marker, forms, dependency,
		nested...)
	poetryKeepForms(forms, staged)
	return syntax, ok, unchecked, estimate
}

// poetryKeepForms adds a marker's staged forms to the file's.
func poetryKeepForms(forms, staged map[string]uint8) {
	for key, form := range staged {
		forms[key] |= form
	}
}

// poetryMarkerStage is poetryMarkerRead that returns the marker's forms instead of adding them
// to forms, for a caller that adds them only once Poetry builds the marker (poetryKeepForms).
// Poetry builds no comparison from a text lark refuses, so such a text has no forms, and what
// building its comparisons would leave unchecked does not count.
func poetryMarkerStage(marker string, forms map[string]uint8, dependency bool,
	nested ...string) (syntax, ok, unchecked bool, staged map[string]uint8, estimate poetryForms) {
	if marker == "<empty>" || marker == "" || marker == "*" {
		return true, true, false, nil, poetryForms{}
	}
	parser := poetryMarkerParser{text: marker, merges: map[string]map[string]poetryMerge{}, forms: forms,
		dependency: dependency}
	if syntax = parser.marker(); !syntax {
		return false, false, false, nil, poetryForms{}
	}
	ok = !parser.invalid
	for class, items := range parser.merges {
		most, total := poetryMergeSimple, 0
		for _, each := range items {
			most, total = max(most, each.level), min(total+each.items, poetryExpansionCap+1)
		}
		// The one list rule: each class's item count is the items of every `in` and `not in`
		// list (poetryInItems), one for each other comparison and one for each comparison
		// `create_dependency` intersects with the class (nested), and a count past
		// poetryListItemCap is unchecked, for a list alone, nested or beside others, `in` or
		// `not in`, whatever the other comparisons are. poetry-core 2.5.0 intersects a `not in`
		// list's `!=` items one at a time (`_parse_constraint`), and `MultiConstraint.intersect`
		// scans and copies the items before each, which is quadratic. `UnionConstraint.intersect`
		// compares every item of one side with every item of the other and looks each result up
		// in the list of those kept (`add_unseen_constraint`), which is cubic in the total. An
		// `in` list alone is built in linear time, so one past the cap that Poetry reads quickly
		// is a false incomplete this rule accepts.
		for _, entry := range nested {
			if entry == class {
				total++
			}
		}
		parser.unchecked = parser.unchecked || total > poetryListItemCap
		if len(items) < 2 && !slices.Contains(nested, class) {
			continue
		}
		switch class {
		case "python", "platform_release":
			parser.unchecked = parser.unchecked || most > poetryMergeSimple
		case "platform_release:str":
			parser.unchecked = parser.unchecked || len(items) > 2 || most > poetryMergeSimple
		default:
			parser.unchecked = parser.unchecked || most > poetryMergeCompound
		}
	}
	return syntax, ok, parser.unchecked, parser.staged, parser.estimate
}

// poetryListItemCap is the most items one class's comparisons may have in a marker before it is
// unchecked: 256 cubed is poetryExpansionCap squared, the work an `of` call is allowed.
const poetryListItemCap = 256

// poetryMarkerDepth is the parenthesis depth past which Python's recursion limit, reached in
// `_compact_markers` and the simplification after it, may fail the read.
const poetryMarkerDepth = 100

// poetryLongNumber reports whether text has a run of more than maxPythonIntDigits digits, which
// Python's `int` may refuse from 3.11 on, and reads on 3.10, which Poetry 2.5.3 also supports, or
// a run of maxPythonIntDigits nines, which poetry-core may add one to, for the bound of a range
// or a normalized marker (`Release.next_major` and the like), and then may fail to write as text
// (`Release.__post_init__`) from 3.11 on.
func poetryLongNumber(text string) bool {
	run, nines := 0, 0
	for index := 0; index < len(text); index++ {
		if text[index] < '0' || text[index] > '9' {
			run, nines = 0, 0
			continue
		}
		run++
		if text[index] == '9' && nines == run-1 {
			nines++
		}
		if run > maxPythonIntDigits {
			return true
		}
		if nines == maxPythonIntDigits && (index+1 == len(text) || text[index+1] < '0' || text[index+1] > '9') {
			return true
		}
	}
	return false
}

// poetryMarkerParser reads the grammar of markers.lark: `marker: _atom (BOOL_OP _atom)*`,
// `_atom: item | "(" marker ")"`, and `item` a marker name, an operator and a quoted string, in
// either order. lark's lexer skips spaces and tabs (WS_INLINE) between tokens, and no token needs
// a space after it, as no terminal is a prefix of one that can follow it. merges keeps each
// distinct comparison by the class of comparisons `parse_marker` merges it with, with its merge
// level and its count of items.
type poetryMarkerParser struct {
	text       string
	pos        int
	unchecked  bool
	invalid    bool
	dependency bool
	merges     map[string]map[string]poetryMerge
	// forms are the file's forms read before this text, and staged this text's, which are added
	// to forms once the whole text parses.
	forms  map[string]uint8
	staged map[string]uint8
	// estimate is the whole marker's poetryForms.
	estimate poetryForms
}

func (parser *poetryMarkerParser) skip() {
	for parser.pos < len(parser.text) &&
		(parser.text[parser.pos] == ' ' || parser.text[parser.pos] == '\t') {
		parser.pos++
	}
}

// marker reads the whole text with a count of open parentheses rather than recursion, as the
// grammar keeps no other state, so a deep nesting costs no stack. It also counts the clauses and
// terms `union`, which `_compact_markers` calls on the whole marker, builds from products
// (poetryExpansionCap), and the terms `dnf` can build from what `cnf` returns (cnfThenDNF).
func (parser *poetryMarkerParser) marker() bool {
	depth := 0
	// One group for each open parenthesis up to poetryMarkerDepth, past which the marker is
	// already unchecked and nothing more is estimated.
	groups := []poetryMarkerGroup{{}}
	for {
		// An atom: any number of `(`, then an item.
		parser.skip()
		for strings.HasPrefix(parser.text[parser.pos:], "(") {
			parser.pos++
			if depth++; depth > poetryMarkerDepth {
				parser.unchecked = true
			} else {
				groups = append(groups, poetryMarkerGroup{})
			}
			parser.skip()
		}
		if !parser.item() {
			return false
		}
		if depth <= poetryMarkerDepth && groups[len(groups)-1].atom(poetryLeaf) {
			parser.unchecked = true
		}
		// After an atom: any number of `)` closing open ones, then `and`, `or` or the end.
		for {
			parser.skip()
			if depth == 0 || !strings.HasPrefix(parser.text[parser.pos:], ")") {
				break
			}
			parser.pos++
			if depth <= poetryMarkerDepth {
				closed, expanded := groups[len(groups)-1].end()
				groups = groups[:len(groups)-1]
				parser.unchecked = parser.unchecked || expanded || groups[len(groups)-1].atom(closed)
			}
			depth--
		}
		rest := parser.text[parser.pos:]
		switch {
		case strings.HasPrefix(rest, "and"):
			parser.pos += 3
		case strings.HasPrefix(rest, "or"):
			parser.pos += 2
			if depth <= poetryMarkerDepth && groups[len(groups)-1].or() {
				parser.unchecked = true
			}
		default:
			var expanded bool
			parser.estimate, expanded = groups[0].end()
			if depth == 0 && rest == "" && (expanded || parser.estimate.unionExpands()) {
				parser.unchecked = true
			}
			return depth == 0 && rest == ""
		}
	}
}

// poetryExpansionCap is the most clauses or terms this table lets poetry-core's `union` build
// from a product for a marker before it is unchecked. `union` builds the conjunctive normal form
// with `cnf`, which takes the product of the conjunctions of each `or` (`_unique_product`), and
// when that is a conjunction, the disjunctive normal form with `dnf`, which takes the product of
// the disjunctions of each `and`, each before it simplifies anything, so a marker such as
// `a1 and b1 or a2 and b2 or ...` or `(a1 or b1) and (a2 or b2) and ...` takes time exponential
// in its length. A product with a count of one, such as a conjunction beside one comparison,
// builds one form, so only a product of two counts of two or more is checked against the cap. `dnf`
// then reads what `cnf` returns, after `MultiMarker.of` and `MarkerUnion.of` simplify it, which
// this table does not port, so that step is bounded by poetryForms.cnfThenDNF instead. Each `of`
// call also compares its operands in pairs until nothing merges, which costs up to the cube of
// their count, and for two conjunctions or two disjunctions that share a comparison it builds the
// `union` or `intersection` of the rest, whose `dnf` or `cnf` takes up to 2 to the power of the
// product of their sizes. poetryWorkExpands bounds both. In poetry-core 2.5.0, six parenthesized
// `or` pairs joined by `and` take 9.6 seconds and seven more than 100, and an `or` of 1,024
// `extra` comparisons 16 seconds.
const poetryExpansionCap = 1 << 12

// poetryForms are the clause count of a marker's conjunctive normal form, the term count of its
// disjunctive normal form, the most comparisons in one clause of the conjunctive normal form, and
// cnfThenDNF, an upper estimate of the terms `dnf` builds from that conjunctive normal form, each
// choice of one comparison from every clause, before `MultiMarker.of`, `MarkerUnion.of` or
// `_unique_product` drop any. poetry-core 2.5.0's `union` runs `dnf` on what `cnf` returns, so
// `a1 and b1 or a2 and b2 or a3 and b3` gives 8 clauses of 3 comparisons and up to 6,561 terms.
// A conjunction multiplies its operands' estimates, and an `or` raises the sum of its branches'
// widths to the power of its clause count. Each is up to poetryExpansionCap and one more. A
// marker whose estimate is past poetryExpansionCap is counted in values_unchecked rather than
// refused, as poetry-core may simplify it first. termWidth is the most comparisons in one term of
// the disjunctive normal form, and size the count of comparisons, which bound what `intersection`
// builds from the marker (poetryIntersectionExpands). width2 and termWidth2 are the second most
// comparisons in a clause and in a term, 0 when there is one clause or one term.
type poetryForms struct {
	clauses, terms, width, cnfThenDNF, termWidth, size int
	width2, termWidth2                                 int
}

// poetryLeaf is the poetryForms of one comparison.
var poetryLeaf = poetryForms{clauses: 1, terms: 1, width: 1, cnfThenDNF: 1, termWidth: 1, size: 1}

// unionExpands reports whether `union`, which `parse_marker` ends with, or the `dnf` that
// `Dependency`'s `marker` setter runs on what it returns (`convert_markers`), may build more than
// poetryExpansionCap terms, or take more work than poetryWorkExpands allows in `MultiMarker.of`
// over the clauses, `MarkerUnion.of` over one clause's comparisons, `MultiMarker.of` over one
// term's comparisons, or `MarkerUnion.of` over the terms of the marker as written.
func (forms poetryForms) unionExpands() bool {
	return forms.clauses > 1 && forms.cnfThenDNF > poetryExpansionCap ||
		poetryWorkExpands(forms.clauses, forms.width, forms.width2) ||
		poetryWorkExpands(forms.width, 1, 1) || poetryWorkExpands(forms.termWidth, 1, 1) ||
		poetryWorkExpands(forms.terms, forms.termWidth, forms.termWidth2)
}

// poetryWorkExpands reports whether an `of` call over count operands, whose two largest have
// width and second comparisons, may take more than poetryExpansionCap squared steps: the cube of
// count for its pairwise passes, times 2 to the power of (width-1)*(second-1) for the `dnf` or
// `cnf` that `union_simplify` or `intersect_simplify` builds from the comparisons two operands do
// not share. Below two comparisons an operand has nothing for them to build.
func poetryWorkExpands(count, width, second int) bool {
	limit := int64(poetryExpansionCap) * poetryExpansionCap
	work := int64(min(count, poetryExpansionCap+1))
	work *= work * work
	for range max(0, (width-1)*(second-1)) {
		if work > limit {
			break
		}
		work *= 2
	}
	return work > limit
}

// poetrySecond returns the second largest sum of one count from each of two lists, given the
// largest and second largest of each, 0 for a list of one, up to poetryExpansionCap and one more.
func poetrySecond(largest, second, otherLargest, otherSecond int) int {
	result := 0
	if second > 0 {
		result = second + otherLargest
	}
	if otherSecond > 0 {
		result = max(result, largest+otherSecond)
	}
	return min(result, poetryExpansionCap+1)
}

// poetryIntersectionExpands reports whether poetry-core 2.5.0's `intersection` of markers, each
// given by its poetryForms as `parse_marker` reads it, may build more than poetryExpansionCap
// clauses or terms. `intersection` runs `dnf` on the conjunction of the markers and then `cnf` on
// that, the dual of `union`, and `Dependency`'s `marker` setter runs `dnf` on what it returns
// (`convert_markers`). `parse_marker` returns the marker as written, what `cnf` returns or what
// `dnf` returns from that, whichever is simplest, so a marker's terms are at most the larger of
// its terms and cnfThenDNF, and each term has at most the larger of its termWidth and its clause
// count of comparisons. The conjunction's terms are the product of those, each with at most the
// sum of the widths, and `cnf` builds up to that sum to the power of the term count. When
// `intersection` returns what `cnf` returns, it is no more complex than the conjunction, so the
// setter's `dnf` builds at most the product of clause widths whose sum is the markers' size and
// each at most the term count, below 3 to the power of a third of the size. The `MarkerUnion.of`
// in `dnf` over the conjunction's terms, each of up to the sum of the widths, is bounded by
// poetryWorkExpands.
func poetryIntersectionExpands(markers ...poetryForms) bool {
	terms, width, size := 1, 0, 0
	for _, forms := range markers {
		terms, _ = poetryProduct(terms, max(forms.terms, forms.cnfThenDNF))
		width = min(width+max(forms.termWidth, forms.clauses), poetryExpansionCap+1)
		size = min(size+forms.size, poetryExpansionCap+1)
	}
	if terms < 2 {
		// `dnf` returns one conjunction, which `intersection` returns without `cnf`, after
		// `MultiMarker.of` compares its comparisons in pairs.
		return poetryWorkExpands(width, 1, 1)
	}
	base := min(terms, 3)
	return poetryPower(width, terms) > poetryExpansionCap ||
		poetryPower(base, (size+base-1)/base) > poetryExpansionCap ||
		poetryWorkExpands(terms, width, width)
}

// poetryPower raises base to the power of exponent, up to poetryExpansionCap and one more.
func poetryPower(base, exponent int) int {
	result := 1
	for range exponent {
		if result *= base; result > poetryExpansionCap {
			return poetryExpansionCap + 1
		}
		if base < 2 {
			break
		}
	}
	return result
}

// poetryMarkerGroup is one parenthesized marker being read: the forms of the `or` branches read
// and of the conjunction being read.
type poetryMarkerGroup struct {
	branches, conjunction poetryForms
	inBranches, inConj    bool
}

// poetryProduct multiplies two counts, up to poetryExpansionCap and one more, and reports whether
// both are two or more and their product is past poetryExpansionCap.
func poetryProduct(left, right int) (product int, expanded bool) {
	product = left * right
	return min(product, poetryExpansionCap+1), left > 1 && right > 1 && product > poetryExpansionCap
}

// atom adds an operand to the conjunction being read, and reports whether its terms, each choice
// of one term from every operand, expand past poetryExpansionCap. Its clauses are those of its
// operands.
func (group *poetryMarkerGroup) atom(forms poetryForms) (expanded bool) {
	if !group.inConj {
		group.conjunction, group.inConj = forms, true
		return false
	}
	group.conjunction.clauses = min(group.conjunction.clauses+forms.clauses, poetryExpansionCap+1)
	group.conjunction.width2 = max(min(group.conjunction.width, forms.width),
		group.conjunction.width2, forms.width2)
	group.conjunction.termWidth2 = poetrySecond(group.conjunction.termWidth,
		group.conjunction.termWidth2, forms.termWidth, forms.termWidth2)
	group.conjunction.width = max(group.conjunction.width, forms.width)
	group.conjunction.termWidth = min(group.conjunction.termWidth+forms.termWidth,
		poetryExpansionCap+1)
	group.conjunction.size = min(group.conjunction.size+forms.size, poetryExpansionCap+1)
	group.conjunction.cnfThenDNF, _ = poetryProduct(group.conjunction.cnfThenDNF, forms.cnfThenDNF)
	group.conjunction.terms, expanded = poetryProduct(group.conjunction.terms, forms.terms)
	return expanded
}

// or ends the conjunction being read as an `or` branch, and reports whether the clauses, each
// choice of one clause from every branch, expand past poetryExpansionCap. Its terms are those of
// its branches.
func (group *poetryMarkerGroup) or() (expanded bool) {
	group.inConj = false
	if !group.inBranches {
		group.branches, group.inBranches = group.conjunction, true
		return false
	}
	group.branches.terms = min(group.branches.terms+group.conjunction.terms, poetryExpansionCap+1)
	group.branches.width2 = poetrySecond(group.branches.width, group.branches.width2,
		group.conjunction.width, group.conjunction.width2)
	group.branches.termWidth2 = max(min(group.branches.termWidth, group.conjunction.termWidth),
		group.branches.termWidth2, group.conjunction.termWidth2)
	group.branches.width = min(group.branches.width+group.conjunction.width, poetryExpansionCap+1)
	group.branches.termWidth = max(group.branches.termWidth, group.conjunction.termWidth)
	group.branches.size = min(group.branches.size+group.conjunction.size, poetryExpansionCap+1)
	group.branches.clauses, expanded = poetryProduct(group.branches.clauses,
		group.conjunction.clauses)
	group.branches.cnfThenDNF = poetryPower(group.branches.width, group.branches.clauses)
	return expanded
}

// end returns the forms of the whole group, and whether its last branch expands them.
func (group *poetryMarkerGroup) end() (forms poetryForms, expanded bool) {
	expanded = group.or()
	return group.branches, expanded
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
	ok, unchecked, level := poetrySingleMarker(name, operator, value, !nameFirst)
	// A version's number of more than maxPythonIntDigits digits is read on Python 3.10 and may be
	// refused by `int` from 3.11 on. A string comparison converts none.
	parser.unchecked = parser.unchecked || unchecked ||
		(poetryVersionLike[name] && poetryLongNumber(value))
	// lark parses the whole text before `_compact_markers` builds a comparison.
	parser.invalid = parser.invalid || !ok
	if ok && parser.dependency && (name == "python_version" || name == "python_full_version") &&
		(!nameFirst || !poetryNormalizedPython(operator, value)) {
		parser.unchecked = true
	}
	if ok {
		class := poetryMergeClass(name, !nameFirst)
		if parser.merges[class] == nil {
			parser.merges[class] = map[string]poetryMerge{}
		}
		items := 1
		if operator == "in" || operator == "not in" {
			items = poetryInItems(value)
		}
		parser.merges[class][name+"\x00"+operator+"\x00"+value] = poetryMerge{level, items}
		if (operator == "in" || operator == "not in") && poetryCachedVersionNames[name] {
			parser.unchecked = true
		}
		if operator == "in" || operator == "not in" {
			// The comparison as `SingleMarker._key` holds it, with white space trimmed at both
			// ends so that two values read alike are never missed, and a bit for each side the
			// string is on. `_CONSTRAINT_RE_PATTERN_1` drops leading white space and a final line
			// feed, and keeps one space of a value of only white space, so a key that follows it
			// exactly may miss a collision, while this key may only flag one Poetry does not have.
			canonical := name
			if alias, found := poetryMarkerAliases[name]; found {
				canonical = alias
			}
			key := canonical + "\x00" + operator + "\x00" + strings.TrimFunc(value, pyIsSpace)
			form := uint8(1)
			if !nameFirst {
				form = 2
			}
			if parser.forms[key]|parser.staged[key]|form == 3 {
				parser.unchecked = true
			}
			if parser.staged == nil {
				parser.staged = map[string]uint8{}
			}
			parser.staged[key] |= form
		}
	}
	return true
}

// poetryNormalizedPython reports whether `normalize_python_version_markers` is followed here for a
// comparison, whose result `parse_marker_version_constraint` reads. It keeps `<` and `>=` and the
// value, and `<=` and `>` with a value of three or more release numbers, and writes `<` or `>=`
// and the next minor release for a shorter one, so a value of ASCII letters, digits and `.` that
// `SingleMarker` has read with the operator is followed. It writes `~` and the value for `==`
// and `.*` after it for `!=` when the value has no `*` and fewer than two dots, so for these a
// release of numbers, with or without `.*`, is followed, or a value with two dots or more.
func poetryNormalizedPython(operator, value string) bool {
	switch operator {
	case "<", "<=", ">", ">=":
		return poetryMarkerVersionRe.MatchString(value)
	case "==", "!=":
		release, _ := strings.CutSuffix(value, ".*")
		return poetryReleaseNumbersRe.MatchString(release) ||
			(poetryMarkerVersionRe.MatchString(value) && strings.Count(value, ".") >= 2)
	}
	return false
}

// poetryMarkerVersionRe is a value of ASCII letters, digits and `.` that starts with a digit.
var poetryMarkerVersionRe = regexp.MustCompile(`^[0-9][0-9a-zA-Z.]*$`)

// poetryReleaseNumbersRe is a release of numbers only, each of at most 9 digits.
var poetryReleaseNumbersRe = regexp.MustCompile(`^[0-9]{1,9}(?:\.[0-9]{1,9})*$`)

// poetryMergeClass returns the class of comparisons `parse_marker` merges a comparison with when
// it simplifies the marker (`_merge_single_markers`): python_version with python_full_version,
// platform_release read as a version, platform_release read as a string, and any other name with
// the names `ALIASES` gives it.
func poetryMergeClass(name string, swapped bool) string {
	switch {
	case poetryPythonVersions[name]:
		return "python"
	case name == "platform_release" && swapped:
		return "platform_release:str"
	}
	if alias, found := poetryMarkerAliases[name]; found {
		return alias
	}
	return name
}

// poetryCachedVersionNames are the version-like names whose `in` and `not in` comparisons are
// unchecked wherever they are. A comparison with the string on the other side reads as another
// constraint and compares equal in poetry-core's process-wide merge cache, and Poetry parses
// markers before the lock file's, such as `pyproject.toml` dependency markers, which this table
// does not read. No alias in `ALIASES` names one of them.
var poetryCachedVersionNames = map[string]bool{"python_version": true, "python_full_version": true,
	"platform_release": true, "implementation_version": true}

// poetryMarkerAliases is `ALIASES` of markers.py.
var poetryMarkerAliases = map[string]string{"os.name": "os_name", "sys.platform": "sys_platform",
	"platform.version": "platform_version", "platform.machine": "platform_machine",
	"platform.python_implementation": "platform_python_implementation",
	"python_implementation":          "platform_python_implementation"}

// The merge levels of a comparison. A merge of two comparisons of one class builds a constraint,
// and `SingleMarker` reads it back from its text. For versions, that text is the same kind of
// version only when every comparison is a plain release (poetryPlainRelease). The merge of
// `python_version >= "3.8a1"` and `python_full_version >= "3.8.0"` reads `>=3.8a1.0`, which
// `parse_marker` refuses, and a swapped python_full_version comparison breaks the text edit of
// `_merge_python_version_single_markers`. For strings, `Constraint.__str__` writes a value as
// written, so the text is the same only when each value is simple (poetrySimpleLeaf). The text of
// `os_name in 'a "x"IN'` merged with `os_name != "a"` reads `IN` as an operator and fails. A
// platform_release string comparison is read back with the version parser's split on `|`, `,`
// and spaces, so only two simple ones, `in` or `not in`, are known to merge back the same.
const (
	poetryMergeSimple = iota
	poetryMergeCompound
	poetryMergeOther
)

// poetryPlainRelease reports whether a comparison's value is a release of numbers only, or a list
// of them for `in` and `not in`, with an operator other than `===` and `~=`.
func poetryPlainRelease(operator, value string) bool {
	switch operator {
	case "===", "~=":
		return false
	case "in", "not in":
		for rest, more := value, true; more; {
			var item string
			item, rest, more = poetryCutValues(rest)
			if !poetryReleaseOnlyRe.MatchString(item) {
				return false
			}
		}
		return true
	}
	return poetryReleaseOnlyRe.MatchString(value)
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
// the string is on the left and `op value` otherwise, whether that depends on the Python that runs
// Poetry, and its merge level.
func poetrySingleMarker(name, operator, value string, swapped bool) (ok, unchecked bool, level int) {
	// A comparison other than `in` and `not in` parses the constraint as `_compact_markers` gives
	// it, not as _CONSTRAINT_RE_PATTERN_1 reads it.
	constraint, written := operator+" "+value, value
	if swapped {
		// _CONSTRAINT_RE_PATTERN_2, STR_CMP_CONSTRAINT: `in` or `not in` only, and `.+?` needs one
		// character and no line feed, and the only place its tail reaches the end is the closing
		// quote.
		if (operator != "in" && operator != "not in") || value == "" ||
			strings.Contains(value, "\n") {
			return false, false, 0
		}
		if !poetryPythonVersions[name] {
			ok, level = poetryGenericConstraint(`"`+value+`" `+operator, name == "extra")
			return ok, false, level
		}
	} else if operator, value, ok = poetryPattern1(operator, value); !ok {
		return false, false, 0
	}
	inOperator := operator == "in" || operator == "not in"
	switch {
	case poetryVersionLike[name]:
		level = poetryMergeOther
		if !swapped && poetryPlainRelease(operator, written) {
			level = poetryMergeSimple
		}
		pep440 := name != "platform_release"
		if inOperator {
			ok, unchecked = poetryVersionIn(operator, value, pep440)
			return ok, unchecked, level
		}
		if name == "python_full_version" {
			if precision := strings.Count(value, ".") + 1; precision < 3 {
				constraint += strings.Repeat(".0", 3-precision)
			}
		}
		ok, unchecked = poetryVersionConstraint(constraint, pep440)
		return ok, unchecked, level
	case inOperator:
		ok, level = poetryGenericIn(operator, value, name == "extra")
		return ok, false, level
	}
	ok, level = poetryGenericConstraint(constraint, name == "extra")
	return ok, false, level
}

// poetryVersionIn is poetryVersionConstraint for the constraint `SingleMarker` builds for `in` and
// `not in` from each item of the value: `==item`, or `item.*` for an item of one or two parts,
// with `!=` in front of either for `not in`, joined with ` || ` for `in` and `, ` for `not in`.
// Items have no space, comma or `|`, so each version is checked on its own. The split on `|`
// removes white space next to it, and the split of `not in` keeps two versions together, and so
// refuses them, when the first ends in a character the split does not follow.
func poetryVersionIn(operator, value string, pep440 bool) (ok, unchecked bool) {
	for rest, more := value, true; more; {
		var item string
		item, rest, more = poetryCutValues(rest)
		prefix, suffix := "==", ""
		if strings.Count(item, ".") < 2 {
			prefix, suffix = "", ".*"
		}
		if operator == "not in" {
			prefix = "!="
		}
		version := prefix + item + suffix
		if operator == "not in" {
			if more && strings.IndexByte("^~=><-", version[len(version)-1]) >= 0 {
				return false, false
			}
			if !more {
				version = strings.TrimRightFunc(version, pyIsSpace)
			}
		} else {
			version = strings.TrimFunc(version, pyIsSpace)
		}
		ok, flagged := poetrySingleVersion(version, pep440)
		if !ok {
			return false, false
		}
		unchecked = unchecked || flagged
	}
	return true, unchecked
}

// poetryGenericIn is poetryGenericConstraint for the constraint `SingleMarker` builds for `in` and
// `not in` from each item of the value, `== item` joined with ` || ` or `!= item` joined with
// `, `, checked one item at a time, as items have no space, comma or `|`. The splits remove white
// space before each separator and the end, so each part is the operator and the item without white
// space after it.
func poetryGenericIn(operator, value string, extra bool) (ok bool, level int) {
	count, simple := 0, true
	for rest, more := value, true; more; {
		var item string
		item, rest, more = poetryCutValues(rest)
		item = strings.TrimRightFunc(item, pyIsSpace)
		// BASIC_CONSTRAINT reads `== ` and the item, or `==` alone, unless a line feed follows
		// the white space after the operator. EXTRA_CONSTRAINT also refuses any white space.
		leaf := strings.TrimLeftFunc(item, pyIsSpace)
		if strings.Contains(leaf, "\n") || (extra && strings.IndexFunc(leaf, pyIsSpace) >= 0) {
			return false, 0
		}
		count++
		simple = simple && poetrySimpleLeaf(leaf)
	}
	return true, poetryLeafLevel(count, simple)
}

// poetryMerge is a comparison's merge level, the count of items `SingleMarker` splits its value
// into for `in` and `not in`, and 1 for another operator.
type poetryMerge struct {
	level, items int
}

// poetryInItems is the count of items poetryCutValues splits an `in` or `not in` value into.
func poetryInItems(value string) int {
	count := 0
	for rest, more := value, true; more; count++ {
		_, rest, more = poetryCutValues(rest)
	}
	return count
}

// poetryLeafLevel is the merge level of a string constraint of count parts.
func poetryLeafLevel(count int, simple bool) int {
	switch {
	case !simple:
		return poetryMergeOther
	case count > 1:
		return poetryMergeCompound
	}
	return poetryMergeSimple
}

// poetrySimpleLeaf reports whether `Constraint.__str__` writes a value as text the generic parser
// reads back as the same value: not empty, no white space, `|`, `,` or quote, and no operator
// character first.
func poetrySimpleLeaf(leaf string) bool {
	return leaf != "" && strings.IndexByte("=!<>~", leaf[0]) < 0 &&
		!strings.ContainsAny(leaf, "|,'\"") && strings.IndexFunc(leaf, pyIsSpace) < 0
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

// poetryCutValues returns the text before the first match of `SingleMarker.VALUE_SEPARATOR_RE`,
// `[ ,|]+`, the text after it, and whether there was a match, which `re.split` splits on.
func poetryCutValues(text string) (before, after string, found bool) {
	start := strings.IndexAny(text, " ,|")
	if start < 0 {
		return text, "", false
	}
	end := start
	for end < len(text) && strings.IndexByte(" ,|", text[end]) >= 0 {
		end++
	}
	return text[:start], text[end:], true
}

// poetryCutOr returns the text before the first match of the generic `_parse_constraint`'s split
// on `|`, `\s*\|\|?\s*`, the text after it, and whether there was a match.
func poetryCutOr(text string) (before, after string, found bool) {
	return poetryCut(text, "|")
}

// poetryCutAnd is poetryCutOr for the split on a comma, `\s*,\s*`.
func poetryCutAnd(text string) (before, after string, found bool) {
	return poetryCut(text, ",")
}

// poetryCut cuts text around the first separator, `|` with an optional second `|` or a comma,
// with the white space before and after it.
func poetryCut(text, separator string) (before, after string, found bool) {
	start := strings.Index(text, separator)
	if start < 0 {
		return text, "", false
	}
	end := start + 1
	if separator == "|" && strings.HasPrefix(text[end:], "|") {
		end++
	}
	return strings.TrimRightFunc(text[:start], pyIsSpace), strings.TrimLeftFunc(text[end:], pyIsSpace), true
}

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
	// poetryBasicRe and poetryExtraRe are BASIC_CONSTRAINT and EXTRA_CONSTRAINT of
	// constraints/generic/parser.py.
	poetryBasicRe = regexp.MustCompile(`^(?:!=|==?=?)?[` + pySpace + `]*[^\n]+?[` + pySpace + `]*$`)
	poetryExtraRe = regexp.MustCompile(`^(?:!=|==?=?)?[` + pySpace + `]*[^` + pySpace + `]+?[` + pySpace + `]*$`)
)

// poetryGenericConstraint reports whether the generic `parse_constraint` or
// `parse_extra_constraint` reads a constraint: split on `|` or `||` and then on `,`, each part a
// quoted string compared with `in` or `not in` (STR_CMP_CONSTRAINT), or an optional `==`, `=`,
// `===` or `!=` and a value, with no white space in it for an extra, and its merge level.
func poetryGenericConstraint(constraint string, extra bool) (ok bool, level int) {
	if constraint == "*" {
		return true, poetryMergeOther
	}
	count, simple := 0, true
	for rest, more := strings.TrimFunc(constraint, pyIsSpace), true; more; {
		var or string
		or, rest, more = poetryCutOr(rest)
		for parts, again := or, true; again; {
			var part string
			part, parts, again = poetryCutAnd(parts)
			count++
			if operator, value, matched := poetryStringComparison(part); matched {
				// `Constraint` looks the operator up, so another spelling `(?i)` matched fails,
				// and `ExtraConstraint` allows `==` and `!=` only.
				if extra || (operator != "in" && operator != "not in") {
					return false, 0
				}
				simple = simple && poetrySimpleLeaf(value)
				continue
			}
			pattern := poetryBasicRe
			if extra {
				pattern = poetryExtraRe
			}
			if !pyFullMatch(pattern, part) {
				return false, 0
			}
			// The value after the operator the pattern's greedy `(?:!=|==?=?)?` takes, where an
			// `===` operator is not one this table compares.
			leaf := strings.TrimPrefix(part, "!=")
			if leaf == part {
				leaf = strings.TrimPrefix(strings.TrimPrefix(part, "=="), "=")
			}
			simple = simple && !strings.HasPrefix(part, "===") &&
				poetrySimpleLeaf(strings.TrimFunc(leaf, pyIsSpace))
		}
	}
	return true, poetryLeafLevel(count, simple)
}

// poetryStringComparison matches STR_CMP_CONSTRAINT,
// `(?ix)^(['"])(.+?)\1\s*(not\sin|in)$`, and returns the operator its lazy value leaves and the
// value.
func poetryStringComparison(part string) (operator, value string, matched bool) {
	if part == "" || (part[0] != '"' && part[0] != '\'') {
		return "", "", false
	}
	for end := 2; end < len(part); end++ {
		if part[end-1] == '\n' {
			return "", "", false
		}
		if part[end] != part[0] {
			continue
		}
		tail := strings.TrimLeftFunc(part[end+1:], pyIsSpace)
		if trimmed, found := strings.CutSuffix(tail, "\n"); found && poetryInRe.MatchString(trimmed) {
			tail = trimmed
		}
		if poetryInRe.MatchString(tail) {
			return tail, part[1:end], true
		}
	}
	return "", "", false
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
	refused, _, unchecked := poetryRefusedPart(constraint, pep440)
	return !refused, unchecked && !refused
}

// poetryRefusedPart is poetryVersionConstraint that also returns the first part refused, in the
// order `parse_constraint` reads them, with unchecked then reporting a part before it that is
// unchecked.
func poetryRefusedPart(constraint string, pep440 bool) (refused bool, part string,
	unchecked bool) {
	if constraint == "*" {
		return false, "", false
	}
	for rest, more := strings.TrimFunc(constraint, pyIsSpace), true; more; {
		var or string
		or, rest, more = poetryCutOr(rest)
		or = strings.TrimRightFunc(strings.TrimRight(or, ","), pyIsSpace)
		for part := range poetryAndParts(or) {
			ok, flagged := poetrySingleVersion(part, pep440)
			if !ok {
				return true, part, unchecked
			}
			unchecked = unchecked || flagged
		}
	}
	return false, "", unchecked
}

// poetryXValueError reports whether `parse_single_constraint` refuses a constraint with
// ValueError, not ParseConstraintError: the first part it refuses matches X_CONSTRAINT, whose `\d`
// also takes digits outside ASCII, which `Version.parse` then refuses, and whether a part before
// it is unchecked.
func poetryXValueError(constraint string) (refused, unsure bool) {
	refused, part, unsure := poetryRefusedPart(constraint, true)
	return refused && pyFullMatch(poetryXUnicodeRe, part), unsure
}

// poetryXUnicodeRe is X_CONSTRAINT with Python's Unicode `\d`.
var poetryXUnicodeRe = regexp.MustCompile(`^(?:!=|==)?[` + pySpace +
	`]*v?\p{Nd}+(?:\.\p{Nd}+)?(?:\.\p{Nd}+)?(?:\.\*)+$`)

// poetryPackageVersion reports whether poetry-core's `Version.parse` reads a package's version
// (`Package._set_version`), `^\s*VERSION_PATTERN\s*$` with IGNORECASE, and whether that depends
// on the packaging release or the Python version, as poetrySingleVersion and poetryLongNumber
// describe.
func poetryPackageVersion(version string) (ok, unchecked bool) {
	trimmed := strings.TrimFunc(version, pyIsSpace)
	lowered := strings.Map(func(char rune) rune {
		if char >= 'A' && char <= 'Z' {
			return char + 'a' - 'A'
		}
		return char
	}, trimmed)
	if poetryCompleteVersionRe.MatchString(lowered) {
		return true, poetryLongNumber(trimmed)
	}
	folded := poetryFoldLetters.Replace(lowered)
	return folded != lowered && poetryCompleteVersionRe.MatchString(strings.ToLower(folded)), true
}

var poetryCompleteVersionRe = regexp.MustCompile(`^` + poetryVersion + `$`)

// poetryPythonConstraint reports whether `Package.python_versions` reads a package's
// `python-versions`: `parse_marker_version_constraint` reads it (poetryVersionConstraint) and the
// constraint is not empty, and whether that is unchecked. A branch of one constraint is never
// empty, except one poetryEmptyWildcard finds, which `parse_constraint` reads as an empty range, so
// a constraint with one is unchecked when marker is unset. For a branch of several, the bounds from `>`, `>=`, `<`, `<=`, `==` and `<>` on
// releases of numbers are compared, and the branch is not empty when they leave a version no `!=`
// excludes. An ordered bound with a pre, post, dev or local part, such as `<2.0a0`, is compared by
// its release, which can show only that the branch is not empty. A branch with another kind of
// constraint, with a range from `^`, `~`, `~=` or `.*` beside another bound or exclusion, or with
// more exclusions than the budget left lets it check, is undecided, and unchecked when no other
// branch is known not to be empty. budget is shared by every branch and package of a file, so the
// work for one file is bounded however often an expensive branch is repeated. With marker unset the
// constraint is one `parse_constraint` reads, as a dependency's `python` and an extra's
// requirement are, which also allows pre-releases, such as `2.dev0` for `>=1,<=2,!=1.*,!=2`, so a
// branch an exclusion empties is undecided there.
func poetryPythonConstraint(constraint string, budget *int64, marker bool) (ok, unchecked bool) {
	ok, unchecked = poetryVersionConstraint(constraint, true)
	// A number of more than maxPythonIntDigits digits is read on Python 3.10 and may be refused
	// from 3.11 on.
	unchecked = unchecked || poetryLongNumber(constraint) ||
		(!marker && ok && poetryEmptyWildcard(constraint))
	if !ok || strings.TrimFunc(constraint, pyIsSpace) == "*" {
		return ok, unchecked
	}
	undecided := false
	for rest, more := strings.TrimFunc(constraint, pyIsSpace), true; more; {
		var or string
		or, rest, more = poetryCutOr(rest)
		or = strings.TrimRightFunc(strings.TrimRight(or, ","), pyIsSpace)
		switch poetryBranchEmpty(poetryAndParts(or), budget, marker) {
		case poetryNotEmpty:
			return true, unchecked
		case poetryUndecided:
			undecided = true
		}
	}
	return undecided, undecided
}

// poetryEmptyWildcard reports whether a constraint poetryVersionConstraint reads has a part that
// is a `.*` wildcard, with `==`, `=`, `<>` or no operator, on a version with a development release
// and a pre-release or post-release, such as `==1.0a1.dev0.*`. `parse_constraint` reads it as an
// empty range, as `_make_x_constraint_range` gives both its bounds as the version's first
// development release, and `VersionRange.intersect` fails an assertion when it meets another
// constraint that covers it, such as `>=0`. `parse_marker_version_constraint` reads it as a range
// that is not empty.
func poetryEmptyWildcard(constraint string) bool {
	if !strings.Contains(constraint, ".*") {
		return false
	}
	for rest, more := strings.TrimFunc(constraint, pyIsSpace), true; more; {
		var or string
		or, rest, more = poetryCutOr(rest)
		or = strings.TrimRightFunc(strings.TrimRight(or, ","), pyIsSpace)
		for part := range poetryAndParts(or) {
			if poetryEmptyWildcardRe.MatchString(part) {
				return true
			}
		}
	}
	return false
}

// poetryEmptyWildcardRe is a part poetryEmptyWildcard finds, one poetrySingleVersion has read: after
// the release, a letter or a `-` and a digit, as a pre-release or post-release starts with, then
// `dev`, a local label or none, and `.*`.
var poetryEmptyWildcardRe = regexp.MustCompile(`(?i)^(?:<>|==?)?[` + pySpace + `]*v?[0-9!.]+` +
	`(?:-[0-9]|[._-]?[abcpr])[^+]*dev[^+]*(?:\+.*)?\.\*\n?$`)

// The answers poetryBranchEmpty gives.
const (
	poetryNotEmpty = iota
	poetryEmpty
	poetryUndecided
)

// poetryBranchEmpty reports whether the intersection of a branch's constraints is empty.
// The parts are read one at a time, and a release is read into a scratch slice that is copied
// only when it is kept, so a branch of many parts allocates nothing for each.
func poetryBranchEmpty(parts iter.Seq[string], budget *int64, marker bool) int {
	type bound struct {
		release   []int
		inclusive bool
		set       bool
	}
	var lower, upper bound
	// excluded and excludedPrefixes are the distinct releases `!=` excludes, alone or with `.*`.
	var excluded, excludedPrefixes [][]int
	seen := map[string]bool{}
	// other is a constraint this does not compare, and looseLower and looseUpper a lower or
	// upper bound on a version that is not a release of numbers only, with the greatest and the
	// least release of those poetryLooseRelease reads in looseLow and looseHigh, and unread set for
	// one it does not.
	other, looseLower, looseUpper, unread := false, false, false, false
	var looseLow, looseHigh []int
	ranged, count := 0, 0
	var scratch []int
	for part := range parts {
		count++
		operator, numbers, suffix, plain := poetryPlainConstraint(part)
		if !plain {
			// `parse_single_constraint` reads `(?i)^v?[xX*](\.[xX*])*$` as any version.
			lowered := strings.Map(func(char rune) rune {
				if char >= 'A' && char <= 'Z' {
					return char + 'a' - 'A'
				}
				return char
			}, part)
			switch {
			case pyFullMatch(poetryAnyVersionRe, lowered):
			case strings.HasPrefix(part, ">"):
				release, read := poetryLooseRelease(scratch[:0], part)
				if scratch = release; !read {
					unread = true
				} else if !looseLower || poetryCompare(release, looseLow) > 0 {
					looseLow = slices.Clone(release)
				}
				looseLower = true
			case strings.HasPrefix(part, "<") && !strings.HasPrefix(part, "<>"):
				release, read := poetryLooseRelease(scratch[:0], part)
				if scratch = release; !read {
					unread = true
				} else if !looseUpper || poetryCompare(release, looseHigh) < 0 {
					looseHigh = slices.Clone(release)
				}
				looseUpper = true
			default:
				other = true
			}
			continue
		}
		wildcard := suffix != ""
		// BASIC_CONSTRAINT's branch returns an ordered bound before it reads the wildcard, so
		// `>=3.8.*` is `>=3.8`.
		if strings.ContainsAny(operator, "<>") && operator != "<>" {
			wildcard = false
		}
		if operator == "!=" {
			// A repeated exclusion excludes nothing more.
			if key := part[len(part)-len(numbers)-len(suffix):]; seen[key] {
				continue
			} else {
				seen[key] = true
			}
		}
		scratch = poetryRelease(scratch[:0], numbers)
		release := scratch
		switch {
		case wildcard && operator == "!=":
			excludedPrefixes = append(excludedPrefixes, poetryNumbers(nil, numbers))
		case wildcard || operator == "~=" || operator == "^" || operator == "~":
			// A range of its own, which is never empty, decided here only when nothing else
			// bounds or excludes, as two ranges can be disjoint, such as `~2.7, ~3.8`.
			ranged++
		case operator == "!=":
			excluded = append(excluded, slices.Clone(release))
		// `parse_single_constraint` reads `<>` as equality, as it is none of the operators it
		// checks for.
		case operator == ">" || operator == ">=" || operator == "" || operator == "==" ||
			operator == "=" || operator == "<>":
			inclusive := operator != ">"
			if order := poetryCompare(release, lower.release); !lower.set || order > 0 ||
				(order == 0 && !inclusive) {
				lower = bound{slices.Clone(release), inclusive, true}
			}
			if operator == ">" || operator == ">=" {
				continue
			}
			fallthrough
		default:
			inclusive := operator != "<"
			if order := poetryCompare(release, upper.release); !upper.set || order < 0 ||
				(order == 0 && !inclusive) {
				upper = bound{slices.Clone(release), inclusive, true}
			}
		}
	}
	exclusions := len(excluded) > 0 || len(excludedPrefixes) > 0
	bounded := (lower.set || looseLower) && (upper.set || looseUpper)
	switch {
	case count == 1:
		return poetryNotEmpty
	case other:
		return poetryUndecided
	case ranged == 0 && !bounded:
		// Bounded on at most one side, which no exclusion of a version or a prefix empties.
		return poetryNotEmpty
	case looseLower || looseUpper:
		// Versions of one epoch order by their releases before any other part, so when every
		// lower bound's release is below every upper bound's, the range between them has a version,
		// and an exclusion of one version leaves the ranges on both sides of it. Equal releases
		// depend on the other parts, such as `>=2.0a0,<2.0`, which `parse_constraint` reads as
		// empty, and an excluded prefix may cover the range.
		if lower.set && (!looseLower || poetryCompare(lower.release, looseLow) > 0) {
			looseLow = lower.release
		}
		if upper.set && (!looseUpper || poetryCompare(upper.release, looseHigh) < 0) {
			looseHigh = upper.release
		}
		if ranged == 0 && !unread && len(excludedPrefixes) == 0 &&
			poetryCompare(looseLow, looseHigh) < 0 {
			return poetryNotEmpty
		}
		return poetryUndecided
	case ranged > 1 || (ranged == 1 && (lower.set || upper.set || exclusions)):
		return poetryUndecided
	case ranged == 1:
		return poetryNotEmpty
	}
	// Both sides are bounded. If any release is allowed, one of these is: the lower bound, the
	// release just past it or past an excluded release, longer than every release here and so
	// below any other bound, or the first release past an excluded prefix. A release just past
	// another is compared without building it: it orders as that release does against any other
	// release here, except that it is greater than one equal to it, no exact exclusion is equal
	// to it, and it has the prefixes that release has.
	// within reports whether a release is within the bounds.
	within := func(release []int, past bool) bool {
		compare := func(other []int) int {
			if order := poetryCompare(release, other); order != 0 || !past {
				return order
			}
			return 1
		}
		low, high := compare(lower.release), compare(upper.release)
		return low >= 0 && (low != 0 || lower.inclusive) && high <= 0 &&
			(high != 0 || upper.inclusive)
	}
	allowed := func(release []int, past bool) bool {
		if !within(release, past) {
			return false
		}
		for _, version := range excluded {
			if !past && poetryCompare(version, release) == 0 {
				return false
			}
		}
		for _, prefix := range excludedPrefixes {
			if poetryHasPrefix(release, prefix) {
				return false
			}
		}
		return true
	}
	// Checking one candidate costs at most the numbers of every release here, so the lower bound
	// is checked first, and the other candidates only within a budget of numbers compared, past
	// which the answer is left undecided rather than spend quadratic time.
	if allowed(lower.release, false) || allowed(lower.release, true) {
		return poetryNotEmpty
	}
	numbers := len(lower.release) + len(upper.release)
	for _, release := range excluded {
		numbers += len(release)
	}
	for _, prefix := range excludedPrefixes {
		numbers += len(prefix)
	}
	// The cost is an int64, as the product of two counts below the file cap can pass 2^31.
	cost := int64(len(excluded)+len(excludedPrefixes)) * int64(numbers)
	if cost > *budget {
		return poetryUndecided
	}
	*budget -= cost
	for _, version := range excluded {
		if allowed(version, true) {
			return poetryNotEmpty
		}
	}
	for _, prefix := range excludedPrefixes {
		next := slices.Clone(prefix)
		next[len(next)-1]++
		if allowed(next, false) {
			return poetryNotEmpty
		}
	}
	// Inclusive bounds at one release are that version alone, as poetry-core's
	// `VersionRange.intersect` reduces them to it, so an exclusion of it leaves nothing.
	if lower.inclusive && upper.inclusive && poetryCompare(lower.release, upper.release) == 0 {
		return poetryEmpty
	}
	// Bounds that leave a release leave the same versions in both readings, and only `!=`
	// excludes it, which `parse_constraint` reads with pre-releases this does not follow.
	if !marker && (within(lower.release, false) || within(lower.release, true)) {
		return poetryUndecided
	}
	return poetryEmpty
}

// poetryEmptinessBudget is the count of release numbers poetryBranchEmpty compares, for one file,
// for the candidates after each lower bound before it leaves a branch undecided.
const poetryEmptinessBudget = 1 << 26

// poetryPlainConstraint reads one constraint on a release of numbers only,
// `^(<>|!=|>=?|<=?|==?|~=|\^|~)?[\s]*([0-9]{1,9}(?:\.[0-9]{1,9})*)(\.\*)?$` with Python's white
// space, and returns its operator, its numbers and its `.*`, without a regular expression, so a
// constraint of many parts allocates nothing for each. No operator is a prefix of another that
// could still match, so the longest one that is a prefix is the one the expression takes.
func poetryPlainConstraint(part string) (operator, numbers, suffix string, ok bool) {
	for _, candidate := range []string{"<>", "!=", ">=", ">", "<=", "<", "==", "=", "~=", "^", "~"} {
		if strings.HasPrefix(part, candidate) {
			operator = candidate
			break
		}
	}
	rest := strings.TrimLeftFunc(part[len(operator):], pyIsSpace)
	suffix = ""
	if trimmed, found := strings.CutSuffix(rest, ".*"); found {
		rest, suffix = trimmed, ".*"
	}
	if rest == "" {
		return "", "", "", false
	}
	for segment := range strings.SplitSeq(rest, ".") {
		if len(segment) < 1 || len(segment) > 9 || !asciiDigits(segment) {
			return "", "", "", false
		}
	}
	return operator, rest, suffix, true
}

// poetryLooseRelease appends the release of an ordered bound poetryPlainConstraint does not read,
// such as `<2.0a0` or `>=1.8.0+cpu`, to release as poetryRelease does, and reports whether it reads
// it: after the operator, white space and an optional `v`, numbers of one to nine digits joined by
// dots, not followed by `!`, as another epoch orders before the release does. The caller has
// checked the whole constraint.
func poetryLooseRelease(release []int, part string) ([]int, bool) {
	text := strings.TrimLeftFunc(strings.TrimLeft(part, "<>="), pyIsSpace)
	if text != "" && (text[0] == 'v' || text[0] == 'V') {
		text = text[1:]
	}
	end := 0
	for end < len(text) && ((text[end] >= '0' && text[end] <= '9') ||
		(text[end] == '.' && end+1 < len(text) && text[end+1] >= '0' && text[end+1] <= '9')) {
		end++
	}
	if _, _, _, plain := poetryPlainConstraint(text[:end]); !plain ||
		(end < len(text) && text[end] == '!') {
		return release, false
	}
	return poetryRelease(release, text[:end]), true
}

// poetryNumbers appends a release's numbers as written to release, as `!=1.0.*` excludes less
// than `!=1.*`.
func poetryNumbers(release []int, text string) []int {
	for part := range strings.SplitSeq(text, ".") {
		number, _ := strconv.Atoi(part)
		release = append(release, number)
	}
	return release
}

// poetryRelease appends a release's numbers without trailing zeros to release, as Poetry
// compares two.
func poetryRelease(release []int, text string) []int {
	release = poetryNumbers(release, text)
	for len(release) > 0 && release[len(release)-1] == 0 {
		release = release[:len(release)-1]
	}
	return release
}

// poetryCompare compares two releases without trailing zeros, where of two that start the same
// the longer is greater, so a comparison costs at most the numbers of the shorter.
func poetryCompare(left, right []int) int {
	for index := range min(len(left), len(right)) {
		if left[index] != right[index] {
			return cmp.Compare(left[index], right[index])
		}
	}
	return cmp.Compare(len(left), len(right))
}

// poetryHasPrefix reports whether `!=prefix.*` excludes a release: its numbers start with the
// prefix's, with missing numbers read as zero.
func poetryHasPrefix(release, prefix []int) bool {
	for index, number := range prefix {
		value := 0
		if index < len(release) {
			value = release[index]
		}
		if value != number {
			return false
		}
	}
	return true
}

// poetryAndParts yields the parts of
// `re.split(r"(?<!^)(?<![\^~=>< ,]) *(?<!-)[, ](?!-) *(?!,|$)", text)` one at a time, so a text of
// many parts is never split into a slice.
func poetryAndParts(text string) iter.Seq[string] {
	return func(yield func(string) bool) {
		poetryAndSplitEach(text, yield)
	}
}

// poetryAndSplitEach calls yield with each part of text poetryAndParts reads, until yield returns
// false.
func poetryAndSplitEach(text string, yield func(string) bool) {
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
				if end < len(text) && text[end] != ',' &&
					(end != len(text)-1 || text[end] != '\n') {
					return end
				}
			}
		}
		return -1
	}
	for index := 0; index < len(text); index++ {
		if end := separatorEnd(index); end >= 0 {
			if !yield(text[start:index]) {
				return
			}
			start, index = end, end-1
		}
	}
	yield(text[start:])
}

// poetrySingleVersion reports whether `parse_single_constraint` reads one constraint, and whether
// that depends on the Python that runs Poetry: packaging 26.3's VERSION_PATTERN is possessive from
// Python 3.11.5 on, so a pre, post or dev label with no number takes the `.` of a `.*` after it,
// and BASIC_CONSTRAINT then refuses `1.0a.*`, which it reads on Python 3.10.
func poetrySingleVersion(part string, pep440 bool) (ok, unchecked bool) {
	// Poetry 2.5.3 allows packaging 24.2 and later, and poetry-core's vendored 26.3 is used only
	// when nothing imported packaging first. Before 26.0 VERSION_PATTERN is matched with Unicode
	// IGNORECASE, where `[a-z]` and the letters of the labels also match the Kelvin sign, the long
	// s, the dotless i and the dotted capital I, which 26.3's `(?a:` does not, so a version read
	// only with them is unchecked.
	if !strings.ContainsAny(part, "\u212a\u017f\u0131\u0130") {
		return poetrySingleVersionASCII(part, pep440)
	}
	if folded := poetryFoldLetters.Replace(part); folded != part {
		// A version the folded letters read is unchecked when the ASCII reading refuses it.
		if foldedOK, foldedUnchecked := poetrySingleVersion(folded, pep440); foldedOK {
			direct, directUnchecked := poetrySingleVersionASCII(part, pep440)
			return true, !direct || directUnchecked || foldedUnchecked
		}
	}
	return poetrySingleVersionASCII(part, pep440)
}

// poetryFoldLetters replaces the letters outside ASCII that Python's Unicode IGNORECASE matches
// to an ASCII letter with that letter.
var poetryFoldLetters = strings.NewReplacer("\u212a", "k", "\u017f", "s", "\u0131", "i", "\u0130", "i")

// poetrySingleVersionASCII is poetrySingleVersion for packaging 26.3's ASCII matching.
func poetrySingleVersionASCII(part string, pep440 bool) (ok, unchecked bool) {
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
