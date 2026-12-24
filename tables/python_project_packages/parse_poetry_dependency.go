package python_project_packages

import (
	"maps"
	"regexp"
	"slices"
	"strings"
	"unicode/utf8"
)

// poetryDependencies reports whether Poetry 2.5.3's `Locker._get_locked_package`
// (src/poetry/packages/locker.py) builds a package's extras and dependencies without an error,
// and whether that is unchecked. `locked_repository` calls it for every package of every
// lock-version. Each requirement of each extra is read with `Dependency.create_from_pep_508`
// (poetryExtraRequirement), and each dependency, or each item of a dependency's list, with
// poetry-core 2.5.0's `Factory.create_dependency` (poetryDependency). forms and budget are the
// file's, as for the package markers and python-versions.
func poetryDependencies(table map[string]any, forms map[string]uint8,
	budget *int64) (ok, unchecked bool) {
	extras, _ := table["extras"].(map[string]any)
	for _, name := range slices.Sorted(maps.Keys(extras)) {
		// `for dep in deps` reads each character of a string and each key of a table. A
		// character's answer depends on it alone, so each distinct one is read once.
		var items []any
		switch deps := extras[name].(type) {
		case string:
			answers := map[rune][2]bool{}
			for index, char := range deps {
				answer, seen := answers[char]
				if !seen {
					text := deps[index : index+utf8.RuneLen(char)]
					answer[0], answer[1] = poetryExtraRequirement(text, forms, budget)
					answers[char] = answer
				}
				if !answer[0] {
					return false, false
				}
				unchecked = unchecked || answer[1]
			}
		case []any:
			items = deps
		case []map[string]any:
			if len(deps) > 0 {
				return false, false
			}
		case map[string]any:
			for _, key := range slices.Sorted(maps.Keys(deps)) {
				items = append(items, key)
			}
		default:
			return false, false
		}
		for _, item := range items {
			text, isString := item.(string)
			if !isString {
				return false, false
			}
			itemOK, flagged := poetryExtraRequirement(text, forms, budget)
			if !itemOK {
				return false, false
			}
			unchecked = unchecked || flagged
		}
	}
	dependencies, _ := table["dependencies"].(map[string]any)
	for _, name := range slices.Sorted(maps.Keys(dependencies)) {
		values := []any{dependencies[name]}
		switch list := dependencies[name].(type) {
		case []any:
			values = list
		case []map[string]any:
			values = values[:0]
			for _, item := range list {
				values = append(values, item)
			}
		}
		for _, value := range values {
			valueOK, flagged := poetryDependency(value, forms, budget)
			if !valueOK {
				return false, false
			}
			unchecked = unchecked || flagged
		}
	}
	return true, unchecked
}

// poetryDependency reports whether `Factory.create_dependency` (src/poetry/core/factory.py) builds
// one dependency. A string is a version constraint `parse_constraint` reads. A table is a `git`,
// `file`, `path` or `url` dependency, first found first, or else one with a `version`, with
// `extras` that `canonicalize_name` reads, and `markers`, `python` and `platform` that are
// parsed into its marker when Python reads them as true. Another value is kept as the
// dependency's constraint without a check, which Poetry's solver later calls as one, so it is
// unchecked.
func poetryDependency(value any, forms map[string]uint8, budget *int64) (ok, unchecked bool) {
	switch constraint := value.(type) {
	case string:
		return poetryDependencyVersion(constraint)
	case map[string]any:
		return poetryDependencyTable(constraint, forms, budget)
	}
	return true, true
}

// poetryDependencyVersion reports whether `parse_constraint` reads a dependency's version
// constraint, as poetryVersionConstraint describes, and whether that is unchecked: it depends on the
// Python that runs Poetry, which may refuse a number of more than maxPythonIntDigits digits from
// Python 3.11 on, or it has a wildcard Poetry may fail on (poetryEmptyWildcard).
func poetryDependencyVersion(constraint string) (ok, unchecked bool) {
	ok, unchecked = poetryVersionConstraint(constraint, true)
	return ok, unchecked || poetryLongNumber(constraint) || (ok && poetryEmptyWildcard(constraint))
}

// poetryDependencyTable is poetryDependency for a table. `extras` is iterated and each item
// canonicalized, so a value Python reads as true that is not a string, a list of strings or a
// table fails. A `git` URL that Python reads as true is parsed by `ParsedUrl.parse`, which this
// table does not port, so it is unchecked, and another type fails. A `file` or `path` is a
// `Path`, which needs a string, and Poetry resolves it on the disk where it installs, and for a
// `path` asks whether it is a file, so either is unchecked. A `url` is split with `urlparse`
// (pyURLSchemeNetloc) and needs a scheme and a host. A `version` string is a constraint, and
// another value is kept as it is. `markers` is parsed (poetryMarkerRead), `python` is parsed as a
// version constraint that is not empty (poetryPythonConstraint) and written as a marker by
// `create_nested_marker`, followed here for releases of numbers only, and `platform` is parsed as
// a generic constraint and written as a `sys_platform` marker, followed here for one value of
// letters, digits, `_`, `.`, `+` and `-`, with `==`, `!=` or no operator.
func poetryDependencyTable(constraint map[string]any, forms map[string]uint8,
	budget *int64) (ok, unchecked bool) {
	switch extras := constraint["extras"].(type) {
	case nil, string, map[string]any:
	case []any:
		for _, extra := range extras {
			if _, isString := extra.(string); !isString {
				return false, false
			}
		}
	default:
		if pythonTrue(extras) {
			return false, false
		}
	}
	present := func(key string) bool {
		_, found := constraint[key]
		return found
	}
	switch {
	case present("git"):
		if location, isString := constraint["git"].(string); isString && location != "" {
			// A URL outside the allowlist is one `ParsedUrl.parse` may refuse.
			_, plain := poetryPlainGit(location)
			unchecked = unchecked || !plain
		} else if !isString && pythonTrue(constraint["git"]) {
			return false, false
		}
	case present("file"), present("path"):
		key := "file"
		if !present("file") {
			key = "path"
		}
		if _, isString := constraint[key].(string); !isString {
			return false, false
		}
		unchecked = true
	case present("url"):
		location, isString := constraint["url"].(string)
		if !isString {
			return false, false
		}
		var split bool
		if ok, split = pyURLSchemeNetloc(location); !ok {
			return false, false
		}
		unchecked = !split
	case present("version"):
		version, isString := constraint["version"].(string)
		if !isString {
			unchecked = true
			break
		}
		var flagged bool
		if ok, flagged = poetryDependencyVersion(version); !ok {
			return false, false
		}
		unchecked = flagged
	}
	// built are the poetryForms of each marker `create_dependency` builds and intersects: the
	// `markers` string, and the markers `python` and `platform` are written as.
	var built []poetryForms
	if value := constraint["markers"]; pythonTrue(value) {
		marker, isString := value.(string)
		if !isString {
			return false, false
		}
		// `python` and `platform` other than `*` add a python_version and a sys_platform marker.
		var nested []string
		for key, class := range map[string]string{"python": "python", "platform": "sys_platform"} {
			if text, isString := constraint[key].(string); isString &&
				strings.TrimFunc(text, pyIsSpace) != "*" && text != "" {
				nested = append(nested, class)
			}
		}
		_, markerOK, flagged, estimate := poetryMarkerRead(marker, forms, true, nested...)
		if !markerOK {
			return false, false
		}
		unchecked = unchecked || flagged
		if marker == "*" {
			// `parse_marker` reads `*` as AnyMarker, which leaves the other markers as they are,
			// while `<empty>` is EmptyMarker, which makes the intersection empty.
			estimate = poetryAnyForms
		}
		built = append(built, estimate)
	}
	if value := constraint["python"]; pythonTrue(value) {
		python, isString := value.(string)
		if !isString {
			return false, false
		}
		pythonOK, flagged := poetryPythonConstraint(python, budget, false)
		if !pythonOK {
			return false, false
		}
		estimate, expanded := poetryPythonMarker(python)
		unchecked = unchecked || flagged || !poetryPlainParts(python) || expanded ||
			estimate.unionExpands()
		if python == "*" {
			// `create_nested_marker` writes nothing for an any constraint, which `parse_marker`
			// reads as AnyMarker.
			estimate = poetryAnyForms
		}
		built = append(built, estimate)
	}
	if value := constraint["platform"]; pythonTrue(value) {
		platform, isString := value.(string)
		if !isString {
			return false, false
		}
		if platformOK, _ := poetryGenericConstraint(platform, false); !platformOK {
			return false, false
		}
		unchecked = unchecked || !poetrySimplePlatformRe.MatchString(platform)
		if platform == "*" {
			built = append(built, poetryAnyForms)
		} else {
			built = append(built, poetryLeaf)
		}
	}
	// The markers are intersected when there are two or more, and the intersection may expand
	// where none of them does alone.
	unchecked = unchecked || (len(built) > 1 && poetryIntersectionExpands(built...))
	return true, unchecked
}

// poetryPlainGit reads a Poetry git URL in the allowlist and returns its host, which
// `ParsedUrl.parse` (poetry-core 2.5.0's vcs/git.py) reads as its `resource` and port, and reports
// whether it is one: a URL plainURL accepts with no query or fragment, or the scp-like form
// `git@host:path`, with a host plainURL accepts and no port, and a path of plainPathChars that
// starts with a letter or `_` and has a `/` before a last segment that is not empty, which the
// pattern for that form reads. In both, the last segment of the path has only the characters of
// the patterns' `NAME`, poetryNameChars, as one with a `+` or `$` fails the pattern for its form,
// and a later pattern can read another host or port.
func poetryPlainGit(location string) (string, bool) {
	if _, host, ok := plainURL(location, false); ok {
		if !poetryNameSegment(location) {
			return "", false
		}
		return host, true
	}
	rest, found := strings.CutPrefix(location, "git@")
	host, path, hasPath := strings.Cut(rest, ":")
	if !found || !hasPath || path == "" || !strings.Contains(path, "/") ||
		strings.HasSuffix(path, "/") || strings.Trim(path, plainPathChars) != "" ||
		!plainPath("/"+path) || (path[0] != '_' && (path[0]|0x20 < 'a' || path[0]|0x20 > 'z')) ||
		!poetryNameSegment(path) {
		return "", false
	}
	if _, plainHost, ok := plainURL("ssh://"+host+"/", false); !ok || plainHost != host {
		return "", false
	}
	return host, true
}

// poetryGitURL returns a git URL poetryPlainGit accepts as `ParsedUrl.url` writes it, which
// `PackageSpecification` keeps and compares (`_normalize_source_url` in poetry-core 2.5.0's
// packages/specification.py): a URL plainURL accepts as written, and the scp-like form
// `git@host:path` as `ssh://git@host/path`, as the pattern for that form has no `protocol` group,
// which `ParsedUrl.parse` then gives as ssh, and its path has no `:` or `/` at the start for
// `ParsedUrl.url` to remove. It returns any other URL as written.
func poetryGitURL(location string) string {
	if _, _, ok := plainURL(location, false); ok {
		return location
	}
	if _, ok := poetryPlainGit(location); !ok {
		return location
	}
	host, path, _ := strings.Cut(strings.TrimPrefix(location, "git@"), ":")
	return "ssh://git@" + host + "/" + path
}

// poetryNameChars are the characters of `NAME` in vcs/git.py, with `\w` in ASCII.
const poetryNameChars = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_%~.-"

// poetryNameSegment reports whether the last `/` segment of a URL or path has only
// poetryNameChars.
func poetryNameSegment(location string) bool {
	return strings.Trim(location[strings.LastIndexByte(location, '/')+1:], poetryNameChars) == ""
}

// poetryPlainParts reports whether each constraint of a version constraint is `*` or one on a
// release of numbers only (poetryPlainConstraintRe), whose marker `create_nested_marker` writes
// with releases of numbers.
func poetryPlainParts(constraint string) bool {
	for rest, more := strings.TrimFunc(constraint, pyIsSpace), true; more; {
		var or string
		or, rest, more = poetryCutOr(rest)
		or = strings.TrimRightFunc(strings.TrimRight(or, ","), pyIsSpace)
		for part := range poetryAndParts(or) {
			part = strings.TrimFunc(part, pyIsSpace)
			if _, _, _, plain := poetryPlainConstraint(part); part != "*" && !plain {
				return false
			}
		}
	}
	return true
}

// poetryPythonMarker is an upper estimate of the poetryForms of the marker `create_nested_marker`
// writes for a `python` constraint that poetryPlainParts accepts, and whether its clauses or terms
// expand past poetryExpansionCap. The constraint is a union of ranges, each written as a
// conjunction of up to two comparisons, joined by `or` when there are two or more. Each `||`
// branch is one range, which each `!=` part can split in two, and `parse_version_constraint` may
// only merge ranges, so a branch adds one range and one more for each `!=` part.
func poetryPythonMarker(constraint string) (forms poetryForms, expanded bool) {
	var group poetryMarkerGroup
	ranges := 0
	for rest, more := strings.TrimFunc(constraint, pyIsSpace), true; more; {
		var or string
		or, rest, more = poetryCutOr(rest)
		or = strings.TrimRightFunc(strings.TrimRight(or, ","), pyIsSpace)
		ranges++
		for part := range poetryAndParts(or) {
			if strings.HasPrefix(strings.TrimFunc(part, pyIsSpace), "!=") {
				ranges++
			}
		}
		if ranges > poetryExpansionCap {
			return forms, true
		}
	}
	for index := range ranges {
		group.atom(poetryLeaf)
		expanded = group.atom(poetryLeaf) || expanded
		if index < ranges-1 {
			expanded = group.or() || expanded
		}
	}
	forms, last := group.end()
	return forms, expanded || last
}

// poetryAnyForms are the poetryForms of AnyMarker, which an intersection leaves out: one term of no
// comparisons.
var poetryAnyForms = poetryForms{terms: 1, cnfThenDNF: 1}

// poetrySimplePlatformRe is a platform of one value that `create_nested_marker` writes as a
// `sys_platform` comparison `parse_marker` reads.
var poetrySimplePlatformRe = regexp.MustCompile(`^(?:\*|(?:==|!=)?[ \t]*[A-Za-z0-9_.+-]+)$`)

// pyURLSchemeNetloc reports whether Python's `urlparse` gives a URL a scheme and a host, as
// `URLDependency` requires, and whether that is decided. `urlsplit` removes each tab, line feed
// and carriage return, reads a scheme of an ASCII letter and then ASCII letters, digits, `+`,
// `-` and `.` before the first `:`, and a host after `//` up to the next `/`, `?` or `#`. A URL
// that starts with a control character or a space, which newer Python releases trim, or whose
// host has a bracket or a character past ASCII, which newer releases check, is not decided.
func pyURLSchemeNetloc(location string) (ok, decided bool) {
	location = strings.NewReplacer("\t", "", "\n", "", "\r", "").Replace(location)
	if location != "" && location[0] <= ' ' {
		return true, false
	}
	colon := strings.IndexByte(location, ':')
	if colon <= 0 || !pyASCIILetter(location[0]) ||
		strings.Trim(location[:colon], "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789+-.") != "" {
		return false, true
	}
	rest, authority := strings.CutPrefix(location[colon+1:], "//")
	if !authority {
		return false, true
	}
	if end := strings.IndexAny(rest, "/?#"); end >= 0 {
		rest = rest[:end]
	}
	for index := 0; index < len(rest); index++ {
		if rest[index] >= 0x80 || rest[index] == '[' || rest[index] == ']' {
			return true, false
		}
	}
	return rest != "", true
}

// pyASCIILetter reports whether char is an ASCII letter.
func pyASCIILetter(char byte) bool {
	return (char >= 'a' && char <= 'z') || (char >= 'A' && char <= 'Z')
}

// The answers poetryRequirement gives: `Requirement` reads the string, refuses it with
// InvalidRequirementError, which `_get_locked_package` catches, or with another error, which it
// does not, or this table does not decide which.
const (
	poetryRequirementRead = iota
	poetryRequirementInvalid
	poetryRequirementError
	poetryRequirementUnknown
)

// poetryExtraRequirement reports whether `_get_locked_package` reads one requirement of an extra,
// and whether that is unchecked. `create_from_pep_508` removes a comment after ` #`, keeping a
// marker after ` ;` in it, and reads the rest with `Requirement` (poetryRequirement). When that
// raises InvalidRequirementError, the string as written is matched with
// `^(.+?)(?:\[(.+?)])?(?:\s+\((.+)\))?$` and the constraint in parentheses, or `*`, is read with
// `parse_constraint`, where `\s` also takes a line feed. A string that does not match, or whose
// constraint does not parse, fails. A marker comparison `SingleMarker` refuses fails too.
// After `Requirement` reads a name, `create_from_pep_508` treats one that ends like an archive
// as a file on the disk, so it is unchecked.
func poetryExtraRequirement(requirement string, forms map[string]uint8,
	budget *int64) (ok, unchecked bool) {
	text, comment, commented := strings.Cut(requirement, " #")
	text = strings.TrimFunc(text, pyIsSpace)
	if _, marker, found := strings.Cut(comment, " ;"); commented && found {
		text += " ;" + marker
	}
	answer, flagged := poetryRequirement(text, forms, budget)
	switch answer {
	case poetryRequirementRead:
		return true, flagged
	case poetryRequirementError:
		// A comparison `SingleMarker` refuses is refused whatever else is unchecked.
		return false, false
	case poetryRequirementUnknown:
		return true, true
	}
	// Python's `$` also matches before a last line feed, which no part of the pattern can take.
	match := poetryLegacyRequirementRe.FindStringSubmatch(strings.TrimSuffix(requirement, "\n"))
	if match == nil {
		return false, false
	}
	if match[3] == "" {
		return true, flagged
	}
	ok, versionFlagged := poetryDependencyVersion(match[3])
	return ok, flagged || versionFlagged
}

// poetryLegacyRequirementRe is the pattern `_get_locked_package` matches a requirement
// `Requirement` refuses with, where `.` is any character but a line feed, as in Python.
var poetryLegacyRequirementRe = regexp.MustCompile(`^(.+?)(?:\[(.+?)])?(?:[` + pySpace +
	`]+\((.+)\))?$`)

// poetryArchiveExtensions are `ARCHIVE_EXTENSIONS` of packages/utils/utils.py.
var poetryArchiveExtensions = []string{".zip", ".whl", ".tar.bz2", ".tbz", ".tar.gz", ".tgz",
	".tar", ".tar.xz", ".txz", ".tlz", ".tar.lz", ".tar.lzma"}

// poetryRequirement reports how poetry-core 2.5.0's `Requirement` (version/requirements.py) reads
// a string, and whether that is unchecked. lark parses it with grammars/pep508.lark, skipping
// spaces and tabs between tokens: a NAME of ASCII letters, digits, `-`, `_` and `.` that starts
// with a letter or digit, optional extras in brackets, then version constraints, each an operator
// and the text up to a `,`, `;`, `)` or white space, separated by commas and optionally in
// parentheses, or `@` and a URL, then optionally `;` and a marker. A string lark refuses, or whose
// constraints `parse_constraint` refuses or reads as empty, is invalid. A marker comparison
// `SingleMarker` refuses raises another error. A string with a URL is not decided, as this table
// does not port Poetry's URL and path handling.
func poetryRequirement(text string, forms map[string]uint8, budget *int64) (answer int,
	unchecked bool) {
	pos := 0
	skip := func() {
		for pos < len(text) && (text[pos] == ' ' || text[pos] == '\t') {
			pos++
		}
	}
	// name matches NAME, the same pattern as EXTRA, at pos.
	name := func() string {
		start := pos
		if pos < len(text) && poetryNameStart(text[pos]) {
			for pos++; pos < len(text) && (poetryNameStart(text[pos]) ||
				strings.IndexByte("-_.", text[pos]) >= 0); pos++ {
			}
		}
		return text[start:pos]
	}
	// The specifiers are written to the constraint as they are read, joined with commas, so
	// many of them are never kept in a slice.
	var specifiers strings.Builder
	specified := false
	// specifier matches LEGACY_VERSION_CONSTRAINT, `(~=|==|!=|<=|>=|<|>)\s*[^,;\s)]*`, at pos.
	specifier := func() bool {
		rest := text[pos:]
		operator := ""
		for _, candidate := range []string{"~=", "==", "!=", "<=", ">=", "<", ">"} {
			if strings.HasPrefix(rest, candidate) {
				operator = candidate
				break
			}
		}
		if operator == "" {
			return false
		}
		end := len(operator)
		end += len(rest[end:]) - len(strings.TrimLeftFunc(rest[end:], pyIsSpace))
		if stop := strings.IndexFunc(rest[end:], func(char rune) bool {
			return char == ',' || char == ';' || char == ')' || pyIsSpace(char)
		}); stop >= 0 {
			end += stop
		} else {
			end = len(rest)
		}
		if specified {
			specifiers.WriteByte(',')
		} else {
			specifiers.Grow(len(text))
			specified = true
		}
		specifiers.WriteString(rest[:end])
		pos += end
		return true
	}
	// specifierList reads `_single_version (_COMMA _single_version)*`.
	specifierList := func() bool {
		if !specifier() {
			return false
		}
		for skip(); strings.HasPrefix(text[pos:], ","); skip() {
			pos++
			if skip(); !specifier() {
				return false
			}
		}
		return true
	}
	skip()
	project := name()
	if project == "" {
		return poetryRequirementInvalid, false
	}
	if skip(); strings.HasPrefix(text[pos:], "[") {
		pos++
		if skip(); name() != "" {
			for skip(); strings.HasPrefix(text[pos:], ","); skip() {
				pos++
				if skip(); name() == "" {
					return poetryRequirementInvalid, false
				}
			}
		}
		if !strings.HasPrefix(text[pos:], "]") {
			return poetryRequirementInvalid, false
		}
		pos++
	}
	switch skip(); {
	case strings.HasPrefix(text[pos:], "@"):
		// The URI token runs to the next space. An http or https URL in the allowlist passes
		// `Requirement`'s URL check, which comes before the marker is built, so a marker
		// `SingleMarker` refuses raises its error before Poetry's URL handling.
		pos++
		skip()
		uri, _, _ := strings.Cut(text[pos:], " ")
		scheme, _, plain := plainURL(uri, true)
		pos += len(uri)
		if skip(); !plain || (scheme != "http" && scheme != "https") {
			// `Requirement` may pass a URL outside the allowlist and build the marker before
			// Poetry's URL handling, so its forms are kept as if it were built, which can only
			// flag a later marker the shared cache may answer from it, never miss one.
			if marker, found := strings.CutPrefix(text[pos:], ";"); found {
				poetryMarkerRead(marker, forms, true)
			}
			return poetryRequirementUnknown, true
		}
		if !strings.HasPrefix(text[pos:], ";") {
			return poetryRequirementUnknown, true
		}
		marker := text[pos+1:]
		if strings.TrimLeft(marker, " \t") == "" || marker == "*" || marker == "<empty>" {
			return poetryRequirementUnknown, true
		}
		// A comparison `SingleMarker` refuses is refused whatever else is unchecked, as no
		// comparison this table leaves unchecked can let Poetry read past it.
		syntax, markerOK, _, _ := poetryMarkerRead(marker, forms, true)
		if syntax && !markerOK {
			return poetryRequirementError, false
		}
		return poetryRequirementUnknown, true
	case strings.HasPrefix(text[pos:], "("):
		pos++
		if skip(); !specifierList() {
			return poetryRequirementInvalid, false
		}
		if skip(); !strings.HasPrefix(text[pos:], ")") {
			return poetryRequirementInvalid, false
		}
		pos++
	default:
		if strings.IndexByte("~=!<>", byteAt(text, pos)) >= 0 && !specifierList() {
			return poetryRequirementInvalid, false
		}
	}
	marker, hasMarker := "", false
	if skip(); strings.HasPrefix(text[pos:], ";") {
		marker, hasMarker = text[pos+1:], true
	} else if pos != len(text) {
		return poetryRequirementInvalid, false
	}
	markerOK, markerUnchecked := true, false
	// The marker's forms are kept only once `Requirement` builds it, after the constraint check.
	var staged map[string]uint8
	if hasMarker {
		// lark parses `*` and `<empty>`, which `parse_marker` takes without parsing, as text.
		if strings.TrimLeft(marker, " \t") == "" || marker == "*" || marker == "<empty>" {
			return poetryRequirementInvalid, false
		}
		var markerSyntax bool
		markerSyntax, markerOK, markerUnchecked, staged, _ = poetryMarkerStage(marker, forms, true)
		if !markerSyntax {
			return poetryRequirementInvalid, false
		}
	}
	constraint := "*"
	if specified {
		constraint = specifiers.String()
	}
	constraintOK, constraintUnchecked := poetryPythonConstraint(constraint, budget, false)
	// The ValueError check reads the constraint again, so it runs only for one refused.
	xError, xUnsure := false, false
	if !constraintOK {
		xError, xUnsure = poetryXValueError(constraint)
	}
	switch {
	case !constraintOK && xError && xUnsure:
		// A part before it that only some Python or packaging releases read may raise
		// ParseConstraintError first, so whether Poetry refuses the requirement or reads it
		// without a marker is not known. `parse_constraint` fails either way before `Requirement`
		// builds the marker, so the marker's forms are not kept.
		return poetryRequirementUnknown, true
	case !constraintOK && xError:
		return poetryRequirementError, constraintUnchecked
	case !constraintOK:
		// `Requirement` raises before it builds the marker, and Poetry reads the requirement
		// without one, so the marker's forms are not kept.
		return poetryRequirementInvalid, constraintUnchecked
	}
	// A constraint this table does not decide may still pass, so the marker may be built.
	poetryKeepForms(forms, staged)
	// `Requirement` refuses an empty constraint with InvalidRequirementError before it builds the
	// marker, so a refused marker beside a constraint this table does not decide may not be
	// reached.
	switch {
	case !markerOK && constraintUnchecked:
		return poetryRequirementUnknown, true
	case !markerOK:
		return poetryRequirementError, markerUnchecked
	}
	lowered := strings.ToLower(project)
	archive := slices.ContainsFunc(poetryArchiveExtensions, func(extension string) bool {
		return strings.HasSuffix(lowered, extension)
	})
	return poetryRequirementRead, constraintUnchecked || markerUnchecked || archive
}

// poetryNameStart reports whether char is an ASCII letter or digit, which starts a NAME.
func poetryNameStart(char byte) bool {
	return pyASCIILetter(char) || (char >= '0' && char <= '9')
}

// byteAt is the byte of text at index, or 0 past its end.
func byteAt(text string, index int) byte {
	if index < len(text) {
		return text[index]
	}
	return 0
}
