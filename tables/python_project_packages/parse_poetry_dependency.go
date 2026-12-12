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
// constraint, as poetryVersionConstraint describes, and whether that depends on the Python that
// runs Poetry, which refuses a number of more than 4,300 digits from Python 3.11 on.
func poetryDependencyVersion(constraint string) (ok, unchecked bool) {
	ok, unchecked = poetryVersionConstraint(constraint, true)
	return ok, unchecked || poetryLongNumber(constraint)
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
			if ok, unchecked, _, _ = poetryGitURL(location); !ok && !unchecked {
				return false, false
			}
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
		_, markerOK, flagged := poetryMarkerRead(marker, forms, true, nested...)
		if !markerOK {
			return false, false
		}
		unchecked = unchecked || flagged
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
		unchecked = unchecked || flagged || !poetryPlainParts(python)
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
	}
	return true, unchecked
}

// poetryGitURL reports whether poetry-core 2.5.0's `ParsedUrl.parse` (vcs/git.py) reads a git URL,
// which `PackageSpecification` parses for a git source or dependency, and whether that is
// unchecked. Its patterns are matched with `\w` and `\d` of ASCII only, which Python's Unicode ones
// also match, so a URL read here is read by Poetry, and one refused with a character outside
// ASCII is unchecked. It also returns the host the first pattern that matches reads, its
// `resource`, which `ParsedUrl.url` writes the URL with, as Go's matcher picks the submatches a
// backtracking one does, and reports whether that is the host Poetry reads, which is not known for
// a URL with a character outside ASCII, where another pattern may match in Python first.
func poetryGitURL(location string) (ok, unchecked bool, resource string, known bool) {
	ascii := !strings.ContainsFunc(location, func(char rune) bool { return char > 0x7f })
	// Python's `$` also matches before a last line feed.
	texts := []string{location}
	if trimmed, found := strings.CutSuffix(location, "\n"); found {
		texts = append(texts, trimmed)
	}
	for _, text := range texts {
		for _, pattern := range poetryGitURLRes {
			if match := pattern.FindStringSubmatch(text); match != nil {
				return true, false, match[pattern.SubexpIndex("resource")], ascii
			}
		}
	}
	return false, !ascii, "", false
}

// poetryGitURLRes are PATTERNS of vcs/git.py, anchored at both ends as `re.match` and `$` are.
var poetryGitURLRes = func() []*regexp.Regexp {
	const (
		restricted = `[^/?#:@<>\[\]|]`
		user       = restricted + `+`
		resource   = `[a-zA-Z0-9_.-]+`
		path       = `[%A-Za-z0-9_~.\-+/\\$]+`
		name       = `[%A-Za-z0-9_~.\-]+`
		subdir     = `[A-Za-z0-9_\-/\\]+`
		suffix     = `(?:#(?:egg=.+?&subdirectory=|subdirectory=)` + subdir + `|#egg=?.+|[@#][^@#]+?` +
			`(?:[&#](?:(?:egg=.+?&subdirectory=|subdirectory=)` + subdir + `|egg=.+?))?)?$`
		tail = `(?::[0-9]+)?[:/\\](?:` + path + `[/\\])?(?:` + name + `?(?:\.git|[/\\])?)?` + suffix
	)
	var patterns []*regexp.Regexp
	for _, pattern := range []string{
		`^(?:git\+)?(?:git|ssh|rsync|file)://(?:` + user + `@)?(?P<resource>` + resource + `)?` + tail,
		`^(?:git\+)?https?://(?:` + user + `(?::` + restricted + `*)?@)?(?P<resource>` + resource +
			`)?` + tail,
		`^(?:git\+)?[A-Za-z0-9_]+://(?:` + user + `@)?(?P<resource>` + resource + `:?)(?::[0-9]+)?` +
			path + name +
			`(?:\.git|/)?` + suffix,
		`^(?:` + user + `@)?(?P<resource>` + resource + `)(?::[0-9]+)?[:/]` + path + `/` + name +
			`(?:\.git|/)?` +
			suffix,
		// `r"[:/]{{1,2}}"` is a raw string, not an f-string, so Python reads a `{` once or twice
		// and then a `}`.
		`^(?:` + user + `@)?(?P<resource>` + resource + `)[:/]\{{1,2}\}` + path + name +
			`(?:\.git|/)?` + suffix,
	} {
		patterns = append(patterns, regexp.MustCompile(pattern))
	}
	return patterns
}()

// poetryPlainParts reports whether each constraint of a version constraint is `*` or one on a
// release of numbers only (poetryPlainConstraintRe), whose marker `create_nested_marker` writes
// with releases of numbers.
func poetryPlainParts(constraint string) bool {
	for rest, more := strings.TrimFunc(constraint, pyIsSpace), true; more; {
		var or string
		or, rest, more = poetryCutOr(rest)
		or = strings.TrimRightFunc(strings.TrimRight(or, ","), pyIsSpace)
		for _, part := range poetryAndSplit(or) {
			part = strings.TrimFunc(part, pyIsSpace)
			if part != "*" && !poetryPlainConstraintRe.MatchString(part) {
				return false
			}
		}
	}
	return true
}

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
	var specifiers []string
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
		specifiers = append(specifiers, rest[:end])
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
	markerSyntax, markerOK, markerUnchecked := true, true, false
	if hasMarker {
		// lark parses `*` and `<empty>`, which `parse_marker` takes without parsing, as text.
		if strings.TrimLeft(marker, " \t") == "" || marker == "*" || marker == "<empty>" {
			return poetryRequirementInvalid, false
		}
		markerSyntax, markerOK, markerUnchecked = poetryMarkerRead(marker, forms, true)
		if !markerSyntax {
			return poetryRequirementInvalid, markerUnchecked
		}
	}
	constraint := "*"
	if len(specifiers) > 0 {
		constraint = strings.Join(specifiers, ",")
	}
	constraintOK, constraintUnchecked := poetryPythonConstraint(constraint, budget, false)
	xError, xUnsure := poetryXValueError(constraint)
	switch {
	case !constraintOK && xError && xUnsure:
		// A part before it that only some Python or packaging releases read may raise
		// ParseConstraintError first.
		return poetryRequirementUnknown, true
	case !constraintOK && xError:
		return poetryRequirementError, constraintUnchecked
	case !constraintOK:
		return poetryRequirementInvalid, constraintUnchecked
	}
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
