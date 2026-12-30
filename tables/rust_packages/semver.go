package rust_packages

import (
	"strconv"
	"strings"
)

// A manifest's version requirements are matched with the lock file's versions as the semver
// crate 1.x matches them (VersionReq::matches in src/eval.rs), for the requirement forms
// versionRequirement takes.

// semVersion is a version as the semver crate reads it, with its build metadata dropped, which
// no requirement compares.
type semVersion struct {
	major, minor, patch uint64
	pre                 []string
}

// comparatorOp is a comparator's operator. A comparator with no operator is a caret one, and
// `1.*` and `1.2.*` are wildcard ones.
type comparatorOp int

const (
	opCaret comparatorOp = iota
	opExact
	opGreater
	opGreaterEq
	opLess
	opLessEq
	opTilde
	opWildcard
)

// comparator is one comparator of a requirement. hasMinor and hasPatch are false for a partial
// version.
type comparator struct {
	op                  comparatorOp
	major, minor, patch uint64
	hasMinor, hasPatch  bool
	pre                 []string
}

// parseSemVersion reads a lock file version, and reports false for one semverVersion refuses.
func parseSemVersion(text string) (semVersion, bool) {
	if !semverVersion(text) {
		return semVersion{}, false
	}
	core, _, _ := strings.Cut(text, "+")
	core, pre, hasPre := strings.Cut(core, "-")
	parts := strings.Split(core, ".")
	var version semVersion
	var errs [3]error
	version.major, errs[0] = strconv.ParseUint(parts[0], 10, 64)
	version.minor, errs[1] = strconv.ParseUint(parts[1], 10, 64)
	version.patch, errs[2] = strconv.ParseUint(parts[2], 10, 64)
	for _, err := range errs {
		if err != nil {
			return semVersion{}, false
		}
	}
	if hasPre {
		version.pre = strings.Split(pre, ".")
	}
	return version, true
}

// parseRequirement reads a requirement versionRequirement takes into its comparators, none for a
// bare `*`, and reports false for any other text.
func parseRequirement(text string) ([]comparator, bool) {
	if !versionRequirement(text) {
		return nil, false
	}
	if strings.Trim(text, " ") == "*" {
		return nil, true
	}
	var comparators []comparator
	for part := range strings.SplitSeq(text, ",") {
		part = strings.Trim(part, " ")
		var parsed comparator
		for _, prefix := range []struct {
			text string
			op   comparatorOp
		}{{">=", opGreaterEq}, {"<=", opLessEq}, {">", opGreater}, {"<", opLess}, {"=", opExact},
			{"~", opTilde}, {"^", opCaret}} {
			if rest, found := strings.CutPrefix(part, prefix.text); found {
				parsed.op, part = prefix.op, strings.TrimLeft(rest, " ")
				break
			}
		}
		if rest, wildcard := strings.CutSuffix(part, ".*"); wildcard {
			parsed.op, part = opWildcard, rest
		}
		// Build metadata, which may hold `-`, is dropped before the pre-release is read, as the
		// semver crate drops it from a comparator.
		part, _, _ = strings.Cut(part, "+")
		core, pre, hasPre := strings.Cut(part, "-")
		numbers := strings.Split(core, ".")
		values := make([]uint64, len(numbers))
		for index, number := range numbers {
			value, err := strconv.ParseUint(number, 10, 64)
			if err != nil {
				return nil, false
			}
			values[index] = value
		}
		parsed.major = values[0]
		if len(values) > 1 {
			parsed.minor, parsed.hasMinor = values[1], true
		}
		if len(values) > 2 {
			parsed.patch, parsed.hasPatch = values[2], true
		}
		if hasPre {
			parsed.pre = strings.Split(pre, ".")
		}
		comparators = append(comparators, parsed)
	}
	return comparators, true
}

// requirementMatches reports whether a version matches every comparator, and, for a version with
// a pre-release, whether a comparator of the same major, minor and patch has a pre-release too,
// as matches_req requires.
func requirementMatches(comparators []comparator, version semVersion) bool {
	for _, each := range comparators {
		if !comparatorMatches(each, version) {
			return false
		}
	}
	if len(version.pre) == 0 {
		return true
	}
	for _, each := range comparators {
		if each.major == version.major && each.hasMinor && each.minor == version.minor &&
			each.hasPatch && each.patch == version.patch && len(each.pre) > 0 {
			return true
		}
	}
	return false
}

// comparatorMatches is matches_impl.
func comparatorMatches(each comparator, version semVersion) bool {
	switch each.op {
	case opExact, opWildcard:
		return matchesExact(each, version)
	case opGreater:
		return matchesGreater(each, version)
	case opGreaterEq:
		return matchesExact(each, version) || matchesGreater(each, version)
	case opLess:
		return matchesLess(each, version)
	case opLessEq:
		return matchesExact(each, version) || matchesLess(each, version)
	case opTilde:
		if version.major != each.major || each.hasMinor && version.minor != each.minor {
			return false
		}
		if each.hasPatch && version.patch != each.patch {
			return version.patch > each.patch
		}
		return comparePre(version.pre, each.pre) >= 0
	}
	return matchesCaret(each, version)
}

func matchesExact(each comparator, version semVersion) bool {
	return version.major == each.major && (!each.hasMinor || version.minor == each.minor) &&
		(!each.hasPatch || version.patch == each.patch) && comparePre(version.pre, each.pre) == 0
}

func matchesGreater(each comparator, version semVersion) bool {
	switch {
	case version.major != each.major:
		return version.major > each.major
	case !each.hasMinor:
		return false
	case version.minor != each.minor:
		return version.minor > each.minor
	case !each.hasPatch:
		return false
	case version.patch != each.patch:
		return version.patch > each.patch
	}
	return comparePre(version.pre, each.pre) > 0
}

func matchesLess(each comparator, version semVersion) bool {
	switch {
	case version.major != each.major:
		return version.major < each.major
	case !each.hasMinor:
		return false
	case version.minor != each.minor:
		return version.minor < each.minor
	case !each.hasPatch:
		return false
	case version.patch != each.patch:
		return version.patch < each.patch
	}
	return comparePre(version.pre, each.pre) < 0
}

func matchesCaret(each comparator, version semVersion) bool {
	if version.major != each.major {
		return false
	}
	if !each.hasMinor {
		return true
	}
	if !each.hasPatch {
		if each.major > 0 {
			return version.minor >= each.minor
		}
		return version.minor == each.minor
	}
	switch {
	case each.major > 0:
		if version.minor != each.minor {
			return version.minor > each.minor
		}
		if version.patch != each.patch {
			return version.patch > each.patch
		}
	case each.minor > 0:
		if version.minor != each.minor {
			return false
		}
		if version.patch != each.patch {
			return version.patch > each.patch
		}
	case version.minor != each.minor || version.patch != each.patch:
		return false
	}
	return comparePre(version.pre, each.pre) >= 0
}

// comparePre orders two pre-releases as the semver crate's Prerelease does: none is above any,
// identifiers compare in turn, a numeric one below an alphanumeric one, numeric ones by value,
// which with no leading zero is by length and then bytes, alphanumeric ones by bytes, and a
// shorter list that is a prefix of a longer one is below it.
func comparePre(left, right []string) int {
	switch {
	case len(left) == 0 && len(right) == 0:
		return 0
	case len(left) == 0:
		return 1
	case len(right) == 0:
		return -1
	}
	numeric := func(identifier string) bool {
		return strings.Trim(identifier, "0123456789") == ""
	}
	for index := 0; index < len(left) && index < len(right); index++ {
		first, second := left[index], right[index]
		firstNumeric, secondNumeric := numeric(first), numeric(second)
		switch {
		case firstNumeric && !secondNumeric:
			return -1
		case !firstNumeric && secondNumeric:
			return 1
		case firstNumeric && len(first) != len(second):
			if len(first) < len(second) {
				return -1
			}
			return 1
		}
		if order := strings.Compare(first, second); order != 0 {
			return order
		}
	}
	switch {
	case len(left) < len(right):
		return -1
	case len(left) > len(right):
		return 1
	}
	return 0
}
