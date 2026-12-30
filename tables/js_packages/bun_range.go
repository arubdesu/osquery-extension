package js_packages

import (
	"regexp"
	"strconv"
	"strings"
)

// maxBunRangeLen is the longest range parseBunRange reads.
const maxBunRangeLen = 1024

// bunNumbers are a version's major, minor and patch.
type bunNumbers [3]uint64

// compare orders two versions by their three numbers.
func (numbers bunNumbers) compare(other bunNumbers) int {
	for part, number := range numbers {
		switch {
		case number < other[part]:
			return -1
		case number > other[part]:
			return 1
		}
	}
	return 0
}

// bunBound is one comparison a range makes: with, which is `>=`, `>`, `<`, `<=` or `=`, a version.
// pre marks a written version with a pre-release.
type bunBound struct {
	with string
	than bunNumbers
	pre  bool
}

// bunRange is a range as Bun reads it: a version satisfies it when it satisfies every bound of one
// alternative.
type bunRange struct {
	alternatives [][]bunBound
	// distTag marks a tag such as `latest`, which no version satisfies.
	distTag bool
	bounds  int
}

// bunVersion is a semantic version's numbers and whether it has a pre-release. unread marks one
// with a number past 64 bits, which no range is compared with.
type bunVersion struct {
	numbers     bunNumbers
	pre, unread bool
}

// parseBunVersion reads a version versionRe matches whose numbers are 64-bit integers, as Bun's are
// (VersionType in Version.rs at bun-v1.4.5).
func parseBunVersion(version string) (parsed bunVersion, ok bool) {
	match := versionRe.FindStringSubmatch(version)
	if match == nil {
		return parsed, false
	}
	core, _, _ := strings.Cut(version, "+")
	parsed.pre = strings.Contains(core, "-")
	for part, text := range match[1:4] {
		number, err := strconv.ParseUint(text, 10, 64)
		if err != nil {
			return parsed, false
		}
		parsed.numbers[part] = number
	}
	return parsed, true
}

var (
	// bunComparatorRe is a comparator: an operator and one to three parts, each a number or an x,
	// and a pre-release after the third.
	bunComparatorRe = regexp.MustCompile(`^(\^|~|>=|>|<=|<|=)?(0|[1-9][0-9]*|[xX*])` +
		`(?:\.(0|[1-9][0-9]*|[xX*])(?:\.(0|[1-9][0-9]*|[xX*])(-[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?)?)?$`)
	// bunDistTagRe is a tag Tag::infer in dependency.rs at bun-v1.4.5 reads as no range: two or more
	// lower-case letters, of which none starts a version.
	bunDistTagRe = regexp.MustCompile(`^[a-uwyz][a-z]+$`)
)

// parseBunRange reads a dependency's range as query::parse in semver/SemverQuery.rs at bun-v1.4.5
// does, and reports false for one outside the forms read: alternatives joined by `||`, each one or
// more comparators with spaces between, every one after the first with an operator. A dist-tag is
// read too. A partial version, such as `1` or `1.2.x`, is the range of versions that start with it.
func parseBunRange(text string) (parsed bunRange, ok bool) {
	if len(text) > maxBunRangeLen {
		return parsed, false
	}
	if bunDistTagRe.MatchString(text) {
		return bunRange{distTag: true}, true
	}
	for alternative := range strings.SplitSeq(text, "||") {
		var bounds []bunBound
		operator, first := "", true
		for word := range strings.SplitSeq(alternative, " ") {
			if word == "" {
				continue
			}
			// Spaces between an operator and its version are skipped.
			if operator == "" && strings.Trim(word, "^~<>=") == "" {
				operator = word
				continue
			}
			comparator, read := bunComparator(operator + word)
			if !read || !first && operator == "" && strings.IndexByte("^~<>", word[0]) < 0 {
				return parsed, false
			}
			bounds, operator, first = append(bounds, comparator...), "", false
		}
		if len(bounds) == 0 || operator != "" {
			return parsed, false
		}
		parsed.alternatives, parsed.bounds = append(parsed.alternatives, bounds), parsed.bounds+len(bounds)
	}
	return parsed, true
}

// bunComparator reads one comparator as Token::to_range in SemverQuery.rs at bun-v1.4.5 does.
func bunComparator(text string) ([]bunBound, bool) {
	match := bunComparatorRe.FindStringSubmatch(text)
	if match == nil {
		return nil, false
	}
	operator, given, partial := match[1], 0, false
	var low bunNumbers
	for _, part := range match[2:5] {
		if part == "" || strings.ContainsAny(part, "xX*") {
			partial = true
			continue
		}
		number, err := strconv.ParseUint(part, 10, 64)
		if partial || err != nil || number >= maxSafeInteger {
			return nil, false
		}
		low[given] = number
		given++
	}
	pre := match[5] != ""
	switch {
	case pre && given < 3:
		return nil, false
	case given == 0 && (operator == "" || operator == "^" || operator == "~" || operator == ">="):
		return []bunBound{{with: ">="}}, true
	case given == 0:
		return nil, false
	}
	// next is the first version past those that share the parts up to last.
	next := func(last int) bunNumbers {
		var bumped bunNumbers
		copy(bumped[:], low[:last+1])
		bumped[last]++
		return bumped
	}
	from := bunBound{with: ">=", than: low, pre: pre}
	switch operator {
	case "^":
		last := 0
		for last < given-1 && low[last] == 0 {
			last++
		}
		return []bunBound{from, {with: "<", than: next(last)}}, true
	case "~":
		return []bunBound{from, {with: "<", than: next(min(given-1, 1))}}, true
	case "", "=":
		if given == 3 {
			return []bunBound{{with: "=", than: low, pre: pre}}, true
		}
		return []bunBound{from, {with: "<", than: next(given - 1)}}, true
	case ">":
		if given < 3 {
			return []bunBound{{with: ">=", than: next(given - 1)}}, true
		}
	case "<=":
		if given < 3 {
			return []bunBound{{with: "<", than: next(given - 1)}}, true
		}
	}
	return []bunBound{{with: operator, than: low, pre: pre}}, true
}

// star reports whether Group::is_star in SemverQuery.rs at bun-v1.4.5 takes the range: `>=0.0.0`
// alone, however it is written. known is false for `>=0.0.0` with a pre-release.
func (parsed bunRange) star() (star, known bool) {
	if parsed.distTag || len(parsed.alternatives) != 1 || len(parsed.alternatives[0]) != 1 {
		return false, true
	}
	only := parsed.alternatives[0][0]
	star = only.with == ">=" && only.than == bunNumbers{}
	return star && !only.pre, !star || !only.pre
}

// satisfiedBy reports whether a version satisfies the range (Group::satisfies in SemverQuery.rs and
// Comparator::satisfies in SemverRange.rs at bun-v1.4.5). A version with a pre-release satisfies
// only an alternative that writes a pre-release of the same three numbers, and whether it satisfies
// one of those is not known here.
func (parsed bunRange) satisfiedBy(version bunVersion) (satisfied, known bool) {
	known = true
	for _, bounds := range parsed.alternatives {
		all := true
		for _, bound := range bounds {
			order := version.numbers.compare(bound.than)
			if version.pre {
				known = known && (order != 0 || !bound.pre)
				continue
			}
			switch bound.with {
			case ">=":
				all = all && order >= 0
			case ">":
				all = all && (order > 0 || order == 0 && bound.pre)
			case "<":
				all = all && order < 0
			case "<=":
				all = all && (order < 0 || order == 0 && !bound.pre)
			default:
				all = all && order == 0 && !bound.pre
			}
		}
		if all && !version.pre {
			return true, true
		}
	}
	return false, known
}
