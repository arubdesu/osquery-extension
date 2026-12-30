package python_project_packages

import (
	"math"
	"math/big"
	"strconv"
	"strings"
)

// Lock-version 2.1 is read by `Locker.locked_packages` (src/poetry/packages/locker.py at Poetry
// 2.5.3), which stores each record in a dict keyed by its `Package`. A record equal to an earlier
// one replaces only the dict's value, the groups and markers, and keeps the earlier `Package`,
// with its source, `files` and `optional`. poetry-core 2.5.0 compares two packages by
// `Package.__eq__` and `__hash__` (src/poetry/core/packages/package.py and specification.py): the
// name as `canonicalize_name` writes it, the version as PEP 440 compares it, and, for a source
// whose `type` Python reads as true, the type, url and subdirectory, which the hash also reads,
// so a missing url or subdirectory differs from an empty one, then the commit and reference as
// `is_same_source_as` compares them. Python's dict finds the first key inserted among those equal
// to a record, as keys with one hash share one probe sequence.

// The answers poetrySamePackage gives.
const (
	poetryKeyUnequal = iota
	poetryKeyEqual
	poetryKeyUndecided
)

// poetryKeyBudget bounds the package comparisons for one file, so records of one name that
// are all unequal do not cost the square of their number. Past it, the records of a name are
// undecided.
const poetryKeyBudget = 1 << 20

// poetryField is a source field as Poetry keeps it, nil when the table does not have it.
type poetryField = any

// poetryPackageKey is what `Package.__eq__` compares for one record. versionKnown is false when
// the version's PEP 440 comparison is one this table does not decide, and version is then the
// version as written.
type poetryPackageKey struct {
	name, version                      string
	versionKnown                       bool
	kind, url, subdirectory, reference poetryField
	resolved                           poetryField
	// gitURL is a git url in the allowlist (poetryPlainGit) as `ParsedUrl.url` writes it
	// (poetryGitURL), and empty for any other url or source type.
	gitURL string
}

// poetryRecord is one lock-version 2.1 record: the candidate it gives, its groups and its
// `optional`, from which the dependency type is decided, and its key.
type poetryRecord struct {
	found                   candidate
	groups                  []string
	optional, optionalKnown bool
	key                     poetryPackageKey
	// withheld is set when whether the record is a package of its own is not known, as it may
	// be equal to an earlier one.
	withheld bool
	// replaceable is set when a later record this table cannot compare with it may have replaced
	// its groups. A later record certainly equal to it, with no undecided package before it,
	// replaces them again and clears it.
	replaceable bool
	// group is the number poetryPackages.add gives the record's name and version
	// (poetryVersionGroup), so a comparison never builds or hashes that text again.
	group int
}

// poetryKeyOf reads the key of a record whose name and version Poetry reads.
func poetryKeyOf(table map[string]any, name, version string) poetryPackageKey {
	key := poetryPackageKey{name: pep503Name(strings.ReplaceAll(name, "\u0130", "i\u0307"))}
	key.version, key.versionKnown = poetryVersionKey(version)
	source, _ := table["source"].(map[string]any)
	key.kind, key.url, key.subdirectory = source["type"], source["url"], source["subdirectory"]
	key.reference, key.resolved = source["reference"], source["resolved_reference"]
	if location, ok := key.url.(string); ok && key.kind == "git" {
		if _, plain := poetryPlainGit(location); plain {
			key.gitURL = poetryGitURL(location)
		}
	}
	return key
}

// poetryVersionKey returns a version as poetry-core's `Version` compares it, and whether this
// table decides that comparison: pep440Key reads the version Poetry parses, after the white space
// its pattern allows. A local label number is compared by Python as an integer of any length,
// and pep440Key keeps the leading zeros of one past 64 bits, so such a label, a version Poetry
// reads only after folding its letters, or one with a number Python may refuse is undecided.
// poetry-core 2.5.0 keeps a pre-release, post-release or development label as the pattern
// matched it, in any case, and `ReleaseTag` normalizes only a label in lowercase
// (RELEASE_PHASE_NORMALIZATIONS in src/poetry/core/version/pep440/segments.py), so `1.0A1`,
// `1.0Alpha1` and `1.0a1` are three versions, while pep440Key reads them as one. A label with a
// capital letter is added to the key as written.
func poetryVersionKey(version string) (string, bool) {
	trimmed := strings.TrimFunc(version, pyIsSpace)
	ok, unchecked := poetryPackageVersion(version)
	parts := versionPartsRe.FindStringSubmatch(trimmed)
	if !ok || unchecked || parts == nil {
		return trimmed, false
	}
	if _, local, found := strings.Cut(trimmed, "+"); found {
		for segment := range strings.FieldsFuncSeq(local, func(char rune) bool {
			return char == '-' || char == '_' || char == '.'
		}) {
			if asciiDigits(segment) {
				if _, err := strconv.ParseUint(segment, 10, 64); err != nil {
					return trimmed, false
				}
			}
		}
	}
	key := pep440Key(trimmed)
	// The pre-release, post-release and development labels, where the implicit `-N` post-release
	// is `post` in lowercase.
	for _, label := range []string{parts[3], parts[6], parts[8]} {
		key += "\x00"
		if label != strings.ToLower(label) {
			key += label
		}
	}
	return key, true
}

// poetrySamePackage reports whether Python's dict takes a record with key later as equal to the
// stored key earlier: equal, unequal, or undecided when it depends on what this table does not
// see. A git url Python reads as true is compared as `ParsedUrl.url` writes it, which gitURL has
// for two urls in the allowlist, so two that differ as written are undecided unless both are in
// it, and a `file` or `directory` url is compared after Poetry resolves it on the disk, so two
// that differ as written are undecided.
func poetrySamePackage(earlier, later *poetryPackageKey) int {
	if earlier.name != later.name {
		return poetryKeyUnequal
	}
	// `Package.__eq__` runs `is_same_source_as`, which compares the source types first, before it
	// compares the versions, so two types that differ decide whatever the versions are.
	same, known := pyEqual(earlier.kind, later.kind)
	if known && !same {
		return poetryKeyUnequal
	}
	switch {
	case earlier.versionKnown && later.versionKnown:
		if earlier.version != later.version {
			return poetryKeyUnequal
		}
	case earlier.version != later.version || earlier.versionKnown != later.versionKnown:
		return poetryKeyUndecided
	}
	switch {
	case !known:
		return poetryKeyUndecided
	case !same:
		return poetryKeyUnequal
	case !pythonTrue(earlier.kind):
		// A source whose type Python reads as false is compared by its type alone, and hashed
		// without its url and subdirectory.
		return poetryKeyEqual
	}
	// `is_same_source_as` passes a url or subdirectory that is equal or false on both sides, and
	// the hash, which XORs the hashes of the type, url and subdirectory, then tells two false
	// values apart by Python's hash: None's is not 0, while "", 0, 0.0 and False hash to 0.
	// A url this table does not decide leaves the answer undecided only when the rest of the
	// source is equal, as a subdirectory or reference that differs makes `is_same_source_as` false
	// whatever the urls compare as.
	nones, urlUndecided := 0, false
	for index, pair := range [][2]poetryField{{earlier.url, later.url},
		{earlier.subdirectory, later.subdirectory}} {
		same, known := pyEqual(pair[0], pair[1])
		kind, _ := earlier.kind.(string)
		if index == 0 && (kind == "file" || kind == "directory") {
			// The url is resolved to an absolute path, which a symbolic link can make equal.
			if !known {
				return poetryKeyUndecided
			}
			urlUndecided = urlUndecided || !same
			continue
		}
		switch {
		case !known:
			return poetryKeyUndecided
		case same:
		case !pythonTrue(pair[0]) && !pythonTrue(pair[1]):
			if (pair[0] == nil) != (pair[1] == nil) {
				nones++
			}
		case index == 0 && kind == "git" && pythonTrue(pair[0]) && pythonTrue(pair[1]):
			switch {
			case earlier.gitURL == "" || later.gitURL == "":
				// `ParsedUrl.url` may write a URL outside the allowlist as it writes another.
				urlUndecided = true
			case earlier.gitURL != later.gitURL:
				return poetryKeyUnequal
			}
		default:
			return poetryKeyUnequal
		}
	}
	if nones%2 == 1 {
		return poetryKeyUnequal
	}
	if reference := poetrySameReference(earlier, later); reference != poetryKeyEqual || !urlUndecided {
		return reference
	}
	return poetryKeyUndecided
}

// poetrySameReference compares two sources' commits and references as `is_same_source_as` does:
// one commit decides, and otherwise two references must both be set and one equal to or a prefix
// of the other, with no two commits that differ. `startswith` fails on a reference that is not a
// string, which stops Poetry, so that is undecided.
func poetrySameReference(earlier, later *poetryPackageKey) int {
	firstCommit, secondCommit := earlier.resolved, later.resolved
	commits := pythonTrue(firstCommit) && pythonTrue(secondCommit)
	sameCommit, known := pyEqual(firstCommit, secondCommit)
	if commits && !known {
		return poetryKeyUndecided
	}
	if commits && sameCommit {
		return poetryKeyEqual
	}
	first, second := earlier.reference, later.reference
	if !pythonTrue(first) && !pythonTrue(second) {
		return poetryKeyEqual
	}
	if !pythonTrue(first) || !pythonTrue(second) {
		return poetryKeyUnequal
	}
	same, known := pyEqual(first, second)
	if !known {
		return poetryKeyUndecided
	}
	if !same {
		firstText, firstIsText := first.(string)
		secondText, secondIsText := second.(string)
		if !firstIsText || !secondIsText {
			return poetryKeyUndecided
		}
		if !strings.HasPrefix(firstText, secondText) && !strings.HasPrefix(secondText, firstText) {
			return poetryKeyUnequal
		}
	}
	if commits {
		return poetryKeyUnequal
	}
	return poetryKeyEqual
}

// pyEqual reports whether Python's == holds for two TOML values, and whether this table knows:
// strings by their text, None only with None, and an integer, a float or a boolean by its number,
// as Python compares them across types, with NaN equal to nothing. A string, a number and None
// are never equal to a value of another of those kinds, and two other values, such as dates or
// arrays, are not decided.
func pyEqual(first, second any) (equal, known bool) {
	number := func(value any) (*big.Float, bool, bool) {
		switch typed := value.(type) {
		case bool:
			if typed {
				return big.NewFloat(1), true, true
			}
			return big.NewFloat(0), true, true
		case int64:
			return new(big.Float).SetInt64(typed), true, true
		case float64:
			if math.IsNaN(typed) {
				return nil, false, true
			}
			return big.NewFloat(typed), true, true
		}
		return nil, false, false
	}
	firstNumber, firstOK, firstNumeric := number(first)
	secondNumber, secondOK, secondNumeric := number(second)
	firstText, firstIsText := first.(string)
	secondText, secondIsText := second.(string)
	switch {
	case firstNumeric && secondNumeric:
		return firstOK && secondOK && firstNumber.Cmp(secondNumber) == 0, true
	case firstIsText && secondIsText:
		return firstText == secondText, true
	case first == nil || second == nil:
		return first == nil && second == nil, true
	case firstIsText || secondIsText || firstNumeric || secondNumeric:
		known := (firstIsText || firstNumeric) && (secondIsText || secondNumeric)
		return false, known
	}
	return false, false
}

// poetrySameReferences reports whether two keys certainly have the same reference and the same
// resolved reference, so an equality between them is one of identical values, which is
// transitive. `is_same_source_as` also takes two sources as one when one reference is a prefix of
// the other, or when their resolved references match whatever their references are, and that is
// not transitive: A may equal B and B equal C while A and C differ.
func poetrySameReferences(first, second *poetryPackageKey) bool {
	sameReference, referenceKnown := pyEqual(first.reference, second.reference)
	sameResolved, resolvedKnown := pyEqual(first.resolved, second.resolved)
	return sameReference && referenceKnown && sameResolved && resolvedKnown
}

// poetryPackages collects lock-version 2.1 records into the packages `locked_packages` keeps, in
// the order of their first record.
type poetryPackages struct {
	packages []poetryRecord
	byName   map[string][]int
	// undecided names are those whose comparisons ran past the budget.
	undecided map[string]bool
	budget    int
	// merged holds the records that replaced a stored package's groups, which are listed when
	// their name and version are ambiguous.
	merged []poetryRecord
	// ambiguous holds the name and version groups of records that are equal to, or not decided
	// against, a record whose references are not certainly the same.
	ambiguous map[int]bool
	// groups numbers each name and version key (poetryVersionGroup) once, when a record is added.
	groups map[string]int
}

func newPoetryPackages() *poetryPackages {
	return &poetryPackages{byName: map[string][]int{}, undecided: map[string]bool{},
		budget: poetryKeyBudget, ambiguous: map[int]bool{}, groups: map[string]int{}}
}

// poetryVersionGroup is the key of a record's name and version as written in poetryPackageKey.
func poetryVersionGroup(key *poetryPackageKey) string {
	return key.name + "\x00" + key.version
}

// add keys one record: the first stored package equal to it takes its groups, and a record equal
// to none is a package of its own. When a stored package before the first equal one is
// undecided, the record may give its groups to any of them or be a package of its own, so each
// of those has its groups withheld until a later record certainly replaces them.
func (keyed *poetryPackages) add(record poetryRecord) {
	group := poetryVersionGroup(&record.key)
	id, known := keyed.groups[group]
	if !known {
		id = len(keyed.groups)
		keyed.groups[group] = id
	}
	record.group = id
	name := record.key.name
	if keyed.undecided[name] {
		record.withheld = true
		keyed.store(record)
		return
	}
	target := -1
	var undecided []int
	for _, index := range keyed.byName[name] {
		if keyed.budget == 0 {
			keyed.undecided[name] = true
			record.withheld = true
			keyed.store(record)
			return
		}
		keyed.budget--
		stored := &keyed.packages[index].key
		answer := poetrySamePackage(stored, &record.key)
		switch answer {
		case poetryKeyEqual:
			target = index
		case poetryKeyUndecided:
			undecided = append(undecided, index)
		}
		// An equality of references that are not the same is not transitive, so which key a
		// record lands on depends on records this table does not model. Every record of both
		// names and versions has its groups and type withheld and is listed with its own hashes.
		// A record equal to a stored package with the same references compares with every later
		// package as that package does, so comparing with stored packages finds each such pair.
		if answer != poetryKeyUnequal && !poetrySameReferences(stored, &record.key) {
			keyed.ambiguous[keyed.packages[index].group] = true
			keyed.ambiguous[record.group] = true
		}
		if target >= 0 {
			break
		}
	}
	for _, index := range undecided {
		keyed.packages[index].replaceable = true
	}
	if target >= 0 {
		keyed.merged = append(keyed.merged, record)
	}
	switch {
	case target >= 0 && len(undecided) > 0:
		keyed.packages[target].replaceable = true
	case target >= 0:
		stored := &keyed.packages[target]
		stored.groups = record.groups
		stored.found.groups = record.found.groups
		stored.replaceable = false
	case len(undecided) > 0:
		record.withheld = true
		keyed.store(record)
	default:
		keyed.store(record)
	}
}

// store adds a record as a package of its own.
func (keyed *poetryPackages) store(record poetryRecord) {
	keyed.byName[record.key.name] = append(keyed.byName[record.key.name], len(keyed.packages))
	keyed.packages = append(keyed.packages, record)
}

// candidates returns each package's candidate: its first record's, with the groups of the last
// record equal to it and the dependency type those groups and the first record's `optional`
// give, or with both withheld when which record's groups it takes is not known. For an ambiguous
// name and version every record is listed, a merged one too, with its own hashes and both
// withheld.
func (keyed *poetryPackages) candidates() []candidate {
	found := make([]candidate, 0, len(keyed.packages))
	records := keyed.packages
	for _, record := range keyed.merged {
		if keyed.ambiguous[record.group] {
			record.withheld = true
			records = append(records, record)
		}
	}
	for _, record := range records {
		each := record.found
		if record.withheld || record.replaceable || keyed.undecided[record.key.name] ||
			keyed.ambiguous[record.group] {
			each.groups = checkedList{dropped: true}
			each.dependencyType, each.declarationWithheld, each.typeWithheld = "", true, true
		} else {
			poetryDependencyType(&each, record.groups, true, record.optional,
				record.optionalKnown)
		}
		found = append(found, each)
	}
	return found
}
