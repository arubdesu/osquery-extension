package precommit_hooks

import (
	"fmt"
	"math"
	"runtime"
	"strings"
	"testing"
	"time"
	"unsafe"

	"gopkg.in/yaml.v3"
)

// maxBytesPerInputByte bounds what a parse allocates for each byte of a file at the size cap.
// yaml.v3 builds a node for every scalar and two for each pair, and a pair can be two bytes, a key
// with no value and its comma. A flow mapping of such keys measures about 290, and about 440 when
// a merge key has it constructed for all three PyYAML versions. The pairs merges collect come on top, up
// to the work budget whatever the file's size, about 630 in all. A `\/` escape at the end of the file
// has it parsed twice, about 860 in all, the costliest file measured.
const maxBytesPerInputByte = 980

// itemBytesPerInputByte is the closer bound of the forms with no such keys. A flow sequence of
// one-digit items, the densest of them here, measures about 150.
const itemBytesPerInputByte = 160

// dense fills the file size cap with item between prefix and suffix, the last item written
// without its separator, so the document is complete at the cap.
func dense(prefix, item, last, suffix string) string {
	count := (maxConfigFileSize - len(prefix) - len(last) - len(suffix)) / len(item)
	return prefix + strings.Repeat(item, count) + last + suffix
}

// TestParseAllocationIsBounded: the densest documents a file under the size cap can be, and a
// file that names one large mapping through many aliases, allocate within the bound, so the
// memory a crafted configuration costs is proportional to its bytes and the hooks it lists. Each document is parsed to
// the outcome it is built for, so no measurement stops at a syntax error.
func TestParseAllocationIsBounded(t *testing.T) {
	if raceEnabled {
		t.Skip("the race detector inflates allocation")
	}
	listed := func(result configResult) bool {
		return !result.Malformed && !result.Truncated && !result.Undecided && result.UnreadableYAML == 0
	}
	valueless := map[string]bool{"keys with no value": true, "integer keys with no value": true,
		"explicit empty keys": true, "small flow mappings": true, "empty keys in a sequence": true,
		"merged keys with no value": true, "merges within the budget": true,
		"merges and a slash escape": true}
	for name, testCase := range map[string]struct {
		data    string
		outcome func(configResult) bool
	}{
		// The densest forms, keys with no value, have the bound maxBytesPerInputByte.
		"keys with no value":         {dense("x: {", "a,", "a", "}\nrepos: []\n"), listed},
		"integer keys with no value": {dense("x: {", "1,", "1", "}\nrepos: []\n"), listed},
		"explicit empty keys":        {dense("x: {", "?,", "?", "}\nrepos: []\n"), listed},
		"small flow mappings":        {dense("x: [", "{1,2},", "{1,2}", "]\nrepos: []\n"), listed},
		"empty keys in a sequence":   {dense("x: [", "'':,", "'':", "]\nrepos: []\n"), listed},
		"merged keys with no value":  {dense("x: {<<: {<<: {", "1,", "1", "}}}\nrepos: []\n"), listed},
		"merges within the budget": {dense("m: &m {"+strings.Repeat("1,", 1800)+"1}\nx: ["+
			strings.Repeat("{<<: *m},", 127)+"]\ny: {", "1,", "1", "}\nrepos: []\n"), listed},
		"merges and a slash escape": {dense("m: &m {"+strings.Repeat("1,", 1800)+"1}\nx: ["+
			strings.Repeat("{<<: *m},", 127)+"]\ny: {", "1,", "1", "}\nz: \"\\/\"\nrepos: []\n"), listed},
		"flow sequence":  {dense("x: [", "a,", "a", "]\nrepos: []\n"), listed},
		"block sequence": {dense("x:\n", "- a\n", "", "repos: []\n"), listed},
		// Each scalar a resolver pattern types keeps its tag, in a table sized once.
		"flow sequence of integers": {dense("x: [", "1,", "1", "]\nrepos: []\n"), listed},
		"hooks": {dense("repos:\n- repo: https://example.com/a\n  rev: v1\n  hooks:\n",
			"  - id: a\n", "", ""), func(result configResult) bool {
			return result.Truncated && len(result.Entries) == maxEntriesPerFile
		}},
		"flow mapping": {dense("x: {", "a: b,", "a: b", "}\nrepos: []\n"), listed},
		// Each merge key is deleted from the mapping's pairs without copying the rest.
		"merge keys": {dense("m: &m {}\nx:\n", "  <<: *m\n", "", "repos: []\n"), listed},
		// Merged pairs are charged before they are collected, so a merge past the work budget
		// stops before it allocates them.
		"merge past the budget": {mergePastTheBudget(), func(result configResult) bool {
			return result.Truncated && result.TruncatedLimit == maxKeysScanned
		}},
		// A file with a merge key is constructed for all three PyYAML versions.
		"merged sequences": {dense("x: {<<: [", "{a: b},", "{a: b}", "]}\nrepos: []\n"), listed},
		"merged hooks": {dense("d: &d {language: python}\nrepos:\n- repo: https://example.com/a\n"+
			"  rev: v1\n  hooks:\n", "  - {id: a, <<: [*d, *d]}\n", "", ""),
			func(result configResult) bool {
				return result.Truncated && len(result.Entries) == maxEntriesPerFile
			}},
		// Each quoted scalar, and each plain one with a `!`, is one span of the text check.
		"quoted bangs": {dense("x: [", "'!',", "'!'", "]\nrepos: []\n"), listed},
		"plain bangs":  {dense("x: [", "a!,", "a!", "]\nrepos: []\n"), listed},
		// A file with a %TAG directive is withheld before yaml.v3 expands a prefix into each tag.
		"long %TAG prefix": {dense("%TAG !e! tag:"+strings.Repeat("a", 60000)+":\n---\nx: [",
			"!e!a a,", "!e!a a", "]\nrepos: []\n"), func(result configResult) bool {
			return result.UnreadableYAML == 1 && result.UnreadableYAMLLine == 1
		}},
		// Many tags each followed by a comma are counted in one pass.
		"tags before commas": {dense("x: [", "!!str,", "!!str", "]\nrepos: []\n"),
			func(result configResult) bool { return result.UnreadableYAML > 1000 }},
		// A long location that many hooks name through aliases is read once.
		"hooks naming one long location": {hooksNamingOneLocation(), func(result configResult) bool {
			return result.Truncated && len(result.Entries) == maxEntriesPerFile
		}},
		"aliases": {aliasBomb(), func(result configResult) bool {
			return result.Truncated && len(result.Entries) == 0
		}},
	} {
		if len(testCase.data) > maxConfigFileSize {
			t.Fatalf("%s: %d bytes, over the %d-byte cap", name, len(testCase.data), maxConfigFileSize)
		}
		input := []byte(testCase.data)
		var before, after runtime.MemStats
		runtime.GC()
		runtime.ReadMemStats(&before)
		result := parseConfig(input)
		runtime.ReadMemStats(&after)
		if !testCase.outcome(result) {
			t.Errorf("%s: result malformed %v, truncated %v, %d hooks, not the outcome it is built for",
				name, result.Malformed, result.Truncated, len(result.Entries))
		}
		allocated := after.TotalAlloc - before.TotalAlloc
		// The listed hooks are the result, at most maxEntriesPerFile, and append can allocate
		// twice what they hold.
		listing := uint64(len(result.Entries)) * 2 * uint64(unsafe.Sizeof(hookEntry{}))
		perByte := uint64(itemBytesPerInputByte)
		if valueless[name] {
			perByte = maxBytesPerInputByte
		}
		if limit := uint64(len(input))*perByte + listing; allocated > limit {
			t.Errorf("%s: %d bytes allocated for %d bytes read, over %d", name, allocated,
				len(input), limit)
		}
	}
}

// TestLongLinesParseInLinearTime: the quoted scalars of one long flow line, whose source each is
// read at for the text check, cost about what the same scalars on their own lines cost.
// Reading each from the start of its line would make the flow line's cost grow with its square,
// a hundred times the block form's at the size cap. Each form's fastest of three parses is
// compared, with a margin for timer noise.
func TestLongLinesParseInLinearTime(t *testing.T) {
	fastest := func(data string) time.Duration {
		best := time.Duration(math.MaxInt64)
		for range 3 {
			start := time.Now()
			result := parseConfig([]byte(data))
			elapsed := time.Since(start)
			if result.Malformed || result.Truncated || result.Undecided || result.UnreadableYAML != 0 {
				t.Fatalf("result = %+v, want a listing", result)
			}
			best = min(best, elapsed)
		}
		return best
	}
	for name, forms := range map[string][2]string{
		"ascii": {dense("x: [", "'a',", "'a'", "]\nrepos: []\n"),
			dense("x:\n", "- 'a'\n", "", "repos: []\n")},
		"multibyte": {dense("x: [é, ", "'é',", "'é'", "]\nrepos: []\n"),
			dense("x:\n- é\n", "- 'é'\n", "", "repos: []\n")},
	} {
		flow, block := fastest(forms[0]), fastest(forms[1])
		if flow > 4*block+50*time.Millisecond {
			t.Errorf("%s: %v to parse the flow line, %v the block form", name, flow, block)
		}
	}
}

// mergePastTheBudget is a mapping that merges one mapping of 1,000 pairs through 1,040 aliases,
// about a million merged pairs from a file of 13 KiB.
func mergePastTheBudget() string {
	pairs := make([]string, 1000)
	for index := range pairs {
		pairs[index] = fmt.Sprintf("a%d: 1", index)
	}
	return "m: &m {" + strings.Join(pairs, ", ") + "}\nx: {<<: [" +
		strings.TrimSuffix(strings.Repeat("*m, ", 1040), ", ") + "]}\nrepos: []\n"
}

// hooksNamingOneLocation is 500 repos items, each an alias to one item with a 2 KiB location
// whose hooks are 500 aliases to one hook with a merge key, so 250,000 hooks, read for all
// three PyYAML versions, name one location.
func hooksNamingOneLocation() string {
	aliases := func(name string) string {
		return strings.TrimSuffix(strings.Repeat("*"+name+", ", 500), ", ")
	}
	return "d: &d {id: a}\nh: &h {<<: *d}\nl: &l [" + aliases("h") + "]\nr: &r {repo: https://example.com/" +
		strings.Repeat("a", 2000) + ", rev: v1, hooks: *l}\nrepos: [" + aliases("r") + "]\n"
}

// doublingMerges is mappings m1 to m<count>, each merging the one before it twice, the first
// merging the anchored mapping a, so the pairs of a are visited 2^count times.
func doublingMerges(count int) string {
	var merges strings.Builder
	merges.WriteString("m1: &m1 {<<: [*a, *a]}\n")
	for index := 2; index <= count; index++ {
		fmt.Fprintf(&merges, "m%d: &m%d {<<: [*m%d, *m%d]}\n", index, index, index-1, index-1)
	}
	return merges.String()
}

// TestEmptyTaggedScalarsUnderMergeKeysAreWithheld: an empty plain scalar tagged `!`, in a mapping
// that merge keys visit tens of thousands of times, withholds the file before it is parsed.
func TestEmptyTaggedScalarsUnderMergeKeysAreWithheld(t *testing.T) {
	data := "a: &a\n  k: !" + strings.Repeat(" ", 100000) + "\n" + doublingMerges(15) + "repos: []\n"
	if len(data) > maxConfigFileSize {
		t.Fatalf("%d bytes, over the %d-byte cap", len(data), maxConfigFileSize)
	}
	start := time.Now()
	result := parseConfig([]byte(data))
	elapsed := time.Since(start)
	if result.Malformed || result.UnreadableYAML != 1 || result.UnreadableYAMLLine != 2 {
		t.Errorf("result %+v, want the file withheld from line 2", result)
	}
	if !raceEnabled && elapsed > 2*time.Second {
		t.Errorf("parse took %v", elapsed)
	}
}

// aliasedTokenLikeHooks is 500 repos items, each an alias to one item whose hooks are 500 aliases
// to one hook, so 250,000 hooks name one id, revision and language version. Each value starts
// with `eyJ`, which makes the credential check run its full pattern. With merge, the hook takes
// its values through a merge key, so the file is read for all three PyYAML versions.
func aliasedTokenLikeHooks(merge bool) string {
	aliases := func(name string) string {
		return strings.TrimSuffix(strings.Repeat("*"+name+", ", 500), ", ")
	}
	hook, name := "d: &d {id: eyJ"+strings.Repeat("a", 125)+", language_version: eyJ"+
		strings.Repeat("c", 61)+"}\n", "d"
	if merge {
		hook, name = hook+"h: &h {<<: *d}\n", "h"
	}
	return hook + "l: &l [" + aliases(name) + "]\nr: &r {repo: https://example.com/a, rev: eyJ" +
		strings.Repeat("b", 125) + ", hooks: *l}\nrepos: [" + aliases("r") + "]\n"
}

// TestAliasedHookValuesAreCheckedOnce: a hook id, revision and language version that hundreds of
// thousands of hooks name through aliases are each checked once, and the file parses in well under
// the time checking each hook's values took.
func TestAliasedHookValuesAreCheckedOnce(t *testing.T) {
	data := aliasedTokenLikeHooks(false)
	document, err := loadDocument([]byte(data))
	if err != nil {
		t.Fatal(err)
	}
	build := newConstruction([]byte(data))
	reader := configReader{builds: []*construction{build}}
	if err := build.run(document); err != nil {
		t.Fatal(err)
	}
	// The three values, and the empty id of the hook the work limit stops reading.
	if err := reader.read(document); limitOf(err) == 0 || reader.valueChecks > 4 {
		t.Errorf("read = %v, %d value checks, want a work limit and at most 4", err,
			reader.valueChecks)
	}
	for _, merge := range []bool{false, true} {
		start := time.Now()
		result := parseConfig([]byte(aliasedTokenLikeHooks(merge)))
		if elapsed := time.Since(start); !result.Truncated || (!raceEnabled && elapsed > 2*time.Second) {
			t.Errorf("merge %v: truncated %v after %v, want truncated within 2s", merge,
				result.Truncated, elapsed)
		}
	}
}

// smallScalarMergeBomb is mappings that merge an anchored mapping of short timestamp, integer,
// float and boolean scalars through doubling merge keys, so about a million merged pairs name a
// dozen scalars, each of 32 bytes or less.
func smallScalarMergeBomb() string {
	return "v: &v 2024-01-01 00:00:00.12345 +01:00\na: &a {*v: *v, 0x_1f: 1_000.5, 2024-02-02: yes, " +
		"+1_2: .5e+3, on: 0b1_0}\n" + doublingMerges(16) + "x1: {<<: *m16}\nx2: {<<: *m16}\n" +
		"x3: {<<: *m16}\nrepos: []\n"
}

// distinctScalars counts the scalar nodes a document is written with, each alias counted as the
// node it names.
func distinctScalars(node *yaml.Node) int {
	if node == nil || node.Kind == yaml.AliasNode {
		return 0
	}
	count := 0
	if node.Kind == yaml.ScalarNode {
		count++
	}
	for _, child := range node.Content {
		count += distinctScalars(child)
	}
	return count
}

// TestSmallScalarMergeBombIsTypedOncePerNode: short scalars that aliases and merge keys visit
// about a million times are each typed once and checked once, so the work a merge
// key bomb costs is the pairs the work budget counts and not a typing and a constructor for each,
// and the parse stops at the budget well within a second.
func TestSmallScalarMergeBombIsTypedOncePerNode(t *testing.T) {
	data := []byte(smallScalarMergeBomb())
	document, err := loadDocument(data)
	if err != nil {
		t.Fatal(err)
	}
	distinct := distinctScalars(document)
	build := newConstruction(data).sized(document)
	start := time.Now()
	err = build.run(document)
	elapsed := time.Since(start)
	if limitOf(err) != maxKeysScanned {
		t.Fatalf("run = %v, want the work budget reached", err)
	}
	if build.typings > distinct || build.checks > distinct {
		t.Errorf("%d typings and %d checks for %d scalars, want at most one each", build.typings,
			build.checks, distinct)
	}
	if !raceEnabled && elapsed > time.Second {
		t.Errorf("construction took %v", elapsed)
	}
	if result := parseConfig(data); !result.Truncated || result.TruncatedLimit != maxKeysScanned {
		t.Errorf("result %+v, want the work budget reached", result)
	}
}

// aliasedOversizedHooks is 520 repos items, each an alias to one repository whose hooks are 500
// aliases to one hook, where one anchored scalar of 125,000 bytes is the hook's id, or its
// language version and the repository's location.
func aliasedOversizedHooks(asID bool) string {
	aliases := func(name string, count int) string {
		return strings.TrimSuffix(strings.Repeat("*"+name+", ", count), ", ")
	}
	data := "big: &big " + strings.Repeat("a", 125000) + "\n"
	repo := "https://example.com/a"
	if asID {
		data += "h: &h {id: *big}\n"
	} else {
		data += "h: &h {id: a, language_version: *big}\n"
		repo = "*big"
	}
	return data + "r: &r {repo: " + repo + ", rev: v1, hooks: [" + aliases("h", 500) +
		"]}\nrepos: [" + aliases("r", 520) + "]\n"
}

// TestRefusalRewriteIsTwoParses: a file yaml.v3 refuses only for an escape and a `?` in a flow
// plain scalar, which libyaml reads, or an escape and a `:` before `[`, which the pure-Python
// loader reads, is parsed once with only the escape rewritten and once with both rewritten, so it
// allocates within three times the bound of one parse.
func TestRefusalRewriteIsTwoParses(t *testing.T) {
	if raceEnabled {
		t.Skip("the race detector inflates allocation")
	}
	for _, flow := range []string{"z: [b?c]", "w: {k:[1]}"} {
		input := []byte(dense("x: [", "a,", "a", "]\ny: \"\\/\"\n"+flow+"\nrepos: []\n"))
		var before, after runtime.MemStats
		runtime.GC()
		runtime.ReadMemStats(&before)
		result := parseConfig(input)
		runtime.ReadMemStats(&after)
		if result.UnreadableYAML != 2 || result.UnreadableYAMLLine != 2 {
			t.Errorf("%s: result %+v, want 2 unreadable places from line 2", flow, result)
		}
		allocated := after.TotalAlloc - before.TotalAlloc
		if limit := uint64(len(input)) * itemBytesPerInputByte * 3; allocated > limit {
			t.Errorf("%s: %d bytes allocated for %d bytes read, over %d", flow, allocated,
				len(input), limit)
		}
	}
}

// TestOversizedHookValuesAreNotHashed: a hook id, language version or repository location longer
// than its cap is refused from its length, so the hundreds of thousands of hooks that name one
// such value through aliases do not each hash it in full as a map key.
func TestOversizedHookValuesAreNotHashed(t *testing.T) {
	for _, asID := range []bool{true, false} {
		data := aliasedOversizedHooks(asID)
		document, err := loadDocument([]byte(data))
		if err != nil {
			t.Fatal(err)
		}
		build := newConstruction([]byte(data))
		reader := configReader{builds: []*construction{build}}
		if err := build.run(document); err != nil {
			t.Fatal(err)
		}
		readErr := reader.read(document)
		// The long id drops every hook and the file is read to the end. The long language
		// version and location are left out of each listed hook, and the key comparisons reach
		// the work budget after more than a hundred thousand hooks.
		if asID && (readErr != nil || reader.result.seen != 520*500) {
			t.Fatalf("id: read = %v after %d hooks, want all 260000 read", readErr, reader.result.seen)
		}
		if !asID && (limitOf(readErr) != maxKeysScanned || reader.result.seen < 100000) {
			t.Fatalf("value: read = %v after %d hooks, want the work budget after 100000",
				readErr, reader.result.seen)
		}
		bound := reader.result.seen * (maxHookIDLen + maxRevLen + maxLanguageVersionLen + maxRepoLen)
		if reader.keyBytes > bound {
			t.Errorf("id %v: read = %v, %d hooks, %d key bytes hashed, want at most %d", asID,
				readErr, reader.result.seen, reader.keyBytes, bound)
		}
	}
}

// TestTextCheckIsLinear: the round 19 input, a comment of 65,500 `! ` pairs, took about 8 s when
// each `!` searched the rest of the file for a line break. The text check is one pass, so the file
// lists nothing and has no warning in milliseconds, as do files yaml.v3 refuses with as many tags
// and quotes and one it loads with as many tagged items. Each file is also checked for whether it
// is malformed, so a valid one cannot pass by being refused early, and for whether it is truncated
// or undecided, so none can pass by stopping early.
func TestTextCheckIsLinear(t *testing.T) {
	gemini := "# " + strings.Repeat("! ", 65500) + "x\nrepos: []\n"
	for name, testCase := range map[string]struct {
		data                         string
		unreadable, loads, malformed bool
	}{
		"comment of bangs":   {gemini, false, true, false},
		"refused, bangs":     {"x: [" + strings.Repeat("! '", 43000) + "\n", true, false, false},
		"refused, quotes":    {"x: [" + strings.Repeat("'! \"", 32000) + "\n", false, false, true},
		"loaded, tags":       {"x: [" + strings.Repeat("!a b, ", 21000) + "c]\nrepos: []\n", true, true, false},
		"loaded, block bang": {strings.Repeat("- |\n  ! a\n", 11900), false, true, true},
		"loaded, plain bang": {"x: [" + strings.Repeat("a ! b, ", 18000) + "c]\nrepos: []\n", false, true, false},
	} {
		if len(testCase.data) > maxConfigFileSize {
			t.Fatalf("%s: %d bytes, over the %d-byte cap", name, len(testCase.data), maxConfigFileSize)
		}
		// Each input reaches the path it times only when yaml.v3 loads or refuses it as built.
		if _, err := loadDocument([]byte(testCase.data)); (err == nil) != testCase.loads {
			t.Fatalf("%s: yaml.v3 load error %v, want loaded %v", name, err, testCase.loads)
		}
		start := time.Now()
		result := parseConfig([]byte(testCase.data))
		elapsed := time.Since(start)
		if len(result.Entries) != 0 || (result.UnreadableYAML > 0) != testCase.unreadable ||
			result.Malformed != testCase.malformed || result.Truncated || result.Undecided {
			t.Errorf("%s: result %+v, want unreadable %v, malformed %v, not truncated or undecided",
				name, result, testCase.unreadable, testCase.malformed)
		}
		if !raceEnabled && elapsed > 2*time.Second {
			t.Errorf("%s: parse took %v", name, elapsed)
		}
	}
}
