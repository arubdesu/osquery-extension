package python_project_packages

import (
	"strconv"
	"strings"
	"testing"
	"time"
)

// pipenvPins returns a Pipfile.lock with count path pins under category, and padding as an
// unread `_meta` key, so two files of the same size can differ only in the category's length.
func pipenvPins(category, padding string, count int) []byte {
	var built strings.Builder
	built.WriteString(`{"_meta": {"hash": {}, "requires": {}, "pipfile-spec": 6, "sources": [{"name": "pypi", ` +
		`"url": "https://pypi.org/simple"}], "x": "` + padding + `"}, "` + category + `": {`)
	for index := range count {
		if index > 0 {
			built.WriteString(", ")
		}
		built.WriteString(`"p` + strconv.Itoa(index) + `": {"version": "==1", "path": "."}`)
	}
	built.WriteString("}}")
	return []byte(built.String())
}

// TestPipenvLongCategoryTime: a long category is checked once, not once per pin and listing, so
// 2,001 pins under a 512 KiB category parse in at most four times what they take under a short
// one in a file of the same size. Checking the category, and looking up its maps, for each pin
// took over twenty times as long.
func TestPipenvLongCategoryTime(t *testing.T) {
	if raceEnabled {
		t.Skip("the race detector inflates time, so the run without it checks these")
	}
	long := strings.Repeat("a", 512<<10)
	timed := func(data []byte) (parseResult, time.Duration) {
		best := time.Duration(1 << 62)
		var result parseResult
		for range 3 {
			start := time.Now()
			result = parsePipenv(data)
			best = min(best, time.Since(start))
		}
		return result, best
	}
	control, controlTime := timed(pipenvPins("c", long, 2001))
	result, elapsed := timed(pipenvPins(long, "", 2001))
	t.Logf("short category %v, long category %v", controlTime, elapsed)
	if len(control.Entries) != 2001 || len(result.Entries) != 2001 || result.DroppedValues != 2001 {
		t.Fatalf("%d and %d entries, %d dropped, want 2001 listed in each and 2001 groups dropped",
			len(control.Entries), len(result.Entries), result.DroppedValues)
	}
	if elapsed > 4*controlTime+20*time.Millisecond {
		t.Errorf("long category took %v, want at most four times %v", elapsed, controlTime)
	}
}

// TestPipenvLongHashArrayAllocation: a hash array of many numbers, in a path pin of a file with
// two sources, is read once and its results reused across the checks and the three listings, so
// the parse allocates at most eight times the file's size. Decoding the array again for each
// check and listing, with a failed string conversion per number, allocated about 800 times it.
func TestPipenvLongHashArrayAllocation(t *testing.T) {
	data := []byte(`{"_meta": {"hash": {}, "requires": {}, "pipfile-spec": 6, "sources": [` +
		`{"name": "a", "url": "https://a.example/simple"}, {"name": "b", "url": "https://b.example/simple"}]}, ` +
		`"default": {"a": {"version": "==1", "path": "./a", "hashes": [0` +
		strings.Repeat(",0", 200000) + `]}}}`)
	result, allocated := allocatedBy(parsePipenv, data)
	t.Logf("%d-byte file, %d bytes allocated", len(data), allocated)
	for name, listing := range map[string]*parseResult{"off": &result, "on": result.SearchAll,
		"unknown": result.SearchUnknown} {
		if listing == nil || len(listing.Entries) != 1 || listing.DroppedValues != 1 {
			t.Fatalf("%s: %+v, want one local row with one dropped value", name, listing)
		}
	}
	if limit := uint64(8 * len(data)); !raceEnabled && allocated > limit {
		t.Errorf("allocated %d bytes, want at most %d", allocated, limit)
	}
}

// TestPipenvEachStringMatchesDecoder: the token reader yields each string of a value, object names
// included, as Go's decoder reads it, an unpaired surrogate escape as U+FFFD, and accepts a
// repeated name and a number past float64's range.
func TestPipenvEachStringMatchesDecoder(t *testing.T) {
	for raw, want := range map[string]string{
		`"a\ud800b"`:                           "a�b",
		`"plain"`:                              "plain",
		` "spaced" `:                           "spaced",
		`[1e999, "x", {"k": "v", "k": ["é"]}]`: "x|k|v|k|é",
		`1e999`:                                "",
		`null`:                                 "",
	} {
		var got []string
		if !pipenvEachString([]byte(raw), func(text string) bool {
			got = append(got, text)
			return true
		}) {
			t.Errorf("%s: not read", raw)
		}
		if strings.Join(got, "|") != want {
			t.Errorf("%s: %q, want %q", raw, strings.Join(got, "|"), want)
		}
	}
}

// TestPipenvLongListAllocation: a long `extras` list, a long `hashes` list of strings, and a long
// `pip_args` list of numbers or strings, in an index pin of a file with two sources, are read
// without decoding them into slices of values for each check and listing, so the parse allocates
// at most eight times the file's size. Decoding
// them again for each check of each listing allocated about 600 and 470 times it.
func TestPipenvLongListAllocation(t *testing.T) {
	if raceEnabled {
		t.Skip("the race detector inflates allocation, so the run without it checks these")
	}
	head := `{"_meta": {"hash": {}, "requires": {}, "pipfile-spec": 6, "sources": [{"name": "a", "url": "https://a.example/simple"}, ` +
		`{"name": "b", "url": "https://b.example/simple"}]}, "default": {"demo": {"version": "==1.0", `
	for name, data := range map[string][]byte{
		"extras":           []byte(head + `"extras": [""` + strings.Repeat(`,""`, 2_600_000) + `]}}}`),
		"hashes":           []byte(head + `"hashes": ["a"` + strings.Repeat(`,"a"`, 1_950_000) + `]}}}`),
		"pip_args numbers": []byte(head + `"pip_args": [0` + strings.Repeat(`,0`, 3_800_000) + `]}}}`),
		"pip_args strings": []byte(head + `"pip_args": [""` + strings.Repeat(`,""`, 2_600_000) + `]}}}`),
	} {
		result, allocated := allocatedBy(parsePipenv, data)
		t.Logf("%s: %d-byte file, %d bytes allocated", name, len(data), allocated)
		if result.Malformed || len(result.Entries) != 1 {
			t.Fatalf("%s: %+v, want the package listed", name, result)
		}
		if limit := uint64(8 * len(data)); allocated > limit {
			t.Errorf("%s: allocated %d bytes, want at most %d", name, allocated, limit)
		}
	}
}

// TestPipenvPastCapAllocation: package entries past the record cap are checked against plette's
// package schema a token at a time, so each byte of them allocates at most eight bytes beyond what
// the same file cut at the record cap allocates. Decoding each entry into a map of its fields
// allocated about 40 bytes for each byte past the cap.
func TestPipenvPastCapAllocation(t *testing.T) {
	const size = 8 << 20
	lock := func(element func(int) string, count int) []byte {
		var built strings.Builder
		built.WriteString(`{"_meta": {"hash": {}, "requires": {}, "pipfile-spec": 6, "sources": []}, "default": {`)
		for index := 0; index < count && built.Len() < size; index++ {
			if index > 0 {
				built.WriteString(", ")
			}
			built.WriteString(element(index))
		}
		built.WriteString("}}")
		return []byte(built.String())
	}
	for name, testCase := range map[string]struct {
		element   func(int) string
		malformed bool
	}{
		"repeated unknown key": {func(int) string { return `"a": {"x": 0}` }, true},
		"distinct unknown key": {func(index int) string { return `"a` + strconv.Itoa(index) + `": {"x": 0}` }, true},
		"distinct valid": {func(index int) string {
			return `"a` + strconv.Itoa(index) + `": {"version": "", "editable": true, "extras": []}`
		}, false},
	} {
		control, controlAllocated := allocatedBy(parsePipenv, lock(testCase.element, maxRecordsPerFile))
		data := lock(testCase.element, size)
		result, allocated := allocatedBy(parsePipenv, data)
		past := len(data) - len(lock(testCase.element, maxRecordsPerFile))
		t.Logf("%s: %d bytes past the cap, %.1f MiB allocated, %.1f MiB cut at the cap", name, past,
			float64(allocated)/(1<<20), float64(controlAllocated)/(1<<20))
		if result.Malformed != testCase.malformed || control.Malformed != testCase.malformed {
			t.Errorf("%s: malformed %v, want %v", name, result.Malformed, testCase.malformed)
		}
		if limit := controlAllocated + uint64(8*past); !raceEnabled && allocated > limit {
			t.Errorf("%s: allocated %d bytes, want at most %d", name, allocated, limit)
		}
	}
}

// TestPipenvPastCapCategoryAllocation: a valid category past the record cap is checked and not
// noted, so 200,000 distinct valid categories past the cap allocate at most one byte for each
// byte past it beyond what one repeated category name of the same length allocates. Noting each
// as not refused kept a map entry for each, about six bytes for each byte past the cap.
func TestPipenvPastCapCategoryAllocation(t *testing.T) {
	lock := func(distinct bool) []byte {
		var built strings.Builder
		built.WriteString(`{"_meta": {"hash": {}, "requires": {}, "pipfile-spec": 6, "sources": []}`)
		for index := range maxRecordsPerFile + 200000 {
			name := index
			if !distinct && index >= maxRecordsPerFile {
				name = maxRecordsPerFile
			}
			built.WriteString(`, "c` + strconv.Itoa(1_000_000+name) + `": {}`)
		}
		built.WriteString("}")
		return []byte(built.String())
	}
	distinct, repeated := lock(true), lock(false)
	control, controlAllocated := allocatedBy(parsePipenv, repeated)
	result, allocated := allocatedBy(parsePipenv, distinct)
	past := 200000 * len(`, "c1000000": {}`)
	t.Logf("%.1f MiB allocated, %.1f MiB with one repeated name", float64(allocated)/(1<<20),
		float64(controlAllocated)/(1<<20))
	if result.Malformed || control.Malformed || !result.RecordCapReached {
		t.Errorf("result %+v, control malformed %v, want read with the record cap reached", result, control.Malformed)
	}
	if limit := controlAllocated + uint64(past); !raceEnabled && allocated > limit {
		t.Errorf("allocated %d bytes, want at most %d", allocated, limit)
	}
}

// TestPipenvVCSExtrasAllocation: a long `extras` list of a repository pin, or of a `file` with a
// `{vcs}+` prefix, in a file with two sources, is checked as PEP 508 names a token at a time for
// each listing, so the parse allocates at most eight times the file's size and the package keeps
// its host. Decoding the list into a slice of strings for each listing allocated about 70 times
// it (Sol).
func TestPipenvVCSExtrasAllocation(t *testing.T) {
	if raceEnabled {
		t.Skip("the race detector inflates allocation, so the run without it checks these")
	}
	head := `{"_meta": {"hash": {}, "requires": {}, "pipfile-spec": 6, "sources": [{"name": "a", "url": "https://a.example/simple"}, ` +
		`{"name": "b", "url": "https://b.example/simple"}]}, "default": {"demo": {"version": "==1", `
	extras := `"extras": ["a"` + strings.Repeat(`,"a"`, 1_000_000) + `]}}}`
	for name, data := range map[string][]byte{
		"git":         []byte(head + `"git": "https://github.com/o/r.git", ` + extras),
		"file prefix": []byte(head + `"file": "git+https://github.com/o/r.git", ` + extras),
	} {
		result, allocated := allocatedBy(parsePipenv, data)
		t.Logf("%s: %d-byte file, %d bytes allocated", name, len(data), allocated)
		if entry := byName(result)["demo@1"]; entry.Host != "github.com" || result.DroppedValues != 0 {
			t.Fatalf("%s: %+v, want demo from github.com with nothing dropped", name, result)
		}
		if limit := uint64(8 * len(data)); allocated > limit {
			t.Errorf("%s: allocated %d bytes, want at most %d", name, allocated, limit)
		}
	}
}

// TestPipenvNameList: an `extras` list of a repository is a list of PEP 508 names, escaped ones
// included.
func TestPipenvNameList(t *testing.T) {
	for raw, want := range map[string]bool{
		`[]`:               true,
		`["a", "b.c-d_e"]`: true,
		`["a"]`:            true,
		`["a", ""]`:        false,
		`["-a"]`:           false,
		`["a b"]`:          false,
		`["\ud800"]`:       false,
		`[1]`:              false,
		`"a"`:              false,
	} {
		if got := pipenvNameList([]byte(raw)); got != want {
			t.Errorf("%s: %v, want %v", raw, got, want)
		}
	}
}
