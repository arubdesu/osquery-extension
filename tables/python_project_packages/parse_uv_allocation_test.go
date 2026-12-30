package python_project_packages

import (
	"math"
	"math/rand/v2"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/macadmins/osquery-extension/pkg/tomlscan"
)

// uvRecord is a registry package record as uv writes it, with dependencies on the two packages
// before it, one behind a marker, an sdist and two wheels, each with a hash, size and upload time.
func uvRecord(index int) string {
	name := "package-" + strconv.Itoa(index)
	file := "https://files.pythonhosted.org/packages/ab/cd/" + strings.ReplaceAll(name, "-", "_") + "-1.0.0"
	artifact := `hash = "` + wheelHash + `", size = 123456, upload-time = "2025-01-01T00:00:00.000Z" }`
	var built strings.Builder
	built.WriteString("[[package]]\nname = \"" + name + "\"\nversion = \"1.0.0\"\n" +
		"source = { registry = \"https://pypi.org/simple\" }\n")
	if index >= 2 {
		built.WriteString("dependencies = [\n    { name = \"package-" + strconv.Itoa(index-1) + "\" },\n" +
			"    { name = \"package-" + strconv.Itoa(index-2) + "\", marker = \"sys_platform == 'win32'\" },\n]\n")
	}
	built.WriteString("sdist = { url = \"" + file + ".tar.gz\", " + artifact + "\n" +
		"wheels = [\n    { url = \"" + file + "-py3-none-any.whl\", " + artifact + ",\n" +
		"    { url = \"" + file + "-cp313-cp313-win_amd64.whl\", " + artifact + ",\n]\n\n")
	return built.String()
}

// TestUVDecodeAndParseAllocation: a uv.lock of package records as uv writes them, as many as the
// pre-scan limits, the decode estimate and the lock file size allow, is decoded and parsed, every
// package listed, with decoding and parsing together allocating at most the decode estimate and
// the cap. apache/airflow's uv.lock allocates about 52 MiB to decode and about 73 MiB to decode
// and parse, about 60% of its 120 MiB estimate.
func TestUVDecodeAndParseAllocation(t *testing.T) {
	if raceEnabled {
		t.Skip("the race detector inflates allocation, so the run without it checks these")
	}
	header := "version = 1\nrevision = 3\nrequires-python = \">=3.9\"\n\n"
	document := func(count int) []byte {
		var built strings.Builder
		built.WriteString(header)
		for index := range count {
			built.WriteString(uvRecord(index))
		}
		return []byte(built.String())
	}
	fits := func(data []byte) bool {
		return len(data) <= maxLockfileSize && tomlscan.CheckLimits(data, tomlscan.Options{}) == 0 &&
			tomlscan.EstimateDecodeBytes(data, tomlscan.MaxDecodeBytes) <= tomlscan.MaxDecodeBytes
	}
	low, high := 1, tomlscan.MaxValues
	for low < high {
		middle := (low + high + 1) / 2
		if fits(document(middle)) {
			low = middle
		} else {
			high = middle - 1
		}
	}
	data := document(low)
	estimate := tomlscan.EstimateDecodeBytes(data, tomlscan.MaxDecodeBytes)
	start := time.Now()
	result, allocated := allocatedBy(parseUV, data)
	t.Logf("%d packages, %d bytes, estimated %.1f MiB, %.1f MiB allocated, %v", low, len(data),
		float64(estimate)/(1<<20), float64(allocated)/(1<<20), time.Since(start))
	if result.TooManyValues || result.Malformed || result.Unsupported || len(result.Entries) != low {
		t.Errorf("%d entries, %+v, want all %d packages listed", len(result.Entries), result, low)
	}
	if allocated > uint64(estimate) || allocated > maxDecodeAllocation {
		t.Errorf("allocated %d bytes, want at most the estimate %d and %d", allocated, estimate,
			maxDecodeAllocation)
	}
}

// uvOutcome is what parseUV gives for an allocation fixture, so each fixture is checked to reach
// the code it measures. refused is any other refusal, which lists nothing, as a fixture that
// lists nothing does.
type uvOutcome struct {
	malformed, refused       bool
	entries, dropped, values int
}

// outcome is result's uvOutcome.
func outcome(result parseResult) uvOutcome {
	return uvOutcome{result.Malformed,
		result.Unsupported || result.TooManyValues || result.NumberUnreadable ||
			result.FormUnmodeled || result.Misread,
		len(result.Entries), result.Dropped, result.DroppedValues}
}

// TestUVLongVersionAllocation: a long version, in a package and in many wheel file names, and a
// wheel file name of many `-`, are read a part at a time, so reading them allocates at most twice
// the decode estimate. Splitting them into slices, and reading a wheel's filename twice,
// allocated seven to nine times the estimate.
func TestUVLongVersionAllocation(t *testing.T) {
	if raceEnabled {
		t.Skip("the race detector inflates allocation, so the run without it checks these")
	}
	lock := func(version string, filenames ...string) []byte {
		var built strings.Builder
		built.WriteString("version = 1\nrequires-python = \">=3.9\"\n\n[[package]]\nname = \"a\"\n" +
			"version = \"" + version + "\"\nsource = { registry = \"https://pypi.org/simple\" }\nwheels = [\n")
		for _, filename := range filenames {
			built.WriteString("{ filename = \"" + filename + "\" },\n")
		}
		built.WriteString("]\n")
		return []byte(built.String())
	}
	wheels := func(version string, count int) []string {
		return slices.Repeat([]string{"a-" + version + "-py3-none-any.whl"}, count)
	}
	short, long := "1."+strings.Repeat("0.", 380)+"1", "1."+strings.Repeat("0.", 500000)+"1"
	// The long versions are past the version length this table reports, so the pin is dropped,
	// and a wheel file name of hyphens is one uv refuses.
	for name, testCase := range map[string]struct {
		data []byte
		want uvOutcome
	}{
		"many wheels":    {lock(short, wheels(short, 10000)...), uvOutcome{dropped: 1}},
		"one long wheel": {lock(long, wheels(long, 1)...), uvOutcome{dropped: 1}},
		"many hyphens":   {lock("1.0", "a"+strings.Repeat("-", 4<<20)+".whl"), uvOutcome{malformed: true}},
	} {
		data := testCase.data
		estimate := tomlscan.EstimateDecodeBytes(data, tomlscan.MaxDecodeBytes)
		if tomlscan.CheckLimits(data, tomlscan.Options{}) != 0 || estimate > tomlscan.MaxDecodeBytes {
			t.Fatalf("%s: past a limit, want one that is decoded", name)
		}
		result, allocated := allocatedBy(parseUV, data)
		t.Logf("%s: %d MiB estimated, %d MiB allocated", name, estimate>>20, allocated>>20)
		if got := outcome(result); got != testCase.want || allocated > 2*uint64(estimate) {
			t.Errorf("%s: %+v, %d bytes allocated, want %+v and at most %d",
				name, got, allocated, testCase.want, 2*estimate)
		}
	}
}

// TestUVLongLocalAndPathAllocation: a local version label of many letter segments, and a
// `directory` of many parts, are read a part at a time, so each allocates at most twice the decode
// estimate. A failed number conversion per letter segment, and splitting the path into one slice
// and appending its parts to another, allocated about eleven and six times the estimate.
func TestUVLongLocalAndPathAllocation(t *testing.T) {
	if raceEnabled {
		t.Skip("the race detector inflates allocation, so the run without it checks these")
	}
	// The long version is dropped, and the long directory is listed without its location.
	for name, testCase := range map[string]struct {
		data []byte
		want uvOutcome
	}{
		"local label": {[]byte("version = 1\nrequires-python = \">=3.9\"\n\n[[package]]\nname = \"a\"\n" +
			"version = \"1+" + strings.Repeat("a.", 3<<20) + "a\"\nsource = { registry = \"https://pypi.org/simple\" }\n"),
			uvOutcome{dropped: 1}},
		"directory": {[]byte("version = 1\nrequires-python = \">=3.9\"\n\n[[package]]\nname = \"a\"\n" +
			"version = \"1.0\"\nsource = { directory = \"" + strings.Repeat("a/", 3<<20) + "a\" }\n"),
			uvOutcome{entries: 1, values: 1}},
	} {
		data := testCase.data
		estimate := tomlscan.EstimateDecodeBytes(data, tomlscan.MaxDecodeBytes)
		if tomlscan.CheckLimits(data, tomlscan.Options{}) != 0 || estimate > tomlscan.MaxDecodeBytes || len(data) > maxLockfileSize {
			t.Fatalf("%s: past a limit, want one that is decoded", name)
		}
		result, allocated := allocatedBy(parseUV, data)
		t.Logf("%s: %d entries, %d bytes estimated, %d bytes allocated", name, len(result.Entries), estimate, allocated)
		if got := outcome(result); got != testCase.want || allocated > 2*uint64(estimate) {
			t.Errorf("%s: %+v, %d bytes allocated, want %+v and at most %d", name, got, allocated,
				testCase.want, 2*estimate)
		}
	}
}

// TestUVInheritedVersionPerEdge: a dependency that leaves out the version of the one package of
// its name inherits the package's interned version, so each edge costs what its own text costs.
// Doubling the edges to a git package with a 128 KiB version, each naming its git host in
// another spelling, adds at most 4 MiB. Rebuilding two keys with the whole version for each edge
// added about 36 MiB.
func TestUVInheritedVersionPerEdge(t *testing.T) {
	if raceEnabled {
		t.Skip("the race detector inflates allocation, so the run without it checks these")
	}
	lock := func(edges int) []byte {
		var built strings.Builder
		built.WriteString("version = 1\nrequires-python = \">=3.9\"\n\n[[package]]\nname = \"a\"\n" +
			"version = \"1+" + strings.Repeat("b", 128<<10) + "\"\n" +
			"source = { git = \"https://github.com/o/r#" + uvCommit40 + "\" }\n\n" +
			"[[package]]\nname = \"root\"\nversion = \"0\"\nsource = { virtual = \".\" }\ndependencies = [\n")
		for index := range edges {
			built.WriteString("{ name = \"a\", extra = [\"e" + strconv.Itoa(index) +
				"\"], source = { git = \"https://GITHUB.com/o/r#" + uvCommit40 + "\" } },\n")
		}
		built.WriteString("]\n")
		return []byte(built.String())
	}
	fewer, fewerAllocated := allocatedBy(parseUV, lock(128))
	more, moreAllocated := allocatedBy(parseUV, lock(256))
	t.Logf("128 edges %d bytes, 256 edges %d bytes", fewerAllocated, moreAllocated)
	for _, result := range []parseResult{fewer, more} {
		if result.Malformed || len(result.Entries) != 0 || result.Dropped != 1 {
			t.Fatalf("%+v, want the oversized pin dropped and nothing listed", result)
		}
	}
	if moreAllocated > fewerAllocated+4<<20 {
		t.Errorf("128 more edges allocated %d more bytes, want at most 4 MiB",
			moreAllocated-fewerAllocated)
	}
}

// TestUVLongSpecifierListAllocation: a `requires-python` of millions of specifiers, and a
// `requires-dist` string with millions of commas or `::` separators, are read a part at a time with
// one version match per specifier and no number conversion for an absent part, so each allocates
// at most twice the decode estimate. A failed conversion for each absent part, a second match per
// specifier and splitting into slices allocated up to 49 times the estimate.
func TestUVLongSpecifierListAllocation(t *testing.T) {
	if raceEnabled {
		t.Skip("the race detector inflates allocation, so the run without it checks these")
	}
	metadata := func(requirement string) []byte {
		return []byte("version = 1\nrequires-python = \">=3.9\"\n\n[manifest]\n\n[[manifest.dependency-metadata]]\n" +
			"name = \"b\"\nrequires-dist = [\"" + requirement + "\"]\n")
	}
	// The specifiers are ones uv reads, and the commas and the separators are refused.
	for name, testCase := range map[string]struct {
		data      []byte
		malformed bool
	}{
		"requires-python": {[]byte("version = 1\nrequires-python = \">=1" + strings.Repeat(",>=1", 1_900_000) + "\"\n"), false},
		"commas":          {metadata("b>=1" + strings.Repeat(",", 7_000_000)), true},
		"separators":      {metadata("b; '" + strings.Repeat("::", 3_500_000) + "' in variant_features"), true},
	} {
		data := testCase.data
		estimate := tomlscan.EstimateDecodeBytes(data, tomlscan.MaxDecodeBytes)
		if tomlscan.CheckLimits(data, tomlscan.Options{}) != 0 || estimate > tomlscan.MaxDecodeBytes || len(data) > maxLockfileSize {
			t.Fatalf("%s: past a limit, want one that is decoded", name)
		}
		result, allocated := allocatedBy(parseUV, data)
		t.Logf("%s: %d MiB estimated, %d MiB allocated, malformed %v", name, estimate>>20, allocated>>20,
			result.Malformed)
		if want := (uvOutcome{malformed: testCase.malformed}); outcome(result) != want ||
			allocated > 2*uint64(estimate) {
			t.Errorf("%s: %+v, %d bytes allocated, want %+v and at most %d", name, outcome(result),
				allocated, want, 2*estimate)
		}
	}
}

// TestUVVersionPartsWithoutSubmatches: uvRelease and uvVersionNumbers give what versionPartsRe's
// submatches give for random versions it matches.
func TestUVVersionPartsWithoutSubmatches(t *testing.T) {
	pieces := []string{"v", "V", "1", "0", "18446744073709551615", "18446744073709551614", "99999999999999999999",
		"!", ".", "-", "_", "a", "RC", "post", "r", "dev", "+", "x"}
	random := rand.New(rand.NewPCG(3, 4))
	fits := func(digits string) bool {
		number, err := strconv.ParseUint(digits, 10, 64)
		return digits == "" || (err == nil && number != math.MaxUint64)
	}
	matched := 0
	for range 300000 {
		var built strings.Builder
		for range 1 + random.IntN(7) {
			built.WriteString(pieces[random.IntN(len(pieces))])
		}
		version := built.String()
		parts := versionPartsRe.FindStringSubmatch(version)
		if parts == nil {
			continue
		}
		matched++
		want := fits(parts[1]) && fits(parts[4]) && fits(parts[5]) && fits(parts[7]) && fits(parts[9])
		for digits := range strings.SplitSeq(parts[2], ".") {
			want = want && fits(digits)
		}
		if got := uvVersionNumbers(version); got != want || uvRelease(version) != parts[2] {
			t.Fatalf("%q: numbers %v release %q, want %v %q", version, got, uvRelease(version), want, parts[2])
		}
	}
	if matched < 1000 {
		t.Fatalf("%d versions matched, want more", matched)
	}
}
