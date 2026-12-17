package python_project_packages

import (
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"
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
		return len(data) <= maxLockfileSize && tomlLimits(data) == 0 &&
			tomlDecodeBytes(data) <= maxTOMLDecodeBytes
	}
	low, high := 1, maxTOMLValues
	for low < high {
		middle := (low + high + 1) / 2
		if fits(document(middle)) {
			low = middle
		} else {
			high = middle - 1
		}
	}
	data := document(low)
	estimate := tomlDecodeBytes(data)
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
	for name, data := range map[string][]byte{
		"many wheels":    lock(short, wheels(short, 10000)...),
		"one long wheel": lock(long, wheels(long, 1)...),
		"many hyphens":   lock("1.0", "a"+strings.Repeat("-", 4<<20)+".whl"),
	} {
		estimate := tomlDecodeBytes(data)
		if tomlLimits(data) != 0 || estimate > maxTOMLDecodeBytes {
			t.Fatalf("%s: past a limit, want one that is decoded", name)
		}
		result, allocated := allocatedBy(parseUV, data)
		t.Logf("%s: %d MiB estimated, %d MiB allocated", name, estimate>>20, allocated>>20)
		if len(result.Entries) != 0 || allocated > 2*uint64(estimate) {
			t.Errorf("%s: %d entries, %d bytes allocated, want none listed and at most %d",
				name, len(result.Entries), allocated, 2*estimate)
		}
	}
}
