package precommit_hooks

import (
	"runtime"
	"strings"
	"testing"
)

// maxBytesPerInputByte bounds what a parse allocates for each byte of the file. yaml.v3 builds a
// node for every scalar, and a flow sequence of one-letter items, the densest document a file can
// be, measures about 127.
const maxBytesPerInputByte = 160

// dense fills the file size cap with item between prefix and suffix, the last item written
// without its separator, so the document is complete at the cap.
func dense(prefix, item, last, suffix string) string {
	count := (maxConfigFileSize - len(prefix) - len(last) - len(suffix)) / len(item)
	return prefix + strings.Repeat(item, count) + last + suffix
}

// TestParseAllocationIsBounded: the densest documents a file under the size cap can be, and a
// file that names one large mapping through many aliases, allocate within the bound, so the
// memory a crafted configuration costs is proportional to its bytes. Each document is parsed to
// the outcome it is built for, so no measurement stops at a syntax error.
func TestParseAllocationIsBounded(t *testing.T) {
	if raceEnabled {
		t.Skip("the race detector inflates allocation")
	}
	listed := func(result configResult) bool { return !result.Malformed && !result.Truncated }
	for name, testCase := range map[string]struct {
		data    string
		outcome func(configResult) bool
	}{
		"flow sequence":  {dense("x: [", "a,", "a", "]\nrepos: []\n"), listed},
		"block sequence": {dense("x:\n", "- a\n", "", "repos: []\n"), listed},
		"hooks": {dense("repos:\n- repo: https://example.com/a\n  rev: v1\n  hooks:\n",
			"  - id: a\n", "", ""), func(result configResult) bool {
			return result.Truncated && len(result.Entries) == maxEntriesPerFile
		}},
		"flow mapping": {dense("x: {", "a: b,", "a: b", "}\nrepos: []\n"), listed},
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
		if limit := uint64(len(input)) * maxBytesPerInputByte; allocated > limit {
			t.Errorf("%s: %d bytes allocated for %d bytes read, over %d", name, allocated,
				len(input), limit)
		}
	}
}
