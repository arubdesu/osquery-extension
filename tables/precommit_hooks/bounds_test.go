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

// TestParseAllocationIsBounded: the densest documents a file under the size cap can be, and a
// file that names one large mapping through many aliases, allocate within the bound, so the
// memory a crafted configuration costs is proportional to its bytes.
func TestParseAllocationIsBounded(t *testing.T) {
	if raceEnabled {
		t.Skip("the race detector inflates allocation")
	}
	for name, data := range map[string]string{
		"flow sequence":  "repos: [" + strings.Repeat("a,", maxConfigFileSize/2) + "a]\n",
		"block sequence": "repos:\n" + strings.Repeat("- a\n", maxConfigFileSize/4),
		"hooks": "repos:\n- repo: https://example.com/a\n  rev: v1\n  hooks:\n" +
			strings.Repeat("  - id: a\n", maxConfigFileSize/10),
		"flow mapping": "x: {" + strings.Repeat("a: b,", maxConfigFileSize/5) + "a: b}\nrepos: []\n",
		"aliases":      aliasBomb(),
	} {
		data = data[:min(len(data), maxConfigFileSize)]
		input := []byte(data)
		var before, after runtime.MemStats
		runtime.GC()
		runtime.ReadMemStats(&before)
		parseConfig(input)
		runtime.ReadMemStats(&after)
		allocated := after.TotalAlloc - before.TotalAlloc
		if limit := uint64(len(data)) * maxBytesPerInputByte; allocated > limit {
			t.Errorf("%s: %d bytes allocated for %d bytes read, over %d", name, allocated,
				len(data), limit)
		}
	}
}
