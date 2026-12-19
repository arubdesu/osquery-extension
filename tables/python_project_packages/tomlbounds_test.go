package python_project_packages

import (
	"runtime"
	"runtime/debug"
	"strings"
	"testing"

	"github.com/macadmins/osquery-extension/pkg/tomlscan"
)

// hiddenFromLimits returns a document whose second array element, 1 and three apostrophes, the
// decoder refuses on line 1, and which tomlscan.CheckLimits and tomlscan.EstimateDecodeBytes read as the start of a
// multi-line literal string running to the end, so the brackets of body are not counted, while
// the value scan reads it as a bare value and follows body as the next element.
func hiddenFromLimits(body string) []byte {
	return []byte("x = [1 1'''\n" + body + "'''\n")
}

// TestDatetimeScanBoundsNesting: tomlscan's value scan stops at tomlscan.MaxDepth, so a file that nests deeper
// than tomlscan.CheckLimits counts, as it reads the nesting as inside a string, does not exhaust the stack,
// and the decoder's refusal is reported, with uv.lock's leap seconds and without them.
func TestDatetimeScanBoundsNesting(t *testing.T) {
	defer debug.SetMaxStack(debug.SetMaxStack(16 << 20))
	data := hiddenFromLimits(strings.Repeat("[", 1<<20))
	if limit := tomlscan.CheckLimits(data, tomlscan.Options{}); limit != 0 {
		t.Fatalf("past the limit %d, want the nesting hidden from tomlscan.CheckLimits", limit)
	}
	if cost := tomlscan.EstimateDecodeBytes(data, tomlscan.MaxDecodeBytes); cost > tomlscan.MaxDecodeBytes {
		t.Fatalf("estimate %d, want the nesting hidden from tomlscan.EstimateDecodeBytes", cost)
	}
	for name, options := range map[string]tomlscan.Options{"uv.lock": uvTOML, "poetry.lock": pythonTOML} {
		if _, _, result, ok := decodeTOMLKeys(data, options); ok || !result.Malformed ||
			result.ErrorLine != 1 || result.TooManyValues {
			t.Errorf("%s: %+v, want malformed at line 1", name, result)
		}
	}
}

// TestLeapSecondCopyIsCharged: decoding a uv.lock with a leap second and a long comment allocates
// at most the decode estimate plus what the copies are charged: one file size for the copy, and a
// second when a leading byte order mark is put back in front of it.
func TestLeapSecondCopyIsCharged(t *testing.T) {
	if raceEnabled {
		t.Skip("the race detector inflates allocation, so the run without it checks these")
	}
	body := "version = 1\nrevision = 3\nrequires-python = \">=3.9\"\nstamp = 1979-05-27T07:32:60Z\n#" +
		strings.Repeat("x", 4<<20) + "\n\n" + uvRecord(0) + uvRecord(1) + uvRecord(2)
	for _, testCase := range []struct {
		name   string
		prefix []byte
		copies int
	}{{"no mark", nil, 1}, {"byte order mark", utf8BOM, 2}} {
		data := append(append([]byte{}, testCase.prefix...), body...)
		charged := uint64(tomlscan.EstimateDecodeBytes([]byte(body), tomlscan.MaxDecodeBytes) + testCase.copies*len(data))
		runtime.GC()
		var before, after runtime.MemStats
		runtime.ReadMemStats(&before)
		document, _, result, ok := decodeTOMLKeys(data, uvTOML)
		runtime.ReadMemStats(&after)
		allocated := after.TotalAlloc - before.TotalAlloc
		if !ok || len(document["package"].([]map[string]any)) != 3 || allocated > charged {
			t.Errorf("%s: %+v, %d bytes allocated, want decoded within the %d charged",
				testCase.name, result, allocated, charged)
		}
	}
}
