package python_project_packages

import (
	"runtime/debug"
	"strings"
	"testing"
)

// hiddenFromLimits returns a document whose second array element, 1 and three apostrophes, the
// decoder refuses on line 1, and which tomlLimits and tomlDecodeBytes read as the start of a
// multi-line literal string running to the end, so the brackets of body are not counted, while
// tomlDatetimes reads it as a bare value and follows body as the next element.
func hiddenFromLimits(body string) []byte {
	return []byte("x = [1 1'''\n" + body + "'''\n")
}

// TestDatetimeScanBoundsNesting: tomlDatetimes stops at maxTOMLDepth, so a file that nests deeper
// than tomlLimits counts, as it reads the nesting as inside a string, does not exhaust the stack,
// and the decoder's refusal is reported, with uv.lock's leap seconds and without them.
func TestDatetimeScanBoundsNesting(t *testing.T) {
	defer debug.SetMaxStack(debug.SetMaxStack(16 << 20))
	data := hiddenFromLimits(strings.Repeat("[", 1<<20))
	if limit := tomlLimits(data); limit != 0 {
		t.Fatalf("past the limit %d, want the nesting hidden from tomlLimits", limit)
	}
	if cost := tomlDecodeBytes(data); cost > maxTOMLDecodeBytes {
		t.Fatalf("estimate %d, want the nesting hidden from tomlDecodeBytes", cost)
	}
	for _, leapSeconds := range []bool{true, false} {
		if _, _, result, ok := decodeTOMLKeys(data, leapSeconds); ok || !result.Malformed ||
			result.ErrorLine != 1 || result.TooManyValues {
			t.Errorf("leap seconds %t: %+v, want malformed at line 1", leapSeconds, result)
		}
	}
}
