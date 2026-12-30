package tomlscan

import (
	"runtime"
	"runtime/debug"
	"strings"
	"testing"
)

// hiddenFromLimits returns a document whose second array element, 1 and three apostrophes, the
// decoder refuses on line 1, and which CheckLimits and EstimateDecodeBytes read as the start of a
// multi-line literal string running to the end, so the brackets, braces and dots of body are not
// counted, while the value and definition scans read it as a bare value and follow body as the
// next element.
func hiddenFromLimits(body string) []byte {
	return []byte("x = [1 1'''\n" + body + "'''\n")
}

// TestScansBoundNesting: the value and definition scans stop at MaxDepth, so a file that nests
// deeper than CheckLimits and EstimateDecodeBytes count, as they read the nesting as inside a
// string, does not exhaust the stack, and the decoder's refusal is reported, with LeapSeconds,
// as for uv.lock, and with RefuseYearZero, as for poetry.lock and the Pipfile.
func TestScansBoundNesting(t *testing.T) {
	defer debug.SetMaxStack(debug.SetMaxStack(16 << 20))
	data := hiddenFromLimits(strings.Repeat("[", 1<<20))
	if limit := CheckLimits(data, Options{}); limit != 0 {
		t.Fatalf("past the limit %d, want the nesting hidden from CheckLimits", limit)
	}
	if cost := EstimateDecodeBytes(data, MaxDecodeBytes); cost > MaxDecodeBytes {
		t.Fatalf("estimate %d, want the nesting hidden from EstimateDecodeBytes", cost)
	}
	for name, options := range map[string]Options{
		"value scan with leap seconds": {StrictOffsets: true, LeapSeconds: true},
		"value scan with year zero":    {StrictOffsets: true, RefuseYearZero: true},
		"definition scan":              {RefuseRedefinitions: true},
	} {
		if _, refusal, _ := Decode(data, options); refusal != (Refusal{Malformed: true, ErrorLine: 1}) {
			t.Errorf("%s: %+v, want malformed at line 1", name, refusal)
		}
	}
}

// TestDefinitionScanBoundsKeyParts: the definition scan stops at MaxKeyDots dots in a key and
// MaxValues key parts and inline tables in a file, so keys and inline tables CheckLimits does not
// count cost what MaxValues of them cost, under 64 MiB, which a key of a million parts or 750,000
// key parts and inline tables pass without those limits.
func TestDefinitionScanBoundsKeyParts(t *testing.T) {
	if raceEnabled {
		t.Skip("the race detector allocates for itself")
	}
	for name, data := range map[string][]byte{
		"key parts":     hiddenFromLimits("{a" + strings.Repeat(".a", 1<<20) + "=1}"),
		"inline tables": hiddenFromLimits("[" + strings.Repeat("{a=1,b={c=1}},", MaxValues) + "]"),
	} {
		runtime.GC()
		var before, after runtime.MemStats
		runtime.ReadMemStats(&before)
		_, refusal, _ := Decode(data, Options{RefuseRedefinitions: true})
		runtime.ReadMemStats(&after)
		if allocated := after.TotalAlloc - before.TotalAlloc; refusal != (Refusal{Malformed: true, ErrorLine: 1}) ||
			allocated > 64<<20 {
			t.Errorf("%s: %+v, allocated %d bytes, want malformed at line 1 within 64 MiB", name, refusal, allocated)
		}
	}
}
