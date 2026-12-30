package jsonscan

import (
	"reflect"
	"runtime"
	"strings"
	"testing"
)

// TestDeeperThan: the depth counts objects and arrays outside strings, a document at the limit
// passes and one past it does not, and each table's limit is a parameter: js_packages' 128 and
// nix_packages' 16 refuse past the limit, and php_packages passes 511 for json_decode's 512,
// which refuses 512 nested arrays.
func TestDeeperThan(t *testing.T) {
	nested := func(depth int) []byte {
		return []byte(strings.Repeat("[", depth) + strings.Repeat("]", depth))
	}
	for _, testCase := range []struct {
		name  string
		data  []byte
		limit int
		want  bool
	}{
		{"at the limit", nested(16), 16, false},
		{"past the limit", nested(17), 16, true},
		{"js at its limit", nested(128), 128, false},
		{"js past its limit", nested(129), 128, true},
		{"json_decode's 511", nested(511), 511, false},
		{"json_decode's 512", nested(512), 511, true},
		{"objects and arrays", []byte(`{"a":[{"b":[1]}]}`), 3, true},
		{"brackets in a string", []byte(`["[[[[", "\"[[[["]`), 1, false},
		{"an escaped backslash ends no string", []byte(`["\\", [[1]]]`), 2, true},
		{"unbalanced closers", []byte(`]]]][[`), 2, false},
	} {
		if got := DeeperThan(testCase.data, testCase.limit); got != testCase.want {
			t.Errorf("%s: %v, want %v", testCase.name, got, testCase.want)
		}
	}
}

// TestMembersWithEscapedKeys: a key written with escapes is decoded, so a key with an escaped
// quote keeps it, and a key that does not decode makes Members report false.
func TestMembersWithEscapedKeys(t *testing.T) {
	var keys []string
	ok := Members([]byte(`{"a\"b": 1, "p\u0061ckages": 2, "plain": 3}`), func(key string, _ []byte) bool {
		keys = append(keys, key)
		return true
	})
	if !ok || !reflect.DeepEqual(keys, []string{`a"b`, "packages", "plain"}) {
		t.Errorf("keys = %q, %v", keys, ok)
	}
	if Members([]byte(`{"\x": 1}`), func(string, []byte) bool { return true }) {
		t.Error("a key that does not decode: true, want false")
	}
}

// TestKey: a key with no escape is its own text, and invalid UTF-8 decodes to U+FFFD, as the
// decoder writes it.
func TestKey(t *testing.T) {
	for raw, want := range map[string]string{`"a"`: "a", `"ab"`: "ab", `"é"`: "é", "\"\xff\"": "�", `"\u00e9"`: "é"} {
		if got, ok := Key([]byte(raw)); !ok || got != want {
			t.Errorf("Key(%q) = %q, %v, want %q", raw, got, ok, want)
		}
	}
}

// TestKeySurrogates: a key with an unpaired UTF-16 surrogate escape is refused, as Go's decoder
// reads it as U+FFFD where JSON.parse keeps it apart from `"\ufffd"`, and a surrogate pair, an
// escaped backslash before `ud800` and U+FFFD itself are read. Members skips such a member, visits
// the others and reports false, also when visit stops it, and Member finds the member named
// U+FFFD whichever of the two comes last.
func TestKeySurrogates(t *testing.T) {
	for _, raw := range []string{`"\ud800"`, `"\udc00"`, `"a\uDBFF"`, `"\ud800\u0041"`, `"\ud800\ud800\udc00"`,
		`"\ud800x"`, `"\udfff\ud800"`, `"\u00e9\ud800\n"`} {
		if key, ok := Key([]byte(raw)); ok {
			t.Errorf("Key(%s) = %q, true, want refused", raw, key)
		}
	}
	for raw, want := range map[string]string{`"\ud83d\ude00"`: "\U0001F600", `"\uD83D\uDE00"`: "\U0001F600",
		`"\ufffd"`: "\ufffd", `"\\ud800"`: `\ud800`, `"\u00e9\ud800\udc00"`: "\u00e9\U00010000"} {
		if got, ok := Key([]byte(raw)); !ok || got != want {
			t.Errorf("Key(%s) = %q, %v, want %q", raw, got, ok, want)
		}
	}
	for _, data := range []string{`{"\ufffd": 1, "\ud800": 2, "a": 3}`, `{"\ud800": 2, "\ufffd": 1, "a": 3}`} {
		var keys []string
		if Members([]byte(data), func(key string, _ []byte) bool {
			keys = append(keys, key)
			return true
		}) || !reflect.DeepEqual(keys, []string{"\ufffd", "a"}) {
			t.Errorf("%s: keys %q, want U+FFFD and a, and false", data, keys)
		}
		if Members([]byte(data), func(key string, _ []byte) bool { return key != "a" }) {
			t.Errorf("%s: true after a stop, want false", data)
		}
		if got := string(Member([]byte(data), "\ufffd")); got != "1" {
			t.Errorf("%s: Member(U+FFFD) = %q, want 1", data, got)
		}
	}
}

// TestMembersValues: each value is a slice of the document, whatever its kind, visit stops the
// walk, and a document that is not an object is not read.
func TestMembersValues(t *testing.T) {
	data := []byte(` { "s" : "x,}" , "n": -1.5e3, "o": {"a": [1, "]"]}, "l": [ ], "t": true, "z": null } `)
	var values []string
	if !Members(data, func(_ string, value []byte) bool {
		values = append(values, string(value))
		return true
	}) {
		t.Fatal("not read")
	}
	want := []string{`"x,}"`, "-1.5e3", `{"a": [1, "]"]}`, "[ ]", "true", "null"}
	if !reflect.DeepEqual(values, want) {
		t.Errorf("values = %q, want %q", values, want)
	}
	visited := 0
	Members(data, func(string, []byte) bool {
		visited++
		return false
	})
	if visited != 1 {
		t.Errorf("visited %d after a stop, want 1", visited)
	}
	for _, document := range []string{`[1]`, `"x"`, ``, `  `} {
		if Members([]byte(document), func(string, []byte) bool { return true }) {
			t.Errorf("Members(%q) = true, want false", document)
		}
	}
}

// TestElements: each element is a slice of the document, visit stops the walk, and a document
// that is not an array is not read.
func TestElements(t *testing.T) {
	var elements []string
	if !Elements([]byte(`[1, "a,]", {"b": [2]}, [], null]`), func(element []byte) bool {
		elements = append(elements, string(element))
		return true
	}) {
		t.Fatal("not read")
	}
	if want := []string{"1", `"a,]"`, `{"b": [2]}`, "[]", "null"}; !reflect.DeepEqual(elements, want) {
		t.Errorf("elements = %q, want %q", elements, want)
	}
	if Elements([]byte(`{"a": 1}`), func([]byte) bool { return true }) {
		t.Error("an object: true, want false")
	}
}

// TestMember: the last of a repeated key is returned, and a missing key is nil, which Null reads
// as absent.
func TestMember(t *testing.T) {
	data := []byte(`{"a": 1, "b": null, "a": "last"}`)
	if got := string(Member(data, "a")); got != `"last"` {
		t.Errorf("a = %q, want the last value", got)
	}
	if !Null(Member(data, "b")) || !Null(Member(data, "c")) || Null(Member(data, "a")) {
		t.Error("Null: want true for null and absent, false for a value")
	}
}

// TestManyMembersAreReadWithoutADecoder: an object of a million members with plain keys is read
// without decoding each key.
func TestManyMembersAreReadWithoutADecoder(t *testing.T) {
	if raceEnabled {
		t.Skip("the race detector inflates allocation")
	}
	data := []byte(`{"x":0` + strings.Repeat(`,"x":0`, 1<<20) + `}`)
	runtime.GC()
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	count := 0
	Members(data, func(string, []byte) bool {
		count++
		return true
	})
	runtime.ReadMemStats(&after)
	if allocated := after.TotalAlloc - before.TotalAlloc; count != 1<<20+1 || allocated > 4<<20 {
		t.Errorf("%d members, allocated %d bytes, want %d within 4 MiB", count, allocated, 1<<20+1)
	}
}
