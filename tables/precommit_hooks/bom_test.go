package precommit_hooks

import (
	"strings"
	"testing"
	"time"
)

// mark is a byte order mark, written as bytes because Go source cannot contain one.
const mark = "\xef\xbb\xbf"

// markedHook is a configuration with one remote hook, a, whose mapping is indented by four.
const markedHook = "repos:\n- repo: https://example.com/a\n  rev: v1\n  hooks:\n  - id: a\n"

// placeholderComment is a comment line with a mark and every character from U+E000 to U+FFFD and
// from U+0800 to U+0965, which made the round 15 reader pick U+0966 as its placeholder and turn an
// escaped U+0966 back into a mark.
func placeholderComment() string {
	var comment strings.Builder
	comment.WriteString("# " + mark)
	for _, span := range [...][2]rune{{0xE000, 0xFFFD}, {0x0800, 0x0965}} {
		for char := span[0]; char <= span[1]; char++ {
			if char != 0xFEFF && char != 0x2028 && char != 0x2029 {
				comment.WriteRune(char)
			}
		}
	}
	return comment.String() + "\n"
}

// TestByteOrderMarks: a single byte order mark at the very start is dropped, as libyaml's reader
// drops it, and any other mark makes the file list nothing with its count and the line of the
// first, never refused, whatever libyaml would make of it. The round 16 review inputs are here:
// none of them lists a hook or is refused.
func TestByteOrderMarks(t *testing.T) {
	if result := parseConfig([]byte(mark + markedHook)); result.Malformed ||
		result.ByteOrderMarks != 0 || len(result.Entries) != 1 || result.Entries[0].HookID != "a" {
		t.Errorf("leading mark: result %+v, want hook a listed", result)
	}
	grok := "repos:\n  - repo: https://example.com/a\n    rev: v1\n    hooks:\n      - id: a\n"
	type want struct{ count, line int }
	cases := map[string]struct {
		data string
		want want
	}{
		"two leading":            {mark + mark + markedHook, want{1, 1}},
		"after a document start": {"---\n" + mark + grok, want{1, 2}},
		"after an LS":            {"---\u2028" + mark + grok, want{1, 2}},
		"after a NEL":            {"---\u0085" + mark + grok, want{1, 2}},
		"after a CR LF":          {"---\r\n" + mark + grok, want{1, 2}},
		"after a comment":        {"# c\n" + mark + markedHook, want{1, 2}},
		"after a space":          {"---\n " + mark + "repos:\n" + grok[len("repos:\n"):], want{1, 2}},
		"mid-line":               {markedHook + "    args: [x" + mark + "y]\n", want{1, 6}},
		"quoted, twice":          {markedHook + "    args: ['x\n" + mark + "\n" + mark + "y', b]\n", want{2, 7}},
		"block scalar line":      {markedHook + "    description: |\n      d\n" + mark + "      e\n", want{1, 8}},
		"dash after plain":       {markedHook + "    name: foo\n" + mark + "      -\n", want{1, 7}},
		"comment closing flow":   {markedHook + "    x: [a\n" + mark + "#]\n", want{1, 7}},
		"comment after anchor":   {markedHook + "    name: &x\n" + mark + "# comment\n      \"foo\"\n", want{1, 7}},
		"escaped digit":          {placeholderComment() + "x: !!int \"\\u0966\"\n" + markedHook, want{1, 1}},
		"later key indented":     {"repos: []\n" + mark + "x: 1\n", want{1, 2}},
	}
	for name, test := range cases {
		result := parseConfig([]byte(test.data))
		if result.Malformed || len(result.Entries) != 0 || result.ByteOrderMarks != test.want.count ||
			result.ByteOrderMarkLine != test.want.line {
			t.Errorf("%s: result %+v, want %d marks from line %d and nothing listed", name, result,
				test.want.count, test.want.line)
		}
	}
	// Without the mark, the escaped digit file loads, as pre-commit loads it.
	clean := strings.Replace(cases["escaped digit"].data, mark, "", 1)
	if result := parseConfig([]byte(clean)); result.Malformed || len(result.Entries) != 1 {
		t.Errorf("escaped digit without a mark: result %+v, want hook a listed", result)
	}
}

// TestMidLineMarkIsCounted: yaml.v3 3.0.1 misreads the line after a byte order mark that its read
// buffer starts with, which a mark 509 characters into a line puts there. Such a mark never reaches
// yaml.v3: the file lists nothing and is counted.
func TestMidLineMarkIsCounted(t *testing.T) {
	for length := 500; length < 520; length++ {
		data := "x: " + strings.Repeat("a", length) + mark + "b\n" + markedHook
		result := parseConfig([]byte(data))
		if result.Malformed || len(result.Entries) != 0 || result.ByteOrderMarks != 1 ||
			result.ByteOrderMarkLine != 1 {
			t.Errorf("mark after %d bytes: result %+v, want one counted mark", length, result)
		}
	}
}

// TestManyMarksAreLinear: the round 16 performance input, a long flow plain scalar followed by
// thousands of lines that start with a mark, is counted in one pass over the file.
func TestManyMarksAreLinear(t *testing.T) {
	data := "[&a" + strings.Repeat(" ", 65000) + "x\n" + strings.Repeat(mark+"\n", 15500) + "]\n"
	start := time.Now()
	result := parseConfig([]byte(data))
	if elapsed := time.Since(start); elapsed > time.Second {
		t.Errorf("parseConfig took %s", elapsed)
	}
	if result.Malformed || result.ByteOrderMarks != 15500 || result.ByteOrderMarkLine != 2 {
		t.Errorf("result %+v, want 15500 marks from line 2", result)
	}
}
