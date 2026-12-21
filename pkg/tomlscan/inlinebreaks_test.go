package tomlscan

import (
	"strings"
	"testing"
)

// TestInlineEqualsBreak: the scan finds a line end or comment beside an inline table's `=` only
// inside an inline table, after a key part or `=`, and only when `=` or a value comes after it. A
// line end after `{` or `,`, after a value, in an array inside an inline table, in a string or a
// comment, or beside `=` outside an inline table is not one, and a line end after a dot or before
// one stops the scan. A file nested past inlineFrames has the offset of the bracket past it.
func TestInlineEqualsBreak(t *testing.T) {
	for name, testCase := range map[string]struct {
		document string
		want     int
	}{
		"after a key":                 {"x = { a\n= 1 }", 7},
		"after a key, spaces":         {"x = { a  \t# c\n = 1 }", 10},
		"after =":                     {"x = { a =\n1 }", 8},
		"after =, a comment":          {"x = { a =  # c\n\"1\" }", 8},
		"after a quoted key":          {"x = { 'a'\r\n= 1 }", 9},
		"after a dotted key":          {"x = { a . \"b\"\n= 1 }", 13},
		"the second pair":             {"x = { a = 1,\n b\n= 2 }", 15},
		"after a nested inline table": {"x = { a = { b = 1 }, c\n= 2 }", 22},
		"in an array":                 {"x = [\n{ a =\n[1] }]", 10},
		"between pairs":               {"x = {\n a = 1, # c\n b = 2\n}", -1},
		"in an array in a table":      {"x = { a = [1,\n2], b = 3 }", -1},
		"in strings":                  {"x = { a = \"\"\"\n= 1\"\"\", b = 'c # d' }", -1},
		"in a comment":                {"# x = { a\n= 1 }\ny = 2", -1},
		"outside an inline table":     {"a =\n1\n[b]\nc\n= 2\nd = [ e =\n1 ]", -1},
		"after a dot":                 {"x = { a.\nb = 1 }, y = { c\n= 2 }", -1},
		"before a dot":                {"x = { a\n.b = 1 }", -1},
		"before }":                    {"x = { a =\n}", -1},
		"at the end":                  {"x = { a =\n", -1},
		"past inlineFrames":           {"x = " + strings.Repeat("[", inlineFrames) + "{ a\n= 1 }", 4 + inlineFrames},
		"at inlineFrames":             {"x = " + strings.Repeat("[", inlineFrames-1) + "{ a\n= 1 }", 4 + inlineFrames + 2},
	} {
		if got := inlineEqualsBreak([]byte(testCase.document)); got != testCase.want {
			t.Errorf("%s: %d, want %d", name, got, testCase.want)
		}
	}
}

// TestInlineEqualsBreakAllocatesNothing: the scan allocates nothing, however many inline tables,
// line ends and comments the document has.
func TestInlineEqualsBreakAllocatesNothing(t *testing.T) {
	data := []byte(strings.Repeat("x = { a = 1, # c\n b = [1,\n2], c = { d = '' } }\n", 10000) +
		"y = { e\n= 1 }\n")
	if allocs := testing.AllocsPerRun(10, func() { inlineEqualsBreak(data) }); allocs != 0 {
		t.Errorf("%v allocations, want 0", allocs)
	}
	if got := inlineEqualsBreak(data); got != len(data)-7 {
		t.Errorf("offset %d, want %d", got, len(data)-7)
	}
}
