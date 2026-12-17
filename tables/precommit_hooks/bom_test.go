package precommit_hooks

import (
	"strings"
	"testing"
)

// mark is a byte order mark, written as bytes because Go source cannot contain one.
const mark = "\xef\xbb\xbf"

// markedHook is a configuration with one remote hook, a, whose mapping is indented by four.
const markedHook = "repos:\n- repo: https://example.com/a\n  rev: v1\n  hooks:\n  - id: a\n"

// TestByteOrderMarks: a byte order mark is read as libyaml 0.2.5 reads it under PyYAML's
// CSafeLoader, for each place it can be, each case's verdict checked against PyYAML 6.0.2's
// CSafeLoader with libyaml 0.2.5. A mark at the start of a later line between tokens is skipped
// and counted as a column, one in a quoted scalar or mid-line is text, and one where the table
// cannot tell lists nothing and is counted, never refused.
func TestByteOrderMarks(t *testing.T) {
	grok := "repos:\n  - repo: https://example.com/a\n    rev: v1\n    hooks:\n      - id: a\n"
	listed := map[string]string{
		"leading":                mark + markedHook,
		"after a document start": "---\n" + mark + grok,
		"after an LS":            "---\xe2\x80\xa8" + mark + grok,
		"after a NEL":            "---\xc2\x85" + mark + grok,
		"comment line":           "repos:\n" + mark + "# c\n- repo: https://example.com/a\n  rev: v1\n  hooks:\n  - id: a\n",
		"blank line after a plain scalar": "repos:\n- repo: https://example.com/a\n  rev: v1\n" + mark +
			"\n  hooks:\n  - id: a\n",
		"indented entry":    "repos:\n" + mark + "- repo: https://example.com/a\n   rev: v1\n   hooks:\n   - id: a\n",
		"mid-line":          markedHook + "    args: [x" + mark + "y]\n",
		"single-quoted":     markedHook + "    args: ['x\n" + mark + "y']\n",
		"double-quoted":     markedHook + "    args: [\"x\\\n" + mark + "y\"]\n",
		"quoted then blank": markedHook + "    args: ['x\n" + mark + "\n" + mark + "y', b]\n" + mark + "\n",
	}
	for name, data := range listed {
		result := parseConfig([]byte(data))
		if result.Malformed || result.UnreadMarks > 0 || len(result.Entries) != 1 ||
			result.Entries[0].HookID != "a" || result.Entries[0].RepoHost != "example.com" {
			t.Errorf("%s: result %+v, want hook a listed", name, result)
		}
	}
	// libyaml refuses these: two marks shift the first line, and a mark on a later line indents it.
	refused := map[string]string{
		"two leading":         mark + mark + markedHook,
		"after a comment":     "# c\n" + mark + markedHook,
		"later key indented":  "repos: []\n" + mark + "x: 1\n",
		"block scalar line":   markedHook + "    description: |\n      d\n" + mark + "      e\n",
		"blank in plain text": markedHook + "    description: d\n" + mark + "\n      e\n",
	}
	for name, data := range refused {
		if result := parseConfig([]byte(data)); len(result.Entries) != 0 ||
			(!result.Malformed && result.UnreadMarks == 0) {
			t.Errorf("%s: result %+v, want no hooks, refused or counted", name, result)
		}
	}
	for _, name := range []string{"two leading", "after a comment"} {
		if result := parseConfig([]byte(refused[name])); !result.Malformed {
			t.Errorf("%s: result %+v, want refused", name, result)
		}
	}
	// libyaml loads these, and the table cannot read the mark as it does without reading the file
	// differently: it ends a block scalar before a comment, and is text in a flow plain scalar.
	unread := map[string]string{
		"comment after a block scalar": markedHook + "    description: |\n      d\n" + mark +
			"# c\n    args: [x]\n",
		"flow plain scalar": markedHook + "    args: [x\n" + mark + "]\n",
	}
	lines := map[string]int{"comment after a block scalar": 8, "flow plain scalar": 7}
	for name, data := range unread {
		result := parseConfig([]byte(data))
		if result.Malformed || result.UnreadMarks != 1 || result.UnreadMarkLine != lines[name] ||
			len(result.Entries) != 0 {
			t.Errorf("%s: result %+v, want one unread mark on line %d", name, result, lines[name])
		}
	}
}

// TestMidLineMarkIsText: yaml.v3 3.0.1 misreads the line after a byte order mark that its read
// buffer starts with, which a mark 509 characters into a line puts there, and refused this file,
// which libyaml loads with the mark as text in x.
func TestMidLineMarkIsText(t *testing.T) {
	for length := 500; length < 520; length++ {
		data := "x: " + strings.Repeat("a", length) + mark + "b\n" + markedHook
		result := parseConfig([]byte(data))
		if result.Malformed || len(result.Entries) != 1 || result.Entries[0].HookID != "a" {
			t.Errorf("mark after %d bytes: result %+v, want hook a listed", length, result)
		}
	}
}
