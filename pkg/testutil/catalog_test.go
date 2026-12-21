package testutil

import (
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

// recorder is a testing.TB that keeps the failures it is given instead of failing the test.
type recorder struct {
	testing.TB
	failures []string
}

func (r *recorder) Helper() {}

func (r *recorder) Errorf(format string, args ...any) {
	r.failures = append(r.failures, fmt.Sprintf(format, args...))
}

func (r *recorder) Fatal(args ...any) {
	r.failures = append(r.failures, fmt.Sprint(args...))
	runtime.Goexit()
}

func (r *recorder) Fatalf(format string, args ...any) {
	r.failures = append(r.failures, fmt.Sprintf(format, args...))
	runtime.Goexit()
}

// TestCheckSentenceCatalogReadsEveryRow: GitHub-flavored Markdown table rows need no outer
// pipes, so a row without them is still a rendered row and is checked, and a code documented
// twice fails, so a second sentence cannot sit beside the checked one. A header is matched by
// its cells, so one without outer pipes or with other spacing starts a checked table. A table
// still ends at a blank line or at another block, as cmark-gfm ends it: a line indented four
// columns or more, a thematic break, and an empty or ordered list item starting at any number all
// end it. A row may start with an inline tag, a # that is not a heading, ten digits and a period, or
// a triple-backtick code span, which opens no fence because its info string has a backtick. A fenced code block or an HTML block, such as a comment, a <pre>
// element up to its closing tag or a <div> up to a blank line, is literal text, so a catalog in one is not a table and is not checked, and a README with only such a copy fails. A fenced code block or an HTML block in a block quote, after a list marker or indented one to three columns fails. A header indented four columns or more fails. A header not followed at once by a three-cell delimiter row indented less than four columns is not
// a table in GitHub-flavored Markdown, and fails. A carriage return outside a CRLF line ending
// fails.
func TestCheckSentenceCatalogReadsEveryRow(t *testing.T) {
	sentences := map[string]string{"one": "the first sentence", "two": "the second sentence"}
	header := catalogHeader + "\n| --- | --- | --- |\n"
	for _, tc := range []struct {
		name, readme string
		fails        bool
	}{
		{"outer pipes", header + "| `one` | the first sentence | none |\n| `two` | the second sentence | none |\n", false},
		{"no outer pipes", header + "`one` | the first sentence | none\n`two` | the second sentence | none\n", false},
		// cmark-gfm opens no table at a delimiter row indented four columns or more.
		{"delimiter indented four spaces", catalogHeader + "\n    | --- | --- | --- |\n| `one` | the first sentence | none |\n| `two` | the second sentence | none |\n", true},
		{"delimiter indented a tab", catalogHeader + "\n\t| --- | --- | --- |\n| `one` | the first sentence | none |\n| `two` | the second sentence | none |\n", true},
		{"delimiter indented three spaces", catalogHeader + "\n   | --- | --- | --- |\n| `one` | the first sentence | none |\n| `two` | the second sentence | none |\n", false},
		{"delimiter without outer pipes", catalogHeader + "\n:--- | --- | ---:\n| `one` | the first sentence | none |\n| `two` | the second sentence | none |\n", false},
		{"ended by a heading", header + "| `one` | the first sentence | none |\n| `two` | the second sentence | none |\n## Next\n", false},
		{"duplicate row without a leading pipe", header + "| `one` | the first sentence | none |\n| `two` | the second sentence | none |\n`one` | a wrong sentence | none |\n", true},
		{"duplicate row with the same sentence", header + "| `one` | the first sentence | none |\n| `two` | the second sentence | none |\n| `one` | the first sentence | none |\n", true},
		{"wrong sentence without outer pipes", header + "`one` | a wrong sentence | none\n| `two` | the second sentence | none |\n", true},
		{"missing code", header + "| `one` | the first sentence | none |\n", true},
		{"header without outer pipes", "Code | Sentence | Details\n--- | --- | ---\n`one` | the first sentence | none\n`two` | the second sentence | none\n", false},
		{"second table without outer pipes", header + "| `one` | the first sentence | none |\n| `two` | the second sentence | none |\n\nCode | Sentence | Details\n--- | --- | ---\n`one` | a wrong sentence | none\n", true},
		{"second table with other spacing", header + "| `one` | the first sentence | none |\n| `two` | the second sentence | none |\n\n|Code|Sentence|Details|\n|---|---|---|\n|`one`|a wrong sentence|none|\n", true},
		{"row starting with an inline tag", header + "| `one` | the first sentence | none |\n| `two` | the second sentence | none |\n<code>one</code> | a wrong sentence | none\n", true},
		{"row starting with a hash that is not a heading", header + "| `one` | the first sentence | none |\n| `two` | the second sentence | none |\n#one | a wrong sentence | none\n", true},
		{"ended by an HTML block", header + "| `one` | the first sentence | none |\n| `two` | the second sentence | none |\n<details>\n`one` | a wrong sentence | none\n", false},
		{"ended by a thematic break of asterisks", header + "| `one` | the first sentence | none |\n| `two` | the second sentence | none |\n***\n", false},
		{"ended by a thematic break of hyphens", header + "| `one` | the first sentence | none |\n| `two` | the second sentence | none |\n- - -\n", false},
		{"ended by a thematic break of underscores", header + "| `one` | the first sentence | none |\n| `two` | the second sentence | none |\n___\n", false},
		{"ended by an indented code line", header + "| `one` | the first sentence | none |\n| `two` | the second sentence | none |\n    `one` | a wrong sentence | none\n", false},
		{"ended by a tab-indented code line", header + "| `one` | the first sentence | none |\n| `two` | the second sentence | none |\n\t`one` | a wrong sentence | none\n", false},
		{"ended by an empty list item", header + "| `one` | the first sentence | none |\n| `two` | the second sentence | none |\n-\n", false},
		{"ended by an ordered item not starting at one", header + "| `one` | the first sentence | none |\n| `two` | the second sentence | none |\n2. `one` | a wrong sentence | none\n", false},
		{"row starting with ten digits and a period", header + "| `one` | the first sentence | none |\n| `two` | the second sentence | none |\n1234567890. | a wrong sentence | none\n", true},
		{"row starting with a triple-backtick code span", header + "| `one` | the first sentence | none |\n| `two` | the second sentence | none |\n```one``` | a wrong sentence | none\n", true},
		// A row starting with a triple-backtick code span is checked, and fails because its Code cell
		// is not a bare code or a single-backtick code span.
		{"checked row starting with a triple-backtick code span", header + "| `one` | the first sentence | none |\n```two``` | the second sentence | none\n", true},
		{"row indented three spaces", header + "| `one` | the first sentence | none |\n| `two` | the second sentence | none |\n   `one` | a wrong sentence | none\n", true},
		{"only a fenced copy", "```markdown\n" + header + "| `one` | the first sentence | none |\n| `two` | the second sentence | none |\n```\n", true},
		{"fenced example beside the catalog", header + "| `one` | the first sentence | none |\n| `two` | the second sentence | none |\n\n```\n" + header + "| `one` | a wrong sentence | none |\n```\n", false},
		{"tilde-fenced example beside the catalog", header + "| `one` | the first sentence | none |\n| `two` | the second sentence | none |\n\n~~~~\n" + header + "~~~\n| `one` | a wrong sentence | none |\n~~~~\n", false},
		{"only a pre copy", "<pre>\n" + header + "| `one` | the first sentence | none |\n| `two` | the second sentence | none |\n</pre>\n", true},
		{"pre example beside the catalog", header + "| `one` | the first sentence | none |\n| `two` | the second sentence | none |\n\n<PRE class=\"x\">\n" + header + "| `one` | a wrong sentence | none |\n</Pre>\n", false},
		{"catalog after a pre block", "<pre>\ncode\n</pre>\n\n" + header + "| `one` | the first sentence | none |\n| `two` | the second sentence | none |\n", false},
		// cmark-gfm ends a <script>, <pre>, <style> or <textarea> block at any of the four closing
		// tags, and its spacechar includes a vertical tab and a form feed after the name.
		{"catalog after a pre block closed by another closing tag", header + "| `one` | the first sentence | none |\n| `two` | the second sentence | none |\n\n<pre>\ncode\n</SCRIPT>\n" + header + "| `one` | a wrong sentence | none |\n", true},
		{"pre example opened with a form feed", header + "| `one` | the first sentence | none |\n| `two` | the second sentence | none |\n\n<pre\f>\n\n" + header + "| `one` | a wrong sentence | none |\n</pre>\n", false},
		{"pre example opened with a vertical tab", header + "| `one` | the first sentence | none |\n| `two` | the second sentence | none |\n\n<pre\v>\n\n" + header + "| `one` | a wrong sentence | none |\n</pre>\n", false},
		{"catalog after a one-line pre block", "<pre>code</pre>\n\n" + header + "| `one` | the first sentence | none |\n| `two` | the second sentence | none |\n", false},
		{"only a copy in a declaration", "<!DOCTYPE html\n" + header + "| `one` | the first sentence | none |\n| `two` | the second sentence | none |\n>\n", true},
		{"catalog after a lowercase declaration line", "<!doctype html\n\n" + header + "| `one` | the first sentence | none |\n| `two` | the second sentence | none |\n", false},
		{"only a copy in a source block", "<source src=\"a\"> text\n" + header + "| `one` | the first sentence | none |\n| `two` | the second sentence | none |\n", true},
		{"only a copy in a div block", "<div>\n" + header + "| `one` | the first sentence | none |\n| `two` | the second sentence | none |\n", true},
		{"catalog after a div block and a blank line", "<div>\n" + header + "| `one` | a wrong sentence | none |\n\n" + header + "| `one` | the first sentence | none |\n| `two` | the second sentence | none |\n", false},
		{"only a copy in a block after a table-ending tag", header + "| `one` | the first sentence | none |\n<details>\n" + header + "| `two` | the second sentence | none |\n", true},
		{"commented example beside the catalog", header + "| `one` | the first sentence | none |\n| `two` | the second sentence | none |\n\n<!--\n" + header + "| `one` | a wrong sentence | none |\n-->\n", false},
		// A line holding one whole tag in cmark-gfm's attribute grammar starts a block a blank line
		// ends; a tag outside that grammar, such as an attribute value starting with =, is paragraph
		// text, and a table after it renders.
		{"example after a whole custom tag", header + "| `one` | the first sentence | none |\n| `two` | the second sentence | none |\n\n<x-a b=c d='e' f=\"g\" h />\n" + header + "| `one` | a wrong sentence | none |\n", false},
		// A line holding one whole tag cannot interrupt a paragraph, so after a paragraph line it
		// is paragraph text and a table after it renders. After a heading it starts a block.
		{"catalog after a paragraph and a whole tag", header + "| `one` | the first sentence | none |\n| `two` | the second sentence | none |\n\nParagraph text\n<x>\n" + header + "| `one` | a wrong sentence | none |\n", true},
		// A line indented four columns or more continues a paragraph, even one that would be a
		// thematic break or a heading unindented, so a whole-tag line after it is paragraph text.
		{"catalog after an indented break in a paragraph and a whole tag", header + "| `one` | the first sentence | none |\n| `two` | the second sentence | none |\n\nParagraph text\n    ---\n<x>\n" + header + "| `one` | a wrong sentence | none |\n", true},
		{"catalog after an indented hash in a paragraph and a whole tag", header + "| `one` | the first sentence | none |\n| `two` | the second sentence | none |\n\nParagraph text\n    # not a heading\n<x>\n" + header + "| `one` | a wrong sentence | none |\n", true},
		{"catalog after a list item and a whole closing tag", header + "| `one` | the first sentence | none |\n| `two` | the second sentence | none |\n\n- item\n</x>\n" + header + "| `one` | a wrong sentence | none |\n", true},
		{"example after a heading and a whole tag", header + "| `one` | the first sentence | none |\n| `two` | the second sentence | none |\n\n## Example\n<x>\n" + header + "| `one` | a wrong sentence | none |\n", false},
		// A table in a block quote or a list item renders, and the scanner does not follow either,
		// so a header in one fails.
		{"catalog in a block quote", header + "| `one` | the first sentence | none |\n| `two` | the second sentence | none |\n\n> | Code | Sentence | Details |\n> | --- | --- | --- |\n> | `one` | a wrong sentence | none |\n", true},
		{"catalog in a nested list item", header + "| `one` | the first sentence | none |\n| `two` | the second sentence | none |\n\n1. > - Code | Sentence | Details\n", true},
		{"catalog after a malformed tag", header + "| `one` | the first sentence | none |\n| `two` | the second sentence | none |\n\n<x a==b>\n" + header + "| `one` | a wrong sentence | none |\n", true},
		{"catalog after a closing tag with an attribute", header + "| `one` | the first sentence | none |\n| `two` | the second sentence | none |\n\n</x a>\n" + header + "| `one` | a wrong sentence | none |\n", true},
		// A header indented four columns or more is code at the top level and a rendered table in
		// a list item whose content starts that far in, which the scanner does not tell apart, so
		// it fails, and an example goes in a fenced code block.
		{"indented example beside the catalog", header + "| `one` | the first sentence | none |\n| `two` | the second sentence | none |\n\n    " + catalogHeader + "\n    | --- | --- | --- |\n    | `one` | a wrong sentence | none |\n", true},
		{"catalog on a continuation line of an ordered item", header + "| `one` | the first sentence | none |\n| `two` | the second sentence | none |\n\n10. Notes\n\n    " + catalogHeader + "\n    | --- | --- | --- |\n    | `one` | a wrong sentence | none |\n", true},
		{"catalog on a continuation line of an indented bullet", header + "| `one` | the first sentence | none |\n| `two` | the second sentence | none |\n\n  - Notes\n\n    " + catalogHeader + "\n    | --- | --- | --- |\n    | `one` | a wrong sentence | none |\n", true},
		{"fenced example beside the catalog", header + "| `one` | the first sentence | none |\n| `two` | the second sentence | none |\n\n```\n" + catalogHeader + "\n| --- | --- | --- |\n| `one` | a wrong sentence | none |\n```\n", false},
		{"catalog after a closed fence", "```\ncode\n```\n\n" + header + "| `one` | a wrong sentence | none |\n| `two` | the second sentence | none |\n", true},
		// A Code cell is a bare code or one single-backtick code span; unmatched backticks render.
		{"bare code cell", header + "| one | the first sentence | none |\n| `two` | the second sentence | none |\n", false},
		{"code cell with unmatched backticks", header + "| `one`` | the first sentence | none |\n| `two` | the second sentence | none |\n", true},
		{"code cell with a leading backtick only", header + "| `one | the first sentence | none |\n| `two` | the second sentence | none |\n", true},
		// cmark-gfm's delimiter row accepts no U+00A0, and its cells are trimmed of ASCII white
		// space only, so a sentence ending in U+00A0 differs from warnSentences.
		{"delimiter with no-break spaces", catalogHeader + "\n| \u00a0---\u00a0 | --- | --- |\n| `one` | the first sentence | none |\n| `two` | the second sentence | none |\n", true},
		{"sentence ending in a no-break space", header + "| `one` | the first sentence\u00a0 | none |\n| `two` | the second sentence | none |\n", true},
		{"header with a no-break space", "| Code\u00a0| Sentence | Details |\n| --- | --- | --- |\n| `one` | a wrong sentence | none |\n| `two` | the second sentence | none |\n", true},
		// cmark-gfm's blank line has only spaces and tabs, so a line of U+00A0 or a form feed
		// keeps a table or an HTML block open, and the rows after it are checked.
		{"row after a no-break space line", header + "| `one` | the first sentence | none |\n| `two` | the second sentence | none |\n\u00a0\n| `one` | a wrong sentence | none |\n", true},
		{"row after a form feed line", header + "| `one` | the first sentence | none |\n| `two` | the second sentence | none |\n\f\n| `one` | a wrong sentence | none |\n", true},
		{"fence after a no-break space line in a div block", header + "| `one` | the first sentence | none |\n| `two` | the second sentence | none |\n\n<div>\n\u00a0\n```\n\n" + header + "| `one` | a wrong sentence | none |\n\n```\n", true},
		// The scanner does not follow a fence's container, so a fence in a block quote or a list
		// item, or one never closed, fails.
		{"fence in a block quote", header + "| `one` | the first sentence | none |\n| `two` | the second sentence | none |\n\n> ```\n> code\n> ```\n", true},
		{"unclosed fence in a list item before the catalog", "- item\n\n  ```\n  code\n\n" + header + "| `one` | the first sentence | none |\n| `two` | the second sentence | none |\n", true},
		{"unclosed fence in a list item before a wrong catalog", header + "| `one` | the first sentence | none |\n| `two` | the second sentence | none |\n\n- item\n\n  ```\n  code\n\n" + header + "| `one` | a wrong sentence | none |\n\n```\ncode\n```\n", true},
		// An HTML block in a list item ends with the item, as cmark-gfm continues only a
		// paragraph lazily, and the scanner does not follow the item, so an HTML block in a block
		// quote, after a list marker or indented one to three columns fails.
		{"unclosed comment in a list item before a wrong catalog", header + "| `one` | the first sentence | none |\n| `two` | the second sentence | none |\n\n- item\n\n  <!--\n  note\n\n" + header + "| `one` | a wrong sentence | none |\n", true},
		{"pre block in a list item before a wrong catalog", header + "| `one` | the first sentence | none |\n| `two` | the second sentence | none |\n\n- Example\n\n  <pre>\n  sample\n\n" + header + "| `one` | a wrong sentence | none |\n", true},
		{"div block in a list item before a wrong catalog", header + "| `one` | the first sentence | none |\n| `two` | the second sentence | none |\n\n- item\n\n  <div>\n" + header + "| `one` | a wrong sentence | none |\n", true},
		{"comment after a list marker", header + "| `one` | the first sentence | none |\n| `two` | the second sentence | none |\n\n- <!-- note -->\n", true},
		{"comment in a block quote", header + "| `one` | the first sentence | none |\n| `two` | the second sentence | none |\n\n> <!--\n> note\n> -->\n", true},
		{"comment indented one column", header + "| `one` | the first sentence | none |\n| `two` | the second sentence | none |\n\n <!-- note -->\n", true},
		{"inline tag on a list item", header + "| `one` | the first sentence | none |\n| `two` | the second sentence | none |\n\n- <code>x</code> text\n", false},
		// A catalog header must follow a blank line: after a table it renders as a body row, and
		// after a Setext underline a whole-tag line starts an HTML block that holds it.
		{"catalog header after another table", "| Example | Value | Notes |\n| --- | --- | --- |\n" + header + "| `one` | the first sentence | none |\n| `two` | the second sentence | none |\n", true},
		{"catalog header after a body row without pipes", "| Example | Value | Notes |\n| --- | --- | --- |\nrow\n" + header + "| `one` | the first sentence | none |\n| `two` | the second sentence | none |\n", true},
		{"only a copy after a Setext heading and a whole tag", "Title\n===\n<x>\n" + header + "| `one` | the first sentence | none |\n| `two` | the second sentence | none |\n", true},
		{"catalog header after a heading", "## Codes\n" + header + "| `one` | the first sentence | none |\n| `two` | the second sentence | none |\n", true},
		{"two-cell delimiter", catalogHeader + "\n| --- | --- |\n| `one` | the first sentence | none |\n| `two` | the second sentence | none |\n", true},
		{"no delimiter", catalogHeader + "\n| `one` | the first sentence | none |\n| `two` | the second sentence | none |\n", true},
		{"no delimiter beside a valid table", header + "| `one` | the first sentence | none |\n| `two` | the second sentence | none |\n\n" + catalogHeader + "\n\n", true},
		{"header on the last line", header + "| `one` | the first sentence | none |\n| `two` | the second sentence | none |\n\n" + catalogHeader, true},
		// cmark-gfm ends a line at a lone carriage return, so one fails, while CRLF line endings
		// are read as line feeds.
		{"CRLF line endings", catalogHeader + "\r\n| --- | --- | --- |\r\n| `one` | the first sentence | none |\r\n| `two` | the second sentence | none |\r\n", false},
		{"catalog after a comment on lone carriage returns", header + "| `one` | the first sentence | none |\n| `two` | the second sentence | none |\n\n<!--\r-->\r\r" + catalogHeader + "\n| --- | --- | --- |\n| one | a different sentence | none |\n", true},
		{"catalog after a heading on lone carriage returns", header + "| `one` | the first sentence | none |\n| `two` | the second sentence | none |\n\n## Extra\r" + catalogHeader + "\r| --- | --- | --- |\r| `one` | a wrong sentence | none |\n", true},
		{"carriage return before a CRLF line ending", header + "| `one` | the first sentence | none |\n| `two` | the second sentence | none |\n\nnote\r\r\n", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			readme := filepath.Join(t.TempDir(), "README.md")
			if err := os.WriteFile(readme, []byte(tc.readme), 0o600); err != nil {
				t.Fatal(err)
			}
			check := &recorder{TB: t}
			done := make(chan struct{})
			go func() {
				defer close(done)
				CheckSentenceCatalog(check, readme, sentences)
			}()
			<-done
			if failed := len(check.failures) > 0; failed != tc.fails {
				t.Errorf("failed = %v, want %v; failures %q", failed, tc.fails, check.failures)
			}
		})
	}
}
