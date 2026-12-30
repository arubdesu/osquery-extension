package testutil

import (
	"os"
	"regexp"
	"slices"
	"strings"
	"testing"
)

// catalogHeader is the header row of every warning catalog table in a table's README.
const catalogHeader = "| Code | Sentence | Details |"

// CheckSentenceCatalog fails t when the warning catalog in the README at readme and sentences,
// the table's warnSentences, disagree. Every row's Sentence cell must be byte-identical to that
// code's sentence, because the README tells operators to match the sentence with LIKE, and
// every code in sentences must have a row, so a new code cannot go undocumented. unreachable
// names the codes the table can never emit, which need no row. A catalog inside a fenced code
// block or an HTML block, such as a comment or a <pre> element, is literal text, not a table,
// and is not checked. A catalog header indented four columns or more fails, because it can be
// a table in a list item as well as an indented code block, and so does a fenced code block or
// an HTML block that starts in a block quote or a list item or on a line indented one to three
// columns, because it ends with a container this check does not follow. A carriage return that is
// not part of a CRLF line ending fails, because cmark-gfm ends a line there.
func CheckSentenceCatalog[K ~string](t testing.TB, readme string, sentences map[K]string,
	unreachable ...K) {
	t.Helper()
	data, err := os.ReadFile(readme)
	if err != nil {
		t.Fatal(err)
	}
	documented := make(map[K]bool)
	tables := 0
	// checkRow checks one row of a catalog table against sentences.
	checkRow := func(line string) {
		cells := catalogCells(line)
		if len(cells) != 3 {
			t.Errorf("%s: catalog row does not have three cells: %s", readme, line)
			return
		}
		// A Code cell is a bare code or one code span with a single backtick on each side. Any
		// other backtick, such as one before the code and two after it, renders literally, so it
		// fails rather than being trimmed into a valid code.
		code := K(cells[0])
		if inner, ok := strings.CutPrefix(cells[0], "`"); ok {
			if inner, ok := strings.CutSuffix(inner, "`"); ok {
				code = K(inner)
			}
		}
		if strings.Contains(string(code), "`") {
			t.Errorf("%s: catalog code cell is not a bare code or a single-backtick code span: %s",
				readme, line)
			return
		}
		want, known := sentences[code]
		switch {
		case documented[code]:
			t.Errorf("%s: catalog documents %q more than once", readme, code)
		case !known:
			t.Errorf("%s: catalog documents %q, which has no sentence", readme, code)
		case cells[1] != want:
			t.Errorf("%s: catalog sentence for %q differs from warnSentences\n README: %s\n   code: %s",
				readme, code, cells[1], want)
		}
		documented[code] = true
	}
	inTable, wantDelimiter := false, false
	// fence is the opening run of an open fenced code block, and htmlEnd is the end condition of
	// an open HTML block, as htmlBlockEnd returns it. Both are literal text, so a header or row
	// in them is not a table.
	fence, htmlEnd := "", ""
	// paragraph is whether the previous line leaves a paragraph open, which a line holding one
	// whole tag cannot interrupt. It errs toward open, which makes such a line paragraph text and
	// checks a catalog after it, rather than skipping a rendered one.
	paragraph := false
	// previous is the line before this one. A catalog header must follow a blank line or start
	// the file, as markdownlint's MD058 asks, because after another line it can be a body row of
	// a table above or text in an HTML block whose start the scanner misjudged.
	previous := ""
	for line := range strings.Lines(string(data)) {
		// cmark-gfm's S_parser_feed ends a line at a lone carriage return as well as at a line
		// feed, and strings.Lines splits only at a line feed, so a lone carriage return fails
		// rather than hiding the lines it ends inside one.
		if strings.Contains(strings.TrimSuffix(line, "\r\n"), "\r") {
			t.Errorf("%s: carriage return outside a CRLF line ending: %q", readme, line)
		}
		line = strings.TrimRight(line, "\r\n")
		afterBlank := blankLine(previous)
		previous = line
		if fence != "" {
			if closesFence(line, fence) {
				fence = ""
			}
			continue
		}
		if htmlEnd != "" {
			if htmlBlockEnds(line, htmlEnd) {
				htmlEnd = ""
			}
			continue
		}
		// GitHub-flavored Markdown recognizes a table only when the header is followed at once by
		// a delimiter row with as many cells, so a header with a missing or narrower delimiter
		// renders as a paragraph, not as a catalog. cmark-gfm's try_opening_table_block opens no
		// table at a delimiter row indented four columns or more.
		if wantDelimiter {
			wantDelimiter = false
			// The raw line is checked first, because a cell's trimming would hide a character,
			// such as U+00A0, that cmark-gfm's delimiter row does not accept.
			delimiterColumns, _ := indentation(line)
			if cells := catalogCells(line); delimiterColumns >= 4 || len(cells) != 3 ||
				strings.Trim(line, delimiterChars) != "" || !delimiterRow(cells) {
				t.Errorf("%s: catalog header is not followed by a three-cell delimiter row: %s",
					readme, line)
				paragraph = !blankLine(line)
				continue
			}
			inTable, paragraph = true, false
			tables++
			continue
		}
		// A GitHub-flavored Markdown table ends at a blank line or at the start of another
		// block. Its rows need no leading or trailing pipe, so every other line is a row and
		// is checked, rather than only the lines that start with a pipe.
		if inTable {
			if !blankLine(line) && !startsBlock(line) {
				checkRow(line)
				continue
			}
			inTable = false
		}
		columns, trimmed := indentation(line)
		// A fence or an HTML block in a block quote or a list item closes when that container
		// ends, which this scanner does not track (cmark-gfm's add_text_to_container continues
		// only a paragraph lazily), so one after a container marker or indented one to three
		// columns, as a list item's continuation is, fails rather than hiding or exposing the
		// lines after it.
		if inner, nested := containerContent(line); nested || columns >= 1 && columns < 4 {
			_, innerTrimmed := indentation(inner)
			if openingFence(innerTrimmed) != "" {
				t.Errorf("%s: fenced code block in a block quote, a list item or an indented line "+
					"is not followed: %s", readme, line)
			}
			if htmlBlock.MatchString(innerTrimmed) {
				t.Errorf("%s: HTML block in a block quote, a list item or an indented line is not "+
					"followed: %s", readme, line)
			}
		}
		if columns < 4 {
			if opening := openingFence(trimmed); opening != "" {
				fence, paragraph = opening, false
				continue
			}
			if end := htmlBlockEnd(trimmed); end != "" &&
				(!paragraph || htmlInterruptsParagraph.MatchString(trimmed)) {
				// A comment or an element such as <pre> can end on the line it starts on.
				if end == endAtBlankLine || !htmlBlockEnds(trimmed, end) {
					htmlEnd = end
				}
				paragraph = false
				continue
			}
		}
		// A heading, a thematic break and an indented code line outside a paragraph leave no
		// paragraph open, and nor does a blank line. A line indented four columns or more in a
		// paragraph continues it, even one that would be a heading or a thematic break unindented.
		paragraph = !blankLine(line) && (columns >= 4 && paragraph ||
			columns < 4 && !atxHeading(trimmed) && !thematicBreak.MatchString(trimmed))
		// The header is matched by its cells, as the rows are, so a header without outer pipes
		// or with other spacing still starts a checked table. A line indented four columns or
		// more is code, not a header.
		wantDelimiter = columns < 4 && strings.Contains(line, "|") && catalogHeaderCells(line)
		if wantDelimiter && !afterBlank {
			t.Errorf("%s: catalog header does not follow a blank line: %s", readme, line)
		}
		// A table in a block quote or a list item renders, but this scanner does not follow
		// container blocks, so a header in one fails rather than leaving the table unchecked. A
		// header indented four columns or more fails too: it is an indented code line at the
		// top level, but a rendered table in a list item whose content starts that far in.
		if inner, nested := containerContent(line); !wantDelimiter && (nested || columns >= 4) &&
			catalogHeaderCells(inner) {
			t.Errorf("%s: catalog header inside a block quote, a list item or an indented line is "+
				"not checked: %s", readme, line)
		}
	}
	if wantDelimiter {
		t.Errorf("%s: catalog header is not followed by a three-cell delimiter row", readme)
	}
	if fence != "" {
		t.Errorf("%s: fenced code block opened by %s is not closed", readme, fence)
	}
	if tables == 0 {
		t.Fatalf("%s: no catalog table with header %q", readme, catalogHeader)
	}
	for code := range sentences {
		if !documented[code] && !slices.Contains(unreachable, code) {
			t.Errorf("%s: %q has a sentence and no catalog row", readme, code)
		}
	}
}

// markdownSpace is the white space cmark-gfm trims from a table cell, its cmark_isspace. Go's
// strings.TrimSpace also trims U+00A0 and other Unicode spaces, which a rendered cell keeps.
const markdownSpace = " \t\n\v\f\r"

// blankLine reports whether line is blank as cmark-gfm reads it: S_find_first_nonspace skips only
// spaces and tabs before the line end. A line of U+00A0, a vertical tab or a form feed is not
// blank, so it does not end a table, a paragraph or an HTML block that a blank line ends.
func blankLine(line string) bool {
	return strings.Trim(line, " \t") == ""
}

// delimiterChars are the characters a delimiter row may hold.
const delimiterChars = " \t|:-"

// catalogHeaderCells reports whether line is a catalog header. Its cells are matched after
// strings.TrimSpace, so a header with another space beside a cell name still starts a checked
// table, and a row whose cells hold such a space fails its comparison.
func catalogHeaderCells(line string) bool {
	cells := catalogCells(line)
	for index := range cells {
		cells[index] = strings.TrimSpace(cells[index])
	}
	return slices.Equal(cells, []string{"Code", "Sentence", "Details"})
}

// catalogCells splits a table row into its cells as GitHub-flavored Markdown does: the outer
// pipes are optional, a pipe escaped as \| is part of its cell, and each cell is trimmed of
// markdownSpace.
func catalogCells(line string) []string {
	line = strings.Trim(line, markdownSpace)
	line = strings.TrimPrefix(line, "|")
	if strings.HasSuffix(line, "|") && !strings.HasSuffix(line, `\|`) {
		line = strings.TrimSuffix(line, "|")
	}
	var cells []string
	var cell strings.Builder
	for index := 0; index < len(line); index++ {
		switch {
		case line[index] == '\\' && index+1 < len(line) && line[index+1] == '|':
			cell.WriteByte('|')
			index++
		case line[index] == '|':
			cells = append(cells, strings.Trim(cell.String(), markdownSpace))
			cell.Reset()
		default:
			cell.WriteByte(line[index])
		}
	}
	return append(cells, strings.Trim(cell.String(), markdownSpace))
}

// delimiterRow reports whether cells are a table's delimiter row, such as | --- | :---: |.
func delimiterRow(cells []string) bool {
	for _, cell := range cells {
		trimmed := strings.TrimSuffix(strings.TrimPrefix(cell, ":"), ":")
		if trimmed == "" || strings.Trim(trimmed, "-") != "" {
			return false
		}
	}
	return true
}

// startsBlock reports whether line starts a block that ends a table, as cmark-gfm's
// open_new_blocks does for a line under an open table: a line indented four columns or more,
// which opens an indented code block, a heading, a block quote, a fenced code block, an HTML
// block, a thematic break or a list item. A table is not a paragraph, so the list items and
// HTML blocks that cannot interrupt a paragraph end it too: an ordered item starting at any
// number, an empty item and a line holding one whole tag. A # that is not an ATX heading, such
// as #5, and an inline tag, such as <code>, start no block, so a row may begin with either.
func startsBlock(line string) bool {
	columns, trimmed := indentation(line)
	if columns >= 4 {
		return true
	}
	if strings.HasPrefix(trimmed, ">") || openingFence(trimmed) != "" {
		return true
	}
	if atxHeading(trimmed) {
		return true
	}
	if htmlBlock.MatchString(trimmed) || thematicBreak.MatchString(trimmed) {
		return true
	}
	// A list marker is followed by a space, a tab or the end of the line. An ordered marker has
	// one to nine digits.
	markerEnds := func(rest string) bool {
		return rest == "" || rest[0] == ' ' || rest[0] == '\t'
	}
	if trimmed != "" && strings.ContainsRune("-*+", rune(trimmed[0])) && markerEnds(trimmed[1:]) {
		return true
	}
	digits := len(trimmed) - len(strings.TrimLeft(trimmed, "0123456789"))
	rest := trimmed[digits:]
	return digits >= 1 && digits <= 9 && rest != "" && (rest[0] == '.' || rest[0] == ')') &&
		markerEnds(rest[1:])
}

// containerContent strips the block quote markers and list markers that start line, each after
// at most three columns of indentation, and reports whether it stripped any.
func containerContent(line string) (string, bool) {
	nested := false
	for {
		columns, trimmed := indentation(line)
		if columns >= 4 {
			return line, nested
		}
		digits := len(trimmed) - len(strings.TrimLeft(trimmed, "0123456789"))
		marker := 0
		switch {
		case strings.HasPrefix(trimmed, ">"):
			marker = 1
		case trimmed != "" && strings.ContainsRune("-*+", rune(trimmed[0])):
			marker = 1
		case digits >= 1 && digits <= 9 && len(trimmed) > digits &&
			(trimmed[digits] == '.' || trimmed[digits] == ')'):
			marker = digits + 1
		}
		rest := trimmed[marker:]
		if marker == 0 || (trimmed[0] != '>' && rest != "" && rest[0] != ' ' && rest[0] != '\t') {
			return line, nested
		}
		line, nested = rest, true
	}
}

// atxHeading reports whether a line without its indentation is an ATX heading: one to six # and
// then a space, a tab or the end of the line.
func atxHeading(trimmed string) bool {
	hashes := len(trimmed) - len(strings.TrimLeft(trimmed, "#"))
	return hashes >= 1 && hashes <= 6 &&
		(hashes == len(trimmed) || trimmed[hashes] == ' ' || trimmed[hashes] == '\t')
}

// indentation returns the columns line is indented by, with a tab advancing to the next multiple
// of four as in CommonMark, and line without its indentation.
func indentation(line string) (int, string) {
	columns, index := 0, 0
	for ; index < len(line) && (line[index] == ' ' || line[index] == '\t'); index++ {
		if line[index] == '\t' {
			columns += 4 - columns%4
		} else {
			columns++
		}
	}
	return columns, line[index:]
}

// openingFence returns the run of three or more backticks or tildes that opens a fenced code
// block on a line without its indentation, or "" when the line opens none. A backtick fence's
// info string cannot contain a backtick.
func openingFence(trimmed string) string {
	for _, char := range "`~" {
		run := len(trimmed) - len(strings.TrimLeft(trimmed, string(char)))
		if run >= 3 && (char == '~' || !strings.ContainsRune(trimmed[run:], '`')) {
			return trimmed[:run]
		}
	}
	return ""
}

// closesFence reports whether line closes the fenced code block opened by fence: indented less
// than four columns, a run of the same character at least as long, and nothing after it but
// spaces or tabs.
func closesFence(line, fence string) bool {
	columns, trimmed := indentation(line)
	run := len(trimmed) - len(strings.TrimLeft(trimmed, fence[:1]))
	return columns < 4 && run >= len(fence) && strings.Trim(trimmed[run:], " \t") == ""
}

// thematicBreak matches a line of three or more *, - or _ characters of one kind, with spaces or
// tabs between them.
var thematicBreak = regexp.MustCompile(`^(?:(?:\*[ \t]*){3,}|(?:-[ \t]*){3,}|(?:_[ \t]*){3,})$`)

// htmlBlockKinds1to6 matches the start of the HTML blocks that can interrupt a paragraph: a
// <script>, <pre>, <style> or <textarea> element, a comment, a processing instruction, a
// declaration, CDATA, and one of the block-level tag names. Names match in any case, as
// cmark-gfm's scanners.re matches them, except that a declaration starts with <! and an uppercase
// letter only, as its [A-Z] requires.
const htmlBlockKinds1to6 = `<(?:script|pre|style|textarea)(?:[ \t\v\f\r\n>]|$)|<!--|<\?|(?-i:<![A-Z])|<!\[CDATA\[|</?(?:` +
	`address|article|aside|base|basefont|blockquote|body|caption|center|col|colgroup|dd|details|` +
	`dialog|dir|div|dl|dt|fieldset|figcaption|figure|footer|form|frame|frameset|h[1-6]|head|` +
	`header|hr|html|iframe|legend|li|link|main|menu|menuitem|nav|noframes|ol|optgroup|option|p|` +
	`param|section|source|summary|table|tbody|td|tfoot|th|thead|title|tr|track|ul)(?:[ \t\v\f\r\n>]|/>|$)`

// htmlBlockKind7 matches a line holding one whole open or closing tag in cmark-gfm's grammar
// (tagAttribute) and nothing else, the HTML block that cannot interrupt a paragraph.
const htmlBlockKind7 = `<[a-z][a-z0-9-]*` + tagAttribute + `*[ \t\v\f\r\n]*/?>[\t\f ]*$|` +
	`</[a-z][a-z0-9-]*[ \t\v\f\r\n]*>[\t\f ]*$`

// htmlBlock matches the start of any of the seven GitHub-flavored Markdown HTML blocks. Any other
// tag is inline and is part of the row it begins.
var htmlBlock = regexp.MustCompile(`(?i)^(?:` + htmlBlockKinds1to6 + `|` + htmlBlockKind7 + `)`)

// htmlInterruptsParagraph matches the start of an HTML block that can interrupt a paragraph.
var htmlInterruptsParagraph = regexp.MustCompile(`(?i)^(?:` + htmlBlockKinds1to6 + `)`)

// tagAttribute is cmark-gfm's attribute: spaces, a name, and optionally = and an unquoted,
// single-quoted or double-quoted value.
const tagAttribute = `(?:[ \t\v\f\r\n]+[a-z_:][a-z0-9:._-]*(?:[ \t\v\f\r\n]*=[ \t\v\f\r\n]*` +
	`(?:[^ \t\r\n\v\f"'=<>` + "`" + `\x00]+|'[^'\x00]*'|"[^"\x00]*"))?)`

// endAtBlankLine is the end condition of an HTML block that a blank line ends.
const endAtBlankLine = "\n"

// endAtRawTextClose is the end condition of a <script>, <pre>, <style> or <textarea> block, which
// cmark-gfm's _scan_html_block_end_1 ends at a line containing any of the four closing tags,
// whichever tag opened it.
const endAtRawTextClose = "</>"

// rawTextTags are the tags of the HTML block endAtRawTextClose ends.
var rawTextTags = []string{"script", "pre", "style", "textarea"}

// htmlBlockEnd returns the end condition of the HTML block a line without its indentation
// starts, or "" when it starts none, as GitHub-flavored Markdown's seven HTML block kinds define
// it: any of the closing tags of <script>, <pre>, <style> and <textarea> for those four, --> for a comment, ?> for a
// processing instruction, ]]> for CDATA, > for a declaration, and a blank line for a block-level
// tag or a line holding one whole tag. A line holding one whole tag cannot interrupt a
// paragraph, so CheckSentenceCatalog starts no block at one after a paragraph line.
func htmlBlockEnd(trimmed string) string {
	if !htmlBlock.MatchString(trimmed) {
		return ""
	}
	lower := strings.ToLower(trimmed)
	for _, tag := range rawTextTags {
		// cmark-gfm's spacechar, [ \t\v\f\r\n], or > after the name.
		if rest, found := strings.CutPrefix(lower, "<"+tag); found &&
			(rest == "" || strings.ContainsRune("> \t\v\f\r\n", rune(rest[0]))) {
			return endAtRawTextClose
		}
	}
	switch {
	case strings.HasPrefix(lower, "<!--"):
		return "-->"
	case strings.HasPrefix(lower, "<?"):
		return "?>"
	case strings.HasPrefix(lower, "<![cdata["):
		return "]]>"
	case strings.HasPrefix(lower, "<!"):
		return ">"
	}
	return endAtBlankLine
}

// htmlBlockEnds reports whether line meets end, an end condition htmlBlockEnd returned. Closing
// tags match in any case, as HTML's do.
func htmlBlockEnds(line, end string) bool {
	lower := strings.ToLower(line)
	switch end {
	case endAtBlankLine:
		return blankLine(line)
	case endAtRawTextClose:
		return slices.ContainsFunc(rawTextTags, func(tag string) bool {
			return strings.Contains(lower, "</"+tag+">")
		})
	}
	return strings.Contains(lower, end)
}
