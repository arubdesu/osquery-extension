package testutil

import (
	"os"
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
// names the codes the table can never emit, which need no row.
func CheckSentenceCatalog[K ~string](t testing.TB, readme string, sentences map[K]string,
	unreachable ...K) {
	t.Helper()
	data, err := os.ReadFile(readme)
	if err != nil {
		t.Fatal(err)
	}
	documented := make(map[K]bool)
	tables := 0
	inTable := false
	for line := range strings.Lines(string(data)) {
		line = strings.TrimRight(line, "\r\n")
		if line == catalogHeader {
			inTable = true
			tables++
			continue
		}
		if !inTable {
			continue
		}
		// A GitHub-flavored Markdown table ends at a blank line or at the start of another
		// block. Its rows need no leading or trailing pipe, so every other line is a row and
		// is checked, rather than only the lines that start with a pipe.
		if strings.TrimSpace(line) == "" || startsBlock(line) {
			inTable = false
			continue
		}
		cells := catalogCells(line)
		if delimiterRow(cells) {
			continue
		}
		if len(cells) != 3 {
			t.Errorf("%s: catalog row does not have three cells: %s", readme, line)
			continue
		}
		code := K(strings.Trim(cells[0], "`"))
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
	if tables == 0 {
		t.Fatalf("%s: no catalog table with header %q", readme, catalogHeader)
	}
	for code := range sentences {
		if !documented[code] && !slices.Contains(unreachable, code) {
			t.Errorf("%s: %q has a sentence and no catalog row", readme, code)
		}
	}
}

// catalogCells splits a table row into its cells as GitHub-flavored Markdown does: the outer
// pipes are optional, a pipe escaped as \| is part of its cell, and each cell is trimmed.
func catalogCells(line string) []string {
	line = strings.TrimSpace(line)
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
			cells = append(cells, strings.TrimSpace(cell.String()))
			cell.Reset()
		default:
			cell.WriteByte(line[index])
		}
	}
	return append(cells, strings.TrimSpace(cell.String()))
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

// startsBlock reports whether line starts a block that ends a table: a heading, a block quote,
// a fenced code block, an HTML block or a list item.
func startsBlock(line string) bool {
	trimmed := strings.TrimLeft(line, " ")
	for _, prefix := range []string{"#", ">", "```", "~~~", "<", "- ", "* ", "+ "} {
		if strings.HasPrefix(trimmed, prefix) {
			return true
		}
	}
	digits := len(trimmed) - len(strings.TrimLeft(trimmed, "0123456789"))
	rest := trimmed[digits:]
	return digits > 0 && (strings.HasPrefix(rest, ". ") || strings.HasPrefix(rest, ") "))
}
