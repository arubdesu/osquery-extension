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
		if !strings.HasPrefix(line, "|") {
			inTable = false
			continue
		}
		if strings.HasPrefix(line, "| ---") {
			continue
		}
		cells := strings.Split(strings.TrimSuffix(strings.TrimPrefix(line, "| "), " |"), " | ")
		if len(cells) != 3 {
			t.Errorf("%s: catalog row does not have three cells: %s", readme, line)
			continue
		}
		code := K(strings.Trim(cells[0], "`"))
		want, known := sentences[code]
		switch {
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
