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
// still ends at a blank line or at another block, but a row may start with an inline tag or with
// a # that is not a heading. A header not followed at once by a three-cell delimiter row is not
// a table in GitHub-flavored Markdown, and fails.
func TestCheckSentenceCatalogReadsEveryRow(t *testing.T) {
	sentences := map[string]string{"one": "the first sentence", "two": "the second sentence"}
	header := catalogHeader + "\n| --- | --- | --- |\n"
	for _, tc := range []struct {
		name, readme string
		fails        bool
	}{
		{"outer pipes", header + "| `one` | the first sentence | none |\n| `two` | the second sentence | none |\n", false},
		{"no outer pipes", header + "`one` | the first sentence | none\n`two` | the second sentence | none\n", false},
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
		{"two-cell delimiter", catalogHeader + "\n| --- | --- |\n| `one` | the first sentence | none |\n| `two` | the second sentence | none |\n", true},
		{"no delimiter", catalogHeader + "\n| `one` | the first sentence | none |\n| `two` | the second sentence | none |\n", true},
		{"no delimiter beside a valid table", header + "| `one` | the first sentence | none |\n| `two` | the second sentence | none |\n\n" + catalogHeader + "\n\n", true},
		{"header on the last line", header + "| `one` | the first sentence | none |\n| `two` | the second sentence | none |\n\n" + catalogHeader, true},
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
