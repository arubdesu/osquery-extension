package python_project_packages

import (
	"strings"
	"testing"
)

// TestTOMLRedefinitionRefused: a key or table defined twice, which BurntSushi/toml v1.6.0 decodes,
// makes uv.lock and poetry.lock malformed at that key's line and the Pipfile a redefinition, as uv's
// toml crate 1.1.8 (`duplicate key` in de/parser/document.rs), Poetry's tomllib or tomli
// (`Cannot overwrite a value`, `Cannot mutate immutable namespace`) and pipenv's tomlkit 0.15.0
// (`KeyAlreadyPresent`) and its tomllib fallback refuse it.
func TestTOMLRedefinitionRefused(t *testing.T) {
	uv := uvLock(uvRegistry("idna", "3.10"))
	poetry := poetryLock("2.1", poetryPackage("requests", "2.32.3", `groups = ["main"]`, poetryFiles))
	for _, redefined := range []string{"note.a = 1\nnote = 2\n", "note = { a = 1 }\nnote.b = 2\n"} {
		for name, testCase := range map[string]struct {
			result parseResult
			line   int
		}{
			"uv.lock":     {parseUV([]byte(uv + redefined)), strings.Count(uv, "\n") + 2},
			"poetry.lock": {parsePoetry([]byte(poetry + redefined)), strings.Count(poetry, "\n") + 2},
		} {
			if !testCase.result.Malformed || testCase.result.ErrorLine != testCase.line || len(testCase.result.Entries) != 0 {
				t.Errorf("%s with %q: %+v, want malformed at line %d", name, redefined, testCase.result, testCase.line)
			}
		}
		if got := parsePipfile([]byte(redefined + "[pipenv]\ninstall_search_all_sources = true\n")); got != pipfileRedefinition {
			t.Errorf("Pipfile with %q: %v, want a redefinition", redefined, got)
		}
	}
}

// TestTOMLRedefinitionBeforeDecoderError: a key or table defined twice whose value ends on a line
// before the decoder's error line makes uv.lock and poetry.lock malformed at the key's line, as
// tomllib and tomli 2.5.0 stop there first (`Cannot overwrite a value`), and a Pipfile whose
// decoder error is a number past its range after such a key a redefinition with that line, not an
// unreadable number. A Pipfile with a syntax error there stays unusable. An error on the key's line
// or an earlier one keeps the decoder's line. uv's toml crate checks the whole file's syntax first
// and reports the later syntax error's line, which this table does not follow.
func TestTOMLRedefinitionBeforeDecoderError(t *testing.T) {
	uv := uvLock(uvRegistry("idna", "3.10"))
	poetry := poetryLock("2.1", poetryPackage("requests", "2.32.3", `groups = ["main"]`, poetryFiles))
	for _, after := range []string{"bad = =\n", "n = 99999999999999999999\n", "n = 1e999\n"} {
		redefined := "note.a = 1\nnote = 2\n" + after
		for name, testCase := range map[string]struct {
			result parseResult
			line   int
		}{
			"uv.lock":     {parseUV([]byte(uv + redefined)), strings.Count(uv, "\n") + 2},
			"poetry.lock": {parsePoetry([]byte(poetry + redefined)), strings.Count(poetry, "\n") + 2},
		} {
			if !testCase.result.Malformed || testCase.result.NumberUnreadable ||
				testCase.result.ErrorLine != testCase.line || len(testCase.result.Entries) != 0 {
				t.Errorf("%s with %q: %+v, want malformed at line %d", name, redefined, testCase.result,
					testCase.line)
			}
		}
		want := parseResult{Pipfile: pipfileRedefinition, ErrorLine: 4}
		if after == "bad = =\n" {
			want = parseResult{Pipfile: pipfileUnusable}
		}
		got := parsePipfileResult([]byte("[pipenv]\ninstall_search_all_sources = true\n" + redefined))
		if got.Pipfile != want.Pipfile || got.ErrorLine != want.ErrorLine {
			t.Errorf("Pipfile with %q: %v at line %d, want %v at line %d", redefined, got.Pipfile,
				got.ErrorLine, want.Pipfile, want.ErrorLine)
		}
	}
	for _, redefined := range []string{"note.a = 1\nnote = 2 bad\n", "bad = =\nnote.a = 1\nnote = 2\n"} {
		line := strings.Count(poetry, "\n") + 2
		if strings.HasPrefix(redefined, "bad") {
			line = strings.Count(poetry, "\n") + 1
		}
		if result := parsePoetry([]byte(poetry + redefined)); !result.Malformed || result.ErrorLine != line {
			t.Errorf("poetry.lock with %q: %+v, want malformed at line %d", redefined, result, line)
		}
	}
}

// TestTOMLDottedKeyThroughArrayOfTables: a dotted key whose path goes through an array of tables
// makes poetry.lock malformed at its line and the Pipfile a redefinition, as Poetry's tomllib or tomli
// 2.5.0 (`Cannot redefine namespace` in `key_value_rule`) and pipenv's tomlkit 0.15.0 and its
// tomllib fallback refuse it, and uv.lock is read, as uv's toml crate 1.1.8 reads the key into the
// array's last table.
func TestTOMLDottedKeyThroughArrayOfTables(t *testing.T) {
	const through = "[[note.items]]\n[note]\nitems.child.value = 1\n"
	uv := uvLock(uvRegistry("idna", "3.10"))
	if result := parseUV([]byte(uv + through)); result.Malformed || len(result.Entries) != 1 {
		t.Errorf("uv.lock: %+v, want idna listed", result)
	}
	poetry := poetryLock("2.1", poetryPackage("requests", "2.32.3", `groups = ["main"]`, poetryFiles))
	if result := parsePoetry([]byte(poetry + through)); !result.Malformed ||
		result.ErrorLine != strings.Count(poetry, "\n")+3 || len(result.Entries) != 0 {
		t.Errorf("poetry.lock: %+v, want malformed at line %d", result, strings.Count(poetry, "\n")+3)
	}
	if got := parsePipfile([]byte("[pipenv]\ninstall_search_all_sources = true\n" + through)); got != pipfileRedefinition {
		t.Errorf("Pipfile: %v, want a redefinition", got)
	}
}
