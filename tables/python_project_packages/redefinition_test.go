package python_project_packages

import (
	"strings"
	"testing"
)

// TestTOMLRedefinitionRefused: a key or table defined twice, which BurntSushi/toml v1.6.0 decodes,
// makes uv.lock and poetry.lock malformed at that key's line and the Pipfile unusable, as uv's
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
		if got := parsePipfile([]byte(redefined + "[pipenv]\ninstall_search_all_sources = true\n")); got != pipfileUnusable {
			t.Errorf("Pipfile with %q: %v, want unusable", redefined, got)
		}
	}
}
