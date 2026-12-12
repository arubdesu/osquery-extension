package precommit_hooks

import (
	"fmt"
	"strings"
	"testing"
)

// hookSpot is one listed hook, compared field by field.
type hookSpot struct {
	hookID, kind, host, rev, language, languageVersion string
}

func spotsOf(result configResult) []hookSpot {
	spots := make([]hookSpot, 0, len(result.Entries))
	for _, entry := range result.Entries {
		spots = append(spots, hookSpot{entry.HookID, entry.RepoKind, entry.RepoHost, entry.Rev,
			entry.Language, entry.LanguageVersion})
	}
	return spots
}

// TestParseConfigLists: the configurations pre-commit 4.6.2's load_config accepts list each hook
// with the values as written, through aliases and merge keys, the last of a repeated key, and
// with keys pre-commit only warns about.
func TestParseConfigLists(t *testing.T) {
	for _, testCase := range []struct {
		name, data string
		want       []hookSpot
	}{
		{"basic", "repos:\n-   repo: https://github.com/pre-commit/pre-commit-hooks\n    rev: v6.0.0\n    hooks:\n    -   id: check-yaml\n    -   id: end-of-file-fixer\n",
			[]hookSpot{{"check-yaml", kindRemote, "github.com", "v6.0.0", "", ""},
				{"end-of-file-fixer", kindRemote, "github.com", "v6.0.0", "", ""}}},
		{"local and meta", "repos:\n- repo: local\n  hooks:\n  - id: pylint\n    name: pylint\n    entry: pylint\n    language: system\n- repo: meta\n  hooks:\n  - id: check-hooks-apply\n  - id: identity\n    language: unsupported\n",
			[]hookSpot{{"pylint", kindLocal, "", "", "system", ""},
				{"check-hooks-apply", kindMeta, "", "", "", ""},
				{"identity", kindMeta, "", "", "unsupported", ""}}},
		{"quoted rev and scp address", "repos:\n- repo: \"git@github.com:org/hooks.git\"\n  rev: \"1.0\"\n  hooks:\n  - id: \"x\"\n    language_version: python3.12\n",
			[]hookSpot{{"x", kindGit, "github.com", "1.0", "", "python3.12"}}},
		{"merge keys", "base: &base\n  id: ruff\n  language_version: \"3.12\"\nrepos:\n- repo: https://github.com/astral-sh/ruff-pre-commit\n  rev: v0.17.6\n  hooks:\n  - <<: *base\n  - <<: [{id: first}, {id: second}]\n  - <<: *base\n    id: own\n",
			[]hookSpot{{"ruff", kindRemote, "github.com", "v0.17.6", "", "3.12"},
				{"first", kindRemote, "github.com", "v0.17.6", "", ""},
				{"own", kindRemote, "github.com", "v0.17.6", "", "3.12"}}},
		{"repeated key", "repos:\n- repo: https://example.com/a\n  rev: v1\n  rev: v2\n  hooks: [{id: a}]\n",
			[]hookSpot{{"a", kindRemote, "example.com", "v2", "", ""}}},
		{"extra keys", "ci: {autofix: true}\nunknown_top: 1\nrepos:\n- repo: https://example.com/a\n  rev: v1\n  extra: 1\n  hooks:\n  - id: a\n    whatever: [1]\n",
			[]hookSpot{{"a", kindRemote, "example.com", "v1", "", ""}}},
		{"no repos", "repos: []\n", []hookSpot{}},
		{"str tag", "repos:\n- repo: https://example.com/a\n  rev: !!str 1.0\n  hooks: [{id: a}]\n",
			[]hookSpot{{"a", kindRemote, "example.com", "1.0", "", ""}}},
		{"aliased repo", "repos:\n- &r\n  repo: https://example.com/a\n  rev: v1\n  hooks: [{id: a}]\n- *r\n",
			[]hookSpot{{"a", kindRemote, "example.com", "v1", "", ""},
				{"a", kindRemote, "example.com", "v1", "", ""}}},
		{"byte order mark", "\ufeffrepos:\n- repo: https://example.com/a\n  rev: v1\n  hooks: [{id: a}]\n",
			[]hookSpot{{"a", kindRemote, "example.com", "v1", "", ""}}},
	} {
		result := parseConfig([]byte(testCase.data))
		if result.Malformed || result.Truncated || result.Dropped != 0 || result.DroppedValues != 0 {
			t.Errorf("%s: result = %+v, want a clean listing", testCase.name, result)
			continue
		}
		if got := spotsOf(result); fmt.Sprint(got) != fmt.Sprint(testCase.want) {
			t.Errorf("%s: hooks = %v, want %v", testCase.name, got, testCase.want)
		}
	}
}

// TestParseConfigMalformed: each of these makes pre-commit 4.6.2's load_config raise
// InvalidConfigError, so the file lists nothing.
func TestParseConfigMalformed(t *testing.T) {
	for _, testCase := range []struct{ name, data string }{
		{"empty", ""},
		{"equals", "x: =\nrepos: []\n"},
		{"hook_item_scalar", "repos:\n- repo: https://example.com/a\n  rev: v1\n  hooks: [a]\n"},
		{"hooks_missing", "repos:\n- repo: https://example.com/a\n  rev: v1\n"},
		{"id_int", "repos:\n- repo: https://example.com/a\n  rev: v1\n  hooks: [{id: 12}]\n"},
		{"id_missing", "repos:\n- repo: https://example.com/a\n  rev: v1\n  hooks: [{name: a}]\n"},
		{"language", "repos:\n- repo: https://example.com/a\n  rev: v1\n  hooks: [{id: a, language: cobol}]\n"},
		{"language_version_int", "repos:\n- repo: https://example.com/a\n  rev: v1\n  hooks: [{id: a, language_version: 3}]\n"},
		{"local_no_entry", "repos:\n- repo: local\n  hooks:\n  - {id: a, name: a, language: system}\n"},
		{"local_no_language", "repos:\n- repo: local\n  hooks:\n  - {id: a, name: a, entry: a}\n"},
		{"merge_scalar", "repos:\n- repo: https://example.com/a\n  rev: v1\n  hooks:\n  - <<: 3\n    id: a\n"},
		{"meta_entry", "repos:\n- repo: meta\n  hooks:\n  - id: identity\n    entry: x\n"},
		{"meta_id", "repos:\n- repo: meta\n  hooks:\n  - id: nope\n"},
		{"meta_language", "repos:\n- repo: meta\n  hooks:\n  - id: identity\n    language: python\n"},
		{"multidoc", "repos: []\n---\nrepos: []\n"},
		{"no_repos", "files: x\n"},
		{"repo_int", "repos:\n- repo: 3\n  rev: v1\n  hooks: [{id: a}]\n"},
		{"repo_item_scalar", "repos:\n- https://example.com/a\n"},
		{"repos_map", "repos: {a: b}\n"},
		{"rev_bool", "repos:\n- repo: https://example.com/a\n  rev: yes\n  hooks: [{id: a}]\n"},
		{"rev_date", "repos:\n- repo: https://example.com/a\n  rev: 2024-01-02\n  hooks: [{id: a}]\n"},
		{"rev_float", "repos:\n- repo: https://example.com/a\n  rev: 1.0\n  hooks: [{id: a}]\n"},
		{"rev_int", "repos:\n- repo: https://example.com/a\n  rev: 10\n  hooks: [{id: a}]\n"},
		{"rev_missing", "repos:\n- repo: https://example.com/a\n  hooks: [{id: a}]\n"},
		{"rev_null", "repos:\n- repo: https://example.com/a\n  rev:\n  hooks: [{id: a}]\n"},
		{"rev_on_local", "repos:\n- repo: local\n  rev: v1\n  hooks:\n  - {id: a, name: a, entry: a, language: system}\n"},
		{"syntax", "repos:\n- repo: [\n"},
		{"toplist", "- repo: https://example.com/a\n  rev: v1\n  hooks: [{id: a}]\n"},
		{"unhashable", "? [a]\n: b\nrepos: []\n"},
		{"unknown_tag", "repos:\n- repo: https://example.com/a\n  rev: !custom v1\n  hooks: [{id: a}]\n"},
		{"unknown_tag_elsewhere", "files: !!python/name:os.system\nrepos: []\n"},
	} {
		result := parseConfig([]byte(testCase.data))
		if !result.Malformed || len(result.Entries) != 0 {
			t.Errorf("%s: result = %+v, want the file refused", testCase.name, result)
		}
	}
	// The line of the node that decided it is reported.
	if result := parseConfig([]byte("repos:\n- repo: https://example.com/a\n  rev: 1.0\n  hooks: [{id: a}]\n")); result.ErrorLine != 3 {
		t.Errorf("error line = %d, want 3", result.ErrorLine)
	}
}

// TestParseConfigDrops: a hook whose id or revision is outside its grammar or contains a known
// credential format is dropped and counted, and a location or language version that cannot be
// reported is left out and counted, with the hook still listed.
func TestParseConfigDrops(t *testing.T) {
	token := "ghp_" + strings.Repeat("a1", 18)
	data := "repos:\n" +
		"- repo: https://example.com/a\n  rev: v1\n  hooks: [{id: 'has space'}, {id: " + token + "}, {id: ok}]\n" +
		"- repo: https://example.com/b\n  rev: 'v1 2'\n  hooks: [{id: b}]\n" +
		"- repo: https://user:pass@example.com/c\n  rev: v1\n  hooks: [{id: c}]\n" +
		"- repo: https://Example.com/d\n  rev: v1\n  hooks: [{id: d, language_version: /usr/bin/python3}]\n"
	result := parseConfig([]byte(data))
	want := []hookSpot{{"ok", kindRemote, "example.com", "v1", "", ""},
		{"c", kindRemote, "example.com", "v1", "", ""},
		{"d", kindRemote, "", "v1", "", ""}}
	if got := spotsOf(result); fmt.Sprint(got) != fmt.Sprint(want) || result.Dropped != 3 ||
		result.DroppedValues != 3 {
		t.Errorf("hooks = %v, dropped %d, values dropped %d; want %v, 3 and 3", got,
			result.Dropped, result.DroppedValues, want)
	}
}

// TestParseConfigTruncates: past maxEntriesPerFile hooks the rest are not listed, and a file that
// names one mapping through many aliases stops at the record budget.
func TestParseConfigTruncates(t *testing.T) {
	var many strings.Builder
	many.WriteString("repos:\n- repo: https://example.com/a\n  rev: v1\n  hooks:\n")
	for index := 0; index <= maxEntriesPerFile; index++ {
		fmt.Fprintf(&many, "  - id: h%d\n", index)
	}
	if result := parseConfig([]byte(many.String())); !result.Truncated ||
		len(result.Entries) != maxEntriesPerFile {
		t.Errorf("listed %d, truncated %v, want %d and truncated", len(result.Entries),
			result.Truncated, maxEntriesPerFile)
	}
	if result := parseConfig([]byte(aliasBomb())); !result.Truncated || result.Malformed {
		t.Errorf("alias bomb: listed %d, truncated %v, malformed %v, want it truncated",
			len(result.Entries), result.Truncated, result.Malformed)
	}
}

// aliasBomb is a configuration whose repos list names one repository with many hooks through
// many aliases, each a mapping with many keys.
func aliasBomb() string {
	var bomb strings.Builder
	bomb.WriteString("big: &big\n")
	for index := 0; index < 2000; index++ {
		fmt.Fprintf(&bomb, "  k%d: v\n", index)
	}
	bomb.WriteString("  id: x\nrepo: &r\n  repo: https://example.com/a\n  rev: v1\n  hooks: [")
	for index := 0; index < 1000; index++ {
		bomb.WriteString("*big, ")
	}
	bomb.WriteString("*big]\nrepos: [")
	for index := 0; index < 1000; index++ {
		bomb.WriteString("*r, ")
	}
	bomb.WriteString("*r]\n")
	return bomb.String()
}

// TestRepoLocation: each form git accepts gives its kind, the host only for a network location,
// and clean is false for anything that could be a credential.
func TestRepoLocation(t *testing.T) {
	for _, testCase := range []struct {
		raw, kind, host string
		clean           bool
	}{
		{"local", kindLocal, "", true},
		{"meta", kindMeta, "", true},
		{"https://github.com/pre-commit/pre-commit-hooks", kindRemote, "github.com", true},
		{"http://git.corp.example.com:8080/hooks", kindRemote, "git.corp.example.com:8080", true},
		{"ssh://git@git.corp.example.com/hooks.git", kindGit, "git.corp.example.com", true},
		{"git@github.com:org/hooks.git", kindGit, "github.com", true},
		{"alice@github.com:org/hooks.git", kindGit, "github.com", false},
		{"https://alice:secret@github.com/org/hooks", kindRemote, "github.com", false},
		{"https://github.com/org/hooks?token=abc", kindRemote, "github.com", false},
		{"https://GitHub.com/org/hooks", kindRemote, "", false},
		{"https://[::1]/hooks", kindRemote, "", false},
		{"file:///srv/hooks", kindFile, "", true},
		{"/srv/hooks", kindFile, "", true},
		{"../hooks", kindFile, "", true},
		{`C:\hooks`, kindFile, "", true},
		{"hooks", kindFile, "", true},
		{"ftp://example.com/hooks", "", "", false},
		{"https://example.com/" + strings.Repeat("a", maxRepoLen), "", "", false},
	} {
		got, clean := repoLocation(testCase.raw)
		if got.Kind != testCase.kind || got.Host != testCase.host || clean != testCase.clean {
			t.Errorf("repoLocation(%q) = %+v, %v; want %s, %q, %v", testCase.raw, got, clean,
				testCase.kind, testCase.host, testCase.clean)
		}
	}
}

// TestValueGrammars: the id, revision and language version grammars.
func TestValueGrammars(t *testing.T) {
	for _, testCase := range []struct {
		check func(string) bool
		value string
		want  bool
	}{
		{validHookID, "end-of-file-fixer", true},
		{validHookID, "ruff_check.v2+x", true},
		{validHookID, "-leading", false},
		{validHookID, strings.Repeat("a", maxHookIDLen+1), false},
		{validRev, "v6.0.0", true},
		{validRev, "cc3b3aa750dede728c7b218135ccb7d4fe36a59f", true},
		{validRev, "refs/tags/v1", true},
		{validRev, "v1..2", false},
		{validRev, "a//b", false},
		{validRev, "branch/", false},
		{validRev, "v1~1", false},
		{validLanguageVersion, "python3.12", true},
		{validLanguageVersion, "default", true},
		{validLanguageVersion, "/usr/bin/python3", false},
	} {
		if got := testCase.check(testCase.value); got != testCase.want {
			t.Errorf("check(%q) = %v, want %v", testCase.value, got, testCase.want)
		}
	}
}
