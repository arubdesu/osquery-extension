package precommit_hooks

import (
	"fmt"
	"strings"
	"testing"
	"unicode"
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
		{"merge keys", "base: &base\n  id: ruff\n  language_version: \"3.12\"\nrepos:\n- repo: https://github.com/astral-sh/ruff-pre-commit\n  rev: v0.17.6\n  hooks:\n  - <<: *base\n  - <<: *base\n    id: own\n",
			[]hookSpot{{"ruff", kindRemote, "github.com", "v0.17.6", "", "3.12"},
				{"own", kindRemote, "github.com", "v0.17.6", "", "3.12"}}},
		{"repeated key", "repos:\n- repo: https://example.com/a\n  rev: v1\n  rev: v2\n  hooks: [{id: a}]\n",
			[]hookSpot{{"a", kindRemote, "example.com", "v2", "", ""}}},
		{"extra keys", "ci: {autofix: true}\nunknown_top: 1\nrepos:\n- repo: https://example.com/a\n  rev: v1\n  extra: 1\n  hooks:\n  - id: a\n    whatever: [1]\n",
			[]hookSpot{{"a", kindRemote, "example.com", "v1", "", ""}}},
		{"no repos", "repos: []\n", []hookSpot{}},
		// PyYAML returns the string it constructed for a mapping tagged !!str for every alias to
		// it, though a later merge retags its `=` key.
		{"aliased str mapping", "a: &m !!str {=: local}\nb: {<<: *m}\nrepos:\n- repo: *m\n  hooks:\n  - {id: lint, name: lint, entry: lint, language: system}\n",
			[]hookSpot{{"lint", kindLocal, "", "", "system", ""}}},
		// A line feed alone with the tag `!` is a string: PyYAML picks the resolvers by the
		// first character, and none is registered for a line feed.
		{"line feed with the tag !", "repos:\n- repo: local\n  hooks:\n  - {id: a, name: ! \"\\n\", entry: echo, language: system}\n",
			[]hookSpot{{"a", kindLocal, "", "", "system", ""}}},
		// Python's float() reads a signed nan after the sign construct_yaml_float removes.
		{"signed nan", "x: [!!float \" +nan\", !!float \" -nan\", !!float \"1:+nan\", !!float \"1:-NaN\"]\nrepos: []\n", []hookSpot{}},
		// libyaml ends a line at NEL, LS and PS too, so a `%YAML 1.2` directive or a comment can
		// end there.
		{"directive ended by NEL", "%YAML 1.2\u0085---\nrepos:\n- repo: https://example.com/a\n  rev: v1\n  hooks: [{id: a}]\n",
			[]hookSpot{{"a", kindRemote, "example.com", "v1", "", ""}}},
		{"directive after a comment ended by LS", "# comment\u2028%YAML 1.2\n---\nrepos: []\n", []hookSpot{}},
		{"directive ended by PS after a comment", "%YAML 1.2 # x\u2029---\nrepos: []\n", []hookSpot{}},
		{"str tag", "repos:\n- repo: https://example.com/a\n  rev: !!str 1.0\n  hooks: [{id: a}]\n",
			[]hookSpot{{"a", kindRemote, "example.com", "1.0", "", ""}}},
		{"aliased repo", "repos:\n- &r\n  repo: https://example.com/a\n  rev: v1\n  hooks: [{id: a}]\n- *r\n",
			[]hookSpot{{"a", kindRemote, "example.com", "v1", "", ""},
				{"a", kindRemote, "example.com", "v1", "", ""}}},
		{"byte order mark", "\ufeffrepos:\n- repo: https://example.com/a\n  rev: v1\n  hooks: [{id: a}]\n",
			[]hookSpot{{"a", kindRemote, "example.com", "v1", "", ""}}},
		{"YAML 1.2 directive", "# comment\n%YAML 1.2 # libyaml accepts 1.1 and 1.2\n---\nrepos:\n- repo: https://example.com/a\n  rev: v1\n  hooks: [{id: a}]\n",
			[]hookSpot{{"a", kindRemote, "example.com", "v1", "", ""}}},
		{"cyclic merge in construction order", "base: &base {id: first}\na: &a {<<: [*base, &b {<<: [*a, {id: second}], name: n, entry: e, language: system}]}\nrepos:\n- repo: local\n  hooks:\n  - *b\n",
			[]hookSpot{{"second", kindLocal, "", "", "system", ""}}},
		{"non-specific tag on a quoted scalar", "repos:\n- repo: https://example.com/a\n  rev: v1\n  hooks:\n  - {id: ! 'check', e: ! \"12\", ! '<<': {language: system}}\n",
			[]hookSpot{{"check", kindRemote, "example.com", "v1", "system", ""}}},
		{"merge wrapper tag", "repos:\n- <<: !unused {repo: local}\n  hooks: [{id: a, name: a, entry: a, language: system}]\n",
			[]hookSpot{{"a", kindLocal, "", "", "system", ""}}},
		{"pairs and omap keys", "repos:\n- repo: https://example.com/a\n  rev: v1\n  hooks: [{id: a}]\nextra: !!omap [{[x]: v}]\n",
			[]hookSpot{{"a", kindRemote, "example.com", "v1", "", ""}}},
		{"alias to a retagged value key", "extra: {&id !!value first: 0}\nrepos:\n- repo: https://example.com/a\n  rev: v1\n  hooks: [{id: *id}]\n",
			[]hookSpot{{"first", kindRemote, "example.com", "v1", "", ""}}},
		{"decimal at the digit limit", "repos:\n- repo: https://example.com/a\n  rev: v1\n  hooks: [{id: a}]\nextra: [" + strings.Repeat("1", maxIntDigits) + ", 0" + strings.Repeat("1", 5000) + "]\n",
			[]hookSpot{{"a", kindRemote, "example.com", "v1", "", ""}}},
		{"tagged merge key", "d: &d {id: check}\nrepos:\n- repo: https://example.com/a\n  rev: v1\n  hooks:\n  - {!!merge \"<<\": *d}\n  - {id: a, !!merge \"x\": {id: b}}\n",
			[]hookSpot{{"check", kindRemote, "example.com", "v1", "", ""},
				{"a", kindRemote, "example.com", "v1", "", ""}}},
		{"aliased merge key", "d: &d {id: check}\nfirst: {&k <<: *d}\nrepos:\n- repo: https://example.com/a\n  rev: v1\n  hooks:\n  - {*k : *d}\n",
			[]hookSpot{{"check", kindRemote, "example.com", "v1", "", ""}}},
		{"merge chain", mergeChain(17), []hookSpot{{"deep", kindRemote, "example.com", "v1", "", ""}}},
		{"merge of itself", "repos:\n- repo: https://example.com/a\n  rev: v1\n  hooks:\n  - &h {<<: *h, id: x}\n",
			[]hookSpot{{"x", kindRemote, "example.com", "v1", "", ""}}},
		{"value keys", "=: 1\nrepos:\n- repo: https://example.com/a\n  rev: v1\n  hooks:\n  - {!!value id: a, extra: {=: value}}\n",
			[]hookSpot{{"a", kindRemote, "example.com", "v1", "", ""}}},
		{"constructed tags", "repos:\n- repo: https://example.com/a\n  rev: v1\n  hooks:\n  - id: a\n    e: [!!float 1.5, !!bool YES, !!null x, !!int 0x1F, !!binary \"ab==cd\", !!timestamp 2024-02-29, !!omap [{a: 1}], !!set {a}]\n    3: non-string key in a hook\n",
			[]hookSpot{{"a", kindRemote, "example.com", "v1", "", ""}}},
		// The highest place value of 174 base-60 parts, 60^173, is below the largest double.
		{"float with 174 base-60 parts", "extra: !!float 1" + strings.Repeat(":0", 173) + ".0\nrepos:\n- repo: https://example.com/a\n  rev: v1\n  hooks: [{id: a}]\n",
			[]hookSpot{{"a", kindRemote, "example.com", "v1", "", ""}}},
		{"pairs of a flattened mapping", "base: &m {<<: {a: b}}\nextra: !!pairs [*m]\nrepos:\n- repo: https://example.com/b\n  rev: v1\n  hooks:\n  - id: ok\n",
			[]hookSpot{{"ok", kindRemote, "example.com", "v1", "", ""}}},
		{"empty pairs and omap hooks", "repos:\n- repo: https://example.com/a\n  rev: v1\n  hooks: !!pairs []\n- repo: https://example.com/b\n  rev: v1\n  hooks: !!omap []\n- repo: https://example.com/c\n  rev: v1\n  hooks: [{id: ok}]\n",
			[]hookSpot{{"ok", kindRemote, "example.com", "v1", "", ""}}},
		{"empty pairs repos", "repos: !!pairs []\n", []hookSpot{}},
		{"decimal digits of other scripts", "repos:\n- repo: https://example.com/a\n  rev: v1\n  hooks: [{id: a}]\nextra: [!!int '١٢', !!int '0١٧', !!int '0x١F', !!int '١:٣٠', !!int '𝟏𝟐', !!float '١.٥e٣', !!float '١:٣٠.٥', !!float 1e999]\n",
			[]hookSpot{{"a", kindRemote, "example.com", "v1", "", ""}}},
		{"value mappings", "x: !!str {=: hello}\nb: !!bool {=: yes}\ni: !!int {=: '12'}\nbin: !!binary {=: aGk=}\nrepos:\n- repo: !!str {=: https://example.com/a}\n  rev: v1\n  hooks:\n  - {!!str {=: id}: !!str {x: !!int bad, =: check}, language: !!str {=: {=: python}}}\n  - {id: !!str {=: !!int nope, !!value x: two}}\n",
			[]hookSpot{{"check", kindRemote, "example.com", "v1", "python", ""},
				{"nope", kindRemote, "example.com", "v1", "", ""}}},
		{"value mapping through an alias", "v: &v check\n" + "repos:\n- repo: https://example.com/a\n  rev: v1\n  hooks: " + "[{id: !!str {=: *v}}]\n",
			[]hookSpot{{"check", kindRemote, "example.com", "v1", "", ""}}},
		{"verbatim standard tag", "repos:\n- repo: https://example.com/a\n  rev: v1\n  hooks: [{id: !<tag:yaml.org,2002:str> a, e: &e !!str b}]\n",
			[]hookSpot{{"a", kindRemote, "example.com", "v1", "", ""}}},
		{"standard tags through percent escapes", "repos:\n- repo: https://example.com/a\n  rev: !<tag:yaml.org,2002:%73tr> v1\n  hooks: [{id: !!%73tr a, e: !<tag:yaml.org,2002:%73tr> b, f: !<%21> 'c'}]\n",
			[]hookSpot{{"a", kindRemote, "example.com", "v1", "", ""}}},
		{"YAML directive then a comment", "%YAML 1.2#comment\n---\n" + "repos:\n- repo: https://example.com/a\n  rev: v1\n  hooks: " + "[{id: a}]\n",
			[]hookSpot{{"a", kindRemote, "example.com", "v1", "", ""}}},
		// libyaml gives an empty plain scalar with the tag `!` no implicit resolution, so
		// CSafeLoader constructs "", a string, at the end of the file too.
		{"empty scalars with the non-specific tag", "repos:\n- repo: local\n  hooks:\n  - id: a\n    name: !\n    entry: &e !<!> # c\n    language: system\n    alias: !",
			[]hookSpot{{"a", kindLocal, "", "", "system", ""}}},
		// A tag on a line after the anchor is the scalar's when it is not a mapping key's.
		{"empty scalar tagged on the line after its anchor", "x: [&b # c\n  ! , y]\nrepos:\n- repo: local\n  hooks:\n  - id: check\n    name: &a\n      !\n    entry: *b\n    language: system\n",
			[]hookSpot{{"check", kindLocal, "", "", "system", ""}}},
		// An empty mapping key tagged `!` is the string "", which a repos item may have.
		{"empty key with the non-specific tag", "repos:\n- repo: local\n  ! : x\n  hooks: [{id: a, name: a, entry: a, language: system}]\n",
			[]hookSpot{{"a", kindLocal, "", "", "system", ""}}},
		// In a flow collection no simple key can start after an anchor, so a tag on a later line
		// is the anchored scalar's, whatever follows it.
		{"flow key tagged on the line after its anchor", "repos:\n- {repo: local, ? &k\n  ! : 1, hooks: [{id: a, name: *k, entry: e, language: system}]}\n",
			[]hookSpot{{"a", kindLocal, "", "", "system", ""}}},
		{"flow sequence key tagged after its anchor and a comment line", "x: [? &k # c\n  # c\n  ! : 1]\nrepos:\n- {repo: local, hooks: [{id: a, name: *k, entry: e, language: system}]}\n",
			[]hookSpot{{"a", kindLocal, "", "", "system", ""}}},
		{"CR line endings", "repos:\r- repo: https://example.com/a\r  rev: v1\r  hooks:\r  - id: ! 'x'\r",
			[]hookSpot{{"x", kindRemote, "example.com", "v1", "", ""}}},
	} {
		result := parseConfig([]byte(testCase.data))
		if result.Malformed || result.Truncated || result.Dropped != 0 || result.DroppedValues != 0 ||
			result.Undecided || result.PythonDependent || result.Ambiguous != 0 {
			t.Errorf("%s: result = %+v, want a clean listing", testCase.name, result)
			continue
		}
		if got := spotsOf(result); fmt.Sprint(got) != fmt.Sprint(testCase.want) {
			t.Errorf("%s: hooks = %v, want %v", testCase.name, got, testCase.want)
		}
	}
}

// TestParseConfigMergeOrder: where a value depends on which of several merged mappings wins, and
// PyYAML 6.0.3 (the first of a merged sequence wins) and 6.0.4 (the last wins, except for keys
// that are the same Python string object) disagree, the hook is not listed when its id, revision
// or hooks list depends on it, the value is left out when it is a language, language version or
// repository kind or host, and the file lists nothing when one version refuses it. Where both
// agree the hook is listed as before. Each case's values in both versions are those of
// pre-commit 4.7.0's load_config under PyYAML 6.0.4 with libyaml, and with 6.0.3's
// flatten_mapping substituted.
func TestParseConfigMergeOrder(t *testing.T) {
	repo := "- repo: https://example.com/a\n  rev: v1\n  hooks:\n"
	hook := func(id, language, languageVersion string) hookSpot {
		return hookSpot{id, kindRemote, "example.com", "v1", language, languageVersion}
	}
	for _, testCase := range []struct {
		name, data string
		// undecided is set when one version refuses the file, and refused when both do.
		undecided, refused bool
		ambiguous          int
		want               []hookSpot
	}{
		{name: "id from a merged sequence", data: "repos:\n" + repo +
			"  - <<: [{id: first}, {id: second}]\n", ambiguous: 1, want: []hookSpot{}},
		{name: "language from a merged sequence", data: "repos:\n" + repo +
			"  - id: a\n    <<: [{language: python}, {language: node}]\n", ambiguous: 1,
			want: []hookSpot{hook("a", "", "")}},
		{name: "language version from a merged sequence", data: "repos:\n" + repo +
			"  - id: a\n    <<: [{language_version: '3.12'}, {language_version: '3.13'}]\n",
			ambiguous: 1, want: []hookSpot{hook("a", "", "")}},
		{name: "language version one version leaves out", data: "repos:\n" + repo +
			"  - id: a\n    <<: [{language_version: /usr/bin/python3}, {language_version: '3.12'}]\n",
			ambiguous: 1, want: []hookSpot{hook("a", "", "")}},
		{name: "rev from a merged sequence", data: "repos:\n- repo: https://example.com/a\n" +
			"  <<: [{rev: v1}, {rev: v2}]\n  hooks: [{id: a}, {id: b}]\n", ambiguous: 2,
			want: []hookSpot{}},
		{name: "repository host from a merged sequence", data: "repos:\n- <<: [{repo: " +
			"https://one.example.com/a}, {repo: https://two.example.com/a}]\n  rev: v1\n" +
			"  hooks: [{id: a, language: python}]\n", ambiguous: 1,
			want: []hookSpot{{"a", kindRemote, "", "v1", "python", ""}}},
		{name: "repository kind from a merged sequence", data: "repos:\n- <<: [{repo: " +
			"https://example.com/a}, {repo: 'git@example.com:a'}]\n  rev: v1\n  hooks: [{id: a}]\n",
			ambiguous: 1, want: []hookSpot{{"a", "", "example.com", "v1", "", ""}}},
		{name: "hooks from a merged sequence", data: "repos:\n- repo: https://example.com/a\n" +
			"  rev: v1\n  <<: [{hooks: [{id: a}]}, {hooks: [{id: b}, {id: c}]}]\n" +
			"- repo: https://example.com/b\n  rev: v1\n  hooks: [{id: kept}]\n", ambiguous: 2,
			want: []hookSpot{hook("kept", "", "")}},
		{name: "repos from a merged sequence", data: "<<: [{repos: [{repo: https://example.com/a, " +
			"rev: v1, hooks: [{id: a}]}]}, {repos: [{repo: https://example.com/b, rev: v1, " +
			"hooks: [{id: b}]}]}]\n", ambiguous: 1, want: []hookSpot{}},
		{name: "id through a nested merge", data: "a: &a {id: x}\nb: &b {<<: *a, language: python}\n" +
			"c: &c {id: y}\nrepos:\n" + repo + "  - <<: [*b, *c]\n", ambiguous: 1, want: []hookSpot{}},
		{name: "a key mapping a merge binds to a new list", data: "key: &k !!str {=: id, <<: {x: y}}\n" +
			"repos:\n" + repo + "  - <<: [{*k : first}, {<<: *k, *k : second}]\n", ambiguous: 1,
			want: []hookSpot{}},
		{name: "language one version refuses", data: "repos:\n" + repo +
			"  - id: a\n    <<: [{language: python}, {language: cobol}]\n", undecided: true},
		{name: "constructor only 6.0.3 runs", data: "repos:\n" + repo +
			"  - id: a\n    <<: [{a: 1}, {a: !!int bad}]\n", undecided: true},
		{name: "meta or a hook repository", data: "repos:\n- <<: [{repo: meta}, {repo: " +
			"https://example.com/a}]\n  hooks: [{id: identity}]\n", undecided: true},
		{name: "both refuse", data: "repos:\n" + repo + "  - <<: [{id: 1}, {id: 2}]\n", refused: true},
		{name: "one mapping sets the key", data: "repos:\n" + repo +
			"  - <<: [{id: a}, {language: python}]\n", want: []hookSpot{hook("a", "python", "")}},
		{name: "every mapping sets the same value", data: "repos:\n" + repo +
			"  - id: a\n    <<: [{language: python}, {language: python}]\n",
			want: []hookSpot{hook("a", "python", "")}},
		{name: "the hook sets the key", data: "repos:\n" + repo +
			"  - <<: [{id: first}, {id: second}]\n    id: own\n", want: []hookSpot{hook("own", "", "")}},
		{name: "two merge keys", data: "repos:\n" + repo + "  - {<<: {id: first}, <<: {id: second}}\n",
			want: []hookSpot{hook("second", "", "")}},
		{name: "one key node with two values", data: "x: &x {&k id: one}\ny: &y {*k : two}\n" +
			"repos:\n" + repo + "  - <<: [*x, *y]\n", want: []hookSpot{hook("one", "", "")}},
		{name: "one mapping twice", data: "d: &d {id: a, language: python}\nrepos:\n" + repo +
			"  - <<: [*d, *d]\n", want: []hookSpot{hook("a", "python", "")}},
		{name: "equal hooks lists", data: "repos:\n- repo: https://example.com/a\n  rev: v1\n" +
			"  <<: [{hooks: [{id: a}]}, {hooks: [{id: a}]}]\n", want: []hookSpot{hook("a", "", "")}},
		{name: "a key this table does not read", data: "repos:\n" + repo +
			"  - id: a\n    <<: [{x: first}, {x: second}]\n", want: []hookSpot{hook("a", "", "")}},
		{name: "one merged mapping", data: "d: &d {id: a, language_version: '3.12'}\nrepos:\n" +
			repo + "  - <<: *d\n", want: []hookSpot{hook("a", "", "3.12")}},
		{name: "a merged mapping's own key", data: "a: &a {id: x}\nb: &b {<<: *a, id: y}\nrepos:\n" +
			repo + "  - <<: *b\n", want: []hookSpot{hook("y", "", "")}},
	} {
		result := parseConfig([]byte(testCase.data))
		if result.Undecided != testCase.undecided || result.Malformed != testCase.refused ||
			result.Ambiguous != testCase.ambiguous || result.Truncated || result.Dropped != 0 ||
			result.DroppedValues != 0 {
			t.Errorf("%s: result = %+v, want undecided %v, refused %v, %d ambiguous",
				testCase.name, result, testCase.undecided, testCase.refused, testCase.ambiguous)
			continue
		}
		if got := spotsOf(result); testCase.want != nil && fmt.Sprint(got) != fmt.Sprint(testCase.want) {
			t.Errorf("%s: hooks = %v, want %v", testCase.name, got, testCase.want)
		}
		if (testCase.undecided || testCase.refused) && len(result.Entries) != 0 {
			t.Errorf("%s: %d hooks listed from a file one version refuses", testCase.name,
				len(result.Entries))
		}
	}
}

// TestParseConfigMalformed: each of these makes pre-commit 4.6.2's load_config raise
// InvalidConfigError, so the file lists nothing.
func TestParseConfigMalformed(t *testing.T) {
	for _, testCase := range []struct{ name, data string }{
		{"empty", ""},
		// `!`, `&` and `*` with the tag `!` resolve as !!yaml, which SafeConstructor has no
		// constructor for.
		{"yaml_bang", "x: ! '!'\nrepos:\n- repo: https://example.com/a\n  rev: v1\n  hooks: [{id: a}]\n"},
		{"yaml_ampersand", "x: ! '&'\nrepos: []\n"},
		{"yaml_star", "x: ! \"*\"\nrepos: []\n"},
		{"yaml_bang_line_feed", "x: ! \"!\\n\"\nrepos: []\n"},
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
		{"cyclic_merge_hides_id", "a: &a {<<: {id: check}, <<: &b {<<: *a}}\nrepos:\n- repo: https://example.com/a\n  rev: v1\n  hooks:\n  - *b\n"},
		{"non_specific_tag_bool", "repos:\n- repo: https://example.com/a\n  rev: v1\n  hooks:\n  - id: ! 'yes'\n"},
		{"pairs_merge_key", "repos:\n- repo: https://example.com/a\n  rev: v1\n  hooks: [{id: a}]\nextra: !!pairs [{<<: {k: v}}]\n"},
		{"pairs_value_key", "repos:\n- repo: https://example.com/a\n  rev: v1\n  hooks: [{id: a}]\nextra: !!pairs [{[x]: v}, {=: 1}]\n"},
		{"alias_to_value_key_before_retag", "x: {&k =: 0}\nb: *k\nrepos: []\n"},
		{"decimal_past_digit_limit", "repos:\n- repo: https://example.com/a\n  rev: v1\n  hooks: [{id: a}]\nextra: " + strings.Repeat("1", maxIntDigits+1) + "\n"},
		{"verbatim_local_tag", "repos:\n- repo: https://example.com/a\n  rev: v1\n  hooks: [{id: !<!!str> a}]\n"},
		// libyaml decodes percent escapes, so each of these is the tag `!!str` or `!!map`, or the
		// non-specific `!` on an int.
		{"escaped_verbatim_local_tag", "repos:\n- repo: https://example.com/a\n  rev: v1\n  hooks: [{id: !<%21%21str> a}]\n"},
		{"half_escaped_verbatim_local_tag", "repos:\n- repo: https://example.com/a\n  rev: v1\n  hooks: [{id: !<!%21str> a}]\n"},
		{"escaped_suffix_local_tag", "repos:\n- repo: https://example.com/a\n  rev: v1\n  hooks: [{id: !%21str a}]\n"},
		// A quoted empty scalar with the tag `!` is resolved as null, and a `!` on the line after
		// an anchor is the tag of the next key, so the anchored value is null.
		{"quoted_empty_non_specific", "repos:\n- repo: local\n  hooks:\n  - id: a\n    name: ! ''\n    entry: a\n    language: system\n"},
		{"anchored_empty_then_tagged_key", "repos:\n- repo: local\n  hooks:\n  - id: a\n    name: &x\n    ! : 1\n    entry: a\n    language: system\n"},
		// An empty scalar with no tag is null when yaml.v3 places it at the tag of the next
		// key, or of the next flow item after its anchor.
		{"empty_then_tagged_quoted_key", "repos:\n- repo: local\n  hooks:\n  - id: a\n    entry: e\n    language: system\n    ? name\n    ! 'foo': 1\n"},
		{"empty_then_tagged_plain_key", "repos:\n- repo: local\n  hooks:\n  - id: a\n    entry: e\n    language: system\n    ? name\n    ! foo: 1\n"},
		{"empty_then_anchored_tagged_key", "repos:\n- repo: local\n  hooks:\n  - id: a\n    entry: e\n    language: system\n    ? name\n    &x ! 'foo': 1\n"},
		{"anchored_empty_flow_item_then_tagged_item", "x: [&n, ! 'yes']\nrepos:\n- repo: local\n  hooks:\n  - id: a\n    name: *n\n    entry: e\n    language: system\n"},
		{"empty_then_tagged_key", "repos:\n- repo: local\n  hooks:\n  - id: a\n    entry: a\n    language: system\n    ? name\n    ! : 1\n"},
		{"escaped_non_specific_int", "repos:\n- repo: https://example.com/a\n  rev: v1\n  hooks: [{id: !<%21> '123'}]\n"},
		{"verbatim_local_tag_after_anchor", "x: &x # c\n  !<!!map> {}\nrepos: []\n"},
		{"yaml_directive_twice", "%YAML 1.2\n%YAML 1.2\n---\nrepos: []\n"},
		{"alias_of_merge_key_as_value", "k: {&k <<: {id: z}}\nrepos:\n- repo: https://example.com/a\n  rev: v1\n  hooks: [{id: a, e: *k}]\n"},
		{"bool_construct", "repos:\n- repo: https://example.com/a\n  rev: v1\n  hooks: [{id: a, e: !!bool maybe}]\n"},
		{"cap_then_refused", capThenRefused()},
		{"duplicate_anchor", "a: &id 1\nb: &id 2\nrepos:\n- repo: https://example.com/a\n  rev: v1\n  hooks: [{id: a}]\n"},
		{"float_construct", "repos:\n- repo: https://example.com/a\n  rev: v1\n  hooks: [{id: a, e: !!float nope}]\n"},
		{"implicit_date", "repos:\n- repo: https://example.com/a\n  rev: v1\n  hooks: [{id: a, e: 2024-02-30}]\n"},
		{"implicit_int", "repos:\n- repo: https://example.com/a\n  rev: v1\n  hooks: [{id: a, e: 0x_}]\n"},
		{"int_construct", "repos:\n- repo: https://example.com/a\n  rev: v1\n  hooks: [{id: a, extra: !!int nope}]\n"},
		{"map_tag_on_sequence", "repos: !!map [{repo: https://example.com/a, rev: v1, hooks: [{id: a}]}]\n"},
		{"merge_tag_value", "repos:\n- repo: https://example.com/a\n  rev: v1\n  hooks: [{id: a, e: <<}]\n"},
		{"merged_non_string_repo_key", "d: &d {3: x}\nrepos:\n- repo: https://example.com/a\n  rev: v1\n  <<: *d\n  hooks: [{id: a}]\n"},
		{"non_string_repo_key", "repos:\n- repo: https://example.com/a\n  rev: v1\n  yes: x\n  hooks: [{id: a}]\n"},
		{"non_string_root_key", "2024-01-01: 1\nrepos:\n- repo: https://example.com/a\n  rev: v1\n  hooks: [{id: a}]\n"},
		{"omap_on_mapping", "repos:\n- repo: https://example.com/a\n  rev: v1\n  hooks: [{id: a, e: !!omap {a: 1}}]\n"},
		{"set_hook", "repos:\n- repo: https://example.com/a\n  rev: v1\n  hooks:\n  - !!set {id: check}\n"},
		{"str_on_sequence", "repos:\n- repo: https://example.com/a\n  rev: v1\n  hooks: [{id: a, e: !!str [a]}]\n"},
		{"timestamp_construct", "repos:\n- repo: https://example.com/a\n  rev: v1\n  hooks: [{id: a, e: !!timestamp nope}]\n"},
		{"utf16", utf16Config()},
		{"nonempty_pairs_hooks", "repos:\n- repo: https://example.com/a\n  rev: v1\n  hooks: !!pairs [{a: b}]\n"},
		{"non_specific_after_anchor_comment", "repos:\n- repo: https://example.com/a\n  rev: v1\n  hooks:\n  - id: &id # comment\n      ! \"true\"\n"},
		{"non_specific_cr", "repos:\r- repo: https://example.com/a\r  rev: v1\r  hooks:\r  - id: ! \"true\"\r"},
		{"non_specific_crlf", "repos:\r\n- repo: https://example.com/a\r\n  rev: v1\r\n  hooks:\r\n  - id: ! \"true\"\r\n"},
		{"value_mapping_without_value_key", "repos:\n- repo: https://example.com/a\n  rev: v1\n  hooks: [{id: !!str {a: b}}]\n"},
		{"value_mapping_to_sequence", "repos:\n- repo: https://example.com/a\n  rev: v1\n  hooks: [{id: !!str {=: [a]}}]\n"},
		{"value_mapping_bad_int", "repos:\n- repo: https://example.com/a\n  rev: v1\n  hooks: [{id: a}]\nx: !!int {=: abc}\n"},
		{"value_mapping_timestamp", "repos:\n- repo: https://example.com/a\n  rev: v1\n  hooks: [{id: a}]\nx: !!timestamp {=: 2024-01-01}\n"},
		{"value_mapping_null_without_value_key", "repos:\n- repo: https://example.com/a\n  rev: v1\n  hooks: [{id: a}]\nx: !!null {a: b}\n"},
		{"value_mapping_cycle", "repos:\n- repo: https://example.com/a\n  rev: v1\n  hooks: [{id: a}]\nx: &c !!str {=: *c}\n"},
		{"non_specific_then_nel", "repos:\n- repo: https://example.com/a\n  rev: !\u0085    '123'\n  hooks: [{id: a}]\n"},
		{"non_specific_then_ls", "repos:\n- repo: https://example.com/a\n  rev: !\u2028    '123'\n  hooks: [{id: a}]\n"},
		{"non_specific_then_ps", "repos:\n- repo: https://example.com/a\n  rev: !\u2029    '123'\n  hooks: [{id: a}]\n"},
		{"non_specific_after_anchor_nel", "repos:\n- repo: https://example.com/a\n  rev: &a\u0085    ! '123'\n  hooks: [{id: a}]\n"},
		{"non_specific_after_comment_nel", "repos:\n- repo: https://example.com/a\n  rev: &a # c\u0085    ! '123'\n  hooks: [{id: a}]\n"},
		{"float_text_naming_the_range_error", "repos:\n- repo: https://example.com/a\n  rev: v1\n  hooks: [{id: a}]\nextra: !!float 'value out of range'\n"},
		{"superscript_digit", "repos:\n- repo: https://example.com/a\n  rev: v1\n  hooks: [{id: a}]\nextra: !!int '²'\n"},
		{"other_script_zero_before_x", "repos:\n- repo: https://example.com/a\n  rev: v1\n  hooks: [{id: a}]\nextra: !!int '٠x1f'\n"},
		// Python lowercases U+0130 to i and U+0307, which float() refuses.
		{"float_dotted_capital_i", "repos:\n- repo: https://example.com/a\n  rev: v1\n  hooks: [{id: a}]\nextra: [!!float \"İnf\"]\n"},
		{"float_dot_dotted_capital_i", "repos:\n- repo: https://example.com/a\n  rev: v1\n  hooks: [{id: a}]\nextra: !!float \".İnf\"\n"},
		{"float_base60_dotted_capital_i", "repos:\n- repo: https://example.com/a\n  rev: v1\n  hooks: [{id: a}]\nextra: !!float \"1:İnf\"\n"},
		// 60^174, the place value of the first of 175 parts, raises OverflowError as a float.
		{"float_base60_overflow", "repos:\n- repo: https://example.com/a\n  rev: v1\n  hooks: [{id: a}]\nextra: !!float 1" + strings.Repeat(":0", 174) + ".0\n"},
		{"non_specific_after_multibyte", "repos:\n- repo: https://example.com/a\n  rev: v1\n  hooks: [{x: é, id: ! \"true\"}]\n"},
	} {
		result := parseConfig([]byte(testCase.data))
		if !result.Malformed || len(result.Entries) != 0 {
			t.Errorf("%s: result = %+v, want the file refused", testCase.name, result)
		}
	}
	// A syntax error in a second document reports its line.
	if result := parseConfig([]byte("repos: []\n---\nrepos: [\n")); result.ErrorLine != 3 {
		t.Errorf("second document error line = %d, want 3", result.ErrorLine)
	}
	// The line of the node that decided it is reported.
	if result := parseConfig([]byte("repos:\n- repo: https://example.com/a\n  rev: 1.0\n  hooks: [{id: a}]\n")); result.ErrorLine != 3 {
		t.Errorf("error line = %d, want 3", result.ErrorLine)
	}
}

// TestParseConfigDrops: a hook whose id or revision is outside its grammar or contains a known
// credential format is dropped and counted, an empty revision included, and a location or
// language version that cannot be reported, an empty one included, is left out and counted, with
// the hook still listed.
func TestParseConfigDrops(t *testing.T) {
	token := "ghp_" + strings.Repeat("a1", 18)
	data := "repos:\n" +
		"- repo: https://example.com/a\n  rev: v1\n  hooks: [{id: 'has space'}, {id: " + token + "}, {id: ok}]\n" +
		"- repo: https://example.com/b\n  rev: 'v1 2'\n  hooks: [{id: b}]\n" +
		"- repo: https://user:pass@example.com/c\n  rev: v1\n  hooks: [{id: c}]\n" +
		"- repo: https://Example.com/d\n  rev: v1\n  hooks: [{id: d, language_version: /usr/bin/python3}]\n" +
		"- repo: https://example.com/e\n  rev: ''\n  hooks: [{id: e}]\n" +
		"- repo: https://example.com/f\n  rev: v1\n  hooks: [{id: f, language_version: ''}]\n"
	result := parseConfig([]byte(data))
	want := []hookSpot{{"ok", kindRemote, "example.com", "v1", "", ""},
		{"c", kindRemote, "example.com", "v1", "", ""},
		{"d", kindRemote, "", "v1", "", ""},
		{"f", kindRemote, "example.com", "v1", "", ""}}
	if got := spotsOf(result); fmt.Sprint(got) != fmt.Sprint(want) || result.Dropped != 4 ||
		result.DroppedValues != 4 {
		t.Errorf("hooks = %v, dropped %d, values dropped %d; want %v, 4 and 4", got,
			result.Dropped, result.DroppedValues, want)
	}
}

// TestParseConfigTruncates: past maxEntriesPerFile hooks the rest are not listed, and a file whose
// aliases or merge keys spend a work budget before it is checked to the end lists nothing.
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
	for name, testCase := range map[string]struct {
		data  string
		limit int
	}{
		"alias bomb":    {aliasBomb(), maxKeysScanned},
		"nested merges": {nestedMerges(maxMergeDepth + 10), maxMergeDepth},
	} {
		if result := parseConfig([]byte(testCase.data)); !result.Truncated || result.Malformed ||
			len(result.Entries) != 0 || result.TruncatedLimit != testCase.limit {
			t.Errorf("%s: listed %d, truncated %v at %d, malformed %v, want nothing listed and "+
				"truncated at %d", name, len(result.Entries), result.Truncated,
				result.TruncatedLimit, result.Malformed, testCase.limit)
		}
	}
	// Each mapping of a chain written in order is flattened when it is constructed, after the
	// one it merges, so PyYAML never follows the chain deeper than one merge.
	if result := parseConfig([]byte(mergeChain(maxMergeDepth + 10))); len(result.Entries) != 1 {
		t.Errorf("chain written in order: result = %+v, want its hook listed", result)
	}
}

// nestedMerges is a configuration whose one hook takes its id through depth merge keys, each
// merging a mapping written inside the one before, so flatten_mapping follows them all at once.
func nestedMerges(depth int) string {
	return "repos:\n- repo: https://example.com/a\n  rev: v1\n  hooks:\n  - " +
		strings.Repeat("{<<: ", depth) + "{id: deep}" + strings.Repeat("}", depth) + "\n"
}

// mergeChain is a configuration whose one hook takes its id through depth merge keys, each
// mapping merging the one before.
func mergeChain(depth int) string {
	var chain strings.Builder
	chain.WriteString("m0: &m0 {id: deep}\n")
	for index := 1; index <= depth; index++ {
		fmt.Fprintf(&chain, "m%d: &m%d {<<: *m%d}\n", index, index, index-1)
	}
	fmt.Fprintf(&chain, "repos:\n- repo: https://example.com/a\n  rev: v1\n  hooks:\n  - *m%d\n", depth)
	return chain.String()
}

// capThenRefused names one hook more times than maxEntriesPerFile, then has a hook whose id is
// not a string, which makes pre-commit refuse the file.
func capThenRefused() string {
	return "repos:\n- repo: https://example.com/a\n  rev: v1\n  hooks: [&h {id: check}" +
		strings.Repeat(", *h", maxEntriesPerFile) + ", {id: false}]\n"
}

// utf16Config is a valid configuration encoded as UTF-16 with a byte order mark, which
// pre-commit cannot decode as UTF-8.
func utf16Config() string {
	text := "repos:\n- repo: https://example.com/a\n  rev: v1\n  hooks: [{id: a}]\n"
	encoded := []byte{0xff, 0xfe}
	for _, char := range text {
		encoded = append(encoded, byte(char), 0)
	}
	return string(encoded)
}

// TestAliasesAreCheckedOnce: a long plain scalar that many hooks name through an alias is typed
// once, as is every other scalar, and checked once, and an anchored merge sequence that many mappings merge is charged to the work budget,
// which stops the parse.
func TestAliasesAreCheckedOnce(t *testing.T) {
	var config strings.Builder
	config.WriteString("long: &n " + strings.Repeat("1", 60000) + "x\nrepos:\n- repo: local\n  hooks:\n")
	for range 1300 {
		config.WriteString("  - {id: a, name: *n, entry: e, language: system}\n")
	}
	document, err := loadDocument([]byte(config.String()))
	if err != nil {
		t.Fatal(err)
	}
	build := newConstruction([]byte(config.String()))
	reader := configReader{build: build}
	if err := build.run(document); err != nil {
		t.Fatal(err)
	}
	if err := reader.read(document); err != nil || len(reader.result.Entries) != 1300 ||
		build.typings > distinctScalars(document) {
		t.Errorf("read = %v, %d hooks, %d typings for %d scalars, want 1300 hooks and one each",
			err, len(reader.result.Entries), build.typings, distinctScalars(document))
	}
	// A long integer that many aliases name is checked once, as PyYAML constructs it once.
	hex := "long: &n 0x" + strings.Repeat("f", 60000) + "\nrepos:\n- repo: local\n  hooks:\n" +
		strings.Repeat("  - {id: a, name: n, entry: e, language: system, e: *n}\n", 1300)
	document, err = loadDocument([]byte(hex))
	if err != nil {
		t.Fatal(err)
	}
	build = newConstruction([]byte(hex))
	if err := build.run(document); err != nil || build.checks != 1 {
		t.Errorf("run = %v, %d constructor checks, want one", err, build.checks)
	}
	// A long string that alternating tags reach is checked once as an integer, and needs no
	// check as a string.
	alternating := "long: &n '0x" + strings.Repeat("f", 60000) + "'\nx: [" +
		strings.Repeat("!!int {=: *n}, *n, ", 1000) + "*n]\nrepos: []\n"
	document, err = loadDocument([]byte(alternating))
	if err != nil {
		t.Fatal(err)
	}
	build = newConstruction([]byte(alternating))
	if err := build.run(document); err != nil || build.checks != 1 {
		t.Errorf("run = %v, %d constructor checks, want one", err, build.checks)
	}
	merged := "sources: &s [" + strings.Repeat("{},", 16000) + "{}]\nmerged: [" +
		strings.Repeat("{<<: *s},", 9000) + "{}]\nrepos: []\n"
	if result := parseConfig([]byte(merged)); !result.Truncated || result.TruncatedLimit != maxKeysScanned {
		t.Errorf("result = %+v, want the work budget reached", result)
	}
}

// TestDisagreeingHooksListsPastTheCap: when the PyYAML versions take different hooks lists, each
// longer than the hook limit, every hook of the longer one is counted, those past the limit
// included, and the file is truncated. A disagreeing list after the limit is reached is counted
// and truncates the file too.
func TestDisagreeingHooksListsPastTheCap(t *testing.T) {
	list := func(prefix string, count int) string {
		var hooks strings.Builder
		for index := range count {
			fmt.Fprintf(&hooks, "{id: %s%d},", prefix, index)
		}
		return "[" + strings.TrimSuffix(hooks.String(), ",") + "]"
	}
	data := "repos:\n- repo: https://example.com/a\n  rev: v1\n  <<: [{hooks: " +
		list("a", maxEntriesPerFile+1) + "}, {hooks: " + list("b", maxEntriesPerFile+2) + "}]\n"
	result := parseConfig([]byte(data))
	if result.Ambiguous != maxEntriesPerFile+2 || !result.Truncated || len(result.Entries) != 0 {
		t.Errorf("ambiguous %d, truncated %v, %d hooks; want %d, true and 0", result.Ambiguous,
			result.Truncated, len(result.Entries), maxEntriesPerFile+2)
	}
	data = "repos:\n- repo: https://example.com/a\n  rev: v1\n  hooks: " +
		list("h", maxEntriesPerFile) + "\n- repo: https://example.com/b\n  rev: v1\n" +
		"  <<: [{hooks: []}, {hooks: [{id: extra}]}]\n"
	result = parseConfig([]byte(data))
	if result.Ambiguous != 1 || !result.Truncated || len(result.Entries) != maxEntriesPerFile {
		t.Errorf("ambiguous %d, truncated %v, %d hooks; want 1, true and %d", result.Ambiguous,
			result.Truncated, len(result.Entries), maxEntriesPerFile)
	}
	// Lists that both start past the cap, or that differ only past it, still disagree.
	data = "repos:\n- repo: https://example.com/a\n  rev: v1\n  hooks: " +
		list("h", maxEntriesPerFile) + "\n- repo: https://example.com/b\n  rev: v1\n" +
		"  <<: [{hooks: [{id: a}]}, {hooks: [{id: b}, {id: c}]}]\n"
	result = parseConfig([]byte(data))
	if result.Ambiguous != 2 || !result.Truncated || len(result.Entries) != maxEntriesPerFile {
		t.Errorf("ambiguous %d, truncated %v, %d hooks; want 2, true and %d", result.Ambiguous,
			result.Truncated, len(result.Entries), maxEntriesPerFile)
	}
	shared := strings.TrimSuffix(list("h", maxEntriesPerFile), "]")
	data = "repos:\n- repo: https://example.com/a\n  rev: v1\n  <<: [{hooks: " + shared +
		",{id: x}]}, {hooks: " + shared + ",{id: y}]}]\n"
	result = parseConfig([]byte(data))
	if result.Ambiguous != maxEntriesPerFile+1 || !result.Truncated || len(result.Entries) != 0 {
		t.Errorf("ambiguous %d, truncated %v, %d hooks; want %d, true and 0", result.Ambiguous,
			result.Truncated, len(result.Entries), maxEntriesPerFile+1)
	}
}

// TestAnchoredQuotedScalarsReadTheSourceOnce: a short quoted scalar with an anchor, a long comment
// between the anchor and the value, and many aliases is typed once, so the comment is not read
// again for each alias.
func TestAnchoredQuotedScalarsReadTheSourceOnce(t *testing.T) {
	data := "x: &q\n" + strings.Repeat("  #\n", 2000) + "  'v'\nrepos:\n- repo: local\n  hooks:\n" +
		strings.Repeat("  - {id: a, name: *q, entry: *q, language: system}\n", 1000)
	document, err := loadDocument([]byte(data))
	if err != nil {
		t.Fatal(err)
	}
	build := newConstruction([]byte(data))
	reader := configReader{build: build}
	if err := build.run(document); err != nil {
		t.Fatal(err)
	}
	if err := reader.read(document); err != nil || len(reader.result.Entries) != 1000 ||
		build.sourceReads != 1 {
		t.Errorf("read = %v, %d hooks, source read %d times, want 1000 hooks and once", err,
			len(reader.result.Entries), build.sourceReads)
	}
}

// TestWindowsDriveRelativePath: on Windows, git reads a drive and a colon as a path when the rest
// is a path Windows accepts, and reads anything else with a colon and no `/` before it, a UNC path
// included, as an scp-like address.
func TestWindowsDriveRelativePath(t *testing.T) {
	defer func(saved bool) { onWindows = saved }(onWindows)
	onWindows = true
	for _, raw := range []string{"c:hooks", "c:/srv/hooks", `C:\hooks`, `\\server\share\hooks`,
		`C:\a\..\b`, `C:\con x\hooks`} {
		if got, clean := repoLocation(raw); got.Kind != kindFile || got.Host != "" || !clean {
			t.Errorf("repoLocation(%s) on Windows = %+v, %v; want a clean file location", raw, got,
				clean)
		}
	}
	if got, _ := repoLocation(`\\server\share:x`); got.Kind != kindGit {
		t.Errorf("repoLocation(\\\\server\\share:x) on Windows = %+v, want an scp-like git location", got)
	}
	// git for Windows reads any character before a colon as a drive, but only a letter is one, and
	// a NUL ends the argument git is given, so these have neither kind nor host.
	for _, raw := range []string{"1:hooks", "\u00e9:hooks", "\x00:hooks", "\x00:"} {
		if got, clean := repoLocation(raw); got.Kind != "" || got.Host != "" || clean {
			t.Errorf("repoLocation(%q) on Windows = %+v, %v; want neither kind nor host, counted",
				raw, got, clean)
		}
	}
	// A drive and a colon followed by a path Windows refuses is an scp-like address whose host
	// could be a scheme name, so it has neither kind nor host. git checks for a URL first, so a
	// one-character scheme and `://` name a remote helper, not a drive.
	for _, raw := range []string{"C:con", `C:\hooks\nul.txt`, "C:a|b", `C:\hooks.`, `C:\...\x`,
		"C:com1", `C:\x\a:b`, "c://example.com/org/repo", "c::hooks"} {
		if got, _ := repoLocation(raw); got.Kind != "" || got.Host != "" {
			t.Errorf("repoLocation(%s) on Windows = %+v, want neither kind nor host", raw, got)
		}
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
// and clean is false for anything that could be a credential. It reads locations by the rules
// outside Windows, which TestWindowsDriveRelativePath covers.
func TestRepoLocation(t *testing.T) {
	defer func(saved bool) { onWindows = saved }(onWindows)
	onWindows = false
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
		// curl and inet_aton read a host whose labels are all numbers as an IPv4 address, so only
		// the dotted-decimal form is reported as written: 10.0.0.010 connects to 10.0.0.8.
		{"https://192.168.1.20:8443/hooks", kindRemote, "192.168.1.20:8443", true},
		{"https://0.0.0.0/hooks", kindRemote, "0.0.0.0", true},
		{"https://127.1/hooks", kindRemote, "", false},
		{"https://0x7f.1/hooks", kindRemote, "", false},
		{"git@10.0.0.010:org/hooks", kindGit, "", false},
		{"ssh://git@2130706433/hooks", kindGit, "", false},
		{"https://1.2.3.256/hooks", kindRemote, "", false},
		{"https://1.2.3.4.5/hooks", kindRemote, "", false},
		{"https://hooks.1.example/hooks", kindRemote, "hooks.1.example", true},
		{"file:///srv/hooks", kindFile, "", true},
		{"file://alice:hunter2@localhost/srv/hooks", kindFile, "", false},
		{"file:///srv/hooks?x", kindFile, "", false},
		{"/srv/hooks", kindFile, "", true},
		{"../hooks", kindFile, "", true},
		{"./hooks:x", kindFile, "", true},
		{"~/hooks", kindFile, "", true},
		// With no `/` before the first colon, git reads a location as an scp-like address
		// (url_is_local_not_ssh in connect.c), whatever its first character.
		{".example.com:org/hooks", kindGit, "", false},
		{"~example.com:org/hooks", kindGit, "", false},
		{`\example.com:org/hooks`, kindGit, "", false},
		{".build@git.example.com:org/hooks.git", kindGit, "git.example.com", false},
		// Only one `@` and a user of userRe's characters give a host: git, ssh and curl split
		// any other user text their own way.
		{"alice@corp.com@example.com:org/repo", kindGit, "", false},
		{"git@git@example.com:org/repo", kindGit, "", false},
		{"@example.com:org/repo", kindGit, "", false},
		{"-oProxyCommand=x@example.com:org/repo", kindGit, "", false},
		{":org/repo", kindGit, "", false},
		{"git@:org/repo", kindGit, "", false},
		// The host of an scp-like address ends at its first colon, so the rest is its path.
		{"git@example.com:2222:org/repo", kindGit, "example.com", true},
		// git finds a `[` to remove after the first `@[` anywhere in the location (host_end in
		// connect.c), so a bracket anywhere withholds the host.
		{"[example.com]:org/repo", kindGit, "", false},
		{"git@[example.com]:org/repo", kindGit, "", false},
		{"[git@example.com:2222]:org/repo", kindGit, "", false},
		{"[git@2001:db8::1]:org/repo", kindGit, "", false},
		{"git@example.com:org/@[x]/repo", kindGit, "", false},
		{"git://[example.com]:9418/org/hooks", kindGit, "", false},
		{"ssh://git@[example.com]:22/org/hooks", kindGit, "", false},
		{"ssh://[example.com]:+2222/repo", kindGit, "", false},
		{"ssh://git@example.com/org/@[x]/repo", kindGit, "", false},
		{"https://[example.com]/org/hooks", kindRemote, "", false},
		// An ssh or git URL's host and port end at the first `/`, git reads a port after the
		// first colon (get_host_and_port in connect.c), and git connects to a git URL's host as
		// written, so a user there is not reported.
		{"ssh://git@example.com:2222/org/hooks", kindGit, "example.com:2222", true},
		{"ssh+git://example.com/org/hooks", kindGit, "example.com", true},
		{"git://example.com:9418/org/hooks", kindGit, "example.com:9418", true},
		{"git://example.com/org/hooks?x", kindGit, "example.com", false},
		{"ssh://alice@example.com/org/hooks", kindGit, "example.com", false},
		{"git://git@example.com/org/hooks", kindGit, "", false},
		{"ssh://git#build@example.com/repo", kindGit, "", false},
		{"ssh://example.com#x@evil.com/org/repo", kindGit, "", false},
		{"ssh://alice:secret@example.com:22/org/repo", kindGit, "", false},
		{"ssh://git.example.com:/org/hooks", kindGit, "", false},
		{"ssh://example.com:022/org/hooks", kindGit, "", false},
		{"ssh://example.com:0/org/hooks", kindGit, "", false},
		{"ssh://example.com", kindGit, "", false},
		{"git://example.com", kindGit, "", false},
		// git decodes `%` escapes in the whole URL before it reads the host (url_decode).
		{"ssh://host%2eexample.com/repo", kindGit, "", false},
		{"ssh://example.com/org/%40%5bevil.com%5d/repo", kindGit, "", false},
		{"ssh://user@example.com%2f@evil.com/org/repo", kindGit, "", false},
		// curl ends an http or https host at the first `/`, `?` or `#`.
		{"https://example.com", kindRemote, "example.com", true},
		{"https://example.com:443/hooks", kindRemote, "example.com:443", true},
		{"https://example.com#x@evil.com/hooks", kindRemote, "example.com", true},
		{"https://x-access-token:ghp_abc@github.com/org/hooks", kindRemote, "github.com", false},
		{"https://host%2eexample.com/hooks", kindRemote, "", false},
		{"https://al%40ice@example.com/hooks", kindRemote, "", false},
		{"https://example.com:/hooks", kindRemote, "", false},
		// git reads a drive letter as an scp-like host outside Windows (has_dos_drive_prefix is
		// 0 there), and a host in uppercase is left out.
		{`C:\hooks`, "", "", false},
		{"c:/srv/hooks", "", "", false},
		{"c:hooks", "", "", false},
		// git refuses a location that starts with `rsync:` (transport_get in transport.c), and
		// other text before the colon that could be a scheme name gives neither kind nor host.
		{"rsync:example.com/org/repo", "", "", false},
		{"rsync://example.com/org/repo", "", "", false},
		{"localhost:org/repo", "", "", false},
		{"git@rsync:org/repo", kindGit, "rsync", true},
		{"example.com:org/repo", kindGit, "example.com", true},
		{"c://example.com/org/repo", "", "", false},
		{"hooks", kindFile, "", true},
		{"ftp://example.com/hooks", "", "", false},
		{"HTTPS://example.com/hooks", "", "", false},
		{"Ssh://git@example.com/hooks", "", "", false},
		// git reads `://` as a URL only after a scheme of a letter or digit, then letters,
		// digits, `+`, `.` and `-`, ended by the first colon (is_url in url.c).
		{"vendor/hooks://repo", kindFile, "", true},
		// git reads the text before `://` as a scheme, and refuses it.
		{"host:path://x", "", "", false},
		{"1abc://x", "", "", false},
		// git hands `scheme::` to the remote helper of that name (transport_get in transport.c).
		{"https::https://git.example.com/org/hooks", kindRemote, "git.example.com", true},
		{"https::https://alice:secret@git.example.com/org/hooks", kindRemote, "git.example.com", false},
		{"https::/srv/hooks", "", "", false},
		// git-remote-https reads one URL, so a second helper prefix is not stripped.
		{"https::https::https://git.example.com/org/hooks", "", "", false},
		{"http::https::https://git.example.com/org/hooks", "", "", false},
		// An empty helper name before `::` is a helper git cannot run.
		{"::https://git.example.com/org/hooks", "", "", false},
		{"ext::ssh -i key host git-upload-pack repo", "", "", false},
		{"", "", "", false},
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

// TestBinaryDecoders: base64.decodebytes before CPython 3.13.13 and 3.14.4 stops at the first
// padded group, and from those releases reads on, so text after that group decides the file on
// one runtime and not the other.
func TestBinaryDecoders(t *testing.T) {
	for _, testCase := range []struct {
		text            string
		current, legacy bool
	}{
		{"", true, true},
		{"YWJj", true, true},
		{"YQ==", true, true},
		{"YQ==YQ==", true, true},
		{"YW=Jj", true, true},
		{"YQ==x", false, true},
		{"YQ==Y", false, true},
		{"YQ==YWJj", false, true},
		{"YQ=", false, false},
		{"YQ", false, false},
		{"Y", false, false},
		{"Y=Q=", false, false},
		{"é", false, false},
	} {
		if current, legacy := binaryDecoders(testCase.text); current != testCase.current ||
			legacy != testCase.legacy {
			t.Errorf("%q: current %v, legacy %v, want %v and %v", testCase.text, current, legacy,
				testCase.current, testCase.legacy)
		}
	}
}

// TestParseConfigPythonDependent: a !!binary value that one Python release decodes and another
// refuses, or an !!int or !!float value with a digit only later Unicode versions have, lists
// nothing, and a file refused for another reason after it is refused with no line,
// as the line pre-commit names depends on the runtime too.
func TestParseConfigPythonDependent(t *testing.T) {
	hooks := "repos:\n- repo: https://example.com/a\n  rev: v1\n  hooks: [{id: check}]\n"
	for name, data := range map[string]string{
		"scalar":  "extra: !!binary YQ==x\n" + hooks,
		"mapping": "extra: !!binary {=: YQ==x}\n" + hooks,
		// U+10D40 is a digit from Unicode 16.0 on, CPython 3.14, and U+11F50 from 15.0, 3.12.
		"int with a later digit":   "extra: !!int \"\\U00010D40\"\n" + hooks,
		"float with a later digit": "extra: !!float \"1.\\U00011F50\"\n" + hooks,
	} {
		if result := parseConfig([]byte(data)); !result.PythonDependent || result.Malformed ||
			len(result.Entries) != 0 {
			t.Errorf("%s: result = %+v, want undecided by the Python version", name, result)
		}
	}
	// U+16AC0 is a digit from Unicode 14.0 on, which every supported release has.
	if result := parseConfig([]byte("extra: !!int \"\\U00016AC0\"\n" + hooks)); result.PythonDependent ||
		result.Malformed || len(result.Entries) != 1 {
		t.Errorf("Unicode 14 digit: result = %+v, want the hook listed", result)
	}
	// A later digit in text int() refuses anyway is refused on every release.
	if result := parseConfig([]byte("extra: !!int \"\\U00010D40x\"\n" + hooks)); !result.Malformed ||
		result.PythonDependent {
		t.Errorf("refused later digit: result = %+v, want refused", result)
	}
	result := parseConfig([]byte("extra: !!binary YQ==x\nbad: !!int x\n" + hooks))
	if !result.Malformed || result.ErrorLine != 0 || result.PythonDependent {
		t.Errorf("result = %+v, want refused with no line", result)
	}
	// PyYAML 6.0.3 reaches the !!binary value and then refuses the !!int one on every release,
	// and 6.0.4 merges neither, so the verdict depends on the PyYAML version only.
	result = parseConfig([]byte("m:\n  <<:\n  - {&k x: ok}\n  - {*k : !!int nope}\n" +
		"  - {*k : !!binary YQ==x}\n" + hooks))
	if !result.Undecided || result.PythonDependent || result.Malformed {
		t.Errorf("result = %+v, want undecided by merge order", result)
	}
	parsed := parseFile("", []byte("extra: !!binary YQ==x\n"+hooks))
	if !parsed.Unusable || len(parsed.Findings) != 1 || parsed.Findings[0].Code != warnPythonDependent {
		t.Errorf("parsed = %+v, want one %s finding", parsed, warnPythonDependent)
	}
}

// TestUnicodeVersion: Go's Unicode tables are those of CPython 3.15, the newest release
// pre-commit supports, so every decimal digit asciiDigits reads outside laterDigits is one
// CPython 3.11 reads too. A toolchain with another Unicode version needs laterDigits reviewed.
func TestUnicodeVersion(t *testing.T) {
	if unicode.Version != "17.0.0" {
		t.Errorf("unicode.Version = %s, want 17.0.0, the version laterDigits is built for",
			unicode.Version)
	}
}

// TestSecondByteOrderMark: a second byte order mark at the start is not dropped, so the file lists
// nothing and is counted, never refused, before any of it is parsed.
func TestSecondByteOrderMark(t *testing.T) {
	const marks = "\xef\xbb\xbf\xef\xbb\xbf"
	for _, data := range []string{
		marks + "{repos: [{repo: https://example.com/a, rev: v1, hooks: [{id: ! 'yes'}]}]}",
		marks + "{repos: [{repo: https://example.com/a, rev: v1, hooks: [{id: a}]}]}",
		marks + "%TAG !e! tag:" + strings.Repeat("a", 60000) + ":\n---\nx: [" +
			strings.TrimSuffix(strings.Repeat("!e!a a, ", 7000), ", ") + "]\nrepos: []\n",
	} {
		result := parseConfig([]byte(data))
		if result.Malformed || result.Truncated || len(result.Entries) != 0 ||
			result.ByteOrderMarks != 1 || result.ByteOrderMarkLine != 1 {
			t.Errorf("%.40q: result %+v, want one counted mark on line 1", data, result)
		}
	}
}

// TestEmptyHookID: pre-commit loads a hook whose id is the empty string, written quoted or as an
// empty scalar tagged `!`, as cfgv.check_string accepts any str. The table drops the hook and
// counts it, as for any id outside the grammar, so no row has an empty hook_id that could be read
// as a withheld one.
func TestEmptyHookID(t *testing.T) {
	for _, id := range []string{"''", "!", "! #c"} {
		data := "repos:\n- repo: local\n  hooks:\n  - id: " + id +
			"\n    name: a\n    entry: e\n    language: system\n"
		result := parseConfig([]byte(data))
		if result.Malformed || len(result.Entries) != 0 || result.Dropped != 1 {
			t.Errorf("id: %s: result %+v, want the hook dropped and counted", id, result)
		}
	}
}

// TestDoubleQuotedEscapes: libyaml 0.2.5 refuses `\'` in a double-quoted scalar, which yaml.v3
// reads as `'`, so such a file is refused wherever the scalar is, after any anchor, tag and
// comments before its quote. A `\'` in a single-quoted or plain scalar, or after an escaped
// backslash, is text. yaml.v3 refuses `\/`, which libyaml reads as `/`, so that file lists
// nothing and is counted under UnreadableYAML.
func TestDoubleQuotedEscapes(t *testing.T) {
	local := "repos:\n- repo: local\n  hooks:\n  - id: a\n    name: a\n    language: system\n    entry: "
	const listed, malformed, unreadable = "listed", "malformed", "unreadable"
	for name, testCase := range map[string]struct {
		data, want string
	}{
		"escaped quote":          {local + `"a\'b"` + "\n", malformed},
		"after anchor and tag":   {local + "&e !!str # c\n      \"a\\'b\"\n", malformed},
		"in an unread key":       {local + "x\n    args: [\"\\'\"]\n", malformed},
		"escaped backslash":      {local + `"a\\'b"` + "\n", listed},
		"single-quoted":          {local + `'a\'` + "\n", listed},
		"plain":                  {local + `a\'b` + "\n", listed},
		"escaped slash":          {local + `"a\/b"` + "\n", unreadable},
		"quote after the scalar": {local + `"a\\" # \'` + "\n", listed},
	} {
		result := parseConfig([]byte(testCase.data))
		var ok bool
		switch testCase.want {
		case listed:
			ok = !result.Malformed && result.UnreadableYAML == 0 && len(result.Entries) == 1
		case malformed:
			ok = result.Malformed && result.UnreadableYAML == 0 && len(result.Entries) == 0
		case unreadable:
			ok = !result.Malformed && result.UnreadableYAML == 1 && result.UnreadableYAMLLine == 7 &&
				len(result.Entries) == 0
		}
		if !ok {
			t.Errorf("%s: result %+v, want %s", name, result, testCase.want)
		}
	}
}

// TestUnreadableYAML: a file that uses YAML yaml.v3 reads differently from libyaml, or that
// PyYAML's two loaders read differently, lists nothing and is counted, never refused, and a file
// without such YAML is read as before.
func TestUnreadableYAML(t *testing.T) {
	hook := func(id string) string {
		return "repos:\n- repo: https://example.com/a\n  rev: v1\n  hooks:\n  - id: " + id + "\n"
	}
	type want struct{ count, line int }
	for name, testCase := range map[string]struct {
		data string
		want want
	}{
		"escaped slash":                        {hook(`a`) + "    files: \"^src\\/\"\n", want{1, 6}},
		"escaped slashes":                      {"x: [\"a\\/b\", \"c\\/d\"]\n" + hook("a"), want{2, 1}},
		"NUL in a standard tag":                {hook("!!str%00suffix a"), want{1, 5}},
		"NUL in a verbatim tag":                {hook("!<tag:yaml.org,2002:str%00x> a"), want{1, 5}},
		"NUL in a non-specific":                {hook("!%00x a"), want{1, 5}},
		"NUL in a mapping tag":                 {"!!map%00x {repos: [{repo: https://example.com/a, rev: v1, hooks: [{id: a}]}]}\n", want{1, 1}},
		"comma after a tag":                    {hook("a") + "    args: [!!str, ok]\n", want{1, 6}},
		"comma after a tag after a quoted key": {`{"repos": [{"repo": "https://example.com/a", "rev": "v1", "hooks": [{"id": "a", "x":!!str, "y": 1}]}]}` + "\n", want{1, 1}},
		"comma after a tag after a line break": {"repos: [{repo: https://example.com/a, rev: v1, hooks: [{id: a, x: \u0085!, y: 1}]}]\n", want{1, 2}},
		"comment in a %TAG prefix":             {"%TAG !e! !!#c\n---\n" + hook("a"), want{1, 1}},
		"tab after a tag":                      {hook("!!str\ta"), want{1, 5}},
		"tab after a verbatim tag":             {hook("!<tag:yaml.org,2002:str>\ta"), want{1, 5}},
		// Every tag edge below is withheld, whichever loader reads it (withheldSyntax).
		"tab after a non-specific tag":           {hook("!\ta"), want{1, 5}},
		"tab after a verbatim non-specific tag":  {hook("!<!>\ta"), want{1, 5}},
		"tab after an escaped non-specific tag":  {hook("!<%21>\ta"), want{1, 5}},
		"tab after an anchored non-specific":     {hook("&x !\ta"), want{1, 5}},
		"tab after a non-specific on a sequence": {hook("a") + "    args: !\t[1]\n", want{1, 6}},
		"verbatim tag before a comma":            {"x: [!<tag:yaml.org,2002:str>, ok]\n" + hook("a"), want{1, 1}},
		"verbatim non-specific before a comma":   {"x: {\"a\":!<!>, \"b\": 1}\n" + hook("a"), want{1, 1}},
		"comma after a tag in a block":           {"x: !!str, ok\n" + hook("a"), want{1, 1}},
		"bracket after a tag":                    {"x: !!str] ok\n" + hook("a"), want{1, 1}},
		"brace after a tag":                      {"{repos: [{repo: https://example.com/a, rev: v1, hooks: [{id: a, name: !}]}]}\n", want{1, 1}},
		"tag and comma in a comment":             {"# note !, todo\nrepos: [\n", want{1, 1}},
		"tag comma and apostrophe escape":        {hook("a") + "    name: \"don\\'t\"\n    args: [!!str, {x: 1}]\n", want{1, 7}},
		"two places":                             {"x: [!, !\t]\n" + hook("a"), want{2, 1}},
		"any %TAG directive":                     {"%TAG !e! tag:yaml.org,2002:\n---\n" + hook("!e!str a"), want{1, 1}},
		"%TAG after the document":                {hook("a") + "%TAG !e! !\n", want{1, 6}},
		"%YAML 1.3":                              {"%YAML 1.3\n---\n" + hook("a"), want{1, 1}},
		"%YAML 1.02":                             {"%YAML 1.02\n---\n" + hook("a"), want{1, 1}},
		"%YAML 1.20":                             {"%YAML 1.20\n---\n" + hook("a"), want{1, 1}},
		"%YAML 2.0 after a NEL comment":          {"# c\u0085%YAML 2.0\n---\n" + hook("a"), want{1, 2}},
		"%YAML with no blank":                    {"%YAML1.2\n---\n" + hook("a"), want{1, 1}},
		"%YAML with text after":                  {"%YAML 1.2 x\n---\n" + hook("a"), want{1, 1}},
		"bad %YAML and %TAG":                     {"%YAML 1.0000000002\n%TAG ! !!\n---\n" + hook("!str a"), want{2, 1}},
	} {
		result := parseConfig([]byte(testCase.data))
		if result.Malformed || len(result.Entries) != 0 || result.UnreadableYAML != testCase.want.count ||
			result.UnreadableYAMLLine != testCase.want.line {
			t.Errorf("%s: result %+v, want %d places from line %d and nothing listed", name, result,
				testCase.want.count, testCase.want.line)
		}
	}
	for name, testCase := range map[string]struct {
		data   string
		listed bool
	}{
		"escaped backslash and a slash": {hook("a") + "    files: \"^src\\\\/\"\n", true},
		"slash escape in plain text":    {hook("a") + "    files: ^src\\/\n", true},
		"slash escape in single quotes": {hook("a") + "    files: '^src\\/'\n", true},
		"another unknown escape":        {hook("a") + "    files: \"\\/\\q\"\n", false},
		"tag with no NUL":               {hook("!!strsuffix a"), false},
		"standard tag":                  {hook("!!str a"), true},
		"verbatim tag":                  {hook("!<tag:yaml.org,2002:str> a"), true},
		// libyaml refuses `\'` in a double-quoted scalar, whatever else the file has.
		"slash and apostrophe escapes": {hook("a") + "    files: \"\\/\"\n    name: \"don\\'t\"\n", false},
		// A `!` that does not start a tag, a tag followed by a space, and the versions libyaml
		// accepts are read.
		"bang inside a word":        {hook("a") + "    entry: echo hi!,\n", true},
		"non-specific then a space": {"x: [! , y]\n" + hook("a"), true},
		"%YAML 1.1":                 {"%YAML 1.1\n---\n" + hook("a"), true},
		"%YAML 1.2 with a comment":  {"%YAML 1.2\t# c\n---\n" + hook("a"), true},
		"%YAML twice":               {"%YAML 1.2\n%YAML 1.2\n---\n" + hook("a"), false},
	} {
		result := parseConfig([]byte(testCase.data))
		if result.UnreadableYAML != 0 ||
			(!result.Malformed && len(result.Entries) == 1) != testCase.listed {
			t.Errorf("%s: result %+v, want listed %v and nothing counted", name, result,
				testCase.listed)
		}
	}
}
