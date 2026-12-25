package precommit_hooks

import (
	"fmt"
	"strconv"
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
		{"merge keys", "base: &base\n  id: ruff\n  language_version: \"3.12\"\nrepos:\n- repo: https://github.com/astral-sh/ruff-pre-commit\n  rev: v0.17.6\n  hooks:\n  - <<: *base\n  - <<: *base\n    id: own\n",
			[]hookSpot{{"ruff", kindRemote, "github.com", "v0.17.6", "", "3.12"},
				{"own", kindRemote, "github.com", "v0.17.6", "", "3.12"}}},
		{"repeated key", "repos:\n- repo: https://example.com/a\n  rev: v1\n  rev: v2\n  hooks: [{id: a}]\n",
			[]hookSpot{{"a", kindRemote, "example.com", "v2", "", ""}}},
		{"extra keys", "ci: {autofix: true}\nunknown_top: 1\nrepos:\n- repo: https://example.com/a\n  rev: v1\n  extra: 1\n  hooks:\n  - id: a\n    whatever: [1]\n",
			[]hookSpot{{"a", kindRemote, "example.com", "v1", "", ""}}},
		{"no repos", "repos: []\n", []hookSpot{}},
		{"aliased repo", "repos:\n- &r\n  repo: https://example.com/a\n  rev: v1\n  hooks: [{id: a}]\n- *r\n",
			[]hookSpot{{"a", kindRemote, "example.com", "v1", "", ""},
				{"a", kindRemote, "example.com", "v1", "", ""}}},
		{"byte order mark", "\ufeffrepos:\n- repo: https://example.com/a\n  rev: v1\n  hooks: [{id: a}]\n",
			[]hookSpot{{"a", kindRemote, "example.com", "v1", "", ""}}},
		{"cyclic merge in construction order", "base: &base {id: first}\na: &a {<<: [*base, &b {<<: [*a, {id: second}], name: n, entry: e, language: system}]}\nrepos:\n- repo: local\n  hooks:\n  - *b\n",
			[]hookSpot{{"second", kindLocal, "", "", "system", ""}}},
		{"decimal at the digit limit", "repos:\n- repo: https://example.com/a\n  rev: v1\n  hooks: [{id: a}]\nextra: [" + strings.Repeat("1", maxIntDigits) + ", 0" + strings.Repeat("1", 5000) + "]\n",
			[]hookSpot{{"a", kindRemote, "example.com", "v1", "", ""}}},
		{"aliased merge key", "d: &d {id: check}\nfirst: {&k <<: *d}\nrepos:\n- repo: https://example.com/a\n  rev: v1\n  hooks:\n  - {*k : *d}\n",
			[]hookSpot{{"check", kindRemote, "example.com", "v1", "", ""}}},
		{"merge chain", mergeChain(17), []hookSpot{{"deep", kindRemote, "example.com", "v1", "", ""}}},
		{"merge of itself", "repos:\n- repo: https://example.com/a\n  rev: v1\n  hooks:\n  - &h {<<: *h, id: x}\n",
			[]hookSpot{{"x", kindRemote, "example.com", "v1", "", ""}}},
	} {
		result := parseConfig([]byte(testCase.data))
		if result.Malformed || result.Truncated || result.Dropped != 0 || result.DroppedValues != 0 ||
			result.Undecided || result.UnreadableYAML != 0 || result.ByteOrderMarks != 0 ||
			result.Ambiguous != 0 {
			t.Errorf("%s: result = %+v, want a clean listing", testCase.name, result)
			continue
		}
		if got := spotsOf(result); fmt.Sprint(got) != fmt.Sprint(testCase.want) {
			t.Errorf("%s: hooks = %v, want %v", testCase.name, got, testCase.want)
		}
	}
}

// TestParseConfigMergeOrder: where a value depends on how PyYAML 6.0.3, 6.0.4 or 6.0.5 applies
// merge keys (flatten and flattenOnce), the hook is not listed when its id, revision or hooks list
// depends on it, the value is left out when it is a language, language version or repository kind
// or host, and the file lists nothing when one version refuses it and another does not. Where
// every version agrees the hook is listed. Each case's values are those the three versions'
// pure-Python loaders give.
func TestParseConfigMergeOrder(t *testing.T) {
	repo := "- repo: https://example.com/a\n  rev: v1\n  hooks:\n"
	hook := func(id, language, languageVersion string) hookSpot {
		return hookSpot{id, kindRemote, "example.com", "v1", language, languageVersion}
	}
	for _, testCase := range []struct {
		name, data string
		// undecided is set when only some versions refuse the file, and refused when all do.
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
		{name: "language one version refuses", data: "repos:\n" + repo +
			"  - id: a\n    <<: [{language: python}, {language: cobol}]\n", undecided: true},
		{name: "constructor only 6.0.3 runs", data: "repos:\n" + repo +
			"  - id: a\n    <<: [{a: 1}, {a: 2024-02-30}]\n", undecided: true},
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
			"repos:\n" + repo + "  - <<: [*x, *y]\n", ambiguous: 1, want: []hookSpot{}},
		// 6.0.5 follows only the last merge key of a mapping.
		{name: "a key only the first merge key has", data: "repos:\n" + repo +
			"  - {<<: {id: first, language: python}, <<: {id: second}}\n", ambiguous: 1,
			want: []hookSpot{hook("second", "", "")}},
		{name: "an id only the first merge key has", data: "repos:\n" + repo +
			"  - {<<: {id: first}, <<: {language: python}}\n", undecided: true},
		{name: "a first merge key that is not a mapping", data: "repos:\n" + repo +
			"  - {<<: 1, <<: {id: a}}\n", undecided: true},
		{name: "two merge keys and an own id", data: "repos:\n" + repo +
			"  - {<<: {id: first}, id: own, <<: {id: second}}\n", want: []hookSpot{hook("own", "", "")}},
		// The two mappings share the key node of the one both have, which 6.0.5 keeps at the
		// place the later one gives it.
		{name: "a base merged beside its override", data: "b: &b {id: a, language: python}\n" +
			"n: &n {<<: *b, language: node}\nrepos:\n" + repo + "  - <<: [*b, *n]\n", ambiguous: 1,
			want: []hookSpot{hook("a", "", "")}},
		{name: "an override merged beside its base", data: "b: &b {id: a, language: python}\n" +
			"n: &n {<<: *b, language: node}\nrepos:\n" + repo + "  - <<: [*n, *b]\n",
			want: []hookSpot{hook("a", "node", "")}},
		{name: "a mapping that merges itself", data: "a: &a {id: one, <<: {<<: *a, id: three}}\n" +
			"repos:\n" + repo + "  - <<: *a\n", ambiguous: 1, want: []hookSpot{}},
		{name: "base 60 at the limit", data: "x: 1" + strings.Repeat(":1", maxBase60Places-1) +
			"\nrepos:\n" + repo + "  - id: a\n", want: []hookSpot{hook("a", "", "")}},
		{name: "base 60 past the limit", data: "x: 1" + strings.Repeat(":1", maxBase60Places) +
			"\nrepos:\n" + repo + "  - id: a\n", undecided: true},
		{name: "quoted base 60 past the limit", data: "x: '1" + strings.Repeat(":1", maxBase60Places) +
			"'\nrepos:\n" + repo + "  - id: a\n", want: []hookSpot{hook("a", "", "")}},
		{name: "base 60 past the limit as an id", data: "repos:\n" + repo + "  - id: 1" +
			strings.Repeat(":1", maxBase60Places) + "\n", refused: true},
		{name: "one mapping twice", data: "d: &d {id: a, language: python}\nrepos:\n" + repo +
			"  - <<: [*d, *d]\n", want: []hookSpot{hook("a", "python", "")}},
		{name: "equal hooks lists", data: "repos:\n- repo: https://example.com/a\n  rev: v1\n" +
			"  <<: [{hooks: [{id: a}]}, {hooks: [{id: a}]}]\n", want: []hookSpot{hook("a", "", "")}},
		{name: "a key this table does not read", data: "repos:\n" + repo +
			"  - id: a\n    <<: [{x: first}, {x: second}]\n", want: []hookSpot{hook("a", "", "")}},
		// A key the table does not read is not compared: 6.0.3 gives types: [python] and
		// not-a-real-tag, which pre-commit refuses, as 6.0.5 does, and 6.0.4 gives types: [text]
		// and [file].
		{name: "an unread key the versions differ on", data: "repos:\n" + repo +
			"  - id: a\n    <<: [{types: [python]}, {types: [text]}]\n", want: []hookSpot{hook("a", "", "")}},
		{name: "an unchecked key one version refuses", data: "repos:\n" + repo +
			"  - id: a\n    <<: [{types: [not-a-real-tag]}, {types: [file]}]\n",
			want: []hookSpot{hook("a", "", "")}},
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

// TestTagsAndDirectivesAreWithheld: these files were listed or refused by modeling each tag and
// directive, and are now withheld because they have one, which a pre-commit configuration does
// not need, so they list nothing and are never refused.
func TestTagsAndDirectivesAreWithheld(t *testing.T) {
	for _, testCase := range []struct{ name, data string }{
		{"aliased str mapping", "a: &m !!str {=: local}\nb: {<<: *m}\nrepos:\n- repo: *m\n  hooks:\n  - {id: lint, name: lint, entry: lint, language: system}\n"},
		{"line feed with the tag !", "repos:\n- repo: local\n  hooks:\n  - {id: a, name: ! \"\\n\", entry: echo, language: system}\n"},
		{"signed nan", "x: [!!float \" +nan\", !!float \" -nan\", !!float \"1:+nan\", !!float \"1:-NaN\"]\nrepos: []\n"},
		{"directive ended by NEL", "%YAML 1.2\u0085---\nrepos:\n- repo: https://example.com/a\n  rev: v1\n  hooks: [{id: a}]\n"},
		{"directive after a comment ended by LS", "# comment\u2028%YAML 1.2\n---\nrepos: []\n"},
		{"directive ended by PS after a comment", "%YAML 1.2 # x\u2029---\nrepos: []\n"},
		{"str tag", "repos:\n- repo: https://example.com/a\n  rev: !!str 1.0\n  hooks: [{id: a}]\n"},
		{"YAML 1.2 directive", "# comment\n%YAML 1.2 # libyaml accepts 1.1 and 1.2\n---\nrepos:\n- repo: https://example.com/a\n  rev: v1\n  hooks: [{id: a}]\n"},
		{"non-specific tag on a quoted scalar", "repos:\n- repo: https://example.com/a\n  rev: v1\n  hooks:\n  - {id: ! 'check', e: ! \"12\", ! '<<': {language: system}}\n"},
		{"merge wrapper tag", "repos:\n- <<: !unused {repo: local}\n  hooks: [{id: a, name: a, entry: a, language: system}]\n"},
		{"pairs and omap keys", "repos:\n- repo: https://example.com/a\n  rev: v1\n  hooks: [{id: a}]\nextra: !!omap [{[x]: v}]\n"},
		{"alias to a retagged value key", "extra: {&id !!value first: 0}\nrepos:\n- repo: https://example.com/a\n  rev: v1\n  hooks: [{id: *id}]\n"},
		{"tagged merge key", "d: &d {id: check}\nrepos:\n- repo: https://example.com/a\n  rev: v1\n  hooks:\n  - {!!merge \"<<\": *d}\n  - {id: a, !!merge \"x\": {id: b}}\n"},
		{"value keys", "=: 1\nrepos:\n- repo: https://example.com/a\n  rev: v1\n  hooks:\n  - {!!value id: a, extra: {=: value}}\n"},
		{"constructed tags", "repos:\n- repo: https://example.com/a\n  rev: v1\n  hooks:\n  - id: a\n    e: [!!float 1.5, !!bool YES, !!null x, !!int 0x1F, !!binary \"ab==cd\", !!timestamp 2024-02-29, !!omap [{a: 1}], !!set {a}]\n    3: non-string key in a hook\n"},
		{"float with 174 base-60 parts", "extra: !!float 1" + strings.Repeat(":0", 173) + ".0\nrepos:\n- repo: https://example.com/a\n  rev: v1\n  hooks: [{id: a}]\n"},
		{"pairs of a flattened mapping", "base: &m {<<: {a: b}}\nextra: !!pairs [*m]\nrepos:\n- repo: https://example.com/b\n  rev: v1\n  hooks:\n  - id: ok\n"},
		{"empty pairs and omap hooks", "repos:\n- repo: https://example.com/a\n  rev: v1\n  hooks: !!pairs []\n- repo: https://example.com/b\n  rev: v1\n  hooks: !!omap []\n- repo: https://example.com/c\n  rev: v1\n  hooks: [{id: ok}]\n"},
		{"empty pairs repos", "repos: !!pairs []\n"},
		{"decimal digits of other scripts", "repos:\n- repo: https://example.com/a\n  rev: v1\n  hooks: [{id: a}]\nextra: [!!int '١٢', !!int '0١٧', !!int '0x١F', !!int '١:٣٠', !!int '𝟏𝟐', !!float '١.٥e٣', !!float '١:٣٠.٥', !!float 1e999]\n"},
		{"value mappings", "x: !!str {=: hello}\nb: !!bool {=: yes}\ni: !!int {=: '12'}\nbin: !!binary {=: aGk=}\nrepos:\n- repo: !!str {=: https://example.com/a}\n  rev: v1\n  hooks:\n  - {!!str {=: id}: !!str {x: !!int bad, =: check}, language: !!str {=: {=: python}}}\n  - {id: !!str {=: !!int nope, !!value x: two}}\n"},
		{"value mapping through an alias", "v: &v check\n" + "repos:\n- repo: https://example.com/a\n  rev: v1\n  hooks: " + "[{id: !!str {=: *v}}]\n"},
		{"verbatim standard tag", "repos:\n- repo: https://example.com/a\n  rev: v1\n  hooks: [{id: !<tag:yaml.org,2002:str> a, e: &e !!str b}]\n"},
		{"standard tags through percent escapes", "repos:\n- repo: https://example.com/a\n  rev: !<tag:yaml.org,2002:%73tr> v1\n  hooks: [{id: !!%73tr a, e: !<tag:yaml.org,2002:%73tr> b, f: !<%21> 'c'}]\n"},
		{"YAML directive then a comment", "%YAML 1.2#comment\n---\n" + "repos:\n- repo: https://example.com/a\n  rev: v1\n  hooks: " + "[{id: a}]\n"},
		{"CR line endings", "repos:\r- repo: https://example.com/a\r  rev: v1\r  hooks:\r  - id: ! 'x'\r"},
		{"yaml_bang", "x: ! '!'\nrepos:\n- repo: https://example.com/a\n  rev: v1\n  hooks: [{id: a}]\n"},
		{"yaml_ampersand", "x: ! '&'\nrepos: []\n"},
		{"yaml_star", "x: ! \"*\"\nrepos: []\n"},
		{"yaml_bang_line_feed", "x: ! \"!\\n\"\nrepos: []\n"},
		{"unknown_tag", "repos:\n- repo: https://example.com/a\n  rev: !custom v1\n  hooks: [{id: a}]\n"},
		{"unknown_tag_elsewhere", "files: !!python/name:os.system\nrepos: []\n"},
		{"non_specific_tag_bool", "repos:\n- repo: https://example.com/a\n  rev: v1\n  hooks:\n  - id: ! 'yes'\n"},
		{"pairs_merge_key", "repos:\n- repo: https://example.com/a\n  rev: v1\n  hooks: [{id: a}]\nextra: !!pairs [{<<: {k: v}}]\n"},
		{"pairs_value_key", "repos:\n- repo: https://example.com/a\n  rev: v1\n  hooks: [{id: a}]\nextra: !!pairs [{[x]: v}, {=: 1}]\n"},
		{"verbatim_local_tag", "repos:\n- repo: https://example.com/a\n  rev: v1\n  hooks: [{id: !<!!str> a}]\n"},
		{"escaped_verbatim_local_tag", "repos:\n- repo: https://example.com/a\n  rev: v1\n  hooks: [{id: !<%21%21str> a}]\n"},
		{"half_escaped_verbatim_local_tag", "repos:\n- repo: https://example.com/a\n  rev: v1\n  hooks: [{id: !<!%21str> a}]\n"},
		{"escaped_suffix_local_tag", "repos:\n- repo: https://example.com/a\n  rev: v1\n  hooks: [{id: !%21str a}]\n"},
		{"quoted_empty_non_specific", "repos:\n- repo: local\n  hooks:\n  - id: a\n    name: ! ''\n    entry: a\n    language: system\n"},
		{"empty_then_tagged_quoted_key", "repos:\n- repo: local\n  hooks:\n  - id: a\n    entry: e\n    language: system\n    ? name\n    ! 'foo': 1\n"},
		{"empty_then_tagged_plain_key", "repos:\n- repo: local\n  hooks:\n  - id: a\n    entry: e\n    language: system\n    ? name\n    ! foo: 1\n"},
		{"empty_then_anchored_tagged_key", "repos:\n- repo: local\n  hooks:\n  - id: a\n    entry: e\n    language: system\n    ? name\n    &x ! 'foo': 1\n"},
		{"anchored_empty_flow_item_then_tagged_item", "x: [&n, ! 'yes']\nrepos:\n- repo: local\n  hooks:\n  - id: a\n    name: *n\n    entry: e\n    language: system\n"},
		{"escaped_non_specific_int", "repos:\n- repo: https://example.com/a\n  rev: v1\n  hooks: [{id: !<%21> '123'}]\n"},
		{"verbatim_local_tag_after_anchor", "x: &x # c\n  !<!!map> {}\nrepos: []\n"},
		{"yaml_directive_twice", "%YAML 1.2\n%YAML 1.2\n---\nrepos: []\n"},
		{"bool_construct", "repos:\n- repo: https://example.com/a\n  rev: v1\n  hooks: [{id: a, e: !!bool maybe}]\n"},
		{"float_construct", "repos:\n- repo: https://example.com/a\n  rev: v1\n  hooks: [{id: a, e: !!float nope}]\n"},
		{"int_construct", "repos:\n- repo: https://example.com/a\n  rev: v1\n  hooks: [{id: a, extra: !!int nope}]\n"},
		{"map_tag_on_sequence", "repos: !!map [{repo: https://example.com/a, rev: v1, hooks: [{id: a}]}]\n"},
		{"omap_on_mapping", "repos:\n- repo: https://example.com/a\n  rev: v1\n  hooks: [{id: a, e: !!omap {a: 1}}]\n"},
		{"set_hook", "repos:\n- repo: https://example.com/a\n  rev: v1\n  hooks:\n  - !!set {id: check}\n"},
		{"str_on_sequence", "repos:\n- repo: https://example.com/a\n  rev: v1\n  hooks: [{id: a, e: !!str [a]}]\n"},
		{"timestamp_construct", "repos:\n- repo: https://example.com/a\n  rev: v1\n  hooks: [{id: a, e: !!timestamp nope}]\n"},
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
		{"non_specific_after_anchor_nel", "repos:\n- repo: https://example.com/a\n  rev: &a\u0085    ! '123'\n  hooks: [{id: a}]\n"},
		{"non_specific_after_comment_nel", "repos:\n- repo: https://example.com/a\n  rev: &a # c\u0085    ! '123'\n  hooks: [{id: a}]\n"},
		{"float_text_naming_the_range_error", "repos:\n- repo: https://example.com/a\n  rev: v1\n  hooks: [{id: a}]\nextra: !!float 'value out of range'\n"},
		{"superscript_digit", "repos:\n- repo: https://example.com/a\n  rev: v1\n  hooks: [{id: a}]\nextra: !!int '²'\n"},
		{"other_script_zero_before_x", "repos:\n- repo: https://example.com/a\n  rev: v1\n  hooks: [{id: a}]\nextra: !!int '٠x1f'\n"},
		{"float_dotted_capital_i", "repos:\n- repo: https://example.com/a\n  rev: v1\n  hooks: [{id: a}]\nextra: [!!float \"İnf\"]\n"},
		{"float_dot_dotted_capital_i", "repos:\n- repo: https://example.com/a\n  rev: v1\n  hooks: [{id: a}]\nextra: !!float \".İnf\"\n"},
		{"float_base60_dotted_capital_i", "repos:\n- repo: https://example.com/a\n  rev: v1\n  hooks: [{id: a}]\nextra: !!float \"1:İnf\"\n"},
		{"float_base60_overflow", "repos:\n- repo: https://example.com/a\n  rev: v1\n  hooks: [{id: a}]\nextra: !!float 1" + strings.Repeat(":0", 174) + ".0\n"},
		{"non_specific_after_multibyte", "repos:\n- repo: https://example.com/a\n  rev: v1\n  hooks: [{x: é, id: ! \"true\"}]\n"},
	} {
		result := parseConfig([]byte(testCase.data))
		if result.Malformed || len(result.Entries) != 0 || result.UnreadableYAML == 0 {
			t.Errorf("%s: result = %+v, want the file withheld", testCase.name, result)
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
		{"cyclic_merge_hides_id", "a: &a {<<: {id: check}, <<: &b {<<: *a}}\nrepos:\n- repo: https://example.com/a\n  rev: v1\n  hooks:\n  - *b\n"},
		{"alias_to_value_key_before_retag", "x: {&k =: 0}\nb: *k\nrepos: []\n"},
		{"decimal_past_digit_limit", "repos:\n- repo: https://example.com/a\n  rev: v1\n  hooks: [{id: a}]\nextra: " + strings.Repeat("1", maxIntDigits+1) + "\n"},
		{"alias_of_merge_key_as_value", "k: {&k <<: {id: z}}\nrepos:\n- repo: https://example.com/a\n  rev: v1\n  hooks: [{id: a, e: *k}]\n"},
		{"cap_then_refused", capThenRefused()},
		{"duplicate_anchor", "a: &id 1\nb: &id 2\nrepos:\n- repo: https://example.com/a\n  rev: v1\n  hooks: [{id: a}]\n"},
		{"implicit_date", "repos:\n- repo: https://example.com/a\n  rev: v1\n  hooks: [{id: a, e: 2024-02-30}]\n"},
		{"implicit_int", "repos:\n- repo: https://example.com/a\n  rev: v1\n  hooks: [{id: a, e: 0x_}]\n"},
		{"merge_tag_value", "repos:\n- repo: https://example.com/a\n  rev: v1\n  hooks: [{id: a, e: <<}]\n"},
		{"merged_non_string_repo_key", "d: &d {3: x}\nrepos:\n- repo: https://example.com/a\n  rev: v1\n  <<: *d\n  hooks: [{id: a}]\n"},
		{"non_string_repo_key", "repos:\n- repo: https://example.com/a\n  rev: v1\n  yes: x\n  hooks: [{id: a}]\n"},
		{"non_string_root_key", "2024-01-01: 1\nrepos:\n- repo: https://example.com/a\n  rev: v1\n  hooks: [{id: a}]\n"},
		{"utf16", utf16Config()},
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
		"- repo: https://example.com/a\n  rev: v1\n  hooks: [{id: 'has/slash'}, {id: " + token + "}, {id: ok}]\n" +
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
		// Round 26: PyYAML's pure-Python composer refuses 500 levels with RecursionError and
		// CSafeLoader loads them, so the hook is not listed as complete.
		"nested past the composer's recursion": {deepNesting(500), maxYAMLNesting},
		"nested past yaml.v3's depth":          {deepNesting(10001), maxYAMLNesting},
		// Round 27: yaml.v3 refuses `\/` and `[a?b]` first, which CSafeLoader reads, and the
		// rewritten file then stops at yaml.v3's depth, so the file is not decided either.
		"escape then nested past yaml.v3's depth": {
			strings.Replace(deepNesting(10001), "\nx:", "\ny: \"\\/\"\nx:", 1), maxYAMLNesting},
		"flow question mark then nested past yaml.v3's depth": {
			strings.Replace(deepNesting(10001), "\nx:", "\ny: [a?b]\nx:", 1), maxYAMLNesting},
	} {
		if result := parseConfig([]byte(testCase.data)); !result.Truncated || result.Malformed ||
			len(result.Entries) != 0 || result.TruncatedLimit != testCase.limit {
			t.Errorf("%s: listed %d, truncated %v at %d, malformed %v, want nothing listed and "+
				"truncated at %d", name, len(result.Entries), result.Truncated,
				result.TruncatedLimit, result.Malformed, testCase.limit)
		}
	}
	// A top-level mapping holds the sequence, so its innermost scalar is at the bound.
	if result := parseConfig([]byte(deepNesting(maxYAMLNesting - 1))); result.Truncated ||
		len(result.Entries) != 1 {
		t.Errorf("nested to the bound: result = %+v, want its hook listed", result)
	}
	// Each mapping of a chain written in order is flattened when it is constructed, after the
	// one it merges, so PyYAML never follows the chain deeper than one merge.
	if result := parseConfig([]byte(mergeChain(maxMergeDepth + 10))); len(result.Entries) != 1 {
		t.Errorf("chain written in order: result = %+v, want its hook listed", result)
	}
}

// deepNesting is a configuration with one hook and a key whose value is depth nested sequences
// around a scalar.
func deepNesting(depth int) string {
	return "repos: [{repo: https://example.com/x, rev: v1, hooks: [{id: h}]}]\nx: " +
		strings.Repeat("[", depth) + "a" + strings.Repeat("]", depth) + "\n"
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
	merged := "sources: &s [" + strings.Repeat("{},", 16000) + "{}]\nmerged: [" +
		strings.Repeat("{<<: *s},", 9000) + "{}]\nrepos: []\n"
	if result := parseConfig([]byte(merged)); !result.Truncated || result.TruncatedLimit != maxKeysScanned {
		t.Errorf("result = %+v, want the work budget reached", result)
	}
}

// TestOnlyListedHooksReachTheCap: a hook that is not listed takes no row, so it is counted
// wherever it is and does not truncate the file, and a listed hook past the cap does.
func TestOnlyListedHooksReachTheCap(t *testing.T) {
	var hooks strings.Builder
	for index := range maxEntriesPerFile {
		fmt.Fprintf(&hooks, "{id: h%d},", index)
	}
	valid := strings.TrimSuffix(hooks.String(), ",")
	for name, testCase := range map[string]struct {
		list      string
		dropped   int
		truncated bool
	}{
		"invalid after the cap":  {valid + ",{id: 'bad/id'}", 1, false},
		"invalid before the cap": {"{id: 'bad/id'}," + valid, 1, false},
		"listed after the cap":   {valid + ",{id: extra}", 0, true},
	} {
		data := "repos:\n- repo: https://example.com/a\n  rev: v1\n  hooks: [" + testCase.list + "]\n"
		result := parseConfig([]byte(data))
		if len(result.Entries) != maxEntriesPerFile || result.Dropped != testCase.dropped ||
			result.Truncated != testCase.truncated || result.Malformed {
			t.Errorf("%s: %d hooks, dropped %d, truncated %v, malformed %v; want %d, %d, %v",
				name, len(result.Entries), result.Dropped, result.Truncated, result.Malformed,
				maxEntriesPerFile, testCase.dropped, testCase.truncated)
		}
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
// between the anchor and the value, and many aliases has its source read once, as one span, so the
// comment is not read again for each alias.
func TestAnchoredQuotedScalarsReadTheSourceOnce(t *testing.T) {
	data := "x: &q\n" + strings.Repeat("  #\n", 2000) + "  'v'\nrepos:\n- repo: local\n  hooks:\n" +
		strings.Repeat("  - {id: a, name: *q, entry: *q, language: system}\n", 1000)
	document, err := loadDocument([]byte(data))
	if err != nil {
		t.Fatal(err)
	}
	if spans := newConstruction([]byte(data)).quotedSpans(document); len(spans) != 1 {
		t.Errorf("spans = %v, want one", spans)
	}
	if result := parseConfig([]byte(data)); len(result.Entries) != 1000 || result.UnreadableYAML != 0 {
		t.Errorf("result has %d hooks and %d unreadable places, want 1000 and none",
			len(result.Entries), result.UnreadableYAML)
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
		// git, libcurl and ssh look up an ASCII `xn--` label as written, valid punycode or not
		// (precommitHost), so it is reported as written.
		{"https://xn--bcher-kva.example/hooks", kindRemote, "xn--bcher-kva.example", true},
		{"git@git.xn--zz.example:org/hooks", kindGit, "git.xn--zz.example", true},
		{"ssh://git@xn--a.example:2222/org/hooks", kindGit, "xn--a.example:2222", true},
		{"file:///srv/hooks", kindFile, "", true},
		{"file://alice:hunter2@localhost/srv/hooks", kindFile, "", false},
		{"file:///srv/hooks?x", kindFile, "", false},
		// git refuses a file URL with no path (parse_connect_url in connect.c).
		{"file://", kindFile, "", false},
		{"file://localhost", kindFile, "", false},
		{"file://localhost/srv/hooks", kindFile, "", true},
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
		// Round 24, CodeRabbit: git then reads the text before `://` as a protocol and refuses
		// it (parse_connect_url in connect.c), so a path with `://` names nothing git fetches.
		{"vendor/hooks://repo", "", "", false},
		{"/srv/hooks://repo", "", "", false},
		{"../hooks", kindFile, "", true},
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
		// Python refuses a NUL in a subprocess argument, so git never fetches such a location.
		{"https://example.com/a\x00", "", "", false},
		{"git@example.com:org/a\x00", "", "", false},
		{"/srv/hooks\x00", "", "", false},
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
		{validHookID, "Commit via PR only", true},
		{validHookID, "two  spaces", false},
		{validHookID, " leading", false},
		{validHookID, "trailing ", false},
		{validHookID, "line\nfeed", false},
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
		{validLanguageVersion, ">=3.11", true},
		{validLanguageVersion, "<4", true},
		{validLanguageVersion, ">=", false},
		{validLanguageVersion, ">=3.11,<4", false},
		{validLanguageVersion, "/usr/bin/python3", false},
	} {
		if got := testCase.check(testCase.value); got != testCase.want {
			t.Errorf("check(%q) = %v, want %v", testCase.value, got, testCase.want)
		}
	}
}

// TestTaggedValuesAreWithheld: the tagged values whose verdict once depended on the CPython
// release, a !!binary value one release decodes and another refuses and an !!int or !!float
// value with a digit only later Unicode versions have, are withheld with every other tag.
func TestTaggedValuesAreWithheld(t *testing.T) {
	hooks := "repos:\n- repo: https://example.com/a\n  rev: v1\n  hooks: [{id: check}]\n"
	for name, data := range map[string]string{
		"binary":                   "extra: !!binary YQ==x\n" + hooks,
		"binary mapping":           "extra: !!binary {=: YQ==x}\n" + hooks,
		"int with a later digit":   "extra: !!int \"\\U00010D40\"\n" + hooks,
		"float with a later digit": "extra: !!float \"1.\\U00011F50\"\n" + hooks,
		"refused int":              "extra: !!binary YQ==x\nbad: !!int x\n" + hooks,
	} {
		if result := parseConfig([]byte(data)); result.Malformed || len(result.Entries) != 0 ||
			result.UnreadableYAML == 0 || result.UnreadableYAMLLine != 1 {
			t.Errorf("%s: result = %+v, want withheld from line 1", name, result)
		}
	}
}

// TestSlashEscapesAreRead: a `\/` in a reported value is the `/` PyYAML's loaders construct.
func TestSlashEscapesAreRead(t *testing.T) {
	result := parseConfig([]byte(`{"repos":[{"repo":"https:\/\/example.com\/a","rev":"refs\/tags\/v1",` +
		`"hooks":[{"id":"a"}]}]}`))
	if len(result.Entries) != 1 || result.DroppedValues != 0 || result.Entries[0].RepoKind != kindRemote ||
		result.Entries[0].RepoHost != "example.com" || result.Entries[0].Rev != "refs/tags/v1" {
		t.Errorf("result = %+v, want a at refs/tags/v1 from example.com", result)
	}
	// Only the escape in the double-quoted scalar loses its backslash. The one in the plain scalar
	// is text, so its key is not the id.
	result = parseConfig([]byte("repos:\n- repo: https://example.com/a\n  rev: \"a\\/b\"\n  hooks:\n" +
		"  - {name: say \"x, id: 'a\\/b'}\n  - {name: say \"x, id: b}\n"))
	if len(result.Entries) != 1 || result.Dropped != 1 || result.Entries[0].HookID != "b" ||
		result.Entries[0].Rev != "a/b" {
		t.Errorf("result = %+v, want b at a/b and one hook dropped", result)
	}
}

// TestValidHookID: a `:` joins two parts of a word, and an id contains no URL, user information,
// known credential format or value after a colon and a space.
func TestValidHookID(t *testing.T) {
	token := "ghp_" + strings.Repeat("a1", 18)
	for id, want := range map[string]bool{
		"check-yaml": true, "go fmt": true, "test:pre-commit:isort": true, "crate::lint": true,
		"npm run lint:fix": true, "a:" + strings.Repeat("b", maxHookIDLen-2): true,
		"a:" + strings.Repeat("b", maxHookIDLen-1):     false,
		"123456789:AAHdqTcvCH1vGWJxfSeofSAs0K5PALDsaw": false, "bot123456789:AAHdqTcvCH1vGWJxfSeofSAs0K5PALDsaw": false,
		"tg-12345678:AAHdqTcvCH1vGWJxfSeofSAs0K5PALDsaw": false, "a:1:b": true, "python:3:lint": true, "py3:lint": true,
		":a": false, "a:": false, "a :b": false, "token: x": false, "a: b": false,
		"https://user:pass@example.com/a": false, "https:user:pass@example.com": false,
		"user:pass@example.com": false, "git@example.com:org/repo": false, "https://example.com": false,
		"file:/etc": false, "a:b\n": false, "a:\tb": false, "a:%40b": false, "a:b=c": false,
		"a:" + token: false, token + ":a": false, "a:sk-ant-" + strings.Repeat("a", 20): false,
	} {
		if got := validHookID(id); got != want {
			t.Errorf("validHookID(%q) = %v, want %v", id, got, want)
		}
		data := "repos:\n- repo: https://example.com/a\n  rev: v1\n  hooks: [{id: " + strconv.Quote(id) + "}]\n"
		if result := parseConfig([]byte(data)); (len(result.Entries) == 1) != want ||
			(result.Dropped == 1) == want {
			t.Errorf("id %q: result = %+v, want listed %v", id, result, want)
		}
		if got := publish(row{Entry: hookEntry{HookID: id}})["hook_id"]; (got == id) != want {
			t.Errorf("hook_id %q was reported as %q, want reported %v", id, got, want)
		}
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

// TestEmptyHookID: pre-commit loads a hook whose id is the empty string, as cfgv.check_string
// accepts any str. The table drops the hook and counts it, as for any id outside the grammar, so
// no row has an empty hook_id that could be read as a withheld one. An id written as an empty
// scalar tagged `!` is withheld with the file (TestUnreadableYAML).
func TestEmptyHookID(t *testing.T) {
	data := "repos:\n- repo: local\n  hooks:\n  - id: ''\n    name: a\n    entry: e\n    language: system\n"
	if result := parseConfig([]byte(data)); result.Malformed || len(result.Entries) != 0 ||
		result.Dropped != 1 {
		t.Errorf("result %+v, want the hook dropped and counted", result)
	}
}

// TestDoubleQuotedEscapes: libyaml 0.2.5 refuses `\'` in a double-quoted scalar, which yaml.v3
// reads as `'`, so such a file is refused wherever the scalar is, after any anchor, tag and
// comments before its quote. A `\'` in a single-quoted or plain scalar, or after an escaped
// backslash, is text. A surrogate escape, which libyaml refuses and the pure-Python loader reads,
// leaves the file with nothing listed and is counted with its `\/` under UnreadableYAML.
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
		"escaped slash":          {local + `"a\/b"` + "\n", listed},
		"surrogate escape":       {local + `"a\/b\uD800"` + "\n", unreadable},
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
			ok = !result.Malformed && result.UnreadableYAML == 2 && result.UnreadableYAMLLine == 7 &&
				len(result.Entries) == 0
		}
		if !ok {
			t.Errorf("%s: result %+v, want %s", name, result, testCase.want)
		}
	}
}

// flowHook is a local hook written as a flow mapping, with extra in it, on line 4.
func flowHook(extra string) string {
	return "repos:\n- repo: local\n  hooks:\n  - {id: h, name: n, entry: e, language: system, " +
		extra + "}\n"
}

// TestUnreadableYAML: a file with a tag, a directive line or a tab outside a comment and a quoted
// scalar, or with an escape that yaml.v3 and libyaml refuse and the pure-Python loader reads, lists
// nothing and is counted, never refused, and a file without them is read as before.
func TestUnreadableYAML(t *testing.T) {
	hook := func(id string) string {
		return "repos:\n- repo: https://example.com/a\n  rev: v1\n  hooks:\n  - id: " + id + "\n"
	}
	local := "repos:\n- repo: local\n  hooks:\n  - id: h\n    name: n\n    entry: e\n    language: python\n"
	hooks := func(list string) string {
		return "repos:\n- repo: https://example.com/a\n  rev: v1\n  hooks: " + list + "\n"
	}
	type want struct{ count, line int }
	for name, testCase := range map[string]struct {
		data string
		want want
	}{
		"surrogate escape":           {"extra: \"\\uD800\"\n" + local, want{1, 1}},
		"long surrogate escape":      {"extra: \"\\U0000dfff\"\n" + local, want{1, 1}},
		"surrogate pair":             {"extra: \"\\uD83D\\uDE00\"\n" + local, want{2, 1}},
		"slash and surrogate":        {"extra: [\"\\/\", \"\\uDC00\"]\n" + local, want{2, 1}},
		"NUL in a standard tag":      {hook("!!str%00suffix a"), want{1, 5}},
		"NUL in a verbatim tag":      {hook("!<tag:yaml.org,2002:str%00x> a"), want{1, 5}},
		"NUL in a mapping tag":       {"!!map%00x {repos: [{repo: https://example.com/a, rev: v1, hooks: [{id: a}]}]}\n", want{1, 1}},
		"standard tag":               {hook("!!str a"), want{1, 5}},
		"verbatim tag":               {hook("!<tag:yaml.org,2002:str> a"), want{1, 5}},
		"non-specific then a scalar": {"x: [! y]\n" + hook("a"), want{1, 1}},
		"non-specific, a quoted key": {hook("a") + "    ! 'name': a\n", want{1, 6}},
		"comma after a tag":          {hook("a") + "    args: [!!str, ok]\n", want{1, 6}},
		"tag after a quoted key":     {`{"repos": [{"repo": "https://example.com/a", "rev": "v1", "hooks": [{"id": "a", "x":!!str, "y": 1}]}]}` + "\n", want{1, 1}},
		"tag after a NEL":            {"repos: [{repo: https://example.com/a, rev: v1, hooks: [{id: a, x: \u0085!, y: 1}]}]\n", want{1, 2}},
		"tag and a tab":              {hook("!!str\ta"), want{2, 5}},
		"brace after a tag":          {"{repos: [{repo: https://example.com/a, rev: v1, hooks: [{id: a, name: !}]}]}\n", want{1, 1}},
		"two tags and a tab":         {"x: [!, !\t]\n" + hook("a"), want{3, 1}},
		"empty non-specific name":    {"repos:\n- repo: local\n  hooks:\n  - id: a\n    name: !\n    entry: e\n    language: system\n", want{1, 5}},
		"empty non-specific key":     {"repos:\n- repo: local\n  ! : x\n  hooks: [{id: a, name: a, entry: a, language: system}]\n", want{1, 3}},
		"tagged id on the next line": {"repos:\n- repo: https://example.com/a\n  rev: v1.0.0\n  hooks:\n  - id: !\n      check\n", want{1, 5}},
		// Round 19: a `!` inside a quoted key hid the tags after it, and libyaml refused one
		// flow sequence the pure-Python loader read.
		"tag after a quoted verbatim tag text": {"repos:\n- repo: local\n  hooks:\n  - {id: h, entry: e, language: python, ' !<x':1,'name':! }\n", want{1, 4}},
		// Round 23: a tag outside the set the fallback scan models counts every `!` that could
		// start one, the one in the quoted scalar included (fallback.go).
		"tag in a flow sequence after a quote": {"repos:\n- repo: local\n  hooks:\n  - {id: h, entry: e, language: python, name: n, x: [' !<x',!!str,ok]}\n", want{2, 4}},
		"tag after a quoted tag text":          {"repos:\n- repo: local\n  hooks:\n  - {id: h, entry: e, language: python, ' !x':! &v , name: *v}\n", want{1, 4}},
		// The pure-Python loader refuses a tab between tokens, which libyaml and yaml.v3 read.
		"tab after a colon":             {"repos:\n- repo:\tlocal\n  hooks:\n  - id: h\n    name: n\n    entry: e\n    language: python\n", want{1, 2}},
		"tab after an anchor":           {strings.Replace(local, "id: h", "id: &a\th", 1), want{1, 4}},
		"tab in a flow mapping":         {"repos:\n- repo: local\n  hooks:\n  - {id:\th, name: n, entry: e, language: python}\n", want{1, 4}},
		"tab inside a plain scalar":     {strings.Replace(local, "name: n", "name: a\tb", 1), want{1, 5}},
		"tag after a block scalar":      {strings.Replace(local, "name: n", "name: |\n      ! a\n\n    x: ! b", 1), want{1, 8}},
		"tag in a block scalar header":  {strings.Replace(local, "name: n", "name: ! |\n      ! a", 1), want{2, 5}},
		"tab after a block scalar":      {strings.Replace(local, "name: n", "name: |-\n      ! a\n    x:\tb", 1), want{1, 7}},
		"bang in an indented block":     {strings.Replace(local, "name: n", "name: |2\n        ! b", 1), want{1, 6}},
		"tag after an empty block":      {strings.Replace(local, "name: n", "name: |\n    x: ! b", 1), want{1, 6}},
		"bang in a multi-line plain":    {strings.Replace(local, "name: n", "name: a\n      ! b", 1), want{1, 6}},
		"%YAML 1.3":                     {"%YAML 1.3\n---\n" + hook("a"), want{1, 1}},
		"%YAML with no document marker": {"%YAML 1.2\n" + hook("a"), want{1, 1}},
		"%YAML and a %TAG":              {"%YAML 1.2\n%TAG ! !!\n---\n" + hook("a"), want{2, 1}},
		"%YAML after the document":      {hook("a") + "...\n%YAML 1.2\n---\n", want{1, 7}},
		"%YAML 1.2 with a comment":      {"%YAML 1.2\t# c\n---\n" + hook("a"), want{1, 1}},
		"%YAML with a tab":              {"%YAML\t1.2\n---\n" + local, want{1, 1}},
		"%YAML twice":                   {"%YAML 1.2\n%YAML 1.2\n---\n" + hook("a"), want{2, 1}},
		"%YAML 2.0 after a NEL comment": {"# c\u0085%YAML 2.0\n---\n" + hook("a"), want{1, 2}},
		"unknown directive":             {"%FOO bar\n---\n" + local, want{1, 1}},
		"comment in a %TAG prefix":      {"%TAG !e! !!#c\n---\n" + hook("a"), want{1, 1}},
		"%TAG after the document":       {hook("a") + "%TAG !e! tag:x\n", want{1, 6}},
		"directives and a tag":          {"%YAML 1.0000000002\n%TAG ! !!\n---\n" + hook("!str a"), want{2, 1}},
		"percent in a quoted line":      {"x: \"a\n%b\"\n" + hook("a"), want{1, 2}},
		// Round 20: yaml.v3 reads these, libyaml refuses them, and the pure-Python loader
		// refuses some and reads others.
		"colon ends a flow value":         {flowHook("extra: b:"), want{1, 4}},
		"colon ends a flow key":           {flowHook("extra:"), want{1, 4}},
		"colon ends a flow sequence item": {flowHook("args: [b:, c]"), want{1, 4}},
		// The pure-Python loader refuses a `#` right after a block scalar header.
		"comment right after a header":  {strings.Replace(local, "entry: e", "entry: |#c\n      e", 1), want{1, 6}},
		"anchored header and a comment": {strings.Replace(local, "entry: e", "entry: &a >-#c\n      e", 1), want{1, 6}},
		// yaml.v3 refuses these, and one of PyYAML's loaders reads them.
		"question mark in a flow URL": {flowHook("args: [https://example.com/?a=b]"), want{1, 4}},
		"colon before a bracket":      {flowHook("x:[1]"), want{1, 4}},
		// Round 21: a `:` directly after a quoted key is a value indicator in all three loaders,
		// so it is not rewritten, and a quote after it starts the value.
		// Round 22: a `?` after a space inside a flow plain scalar is in the scalar for libyaml
		// and ends it for the pure-Python loader, an escape in a comment is not a place, a
		// quoted key may have spaces before its `:`, and both rewrites libyaml reads count.
		"question mark after a space in a flow scalar": {flowHook("args: [a ?b]"), want{1, 4}},
		"escape in a comment and a flow question mark": {"# see \\/ docs\n" + flowHook("args: [https://example.com/?a=b]"), want{1, 5}},
		"slash and a flow question mark":               {flowHook(`args: [a?b, "\/"]`), want{2, 4}},
		// Round 23: a tab is outside the set the fallback scan models, so a file yaml.v3 refuses
		// with one counts every tab and every `:` before a bracket, quoted scalars included.
		"tab in an unclosed JSON value": {"{\"repos\":[{\"repo\":\"local\",\"hooks\":[{\"id\":\"h1\",\"entry\":\"a\tb\"}]}\n", want{3, 1}},
		"tab in a spaced unclosed JSON": {"{\"repos\":[{\"repo\":\"local\",\"hooks\":[{\"id\":\"h1\",\"entry\" :\"a\tb\"}]}\n", want{3, 1}},
		// Round 31: libyaml and yaml.v3 consume the `,` or `]` after an empty explicit key in a
		// flow sequence, and the pure-Python loader does not, so it refuses the first two, which
		// libyaml loads. Every explicit key in a flow sequence is withheld.
		"empty explicit key then a value": {hook("a") + "ci: {x: [?,: value]}\n", want{1, 6}},
		"explicit key closing a sequence": {hook("a") + "ci: {x: [? ], y]}\n", want{1, 6}},
		"explicit keys in flow sequences": {hook("a") + "ci: [[? b], c, ? d: e]\n", want{2, 6}},
		// Round 32: in a flow collection a tag can follow `?` directly, and yaml.v3 gives a bare
		// `!` no tag. The pure-Python loader reads `! "<<"` as a merge key, the first two load
		// with the hook id and the language merged in, and it refuses the date in the third.
		"tag after a flow mapping's question mark":  {"repos:\n  - repo: https://github.com/example/hooks\n    rev: v1\n    hooks:\n      - {?! \"<<\": {id: hidden}}\n", want{1, 5}},
		"tagged merge key after a hook id":          {"repos:\n  - repo: https://github.com/example/hooks\n    rev: v1\n    hooks:\n      - {id: h, ?! \"<<\": {language: python}}\n", want{1, 5}},
		"tagged date key after a question mark":     {"repos:\n  - repo: https://github.com/example/hooks\n    rev: v1\n    hooks:\n      - {id: h, ?! \"2024-02-30\": 1}\n", want{1, 5}},
		"tagged empty key after a question mark":    {"{?! : 1, repos: [{repo: https://github.com/example/hooks, rev: v1, hooks: [{id: h}]}]}\n", want{1, 1}},
		"verbatim non-specific tag after it":        {flowHook(`?!<!> "<<": {language: python}`), want{1, 4}},
		"tag after a flow sequence's question mark": {hook("a") + "ci: [?! \"<<\": {b: 1}]\n", want{2, 6}},
		// Any key directly after a flow mapping's `?` is withheld, as only white space or an
		// empty key's `,`, `:` or `}` is read there.
		"anchor after a question mark": {flowHook("?&k x: 1, y: *k"), want{1, 4}},
		"alias after a question mark":  {"a: &k x\n" + flowHook("?*k : 1"), want{1, 5}},
		"quote after a question mark":  {flowHook("?'x': 1"), want{1, 4}},
		"plain after a question mark":  {flowHook("?x: 1, ?-y: 2"), want{2, 4}},
		"anchored empty key after it":  {flowHook("?&k , y: 1"), want{1, 4}},
		// Outside a flow collection a `#` after another character is text, in the plain scalars
		// `x,#y` and `x [#y`, and the pure-Python loader refuses the tab after it.
		"tab after a comma and a hash":   {hook("a") + "    name: x,#y\tz\n", want{1, 6}},
		"tab after a bracket and a hash": {hook("a") + "    name: x [#y\tz\n", want{1, 6}},
	} {
		result := parseConfig([]byte(testCase.data))
		if result.Malformed || len(result.Entries) != 0 || result.UnreadableYAML != testCase.want.count ||
			result.UnreadableYAMLLine != testCase.want.line {
			t.Errorf("%s: result %+v, want %d places from line %d and nothing listed", name, result,
				testCase.want.count, testCase.want.line)
		}
	}
	const (
		listed = iota
		malformed
	)
	for name, testCase := range map[string]struct {
		data string
		want int
	}{
		"escaped backslash and a slash": {hook("a") + "    files: \"^src\\\\/\"\n", listed},
		"slash escape in plain text":    {hook("a") + "    files: ^src\\/\n", listed},
		"slash escape in single quotes": {hook("a") + "    files: '^src\\/'\n", listed},
		"escaped backslash and a u":     {"extra: \"\\\\uD800\"\n" + local, listed},
		"surrogate escape in a comment": {"# \\uD800\n" + local, listed},
		"bang inside a word":            {hook("a") + "    entry: echo hi!,\n", listed},
		"bang in a single-quoted entry": {strings.Replace(local, "entry: e", "entry: bash -c '! grep x'", 1), listed},
		"bang in a double-quoted entry": {strings.Replace(local, "entry: e", "entry: \"! grep x\"", 1), listed},
		"anchored quoted bang":          {strings.Replace(local, "entry: e", "entry: &x # c\n      '! grep x'", 1), listed},
		"bang in a plain scalar":        {strings.Replace(local, "name: n", "name: say hi !", 1), listed},
		"environment marker":            {strings.Replace(local, "language: python", "language: python\n    additional_dependencies: [winloop; sys_platform != 'win32']", 1), listed},
		"bang in a comment":             {"# note ! todo, !!str\n" + local, listed},
		"tab in a comment":              {"#\ttab\n" + local + "    # a\tb\n", listed},
		"tab in quotes":                 {strings.Replace(local, "name: n", "name: \"a\tb\"", 1), listed},
		"percent after a space":         {strings.Replace(local, "name: n", "name: '\n      %n'", 1), listed},
		"gemini's comment of bangs":     {"# " + strings.Repeat("! ", 50) + "x\n" + local, listed},
		"bang after a word in a block":  {strings.Replace(local, "entry: e", "entry: |\n      echo hi!", 1), listed},
		// Both of PyYAML's loaders read `\/` in a double-quoted scalar as `/`.
		"escaped slash":                     {hook(`a`) + "    files: \"^src\\/\"\n", listed},
		"escaped slashes":                   {"x: [\"a\\/b\", \"c\\/d\"]\n" + hook("a"), listed},
		"escaped slash after a comment":     {"# a\\/b\n" + hook("a") + "    files: \"^src\\/\"\n", listed},
		"escaped slash after a quote":       {hook(`a`) + "    name: say \"x\n    files: \"\\/\"\n", listed},
		"escaped slash after a flow quote":  {hook(`a`) + "    args: [a \"b, \"\\/\"]\n", listed},
		"escaped slash in a long value":     {hook(`a`) + "    files: \"" + strings.Repeat("a", 2000) + "\\/\"\n", listed},
		"escaped slash in a long flow line": {"x: {z: \"" + strings.Repeat("b", 900) + "\", \"\\/" + strings.Repeat("c", 200) + "\": 1}\n" + hook("a"), listed},
		// The loaders read a key of at most 1,024 characters, the escape's two and the quotes
		// included.
		"escaped slash in the longest key":    {hook(`a`) + "    \"" + strings.Repeat("a", 1020) + "\\/\": 1\n", listed},
		"escape after a quoted key's bracket": {strings.Replace(local, "language: python", "language: system\n    first: {\"d\":[1]}\n    second: \"b\\/c\"", 1), listed},
		"JSON value with a query and escape":  {`{"repos":[{"repo":"local","hooks":[{"id":"h1","name":"n","entry":"https://example.com/?x=1\/2","language":"system"}]}]}` + "\n", listed},
		"spaced quoted key before a bracket":  {strings.Replace(local, "language: python", "language: system\n    first: {\"d\" :[1]}\n    second: \"b\\/c\"", 1), listed},
		"escaped slash in the hook's keys":    {`{"repos":[{"repo":"local","hooks":[{"i\u0064":"h","name":"n\\\/","entry":"\/bin\/e","language":"system"}]}]}` + "\n", listed},
		// Both of PyYAML's loaders load a document that starts with either version.
		"%YAML 1.1":                {"%YAML 1.1\n---\n" + hook("a"), listed},
		"%YAML 1.2 after comments": {"# See https://pre-commit.com\n\n%YAML 1.2\n# c\n--- # d\n" + hook("a"), listed},
		// Every loader reads a block scalar's lines as text, as in a shell script or a verbose
		// regular expression.
		"bang in a folded scalar":      {strings.Replace(local, "name: n", "name: >\n      ! b", 1), listed},
		"script in a block scalar":     {strings.Replace(local, "entry: e", "entry: |\n      bash -c '\n\n        if ! cmp a b; then # \"\n          exit 1\n        fi\n      '", 1), listed},
		"pattern in a block scalar":    {strings.Replace(local, "entry: e", "entry: &x >- # c !d\n      (?x)^(\n        a/(?!b/).*|\n      )$\n    exclude: *x", 1), listed},
		"tab in a block scalar":        {strings.Replace(local, "name: n", "name: |\n      a\tb # \t!c", 1), listed},
		"block scalar ending the file": {local + "    description: |\n      ! x", listed},
		"bang after multibyte text":    {strings.Replace(local, "name: n", "name: |+\n      é\n      ! b\n\n", 1), listed},
		"comment after a block header": {strings.Replace(local, "entry: e", "entry: | # c\n      e", 1), listed},
		"quoted flow URL":              {flowHook("args: ['https://example.com/?a=b']"), listed},
		"block URL with a query":       {strings.Replace(local, "entry: e", "entry: e\n    args:\n    - https://example.com/?a=b", 1), listed},
		"colon inside a flow scalar":   {flowHook("args: [a:b]"), listed},
		"JSON colon before a bracket":  {flowHook(`"args":["a"]`), listed},
		"explicit keys in a flow map":  {hook("a") + "ci: {? b: c, ?, d: [e: f]}\n", listed},
		"empty explicit keys in a map": {hook("a") + "ci: {?: c, d: {?}}\n", listed},
		"bang after a block question":  {strings.Replace(local, "name: n", "name: why?!", 1), listed},
		// All three scanners skip a comment wherever the next token can start, so a `#` directly
		// after a closing quote or a flow indicator starts one, and its `!` and tab are not read.
		"comment right after a flow bracket":    {hooks("[# !important\n    {id: a}]"), listed},
		"comment right after a flow brace":      {hooks("[{# !x\t\n    id: a}]"), listed},
		"comment right after a flow comma":      {hooks("[{id: a},# !x\t\n    ]"), listed},
		"comment right after a closing bracket": {hooks("[{id: a}]# !x\t"), listed},
		"comment right after a closing brace":   {hooks("[{id: a}# !x\t\n    ]"), listed},
		"comment right after a closing quote":   {hook("'a'# !x\t"), listed},
		"comment after a quoted key's colon":    {hooks("[{'id':# !x\t\n    a}]"), listed},
		"comment after a flow question mark":    {hooks("[{?# !x\t\n    id: a}]"), listed},
		"comment after an anchored bracket":     {hooks("&h # c\n    [# !x\t\n    {id: a}]"), listed},
		"comment after a quoted bracket":        {hooks("[{id: a, name: \"]\"},# !x\t\n    ]"), listed},
		// Both of PyYAML's loaders refuse these, so they are refused whatever else they have.
		"escaped slash in a longer key":   {hook(`a`) + "    \"" + strings.Repeat("a", 1021) + "\\/\": 1\n", malformed},
		"another unknown escape":          {hook("a") + "    files: \"\\/\\q\"\n", malformed},
		"slash and apostrophe escapes":    {hook("a") + "    files: \"\\/\"\n    name: \"don\\'t\"\n", malformed},
		"tag comma and apostrophe escape": {hook("a") + "    name: \"don\\'t\"\n    args: [!!str, {x: 1}]\n", malformed},
		"bang in a comment, bad flow":     {"# note !, todo\nrepos: [\n", malformed},
		"duplicate anchor and a tab":      {"a: &x 1\nb: &x\t2\n" + local, malformed},
		// libyaml refuses the `:` before a bracket and the pure-Python loader the `?`, and libyaml
		// refuses a surrogate escape, so no loader reads either file.
		"flow question mark and a bracket": {"z: [b?c]\nw: {k:[1]}\n" + local, malformed},
		"flow question mark and surrogate": {"z: [b?c]\nw: \"\\uD800\"\n" + local, malformed},
	} {
		result := parseConfig([]byte(testCase.data))
		ok := result.UnreadableYAML == 0
		switch testCase.want {
		case listed:
			ok = ok && !result.Malformed && len(result.Entries) == 1
		case malformed:
			ok = ok && result.Malformed && len(result.Entries) == 0
		}
		if !ok {
			t.Errorf("%s: result %+v, want listed %v and nothing counted", name, result,
				testCase.want == listed)
		}
	}
}

// TestTheFallbackScanWithholdsWhatItDoesNotModel: when yaml.v3 refuses a file that has a
// construct outside the set the fallback scan models (fallback.go), the file lists nothing and
// counts every place the scan would look at, rather than being refused on a reading the scan
// cannot make exactly. pre-commit 4.7.0 with libyaml or with the pure-Python loader loads each of
// these, or neither loader does and the file is withheld anyway, which is not wrong.
func TestTheFallbackScanWithholdsWhatItDoesNotModel(t *testing.T) {
	local := "repos:\n- repo: local\n  hooks:\n  - id: a\n    name: n\n    entry: x\n    language: system\n"
	type want struct{ count, line int }
	for name, testCase := range map[string]struct {
		data string
		want want
	}{
		// Gemini Medium 2: an alias key before `:[`, which all three loaders read as a key.
		"alias key before a bracket": {"repos: [{repo: local, hooks: [{id: a, name: n, entry: x, language: system, &k y: 1, *k:[1], args: [a?b]}]}]\n", want{2, 1}},
		// Gemini Medium 3 and Sol Low 4: a quote after a space inside a plain scalar.
		"apostrophe in a block plain scalar": {strings.Replace(local, "name: n", "name: say 'hi", 1) + "    args: [a?b]\n", want{1, 8}},
		"apostrophe in a flow plain scalar":  {local + "x: [a 'b, a?]\n", want{1, 8}},
		// Gemini Medium 3 and CodeRabbit: a block scalar's text read as a quoted scalar or a flow
		// collection.
		"surrogate text in a block scalar": {strings.Replace(local, "name: n", "name: |\n      \"\\uD800\"", 1) + "    args: [a?b]\n", want{2, 6}},
		"flow text in a block scalar":      {strings.Replace(local, "name: n", "name: |\n      [b?c]", 1) + "    args: [\"\\uD800\"]\n", want{2, 6}},
		// CodeRabbit: a comment straight after a flow delimiter, which all three loaders read.
		"comment after a comma": {local + "x: [a,# say \"hi\n  b?c]\ny: \"\\/\"\n", want{2, 9}},
		// A plain scalar continued on another line, whose quote the scan would read as an
		// opening one.
		"continued plain scalar": {strings.Replace(local, "name: n", "name: a\n      'b", 1) + "    args: [a?b]\n", want{1, 9}},
		// Sol, round 31: an empty explicit key in a flow sequence, which yaml.v3 and libyaml
		// refuse and the pure-Python loader reads as a mapping from None to None. Every `?` that
		// starts a flow token is outside the set, so the last file, which all three refuse for
		// its unclosed `[`, is withheld too.
		"empty explicit key in a flow mapping's sequence":  {local + "ci: {x: [? ]}\n", want{1, 8}},
		"empty explicit key in a block mapping's sequence": {local + "extra: [? ]\ny: 1\n", want{1, 8}},
		"explicit key in a refused flow mapping":           {local + "ci: {? a: b}\ny: [\n", want{1, 8}},
	} {
		result := parseConfig([]byte(testCase.data))
		if result.Malformed || len(result.Entries) != 0 || result.UnreadableYAML != testCase.want.count ||
			result.UnreadableYAMLLine != testCase.want.line {
			t.Errorf("%s: result %+v, want %d places from line %d and nothing listed", name, result,
				testCase.want.count, testCase.want.line)
		}
	}
}
