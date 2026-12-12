package precommit_hooks

import (
	"context"
	"errors"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"testing"

	"github.com/osquery/osquery-go/plugin/table"

	"github.com/macadmins/osquery-extension/pkg/fsscan"
	"github.com/macadmins/osquery-extension/pkg/projectscan"
	"github.com/macadmins/osquery-extension/pkg/testutil"
	"github.com/macadmins/osquery-extension/pkg/utils"
)

// roster answers the users query with one login account per home. Every account is the account
// running the test, because the files under its home belong to that account and a different
// identity would make the table refuse them.
func roster(homes map[string]string) utils.OsqueryClienter {
	names := make([]string, 0, len(homes))
	for name := range homes {
		names = append(names, name)
	}
	sort.Strings(names)
	var rows []map[string]string
	uid, uuid := testutil.Account()
	for _, name := range names {
		rows = append(rows, map[string]string{"uid": uid, "uuid": uuid, "username": name,
			"directory": homes[name], "shell": "/bin/zsh"})
	}
	return &utils.MockOsqueryClienter{Data: map[string][]map[string]string{fsscan.UsersQuery: rows}}
}

type unreachable struct{}

func (unreachable) NewOsqueryClient() (utils.OsqueryClient, error) {
	return nil, errors.New("no socket")
}

func run(t *testing.T, clienter utils.OsqueryClienter, qc table.QueryContext) []map[string]string {
	t.Helper()
	rows, err := generate(context.Background(), qc, clienter)
	if err != nil {
		t.Fatal(err)
	}
	return rows
}

func onPath(paths ...string) table.QueryContext {
	var constraints []table.Constraint
	for _, path := range paths {
		constraints = append(constraints, table.Constraint{Operator: table.OperatorEquals, Expression: path})
	}
	return table.QueryContext{Constraints: map[string]table.ConstraintList{"project_path": {Constraints: constraints}}}
}

// claudeList writes a ~/.claude.json recording the given project directories.
func claudeList(t testing.TB, home string, projects ...string) {
	t.Helper()
	var entries []string
	for _, project := range projects {
		entries = append(entries, strconv.Quote(project)+`:{}`)
	}
	testutil.WriteFile(t, filepath.Join(home, ".claude.json"), `{"projects":{`+strings.Join(entries, ",")+`}}`)
}

// projectWithConfig writes a project containing a configuration and records it in Claude Code's
// list.
func projectWithConfig(t *testing.T, content string) (home, project string) {
	t.Helper()
	home = filepath.Join(t.TempDir(), "alice")
	project = filepath.Join(home, "svc")
	testutil.WriteFile(t, filepath.Join(project, configFile), content)
	claudeList(t, home, project)
	return home, project
}

// hooks returns "<hook_id> <kind> <host> <rev> <language> <version>" for each listed row.
func hooks(rows []map[string]string) []string {
	var out []string
	for _, r := range rows {
		if r["hook_id"] != "" {
			out = append(out, strings.Join([]string{r["hook_id"], r["repo_kind"], r["repo_host"],
				r["rev"], r["language"], r["language_version"]}, " "))
		}
	}
	sort.Strings(out)
	return out
}

func warnings(rows []map[string]string) []string {
	var out []string
	for _, r := range rows {
		if r["warning"] != "" {
			out = append(out, r["warning"])
		}
	}
	return out
}

const basicConfig = "repos:\n- repo: https://github.com/pre-commit/pre-commit-hooks\n  rev: v6.0.0\n" +
	"  hooks:\n  - id: check-yaml\n- repo: local\n  hooks:\n  - {id: lint, name: lint, entry: lint, language: system}\n"

// TestListsHooksFromARecordedProject: a recorded project's configuration is listed under the
// account that recorded it, with every column the table reports.
func TestListsHooksFromARecordedProject(t *testing.T) {
	home, project := projectWithConfig(t, basicConfig)
	rows := run(t, roster(map[string]string{"alice": home}), table.QueryContext{})
	want := []string{"check-yaml remote github.com v6.0.0  ", "lint local   system "}
	if got := hooks(rows); strings.Join(got, "|") != strings.Join(want, "|") {
		t.Fatalf("hooks = %q, want %q", got, want)
	}
	wantUID, _ := testutil.Account()
	for _, r := range rows {
		if r["project_path"] != project || r["user"] != "alice" || r["uid"] != wantUID ||
			r["scan_complete"] != "1" || r["warning"] != "" {
			t.Errorf("row = %v, want a complete row for alice in %s", r, project)
		}
	}
}

// TestAMalformedConfigurationListsNothing: a configuration pre-commit refuses is one warning row
// about the file, with its line, and no hooks.
func TestAMalformedConfigurationListsNothing(t *testing.T) {
	home, project := projectWithConfig(t, "repos:\n- repo: https://example.com/a\n  rev: 1.0\n  hooks: [{id: a}]\n")
	rows := run(t, roster(map[string]string{"alice": home}), table.QueryContext{})
	if got := hooks(rows); len(got) != 0 {
		t.Errorf("hooks = %v from a malformed configuration", got)
	}
	want := configFile + ": " + warnSentences[warnConfigMalformed] + " [line=3]"
	if got := warnings(rows); len(got) != 1 || got[0] != want || rows[0]["project_path"] != project {
		t.Errorf("warnings = %q, want %q", got, want)
	}
}

// TestANamedProjectIsReadAlone: a project_path constraint reads that project alone.
func TestANamedProjectIsReadAlone(t *testing.T) {
	home, project := projectWithConfig(t, basicConfig)
	other := filepath.Join(home, "other")
	testutil.WriteFile(t, filepath.Join(other, configFile), basicConfig)
	claudeList(t, home, project, other)
	rows := run(t, roster(map[string]string{"alice": home}), onPath(project))
	for _, r := range rows {
		if r["project_path"] != project {
			t.Errorf("row = %v, want only the named project's hooks", r)
		}
	}
	if len(hooks(rows)) != 2 {
		t.Errorf("hooks = %v, want the two in the named project", hooks(rows))
	}
}

// TestRosterFailures: no roster is one warning row and nothing listed.
func TestRosterFailures(t *testing.T) {
	rows := run(t, unreachable{}, table.QueryContext{})
	if len(rows) != 1 || rows[0]["warning"] != warnSentences[projectscan.WarnRosterUnreachable] {
		t.Errorf("rows = %v, want one roster_unreachable row", rows)
	}
}

// TestTheAccountAndPathColumnsAreIndexed: user and project_path reach the generator, and uid is
// not indexed.
func TestTheAccountAndPathColumnsAreIndexed(t *testing.T) {
	want := map[string]table.ColumnDefinition{
		"user":         table.TextColumn("user", table.IndexColumn(), table.OptimizedColumn()),
		"project_path": table.TextColumn("project_path", table.IndexColumn(), table.OptimizedColumn()),
		"uid":          table.BigIntColumn("uid", table.OptimizedColumn()),
	}
	found := 0
	for _, column := range PrecommitHooksColumns() {
		if expected, ok := want[column.Name]; ok {
			found++
			if column != expected {
				t.Errorf("%s column = %+v, want %+v", column.Name, column, expected)
			}
		}
	}
	if found != len(want) {
		t.Errorf("found %d of the user, project_path and uid columns, want %d", found, len(want))
	}
}

// TestEveryWarningHasASentence: every code in the catalog renders as its sentence, and every code
// this table reports is in it.
func TestEveryWarningHasASentence(t *testing.T) {
	for code, sentence := range warnSentences {
		if sentence == "" || !strings.HasPrefix(projectscan.Warning{Code: code}.Render(warnSentences), sentence) {
			t.Errorf("%s does not render as its sentence", code)
		}
		if strings.ContainsAny(sentence, "{}") || strings.Contains(sentence, "module") ||
			strings.Contains(sentence, "lock file") {
			t.Errorf("%s speaks of another table: %q", code, sentence)
		}
	}
	for _, code := range []warnCode{warnConfigMalformed, warnEntriesTruncated, warnEntriesDropped,
		warnValuesDropped, projectscan.WarnSourceLinkRefused, projectscan.WarnSourceTooLarge} {
		if warnSentences[code] == "" {
			t.Errorf("%s has no sentence", code)
		}
	}
}

// TestPublicationRules covers each column rule that publish applies.
func TestPublicationRules(t *testing.T) {
	home := filepath.Join(t.TempDir(), "alice")
	published := publish(row{Home: home, UserID: "not-an-id", Entry: hookEntry{Source: sourceConfig,
		HookID: "-x", RepoKind: "ftp", RepoHost: "UPPER.example.com", Rev: "a..b",
		Language: "cobol", LanguageVersion: "/usr/bin/python"}})
	for _, column := range []string{"user_id", "hook_id", "repo_kind", "repo_host", "rev",
		"language", "language_version"} {
		if published[column] != "" {
			t.Errorf("%s = %q, a value outside its form was reported", column, published[column])
		}
	}
	if got := publish(row{Home: home, ProjectPath: filepath.Join(home, "repo --token=opaque")})["project_path"]; got !=
		filepath.Join(home, "repo --token=[REDACTED]") {
		t.Errorf("project_path = %q, want the credential assignment redacted", got)
	}
	finding := projectscan.Warning{Code: warnConfigMalformed}
	if got := publish(row{SourceFile: configFile, Warning: finding})["warning"]; got !=
		configFile+": "+finding.Render(warnSentences) {
		t.Errorf("a finding about the configuration = %q, want the file prefix", got)
	}
}
