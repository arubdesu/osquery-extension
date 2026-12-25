package precommit_hooks

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"testing"

	"github.com/osquery/osquery-go/plugin/table"

	"github.com/macadmins/osquery-extension/pkg/devclients"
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

// hooks returns "<source> <hook_id> <kind> <host> <rev> <commit> <language> <version>" for each
// listed row.
func hooks(rows []map[string]string) []string {
	var out []string
	for _, r := range rows {
		if r["source"] != "" {
			out = append(out, strings.Join([]string{r["source"], r["hook_id"], r["repo_kind"],
				r["repo_host"], r["rev"], r["commit_id"], r["language"], r["language_version"]}, " "))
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
	want := []string{"config check-yaml remote github.com v6.0.0   ",
		"config lint local    system "}
	if got := hooks(rows); strings.Join(got, "|") != strings.Join(want, "|") {
		t.Fatalf("hooks = %q, want %q", got, want)
	}
	wantUID, _ := testutil.Account()
	for _, r := range rows {
		if r["project_path"] != project || r["user"] != "alice" || r["uid"] != wantUID ||
			r["scan_complete"] != "1" || r["warning"] != "" || r["cache_path"] != "" {
			t.Errorf("row = %v, want a complete row for alice in %s", r, project)
		}
	}
}

// TestAtRepositoryRoot: a configuration row says whether the project's folder has an entry named
// .git, whatever its type and with a link not followed. A cache row and a warning row have no
// value.
func TestAtRepositoryRoot(t *testing.T) {
	link := func(target string) func(*testing.T, string) {
		return func(t *testing.T, path string) {
			if err := os.Symlink(target, path); err != nil {
				t.Skipf("no symbolic link: %v", err)
			}
		}
	}
	for name, testCase := range map[string]struct {
		create func(t *testing.T, path string)
		want   string
	}{
		"none": {nil, "0"},
		"folder": {func(t *testing.T, path string) {
			if err := os.Mkdir(path, 0o755); err != nil {
				t.Fatal(err)
			}
		}, "1"},
		"folder nobody may open": {func(t *testing.T, path string) {
			if err := os.Mkdir(path, 0); err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = os.Chmod(path, 0o755) })
		}, "1"},
		"file": {func(t *testing.T, path string) {
			testutil.WriteFile(t, path, "gitdir: ../main/.git/worktrees/svc\n")
		}, "1"},
		"link to a folder": {link("."), "1"},
		"dangling link":    {link("absent"), "1"},
	} {
		t.Run(name, func(t *testing.T) {
			home, project := projectWithConfig(t, basicConfig+"- repo: https://example.com/b\n  rev: ''\n  hooks: [{id: b}]\n")
			writeClone(t, home, "repoabcdefgh", shallowFetchHead, commitA+"\n", "py_env-python3")
			if testCase.create != nil {
				testCase.create(t, filepath.Join(project, ".git"))
			}
			listed := map[string]int{}
			for _, r := range run(t, roster(map[string]string{"alice": home}), table.QueryContext{}) {
				listed[r["source"]]++
				want := ""
				if r["source"] == sourceConfig {
					want = testCase.want
				}
				if got, ok := r["at_repository_root"]; !ok || got != want {
					t.Errorf("at_repository_root = %q, want %q in %v", got, want, r)
				}
			}
			if listed[sourceConfig] != 2 || listed[sourceCache] != 1 || listed[""] == 0 {
				t.Errorf("rows by source = %v, want two hooks, one clone and a warning", listed)
			}
		})
	}
}

// TestAnUndecidedRepositoryRootIsReported: when .git cannot be looked for, the hooks are listed
// without at_repository_root and incomplete, with one warning row that has the reason.
func TestAnUndecidedRepositoryRootIsReported(t *testing.T) {
	file := configResult{Entries: make([]hookEntry, 2), RootFailure: fsscan.ClassDenied}
	rows := buildRows(devclients.Project{}, []configResult{file})
	if len(rows) != 3 {
		t.Fatalf("rows = %+v, want two hooks and a warning", rows)
	}
	for _, r := range rows[:2] {
		if r.Project.AtRepositoryRoot != "" || !r.Incomplete {
			t.Errorf("row = %+v, want no at_repository_root and incomplete", r)
		}
	}
	if got := rows[2].Warning; got.Code != warnRootUndecided || got.Class != fsscan.ClassDenied {
		t.Errorf("warning = %+v, want %s, denied", got, warnRootUndecided)
	}
	// A folder that can be listed and not searched.
	home, project := projectWithConfig(t, basicConfig)
	if err := os.Chmod(project, 0o400); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(project, 0o755) })
	if _, err := os.Stat(filepath.Join(project, configFile)); err == nil {
		t.Skip("this account can search a folder with no permission to")
	}
	if got, class := atRepositoryRoot(home, filepath.Base(project)); got != "" || class != fsscan.ClassDenied {
		t.Errorf("atRepositoryRoot = %q, %q, want no value and denied", got, class)
	}
}

// TestALinkedProjectFolderDoesNotDecideTheRepositoryRoot: a project's folder replaced by a link after
// its configuration was read is refused before .git is looked for, so the refusal says nothing
// about .git.
func TestALinkedProjectFolderDoesNotDecideTheRepositoryRoot(t *testing.T) {
	home, project := projectWithConfig(t, basicConfig)
	moved := project + "-moved"
	if err := os.Rename(project, moved); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(moved, project); err != nil {
		t.Skipf("no symbolic link: %v", err)
	}
	if got, class := atRepositoryRoot(home, filepath.Base(project)); got != "" || class != fsscan.ClassRefusedPath {
		t.Errorf("atRepositoryRoot = %q, %q, want no value and %q", got, class, fsscan.ClassRefusedPath)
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

// TestMergeOrderIsReported: a hook whose language depends on PyYAML's merge order is listed
// without it, incomplete, with a warning row that counts it, and a file one PyYAML version
// refuses because of that order lists nothing and has one warning row.
func TestMergeOrderIsReported(t *testing.T) {
	home, _ := projectWithConfig(t, "repos:\n- repo: https://example.com/a\n  rev: v1\n"+
		"  hooks:\n  - id: a\n    <<: [{language: python}, {language: node}]\n")
	rows := run(t, roster(map[string]string{"alice": home}), table.QueryContext{})
	want := []string{"config a remote example.com v1   "}
	if got := hooks(rows); strings.Join(got, "|") != strings.Join(want, "|") {
		t.Errorf("hooks = %q, want %q", got, want)
	}
	warning := configFile + ": " + warnSentences[warnMergeOrder] + " [count=1]"
	if got := warnings(rows); len(got) != 1 || got[0] != warning {
		t.Errorf("warnings = %q, want %q", got, warning)
	}
	for _, r := range rows {
		if r["scan_complete"] != "0" {
			t.Errorf("row = %v, want scan_complete 0", r)
		}
	}
	home, _ = projectWithConfig(t, "repos:\n- repo: https://example.com/a\n  rev: v1\n"+
		"  hooks:\n  - id: a\n    <<: [{language: python}, {language: cobol}]\n")
	rows = run(t, roster(map[string]string{"alice": home}), table.QueryContext{})
	warning = configFile + ": " + warnSentences[warnMergeOrder]
	if got := warnings(rows); len(hooks(rows)) != 0 || len(got) != 1 || got[0] != warning {
		t.Errorf("hooks = %q, warnings = %q, want no hooks and %q", hooks(rows), got, warning)
	}
}

// TestANamedProjectIsReadAlone: a project_path constraint reads that project and not the cache.
func TestANamedProjectIsReadAlone(t *testing.T) {
	home, project := projectWithConfig(t, basicConfig)
	writeClone(t, home, "repoabcdefgh", shallowFetchHead, commitA+"\n", "py_env-python3")
	rows := run(t, roster(map[string]string{"alice": home}), onPath(project))
	for _, r := range rows {
		if r["source"] != sourceConfig || r["project_path"] != project {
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

// TestEveryColumnDeclaresHowOsqueryUsesIt: user and project_path, the constraints the scan narrows
// by, are indexed only, and every other column is optimized only (see PrecommitHooksColumns), so a
// column added with neither option or with both fails here.
func TestEveryColumnDeclaresHowOsqueryUsesIt(t *testing.T) {
	narrowing := map[string]bool{"user": true, "project_path": true}
	found := 0
	for _, column := range PrecommitHooksColumns() {
		want := table.NewColumn(column.Name, column.Type, table.OptimizedColumn())
		if narrowing[column.Name] {
			found++
			want = table.NewColumn(column.Name, column.Type, table.IndexColumn())
		}
		if column != want {
			t.Errorf("%s column = %+v, want %+v", column.Name, column, want)
		}
	}
	if found != len(narrowing) {
		t.Errorf("found %d of the user and project_path columns, want %d", found, len(narrowing))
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
		warnValuesDropped, warnMergeOrder, warnUnreadableYAML, warnRootUndecided,
		warnCacheUnreadable, warnCacheLinks, warnCacheTruncated,
		warnCloneUnreadable, warnCloneIncomplete, warnGitFileMissing, warnGitFileUnreadable,
		warnGitFileMalformed, warnGitReftable,
		projectscan.WarnSourceLinkRefused, projectscan.WarnSourceTooLarge} {
		if warnSentences[code] == "" {
			t.Errorf("%s has no sentence", code)
		}
	}
}

// TestTheReadmeGivesEachSentence: each row of the README's warning tables has the sentence its
// code renders as, because the README tells admins to match on it. Round 27: the README said a
// nesting stop "nests deeper" and the sentence still named only aliases and merge keys.
func TestTheReadmeGivesEachSentence(t *testing.T) {
	readme, err := os.ReadFile("README.md")
	if err != nil {
		t.Fatal(err)
	}
	seen := map[warnCode]bool{}
	for _, line := range strings.Split(string(readme), "\n") {
		cells := strings.Split(line, " | ")
		if len(cells) < 3 || !strings.HasPrefix(cells[0], "| `") {
			continue
		}
		code := warnCode(strings.Trim(cells[0], "| `"))
		sentence, ok := warnSentences[code]
		if !ok {
			continue
		}
		seen[code] = true
		if cells[1] != sentence {
			t.Errorf("%s: README gives %q, the warning column renders %q", code, cells[1], sentence)
		}
	}
	for _, code := range []warnCode{warnConfigMalformed, warnEntriesTruncated, warnEntriesDropped,
		warnValuesDropped, warnMergeOrder, warnByteOrderMark, warnUnreadableYAML, warnRootUndecided,
		warnCacheUnreadable, warnCacheLinks, warnCacheTruncated, warnCloneUnreadable,
		warnCloneIncomplete, warnGitFileMissing, warnGitFileUnreadable, warnGitFileMalformed,
		warnGitReftable} {
		if !seen[code] {
			t.Errorf("%s has no row in the README", code)
		}
	}
}

// TestPublicationRules covers each column rule that publish applies.
func TestPublicationRules(t *testing.T) {
	home := filepath.Join(t.TempDir(), "alice")
	published := publish(row{Home: home, UserID: "not-an-id", Entry: hookEntry{Source: "other",
		HookID: "-x", RepoKind: "ftp", RepoHost: "UPPER.example.com", Rev: "a..b", Commit: "abc",
		Language: "cobol", LanguageVersion: "/usr/bin/python", CachePath: filepath.Join(home, "x")},
		Project: projectInfo{AtRepositoryRoot: "2"}})
	for _, column := range []string{"user_id", "source", "hook_id", "repo_kind", "repo_host", "rev",
		"commit_id", "language", "language_version", "cache_path", "at_repository_root"} {
		if published[column] != "" {
			t.Errorf("%s = %q, a value outside its form was reported", column, published[column])
		}
	}
	// The host grammar refuses a port with a leading zero when the location is read, and again
	// when the row is reported.
	for host, want := range map[string]string{"example.com:022": "", "example.com:22": "example.com:22"} {
		if got := publish(row{Home: home, Entry: hookEntry{RepoHost: host}})["repo_host"]; got != want {
			t.Errorf("repo_host %q was reported as %q, want %q", host, got, want)
		}
	}
	clone := filepath.Join(home, ".cache", "pre-commit", "repoabcdefgh")
	if got := publish(row{Home: home, Entry: hookEntry{CachePath: clone}})["cache_path"]; got != clone {
		t.Errorf("cache_path = %q, want %q", got, clone)
	}
	outside := filepath.Join(filepath.Dir(home), "bob", ".cache", "pre-commit", "repoabcdefgh")
	if got := publish(row{Home: home, Entry: hookEntry{CachePath: outside}})["cache_path"]; got != "" {
		t.Errorf("a clone outside the home was reported as %q", got)
	}
	finding := projectscan.Warning{Code: warnGitFileMalformed}
	if got := publish(row{SourceFile: fetchHeadFile, Warning: finding})["warning"]; got !=
		fetchHeadFile+": "+finding.Render(warnSentences) {
		t.Errorf("a finding about FETCH_HEAD = %q, want the file prefix", got)
	}
}
