package projectscan

import (
	"context"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strconv"
	"testing"

	"github.com/macadmins/osquery-extension/pkg/devclients"
	"github.com/macadmins/osquery-extension/pkg/fsscan"
	"github.com/macadmins/osquery-extension/pkg/testutil"
)

// expandScanner is fixtureScanner with an Expand hook that reads the file each marker line names,
// relative to the project root, and appends its contents to the values Build gets.
func expandScanner(scopes *[]ProjectScope) Scanner[testEntry, struct{}, []string] {
	scan := fixtureScanner()
	scan.Expand = func(scope ProjectScope, values [][]string) [][]string {
		*scopes = append(*scopes, scope)
		var names []string
		for _, name := range values[0] {
			if !scope.Continue() {
				break
			}
			data, err := os.ReadFile(filepath.Join(scope.Home, scope.Project.Rel, name))
			if err == nil {
				names = append(names, name+"="+string(data))
			}
		}
		return [][]string{names}
	}
	return scan
}

// TestExpandReplacesBuildsValues: Build gets the values Expand returns, and Expand gets the
// project's scope: the home, the owner, the home's storage and the recorded project.
func TestExpandReplacesBuildsValues(t *testing.T) {
	home, project := fixtureHome(t, "member.txt")
	testutil.WriteFile(t, filepath.Join(project, "member.txt"), "widget")
	var scopes []ProjectScope
	found := expandScanner(&scopes).DiscoverAll(context.Background(),
		fixtureRoster(map[string]string{"alice": home}), nil, nil)
	if len(found) != 1 || found[0].Entry.Name != "member.txt=widget" || !found[0].ScanComplete ||
		found[0].ProjectPath != project {
		t.Errorf("rows = %+v, want one complete row from the expanded values", found)
	}
	// The roster's account ID is the uid on POSIX and the SID on Windows.
	uid, sid := testutil.Account()
	wantOwner := uid
	if runtime.GOOS == "windows" {
		wantOwner = sid
	}
	if len(scopes) != 1 || scopes[0].Home != home || scopes[0].Owner != wantOwner ||
		scopes[0].Storage != fsscan.ClassNone || scopes[0].Project.Rel != "svc" ||
		scopes[0].Project.Abs != project {
		t.Errorf("scopes = %+v, want one for svc in %s", scopes, home)
	}
}

// TestAStopInExpandMarksTheProjectIncomplete: a cancellation while Expand reads is noted, marks
// the project's rows incomplete and leaves the next project unread.
func TestAStopInExpandMarksTheProjectIncomplete(t *testing.T) {
	home, project := fixtureHome(t, "a.txt b.txt")
	testutil.WriteFile(t, filepath.Join(project, "a.txt"), "one")
	testutil.WriteFile(t, filepath.Join(project, "b.txt"), "two")
	second := filepath.Join(home, "zzz")
	testutil.WriteFile(t, filepath.Join(second, fixtureFile), "c.txt")
	testutil.WriteFile(t, filepath.Join(home, ".claude.json"),
		`{"projects":{`+strconv.Quote(project)+`:{},`+strconv.Quote(second)+`:{}}}`)
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	var scopes []ProjectScope
	scan := expandScanner(&scopes)
	expand := scan.Expand
	scan.Expand = func(scope ProjectScope, values [][]string) [][]string {
		reads := 0
		counted := scope
		counted.Continue = func() bool {
			// The first read is made, and the query is cancelled before the second.
			if reads == 1 {
				cancel()
			}
			reads++
			return scope.Continue()
		}
		return expand(counted, values)
	}
	found := scan.DiscoverAll(ctx, fixtureRoster(map[string]string{"alice": home}), nil, nil)
	var names []string
	for _, r := range found {
		if r.Entry.Listed() {
			names = append(names, r.Entry.Name)
			if r.ScanComplete {
				t.Errorf("row %+v is complete after a stop in Expand", r)
			}
		}
	}
	if codes := rowWarnings(found); len(scopes) != 1 ||
		!reflect.DeepEqual(names, []string{"a.txt=one"}) ||
		!reflect.DeepEqual(codes, []Code{WarnCancelledInHome}) {
		t.Errorf("rows = %+v, Expand called %d times, want the first read's row incomplete, %s, "+
			"and the second project unread", found, len(scopes), WarnCancelledInHome)
	}
}

// TestAStopThatSkipsExpandMarksTheProjectIncomplete: a stop for the time budget or a cancellation
// before Expand runs, here at the check before Observe, leaves Expand uncalled and marks the
// project's rows incomplete, as Expand's reads were not made.
func TestAStopThatSkipsExpandMarksTheProjectIncomplete(t *testing.T) {
	home, project := fixtureHome(t, "member.txt")
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	var scopes []ProjectScope
	scan := expandScanner(&scopes)
	parse := scan.Parse
	scan.Parse = func(file string, data []byte) Parsed[[]string] {
		cancel()
		return parse(file, data)
	}
	scan.Observe = func(string, fsscan.ErrClass, string) bool { return false }
	scan.ObserveCode = "fixture_observed"
	var built [][]string
	build := scan.Build
	scan.Build = func(project devclients.Project, values [][]string) []Row[testEntry, struct{}] {
		built = values
		return build(project, values)
	}
	found := scan.DiscoverAll(ctx, fixtureRoster(map[string]string{"alice": home}), nil, nil)
	listed := 0
	for _, r := range found {
		if r.ProjectPath == project && r.Entry.Listed() {
			listed++
			if r.ScanComplete {
				t.Errorf("row %+v is complete after a stop skipped Expand", r)
			}
		}
	}
	if codes := rowWarnings(found); len(scopes) != 0 || listed != 1 ||
		!reflect.DeepEqual(built, [][]string{{"member.txt"}}) ||
		!reflect.DeepEqual(codes, []Code{WarnCancelledInHome}) {
		t.Errorf("rows = %+v, Expand called %d times, Build got %q, want Build's row from the "+
			"unexpanded values, incomplete, and %s", found, len(scopes), built, WarnCancelledInHome)
	}
}

// TestAStopDuringExpandsLastReadMarksTheProjectIncomplete: a cancellation while Expand makes its
// last read, with no Continue after it and no ProjectRows, is found once Expand returns: the
// project's rows are incomplete, the stop is reported once, and the next project is unread.
func TestAStopDuringExpandsLastReadMarksTheProjectIncomplete(t *testing.T) {
	home, project := fixtureHome(t, "a.txt")
	testutil.WriteFile(t, filepath.Join(project, "a.txt"), "one")
	second := filepath.Join(home, "zzz")
	testutil.WriteFile(t, filepath.Join(second, fixtureFile), "c.txt")
	testutil.WriteFile(t, filepath.Join(home, ".claude.json"),
		`{"projects":{`+strconv.Quote(project)+`:{},`+strconv.Quote(second)+`:{}}}`)
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	var scopes []ProjectScope
	scan := expandScanner(&scopes)
	expand := scan.Expand
	scan.Expand = func(scope ProjectScope, values [][]string) [][]string {
		read := expand(scope, values)
		// The query is cancelled while the last read, which Continue allowed, is made.
		cancel()
		return read
	}
	found := scan.DiscoverAll(ctx, fixtureRoster(map[string]string{"alice": home}), nil, nil)
	var names []string
	for _, r := range found {
		if r.Entry.Listed() {
			names = append(names, r.Entry.Name)
			if r.ScanComplete {
				t.Errorf("row %+v is complete after a stop during Expand's last read", r)
			}
		}
	}
	if codes := rowWarnings(found); len(scopes) != 1 ||
		!reflect.DeepEqual(names, []string{"a.txt=one"}) ||
		!reflect.DeepEqual(codes, []Code{WarnCancelledInHome}) {
		t.Errorf("rows = %+v, Expand called %d times, want the row incomplete, one %s, and the "+
			"second project unread", found, len(scopes), WarnCancelledInHome)
	}
}
