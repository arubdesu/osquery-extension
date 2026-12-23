package projectscan

import (
	"context"
	"path/filepath"
	"reflect"
	"strconv"
	"testing"

	"github.com/macadmins/osquery-extension/pkg/devclients"
	"github.com/macadmins/osquery-extension/pkg/fsscan"
	"github.com/macadmins/osquery-extension/pkg/testutil"
)

// TestProjectRowsFollowBuild: ProjectRows' rows come after Build's for each project, labeled with
// the project's root and the account, keep their own completeness, and a stop while they are read
// marks the project's rows incomplete, is reported, and leaves the next project unread.
func TestProjectRowsFollowBuild(t *testing.T) {
	home, project := fixtureHome(t, "one")
	second := filepath.Join(home, "zzz")
	testutil.WriteFile(t, filepath.Join(second, fixtureFile), "two")
	testutil.WriteFile(t, filepath.Join(home, ".claude.json"),
		`{"projects":{`+strconv.Quote(project)+`:{},`+strconv.Quote(second)+`:{}}}`)
	scan := fixtureScanner()
	var seen []string
	var interrupt func()
	scan.ProjectRows = func(scope ProjectScope, values [][]string) []Row[testEntry, struct{}] {
		seen = append(seen, scope.Project.Rel)
		if scope.Home != home || len(values) != 1 || len(values[0]) != 1 {
			t.Errorf("scope = %+v, values %q, want the home and Build's values", scope, values)
		}
		if interrupt != nil {
			interrupt()
		}
		if !scope.Continue() {
			return nil
		}
		return []Row[testEntry, struct{}]{{Entry: testEntry{Name: "env-" + scope.Project.Rel},
			ScanComplete: true}}
	}
	roster := fixtureRoster(map[string]string{"alice": home})
	found := scan.DiscoverAll(context.Background(), roster, nil, nil)
	if len(found) != 4 || found[1].Entry.Name != "env-svc" || found[1].ProjectPath != project ||
		found[1].User != "alice" || found[1].Home != home || !found[1].ScanComplete ||
		found[3].Entry.Name != "env-zzz" {
		t.Errorf("rows = %+v, want each project's Build row, then its ProjectRows row", found)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	seen, interrupt = nil, cancel
	unwrapped := scan.Parse
	var parsed []string
	scan.Parse = func(name string, data []byte) Parsed[[]string] {
		parsed = append(parsed, string(data))
		return unwrapped(name, data)
	}
	found = scan.DiscoverAll(ctx, roster, nil, nil)
	scan.Parse = unwrapped
	// The cancellation is noted before the project's rows, so the Build row is found by name.
	cancelledBuild := false
	for _, r := range found {
		cancelledBuild = cancelledBuild || (r.Entry.Name == "one" && !r.ScanComplete)
	}
	if codes := rowWarnings(found); len(found) != 2 || !cancelledBuild ||
		!reflect.DeepEqual(codes, []Code{WarnCancelledInHome}) || len(seen) != 1 ||
		!reflect.DeepEqual(parsed, []string{"one"}) {
		t.Errorf("cancelled in ProjectRows: rows = %+v, projects %q, files parsed %q, want the "+
			"first project's row incomplete, %s, and the second unread", found, seen, parsed,
			WarnCancelledInHome)
	}
}

// TestProjectRowsGetsExpandedValues: with Expand set, ProjectRows gets the values Expand returned,
// which Build got.
func TestProjectRowsGetsExpandedValues(t *testing.T) {
	home, _ := fixtureHome(t, "one")
	scan := fixtureScanner()
	scan.Expand = func(_ ProjectScope, values [][]string) [][]string {
		return [][]string{append(append([]string(nil), values[0]...), "expanded")}
	}
	var got [][]string
	scan.ProjectRows = func(_ ProjectScope, values [][]string) []Row[testEntry, struct{}] {
		got = values
		return nil
	}
	found := scan.DiscoverAll(context.Background(), fixtureRoster(map[string]string{"alice": home}),
		nil, nil)
	if want := [][]string{{"one", "expanded"}}; !reflect.DeepEqual(got, want) || len(found) != 2 {
		t.Errorf("ProjectRows got %q, rows %+v, want %q and Build's two rows", got, found, want)
	}
}

// TestAnIncompleteProjectRowsDiagnosticMarksItsFile: with CompletePerSource, a diagnostic row
// ProjectRows returns with Incomplete and a SourceFile marks every listed row of that
// file incomplete, Build's and ProjectRows', and leaves the rows of other files as they were.
func TestAnIncompleteProjectRowsDiagnosticMarksItsFile(t *testing.T) {
	home, project := fixtureHome(t, "a b")
	scan := fixtureScanner()
	scan.CompletePerSource = true
	scan.Build = func(_ devclients.Project, values [][]string) []Row[testEntry, struct{}] {
		return []Row[testEntry, struct{}]{
			{Entry: testEntry{Name: values[0][0]}, SourceFile: fixtureFile},
			{Entry: testEntry{Name: values[0][1]}},
		}
	}
	scan.ProjectRows = func(ProjectScope, [][]string) []Row[testEntry, struct{}] {
		return []Row[testEntry, struct{}]{
			{Entry: testEntry{Name: "below same"}, SourceFile: fixtureFile, ScanComplete: true},
			{Entry: testEntry{Name: "below own"}, SourceFile: "vendor/gems", ScanComplete: true},
			{SourceFile: fixtureFile, Incomplete: true, Warning: Warning{Code: "fixture_bad_line"}},
			{SourceFile: "vendor/gems", Incomplete: true, Warning: Warning{Code: "fixture_bad_line"}},
			{Entry: testEntry{Name: "below"}, ScanComplete: true},
			{Entry: testEntry{Name: "below other"}, SourceFile: "other", ScanComplete: true},
			{Entry: testEntry{Name: "partial"}, ScanComplete: true, Incomplete: true},
		}
	}
	rows := scan.DiscoverAll(context.Background(), fixtureRoster(map[string]string{"alice": home}),
		nil, nil)
	complete := map[string]bool{}
	for _, r := range rows {
		if r.ProjectPath == project && r.Entry.Listed() {
			complete[r.Entry.Name] = r.ScanComplete
		}
	}
	want := map[string]bool{"a": false, "b": true, "below same": false, "below own": false,
		"below": true, "below other": true, "partial": false}
	if !reflect.DeepEqual(complete, want) {
		t.Errorf("complete = %v, want %v", complete, want)
	}
}

// TestAnIncompleteProjectRowsDiagnosticMarksTheProject: without CompletePerSource, a diagnostic
// row ProjectRows returns with Incomplete marks every listed row of the project incomplete,
// Build's and its own, including a row with no SourceFile and with a diagnostic that names none.
func TestAnIncompleteProjectRowsDiagnosticMarksTheProject(t *testing.T) {
	for _, source := range []string{fixtureFile, ""} {
		home, project := fixtureHome(t, "a b")
		scan := fixtureScanner()
		scan.Build = func(_ devclients.Project, values [][]string) []Row[testEntry, struct{}] {
			return []Row[testEntry, struct{}]{
				{Entry: testEntry{Name: values[0][0]}, SourceFile: fixtureFile},
				{Entry: testEntry{Name: values[0][1]}},
			}
		}
		scan.ProjectRows = func(ProjectScope, [][]string) []Row[testEntry, struct{}] {
			return []Row[testEntry, struct{}]{
				{Entry: testEntry{Name: "below"}, ScanComplete: true},
				{SourceFile: source, Incomplete: true, Warning: Warning{Code: "fixture_bad_line"}},
			}
		}
		rows := scan.DiscoverAll(context.Background(),
			fixtureRoster(map[string]string{"alice": home}), nil, nil)
		complete := map[string]bool{}
		for _, r := range rows {
			if r.ProjectPath == project && r.Entry.Listed() {
				complete[r.Entry.Name] = r.ScanComplete
			}
		}
		want := map[string]bool{"a": false, "b": false, "below": false}
		if !reflect.DeepEqual(complete, want) {
			t.Errorf("diagnostic SourceFile %q: complete = %v, want %v", source, complete, want)
		}
	}
}

// TestAStopThatSkipsProjectRowsMarksTheProjectIncomplete: a stop for the time budget or a
// cancellation before ProjectRows runs, here at the check before Observe, marks the project's
// rows incomplete, as ProjectRows' reads were not made.
func TestAStopThatSkipsProjectRowsMarksTheProjectIncomplete(t *testing.T) {
	home, project := fixtureHome(t, "a")
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	scan := fixtureScanner()
	parse := scan.Parse
	scan.Parse = func(file string, data []byte) Parsed[[]string] {
		cancel()
		return parse(file, data)
	}
	scan.Observe = func(string, fsscan.ErrClass, string) bool { return false }
	scan.ObserveCode = "fixture_observed"
	ran := false
	scan.ProjectRows = func(ProjectScope, [][]string) []Row[testEntry, struct{}] {
		ran = true
		return nil
	}
	rows := scan.DiscoverAll(ctx, fixtureRoster(map[string]string{"alice": home}), nil, nil)
	listed := 0
	for _, r := range rows {
		if r.ProjectPath == project && r.Entry.Listed() {
			listed++
			if r.ScanComplete {
				t.Errorf("row %+v is complete after a stop skipped ProjectRows", r)
			}
		}
	}
	if codes := rowWarnings(rows); ran || listed == 0 ||
		!reflect.DeepEqual(codes, []Code{WarnCancelledInHome}) {
		t.Errorf("ProjectRows ran %v, rows %+v, want Build's rows, %s and no ProjectRows", ran,
			rows, WarnCancelledInHome)
	}
}

// TestAStopDuringTheLastParseSkipsProjectRows: a cancellation during the last file's Parse, with
// no Nearest, Stat or Observe check after it, is found before ProjectRows runs, so a ProjectRows
// that would read nothing is not run, the cancellation is reported once, and Build's rows are
// incomplete.
func TestAStopDuringTheLastParseSkipsProjectRows(t *testing.T) {
	home, project := fixtureHome(t, "a")
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	scan := fixtureScanner()
	parse := scan.Parse
	scan.Parse = func(file string, data []byte) Parsed[[]string] {
		cancel()
		return parse(file, data)
	}
	ran := false
	scan.ProjectRows = func(ProjectScope, [][]string) []Row[testEntry, struct{}] {
		ran = true
		return nil
	}
	rows := scan.DiscoverAll(ctx, fixtureRoster(map[string]string{"alice": home}), nil, nil)
	listed := 0
	for _, r := range rows {
		if r.ProjectPath == project && r.Entry.Listed() {
			listed++
			if r.ScanComplete {
				t.Errorf("row %+v is complete after a stop before ProjectRows", r)
			}
		}
	}
	if codes := rowWarnings(rows); ran || listed == 0 ||
		!reflect.DeepEqual(codes, []Code{WarnCancelledInHome}) {
		t.Errorf("ProjectRows ran %v, rows %+v, want Build's rows, one %s and no ProjectRows", ran,
			rows, WarnCancelledInHome)
	}
}

// TestProjectRowsCountAgainstTheCaps: ProjectRows' rows count against the output caps with
// Build's, so a cap they reach keeps what fits, marks the kept rows incomplete and is reported.
func TestProjectRowsCountAgainstTheCaps(t *testing.T) {
	home, _ := fixtureHome(t, "one")
	scan := fixtureScanner()
	scan.ProjectRows = func(ProjectScope, [][]string) []Row[testEntry, struct{}] {
		return []Row[testEntry, struct{}]{{Entry: testEntry{Name: "below"}, ScanComplete: true}}
	}
	found := scan.DiscoverWithin(context.Background(),
		fixtureRoster(map[string]string{"alice": home}), nil, nil, Limits{Rows: 1, Bytes: 1 << 20})
	var names []string
	for _, r := range found {
		if r.Entry.Listed() {
			names = append(names, r.Entry.Name)
			if r.ScanComplete {
				t.Errorf("row %+v is complete in a project the cap cut", r)
			}
		}
	}
	if codes := rowWarnings(found); !reflect.DeepEqual(names, []string{"one"}) ||
		!reflect.DeepEqual(codes, []Code{WarnRowLimitInHome}) {
		t.Errorf("rows = %+v, want Build's row and %s", found, WarnRowLimitInHome)
	}
}

// TestAScannerWithOnlyProjectRowsNeedsNoBuild: a Scanner with no Files, Parse or Build that lists
// a project's rows only through ProjectRows lists them, complete, rather than calling a nil Build.
func TestAScannerWithOnlyProjectRowsNeedsNoBuild(t *testing.T) {
	home, project := fixtureHome(t, "one")
	scan := fixtureScanner()
	scan.Files, scan.Parse, scan.Build = nil, nil, nil
	scan.ProjectRows = func(ProjectScope, [][]string) []Row[testEntry, struct{}] {
		return []Row[testEntry, struct{}]{{Entry: testEntry{Name: "env"}, ScanComplete: true}}
	}
	found := scan.DiscoverAll(context.Background(), fixtureRoster(map[string]string{"alice": home}),
		nil, nil)
	if len(found) != 1 || found[0].Entry.Name != "env" || found[0].ProjectPath != project ||
		!found[0].ScanComplete {
		t.Errorf("rows = %+v, want ProjectRows' one complete row", found)
	}
}

// TestAFindingAboutAProjectFileMarksProjectRowsRows: without CompletePerSource, a finding about
// one of the files Files names marks ProjectRows' listed rows incomplete, as it does Build's. With
// CompletePerSource, ProjectRows' rows keep their own completeness.
func TestAFindingAboutAProjectFileMarksProjectRowsRows(t *testing.T) {
	for _, perSource := range []bool{false, true} {
		home, project := fixtureHome(t, "a bad")
		scan := fixtureScanner()
		scan.CompletePerSource = perSource
		scan.ProjectRows = func(ProjectScope, [][]string) []Row[testEntry, struct{}] {
			return []Row[testEntry, struct{}]{{Entry: testEntry{Name: "below"}, ScanComplete: true}}
		}
		rows := scan.DiscoverAll(context.Background(),
			fixtureRoster(map[string]string{"alice": home}), nil, nil)
		complete := map[string]bool{}
		for _, r := range rows {
			if r.ProjectPath == project && r.Entry.Listed() {
				complete[r.Entry.Name] = r.ScanComplete
			}
		}
		want := map[string]bool{"a": false, "below": perSource}
		if codes := rowWarnings(rows); !reflect.DeepEqual(complete, want) ||
			!reflect.DeepEqual(codes, []Code{"fixture_bad_line"}) {
			t.Errorf("CompletePerSource %v: complete = %v, warnings %v, want %v and one "+
				"fixture_bad_line", perSource, complete, codes, want)
		}
	}
}

// TestAStopDuringProjectRowsLastReadMarksTheProjectIncomplete: a cancellation during ProjectRows'
// last read, with no Continue after it, is found once ProjectRows returns: every row of the
// project is incomplete, the stop is reported once, and the next project is unread.
func TestAStopDuringProjectRowsLastReadMarksTheProjectIncomplete(t *testing.T) {
	home, project := fixtureHome(t, "root")
	second := filepath.Join(home, "zzz")
	testutil.WriteFile(t, filepath.Join(second, fixtureFile), "two")
	testutil.WriteFile(t, filepath.Join(home, ".claude.json"),
		`{"projects":{`+strconv.Quote(project)+`:{},`+strconv.Quote(second)+`:{}}}`)
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	scan := fixtureScanner()
	var seen []string
	scan.ProjectRows = func(scope ProjectScope, _ [][]string) []Row[testEntry, struct{}] {
		seen = append(seen, scope.Project.Rel)
		if !scope.Continue() {
			return nil
		}
		// The query is cancelled while the last read, which Continue allowed, is made.
		cancel()
		return []Row[testEntry, struct{}]{{Entry: testEntry{Name: "below"}, ScanComplete: true}}
	}
	found := scan.DiscoverAll(ctx, fixtureRoster(map[string]string{"alice": home}), nil, nil)
	var names []string
	for _, r := range found {
		if r.Entry.Listed() {
			names = append(names, r.Entry.Name)
			if r.ScanComplete {
				t.Errorf("row %+v is complete after a stop during ProjectRows' last read", r)
			}
		}
	}
	if codes := rowWarnings(found); len(seen) != 1 ||
		!reflect.DeepEqual(names, []string{"root", "below"}) ||
		!reflect.DeepEqual(codes, []Code{WarnCancelledInHome}) {
		t.Errorf("rows = %+v, ProjectRows called for %q, want both rows incomplete, one %s, and "+
			"the second project unread", found, seen, WarnCancelledInHome)
	}
}
