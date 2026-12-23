package projectscan

import (
	"context"
	"path/filepath"
	"reflect"
	"slices"
	"strconv"
	"testing"
	"testing/synctest"
	"time"

	"github.com/macadmins/osquery-extension/pkg/devclients"
	"github.com/macadmins/osquery-extension/pkg/fsscan"
	"github.com/macadmins/osquery-extension/pkg/testutil"
)

// The steps of one project, in the order the scan runs them, then the home's and the query's.
const (
	stepFiles       = "Files"
	stepNearest     = "Nearest"
	stepStat        = "Stat"
	stepObserve     = "Observe"
	stepExpand      = "Expand"
	stepBuild       = "Build"
	stepProjectRows = "ProjectRows"
	stepHomeRows    = "HomeRows"
	stepSharedRows  = "SharedRows"
)

// TestAStopDuringAStepsLastRead: a cancellation, or the time budget running out, during the last
// read of each step of a project, with no check inside the step after it, starts no later hook,
// or for HomeRows gives it no read.
// The rows already read are listed, incomplete when the step is a hook whose reads the rows depend
// on or a later Nearest, Stat, Expand or ProjectRows was skipped, and complete when every read
// they depend on was made. The stop is reported once when it marked the rows, skipped a hook or
// left another project unread, and the project after it is not read.
func TestAStopDuringAStepsLastRead(t *testing.T) {
	const nearestFile, statFile = "settings.txt", "stat.txt"
	for _, test := range []struct {
		// during is the step the stop comes in, after a later hook that is set, if any, and
		// before an earlier one that finished its reads.
		during, after, before string
		complete              bool
		// silent is set when nothing was left unread, so a home with no other project has no
		// stop row.
		silent bool
		// shared is set when only SharedRows was left uncalled, so a home with no other project
		// has the stop reported as one before the shared directory.
		shared bool
	}{
		{during: stepFiles, complete: true, silent: true},
		{during: stepFiles, after: stepNearest},
		{during: stepFiles, after: stepStat},
		{during: stepFiles, after: stepObserve, complete: true},
		{during: stepFiles, after: stepExpand},
		{during: stepFiles, after: stepProjectRows},
		{during: stepNearest},
		{during: stepNearest, after: stepStat},
		{during: stepNearest, after: stepObserve},
		{during: stepNearest, after: stepExpand},
		{during: stepNearest, after: stepProjectRows},
		{during: stepStat},
		{during: stepStat, after: stepObserve},
		{during: stepStat, after: stepExpand},
		{during: stepStat, after: stepProjectRows},
		{during: stepObserve, complete: true, silent: true},
		{during: stepObserve, after: stepExpand},
		{during: stepObserve, after: stepProjectRows},
		{during: stepExpand},
		{during: stepExpand, after: stepProjectRows},
		{during: stepBuild, complete: true, silent: true},
		{during: stepBuild, after: stepProjectRows},
		{during: stepProjectRows},
		{during: stepFiles, after: stepHomeRows, complete: true},
		{during: stepFiles, after: stepSharedRows, complete: true, shared: true},
		{during: stepNearest, after: stepHomeRows},
		{during: stepNearest, after: stepSharedRows},
		{during: stepStat, after: stepHomeRows},
		{during: stepStat, after: stepSharedRows},
		{during: stepExpand, after: stepHomeRows},
		{during: stepExpand, after: stepSharedRows},
		{during: stepProjectRows, after: stepHomeRows},
		{during: stepProjectRows, after: stepSharedRows},
		{during: stepBuild, after: stepHomeRows, complete: true},
		{during: stepBuild, after: stepSharedRows, complete: true, shared: true},
		// Expand finished its reads before the stop, so it leaves the rows complete.
		{before: stepExpand, during: stepBuild, complete: true, silent: true},
		{before: stepExpand, during: stepBuild, after: stepProjectRows},
		{before: stepExpand, during: stepBuild, after: stepHomeRows, complete: true},
		{before: stepExpand, during: stepBuild, after: stepSharedRows, complete: true, shared: true},
	} {
		for _, code := range []Code{WarnCancelledInHome, WarnBudgetExhaustedInHome} {
			for _, another := range []bool{false, true} {
				name := test.before + " " + test.during + " then " + test.after + " " + string(code) + " " +
					strconv.FormatBool(another)
				t.Run(name, func(t *testing.T) {
					// The bubble's clock moves only when the stop sleeps, so no read can outlast
					// the budget on a slow computer.
					synctest.Test(t, func(t *testing.T) {
						home, project := fixtureHome(t, "root")
						testutil.WriteFile(t, filepath.Join(project, nearestFile), "setting")
						testutil.WriteFile(t, filepath.Join(project, statFile), "")
						if another {
							second := filepath.Join(home, "zzz")
							testutil.WriteFile(t, filepath.Join(second, fixtureFile), "second")
							testutil.WriteFile(t, filepath.Join(home, ".claude.json"), `{"projects":{`+
								strconv.Quote(project)+`:{},`+strconv.Quote(second)+`:{}}}`)
						}
						ctx, cancel := context.WithCancel(t.Context())
						defer cancel()
						var ran []string
						step := func(name string) {
							ran = append(ran, name)
							if name != test.during {
								return
							}
							if code == WarnCancelledInHome {
								cancel()
							} else {
								time.Sleep(fsscan.WalkTimeout() + time.Second)
							}
						}
						scan := fixtureScanner()
						parse, build := scan.Parse, scan.Build
						scan.Parse = func(file string, data []byte) Parsed[[]string] {
							if file == nearestFile {
								step(stepNearest)
							} else {
								step(stepFiles)
							}
							return parse(file, data)
						}
						scan.Build = func(project devclients.Project,
							values [][]string) []Row[testEntry, struct{}] {
							step(stepBuild)
							return build(project, values)
						}
						set := []string{test.before, test.during, test.after}
						if slices.Contains(set, stepNearest) {
							scan.Nearest = &Nearest{File: nearestFile}
						}
						if slices.Contains(set, stepStat) {
							scan.Stat = []string{statFile}
							saved := statEntry
							defer func() { statEntry = saved }()
							statEntry = func(home, rel string) bool {
								step(stepStat)
								return saved(home, rel)
							}
						}
						if slices.Contains(set, stepObserve) {
							scan.Observe = func(string, fsscan.ErrClass, string) bool {
								step(stepObserve)
								return false
							}
						}
						if slices.Contains(set, stepExpand) {
							// It returns no values once stopped, so a call made after the stop
							// loses the project's row.
							scan.Expand = func(scope ProjectScope, values [][]string) [][]string {
								if !scope.Continue() {
									return make([][]string, len(values))
								}
								step(stepExpand)
								return values
							}
						}
						if slices.Contains(set, stepProjectRows) {
							scan.ProjectRows = func(ProjectScope, [][]string) []Row[testEntry, struct{}] {
								step(stepProjectRows)
								return nil
							}
						}
						if slices.Contains(set, stepHomeRows) {
							scan.HomeRows = func(scope HomeScope) []Row[testEntry, struct{}] {
								if scope.Continue() {
									step(stepHomeRows)
								}
								return nil
							}
						}
						if slices.Contains(set, stepSharedRows) {
							scan.SharedRows = func(context.Context, []fsscan.UserHome,
								time.Time) []Row[testEntry, struct{}] {
								step(stepSharedRows)
								return nil
							}
						}

						found := scan.DiscoverAll(ctx, fixtureRoster(map[string]string{"alice": home}),
							nil, nil)
						var listed []string
						for _, r := range found {
							if r.Entry.Listed() {
								listed = append(listed, r.Entry.Name)
								if r.ScanComplete != test.complete {
									t.Errorf("row %+v, want scan_complete %v", r, test.complete)
								}
							}
						}
						if !reflect.DeepEqual(listed, []string{"root"}) {
							t.Errorf("listed %q, want root alone", listed)
						}
						var want []Code
						switch {
						case test.shared && !another && code == WarnCancelledInHome:
							want = []Code{WarnCancelledPreShared}
						case test.shared && !another:
							want = []Code{WarnBudgetExhaustedPreShared}
						case another || !test.silent:
							want = []Code{code}
						}
						if codes := rowWarnings(found); !reflect.DeepEqual(codes, want) {
							t.Errorf("warnings %v, want %v", codes, want)
						}
						if test.after != "" && slices.Contains(ran, test.after) {
							t.Errorf("ran %q, want no %s after the stop", ran, test.after)
						}
					})
				})
			}
		}
	}
}

// TestAStopDuringNearestsLastWithReadSkipsHomeRows: a cancellation while the last of Nearest.With is
// read marks the project's row incomplete, is reported once and leaves HomeRows uncalled.
func TestAStopDuringNearestsLastWithReadSkipsHomeRows(t *testing.T) {
	home, project := fixtureHome(t, "root")
	testutil.WriteFile(t, filepath.Join(project, "settings.txt"), "setting")
	testutil.WriteFile(t, filepath.Join(project, "with.txt"), "beside")
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	scan := fixtureScanner()
	scan.Nearest = &Nearest{File: "settings.txt", With: []string{"with.txt"}}
	parse := scan.Parse
	scan.Parse = func(file string, data []byte) Parsed[[]string] {
		if file == "with.txt" {
			cancel()
		}
		return parse(file, data)
	}
	calls := 0
	scan.HomeRows = func(scope HomeScope) []Row[testEntry, struct{}] {
		calls++
		scope.Continue()
		return []Row[testEntry, struct{}]{{ProjectPath: filepath.Join(home, ".cache"),
			Entry: testEntry{Name: "cached"}, ScanComplete: true}}
	}
	found := scan.DiscoverAll(ctx, fixtureRoster(map[string]string{"alice": home}), nil, nil)
	if codes := rowWarnings(found); calls != 0 || len(found) != 2 || found[1].Entry.Name != "root" ||
		found[1].ScanComplete || !reflect.DeepEqual(codes, []Code{WarnCancelledInHome}) {
		t.Errorf("rows = %+v, HomeRows called %d times, want root incomplete, one %s and no call",
			found, calls, WarnCancelledInHome)
	}
}

// TestAStopDuringTheProjectProbeSkipsTheHooks: a cancellation while a project's directory is probed,
// on a Scanner with no Files, calls neither Expand nor ProjectRows, marks Build's row incomplete and
// is reported once.
func TestAStopDuringTheProjectProbeSkipsTheHooks(t *testing.T) {
	for _, hook := range []string{stepExpand, stepProjectRows} {
		home, project := fixtureHome(t, "root")
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		scan := fixtureScanner()
		scan.Files, scan.Parse = nil, nil
		seams := DefaultSeams()
		probe := seams.ProbeProject
		seams.ProbeProject = func(base, rel string) error {
			if filepath.Join(base, rel) == project {
				cancel()
			}
			return probe(base, rel)
		}
		scan.Seams = func() Seams { return seams }
		scan.Build = func(devclients.Project, [][]string) []Row[testEntry, struct{}] {
			return []Row[testEntry, struct{}]{{Entry: testEntry{Name: "built"}}}
		}
		calls := 0
		if hook == stepExpand {
			scan.Expand = func(_ ProjectScope, values [][]string) [][]string {
				calls++
				return values
			}
		} else {
			scan.ProjectRows = func(ProjectScope, [][]string) []Row[testEntry, struct{}] {
				calls++
				return nil
			}
		}
		found := scan.DiscoverAll(ctx, fixtureRoster(map[string]string{"alice": home}), nil, nil)
		if codes := rowWarnings(found); calls != 0 || len(found) != 2 || found[1].Entry.Name != "built" ||
			found[1].ScanComplete || !reflect.DeepEqual(codes, []Code{WarnCancelledInHome}) {
			t.Errorf("%s: rows = %+v, called %d times, want built incomplete, one %s and no call", hook,
				found, calls, WarnCancelledInHome)
		}
	}
}
