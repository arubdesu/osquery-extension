package precommit_hooks

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"sort"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/osquery/osquery-go/plugin/table"

	"github.com/macadmins/osquery-extension/pkg/devclients"
	"github.com/macadmins/osquery-extension/pkg/fsscan"
	"github.com/macadmins/osquery-extension/pkg/projectscan"
	"github.com/macadmins/osquery-extension/pkg/testutil"
)

const (
	commitA = "f185830bd74d90dab3d6d82dad5acb86b9e5329f"
	commitB = "3e8a8703264a2f4a69428a0aa4dcb12790b2c221"
	// shallowFetchHead is what `git fetch origin v1.25.1 --depth=1` writes.
	shallowFetchHead = commitA + "\t\ttag 'v1.25.1' of https://github.com/homebysix/pre-commit-macadmin\n"
)

// writeClone writes a clone in alice's pre-commit cache: its FETCH_HEAD and HEAD when given, or
// with neither the setup.py pre-commit writes in the directory for local hooks, and each named
// hook environment with the install state pre-commit writes.
func writeClone(t *testing.T, home, name, fetchHead, head string, environments ...string) string {
	t.Helper()
	clone := filepath.Join(home, ".cache", "pre-commit", name)
	testutil.WriteFile(t, filepath.Join(clone, ".pre-commit-hooks.yaml"), "[]\n")
	if fetchHead != "" || head != "" {
		if err := os.MkdirAll(filepath.Join(clone, ".git"), 0o700); err != nil {
			t.Fatal(err)
		}
	} else {
		testutil.WriteFile(t, filepath.Join(clone, localRepoMarker), "")
	}
	if fetchHead != "" {
		// `git remote add origin` wrote the location before the fetch named it in FETCH_HEAD.
		note := strings.SplitN(strings.SplitN(fetchHead, "\n", 2)[0], "\t", 3)
		location := note[len(note)-1]
		if cut := strings.LastIndex(location, "' of "); cut >= 0 {
			location = location[cut+len("' of "):]
		}
		testutil.WriteFile(t, filepath.Join(clone, ".git", "config"), originConfig(location))
		setModTime(t, filepath.Join(clone, ".git", "config"), fetchTime.Add(-time.Second))
		testutil.WriteFile(t, filepath.Join(clone, ".git", "FETCH_HEAD"), fetchHead)
		// The fetch comes before the checkout, which writes HEAD's log.
		setModTime(t, filepath.Join(clone, ".git", "FETCH_HEAD"), fetchTime)
	}
	if head != "" {
		testutil.WriteFile(t, filepath.Join(clone, ".git", "HEAD"), head)
	}
	// `git checkout FETCH_HEAD` in pre-commit's shallow clone logs one entry in HEAD's log, the
	// fetch with --depth=1 writes .git/shallow, and the fetch of a branch logs its
	// remote-tracking ref.
	if commit := strings.TrimSuffix(head, "\n"); fetchHead != "" && commitRe.MatchString(commit) {
		testutil.WriteFile(t, filepath.Join(clone, ".git", "logs", "HEAD"), checkoutEntry(commit))
		// The checkout writes its log in the second its entry records, after the fetch.
		setModTime(t, filepath.Join(clone, ".git", "logs", "HEAD"), fetchTime.Add(time.Second/2))
		// The checkout writes HEAD before its log entry.
		setModTime(t, filepath.Join(clone, ".git", "HEAD"), fetchTime.Add(time.Second/4))
		testutil.WriteFile(t, filepath.Join(clone, ".git", "shallow"), commit+"\n")
		for _, line := range strings.Split(fetchHead, "\n") {
			object, rest, _ := strings.Cut(line, "\t\tbranch '")
			if branch, _, found := strings.Cut(rest, "' of "); found && commitRe.MatchString(object) {
				testutil.WriteFile(t, filepath.Join(clone, ".git", "logs", "refs", "remotes", "origin",
					branch), trackingEntry(object, branch))
			}
		}
	}
	for _, environment := range environments {
		testutil.WriteFile(t, filepath.Join(clone, environment, installStateV2File), "")
	}
	return clone
}

// originConfig is the .git/config `git init --template=` and `git remote add origin <url>` write.
func originConfig(url string) string {
	return "[core]\n\trepositoryformatversion = 0\n\tfilemode = true\n\tbare = false\n" +
		"\tlogallrefupdates = true\n[remote \"origin\"]\n\turl = " + url +
		"\n\tfetch = +refs/heads/*:refs/remotes/origin/*\n"
}

// configDropped is the row about a location withheld from .git/config, as a test prints its
// revision, scan_complete and warning.
var configDropped = " 0 " + gitConfigFile + ": " + warnSentences[warnValuesDropped] + " [count=1]"

// fetchTime is when writeClone's FETCH_HEAD was last modified, before any file a test writes.
var fetchTime = time.Unix(1700000000, 0)

// setModTime sets a file's access and modification times.
func setModTime(t *testing.T, path string, when time.Time) {
	t.Helper()
	if err := os.Chtimes(path, when, when); err != nil {
		t.Fatal(err)
	}
}

// checkoutEntry is the entry `git checkout FETCH_HEAD` writes in a new clone's HEAD log.
func checkoutEntry(commit string) string {
	return strings.Repeat("0", len(commit)) + " " + commit +
		" A U Thor <author@example.com> 1700000000 +0000\tcheckout: moving from main to FETCH_HEAD\n"
}

// trackingEntry is the entry pre-commit's shallow fetch of a branch writes in the log of its
// remote-tracking ref.
func trackingEntry(object, rev string) string {
	return strings.Repeat("0", len(object)) + " " + object +
		" A U Thor <author@example.com> 1700000000 +0000\tfetch origin " + rev +
		" --depth=1: storing head\n"
}

// TestCacheRows: each installed environment in each clone is a row with what git recorded, a
// clone with none is one row, a directory for local hooks has no .git, an environment with no
// install state and a directory that is not a clone are not listed.
func TestCacheRows(t *testing.T) {
	home := filepath.Join(t.TempDir(), "alice")
	shallow := writeClone(t, home, "repo1tmbqn9_", shallowFetchHead, commitA+"\n",
		"py_env-python3", "py_env-python3.15")
	complete := writeClone(t, home, "repoz12ukvpu",
		commitB+"\tnot-for-merge\tbranch 'main' of https://github.com/pre-commit/pre-commit-hooks\n"+
			commitA+"\tnot-for-merge\ttag 'v6.0.0' of https://github.com/pre-commit/pre-commit-hooks\n",
		"ref: refs/heads/main\n")
	local := writeClone(t, home, "repog10k5vz_", "", "", "node_env-system")
	if err := os.MkdirAll(filepath.Join(local, "rustenv-default"), 0o700); err != nil {
		t.Fatal(err)
	}
	testutil.WriteFile(t, filepath.Join(home, ".cache", "pre-commit", "db.db"), "")
	writeClone(t, home, "notaclone", shallowFetchHead, commitA+"\n", "py_env-python3")
	rows := run(t, roster(map[string]string{"alice": home}), table.QueryContext{})
	want := []string{
		// A complete clone checked out a branch, so HEAD names no commit, FETCH_HEAD no single
		// revision, and nothing shows the location in .git/config is the one cloned.
		"cache       ",
		"cache  local    node system",
		"cache  remote github.com v1.25.1 " + commitA + " python python3",
		"cache  remote github.com v1.25.1 " + commitA + " python python3.15",
	}
	if got := hooks(rows); strings.Join(got, "|") != strings.Join(want, "|") {
		t.Fatalf("hooks = %q\nwant %q", got, want)
	}
	paths := map[string]bool{}
	completeRows, completeDropped := 0, 0
	for _, r := range rows {
		paths[r["cache_path"]] = true
		if r["cache_path"] == complete {
			switch {
			case r["scan_complete"] != "0":
				t.Errorf("row = %v, want the complete clone incomplete", r)
			case r["warning"] == "":
				completeRows++
			case r["warning"] == gitConfigFile+": "+warnSentences[warnValuesDropped]+" [count=1]":
				completeDropped++
			default:
				t.Errorf("row = %v, want only the complete clone's location counted", r)
			}
			continue
		}
		if r["scan_complete"] != "1" || r["project_path"] != r["cache_path"] || r["warning"] != "" {
			t.Errorf("row = %v, want a complete cache row with the clone as project_path", r)
		}
	}
	// The operator sees why the location was withheld: one row for the clone and one row
	// counting its .git/config location.
	if completeRows != 1 || completeDropped != 1 {
		t.Errorf("complete clone: %d rows and %d .git/config rows, want 1 and 1", completeRows,
			completeDropped)
	}
	for _, clone := range []string{shallow, complete, local} {
		if !paths[clone] {
			t.Errorf("no row has cache_path %s: %v", clone, paths)
		}
	}
}

// TestInstallStateV1: with no .install_state_v2, an environment is installed when its
// .install_state_v1 is the JSON pre-commit wrote, not when it is other JSON, and undecided when
// json.load would raise on it, for an integer past 4,300 digits or nesting past maxJSONDepth.
func TestInstallStateV1(t *testing.T) {
	home := filepath.Join(t.TempDir(), "alice")
	decided := writeClone(t, home, "repoaaaaaaaa", shallowFetchHead, commitA+"\n")
	undecided := writeClone(t, home, "repobbbbbbbb", shallowFetchHead, commitA+"\n")
	overlong := writeClone(t, home, "repocccccccc", shallowFetchHead, commitA+"\n")
	deep := writeClone(t, home, "repodddddddd", shallowFetchHead, commitA+"\n")
	for environment, state := range map[string]string{
		filepath.Join(decided, "py_env-python3"):    `{"additional_dependencies": []}`,
		filepath.Join(decided, "py_env-python3.14"): `{"additional_dependencies": ["black==26.1"]}`,
		filepath.Join(decided, "py_env-python3.13"): `{"additional_dependencies": null}`,
		filepath.Join(decided, "node_env-system"):   `{"other": []}`,
		filepath.Join(decided, "py_env-python3.12"): `null`,
		filepath.Join(decided, "py_env-python3.11"): `{"additional_dependencies": [null]}`,
		filepath.Join(decided, "py_env-python3.10"): `{"additional_dependencies": ["a", null]}`,
		// A list of anything but strings never equals a hook's additional_dependencies.
		filepath.Join(decided, "node_env-18"): `{"additional_dependencies": [1, true, "a"]}`,
		// Python's json.load raises on an integer past 4,300 digits, wherever it is.
		filepath.Join(overlong, "py_env-python3"): `{"additional_dependencies": [], "x": ` +
			strings.Repeat("1", maxIntDigits+1) + `}`,
		// Python's json.load raises RecursionError on deep nesting, 9,999 levels on CPython 3.13
		// and about 1,000 on 3.11, so nesting past maxJSONDepth is undecided.
		filepath.Join(deep, "py_env-python3"): strings.Repeat("[", 9999) + strings.Repeat("]", 9999),
		filepath.Join(deep, "py_env-python3.14"): `{"additional_dependencies": [], "x": ` +
			strings.Repeat(`{"a": `, maxJSONDepth) + "1" + strings.Repeat("}", maxJSONDepth) + `}`,
		// Nesting of maxJSONDepth levels is read.
		filepath.Join(decided, "node_env-22"): `{"additional_dependencies": [], "x": ` +
			strings.Repeat("[", maxJSONDepth-1) + strings.Repeat("]", maxJSONDepth-1) + `}`,
		// 4,300 digits after a sign, and a float of any length, are read.
		filepath.Join(decided, "node_env-20"): `{"additional_dependencies": [], "x": -` +
			strings.Repeat("1", maxIntDigits) + `, "y": 1.` + strings.Repeat("1", maxIntDigits+1) + `}`,
		filepath.Join(undecided, "py_env-python3"):    "not json",
		filepath.Join(undecided, "py_env-python3.14"): `{"additional_dependencies": NaN}`,
		filepath.Join(undecided, "py_env-python3.13"): "{\"additional_dependencies\": [\"\xff\"]}",
	} {
		testutil.WriteFile(t, filepath.Join(environment, installStateV1File), state)
	}
	rows := run(t, roster(map[string]string{"alice": home}), table.QueryContext{})
	byPath := map[string][]string{}
	for _, r := range rows {
		byPath[r["cache_path"]] = append(byPath[r["cache_path"]], r["language_version"]+" "+
			r["scan_complete"]+" "+r["warning"])
	}
	for clone, want := range map[string][]string{
		decided:   {"python3 1 ", "python3.14 1 "},
		undecided: {" 0 ", " 0 " + warnSentences[warnCloneIncomplete]},
		overlong:  {" 0 ", " 0 " + warnSentences[warnCloneIncomplete]},
		deep:      {" 0 ", " 0 " + warnSentences[warnCloneIncomplete]},
	} {
		if got := byPath[clone]; strings.Join(got, "|") != strings.Join(want, "|") {
			t.Errorf("%s: rows = %q, want %q", filepath.Base(clone), got, want)
		}
	}
}

// TestAPythonEnvironmentWithOnlyFilesIsNotInstalled: a Python environment directory with no
// install state, several files and no directory is not installed, and leaves the clone complete.
func TestAPythonEnvironmentWithOnlyFilesIsNotInstalled(t *testing.T) {
	home := filepath.Join(t.TempDir(), "alice")
	clone := writeClone(t, home, "repoaaaaaaaa", shallowFetchHead, commitA+"\n", "py_env-python3.13")
	for _, name := range []string{"pyvenv.cfg", ".install_state_v1staging", "other"} {
		testutil.WriteFile(t, filepath.Join(clone, "py_env-python3.12", name), "")
	}
	rows := run(t, roster(map[string]string{"alice": home}), table.QueryContext{})
	var got []string
	for _, r := range rows {
		got = append(got, r["language_version"]+" "+r["scan_complete"]+" "+r["warning"])
	}
	if want := []string{"python3.13 1 "}; strings.Join(got, "|") != strings.Join(want, "|") {
		t.Errorf("rows = %q, want %q", got, want)
	}
}

// TestAnInstalledV1MarkerDecidesALinkedV2Marker: an environment whose .install_state_v2 is a
// symbolic link and whose .install_state_v1 is installed is installed, as _hook_installed takes
// either.
func TestAnInstalledV1MarkerDecidesALinkedV2Marker(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("creating a symbolic link needs a privilege the test account may not have")
	}
	home := filepath.Join(t.TempDir(), "alice")
	outside := filepath.Join(t.TempDir(), installStateV2File)
	testutil.WriteFile(t, outside, "")
	clone := writeClone(t, home, "repoaaaaaaaa", shallowFetchHead, commitA+"\n")
	environment := filepath.Join(clone, "py_env-python3")
	testutil.WriteFile(t, filepath.Join(environment, installStateV1File), `{"additional_dependencies": []}`)
	if err := os.Symlink(outside, filepath.Join(environment, installStateV2File)); err != nil {
		t.Fatal(err)
	}
	rows := run(t, roster(map[string]string{"alice": home}), table.QueryContext{})
	var got []string
	for _, r := range rows {
		got = append(got, r["language_version"]+" "+r["scan_complete"]+" "+r["warning"])
	}
	if want := []string{"python3 1 "}; strings.Join(got, "|") != strings.Join(want, "|") {
		t.Errorf("rows = %q, want %q", got, want)
	}
}

// TestCloneStopsWhenTheBudgetRunsOut: a clone whose read the query budget or a cancellation
// stops before an environment's install state is read lists what it read, incomplete, and
// reports that it stopped, so no further clone is read. The scan reports the stop itself.
func TestCloneStopsWhenTheBudgetRunsOut(t *testing.T) {
	home := filepath.Join(t.TempDir(), "alice")
	writeClone(t, home, "repoaaaaaaaa", shallowFetchHead, commitA+"\n", "py_env-python3")
	cloneRel := filepath.Join(cacheRel, "repoaaaaaaaa")
	scope := func(proceed func() bool) projectscan.HomeScope {
		return projectscan.HomeScope{Home: home, Continue: proceed}
	}
	allowed := 0
	budget := func(reads int) func() bool {
		allowed = reads
		return func() bool { allowed--; return allowed >= 0 }
	}
	for reads, stage := range []string{".git is opened", "FETCH_HEAD's time is read first",
		"FETCH_HEAD is read",
		".gitmodules is looked for", "HEAD's log is read", ".git/shallow is read",
		"FETCH_HEAD's time is read", "HEAD's log's time is read", "HEAD's time is read",
		".git/logs/refs is looked for",
		"HEAD is read", ".git/config's time is read", "FETCH_HEAD's time is read again",
		".git/config is read"} {
		if rows, stopped := cloneRows(scope(budget(reads)), "", cloneRel, maxRows+1); !stopped ||
			len(rows) != 0 {
			t.Errorf("rows = %+v, stopped %v, want no rows before %s", rows, stopped, stage)
		}
	}
	rows, stopped := cloneRows(scope(budget(14)), "", cloneRel, maxRows+1)
	if !stopped || len(rows) != 1 || rows[0].Entry.Language != "" || rows[0].ScanComplete {
		t.Errorf("rows = %+v, stopped %v, want the clone incomplete", rows, stopped)
	}
	// A Python environment with no install state is listed only when Continue allows it.
	if err := os.MkdirAll(filepath.Join(home, cloneRel, "py_env-python3.9", "lib"), 0o700); err != nil {
		t.Fatal(err)
	}
	rows, stopped = cloneRows(scope(budget(19)), "", cloneRel, maxRows+1)
	if !stopped || len(rows) != 1 || rows[0].ScanComplete {
		t.Errorf("rows = %+v, stopped %v, want the clone incomplete before the listing", rows, stopped)
	}
	// .install_state_v1 is read only when Continue allows it after the .install_state_v2 probe.
	rows, stopped = cloneRows(scope(budget(18)), "", cloneRel, maxRows+1)
	if !stopped || len(rows) != 1 || rows[0].ScanComplete {
		t.Errorf("rows = %+v, stopped %v, want the clone incomplete before the v1 read", rows, stopped)
	}
	if err := os.RemoveAll(filepath.Join(home, cloneRel, "py_env-python3.9")); err != nil {
		t.Fatal(err)
	}
	rows, stopped = cloneRows(scope(func() bool { return true }), "", cloneRel, maxRows+1)
	if stopped || len(rows) != 1 || rows[0].Entry.Language != "python" || !rows[0].ScanComplete {
		t.Errorf("rows = %+v, stopped %v, want the environment listed in full", rows, stopped)
	}
	// A directory with no .git is checked for setup.py only when Continue allows it.
	local := writeClone(t, home, "repobbbbbbbb", "", "", "node_env-system")
	localRel := filepath.Join(cacheRel, filepath.Base(local))
	if rows, stopped := cloneRows(scope(budget(1)), "", localRel, maxRows+1); !stopped ||
		len(rows) != 0 {
		t.Errorf("rows = %+v, stopped %v, want no rows before setup.py is opened", rows, stopped)
	}
}

// TestCacheRowsFollowTheScope: a clone the scope does not want is not read, so a scope that
// wants one clone's directory reads that clone alone and one that wants neither, nor the empty
// path, reads none. The cache is not read when Continue refuses the first read, and a refusal
// after the first clone leaves the next clone unread.
func TestCacheRowsFollowTheScope(t *testing.T) {
	home := filepath.Join(t.TempDir(), "alice")
	first := writeClone(t, home, "repoaaaaaaaa", shallowFetchHead, commitA+"\n", "py_env-python3")
	writeClone(t, home, "repobbbbbbbb", shallowFetchHead, commitA+"\n", "node_env-default")
	all := func(string) bool { return true }
	always := func() bool { return true }
	reads := 0
	counted := func() bool { reads++; return true }
	rows := cacheRows(projectscan.HomeScope{Home: home, Wanted: func(dir string) bool {
		return dir == first
	}, Continue: counted})
	if len(rows) != 1 || rows[0].ProjectPath != first || rows[0].Entry.CachePath != first ||
		!rows[0].ScanComplete || reads != 20 {
		t.Errorf("rows = %+v, %d reads, want the first clone alone, complete, after 20 reads", rows, reads)
	}
	for name, wanted := range map[string]func(string) bool{
		"another directory": func(dir string) bool { return dir == filepath.Join(home, "code") },
		"the empty path":    func(dir string) bool { return dir == "" },
	} {
		reads = 0
		if rows := cacheRows(projectscan.HomeScope{Home: home, Wanted: wanted,
			Continue: counted}); len(rows) != 0 || reads != 2 {
			t.Errorf("%s: rows = %+v, %d reads, want none and only the store's probe and listing",
				name, rows, reads)
		}
	}
	if rows := cacheRows(projectscan.HomeScope{Home: home, Wanted: all,
		Continue: func() bool { return false }}); len(rows) != 0 {
		t.Errorf("rows = %+v, want none when the first read is refused", rows)
	}
	if rows := cacheRows(projectscan.HomeScope{Home: home, Wanted: all,
		Continue: always}); len(rows) != 2 || !rows[0].ScanComplete || !rows[1].ScanComplete {
		t.Errorf("rows = %+v, want both clones listed in full", rows)
	}
	// The store's probe and listing, the first clone's probe, listing, .git, FETCH_HEAD's time
	// and contents, .gitmodules, HEAD's log, .git/shallow, the times of FETCH_HEAD, HEAD's log
	// and HEAD, whether .git/logs/refs exists, HEAD, the times of .git/config and FETCH_HEAD and
	// .git/config, and its one environment's probe and install state are allowed.
	allowed := 20
	rows = cacheRows(projectscan.HomeScope{Home: home, Wanted: all, Continue: func() bool {
		allowed--
		return allowed >= 0
	}})
	if len(rows) != 1 || rows[0].Entry.Language != "python" || !rows[0].ScanComplete {
		t.Errorf("rows = %+v, want only the first clone, complete", rows)
	}
}

// TestANamedCloneIsReadAlone: a project_path constraint that names a clone's directory returns
// that clone's cache rows and no other clone's, and one that names a project returns no cache
// row.
func TestANamedCloneIsReadAlone(t *testing.T) {
	home, project := projectWithConfig(t, basicConfig)
	named := writeClone(t, home, "repoaaaaaaaa", shallowFetchHead, commitA+"\n", "py_env-python3")
	writeClone(t, home, "repobbbbbbbb", shallowFetchHead, commitA+"\n", "node_env-default")
	rows := run(t, roster(map[string]string{"alice": home}), onPath(named))
	if got := hooks(rows); len(got) != 1 || len(warnings(rows)) != 0 ||
		rows[0]["project_path"] != named || rows[0]["cache_path"] != named {
		t.Errorf("rows = %v, want the named clone's one cache row", rows)
	}
	for _, r := range run(t, roster(map[string]string{"alice": home}), onPath(project)) {
		if r["source"] == sourceCache {
			t.Errorf("row = %v, want no cache row for a constraint naming a project", r)
		}
	}
}

// TestTheCapsApplyToEachClone: when the row cap cuts the cache, a clone whose rows all fit keeps
// its own scan_complete, the clone the cap cuts reads scan_complete = 0, and the store's
// findings name the store.
func TestTheCapsApplyToEachClone(t *testing.T) {
	home := filepath.Join(t.TempDir(), "alice")
	first := writeClone(t, home, "repoaaaaaaaa", shallowFetchHead, commitA+"\n", "py_env-python3")
	cut := writeClone(t, home, "repobbbbbbbb", shallowFetchHead, commitA+"\n",
		"node_env-default", "py_env-python3")
	found := scanner.DiscoverWithin(context.Background(), roster(map[string]string{"alice": home}),
		nil, nil, projectscan.Limits{Rows: 2, Bytes: 1 << 20})
	complete := map[string][]bool{}
	capped := false
	for _, r := range found {
		if r.Entry.Listed() {
			complete[r.Entry.CachePath] = append(complete[r.Entry.CachePath], r.ScanComplete)
		}
		capped = capped || r.Warning.Code == projectscan.WarnRowLimitInHome
	}
	if got := complete[first]; len(got) != 1 || !got[0] {
		t.Errorf("first clone: scan_complete %v, want one complete row", got)
	}
	if got := complete[cut]; len(got) != 1 || got[0] {
		t.Errorf("clone the cap cuts: scan_complete %v, want one incomplete row", got)
	}
	if !capped {
		t.Errorf("rows = %+v, want a %s row", found, projectscan.WarnRowLimitInHome)
	}
}

// TestCacheFindings: a clone whose git files are missing or not in git's form lists nothing and
// has a warning row with its path, a revision or location that cannot be reported is counted
// with the clone still listed, incomplete, and the other clones are unaffected.
func TestCacheFindings(t *testing.T) {
	home := filepath.Join(t.TempDir(), "alice")
	missing := writeClone(t, home, "repoaaaaaaaa", "", commitA+"\n")
	malformed := writeClone(t, home, "repobbbbbbbb", "not a fetch head\n", commitA+"\n")
	badHead := writeClone(t, home, "repocccccccc", shallowFetchHead, "garbage\n")
	userinfo := writeClone(t, home, "repodddddddd",
		commitA+"\t\ttag 'v1' of https://git.corp.example.com/hooks\n", commitA+"\n")
	testutil.WriteFile(t, filepath.Join(userinfo, ".git", "config"),
		originConfig("https://alice:secret@git.corp.example.com/hooks"))
	setModTime(t, filepath.Join(userinfo, ".git", "config"), fetchTime.Add(-time.Second))
	// A revision that cannot be read leaves nothing to show the location is the one cloned.
	badRev := writeClone(t, home, "repoffffffff",
		commitA+"\t\t'v1 2' of https://git.corp.example.com/hooks\n", commitA+"\n")
	writeClone(t, home, "repoeeeeeeee", shallowFetchHead, commitA+"\n")
	rows := run(t, roster(map[string]string{"alice": home}), table.QueryContext{})
	byPath := map[string][]map[string]string{}
	for _, r := range rows {
		byPath[r["cache_path"]] = append(byPath[r["cache_path"]], r)
	}
	for clone, want := range map[string]string{
		missing:   fetchHeadFile + ": " + warnSentences[warnGitFileMissing],
		malformed: fetchHeadFile + ": " + warnSentences[warnGitFileMalformed],
		badHead:   headFile + ": " + warnSentences[warnGitFileMalformed],
	} {
		got := byPath[clone]
		if len(got) != 1 || got[0]["source"] != "" || got[0]["warning"] != want {
			t.Errorf("%s: rows = %v, want one warning %q", filepath.Base(clone), got, want)
		}
	}
	got := byPath[userinfo]
	if len(got) != 2 || got[0]["repo_kind"] != kindRemote ||
		got[0]["repo_host"] != "git.corp.example.com" || got[0]["rev"] != "v1" ||
		got[0]["scan_complete"] != "0" ||
		got[1]["warning"] != gitConfigFile+": "+warnSentences[warnValuesDropped]+" [count=1]" {
		t.Errorf("clone with a credential in its location: rows = %v", got)
	}
	got = byPath[badRev]
	if len(got) != 3 || got[0]["repo_kind"] != "" || got[0]["rev"] != "" ||
		got[0]["scan_complete"] != "0" ||
		got[1]["warning"] != fetchHeadFile+": "+warnSentences[warnValuesDropped]+" [count=1]" ||
		got[2]["warning"] != gitConfigFile+": "+warnSentences[warnValuesDropped]+" [count=1]" {
		t.Errorf("clone with a bad revision: rows = %v", got)
	}
	if len(hooks(rows)) != 3 {
		t.Errorf("hooks = %v, want the clones with withheld values and the good clone", hooks(rows))
	}
}

// TestSymbolicHead: a HEAD naming a branch gives no commit, a HEAD naming a ref git refuses is
// not in git's form, and reftable's HEAD, which names no real branch, lists the clone incomplete
// with no commit.
func TestSymbolicHead(t *testing.T) {
	home := filepath.Join(t.TempDir(), "alice")
	clones := map[string]string{}
	// A fetch of every ref, so the revision does not depend on HEAD.
	fetchHead := commitA + "\tnot-for-merge\ttag 'v1.25.1' of https://github.com/homebysix/pre-commit-macadmin\n"
	for name, head := range map[string]string{
		"repoaaaaaaaa": "ref: refs/heads/main\n",
		"repobbbbbbbb": "ref: refs/heads/main..old\n",
		"repocccccccc": "ref: refs/\n",
		"repodddddddd": "ref: refs/heads/a.lock\n",
		"repoeeeeeeee": "ref: refs/heads/a b\n",
		"repoffffffff": "ref: refs/heads/.invalid\n",
	} {
		clones[name] = writeClone(t, home, name, fetchHead, head)
	}
	byPath := map[string][]string{}
	for _, r := range run(t, roster(map[string]string{"alice": home}), table.QueryContext{}) {
		byPath[r["cache_path"]] = append(byPath[r["cache_path"]], r["source"]+" "+r["rev"]+" "+
			r["commit_id"]+" "+r["scan_complete"]+" "+r["warning"])
	}
	malformed := []string{"   0 " + headFile + ": " + warnSentences[warnGitFileMalformed]}
	for name, want := range map[string][]string{
		"repoaaaaaaaa": {"cache   0 ", "  " + configDropped},
		"repobbbbbbbb": malformed,
		"repocccccccc": malformed,
		"repodddddddd": malformed,
		"repoeeeeeeee": malformed,
		"repoffffffff": {"cache   0 ", "   0 " + headFile + ": " + warnSentences[warnGitReftable],
			"  " + configDropped},
	} {
		if got := byPath[clones[name]]; strings.Join(got, "|") != strings.Join(want, "|") {
			t.Errorf("%s: rows = %q, want %q", name, got, want)
		}
	}
}

// TestCacheEntriesThisScanCannotDecide: a .git that is a symbolic link or a file is read as a
// clone, so its FETCH_HEAD is a finding and the clone lists nothing rather than reading as local,
// an environment with no install state and a directory in it, for a language that takes any
// version, may be one named with a path,
// a clone whose location is withheld is still listed, an install state that is a symbolic link or sits under an
// environment directory named with a path makes the clone incomplete, a directory named
// .install_state_v2 counts as pre-commit's os.path.exists counts it, and one named
// .install_state_v1, which pre-commit fails to open, is undecided.
func TestCacheEntriesThisScanCannotDecide(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("creating a symbolic link needs a privilege the test account may not have")
	}
	home := filepath.Join(t.TempDir(), "alice")
	outside := filepath.Join(t.TempDir(), "outside")
	testutil.WriteFile(t, filepath.Join(outside, ".git", "HEAD"), commitA+"\n")
	testutil.WriteFile(t, filepath.Join(outside, installStateV2File), "")
	linkedGit := writeClone(t, home, "repoaaaaaaaa", "", "")
	if err := os.Symlink(filepath.Join(outside, ".git"), filepath.Join(linkedGit, ".git")); err != nil {
		t.Fatal(err)
	}
	gitFile := writeClone(t, home, "repoeeeeeeee", "", "")
	testutil.WriteFile(t, filepath.Join(gitFile, ".git"), "gitdir: elsewhere\n")
	linkedState := writeClone(t, home, "repobbbbbbbb", shallowFetchHead, commitA+"\n")
	if err := os.MkdirAll(filepath.Join(linkedState, "py_env-python3"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(outside, installStateV2File),
		filepath.Join(linkedState, "py_env-python3", installStateV2File)); err != nil {
		t.Fatal(err)
	}
	pathVersion := writeClone(t, home, "repocccccccc", shallowFetchHead, commitA+"\n")
	testutil.WriteFile(t, filepath.Join(pathVersion, "py_env-", "usr", "bin", "python3",
		installStateV2File), "")
	tildeVersion := writeClone(t, home, "repoffffffff", shallowFetchHead, commitA+"\n")
	testutil.WriteFile(t, filepath.Join(tildeVersion, "py_env-~", "bin", "python3",
		installStateV2File), "")
	// pre-commit installs `language_version: bin/python` into py_env-bin/python.
	relativeVersion := writeClone(t, home, "repohhhhhhhh", shallowFetchHead, commitA+"\n",
		"py_env-python3.13", filepath.Join("py_env-bin", "python"))
	// pre-commit 4.7.0 installs julia's `language_version: env/custom` into juliaenv-env/custom.
	juliaVersion := writeClone(t, home, "repoiiiiiiii", shallowFetchHead, commitA+"\n",
		filepath.Join("juliaenv-env", "custom"))
	// perl takes only `default`, so a directory in a markerless perl environment is an install
	// pre-commit did not finish, and the clone is complete.
	perlUnfinished := writeClone(t, home, "repojjjjjjjj", shallowFetchHead, commitA+"\n")
	testutil.WriteFile(t, filepath.Join(perlUnfinished, "perl_env-default", "lib", "x"), "")
	longLocation := writeClone(t, home, "repogggggggg", commitA+"\t\ttag 'v1' of file:///srv/"+
		strings.Repeat("a", maxRepoLen)+"\n", commitA+"\n")
	markerDirs := writeClone(t, home, "repodddddddd", shallowFetchHead, commitA+"\n")
	for _, marker := range []string{filepath.Join("py_env-python3", installStateV2File),
		filepath.Join("node_env-system", installStateV1File)} {
		if err := os.MkdirAll(filepath.Join(markerDirs, marker), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	rows := run(t, roster(map[string]string{"alice": home}), table.QueryContext{})
	byPath := map[string][]string{}
	for _, r := range rows {
		byPath[r["cache_path"]] = append(byPath[r["cache_path"]], r["source"]+" "+r["repo_kind"]+" "+
			r["language"]+" "+r["scan_complete"]+" "+r["warning"])
	}
	incomplete := "   0 " + warnSentences[warnCloneIncomplete]
	for clone, want := range map[string][]string{
		linkedGit: {"   0 " + fetchHeadFile + ": " + warnSentences[warnGitFileUnreadable] +
			" [reason=refused_path]"},
		gitFile: {"   0 " + fetchHeadFile + ": " + warnSentences[warnGitFileUnreadable] +
			" [reason=refused_path]"},
		linkedState:     {"cache remote  0 ", incomplete},
		pathVersion:     {"cache remote  0 ", incomplete},
		tildeVersion:    {"cache remote  0 ", incomplete},
		relativeVersion: {"cache remote python 0 ", incomplete},
		// A withheld location leaves the kind empty, and the clone is still listed.
		longLocation: {"cache   0 ", "   0 " + gitConfigFile + ": " + warnSentences[warnValuesDropped] +
			" [count=1]"},
		markerDirs:     {"cache remote python 0 ", incomplete},
		juliaVersion:   {"cache remote  0 ", incomplete},
		perlUnfinished: {"cache remote  1 "},
	} {
		if got := byPath[clone]; strings.Join(got, "|") != strings.Join(want, "|") {
			t.Errorf("%s: rows = %q, want %q", filepath.Base(clone), got, want)
		}
	}
}

// TestAnInstalledJuliaEnvironmentCanHoldAnother: pre-commit's julia install takes any path as a
// language_version, so an installed julia environment can hold another anywhere below it, its
// depot included, among directories Julia writes there itself. Every installed julia
// environment is listed and makes its clone incomplete, and juliaenv- with an install state is
// julia with its empty version counted.
func TestAnInstalledJuliaEnvironmentCanHoldAnother(t *testing.T) {
	home := filepath.Join(t.TempDir(), "alice")
	nested := writeClone(t, home, "repoaaaaaaaa", shallowFetchHead, commitA+"\n", "juliaenv-system",
		filepath.Join("juliaenv-system", "custom"))
	depotOnly := writeClone(t, home, "repobbbbbbbb", shallowFetchHead, commitA+"\n",
		"juliaenv-system")
	testutil.WriteFile(t, filepath.Join(depotOnly, "juliaenv-system", "depot", "compiled", "x"), "")
	depotVersion := writeClone(t, home, "repocccccccc", shallowFetchHead, commitA+"\n",
		"juliaenv-system", filepath.Join("juliaenv-system", "depot"))
	// Round 23: Sol Medium 1, an environment below a directory in the depot.
	belowDepot := writeClone(t, home, "repodddddddd", shallowFetchHead, commitA+"\n",
		"juliaenv-system", filepath.Join("juliaenv-system", "depot", "custom"))
	// Round 23: Sol Low 2, `language_version: ''`.
	emptyVersion := writeClone(t, home, "repoeeeeeeee", shallowFetchHead, commitA+"\n", "juliaenv-")
	byPath := map[string][]string{}
	for _, r := range run(t, roster(map[string]string{"alice": home}), table.QueryContext{}) {
		byPath[r["cache_path"]] = append(byPath[r["cache_path"]], r["language"]+" "+
			r["language_version"]+" "+r["scan_complete"]+" "+r["warning"])
	}
	incomplete := []string{"julia system 0 ", "  0 " + warnSentences[warnCloneIncomplete]}
	for clone, want := range map[string][]string{
		nested: incomplete, depotOnly: incomplete, depotVersion: incomplete, belowDepot: incomplete,
		emptyVersion: {"julia  0 ", "  0 " + warnSentences[warnValuesDropped] + " [count=1]",
			"  0 " + warnSentences[warnCloneIncomplete]},
	} {
		if got := byPath[clone]; strings.Join(got, "|") != strings.Join(want, "|") {
			t.Errorf("%s: rows = %q, want %q", filepath.Base(clone), got, want)
		}
	}
}

// TestAJuliaEnvironmentNeedsNoFurtherRead: once its install state is found, a julia environment
// is listed with no further read, so the budget a python environment needs lists it too (Sol Low
// 3).
func TestAJuliaEnvironmentNeedsNoFurtherRead(t *testing.T) {
	home := filepath.Join(t.TempDir(), "alice")
	writeClone(t, home, "repoaaaaaaaa", shallowFetchHead, commitA+"\n", "py_env-python3")
	writeClone(t, home, "repobbbbbbbb", shallowFetchHead, commitA+"\n", "juliaenv-system")
	calls := 0
	counted := func() bool { calls++; return true }
	pythonRel := filepath.Join(cacheRel, "repoaaaaaaaa")
	if _, stopped := cloneRows(projectscan.HomeScope{Home: home, Continue: counted}, "", pythonRel,
		maxRows+1); stopped {
		t.Fatal("the python clone stopped with no budget")
	}
	allowed := calls
	budget := func() bool { allowed--; return allowed >= 0 }
	rows, _ := cloneRows(projectscan.HomeScope{Home: home, Continue: budget}, "",
		filepath.Join(cacheRel, "repobbbbbbbb"), maxRows+1)
	if len(rows) == 0 || rows[0].Entry.Language != "julia" {
		t.Errorf("rows = %+v, want the julia environment listed with %d reads allowed", rows, calls)
	}
}

// TestNoBudgetCheckForAConfigNotRead: a .git/config written after the fetch is not read, so the
// budget is not checked for it, and a budget that runs out there still lists the clone with its
// location withheld (Round 24, Gemini Low 2). It checks the budget exactly two fewer times than a
// clone whose .git/config is read (Round 25, CodeRabbit).
func TestNoBudgetCheckForAConfigNotRead(t *testing.T) {
	home := filepath.Join(t.TempDir(), "alice")
	writeClone(t, home, "repoaaaaaaaa", shallowFetchHead, commitA+"\n")
	rewritten := writeClone(t, home, "repobbbbbbbb", shallowFetchHead, commitA+"\n")
	setModTime(t, filepath.Join(rewritten, ".git", "config"), fetchTime.Add(time.Hour))
	// The clone whose .git/config is read checks the budget twice more than the other, before
	// .git/config is read and before its time is read again.
	calls := 0
	counted := func() bool { calls++; return true }
	if _, stopped := cloneRows(projectscan.HomeScope{Home: home, Continue: counted}, "",
		filepath.Join(cacheRel, "repoaaaaaaaa"), maxRows+1); stopped {
		t.Fatal("the clone stopped with no budget")
	}
	allowed := calls - 2
	budget := func() bool { allowed--; return allowed >= 0 }
	rows, stopped := cloneRows(projectscan.HomeScope{Home: home, Continue: budget}, "",
		filepath.Join(cacheRel, "repobbbbbbbb"), maxRows+1)
	if stopped || len(rows) != 2 || rows[0].Entry.Rev != "v1.25.1" || rows[0].Entry.RepoKind != "" ||
		rows[1].SourceFile != gitConfigFile {
		t.Errorf("rows = %+v, stopped = %v; want the clone and its .git/config row with %d reads "+
			"allowed", rows, stopped, calls-2)
	}
	read := calls
	calls = 0
	cloneRows(projectscan.HomeScope{Home: home, Continue: counted}, "",
		filepath.Join(cacheRel, "repobbbbbbbb"), maxRows+1)
	if calls != read-2 {
		t.Errorf("the clone whose .git/config is not read checks the budget %d times, want %d",
			calls, read-2)
	}
}

// TestOnlyInventoryLinksAreReported: a symbolic link in a clone makes it incomplete only when it
// is named as a hook environment, and one in the cache directory is reported only when it is
// named as a clone, so a link a hook repository tracks leaves its rows complete.
func TestOnlyInventoryLinksAreReported(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("creating a symbolic link needs a privilege the test account may not have")
	}
	home := filepath.Join(t.TempDir(), "alice")
	outside := t.TempDir()
	tracked := writeClone(t, home, "repoaaaaaaaa", shallowFetchHead, commitA+"\n", "py_env-python3")
	environment := writeClone(t, home, "repobbbbbbbb", shallowFetchHead, commitA+"\n",
		"py_env-python3")
	store := filepath.Join(home, cacheRel)
	for _, link := range []string{filepath.Join(tracked, "docs-link"),
		filepath.Join(environment, "node_env-default"), filepath.Join(store, "notes"),
		filepath.Join(store, "repocccccccc")} {
		if err := os.Symlink(outside, link); err != nil {
			t.Fatal(err)
		}
	}
	byPath := map[string][]string{}
	for _, r := range run(t, roster(map[string]string{"alice": home}), table.QueryContext{}) {
		byPath[r["project_path"]] = append(byPath[r["project_path"]], r["language"]+" "+
			r["scan_complete"]+" "+r["warning"])
	}
	for path, want := range map[string][]string{
		tracked:     {"python 1 "},
		environment: {"python 0 ", " 0 " + warnSentences[warnCloneIncomplete] + " [count=1]"},
		store:       {" 0 " + warnSentences[warnCacheLinks] + " [count=1]"},
	} {
		if got := byPath[path]; strings.Join(got, "|") != strings.Join(want, "|") {
			t.Errorf("%s: rows = %q, want %q", filepath.Base(path), got, want)
		}
	}
	// A constraint naming a clone and not the store keeps the store's warning, under the clone's
	// directory, a linked clone's included, and one naming the store as well keeps it once, under
	// the store.
	linked := filepath.Join(store, "repocccccccc")
	linksWarning := " 0 " + warnSentences[warnCacheLinks] + " [count=1]"
	for name, testCase := range map[string]struct {
		paths []string
		want  []string
	}{
		"clone":           {[]string{tracked}, []string{tracked + linksWarning, tracked + "python 1 "}},
		"clone and store": {[]string{tracked, store}, []string{store + linksWarning, tracked + "python 1 "}},
		"linked clone":    {[]string{linked}, []string{linked + linksWarning}},
	} {
		var got []string
		for _, r := range run(t, roster(map[string]string{"alice": home}), onPath(testCase.paths...)) {
			got = append(got, r["project_path"]+r["language"]+" "+r["scan_complete"]+" "+r["warning"])
		}
		sort.Strings(got)
		sort.Strings(testCase.want)
		if strings.Join(got, "|") != strings.Join(testCase.want, "|") {
			t.Errorf("%s: rows = %q, want %q", name, got, testCase.want)
		}
	}
}

// TestASymlinkedCacheIsReported: a cache directory that is a symbolic link is not followed and is
// one warning row.
func TestASymlinkedCacheIsReported(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("creating a symbolic link needs a privilege the test account may not have")
	}
	home := filepath.Join(t.TempDir(), "alice")
	target := filepath.Join(home, "elsewhere")
	writeClone(t, target, "repoaaaaaaaa", shallowFetchHead, commitA+"\n")
	if err := os.MkdirAll(filepath.Join(home, ".cache"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(target, ".cache", "pre-commit"),
		filepath.Join(home, ".cache", "pre-commit")); err != nil {
		t.Fatal(err)
	}
	rows := run(t, roster(map[string]string{"alice": home}), table.QueryContext{})
	if got := warnings(rows); len(hooks(rows)) != 0 || len(got) != 1 ||
		!strings.HasPrefix(got[0], warnSentences[warnCacheUnreadable]) {
		t.Errorf("rows = %v, want one %s row", rows, warnCacheUnreadable)
	}
}

// TestTheCacheDirectoryIsNotAProject: the cache directory a client recorded, or a query names, is
// listed as pre-commit's store alone. A configuration in it is not read, a storage refusal is one
// row, and a clone in it that a query names is still read as a project too.
func TestTheCacheDirectoryIsNotAProject(t *testing.T) {
	home := filepath.Join(t.TempDir(), "alice")
	clone := writeClone(t, home, "repoaaaaaaaa", shallowFetchHead, commitA+"\n", "py_env-python3")
	store := filepath.Dir(clone)
	config := "repos:\n- repo: meta\n  hooks:\n  - id: identity\n"
	for _, dir := range []string{store, clone} {
		testutil.WriteFile(t, filepath.Join(dir, configFile), config)
	}
	claudeList(t, home, store)
	users := roster(map[string]string{"alice": home})
	constraints := map[string]table.QueryContext{"recorded": {}, "named": onPath(store)}
	for name, constraint := range constraints {
		for _, r := range run(t, users, constraint) {
			if r["source"] == sourceConfig {
				t.Errorf("%s: row = %v, want no configuration row from the cache directory", name, r)
			}
		}
	}
	configured := 0
	for _, r := range run(t, users, onPath(clone)) {
		if r["source"] == sourceConfig && r["project_path"] == clone {
			configured++
		}
	}
	if configured != 1 {
		t.Errorf("named clone: %d configuration rows, want 1", configured)
	}
	saved := seams
	t.Cleanup(func() { seams = saved })
	seams.ProbeProject = func(base, rel string) error {
		if rel == cacheRel {
			return fsscan.ErrNetworkFilesystem
		}
		return saved.ProbeProject(base, rel)
	}
	want := warnSentences[warnCacheUnreadable] + " [reason=network_filesystem]"
	for name, constraint := range constraints {
		rows := run(t, users, constraint)
		if len(rows) != 1 || rows[0]["project_path"] != store || rows[0]["warning"] != want {
			t.Errorf("%s, on a network filesystem: rows = %v, want one %q", name, rows, want)
		}
	}
}

// TestALongCacheDirectoryCanBeNamed: a project_path constraint that names a cache directory whose
// path is longer than devclients.MaxProjectPathLen returns the row an unconstrained query does.
func TestALongCacheDirectoryCanBeNamed(t *testing.T) {
	// The home is short enough to create on macOS, whose paths end at 1,023 bytes, and the cache
	// directory in it is not, so the storage check answers for the directory.
	home := t.TempDir()
	for room := devclients.MaxProjectPathLen - 10 - len(home); room > 1; {
		part := min(room, 200)
		if room-part == 1 {
			part--
		}
		home = filepath.Join(home, strings.Repeat("a", part-1))
		room -= part
	}
	store := filepath.Join(home, cacheRel)
	if len(store) <= devclients.MaxProjectPathLen {
		t.Fatalf("the cache directory's path is %d bytes, want more than %d", len(store),
			devclients.MaxProjectPathLen)
	}
	if err := os.MkdirAll(home, 0o700); err != nil {
		t.Fatal(err)
	}
	saved := seams
	t.Cleanup(func() { seams = saved })
	seams.ProbeProject = func(_, rel string) error {
		if rel == cacheRel {
			return fsscan.ErrNetworkFilesystem
		}
		return nil
	}
	rows := run(t, roster(map[string]string{"alice": home}), onPath(store))
	want := warnSentences[warnCacheUnreadable] + " [reason=network_filesystem]"
	if len(rows) != 1 || rows[0]["project_path"] != store || rows[0]["warning"] != want {
		t.Errorf("rows = %v, want one %q at the cache directory", rows, want)
	}
}

// TestParseFetchHead: the forms git writes, and what is refused. The locations are compared, not
// reported, so only a revision is counted.
func TestParseFetchHead(t *testing.T) {
	for _, testCase := range []struct {
		data, rev string
		dropped   int
		ok        bool
	}{
		{shallowFetchHead, "v1.25.1", 0, true},
		{commitA + "\t\tbranch 'main' of https://example.com/x\n", "main", 0, true},
		{commitA + "\t\tremote-tracking branch 'upstream/main' of https://example.com/x\n", "refs/remotes/upstream/main", 0, true},
		{commitA + "\t\t'" + commitA + "' of git@github.com:org/x\n", commitA, 0, true},
		{commitA + "\t\ttag 'v1' of github.com:org/hooks\n", "v1", 0, true},
		// git writes no note for HEAD.
		{commitA + "\t\thttps://example.com/x\n", "HEAD", 0, true},
		{commitA + "\tnot-for-merge\thttps://example.com/x\n", "", 0, true},
		// One for-merge line among tags, as a shallow fetch with remote.origin.tagOpt --tags
		// writes, gives its revision, which cloneRows keeps only for a shallow clone.
		{commitA + "\t\ttag 'v1' of https://example.com/x\n" + commitB + "\tnot-for-merge\ttag 'v2' of https://example.com/x\n",
			"v1", 0, true},
		{commitB + "\tnot-for-merge\ttag 'v2' of https://example.com/x\n" + commitA + "\t\tbranch 'main' of https://example.com/x\n",
			"main", 0, true},
		// Two for-merge lines give no revision.
		{commitA + "\t\ttag 'v1' of https://example.com/x\n" + commitB + "\t\ttag 'v2' of https://example.com/x\n",
			"", 0, true},
		{commitA + "\t\ttag 'v1' of https://example.com/x\n" + commitB + "\t\ttag 'v2' of https://example.com/y\n",
			"", 0, false},
		{commitA + "\t\ttag 'v1' of local\n", "v1", 0, true},
		// A fetch of every ref after a failed shallow fetch: the one branch is not-for-merge, and
		// is not a revision pre-commit asked for.
		{commitA + "\tnot-for-merge\tbranch 'main' of https://example.com/x\n", "", 0, true},
		// A ref name with a `'` in it ends at the `' of ` after it. This one is outside the
		// revision grammar.
		{commitA + "\t\ttag 'v1'x' of https://github.com/org/hooks.git\n", "", 1, true},
		// Two `' of ` leave the split unclear, so the revision is not read.
		{commitA + "\t\ttag 'v1' of x' of https://github.com/org/hooks.git\n", "", 1, true},
		// On a not-for-merge line, or on several lines, nothing is counted.
		{commitA + "\tnot-for-merge\tbranch 'main' of /tmp/a' of b\n", "", 0, true},
		{commitA + "\tnot-for-merge\tbranch 'main' of /tmp/a' of b\n" + commitB + "\tnot-for-merge\ttag 'v1' of /tmp/a' of b\n",
			"", 0, true},
		// Lines that end in different text name different locations.
		{commitA + "\tnot-for-merge\tbranch 'main' of /tmp/a' of b\n" + commitB + "\tnot-for-merge\ttag 'v1' of /tmp/c' of d\n",
			"", 0, false},
		// A clear location and an unclear line that ends in the same text, as a shallow fetch of
		// HEAD with tags from a location with `' of ` in it writes, are one location. The `'`
		// withholds the revision.
		{commitA + "\t\t/tmp/hooks' of backup\n" + commitB + "\tnot-for-merge\ttag 'v1' of /tmp/hooks' of backup\n",
			"", 1, true},
		{commitB + "\tnot-for-merge\ttag 'v1' of /tmp/hooks' of backup\n" + commitA + "\t\t/tmp/hooks' of backup\n",
			"", 1, true},
		// A for-merge text with a `'`, a space or a tab can be a note git never writes, so it
		// gives no HEAD and is counted.
		{commitA + "\t\tx' of https://github.com/example/hooks\n", "", 1, true},
		{commitA + "\t\ttag 'v1'\n", "", 1, true},
		{commitA + "\t\tHEAD https://example.com/x\n", "", 1, true},
		{commitA + "\t\tHEAD\thttps://example.com/x\n", "", 1, true},
		// A clear location that does not end in an unclear line's text is another location.
		{commitA + "\t\t/tmp/hooks' of a\n" + commitB + "\tnot-for-merge\ttag 'v1' of /tmp/hooks' of b\n",
			"", 0, false},
		{commitA + "\t\t/tmp/b\n" + commitB + "\tnot-for-merge\ttag 'v1' of /tmp/hooks' of b\n",
			"", 0, false},
		// git always writes a location.
		{commitA + "\t\ttag 'v1' of \n", "", 0, false},
		// git writes no note for an empty name (store_updated_refs in builtin/fetch.c).
		{commitA + "\t\ttag '' of https://example.com/x\n", "", 0, false},
		{commitA + "\t\tbranch '' of https://example.com/x\n", "", 0, false},
		{commitA + "\t\t'' of https://example.com/x\n", "", 0, false},
		{commitA + "\t\tremote-tracking branch '' of https://example.com/x\n", "", 0, false},
		{commitA + "\tnot-for-merge\ttag '' of https://example.com/x\n", "", 0, false},
		{commitA + "\t\t\n", "", 0, false},
		{"", "", 0, false},
		// git ends each line with one line feed, so a blank line, a final one included, is not
		// git's form.
		{shallowFetchHead + "\n", "", 0, false},
		{commitA + "\t\ttag 'v1' of https://example.com/x\n\n" + commitA + "\tnot-for-merge\ttag 'v1' of https://example.com/x\n", "", 0, false},
		// A last line with no line feed was cut short, here inside the location.
		{commitA + "\t\ttag 'v1' of https://example.com/ho", "", 0, false},
		{strings.TrimSuffix(shallowFetchHead, "\n"), "", 0, false},
		{commitA + " tag 'v1' of https://example.com/x\n", "", 0, false},
		{strings.ToUpper(commitA) + "\t\ttag 'v1' of https://example.com/x\n", "", 0, false},
	} {
		record, ok := parseFetchHead([]byte(testCase.data))
		if ok != testCase.ok || record.rev != testCase.rev || record.dropped != testCase.dropped {
			t.Errorf("parseFetchHead(%q) = %+v, %v; want %q %d %v", testCase.data, record, ok,
				testCase.rev, testCase.dropped, testCase.ok)
		}
	}
}

// TestTheForMergeLine: the revision of FETCH_HEAD's one for-merge line, alone or among tags as a
// shallow fetch with remote.origin.tagOpt --tags writes it, is reported only when HEAD's log has
// the one `git checkout FETCH_HEAD` of pre-commit's shallow clone, to the commit HEAD names, and
// the clone has no .gitmodules. The fetch of every ref after a failed shallow clone can mark a
// configured branch for merge, so otherwise the revision is withheld and counted.
func TestTheForMergeLine(t *testing.T) {
	home := filepath.Join(t.TempDir(), "alice")
	tagged := commitA + "\t\tbranch 'main' of https://example.com/x\n" +
		commitB + "\tnot-for-merge\ttag 'v2' of https://example.com/x\n"
	logFile := filepath.Join(".git", "logs", "HEAD")
	shallow := writeClone(t, home, "repoaaaaaaaa", tagged, commitA+"\n")
	alone := writeClone(t, home, "repoffffffff", shallowFetchHead, commitA+"\n")
	// One branch, no tags and a configured branch.main.merge make the fallback fetch write this.
	aloneFallback := writeClone(t, home, "repohhhhhhhh",
		commitA+"\t\tbranch 'main' of https://example.com/x\n", commitA+"\n")
	testutil.WriteFile(t, filepath.Join(aloneFallback, logFile), strings.Replace(
		checkoutEntry(commitA), "FETCH_HEAD", "v1", 1))
	noLog := writeClone(t, home, "repobbbbbbbb", tagged, commitA+"\n")
	if err := os.Remove(filepath.Join(noLog, logFile)); err != nil {
		t.Fatal(err)
	}
	fallback := writeClone(t, home, "repocccccccc", tagged, commitA+"\n")
	testutil.WriteFile(t, filepath.Join(fallback, logFile), checkoutEntry(commitA)+
		commitA+" "+commitA+" A U Thor <author@example.com> 1700000001 +0000\tcheckout: moving from "+
		commitA+" to v1\n")
	branch := writeClone(t, home, "repodddddddd", tagged, commitA+"\n")
	testutil.WriteFile(t, filepath.Join(branch, logFile), strings.Replace(checkoutEntry(commitA),
		"FETCH_HEAD", "main", 1))
	submodules := writeClone(t, home, "repoeeeeeeee", tagged, commitA+"\n")
	testutil.WriteFile(t, filepath.Join(submodules, ".gitmodules"), "")
	otherCommit := writeClone(t, home, "repogggggggg", tagged, commitB+"\n")
	testutil.WriteFile(t, filepath.Join(otherCommit, logFile), checkoutEntry(commitA))
	byPath := map[string][]string{}
	for _, r := range run(t, roster(map[string]string{"alice": home}), table.QueryContext{}) {
		byPath[r["cache_path"]] = append(byPath[r["cache_path"]], r["rev"]+" "+r["scan_complete"]+
			" "+r["warning"])
	}
	withheld := []string{" 0 ", " 0 " + fetchHeadFile + ": " + warnSentences[warnValuesDropped] +
		" [count=1]", configDropped}
	for clone, want := range map[string][]string{
		shallow: {"main 1 "}, alone: {"v1.25.1 1 "}, noLog: withheld, fallback: withheld,
		branch: withheld, submodules: withheld, otherCommit: withheld, aloneFallback: withheld,
	} {
		if got := byPath[clone]; strings.Join(got, "|") != strings.Join(want, "|") {
			t.Errorf("%s: rows = %q, want %q", filepath.Base(clone), got, want)
		}
	}
}

// TestOnlyTheShallowCloneLayoutGivesARevision: a revision is reported only when the clone also
// has the .git/shallow a fetch with --depth=1 writes, at the commit checked out, and the ref logs
// that fetch writes: for a branch, its remote-tracking ref's one entry from that fetch, and for
// anything else, none. pre-commit's fetch of every ref after a failed shallow fetch, as for `rev:
// FETCH_HEAD`, writes neither, and its checkout of FETCH_HEAD logs the same entry as the shallow
// clone's. A tab in the committer's name is part of the identity, not the start of the message.
func TestOnlyTheShallowCloneLayoutGivesARevision(t *testing.T) {
	home := filepath.Join(t.TempDir(), "alice")
	branchHead := commitA + "\t\tbranch 'main' of https://example.com/x\n"
	logFile := filepath.Join(".git", "logs", "HEAD")
	shallowFile := filepath.Join(".git", "shallow")
	trackingLog := filepath.Join(".git", "logs", "refs", "remotes", "origin", "main")
	remove := func(path string) {
		t.Helper()
		if err := os.Remove(path); err != nil {
			t.Fatal(err)
		}
	}
	branch := writeClone(t, home, "repoaaaaaaaa", branchHead, commitA+"\n")
	fullName := writeClone(t, home, "repobbbbbbbb", branchHead, commitA+"\n")
	testutil.WriteFile(t, filepath.Join(fullName, trackingLog), trackingEntry(commitA,
		"refs/heads/main"))
	// The fallback fetch for `rev: FETCH_HEAD` with branch.main.merge configured: no
	// .git/shallow, and main logged by the fetch of every ref.
	fallback := writeClone(t, home, "repocccccccc", branchHead, commitA+"\n")
	remove(filepath.Join(fallback, shallowFile))
	testutil.WriteFile(t, filepath.Join(fallback, trackingLog), strings.Replace(
		trackingEntry(commitA, "main"), "origin main --depth=1", "origin --tags", 1))
	noShallow := writeClone(t, home, "repodddddddd", shallowFetchHead, commitA+"\n")
	remove(filepath.Join(noShallow, shallowFile))
	otherShallow := writeClone(t, home, "repoeeeeeeee", shallowFetchHead, commitA+"\n")
	testutil.WriteFile(t, filepath.Join(otherShallow, shallowFile), commitB+"\n")
	// A shallow fetch, then a fetch of every ref whose branch.main.merge names main.
	trackedByFallback := writeClone(t, home, "repoffffffff", branchHead, commitA+"\n")
	testutil.WriteFile(t, filepath.Join(trackedByFallback, trackingLog), strings.Replace(
		trackingEntry(commitA, "main"), "origin main --depth=1", "origin --tags", 1))
	tagWithBranchLog := writeClone(t, home, "repogggggggg", shallowFetchHead, commitA+"\n")
	testutil.WriteFile(t, filepath.Join(tagWithBranchLog, trackingLog), trackingEntry(commitA, "main"))
	otherBranch := writeClone(t, home, "repohhhhhhhh", branchHead+
		commitB+"\tnot-for-merge\tbranch 'dev' of https://example.com/x\n", commitA+"\n")
	tabbedName := writeClone(t, home, "repoiiiiiiii", shallowFetchHead, commitA+"\n")
	testutil.WriteFile(t, filepath.Join(tabbedName, logFile), strings.Replace(
		checkoutEntry(commitA), "A U Thor", "A\tU Thor", 1))
	setModTime(t, filepath.Join(tabbedName, logFile), fetchTime.Add(time.Second/2))
	searched := writeClone(t, home, "repojjjjjjjj", shallowFetchHead, commitA+"\n")
	testutil.WriteFile(t, filepath.Join(searched, logFile), strings.Replace(
		checkoutEntry(commitA), "from main to", "from main to :/ to", 1))
	movedBefore := writeClone(t, home, "repokkkkkkkk", shallowFetchHead, commitA+"\n")
	testutil.WriteFile(t, filepath.Join(movedBefore, logFile), commitB+
		checkoutEntry(commitA)[len(commitB):])
	byPath := map[string][]string{}
	for _, r := range run(t, roster(map[string]string{"alice": home}), table.QueryContext{}) {
		byPath[r["cache_path"]] = append(byPath[r["cache_path"]], r["rev"]+" "+r["scan_complete"]+
			" "+r["warning"])
	}
	withheld := []string{" 0 ", " 0 " + fetchHeadFile + ": " + warnSentences[warnValuesDropped] +
		" [count=1]", configDropped}
	for clone, want := range map[string][]string{
		branch: {"main 1 "}, fullName: {"main 1 "}, tabbedName: {"v1.25.1 1 "},
		fallback: withheld, noShallow: withheld, otherShallow: withheld,
		trackedByFallback: withheld, tagWithBranchLog: withheld, otherBranch: withheld,
		searched: withheld, movedBefore: withheld,
	} {
		if got := byPath[clone]; strings.Join(got, "|") != strings.Join(want, "|") {
			t.Errorf("%s: rows = %q, want %q", filepath.Base(clone), got, want)
		}
	}
}

// TestALaterFetchGivesNoRevision: pre-commit never fetches into a clone that exists, and a later
// fetch of another tag at the commit checked out rewrites only FETCH_HEAD, so FETCH_HEAD's
// revision is reported only when the file was modified before HEAD's log, and a FETCH_HEAD
// modified after it or at the same time gives no revision. Both times are in the second the
// checkout entry records, so the equal times reach the comparison of the two.
func TestALaterFetchGivesNoRevision(t *testing.T) {
	home := filepath.Join(t.TempDir(), "alice")
	installed := writeClone(t, home, "repoaaaaaaaa", shallowFetchHead, commitA+"\n")
	refetched := writeClone(t, home, "repobbbbbbbb", strings.Replace(shallowFetchHead, "v1.25.1",
		"v2", 1), commitA+"\n")
	sameTime := writeClone(t, home, "repocccccccc", shallowFetchHead, commitA+"\n")
	logFile := filepath.Join(".git", "logs", "HEAD")
	// checkoutEntry records 1700000000, the second of fetchTime.
	checkout := fetchTime.Add(time.Second / 2)
	for _, clone := range []string{installed, refetched, sameTime} {
		setModTime(t, filepath.Join(clone, logFile), checkout)
	}
	setModTime(t, filepath.Join(installed, ".git", "FETCH_HEAD"), checkout.Add(-time.Second/4))
	setModTime(t, filepath.Join(installed, ".git", "HEAD"), checkout.Add(-time.Second/8))
	setModTime(t, filepath.Join(refetched, ".git", "FETCH_HEAD"), checkout.Add(time.Second/4))
	setModTime(t, filepath.Join(sameTime, ".git", "FETCH_HEAD"), checkout)
	byPath := map[string][]string{}
	for _, r := range run(t, roster(map[string]string{"alice": home}), table.QueryContext{}) {
		byPath[r["cache_path"]] = append(byPath[r["cache_path"]], r["rev"]+" "+r["scan_complete"]+
			" "+r["warning"])
	}
	withheld := []string{" 0 ", " 0 " + fetchHeadFile + ": " + warnSentences[warnValuesDropped] +
		" [count=1]", configDropped}
	for clone, want := range map[string][]string{
		installed: {"v1.25.1 1 "}, refetched: withheld, sameTime: withheld,
	} {
		if got := byPath[clone]; strings.Join(got, "|") != strings.Join(want, "|") {
			t.Errorf("%s: rows = %q, want %q", filepath.Base(clone), got, want)
		}
	}
}

// TestAReflogRewriteAfterALaterFetchGivesNoRevision: `git reflog expire` rewrites HEAD's log
// with a new modification time and the entry's own time, so a later fetch whose FETCH_HEAD is
// older than the rewritten log but newer than the second the checkout entry records gives no
// revision, and neither does a later fetch in the checkout's second, whose FETCH_HEAD is newer
// than .git/HEAD, followed by a rewrite of the log in that second, or by `git reflog expire
// --updateref`, which writes .git/HEAD after the log.
func TestAReflogRewriteAfterALaterFetchGivesNoRevision(t *testing.T) {
	home := filepath.Join(t.TempDir(), "alice")
	installed := writeClone(t, home, "repoaaaaaaaa", shallowFetchHead, commitA+"\n")
	rewritten := writeClone(t, home, "repobbbbbbbb", strings.Replace(shallowFetchHead, "v1.25.1",
		"v2", 1), commitA+"\n")
	logFile := filepath.Join(".git", "logs", "HEAD")
	// checkoutEntry records 1700000000, the second of fetchTime.
	setModTime(t, filepath.Join(installed, ".git", "FETCH_HEAD"), fetchTime.Add(time.Second/2))
	setModTime(t, filepath.Join(installed, ".git", "HEAD"), fetchTime.Add(time.Second*5/8))
	setModTime(t, filepath.Join(installed, logFile), fetchTime.Add(time.Second*3/4))
	setModTime(t, filepath.Join(rewritten, ".git", "FETCH_HEAD"), fetchTime.Add(24*time.Hour))
	setModTime(t, filepath.Join(rewritten, logFile), fetchTime.Add(48*time.Hour))
	// Round 23, CodeRabbit: a later fetch in the checkout's second, then a rewrite of the log.
	inSecond := writeClone(t, home, "repocccccccc", strings.Replace(shallowFetchHead, "v1.25.1",
		"v2", 1), commitA+"\n")
	setModTime(t, filepath.Join(inSecond, ".git", "FETCH_HEAD"), fetchTime.Add(time.Second*4/5))
	setModTime(t, filepath.Join(inSecond, logFile), fetchTime.Add(48*time.Hour))
	// Round 25, CodeRabbit: the checkout, a later fetch and a rewrite of the log, all in the
	// second the checkout entry records.
	sameSecond := writeClone(t, home, "repodddddddd", strings.Replace(shallowFetchHead, "v1.25.1",
		"v2", 1), commitA+"\n")
	setModTime(t, filepath.Join(sameSecond, ".git", "HEAD"), fetchTime.Add(time.Second/5))
	setModTime(t, filepath.Join(sameSecond, ".git", "FETCH_HEAD"), fetchTime.Add(time.Second*2/5))
	setModTime(t, filepath.Join(sameSecond, logFile), fetchTime.Add(time.Second*3/5))
	// Round 27, CodeRabbit: the checkout, a later fetch, and `git reflog expire --updateref`,
	// which writes the log and then .git/HEAD again, all in the checkout entry's second.
	updatedRef := writeClone(t, home, "repoeeeeeeee", strings.Replace(shallowFetchHead, "v1.25.1",
		"v2", 1), commitA+"\n")
	setModTime(t, filepath.Join(updatedRef, ".git", "FETCH_HEAD"), fetchTime.Add(time.Second*2/5))
	setModTime(t, filepath.Join(updatedRef, logFile), fetchTime.Add(time.Second*3/5))
	setModTime(t, filepath.Join(updatedRef, ".git", "HEAD"), fetchTime.Add(time.Second*4/5))
	// Round 28, Gemini: the checkout writes .git/HEAD and its log within one step of a clock that
	// advances in milliseconds, which gives both the same time.
	sameTick := writeClone(t, home, "repoffffffff", shallowFetchHead, commitA+"\n")
	setModTime(t, filepath.Join(sameTick, ".git", "HEAD"), fetchTime.Add(time.Second/2))
	setModTime(t, filepath.Join(sameTick, logFile), fetchTime.Add(time.Second/2))
	byPath := map[string][]string{}
	for _, r := range run(t, roster(map[string]string{"alice": home}), table.QueryContext{}) {
		byPath[r["cache_path"]] = append(byPath[r["cache_path"]], r["rev"]+" "+r["scan_complete"]+
			" "+r["warning"])
	}
	withheld := []string{" 0 ", " 0 " + fetchHeadFile + ": " + warnSentences[warnValuesDropped] +
		" [count=1]", configDropped}
	for clone, want := range map[string][]string{installed: {"v1.25.1 1 "}, rewritten: withheld,
		inSecond: withheld, sameSecond: withheld, updatedRef: withheld, sameTick: {"v1.25.1 1 "}} {
		if got := byPath[clone]; strings.Join(got, "|") != strings.Join(want, "|") {
			t.Errorf("%s: rows = %q, want %q", filepath.Base(clone), got, want)
		}
	}
}

// TestTheForMergeObjectIsTheCommitCheckedOut: FETCH_HEAD's line for merge must name the commit
// HEAD names, so a tag at another object, an annotated tag's object included, gives no revision
// even when every other file has the shallow clone's layout.
func TestTheForMergeObjectIsTheCommitCheckedOut(t *testing.T) {
	home := filepath.Join(t.TempDir(), "alice")
	other := writeClone(t, home, "repoaaaaaaaa", commitB+"\t\ttag 'v2' of https://example.com/x\n",
		commitA+"\n")
	var rows []string
	for _, r := range run(t, roster(map[string]string{"alice": home}), table.QueryContext{}) {
		if r["cache_path"] == other {
			rows = append(rows, r["rev"]+" "+r["commit_id"]+" "+r["scan_complete"]+" "+r["warning"])
		}
	}
	want := []string{" " + commitA + " 0 ", "  0 " + fetchHeadFile + ": " +
		warnSentences[warnValuesDropped] + " [count=1]", " " + configDropped}
	if strings.Join(rows, "|") != strings.Join(want, "|") {
		t.Errorf("rows = %q, want %q", rows, want)
	}
}

// TestTheLocationIsTheOneCloned: repo_kind and repo_host come from the url `git remote add
// origin` wrote in .git/config, and only when the clone's files show pre-commit's shallow clone
// and .git/config was not written after its fetch. A later fetch from another location rewrites
// FETCH_HEAD, which then no longer shows the shallow clone, and `git remote set-url` rewrites
// .git/config after the fetch, so either withholds them, as does a .git/config that cannot be
// read.
func TestTheLocationIsTheOneCloned(t *testing.T) {
	home := filepath.Join(t.TempDir(), "alice")
	refetched := writeClone(t, home, "repoaaaaaaaa", commitA+
		"\t\ttag 'v2' of http://127.0.0.1:45035/source/.git\n", commitA+"\n")
	testutil.WriteFile(t, filepath.Join(refetched, ".git", "config"),
		originConfig("file:///srv/source"))
	setModTime(t, filepath.Join(refetched, ".git", "config"), fetchTime.Add(-time.Second))
	setModTime(t, filepath.Join(refetched, ".git", "FETCH_HEAD"), fetchTime.Add(time.Hour))
	unreadable := writeClone(t, home, "repobbbbbbbb", shallowFetchHead, commitA+"\n")
	if err := os.Remove(filepath.Join(unreadable, ".git", "config")); err != nil {
		t.Fatal(err)
	}
	// Round 23, CodeRabbit: `git remote set-url origin https://new.example/x` with no fetch.
	newOrigin := writeClone(t, home, "repocccccccc", shallowFetchHead, commitA+"\n")
	testutil.WriteFile(t, filepath.Join(newOrigin, ".git", "config"),
		originConfig("https://new.example/x"))
	writeClone(t, home, "repodddddddd", shallowFetchHead, commitA+"\n")
	var rows []string
	for _, r := range run(t, roster(map[string]string{"alice": home}), table.QueryContext{}) {
		rows = append(rows, filepath.Base(r["cache_path"])+" "+r["repo_kind"]+" "+r["repo_host"]+
			" "+r["rev"]+" "+r["scan_complete"]+" "+r["warning"])
	}
	dropped := func(file string) string {
		return "    0 " + file + ": " + warnSentences[warnValuesDropped] + " [count=1]"
	}
	want := []string{"repoaaaaaaaa    0 ", "repoaaaaaaaa" + dropped(fetchHeadFile),
		"repoaaaaaaaa" + dropped(gitConfigFile), "repobbbbbbbb   v1.25.1 0 ",
		"repobbbbbbbb" + dropped(gitConfigFile), "repocccccccc   v1.25.1 0 ",
		"repocccccccc" + dropped(gitConfigFile),
		"repodddddddd remote github.com v1.25.1 1 "}
	if strings.Join(rows, "|") != strings.Join(want, "|") {
		t.Errorf("rows = %q\nwant %q", rows, want)
	}
}

// TestTheLocationIsTheOneTheRevisionWasFetchedFrom: .git/config is compared with the FETCH_HEAD
// time that showed the shallow clone, and its time is read again after its contents, so a `git
// remote set-url` and a fetch made during the scan, or a rewrite while .git/config is read,
// withhold the location rather than pair the revision read earlier with another host (Round 24,
// CodeRabbit).
func TestTheLocationIsTheOneTheRevisionWasFetchedFrom(t *testing.T) {
	home := filepath.Join(t.TempDir(), "alice")
	// A clone with no .git/config stops reading at its time, so its count of budget checks is
	// the check just before .git/config's time is read.
	missing := writeClone(t, home, "repoaaaaaaaa", shallowFetchHead, commitA+"\n")
	if err := os.Remove(filepath.Join(missing, ".git", "config")); err != nil {
		t.Fatal(err)
	}
	calls := 0
	counted := func() bool { calls++; return true }
	cloneRows(projectscan.HomeScope{Home: home, Continue: counted}, "",
		filepath.Join(cacheRel, "repoaaaaaaaa"), maxRows+1)
	beforeConfig := calls
	for name, at := range map[string]int{"repobbbbbbbb": beforeConfig, "repocccccccc": beforeConfig + 1} {
		clone := writeClone(t, home, name, shallowFetchHead, commitA+"\n")
		calls = 0
		rewrite := func() bool {
			calls++
			if calls == at {
				testutil.WriteFile(t, filepath.Join(clone, ".git", "config"),
					originConfig("https://new.example/x"))
				setModTime(t, filepath.Join(clone, ".git", "config"), fetchTime.Add(time.Hour))
				setModTime(t, filepath.Join(clone, ".git", "FETCH_HEAD"), fetchTime.Add(2*time.Hour))
			}
			return true
		}
		rows, stopped := cloneRows(projectscan.HomeScope{Home: home, Continue: rewrite}, "",
			filepath.Join(cacheRel, name), maxRows+1)
		if stopped || len(rows) != 2 || rows[0].Entry.RepoHost != "" || rows[0].Entry.Rev != "v1.25.1" ||
			rows[1].SourceFile != gitConfigFile {
			t.Errorf("%s: rows = %+v, want the revision with the location withheld", name, rows)
		}
	}
}

// TestAFetchDuringTheScanGivesNoRevision: FETCH_HEAD's time is read before its contents and
// compared with the time the order check reads, so a fetch that rewrites FETCH_HEAD after its
// contents are read withholds the revision rather than pair it with the other fetch's time
// (Round 25, CodeRabbit).
func TestAFetchDuringTheScanGivesNoRevision(t *testing.T) {
	home := filepath.Join(t.TempDir(), "alice")
	// A malformed FETCH_HEAD stops reading after its contents, so its count of budget checks is
	// the check just before they are read.
	writeClone(t, home, "repoaaaaaaaa", "not a fetch\n", commitA+"\n")
	calls := 0
	counted := func() bool { calls++; return true }
	cloneRows(projectscan.HomeScope{Home: home, Continue: counted}, "",
		filepath.Join(cacheRel, "repoaaaaaaaa"), maxRows+1)
	afterRead := calls + 1
	clone := writeClone(t, home, "repobbbbbbbb", shallowFetchHead, commitA+"\n")
	calls = 0
	refetch := func() bool {
		calls++
		if calls == afterRead {
			fetchHead := filepath.Join(clone, ".git", "FETCH_HEAD")
			testutil.WriteFile(t, fetchHead, strings.Replace(shallowFetchHead, "v1.25.1", "v2", 1))
			setModTime(t, fetchHead, fetchTime.Add(time.Second/4))
		}
		return true
	}
	rows, stopped := cloneRows(projectscan.HomeScope{Home: home, Continue: refetch}, "",
		filepath.Join(cacheRel, "repobbbbbbbb"), maxRows+1)
	if stopped || len(rows) != 3 || rows[0].Entry.Rev != "" || rows[0].Entry.RepoHost != "" ||
		rows[1].SourceFile != fetchHeadFile || rows[2].SourceFile != gitConfigFile {
		t.Errorf("rows = %+v, stopped = %v; want the clone with its revision and location withheld",
			rows, stopped)
	}
}

// TestAConfigAsOldAsTheFetchGivesNoLocation: a `git remote set-url` in the second of the fetch
// gives .git/config the fetch's time on a file system that keeps times to the second, so a
// .git/config modified at FETCH_HEAD's time withholds the location and keeps the revision
// (Round 25, CodeRabbit).
func TestAConfigAsOldAsTheFetchGivesNoLocation(t *testing.T) {
	home := filepath.Join(t.TempDir(), "alice")
	before := writeClone(t, home, "repoaaaaaaaa", shallowFetchHead, commitA+"\n")
	equal := writeClone(t, home, "repobbbbbbbb", shallowFetchHead, commitA+"\n")
	testutil.WriteFile(t, filepath.Join(equal, ".git", "config"), originConfig("https://new.example/x"))
	setModTime(t, filepath.Join(equal, ".git", "config"), fetchTime)
	byPath := map[string][]string{}
	for _, r := range run(t, roster(map[string]string{"alice": home}), table.QueryContext{}) {
		byPath[r["cache_path"]] = append(byPath[r["cache_path"]], r["repo_host"]+" "+r["rev"]+" "+
			r["scan_complete"]+" "+r["warning"])
	}
	for clone, want := range map[string][]string{
		before: {"github.com v1.25.1 1 "},
		equal:  {" v1.25.1 0 ", " " + configDropped},
	} {
		if got := byPath[clone]; strings.Join(got, "|") != strings.Join(want, "|") {
			t.Errorf("%s: rows = %q, want %q", filepath.Base(clone), got, want)
		}
	}
}

// TestOriginURL: the url of the one origin section, only in the form git remote add writes it.
func TestOriginURL(t *testing.T) {
	plain := originConfig("https://example.com/x")
	for _, testCase := range []struct {
		name, text, url string
	}{
		{"as written", plain, "https://example.com/x"},
		{"another remote", plain + "[remote \"upstream\"]\n\turl = https://other.example/x\n", "https://example.com/x"},
		{"a submodule", plain + "[submodule \"lib\"]\n\turl = https://other.example/lib\n", "https://example.com/x"},
		{"a comment", "# note\n" + plain, "https://example.com/x"},
		{"no remote", "[core]\n\tbare = false\n", ""},
		{"a second url", plain + "[remote \"origin\"]\n\turl = https://other.example/x\n", ""},
		{"a second url line", strings.Replace(plain, "\tfetch", "\turl = https://other.example/x\n\tfetch", 1), ""},
		{"tagOpt", plain + "\ttagOpt = --tags\n", ""},
		{"pushurl", plain + "\tpushurl = https://other.example/x\n", ""},
		{"a capitalized section", strings.Replace(plain, "[remote", "[Remote", 1), ""},
		{"the older spelling", strings.Replace(plain, "[remote \"origin\"]", "[remote.origin]", 1), ""},
		{"a key after the header", strings.Replace(plain, "[remote \"origin\"]", "[remote \"origin\"] url = x", 1), ""},
		{"insteadOf", plain + "[url \"https://other.example/\"]\n\tinsteadOf = https://example.com/\n", ""},
		{"an include", plain + "[include]\n\tpath = other\n", ""},
		{"includeIf", plain + "[includeIf \"gitdir:/x/\"]\n\tpath = other\n", ""},
		{"a continued line", strings.Replace(plain, "/x\n", "/x\\\n", 1), ""},
		{"a quoted value", originConfig("\"https://example.com/x#y\""), ""},
		{"an escape", originConfig("https://example.com/x\\ty"), ""},
		{"spaced differently", strings.Replace(plain, "\turl = ", "\turl=", 1), ""},
		{"an uppercase key", strings.Replace(plain, "\turl = ", "\tURL = ", 1), ""},
		{"empty", originConfig(""), ""},
		// Round 23: git reads a tab or a CR as white space in a header and skips a leading byte
		// order mark, so any byte outside the form git writes withholds the location.
		{"CR LF", strings.ReplaceAll(plain, "\n", "\r\n"), ""},
		{"a tab before an insteadOf subsection", plain + "[url\t\"https://evil.example/\"]\n\tinsteadOf = https://example.com/\n", ""},
		{"a tab before the origin subsection", plain + "[remote\t\"origin\"]\n\turl = https://evil.example/x\n", ""},
		{"a CR before an insteadOf subsection", plain + "[url\r\"https://evil.example/\"]\n\tinsteadOf = https://example.com/\n", ""},
		{"a leading byte order mark", "\xef\xbb\xbf[url \"https://evil.example/\"]\n\tinsteadOf = https://example.com/\n" + plain, ""},
		{"a leading CR", "\r[url \"https://evil.example/\"]\n\tinsteadOf = https://example.com/\n" + plain, ""},
		{"two spaces in a header", plain + "[url  \"https://evil.example/\"]\n\tinsteadOf = https://example.com/\n", ""},
		{"a key before any section", "\tname = x\n" + plain, ""},
		{"a tab in a comment", "#\tnote\n" + plain, ""},
		// Round 24, Gemini: a tab in a subsection name is a tab outside the one before a key.
		{"a tab in a subsection name", plain + "[branch \"a\tb\"]\n\tremote = origin\n", ""},
	} {
		url, ok := originURL(testCase.text)
		if url != testCase.url && ok || ok != (testCase.url != "") {
			t.Errorf("%s: originURL = %q, %v; want %q", testCase.name, url, ok, testCase.url)
		}
	}
}

// TestAFetchRecordKeepsOnlyItsValues: the revision and objects a FETCH_HEAD gives do not keep the
// file in memory, so 16 records of a 450 KB file retain less than one copy of it.
func TestAFetchRecordKeepsOnlyItsValues(t *testing.T) {
	var text strings.Builder
	text.WriteString(commitA + "\t\ttag 'v0' of https://example.com/a\n")
	for index := 1; index < 5000; index++ {
		text.WriteString(commitA + "\tnot-for-merge\ttag 'v" + strconv.Itoa(index) +
			"' of https://example.com/a\n")
	}
	data := []byte(text.String())
	records := make([]fetchRecord, 16)
	var before, after runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&before)
	for index := range records {
		records[index], _ = parseFetchHead(data)
	}
	runtime.GC()
	runtime.ReadMemStats(&after)
	if records[0].rev != "v0" {
		t.Fatalf("record = %+v, want rev v0", records[0])
	}
	if retained := int64(after.HeapAlloc) - int64(before.HeapAlloc); retained > int64(len(data)) {
		t.Errorf("16 records retain %d bytes, want under %d", retained, len(data))
	}
	runtime.KeepAlive(records)
}

// TestCacheStorageChecks: the store, a clone and an environment directory in a cloud storage
// provider's folder, or on a network or userspace filesystem the home is not on, are reported
// with where they are and not read, and on the home's own storage they are read.
func TestCacheStorageChecks(t *testing.T) {
	home := filepath.Join(t.TempDir(), "alice")
	network := writeClone(t, home, "repoaaaaaaaa", shallowFetchHead, commitA+"\n", "py_env-python3")
	mixed := writeClone(t, home, "repobbbbbbbb", shallowFetchHead, commitA+"\n", "py_env-python3",
		"node_env-default")
	plain := writeClone(t, home, "repocccccccc", shallowFetchHead, commitA+"\n", "py_env-python3")
	saved := seams
	t.Cleanup(func() { seams = saved })
	probes := map[string]error{
		filepath.Join(cacheRel, "repoaaaaaaaa"):                   fsscan.ErrNetworkFilesystem,
		filepath.Join(cacheRel, "repobbbbbbbb", "py_env-python3"): fsscan.ErrUserspaceFilesystem,
	}
	seams.ProbeProject = func(base, rel string) error {
		if err, found := probes[rel]; found {
			return err
		}
		return saved.ProbeProject(base, rel)
	}
	byPath := map[string][]string{}
	for _, r := range run(t, roster(map[string]string{"alice": home}), table.QueryContext{}) {
		byPath[r["project_path"]] = append(byPath[r["project_path"]], r["language"]+" "+
			r["scan_complete"]+" "+r["warning"])
	}
	for path, want := range map[string][]string{
		network: {" 0 " + warnSentences[warnCloneUnreadable] + " [reason=network_filesystem]"},
		mixed: {"node 0 ", " 0 " + warnSentences[warnCloneIncomplete] +
			" [reason=userspace_filesystem]"},
		plain: {"python 1 "},
	} {
		if got := byPath[path]; strings.Join(got, "|") != strings.Join(want, "|") {
			t.Errorf("%s: rows = %q, want %q", filepath.Base(path), got, want)
		}
	}
	// A constraint naming the clone on a network filesystem does not read it either, and still
	// gets the row that says why (Round 24, CodeRabbit).
	var named []string
	for _, r := range run(t, roster(map[string]string{"alice": home}), onPath(network)) {
		if r["source"] != "" {
			t.Errorf("row = %v, want no row read from the clone on a network filesystem", r)
		}
		if r["project_path"] == network {
			named = append(named, r["warning"])
		}
	}
	if want := warnSentences[warnCloneUnreadable] + " [reason=network_filesystem]"; len(named) != 1 ||
		named[0] != want {
		t.Errorf("rows at the named clone = %q, want one %q", named, want)
	}
	// On the home's own storage, a network filesystem is read.
	seams.ProbeProject = func(string, string) error { return fsscan.ErrNetworkFilesystem }
	all := func(string) bool { return true }
	always := func() bool { return true }
	rows := cacheRows(projectscan.HomeScope{Home: home, Storage: fsscan.ClassNetworkFilesystem,
		Wanted: all, Continue: always})
	if listed := countListed(rows); listed != 4 {
		t.Errorf("rows = %+v, want the 4 environments read on the home's own storage", rows)
	}
	// The store in a cloud storage provider's folder is one row, and nothing in it is opened.
	seams.ProbeProject = func(string, string) error {
		t.Error("a directory in a cloud storage provider's folder was probed")
		return nil
	}
	seams.UnderCloudStorage = func(rel string) bool { return rel == cacheRel }
	rows = cacheRows(projectscan.HomeScope{Home: home, Wanted: all, Continue: always})
	if len(rows) != 1 || rows[0].Warning.Code != warnCacheUnreadable ||
		rows[0].Warning.Class != fsscan.ClassCloudPlaceholder ||
		rows[0].ProjectPath != filepath.Join(home, cacheRel) {
		t.Errorf("rows = %+v, want one %s row with reason=cloud_placeholder", rows, warnCacheUnreadable)
	}
}

// countListed counts the rows that describe a cached hook repository.
func countListed(rows []row) int {
	listed := 0
	for _, r := range rows {
		if r.Entry.Listed() {
			listed++
		}
	}
	return listed
}

// TestCacheReadingStopsPastTheRowCap: the cache stops being read once it has listed one row
// more than the cap, inside a clone too, so no clone after that is read and none of its findings
// is reported, and a clone cut partway reads scan_complete = 0.
func TestCacheReadingStopsPastTheRowCap(t *testing.T) {
	home := filepath.Join(t.TempDir(), "alice")
	writeClone(t, home, "repoaaaaaaaa", shallowFetchHead, commitA+"\n", "py_env-python3")
	writeClone(t, home, "repobbbbbbbb", shallowFetchHead, commitA+"\n", "node_env-default",
		"py_env-python3")
	writeClone(t, home, "repocccccccc", commitA+"\t\ttag 'v1~' of https://example.com/x\n",
		commitA+"\n", "py_env-python3")
	writeClone(t, home, "repodddddddd", "", commitA+"\n")
	all := func(string) bool { return true }
	always := func() bool { return true }
	describe := func(rows []row) []string {
		var got []string
		for _, r := range rows {
			got = append(got, filepath.Base(r.ProjectPath)+" "+r.Entry.Language+" "+
				strconv.FormatBool(r.ScanComplete)+" "+string(r.Warning.Code))
		}
		return got
	}
	// A cap of 2 is reached after the second clone's two environments.
	rows := cacheRowsWithin(projectscan.HomeScope{Home: home, Wanted: all, Continue: always}, 2)
	want := []string{"repoaaaaaaaa python true ", "repobbbbbbbb node true ",
		"repobbbbbbbb python true "}
	if got := describe(rows); strings.Join(got, "|") != strings.Join(want, "|") {
		t.Errorf("cap 2: rows = %q, want %q", got, want)
	}
	// A cap of 1 is reached inside the second clone, whose second environment is not read.
	reads := 0
	counted := func() bool { reads++; return true }
	rows = cacheRowsWithin(projectscan.HomeScope{Home: home, Wanted: all, Continue: counted}, 1)
	want = []string{"repoaaaaaaaa python true ", "repobbbbbbbb node false "}
	if got := describe(rows); strings.Join(got, "|") != strings.Join(want, "|") {
		t.Errorf("cap 1: rows = %q, want %q", got, want)
	}
	// The store's probe and listing, and for each clone its probe, its listing, .git, FETCH_HEAD's
	// time and contents, .gitmodules, HEAD's log, .git/shallow, the times of FETCH_HEAD, HEAD's log and HEAD,
	// whether .git/logs/refs exists, HEAD, the times of .git/config and FETCH_HEAD, .git/config
	// and its environments' probes and install states: the first clone's one, and the second
	// clone's first.
	if reads != 38 {
		t.Errorf("cap 1: %d reads, want 38", reads)
	}

}

// TestAPreCommit2LocalRepository: pre-commit 2.x made the directory for local hooks a git
// repository with no fetch and the remote <<unknown>>, so a clone with a .git, no FETCH_HEAD,
// setup.py and that remote is local and its environments are listed, and one without setup.py
// or with another remote is a clone whose FETCH_HEAD is missing.
func TestAPreCommit2LocalRepository(t *testing.T) {
	home := filepath.Join(t.TempDir(), "alice")
	local := writeClone(t, home, "repoaaaaaaaa", "", "", "py_env-python3")
	testutil.WriteFile(t, filepath.Join(local, ".git", "HEAD"), "ref: refs/heads/master\n")
	testutil.WriteFile(t, filepath.Join(local, "py_env-python3", installStateV1File),
		`{"additional_dependencies": []}`)
	if err := os.Remove(filepath.Join(local, "py_env-python3", installStateV2File)); err != nil {
		t.Fatal(err)
	}
	testutil.WriteFile(t, filepath.Join(local, ".git", "config"), "[core]\n\tbare = false\n"+
		"[remote \"origin\"]\n\turl = <<unknown>>\n\tfetch = +refs/heads/*:refs/remotes/origin/*\n")
	fetching := writeClone(t, home, "repobbbbbbbb", "", "ref: refs/heads/master\n")
	// A clone of a hook repository with setup.py that has lost its FETCH_HEAD has the
	// repository's location as its remote, so it is not local.
	remote := writeClone(t, home, "repocccccccc", "", "", "py_env-python3")
	testutil.WriteFile(t, filepath.Join(remote, ".git", "HEAD"), commitA+"\n")
	testutil.WriteFile(t, filepath.Join(remote, ".git", "config"), "[core]\n\tbare = false\n"+
		"[remote \"origin\"]\n\turl = https://example.com/x\n")
	byPath := map[string][]string{}
	for _, r := range run(t, roster(map[string]string{"alice": home}), table.QueryContext{}) {
		byPath[r["project_path"]] = append(byPath[r["project_path"]], r["repo_kind"]+" "+
			r["language"]+" "+r["scan_complete"]+" "+r["warning"])
	}
	for path, want := range map[string][]string{
		local:    {"local python 1 "},
		fetching: {"  0 " + fetchHeadFile + ": " + warnSentences[warnGitFileMissing]},
		remote:   {"  0 " + fetchHeadFile + ": " + warnSentences[warnGitFileMissing]},
	} {
		if got := byPath[path]; strings.Join(got, "|") != strings.Join(want, "|") {
			t.Errorf("%s: rows = %q, want %q", filepath.Base(path), got, want)
		}
	}
}

// TestAnUninitializedCloneIsNotLocal: a clone directory with no .git and none of the files
// pre-commit writes for local hooks, as a clone is before pre-commit runs `git init` in it, is a
// clone whose FETCH_HEAD is missing, not a directory for local hooks.
func TestAnUninitializedCloneIsNotLocal(t *testing.T) {
	home := filepath.Join(t.TempDir(), "alice")
	empty := filepath.Join(home, cacheRel, "repoaaaaaaaa")
	if err := os.MkdirAll(empty, 0o700); err != nil {
		t.Fatal(err)
	}
	local := writeClone(t, home, "repobbbbbbbb", "", "", "node_env-system")
	byPath := map[string][]string{}
	for _, r := range run(t, roster(map[string]string{"alice": home}), table.QueryContext{}) {
		byPath[r["project_path"]] = append(byPath[r["project_path"]], r["repo_kind"]+" "+
			r["scan_complete"]+" "+r["warning"])
	}
	for path, want := range map[string][]string{
		empty: {" 0 " + fetchHeadFile + ": " + warnSentences[warnGitFileMissing]},
		local: {"local 1 "},
	} {
		if got := byPath[path]; strings.Join(got, "|") != strings.Join(want, "|") {
			t.Errorf("%s: rows = %q, want %q", filepath.Base(path), got, want)
		}
	}
}

// rowsAt runs the table for one named path and returns its cache rows and warnings there.
func rowsAt(t *testing.T, home, path string) []string {
	t.Helper()
	var got []string
	for _, r := range run(t, roster(map[string]string{"alice": home}), onPath(path)) {
		if r["project_path"] == path {
			got = append(got, r["repo_kind"]+" "+r["language"]+" "+r["scan_complete"]+" "+r["warning"])
		}
	}
	return got
}

// TestANamedCloneInACacheThatIsNotListed: a query that names a clone in a cache directory that is a
// symbolic link, cannot be listed or is stored elsewhere gets the cache directory's finding at the
// clone's path, not the sentence about a missing configuration.
func TestANamedCloneInACacheThatIsNotListed(t *testing.T) {
	home := filepath.Join(t.TempDir(), "alice")
	clone := writeClone(t, home, "repoaaaaaaaa", shallowFetchHead, commitA+"\n", "py_env-python3")
	check := func(reason string) {
		t.Helper()
		want := "  0 " + warnSentences[warnCacheUnreadable] + " [reason=" + reason + "]"
		if got := rowsAt(t, home, clone); len(got) != 1 || got[0] != want {
			t.Errorf("%s: rows = %q, want one %q", reason, got, want)
		}
	}
	saved := seams
	t.Cleanup(func() { seams = saved })
	seams.ProbeProject = func(base, rel string) error {
		if strings.HasPrefix(rel, cacheRel) {
			return fsscan.ErrNetworkFilesystem
		}
		return saved.ProbeProject(base, rel)
	}
	check("network_filesystem")
	seams = saved
	if runtime.GOOS == "windows" {
		return
	}
	store := filepath.Dir(clone)
	if os.Getuid() != 0 {
		t.Cleanup(func() { _ = os.Chmod(store, 0o700) })
		if err := os.Chmod(store, 0o300); err != nil {
			t.Fatal(err)
		}
		check("denied")
		if err := os.Chmod(store, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Rename(store, filepath.Join(home, "moved")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(home, "moved"), store); err != nil {
		t.Fatal(err)
	}
	check("refused_path")
}

// TestANamedClonePastTheListingCap: a clone the listing of the cache directory did not reach is
// opened by its name when a query names it, and a link there gets the findings about links and the
// cap. A name that is not there has no row of the cache.
func TestANamedClonePastTheListingCap(t *testing.T) {
	home := filepath.Join(t.TempDir(), "alice")
	store := filepath.Join(home, cacheRel)
	all := map[string]bool{}
	for index := range maxCacheEntries + 2 {
		name := fmt.Sprintf("repo%08d", index)
		all[name] = true
		if err := os.MkdirAll(filepath.Join(store, name), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	listed, _, truncated, err := fsscan.ListSubdirNamesAndLinks(home, cacheRel, maxCacheEntries)
	if err != nil || !truncated {
		t.Fatalf("truncated %v, error %v, want a cut listing", truncated, err)
	}
	for _, name := range listed {
		delete(all, name)
	}
	if len(all) != 2 {
		t.Fatalf("%d clones past the cap, want 2", len(all))
	}
	capped := "  0 " + warnSentences[warnCacheTruncated] + " [limit=" + strconv.Itoa(maxCacheEntries) + "]"
	for name := range all {
		clone := writeClone(t, home, name, shallowFetchHead, commitA+"\n", "py_env-python3")
		got := rowsAt(t, home, clone)
		sort.Strings(got)
		if strings.Join(got, "|") != capped+"|remote python 1 " {
			t.Errorf("past the cap: rows = %q, want the clone's row and the cap's", got)
		}
	}
	// A stop before the clone is looked for, and one before it is read, both keep the cap's finding.
	for name := range all {
		clone := filepath.Join(store, name)
		for allowed := 2; allowed <= 3; allowed++ {
			calls := 0
			rows := cacheRows(projectscan.HomeScope{Home: home, Storage: fsscan.ClassNone, Named: []string{clone},
				Wanted:   func(path string) bool { return path == clone },
				Continue: func() bool { calls++; return calls <= allowed }})
			if !slices.ContainsFunc(rows, func(r row) bool {
				return r.ProjectPath == clone && r.Warning.Code == warnCacheTruncated
			}) {
				t.Errorf("stopped after %d reads: rows = %+v, want the cap's finding at %s", allowed, rows, clone)
			}
		}
	}
	if runtime.GOOS != "windows" {
		for name := range all {
			link := filepath.Join(store, name)
			if err := os.RemoveAll(link); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(t.TempDir(), link); err != nil {
				t.Fatal(err)
			}
			got := rowsAt(t, home, link)
			if len(got) != 2 || !strings.HasPrefix(got[0], "  0 "+warnSentences[warnCacheLinks]) || got[1] != capped {
				t.Errorf("a link past the cap: rows = %q, want the links' finding and the cap's", got)
			}
		}
	}
	absent := rowsAt(t, home, filepath.Join(store, "repozzzzzzzz"))
	if want := "  0 " + warnSentences[projectscan.WarnNamedPathNoRows]; len(absent) != 1 || absent[0] != want {
		t.Errorf("absent: rows = %q, want one %q", absent, want)
	}
}

// TestFilesNobodyMayReadAreThere: pre-commit asks only whether .install_state_v2 exists, and the
// scan whether setup.py does, so neither has to be readable.
func TestFilesNobodyMayReadAreThere(t *testing.T) {
	if os.Getuid() == 0 || runtime.GOOS == "windows" {
		t.Skip("root reads every file, and Windows has no mode bits")
	}
	home := filepath.Join(t.TempDir(), "alice")
	installedClone := writeClone(t, home, "repoaaaaaaaa", shallowFetchHead, commitA+"\n", "py_env-python3")
	local := writeClone(t, home, "repobbbbbbbb", "", "", "node_env-system")
	// An environment that cannot be searched does not say whether the file is there.
	closed := writeClone(t, home, "repocccccccc", shallowFetchHead, commitA+"\n", "py_env-python3")
	t.Cleanup(func() { _ = os.Chmod(filepath.Join(closed, "py_env-python3"), 0o700) })
	for path, mode := range map[string]os.FileMode{
		filepath.Join(installedClone, "py_env-python3", installStateV2File): 0,
		filepath.Join(local, localRepoMarker):                               0,
		filepath.Join(closed, "py_env-python3"):                             0o400,
	} {
		if err := os.Chmod(path, mode); err != nil {
			t.Fatal(err)
		}
	}
	if got := rowsAt(t, home, closed); len(got) != 2 || got[0] != "remote  0 " ||
		got[1] != "  0 "+warnSentences[warnCloneIncomplete] {
		t.Errorf("an environment nobody may search: rows = %q, want the clone incomplete", got)
	}
	for clone, want := range map[string]string{installedClone: "remote python 1 ", local: "local node 1 "} {
		if got := rowsAt(t, home, clone); len(got) != 1 || got[0] != want {
			t.Errorf("%s: rows = %q, want one %q", filepath.Base(clone), got, want)
		}
	}
}
