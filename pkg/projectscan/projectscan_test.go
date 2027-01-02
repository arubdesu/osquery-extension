package projectscan

import (
	"context"
	"errors"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/macadmins/osquery-extension/pkg/devclients"
	"github.com/macadmins/osquery-extension/pkg/fsscan"
	"github.com/macadmins/osquery-extension/pkg/testutil"
	"github.com/macadmins/osquery-extension/pkg/utils"
)

// testEntry is one line of the fixture file.
type testEntry struct{ Name string }

func (entry testEntry) Listed() bool { return entry.Name != "" }

const fixtureFile = "marker.txt"

var fixtureSentences = Catalogue(Vocabulary{Row: "line row", Rows: "line rows", Items: "lines",
	File: "marker file", Files: "marker files", Sources: fixtureFile, Unread: "its marker file was not read"}, nil)

// fixtureScanner lists one row per non-empty line of marker.txt, and reports a finding for a line
// named "bad" without listing it.
func fixtureScanner() Scanner[testEntry, struct{}, []string] {
	return Scanner[testEntry, struct{}, []string]{
		Files:          []string{fixtureFile},
		MaxFileSize:    1 << 10,
		MaxRows:        100,
		MaxOutputBytes: 1 << 20,
		Parse: func(_ string, data []byte) Parsed[[]string] {
			var parsed Parsed[[]string]
			for line := range strings.FieldsSeq(string(data)) {
				if line == "bad" {
					parsed.Findings = append(parsed.Findings, Warning{Code: "fixture_bad_line"})
					continue
				}
				parsed.Value = append(parsed.Value, line)
			}
			return parsed
		},
		Build: func(_ devclients.Project, values [][]string) []Row[testEntry, struct{}] {
			var rows []Row[testEntry, struct{}]
			for _, name := range values[0] {
				rows = append(rows, Row[testEntry, struct{}]{Entry: testEntry{Name: name}})
			}
			return rows
		},
		Publish: func(r Row[testEntry, struct{}]) map[string]string {
			published := PublishBase(r, fixtureSentences, map[string]struct{}{fixtureFile: {}})
			published["name"] = r.Entry.Name
			return published
		},
	}
}

// fixtureRoster answers the users query with one login account per home. Every account is the
// account running the test, because the files under its home belong to that account and the owner
// check refuses them for any other identity.
func fixtureRoster(homes map[string]string) utils.OsqueryClienter {
	names := make([]string, 0, len(homes))
	for name := range homes {
		names = append(names, name)
	}
	slices.Sort(names)
	var rows []map[string]string
	uid, uuid := testutil.Account()
	for _, name := range names {
		rows = append(rows, map[string]string{"uid": uid, "uuid": uuid, "username": name,
			"directory": homes[name], "shell": "/bin/zsh"})
	}
	return &utils.MockOsqueryClienter{Data: map[string][]map[string]string{fsscan.UsersQuery: rows}}
}

// fixtureHome writes a home with one project recorded by Claude Code and returns both paths.
func fixtureHome(t *testing.T, marker string) (home, project string) {
	t.Helper()
	home = filepath.Join(t.TempDir(), "alice")
	project = filepath.Join(home, "svc")
	testutil.WriteFile(t, filepath.Join(project, fixtureFile), marker)
	testutil.WriteFile(t, filepath.Join(home, ".claude.json"),
		`{"projects":{`+strconv.Quote(project)+`:{}}}`)
	return home, project
}

func rowWarnings(rows []Row[testEntry, struct{}]) []Code {
	var codes []Code
	for _, r := range rows {
		if !r.Warning.Empty() {
			codes = append(codes, r.Warning.Code)
		}
	}
	return codes
}

// TestScanListsARecordedProject: a recorded project's file is parsed and listed, complete, under
// the account that recorded it, and a finding marks the listing incomplete beside a row naming
// the file.
func TestScanListsARecordedProject(t *testing.T) {
	home, project := fixtureHome(t, "one two")
	found := fixtureScanner().DiscoverAll(context.Background(), fixtureRoster(map[string]string{"alice": home}),
		nil, nil)
	if len(found) != 2 {
		t.Fatalf("rows = %+v, want two", found)
	}
	wantUID, _ := testutil.Account()
	for _, r := range found {
		if r.User != "alice" || r.UID != wantUID || r.ProjectPath != project || !r.ScanComplete {
			t.Errorf("row = %+v, want a complete row for alice in %s", r, project)
		}
	}

	home, _ = fixtureHome(t, "one bad")
	found = fixtureScanner().DiscoverAll(context.Background(), fixtureRoster(map[string]string{"alice": home}),
		nil, nil)
	if len(found) != 2 || found[0].Entry.Name != "one" || !found[0].Warning.Empty() ||
		found[0].ScanComplete || found[1].SourceFile != fixtureFile ||
		found[1].Warning.Code != "fixture_bad_line" {
		t.Errorf("rows = %+v, want an incomplete row for one and a finding about %s", found,
			fixtureFile)
	}
}

// TestAnUnusableSourceWithoutFindingsIsReported: a parser that refuses one of a project's files
// without a finding still leaves that project's listing incomplete, with a source_unusable row
// naming the file, beside the rows its other file lists.
func TestAnUnusableSourceWithoutFindingsIsReported(t *testing.T) {
	const other = "other.txt"
	scan := fixtureScanner()
	scan.Files = []string{fixtureFile, other}
	parse := scan.Parse
	scan.Parse = func(file string, data []byte) Parsed[[]string] {
		if file == other {
			return Parsed[[]string]{Unusable: true}
		}
		return parse(file, data)
	}
	home, project := fixtureHome(t, "one")
	testutil.WriteFile(t, filepath.Join(project, other), "unparseable")
	found := scan.DiscoverAll(context.Background(), fixtureRoster(map[string]string{"alice": home}),
		nil, nil)
	if len(found) != 2 || found[0].Entry.Name != "one" || found[0].ScanComplete ||
		found[1].Warning.Code != WarnSourceUnusable || found[1].SourceFile != other {
		t.Errorf("rows = %+v, want an incomplete row for one and a %s finding about %s", found,
			WarnSourceUnusable, other)
	}
}

// TestARosterFailureNamesEachRequestedPath: when osquery cannot be reached for the roster, a
// query naming project paths gets the failure once for each path, with that path as
// project_path, so the constraint keeps it; a path redaction would change gets none.
func TestARosterFailureNamesEachRequestedPath(t *testing.T) {
	failing := &utils.MockOsqueryClienter{Err: errors.New("users table unavailable")}
	named, secret := "/Users/alice/svc", "/Users/alice/ghp_"+strings.Repeat("a1", 12)
	found := fixtureScanner().DiscoverAll(context.Background(), failing, nil,
		map[string]struct{}{named: {}, secret: {}})
	if len(found) != 1 || found[0].ProjectPath != named || !found[0].NamedPath ||
		found[0].Warning.Code != WarnRosterUnreachable {
		t.Errorf("rows = %+v, want one %s row for %s", found, WarnRosterUnreachable, named)
	}
	if found = fixtureScanner().DiscoverAll(context.Background(), failing, nil, nil); len(found) != 1 ||
		found[0].ProjectPath != "" || found[0].Warning.Code != WarnRosterUnreachable {
		t.Errorf("unconstrained rows = %+v, want one %s row with no project_path", found,
			WarnRosterUnreachable)
	}
}

// TestScanCapsRows: the row cap keeps the rows that fit, marks them incomplete, and reports the
// cap for the account it stopped in and before the account after it.
func TestScanCapsRows(t *testing.T) {
	aliceHome, _ := fixtureHome(t, "one two three")
	bobHome, _ := fixtureHome(t, "four")
	found := fixtureScanner().DiscoverWithin(context.Background(),
		fixtureRoster(map[string]string{"alice": aliceHome, "bob": bobHome}), nil, nil,
		Limits{Rows: 2, Bytes: 1 << 20})
	listed := 0
	for _, r := range found {
		if r.Entry.Listed() {
			listed++
			if r.ScanComplete || r.User != "alice" {
				t.Errorf("kept row %+v, want an incomplete row for alice", r)
			}
		}
	}
	codes := rowWarnings(found)
	if listed != 2 || len(codes) != 2 || codes[0] != WarnRowLimitInHome || codes[1] != WarnRowLimitPreHome {
		t.Errorf("listed %d, warnings %v, want 2 rows then %s and %s", listed, codes,
			WarnRowLimitInHome, WarnRowLimitPreHome)
	}
}

// TestRowBytesCountsTheBraces: an object with no columns is two bytes, and one with a single
// column has no comma.
func TestRowBytesCountsTheBraces(t *testing.T) {
	scan := fixtureScanner()
	scan.Publish = func(Row[testEntry, struct{}]) map[string]string { return map[string]string{} }
	if got := scan.RowBytes(Row[testEntry, struct{}]{}, fsscan.UserHome{}); got != 2 {
		t.Errorf("empty row = %d bytes, want 2 for {}", got)
	}
	scan.Publish = func(Row[testEntry, struct{}]) map[string]string { return map[string]string{"a": "b"} }
	if got := scan.RowBytes(Row[testEntry, struct{}]{}, fsscan.UserHome{}); got != len(`{"a":"b"}`) {
		t.Errorf("one-column row = %d bytes, want %d", got, len(`{"a":"b"}`))
	}
}

// TestKeptRowsAreMeasuredIncomplete: a row the byte cap keeps is measured as it is kept, marked
// incomplete, so a table whose incomplete form is longer cannot overrun the cap by a byte.
func TestKeptRowsAreMeasuredIncomplete(t *testing.T) {
	scan := fixtureScanner()
	scan.Publish = func(r Row[testEntry, struct{}]) map[string]string {
		complete := "false"
		if r.ScanComplete {
			complete = "true"
		}
		return map[string]string{"name": r.Entry.Name, "scan_complete": complete}
	}
	row := Row[testEntry, struct{}]{Entry: testEntry{Name: "one"}, ScanComplete: true}
	completeSize := scan.RowBytes(row, fsscan.UserHome{})
	kept, _, byBytes := scan.keepListedRows([]Row[testEntry, struct{}]{row},
		Limits{Rows: 10, Bytes: completeSize}, fsscan.UserHome{})
	if len(kept) != 0 || !byBytes {
		t.Errorf("kept %+v, byBytes %v, want the row refused: incomplete it is one byte over", kept, byBytes)
	}
}

// TestScanReportsANamedPathItReadNothingFor: a project_path the query names inside a home that has
// no row for it is reported under the path the query wrote.
func TestScanReportsANamedPathItReadNothingFor(t *testing.T) {
	home, _ := fixtureHome(t, "one")
	empty := filepath.Join(home, "empty")
	testutil.WriteFile(t, filepath.Join(empty, "other.txt"), "x")
	found := fixtureScanner().DiscoverAll(context.Background(), fixtureRoster(map[string]string{"alice": home}),
		nil, map[string]struct{}{empty: {}})
	if len(found) != 1 || found[0].Warning.Code != WarnNamedPathNoRows || found[0].ProjectPath != empty ||
		!found[0].NamedPath {
		t.Errorf("rows = %+v, want one %s row for %s", found, WarnNamedPathNoRows, empty)
	}
}

// TestANamedPathKeepsTheReasonItWasNotRead: a finding about the account or the project is returned
// under the path the query names, because the filter drops a row with no project_path. Without the
// filter, projects are counted in one row.
func TestANamedPathKeepsTheReasonItWasNotRead(t *testing.T) {
	home, project := fixtureHome(t, "one")
	linked := filepath.Join(home, "linked")
	if err := os.Symlink(project, linked); err != nil {
		t.Skipf("creating a symlink needs a privilege here: %v", err)
	}
	testutil.WriteFile(t, filepath.Join(home, ".claude.json"), `{"projects":{`+strconv.Quote(linked)+`:{},`+
		strconv.Quote(filepath.Join(linked, "sub"))+`:{},`+strconv.Quote(filepath.Join(project, fixtureFile))+`:{}}}`)
	testutil.WriteFile(t, filepath.Join(home, "observed", "other.txt"), "x")
	probe := func(failing string, failure error) func() Seams {
		return func() Seams {
			seams := DefaultSeams()
			real := seams.ProbeProject
			seams.ProbeProject = func(home, rel string) error {
				if rel == failing {
					return failure
				}
				return real(home, rel)
			}
			return seams
		}
	}
	bob := map[string]struct{}{"bob": {}}
	for name, tc := range map[string]struct {
		seams func() Seams
		path  string
		users map[string]struct{}
		want  Code
	}{
		"a linked project":            {DefaultSeams, linked, nil, WarnProjectLinked},
		"a project behind a link":     {DefaultSeams, filepath.Join(linked, "sub"), nil, WarnProjectLinked},
		"a project that is a file":    {DefaultSeams, filepath.Join(project, fixtureFile), nil, WarnNamedPathNoRows},
		"a project that is denied":    {probe("svc", os.ErrPermission), project, nil, WarnProjectDirUnreadable},
		"a project on a server":       {probe("svc", fsscan.ErrNetworkFilesystem), project, nil, WarnProjectOnNetworkFS},
		"a home that is denied":       {probe(".", os.ErrPermission), project, nil, WarnHomeUnreadable},
		"an account that is not here": {DefaultSeams, project, bob, WarnAccountNotInRoster},
		"a home that is gone":         {DefaultSeams, filepath.Join(home+"-gone", "x"), nil, WarnAccountNotInspected},
		"an observed project":         {DefaultSeams, filepath.Join(home, "observed"), nil, "fixture_observed"},
	} {
		scan := fixtureScanner()
		scan.Seams = tc.seams
		scan.ObserveCode = "fixture_observed"
		scan.Observe = func(_ string, _ fsscan.ErrClass, rel string) bool { return rel == "observed" }
		var kept []Code
		for _, r := range scan.DiscoverAll(context.Background(), fixtureRoster(map[string]string{"alice": home, "carol": home + "-gone"}),
			tc.users, map[string]struct{}{tc.path: {}}) {
			if PublishedProjectPath(r) == tc.path {
				kept = append(kept, r.Warning.Code)
			}
		}
		if !slices.Equal(kept, []Code{tc.want}) {
			t.Errorf("%s: rows with the path = %v, want %v", name, kept, tc.want)
		}
	}
	found := fixtureScanner().DiscoverAll(context.Background(),
		fixtureRoster(map[string]string{"alice": home}), nil, nil)
	if len(found) != 1 || found[0].Warning != (Warning{Code: WarnProjectLinked, Count: 2}) {
		t.Errorf("rows = %+v, want one %s row with a count of 2", found, WarnProjectLinked)
	}
}

// TestANamedPathTakesNoReasonFromAnotherAccount: two accounts share a name, and one has no home,
// and a third has no name. A path in the other's home is answered for that one alone.
func TestANamedPathTakesNoReasonFromAnotherAccount(t *testing.T) {
	home, _ := fixtureHome(t, "one")
	empty := filepath.Join(home, "empty")
	testutil.WriteFile(t, filepath.Join(empty, "other.txt"), "x")
	uid, uuid := testutil.Account()
	account := func(uid, uuid, home string) map[string]string {
		return map[string]string{"uid": uid, "uuid": uuid, "username": "alice", "directory": home, "shell": "/bin/zsh"}
	}
	unnamed := account("4243", "S-1-5-21-4243", filepath.Join(filepath.Dir(home), "ghost"))
	unnamed["username"] = ""
	clienter := &utils.MockOsqueryClienter{Data: map[string][]map[string]string{fsscan.UsersQuery: {
		unnamed, account("4242", "S-1-5-21-4242", filepath.Join(filepath.Dir(home), "gone")), account(uid, uuid, home)}}}
	var kept []Row[testEntry, struct{}]
	for _, r := range fixtureScanner().DiscoverAll(context.Background(), clienter,
		map[string]struct{}{"alice": {}}, map[string]struct{}{empty: {}}) {
		if r.ProjectPath == empty {
			kept = append(kept, r)
		}
	}
	if len(kept) != 1 || kept[0].UID != uid || kept[0].Warning.Code != WarnNamedPathNoRows {
		t.Errorf("rows with the path = %+v, want one %s row for uid %s", kept, WarnNamedPathNoRows, uid)
	}
}

// TestANamedPathAnswersEachAccountByIdentity: an account with no uid keeps its own answer beside
// another of its name, a home written with .. owns no path, and an observed project that a cap left
// without rows still says so.
func TestANamedPathAnswersEachAccountByIdentity(t *testing.T) {
	home, project := fixtureHome(t, "one two")
	empty := filepath.Join(home, "empty")
	testutil.WriteFile(t, filepath.Join(empty, "other.txt"), "x")
	uid, uuid := testutil.Account()
	account := func(name, uid, uuid, home string) map[string]string {
		return map[string]string{"uid": uid, "uuid": uuid, "username": name, "directory": home, "shell": "/bin/zsh"}
	}
	gone := filepath.Join(filepath.Dir(home), "gone")
	const observation = Code("fixture_observed")
	for name, tc := range map[string]struct {
		roster []map[string]string
		user   string
		path   string
		bytes  int
		want   []Code
	}{
		"no uid": {[]map[string]string{account("alice", "", "", home), account("alice", "4242", "S-1-5-21-4242", gone)},
			"alice", empty, 1 << 20, []Code{WarnNamedPathNoRows}},
		"no uid, beside an account with no name": {[]map[string]string{account("", "4243", "S-1-5-21-4243", gone),
			account("alice", "", "", home)}, "alice", empty, 1 << 20, []Code{WarnNamedPathNoRows}},
		"one account listed with two homes": {[]map[string]string{account("alice", uid, uuid, home),
			account("alice", uid, uuid, gone)}, "alice", empty, 1 << 20, []Code{WarnNamedPathNoRows}},
		"a home with ..": {[]map[string]string{account("bob", "4242", "S-1-5-21-4242", gone+"/../alice")},
			"", empty, 1 << 20, []Code{WarnNamedPathOutsideHomes}},
		"an observed project whose rows do not fit": {[]map[string]string{account("alice", uid, uuid, home)},
			"", project, 1, []Code{observation, WarnOutputSizeInHome}},
		"one of the name outside, one without a home": {[]map[string]string{account("alice", uid, uuid, home),
			account("alice", "4242", "S-1-5-21-4242", gone)}, "alice", filepath.Join(filepath.Dir(home), "outside"),
			1 << 20, []Code{WarnAccountNotInspected, WarnNamedPathOutsideHomes}},
		"an observed project with rows": {[]map[string]string{account("alice", uid, uuid, home)},
			"", project, 1 << 20, []Code{observation}},
	} {
		scan := fixtureScanner()
		scan.ObserveCode = observation
		scan.Observe = func(_ string, _ fsscan.ErrClass, rel string) bool { return rel == "svc" }
		var users map[string]struct{}
		if tc.user != "" {
			users = map[string]struct{}{tc.user: {}}
		}
		clienter := &utils.MockOsqueryClienter{Data: map[string][]map[string]string{fsscan.UsersQuery: tc.roster}}
		var kept []Code
		for _, r := range scan.DiscoverWithin(context.Background(), clienter, users,
			map[string]struct{}{tc.path: {}}, Limits{Rows: 10, Bytes: tc.bytes}) {
			if r.ProjectPath == tc.path && !r.Warning.Empty() {
				kept = append(kept, r.Warning.Code)
			}
		}
		if !slices.Equal(kept, tc.want) {
			t.Errorf("%s: warnings with the path = %v, want %v", name, kept, tc.want)
		}
	}
}

// TestAnUnreadableHomeExplainsOnlyThePathsInIt: with several named paths, one outside a home that
// could not be opened is not explained by it.
func TestAnUnreadableHomeExplainsOnlyThePathsInIt(t *testing.T) {
	home, project := fixtureHome(t, "one")
	outside := filepath.Join(filepath.Dir(home), "outside")
	scan := fixtureScanner()
	scan.Seams = func() Seams {
		seams := DefaultSeams()
		seams.ProbeProject = func(string, string) error { return os.ErrPermission }
		return seams
	}
	found := map[string][]Code{}
	for _, r := range scan.DiscoverAll(context.Background(), fixtureRoster(map[string]string{"alice": home}),
		map[string]struct{}{"alice": {}}, map[string]struct{}{project: {}, outside: {}}) {
		found[r.ProjectPath] = append(found[r.ProjectPath], r.Warning.Code)
	}
	want := map[string][]Code{project: {WarnHomeUnreadable}, outside: {WarnNamedPathOutsideHomes}}
	if !maps.EqualFunc(found, want, slices.Equal[[]Code]) {
		t.Errorf("rows by path = %v, want %v", found, want)
	}
}

// TestAStopBeforeAHomeExplainsOnlyThePathsInIt: a cap spent before a home is scanned is why a path
// in it has no rows, and not why one outside it has none.
func TestAStopBeforeAHomeExplainsOnlyThePathsInIt(t *testing.T) {
	home, project := fixtureHome(t, "one")
	outside := filepath.Join(filepath.Dir(home), "outside")
	for path, want := range map[string]Code{project: WarnRowLimitPreHome, outside: WarnNamedPathOutsideHomes} {
		found := fixtureScanner().DiscoverWithin(context.Background(), fixtureRoster(map[string]string{"alice": home}),
			map[string]struct{}{"alice": {}}, map[string]struct{}{path: {}}, Limits{Rows: 0, Bytes: 1 << 20})
		var kept []Code
		for _, r := range found {
			if r.ProjectPath == path {
				kept = append(kept, r.Warning.Code)
			}
		}
		if !slices.Equal(kept, []Code{want}) {
			t.Errorf("%s: warnings with the path = %v, want %v", path, kept, want)
		}
	}
}

// TestAStopIsReportedUnderTheNamedPathItCut: a cap that keeps some of a named project's rows, or none
// of the ones after it, is reported under each of those paths and not under one already read.
func TestAStopIsReportedUnderTheNamedPathItCut(t *testing.T) {
	home, project := fixtureHome(t, "one two three")
	before, after := filepath.Join(home, "a-empty"), filepath.Join(home, "zzz")
	testutil.WriteFile(t, filepath.Join(before, "other.txt"), "x")
	testutil.WriteFile(t, filepath.Join(after, fixtureFile), "four")
	found := map[string][]string{}
	for _, r := range fixtureScanner().DiscoverWithin(context.Background(),
		fixtureRoster(map[string]string{"alice": home}), nil,
		map[string]struct{}{before: {}, project: {}, after: {}}, Limits{Rows: 2, Bytes: 1 << 20}) {
		found[r.ProjectPath] = append(found[r.ProjectPath], r.Entry.Name+string(r.Warning.Code))
	}
	limit := string(WarnRowLimitInHome)
	want := map[string][]string{before: {string(WarnNamedPathNoRows)}, project: {"one", "two", limit}, after: {limit}}
	if !maps.EqualFunc(found, want, slices.Equal[[]string]) {
		t.Errorf("rows by path = %v, want %v", found, want)
	}
}

func TestWarningRender(t *testing.T) {
	w := Warning{Code: WarnWorkspaceListTruncated, Count: 3, Limit: 500, Line: 7,
		Class: fsscan.ClassTooLarge, Reason: fsscan.OmittedHomeMissing}
	want := fixtureSentences[WarnWorkspaceListTruncated] +
		" [count=3; limit=500; line=7; reason=" + string(fsscan.ClassTooLarge) + "; reason=home_missing]"
	if got := w.Render(fixtureSentences); got != want {
		t.Errorf("render = %q, want %q", got, want)
	}
	if got := (Warning{}).Render(fixtureSentences); got != "" {
		t.Errorf("empty warning rendered %q", got)
	}
	if got := (Warning{Code: "invented"}).Render(fixtureSentences); got != "unclassified finding (invented)" {
		t.Errorf("unknown code rendered %q", got)
	}
}

// TestCatalogueUsesTheTablesVocabulary: no placeholder survives, the table's own sentence for a
// code replaces the scan's, and every sentence renders as itself.
func TestCatalogueUsesTheTablesVocabulary(t *testing.T) {
	sentences := Catalogue(Vocabulary{Row: "provider row", Rows: "provider rows", Items: "providers",
		File: "lock file", Files: "lock files", Sources: ".terraform.lock.hcl",
		Unread: "its lock file was not read"},
		map[Code]string{WarnSourceTooLarge: "replaced"})
	if len(sentences) != len(sentenceTemplates) {
		t.Errorf("catalogue holds %d sentences, want %d", len(sentences), len(sentenceTemplates))
	}
	for code, sentence := range sentences {
		if sentence == "" || strings.ContainsAny(sentence, "{}") ||
			(Warning{Code: code}).Render(sentences) != sentence {
			t.Errorf("%s renders from %q", code, sentence)
		}
	}
	if sentences[WarnSourceTooLarge] != "replaced" ||
		!strings.Contains(sentences[WarnRowLimitInHome], "provider rows") ||
		!strings.Contains(sentences[WarnNamedPathNoRows], ".terraform.lock.hcl") {
		t.Errorf("vocabulary or override not applied: %q", sentences)
	}
}
