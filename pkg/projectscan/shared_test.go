package projectscan

import (
	"context"
	"io/fs"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/macadmins/osquery-extension/pkg/fsscan"
	"github.com/macadmins/osquery-extension/pkg/testutil"
	"github.com/macadmins/osquery-extension/pkg/utils"
)

// TestSharedRowsAreCappedPerAccount: SharedRows is called once, after the homes, with the
// requested accounts, and its rows keep their own labels. The caps apply with what the homes
// left, one account at a time, and a cap is reported under each account that met it. A Scanner
// that reads projects calls it too.
func TestSharedRowsAreCappedPerAccount(t *testing.T) {
	aliceHome := filepath.Join(t.TempDir(), "alice")
	bobHome := filepath.Join(t.TempDir(), "bob")
	testutil.WriteFile(t, filepath.Join(aliceHome, fixtureFile), "one")
	testutil.WriteFile(t, filepath.Join(bobHome, fixtureFile), "two")
	called, sharedCalls := 0, 0
	var seen []string
	scan := homeOnlyScanner(&called)
	scan.SharedRows = func(_ context.Context, accounts []fsscan.UserHome,
		_ time.Time) []Row[testEntry, struct{}] {
		sharedCalls++
		seen = nil
		for _, account := range accounts {
			seen = append(seen, account.Name)
		}
		label := func(name, entry string) Row[testEntry, struct{}] {
			return Row[testEntry, struct{}]{User: name, Entry: testEntry{Name: entry},
				ScanComplete: true}
		}
		return []Row[testEntry, struct{}]{label("bob", "shared-b1"), label("alice", "shared-a1"),
			label("bob", "shared-b2"), {Warning: Warning{Code: WarnSourceUnreadable}}}
	}
	roster := fixtureRoster(map[string]string{"alice": aliceHome, "bob": bobHome})
	found := scan.DiscoverAll(context.Background(), roster, map[string]struct{}{"bob": {}}, nil)
	if sharedCalls != 1 || len(seen) != 1 || seen[0] != "bob" {
		t.Errorf("SharedRows called %d times with %v, want once with bob", sharedCalls, seen)
	}
	if len(found) != 5 || found[1].Entry.Name != "shared-b1" || found[1].User != "bob" ||
		found[3].Entry.Name != "shared-a1" || found[3].User != "alice" {
		t.Errorf("rows = %+v, want bob's home row, then the shared rows grouped by account", found)
	}

	// Two rows fit: bob's home row and one shared row of bob's. bob's second shared row meets the
	// cap, and so does alice's row.
	found = scan.DiscoverWithin(context.Background(), roster, map[string]struct{}{"bob": {}},
		nil, Limits{Rows: 2, Bytes: 1 << 20})
	var listed []string
	capped := map[string]bool{}
	for _, r := range found {
		if r.Entry.Listed() {
			listed = append(listed, r.Entry.Name)
		}
		if r.Warning.Code == WarnRowLimitInHome {
			capped[r.User] = true
		}
	}
	if strings.Join(listed, ",") != "two,shared-b1" || !capped["bob"] || !capped["alice"] {
		t.Errorf("listed %v, capped %v, want two,shared-b1 and a cap for bob and alice", listed,
			capped)
	}

	sharedCalls = 0
	projects := fixtureScanner()
	projects.SharedRows = scan.SharedRows
	projects.DiscoverAll(context.Background(), roster, nil, nil)
	if sharedCalls != 1 || len(seen) != 2 {
		t.Errorf("a project Scanner called SharedRows %d times with %v, want once with both",
			sharedCalls, seen)
	}
}

// TestSharedRowsAreNotListedWhenNothingCanBeKept: once the query is cancelled or a cap or the
// deadline is spent, SharedRows is not called, an account the homes already told is not told
// again, and an account they did not tell gets the before-shared-directory finding.
func TestSharedRowsAreNotListedWhenNothingCanBeKept(t *testing.T) {
	aliceHome := filepath.Join(t.TempDir(), "alice")
	bobHome := filepath.Join(t.TempDir(), "bob")
	testutil.WriteFile(t, filepath.Join(aliceHome, fixtureFile), "a b")
	testutil.WriteFile(t, filepath.Join(bobHome, fixtureFile), "c")
	called, sharedCalls := 0, 0
	scan := homeOnlyScanner(&called)
	scan.SharedRows = func(_ context.Context, accounts []fsscan.UserHome,
		_ time.Time) []Row[testEntry, struct{}] {
		sharedCalls++
		var rows []Row[testEntry, struct{}]
		for _, account := range accounts {
			rows = append(rows, Row[testEntry, struct{}]{User: account.Name, UID: account.UID,
				UserID: account.ID, Entry: testEntry{Name: "shared"}, ScanComplete: true})
		}
		return rows
	}
	codes := func(found []Row[testEntry, struct{}], user string) []string {
		var out []string
		for _, r := range found {
			if r.User == user && r.Warning.Code != "" {
				out = append(out, string(r.Warning.Code))
			}
		}
		return out
	}
	// alice's two rows meet a cap of one, which she is told once, and the shared directory is
	// not listed.
	roster := fixtureRoster(map[string]string{"alice": aliceHome, "bob": bobHome})
	found := scan.DiscoverWithin(context.Background(), roster, map[string]struct{}{"alice": {}},
		nil, Limits{Rows: 1, Bytes: 1 << 20})
	if got := codes(found, "alice"); sharedCalls != 0 || len(got) != 1 ||
		got[0] != string(WarnRowLimitInHome) {
		t.Errorf("SharedRows called %d times, alice told %v, want none and one cap", sharedCalls,
			got)
	}
	// bob's one row fits a cap of one exactly, so no home told him, and the shared directory's
	// rows for him would not fit. He is told that only the shared directory was not listed.
	found = scan.DiscoverWithin(context.Background(), roster, map[string]struct{}{"bob": {}},
		nil, Limits{Rows: 1, Bytes: 1 << 20})
	if got := codes(found, "bob"); sharedCalls != 0 || len(got) != 1 ||
		got[0] != string(WarnRowLimitPreShared) {
		t.Errorf("SharedRows called %d times, bob told %v, want none and the before-shared cap",
			sharedCalls, got)
	}
	// alias shares alice's identity and home and is scanned first, so the homes tell alice of the
	// cap before her cached rows and leave one row of room. alias's shared row takes it, and
	// alice, already told, is not told again when her shared row does not fit.
	found = scan.DiscoverWithin(context.Background(),
		fixtureRoster(map[string]string{"alias": aliceHome, "alice": aliceHome}), nil, nil,
		Limits{Rows: 3, Bytes: 1 << 20})
	if got := codes(found, "alice"); sharedCalls != 1 || len(got) != 1 ||
		got[0] != string(WarnRowLimitPreHome) {
		t.Errorf("SharedRows called %d times, alice told %v, want once and the before-home cap",
			sharedCalls, got)
	}
	sharedCalls = 0
	accounts := []fsscan.UserHome{{Name: "bob", UID: "1", ID: "1", Path: bobHome}}
	room := Limits{Rows: 10, Bytes: 1 << 20}
	found = scan.sharedRows(context.Background(), accounts, time.Now().Add(-time.Second), room,
		room, nil)
	if got := codes(found, "bob"); sharedCalls != 0 || len(got) != 1 ||
		got[0] != string(WarnBudgetExhaustedPreShared) {
		t.Errorf("past the deadline: SharedRows called %d times, bob told %v", sharedCalls, got)
	}
	cancelled, cancel := context.WithCancel(context.Background())
	cancel()
	found = scan.sharedRows(cancelled, accounts, time.Now().Add(time.Minute), room, room, nil)
	if got := codes(found, "bob"); sharedCalls != 0 || len(got) != 1 ||
		got[0] != string(WarnCancelledPreShared) {
		t.Errorf("cancelled: SharedRows called %d times, bob told %v", sharedCalls, got)
	}
}

// TestSharedRowsAreListedWithNoAccounts: a query none of whose accounts has a home on the roster
// still calls SharedRows once, with no accounts and the query's deadline, also when that deadline
// has passed or the query is cancelled, since only SharedRows can report the stop, and its rows
// are within the caps. A query with a project_path constraint does not call it.
func TestSharedRowsAreListedWithNoAccounts(t *testing.T) {
	called, sharedCalls := 0, 0
	scan := homeOnlyScanner(&called)
	var deadline time.Time
	scan.SharedRows = func(_ context.Context, accounts []fsscan.UserHome,
		until time.Time) []Row[testEntry, struct{}] {
		sharedCalls++
		deadline = until
		if len(accounts) != 0 {
			t.Errorf("SharedRows got accounts %+v, want none", accounts)
		}
		shared := Row[testEntry, struct{}]{User: "service", UID: "7", UserID: "7",
			Entry: testEntry{Name: "shared"}, ScanComplete: true}
		return []Row[testEntry, struct{}]{shared, shared, shared}
	}
	missing := fixtureRoster(map[string]string{"alice": filepath.Join(t.TempDir(), "missing")})
	for name, test := range map[string]struct {
		limits Limits
		listed int
		code   Code
	}{
		"within the caps": {Limits{Rows: 3, Bytes: 1 << 20}, 3, ""},
		"the row cap":     {Limits{Rows: 2, Bytes: 1 << 20}, 2, WarnRowLimitInHome},
		"the byte cap":    {Limits{Rows: 3, Bytes: 1}, 0, WarnOutputSizeInHome},
	} {
		sharedCalls = 0
		listed, told := 0, Code("")
		for _, r := range scan.DiscoverWithin(context.Background(), missing, nil, nil, test.limits) {
			switch {
			case r.Entry.Listed():
				listed++
			case r.User == "service":
				told = r.Warning.Code
			}
		}
		if sharedCalls != 1 || listed != test.listed || told != test.code {
			t.Errorf("%s: SharedRows called %d times, %d rows, told %q, want once, %d and %q", name,
				sharedCalls, listed, told, test.listed, test.code)
		}
	}
	cancelled, cancel := context.WithCancel(context.Background())
	cancel()
	past, room := time.Now().Add(-time.Second), Limits{Rows: 3, Bytes: 1 << 20}
	for _, ctx := range []context.Context{context.Background(), cancelled} {
		sharedCalls = 0
		scan.sharedRows(ctx, nil, past, room, room, nil)
		if sharedCalls != 1 || !deadline.Equal(past) {
			t.Errorf("a stop: SharedRows called %d times with deadline %v, want once with %v",
				sharedCalls, deadline, past)
		}
	}
	sharedCalls = 0
	scan.DiscoverWithin(context.Background(), missing, nil, map[string]struct{}{"/nowhere": {}}, room)
	if sharedCalls != 0 {
		t.Errorf("a project_path constraint: SharedRows called %d times, want none", sharedCalls)
	}
}

// TestACancellationBeforeSharedRowsIsReported: a query cancelled during the last home leaves the
// shared directory unlisted, so an earlier account whose home scan finished is told that its
// rows there are not listed, and the account the cancellation stopped is not told twice.
func TestACancellationBeforeSharedRowsIsReported(t *testing.T) {
	aliceHome := filepath.Join(t.TempDir(), "alice")
	bobHome := filepath.Join(t.TempDir(), "bob")
	testutil.WriteFile(t, filepath.Join(aliceHome, fixtureFile), "a")
	testutil.WriteFile(t, filepath.Join(bobHome, fixtureFile), "b")
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	called, sharedCalls := 0, 0
	scan := homeOnlyScanner(&called)
	homeRows := scan.HomeRows
	scan.HomeRows = func(scope HomeScope) []Row[testEntry, struct{}] {
		if scope.Home == bobHome {
			cancel()
		}
		return homeRows(scope)
	}
	scan.SharedRows = func(context.Context, []fsscan.UserHome, time.Time) []Row[testEntry, struct{}] {
		sharedCalls++
		return nil
	}
	found := scan.DiscoverAll(ctx, fixtureRoster(map[string]string{"alice": aliceHome,
		"bob": bobHome}), nil, nil)
	told := map[string][]Code{}
	for _, r := range found {
		if !r.Warning.Empty() {
			told[r.User] = append(told[r.User], r.Warning.Code)
		}
	}
	want := map[string][]Code{"alice": {WarnCancelledPreShared}, "bob": {WarnCancelledInHome}}
	if sharedCalls != 0 || !reflect.DeepEqual(told, want) {
		t.Errorf("SharedRows called %d times, told %v, want none and %v", sharedCalls, told, want)
	}
}

// TestAProjectPathConstraintSkipsSharedRows: no row of a directory outside every home has a
// project_path a constraint can name, so a query with one does not list the shared directory. A
// named path outside every home gets only the finding that nothing was read for it, and one in a
// project gets only the project's rows.
func TestAProjectPathConstraintSkipsSharedRows(t *testing.T) {
	home, project := fixtureHome(t, "one")
	shared := filepath.Join(filepath.Dir(home), "shared", "bin")
	sharedCalls := 0
	scan := fixtureScanner()
	scan.SharedRows = func(_ context.Context, accounts []fsscan.UserHome,
		_ time.Time) []Row[testEntry, struct{}] {
		sharedCalls++
		return []Row[testEntry, struct{}]{{User: accounts[0].Name, ProjectPath: shared,
			Entry: testEntry{Name: "tool"}, ScanComplete: true}}
	}
	roster := fixtureRoster(map[string]string{"alice": home})
	for named, want := range map[string][]string{
		shared:  {string(WarnNamedPathOutsideHomes)},
		project: {"one"},
	} {
		found := scan.DiscoverAll(context.Background(), roster, nil, map[string]struct{}{named: {}})
		var got []string
		for _, r := range found {
			if r.Entry.Listed() {
				got = append(got, r.Entry.Name)
			} else {
				got = append(got, string(r.Warning.Code))
			}
		}
		if sharedCalls != 0 || !reflect.DeepEqual(got, want) {
			t.Errorf("project_path = %s: SharedRows called %d times, rows %v, want none and %v",
				named, sharedCalls, got, want)
		}
	}
}

// TestAStopSharedRowsReportsTellsItsAccount: a stop SharedRows reports under an account's name
// alone takes the account's uid and user_id, and a cap the shared rows then meet is not reported
// to that account a second time.
func TestAStopSharedRowsReportsTellsItsAccount(t *testing.T) {
	home := filepath.Join(t.TempDir(), "alice")
	testutil.WriteFile(t, filepath.Join(home, fixtureFile), "a")
	called := 0
	scan := homeOnlyScanner(&called)
	var account fsscan.UserHome
	scan.SharedRows = func(_ context.Context, accounts []fsscan.UserHome,
		_ time.Time) []Row[testEntry, struct{}] {
		account = accounts[0]
		listed := func(name string) Row[testEntry, struct{}] {
			return Row[testEntry, struct{}]{User: account.Name, UID: account.UID,
				UserID: account.ID, Entry: testEntry{Name: name}, ScanComplete: true}
		}
		return []Row[testEntry, struct{}]{
			{User: account.Name, Warning: Warning{Code: WarnBudgetExhaustedInHome}},
			listed("tool-1"), listed("tool-2"),
		}
	}
	found := scan.DiscoverWithin(context.Background(), fixtureRoster(map[string]string{"alice": home}),
		nil, nil, Limits{Rows: 2, Bytes: 1 << 20})
	var stops []Row[testEntry, struct{}]
	for _, r := range found {
		if !r.Warning.Empty() {
			stops = append(stops, r)
		}
	}
	if len(stops) != 1 || stops[0].Warning.Code != WarnBudgetExhaustedInHome ||
		stops[0].UID != account.UID || stops[0].UserID != account.ID {
		t.Errorf("stop rows = %+v, want SharedRows' one stop with the account's uid and user_id",
			stops)
	}
}

// TestACapLeavesAWholeSharedDirectoryComplete: a cap that cuts one shared directory's rows of an
// account leaves the rows of another directory of the account's that fit whole complete, and the
// kept rows of the cut directory incomplete.
func TestACapLeavesAWholeSharedDirectoryComplete(t *testing.T) {
	home := filepath.Join(t.TempDir(), "alice")
	testutil.WriteFile(t, filepath.Join(home, fixtureFile), "")
	called := 0
	scan := homeOnlyScanner(&called)
	scan.SharedRows = func(_ context.Context, accounts []fsscan.UserHome,
		_ time.Time) []Row[testEntry, struct{}] {
		listed := func(dir, name string) Row[testEntry, struct{}] {
			return Row[testEntry, struct{}]{User: accounts[0].Name, UID: accounts[0].UID,
				UserID: accounts[0].ID, ProjectPath: dir, Entry: testEntry{Name: name},
				ScanComplete: true}
		}
		return []Row[testEntry, struct{}]{listed("/shared/a", "a1"), listed("/shared/b", "b1"),
			listed("/shared/b", "b2")}
	}
	found := scan.DiscoverWithin(context.Background(), fixtureRoster(map[string]string{"alice": home}),
		nil, nil, Limits{Rows: 2, Bytes: 1 << 20})
	complete := map[string]bool{}
	for _, r := range found {
		if r.Entry.Listed() {
			complete[r.Entry.Name] = r.ScanComplete
		}
	}
	if want := map[string]bool{"a1": true, "b1": false}; !reflect.DeepEqual(complete, want) {
		t.Errorf("complete = %v, want %v", complete, want)
	}
}

// TestASharedRowNamingADuplicatedUsernameKeepsTheNameAlone: a SharedRows row labeled with a name
// two requested accounts share, with different uids, gets neither account's uid or user_id, and a
// row naming a username only one account has gets that account's.
func TestASharedRowNamingADuplicatedUsernameKeepsTheNameAlone(t *testing.T) {
	scan := fixtureScanner()
	scan.SharedRows = func(_ context.Context, _ []fsscan.UserHome,
		_ time.Time) []Row[testEntry, struct{}] {
		return []Row[testEntry, struct{}]{
			{User: "build", Entry: testEntry{Name: "owned-by-999001"}, ScanComplete: true},
			{User: "alice", Entry: testEntry{Name: "owned-by-alice"}, ScanComplete: true},
		}
	}
	accounts := []fsscan.UserHome{
		{Name: "alice", UID: "501", ID: "501", Path: "/home-alice"},
		{Name: "build", UID: "1000", ID: "1000", Path: "/real"},
		{Name: "build", UID: "999001", ID: "999001", Path: "/dyn"},
	}
	limits := Limits{Rows: 10, Bytes: 1 << 20}
	found := scan.sharedRows(context.Background(), accounts, time.Now().Add(time.Hour), limits,
		limits, nil)
	labels := map[string]string{}
	for _, r := range found {
		labels[r.Entry.Name] = r.User + "/" + r.UID + "/" + r.UserID
	}
	want := map[string]string{"owned-by-999001": "build//", "owned-by-alice": "alice/501/501"}
	if !reflect.DeepEqual(labels, want) {
		t.Errorf("labels = %v, want %v", labels, want)
	}
}

// TestAnAccountListedTwiceIsToldOfAStopBeforeSharedRowsOnce: an account the roster lists with
// two homes gets one cancelled_before_shared_directory row, not one per home.
func TestAnAccountListedTwiceIsToldOfAStopBeforeSharedRowsOnce(t *testing.T) {
	scan := fixtureScanner()
	scan.SharedRows = func(context.Context, []fsscan.UserHome, time.Time) []Row[testEntry, struct{}] {
		t.Error("SharedRows called after a cancellation")
		return nil
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	accounts := []fsscan.UserHome{
		{Name: "alice", UID: "501", ID: "501", Path: "/one"},
		{Name: "alice", UID: "501", ID: "501", Path: "/two"},
	}
	limits := Limits{Rows: 10, Bytes: 1 << 20}
	found := scan.sharedRows(ctx, accounts, time.Now().Add(time.Hour), limits, limits, nil)
	if len(found) != 1 || found[0].Warning.Code != WarnCancelledPreShared {
		t.Errorf("rows = %+v, want one cancelled_before_shared_directory row", found)
	}
}

// TestAScannerWithOnlySharedRowsOpensNoHome: a Scanner that reads nothing in a home, with only
// SharedRows, does not probe the home, so an unreadable home gives no home_unreadable row and the
// shared rows are its only rows.
func TestAScannerWithOnlySharedRowsOpensNoHome(t *testing.T) {
	home := filepath.Join(t.TempDir(), "alice")
	testutil.WriteFile(t, filepath.Join(home, fixtureFile), "")
	scan := fixtureScanner()
	scan.Files, scan.Parse, scan.Build = nil, nil, nil
	probes := 0
	scan.Seams = func() Seams {
		seams := DefaultSeams()
		seams.ProbeProject = func(string, string) error {
			probes++
			return fs.ErrPermission
		}
		return seams
	}
	scan.SharedRows = func(_ context.Context, accounts []fsscan.UserHome,
		_ time.Time) []Row[testEntry, struct{}] {
		return []Row[testEntry, struct{}]{{User: accounts[0].Name, UID: accounts[0].UID,
			UserID: accounts[0].ID, Entry: testEntry{Name: "tool"}, ScanComplete: true}}
	}
	found := scan.DiscoverAll(context.Background(), fixtureRoster(map[string]string{"alice": home}),
		nil, nil)
	if probes != 0 || len(found) != 1 || found[0].Entry.Name != "tool" {
		t.Errorf("probes %d, rows = %+v, want no probe and the one shared row", probes, found)
	}
}

// TestAScannerWithOnlySharedRowsGetsNoBeforeHomeStop: a Scanner that reads nothing in a home gets
// no before-home stop row for a cap spent before the homes, which would say its projects were
// not listed. SharedRows' check reports the stop instead, once for an account the roster lists
// with two homes.
func TestAScannerWithOnlySharedRowsGetsNoBeforeHomeStop(t *testing.T) {
	scan := fixtureScanner()
	scan.Files, scan.Parse, scan.Build = nil, nil, nil
	scan.SharedRows = func(context.Context, []fsscan.UserHome, time.Time) []Row[testEntry, struct{}] {
		t.Error("SharedRows called with no rows left")
		return nil
	}
	uid, uuid := testutil.Account()
	var roster []map[string]string
	for _, home := range []string{t.TempDir(), t.TempDir()} {
		roster = append(roster, map[string]string{"uid": uid, "uuid": uuid, "username": "alice",
			"directory": home, "shell": "/bin/zsh"})
	}
	clienter := &utils.MockOsqueryClienter{Data: map[string][]map[string]string{
		fsscan.UsersQuery: roster}}
	found := scan.DiscoverWithin(context.Background(), clienter, nil, nil,
		Limits{Rows: 0, Bytes: 1 << 20})
	if codes := rowWarnings(found); !reflect.DeepEqual(codes, []Code{WarnRowLimitPreShared}) {
		t.Errorf("rows = %+v, want one %s row", found, WarnRowLimitPreShared)
	}
}
