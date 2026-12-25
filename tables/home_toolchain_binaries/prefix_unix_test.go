//go:build unix

package home_toolchain_binaries

import (
	"context"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/macadmins/osquery-extension/pkg/fsscan"
	"github.com/macadmins/osquery-extension/pkg/machosig"
	"github.com/macadmins/osquery-extension/pkg/projectscan"
	"github.com/macadmins/osquery-extension/pkg/testutil"
	"github.com/macadmins/osquery-extension/pkg/utils"
)

// homebrewFixture writes a prefix laid out as Homebrew's: a formula's file in Cellar, linked from
// bin, a script written into bin, a link out of the prefix, and returns the prefix. The prefix's
// bin directory is published as an absolute path within the directory grammar, so where the test's
// temporary directory falls outside it, such as a TMPDIR with a space or over 128 bytes long, the
// prefix is made under /tmp instead.
func homebrewFixture(t *testing.T) string {
	t.Helper()
	base := t.TempDir()
	for _, home := range []string{"one", "two"} {
		if err := os.Mkdir(filepath.Join(base, home), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	if !directory.MatchString(filepath.ToSlash(filepath.Join(base, "homebrew", "bin", "x"))) {
		var err error
		if base, err = os.MkdirTemp("/tmp", "htb"); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.RemoveAll(base) })
	}
	prefix := filepath.Join(base, "homebrew")
	formula := filepath.Join(prefix, "Cellar", "jq", "1.8.1", "bin", "jq")
	testutil.WriteFile(t, formula, "#!/bin/sh\necho jq\n")
	script := filepath.Join(prefix, "bin", "brew")
	testutil.WriteFile(t, script, "#!/bin/sh\necho brew\n")
	makeExecutable(t, formula, script)
	symlink(t, "../Cellar/jq/1.8.1/bin/jq", filepath.Join(prefix, "bin", "jq"))
	symlink(t, "/usr/bin/true", filepath.Join(prefix, "bin", "outside"))
	symlink(t, "../../home/alice/tool", filepath.Join(prefix, "bin", "climbs"))
	return prefix
}

// TestThePrefixFixtureIsWithinTheGrammar: under a TMPDIR with a space, which the directory
// grammar refuses, the fixture's bin directory still passes it, so the prefix tests find their
// rows by the published directory.
func TestThePrefixFixtureIsWithinTheGrammar(t *testing.T) {
	spaced := filepath.Join(t.TempDir(), "with space")
	if err := os.Mkdir(spaced, 0o700); err != nil {
		t.Fatal(err)
	}
	t.Run("fixture", func(t *testing.T) {
		t.Setenv("TMPDIR", spaced)
		bin := filepath.ToSlash(filepath.Join(homebrewFixture(t), "bin"))
		if !directory.MatchString(bin) {
			t.Errorf("the fixture's bin directory %q is outside the directory grammar", bin)
		}
	})
}

// spendBudget makes state's time budget remain until the returned flag is set, so a test spends
// it inside the step it checks rather than racing a wall-clock deadline.
func spendBudget(state *queryState) *bool {
	spent := new(bool)
	state.budgetRemains = func(ctx context.Context, _ time.Time) bool {
		return ctx.Err() == nil && !*spent
	}
	return spent
}

// prefixQuery runs the table for alice at home, with the identity uid, and the prefix.
func prefixQuery(t *testing.T, home, uid, prefix string) []map[string]string {
	t.Helper()
	rows, err := generate(t.Context(), emptyQuery(), roster(home, uid, ""), testSeams(), prefix)
	if err != nil {
		t.Fatal(err)
	}
	return rows
}

// TestThePrefixIsAttributedToTheOwnerOfEachEntry: the prefix's bin directory is listed once, each
// entry under the account that owns it, with the directory as an absolute path, which no home's
// directory is. A link into Cellar is followed and describes the formula's file, and links out
// of the prefix are not followed.
func TestThePrefixIsAttributedToTheOwnerOfEachEntry(t *testing.T) {
	home := filepath.Join(t.TempDir(), "alice")
	testutil.WriteFile(t, filepath.Join(home, ".local", "bin", "jq"), "#!/bin/sh\n")
	makeExecutable(t, filepath.Join(home, ".local", "bin", "jq"))
	prefix := homebrewFixture(t)
	if testutil.PrivilegedOwner(filepath.Join(prefix, "bin", "brew")) {
		t.Skip("root owns the fixture, and root's entries are not attributed")
	}
	rows := prefixQuery(t, home, "", prefix)
	named := byName(rows)
	bin := filepath.ToSlash(filepath.Join(prefix, "bin"))
	uid, _ := testutil.Account()
	for name, want := range map[string]map[string]string{
		"jq": {"type": typeSymlink, "link_status": linkFollowed,
			"link_target": "../Cellar/jq/1.8.1/bin/jq", "sha256": sha256Of("#!/bin/sh\necho jq\n"),
			"scan_complete": "1"},
		"brew":    {"type": typeFile, "sha256": sha256Of("#!/bin/sh\necho brew\n"), "scan_complete": "1"},
		"outside": {"link_status": linkNotFollowed, "link_target": "/usr/bin/true", "sha256": ""},
		"climbs":  {"link_status": linkNotFollowed, "sha256": ""},
	} {
		published := named[bin+"/"+name]
		if published == nil {
			t.Errorf("%s: no row in %s, rows = %v", name, bin, rows)
			continue
		}
		if published["user"] != "alice" || published["uid"] != uid {
			t.Errorf("%s: user %q uid %q, want alice %s", name, published["user"],
				published["uid"], uid)
		}
		for column, value := range want {
			if published[column] != value {
				t.Errorf("%s: %s = %q, want %q", name, column, published[column], value)
			}
		}
	}
	if named[".local/bin/jq"] == nil {
		t.Errorf("the home's jq is missing beside the prefix's: rows = %v", rows)
	}
	if got := len(prefixQuery(t, home, "", filepath.Join(t.TempDir(), "absent"))); got != 1 {
		t.Errorf("an absent prefix gave %d rows, want only the home's", got)
	}
}

// TestAnAccountListedTwiceGetsEachPrefixRowOnce: a roster that lists alice twice, with two homes,
// gives her one row for each prefix entry and one entries_dropped row.
func TestAnAccountListedTwiceGetsEachPrefixRowOnce(t *testing.T) {
	prefix := homebrewFixture(t)
	if testutil.PrivilegedOwner(filepath.Join(prefix, "bin", "brew")) {
		t.Skip("root owns the fixture, and root's entries are not attributed")
	}
	bad := filepath.Join(prefix, "bin", "bad name")
	testutil.WriteFile(t, bad, "#!/bin/sh\n")
	makeExecutable(t, bad)
	uid, uuid := testutil.Account()
	base := t.TempDir()
	for _, home := range []string{"one", "two"} {
		if err := os.Mkdir(filepath.Join(base, home), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	clienter := &utils.MockOsqueryClienter{Data: map[string][]map[string]string{fsscan.UsersQuery: {
		{"uid": uid, "uuid": uuid, "username": "alice", "directory": filepath.Join(base, "one"),
			"shell": "/bin/zsh"},
		{"uid": uid, "uuid": uuid, "username": "alice", "directory": filepath.Join(base, "two"),
			"shell": "/bin/zsh"},
	}}}
	rows, err := generate(t.Context(), emptyQuery(), clienter, testSeams(), prefix)
	if err != nil {
		t.Fatal(err)
	}
	bin := filepath.ToSlash(filepath.Join(prefix, "bin"))
	brews, dropped := 0, 0
	for _, published := range rows {
		switch {
		case published["directory"] == bin && published["name"] == "brew":
			brews++
		case published["directory"] == bin && strings.HasPrefix(published["warning"],
			warnSentences[warnEntriesDropped]):
			dropped++
		}
	}
	if brews != 1 || dropped != 1 {
		t.Errorf("brew rows %d, entries_dropped rows %d, want 1 and 1: rows = %v", brews, dropped, rows)
	}
}

// TestPrefixEntriesOfAnAccountOffTheRosterAreSkipped: an entry whose owner is not a rostered
// account is skipped without a row, as root's files in /usr/local/bin are.
func TestPrefixEntriesOfAnAccountOffTheRosterAreSkipped(t *testing.T) {
	prefix := homebrewFixture(t)
	if testutil.PrivilegedOwner(filepath.Join(prefix, "bin", "brew")) {
		t.Skip("a privileged account owns the fixture")
	}
	uid, _ := testutil.Account()
	home := filepath.Join(t.TempDir(), "alice")
	testutil.WriteFile(t, filepath.Join(home, ".local", "bin", "tool"), "#!/bin/sh\n")
	makeExecutable(t, filepath.Join(home, ".local", "bin", "tool"))
	rows := prefixQuery(t, home, "1"+uid, prefix)
	if byName(rows)[".local/bin/tool"] == nil {
		t.Fatalf("rows = %v, want the home's tool, so the roster account was scanned", rows)
	}
	for _, published := range rows {
		if published["directory"] == filepath.ToSlash(filepath.Join(prefix, "bin")) {
			t.Errorf("row %v from the prefix, want none for an owner off the roster", published)
		}
	}
}

// TestRootsEntriesAreNotAttributed: root is on the roster, and its entries are still not
// attributed to it, so the root-owned files of /usr/local/bin give no rows. An unknown owner
// and an owner off the roster give none either, and accounts that share a uid each get the row.
func TestRootsEntriesAreNotAttributed(t *testing.T) {
	root := fsscan.UserHome{Name: "root", UID: "0", ID: "0", Path: "/var/root"}
	alice := fsscan.UserHome{Name: "alice", UID: "501", ID: "501", Path: "/Users/alice"}
	alias := fsscan.UserHome{Name: "alice2", UID: "501", ID: "501", Path: "/Users/alice"}
	owners := ownersByID([]fsscan.UserHome{root, alice, alias})
	for owner, want := range map[string]int{"0": 0, "": 0, "502": 0, "501": 2} {
		if got := attributedTo(owner, owners); len(got) != want {
			t.Errorf("owner %q: attributed to %v, want %d accounts", owner, got, want)
		}
	}
}

// TestThePrefixFollowsTheNameConstraint: a name constraint reads only that entry of the prefix.
func TestThePrefixFollowsTheNameConstraint(t *testing.T) {
	prefix := homebrewFixture(t)
	if testutil.PrivilegedOwner(filepath.Join(prefix, "bin", "brew")) {
		t.Skip("root owns the fixture, and root's entries are not attributed")
	}
	home := filepath.Join(t.TempDir(), "alice")
	state := newQueryState(map[string]struct{}{"brew": {}}, testSeams(), "linux")
	state.prefix = prefix
	uid, _ := testutil.Account()
	account := fsscan.UserHome{Name: "alice", UID: uid, ID: uid, Path: home}
	rows := state.prefixRows(t.Context(), []fsscan.UserHome{account}, farDeadline())
	if len(rows) != 1 || rows[0].Entry.Name != "brew" {
		t.Errorf("rows = %+v, want only brew", rows)
	}
}

// TestHomebrewPrefixes: Homebrew's default prefix on each platform.
func TestHomebrewPrefixes(t *testing.T) {
	for _, test := range []struct {
		goos string
		host machosig.Host
		want string
	}{
		{"darwin", machosig.HostAppleSilicon, "/opt/homebrew"},
		{"darwin", machosig.HostIntel, "/usr/local"},
		{"darwin", machosig.HostIntelHaswell, "/usr/local"},
		{"linux", machosig.Host{}, "/home/linuxbrew/.linuxbrew"},
		{"windows", machosig.Host{}, ""},
	} {
		if got := homebrewPrefix(test.goos, test.host); got != test.want {
			t.Errorf("homebrewPrefix(%s, %+v) = %q, want %q", test.goos, test.host, got, test.want)
		}
	}
}

// TestThePrefixBudgetStopNamesTheAccount: a time budget spent after the prefix is listed and
// before an entry is reported under the account that owns the entry, not every account, with
// the prefix's directory, so a `user =` query keeps it.
func TestThePrefixBudgetStopNamesTheAccount(t *testing.T) {
	prefix := homebrewFixture(t)
	if testutil.PrivilegedOwner(filepath.Join(prefix, "bin", "brew")) {
		t.Skip("root owns the fixture, and root's entries are not attributed")
	}
	state := newQueryState(nil, testSeams(), "linux")
	state.prefix = prefix
	// The budget is spent while the prefix is listed.
	spent := spendBudget(state)
	listed := false
	state.listPrefix = func(root, rel string, limit int) ([]fsscan.ListedEntry, bool, error) {
		listed, *spent = true, true
		return fsscan.ListEntriesUnder(root, rel, limit)
	}
	uid, _ := testutil.Account()
	account := fsscan.UserHome{Name: "alice", UID: uid, ID: uid, Path: t.TempDir()}
	other := fsscan.UserHome{Name: "bob", UID: "1" + uid, ID: "1" + uid, Path: t.TempDir()}
	rows := state.prefixRows(t.Context(), []fsscan.UserHome{account, other}, farDeadline())
	if !listed || len(rows) != 1 || rows[0].Warning.Code != projectscan.WarnBudgetExhaustedInHome ||
		rows[0].User != "alice" || rows[0].UID != uid ||
		rows[0].Entry.Directory != filepath.ToSlash(filepath.Join(prefix, "bin")) {
		t.Errorf("rows = %+v, want one budget row for alice in the prefix", rows)
	}
}

// TestThePrefixIsNotProbedWithoutAccountsOrTime: with no accounts the prefix is not probed and
// gives no row, and with the time budget spent or the query cancelled before it is probed, each
// account gets the before-shared-directory finding, which does not say its home went unscanned,
// with the prefix's directory, without probing or listing.
func TestThePrefixIsNotProbedWithoutAccountsOrTime(t *testing.T) {
	probes := 0
	seams := testSeams()
	probe := seams.ProbeProject
	seams.ProbeProject = func(home, project string) error {
		probes++
		return probe(home, project)
	}
	state := newQueryState(nil, seams, "linux")
	state.prefix = homebrewFixture(t)
	if rows := state.prefixRows(t.Context(), nil, farDeadline()); probes != 0 || len(rows) != 0 {
		t.Errorf("no accounts: probed %d times, rows %+v, want neither", probes, rows)
	}
	accounts := []fsscan.UserHome{{Name: "alice", UID: "501", ID: "501"},
		{Name: "bob", UID: "502", ID: "502"}}
	rows := state.prefixRows(t.Context(), accounts, time.Now().Add(-time.Second))
	bin := filepath.ToSlash(filepath.Join(state.prefix, "bin"))
	if probes != 0 || len(rows) != 2 || rows[0].User != "alice" || rows[1].User != "bob" ||
		rows[0].Warning.Code != projectscan.WarnBudgetExhaustedPreShared ||
		rows[1].Warning.Code != projectscan.WarnBudgetExhaustedPreShared ||
		rows[1].Entry.Directory != bin {
		t.Errorf("past the deadline: probed %d times, rows %+v, want a before-shared budget row "+
			"for each", probes, rows)
	}
	cancelled, cancel := context.WithCancel(t.Context())
	cancel()
	rows = state.prefixRows(cancelled, accounts, farDeadline())
	if probes != 0 || len(rows) != 2 || rows[0].Warning.Code != projectscan.WarnCancelledPreShared ||
		rows[1].Warning.Code != projectscan.WarnCancelledPreShared || rows[0].Entry.Directory != bin {
		t.Errorf("cancelled: probed %d times, rows %+v, want a before-shared cancelled row for each",
			probes, rows)
	}
}

// TestNoPrefixGivesNoPrefixFinding: with no prefix, as on Windows, a cap the homes fill exactly
// does not report a prefix that was never going to be listed.
func TestNoPrefixGivesNoPrefixFinding(t *testing.T) {
	home := filepath.Join(t.TempDir(), "alice")
	testutil.WriteFile(t, filepath.Join(home, ".local", "bin", "tool"), "#!/bin/sh\n")
	makeExecutable(t, filepath.Join(home, ".local", "bin", "tool"))
	state := newQueryState(nil, testSeams(), "linux")
	found := state.scanner().DiscoverWithin(t.Context(), roster(home, "", ""), nil, nil,
		projectscan.Limits{Rows: 1, Bytes: 1 << 20})
	if len(found) != 1 || found[0].Entry.Name != "tool" || found[0].Warning.Code != "" {
		t.Errorf("rows %+v, want only the tool", found)
	}
	windows := newQueryState(nil, testSeams(), "windows")
	windows.prefix = "/opt/homebrew"
	if windows.scanner().SharedRows != nil {
		t.Error("Windows scanner lists a prefix, want none")
	}
}

// TestThePrefixBudgetStopNamesEveryUnreadOwner: a time budget spent before the first of alice's
// two entries is reported under alice once and under bob, whose entry after hers is unread too,
// and not under carol, who owns nothing in the prefix.
func TestThePrefixBudgetStopNamesEveryUnreadOwner(t *testing.T) {
	state := newQueryState(nil, testSeams(), "linux")
	state.prefix = homebrewFixture(t)
	// The budget is spent while the prefix is listed.
	spent := spendBudget(state)
	listed := false
	state.listPrefix = func(string, string, int) ([]fsscan.ListedEntry, bool, error) {
		listed, *spent = true, true
		return []fsscan.ListedEntry{{Name: "brew", Owner: "501", Perm: 0o755},
			{Name: "jq", Owner: "501", Perm: 0o755}, {Name: "rg", Owner: "502", Perm: 0o755}}, false, nil
	}
	accounts := []fsscan.UserHome{{Name: "alice", UID: "501", ID: "501"},
		{Name: "bob", UID: "502", ID: "502"}, {Name: "carol", UID: "503", ID: "503"}}
	rows := state.prefixRows(t.Context(), accounts, farDeadline())
	var told []string
	for _, r := range rows {
		if r.Warning.Code == projectscan.WarnBudgetExhaustedInHome {
			told = append(told, r.User)
		}
	}
	if !listed || strings.Join(told, ",") != "alice,bob" || len(rows) != 2 {
		t.Errorf("told %v in rows %+v, want alice and bob once each", told, rows)
	}
}

// TestASpentBudgetListsNothingInTheHome: with the time budget spent before a home is listed, its
// nvm versions are not listed either, so a home whose nvm directory has a name that is not a
// version gives only the budget row, not node_versions_not_listed.
func TestASpentBudgetListsNothingInTheHome(t *testing.T) {
	home := filepath.Join(t.TempDir(), "alice")
	testutil.WriteFile(t, filepath.Join(home, ".nvm", "versions", "node", "not-a-version", "x"), "")
	state := newQueryState(nil, testSeams(), "linux")
	account := fsscan.UserHome{Name: "alice", Path: home}
	rows := scanHome(t.Context(), state, account, time.Now().Add(-time.Second))
	if len(rows) != 1 || rows[0].Warning.Code != projectscan.WarnBudgetExhaustedInHome {
		t.Errorf("rows = %+v, want only the budget row", rows)
	}
}

// TestABudgetSpentProbingThePrefixListsNothing: a time budget spent while the prefix is probed,
// which can block on a network filesystem, gives each account the before-shared-directory
// finding with the prefix's directory, and the prefix is not listed.
func TestABudgetSpentProbingThePrefixListsNothing(t *testing.T) {
	seams := testSeams()
	probe := seams.ProbeProject
	var spent *bool
	probed := false
	seams.ProbeProject = func(home, project string) error {
		probed, *spent = true, true
		return probe(home, project)
	}
	state := newQueryState(nil, seams, "linux")
	spent = spendBudget(state)
	state.prefix = homebrewFixture(t)
	listed := false
	state.listPrefix = func(string, string, int) ([]fsscan.ListedEntry, bool, error) {
		listed = true
		return nil, false, nil
	}
	accounts := []fsscan.UserHome{{Name: "alice", UID: "501", ID: "501"},
		{Name: "bob", UID: "502", ID: "502"}}
	rows := state.prefixRows(t.Context(), accounts, farDeadline())
	bin := filepath.ToSlash(filepath.Join(state.prefix, "bin"))
	if !probed || listed || len(rows) != 2 || rows[0].User != "alice" || rows[1].User != "bob" {
		t.Fatalf("probed %v, listed %v, rows %+v, want a probe, no listing and a row for each "+
			"account", probed, listed, rows)
	}
	for _, r := range rows {
		if r.Warning.Code != projectscan.WarnBudgetExhaustedPreShared || r.Entry.Directory != bin {
			t.Errorf("row %+v, want budget_exhausted_before_shared_directory in %s", r, bin)
		}
	}
}

// TestPrefixDirectoryFindingsNameAccounts: entries with names outside the grammar are counted
// under each account that owns one, and a listing cut at its cap, or a directory that cannot be
// listed, is reported under every account, since the owners of what it leaves out are not known,
// so a `user =` query keeps each finding.
func TestPrefixDirectoryFindingsNameAccounts(t *testing.T) {
	state := newQueryState(nil, testSeams(), "linux")
	state.prefix = homebrewFixture(t)
	state.listPrefix = func(string, string, int) ([]fsscan.ListedEntry, bool, error) {
		return []fsscan.ListedEntry{{Name: "bad name", Owner: "501", Perm: 0o755},
			{Name: "bad\tname", Owner: "501", Perm: 0o755}, {Name: "also bad", Owner: "502", Perm: 0o755},
			{Name: "bad too", Owner: "0", Perm: 0o755}}, true, nil
	}
	accounts := []fsscan.UserHome{{Name: "alice", UID: "501", ID: "501"},
		{Name: "bob", UID: "502", ID: "502"}, {Name: "carol", UID: "503", ID: "503"}}
	var got []string
	for _, r := range state.prefixRows(t.Context(), accounts, farDeadline()) {
		got = append(got, r.User+":"+string(r.Warning.Code)+":"+strconv.Itoa(r.Warning.Count))
	}
	// Grouped by account, in the order each first has a row, as projectscan groups them.
	want := "alice:entries_dropped:2,alice:directory_truncated:0,bob:entries_dropped:1," +
		"bob:directory_truncated:0,carol:directory_truncated:0"
	if strings.Join(got, ",") != want {
		t.Errorf("rows %v, want %s", got, want)
	}
	state.listPrefix = func(string, string, int) ([]fsscan.ListedEntry, bool, error) {
		return nil, false, os.ErrPermission
	}
	got = nil
	for _, r := range state.prefixRows(t.Context(), accounts, farDeadline()) {
		got = append(got, r.User+":"+string(r.Warning.Code))
	}
	want = "alice:directory_unreadable,bob:directory_unreadable,carol:directory_unreadable"
	if strings.Join(got, ",") != want {
		t.Errorf("unlistable: rows %v, want %s", got, want)
	}
}

// TestAccountsThePrefixCannotBeAttributedToGetNoPrefixRows: root and an account with no POSIX uid
// are never attributed an entry, so with only them the prefix is not probed and gives no row,
// and beside alice neither gets the before-shared, truncated or unreadable findings she gets.
func TestAccountsThePrefixCannotBeAttributedToGetNoPrefixRows(t *testing.T) {
	probes := 0
	seams := testSeams()
	probe := seams.ProbeProject
	seams.ProbeProject = func(home, project string) error {
		probes++
		return probe(home, project)
	}
	state := newQueryState(nil, seams, "linux")
	state.prefix = homebrewFixture(t)
	root := fsscan.UserHome{Name: "root", UID: "0", ID: "0"}
	unknown := fsscan.UserHome{Name: "nobody", UID: "S-1-5-21-1"}
	alice := fsscan.UserHome{Name: "alice", UID: "501", ID: "501"}
	for _, deadline := range []time.Time{farDeadline(), time.Now().Add(-time.Second)} {
		rows := state.prefixRows(t.Context(), []fsscan.UserHome{root, unknown}, deadline)
		if probes != 0 || len(rows) != 0 {
			t.Errorf("root and no uid: probed %d times, rows %+v, want neither", probes, rows)
		}
	}
	users := func(ctx context.Context, deadline time.Time) string {
		var got []string
		for _, r := range state.prefixRows(ctx, []fsscan.UserHome{root, alice, unknown}, deadline) {
			got = append(got, r.User+":"+string(r.Warning.Code))
		}
		return strings.Join(got, ",")
	}
	if got := users(t.Context(), time.Now().Add(-time.Second)); got !=
		"alice:"+string(projectscan.WarnBudgetExhaustedPreShared) {
		t.Errorf("past the deadline: rows %s, want alice's only", got)
	}
	state.listPrefix = func(string, string, int) ([]fsscan.ListedEntry, bool, error) {
		return nil, true, nil
	}
	if got := users(t.Context(), farDeadline()); got != "alice:directory_truncated" {
		t.Errorf("truncated: rows %s, want alice's only", got)
	}
	state.listPrefix = func(string, string, int) ([]fsscan.ListedEntry, bool, error) {
		return nil, false, os.ErrPermission
	}
	if got := users(t.Context(), farDeadline()); got != "alice:directory_unreadable" {
		t.Errorf("unlistable: rows %s, want alice's only", got)
	}
}

// TestAPrefixWhoseBinIsOnAServerIsNotRead: a local prefix whose bin directory is on a network
// filesystem is not listed, and the row about it has the reason.
func TestAPrefixWhoseBinIsOnAServerIsNotRead(t *testing.T) {
	home, prefix := filepath.Join(t.TempDir(), "alice"), homebrewFixture(t)
	testutil.WriteFile(t, filepath.Join(home, ".keep"), "")
	seams := testSeams()
	probe := seams.ProbeProject
	seams.ProbeProject = func(base, rel string) error {
		if base == prefix && rel == prefixBinDir {
			return fsscan.ErrNetworkFilesystem
		}
		return probe(base, rel)
	}
	rows, err := generate(t.Context(), emptyQuery(), roster(home, "", ""), seams, prefix)
	if err != nil {
		t.Fatal(err)
	}
	want := warnSentences[warnDirectoryUnreadable] + " [reason=network_filesystem]"
	if len(rows) != 1 || rows[0]["warning"] != want || rows[0]["name"] != "" {
		t.Errorf("rows = %v, want one %q", rows, want)
	}
}
