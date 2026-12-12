//go:build unix

package home_toolchain_binaries

import (
	"context"
	"path/filepath"
	"testing"
	"time"

	"github.com/macadmins/osquery-extension/pkg/fsscan"
	"github.com/macadmins/osquery-extension/pkg/machosig"
	"github.com/macadmins/osquery-extension/pkg/projectscan"
	"github.com/macadmins/osquery-extension/pkg/testutil"
)

// homebrewFixture writes a prefix laid out as Homebrew's: a formula's file in Cellar, linked from
// bin, a script written into bin, a link out of the prefix, and returns the prefix.
func homebrewFixture(t *testing.T) string {
	t.Helper()
	prefix := filepath.Join(t.TempDir(), "homebrew")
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

// TestThePrefixBudgetStopNamesTheAccount: a time budget spent after the prefix is probed and
// before an entry is reported under the account that owns the entry, not every account, with
// the prefix's directory, so a `user =` query keeps it.
func TestThePrefixBudgetStopNamesTheAccount(t *testing.T) {
	prefix := homebrewFixture(t)
	if testutil.PrivilegedOwner(filepath.Join(prefix, "bin", "brew")) {
		t.Skip("root owns the fixture, and root's entries are not attributed")
	}
	deadline := time.Now().Add(500 * time.Millisecond)
	seams := testSeams()
	probe := seams.ProbeProject
	// The deadline passes while the prefix is probed.
	seams.ProbeProject = func(home, project string) error {
		time.Sleep(time.Until(deadline) + time.Millisecond)
		return probe(home, project)
	}
	state := newQueryState(nil, seams, "linux")
	state.prefix = prefix
	uid, _ := testutil.Account()
	account := fsscan.UserHome{Name: "alice", UID: uid, ID: uid, Path: t.TempDir()}
	other := fsscan.UserHome{Name: "bob", UID: "1" + uid, ID: "1" + uid, Path: t.TempDir()}
	rows := state.prefixRows(t.Context(), []fsscan.UserHome{account, other}, deadline)
	if len(rows) != 1 || rows[0].Warning.Code != projectscan.WarnBudgetExhaustedInHome ||
		rows[0].User != "alice" || rows[0].UID != uid ||
		rows[0].Entry.Directory != filepath.ToSlash(filepath.Join(prefix, "bin")) {
		t.Errorf("rows = %+v, want one budget row for alice in the prefix", rows)
	}
}

// TestThePrefixIsNotProbedWithoutAccountsOrTime: with no accounts the prefix is not probed and
// gives no row, and with the time budget spent or the query cancelled before it is probed, each
// account gets the before-home finding, with the prefix's directory, without probing or listing.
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
		rows[0].Warning.Code != projectscan.WarnBudgetExhaustedPreHome ||
		rows[1].Warning.Code != projectscan.WarnBudgetExhaustedPreHome ||
		rows[1].Entry.Directory != bin {
		t.Errorf("past the deadline: probed %d times, rows %+v, want a before-home budget row "+
			"for each", probes, rows)
	}
	cancelled, cancel := context.WithCancel(t.Context())
	cancel()
	rows = state.prefixRows(cancelled, accounts, farDeadline())
	if probes != 0 || len(rows) != 2 || rows[0].Warning.Code != projectscan.WarnCancelledPreHome ||
		rows[1].Warning.Code != projectscan.WarnCancelledPreHome || rows[0].Entry.Directory != bin {
		t.Errorf("cancelled: probed %d times, rows %+v, want a before-home cancelled row for each",
			probes, rows)
	}
}
