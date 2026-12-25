//go:build unix

package home_toolchain_binaries

import (
	"context"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/osquery/osquery-go/plugin/table"

	"github.com/macadmins/osquery-extension/pkg/fsscan"
	"github.com/macadmins/osquery-extension/pkg/projectscan"
	"github.com/macadmins/osquery-extension/pkg/testutil"
	"github.com/macadmins/osquery-extension/pkg/utils"
)

// TestThePrefixIsReadForAnAccountWhoseHomeIsNot: the owner of the prefix's entries gets their
// rows when its home was not inspected, because it is a link, is missing or is not declared, or
// because the account cannot log in, beside alice, whose home was, and when the query names it
// alone. The row about its home is still there. An account the query does not name gets none.
func TestThePrefixIsReadForAnAccountWhoseHomeIsNot(t *testing.T) {
	prefix := homebrewFixture(t)
	if testutil.PrivilegedOwner(filepath.Join(prefix, "bin", "brew")) {
		t.Skip("root owns the fixture, and root's entries are not attributed")
	}
	uid, uuid := testutil.Account()
	home := t.TempDir()
	linked := filepath.Join(t.TempDir(), "linked")
	if err := os.Symlink(home, linked); err != nil {
		t.Fatal(err)
	}
	for name, test := range map[string]struct{ directory, shell string }{
		"a linked home":    {linked, "/bin/zsh"},
		"a missing home":   {filepath.Join(home, "missing"), "/bin/zsh"},
		"no home declared": {"", "/bin/zsh"},
		"no login shell":   {home, "/usr/bin/false"},
	} {
		clienter := &utils.MockOsqueryClienter{Data: map[string][]map[string]string{
			fsscan.UsersQuery: {
				{"uid": "1" + uid, "uuid": uuid, "username": "alice", "directory": home,
					"shell": "/bin/zsh"},
				{"uid": uid, "uuid": uuid, "username": "brewer", "directory": test.directory,
					"shell": test.shell},
			}}}
		for user, want := range map[string]int{"": 1, "brewer": 1, "alice": 0} {
			context := emptyQuery()
			if user != "" {
				context.Constraints["user"] = table.ConstraintList{Constraints: []table.Constraint{
					{Operator: table.OperatorEquals, Expression: user}}}
			}
			rows, err := generate(t.Context(), context, clienter, testSeams(), prefix)
			if err != nil {
				t.Fatal(err)
			}
			brews, homes := 0, 0
			for _, published := range rows {
				if published["name"] == "brew" && published["user"] == "brewer" &&
					published["uid"] == uid && published["scan_complete"] == "1" {
					brews++
				}
				if strings.HasPrefix(published["warning"],
					warnSentences[projectscan.WarnAccountNotInspected]) {
					homes++
				}
			}
			if brews != want {
				t.Errorf("%s, user %q: %d brew rows of brewer, want %d: rows = %v", name, user, brews,
					want, rows)
			}
			if user == "brewer" && homes != 1 {
				t.Errorf("%s: %d rows about brewer's home, want 1: rows = %v", name, homes, rows)
			}
		}
	}
}

// TestPrefixFindingsLeaveOutAccountsNobodyNamed: a finding about the prefix's directory is
// reported under each account whose home was scanned and each the query names, not under every
// service account on the roster, and under no account when there are only those.
func TestPrefixFindingsLeaveOutAccountsNobodyNamed(t *testing.T) {
	alice := fsscan.UserHome{Name: "alice", UID: "501", ID: "501"}
	service := map[string]string{"username": "_service", "uid": "200"}
	root := map[string]string{"username": "root", "uid": "0"}
	for name, test := range map[string]struct {
		scanned []fsscan.UserHome
		users   map[string]struct{}
		roster  []map[string]string
		want    []string
	}{
		"beside alice":         {[]fsscan.UserHome{alice}, nil, []map[string]string{service}, []string{"alice"}},
		"named":                {nil, map[string]struct{}{"_service": {}}, []map[string]string{service}, []string{"_service"}},
		"service account only": {nil, nil, []map[string]string{service}, []string{""}},
		"root only":            {nil, nil, []map[string]string{root}, nil},
	} {
		state := newQueryState(nil, testSeams(), "linux")
		state.prefix = homebrewFixture(t)
		state.users, state.roster = test.users, test.roster
		state.listPrefix = func(string, string, int) ([]fsscan.ListedEntry, bool, error) {
			return nil, false, os.ErrPermission
		}
		for code, deadline := range map[warnCode]time.Time{warnDirectoryUnreadable: farDeadline(),
			projectscan.WarnBudgetExhaustedPreShared: time.Now().Add(-time.Second)} {
			var got []string
			for _, r := range state.prefixRows(t.Context(), test.scanned, deadline) {
				if r.Warning.Code != code {
					t.Errorf("%s: finding %q, want %q", name, r.Warning.Code, code)
				}
				got = append(got, r.User)
			}
			if !slices.Equal(got, test.want) {
				t.Errorf("%s: %s under %q, want %q", name, code, got, test.want)
			}
		}
	}
}

// slowClienter is an OsqueryClienter whose roster takes delay to arrive.
type slowClienter struct {
	utils.OsqueryClienter
	delay time.Duration
}

func (slow slowClienter) NewOsqueryClient() (utils.OsqueryClient, error) {
	client, err := slow.OsqueryClienter.NewOsqueryClient()
	return slowClient{client, slow.delay}, err
}

type slowClient struct {
	utils.OsqueryClient
	delay time.Duration
}

func (slow slowClient) QueryRowsContext(ctx context.Context,
	query string) ([]map[string]string, error) {
	time.Sleep(slow.delay)
	return slow.OsqueryClient.QueryRowsContext(ctx, query)
}

// TestThePrefixAloneIsWithinTheScansLimits: when no account on the roster has a home to scan,
// the prefix is listed within the scan's one time budget, which reading the roster can spend, and
// within its row and byte caps, and each stop is reported.
func TestThePrefixAloneIsWithinTheScansLimits(t *testing.T) {
	const entries = 20
	uid, _ := testutil.Account()
	base := homebrewFixture(t)
	if testutil.PrivilegedOwner(filepath.Join(base, "bin", "brew")) {
		t.Skip("root owns the fixture, and root's entries are not attributed")
	}
	prefix := filepath.Join(base, "many")
	for index := range entries {
		path := filepath.Join(prefix, "bin", "tool"+strconv.Itoa(index))
		testutil.WriteFile(t, path, "#!/bin/sh\n")
		makeExecutable(t, path)
	}
	services := &utils.MockOsqueryClienter{Data: map[string][]map[string]string{
		fsscan.UsersQuery: {
			{"uid": uid, "username": "one", "directory": "/var/empty", "shell": "/usr/bin/false"},
			{"uid": uid, "username": "two", "directory": "/var/empty", "shell": "/usr/bin/false"},
		}}}
	for name, test := range map[string]struct {
		clienter    utils.OsqueryClienter
		budget      string
		rows, bytes int
		binaries    int
		user        string
		finding     warnCode
	}{
		"within them": {services, "1h", 2 * entries, maxOutputBytes, 2 * entries, "", ""},
		"a budget the roster spent": {slowClienter{services, 100 * time.Millisecond}, "20ms",
			2 * entries, maxOutputBytes, 0, "", projectscan.WarnBudgetExhaustedPreShared},
		"the row cap": {services, "1h", entries + 5, maxOutputBytes, entries + 5, "two",
			projectscan.WarnRowLimitInHome},
		"the byte cap": {services, "1h", 2 * entries, 4096, -1, "one",
			projectscan.WarnOutputSizeInHome},
	} {
		t.Setenv(fsscan.WalkTimeoutEnv, test.budget)
		state := newQueryState(nil, testSeams(), "linux")
		state.prefix, state.maxRows, state.maxOutputBytes = prefix, test.rows, test.bytes
		binaries, size := 0, 0
		var findings []row
		for _, found := range state.scan(t.Context(), test.clienter) {
			if !found.Entry.Listed() {
				findings = append(findings, found)
				continue
			}
			binaries++
			for column, value := range publish(found) {
				size += len(column) + len(value)
			}
		}
		if test.binaries >= 0 && binaries != test.binaries || size > test.bytes ||
			test.binaries < 0 && (binaries == 0 || binaries >= 2*entries) {
			t.Errorf("%s: %d binary rows of %d bytes, want %d", name, binaries, size, test.binaries)
		}
		reported := false
		for _, finding := range findings {
			reported = reported || finding.Warning.Code == test.finding && finding.User == test.user
		}
		if reported != (test.finding != "") || test.finding == "" && len(findings) != 0 {
			t.Errorf("%s: findings %+v, want %q under %q", name, findings, test.finding, test.user)
		}
	}
}
