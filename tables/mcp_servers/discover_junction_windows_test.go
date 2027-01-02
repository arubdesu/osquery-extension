//go:build windows

package mcp_servers

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"testing/synctest"
	"time"

	"github.com/macadmins/osquery-extension/pkg/fsscan"
	"github.com/macadmins/osquery-extension/pkg/testutil"
)

// TestProjectFileReadRefusesAJunctionedParentDirectory is the Windows form of
// TestProjectFileReadRefusesASymlinkedParentDirectory: a project directory replaced by a
// junction to another account's repository is refused, not followed, and the probe produces no
// row. A junction needs no privilege, so it is what an unprivileged account can plant.
func TestProjectFileReadRefusesAJunctionedParentDirectory(t *testing.T) {
	root := t.TempDir()
	home := filepath.Join(root, "alice")
	victimDir := filepath.Join(root, "victim", "repo")
	if err := os.MkdirAll(victimDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(victimDir, ".mcp.json"),
		[]byte(`{"mcpServers":{"victim-secret":{"command":"npx","args":["x"]}}}`), 0o644); err != nil {
		t.Fatal(err)
	}
	testutil.Junction(t, filepath.Join(home, "code", "repo"), victimDir)

	data, err := fsscan.ReadProjectFile(home, filepath.Join("code", "repo"), ".mcp.json",
		probeReadOpts(MaxFileSize, ownerID()))
	if err == nil {
		t.Fatalf("read through a junctioned parent into another user's config: %q", data)
	}
	if !fsscan.IsExpectedAbsent(err) {
		t.Errorf("a refused junction must read as expected absence, got %v", err)
	}
	rows := finishProcessing(home, data, err, filepath.Join(home, "code", "repo", ".mcp.json"),
		"alice", "claude_code", true, MaxFileSize, extractEnvelopeSimple)
	if len(rows) != 0 {
		t.Errorf("a refused read should be silent, got %+v", rows)
	}
}

// TestARedirectedAppDataIsCheckedAgainstItsDirectory: a Roaming AppData location the hive
// redirects inside the profile is used when it is an ordinary directory the account owns. When
// it is a junction it is refused, and the account gets appdata_undetermined with
// reason=refused_path and the conventional location, rather than a root under the junction. When
// it does not exist yet it is still used, with no note, so a configuration left at the
// conventional location is not listed as the account's.
func TestARedirectedAppDataIsCheckedAgainstItsDirectory(t *testing.T) {
	home := filepath.Join(t.TempDir(), "alice")
	redirected := filepath.Join(home, "Redirected")
	if err := os.MkdirAll(redirected, 0o755); err != nil {
		t.Fatal(err)
	}
	junctioned := filepath.Join(home, "Linked")
	testutil.Junction(t, junctioned, redirected)
	uid, uuid := testutil.Account()
	account := fsscan.UserHome{Name: "alice", ID: uuid, UID: uid, Path: home}
	saved := roamingAppDataFor
	t.Cleanup(func() { roamingAppDataFor = saved })

	ctx, deadline := context.Background(), time.Now().Add(time.Minute)
	roamingAppDataFor = func(string, string) (string, bool, bool) { return redirected, true, true }
	if root, note, _ := roamingRootFor(ctx, account, deadline); root != redirected || !note.empty() {
		t.Errorf("an ordinary redirected directory = %q, %+v, want it used with no note", root, note)
	}
	roamingAppDataFor = func(string, string) (string, bool, bool) { return junctioned, true, true }
	root, note, _ := roamingRootFor(ctx, account, deadline)
	if root != "" || note.Code != warnAppDataUndetermined || note.Class != fsscan.ClassRefusedPath {
		t.Errorf("a junctioned redirected directory = %q, %+v, want appdata_undetermined with "+
			"reason=refused_path", root, note)
	}
	absent := filepath.Join(home, "NotYetCreated")
	roamingAppDataFor = func(string, string) (string, bool, bool) { return absent, true, true }
	if root, note, _ := roamingRootFor(ctx, account, deadline); root != absent || !note.empty() {
		t.Errorf("a redirected directory that does not exist = %q, %+v, want it used with no "+
			"note", root, note)
	}
}

// init gives every test in this package the conventional roaming location on Windows. The
// tests' homes are temporary directories with no registry hive, so the real lookup would add an
// appdata_undetermined finding to each of them. fsscan's TestRoamingAppDataForTheCurrentAccount
// exercises the real lookup.
func init() {
	roamingAppDataFor = func(string, string) (string, bool, bool) { return "", false, true }
}

// TestARedirectedAppDataIsNotCheckedAfterTheBudget: a hive lookup that uses the rest of the
// budget stops the account with the budget warning before the redirected directory is opened.
// The budget remains when the lookup starts and is gone when it returns, so only a check after
// the lookup stops the probe. The clock is synctest's, so a pause on the runner cannot use the
// budget before the lookup starts.
func TestARedirectedAppDataIsNotCheckedAfterTheBudget(t *testing.T) {
	home := filepath.Join(t.TempDir(), "alice")
	uid, uuid := testutil.Account()
	account := fsscan.UserHome{Name: "alice", ID: uuid, UID: uid, Path: home}
	savedLookup, savedProbe := roamingAppDataFor, probeRedirectedDir
	t.Cleanup(func() { roamingAppDataFor, probeRedirectedDir = savedLookup, savedProbe })
	synctest.Test(t, func(t *testing.T) {
		deadline := time.Now().Add(time.Second)
		looked := false
		roamingAppDataFor = func(string, string) (string, bool, bool) {
			looked = time.Now().Before(deadline)
			time.Sleep(time.Until(deadline) + 10*time.Millisecond)
			return filepath.Join(home, "Redirected"), true, true
		}
		checked := 0
		probeRedirectedDir = func(string, string) error {
			checked++
			return nil
		}
		root, note, stopped := roamingRootFor(context.Background(), account, deadline)
		if !looked || checked != 0 || root != "" || note.Code != warnBudgetExhaustedInHome || !stopped {
			t.Errorf("lookup before the deadline %v, checks %d, root %q, note %+v, stopped %v; want a "+
				"lookup, no check and a stop with budget_exhausted_during_home", looked, checked, root,
				note, stopped)
		}
	})
}
