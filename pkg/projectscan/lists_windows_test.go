//go:build windows

package projectscan

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/macadmins/osquery-extension/pkg/fsscan"
	"github.com/macadmins/osquery-extension/pkg/testutil"
)

// TestARedirectedRoamingRootIsCheckedAgainstItsDirectory: a Roaming AppData location the hive
// redirects inside the profile is used when it is an ordinary directory the account owns, and
// when it does not exist yet, so a list left at the conventional location is not read as the
// account's. A junction is refused with appdata_undetermined and reason=refused_path, and the
// conventional location is used.
func TestARedirectedRoamingRootIsCheckedAgainstItsDirectory(t *testing.T) {
	home := filepath.Join(t.TempDir(), "alice")
	redirected := filepath.Join(home, "Redirected")
	if err := os.MkdirAll(redirected, 0o755); err != nil {
		t.Fatal(err)
	}
	junctioned := filepath.Join(home, "Linked")
	testutil.Junction(t, junctioned, redirected)
	uid, uuid := testutil.Account()
	account := fsscan.UserHome{Name: "alice", ID: uuid, UID: uid, Path: home}
	seamsFor := func(resolved string) Seams {
		return Seams{ProbeProject: fsscan.ProbeProjectDir,
			RoamingAppDataFor: func(string, string) (string, bool, bool) {
				return resolved, true, true
			}}
	}

	ctx, deadline := context.Background(), time.Now().Add(time.Minute)
	absent := filepath.Join(home, "NotYetCreated")
	for _, resolved := range []string{redirected, absent} {
		root, note, stopped := roamingRoot(ctx, seamsFor(resolved), account, deadline)
		if root != resolved || !note.Empty() || stopped {
			t.Errorf("redirect to %q = %q, %+v, stopped %v, want it used with no note", resolved,
				root, note, stopped)
		}
	}
	root, note, stopped := roamingRoot(ctx, seamsFor(junctioned), account, deadline)
	if root != "" || note.Code != WarnAppDataUndetermined || note.Class != fsscan.ClassRefusedPath ||
		stopped {
		t.Errorf("a junctioned redirected directory = %q, %+v, stopped %v, want "+
			"appdata_undetermined with reason=refused_path", root, note, stopped)
	}
}

// TestARedirectedRoamingRootIsNotCheckedAfterTheBudget: a hive lookup that uses the rest of the
// budget stops the account with the budget warning before the redirected directory is opened.
func TestARedirectedRoamingRootIsNotCheckedAfterTheBudget(t *testing.T) {
	home := filepath.Join(t.TempDir(), "alice")
	uid, uuid := testutil.Account()
	account := fsscan.UserHome{Name: "alice", ID: uuid, UID: uid, Path: home}
	checked := 0
	seams := Seams{
		RoamingAppDataFor: func(string, string) (string, bool, bool) {
			return filepath.Join(home, "Redirected"), true, true
		},
		ProbeProject: func(string, string) error {
			checked++
			return nil
		},
	}
	root, note, stopped := roamingRoot(context.Background(), seams, account,
		time.Now().Add(-time.Second))
	if checked != 0 || root != "" || note.Code != WarnBudgetExhaustedInHome || !stopped {
		t.Errorf("checks %d, root %q, note %+v, stopped %v; want no check and a stop with "+
			"budget_exhausted_during_home", checked, root, note, stopped)
	}
}
