//go:build unix

package ruby_packages

import (
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/osquery/osquery-go/plugin/table"

	"github.com/macadmins/osquery-extension/pkg/projectscan"
	"github.com/macadmins/osquery-extension/pkg/testutil"
)

// TestAHardLinkedLockfileIsRefused: a hard link to another file passes every path check, so the
// read refuses a file with more than one link. The table reports the refusal and outputs
// nothing from the linked file.
func TestAHardLinkedLockfileIsRefused(t *testing.T) {
	root := t.TempDir()
	home := filepath.Join(root, "alice")
	project := filepath.Join(home, "web")
	claudeList(t, home, project)
	elsewhere := filepath.Join(root, "elsewhere.lock")
	testutil.WriteFile(t, elsewhere, minimalLock("a", "1.0"))
	testutil.WriteFile(t, filepath.Join(project, gemfileFile), "")
	if err := os.Link(elsewhere, filepath.Join(project, gemfileLockFile)); err != nil {
		t.Skipf("hard links unavailable here: %v", err)
	}

	rows := run(t, roster(map[string]string{"alice": home}), table.QueryContext{})
	if got := packages(rows); len(got) != 0 {
		t.Errorf("gems from a hard-linked file were listed: %v", got)
	}
	got := warnings(rows)
	if len(got) != 1 || !strings.HasPrefix(got[0], gemfileLockFile+": "+warnSentences[projectscan.WarnProjectRefused]) {
		t.Errorf("warnings = %v, want one project_read_refused", got)
	}
}

// TestASymlinkedLockfileOutsideTheHomeIsReported: a link out of the home is not followed. The
// refusal is reported even when no other lockfile is readable, rather than read as a project
// with no gems.
func TestASymlinkedLockfileOutsideTheHomeIsReported(t *testing.T) {
	root := t.TempDir()
	home := filepath.Join(root, "alice")
	project := filepath.Join(home, "web")
	claudeList(t, home, project)
	outside := filepath.Join(root, "bob", "shared.lock")
	testutil.WriteFile(t, outside, minimalLock("a", "1.0"))
	testutil.WriteFile(t, filepath.Join(project, gemfileFile), "")
	if err := os.Symlink(outside, filepath.Join(project, gemfileLockFile)); err != nil {
		t.Skipf("symlinks unavailable here: %v", err)
	}

	rows := run(t, roster(map[string]string{"alice": home}), table.QueryContext{})
	if got := packages(rows); len(got) != 0 {
		t.Errorf("gems from outside the home were listed: %v", got)
	}
	got := warnings(rows)
	if len(got) != 1 || !strings.HasPrefix(got[0], gemfileLockFile+": "+warnSentences[projectscan.WarnSourceLinkRefused]) {
		t.Errorf("warnings = %v, want one source_link_refused", got)
	}
}

// TestAnInHomeSymlinkedLockfileIsFollowedOneHop: a lockfile shared between checkouts by a link
// inside the home is read, and a link to a link is not.
func TestAnInHomeSymlinkedLockfileIsFollowedOneHop(t *testing.T) {
	home := filepath.Join(t.TempDir(), "alice")
	project := filepath.Join(home, "web")
	claudeList(t, home, project)
	testutil.WriteFile(t, filepath.Join(home, "shared", "Gemfile.lock"), minimalLock("a", "1.0"))
	testutil.WriteFile(t, filepath.Join(project, gemfileFile), "")
	link := filepath.Join(project, gemfileLockFile)
	if err := os.Symlink(filepath.Join("..", "shared", "Gemfile.lock"), link); err != nil {
		t.Skipf("symlinks unavailable here: %v", err)
	}
	rows := run(t, roster(map[string]string{"alice": home}), table.QueryContext{})
	if got := packages(rows); len(got) != 1 || len(warnings(rows)) != 0 || rows[0]["scan_complete"] != "1" {
		t.Errorf("rows = %v, want the shared lockfile's gem and no warning", rows)
	}

	if err := os.Symlink("Gemfile.lock", filepath.Join(home, "shared", "chain.lock")); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(link); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join("..", "shared", "chain.lock"), link); err != nil {
		t.Fatal(err)
	}
	rows = run(t, roster(map[string]string{"alice": home}), table.QueryContext{})
	if got := warnings(rows); len(packages(rows)) != 0 || len(got) != 1 ||
		!strings.HasPrefix(got[0], gemfileLockFile+": "+warnSentences[projectscan.WarnSourceLinkRefused]) {
		t.Errorf("rows = %v, want a link to a link refused", rows)
	}
}

// TestARefusedLinkBesideAReadableLockfileIsReported: the readable lockfile's rows are listed,
// complete because scan_complete describes their own lockfile, with a finding that names the
// refused one.
func TestARefusedLinkBesideAReadableLockfileIsReported(t *testing.T) {
	root := t.TempDir()
	home := filepath.Join(root, "alice")
	project := filepath.Join(home, "web")
	testutil.WriteFile(t, filepath.Join(project, gemfileLockFile), minimalLock("a", "1.0"))
	testutil.WriteFile(t, filepath.Join(project, gemfileFile), "")
	testutil.WriteFile(t, filepath.Join(root, "bob", "gems.locked"), minimalLock("b", "1.0"))
	if err := os.Symlink(filepath.Join(root, "bob", "gems.locked"), filepath.Join(project, gemsLockedFile)); err != nil {
		t.Skipf("symlinks unavailable here: %v", err)
	}
	claudeList(t, home, project)
	rows := run(t, roster(map[string]string{"alice": home}), table.QueryContext{})
	got := warnings(rows)
	if len(got) != 1 || !strings.HasPrefix(got[0], gemsLockedFile+": "+warnSentences[projectscan.WarnSourceLinkRefused]) {
		t.Errorf("warnings = %v, want one gems.locked source_link_refused", got)
	}
	if listed := packages(rows); !reflect.DeepEqual(listed, []string{"a@1.0-ruby " + gemfileLockFile}) {
		t.Errorf("packages = %v, want the Gemfile.lock row", listed)
	}
	for _, r := range rows {
		if want := map[bool]string{true: "1", false: "0"}[r["package_name"] != ""]; r["scan_complete"] != want {
			t.Errorf("row = %v, want scan_complete = %s", r, want)
		}
	}
}

// TestAnUnreadableHomeIsOneRow: a home this process cannot open is one row for the account, not
// one per client list.
func TestAnUnreadableHomeIsOneRow(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root opens any directory")
	}
	home := filepath.Join(t.TempDir(), "alice")
	if err := os.MkdirAll(home, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(home, 0); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(home, 0o755) })
	rows := run(t, roster(map[string]string{"alice": home}), table.QueryContext{})
	if len(rows) != 1 || !strings.HasPrefix(rows[0]["warning"], warnSentences[projectscan.WarnHomeUnreadable]) ||
		rows[0]["uid"] != wantUID {
		t.Errorf("rows = %v, want one home_unreadable row", rows)
	}
}
