//go:build unix

package nix_packages

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/osquery/osquery-go/plugin/table"

	"github.com/macadmins/osquery-extension/pkg/testutil"
)

// TestSymlinkedLockfileIsRefused: a flake.lock that is a link to a file outside the home is not
// read, and the refusal is reported.
func TestSymlinkedLockfileIsRefused(t *testing.T) {
	nixRoot(t)
	home := filepath.Join(t.TempDir(), "alice")
	project := filepath.Join(home, "app")
	outside := filepath.Join(t.TempDir(), "flake.lock")
	testutil.WriteFile(t, outside, lockWith(`"a":"a"`, `"a":`+githubNode("o", "r", "", "")))
	symlink(t, outside, filepath.Join(project, lockFile))
	claudeList(t, home, project)
	rows := run(t, roster(map[string]string{"alice": home}), table.QueryContext{})
	if len(bySource(rows, sourceLockfile)) != 0 {
		t.Errorf("a linked lock file outside the home was read: %v", rows)
	}
	if got := strings.Join(warnings(rows), "\n"); !strings.Contains(got, "flake.lock: this flake.lock or manifest.json is a symbolic link") {
		t.Errorf("warnings = %s", got)
	}
}

// TestSymlinkedProfilesDirectoryIsRefused: a ~/.local that is a link is not followed, and the
// profiles directory is reported as unread.
func TestSymlinkedProfilesDirectoryIsRefused(t *testing.T) {
	nixRoot(t)
	home := filepath.Join(t.TempDir(), "alice")
	elsewhere := t.TempDir()
	generationIn(t, filepath.Join(elsewhere, "state", "nix", "profiles"), "profile", 1,
		"2c7rhnxzkq9rsy6ig4g0dkawp5kz8b2f-profile", profileManifest())
	if err := os.MkdirAll(home, 0o755); err != nil {
		t.Fatal(err)
	}
	symlink(t, elsewhere, filepath.Join(home, ".local"))
	rows := run(t, roster(map[string]string{"alice": home}), table.QueryContext{})
	if len(bySource(rows, sourceGeneration))+len(bySource(rows, sourceProfile)) != 0 {
		t.Errorf("profiles behind a link were read: %v", rows)
	}
	if got := strings.Join(warnings(rows), "\n"); !strings.Contains(got, "reason=refused_path") {
		t.Errorf("warnings = %s", got)
	}
}

// TestCancelledQueryReportsTheSystemStop: a query cancelled before it starts reads no system
// profile and says so.
func TestCancelledQueryReportsTheSystemStop(t *testing.T) {
	nixRoot(t)
	generationIn(t, filepath.Join(nixStateDir, systemProfilesRel), "system", 1,
		"4y1x0nvzh0wd3vl5kq2bf7wxa1pnm6qs-darwin-system-26.11.4748a9b", "")
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	rows, err := generate(ctx, table.QueryContext{}, roster(map[string]string{}))
	if err != nil {
		t.Fatal(err)
	}
	if len(bySource(rows, sourceGeneration)) != 0 ||
		!strings.Contains(strings.Join(warnings(rows), "\n"), "cancelled while the Nix system profiles were read") {
		t.Errorf("rows = %v", rows)
	}
}

// TestReplacedProfileLinkIsRefused: a profile link replaced between the read of its owner and the
// read of its target is refused, so the replacement is not given the first link's owner.
func TestReplacedProfileLinkIsRefused(t *testing.T) {
	base := t.TempDir()
	dir := filepath.Join(base, "profiles")
	symlink(t, "profile-1-link", filepath.Join(dir, "profile"))
	if target, _, err := readOwnedLink(base, "profiles", "profile"); err != nil || target != "profile-1-link" {
		t.Fatalf("unreplaced link: %q %v", target, err)
	}
	t.Cleanup(func() { linkStatHook = func() {} })
	linkStatHook = func() {
		if err := os.Remove(filepath.Join(dir, "profile")); err != nil {
			t.Error(err)
		}
		if err := os.Symlink("profile-22-link", filepath.Join(dir, "profile")); err != nil {
			t.Error(err)
		}
	}
	if target, owner, err := readOwnedLink(base, "profiles", "profile"); err == nil {
		t.Errorf("replaced link read as %q owned by %s", target, owner)
	}
}

// TestSymlinkedNixIsRefused: a /nix that is a link, which LocalStore refuses for the store's
// parents, is not followed: a manifest in the store behind it is a refusal, and the system
// profiles behind it are not listed.
func TestSymlinkedNixIsRefused(t *testing.T) {
	root := nixRoot(t)
	moved := filepath.Join(root, "real-nix")
	if err := os.Rename(filepath.Join(root, "nix"), moved); err != nil {
		t.Fatal(err)
	}
	symlink(t, moved, filepath.Join(root, "nix"))
	home := filepath.Join(t.TempDir(), "alice")
	generationIn(t, filepath.Join(home, homeProfilesRel), "profile", 1, "2c7rhnxzkq9rsy6ig4g0dkawp5kz8b2f-profile",
		profileManifest())
	generationIn(t, filepath.Join(nixStateDir, systemProfilesRel), "system", 1,
		"4y1x0nvzh0wd3vl5kq2bf7wxa1pnm6qs-darwin-system-26.11.4748a9b", "")
	rows := run(t, roster(map[string]string{"alice": home}), table.QueryContext{})
	if profiles := bySource(rows, sourceProfile); len(profiles) != 0 {
		t.Errorf("a manifest behind a linked /nix was read: %v", profiles)
	}
	for _, r := range bySource(rows, sourceGeneration) {
		if r["name"] == "system" {
			t.Errorf("a system profile behind a linked /nix was listed: %v", r)
		}
	}
	if got := strings.Join(warnings(rows), "\n"); !strings.Contains(got, "manifest.json: this flake.lock or manifest.json is a symbolic link") ||
		!strings.Contains(got, "reason=refused_path") {
		t.Errorf("warnings = %s", got)
	}
}
