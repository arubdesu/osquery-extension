//go:build windows

package fsscan

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/macadmins/osquery-extension/pkg/testutil"
)

// TestAJunctionedProfileIsOmitted: on Windows osquery's users table reports the directory the
// ProfileList registry key records, and a ProfileList entry whose directory is a junction is
// refused as home_redirected rather than used as the base every read for the account is rooted
// at. TestRedirectsElsewhereCoversBothLinkModes asserts the mode bits. This checks the mode a real
// junction has, through the os.Lstat that ListUserHomes passes. The profile directory's owner is
// not checked, by design: each file read under it is.
func TestAJunctionedProfileIsOmitted(t *testing.T) {
	root := t.TempDir()
	real := filepath.Join(root, "alice")
	if err := os.MkdirAll(real, 0o755); err != nil {
		t.Fatal(err)
	}
	junctioned := filepath.Join(root, "bob")
	testutil.Junction(t, junctioned, real)
	uid, uuid := testutil.Account()
	rows := []map[string]string{
		{"uid": uid, "uuid": uuid, "username": "alice", "directory": real, "shell": ""},
		{"uid": uid, "uuid": uuid, "username": "bob", "directory": junctioned, "shell": ""},
	}

	got := homesFromUsers(rows, nil, os.Lstat)
	if len(got.Homes) != 1 || got.Homes[0].Name != "alice" {
		t.Errorf("homes = %+v, want alice's alone", got.Homes)
	}
	if len(got.Skipped) != 1 || got.Skipped[0].Name != "bob" || got.Skipped[0].Code != OmittedHomeRedirected ||
		got.Skipped[0].Path != junctioned {
		t.Errorf("skipped = %+v, want bob as home_redirected at %q", got.Skipped, junctioned)
	}
}
