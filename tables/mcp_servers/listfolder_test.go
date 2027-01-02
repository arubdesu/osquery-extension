package mcp_servers

import (
	"path/filepath"
	"testing"

	"github.com/macadmins/osquery-extension/pkg/fsscan"
	"github.com/macadmins/osquery-extension/pkg/testutil"
)

// TestAFileInPlaceOfCodexsFolderIsNoList: Codex's list cannot exist below a file called .codex, so
// nothing is missing. A list that is there and too large is.
func TestAFileInPlaceOfCodexsFolderIsNoList(t *testing.T) {
	home := t.TempDir()
	testutil.WriteFile(t, filepath.Join(home, ".codex"), "x")
	testutil.WriteFile(t, filepath.Join(home, ".other", "config.toml"), "long")
	for rel, want := range map[string]fsscan.ErrClass{".codex/config.toml": fsscan.ClassNone,
		".other/config.toml": fsscan.ClassTooLarge} {
		_, err := fsscan.ReadBoundedUnder(home, filepath.FromSlash(rel), fsscan.ReadOpts{MaxSize: 2})
		if _, got := capturedList(nil, err); got != want {
			t.Errorf("%s: %v gives %q, want %q", rel, err, got, want)
		}
	}
	if rows := discoverForTest("alice", home); len(rows) != 0 {
		t.Errorf("rows = %+v, want none, the listing of Codex's profiles included", rows)
	}
}
