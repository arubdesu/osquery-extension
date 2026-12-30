//go:build windows

package java_runtimes

import (
	"path/filepath"
	"testing"

	"github.com/macadmins/osquery-extension/pkg/testutil"
)

// TestAJunctionIsNotFollowedOnWindows: a junction in a folder is not followed, even to a
// directory beside it, because fsscan has no Windows link reader to tell an alias from a link
// out of the folder. It is counted, and the folder's rows are incomplete.
func TestAJunctionIsNotFollowedOnWindows(t *testing.T) {
	home := filepath.Join(t.TempDir(), "alice")
	folder := filepath.Join(home, ".jdks")
	testutil.WriteFile(t, filepath.Join(folder, "17.0.2", releaseFile), zuluRelease)
	testutil.Junction(t, filepath.Join(folder, "17"), filepath.Join(folder, "17.0.2"))
	rd := reader{base: home, home: true, proceed: func() bool { return true }}
	rows, _ := rd.read(location{kind: locationIntelliJ, folder: ".jdks", homes: toolHomes})
	if len(rows) != 2 || !rows[0].Entry.Found || rows[0].ScanComplete ||
		rows[0].Entry.JavaHome != filepath.Join(folder, "17.0.2") ||
		rows[1].Warning.Code != warnLinksNotFollowed || rows[1].Warning.Count != 1 {
		t.Errorf("rows %+v, want the runtime incomplete and the junction counted once", rows)
	}
}
