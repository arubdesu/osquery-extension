//go:build windows

package php_packages

import (
	"testing"

	"github.com/macadmins/osquery-extension/pkg/fsscan"
)

// init gives every test in this package the conventional roaming location on Windows. The
// tests' homes are temporary directories with no registry hive, so the real lookup would make
// each Composer home undetermined.
func init() {
	seams.RoamingAppDataFor = func(string, string) (string, bool, bool) { return "", false, true }
}

// TestAStoppedScanLooksUpNoRoamingFolder: a stop before the roaming folder lookup leaves the
// Composer home stopped, not undetermined, and the lookup is not made.
func TestAStoppedScanLooksUpNoRoamingFolder(t *testing.T) {
	saved := seams.RoamingAppDataFor
	looked := 0
	seams.RoamingAppDataFor = func(string, string) (string, bool, bool) { looked++; return "", false, false }
	t.Cleanup(func() { seams.RoamingAppDataFor = saved })
	state := readHomeState(t.TempDir(), "", fsscan.ErrClass(""), func() bool { return false })
	if looked != 0 || state.undetermined || !state.unsure || state.dirs != nil {
		t.Errorf("after a stop: %d lookups, %+v", looked, state)
	}
}
