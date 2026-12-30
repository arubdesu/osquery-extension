//go:build windows

package php_packages

import (
	"path/filepath"
	"strings"
	"testing"

	"github.com/osquery/osquery-go/plugin/table"

	"github.com/macadmins/osquery-extension/pkg/fsscan"
	"github.com/macadmins/osquery-extension/pkg/testutil"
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
	state := readHomeState(t.TempDir(), "", fsscan.ErrClass(""), systemXDGDir, func() bool { return false })
	if looked != 0 || state.undetermined || !state.unsure || state.dirs != nil {
		t.Errorf("after a stop: %d lookups, %+v", looked, state)
	}
}

// TestAnUndeterminedHomeThatIsAProjectIsReportedOnce: a project at the conventional Composer home
// of an account whose roaming folder is redirected reports php_composer_home_undetermined once
// under its path, beside the lock file's rows.
func TestAnUndeterminedHomeThatIsAProjectIsReportedOnce(t *testing.T) {
	saved := seams.RoamingAppDataFor
	seams.RoamingAppDataFor = func(string, string) (string, bool, bool) { return "", true, true }
	t.Cleanup(func() { seams.RoamingAppDataFor = saved })
	home := filepath.Join(t.TempDir(), "alice")
	project := filepath.Join(home, windowsComposerDir)
	testutil.WriteFile(t, filepath.Join(project, manifestFile), `{"config":{"allow-plugins":true}}`)
	testutil.WriteFile(t, filepath.Join(project, lockFile), lockWith(`{"name":"acme/pkg","version":"1.0.0"}`))
	claudeList(t, home)
	if got := packages(run(t, roster(map[string]string{"alice": home}), table.QueryContext{})); len(got) != 1 {
		t.Errorf("not recorded: packages = %v", got)
	}
	claudeList(t, home, project)
	rows := run(t, roster(map[string]string{"alice": home}), onPath(project))
	count := 0
	for _, found := range rows {
		if found["project_path"] == project &&
			strings.Contains(found["warning"], warnSentences[warnHomeUndetermined]) {
			count++
		}
	}
	if count != 1 {
		t.Errorf("%d php_composer_home_undetermined rows, want 1: %v", count, warnings(rows))
	}
	if got := packages(rows); len(got) != 1 || !strings.Contains(got[0], "complete=0") {
		t.Errorf("packages = %v", got)
	}
}
