package precommit_hooks

import (
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/osquery/osquery-go/plugin/table"

	"github.com/macadmins/osquery-extension/pkg/fsscan"
	"github.com/macadmins/osquery-extension/pkg/projectscan"
	"github.com/macadmins/osquery-extension/pkg/testutil"
	"github.com/macadmins/osquery-extension/pkg/utils"
)

// otherAccount is an identity that is not the account running the test, as the roster reports
// it: the uid one past the process's on POSIX, and a made-up SID on Windows.
func otherAccount() (uid, uuid string) {
	mine, sid := testutil.Account()
	if sid != "" {
		return "1001", "S-1-5-21-1-2-3-1001"
	}
	number, err := strconv.Atoi(mine)
	if err != nil {
		panic("the test account's uid is not a number: " + mine)
	}
	return strconv.Itoa(number + 1), ""
}

// TestAFileOwnedByAnotherAccountIsRefusedAndReported: a configuration and a clone's git files
// under a home whose roster identity is not the files' owner are refused and reported with
// reason=owner_mismatch, and nothing is listed from them. Under the account that owns them they
// are listed, so the refusal is the owner check and not the fixture.
func TestAFileOwnedByAnotherAccountIsRefusedAndReported(t *testing.T) {
	home, project := projectWithConfig(t, basicConfig)
	writeClone(t, home, "repoabcdefgh", shallowFetchHead, commitA+"\n", "py_env-python3")
	if err := testutil.OwnAsTestAccount(home); err != nil {
		t.Logf("the fixture keeps the owner Windows gave it: %v", err)
	}
	if testutil.PrivilegedOwner(filepath.Join(project, configFile)) {
		t.Skip("a privileged account owns the fixture, and a privileged owner passes the check")
	}
	uid, uuid := otherAccount()
	notOwner := &utils.MockOsqueryClienter{Data: map[string][]map[string]string{fsscan.UsersQuery: {
		{"uid": uid, "uuid": uuid, "username": "alice", "directory": home, "shell": "/bin/zsh"},
	}}}
	reason := "reason=" + string(fsscan.ClassOwnerMismatch)
	for name, testCase := range map[string]struct {
		query    table.QueryContext
		sentence string
	}{
		"the configuration": {onPath(project),
			configFile + ": " + warnSentences[projectscan.WarnProjectRefused]},
		"the clone": {table.QueryContext{},
			fetchHeadFile + ": " + warnSentences[warnGitFileUnreadable]},
	} {
		rows := run(t, notOwner, testCase.query)
		if got := hooks(rows); len(got) != 0 {
			t.Errorf("%s: hooks were listed from files owned by another account: %v", name, got)
		}
		reported := false
		for _, got := range warnings(rows) {
			reported = reported || (strings.HasPrefix(got, testCase.sentence) &&
				strings.Contains(got, reason))
		}
		if !reported {
			t.Errorf("%s: warnings = %q, want one with %s", name, warnings(rows), reason)
		}
	}
	if rows := run(t, roster(map[string]string{"alice": home}), table.QueryContext{}); len(hooks(rows)) != 3 {
		t.Errorf("the same files under the account that owns them listed %v", hooks(rows))
	}
}
