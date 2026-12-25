package home_toolchain_binaries

import (
	"context"
	"os"
	"runtime"
	"testing"
	"time"

	"github.com/osquery/osquery-go/plugin/table"

	"github.com/macadmins/osquery-extension/pkg/fsscan"
	"github.com/macadmins/osquery-extension/pkg/projectscan"
)

// makeExecutable sets the execute bits on each path. Windows has none, and lists every file.
func makeExecutable(t *testing.T, paths ...string) {
	t.Helper()
	for _, path := range paths {
		if err := os.Chmod(path, 0o755); err != nil {
			t.Fatal(err)
		}
	}
}

// skipWithoutExecuteBits skips a test that lists files under macOS rules, which list a regular file
// only when it has an execute bit. Windows stores none, so there it would list nothing, and
// production, which uses the rules of the platform it runs on, never reads a signature there.
func skipWithoutExecuteBits(t *testing.T) {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("macOS rules list only a file with an execute bit, which Windows does not store")
	}
}

// farDeadline is a deadline no test reaches.
func farDeadline() time.Time { return time.Now().Add(time.Hour) }

// clearCache empties the inspection cache, so a test starts with nothing cached.
func clearCache() {
	cacheMutex.Lock()
	defer cacheMutex.Unlock()
	clear(cache)
}

// emptyQuery is a query with no constraints.
func emptyQuery() table.QueryContext {
	return table.QueryContext{Constraints: map[string]table.ConstraintList{}}
}

// listDir lists one directory of account's home, stored as storage, with state.
func listDir(state *queryState, account fsscan.UserHome, storage fsscan.ErrClass,
	dir string) []row {
	rows, _ := state.directoryRows(account, storage, func() bool { return true }, dir)
	return rows
}

// settledState is a query whose clock is a minute ahead, so the files a test just wrote count as
// settled and their inspections are cached.
func settledState(goos string) *queryState {
	state := newQueryState(nil, testSeams(), goos)
	state.now = func() time.Time { return time.Now().Add(time.Minute) }
	return state
}

// scanHome runs the scan for one account's home as a query does, so the time budget, the stop
// row and the output caps are projectscan's.
func scanHome(ctx context.Context, state *queryState, account fsscan.UserHome,
	deadline time.Time) []row {
	limits := projectscan.Limits{Rows: state.maxRows, Bytes: state.maxOutputBytes}
	return state.scanner().DiscoverHome(ctx, account, deadline, limits, limits, nil)
}
