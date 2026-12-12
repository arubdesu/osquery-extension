package home_toolchain_binaries

import (
	"os"
	"testing"
	"time"

	"github.com/osquery/osquery-go/plugin/table"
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
