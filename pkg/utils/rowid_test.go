package utils

import (
	"context"
	"errors"
	"maps"
	"strconv"
	"testing"

	"github.com/osquery/osquery-go/plugin/table"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func rowIDs(t *testing.T, rows ...map[string]string) []string {
	t.Helper()
	got, err := WithRowIDs(func(context.Context, table.QueryContext) ([]map[string]string, error) {
		copied := make([]map[string]string, len(rows))
		for index, row := range rows {
			copied[index] = maps.Clone(row)
		}
		return copied, nil
	})(context.Background(), table.QueryContext{})
	require.NoError(t, err)
	ids := make([]string, len(got))
	for index, row := range got {
		number, err := strconv.ParseInt(row["rowid"], 10, 64)
		require.NoError(t, err)
		assert.GreaterOrEqual(t, number, int64(0))
		ids[index] = row["rowid"]
	}
	return ids
}

// TestWithRowIDsTellsScansApart: a row has one ID wherever it is in a scan, and rows with other
// values, or the same text split between columns another way, have others.
func TestWithRowIDsTellsScansApart(t *testing.T) {
	first, second := map[string]string{"path": "a", "name": "x"}, map[string]string{"path": "b", "name": "x"}
	both, alone := rowIDs(t, first, second), rowIDs(t, second)
	assert.Equal(t, both[1], alone[0])
	assert.NotEqual(t, both[0], both[1])
	split := rowIDs(t, map[string]string{"a": "b", "c": ""}, map[string]string{"a": "", "c": "b"}, map[string]string{"a": "b"})
	assert.NotEqual(t, split[0], split[1])
	assert.NotEqual(t, split[0], split[2])
}

// TestWithRowIDsKeepsEqualRows: equal rows of one scan have different IDs, the same ones each time.
func TestWithRowIDsKeepsEqualRows(t *testing.T) {
	row := map[string]string{"name": "x"}
	ids := rowIDs(t, row, row, row)
	assert.NotEqual(t, ids[0], ids[1])
	assert.NotEqual(t, ids[1], ids[2])
	assert.NotEqual(t, ids[0], ids[2])
	assert.Equal(t, ids[:2], rowIDs(t, row, row))
}

// TestWithRowIDsLeavesTheRest: a table's own rowid, a nil row and its error are passed on.
func TestWithRowIDsLeavesTheRest(t *testing.T) {
	for _, failure := range []error{nil, errors.New("failed")} {
		rows, err := WithRowIDs(func(context.Context, table.QueryContext) ([]map[string]string, error) {
			return []map[string]string{{"rowid": "7"}, nil}, failure
		})(context.Background(), table.QueryContext{})
		assert.Equal(t, failure, err)
		assert.Equal(t, []map[string]string{{"rowid": "7"}, nil}, rows)
	}
}
