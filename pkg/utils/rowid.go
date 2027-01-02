package utils

import (
	"context"
	"maps"
	"slices"
	"strconv"

	"github.com/osquery/osquery-go/plugin/table"
)

// rowIDKey is the key osquery reads a row's SQLite rowid from (DynamicTableRow::get_rowid). It is
// not a column.
const rowIDKey = "rowid"

// WithRowIDs wraps a table's generate function where the table is registered, so each row has a
// rowid made from its values. Without one osquery uses the row's place in its own scan. SQLite
// answers `a = 1 OR (a = 2 AND b = 3)` with a scan for each side and drops a row whose rowid it
// has seen, so the first rows of the second scan would be taken for the first rows of the first.
//
// Equal rows of one scan are numbered, so each is kept. A row two scans give different values,
// such as scan_complete when one of them stopped early, is returned from both.
//
// Each row must be a map of its own, since the rowid is written to it.
func WithRowIDs(generate table.GenerateFunc) table.GenerateFunc {
	return func(ctx context.Context, queryContext table.QueryContext) ([]map[string]string, error) {
		rows, err := generate(ctx, queryContext)
		if err != nil {
			return rows, err
		}
		seen := make(map[uint64]int, len(rows))
		var columns []string
		for _, row := range rows {
			if _, present := row[rowIDKey]; present || row == nil {
				continue
			}
			columns = sortedColumns(row, columns)
			hash := hashRow(row, columns)
			repeat := seen[hash]
			seen[hash]++
			if repeat > 0 {
				hash = (hash ^ uint64(repeat)) * fnvPrime
			}
			// Shifted to 63 bits, as osquery reads a signed number.
			row[rowIDKey] = strconv.FormatUint(hash>>1, 10)
		}
		return rows, nil
	}
}

// sortedColumns returns row's column names in order. The last row's are returned as they are when
// row has the same ones, as the rows of a table do, so a large result is not sorted row by row.
func sortedColumns(row map[string]string, last []string) []string {
	same := len(row) == len(last)
	for i := 0; same && i < len(last); i++ {
		_, same = row[last[i]]
	}
	if same {
		return last
	}
	return slices.Sorted(maps.Keys(row))
}

// The 64-bit FNV-1a constants. The hash is written out here because hash/fnv takes a []byte, which
// would copy every value of every row.
const (
	fnvOffset = 14695981039346656037
	fnvPrime  = 1099511628211
)

// hashRow hashes a row's column names and values.
func hashRow(row map[string]string, columns []string) uint64 {
	hash := uint64(fnvOffset)
	for _, column := range columns {
		hash = hashText(hash, column)
		hash = hashText(hash, row[column])
	}
	return hash
}

// hashText adds text to hash after its length, so no two rows give the same bytes.
func hashText(hash uint64, text string) uint64 {
	length := uint64(len(text))
	for shift := 0; shift < 32; shift += 8 {
		hash = (hash ^ (length >> shift & 0xff)) * fnvPrime
	}
	for i := range len(text) {
		hash = (hash ^ uint64(text[i])) * fnvPrime
	}
	return hash
}
