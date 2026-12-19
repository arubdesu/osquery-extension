package projectscan

import (
	"unicode/utf8"

	"github.com/macadmins/osquery-extension/pkg/fsscan"
)

// listedRows counts the rows that list an entry rather than report a finding.
func (scan Scanner[E, P, F]) listedRows(rows []Row[E, P]) int {
	count := 0
	for _, r := range rows {
		if r.Entry.Listed() {
			count++
		}
	}
	return count
}

// capReached reports which output cap stopped a home's scan part way through, if either did.
func capReached[E Entry, P any](rows []Row[E, P]) (byRows, byBytes bool) {
	for _, r := range rows {
		switch r.Warning.Code {
		case WarnRowLimitInHome:
			byRows = true
		case WarnOutputSizeInHome:
			byBytes = true
		}
	}
	return byRows, byBytes
}

// RowBytes is the most one listed row can take in the output: the row as the table publishes it
// for account, as a JSON object of column names and string values, each at its JSONWidth.
// Measured from the published row rather than the stored values, so a publication rule that
// lengthens a value, as redaction can lengthen a project path, and a column added later are both
// counted.
func (scan Scanner[E, P, F]) RowBytes(r Row[E, P], account fsscan.UserHome) int {
	r.User, r.UID, r.UserID = account.Name, account.UID, account.ID
	published := scan.Publish(r)
	// Two braces, and a comma between each pair of columns.
	total := 2
	if len(published) > 1 {
		total += len(published) - 1
	}
	for column, value := range published {
		// The quotes around the name and the value, and the colon between them.
		total += JSONWidth(column) + JSONWidth(value) + 5
	}
	return total
}

// JSONWidth is the most bytes s can take as a JSON string value: a quote, a backslash and the
// control characters with a short escape (\b, \f, \n, \r, \t) are two bytes; <, > and & are six
// as Go's encoder escapes them, and so is every other control character, each byte of invalid
// UTF-8, and U+2028 or U+2029. A table's own values are grammar-checked ASCII, and
// fsscan.ContainProjectPath refuses a recorded project path with a control character anywhere,
// its home prefix included, but the account name, uid and user_id come from the roster
// unfiltered.
func JSONWidth(s string) int {
	width := 0
	for index := 0; index < len(s); {
		char, size := utf8.DecodeRuneInString(s[index:])
		switch {
		case char == utf8.RuneError && size == 1, char == ' ', char == ' ':
			width += 6
		case char == '"', char == '\\', char == '\b', char == '\f', char == '\n', char == '\r', char == '\t':
			width += 2
		case char < 0x20:
			width += 6
		case char == '<', char == '>', char == '&':
			width += 6
		default:
			width += size
		}
		index += size
	}
	return width
}

// outputBytes sums RowBytes over the listed rows. Findings are not counted, as they are not
// counted against the row cap: a diagnostic row is kept whatever the limits.
func (scan Scanner[E, P, F]) outputBytes(rows []Row[E, P], account fsscan.UserHome) int {
	total := 0
	for _, r := range rows {
		if r.Entry.Listed() {
			total += scan.RowBytes(r, account)
		}
	}
	return total
}

// keepListedRows returns rows with every finding and the listed rows that fit room, in order,
// stopping at the first that does not, and reports which limits that row met: the row count,
// the bytes, or both. The project's listing is cut short, so the listed rows it keeps are
// marked incomplete.
func (scan Scanner[E, P, F]) keepListedRows(rows []Row[E, P], room Limits,
	account fsscan.UserHome) ([]Row[E, P], bool, bool) {
	kept := make([]Row[E, P], 0, len(rows))
	stopped, byRows, byBytes := false, false, false
	for _, r := range rows {
		if r.Entry.Listed() {
			if stopped {
				continue
			}
			// Measured as it is kept, incomplete, in case a table's form of scan_complete is
			// longer for an incomplete row.
			r.ScanComplete = false
			size := scan.RowBytes(r, account)
			if room.Rows <= 0 || size > room.Bytes {
				stopped, byRows, byBytes = true, room.Rows <= 0, size > room.Bytes
				continue
			}
			room.Rows--
			room.Bytes -= size
		}
		kept = append(kept, r)
	}
	return kept, byRows, byBytes
}

// restoreWholeDirectories gives each listed row in kept, which keepListedRows kept of rows and
// marked incomplete, its completeness in rows back when every listed row of its ProjectPath was
// kept, so a cap that cuts one directory leaves a directory before it that fit whole as it was.
// The i-th listed row of kept is the i-th listed row of rows, as keepListedRows keeps the first.
func restoreWholeDirectories[E Entry, P any](rows, kept []Row[E, P]) {
	var listed []Row[E, P]
	total := make(map[string]int)
	for _, r := range rows {
		if r.Entry.Listed() {
			listed = append(listed, r)
			total[r.ProjectPath]++
		}
	}
	keptPerPath := make(map[string]int)
	for _, r := range kept {
		if r.Entry.Listed() {
			keptPerPath[r.ProjectPath]++
		}
	}
	index := 0
	for position := range kept {
		if !kept[position].Entry.Listed() {
			continue
		}
		if path := kept[position].ProjectPath; keptPerPath[path] == total[path] {
			kept[position].ScanComplete = listed[index].ScanComplete
		}
		index++
	}
}
