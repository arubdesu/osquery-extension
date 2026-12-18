package rust_packages

import (
	"bytes"
	"strconv"
	"unicode/utf8"
)

// tomlKind is what a key in a TOML document defines, as tomlRedefinition tracks it.
type tomlKind int

const (
	tomlValue tomlKind = iota
	tomlTable
	tomlTables
)

// tomlNode is one key of a TOML document as the toml crate 1.1.5 records it while it parses
// (crates/toml/src/de/parser/document.rs and inline_table.rs): a value, a table, or an array of
// tables, whose last table is the only one later keys can reach. A table is implicit when a
// header's or a dotted key's path created it, dotted when a dotted key created or extended it,
// and inline when it is an inline table or a dotted key inside one created it.
type tomlNode struct {
	kind                     tomlKind
	implicit, dotted, inline bool
	keys                     map[string]*tomlNode
	last                     *tomlNode
}

// tomlLeaf is every value that is not a table: scalars, and arrays other than arrays of tables,
// which no key can extend.
var tomlLeaf = &tomlNode{kind: tomlValue}

func newTOMLTable(implicit, dotted, inline bool) *tomlNode {
	return &tomlNode{kind: tomlTable, implicit: implicit, dotted: dotted, inline: inline,
		keys: map[string]*tomlNode{}}
}

// tomlRedefinition reports whether a TOML document defines a key or table twice in a way the toml
// crate 1.1.5, which Cargo 0.101.0 reads Cargo.lock, Cargo.toml and .crates.toml with, refuses as
// `duplicate key` or `cannot extend value`, and the line of the key or header that does. It
// follows that crate's `document` and `on_inline_table` (crates/toml/src/de/parser/document.rs
// and inline_table.rs):
//   - a key assigned twice in one table, which includes a key that names a table a dotted key
//     made: `a.b = 1` and then `a = 2`.
//   - a dotted key whose path goes through a table a header defined, an inline table, an array
//     or a value: `[a]`, `[b]` and then `a.c = 1` is not possible, but `x = { a = 1 }` and then
//     `x.b = 2` is refused, and so is `[a]` with `b = {}` and then `b.c = 1`.
//   - a `[header]` that names a table a header or a dotted key defined, or a value or an inline
//     table, and a `[[header]]` that names anything but an array of tables. A table that only a
//     header's path created, `[a.b]` and then `[a]`, is not refused.
//   - inside an inline table, a key assigned twice, and a dotted key whose path goes through a
//     value or a nested inline table.
//
// BurntSushi/toml v1.6.0 accepts some of these documents, such as `a.b = 1` and then `a = 2`, or
// `note = { a = 1 }` and then `note.b = 2`, so a document it decodes is checked here too before
// it is taken as one Cargo reads. The check runs on a document the decoder has already accepted,
// after tomlLimits, which bounds the nesting it follows, so it reads keys and skips values
// without checking their syntax. A document it cannot follow is reported as refused at that point,
// so it withholds rather than lists. It keeps the keys of each table but only the last table of an
// array of tables, so a Cargo.lock costs one package's keys, and any document fewer nodes than the
// decoder's own result. pkg/tomlscan, which python_project_packages reads uv.lock and poetry.lock
// with, needs the same check, as Python's tomllib and the toml crate uv uses refuse these
// documents too.
func tomlRedefinition(data []byte) (line int, refused bool) {
	scan := tomlDefinitions{data: data}
	if at, ok := scan.document(); !ok {
		return bytes.Count(data[:min(at, len(data))], []byte("\n")) + 1, true
	}
	return 0, false
}

// tomlDefinitions is the state of one tomlRedefinition or tomlLeapSeconds: the document, the
// offset read up to, and, for tomlLeapSeconds, the offset of each leap second value read.
type tomlDefinitions struct {
	data  []byte
	pos   int
	leaps []int
}

// tomlLeapSeconds returns data with each bare date-time value whose seconds are 60, such as
// `1979-05-27T07:32:60Z` or `07:32:60`, given seconds 59, and data itself when there is none.
// toml_datetime 1.1.1, which Cargo 0.101.0 reads these files with, takes a second up to 60 for a
// leap second (`Datetime::from_str` in src/datetime.rs refuses only a second past 60), while the
// decoder parses the value with Go's time package, which refuses 60. No column reports a date or
// time, so the copy decodes to the same rows Cargo's reading gives. It reads the document as
// tomlRedefinition does, key by key and value by value, so only a value, never a string, comment,
// key or header, is changed. It reads past an offset or an inline table key the crate refuses, so
// a leap second after one is still changed and tomlRedefinition reports the refused value on its
// own line, and it stops at the first expression it cannot follow, which the decoder or
// tomlRedefinition then refuses. It runs after tomlLimits, which bounds the nesting it
// follows, reads the document once and copies it at most once.
func tomlLeapSeconds(data []byte) []byte {
	if !bytes.Contains(data, []byte(":60")) {
		return data
	}
	scan := tomlDefinitions{data: data, leaps: []int{}}
	for {
		scan.blank()
		if scan.pos >= len(data) {
			break
		}
		if data[scan.pos] == '[' {
			array := scan.pos+1 < len(data) && data[scan.pos+1] == '['
			scan.pos++
			if array {
				scan.pos++
			}
			if _, ok := scan.key(); !ok || !scan.expect(']') || array && !scan.expect(']') {
				break
			}
			continue
		}
		if _, ok := scan.key(); !ok || !scan.expect('=') {
			break
		}
		if _, _, ok := scan.value(); !ok {
			break
		}
	}
	if len(scan.leaps) == 0 {
		return data
	}
	copied := bytes.Clone(data)
	for _, at := range scan.leaps {
		copied[at], copied[at+1] = '5', '9'
	}
	return copied
}

// tomlLeapSecond returns the offset in token of the seconds of a bare local time or date-time
// whose seconds are 60, or -1: `HH:MM:60` or `YYYY-MM-DD` and `T`, `t` or a space and then
// `HH:MM:60`, each followed by nothing, a fraction or an offset.
func tomlLeapSecond(token []byte) int {
	token = bytes.TrimRight(token, " ")
	seconds := 6
	if len(token) > 10 && token[4] == '-' {
		if token[7] != '-' || bytes.IndexByte([]byte("Tt "), token[10]) < 0 ||
			!tomlDigits(token[:4]) || !tomlDigits(token[5:7]) || !tomlDigits(token[8:10]) {
			return -1
		}
		token, seconds = token[11:], 17
	}
	if len(token) < 8 || token[2] != ':' || token[5] != ':' || !tomlDigits(token[:2]) ||
		!tomlDigits(token[3:5]) || string(token[6:8]) != "60" ||
		len(token) > 8 && bytes.IndexByte([]byte(".Zz+-"), token[8]) < 0 {
		return -1
	}
	return seconds
}

// tomlDigits reports whether every byte of field is an ASCII digit.
func tomlDigits(field []byte) bool {
	for _, char := range field {
		if char < '0' || char > '9' {
			return false
		}
	}
	return true
}

// document reads each expression of the document in turn, and returns the offset of the first one
// that redefines a key, and false, or true when none does.
func (scan *tomlDefinitions) document() (int, bool) {
	root := newTOMLTable(false, false, false)
	current := root
	for {
		scan.blank()
		if scan.pos >= len(scan.data) {
			return 0, true
		}
		start := scan.pos
		if scan.data[scan.pos] == '[' {
			array := scan.pos+1 < len(scan.data) && scan.data[scan.pos+1] == '['
			scan.pos++
			if array {
				scan.pos++
			}
			path, ok := scan.key()
			if !ok || !scan.expect(']') || array && !scan.expect(']') {
				return start, false
			}
			parent := descendTOMLDocument(root, path[:len(path)-1], false)
			if parent == nil {
				return start, false
			}
			name, old := path[len(path)-1], parent.keys[path[len(path)-1]]
			switch {
			case array && old == nil:
				old = &tomlNode{kind: tomlTables}
				parent.keys[name] = old
				fallthrough
			case array && old.kind == tomlTables:
				old.last = newTOMLTable(false, false, false)
				current = old.last
			case array:
				return start, false
			case old == nil:
				current = newTOMLTable(false, false, false)
				parent.keys[name] = current
			case old.kind == tomlTable && old.implicit && !old.dotted && !old.inline:
				old.implicit = false
				current = old
			default:
				return start, false
			}
			continue
		}
		path, ok := scan.key()
		if !ok || !scan.expect('=') {
			return start, false
		}
		value, at, ok := scan.value()
		if !ok {
			return at, false
		}
		dotted := len(path) > 1
		parent := descendTOMLDocument(current, path[:len(path)-1], dotted)
		name := path[len(path)-1]
		if parent == nil || dotted && !parent.implicit || parent.keys[name] != nil {
			return start, false
		}
		parent.keys[name] = value
	}
}

// descendTOMLDocument walks a header's or a key's path from table, as document.rs's descend_path
// does: a missing table is made implicit, and dotted for a dotted key, an array of tables gives
// its last table, and a dotted key may go only through implicit tables, which it marks dotted. It
// returns nil where the crate refuses the path: through an inline table, a value, or, for a dotted
// key, a table a header defined.
func descendTOMLDocument(table *tomlNode, path []string, dotted bool) *tomlNode {
	for _, part := range path {
		child := table.keys[part]
		switch {
		case child == nil:
			child = newTOMLTable(true, dotted, false)
			table.keys[part] = child
		case child.kind == tomlTables:
			child = child.last
		case child.kind != tomlTable, child.inline, dotted && !child.implicit:
			return nil
		case dotted:
			child.dotted = true
		}
		table = child
	}
	return table
}

// value skips one value and returns the node it defines: an inline table, read key by key as
// inline_table.rs reads one, or tomlLeaf for anything else. It returns false, and the offset of the
// key that redefines one, for an inline table the crate refuses.
func (scan *tomlDefinitions) value() (*tomlNode, int, bool) {
	scan.space()
	start := scan.pos
	if start >= len(scan.data) {
		return nil, start, false
	}
	switch scan.data[start] {
	case '"', '\'':
		scan.pos = skipTOMLString(scan.data, start) + 1
		return tomlLeaf, 0, true
	case '[':
		scan.pos++
		for {
			scan.blank()
			if scan.pos >= len(scan.data) {
				return nil, scan.pos, false
			}
			if scan.data[scan.pos] == ']' {
				scan.pos++
				return tomlLeaf, 0, true
			}
			if _, at, ok := scan.value(); !ok {
				return nil, at, false
			}
			scan.blank()
			if scan.pos < len(scan.data) && scan.data[scan.pos] == ',' {
				scan.pos++
			}
		}
	case '{':
		scan.pos++
		table := newTOMLTable(false, false, true)
		for {
			scan.blank()
			if scan.pos >= len(scan.data) {
				return nil, scan.pos, false
			}
			if scan.data[scan.pos] == '}' {
				scan.pos++
				return table, 0, true
			}
			keyStart := scan.pos
			path, ok := scan.key()
			if !ok || !scan.expect('=') {
				return nil, keyStart, false
			}
			value, at, ok := scan.value()
			if !ok {
				return nil, at, false
			}
			// tomlLeapSeconds reads past a key the crate refuses, so tomlRedefinition reports it.
			if scan.leaps == nil && !defineInline(table, path, value) {
				return nil, keyStart, false
			}
			scan.blank()
			if scan.pos < len(scan.data) && scan.data[scan.pos] == ',' {
				scan.pos++
			}
		}
	}
	// A bare value: a number, boolean, date or time. A date or time runs on through spaces, as
	// tomlDecodeBytes reads one.
	end := start
	if tomlDatetime(scan.data[start:]) {
		for end < len(scan.data) && (scan.data[end] >= '0' && scan.data[end] <= '9' ||
			bytes.IndexByte([]byte("-:Tt .Zz+"), scan.data[end]) >= 0) {
			end++
		}
	}
	for end < len(scan.data) && bytes.IndexByte([]byte(" \t\r\n,]}#"), scan.data[end]) < 0 {
		end++
	}
	if end == start || scan.leaps == nil && tomlOffsetRefused(scan.data[start:end]) {
		return nil, start, false
	}
	if scan.leaps != nil {
		if at := tomlLeapSecond(scan.data[start:end]); at >= 0 {
			scan.leaps = append(scan.leaps, start+at)
		}
	}
	scan.pos = end
	return tomlLeaf, 0, true
}

// tomlOffsetRefused reports whether a bare value the decoder read as a date and time has an offset
// that toml_datetime 1.1.1, which Cargo 0.101.0 uses, refuses: an hour past 23 or a minute past
// 59 (`Datetime::from_str`). The decoder parses the value with Go's time package, which takes an
// offset hour up to 24 and a minute up to 60, so `+24:00` decodes there.
func tomlOffsetRefused(token []byte) bool {
	token = bytes.TrimRight(token, " ")
	length := len(token)
	if !tomlDatetime(token) || length < 6 || (token[length-6] != '+' && token[length-6] != '-') ||
		token[length-3] != ':' {
		return false
	}
	hours, minutes := token[length-5:length-3], token[length-2:]
	return string(hours) > "23" || string(minutes) > "59"
}

// defineInline sets a key in an inline table as inline_table.rs's finish_value does, and reports
// false where the crate refuses it: a dotted key whose path goes through a value or a table that
// is not one a dotted key made in this inline table, or a key already set.
func defineInline(table *tomlNode, path []string, value *tomlNode) bool {
	parents, name := path[:len(path)-1], path[len(path)-1]
	for _, part := range parents {
		child := table.keys[part]
		switch {
		case child == nil:
			child = newTOMLTable(true, true, true)
			table.keys[part] = child
		case child.kind != tomlTable || !child.implicit:
			return false
		}
		table = child
	}
	if table.dotted == (len(parents) == 0) || table.keys[name] != nil {
		return false
	}
	table.keys[name] = value
	return true
}

// key reads a key or a table header's name, its parts separated by dots with optional spaces
// around them, each bare, a basic string or a literal string, and returns the parts as the
// crate compares them, with a basic string's escapes replaced.
func (scan *tomlDefinitions) key() ([]string, bool) {
	var path []string
	for {
		scan.space()
		if scan.pos >= len(scan.data) {
			return nil, false
		}
		start := scan.pos
		var part string
		switch quote := scan.data[start]; quote {
		case '"', '\'':
			end := skipTOMLString(scan.data, start)
			if end >= len(scan.data) || end == start || scan.data[end] != quote {
				return nil, false
			}
			raw := scan.data[start+1 : end]
			if quote == '\'' {
				part = string(raw)
			} else {
				decoded, ok := tomlBasicKey(raw)
				if !ok {
					return nil, false
				}
				part = decoded
			}
			scan.pos = end + 1
		default:
			for scan.pos < len(scan.data) &&
				bytes.IndexByte([]byte(" \t\r\n.=[]{},#\"'"), scan.data[scan.pos]) < 0 {
				scan.pos++
			}
			if scan.pos == start {
				return nil, false
			}
			part = string(scan.data[start:scan.pos])
		}
		path = append(path, part)
		scan.space()
		if scan.pos < len(scan.data) && scan.data[scan.pos] == '.' {
			scan.pos++
			continue
		}
		return path, true
	}
}

// tomlBasicKey replaces the escapes of a basic string key: TOML 1.1's `\b`, `\t`, `\n`, `\f`,
// `\r`, `\e`, `\"`, `\\`, `\xHH`, `\uHHHH` and `\UHHHHHHHH`.
func tomlBasicKey(raw []byte) (string, bool) {
	if bytes.IndexByte(raw, '\\') < 0 {
		return string(raw), true
	}
	out := make([]byte, 0, len(raw))
	for index := 0; index < len(raw); index++ {
		if raw[index] != '\\' {
			out = append(out, raw[index])
			continue
		}
		index++
		if index >= len(raw) {
			return "", false
		}
		digits := 0
		switch raw[index] {
		case 'b':
			out = append(out, '\b')
		case 't':
			out = append(out, '\t')
		case 'n':
			out = append(out, '\n')
		case 'f':
			out = append(out, '\f')
		case 'r':
			out = append(out, '\r')
		case 'e':
			out = append(out, 0x1b)
		case '"', '\\':
			out = append(out, raw[index])
		case 'x':
			digits = 2
		case 'u':
			digits = 4
		case 'U':
			digits = 8
		default:
			return "", false
		}
		if digits == 0 {
			continue
		}
		if index+1+digits > len(raw) {
			return "", false
		}
		code, err := strconv.ParseUint(string(raw[index+1:index+1+digits]), 16, 32)
		if err != nil || !utf8.ValidRune(rune(code)) {
			return "", false
		}
		out = utf8.AppendRune(out, rune(code))
		index += digits
	}
	return string(out), true
}

// expect skips spaces and reads one byte, reporting whether it is want.
func (scan *tomlDefinitions) expect(want byte) bool {
	scan.space()
	if scan.pos >= len(scan.data) || scan.data[scan.pos] != want {
		return false
	}
	scan.pos++
	return true
}

// space skips spaces and tabs, the white space inside a line.
func (scan *tomlDefinitions) space() {
	for scan.pos < len(scan.data) && (scan.data[scan.pos] == ' ' || scan.data[scan.pos] == '\t') {
		scan.pos++
	}
}

// blank skips white space, line ends and comments, which may come between expressions, array
// elements and, in TOML 1.1, inline table entries.
func (scan *tomlDefinitions) blank() {
	for scan.pos < len(scan.data) {
		switch scan.data[scan.pos] {
		case ' ', '\t', '\r', '\n':
			scan.pos++
		case '#':
			for scan.pos < len(scan.data) && scan.data[scan.pos] != '\n' {
				scan.pos++
			}
		default:
			return
		}
	}
}
