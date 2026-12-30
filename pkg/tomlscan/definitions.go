package tomlscan

import (
	"bytes"
	"strconv"
	"unicode/utf8"
)

// nodeKind is what a key in a TOML document defines, as redefinition tracks it.
type nodeKind int

const (
	valueNode nodeKind = iota
	tableNode
	tablesNode
)

// node is one key of a TOML document as the toml crate 1.1.5 records it while it parses
// (crates/toml/src/de/parser/document.rs and inline_table.rs): a value, a table, or an array of
// tables, whose last table is the only one later keys can reach. A table is implicit when a
// header's or a dotted key's path created it, dotted when a dotted key created or extended it,
// and inline when it is an inline table or a dotted key inside one created it.
type node struct {
	kind                     nodeKind
	implicit, dotted, inline bool
	keys                     map[string]*node
	last                     *node
}

// leaf is every value that is not a table: scalars, and arrays other than arrays of tables, which
// no key can extend.
var leaf = &node{kind: valueNode}

func newTable(implicit, dotted, inline bool) *node {
	return &node{kind: tableNode, implicit: implicit, dotted: dotted, inline: inline, keys: map[string]*node{}}
}

// redefinition returns the offset of the first key or header that defines a key or table twice in
// a way the toml crate 1.1.5 refuses as `duplicate key` or `cannot extend value`, or of the point
// it cannot follow, or -1, the offset just past that key's value or that header when it is a key
// or header defined twice, or -1, and the limit it passed, or 0. It follows that crate's `document` and `on_inline_table`
// (crates/toml/src/de/parser/document.rs and inline_table.rs):
//   - a key assigned twice in one table, which includes a key that names a table a dotted key
//     made: `a.b = 1` and then `a = 2`.
//   - a dotted key whose path goes through a table a header defined, an inline table, an array
//     or a value: `x = { a = 1 }` and then `x.b = 2`, or `[a]` with `b = {}` and then `b.c = 1`.
//   - a `[header]` that names a table a header or a dotted key defined, or a value or an inline
//     table, and a `[[header]]` that names anything but an array of tables. A table that only a
//     header's path created, `[a.b]` and then `[a]`, is not refused.
//   - inside an inline table, a key assigned twice, and a dotted key whose path goes through a
//     value or a nested inline table.
//
// uv 0.13.14's toml crate 1.1.8, Python's tomllib and tomli 2.5.0, and tomlkit 0.15.0 refuse the
// same documents. With options.RefuseDottedArrayTables it also refuses a dotted key whose path goes through an array
// of tables, `[[a.b]]`, `[a]` and then `b.c.d = 1`, which tomllib and tomli refuse as `Cannot
// redefine namespace` (`key_value_rule`, as `create_list_rule` marks the array's key
// `EXPLICIT_NEST`), and tomlkit 0.15.0 refuses too, while the toml crate's descend_path goes into
// the array's last table. BurntSushi/toml v1.6.0 accepts some of them, such as `a.b = 1` and then
// `a = 2`, or `note = { a = 1 }` and then `note.b = 2`.
//
// It runs after CheckLimits and reads keys and skips values without checking their syntax. For a
// document the decoder accepts, a point it cannot follow is reported as refused, so it withholds
// rather than lists. For a document the decoder refuses, only a key or header defined twice is
// used (DecodeKeys), as a point the scan cannot follow is a syntax error the decoder refuses
// itself. It keeps the keys of each table but only the last table of an array of tables, so a lock file costs one package's keys. A
// carriage return that is not part of CRLF ends a comment or a single-line string (lineEnd), as
// for scanValues.
//
// In a document the decoder refuses it may read a value differently from CheckLimits, such as a
// number followed by three apostrophes, which it reads as a bare value and CheckLimits as the
// start of a multi-line literal string, so it applies the MaxDepth of options to the arrays and inline tables it nests, MaxKeyDots to each
// key and header, and MaxValues to the key parts and inline tables it reads. It stops at the
// first limit it passes and returns it with -1, so its stack and what it keeps are bounded as
// CheckLimits bounds the decoder's.
func redefinition(data []byte, options Options) (int, int, int) {
	options = options.withDefaults()
	scan := definitionScan{data: data, dottedArrays: options.RefuseDottedArrayTables, limits: options, end: -1}
	if at, ok := scan.document(); !ok {
		if scan.passed != 0 {
			return -1, -1, scan.passed
		}
		return min(at, len(data)), min(scan.end, len(data)), 0
	}
	return -1, -1, 0
}

// definitionScan is the state of one redefinition: the document, the offset read up to, whether
// a dotted key may not go through an array of tables, the limits it applies, the nesting and the
// key parts and inline tables read so far, the limit it passed, or 0, and the offset just past the
// key's value or the header it stopped at when that is a key or header defined twice, or -1.
type definitionScan struct {
	data          []byte
	pos           int
	dottedArrays  bool
	limits        Options
	depth, values int
	passed        int
	end           int
}

// enter counts one more array or inline table, nested one deeper, and reports false, with the
// limit passed, past MaxDepth or MaxValues.
func (scan *definitionScan) enter(inlineTable bool) bool {
	scan.depth++
	if inlineTable {
		scan.values++
	}
	switch {
	case scan.depth > scan.limits.MaxDepth:
		scan.passed = scan.limits.MaxDepth
	case scan.values > scan.limits.MaxValues:
		scan.passed = scan.limits.MaxValues
	}
	return scan.passed == 0
}

// document reads each expression of the document in turn, and returns the offset of the first one
// that redefines a key, with end set, or that it cannot follow, and false, or true when none
// does.
func (scan *definitionScan) document() (int, bool) {
	root := newTable(false, false, false)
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
			parent := descend(root, path[:len(path)-1], false, false)
			if parent == nil {
				scan.end = scan.pos
				return start, false
			}
			name, old := path[len(path)-1], parent.keys[path[len(path)-1]]
			switch {
			case array && old == nil:
				old = &node{kind: tablesNode}
				parent.keys[name] = old
				fallthrough
			case array && old.kind == tablesNode:
				old.last = newTable(false, false, false)
				current = old.last
			case array:
				scan.end = scan.pos
				return start, false
			case old == nil:
				current = newTable(false, false, false)
				parent.keys[name] = current
			case old.kind == tableNode && old.implicit && !old.dotted && !old.inline:
				old.implicit = false
				current = old
			default:
				scan.end = scan.pos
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
		parent := descend(current, path[:len(path)-1], dotted, scan.dottedArrays)
		name := path[len(path)-1]
		if parent == nil || dotted && !parent.implicit || parent.keys[name] != nil {
			scan.end = scan.pos
			return start, false
		}
		parent.keys[name] = value
	}
}

// descend walks a header's or a key's path from table, as document.rs's descend_path does: a
// missing table is made implicit, and dotted for a dotted key, an array of tables gives its last
// table, and a dotted key may go only through implicit tables, which it marks dotted. It returns
// nil where the crate refuses the path: through an inline table, a value, or, for a dotted key, a
// table a header defined, and, with dottedArrays, for a dotted key, an array of tables.
func descend(table *node, path []string, dotted, dottedArrays bool) *node {
	for _, part := range path {
		child := table.keys[part]
		switch {
		case child == nil:
			child = newTable(true, dotted, false)
			table.keys[part] = child
		case child.kind == tablesNode && dotted && dottedArrays:
			return nil
		case child.kind == tablesNode:
			child = child.last
		case child.kind != tableNode, child.inline, dotted && !child.implicit:
			return nil
		case dotted:
			child.dotted = true
		}
		table = child
	}
	return table
}

// value skips one value and returns the node it defines: an inline table, read key by key as
// inline_table.rs reads one, or leaf for anything else. It returns false, and the offset of the
// key that redefines one, for an inline table the crate refuses.
func (scan *definitionScan) value() (*node, int, bool) {
	scan.space()
	start := scan.pos
	if start >= len(scan.data) {
		return nil, start, false
	}
	switch scan.data[start] {
	case '"', '\'':
		scan.pos = skipString(scan.data, start) + 1
		return leaf, 0, true
	case '[':
		scan.pos++
		if !scan.enter(false) {
			return nil, start, false
		}
		defer func() { scan.depth-- }()
		for {
			scan.blank()
			if scan.pos >= len(scan.data) {
				return nil, scan.pos, false
			}
			if scan.data[scan.pos] == ']' {
				scan.pos++
				return leaf, 0, true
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
		if !scan.enter(true) {
			return nil, start, false
		}
		defer func() { scan.depth-- }()
		table := newTable(false, false, true)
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
			if !defineInline(table, path, value) {
				scan.end = scan.pos
				return nil, keyStart, false
			}
			scan.blank()
			if scan.pos < len(scan.data) && scan.data[scan.pos] == ',' {
				scan.pos++
			}
		}
	}
	// A bare value: a number, boolean, date or time. A date or time runs on through spaces, as
	// EstimateDecodeBytes reads one.
	end := start
	if isDatetime(scan.data[start:]) {
		for end < len(scan.data) && (scan.data[end] >= '0' && scan.data[end] <= '9' ||
			bytes.IndexByte([]byte("-:Tt .Zz+"), scan.data[end]) >= 0) {
			end++
		}
	}
	for end < len(scan.data) && bytes.IndexByte([]byte(" \t\r\n,]}#"), scan.data[end]) < 0 {
		end++
	}
	if end == start {
		return nil, start, false
	}
	scan.pos = end
	return leaf, 0, true
}

// defineInline sets a key in an inline table as inline_table.rs's finish_value does, and reports
// false where the crate refuses it: a dotted key whose path goes through a value or a table that
// is not one a dotted key made in this inline table, or a key already set.
func defineInline(table *node, path []string, value *node) bool {
	parents, name := path[:len(path)-1], path[len(path)-1]
	for _, part := range parents {
		child := table.keys[part]
		switch {
		case child == nil:
			child = newTable(true, true, true)
			table.keys[part] = child
		case child.kind != tableNode || !child.implicit:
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
func (scan *definitionScan) key() ([]string, bool) {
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
			end := skipString(scan.data, start)
			if end >= len(scan.data) || end == start || scan.data[end] != quote {
				return nil, false
			}
			raw := scan.data[start+1 : end]
			if quote == '\'' {
				part = string(raw)
			} else {
				decoded, ok := basicKey(raw)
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
		scan.values++
		switch {
		case len(path) > scan.limits.MaxKeyDots+1:
			scan.passed = scan.limits.MaxKeyDots
		case scan.values > scan.limits.MaxValues:
			scan.passed = scan.limits.MaxValues
		}
		if scan.passed != 0 {
			return nil, false
		}
		scan.space()
		if scan.pos < len(scan.data) && scan.data[scan.pos] == '.' {
			scan.pos++
			continue
		}
		return path, true
	}
}

// basicKey replaces the escapes of a basic string key: TOML 1.1's `\b`, `\t`, `\n`, `\f`, `\r`,
// `\e`, `\"`, `\\`, `\xHH`, `\uHHHH` and `\UHHHHHHHH`.
func basicKey(raw []byte) (string, bool) {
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
		width := 0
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
			width = 2
		case 'u':
			width = 4
		case 'U':
			width = 8
		default:
			return "", false
		}
		if width == 0 {
			continue
		}
		if index+1+width > len(raw) {
			return "", false
		}
		code, err := strconv.ParseUint(string(raw[index+1:index+1+width]), 16, 32)
		if err != nil || !utf8.ValidRune(rune(code)) {
			return "", false
		}
		out = utf8.AppendRune(out, rune(code))
		index += width
	}
	return string(out), true
}

// expect skips spaces and reads one byte, reporting whether it is want.
func (scan *definitionScan) expect(want byte) bool {
	scan.space()
	if scan.pos >= len(scan.data) || scan.data[scan.pos] != want {
		return false
	}
	scan.pos++
	return true
}

// space skips spaces and tabs, the white space inside a line.
func (scan *definitionScan) space() {
	for scan.pos < len(scan.data) && (scan.data[scan.pos] == ' ' || scan.data[scan.pos] == '\t') {
		scan.pos++
	}
}

// blank skips white space, line ends and comments, which may come between expressions, array
// elements and, in TOML 1.1, inline table entries. A comment ends at a line end (lineEnd).
func (scan *definitionScan) blank() {
	for scan.pos < len(scan.data) {
		switch scan.data[scan.pos] {
		case ' ', '\t', '\r', '\n':
			scan.pos++
		case '#':
			for scan.pos < len(scan.data) && !lineEnd(scan.data, scan.pos) {
				scan.pos++
			}
		default:
			return
		}
	}
}
