package tomlscan

import "github.com/BurntSushi/toml"

// keysKept reports whether a document the decoder returns has every key the decoder read, as its
// metadata lists them in document order (MetaData.Keys). BurntSushi/toml v1.6.0 records each
// value's type by its key path alone, with no index for the table of an array of tables it is in
// (`setType` and `keyInfo` in parse.go), and `setValue` replaces an implied table with an empty
// one when a key or header reaches it a second time and its path is recorded as an array. So a
// path that one table of an array of tables sets to an array, and that a later table of the same
// array reaches twice through dotted keys or headers, loses the keys set before the second time:
// `[[package]]`, `source = []`, `[[package]]`, `source.git = "..."` and `source.rev = "abc123"`
// decode as `source = {rev = "abc123"}` in the second table, where the toml crate, tomllib, tomli
// and tomlkit keep a table for each `[[package]]` and read both keys. An empty last key part
// recorded on the table that contains it drops keys the same way, as in `alias.package = "real"`,
// `alias."" = []` and then `alias.version = "1.0"`.
//
// Each key is looked up part by part from the top of the document. A part that is an array of
// tables is entered at the table its `[[...]]` header had most recently started when the decoder
// read the key, as the decoder puts a key in the last table of the array (`addContext`,
// `setValue`): a key that ends at an array of tables is that array's header, which starts its
// next table. A value array is not entered, as the decoder returns the array its value parser
// built (`valueArray`), whose inline tables it builds key by key apart from its own tables
// (`valueInlineTable`), so they keep every key.
//
// Each part of each key is looked up once, and the decoder builds each key's whole path as a
// string at least once, which EstimateDecodeBytes charges for, so the lookups cost less than the
// decode did. It allocates one map entry for each array of tables a key enters, and nothing for a
// document with none.
func keysKept(document map[string]any, keys []toml.Key) bool {
	var started map[*map[string]any]int
keys:
	for _, key := range keys {
		table := document
		for index, part := range key {
			value, ok := table[part]
			if !ok {
				return false
			}
			last := index == len(key)-1
			switch typed := value.(type) {
			case map[string]any:
				table = typed
			case []map[string]any:
				if len(typed) == 0 {
					return false
				}
				if started == nil {
					started = make(map[*map[string]any]int)
				}
				array := &typed[0]
				if last {
					started[array]++
					if started[array] > len(typed) {
						return false
					}
					continue keys
				}
				count := started[array]
				if count == 0 {
					return false
				}
				table = typed[count-1]
			case []any:
				continue keys
			default:
				if !last {
					return false
				}
			}
		}
	}
	return true
}
