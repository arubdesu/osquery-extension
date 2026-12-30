package tomlscan

import (
	"strconv"
	"strings"
	"testing"

	"github.com/BurntSushi/toml"
)

// keysDropped are documents in which one table of an array of tables sets a path to an array and
// a later table of the same array reaches that path twice, which BurntSushi/toml v1.6.0 decodes
// with the keys set before the second time missing, as it records the array type by path alone.
// The toml crate (`document.rs` keeps a table for each `[[...]]` header), tomllib, tomli and
// tomlkit read every key. In the last, every key the decoder read is in one of the tables, but not
// in the table its header started.
var keysDropped = map[string]string{
	"two dotted keys": "[[package]]\nname = \"a\"\nsource = []\n\n[[package]]\nname = \"b\"\n" +
		"source.git = \"https://github.com/example/repo\"\nsource.rev = \"abc123\"\n",
	"two headers":                           "[[a]]\nb = []\n[[a]]\n[a.b.c]\nx = 1\n[a.b]\ny = 2\n",
	"an array in an inline table":           "[[a]]\nb = { c = [] }\n[[a]]\nb.c.d = 1\nb.c.e = 2\n",
	"an array in an array of inline tables": "[[a]]\nb = [{ c = [] }]\n[[a]]\nb.c.d = 1\nb.c.e = 2\n",
	"dotted keys in an inline table":        "[[p]]\nx = { a = [] }\n[[p]]\nx = { a.b = 1, a.c = 2 }\n",
	"a nested array of tables":              "[[a]]\n[[a.b]]\nc = []\n[[a.b]]\nc.d = 1\nc.e = 2\n",
	"each key in another table": "[[p]]\ns = []\n[[p]]\ns.git = \"u\"\ns.rev = \"r\"\n" +
		"[[p]]\ns.rev = \"r2\"\ns.git = \"u2\"\n",
}

// TestKeysKept: with any options, a document the decoder returns without a key it read is
// misread, and documents whose arrays of tables differ from table to table, or reach a path once
// after another table set it to an array, are read.
func TestKeysKept(t *testing.T) {
	read := map[string]string{
		"one dotted key in the later table":  "[[p]]\ns = []\n[[p]]\ns.git = \"u\"\n",
		"an inline table in the later table": "[[p]]\ns = []\n[[p]]\ns = { git = \"u\", rev = \"r\" }\n",
		"nested arrays of tables": "[[a]]\nn = 1\n[[a.b]]\nc = 1\n[[a.b]]\nc = 2\n[[a]]\nn = 2\n" +
			"[[a.b]]\nc = 3\n",
		"a table under each table":          "[[a]]\n[a.b]\nx = 1\n[[a]]\n[a.b]\nx = 2\n",
		"dotted keys in an array of inline": "x = [{ a.b = 1, a.c = 2 }, { d = 3 }]\n[[y]]\nz = [{ a.b = 1 }]\n",
		"a table above an array of tables":  "[a.b]\nc = 1\n[[a.d]]\ne = 1\n[a]\nf = 1\n",
	}
	for _, options := range []Options{{}, tomlCrateOptions, pythonOptions["poetry.lock"], pythonOptions["Pipfile"]} {
		for name, document := range keysDropped {
			if _, refusal, ok := Decode([]byte(document), options); ok || refusal != (Refusal{Misread: true}) {
				t.Errorf("%s, %+v: %+v %v, want misread", name, options, refusal, ok)
			}
		}
		for name, document := range read {
			if _, refusal, ok := Decode([]byte(document), options); !ok {
				t.Errorf("%s, %+v: %+v, want read", name, options, refusal)
			}
		}
	}
}

// TestKeysKeptEmptyKeys: the key check finds the keys an empty last key part drops, as in
// `alias."" = []`, but not an array that keeps only its inline tables, as in `x = [{"" = 1}, 2]`,
// where every key the decoder read is in the document. The empty key scan withholds both.
func TestKeysKeptEmptyKeys(t *testing.T) {
	for document, want := range map[string]bool{
		"alias.package = \"real\"\nalias.\"\" = []\nalias.version = \"1.0\"\n": false,
		"x = [{\"\" = 1}, 2]\n":        true,
		"[a]\n\"\" = [{ x = 1 }, 2]\n": true,
	} {
		var decoded map[string]any
		meta, err := toml.Decode(document, &decoded)
		if err != nil {
			t.Fatalf("%q: %v", document, err)
		}
		if kept := keysKept(decoded, meta.Keys()); kept != want {
			t.Errorf("%q: keysKept %v, want %v", document, kept, want)
		}
		if _, refusal, ok := Decode([]byte(document), Options{}); ok || refusal != (Refusal{Misread: true}) {
			t.Errorf("%q: %+v %v, want misread", document, refusal, ok)
		}
	}
}

// TestKeysKeptAllocation: the key check allocates nothing for a document with no array of tables,
// and only a map and its one entry, two allocations, for many tables of one array.
func TestKeysKeptAllocation(t *testing.T) {
	var tables strings.Builder
	for index := range 1000 {
		tables.WriteString("[t" + strconv.Itoa(index) + "]\na.b = 1\nc = [{ d = 1 }]\n")
	}
	for document, want := range map[string]float64{
		tables.String(): 0,
		strings.Repeat("[[package]]\nname = \"a\"\nsource.git = \"u\"\nsource.rev = \"r\"\n", 5000): 2,
	} {
		var decoded map[string]any
		meta, err := toml.Decode(document, &decoded)
		if err != nil {
			t.Fatalf("%v", err)
		}
		keys := meta.Keys()
		if allocs := testing.AllocsPerRun(10, func() { keysKept(decoded, keys) }); allocs > want {
			t.Errorf("%d bytes: %v allocations, want at most %v", len(document), allocs, want)
		}
	}
}
