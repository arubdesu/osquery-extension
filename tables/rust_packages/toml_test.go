package rust_packages

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/macadmins/osquery-extension/pkg/tomlscan"
)

// TestTOMLRedefinitionsCargoRefuses: each document is one the toml crate 1.1.5 refuses as
// `duplicate key` or `cannot extend value`, and decodeTOML refuses it as malformed at the line
// given, whether or not BurntSushi/toml v1.6.0 decodes it (pkg/tomlscan's TestRedefinitionsRefused
// counts the ones it decodes).
func TestTOMLRedefinitionsCargoRefuses(t *testing.T) {
	for name, testCase := range map[string]struct {
		text string
		line int
	}{
		"a key after a dotted key made it a table":  {"a.b = 1\na = 2\n", 2},
		"a dotted key extends an inline table":      {"note = { a = 1 }\nnote.b = 2\n", 2},
		"a header after a dotted key":               {"a.b = 1\n[a]\n", 2},
		"a header after a dotted key in a table":    {"[fruit]\napple.color = 1\n[fruit.apple]\n", 3},
		"a deeper header after a dotted key":        {"[fruit]\napple.taste.sweet = true\n[fruit.apple.taste]\n", 3},
		"a dotted key into a header's table":        {"[a.b]\nc = 1\n[a]\nb.d = 2\n", 4},
		"a members list after members.note":         {"[workspace]\nmembers.note = 1\nmembers = [\"crates/a\"]\n", 3},
		"a header naming an inline table":           {"a = { b = 1 }\n[a]\n", 2},
		"a header through an inline table":          {"a = { b = 1 }\n[a.c]\n", 2},
		"an array header naming a table":            {"[a]\n[[a]]\n", 2},
		"an array header naming an inline array":    {"a = [{ b = 1 }]\n[[a]]\n", 2},
		"a dotted key through a value":              {"a = 1\na.b = 2\n", 2},
		"a dotted key through an array":             {"a = [1]\na.b = 2\n", 2},
		"a quoted key equal to a bare one":          {"a.b = 1\n\"a\" = 2\n", 2},
		"an escaped key equal to a bare one":        {"a.b = 1\n\"\\u0061\" = 2\n", 2},
		"an inline key after an inline dotted key":  {"x = { a.b = 1, a = 2 }\n", 1},
		"an inline dotted key into an inline table": {"x = { a = { b = 1 }, a.c = 2 }\n", 1},
		"a nested inline table in an array":         {"x = [{ a.b = 1, a = 2 }]\n", 1},
		"an array table's dotted key":               {"[[p]]\nq.r = 1\nq = 2\n", 3},
	} {
		if _, result, ok := decodeTOML([]byte(testCase.text)); ok || !result.Malformed || result.ErrorLine != testCase.line {
			t.Errorf("%s: %+v, want malformed at line %d", name, result, testCase.line)
		}
	}
}

// TestTOMLDefinitionsCargoReads: documents the toml crate 1.1.5 reads, from the TOML 1.1
// specification's examples of tables, dotted keys, inline tables and arrays of tables, are
// decoded, and so is every Cargo.lock, Cargo.toml and install record in testdata.
func TestTOMLDefinitionsCargoReads(t *testing.T) {
	for _, text := range []string{
		"[fruit]\napple.color = \"red\"\napple.taste.sweet = true\n[fruit.apple.texture]\nsmooth = true\n",
		"[x.y.z.w]\n[x]\n",
		"a.b = 1\n[a.c]\nd = 2\n",
		"[a]\nb.c = 1\n[a.b.d]\ne = 2\n",
		"name = \"Orange\"\nphysical.color = \"orange\"\nphysical.shape = \"round\"\nsite.\"google.com\" = true\n",
		"[dog.\"tater.man\"]\ntype.name = \"pug\"\n",
		"[ j . \"ʞ\" . 'l' ]\n# comment\n",
		"[[fruits]]\nname = \"apple\"\n[fruits.physical]\ncolor = \"red\"\n[[fruits.varieties]]\nname = \"x\"\n" +
			"[[fruits.varieties]]\nname = \"y\"\n[[fruits]]\nname = \"banana\"\n[[fruits.varieties]]\nname = \"z\"\n",
		"animal = { type.name = \"pug\" }\npoint = { x = 1, y = 2 }\n",
		"x = { a.b = 1, a.c = 2, d = [ { e = 1 }, { e = 2 } ] }\n",
		"x = {\n  a = 1, # comment\n  b = \"}\",\n}\n",
		"a = 1979-05-27 07:32:00Z\nb = [ 1979-05-27 , 2 ]\nc = 'lit # not a comment'\nd = \"\"\"\n[e]\n\"\"\"\n[e]\n",
		"\"\" = 1\n'quoted \"x\"' = 2\n\"\\x41\\e\" = 3\n",
	} {
		if _, result, ok := decodeTOML([]byte(text)); !ok {
			t.Errorf("%q: refused, %+v", text, result)
		}
	}
	err := filepath.WalkDir("testdata", func(path string, entry os.DirEntry, err error) error {
		if err != nil || entry.IsDir() {
			return err
		}
		switch entry.Name() {
		case cargoLockFile, cargoManifestFile, installRecordFile:
		default:
			return nil
		}
		data, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		if _, result, ok := decodeTOML(data); !ok {
			t.Errorf("%s: refused, %+v", path, result)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

// TestFilesCargoRefusesForARedefinitionListNothing: a lock file, an install record and a root
// manifest that BurntSushi/toml decodes and Cargo refuses for a redefined key are each refused:
// the lock file and install record list no package, with the key's line, and the manifest is
// malformed, so the workspace's relationships are not established.
func TestFilesCargoRefusesForARedefinitionListNothing(t *testing.T) {
	lock := parseCargo([]byte("version = 4\na.b = 1\na = 2\n[[package]]\nname = \"idna\"\nversion = \"1.0.0\"\n"))
	if !lock.Malformed || lock.ErrorLine != 3 || len(lock.Entries) != 0 {
		t.Errorf("lock file: %+v, want malformed at line 3 with no entries", lock)
	}
	installs, record := parseInstallRecord([]byte("note = { a = 1 }\nnote.b = 2\n[v1]\n" +
		"\"demo 1.0.0 (registry+https://github.com/rust-lang/crates.io-index)\" = [\"demo\"]\n"))
	if !record.Malformed || record.ErrorLine != 2 || len(installs) != 0 {
		t.Errorf("install record: %+v, %d installs, want malformed at line 2 with none", record, len(installs))
	}
	if _, verdict := parseManifest([]byte("[workspace]\nmembers.note = 1\nmembers = [\"crates/a\"]\n")); verdict != manifestMalformed {
		t.Errorf("manifest: verdict %v, want malformed", verdict)
	}
}

// TestALeapSecondCargoReads: toml_datetime 1.1.1 takes a second of 60 (`Datetime::from_str` in
// src/datetime.rs refuses only a second past 60), which Go's time package refuses, so a lock file,
// manifest and install record with one are read as Cargo reads them. A second of 61 stays
// refused, a `:60` inside a string, comment or key is never changed, and a refused value before a
// leap second is reported on its own line.
func TestALeapSecondCargoReads(t *testing.T) {
	for _, value := range []string{"1979-05-27T07:32:60Z", "1979-05-27 07:32:60.999+23:59", "1979-05-27t07:32:60z",
		"1979-05-27T07:32:60", "07:32:60", "07:32:60.5  # a comment"} {
		result := parseText("version = 4\nmetadata = " + value + "\n\n" + registryPackage("idna", "1.0.3"))
		idna, listed := entryNamed(result, "idna")
		if result.Malformed || !listed || idna.Checksum != testChecksum {
			t.Errorf("metadata = %s: %+v, want idna listed with its checksum", value, result)
		}
	}
	for _, value := range []string{"1979-05-27T07:32:61Z", "07:32:61", "1979-05-27T07:60:00Z", "1979-05-27T24:32:60Z"} {
		result := parseText("version = 4\nmetadata = " + value + "\n\n" + registryPackage("idna", "1.0.3"))
		if !result.Malformed || result.ErrorLine != 2 || len(result.Entries) != 0 {
			t.Errorf("metadata = %s: %+v, want malformed at line 2", value, result)
		}
	}
	// An offset or inline table Cargo refuses before a leap second is reported on its own line.
	for _, value := range []string{"1979-05-27T07:32:00+24:00", "1979-05-27T07:32:00+23:60", "{ x = {}, x.y = 1 }"} {
		result := parseText("version = 4\na = " + value + "\nb = 1979-05-27T07:32:60Z\n\n" + registryPackage("idna", "1.0.3"))
		if !result.Malformed || result.ErrorLine != 2 || len(result.Entries) != 0 {
			t.Errorf("a = %s before a leap second: %+v, want malformed at line 2", value, result)
		}
	}
	manifest := "[package]\nname = \"app\"\nversion = \"0.1.0\"\n[package.metadata]\n" +
		"stamp = 1979-05-27T07:32:60Z\nlist = [{ at = 07:32:60 }]\n"
	if _, verdict := parseManifest([]byte(manifest)); verdict != manifestRead {
		t.Errorf("a leap second under package.metadata: verdict %d, want read", verdict)
	}
	installs, record := parseInstallRecord([]byte("stamp = 1979-05-27T07:32:60Z\n[v1]\n\"" + ripgrepKey + "\" = [\"rg\"]\n"))
	if record.Malformed || len(installs) != 1 {
		t.Errorf("a leap second in an install record: %+v, %d installs, want one", record, len(installs))
	}
	// A `:60` in a string, comment or key is read as written, and a leap second value has seconds
	// 59 in the document.
	document, result, ok := decodeTOML([]byte("a = \"07:32:60\"\nb = '1979-05-27T07:32:60Z' # 07:32:60\n" +
		"c = \"\"\"\n07:32:60\n\"\"\"\n\"07:32:60\" = 1\nd = [07:32:60, { e = 1979-05-27 07:32:60Z }]\n[\"x:60\"]\nf = 1\n"))
	if !ok {
		t.Fatalf("strings, comments and keys with :60: refused, %+v", result)
	}
	section, _ := document["x:60"].(map[string]any)
	if document["a"] != "07:32:60" || document["b"] != "1979-05-27T07:32:60Z" || document["c"] != "07:32:60\n" ||
		document["07:32:60"] != int64(1) || section["f"] != int64(1) {
		t.Errorf("a :60 in a string or key changed: %v", document)
	}
	values, _ := document["d"].([]any)
	if len(values) != 2 {
		t.Fatalf("d = %v, want two values", document["d"])
	}
	first, _ := values[0].(time.Time)
	table, _ := values[1].(map[string]any)
	second, _ := table["e"].(time.Time)
	if first.Second() != 59 || second.Second() != 59 || second.Minute() != 32 {
		t.Errorf("leap seconds read as %v and %v, want seconds 59", values[0], table["e"])
	}
}

// TestFilesTheDecoderMisreadsAreWithheld: Cargo reads a file with an empty quoted key part, a
// key in a later table of an array of tables whose path an earlier table set to an array, or a
// line end beside the `=` of a key in an inline table, and BurntSushi/toml drops a key or value
// of the first two and refuses the third. A lock file or install record with one lists nothing
// and is rust_lockfile_decoder_differs, and a manifest with one leaves the workspace unresolved.
func TestFilesTheDecoderMisreadsAreWithheld(t *testing.T) {
	for name, form := range map[string]struct{ top, metadata string }{
		"an empty last key part": {"x.package = \"real\"\nx.\"\" = []\nx.version = \"1.0\"\n",
			"[package.metadata]\nx.package = \"real\"\nx.\"\" = []\nx.version = \"1.0\"\n"},
		"an empty key in an inline table": {"x = [{ \"\" = 1 }, 2]\n", "[package.metadata]\nx = [{ \"\" = 1 }, 2]\n"},
		"a key the decoder drops": {"[[x]]\ns = []\n[[x]]\ns.git = \"a\"\ns.rev = \"b\"\n",
			"[[package.metadata.x]]\ns = []\n[[package.metadata.x]]\ns.git = \"a\"\ns.rev = \"b\"\n"},
		"a line end beside an inline table's =": {"x = { version =\n\"1.0\" }\n",
			"[package.metadata]\nx = { version =\n\"1.0\" }\n"},
	} {
		parsed := parseFile(cargoLockFile, []byte("version = 4\n"+form.top+"\n"+registryPackage("idna", "1.0.3")))
		if !parsed.Unusable || len(parsed.Findings) != 1 || parsed.Findings[0].Code != warnLockfileDecoderDiffers {
			t.Errorf("%s, lock file: %+v, want only %s", name, parsed, warnLockfileDecoderDiffers)
		}
		installs, record := parseInstallRecord([]byte(form.top + "[v1]\n\"" + ripgrepKey + "\" = [\"rg\"]\n"))
		if warning, refused := recordRefusal(record); !refused || warning.Code != warnLockfileDecoderDiffers ||
			len(installs) != 0 {
			t.Errorf("%s, install record: %+v, %d installs, want %s and none", name, warning, len(installs),
				warnLockfileDecoderDiffers)
		}
		manifest := "[package]\nname = \"app\"\nversion = \"0.1.0\"\n" + form.metadata
		if _, verdict := parseManifest([]byte(manifest)); verdict != manifestUnresolved {
			t.Errorf("%s, manifest: verdict %d, want unresolved", name, verdict)
		}
	}
}

// TestANumberBeforeThreeApostrophesIsBounded: the limits scan reads 1 and three apostrophes as
// the start of a multi-line literal string and skips the rest of the file, while the date-time
// scan, which runs for the leap second in the file, reads them as a bare value and enters each `[`
// on the next line as the array's next element. Eight million of them, under the lock file size
// cap, are past the nesting limit for that scan too, so the file is rust_lockfile_too_many_values
// with limit=32, and a manifest with them is unresolved.
func TestANumberBeforeThreeApostrophesIsBounded(t *testing.T) {
	data := []byte("version = 4\nm = 07:32:60\nx = [1 1'''\n" + strings.Repeat("[", 8_000_000))
	if len(data) > maxLockfileSize {
		t.Fatalf("%d bytes, want at most the size cap %d", len(data), maxLockfileSize)
	}
	parsed := parseFile(cargoLockFile, data)
	if !parsed.Unusable || len(parsed.Findings) != 1 || parsed.Findings[0].Code != warnLockfileTooManyValues ||
		parsed.Findings[0].Limit != tomlscan.MaxDepth {
		t.Errorf("lock file: %+v, want only %s with limit %d", parsed.Findings, warnLockfileTooManyValues,
			tomlscan.MaxDepth)
	}
	if _, verdict := parseManifest(data); verdict != manifestUnresolved {
		t.Errorf("manifest: verdict %d, want unresolved", verdict)
	}
}

// TestTOMLRefusalsFollowCargosOrder: toml_parser refuses a carriage return that is not part of
// CRLF anywhere in a file, and toml_datetime refuses an offset hour past 23 when the value is
// parsed, while the toml crate keeps a number as text until a field reads it, so such a file is
// malformed, never past a limit or a number this scan cannot read: with no line for a carriage
// return after line 1, which an error on an earlier line would come before in Cargo's report, at
// a refused date-time's line when it comes before a key the decoder refuses as defined twice or a
// number past the decoder's range, and with no line for a refused time on or after such a number,
// whose text the decoder did not read. An error at the end of the file is on the line of its last
// byte.
func TestTOMLRefusalsFollowCargosOrder(t *testing.T) {
	offset := "1979-05-27T07:32:00+24:00"
	deep := strings.Repeat("[", tomlscan.MaxDepth+1) + strings.Repeat("]", tomlscan.MaxDepth+1)
	for name, testCase := range map[string]struct {
		text string
		line int
	}{
		"a carriage return after line 1":                 {"a = 1\n# c\rb = 2\n", 0},
		"a carriage return after a number past int64":    {"x = 99999999999999999999\n# c\rb = 2\n", 0},
		"a carriage return after nesting past the limit": {"x = " + deep + "\n# c\rb = 2\n", 0},
		"a refused offset before a number past int64":    {"a = " + offset + "\nb = 99999999999999999999\n", 2},
		"a refused offset before a key defined twice":    {"a = " + offset + "\na = 2\n", 2},
		"an hour past 23 after a number past int64":      {"a = 99999999999999999999\nb = 25:00:00\n", 0},
		"an escape cut short at the end of the file":     {"a = 1\nb = \"\\", 3},
	} {
		result := parseText("version = 4\n" + testCase.text)
		if !result.Malformed || result.NumberUnreadable || result.TooManyValues || result.ErrorLine != testCase.line ||
			len(result.Entries) != 0 {
			t.Errorf("%s: %+v, want malformed at line %d", name, result, testCase.line)
		}
	}
}

// TestSixClosingQuotesAreMalformed: BurntSushi/toml closes a multi-line basic string at six quotes
// after an escaped backslash, keeping three of them in the value, while toml_parser closes it
// after at most five and refuses the sixth, so a lock file with one is malformed at the sixth
// quote's line, before a number past the decoder's range on a later line too.
func TestSixClosingQuotesAreMalformed(t *testing.T) {
	sixQuotes := "s = \"\"\"x\\\\\"\"\"\"\"\"\n"
	for name, text := range map[string]string{
		"read by the decoder":                      sixQuotes,
		"before a number past the decoder's range": sixQuotes + "n = 99999999999999999999\n",
	} {
		result := parseText("version = 4\n" + text + "\n" + registryPackage("idna", "1.0.3"))
		if !result.Malformed || result.NumberUnreadable || result.ErrorLine != 2 || len(result.Entries) != 0 {
			t.Errorf("six closing quotes %s: %+v, want malformed at line 2", name, result)
		}
	}
}

// TestARedefinitionBeforeANumberPastTheDecodersRange: the toml crate leaves a number as text until
// a field reads it, so Cargo refuses a file with a key defined twice before a number past the
// decoder's range at the key, and the file is malformed at the key's line, not a number this scan
// cannot read.
func TestARedefinitionBeforeANumberPastTheDecodersRange(t *testing.T) {
	for name, text := range map[string]string{
		"a key after a dotted key made it a table": "a.b = 1\na = 2\nn = 99999999999999999999\n",
		"a dotted key extends an inline table":     "note = { a = 1 }\nnote.b = 2\nf = 1e400\n",
	} {
		result := parseText("version = 4\n" + text + "\n" + registryPackage("idna", "1.0.3"))
		if !result.Malformed || result.NumberUnreadable || result.ErrorLine != 3 || len(result.Entries) != 0 {
			t.Errorf("%s: %+v, want malformed at line 3", name, result)
		}
	}
}
