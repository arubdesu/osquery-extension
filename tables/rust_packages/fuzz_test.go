package rust_packages

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"reflect"
	"testing"

	"github.com/macadmins/osquery-extension/pkg/devclients"
)

// FuzzParse: no Cargo.lock or Cargo.toml makes the parser panic or read one file two ways, and
// every package it lists is published with its package_name. `go test -fuzz=FuzzParse
// -fuzzminimizetime=2s ./tables/rust_packages` makes new inputs.
func FuzzParse(f *testing.F) {
	files := projectFiles
	samples(f, func(data []byte) {
		for index := range files {
			f.Add(data, byte(index))
		}
	})
	f.Fuzz(func(t *testing.T, data []byte, which byte) {
		index := int(which) % len(files)
		parsed := parseFile(files[index], data)
		if again := parseFile(files[index], data); !reflect.DeepEqual(again, parsed) {
			t.Fatalf("read as %+v, then as %+v", parsed, again)
		}
		if parsed.Unusable {
			return
		}
		values := make([]parseResult, len(files))
		values[index] = parsed.Value
		for _, built := range buildRows(devclients.Project{}, values) {
			if published := publish(built); built.Entry.Listed() && published["package_name"] == "" {
				t.Errorf("%+v is published without its package_name", built.Entry)
			}
		}
	})
}

// FuzzOtherFiles: no file the table reads outside a project makes its parser panic or read one file
// two ways. `go test -fuzz=FuzzOtherFiles -fuzzminimizetime=2s ./tables/rust_packages` makes new
// inputs.
func FuzzOtherFiles(f *testing.F) {
	parsers := map[string]func(data []byte) any{
		".crates.toml":  func(data []byte) any { return two(parseInstallRecord(data)) },
		".crates2.json": func(data []byte) any { return parseInstallDetails(data) },
	}
	samples(f, func(data []byte) { f.Add(data) })
	f.Fuzz(func(t *testing.T, data []byte) {
		for name, parse := range parsers {
			if first, again := parse(data), parse(data); !reflect.DeepEqual(again, first) {
				t.Errorf("%s: read as %+v, then as %+v", name, first, again)
			}
		}
	})
}

// two returns both results of a parser as one value, to compare.
func two[A, B any](first A, second B) any { return []any{first, second} }

// samples calls add with each file of testdata up to 32 KiB.
func samples(f *testing.F, add func(data []byte)) {
	err := filepath.WalkDir("testdata", func(path string, entry fs.DirEntry, err error) error {
		if err != nil || entry.IsDir() {
			return err
		}
		data, err := os.ReadFile(path)
		if err == nil && len(data) <= 32<<10 {
			add(data)
		}
		return err
	})
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		f.Fatal(err)
	}
}
