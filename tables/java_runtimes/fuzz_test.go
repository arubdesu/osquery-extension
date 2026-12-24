package java_runtimes

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"reflect"
	"testing"
)

// FuzzFiles: no file the table reads makes its parser panic or read one file two ways. `go test
// -fuzz=FuzzFiles -fuzzminimizetime=2s ./tables/java_runtimes` makes new inputs.
func FuzzFiles(f *testing.F) {
	parsers := map[string]func(data []byte) any{
		"release":    func(data []byte) any { return two(parseRelease(data)) },
		"Info.plist": func(data []byte) any { return plistOf(data) },
	}
	f.Add([]byte("IMPLEMENTOR=\"Eclipse Adoptium\"\nJAVA_VERSION=\"21.0.1\"\n"))
	f.Add([]byte(`<?xml version="1.0" encoding="UTF-8"?><plist version="1.0"><dict><key>CFBundleIdentifier</key><string>a.b</string></dict></plist>`))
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

func plistOf(data []byte) any {
	var found release
	return []any{parsePlist(data, &found), found}
}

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
