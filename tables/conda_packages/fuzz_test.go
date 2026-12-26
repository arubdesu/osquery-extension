package conda_packages

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"reflect"
	"testing"
)

// FuzzFiles: no file the table reads makes its parser panic or read one file two ways. `go test
// -fuzz=FuzzFiles -fuzzminimizetime=2s ./tables/conda_packages` makes new inputs.
func FuzzFiles(f *testing.F) {
	parsers := map[string]func(data []byte) any{
		"conda-meta record": func(data []byte) any { return parseRecord("a-1.0-0.json", data) },
		"history":           func(data []byte) any { return parseHistory(data) },
		"environments.txt":  func(data []byte) any { return two(parseEnvironmentsList(data)) },
		"pixi marker":       func(data []byte) any { return pixiMarkerValid(data) },
	}
	f.Add([]byte(`{"name":"a","version":"1.0","build":"0","build_number":0,"channel":"https://conda.anaconda.org/conda-forge"}`))
	f.Add([]byte("==> 2026-01-02 03:04:05 <==\n# cmd: conda install a\n+conda-forge::a-1.0-0\n# update specs: ['a']\n"))
	f.Add([]byte("/Users/a/miniconda3\n"))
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
