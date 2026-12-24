package build_wrappers

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"reflect"
	"testing"
)

// FuzzParse: no wrapper file makes the parser panic or read one file two ways. `go test
// -fuzz=FuzzParse -fuzzminimizetime=2s ./tables/build_wrappers` makes new inputs.
func FuzzParse(f *testing.F) {
	files := sourceFiles
	samples(f, func(data []byte) {
		for index := range files {
			f.Add(data, byte(index))
		}
	})
	f.Fuzz(func(t *testing.T, data []byte, which byte) {
		index := int(which) % len(files)
		result := parseFile(files[index], data)
		if again := parseFile(files[index], data); !reflect.DeepEqual(again, result) {
			t.Fatalf("read as %+v, then as %+v", result, again)
		}
	})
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
