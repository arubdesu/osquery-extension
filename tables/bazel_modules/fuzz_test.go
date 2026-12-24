package bazel_modules

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"reflect"
	"testing"

	"github.com/macadmins/osquery-extension/pkg/devclients"
)

// FuzzParse: no MODULE.bazel.lock makes the parser panic or read one file two ways, and every
// module it lists is published with its module_name. `go test -fuzz=FuzzParse -fuzzminimizetime=2s
// ./tables/bazel_modules` makes new inputs.
func FuzzParse(f *testing.F) {
	files := []string{lockFile}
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
		values := make([]lockResult, len(files))
		values[index] = parsed.Value
		for _, built := range buildRows(devclients.Project{}, values) {
			if published := publish(built); built.Entry.Listed() && published["module_name"] == "" {
				t.Errorf("%+v is published without its module_name", built.Entry)
			}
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
