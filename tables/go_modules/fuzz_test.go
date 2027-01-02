package go_modules

import (
	"reflect"
	"testing"

	"github.com/macadmins/osquery-extension/pkg/devclients"
)

// FuzzParse: no go.mod or go.sum makes the parser panic or read one file two ways, and every module it
// lists is published with its path. `go test -fuzz=FuzzParse ./tables/go_modules`
// makes new inputs.
func FuzzParse(f *testing.F) {
	files := scanner.Files
	for _, text := range []string{
		"module example.com/a\n\ngo 1.27\n\nrequire (\n\texample.com/b v1.2.3 // indirect\n)\n\nreplace example.com/b => ../b\n",
		"example.com/b v1.2.3 h1:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\nexample.com/b v1.2.3/go.mod h1:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\n",
	} {
		for index := range files {
			f.Add([]byte(text), byte(index))
		}
	}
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
			if published := publish(built); built.Entry.Listed() && published["module_path"] == "" {
				t.Errorf("%+v is published without its name", built.Entry)
			}
		}
	})
}
