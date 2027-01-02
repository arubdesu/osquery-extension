package terraform_providers

import (
	"reflect"
	"testing"

	"github.com/macadmins/osquery-extension/pkg/devclients"
)

// FuzzParse: no lock file makes the parser panic or read one file two ways, and every provider it lists
// is published with its source. `go test -fuzz=FuzzParse ./tables/terraform_providers`
// makes new inputs.
func FuzzParse(f *testing.F) {
	files := scanner.Files
	for _, text := range []string{
		"provider \"registry.terraform.io/hashicorp/aws\" {\n  version = \"5.1.0\"\n  constraints = \"~> 5.0\"\n  hashes = [\n    \"zh:0000000000000000000000000000000000000000000000000000000000000000\",\n  ]\n}\n",
		"provider \"a/b/c\" {}\n",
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
			if published := publish(built); built.Entry.Listed() && published["provider_source"] == "" {
				t.Errorf("%+v is published without its name", built.Entry)
			}
		}
	})
}
