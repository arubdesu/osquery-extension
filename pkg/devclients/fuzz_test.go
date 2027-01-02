package devclients

import (
	"encoding/json"
	"reflect"
	"testing"
)

// FuzzProjectLists: no text makes a reader of a client's project list panic, and StripJSONC leaves
// what a document without comments says as it is. `go test -fuzz=FuzzProjectLists ./pkg/devclients`
// makes new inputs.
func FuzzProjectLists(f *testing.F) {
	for _, text := range []string{
		`{"projects":{"/Users/a/x":{"mcpServers":{}},"/Users/a/y":null}}`, `{"projects":null}`, `null`,
		"[projects.\"/Users/a/x\"]\ntrust_level = \"trusted\"\n", `projects = "x"`,
		"{\"folders\":[{\"path\":\"../x,]\"}, // c\n], /* x */}", `["a // b", "\\", "/* c"]`,
	} {
		f.Add([]byte(text))
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		_, _ = ClaudeEntries(data)
		if entries, err := CodexEntries(data); err == nil {
			for _, entry := range entries {
				var settings map[string]any
				_ = entry.Decode(&settings)
			}
		}
		stripped, _ := StripJSONC(data)
		var want, got any
		if json.Unmarshal(data, &want) != nil {
			return
		}
		if err := json.Unmarshal(stripped, &got); err != nil || !reflect.DeepEqual(got, want) {
			t.Errorf("StripJSONC(%q) = %q, which reads as %v, not %v", data, stripped, got, want)
		}
	})
}
