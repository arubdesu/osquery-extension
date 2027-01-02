package mcp_servers

import (
	"testing"

	"github.com/macadmins/osquery-extension/pkg/redact"
)

// FuzzConfigurations: no client configuration makes a reader panic or puts a token in a column.
// `go test -fuzz=FuzzConfigurations ./tables/mcp_servers` makes new inputs.
func FuzzConfigurations(f *testing.F) {
	token := "ghp_" + "Q7w8E9r0T1y2U3i4O5p6"
	for _, text := range []string{
		`{"mcpServers":{"a":{"command":"npx","args":["-y","pkg@1.2.3","--token=` + token + `"],"env":{"API_KEY":"x"}}}}`,
		`{"mcpServers":{"` + token + `":{"type":"http","url":"https://user:` + token + `@example.com/` + token + `"}}}`,
		"[mcp_servers.a]\ncommand = \"uvx\"\nargs = [\"pkg==1.0\", \"" + token + "\"]\n",
	} {
		f.Add([]byte(text))
	}
	readers := map[string]func([]byte) ([]Server, error){"simple": extractEnvelopeSimple, "claude": extractClaudeCode,
		"gemini": extractGeminiSettings, "cline": extractClineSettings, "codex": extractCodexTOML}
	f.Fuzz(func(t *testing.T, data []byte) {
		for name, read := range readers {
			for _, server := range finishProcessing("/home/alice", data, nil, "/home/alice/.mcp.json", "alice",
				"claude_code", false, 1<<20, read) {
				for column, value := range serverToRow(server) {
					if redact.ContainsDistinctiveToken(value) {
						t.Errorf("%s: %s = %q has a token", name, column, value)
					}
				}
			}
		}
	})
}
