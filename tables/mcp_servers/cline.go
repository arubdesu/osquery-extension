package mcp_servers

import (
	"encoding/json"
	"errors"

	"github.com/macadmins/osquery-extension/pkg/devclients"
)

// errClineNoMCPServers means a Cline 4 settings document has content and no mcpServers key.
// Cline 4 validates the file against McpSettingsSchema, which requires mcpServers, and loads
// no server from a file that fails it, so nothing else in the document is read as a server.
// It carries no input, so parseWarning reports it with shape=unrecognised.
var errClineNoMCPServers = errors.New("cline settings document has no mcpServers")

// extractClineSettings reads Cline 4's ~/.cline/data/settings/cline_mcp_settings.json. Both of
// Cline 4's readers accept only the mcpServers envelope: McpSettingsSchema in
// apps/vscode/src/services/mcp/schemas.ts, which McpHub's readAndValidateMcpSettingsFile applies,
// and mcpSettingsSchema in sdk/packages/core/src/extensions/mcp/config-loader.ts, at cline/cline
// v4.1.26. Neither reads a servers envelope or a flat document, which extractEnvelopeSimple falls
// back to for other clients. A document that is {} declares no server, as McpHub treats it.
func extractClineSettings(data []byte) ([]Server, error) {
	var top map[string]json.RawMessage
	if err := json.Unmarshal(data, &top); err != nil {
		return nil, err
	}
	if top == nil {
		return nil, devclients.ErrNullDocument
	}
	value, present := top["mcpServers"]
	if !present {
		if len(top) == 0 {
			return nil, nil
		}
		return nil, errClineNoMCPServers
	}
	// Cline's schema is a record, so null, an array or a scalar fails it and the file loads no
	// server.
	var entries map[string]json.RawMessage
	if err := json.Unmarshal(value, &entries); err != nil || entries == nil {
		return nil, errNoDecodableEntries
	}
	servers := make(map[string]rawServerEntry, len(entries))
	skipped := decodeInto(servers, entries)
	if len(servers) == 0 && skipped > 0 {
		return nil, errNoDecodableEntries
	}
	rows, err := materialize(servers, "mcpServers")
	if err != nil {
		return nil, err
	}
	return append(rows, skippedEntryWarning(skipped)...), nil
}
