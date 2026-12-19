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
	skipped := 0
	for name, entryValue := range entries {
		entry, ok := clineServerEntry(entryValue)
		// An empty name is counted, not listed, for the reason decodeInto gives.
		if !ok || name == "" {
			skipped++
			continue
		}
		servers[name] = entry
	}
	// No errNoDecodableEntries when every entry is skipped: a file whose servers are all in the
	// nested form, which Cline 4's migration of the Cline 3 file writes, is one Cline loads, so
	// it is an entries_skipped row rather than parse_failed.
	rows, err := materialize(servers, "mcpServers")
	if err != nil {
		return nil, err
	}
	return append(rows, skippedEntryWarning(skipped)...), nil
}

// clineEntry is one flat server entry in Cline 4's settings, with the field types both readers'
// schemas require, so a value of another type fails the decode and the entry is counted rather
// than listed.
type clineEntry struct {
	Type     string            `json:"type"`
	Command  string            `json:"command"`
	Args     []string          `json:"args"`
	Cwd      string            `json:"cwd"`
	Env      map[string]string `json:"env"`
	URL      string            `json:"url"`
	Headers  map[string]string `json:"headers"`
	Disabled *bool             `json:"disabled"`
}

// clineServerEntry reads one entry under mcpServers in the two flat forms that the extension's
// ServerConfigSchema and the CLI's legacy registration schemas both accept, at cline/cline
// v4.1.26, and reports false for every other entry, which the caller counts:
//   - a command, with no url and a type that is absent or "stdio": transport stdio
//   - a url, with no command and a type that is absent, "sse" or "streamableHttp": transport sse
//     when the type is absent, because both readers try the sse form first, and otherwise the
//     declared one
//
// An entry with a transport key (the nested form) or a transportType key (the legacy field) is
// not read. Nor is an entry naming both a command and a url, a type either reader rejects such as
// "http", or neither a command nor a url, which the CLI rejects. Both readers ignore serverUrl and
// httpUrl, so clineEntry does not decode them.
func clineServerEntry(value json.RawMessage) (rawServerEntry, bool) {
	var keys map[string]json.RawMessage
	if err := json.Unmarshal(value, &keys); err != nil || keys == nil {
		return rawServerEntry{}, false
	}
	for _, key := range []string{"transport", "transportType"} {
		if _, present := keys[key]; present {
			return rawServerEntry{}, false
		}
	}
	var entry clineEntry
	if err := json.Unmarshal(value, &entry); err != nil {
		return rawServerEntry{}, false
	}
	var transport string
	switch {
	case entry.Command != "" && entry.URL == "" && (entry.Type == "" || entry.Type == "stdio"):
		transport = "stdio"
	case entry.URL != "" && entry.Command == "" && (entry.Type == "" || entry.Type == "sse"):
		transport = "sse"
	case entry.URL != "" && entry.Command == "" && entry.Type == "streamableHttp":
		transport = "streamableHttp"
	default:
		return rawServerEntry{}, false
	}
	out := rawServerEntry{Command: entry.Command, Args: entry.Args, URL: entry.URL,
		Type: transport, Disabled: entry.Disabled}
	if len(entry.Env) > 0 {
		out.Env = make(map[string]any, len(entry.Env))
		for envKey, envValue := range entry.Env {
			out.Env[envKey] = envValue
		}
	}
	return out, true
}
