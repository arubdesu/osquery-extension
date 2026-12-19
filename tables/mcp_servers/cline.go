package mcp_servers

import (
	"bytes"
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

// clineServerEntry reads one entry under mcpServers in the two flat forms that the extension's
// ServerConfigSchema and the CLI's legacy registration schemas both accept, at cline/cline
// v4.1.26, and reports false for every other entry, which the caller counts:
//   - a non-empty command, with no url and a type that is absent or "stdio": transport stdio
//   - a non-empty url, with no command and a type that is absent, "sse" or "streamableHttp":
//     transport sse when the type is absent, because both readers try the sse form first, and
//     otherwise the declared one
//
// Keys are matched exactly, as zod matches them, so "Command" is a key both readers ignore, not
// a command. A field the schemas declare is read only when it holds the type they require: none
// of them is nullable, so a JSON null in any of them, or in an element of args, env or headers,
// is a value both readers reject, and so is an empty type, an empty command (the CLI requires
// one character) and an empty cwd on a stdio entry (the CLI requires one character). cwd is read
// only on a stdio entry, because neither reader declares it on a url entry and both drop it.
//
// An entry with a transport key (the nested form) or a transportType key (the legacy field) is
// not read. Nor is an entry naming both a command and a url, a type either reader rejects such as
// "http", or neither a command nor a url, which the CLI rejects. Both readers ignore serverUrl and
// httpUrl, so they are not read.
func clineServerEntry(value json.RawMessage) (rawServerEntry, bool) {
	keys, ok := clineObject(value)
	if !ok {
		return rawServerEntry{}, false
	}
	for _, key := range []string{"transport", "transportType"} {
		if _, present := keys[key]; present {
			return rawServerEntry{}, false
		}
	}
	typ, hasType, typeOK := clineString(keys, "type")
	command, hasCommand, commandOK := clineString(keys, "command")
	url, hasURL, urlOK := clineString(keys, "url")
	args, argsOK := clineStrings(keys, "args")
	env, envOK := clineStringMap(keys, "env")
	_, headersOK := clineStringMap(keys, "headers")
	disabled, disabledOK := clineBool(keys, "disabled")
	if !typeOK || !commandOK || !urlOK || !argsOK || !envOK || !headersOK || !disabledOK {
		return rawServerEntry{}, false
	}
	var transport string
	switch {
	case hasCommand && !hasURL && command != "" && (!hasType || typ == "stdio"):
		cwd, hasCwd, cwdOK := clineString(keys, "cwd")
		if !cwdOK || (hasCwd && cwd == "") {
			return rawServerEntry{}, false
		}
		transport = "stdio"
	case hasURL && !hasCommand && url != "" && (!hasType || typ == "sse"):
		transport = "sse"
	case hasURL && !hasCommand && url != "" && typ == "streamableHttp":
		transport = "streamableHttp"
	default:
		return rawServerEntry{}, false
	}
	out := rawServerEntry{Command: command, Args: args, URL: url, Type: transport,
		Disabled: disabled}
	if len(env) > 0 {
		out.Env = make(map[string]any, len(env))
		for envKey, envValue := range env {
			out.Env[envKey] = envValue
		}
	}
	return out, true
}

// clineObject decodes a JSON object, reporting false for anything else, null included.
func clineObject(raw json.RawMessage) (map[string]json.RawMessage, bool) {
	var keys map[string]json.RawMessage
	if err := json.Unmarshal(raw, &keys); err != nil || keys == nil {
		return nil, false
	}
	return keys, true
}

// clineIsNull reports whether a raw JSON value is null, which encoding/json would otherwise
// decode into a Go zero value without an error.
func clineIsNull(raw json.RawMessage) bool {
	return bytes.Equal(bytes.TrimSpace(raw), []byte("null"))
}

// clineString reads an optional string field: present is whether the key exists, and ok is
// false when it exists and holds anything but a string.
func clineString(keys map[string]json.RawMessage, key string) (value string, present, ok bool) {
	raw, present := keys[key]
	if !present {
		return "", false, true
	}
	if clineIsNull(raw) || json.Unmarshal(raw, &value) != nil {
		return "", true, false
	}
	return value, true, true
}

// clineBool reads an optional boolean field, with ok false when it holds anything but a boolean.
func clineBool(keys map[string]json.RawMessage, key string) (*bool, bool) {
	raw, present := keys[key]
	if !present {
		return nil, true
	}
	var value bool
	if clineIsNull(raw) || json.Unmarshal(raw, &value) != nil {
		return nil, false
	}
	return &value, true
}

// clineStrings reads an optional array of strings, with ok false when it holds anything else,
// including an array with a null or non-string element.
func clineStrings(keys map[string]json.RawMessage, key string) ([]string, bool) {
	raw, present := keys[key]
	if !present {
		return nil, true
	}
	var items []json.RawMessage
	if clineIsNull(raw) || json.Unmarshal(raw, &items) != nil {
		return nil, false
	}
	out := make([]string, 0, len(items))
	for _, item := range items {
		var value string
		if clineIsNull(item) || json.Unmarshal(item, &value) != nil {
			return nil, false
		}
		out = append(out, value)
	}
	return out, true
}

// clineStringMap reads an optional object of strings, with ok false when it holds anything else,
// including an object with a null or non-string value.
func clineStringMap(keys map[string]json.RawMessage, key string) (map[string]string, bool) {
	raw, present := keys[key]
	if !present {
		return nil, true
	}
	fields, ok := clineObject(raw)
	if !ok {
		return nil, false
	}
	out := make(map[string]string, len(fields))
	for name, item := range fields {
		var value string
		if clineIsNull(item) || json.Unmarshal(item, &value) != nil {
			return nil, false
		}
		out[name] = value
	}
	return out, true
}
