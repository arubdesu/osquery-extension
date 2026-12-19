package mcp_servers

import (
	"bytes"
	"encoding/json"
	"errors"
	"math"
	"net/url"
	"strconv"
	"strings"

	"github.com/macadmins/osquery-extension/pkg/devclients"
)

// errClineNoMCPServers means a Cline 4 settings document has content and no mcpServers key.
// Cline 4 validates the file against McpSettingsSchema, which requires mcpServers, and loads
// no server from a file that fails it, so nothing else in the document is read as a server.
// It carries no input, so parseWarning reports it with shape=unrecognised.
var errClineNoMCPServers = errors.New("cline settings document has no mcpServers")

// errClineEntryUnconfirmed means an entry under mcpServers in Cline 4's settings is not in a form
// clineServerEntry confirms both of Cline 4's readers accept. Both validate the whole mcpServers
// record and load no server when one entry fails (McpHub's readAndValidateMcpSettingsFile returns
// undefined, the CLI's loadMcpSettingsFile throws), so no sibling is listed from such a file.
// It carries no input, so parseWarning reports it with shape=unrecognised.
var errClineEntryUnconfirmed = errors.New("cline settings entry outside the forms both readers accept")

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
		entry, listed, accepted := clineServerEntry(entryValue)
		if !accepted {
			return nil, errClineEntryUnconfirmed
		}
		// An empty name is counted, not listed, for the reason decodeInto gives.
		if !listed || name == "" {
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

// clineServerEntry checks one entry under mcpServers against the forms it confirms both the
// extension's ServerConfigSchema and the CLI's mcpRegistrationBodySchema accept, at cline/cline
// v4.1.26. accepted is false for every other entry, which makes the whole file one Cline may load
// nothing from. listed is true for the two flat forms the table reads:
//   - a non-empty command, with a type that is absent or "stdio": transport stdio. A url beside
//     it must be a string and is ignored, as both readers ignore it on a stdio entry.
//   - a url clineURLAccepted passes, with a type of "sse" or "streamableHttp", or with no type
//     and no command: transport sse when the type is absent, because both readers try the sse
//     form first, and otherwise the declared one. A command string beside a typed url, empty or
//     not, is ignored: the stdio form of both readers refuses the type, the extension's url forms
//     declare command as an optional string and the CLI's drop it. A url with leading or
//     trailing whitespace that both readers trim is accepted and not listed.
//
// An entry in the nested transport form that both readers accept is accepted and not listed, so
// the caller counts it. An entry whose transport both readers' nested form refuses, such as a
// string, is checked as a flat entry, as both readers' unions try the flat forms next.
//
// Keys are matched exactly, as zod matches them, so "Command" is a key both readers ignore, not
// a command. A field the schemas declare is accepted only when it holds the type they require:
// none of them is nullable, so a JSON null in any of them, or in an element of args, env or
// headers, is a value both readers reject, and so is an empty type. An empty command, or an empty
// cwd on a stdio entry, which only the CLI refuses (it requires one character), is not accepted
// unless the entry is one the two readers read differently, as below.
// cwd is read only on a stdio entry, because neither reader declares it on a url entry and both
// drop it. timeout is not checked, because both readers turn any value into a number. autoApprove
// must be an array of strings and remoteConfigured a boolean, as the extension requires (the CLI
// drops both), and metadata an object, as the CLI requires. oauth and oauthClient must pass
// clineOAuthAccepted and clineOAuthClientAccepted (the extension reads oauth as unknown and drops
// oauthClient). On a flat entry, the legacy transportType must be absent or one of the CLI's
// stdio, sse, http and streamableHttp (the extension takes any string). It changes nothing where
// a type is present, since both readers let the type decide. Where the type is absent the two
// readers can differ: the extension's stdio form takes any command entry and its sse form any url
// entry whatever transportType says, while the CLI maps http to streamableHttp and fails a
// command entry whose transportType is not stdio unless its url passes. So a command entry with
// a transportType other than stdio, beside a url clineURLAccepted passes, and a url entry with
// transportType http or streamableHttp, are accepted and not listed. A url entry with
// transportType stdio, or a command entry with a transportType other than stdio and no such url,
// is not accepted. The two readers also differ on a command entry with no type and no
// transportType other than stdio whose command or cwd is empty, or whose cwd is not a string:
// the extension reads it as stdio, or as sse for a non-string cwd, while the CLI's stdio form
// refuses it and its url form loads it when the url passes. Such an entry beside a url
// clineURLAccepted passes is accepted and not listed, and with transportType stdio, a type, or
// no such url, it is not accepted. Nor is an entry with a type outside stdio, sse and
// streamableHttp, a type of stdio with no non-empty command, a type of sse or streamableHttp
// with no url, or neither a command nor a url, such as one with only serverUrl or httpUrl, which
// both readers ignore.
func clineServerEntry(value json.RawMessage) (entry rawServerEntry, listed, accepted bool) {
	keys, ok := clineObject(value)
	if !ok || !clineCommonFieldsAccepted(keys) {
		return rawServerEntry{}, false, false
	}
	if raw, nested := keys["transport"]; nested {
		switch clineNestedTransport(raw) {
		case nestedBothAccept:
			return rawServerEntry{}, false, true
		case nestedUnconfirmed:
			return rawServerEntry{}, false, false
		}
		// Both readers' nested form refuses it, so their z.union goes on to the flat forms, which
		// drop the transport key as an undeclared one.
	}
	typ, hasType, typeOK := clineString(keys, "type")
	command, hasCommand, commandOK := clineString(keys, "command")
	url, hasURL, urlOK := clineString(keys, "url")
	args, argsOK := clineStrings(keys, "args")
	env, envOK := clineStringMap(keys, "env")
	_, headersOK := clineStringMap(keys, "headers")
	legacy, hasLegacy, legacyOK := clineString(keys, "transportType")
	disabled, _ := clineBool(keys, "disabled")
	if !typeOK || !commandOK || !urlOK || !argsOK || !envOK || !headersOK || !legacyOK ||
		(hasLegacy && legacy != "stdio" && legacy != "sse" && legacy != "http" &&
			legacy != "streamableHttp") {
		return rawServerEntry{}, false, false
	}
	// Where the readers differ on a transportType, as clineServerEntry describes.
	legacyDecides := !hasType && hasLegacy
	out := rawServerEntry{Args: args, Disabled: disabled}
	switch {
	case hasCommand && command != "" && (!hasType || typ == "stdio"):
		urlAccepted := hasURL && clineURLAccepted(url)
		if legacyDecides && legacy != "stdio" {
			return rawServerEntry{}, false, urlAccepted
		}
		// The CLI's stdio form refuses an empty or non-string cwd. With no type and no
		// transportType, its url form then loads the entry when the url passes, while the
		// extension reads it as stdio or, for a non-string cwd, as sse.
		cwd, hasCwd, cwdOK := clineString(keys, "cwd")
		if !cwdOK || (hasCwd && cwd == "") {
			return rawServerEntry{}, false, !hasType && !hasLegacy && urlAccepted
		}
		out.Command, out.Type = command, "stdio"
	case hasURL && clineURLAccepted(url) && (typ == "sse" || (!hasType && !hasCommand)):
		if legacyDecides && legacy != "sse" {
			return rawServerEntry{}, false, legacy != "stdio"
		}
		if clineURLTrimmed(url) {
			return rawServerEntry{}, false, true
		}
		out.URL, out.Type = url, "sse"
	case hasURL && clineURLAccepted(url) && typ == "streamableHttp":
		if clineURLTrimmed(url) {
			return rawServerEntry{}, false, true
		}
		out.URL, out.Type = url, "streamableHttp"
	case hasCommand && command == "" && !hasType && hasURL && clineURLAccepted(url):
		// The extension's forms take an empty command, the CLI's stdio form refuses it and its url
		// form loads the entry unless transportType is stdio.
		return rawServerEntry{}, false, legacy != "stdio"
	default:
		return rawServerEntry{}, false, false
	}
	if len(env) > 0 {
		out.Env = make(map[string]any, len(env))
		for envKey, envValue := range env {
			out.Env[envKey] = envValue
		}
	}
	return out, true, true
}

// clineCommonFieldsAccepted checks the fields both entry forms share, as clineServerEntry
// describes.
func clineCommonFieldsAccepted(keys map[string]json.RawMessage) bool {
	if raw, present := keys["oauth"]; present && !clineOAuthAccepted(raw) {
		return false
	}
	if raw, present := keys["oauthClient"]; present && !clineOAuthClientAccepted(raw) {
		return false
	}
	if raw, present := keys["metadata"]; present {
		if _, ok := clineObject(raw); !ok {
			return false
		}
	}
	_, disabledOK := clineBool(keys, "disabled")
	_, remoteOK := clineBool(keys, "remoteConfigured")
	_, autoApproveOK := clineStrings(keys, "autoApprove")
	return disabledOK && remoteOK && autoApproveOK
}

// clineOAuthAccepted checks an oauth value against the CLI's oauthStateSchema at cline/cline
// v4.1.26, which drops keys it does not declare: an object whose clientInformation, tokens and
// discoveryState are objects, codeVerifier and lastError strings, redirectUrl a url
// clineURLAccepted passes, lastAuthenticatedAt a positive safe integer (zod 4's int()) and
// authorizationRequired a boolean, each when present. The extension reads oauth as unknown.
func clineOAuthAccepted(raw json.RawMessage) bool {
	keys, ok := clineObject(raw)
	if !ok {
		return false
	}
	for _, key := range []string{"clientInformation", "tokens", "discoveryState"} {
		if value, present := keys[key]; present {
			if _, ok := clineObject(value); !ok {
				return false
			}
		}
	}
	_, _, verifierOK := clineString(keys, "codeVerifier")
	_, _, lastErrorOK := clineString(keys, "lastError")
	redirect, hasRedirect, redirectOK := clineString(keys, "redirectUrl")
	_, requiredOK := clineBool(keys, "authorizationRequired")
	if !verifierOK || !lastErrorOK || !redirectOK || (hasRedirect && !clineURLAccepted(redirect)) ||
		!requiredOK {
		return false
	}
	if value, present := keys["lastAuthenticatedAt"]; present {
		var number float64
		if clineIsNull(value) || json.Unmarshal(value, &number) != nil || number != math.Trunc(number) ||
			number < 1 || number > 1<<53-1 {
			return false
		}
	}
	return true
}

// clineOAuthClientAccepted checks an oauthClient value against the CLI's oauthClientSchema at
// cline/cline v4.1.26: an object with a non-empty clientId string and a clientSecret that is
// absent or a non-empty string. The extension drops oauthClient.
func clineOAuthClientAccepted(raw json.RawMessage) bool {
	keys, ok := clineObject(raw)
	if !ok {
		return false
	}
	id, _, idOK := clineString(keys, "clientId")
	secret, hasSecret, secretOK := clineString(keys, "clientSecret")
	return idOK && id != "" && secretOK && (!hasSecret || secret != "")
}

// nestedVerdict is what both readers' nested form does with a transport value.
type nestedVerdict int

const (
	// nestedBothRefuse: both readers' nested form refuses the value, so both try the flat forms.
	nestedBothRefuse nestedVerdict = iota
	// nestedBothAccept: both readers load the entry in the nested form.
	nestedBothAccept
	// nestedUnconfirmed: the readers may differ, or the table cannot tell whether they accept it.
	nestedUnconfirmed
)

// clineNestedTransport checks a nested transport value against the discriminated union both
// readers apply to it (nestedTransportConfigSchema in the extension, nestedRegistrationBodySchema
// in the CLI): type stdio with a non-empty command, optional args, a cwd that is absent or
// non-empty (the CLI requires one character) and string env values, or type sse or
// streamableHttp with a url clineURLAccepted passes and string header values. Other keys are
// dropped by both. Both refuse a value that is not an object, a type outside the three, a
// missing, empty or non-string command, a missing or non-string url, and a field of another
// type. An empty cwd, which only the CLI refuses, and a url string clineURLAccepted does not
// pass, which both may still accept, are unconfirmed.
func clineNestedTransport(raw json.RawMessage) nestedVerdict {
	keys, ok := clineObject(raw)
	if !ok {
		return nestedBothRefuse
	}
	typ, _, typeOK := clineString(keys, "type")
	if !typeOK {
		return nestedBothRefuse
	}
	switch typ {
	case "stdio":
		command, _, commandOK := clineString(keys, "command")
		cwd, hasCwd, cwdOK := clineString(keys, "cwd")
		_, argsOK := clineStrings(keys, "args")
		_, envOK := clineStringMap(keys, "env")
		if !commandOK || command == "" || !cwdOK || !argsOK || !envOK {
			return nestedBothRefuse
		}
		if hasCwd && cwd == "" {
			return nestedUnconfirmed
		}
		return nestedBothAccept
	case "sse", "streamableHttp":
		url, hasURL, urlOK := clineString(keys, "url")
		_, headersOK := clineStringMap(keys, "headers")
		if !hasURL || !urlOK || !headersOK {
			return nestedBothRefuse
		}
		if !clineURLAccepted(url) {
			return nestedUnconfirmed
		}
		return nestedBothAccept
	default:
		return nestedBothRefuse
	}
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

// clineURLSpace is what JavaScript's String.prototype.trim removes, which zod 4.3.6's url() check
// removes before parsing: the ECMAScript WhiteSpace (tab, vertical tab, form feed, U+FEFF and the
// Unicode Zs space separators) and LineTerminator (line feed, carriage return, U+2028 and U+2029)
// characters.
const clineURLSpace = "\t\v\f\ufeff \u00a0\u1680\u2000\u2001\u2002\u2003\u2004\u2005\u2006" +
	"\u2007\u2008\u2009\u200a\u202f\u205f\u3000\n\r\u2028\u2029"

// clineURLTrimmed reports whether a url starts or ends with a character in clineURLSpace.
func clineURLTrimmed(raw string) bool {
	return raw != strings.Trim(raw, clineURLSpace)
}

// clineURLAccepted reports whether a url is in a small form that both readers' z.string().url()
// accepts. In zod 4.3.6, which both pin, that check trims the value and passes it to the WHATWG
// URL constructor, whose parser differs from net/url's. So the value is checked after removing
// the leading and trailing characters in clineURLSpace, and only this form is accepted: ASCII
// with no other whitespace, control character or backslash; scheme http or https followed by ://; no
// user info; a host with no percent escape, of dot-separated labels of ASCII letters, digits and
// hyphens, none empty and none starting with xn-- (which the WHATWG parser decodes as punycode);
// a host whose last label starts with a digit only as a dotted quad both read as IPv4; and a
// port, if any, of at most 65535. Every other url makes the entry one the table does not confirm.
func clineURLAccepted(raw string) bool {
	raw = strings.Trim(raw, clineURLSpace)
	if raw == "" || strings.ContainsFunc(raw, func(r rune) bool {
		return r <= ' ' || r >= 0x7f || r == '\\'
	}) {
		return false
	}
	// A percent escape in the host is decoded by both parsers before the host is checked; it is
	// not accepted, so the host checked below is the host as written.
	if _, rest, found := strings.Cut(raw, "://"); !found ||
		strings.Contains(rest[:strings.IndexAny(rest+"/", "/?#")], "%") {
		return false
	}
	parsed, err := url.Parse(raw)
	if err != nil || (parsed.Scheme != "http" && parsed.Scheme != "https") || parsed.Opaque != "" ||
		parsed.User != nil || parsed.Host == "" {
		return false
	}
	if port := parsed.Port(); port != "" {
		if number, err := strconv.Atoi(port); err != nil || number > 65535 {
			return false
		}
	} else if strings.HasSuffix(parsed.Host, ":") {
		return false
	}
	labels := strings.Split(parsed.Hostname(), ".")
	for _, label := range labels {
		if label == "" || strings.HasPrefix(strings.ToLower(label), "xn--") ||
			strings.ContainsFunc(label, func(r rune) bool {
				return !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '-')
			}) {
			return false
		}
	}
	last := labels[len(labels)-1]
	if last[0] >= '0' && last[0] <= '9' {
		// WHATWG reads a host ending in a number as IPv4, octal and hex parts included, and fails
		// the URL when that read fails; accept only four decimal parts of 0 to 255 with no
		// leading zero, which both read the same way. ParseUint rather than Atoi, which takes a
		// sign: WHATWG fails a host such as -1.0.0.1.
		if len(labels) != 4 {
			return false
		}
		for _, label := range labels {
			_, err := strconv.ParseUint(label, 10, 8)
			if err != nil || (len(label) > 1 && label[0] == '0') {
				return false
			}
		}
	}
	return true
}
