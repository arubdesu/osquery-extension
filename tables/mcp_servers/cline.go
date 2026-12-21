package mcp_servers

import (
	"bytes"
	"encoding/json"
	"errors"
	"math"
	"net/url"
	"runtime"
	"strconv"
	"strings"
	"unicode"

	"github.com/macadmins/osquery-extension/pkg/devclients"
)

// errClineNoMCPServers means a Cline 4 settings document that clineEmptyDocument does not match
// has no mcpServers key and no object under clineProtoKey, an empty object such as { } included.
// Both Cline 4 readers validate such a document against a schema that requires mcpServers and
// load no server from a file that fails it, so nothing else in the document is read as a server.
// It has no input, so parseWarning reports it with shape=unrecognised.
var errClineNoMCPServers = errors.New("cline settings document has no mcpServers")

// clineEmptyDocument reports whether data is a document McpHub's readAndValidateMcpSettingsFile
// reads as no servers before JSON.parse, at cline/cline v4.1.26: text that, with the white space
// JavaScript's trim removes taken off both ends, is empty, {} or {"mcpServers":{}}. The CLI's
// loadMcpSettingsFile passes the same text to JSON.parse and its schema, so it refuses all but a
// {"mcpServers":{}} that only JSON white space surrounds. The readers differ only on whether
// there is an error, and neither loads a server, so such a file has no row, neither
// parse_failed nor complete.
func clineEmptyDocument(data []byte) bool {
	switch string(bytes.TrimFunc(data, jsWhiteSpace)) {
	case "", "{}", `{"mcpServers":{}}`:
		return true
	}
	return false
}

// jsWhiteSpace reports whether codePoint is one JavaScript's String.prototype.trim removes:
// ECMAScript's WhiteSpace (tab, vertical tab, form feed, U+FEFF and the Space_Separator category,
// which includes the space and U+00A0) and LineTerminator (line feed, carriage return, U+2028
// and U+2029). An invalid UTF-8 byte decodes as U+FFFD, as Node's UTF-8 decoding reads it,
// which is not white space.
func jsWhiteSpace(codePoint rune) bool {
	switch codePoint {
	case '\t', '\v', '\f', '\ufeff', '\n', '\r', '\u2028', '\u2029':
		return true
	}
	return unicode.Is(unicode.Zs, codePoint)
}

// extractClineSettings reads Cline 4's ~/.cline/data/settings/cline_mcp_settings.json. Both of
// Cline 4's readers accept only the mcpServers envelope: McpSettingsSchema in
// apps/vscode/src/services/mcp/schemas.ts, which McpHub's readAndValidateMcpSettingsFile applies,
// and mcpSettingsSchema in sdk/packages/core/src/extensions/mcp/config-loader.ts, at cline/cline
// v4.1.26. Neither reads a servers envelope or a flat document, which extractEnvelopeSimple falls
// back to for other clients. A document clineEmptyDocument matches has no row, a document with
// no mcpServers and an object under clineProtoKey is one counted entry, and every other document
// needs mcpServers.
//
// Within mcpServers, an entry clineServerEntry does not list is counted in entries_skipped, which
// reads its siblings scan_complete = 0, whatever the readers would do with it. Both readers load
// no server when one entry fails their schemas, so a counted entry may mean Cline loads none of
// the listed siblings; scan_complete = 0 says the table did not confirm the file loads. No entry
// fails the file: the table does not decide that both readers refuse an entry, which would need
// a model of every field both schemas declare.
func extractClineSettings(data []byte) ([]Server, error) {
	if clineEmptyDocument(data) {
		return nil, nil
	}
	var top map[string]json.RawMessage
	if err := json.Unmarshal(data, &top); err != nil {
		return nil, err
	}
	if top == nil {
		return nil, devclients.ErrNullDocument
	}
	value, present := top["mcpServers"]
	if !present {
		// McpHub's expandEnvironmentVariables copies the document into a new object with an
		// assignment, which makes an object under __proto__ that copy's prototype, and zod 4.3.6
		// reads mcpServers through it, so McpHub may load servers the CLI, which validates the
		// parsed document unchanged, refuses. Neither reading is reported: it is one counted
		// entry, not parse_failed.
		if _, inherited := clineObject(top[clineProtoKey]); inherited {
			return skippedEntryWarning(1), nil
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
		entry, listed := clineServerEntry(entryValue)
		// An empty name is counted, not listed, for the reason decodeInto gives. zod 4.3.6's
		// record skips a __proto__ key, so neither reader loads a server by that name.
		if !listed || name == "" || name == clineProtoKey {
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

// clineServerEntry reports whether one entry under mcpServers is in a form it confirms both the
// extension's ServerConfigSchema and the CLI's mcpRegistrationBodySchema load the same way, at
// cline/cline v4.1.26, and if so returns it. listed is true only for the two flat forms the table
// reads:
//   - a non-empty command, with a type that is absent or "stdio", no transportType other than
//     "stdio", and a cwd that is absent or a non-empty string: transport stdio. A url beside it
//     must be a string and is ignored, as both readers ignore it on a stdio entry. An entry
//     clineRemoteProxy matches is not listed, because the CLI loads it as a url server, and nor
//     is one clineCommandSplit matches.
//   - a url clineURLAccepted passes with nothing for JS trim to remove and a host and port
//     clineURLRespelled does not report, with a type of "sse" or "streamableHttp", or with no
//     type and no command: transport sse when the type is absent,
//     because both readers try the sse form first, and otherwise the declared one. Where the type
//     is absent, transportType must be absent or "sse". A command string beside a typed url, empty
//     or not, is ignored: the stdio form of both readers refuses the type, the extension's url
//     forms declare command as an optional string and the CLI's drop it. args and env are
//     checked but not returned on a url entry: the CLI drops them and the extension passes only
//     url and headers to the transport.
//
// In both forms transportType must be absent or one of the CLI's stdio, sse, http and
// streamableHttp, as the CLI's enum requires even beside a type. Every field either schema declares must also hold the type that schema requires, so a field
// only one reader declares, such as autoApprove, args or env on a url entry, is checked as if
// both did: keys match exactly, a JSON null is refused in any declared field or element,
// autoApprove must be an array of strings, remoteConfigured and disabled booleans, metadata an
// object, and oauth and oauthClient must pass clineOAuthAccepted and clineOAuthClientAccepted.
// cwd is not read on a url entry and timeout not at all, because both readers drop the first and
// turn any value of the second into a number. An entry with a clineProtoKey key is not listed,
// whatever that key holds. An entry in the nested transport form is not listed, unless both
// readers' nested form refuses its transport, such as a string, in which case it is checked as a
// flat entry, as both readers' unions try the flat forms next and drop the transport key. Every
// other entry is not listed, and extractClineSettings counts it.
func clineServerEntry(value json.RawMessage) (rawServerEntry, bool) {
	keys, ok := clineObject(value)
	if !ok || !clineCommonFieldsAccepted(keys) {
		return rawServerEntry{}, false
	}
	if _, proto := keys[clineProtoKey]; proto {
		return rawServerEntry{}, false
	}
	if raw, nested := keys["transport"]; nested && clineNestedTransport(raw) != nestedBothRefuse {
		return rawServerEntry{}, false
	}
	if clineHasProtoKey(keys, "env") || clineHasProtoKey(keys, "headers") {
		return rawServerEntry{}, false
	}
	typ, hasType, typeOK := clineString(keys, "type")
	command, hasCommand, commandOK := clineString(keys, "command")
	url, hasURL, urlOK := clineString(keys, "url")
	args, argsOK := clineStrings(keys, "args")
	env, envOK := clineStringMap(keys, "env")
	_, headersOK := clineStringMap(keys, "headers")
	legacy, hasLegacy, legacyOK := clineString(keys, "transportType")
	if !typeOK || !commandOK || !urlOK || !argsOK || !envOK || !headersOK || !legacyOK ||
		(hasLegacy && legacy != "stdio" && legacy != "sse" && legacy != "http" &&
			legacy != "streamableHttp") {
		return rawServerEntry{}, false
	}
	// transportType changes nothing beside a type; without one the readers can differ on it.
	legacyDecides := !hasType && hasLegacy
	disabled, _ := clineBool(keys, "disabled")
	out := rawServerEntry{Disabled: disabled}
	switch {
	case hasCommand && command != "" && (!hasType || typ == "stdio"):
		cwd, hasCwd, cwdOK := clineString(keys, "cwd")
		if (legacyDecides && legacy != "stdio") || !cwdOK || (hasCwd && cwd == "") ||
			clineRemoteProxy(command, args, env) || clineShellSplit(runtime.GOOS, command, args) {
			return rawServerEntry{}, false
		}
		out.Command, out.Type, out.Args = command, "stdio", args
		if len(env) > 0 {
			out.Env = make(map[string]any, len(env))
			for envKey, envValue := range env {
				out.Env[envKey] = envValue
			}
		}
	case hasURL && clineURLAccepted(url) && !clineURLTrimmed(url) && !clineURLRespelled(url) &&
		(typ == "sse" || (!hasType && !hasCommand)):
		if legacyDecides && legacy != "sse" {
			return rawServerEntry{}, false
		}
		out.URL, out.Type = url, "sse"
	case hasURL && clineURLAccepted(url) && !clineURLTrimmed(url) && !clineURLRespelled(url) &&
		typ == "streamableHttp":
		out.URL, out.Type = url, "streamableHttp"
	default:
		return rawServerEntry{}, false
	}
	return out, true
}

// clineShellMetacharacters are the characters cmd.exe reads as quoting, an operator, an escape or
// a variable expansion.
const clineShellMetacharacters = `"&|<>^%!()`

// clineShellSplit reports whether a stdio command or any of its args contains white space or one
// of clineShellMetacharacters, any arg is empty (the unquoted join leaves only a second space,
// which drops the argument), or the command contains one of cmd.exe's other token delimiters
// (`;`, `,` or `=`), which end the command name, or starts with `@` (cmd.exe drops it) or `:`
// (cmd.exe reads a label and runs nothing). The extension's StdioClientTransport passes the
// command and each argument whole (cross-spawn with shell: false), and so does the CLI on macOS
// and Linux, while the CLI on Windows spawns with shell: true (StdioMcpClient.spawnProcess in
// sdk/packages/core/src/extensions/mcp/client.ts at cline/cline v4.1.26), which joins the
// command and args with spaces, unquoted, for cmd.exe to read. commandFields also splits some
// such commands into a launcher and arguments. The readers and command_basename can then each
// name a different executable or package, so such an entry is counted rather than listed, on
// every platform, because the table reports what the file says.
//
// On Windows a command containing `/` is counted too, because cmd.exe ends an unquoted command
// name at a `/`, which starts a switch, so `C:/tools/npx` runs `C:` and `cmd/c` runs cmd with
// `/c`. On macOS and Linux `/` is the path separator, which the CLI passes whole without a shell.
// goos is a parameter so a test on any host reaches both rules.
func clineShellSplit(goos, command string, args []string) bool {
	if strings.ContainsAny(command, ";,=") || strings.HasPrefix(command, "@") ||
		strings.HasPrefix(command, ":") || (goos == "windows" && strings.Contains(command, "/")) {
		return true
	}
	for _, value := range append([]string{command}, args...) {
		if value == "" || containsWhitespace(value) || strings.ContainsAny(value, clineShellMetacharacters) {
			return true
		}
	}
	return false
}

// clineRemoteProxy reports whether a stdio entry may be one the CLI loads as a streamableHttp
// server instead: resolveMcpRemoteProxyTransport in sdk/packages/core/src/extensions/mcp/
// remote-proxy.ts at cline/cline v4.1.26 rewrites a command whose executable is npx, with no env,
// whose args are any number of -y or --yes, then mcp-remote or mcp-remote@ and a version, then one
// http or https URL, while the extension's McpHub spawns the command. This matches a wider set:
// any final argument and any characters after mcp-remote@, so the URL and version are not modeled.
func clineRemoteProxy(command string, args []string, env map[string]string) bool {
	executable := strings.Trim(command, clineURLSpace)
	executable = strings.ToLower(executable[strings.LastIndexAny(executable, `/\`)+1:])
	if strings.HasSuffix(executable, ".cmd") || strings.HasSuffix(executable, ".exe") {
		executable = executable[:len(executable)-len(".exe")]
	}
	if executable != "npx" || len(env) > 0 {
		return false
	}
	index := 0
	for index < len(args) && (args[index] == "-y" || args[index] == "--yes") {
		index++
	}
	if index+2 != len(args) {
		return false
	}
	version, versioned := strings.CutPrefix(args[index], "mcp-remote@")
	return args[index] == "mcp-remote" || (versioned && version != "")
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
// type. An empty cwd, which only the CLI refuses, a url string clineURLAccepted does not pass,
// which both may still accept, a transport object with a clineProtoKey key and a type outside
// the three that contains clineEnvReference are unconfirmed.
func clineNestedTransport(raw json.RawMessage) nestedVerdict {
	keys, ok := clineObject(raw)
	if !ok {
		return nestedBothRefuse
	}
	if _, proto := keys[clineProtoKey]; proto {
		return nestedUnconfirmed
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
		if clineHasProtoKey(keys, "env") {
			return nestedUnconfirmed
		}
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
		if clineHasProtoKey(keys, "headers") {
			return nestedUnconfirmed
		}
		if !hasURL || !urlOK || !headersOK {
			return nestedBothRefuse
		}
		if !clineURLAccepted(url) {
			return nestedUnconfirmed
		}
		return nestedBothAccept
	default:
		// McpHub expands ${env:NAME} in every string before its schema check, the nested arm
		// first, so such a type can name a form only the extension then loads.
		if strings.Contains(typ, clineEnvReference) {
			return nestedUnconfirmed
		}
		return nestedBothRefuse
	}
}

// clineEnvReference starts the ${env:NAME} reference McpHub's expandEnvironmentVariables
// (envExpansion.ts at cline/cline v4.1.26) replaces with that variable's value before the schema
// check, and the CLI does not.
const clineEnvReference = "${env:"

// clineProtoKey is the key zod 4.3.6's $ZodRecord skips before checking a value, so a record
// both readers parse never has it, whatever its value. In any other object McpHub reads, it is
// the key whose object becomes a prototype: McpHub's expandEnvironmentVariables (envExpansion.ts
// at cline/cline v4.1.26) copies every object with result[key] = value before the schema check,
// and that assignment to __proto__ sets the copy's prototype, which zod 4.3.6's $ZodObject and
// $ZodDiscriminatedUnion read fields through. The CLI validates the parsed document unchanged,
// where it is an ordinary key, so an entry or transport object with this key is one the two
// readers can load differently.
const clineProtoKey = "__proto__"

// clineHasProtoKey reports whether the object in field has a clineProtoKey key. An entry with one
// in env or headers is not listed: the readers drop that key whatever it holds, and the table
// does not report a key set that differs from the file.
func clineHasProtoKey(keys map[string]json.RawMessage, field string) bool {
	fields, ok := clineObject(keys[field])
	_, found := fields[clineProtoKey]
	return ok && found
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

// clineURLRespelled reports whether the WHATWG URL constructor, which both readers' transports
// pass a url clineURLAccepted passes to, writes its host or port differently from the url as
// written: it lowercases the host, reads a port with a leading zero as a decimal number, and
// drops a port equal to the scheme's default, 80 for http and 443 for https. url_endpoint and
// requested_spec report the host and port as written, so such an entry is counted rather than
// listed with an endpoint spelled differently from the one both readers connect to.
func clineURLRespelled(raw string) bool {
	parsed, err := url.Parse(strings.Trim(raw, clineURLSpace))
	if err != nil {
		return true
	}
	host, port := parsed.Hostname(), parsed.Port()
	return host != strings.ToLower(host) || (len(port) > 1 && port[0] == '0') ||
		(parsed.Scheme == "http" && port == "80") || (parsed.Scheme == "https" && port == "443")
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
