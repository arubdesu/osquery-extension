package js_packages

import (
	"bytes"
	"encoding/json"
	"errors"
	"net/url"
	"regexp"
	"strings"
	"unicode/utf8"

	"github.com/macadmins/osquery-extension/pkg/devclients"
)

// The install records of Yarn Berry. npm's hidden lockfile and pnpm's node_modules/.pnpm/lock.yaml
// have their lockfile's layout and are read by its parser. Yarn's records name each package by a
// locator, `name@reference`, which these functions read. Neither Yarn record has an integrity
// record, a dependency type or an install-script mark.

// yarnStateVersion is the only `__metadata` version of .yarn-state.yml. Yarn discards a state
// file of another version, so this table does not read one either.
const yarnStateVersion = "1"

// parseYarnState reads node_modules/.yarn-state.yml, which Yarn Berry's node-modules linker writes
// after an install. The file is YAML in the one layout Yarn writes, read by a line scanner as
// yarn.lock is: comments, a `__metadata:` section with `version: 1`, then one entry per installed
// package, keyed by its locator at column 0, such as `"lodash@npm:4.17.21":`, and its
// `locations:`, `aliases:` and `bin:` indented below, whose values are not read. A key at column 0
// that does not end the line with a colon, a quoted key that is not a JSON string, a tab
// indentation, and an entry with no `locations:` line followed by at least one `- ` item make the
// file malformed, because Yarn's writeInstallState writes that list for every entry and its
// findInstallState maps over it (NodeModulesLinker.ts in yarnpkg/berry). Past maxRecordsPerFile
// entries the scan reads on, for the metadata and the checks, without keeping another locator.
func parseYarnState(data []byte) parseResult {
	data = devclients.StripBOM(data)
	var (
		declared                string
		sawMetadata, inMetadata bool
		locators                []string
		malformedLine           int
		budget                  recordBudget
		// entryLine is the line of the current entry's key, until a `locations:` item under it is
		// read, and inLocations is set under its `locations:` line.
		entryLine   int
		inLocations bool
		// metadataIndent is the indentation of the first key under `__metadata`, or -1 before it.
		metadataIndent = -1
		// explicitLine is the line of an explicit `? __metadata` key until the `:` line after it.
		explicitLine int
	)
	comments := 0
	forEachLine(data, func(number int, line string) bool {
		// js-yaml's white space is a space or a tab only (is_WHITE_SPACE).
		trimmed := strings.Trim(line, " \t")
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			return true
		}
		// A line with only Unicode spaces is a plain scalar where js-yaml wants a mapping entry.
		if strings.TrimLeft(line, " ")[0] == '\t' ||
			strings.TrimFunc(trimmed, javascriptSpace) == "" {
			malformedLine = number
			return false
		}
		// A comment after a line's content, which Yarn never writes, is cut off, and the file is
		// flagged.
		cut, found, property := scanYAMLLine(line)
		if found {
			comments++
			line, trimmed = cut, strings.Trim(cut, " \t")
		}
		// Yarn writes a quoted scalar or a flow collection on one line, and no anchor, alias or
		// tag (scanYAMLLine).
		if property || !yamlLineCloses(trimmed) {
			malformedLine = number
			return false
		}
		// Yarn writes a string that is not plain as JSON (stringifySyml in syml.ts), never as a
		// block scalar, whose content lines could otherwise pose as locations, so one is refused.
		// An explicit key's value, after `: `, is checked as the line's.
		field, compact := cutSeparator(trimmed)
		if !compact {
			field = trimmed
		}
		item, dash := yamlSequenceItem(field)
		if _, raw, separated := splitKeyRaw(item); separated || dash >= 0 || compact {
			if !separated {
				raw = item
			}
			if _, block := yamlBlockHeader(raw); block {
				malformedLine = number
				return false
			}
		}
		// js-yaml refuses content after a document separator on its line.
		if yamlSeparatorLine(line) {
			malformedLine = number
			return false
		}
		// The line after an explicit key is `:` alone, at column 0.
		if explicitLine > 0 && strings.TrimRight(line, " \t") != ":" {
			malformedLine = explicitLine
			return false
		}
		if line[0] != ' ' {
			if entryLine > 0 {
				malformedLine = entryLine
				return false
			}
			key, found := strings.CutSuffix(line, ":")
			// stringifySyml writes a key longer than 1,024 characters as `? key` with `:` on the
			// next line, and js-yaml reads `? __metadata` as the same key, so it is read as
			// `__metadata:` is. An explicit locator key is still refused, as before.
			if explicitLine > 0 {
				key, found, explicitLine = "__metadata", true, 0
			} else if header, explicit := strings.CutPrefix(line, "? "); explicit &&
				yarnQuotedOrPlain(header) == "__metadata" {
				explicitLine = number
				return true
			}
			inMetadata = found && yarnQuotedOrPlain(key) == "__metadata"
			sawMetadata = sawMetadata || inMetadata
			// Yarn reads the file with parseSyml, whose js-yaml `json` option keeps the last of a
			// repeated key, quoted or not, so a later `__metadata` replaces the version before it.
			if inMetadata {
				declared, inLocations, metadataIndent = "", false, -1
				return true
			}
			locator, ok := yarnStateKey(key)
			if !found || !ok {
				malformedLine = number
				return false
			}
			if budget.record() {
				locators = append(locators, locator)
			}
			entryLine, inLocations = number, false
			return true
		}
		if entryLine > 0 || inLocations {
			// Yarn writes `  locations:` and each location at four spaces as `- "path"`.
			switch {
			case line == "  locations:":
				inLocations = true
			case inLocations && strings.HasPrefix(line, "    - "):
				// Yarn joins each location to the project path (findInstallState), which throws
				// for a value parseSyml does not read as a string, such as `[node_modules/a]`.
				if !yamlStringItem(line[len("    - "):]) {
					malformedLine = number
					return false
				}
				entryLine = 0
			default:
				inLocations = false
			}
			return true
		}
		// Only a version directly under `__metadata`, at the indentation of its first key, is the
		// file's, not one in a mapping nested below it.
		// js-yaml refuses a line under it shallower than its first key, or a line at that key's
		// indentation that is not a key, as parseYarn does.
		if inMetadata {
			indent := len(line) - len(strings.TrimLeft(line, " "))
			if metadataIndent < 0 {
				metadataIndent = indent
			}
			key, value, separated := splitKeyValue(trimmed)
			if indent < metadataIndent || indent == metadataIndent && !separated {
				malformedLine = number
				return false
			}
			if key == "version" && indent == metadataIndent {
				declared = value
			}
		}
		return true
	})
	if entryLine > 0 && malformedLine == 0 {
		malformedLine = entryLine
	}
	if explicitLine > 0 && malformedLine == 0 {
		malformedLine = explicitLine
	}
	if malformedLine > 0 {
		return parseResult{Malformed: true, ErrorLine: malformedLine}
	}
	if !sawMetadata || !validLockfileVersion(declared) {
		return parseResult{Malformed: true}
	}
	if declared != yarnStateVersion {
		return parseResult{Unsupported: true}
	}
	gathered := newCollector(declared)
	seen := make(map[yarnLocator]bool, len(locators))
	for _, locator := range locators {
		name, reference, ok := splitDescriptor(locator)
		if !ok {
			gathered.drop()
			continue
		}
		addYarnLocator(gathered, seen, name, reference, nil)
	}
	budget.mark(&gathered.result)
	result := gathered.finish()
	result.CommentLines = comments
	return result
}

// yarnStateKey reads an entry's key: a JSON string, as Yarn writes it, or a bare locator. A JSON
// string with no escape is its text between the quotes, read without decoding, so a key costs no
// allocation.
func yarnStateKey(key string) (string, bool) {
	if !strings.HasPrefix(key, `"`) {
		return key, key != ""
	}
	if inner, closed := strings.CutSuffix(key[1:], `"`); closed && !strings.ContainsAny(inner, `"\`) {
		for index := 0; index < len(inner); index++ {
			if inner[index] < 0x20 {
				return "", false
			}
		}
		return inner, true
	}
	var locator string
	if err := json.Unmarshal([]byte(key), &locator); err != nil {
		return "", false
	}
	return locator, true
}

// yarnLocator is a locator's name and its reference without a virtual prefix.
type yarnLocator struct{ name, reference string }

// addYarnLocator lists the package a Yarn locator names, from its name and reference, by the yarn.lock parser's rules for a
// Berry `resolution`. A `virtual:<hash>#` prefix, which Yarn adds to each instance of a package
// with peer dependencies, is removed, and a locator already seen with or without it adds nothing.
// A `workspace:` reference is the project or a workspace member and is not listed. An `npm:`
// reference is the version, and a `patch:` of one is that version, patched, with the patched
// locator's kind as yarn.lock's patch entries have, and a `patch:` of another locator is the
// version patchedVersion reads. Any other reference, such as `link:`, `portal:`, `file:`, git or
// a URL, records no semantic version, so the entry is skipped without a count. An `npm:` reference with
// parameters, such as `::__archiveUrl=`, is its own entry, apart from the plain reference at the
// same version, and the parameters are never reported. The archive URL is checked as the entry's
// location, as in yarn.lock. direct maps a name and the reference a
// workspace declares, without its virtual prefix, to its relationship, or is nil when the record
// has no declarations.
func addYarnLocator(gathered *collector, seen map[yarnLocator]bool, name, reference string,
	direct map[string]string) {
	// A name longer than a package name can be is counted before any string is built from it,
	// so a long name repeated over many references costs no memory.
	if len(name) > maxNameLen {
		gathered.drop()
		return
	}
	reference = stripVirtual(reference)
	if seen[yarnLocator{name, reference}] {
		return
	}
	seen[yarnLocator{name, reference}] = true
	found := candidate{name: name}
	switch protocol, _, _ := strings.Cut(reference, ":"); protocol {
	case "workspace":
		return
	case "npm":
		found.version, found.kind = npmReferenceVersion(reference), kindRemote
		if strings.Contains(reference, "::") {
			found.identity = locationIdentity(reference)
			found.resolved, found.locationUnread = yarnArchiveURL(reference)
		}
		if found.version == "" {
			gathered.drop()
			return
		}
	case "patch":
		found.version = patchedVersion(reference)
		yarnPatchSource(&found, reference, yarnAnyPatchReadings)
	default:
		return
	}
	if found.version == "" {
		return
	}
	if direct != nil {
		found.relationship = relationshipIndirect
		if declaredBy := direct[name+"\x00"+reference]; declaredBy != "" {
			found.relationship = declaredBy
		}
	}
	gathered.add(found)
}

// stripVirtual removes the `virtual:<hash>#` prefix of a virtual package's reference.
func stripVirtual(reference string) string {
	if after, found := strings.CutPrefix(reference, "virtual:"); found {
		if _, rest, hashed := strings.Cut(after, "#"); hashed {
			return rest
		}
	}
	return reference
}

// npmReferenceVersion returns the version of an `npm:` reference, which is empty for any other
// protocol. Yarn appends `::__archiveUrl=...` when a package's tarball is not at the registry's
// usual path. The version is the part before it, and yarnArchiveURL reads the URL.
func npmReferenceVersion(reference string) string {
	version, found := strings.CutPrefix(reference, "npm:")
	if !found {
		return ""
	}
	version, _, _ = strings.Cut(version, "::")
	return version
}

// patchedVersion returns the version a `patch:` reference applies its patch to, such as `5.3.3`
// in `patch:typescript@npm%3A5.3.3#optional!builtin<compat/typescript>::version=5.3.3&hash=...`:
// an `npm:` locator's version, whatever its name, since Yarn's PatchResolver gives the patch
// locator the dependency's name, an alias's included, and resolves the source under its own
// (resolve in PatchResolver.ts at 4.9.2), and for any other locator, such as `file:` or
// `portal:`, the `version` parameter, which Yarn's patch plugin sets to the patched package's own
// version (makeLocator in patchUtils.ts), when it is one semantic version. Otherwise it is empty.
func patchedVersion(reference string) string {
	// RANGE_REGEX needs a `#` before any `::`, and its `.` stops at a line terminator, so
	// parseSpec refuses a locator otherwise, as yarnPatchSource reads it.
	rest := strings.TrimPrefix(reference, "patch:")
	hash, params := strings.IndexByte(rest, '#'), strings.Index(rest, "::")
	if hash < 0 || params >= 0 && params < hash ||
		strings.ContainsAny(rest[hash+1:], "\n\r\u2028\u2029") {
		return ""
	}
	inner, selector := rest[:hash], rest[hash+1:]
	// parseRange decodes the whole source with decodeURIComponent before parseLocator splits it,
	// so an encoded `@` separates the name too, as yarnPatchSource reads it.
	source, err := url.PathUnescape(inner)
	if err != nil || !utf8.ValidString(source) {
		return ""
	}
	// A source with no reference is read as `unknown`, which parseLocator refuses.
	decoded, ok := yarnLocatorReference(source)
	if !ok || decoded == "" {
		return ""
	}
	if strings.HasPrefix(decoded, "npm:") {
		return npmReferenceVersion(decoded)
	}
	// Yarn writes the parameters with querystring.stringify after `::` (makeRange in structUtils.ts).
	_, encodedParams, _ := strings.Cut(selector, "::")
	// patchUtils reads the binding only when querystring gives one string, so a repeated one,
	// which it gives as an array, is no version (parseLocator in patchUtils.ts at 4.9.2).
	// querystring.parse reads the fields before its 1,000th `&`, empty ones included, so a field
	// after them is not seen, and decodes each key and value leniently.
	version, versions, fields := "", 0, 0
	for field := range strings.SplitSeq(encodedParams, "&") {
		if fields++; fields > yarnMaxBindingFields {
			break
		}
		rawKey, rawValue, _ := strings.Cut(field, "=")
		if querystringUnescape(rawKey) == "version" {
			version, versions = querystringUnescape(rawValue), versions+1
		}
	}
	if versions == 1 && versionRe.MatchString(version) {
		return version
	}
	return ""
}

// The Plug'n'Play state is a JSON object whose `packageRegistryData` is an array of
// `[name, [[reference, information], ...]]`, with a name and reference of null for the project's
// top-level entry. A package's information is an object whose `packageDependencies` lists what it
// depends on, as `[name, reference]`, where the reference is a string, `[real name, reference]`
// for an alias, or null for a peer dependency nothing provides. The elements differ in type, so
// each is read from the raw state on its own.

// errPnpLayout reports a Plug'n'Play state whose values are not the types Yarn writes.
var errPnpLayout = errors.New("js_packages: not Yarn's Plug'n'Play state")

// parsePnpData reads .pnp.data.json, the Plug'n'Play state Yarn Berry writes beside .pnp.cjs when
// inlining is turned off.
func parsePnpData(data []byte) parseResult {
	return parsePnpState(devclients.StripBOM(data))
}

// The markers of the state in .pnp.cjs: Yarn 4 embeds it as a JavaScript string literal, Yarn 3.2
// to 3.6 as a string literal passed to JSON.parse, and Yarn 2 to 3.1 as an object literal.
const (
	pnpStringMarker = "const RAW_RUNTIME_STATE ="
	pnpObjectMarker = "return hydrateRuntimeState("
	pnpParseMarker  = "JSON.parse('"
)

// pnpSplitLoaders are what Yarn's split setup passes to hydrateRuntimeState instead of an
// embedded state, by generatePnpScript.ts in yarnpkg/berry: the data file read and parsed by
// Yarn 4, and the data file required by Yarn 2 and 3.
var pnpSplitLoaders = [][]byte{
	[]byte(pnpObjectMarker + "JSON.parse(fs.readFileSync(pnpDataFilepath"),
	[]byte(pnpObjectMarker + "require(dataLocation)"),
}

// parsePnpScript reads the Plug'n'Play state that .pnp.cjs embeds. The script is never run. Yarn 4
// writes `const RAW_RUNTIME_STATE =` at the start of a line and, on the next line, the state as a
// single-quoted string literal, which pnpStringLiteral decodes into a copy. Only that declaration
// is taken for Yarn 4's (yarnStateDeclaration), because a Yarn 2 or 3 state can contain the same
// text in a string, which never starts a line. Yarn 2 and 3's marker comes before their state, so
// its first occurrence is the one the setup writes. Yarn 3.2 to 3.6 pass the same kind of
// literal to JSON.parse after `return hydrateRuntimeState(`, and Yarn 2 to 3.1 write an object
// literal there, which is JSON apart from the trailing commas Yarn 3.0 and 3.1 write. Those are
// removed into a copy (devclients.StripJSONC) before the state is decoded. Each form makes one
// copy, at most the file, which maxLockfileSize bounds, and it is the one allocation in proportion
// to the file's size. A script that has neither marker and passes the data file to
// hydrateRuntimeState as Yarn's split setup writes it,
// `hydrateRuntimeState(JSON.parse(fs.readFileSync(pnpDataFilepath` in Yarn 4 and
// `hydrateRuntimeState(require(dataLocation)` in Yarn 2 and 3, at the start of a line
// (lineStartOffset), is a split loader, which loads its state from .pnp.data.json, so it lists
// nothing, is not a finding, and reports PnpSplitLoader. A mention of .pnp.data.json alone does
// not make one. Any other script is malformed.
func parsePnpScript(data []byte) parseResult {
	if start := yarnStateDeclaration(data); start >= 0 {
		state, ok := pnpStringLiteral(data[start+len(pnpStringMarker):])
		if !ok {
			return parseResult{Malformed: true, ErrorLine: lineAt(data, int64(start))}
		}
		return withoutErrorLine(parsePnpState(state))
	}
	for rest, offset := data, 0; ; {
		at := bytes.Index(rest, []byte(pnpObjectMarker))
		if at < 0 {
			break
		}
		offset += at + len(pnpObjectMarker)
		rest = data[offset:]
		object := bytes.TrimLeft(rest, " \t\r\n")
		// Yarn 3.2 to 3.6 pass the state to JSON.parse as a string literal, escaped as Yarn 4
		// escapes RAW_RUNTIME_STATE (generateStringLiteral in yarnpkg/berry).
		if literal, found := bytes.CutPrefix(object, []byte(pnpParseMarker)); found {
			state, ok := pnpLiteralBody(literal, ')')
			if !ok {
				return parseResult{Malformed: true, ErrorLine: lineAt(data, int64(offset))}
			}
			return withoutErrorLine(parsePnpState(state))
		}
		if len(object) == 0 || object[0] != '{' {
			continue
		}
		end, ok := jsonValueEnd(object)
		if !ok {
			return parseResult{Malformed: true, ErrorLine: lineAt(data, int64(offset))}
		}
		state, terminated := devclients.StripJSONC(object[:end])
		if !terminated {
			return parseResult{Malformed: true, ErrorLine: lineAt(data, int64(offset))}
		}
		result := parsePnpState(state)
		// devclients.StripJSONC keeps every line break, comments' included, so a line of the copy
		// is a line of the script, and the count of line breaks confirms it.
		if result.ErrorLine > 0 && bytes.Count(state, []byte("\n")) == bytes.Count(object[:end], []byte("\n")) {
			result.ErrorLine += lineAt(data, int64(len(data)-len(object))) - 1
		} else {
			result.ErrorLine = 0
		}
		return result
	}
	for _, loader := range pnpSplitLoaders {
		if lineStartOffset(data, loader) >= 0 {
			return parseResult{PnpSplitLoader: true}
		}
	}
	return parseResult{Malformed: true}
}

// lineStartOffset returns the offset of the first occurrence of marker that starts a line, after
// optional spaces or tabs, or -1. generateLoader in yarnpkg/berry indents the setup it writes, the
// split loader's call included, by two spaces at the start of each line, so the call in a comment
// or a string after other text on its line is not taken for it. Only the spaces and tabs before
// each occurrence are scanned, so many occurrences on one line cost no more than the line.
func lineStartOffset(data, marker []byte) int {
	for offset := 0; ; {
		at := bytes.Index(data[offset:], marker)
		if at < 0 {
			return -1
		}
		start := offset + at
		offset = start + len(marker)
		if before := bytes.TrimRight(data[:start], " \t"); len(before) == 0 || before[len(before)-1] == '\n' {
			return start
		}
	}
}

// withoutErrorLine leaves out the line of a state decoded from a string literal, whose lines are
// not the script's.
func withoutErrorLine(result parseResult) parseResult {
	result.ErrorLine = 0
	return result
}

// yarnStateDeclaration returns the offset of Yarn 4's `const RAW_RUNTIME_STATE =` declaration, or
// -1: an occurrence at the start of a line, after optional spaces or tabs, and followed by a line
// break and a single quote, as generatePnpScript.ts in yarnpkg/berry writes it.
func yarnStateDeclaration(data []byte) int {
	for offset := 0; ; {
		at := bytes.Index(data[offset:], []byte(pnpStringMarker))
		if at < 0 {
			return -1
		}
		start := offset + at
		offset = start + len(pnpStringMarker)
		// Only the spaces and tabs before it are scanned, so many occurrences on one line cost
		// no more than the line.
		before := bytes.TrimRight(data[:start], " \t")
		after := data[offset:]
		if (len(before) == 0 || before[len(before)-1] == '\n') &&
			(bytes.HasPrefix(after, []byte("\n'")) || bytes.HasPrefix(after, []byte("\r\n'"))) {
			return start
		}
	}
}

// pnpStringLiteral decodes the string literal that follows `const RAW_RUNTIME_STATE =`: a line
// break, a single quote, the text, and a closing quote followed by a semicolon. Yarn escapes three
// things in it: a backslash as `\\`, a single quote as `\'`, and each line break as a backslash
// before it, which the literal continues past. Any other escape, a line break with no backslash
// before it, and a literal that does not close are refused, so the decoding is one linear pass
// that never guesses at JavaScript it does not expect.
func pnpStringLiteral(rest []byte) ([]byte, bool) {
	rest = bytes.TrimPrefix(rest, []byte("\r"))
	rest, found := bytes.CutPrefix(rest, []byte("\n'"))
	if !found {
		if rest, found = bytes.CutPrefix(rest, []byte("\r\n'")); !found {
			return nil, false
		}
	}
	return pnpLiteralBody(rest, ';')
}

// pnpLiteralBody decodes a single-quoted string literal as Yarn writes it, starting after the
// opening quote: only a backslash, a quote and a backslash-continued line break are escaped. It
// reports whether the closing quote is followed by next.
func pnpLiteralBody(rest []byte, next byte) ([]byte, bool) {
	decoded := make([]byte, 0, len(rest))
	for index := 0; index < len(rest); index++ {
		switch char := rest[index]; char {
		case '\'':
			return decoded, index+1 < len(rest) && rest[index+1] == next
		case '\n', '\r':
			return nil, false
		case '\\':
			index++
			if index >= len(rest) {
				return nil, false
			}
			switch rest[index] {
			case '\n':
			case '\r':
				if index+1 < len(rest) && rest[index+1] == '\n' {
					index++
				}
			case '\'', '\\':
				decoded = append(decoded, rest[index])
			default:
				return nil, false
			}
		default:
			decoded = append(decoded, char)
		}
	}
	return nil, false
}

// jsonValueEnd returns the length of the JSON object at the start of data, by counting brackets
// outside strings and comments, or false when it does not close. It finds where the object ends
// without reading the JavaScript after it, and parsePnpState then bounds its nesting. Yarn writes
// no comment in the object, but devclients.StripJSONC removes one, so a bracket in a `//` or
// `/* */` comment does not end the object either.
func jsonValueEnd(data []byte) (int, bool) {
	depth, inString, escaped := 0, false, false
	for index := 0; index < len(data); index++ {
		char := data[index]
		switch {
		case escaped:
			escaped = false
		case inString:
			switch char {
			case '\\':
				escaped = true
			case '"':
				inString = false
			}
		case char == '/' && index+1 < len(data) && data[index+1] == '/':
			end := bytes.IndexByte(data[index:], '\n')
			if end < 0 {
				return 0, false
			}
			index += end
		case char == '/' && index+1 < len(data) && data[index+1] == '*':
			end := bytes.Index(data[index+2:], []byte("*/"))
			if end < 0 {
				return 0, false
			}
			index += end + 3
		case char == '"':
			inString = true
		case char == '{' || char == '[':
			depth++
		case char == '}' || char == ']':
			depth--
			if depth == 0 {
				return index + 1, true
			}
		}
	}
	return 0, false
}

// parsePnpState lists the packages of a Plug'n'Play state. Each workspace is in
// `packageRegistryData` with a `workspace:` reference, `workspace:.` for the root, and the
// top-level entry with a null name repeats the root's dependencies. A package a workspace's
// `packageDependencies` names by its exact reference is direct_root when the root names it and
// direct_workspace when only another workspace does, and any other package is indirect. Every
// reference's information must be a JSON object, or the state is malformed. The state records
// no format version, integrity, dependency type or install-script mark. The state is checked as
// JSON first, and each name group and each reference is then read on its own, at most
// maxRecordsPerFile of them together, and at most maxRecordsPerFile declared dependencies, so the
// memory a parse takes is bounded.
func parsePnpState(data []byte) parseResult {
	if result, malformed := malformedJSON(data); malformed {
		return result
	}
	registry := jsonMember(data, "packageRegistryData")
	if jsonNull(registry) {
		return parseResult{Malformed: true}
	}
	type located struct{ name, reference string }
	var listed []located
	var budget recordBudget
	direct := make(map[string]string)
	ok := true
	isArray := jsonElements(registry, func(element []byte) bool {
		// Each name group is a record, charged before it is read, so a state of many groups with
		// empty or null references is bounded as one of many references is.
		if !budget.record() {
			return false
		}
		rawName, references, isPair := jsonPair(element)
		var name *string
		// hydrateRuntimeState maps each group's references, so a group whose references are not
		// an array, null included, is a state Yarn cannot load.
		if !isPair || json.Unmarshal(rawName, &name) != nil || references[0] != '[' {
			ok = false
			return false
		}
		jsonElements(references, func(pair []byte) bool {
			if !budget.record() {
				return false
			}
			rawReference, information, isPair := jsonPair(pair)
			var reference *string
			if !isPair || json.Unmarshal(rawReference, &reference) != nil || !jsonObject(information) {
				ok = false
				return false
			}
			// Only the top-level record has a null name and a null reference, and one null
			// without the other is not a record Yarn writes.
			if (name == nil) != (reference == nil) {
				ok = false
				return false
			}
			relationship := ""
			switch {
			case name == nil:
				relationship = relationshipDirectRoot
			case stripVirtual(*reference) == "workspace:.":
				relationship = relationshipDirectRoot
			case strings.HasPrefix(stripVirtual(*reference), "workspace:"):
				relationship = relationshipDirectWorkspace
			}
			// hydrateRuntimeState builds every package's packageDependencies into a Map, so each
			// package's list is checked, and only a workspace's declares anything.
			declarations := &budget
			if relationship == "" {
				declarations = nil
			}
			if pnpDeclarations(information, relationship, direct, declarations) != nil {
				ok = false
				return false
			}
			if name != nil && reference != nil {
				listed = append(listed, located{*name, *reference})
			}
			return true
		})
		return ok && !budget.recordsSpent
	})
	if !isArray || !ok {
		return parseResult{Malformed: true}
	}
	// With no declarations the state says nothing about relationship, as yarn.lock without a
	// workspace entry does not.
	if len(direct) == 0 {
		direct = nil
	}
	gathered := newCollector("")
	seen := make(map[yarnLocator]bool, len(listed))
	for _, entry := range listed {
		addYarnLocator(gathered, seen, entry.name, entry.reference, direct)
	}
	budget.mark(&gathered.result)
	return gathered.finish()
}

// jsonPair returns the two elements of a raw JSON array, and reports false when the value is not
// an array or does not have exactly two elements. A missing element is not a null, which Yarn
// writes as the name and reference of the top-level entry, so a one-element pair is refused.
// Yarn's generateSerializedState.ts writes every pair with two elements, so a longer array is
// refused at its third element, as an alias is, and nothing after it is read.
func jsonPair(array []byte) (first, second []byte, ok bool) {
	count := 0
	isArray := jsonElements(array, func(element []byte) bool {
		switch count {
		case 0:
			first = element
		case 1:
			second = element
		}
		count++
		return count <= 2
	})
	return first, second, isArray && count == 2
}

// jsonObject reports whether a decoded JSON value is an object. A missing element is nil.
func jsonObject(value json.RawMessage) bool {
	return bytes.HasPrefix(bytes.TrimSpace(value), []byte("{"))
}

// pnpDeclarations records in direct, under relationship, the real name and the reference without
// its virtual prefix of each package a workspace's information depends on, the key addYarnLocator
// looks up. Every declaration is counted as a declared name before it is read, a repeated or null
// one included, so the work is bounded as the keys kept are, and once the names are spent the
// rest of the workspace's declarations are not read and the result is truncated. A patched copy
// or an archive URL is a reference of its own, so it is not mistaken for the plain `npm:`
// reference at the same version. With no relationship and no budget the list is only checked,
// which costs no memory.
func pnpDeclarations(information []byte, relationship string, direct map[string]string,
	budget *recordBudget) error {
	dependencies := jsonMember(information, "packageDependencies")
	if jsonNull(dependencies) {
		return nil
	}
	var err error
	isArray := jsonElements(dependencies, func(dependency []byte) bool {
		if budget != nil && !budget.name() {
			return false
		}
		rawName, rawReference, isPair := jsonPair(dependency)
		var name, reference string
		// null decodes into a string without an error, so a name and an alias's elements are
		// refused as null by their bytes.
		if !isPair || jsonNull(rawName) {
			err = errPnpLayout
			return false
		}
		if err = json.Unmarshal(rawName, &name); err != nil {
			return false
		}
		switch {
		case bytes.Equal(rawReference, []byte("null")):
			return true
		case json.Unmarshal(rawReference, &reference) == nil:
		case rawReference[0] == '[':
			// An alias is a pair of strings, read one element at a time, so a longer array is
			// refused at its third element and nothing after it is decoded.
			var aliased [2]string
			count := 0
			jsonElements(rawReference, func(element []byte) bool {
				if count == len(aliased) || jsonNull(element) ||
					json.Unmarshal(element, &aliased[count]) != nil {
					count = -1
					return false
				}
				count++
				return true
			})
			if count != len(aliased) {
				err = errPnpLayout
				return false
			}
			name, reference = aliased[0], aliased[1]
		default:
			err = errPnpLayout
			return false
		}
		if relationship == "" {
			return true
		}
		key := name + "\x00" + stripVirtual(reference)
		current := direct[key]
		if reference == "" {
			return true
		}
		if relationshipRank[relationship] > relationshipRank[current] {
			direct[key] = relationship
		}
		return true
	})
	if err == nil && !isArray {
		err = errPnpLayout
	}
	return err
}

// yamlScalarItem reports whether a list item is a string to js-yaml's default schema, which pnpm
// reads .modules.yaml with: a yamlStringItem that is not a plain null, `~`, `null`, `Null` or
// `NULL`, or a plain boolean, number or timestamp, so the YAML form refuses what the JSON form
// refuses, an item that is not a string or is null.
func yamlScalarItem(item string) bool {
	item = strings.TrimLeft(item, " ")
	return yamlStringItem(item) && !yamlNulls[item] && !yamlNonStringRe.MatchString(item)
}

// yamlNonStringRe matches the plain scalars js-yaml's default schema reads as a boolean, an
// integer, a float or a timestamp (bool.js, int.js, float.js and timestamp.js in js-yaml 4).
var yamlNonStringRe = regexp.MustCompile(`^(?:true|True|TRUE|false|False|FALSE|` +
	`[-+]?(?:0b[01_]+|0o[0-7_]+|0x[0-9a-fA-F_]+|[0-9][0-9_]*)|` +
	`[-+]?[0-9][0-9_]*(?:\.[0-9_]*)?(?:[eE][-+]?[0-9]+)?|\.[0-9_]+(?:[eE][-+]?[0-9]+)?|` +
	`[-+]?\.(?:inf|Inf|INF)|\.(?:nan|NaN|NAN)|` +
	`[0-9]{4}-[0-9]{2}-[0-9]{2}|` +
	`[0-9]{4}-[0-9]{1,2}-[0-9]{1,2}(?:[Tt]|[ \t]+)[0-9]{1,2}:[0-9]{2}:[0-9]{2}(?:\.[0-9]*)?` +
	`(?:[ \t]*(?:Z|[-+][0-9]{1,2}(?::[0-9]{2})?))?)$`)

// yamlStringItem reports whether a list item is one scalar, which js-yaml's failsafe schema reads
// as a string: plain, or quoted with the quote closing at its end. A flow collection, `[a]` or
// `{a: b}`, a mapping, `a: b`, an empty item, which is null, and a plain item that starts with a
// character js-yaml's readPlainScalar refuses there, such as `&`, `*`, `!`, `|` or `>`, or with
// `-`, `?` or `:` and a space, are not.
func yamlStringItem(item string) bool {
	// js-yaml skips the spaces after the item's `-`, as unquote does.
	item = strings.TrimLeft(item, " ")
	switch {
	case item == "":
		return false
	case item[0] == '\'' || item[0] == '"':
		return yarnValueQuoted(item)
	case strings.ContainsRune(",[]{}#&*!|>%@`", rune(item[0])):
		return false
	case strings.ContainsRune("-?:", rune(item[0])) && (len(item) == 1 || item[1] == ' ' ||
		item[1] == '\t'):
		return false
	}
	return !strings.Contains(item, ": ") && !strings.Contains(item, ":\t") && !strings.HasSuffix(item, ":")
}

// yamlNulls are the plain scalars js-yaml's default schema reads as null.
var yamlNulls = map[string]bool{"~": true, "null": true, "Null": true, "NULL": true}

// withoutRegistryHost removes the registry host pnpm 5 to 8 put at the start of the dependency
// path of a package from a registry other than the default, such as
// `registry.npmmirror.com/@esbuild/android-arm/0.17.12`. @pnpm/dependency-path takes a path that
// does not start with `/` as starting with a host. A pnpm 9 path, such as `fsevents@2.3.3` or
// `@scope/name@1.0.0`, also does not, so a first segment is taken for a host only when it has a
// `.` and neither `@` nor `:`.
func withoutRegistryHost(depPath string) string {
	host, rest, found := strings.Cut(depPath, "/")
	if !found || strings.ContainsAny(host, "@:") || !strings.Contains(host, ".") {
		return depPath
	}
	return rest
}

// parsePnpmModules reads the `skipped` list of node_modules/.modules.yaml, the optional packages
// pnpm did not install, such as another platform's binary. Each is a pnpm dependency path, in any
// of the forms splitLockKey reads, kept without a leading `/`, without its suffix too, and as a
// name and version. Current pnpm writes the file as JSON, which is checked as JSON and read for
// its `skipped` array of strings, and a `skipped` of another type, or an element of another type,
// null included in both, makes the file malformed, because pnpm writes an array of strings. Earlier versions write it as YAML, which a
// line scanner reads: `skipped: []`, or `skipped:` at column 0 followed by one `- ` item per line,
// quoted or not, until the next key at column 0, and any other line under it is malformed. js-yaml
// can write a top-level list's items at column 0, so a `-` line at column 0 is accepted under any
// key with no value. A YAML file with a tab-indented line, or a line at column 0 that is neither a
// key nor an item of an open list, is malformed, as is one with no top-level key or an indented
// line before the first, because pnpm always writes layoutVersion and skipped (writeModulesManifest
// in pnpm's modules-yaml). A file with no `skipped` key skipped nothing. A named registry's prefix
// is removed from a path, as parsePnpm removes it from a key. At most maxRecordsPerFile items are
// read.
func parsePnpmModules(data []byte) parseResult {
	data = devclients.StripBOM(data)
	result := parseResult{Skipped: make(map[string]bool), SkippedKeys: make(map[string]string)}
	var budget recordBudget
	skip := func(depPath string) bool {
		if !budget.record() {
			return false
		}
		name, version := splitLockKey(withoutRegistryHost(depPath))
		// A package from a named registry, `fsevents@work:2.3.3`, is listed at the version after
		// the registry name, as parsePnpm lists it.
		if registryName, qualified := pnpmRegistryQualified(version); qualified {
			version = pnpmStripPeers(version[len(registryName)+1:], false)
		}
		nameVersion := ""
		if validVersion(version) {
			nameVersion = name + "\x00" + version
			result.Skipped[nameVersion] = true
		}
		// A package from a source other than a registry, such as `foo@file:../foo.tgz`, has no
		// version in its path, only a location, so lock.yaml's entry for it is matched by its key.
		result.SkippedKeys[strings.TrimPrefix(depPath, "/")] = nameVersion
		return true
	}
	if trimmed := bytes.TrimLeft(data, " \t\r\n"); len(trimmed) > 0 && trimmed[0] == '{' {
		if malformed, isMalformed := malformedJSON(data); isMalformed {
			return malformed
		}
		skipped := jsonMember(data, "skipped")
		// An absent key skipped nothing, and a present null is refused, as the YAML form refuses
		// `skipped: null`.
		ok := skipped == nil || skipped[0] == '['
		if ok && skipped != nil {
			jsonElements(skipped, func(element []byte) bool {
				// null decodes into a string without an error, so it is refused by its bytes.
				var depPath string
				ok = !jsonNull(element) && json.Unmarshal(element, &depPath) == nil
				return ok && skip(depPath)
			})
		}
		if !ok {
			return parseResult{Malformed: true}
		}
		budget.mark(&result)
		return result
	}
	// inList is set under a top-level key with no value, whose list items js-yaml can write at
	// column 0, and inSkipped under `skipped:`, whose items are read. skippedLine is the line of a
	// `skipped:` with no value until an item under it is read, because js-yaml reads such a key with
	// no item as null, which the JSON form refuses, and pnpm writes `skipped: []` for an empty list.
	inSkipped, inList, sawKey, malformedLine, skippedLine := false, false, false, 0, 0
	// skippedColumn is the column of the first item under `skipped:`, or -1 before it. js-yaml
	// reads a sequence's items at that column only (readBlockSequence), so an item at another is
	// refused.
	skippedColumn := -1
	// pnpm reads the file with js-yaml (read-yaml-file in readModulesManifest), which refuses a
	// repeated key, and an error other than a missing file stops the install, so a repeated
	// top-level key, such as two `skipped:` lists, is malformed.
	topKeys := pnpmMappingKeys{}
	comments := 0
	// blockKey is the indentation of the key whose block scalar is open, or -1, and blockText its
	// content's indentation once known.
	blockKey, blockText := -1, 0
	forEachLine(data, func(number int, line string) bool {
		// A block scalar's content lines are text, a `#` in them included.
		switch content, refused := yamlBlockContent(line, &blockKey, &blockText); {
		case refused:
			malformedLine = number
			return false
		case content:
			return true
		}
		// js-yaml's white space is a space or a tab only (is_WHITE_SPACE).
		trimmed := strings.Trim(line, " \t")
		// A comment after a line's content, which pnpm never writes, is cut off, and the file is
		// flagged.
		cut, found, property := scanYAMLLine(line)
		if found {
			comments++
			line, trimmed = cut, strings.Trim(cut, " \t")
		}
		// A quoted scalar or a flow collection pnpm writes closes on its line, and pnpm writes no
		// anchor, alias or tag (scanYAMLLine).
		if property || trimmed != "" && !yamlLineCloses(trimmed) {
			malformedLine = number
			return false
		}
		// js-yaml writes a multi-line string as a block scalar, read here as text once its header
		// line has had every check below, a `skipped:` header refused as no list. One in the
		// `skipped` list is no item, and is refused there.
		// js-yaml's dump writes a multi-line string in a list as `- |-`, whose content is deeper
		// than the dash.
		indicator, block, blockAt := 0, false, 0
		// An explicit key's value, after `: `, is read as the line's, and a block scalar as that
		// value is the key's, at the line's indentation.
		field, compact := cutSeparator(trimmed)
		if !compact {
			field = trimmed
		}
		if item, dash := yamlSequenceItem(field); trimmed != "" {
			lineIndent := len(line) - len(strings.TrimLeft(line, " "))
			offset := len(trimmed) - len(field)
			if _, raw, separated := splitKeyRaw(item); separated {
				indicator, block = yamlBlockHeader(raw)
				blockAt = lineIndent + len(trimmed) - len(item)
			} else if dash >= 0 {
				indicator, block = yamlBlockHeader(item)
				blockAt = lineIndent + offset + dash
			} else if compact {
				indicator, block = yamlBlockHeader(item)
				blockAt = lineIndent
			}
		}
		switch {
		case trimmed == "" || strings.HasPrefix(trimmed, "#"):
		// A line with only Unicode spaces is a plain scalar where js-yaml wants a mapping entry,
		// and js-yaml refuses content after a document separator on its line.
		case strings.TrimLeft(line, " ")[0] == '\t', line[0] == '-' && !inList,
			yamlSeparatorLine(line),
			!sawKey && line[0] == ' ', strings.TrimFunc(trimmed, javascriptSpace) == "":
			malformedLine = number
			return false
		case line[0] != ' ' && line[0] != '-':
			if skippedLine > 0 {
				malformedLine = skippedLine
				return false
			}
			key, value, ok := splitKeyValue(trimmed)
			if !ok || topKeys.repeated(key, &budget) {
				malformedLine = number
				return false
			}
			sawKey, inList = true, value == ""
			inSkipped = key == "skipped" && value == ""
			if inSkipped {
				skippedLine, skippedColumn = number, -1
			}
			// A quoted `"[]"` is a string, which the JSON form refuses, so the value is compared as
			// written.
			if _, raw, _ := splitKeyRaw(trimmed); key == "skipped" &&
				strings.Trim(raw, " \t") != "" && strings.Trim(raw, " \t") != "[]" {
				malformedLine = number
				return false
			}
		case inSkipped:
			// js-yaml writes a top-level list's items at column 0 or indented, as `- item`, and
			// nothing else under it.
			// js-yaml takes a space or a tab after the dash as separation before a scalar.
			item, found := strings.CutPrefix(trimmed, "- ")
			if !found {
				item, found = strings.CutPrefix(trimmed, "-\t")
			}
			// js-yaml skips the spaces and tabs after the dash before the item.
			item = strings.TrimLeft(item, " \t")
			column := len(line) - len(strings.TrimLeft(line, " "))
			if skippedColumn < 0 {
				skippedColumn = column
			}
			if !found || !yamlScalarItem(item) || column != skippedColumn {
				malformedLine = number
				return false
			}
			skippedLine = 0
			if !budget.recordsSpent {
				skip(unquote(item))
			}
		}
		if block {
			blockKey = blockAt
			if blockText = 0; indicator > 0 {
				blockText = blockKey + indicator
			}
		}
		return true
	})
	if malformedLine == 0 {
		malformedLine = skippedLine
	}
	if malformedLine > 0 {
		return parseResult{Malformed: true, ErrorLine: malformedLine}
	}
	// pnpm always writes layoutVersion and skipped, so a file with no key is not one it wrote.
	if !sawKey {
		return parseResult{Malformed: true}
	}
	result.CommentLines = comments
	budget.mark(&result)
	return result
}
