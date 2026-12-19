package nix_packages

import (
	"encoding/json"
	"net/url"
	"path"
	"sort"
	"strconv"
	"strings"
)

// The manifest.json reader follows the ProfileManifest constructor in src/nix/profile.cc at Nix
// 2.36.1:
//
//   - The file is parsed with nlohmann::json and `version` read with json.value("version", 0), as
//     a lock file's is, and only 1, 2 and 3 are read. Version 1 names the locked flake reference
//     `uri` and the original `originalUri`, and 2 and 3 name them `url` and `originalUrl`.
//   - `elements` is iterated whatever the version: an object gives each element its key as its
//     name, which version 3 writes, and an array, which 1 and 2 write, does not. Absent or null, it
//     has no elements.
//   - Each element's `storePaths` is a list of strings, each one parseStorePath must accept, and
//     `active` must be a boolean. `priority`, when present, is an integer, read as an int. When the locked
//     reference is a non-empty string, the original reference and `attrPath` must be strings,
//     `outputs` null or a list of strings, and both references flake references
//     parseFlakeRef accepts. An element of an `elements` array with a locked reference is named
//     by parsing `<original>#<attrPath>^<outputs>` as a URL, which must succeed.
//
// This table models the forms of flake reference `nix profile` writes for GitHub, GitLab,
// SourceHut, git and path flakes, and an original that names a flake in the registry. An element
// whose references are in another form is listed without its source, and the manifest is marked
// incomplete, since whether Nix reads it is not established.

// manifestResult is what one manifest.json yielded.
type manifestResult struct {
	Entries []nixEntry
	// Malformed, Unsupported, VersionUnmodeled and Unmodeled are lockResult's, for a manifest.
	Malformed, Unsupported, VersionUnmodeled, Unmodeled bool
	ErrorLine                                           int
	// Unchecked counts the elements whose flake references, or outputs, are in a form this table
	// does not model. Their store paths are listed without a source.
	Unchecked int
	// NameUnchecked counts the elements of an `elements` array whose name this table has not
	// established that Nix parses, so whether Nix reads the manifest is not established. Their
	// store paths are listed.
	NameUnchecked int
	// Dropped counts store paths whose name cannot be reported, which are not listed.
	Dropped int
	// DroppedValues counts values left out of a listed row: an element name, an attrPath, a priority,
	// a host or a repository that fails its check.
	DroppedValues int
	// Truncated is set when the manifest lists more elements, or store paths, than
	// maxEntriesPerFile.
	Truncated bool
}

// manifestElement is one element as the manifest writes it, with its key when `elements` is an
// object, which keyed reports.
type manifestElement struct {
	name  string
	keyed bool
	raw   json.RawMessage
}

// parseManifest reads one manifest.json. storeDir is the store its store paths must be in.
func parseManifest(data []byte, storeDir string) manifestResult {
	data = beforeNUL(skipBOM(data))
	switch classifyJSON(data) {
	case jsonUnmodeled:
		return manifestResult{Unmodeled: true}
	case jsonMalformed:
		return manifestResult{Malformed: true, ErrorLine: syntaxErrorLine(data)}
	}
	var top map[string]json.RawMessage
	if json.Unmarshal(data, &top) != nil || top == nil {
		return manifestResult{Malformed: true}
	}
	switch versionForm(top["version"], 0) {
	case versionMalformed:
		return manifestResult{Malformed: true}
	case versionUnmodeled:
		return manifestResult{VersionUnmodeled: true}
	}
	version := versionNumber(top["version"])
	if version < 1 || version > 3 {
		return manifestResult{Unsupported: true}
	}
	urlKey, originalKey := "url", "originalUrl"
	if version == 1 {
		urlKey, originalKey = "uri", "originalUri"
	}
	elements, elementsForm := manifestElements(top["elements"])
	switch elementsForm {
	case formMalformed:
		return manifestResult{Malformed: true}
	case formUnmodeled:
		return manifestResult{Unmodeled: true}
	}
	result := manifestResult{}
	listed := 0
	for index, element := range elements {
		// Each element is decoded, so their number is bounded as the rows are. The elements past
		// the bound are not checked, so the manifest is marked short.
		if index >= maxEntriesPerFile {
			result.Truncated = true
			break
		}
		read, elementForm := readElement(element, urlKey, originalKey, storeDir, maxEntriesPerFile-listed)
		switch elementForm {
		case formMalformed:
			return manifestResult{Malformed: true}
		case formUnmodeled:
			return manifestResult{Unmodeled: true}
		}
		if read.unchecked {
			result.Unchecked++
		}
		if read.nameUnchecked {
			result.NameUnchecked++
		}
		result.Dropped += read.dropped
		result.Truncated = result.Truncated || read.truncated
		for _, row := range read.rows {
			listed++
			row.FormatVersion = strconv.FormatInt(version, 10)
			result.Entries = append(result.Entries, row)
			result.DroppedValues += read.droppedValues
		}
	}
	return result
}

// manifestElements reads `elements`, an object's members sorted by key as nlohmann::json orders
// them.
func manifestElements(raw json.RawMessage) ([]manifestElement, form) {
	if len(raw) == 0 || isNull(raw) {
		return nil, formModeled
	}
	switch raw[0] {
	case '[':
		var list []json.RawMessage
		if json.Unmarshal(raw, &list) != nil {
			return nil, formMalformed
		}
		elements := make([]manifestElement, 0, len(list))
		for _, element := range list {
			elements = append(elements, manifestElement{raw: element})
		}
		return elements, formModeled
	case '{':
		var members map[string]json.RawMessage
		if json.Unmarshal(raw, &members) != nil {
			return nil, formMalformed
		}
		names := make([]string, 0, len(members))
		for name := range members {
			names = append(names, name)
		}
		sort.Strings(names)
		elements := make([]manifestElement, 0, len(names))
		for _, name := range names {
			elements = append(elements, manifestElement{name: name, keyed: true, raw: members[name]})
		}
		return elements, formModeled
	default:
		return nil, formUnmodeled
	}
}

// elementRead is what readElement found in one element.
type elementRead struct {
	// rows has one row for each store path listed, at most the room readElement was given.
	rows []nixEntry
	// dropped counts the store paths whose name cannot be reported, and truncated reports a store
	// path with a name past the room.
	dropped   int
	truncated bool
	// unchecked reports that the element's source is not modeled, and droppedValues counts the
	// values left out of each row.
	unchecked     bool
	droppedValues int
	// nameUnchecked reports an element of an `elements` array whose name this table has not
	// established that Nix parses.
	nameUnchecked bool
}

// readElement reads one element, and returns a row for each store path whose name can be
// reported, up to room rows, so an element with many store paths allocates no more rows than the
// manifest lists.
func readElement(element manifestElement, urlKey, originalKey, storeDir string, room int) (
	read elementRead, elementForm form) {
	var fields map[string]json.RawMessage
	if len(element.raw) == 0 || element.raw[0] != '{' || json.Unmarshal(element.raw, &fields) != nil {
		return elementRead{}, formMalformed
	}
	paths, pathsForm := elementStorePaths(fields["storePaths"], storeDir)
	if pathsForm != formModeled {
		return elementRead{}, pathsForm
	}
	droppedValues, unchecked, nameUnchecked := 0, false, false
	base := nixEntry{Source: sourceProfile}
	switch string(fields["active"]) {
	case "true":
		base.Active = "1"
	case "false":
		base.Active = "0"
	default:
		return elementRead{}, formMalformed
	}
	// ProfileElement::priority is an int, which nlohmann::json converts any number or boolean to
	// with a static_cast, so Nix reads the element whatever the number. A priority written other
	// than as a 32-bit integer, such as `1.5`, `true`, a number outside 32 bits, which the cast
	// wraps, or `-0`, is not the value Nix keeps, so it is left out and counted.
	if raw, present := fields["priority"]; present {
		text := string(raw)
		_, fits := int32Value(text)
		switch {
		case fits && text != "-0":
			base.Priority = text
		case text == "true" || text == "false" || text[0] == '-' || (text[0] >= '0' && text[0] <= '9'):
			droppedValues++
		default:
			return elementRead{}, formMalformed
		}
	}
	// A version 3 element's key is its name, including an empty key, which is counted rather than
	// reported as the empty name of an array element, which has none.
	if element.keyed {
		if validAttrPath(element.name) {
			base.ElementName = element.name
		} else {
			droppedValues++
		}
	}
	source, originalRef, sourceForm, attrPath := elementSource(fields, urlKey, originalKey)
	switch sourceForm {
	case formMalformed:
		return elementRead{}, formMalformed
	case formUnmodeled:
		unchecked = true
	}
	if !element.keyed {
		switch nameFragmentForm(fields, urlKey) {
		case nameRefused:
			return elementRead{}, formUnmodeled
		case nameUnsure:
			nameUnchecked = true
		}
	}
	if attrPath != "" {
		if validAttrPath(attrPath) {
			base.AttrPath = attrPath
		} else {
			droppedValues++
		}
	}
	if source != nil {
		sourceEntry, dropped := source.entry("", originalRef)
		droppedValues += dropped
		base.InputType, base.SourceHost, base.Repo = sourceEntry.InputType, sourceEntry.SourceHost,
			sourceEntry.Repo
		base.Rev, base.Ref, base.NarHash = sourceEntry.Rev, sourceEntry.Ref, sourceEntry.NarHash
		base.LastModified = sourceEntry.LastModified
	}
	read = elementRead{unchecked: unchecked, nameUnchecked: nameUnchecked, droppedValues: droppedValues}
	for _, storeBase := range paths {
		name, version, named := "", "", false
		if storeBase != "" {
			name, version, named = packageName(storeBase)
		}
		switch {
		case !named:
			read.dropped++
		case len(read.rows) >= room:
			read.truncated = true
		default:
			row := base
			row.Name, row.Version = name, version
			row.StorePath = storeDir + "/" + storeBase
			read.rows = append(read.rows, row)
		}
	}
	return read, formModeled
}

// elementStorePaths reads `storePaths` and returns each path's base name. Absent or null it is
// empty. A list whose members are strings in the form storeDir/<base> is modeled. parseStorePath
// in src/libstore/store-dir-config.cc refuses a member that is not a string, is empty or relative,
// which canonPath refuses, or whose canonical form's last component is not a store path name,
// whatever the store directory. A member whose canonical form is storeDir/<base> but which is
// written another way, such as with `.`, `..` or a doubled separator, is returned as an empty
// base, which no row lists, so the path is counted. canonPath cleans a path without reading links,
// as path.Clean does. A member whose canonical form is a store path name in another directory is
// in another store, and unmodeled. Any other value is unmodeled.
func elementStorePaths(raw json.RawMessage, storeDir string) ([]string, form) {
	if len(raw) == 0 || isNull(raw) {
		return nil, formModeled
	}
	if raw[0] != '[' {
		return nil, formUnmodeled
	}
	var list []json.RawMessage
	if json.Unmarshal(raw, &list) != nil {
		return nil, formMalformed
	}
	// ProfileElement::storePaths is a StorePathSet, so a path listed twice is one path.
	bases := make([]string, 0, len(list))
	seen := make(map[string]bool, len(list))
	for _, member := range list {
		storePath, isString := jsonString(member)
		if !isString || !strings.HasPrefix(storePath, "/") {
			return nil, formMalformed
		}
		canonical := path.Clean(storePath)
		base := path.Base(canonical)
		switch {
		case !validStoreBase(base):
			return nil, formMalformed
		case path.Dir(canonical) != storeDir:
			return nil, formUnmodeled
		case storePath != storeDir+"/"+base:
			bases = append(bases, "")
			continue
		}
		if seen[base] {
			continue
		}
		seen[base] = true
		bases = append(bases, base)
	}
	return bases, formModeled
}

// elementSource reads an element's flake references and attrPath, and returns the locked
// reference's model and the ref the original names, which a row reports when the locked one has
// none, as a lock file's row does. A nil model with formModeled is an element with no locked
// reference.
func elementSource(fields map[string]json.RawMessage, urlKey, originalKey string) (
	*inputModel, string, form, string) {
	raw, present := fields[urlKey]
	if !present {
		return nil, "", formModeled, ""
	}
	lockedURL, isString := jsonString(raw)
	if !isString {
		return nil, "", formMalformed, ""
	}
	if lockedURL == "" {
		return nil, "", formModeled, ""
	}
	originalURL, originalIsString := jsonString(fields[originalKey])
	attrPath, attrPathIsString := jsonString(fields["attrPath"])
	if !originalIsString || !attrPathIsString {
		return nil, "", formMalformed, ""
	}
	switch outputsForm(fields["outputs"]) {
	case formMalformed:
		return nil, "", formMalformed, ""
	case formUnmodeled:
		return nil, "", formUnmodeled, attrPath
	}
	locked, lockedOK := parseFlakeURL(lockedURL, true)
	original, originalOK := parseFlakeURL(originalURL, false)
	if !lockedOK || !originalOK {
		return nil, "", formUnmodeled, attrPath
	}
	return &locked, original.ref, formModeled, attrPath
}

// nameForm is what this table knows of how Nix parses an array element's name.
type nameForm int

const (
	// nameAccepted is a name Nix accepts.
	nameAccepted nameForm = iota
	// nameRefused is a name Nix refuses, so it refuses the manifest.
	nameRefused
	// nameUnsure is a name this table has not established either way.
	nameUnsure
)

// nameFragmentForm reports what this table knows of the name Nix derives for an element of an
// `elements` array. Nix names such an element with a locked reference by parsing
// `<original>#<attrPath>^<outputs>`, with no `^<outputs>` when `outputs` is null, with parseURL in
// src/libutil/url.cc in its lenient mode, which throws out of the ProfileManifest constructor when
// the parse fails. The lenient parsing looks for `?` before `#`, percent-encodes a space and `"`
// in the query it finds, and a space, `"` and `^` in the fragment, and boost::urls then parses the
// result, whose fragment rule allows the characters RFC 3986 allows plus `#`.
//
// With no `?` in the attrPath or outputs, all of them is fragment text, whether or not the
// original has a query. Text made only of characters RFC 3986 allows in a fragment, valid percent
// escapes, a space, `"`, `^` and `#` is accepted. Text with `<`, `>`, `[`, `\`, `]`, a backquote,
// `{`, `|`, `}` or a `%` not followed by two hexadecimal digits is refused, as boost::urls refuses
// them. An attrPath with a `?`, null or absent outputs, no space, `"`, `^` or `#` before its first
// `?`, and only fragment characters and no `^` or `#` after it, is accepted whether or not the
// original has a query. Any other name, such as one with another `?`, a character outside ASCII or
// a control character, is not established either way. An element with no locked reference is
// named without parseURL.
func nameFragmentForm(fields map[string]json.RawMessage, urlKey string) nameForm {
	if lockedURL, _ := jsonString(fields[urlKey]); lockedURL == "" {
		return nameAccepted
	}
	attrPath, _ := jsonString(fields["attrPath"])
	raw := fields["outputs"]
	var outputs []json.RawMessage
	if len(raw) > 0 && raw[0] == '[' && json.Unmarshal(raw, &outputs) != nil {
		outputs = nil
	}
	// Each piece of `<attrPath>^<outputs>` is checked on its own, which gives the result checking
	// the joined text would, since a `^` is allowed and is not a hexadecimal digit, so the name
	// is never built and an element with many outputs costs time linear in its size.
	question, fragment, refused := false, true, false
	check := func(piece string) {
		question = question || strings.Contains(piece, "?")
		fragment = fragment && urlCharsWith(piece, " \"^#")
		refused = refused || fragmentRefused(piece)
	}
	check(attrPath)
	for _, member := range outputs {
		output, _ := jsonString(member)
		check(output)
	}
	beforeQuery, afterQuery, hasQuery := strings.Cut(attrPath, "?")
	switch {
	case !question && fragment:
		return nameAccepted
	case !question && refused:
		return nameRefused
	case hasQuery && (len(raw) == 0 || isNull(raw)) && urlChars(beforeQuery) && fragmentChars(afterQuery) &&
		!strings.ContainsAny(afterQuery, "^#"):
		return nameAccepted
	}
	return nameUnsure
}

// fragmentRefused reports whether text has a character boost::urls refuses in a URL fragment and
// the lenient parseURL leaves unencoded: `<`, `>`, `[`, `\`, `]`, a backquote, `{`, `|`, `}`, or a
// `%` not followed by two hexadecimal digits.
func fragmentRefused(text string) bool {
	for index := 0; index < len(text); index++ {
		switch char := text[index]; {
		case strings.IndexByte("<>[\\]`{|}", char) >= 0:
			return true
		case char == '%' && (index+2 >= len(text) || !isHex(text[index+1]) || !isHex(text[index+2])):
			return true
		}
	}
	return false
}

// outputsForm classifies `outputs` as ExtendedOutputsSpec's from_json in
// src/libstore/outputs-spec.cc reads it: absent or null is the default outputs, and a non-empty
// list of strings is modeled. Any other value that is not a list, and a list with a member that
// is not a string, is one get<StringSet> refuses. An empty list, whose OutputsSpec::Names asserts
// it is not empty, is unmodeled.
func outputsForm(raw json.RawMessage) form {
	if len(raw) == 0 || isNull(raw) {
		return formModeled
	}
	var members []json.RawMessage
	if raw[0] != '[' || json.Unmarshal(raw, &members) != nil {
		return formMalformed
	}
	for _, member := range members {
		if _, isString := jsonString(member); !isString {
			return formMalformed
		}
	}
	if len(members) == 0 {
		return formUnmodeled
	}
	return formModeled
}

// flakeURLQuery are the query parameters modeled in each form of flake reference: those
// inputFromURL in each fetcher reads as attributes, plus `dir`, which parseFlakeRef reads.
// GitInputScheme::inputFromURL keeps every other parameter, `narHash` included, on the remote
// URL, so a git reference with one is unmodeled.
var flakeURLQuery = map[string]map[string]attrRule{
	typeGitHub: {"rev": attrString, "ref": attrString, "host": attrString, "narHash": attrString,
		"dir": attrString},
	typeGit: {"ref": attrString, "rev": attrString, "shallow": attrBool, "submodules": attrBool,
		"lfs": attrBool, "allRefs": attrBool, "exportIgnore": attrBool, "dir": attrString},
	typePath: {"lastModified": attrInteger, "narHash": attrString, "rev": attrString,
		"revCount": attrInteger, "dir": attrString},
}

// parseFlakeURL reads a flake reference as a manifest writes it into the attributes of the input
// it names, and checks them as a lock file's are. Modeled: `github:`, `gitlab:` and `sourcehut:`
// references, `path:` with an absolute path, `git://`, `git+https`, `git+http`, `git+ssh`,
// `git+git` and `git+file` URLs, and, as an original reference, a flake id with an optional ref,
// bare or after `flake:`. GitInputScheme::toURL in src/libfetchers/git.cc writes a `git://`
// remote with its scheme unchanged, and inputFromURL reads it as a git input.
func parseFlakeURL(reference string, locked bool) (inputModel, bool) {
	if !urlChars(reference) {
		return inputModel{}, false
	}
	body, rawQuery, _ := strings.Cut(reference, "?")
	scheme, rest, hasScheme := strings.Cut(body, ":")
	attrs := map[string]json.RawMessage{}
	put := func(name, value string) {
		encoded, _ := json.Marshal(value)
		attrs[name] = encoded
	}
	queryKind := ""
	switch {
	case hasScheme && defaultForgeHosts[scheme] != "":
		segments := nonEmpty(strings.Split(rest, "/"))
		if len(segments) < 2 || strings.HasPrefix(rest, "//") || strings.Contains(rest, "%") {
			return inputModel{}, false
		}
		put("type", scheme)
		put("owner", segments[0])
		put("repo", segments[1])
		switch {
		case len(segments) == 3 && revRe.MatchString(segments[2]):
			put("rev", segments[2])
		case len(segments) == 3 && anyCaseRevRe.MatchString(segments[2]):
			// revRegex in url-parts.hh accepts either case, so Nix reads this as a revision.
			return inputModel{}, false
		case len(segments) >= 3:
			put("ref", strings.Join(segments[2:], "/"))
		}
		queryKind = typeGitHub
	case hasScheme && scheme == "path":
		if !strings.HasPrefix(rest, "/") || strings.HasPrefix(rest, "//") || strings.Contains(rest, "%") {
			return inputModel{}, false
		}
		put("type", typePath)
		put("path", rest)
		queryKind = typePath
	case hasScheme && (scheme == typeGit || strings.HasPrefix(scheme, "git+")):
		put("type", typeGit)
		put("url", strings.TrimPrefix(body, "git+"))
		queryKind = typeGit
	case !locked && (!hasScheme || scheme == "flake"):
		if !hasScheme {
			rest = body
		}
		// IndirectInputScheme::inputFromURL reads `<id>/<ref or rev>` and `<id>/<ref>/<rev>`.
		// Only `<id>` and `<id>/<ref or rev>` with no empty segment are modeled.
		id, second, hasSecond := strings.Cut(rest, "/")
		if rawQuery != "" || strings.Contains(reference, "?") ||
			(hasSecond && (second == "" || strings.Contains(second, "/"))) {
			return inputModel{}, false
		}
		put("type", typeIndirect)
		put("id", id)
		switch {
		case !hasSecond:
		case revRe.MatchString(second):
			put("rev", second)
		case anyCaseRevRe.MatchString(second):
			return inputModel{}, false
		default:
			put("ref", second)
		}
	default:
		return inputModel{}, false
	}
	if queryKind != "" && !addQuery(attrs, rawQuery, flakeURLQuery[queryKind]) {
		return inputModel{}, false
	}
	if _, repeated := attrs["rev"]; repeated && queryKind == typeGitHub {
		if _, ref := attrs["ref"]; ref {
			return inputModel{}, false
		}
	}
	return modelInput(attrs, locked)
}

// addQuery adds a flake reference's query parameters to its attributes, each name and value
// percent-decoded as decodeQuery in src/libutil/url.cc decodes them, with `+` kept as `+`. A
// parameter outside rules, one with no `=`, which Nix ignores, one given twice, one that names an
// attribute the path already set, and a boolean other than 0 or 1, which is how Nix writes one in
// a URL, are unmodeled.
func addQuery(attrs map[string]json.RawMessage, rawQuery string, rules map[string]attrRule) bool {
	for _, param := range strings.Split(rawQuery, "&") {
		if param == "" {
			continue
		}
		rawName, rawValue, hasValue := strings.Cut(param, "=")
		name, nameErr := url.PathUnescape(rawName)
		value, valueErr := url.PathUnescape(rawValue)
		if !hasValue || nameErr != nil || valueErr != nil {
			return false
		}
		rule, allowed := rules[name]
		if _, set := attrs[name]; !allowed || set {
			return false
		}
		switch rule {
		case attrString:
			encoded, _ := json.Marshal(value)
			attrs[name] = encoded
		case attrInteger:
			if !integerRe.MatchString(value) {
				return false
			}
			attrs[name] = json.RawMessage(value)
		case attrBool:
			switch value {
			case "1":
				attrs[name] = json.RawMessage("true")
			case "0":
				attrs[name] = json.RawMessage("false")
			default:
				return false
			}
		}
	}
	return true
}

// urlChars reports whether a reference or URL has only the characters RFC 3986 allows in a URL
// with no fragment, each `%` followed by two hexadecimal digits, which boost::urls, the parser
// parseURL in src/libutil/url.cc uses, requires. A space or `"` in a query, which parseURL lets
// through when it is lenient, is outside this form too.
func urlChars(reference string) bool {
	return urlCharsWith(reference, "")
}

// urlCharsWith reports whether text has only the characters urlChars allows and those in extra.
func urlCharsWith(text, extra string) bool {
	for index := 0; index < len(text); index++ {
		char := text[index]
		switch {
		case char >= 'a' && char <= 'z', char >= 'A' && char <= 'Z', char >= '0' && char <= '9':
		case strings.IndexByte("-._~!$&'()*+,;=:@/?", char) >= 0, strings.IndexByte(extra, char) >= 0:
		case char == '%':
			if index+2 >= len(text) || !isHex(text[index+1]) || !isHex(text[index+2]) {
				return false
			}
			index += 2
		default:
			return false
		}
	}
	return true
}

// fragmentChars reports whether text is made of characters a lenient parseURL accepts in a URL
// fragment: those urlChars allows, plus a space, `"` and `^`, which extraAllowedCharsInFragment in
// src/libutil/url.cc lets through.
func fragmentChars(text string) bool {
	return urlCharsWith(text, " \"^")
}

// isHex reports whether char is a hexadecimal digit.
func isHex(char byte) bool {
	return char >= '0' && char <= '9' || char >= 'a' && char <= 'f' || char >= 'A' && char <= 'F'
}

// nonEmpty returns the segments that are not empty, as pathSegments(skipEmpty) does in
// GitArchiveInputScheme::inputFromURL.
func nonEmpty(segments []string) []string {
	kept := segments[:0:0]
	for _, segment := range segments {
		if segment != "" {
			kept = append(kept, segment)
		}
	}
	return kept
}
