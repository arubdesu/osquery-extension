package nix_packages

import (
	"encoding/json"
	"net/url"
	"path"
	"strconv"
	"strings"
)

// The manifest.json reader follows the ProfileManifest constructor in src/nix/profile.cc at Nix
// 2.36.1:
//
//   - The file is parsed with nlohmann::json and `version` read with json.value("version", 0), as
//     a lock file's is, and only 1, 2 and 3 are read. Version 1 names the locked flake reference
//     `uri` and the original `originalUri`, and 2 and 3 name them `url` and `originalUrl`.
//   - `elements` is iterated with items() whatever the version: an object gives each element its
//     key as its name, which version 3 writes, and an array, which 1 and 2 write, does not. Absent
//     or null, it has no elements, and any other value is one element that is not an object.
//   - Each element's `storePaths` is iterated with a range-for loop, so a list, an object's
//     values or a single string, each a string parseStorePath must accept, and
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
	top, isObject := jsonObject(data)
	if !isObject {
		return manifestResult{Malformed: true}
	}
	kind, version := versionForm(top["version"], 0)
	switch kind {
	case versionMalformed:
		return manifestResult{Malformed: true}
	case versionUnmodeled:
		return manifestResult{VersionUnmodeled: true}
	}
	if version < 1 || version > 3 {
		return manifestResult{Unsupported: true}
	}
	urlKey, originalKey := "url", "originalUrl"
	if version == 1 {
		urlKey, originalKey = "uri", "originalUri"
	}
	elements, elementsForm := manifestElements(top["elements"])
	if elementsForm == formMalformed {
		return manifestResult{Malformed: true}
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

// manifestElements reads `elements` as the ProfileManifest constructor iterates it, with items():
// an object's members sorted by key, each keyed by its name, an array's members, and any other
// value as one element, which is not an object, so Nix refuses it. It keeps one element past
// maxEntriesPerFile, which marks the manifest short, and stops, as no element past the cap is read.
func manifestElements(raw json.RawMessage) ([]manifestElement, form) {
	keyed := len(raw) > 0 && raw[0] == '{'
	var elements []manifestElement
	decoded := eachJSONItem(raw, func(_ int, key string, value json.RawMessage) bool {
		element := manifestElement{raw: value, keyed: keyed}
		if keyed {
			element.name = key
		}
		elements = append(elements, element)
		return len(elements) <= maxEntriesPerFile
	})
	if !decoded {
		return nil, formMalformed
	}
	return elements, formModeled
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
	fields, isObject := jsonObject(element.raw)
	if !isObject {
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
	// wraps, or `-0`, is not the value Nix keeps, so it is left out and counted. An element with no
	// `priority` keeps ProfileElement's default, defaultPriority, which is 5.
	base.Priority = "5"
	if raw, present := fields["priority"]; present {
		base.Priority = ""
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
			return elementRead{}, formMalformed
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

// elementStorePaths reads `storePaths` and returns each path's base name. The constructor
// iterates it with a range-for loop, which eachJSONItem follows: a list's members, an object's values
// sorted by key, nothing for null or absent, and any other value as one member. Each member is a
// string in the form storeDir/<base>. parseStorePath in src/libstore/store-dir-config.cc refuses a
// member that is not a string, which get<std::string> refuses, is empty or relative, which
// canonPath refuses, or whose canonical form's last component is not a store path name, whatever
// the store directory. A member whose canonical form is storeDir/<base> but which is written
// another way, such as with `.`, `..` or a doubled separator, is returned as an empty base, which
// no row lists, so the path is counted. canonPath cleans a path without reading links, as
// path.Clean does. A member whose canonical form is a store path name in a directory inside
// storeDir, such as a path in a store path, is refused, since its parent is not the store directory
// of the Nix that wrote the manifest into storeDir. One in a directory outside storeDir is in
// another store, and unmodeled.
func elementStorePaths(raw json.RawMessage, storeDir string) ([]string, form) {
	// ProfileElement::storePaths is a StorePathSet, so a path listed twice is one path.
	var bases []string
	seen := map[string]bool{}
	pathsForm := formModeled
	decoded := eachJSONItem(raw, func(_ int, _ string, member json.RawMessage) bool {
		storePath, isString := jsonString(member)
		if !isString || !strings.HasPrefix(storePath, "/") {
			pathsForm = formMalformed
			return false
		}
		canonical := path.Clean(storePath)
		base := path.Base(canonical)
		switch {
		case !validStoreBase(base), strings.HasPrefix(path.Dir(canonical), storeDir+"/"):
			pathsForm = formMalformed
			return false
		case path.Dir(canonical) != storeDir:
			pathsForm = formUnmodeled
			return false
		case storePath != storeDir+"/"+base:
			bases = append(bases, "")
			return true
		}
		if !seen[base] {
			seen[base] = true
			bases = append(bases, base)
		}
		return true
	})
	if !decoded {
		return nil, formMalformed
	}
	if pathsForm != formModeled {
		return nil, pathsForm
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
// the parse fails. The lenient parsing looks for the first `?`, percent-encodes a space and `"`
// in the query from there to the next `#`, and a space, `"` and `^` in the fragment after that
// `#`, and boost::urls then parses the result, whose fragment rule allows the characters RFC 3986
// allows in a fragment plus `#`.
//
// Text with a character outside those, a space, `"`, `^` and `#`, such as `<`, `>`, `[`, `\`,
// `]`, a backquote, `{`, `|`, `}`, a control character or a byte outside ASCII, or with a `%` not
// followed by two hexadecimal digits, is refused wherever the first `?` is, since the lenient
// parsing encodes none of them. With no `?` in the attrPath or outputs, all of them is fragment
// text, whether or not the original has a query, so any other text is accepted. An attrPath with a
// `?`, null or absent outputs, no space, `"`, `^` or `#` before its first `?`, and no `^` or `#`
// after it, is accepted whether or not the original has a query. Any other name with a `?` is not
// established either way, since whether a `^` after the `?` is encoded depends on whether the
// original as Nix writes it again has a query. An element with no locked reference is named
// without parseURL.
func nameFragmentForm(fields map[string]json.RawMessage, urlKey string) nameForm {
	if lockedURL, _ := jsonString(fields[urlKey]); lockedURL == "" {
		return nameAccepted
	}
	attrPath, _ := jsonString(fields["attrPath"])
	raw := fields["outputs"]
	// Each piece of `<attrPath>^<outputs>` is checked on its own, which gives the result checking
	// the joined text would, since a `^` is allowed and is not a hexadecimal digit, so the name
	// is never built, and the outputs are walked as slices of the document, so an element with
	// many outputs costs time linear in its size and no copy of them.
	question, refused := false, false
	check := func(piece string) {
		question = question || strings.Contains(piece, "?")
		refused = refused || !urlCharsWith(piece, " \"^#")
	}
	check(attrPath)
	if len(raw) > 0 && raw[0] == '[' {
		eachJSONItem(raw, func(_ int, _ string, member json.RawMessage) bool {
			output, _ := jsonString(member)
			check(output)
			return true
		})
	}
	beforeQuery, afterQuery, hasQuery := strings.Cut(attrPath, "?")
	switch {
	case refused:
		return nameRefused
	case !question:
		return nameAccepted
	case hasQuery && (len(raw) == 0 || isNull(raw)) && !strings.ContainsAny(beforeQuery, " \"^#") &&
		!strings.ContainsAny(afterQuery, "^#"):
		return nameAccepted
	}
	return nameUnsure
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
	if raw[0] != '[' {
		return formMalformed
	}
	members, allStrings := 0, true
	eachJSONItem(raw, func(_ int, _ string, member json.RawMessage) bool {
		members++
		_, allStrings = jsonString(member)
		return allStrings
	})
	switch {
	case !allStrings:
		return formMalformed
	case members == 0:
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
		owner, repo, ref, segments, fits := forgePath(rest)
		if !fits || segments < 2 || strings.HasPrefix(rest, "//") || strings.Contains(rest, "%") {
			return inputModel{}, false
		}
		put("type", scheme)
		put("owner", owner)
		put("repo", repo)
		switch {
		case segments == 3 && revRe.MatchString(ref):
			put("rev", ref)
		case segments == 3 && anyCaseRevRe.MatchString(ref):
			// revRegex in url-parts.hh accepts either case, so Nix reads this as a revision.
			return inputModel{}, false
		case segments >= 3:
			put("ref", ref)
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
		// parseLocation drops the one `git+` Nix drops, so a second one stays and is not modeled.
		put("url", body)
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
	// ProfileManifest only parses its locked reference and never asks isLocked, so one with no
	// revision, as `nix profile add` writes for a git tree with uncommitted changes, is read.
	return modelInput(attrs, false)
}

// addQuery adds a flake reference's query parameters to its attributes, each name and value
// percent-decoded as decodeQuery in src/libutil/url.cc decodes them, with `+` kept as `+`. A
// parameter outside rules, one with no `=`, which Nix ignores, one given twice, one that names an
// attribute the path already set, and a boolean other than 0 or 1, which is how Nix writes one in
// a URL, are unmodeled.
func addQuery(attrs map[string]json.RawMessage, rawQuery string, rules map[string]attrRule) bool {
	for remaining := rawQuery; remaining != ""; {
		param, after, _ := strings.Cut(remaining, "&")
		remaining = after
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

// isHex reports whether char is a hexadecimal digit.
func isHex(char byte) bool {
	return char >= '0' && char <= '9' || char >= 'a' && char <= 'f' || char >= 'A' && char <= 'F'
}

// forgePath reads the path of a `github:`, `gitlab:` or `sourcehut:` reference as
// GitArchiveInputScheme::inputFromURL in src/libfetchers/github.cc does, with empty segments
// skipped as pathSegments(skipEmpty) skips them: the first two segments are the owner and the
// repository, and the others, joined by `/`, the ref or revision. It returns the number of
// segments. The path is read in place, so a path of many segments allocates only the ref, and a
// ref longer than refForm accepts stops the read with fits false, as modelInput refuses that ref.
func forgePath(rest string) (owner, repo, ref string, segments int, fits bool) {
	var built strings.Builder
	for remaining := rest; remaining != ""; {
		segment, after, _ := strings.Cut(remaining, "/")
		remaining = after
		if segment == "" {
			continue
		}
		segments++
		switch segments {
		case 1:
			owner = segment
		case 2:
			repo = segment
		default:
			separator := ""
			if segments > 3 {
				separator = "/"
			}
			if built.Len()+len(separator)+len(segment) > maxRefLen {
				return "", "", "", segments, false
			}
			built.WriteString(separator)
			built.WriteString(segment)
		}
	}
	return owner, repo, built.String(), segments, true
}
