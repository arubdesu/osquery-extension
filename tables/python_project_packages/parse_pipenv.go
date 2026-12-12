package python_project_packages

import (
	"bytes"
	"encoding/json"
	"errors"
	"strings"
)

// Pipfile.lock is JSON that pipenv writes and reads with `Lockfile.load` (pipenv/utils/lockfile.py
// at v2026.12.6), which opens it as `utf-8-sig` and decodes it with Python's json module. pipenv
// writes `_meta.pipfile-spec` 6 from v7.6.0 (`PIPFILE_SPEC_CURRENT` in the plette it vendors) and
// does not check the value when it reads the file. This table reads 6 only, because 2 to 5, which
// pipenv 6 and early 7 releases wrote, are formats it has not seen.

// pipenvSpec is the one pipfile-spec this table reads.
const pipenvSpec = "6"

// The categories pipenv names for the Pipfile's packages and dev-packages. Any other top-level key
// but pipenvMeta is a custom category.
const (
	pipenvMeta       = "_meta"
	pipenvDefault    = "default"
	pipenvDevelop    = "develop"
	pipenvVersionPin = "=="
)

// maxJSONDepth bounds the objects and arrays Pipfile.lock nests, checked before it is decoded.
// pipenv nests four deep.
const maxJSONDepth = 128

// utf8BOM is the byte order mark a `utf-8-sig` reader removes.
var utf8BOM = []byte{0xEF, 0xBB, 0xBF}

// pipenvEntry is one package of one category, read before any value is checked.
type pipenvEntry struct {
	name     string
	category string
	fields   map[string]json.RawMessage
}

// parsePipenv parses a Pipfile.lock. A file that is not JSON, or that pipenv fails to read, is
// malformed, and one whose pipfile-spec is not 6 is unsupported.
func parsePipenv(data []byte) parseResult {
	data = bytes.TrimPrefix(data, utf8BOM)
	if refused, bad := malformedJSON(data); bad {
		return refused
	}
	decoder := json.NewDecoder(bytes.NewReader(data))
	malformed := parseResult{Malformed: true}
	if token, err := decoder.Token(); err != nil || token != json.Delim('{') {
		return malformed
	}
	var meta json.RawMessage
	var budget recordBudget
	// Python's json keeps the last value of a repeated key, so a repeated category replaces the
	// entries read for it, and a repeated package name replaces the earlier entry.
	categories := map[string][]pipenvEntry{}
	var order []string
	for decoder.More() {
		token, err := decoder.Token()
		if err != nil {
			return malformed
		}
		key, _ := token.(string)
		if key == pipenvMeta {
			meta = nil
			if decoder.Decode(&meta) != nil {
				return malformed
			}
			continue
		}
		entries, ok := readPipenvCategory(decoder, key, &budget)
		if !ok {
			return malformed
		}
		if _, seen := categories[key]; !seen {
			order = append(order, key)
		}
		categories[key] = entries
	}
	sources, supported, ok := readPipenvMeta(meta)
	switch {
	case !ok:
		return malformed
	case !supported:
		return parseResult{Unsupported: true}
	}
	gathered := newCollector(pipenvSpec)
	for _, category := range order {
		for _, entry := range categories[category] {
			listPipenvEntry(gathered, entry, sources)
		}
	}
	budget.mark(&gathered.result)
	return gathered.finish()
}

// readPipenvCategory reads one category's packages, keyed by name, and reports whether pipenv
// reads it: an object, or null, which pipenv reads as empty. Past the record budget the rest are
// read past and not kept.
func readPipenvCategory(decoder *json.Decoder, category string,
	budget *recordBudget) ([]pipenvEntry, bool) {
	token, err := decoder.Token()
	if err != nil {
		return nil, false
	}
	if token == nil {
		return nil, true
	}
	if token != json.Delim('{') {
		return nil, false
	}
	var entries []pipenvEntry
	byName := map[string]int{}
	for decoder.More() {
		token, err := decoder.Token()
		if err != nil {
			return nil, false
		}
		name, _ := token.(string)
		if !budget.record() {
			var discard json.RawMessage
			if decoder.Decode(&discard) != nil {
				return nil, false
			}
			continue
		}
		entry := pipenvEntry{name: name, category: category}
		// An entry that is not an object keeps nil fields and is counted when it is listed.
		var raw json.RawMessage
		if decoder.Decode(&raw) != nil {
			return nil, false
		}
		if json.Unmarshal(raw, &entry.fields) != nil {
			entry.fields = nil
		}
		if index, seen := byName[name]; seen {
			entries[index] = entry
			continue
		}
		byName[name] = len(entries)
		entries = append(entries, entry)
	}
	_, err = decoder.Token()
	return entries, err == nil
}

// readPipenvMeta reads `_meta`: whether its pipfile-spec is the one this table reads, and the URL
// of each named source. A `_meta` that is not an object, or sources that are not objects with a
// string `url`, make pipenv fail as it expands each source's URL, so the file is malformed.
func readPipenvMeta(raw json.RawMessage) (map[string]string, bool, bool) {
	if raw == nil || jsonNull(raw) {
		return nil, false, true
	}
	var meta map[string]json.RawMessage
	if json.Unmarshal(raw, &meta) != nil {
		return nil, false, false
	}
	sources := map[string]string{}
	if listed, present := meta["sources"]; present && !jsonNull(listed) {
		var items []map[string]json.RawMessage
		if json.Unmarshal(listed, &items) != nil {
			return nil, false, false
		}
		for _, item := range items {
			var location, name string
			if json.Unmarshal(item["url"], &location) != nil {
				return nil, false, false
			}
			if json.Unmarshal(item["name"], &name) == nil {
				if _, seen := sources[name]; !seen {
					sources[name] = location
				}
			}
		}
	}
	return sources, string(bytes.TrimSpace(meta["pipfile-spec"])) == pipenvSpec, true
}

// listPipenvEntry checks one package and lists it. A package with no version, such as a git, file
// or path dependency, is skipped without a count. A version that is not pipenv's `==` pin, or a
// field of a type pipenv does not write, drops the entry.
func listPipenvEntry(gathered *collector, entry pipenvEntry, sources map[string]string) {
	if entry.fields == nil {
		gathered.drop()
		return
	}
	text := func(key string) (string, bool) {
		value, present := entry.fields[key]
		if !present || jsonNull(value) {
			return "", true
		}
		var decoded string
		return decoded, json.Unmarshal(value, &decoded) == nil
	}
	pin, versionOK := text("version")
	git, gitOK := text("git")
	reference, referenceOK := text("ref")
	file, fileOK := text("file")
	localPath, pathOK := text("path")
	index, indexOK := text("index")
	var hashes []string
	hashesOK := true
	if value, present := entry.fields["hashes"]; present && !jsonNull(value) {
		hashesOK = json.Unmarshal(value, &hashes) == nil
	}
	if !versionOK || !gitOK || !referenceOK || !fileOK || !pathOK || !indexOK || !hashesOK {
		gathered.drop()
		return
	}
	if pin == "" {
		return
	}
	version, pinned := strings.CutPrefix(pin, pipenvVersionPin)
	if !pinned {
		gathered.drop()
		return
	}
	found := candidate{name: entry.name, version: version, hashes: hashes,
		groups: []string{entry.category}}
	switch entry.category {
	case pipenvDefault:
		found.dependencyType = dependencyTypeProd
	case pipenvDevelop:
		found.dependencyType = dependencyTypeDev
	}
	switch {
	case git != "":
		found.location, found.locationOK = remoteLocation(git, nil)
		found.location.Kind = kindGit
		found.locationOK = found.locationOK && credentialFree(reference)
		found.identity = git + "#" + reference
	case file != "" && strings.Contains(file, "://"):
		found.location, found.locationOK = remoteLocation(file, nil)
		found.identity = file
	case file != "" || localPath != "":
		found.location, found.locationOK = localLocation(file + localPath)
		found.identity = file + localPath
	default:
		found.location, found.locationOK = resolution{Kind: kindRemote}, true
		if location, named := sources[index]; named && index != "" {
			found.location, found.locationOK = remoteLocation(location, nil)
			found.location.Kind = kindRemote
		}
	}
	gathered.add(found)
}

// malformedJSON returns a malformed result for a document nested deeper than maxJSONDepth or that
// is not valid JSON, with the line of the first syntax error, and reports whether it did. Both
// checks are linear passes that keep nothing, so a file is refused before any of it is decoded.
func malformedJSON(data []byte) (parseResult, bool) {
	if jsonTooDeep(data) {
		return parseResult{Malformed: true}, true
	}
	if json.Valid(data) {
		return parseResult{}, false
	}
	result := parseResult{Malformed: true}
	var syntaxErr *json.SyntaxError
	if errors.As(json.Unmarshal(data, new(any)), &syntaxErr) {
		// Offset is the number of bytes read when the error was found, so the offending byte, or
		// the last byte of a file cut short, is the one before it.
		offset := min(max(syntaxErr.Offset-1, 0), int64(len(data)))
		result.ErrorLine = 1 + bytes.Count(data[:offset], []byte("\n"))
	}
	return result, true
}

// jsonTooDeep reports whether a JSON document nests objects and arrays deeper than maxJSONDepth,
// skipping brackets inside strings.
func jsonTooDeep(data []byte) bool {
	depth, inString, escaped := 0, false, false
	for _, char := range data {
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
		case char == '"':
			inString = true
		case char == '{' || char == '[':
			depth++
			if depth > maxJSONDepth {
				return true
			}
		case char == '}' || char == ']':
			if depth > 0 {
				depth--
			}
		}
	}
	return false
}

// jsonNull reports whether a raw JSON value is absent or null.
func jsonNull(value []byte) bool {
	return value == nil || bytes.Equal(bytes.TrimSpace(value), []byte("null"))
}
