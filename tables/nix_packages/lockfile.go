package nix_packages

import (
	"bytes"
	"encoding/json"
	"errors"
	"math"
	"net/url"
	"slices"
	"sort"
	"strconv"
	"strings"

	"github.com/macadmins/osquery-extension/pkg/jsonscan"
	"github.com/macadmins/osquery-extension/pkg/valuecheck"
)

// The flake.lock reader follows LockFile::LockFile in src/libflake/lockfile.cc at Nix 2.36.1:
//
//   - The file is parsed with nlohmann::json, and `version` is read with json.value("version", 0),
//     so a file that is not an object, or whose version is a string, null, an array or an object,
//     is refused, a missing version is 0, and only 5 to 7 are read. Version 7 is the only one
//     LockFile::toJSON writes and the only one this table lists. A version written with a fraction
//     or an exponent is truncated toward zero, as get<int> does. 5 and 6, and a version written as
//     a boolean, an integer outside 32 bits or a double whose truncation is outside 32 bits, are
//     counted and list nothing.
//   - `root` names the root node and must be a string. The root node's `inputs` are followed, and
//     each input's node is read, and its own inputs followed, the first time a string reference
//     reaches it. A node only `follows` arrays name, or that no input reaches, is never read.
//   - An input that is a string names a node, which must exist and must not be the root. One that
//     is an array is a follows path, whose elements must be strings. Anything else is refused.
//     `inputs` is iterated by items(), so an array gives inputs named by index, and a string one
//     input with an empty name.
//   - A node Nix reads must have `locked` and `original` objects whose attributes are numbers,
//     strings or booleans, with `type`, `ref` and `dir` strings and `revCount` and
//     `lastModified` numbers when present, `flake` when present must be a boolean, and `parent`
//     when present, null included, an array of strings. An `info` with attributes has them laid
//     over `locked` whatever the version, so a node with one is withheld and counted, and one
//     whose attributes jsonToAttrs refuses is a file Nix refuses. An `info` that is null, {} or
//     [] lays nothing, and the node is read as one without it.
//
// What each input's attributes must be is decided by the fetcher its `type` names, in
// src/libfetchers. This table models a subset of each fetcher's attributes and values, checked
// against that fetcher's allowedAttrs, inputFromAttrs and isLocked, and withholds and counts an
// input outside it, whose acceptance by Nix it does not establish.

// lockResult is what one flake.lock yielded.
type lockResult struct {
	Entries []nixEntry
	// Malformed is a file Nix refuses, Unsupported one whose version Nix refuses, VersionUnmodeled
	// one whose version Nix reads and this table does not, and Unmodeled one whose JSON this table
	// does not read as nlohmann::json would. Each lists nothing.
	Malformed, Unsupported, VersionUnmodeled, Unmodeled bool
	// ErrorLine is the line of the first JSON syntax error, when one is known.
	ErrorLine int
	// Unchecked counts the inputs outside the modeled subset, which are not listed.
	Unchecked int
	// Dropped counts inputs whose name cannot be reported, which are not listed.
	Dropped int
	// DroppedValues counts values left out of a listed input: a host, a repository, a ref or an
	// input path that fails its check.
	DroppedValues int
	// Truncated is set when the file has more inputs than maxEntriesPerFile.
	Truncated bool
}

// lockNodeRef is one input of a node that names a node. A follows input is checked and not kept,
// since the walk does not follow it.
type lockNodeRef struct {
	name string
	node string
}

// parseLock reads one flake.lock.
func parseLock(data []byte) lockResult {
	data = beforeNUL(skipBOM(data))
	switch classifyJSON(data) {
	case jsonUnmodeled:
		return lockResult{Unmodeled: true}
	case jsonMalformed:
		return lockResult{Malformed: true, ErrorLine: syntaxErrorLine(data)}
	}
	top, isObject := jsonObject(data)
	if !isObject {
		return lockResult{Malformed: true}
	}
	switch kind, number := versionForm(top["version"], 7); kind {
	case versionMalformed:
		return lockResult{Malformed: true}
	case versionUnmodeled:
		return lockResult{VersionUnmodeled: true}
	case versionOther:
		if number >= 5 && number <= 7 {
			return lockResult{VersionUnmodeled: true}
		}
		return lockResult{Unsupported: true}
	}
	rootKey, isString := jsonString(top["root"])
	if !isString {
		return lockResult{Malformed: true}
	}
	var nodes map[string]json.RawMessage
	if raw := top["nodes"]; len(raw) > 0 && !isNull(raw) {
		var isObject bool
		if nodes, isObject = jsonObject(raw); !isObject {
			return lockResult{Malformed: true}
		}
	}
	return walkLock(rootKey, nodes)
}

// walkLock reads the nodes the root reaches, breadth first and in input name order, so each node
// is read, and its inputs followed, from the shortest path that reaches it. Node::inputs has an
// edge for each input, and getAllInputs lists each, so an input naming a node an earlier input
// reached is listed too, under its own name and path, from the node read the first time.
func walkLock(rootKey string, nodes map[string]json.RawMessage) lockResult {
	result := lockResult{}
	rootInputs, rootForm := nodeInputs(nodes[rootKey])
	if rootForm == formMalformed {
		return lockResult{Malformed: true}
	}
	// Each queued node keeps the index of the node that reached it and its own input name, not a
	// copy of its whole path, so a long chain costs memory linear in its length. pathLen is the
	// length of the joined path, held at maxAttrPathLen+1 once it is longer, and a path is built
	// only for a node whose path fits.
	type pending struct {
		key, name string
		parent    int
		pathLen   int
		direct    bool
		// revisit marks an edge to a node an earlier edge queued, whose inputs are not followed.
		revisit bool
	}
	// readNode is what the first read of a node gave, which a later edge to it reuses.
	type readNode struct {
		entry         nixEntry
		form          form
		droppedValues int
	}
	// The queue has at most one item for each edge up to the cap and one for each node past it.
	queue := make([]pending, 0, maxEntriesPerFile+len(nodes))
	queued := map[string]bool{}
	// read has the first read of each node an edge up to the cap reached, and a node first read
	// past the cap, whose read no row reuses, keeps only its key in queued.
	read := map[string]readNode{}
	enqueue := func(refs []lockNodeRef, parent int, direct bool) bool {
		parentLen := -1
		if parent >= 0 {
			parentLen = queue[parent].pathLen
		}
		for _, ref := range refs {
			if ref.node == rootKey {
				return false
			}
			if _, exists := nodes[ref.node]; !exists {
				return false
			}
			revisit := queued[ref.node]
			queued[ref.node] = true
			// An edge past the cap to a node already queued gives no row and no read, so it is
			// checked and not queued, and the queue past the cap has one item for each node.
			if revisit && len(queue) >= maxEntriesPerFile {
				result.Truncated = true
				continue
			}
			pathLen := min(parentLen+1+len(ref.name), maxAttrPathLen+1)
			queue = append(queue, pending{key: ref.node, name: ref.name, parent: parent,
				pathLen: pathLen, direct: direct, revisit: revisit})
		}
		return true
	}
	// pathOf reuses one buffer for each row's path, which no row keeps, so rows deep in a chain
	// cost one buffer rather than one each.
	var pathBuffer []string
	pathOf := func(index int) []string {
		pathBuffer = pathBuffer[:0]
		for ; index >= 0; index = queue[index].parent {
			pathBuffer = append(pathBuffer, queue[index].name)
		}
		slices.Reverse(pathBuffer)
		return pathBuffer
	}
	scratch := &lockScratch{}
	if !enqueue(rootInputs, -1, true) {
		return lockResult{Malformed: true}
	}
	// Past maxEntriesPerFile no row is built, but every node the root reaches is still read, as
	// LockFile's constructor reads them, so a node Nix refuses refuses the file. Each node is read
	// once and the queue has one item for each input up to the cap and one for each node past it,
	// so the walk stays linear in the file.
	for index := 0; index < len(queue); index++ {
		pastCap := index >= maxEntriesPerFile
		if pastCap {
			result.Truncated = true
		}
		item := queue[index]
		known, wasRead := read[item.key]
		if !item.revisit || !wasRead {
			node, form := readLockNode(nodes[item.key], scratch, !pastCap)
			if form == formMalformed {
				return lockResult{Malformed: true}
			}
			if !enqueue(node.inputs, index, false) {
				return lockResult{Malformed: true}
			}
			if pastCap {
				continue
			}
			known = readNode{entry: node.entry, form: form, droppedValues: node.droppedValues}
			read[item.key] = known
		}
		if pastCap {
			continue
		}
		form := known.form
		if form == formUnmodeled {
			result.Unchecked++
		}
		if form != formModeled {
			continue
		}
		name := item.name
		if !inputNameRe.MatchString(name) || !valuecheck.CredentialFree(name) {
			result.Dropped++
			continue
		}
		entry := known.entry
		entry.Name, entry.Source, entry.FormatVersion = name, sourceLockfile, "7"
		entry.Relationship = relationshipIndirect
		if item.direct {
			entry.Relationship = relationshipDirect
		}
		attrPath, fits := "", item.pathLen <= maxAttrPathLen
		var path []string
		if fits {
			path = pathOf(index)
			attrPath = strings.Join(path, "/")
		}
		if fits && validInputPath(path, attrPath) {
			entry.AttrPath = attrPath
		} else {
			result.DroppedValues++
		}
		result.DroppedValues += known.droppedValues
		result.Entries = append(result.Entries, entry)
	}
	return result
}

// validInputPath reports whether an input's path from the root can be reported: each name one
// inputNameRe matches.
func validInputPath(path []string, joined string) bool {
	if len(joined) > maxAttrPathLen || !valuecheck.CredentialFree(joined) {
		return false
	}
	for _, name := range path {
		if !inputNameRe.MatchString(name) {
			return false
		}
	}
	return true
}

// form is how a part of a file stands against the tool's reader.
type form int

const (
	formModeled form = iota
	formMalformed
	formUnmodeled
)

// nodeInputs reads a node's `inputs`. A node that is absent or not an object has none, as
// json.find returns end() on a value that is not an object.
func nodeInputs(raw json.RawMessage) ([]lockNodeRef, form) {
	if len(raw) == 0 || raw[0] != '{' {
		return nil, formModeled
	}
	node, isObject := readNodeFields(raw)
	if !isObject {
		return nil, formMalformed
	}
	return parseInputs(node.inputs)
}

// nodeFields are the members of a node LockFile::LockFile and LockedNode::LockedNode read, each a
// slice of the document and empty when absent, with a repeated key's last value.
type nodeFields struct {
	inputs, locked, original, info, flake, parent json.RawMessage
}

// readNodeFields reads the members of raw, a node, that the reader uses, and reports false for
// anything other than an object. It builds no map and keeps no other member, and decodes only a
// key with an escape, so a node costs no allocation of its own.
func readNodeFields(raw json.RawMessage) (nodeFields, bool) {
	raw = bytes.TrimSpace(raw)
	if !isJSONObject(raw) {
		return nodeFields{}, false
	}
	fields := nodeFields{}
	eachObjectMember(raw, func(key, value json.RawMessage) {
		name := key[1 : len(key)-1]
		if bytes.IndexByte(name, '\\') >= 0 {
			decoded, _ := jsonString(key)
			name = []byte(decoded)
		}
		switch string(name) {
		case "inputs":
			fields.inputs = value
		case "locked":
			fields.locked = value
		case "original":
			fields.original = value
		case "info":
			fields.info = value
		case "flake":
			fields.flake = value
		case "parent":
			fields.parent = value
		}
	})
	return fields, true
}

// parseInputs reads `inputs` as getInputs in LockFile::LockFile iterates it, with items(): an
// object's members by name, an array's members named by index, nothing for null, and any other
// value as one input with an empty name, which Nix reads when it is a string. The inputs are
// sorted by name, as Node::inputs, a std::map, orders them. Each value must be a string naming a
// node or an array of strings, a follows path, and Nix refuses any other. Only the inputs that
// name a node are returned.
func parseInputs(raw json.RawMessage) ([]lockNodeRef, form) {
	if len(raw) == 0 {
		return nil, formModeled
	}
	refs := make([]lockNodeRef, 0, jsonItemCount(raw))
	array := len(bytes.TrimSpace(raw)) > 0 && bytes.TrimSpace(raw)[0] == '['
	refused := false
	decoded := eachJSONItem(raw, func(index int, key string, value json.RawMessage) bool {
		if array {
			key = strconv.Itoa(index)
		}
		if node, isString := jsonString(value); isString {
			refs = append(refs, lockNodeRef{name: key, node: node})
			return true
		}
		if value[0] != '[' || !eachJSONItem(value, func(_ int, _ string, element json.RawMessage) bool {
			_, isString := jsonString(element)
			refused = refused || !isString
			return isString
		}) || refused {
			refused = true
			return false
		}
		return true
	})
	if !decoded || refused {
		return nil, formMalformed
	}
	if array {
		sort.Slice(refs, func(left, right int) bool { return refs[left].name < refs[right].name })
	}
	return refs, formModeled
}

// lockNode is what one locked node yielded.
type lockNode struct {
	entry         nixEntry
	inputs        []lockNodeRef
	droppedValues int
}

// lockScratch has the maps a node's `original`, `locked` and effective locked attributes are read
// into, emptied and reused from one node to the next, so a file of many small nodes allocates
// them once. A node's maps are read only during the readLockNode call that fills them, and no row
// keeps one.
type lockScratch struct {
	original, locked, effective map[string]json.RawMessage
}

// scratchMapLimit is the most members a scratch map keeps for the next node. One that grew past
// it, or was made for more members than it, is replaced rather than emptied, as emptying costs
// its whole capacity on every later node.
const scratchMapLimit = 32

// emptied returns attrs emptied to read count members into, or a new map sized for them when
// attrs is nil or either is past scratchMapLimit.
func emptied(attrs map[string]json.RawMessage, count int) map[string]json.RawMessage {
	if attrs == nil || len(attrs) > scratchMapLimit || count > scratchMapLimit {
		return make(map[string]json.RawMessage, count)
	}
	clear(attrs)
	return attrs
}

// readLockNode reads one node a string reference reached: LockedNode::LockedNode, then its inputs.
// A node past maxEntriesPerFile, listed false, gets only the checks that make Nix refuse the file,
// and is returned as formModeled when it passes them, since no row is built from it.
func readLockNode(raw json.RawMessage, scratch *lockScratch, listed bool) (lockNode, form) {
	fields, isObject := readNodeFields(raw)
	if !isObject {
		return lockNode{}, formMalformed
	}
	node := lockNode{}
	inputs, inputsForm := parseInputs(fields.inputs)
	if inputsForm == formMalformed {
		return lockNode{}, formMalformed
	}
	node.inputs = inputs
	original, originalForm := inputAttrs(fields.original, &scratch.original)
	var locked, effective map[string]json.RawMessage
	var lockedForm form
	infoForm := formModeled
	// jsonToAttrs iterates items(), which gives nothing for null, an empty object or an empty
	// array, so such an `info` lays nothing over `locked` and the node is read as one without it.
	if raw := fields.info; len(raw) > 0 && jsonItemCount(raw) > 0 && !isNull(raw) {
		scratch.effective = emptied(scratch.effective, 0)
		lockedForm, infoForm, effective = lockedWithInfo(fields.locked, raw, scratch.effective)
	} else {
		locked, lockedForm = inputAttrs(fields.locked, &scratch.locked)
	}
	if lockedForm == formMalformed || originalForm == formMalformed || infoForm == formMalformed ||
		forgeRefused(locked) || forgeRefused(original) || forgeRefused(effective) ||
		commonAttrsMistyped(effective) || lockedNarHashMistyped(locked) || lockedNarHashMistyped(effective) {
		return lockNode{}, formMalformed
	}
	node.entry.IsFlake = "1"
	if raw := fields.flake; len(raw) > 0 {
		switch string(bytes.TrimSpace(raw)) {
		case "true":
		case "false":
			node.entry.IsFlake = "0"
		default:
			return lockNode{}, formMalformed
		}
	}
	// `parent` is cast to std::optional<InputAttrPath>. lockfile.cc does not include json-utils.hh,
	// whose adl_serializer reads null as absent, and nlohmann::json 3.12.0 defines its own optional
	// from_json only without implicit conversions, so the cast constructs the list from the value,
	// and get<std::vector<std::string>> throws on null or any value that is not an array of
	// strings.
	if raw := fields.parent; len(raw) > 0 {
		allStrings := len(raw) > 0 && raw[0] == '['
		if !allStrings || !eachJSONItem(raw, func(_ int, _ string, element json.RawMessage) bool {
			_, allStrings = jsonString(element)
			return allStrings
		}) || !allStrings {
			return lockNode{}, formMalformed
		}
	}
	if !listed {
		return node, formModeled
	}
	if lockedForm == formUnmodeled || originalForm == formUnmodeled || infoForm == formUnmodeled {
		return node, formUnmodeled
	}
	lockedInput, lockedOK := modelInput(locked, true)
	originalInput, originalOK := modelInput(original, false)
	if !lockedOK || !originalOK {
		return node, formUnmodeled
	}
	node.entry, node.droppedValues = lockedInput.entry(node.entry.IsFlake, originalInput.ref)
	return node, formModeled
}

// lockedWithInfo classifies `locked` and `info` on a node with `info`, and returns the attributes
// getFlakeRef in src/libflake/lockfile.cc reads as its locked reference. getFlakeRef reads both
// with jsonToAttrs, which iterates an array's members as it does an object's values, and refuses
// an object, array or null member, lays the attributes of `info` over those of `locked`, for every
// version, so they replace the locked revision or hash, and only then has FlakeRef::fromAttrs look
// for `type`. So a missing `locked`, a member jsonToAttrs refuses in either, or no `type` in
// either, is a file Nix refuses. Any other node with `info` is unmodeled, so it is withheld and
// counted. Each value is walked once as slices of the document, and only the attributes the
// checks after it read are kept in effective, plus the first attribute no forge input allows, so
// forgeRefused finds one, and a large `locked` or `info` costs no copy of it. jsonToAttrs names an
// array's members by index and any other value, which is one attribute, with an empty name, as
// items() does. The attributes are kept in effective, an empty map, which is returned when the node
// is not refused.
func lockedWithInfo(locked, info json.RawMessage, effective map[string]json.RawMessage) (lockedForm, infoForm form, kept map[string]json.RawMessage) {
	if len(locked) == 0 {
		return formMalformed, formModeled, nil
	}
	refused, foreign := false, false
	walk := func(raw json.RawMessage) {
		if len(raw) == 0 {
			return
		}
		eachJSONItem(raw, func(index int, key string, value json.RawMessage) bool {
			switch value[0] {
			case '{', '[', 'n':
				refused = true
				return false
			}
			// items() names an array's members by index.
			if raw[0] == '[' {
				key = strconv.Itoa(index)
			}
			_, checked := effectiveAttrs[key]
			if checked || (!forgeAllows(key) && !foreign) {
				foreign = foreign || !checked
				effective[key] = value
			}
			return true
		})
	}
	walk(locked)
	if refused {
		return formMalformed, formModeled, nil
	}
	walk(info)
	if refused {
		return formModeled, formMalformed, nil
	}
	if _, typed := effective["type"]; !typed {
		return formMalformed, formModeled, nil
	}
	return formUnmodeled, formUnmodeled, effective
}

// effectiveAttrs are the attributes of a node with `info` that forgeRefused, commonAttrsMistyped
// and lockedNarHashMistyped check.
var effectiveAttrs = map[string]struct{}{"type": {}, "owner": {}, "repo": {}, "ref": {}, "rev": {},
	"host": {}, "dir": {}, "revCount": {}, "lastModified": {}, "narHash": {}}

// lockedNarHashMistyped reports whether a node's locked attributes, with any `info` laid over
// them, give `narHash` as a value that is not a string where LockedNode::LockedNode in
// src/libflake/lockfile.cc reads it, so Nix refuses the file. The constructor calls isLocked and,
// when that is false, getNarHash, and Input::getNarHash in src/libfetchers/fetchers.cc reads
// `narHash` with maybeGetStrAttr, which throws on any other type. The path, file and tarball
// schemes' isLocked is getNarHash itself (path.cc, tarball.cc). A git input is locked by a `rev`
// other than 40 zeros (git.cc), a Mercurial input by any `rev` (mercurial.cc), and a forge input by
// a `rev` with trustTarballsFromGitForges, true by default (github.cc), so for these `narHash` is
// read only without such a `rev`. Any other type is never locked (InputScheme::isLocked in
// fetchers.hh), so `narHash` is read.
func lockedNarHashMistyped(attrs map[string]json.RawMessage) bool {
	raw, present := attrs["narHash"]
	if !present {
		return false
	}
	if _, isString := jsonString(raw); isString {
		return false
	}
	kind, _ := jsonString(attrs["type"])
	rawRev, hasRev := attrs["rev"]
	switch kind {
	case typeGit:
		rev, revIsString := jsonString(rawRev)
		return !hasRev || (revIsString && rev == strings.Repeat("0", 40))
	case typeHg, typeGitHub, typeGitLab, typeSourcehut:
		return !hasRev
	}
	return true
}

// inputAttrs reads `locked` or `original` as jsonToAttrs in src/libfetchers/attrs.cc reads it: an
// object whose values are numbers, strings or booleans, any other value refused. One that is
// missing or not an object is refused too, by getFlakeRef or by Input::fromAttrs finding no
// `type`, as is one commonAttrsMistyped reports. The attributes are read into the map scratch
// points to, which emptied empties or replaces first. A map made for more than scratchMapLimit
// members is not kept for the next node, since repeated keys can leave it with few members and
// emptying it, or ranging over it, costs its whole capacity, so a node of 80,000 repeated `path`
// members does not make each later node's read cost that capacity.
func inputAttrs(raw json.RawMessage, scratch *map[string]json.RawMessage) (map[string]json.RawMessage, form) {
	raw = bytes.TrimSpace(raw)
	if !isJSONObject(raw) {
		return nil, formMalformed
	}
	count := jsonItemCount(raw)
	attrs := emptied(*scratch, count)
	*scratch = attrs
	if count > scratchMapLimit {
		*scratch = nil
	}
	if !addMembers(raw, attrs) {
		return nil, formMalformed
	}
	for _, value := range attrs {
		switch value[0] {
		case '{', '[', 'n':
			return nil, formMalformed
		}
	}
	if _, present := attrs["type"]; !present || commonAttrsMistyped(attrs) {
		return nil, formMalformed
	}
	return attrs, formModeled
}

// commonAttrsMistyped reports whether attrs give `type`, `ref` or `dir` as a value that is not a
// string, or `revCount` or `lastModified` as one that is not a number. FlakeRef::fromAttrs in
// src/libflake/flakeref.cc reads `dir` with maybeGetStrAttr, and Input::fromAttrs in
// src/libfetchers/fetchers.cc reads `type` with maybeGetStrAttr and ends, whatever the type,
// with fixupInput, which reads `ref` with maybeGetStrAttr and `revCount` and `lastModified` with
// maybeGetIntAttr. jsonToAttrs makes any JSON number an integer attribute, so each getter throws
// only on a value of another JSON type, and Nix refuses the file.
func commonAttrsMistyped(attrs map[string]json.RawMessage) bool {
	for _, name := range []string{"type", "ref", "dir"} {
		if raw, present := attrs[name]; present {
			if _, isString := jsonString(raw); !isString {
				return true
			}
		}
	}
	for _, name := range []string{"revCount", "lastModified"} {
		if raw, present := attrs[name]; present && len(raw) > 0 && (raw[0] == '"' || raw[0] == 't' || raw[0] == 'f') {
			return true
		}
	}
	return false
}

// forgeRefused reports whether attrs name a github, gitlab or sourcehut input Nix refuses, so it
// refuses the file. Input::fromAttrs in src/libfetchers/fetchers.cc refuses an attribute outside
// the scheme's allowedAttrs, `type` and `__final`, and FlakeRef::fromAttrs in
// src/libflake/flakeref.cc removes `dir` before it. GitArchiveInputScheme::inputFromAttrs in
// src/libfetchers/github.cc then refuses an `owner` or `repo` that is absent or not a string, a
// `rev` or `host` that is not a string, both a `ref` and a `rev`, a `rev` Hash::parseAny in
// src/libutil/hash.cc cannot read as SHA-1 (sha1RevRefused), and a `host` outside hostRegexS.
// Any other refusal, such as a ref isLegalRefName refuses, stays unmodeled.
func forgeRefused(attrs map[string]json.RawMessage) bool {
	kind, _ := jsonString(attrs["type"])
	if kind != typeGitHub && kind != typeGitLab && kind != typeSourcehut {
		return false
	}
	for name := range attrs {
		if !forgeAllows(name) {
			return true
		}
	}
	_, ownerIsString := jsonString(attrs["owner"])
	_, repoIsString := jsonString(attrs["repo"])
	rawRev, hasRev := attrs["rev"]
	rev, revIsString := jsonString(rawRev)
	rawHost, hasHost := attrs["host"]
	host, hostIsString := jsonString(rawHost)
	_, hasRef := attrs["ref"]
	switch {
	case !ownerIsString || !repoIsString, hasRev && !revIsString, hasHost && !hostIsString:
		return true
	case hasRef && hasRev, hasHost && !forgeHostRe.MatchString(host):
		return true
	case hasRev && sha1RevRefused(rev):
		return true
	}
	return false
}

// sha1RevRefused reports whether Hash::parseAny(rev, HashAlgorithm::SHA1) in src/libutil/hash.cc
// at Nix 2.36.1 throws. parseAnyHelper takes the text before the first `:`, or when there is none
// the text before the first `-` as an SRI prefix, as the algorithm, which must be `sha1`, since
// parseHashAlgo refuses an unknown name and parseAnyReturningFormat one that is not the SHA1 the
// caller gives. An SRI hash is decoded as Base64, and a hash with a `:` prefix or none picks its
// encoding by length (baseFromSize): 40 Base16 characters, 32 Nix32 characters or 28 Base64
// characters, and any other length throws. parseLowLevel then throws unless the decoding is 20
// bytes. base16::decode reads either case, BaseNix32::decode reads 32 characters of its alphabet
// as 20 bytes, and base64::decode (src/libutil/base-n.cc) skips a newline, stops at the first `=`,
// throws on any other character outside its alphabet, and gives 20 bytes for exactly 27
// characters, so this is exact.
func sha1RevRefused(rev string) bool {
	sri := false
	if prefix, rest, found := strings.Cut(rev, ":"); found {
		if prefix != "sha1" {
			return true
		}
		rev = rest
	} else if prefix, rest, found := strings.Cut(rev, "-"); found {
		if prefix != "sha1" {
			return true
		}
		rev, sri = rest, true
	}
	switch {
	case sri, len(rev) == 28:
		return !base64SHA1(rev)
	case len(rev) == 40:
		return !anyCaseRevRe.MatchString(rev)
	case len(rev) == 32:
		return strings.Trim(rev, nix32Alphabet) != ""
	default:
		return true
	}
}

// base64SHA1 reports whether base64::decode in src/libutil/base-n.cc decodes text without throwing
// to the 20 bytes of a SHA-1 hash: it skips a newline, stops at the first `=`, throws on any other
// character outside the Base64 alphabet, and keeps a byte for each 8 bits of 6-bit digits, so 20
// bytes need exactly 27 digits.
func base64SHA1(text string) bool {
	digits := 0
	for index := 0; index < len(text); index++ {
		switch c := text[index]; {
		case c == '=':
			return digits == 27
		case c == '\n':
		case c >= 'A' && c <= 'Z', c >= 'a' && c <= 'z', c >= '0' && c <= '9', c == '+', c == '/':
			digits++
		default:
			return false
		}
	}
	return digits == 27
}

// forgeAllows reports whether a forge input may have the attribute name: one in allowedAttrs of
// GitArchiveInputScheme, `type`, `__final`, or `dir`, which FlakeRef::fromAttrs removes first.
func forgeAllows(name string) bool {
	_, allowed := forgeAttrs[name]
	return allowed || name == "type" || name == "__final"
}

// inputModel is what this table keeps of an input it models.
type inputModel struct {
	kind, host, owner, repo, rev, ref, narHash, lastModified string
	// hostKnown is set when the location names a host this table can check, as opposed to a
	// local one or a location with none.
	hostKnown bool
	urlRules  bool
}

// attrRule is how one attribute of a fetcher is modeled.
type attrRule int

const (
	attrString attrRule = iota
	attrInteger
	attrBool
)

// fetcherAttrs are the attributes this table models for each fetcher type: a subset of the
// allowedAttrs each one declares at Nix 2.36.1, plus `dir`, which FlakeRef::fromAttrs removes
// before the fetcher sees the attributes (src/libflake/flakeref.cc).
var fetcherAttrs = map[string]map[string]attrRule{
	// GitArchiveInputScheme in src/libfetchers/github.cc.
	typeGitHub:    forgeAttrs,
	typeGitLab:    forgeAttrs,
	typeSourcehut: forgeAttrs,
	// GitInputScheme in src/libfetchers/git.cc.
	typeGit: {"url": attrString, "ref": attrString, "rev": attrString, "narHash": attrString,
		"lastModified": attrInteger, "revCount": attrInteger, "shallow": attrBool,
		"submodules": attrBool, "lfs": attrBool, "allRefs": attrBool, "exportIgnore": attrBool,
		"dirtyRev": attrString, "dirtyShortRev": attrString, "dir": attrString},
	// MercurialInputScheme in src/libfetchers/mercurial.cc.
	typeHg: {"url": attrString, "ref": attrString, "rev": attrString, "revCount": attrInteger,
		"narHash": attrString, "dir": attrString},
	// CurlInputScheme in src/libfetchers/tarball.cc.
	typeTarball: curlAttrs,
	typeFile:    curlAttrs,
	// PathInputScheme in src/libfetchers/path.cc.
	typePath: {"path": attrString, "rev": attrString, "revCount": attrInteger,
		"lastModified": attrInteger, "narHash": attrString, "dir": attrString},
	// IndirectInputScheme in src/libfetchers/indirect.cc.
	typeIndirect: {"id": attrString, "ref": attrString, "rev": attrString, "dir": attrString},
}

var (
	forgeAttrs = map[string]attrRule{"owner": attrString, "repo": attrString, "ref": attrString,
		"rev": attrString, "narHash": attrString, "lastModified": attrInteger, "host": attrString,
		"treeHash": attrString, "dir": attrString}
	curlAttrs = map[string]attrRule{"url": attrString, "narHash": attrString,
		"lastModified": attrInteger, "rev": attrString, "revCount": attrInteger, "dir": attrString}
)

// defaultForgeHosts are the hosts GitHub, GitLab and SourceHut inputs use when they name none:
// getHost in src/libfetchers/github.cc.
var defaultForgeHosts = map[string]string{
	typeGitHub: "github.com", typeGitLab: "gitlab.com", typeSourcehut: "git.sr.ht",
}

// modelInput checks one `locked` or `original` against the subset this table models, and reports
// whether it is inside it. A locked input must be one isLocked accepts, a git input with a NAR
// hash, or a relative path, which LockedNode::LockedNode lets through.
func modelInput(attrs map[string]json.RawMessage, locked bool) (inputModel, bool) {
	kind, _ := jsonString(attrs["type"])
	rules, known := fetcherAttrs[kind]
	if !known || (locked && kind == typeIndirect) {
		return inputModel{}, false
	}
	values := map[string]string{}
	for name, raw := range attrs {
		if name == "type" {
			continue
		}
		rule, allowed := rules[name]
		if !allowed {
			return inputModel{}, false
		}
		value, ok := attrValue(raw, rule)
		if !ok {
			return inputModel{}, false
		}
		values[name] = value
	}
	model := inputModel{kind: kind, rev: values["rev"], ref: values["ref"],
		narHash: values["narHash"], lastModified: values["lastModified"]}
	_, hasRev := values["rev"]
	_, hasRef := values["ref"]
	_, hasNarHash := values["narHash"]
	if (hasRev && !revRe.MatchString(model.rev)) || (hasRef && !refForm(model.ref)) ||
		(hasNarHash && !validNarHash(model.narHash)) {
		return inputModel{}, false
	}
	switch kind {
	case typeGitHub, typeGitLab, typeSourcehut:
		owner, hasOwner := values["owner"]
		repo, hasRepo := values["repo"]
		host, hasHost := values["host"]
		if !hasOwner || !hasRepo || (hasRef && hasRev) || (hasHost && !forgeHostRe.MatchString(host)) {
			return inputModel{}, false
		}
		if treeHash, present := values["treeHash"]; present && !revRe.MatchString(treeHash) {
			return inputModel{}, false
		}
		// GitArchiveInputScheme::isLocked in github.cc needs a revision alone, as
		// trust-tarballs-from-git-forges is true by default.
		if locked && !hasRev {
			return inputModel{}, false
		}
		if !hasHost {
			host = defaultForgeHosts[kind]
		}
		model.owner, model.repo, model.host, model.hostKnown, model.urlRules = owner, repo, host,
			true, true
	case typeGit, typeHg:
		location, ok := parseLocation(values["url"], kind)
		// GitInputScheme::isLocked in git.cc refuses the null revision, and
		// MercurialInputScheme::isLocked in mercurial.cc needs only a revision. A git input that is
		// not locked, which Nix writes for a working tree with uncommitted changes, is read when it
		// has a NAR hash, with a warning (LockedNode::LockedNode in lockfile.cc).
		lockedByRev := hasRev && (kind != typeGit || model.rev != strings.Repeat("0", 40))
		if !ok || (locked && !lockedByRev && (kind != typeGit || !hasNarHash)) {
			return inputModel{}, false
		}
		model.host, model.hostKnown, model.urlRules = location.host, location.remote, location.urlRules
	case typeTarball, typeFile:
		location, ok := parseLocation(values["url"], kind)
		if !ok || (locked && !hasNarHash) {
			return inputModel{}, false
		}
		model.host, model.hostKnown, model.urlRules = location.host, location.remote, location.urlRules
	case typePath:
		path, hasPath := values["path"]
		if !hasPath || path == "" || (locked && !hasNarHash && strings.HasPrefix(path, "/")) {
			return inputModel{}, false
		}
	case typeIndirect:
		// IndirectInputScheme in indirect.cc accepts a ref and a revision together, unlike a forge.
		if !flakeIDRe.MatchString(values["id"]) {
			return inputModel{}, false
		}
	}
	return model, true
}

// attrValue decodes one attribute as its rule says, and reports whether it has that type. An
// integer must be written as one: Nix reads any JSON number as an unsigned integer, and a
// fraction, an exponent or a sign is unmodeled.
func attrValue(raw json.RawMessage, rule attrRule) (string, bool) {
	switch rule {
	case attrString:
		return jsonString(raw)
	case attrInteger:
		text := string(bytes.TrimSpace(raw))
		return text, integerRe.MatchString(text)
	default:
		text := string(bytes.TrimSpace(raw))
		return text, text == "true" || text == "false"
	}
}

// location is the part of a URL this table reports: the host of a remote one.
type location struct {
	host     string
	remote   bool
	urlRules bool
}

// locationSchemes are the URL schemes modeled for each fetcher type. A git URL is modeled only in
// the `scheme://` form or as `file:<path>`, not the scp-like or bare path forms fixGitURL in src/libutil/url.cc also
// accepts. Each value reports whether the scheme names a remote host, and whether that host is
// read by a WHATWG-style URL parser.
var locationSchemes = map[string]map[string][2]bool{
	typeGit:     {"https": {true, true}, "http": {true, true}, "ssh": {true, false}, "git": {true, false}, "file": {false, false}},
	typeHg:      {"https": {true, true}, "http": {true, true}, "ssh": {true, false}, "file": {false, false}},
	typeTarball: {"https": {true, true}, "http": {true, true}, "file": {false, false}},
	typeFile:    {"https": {true, true}, "http": {true, true}, "file": {false, false}},
}

// parseLocation reads an input's URL, and reports whether it is in a form this table models: only
// the characters urlChars allows, at most one `@` in the authority, since RFC 3986, which
// boost::urls follows in parseURL in src/libutil/url.cc, allows `@` in neither the user
// information nor the host, at most one `:` after the user information, since net/url reads the
// last `:` of a host such as `a:b:22` in an ssh or git URL as the port separator where RFC 3986
// allows no `:` in a host name, and a port, when there is one, from 1 to 65535, since
// ParsedURL::Authority::parse refuses port 0 and one too large. A port written with a leading
// zero is outside the form too, since Nix reads it as a number and writes it without the zero, so
// the host as written is not the one Nix uses.
//
// A git input may also name a local repository as `file:<path>` with no `//`, such as the
// `file:./sub` Nix writes for `git+file:./sub`, which fixGitURL reads as a URL with no host. The
// `url` attribute of an input written with `type = "git"` may keep a `git+` before the scheme,
// which fixGitURL drops.
func parseLocation(raw, kind string) (location, bool) {
	if kind == typeGit {
		raw = strings.TrimPrefix(raw, "git+")
	}
	if local, isFile := strings.CutPrefix(raw, "file:"); isFile && kind == typeGit && !strings.HasPrefix(local, "//") {
		return location{}, local != "" && local[0] != '?' && urlChars(raw)
	}
	scheme, rest, found := strings.Cut(raw, "://")
	kinds, known := locationSchemes[kind][scheme]
	if !found || !known || rest == "" || !urlChars(raw) {
		return location{}, false
	}
	authority := rest
	if end := strings.IndexAny(rest, "/?"); end >= 0 {
		authority = rest[:end]
	}
	if strings.Count(authority, "@") > 1 {
		return location{}, false
	}
	hostPort := authority
	if _, afterUser, hasUser := strings.Cut(authority, "@"); hasUser {
		hostPort = afterUser
	}
	if strings.Count(hostPort, ":") > 1 {
		return location{}, false
	}
	parsed, err := url.Parse(raw)
	if err != nil || parsed.Opaque != "" {
		return location{}, false
	}
	if port := parsed.Port(); port != "" {
		if number, err := strconv.Atoi(port); err != nil || number < 1 || number > 65535 || port[0] == '0' {
			return location{}, false
		}
	}
	if !kinds[0] {
		return location{}, parsed.Host == ""
	}
	if parsed.Host == "" {
		return location{}, false
	}
	return location{host: parsed.Host, remote: true, urlRules: kinds[1]}, true
}

// entry turns a modeled locked input into a row's columns, and counts the values that fail their
// check. originalRef is the ref the original names, reported when the locked input has none.
func (model inputModel) entry(isFlake, originalRef string) (nixEntry, int) {
	entry := nixEntry{IsFlake: isFlake, Rev: model.rev, NarHash: model.narHash,
		LastModified: model.lastModified, Ref: model.ref}
	if entry.Ref == "" {
		entry.Ref = originalRef
	}
	dropped := 0
	// The ref is the locked one, or the original's when the locked input has none. One that
	// contains a credential format is left out and counted, and the other is not reported in
	// its place.
	if entry.Ref != "" && !valuecheck.CredentialFree(entry.Ref) {
		entry.Ref = ""
		dropped++
	}
	// A NAR hash in the SRI form can still spell a credential format in its base64 payload, such
	// as an AWS access key id, so one that does is left out and counted.
	if entry.NarHash != "" && !valuecheck.CredentialFree(entry.NarHash) {
		entry.NarHash = ""
		dropped++
	}
	resolved := resolution{Kind: model.kind}
	if model.hostKnown {
		var clean bool
		resolved, clean = locate(model.kind, model.host, true, model.urlRules)
		if !clean {
			dropped++
		}
	}
	entry.InputType, entry.SourceHost = resolved.Kind, resolved.Host
	// Every forge input has an owner and a repository, which Nix accepts empty, so an empty pair
	// is counted as a repository that fails its check.
	if defaultForgeHosts[model.kind] != "" {
		if validOwnerRepo(model.owner, model.repo) {
			entry.Repo = model.owner + "/" + model.repo
		} else {
			dropped++
		}
	}
	return entry, dropped
}

// The forms a format version can take.
type versionKind int

const (
	versionWanted versionKind = iota
	versionOther
	versionUnmodeled
	versionMalformed
)

// versionForm classifies a `version` member as json.value("version", 0) reads it, and returns the
// int it reads: absent is 0, a number or boolean is converted to an int by get<int>, and anything
// else throws. get<int> in nlohmann::json 3.12.0 (from_json in detail/conversions/from_json.hpp)
// converts with static_cast, so a number written with a fraction or an exponent, which nlohmann
// reads as a double, is truncated toward zero, and is read when that fits in 32 bits, where the
// conversion is defined. A boolean, a double whose truncation does not fit in 32 bits, and an
// integer outside 32 bits, which the conversion wraps, are unmodeled.
func versionForm(raw json.RawMessage, want int64) (versionKind, int64) {
	trimmed := bytes.TrimSpace(raw)
	text := string(trimmed)
	value, fits := int32Value(text)
	if !fits {
		value, fits = truncatedInt32(trimmed)
	}
	switch {
	case text == "":
		return versionOther, 0
	case text == "true" || text == "false":
		return versionUnmodeled, 0
	case fits && value == want:
		return versionWanted, value
	case fits:
		return versionOther, value
	case text[0] == '-' || (text[0] >= '0' && text[0] <= '9'):
		return versionUnmodeled, 0
	default:
		return versionMalformed, 0
	}
}

// int32Value is the value of a JSON number written as an integer, and reports whether it is one
// whose conversion to a 32-bit int, as nlohmann::json's get<int> makes, keeps its value.
func int32Value(text string) (int64, bool) {
	digits := strings.TrimPrefix(text, "-")
	if !integerRe.MatchString(digits) {
		return 0, false
	}
	value, err := strconv.ParseInt(text, 10, 32)
	return value, err == nil
}

// truncatedInt32 is the value static_cast<int> gives a JSON number written with a fraction or an
// exponent, which nlohmann::json's lexer (detail/input/lexer.hpp, v3.12.0) parses with strtod
// into a double, and reports whether it is one whose truncation toward zero fits in 32 bits.
// A number below 0.1 in magnitude, which strtod cannot round up to 1, truncates to zero, and one
// of 10^10 or more is outside 32 bits, so neither is parsed. Any other is parsed by
// decimalMagnitude, whose cost does not grow with the length of its digits or exponent. A number
// too large for a double is refused before this, by classifyJSON.
func truncatedInt32(number []byte) (int64, bool) {
	if !jsonFractionRe.Match(number) {
		return 0, false
	}
	integer, fraction, scale, zero := decimalParts(number)
	switch {
	case zero || scale < 0:
		return 0, true
	case scale > 10:
		return 0, false
	}
	truncated := math.Trunc(decimalMagnitude(integer, fraction, scale))
	if number[0] == '-' {
		truncated = -truncated
	}
	if truncated < math.MinInt32 || truncated > math.MaxInt32 {
		return 0, false
	}
	return int64(truncated), true
}

// jsonString decodes raw as a JSON string, and reports whether it is one.
func jsonString(raw json.RawMessage) (string, bool) {
	raw = bytes.TrimSpace(raw)
	if len(raw) == 0 || raw[0] != '"' {
		return "", false
	}
	if inner := raw[1:]; len(inner) > 0 && inner[len(inner)-1] == '"' &&
		bytes.IndexByte(inner, '\\') < 0 && bytes.IndexByte(inner[:len(inner)-1], '"') < 0 {
		return string(inner[:len(inner)-1]), true
	}
	var value string
	if json.Unmarshal(raw, &value) != nil {
		return "", false
	}
	return value, true
}

// isNull reports whether raw is the JSON null.
func isNull(raw json.RawMessage) bool {
	return string(bytes.TrimSpace(raw)) == "null"
}

// eachJSONItem calls visit with each member nlohmann::json 3.12.0 iterates in raw with items() or
// a range-for loop: an array's members in order, with their index, an object's members sorted by
// key, as its std::map orders them, with the last value of a repeated key, nothing for null or an
// absent value, and any other value once, as itself, under an empty key (iter_impl::set_begin in
// detail/iterators/iter_impl.hpp and iteration_proxy_value::key in
// detail/iterators/iteration_proxy.hpp). Each value is a slice of raw, so no member is copied, and
// an object keeps only a key and a slice for each member. It stops when visit returns false, and
// reports false for a value that does not decode.
func eachJSONItem(raw json.RawMessage, visit func(index int, key string, value json.RawMessage) bool) bool {
	raw = bytes.TrimSpace(raw)
	if len(raw) == 0 || isNull(raw) {
		return true
	}
	if !json.Valid(raw) {
		return false
	}
	switch raw[0] {
	case '[':
		index := 0
		for position := jsonSpaceEnd(raw, 1); raw[position] != ']'; index++ {
			end := jsonValueEnd(raw, position)
			if !visit(index, "", raw[position:end]) {
				return true
			}
			position = jsonSpaceEnd(raw, end)
			if raw[position] == ',' {
				position = jsonSpaceEnd(raw, position+1)
			}
		}
		return true
	case '{':
		type member struct {
			key   string
			value json.RawMessage
		}
		members := make([]member, 0, jsonItemCount(raw))
		decoded := true
		eachObjectMember(raw, func(key, value json.RawMessage) {
			name, isString := jsonString(key)
			decoded = decoded && isString
			members = append(members, member{key: name, value: value})
		})
		if !decoded {
			return false
		}
		sort.SliceStable(members, func(left, right int) bool { return members[left].key < members[right].key })
		for index, item := range members {
			if index+1 < len(members) && members[index+1].key == item.key {
				continue
			}
			if !visit(index, item.key, item.value) {
				return true
			}
		}
		return true
	default:
		visit(0, "", raw)
		return true
	}
}

// jsonObject returns the members of raw, a JSON object, each value a slice of raw and a repeated
// key's last value, as nlohmann::json 3.12.0 assigns a repeated key into its existing slot. It
// builds no value, so a node costs a map of slices rather than a decoded copy. It reports false
// for anything other than an object.
func jsonObject(raw json.RawMessage) (map[string]json.RawMessage, bool) {
	raw = bytes.TrimSpace(raw)
	if !isJSONObject(raw) {
		return nil, false
	}
	members := make(map[string]json.RawMessage, jsonItemCount(raw))
	return members, addMembers(raw, members)
}

// isJSONObject reports whether raw, with no whitespace around it, is a valid JSON object.
func isJSONObject(raw json.RawMessage) bool {
	return len(raw) > 0 && raw[0] == '{' && json.Valid(raw)
}

// addMembers adds the members of raw, a valid JSON object with no whitespace around it, to
// members, as jsonObject returns them, and reports whether every key decodes.
func addMembers(raw json.RawMessage, members map[string]json.RawMessage) bool {
	decoded := true
	eachObjectMember(raw, func(key, value json.RawMessage) {
		name, isString := jsonString(key)
		decoded = decoded && isString
		members[name] = value
	})
	return decoded
}

// jsonItemCount returns the number of members written in raw, valid JSON, without decoding them:
// an upper bound on what eachJSONItem visits. JSON whitespace may come before and after each `:`
// and `,`, as the grammar allows, so a key and its value count as one member.
func jsonItemCount(raw json.RawMessage) int {
	raw = bytes.TrimSpace(raw)
	if len(raw) == 0 || (raw[0] != '[' && raw[0] != '{') {
		return 1
	}
	count := 0
	for position := jsonSpaceEnd(raw, 1); position < len(raw) && raw[position] != ']' && raw[position] != '}'; count++ {
		position = jsonSpaceEnd(raw, jsonValueEnd(raw, position))
		if position < len(raw) && raw[position] == ':' {
			position = jsonValueEnd(raw, jsonSpaceEnd(raw, position+1))
		}
		position = jsonSpaceEnd(raw, position)
		if position < len(raw) && raw[position] == ',' {
			position = jsonSpaceEnd(raw, position+1)
		}
	}
	return count
}

// eachObjectMember calls visit with the key and value of each member of raw, a valid JSON object,
// in the order written.
func eachObjectMember(raw json.RawMessage, visit func(key, value json.RawMessage)) {
	for position := jsonSpaceEnd(raw, 1); raw[position] != '}'; {
		keyEnd := jsonValueEnd(raw, position)
		valueStart := jsonSpaceEnd(raw, jsonSpaceEnd(raw, keyEnd)+1)
		valueEnd := jsonValueEnd(raw, valueStart)
		visit(raw[position:keyEnd], raw[valueStart:valueEnd])
		position = jsonSpaceEnd(raw, valueEnd)
		if raw[position] == ',' {
			position = jsonSpaceEnd(raw, position+1)
		}
	}
}

// jsonSpaceEnd returns the first position at or after start in raw that is not JSON whitespace.
func jsonSpaceEnd(raw json.RawMessage, start int) int {
	for start < len(raw) && (raw[start] == ' ' || raw[start] == '\t' || raw[start] == '\n' || raw[start] == '\r') {
		start++
	}
	return start
}

// jsonValueEnd returns the position just past the value that starts at start in raw, valid JSON.
func jsonValueEnd(raw json.RawMessage, start int) int {
	depth, inString := 0, false
	for position := start; position < len(raw); position++ {
		char := raw[position]
		if inString {
			switch char {
			case '\\':
				position++
			case '"':
				inString = false
				if depth == 0 {
					return position + 1
				}
			}
			continue
		}
		switch char {
		case '"':
			inString = true
		case '{', '[':
			depth++
		case '}', ']':
			if depth == 0 {
				return position
			}
			depth--
			if depth == 0 {
				return position + 1
			}
		case ',', ':', ' ', '\t', '\n', '\r':
			if depth == 0 {
				return position
			}
		}
	}
	return len(raw)
}

// syntaxErrorLine is the line of the first JSON syntax error in data, or 0. Unmarshal checks the
// syntax before it decodes, and a RawMessage keeps the bytes without building values, so a valid
// document, such as one with a lone surrogate escape, costs one copy rather than a value tree. A
// document nested deeper than encoding/json's scanner reads has no line, since the scanner stops
// at its depth limit, which is not an error nlohmann::json makes, and does not reach the error
// that made the document malformed.
func syntaxErrorLine(data []byte) int {
	if jsonscan.DeeperThan(data, jsonScannerDepth) {
		return 0
	}
	var syntaxErr *json.SyntaxError
	if !errors.As(json.Unmarshal(data, new(json.RawMessage)), &syntaxErr) {
		return 0
	}
	offset := int(syntaxErr.Offset) - 1
	if offset < 0 {
		offset = 0
	}
	if offset > len(data) {
		offset = len(data)
	}
	return bytes.Count(data[:offset], []byte("\n")) + 1
}
