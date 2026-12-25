package precommit_hooks

import (
	"bytes"
	"errors"
	"slices"
	"strings"
	"unicode/utf8"

	"gopkg.in/yaml.v3"
)

// construction follows PyYAML's SafeConstructor over one document in the order
// construct_document runs it, because yaml.load constructs every node before pre-commit reads any,
// and a constructor that raises makes pre-commit refuse the file. The order matters for two
// things: flatten_mapping removes a mapping's merge keys in place and replaces its pairs, so a
// mapping that merges itself, directly or through others, takes the pairs it has at that moment,
// and it retags a `=` key as a string, so an alias to that key is a string only when it is
// constructed after the retag.
//
// construct_document constructs the root, and each mapping or sequence constructor yields its
// empty container first and is resumed later, in the order the containers were first reached, so
// containers are filled level by level. A node reached again through an alias is not constructed
// again. A merge key's value is only flattened, never constructed. A file with an explicit tag is
// withheld before it is constructed (disagree.go), so each node's tag is the one PyYAML resolves.
//
// PyYAML 6.0.3, 6.0.4 and 6.0.5 differ only in flatten_mapping and in 6.0.5's limit on the places
// of a base 60 integer, and a construction follows one of them. parseConfig constructs a document
// that has a merge key or such an integer with each and compares them.
type construction struct {
	data    []byte
	version pyYAMLVersion
	// differs is set once flatten_mapping removed a merge key or a base 60 integer has more places
	// than 6.0.5 accepts, which is when the versions can construct the document differently.
	differs bool
	// flattened has the mappings 6.0.5 marks as flattened, which it does not flatten again.
	flattened map[*yaml.Node]bool
	// lineStarts has the offset of each line in data, built the first time a scalar's source is
	// read.
	lineStarts []int
	// pairs has the key and value nodes of each mapping whose pairs flatten_mapping replaced or
	// removed, standing for the Python list node.value names.
	pairs map[*yaml.Node]*pairList
	// retagged has the `=` keys flatten_mapping retagged as strings.
	retagged map[*yaml.Node]bool
	// constructed has the mappings and sequences already reached.
	constructed map[*yaml.Node]bool
	// scalars has the resolved tag of each scalar typed so far whose typing runs a resolver's
	// pattern, and whether its constructor accepted its text. So a scalar that aliases or merge
	// keys reach many times is typed and checked once, as PyYAML constructs an anchored node once,
	// and the work a merge key bomb costs is the pairs the work budget counts. A plain scalar
	// whose first character no resolver is registered for is a string, which is typed and checked
	// with no work, and is not kept, so a dense document keeps no entry for each of its words.
	scalars map[*yaml.Node]typedScalar
	// charStarts has the offset of each character in data when data is not all ASCII, and
	// lineChars the index in it of each line's first character.
	charStarts, lineChars []int
	// work counts the pairs flattened and constructed, and scanned the mapping keys the reader's
	// lookups compared, each against maxKeysScanned.
	work, scanned int
	// typings and checks count the scalars typed and the constructors run, which tests read to
	// show each is typed and checked once.
	typings, checks int
}

// pyYAMLVersion is a PyYAML release whose construction differs from the others', and its index in
// configReader.builds.
type pyYAMLVersion uint8

const (
	pyYAML603 pyYAMLVersion = iota
	pyYAML604
	pyYAML605
	pyYAMLVersions = iota
)

// maxBase60Places is the most colon-separated places PyYAML 6.0.5 accepts in a base 60 integer
// (_max_base60_places in constructor.py). 6.0.3 and 6.0.4 have no limit.
const maxBase60Places = 1000

// typedScalar is a scalar's resolved tag, an index into resolvedTags, whether its constructor
// accepted its text for that tag, and whether it is an integer of more than maxBase60Places.
type typedScalar struct {
	tag              uint8
	checked, tooLong bool
}

// resolvedTags are the tags tagOf resolves a scalar with no explicit tag to.
var resolvedTags = [...]string{"!!str", "!!null", "!!bool", "!!float", "!!int", mergeTag,
	"!!timestamp", valueTag, yamlTag}

// resolvedTag returns the index of a tag in resolvedTags, and whether it is there.
func resolvedTag(tag string) (uint8, bool) {
	for index, known := range resolvedTags {
		if known == tag {
			return uint8(index), true
		}
	}
	return 0, false
}

// resolverStarts are the first characters PyYAML 6.0.3 registers an implicit resolver for
// (resolver.py). A plain scalar that starts with any other character is a string.
const resolverStarts = "yYnNtTfFoO-+0123456789.<~=!&*"

// pairList is one Python list of (key, value) pairs, written as key and value nodes in turn.
// flatten_mapping deletes from it in place, and binds the mapping to a new list when it merges.
// A walk deletes only at its cursor, so the deleted nodes are kept as one gap that moves with the
// cursor, and each deletion and each step costs the same however long the list is: items has
// the list's first gap nodes, then hole deleted ones, then the rest.
type pairList struct {
	items     []*yaml.Node
	gap, hole int
	// merged is set on the list flatten_mapping binds a mapping to when it merges, which is a
	// new Python list. A list copied for an in-place change stands for the list the mapping was
	// written with.
	merged bool
}

// length is the number of nodes in the list.
func (list *pairList) length() int { return len(list.items) - list.hole }

// at returns the node at an index of the list.
func (list *pairList) at(index int) *yaml.Node {
	if index >= list.gap {
		index += list.hole
	}
	return list.items[index]
}

// remove deletes the pair at an index of the list.
func (list *pairList) remove(index int) {
	if list.hole > 0 && index != list.gap {
		list.compact()
	}
	list.gap = index
	list.hole += 2
}

// keep steps past the pair at an index of the list, moving it in front of the gap.
func (list *pairList) keep(index int) {
	if list.hole > 0 && index == list.gap {
		copy(list.items[index:index+2], list.items[index+list.hole:index+list.hole+2])
		list.gap += 2
	}
}

// compact closes the gap.
func (list *pairList) compact() {
	if list.hole > 0 {
		end := copy(list.items[list.gap:], list.items[list.gap+list.hole:])
		list.items = list.items[:list.gap+end]
		list.gap, list.hole = 0, 0
	}
}

// errLimit stops a parse that spent a work budget before the file was checked to the end, with
// the limit it reached.
type errLimit struct{ limit int }

func (err errLimit) Error() string { return "pre-commit configuration past this scan's limits" }

func newConstruction(data []byte) *construction {
	return &construction{data: data, pairs: map[*yaml.Node]*pairList{},
		retagged: map[*yaml.Node]bool{}, constructed: map[*yaml.Node]bool{},
		scalars: map[*yaml.Node]typedScalar{}}
}

// as returns a construction of the same document as another PyYAML version makes it. It shares
// the typed scalars, whose tags and texts no version reads differently but for the limit
// checkScalar applies.
func (build *construction) as(version pyYAMLVersion) *construction {
	other := newConstruction(build.data)
	other.version, other.scalars = version, build.scalars
	if version == pyYAML605 {
		other.flattened = map[*yaml.Node]bool{}
	}
	return other
}

// sized gives the construction room for the scalars of a document whose typing is kept, so the
// table is allocated once rather than grown.
func (build *construction) sized(document *yaml.Node) *construction {
	build.scalars = make(map[*yaml.Node]typedScalar, keptScalars(document))
	return build
}

// keptScalars counts the scalars under a node that tagOf keeps a tag for: every scalar but a
// non-empty plain one whose first character no resolver is registered for. Aliases are not
// followed. checkAnchors has bounded the depth.
func keptScalars(node *yaml.Node) int {
	switch {
	case node == nil || node.Kind == yaml.AliasNode:
		return 0
	case node.Kind == yaml.ScalarNode:
		if !plain(node) || node.Value == "" || strings.IndexByte(resolverStarts, node.Value[0]) >= 0 {
			return 1
		}
		return 0
	}
	count := 0
	for _, child := range node.Content {
		count += keptScalars(child)
	}
	return count
}

// charge counts work, and returns errLimit once maxKeysScanned is spent.
func (build *construction) charge(count int) error {
	build.work += count
	if build.work > maxKeysScanned {
		return errLimit{limit: maxKeysScanned}
	}
	return nil
}

// run constructs the document from its root, level by level.
func (build *construction) run(root *yaml.Node) error {
	queue := []*yaml.Node{}
	if err := build.construct(root, false, &queue); err != nil {
		return err
	}
	for len(queue) > 0 {
		level := queue
		queue = nil
		for _, node := range level {
			if err := build.fill(node, &queue); err != nil {
				return err
			}
		}
	}
	return nil
}

// construct is construct_object for one node, with isKey set for a mapping key, which must be
// hashable. A scalar is checked at once. A mapping or sequence reached for the first time is
// queued to be filled.
func (build *construction) construct(node *yaml.Node, isKey bool, queue *[]*yaml.Node) error {
	node = resolve(node)
	if node == nil {
		return errMalformed{}
	}
	switch node.Kind {
	case yaml.ScalarNode:
		if !build.checkScalar(node, build.tagOf(node)) {
			return malformedAt(node)
		}
		return nil
	case yaml.MappingNode, yaml.SequenceNode:
	default:
		return malformedAt(node)
	}
	// A dict or list is not hashable ("found unhashable key").
	if isKey {
		return malformedAt(node)
	}
	if !build.constructed[node] {
		build.constructed[node] = true
		*queue = append(*queue, node)
	}
	return nil
}

// checkScalar reports whether the constructor for a scalar's resolved tag accepts its text,
// running it once for each scalar. A string or null constructor accepts any text. A refusal is not
// kept, as it refuses the file. An integer of more than maxBase60Places is refused by 6.0.5 only.
func (build *construction) checkScalar(node *yaml.Node, tag string) bool {
	if tag == "!!str" || tag == "!!null" {
		return true
	}
	typed, kept := build.scalars[node]
	if !typed.checked {
		build.checks++
		if !build.scalarConstructs(node.Value, tag) {
			return false
		}
		typed.checked = true
		typed.tooLong = tag == "!!int" && strings.Count(node.Value, ":") >= maxBase60Places
		if kept {
			build.scalars[node] = typed
		}
	}
	build.differs = build.differs || typed.tooLong
	return !typed.tooLong || build.version != pyYAML605
}

// fill resumes a container's constructor: a mapping's pairs after flatten_mapping, or a
// sequence's items.
func (build *construction) fill(node *yaml.Node, queue *[]*yaml.Node) error {
	if node.Kind == yaml.MappingNode {
		if err := build.flatten(node, 0); err != nil {
			return err
		}
		items := build.items(node)
		if err := build.charge(len(items) / 2); err != nil {
			return err
		}
		for index := 0; index+1 < len(items); index += 2 {
			if err := build.construct(items[index], true, queue); err != nil {
				return err
			}
			if err := build.construct(items[index+1], false, queue); err != nil {
				return err
			}
		}
		return nil
	}
	if err := build.charge(len(node.Content)); err != nil {
		return err
	}
	for _, item := range node.Content {
		if err := build.construct(item, false, queue); err != nil {
			return err
		}
	}
	return nil
}

// items returns a mapping's current pairs.
func (build *construction) items(node *yaml.Node) []*yaml.Node {
	if list, bound := build.pairs[node]; bound {
		list.compact()
		return list.items
	}
	return node.Content
}

// current returns a mapping's current pairs as a list, without copying the written ones.
func (build *construction) current(node *yaml.Node) *pairList {
	if list, bound := build.pairs[node]; bound {
		return list
	}
	return &pairList{items: node.Content}
}

// list returns the pair list a mapping is bound to, copying the written pairs the first time it
// changes.
func (build *construction) list(node *yaml.Node) *pairList {
	list, bound := build.pairs[node]
	if !bound {
		list = &pairList{items: append([]*yaml.Node(nil), node.Content...)}
		build.pairs[node] = list
	}
	return list
}

// flatten is SafeConstructor.flatten_mapping at the construction's PyYAML version. Python follows
// a merge by recursion, so a chain past this scan's depth is one it does not decide.
func (build *construction) flatten(node *yaml.Node, depth int) error {
	if depth > maxMergeDepth {
		return errLimit{limit: maxMergeDepth}
	}
	if build.version == pyYAML605 {
		return build.flattenOnce(node, depth)
	}
	return build.flattenInPlace(node, depth)
}

// flattenOnce is flatten_mapping at PyYAML 6.0.5, step for step: it does nothing for a mapping
// flattened before, retags the `=` keys as strings, and removes every merge key but follows only
// the last, as it keeps them in a dict by their text. It collects a sequence's mappings from the
// last to the first, each as soon as it is flattened, and skips a pair whose key is the same node
// as an earlier one's. So the first mapping wins, but for a key node that two of the mappings
// share through an alias or a merge of their own, whose place is the one the later mapping gives it.
func (build *construction) flattenOnce(node *yaml.Node, depth int) error {
	if build.flattened[node] {
		return nil
	}
	items := build.items(node)
	if err := build.charge(len(items) / 2); err != nil {
		return err
	}
	var mergeValue *yaml.Node
	merges := 0
	for index := 0; index+1 < len(items); index += 2 {
		switch key := resolve(items[index]); build.tagOf(key) {
		case valueTag:
			build.retagged[key] = true
		case mergeTag:
			mergeValue = items[index+1]
			merges++
		}
	}
	if merges == 0 {
		build.flattened[node] = true
		return nil
	}
	build.differs = true
	own := make([]*yaml.Node, 0, len(items)-2*merges)
	for index := 0; index+1 < len(items); index += 2 {
		if build.tagOf(resolve(items[index])) != mergeTag {
			own = append(own, items[index], items[index+1])
		}
	}
	build.pairs[node] = &pairList{items: own}
	var merge []*yaml.Node
	seen := map[*yaml.Node]struct{}{}
	collect := func(source *yaml.Node) error {
		if err := build.flatten(source, depth+1); err != nil {
			return err
		}
		merged := build.items(source)
		if err := build.charge(len(merged)); err != nil {
			return err
		}
		merge = slices.Grow(merge, len(merged))
		for index := 0; index+1 < len(merged); index += 2 {
			key := resolve(merged[index])
			if _, found := seen[key]; !found {
				seen[key] = struct{}{}
				merge = append(merge, merged[index], merged[index+1])
			}
		}
		return nil
	}
	value := resolve(mergeValue)
	switch {
	case value == nil:
		return errMalformed{}
	case value.Kind == yaml.MappingNode:
		if err := collect(value); err != nil {
			return err
		}
	case value.Kind == yaml.SequenceNode:
		if err := build.charge(len(value.Content)); err != nil {
			return err
		}
		for _, item := range slices.Backward(value.Content) {
			source := resolve(item)
			if source == nil || source.Kind != yaml.MappingNode {
				return malformedAt(item)
			}
			if err := collect(source); err != nil {
				return err
			}
		}
	default:
		return malformedAt(value)
	}
	if len(merge) > 0 {
		build.pairs[node] = &pairList{items: append(merge, build.items(node)...)}
	}
	build.flattened[node] = true
	return nil
}

// flattenInPlace is flatten_mapping at PyYAML 6.0.3 and 6.0.4, step for step: it walks the mapping's current list by index, deletes each merge key in place before
// following it, flattens the mappings it names and collects their pairs, retags a `=` key as a
// string, and binds the mapping to the merged pairs followed by its own list as it then is. 6.0.3
// collects a sequence's mappings in reverse, each as its list is once all are flattened, so the
// first mapping's value wins. 6.0.4 collects each in order as soon as it is flattened, dropping a
// pair whose key is the same Python object as an earlier one's (keyIdentity), so the first
// wins only for such keys and the last for the others.
func (build *construction) flattenInPlace(node *yaml.Node, depth int) error {
	var merge []*yaml.Node
	// seen has the key identities 6.0.4 has merged into this mapping.
	var seen map[any]struct{}
	// The list is fetched again at each step, because following a merge can flatten this mapping
	// again and bind it to another list.
	for index := 0; index*2+1 < build.current(node).length(); {
		if err := build.charge(1); err != nil {
			return err
		}
		list := build.current(node)
		keyNode, valueNode := resolve(list.at(index*2)), list.at(index*2+1)
		switch build.tagOf(keyNode) {
		case mergeTag:
			build.differs = true
			build.list(node).remove(index * 2)
			// Merged pairs are charged before they are collected, so a merge past the budget
			// stops before it allocates.
			value := resolve(valueNode)
			switch {
			case value == nil:
				return errMalformed{}
			case value.Kind == yaml.MappingNode:
				if err := build.flatten(value, depth+1); err != nil {
					return err
				}
				items := build.items(value)
				if err := build.charge(len(items)); err != nil {
					return err
				}
				merge, seen = build.collect(merge, seen, items)
			case value.Kind == yaml.SequenceNode:
				var lists []*pairList
				if err := build.charge(len(value.Content)); err != nil {
					return err
				}
				for _, item := range value.Content {
					source := resolve(item)
					if source == nil || source.Kind != yaml.MappingNode {
						return malformedAt(item)
					}
					if err := build.flatten(source, depth+1); err != nil {
						return err
					}
					if build.version == pyYAML604 {
						items := build.items(source)
						if err := build.charge(len(items)); err != nil {
							return err
						}
						merge, seen = build.collect(merge, seen, items)
					} else {
						lists = append(lists, build.current(source))
					}
				}
				total := 0
				for _, list := range lists {
					list.compact()
					total += len(list.items)
				}
				if err := build.charge(total); err != nil {
					return err
				}
				merge = slices.Grow(merge, total)
				for reverse := len(lists) - 1; reverse >= 0; reverse-- {
					merge = append(merge, lists[reverse].items...)
				}
			default:
				return malformedAt(value)
			}
		case valueTag:
			build.retagged[keyNode] = true
			list.keep(index * 2)
			index++
		default:
			list.keep(index * 2)
			index++
		}
	}
	if len(merge) > 0 {
		build.pairs[node] = &pairList{items: append(merge, build.items(node)...), merged: true}
	} else {
		build.current(node).compact()
	}
	return nil
}

// collect appends a merged mapping's pairs to merge. 6.0.3 appends them all. 6.0.4 skips a pair
// whose key identity is in seen, and adds the others' to it.
func (build *construction) collect(merge []*yaml.Node, seen map[any]struct{},
	items []*yaml.Node) ([]*yaml.Node, map[any]struct{}) {
	if build.version != pyYAML604 {
		return append(merge, items...), seen
	}
	if seen == nil {
		seen = make(map[any]struct{}, len(items)/2)
	}
	merge = slices.Grow(merge, len(items))
	for index := 0; index+1 < len(items); index += 2 {
		identity := build.keyIdentity(items[index])
		if _, merged := seen[identity]; !merged {
			seen[identity] = struct{}{}
			merge = append(merge, items[index], items[index+1])
		}
	}
	return merge, seen
}

// keyIdentity stands for id(key_node.value), the identity of the Python object 6.0.4 compares.
// Each key node has its own object, which an alias shares because it is the same node, except
// that CPython returns one shared object for the empty string and for each one-character string
// below U+0100, which is what both PyYAML loaders give for such a key, plain, quoted, escaped or
// block, so equal keys of that kind are the same object. A mapping key's object is its pair list,
// a new one each time flatten_mapping merges into it.
func (build *construction) keyIdentity(key *yaml.Node) any {
	key = resolve(key)
	if key.Kind == yaml.ScalarNode {
		first, size := utf8.DecodeRuneInString(key.Value)
		if key.Value == "" || (size == len(key.Value) && first < 0x100) {
			return key.Value
		}
	}
	if list, bound := build.pairs[key]; bound && list.merged {
		return list
	}
	return key
}

// tagOf returns the tag PyYAML resolves for a node with no explicit tag: a `=` key
// flatten_mapping retagged is a string, a plain scalar takes the implicit resolvers' tag, any
// other scalar is a string, and a mapping or sequence takes yaml.v3's tag, !!map or !!seq.
func (build *construction) tagOf(node *yaml.Node) string {
	if build.retagged[node] {
		return "!!str"
	}
	if node.Kind != yaml.ScalarNode {
		return node.ShortTag()
	}
	if typed, found := build.scalars[node]; found {
		return resolvedTags[typed.tag]
	}
	if !plain(node) || (node.Value != "" && strings.IndexByte(resolverStarts, node.Value[0]) < 0) {
		return "!!str"
	}
	// The tag is kept, so the patterns are read once for each scalar, however many aliases or
	// merge keys reach it.
	build.typings++
	tag := implicitTag(node.Value)
	if index, known := resolvedTag(tag); known {
		build.scalars[node] = typedScalar{tag: index}
	}
	return tag
}

// bytesUntil returns the offset of the first of chars in text, or the length of text.
func bytesUntil(text []byte, chars string) int {
	if end := bytes.IndexAny(text, chars); end >= 0 {
		return end
	}
	return len(text)
}

// separators are white space and the line breaks yaml.v3 and libyaml count: a line feed, NEL, LS
// and PS. A CR is already a line feed (textMode).
const separators = " \t\n\u0085\u2028\u2029"

// lineBreaks are the line breaks among separators.
const lineBreaks = "\n\u0085\u2028\u2029"

// skipSpace skips the white space, line breaks and comments at the start of text. A comment
// starts at a `#` after white space, which an anchor always ends with here.
func skipSpace(text []byte) []byte {
	for {
		text = bytes.TrimLeft(text, separators)
		if !bytes.HasPrefix(text, []byte("#")) {
			return text
		}
		end := bytes.IndexAny(text, lineBreaks)
		if end < 0 {
			return nil
		}
		text = text[end:]
	}
}

// offsetOf converts yaml.v3's line and column, both counted from 1 and the column in
// characters, into a byte offset in data. yaml.v3 counts a line feed, NEL, LS or PS as a line
// break. The offsets are indexed once, so the offset of each scalar on a long line costs the same.
func (build *construction) offsetOf(line, column int) (int, bool) {
	if build.lineStarts == nil {
		build.indexLines()
	}
	if line < 1 || line > len(build.lineStarts) || column < 1 {
		return 0, false
	}
	lineEnd := len(build.data)
	if line < len(build.lineStarts) {
		lineEnd = build.lineStarts[line]
	}
	offset := build.lineStarts[line-1] + column - 1
	if build.charStarts != nil {
		char := build.lineChars[line-1] + column - 1
		if char >= len(build.charStarts) {
			return 0, false
		}
		offset = build.charStarts[char]
	}
	return offset, offset < lineEnd
}

// indexLines records where each line starts, and where each character starts when data is not
// all ASCII.
func (build *construction) indexLines() {
	build.lineStarts = []int{0}
	ascii := true
	for _, char := range build.data {
		if char >= utf8.RuneSelf {
			ascii = false
			break
		}
	}
	for offset := 0; offset < len(build.data); {
		char, size := utf8.DecodeRune(build.data[offset:])
		if !ascii {
			build.charStarts = append(build.charStarts, offset)
		}
		offset += size
		if char == '\n' || char == '\u0085' || char == '\u2028' || char == '\u2029' {
			build.lineStarts = append(build.lineStarts, offset)
			if !ascii {
				build.lineChars = append(build.lineChars, len(build.charStarts))
			}
		}
	}
	if !ascii {
		build.lineChars = append([]int{0}, build.lineChars...)
	}
}

// implicitTag is the tag PyYAML's implicit resolvers (resolver.py at PyYAML 6.0.3) give a plain
// scalar, the first resolver registered for its first character that matches it winning. A plain
// scalar never ends with a line break, which the patterns' `$` would also match before. `!`, `&`
// and `*` resolve as !!yaml, which SafeConstructor has no constructor for.
func implicitTag(text string) string {
	switch {
	case text == "":
		return "!!null"
	case yamlBoolRe.MatchString(text):
		return "!!bool"
	case yamlFloatRe.MatchString(text):
		return "!!float"
	case yamlIntRe.MatchString(text):
		return "!!int"
	case text == "<<":
		return mergeTag
	case yamlNullRe.MatchString(text):
		return "!!null"
	case yamlTimestampRe.MatchString(text):
		return "!!timestamp"
	case text == "=":
		return valueTag
	case text == "!" || text == "&" || text == "*":
		return yamlTag
	}
	return "!!str"
}

// scalarConstructs reports whether the constructor for a scalar's tag accepts its text. A merge
// key has no constructor where it is constructed, and a `=` key only once it is retagged.
func (build *construction) scalarConstructs(value, tag string) bool {
	switch tag {
	case "!!str", "!!null":
		return true
	case "!!bool":
		_, known := pyYAMLBools[strings.ToLower(value)]
		return known
	case "!!int":
		return pyYAMLInt(value)
	case "!!float":
		return pyYAMLFloat(value)
	case "!!timestamp":
		return pyYAMLTimestamp(value)
	}
	return false
}

// limitOf returns the limit an errLimit reached, or 0 for any other error.
func limitOf(err error) int {
	var reached errLimit
	if errors.As(err, &reached) {
		return reached.limit
	}
	return 0
}
