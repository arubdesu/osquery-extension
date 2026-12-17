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
// again. A merge key's value is only flattened, never constructed, so its own tag is not checked,
// and the one-pair mappings of a !!omap or !!pairs are read as pairs, never constructed.
//
// PyYAML 6.0.3 and 6.0.4 differ only in flatten_mapping, and a construction follows one of them,
// as dedupe says. parseConfig constructs a document that merges with both and compares them.
type construction struct {
	data []byte
	// dedupe follows PyYAML 6.0.4's flatten_mapping, which keeps a merged pair only when no
	// earlier merged pair of the same mapping has a key whose Python string is the same object,
	// and does not reverse a merged sequence. Without it, the construction follows 6.0.3.
	dedupe bool
	// merged is set once flatten_mapping removed a merge key, which is when 6.0.3 and 6.0.4 can
	// construct the document differently.
	merged bool
	// pythonDependent is set once a scalar's constructor accepts its text on some CPython
	// releases pre-commit supports and refuses it on others.
	pythonDependent bool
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
	// pattern or reads the source, and whether its constructor accepted its text. constructs has
	// each other scalar and tag its constructor accepted, an explicit tag or that of a mapping that
	// leads to it. So a scalar that aliases or merge keys reach many times is typed once and
	// checked once for each tag, as PyYAML constructs an anchored node once, and the work a merge
	// key bomb costs is the pairs the work budget counts. A plain scalar whose first character no
	// resolver is registered for is a string, which is typed and checked with no work, and is not
	// kept, so a dense document keeps no entry for each of its words.
	scalars    map[*yaml.Node]typedScalar
	constructs map[checkedScalar]bool
	// root is the document's root node, and emptyPlaces has where each empty plain scalar in it
	// is, filled the first time one is needed.
	root        *yaml.Node
	emptyPlaces map[*yaml.Node]emptyPlace
	// explicit has the tag of each node yaml.v3 gives a tag starting with `!!`, read once.
	explicit map[*yaml.Node]string
	// prefixes has the prefix of each tag handle (tagPrefixes), read the first time a tag is.
	prefixes map[string]string
	// scalarValues has the text of each mapping with a scalar tag constructed so far: the value
	// of its `=` key when it was constructed. PyYAML keeps the object construct_object made for a
	// node and returns it for every alias, so a `=` key a later merge retags does not change it.
	scalarValues map[*yaml.Node]string
	// charStarts has the offset of each character in data when data is not all ASCII, and
	// lineChars the index in it of each line's first character.
	charStarts, lineChars []int
	// work counts the pairs flattened and constructed, and scanned the mapping keys the reader's
	// lookups compared, each against maxKeysScanned.
	work, scanned int
	// typings and checks count the scalars typed and the constructors run, and sourceReads the
	// scalars whose source was read for a non-specific tag, which tests read to show each is typed
	// and checked once.
	typings, checks, sourceReads int
}

// checkedScalar is a scalar and the tag its constructor accepted it for.
type checkedScalar struct {
	node *yaml.Node
	tag  string
}

// typedScalar is a scalar's resolved tag, an index into resolvedTags, and whether its
// constructor accepted its text for that tag.
type typedScalar struct {
	tag     uint8
	checked bool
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
		scalars: map[*yaml.Node]typedScalar{}, constructs: map[checkedScalar]bool{},
		explicit:     map[*yaml.Node]string{},
		scalarValues: map[*yaml.Node]string{}}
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
	build.root = root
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
// queued to be filled, and its tag is checked against what its constructor reads.
func (build *construction) construct(node *yaml.Node, isKey bool, queue *[]*yaml.Node) error {
	node = resolve(node)
	if node == nil {
		return errMalformed{}
	}
	tag := build.tagOf(node)
	switch node.Kind {
	case yaml.ScalarNode:
		if !build.checkScalar(node, tag) {
			return malformedAt(node)
		}
		return nil
	case yaml.MappingNode:
		if _, scalar := scalarTags[tag]; scalar {
			// construct_scalar reads a mapping as the value of its first `=` key, and constructs
			// none of its pairs, so the mapping is hashable. construct_yaml_timestamp then
			// matches node.value, a list, and raises TypeError. A mapping already constructed is
			// not constructed again, and a scalar that many such mappings lead to is checked
			// once for each tag.
			if _, seen := build.scalarValues[node]; seen {
				return nil
			}
			value, err := build.valueNode(node)
			if err != nil {
				return err
			}
			if tag == "!!timestamp" {
				return malformedAt(node)
			}
			if !build.checkScalar(value, tag) {
				return malformedAt(node)
			}
			build.scalarValues[node] = value.Value
			return nil
		}
		if tag != "!!map" && tag != "!!set" {
			return malformedAt(node)
		}
	case yaml.SequenceNode:
		if tag != "!!seq" && tag != "!!omap" && tag != "!!pairs" {
			return malformedAt(node)
		}
	default:
		return malformedAt(node)
	}
	// A dict, set or list is not hashable ("found unhashable key").
	if isKey {
		return malformedAt(node)
	}
	if !build.constructed[node] {
		build.constructed[node] = true
		*queue = append(*queue, node)
	}
	return nil
}

// checkScalar reports whether the constructor for tag accepts a scalar's text, running it once
// for each scalar and tag. A string or null constructor accepts any text. A refusal is not kept,
// as it refuses the file.
func (build *construction) checkScalar(node *yaml.Node, tag string) bool {
	if tag == "!!str" || tag == "!!null" {
		return true
	}
	typed, own := build.scalars[node]
	own = own && resolvedTags[typed.tag] == tag
	if (own && typed.checked) || build.constructs[checkedScalar{node, tag}] {
		return true
	}
	build.checks++
	if !build.scalarConstructs(node.Value, tag) {
		return false
	}
	if own {
		typed.checked = true
		build.scalars[node] = typed
	} else {
		build.constructs[checkedScalar{node, tag}] = true
	}
	return true
}

// fill resumes a container's constructor: a mapping's pairs after flatten_mapping, a sequence's
// items, or the one pair of each item of a !!omap or !!pairs.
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
	if build.tagOf(node) == "!!seq" {
		for _, item := range node.Content {
			if err := build.construct(item, false, queue); err != nil {
				return err
			}
		}
		return nil
	}
	// construct_yaml_omap and construct_yaml_pairs read each item as one (key, value) pair, so a
	// key there is neither a merge key nor retagged, and need not be hashable.
	// A mapping an earlier constructor flattened gives its pairs as they are then.
	for _, item := range node.Content {
		pair := resolve(item)
		if pair == nil || pair.Kind != yaml.MappingNode || len(build.items(pair)) != 2 {
			return malformedAt(item)
		}
		for _, part := range build.items(pair) {
			if err := build.construct(part, false, queue); err != nil {
				return err
			}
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

// flatten is SafeConstructor.flatten_mapping at PyYAML 6.0.3, or 6.0.4 with dedupe, step for
// step: it walks the mapping's current list by index, deletes each merge key in place before
// following it, flattens the mappings it names and collects their pairs, retags a `=` key as a
// string, and binds the mapping to the merged pairs followed by its own list as it then is. 6.0.3
// collects a sequence's mappings in reverse, each as its list is once all are flattened, so the
// first mapping's value wins. 6.0.4 collects each in order as soon as it is flattened, dropping a
// pair whose key is the same Python object as an earlier one's (keyIdentity), so the first
// wins only for such keys and the last for the others. Python follows a merge by recursion, so a
// chain past this scan's depth is one it does not decide.
func (build *construction) flatten(node *yaml.Node, depth int) error {
	if depth > maxMergeDepth {
		return errLimit{limit: maxMergeDepth}
	}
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
			build.merged = true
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
					if build.dedupe {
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
	if !build.dedupe {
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

// tagOf returns the tag PyYAML resolves for a node: a `=` key flatten_mapping retagged is a
// string, an explicit tag is the tag, a plain scalar, or a quoted or block one with the
// non-specific tag `!`, takes the implicit resolvers' tag, and any other scalar is a string.
// yaml.v3 does not keep `!`, so it is read from the source.
func (build *construction) tagOf(node *yaml.Node) string {
	if build.retagged[node] {
		return "!!str"
	}
	tagged, isPlain := node.Style&yaml.TaggedStyle != 0, plain(node)
	if tagged && strings.IndexByte(node.Tag, 0) >= 0 {
		// libyaml ends a tag at a percent-decoded NUL, as it joins the handle's prefix and the
		// suffix with strlen (parse_node in parser.c), and PyYAML reads it with
		// PyUnicode_FromString, while yaml.v3 keeps the rest. A tag that ends as `!` is the
		// non-specific tag.
		switch source := build.sourceTag(node); {
		case source == "":
			return node.ShortTag()
		case source == "!" && node.Kind == yaml.MappingNode:
			return "!!map"
		case source == "!" && node.Kind == yaml.SequenceNode:
			return "!!seq"
		case strings.HasPrefix(source, "!") && source != "!":
			// A tag whose text starts with `!`, as explicitTag keeps it.
			return "!<" + source + ">"
		case source != "!":
			return shortTag(source)
		}
		tagged = false
		isPlain = node.Style&(yaml.DoubleQuotedStyle|yaml.SingleQuotedStyle|yaml.LiteralStyle|
			yaml.FoldedStyle) == 0
	}
	if tagged && strings.HasPrefix(node.Tag, "!!") {
		return build.explicitTag(node)
	}
	if node.Kind != yaml.ScalarNode || tagged {
		return node.ShortTag()
	}
	if typed, found := build.scalars[node]; found {
		return resolvedTags[typed.tag]
	}
	tag := "!!str"
	switch {
	case isPlain && node.Value != "" && strings.IndexByte(resolverStarts, node.Value[0]) < 0:
		return tag
	case isPlain && node.Value == "" && build.emptyNonSpecific(node):
	case isPlain || build.nonSpecific(node):
		tag = implicitTag(node.Value)
	}
	// The tag is kept, so the patterns and the source are read once for each scalar, however
	// many aliases or merge keys reach it, its own anchor or a mapping's around it.
	build.typings++
	if index, known := resolvedTag(tag); known {
		build.scalars[node] = typedScalar{tag: index}
	}
	return tag
}

// nonSpecific reports whether a quoted or block scalar is written with the non-specific tag `!`,
// such as `!` alone, `!<!>` or `!<%21>`, after its anchor if it has one, and any comments and
// line breaks between the two. PyYAML's parser resolves such a scalar as a plain one
// (parse_node: implicit is (True, False) when the tag is `!`).
func (build *construction) nonSpecific(node *yaml.Node) bool {
	return build.sourceTag(node) == "!"
}

// emptyNonSpecific reports whether an empty plain scalar is written with the non-specific tag `!`.
// libyaml gives such a scalar no implicit resolution (parse_node in parser.c: implicit is 0 when
// the node has a tag and no text), so CSafeLoader constructs it as the string "", where a plain
// empty scalar with no tag is null.
//
// yaml.v3 places a node with an anchor or tag at its first one. It places an empty scalar with
// neither at the token after it, which is a `!` only when that `!` starts a mapping key that
// follows, as when `? name` with no value is followed by `! foo: 1`: the key token libyaml's
// scanner inserts before a simple key is the only token placed at a tag, and a simple key ends
// with `:` on its own line.
// An empty key with no tag is placed at a `:` or `?`, never at a `!`. So a `!` at the scalar is
// its own tag when the scalar is a mapping key, or when nothing but a comment or a flow indicator
// follows on the line, and is not when an anchor the scalar does not have or any text follows.
// An anchor and a tag on one line are one node's. In a flow collection a tag on a line after the
// anchor is the scalar's too, as libyaml's scanner allows no simple key after an anchor and a line
// break allows one only in the block context (yaml_parser_fetch_anchor and
// yaml_parser_scan_to_next_token in scanner.c). In the block context a tag on a line after the
// anchor is the scalar's only when nothing but a comment or a flow indicator follows it on its
// line, as otherwise it starts a simple key.
func (build *construction) emptyNonSpecific(node *yaml.Node) bool {
	build.sourceReads++
	offset, ok := build.offsetOf(node.Line, node.Column)
	if !ok {
		return false
	}
	text := build.data[offset:]
	if text[0] == '&' {
		if node.Anchor == "" {
			return false
		}
		text = bytes.TrimLeft(text[1+anchorLength(text[1:]):], " \t")
		if !bytes.HasPrefix(text, []byte("!")) {
			text = skipSpace(text)
			if !bytes.HasPrefix(text, []byte("!")) {
				return false
			}
			if !build.emptyPlace(node).inFlow && !lineEnds(afterTag(text)) {
				return false
			}
		}
		return build.nonSpecificText(text)
	}
	if text[0] != '!' {
		return false
	}
	switch after := afterTag(text); {
	case bytes.HasPrefix(after, []byte("&")):
		if node.Anchor == "" {
			return false
		}
	case build.emptyPlace(node).isKey, lineEnds(after):
	default:
		return false
	}
	return build.nonSpecificText(text)
}

// nonSpecificText reports whether the tag text starts with expands to the non-specific tag `!`.
func (build *construction) nonSpecificText(text []byte) bool {
	if build.prefixes == nil {
		build.prefixes = tagPrefixes(build.data)
	}
	return expandTag(text[:bytesUntil(text, separators)], build.prefixes) == "!"
}

// anchorLength returns the length of the anchor name text starts with: the letters, digits, `_`
// and `-` libyaml's scan_anchor takes.
func anchorLength(text []byte) int {
	for index, char := range text {
		if !(char >= '0' && char <= '9' || char >= 'A' && char <= 'Z' ||
			char >= 'a' && char <= 'z' || char == '_' || char == '-') {
			return index
		}
	}
	return len(text)
}

// afterTag returns the text after the tag text starts with and the spaces and tabs that follow.
func afterTag(text []byte) []byte {
	return bytes.TrimLeft(text[bytesUntil(text, separators):], " \t")
}

// lineEnds reports whether text is at a line break, a comment, the end of the file, or a flow
// indicator that ends a node.
func lineEnds(text []byte) bool {
	return len(text) == 0 || strings.IndexByte("#,]}", text[0]) >= 0 ||
		bytesUntil(text, lineBreaks) == 0
}

// emptyPlace is where an empty plain scalar is: whether it is a mapping key, and whether it is
// in a flow collection.
type emptyPlace struct {
	isKey, inFlow bool
}

// emptyPlace returns where an empty plain scalar is. The document is walked the first time.
// A block collection cannot be in a flow one, so a scalar is in the flow context exactly when
// the collection it is in is a flow collection.
func (build *construction) emptyPlace(node *yaml.Node) emptyPlace {
	if build.emptyPlaces == nil {
		build.emptyPlaces = map[*yaml.Node]emptyPlace{}
		stack := []*yaml.Node{build.root}
		for len(stack) > 0 {
			parent := stack[len(stack)-1]
			stack = stack[:len(stack)-1]
			if parent == nil || parent.Kind == yaml.AliasNode {
				continue
			}
			for index, child := range parent.Content {
				if child.Kind == yaml.ScalarNode && child.Value == "" && plain(child) &&
					parent.Kind != yaml.DocumentNode {
					build.emptyPlaces[child] = emptyPlace{
						isKey:  parent.Kind == yaml.MappingNode && index%2 == 0,
						inFlow: parent.Style&yaml.FlowStyle != 0,
					}
				}
				stack = append(stack, child)
			}
		}
	}
	return build.emptyPlaces[node]
}

// bytesUntil returns the offset of the first of chars in text, or the length of text.
func bytesUntil(text []byte, chars string) int {
	if end := bytes.IndexAny(text, chars); end >= 0 {
		return end
	}
	return len(text)
}

// sourceTag returns the tag a node is written with as libyaml reads it (expandTag), or "".
func (build *construction) sourceTag(node *yaml.Node) string {
	if build.prefixes == nil {
		build.prefixes = tagPrefixes(build.data)
	}
	return expandTag(build.tagText(node), build.prefixes)
}

// tagText returns the source from a node's tag on, after its anchor if it has one, and any
// comments and line breaks between the two, or nil when the node has no tag there.
func (build *construction) tagText(node *yaml.Node) []byte {
	build.sourceReads++
	offset, ok := build.offsetOf(node.Line, node.Column)
	if !ok {
		return nil
	}
	text := build.data[offset:]
	if bytes.HasPrefix(text, []byte("&")) {
		end := bytes.IndexAny(text, separators)
		if end < 0 {
			return nil
		}
		text = skipSpace(text[end:])
	}
	return text
}

// explicitTag returns the tag of a node yaml.v3 gives a tag starting with `!!`. That is a
// standard tag such as `!!str`, or a tag whose text starts with `!!`, such as `!<!!str>`,
// `!<%21!str>` or `!e!str` after `%TAG !e! !!`, which PyYAML keeps as libyaml reads it, so no
// constructor takes it. The tag is read from the source, once for each node.
func (build *construction) explicitTag(node *yaml.Node) string {
	if tag, read := build.explicit[node]; read {
		return tag
	}
	tag := node.ShortTag()
	if source := build.sourceTag(node); strings.HasPrefix(source, "!") {
		tag = "!<" + source + ">"
	}
	build.explicit[node] = tag
	return tag
}

// shortTag writes a tag in the standard namespace as `!!` and its suffix, as yaml.v3's ShortTag
// does, and any other tag unchanged.
func shortTag(tag string) string {
	if suffix, standard := strings.CutPrefix(tag, "tag:yaml.org,2002:"); standard {
		return "!!" + suffix
	}
	return tag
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
// scalar, the first resolver registered for its first character that matches it winning. The
// patterns end in `$`, which in Python also matches before a final line break, which only a
// quoted or block scalar with the tag `!` can have. Only the empty string is null by the empty
// alternative, as a line feed alone has no resolver registered for its first character. `!`,
// `&` and `*` resolve as !!yaml, which SafeConstructor has no constructor for.
func implicitTag(value string) string {
	text := strings.TrimSuffix(value, "\n")
	switch {
	case value == "":
		return "!!null"
	case value == "\n":
		return "!!str"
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

// scalarTags are the tags whose constructor calls construct_scalar.
var scalarTags = map[string]struct{}{"!!str": {}, "!!null": {}, "!!bool": {}, "!!int": {},
	"!!float": {}, "!!timestamp": {}, "!!binary": {}}

// scalarConstructs reports whether the constructor for a scalar's tag accepts its text. A merge
// key has no constructor where it is constructed, and a `=` key only once it is retagged. A
// !!binary, !!int or !!float text that one CPython release accepts and another refuses sets
// pythonDependent and is read on, so a refusal later in the document still refuses the file.
func (build *construction) scalarConstructs(value, tag string) bool {
	switch tag {
	case "!!str", "!!null":
		return true
	case "!!bool":
		_, known := pyYAMLBools[strings.ToLower(value)]
		return known
	case "!!int", "!!float":
		construct := pyYAMLInt
		if tag == "!!float" {
			construct = pyYAMLFloat
		}
		accepted := construct(value)
		if accepted && strings.ContainsFunc(value, isLaterDigit) {
			build.pythonDependent = true
		}
		return accepted
	case "!!timestamp":
		return pyYAMLTimestamp(value)
	case "!!binary":
		current, legacy := binaryDecoders(value)
		if current != legacy {
			build.pythonDependent = true
			return true
		}
		return current
	}
	return false
}

// valueText is SafeConstructor.construct_scalar on a node: a scalar's text, or for a mapping the
// value of its first key resolved as `=` in its pairs as they are then, read the same way
// whatever that value's tag. A mapping with no `=` key or a sequence raises ConstructorError, and
// a mapping that leads back to itself raises RecursionError, so the file is refused. A chain past
// this scan's depth is one it does not decide.
func (build *construction) valueText(node *yaml.Node) (string, error) {
	value, err := build.valueNode(node)
	if err != nil {
		return "", err
	}
	return value.Value, nil
}

// valueNode is the scalar node whose text valueText returns.
func (build *construction) valueNode(node *yaml.Node) (*yaml.Node, error) {
	var visited map[*yaml.Node]bool
	for depth := 0; node.Kind == yaml.MappingNode; depth++ {
		if depth > maxMergeDepth {
			return nil, errLimit{limit: maxMergeDepth}
		}
		if visited[node] {
			return nil, malformedAt(node)
		}
		if depth > 0 {
			if visited == nil {
				visited = map[*yaml.Node]bool{}
			}
			visited[node] = true
		}
		items := build.items(node)
		if err := build.charge(len(items) / 2); err != nil {
			return nil, err
		}
		var value *yaml.Node
		for index := 0; index+1 < len(items) && value == nil; index += 2 {
			if key := resolve(items[index]); key != nil && build.tagOf(key) == valueTag {
				value = resolve(items[index+1])
			}
		}
		if value == nil {
			return nil, malformedAt(node)
		}
		node = value
	}
	if node.Kind != yaml.ScalarNode {
		return nil, malformedAt(node)
	}
	return node, nil
}

// limitOf returns the limit an errLimit reached, or 0 for any other error.
func limitOf(err error) int {
	var reached errLimit
	if errors.As(err, &reached) {
		return reached.limit
	}
	return 0
}
