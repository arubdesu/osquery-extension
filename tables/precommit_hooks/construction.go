package precommit_hooks

import (
	"bytes"
	"errors"
	"strings"
	"unicode/utf8"

	"gopkg.in/yaml.v3"
)

// construction follows PyYAML 6.0.3's SafeConstructor over one document in the order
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
type construction struct {
	data []byte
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
	// tags has the resolved tag of each long scalar typed so far, so a scalar that aliases or
	// merge keys reach many times is typed once. A short one costs no more to type again.
	tags map[*yaml.Node]string
	// work counts the pairs flattened and constructed, against maxKeysScanned.
	work int
	// longTypings counts the long scalars typed, which tests read to show each is typed once.
	longTypings int
}

// pairList is one Python list of (key, value) pairs, written as key and value nodes in turn.
// flatten_mapping deletes from it in place, and binds the mapping to a new list when it merges.
type pairList struct{ items []*yaml.Node }

// errLimit stops a parse that spent a work budget before the file was checked to the end, with
// the limit it reached.
type errLimit struct{ limit int }

func (err errLimit) Error() string { return "pre-commit configuration past this scan's limits" }

// longScalar is the length past which a scalar's tag is memoized.
const longScalar = 32

func newConstruction(data []byte) *construction {
	return &construction{data: data, pairs: map[*yaml.Node]*pairList{},
		retagged: map[*yaml.Node]bool{}, constructed: map[*yaml.Node]bool{},
		tags: map[*yaml.Node]string{}}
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
// queued to be filled, and its tag is checked against what its constructor reads.
func (build *construction) construct(node *yaml.Node, isKey bool, queue *[]*yaml.Node) error {
	node = resolve(node)
	if node == nil {
		return errMalformed{}
	}
	tag := build.tagOf(node)
	switch node.Kind {
	case yaml.ScalarNode:
		if !build.scalarConstructs(node, tag) {
			return malformedAt(node)
		}
		return nil
	case yaml.MappingNode:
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
	for _, item := range node.Content {
		pair := resolve(item)
		if pair == nil || pair.Kind != yaml.MappingNode || len(pair.Content) != 2 {
			return malformedAt(item)
		}
		for _, part := range pair.Content {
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
		return list.items
	}
	return node.Content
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

// flatten is SafeConstructor.flatten_mapping at PyYAML 6.0.3, step for step: it walks the
// mapping's current list by index, deletes each merge key in place before following it, flattens
// the mappings it names and collects their pairs at that moment, the mappings of a sequence in
// reverse, retags a `=` key as a string, and binds the mapping to the merged pairs followed by its
// own list as it then is. Python follows a merge by recursion, so a chain past this scan's depth
// is one it does not decide.
func (build *construction) flatten(node *yaml.Node, depth int) error {
	if depth > maxMergeDepth {
		return errLimit{limit: maxMergeDepth}
	}
	var merge []*yaml.Node
	for index := 0; index*2+1 < len(build.items(node)); {
		if err := build.charge(1); err != nil {
			return err
		}
		items := build.items(node)
		keyNode, valueNode := resolve(items[index*2]), items[index*2+1]
		switch build.tagOf(keyNode) {
		case mergeTag:
			list := build.list(node)
			list.items = append(list.items[:index*2:index*2], list.items[index*2+2:]...)
			value, before := resolve(valueNode), len(merge)
			switch {
			case value == nil:
				return errMalformed{}
			case value.Kind == yaml.MappingNode:
				if err := build.flatten(value, depth+1); err != nil {
					return err
				}
				merge = append(merge, build.items(value)...)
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
					if bound, ok := build.pairs[source]; ok {
						lists = append(lists, bound)
					} else {
						lists = append(lists, &pairList{items: source.Content})
					}
				}
				for reverse := len(lists) - 1; reverse >= 0; reverse-- {
					merge = append(merge, lists[reverse].items...)
				}
			default:
				return malformedAt(value)
			}
			if err := build.charge(len(merge) - before); err != nil {
				return err
			}
		case valueTag:
			build.retagged[keyNode] = true
			index++
		default:
			index++
		}
	}
	if len(merge) > 0 {
		build.pairs[node] = &pairList{items: append(merge, build.items(node)...)}
	}
	return nil
}

// tagOf returns the tag PyYAML resolves for a node: a `=` key flatten_mapping retagged is a
// string, an explicit tag is the tag, a plain scalar, or a quoted or block one with the
// non-specific tag `!`, takes the implicit resolvers' tag, and any other scalar is a string.
// yaml.v3 does not keep `!`, so it is read from the source.
func (build *construction) tagOf(node *yaml.Node) string {
	if build.retagged[node] {
		return "!!str"
	}
	if node.Kind != yaml.ScalarNode || node.Style&yaml.TaggedStyle != 0 {
		return node.ShortTag()
	}
	if tag, typed := build.tags[node]; typed {
		return tag
	}
	tag := "!!str"
	if plain(node) || build.nonSpecific(node) {
		tag = implicitTag(node.Value)
	}
	if len(node.Value) > longScalar {
		build.tags[node] = tag
		build.longTypings++
	}
	return tag
}

// nonSpecific reports whether a quoted or block scalar is written with the non-specific tag `!`
// or `!<!>`, after its anchor if it has one. PyYAML's parser resolves such a scalar as a plain one
// (parse_node: implicit is (True, False) when the tag is `!`).
func (build *construction) nonSpecific(node *yaml.Node) bool {
	offset, ok := build.offsetOf(node.Line, node.Column)
	if !ok {
		return false
	}
	text := build.data[offset:]
	if bytes.HasPrefix(text, []byte("&")) {
		end := bytes.IndexAny(text, " \t\r\n")
		if end < 0 {
			return false
		}
		text = bytes.TrimLeft(text[end:], " \t\r\n")
	}
	if bytes.HasPrefix(text, []byte("!<!>")) {
		return true
	}
	return len(text) > 1 && text[0] == '!' && bytes.IndexByte([]byte(" \t\r\n"), text[1]) >= 0
}

// offsetOf converts yaml.v3's line and column, both counted from 1 and the column in
// characters, into a byte offset in data.
func (build *construction) offsetOf(line, column int) (int, bool) {
	if build.lineStarts == nil {
		build.lineStarts = []int{0}
		for index, char := range build.data {
			if char == '\n' {
				build.lineStarts = append(build.lineStarts, index+1)
			}
		}
	}
	if line < 1 || line > len(build.lineStarts) || column < 1 {
		return 0, false
	}
	offset := build.lineStarts[line-1]
	for range column - 1 {
		if offset >= len(build.data) {
			return 0, false
		}
		_, size := utf8.DecodeRune(build.data[offset:])
		offset += size
	}
	return offset, offset < len(build.data)
}

// implicitTag is the tag PyYAML's implicit resolvers (resolver.py at PyYAML 6.0.3) give a plain
// scalar, the first resolver registered for its first character that matches it winning. The
// patterns end in `$`, which in Python also matches before a final line break, which only a
// block scalar with the tag `!` can have.
func implicitTag(value string) string {
	text := strings.TrimSuffix(value, "\n")
	switch {
	case value == "":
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
	}
	return "!!str"
}

// scalarConstructs reports whether the constructor for a scalar's tag accepts its text. A merge
// key has no constructor where it is constructed, and a `=` key only once it is retagged.
func (build *construction) scalarConstructs(node *yaml.Node, tag string) bool {
	switch tag {
	case "!!str", "!!null":
		return true
	case "!!bool":
		_, known := pyYAMLBools[strings.ToLower(node.Value)]
		return known
	case "!!int":
		return pyYAMLInt(node.Value)
	case "!!float":
		return pyYAMLFloat(node.Value)
	case "!!timestamp":
		return pyYAMLTimestamp(node.Value)
	case "!!binary":
		return pyYAMLBinary(node.Value)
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
