package precommit_hooks

import (
	"bytes"
	"errors"
	"io"
	"regexp"
	"slices"
	"strconv"
	"unicode/utf8"

	"gopkg.in/yaml.v3"

	"github.com/macadmins/osquery-extension/pkg/devclients"
)

// The parser reads .pre-commit-config.yaml as pre-commit 4.7.0 does: one YAML document loaded
// with PyYAML's safe loader (pre_commit/yaml.py), then checked against CONFIG_SCHEMA in
// pre_commit/clientlib.py. A file pre-commit refuses to load lists nothing. The checks below are
// the parts of that schema this table reads and the keys it requires. The README lists what is
// not checked.

// maxEntriesPerFile bounds the hook rows one configuration file can produce. pre-commit's own
// configuration lists about 20 hooks, and a large monorepo's a few hundred.
const maxEntriesPerFile = 2000

// maxRecordsPerFile bounds the repository, hook and merged mappings a parse visits, counted
// through aliases, so a file that names one large mapping many times through YAML aliases costs no
// more than the budget. A file under the size cap that writes each mapping out visits fewer.
const maxRecordsPerFile = 1 << 18

// maxKeysScanned bounds the mapping keys the lookups of one parse compare, so a mapping with many
// keys that aliases name many times cannot make the parse quadratic.
const maxKeysScanned = 1 << 20

// maxMergeDepth bounds how deep YAML merge keys (`<<`) are followed when a key is looked up.
// PyYAML follows them by recursion, so a chain past Python's recursion limit is one pre-commit
// refuses, and a chain past this bound is one this scan does not decide.
const maxMergeDepth = 256

// Value lengths past which a value is not reported.
const (
	maxHookIDLen          = 128
	maxRevLen             = 128
	maxHostLen            = 253
	maxRepoLen            = 2048
	maxLanguageVersionLen = 64
)

// The repo values pre-commit gives a meaning of its own (LOCAL and META in clientlib.py).
const (
	repoLocal = "local"
	repoMeta  = "meta"
)

// languages are the hook languages pre-commit 4.7.0 accepts: the keys of `languages` in
// pre_commit/all_languages.py, and `system` and `script`, which _translate_language in
// clientlib.py maps to `unsupported` and `unsupported_script`. A configuration is reported with
// the name it writes.
var languages = map[string]struct{}{
	"conda": {}, "coursier": {}, "dart": {}, "docker": {}, "docker_image": {}, "dotnet": {},
	"fail": {}, "golang": {}, "haskell": {}, "julia": {}, "lua": {}, "node": {}, "perl": {},
	"pygrep": {}, "python": {}, "r": {}, "ruby": {}, "rust": {}, "swift": {}, "unsupported": {},
	"unsupported_script": {}, "system": {}, "script": {},
}

// metaHookIDs are the hooks a `repo: meta` entry can name (_meta in clientlib.py).
var metaHookIDs = map[string]struct{}{
	"check-hooks-apply": {}, "check-useless-excludes": {}, "identity": {},
}

var (
	// PyYAML's implicit resolvers (resolver.py at PyYAML 6.0.3): a plain scalar that matches one
	// of these is a boolean, number, null or timestamp, not a string, so pre-commit's
	// cfgv.check_string refuses it where a string is required.
	yamlBoolRe  = regexp.MustCompile(`^(?:yes|Yes|YES|no|No|NO|true|True|TRUE|false|False|FALSE|on|On|ON|off|Off|OFF)$`)
	yamlFloatRe = regexp.MustCompile(`^(?:[-+]?(?:[0-9][0-9_]*)\.[0-9_]*(?:[eE][-+][0-9]+)?` +
		`|\.[0-9][0-9_]*(?:[eE][-+][0-9]+)?|[-+]?[0-9][0-9_]*(?::[0-5]?[0-9])+\.[0-9_]*` +
		`|[-+]?\.(?:inf|Inf|INF)|\.(?:nan|NaN|NAN))$`)
	yamlIntRe = regexp.MustCompile(`^(?:[-+]?0b[0-1_]+|[-+]?0[0-7_]+|[-+]?(?:0|[1-9][0-9_]*)` +
		`|[-+]?0x[0-9a-fA-F_]+|[-+]?[1-9][0-9_]*(?::[0-5]?[0-9])+)$`)
	yamlNullRe      = regexp.MustCompile(`^(?:~|null|Null|NULL|)$`)
	yamlTimestampRe = regexp.MustCompile(`^(?:[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]` +
		`|[0-9][0-9][0-9][0-9]-[0-9][0-9]?-[0-9][0-9]?(?:[Tt]|[ \t]+)[0-9][0-9]?:[0-9][0-9]` +
		`:[0-9][0-9](?:\.[0-9]*)?(?:[ \t]*(?:Z|[-+][0-9][0-9]?(?::[0-9][0-9])?))?)$`)

	// A hook id as hook repositories name them. pre-commit accepts any string, so an id outside
	// this grammar is dropped and counted rather than reported.
	hookIDRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._+-]*$`)
	// A git revision as a configuration pins one: a tag, a branch or a commit. Git refuses a ref
	// name with a space, `~`, `^`, `:`, `?`, `*`, `[`, a backslash or a control character
	// (git-check-ref-format), and this grammar is narrower still.
	revRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._/+-]*$`)
	// A language_version: a version number, a name such as python3.12, or default or system.
	// A path, which pre-commit accepts for python, is dropped and counted.
	languageVersionRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._+-]*$`)
)

// configHook is one hook a configuration lists, before publish checks it again.
type configHook struct {
	hookID, repo, rev, language, languageVersion string
	// hasLanguageVersion is set when the hook writes language_version, an empty one included.
	hasLanguageVersion bool
}

// configResult is what the parser made of one configuration file.
type configResult struct {
	Entries []hookEntry
	// Malformed is set when pre-commit would refuse the file, with the line of the node that
	// decided it, or 0 when there is none.
	Malformed bool
	ErrorLine int
	// Truncated is set when the file lists more hooks than this scan lists, or when a work budget
	// ran out before the whole file was checked, which lists nothing, because the rest of the file
	// can make pre-commit refuse it.
	Truncated bool
	// Dropped counts hooks not listed because a value that identifies the hook is outside its
	// grammar, too long or contains a known credential format.
	Dropped int
	// DroppedValues counts values not reported on a listed hook for the same reasons, and repo
	// locations that contain something that could be a credential.
	DroppedValues int
}

// errMalformed has the line of the node that makes a configuration one pre-commit refuses.
type errMalformed struct{ line int }

func (err errMalformed) Error() string { return "malformed pre-commit configuration" }

// errTruncated stops a parse that spent a work budget before the file was checked to the end.
var errTruncated = errors.New("pre-commit configuration past this scan's limits")

// malformedAt returns the refusal for node.
func malformedAt(node *yaml.Node) error {
	if node == nil {
		return errMalformed{}
	}
	return errMalformed{line: node.Line}
}

// parseConfig reads the hooks of one .pre-commit-config.yaml. cfgv's load_from_filename opens the
// file as UTF-8 and refuses one that does not decode, which yaml.v3 would read as UTF-16 from its
// byte order mark.
func parseConfig(data []byte) configResult {
	if !utf8.Valid(data) {
		return configResult{Malformed: true}
	}
	data = asYAML11(devclients.StripBOM(data))
	document, err := loadDocument(data)
	if err == nil {
		checker := treeChecker{anchors: map[string]struct{}{}, merges: map[*yaml.Node]bool{}}
		err = checker.check(document, 0, false)
	}
	if err != nil {
		return refused(err)
	}
	reader := configReader{strings: map[*yaml.Node]bool{}}
	err = reader.read(document)
	switch {
	case errors.Is(err, errTruncated):
		return configResult{Truncated: true}
	case err != nil:
		return refused(err)
	}
	reader.result.Truncated = reader.capped
	return reader.result
}

// refused is the result for a file pre-commit refuses.
func refused(err error) configResult {
	var malformed errMalformed
	errors.As(err, &malformed)
	return configResult{Malformed: true, ErrorLine: malformed.line}
}

// asYAML11 rewrites a `%YAML 1.2` directive in the prologue as `%YAML 1.1`, the same length, so
// line numbers are unchanged. libyaml, which PyYAML's CSafeLoader uses, accepts a 1.1 or 1.2
// directive and PyYAML types the document by YAML 1.1 either way, while yaml.v3 refuses 1.2. The
// prologue is the lines before the document: blank lines, comments and directives. The data is
// copied once, only when it has such a directive.
func asYAML11(data []byte) []byte {
	var rewritten []byte
	for offset := 0; offset < len(data); {
		end := bytes.IndexByte(data[offset:], '\n')
		if end < 0 {
			end = len(data) - offset
		}
		line := data[offset : offset+end]
		trimmed := bytes.TrimLeft(line, " \t\r")
		switch {
		case len(trimmed) == 0 || trimmed[0] == '#':
		case len(line) > 5 && bytes.HasPrefix(line, []byte("%YAML")) && (line[5] == ' ' || line[5] == '\t'):
			version := bytes.TrimLeft(line[5:], " \t")
			if bytes.HasPrefix(version, []byte("1.2")) &&
				(len(version) == 3 || bytes.IndexByte([]byte(" \t\r"), version[3]) >= 0) {
				if rewritten == nil {
					rewritten = bytes.Clone(data)
				}
				rewritten[offset+len(line)-len(version)+2] = '1'
			}
		case line[0] == '%':
		default:
			offset = len(data)
			continue
		}
		offset += end + 1
	}
	if rewritten == nil {
		return data
	}
	return rewritten
}

// loadDocument parses the one YAML document a file contains. yaml.load refuses a stream with a
// second document ("expected a single document in the stream"), and an empty stream loads as
// None, which CONFIG_SCHEMA refuses because it is not a mapping.
func loadDocument(data []byte) (*yaml.Node, error) {
	decoder := yaml.NewDecoder(bytes.NewReader(data))
	var document yaml.Node
	if err := decoder.Decode(&document); err != nil {
		return nil, errMalformed{line: syntaxLine(err)}
	}
	var second yaml.Node
	if err := decoder.Decode(&second); !errors.Is(err, io.EOF) {
		return nil, errMalformed{line: second.Line}
	}
	if document.Kind != yaml.DocumentNode || len(document.Content) != 1 {
		return nil, errMalformed{}
	}
	return document.Content[0], nil
}

// syntaxLine is the line a YAML syntax error names, or 0. The error text is never reported.
func syntaxLine(err error) int {
	match := yamlLineRe.FindStringSubmatch(err.Error())
	if match == nil {
		return 0
	}
	line, convErr := strconv.Atoi(match[1])
	if convErr != nil {
		return 0
	}
	return line
}

// yamlLineRe finds the line number yaml.v3 puts in a syntax error.
var yamlLineRe = regexp.MustCompile(`^yaml: line ([0-9]{1,8}):`)

// treeChecker refuses what makes PyYAML's safe loader raise anywhere in the document, since
// yaml.load composes and constructs every node before pre-commit reads any: an anchor defined
// twice, a node SafeConstructor cannot construct (constructs), a mapping key that is a mapping or
// a sequence, which Python cannot hash, and a merge key whose value is not a mapping or a sequence
// of mappings. Aliases are not followed, because the node an alias names is checked where it is
// written. The YAML parser limits nesting depth, and depth bounds the recursion here too.
type treeChecker struct {
	anchors map[string]struct{}
	// merges has the verdict for each merge value checked, by the node an alias names, so a
	// sequence that many merge keys name is checked once.
	merges map[*yaml.Node]bool
}

// maxYAMLDepth bounds the nesting the checker follows. yaml.v3 refuses a document nested past
// 10,000 levels, and a configuration nests about six.
const maxYAMLDepth = 10000

func (checker treeChecker) check(node *yaml.Node, depth int, isKey bool) error {
	if depth > maxYAMLDepth {
		return malformedAt(node)
	}
	if node.Kind == yaml.AliasNode {
		// A merge key that an alias names as a value has no constructor there.
		if target := resolve(node); !isKey && target != nil && target.Kind == yaml.ScalarNode &&
			target.ShortTag() == mergeTag {
			return malformedAt(node)
		}
		return nil
	}
	if node.Anchor != "" {
		// PyYAML's composer refuses a second definition ("found duplicate anchor").
		if _, defined := checker.anchors[node.Anchor]; defined {
			return malformedAt(node)
		}
		checker.anchors[node.Anchor] = struct{}{}
	}
	if !constructs(node, isKey) {
		return malformedAt(node)
	}
	if node.Kind == yaml.MappingNode {
		for index := 0; index+1 < len(node.Content); index += 2 {
			keyNode, value := node.Content[index], node.Content[index+1]
			if isMergeKey(keyNode) {
				if !checker.validMerge(value) {
					return malformedAt(value)
				}
			} else if key := resolve(keyNode); key == nil || key.Kind != yaml.ScalarNode {
				return malformedAt(keyNode)
			}
			if err := checker.check(keyNode, depth+1, true); err != nil {
				return err
			}
			if err := checker.check(value, depth+1, false); err != nil {
				return err
			}
		}
		return nil
	}
	for _, child := range node.Content {
		if err := checker.check(child, depth+1, false); err != nil {
			return err
		}
	}
	return nil
}

// validMerge reports whether a merge key's value is one SafeConstructor's flatten_mapping
// accepts: a mapping, or a sequence of mappings, through aliases.
func (checker treeChecker) validMerge(value *yaml.Node) bool {
	value = resolve(value)
	if value == nil {
		return false
	}
	if verdict, checked := checker.merges[value]; checked {
		return verdict
	}
	verdict := value.Kind == yaml.MappingNode || value.Kind == yaml.SequenceNode
	if value.Kind == yaml.SequenceNode {
		for _, item := range value.Content {
			if target := resolve(item); target == nil || target.Kind != yaml.MappingNode {
				verdict = false
				break
			}
		}
	}
	checker.merges[value] = verdict
	return verdict
}

// resolve follows an alias to the node it names. yaml.v3 refuses an alias to an anchor not yet
// defined, so an alias names a node written before it or one that contains it.
func resolve(node *yaml.Node) *yaml.Node {
	if node != nil && node.Kind == yaml.AliasNode {
		return node.Alias
	}
	return node
}

// plain reports whether a scalar has no quotes, block style or explicit tag, the only kind
// PyYAML's implicit resolvers apply to.
func plain(node *yaml.Node) bool {
	return node.Style&(yaml.TaggedStyle|yaml.DoubleQuotedStyle|yaml.SingleQuotedStyle|
		yaml.LiteralStyle|yaml.FoldedStyle) == 0
}

// isMergeKey reports whether a mapping key is one PyYAML's flatten_mapping merges: a node whose
// resolved tag is the merge tag, a plain `<<` or one tagged !!merge, written or named by an alias.
func isMergeKey(key *yaml.Node) bool {
	target := resolve(key)
	return target != nil && target.ShortTag() == mergeTag
}

// isMapping reports whether a node constructs as a Python dict, which cfgv.check_type requires
// where the schema reads a mapping: a mapping not tagged !!set.
func isMapping(node *yaml.Node) bool {
	return node != nil && node.Kind == yaml.MappingNode && node.ShortTag() == "!!map"
}

// configReader walks one document, with the work budgets shared by every mapping it visits.
type configReader struct {
	result configResult
	// capped is set once the file has more hooks than maxEntriesPerFile. The rest are still
	// checked, because one of them can make pre-commit refuse the file.
	capped  bool
	records int
	// scanned counts the mapping keys lookups have compared.
	scanned int
	// strings has, for each scalar typed so far, whether PyYAML constructs it as a str, so a
	// scalar that aliases name many times is typed once.
	strings map[*yaml.Node]bool
}

// visit counts one mapping against the record budget, and returns errTruncated once it is spent.
func (reader *configReader) visit() error {
	if reader.records >= maxRecordsPerFile {
		return errTruncated
	}
	reader.records++
	return nil
}

// stringValue returns a scalar's text when PyYAML constructs it as a Python str, which is what
// cfgv.check_string requires: a quoted or block scalar, one tagged !!str, or a plain scalar no
// implicit resolver claims. In a mapping key, isKey, a plain `=` or a scalar tagged !!value is a
// str too, because flatten_mapping retags it.
func (reader *configReader) stringValue(node *yaml.Node, isKey bool) (string, bool) {
	node = resolve(node)
	if node == nil || node.Kind != yaml.ScalarNode {
		return "", false
	}
	if isKey && (node.ShortTag() == valueTag || (plain(node) && node.Value == "=")) {
		return node.Value, true
	}
	isString, typed := reader.strings[node]
	if !typed {
		isString = scalarIsString(node)
		reader.strings[node] = isString
	}
	if !isString {
		return "", false
	}
	return node.Value, true
}

// scalarIsString types one scalar as stringValue describes.
func scalarIsString(node *yaml.Node) bool {
	if node.Style&yaml.TaggedStyle != 0 {
		return node.ShortTag() == "!!str"
	}
	if !plain(node) {
		return true
	}
	value := node.Value
	return !yamlBoolRe.MatchString(value) && !yamlFloatRe.MatchString(value) &&
		!yamlIntRe.MatchString(value) && !yamlNullRe.MatchString(value) &&
		!yamlTimestampRe.MatchString(value) && value != "<<" && value != "="
}

// lookup returns the value of key in a mapping as PyYAML constructs it: the last occurrence of
// the key written in the mapping, then the mappings its merge keys name, the first of a sequence
// first, each searched the same way. Keys are compared as the strings PyYAML constructs. path has
// the mappings whose merge keys led here. A merge back to one of them adds no key, because
// flatten_mapping removes a merge key before it follows it.
func (reader *configReader) lookup(mapping *yaml.Node, key string, path []*yaml.Node) (*yaml.Node, error) {
	if len(path) > maxMergeDepth {
		return nil, errTruncated
	}
	reader.scanned += len(mapping.Content) / 2
	if reader.scanned > maxKeysScanned {
		return nil, errTruncated
	}
	var found *yaml.Node
	var merges []*yaml.Node
	for index := 0; index+1 < len(mapping.Content); index += 2 {
		keyNode := mapping.Content[index]
		if isMergeKey(keyNode) {
			merges = append(merges, mapping.Content[index+1])
			continue
		}
		// The text is compared first, so the resolver patterns run only on a key that matches.
		if target := resolve(keyNode); target != nil && target.Value == key {
			if _, isString := reader.stringValue(target, true); isString {
				found = mapping.Content[index+1]
			}
		}
	}
	if found != nil {
		return found, nil
	}
	path = append(path, mapping)
	// PyYAML's flatten_mapping places merged pairs before the mapping's own, the first merge key's
	// first, so the mapping's own keys win, then a later merge key over an earlier one, and within
	// one sequence the first mapping over the rest.
	for merge := len(merges) - 1; merge >= 0; merge-- {
		value := resolve(merges[merge])
		sources := []*yaml.Node{value}
		if value.Kind == yaml.SequenceNode {
			sources = value.Content
		}
		for _, source := range sources {
			source = resolve(source)
			if slices.Contains(path, source) {
				continue
			}
			if err := reader.visit(); err != nil {
				return nil, err
			}
			value, err := reader.lookup(source, key, path)
			if err != nil || value != nil {
				return value, err
			}
		}
	}
	return nil, nil
}

// has reports whether a mapping has key, through its merge keys.
func (reader *configReader) has(mapping *yaml.Node, key string) (bool, error) {
	value, err := reader.lookup(mapping, key, nil)
	return value != nil, err
}

// optionalString returns the string value of an optional key and whether it is present, or the
// refusal when it is present and not a string.
func (reader *configReader) optionalString(mapping *yaml.Node, key string) (string, bool, error) {
	value, err := reader.lookup(mapping, key, nil)
	if err != nil || value == nil {
		return "", false, err
	}
	text, ok := reader.stringValue(value, false)
	if !ok {
		return "", false, malformedAt(value)
	}
	return text, true, nil
}

// requiredString returns the string value of a required key, or the refusal when the key is
// missing or not a string.
func (reader *configReader) requiredString(mapping *yaml.Node, key string) (string, error) {
	text, present, err := reader.optionalString(mapping, key)
	if err == nil && !present {
		return "", malformedAt(mapping)
	}
	return text, err
}

// sequence returns the items of a required sequence, which must construct as a Python list, or
// the refusal.
func (reader *configReader) sequence(mapping *yaml.Node, key string) ([]*yaml.Node, error) {
	value, err := reader.lookup(mapping, key, nil)
	if err != nil {
		return nil, err
	}
	value = resolve(value)
	if value == nil {
		return nil, malformedAt(mapping)
	}
	if value.Kind != yaml.SequenceNode || value.ShortTag() != "!!seq" {
		return nil, malformedAt(value)
	}
	return value.Content, nil
}

// stringKeys refuses a mapping with a key PyYAML does not construct as a str, its merged keys
// included. pre-commit's warn_unknown_keys_root and warn_unknown_keys_repo join the unknown keys
// of the top level and of each repository with ', '.join, which raises TypeError for any other
// key, so load_config fails. A hook's unknown keys are only logged, and are not checked.
func (reader *configReader) stringKeys(mapping *yaml.Node, path []*yaml.Node) error {
	if len(path) > maxMergeDepth {
		return errTruncated
	}
	reader.scanned += len(mapping.Content) / 2
	if reader.scanned > maxKeysScanned {
		return errTruncated
	}
	path = append(path, mapping)
	for index := 0; index+1 < len(mapping.Content); index += 2 {
		keyNode := mapping.Content[index]
		if !isMergeKey(keyNode) {
			if _, isString := reader.stringValue(keyNode, true); !isString {
				return malformedAt(keyNode)
			}
			continue
		}
		value := resolve(mapping.Content[index+1])
		sources := []*yaml.Node{value}
		if value.Kind == yaml.SequenceNode {
			sources = value.Content
		}
		for _, source := range sources {
			if source = resolve(source); slices.Contains(path, source) {
				continue
			}
			if err := reader.visit(); err != nil {
				return err
			}
			if err := reader.stringKeys(source, path); err != nil {
				return err
			}
		}
	}
	return nil
}

// read checks the top level and each repository, and lists each hook.
func (reader *configReader) read(root *yaml.Node) error {
	root = resolve(root)
	if !isMapping(root) {
		return malformedAt(root)
	}
	if err := reader.stringKeys(root, nil); err != nil {
		return err
	}
	repos, err := reader.sequence(root, "repos")
	if err != nil {
		return err
	}
	for _, item := range repos {
		if err := reader.visit(); err != nil {
			return err
		}
		if err := reader.readRepo(resolve(item)); err != nil {
			return err
		}
	}
	return nil
}

// readRepo checks one entry of `repos` against CONFIG_REPO_DICT and lists its hooks. `rev` is
// required for a hook repository and refused for local and meta, and `hooks` is required for
// every kind.
func (reader *configReader) readRepo(repo *yaml.Node) error {
	if !isMapping(repo) {
		return malformedAt(repo)
	}
	if err := reader.stringKeys(repo, nil); err != nil {
		return err
	}
	location, err := reader.requiredString(repo, "repo")
	if err != nil {
		return err
	}
	special := location == repoLocal || location == repoMeta
	var rev string
	if special {
		present, err := reader.has(repo, "rev")
		if err != nil {
			return err
		}
		if present {
			return malformedAt(repo)
		}
	} else if rev, err = reader.requiredString(repo, "rev"); err != nil {
		return err
	}
	hooks, err := reader.sequence(repo, "hooks")
	if err != nil {
		return err
	}
	for _, item := range hooks {
		if err := reader.visit(); err != nil {
			return err
		}
		hook, err := reader.readHook(resolve(item), location)
		if err != nil {
			return err
		}
		hook.repo, hook.rev = location, rev
		reader.add(hook)
	}
	return nil
}

// readHook checks one hook against CONFIG_HOOK_DICT, LOCAL_HOOK_DICT or META_HOOK_DICT, for the
// keys this table reads and the keys each requires.
func (reader *configReader) readHook(hook *yaml.Node, location string) (configHook, error) {
	if !isMapping(hook) {
		return configHook{}, malformedAt(hook)
	}
	id, err := reader.requiredString(hook, "id")
	if err != nil {
		return configHook{}, err
	}
	language, hasLanguage, err := reader.optionalString(hook, "language")
	if err != nil {
		return configHook{}, err
	}
	switch location {
	case repoLocal:
		// A local hook is a whole manifest entry, so name, entry and language are required.
		for _, key := range []string{"name", "entry"} {
			if _, err := reader.requiredString(hook, key); err != nil {
				return configHook{}, err
			}
		}
		if !hasLanguage {
			return configHook{}, malformedAt(hook)
		}
	case repoMeta:
		// A meta hook names one of pre-commit's own, cannot override entry, and runs as
		// `unsupported`.
		if _, known := metaHookIDs[id]; !known {
			return configHook{}, malformedAt(hook)
		}
		if present, err := reader.has(hook, "entry"); err != nil || present {
			return configHook{}, firstError(err, malformedAt(hook))
		}
		if hasLanguage && language != "unsupported" {
			return configHook{}, malformedAt(hook)
		}
	}
	if _, known := languages[language]; hasLanguage && !known {
		return configHook{}, malformedAt(hook)
	}
	languageVersion, hasLanguageVersion, err := reader.optionalString(hook, "language_version")
	if err != nil {
		return configHook{}, err
	}
	return configHook{hookID: id, language: language, languageVersion: languageVersion,
		hasLanguageVersion: hasLanguageVersion}, nil
}

// firstError returns err when it is set, and otherwise fallback.
func firstError(err, fallback error) error {
	if err != nil {
		return err
	}
	return fallback
}

// add checks a hook's values and lists it. A hook whose id, or for a hook repository whose
// revision, is outside its grammar is dropped and counted, an empty one included, and a language
// version or repo location that cannot be reported is left out and counted. Past
// maxEntriesPerFile hooks nothing more is listed or counted.
func (reader *configReader) add(hook configHook) {
	if len(reader.result.Entries) >= maxEntriesPerFile {
		reader.capped = true
		return
	}
	special := hook.repo == repoLocal || hook.repo == repoMeta
	if !validHookID(hook.hookID) || (!special && !validRev(hook.rev)) {
		reader.result.Dropped++
		return
	}
	entry := hookEntry{Source: sourceConfig, HookID: hook.hookID, Rev: hook.rev,
		Language: hook.language}
	location, clean := repoLocation(hook.repo)
	entry.RepoKind, entry.RepoHost = location.Kind, location.Host
	if !clean {
		reader.result.DroppedValues++
	}
	if hook.hasLanguageVersion {
		if validLanguageVersion(hook.languageVersion) {
			entry.LanguageVersion = hook.languageVersion
		} else {
			reader.result.DroppedValues++
		}
	}
	reader.result.Entries = append(reader.result.Entries, entry)
}
