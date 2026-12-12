package precommit_hooks

import (
	"bytes"
	"errors"
	"io"
	"regexp"
	"strconv"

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

// maxRecordsPerFile bounds the repository and hook mappings a parse visits, counted through
// aliases, so a file that names one large mapping many times through YAML aliases costs no more
// than one that writes each out.
const maxRecordsPerFile = 20000

// maxKeysScanned bounds the mapping keys the lookups of one parse compare, so a mapping with many
// keys that aliases name many times cannot make the parse quadratic.
const maxKeysScanned = 1 << 20

// maxMergeDepth bounds how deep YAML merge keys (`<<`) are followed when a key is looked up.
const maxMergeDepth = 16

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

// safeTags are the tags PyYAML's SafeConstructor constructs (constructor.py at PyYAML 6.0.3). A
// node with any other explicit tag makes yaml.load raise, so pre-commit refuses the file.
var safeTags = map[string]struct{}{
	"!!null": {}, "!!bool": {}, "!!int": {}, "!!float": {}, "!!binary": {}, "!!timestamp": {},
	"!!omap": {}, "!!pairs": {}, "!!set": {}, "!!str": {}, "!!seq": {}, "!!map": {},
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
}

// configResult is what the parser made of one configuration file.
type configResult struct {
	Entries []hookEntry
	// Malformed is set when pre-commit would refuse the file, with the line of the node that
	// decided it, or 0 when there is none.
	Malformed bool
	ErrorLine int
	// Truncated is set when the file lists more hooks, or more mappings, than this scan reads.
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

// malformedAt returns the refusal for node.
// errTruncated stops a parse that reached the entry cap or a record budget. What was listed
// before it is kept.
var errTruncated = errors.New("pre-commit configuration past this scan's limits")

func malformedAt(node *yaml.Node) error {
	if node == nil {
		return errMalformed{}
	}
	return errMalformed{line: node.Line}
}

// parseConfig reads the hooks of one .pre-commit-config.yaml.
func parseConfig(data []byte) configResult {
	data = devclients.StripBOM(data)
	document, err := loadDocument(data)
	if err == nil {
		err = checkTree(document, 0)
	}
	if err != nil {
		return refused(err)
	}
	reader := configReader{}
	err = reader.read(document)
	if errors.Is(err, errTruncated) {
		reader.result.Truncated = true
	} else if err != nil {
		return refused(err)
	}
	return reader.result
}

// refused is the result for a file pre-commit refuses.
func refused(err error) configResult {
	var malformed errMalformed
	errors.As(err, &malformed)
	return configResult{Malformed: true, ErrorLine: malformed.line}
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

// checkTree refuses what makes PyYAML's safe loader raise anywhere in the document, since
// yaml.load constructs every node before pre-commit reads any: a tag SafeConstructor does not
// know, a plain `=`, which resolves to the value tag it has no constructor for, a mapping key that
// is a mapping or a sequence, which Python cannot hash, and a merge key whose value is not a
// mapping or a sequence of mappings. Aliases are not followed, because the node an alias names is
// checked where it is written. The YAML parser limits nesting depth, and depth bounds the
// recursion here too.
func checkTree(node *yaml.Node, depth int) error {
	if depth > maxYAMLDepth {
		return malformedAt(node)
	}
	if node.Kind == yaml.AliasNode {
		return nil
	}
	if node.Style&yaml.TaggedStyle != 0 {
		if _, known := safeTags[node.ShortTag()]; !known {
			return malformedAt(node)
		}
	}
	if node.Kind == yaml.ScalarNode && plain(node) && node.Value == "=" {
		return malformedAt(node)
	}
	if node.Kind == yaml.MappingNode {
		for index := 0; index+1 < len(node.Content); index += 2 {
			key, value := resolve(node.Content[index]), node.Content[index+1]
			if key == nil || key.Kind == yaml.MappingNode || key.Kind == yaml.SequenceNode {
				return malformedAt(node.Content[index])
			}
			if isMergeKey(node.Content[index]) && !validMerge(value) {
				return malformedAt(value)
			}
		}
	}
	for _, child := range node.Content {
		if err := checkTree(child, depth+1); err != nil {
			return err
		}
	}
	return nil
}

// maxYAMLDepth bounds the nesting checkTree follows. yaml.v3 refuses a document nested past
// 10,000 levels, and a configuration nests about six.
const maxYAMLDepth = 10000

// validMerge reports whether a merge key's value is one SafeConstructor's flatten_mapping
// accepts: a mapping, or a sequence of mappings, through aliases.
func validMerge(value *yaml.Node) bool {
	value = resolve(value)
	if value == nil {
		return false
	}
	if value.Kind == yaml.MappingNode {
		return true
	}
	if value.Kind != yaml.SequenceNode {
		return false
	}
	for _, item := range value.Content {
		if target := resolve(item); target == nil || target.Kind != yaml.MappingNode {
			return false
		}
	}
	return true
}

// resolve follows an alias to the node it names. yaml.v3 refuses an alias to an anchor not yet
// defined, so an alias always names a node written before it and cannot name itself.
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

// isMergeKey reports whether a mapping key is the plain `<<` PyYAML treats as a merge.
func isMergeKey(key *yaml.Node) bool {
	return key.Kind == yaml.ScalarNode && plain(key) && key.Value == "<<"
}

// stringValue returns a scalar's text when PyYAML constructs it as a Python str, which is what
// cfgv.check_string requires: a quoted or block scalar, one tagged !!str, or a plain scalar no
// implicit resolver claims.
func stringValue(node *yaml.Node) (string, bool) {
	node = resolve(node)
	if node == nil || node.Kind != yaml.ScalarNode {
		return "", false
	}
	if node.Style&yaml.TaggedStyle != 0 {
		return node.Value, node.ShortTag() == "!!str"
	}
	if !plain(node) {
		return node.Value, true
	}
	value := node.Value
	if yamlBoolRe.MatchString(value) || yamlFloatRe.MatchString(value) ||
		yamlIntRe.MatchString(value) || yamlNullRe.MatchString(value) ||
		yamlTimestampRe.MatchString(value) || value == "<<" {
		return "", false
	}
	return value, true
}

// configReader walks one document, with the record budget shared by every mapping it visits.
type configReader struct {
	result  configResult
	records int
	// scanned counts the mapping keys lookups have compared.
	scanned int
}

// visit counts one mapping against the record budget, and returns errTruncated once it is spent.
func (reader *configReader) visit() error {
	if reader.records >= maxRecordsPerFile {
		return errTruncated
	}
	reader.records++
	return nil
}

// lookup returns the value of key in a mapping as PyYAML constructs it: the last occurrence of
// the key written in the mapping, then the mappings its merge keys name, the first of a sequence
// first, each searched the same way. Keys are compared as the strings PyYAML constructs.
func (reader *configReader) lookup(mapping *yaml.Node, key string, depth int) (*yaml.Node, error) {
	if depth > maxMergeDepth {
		return nil, malformedAt(mapping)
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
			if _, isString := stringValue(target); isString {
				found = mapping.Content[index+1]
			}
		}
	}
	if found != nil {
		return found, nil
	}
	// PyYAML's flatten_mapping places merged pairs before the mapping's own, the first merge key's
	// last, so the mapping's own keys win, then a later merge key over an earlier one, and within
	// one sequence the first mapping over the rest.
	for merge := len(merges) - 1; merge >= 0; merge-- {
		value := resolve(merges[merge])
		sources := []*yaml.Node{value}
		if value.Kind == yaml.SequenceNode {
			sources = value.Content
		}
		for _, source := range sources {
			if err := reader.visit(); err != nil {
				return nil, err
			}
			value, err := reader.lookup(resolve(source), key, depth+1)
			if err != nil || value != nil {
				return value, err
			}
		}
	}
	return nil, nil
}

// has reports whether a mapping has key, through its merge keys.
func (reader *configReader) has(mapping *yaml.Node, key string) (bool, error) {
	value, err := reader.lookup(mapping, key, 0)
	return value != nil, err
}

// requiredString returns the string value of a required key, or the refusal when the key is
// missing or not a string.
func (reader *configReader) requiredString(mapping *yaml.Node, key string) (string, error) {
	value, err := reader.lookup(mapping, key, 0)
	if err != nil {
		return "", err
	}
	if value == nil {
		return "", malformedAt(mapping)
	}
	text, ok := stringValue(value)
	if !ok {
		return "", malformedAt(value)
	}
	return text, nil
}

// optionalString returns the string value of an optional key, "" when it is absent, or the
// refusal when it is present and not a string.
func (reader *configReader) optionalString(mapping *yaml.Node, key string) (string, bool, error) {
	value, err := reader.lookup(mapping, key, 0)
	if err != nil || value == nil {
		return "", false, err
	}
	text, ok := stringValue(value)
	if !ok {
		return "", false, malformedAt(value)
	}
	return text, true, nil
}

// sequence returns the items of a required sequence, or the refusal.
func (reader *configReader) sequence(mapping *yaml.Node, key string) ([]*yaml.Node, error) {
	value, err := reader.lookup(mapping, key, 0)
	if err != nil {
		return nil, err
	}
	value = resolve(value)
	if value == nil {
		return nil, malformedAt(mapping)
	}
	if value.Kind != yaml.SequenceNode {
		return nil, malformedAt(value)
	}
	return value.Content, nil
}

// read checks the top level and each repository, and lists each hook.
func (reader *configReader) read(root *yaml.Node) error {
	root = resolve(root)
	if root.Kind != yaml.MappingNode {
		return malformedAt(root)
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
	if repo.Kind != yaml.MappingNode {
		return malformedAt(repo)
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
		if err := reader.add(hook); err != nil {
			return err
		}
	}
	return nil
}

// readHook checks one hook against CONFIG_HOOK_DICT, LOCAL_HOOK_DICT or META_HOOK_DICT, for the
// keys this table reads and the keys each requires.
func (reader *configReader) readHook(hook *yaml.Node, location string) (configHook, error) {
	if hook.Kind != yaml.MappingNode {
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
	languageVersion, _, err := reader.optionalString(hook, "language_version")
	if err != nil {
		return configHook{}, err
	}
	return configHook{hookID: id, language: language, languageVersion: languageVersion}, nil
}

// firstError returns err when it is set, and otherwise fallback.
func firstError(err, fallback error) error {
	if err != nil {
		return err
	}
	return fallback
}

// add checks a hook's values and lists it. A hook whose id, or whose repository's revision, is
// outside its grammar is dropped and counted, and a language version or repo location that
// cannot be reported is left out and counted.
func (reader *configReader) add(hook configHook) error {
	if len(reader.result.Entries) >= maxEntriesPerFile {
		return errTruncated
	}
	if !validHookID(hook.hookID) || (hook.rev != "" && !validRev(hook.rev)) {
		reader.result.Dropped++
		return nil
	}
	entry := hookEntry{Source: sourceConfig, HookID: hook.hookID, Rev: hook.rev,
		Language: hook.language}
	location, clean := repoLocation(hook.repo)
	entry.RepoKind, entry.RepoHost = location.Kind, location.Host
	if !clean {
		reader.result.DroppedValues++
	}
	if hook.languageVersion != "" {
		if validLanguageVersion(hook.languageVersion) {
			entry.LanguageVersion = hook.languageVersion
		} else {
			reader.result.DroppedValues++
		}
	}
	reader.result.Entries = append(reader.result.Entries, entry)
	return nil
}
