package precommit_hooks

import (
	"bytes"
	"errors"
	"io"
	"math/bits"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"

	"gopkg.in/yaml.v3"

	"github.com/macadmins/osquery-extension/pkg/devclients"
	"github.com/macadmins/osquery-extension/pkg/fsscan"
)

// The parser reads .pre-commit-config.yaml as pre-commit 4.7.0 does: one YAML document loaded
// with PyYAML's safe loader (pre_commit/yaml.py), then checked against CONFIG_SCHEMA in
// pre_commit/clientlib.py. A file pre-commit's loader refuses lists nothing. The checks below are
// the parts of that schema this table reads and the keys it requires, so a file the rest of the
// schema refuses, such as one whose minimum_pre_commit_version is above the installed
// pre-commit, is still listed. The README lists what is not checked.

// maxEntriesPerFile bounds the hook rows one configuration file can produce. pre-commit's own
// configuration lists about 20 hooks, and a large monorepo's a few hundred.
const maxEntriesPerFile = 2000

// maxRecordsPerFile bounds the repository and hook mappings a parse reads, counted through
// aliases, so a file that names one large list many times through YAML aliases costs no more than
// the budget. A file under the size cap that writes each mapping out reads fewer.
const maxRecordsPerFile = 1 << 18

// maxKeysScanned bounds the pairs one parse constructs, flattens and compares, each through
// aliases and merge keys, so a mapping with many keys that aliases or merge keys name many times
// cannot make the parse quadratic.
const maxKeysScanned = 1 << 20

// maxMergeDepth bounds how deep YAML merge keys (`<<`) are followed.
// PyYAML follows them by recursion, so a chain past Python's recursion limit is one pre-commit
// refuses, and a chain past this bound is one this scan does not decide.
const maxMergeDepth = 256

// Value lengths past which a value is not reported.
const (
	maxHookIDLen          = 128
	maxRevLen             = 128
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
	// The null resolver also matches the empty string, which implicitTag decides before any
	// pattern, as PyYAML picks resolvers by the first character and the empty string has none.
	yamlNullRe      = regexp.MustCompile(`^(?:~|null|Null|NULL)$`)
	yamlTimestampRe = regexp.MustCompile(`^(?:[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]` +
		`|[0-9][0-9][0-9][0-9]-[0-9][0-9]?-[0-9][0-9]?(?:[Tt]|[ \t]+)[0-9][0-9]?:[0-9][0-9]` +
		`:[0-9][0-9](?:\.[0-9]*)?(?:[ \t]*(?:Z|[-+][0-9][0-9]?(?::[0-9][0-9])?))?)$`)

	// A hook id as hook repositories and local hooks name them, words with single spaces between
	// them included, such as `go fmt`. A `:` joins two parts of a word, as in `test:unit`, and never
	// starts or ends one, so `token: x` is not an id. With no `/` or `@`, an id cannot contain a URL
	// or user information before a host. pre-commit accepts any string, so an id outside this
	// grammar is dropped and counted rather than reported.
	hookIDRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._+-]*(?::+[A-Za-z0-9._+-]+)*` +
		`(?: [A-Za-z0-9._+-]+(?::+[A-Za-z0-9._+-]+)*)*$`)
	// A number of eight digits or more before a `:`, as in a Telegram bot token, `123456789:AA...`. A
	// version or a step, as in `python:3:lint`, is shorter.
	numberThenColonRe = regexp.MustCompile(`[0-9]{8}:`)
	// A git revision as a configuration pins one: a tag, a branch or a commit. Git refuses a ref
	// name with a space, `~`, `^`, `:`, `?`, `*`, `[`, a backslash or a control character
	// (git-check-ref-format), and this grammar is narrower still.
	revRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._/+-]*$`)
	// A language_version: a version number, a name such as python3.12, or default or system, or
	// one version specifier such as >=3.11, which pre-commit passes to virtualenv as it is
	// written. A path, which pre-commit accepts for python, is dropped and counted.
	languageVersionRe = regexp.MustCompile(`^(?:[<>=!~]=|[<>])?[A-Za-z0-9][A-Za-z0-9._+-]*$`)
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
	// can make pre-commit refuse it. TruncatedLimit is the limit reached.
	Truncated      bool
	TruncatedLimit int
	// Dropped counts hooks not listed because a value that identifies the hook is outside its
	// grammar, too long or contains a known credential format.
	Dropped int
	// DroppedValues counts values not reported on a listed hook for the same reasons, and repo
	// locations that contain something that could be a credential.
	DroppedValues int
	// Undecided is set when one of PyYAML 6.0.3, 6.0.4 and 6.0.5 loads the file and another refuses
	// it, because of how each applies merge keys or of the limit 6.0.5 has on the places of a base
	// 60 integer, so the file lists nothing.
	Undecided bool
	// ByteOrderMarks counts the byte order marks after a single leading one, and
	// ByteOrderMarkLine is the line of the first, so the file lists nothing (bom.go).
	ByteOrderMarks, ByteOrderMarkLine int
	// UnreadableYAML counts the places that use YAML yaml.v3 reads differently from libyaml, or
	// that PyYAML's two loaders read differently, and UnreadableYAMLLine is the first, so the file
	// lists nothing (disagree.go).
	UnreadableYAML, UnreadableYAMLLine int
	// Project describes the project the file is in, and RootFailure is why its AtRepositoryRoot
	// could not be decided. Both are set after the parse (expandRepositoryRoot).
	Project     projectInfo
	RootFailure fsscan.ErrClass
	// seen counts the hooks offered to the listing, those past maxEntriesPerFile included, and
	// digest hashes each of them in turn, so two listings that differ only past the cap differ.
	seen   int
	digest uint64
	// Ambiguous counts hooks whose id, revision, language, language version or repository kind or
	// host depends on which of several merged mappings wins, where the PyYAML versions disagree. Such
	// a hook is not listed when its id, its revision or whether it is listed is undecided, and is
	// otherwise listed with the undecided values left out. A repository whose hooks list is
	// undecided counts each hook of the longer list.
	Ambiguous int
}

// errMalformed has the line of the node that makes a configuration one pre-commit refuses.
type errMalformed struct{ line int }

func (err errMalformed) Error() string { return "malformed pre-commit configuration" }

// malformedAt returns the refusal for node.
func malformedAt(node *yaml.Node) error {
	if node == nil {
		return errMalformed{}
	}
	return errMalformed{line: node.Line}
}

// parseConfig reads the hooks of one .pre-commit-config.yaml as PyYAML constructs it. cfgv's
// load_from_filename opens the file as UTF-8 and refuses one that does not decode, which yaml.v3
// would read as UTF-16 from its byte order mark.
func parseConfig(data []byte) configResult {
	if !utf8.Valid(data) {
		return configResult{Malformed: true}
	}
	data = textMode(devclients.StripBOM(data))
	if count, line := strayMarks(data); count > 0 {
		return configResult{ByteOrderMarks: count, ByteOrderMarkLine: line}
	}
	data = versionAsComment(data)
	// Directives, tags, tabs and escapes the loaders read differently list nothing (disagree.go).
	if count, line := directiveLines(data); count > 0 {
		return configResult{UnreadableYAML: count, UnreadableYAMLLine: line}
	}
	data, document, err := loadSlashEscapes(data)
	if limit := limitOf(err); limit > 0 {
		return configResult{Truncated: true, TruncatedLimit: limit}
	}
	if err != nil {
		count, line, limit := refusedText(data)
		if limit > 0 {
			return configResult{Truncated: true, TruncatedLimit: limit}
		}
		if count > 0 {
			return configResult{UnreadableYAML: count, UnreadableYAMLLine: line}
		}
		return refused(err)
	}
	err = checkAnchors(document, map[string]struct{}{}, 0)
	if limit := limitOf(err); limit > 0 {
		return configResult{Truncated: true, TruncatedLimit: limit}
	}
	first := newConstruction(data)
	// A duplicate anchor and `\'` are refused by both of PyYAML's loaders, so they are checked
	// before the text the loaders read differently.
	if err == nil {
		err = first.checkEscapes(document)
	}
	if err != nil {
		return refused(err)
	}
	if count, line := first.unreadable(document); count > 0 {
		return configResult{UnreadableYAML: count, UnreadableYAMLLine: line}
	}
	// The document is constructed as PyYAML 6.0.3 does, and again as 6.0.4 and 6.0.5 do when it has
	// something whose construction the versions differ in.
	builds := []*construction{first.sized(document)}
	reader := configReader{builds: builds}
	errs := []error{builds[0].run(document)}
	if limit := limitOf(errs[0]); limit > 0 {
		return configResult{Truncated: true, TruncatedLimit: limit}
	}
	if builds[0].differs {
		for _, version := range []pyYAMLVersion{pyYAML604, pyYAML605} {
			build := first.as(version)
			reader.builds = append(reader.builds, build)
			errs = append(errs, build.run(document))
		}
	}
	for version, runErr := range errs {
		if limit := limitOf(runErr); limit > 0 {
			return configResult{Truncated: true, TruncatedLimit: limit}
		}
		if runErr != nil {
			err = reader.fail(1<<version, runErr)
		}
	}
	if err == nil && reader.refused != reader.all() {
		err = reader.read(document)
	}
	if limit := limitOf(err); limit > 0 {
		return configResult{Truncated: true, TruncatedLimit: limit}
	}
	if err != nil {
		return refused(err)
	}
	if reader.refused != 0 {
		return configResult{Undecided: true}
	}
	if reader.capped {
		reader.result.Truncated, reader.result.TruncatedLimit = true, maxEntriesPerFile
	}
	return reader.result
}

// refused is the result for a file pre-commit refuses.
func refused(err error) configResult {
	var malformed errMalformed
	errors.As(err, &malformed)
	return configResult{Malformed: true, ErrorLine: malformed.line}
}

// textMode reads line breaks as Python's text mode does when cfgv opens the file, a CR LF or a
// CR alone becoming a line feed. The data is copied only when it has a CR.
func textMode(data []byte) []byte {
	if bytes.IndexByte(data, '\r') < 0 {
		return data
	}
	data = bytes.ReplaceAll(data, []byte("\r\n"), []byte("\n"))
	return bytes.ReplaceAll(data, []byte("\r"), []byte("\n"))
}

// loadDocument parses the one YAML document a file contains. yaml.load refuses a stream with a
// second document ("expected a single document in the stream"), and an empty stream loads as
// None, which CONFIG_SCHEMA refuses because it is not a mapping.
func loadDocument(data []byte) (*yaml.Node, error) {
	decoder := yaml.NewDecoder(bytes.NewReader(data))
	var document yaml.Node
	if err := decoder.Decode(&document); err != nil {
		if strings.Contains(err.Error(), "exceeded max depth of") {
			return nil, errLimit{limit: maxYAMLNesting}
		}
		return nil, errMalformed{line: syntaxLine(err)}
	}
	var second yaml.Node
	switch err := decoder.Decode(&second); {
	case err == nil:
		return nil, errMalformed{line: second.Line}
	case !errors.Is(err, io.EOF):
		return nil, errMalformed{line: syntaxLine(err)}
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

// checkAnchors refuses a document that defines an anchor twice, which PyYAML's composer refuses
// ("found duplicate anchor") and yaml.v3 accepts, an alias then naming the later node. Aliases
// are not followed. A node nested past maxYAMLNesting stops the check with errLimit, which also
// bounds the recursion here.
func checkAnchors(node *yaml.Node, anchors map[string]struct{}, depth int) error {
	if depth > maxYAMLNesting {
		return errLimit{limit: maxYAMLNesting}
	}
	if node.Kind == yaml.AliasNode {
		return nil
	}
	if node.Anchor != "" {
		if _, defined := anchors[node.Anchor]; defined {
			return malformedAt(node)
		}
		anchors[node.Anchor] = struct{}{}
	}
	for _, child := range node.Content {
		if err := checkAnchors(child, anchors, depth+1); err != nil {
			return err
		}
	}
	return nil
}

// checkEscapes refuses a document with `\'` in a double-quoted scalar, which yaml.v3 3.0.1 reads
// as `'` and libyaml 0.2.5 refuses ("found unknown escape character" in
// yaml_parser_scan_flow_scalar), as PyYAML's pure-Python scanner does. Each double-quoted scalar's
// source is read once from its opening quote, after any anchor, tag and comments before it, to its
// closing quote, so the scan is linear in the file. Aliases are not followed. checkAnchors has
// bounded the depth.
func (build *construction) checkEscapes(root *yaml.Node) error {
	stack := []*yaml.Node{root}
	for len(stack) > 0 {
		node := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		if node.Kind == yaml.AliasNode {
			continue
		}
		stack = append(stack, node.Content...)
		if node.Kind != yaml.ScalarNode || node.Style&yaml.DoubleQuotedStyle == 0 {
			continue
		}
		offset, ok := build.offsetOf(node.Line, node.Column)
		if !ok {
			continue
		}
		text := build.data[offset:]
		// An anchor and a tag, in either order, end at white space or, for a tag, at the quote,
		// which no tag character is.
		for range 2 {
			if len(text) > 0 && (text[0] == '&' || text[0] == '!') {
				text = skipSpace(text[bytesUntil(text, separators+"\""):])
			}
		}
		if len(text) == 0 || text[0] != '"' {
			continue
		}
		for index := 1; index < len(text); index++ {
			switch text[index] {
			case '"':
				index = len(text)
			case '\\':
				if index+1 < len(text) && text[index+1] == '\'' {
					return malformedAt(node)
				}
				index++
			}
		}
	}
	return nil
}

// maxYAMLNesting bounds how deep mappings and sequences nest, a top-level collection being at
// depth 0. PyYAML's pure-Python composer, which pre-commit uses when PyYAML has no libyaml,
// recurses through compose_node and compose_sequence_node or compose_mapping_node for each level
// (composer.py in PyYAML 6.0.3), so with Python's default recursion limit of 1,000 it refuses a
// document nested about 490 deep with RecursionError, which pre-commit reports as an invalid
// configuration, while CSafeLoader composes it in C and loads it. A document nested past this
// bound is not decided and lists nothing, and below it the composer uses at most about 520 frames.
// yaml.v3 refuses a document nested past 10,000 levels ("exceeded max depth"), which is past this
// bound too. A configuration nests about six.
const maxYAMLNesting = 256

// resolve follows an alias to the node it names, the same node PyYAML's composer returns for it.
func resolve(node *yaml.Node) *yaml.Node {
	if node != nil && node.Kind == yaml.AliasNode {
		return node.Alias
	}
	return node
}

// plain reports whether a scalar has no quotes, block style or explicit tag, the only kind
// PyYAML's implicit resolvers apply to without the tag `!`.
func plain(node *yaml.Node) bool {
	return node.Style&(yaml.TaggedStyle|yaml.DoubleQuotedStyle|yaml.SingleQuotedStyle|
		yaml.LiteralStyle|yaml.FoldedStyle) == 0
}

// configReader reads the constructed document, with the work budgets shared by every mapping it
// visits.
//
// A document the versions can construct differently is read once for each PyYAML version's
// construction, a version's bit in a mask being 1 << version. Where every version reads the same
// sequence of repositories or hooks, each item is read in all of them and the hook's values are
// compared. Where they read different sequences, each version's is read on its own and the hooks
// each lists are compared. A version that refuses the file stops being read, and the file is
// refused when all do.
type configReader struct {
	result configResult
	// builds has the construction of each version, and build the one being read.
	builds []*construction
	build  *construction
	// refused has the bit of each version that refused the file, and errs the refusal of each.
	refused int
	errs    [pyYAMLVersions]error
	// capped is set once the file has more hooks than maxEntriesPerFile. The rest are still
	// checked, because one of them can make pre-commit refuse the file. listedBefore counts the
	// hooks listed before the sequence each version is reading on its own.
	capped       bool
	listedBefore int
	records      int
	// locations has what repoLocation reads from each distinct repository location, so a
	// location named by many hooks, through aliases or a merge key, is read once.
	locations map[string]readLocation
	// verdicts has whether each distinct hook id, revision and language version can be reported,
	// so a value named by many hooks, through aliases or a merge key, is checked once, and
	// valueChecks counts the checks run.
	verdicts    map[checkedValue]bool
	valueChecks int
	// keyBytes counts the bytes of the values looked up in verdicts and locations, which a map
	// lookup hashes in full.
	keyBytes int
}

// checkedValue is a value and which of a hook's values it is.
type checkedValue struct {
	field hookField
	value string
}

// hookField names the hook values slotOf checks.
type hookField uint8

const (
	fieldHookID hookField = iota
	fieldRev
	fieldLanguageVersion
)

// hookFieldChecks has the check each hook value is given.
var hookFieldChecks = [...]func(string) bool{
	fieldHookID:          validHookID,
	fieldRev:             validRev,
	fieldLanguageVersion: validLanguageVersion,
}

// hookFieldMaxLen has the longest value each check accepts.
var hookFieldMaxLen = [...]int{
	fieldHookID:          maxHookIDLen,
	fieldRev:             maxRevLen,
	fieldLanguageVersion: maxLanguageVersionLen,
}

// valid reports whether a hook value can be reported, running its check once for each distinct
// value. A value longer than its check accepts is refused from its length before the lookup, so
// one that many hooks name through aliases is not hashed in full for each.
func (reader *configReader) valid(field hookField, value string) bool {
	if len(value) > hookFieldMaxLen[field] {
		return false
	}
	reader.keyBytes += len(value)
	key := checkedValue{field: field, value: value}
	verdict, found := reader.verdicts[key]
	if !found {
		reader.valueChecks++
		verdict = hookFieldChecks[field](value)
		if reader.verdicts == nil {
			reader.verdicts = map[checkedValue]bool{}
		}
		reader.verdicts[key] = verdict
	}
	return verdict
}

// readLocation is what repoLocation returns for one location.
type readLocation struct {
	location location
	clean    bool
}

// all is the mask of every version read.
func (reader *configReader) all() int { return 1<<len(reader.builds) - 1 }

// fail records that a version refuses the file. It returns a work limit at once, and a refusal
// once every version has refused, that of the first version.
func (reader *configReader) fail(bit int, err error) error {
	if limitOf(err) > 0 {
		return err
	}
	reader.refused |= bit
	if version := firstOf(bit); reader.errs[version] == nil {
		reader.errs[version] = err
	}
	if reader.refused != reader.all() {
		return nil
	}
	return reader.errs[0]
}

// versions runs step for each version in mask that has not refused the file, with build set to
// that version's construction, and returns the mask of those step succeeded in. A step that fails
// is a refusal in that version.
func (reader *configReader) versions(mask int, step func(version int) error) (int, error) {
	succeeded := 0
	for version, build := range reader.builds {
		bit := 1 << version
		if mask&bit == 0 || reader.refused&bit != 0 {
			continue
		}
		reader.build = build
		if err := step(version); err != nil {
			if stop := reader.fail(bit, err); stop != nil {
				return 0, stop
			}
			continue
		}
		succeeded |= bit
	}
	return succeeded, nil
}

// firstOf returns the first version in mask, which is not 0.
func firstOf(mask int) int { return bits.TrailingZeros(uint(mask)) }

// several reports whether mask has more than one version.
func several(mask int) bool { return mask&(mask-1) != 0 }

// sameNode reports whether the versions in mask, which is not 0, read the same node.
func sameNode(mask int, nodes [pyYAMLVersions]*yaml.Node) bool {
	first := resolve(nodes[firstOf(mask)])
	for version, node := range nodes {
		if mask&(1<<version) != 0 && resolve(node) != first {
			return false
		}
	}
	return true
}

// sameListing reports whether two versions list the same hooks with the same counts, those past
// maxEntriesPerFile included.
func sameListing(first, second configResult) bool {
	return slices.Equal(first.Entries, second.Entries) && first.Dropped == second.Dropped &&
		first.DroppedValues == second.DroppedValues && first.seen == second.seen &&
		first.digest == second.digest
}

// apart reads a sequence the versions in mask disagree on, each version's on its own with walk,
// and lists the hooks only when every version lists the same ones with the same counts. Otherwise
// each hook of the longest sequence is counted as ambiguous, those past maxEntriesPerFile
// included, none is listed, and the file is capped when any sequence reaches the cap. With one
// version in mask, walk lists as usual.
func (reader *configReader) apart(mask int, walk func(version int) error) error {
	if !several(mask) {
		_, err := reader.versions(mask, walk)
		return err
	}
	saved, savedCapped := reader.result, reader.capped
	var listings [pyYAMLVersions]configResult
	var capped [pyYAMLVersions]bool
	succeeded, err := reader.versions(mask, func(version int) error {
		reader.result, reader.capped, reader.listedBefore = configResult{}, false, len(saved.Entries)
		walkErr := walk(version)
		listings[version], capped[version] = reader.result, reader.capped
		return walkErr
	})
	reader.result, reader.capped, reader.listedBefore = saved, savedCapped, 0
	if err != nil || succeeded == 0 {
		return err
	}
	// Once a version has refused, the file is undecided whatever the others list.
	kept := firstOf(succeeded)
	same, longest, anyCapped := true, 0, false
	for version, listing := range listings {
		if succeeded&(1<<version) != 0 {
			same = same && sameListing(listings[kept], listing) && capped[version] == capped[kept]
			longest = max(longest, listing.seen)
			anyCapped = anyCapped || capped[version]
		}
	}
	if !same {
		reader.result.Ambiguous += longest
		reader.capped = reader.capped || anyCapped
		return nil
	}
	reader.result.Entries = append(reader.result.Entries, listings[kept].Entries...)
	reader.result.Dropped += listings[kept].Dropped
	reader.result.DroppedValues += listings[kept].DroppedValues
	reader.capped = reader.capped || capped[kept]
	return nil
}

// visit counts one mapping against the record budget, and returns errLimit once it is spent.
func (reader *configReader) visit() error {
	if reader.records >= maxRecordsPerFile {
		return errLimit{limit: maxRecordsPerFile}
	}
	reader.records++
	return nil
}

// isMapping reports whether a node constructs as a Python dict, which cfgv.check_type requires
// where the schema reads a mapping: a mapping not tagged !!set.
func (reader *configReader) isMapping(node *yaml.Node) bool {
	return node != nil && node.Kind == yaml.MappingNode && reader.build.tagOf(node) == "!!map"
}

// stringValue returns a node's text when PyYAML constructs it as a Python str, which is what
// cfgv.check_string requires.
func (reader *configReader) stringValue(node *yaml.Node) (string, bool) {
	node = resolve(node)
	if node == nil || node.Kind != yaml.ScalarNode || reader.build.tagOf(node) != "!!str" {
		return "", false
	}
	return node.Value, true
}

// lookup returns the value of key in a constructed mapping: the last pair with that key in the
// pairs flatten_mapping left, as dict construction keeps the last. Keys are compared as the
// strings PyYAML constructs.
func (reader *configReader) lookup(mapping *yaml.Node, key string) (*yaml.Node, error) {
	items := reader.build.items(mapping)
	reader.build.scanned += len(items) / 2
	if reader.build.scanned > maxKeysScanned {
		return nil, errLimit{limit: maxKeysScanned}
	}
	var found *yaml.Node
	for index := 0; index+1 < len(items); index += 2 {
		// A scalar's text is compared first, so a key is typed only when it matches.
		target := resolve(items[index])
		if target == nil || (target.Kind == yaml.ScalarNode && target.Value != key) {
			continue
		}
		if text, isString := reader.stringValue(target); isString && text == key {
			found = items[index+1]
		}
	}
	return found, nil
}

// has reports whether a mapping has key.
func (reader *configReader) has(mapping *yaml.Node, key string) (bool, error) {
	value, err := reader.lookup(mapping, key)
	return value != nil, err
}

// optionalString returns the string value of an optional key and whether it is present, or the
// refusal when it is present and not a string.
func (reader *configReader) optionalString(mapping *yaml.Node, key string) (string, bool, error) {
	value, err := reader.lookup(mapping, key)
	if err != nil || value == nil {
		return "", false, err
	}
	text, ok := reader.stringValue(value)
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

// sequence returns a required sequence, which must construct as a Python list, or
// the refusal.
func (reader *configReader) sequence(mapping *yaml.Node, key string) (*yaml.Node, error) {
	value, err := reader.lookup(mapping, key)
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
	return value, nil
}

// stringKeys refuses a mapping with a key PyYAML does not construct as a str, its merged keys
// included. pre-commit's warn_unknown_keys_root and warn_unknown_keys_repo join the unknown keys
// of the top level and of each repository with ', '.join, which raises TypeError for any other
// key, so load_config fails. A hook's unknown keys are only logged, and are not checked.
func (reader *configReader) stringKeys(mapping *yaml.Node) error {
	items := reader.build.items(mapping)
	reader.build.scanned += len(items) / 2
	if reader.build.scanned > maxKeysScanned {
		return errLimit{limit: maxKeysScanned}
	}
	for index := 0; index+1 < len(items); index += 2 {
		if _, isString := reader.stringValue(items[index]); !isString {
			return malformedAt(items[index])
		}
	}
	return nil
}

// read checks the top level and each repository, and lists each hook.
func (reader *configReader) read(root *yaml.Node) error {
	if reader.builds == nil {
		reader.builds = []*construction{reader.build}
	}
	root = resolve(root)
	var repos [pyYAMLVersions]*yaml.Node
	succeeded, err := reader.versions(reader.all(), func(version int) error {
		if !reader.isMapping(root) {
			return malformedAt(root)
		}
		if err := reader.stringKeys(root); err != nil {
			return err
		}
		var err error
		repos[version], err = reader.sequence(root, "repos")
		return err
	})
	if err != nil || succeeded == 0 {
		return err
	}
	walk := func(mask int, items []*yaml.Node) error {
		for _, item := range items {
			if err := reader.visit(); err != nil {
				return err
			}
			if err := reader.readRepo(resolve(item), mask); err != nil {
				return err
			}
		}
		return nil
	}
	if sameNode(succeeded, repos) {
		return walk(succeeded, resolve(repos[firstOf(succeeded)]).Content)
	}
	return reader.apart(succeeded, func(version int) error {
		return walk(1<<version, resolve(repos[version]).Content)
	})
}

// readRepo checks one entry of `repos` against CONFIG_REPO_DICT, in each version in mask, and
// lists its hooks. `rev` is required for a hook repository and refused for local and meta, and
// `hooks` is required for every kind.
func (reader *configReader) readRepo(repo *yaml.Node, mask int) error {
	var locations, revs [pyYAMLVersions]string
	var hooks [pyYAMLVersions]*yaml.Node
	succeeded, err := reader.versions(mask, func(version int) error {
		var err error
		locations[version], revs[version], hooks[version], err = reader.repoValues(repo)
		return err
	})
	if err != nil || succeeded == 0 {
		return err
	}
	if !sameNode(succeeded, hooks) {
		return reader.apart(succeeded, func(version int) error {
			for _, item := range resolve(hooks[version]).Content {
				if err := reader.visit(); err != nil {
					return err
				}
				hook, err := reader.readHook(resolve(item), locations[version])
				if err != nil {
					return err
				}
				hook.repo, hook.rev = locations[version], revs[version]
				reader.add(reader.slotOf(hook))
			}
			return nil
		})
	}
	for _, item := range resolve(hooks[firstOf(succeeded)]).Content {
		if err := reader.visit(); err != nil {
			return err
		}
		var slots [pyYAMLVersions]hookSlot
		listed, err := reader.versions(succeeded, func(version int) error {
			hook, err := reader.readHook(resolve(item), locations[version])
			hook.repo, hook.rev = locations[version], revs[version]
			slots[version] = reader.slotOf(hook)
			return err
		})
		if err != nil {
			return err
		}
		if listed == 0 {
			continue
		}
		slot := slots[firstOf(listed)]
		for version := firstOf(listed) + 1; version < len(slots); version++ {
			if listed&(1<<version) != 0 {
				slot = combine(slot, slots[version])
			}
		}
		reader.add(slot)
	}
	return nil
}

// repoValues returns a repository's location, its revision and its hooks sequence, or the
// refusal.
func (reader *configReader) repoValues(repo *yaml.Node) (string, string, *yaml.Node, error) {
	if !reader.isMapping(repo) {
		return "", "", nil, malformedAt(repo)
	}
	if err := reader.stringKeys(repo); err != nil {
		return "", "", nil, err
	}
	location, err := reader.requiredString(repo, "repo")
	if err != nil {
		return "", "", nil, err
	}
	var rev string
	if location == repoLocal || location == repoMeta {
		present, err := reader.has(repo, "rev")
		if err != nil {
			return "", "", nil, err
		}
		if present {
			return "", "", nil, malformedAt(repo)
		}
	} else if rev, err = reader.requiredString(repo, "rev"); err != nil {
		return "", "", nil, err
	}
	hooks, err := reader.sequence(repo, "hooks")
	return location, rev, hooks, err
}

// readHook checks one hook against CONFIG_HOOK_DICT, LOCAL_HOOK_DICT or META_HOOK_DICT, for the
// keys this table reads and the keys each requires.
func (reader *configReader) readHook(hook *yaml.Node, location string) (configHook, error) {
	if !reader.isMapping(hook) {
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

// hookSlot is what one version makes of a hook: the entry, whether it is listed, and which of
// its values are left out.
type hookSlot struct {
	entry                     hookEntry
	listed                    bool
	locationLeft, versionLeft bool
	// ambiguous is set on a hook whose values the versions disagree on.
	ambiguous bool
}

// hash folds the slot into digest with 64-bit FNV-1a: one byte for each flag, then each string
// followed by a zero byte, which no checked value contains, so no two slots run together.
func (slot hookSlot) hash(digest uint64) uint64 {
	if digest == 0 {
		digest = 14695981039346656037
	}
	mix := func(char byte) { digest = (digest ^ uint64(char)) * 1099511628211 }
	for _, set := range [...]bool{slot.listed, slot.locationLeft, slot.versionLeft, slot.ambiguous} {
		if set {
			mix(1)
		} else {
			mix(2)
		}
	}
	entry := slot.entry
	for _, text := range [...]string{entry.Source, entry.HookID, entry.RepoKind, entry.RepoHost,
		entry.Rev, entry.Language, entry.LanguageVersion} {
		for index := range len(text) {
			mix(text[index])
		}
		mix(0)
	}
	return digest
}

// slotOf checks a hook's values. A hook whose id, or for a hook repository whose revision, is
// outside its grammar is not listed, an empty one included, and a language version or repo
// location that cannot be reported is left out.
func (reader *configReader) slotOf(hook configHook) hookSlot {
	special := hook.repo == repoLocal || hook.repo == repoMeta
	if !reader.valid(fieldHookID, hook.hookID) || (!special && !reader.valid(fieldRev, hook.rev)) {
		return hookSlot{}
	}
	slot := hookSlot{listed: true, entry: hookEntry{Source: sourceConfig, HookID: hook.hookID,
		Rev: hook.rev, Language: hook.language}}
	// A location longer than repoLocation reads is withheld from its length, before the lookup.
	read, found := readLocation{}, len(hook.repo) > maxRepoLen
	if !found {
		reader.keyBytes += len(hook.repo)
		read, found = reader.locations[hook.repo]
	}
	if !found {
		read.location, read.clean = repoLocation(hook.repo)
		if reader.locations == nil {
			reader.locations = map[string]readLocation{}
		}
		reader.locations[hook.repo] = read
	}
	location, clean := read.location, read.clean
	slot.entry.RepoKind, slot.entry.RepoHost, slot.locationLeft = location.Kind, location.Host, !clean
	if hook.hasLanguageVersion {
		if reader.valid(fieldLanguageVersion, hook.languageVersion) {
			slot.entry.LanguageVersion = hook.languageVersion
		} else {
			slot.versionLeft = true
		}
	}
	return slot
}

// combine is the slot of a hook two versions read, either of which can be combined from others.
// Where they agree it is either one's, and a disagreement found before stays one. A hook one
// version lists and the other does not, or whose id or revision they disagree on, is not
// listed. Otherwise each value they disagree on, a language version one leaves out included, is
// left out, and a location either leaves out is counted.
func combine(first, second hookSlot) hookSlot {
	if first.listed != second.listed || first.entry.HookID != second.entry.HookID ||
		first.entry.Rev != second.entry.Rev {
		return hookSlot{ambiguous: true}
	}
	combined := first
	combined.ambiguous = first.ambiguous || second.ambiguous
	combined.locationLeft = first.locationLeft || second.locationLeft
	if first.entry.RepoKind != second.entry.RepoKind {
		combined.entry.RepoKind, combined.ambiguous = "", true
	}
	if first.entry.RepoHost != second.entry.RepoHost {
		combined.entry.RepoHost, combined.ambiguous = "", true
	}
	if first.entry.Language != second.entry.Language {
		combined.entry.Language, combined.ambiguous = "", true
	}
	if first.entry.LanguageVersion != second.entry.LanguageVersion ||
		first.versionLeft != second.versionLeft {
		combined.entry.LanguageVersion, combined.versionLeft, combined.ambiguous = "", false, true
	}
	return combined
}

// add lists a hook, or counts it when it is not listed, and counts the values left out of it. A
// hook that is not listed is counted wherever it is, as it takes no row. Past maxEntriesPerFile
// listed hooks, a hook that would be listed is neither listed nor counted, and the file is capped.
func (reader *configReader) add(slot hookSlot) {
	reader.result.seen++
	reader.result.digest = slot.hash(reader.result.digest)
	if !slot.listed {
		if slot.ambiguous {
			reader.result.Ambiguous++
		} else {
			reader.result.Dropped++
		}
		return
	}
	if reader.listedBefore+len(reader.result.Entries) >= maxEntriesPerFile {
		reader.capped = true
		return
	}
	if slot.ambiguous {
		reader.result.Ambiguous++
	}
	if slot.locationLeft {
		reader.result.DroppedValues++
	}
	if slot.versionLeft {
		reader.result.DroppedValues++
	}
	reader.result.Entries = append(reader.result.Entries, slot.entry)
}
