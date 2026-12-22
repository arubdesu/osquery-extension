package ruby_packages

import (
	"bytes"
	"sort"
	"strconv"
	"strings"
	"unicode/utf8"
)

// lockEntry is one gem a lockfile pins: the name, version and platform of a spec line, where its
// source fetches it from, its checksum, and whether the project declares it. A row establishes
// what the lockfile states, not what is installed. An installed entry is one gem whose gem
// specification's stub lines a gem directory has, with Installed set, GemDir the directory and
// ExtensionBuilt whether its native extensions were built, and no lockfile fields.
type lockEntry struct {
	Name, Version, Platform string
	// SourceFile is the lockfile the entry came from, and BundlerVersion the version of Bundler
	// its BUNDLED WITH section records.
	SourceFile, BundlerVersion string
	// Relationship is direct_root for a gem DEPENDENCIES lists, direct_workspace for one only a
	// PATH source's gem declares, indirect for any other when the file has DEPENDENCIES, and empty
	// when it cannot be said.
	Relationship string
	// Kind is remote, git, local or plugin, from the section the spec is in, and Host the host of
	// its one remote when that is a URL this table reads.
	Kind, Host string
	// ChecksumRecorded is checksumYes when a CHECKSUMS line records a checksum for the gem,
	// checksumNo when the file has a CHECKSUMS section and none is recorded for it, and empty when
	// the file has no CHECKSUMS section. Checksum is its sha256 checksum as `sha256=<hex>`.
	ChecksumRecorded, Checksum string
	// Installed marks an entry from a gem directory. GemDir is that directory, which a diagnostic
	// row about one also sets, and SystemDir is set when it is outside every home, one of the
	// system directories this table reads. ExtensionBuilt is checksumYes when the gem lists native
	// extensions and RubyGems' build marker for it is there, checksumNo when it lists some and
	// the marker is absent, and empty when it lists none, is a default gem, or the marker could not
	// be looked for.
	Installed              bool
	GemDir, ExtensionBuilt string
	SystemDir              bool
	// HasExtensions is checksumYes when an installed gem's stub line of extensions names at least
	// one, checksumNo when it names none, and empty on a lockfile entry, as a lockfile does not
	// record whether a gem has extensions.
	HasExtensions string
}

// Listed reports whether the entry names a gem, which a diagnostic row's does not.
func (entry lockEntry) Listed() bool { return entry.Name != "" }

// parseResult is what one lockfile yielded.
type parseResult struct {
	Entries []lockEntry
	// Dropped counts specs that are not listed: a name, version or platform outside its grammar,
	// longer than this table reports, or containing a known credential format, or a spec line with
	// no version.
	Dropped int
	// DroppedValues counts values withheld from a listed entry, once per entry for each kind: a
	// remote with user information, a GIT remote with a query, a known credential format, a
	// checksum in a form this table does not report, and a BUNDLED WITH version it does not report.
	DroppedValues int
	// Unchecked counts listed entries whose source has a remote in the forms this table reads but
	// outside the URL allowlist, which Bundler's URI parser or git reads by rules this table does
	// not port, so its host is withheld.
	Unchecked int
	// UndecidedRemotes counts the GEM and GIT remotes outside the forms gemRemoteModeled and
	// gitRemoteModeled read, for which Gem::URI may raise, which fails the whole file, or give
	// another host. Their sources' gems are listed with no host, and the file is incomplete.
	UndecidedRemotes int
	// UnreadLines counts the lines at the top level that are not a section Bundler 4.1.2 reads.
	// Bundler skips them and the lines under them, and a later Bundler may read them.
	UnreadLines int
	// Truncated is set when the file has more distinct specs than maxEntriesPerFile, or more
	// declared names or checksums than maxRecordsPerFile, and RecordCapReached for the second.
	Truncated, RecordCapReached bool
	// Malformed is set when Bundler 4.1.2 raises reading the file, at ErrorLine when one line
	// decides it. LayoutUnread is set for a line Bundler never writes whose effect this table does
	// not model, at ErrorLine. Unsupported is set for a BUNDLED WITH version of a major release
	// this table has not seen. Nothing is listed from such a file.
	Malformed, LayoutUnread, Unsupported bool
	ErrorLine                            int
	// Present is true for a file that was read and parsed, and Noted is set by the scan for a
	// file or a looked-for name it has a finding about or found there.
	Present, Noted bool
	// digestReads counts the checksum digests the entries' checksum lookups read, which the tests
	// bound so that a set several variants share is not read again for each of them.
	digestReads int
}

// maxEntriesPerFile bounds the distinct specs, and so the rows, one lockfile contributes. A large
// application's Gemfile.lock pins a few hundred gems, each platform variant a spec of its own.
const maxEntriesPerFile = 10000

// maxRecordsPerFile bounds the declared names, from DEPENDENCIES and the dependency lines of PATH
// specs, and the checksums one file keeps.
const maxRecordsPerFile = 4 * maxEntriesPerFile

// maxSources bounds the sections of one file. A Gemfile.lock has one per gem server, git
// repository and path the Gemfile names.
const maxSources = 4096

// maxRemotes bounds the remotes of one section. Bundler before 2.2 wrote every global gem server
// in one GEM section.
const maxRemotes = 64

// The section names Bundler::LockfileParser compares a line with, exactly.
const (
	sectionGIT              = "GIT"
	sectionGEM              = "GEM"
	sectionPATH             = "PATH"
	sectionPlugin           = "PLUGIN SOURCE"
	sectionDependencies     = "DEPENDENCIES"
	sectionChecksums        = "CHECKSUMS"
	sectionContentAddresses = "CONTENT ADDRESSES"
	sectionOverrides        = "OVERRIDES"
	sectionPlatforms        = "PLATFORMS"
	sectionRuby             = "RUBY VERSION"
	sectionRubyABIs         = "RUBY ABIS"
	sectionBundled          = "BUNDLED WITH"
	specsLine               = "  specs:"
)

// The values of the closed-set columns.
const (
	relationshipDirectRoot      = "direct_root"
	relationshipDirectWorkspace = "direct_workspace"
	relationshipIndirect        = "indirect"

	kindRemote = "remote"
	kindGit    = "git"
	kindLocal  = "local"
	kindPlugin = "plugin"

	checksumYes = "1"
	checksumNo  = "0"
)

// parseMethod is the section a line is read as, as @parse_method is.
type parseMethod int

const (
	parseNone parseMethod = iota
	parseSource
	parseDependency
	parseChecksum
	parseContentAddress
	parseOverride
	parseIgnored // PLATFORMS, RUBY VERSION and RUBY ABIS, which raise on no line
	parseBundled
)

// remoteValue is one `remote:` option, with the conversion parse_source applies to `true` and
// `false`.
type remoteValue struct {
	text    string
	boolean bool
}

// lockSource is one section Bundler built a source for at its `  specs:` line.
type lockSource struct {
	section string
	remotes []remoteValue
	// resolved is set once the source's kind and host are worked out.
	resolved           bool
	kind, host         string
	dropped, unchecked bool
	// undecided is set when a remote is outside the forms this table reads, so the source's host
	// is withheld and counted in UndecidedRemotes rather than in Unchecked.
	undecided bool
}

// lockSpec is one spec line Bundler keeps in @specs, by its full name.
type lockSpec struct {
	nameVersion
	source int
	// deps are the names of a PATH spec's dependency lines, and addresses the content addresses
	// CONTENT ADDRESSES lists for the spec, once each.
	deps, addresses []string
	// replaced is set for a spec that replaced an earlier one of the same full name, addressNamed
	// when a CONTENT ADDRESSES line named the spec or one it replaced, addressesShort when
	// the content address cap left one of its addresses unkept, and addressChecksum when a
	// CONTENT ADDRESSES line for it lists at least one checksum, which finish cannot always look
	// up from addresses, as a cap may have left the address or the checksum unkept.
	replaced, addressNamed, addressesShort, addressChecksum bool
	// generation is the number of replacements read before this spec, so the content addresses
	// a replaced spec kept are not taken as kept for the spec that replaced it.
	generation int
}

// lockParser is the state Bundler::LockfileParser keeps while it reads a file.
type lockParser struct {
	result  parseResult
	method  parseMethod
	section string
	remotes []remoteValue
	// sources are the sources built so far, and current the one spec lines belong to, -1 for none.
	sources []lockSource
	current int
	// sparse is the section's sparse_checkout option as parse_source collects it: how many values
	// it has, whether it is a single false, and whether any is a value Source::Git refuses.
	sparse sparseOption
	// rootPath is the section's root_path option as parse_source collects it, which Source::Path
	// passes to expand_path as the directory a relative remote resolves against.
	rootPath rootPathOption
	// specs are the kept specs, byKey indexes them by full name, and spec is the spec dependency
	// lines belong to: -1 before any, -2 for one past the cap.
	specs []lockSpec
	byKey map[string]int
	spec  int
	// unkept has the source of each spec the spec cap left unkept, by full name, so a checksum
	// line naming one is checked as Bundler checks it, and a line naming no spec is skipped as
	// Bundler skips it. It keeps at most maxEntriesPerFile names, and unkeptShort is set when a
	// spec past those was not kept either, so a line naming no spec may name one Bundler keeps.
	unkept      map[string]int
	unkeptShort bool
	// hasDependencies is set by a DEPENDENCIES header, and direct has the names it lists.
	hasDependencies bool
	direct          map[string]bool
	names           int
	namesShort      bool
	// directShort is set when the name cap left a DEPENDENCIES name unkept, so a gem not in direct
	// may still be one the Gemfile declares.
	directShort bool
	// hasChecksums is set by a CHECKSUMS header. checksums are the stores' checksums by store and
	// full name, a store being a source's index or -1 for Bundler's own metadata source, each
	// indexed by algorithm, the key Bundler's store uses, so a full name is kept once however many
	// algorithms a line lists.
	hasChecksums bool
	checksums    map[string]*checksumSet
	checksumKeys int
	// checksumsShort is set when the checksum cap left a checksum unkept, so a gem with none kept
	// may have one recorded. addressKeys counts the content addresses kept.
	checksumsShort bool
	addressKeys    int
	// addressSeen has each spec's index, generation and content address kept, so a repeated one
	// is kept once for each spec, and replacements counts the specs that replaced another.
	addressSeen  map[string]bool
	replacements int
	// bundledText is the last BUNDLED WITH line Gem::Version.correct? accepts, stripped.
	hasBundled  bool
	bundledText string
	// key and storeKey are reused to build a full name and a store key without allocating.
	key, storeKey, algorithmKey []byte
	hexBuf                      [64]byte
	line                        int
}

// parseLockfile reads a Gemfile.lock or gems.locked as Bundler::LockfileParser#initialize does at
// v4.1.2. The file is read as UTF-8, and a file that is not raises. One that contains a merge
// conflict marker anywhere raises. Each line is split at a line feed and loses one trailing line
// feed, carriage return and line feed, or carriage return, as `chomp("\n")` does. A blank line is
// skipped, a line equal to a section name starts that section, any other line that does not start
// with whitespace ends the section, and every other line is read by the section it is in.
func parseLockfile(data []byte) parseResult {
	parser := lockParser{current: -1, spec: -1, byKey: make(map[string]int),
		direct: make(map[string]bool), checksums: make(map[string]*checksumSet),
		addressSeen: make(map[string]bool), unkept: make(map[string]int)}
	if !utf8.Valid(data) {
		parser.result.Malformed = true
		return parser.result
	}
	for _, marker := range []string{"<<<<<<<", "=======", ">>>>>>>", "|||||||"} {
		if bytes.Contains(data, []byte(marker)) {
			parser.result.Malformed = true
			return parser.result
		}
	}
	text := string(data)
	for len(text) > 0 {
		parser.line++
		raw, rest, _ := strings.Cut(text, "\n")
		text = rest
		line := strings.TrimSuffix(raw, "\r")
		parser.readLine(line)
	}
	return parser.finish()
}

// refused reports whether the file is already known to be one nothing is listed from. Only
// BUNDLED WITH is read after that, since a major release this table has not seen decides first.
func (parser *lockParser) refused() bool {
	return parser.result.Malformed || parser.result.LayoutUnread
}

// malformed records that Bundler raises at the current line.
func (parser *lockParser) malformed() {
	if !parser.refused() {
		parser.result.Malformed, parser.result.ErrorLine = true, parser.line
	}
}

// layoutUnread records a line Bundler never writes whose effect is not modeled.
func (parser *lockParser) layoutUnread() {
	if !parser.refused() {
		parser.result.LayoutUnread, parser.result.ErrorLine = true, parser.line
	}
}

// readLine reads one line with its line ending removed.
func (parser *lockParser) readLine(line string) {
	if trimRubySpace(line) == "" {
		return
	}
	switch line {
	case sectionGIT, sectionGEM, sectionPATH, sectionPlugin:
		parser.method = parseSource
		parser.readSource(line)
		return
	case sectionDependencies:
		parser.method, parser.hasDependencies = parseDependency, true
		return
	case sectionChecksums:
		parser.method, parser.hasChecksums = parseChecksum, true
		return
	case sectionContentAddresses:
		parser.method = parseContentAddress
		return
	case sectionOverrides:
		parser.method = parseOverride
		return
	case sectionPlatforms, sectionRuby, sectionRubyABIs:
		parser.method = parseIgnored
		return
	case sectionBundled:
		parser.method = parseBundled
		return
	}
	if !rubySpace(line[0]) {
		parser.method = parseNone
		parser.result.UnreadLines++
		return
	}
	if parser.method == parseBundled {
		parser.readBundled(line)
		return
	}
	if parser.refused() {
		return
	}
	switch parser.method {
	case parseSource:
		parser.readSource(line)
	case parseDependency:
		parser.readDependency(line)
	case parseChecksum:
		parser.readChecksum(line)
	case parseContentAddress:
		parser.readContentAddress(line)
	case parseOverride:
		if !overrideValid(line) {
			parser.malformed()
		}
	}
}

// readSource is parse_source: the `  specs:` line builds the section's source from its options,
// an option line `  key: value` records one, a section name starts a section, and any other line
// is a spec.
func (parser *lockParser) readSource(line string) {
	switch {
	case line == specsLine:
		parser.buildSource()
	case optionLine(line):
		key, value, _ := strings.Cut(line[2:], ": ")
		if key == "sparse_checkout" {
			parser.sparse.add(value)
			return
		}
		if key == "root_path" {
			parser.rootPath.add(value)
			return
		}
		if key != "remote" {
			return
		}
		read := remoteValue{text: value, boolean: value == "true" || value == "false"}
		// `if @opts[key]` is false for a single false value, which a new one replaces.
		switch {
		case len(parser.remotes) == 1 && parser.remotes[0].boolean && parser.remotes[0].text == "false":
			parser.remotes[0] = read
		case len(parser.remotes) >= maxRemotes:
			parser.layoutUnread()
		default:
			parser.remotes = append(parser.remotes, read)
		}
	case line == sectionGIT || line == sectionGEM || line == sectionPATH || line == sectionPlugin:
		parser.current, parser.section, parser.remotes = -1, line, parser.remotes[:0]
		parser.sparse, parser.rootPath = sparseOption{}, rootPathOption{}
	default:
		parser.readSpec(line)
	}
}

// optionLine matches OPTIONS, `^  ([a-z_]+): (.*)$` with /i. Under /i Ruby also folds two
// non-ASCII letters into the class, which only makes a key this table does not read.
func optionLine(line string) bool {
	if leadingSpaces(line) != 2 {
		return false
	}
	end := runEnd(line, 2, func(char byte) bool {
		return char == '_' || (char >= 'a' && char <= 'z') || (char >= 'A' && char <= 'Z')
	})
	return end > 2 && strings.HasPrefix(line[end:], ": ")
}

// buildSource is TYPES[@type].from_lock(@opts) at a `  specs:` line. A GEM remote goes through
// Source::Rubygems#normalize_uri, which raises for a URI that is not absolute, or an http or https
// one whose host is nil, and Gem::URI raises for one with a byte that is not ASCII, so a remote
// with no scheme, an http or https scheme with no `//` after it, or a byte that is not ASCII, in
// any GEM section, makes the whole file malformed, as does one gemRemoteRefused reports. Any
// other GEM remote outside the forms gemRemoteModeled reads, in any GEM section, and a GIT remote
// outside the forms gitRemoteModeled reads, may make Gem::URI raise, which fails the whole file,
// read as another host or read as written, which is not checked, so the source is kept with its host withheld and the remote counted in
// UndecidedRemotes, which leaves the file incomplete. GIT and
// PATH read one remote as a string, which Bundler always writes, and any other number, or `true` or
// `false`, is not read. A
// PATH remote with a NUL raises in Pathname.new, a GIT remote with one in File.exist? in
// URICredentialsFilter.credential_filtered_uri, and a GIT section's sparse_checkout that is not one
// or more nonempty strings raises in Source::Git#normalize_sparse_checkout. A PATH section's
// root_path that File.expand_path refuses as its directory, `true`, more than one value or a
// string with a NUL, raises, and one it accepts changes where a relative remote resolves, which
// this table does not model, so the section is not read. Bundler never writes root_path. A PATH
// remote starting with `~` and an account name, which expand_path resolves to that account's home
// and raises for when there is none, is not read either. from_lock deletes the remote
// from the section's options for GEM, GIT and PATH, so a second `  specs:` in one section, which
// Bundler never writes, builds a source from the remotes given after the first, as Bundler does.
func (parser *lockParser) buildSource() {
	if len(parser.sources) >= maxSources {
		parser.layoutUnread()
		return
	}
	source := lockSource{section: parser.section,
		remotes: append([]remoteValue(nil), parser.remotes...)}
	switch parser.section {
	case sectionGEM:
		for _, remote := range source.remotes {
			scheme, rest, hasScheme := cutScheme(remote.text)
			lower := strings.ToLower(scheme)
			if !hasScheme || ((lower == "http" || lower == "https") && !strings.HasPrefix(rest, "//")) ||
				!asciiOnly(remote.text) {
				parser.malformed()
				return
			}
			if gemRemoteRefused(normalizeSuffix(remote.text)) {
				parser.malformed()
				return
			}
			if !gemRemoteModeled(normalizeSuffix(remote.text)) {
				source.undecided = true
				parser.result.UndecidedRemotes++
			}
		}
	case sectionGIT, sectionPATH:
		if parser.section == sectionGIT && parser.sparse.refused() {
			parser.malformed()
			return
		}
		if len(source.remotes) != 1 || source.remotes[0].boolean {
			parser.layoutUnread()
			return
		}
		remote := source.remotes[0].text
		if strings.IndexByte(remote, 0) >= 0 {
			parser.malformed()
			return
		}
		if parser.section == sectionGIT && !gitRemoteModeled(remote) {
			source.undecided = true
			parser.result.UndecidedRemotes++
		}
		if parser.section == sectionPATH {
			if parser.rootPath.refused() {
				parser.malformed()
				return
			}
			if parser.rootPath.set() || accountHome(remote) {
				parser.layoutUnread()
				return
			}
		}
	}
	parser.sources = append(parser.sources, source)
	parser.current = len(parser.sources) - 1
	if parser.section != sectionPlugin {
		parser.remotes = parser.remotes[:0]
	}
}

// sparseOption is a GIT section's sparse_checkout option as parse_source collects it, without
// its values: a single false is replaced by the next value, as `if @opts[key]` is false for it,
// and any other value is added to the list.
type sparseOption struct {
	count            int
	singleFalse, bad bool
}

// add collects one sparse_checkout value. `true` and `false` are converted to booleans, which
// normalize_sparse_checkout refuses in a list, as it refuses an empty string.
func (option *sparseOption) add(value string) {
	bad := value == "true" || value == "false" || value == ""
	if option.count == 0 || (option.count == 1 && option.singleFalse) {
		*option = sparseOption{count: 1, singleFalse: value == "false", bad: bad}
		return
	}
	option.count++
	option.singleFalse, option.bad = false, option.bad || bad
}

// refused reports whether Source::Git#normalize_sparse_checkout raises for the option: it reads
// nothing for none or a single false, and raises unless every value is a nonempty string.
func (option sparseOption) refused() bool {
	return option.count > 0 && (option.count != 1 || !option.singleFalse) && option.bad
}

// rootPathOption is a PATH section's root_path option as parse_source collects it, without its
// value: a single false is replaced by the next value, as `if @opts[key]` is false for it, and a
// later value makes the option an Array.
type rootPathOption struct {
	count        int
	singleFalse  bool
	refusedValue bool
}

// add collects one root_path value. `true` is converted to a boolean, which File.expand_path
// refuses as a directory with a TypeError, as it refuses a string with a NUL with an
// ArgumentError, which Source::Path#expand raises as a PathError.
func (option *rootPathOption) add(value string) {
	if option.count == 0 || (option.count == 1 && option.singleFalse) {
		*option = rootPathOption{count: 1, singleFalse: value == "false",
			refusedValue: value == "true" || strings.IndexByte(value, 0) >= 0}
		return
	}
	option.count++
	option.singleFalse = false
}

// set reports whether Source::Path uses the option, which `options["root_path"] || root` does
// unless there is none or a single false.
func (option rootPathOption) set() bool {
	return option.count > 0 && (option.count != 1 || !option.singleFalse)
}

// refused reports whether File.expand_path raises for the option as its directory: an Array, true
// or a string with a NUL. It converts the directory whenever it is given, whatever the remote is.
func (option rootPathOption) refused() bool {
	return option.set() && (option.count > 1 || option.refusedValue)
}

// accountHome reports whether a path starts with `~` followed by an account name, which
// File.expand_path resolves to that account's home, rather than `~` alone or `~/`.
func accountHome(path string) bool {
	return len(path) > 1 && path[0] == '~' && path[1] != '/'
}

// cutScheme splits a URI's scheme, `[A-Za-z][A-Za-z0-9+.-]*`, from the rest after its colon.
func cutScheme(text string) (scheme, rest string, found bool) {
	if text == "" || !isWord(text[0]) || isDigit(text[0]) || text[0] == '_' {
		return "", text, false
	}
	end := runEnd(text, 1, func(char byte) bool {
		return isWord(char) && char != '_' || char == '+' || char == '.' || char == '-'
	})
	if end >= len(text) || text[end] != ':' {
		return "", text, false
	}
	return text[:end], text[end+1:], true
}

// fullKey writes Bundler's full name for a spec into the parser's key buffer: the name, the
// version as Gem::Version#to_s writes it, and Gem::Platform#to_s unless the platform is ruby.
func (parser *lockParser) fullKey(name, version string, hasVersion bool, platform string,
	hasPlatform bool) []byte {
	key := append(parser.key[:0], name...)
	key = append(key, '-')
	key = append(key, gemVersionString(version, hasVersion)...)
	mark := len(key)
	key = append(key, '-')
	key, ruby := appendPlatform(key, platform, hasPlatform)
	if ruby {
		key = key[:mark]
	}
	parser.key = key
	return key
}

// readSpec is parse_spec: a line indented four spaces is a spec, kept by its full name so a later
// spec of the same full name replaces it, and one indented six is a dependency of the last spec.
// Gem::Version.new raises for a version outside its grammar, Gem::Requirement for a requirement
// outside its, and a dependency line before any spec calls a method on nil.
func (parser *lockParser) readSpec(line string) {
	spaces, read := matchNameVersion(line)
	switch spaces {
	case 4:
		if read.hasVersion && !versionCorrect(read.version) {
			parser.malformed()
			return
		}
		if parser.current < 0 || (read.hasPlatform && read.platform == "current") {
			parser.layoutUnread()
			return
		}
		key := parser.fullKey(read.name, read.version, read.hasVersion, read.platform,
			read.hasPlatform)
		spec := lockSpec{nameVersion: read, source: parser.current}
		if index, seen := parser.byKey[string(key)]; seen {
			spec.replaced, spec.addressNamed = true, parser.specs[index].addressNamed
			// Bundler's replacing LazySpecification starts with no content addresses.
			parser.replacements++
			spec.generation = parser.replacements
			parser.specs[index] = spec
			parser.spec = index
			return
		}
		if len(parser.specs) >= maxEntriesPerFile {
			parser.result.Truncated, parser.namesShort = true, true
			parser.spec = -2
			if _, seen := parser.unkept[string(key)]; seen || len(parser.unkept) < maxEntriesPerFile {
				// A later spec of the same full name replaces it, with its own source.
				parser.unkept[string(key)] = parser.current
			} else {
				parser.unkeptShort = true
			}
			return
		}
		parser.byKey[string(key)] = len(parser.specs)
		parser.specs = append(parser.specs, spec)
		parser.spec = len(parser.specs) - 1
	case 6:
		if !requirementsValid(read.version, read.hasVersion) || parser.spec == -1 {
			parser.malformed()
			return
		}
		if parser.spec < 0 {
			return
		}
		owner := &parser.specs[parser.spec]
		if parser.sources[owner.source].section != sectionPATH {
			return
		}
		if !parser.name() {
			return
		}
		owner.deps = append(owner.deps, read.name)
	}
}

// name reports whether one more declared name may be kept.
func (parser *lockParser) name() bool {
	if parser.names >= maxRecordsPerFile {
		parser.result.Truncated, parser.result.RecordCapReached, parser.namesShort = true, true, true
		return false
	}
	parser.names++
	return true
}

// readDependency is parse_dependency: a line indented two spaces names a dependency the Gemfile
// declares, and Bundler::Dependency.new raises for a requirement outside the grammar.
func (parser *lockParser) readDependency(line string) {
	spaces, read := matchNameVersion(line)
	if spaces != 2 {
		return
	}
	if !requirementsValid(read.version, read.hasVersion) {
		parser.malformed()
		return
	}
	if parser.direct[read.name] {
		return
	}
	if !parser.name() {
		parser.directShort = true
		return
	}
	parser.direct[read.name] = true
}

// readChecksum is parse_checksum: a line indented two spaces records the checksums of the spec
// with that full name, or of Bundler itself, in the spec's source's store. A line for no spec is
// skipped. Gem::Version.new raises for a version outside its grammar, Checksum.from_lock for an
// entry readChecksum refuses, and the store for a second, different digest of one algorithm.
func (parser *lockParser) readChecksum(line string) {
	spaces, read := matchNameVersion(line)
	if spaces != 2 {
		return
	}
	if read.hasVersion && !versionCorrect(read.version) {
		parser.malformed()
		return
	}
	if read.hasPlatform && read.platform == "current" {
		parser.layoutUnread()
		return
	}
	key := parser.fullKey(read.name, read.version, read.hasVersion, read.platform, read.hasPlatform)
	store := -1
	if index, seen := parser.byKey[string(key)]; seen {
		store = parser.specs[index].source
	} else if source, seen := parser.unkept[string(key)]; seen {
		// A spec past the entry cap is not listed, and Bundler keeps it, so its checksums are
		// registered and checked as a kept spec's are.
		store = source
	} else if read.name != "bundler" {
		// Bundler skips a line naming no spec, and one past what unkept keeps may name a spec
		// Bundler keeps, which raises for a checksum it refuses.
		if parser.unkeptShort && read.hasChecksum && parser.checksumsRefused(read.checksum) {
			parser.layoutUnread()
		}
		return
	}
	if !read.hasChecksum {
		return
	}
	parser.register(store, key, read.checksum)
}

// readContentAddress is parse_content_address: a line records a content address of a spec, and
// the checksums of that address, in the spec's source's store under the address's full name.
// Gem::Version.new raises for a version outside its grammar, and the checksums are read as
// readChecksum reads them. Bundler 4.1.2 writes the checksums of a content-addressed gem on these
// lines and leaves the gem out of CHECKSUMS when it has no other (LockfileGenerator#add_checksums),
// so the spec keeps its addresses for finish to look their checksums up.
func (parser *lockParser) readContentAddress(line string) {
	read, matched := matchContentAddress(line)
	if !matched {
		return
	}
	if !versionCorrect(read.version) {
		parser.malformed()
		return
	}
	if read.platform == "current" {
		parser.layoutUnread()
		return
	}
	key := parser.fullKey(read.name, read.version, true, read.platform, true)
	index, seen := parser.byKey[string(key)]
	if !seen {
		// As in readChecksum, an unkept spec's checksums are registered, and a line naming no
		// spec is skipped unless it may name one past what unkept keeps.
		if source, unkept := parser.unkept[string(key)]; unkept {
			if read.hasChecksums {
				parser.register(source, parser.addressName(read), read.checksums)
			}
		} else if parser.unkeptShort && read.hasChecksums && parser.checksumsRefused(read.checksums) {
			parser.layoutUnread()
		}
		return
	}
	spec := &parser.specs[index]
	spec.addressNamed = true
	seenKey := append(strconv.AppendInt(parser.storeKey[:0], int64(index), 10), 0)
	seenKey = append(strconv.AppendInt(seenKey, int64(spec.generation), 10), 0)
	seenKey = append(seenKey, read.address...)
	parser.storeKey = seenKey
	switch {
	case parser.addressSeen[string(seenKey)]:
	case parser.addressKeys >= maxRecordsPerFile:
		// The address is not kept, and its checksums are still read, so one Bundler refuses
		// makes the file malformed.
		parser.result.Truncated, parser.result.RecordCapReached = true, true
		spec.addressesShort = true
	default:
		parser.addressKeys++
		parser.addressSeen[string(seenKey)] = true
		spec.addresses = append(spec.addresses, strings.Clone(read.address))
	}
	if !read.hasChecksums {
		return
	}
	// Bundler splits the list at commas and registers nothing for one of commas alone.
	if strings.TrimRight(read.checksums, ",") != "" {
		spec.addressChecksum = true
	}
	parser.register(parser.specs[index].source, parser.addressName(read), read.checksums)
}

// addressName is a content address's full name, `name-version-address`, the key its checksums
// are registered under, built in the parser's reused buffer.
func (parser *lockParser) addressName(read contentAddress) []byte {
	addressed := append(parser.key[:0], read.name...)
	addressed = append(addressed, '-')
	addressed = append(addressed, gemVersionString(read.version, true)...)
	addressed = append(addressed, '-')
	addressed = append(addressed, read.address...)
	parser.key = addressed
	return addressed
}

// checksumsRefused reports whether Checksum.from_lock raises for an entry of a comma-separated
// list of checksums, read as register reads it.
func (parser *lockParser) checksumsRefused(checksums string) bool {
	checksums = strings.TrimRight(checksums, ",")
	for checksums != "" {
		entry, rest, _ := strings.Cut(checksums, ",")
		checksums = rest
		if _, ok := readChecksum(entry, &parser.hexBuf); !ok {
			return true
		}
	}
	return false
}

// sha256Key is the algorithm key register gives a sha256 checksum.
const sha256Key = "asha256"

// checksumSet is the checksums one store keeps for one full name, and byAlgorithm the index of
// each by algorithm.
type checksumSet struct {
	digests     []checksumDigest
	byAlgorithm map[string]int
}

// register reads a comma-separated list of checksums and registers each in a store. A second
// checksum of one algorithm with a different digest raises ChecksumMismatchError. The store key,
// which contains the full name, is copied at most once for each call, and each algorithm key
// only holds the algorithm, so what one line keeps is proportional to its length.
func (parser *lockParser) register(store int, fullName []byte, checksums string) {
	storeKey := append(strconv.AppendInt(parser.storeKey[:0], int64(store), 10), 0)
	storeKey = append(storeKey, fullName...)
	parser.storeKey = storeKey
	set := parser.checksums[string(storeKey)]
	checksums = strings.TrimRight(checksums, ",")
	for checksums != "" {
		entry, rest, _ := strings.Cut(checksums, ",")
		checksums = rest
		read, ok := readChecksum(entry, &parser.hexBuf)
		if !ok {
			parser.malformed()
			return
		}
		// A nil algorithm is keyed apart from every named one, the empty name included.
		algorithmKey := append(parser.algorithmKey[:0], 'n')
		if !read.algorithmNil {
			algorithmKey = append(append(algorithmKey[:0], 'a'), read.algorithm...)
		}
		parser.algorithmKey = algorithmKey
		if set != nil {
			if index, known := set.byAlgorithm[string(algorithmKey)]; known {
				kept := &set.digests[index]
				if kept.digest != read.digest || kept.digestNil != read.digestNil {
					parser.malformed()
					return
				}
				// Bundler merges equal digests, so the checksum is reported when any spelling
				// of it is in the form this table reports, and counted when any is not,
				// whichever comes first.
				if read.reportable != kept.reportable {
					kept.withheld = true
					if read.reportable {
						kept.written, kept.reportable = strings.Clone(read.written), true
					}
				}
				continue
			}
		}
		if parser.checksumKeys >= maxRecordsPerFile {
			// The rest of the line is still read, so a later checksum of an algorithm already
			// kept is compared with it, and no slot is added.
			parser.result.Truncated, parser.result.RecordCapReached = true, true
			parser.checksumsShort = true
			continue
		}
		parser.checksumKeys++
		if set == nil {
			set = &checksumSet{byAlgorithm: make(map[string]int, 1)}
			parser.checksums[string(storeKey)] = set
		}
		read.algorithm, read.digest = strings.Clone(read.algorithm), strings.Clone(read.digest)
		read.written = strings.Clone(read.written)
		set.byAlgorithm[string(algorithmKey)] = len(set.digests)
		set.digests = append(set.digests, read)
	}
}

// readBundled is parse_bundled_with: the line stripped, kept when Gem::Version.correct? accepts
// it, so the last such line is the file's.
func (parser *lockParser) readBundled(line string) {
	stripped := rubyStrip(line)
	if versionCorrect(stripped) {
		parser.hasBundled, parser.bundledText = true, stripped
	}
}

// finish decides the file's findings and lists its specs, sorted by name, version and platform.
func (parser *lockParser) finish() parseResult {
	result := parser.result
	if parser.hasBundled && unsupportedBundler(parser.bundledText) {
		return parseResult{Unsupported: true}
	}
	if result.Malformed || result.LayoutUnread {
		return parseResult{Malformed: result.Malformed, LayoutUnread: result.LayoutUnread,
			ErrorLine: result.ErrorLine}
	}
	bundlerVersion, bundlerDropped := "", false
	if parser.hasBundled {
		bundlerVersion = parser.bundledText
		if gemVersionString(bundlerVersion, true) != bundlerVersion || !validVersion(bundlerVersion) {
			bundlerVersion, bundlerDropped = "", true
		}
	}
	workspace := make(map[string]bool)
	for _, spec := range parser.specs {
		for _, name := range spec.deps {
			workspace[name] = true
		}
	}
	var platformBuf []byte
	for _, spec := range parser.specs {
		platformBuf, _ = appendPlatform(platformBuf[:0], spec.platform, spec.hasPlatform)
		platform := string(platformBuf)
		if !spec.hasVersion || spec.version != gemVersionString(spec.version, true) ||
			!validName(spec.name) || !validVersion(spec.version) ||
			(spec.hasPlatform && spec.platform != platform) || !validPlatform(platform) {
			result.Dropped++
			continue
		}
		source := parser.resolve(spec.source)
		entry := lockEntry{Name: strings.Clone(spec.name), Version: strings.Clone(spec.version),
			Platform: platform, BundlerVersion: strings.Clone(bundlerVersion),
			Kind: source.kind, Host: source.host}
		switch {
		case !parser.hasDependencies:
		case parser.direct[spec.name]:
			entry.Relationship = relationshipDirectRoot
		case workspace[spec.name] && !parser.directShort:
			// An unkept DEPENDENCIES name may be this gem's, which would make it direct_root.
			entry.Relationship = relationshipDirectWorkspace
		case !parser.namesShort:
			entry.Relationship = relationshipIndirect
		}
		if source.dropped {
			result.DroppedValues++
		}
		if source.unchecked {
			result.Unchecked++
		}
		if bundlerDropped {
			result.DroppedValues++
		}
		addressSets := make([]*checksumSet, 0, len(spec.addresses))
		addressChecksums := false
		for _, address := range spec.addresses {
			addressKey := strconv.AppendInt(nil, int64(spec.source), 10)
			addressKey = append(addressKey, 0)
			addressKey = append(addressKey, spec.name...)
			addressKey = append(addressKey, '-')
			addressKey = append(addressKey, gemVersionString(spec.version, true)...)
			addressKey = append(addressKey, '-')
			addressKey = append(addressKey, address...)
			set := parser.checksums[string(addressKey)]
			addressSets = append(addressSets, set)
			addressChecksums = addressChecksums || set != nil
		}
		if !parser.hasChecksums && (addressChecksums || spec.addressChecksum) {
			// Bundler registers a CONTENT ADDRESSES line's checksums in the source's checksum
			// store whatever the file's sections, and checks an installed gem against them, but
			// a file with no CHECKSUMS section gives every gem checksum_recorded NULL, so such a
			// checksum is withheld and counted.
			result.DroppedValues++
		}
		if parser.hasChecksums {
			entry.ChecksumRecorded, entry.Checksum = checksumNo, ""
			key := strconv.AppendInt(nil, int64(spec.source), 10)
			key = append(key, 0)
			key = append(key, parser.fullKey(spec.name, spec.version, true, spec.platform,
				spec.hasPlatform)...)
			own := parser.checksums[string(key)]
			if spec.addressNamed && (addressChecksums || own != nil || spec.replaced ||
				spec.addressesShort || parser.checksumsShort) {
				// A content-addressed gem's checksum is reported only in the plain case, and is
				// otherwise NULL and counted: its own CHECKSUMS line beside an address with no
				// checksum, or one the checksum cap may have left unkept, is not the checksum of
				// the variant Bundler installs for that address.
				checksum, unreported, plain := addressChecksum(own, addressSets,
					spec.replaced || spec.addressesShort || parser.checksumsShort, &result.digestReads)
				if plain {
					entry.ChecksumRecorded, entry.Checksum = checksumYes, checksum
				} else {
					entry.ChecksumRecorded, unreported = "", true
				}
				if unreported {
					result.DroppedValues++
				}
			} else {
				unreported := false
				var digests []checksumDigest
				if own != nil {
					digests = own.digests
				}
				result.digestReads += len(digests)
				for _, kept := range digests {
					entry.ChecksumRecorded = checksumYes
					if kept.algorithm == "sha256" && !kept.algorithmNil && kept.reportable {
						entry.Checksum = "sha256=" + kept.written
						unreported = unreported || kept.withheld
					} else {
						unreported = true
					}
				}
				if unreported {
					result.DroppedValues++
				}
				if len(digests) == 0 && parser.checksumsShort {
					// The record may be one the cap left unkept.
					entry.ChecksumRecorded = ""
				}
			}
		}
		result.Entries = append(result.Entries, entry)
	}
	entries := result.Entries
	sort.SliceStable(entries, func(first, second int) bool {
		left, right := entries[first], entries[second]
		if left.Name != right.Name {
			return left.Name < right.Name
		}
		if left.Version != right.Version {
			return left.Version < right.Version
		}
		return left.Platform < right.Platform
	})
	return result
}

// addressChecksum is the checksum of a gem CONTENT ADDRESSES records checksums for, own being
// the gem's checksums in CHECKSUMS and sets those of each of its addresses. Bundler 4.1.2 writes
// such a gem's checksums on its CONTENT ADDRESSES lines, one for each address, and leaves it out
// of CHECKSUMS when it has no checksum of its own (LockfileGenerator#add_checksums). The checksum
// is reported only in the plain case: nothing was cut short, every address has checksums, and
// each address, and own when there is one, has the same sha256 in the form this table reports.
// Any other case is not plain. unreported is set when a checksum of another algorithm is not
// reported beside the one that is. reads counts the digests read.
func addressChecksum(own *checksumSet, sets []*checksumSet, short bool, reads *int) (checksum string,
	unreported, plain bool) {
	if short || len(sets) == 0 {
		return "", false, false
	}
	if own != nil {
		sets = append(sets, own)
	}
	// Variants of one gem on different platforms can share an address, whose full name has no
	// platform, and so one set, so each set's sha256 is looked up by its algorithm rather than
	// found by reading every digest, which would read a shared set once for each variant.
	for _, set := range sets {
		if set == nil {
			return "", false, false
		}
		index, found := set.byAlgorithm[sha256Key]
		if !found {
			return "", false, false
		}
		kept := set.digests[index]
		*reads++
		written := "sha256=" + kept.written
		if !kept.reportable || (checksum != "" && checksum != written) {
			return "", false, false
		}
		checksum = written
		// Any other digest in the set is of another algorithm, which is not reported.
		unreported = unreported || len(set.digests) > 1 || kept.withheld
	}
	return checksum, unreported, true
}

// unsupportedBundler reports whether a BUNDLED WITH version is of a major release after 4, the
// last this table's parser follows.
func unsupportedBundler(version string) bool {
	major := version[:runEnd(version, 0, isDigit)]
	number, err := strconv.Atoi(major)
	return major != "" && (err != nil || number >= 5)
}

// resolve works out a source's kind and host once.
func (parser *lockParser) resolve(index int) lockSource {
	source := &parser.sources[index]
	if source.resolved {
		return *source
	}
	source.resolved = true
	switch source.section {
	case sectionGEM:
		source.kind, source.host, source.dropped, source.unchecked = gemLocation(source.remotes)
	case sectionGIT:
		source.kind = kindGit
		source.host, source.dropped, source.unchecked = gitLocation(source.remotes[0].text)
	case sectionPATH:
		source.kind = kindLocal
	case sectionPlugin:
		source.kind = kindPlugin
	}
	if source.undecided {
		source.host, source.unchecked = "", false
	}
	source.host = strings.Clone(source.host)
	return *source
}
