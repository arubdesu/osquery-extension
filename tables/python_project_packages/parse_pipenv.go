package python_project_packages

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"encoding/json/jsontext"
	"errors"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf16"
	"unicode/utf8"

	"github.com/macadmins/osquery-extension/pkg/jsonscan"
	"github.com/macadmins/osquery-extension/pkg/valuecheck"
)

// Pipfile.lock is JSON that pipenv writes and reads with `Lockfile.load` (pipenv/utils/lockfile.py
// at v2026.12.6), which opens it as `utf-8-sig` and decodes it with Python's json module. pipenv
// writes `_meta.pipfile-spec` 6 from v7.6.0 (`PIPFILE_SPEC_CURRENT` in the plette it vendors) and
// does not check the value when it reads the file. This table reads 6 only, because 2 to 5, which
// pipenv 6 and early 7 releases wrote, are formats it has not seen.

// pipenvSpec is the one pipfile-spec this table reads, and pipenvSpecText how it is reported.
const (
	pipenvSpec     = 6
	pipenvSpecText = "6"
)

// The categories pipenv names for the Pipfile's packages and dev-packages. Any other top-level key
// but pipenvMeta is a custom category.
const (
	pipenvMeta       = "_meta"
	pipenvDefault    = "default"
	pipenvDevelop    = "develop"
	pipenvVersionPin = "=="
	pipenvExactPin   = "==="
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
	// replaced is set when a later value for the name was past the record budget, so neither is
	// listed.
	replaced bool
	// pipArgs is set when pipenv may add `pip_args` for the entry (pipenvPipArgs).
	pipArgs bool
	// hashes is what the entry's `hashes` value gives, read once (readPipenvHashes), or nil
	// when the entry has none.
	hashes *pipenvHashes
	// renamed is set when the entry's requirement line may name another requirement
	// (pipenvLineRenamed), checked once for an entry with no repository, file or path key.
	renamed bool
	// text is the value of an entry that is a string, which `requirement_from_lockfile` writes
	// as `name==text`.
	text string
	// fileOptions is set when an entry of the category may add an option line to the
	// requirements file pip reads the entry from (pipenvLineSplits).
	fileOptions bool
	// hashSign is set when a string of the entry's own line has a `#` (pipenvLineSplits).
	hashSign bool
	// valid is set when plette's `Package.validate` accepts the entry (pletteFieldsOK).
	valid bool
}

// parsePipenv parses a Pipfile.lock. A file that is not JSON, or that pipenv fails to read, is
// malformed, and one whose pipfile-spec is not 6 is unsupported. One that only `pipenv sync`
// refuses, as a plain `pipenv install` rewrites it first, is listed with SyncRefused set.
func parsePipenv(data []byte) parseResult {
	data = bytes.TrimPrefix(data, utf8BOM)
	// pipenv decodes the file as strict `utf-8-sig` (`Lockfile.load`), so a byte that is not
	// UTF-8 anywhere in it, even in a value pipenv does not use, fails the read.
	if !utf8.Valid(data) {
		return parseResult{Malformed: true}
	}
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
	// entries read for it, and a repeated package name replaces the earlier entry. A category's
	// value plette refuses makes the file malformed only when it is the last value for that key.
	categories := map[string][]pipenvEntry{}
	refused := map[string]bool{}
	// nulled holds whether the last value of `default` and `develop` is null.
	nulled := map[string]bool{}
	var order []string
	for decoder.More() {
		name, key, err := pipenvKeyToken(decoder, data)
		if err != nil {
			return malformed
		}
		if key == pipenvMeta {
			// _meta is read past here and read from the input once the packages are known, so
			// it is never copied.
			start := decoder.InputOffset()
			if !skipJSONValue(decoder, data) {
				return malformed
			}
			meta = bytes.TrimLeft(data[start:decoder.InputOffset()], " \t\r\n:")
			continue
		}
		// A plain `pipenv install` rewrites a `default` or `develop` of null as an empty category
		// before plette checks the file (pipenvRepaired), so one is read as empty and noted.
		if key == pipenvDefault || key == pipenvDevelop {
			nulled[key] = jsonNext(decoder, data) == 'n'
			if nulled[key] {
				if !skipJSONValue(decoder, data) {
					return malformed
				}
				_, seen := categories[key]
				if !seen && budget.record() {
					order = append(order, key)
					categories[key] = nil
				} else if seen {
					categories[key] = nil
				}
				refused[key] = false
				continue
			}
		}
		// A category is a record of its own, so many empty categories reach the record cap. One
		// past the cap is read past, and a later value of a kept category still replaces it.
		if _, seen := categories[key]; !seen && !budget.record() {
			// plette still validates it, so its entries are checked without being kept. Only a
			// refused one is noted, so valid categories past the cap keep no memory, and a later
			// valid value clears an earlier refusal.
			valid, ok := pletteCategory(decoder, data)
			if !ok {
				return malformed
			}
			if valid {
				delete(refused, key)
			} else {
				refused[key] = true
			}
			continue
		}
		entries, valid, ok := readPipenvCategory(decoder, data, name, &budget)
		if !ok {
			return malformed
		}
		if _, seen := categories[key]; !seen {
			order = append(order, key)
		}
		pipenvPipArgs(entries)
		categories[key], refused[key] = entries, !valid
	}
	// `Lockfile.validate` checks every top-level key other than `_meta` as a category, whether
	// the Pipfile names it or not, so one plette refuses fails `pipenv sync`.
	// pipenv's own `Lockfile.load` (pipenv/utils/lockfile.py), which a plain `pipenv install`
	// runs through `project.lockfile.hash()` in `handle_lockfile` before plette checks the file,
	// rewrites a `_meta` Python reads as false from the Pipfile, which this table does not read,
	// as it does an absent one. `pipenv sync` and `pipenv install --ignore-pipfile` skip that
	// step: plette refuses a false `_meta`, and passes an absent one, which
	// `do_install_dependencies` (pipenv/routines/install.py) then fails to index as
	// `lockfile["_meta"]` unless the output is quiet or bare. So a repaired file is listed and
	// noted.
	repaired := nulled[pipenvDefault] || nulled[pipenvDevelop]
	if meta == nil || jsonFalsy(meta) {
		meta, repaired = nil, true
	}
	// A file whose pipfile-spec is another one is unsupported before plette's spec 6 schema is
	// applied to it, as uv.lock and poetry.lock versions are.
	if pipenvOtherSpec(meta) {
		return parseResult{Unsupported: true}
	}
	for _, refusal := range refused {
		if refusal {
			return malformed
		}
	}
	// Only the sources a listed package names are kept, so a long source list costs one pass.
	wanted := map[string]struct{}{}
	for _, category := range order {
		for _, entry := range categories[category] {
			var index string
			if json.Unmarshal(entry.fields["index"], &index) == nil {
				wanted[index] = struct{}{}
			}
		}
	}
	sources, supported, hashUnchecked, ok := readPipenvMeta(meta, wanted)
	// Each source is read once, however many packages name it. A package that names no index
	// installs from the first source, unless the Pipfile sets `install_search_all_sources`, which
	// passes every source to pip for every package (`do_install_dependencies` in
	// routines/install.py), so with several sources its index is not known, and a named index is
	// known only when the Pipfile leaves the setting off, which buildRows decides from the
	// Pipfile.
	indexes := make(map[string]pipenvIndex, len(sources.byName)+1)
	for name, location := range sources.byName {
		indexes[name] = newPipenvIndex(location)
	}
	// A package that names no index installs from the first source.
	var first *pipenvIndex
	if sources.count > 0 {
		index := newPipenvIndex(sources.first)
		first = &index
	}
	// With `install_search_all_sources` pipenv passes every source to pip without its lookup, so
	// with one source every index package installs from it.
	sole := newPipenvIndex(sources.first)
	switch {
	case !ok:
		return malformed
	case !supported:
		return parseResult{Unsupported: true}
	}
	// pip may take a package whose index is withheld from any source, so its kind is known only
	// when every source has one kind.
	// A local location has no host, so when every source is local and none has part of its
	// location withheld, the kind is the whole location.
	anyKind, anyOK := "", false
	switch {
	case sources.local && !sources.remote:
		anyKind, anyOK = kindLocal, !sources.localWithheld
	case sources.remote && !sources.local:
		anyKind = kindRemote
	}
	// Which packages pip installs from no wheel depends on the category only, not on the mode.
	noBinary := map[string]map[string]bool{}
	prefetchNames := map[string]map[string]bool{}
	// Each category's name is checked, and its maps looked up, once per listing and not once per
	// entry, so a long category name costs one pass.
	facts := make(map[string]pipenvCategoryFacts, len(order))
	for _, category := range order {
		entries := categories[category]
		noBinary[category] = pipenvNoBinary(entries, budget.recordsSpent)
		prefetchNames[category] = pipenvPrefetchNames(entries, budget.recordsSpent)
		// A record past the budget may split its line too.
		// Once one line splits, every package of the category is withheld, so the rest are not
		// read for their own `#`.
		splits := budget.recordsSpent
		for index := 0; index < len(entries) && !splits; index++ {
			splits, entries[index].hashSign = pipenvLineSplits(entries[index])
		}
		for index := range entries {
			entries[index].fileOptions = splits
			if !pipenvHasAnyKey(entries[index].fields, "git", "svn", "hg", "bzr", "file", "path") {
				entries[index].renamed = pipenvLineRenamed(entries[index])
			}
		}
		groups := checkGroups([]string{category})
		groups.values = slices.Clip(groups.values)
		facts[category] = pipenvCategoryFacts{lossy: pipenvLossy(category), groups: groups}
	}
	// Long integers are counted in every listing, as the Pipfile setting does not change them.
	longIntegers := jsonLongIntegers(data)
	list := func(mode pipenvListing) parseResult {
		gathered := newCollector(pipenvSpecText)
		for _, category := range order {
			names, binaryless, fact := prefetchNames[category], noBinary[category], facts[category]
			for _, entry := range categories[category] {
				if !entry.replaced {
					key := pep503Name(entry.name)
					listPipenvEntry(gathered, entry, fact, pipenvIndexes{named: indexes,
						first: first, sole: &sole, count: sources.count, withURL: sources.withURL,
						anyKind: anyKind, anyOK: anyOK}, mode, binaryless[key], names == nil || names[key])
				}
			}
		}
		budget.mark(&gathered.result)
		listing := gathered.finish()
		listing.Unchecked += longIntegers
		if hashUnchecked {
			listing.Unchecked++
		}
		return listing
	}
	result := list(pipenvListOff)
	if sources.count > 0 {
		searchAll := list(pipenvListOn)
		result.SearchAll = &searchAll
	}
	if sources.count > 1 {
		unknown := list(pipenvListUnknown)
		result.SearchUnknown = &unknown
	}
	result.SyncRefused = repaired
	return result
}

// pipenvNoBinary returns the names of a category pip installs from no wheel: `batch_install`
// passes `--no-binary` with the names of the entries whose `no_binary` Python reads as true,
// joined with commas, and pip splits that list at commas and reads `:all:` and `:none:` in it as
// values that change the names before them (`FormatControl.handle_mutual_excludes`), so none is
// returned when a part is one of them, when a record past the budget is not known, or when the
// list starts with `-`, which pip refuses. pip compares the other parts by `canonicalize_name`,
// so each part that is a name is kept as PEP 503 normalizes it. A part that is not a name matches
// no package this table lists and is skipped, unless it has a character outside ASCII, which
// Python's `lower` may turn into a letter of one, as it turns U+212A KELVIN SIGN into `k`.
func pipenvNoBinary(entries []pipenvEntry, recordsSpent bool) map[string]bool {
	names := map[string]bool{}
	for _, entry := range entries {
		if entry.replaced || jsonFalsy(entry.fields["no_binary"]) {
			continue
		}
		if recordsSpent || strings.HasPrefix(entry.name, "-") {
			return nil
		}
		for part := range strings.SplitSeq(entry.name, ",") {
			switch {
			case part == ":all:" || part == ":none:":
				return nil
			case nameRe.MatchString(part):
				names[pep503Name(part)] = true
			case strings.ContainsFunc(part, func(char rune) bool { return char > unicode.MaxASCII }):
				return nil
			}
		}
	}
	return names
}

// pipenvPrefetchNames returns the names, as PEP 503 normalizes them, of a category's entries
// with a hash `prefetch_wheels` may fetch a wheel for, or of one replaced past the budget, which
// may have one. It returns nil, any name, when a record past the budget is not known.
func pipenvPrefetchNames(entries []pipenvEntry, recordsSpent bool) map[string]bool {
	if recordsSpent {
		return nil
	}
	names := map[string]bool{}
	for _, entry := range entries {
		if entry.replaced || (entry.hashes != nil && entry.hashes.prefetch) {
			names[pep503Name(entry.name)] = true
		}
	}
	return names
}

// pipenvHashes is what an entry's `hashes` value gives, read in one pass.
type pipenvHashes struct {
	// first is the value's first byte, which tells its type.
	first byte
	// prefetch is set when `prefetch_wheels`, which iterates the value whatever the entry's
	// source, reads a hash it can match: a string item of a list or a name of an object.
	prefetch bool
	// nonString is set when a list has an item that is not a string, null included.
	nonString bool
	// checked is a list's strings checked as hashes.
	checked checkedList
}

// strictOK reports whether an index package's requirement line, which joins the hashes, reads
// the value: absent, a list of strings, an object, whose names Python's `join` reads, or a
// string, whose characters it reads.
func (hashes *pipenvHashes) strictOK() bool {
	return hashes == nil || hashes.first == '{' || hashes.first == '"' ||
		(hashes.first == '[' && !hashes.nonString)
}

// strict returns the hashes of an index package whose value strictOK reads. An empty list,
// object or string is joined as `--hash=` with no value, which pip's `--hash` option refuses, so
// it counts as a dropped value.
func (hashes *pipenvHashes) strict() checkedList {
	if hashes == nil {
		return checkedList{}
	}
	if !hashes.checked.recorded && !hashes.checked.dropped {
		return checkedList{dropped: true}
	}
	return hashes.checked
}

// unread returns the hashes of a repository, file or path package, whose requirement line does
// not read `hashes`, so its value can be of any type: null has no hash to drop and reads as no
// list, a value that is not a list is one dropped value, and a list item that is not a string,
// null included, is dropped while the list's strings are still checked.
func (hashes *pipenvHashes) unread() checkedList {
	switch {
	case hashes == nil || hashes.first == 'n':
		return checkedList{}
	case hashes.first != '[':
		return checkedList{recorded: true, dropped: true}
	}
	unread := hashes.checked
	unread.dropped = unread.dropped || hashes.nonString
	return unread
}

// readPipenvHashes reads an entry's `hashes` value once, a token at a time, so a long list is
// never decoded into a slice of values and a number in it is never converted, as one past
// float64's range, which Python reads as infinite, fails a conversion. Only the strings that pass
// the hash check are kept, and every listing shares the results.
func readPipenvHashes(raw json.RawMessage) *pipenvHashes {
	hashes := &pipenvHashes{first: jsonFirst(raw)}
	if hashes.first == '"' {
		// Python's `join` reads each character of a string as a hash, and one character never
		// passes the hash check, so a string that is not empty is recorded and dropped.
		if !jsonFalsy(raw) {
			hashes.checked = checkedList{recorded: true, dropped: true}
		}
		return hashes
	}
	if hashes.first != '[' && hashes.first != '{' {
		return hashes
	}
	decoder := pipenvTokens(raw)
	if _, err := decoder.ReadToken(); err != nil {
		hashes.first = 0
		return hashes
	}
	var valid []string
	items, invalid := 0, false
	for kind := decoder.PeekKind(); kind != ']' && kind != '}' && kind != 0; kind = decoder.PeekKind() {
		items++
		if kind != '"' {
			hashes.nonString = true
			if decoder.SkipValue() != nil {
				break
			}
			continue
		}
		item, err := decoder.ReadToken()
		if err != nil {
			break
		}
		// An object's names are its hashes, as Python iterates them, and its values are not read.
		hash := item.String()
		if hashes.first == '{' && decoder.SkipValue() != nil {
			break
		}
		hashes.prefetch = hashes.prefetch || pipenvPrefetchHash(hash)
		if validHash(hash) {
			valid = append(valid, hash)
		} else {
			invalid = true
		}
	}
	hashes.checked = checkHashes(valid)
	hashes.checked.recorded = items > 0
	hashes.checked.dropped = hashes.checked.dropped || invalid
	return hashes
}

// pipenvTokens returns a token reader of a JSON value that reads it as Python's json does: a
// repeated name is not an error, and an unpaired surrogate escape reads as U+FFFD, as Go's
// decoder reads it.
func pipenvTokens(raw []byte) *jsontext.Decoder {
	return jsontext.NewDecoder(bytes.NewReader(raw), jsontext.AllowDuplicateNames(true),
		jsontext.AllowInvalidUTF8(true))
}

// pipenvEachString calls yield with each string of a JSON value, object names included, until
// yield returns false, and reports whether the value read. It reads the value a token at a time,
// so no tree of it is built and a number is never converted.
func pipenvEachString(raw []byte, yield func(string) bool) bool {
	// A scalar other than a string has no string, and a string with no escape is its text, so
	// neither needs a token reader.
	raw = bytes.TrimSpace(raw)
	switch first := jsonFirst(raw); {
	case first == '"' && bytes.IndexByte(raw, '\\') < 0 && len(raw) >= 2:
		yield(string(raw[1 : len(raw)-1]))
		return true
	case first != '"' && first != '[' && first != '{' && first != 0:
		return true
	}
	decoder := pipenvTokens(raw)
	for depth := 0; ; {
		token, err := decoder.ReadToken()
		if err != nil {
			return false
		}
		switch token.Kind() {
		case '"':
			if !yield(token.String()) {
				return true
			}
		case '[', '{':
			depth++
		case ']', '}':
			depth--
		}
		if depth == 0 {
			return true
		}
	}
}

// pipenvAnyString reports whether match is true for a string of a JSON value, object names
// included, and whether the value read.
func pipenvAnyString(raw []byte, match func(string) bool) (found, ok bool) {
	ok = pipenvEachString(raw, func(text string) bool {
		found = match(text)
		return !found
	})
	return found, ok
}

// pipenvHasAnyKey reports whether fields has one of keys.
func pipenvHasAnyKey(fields map[string]json.RawMessage, keys ...string) bool {
	return slices.ContainsFunc(keys, func(key string) bool {
		_, present := fields[key]
		return present
	})
}

// pipArchiveExtensions are the extensions pip reads as an archive (ARCHIVE_EXTENSIONS in
// pip/_internal/utils/filetypes.py, vendored at pipenv v2026.12.6).
var pipArchiveExtensions = []string{".zip", ".whl", ".tar.bz2", ".tbz", ".tar.gz", ".tgz", ".tar",
	".tar.xz", ".txz", ".tlz", ".tar.lz", ".tar.lzma"}

// pipExtrasRe is the trailing extras pip strips from a path before it reads its extension
// (`strip_extras` in pip/_internal/req/constructors.py).
var pipExtrasRe = regexp.MustCompile(`^(.+)(\[[^\]]+\])$`)

// pipNamedLine reports whether pip may read a `file` or `path` that is not a URL as a
// requirement it takes from an index or a URL rather than as a path (`_get_url_from_path` in
// pip/_internal/req/constructors.py): one that does not look like a path, with no `/`, no `\`,
// which is a separator on Windows and fails a requirement elsewhere, and no leading `.`, unless
// it is an archive, and an archive with an `@` after a part that does not look like a path, which
// pip reads as a URL requirement when no such file exists. pip reads a value that looks like a
// path and is not an archive as a path only when it is a directory on the disk, and otherwise as
// a requirement, which then fails unless it is one: only an `@`, before a URL, or `===`, before
// any version text, lets a requirement have a `/` or a `\`.
func pipNamedLine(location string) bool {
	looksLikePath := func(text string) bool {
		return strings.ContainsAny(text, "/\\") || strings.HasPrefix(text, ".")
	}
	if !pipArchive(location) {
		return !looksLikePath(location) || strings.Contains(location, "@") ||
			strings.Contains(location, "===")
	}
	before, _, at := strings.Cut(location, "@")
	return at && !looksLikePath(before)
}

// pipLineKeeps reports whether pip reads a `file` or `path` entry's requirement line with its
// location as written, apart from spaces at either end, which pip strips. A line with a character
// that splits, joins or comments out lines is withheld for its whole category (pipenvLineSplits),
// so what is left is how pip reads one line: the words before the first that starts with `-` are
// the requirement and the rest are options, where `-e` gives the requirement when no word comes
// before it (`break_args_options` in pip/_internal/req/req_file.py). `_location_with_extras`
// writes a true `extras` after the location, or before a URL, so an extra outside the extra name
// characters may close the brackets and add text pip reads, and pip's requirement parser refuses
// an extra that is not a PEP 508 name, such as `.ssl`.
func pipLineKeeps(entry pipenvEntry, location string) bool {
	trimmed := strings.Trim(location, " ")
	if strings.HasPrefix(trimmed, "-") || strings.Contains(trimmed, " -") {
		return false
	}
	if raw, present := entry.fields["extras"]; present && !jsonFalsy(raw) {
		found, ok := pipenvAnyString(raw, func(extra string) bool {
			return !nameRe.MatchString(extra)
		})
		return ok && !found
	}
	return true
}

// pipURLSchemes are the schemes pip reads as a URL (`is_url` in
// pip/_internal/vcs/versioncontrol.py, with the schemes of each version control backend).
var pipURLSchemes = []string{"http", "https", "file", "ftp", "git+http", "git+https", "git+ssh",
	"git+git", "git+file", "hg+file", "hg+http", "hg+https", "hg+ssh", "hg+static-http", "svn+ssh",
	"svn+http", "svn+https", "svn+svn", "svn+file", "bzr+http", "bzr+https", "bzr+ssh", "bzr+sftp",
	"bzr+ftp", "bzr+lp", "bzr+file"}

// pipURL reports whether pip's `is_url` reads a value as a URL: Python's `urlsplit` takes a scheme
// of an ASCII letter followed by ASCII letters, digits, `+`, `-` and `.` before the first `:`,
// in lowercase, and pip accepts one of pipURLSchemes. `git:`, `ssh:` and a scheme pip does not
// list are read as a path.
func pipURL(location string) bool {
	scheme, _, found := strings.Cut(location, ":")
	if !found || scheme == "" || !isASCIILetter(scheme[0]) ||
		strings.Trim(scheme, "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+-.") != "" {
		return false
	}
	return slices.Contains(pipURLSchemes, strings.ToLower(scheme))
}

// pipenvVCSKeys are the version control keys of pipenv's VCS_LIST (pipenv/utils/constants.py),
// in its order.
var pipenvVCSKeys = []string{"git", "svn", "hg", "bzr"}

// pipenvVCSPrefixed returns the version control system of a `file` or `path` value whose scheme,
// in any case and after leading white space, starts with `git+`, `svn+`, `hg+` or `bzr+`, or ""
// for any other value.
func pipenvVCSPrefixed(location string) string {
	scheme, _, found := strings.Cut(strings.TrimLeft(location, " \t\r\n\f\v"), ":")
	vcs, _, prefixed := strings.Cut(strings.ToLower(scheme), "+")
	if !found || !prefixed || !slices.Contains(pipenvVCSKeys, vcs) {
		return ""
	}
	return vcs
}

// pipenvVCSRefChars are the characters of a `ref` or `subdirectory` in the allowlist.
const pipenvVCSRefChars = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789._/-"

// pipenvVCSLocation reads the location of a version control entry: a `git`, `svn`, `hg` or `bzr`
// key's value, or a `file` or `path` value with a `{vcs}+` prefix (prefixRequired). The kind
// and host are reported only for an allowlist of forms pip fetches from as written, and any other
// form is withheld, so this table does not follow how pipenv and pip rewrite the rest. The URL,
// with the `{vcs}+` prefix that matches the key, or for a key's value without it, as pipenv adds
// it, is `http://`, `https://` or `ssh://`, a host and a path that plainURL accepts, so printable
// ASCII with no white space, query or fragment, and user information only for `ssh`. An
// unprefixed value has no `{vcs}+` anywhere in it, as pipenv then leaves the prefix out. A `ref`
// or `subdirectory` Python reads as true, which pipenv joins, is a string of pipenvVCSRefChars,
// `extras` is a list of PEP 508 names, and a `markers` or `os_markers` Python reads as true is
// printable ASCII with no `#`, `\`, `$` or word that starts with `-`, which pip's requirements
// file reading would change. pipenv joins those into the requirement line
// (`requirement_from_lockfile` in pipenv/utils/dependencies.py at v2026.12.6), and in these forms
// `_vcs_url_with_ref`, `add_ssh_scheme_to_git_uri` and `get_link_from_line` keep the URL as
// written. A git repository is kind git, and another is remote.
func pipenvVCSLocation(entry pipenvEntry, vcs, value string, prefixRequired bool) (resolution, bool) {
	withheld := resolution{}
	rest, prefixed := strings.CutPrefix(value, vcs+"+")
	if !prefixed && (prefixRequired || strings.Contains(value, vcs+"+")) {
		return withheld, false
	}
	scheme, _, ok := plainURL(rest, false)
	if !ok || scheme == "file" || (scheme != "ssh" && hasUserinfo(rest)) {
		return withheld, false
	}
	if !prefixRequired {
		for _, key := range []string{"ref", "subdirectory"} {
			raw, present := entry.fields[key]
			if !present || jsonFalsy(raw) {
				continue
			}
			var text string
			if json.Unmarshal(raw, &text) != nil || strings.Trim(text, pipenvVCSRefChars) != "" {
				return withheld, false
			}
		}
	}
	if raw, present := entry.fields["extras"]; present && !pipenvNameList(raw) {
		return withheld, false
	}
	for _, key := range []string{"markers", "os_markers"} {
		raw, present := entry.fields[key]
		if !present || jsonFalsy(raw) {
			continue
		}
		var text string
		if json.Unmarshal(raw, &text) != nil || !pipenvVCSMarkerKeeps(text) {
			return withheld, false
		}
	}
	found, clean := remoteLocation(rest, nil)
	found.Kind = kindRemote
	if vcs == "git" {
		found.Kind = kindGit
	}
	return found, clean
}

// pipenvNameList reports whether a JSON value is a list whose items are all strings PEP 508 reads
// as names. It reads the list a token at a time, so a long list is never decoded into a slice.
func pipenvNameList(raw []byte) bool {
	decoder := pipenvTokens(raw)
	if token, err := decoder.ReadToken(); err != nil || token.Kind() != '[' {
		return false
	}
	for kind := decoder.PeekKind(); kind != ']'; kind = decoder.PeekKind() {
		if kind != '"' {
			return false
		}
		// The value is read in place, and only one with an escape is decoded, so an item costs
		// no allocation.
		value, err := decoder.ReadValue()
		if err != nil {
			return false
		}
		text := []byte(value[1 : len(value)-1])
		if bytes.IndexByte(text, '\\') >= 0 {
			if text, err = jsontext.AppendUnquote(nil, value); err != nil {
				return false
			}
		}
		if !nameRe.Match(text) {
			return false
		}
	}
	return true
}

// pipenvVCSMarkerKeeps reports whether pip's requirements file reading keeps a marker string as
// written, beyond the characters pipenvLineSplits withholds the category for: no `$`, which may
// start a variable, and no word that starts with `-`, which may start an option.
func pipenvVCSMarkerKeeps(marker string) bool {
	return !strings.Contains(marker, "$") && !strings.HasPrefix(marker, "-") &&
		!strings.Contains(marker, " -")
}

// pipURLLocation reads a `file` or `path` value pip's `is_url` reads as a URL and that has no
// `{vcs}+` prefix (pipenvVCSPrefixed). An `http` or `https` URL with `//` after its scheme, and
// a `file:` URL on this disk (pipLocalFileURL), are read by the location reading. Any other, such
// as `ftp`, an `http` or `https` value with no `//` after its scheme, whose path pip keeps as
// written, which may look like an address, or a `file:` URL pip may refuse or read from another
// computer, is withheld.
func pipURLLocation(location string) (resolution, bool) {
	scheme, rest, _ := strings.Cut(location, ":")
	switch strings.ToLower(scheme) {
	case "http", "https":
		if strings.HasPrefix(rest, "//") {
			return remoteLocation(location, nil)
		}
	case "file":
		if pipLocalFileURL(location) {
			return remoteLocation(location, nil)
		}
	}
	return resolution{}, false
}

// pipLocalFileURL reports whether pip reads a `file:` URL as a path on this disk on every
// platform. pip takes the scheme only in lowercase (`location.startswith("file:")` in
// `build_source`, and the assertion in `url_to_path` in pip/_internal/utils/urls.py, vendored at
// pipenv v2026.12.6), and `url_to_path` reads an authority other than none or `localhost` as a
// Windows UNC share and refuses it on other platforms, while Windows also reads a path that starts
// with two separators as a share. So the URL is `file:` in lowercase, optionally `//` and an empty
// or `localhost` authority, then a path whose first character after an optional leading `/` is an
// ASCII letter, digit, `.`, `_` or `-`, which no separator, percent escape or environment variable
// pipenv expands can turn into a host.
func pipLocalFileURL(location string) bool {
	rest, found := strings.CutPrefix(location, "file:")
	if !found {
		return false
	}
	if after, authority := strings.CutPrefix(rest, "//"); authority {
		if rest, found = strings.CutPrefix(after, "/"); !found {
			rest, found = strings.CutPrefix(after, "localhost/")
		}
		if !found {
			return false
		}
	} else {
		rest = strings.TrimPrefix(rest, "/")
	}
	return rest != "" && (isASCIILetter(rest[0]) || (rest[0] >= '0' && rest[0] <= '9') ||
		strings.IndexByte("._-", rest[0]) >= 0)
}

// isASCIILetter reports whether a byte is an ASCII letter.
func isASCIILetter(char byte) bool {
	return (char >= 'a' && char <= 'z') || (char >= 'A' && char <= 'Z')
}

// pipArchive reports whether pip reads a path as an archive (`is_archive_file`): its extension,
// as Python's `posixpath.splitext` takes it after the extras are stripped, with `.tar` before it
// taken too, is one of pipArchiveExtensions in any case.
func pipArchive(path string) bool {
	if match := pipExtrasRe.FindStringSubmatch(path); match != nil {
		path = match[1]
	}
	name := path[strings.LastIndexByte(path, '/')+1:]
	dot := strings.LastIndexByte(name, '.')
	if dot <= 0 || strings.Trim(name[:dot], ".") == "" {
		return false
	}
	base, extension := path[:len(path)-len(name)+dot], name[dot:]
	if strings.HasSuffix(strings.ToLower(base), ".tar") {
		extension = base[len(base)-4:] + extension
	}
	return slices.Contains(pipArchiveExtensions, strings.ToLower(extension))
}

// pipenvLineRenamed reports whether pipenv or pip may read another requirement than the entry's
// from an index package's requirement line, which joins the name, extras, version, markers and
// hashes as written, so the name and each string of those fields is checked. pipenv cuts the
// line at `--index` or ` -i `, reads it as a file when it ends in one of INSTALLABLE_EXTENSIONS,
// five of pipArchiveExtensions, and takes the text before `@ ` as the name
// (`expansive_install_req_from_line` in pipenv/utils/dependencies.py). pip reads the line, up to
// its marker and hashes, as a local file when it ends in one of pipArchiveExtensions in any case
// (`_get_url_from_path` in pip/_internal/req/constructors.py). An `@` may also start a PEP 508 URL pip fetches, `${` starts an
// environment variable pip expands in a requirements file (`expand_env_variables` in
// pip/_internal/req/req_file.py), and an extra outside the extra name characters may close the
// brackets. An extra that is not a PEP 508 name, such as `.ssl`, which pip's requirement parser
// refuses before it picks an index, is withheld too.
func pipenvLineRenamed(entry pipenvEntry) bool {
	if raw, present := entry.fields["extras"]; present {
		found, ok := pipenvAnyString(raw, func(extra string) bool {
			return !nameRe.MatchString(extra)
		})
		if !ok || found {
			return true
		}
	}
	// pipenv also parses the line with no hashes or markers (`Lockfile.get_requirements`), whose
	// end is not the whole line's, so every text that may end a line is checked for an extension.
	found, ok := pipenvLineTexts(entry, func(text string) bool {
		return strings.Contains(text, "--index") || strings.Contains(text, " -i ") ||
			strings.Contains(text, "@") || strings.Contains(text, "${") ||
			pipArchiveEnd(text)
	})
	return !ok || found
}

// pipArchiveEnd reports whether a text ends in one of pipArchiveExtensions in any case.
func pipArchiveEnd(text string) bool {
	return slices.ContainsFunc(pipArchiveExtensions, func(extension string) bool {
		return len(text) >= len(extension) &&
			strings.EqualFold(text[len(text)-len(extension):], extension)
	})
}

// pipenvKeyToken reads an object key and returns it decoded and as the key Python compares. Go's
// decoder reads each unpaired surrogate escape, such as `\ud800`, and U+FFFD itself as U+FFFD,
// while Python keeps each, so a key with U+FFFD is compared by its JSON text decoded with each
// unpaired surrogate written as its WTF-8 bytes (pipenvWTF8), which no other decoded key has.
func pipenvKeyToken(decoder *json.Decoder, data []byte) (string, string, error) {
	start := decoder.InputOffset()
	token, err := decoder.Token()
	if err != nil {
		return "", "", err
	}
	name, _ := token.(string)
	if !pipenvLossy(name) {
		return name, name, nil
	}
	raw := bytes.TrimLeft(data[start:decoder.InputOffset()], " \t\r\n,")
	return name, pipenvWTF8(raw[1 : len(raw)-1]), nil
}

// pipenvWTF8 decodes the text of a JSON string, valid UTF-8 between its quotes, as Python reads
// it, with an unpaired surrogate escape written as the three bytes WTF-8 gives it.
func pipenvWTF8(raw []byte) string {
	decoded := make([]byte, 0, len(raw))
	unit := func(at int) (rune, bool) {
		if at+6 > len(raw) || raw[at] != '\\' || raw[at+1] != 'u' {
			return 0, false
		}
		value, err := strconv.ParseUint(string(raw[at+2:at+6]), 16, 16)
		return rune(value), err == nil
	}
	for index := 0; index < len(raw); index++ {
		if raw[index] != '\\' {
			decoded = append(decoded, raw[index])
			continue
		}
		index++
		switch raw[index] {
		case 'b':
			decoded = append(decoded, '\b')
		case 'f':
			decoded = append(decoded, '\f')
		case 'n':
			decoded = append(decoded, '\n')
		case 'r':
			decoded = append(decoded, '\r')
		case 't':
			decoded = append(decoded, '\t')
		case 'u':
			first, _ := unit(index - 1)
			index += 4
			if second, paired := unit(index + 1); paired && utf16.IsSurrogate(first) &&
				first < 0xdc00 && second >= 0xdc00 && second <= 0xdfff {
				decoded = utf8.AppendRune(decoded, utf16.DecodeRune(first, second))
				index += 6
			} else if utf16.IsSurrogate(first) {
				decoded = append(decoded, byte(0xe0|first>>12), byte(0x80|first>>6&0x3f),
					byte(0x80|first&0x3f))
			} else {
				decoded = utf8.AppendRune(decoded, first)
			}
		default:
			// `"`, `\` and `/` stand for themselves.
			decoded = append(decoded, raw[index])
		}
	}
	return string(decoded)
}

// pipenvLossy reports whether a decoded string has U+FFFD, which an unpaired surrogate escape
// decodes to.
func pipenvLossy(text string) bool {
	return strings.ContainsRune(text, utf8.RuneError)
}

// pipenvLineLossy reports whether the entry's name or a string of the fields its requirement line
// joins for its source has U+FFFD. Only a field whose JSON has an escape or U+FFFD itself is
// decoded.
func pipenvLineLossy(entry pipenvEntry, keys []string) bool {
	if pipenvLossy(entry.name) {
		return true
	}
	for _, key := range keys {
		raw := entry.fields[key]
		if !bytes.Contains(raw, []byte(`\u`)) && !bytes.Contains(raw, []byte("\uFFFD")) {
			continue
		}
		if found, ok := pipenvAnyString(raw, pipenvLossy); !ok || found {
			return true
		}
	}
	return false
}

// pipenvLineTexts reports whether match is true for the entry's name, its text or a string of
// the fields `requirement_from_lockfile` joins into a requirement line for any source, and
// whether each field read. Each field is read a token at a time, so no tree of it is built.
func pipenvLineTexts(entry pipenvEntry, match func(string) bool) (found, ok bool) {
	if match(entry.name) || match(entry.text) {
		return true, true
	}
	for _, key := range []string{"extras", "version", "markers", "os_markers", "hashes", "ref",
		"subdirectory", "file", "path", "git", "hg", "svn", "bzr"} {
		raw, present := entry.fields[key]
		if !present {
			continue
		}
		if found, ok = pipenvAnyString(raw, match); !ok || found {
			return found, ok
		}
	}
	return false, true
}

// pipenvLineKeys are the fields whose strings pipenvLineSplits checks: each one
// `requirement_from_lockfile` joins into a requirement line for any source, and `index`, which it
// does not join, checked too so that the rule has no exception to follow.
var pipenvLineKeys = []string{"extras", "version", "markers", "os_markers", "hashes", "ref",
	"subdirectory", "file", "path", "git", "hg", "svn", "bzr", "index"}

// pipenvLineSplits reports whether an entry's requirement line may change how pip reads another
// line of the requirements file pipenv writes for a category's packages (`pip_install_deps` in
// pipenv/utils/pip.py), which every package of the category is read from. pip splits the file
// with Python's `splitlines`, which splits on control characters and on U+0085, U+2028 and
// U+2029, decodes a file with no UTF-8 marker in the locale's encoding, in which UTF-8 bytes may
// read as U+0085, joins a line that ends in `\` to the next, removes a `#` comment, and expands
// `${` before it parses options (`preprocess` in pip/_internal/req/req_file.py), so a line may add
// an option line such as `-i`, or join, hide or add a requirement line. Rather than follow each of
// those, an entry is read as splitting when its name is blank, or its name, its text or a string
// of pipenvLineKeys has a `\`, a control character, a character outside ASCII or `${`, starts
// with `-`, as a line that starts with `-` is an option line, has a `;` outside `markers` and
// `os_markers`, after which pip reads a marker, or has a `#` at its start or after a space. pip
// removes a comment only from a `#` at the start of a line or after white space (`COMMENT_RE` in
// pip/_internal/req/req_file.py), so a `#` inside a string, such as a URL's `#sha256=` fragment,
// stays part of its own line. The string's start may follow a space pipenv joins before it. It
// also reports, in the same pass, whether any of those strings has a `#` anywhere, which pip may
// read as the start of a URL's fragment or as the end of a reference, so it changes how pip reads
// the entry's own line. Once a string splits the rest are not read, as the whole category is
// then withheld.
func pipenvLineSplits(entry pipenvEntry) (splits, hashed bool) {
	if strings.TrimSpace(entry.name) == "" {
		return true, false
	}
	unsafe := func(semicolon bool) func(string) bool {
		return func(text string) bool {
			hashed = hashed || strings.Contains(text, "#")
			return strings.HasPrefix(strings.TrimSpace(text), "-") || strings.Contains(text, "${") ||
				strings.HasPrefix(text, "#") || strings.Contains(text, " #") ||
				strings.ContainsFunc(text, func(char rune) bool {
					return char < ' ' || char >= 0x7f || char == '\\' || (semicolon && char == ';')
				})
		}
	}
	if unsafe(true)(entry.name) || unsafe(true)(entry.text) {
		return true, hashed
	}
	for _, key := range pipenvLineKeys {
		raw, present := entry.fields[key]
		if !present {
			continue
		}
		if found, ok := pipenvAnyString(raw, unsafe(key != "markers" && key != "os_markers")); !ok || found {
			return true, hashed
		}
	}
	return false, hashed
}

// pipenvListing is the `install_search_all_sources` setting a Pipfile.lock is listed for.
type pipenvListing int

const (
	pipenvListOff pipenvListing = iota
	pipenvListOn
	pipenvListUnknown
)

// pipenvIndexes are what a package's index is read from: the named sources pipenv's lookup
// reaches, the first source when pipenv can read its name, the source named null, the first
// source whatever its name, the number of sources and the kind every source has, or empty when
// they differ.
type pipenvIndexes struct {
	named       map[string]pipenvIndex
	first, sole *pipenvIndex
	count       int
	// withURL is how many sources have a URL (pipenvSources).
	withURL int
	anyKind string
	// anyOK reports whether anyKind is the whole location, as for local sources with nothing
	// withheld.
	anyOK bool
}

// pipenvCategoryFacts is what each entry of a category reads from the category's name, checked
// once: whether it has U+FFFD (pipenvLossy) and its checked group list.
type pipenvCategoryFacts struct {
	lossy  bool
	groups checkedList
}

// readPipenvCategory reads one category's packages, keyed by name, and reports whether plette's
// `PackageCollection.validate` accepts it, an object whose packages' last values each pass, and
// whether the value was read at all. Another value is read past and not kept. Past the record
// budget the rest of the packages are checked and read past without being kept, and an earlier
// entry such a package replaces is not listed.
func readPipenvCategory(decoder *json.Decoder, data []byte, category string,
	budget *recordBudget) ([]pipenvEntry, bool, bool) {
	if jsonNext(decoder, data) != '{' {
		return nil, false, skipJSONValue(decoder, data)
	}
	if _, err := decoder.Token(); err != nil {
		return nil, false, false
	}
	var entries []pipenvEntry
	byName := map[string]int{}
	// pastRefused holds the keys of entries past the budget whose last value plette refuses.
	pastRefused := map[string]bool{}
	for decoder.More() {
		name, key, err := pipenvKeyToken(decoder, data)
		if err != nil {
			return nil, false, false
		}
		if !budget.record() {
			if index, seen := byName[key]; seen {
				entries[index].replaced = true
			}
			if !pletteEntryPast(decoder, data, key, pastRefused) {
				return nil, false, false
			}
			continue
		}
		entry := pipenvEntry{name: name, category: category}
		// An entry that is not an object keeps nil fields and is counted when it is listed.
		var raw json.RawMessage
		if decoder.Decode(&raw) != nil {
			return nil, false, false
		}
		if json.Unmarshal(raw, &entry.fields) != nil {
			entry.fields = nil
			// `requirement_from_lockfile` reads a string as `name==value`, so a version is the
			// pin of a package with no other key.
			var value string
			if json.Unmarshal(raw, &value) == nil {
				entry.text = value
			}
			if entry.text != "" && poetryCompleteVersionRe.MatchString(strings.ToLower(value)) {
				pin, _ := json.Marshal(pipenvVersionPin + value)
				entry.fields = map[string]json.RawMessage{"version": pin}
			}
		}
		switch jsonFirst(raw) {
		case '"':
			entry.valid = true
		case '{':
			entry.valid = pletteFieldsOK(entry.fields)
		}
		if hashes, present := entry.fields["hashes"]; present {
			entry.hashes = readPipenvHashes(hashes)
		}
		if index, seen := byName[key]; seen {
			entries[index] = entry
			continue
		}
		byName[key] = len(entries)
		entries = append(entries, entry)
	}
	valid := len(pastRefused) == 0
	for _, entry := range entries {
		valid = valid && (entry.replaced || entry.valid)
	}
	_, err := decoder.Token()
	return entries, valid, err == nil
}

// pipenvPackageKeys are plette's `KNOWN_PACKAGE_KEYS` (plette/models/packages.py), the only keys
// `PackageSpecfiers.validate` accepts in a package entry.
var pipenvPackageKeys = map[string]struct{}{"git": {}, "svn": {}, "hg": {}, "bzr": {}, "ref": {},
	"subdirectory": {}, "name": {}, "version": {}, "extras": {}, "editable": {}, "markers": {},
	"os_markers": {}, "hashes": {}, "index": {}, "no_binary": {}, "pip_args": {},
	"skip_resolver": {}, "path": {}, "file": {}, "os_name": {}, "sys_platform": {},
	"platform_machine": {}, "platform_python_implementation": {}, "platform_release": {},
	"platform_system": {}, "platform_version": {}, "python_version": {},
	"python_full_version": {}, "implementation_name": {}, "implementation_version": {}}

// pletteFieldsOK reports whether plette's `PackageSpecfiers.validate` accepts a package entry's
// fields: every key is in pipenvPackageKeys, and `version` is a string, `extras` and `pip_args`
// are lists and `editable` is a boolean when present.
func pletteFieldsOK(fields map[string]json.RawMessage) bool {
	for key, value := range fields {
		if _, known := pipenvPackageKeys[key]; !known {
			return false
		}
		first := jsonFirst(value)
		switch key {
		case "version":
			if first != '"' {
				return false
			}
		case "extras", "pip_args":
			if first != '[' {
				return false
			}
		case "editable":
			if value := bytes.TrimSpace(value); !bytes.Equal(value, []byte("true")) &&
				!bytes.Equal(value, []byte("false")) {
				return false
			}
		}
	}
	return true
}

// pletteEntryPast reads past one package entry that is not kept, and records in refused whether
// plette's `Package.validate` refuses its value, a string or an object pletteFieldsOK accepts, as
// the last value of key. It reports whether the value was read in full. An object is read a token
// at a time, its names checked and its values skipped, so no map of its fields is built.
func pletteEntryPast(decoder *json.Decoder, data []byte, key string, refused map[string]bool) bool {
	first := jsonNext(decoder, data)
	valid := first == '"'
	if first == '{' {
		var read bool
		if valid, read = pletteObjectPast(decoder, data); !read {
			return false
		}
	} else if !skipJSONValue(decoder, data) {
		return false
	}
	if valid {
		delete(refused, key)
	} else {
		refused[strings.Clone(key)] = true
	}
	return true
}

// pletteObjectPast reads past a package entry that is an object, and reports whether
// pletteFieldsOK accepts its fields, taking the last value of a repeated name as JSON does, and
// whether it was read in full.
func pletteObjectPast(decoder *json.Decoder, data []byte) (bool, bool) {
	if _, err := decoder.Token(); err != nil {
		return false, false
	}
	known, versionOK, extrasOK, pipArgsOK, editableOK := true, true, true, true, true
	for decoder.More() {
		token, err := decoder.Token()
		if err != nil {
			return false, false
		}
		name, _ := token.(string)
		if _, listed := pipenvPackageKeys[name]; !listed {
			known = false
		}
		next := jsonNext(decoder, data)
		switch name {
		case "version":
			versionOK = next == '"'
		case "extras":
			extrasOK = next == '['
		case "pip_args":
			pipArgsOK = next == '['
		case "editable":
			editableOK = next == 't' || next == 'f'
		}
		if !skipJSONValue(decoder, data) {
			return false, false
		}
	}
	_, err := decoder.Token()
	return known && versionOK && extrasOK && pipArgsOK && editableOK, err == nil
}

// pletteCategory reads past a category that is not kept, and reports whether plette's
// `PackageCollection.validate` accepts it, an object whose entries' last values each pass, and
// whether it was read in full.
func pletteCategory(decoder *json.Decoder, data []byte) (bool, bool) {
	if jsonNext(decoder, data) != '{' {
		return false, skipJSONValue(decoder, data)
	}
	if _, err := decoder.Token(); err != nil {
		return false, false
	}
	refused := map[string]bool{}
	for decoder.More() {
		_, key, err := pipenvKeyToken(decoder, data)
		if err != nil || !pletteEntryPast(decoder, data, key, refused) {
			return false, false
		}
	}
	_, err := decoder.Token()
	return len(refused) == 0, err == nil
}

// pipenvPipArgs sets each entry's pipArgs as `_pip_args_for_dependency` (pipenv/routines/
// install.py) finds them: from the first entry of the category whose name, in lowercase with `-`
// and `.` as `_`, is the entry's, or whose requirement line (`requirement_from_lockfile`, with no
// hashes or markers) is the entry's, with none when that entry is not an object. An index entry's
// key is not always the name its line starts with, such as `demo[extra]` or a `version` of
// `x==1.0`, so any entry's line may be another's. This table does not build requirement lines, so
// an entry whose first spelling comes after any entry with `pip_args` pipenv uses, or after one
// replaced past the budget, may take them too. Each entry's value is read once.
func pipenvPipArgs(entries []pipenvEntry) {
	first := make(map[string]bool, len(entries))
	earlier := false
	for index := range entries {
		used := entries[index].replaced || pipenvPipArgsUsed(entries[index].fields["pip_args"])
		key := pipenvNameFold.Replace(strings.ToLower(entries[index].name))
		// Python's `str.lower` differs from Go's outside ASCII (U+0130, a final sigma), so a
		// name with a byte outside ASCII is matched only to itself. A spelling it may match
		// in pipenv and not here only makes this table read pip_args where pipenv may not.
		if strings.ContainsFunc(entries[index].name, func(char rune) bool {
			return char > unicode.MaxASCII
		}) {
			key = "\x00" + entries[index].name
		}
		answer, seen := first[key]
		if !seen {
			answer = used || earlier
			first[key] = answer
		}
		entries[index].pipArgs = answer
		earlier = earlier || used
	}
}

// pipenvPipArgsUsed reports whether pipenv adds a `pip_args` value to pip's command line: a
// string, or a list of strings that is not empty. It ignores any other value, a list with an
// item that is not a string, null included.
// The list is read a token at a time, so no slice of its items is built.
func pipenvPipArgsUsed(value json.RawMessage) bool {
	trimmed := bytes.TrimSpace(value)
	switch jsonFirst(trimmed) {
	case '"':
		return true
	case '[':
		return string(bytes.TrimSpace(trimmed[1:])) != "]" && pipenvStringList(trimmed)
	}
	return false
}

// pipenvNameFold writes `-` and `.` as `_`, as `_pip_args_for_dependency` compares names.
var pipenvNameFold = strings.NewReplacer("-", "_", ".", "_")

// skipJSONRest reads past the rest of an array or object whose opening delimiter, open, was read
// from input, and reports whether it was read in full.
func skipJSONRest(decoder *json.Decoder, input []byte, open json.Delim) bool {
	for decoder.More() {
		if open == '{' {
			if _, err := decoder.Token(); err != nil {
				return false
			}
		}
		if !skipJSONValue(decoder, input) {
			return false
		}
	}
	_, err := decoder.Token()
	return err == nil
}

// jsonSkipped reads past a JSON value without converting it.
type jsonSkipped struct{}

func (*jsonSkipped) UnmarshalJSON([]byte) error { return nil }

// readPipenvMeta reads `_meta`: whether its pipfile-spec is the one this table reads, a number
// equal to 6 as Python compares it, the URL of each named source that wanted has, and whether its
// last `hash` is one pipenvHashRead does not accept, and reports whether plette's `Meta.validate`
// (plette/models/sections.py) accepts it: an object with `hash`, `requires` and `sources` keys, a
// `requires` pletteRequiresOK accepts and a last `sources` value readPipenvSources accepts.
// `_meta` is read as a stream, so nothing it has but those values is kept.
func readPipenvMeta(raw json.RawMessage, wanted map[string]struct{}) (sources pipenvSources,
	supported, hashUnchecked, ok bool) {
	sources = pipenvSources{byName: map[string]string{}}
	// plette validates `_meta` only when the key is present, and pipenv then builds one of
	// pipfile-spec 6 from the Pipfile, which this table does not read, so the file has no sources
	// it can name.
	if raw == nil {
		return sources, true, false, true
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	if token, err := decoder.Token(); err != nil || token != json.Delim('{') {
		return sources, false, false, false
	}
	sourcesOK := true
	hasHash, hasRequires, hasSources, requiresOK := false, false, false, false
	for decoder.More() {
		token, err := decoder.Token()
		if err != nil {
			return sources, false, false, false
		}
		switch token {
		case "hash":
			// `Hash.validate` checks no field, so plette accepts any value, and pipenv's own
			// reads of it decide whether it installs. Python's json keeps the last of a
			// repeated key.
			hasHash = true
			start := decoder.InputOffset()
			if !skipJSONValue(decoder, raw) {
				return sources, false, false, false
			}
			hashUnchecked = !pipenvHashRead(bytes.TrimLeft(raw[start:decoder.InputOffset()], " \t\r\n:"))
		case "requires":
			var value json.RawMessage
			if decoder.Decode(&value) != nil {
				return sources, false, false, false
			}
			hasRequires, requiresOK = true, pletteRequiresOK(value)
		case "pipfile-spec":
			var value json.RawMessage
			if decoder.Decode(&value) != nil {
				return sources, false, false, false
			}
			var number float64
			supported = json.Unmarshal(value, &number) == nil && number == pipenvSpec
		case "sources":
			// Python's json keeps the last of a repeated key.
			sources, hasSources = pipenvSources{byName: map[string]string{}}, true
			var read bool
			if sourcesOK, read = readPipenvSources(decoder, raw, wanted, &sources); !read {
				return sources, false, false, false
			}
		default:
			if !skipJSONValue(decoder, raw) {
				return sources, false, false, false
			}
		}
	}
	return sources, supported, hashUnchecked,
		sourcesOK && hasHash && hasRequires && hasSources && requiresOK
}

// pipenvHashRead reports whether pipenv reads a `_meta.hash` value in the form pipenv writes: an
// object whose last `sha256` is a string or absent. pipenv reads
// `_meta["hash"].get("sha256")` in `Lockfile.hash` (pipenv/utils/lockfile.py), which a plain
// `pipenv install` runs, and `do_install_dependencies` (pipenv/routines/install.py), which
// `pipenv sync` and `pipenv install --ignore-pipfile` run unless quiet or bare, also takes the
// last six characters of a true one, so both fail on a value that is not an object, such as
// null, and the second on a `sha256` such as a number or an object that is not empty. Any other
// value is unchecked, a false or list `sha256` that pipenv reads included. It reads the value a
// token at a time, so no value is copied.
func pipenvHashRead(raw []byte) bool {
	if jsonFirst(raw) != '{' {
		return false
	}
	decoder := pipenvTokens(raw)
	if _, err := decoder.ReadToken(); err != nil {
		return false
	}
	read := true
	for decoder.PeekKind() == '"' {
		name, err := decoder.ReadToken()
		if err != nil {
			return false
		}
		// Python's json keeps the last of a repeated name.
		if name.String() == "sha256" {
			read = decoder.PeekKind() == '"'
		}
		if decoder.SkipValue() != nil {
			return false
		}
	}
	return read && decoder.PeekKind() == '}'
}

// pipenvOtherSpec reports whether `_meta` is an object whose last `pipfile-spec` is present and
// is not 6 as Python compares it. It reads `_meta` a token at a time.
func pipenvOtherSpec(raw json.RawMessage) bool {
	if jsonFirst(raw) != '{' {
		return false
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	if _, err := decoder.Token(); err != nil {
		return false
	}
	other := false
	for decoder.More() {
		token, err := decoder.Token()
		if err != nil {
			return false
		}
		if token != "pipfile-spec" {
			if !skipJSONValue(decoder, raw) {
				return false
			}
			continue
		}
		var value json.RawMessage
		if decoder.Decode(&value) != nil {
			return false
		}
		var number float64
		other = json.Unmarshal(value, &number) != nil || number != pipenvSpec
	}
	return other
}

// pletteRequiresOK reports whether plette's `Requires.validate` accepts `_meta.requires`. It
// tests `key in data` for `python_version` and `python_full_version`, and then that `data[key]`
// is a string, so an object passes when each of those keys it has is a string, a list or a string
// passes only when neither key is an item of it or a substring of it, as Python then indexes it
// with a string and fails, and another value fails the `in` test.
func pletteRequiresOK(raw []byte) bool {
	keys := []string{"python_version", "python_full_version"}
	first := jsonFirst(raw)
	if first == '"' {
		var text string
		return json.Unmarshal(raw, &text) == nil &&
			!strings.Contains(text, keys[0]) && !strings.Contains(text, keys[1])
	}
	if first != '{' && first != '[' {
		return false
	}
	// A list or an object is read a token at a time, so a long one is never decoded whole.
	decoder := pipenvTokens(raw)
	if _, err := decoder.ReadToken(); err != nil {
		return false
	}
	refused := map[string]bool{}
	for kind := decoder.PeekKind(); kind != ']' && kind != '}'; kind = decoder.PeekKind() {
		if kind == 0 {
			return false
		}
		if kind != '"' {
			if decoder.SkipValue() != nil {
				return false
			}
			continue
		}
		token, err := decoder.ReadToken()
		if err != nil {
			return false
		}
		text := token.String()
		if first == '[' {
			if slices.Contains(keys, text) {
				return false
			}
			continue
		}
		// JSON keeps the last of a repeated key.
		if slices.Contains(keys, text) {
			refused[text] = decoder.PeekKind() != '"'
		}
		if decoder.SkipValue() != nil {
			return false
		}
	}
	return !refused[keys[0]] && !refused[keys[1]]
}

// jsonFalsy reports whether a raw JSON value is absent or one Python treats as false: null,
// false, zero, an empty string, an empty object or an empty array.
// A container is read by its first token only, so a large `_meta` is not decoded here, and a
// number past float64's range, which Python reads as infinite, is true.
func jsonFalsy(raw []byte) bool {
	if len(bytes.TrimSpace(raw)) == 0 {
		return true
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	token, err := decoder.Token()
	if err != nil {
		return false
	}
	switch typed := token.(type) {
	case nil:
		return true
	case bool:
		return !typed
	case float64:
		return typed == 0
	case string:
		return typed == ""
	case json.Delim:
		return !decoder.More()
	}
	return false
}

// pipenvSources is what `_meta.sources` says: the URL of each source name a package names, the
// first source's URL and how many sources there are.
type pipenvSources struct {
	byName map[string]string
	first  string
	count  int
	// withURL is how many sources have a URL, the ones pip and the prefetch are given.
	withURL int
	// local and remote report whether any source is a `file:` index on this disk, and any other,
	// and localWithheld whether part of a local one's location is withheld.
	local, remote, localWithheld bool
}

// pipenvIndex is a source's location, read once for every package from it, and its identity, a
// digest of its URL.
type pipenvIndex struct {
	location resolution
	ok       bool
	identity string
}

// newPipenvIndex reads a source URL as an index, with the kind pipenvKind gives it and the host
// of a remote one, with the host of a URL with a NUL byte withheld. pipenv stops an install from
// a source with an empty URL (`prepare_pip_source_args` in pipenv/utils/indexes.py), so such a
// source has no kind and is counted, as is one in a form pipenvKind gives no kind.
func newPipenvIndex(location string) pipenvIndex {
	index := pipenvIndex{}
	kind := pipenvKind(location)
	index.location, index.ok = remoteLocation(location, nil)
	if location == "" || kind == "" {
		index.location, index.ok = resolution{}, false
	} else {
		index.location.Kind = kind
	}
	// pipenv hands the URL to pip, where a NUL byte fails the process call or is fetched as
	// `%00`, so the host is withheld and counted.
	if strings.ContainsRune(location, 0) {
		index.location.Host, index.ok = "", false
	}
	if pipenvRawExpansion(location) {
		index.location.Host, index.ok = "", false
	}
	sum := sha256.Sum256([]byte(location))
	index.identity = string(sum[:])
	return index
}

// pipenvRawExpansion reports whether an environment variable in a source URL's user information
// may change its host. pipenv expands a URL with a `$` in `expand_url_credentials`
// (pipenv/utils/shell.py at v2026.12.6), which percent-encodes what it puts in the user
// information, except where Python's `urlsplit` raises, where it expands the whole URL as it is,
// so a variable with `@other.example/` in it names another host. `urlsplit` raises for an
// authority with a `[` or `]` that is not an IPv6 host, or with a character outside ASCII whose
// NFKC form has a delimiter, such as U+2100. This table does not port those checks and takes any
// authority with a `[`, a `]` or a character outside ASCII.
func pipenvRawExpansion(location string) bool {
	authority := urlAuthority(location)
	return strings.Contains(location, "$") &&
		(strings.ContainsAny(authority, "[]") || !asciiOnly(authority))
}

// pipenvKind is the kind of an index at a source URL, read only from the forms pip fetches an
// index from as written. pip joins the package's name to the URL and reads the result with
// `build_source` (pip/_internal/index/sources.py, vendored at pipenv v2026.12.6): a path that
// exists on the disk, then a `file:` URL, then a URL `is_url` reads, which it fetches, and it
// ignores anything else. So `http://` or `https://`, in any case, is remote, and a `file:` URL on
// this disk (pipLocalFileURL) is local. Any other form has no kind: a `file:` URL in another case
// or with another authority, which pip may refuse or read from another computer, a path with no
// scheme, which pip reads only when it exists, an scp-like address, `ssh://` or `git://`, which
// pip ignores, `git+https://`, from which pip fetches no index, `ftp://`, white space before the
// scheme, a scheme an environment variable gives, as pipenv expands a `$`
// (`expand_url_credentials`), and a port with a leading zero, which is fetched as another port
// (zeroLedPort).
func pipenvKind(location string) string {
	if zeroLedPort(location) {
		return ""
	}
	scheme, rest, _ := strings.Cut(location, ":")
	switch {
	case (strings.EqualFold(scheme, "http") || strings.EqualFold(scheme, "https")) &&
		strings.HasPrefix(rest, "//"):
		return kindRemote
	case pipLocalFileURL(location):
		return kindLocal
	}
	return ""
}

// readPipenvSources reads `_meta.sources` into sources, keeping the first URL of each name wanted
// has, and reports whether pipenv reads it and whether it was read at all. pipenv's
// `Lockfile.load` (pipenv/utils/locking.py) validates the file with the plette it vendors, which
// iterates the value and checks each item against `Source.__SCHEMA__`
// (plette/models/sources.py), so null, a non-empty object or string, an item that is not an
// object, or an item whose `name` or `url` is missing or not a string, or whose `verify_ssl` is
// present and not a boolean, fails, while an empty object, list or string is no sources.
func readPipenvSources(decoder *json.Decoder, raw []byte, wanted map[string]struct{},
	sources *pipenvSources) (bool, bool) {
	switch jsonNext(decoder, raw) {
	case '{':
		if _, err := decoder.Token(); err != nil {
			return false, false
		}
		if !decoder.More() {
			_, err := decoder.Token()
			return true, err == nil
		}
		return false, skipJSONRest(decoder, raw, '{')
	case '"':
		// pipenv iterates a string by its characters, so an empty one is no sources.
		var text string
		err := decoder.Decode(&text)
		return err == nil && text == "", err == nil
	case '[':
		if _, err := decoder.Token(); err != nil {
			return false, false
		}
	default:
		return false, skipJSONValue(decoder, raw)
	}
	valid := true
	// name and location are declared once, as each item decoded into them would otherwise
	// allocate them again.
	var name, location string
	for decoder.More() {
		if jsonNext(decoder, raw) != '{' {
			valid = false
			if !skipJSONValue(decoder, raw) {
				return false, false
			}
			continue
		}
		if _, err := decoder.Token(); err != nil {
			return false, false
		}
		name, location = "", ""
		named, hasURL, verifyOK := false, false, true
		for decoder.More() {
			key, err := decoder.Token()
			if err != nil {
				return false, false
			}
			var value json.RawMessage
			if decoder.Decode(&value) != nil {
				return false, false
			}
			switch key {
			// JSON keeps the last of a repeated key, and decoding null leaves a string as it was.
			case "url":
				location = ""
				hasURL = jsonFirst(value) == '"' && json.Unmarshal(value, &location) == nil
			case "name":
				name = ""
				named = jsonFirst(value) == '"' && json.Unmarshal(value, &name) == nil
			case "verify_ssl":
				verifyOK = bytes.Equal(value, []byte("true")) || bytes.Equal(value, []byte("false"))
			}
		}
		if _, err := decoder.Token(); err != nil {
			return false, false
		}
		valid = valid && hasURL && named && verifyOK
		// pip is never given a source with an empty URL (`prepare_pip_source_args` and
		// `prefetch_wheels`), so it does not count toward the kind pip may take a package from.
		switch kind := pipenvKind(location); {
		case location == "":
		case kind == "":
			// Either kind, once the variables are expanded.
			sources.local, sources.remote = true, true
		case kind == kindLocal:
			sources.local = true
			if _, ok := remoteLocation(location, nil); !ok || strings.ContainsRune(location, 0) {
				sources.localWithheld = true
			}
		default:
			sources.remote = true
		}
		if location != "" {
			sources.withURL++
		}
		if sources.count++; sources.count == 1 {
			sources.first = strings.Clone(location)
		}
		if _, keep := wanted[name]; keep && named {
			if _, seen := sources.byName[name]; !seen {
				sources.byName[strings.Clone(name)] = strings.Clone(location)
			}
		}
	}
	_, err := decoder.Token()
	return valid, err == nil
}

// jsonNext returns the first byte of the next value in input, which follows the last token the
// decoder read after spaces and a `:` or `,`, or 0 at the end. A scalar is never read as a token,
// as the decoder converts a number to a float64 and fails on one past its range, which Python
// reads as infinity.
func jsonNext(decoder *json.Decoder, input []byte) byte {
	next := bytes.TrimLeft(input[decoder.InputOffset():], " \t\r\n:,")
	if len(next) == 0 {
		return 0
	}
	return next[0]
}

// skipJSONValue reads past one value of input, and reports whether it was read in full.
func skipJSONValue(decoder *json.Decoder, input []byte) bool {
	// An array or object is read token by token, as decoding one buffers all of it.
	if next := jsonNext(decoder, input); next == '{' || next == '[' {
		if _, err := decoder.Token(); err != nil {
			return false
		}
		return skipJSONRest(decoder, input, json.Delim(next))
	}
	var skipped jsonSkipped
	return decoder.Decode(&skipped) == nil
}

// listPipenvEntry checks one package and lists it. A package with no version whose selected
// source, a git, Mercurial, Subversion or Bazaar repository, a file or a path, has a value is
// skipped without a count, and one whose selected value is empty or null is dropped. A package from an index with no version, a version that is not pipenv's `==` pin, or a
// field of a type pipenv does not write, drops the entry. A repository's URL, ref and
// subdirectory are the entry's identity.
func listPipenvEntry(gathered *collector, entry pipenvEntry, category pipenvCategoryFacts,
	indexes pipenvIndexes, mode pipenvListing, noBinary, prefetchName bool) {
	// Go's JSON decoder reads an unpaired surrogate escape, such as `\ud800`, as U+FFFD, which
	// Python keeps, so a category name with U+FFFD may be another one in Python, and the entry
	// is dropped.
	if entry.fields == nil || category.lossy {
		gathered.drop()
		return
	}
	text := func(key string) (string, bool) {
		value, present := entry.fields[key]
		if !present || jsonNull(value) {
			return "", true
		}
		var decoded string
		decodeErr := json.Unmarshal(value, &decoded)
		return decoded, decodeErr == nil
	}
	pin, versionOK := text("version")
	reference, referenceOK := text("ref")
	file, fileOK := text("file")
	localPath, pathOK := text("path")
	index, _ := text("index")
	subdirectory, subdirectoryOK := text("subdirectory")
	// vcs is the first key of pipenv's VCS_LIST (pipenv/utils/constants.py) the entry has, which
	// `requirement_from_lockfile` (pipenv/utils/dependencies.py) takes whatever its value, and
	// repository its URL. After the repositories it takes `file` before `path` the same way.
	vcs, repository, vcsOK := "", "", true
	for _, key := range pipenvVCSKeys {
		if _, present := entry.fields[key]; present && vcs == "" {
			vcs = key
			repository, vcsOK = text(key)
		}
	}
	_, filePresent := entry.fields["file"]
	_, pathPresent := entry.fields["path"]
	local := file
	if !filePresent {
		local = localPath
	}
	// `requirement_from_lockfile` does not read `index`, and `batch_install` reads it only with
	// `install_search_all_sources` off, where every source's name is a string, so an `index`
	// that is not a string names no source and does not drop the entry.
	indexValue, indexPresent := entry.fields["index"]
	indexString := jsonFirst(indexValue) == '"'
	// `requirement_from_lockfile` returns for a repository, file or path package before it reads
	// `hashes`, and joins an index package's hashes whenever the key is present, so a value that
	// is not a list of strings, null or a list with null in it included, fails its requirement.
	hashesOK := vcs != "" || filePresent || pathPresent || entry.hashes.strictOK()
	// It reads `ref` and `subdirectory` only for a repository, and `file` and `path` only when
	// it selects them, so a value of another type in a key it does not read is not checked.
	// A repository's `ref` and `subdirectory` are joined into the line with Python's `str`
	// when Python reads them as true (`_vcs_url_with_ref` and `_vcs_url_with_subdirectory`),
	// and left out otherwise, so a value of another type does not drop the entry either: a
	// false one is empty, and another is kept as its JSON text for the identity. That is not the
	// text pipenv joins, so a true `ref` of another type, which may hold a credential, is counted
	// as a withheld location value, as a string `ref` with a credential is.
	// In the identity each string is quoted and JSON text of another type is not, so `true` and
	// `"true"`, which pipenv joins as `True` and `true`, stay two artifacts.
	selectedOK, referenceJoined := true, true
	referenceIdentity, subdirectoryIdentity := strconv.Quote(reference), strconv.Quote(subdirectory)
	if raw := entry.fields["ref"]; vcs != "" && !referenceOK && !jsonFalsy(raw) {
		reference, referenceJoined = string(bytes.TrimSpace(raw)), false
		referenceIdentity = reference
	}
	if raw := entry.fields["subdirectory"]; vcs != "" && !subdirectoryOK && !jsonFalsy(raw) {
		subdirectoryIdentity = string(bytes.TrimSpace(raw))
	}
	switch {
	case vcs != "":
		selectedOK = vcsOK
	case filePresent:
		selectedOK = fileOK
	case pathPresent:
		selectedOK = pathOK
	}
	joined, markerUnchecked := pipenvJoinedFields(entry.fields, vcs == "" && (filePresent || pathPresent))
	if !versionOK || !selectedOK || !hashesOK || !joined {
		gathered.drop()
		return
	}
	// `requirement_from_lockfile` joins a selected `file` or `path` into the requirement line,
	// which raises for null, and splits a selected repository URL in `_vcs_url_with_ref`, where
	// `urlparse(None)` returns bytes that `rpartition("@")` refuses, so pipenv fails on the entry.
	selected, selectedPresent := entry.fields["file"]
	if !selectedPresent {
		selected, selectedPresent = entry.fields["path"]
	}
	if (vcs == "" && selectedPresent && jsonNull(selected)) ||
		(vcs != "" && jsonNull(entry.fields[vcs])) {
		gathered.drop()
		return
	}
	// pipenv fails to write a line with an unpaired surrogate to its requirements file
	// (`pip_install_deps` encodes it), and U+FFFD here may be one or U+FFFD itself, which is not
	// told apart, so an entry with U+FFFD in the fields its line joins for its source is dropped,
	// one with no version included, as pipenv writes its line too.
	lineKeys := []string{"extras", "version", "markers", "os_markers", "hashes"}
	switch {
	case vcs != "":
		lineKeys = []string{vcs, "ref", "extras", "subdirectory", "markers", "os_markers"}
	case filePresent:
		lineKeys = []string{"file", "extras", "markers", "os_markers"}
	case pathPresent:
		lineKeys = []string{"path", "extras", "markers", "os_markers"}
	}
	if pipenvLineLossy(entry, lineKeys) {
		gathered.drop()
		return
	}
	// A marker is counted only for an entry that is not dropped, so one entry gives one warning.
	if pin == "" {
		// pipenv selects the source by which keys are present, whatever their values, so an
		// entry is skipped only when the value it selects names a source. One it writes is not
		// listed, but pip still reads its marker.
		if (vcs != "" && repository == "") || (vcs == "" && local == "") {
			gathered.drop()
		} else if markerUnchecked {
			gathered.result.Unchecked++
		}
		return
	}
	version, pinned := pipenvPinned(pin)
	// gathered.add drops a name or version that fails its check, so that is checked here first.
	if !pinned || !validName(entry.name) || !validVersion(version) {
		gathered.drop()
		return
	}
	if markerUnchecked {
		gathered.result.Unchecked++
	}
	found := candidate{name: entry.name, version: version, hashes: entry.hashes.strict(),
		groups: category.groups}
	if _, present := entry.fields["hashes"]; present && (vcs != "" || filePresent || pathPresent) {
		found.hashes = entry.hashes.unread()
	}
	switch entry.category {
	case pipenvDefault:
		found.dependencyType = dependencyTypeProd
	case pipenvDevelop:
		found.dependencyType = dependencyTypeDev
	}
	switch {
	case vcs != "" && repository == "", vcs == "" && (filePresent || pathPresent) && local == "":
		// pipenv builds the requirement from an empty or null value, so where pip takes the
		// package from is not known.
		found.location, found.locationOK = resolution{}, false
	case vcs != "":
		found.location, found.locationOK = pipenvVCSLocation(entry, vcs, repository, false)
		found.locationOK = found.locationOK && referenceJoined && valuecheck.CredentialFree(reference)
		found.identity = vcs + "+" + strconv.Quote(repository) + "\x00" + referenceIdentity + "\x00" +
			subdirectoryIdentity
	case (filePresent || pathPresent) && pipenvVCSPrefixed(local) != "":
		// A `file` or `path` with a `{vcs}+` prefix is read as a repository location is.
		found.location, found.locationOK = pipenvVCSLocation(entry, pipenvVCSPrefixed(local), local,
			true)
		found.identity = local
	case (filePresent || pathPresent) && !pipLineKeeps(entry, local):
		// pip's requirements file reading may change the line before it reads the location.
		found.location, found.locationOK = resolution{}, false
		found.identity = local
	case (filePresent || pathPresent) && pipURL(strings.Trim(local, " ")):
		// pipenv gives pip a `file` or `path` the same way, so a URL in either is fetched.
		found.location, found.locationOK = pipURLLocation(strings.Trim(local, " "))
		found.identity = local
	case (filePresent || pathPresent) && pipNamedLine(strings.Trim(local, " ")):
		// pip reads the line as a requirement it takes from an index, not as a path.
		found.location, found.locationOK = resolution{}, false
		found.identity = local
	case filePresent || pathPresent:
		found.location, found.locationOK = localLocation(local)
		found.identity = local
	default:
		// A package is withheld and counted unless its source is known: with the setting off, the
		// source it names, or the first for one that names none (`do_install_dependencies`).
		// With no sources in the lock file pipenv reads the Pipfile's, and a name its lookup
		// does not reach stops the install, so neither has a kind. A named index still tells
		// apart two packages with no hash that passes.
		// An `index` key, an empty string included, is the name pipenv looks up.
		// Before pip runs, pipenv fetches each package with a version and a `sha256:` hash
		// from the first source whose cached index page lists a wheel with that hash, whatever
		// source the package names, and keeps the wheel when its lowercase SHA-256 digest is the
		// hash as written (`prefetch_wheels` and `_download_and_verify` in
		// pipenv/utils/prefetch.py), so with several sources such a package may come from any of
		// them. pip takes no prefetched wheel for a package it installs from no wheel.
		// The prefetched wheels are passed to every pip install of the category with
		// `--find-links`, so a package another entry of its name prefetches for may take one too.
		// `prefetch_wheels` skips a source with no URL.
		prefetched := indexes.withURL > 1 && !noBinary &&
			(prefetchName || (entry.hashes != nil && entry.hashes.prefetch))
		found.location, found.locationOK = resolution{}, false
		source, named := indexes.named[index]
		resolved := (*pipenvIndex)(nil)
		switch {
		case !indexPresent:
			resolved = indexes.first
		case named && indexString && !pipenvLossy(index):
			// A name with U+FFFD may be another source's name in Python.
			resolved = &source
		}
		// With `install_search_all_sources` pip searches every source for every package, so the
		// index a package names does not tell two apart, and pipenv stops the install when the
		// first source has no URL (`prepare_pip_source_args`). With the setting not known, a
		// package has a kind only when both settings install it, and keeps its named index.
		// pipenv also stops a package's install from a named source with no URL.
		firstHasURL := indexes.sole.location.Kind != ""
		reached := resolved != nil && resolved.location.Kind != ""
		switch {
		// `prepare_pip_source_args` skips an extra source with no URL, so pip is given the first
		// source alone when it is the only one with a URL.
		case mode == pipenvListOn && (indexes.count == 1 || (firstHasURL && indexes.withURL == 1)):
			found.location, found.locationOK = indexes.sole.location, indexes.sole.ok
		case mode == pipenvListOn:
			if firstHasURL {
				found.location.Kind, found.locationOK = indexes.anyKind, indexes.anyOK
			}
		case mode == pipenvListUnknown:
			// When the first source is the only one with a URL, a package that reaches a source
			// with the setting off reaches that one, which pip is given alone with it on.
			switch {
			case reached && firstHasURL && indexes.withURL == 1:
				found.location, found.locationOK = indexes.sole.location, indexes.sole.ok
			case reached && firstHasURL:
				found.location.Kind, found.locationOK = indexes.anyKind, indexes.anyOK
			}
			if resolved != nil {
				found.index = resolved.identity
			}
		case prefetched && reached:
			found.location.Kind, found.locationOK, found.index = indexes.anyKind, indexes.anyOK,
				resolved.identity
		case resolved != nil:
			found.location, found.locationOK, found.index = resolved.location, resolved.ok,
				resolved.identity
		}
		// pipenv adds a package's `pip_args`, a string or a list of strings, to pip's command
		// line (`_pip_args_for_dependency` in pipenv/routines/install.py), where an option such
		// as `--index-url` or `--find-links` may name another source, so its source is withheld,
		// as it is when its line may name another requirement.
		if entry.pipArgs || entry.renamed {
			found.location, found.locationOK = resolution{}, false
		}
	}
	// When a line of the category may split, join or hide another line of the requirements file
	// (pipenvLineSplits), pip may take any package of the category from elsewhere, whatever its
	// source.
	// A `#` inside a string of the entry's own line, which pipenvLineSplits does not read as
	// a comment, may still end its URL's path or its reference, so its own source is withheld.
	if entry.fileOptions || entry.hashSign {
		found.location, found.locationOK = resolution{}, false
	}
	gathered.add(found)
}

// pipenvPinned returns the version a package's `version` pins and reports whether it pins one.
// `requirement_from_lockfile` (pipenv/utils/dependencies.py at v2026.12.6) writes the value after
// the name as it is, and pip reads the line with its vendored packaging 26.3, whose `Specifier`
// takes `==` or `===`, optional white space and a version, and `InstallRequirement.is_pinned`
// takes either operator as a pin. So `== 2.0.8` pins 2.0.8 as `==2.0.8` does. `===` compares the
// text, whatever its case, with each release's version as `str(Version)` writes it, a local label
// included (`Specifier.filter`), so it pins only a version in that form (pipenvWrittenVersion):
// `===1.07` matches no release, while `==1.07` matches 1.7. White space other than spaces is not read.
func pipenvPinned(pin string) (string, bool) {
	if version, exact := strings.CutPrefix(pin, pipenvExactPin); exact {
		version = strings.TrimLeft(version, " ")
		return version, pipenvWrittenVersion.MatchString(version)
	}
	version, pinned := strings.CutPrefix(pin, pipenvVersionPin)
	return strings.TrimLeft(version, " "), pinned
}

// pipenvWrittenVersion is a version as packaging's `Version.__str__` writes it, with ASCII letters
// in any case: no number with a leading zero, no epoch of 0, `a`, `b`, `rc`, `.post` and `.dev`
// each with a number, and a local label's segments joined by `.`. The classes list both cases, as
// Go's `(?i)` also matches the long s, which Python's `lower` leaves as it is.
var pipenvWrittenVersion = regexp.MustCompile(`^(?:[1-9][0-9]*!)?(?:0|[1-9][0-9]*)(?:\.(?:0|[1-9][0-9]*))*` +
	`(?:(?:[aAbB]|[rR][cC])(?:0|[1-9][0-9]*))?(?:\.[pP][oO][sS][tT](?:0|[1-9][0-9]*))?` +
	`(?:\.[dD][eE][vV](?:0|[1-9][0-9]*))?` +
	`(?:\+` + pipenvLocalSegment + `(?:\.` + pipenvLocalSegment + `)*)?$`)

// pipenvLocalSegment is a segment of a local label as `Version.__str__` writes it: a number with
// no leading zero, or letters and digits with at least one letter.
const pipenvLocalSegment = `(?:0|[1-9][0-9]*|[0-9]*[a-zA-Z][0-9a-zA-Z]*)`

// pipenvJoinedFields reports whether `requirement_from_lockfile` joins an entry's `markers`,
// `os_markers` and `extras` without an error: a `markers` or `os_markers` Python reads as true is
// text unless both are, a `markers` Python reads as true is one `_pip_marker` reads, and `extras`,
// when present, for a file or path when Python reads it as true, is a string, an object, whose
// keys are strings, or a list of strings. unchecked reports a string part pip may read as written
// that this table does not parse, or two true parts of which one is not a string.
func pipenvJoinedFields(fields map[string]json.RawMessage, local bool) (ok, unchecked bool) {
	// The parts Python reads as true are joined with `' and '.join`, which fails on one that is
	// not a string, while two are each first written as `f"({part})"`, which reads any type.
	truthy, other := 0, false
	for _, key := range []string{"markers", "os_markers"} {
		if raw, present := fields[key]; present && !jsonFalsy(raw) {
			truthy++
			other = other || jsonFirst(raw) != '"'
		}
	}
	if truthy == 1 && other {
		return false, false
	}
	// A string part without "dependency_groups" is joined into the line as written, and pip
	// refuses the line when packaging's `Marker` does not parse it. Two parts are joined as
	// `(os_markers) and (markers)`, which parses when each part does, so each is checked alone.
	// pip does not always parse the part: an editable or `file://` repository's line leaves the
	// markers out, a line starting `-e` is read as options, a part starting with `-` or of only
	// white space is peeled off or stripped, and a rewritten `os_markers` may hide the `markers`
	// after it. So a part this table does not parse, or does not decide, never drops the entry and
	// is counted as unchecked, as are two true parts of which one is not a string, which pipenv
	// joins as `(True) and (...)`.
	if truthy == 2 && other {
		unchecked = true
	}
	for _, key := range []string{"markers", "os_markers"} {
		raw, present := fields[key]
		if !present || jsonFalsy(raw) || jsonFirst(raw) != '"' {
			continue
		}
		var text string
		if json.Unmarshal(raw, &text) != nil {
			continue
		}
		if key == "markers" && strings.Contains(text, "dependency_groups") {
			continue
		}
		// pip's requirements file reader ends a line's requirement at a comment, a line
		// continuation, an option or a line break, and expands `${NAME}`, before the marker is
		// parsed, so a part with any of them is not checked and is counted.
		if pipenvMarkerRewritten(text) {
			unchecked = true
			continue
		}
		// `_pip_marker` reads only `markers`, so a group condition in `os_markers` reaches pip,
		// whose evaluation has no `dependency_groups` and raises.
		if parsed, _, decided := pipMarkerGroups(text); !parsed || !decided ||
			strings.Contains(text, "dependency_groups") {
			unchecked = true
		}
	}
	// `Lockfile.get_requirements` first passes a `markers` Python reads as true to `_pip_marker`,
	// which asks whether "dependency_groups" is in it: a number or boolean fails that test, and
	// a list with that item or an object with that key is then parsed with `Marker`, which
	// fails on a value that is not a string. A string with it is parsed too (pipMarkerGroups),
	// and when only group conditions are left the `markers` is dropped, so a true `os_markers`
	// that is not a string is then joined alone, which fails.
	if raw, present := fields["markers"]; present && !jsonFalsy(raw) {
		switch jsonFirst(raw) {
		case '"':
			var text string
			if json.Unmarshal(raw, &text) == nil && strings.Contains(text, "dependency_groups") {
				// onlyGroups is decided by the marker's structure, which `ast.literal_eval` does not
				// change, and a quoted string it refuses stops pipenv too, so a marker of only group
				// conditions beside a true `os_markers` that is not a string fails either way.
				// When conditions other than group ones are left, `str(Marker)` writes them into the
				// line, where pip's requirements file reader may rewrite them as it may a plain part.
				parsed, onlyGroups, decided := pipMarkerGroups(text)
				switch {
				case (!parsed && decided) || (onlyGroups && other):
					return false, false
				case !decided || (!onlyGroups && pipenvMarkerRewritten(text)):
					unchecked = true
				}
			}
		case '[', '{':
			if pipenvNamesGroups(raw) {
				return false, false
			}
		default:
			return false, false
		}
	}
	raw, present := fields["extras"]
	if !present || (local && jsonFalsy(raw)) {
		return true, unchecked
	}
	// JSON object keys are strings, so only a list's items need a look.
	switch jsonFirst(raw) {
	case '"', '{':
		return true, unchecked
	case '[':
		return pipenvStringList(raw), unchecked
	}
	return false, false
}

// pipenvMarkerRewritten reports whether pip's requirements file reader may change a marker before
// it parses it: a `#`, `\` or `$`, a white space character before a `-`, or a byte outside
// printable ASCII.
func pipenvMarkerRewritten(marker string) bool {
	for index := 0; index < len(marker); index++ {
		char := marker[index]
		switch {
		case char == '#' || char == '\\' || char == '$' || char < ' ' || char > '~':
			return true
		case (char == ' ' || char == '\t') && index+1 < len(marker) && marker[index+1] == '-':
			return true
		}
	}
	return false
}

// pipenvNamesGroups reports whether a JSON list has the string "dependency_groups" as an item, or
// a JSON object has it as a key, as Python's `in` asks. It reads the value a token at a time, as
// pipenvStringList does.
func pipenvNamesGroups(raw []byte) bool {
	decoder := pipenvTokens(raw)
	open, err := decoder.ReadToken()
	if err != nil {
		return false
	}
	object := open.Kind() == '{'
	for kind := decoder.PeekKind(); kind != ']' && kind != '}'; kind = decoder.PeekKind() {
		if kind != '"' {
			if decoder.SkipValue() != nil {
				return false
			}
			continue
		}
		token, err := decoder.ReadToken()
		if err != nil {
			return false
		}
		if token.String() == "dependency_groups" {
			return true
		}
		if object && decoder.SkipValue() != nil {
			return false
		}
	}
	return false
}

// pipenvStringList reports whether a JSON list's items are all strings. It reads the list a token
// at a time and skips each item without decoding it, so a long list allocates nothing per item.
func pipenvStringList(raw []byte) bool {
	decoder := pipenvTokens(raw)
	if token, err := decoder.ReadToken(); err != nil || token.Kind() != '[' {
		return false
	}
	for kind := decoder.PeekKind(); kind != ']'; kind = decoder.PeekKind() {
		if kind != '"' || decoder.SkipValue() != nil {
			return false
		}
	}
	return true
}

// jsonFirst returns the first byte of a JSON value, which tells its type, or 0 for none. It reads
// no number, so one past float64's range, which Python reads as infinite, still has a type.
func jsonFirst(raw []byte) byte {
	if trimmed := bytes.TrimSpace(raw); len(trimmed) > 0 {
		return trimmed[0]
	}
	return 0
}

// pipenvPrefetchHash reports whether a hash is one pipenv's prefetch can match: `sha256:` and 64
// lowercase hexadecimal digits.
func pipenvPrefetchHash(hash string) bool {
	digest, found := strings.CutPrefix(hash, "sha256:")
	return found && len(digest) == 64 && strings.Trim(digest, "0123456789abcdef") == ""
}

// malformedJSON returns a TooManyValues result for a document whose top level is an object and
// that is nested deeper than maxJSONDepth, a malformed one with no line for another document
// nested that deep, a malformed one for a document that is not valid JSON, with the line of the
// first syntax error,
// or a NumberUnreadable one with the line of the first `NaN` or `Infinity` in a document that is
// JSON with them, and reports whether it did. The checks are linear passes, so a file is refused
// before any of it is decoded.
func malformedJSON(data []byte) (parseResult, bool) {
	// Python's json reads nesting past the limit, so a file whose top level is an object is never
	// called malformed for it. pipenv fails on any other top level, so one past the limit is
	// malformed: when it is valid JSON, the decoder refuses its first token without reading the
	// rest, and otherwise it has a syntax error.
	object := bytes.HasPrefix(bytes.TrimLeft(data, " \t\r\n"), []byte("{"))
	tooDeep := jsonscan.DeeperThan(data, maxJSONDepth)
	if object && tooDeep {
		return parseResult{TooManyValues: true, ValueLimit: maxJSONDepth}, true
	}
	// Go's decoder stops at its own depth limit with a syntax error that Python's json does not
	// report, and Python may stop at its recursion limit before a later syntax error, so a deep
	// document that is not an object is malformed with no line.
	if tooDeep {
		return parseResult{Malformed: true}, true
	}
	if json.Valid(data) {
		return parseResult{}, false
	}
	// Python's json reads `NaN`, `Infinity` and `-Infinity` (allow_nan), which pipenv's encoder
	// writes, so a file that is JSON with them as numbers has a number this scan does not read.
	// pipenv fails on a top level that is not an object, so a literal in one is malformed, with
	// no syntax error line, as for any other valid document that is not an object. It is refused
	// without a decode, which for a large list would build every item.
	substituted, first := pythonJSONLiterals(data)
	if first >= 0 && json.Valid(substituted) {
		if !object {
			return parseResult{Malformed: true}, true
		}
		return parseResult{NumberUnreadable: true,
			ErrorLine: pythonLine(data, first)}, true
	}
	// The first syntax error is the first one Python's json finds, past any literal it reads.
	if first < 0 {
		substituted = data
	}
	result := parseResult{Malformed: true}
	var syntaxErr *json.SyntaxError
	if errors.As(json.Unmarshal(substituted, new(any)), &syntaxErr) {
		// Offset is the number of bytes read when the error was found, so the offending byte is
		// the one before it. For a file cut short it is the end of the file, where Python's json
		// reports the error, past any line break that ends the file.
		offset := syntaxErr.Offset
		if syntaxErr.Error() != "unexpected end of JSON input" {
			offset--
		}
		offset = min(max(offset, 0), int64(len(data)))
		result.ErrorLine = pythonLine(data, int(offset))
	}
	return result, true
}

// pythonLine returns the line of the byte at offset as Python's text mode counts lines, which
// pipenv opens `Pipfile.lock` in: a line feed, CRLF and a carriage return that is not part of
// CRLF each end one line.
func pythonLine(data []byte, offset int) int {
	line := 1 + bytes.Count(data[:offset], []byte("\n"))
	for index, char := range data[:offset] {
		if char == '\r' && (index+1 == len(data) || data[index+1] != '\n') {
			line++
		}
	}
	return line
}

// pythonJSONLiterals returns data with each `NaN`, `Infinity` and `-Infinity` that starts a value
// outside strings replaced by a number of the same length, and the offset of the first, or -1
// with no copy.
func pythonJSONLiterals(data []byte) ([]byte, int) {
	var substituted []byte
	first, inString, escaped := -1, false, false
	// previous is the last byte outside strings and white space, or a quote for a string, so a
	// literal is replaced only where a value starts, after `:`, `[`, `,` or nothing.
	previous := byte(',')
	for index := 0; index < len(data); index++ {
		char := data[index]
		switch {
		case escaped:
			escaped = false
		case inString:
			escaped, inString = char == '\\', char != '"'
		case char == ' ' || char == '\t' || char == '\r' || char == '\n':
		case char == '"':
			inString, previous = true, char
		default:
			literal := 0
			for _, word := range []string{"NaN", "Infinity", "-Infinity"} {
				if bytes.IndexByte([]byte(":[,"), previous) >= 0 &&
					bytes.HasPrefix(data[index:], []byte(word)) {
					literal = len(word)
				}
			}
			previous = char
			if literal == 0 {
				continue
			}
			if substituted == nil {
				substituted, first = bytes.Clone(data), index
			}
			// A 0 and spaces keep every later offset, so a syntax error has its own line.
			substituted[index] = '0'
			copy(substituted[index+1:index+literal], bytes.Repeat([]byte(" "), literal-1))
			index += literal - 1
			previous = '0'
		}
	}
	return substituted, first
}

// maxPythonIntDigits is the lowest digit limit Python's `int` can have from Python 3.11
// (`sys.int_info.str_digits_check_threshold`), past which this table does not decide whether a
// number converts. The limit is 4,300 by default (`sys.int_info.default_max_str_digits`), and
// `PYTHONINTMAXSTRDIGITS` or `sys.set_int_max_str_digits` set it to 0 for none or 640 or more, so
// whether pipenv's `json.load` or packaging, or Poetry, reads a longer number depends on how it
// runs.
const maxPythonIntDigits = 640

// jsonLongIntegers counts the integers of valid JSON with more than maxPythonIntDigits digits.
// A number with a fraction or an exponent is a float, which has no such limit.
func jsonLongIntegers(data []byte) int {
	count, inString, escaped := 0, false, false
	for index := 0; index < len(data); index++ {
		char := data[index]
		switch {
		case escaped:
			escaped = false
		case inString:
			escaped, inString = char == '\\', char != '"'
		case char == '"':
			inString = true
		case char == '-' || (char >= '0' && char <= '9'):
			start := index
			if char == '-' {
				start++
			}
			end := start
			for end < len(data) && data[end] >= '0' && data[end] <= '9' {
				end++
			}
			float := end < len(data) && bytes.IndexByte([]byte(".eE"), data[end]) >= 0
			if !float && end-start > maxPythonIntDigits {
				count++
			}
			// The rest of a float's fraction and exponent are digits, signs and letters that
			// start no number of their own.
			for end < len(data) && bytes.IndexByte([]byte("0123456789.eE+-"), data[end]) >= 0 {
				end++
			}
			index = end - 1
		}
	}
	return count
}

// jsonNull reports whether a raw JSON value is absent or null.
func jsonNull(value []byte) bool {
	return value == nil || bytes.Equal(bytes.TrimSpace(value), []byte("null"))
}

// pipfileSetting is what a Pipfile beside a Pipfile.lock says of `install_search_all_sources`.
// The zero value is a Pipfile that is absent or that the scan did not read.
type pipfileSetting int

const (
	pipfileUnknown pipfileSetting = iota
	pipfileOff
	pipfileOn
	pipfileUnusable
	// pipfileTooManyValues and pipfileNumberUnreadable are a Pipfile this scan refused for a
	// limit or a number its decoder refuses, which pipenv may read, so its setting is not known.
	pipfileTooManyValues
	pipfileNumberUnreadable
	// pipfileRedefinition is a Pipfile this scan refused only for a key or table defined twice,
	// or for one and a later number past the decoder's range, which pipenv's tomlkit 0.15.0 reads
	// in some orders, such as `a.b = 1`, `[a.c]` and then `[a]`, and returns without its stricter
	// tomllib fallback, so its setting is not known.
	pipfileRedefinition
	// pipfileMisread is a Pipfile the decoder reads differently from pipenv's tomlkit 0.15.0 and
	// tomllib, which read it (tomlscan.Refusal.Misread), so its setting is not known.
	pipfileMisread
)

// parsePipfile reads `install_search_all_sources` from a Pipfile's `[pipenv]` table as pipenv
// v2026.12.6 does: it decodes the file as strict `utf-8-sig` (`Pipfile.read` in
// pipenv/utils/pipfile.py) and parses it as TOML, takes `parsed.get("pipenv", {})`, and tests
// `get("install_search_all_sources", False)` for Python truth (`Settings.get` in
// pipenv/utils/settings.py, and routines/install.py), with no environment variable for it. A
// file that is not UTF-8 or TOML, or whose `pipenv` is not a table, which pipenv fails on, is
// unusable.
// A file past a scan limit, with a number the decoder refuses, or refused only for a key or table
// defined twice, or for one and a later number the decoder refuses, may be one pipenv reads, so it
// is told apart from an unusable one (parsePipfileResult).
func parsePipfile(data []byte) pipfileSetting {
	return parsePipfileResult(data).Pipfile
}

// parsePipfileResult is parsePipfile with the limit or line of a refusal that is not unusable.
// tomlscan refuses bytes that are not UTF-8 and reads past one leading byte order mark, as
// pipenv's `utf-8-sig` decoding does, and reads a carriage return that is not part of CRLF as a
// line feed (pipfileTOML), as Python's text mode does.
func parsePipfileResult(data []byte) parseResult {
	document, _, refused, ok := decodeTOMLKeys(data, pipfileTOML)
	switch {
	case !ok && refused.TooManyValues:
		return parseResult{Pipfile: pipfileTooManyValues, ValueLimit: refused.ValueLimit}
	case !ok && refused.NumberUnreadable:
		return parseResult{Pipfile: pipfileNumberUnreadable, ErrorLine: refused.ErrorLine}
	case !ok && refused.Redefinition:
		return parseResult{Pipfile: pipfileRedefinition, ErrorLine: refused.ErrorLine}
	case !ok && refused.Misread:
		return parseResult{Pipfile: pipfileMisread}
	case !ok:
		return parseResult{Pipfile: pipfileUnusable}
	}
	return parseResult{Pipfile: parsePipfileDocument(document)}
}

// parsePipfileDocument reads the setting from a decoded Pipfile.
func parsePipfileDocument(document map[string]any) pipfileSetting {
	value, present := document["pipenv"]
	if !present {
		return pipfileOff
	}
	table, ok := value.(map[string]any)
	if !ok {
		return pipfileUnusable
	}
	if pythonTrue(table["install_search_all_sources"]) {
		return pipfileOn
	}
	return pipfileOff
}

// pythonTrue reports whether Python reads a decoded TOML value as true: a true boolean, a number
// other than zero, NaN included, a non-empty string, array or table, and any date or time.
func pythonTrue(value any) bool {
	switch typed := value.(type) {
	case bool:
		return typed
	case int64:
		return typed != 0
	case float64:
		return typed != 0
	case string:
		return typed != ""
	case []any:
		return len(typed) > 0
	case []map[string]any:
		return len(typed) > 0
	case map[string]any:
		return len(typed) > 0
	case nil:
		return false
	}
	return true
}
