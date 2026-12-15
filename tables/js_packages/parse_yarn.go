package js_packages

import (
	"bytes"
	"encoding/json"
	"net/url"
	"path"
	"regexp"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/macadmins/osquery-extension/pkg/devclients"
)

// yarnEntry is one entry of a yarn.lock as the line scanner read it. name and spec are the first
// descriptor of the entry's header, and descriptors the descriptors in it that are kept.
// dependencies are the `name: range` lines of its `dependencies`, as yarnDescriptor writes them.
type yarnEntry struct {
	name, spec string
	// packageName is Classic's `name` field, which implodeEntry in yarnpkg/yarn's lockfile writes
	// when the package's name is not the one its descriptor names.
	packageName  string
	descriptors  []yarnDeclaration
	version      string
	resolved     string
	integrity    string
	resolution   string
	checksum     bool
	dependencies []string
	// moreDependencies is set when the entry lists more dependencies than are kept.
	moreDependencies bool
	// keys are what Yarn keys the entry by: Berry's whole header, decoded, and each of Classic's
	// descriptors. keysPartial is set when the name budget kept only some of Classic's.
	keys        []string
	keysPartial bool
}

// yarnDeclaration is a descriptor as yarnDescriptor writes it, and the workspace it is bound to:
// the locator of Yarn Berry's `::locator=` parameter, decoded, such as `app@workspace:.`, or "" for
// a descriptor with none. A declaration a workspace makes is bound to that workspace's resolution.
type yarnDeclaration struct {
	descriptor, workspace string
}

const (
	yarnClassicMarker = "# yarn lockfile v1"
	yarnBerryMarker   = "__metadata:"
)

// yarnBerryMarkerLine reports whether a line is Berry's `__metadata:` key, plain or quoted.
// js-yaml 3 and 4 read spaces and tabs before a plain key's colon, and after it, as separation,
// so they may surround the colon. Leading tabs are allowed, and leading spaces are not, as such a
// line is nested.
func yarnBerryMarkerLine(line []byte) bool {
	// js-yaml 3 reads a tab-led `__metadata:` at indentation 0, and js-yaml 4 refuses the tab,
	// which the tab check reports, so the line still marks the file as Berry.
	// js-yaml 3 skips spaces after a leading tab too, still at indentation 0.
	if bytes.HasPrefix(line, []byte("\t")) {
		line = bytes.TrimLeft(line, " \t")
	}
	// A comment after the colon, which needs a space or a tab before its `#`, is not part of the
	// key, as `__metadata:\t# format` shows. The key itself has no `#`.
	for index := 1; index < len(line); index++ {
		if line[index] == '#' && (line[index-1] == ' ' || line[index-1] == '\t') {
			line = line[:index]
			break
		}
	}
	key, colon := bytes.CutSuffix(bytes.TrimRight(line, " \t\r"), []byte(":"))
	// js-yaml decodes a quoted key, so `"__metadata":` is the same key, which Yarn's reader keeps
	// the last of.
	return colon && yarnQuotedOrPlain(string(key)) == strings.TrimSuffix(yarnBerryMarker, ":")
}

// yarnQuotedOrPlain returns a key as js-yaml decodes it: a quoted one that closes unquoted, and
// any other as written.
func yarnQuotedOrPlain(key string) string {
	key = strings.Trim(key, " \t")
	if key != "" && (key[0] == '"' || key[0] == '\'') && yarnQuotedScalar(key) {
		return unquote(key)
	}
	return key
}

// yarnBerryExplicitMarker reports whether a line is `__metadata` as an explicit key at column 0,
// `? __metadata`, quoted or not, which js-yaml reads as the same key, so it marks the file as
// Berry. The main scan checks the `:` line after it.
func yarnBerryExplicitMarker(line []byte) bool {
	key, explicit := bytes.CutPrefix(line, []byte("?"))
	if !explicit || len(key) == 0 || key[0] != ' ' && key[0] != '\t' {
		return false
	}
	for index := 1; index < len(key); index++ {
		if key[index] == '#' && (key[index-1] == ' ' || key[index-1] == '\t') {
			key = key[:index]
			break
		}
	}
	return yarnQuotedOrPlain(strings.TrimRight(string(key), " \t\r")) ==
		strings.TrimSuffix(yarnBerryMarker, ":")
}

// yarnBerryVersions are the `__metadata` versions Yarn Berry writes, LOCKFILE_VERSION in
// packages/yarnpkg-core/sources/Project.ts at its release tags: 3 in 2.0 release candidates, 4 in
// 2.x and 3.0, 5 in 3.1, 6 in 3.2 and later 3.x, 7 in 4.0 release candidates, 8 in 4.0 to 4.13, 9
// in 4.14 and 10 from 4.15. Another version is one this table has not seen.
var yarnBerryVersions = map[string]bool{"3": true, "4": true, "5": true, "6": true, "7": true,
	"8": true, "9": true, "10": true}

// parseYarn reads the packages of a yarn.lock. Yarn Classic (v1) and Yarn Berry (2 and later)
// both write an indentation-based file of one entry per header line, and a Berry file starts its
// own section with `__metadata:`, which is how the two are told apart. A file that has neither
// that section nor Classic's `# yarn lockfile v1` comment is not read. A line at column 0 that is
// not blank, not a comment and does not end with a colon, such as a header cut short, makes the
// file malformed, because the entry it starts would otherwise be lost without a count. In Berry, a
// line starting `? ` followed by a line containing only `:` is also a header, because Berry's
// stringifySyml writes a header longer than 1,024 characters that way. Classic never does.
func parseYarn(data []byte) parseResult {
	data = devclients.StripBOM(data)
	berry := false
	// The marker is compared without converting each line to a string, so this pass allocates
	// nothing.
	for rest := data; len(rest) > 0 && !berry; {
		var line []byte
		line, rest = nextLine(rest)
		berry = yarnBerryMarkerLine(line) || yarnBerryExplicitMarker(line)
	}
	// Yarn never writes a CR alone, and Yarn 1's lexer reads one differently from a LF, so a
	// Classic file with one is malformed rather than guessed.
	if lone := classicCarriageReturn(data); !berry && lone > 0 {
		return parseResult{Malformed: true, ErrorLine: lone}
	}
	var entries []*yarnEntry
	declared := ""
	sawClassicMarker, sawContent := false, false
	var current *yarnEntry
	inDependencies, inMetadata := false, false
	// metadataIndent is the indentation of the first key under `__metadata`, or -1 before it.
	metadataIndent := -1
	// dependencyLines counts the lines read under an entry's `dependencies:`, and
	// scalarDependencies reports that the first of them was a plain scalar, not a mapping entry,
	// quotedDependencies that it was one quoted scalar, and scalarEnded that a comment ended the
	// plain one, which readPlainScalar ends at (loader.js at 3.14.1 and 4.1.0).
	dependencyLines, scalarDependencies, quotedDependencies, scalarEnded := 0, false, false, false
	malformedLine := 0
	// tabLine is the first line with a tab Yarn's readers do not read the same way.
	tabLine := 0
	// opensMapping reports whether the last content line ended with a colon, so the next line can
	// start a mapping.
	opensMapping := false
	// levels are the indentations of the Berry mappings open at the current line, the root's 0
	// first, read only before the first indentation tab. js-yaml sets a mapping's indentation from
	// the column of its first line, and Yarn writes 0, 2 and 4.
	levels := []int{0}
	// Berry writes a header longer than 1,024 characters as a YAML explicit key, `? header` with
	// `:` alone on the next line. explicitLine is the line of such a header until that `:` is read.
	explicitHeader, explicitLine := "", 0
	// Past maxRecordsPerFile records the scan reads on, for Classic's comment and Berry's
	// metadata, without keeping another entry. An entry's dependencies are kept, at most
	// maxRecordsPerFile of them, until the entry closes, because its resolution can come after
	// them. Only a workspace entry's are then kept, each counted as a declared name. Once the
	// declared names are spent, later entries are still read, with no descriptors or dependencies
	// kept, and the result is truncated because their relationships can be incomplete.
	var budget recordBudget
	// classicKeys counts the Classic descriptors kept as keys.
	classicKeys := 0
	flush := func() {
		if current != nil && budget.record() {
			if _, spec, ok := splitDescriptor(current.resolution); ok &&
				strings.HasPrefix(spec, "workspace:") {
				for index := range current.dependencies {
					if !budget.name() {
						current.dependencies = current.dependencies[:index]
						break
					}
				}
				if current.moreDependencies {
					budget.namesSpent = true
				}
			} else {
				current.dependencies = nil
			}
			entries = append(entries, current)
		}
		current, inDependencies = nil, false
	}
	comments := 0
	forEachLine(data, func(number int, line string) bool {
		// js-yaml's white space is a space or a tab only (is_WHITE_SPACE), and Yarn 1.22.22's
		// lexer skips a space and refuses any other (tokenise in src/lockfile/parse.js), so a line
		// with only a no-break or other Unicode space is content, not a blank line. Classic
		// refuses a tab on its own.
		trimmed := strings.Trim(line, " \t")
		// Classic writes the marker as a line of its own (stringify.js in yarnpkg/yarn), and its
		// reader refuses a version above 1, so `# yarn lockfile v10` is not the marker.
		if line == yarnClassicMarker {
			sawClassicMarker = true
		}
		// A comment after a line's content, which Yarn never writes, is cut off before any tab in
		// the line is weighed, and the file is flagged. A Classic one is cut where Yarn 1's lexer
		// starts it, below.
		cutComment := false
		cut, found, property := scanYAMLLine(line)
		if berry && found {
			comments, cutComment = comments+1, true
			line, trimmed = cut, strings.Trim(cut, " \t")
		}
		// Berry's stringifySyml writes no anchor, alias or tag (scanYAMLLine), and writes each
		// quoted scalar and flow collection on one line, so a line starts inside none, where the
		// comment cut would misread it.
		if berry && (property || !yamlLineCloses(trimmed)) {
			malformedLine = number
			return false
		}
		// Yarn 1's lexer starts a comment at a `#` that starts a token, after a space, a quoted
		// string, a colon, a comma, a number, `true` or `false`, which is cut off and counted
		// before any tab in it is weighed, so no other `#` in a Classic line is a comment.
		invalid, comment := false, -1
		if !berry {
			invalid, comment = classicInvalidToken(trimmed)
		}
		if comment > 0 {
			comments++
			line = line[:len(line)-len(strings.TrimLeft(line, " \t"))+comment]
			trimmed = strings.TrimRight(trimmed[:comment], " \t")
		}
		// js-yaml refuses content after a document separator on its line, and takes a leading
		// `---#...` as a marker and a comment, which is refused as a bare `---` is.
		if berry && (yamlSeparatorLine(line) || !sawContent && strings.HasPrefix(line, "---#")) {
			malformedLine = number
			return false
		}
		if berry && tabLine == 0 && yarnTabRefused(line, levels) {
			malformedLine = number
			return false
		}
		// js-yaml 3 and 4 both read tabs before the `:` line of a `? header`, as js-yaml 4 does
		// not check indentation tabs while it reads an explicit key (readBlockMapping at 4.1.0).
		explicitColon := explicitLine > 0 && line != "" && line[0] != ' ' &&
			strings.Trim(line, " \t") == ":"
		if tabLine == 0 && !explicitColon && strings.IndexByte(line, '\t') >= 0 &&
			yarnTabUndecided(line, berry) {
			tabLine = number
		}
		// Yarn 1's lexer throws `Invalid number of spaces` at an odd run of spaces after a line
		// break, on any line, and its js-yaml fallback reads no entry (tokenise and parse in
		// src/lockfile/parse.js at v1.22.22). A line after a lone CR has no spaces to count, as
		// classicCarriageReturn refuses a CR before one.
		oddSpaces := number > 1 && (len(line)-len(strings.TrimLeft(line, " ")))%2 == 1
		if !berry && (oddSpaces || invalid) {
			// When the lexer fails, Yarn's js-yaml fallback reads the whole file, so a tab Yarn's
			// readers disagree on anywhere in it leaves the rows undecided (decision 31), which
			// the end of the scan reports.
			// A file with no marker is not a yarn.lock whatever its tabs, so the marker is looked
			// for in the lines not yet read.
			if tabLine == 0 {
				tabLine = classicTabLine(data)
			}
			sawContent = true
			forEachLine(data, func(_ int, rest string) bool {
				sawClassicMarker = sawClassicMarker || rest == yarnClassicMarker
				return !sawClassicMarker
			})
			if tabLine == 0 {
				malformedLine = number
			}
			return false
		}
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			scalarEnded = scalarEnded || (trimmed != "" && inDependencies && scalarDependencies)
			return true
		}
		sawContent = true
		// js-yaml refuses a line between two open mappings' levels, and reads one deeper than the
		// last level, where no key opened a mapping, as more of the plain value above it, which
		// Yarn never writes. Both are refused here, so a line is read at the level it is at.
		spaces := len(line) - len(strings.TrimLeft(line, " "))
		levelled := berry && tabLine == 0 && line[spaces] != '\t'
		if levelled {
			// A line dedented past a level must be at one still open, whatever opened above.
			popped := false
			for levels[len(levels)-1] > spaces {
				levels, popped = levels[:len(levels)-1], true
			}
			if top := levels[len(levels)-1]; spaces > top && opensMapping && !popped {
				levels = append(levels, spaces)
			} else if spaces != top {
				malformedLine = number
				return false
			}
		}
		opensMapping = strings.HasSuffix(trimmed, ":")
		// `?` starts an explicit key only before a space, a tab or the line's end, and `?a` is a
		// plain key (readBlockMapping in loader.js at 3.14.1 and 4.1.0).
		explicitKey := spaces == 0 && (trimmed == "?" || strings.HasPrefix(trimmed, "? ") ||
			strings.HasPrefix(trimmed, "?\t"))
		if berry && !explicitKey {
			// A key opens a mapping only with nothing after its colon but a comment, so a plain
			// value that ends with a colon, such as `languageName: node:`, does not, and js-yaml
			// refuses such a value, or one with a colon and a space inside it, on its line.
			key, raw, separated := splitKeyRaw(trimmed)
			opensMapping = separated && (raw == "" || raw[0] == '#')
			// A quoted value, of any field, must close with only escapes js-yaml reads, and an
			// indented plain key must not be empty or start with an indicator, which js-yaml
			// refuses or reads as something else.
			quotedValue := raw != "" && (raw[0] == '"' || raw[0] == '\'')
			// A quoted key or scalar with a bad escape, or with text after its closing quote
			// where no colon follows, is refused too, and so is a header at column 0 that is
			// plain and starts with an indicator.
			plainKey := trimmed[0] != '"' && trimmed[0] != '\''
			badKey := (spaces > 0 || !explicitColon) && plainKey &&
				(key == "" || yarnIndicator(key))
			if !separated && !plainKey && !yarnQuotedScalar(trimmed) {
				malformedLine = number
				return false
			}
			if separated && (badKey || !yarnPlainValue(raw) ||
				quotedValue && !yarnQuotedScalar(raw)) {
				malformedLine = number
				return false
			}
		}
		if explicitLine > 0 {
			// The line after a Berry `? header` is `:` alone, and the entry's fields follow it.
			if !explicitColon {
				malformedLine = explicitLine
				return false
			}
			explicitLine = 0
			// An explicit `? __metadata` is the same key as `__metadata:`, and replaces it too.
			if berry && yarnQuotedOrPlain(explicitHeader) == "__metadata" {
				inMetadata, metadataIndent, declared = true, -1, ""
				return true
			}
			if !budget.recordsSpent {
				current = yarnHeader(explicitHeader, &budget, &classicKeys, berry)
			}
			return true
		}
		if line[0] != ' ' {
			flush()
			// js-yaml reads spaces and tabs after a key's colon, or after the `?` of an explicit
			// key, as separation, so a header line is read without them. Classic reads spaces
			// there the same way, and a tab anywhere makes the file undecided.
			unseparated := strings.TrimRight(line, " \t")
			inMetadata = berry && yarnBerryMarkerLine([]byte(line))
			// Yarn reads the file with js-yaml's `json` option, which keeps the last of a repeated
			// key (parseSyml in syml.ts), so a later `__metadata` replaces the version before it,
			// and an empty one leaves none.
			if inMetadata {
				metadataIndent, declared = -1, ""
				return true
			}
			// A tab before the `?`, with or without spaces after it, is read as js-yaml 3 reads it,
			// at indentation 0, and the file is undecided.
			header, explicit := strings.CutPrefix(strings.TrimLeft(line, " \t"), "?")
			if explicit && berry && header != "" && (header[0] == ' ' || header[0] == '\t') {
				header = strings.Trim(header, " \t")
				if !yarnHeaderQuoted(header) {
					malformedLine = number
					return false
				}
				explicitHeader, explicitLine = header, number
				return true
			}
			// A `:` with no key before it is an explicit key's value, which js-yaml 3 and 4 refuse
			// without a `?` line (readBlockMapping at 4.1.0).
			before, found := strings.CutSuffix(unseparated, ":")
			if !found || strings.Trim(before, " \t") == "" || !yarnHeaderQuoted(before) {
				malformedLine = number
				return false
			}
			if !inMetadata && !budget.recordsSpent {
				current = yarnHeader(before, &budget, &classicKeys, berry)
			}
			return true
		}
		if inMetadata {
			// A line with no colon is a plain scalar where js-yaml wants a mapping entry.
			if _, _, separated := splitKeyRaw(trimmed); berry && !separated {
				malformedLine = number
				return false
			}
			// Only a version directly under `__metadata`, at the indentation of its first key, is
			// the lockfile's, not one in a mapping nested below it.
			indent := len(line) - len(strings.TrimLeft(line, " "))
			if metadataIndent < 0 {
				metadataIndent = indent
			}
			key, value, _ := splitKeyValue(trimmed)
			if key == "version" && indent == metadataIndent {
				declared = value
			}
			return true
		}
		if current == nil {
			return true
		}
		// A Berry entry's fields are at the first level under its header, and its dependencies at
		// the level under `dependencies:`. A value nested under a dependency is not a range.
		nested := spaces >= 4
		if levelled && len(levels) > 1 {
			nested = spaces > levels[1]
			if inDependencies && len(levels) > 3 {
				malformedLine = number
				return false
			}
		}
		if nested {
			if inDependencies && berry {
				dependencyLines++
				_, _, separated := splitKeyRaw(trimmed)
				// js-yaml reads a first line with no colon as a plain scalar value of
				// `dependencies`, and more such lines as more of it, which Yarn's Manifest.load
				// skips as not a mapping. A mapping entry after it is refused. A first line that
				// is one quoted scalar that closes, up to a comment, is that value too, and js-yaml
				// refuses any line after it.
				quoted := yarnQuotedScalar(trimmed)
				if dependencyLines == 1 && !separated && (quoted || !yarnIndicator(trimmed)) {
					scalarDependencies, quotedDependencies = true, quoted
					current.dependencies, current.moreDependencies = current.dependencies[:0], false
				}
				if scalarDependencies {
					if separated || ((quotedDependencies || scalarEnded) && dependencyLines > 1) {
						malformedLine = number
						return false
					}
					// readPlainScalar ends the scalar at a comment after its text, as at a
					// comment line, so js-yaml refuses a line after it.
					scalarEnded = cutComment
					return true
				}
			}
			// js-yaml refuses a quoted key or value that does not close, as for an entry's fields.
			if inDependencies && berry && !yarnDependencyQuoted(trimmed) {
				malformedLine = number
				return false
			}
			if inDependencies && berry && budget.namesSpent {
				return true
			}
			if inDependencies && berry && len(current.dependencies) < maxRecordsPerFile {
				name, spec, _ := splitKeyValue(trimmed)
				current.dependencies = append(current.dependencies, yarnDescriptor(name, spec))
			} else if inDependencies && berry {
				current.moreDependencies = true
			}
			return true
		}
		inDependencies = false
		// Classic writes `key "value"` and Berry writes `key: value`, and js-yaml reads spaces and
		// tabs before and after the colon as separation.
		// A Berry field line with no colon, such as `version<tab>1.0.0`, is a plain scalar where
		// js-yaml wants a mapping entry, which both versions refuse.
		key, value, _ := strings.Cut(trimmed, " ")
		if berry {
			plainKey, raw, separated := splitKeyRaw(trimmed)
			if !separated {
				malformedLine = number
				return false
			}
			key, value = plainKey, raw
		}
		// Only a Classic key can end with the colon split off here. A Berry key splitKeyRaw
		// returns is exact, and a quoted `"version:"` is another key.
		if !berry {
			key = strings.TrimSuffix(key, ":")
		}
		// A quoted value must close where the line ends: Classic's tokenizer and Berry's js-yaml
		// both refuse a quote that does not close.
		if yarnEntryFields[key] && !yarnValueQuoted(value) {
			malformedLine = number
			return false
		}
		if berry {
			value = unquote(value)
		} else {
			value = unquoteJSON(value)
		}
		switch key {
		case "name":
			current.packageName = value
		case "version":
			current.version = value
		case "resolved":
			current.resolved = value
		case "integrity":
			current.integrity = value
		case "resolution":
			current.resolution = value
		case "checksum":
			current.checksum = true
		case "dependencies":
			// js-yaml with `json: true`, which Berry's parseSyml uses, keeps the last value of a
			// repeated key, so a later `dependencies` map replaces an earlier one.
			inDependencies, dependencyLines, scalarDependencies, quotedDependencies = true, 0, false, false
			scalarEnded = false
			current.dependencies, current.moreDependencies = current.dependencies[:0], false
		}
		return true
	})
	flush()
	if explicitLine > 0 {
		malformedLine = explicitLine
	}
	if malformedLine > 0 {
		return parseResult{Malformed: true, ErrorLine: malformedLine}
	}
	keyCapped := slices.ContainsFunc(entries, func(entry *yarnEntry) bool { return entry.keysPartial })
	entries = yarnLastEntries(entries)
	switch {
	case !berry && sawContent && !sawClassicMarker:
		return parseResult{Malformed: true}
	case berry && !validLockfileVersion(declared):
		return parseResult{Malformed: true}
	case berry && !yarnBerryVersions[declared]:
		return parseResult{Unsupported: true}
	}
	// A file that is not a yarn.lock, or declares a version this table does not read, says so
	// whatever tab it has, and only then is a tab Yarn's readers disagree on reported.
	if tabLine > 0 {
		return parseResult{TabUndecided: true, ErrorLine: tabLine}
	}
	var result parseResult
	if berry {
		result = yarnBerryResult(declared, entries)
	} else {
		result = yarnClassicResult(entries)
	}
	budget.mark(&result)
	if keyCapped {
		result.KeyLimit = maxYarnClassicKeys
	}
	result.CommentLines = comments
	return result
}

// classicTabLine returns the first line of a Classic file with a tab Yarn's readers disagree on,
// or 0, after cutting each line's comment where Yarn 1's lexer starts one, as the scan does.
func classicTabLine(data []byte) int {
	found := 0
	forEachLine(data, func(number int, line string) bool {
		if _, comment := classicInvalidToken(strings.Trim(line, " \t")); comment > 0 {
			line = line[:len(line)-len(strings.TrimLeft(line, " \t"))+comment]
		}
		if strings.IndexByte(line, '\t') >= 0 && yarnTabUndecided(line, false) {
			found = number
		}
		return found == 0
	})
	return found
}

// yarnTabUndecided reports whether a yarn.lock line has a tab that Yarn's readers do not read the
// same way, so which packages Yarn reads from the file cannot be established.
//
// Berry reads the file with js-yaml (parseSyml in syml.ts). js-yaml 4, which Yarn 4.19.0 declares
// (`^4.3.0`), refuses a tab in the indentation of a line with content ("tab characters must not
// be used in indentation", readBlockMapping in loader.js at 4.1.0), and the whole file with it.
// js-yaml 3, which Yarn 2.x to 4.0 declare (`^3.10.0`), has no such check: it counts only the
// spaces before the tab as indentation, so the line can close the entry above it and start a key
// that replaces any entry with the same header. So such a tab leaves every row undecided. A line
// that starts with a tab and has no colon at its end is not reported here, because the scanner
// refuses it as malformed, and both js-yaml versions refuse it too: 4 by the tab, and 3 by
// reading it as a top-level key with a scalar value or none, which setupResolutions in Project.ts
// refuses for having no resolution. A tab on a blank or comment line, or after the indentation,
// is separation in both versions, and is read as they read it.
//
// Classic's tokenizer (parse.js in yarnpkg/yarn at v1.22.22) makes a tab an invalid token, and a
// quoted string with a raw tab fails its JSON.parse and is invalid too, so any tab outside a
// comment makes the tokenizer fail. parse() then reads the whole file with js-yaml's safeLoad and
// keeps that result when it succeeds, so which entries Yarn reads depends on the whole file, and
// such a tab leaves every row undecided. A comment starts at a `#` at the start of a token. The
// same exception applies to a line that starts with a tab and has no colon at its end.
func yarnTabUndecided(line string, berry bool) bool {
	content := strings.TrimLeft(line, " \t")
	// js-yaml 3 reads a tab-led Berry `? header` line at indentation 0, as a long header, and
	// js-yaml 4 refuses it.
	explicitKey := berry && (strings.HasPrefix(content, "? ") || strings.HasPrefix(content, "?\t"))
	if line[0] == '\t' && content != "" && content[0] != '#' && !explicitKey &&
		!strings.HasSuffix(strings.TrimRight(content, " \t"), ":") {
		return false
	}
	if berry {
		indentation := line[:len(line)-len(content)]
		return content != "" && content[0] != '#' && strings.IndexByte(indentation, '\t') >= 0
	}
	boundary := true
	for index := 0; index < len(line); index++ {
		switch character := line[index]; {
		case character == '\t':
			return true
		case character == '#' && boundary:
			return false
		case character == '"':
			// The tokenizer ends a string at a quote unless one backslash, not two, is before it.
			for index++; index < len(line); index++ {
				if line[index] == '\t' {
					return true
				}
				if line[index] == '"' && (line[index-1] != '\\' || (index >= 2 && line[index-2] == '\\')) {
					break
				}
			}
			boundary = true
		default:
			boundary = character == ' ' || character == ':' || character == ','
		}
	}
	return false
}

// yarnTabRefused reports whether a Berry content line has a tab in its indentation after spaces
// that place it between two open mappings' levels. js-yaml 4 refuses any such tab. js-yaml 3
// (loader.js at 3.14.1) counts only the spaces before it as the line's indentation, which closes
// each mapping deeper than it and then matches none of the open ones, so it refuses the line too
// ("bad indentation of a mapping entry"), and every reader refuses the file, which is malformed
// rather than undecided. A line deeper than every open mapping can continue the plain value above
// it, and is left undecided. The caller applies it only with no indentation tab before the line.
// After a key that opens a mapping, js-yaml 3 starts the mapping only on a line whose spaces are
// deeper than the key's (composeNode), so a line between two open levels is refused there too,
// and ` <tab>version: 1.0.0` after a header, deeper than the root, is left undecided.
func yarnTabRefused(line string, levels []int) bool {
	content := strings.TrimLeft(line, " \t")
	if content == "" || content[0] == '#' {
		return false
	}
	tab := strings.IndexByte(line[:len(line)-len(content)], '\t')
	return tab > 0 && tab < levels[len(levels)-1] && !slices.Contains(levels, tab)
}

// yarnHeader reads an entry's header, such as `"@scope/pkg@npm:^1.0.0", "@scope/pkg@npm:^1.1.0"`
// in Classic or `"lodash@npm:^4.17.21, my-lodash@npm:lodash@^4.17.21"` in Berry, which quotes the
// whole list. The first descriptor names the entry: an alias, `alias@npm:real@^1.0.0`, names the
// package it resolves to. Every descriptor is kept, because a workspace's declaration is one of
// them, the alias included. Each is kept with the workspace its `::locator=` parameter names, as
// splitLocator reads it. A header whose first descriptor has no name yields an entry with none,
// which is dropped and counted when it closes. In Berry each descriptor kept is a declared name,
// and descriptors past the budget are not kept, although the first still names the entry. Classic
// records no declarations, so its descriptors are kept only as the entry's keys, counted in
// classicKeys. Berry's
// stringifySyml quotes the whole list as one JSON string, so a quoted Berry header is decoded
// before it is split, as a dependency's range is decoded. js-yaml decodes a single-quoted header
// to the same key, so one is decoded too.
func yarnHeader(header string, budget *recordBudget, classicKeys *int, berry bool) *yarnEntry {
	entry := &yarnEntry{}
	decoded := false
	if item, rest := cutFlowItem(header); berry && rest == "" && (strings.HasPrefix(item, `"`) ||
		strings.HasPrefix(item, "'")) {
		header, decoded = unquote(item), true
	}
	if berry {
		entry.keys = []string{strings.Trim(header, " \t")}
	}
	for index := 0; header != ""; index++ {
		var descriptor string
		if berry {
			// Berry's setupResolutions splits a key at each comma with any spaces around it
			// (MULTIPLE_KEYS_REGEXP in Project.ts), so `a@npm:1.0.0,b@npm:1.0.0` is two.
			descriptor, header = header, ""
			if separator := yarnKeySeparatorRe.FindStringIndex(descriptor); separator != nil {
				descriptor, header = descriptor[:separator[0]], descriptor[separator[1]:]
			}
			if !decoded {
				descriptor = strings.Trim(strings.Trim(descriptor, " \t"), `"'`)
			}
		} else {
			// Classic quotes each descriptor that needs it, so a ", " in one is part of it.
			descriptor, header = cutFlowItem(header)
			descriptor = unquoteJSON(strings.Trim(descriptor, " \t"))
		}
		name, spec, ok := splitDescriptor(descriptor)
		if ok && index == 0 {
			entry.name, entry.spec = realName(name, spec), spec
		}
		if !berry {
			// Classic's parse.js assigns the entry to each descriptor as a key. Classic records no
			// declarations, so the keys use no name budget and have their own cap.
			if *classicKeys >= maxYarnClassicKeys {
				entry.keysPartial = true
				break
			}
			*classicKeys++
			entry.keys = append(entry.keys, descriptor)
			continue
		}
		if !ok {
			continue
		}
		if !budget.name() {
			break
		}
		base, workspace := splitLocator(spec)
		entry.descriptors = append(entry.descriptors,
			yarnDeclaration{descriptor: yarnDescriptor(name, base), workspace: workspace})
	}
	return entry
}

// yarnKeySeparatorRe is Berry's MULTIPLE_KEYS_REGEXP, which separates the descriptors of a key.
var yarnKeySeparatorRe = regexp.MustCompile(` *, *`)

// maxYarnClassicKeys bounds the Classic descriptors kept as keys, four times maxRecordsPerFile,
// because a monorepo's header can list a range for each of its 81 workspaces. Past it the result's
// KeyLimit is set, and an entry whose descriptors were not all kept is never dropped.
const maxYarnClassicKeys = 4 * maxRecordsPerFile

// yarnEntryFields are the fields of an entry the scanner reads a value from.
var yarnEntryFields = map[string]bool{"version": true, "resolved": true, "integrity": true,
	"resolution": true, "checksum": true, "name": true}

// yarnValueQuoted reports whether a field's value is unquoted or one quoted scalar that closes at
// its end. The spaces before it are not part of it, as unquote removes them and Classic's
// tokenizer and js-yaml skip them.
func yarnValueQuoted(value string) bool {
	value = strings.TrimLeft(value, " ")
	if value == "" || (value[0] != '"' && value[0] != '\'') {
		return true
	}
	_, rest := cutFlowItem(value)
	return rest == "" && yarnHeaderQuoted(value)
}

// yarnDependencyQuoted reports whether a Berry dependency line's key and value are each unquoted
// or one quoted scalar that closes, the key before its colon and the value at the line's end.
func yarnDependencyQuoted(line string) bool {
	// A quoted key that does not close, or is not followed by a colon and a space, a tab or the
	// line's end, is refused, as js-yaml refuses a value right after a block mapping's colon.
	_, value, ok := splitKeyRaw(line)
	// A line with no colon is a plain scalar where js-yaml wants a mapping entry, which both
	// versions refuse.
	return ok && yarnValueQuoted(value)
}

// yarnPlainValue reports whether js-yaml reads a Berry value as one scalar on its line: a quoted
// value is checked elsewhere, and a plain one, whose comment is cut off already, must not end
// with a colon or have
// a colon followed by a space or a tab, which js-yaml reads as a mapping it refuses there.
func yarnPlainValue(raw string) bool {
	if raw == "" || raw[0] == '"' || raw[0] == '\'' {
		return true
	}
	// A flow collection is not a plain value. js-yaml reads one that does not close on its line
	// across lines, which this scanner does not follow, so that one is refused.
	if raw[0] == '[' || raw[0] == '{' {
		return yamlFlowCloses(raw)
	}
	// A plain value that starts with another indicator, which readPlainScalar refuses, or an
	// anchor, an alias, a tag or a block scalar, which this scanner does not follow, is refused.
	if yarnIndicator(raw) {
		return false
	}
	raw = strings.TrimRight(raw, " \t")
	return !strings.HasSuffix(raw, ":") && !strings.Contains(raw, ": ") &&
		!strings.Contains(raw, ":\t")
}

// yarnQuotedScalar reports whether a line is one quoted scalar that closes on it, followed by
// nothing but spaces and tabs or by a comment, which js-yaml 3.14.1 and 4.1.0 read right after the
// closing quote too (skipSeparationSpace in loader.js), as js-yaml reads it: `\` escapes
// the next character in double quotes, which must be an escape YAML defines, and a doubled single
// quote is one in single quotes.
func yarnQuotedScalar(line string) bool {
	if line == "" || (line[0] != '"' && line[0] != '\'') {
		return false
	}
	quote, end := line[0], -1
	for index := 1; index < len(line) && end < 0; index++ {
		switch {
		case quote == '"' && line[index] == '\\':
			length, valid := yamlEscapeLength(line[index+1:])
			if !valid {
				return false
			}
			index += length
		case line[index] == quote && quote == '\'' && index+1 < len(line) && line[index+1] == '\'':
			index++
		case line[index] == quote:
			end = index
		}
	}
	if end < 0 {
		return false
	}
	// A comment after it is cut off before this check, so text left after it is refused.
	return strings.Trim(line[end+1:], " \t") == ""
}

// yamlEscapeLength returns how many bytes after a backslash in a double-quoted YAML scalar its
// escape takes, and whether js-yaml reads it (simpleEscapeSequence and the hexadecimal lengths in
// loader.js at 3.14.1 and 4.1.0): one of `0abtnvfre "/\N_LP`, a tab, or `x`, `u` or `U` followed
// by 2, 4 or 8 hexadecimal digits.
func yamlEscapeLength(rest string) (int, bool) {
	if rest == "" {
		return 0, false
	}
	digits := 0
	switch rest[0] {
	case 'x':
		digits = 2
	case 'u':
		digits = 4
	case 'U':
		digits = 8
	default:
		return 1, strings.IndexByte("0abt\tnvfre \"/\\N_LP", rest[0]) >= 0
	}
	if len(rest) < 1+digits {
		return 0, false
	}
	for _, character := range []byte(rest[1 : 1+digits]) {
		if strings.IndexByte("0123456789abcdefABCDEF", character) < 0 {
			return 0, false
		}
	}
	return 1 + digits, true
}

// yarnIndicator reports whether a YAML plain scalar cannot start as text does, which js-yaml reads
// as a quote, a flow collection, a sequence or another indicator instead. `-`, `?` and `:` are one
// only before a space, a tab or the text's end (readPlainScalar in loader.js at 3.14.1 and 4.1.0).
func yarnIndicator(text string) bool {
	if strings.IndexByte("-?:", text[0]) >= 0 {
		return len(text) == 1 || text[1] == ' ' || text[1] == '\t'
	}
	return strings.IndexByte(",[]{}#&*!|>'\"%@`", text[0]) >= 0
}

// yarnLastEntries keeps, of the entries Yarn reads under one key, only the last, as Berry's
// parseSyml, which loads with js-yaml's `json: true`, keeps the last value of a repeated key
// (syml.ts in yarnpkg/berry), and Classic's parse.js assigns each key in order (yarnpkg/yarn). So
// an entry is dropped when a later one has its Berry header, or every one of its Classic
// descriptors, and kept when the name budget kept only some of them. The order of the entries
// kept is unchanged. Berry's Project.ts then maps each descriptor of each key to that key's
// resolution, in the order the keys first appear, as a repeated key keeps its first place in the
// object js-yaml builds, so a descriptor two Berry headers list belongs to the entry of the later
// one, and is removed from the descriptors of the earlier one, which a declaration of it does not
// make direct.
func yarnLastEntries(entries []*yarnEntry) []*yarnEntry {
	last := make(map[string]int, len(entries))
	first := make(map[string]int, len(entries))
	for index, entry := range entries {
		for _, key := range entry.keys {
			if _, seen := last[key]; !seen {
				first[key] = index
			}
			last[key] = index
		}
	}
	// Classic records no descriptors, so only Berry entries, each with its header as its one key,
	// take part.
	owner := make(map[yarnDeclaration]*yarnEntry)
	for index, entry := range entries {
		if len(entry.keys) == 1 && first[entry.keys[0]] == index {
			survivor := entries[last[entry.keys[0]]]
			for _, descriptor := range survivor.descriptors {
				owner[descriptor] = survivor
			}
		}
	}
	for _, entry := range entries {
		entry.descriptors = slices.DeleteFunc(entry.descriptors, func(descriptor yarnDeclaration) bool {
			return owner[descriptor] != entry
		})
	}
	kept := entries[:0]
	for index, entry := range entries {
		keep := entry.keysPartial || len(entry.keys) == 0
		for _, key := range entry.keys {
			keep = keep || last[key] == index
		}
		if keep {
			kept = append(kept, entry)
		}
	}
	return kept
}

// classicInvalidToken reports whether a Yarn Classic line has a token Yarn 1.22.22's lexer reads
// as invalid, or a token order its parser refuses (tokenise and parse in src/lockfile/parse.js).
// The lexer reads a comment to the line's end, a quoted string, a run of digits, `true` or
// `false`, a colon or a comma, and an unquoted string, which starts with a letter, `/`, `.` or `-`
// and runs to a colon, space or comma, and skips a space. Any other byte that starts a token, such
// as a no-break space, is invalid. A tab is left for yarnTabUndecided. The parser takes a
// non-empty string key, more string keys after commas, then a colon, a string, number or boolean
// value, or both, and a colon alone ends the line. It reads a second key and value on the same
// line, which Yarn never writes, and that is refused too, as each line is read as one entry.
// comment is where a comment after a token starts, which the lexer reads to the line's end, or -1.
func classicInvalidToken(trimmed string) (invalid bool, comment int) {
	comment = -1
	unquotedStart := func(char byte) bool {
		return char >= 'a' && char <= 'z' || char >= 'A' && char <= 'Z' || char == '/' ||
			char == '.' || char == '-'
	}
	// state walks one entry, S (M S)* followed by C, C value or value: 0 before the key, 1 after
	// a key, 2 after a comma, 3 after a colon, 4 after a value and -1 refused. step takes a token:
	// S a string, K an empty quoted string, V a number or boolean, C a colon and M a comma.
	state := 0
	step := func(kind byte) {
		switch {
		case kind == 'S' && (state == 0 || state == 2):
			state = 1
		case kind == 'M' && state == 1:
			state = 2
		case kind == 'C' && state == 1:
			state = 3
		case strings.IndexByte("SKV", kind) >= 0 && (state == 1 || state == 3):
			state = 4
		default:
			state = -1
		}
	}
	for index := 0; index < len(trimmed); {
		switch char := trimmed[index]; {
		case char == '#':
			if index > 0 {
				comment = index
			}
			index = len(trimmed)
		case char == '"':
			// The lexer closes a string at a quote whose previous byte is not a lone backslash,
			// and a string that does not close, or that JSON.parse refuses, is invalid.
			start := index
			index++
			for index < len(trimmed) && (trimmed[index] != '"' ||
				trimmed[index-1] == '\\' && (index < 2 || trimmed[index-2] != '\\')) {
				index++
			}
			// A tab in one is left for yarnTabUndecided, as elsewhere.
			quoted := trimmed[start:min(index+1, len(trimmed))]
			if index == len(trimmed) ||
				!strings.Contains(quoted, "\t") && !json.Valid([]byte(quoted)) {
				return true, -1
			}
			index++
			if quoted == `""` {
				step('K')
			} else {
				step('S')
			}
		case char >= '0' && char <= '9':
			for index < len(trimmed) && trimmed[index] >= '0' && trimmed[index] <= '9' {
				index++
			}
			step('V')
		case strings.HasPrefix(trimmed[index:], "true"):
			index += len("true")
			step('V')
		case strings.HasPrefix(trimmed[index:], "false"):
			index += len("false")
			step('V')
		case char == ':':
			index++
			step('C')
		case char == ',':
			index++
			step('M')
		case char == ' ' || char == '\t':
			index++
		case unquotedStart(char):
			for index < len(trimmed) && strings.IndexByte(" :,", trimmed[index]) < 0 {
				index++
			}
			step('S')
		default:
			return true, -1
		}
	}
	// A line with no token is blank or a comment. One with a tab before its comment is left for
	// yarnTabUndecided, as an unquoted string runs over a tab, and a tab in the comment is cut.
	content := trimmed
	if comment > 0 {
		content = trimmed[:comment]
	}
	return !strings.Contains(content, "\t") && (state == -1 || state == 1 || state == 2), comment
}

// yarnHeaderQuoted reports whether every item of a header, split at a comma and space outside a
// quoted scalar, is either unquoted, not starting with a quote, or one quoted scalar that closes
// at its end. An unquoted item can end with a quote, as Classic's tokenizer (parse.js in
// yarnpkg/yarn) and js-yaml's plain scalars both read it. Berry's stringifySyml writes the whole list as one JSON string
// when it needs quotes (syml.ts in yarnpkg/berry), and Classic's stringify.js quotes each
// descriptor that needs it, so a quote that does not close where the item ends is a header
// neither wrote.
func yarnHeaderQuoted(header string) bool {
	for header != "" {
		var item string
		item, header = cutFlowItem(header)
		item = strings.Trim(item, " \t")
		if item == "" || (item[0] != '"' && item[0] != '\'') {
			continue
		}
		quote, closed := item[0], -1
		for index := 1; index < len(item) && closed < 0; index++ {
			switch {
			case quote == '"' && item[index] == '\\':
				length, valid := yamlEscapeLength(item[index+1:])
				if !valid {
					return false
				}
				index += length
			case quote == '\'' && item[index] == '\'' && index+1 < len(item) && item[index+1] == '\'':
				index++
			case item[index] == quote:
				closed = index
			}
		}
		if closed != len(item)-1 {
			return false
		}
	}
	return true
}

// splitLocator returns a header's range without the `::locator=` parameter Yarn Berry appends to a
// range with a relative path, such as `portal:../foo::locator=app%40workspace%3A.`, and the
// locator of the package the path is relative to, decoded: `app@workspace:.`. A workspace's
// declaration of the range, `foo: "portal:../foo"`, does not include it. A range with another
// parameter after the locator, or a locator that does not decode, is returned unchanged with no
// locator.
func splitLocator(spec string) (string, string) {
	before, locator, found := strings.Cut(spec, "::locator=")
	if !found || strings.Contains(locator, "&") {
		return spec, ""
	}
	decoded, err := url.PathUnescape(locator)
	if err != nil {
		return spec, ""
	}
	return before, decoded
}

// yarnDescriptor writes a name and range as `name@range`, with a leading `npm:` of the range
// removed, because a workspace's `lodash: ^4.17.21` and a header's `lodash@npm:^4.17.21` are one
// declaration.
func yarnDescriptor(name, spec string) string {
	return name + "@" + strings.TrimPrefix(spec, "npm:")
}

// yarnClassicResult lists the entries of a Classic lockfile. Classic records no depType and no
// direct dependencies, so neither is reported. An entry's `name` field, which Classic writes when
// the package's own name is not the one its descriptor names, as for a tarball or git dependency
// declared under another name, is its name. An entry with no `resolved` is fetched from where
// its header's range says: local for a `file:`, `link:` or `portal:` range, and remote otherwise.
// An http or https `resolved` location that Classic clones as a git repository is git, and its
// commit fragment keeps two commits apart. An entry from a source other than a registry records its
// package.json's version, and one that is not a semantic version is skipped without a count.
func yarnClassicResult(entries []*yarnEntry) parseResult {
	gathered := newCollector("1")
	for _, entry := range entries {
		if classicNonRegistry(entry) && !versionRe.MatchString(entry.version) {
			continue
		}
		name := entry.name
		if entry.packageName != "" {
			name = entry.packageName
		}
		found := candidate{name: name, version: entry.version, resolved: entry.resolved,
			kind: kindRemote, integrity: entry.integrity}
		if entry.resolved == "" && localSpec(entry.spec) {
			// The range names the directory, so two directories are two entries, and it is checked
			// as the location, so a credential format in it is counted.
			found.kind, found.identity = kindLocal, locationIdentity(entry.spec)
			found.resolved = entry.spec
		}
		if classicLocalPath(entry.resolved) {
			// The path is checked as a `file:` location, and keys the entry as one.
			found.kind, found.resolved = kindLocal, "file:"+entry.resolved
		}
		if classicGitURL(entry.resolved) {
			found.kind = kindGit
		}
		gathered.add(found)
	}
	return gathered.finish()
}

// classicLocalPath reports whether a resolved location is a path on this disk with no scheme,
// which Classic's TarballResolver writes for a range that names a tarball by its path, such as
// `./vendor/foo-1.0.0.tgz` or `vendor/foo-1.0.0.tgz`, followed by `#` and the tarball's hash
// (tarball-resolver.js in yarnpkg/yarn), an absolute Windows path with its drive letter included.
func classicLocalPath(location string) bool {
	if len(location) > 2 && location[1] == ':' && (location[2] == '\\' || location[2] == '/') &&
		(location[0]|0x20 >= 'a' && location[0]|0x20 <= 'z') {
		return true
	}
	scheme, _, hasScheme := strings.Cut(location, ":")
	return location != "" && (!hasScheme || strings.ContainsAny(scheme, "/#"))
}

// classicGitHosts are the hosts on which Yarn Classic takes a URL of an owner and a repository
// for a git repository.
var classicGitHosts = map[string]bool{"github.com": true, "gitlab.com": true, "bitbucket.com": true,
	"bitbucket.org": true}

// classicGitURL reports whether an http or https location is a git repository by the rule Yarn
// Classic's GitResolver.isVersion applies (git-resolver.js in yarnpkg/yarn), which writes such a
// repository's `resolved` as the URL and `#<commit>`: a path that ends in `.git`, or a path of
// exactly two segments on one of classicGitHosts. A `git:`, `git+` or `ssh:` location, which
// isVersion also takes, is git by its scheme already.
func classicGitURL(location string) bool {
	scheme, _, _ := strings.Cut(location, ":")
	if scheme = strings.ToLower(scheme); scheme != "http" && scheme != "https" {
		return false
	}
	beforeFragment, _, _ := strings.Cut(location, "#")
	if strings.HasSuffix(beforeFragment, ".git") {
		return true
	}
	parsed, err := url.Parse(location)
	if err != nil || !classicGitHosts[strings.ToLower(parsed.Hostname())] {
		return false
	}
	segments := 0
	for _, segment := range strings.Split(parsed.Path, "/") {
		if segment != "" {
			segments++
		}
	}
	return segments == 2
}

// classicNonRegistry reports whether a Classic entry comes from a source other than a registry:
// its resolved location has a scheme other than http and https, or its range names a protocol
// other than npm's alias, such as `file:`, `git+https:` or `https:`, or has a slash, as a path or
// an `owner/repo` shorthand does and a registry range or tag never does.
func classicNonRegistry(entry *yarnEntry) bool {
	if nonRegistry(entry.resolved) {
		return true
	}
	if strings.HasPrefix(entry.spec, "npm:") {
		return false
	}
	return strings.ContainsAny(entry.spec, ":/")
}

// localSpec reports whether a range names a directory on this disk.
func localSpec(spec string) bool {
	for _, protocol := range []string{"file:", "link:", "portal:"} {
		if strings.HasPrefix(spec, protocol) {
			return true
		}
	}
	return false
}

// yarnBerryResult lists the entries of a Berry lockfile. The `resolution` names the locator the
// entry resolves to, so an aliased dependency has its real name, and its protocol says where the
// package comes from. A `workspace:` locator is the project or one of its workspace members, not a
// dependency. An entry is direct when one of its header's descriptors is a `name: range` its
// `dependencies` declare, direct_root for the locator `workspace:.`, the root workspace, and
// direct_workspace for any other. The range picks one entry, so another version of the same package
// is not direct, and so is the range of a dependency name that a workspace's `dependencies` list
// before a later range of that name. A descriptor bound to a workspace by `::locator=` is a declaration of that
// workspace only, because its relative path is relative to that workspace's directory. Berry's
// `checksum` is of Yarn's cache archive rather than of the registry tarball, so it is recorded and
// never reported. An `npm:` locator with parameters, such as `::__archiveUrl=`, is its own entry,
// apart from the plain locator at the same version, and the parameters are never reported. The
// archive URL is where the tarball is fetched from, so it is checked as the entry's location. A
// `patch:` locator is its own patched entry, apart from another patch of the same version, with
// the kind and host of the locator it patches. An entry from a
// source other than a registry, a patch of one included, records its package.json's version, and
// one that is not a semantic version is skipped without a count.
func yarnBerryResult(declared string, entries []*yarnEntry) parseResult {
	gathered := newCollector(declared)
	readings := yarnLockPatchReadings[declared]
	direct := make(map[yarnDeclaration]string)
	for _, entry := range entries {
		if _, spec, ok := splitDescriptor(entry.resolution); ok && strings.HasPrefix(spec, "workspace:") {
			relationship := relationshipDirectWorkspace
			if spec == "workspace:." {
				relationship = relationshipDirectRoot
			}
			// Berry's parseSyml loads with js-yaml's `json: true`, which keeps the last value of a
			// repeated key, so of a dependency name the map repeats only the last range declares.
			last := make(map[string]int, len(entry.dependencies))
			for index, dependency := range entry.dependencies {
				name, _, _ := splitDescriptor(dependency)
				last[name] = index
			}
			for index, dependency := range entry.dependencies {
				if name, _, ok := splitDescriptor(dependency); ok && last[name] != index {
					continue
				}
				// A declaration matches an unbound descriptor, and one bound to this workspace.
				unbound, bound := yarnDeclaration{dependency, ""}, yarnDeclaration{dependency, entry.resolution}
				for _, declared := range []yarnDeclaration{unbound, bound} {
					if relationshipRank[relationship] > relationshipRank[direct[declared]] {
						direct[declared] = relationship
					}
				}
			}
		}
	}
	for _, entry := range entries {
		name, spec, ok := splitDescriptor(entry.resolution)
		if !ok {
			gathered.drop()
			continue
		}
		found := candidate{name: name, version: entry.version, checksumOnly: entry.checksum}
		if len(direct) > 0 {
			found.relationship = relationshipIndirect
			// An aliased dependency is declared under the alias, which can be any descriptor in
			// the header, not only the first.
			for _, declaredAs := range entry.descriptors {
				if relationshipRank[direct[declaredAs]] > relationshipRank[found.relationship] {
					found.relationship = direct[declaredAs]
				}
			}
		}
		switch protocol, _, _ := strings.Cut(spec, ":"); protocol {
		case "workspace", "virtual":
			continue
		case "npm":
			found.kind = kindRemote
			if strings.Contains(spec, "::") {
				found.identity = locationIdentity(spec)
				found.resolved, found.locationUnread = yarnArchiveURL(spec)
			}
		case "patch":
			// The patched locator is URL-encoded, so a registry one has `@npm%3A` after its name.
			if !strings.Contains(spec, "@npm%3A") && !versionRe.MatchString(entry.version) {
				continue
			}
			yarnPatchSource(&found, spec, readings)
		default:
			if !versionRe.MatchString(entry.version) {
				continue
			}
			found.resolved = spec
			// Berry writes a git dependency fetched over http or https with a commit fragment, and
			// one over git, ssh or a `git+` scheme is git by its scheme.
			if (protocol == "http" || protocol == "https") && yarnGitCommit(spec) {
				found.kind = kindGit
			}
		}
		gathered.add(found)
	}
	return gathered.finish()
}

// yarnPatchSource marks a candidate from a `patch:` locator as patched, keyed by the locator, which
// names the patch files and their hash, so two patches of one version are two entries. Its kind and
// location are those of the locator it patches, whose fetcher supplies the bytes (patchPackage in
// PatchFetcher.ts calls opts.fetcher.fetch on parseLocator's sourceLocator), so
// `patch:lodash@npm%3A4.17.21#...` is remote, as `lodash@npm:4.17.21` is. Yarn writes that locator
// URL-encoded before the first `#` (makeRange in structUtils.ts), and parseRange decodes it whole,
// name included, and the patch paths between the `#` and `::`, with decodeURIComponent. A patch
// with no `#`, or a `::` before it, has no source, which parseSpec refuses. A patched locator can
// itself be a `patch:` one, which is unwrapped in turn, at most yarnPatchDepth deep. A locator that
// does not decode, is a workspace or virtual locator, or is nested deeper gives no kind.
//
// The candidate is patched only when a patch path at some depth lacks the `optional` flag, as
// PatchFetcher stops the install when such a patch fails to apply. It reports an optional patch
// that fails with a warning, PATCH_HUNK_FAILED, and fetches the package without it, and nothing
// the table reads records that: the locator and its lockfile entry are unchanged, and the
// checksum is the archive's, whatever applied. So a locator whose every patch is optional, as
// each of Yarn's builtin compatibility patches is, or that names none, is unknown, and so is one
// whose patch paths do not decode, or that is nested too deep to read. Yarn's majors mark an
// optional path differently, so readings are the majors that may have written the file, and the
// candidate is patched only when every one of them finds a required path, since the table cannot
// choose between them.
func yarnPatchSource(found *candidate, spec string, readings []yarnPatchReading) {
	found.patch = locationIdentity(spec)
	found.patchUnknown = true
	// failed are the readings under which Yarn throws loading a patch: a relative path with no
	// parent locator (loadPatchFiles in patchUtils.ts at 2.4.3, 3.8.7 and 4.9.2).
	var required, every, failed yarnPatchReading
	for _, reading := range readings {
		every |= reading
	}
	// A patch list or an inner locator that does not decode, which Yarn's parseRange refuses,
	// or a layer past yarnPatchDepth, which may not decode, leaves the candidate unknown
	// whatever another depth names.
	undecodable := false
	defer func() {
		found.patchUnknown = undecodable || every == 0 || required&^failed != every
	}()
	reference := spec
	for depth := 0; ; depth++ {
		rest, nested := strings.CutPrefix(reference, "patch:")
		if !nested {
			break
		}
		if depth == yarnPatchDepth {
			undecodable = true
			return
		}
		// parseRange's RANGE_REGEX (structUtils.ts at 4.9.2) reads a source only when a `#`
		// follows it with no `::` before, and parseSpec refuses a patch with no source.
		hash, params := strings.IndexByte(rest, '#'), strings.Index(rest, "::")
		if hash < 0 || (params >= 0 && params < hash) {
			undecodable = true
			return
		}
		source, fragment := rest[:hash], rest[hash+1:]
		// RANGE_REGEX reads the selector and bindings with `.`, which stops at a line
		// terminator, so parseRange refuses a patch with one there.
		if strings.ContainsAny(fragment, "\n\r\u2028\u2029") {
			undecodable = true
			return
		}
		selector, bindings, bound := strings.Cut(fragment, "::")
		// querystring.parse, which parseRange uses at 2.4.3, 3.8.7 and 4.9.2, reads at most
		// 1,000 fields, empty ones included (maxKeys in Node's querystring), so a binding string
		// with more is not read as written, and is left unknown.
		if bound && strings.Count(bindings, "&") >= yarnMaxBindingFields {
			undecodable = true
			return
		}
		if bound && !yarnParentLocatorParses(bindings) {
			undecodable = true
			return
		}
		// decodeURIComponent also refuses an escape that is not UTF-8, which PathUnescape keeps.
		paths, err := url.PathUnescape(selector)
		undecodable = undecodable || err != nil || !utf8.ValidString(paths)
		parent := bound && yarnBindingsNameLocator(bindings)
		for _, reading := range readings {
			// A path that is empty as this major reads it, also after Yarn 4's flags or Yarn 3's
			// `~`, is read relative to the parent as its directory, which loadPatchFiles fails to
			// read whether or not the path is optional, so what applied is not known.
			if yarnPatchPathEmpty(paths, reading) {
				undecodable = true
			}
			if yarnPatchRequired(paths, reading) {
				required |= reading
			}
			if !parent && yarnPatchNeedsParent(paths, reading) {
				failed |= reading
			}
		}
		// parseRange decodes the whole source with decodeURIComponent, and parseLocator then
		// splits it, so an escape in the name is decoded too, and throws for a source its loose
		// pattern refuses or whose reference is `unknown`.
		// The inner reference is the one parseLocator reads, after a scope that may contain `@`.
		decoded, err := url.PathUnescape(source)
		inner, parses := yarnLocatorReference(decoded)
		if err != nil || !utf8.ValidString(decoded) || !parses || inner == "" {
			undecodable = true
			return
		}
		reference = inner
	}
	switch protocol, _, _ := strings.Cut(reference, ":"); protocol {
	case "npm":
		found.kind = kindRemote
		if strings.Contains(reference, "::") {
			found.resolved, found.locationUnread = yarnArchiveURL(reference)
		}
	case "workspace", "virtual":
	default:
		found.resolved = reference
		if (protocol == "http" || protocol == "https") && yarnGitCommit(reference) {
			found.kind = kindGit
		}
	}
}

// yarnMaxBindingFields is querystring.parse's default maxKeys.
const yarnMaxBindingFields = 1000

// querystringUnescape decodes a binding's key or value as Node's querystring.parse does: `+` is a
// space, and when decodeURIComponent throws, for a bad escape or bytes that are not UTF-8, each
// escape of two hex digits is decoded and any other `%` is kept as written, with bytes that are not
// UTF-8 read as U+FFFD (qsUnescape and unescapeBuffer in lib/querystring.js), so a bad escape in
// one binding does not hide another.
func querystringUnescape(text string) string {
	text = strings.ReplaceAll(text, "+", " ")
	if decoded, err := url.PathUnescape(text); err == nil && utf8.ValidString(decoded) {
		return decoded
	}
	decoded := make([]byte, 0, len(text))
	for index := 0; index < len(text); index++ {
		if text[index] == '%' && index+2 < len(text) {
			if octet, err := strconv.ParseUint(text[index+1:index+3], 16, 8); err == nil {
				decoded, index = append(decoded, byte(octet)), index+2
				continue
			}
		}
		decoded = append(decoded, text[index])
	}
	return strings.ToValidUTF8(string(decoded), "\uFFFD")
}

// yarnParentLocatorParses reports whether parseSpec gets past a patch's bindings: it reads them
// with querystring.parse, which splits at `&` and `=` and decodes `+` and percent escapes, and
// hands a `locator` binding given once to parseLocator, which throws for a string its loose
// pattern does not match, such as `/` or an empty one, or whose reference is `unknown`
// (patchUtils.ts and structUtils.ts at @yarnpkg/cli/4.9.2). A binding that does not decode here,
// which querystring keeps as written, is read as refused.
func yarnParentLocatorParses(bindings string) bool {
	var locators []string
	for binding := range strings.SplitSeq(bindings, "&") {
		rawKey, rawValue, _ := strings.Cut(binding, "=")
		key := querystringUnescape(rawKey)
		value, valueErr := url.QueryUnescape(rawValue)
		if key == "locator" {
			if valueErr != nil {
				return false
			}
			locators = append(locators, value)
		}
	}
	if len(locators) != 1 {
		return true
	}
	_, parses := yarnLocatorReference(locators[0])
	return parses
}

// yarnLocatorReference returns a locator's reference as Yarn's parseLocator reads it, and whether
// it reads the locator: its loose pattern must match, and its reference must not be `unknown`
// (tryParseLocator in structUtils.ts at 4.9.2).
func yarnLocatorReference(locator string) (string, bool) {
	// makeIdent refuses a scope that starts with `@`.
	match := yarnLooseLocatorRe.FindStringSubmatch(locator)
	if match == nil || strings.HasPrefix(match[1], "@") || match[3] == "unknown" {
		return "", false
	}
	return match[3], true
}

// yarnLooseLocatorRe is LOCATOR_REGEX_LOOSE in structUtils.ts, with JavaScript's `.`, which
// stops at a line terminator, written out.
var yarnLooseLocatorRe = regexp.MustCompile(
	`^(?:@([^/]+?)/)?([^@/]+?)(?:@([^\n\r\x{2028}\x{2029}]+))?$`)

// yarnPatchDepth is how many `patch:` locators nested in one another yarnPatchSource unwraps.
const yarnPatchDepth = 8

// yarnPatchReading is one Yarn major's way of marking a patch path optional, as a bit so a set of
// them is one value.
type yarnPatchReading uint8

const (
	// yarnPatchNoOptional: Yarn 2 has no optional patch, and a leading `~` is part of the path
	// (patchUtils.ts at @yarnpkg/cli/2.4.3).
	yarnPatchNoOptional yarnPatchReading = 1 << iota
	// yarnPatchTilde: Yarn 3 marks an optional path with a leading `~`, `~/` included, and removes
	// it (visitPatchPath and extractPatchFlags in patchUtils.ts at @yarnpkg/cli/3.0.0 to 3.8.7).
	yarnPatchTilde
	// yarnPatchFlags: Yarn 4 reads a path's flags as the words before its last `!`, separated by
	// `!`, as in `optional!builtin<compat/typescript>`, and a path starting `~/` is in the project
	// (extractPatchFlags and visitPatchPath at @yarnpkg/cli/4.0.0-rc.1 and later).
	yarnPatchFlags
)

// yarnLockPatchReadings maps a yarn.lock `__metadata` version to the majors that write it:
// LOCKFILE_VERSION is 3 in the 2.0 release candidates, 4 in 2.x and 3.0, 5 in 3.1, 6 in 3.2 to
// 3.8.7, and 7 and later in 4.x, so version 4 is read both ways.
var yarnLockPatchReadings = map[string][]yarnPatchReading{
	"3": {yarnPatchNoOptional}, "4": {yarnPatchNoOptional, yarnPatchTilde},
	"5": {yarnPatchTilde}, "6": {yarnPatchTilde}, "7": {yarnPatchFlags}, "8": {yarnPatchFlags},
	"9": {yarnPatchFlags}, "10": {yarnPatchFlags},
}

// yarnAnyPatchReadings are for an install record, which does not say which Yarn major wrote it.
var yarnAnyPatchReadings = []yarnPatchReading{yarnPatchNoOptional, yarnPatchTilde, yarnPatchFlags}

// yarnPatchRequired reports whether a locator's patch paths, separated by `&` (parseSpec in
// plugin-patch's patchUtils.ts), name one that is not optional as reading reads it.
func yarnPatchRequired(paths string, reading yarnPatchReading) bool {
	if paths == "" {
		return false
	}
	// SplitSeq yields each path without a slice of them all, which a list up to the size cap
	// would make for each reading.
	for path := range strings.SplitSeq(paths, "&") {
		optional, named := false, path
		switch reading {
		case yarnPatchTilde:
			optional, named = strings.HasPrefix(path, "~"), strings.TrimPrefix(path, "~")
		case yarnPatchFlags:
			if index := strings.LastIndexByte(path, '!'); index >= 0 {
				// Each flag is checked without a slice of them all.
				for flag := range strings.SplitSeq(path[:index], "!") {
					optional = optional || flag == "optional"
				}
				named = path[index+1:]
			}
		}
		// A builtin's source comes from a plugin's getBuiltinPatch hook, and PatchFetcher skips
		// a patch whose source is null, optional or not (loadPatchFiles and PatchFetcher.ts at
		// 4.9.2), so a builtin proves nothing about what applied.
		if !optional && !yarnBuiltinRe.MatchString(named) {
			return true
		}
	}
	return false
}

// yarnPatchPathEmpty reports whether a locator's patch paths, when it has any, include one that is
// empty as reading reads it, or names a directory with a final `/`: Yarn 2 takes `~` and `!` as
// text, Yarn 3 removes one leading `~`, and Yarn 4 reads the name after the last `!`, keeping a
// bare `~` as text and reading `~/` as the project's directory.
func yarnPatchPathEmpty(paths string, reading yarnPatchReading) bool {
	if paths == "" {
		return false
	}
	for written := range strings.SplitSeq(paths, "&") {
		patchPath := yarnPatchPathRead(written)
		named := patchPath
		switch reading {
		case yarnPatchTilde:
			named = strings.TrimPrefix(patchPath, "~")
		case yarnPatchFlags:
			named = patchPath[strings.LastIndexByte(patchPath, '!')+1:]
		}
		// Yarn 4's `~/` names the project's directory, and a name after it is read from there.
		// On Windows a drive's root, as in `/C:` or `C:/a/..`, and a UNC share's root, as in
		// `//server/share/a/..`, are directories too. A name after flags, which the portable
		// form did not reach, is read as Windows reads it, as fromPortablePath leaves it.
		if patchPathNamesDirectory(named) || reading == yarnPatchFlags &&
			patchPathNamesDirectory(strings.TrimPrefix(named, "~/")) {
			return true
		}
		if root := path.Clean(yarnPortablePath(named)); windowsPaths &&
			(windowsDriveRoot(root) || windowsShareRoot(root)) {
			return true
		}
	}
	return false
}

// yarnPatchPathRead is a patch path as Yarn reads it on the scan's platform: in portable form on
// Windows, and as written elsewhere, where `\` is part of a name.
func yarnPatchPathRead(written string) string {
	if windowsPaths {
		return yarnPortablePath(written)
	}
	return written
}

// windowsDrive reports whether a path starts with a drive letter and its colon, as in `C:`.
func windowsDrive(name string) bool {
	return len(name) >= 2 && name[1] == ':' &&
		(name[0] >= 'a' && name[0] <= 'z' || name[0] >= 'A' && name[0] <= 'Z')
}

// windowsDriveRoot reports whether a cleaned path is a drive alone, as in `C:` or `/C:`.
func windowsDriveRoot(cleaned string) bool {
	cleaned = strings.TrimPrefix(cleaned, "/")
	return len(cleaned) == 2 && windowsDrive(cleaned)
}

// windowsPaths reports whether patch paths are read as Node and Yarn read them on Windows, where
// `\` separates names and a drive letter or a UNC share starts an absolute path, which they are
// only on Windows (npath.toPortablePath at 4.9.2, and Node's path module).
var windowsPaths = runtime.GOOS == "windows"

// yarnPortablePath is a patch path as Yarn on Windows reads it: parseSpec passes each path to
// npath.toPortablePath (patchUtils.ts at 4.9.2), which turns each `\` into `/`, puts `/` before
// a drive letter, as in `/C:/a.patch`, and writes a UNC path `//server/share` as
// `/unc/server/share`, and `//./` as `/unc/.dot/` (toPortablePathWin32 in fslib's path.ts).
func yarnPortablePath(patchPath string) string {
	portable := strings.ReplaceAll(patchPath, `\`, "/")
	switch {
	case windowsDrive(portable):
		portable = "/" + portable
	case strings.HasPrefix(portable, "//./"):
		portable = "/unc/.dot/" + portable[len("//./"):]
	case strings.HasPrefix(portable, "//"):
		portable = "/unc/" + portable[len("//"):]
	}
	return portable
}

// windowsShareRoot reports whether a cleaned portable path is a UNC share's root or above, as in
// `/unc/server/share` or `/unc/server`, or a device path's first name, as in `/unc/.dot/C:`, which
// Yarn reads as `\\server\share` or `\\.\C:` and fails to read as a file.
func windowsShareRoot(cleaned string) bool {
	if cleaned == "/unc" || cleaned == "/unc/.dot" {
		return true
	}
	if rest, found := strings.CutPrefix(cleaned, "/unc/.dot/"); found {
		return !strings.Contains(rest, "/")
	}
	rest, found := strings.CutPrefix(cleaned, "/unc/")
	return found && strings.Count(rest, "/") <= 1
}

// patchPathNamesDirectory reports whether a patch path names a directory whatever is on the disk:
// an empty one, one ending in `/`, and one whose dot segments resolve to its base or above, such
// as `.`, `a/..` or `..`. Yarn's loadPatchFiles and arborist's #applyPatch join it to a directory
// and read it as a file, which fails (EISDIR), so the install stops even for an optional patch.
func patchPathNamesDirectory(name string) bool {
	if name == "" || strings.HasSuffix(name, "/") {
		return true
	}
	cleaned := path.Clean(name)
	return cleaned == "." || cleaned == "/" || cleaned == ".." || strings.HasSuffix(cleaned, "/..")
}

// yarnPatchNeedsParent reports whether a reading takes any of a locator's patch paths as relative,
// which Yarn reads from the parent locator's files (visitPatchPath in patchUtils.ts): not a
// builtin, not absolute, and for Yarn 4 not a `~/` path in the project. Yarn 4 removes the flags
// before the last `!` and Yarn 3 a leading `~` first, as yarnPatchRequired does.
func yarnPatchNeedsParent(paths string, reading yarnPatchReading) bool {
	if paths == "" {
		return false
	}
	for written := range strings.SplitSeq(paths, "&") {
		patchPath := yarnPatchPathRead(written)
		named := patchPath
		switch reading {
		case yarnPatchTilde:
			named = strings.TrimPrefix(patchPath, "~")
		case yarnPatchFlags:
			if index := strings.LastIndexByte(patchPath, '!'); index >= 0 {
				named = patchPath[index+1:]
			}
			if strings.HasPrefix(named, "~/") {
				continue
			}
		}
		if !yarnBuiltinRe.MatchString(named) && !strings.HasPrefix(named, "/") {
			return true
		}
	}
	return false
}

// yarnBindingsNameLocator reports whether a patch locator's bindings after `::` name exactly one
// non-empty `locator`, the parent a relative patch path is read from. querystring.parse makes a
// repeated key an array, and parseSpec takes the parent only when it is a string (patchUtils.ts
// at 2.4.3, 3.8.7 and 4.9.2), so a repeated one names none.
func yarnBindingsNameLocator(bindings string) bool {
	named := 0
	for binding := range strings.SplitSeq(bindings, "&") {
		rawKey, rawValue, _ := strings.Cut(binding, "=")
		if querystringUnescape(rawKey) != "locator" {
			continue
		}
		if named++; rawValue == "" {
			return false
		}
	}
	return named == 1
}

// yarnBuiltinRe is BUILTIN_REGEXP in patchUtils.ts, a patch path naming a builtin patch.
var yarnBuiltinRe = regexp.MustCompile(`^builtin<([^>]+)>$`)

// yarnGitCommit reports whether a locator's fragment names a git commit, as a git dependency
// fetched over https does. Yarn writes the fragment with querystring.stringify of the extra
// parameters followed by `commit` (resolveUrl in plugin-git's gitUtils.ts in yarnpkg/berry), so
// `#workspace=packages%2Fa&commit=<hash>` names one too, and the fragment is read as a query.
func yarnGitCommit(locator string) bool {
	_, fragment, found := strings.Cut(locator, "#")
	if !found {
		return false
	}
	values, _ := url.ParseQuery(fragment)
	return values.Has("commit")
}

// yarnArchiveURL returns the `__archiveUrl` parameter of an `npm:` locator, which Yarn adds when a
// tarball is not at the registry's usual path, or "" when there is none. Yarn writes a locator's
// parameters with querystring.stringify and reads them with querystring.parse (structUtils.ts in
// yarnpkg/berry), so the value is decoded as a query value, `+` as a space. A value that does not
// decode is returned as "" with unread true, so the entry is listed with no host and the value
// is counted as dropped. NpmHttpFetcher fetches only a value querystring gives as one string
// (plugin-npm at 4.9.2), so a repeated binding, an array, or one past querystring's 1,000th field,
// which it does not read, is unread too.
func yarnArchiveURL(locator string) (archiveURL string, unread bool) {
	_, params, found := strings.Cut(locator, "::")
	if !found {
		return "", false
	}
	bindings, fields := 0, 0
	for field := range strings.SplitSeq(params, "&") {
		fields++
		rawKey, rawValue, _ := strings.Cut(field, "=")
		// querystring decodes the key too, leniently.
		if querystringUnescape(rawKey) != "__archiveUrl" {
			continue
		}
		// A binding past the 1,000th field is not read, and names the location only when no
		// binding before it does, which no fetcher then takes.
		if fields > yarnMaxBindingFields {
			return archiveURL, bindings == 0
		}
		bindings++
		decoded, err := url.QueryUnescape(rawValue)
		if err != nil || bindings > 1 {
			return "", true
		}
		archiveURL = decoded
	}
	return archiveURL, false
}
