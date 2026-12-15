package js_packages

import (
	"regexp"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/macadmins/osquery-extension/pkg/devclients"
)

// pnpmEntry is one `packages:` entry as the line scanner read it.
type pnpmEntry struct {
	key      string
	name     string
	version  string
	dev      bool
	optional bool
	// maybeOptional is an `optional` field pnpm reads as true by JavaScript truthiness, anything
	// but a false or null value (`!!pkgSnapshot.optional` in lockfileToDepGraph).
	maybeOptional bool
	// optionalSet is an `optional` field on the entry, which pnpm copies over each of its 9.0
	// snapshots' (Object.assign in convertToLockfileObject at v9.15.9 and v10.33.0).
	optionalSet bool
	// fieldOpen reports that the entry's last field at four spaces had no value on its line, so
	// lines deeper than four spaces are that field's.
	fieldOpen bool
	// flagOpen reports that the open field is a flag the table reports, `dev`, `requiresBuild` or
	// `patched`, so a deeper line makes it a collection, which pnpm reads as true.
	flagOpen bool
	// optionalOpen reports that the open field is `optional`, and optionalLine is the line of an
	// `optional` that is not a YAML boolean or null, or of a line making an empty one a collection,
	// which pnpm reads as true, or 0.
	optionalOpen bool
	optionalLine int
	// requiresBuild is pnpm's mark, before lockfile version 9.0, of a package with an install
	// script, written only when true.
	requiresBuild bool
	// patched is pnpm's `patched: true`, which pnpm 7 and 8 write on a patched package's entry
	// (toLockfileDependency in updateLockfile.ts at v7.33.7 and v8.15.9). pnpm 9 leaves it out of
	// its 9.0 `packages:` entries (convertToLockfileFile in lockfileFormatConverters.ts at v9.15.9).
	patched    bool
	resolution map[string]string
	// fieldsRead are the pnpmEntryFields read so far, so a repeated one is refused.
	fieldsRead uint8
	// setup marks an entry of the document pnpm 11 writes before the lockfile, and setupType is
	// config or package_manager for one that document's importer declares or that a declared one
	// depends on.
	setup     bool
	setupType string
}

// pnpmEntryFields are the fields of a `packages:` entry the scanner reads, each with its bit in
// fieldsRead.
var pnpmEntryFields = map[string]uint8{"resolution": 1, "dev": 2, "optional": 4,
	"requiresBuild": 8, "name": 16, "version": 32, "patched": 64}

// pnpmMappingKeys are the keys read in one YAML mapping. js-yaml and pnpm's Rust reader both
// refuse a file that repeats a key in any mapping (ERR_PNPM_BROKEN_LOCKFILE), so the scanner
// refuses a repeated key in each mapping it reads a value from.
type pnpmMappingKeys map[string]bool

// repeated reports whether key is already in keys, and adds it. A key longer than a package name
// can be is kept as its digest, after a NUL byte no key read from a line has, so a long key costs
// the same as a short one and does not keep its line in memory. Past maxRecordsPerFile keys none is
// added and the declared names are spent, so the result is truncated and the set's size does not
// grow with the file.
func (keys pnpmMappingKeys) repeated(key string, budget *recordBudget) bool {
	if len(key) > maxNameLen {
		key = "\x00" + locationIdentity(key)
	}
	if keys[key] {
		return true
	}
	if len(keys) >= maxRecordsPerFile {
		budget.namesSpent = true
		return false
	}
	keys[key] = true
	return false
}

// pnpmDependencyTypes are the importer and top-level dependency maps that declare a project's own
// dependencies, with the dependency type each gives.
var pnpmDependencyTypes = map[string]string{
	"dependencies:": dependencyTypeProd, "devDependencies:": dependencyTypeDev,
	"optionalDependencies:": dependencyTypeOptional,
}

// pnpmSetupDependencyTypes are the root importer's maps in the document pnpm 11 writes before
// the lockfile: the configDependencies pnpm-workspace.yaml declares, and the pnpm version the
// project pins in package.json, `pnpm` and, for a version that has it, `@pnpm/exe`
// (EnvImporterSnapshot and resolvePackageManagerIntegrities.ts at pnpm v11.29.0).
var pnpmSetupDependencyTypes = map[string]string{
	"configDependencies:":         dependencyTypeConfig,
	"packageManagerDependencies:": dependencyTypePackageManager,
}

// pnpmDeclared is how the importers declare one package version: the broadest dependency type
// given, and whether the root importer declares it or only a workspace member does.
type pnpmDeclared struct {
	dependencyType, relationship string
}

// pnpmDeclarations are one YAML document's declarations, by name and version and by key, and for
// the setup document its lockfileVersion and that version's major number.
type pnpmDeclarations struct {
	directs, byKey map[string]pnpmDeclared
	declared       string
	major          int
}

// supportedPnpmVersions are the lockfileVersion values pnpm's releases write, each read with the
// layout below: 5 from pnpm 3, 5.1 from pnpm 4 and 5.0, 5.2 from later pnpm 5, 5.3 from pnpm 6,
// 5.4 from pnpm 7, 6.0 from pnpm 8 and from pnpm 7 with use-lockfile-v6, and 9.0 from pnpm 9 and
// later (LOCKFILE_VERSION in packages/constants at each release tag, and LockfileFormat in
// crates/lockfile at v12.28.0). Any other value, such as the 7.0 of pnpm 9's prereleases or the
// 13.0 of pnpm 12's next format, is not read.
var supportedPnpmVersions = map[string]bool{"5": true, "5.1": true, "5.2": true, "5.3": true,
	"5.4": true, "6.0": true, "9.0": true}

// parsePnpm reads the packages of a pnpm-lock.yaml, lockfileVersion 5, 6 and 9.
//
// The file is read by a line scanner over the layout pnpm writes, not a YAML parser: every
// section has a fixed indentation, a package's key is at two spaces, and its fields at four. A
// scanner keeps a few strings at a time rather than a tree of the whole document, and has no
// anchors or nesting to exhaust: an alias such as `*name` is text, which fails every grammar, and
// one in a resolution is refused. A file with no lockfileVersion line is not read, and one that
// is hand-written in another YAML style yields fewer packages, which is why the layout is
// stated in the README.
//
// Two sources are read: `packages:` lists every package, and the importers (`importers:` in
// versions 6 and 9, the top-level maps in 5) record what the project and its workspace members
// declare, which is what makes a package direct: the importer `.`, and the top-level maps in
// version 5, are the project root, and any other importer is a workspace member. Only version 5
// and 6 entries have a dev flag and a requiresBuild mark, so an indirect package in a version 9
// lockfile has no dependency type, and no package in one has an install-script mark.
func parsePnpm(data []byte) parseResult {
	// pnpm removes a byte order mark before it reads the file.
	data = devclients.StripBOM(data)
	var (
		declared                   string
		section                    string
		importer, depType, curName string
		currentEntry               *pnpmEntry
		inResolution               bool
		entries                    []*pnpmEntry
		directs                    = make(map[string]pnpmDeclared)
		// byKey are the declarations whose value names a package by its `packages:` key rather
		// than by a version, such as a git or tarball URL, keyed by that key.
		byKey = make(map[string]pnpmDeclared)
		// setupDirects and setupByKey are the declarations of the document before the lockfile,
		// which resolve only that document's packages, as pnpm keeps its setup and the project's
		// graph apart.
		setupDirects, setupByKey  = directs, byKey
		malformedLine, sawVersion = 0, false
		budget                    recordBudget
		// The keys read in the current YAML document's top level, importers and `packages:`, in
		// the current importer's dependency maps and in the current dependency map, and whether
		// the current dependency has a `version` line.
		topKeys, importerKeys, packageKeys = pnpmMappingKeys{}, pnpmMappingKeys{}, pnpmMappingKeys{}
		depTypeKeys, depNames              = pnpmMappingKeys{}, pnpmMappingKeys{}
		sawDepVersion                      bool
		// The keys read in the current document's `snapshots:`, in the current setup snapshot and
		// in its current dependency map.
		snapshotNames, snapshotFields = pnpmMappingKeys{}, pnpmMappingKeys{}
		snapshotDeps                  = pnpmMappingKeys{}
		// The keys read in the current document's `patchedDependencies:` and in its current
		// selector.
		selectorKeys, selectorFields = pnpmMappingKeys{}, pnpmMappingKeys{}
		// documents counts the `---` lines read, and leadingMarker is whether the first one is the
		// file's first line. sawTopKey is whether a key at column 0 was read.
		documents                int
		leadingMarker, sawTopKey bool
		// setupDeclared is the setup document's lockfileVersion, and sawMainKey whether the
		// document after it has a key at column 0.
		setupDeclared string
		sawMainKey    bool
		// versionUnsupported is set when either document declares a lockfileVersion this table
		// does not read.
		versionUnsupported bool
		// In the document before the lockfile, setupRoots are the packages its importer declares,
		// each with its dependency type, and setupEdges the dependencies its `snapshots:` record
		// for each package, by `name@version`, each counted as a declared name.
		setupRoots []pnpmSetupRoot
		setupEdges = make(map[string][]string)
		snapshot   string
		// snapshotKeys are the lockfile document's snapshot keys, without a leading `/`, by the
		// `packages:` key they belong to, which pnpmSkipKey writes, snapshotCount counts them, and
		// snapshotsPartial is set when one past the cap is not kept.
		snapshotKeys     = make(map[string][]string)
		snapshotCount    int
		snapshotsPartial bool
		// optionalSnapshots marks each `packages:` key with a kept snapshot pnpm may install as
		// optional: one with an `optional` field not false, or a value on its key's line other
		// than `{}`, which is read as possibly one. snapshotBase is the key of the snapshot read,
		// and snapshotOpen reports that its last field at four spaces had no value on its line,
		// so lines deeper than four spaces are that field's.
		optionalSnapshots = make(map[string]bool)
		snapshotBase      string
		snapshotOpen      bool
		// latePatches is, for each `packages:` key with snapshots kept, the patch hash digest
		// its snapshots past the cap name, or pnpmPatchConflict when they disagree, so a
		// disagreement past the cap is still seen without keeping those keys.
		latePatches    = make(map[string]string)
		inSnapshotDeps bool
		// patchSelectors maps each key of the lockfile document's top-level patchedDependencies,
		// such as `foo@1.0.0`, to the digest of the hash recorded for it, or pnpmPatchConflict
		// for a key recorded twice, and selector is the key whose fields are being read.
		patchSelectors = make(map[string]string)
		selector       string
		// needsPath is set while selector is a mapping whose `path` has not been read. pnpm
		// writes a selector's hash and path together (PatchFile in lockfile/types at v9.15.9 and
		// v10.33.0), so a mapping with no path is a form it does not write, and is not strict.
		// It is settled when the next line at the selector's level or above is read.
		needsPath bool
		// selectorUntracked is set while selector is one past the repeat check's cap, so a
		// repeat of it is not seen, and its hash is not kept as proof of a strict patch.
		selectorUntracked bool
	)
	// settlePath marks the selector whose mapping had no path as not strict.
	settlePath := func() {
		if _, seen := patchSelectors[selector]; seen {
			patchSelectors[selector] = pnpmPatchConflict
		}
		needsPath = false
	}
	// selectHash records a selector's hash, at most maxRecordsPerFile selectors, and one past
	// them, or past the repeat check's cap, is not kept, so no entry matches it.
	selectHash := func(key, hash string) {
		digest := pnpmPatchIdentity(hash)
		if hash == "" || !pnpmHashUsable(hash) {
			digest = pnpmPatchConflict
		}
		if known, seen := patchSelectors[key]; seen {
			if known != digest {
				patchSelectors[key] = pnpmPatchConflict
			}
			return
		}
		if len(patchSelectors) < maxRecordsPerFile && !selectorUntracked {
			patchSelectors[strings.Clone(key)] = digest
		}
	}
	// explicitLine is the line of a `? key` in `packages:` or `snapshots:` until the `:` line after
	// it is read.
	explicitLine := 0
	// Past maxRecordsPerFile records the scan reads on, for the lockfileVersion line and tab
	// indentation, without keeping another entry or declaration.
	flush := func() {
		if currentEntry != nil && budget.record() {
			entries = append(entries, currentEntry)
		}
		currentEntry, inResolution = nil, false
	}
	// declare keeps in into the most direct relationship and, apart from it, the broadest
	// dependency type of every declaration, as when entries merge, so the order of the importers
	// does not decide either.
	declare := func(into map[string]pnpmDeclared, key, declaredType string) {
		relationship := relationshipDirectWorkspace
		if importer == "." {
			relationship = relationshipDirectRoot
		}
		current, seen := into[key]
		if !seen && !budget.name() {
			return
		}
		if relationshipRank[relationship] > relationshipRank[current.relationship] {
			current.relationship = relationship
		}
		current.dependencyType = declaredDependencyType(current.dependencyType, declaredType)
		into[key] = current
	}
	record := func(name, value, declaredType string) {
		// A name longer than a package name can be is not combined with a value, so a long name
		// repeated over many lines costs no memory.
		if budget.namesSpent || len(name) > maxNameLen {
			return
		}
		// pnpm 5.x writes a peer suffix after `_`, and 6.0 and later write it in parentheses, so a
		// `_` in a later version's value is part of a name, as in an alias's `1.2.3_tools@2.0.0`.
		legacy := pnpmLegacyVersion(declared)
		// A value that is not a version names the package's key: the key itself, as an alias or
		// a host-prefixed path is written, or the key after `name@`, as pnpm 9 writes a git or
		// tarball dependency's URL. Both are kept, and the entry's key picks the one that applies.
		if value != "" && !pnpmVersionValue(value, legacy) && !strings.HasPrefix(value, "link:") {
			declare(byKey, value, declaredType)
			declare(byKey, name+"@"+value, declaredType)
			// pnpm writes an importer's version with the peer and patch suffix of the package and
			// its `packages:` key without it, so that form is declared too.
			bare := pnpmWithoutSuffix(value)
			if bare != value {
				declare(byKey, bare, declaredType)
				declare(byKey, name+"@"+bare, declaredType)
			}
			// A setup dependency from a named registry, a tarball or a directory is a root by its
			// key, in both forms.
			if dependencyTypeRank[declaredType] < dependencyTypeRank[dependencyTypeDev] {
				setupRoots = append(setupRoots, pnpmSetupRoot{bare, declaredType},
					pnpmSetupRoot{name + "@" + bare, declaredType})
			}
		}
		// An alias's value names the package it resolves to: `real@1.0.0` in version 9, and
		// `/real@1.0.0` or `/real/1.0.0` before. A `link:` or `file:` value names no package.
		if value != "" && !pnpmVersionValue(value, legacy) {
			realName, version := splitLockKey(value)
			if nameRe.MatchString(realName) && version != "" && version[0] >= '0' && version[0] <= '9' {
				name, value = realName, version
			}
		}
		value = pnpmStripPeers(value, legacy)
		if name == "" || value == "" || value[0] < '0' || value[0] > '9' {
			return
		}
		declare(directs, name+"\x00"+value, declaredType)
		if dependencyTypeRank[declaredType] < dependencyTypeRank[dependencyTypeDev] {
			setupRoots = append(setupRoots, pnpmSetupRoot{name + "@" + value, declaredType})
		}
	}
	comments := 0
	// twoDocuments reports a second `---` line at column 0, so a leading one starts pnpm 11's
	// setup document only when a lockfile document follows it, and a file of one document after
	// a leading `---` is read as the lockfile, as pnpm 10 reads it.
	twoDocuments, markers, documentEnded := false, 0, false
	// js-yaml takes `---#` as a marker only at the file's start, and a later `---` only before
	// white space or the line's end (testDocumentSeparator).
	forEachLine(data, func(number int, line string) bool {
		cut, _ := cutTrailingComment(line)
		if strings.TrimRight(cut, " \t") == "---" ||
			number == 1 && strings.HasPrefix(line, "---#") {
			markers++
		}
		twoDocuments = markers >= 2
		return !twoDocuments
	})
	// blockKey is the indentation of the key whose block scalar is open, or -1, and blockText its
	// content's indentation once known.
	blockKey, blockText := -1, 0
	forEachLine(data, func(number int, line string) bool {
		// A block scalar's content lines are text, a `#` in them included.
		switch content, refused := yamlBlockContent(line, &blockKey, &blockText); {
		case refused:
			malformedLine = number
			return false
		case content:
			return true
		}
		// js-yaml's white space is a space or a tab (is_WHITE_SPACE), so a line with only a
		// no-break or other Unicode space is content, not a blank line.
		trimmed := strings.Trim(line, " \t")
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			return true
		}
		// A comment after a line's content, which pnpm never writes, is cut off, and the file is
		// flagged.
		cut, found, property := scanYAMLLine(line)
		if found {
			comments++
			line, trimmed = cut, strings.Trim(cut, " \t")
		}
		// pnpm writes no anchor, alias or tag (scanYAMLLine).
		if property {
			malformedLine = number
			return false
		}
		// js-yaml writes any multi-line string as a block scalar, such as a package's
		// `deprecated` message or a peer range, and its content is skipped. Where the scanner
		// reads the value, the header would be read as it, so it is refused there. The field after
		// an explicit key's `:` is read one level below the key, as at four spaces in `packages:`.
		// js-yaml's dump writes a multi-line string in a list as `- |-`, whose content is
		// deeper than the dash.
		lineIndent := len(line) - len(strings.TrimLeft(line, " "))
		header, headerIndent := trimmed, lineIndent
		field, compact := cutSeparator(trimmed)
		if compact {
			header, headerIndent = field, headerIndent+len(trimmed)-len(field)
		}
		item, dash := yamlSequenceItem(header)
		base := headerIndent
		header, headerIndent = item, headerIndent+len(header)-len(item)
		key, raw, separated := splitKeyRaw(header)
		at, readIndent := headerIndent, headerIndent
		if !separated {
			// A bare header after a dash is the item, deeper than the dash, and after an explicit
			// key's `:` the key's value, which the scanner reads.
			key, raw, at = "", header, base+dash
			if dash < 0 {
				at = lineIndent
			}
			if compact && dash < 0 {
				readIndent = lineIndent
			}
		} else if compact && dash < 0 {
			// An explicit key's compact field is read one level below its key, the `:` line's
			// indentation and two, whatever follows its `:`.
			readIndent = lineIndent + 2
		}
		if indicator, block := yamlBlockHeader(raw); block && (separated || dash >= 0 || compact) {
			if pnpmBlockRead(section, key, readIndent, depType != "", inResolution,
				inSnapshotDeps) {
				malformedLine = number
				return false
			}
			blockKey = at
			if blockText = 0; indicator > 0 {
				blockText = blockKey + indicator
			}
		}
		// js-yaml reads such a line as a plain scalar, which no key or value of a lockfile is, and
		// which it refuses where a mapping entry is due.
		if strings.TrimLeft(line, " ")[0] == '\t' ||
			strings.TrimFunc(trimmed, javascriptSpace) == "" {
			malformedLine = number
			return false
		}
		// js-yaml refuses a double-quoted scalar with an escape YAML does not define, and a
		// quoted scalar or flow collection pnpm writes closes on its line, so each line's key and
		// value are checked.
		if !yamlLineCloses(trimmed) {
			malformedLine = number
			return false
		}
		indent := len(line) - len(strings.TrimLeft(line, " "))
		if needsPath && indent <= 2 {
			settlePath()
		}
		// A file that starts with `---` and has a second one has the document before the lockfile
		// first, and one with only the first is the lockfile, as pnpm 10 reads it.
		inSetup := documents == 1 && leadingMarker
		// js-yaml ends a document at a `...` line, and refuses what follows it but the `---` that
		// pnpm 11 splits its two documents on before js-yaml reads each.
		if documentEnded && (indent > 0 || !inSetup || trimmed != "---") {
			malformedLine = number
			return false
		}
		if indent == 0 && yamlSeparatorLine(line) {
			malformedLine = number
			return false
		}
		if indent == 0 {
			if explicitLine > 0 {
				malformedLine = explicitLine
				return false
			}
			flush()
			importer, depType, curName = "", "", ""
			section = ""
			// js-yaml's readDocument skips separation, a comment included, right after a
			// document's first `---`, so `---#note` is the marker there, and the comment is
			// flagged. Anywhere else it is a scalar, or a key such as `---#foo: bar`.
			if documents == 0 && !sawTopKey && strings.HasPrefix(trimmed, "---#") {
				comments, trimmed = comments+1, "---"
			}
			if trimmed == "---" {
				documentEnded = false
				// pnpm 11 writes the bootstrap of its own version and configDependencies as a YAML
				// document before the lockfile, the file starting `---` and the lockfile after a
				// second `---` line (yamlDocuments.ts), and js-yaml reads any other file as a single
				// document. Both documents are read, each with its own keys.
				switch {
				case documents == 0 && !sawTopKey:
					documents, leadingMarker = 1, number == 1 && twoDocuments
				case documents == 1 && leadingMarker:
					// Each document declares its own lockfileVersion, as pnpm writes the setup
					// document's (createEnvLockfile in envLockfile.ts), and the setup document's is
					// checked here, before the lockfile's is read.
					if !sawVersion || !validLockfileVersion(declared) {
						malformedLine = number
						return false
					}
					documents, setupDeclared, declared, sawVersion = 2, declared, "", false
					topKeys, importerKeys, packageKeys = pnpmMappingKeys{}, pnpmMappingKeys{}, pnpmMappingKeys{}
					snapshotNames, selectorKeys = pnpmMappingKeys{}, pnpmMappingKeys{}
					directs, byKey = make(map[string]pnpmDeclared), make(map[string]pnpmDeclared)
				default:
					malformedLine = number
					return false
				}
				return true
			}
			// `... #note` is the marker, its comment cut above, and `...#note` no marker but a
			// scalar, which js-yaml refuses as it does any top-level line with no key.
			if yamlMarkerLine(trimmed, "...") {
				documentEnded = true
				return true
			}
			key, value, isPair := splitKeyValue(trimmed)
			if !isPair {
				malformedLine = number
				return false
			}
			sawTopKey, sawMainKey = true, sawMainKey || documents == 2
			if topKeys.repeated(key, &budget) {
				malformedLine = number
				return false
			}
			if pnpmDependencyTypes[key+":"] != "" {
				depNames = pnpmMappingKeys{}
			}
			switch {
			case key == "lockfileVersion":
				declared, sawVersion = value, true
				// A version this table does not read, such as the 13.0 that pnpm 12 writes with
				// its next format's layout, stops the scan, so no line after it is judged by the
				// layout of a version that is read.
				if validLockfileVersion(value) && !supportedPnpmVersions[value] {
					versionUnsupported = true
					return false
				}
			// The setup document's snapshots are read only when its importer declared a setup
			// dependency, whose dependencies they record, and the lockfile document's for their
			// keys.
			case key == "importers" || key == "packages" || (key == "snapshots" && (!inSetup ||
				len(setupRoots) > 0)):
				section = key
			case pnpmDependencyTypes[key+":"] != "":
				section, depType = "toplevel", pnpmDependencyTypes[key+":"]
			case key == "patchedDependencies" && !inSetup:
				section, selector = key, ""
			}
			return true
		}
		// Version 5 and 6 write the project's own dependency maps at the top level, laid out as
		// an importer's are two levels further in.
		mode := section
		if section == "toplevel" {
			mode, importer, indent = "importers", ".", indent+4
		}
		switch mode {
		case "patchedDependencies":
			// pnpm 9 and later write each selector with its `hash` and `path` (PatchFile in
			// lockfile/types at v9.15.9 and v10.33.0).
			// A selector, or a field of one, is checked for a repeat.
			// `path` must be a non-empty string, as pnpm writes it: js-yaml reads an empty value,
			// `~` or `null` as null, and a boolean, a number or a flow collection as no string,
			// which path.join throws for where pnpm installs from the lockfile's patches, and an
			// empty string names the directory (core/src/install/index.ts line 346 at
			// v9.15.9 and line 421 at v10.33.0).
			key, raw, separated := splitKeyRaw(trimmed)
			value := unquote(raw)
			// A line with no key at a selector's or a field's level is a scalar where js-yaml
			// wants a mapping entry, which it refuses.
			if !separated && (indent == 2 || indent == 4) {
				malformedLine = number
				return false
			}
			if indent == 2 {
				selectorUntracked = len(selectorKeys) >= maxRecordsPerFile
			}
			if (indent == 2 && selectorKeys.repeated(key, &budget)) ||
				(indent == 4 && selectorFields.repeated(key, &budget)) {
				malformedLine = number
				return false
			}
			switch {
			case indent == 2:
				selector, selectorFields = key, pnpmMappingKeys{}
				if raw != "" {
					// pnpm writes a selector as a block mapping of its hash and path, so a value on
					// its line, a hash with no path or a flow mapping, is a form it does not write,
					// and is recorded as a conflict.
					selectHash(selector, "")
				} else {
					needsPath = true
				}
			case indent != 4 && selector != "":
				// js-yaml folds a deeper line into the field above it, and refuses or reads
				// otherwise a line at another level, so the hash read is not the value.
				selectHash(selector, "")
			case indent == 4 && selector != "" && key == "hash" && yamlScalarItem(raw):
				selectHash(selector, value)
			case indent == 4 && selector != "" && key == "hash":
				// A null, a boolean, a number, a collection or a block scalar is no string hash.
				selectHash(selector, "")
			case indent == 4 && selector != "" && key == "path" && value != "" &&
				yamlScalarItem(raw):
				needsPath = false
			}
		case "importers":
			switch {
			case indent == 2:
				importer, _, _ = splitKeyValue(trimmed)
				depType, curName, depTypeKeys = "", "", pnpmMappingKeys{}
				if importerKeys.repeated(importer, &budget) {
					malformedLine = number
					return false
				}
			case importer == "":
			case indent == 4:
				// Every key of the importer is checked for a repeat, whatever its value, and a
				// dependency map is told by its key, quoted or not.
				group, _, _ := splitKeyValue(trimmed)
				depType, curName, depNames = pnpmDependencyTypes[group+":"], "", pnpmMappingKeys{}
				if inSetup && importer == "." && depType == "" {
					depType = pnpmSetupDependencyTypes[group+":"]
				}
				if depTypeKeys.repeated(group, &budget) {
					malformedLine = number
					return false
				}
			case depType == "":
			case indent == 6:
				name, value, _ := splitKeyValue(trimmed)
				curName, sawDepVersion = "", false
				// Every name is checked for a repeat, and one longer than a package name can be
				// declares nothing, which record decides.
				if depNames.repeated(name, &budget) {
					malformedLine = number
					return false
				}
				if pnpmVersionCommented(value) {
					malformedLine = number
					return false
				}
				if value == "" {
					curName = name
				} else {
					record(name, value, depType)
				}
			case curName != "":
				if key, value, _ := splitKeyValue(trimmed); key == "version" {
					if sawDepVersion || pnpmVersionCommented(value) {
						malformedLine = number
						return false
					}
					sawDepVersion = true
					record(curName, value, depType)
				}
			}
		case "packages":
			// The name budget the importers use does not stop the packages.
			if !budget.recordsSpent && !pnpmPackageLine(&currentEntry, &inResolution, &explicitLine,
				flush, func(key string) bool { return packageKeys.repeated(key, &budget) }, number,
				indent, trimmed) {
				malformedLine = number
				if explicitLine > 0 {
					malformedLine = explicitLine
				}
				return false
			}
			// A `? key` whose entry the record cap kept out starts no entry, so the `:` line after
			// it, which is not read, leaves no key open for the next section.
			if budget.recordsSpent {
				explicitLine = 0
			}
			if currentEntry != nil && inSetup {
				currentEntry.setup = true
			}
		case "snapshots":
			// Only the document before the lockfile has its snapshots read, for the dependencies of
			// each package, so a package its importer does not declare takes the dependency type
			// of the declared ones that depend on it. js-yaml writes a key longer than 1,024
			// characters as `? key`, and on the next line `:` alone or `: ` followed by the first
			// field of its value, as in `packages:`, so the key is read from the `? key` line and
			// a compact field as a line at four spaces. A `:` line must follow a `? key` line, and
			// a `? key` line must be followed by one.
			if explicitLine > 0 {
				field, separated := cutSeparator(trimmed)
				if indent != 2 || !separated {
					malformedLine = explicitLine
					return false
				}
				explicitLine = 0
				if field == "" {
					return true
				}
				indent, trimmed = 4, field
			} else if _, stray := cutSeparator(trimmed); indent == 2 && stray {
				malformedLine = number
				return false
			}
			name, value, isPair := splitKeyValue(trimmed)
			if key, explicit := strings.CutPrefix(trimmed, "? "); explicit && indent == 2 {
				if !doubleQuotedCloses(key) {
					malformedLine = number
					return false
				}
				name, value, explicitLine = unquote(key), "", number
			}
			// A snapshot key, a setup snapshot's field and a name in its dependency map are each
			// checked for a repeat, a `? key` by its decoded key.
			if indent == 2 && snapshotNames.repeated(name, &budget) {
				malformedLine = number
				return false
			}
			// The lockfile document's snapshot keys are kept for the skipped-package filter of
			// node_modules/.pnpm/lock.yaml, each a dependency path .modules.yaml can name, at most
			// maxRecordsPerFile of them, past which the file is truncated.
			if !inSetup {
				if indent == 2 && snapshotCount >= maxRecordsPerFile {
					budget.namesSpent, snapshotsPartial, snapshotBase = true, true, ""
					full := strings.TrimPrefix(name, "/")
					if base := pnpmSkipKey(full); len(snapshotKeys[base]) > 0 {
						hash := pnpmPatchHash(full[len(base):])
						if known, seen := latePatches[base]; !seen {
							latePatches[strings.Clone(base)] = hash
						} else if known != hash {
							latePatches[base] = pnpmPatchConflict
						}
					}
				} else if indent == 2 {
					snapshotCount++
					full := strings.Clone(strings.TrimPrefix(name, "/"))
					snapshotKeys[pnpmSkipKey(full)] = append(snapshotKeys[pnpmSkipKey(full)], full)
					snapshotBase, snapshotOpen = pnpmSkipKey(full), false
					if !pnpmEmptyValue(value) {
						optionalSnapshots[snapshotBase] = true
					}
				} else if snapshotBase != "" && (indent == 3 || indent > 4 && !snapshotOpen) {
					// pnpm writes a snapshot's fields at four spaces, and js-yaml reads them at
					// whatever column the first is at, so a deeper line under no open field may
					// be an `optional` field.
					optionalSnapshots[snapshotBase] = true
				} else if indent == 4 && snapshotBase != "" {
					snapshotOpen = value == ""
					// pnpm writes `optional: true` only, so any `optional`, a field whose key is
					// not plain letters, or a flow mapping other than `{}` on an explicit key's
					// `:` line, may be one pnpm reads as true.
					if name == "optional" || strings.HasPrefix(trimmed, "{") &&
						!pnpmEmptyValue(trimmed) || !strings.HasPrefix(trimmed, "{") &&
						!pnpmPlainField(trimmed) {
						optionalSnapshots[snapshotBase] = true
					}
				}
				return true
			}
			switch {
			case indent == 2:
				snapshot, inSnapshotDeps, snapshotFields = pnpmWithoutSuffix(name), false, pnpmMappingKeys{}
			case indent == 4:
				if snapshotFields.repeated(name, &budget) {
					malformedLine = number
					return false
				}
				// The key is compared decoded, so `'dependencies':` is a dependency map too.
				inSnapshotDeps = isPair && value == "" &&
					(name == "dependencies" || name == "optionalDependencies")
				snapshotDeps = pnpmMappingKeys{}
			case indent == 6 && inSnapshotDeps && snapshotDeps.repeated(name, &budget):
				malformedLine = number
				return false
			case indent == 6 && inSnapshotDeps && pnpmVersionCommented(value):
				malformedLine = number
				return false
			case indent == 6 && inSnapshotDeps && value != "" && budget.name():
				bare := pnpmWithoutSuffix(value)
				setupEdges[snapshot] = append(setupEdges[snapshot], name+"@"+bare)
				// A value that is not a version names the package's key: an alias's `real@1.0.0`, or
				// the key after `name@` of a package from a named registry, a tarball or a directory.
				if !pnpmVersionValue(value, pnpmLegacyVersion(declared)) {
					setupEdges[snapshot] = append(setupEdges[snapshot], bare)
				}
			}
		}
		return true
	})
	flush()
	if explicitLine > 0 && malformedLine == 0 {
		malformedLine = explicitLine
	}
	if malformedLine > 0 {
		return parseResult{Malformed: true, ErrorLine: malformedLine}
	}
	if versionUnsupported {
		return parseResult{Unsupported: true}
	}
	// pnpm 11 writes the setup document alone, followed by an empty document, when the project
	// has no lockfile yet (writeEnvLockfile in envLockfile.ts), so an empty document after the
	// setup document takes the setup document's version.
	if documents == 2 && !sawMainKey {
		declared, sawVersion = setupDeclared, true
	}
	if !sawVersion || !validLockfileVersion(declared) {
		return parseResult{Malformed: true}
	}
	major, _ := strconv.Atoi(strings.SplitN(declared, ".", 2)[0])
	if !supportedPnpmVersions[declared] {
		return parseResult{Unsupported: true}
	}
	// An `optional` read as neither true nor false gives no dependency type before 9.0. The setup
	// document is 9.0 or later.
	for _, entry := range entries {
		if major < 9 && !entry.setup && entry.optionalLine > 0 {
			return parseResult{Malformed: true, ErrorLine: entry.optionalLine}
		}
	}
	pnpmSetupTypes(entries, setupRoots, setupEdges)
	// A file of the setup document alone has no lockfile document's declarations.
	if documents == 1 && leadingMarker {
		directs, byKey = map[string]pnpmDeclared{}, map[string]pnpmDeclared{}
		setupDeclared = declared
	}
	if needsPath {
		settlePath()
	}
	setupMajor, _ := strconv.Atoi(strings.SplitN(setupDeclared, ".", 2)[0])
	result := pnpmResult(declared, major, entries, pnpmDeclarations{directs: directs, byKey: byKey},
		pnpmDeclarations{directs: setupDirects, byKey: setupByKey, declared: setupDeclared,
			major: setupMajor}, pnpmSnapshots{keys: snapshotKeys, late: latePatches,
			partial: snapshotsPartial, selectors: patchSelectors, optional: optionalSnapshots})
	result.PnpmSnapshotsPartial = snapshotsPartial
	result.CommentLines = comments
	budget.mark(&result)
	return result
}

// pnpmSetupRoot is a package the importer of the document before the lockfile declares, as
// `name@version`, with its dependency type.
type pnpmSetupRoot struct {
	key, dependencyType string
}

// pnpmSetupTypes gives each entry of the document before the lockfile the dependency type of the
// declared packages it is or that depend on it, through the dependencies its snapshots record. A
// package both a configuration dependency and pnpm reach is config, because it runs in the
// project's install. The walk visits each package once, so it is bounded by the edges kept.
func pnpmSetupTypes(entries []*pnpmEntry, roots []pnpmSetupRoot, edges map[string][]string) {
	if len(roots) == 0 {
		return
	}
	types := make(map[string]string)
	for _, dependencyType := range []string{dependencyTypeConfig, dependencyTypePackageManager} {
		var queue []string
		for _, root := range roots {
			if root.dependencyType == dependencyType && types[root.key] == "" {
				types[root.key] = dependencyType
				queue = append(queue, root.key)
			}
		}
		for len(queue) > 0 {
			key := queue[0]
			queue = queue[1:]
			for _, target := range edges[key] {
				if types[target] == "" {
					types[target] = dependencyType
					queue = append(queue, target)
				}
			}
		}
	}
	for _, entry := range entries {
		if entry.setup {
			entry.setupType = types[pnpmWithoutSuffix(entry.key)]
		}
	}
}

// pnpmPackageLine reads one line of the `packages:` section: a key at two spaces starts an entry,
// and its fields are at four. It reports false for an inline resolution mapping that does not
// close on its line, for a line at two spaces that js-yaml does not write there: one that is not a
// `key:`, a `key: value`, a `? key`, or a `:` line after an explicit key, and for a key that
// repeated reports was read before, or a field or resolution field the entry already has.
// explicitLine is the line of a `? key` whose `:` line has not been read, set here and cleared by
// that line, and any other line after the key, or a `:` line after none, is refused.
func pnpmPackageLine(current **pnpmEntry, inResolution *bool, explicitLine *int, flush func(),
	repeated func(key string) bool, number, indent int, trimmed string) bool {
	switch {
	case *explicitLine > 0:
		// js-yaml writes a key longer than 1,024 characters as `? key`, and on the next line `:`
		// alone or `: ` followed by the first field of its value, which writeBlockMapping writes
		// compact there (dumper.js in nodeca/js-yaml 4.1.0), with the other fields at four spaces.
		field, separated := cutSeparator(trimmed)
		if indent != 2 || !separated {
			return false
		}
		*explicitLine = 0
		// pnpm writes an entry's fields in block style, so a flow mapping here is not read.
		if strings.HasPrefix(field, "{") {
			return false
		}
		if field != "" {
			return pnpmPackageLine(current, inResolution, explicitLine, flush, repeated, number, 4,
				field)
		}
	case indent == 2:
		if _, stray := cutSeparator(trimmed); stray {
			return false
		}
		key := strings.TrimPrefix(trimmed, "? ")
		if key == trimmed && !strings.HasSuffix(trimmed, ":") {
			// A key with its value on the line, such as `foo@1.0.0: {}`, ends the entry before it
			// and starts none, because it has no fields. A line with no colon names no key, and
			// the fields after it would otherwise be read into the entry before it.
			if pairKey, _, isPair := splitKeyValue(trimmed); !isPair || repeated(pairKey) {
				return false
			}
			flush()
			return true
		}
		flush()
		if !doubleQuotedCloses(strings.TrimSuffix(key, ":")) {
			return false
		}
		entryKey := unquote(strings.TrimSuffix(key, ":"))
		if repeated(entryKey) {
			return false
		}
		*current = &pnpmEntry{key: entryKey}
		if key != trimmed {
			*explicitLine = number
		}
	case *current == nil:
	case indent == 4:
		*inResolution = false
		key, value, isPair := splitKeyValue(trimmed)
		// js-yaml refuses a line among an entry's fields that is not a key, a colon and a space or
		// the line's end, so `resolution` alone is not the start of a resolution mapping.
		if !isPair {
			return false
		}
		(*current).fieldOpen = value == ""
		(*current).flagOpen, (*current).optionalOpen = false, false
		// pnpm writes each field's key in plain letters, so an entry with another may have an
		// `optional` pnpm reads as true.
		if !pnpmPlainField(trimmed) {
			(*current).maybeOptional, (*current).optionalSet = true, true
		}
		if bit := pnpmEntryFields[key]; bit != 0 {
			if (*current).fieldsRead&bit != 0 {
				return false
			}
			(*current).fieldsRead |= bit
		}
		switch key {
		case "resolution":
			// A quoted scalar is a string, which js-yaml does not read as a mapping, however its
			// text reads once decoded.
			_, raw, _ := splitKeyRaw(trimmed)
			// js-yaml reads a value after any number of spaces, as unquote does.
			if raw = strings.TrimLeft(raw, " "); strings.HasPrefix(raw, `"`) ||
				strings.HasPrefix(raw, "'") {
				return false
			}
			(*current).resolution = map[string]string{}
			if value == "" {
				*inResolution = true
			} else if !flowMap(value, (*current).resolution) {
				return false
			}
		case "dev", "requiresBuild", "patched":
			// pnpm tests these for truth, so a value that is not a YAML boolean or null, such as
			// `true#note`, which js-yaml reads as a string, or a quoted `'false'`, is refused
			// rather than read as false.
			_, raw, _ := splitKeyRaw(trimmed)
			flag, ok := yamlBoolean(raw)
			if !ok {
				return false
			}
			(*current).flagOpen = (*current).fieldOpen
			switch key {
			case "dev":
				(*current).dev = flag
			case "requiresBuild":
				(*current).requiresBuild = flag
			default:
				(*current).patched = flag
			}
		case "optional":
			// pnpm writes `optional: true` only, so any value may be one it reads as true. Before
			// 9.0 the entry's dependency type is read from it, from a YAML boolean or null only,
			// so another value, such as `true#note`, makes the file malformed there (pnpmResult).
			_, raw, _ := splitKeyRaw(trimmed)
			flag, ok := yamlBoolean(raw)
			(*current).optional, (*current).optionalOpen = flag, (*current).fieldOpen
			if !ok {
				(*current).optionalLine = number
			}
			(*current).maybeOptional, (*current).optionalSet = true, true
		case "name":
			(*current).name = value
		case "version":
			(*current).version = value
		}
	case indent > 4 && (*current).flagOpen:
		return false
	case indent > 4 && (*current).optionalOpen:
		(*current).optionalOpen, (*current).optional, (*current).optionalLine = false, false, number
	case indent == 3 || indent > 4 && !(*current).fieldOpen:
		// pnpm writes an entry's fields at four spaces, and js-yaml reads them at whatever column
		// the first is at, so a deeper line under no open field may be an `optional` field.
		(*current).maybeOptional, (*current).optionalSet = true, true
	case indent > 4 && *inResolution:
		key, raw, isPair := splitKeyRaw(trimmed)
		raw = strings.TrimLeft(raw, " \t")
		// pnpm writes each field at six spaces with its scalar value on its line, so a field at
		// another column, which js-yaml reads at the column of the first or refuses, a value on
		// the next line, and a key or a value that is not a scalar, as flowMapItem refuses it,
		// are refused rather than read past.
		if indent != 6 || !isPair || raw == "" || yamlComplexStart(trimmed) ||
			yamlComplexStart(raw) {
			return false
		}
		// js-yaml refuses a plain value with another separator, a `:` before white space or at
		// its end, as in `a: b: c`, in a block mapping, as flowMapItem refuses it.
		if raw[0] != '"' && raw[0] != '\'' && (strings.Contains(raw, ": ") ||
			strings.Contains(raw, ":\t") || strings.HasSuffix(strings.TrimRight(raw, " \t"), ":")) {
			return false
		}
		value := unquote(raw)
		if pnpmResolutionKeys[key] {
			if _, read := (*current).resolution[key]; read {
				return false
			}
			(*current).resolution[key] = value
		}
	}
	return true
}

// pnpmResult turns the scanned entries into a result. A package whose key names where it comes
// from, a git repository, a tarball URL or a directory, and whose entry records no semantic version
// is skipped without a count. A registry-qualified key, `<name>@<registryName>:<version>`, which
// pnpm 11.20 and later write for a package from a named registry, is a registry package at that
// version, apart from the same version from another registry. directs are the declarations by name
// and version, and byKey those by the package's key. An ordinary registry entry merges the two. An
// entry from git or a directory, or with a colon in its key, which names a source or a named
// registry, or before version 9 without a leading `/`, which names a host, matches only a
// declaration by its key, so a root declaration of a default-registry version does not make a
// tarball, git, directory or named-registry copy of that version direct. An entry of the document
// pnpm 11 writes before the lockfile matches only that document's declarations, setup, and any
// other entry only the lockfile's, project, and the collector then merges an artifact both
// documents list, which reports the lockfile document's lockfileVersion.
func pnpmResult(declared string, major int, entries []*pnpmEntry,
	project, setup pnpmDeclarations, snapshots pnpmSnapshots) parseResult {
	snapshotKeys := snapshots.keys
	gathered := newCollector(declared)
	// patchByBase is the patch hash of each version 9 `packages:` key's snapshots, found once per
	// key, because entries that share a key share its snapshots. peerPatches is the hash of each
	// key that a snapshot key names in a peer group, read once, for the first entry with no
	// snapshot of its own.
	patchByBase := make(map[string]string)
	var peerPatches map[string]string
	for _, entry := range entries {
		directs, byKey := project.directs, project.byKey
		// Each document is read with its own lockfileVersion and the rules that version has, as
		// pnpm 11 rewrites its setup document and keeps the lockfile document after it as it is
		// (writeEnvLockfile in envLockfile.ts), which can be one an earlier pnpm wrote.
		documentVersion, major := "", major
		if entry.setup {
			directs, byKey = setup.directs, setup.byKey
			documentVersion, major = setup.declared, setup.major
		}
		name, version := splitLockKey(entry.key)
		// A package that is not from the registry, or from a registry other than the default one,
		// writes its own name and version.
		if entry.name != "" {
			name = entry.name
		}
		if entry.version != "" {
			version = entry.version
		}
		local := entry.resolution["directory"] != "" || entry.resolution["type"] == "git" ||
			entry.resolution["repo"] != ""
		// Only a version from the key can be registry-qualified, as pnpm writes no `version` field
		// for a named-registry package, so a `version` field is listed as it is written or refused.
		registryName, qualified := "", false
		if entry.version == "" {
			registryName, qualified = pnpmRegistryQualified(version)
		}
		if qualified && !local {
			version = pnpmStripPeers(version[len(registryName)+1:], false)
		}
		// Before version 9, a key without a leading `/` names its host, as
		// `registry.npmmirror.com/foo/1.0.0` or `github.com/owner/repo/<commit>` do, for a package
		// from somewhere other than the registry its scope is configured with.
		keyed := strings.Contains(entry.key, ":") || (major < 9 && !strings.HasPrefix(entry.key, "/"))
		if (local || (keyed && !qualified)) && !versionRe.MatchString(version) {
			continue
		}
		found := candidate{name: name, version: version, kind: kindRemote,
			identity: entry.resolution["commit"], lockfileVersion: documentVersion}
		// Before version 9 a `packages:` key is a snapshot's dependency path, peer suffix included,
		// and from version 9 an entry's snapshots are those whose key without its suffix is the
		// entry's, which the result lists once by that key, so entries that share it do not each
		// copy the list. An entry whose snapshots the file does not list is compared by its key as
		// the file writes it.
		key := strings.TrimPrefix(entry.key, "/")
		switch snapshots := snapshotKeys[pnpmSkipKey(key)]; {
		case major < 9:
			found.pnpmKeys = []string{strings.Clone(key)}
		case len(snapshots) > 0:
			found.pnpmSnapshotBases = []string{strings.Clone(pnpmSkipKey(key))}
		default:
			found.pnpmBases = []string{strings.Clone(key)}
		}
		if qualified && !local {
			found.identity = "registry:" + registryName
		}
		if major >= 9 && !entry.setup && peerPatches == nil &&
			len(snapshotKeys[pnpmSkipKey(key)]) == 0 {
			peerPatches = pnpmPeerPatches(snapshotKeys)
		}
		found.patch, found.patchUnknown = pnpmPatch(entry, key, major, snapshots, patchByBase,
			peerPatches)
		// pnpm 9 and 10 apply a patch whose selector is the exact name and version strictly,
		// stopping the install when it fails unless ignorePatchFailures says otherwise
		// (getPatchInfo in patching/config at v9.15.9, groupPatchedDependencies at v10.33.0, and
		// build-modules at both), so such a hash is a patch applied when the settings allow no
		// failure, which buildRows reads. build-modules skips a dependency it installs as optional
		// when its build fails, the patch included, so a key with a snapshot that may be optional,
		// with none kept, or with any past the cap, is not read as strict.
		found.pnpmStrictPatch = major >= 9 && found.patchUnknown && found.patch != "" &&
			snapshots.selectors[name+"@"+version] == found.patch && !snapshots.partial &&
			len(snapshotKeys[pnpmSkipKey(key)]) > 0 &&
			(entry.optionalSet && !entry.maybeOptional ||
				!entry.optionalSet && !snapshots.optional[pnpmSkipKey(key)])
		if len(directs) > 0 || len(byKey) > 0 {
			found.relationship = relationshipIndirect
			direct, declares := byKey[entry.key]
			// An ordinary registry key merges its declarations by key, such as an alias, with
			// those by name and version, each part by its own rank.
			if byVersion, found := directs[name+"\x00"+version]; found && !keyed && !local {
				if relationshipRank[byVersion.relationship] >
					relationshipRank[direct.relationship] {
					direct.relationship = byVersion.relationship
				}
				direct.dependencyType = declaredDependencyType(direct.dependencyType,
					byVersion.dependencyType)
				declares = true
			}
			if declares {
				found.relationship, found.dependencyType = direct.relationship, direct.dependencyType
			}
		}
		// A setup entry's own declaration and the walk through its document's snapshots are merged
		// by rank, so a pinned pnpm package a configuration dependency also reaches is config.
		found.dependencyType = declaredDependencyType(found.dependencyType, entry.setupType)
		// pnpm 5 to 8 write `dev: true` on a package only dev dependencies need, `dev: false` on
		// one only production dependencies need, and no dev key on one both need
		// (updateLockfile.ts), so the entry's own type is merged with what the importers declare:
		// a root dev dependency that a production dependency also needs is prod.
		if major < 9 {
			found.dependencyType = declaredDependencyType(found.dependencyType,
				npmDependencyType(entry.dev, entry.optional, false))
		}
		if major < 9 {
			found.installScript = installScriptNo
			if entry.requiresBuild {
				found.installScript = installScriptYes
			}
		}
		found.integrity = entry.resolution["integrity"]
		switch {
		case entry.resolution["type"] == "git" || entry.resolution["repo"] != "":
			found.resolved, found.kind = entry.resolution["repo"], kindGit
		case entry.resolution["directory"] != "":
			found.resolved, found.kind = "file:"+entry.resolution["directory"], kindLocal
		default:
			found.resolved = entry.resolution["tarball"]
			// pnpm 11.0.0 to 11.0.2 wrote a `file:` tarball's resolution with no `tarball`, and
			// pnpm's pkgSnapshotToResolution rebuilds it from the key's version part (pnpm PR
			// #11410), so that path is the location, as the `tarball` field would be. Those
			// versions wrote a git-hosted tarball the same way, and pnpm rebuilds no other
			// location: it takes such an entry as a registry package by its name and version
			// (pkgSnapshotToResolution at v11.29.0), so it has no location here either.
			if _, keyVersion := splitLockKey(pnpmWithoutSuffix(entry.key)); found.resolved == "" &&
				strings.HasPrefix(keyVersion, "file:") {
				found.resolved = keyVersion
			}
		}
		// pnpm writes the subdirectory of a repository a package comes from as the resolution's
		// `path`, in a git resolution and in a hosted repository's tarball one, and ends the
		// package's key with it (createGitHostedPkgId in pnpm's git-resolver), so two packages of
		// one repository and commit in different subdirectories are two artifacts.
		if subdirectory := entry.resolution["path"]; subdirectory != "" {
			if found.identity == "" && !validIntegrity(found.integrity) {
				found.identity = locationIdentity(found.resolved)
			}
			found.identity += "\x00path:" + subdirectory
		}
		gathered.add(found)
	}
	result := gathered.finish()
	if major >= 9 {
		result.PnpmSnapshots = snapshotKeys
	}
	return result
}

// pnpmPatch returns the patch of a `packages:` entry, keyed by a digest of its hash, and reports
// unknown when the file cannot say. pnpm appends `(patch_hash=<hash>)` to the dependency path of a
// patched package, before its peer groups (resolveDependencies.ts at v8.15.9, and "Package keys" in
// pnpm's docs/lockfile-format.md at v12.29.0): on a `packages:` key in version 6, and on each
// `snapshots:` key in version 9, whose `packages:` key has none. Version 5.x joins the hash to the
// key with `_`, like a peer suffix, so only `patched: true`, which pnpm 7 and 8 also write, marks
// it, and keys it. pnpm 9 writes only the hash. pnpm applies one patch to every copy of a name and
// version, so every snapshot of an entry agrees, and snapshots that do not, one hash against
// another or against none, leave the entry unknown with no hash, since the table cannot tell which
// copy pnpm installed. Snapshots past the record cap are not kept, but those of an entry with
// snapshots kept are still compared. A version 9 entry with no snapshot of its own is unknown
// when the cap was reached, since its snapshots may be among those not kept. Otherwise, when the
// file lists none for it, it takes the hash peer groups of other snapshot keys write for it, and
// is unknown without one, or when they name two, as nothing then says whether or how it is
// patched. pnpm's setup document has no patches, because pnpm installs configuration
// dependencies and its own version without reading patchedDependencies (installConfigDeps.ts and
// installPnpm.ts at v11.29.0), and its snapshots are not kept here. byBase caches the hash of each
// version 9 key's snapshots.
func pnpmPatch(entry *pnpmEntry, key string, major int, kept pnpmSnapshots,
	byBase, peerPatches map[string]string) (patch string, unknown bool) {
	base := pnpmSkipKey(key)
	hash := pnpmPatchHash(key[len(base):])
	// pnpm 9 and 10 write version 9.0 and install on with a warning when a patch fails to apply
	// and pnpm allows it (`allowFailure: !strict` in build-modules at v9.15.9, and
	// ignorePatchFailures from v10.7.0), and the lockfile says neither, so a 9.0 hash keys the
	// row and leaves the patch unknown. pnpm 7 and 8, which write 5.x and 6.0, stop the install
	// when a patch fails (apply-patch at v8.15.9).
	if major >= 9 && !entry.setup {
		snapshots := kept.keys[base]
		if len(snapshots) == 0 {
			// Past the cap the entry's own snapshots may be among those not kept.
			hash, found := peerPatches[base]
			if hash == pnpmPatchConflict || kept.partial {
				return "", true
			}
			return hash, !found || hash != ""
		}
		cached, seen := byBase[base]
		if !seen {
			first, named := pnpmRawPatchHash(snapshots[0][len(base):])
			cached = pnpmPatchIdentity(first)
			for _, full := range snapshots {
				raw, rawNamed := pnpmRawPatchHash(full[len(base):])
				if raw != first || rawNamed != named || (rawNamed && !pnpmHashUsable(raw)) {
					cached = pnpmPatchConflict
					break
				}
			}
			if late, seen := kept.late[base]; seen && late != cached {
				cached = pnpmPatchConflict
			}
			byBase[base] = cached
		}
		if cached == pnpmPatchConflict {
			return "", true
		}
		return cached, cached != ""
	}
	// pnpm 7 and 8 skip an optional dependency whose build, the patch included, fails
	// (buildDependency in build-modules at v7.33.7 and v8.15.9), so its patch is unknown.
	switch {
	case hash == pnpmPatchConflict:
		return "", true
	case hash != "":
		return hash, entry.maybeOptional
	case entry.patched:
		return "pnpm:patched", entry.maybeOptional
	}
	return "", false
}

// pnpmPeerPatches returns the digest of the patch hash of each key that a snapshot key names in a
// peer group, or pnpmPatchConflict for a key its groups name two hashes for, an empty one, or one
// in a place pnpm does not write it. A peer group is the peer's own dependency path, and pnpm
// writes a patch hash right after the package's name and version, before its peer groups
// (`${pkgIdWithPatchHash}${peersDirSuffix}` in resolvePeers.ts at v9.15.9), so in
// `b@1.0.0(a@1.0.0(patch_hash=abc)(c@1.0.0))` the hash is `a@1.0.0`'s and not `b@1.0.0`'s. A group
// with no hash says nothing, because pnpm writes a peer in a cycle as `<name>@<version>` without
// its hash (calculateDepPath). Each key is read once, left to right, with each open group on a
// stack, and a `)` with no group open ends the key. A hash counts for its group's key only when
// that group closes, so a group still open at the key's end makes its key's hash unknown. A
// group's key is its text before its first group, so the keys of one snapshot key do not overlap
// and the work is linear in its length. Each hash is digested once, at the end.
func pnpmPeerPatches(snapshotKeys map[string][]string) map[string]string {
	// A group's hash waits in it until it closes, and bad marks a hash pnpm does not write there.
	type group struct {
		start, firstChild int
		hash              string
		hashed, bad       bool
	}
	// The keys and hashes are slices of the kept snapshot keys, which outlive this map.
	patches := make(map[string]string)
	conflicts := make(map[string]bool)
	var opens []group
	record := func(full string, owned group) {
		owner := full[owned.start+1 : owned.firstChild]
		known, seen := patches[owner]
		switch {
		case owned.bad:
			patches[owner], conflicts[owner] = "", true
		case !seen:
			patches[owner] = owned.hash
		case known != owned.hash:
			conflicts[owner] = true
		}
	}
	for _, fulls := range snapshotKeys {
		for _, full := range fulls {
			opens = opens[:0]
			for index := 0; index < len(full); index++ {
				switch full[index] {
				case '(':
					if len(opens) > 0 && opens[len(opens)-1].firstChild < 0 {
						opens[len(opens)-1].firstChild = index
					}
					opens = append(opens, group{start: index, firstChild: -1})
				case ')':
					if len(opens) == 0 {
						index = len(full)
						break
					}
					closed := opens[len(opens)-1]
					opens = opens[:len(opens)-1]
					if closed.hashed || closed.bad {
						record(full, closed)
					}
					hash, isHash := strings.CutPrefix(full[closed.start+1:index], "patch_hash=")
					if !isHash || len(opens) == 0 {
						continue
					}
					// A hash with a group inside it, an empty one or one after another group is
					// not one pnpm writes, and is not kept, so nested hashes cost no more than
					// the key.
					parent := &opens[len(opens)-1]
					if closed.firstChild >= 0 || hash == "" || parent.firstChild != closed.start {
						parent.bad = true
					} else {
						parent.hash, parent.hashed = hash, true
					}
				}
			}
			for _, open := range opens {
				if open.hashed || open.bad {
					open.bad = true
					record(full, open)
				}
			}
		}
	}
	for owner, hash := range patches {
		if conflicts[owner] {
			patches[owner] = pnpmPatchConflict
		} else {
			patches[owner] = pnpmPatchIdentity(hash)
		}
	}
	return patches
}

// pnpmSnapshots are the lockfile document's snapshot keys kept, by the `packages:` key they belong
// to, the patch hashes of those past the cap for a key with snapshots kept, and whether any was
// past the cap.
type pnpmSnapshots struct {
	keys    map[string][]string
	late    map[string]string
	partial bool
	// selectors are the lockfile's patchedDependencies keys with the digest of each one's hash.
	selectors map[string]string
	// optional marks each key with a kept snapshot pnpm may install as optional.
	optional map[string]bool
}

// pnpmPatchConflict marks a key whose own snapshots name different patch hashes, a hash and none,
// or an empty hash, or whose peer groups name two hashes. It is never a digest, which
// locationIdentity writes as a hex string.
const pnpmPatchConflict = "\x00conflict"

// pnpmRawPatchHash returns the hash of a dependency path suffix that starts with
// `(patch_hash=<hash>)`, as a slice of it, or "" and false for a suffix with no such group. pnpm
// writes the hash as the first group and once (resolvePeers.ts at v9.15.9), so a `(patch_hash=`
// group at the top level after another group, a hash included, returns "" and true, which callers
// read as unknown.
func pnpmRawPatchHash(suffix string) (string, bool) {
	// One pass over the groups, tracking the depth, finds a hash group after the first, whether
	// the first is a hash or not.
	depth := 0
	for index := 0; index < len(suffix); index++ {
		switch suffix[index] {
		case '(':
			if depth == 0 && index > 0 && strings.HasPrefix(suffix[index:], "(patch_hash=") {
				return "", true
			}
			depth++
		case ')':
			depth = max(depth-1, 0)
		}
	}
	if hash, found := strings.CutPrefix(suffix, "(patch_hash="); found {
		hash, _, _ = strings.Cut(hash, ")")
		return hash, true
	}
	return "", false
}

// pnpmPatchIdentity returns a digest of a patch hash, or "" for none. The hash is as long as the
// file makes it, so a fixed-size digest of it keys the row, rather than a copy in every entry's
// key.
func pnpmPatchIdentity(hash string) string {
	if hash == "" {
		return ""
	}
	return locationIdentity("pnpm:" + hash)
}

// pnpmPatchHash returns a digest of the hash of a dependency path suffix that starts with
// `(patch_hash=<hash>)`, "" for any other, or pnpmPatchConflict for an empty hash, which pnpm
// never writes and which says neither that the package is patched nor that it is not.
func pnpmPatchHash(suffix string) string {
	hash, named := pnpmRawPatchHash(suffix)
	if named && !pnpmHashUsable(hash) {
		return pnpmPatchConflict
	}
	return pnpmPatchIdentity(hash)
}

// pnpmHashUsable reports whether a hash a dependency path names is one pnpm writes: not empty and
// with no group inside it. pnpm writes the hash as its digest of the patch file, which has no
// parenthesis.
func pnpmHashUsable(hash string) bool {
	return hash != "" && !strings.Contains(hash, "(")
}

// pnpmRegistryQualified reports whether a version from a `packages:` key is registry-qualified,
// such as `work:1.0.0`, and returns the registry name. The name is a word of letters, digits, `.`,
// `_` and `-`, and not a protocol pnpm writes for a source, and what follows the colon, without a
// peer suffix, is a semantic version.
func pnpmRegistryQualified(version string) (string, bool) {
	registryName, rest, found := strings.Cut(version, ":")
	if !found || !pnpmRegistryNameRe.MatchString(registryName) || pnpmSourceProtocols[registryName] {
		return "", false
	}
	return registryName, versionRe.MatchString(pnpmStripPeers(rest, false))
}

// pnpmWithoutSuffix removes the suffix pnpm appends to a dependency path: every balanced group at
// its end, such as the peers of `file:packages/lib(host@5.0.0)`, `work:1.0.0(react@18.2.0)` or
// `https://example.com/foo.tgz(b@1.0.0(c@1.0.0))`, a `(patch_hash=...)` group, or the hash pnpm
// writes for a long peer list. pnpm writes the `packages:` key with dependency-path's removeSuffix,
// which removes them all, and this scans from the end as its indexOfDepPathSuffix does, so a `(`
// earlier in a URL is kept. A value that is only groups, or whose groups do not balance, is
// returned unchanged.
func pnpmWithoutSuffix(value string) string {
	if !strings.HasSuffix(value, ")") {
		return value
	}
	open := 1
	for index := len(value) - 2; index >= 0; index-- {
		switch {
		case value[index] == '(':
			open--
		case value[index] == ')':
			open++
		case open == 0:
			return value[:index+1]
		}
	}
	return value
}

// pnpmSkipKey is a dependency path as .modules.yaml's skipped list and a `packages:` key are both
// compared: without a leading `/` and without its suffix.
func pnpmSkipKey(depPath string) string {
	return pnpmWithoutSuffix(strings.TrimPrefix(depPath, "/"))
}

// pnpmVersionValue reports whether an importer's value is a version, with or without a peer suffix,
// such as `1.0.0`, `1.0.0(react@18.2.0)` or, in a 5.x lockfile, `1.0.0_react@18.2.0`, rather than
// a value that names a package, such as an alias's `1password-cli@1.0.0`, `1.2.3-tools@2.0.0` or,
// in a 6.0 or later lockfile, `1.2.3_tools@2.0.0`, whose name can also start with a digit or with a
// version. The whole value without its peer suffix is a semantic version.
func pnpmVersionValue(value string, legacy bool) bool {
	return versionRe.MatchString(pnpmStripPeers(value, legacy))
}

// pnpmLegacyVersion reports whether a lockfileVersion is a 5.x one, whose peer suffix starts with
// `_`. pnpm writes lockfileVersion as the first key of each document, and a value not yet read is
// taken as 5.x.
func pnpmLegacyVersion(declared string) bool {
	return declared == "" || strings.HasPrefix(declared, "5")
}

// pnpmRegistryNameRe and pnpmSourceProtocols decide what pnpmRegistryQualified takes for a
// registry name.
var (
	pnpmRegistryNameRe  = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]*$`)
	pnpmSourceProtocols = map[string]bool{"file": true, "link": true, "workspace": true,
		"git": true, "github": true, "gitlab": true, "bitbucket": true, "http": true,
		"https": true, "npm": true}
)

// splitKeyValue splits a `key: value` line, with the key possibly quoted, and reports whether
// there was a colon, which must be followed by a space, a tab or the line's end, as js-yaml
// requires after a block mapping's key. A quoted key ends at its closing quote, which quoteEnd
// finds, and one that does not close, or is not followed by the colon, is not a key. The key and
// the value are decoded as unquote decodes a value. A line that ends at the colon has an empty
// value.
func splitKeyValue(line string) (key, value string, ok bool) {
	key, raw, ok := splitKeyRaw(line)
	return key, unquote(raw), ok
}

// splitKeyRaw splits a line as splitKeyValue does, and returns the value as written, without the
// spaces and tabs before it. A colon in a comment does not separate a plain key.
func splitKeyRaw(line string) (key, raw string, ok bool) {
	if line != "" && (line[0] == '\'' || line[0] == '"') {
		end := quoteEnd(line)
		if end < 0 {
			return line, "", false
		}
		raw, ok = cutSeparator(strings.TrimLeft(line[end+1:], " \t"))
		return unquote(line[:end+1]), raw, ok
	}
	for index := 0; index < len(line); index++ {
		// A `#` at the start or after a space or a tab starts a comment, whose colons are text.
		if line[index] == '#' && (index == 0 || line[index-1] == ' ' || line[index-1] == '\t') {
			break
		}
		if line[index] != ':' {
			continue
		}
		// js-yaml trims the spaces and tabs that end a plain key.
		if raw, ok = cutSeparator(line[index:]); ok {
			return strings.TrimRight(line[:index], " \t"), raw, true
		}
	}
	return line, "", false
}

// cutSeparator reports whether text starts with a block mapping's separator, a colon followed by
// a space, a tab or the text's end, and returns what follows it without its spaces and tabs.
func cutSeparator(text string) (string, bool) {
	after, found := strings.CutPrefix(text, ":")
	if !found || (after != "" && after[0] != ' ' && after[0] != '\t') {
		return "", false
	}
	return strings.TrimLeft(after, " \t"), true
}

// doubleQuotedCloses reports whether a key that starts with a double quote closes at its end with
// only escapes js-yaml reads. Any other key is not checked here.
func doubleQuotedCloses(key string) bool {
	key = strings.Trim(key, " \t")
	return key == "" || key[0] != '"' || quoteEnd(key) == len(key)-1
}

// quoteEnd returns the index of the quote that closes the quoted scalar line starts with, or -1.
// In single quotes YAML writes a quote as two, and in double quotes a backslash starts an escape,
// which must be one YAML defines, as yamlEscapeLength reads, or the scalar is refused with -1.
func quoteEnd(line string) int {
	for index := 1; index < len(line); index++ {
		switch {
		case line[0] == '"' && line[index] == '\\':
			// js-yaml refuses an escape YAML does not define, as for a scalar that does not close.
			length, valid := yamlEscapeLength(line[index+1:])
			if !valid {
				return -1
			}
			index += length
		case line[index] != line[0]:
		case line[0] == '\'' && index+1 < len(line) && line[index+1] == '\'':
			index++
		default:
			return index
		}
	}
	return -1
}

// pnpmResolutionKeys are the resolution fields pnpmResult reads. No other field is kept, so a
// resolution's size does not grow with what a file writes into it.
var pnpmResolutionKeys = map[string]bool{"integrity": true, "tarball": true, "type": true,
	"repo": true, "directory": true, "commit": true, "path": true}

// flowMap reads `{key: value, key: value}` into into, which is how pnpm writes a resolution, and
// keeps the fields pnpmResolutionKeys names. A quoted value, such as a local tarball path
// containing ", ", is one value. It reports false for a value that is not one mapping that opens
// with `{` and closes with `}`, such as `[` or a plain scalar, which pnpm never writes there and
// js-yaml does not read as a mapping, for a field it keeps that is repeated, for a quoted
// scalar that does not close before the `}`, which js-yaml refuses, and for any item that is not
// a scalar key and a scalar value, which is all pnpm writes (see flowMapItem).
func flowMap(text string, into map[string]string) bool {
	text = strings.Trim(text, " \t")
	if !strings.HasPrefix(text, "{") || !strings.HasSuffix(text, "}") {
		return false
	}
	text = text[1 : len(text)-1]
	if strings.Trim(text, " \t") == "" {
		return true
	}
	for {
		item, rest, comma, ok := flowMapItem(text)
		if !ok {
			return false
		}
		item = strings.Trim(item, " \t")
		// js-yaml reads one comma after the last item, and refuses an empty item anywhere else,
		// `{,}` and `{a: 1,,}` included ("expected the node content").
		if item == "" {
			return !comma
		}
		key, raw, ok := flowMapPair(item)
		if !ok {
			return false
		}
		if pnpmResolutionKeys[key] {
			if _, read := into[key]; read {
				return false
			}
			into[key] = unquote(raw)
		}
		if !comma {
			return true
		}
		text = rest
	}
}

// yamlComplexStart reports whether text, where a key or a value starts, opens something other
// than a plain or quoted scalar: a collection, an anchor, alias or tag, a block scalar, an
// indicator no plain scalar starts with, or an explicit key or a sequence item, a `?` or `-`
// before white space, a flow indicator or the end. js-yaml reads an explicit `? tarball` key,
// and a `[tarball]` key as "tarball" (storeMappingPair keys by String(keyNode) at 4.1.0), and
// strips an anchor, an alias's name or a tag, whose names run to white space or a flow
// indicator, `#` and quotes included. pnpm writes none of them in a
// resolution, and read as text each could hide or invent a field.
func yamlComplexStart(text string) bool {
	if text == "" {
		return false
	}
	// `|` and `>` start a block scalar, which a flow collection can't hold, and `%`, `@` and
	// a backtick no plain scalar (readPlainScalar).
	if strings.IndexByte("[]{}&*!|>%@`", text[0]) >= 0 {
		return true
	}
	return (text[0] == '?' || text[0] == '-') &&
		(len(text) == 1 || strings.IndexByte(" \t,[]{}", text[1]) >= 0)
}

// flowMapItem returns a flow mapping's text up to its first `,` outside a quoted scalar, which
// ends an item whatever follows it (readFlowCollection), and the text after it, with comma set
// when it found one. A quote opens a scalar only where one starts. ok is false for a quoted
// scalar that does not close or has an escape YAML does not define, for a key or a value
// yamlComplexStart refuses, and for a flow indicator outside a quoted scalar, which in a flow
// collection ends a plain scalar, so only a flat list of scalar keys and values is read, with no
// nesting to track.
func flowMapItem(text string) (item, rest string, comma, ok bool) {
	var quote byte
	start, node, separated := true, false, false
	for index := 0; index < len(text); index++ {
		char := text[index]
		wasNode := node
		node = false
		switch {
		case quote == '"' && char == '\\':
			length, valid := yamlEscapeLength(text[index+1:])
			if !valid {
				return "", "", false, false
			}
			index += length
		case quote == '\'' && char == '\'' && index+1 < len(text) && text[index+1] == '\'':
			index++
		case quote != 0:
			if char == quote {
				quote, node = 0, true
			}
		case char == ' ' || char == '\t':
			node = wasNode
		case start && yamlComplexStart(text[index:]), strings.IndexByte("[]{}", char) >= 0:
			return "", "", false, false
		case start && (char == '"' || char == '\''):
			quote, start = char, false
		case char == ',':
			return text[:index], text[index+1:], true, true
		case char == ':' && (wasNode || index+1 == len(text) ||
			strings.IndexByte(" \t,", text[index+1]) >= 0):
			// A second separator in one item, as in `a: b: c` or `k: 'v':'w'`, is refused, as
			// js-yaml refuses it ("missed comma between flow collection entries").
			if separated {
				return "", "", false, false
			}
			start, separated = true, true
		default:
			start = false
		}
	}
	return text, "", false, quote == 0
}

// flowMapPair splits a flow mapping's non-empty item into its key and its value as written: a
// quoted key at its closing quote and a `:` after any spaces, with or without a space after the
// `:`, and a plain one at the first `:` before white space, a flow indicator or the item's end. A
// key with no `:`, which js-yaml reads as a member with a null value, has an empty value. ok is
// false for a quoted value with text after its closing quote.
func flowMapPair(item string) (key, raw string, ok bool) {
	if item == "" {
		return "", "", false
	}
	if item[0] == '"' || item[0] == '\'' {
		end := quoteEnd(item)
		if end < 0 {
			return "", "", false
		}
		after := strings.TrimLeft(item[end+1:], " \t")
		if after == "" {
			return unquote(item[:end+1]), "", true
		}
		if after[0] != ':' {
			return "", "", false
		}
		raw = strings.Trim(after[1:], " \t")
		return unquote(item[:end+1]), raw, flowValueEnds(raw)
	}
	for index := 0; index < len(item); index++ {
		if item[index] == ':' && (index+1 == len(item) ||
			strings.IndexByte(" \t,[]{}", item[index+1]) >= 0) {
			raw = strings.Trim(item[index+1:], " \t")
			return strings.TrimRight(item[:index], " \t"), raw, flowValueEnds(raw)
		}
	}
	return item, "", true
}

// flowValueEnds reports whether a flow item's value, when quoted, ends at its closing quote, as
// js-yaml requires before the next item.
func flowValueEnds(raw string) bool {
	return raw == "" || raw[0] != '"' && raw[0] != '\'' || quoteEnd(raw) == len(raw)-1
}

// cutFlowItem returns the text before the first ", " that is outside a quoted scalar, and the text
// after it. A quote opens a scalar only where a key or a value starts, at the start of the text or
// after ": ", so a plain value such as `file:it's.tgz` is not read as quoted. Inside single quotes
// YAML writes a quote as two, and inside double quotes a backslash starts an escape, and one
// YAML does not define, which js-yaml refuses, leaves the scalar open.
func cutFlowItem(text string) (item, rest string) {
	item, rest, _ = scanFlowItem(text)
	return item, rest
}

// scanFlowItem is cutFlowItem, and also reports whether a quoted scalar is still open at the end
// of the text.
func scanFlowItem(text string) (item, rest string, open bool) {
	var quote byte
	scalarStart := true
	for index := 0; index < len(text); index++ {
		char := text[index]
		switch {
		case quote == '"' && char == '\\':
			// An escape js-yaml refuses leaves the scalar open, which callers refuse.
			length, valid := yamlEscapeLength(text[index+1:])
			if !valid {
				return text, "", true
			}
			index += length
		case quote == '\'' && char == '\'' && index+1 < len(text) && text[index+1] == '\'':
			index++
		case quote != 0:
			if char == quote {
				quote = 0
			}
		case char == ' ':
		case scalarStart && (char == '"' || char == '\''):
			quote, scalarStart = char, false
		case strings.HasPrefix(text[index:], ", "):
			return text[:index], text[index+2:], false
		case strings.HasPrefix(text[index:], ": "):
			scalarStart = true
			index++
		default:
			scalarStart = false
		}
	}
	return text, "", quote != 0
}

// splitLockKey parses the key of a `packages:` entry in each form pnpm writes:
//
//	version 9:  name@version, @scope/name@version
//	version 6:  /name@version, /@scope/name@version
//	version 5:  /name/version, /@scope/name/version
//
// After the scope's own slash, whichever of '@' and '/' comes first separates the version, and a
// peer annotation after the version is removed: after `(` in each form, and also after `_` in
// version 5's, the only one pnpm writes a `_` suffix in, so `foo@1.0.0-alpha_1` keeps its version.
func splitLockKey(key string) (name, version string) {
	key = strings.TrimPrefix(key, "/")
	prefix, rest := 0, key
	if strings.HasPrefix(key, "@") {
		slash := strings.IndexByte(key, '/')
		if slash < 0 {
			return key, ""
		}
		prefix, rest = slash+1, key[slash+1:]
	}
	at, slash := strings.IndexByte(rest, '@'), strings.IndexByte(rest, '/')
	separator := min(at, slash)
	if at < 0 || slash < 0 {
		separator = max(at, slash)
	}
	if separator < 0 {
		return key, ""
	}
	version = key[prefix+separator+1:]
	if version != "" && version[0] >= '0' && version[0] <= '9' {
		version = pnpmStripPeers(version, rest[separator] == '/')
	}
	return key[:prefix+separator], version
}

// pnpmStripPeers removes the peer annotations pnpm appends to a version: `1.2.3(react@18.0.0)`,
// and with legacy, for a 5.x lockfile, also the older `1.2.3_react@18.0.0`.
func pnpmStripPeers(version string, legacy bool) string {
	separators := "("
	if legacy {
		separators = "(_"
	}
	if index := strings.IndexAny(version, separators); index >= 0 {
		return version[:index]
	}
	return version
}

// pnpmEmptyValue reports whether a snapshot's value on its key's line, with any comment, is
// empty, with its fields on the lines after it, or `{}`, the two forms pnpm writes.
func pnpmEmptyValue(value string) bool {
	if comment := yamlCommentStart(value); comment >= 0 {
		value = value[:comment]
	}
	value = strings.TrimRight(value, " \t")
	return value == "" || value == "{}"
}

// pnpmPlainField reports whether a field line's key is plain ASCII letters followed by its colon,
// as pnpm writes each field's name, so a quoted, escaped or explicit key is not one.
func pnpmPlainField(trimmed string) bool {
	end := strings.IndexByte(trimmed, ':')
	if end <= 0 {
		return false
	}
	for _, character := range trimmed[:end] {
		if (character < 'a' || character > 'z') && (character < 'A' || character > 'Z') {
			return false
		}
	}
	return true
}

// workspaceValue reports whether a pnpm-workspace.yaml value, with any comment, is in a form this
// reading accepts: empty, `{}`, a scalar workspaceScalar accepts, or a flow sequence of them on
// its line, such as `['packages/*', apps/*]`, `[]` included. Any other form, such as a flow
// mapping with entries or a nested collection, is not read, even where js-yaml reads it.
func workspaceValue(raw string) bool {
	if comment := yamlCommentStart(raw); comment >= 0 {
		raw = raw[:comment]
	}
	raw = strings.TrimRight(raw, " \t")
	switch {
	case raw == "" || raw == "{}" || raw == "[]":
		return true
	case raw[0] != '[':
		return workspaceScalar(raw, "")
	case !strings.HasSuffix(raw, "]"):
		return false
	}
	for inner := raw[1 : len(raw)-1]; ; {
		inner = strings.TrimLeft(inner, " ")
		end := strings.IndexByte(inner, ',')
		if inner != "" && (inner[0] == '\'' || inner[0] == '"') {
			// A quoted entry ends at its closing quote, which may come after a `,` inside it.
			closing := quoteEnd(inner)
			if closing < 0 {
				return false
			}
			end = strings.IndexByte(inner[closing:], ',')
			if end >= 0 {
				end += closing
			}
		}
		if end < 0 {
			return workspaceScalar(strings.TrimRight(inner, " "), ",[]{}")
		}
		if !workspaceScalar(strings.TrimRight(inner[:end], " "), ",[]{}") {
			return false
		}
		inner = inner[end+1:]
	}
}

// workspacePackages reports whether a top-level packages value on its key's line is one pnpm
// 10.33.0 accepts: none, a value JavaScript reads as false, or a flow list of non-empty strings
// (assertValidWorkspaceManifestPackages in workspace/read-manifest). Any other value makes pnpm
// refuse the file.
func workspacePackages(raw string) bool {
	switch raw {
	case "", "[]", "false", "False", "FALSE", "null", "Null", "NULL", "~", "0", "''", `""`:
		return true
	}
	if !strings.HasPrefix(raw, "[") || !strings.HasSuffix(raw, "]") {
		return false
	}
	for inner := raw[1 : len(raw)-1]; ; {
		inner = strings.TrimLeft(inner, " ")
		end := strings.IndexByte(inner, ',')
		if inner != "" && (inner[0] == '\'' || inner[0] == '"') {
			if closing := quoteEnd(inner); closing >= 0 {
				if end = strings.IndexByte(inner[closing:], ','); end >= 0 {
					end += closing
				}
			}
		}
		if end < 0 {
			return workspacePackage(strings.TrimRight(inner, " "))
		}
		if !workspacePackage(strings.TrimRight(inner[:end], " ")) {
			return false
		}
		inner = inner[end+1:]
	}
}

// workspacePackage reports whether a packages entry is a non-empty string.
func workspacePackage(item string) bool {
	return yamlScalarItem(item) && unquote(item) != ""
}

// workspaceScalar reports whether a scalar is a single-quoted one, a double-quoted one with no
// backslash, each closing at its end, or a plain one that starts with none of YAML's indicators
// and has no colon before a space or at its end, no tab and none of also, which in a flow
// collection are its indicators.
func workspaceScalar(text, also string) bool {
	switch {
	case text == "":
		return false
	case text[0] == '\'':
		return yarnQuotedScalar(text) && quoteEnd(text) == len(text)-1
	case text[0] == '"':
		return !strings.Contains(text, "\\") && quoteEnd(text) == len(text)-1
	}
	return strings.IndexByte("-?:,[]{}#&*!|>'\"%@`", text[0]) < 0 &&
		!strings.Contains(text, ": ") && !strings.HasSuffix(text, ":") &&
		!strings.Contains(text, "\t") && !strings.ContainsAny(text, also)
}

// workspaceKey splits a pnpm-workspace.yaml line, after any list dashes, into its key, decoded,
// and its raw value, and reports whether the key is in a form this reading accepts: plain,
// matching plainKey and not one js-yaml may read as another type, which two spellings can
// repeat, or quoted with no backslash, so its text is exact.
func workspaceKey(text string, plainKey *regexp.Regexp) (key, raw string, ok bool) {
	key, raw, separated := splitKeyRaw(text)
	switch {
	case !separated:
		return "", "", false
	case text[0] == '"' || text[0] == '\'':
		// pnpm expands `${...}` in a settings key from the environment, so a `$` is refused.
		quoted := text[:quoteEnd(text)+1]
		return key, raw, !strings.Contains(quoted, "\\") && !strings.Contains(key, "$")
	}
	return key, raw, plainKey.MatchString(key) && !yamlKeyResolves(key)
}

// workspaceText reports whether a pnpm-workspace.yaml is UTF-8 with no character js-yaml refuses
// as non-printable, a control character other than a tab, a LF or a CR, DEL, a C1 control other
// than NEL, or U+FFFE or U+FFFF (PATTERN_NON_PRINTABLE in loader.js at 4.1.0), and no NEL, which
// js-yaml reads but this reading does not follow.
func workspaceText(data []byte) bool {
	if !utf8.Valid(data) {
		return false
	}
	for _, character := range string(data) {
		if character < 0x20 && character != '\t' && character != '\n' && character != '\r' ||
			character >= 0x7f && character <= 0x9f || character == 0xfffe || character == 0xffff {
			return false
		}
	}
	return true
}

// workspaceSettingRe is a plain top-level key this reading accepts, a setting's name.
var workspaceSettingRe = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9]*$`)

// workspaceKeyRe is a plain nested key this reading accepts in pnpm-workspace.yaml, such as a
// package name or selector, `@scope/a@^1.0.0` quoted, `a@1.0.0` or `a@>=1` plain. A space inside
// one is part of it, as js-yaml reads a plain key to its `: `, so an override pnpm writes, such as
// `path-to-regexp@>=4.0.0 <6.3.0`, is read. A `#` is not accepted, as one after a space starts a
// comment.
var workspaceKeyRe = regexp.MustCompile(`^[A-Za-z_]` +
	`(?:[A-Za-z0-9_.@/^~*+<>=| -]*[A-Za-z0-9_.@/^~*+<>=|-])?$`)

// yamlKeyResolves reports whether a plain mapping key may be one js-yaml's default schema reads as
// something other than a string, null, a boolean, a number or a timestamp, which two spellings,
// such as `1` and `1.0`, can make the same key, as storeMappingPair keys it by its String.
func yamlKeyResolves(key string) bool {
	switch key {
	case "", "~", "null", "Null", "NULL", "true", "True", "TRUE", "false", "False", "FALSE":
		return true
	}
	rest, special := strings.TrimLeft(key, "+-."), strings.ToLower(strings.TrimLeft(key, "+-"))
	return rest != "" && rest[0] >= '0' && rest[0] <= '9' || special == ".inf" || special == ".nan"
}

// pnpmVersionCommented reports whether a declared version has a `#` that is not in a URL's
// fragment, as in `1.0.0#note`, which js-yaml reads as part of a plain scalar, as it ends one at a
// `#` only after white space (readPlainScalar). Such a version names no package pnpm writes, and
// read as written it would name none here, so a declaration would be lost. pnpm writes a `link:`
// or `file:` path as it is (fromLocal in parseBareSpecifier.ts at v10.33.0, parsePref.ts at
// v9.15.9), so a `#` in one is part of a directory's name and is kept.
func pnpmVersionCommented(value string) bool {
	hash := strings.IndexByte(value, '#')
	return hash >= 0 && !strings.Contains(value[:hash], "://") &&
		!strings.Contains(value[:hash], "link:") && !strings.Contains(value[:hash], "file:")
}

// yamlSequenceItem returns a line's text after its leading sequence indicators, a `-` before a
// space or a tab, and the offset of the last one in the line, or -1 when it has none.
func yamlSequenceItem(trimmed string) (item string, dash int) {
	item, dash = trimmed, -1
	for len(item) > 1 && item[0] == '-' && (item[1] == ' ' || item[1] == '\t') {
		dash = len(trimmed) - len(item)
		item = strings.TrimLeft(item[2:], " \t")
	}
	return item, dash
}

// pnpmBlockRead reports whether the scanner reads the value of a key in section at indent, where
// a block scalar's header would be read as the value: a top-level key it reads, an importer, a
// dependency map, a declared dependency's version, a package's or a snapshot's key, a field of
// an entry it reads, a resolution's field, a snapshot's dependency, and anything in
// patchedDependencies. inDeps reports a dependency map open in importers or at the top level,
// where version 5 and 6 write the project's maps two levels further out.
func pnpmBlockRead(section, key string, indent int, inDeps, inResolution,
	inSnapshotDeps bool) bool {
	if section == "toplevel" && indent > 0 {
		indent += 4
	}
	switch {
	case indent == 0:
		return key == "lockfileVersion" || key == "importers" || key == "packages" ||
			key == "snapshots" || key == "patchedDependencies" || pnpmDependencyTypes[key+":"] != ""
	case section == "patchedDependencies":
		return true
	case section == "importers" || section == "toplevel":
		return indent == 2 || indent == 4 && (pnpmDependencyTypes[key+":"] != "" ||
			pnpmSetupDependencyTypes[key+":"] != "") || indent == 6 && inDeps ||
			indent > 6 && inDeps && key == "version"
	case section == "packages":
		return indent <= 2 || indent == 4 && pnpmEntryFields[key] != 0 || indent > 4 && inResolution
	case section == "snapshots":
		return indent <= 2 || indent == 4 && (key == "optional" || key == "dependencies" ||
			key == "optionalDependencies") || indent > 4 && inSnapshotDeps
	}
	return false
}

// yamlLineCloses reports whether a YAML line's quoted scalars and flow collections close on it,
// as pnpm and Yarn always write them, so no line starts inside one, where the comment cut would
// misread it: a quoted key, after any list, explicit key or explicit value indicators, and a
// value after any anchors and tags, which is a quoted scalar that closes with only escapes
// js-yaml reads, a flow collection that closes as yamlFlowCloses reads it, a block scalar's
// header after a key or an indicator, or a plain scalar, which cannot start with `|` or `>`. No
// writer puts a block scalar's header on a line of its own, below its key, so one is refused.
// js-yaml writes an explicit key, `? key`, only for a key longer than 1,024 characters, which is
// one plain or quoted scalar on its line (writeBlockMapping in dumper.js at 4.1.0), so an
// explicit key that is empty, a block scalar, a flow collection or another node is refused.
func yamlLineCloses(trimmed string) bool {
	if trimmed == "?" {
		return false
	}
	indicated := false
	for len(trimmed) > 1 && strings.IndexByte("-?:", trimmed[0]) >= 0 &&
		(trimmed[1] == ' ' || trimmed[1] == '\t') {
		explicit := trimmed[0] == '?'
		trimmed, indicated = strings.TrimLeft(trimmed[2:], " \t"), true
		if explicit && (trimmed == "" || strings.IndexByte("|>[{", trimmed[0]) >= 0 ||
			trimmed == "-" || trimmed == "?" || trimmed == ":" ||
			len(trimmed) > 1 && strings.IndexByte("-?:", trimmed[0]) >= 0 &&
				(trimmed[1] == ' ' || trimmed[1] == '\t')) {
			return false
		}
	}
	trimmed = yamlSkipProperties(trimmed)
	if !indicated && trimmed != "" && (trimmed[0] == '|' || trimmed[0] == '>') {
		return false
	}
	if trimmed != "" && (trimmed[0] == '"' || trimmed[0] == '\'') && quoteEnd(trimmed) < 0 {
		return false
	}
	// A flow collection that starts the line, a list item or a key such as `{a: 1}: b`, closes
	// on it too, read whole, as a `: ` inside it is no key's.
	if trimmed != "" && (trimmed[0] == '[' || trimmed[0] == '{') {
		return yamlFlowCloses(strings.TrimRight(trimmed, " \t"))
	}
	_, raw, separated := splitKeyRaw(trimmed)
	if !separated {
		// A line that is not a key and a value, such as a list item or an explicit value line,
		// is checked whole.
		raw = trimmed
	}
	raw = strings.TrimRight(yamlSkipProperties(raw), " \t")
	switch {
	case raw == "":
		return true
	case raw[0] == '"' || raw[0] == '\'':
		return yarnQuotedScalar(raw)
	case raw[0] == '[' || raw[0] == '{':
		// Text after a flow collection closes, such as a no-break space, which js-yaml does not
		// take as white space, is refused.
		return yamlFlowCloses(raw)
	case raw[0] == '|' || raw[0] == '>':
		_, block := yamlBlockHeader(raw)
		return block
	}
	return true
}

// yamlSkipProperties returns a node's text after its anchors and tags and the white space after
// each: an anchor's name runs to white space or a flow indicator (readAnchorProperty), a verbatim
// tag to its `>` and any other tag to white space (readTagProperty).
func yamlSkipProperties(raw string) string {
	for raw != "" && (raw[0] == '&' || raw[0] == '!') {
		stop := " \t"
		switch {
		case raw[0] == '&':
			stop = " \t,[]{}"
		case len(raw) > 1 && raw[1] == '<':
			stop = ">"
		}
		end := 1
		for end < len(raw) && strings.IndexByte(stop, raw[end]) < 0 {
			end++
		}
		if stop == ">" && end < len(raw) {
			end++
		}
		raw = strings.TrimLeft(raw[end:], " \t")
	}
	return raw
}

// yamlMarkerLine reports whether a line is a document marker, `---` or `...`, alone or followed by
// spaces or tabs and a comment, as readDocument skips them with skipSeparationSpace.
func yamlMarkerLine(trimmed, marker string) bool {
	rest, found := strings.CutPrefix(trimmed, marker)
	if !found || rest == "" {
		return found
	}
	// readDocument skips separation after a leading `---` whatever follows it, and a `...` ends
	// the document only before a space, a tab or the line's end (testDocumentSeparator).
	after := strings.TrimLeft(rest, " \t")
	return after != "" && after[0] == '#' && (marker == "---" || len(after) < len(rest))
}

// yamlCommentStart returns where a value's comment starts, a `#` at its start or after a space or
// a tab outside a quoted scalar, or -1. A quote starts a scalar at the value's start, and in a
// flow collection after `[`, `{`, `,` or `:` and any spaces. A single-quoted scalar ends at a
// quote that is not doubled and a double-quoted one at a quote with no backslash before it.
func yamlCommentStart(raw string) int {
	flow := raw != "" && (raw[0] == '[' || raw[0] == '{')
	previous := byte(0)
	for index := 0; index < len(raw); index++ {
		character := raw[index]
		switch {
		case character == '#' && (index == 0 || raw[index-1] == ' ' || raw[index-1] == '\t'):
			return index
		case (character == '"' || character == '\'') &&
			(index == 0 || flow && strings.IndexByte("[{,:", previous) >= 0):
			for index++; index < len(raw); index++ {
				if character == '"' && raw[index] == '\\' {
					index++
				} else if character == '\'' && raw[index] == '\'' && index+1 < len(raw) &&
					raw[index+1] == '\'' {
					index++
				} else if raw[index] == character {
					break
				}
			}
		}
		if character != ' ' && character != '\t' {
			previous = character
		}
	}
	return -1
}

// yamlFlowCloses reports whether a flow collection starting a value closes on its line, followed
// by nothing or a comment: each `]` or `}` outside quotes closes the last `[` or `{` open, of its
// own kind, which js-yaml requires. A quote starts a scalar only where one starts, after `[`, `{`,
// `,` or `:` and any spaces, so the quote in `[it's]` is text. A single-quoted scalar ends at a
// quote that is not doubled and a double-quoted one at a quote with no backslash before it, and
// each of its escapes must be one yamlEscapeLength reads. readFlowCollection needs a `,`, a `:`
// or a closer after an entry, so a nested collection must start where an entry does and have
// one of those after it (loader.js at 3.14.1 and 4.1.0).
func yamlFlowCloses(raw string) bool {
	var opens []byte
	scalarStart := true
	// closed is set after a quoted scalar, an alias or a nested collection ends, across white
	// space, as a key readFlowCollection may follow with a `:` right after it or after spaces.
	closed := false
	for index := 0; index < len(raw); index++ {
		character := raw[index]
		wasClosed := closed
		if character != ' ' && character != '\t' {
			closed = false
		}
		switch {
		case character == '[' || character == '{':
			if !scalarStart {
				return false
			}
			opens, scalarStart = append(opens, character), true
		case character == ']' || character == '}':
			open := byte('[')
			if character == '}' {
				open = '{'
			}
			if len(opens) == 0 || opens[len(opens)-1] != open {
				return false
			}
			after := strings.TrimLeft(raw[index+1:], " \t")
			if opens = opens[:len(opens)-1]; len(opens) == 0 {
				return after == ""
			}
			if after != "" && strings.IndexByte(",]}:", after[0]) < 0 {
				return false
			}
			scalarStart, closed = false, true
		case character == ',':
			scalarStart = true
		case character == ':' && (index+1 == len(raw) ||
			strings.IndexByte(" \t,[]{}", raw[index+1]) >= 0 || wasClosed):
			// A `:` is a value indicator before white space, the end or a flow indicator, or
			// after a quoted or collection key, and otherwise part of a plain scalar.
			scalarStart = true
		case character == ' ' || character == '\t':
		case scalarStart && character == '!':
			// js-yaml throws for a tag its schema does not know, and pnpm writes none, so a tag
			// is refused rather than resolved.
			return false
		case scalarStart && character == '&':
			// An anchor is a property before the node, which can still be a collection
			// (readFlowCollection reads properties with readNode), and js-yaml ends its name at
			// white space or a flow indicator (readAnchorProperty at 4.1.0).
			start := index
			for index+1 < len(raw) && strings.IndexByte(" \t,[]{}", raw[index+1]) < 0 {
				index++
			}
			// js-yaml refuses an anchor with no name.
			if index == start {
				return false
			}
		case scalarStart && character == '*' &&
			(index+1 == len(raw) || strings.IndexByte(" \t,[]{}", raw[index+1]) >= 0):
			// js-yaml refuses an alias with no name (readAlias).
			return false
		case scalarStart && character == '*':
			// An alias is a whole node whose name runs to white space or a flow indicator, and a
			// `:` after it, with no space after the `:`, is the separator, as after a quoted key.
			for index+1 < len(raw) && strings.IndexByte(" \t,[]{}", raw[index+1]) < 0 {
				index++
			}
			scalarStart, closed = false, true
		case character == '#' && (scalarStart || strings.IndexByte(" \t]}", raw[index-1]) >= 0):
			// A comment inside the collection leaves it open on this line.
			return false
		case scalarStart && (character == '"' || character == '\''):
			ended := false
			for index++; index < len(raw) && !ended; index++ {
				switch {
				case character == '"' && raw[index] == '\\':
					length, valid := yamlEscapeLength(raw[index+1:])
					if !valid {
						return false
					}
					index += length
				case character == '\'' && raw[index] == '\'' && index+1 < len(raw) &&
					raw[index+1] == '\'':
					index++
				case raw[index] == character:
					ended = true
				}
			}
			if !ended {
				return false
			}
			// readFlowCollection needs a separator or a closer after an entry, so another
			// scalar right after a quoted one is refused.
			next := strings.TrimLeft(raw[index:], " \t")
			if next == "" || strings.IndexByte(",]}:", next[0]) < 0 {
				return false
			}
			index--
			scalarStart, closed = false, true
		default:
			scalarStart = false
		}
	}
	return false
}

// parsePnpmWorkspace reads a pnpm-workspace.yaml for the one setting this table needs, the
// top-level ignorePatchFailures, and lists no packages. pnpm reads the file with js-yaml's default
// schema (readWorkspaceManifest), which reads `false`, `False` and `FALSE` as false and `null`,
// `Null`, `NULL`, `~` and an empty value as null. PatchFailuresUnset is set only when the setting
// is absent or one of those, and every line is in a form pnpm and a person typically write: a
// top-level key workspaceKey accepts with workspaceSettingRe, nested list dashes and keys it
// accepts with workspaceKeyRe, each at a level of its own kind, and values workspaceValue
// accepts. Any other line, text workspaceText refuses, a key repeated in one mapping, which
// js-yaml 4.1.0 refuses, more than maxRecordsPerFile keys, past which a repeat could not be found,
// more than maxNestingDepth nested levels, a line dedented to a column no open level has, a line
// continuing the setting's value, or a root mapping indented past column 0 leaves it unset as
// not read. A `---` before the
// first key starts the document, which pnpm's read-yaml-file loads as one, and a second `---` is
// a second document it refuses. A `...` line after the first key ends the document, and any line
// after it, another `...` included, is one more that read-yaml-file refuses. A value that is only
// a comment is null.
func parsePnpmWorkspace(data []byte) parseResult {
	data = devclients.StripBOM(data)
	if !workspaceText(data) {
		return parseResult{}
	}
	read, pending, first, started, ended := true, false, true, false, false
	// levels are the nested blocks open under the current top-level key, each with its
	// indentation, its kind, set by its first line, and for a mapping its keys. opened reports
	// that the last content line can have lines nested deeper: a key with no value or a `-` with
	// nothing after it.
	type level struct {
		indent int
		// kind is 's' for a sequence and 'm' for a mapping.
		kind byte
		keys map[string]bool
	}
	var levels []level
	opened := false
	// js-yaml 4.1.0, which read-yaml-file uses, refuses a repeated mapping key (storeMappingPair),
	// so keys are the top-level keys, and nested counts the nested ones, which share their cap.
	keys := make(map[string]bool)
	nested := 0
	// inPackages is set under a `packages:` with no value, whose block must be a list of
	// non-empty strings, as pnpm 10.33.0 requires of a set packages field.
	inPackages := false
	// pnpm 10.33.0 refuses a catalog that is not null or a mapping of strings, and catalogs that
	// are not null or a mapping of such mappings, a null one included, which Object.entries throws
	// for (catalogs.ts in workspace/read-manifest). inCatalog and inCatalogs are set under those
	// keys, and namedOpen after a named catalog with no value on its line, which needs entries.
	inCatalog, inCatalogs, namedOpen := false, false, false
	forEachLine(data, func(_ int, line string) bool {
		// A space or a tab only, as js-yaml's is_WHITE_SPACE: a line with only a no-break
		// space is a value js-yaml reads, not a blank line.
		trimmed := strings.Trim(line, " \t")
		if trimmed == "" || trimmed[0] == '#' {
			return true
		}
		if first && line[0] == ' ' {
			read = false
			return false
		}
		// js-yaml takes a first `---` line, alone or before a comment, as the document's start.
		if first && !started && line[0] == '-' && yamlMarkerLine(trimmed, "---") {
			started = true
			return true
		}
		// js-yaml ends the document at a `...` line, alone or before a comment, after its first
		// key, and refuses any document after it.
		if !first && line[0] == '.' && yamlMarkerLine(trimmed, "...") {
			// A second `...` is refused too.
			read, ended = !ended, true
			return read
		}
		if ended {
			read = false
			return false
		}
		first = false
		if pending && line[0] == ' ' {
			// A value on the lines after `ignorePatchFailures:` is a scalar or more, not null.
			read = false
			return false
		}
		pending = false
		if line[0] == ' ' {
			// js-yaml refuses a tab in a block's indentation, a line between two open levels,
			// and a line deeper than the last where nothing above opened a nested block. A
			// nested line is read only as list dashes, a key and a value, in the forms
			// workspaceKey and workspaceValue accept, at a level of its own kind: a key in a
			// sequence, a `-` in a mapping, which js-yaml refuses or reads as a sequence for a
			// key with no value, or a scalar on a line of its own, is not read.
			indent := len(line) - len(strings.TrimLeft(line, " "))
			if line[indent] == '\t' {
				read = false
				return false
			}
			// A line dedented past a level must be at one still open, whatever opened above.
			popped := false
			for len(levels) > 0 && levels[len(levels)-1].indent > indent {
				levels, popped = levels[:len(levels)-1], true
			}
			if len(levels) == 0 || levels[len(levels)-1].indent < indent {
				if !opened || popped || len(levels) >= maxNestingDepth {
					read = false
					return false
				}
				levels = append(levels, level{indent: indent})
			}
			if inCatalog || inCatalogs {
				_, value, separated := splitKeyRaw(trimmed)
				if comment := yamlCommentStart(value); comment >= 0 {
					value = strings.TrimRight(value[:comment], " \t")
				}
				dashed := trimmed == "-" || strings.HasPrefix(trimmed, "- ") ||
					strings.HasPrefix(trimmed, "-\t")
				entry := inCatalog && len(levels) == 1 || inCatalogs && len(levels) == 2
				named := inCatalogs && len(levels) == 1
				if dashed || !separated || namedOpen && !entry || !entry && !named ||
					entry && (value == "" || !yamlScalarItem(value)) ||
					named && value != "" && value != "{}" {
					read = false
					return false
				}
				namedOpen = named && value == ""
			}
			// Directly under `packages:`, each line is one `- ` and a non-empty string.
			if inPackages && len(levels) == 1 {
				item, dashed := strings.CutPrefix(trimmed, "- ")
				if comment := yamlCommentStart(item); comment >= 0 {
					item = strings.TrimRight(item[:comment], " \t")
				}
				if !dashed || !workspacePackage(item) {
					read = false
					return false
				}
			}
			item, column, dashed := trimmed, indent, false
			for item == "-" || strings.HasPrefix(item, "- ") || strings.HasPrefix(item, "-\t") {
				// js-yaml refuses a tab after a `-` before a nested mapping or sequence, and this
				// reading refuses one there before any item.
				if rest := strings.TrimLeft(item[1:], " "); strings.HasPrefix(rest, "\t") {
					read = false
					return false
				}
				// Levels past maxNestingDepth are not read, so the stack stays bounded.
				if len(levels) >= maxNestingDepth {
					read = false
					return false
				}
				if top := &levels[len(levels)-1]; top.kind == 0 || top.kind == 's' {
					top.kind = 's'
				} else {
					read = false
					return false
				}
				rest := strings.TrimLeft(item[1:], " \t")
				column += len(item) - len(rest)
				item, dashed = rest, true
				// A `- key: value` item's mapping goes on at the column after the `-`.
				levels = append(levels, level{indent: column})
			}
			top := &levels[len(levels)-1]
			_, _, separated := splitKeyRaw(item)
			switch {
			case separated:
				// A key in another form, a key repeated in one mapping, or more keys than the
				// cap, past which a repeat could not be found, is not read.
				key, value, accepted := workspaceKey(item, workspaceKeyRe)
				if !accepted || top.kind != 0 && top.kind != 'm' || top.keys[key] ||
					len(keys)+nested >= maxRecordsPerFile {
					read = false
					return false
				}
				if top.keys == nil {
					top.kind, top.keys = 'm', make(map[string]bool)
				}
				top.keys[key], nested = true, nested+1
				item = value
				opened = value == "" || value[0] == '#'
			case dashed:
				// What a `-` with nothing after it opens is at the next line's indentation, and
				// nothing continues or nests under a scalar entry.
				levels, opened = levels[:len(levels)-1], item == ""
			default:
				read = false
				return false
			}
			if !workspaceValue(item) {
				read = false
				return false
			}
			return true
		}
		// A top-level key is a setting's name, plain letters and digits or quoted, so a key
		// with `${`, which pnpm expands from the environment, an escape, which js-yaml decodes,
		// an indicator, a merge key or a tab is not read, and neither is a value in another
		// form than workspaceValue accepts.
		key, raw, accepted := workspaceKey(line, workspaceSettingRe)
		if !accepted || !workspaceValue(raw) {
			read = false
			return false
		}
		if comment := yamlCommentStart(raw); comment >= 0 {
			raw = raw[:comment]
		}
		raw = strings.TrimRight(raw, " \t")
		levels, opened = levels[:0], raw == ""
		// Past maxRecordsPerFile keys a repeat could not be found, so the file is not read.
		if keys[key] || len(keys)+nested >= maxRecordsPerFile {
			read = false
			return false
		}
		keys[key] = true
		inPackages = key == "packages" && raw == ""
		inCatalog, inCatalogs = key == "catalog", key == "catalogs"
		if namedOpen || (inCatalog || inCatalogs) && !yamlNulls[raw] && raw != "" && raw != "{}" {
			read = false
			return false
		}
		if key == "packages" && !workspacePackages(raw) {
			read = false
			return false
		}
		if key != "ignorePatchFailures" {
			return true
		}
		// A line after the value continues it, as more of a plain scalar, which is not false.
		pending = true
		switch raw {
		case "", "false", "False", "FALSE", "null", "Null", "NULL", "~":
		default:
			read = false
			return false
		}
		return true
	})
	return parseResult{PatchFailuresUnset: read && !namedOpen}
}
