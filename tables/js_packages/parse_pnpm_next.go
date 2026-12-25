package js_packages

import (
	"bytes"
	"encoding/binary"
	"hash/maphash"
	"regexp"
	"slices"

	"github.com/macadmins/osquery-extension/pkg/devclients"
)

// pnpmNextStartRe matches the start of a document in the format of pnpmNextVersion, and
// pnpmMarkerRe the `---` line that ends the setup document before it.
var (
	pnpmNextStartRe = regexp.MustCompile(`^\{\r?\n\t"lockfileVersion": "13\.0",\r?\n`)
	pnpmMarkerRe    = regexp.MustCompile(`\n---\r?\n`)
)

// pnpmNextStart returns the offset of the lockfile document of a pnpm-lock.yaml in the format of
// pnpmNextVersion, at the file's start or after the setup document, or -1 for any other file.
func pnpmNextStart(data []byte) int {
	start := 0
	if bytes.HasPrefix(data, []byte("---\n")) || bytes.HasPrefix(data, []byte("---\r\n")) {
		// The search starts at the first line's end, so a setup document with no line is found too.
		first := bytes.IndexByte(data, '\n')
		marker := pnpmMarkerRe.FindIndex(data[first:])
		if marker == nil {
			return -1
		}
		start = first + marker[1]
	}
	if !pnpmNextStartRe.Match(data[start:]) {
		return -1
	}
	return start
}

// maxPnpmNextText bounds the text in the 9.0 layout that one document is read through, so that
// reading a document at the size cap allocates no more than reading the other formats does. It
// leaves each of the maxEntriesPerFile packages that can be listed more than 800 bytes, and a
// registry package is counted as about 450.
const maxPnpmNextText = 8 << 20

// parsePnpmNext reads a pnpm-lock.yaml whose lockfile document, in the format of pnpmNextVersion,
// starts at start. pnpm reads that format by restoring the 9.0 one from it (next_format_read.rs in
// crates/lockfile at v13.0.0-alpha.0), and so does this: pnpmNext checks that the document has
// only the forms pnpm writes, and then gives parsePnpmLayout what a row needs of it, line by line
// in the 9.0 layout, after the setup document and with one set of caps for both. pnpm refuses
// a document that is not JSON once the comma after each last entry is removed (json_document.rs).
func parsePnpmNext(data []byte, start int) parseResult {
	document := slices.Clip(data[start:])
	next := pnpmNext{scan: newFormScan(document, false), projects: -1, packages: -1, seed: maphash.MakeSeed(),
		keys: make(map[uint64]bool), injected: make(map[uint64]pnpmNextSpan), linked: make(map[uint64]pnpmNextSpan),
		catalogs: make(map[uint64]pnpmNextCatalogEntry), patches: make(map[uint64]pnpmNextPatches),
		exact: make(map[uint64]pnpmNextSpan), declared: make(map[uint64]bool)}
	next.scan.pnpm = true
	next.read()
	// The scan finds a difference in every document that is not JSON, and only then is a copy made
	// to tell which one is not.
	if next.scan.at >= 0 {
		if result, refused := pnpmNextRefused(document); refused {
			if result.ErrorLine > 0 {
				result.ErrorLine += lineAt(data, int64(start)) - 1
			}
			return result
		}
		return parseResult{FormUnmodeled: true, ErrorLine: lineAt(data, int64(start+next.scan.at))}
	}
	result := parsePnpmLayout(data[:start], true, next.write)
	if next.scan.at >= 0 {
		return parseResult{FormUnmodeled: true, ErrorLine: lineAt(data, int64(start+next.scan.at))}
	}
	if (next.truncated || next.full) && !result.FormUnmodeled && !result.Malformed && !result.Unsupported {
		result.Truncated = true
		if next.truncated {
			result.RecordCapReached = true
		} else {
			result.TextLimit = maxPnpmNextText
		}
	}
	// A line past the setup document is not one of the file's.
	if result.ErrorLine >= lineAt(data, int64(start)) {
		result.ErrorLine = 0
	}
	return result
}

// pnpmNextRefused is refusedJSON for a document with a comma after each last entry. pnpm removes
// those and no comment before it reads the document as JSON (blank_trailing_commas in
// crates/lockfile/src/json_document.rs at v13.0.0-alpha.0), so a `/` outside a string, which starts
// one, is malformed.
func pnpmNextRefused(document []byte) (parseResult, bool) {
	inString := false
	for index := 0; index < len(document); index++ {
		switch letter := document[index]; {
		case letter == '"':
			inString = !inString
		case letter == '\\' && inString:
			index++
		case letter == '/' && !inString:
			return parseResult{Malformed: true, ErrorLine: lineAt(document, int64(index))}, true
		}
	}
	_, emptyElement := jsoncForms(document)
	stripped, terminated := devclients.StripJSONC(document)
	if emptyElement || !terminated {
		return parseResult{Malformed: true}, true
	}
	return refusedJSON(stripped)
}

// pnpmNext reads the lockfile document of pnpmNextVersion and writes its projects and packages in
// the 9.0 layout. The forms are those of pnpm's writer (next_format*.rs, yaml_emit/flow.rs and
// yaml_emit/next_order.rs in crates/lockfile at v12.30.1 and v13.0.0-alpha.0):
//
//   - The top level has `lockfileVersion`, `settings`, `projects`, `packages` and `time`, in that
//     order.
//   - `settings` has the settings a 9.0 file has, and the `catalogs` and `patchedDependencies` a
//     9.0 file has at its top level. A catalog's entry is its specifier when that gives the
//     version, and `{specifier, version}` otherwise. A patch is its hash, by the package it is for.
//   - A project has `name`, when another project links to it by that name, the three dependency
//     groups, `linkDirectory` and `publishDirectory`. A dependency is its specifier when that gives
//     the version and nothing else is recorded, and otherwise a mapping of `specifier`, `version`,
//     `with`, `injected`, `optional` and `tool`, with `version` only when the specifier does not
//     give it.
//   - A package is keyed `name@version`, with no peer or patch group, and has the fields of
//     pnpmNextPackageFields. `integrity` is beside `resolution`, which is left out of an entry from
//     a registry, of a crate and of a directory its key names.
//
// The graph below the projects, a package's `dependencies`, `optionalDependencies`,
// `peerDependencies` and `snapshots`, names no row and gives none a value, so it is checked only for
// the JSON pnpm writes.
//
// Every string is a slice of the document, without its quotes and as the document spells it.
// pnpm's writer has one spelling for each string, which formScan checks, so two strings are equal
// when their spellings are, and in quotes a spelling is the same string in YAML. The maps are keyed
// by the hash of a string, and have at most maxRecordsPerFile entries, so an entry costs the same
// whatever the string's length.
type pnpmNext struct {
	scan *formScan
	seed maphash.Seed
	// projects and packages are the offsets of the values of those keys, or -1.
	projects, packages int
	// keys are the package keys. partial is set at one past maxRecordsPerFile, which is checked and
	// not kept, because parsePnpmLayout keeps no more packages either.
	keys    map[uint64]bool
	partial bool
	// injected is the path of the one `name@file:<path>` key of each package name, and linked the
	// path of the one project that records each name, empty for a name two have.
	injected, linked map[uint64]pnpmNextSpan
	// catalogs are the catalog entries by catalog and name, patches the patched packages by name,
	// and exact the hash of each patch for an exact version, by name and version.
	catalogs map[uint64]pnpmNextCatalogEntry
	patches  map[uint64]pnpmNextPatches
	exact    map[uint64]pnpmNextSpan
	// declared are the declarations written, by the key of the package each names, the group it is in
	// and whether the root project makes it, which are all a row takes from one, so a package that
	// many projects or aliases have is written once for each. A `link:` names no package, and one is
	// written for them all, as a file that declares anything has a relationship for every row.
	declared map[uint64]bool
	// emit takes a line in the 9.0 layout and reports whether to go on, line is the one being
	// built, and written counts the bytes of the lines so far.
	emit    func(line string) bool
	line    []byte
	written int
	// entries counts the packages written.
	entries int
	// truncated is set when a declaration or a package past the record cap is not written, and
	// full when one past maxPnpmNextText is not. closed is set at the first such package.
	truncated, full, closed bool
	// joined is the memory a reference of two strings is built in.
	joined []byte
}

// pnpmNextCatalogEntry is the version a catalog's entry gives, and the name before it when the
// entry's specifier is an `npm:` alias.
type pnpmNextCatalogEntry struct{ name, version pnpmNextSpan }

// pnpmNextSpan is where a string is in the document, in a third of the memory of a slice.
type pnpmNextSpan struct{ start, end uint32 }

// span returns the span of a slice of the document, whose capacity ends where the document does.
func (next *pnpmNext) span(text []byte) pnpmNextSpan {
	start := len(next.scan.data) - cap(text)
	return pnpmNextSpan{uint32(start), uint32(start + len(text))}
}

func (next *pnpmNext) text(span pnpmNextSpan) []byte { return next.scan.data[span.start:span.end] }

// maxPnpmNextDeclared is how many declarations are written, past which the result is truncated.
const maxPnpmNextDeclared = maxRecordsPerFile

// pnpmNextPatches are the patches of one package name that are not for an exact version: the hash
// for every version, whether that is by the name alone, and whether one is for a range.
type pnpmNextPatches struct {
	all          pnpmNextSpan
	bare, ranged bool
}

// The places of the top-level keys in pnpmNextTopFields.
const (
	pnpmNextLockfileVersion = iota
	pnpmNextSettings
	pnpmNextProjects
	pnpmNextPackages
)

func pnpmNextFields(names ...string) []formField {
	fields := make([]formField, len(names))
	for place, name := range names {
		fields[place] = formField{names: []string{name}}
	}
	return fields
}

// The fixed sets of keys, in the order pnpm's writer writes them.
var (
	pnpmNextTopFields     = pnpmNextFields("lockfileVersion", "settings", "projects", "packages", "time")
	pnpmNextCatalogFields = pnpmNextFields("specifier", "version")
	pnpmNextProjectFields = pnpmNextFields("name", "dependencies", "devDependencies", "linkDirectory",
		"optionalDependencies", "publishDirectory")
	pnpmNextDependencyFields = pnpmNextFields("specifier", "version", "with", "injected", "optional", "tool")
	pnpmNextPackageFields    = pnpmNextFields("resolution", "integrity", "version", "engines", "cpu", "os",
		"libc", "hasBin", "prepare", "bundledDependencies", "peerDependencies", "id", "optional",
		"dependencies", "optionalDependencies", "snapshots", "revision", "unboundPeerDependencies")
	pnpmNextVariantFields = pnpmNextFields("integrity", "resolution", "targets")
	pnpmNextTargetFields  = pnpmNextFields("cpu", "libc", "os")
)

// read checks the document and keeps what its references are resolved with.
func (next *pnpmNext) read() {
	scan := next.scan
	_, ok := scan.fields(pnpmNextTopFields, func(place int, _ string, _ int) bool {
		switch place {
		case pnpmNextLockfileVersion:
			_, ok := scan.text()
			return ok
		case pnpmNextSettings:
			return next.settings()
		case pnpmNextProjects:
			next.projects = scan.index
			return next.readProjects(false)
		case pnpmNextPackages:
			next.packages = scan.index
			_, ok := scan.object(true, true, func(key []byte, at int) bool {
				if len(next.keys) >= maxRecordsPerFile {
					next.partial, next.truncated = true, true
				}
				return next.checkPackage(key, at)
			})
			return ok
		}
		return scan.textMap(false)
	})
	if ok && (scan.peek() != 0 || scan.index < len(scan.data)) {
		scan.fail(scan.index)
	}
}

// write gives emit the lines of the document in the 9.0 layout, until emit returns false or a
// dependency names no package of the document, which the scan then has the offset of.
func (next *pnpmNext) write(emit func(line string) bool) {
	next.emit = emit
	next.add("lockfileVersion: '", pnpmNextVersion, "'")
	if !next.end() {
		return
	}
	if next.projects >= 0 {
		next.scan.index = next.projects
		if !next.readProjects(true) {
			return
		}
	}
	if next.packages < 0 {
		return
	}
	// The packages are read again for each of their two sections, the second for as many of them
	// as the first has.
	if next.eachPackage("packages:", maxRecordsPerFile, next.writePackage) {
		written := next.entries
		next.entries, next.closed = 0, false
		next.eachPackage("snapshots:", written, next.writeSnapshot)
	}
}

// add appends parts of a line, and quoted a string of the document in quotes.
func (next *pnpmNext) add(parts ...string) {
	for _, part := range parts {
		next.line = append(next.line, part...)
	}
}

func (next *pnpmNext) quoted(parts ...[]byte) {
	next.line = append(next.line, '"')
	for _, part := range parts {
		next.line = append(next.line, part...)
	}
	next.line = append(next.line, '"')
}

// end gives emit the line built, and reports whether to go on. A character js-yaml refuses is a
// form not read, as in the other layouts.
func (next *pnpmNext) end() bool {
	if yamlUnprintableLine(next.line) > 0 {
		return next.scan.fail(next.scan.index)
	}
	line := string(next.line)
	next.line = next.line[:0]
	return next.emit(line)
}

// room takes size bytes of the text's bound, and reports false when that is more than limit in
// all. The declarations have half of maxPnpmNextText, so they leave room for the packages.
func (next *pnpmNext) room(size, limit int) bool {
	if next.written+size > limit {
		next.full = true
		return false
	}
	next.written += size
	return true
}

// unquoted returns a string formScan.text returned without its quotes.
func unquoted(raw []byte) []byte { return raw[1 : len(raw)-1] }

// string reads a string and returns it without its quotes.
func (next *pnpmNext) string() ([]byte, bool) {
	raw, ok := next.scan.text()
	if !ok {
		return nil, false
	}
	return unquoted(raw), true
}

// flag reads `true` or `false`.
func (next *pnpmNext) flag() bool { return next.scan.oneOf("true", "false") }

// hash returns the hash of the parts joined.
func (next *pnpmNext) hash(parts ...[]byte) uint64 {
	var hasher maphash.Hash
	hasher.SetSeed(next.seed)
	for _, part := range parts {
		_, _ = hasher.Write(part)
	}
	return hasher.Sum64()
}

var pnpmNextAt = []byte("@")

// pnpmNextSplit returns the name and the rest of a `name@rest` text, split at the first `@` after a
// scope's (version_separator_index in crates/deps-path at v13.0.0-alpha.0), and reports whether it
// has both.
func pnpmNextSplit(text []byte) (name, rest []byte, found bool) {
	if len(text) == 0 {
		return nil, nil, false
	}
	at := bytes.IndexByte(text[1:], '@')
	if at < 0 || at+2 == len(text) {
		return text, nil, false
	}
	return text[:at+1], text[at+2:], true
}

// pnpmNextRuntime splits a version or a `name@version` around the scheme of its version, for one
// with the `tool:` pnpm 12.30 spells a runtime's version with. The scheme is then `runtime:`, the
// spelling pnpm reads it as and writes in a 9.0 file (runtime_spelled in next_format_importer.rs at
// v12.30.1). Any other text is rest.
func pnpmNextRuntime(text []byte) (lead, scheme, rest []byte) {
	if _, version, found := pnpmNextSplit(text); found && !bytes.HasPrefix(text, pnpmNextTool) {
		if bytes.HasPrefix(version, pnpmNextTool) {
			return text[:len(text)-len(version)], pnpmNextRuntimeScheme, version[len(pnpmNextTool):]
		}
	} else if version, found := bytes.CutPrefix(text, pnpmNextTool); found {
		return nil, pnpmNextRuntimeScheme, version
	}
	return nil, nil, text
}

var (
	pnpmNextTool          = []byte("tool:")
	pnpmNextRuntimeScheme = []byte("runtime:")
)

func (next *pnpmNext) settings() bool {
	scan := next.scan
	_, ok := scan.object(true, true, func(key []byte, _ int) bool {
		switch string(key) {
		case `"catalogs"`:
			_, ok := scan.object(true, true, func(catalog []byte, _ int) bool {
				// A catalog's name is hashed once, however many entries it has.
				hash := next.hash(unquoted(catalog))
				_, ok := scan.object(true, true, func(name []byte, at int) bool {
					return next.catalogEntry(next.catalogKey(hash, unquoted(name)), at)
				})
				return ok
			})
			return ok
		case `"patchedDependencies"`:
			_, ok := scan.object(true, true, func(selector []byte, at int) bool {
				hash, ok := next.string()
				return ok && (next.patch(unquoted(selector), hash) || scan.fail(at))
			})
			return ok
		}
		return scan.anyValue()
	})
	return ok
}

// catalogKey returns the hash of an entry's name in the catalog whose name has the hash catalog.
func (next *pnpmNext) catalogKey(catalog uint64, name []byte) uint64 {
	var prefix [8]byte
	binary.LittleEndian.PutUint64(prefix[:], catalog)
	return next.hash(prefix[:], name)
}

// catalogEntry reads a catalog's entry and keeps the reference a `catalog:` specifier gives: the
// version, after the name when the entry's specifier is an `npm:` alias (implied_version.rs). The
// entry's version is the one its specifier gives when it is a string.
func (next *pnpmNext) catalogEntry(key uint64, at int) bool {
	scan := next.scan
	var specifier, version []byte
	if scan.peek() == '"' {
		text, ok := next.string()
		if !ok {
			return false
		}
		specifier, version = text, text
		if target, alias := bytes.CutPrefix(text, pnpmNextNPM); alias {
			if _, version, ok = pnpmNextSplit(target); !ok {
				return scan.fail(at)
			}
		}
	} else {
		members, ok := scan.fields(pnpmNextCatalogFields, func(place int, _ string, _ int) (ok bool) {
			if place == 0 {
				specifier, ok = next.string()
			} else {
				version, ok = next.string()
			}
			return ok
		})
		if !ok || members != 2 {
			return scan.fail(at)
		}
	}
	entry := pnpmNextCatalogEntry{version: next.span(version)}
	if target, alias := bytes.CutPrefix(specifier, pnpmNextNPM); alias {
		name, _, _ := pnpmNextSplit(target)
		entry.name = next.span(name)
	}
	if len(next.catalogs) >= maxRecordsPerFile {
		return scan.fail(at)
	}
	next.catalogs[key] = entry
	return true
}

var pnpmNextNPM = []byte("npm:")

// patch keeps a patch's hash by the selector it is for: `name@version`, `name@range`, or `name`,
// which `name@*` is too and which wins over it (group_patched_dependencies in crates/patching-config
// at v13.0.0-alpha.0).
func (next *pnpmNext) patch(selector, hash []byte) bool {
	name, version, versioned := pnpmNextSplit(selector)
	if len(next.patches)+len(next.exact) >= maxRecordsPerFile {
		return false
	}
	if versioned && versionRe.Match(version) {
		next.exact[next.hash(name, pnpmNextAt, version)] = next.span(hash)
		return true
	}
	key := next.hash(name)
	patches := next.patches[key]
	switch {
	case !versioned:
		patches.all, patches.bare = next.span(hash), true
	case string(bytes.TrimSpace(version)) != "*":
		patches.ranged = true
	case !patches.bare:
		patches.all = next.span(hash)
	}
	next.patches[key] = patches
	return true
}

// readProjects reads `projects`: the names they record, or, when write is set, their dependencies,
// which it writes. A project that adds no declaration is left out, and so is `importers:` when none
// adds one.
func (next *pnpmNext) readProjects(write bool) bool {
	scan := next.scan
	opened := false
	_, ok := scan.object(true, true, func(key []byte, at int) bool {
		path := unquoted(key)
		root, projectOpened := string(path) == ".", false
		_, ok := scan.fields(pnpmNextProjectFields, func(group int, name string, _ int) bool {
			switch name {
			case "name":
				recorded, ok := next.string()
				return ok && (write || next.link(recorded, path) || scan.fail(at))
			case "linkDirectory":
				return next.flag()
			case "publishDirectory":
				_, ok := scan.text()
				return ok
			}
			groupOpened := false
			_, ok := scan.object(true, true, func(alias []byte, at int) bool {
				specifier, version, ok := next.dependency()
				if !ok {
					return scan.fail(at)
				}
				if !write {
					return true
				}
				reference, declare, ok := next.declare(unquoted(alias), specifier, version, group, root)
				if !ok {
					return scan.fail(at)
				}
				size := len(alias) + len(reference) + len("      :\n        version: \"\"\n")
				if !projectOpened {
					size += len(path) + len("importers:\n  \"\":\n")
				}
				if !declare || !next.room(size+len("    :\n")+len(name), maxPnpmNextText/2) {
					return true
				}
				if !opened {
					next.add("importers:")
					if opened = true; !next.end() {
						return false
					}
				}
				if !projectOpened {
					next.add("  ")
					next.quoted(path)
					next.add(":")
					if projectOpened = true; !next.end() {
						return false
					}
				}
				if !groupOpened {
					next.add("    ", name, ":")
					if groupOpened = true; !next.end() {
						return false
					}
				}
				next.add("      ")
				next.quoted(unquoted(alias))
				next.add(":")
				if !next.end() {
					return false
				}
				next.add("        version: ")
				next.quoted(reference)
				return next.end()
			})
			return ok
		})
		return ok
	})
	return ok
}

// declare returns the reference of a declaration, and whether it is to be written: one that no
// project before it made, within the declarations' cap. ok is false for one that names no package.
func (next *pnpmNext) declare(alias, specifier, version []byte, group int, root bool) (reference []byte,
	first, ok bool) {
	// A name longer than a package's is not modeled, as in the other layouts.
	if len(alias) > maxNameLen {
		return nil, false, false
	}
	reference, key, ok := next.resolve(alias, specifier, version)
	if !ok {
		// A package past the record cap is not one of keys, or of the injected ones.
		return nil, false, next.partial
	}
	hash := next.declaration(key, group, root)
	if next.declared[hash] {
		return nil, false, true
	}
	if len(next.declared) >= maxPnpmNextDeclared {
		next.truncated = true
		return nil, false, true
	}
	next.declared[hash] = true
	return reference, true, true
}

// declaration returns the hash of a declaration of the package whose key has the hash key.
func (next *pnpmNext) declaration(key uint64, group int, root bool) uint64 {
	var parts [10]byte
	binary.LittleEndian.PutUint64(parts[:], key)
	parts[8] = byte(group)
	if root {
		parts[9] = 1
	}
	return next.hash(parts[:])
}

// link keeps the path of the project that records name, or none when two do, which pnpm links
// neither of (one_to_one in next_format_linked.rs). It reports false past maxRecordsPerFile names.
func (next *pnpmNext) link(name, path []byte) bool {
	hash := next.hash(name)
	if _, taken := next.linked[hash]; taken {
		path = nil
	} else if len(next.linked) >= maxRecordsPerFile {
		return false
	}
	next.linked[hash] = next.span(path)
	return true
}

// named returns the hash of the package key a reference from alias names: the reference itself for
// one that starts with a package's name, and `alias@reference` otherwise (looks_like_alias and
// resolved_key in resolved_dependency.rs).
func (next *pnpmNext) named(alias, reference []byte) uint64 {
	at, colon := bytes.IndexByte(reference, '@'), bytes.IndexByte(reference, ':')
	if at == 0 || at > 0 && (colon < 0 || at < colon) {
		return next.hash(reference)
	}
	return next.hash(alias, pnpmNextAt, reference)
}

// dependency reads the specifier and the version a project's dependency records.
func (next *pnpmNext) dependency() (specifier, version []byte, ok bool) {
	scan := next.scan
	if scan.peek() == '"' {
		specifier, ok = next.string()
		return specifier, nil, ok
	}
	specified := false
	_, ok = scan.fields(pnpmNextDependencyFields, func(_ int, name string, at int) (ok bool) {
		switch name {
		case "specifier":
			specifier, ok = next.string()
			specified = true
		case "version":
			version, ok = next.string()
			ok = ok && (len(version) > 0 || scan.fail(at))
		case "with":
			ok = scan.peek() == '{' && scan.anyValue() || scan.fail(scan.index)
		default:
			ok = scan.literal("true")
		}
		return ok
	})
	return specifier, version, ok && specified
}

// maxPnpmNextReference bounds the version a specifier gives, which many dependencies can share, so
// writing each costs no more than its own text. A path pnpm resolves is at most this long.
const maxPnpmNextReference = 4096

// resolve returns the version pnpm records for a dependency in a 9.0 file, without its peer and
// patch groups, and the hash of the package key it names, 0 for a `link:`, and reports whether the
// file has that package. The version is valid until the next call.
func (next *pnpmNext) resolve(alias, specifier, version []byte) (reference []byte, key uint64, ok bool) {
	parts := [3][]byte{version}
	if len(version) == 0 {
		var found bool
		if parts, found = next.implied(alias, specifier); !found ||
			len(parts[0])+len(parts[1])+len(parts[2]) > maxPnpmNextReference {
			return nil, 0, false
		}
	}
	reference = parts[0]
	if len(parts[1]) > 0 {
		reference = next.join(parts[0], parts[1], parts[2])
	}
	if lead, scheme, rest := pnpmNextRuntime(reference); scheme != nil {
		reference = slices.Concat(lead, scheme, rest)
	}
	if bytes.HasPrefix(reference, []byte("link:")) {
		return reference, 0, true
	}
	key = next.named(alias, reference)
	return reference, key, next.keys[key]
}

// join returns the parts joined, in memory the next call uses again.
func (next *pnpmNext) join(parts ...[]byte) []byte {
	next.joined = next.joined[:0]
	for _, part := range parts {
		next.joined = append(next.joined, part...)
	}
	return next.joined
}

// implied returns the parts of the version a specifier gives, as implied_version.rs derives it: for
// `workspace:` the path of the injected package or the linked project of the name it has, for
// `catalog:` the catalog entry's, and otherwise the specifier without `npm:`.
func (next *pnpmNext) implied(alias, specifier []byte) (parts [3][]byte, found bool) {
	if target, found := bytes.CutPrefix(specifier, []byte("workspace:")); found {
		name, _, named := pnpmNextSplit(target)
		if !named {
			name = alias
		}
		hash := next.hash(name)
		injected, linked := next.text(next.injected[hash]), next.text(next.linked[hash])
		switch {
		case (len(injected) == 0) == (len(linked) == 0):
			return parts, false
		case len(linked) > 0:
			return [3][]byte{[]byte("link:"), linked}, true
		case !bytes.Equal(name, alias):
			return [3][]byte{name, []byte("@file:"), injected}, true
		}
		return [3][]byte{[]byte("file:"), injected}, true
	}
	if catalog, found := bytes.CutPrefix(specifier, []byte("catalog:")); found {
		if len(catalog) == 0 {
			catalog = []byte("default")
		}
		entry, found := next.catalogs[next.catalogKey(next.hash(catalog), alias)]
		if name := next.text(entry.name); len(name) > 0 {
			return [3][]byte{name, pnpmNextAt, next.text(entry.version)}, found
		}
		return [3][]byte{next.text(entry.version)}, found
	}
	return [3][]byte{bytes.TrimPrefix(specifier, pnpmNextNPM)}, true
}

// pnpmNextEntry is a package: its key around the scheme of its version, as pnpmNextRuntime splits
// it, its name, its resolution, and its integrity and version as written, with their quotes.
type pnpmNextEntry struct {
	lead, scheme, rest, name []byte
	resolution               pnpmNextResolution
	integrity, recorded      []byte
}

// eachPackage writes a section's key and gives visit each package, until it has written limit or
// is closed. It reports false when emit stopped.
func (next *pnpmNext) eachPackage(section string, limit int, visit func(entry pnpmNextEntry) bool) bool {
	next.scan.index = next.packages
	opened, done := false, false
	_, ok := next.scan.object(true, true, func(key []byte, at int) bool {
		if done = next.closed || next.entries >= limit; done {
			return false
		}
		entry, ok := next.readPackage(key, at)
		if !ok {
			return false
		}
		if !opened {
			opened = true
			next.add(section)
			if !next.end() {
				return false
			}
		}
		return visit(entry)
	})
	return ok || done
}

// checkPackage reads the entry of a package key, and keeps what the dependencies that name it are
// resolved with, unless the record cap is reached.
func (next *pnpmNext) checkPackage(key []byte, at int) bool {
	if pnpmNextGrouped(unquoted(key)) {
		return next.scan.fail(at)
	}
	entry, ok := next.readPackage(key, at)
	if !ok || next.partial {
		return ok
	}
	next.keys[next.hash(entry.lead, entry.scheme, entry.rest)] = true
	_, version, _ := pnpmNextSplit(unquoted(key))
	if directory, local := bytes.CutPrefix(version, pnpmNextFile); local {
		hash := next.hash(entry.name)
		if _, seen := next.injected[hash]; seen {
			directory = nil
		}
		next.injected[hash] = next.span(directory)
	}
	return true
}

var pnpmNextFile = []byte("file:")

// readPackage reads the entry of a package key.
func (next *pnpmNext) readPackage(key []byte, at int) (entry pnpmNextEntry, ok bool) {
	scan := next.scan
	name, version, found := pnpmNextSplit(unquoted(key))
	if !found {
		return entry, scan.fail(at)
	}
	entry.lead, entry.scheme, entry.rest = pnpmNextRuntime(unquoted(key))
	entry.name = name
	directory, local := bytes.CutPrefix(version, pnpmNextFile)
	resolved := false
	_, ok = scan.fields(pnpmNextPackageFields, func(_ int, field string, _ int) (ok bool) {
		switch field {
		case "resolution":
			entry.resolution, ok = next.resolution()
			resolved = true
		case "integrity":
			entry.integrity, ok = scan.text()
		case "version":
			entry.recorded, ok = scan.text()
		case "engines":
			ok = scan.textMap(false)
		case "cpu", "os", "unboundPeerDependencies":
			ok = scan.texts(false)
		case "libc":
			if scan.peek() == '"' {
				_, ok = scan.text()
				return ok
			}
			ok = scan.texts(false)
		case "hasBin", "prepare":
			ok = next.flag()
		case "bundledDependencies":
			if scan.peek() == '[' {
				return scan.texts(false)
			}
			ok = next.flag()
		case "id":
			_, ok = scan.text()
		case "optional":
			ok = scan.literal("true")
		case "revision":
			ok = scan.number()
		case "snapshots":
			_, ok = scan.array(func(int) bool { return scan.peek() == '{' && scan.anyValue() || scan.fail(scan.index) })
		default:
			ok = scan.peek() == '{' && scan.anyValue() || scan.fail(scan.index)
		}
		return ok
	})
	if !ok {
		return entry, false
	}
	if !resolved {
		// An entry with no resolution is a crate's or a registry package's, by its integrity, or
		// the directory its key names (join_implied in next_format_package_resolution.rs).
		switch crate := bytes.HasPrefix(version, []byte("crate:")); {
		case local == (entry.integrity != nil):
			return entry, scan.fail(at)
		case local:
			entry.resolution.add("type", []byte("directory"))
			entry.resolution.directory = directory
		case crate:
			entry.resolution.add("type", []byte("crate"))
		}
	} else if !entry.resolution.integrity.allows(entry.integrity) {
		return entry, scan.fail(at)
	}
	return entry, true
}

// pnpmNextGrouped reports whether a key ends with a group in parentheses, which a key in this format
// does not have.
func pnpmNextGrouped(key []byte) bool {
	return bytes.HasSuffix(key, []byte(")")) && len(pnpmWithoutSuffix(string(key))) != len(key)
}

// writePackage writes a package's entry in the 9.0 layout, or nothing when the entry and its
// snapshot are past the text's bound.
func (next *pnpmNext) writePackage(entry pnpmNextEntry) bool {
	resolution := &entry.resolution
	// The key is written here and in at most two snapshots.
	size := 3*(len(entry.lead)+len(entry.scheme)+len(entry.rest)) + len(entry.integrity) + len(entry.recorded) +
		len(resolution.directory) + pnpmNextEntrySize
	for _, field := range resolution.fields[:resolution.count] {
		size += len(field.name) + len(field.raw) + len(": , ")
	}
	if !next.room(size, maxPnpmNextText) {
		next.closed = true
		return true
	}
	next.entries++
	next.add("  ")
	next.quoted(entry.lead, entry.scheme, entry.rest)
	next.add(":")
	if !next.end() {
		return false
	}
	if resolution.variants {
		// The variants are checked where they are read, and parsePnpmLayout takes from them only
		// whether one records an integrity, so one stands for all.
		variants := pnpmNextVariants[:]
		if !resolution.recorded {
			variants = pnpmNextVariants[:len(pnpmNextVariants)-1]
		}
		for _, line := range variants {
			next.add(line)
			if !next.end() {
				return false
			}
		}
	} else {
		next.add("    resolution: {")
		separator := ""
		for _, field := range resolution.fields[:resolution.count] {
			next.add(separator, field.name, ": ")
			next.line = append(next.line, field.raw...)
			separator = ", "
		}
		if resolution.directory != nil {
			next.add(separator, "directory: ")
			next.quoted(resolution.directory)
			separator = ", "
		}
		if entry.integrity != nil {
			next.add(separator, "integrity: ")
			next.line = append(next.line, entry.integrity...)
		}
		next.add("}")
		if !next.end() {
			return false
		}
	}
	if entry.recorded == nil {
		return true
	}
	next.add("    version: ")
	next.line = append(next.line, entry.recorded...)
	return next.end()
}

// pnpmNextEntrySize is about what the lines of an entry and its snapshots have beside the strings of
// the document, its variants and a patch's hash included.
const pnpmNextEntrySize = 256

// pnpmNextVariants are the lines of a `variations` resolution of one variant, the last for one that
// records an integrity.
var pnpmNextVariants = [...]string{"    resolution:", "      type: variations", "      variants:",
	"        - targets:", "            - os: any", "          resolution:", "            type: binary",
	"            integrity: recorded"}

// writeSnapshot writes the snapshot of a package, with the hash of the patch pnpm restores for its
// name and version, an exact version's before a range's and that before one for every version
// (get_patch_info in crates/patching-config). The version is the recorded one, or the key's without
// the name of a registry or the scheme of a tool before it (name_version_from_package_key in
// crates/lockfile/src/patched_dep_paths.rs). Which versions a range takes is not decided here, so
// a package with one for a range and none for its version has two snapshots, one patched and one
// not, which leaves its patch unknown, as does a hash that is not one pnpm writes.
func (next *pnpmNext) writeSnapshot(entry pnpmNextEntry) bool {
	next.entries++
	_, version, _ := pnpmNextSplit(entry.rest)
	if entry.recorded != nil {
		version = unquoted(entry.recorded)
	} else if entry.scheme != nil {
		version = entry.rest
	} else if scheme, rest, found := bytes.Cut(version, []byte(":")); found && versionRe.Match(rest) &&
		pnpmRegistryNameRe.Match(scheme) && !pnpmSourceProtocols[string(scheme)] {
		version = rest
	}
	exact := next.hash(entry.name, pnpmNextAt, version)
	patches := next.patches[next.hash(entry.name)]
	span, found := next.exact[exact]
	unknown := false
	if !found {
		span, unknown = patches.all, patches.ranged
	}
	hash := next.text(span)
	if (found || len(hash) > 0) && !pnpmNextHashRe.Match(hash) {
		unknown = true
	}
	if len(hash) == 0 || unknown {
		next.add("  ")
		next.quoted(entry.lead, entry.scheme, entry.rest)
		next.add(": {}")
		if !next.end() {
			return false
		}
	}
	if unknown {
		hash = []byte("unknown")
	}
	if len(hash) == 0 {
		return true
	}
	next.add("  ")
	next.quoted(entry.lead, entry.scheme, entry.rest, []byte("(patch_hash="), hash, []byte(")"))
	next.add(": {}")
	return next.end()
}

// pnpmNextHashRe matches a patch's hash, a SHA-256 digest in hex or, from earlier releases, a
// shorter one in base32.
var pnpmNextHashRe = regexp.MustCompile(`^[0-9a-z]{1,128}$`)

// pnpmNextResolution is a resolution as it is written in the 9.0 layout: its fields for a flow
// mapping, each value as written with its quotes, apart from the path of a directory its key names,
// which has none, or that it has variants and whether one records an integrity. integrity says
// whether the entry or the variant it is in records one beside it.
type pnpmNextResolution struct {
	fields             [len(pnpmNextResolutionFields)]pnpmNextField
	count              int
	directory          []byte
	variants, recorded bool
	integrity          pnpmNextIntegrity
}

type pnpmNextField struct {
	name string
	raw  []byte
}

func (resolution *pnpmNextResolution) add(name string, raw []byte) {
	resolution.fields[resolution.count] = pnpmNextField{name, raw}
	resolution.count++
}

type pnpmNextIntegrity int

const (
	pnpmNextOptional pnpmNextIntegrity = iota
	pnpmNextRequired
	pnpmNextRefusedBeside
)

// pnpmNextResolutions are the fields of each type of resolution pnpm has, true for one it always
// writes, with a tarball's under the empty type (resolution.rs and
// next_format_package_resolution.rs). A type that is not here is a custom resolver's, whose fields
// are its own.
var pnpmNextResolutions = map[string]map[string]bool{
	"":           {"tarball": true, "gitHosted": false, "path": false},
	"directory":  {"type": true, "directory": true},
	"git":        {"type": true, "repo": true, "commit": true, "path": false},
	"binary":     {"type": true, "url": true, "bin": true, "archive": true, "prefix": false},
	"variations": {"type": true, "variants": true},
	"crate":      {"type": true},
}

// pnpmNextResolutionFields are the fields of the types in pnpmNextResolutions and the integrity a
// custom resolver's can have.
var pnpmNextResolutionFields = [...]string{"tarball", "gitHosted", "path", "type", "directory", "repo",
	"commit", "url", "bin", "archive", "prefix", "variants", "integrity"}

// allows reports whether an entry or a variant can have integrity, or none, beside its resolution.
func (integrity pnpmNextIntegrity) allows(raw []byte) bool {
	return integrity == pnpmNextOptional || (integrity == pnpmNextRequired) == (raw != nil)
}

// resolution reads the resolution of an entry or a variant.
func (next *pnpmNext) resolution() (pnpmNextResolution, bool) {
	scan := next.scan
	var resolution pnpmNextResolution
	// written marks the pnpmNextResolutionFields the resolution has, and other a field that is none.
	var written [len(pnpmNextResolutionFields)]bool
	start, other := scan.index, false
	// typed is where the first field pnpmKeepField would mark starts, or -1.
	typed := -1
	var kind []byte
	_, ok := scan.object(true, true, func(key []byte, at int) bool {
		field := ""
		for place, name := range pnpmNextResolutionFields {
			if string(unquoted(key)) != name {
				continue
			}
			// object checks no key for repeats after the first maxRecordsPerFile.
			if written[place] {
				return scan.fail(at)
			}
			field, written[place] = name, true
		}
		other = other || field == ""
		if field == "variants" && scan.peek() == '[' {
			var ok bool
			resolution.variants = true
			resolution.recorded, ok = next.variants()
			return ok
		}
		if !pnpmResolutionKeys[field] {
			return scan.anyValue()
		}
		if first := scan.peek(); field != "type" && first != '"' {
			if typed < 0 {
				typed = scan.index
			}
			if field == "integrity" && first != 'n' {
				// Any value outside the integrity grammar gives the row of a record that is dropped.
				resolution.add(field, []byte("false"))
			}
			return scan.anyValue()
		}
		raw, ok := scan.text()
		if field == "type" && ok {
			kind = unquoted(raw)
		}
		resolution.add(field, raw)
		return ok
	})
	if !ok {
		return resolution, false
	}
	fields, known := pnpmNextResolutions[string(kind)]
	if known && typed >= 0 {
		return resolution, scan.fail(typed)
	}
	for place, name := range pnpmNextResolutionFields {
		if always, has := fields[name]; known && !has && written[place] || always && !written[place] {
			return resolution, scan.fail(start)
		}
	}
	if known && other {
		return resolution, scan.fail(start)
	}
	switch string(kind) {
	case "":
	case "binary", "crate":
		resolution.integrity = pnpmNextRequired
	case "variations":
		if resolution.integrity = pnpmNextRefusedBeside; !resolution.variants {
			return resolution, scan.fail(start)
		}
	default:
		// A `variants` of a custom resolver is not a runtime's.
		resolution.integrity, resolution.variants = pnpmNextRefusedBeside, false
	}
	return resolution, true
}

// variants reads the downloads of a `variations` resolution, one for each platform, and reports
// whether one records an integrity.
func (next *pnpmNext) variants() (recorded, ok bool) {
	scan := next.scan
	count, ok := scan.array(func(int) bool {
		var resolution pnpmNextResolution
		var integrity []byte
		targeted := false
		start := scan.index
		members, ok := scan.fields(pnpmNextVariantFields, func(_ int, field string, _ int) (ok bool) {
			switch field {
			case "integrity":
				integrity, ok = scan.text()
			case "resolution":
				resolution, ok = next.resolution()
			default:
				targeted, ok = next.targets()
			}
			return ok
		})
		if !ok {
			return false
		}
		if integrity != nil {
			members--
		}
		if members != 2 || resolution.variants || resolution.count == 0 && integrity == nil || !targeted ||
			!resolution.integrity.allows(integrity) {
			return scan.fail(start)
		}
		recorded = recorded || len(integrity) > len(`""`)
		for _, field := range resolution.fields[:resolution.count] {
			recorded = recorded || field.name == "integrity" && len(field.raw) > len(`""`)
		}
		return true
	})
	return recorded, ok && (count > 0 || scan.fail(scan.index))
}

// targets reads the platforms of a variant, and reports whether one names a part of a platform.
func (next *pnpmNext) targets() (targeted, ok bool) {
	scan := next.scan
	_, ok = scan.array(func(int) bool {
		members, ok := scan.fields(pnpmNextTargetFields, func(int, string, int) bool {
			_, ok := scan.text()
			return ok
		})
		targeted = targeted || members > 0
		return ok
	})
	return targeted, ok
}
