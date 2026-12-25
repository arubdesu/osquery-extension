package js_packages

import (
	"bytes"
	"encoding/json"
	"regexp"
	"slices"
	"strings"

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

// parsePnpmNext reads a pnpm-lock.yaml whose lockfile document, in the format of pnpmNextVersion,
// starts at start. pnpm reads that format by restoring the 9.0 one from it (next_format_read.rs in
// crates/lockfile at v13.0.0-alpha.0), and so does this: pnpmNext checks that the document has
// only the forms pnpm writes and writes what a row needs of it in the 9.0 layout, and
// parsePnpmLayout reads that after the setup document, with one set of caps for both. pnpm refuses
// a document that is not JSON once the comma after each last entry is removed (json_document.rs).
func parsePnpmNext(data []byte, start int) parseResult {
	document := data[start:]
	_, emptyElement := jsoncForms(document)
	stripped, terminated := devclients.StripJSONC(document)
	if emptyElement || !terminated {
		return parseResult{Malformed: true}
	}
	if result, refused := refusedJSON(stripped); refused {
		if result.ErrorLine > 0 {
			result.ErrorLine += lineAt(data, int64(start)) - 1
		}
		return result
	}
	next := pnpmNext{scan: newFormScan(document, false), projects: -1, limit: 2*len(document) + 1<<20,
		keys: make(map[string]bool), injected: make(map[string]string), linked: make(map[string]string),
		catalogs: make(map[string]string), patches: make(map[string]*pnpmNextPatches),
		declared: make(map[pnpmNextDeclared]bool)}
	next.scan.pnpm = true
	if at := next.read(); at >= 0 {
		return parseResult{FormUnmodeled: true, ErrorLine: lineAt(data, int64(start+at))}
	}
	text := slices.Concat(data[:start], []byte("lockfileVersion: '"+pnpmNextVersion+"'\n"),
		next.importers.Bytes(), next.packages.Bytes(), next.snapshots.Bytes())
	result := parsePnpmLayout(text, true)
	if next.truncated && !result.FormUnmodeled && !result.Malformed && !result.Unsupported {
		result.Truncated, result.RecordCapReached = true, true
	}
	// A line past the setup document is not one of the file's.
	if result.ErrorLine >= lineAt(data, int64(start)) {
		result.ErrorLine = 0
	}
	return result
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
type pnpmNext struct {
	scan *formScan
	// projects is the offset of the value of `projects`, or -1.
	projects int
	// keys are the package keys, at most maxRecordsPerFile, past which partial is set. Past the
	// same number no package is written, as parsePnpmLayout keeps none.
	keys    map[string]bool
	partial bool
	entries int
	// injected is the path of the one `name@file:<path>` key of each package name, and linked the
	// path of the one project that records each name, empty for a name two have.
	injected, linked map[string]string
	// catalogs are the references catalog entries give, by catalog and name, and patches the
	// patched packages by name.
	catalogs map[string]string
	patches  map[string]*pnpmNextPatches
	// declared are the declarations read for writing, so one that many projects have is resolved and
	// written once.
	declared map[pnpmNextDeclared]bool
	// truncated is set when a declaration past maxPnpmNextDeclared is not written.
	truncated bool
	// importers, packages and snapshots are the sections written, at most limit bytes in all,
	// which a file reaches only when many dependencies share one long version.
	importers, packages, snapshots bytes.Buffer
	limit                          int
}

// pnpmNextDeclared is a declaration: its alias, its specifier and any version as written, which give
// the package it names whichever project makes it, the group it is in, and whether the root project
// makes it.
type pnpmNextDeclared struct {
	alias, specifier, version, group string
	root                             bool
}

// maxPnpmNextDeclared is how many declarations are written, past which the result is truncated.
const maxPnpmNextDeclared = maxRecordsPerFile

// pnpmNextPatches are the patches of one package name: the hash for each exact version, the hash
// for every version, and whether one is for a range.
type pnpmNextPatches struct {
	exact  map[string]string
	all    string
	bare   bool
	ranged bool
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

// read returns the offset of the first form pnpm does not write, or -1. The projects are read
// twice, for the names they record and, once every package is read, for their dependencies.
func (next *pnpmNext) read() int {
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
			return next.readPackages()
		}
		return scan.textMap(false)
	})
	if ok && scan.peek() != 0 {
		scan.fail(scan.index)
	}
	if scan.at < 0 && next.projects >= 0 {
		scan.index = next.projects
		next.readProjects(true)
	}
	return scan.at
}

// string reads a string and decodes it.
func (next *pnpmNext) string() (string, bool) {
	raw, ok := next.scan.text()
	if !ok {
		return "", false
	}
	return pnpmNextText(raw), true
}

// pnpmNextText decodes a string formScan.text returned.
func pnpmNextText(raw []byte) string {
	if bytes.IndexByte(raw, '\\') < 0 {
		return string(raw[1 : len(raw)-1])
	}
	var text string
	_ = json.Unmarshal(raw, &text)
	return text
}

// flag reads `true` or `false`.
func (next *pnpmNext) flag() bool { return next.scan.oneOf("true", "false") }

// write adds the parts to section, and reports false past limit.
func (next *pnpmNext) write(section *bytes.Buffer, parts ...string) bool {
	for _, part := range parts {
		if next.importers.Len()+next.packages.Len()+next.snapshots.Len()+len(part) > next.limit {
			return next.scan.fail(next.scan.index)
		}
		section.WriteString(part)
	}
	return true
}

// pnpmNextQuoted writes text as a double-quoted YAML scalar, which a JSON string is.
func pnpmNextQuoted(text string) string {
	if !strings.ContainsFunc(text, func(char rune) bool { return char < ' ' || char == '"' || char == '\\' }) {
		return `"` + text + `"`
	}
	quoted, _ := json.Marshal(text)
	return string(quoted)
}

// pnpmNextSplit returns the name and the rest of a `name@rest` text, split at the first `@` after a
// scope's (version_separator_index in crates/deps-path at v13.0.0-alpha.0), and reports whether it
// has both.
func pnpmNextSplit(text string) (name, rest string, found bool) {
	if text == "" {
		return "", "", false
	}
	at := strings.IndexByte(text[1:], '@')
	if at < 0 || at+2 == len(text) {
		return text, "", false
	}
	return text[:at+1], text[at+2:], true
}

// pnpmNextRuntime writes the `tool:` pnpm 12.30 spells a runtime's version with as `runtime:`, the
// spelling pnpm reads it as and writes in a 9.0 file (runtime_spelled in next_format_importer.rs at
// v12.30.1).
func pnpmNextRuntime(reference string) string {
	if version, found := strings.CutPrefix(reference, "tool:"); found {
		return "runtime:" + version
	}
	if name, version, found := pnpmNextSplit(reference); found && strings.HasPrefix(version, "tool:") {
		return name + "@runtime:" + strings.TrimPrefix(version, "tool:")
	}
	return reference
}

func (next *pnpmNext) settings() bool {
	scan := next.scan
	_, ok := scan.object(true, true, func(key []byte, _ int) bool {
		switch string(key) {
		case `"catalogs"`:
			_, ok := scan.object(true, true, func(catalog []byte, _ int) bool {
				_, ok := scan.object(true, true, func(name []byte, at int) bool {
					return next.catalogEntry(pnpmNextText(catalog)+"\x00"+pnpmNextText(name), at)
				})
				return ok
			})
			return ok
		case `"patchedDependencies"`:
			_, ok := scan.object(true, true, func(selector []byte, at int) bool {
				hash, ok := next.string()
				return ok && (next.patch(pnpmNextText(selector), hash) || scan.fail(at))
			})
			return ok
		}
		return scan.anyValue()
	})
	return ok
}

// catalogEntry reads a catalog's entry and keeps the reference a `catalog:` specifier gives: the
// version, after the name when the entry's specifier is an `npm:` alias (implied_version.rs). The
// entry's version is the one its specifier gives when it is a string.
func (next *pnpmNext) catalogEntry(key string, at int) bool {
	scan := next.scan
	var specifier, version string
	if scan.peek() == '"' {
		text, ok := next.string()
		if !ok {
			return false
		}
		specifier, version = text, text
		if target, alias := strings.CutPrefix(text, "npm:"); alias {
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
	if target, alias := strings.CutPrefix(specifier, "npm:"); alias {
		name, _, _ := pnpmNextSplit(target)
		version = name + "@" + version
	}
	if len(next.catalogs) >= maxRecordsPerFile {
		return scan.fail(at)
	}
	next.catalogs[key] = version
	return true
}

// patch keeps a patch's hash by the selector it is for: `name@version`, `name@range`, or `name`,
// which `name@*` is too and which wins over it (group_patched_dependencies in crates/patching-config
// at v13.0.0-alpha.0).
func (next *pnpmNext) patch(selector, hash string) bool {
	name, version, versioned := pnpmNextSplit(selector)
	patches := next.patches[name]
	if patches == nil {
		if len(next.patches) >= maxRecordsPerFile {
			return false
		}
		patches = &pnpmNextPatches{exact: make(map[string]string)}
		next.patches[name] = patches
	}
	switch {
	case !versioned:
		patches.all, patches.bare = hash, true
	case versionRe.MatchString(version):
		patches.exact[version] = hash
	case strings.TrimSpace(version) != "*":
		patches.ranged = true
	case !patches.bare:
		patches.all = hash
	}
	return true
}

// readProjects reads `projects`: the names they record, or, when write is set, their dependencies.
func (next *pnpmNext) readProjects(write bool) bool {
	scan := next.scan
	if write && !next.write(&next.importers, "\nimporters:\n") {
		return false
	}
	_, ok := scan.object(true, true, func(key []byte, _ int) bool {
		path := pnpmNextText(key)
		start, empty := next.importers.Len(), true
		if write && !next.write(&next.importers, "\n  ", pnpmNextQuoted(path), ":") {
			return false
		}
		_, ok := scan.fields(pnpmNextProjectFields, func(_ int, name string, _ int) bool {
			switch name {
			case "name":
				recorded, ok := next.string()
				if ok && !write {
					next.link(recorded, path)
				}
				return ok
			case "linkDirectory":
				return next.flag()
			case "publishDirectory":
				_, ok := scan.text()
				return ok
			}
			before := next.importers.Len()
			group := "\n    " + name + ":"
			_, ok := scan.object(true, true, func(alias []byte, at int) bool {
				declared, ok := next.dependency()
				if !ok {
					return scan.fail(at)
				}
				if !write {
					return true
				}
				declared.alias, declared.group, declared.root = pnpmNextText(alias), name, path == "."
				if next.declared[declared] {
					return true
				}
				reference, ok := next.resolve(declared)
				if !ok {
					return scan.fail(at)
				}
				if len(next.declared) >= maxPnpmNextDeclared {
					next.truncated = true
					return true
				}
				next.declared[declared] = true
				heading := ""
				if next.importers.Len() == before {
					heading = group
				}
				empty = false
				return next.write(&next.importers, heading, "\n      ", pnpmNextQuoted(declared.alias),
					":\n        version: ", pnpmNextQuoted(reference))
			})
			return ok
		})
		if !ok || !write {
			return ok
		}
		// A project that adds no declaration is left out.
		if empty {
			next.importers.Truncate(start)
			return true
		}
		return next.write(&next.importers, "\n")
	})
	if write && next.importers.Len() == len("\nimporters:\n") {
		next.importers.Reset()
	}
	return ok
}

// link keeps the path of the project that records name, or none when two do, which pnpm links
// neither of (one_to_one in next_format_linked.rs).
func (next *pnpmNext) link(name, path string) {
	if _, taken := next.linked[name]; taken {
		path = ""
	}
	next.linked[name] = path
}

// pnpmNextKey returns the package key a reference from alias names: the reference itself for one
// that starts with a package's name, and `alias@reference` otherwise (looks_like_alias and
// resolved_key in resolved_dependency.rs).
func pnpmNextKey(alias, reference string) string {
	at, colon := strings.IndexByte(reference, '@'), strings.IndexByte(reference, ':')
	if at == 0 || at > 0 && (colon < 0 || at < colon) {
		return reference
	}
	return alias + "@" + reference
}

// dependency reads the specifier and the version a project's dependency records.
func (next *pnpmNext) dependency() (declared pnpmNextDeclared, ok bool) {
	scan := next.scan
	if scan.peek() == '"' {
		declared.specifier, ok = next.string()
		return declared, ok
	}
	specified := false
	_, ok = scan.fields(pnpmNextDependencyFields, func(_ int, name string, at int) (ok bool) {
		switch name {
		case "specifier":
			declared.specifier, ok = next.string()
			specified = true
		case "version":
			declared.version, ok = next.string()
			ok = ok && (declared.version != "" || scan.fail(at))
		case "with":
			ok = scan.peek() == '{' && scan.anyValue() || scan.fail(scan.index)
		default:
			ok = scan.literal("true")
		}
		return ok
	})
	return declared, ok && specified
}

// maxPnpmNextReference bounds the version a specifier gives, which many dependencies can share, so
// writing each costs no more than its own text. A path pnpm resolves is at most this long.
const maxPnpmNextReference = 4096

// resolve returns the version pnpm records for a dependency in a 9.0 file, without its peer and
// patch groups, and reports whether it names a package of the file or is a `link:`.
func (next *pnpmNext) resolve(declared pnpmNextDeclared) (string, bool) {
	version := declared.version
	if version == "" {
		var found bool
		if version, found = next.implied(declared.alias, declared.specifier); !found || len(version) > maxPnpmNextReference {
			return "", false
		}
	}
	version = pnpmNextRuntime(version)
	return version, strings.HasPrefix(version, "link:") || next.partial || next.keys[pnpmNextKey(declared.alias, version)]
}

// implied returns the version a specifier gives, as implied_version.rs derives it: for `workspace:`
// the path of the injected package or the linked project of the name it has, for `catalog:` the
// catalog entry's, and otherwise the specifier without `npm:`.
func (next *pnpmNext) implied(alias, specifier string) (string, bool) {
	if target, found := strings.CutPrefix(specifier, "workspace:"); found {
		name, _, named := pnpmNextSplit(target)
		if !named {
			name = alias
		}
		injected, linked := next.injected[name], next.linked[name]
		switch {
		case (injected == "") == (linked == ""):
			return "", false
		case linked != "":
			return "link:" + linked, true
		case name != alias:
			return name + "@file:" + injected, true
		}
		return "file:" + injected, true
	}
	if catalog, found := strings.CutPrefix(specifier, "catalog:"); found {
		if catalog == "" {
			catalog = "default"
		}
		version, found := next.catalogs[catalog+"\x00"+alias]
		return version, found
	}
	return strings.TrimPrefix(specifier, "npm:"), true
}

func (next *pnpmNext) readPackages() bool {
	if !next.write(&next.packages, "\npackages:\n") || !next.write(&next.snapshots, "\nsnapshots:\n") {
		return false
	}
	count, ok := next.scan.object(true, true, func(key []byte, at int) bool {
		// A key with no `tool:` is written as the file has it.
		written := string(key)
		text := written[1 : len(written)-1]
		if strings.IndexByte(text, '\\') >= 0 {
			text = pnpmNextText(key)
		}
		if runtime := pnpmNextRuntime(text); runtime != text {
			written, text = pnpmNextQuoted(runtime), runtime
		}
		return next.readPackage(text, written, at)
	})
	if count == 0 {
		next.packages.Reset()
		next.snapshots.Reset()
	}
	return ok
}

// readPackage reads the entry of a package key, quoted in the 9.0 layout, and writes its resolution and version, and one
// snapshot, with the package's patch, in the 9.0 layout.
func (next *pnpmNext) readPackage(key, quoted string, at int) bool {
	scan := next.scan
	name, version, found := pnpmNextSplit(key)
	if !found || pnpmWithoutSuffix(key) != key {
		return scan.fail(at)
	}
	directory, local := strings.CutPrefix(version, "file:")
	if _, seen := next.injected[name]; local && seen {
		directory = ""
	}
	if local {
		next.injected[name] = directory
	}
	if len(next.keys) < maxRecordsPerFile {
		next.keys[key] = true
	} else {
		next.partial = true
	}
	var resolution pnpmNextResolution
	resolved := false
	var integrity, recorded []byte
	_, ok := scan.fields(pnpmNextPackageFields, func(_ int, field string, _ int) (ok bool) {
		switch field {
		case "resolution":
			resolution, ok = next.resolution()
			resolved = true
		case "integrity":
			integrity, ok = scan.text()
		case "version":
			recorded, ok = scan.text()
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
		return false
	}
	if !resolved {
		// An entry with no resolution is a crate's or a registry package's, by its integrity, or
		// the directory its key names (join_implied in next_format_package_resolution.rs).
		switch crate := strings.HasPrefix(version, "crate:"); {
		case local == (integrity != nil):
			return scan.fail(at)
		case local:
			resolution.fields = []string{`type: directory`, "directory: " + pnpmNextQuoted(version[len("file:"):])}
		case crate:
			resolution.fields = []string{`type: crate`}
		}
	} else if resolution.integrity == pnpmNextRequired && integrity == nil ||
		resolution.integrity == pnpmNextRefused && integrity != nil {
		return scan.fail(at)
	}
	if integrity != nil {
		resolution.fields = append(resolution.fields, "integrity: "+string(integrity))
	}
	if next.entries++; next.entries > maxRecordsPerFile+1 {
		return true
	}
	if !next.write(&next.packages, "\n  ", quoted, ":\n    resolution:") {
		return false
	}
	if resolution.variants == nil {
		ok = next.write(&next.packages, " {", strings.Join(resolution.fields, ", "), "}\n")
	} else {
		ok = next.write(&next.packages, "\n      type: variations\n      variants:\n") &&
			next.write(&next.packages, resolution.variants...)
	}
	if ok && recorded != nil {
		ok = next.write(&next.packages, "    version: ", string(recorded), "\n")
		version = pnpmNextText(recorded)
	}
	return ok && next.snapshot(name, version, key, quoted)
}

// snapshot writes the snapshot of a package key, with the hash of the patch pnpm restores for its
// name and version, an exact version's before a range's and that before one for every version
// (get_patch_info in crates/patching-config). Which versions a range takes is not decided here, so
// a package with one for a range and none for its version has two snapshots, one patched and one
// not, which leaves its patch unknown, as does a hash that is not one pnpm writes.
func (next *pnpmNext) snapshot(name, version, key, quoted string) bool {
	hash, unknown := "", false
	if patches := next.patches[name]; patches != nil {
		exact := false
		if hash, exact = patches.exact[version]; !exact {
			hash, unknown = patches.all, patches.ranged
		}
		if (exact || patches.all != "") && !pnpmNextHashRe.MatchString(hash) {
			unknown = true
		}
	}
	if (hash == "" || unknown) && !next.write(&next.snapshots, "\n  ", quoted, ": {}\n") {
		return false
	}
	if unknown {
		hash = "unknown"
	}
	return hash == "" ||
		next.write(&next.snapshots, "\n  ", pnpmNextQuoted(key+"(patch_hash="+hash+")"), ": {}\n")
}

// pnpmNextHashRe matches a patch's hash, a SHA-256 digest in hex or, from earlier releases, a
// shorter one in base32.
var pnpmNextHashRe = regexp.MustCompile(`^[0-9a-z]{1,128}$`)

// pnpmNextResolution is a resolution as it is written in the 9.0 layout: its fields for a flow
// mapping, or the lines of its variants, and whether the entry or the variant it is in records an
// integrity beside it.
type pnpmNextResolution struct {
	fields    []string
	variants  []string
	integrity pnpmNextIntegrity
}

type pnpmNextIntegrity int

const (
	pnpmNextOptional pnpmNextIntegrity = iota
	pnpmNextRequired
	pnpmNextRefused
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

// resolution reads the resolution of an entry or a variant.
func (next *pnpmNext) resolution() (pnpmNextResolution, bool) {
	scan := next.scan
	var resolution pnpmNextResolution
	start, kind := scan.index, ""
	written := make(map[string]bool)
	_, ok := scan.object(true, true, func(key []byte, _ int) bool {
		field := pnpmNextText(key)
		if len(written) <= len(pnpmResolutionKeys) {
			written[field] = true
		}
		if field == "variants" && scan.peek() == '[' {
			var ok bool
			resolution.variants, ok = next.variants()
			return ok
		}
		if !pnpmResolutionKeys[field] {
			return scan.anyValue()
		}
		raw, ok := scan.text()
		if field == "type" && ok {
			kind = pnpmNextText(raw)
		}
		resolution.fields = append(resolution.fields, field+": "+string(raw))
		return ok
	})
	if !ok {
		return resolution, false
	}
	fields, known := pnpmNextResolutions[kind]
	for field := range written {
		if _, has := fields[field]; known && !has {
			return resolution, scan.fail(start)
		}
	}
	for field, always := range fields {
		if always && !written[field] {
			return resolution, scan.fail(start)
		}
	}
	switch kind {
	case "":
	case "binary", "crate":
		resolution.integrity = pnpmNextRequired
	case "variations":
		if resolution.integrity = pnpmNextRefused; resolution.variants == nil {
			return resolution, scan.fail(start)
		}
	default:
		// A `variants` of a custom resolver is not a runtime's.
		resolution.integrity, resolution.variants = pnpmNextRefused, nil
	}
	return resolution, true
}

// variants reads the downloads of a `variations` resolution, one for each platform, and returns
// their lines in the 9.0 layout.
func (next *pnpmNext) variants() ([]string, bool) {
	scan := next.scan
	lines := []string{}
	count, ok := scan.array(func(int) bool {
		var resolution pnpmNextResolution
		var integrity []byte
		var targets []string
		start := scan.index
		members, ok := scan.fields(pnpmNextVariantFields, func(_ int, field string, _ int) (ok bool) {
			switch field {
			case "integrity":
				integrity, ok = scan.text()
			case "resolution":
				resolution, ok = next.resolution()
			default:
				targets, ok = next.targets()
			}
			return ok
		})
		if !ok {
			return false
		}
		if integrity != nil {
			members--
			resolution.fields = append(resolution.fields, "integrity: "+string(integrity))
		}
		if members != 2 || resolution.variants != nil || len(resolution.fields) == 0 || len(targets) == 0 ||
			resolution.integrity == pnpmNextRequired && integrity == nil ||
			resolution.integrity == pnpmNextRefused && integrity != nil {
			return scan.fail(start)
		}
		lines = append(lines, "        - resolution:\n")
		for _, field := range resolution.fields {
			lines = append(lines, "            ", field, "\n")
		}
		lines = append(append(lines, "          targets:\n"), targets...)
		return true
	})
	return lines, ok && (count > 0 || scan.fail(scan.index))
}

// targets reads the platforms of a variant, and returns their lines in the 9.0 layout.
func (next *pnpmNext) targets() ([]string, bool) {
	scan := next.scan
	var lines []string
	_, ok := scan.array(func(int) bool {
		lead := "            - "
		_, ok := scan.fields(pnpmNextTargetFields, func(_ int, field string, _ int) bool {
			raw, ok := scan.text()
			lines = append(lines, lead, field, ": ", string(raw), "\n")
			lead = "              "
			return ok
		})
		return ok
	})
	return lines, ok
}
