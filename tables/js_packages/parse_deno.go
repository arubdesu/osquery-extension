package js_packages

import (
	"bytes"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"unicode"
)

// Deno writes deno.lock as JSON, printed by serde_json, and names its format version in `version`,
// a string: "2" from Deno 1.28, "3" from 1.37, "4" from 2.0 and "5" from 2.3. Deno 2.9.10 writes
// version 5 and reads 2 to 5, and a file with no `version`, the first format, a map of module URLs
// to hashes (parse_content in libs/lockfile/lib.rs at v2.9.10, whose deno_lockfile crate is
// 0.64.0). The forms read here are the ones the writers emit: version 2 at deno_lockfile 0.15.0 and
// 0.16.2, 3 at 0.17.1 and 0.21.2, 4 at 0.23.1 and 5 at 0.28.0 and v2.9.10 (printer.rs from version
// 4, and the serde fields of lib.rs before it).
//
// The npm and the JSR packages are listed, each with its ecosystem. The modules `remote` records are
// URLs with no package name or version, and are passed over.

// maxDenoDepth is the deepest nesting serde_json reads: its recursion limit of 128 refuses the
// 128th level.
const maxDenoDepth = 127

// maxDenoReqLen bounds the package requirement matched against denoReqRe.
const maxDenoReqLen = 4096

// The grammars of what Deno writes in a lockfile. Each is narrower than what Deno's parsers read,
// so a value one matches is a value they read, and any other value is a form not modeled.
const (
	denoNumber    = `(?:0|[1-9][0-9]{0,15})`
	denoQualifier = `(?:-[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?(?:\+[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?`
	denoPartial   = `(?:\*|` + denoNumber + `)(?:\.(?:\*|` + denoNumber + `)(?:\.(?:\*|` + denoNumber + `)` +
		denoQualifier + `)?)?`
	denoSimple = `(?:\^|~|>=|<=|>|<|=)?` + denoPartial
	denoRange  = denoSimple + `(?: ` + denoSimple + `)*`
)

// The grammar of a version requirement as npm writes one, which Deno reads in `specifiers`
// (parse_npm_version_req in npm.rs, and common.rs, of deno_semver 0.10.2): `x` for any number, a
// `v` before a version, spaces after an operator, `~>`, a hyphen range, `,` or `&&` between
// comparators, and an empty range. Deno wrote each requirement there as the project has it until
// version 4 (the `specifiers` of lib.rs at deno_lockfile 0.21.2).
const (
	npmNumber    = `(?:[xX*]|[0-9]{1,19})`
	npmParts     = `[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*`
	npmPartial   = `v?` + npmNumber + `(?:\.` + npmNumber + `(?:\.` + npmNumber + `(?:` + npmParts + `)?(?:\+` + npmParts + `)?)?)?`
	npmOperator  = `(?:>=|<=|<|>|=)`
	npmSimple    = `(?:(?:` + npmOperator + ` +)?(?:~>|~|\^)=* *v? *|` + npmOperator + ` *)?` + npmPartial
	npmRange     = `(?:` + npmPartial + ` +- +` + npmPartial + `|` + npmSimple + `(?:(?: *(?:&&|,) *| +)` + npmSimple + `)*)?`
	npmRangeSet  = npmRange + `(?: *\|\| *` + npmRange + `)*`
	denoReqStart = `^((?:@[^@/\s]+/)?[^@/\s]+)(?:@(?:`
)

var (
	// denoReqRe is a package requirement after its scheme, a name and an optional version range set
	// or tag, as PackageReq prints one (package.rs, range.rs and npm.rs of deno_semver 0.10.2).
	denoReqRe = regexp.MustCompile(denoReqStart + denoRange + `(?: ?\|\| ?` + denoRange +
		`)*|[0-9A-Za-z._~-]+))?$`)
	// denoSpecifierRe is a package requirement after its scheme in `specifiers`.
	denoSpecifierRe = regexp.MustCompile(denoReqStart + npmRangeSet + `|[0-9A-Za-z._~-]+))?$`)
	// denoVersionRe is a version as Version prints one (lib.rs of deno_semver 0.10.2).
	denoVersionRe = regexp.MustCompile(`^` + denoNumber + `\.` + denoNumber + `\.` + denoNumber + denoQualifier + `$`)
	// denoSha1Re is the hexadecimal SHA-1 `shasum` Deno records for a package whose registry gives
	// no integrity (LegacySha1Hex in libs/npm/registry.rs at v2.9.10).
	denoSha1Re = regexp.MustCompile(`^[0-9a-f]{40}$`)
	// denoSha256Re is the hexadecimal SHA-256 Deno records for a JSR package, of the version's
	// `<version>_meta.json` and not of a tarball (set_pkg_manifest_checksum in
	// libs/resolver/lockfile.rs at v2.9.10).
	denoSha256Re = regexp.MustCompile(`^[0-9a-f]{64}$`)
)

// denoPackage is one entry of a deno.lock's `npm` or `jsr` section. required and peers are the raw
// arrays, or before version 4 an npm entry's raw object, of the dependencies it names, each a slice
// of the file. A JSR entry names requirements, and an npm one keys of the `npm` section.
type denoPackage struct {
	name, version      string
	integrity, tarball string
	scripts            bool
	required, peers    [][]byte
	at                 int
}

// denoTarget is what a requirement in `specifiers` resolves to: an npm key, or the name and version
// of a JSR package.
type denoTarget struct{ ecosystem, id string }

// denoLock is what one read of a deno.lock gathers.
type denoLock struct {
	scan    *formScan
	version string
	budget  recordBudget
	// packages are the npm entries, ids their keys and idsByName how many keys each name has. jsr
	// are the JSR entries.
	packages  []denoPackage
	jsr       []denoPackage
	ids       map[string]bool
	idsByName map[string]int
	// specifiers maps each requirement, with its scheme, to what it resolves to, and named has each
	// requirement's scheme and name.
	specifiers map[string]denoTarget
	named      map[string]bool
	// root and members are the requirements the project and its workspace members declare, and links
	// the `npm:<name>@<version>` of each directory the project links in place of a package, with the
	// version as Deno prints it.
	root, members, links map[string]bool
}

// parseDeno reads a deno.lock. A file Deno's JSON reader refuses is malformed, apart from one with
// git's conflict markers, which Deno reads by merging both sides (split_git_conflict_sides in
// lib.rs) and this table does not model. A file with no `version` that is a string is read as the
// first format, in which every value is a string, so any other value is one Deno refuses.
func parseDeno(data []byte) parseResult {
	if bytes.HasPrefix(data, []byte("<<<<<<<")) {
		return parseResult{FormUnmodeled: true, ErrorLine: 1}
	}
	if at := bytes.Index(data, []byte("\n<<<<<<<")); at >= 0 {
		return parseResult{FormUnmodeled: true, ErrorLine: lineAt(data, int64(at)+1)}
	}
	if jsonDeeperThan(data, maxDenoDepth) || !surrogatesPaired(data) {
		return parseResult{Malformed: true}
	}
	if result, refused := invalidJSON(data); refused {
		return result
	}
	var version []byte
	allText, escaped := true, false
	if !jsonRawMembers(data, func(key, value []byte) bool {
		allText = allText && value[0] == '"'
		if string(key) == `"version"` {
			version = value
		} else if bytes.IndexByte(key, '\\') >= 0 {
			// Deno decodes the key, and no writer escapes a letter.
			decoded, _ := jsonKey(key)
			escaped = escaped || decoded == "version"
		}
		return true
	}) {
		return parseResult{Malformed: true}
	}
	switch {
	case escaped:
		return parseResult{FormUnmodeled: true}
	case version == nil || version[0] != '"':
		return parseResult{Malformed: !allText}
	case bytes.IndexByte(version, '\\') >= 0:
		return parseResult{FormUnmodeled: true}
	case len(version) != 3 || version[1] < '2' || version[1] > '5':
		return parseResult{Unsupported: true}
	}
	lock := &denoLock{scan: newFormScan(data, false), version: string(version[1:2]), ids: map[string]bool{},
		idsByName: map[string]int{}, specifiers: map[string]denoTarget{}, named: map[string]bool{},
		root: map[string]bool{}, members: map[string]bool{}, links: map[string]bool{}}
	if !lock.top() || !lock.resolved() {
		return parseResult{FormUnmodeled: true, ErrorLine: lineAt(data, int64(lock.scan.at))}
	}
	return lock.list()
}

// fields reads an object whose keys are those of readers, each at most once, and each value with
// its reader. The order of the keys is not checked, as Deno's reader takes them in any order.
func (lock *denoLock) fields(readers map[string]func() bool) bool {
	_, ok := lock.scan.object(true, false, func(key []byte, at int) bool {
		read := readers[string(key[1:len(key)-1])]
		return read != nil && read() || lock.scan.fail(at)
	})
	return ok
}

// top reads the file's top level: the sections of its version. Version 3 has the package sections
// in `packages`, and version 2 has only npm's, in `npm`, under other names.
func (lock *denoLock) top() bool {
	scan := lock.scan
	urls := func() bool { return scan.textMap(false) }
	readers := map[string]func() bool{"version": func() bool { _, ok := scan.text(); return ok },
		"remote": urls, "redirects": urls}
	packages := readers
	switch lock.version {
	case "2":
		readers["npm"] = func() bool {
			return lock.fields(map[string]func() bool{"specifiers": lock.specifierMap, "packages": lock.npm})
		}
		return lock.fields(readers)
	case "3":
		packages = map[string]func() bool{}
		readers["packages"] = func() bool { return lock.fields(packages) }
	}
	packages["specifiers"], packages["jsr"], packages["npm"] = lock.specifierMap, lock.jsrPackages, lock.npm
	readers["workspace"] = lock.workspace
	return lock.fields(readers)
}

// plain reads a string with no escape, which no package name, version, requirement or digest has.
func (lock *denoLock) plain() (string, bool) {
	at := lock.scan.index
	raw, ok := lock.scan.text()
	if !ok || bytes.IndexByte(raw, '\\') >= 0 {
		return "", lock.scan.fail(at)
	}
	return string(raw[1 : len(raw)-1]), true
}

// requirement splits a requirement such as `npm:chalk@^5.0.0` and returns its scheme and name,
// `npm:chalk`, and its name, or false for one form, the grammar after the scheme, does not match.
func requirement(form *regexp.Regexp, text string) (schemeName, name string, ok bool) {
	scheme, rest, found := strings.Cut(text, ":")
	if !found || scheme != "npm" && scheme != "jsr" || len(text) > maxDenoReqLen {
		return "", "", false
	}
	match := form.FindStringSubmatch(rest)
	if match == nil {
		return "", "", false
	}
	return text[:len(scheme)+1+len(match[1])], match[1], true
}

// specifierMap reads the requirements the lockfile resolves, in the grammar npm has for them
// (from_str_loose in LockfileContent's from_json). The value is the version, with the peer suffix of an npm key, from version 4, that after the scheme and the name in version 3, and
// after the name in version 2, whose keys have no scheme either.
func (lock *denoLock) specifierMap() bool {
	_, ok := lock.scan.object(true, true, func(raw []byte, at int) bool {
		if !lock.budget.name() {
			_, ok := lock.scan.text()
			return ok
		}
		key, prefix := string(raw[1:len(raw)-1]), ""
		if lock.version == "2" {
			key = "npm:" + key
		}
		schemeName, name, read := requirement(denoSpecifierRe, key)
		value, plain := lock.plain()
		if !read || !plain {
			return lock.scan.fail(at)
		}
		switch lock.version {
		case "2":
			prefix = name + "@"
		case "3":
			prefix = schemeName + "@"
		}
		resolved, found := strings.CutPrefix(value, prefix)
		if !found {
			return lock.scan.fail(at)
		}
		lock.named[schemeName] = true
		target := denoTarget{ecosystemNPM, name + "@" + resolved}
		if strings.HasPrefix(key, "jsr:") {
			if target.ecosystem = ecosystemJSR; !denoVersionRe.MatchString(resolved) {
				return lock.scan.fail(at)
			}
		}
		lock.specifiers[key] = target
		return true
	})
	return ok
}

// jsrPackages reads the JSR packages, keyed by name and version. Each has an integrity, which Deno
// requires (RawJsrPackageInfo in libs/lockfile/lib.rs at v2.9.10), except in version 3, where Deno
// 1.40 wrote none (JsrPackageInfo at deno_lockfile 0.18.0 and 0.18.2).
func (lock *denoLock) jsrPackages() bool {
	var found denoPackage
	var recorded bool
	readers := map[string]func() bool{
		"integrity": func() (ok bool) { found.integrity, ok = lock.plain(); recorded = true; return ok },
		"dependencies": func() bool {
			start := lock.scan.index
			if !lock.scan.texts(false) {
				return false
			}
			found.required = append(found.required, lock.scan.data[start:lock.scan.index])
			return true
		},
	}
	_, ok := lock.scan.object(true, true, func(raw []byte, at int) bool {
		found, recorded = denoPackage{at: at}, lock.version == "3"
		if !lock.budget.record() {
			return lock.fields(readers) && (recorded || lock.scan.fail(at))
		}
		var read bool
		found.name, found.version, read = splitDescriptor(string(raw[1 : len(raw)-1]))
		if !read || found.name == "" || !denoVersionRe.MatchString(found.version) {
			return lock.scan.fail(at)
		}
		if !lock.fields(readers) {
			return false
		}
		if !recorded {
			return lock.scan.fail(at)
		}
		lock.jsr = append(lock.jsr, found)
		return true
	})
	return ok
}

// npm reads the npm packages, keyed by name, version and the peer dependencies each resolved to.
func (lock *denoLock) npm() bool {
	var found denoPackage
	readers := lock.npmFields(&found)
	_, ok := lock.scan.object(true, true, func(raw []byte, at int) bool {
		found = denoPackage{at: at}
		if !lock.budget.record() {
			return lock.fields(readers)
		}
		key := string(raw[1 : len(raw)-1])
		var read bool
		if found.name, found.version, read = denoNPMKey(key); !read {
			return lock.scan.fail(at)
		}
		if !lock.fields(readers) {
			return false
		}
		lock.packages = append(lock.packages, found)
		lock.ids[key] = true
		lock.idsByName[found.name]++
		return true
	})
	return ok
}

// npmFields returns the readers of an npm entry's fields, which fill found. Before version 5 an entry
// has only its integrity and its dependencies, optional ones included.
func (lock *denoLock) npmFields(found *denoPackage) map[string]func() bool {
	scan := lock.scan
	keep := func(target *[][]byte, read func(bool) bool) func() bool {
		return func() bool {
			start := scan.index
			if !read(false) {
				return false
			}
			*target = append(*target, scan.data[start:scan.index])
			return true
		}
	}
	value := func(target *string) func() bool {
		return func() (ok bool) { *target, ok = lock.plain(); return ok }
	}
	set := func() bool { return scan.literal("true") }
	list := func() bool { return scan.texts(false) }
	readers := map[string]func() bool{"integrity": value(&found.integrity)}
	switch lock.version {
	case "2", "3":
		readers["dependencies"] = keep(&found.required, scan.textMap)
	case "4":
		readers["dependencies"] = keep(&found.required, scan.texts)
	default:
		readers["dependencies"] = keep(&found.required, scan.texts)
		readers["optionalDependencies"] = keep(&found.required, scan.texts)
		readers["optionalPeers"] = keep(&found.peers, scan.texts)
		readers["os"], readers["cpu"] = list, list
		readers["deprecated"], readers["bin"] = set, set
		readers["scripts"] = func() bool { found.scripts = true; return set() }
		// The location is checked as every other format's is, so it is read as written.
		readers["tarball"] = func() bool {
			raw, ok := scan.text()
			return ok && jsonString(raw, &found.tarball)
		}
	}
	return readers
}

// denoNPMKey splits an npm key, `name@version` with each peer dependency it resolved to after it as
// `_name@version`, one more underscore for each level a peer is nested (as_serialized_with_level in
// libs/npm/lib.rs at v2.9.10), and reports whether Deno reads it whole: a peer is at most one level
// deeper than the one before it (parse_peers_at_level).
func denoNPMKey(key string) (name, version string, ok bool) {
	level := 0
	for rest := key; ; {
		at := -1
		if rest != "" {
			at = strings.IndexByte(rest[1:], '@') + 1
		}
		if at < 1 {
			return "", "", false
		}
		peerName, tail := rest[:at], rest[at+1:]
		end := strings.IndexByte(tail, '_')
		if end < 0 {
			end = len(tail)
		}
		if !denoVersionRe.MatchString(tail[:end]) {
			return "", "", false
		}
		if name == "" {
			name, version = peerName, tail[:end]
		}
		if end == len(tail) {
			return name, version, true
		}
		rest = strings.TrimLeft(tail[end:], "_")
		next := len(tail) - end - len(rest)
		if next > level+1 {
			return "", "", false
		}
		level = next
	}
}

// workspace reads what the project, its workspace members and the directories it links declare.
// The writers of Deno 2.2.12, in version 4, and 2.3 name the linked directories `patches`, and later
// ones `links` (printer/v4.rs at deno_lockfile 0.26.1).
func (lock *denoLock) workspace() bool {
	scan := lock.scan
	readers := lock.declarations(lock.root, true)
	member := lock.declarations(lock.members, false)
	readers["members"] = func() bool {
		_, ok := scan.object(true, false, func([]byte, int) bool { return lock.fields(member) })
		return ok
	}
	if lock.version >= "4" {
		// What a linked directory declares is not the project's declaration.
		none := func() bool { return lock.requirements(nil) }
		linked := map[string]func() bool{"dependencies": none, "optionalDependencies": none,
			"peerDependencies": none, "peerDependenciesMeta": lock.anyValue}
		links := func() bool {
			_, ok := scan.object(true, true, func(key []byte, _ int) bool {
				if lock.budget.name() {
					if name, version, read := denoLink(key); read {
						lock.links["npm:"+name+"@"+version] = true
					}
				}
				return lock.fields(linked)
			})
			return ok
		}
		readers["links"], readers["patches"] = links, links
	}
	return lock.fields(readers)
}

// denoLink returns the name and the version, as Deno prints it, that a key of `links` or `patches`
// gives a linked npm package. The key is `npm:<name>@<version>` with both as the directory's
// package.json has them (libs/resolver/lockfile.rs at v2.9.10). A key without a version, or with
// one Deno can't read, is not a link to it: Deno warns that it ignores the directory and takes the
// package from the registry (pkg_json_to_version_info in libs/resolver/workspace.rs).
func denoLink(raw []byte) (name, version string, read bool) {
	key, _ := jsonKey(raw)
	key, found := strings.CutPrefix(key, "npm:")
	if !found || key == "" {
		return "", "", false
	}
	// The name's own `@`, a scope's, is its first character.
	at := strings.IndexByte(key[1:], '@') + 1
	if at == 0 {
		return "", "", false
	}
	version, read = denoVersion(key[at+1:])
	return key[:at], version, read
}

// denoVersion reads a version as parse_npm_version in npm.rs of deno_semver 0.10.2 does, with the
// combinators of monch 0.6.0, and returns it as Version in lib.rs prints it: white space around it, an
// `=` and a `v`, each with white space after it, three numbers of 64 bits with any leading zeros, a
// pre-release with or without its dash, and build metadata, where a dot may end either. The parts
// of a print are the version's fields, so two prints are equal when Version's derived equality
// holds. That compares the pre-release and the build as text, so 1.0.0+a is neither 1.0.0 nor
// 1.0.0+b, and 1.0.0-01 is not 1.0.0-1, although Version's order, which ranges use, takes no account
// of a build.
func denoVersion(text string) (printed string, read bool) {
	text = strings.TrimSpace(text)
	text = strings.TrimLeftFunc(strings.TrimPrefix(text, "="), unicode.IsSpace)
	text = strings.TrimLeftFunc(strings.TrimPrefix(text, "v"), unicode.IsSpace)
	var numbers [3]string
	for place := range numbers {
		if place > 0 {
			if text, read = strings.CutPrefix(text, "."); !read {
				return "", false
			}
		}
		rest := strings.TrimLeft(text, "0123456789")
		number, err := strconv.ParseUint(text[:len(text)-len(rest)], 10, 64)
		if err != nil {
			return "", false
		}
		numbers[place], text = strconv.FormatUint(number, 10), rest
	}
	printed = strings.Join(numbers[:], ".")
	if pre, rest := denoVersionParts(strings.TrimPrefix(text, "-")); pre != "" {
		printed, text = printed+"-"+pre, rest
	}
	if after, found := strings.CutPrefix(text, "+"); found {
		if build, rest := denoVersionParts(after); build != "" {
			printed, text = printed+"+"+build, rest
		}
	}
	return printed, text == ""
}

// denoVersionParts returns the identifiers text starts with, joined by dots, and what follows them
// and a dot after the last (parts in common.rs of deno_semver 0.10.2, and separated_fold in monch
// 0.6.0, which keeps a separator it read before a part it can't).
func denoVersionParts(text string) (parts, rest string) {
	rest = text
	for {
		after := strings.TrimLeft(rest, "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz-")
		if len(after) == len(rest) {
			return strings.TrimSuffix(text[:len(text)-len(rest)], "."), rest
		}
		var dot bool
		if rest, dot = strings.CutPrefix(after, "."); !dot {
			return text[:len(text)-len(rest)], rest
		}
	}
}

// declarations reads the requirements deno.json and package.json declare for one member, or for the
// project, whose package.json can have overrides too.
func (lock *denoLock) declarations(target map[string]bool, root bool) map[string]func() bool {
	read := func() bool { return lock.requirements(target) }
	manifest := map[string]func() bool{"dependencies": read}
	if root && lock.version == "5" {
		manifest["overrides"] = lock.anyValue
	}
	return map[string]func() bool{"dependencies": read, "packageJson": func() bool { return lock.fields(manifest) }}
}

// declaredForm is the grammar of a requirement in `workspace`. Version 3 has each as the manifest
// writes it, as in `specifiers` (pkg_json_deps and deno_json_deps in cli/args/lockfile.rs at
// v1.46.3, and WorkspaceMemberConfigContent in lib.rs at deno_lockfile 0.21.2), and versions 4 and 5
// as Deno prints it (SerializedJsrDepPackageReq in printer.rs from deno_lockfile 0.23.1). Version 2
// has no `workspace`.
func (lock *denoLock) declaredForm() *regexp.Regexp {
	if lock.version == "3" {
		return denoSpecifierRe
	}
	return denoReqRe
}

// requirements reads an array of requirements into target, unless it is nil.
func (lock *denoLock) requirements(target map[string]bool) bool {
	_, ok := lock.scan.array(func(int) bool {
		at := lock.scan.index
		if !lock.budget.name() {
			_, ok := lock.scan.text()
			return ok
		}
		text, plain := lock.plain()
		if _, _, read := requirement(lock.declaredForm(), text); !plain || !read {
			return lock.scan.fail(at)
		}
		if target != nil {
			target[text] = true
		}
		return true
	})
	return ok
}

// anyValue reads a value package.json has under `overrides` or `peerDependenciesMeta`, which name
// no package here. A number, which serde_json can refuse for its size and neither uses, is a form
// not modeled.
func (lock *denoLock) anyValue() bool {
	scan := lock.scan
	switch scan.peek() {
	case '{':
		_, ok := scan.object(true, false, func([]byte, int) bool { return lock.anyValue() })
		return ok
	case '[':
		_, ok := scan.array(func(int) bool { return lock.anyValue() })
		return ok
	case '"':
		_, ok := scan.text()
		return ok
	}
	return scan.oneOf("true", "false", "null")
}

// resolved reports whether every reference in the file names an entry of it, as Deno refuses the
// file when one does not: a dependency (handle_dep in lib.rs, and into_valid in
// libs/npm/resolution/snapshot.rs at v2.9.10), a specifier's npm key (into_valid) and a requirement
// a JSR package names (InvalidJsrDependency in lib.rs). A file with more records or names than are
// kept is not checked, and is reported as truncated.
func (lock *denoLock) resolved() bool {
	if lock.budget.recordsSpent || lock.budget.namesSpent {
		return true
	}
	for _, target := range lock.specifiers {
		if target.ecosystem == ecosystemNPM && !lock.ids[target.id] {
			return lock.scan.fail(0)
		}
	}
	for _, found := range lock.jsr {
		for _, raw := range found.required {
			known := true
			jsonElements(raw, func(element []byte) bool {
				text := element[1 : len(element)-1]
				_, exact := lock.specifiers[string(text)]
				known = exact || lock.named[string(text)]
				return known
			})
			if !known {
				return lock.scan.fail(lock.offset(raw))
			}
		}
	}
	for _, found := range lock.packages {
		known := true
		for _, raw := range found.required {
			if raw[0] == '{' {
				jsonRawMembers(raw, func(_, value []byte) bool {
					known = lock.ids[string(value[1:len(value)-1])]
					return known
				})
			} else {
				jsonElements(raw, func(element []byte) bool {
					id, bare := denoDependency(element[1 : len(element)-1])
					known = !bare && lock.ids[string(id)] || bare && lock.idsByName[string(id)] == 1
					return known
				})
			}
			if !known {
				return lock.scan.fail(found.at)
			}
		}
		for _, raw := range found.peers {
			jsonElements(raw, func(element []byte) bool {
				// Only the name before the version is used, so what follows it is not looked up.
				id, bare := denoDependency(element[1 : len(element)-1])
				known = id != nil && (!bare || lock.idsByName[string(id)] > 0)
				return known
			})
			if !known {
				return lock.scan.fail(found.at)
			}
		}
	}
	return true
}

// offset returns where part, a slice of the file, starts in it.
func (lock *denoLock) offset(part []byte) int { return cap(lock.scan.data) - cap(part) }

// denoDependency returns the npm key a dependency names, `name@version` or `alias@npm:name@version`
// with its peers, or the name alone, with bare set, when the file has one key of that name
// (handle_deps in printer.rs). It returns nil for an alias of no version.
func denoDependency(text []byte) (id []byte, bare bool) {
	if len(text) == 0 {
		return nil, false
	}
	at := bytes.IndexByte(text[1:], '@') + 1
	if at == 0 {
		return text, true
	}
	aliased, found := bytes.CutPrefix(text[at+1:], []byte("npm:"))
	switch {
	case !found:
		return text, false
	case len(aliased) < 2 || bytes.IndexByte(aliased[1:], '@') < 0:
		return nil, false
	}
	return aliased, false
}

// list turns the entries into candidates. Entries that differ only in the peer dependencies they
// resolved to are one package, as they are one tarball.
func (lock *denoLock) list() parseResult {
	gathered := newCollector(lock.version)
	relationships := lock.relationships()
	for _, found := range lock.packages {
		entry := candidate{name: found.name, version: found.version, resolved: found.tarball, kind: kindRemote,
			integrity: found.integrity, relationship: relationships(ecosystemNPM, found)}
		if denoSha1Re.MatchString(found.integrity) {
			entry.integrity, entry.checksumOnly = "", true
		}
		if found.scripts {
			entry.installScript = installScriptYes
		}
		// Deno takes a linked directory in place of the package only when the versions are equal, build
		// metadata included (link_package_nvs in snapshot_from_lockfile), and writes the package without a location.
		if lock.links["npm:"+found.name+"@"+found.version] {
			entry.kind, entry.resolved = kindLocal, ""
		}
		gathered.add(entry)
	}
	for _, found := range append(lock.jsr, lock.jsrWithoutEntry()...) {
		entry := candidate{name: found.name, version: found.version, ecosystem: ecosystemJSR, kind: kindRemote,
			integrity: found.integrity, relationship: relationships(ecosystemJSR, found)}
		if denoSha256Re.MatchString(found.integrity) {
			entry.integrity, entry.checksumOnly = "", true
		}
		gathered.add(entry)
	}
	result := gathered.finish()
	lock.budget.mark(&result)
	return result
}

// jsrWithoutEntry returns, in order, the JSR packages `specifiers` pins that have no entry in `jsr`.
// Deno takes the version from `specifiers` alone (fill_from_lockfile in deno_graph 0.111.1). A file
// with more records than are kept has none, as its entry can be one of those not kept.
func (lock *denoLock) jsrWithoutEntry() []denoPackage {
	if lock.budget.recordsSpent {
		return nil
	}
	listed := make(map[string]bool, len(lock.jsr))
	for _, found := range lock.jsr {
		listed[found.name+"@"+found.version] = true
	}
	var missing []denoPackage
	for _, target := range lock.specifiers {
		if target.ecosystem == ecosystemJSR && !listed[target.id] {
			listed[target.id] = true
			name, version, _ := splitDescriptor(target.id)
			missing = append(missing, denoPackage{name: name, version: version})
		}
	}
	sort.Slice(missing, func(left, right int) bool {
		if missing[left].name != missing[right].name {
			return missing[left].name < missing[right].name
		}
		return missing[left].version < missing[right].version
	})
	return missing
}

// relationships returns the function that gives a package's relationship. A package a requirement
// of the project resolves to is direct_root, and one only a member's does direct_workspace. Any
// other requirement is one a module imports in place or a JSR package has. `specifiers` has it once
// for both, and no record names the modules, so a requirement in a JSR package's `dependencies` can
// be a module's too, and its package has no relationship. Neither has a package whose name is
// declared with a requirement the file does not resolve. An npm package no requirement resolves to
// is there for another package: indirect. A JSR one is not, as JSR packages name requirements only:
// Deno writes it for a module imported by its https://jsr.io URL (loaded_package_via_https_url in
// deno_graph 0.111.1).
func (lock *denoLock) relationships() func(ecosystem string, found denoPackage) string {
	const undecided = "undecided"
	rank := map[string]int{"": 0, undecided: 1, relationshipDirectWorkspace: 2, relationshipDirectRoot: 3}
	byPackage := make(map[denoTarget]string, len(lock.specifiers))
	unresolved := make(map[string]bool)
	for text, target := range lock.specifiers {
		found, key := undecided, target
		if target.ecosystem == ecosystemNPM {
			name, version, _ := denoNPMKey(target.id)
			key.id = name + "@" + version
		}
		switch {
		case lock.root[text]:
			found = relationshipDirectRoot
		case lock.members[text]:
			found = relationshipDirectWorkspace
		}
		if rank[found] > rank[byPackage[key]] {
			byPackage[key] = found
		}
	}
	for _, declared := range []map[string]bool{lock.root, lock.members} {
		for text := range declared {
			if _, found := lock.specifiers[text]; !found && strings.HasPrefix(text, "npm:") {
				_, name, _ := requirement(lock.declaredForm(), text)
				unresolved[name] = true
			}
		}
	}
	return func(ecosystem string, found denoPackage) string {
		switch relationship := byPackage[denoTarget{ecosystem, found.name + "@" + found.version}]; {
		case relationship != "" && relationship != undecided:
			return relationship
		case relationship == undecided, ecosystem == ecosystemJSR, unresolved[found.name], lock.budget.namesSpent:
			return ""
		}
		return relationshipIndirect
	}
}
