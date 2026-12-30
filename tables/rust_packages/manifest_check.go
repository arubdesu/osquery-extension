package rust_packages

import (
	"regexp"
	"slices"
	"strconv"
	"strings"
)

// A manifest establishes relationships only when it is in a small subset this table checks
// strictly: the tables, keys and value forms below, each checked against Cargo 0.101.0's source.
// Anything outside the subset is manifestUnresolved, whether or not Cargo reads it, so no rule of
// Cargo's that this table does not port can make a reported relationship wrong. A value of a type
// serde refuses on a key in the subset, and an ASCII package or dependency name outside Cargo's
// grammar, is manifestMalformed, as Cargo refuses the manifest. The types are those of
// TomlManifest, TomlPackage, TomlWorkspace and TomlDetailedDependency in
// crates/cargo-util-schemas/src/manifest/mod.rs, and the later checks those of
// src/workspace/parser/mod.rs, src/workspace/parser/targets.rs and build_feature_map in
// src/workspace/summary.rs.

// valueCheck returns the verdict for one value.
type valueCheck func(value any) manifestVerdict

var (
	// packageNameRe is the ASCII part of validate_package_name's grammar: a letter or `_`, then
	// letters, digits, `_` and `-`.
	packageNameRe = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_-]*$`)
	// featureNameRe is the ASCII part of validate_feature_name's grammar.
	featureNameRe = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9_+.-]*$`)
	// rustVersionRe is a rust-version RustVersion reads: one to three numbers, no pre-release.
	rustVersionRe = regexp.MustCompile(`^(0|[1-9][0-9]{0,8})(\.(0|[1-9][0-9]{0,8})){0,2}$`)
	// comparatorRe is one comparator of a version requirement in the form the semver crate reads:
	// an operator and a full or partial version, or a version ending in `.*` with no operator. A
	// numeric pre-release identifier has no leading zero. A full version may end in build
	// metadata, which the semver crate checks and drops (parse.rs comparator) and Cargo only warns
	// about. A bare `*` is read only on its own.
	comparatorRe = regexp.MustCompile(`^(?:(?:=|>=?|<=?|~|\^)? *` + number + `(?:\.` + number +
		`(?:\.` + number + `(?:-` + prereleaseIdentifier + `(?:\.` + prereleaseIdentifier + `)*)?` +
		`(?:\+` + buildIdentifier + `(?:\.` + buildIdentifier + `)*)?)?)?` +
		`|` + number + `\.\*|` + number + `\.` + number + `\.\*)$`)
	// targetNameRe and libNameRe are the target names this table takes.
	targetNameRe = regexp.MustCompile(`^[A-Za-z0-9_-]+$`)
	libNameRe    = regexp.MustCompile(`^[A-Za-z0-9_]+$`)
)

// number is a version number, prereleaseIdentifier a pre-release identifier: a number of any length
// with no leading zero, or digits, letters and `-` with at least one letter or `-`, and buildIdentifier a
// build metadata identifier: digits, letters and `-`, leading zeros allowed.
const (
	number               = `(0|[1-9][0-9]{0,8})`
	prereleaseIdentifier = `(?:0|[1-9][0-9]*|[0-9]*[A-Za-z-][0-9A-Za-z-]*)`
	buildIdentifier      = `[0-9A-Za-z-]+`
)

// checkName returns the verdict for a package name or dependency key. A name with `:`, which the
// unstable open-namespaces feature reads, and a non-ASCII name are not checked here.
func checkName(name string) manifestVerdict {
	switch {
	case packageNameRe.MatchString(name):
		return manifestRead
	case isASCII(name) && !strings.Contains(name, ":"):
		return manifestMalformed
	}
	return manifestUnresolved
}

// isASCII reports whether text is ASCII.
func isASCII(text string) bool {
	for index := range len(text) {
		if text[index] >= 0x80 {
			return false
		}
	}
	return true
}

// maxComparators is the most comparators this table takes in one version requirement, well under
// the semver crate's limit of 32 (MAX_COMPARATORS).
const maxComparators = 16

// versionRequirement reports whether text is a version requirement the semver crate reads: a bare
// `*` on its own, or at most maxComparators comparators separated by commas, with spaces around
// them. The semver crate refuses a bare `*` beside another comparator
// (WildcardNotTheOnlyComparator).
func versionRequirement(text string) bool {
	if strings.Trim(text, " ") == "*" {
		return true
	}
	if strings.TrimSpace(text) == "" || strings.Count(text, ",") >= maxComparators {
		return false
	}
	for comparator := range strings.SplitSeq(text, ",") {
		if !comparatorRe.MatchString(strings.Trim(comparator, " ")) {
			return false
		}
	}
	return true
}

// gitURL reports whether a dependency's git URL is one this table takes: `https://`, a DNS host
// with an optional numeric port, and a path, with no user, query or fragment, in the URL
// allowlist.
func gitURL(text string) bool {
	scheme, _, ok := plainURL(text, false)
	return ok && scheme == "https" && !strings.Contains(text, "@")
}

// relativePath reports whether a path is plain relative segments separated by single `/`: no
// empty or `.` segment, so no leading or trailing separator, no backslash and no `:`, so no
// Windows drive or root-relative form, and `..` only when parents is set.
func relativePath(path string, parents bool) bool {
	if path == "" || strings.ContainsAny(path, `\:`) {
		return false
	}
	for segment := range strings.SplitSeq(path, "/") {
		if segment == "" || segment == "." || (segment == ".." && !parents) {
			return false
		}
	}
	return true
}

// Value checks for serde's types: a value of another type is manifestMalformed.
var (
	stringV  valueCheck = func(value any) manifestVerdict { return verdictOf(isString(value)) }
	boolV    valueCheck = func(value any) manifestVerdict { _, ok := value.(bool); return verdictOf(ok) }
	stringsV valueCheck = func(value any) manifestVerdict { _, ok := stringList(value); return verdictOf(ok) }
	// stringBoolV and stringsBoolV are StringOrBool and VecStringOrBool.
	stringBoolV valueCheck = func(value any) manifestVerdict {
		_, ok := value.(bool)
		return verdictOf(ok || isString(value))
	}
	stringsBoolV valueCheck = func(value any) manifestVerdict {
		_, isBool := value.(bool)
		_, isList := stringList(value)
		return verdictOf(isBool || isList)
	}
	editionV  = oneOf("2015", "2018", "2021", "2024")
	resolverV = oneOf("1", "2", "3")
	// rustVersionV is malformed for a value that is not a string, which RustVersion's
	// deserializer refuses (`{ workspace = true }` in [package] is read before it), and
	// unresolved for a string outside the grammar.
	rustVersionV valueCheck = func(value any) manifestVerdict {
		text, isString := value.(string)
		switch {
		case !isString:
			return manifestMalformed
		case rustVersionRe.MatchString(text):
			return manifestRead
		}
		return manifestUnresolved
	}
	// buildV is a build script: false, or a plain relative path, which has the file stem
	// validate_build_name requires. `build = true`, which Cargo's normalize_build reads as
	// build.rs, is outside the subset, and a list of strings is the unstable
	// multiple-build-scripts form, so both are unresolved. Any other type is one serde refuses.
	buildV valueCheck = func(value any) manifestVerdict {
		switch typed := value.(type) {
		case bool:
			if !typed {
				return manifestRead
			}
			return manifestUnresolved
		case string:
			if relativePath(typed, false) {
				return manifestRead
			}
			return manifestUnresolved
		}
		if _, isList := stringList(value); isList {
			return manifestUnresolved
		}
		return manifestMalformed
	}
)

// isString reports whether a value is a string.
func isString(value any) bool { _, ok := value.(string); return ok }

// verdictOf returns manifestRead for a value of the right type, and manifestMalformed otherwise.
func verdictOf(ok bool) manifestVerdict {
	if ok {
		return manifestRead
	}
	return manifestMalformed
}

// oneOf checks a string with one of the values this table takes: another string is unresolved.
func oneOf(values ...string) valueCheck {
	return func(value any) manifestVerdict {
		text, ok := value.(string)
		if !ok {
			return manifestMalformed
		}
		for _, allowed := range values {
			if text == allowed {
				return manifestRead
			}
		}
		return manifestUnresolved
	}
}

// packageFields are the [package] keys this table takes other than name, version, workspace and
// metadata, which readPackageTable reads, and their types. The `auto` target keys are not among
// them: with all of them false and no [lib] or [[bin]] Cargo finds no target and refuses the
// package, and which targets the others leave depends on the files. inheritableFields are the ones
// [workspace.package] may give a member with `{ workspace = true }`, version included.
var (
	packageFields = map[string]valueCheck{
		"edition": editionV, "rust-version": rustVersionV, "authors": stringsV, "keywords": stringsV,
		"categories": stringsV, "exclude": stringsV, "include": stringsV, "description": stringV,
		"homepage": stringV, "documentation": stringV, "license": stringV, "license-file": stringV,
		"repository": stringV, "readme": stringBoolV, "publish": stringsBoolV, "build": buildV,
		"resolver": resolverV,
	}
	inheritableFields = map[string]bool{
		"version": true, "edition": true, "rust-version": true, "authors": true, "keywords": true,
		"categories": true, "exclude": true, "include": true, "description": true, "homepage": true,
		"documentation": true, "license": true, "license-file": true, "repository": true,
		"readme": true, "publish": true,
	}
)

// editionMinimum is the minor Rust 1 version each edition needs, Edition::first_version.
var editionMinimum = map[string]int{"2018": 31, "2021": 56, "2024": 85}

// editionAllows reports whether a rust-version is one this table takes as compatible with an
// edition: Cargo refuses a rust-version below the edition's first version. A rust-version of one
// number, or another major version, is not checked here.
func editionAllows(edition, rustVersion string) bool {
	minimum, needs := editionMinimum[edition]
	if rustVersion == "" || !needs {
		return true
	}
	parts := strings.Split(rustVersion, ".")
	if len(parts) < 2 || parts[0] != "1" {
		return false
	}
	minor, err := strconv.Atoi(parts[1])
	return err == nil && minor >= minimum
}

// checkFeatures checks [features] as build_feature_map does, in the subset this table takes: each
// key in the ASCII feature name grammar and each value a list of strings, each a feature, an
// optional dependency's implicit feature, `dep:` and an optional dependency, or any dependency, a
// dev-dependency included, as build_feature_map's dep_map has every kind, `?` only for an optional
// one, then `/` and a feature name. Each optional
// dependency must be used. An optional dependency that no feature key names and no `dep:` names
// has an implicit feature in every edition, as build_feature_map adds it (Cargo 0.101.0
// `src/workspace/summary.rs` lines 232 to 241, with no edition check). A feature that lists itself,
// and anything else, a feature-metadata table included, are unresolved. Every value's type is
// checked first, so a value FeatureDefinition's deserializer refuses, one that is neither a list
// of strings nor a table, such as `a = "b"` or `a = [1]`, is malformed whatever its siblings are.
func checkFeatures(value any, deps []manifestDep) manifestVerdict {
	table, isTable := value.(map[string]any)
	if !isTable {
		return manifestMalformed
	}
	verdict := manifestRead
	for _, entry := range table {
		if _, isList := stringList(entry); isList {
			continue
		}
		if _, isMetadata := entry.(map[string]any); !isMetadata {
			return manifestMalformed
		}
		verdict = manifestUnresolved
	}
	if verdict != manifestRead {
		return verdict
	}
	type depInfo struct{ optional bool }
	byKey := map[string]depInfo{}
	for _, dep := range deps {
		info := byKey[dep.key]
		info.optional = info.optional || dep.optional
		byKey[dep.key] = info
	}
	lists := make(map[string][]string, len(table))
	explicit, used := map[string]bool{}, map[string]bool{}
	for name, entry := range table {
		list, isList := stringList(entry)
		if !featureNameRe.MatchString(name) || !isList {
			return manifestUnresolved
		}
		lists[name] = list
		for _, reference := range list {
			if dep, found := strings.CutPrefix(reference, "dep:"); found {
				explicit[dep] = true
			}
		}
	}
	// implicit reports whether an optional dependency has an implicit feature.
	implicit := func(name string) bool {
		_, isFeature := lists[name]
		return byKey[name].optional && !isFeature && !explicit[name]
	}
	for _, list := range lists {
		for _, reference := range list {
			if depPart, feature, isDepFeature := strings.Cut(reference, "/"); isDepFeature {
				name, weak := strings.CutSuffix(depPart, "?")
				info, isDep := byKey[name]
				if !isDep || (weak && !info.optional) || !featureNameRe.MatchString(feature) {
					return manifestUnresolved
				}
				used[name] = true
				continue
			}
			if dep, found := strings.CutPrefix(reference, "dep:"); found {
				if !byKey[dep].optional {
					return manifestUnresolved
				}
				used[dep] = true
				continue
			}
			if _, isFeature := lists[reference]; isFeature {
				continue
			}
			if !implicit(reference) {
				return manifestUnresolved
			}
		}
	}
	for name, info := range byKey {
		if info.optional && !used[name] && !implicit(name) {
			return manifestUnresolved
		}
	}
	if featureOnItself(lists) {
		return manifestUnresolved
	}
	return manifestRead
}

// featureOnItself reports whether a feature lists its own name, `a = ["a"]`, which Cargo refuses
// when it resolves the features (`RequirementError::Cycle` in `require_feature`). Cargo stops at a
// feature it has already enabled, so features that reach each other through others, and a
// dependency feature such as `serde/std` in a feature named `serde`, are not refused.
func featureOnItself(lists map[string][]string) bool {
	for name, list := range lists {
		if slices.Contains(list, name) {
			return true
		}
	}
	return false
}

// checkProfiles checks [profile]: the built-in profiles, each with the settings this table takes
// as Cargo validates them. A setting of a type TomlProfile's deserializer refuses, such as
// `codegen-units = "8"`, `lto = 1`, `strip = []`, `debug = 3` or `opt-level = false`, is
// malformed, and a value of the type outside the ones this table takes is not resolved. A custom
// profile, `inherits`, a package or build-override profile and any other key are not resolved,
// and a custom profile's settings are checked the same way, so a refused type there is malformed.
func checkProfiles(value any) manifestVerdict {
	// TomlProfiles is a derived newtype struct, and each profile a derived TomlProfile.
	profiles, verdict := structTable(value)
	if profiles == nil {
		return verdict
	}
	// setting checks a value by its Cargo type first: a type the deserializer refuses is
	// malformed. booleans and texts say whether a boolean and a string are of the type, and
	// numbers whether an integer is: an integer numbers returns false for is malformed. Then a
	// value of the type is read when it is a boolean, an integer in low to high or one of words,
	// and is unresolved otherwise, unless strict is set, for a string the deserializer itself
	// checks, which is then malformed.
	type setting struct {
		booleans, texts, strict bool
		numbers                 func(int64) bool
		low, high               int64
		words                   []string
	}
	anyInt := func(int64) bool { return true }
	check := func(rule setting) valueCheck {
		return func(value any) manifestVerdict {
			switch typed := value.(type) {
			case bool:
				return verdictOf(rule.booleans)
			case int64:
				switch {
				case rule.numbers == nil || !rule.numbers(typed):
					return manifestMalformed
				case typed >= rule.low && typed <= rule.high:
					return manifestRead
				}
				return manifestUnresolved
			case string:
				switch {
				case !rule.texts:
					return manifestMalformed
				case slices.Contains(rule.words, typed):
					return manifestRead
				case rule.strict:
					return manifestMalformed
				}
				return manifestUnresolved
			}
			return manifestMalformed
		}
	}
	// TomlOptLevel takes any integer and the strings `s` and `z`, TomlDebugInfo a boolean, 0 to 2
	// and its names, StringOrBool a boolean or any string, and codegen-units is a u32.
	checks := map[string]valueCheck{
		"opt-level": check(setting{texts: true, strict: true, numbers: anyInt, low: 0, high: 3,
			words: []string{"s", "z"}}),
		"debug": check(setting{booleans: true, texts: true, strict: true,
			numbers: func(value int64) bool { return value >= 0 && value <= 2 }, low: 0, high: 2,
			words: []string{"none", "line-directives-only", "line-tables-only", "limited", "full"}}),
		"lto": check(setting{booleans: true, texts: true, words: []string{"thin", "fat", "off"}}),
		"codegen-units": check(setting{numbers: func(value int64) bool { return value >= 0 && value <= 1<<32-1 },
			low: 1, high: 1<<32 - 1}),
		"debug-assertions": boolV, "rpath": boolV, "overflow-checks": boolV, "incremental": boolV,
		"panic":           oneOf("unwind", "abort"),
		"strip":           check(setting{booleans: true, texts: true, words: []string{"none", "debuginfo", "symbols"}}),
		"split-debuginfo": oneOf("off", "packed", "unpacked"),
	}
	for name, profile := range profiles {
		switch name {
		case "dev", "release", "test", "bench":
		default:
			// A custom profile is a TomlProfile too, so its settings are checked for the types
			// Cargo's deserializer refuses, while the profile itself stays unresolved.
			verdict = worse(verdict, manifestUnresolved)
		}
		settings, profileVerdict := structTable(profile)
		if profileVerdict == manifestMalformed {
			return manifestMalformed
		}
		verdict = worse(verdict, profileVerdict)
		for key, setting := range settings {
			if check, known := checks[key]; known {
				verdict = worse(verdict, check(setting))
			} else {
				verdict = worse(verdict, manifestUnresolved)
			}
		}
	}
	return verdict
}

// structTable returns a value Cargo deserializes as a derived struct when it is a table, with
// manifestRead. An array, as isArray says, and a date or time, which isDatetime says Cargo does
// not refuse, are manifestUnresolved, and any other value, which Cargo's deserializer refuses, is
// manifestMalformed. Either way the table is nil.
func structTable(value any) (map[string]any, manifestVerdict) {
	if table, isTable := value.(map[string]any); isTable {
		return table, manifestRead
	}
	if isArray(value) || isDatetime(value) {
		return nil, manifestUnresolved
	}
	return nil, manifestMalformed
}

// targetFields are the keys of a [lib] or [[bin]] table this table takes other than name.
var targetFields = map[string]valueCheck{
	"path": stringV, "test": boolV, "doctest": boolV, "bench": boolV, "doc": boolV, "harness": boolV,
}

// artifactDirs are the names is_conflicting_artifact_name refuses.
var artifactDirs = keySet("deps", "examples", "build", "incremental")

// checkTarget checks a [lib] table, or one [[bin]], [[example]], [[test]] or [[bench]] table, whose
// name Cargo requires, by its kind, the table's key. A library's name may be absent and has no
// `-`. A binary's name is not one of the build directory names is_conflicting_artifact_name
// refuses, which only validate_bin_name checks. seen has the names of the kind before it, which
// Cargo requires to be unique.
func checkTarget(value any, kind string, seen map[string]bool) manifestVerdict {
	lib := kind == "lib"
	table, verdict := structTable(value)
	if table == nil {
		return verdict
	}
	for key, setting := range table {
		if check, known := targetFields[key]; known {
			verdict = worse(verdict, check(setting))
		} else if key != "name" {
			verdict = worse(verdict, manifestUnresolved)
		}
	}
	nameValue, named := table["name"]
	name, isString := nameValue.(string)
	switch {
	case !named && lib:
		return verdict
	case named && !isString:
		return manifestMalformed
	case lib && !libNameRe.MatchString(name), !lib && !targetNameRe.MatchString(name):
		return worse(verdict, manifestUnresolved)
	}
	if !lib {
		if seen[name] || kind == "bin" && artifactDirs[name] {
			return worse(verdict, manifestUnresolved)
		}
		seen[name] = true
	}
	return verdict
}

// checkPlatform checks a [target] key as Platform::from_str reads it: a target name of letters,
// digits, `_`, `-` and `.`, or a cfg expression this table parses. Any other key is not resolved.
func checkPlatform(platform string) manifestVerdict {
	if inner, isCfg := strings.CutPrefix(platform, "cfg("); isCfg && strings.HasSuffix(inner, ")") {
		parser := cfgParser{text: inner[:len(inner)-1]}
		if parser.expression(0) && parser.end() {
			return manifestRead
		}
		return manifestUnresolved
	}
	if platform != "" && strings.Trim(platform, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_-.") == "" {
		return manifestRead
	}
	return manifestUnresolved
}

// maxCfgDepth bounds the nesting of a cfg expression, so a crafted one cannot recurse without
// limit.
const maxCfgDepth = 32

// cfgParser reads the cfg expressions of cargo-platform's CfgExpr that this table takes: an
// ASCII identifier, an identifier `=` a double-quoted string with no escape, `all(...)` and
// `any(...)` of expressions separated by commas, none included, with an optional trailing comma, and
// `not(...)` of exactly one expression, with spaces between tokens.
type cfgParser struct {
	text     string
	position int
}

func (parser *cfgParser) spaces() {
	for parser.position < len(parser.text) && parser.text[parser.position] == ' ' {
		parser.position++
	}
}

func (parser *cfgParser) end() bool {
	parser.spaces()
	return parser.position == len(parser.text)
}

func (parser *cfgParser) accept(char byte) bool {
	parser.spaces()
	if parser.position < len(parser.text) && parser.text[parser.position] == char {
		parser.position++
		return true
	}
	return false
}

func (parser *cfgParser) identifier() (string, bool) {
	parser.spaces()
	start := parser.position
	for parser.position < len(parser.text) {
		char := parser.text[parser.position]
		letter := char == '_' || char >= 'a' && char <= 'z' || char >= 'A' && char <= 'Z'
		if !letter && (parser.position == start || char < '0' || char > '9') {
			break
		}
		parser.position++
	}
	return parser.text[start:parser.position], parser.position > start
}

func (parser *cfgParser) expression(depth int) bool {
	if depth > maxCfgDepth {
		return false
	}
	name, ok := parser.identifier()
	if !ok {
		return false
	}
	switch name {
	case "not":
		return parser.accept('(') && parser.expression(depth+1) && parser.accept(')')
	case "all", "any":
		// The loop follows cargo-platform's Parser::expr, which looks for the closing
		// parenthesis before each expression, so `all()` and `any()` are read.
		if !parser.accept('(') {
			return false
		}
		for {
			if parser.accept(')') {
				return true
			}
			if !parser.expression(depth + 1) {
				return false
			}
			if !parser.accept(',') {
				return parser.accept(')')
			}
		}
	case "true", "false":
		// Boolean literals are a newer form this table does not take. A raw identifier such as
		// `r#custom` reads as `r` and leaves `#custom`, which the caller's end check refuses, while
		// a plain `r` is an ordinary identifier, as cargo-platform's Tokenizer reads it.
		return false
	}
	if !parser.accept('=') {
		return true
	}
	parser.spaces()
	if parser.position >= len(parser.text) || parser.text[parser.position] != '"' {
		return false
	}
	closing := strings.IndexAny(parser.text[parser.position+1:], "\"\\")
	if closing < 0 || parser.text[parser.position+1+closing] != '"' {
		return false
	}
	parser.position += closing + 2
	return true
}
