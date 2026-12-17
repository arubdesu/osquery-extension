package rust_packages

import (
	"regexp"
	"strings"
)

// Cargo deserializes the whole manifest before it reads any of it, and refuses one with a value
// of the wrong type or a name outside its grammar, then validates more of it. A refused manifest
// establishes nothing, so each table Cargo reads is checked here: a value of a type serde refuses
// is manifestMalformed, and so is an ASCII package or dependency name outside Cargo's grammar. A
// value this table does not check strictly, such as a non-ASCII name, a feature name or reference,
// a [target] key, an unstable key or a setting whose effect depends on Cargo's configuration, is
// manifestUnresolved. The types are those of TomlManifest, TomlPackage,
// TomlWorkspace, InheritablePackage, TomlTarget, TomlProfile and TomlLints in
// crates/cargo-util-schemas/src/manifest/mod.rs, the grammars those of validate_package_name and
// validate_feature_name in restricted_names.rs, and the feature references those
// build_feature_map in src/cargo/core/summary.rs checks.

// valueCheck returns the verdict for one value.
type valueCheck func(value any) manifestVerdict

var (
	// packageNameRe is the ASCII part of validate_package_name's grammar: a letter or `_`, then
	// letters, digits, `_` and `-`. A name with other ASCII characters is refused, and one with
	// non-ASCII characters is not checked here.
	packageNameRe = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_-]*$`)
	// featureNameRe is the ASCII part of validate_feature_name's grammar.
	featureNameRe = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9_+.-]*$`)
	// rustVersionRe is a rust-version RustVersion reads: one to three numbers, no pre-release.
	rustVersionRe = regexp.MustCompile(`^(0|[1-9][0-9]{0,8})(\.(0|[1-9][0-9]{0,8})){0,2}$`)
	// comparatorRe is one comparator of a version requirement in the form the semver crate reads:
	// an operator and a full or partial version, or a version ending in `*` with no operator.
	comparatorRe = regexp.MustCompile(`^(?:(?:=|>=?|<=?|~|\^)? *(0|[1-9][0-9]{0,8})(?:\.(0|[1-9][0-9]{0,8})` +
		`(?:\.(0|[1-9][0-9]{0,8})(?:-[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?)?)?` +
		`|\*|(0|[1-9][0-9]{0,8})\.\*|(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})\.\*)$`)
	// targetNameRe and libNameRe are target names this table takes as Cargo validates them.
	targetNameRe = regexp.MustCompile(`^[A-Za-z0-9_-]+$`)
	libNameRe    = regexp.MustCompile(`^[A-Za-z0-9_]+$`)
	// urlKeyRe is a `[patch]` key that is a URL, and specRe a `[replace]` key that is a package
	// spec of a name and an optional version.
	urlKeyRe = regexp.MustCompile(`^(https?|ssh|git|file)://[^\s]+$`)
	specRe   = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_-]*([:@](0|[1-9][0-9]{0,8})(\.(0|[1-9][0-9]{0,8})){0,2})?$`)
	// gitURLRe is a dependency `git` URL this table takes as one rust-url reads.
	gitURLRe = regexp.MustCompile(`^(https?|ssh|git|file)://[^\s]+$`)
)

// checkName returns the verdict for a package name or dependency key.
func checkName(name string) manifestVerdict {
	switch {
	case packageNameRe.MatchString(name):
		return manifestRead
	case isASCII(name):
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

// versionRequirement reports whether text is a version requirement the semver crate reads:
// comparators separated by commas, with spaces around them.
func versionRequirement(text string) bool {
	if strings.TrimSpace(text) == "" {
		return false
	}
	for comparator := range strings.SplitSeq(text, ",") {
		if !comparatorRe.MatchString(strings.Trim(comparator, " ")) {
			return false
		}
	}
	return true
}

// Value checks for serde's types.
var (
	anyValue    valueCheck = func(any) manifestVerdict { return manifestRead }
	unresolvedV valueCheck = func(any) manifestVerdict { return manifestUnresolved }
	stringV     valueCheck = func(value any) manifestVerdict { return verdictOf(isString(value)) }
	boolV       valueCheck = func(value any) manifestVerdict { _, ok := value.(bool); return verdictOf(ok) }
	stringsV    valueCheck = func(value any) manifestVerdict { _, ok := stringList(value); return verdictOf(ok) }
	stringBoolV valueCheck = func(value any) manifestVerdict {
		_, ok := value.(bool)
		return verdictOf(ok || isString(value))
	}
	stringsBoolV valueCheck = func(value any) manifestVerdict {
		_, isBool := value.(bool)
		_, isList := stringList(value)
		return verdictOf(isBool || isList)
	}
	badgesV valueCheck = func(value any) manifestVerdict {
		return tableOf(value, func(_ string, badge any) manifestVerdict {
			return tableOf(badge, func(_ string, field any) manifestVerdict { return stringV(field) })
		})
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

// matching checks a string against a grammar this table takes: another string is unresolved.
func matching(pattern *regexp.Regexp) valueCheck {
	return func(value any) manifestVerdict {
		text, ok := value.(string)
		if !ok {
			return manifestMalformed
		}
		if !pattern.MatchString(text) {
			return manifestUnresolved
		}
		return manifestRead
	}
}

// inheritable checks an InheritableField: the value, or `{ workspace = true }`. A table with no
// `workspace = true`, or another key beside it, is not checked here.
func inheritable(check valueCheck) valueCheck {
	return func(value any) manifestVerdict {
		table, isTable := value.(map[string]any)
		if !isTable {
			return check(value)
		}
		if inherit, isBool := table["workspace"].(bool); !isBool || !inherit || len(table) != 1 {
			return manifestUnresolved
		}
		return manifestRead
	}
}

// tableOf checks a table, each entry with check.
func tableOf(value any, check func(key string, value any) manifestVerdict) manifestVerdict {
	table, isTable := value.(map[string]any)
	if !isTable {
		return manifestMalformed
	}
	verdict := manifestRead
	for key, entry := range table {
		verdict = worse(verdict, check(key, entry))
	}
	return verdict
}

// fields checks the keys of a table that checks names. Other keys are any value, as Cargo only
// warns about them.
func fields(table map[string]any, checks map[string]valueCheck) manifestVerdict {
	verdict := manifestRead
	for key, value := range table {
		if check, known := checks[key]; known {
			verdict = worse(verdict, check(value))
		}
	}
	return verdict
}

var (
	editionV = oneOf("2015", "2018", "2021", "2024")
	// rustVersionV is unresolved for any value outside the grammar, a non-string included.
	rustVersionV valueCheck = func(value any) manifestVerdict {
		if text, isString := value.(string); isString && rustVersionRe.MatchString(text) {
			return manifestRead
		}
		return manifestUnresolved
	}
	resolverV = oneOf("1", "2", "3")
	// buildV is a build script: a path or a boolean. A list is the unstable multiple build
	// scripts.
	buildV valueCheck = func(value any) manifestVerdict {
		if _, isList := value.([]any); isList {
			return manifestUnresolved
		}
		return stringBoolV(value)
	}
)

// packageFields are TomlPackage's keys other than name and version, which readPackageTable reads.
// `cargo-features` there is always refused, and the unstable keys are not resolved.
var packageFields = map[string]valueCheck{
	"edition": inheritable(editionV), "rust-version": inheritable(rustVersionV),
	"authors": inheritable(stringsV), "build": buildV, "metabuild": unresolvedV,
	"default-target": unresolvedV, "forced-target": unresolvedV, "links": stringV,
	"exclude": inheritable(stringsV), "include": inheritable(stringsV),
	"publish": inheritable(stringsBoolV), "workspace": stringV, "im-a-teapot": unresolvedV,
	"autolib": boolV, "autobins": boolV, "autoexamples": boolV, "autotests": boolV,
	"autobenches": boolV, "default-run": stringV, "description": inheritable(stringV),
	"homepage": inheritable(stringV), "documentation": inheritable(stringV),
	"readme": inheritable(stringBoolV), "keywords": inheritable(stringsV),
	"categories": inheritable(stringsV), "license": inheritable(stringV),
	"license-file": inheritable(stringV), "repository": inheritable(stringV),
	"resolver": resolverV, "metadata": anyValue, "cargo-features": unresolvedV,
}

// inheritablePackageFields are InheritablePackage's keys other than version, which
// readWorkspaceTable reads.
var inheritablePackageFields = map[string]valueCheck{
	"authors": stringsV, "description": stringV, "homepage": stringV, "documentation": stringV,
	"readme": stringBoolV, "keywords": stringsV, "categories": stringsV, "license": stringV,
	"license-file": stringV, "repository": stringV, "publish": stringsBoolV, "edition": editionV,
	"badges": badgesV, "exclude": stringsV, "include": stringsV, "rust-version": rustVersionV,
}

// checkManifest checks the tables of a manifest that parseManifest does not read, and the
// feature references against the dependencies it read.
func checkManifest(document map[string]any, deps []manifestDep) manifestVerdict {
	verdict := manifestRead
	active, present := document["package"]
	if !present {
		active = document["project"]
	}
	for _, name := range []string{"package", "project"} {
		if table, isTable := document[name].(map[string]any); isTable {
			verdict = worse(verdict, fields(table, packageFields))
		}
	}
	// The edition decides whether optional dependencies have implicit features, and Cargo refuses
	// [project] from the 2024 edition on. An inherited edition is not known here.
	edition := ""
	if table, isTable := active.(map[string]any); isTable {
		switch value := table["edition"].(type) {
		case nil:
		case string:
			edition = value
		default:
			edition = "inherited"
		}
	}
	legacy := edition == "" || edition == "2015" || edition == "2018" || edition == "2021"
	if _, project := document["project"]; project && !legacy {
		verdict = worse(verdict, manifestUnresolved)
	}
	if workspace, isTable := document["workspace"].(map[string]any); isTable {
		verdict = worse(verdict, fields(workspace, map[string]valueCheck{
			"default-members": stringsV, "resolver": resolverV, "metadata": anyValue,
			"lints": func(value any) manifestVerdict { return checkLints(value, false) },
			"package": func(value any) manifestVerdict {
				table, _ := value.(map[string]any)
				return fields(table, inheritablePackageFields)
			},
		}))
	}
	verdict = worse(verdict, fields(document, map[string]valueCheck{
		"cargo-features": unresolvedV, "hints": unresolvedV, "badges": badgesV,
		"lib":     func(value any) manifestVerdict { return checkTarget(value, true) },
		"bin":     checkTargets,
		"example": checkTargets,
		"test":    checkTargets,
		"bench":   checkTargets,
		"lints":   func(value any) manifestVerdict { return checkLints(value, true) },
		"profile": checkProfiles,
		"patch":   checkPatches,
		"replace": checkReplace,
		"target": func(value any) manifestVerdict {
			return tableOf(value, func(platform string, _ any) manifestVerdict { return checkPlatform(platform) })
		},
	}))
	if features, present := document["features"]; present {
		verdict = worse(verdict, checkFeatures(features, deps, legacy))
	}
	return verdict
}

// checkDependency checks a TomlDependency: a version requirement or a detailed table.
func checkDependency(key string, value any) manifestVerdict {
	switch typed := value.(type) {
	case string:
		if !versionRequirement(typed) {
			return manifestUnresolved
		}
		return manifestRead
	case map[string]any:
		dep := manifestDep{key: key}
		return readDetailedDep(typed, &dep)
	}
	return manifestMalformed
}

// checkDetailedValues checks the values of a detailed dependency that Cargo parses after it
// deserializes them: the package name, the version requirement, the git URL, a registry, which
// Cargo looks up in its configuration, and the features, each a feature name.
func checkDetailedValues(table map[string]any) manifestVerdict {
	verdict := manifestRead
	if name, isString := table["package"].(string); isString {
		verdict = worse(verdict, checkName(name))
	}
	if version, isString := table["version"].(string); isString && !versionRequirement(version) {
		verdict = worse(verdict, manifestUnresolved)
	}
	if git, isString := table["git"].(string); isString && !gitURLRe.MatchString(git) {
		verdict = worse(verdict, manifestUnresolved)
	}
	for _, key := range []string{"registry", "registry-index"} {
		if _, present := table[key]; present {
			verdict = worse(verdict, manifestUnresolved)
		}
	}
	if features, isList := stringList(table["features"]); isList {
		for _, feature := range features {
			if !featureNameRe.MatchString(feature) {
				verdict = worse(verdict, manifestUnresolved)
			}
		}
	}
	return verdict
}

// checkFeatures checks [features]: each value must be a list of strings, which serde requires.
// Each key must be in the ASCII feature name grammar and each string a reference this table takes
// as build_feature_map accepts it, or the manifest is not resolved, as those rules are not
// verified here: a feature, which includes the implicit feature of an optional dependency no
// `dep:` names when implicit is set (the 2024 edition has none), `dep:` and an optional
// dependency, or a dependency other than a dev-dependency, `?` only for an optional one, then `/`
// and a feature with no `/`.
func checkFeatures(value any, deps []manifestDep, implicit bool) manifestVerdict {
	table, isTable := value.(map[string]any)
	if !isTable {
		return manifestMalformed
	}
	type depInfo struct{ optional, normal bool }
	byKey := map[string]depInfo{}
	for _, dep := range deps {
		info := byKey[dep.key]
		info.optional = info.optional || dep.optional
		info.normal = info.normal || dep.kind != dependencyTypeDev
		byKey[dep.key] = info
	}
	verdict := manifestRead
	lists := make(map[string][]string, len(table))
	explicit := map[string]bool{}
	for name, entry := range table {
		switch {
		case featureNameRe.MatchString(name) && !strings.HasPrefix(name, "dep:"):
		default:
			verdict = worse(verdict, manifestUnresolved)
		}
		list, isList := stringList(entry)
		if !isList {
			return manifestMalformed
		}
		lists[name] = list
		for _, reference := range list {
			if dep, found := strings.CutPrefix(reference, "dep:"); found && !strings.Contains(dep, "/") {
				explicit[dep] = true
			}
		}
	}
	for _, list := range lists {
		for _, reference := range list {
			if depPart, feature, isDepFeature := strings.Cut(reference, "/"); isDepFeature {
				name, weak := strings.CutSuffix(depPart, "?")
				info, isDep := byKey[name]
				switch {
				case strings.Contains(feature, "/"), strings.HasPrefix(depPart, "dep:"), !isDep,
					weak && !info.optional, !info.normal:
					verdict = worse(verdict, manifestUnresolved)
				}
				continue
			}
			if dep, found := strings.CutPrefix(reference, "dep:"); found {
				if !byKey[dep].optional {
					verdict = worse(verdict, manifestUnresolved)
				}
				continue
			}
			if _, isFeature := lists[reference]; isFeature {
				continue
			}
			if !byKey[reference].optional || explicit[reference] || !implicit {
				verdict = worse(verdict, manifestUnresolved)
			}
		}
	}
	return verdict
}
