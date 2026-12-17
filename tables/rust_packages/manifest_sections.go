package rust_packages

import "strings"

// The manifest sections checkManifest checks that relationships do not read: targets, lints,
// profiles, patches, replacements and [target] platforms.

// checkTargets checks an array of targets, such as [[bin]], each of which must have a name.
func checkTargets(value any) manifestVerdict {
	list, isList := tableList(value)
	if !isList {
		return manifestMalformed
	}
	verdict := manifestRead
	for _, target := range list {
		verdict = worse(verdict, checkTarget(target, false))
	}
	return verdict
}

// targetFields are TomlTarget's keys other than name. A key Cargo no longer reads or that only an
// unstable feature uses is not resolved.
var targetFields = map[string]valueCheck{
	"crate-type": stringsV, "crate_type": stringsV, "path": stringV, "filename": unresolvedV,
	"test": boolV, "doctest": boolV, "bench": boolV, "doc": boolV, "doc-scrape-examples": boolV,
	"proc-macro": boolV, "proc_macro": boolV, "harness": boolV, "required-features": stringsV,
	"edition": editionV, "plugin": unresolvedV,
}

// checkTarget checks one target table. A library's name is optional and has no `-`. Every other
// target needs a name, and one this table does not take as Cargo validates target names is not
// resolved.
func checkTarget(value any, lib bool) manifestVerdict {
	table, isTable := value.(map[string]any)
	if !isTable {
		return manifestMalformed
	}
	verdict := fields(table, targetFields)
	name, present := table["name"]
	switch {
	case !present && lib:
	case !present:
		verdict = worse(verdict, manifestUnresolved)
	case lib:
		verdict = worse(verdict, matching(libNameRe)(name))
	default:
		verdict = worse(verdict, matching(targetNameRe)(name))
	}
	return verdict
}

// checkLints checks [lints] or [workspace.lints]: tools, each a table of lints, each a level or
// a table with a level and an optional priority, which an i8 holds. [lints] may instead be
// `workspace = true` alone.
func checkLints(value any, inherits bool) manifestVerdict {
	table, isTable := value.(map[string]any)
	if !isTable {
		return manifestMalformed
	}
	if workspace, present := table["workspace"]; inherits && present {
		if inherit, isBool := workspace.(bool); !isBool || !inherit || len(table) != 1 {
			return manifestUnresolved
		}
		return manifestRead
	}
	level := oneOf("forbid", "deny", "warn", "allow")
	return tableOf(table, func(_ string, lints any) manifestVerdict {
		return tableOf(lints, func(_ string, lint any) manifestVerdict {
			config, isTable := lint.(map[string]any)
			if !isTable {
				if !isString(lint) {
					return manifestUnresolved
				}
				return level(lint)
			}
			verdict := level(config["level"])
			if priority, present := config["priority"]; present {
				number, isInt := priority.(int64)
				if !isInt || number < -128 || number > 127 {
					verdict = worse(verdict, manifestUnresolved)
				}
			}
			return verdict
		})
	})
}

// checkProfiles checks [profile]: the built-in profiles, each with the settings this table takes
// as Cargo validates them. A custom profile, `inherits` and any other key are not resolved.
func checkProfiles(value any) manifestVerdict {
	return tableOf(value, func(name string, profile any) manifestVerdict {
		switch name {
		case "dev", "release", "test", "bench":
			return checkProfile(profile, false)
		}
		return manifestUnresolved
	})
}

// checkProfile checks one profile table. A package or build-override profile may not set panic,
// lto, rpath or another override, which Cargo refuses, and is not resolved when it does.
func checkProfile(value any, override bool) manifestVerdict {
	table, isTable := value.(map[string]any)
	if !isTable {
		return manifestMalformed
	}
	integer := func(low, high int64) func(any) bool {
		return func(value any) bool {
			number, isInt := value.(int64)
			return isInt && number >= low && number <= high
		}
	}
	// either takes a boolean when booleans is set, an integer numbers accepts, or one of words.
	either := func(booleans bool, numbers func(any) bool, words ...string) valueCheck {
		return func(value any) manifestVerdict {
			_, isBool := value.(bool)
			text, isString := value.(string)
			switch {
			case isBool && booleans, numbers != nil && numbers(value):
				return manifestRead
			case isString:
				for _, word := range words {
					if text == word {
						return manifestRead
					}
				}
			}
			return manifestUnresolved
		}
	}
	nested := func(value any) manifestVerdict { return checkProfile(value, true) }
	checks := map[string]valueCheck{
		"opt-level":        either(false, integer(0, 3), "s", "z"),
		"debug":            either(true, integer(0, 2), "none", "line-directives-only", "line-tables-only", "limited", "full"),
		"lto":              either(true, nil, "thin", "fat", "off"),
		"codegen-units":    either(false, integer(1, 1<<32-1)),
		"debug-assertions": boolV, "rpath": boolV, "overflow-checks": boolV, "incremental": boolV,
		"panic":           oneOf("unwind", "abort"),
		"strip":           either(true, nil, "none", "debuginfo", "symbols"),
		"split-debuginfo": oneOf("off", "packed", "unpacked"),
		"build-override":  nested,
		"package": func(value any) manifestVerdict {
			return tableOf(value, func(spec string, profile any) manifestVerdict {
				if spec != "*" && !specRe.MatchString(spec) {
					return manifestUnresolved
				}
				return checkProfile(profile, true)
			})
		},
	}
	verdict := manifestRead
	for key, setting := range table {
		check, known := checks[key]
		if !known || override && (key == "panic" || key == "lto" || key == "rpath" ||
			key == "package" || key == "build-override") {
			verdict = worse(verdict, manifestUnresolved)
			continue
		}
		verdict = worse(verdict, check(setting))
	}
	return verdict
}

// checkPatches checks [patch]: for crates-io or a source URL, a table of dependencies by package
// name. Another key names a registry in Cargo's configuration, which this table does not read.
func checkPatches(value any) manifestVerdict {
	return tableOf(value, func(source string, patches any) manifestVerdict {
		verdict := manifestRead
		if source != "crates-io" && !urlKeyRe.MatchString(source) {
			verdict = manifestUnresolved
		}
		return worse(verdict, tableOf(patches, func(name string, dep any) manifestVerdict {
			return worse(checkName(name), checkDependency(name, dep))
		}))
	})
}

// checkReplace checks [replace]: a dependency for each package spec.
func checkReplace(value any) manifestVerdict {
	return tableOf(value, func(spec string, dep any) manifestVerdict {
		verdict := manifestRead
		if !specRe.MatchString(spec) {
			verdict = manifestUnresolved
		}
		return worse(verdict, checkDependency("", dep))
	})
}

// checkPlatform checks a [target] key as Platform::from_str reads it: a target name of letters,
// digits, `_`, `-` and `.`, or a cfg expression. A cfg expression this table does not parse, an
// empty key and a non-ASCII one are not resolved, and any other key is refused.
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
	if platform != "" && isASCII(platform) && !strings.HasPrefix(platform, "cfg(") {
		return manifestMalformed
	}
	return manifestUnresolved
}

// maxCfgDepth bounds the nesting of a cfg expression, so a crafted one cannot recurse without
// limit.
const maxCfgDepth = 32

// cfgParser reads the cfg expressions of cargo-platform's CfgExpr that this table takes: an
// ASCII identifier, an identifier `=` a double-quoted string with no escape, and `all(...)`,
// `any(...)` and `not(...)`, separated by commas and spaces.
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
	case "all", "any", "not":
		if !parser.accept('(') {
			return false
		}
		count := 0
		for !parser.accept(')') {
			if count > 0 && !parser.accept(',') {
				return false
			}
			if parser.accept(')') {
				break
			}
			if !parser.expression(depth + 1) {
				return false
			}
			count++
		}
		return name != "not" || count == 1
	case "true", "false", "r":
		// Boolean literals and raw identifiers are newer forms this table does not take.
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
