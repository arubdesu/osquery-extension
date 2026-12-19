package php_packages

import (
	"regexp"
	"strings"
)

// Composer reads three settings this table needs, `config.vendor-dir`, `config.allow-plugins` and
// `config.lock`, from the Composer home's config.json and then from the project's composer.json,
// merging the second over the first (Factory::createConfig and Factory::createComposer in
// src/Composer/Factory.php, Config::merge in src/Composer/Config.php, at composer/composer
// 2.11.4). Every other key is ignored.

// layerState is what one settings file says about one setting.
type layerState int

const (
	// layerUnset: the file is absent, or does not set the value. Composer keeps the value it had.
	layerUnset layerState = iota
	// layerSet: the file sets the value in a form this table models.
	layerSet
	// layerUnknown: the file may set the value and what it sets is not known: it could not be
	// read or parsed, or sets the value in a form this table does not model.
	layerUnknown
)

// vendorLayer is what one file says about vendor-dir.
type vendorLayer struct {
	state layerState
	value string
}

// allowRule is one `allow-plugins` pattern and whether its value is the boolean true.
type allowRule struct {
	pattern string
	allow   bool
}

// allowLayer is what one file says about allow-plugins: a boolean, which decides for every plugin,
// or an object of patterns, in the order json_decode keeps them.
type allowLayer struct {
	state     layerState
	isBoolean bool
	boolean   bool
	rules     []allowRule
}

// lockLayer is what one file says about lock. Composer ignores composer.lock when the merged
// value is false (Factory::createComposer at 2.11.4).
type lockLayer struct {
	state layerState
	value bool
}

// settingsLayer is what one settings file says about the three values.
type settingsLayer struct {
	vendor vendorLayer
	allow  allowLayer
	lock   lockLayer
	// unparsed is set when the file was read and is not a JSON object json_decode decodes.
	unparsed bool
	// opaque is set when the file may be one Composer stops at: it could not be read, or is not a
	// JSON object, which JsonFile::read or Config::merge throws on. In a Composer home this is
	// config.json, which Factory::createConfig reads before any composer.json is merged, so no
	// later file decides a value over it.
	opaque bool
}

// unknownLayer is the layer of a file that was read and sets the values in forms not modeled.
var unknownLayer = settingsLayer{vendor: vendorLayer{state: layerUnknown},
	allow: allowLayer{state: layerUnknown}, lock: lockLayer{state: layerUnknown}}

// opaqueLayer is the layer of a file that may set the values and could not be read.
var opaqueLayer = settingsLayer{vendor: vendorLayer{state: layerUnknown},
	allow: allowLayer{state: layerUnknown}, lock: lockLayer{state: layerUnknown}, opaque: true}

// settingMask names a set of the settings, so a finding about a settings file is reported only
// beside a value it left unknown.
type settingMask uint8

// The settings a settingMask names.
const (
	settingVendor settingMask = 1 << iota
	settingAllow
	settingLock
)

// unknownSettings names the settings the layer leaves unknown.
func (layer settingsLayer) unknownSettings() settingMask {
	var mask settingMask
	if layer.vendor.state == layerUnknown {
		mask |= settingVendor
	}
	if layer.allow.state == layerUnknown {
		mask |= settingAllow
	}
	if layer.lock.state == layerUnknown {
		mask |= settingLock
	}
	return mask
}

// unusable reports whether a file that was read left a value unknown, which
// php_settings_unusable reports.
func (layer settingsLayer) unusable() bool {
	return layer.unparsed || layer.vendor.state == layerUnknown ||
		layer.allow.state == layerUnknown || layer.lock.state == layerUnknown
}

// maxAllowRules bounds the allow-plugins patterns read from one file, and maxPatternLen the length
// of one, so matching every plugin row against them stays cheap. A file past either is unknown.
const (
	maxAllowRules = 64
	maxPatternLen = 256
)

// readSettings reads the three values from a composer.json or config.json Composer reads with
// JsonFile::read, which decodes it with json_decode. Composer validates a composer.json against
// res/composer-schema.json and refuses it when `vendor-dir` is not a string or `allow-plugins`
// is not an object of booleans or a boolean, and only warns for a config.json and merges it
// anyway (Factory::validateJsonSchema), so either form outside the schema is unknown here. `lock`
// is read as the booleans true and false, and any other value, which Config::get casts with PHP's
// truthiness, is unknown.
// Config::merge reads `config` only when it is a non-empty array.
func readSettings(data []byte) settingsLayer {
	if !phpJSONValid(data) {
		return settingsLayer{vendor: vendorLayer{state: layerUnknown},
			allow: allowLayer{state: layerUnknown}, lock: lockLayer{state: layerUnknown},
			unparsed: true, opaque: true}
	}
	trimmed := data[jsonSpace(data, 0):]
	if len(trimmed) == 0 || trimmed[0] != '{' {
		// A top-level value that is not an object is outside the schema, and Config::merge,
		// which takes an array, throws on a scalar.
		return settingsLayer{vendor: vendorLayer{state: layerUnknown},
			allow: allowLayer{state: layerUnknown}, lock: lockLayer{state: layerUnknown},
			unparsed: true, opaque: true}
	}
	config := lastMember(trimmed, "config")
	var layer settingsLayer
	if jsonNull(config) {
		return layer
	}
	if config[0] != '{' {
		// A list, empty or not, or a scalar is outside the schema's object.
		if phpEmptyArray(config) {
			return layer
		}
		return unknownLayer
	}
	if vendor := lastMember(config, "vendor-dir"); vendor != nil {
		if text, ok := jsonString(vendor); ok {
			layer.vendor = vendorLayer{state: layerSet, value: text}
		} else {
			layer.vendor = vendorLayer{state: layerUnknown}
		}
	}
	if allow := lastMember(config, "allow-plugins"); allow != nil {
		layer.allow = readAllowPlugins(allow)
	}
	if lock := lastMember(config, "lock"); lock != nil {
		switch string(lock) {
		case "true", "false":
			layer.lock = lockLayer{state: layerSet, value: string(lock) == "true"}
		default:
			layer.lock = lockLayer{state: layerUnknown}
		}
	}
	return layer
}

// phpIntegerKey matches a key json_decode stores in a PHP array as an integer, which array_merge
// renumbers, so a pattern with such a key is not modeled.
var phpIntegerKey = regexp.MustCompile(`^(0|-?[1-9][0-9]*)$`)

// readAllowPlugins reads an allow-plugins value: true or false, or an object whose values are
// booleans. null is outside the schema, and Config::merge assigns it over the earlier value, so it
// is unknown like any other form outside the schema. An empty object or an
// empty list decodes to the same empty PHP array. A non-boolean value, a list with elements, a
// key json_decode stores as an integer, a pattern with a byte outside printable ASCII, whose
// case-insensitive match depends on PCRE's tables, and a file past the caps are unknown.
func readAllowPlugins(raw []byte) allowLayer {
	switch string(raw) {
	case "true":
		return allowLayer{state: layerSet, isBoolean: true, boolean: true}
	case "false":
		return allowLayer{state: layerSet, isBoolean: true, boolean: false}
	}
	if phpEmptyArray(raw) {
		return allowLayer{state: layerSet}
	}
	if raw[0] != '{' {
		return allowLayer{state: layerUnknown}
	}
	members, exceeded, ok := orderedMembers(raw, maxAllowRules)
	if !ok || exceeded {
		return allowLayer{state: layerUnknown}
	}
	layer := allowLayer{state: layerSet, rules: make([]allowRule, 0, len(members))}
	for _, entry := range members {
		value := string(entry.value)
		if (value != "true" && value != "false") || !printableASCII(entry.key) ||
			len(entry.key) > maxPatternLen || phpIntegerKey.MatchString(entry.key) {
			return allowLayer{state: layerUnknown}
		}
		layer.rules = append(layer.rules, allowRule{pattern: entry.key, allow: value == "true"})
	}
	return layer
}

// printableASCII reports whether every byte of text is a printable ASCII character.
func printableASCII(text string) bool {
	for index := 0; index < len(text); index++ {
		if text[index] < 0x20 || text[index] > 0x7e {
			return false
		}
	}
	return true
}

// merged is the value of the settings after Composer merges a home layer and a project layer over
// its defaults. A value whose layer is unknown, where it decides, is unknown here, and vendorFrom,
// allowFrom and lockFrom name the file that made it so.
type merged struct {
	vendor     vendorLayer
	allow      allowLayer
	lock       lockLayer
	vendorFrom string
	allowFrom  string
	lockFrom   string
	// vendorSetBy names the file whose vendor-dir is the merged value, empty for the default.
	vendorSetBy string
	// homeAllowUnknown is set when the home layer's allow-plugins is unknown and still matters
	// for a plugin the project's patterns, if any, do not match.
	homeAllowUnknown bool
	// withheld is set when plugin_allowed is withheld whatever allow decides, as for an undecided
	// Composer home's global install, which Composer may not use.
	withheld bool
}

// mergeSettings merges a home layer and then a project layer as Config::merge does, starting from
// Composer's defaults, `vendor-dir` = `vendor`, `allow-plugins` = an empty array and `lock` =
// true. vendor-dir and lock: a later value replaces an earlier one. allow-plugins: when both are arrays, the result is
// array_merge(project, home, project), the project's patterns in its order with its values and
// then the home's the project does not name, in the home's order. When either is a boolean, the
// later value replaces the earlier. homeName and projectName are the source files of each layer,
// for the warning that names the file that made a value unknown. An opaque home layer is one
// Composer may stop at before it merges the project's file (Factory::createConfig reads config.json
// with JsonFile::read, which throws), so allow-plugins and lock stay unknown whatever the project
// sets. vendor-dir is still taken from the project, as the install record there is on disk
// whatever Composer does.
func mergeSettings(home settingsLayer, homeName string, project settingsLayer,
	projectName string) merged {
	result := merged{vendor: vendorLayer{state: layerSet, value: "vendor"},
		allow: allowLayer{state: layerSet}, lock: lockLayer{state: layerSet, value: true}}
	for _, layer := range []struct {
		lock lockLayer
		name string
	}{{home.lock, homeName}, {project.lock, projectName}} {
		switch layer.lock.state {
		case layerSet:
			result.lock, result.lockFrom = layer.lock, ""
		case layerUnknown:
			result.lock, result.lockFrom = layer.lock, layer.name
		}
	}
	switch home.vendor.state {
	case layerSet:
		result.vendor, result.vendorSetBy = home.vendor, homeName
	case layerUnknown:
		result.vendor, result.vendorFrom = vendorLayer{state: layerUnknown}, homeName
	}
	switch project.vendor.state {
	case layerSet:
		result.vendor, result.vendorFrom, result.vendorSetBy = project.vendor, "", projectName
	case layerUnknown:
		result.vendor, result.vendorFrom = vendorLayer{state: layerUnknown}, projectName
	}
	switch home.allow.state {
	case layerSet:
		result.allow = home.allow
	case layerUnknown:
		result.allow, result.allowFrom = allowLayer{state: layerUnknown}, homeName
		result.homeAllowUnknown = true
	}
	switch project.allow.state {
	case layerSet:
		switch {
		case project.allow.isBoolean || result.allow.isBoolean:
			result.allow, result.allowFrom = project.allow, ""
			result.homeAllowUnknown = false
		case result.allow.state == layerUnknown:
			// The project's patterns come first and decide a plugin they match. Any other plugin
			// depends on the unknown home patterns.
			result.allow = allowLayer{state: layerUnknown, rules: project.allow.rules}
		default:
			result.allow = allowLayer{state: layerSet,
				rules: arrayMerge(project.allow.rules, result.allow.rules)}
		}
	case layerUnknown:
		result.allow, result.allowFrom = allowLayer{state: layerUnknown}, projectName
		result.homeAllowUnknown = false
	}
	if home.opaque {
		result.allow, result.allowFrom = allowLayer{state: layerUnknown}, homeName
		result.lock, result.lockFrom = lockLayer{state: layerUnknown}, homeName
		result.homeAllowUnknown = true
	}
	return result
}

// arrayMerge is array_merge(first, second, first) on string-keyed arrays: first's keys in its
// order with its values, then second's keys first does not have, in second's order.
func arrayMerge(first, second []allowRule) []allowRule {
	out := append([]allowRule(nil), first...)
	named := make(map[string]struct{}, len(first))
	for _, rule := range first {
		named[rule.pattern] = struct{}{}
	}
	for _, rule := range second {
		if _, found := named[rule.pattern]; !found {
			out = append(out, rule)
		}
	}
	return out
}

// allowMatcher decides plugin_allowed for the plugin rows of one file, with each allow-plugins
// pattern lowercased and split at its stars once, so a file of many plugins and many patterns
// does no per-row work beyond the comparisons.
type allowMatcher struct {
	allow allowLayer
	parts [][]string
}

// newAllowMatcher prepares the merged allow-plugins for matching.
func newAllowMatcher(allow allowLayer) allowMatcher {
	matcher := allowMatcher{allow: allow, parts: make([][]string, len(allow.rules))}
	for index, rule := range allow.rules {
		matcher.parts[index] = strings.Split(strings.ToLower(rule.pattern), "*")
	}
	return matcher
}

// packageVersionsDeprecated is the one plugin isPluginAllowed refuses without asking when no
// allow-plugins pattern matches it (PluginManager.php:820-822 at 2.11.4).
const packageVersionsDeprecated = "composer/package-versions-deprecated"

// pluginAllowed is the plugin_allowed column for a plugin package, as PluginManager's
// isPluginAllowed decides at 2.11.4 on the merged allow-plugins, reported as "1", "0" or "" for
// NULL. A boolean decides for every plugin. Otherwise the first pattern that matches the name
// decides, and only the boolean true allows. An empty array, which is also what Composer has when
// neither file sets allow-plugins, is NULL: Composer then asks an interactive user, or stops,
// depending on the run and on the lock file's plugin-api-version (parseAllowedPlugins). With
// patterns and no match, Composer skips the plugin or asks, so the plugin does not run until a
// file allows it, which is "0". composer/package-versions-deprecated, which no pattern matches,
// is "0" even with an empty array, as isPluginAllowed refuses it before asking. unknown is set when the value depends on a file that could not be
// read or modeled, and the column is then NULL.
func (matcher allowMatcher) pluginAllowed(name string) (value string, unknown bool) {
	allow := matcher.allow
	if allow.isBoolean {
		if allow.boolean {
			return "1", false
		}
		return "0", false
	}
	name = strings.ToLower(name)
	for index, rule := range allow.rules {
		if globParts(matcher.parts[index], name) {
			if rule.allow {
				return "1", false
			}
			return "0", false
		}
	}
	if allow.state == layerUnknown {
		return "", true
	}
	if name == packageVersionsDeprecated {
		return "0", false
	}
	if len(allow.rules) == 0 {
		return "", false
	}
	return "0", false
}

// globMatch reports whether name matches an allow-plugins pattern as
// BasePackage::packageNameToRegexp makes it, `{^<pattern>$}i` with each `*` as `.*` and the rest
// quoted: the whole name, ASCII case ignored, `*` matching any run of characters. Both are
// printable ASCII, so PCRE's case folding is ASCII folding and `.` matches every byte of the name.
func globMatch(pattern, name string) bool {
	return globParts(strings.Split(strings.ToLower(pattern), "*"), strings.ToLower(name))
}

// globParts matches a lowercase name against a lowercase pattern split at its stars, as
// globMatch describes. The literal parts between stars are found leftmost first, which decides a
// star-only pattern.
func globParts(parts []string, name string) bool {
	if len(parts) == 1 {
		return parts[0] == name
	}
	first, last := parts[0], parts[len(parts)-1]
	if len(name) < len(first)+len(last) || !strings.HasPrefix(name, first) ||
		!strings.HasSuffix(name, last) {
		return false
	}
	rest := name[len(first) : len(name)-len(last)]
	for _, part := range parts[1 : len(parts)-1] {
		index := strings.Index(rest, part)
		if index < 0 {
			return false
		}
		rest = rest[index+len(part):]
	}
	return true
}

// vendorDirRel returns the merged vendor-dir as a path relative to the project root, or the
// Composer home for the global install, and reports false when it is withheld. Config::get
// expands a `{$name}` reference, a `$NAME` or `%NAME%` prefix and a leading `~/`, strips trailing
// separators, and resolves a relative path from the root (Config::get, Config::realpath and
// Platform::expandPath at 2.11.4). Only a relative path of plain components is used: letters,
// digits, `.`, `_` and `-`, separated by `/`, with no `.` or `..` component and no empty one
// before the trailing separators.
func vendorDirRel(value string) (string, bool) {
	value = strings.TrimRight(value, `/\`)
	if value == "" || len(value) > 255 {
		return "", false
	}
	for _, component := range strings.Split(value, "/") {
		if component == "" || component == "." || component == ".." {
			return "", false
		}
		for index := 0; index < len(component); index++ {
			char := component[index]
			if !(char >= 'a' && char <= 'z' || char >= 'A' && char <= 'Z' ||
				char >= '0' && char <= '9' || char == '.' || char == '_' || char == '-') {
				return "", false
			}
		}
	}
	return value, true
}
