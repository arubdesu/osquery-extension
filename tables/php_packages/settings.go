package php_packages

import (
	"regexp"
	"strconv"
	"strings"
)

// Composer reads four settings this table needs, `config.vendor-dir`, `config.allow-plugins`,
// `config.lock` and `config.preferred-install`, from the Composer home's config.json and then from the project's composer.json,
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
	// integerKey is set for an unknown value that is or may be an array with a key json_decode
	// stores as an integer: a list with elements, an object with such a key, or one past the caps.
	// Config::merge keeps that key when it merges a later array over it, and PluginManager's
	// constructor passes it to BasePackage::packageNameToRegexp(string), a TypeError under
	// strict_types (PluginManager.php:95,761-764 at 2.11.4), so a later file's patterns decide
	// nothing.
	integerKey bool
	// scalar is set for an unknown value that is neither an array nor a boolean, such as null or
	// a string. Config::merge replaces it with any later allow-plugins, and kept, it reaches
	// parseAllowedPlugins' foreach, which warns, and Composer's ErrorHandler throws the warning
	// (Config.php:208-212, PluginManager.php:761-762 at 2.11.4).
	scalar bool
	// undecided is set on an unknown value two undecided Composer homes give that differs, so
	// scalar says only that one of them may be a scalar. A rule that matches then decides only a
	// refusal, and a plugin it allows is withheld.
	undecided bool
}

// mayStop reports whether Composer stops on this merged allow-plugins in PluginManager's
// constructor, before it loads any plugin: an unknown value with integerKey or scalar set.
func (allow allowLayer) mayStop() bool {
	return allow.state == layerUnknown && (allow.integerKey || allow.scalar)
}

// lockLayer is what one file says about lock. Composer ignores composer.lock when the merged
// value is false (Factory::createComposer at 2.11.4).
type lockLayer struct {
	state layerState
	value bool
}

// preferLayer is what one file says about preferred-install: a string, or unknown for any other
// form, such as an object of patterns.
type preferLayer struct {
	state layerState
	value string
	// patterns is set for an object of patterns whose values are all `dist` with no `*` pattern,
	// which gives `dist` for every package only when the value it merges over does.
	patterns bool
	// replaceable is set on an unknown value two undecided Composer homes give in forms this table
	// models, which a later string or `*` object replaces as it would replace either.
	replaceable bool
}

// settingsLayer is what one settings file says about the four values.
type settingsLayer struct {
	vendor vendorLayer
	allow  allowLayer
	lock   lockLayer
	prefer preferLayer
	// unparsed is set when the file was read and is not a JSON object json_decode decodes.
	unparsed bool
	// opaque is set when the file may be one Composer stops at: it could not be read, is not a
	// JSON object, which JsonFile::read or Config::merge throws on, or is a config.json
	// homeConfigMayStop takes as one Composer may stop on. In a Composer home this is
	// config.json, which Factory::createConfig reads before any composer.json is merged, so no
	// later file decides a value over it.
	opaque bool
	// refused is set for a composer.json Composer may refuse for failing its schema check, which
	// leaves allow-plugins, lock and preferred-install unknown.
	refused bool
	// vendorUnsure is set on a Composer home's layer when an auth.json the table does not read may
	// set vendor-dir over it: the vendor-dir it gives is followed, and the install record's rows
	// are incomplete unless a later file sets vendor-dir.
	vendorUnsure bool
}

// unknownLayer is the layer of a file that was read and sets the values in forms not modeled.
var unknownLayer = settingsLayer{vendor: vendorLayer{state: layerUnknown},
	allow: allowLayer{state: layerUnknown}, lock: lockLayer{state: layerUnknown},
	prefer: preferLayer{state: layerUnknown}}

// opaqueLayer is the layer of a file that may set the values and could not be read.
var opaqueLayer = settingsLayer{vendor: vendorLayer{state: layerUnknown},
	allow: allowLayer{state: layerUnknown}, lock: lockLayer{state: layerUnknown},
	prefer: preferLayer{state: layerUnknown}, opaque: true}

// settingMask names a set of the settings, so a finding about a settings file is reported only
// beside a value it left unknown.
type settingMask uint8

// The settings a settingMask names.
const (
	settingVendor settingMask = 1 << iota
	settingAllow
	settingLock
	settingPrefer
)

// unknownSettings names the settings the layer leaves unknown. preferred-install is named only
// for an opaque or refused file, as one in a form this table does not model, such as an object of
// patterns, is one Composer accepts, so no finding about the file is reported beside it.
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
	if layer.opaque || layer.refused {
		mask |= settingPrefer
	}
	return mask
}

// unusable reports whether a file that was read left a value unknown, which
// php_settings_unusable reports.
func (layer settingsLayer) unusable() bool {
	return layer.unparsed || layer.refused || layer.vendor.state == layerUnknown ||
		layer.allow.state == layerUnknown || layer.lock.state == layerUnknown
}

// maxAllowRules bounds the allow-plugins patterns read from one file, and maxPatternLen the length
// of one, so matching every plugin row against them stays cheap. A file past either is unknown.
const (
	maxAllowRules = 64
	maxPatternLen = 256
)

// readSettings reads the four values from a composer.json or config.json Composer reads with
// JsonFile::read, which decodes it with json_decode. manifest is set for a composer.json, which
// Factory::createComposer refuses when it fails the schema check checkManifestSchema models, so a
// refused one, or one whose check is undecided, leaves `allow-plugins`, `lock` and
// `preferred-install` unknown, and its `vendor-dir` is still read, as the install record there is
// on disk whatever Composer does. Composer only warns about a config.json outside the schema and
// merges it anyway (Factory::validateJsonSchema), so there a value of the wrong type is unknown on
// its own, unless homeConfigMayStop finds a form outside the ones it checked, which leaves
// `allow-plugins`, `lock` and `preferred-install` unknown and the layer opaque. `lock` is read as
// the booleans true and false, and any other value, which Config::get casts with PHP's
// truthiness, is unknown. Config::merge skips a `config` PHP's empty() takes as empty, so in a
// config.json one leaves the values unset, and homeConfigMayStop makes any other `config` that is
// not an object opaque.
func readSettings(data []byte, manifest bool) settingsLayer {
	if !phpJSONValid(data) {
		return settingsLayer{vendor: vendorLayer{state: layerUnknown},
			allow: allowLayer{state: layerUnknown}, lock: lockLayer{state: layerUnknown},
			prefer: preferLayer{state: layerUnknown}, unparsed: true, opaque: true}
	}
	trimmed := data[jsonSpace(data, 0):]
	if !manifest && len(trimmed) > 0 && trimmed[0] == '[' {
		// A list decodes to an array with no `config` key, which Config::merge reads as no
		// settings after Factory::createConfig warns about the schema (Factory.php:189-190).
		return settingsLayer{}
	}
	if len(trimmed) == 0 || trimmed[0] != '{' {
		// A top-level value that is not an object is outside the schema, and Config::merge,
		// which takes an array, throws on a scalar.
		return settingsLayer{vendor: vendorLayer{state: layerUnknown},
			allow: allowLayer{state: layerUnknown}, lock: lockLayer{state: layerUnknown},
			prefer: preferLayer{state: layerUnknown}, unparsed: true, opaque: true}
	}
	var layer settingsLayer
	config := lastMember(trimmed, "config")
	if len(config) > 0 && config[0] == '{' {
		layer = readConfig(config)
	}
	if !manifest && homeConfigMayStop(trimmed) {
		// Composer may stop at this config.json before it merges any composer.json.
		layer.allow = allowLayer{state: layerUnknown}
		layer.lock = lockLayer{state: layerUnknown}
		layer.prefer = preferLayer{state: layerUnknown}
		layer.opaque = true
	}
	// validateSchema decodes the file with objects kept as objects, which refuses a key that starts
	// with NUL, and then checks null against the schema, which fails, as it does for a number
	// json_decode makes infinite, which json_encode refuses in the round trip. A composer.json the schema
	// check passes may still stop Composer before it loads any plugin: manifestConfigMayStop finds
	// a `config` member Config::merge or Config::get may stop on, and an `allow-plugins` key
	// json_decode stores as an integer reaches BasePackage::packageNameToRegexp(string) in
	// PluginManager's constructor (PluginManager.php:95,761-764 at 2.11.4). Either is taken as a
	// refusal, which leaves the lock file's rows incomplete.
	if manifest && (checkManifestSchema(trimmed) != schemaPassed || jsonNULKey(trimmed) ||
		jsonInfinite(trimmed) ||
		len(config) > 0 && config[0] == '{' && manifestConfigMayStop(config) ||
		layer.allow.integerKey) {
		layer.allow = allowLayer{state: layerUnknown, integerKey: layer.allow.integerKey}
		layer.lock = lockLayer{state: layerUnknown}
		layer.prefer = preferLayer{state: layerUnknown}
		layer.refused = true
	}
	return layer
}

// readConfig reads the four values from a `config` object.
func readConfig(config []byte) settingsLayer {
	var layer settingsLayer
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
	if prefer := lastMember(config, "preferred-install"); prefer != nil {
		layer.prefer = readPreferredInstall(prefer)
	}
	return layer
}

// readPreferredInstall reads a preferred-install value: a string, or an object of patterns whose
// values are all `dist`, which DownloadManager::resolvePackageInstallPreference reads as `dist`
// for every package, as the string `dist` is, when it has a `*` pattern or merges over a value
// that is `dist`. Any other form, such as a pattern of `source` or `auto`, is unknown, and so is
// a key json_decode stores as an integer, which Config::merge keeps and
// resolvePackageInstallPreference passes to preg_quote, a TypeError under strict_types
// (DownloadManager.php:394-397 at 2.11.4).
func readPreferredInstall(raw []byte) preferLayer {
	if text, ok := jsonString(raw); ok {
		return preferLayer{state: layerSet, value: text}
	}
	if raw[0] != '{' {
		return preferLayer{state: layerUnknown}
	}
	members, exceeded, ok := orderedMembers(raw, maxAllowRules)
	if !ok || exceeded {
		return preferLayer{state: layerUnknown}
	}
	wildcard := false
	for _, entry := range members {
		if value, isString := jsonString(entry.value); !isString || value != "dist" ||
			phpIntegerKey(entry.key) {
			return preferLayer{state: layerUnknown}
		}
		wildcard = wildcard || entry.key == "*"
	}
	return preferLayer{state: layerSet, value: "dist", patterns: !wildcard}
}

// phpIntegerKey reports whether json_decode stores key in a PHP array as an integer, which
// array_merge renumbers, so a pattern with such a key is not modeled: a canonical decimal integer
// from PHP_INT_MIN to PHP_INT_MAX, as ZEND_HANDLE_NUMERIC_STR converts it. A longer one, such as
// `9223372036854775808`, stays a string key.
func phpIntegerKey(key string) bool {
	if !phpDecimalKey.MatchString(key) {
		return false
	}
	_, err := strconv.ParseInt(key, 10, 64)
	return err == nil
}

// phpDecimalKey matches a canonical decimal integer: no leading zero, no plus sign and no `-0`.
var phpDecimalKey = regexp.MustCompile(`^(0|-?[1-9][0-9]*)$`)

// readAllowPlugins reads an allow-plugins value: true or false, or an object whose values are
// booleans. null is outside the schema, and Config::merge assigns it over the earlier value, so it
// is unknown like any other form outside the schema. An empty object or an
// empty list decodes to the same empty PHP array. A non-boolean value, a list with elements, a
// key json_decode stores as an integer, a pattern with a byte outside printable ASCII, whose
// case-insensitive match depends on PCRE's tables, and a file past the caps are unknown, and
// integerKey is set for a list, an integer key and a file past the caps.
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
	if raw[0] == '[' {
		return allowLayer{state: layerUnknown, integerKey: true}
	}
	if raw[0] != '{' {
		return allowLayer{state: layerUnknown, scalar: true}
	}
	members, exceeded, ok := orderedMembers(raw, maxAllowRules)
	if !ok || exceeded {
		return allowLayer{state: layerUnknown, integerKey: true}
	}
	layer := allowLayer{state: layerSet, rules: make([]allowRule, 0, len(members))}
	for _, entry := range members {
		if phpIntegerKey(entry.key) {
			return allowLayer{state: layerUnknown, integerKey: true}
		}
	}
	for _, entry := range members {
		value := string(entry.value)
		if (value != "true" && value != "false") || !printableASCII(entry.key) ||
			len(entry.key) > maxPatternLen {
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
	prefer     preferLayer
	vendorFrom string
	allowFrom  string
	lockFrom   string
	preferFrom string
	// vendorSetBy names the file whose vendor-dir is the merged value, empty for the default.
	vendorSetBy string
	// homeAllowUnknown is set when the home layer's allow-plugins is unknown and still matters
	// for a plugin the project's patterns, if any, do not match.
	homeAllowUnknown bool
	// withheld is set when plugin_allowed is withheld whatever allow decides, as for an undecided
	// Composer home's global install, which Composer may not use.
	withheld bool
	// vendorUnsure is set when the home layer's vendorUnsure decides the merged vendor-dir, so the
	// install record's rows are incomplete.
	vendorUnsure bool
}

// mergeSettings merges a home layer and then a project layer as Config::merge does, starting from
// Composer's defaults, `vendor-dir` = `vendor`, `allow-plugins` = an empty array, `lock` = true
// and `preferred-install` = `dist`. vendor-dir and lock: a later value replaces an earlier one.
// preferred-install: a later string replaces an earlier one, and once either is an object the two
// are merged as arrays, the later `*` replacing the earlier, so a later string or `*` object read
// as `dist` gives `dist`, an all-`dist` object without `*` keeps an earlier `dist`, and a value in
// a form not modeled leaves it unknown whatever follows, except an unknown two undecided homes
// give in modeled forms, which a later string or `*` object replaces. allow-plugins: when both are arrays, the result is
// array_merge(project, home, project), the project's patterns in its order with its values and
// then the home's the project does not name, in the home's order, and a home value with
// integerKey stays unknown whatever patterns the project sets. When either is a boolean, or the
// home value is a scalar such as null, the later value replaces the earlier. homeName and projectName are the source files of each layer,
// for the warning that names the file that made a value unknown. An opaque home layer is one
// Composer may stop at before it merges the project's file (Factory::createConfig reads config.json
// with JsonFile::read, which throws), so allow-plugins and lock stay unknown whatever the project
// sets. vendor-dir is still taken from the project, as the install record there is on disk
// whatever Composer does.
func mergeSettings(home settingsLayer, homeName string, project settingsLayer,
	projectName string) merged {
	result := merged{vendor: vendorLayer{state: layerSet, value: "vendor"},
		allow: allowLayer{state: layerSet}, lock: lockLayer{state: layerSet, value: true},
		prefer: preferLayer{state: layerSet, value: "dist"}}
	for _, layer := range []struct {
		prefer preferLayer
		name   string
	}{{home.prefer, homeName}, {project.prefer, projectName}} {
		switch {
		case result.prefer.state == layerUnknown && !result.prefer.replaceable:
		case layer.prefer.state == layerSet && layer.prefer.patterns:
			// Config::merge appends the patterns to the earlier value and moves its `*` last,
			// so the earlier value decides every package the patterns do not name.
			switch {
			case result.prefer.state == layerUnknown:
				result.prefer.replaceable = false
			case result.prefer.value != "dist":
				result.prefer, result.preferFrom = preferLayer{state: layerUnknown}, layer.name
			}
		case layer.prefer.state == layerSet:
			result.prefer, result.preferFrom = layer.prefer, ""
		case layer.prefer.state == layerUnknown:
			result.prefer, result.preferFrom = layer.prefer, layer.name
		}
	}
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
	result.vendorUnsure = home.vendorUnsure && project.vendor.state == layerUnset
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
		result.allow, result.allowFrom = allowLayer{state: layerUnknown,
			integerKey: home.allow.integerKey, scalar: home.allow.scalar,
			undecided: home.allow.undecided}, homeName
		result.homeAllowUnknown = true
	}
	switch project.allow.state {
	case layerSet:
		switch {
		case result.allow.undecided:
			// Either undecided home may be the one Composer uses. A project boolean replaces
			// either home's value, and the project's patterns come first in either merge, so a
			// boolean false, or a false pattern that matches first, refuses a plugin whichever
			// home Composer uses. Every other plugin is withheld. Only a home array keeps an
			// integer key under a project array.
			rules := project.allow.rules
			if project.allow.isBoolean {
				rules = []allowRule{{pattern: "*", allow: project.allow.boolean}}
			}
			result.allow = allowLayer{state: layerUnknown, undecided: true, rules: rules,
				integerKey: result.allow.integerKey && !project.allow.isBoolean}
		case project.allow.isBoolean || result.allow.isBoolean:
			result.allow, result.allowFrom = project.allow, ""
			result.homeAllowUnknown = false
		case result.allow.scalar && !result.allow.integerKey:
			// Config::merge merges two values as arrays only when both are, so the project's
			// patterns replace a home scalar (Config.php:208-212 at 2.11.4).
			result.allow, result.allowFrom = project.allow, ""
			result.homeAllowUnknown = false
		case result.allow.integerKey:
			// The merged array keeps the home's integer key, and Composer stops on it.
		case result.allow.state == layerUnknown:
			// The project's patterns come first and decide a plugin they match. Any other plugin
			// depends on the unknown home patterns.
			result.allow = allowLayer{state: layerUnknown, rules: project.allow.rules}
		default:
			result.allow = allowLayer{state: layerSet,
				rules: arrayMerge(project.allow.rules, result.allow.rules)}
		}
	case layerUnknown:
		if result.allow.integerKey {
			// A project value that may be an array keeps the home's integer key in the merge,
			// and Composer stops on it, so the home's value stays the one blamed.
			result.allow = allowLayer{state: layerUnknown, integerKey: true}
			break
		}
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

// preferDist reports whether the merged preferred-install is the string `dist`, which makes
// Composer take a package's dist before its source (Factory::createDownloadManager and
// DownloadManager::getAvailableSources at 2.11.4).
func (settings merged) preferDist() bool {
	return settings.prefer.state == layerSet && settings.prefer.value == "dist"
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
// is "0" even with an empty array, as isPluginAllowed refuses it before asking. On the value two
// undecided Composer homes leave, a matching rule decides only a refusal. unknown is set when the value depends on a file that could not be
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
			if rule.allow && allow.undecided {
				return "", true
			}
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
