package php_packages

import (
	"math"
	"regexp"
	"strconv"
	"strings"

	"github.com/macadmins/osquery-extension/pkg/jsonscan"
)

// Factory::createComposer validates a composer.json against res/composer-schema.json with
// JsonFile::validateSchema(LAX_SCHEMA) before it reads any setting, and refuses the file when the
// schema check fails (src/Composer/Factory.php:313-321 at 2.11.4). The check decodes the file with
// objects kept apart from lists, so an empty list is not an object. This file models one class of
// that check: the JSON type of each top-level member and each `config` member the schema lists,
// from its `type` keyword, or its `enum` where it has no type, and the type of the values of an
// object `allow-plugins` (booleans) and `preferred-install` (strings). Every deeper rule the
// schema has, such as the item types of a list, the members of `autoload` or `support`, a
// `pattern`, a `format` or a value outside an `enum` in a nested member, is not checked.

// jsonType is a set of the JSON types a schema `type` keyword names.
type jsonType uint8

// The JSON types, as json_decode with objects kept apart from lists gives them: a JSON list is an
// array, an object an object, and a number without a fraction or exponent that fits in a PHP
// integer an integer.
const (
	typeString jsonType = 1 << iota
	typeBoolean
	typeInteger
	typeArray
	typeObject
)

// manifestMemberTypes are the top-level members of composer-schema.json at 2.11.4 and the JSON
// types each allows, a `$ref` resolved to its definition's type.
var manifestMemberTypes = map[string]jsonType{
	"name": typeString, "description": typeString, "license": typeString | typeArray,
	"type": typeString, "abandoned": typeBoolean | typeString, "version": typeString,
	"default-branch": typeBoolean, "non-feature-branches": typeArray, "keywords": typeArray,
	"readme": typeString, "time": typeString, "authors": typeArray, "homepage": typeString,
	"support": typeObject, "funding": typeArray, "source": typeObject, "dist": typeObject,
	"_comment": typeArray | typeString, "require": typeObject, "require-dev": typeObject,
	"replace": typeObject, "conflict": typeObject, "provide": typeObject, "suggest": typeObject,
	"repositories": typeObject | typeArray, "minimum-stability": typeString,
	"prefer-stable": typeBoolean, "autoload": typeObject, "autoload-dev": typeObject,
	"target-dir": typeString, "include-path": typeArray, "bin": typeString | typeArray,
	"archive": typeObject, "php-ext": typeObject, "config": typeObject,
	"extra": typeObject | typeArray, "scripts": typeObject, "scripts-descriptions": typeObject,
	"scripts-aliases": typeObject,
}

// configMemberTypes are the members of the schema's `config` object at 2.11.4 that have a `type`
// keyword, and the JSON types each allows.
var configMemberTypes = map[string]jsonType{
	"platform": typeObject, "allow-plugins": typeObject | typeBoolean,
	"process-timeout": typeInteger, "use-include-path": typeBoolean,
	"use-parent-dir": typeString | typeBoolean, "preferred-install": typeString | typeObject,
	"audit": typeObject, "policy": typeBoolean | typeObject, "notify-on-install": typeBoolean,
	"source-fallback": typeBoolean, "github-protocols": typeArray, "github-oauth": typeObject,
	"gitlab-oauth": typeObject, "gitlab-token": typeObject, "bearer": typeObject,
	"custom-headers": typeObject, "forgejo-token": typeObject, "disable-tls": typeBoolean,
	"secure-http": typeBoolean, "secure-svn-domains": typeArray, "cafile": typeString,
	"capath": typeString, "http-basic": typeObject, "client-certificate": typeObject,
	"store-auths": typeString | typeBoolean, "vendor-dir": typeString, "bin-dir": typeString,
	"data-dir": typeString, "cache-dir": typeString, "cache-files-dir": typeString,
	"cache-repo-dir": typeString, "cache-vcs-dir": typeString, "cache-ttl": typeInteger,
	"cache-files-ttl": typeInteger, "cache-files-maxsize": typeString | typeInteger,
	"cache-read-only": typeBoolean, "discard-changes": typeString | typeBoolean,
	"autoloader-suffix": typeString, "optimize-autoloader": typeBoolean,
	"strict-psr-autoloader": typeBoolean, "prepend-autoloader": typeBoolean,
	"classmap-authoritative": typeBoolean, "apcu-autoloader": typeBoolean,
	"github-domains": typeArray, "github-expose-hostname": typeBoolean,
	"gitlab-domains": typeArray, "forgejo-domains": typeArray, "bitbucket-oauth": typeObject,
	"use-github-api": typeBoolean, "archive-format": typeString, "archive-dir": typeString,
	"htaccess-protect": typeBoolean, "sort-packages": typeBoolean, "lock": typeBoolean,
	"platform-check": typeBoolean | typeString, "bump-after-update": typeString | typeBoolean,
	"allow-missing-requirements": typeBoolean, "update-with-minimal-changes": typeBoolean,
}

// castIntegers are the `config` integer members Config::get casts with (int) or (string) at
// 2.11.4 (Config.php:431-462), so an integral float, which the schema check reads as an integer,
// is one Composer uses. process-timeout is not cast, and ProcessExecutor::setTimeout(int) refuses
// a positive float under strict_types.
var castIntegers = map[string]bool{"cache-ttl": true, "cache-files-ttl": true, "cache-files-maxsize": true}

// usedIntegralFloat reports whether value, the raw value of the `config` member key, is an
// integral float Composer uses as an integer: for a member castIntegers names, or a
// process-timeout of zero or less, which Config::get returns as the integer 0 from
// max(0, value), so no float reaches ProcessExecutor::setTimeout (Config.php:387-389 at 2.11.4).
func usedIntegralFloat(key string, value []byte) bool {
	if !integralFloat(value) {
		return false
	}
	if key == "process-timeout" {
		number, _ := strconv.ParseFloat(string(value), 64)
		return number <= 0
	}
	return castIntegers[key]
}

// integralFloat reports whether raw is a JSON number json_decode makes a float that
// JsonFile::validateJsonSchema's json_encode round trip (JsonFile.php:260 at 2.11.4) turns into
// an integer: finite and integral, written without an exponent by json_encode, which with
// serialize_precision -1 uses one only from 1e17 up (zend_gcvt in Zend/zend_strtod.c), so below
// 1e17. Negative zero is one too: zend_gcvt writes it as `-0`, which json_decode makes the
// integer 0 (zend_strtod.c and ext/json/json_scanner.re at PHP 8.4).
func integralFloat(raw []byte) bool {
	if len(raw) == 0 || raw[0] != '-' && (raw[0] < '0' || raw[0] > '9') {
		return false
	}
	value, err := strconv.ParseFloat(string(raw), 64)
	return err == nil && math.Trunc(value) == value && math.Abs(value) < 1e17
}

// configMemberEnums are the members of the schema's `config` object at 2.11.4 with an `enum` and
// no `type`, and the strings each allows.
var configMemberEnums = map[string][]string{
	"gitlab-protocol": {"git", "http", "https"},
	"bin-compat":      {"auto", "full", "proxy", "symlink"},
}

// typeOf is the JSON type of a raw value, 0 for null and for a number that is not a PHP integer.
func typeOf(raw []byte) jsonType {
	switch {
	case len(raw) == 0:
		return 0
	case raw[0] == '"':
		return typeString
	case raw[0] == '[':
		return typeArray
	case raw[0] == '{':
		return typeObject
	case raw[0] == 't' || raw[0] == 'f':
		return typeBoolean
	case raw[0] == 'n':
		return 0
	}
	// json_decode makes a number with a fraction or an exponent, or one past PHP_INT_MAX or
	// PHP_INT_MIN, a float.
	if _, err := strconv.ParseInt(string(raw), 10, 64); err == nil {
		return typeInteger
	}
	return 0
}

// schemaResult is what the schema check decided about a composer.json.
type schemaResult int

const (
	// schemaPassed: every member checked has a type the schema allows.
	schemaPassed schemaResult = iota
	// schemaRefused: a member checked has a type the schema does not allow, so Composer refuses
	// the file.
	schemaRefused
	// schemaUndecided: an object has more keys with a value of the wrong type than are tracked,
	// so whether the last value of each is of the right type is not known.
	schemaUndecided
)

// checkManifestSchema checks the types of a composer.json's top-level and `config` members, as
// the comment at the top of this file describes. top is a JSON object json_decode decodes. The
// last of a repeated key is checked, as json_decode keeps it.
func checkManifestSchema(top []byte) schemaResult {
	result := checkMemberTypes(top, manifestMemberTypes, nil)
	config := jsonscan.Member(top, "config")
	if result != schemaPassed || len(config) == 0 || config[0] != '{' {
		return result
	}
	if result = checkMemberTypes(config, configMemberTypes, configMemberEnums); result != schemaPassed {
		return result
	}
	for _, rule := range []struct {
		key       string
		valueType jsonType
	}{{"allow-plugins", typeBoolean}, {"preferred-install", typeString}} {
		value := jsonscan.Member(config, rule.key)
		if len(value) == 0 || value[0] != '{' {
			continue
		}
		all, decided := phpValuesAll(value, func(raw []byte) bool { return typeOf(raw) == rule.valueType })
		switch {
		case !decided:
			return schemaUndecided
		case !all:
			return schemaRefused
		}
	}
	return schemaPassed
}

// checkMemberTypes checks the last value of each member of the object raw that types or enums
// names. Both have a fixed set of keys, so tracking the last value of each is bounded.
func checkMemberTypes(raw []byte, types map[string]jsonType, enums map[string][]string) schemaResult {
	last := map[string][]byte{}
	jsonscan.Members(raw, func(key string, value []byte) bool {
		_, typed := types[key]
		_, enumerated := enums[key]
		if typed || enumerated {
			last[key] = value
		}
		return true
	})
	for key, value := range last {
		if allowed, typed := types[key]; typed && typeOf(value)&allowed == 0 &&
			!usedIntegralFloat(key, value) {
			return schemaRefused
		}
		if allowed, enumerated := enums[key]; enumerated {
			text, isString := jsonString(value)
			found := false
			for _, candidate := range allowed {
				found = found || isString && text == candidate
			}
			if !found {
				return schemaRefused
			}
		}
	}
	return schemaPassed
}

// A Composer home's config.json is merged by Factory::createConfig, which only warns about one
// outside the schema, and Config::merge reads its `config` and `repositories` members
// (Factory.php:189-190, Config.php:203-345 at 2.11.4). Then Factory::createConfig and
// Factory::createComposer read the merged values, in BaseIO::loadConfiguration, Config::get,
// createHttpDownloader, RootPackageLoader's repositories and the downloaders, all before any plugin
// or composer.lock is loaded, and many of those throw on a value they do not expect: an integer
// `config` key passed to setSourceOfConfigValue(string) under strict_types, a non-array
// `github-oauth` passed to array_merge, a `github-oauth` token that is not a string, a `bin-compat`
// outside its enum, a `{$name}` reference that refers back to itself, a `cafile` that is not a
// readable CA bundle, a `cache-files-maxsize` string Config::get cannot parse, a repository without
// a type. homeConfigMayStop does not model those: it takes a small set of forms it checked as ones
// Composer does not stop on, and any other form makes the layer opaque.

// homeConfigStringLists are the `config` members Config::merge and BaseIO::loadConfiguration read
// as a list of strings, with array_merge, array_unique and in_array (Config.php:212-214,
// BaseIO.php:135-167 at 2.11.4), so any PHP array of strings is a form checked.
var homeConfigStringLists = map[string]bool{"github-protocols": true, "secure-svn-domains": true,
	"github-domains": true, "gitlab-domains": true, "forgejo-domains": true}

// homeConfigMayStop reports whether Composer may stop on a Composer home's config.json, the
// JSON object top, before it loads any plugin or composer.lock. These forms are checked, and any
// other is one it may stop on:
//   - a `config` that is an object, or one that is not a list with elements, which Config::merge
//     skips;
//   - each `config` member a key composer-schema.json lists, so not `home`, which moves the
//     Composer home and its global plugins, and not an integer key; `lock` and `allow-plugins` are
//     left to readConfig, and a `preferred-install` array is one preferredInstallMayStop
//     checked;
//   - a scalar value of a type the schema allows that is not a string, an integral float for the
//     members castIntegers names included, other than a negative or float `cache-files-maxsize`;
//   - a string of a type the schema allows that has no `{$`, which Config::get expands from other
//     members, and no NUL byte, which PHP's filesystem functions refuse, and is not a non-empty `cafile` or `capath`, which createHttpDownloader opens, or a
//     `cache-files-maxsize` outside the size grammar Config::get parses; for `bin-compat` and
//     `gitlab-protocol`, one
//     of its enum strings;
//   - for a member homeConfigStringLists names, a PHP array of strings, and for any other member
//     the schema types as an object or a list, an empty array;
//   - a `repositories` PHP's empty() takes as empty, or a PHP array whose every entry is `false` or an
//     object with one member whose value is `false`, which Config::merge takes as disabling a
//     repository by name.
//
// The last of a repeated key is checked, as json_decode keeps it.
func homeConfigMayStop(top []byte) bool {
	if repositories := jsonscan.Member(top, "repositories"); repositories != nil &&
		!phpEmpty(repositories) {
		if !phpArray(repositories) {
			return true
		}
		all, decided := phpValuesAll(repositories, func(value []byte) bool {
			if string(value) == "false" {
				return true
			}
			members, exceeded, ok := orderedMembers(value, 1)
			return ok && !exceeded && len(members) == 1 && string(members[0].value) == "false"
		})
		if !all || !decided {
			return true
		}
	}
	config := jsonscan.Member(top, "config")
	if config == nil || phpEmpty(config) {
		return false
	}
	// Config::merge skips a `config` that is not an array (Config.php:203 at 2.11.4), and a list
	// with elements enters the merge with integer keys.
	if config[0] == '[' {
		return true
	}
	if config[0] != '{' {
		return false
	}
	stops := false
	jsonscan.Members(config, func(key string, _ []byte) bool {
		_, typed := configMemberTypes[key]
		_, enumerated := configMemberEnums[key]
		stops = !typed && !enumerated
		return !stops
	})
	if stops {
		return true
	}
	last := map[string][]byte{}
	jsonscan.Members(config, func(key string, value []byte) bool {
		last[key] = value
		return true
	})
	for key, value := range last {
		if homeConfigValueMayStop(key, value) {
			return true
		}
	}
	return false
}

// homeConfigValueMayStop reports whether value, the last value of the config.json `config` member
// key, a key the schema lists, is outside the forms homeConfigMayStop describes.
func homeConfigValueMayStop(key string, value []byte) bool {
	if key == "lock" || key == "allow-plugins" {
		return false
	}
	if allowed, enumerated := configMemberEnums[key]; enumerated {
		text, isString := jsonString(value)
		for _, candidate := range allowed {
			if isString && text == candidate {
				return false
			}
		}
		return true
	}
	if maxSizeNumberMayStop(key, value) {
		return true
	}
	allowed := configMemberTypes[key]
	valueType := typeOf(value)
	switch valueType {
	case typeString:
		text, ok := jsonString(value)
		return !ok || allowed&typeString == 0 || configStringMayStop(key, text)
	case typeArray, typeObject:
		if allowed&(typeArray|typeObject) == 0 {
			return true
		}
		if homeConfigStringLists[key] {
			return stringValues(value) != schemaPassed
		}
		if key == "preferred-install" {
			return preferredInstallMayStop(value)
		}
		return !phpEmptyArray(value)
	case 0:
		return !usedIntegralFloat(key, value)
	}
	return valueType&allowed == 0
}

// configStringMayStop reports whether Composer may stop on the string text as the value of the
// `config` member key, in a config.json or a composer.json: one with `{$`, which Config::get
// expands from other members and which can refer back to itself, a non-empty `cafile` or `capath`,
// which createHttpDownloader opens and refuses when it is not a readable CA bundle or directory
// (StreamContextFactory.php:230-236 at 2.11.4), or a `cache-files-maxsize` outside the size
// grammar Config::get parses it with and refuses outside of (Config.php:434-438) when
// FileDownloader's constructor collects the cache. A string with a NUL byte, which PHP's
// filesystem functions refuse with a ValueError, such as the mkdir Factory::createConfig makes of
// cache-dir (Factory.php:193-205), is one Composer may stop on for any key.
func configStringMayStop(key, text string) bool {
	return strings.Contains(text, "{$") || strings.ContainsRune(text, 0) ||
		(key == "cafile" || key == "capath") && text != "" ||
		key == "cache-files-maxsize" && !maxSizeGrammar.MatchString(text)
}

// maxSizeGrammar is Config::get's `/^\s*([0-9.]+)\s*(?:([kmg])(?:i?b)?)?\s*$/i` for
// cache-files-maxsize, matched as PCRE does without the `u` flag: `\s` as the six ASCII spaces
// and the case folded as ASCII. A trailing newline `$` also allows is one of those spaces.
var maxSizeGrammar = regexp.MustCompile(
	`^[\t\n\v\f\r ]*[0-9.]+[\t\n\v\f\r ]*(?:[kKmMgG](?:[iI]?[bB])?)?[\t\n\v\f\r ]*$`)

// maxSizeNumberMayStop reports whether value, the raw value of the `config` member key, is a
// `cache-files-maxsize` number Composer may stop on when FileDownloader's constructor collects the
// cache: a negative integer, which the schema allows and Config::get refuses, as its size grammar
// has no sign, or any float, which Config::get casts with (string), at PHP's precision of 14
// digits, so 1e14 and up has an exponent the grammar refuses (Config.php:434-438 at 2.11.4). Only
// the float forms that pass are not told apart. The integer `-0`, which json_decode makes the
// integer 0, is not negative.
func maxSizeNumberMayStop(key string, value []byte) bool {
	if key != "cache-files-maxsize" || len(value) == 0 {
		return false
	}
	_, isInteger := parseJSONInteger(value)
	return value[0] == '-' && string(value) != "-0" ||
		!isInteger && (value[0] == '-' || value[0] >= '0' && value[0] <= '9')
}

// parseJSONInteger returns the raw JSON value as an integer, and reports false for any other
// value, such as a float or a string.
func parseJSONInteger(raw []byte) (int64, bool) {
	value, err := strconv.ParseInt(strings.TrimSpace(string(raw)), 10, 64)
	return value, err == nil
}

// credentialMaps are the `config` members BaseIO::loadConfiguration walks by key before any
// plugin or composer.lock is loaded, passing each key to checkAndSetAuthentication(string), a
// TypeError under strict_types for a key json_decode stores as an integer (BaseIO.php:95,116-208
// and Factory.php:362-365 at 2.11.4). The schema names no rule for their keys, so it allows one.
var credentialMaps = map[string]bool{"bitbucket-oauth": true, "github-oauth": true,
	"gitlab-oauth": true, "gitlab-token": true, "forgejo-token": true, "http-basic": true,
	"bearer": true, "custom-headers": true, "client-certificate": true}

// manifestConfigMayStop reports whether Composer may stop on a composer.json `config` object it
// does not refuse for its schema, before it loads any plugin or composer.lock, in a form the
// schema check does not cover: a member whose key the schema does not list, such as an integer
// key, which Config::merge passes to setSourceOfConfigValue(string), a TypeError under
// strict_types (Config.php:300,598 at 2.11.4), other than `home`, which Factory::createComposer
// removes before the merge unless it is null (Factory.php:330-334), a `home` of null, a negative
// or float `cache-files-maxsize`, a string configStringMayStop finds, with `cache-files-maxsize` not
// checked when the file's `cache-files-ttl` gives no file cache, a `preferred-install`
// preferredInstallMayStop finds, such as one with an integer key, or an object a member
// credentialMaps names with an integer key. The last of a repeated key is checked, as json_decode
// keeps it.
func manifestConfigMayStop(config []byte) bool {
	stops := false
	last := map[string][]byte{}
	jsonscan.Members(config, func(key string, value []byte) bool {
		_, typed := configMemberTypes[key]
		_, enumerated := configMemberEnums[key]
		if key != "home" && !typed && !enumerated {
			stops = true
			return false
		}
		// The keys are the schema's, a fixed set, so the map is bounded.
		last[key] = value
		return true
	})
	if stops {
		return true
	}
	// A cache-files-ttl of zero or less, which this composer.json sets last, as no later file
	// merges one, makes Factory::createDownloadManager create no file cache, so FileDownloader
	// never reads cache-files-maxsize (Factory.php:518 and FileDownloader.php:108-110 at 2.11.4).
	// A JSON integer, or an integral float, which Config::get casts with (int), is taken as one.
	noFileCache := false
	if raw, found := last["cache-files-ttl"]; found {
		if ttl, isInteger := parseJSONInteger(raw); isInteger {
			noFileCache = ttl <= 0
		} else if integralFloat(raw) {
			ttl, _ := strconv.ParseFloat(string(raw), 64)
			noFileCache = ttl <= 0
		}
	}
	for key, value := range last {
		if key == "cache-files-maxsize" && noFileCache {
			continue
		}
		if key == "home" {
			// isset() is false for null, so Factory::createComposer does not remove it, and
			// Config::get('home') passes null to Platform::expandPath(string), a TypeError
			// createGlobalComposer does not catch (Factory.php:330-335,447,507 and
			// Config.php:468 at 2.11.4).
			if jsonscan.Null(value) {
				return true
			}
			continue
		}
		if text, isString := jsonString(value); isString && configStringMayStop(key, text) ||
			maxSizeNumberMayStop(key, value) ||
			key == "preferred-install" && preferredInstallMayStop(value) ||
			credentialMaps[key] && integerKeyed(value) {
			return true
		}
	}
	return false
}

// repositoryTypeMayStop reports whether a composer.json's `repositories`, the last of a repeated
// key, has an entry Composer may stop on when RootPackageLoader::load creates the root package's
// repositories, before Factory::createComposer loads any plugin (Factory.php:401,457,
// RootPackageLoader.php:201, RepositoryFactory.php:102,151-171 and RepositoryManager.php:129-146
// at 2.11.4): an object whose `type`, the last of a repeated key, is the string `pear`, whose
// PearRepository constructor always throws (PearRepository.php:28-30), or `artifact`, whose
// ArtifactRepository constructor throws when PHP has no zip extension, which the table cannot
// see (ArtifactRepository.php:42-47). Config::merge stores every such entry, as it disables a
// repository only for `false` or a one-member object whose value is `false`, and no file that
// sets `repositories` is merged after a composer.json (Config.php:305-345). An object
// `repositories` with more keys of such an entry than phpValuesAll tracks is taken as one that may
// stop. Any other repository type or form is a schema rule this table does not check.
func repositoryTypeMayStop(top []byte) bool {
	repositories := jsonscan.Member(top, "repositories")
	if !phpArray(repositories) {
		return false
	}
	all, decided := phpValuesAll(repositories, func(entry []byte) bool {
		if len(entry) == 0 || entry[0] != '{' {
			return true
		}
		repositoryType, _ := jsonString(jsonscan.Member(entry, "type"))
		return repositoryType != "pear" && repositoryType != "artifact"
	})
	return !all || !decided
}

// integerKeyed reports whether value is a JSON object with a key json_decode stores as an integer,
// a repeated key included.
func integerKeyed(value []byte) bool {
	if len(value) == 0 || value[0] != '{' {
		return false
	}
	found := false
	jsonscan.Members(value, func(key string, _ []byte) bool {
		found = phpIntegerKey(key)
		return !found
	})
	return found
}

// preferredInstallMayStop reports whether value, a `preferred-install` that is a PHP array, is
// outside the forms checked: an empty array, or an object whose keys json_decode keeps as strings
// and whose values, the last of a repeated key, are strings. Factory::createDownloadManager passes any array to
// DownloadManager::setPreferences, and resolvePackageInstallPreference passes each key to
// preg_quote for every package it installs, a TypeError under strict_types for an integer key,
// as a list has (Factory.php:526-541 and DownloadManager.php:394-397 at 2.11.4).
func preferredInstallMayStop(value []byte) bool {
	if !phpArray(value) || phpEmptyArray(value) {
		return false
	}
	if value[0] != '{' {
		return true
	}
	// A repeated key keeps its last value, as checkManifestSchema reads it, and its key whatever
	// the value, so every key is checked and only the last values.
	return integerKeyed(value) || stringValues(value) != schemaPassed
}
