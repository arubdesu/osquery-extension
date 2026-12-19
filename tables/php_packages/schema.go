package php_packages

import (
	"math"
	"strconv"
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
// a float under strict_types.
var castIntegers = map[string]bool{"cache-ttl": true, "cache-files-ttl": true, "cache-files-maxsize": true}

// integralFloat reports whether raw is a JSON number json_decode makes a float that
// JsonFile::validateJsonSchema's json_encode round trip (JsonFile.php:260 at 2.11.4) turns into
// an integer: finite and integral, written without an exponent by json_encode, so below 1e14, and
// not negative zero.
func integralFloat(raw []byte) bool {
	if len(raw) == 0 || raw[0] != '-' && (raw[0] < '0' || raw[0] > '9') {
		return false
	}
	value, err := strconv.ParseFloat(string(raw), 64)
	return err == nil && math.Trunc(value) == value && math.Abs(value) < 1e14 &&
		!(value == 0 && math.Signbit(value))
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
	config := lastMember(top, "config")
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
		value := lastMember(config, rule.key)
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
	jsonMembers(raw, func(key string, value []byte) bool {
		_, typed := types[key]
		_, enumerated := enums[key]
		if typed || enumerated {
			last[key] = value
		}
		return true
	})
	for key, value := range last {
		if allowed, typed := types[key]; typed && typeOf(value)&allowed == 0 &&
			!(castIntegers[key] && integralFloat(value)) {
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

// homeConfigTypes are the `config` members a Composer home's config.json is checked for, and the
// JSON types each allows. Factory::createConfig only warns about a config.json outside the schema
// and merges it with Config::merge, and then Factory::createConfig and Factory::createComposer
// read members such as `home`, `cache-dir`, `vendor-dir` and `process-timeout` with Config::get,
// all before any plugin or composer.lock is loaded (Factory.php:189-211,335-364 at 2.11.4). A
// member of a type outside the schema can stop Composer there: Config::merge passes the value of
// keys such as `github-oauth`, `http-basic` or `audit` to array_merge (Config.php:205-241),
// Config::get casts a path such as `cache-dir` with (string), which warns on an array
// (Config.php:391), and ProcessExecutor::setTimeout(int) refuses a `process-timeout` that is not
// an integer under strict_types. So every schema `config` member is checked for its type, a JSON
// object and a list taken as the same PHP array, as JsonFile::read decodes them alike. `lock` and
// `allow-plugins` are left to readConfig, as Config::get casts `lock` and an `allow-plugins` of
// another type is read as unknown on its own. `home`, which the schema does not list, is allowed
// no type: Factory::createComposer ignores it only in a composer.json (Factory.php:330-334), so in
// config.json it moves the Composer home that Factory::createGlobalComposer and its global plugins
// come from. A rule below a member's type, such as an `audit.ignore` that is not an array or a
// list inside `github-domains`, is not checked, as in a composer.json.
var homeConfigTypes = func() map[string]jsonType {
	types := map[string]jsonType{"home": 0}
	for key, allowed := range configMemberTypes {
		if key == "lock" || key == "allow-plugins" {
			continue
		}
		if allowed&(typeArray|typeObject) != 0 {
			allowed |= typeArray | typeObject
		}
		types[key] = allowed
	}
	return types
}()

// homeConfigMayStop reports whether a Composer home's config.json `config` object has a member
// homeConfigTypes names with a type it does not allow, the last of a repeated key checked.
func homeConfigMayStop(config []byte) bool {
	return checkMemberTypes(config, homeConfigTypes, nil) != schemaPassed
}
