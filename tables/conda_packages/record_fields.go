package conda_packages

import "bytes"

// conda lists an environment by building a PrefixRecord from each record it read:
// PrefixData.iter_records returns the values of a PrefixRecordDict, whose __getitem__ calls
// PrefixRecord(**record) (conda/core/prefix_data.py at 26.11.0), and conda list sorts them all
// (conda/cli/main_list.py). Entity.__init__ boxes and validates each field the record states
// (conda/auxlib/entity.py), so a field whose value conda's field type cannot box raises, and conda
// lists nothing in that environment. recordFieldsBoxable checks every field PrefixRecord and its
// parents declare that parseRecord does not decide itself, an allowlist of the JSON forms each
// field type is known to accept. A form conda may accept that is not listed, such as a depends
// object, whose keys a ListField takes as its items, or a noarch string boolify reads, such as
// "yes", makes the record unparsed too. A key PrefixRecord does not declare is ignored, as
// Entity.__init__ reads only its fields.

// fieldKind is the conda field type a record field is, as declared in PackageRecord, SolvedRecord
// and PrefixRecord (conda/models/records.py at 26.11.0), and so the JSON forms it accepts.
type fieldKind int

const (
	// fieldString is a StringField, whose box turns a number, a boolean included, into str() of
	// it, and whose validation raises ValidationError for an object or an array.
	fieldString fieldKind = iota
	// fieldInteger is an IntegerField, which accepts an int, a boolean included, and raises for
	// any other value, a float included.
	fieldInteger
	// fieldNumber is a TimestampField, a NumberField, which accepts an int or a float, a boolean
	// included. Its box compares any other truthy value with an int, which raises TypeError, and
	// validation raises for a falsy one.
	fieldNumber
	// fieldStringList is a ListField of str, which accepts an array whose items are all strings.
	fieldStringList
	// fieldList is PrefixRecord's files, a ListField of str whose items this table does not read,
	// so only an array is accepted, and its items are not checked.
	fieldList
	// fieldFeatures is a _FeaturesField, whose box splits a string, and otherwise calls strip on
	// each item, so a null, a number or an item that is not a string raises.
	fieldFeatures
	// fieldMap is a MapField, which accepts an object, and boxes a null as an empty map.
	fieldMap
	// fieldEntity is a ComposableField of an Entity, paths_data or link, which builds the Entity
	// from an object's members. This table does not decode them, so only an object is accepted,
	// and its members are not checked.
	fieldEntity
	// fieldNoarch is a NoarchField: NoarchType.coerce (conda/models/enums.py at 26.11.0) reads a
	// boolean as generic or none, and "python" and "generic" as themselves.
	fieldNoarch
	// fieldPackageType is a PackageTypeField, an EnumField of PackageType's values.
	fieldPackageType
	// fieldPlatform is the legacy platform, an EnumField of Platform's values and names.
	fieldPlatform
)

// recordField is one field of PrefixRecord that recordFieldsBoxable checks.
type recordField struct {
	key string
	// alias is the key Entity.__init__ reads when key is absent, or "".
	alias string
	kind  fieldKind
	// required is a field Entity.__init__ re-raises a ValidationError for when its value is null.
	required bool
	// nullable is a field whose validation accepts null. A null in a field that is neither
	// required nor nullable raises ValidationError, which Entity.__init__ catches and leaves the
	// field unset, but only for a value stated under the field's own key: under its alias, the
	// check looks up the key, which raises KeyError.
	nullable bool
}

// recordFields are the fields PackageRecord, SolvedRecord and PrefixRecord declare
// (conda/models/records.py at 26.11.0), but name, version, build, build_number and channel, which
// parseRecord decides itself. Their parents, DictSafeMixin and Entity, declare none.
var recordFields = []recordField{
	{key: "subdir", kind: fieldString},
	{key: "fn", alias: "filename", kind: fieldString},
	{key: "md5", kind: fieldString, nullable: true},
	{key: "legacy_bz2_md5", kind: fieldString, nullable: true},
	{key: "legacy_bz2_size", kind: fieldInteger, nullable: true},
	{key: "url", kind: fieldString, nullable: true},
	{key: "sha256", kind: fieldString, nullable: true},
	{key: "arch", kind: fieldString, nullable: true},
	{key: "platform", kind: fieldPlatform, nullable: true},
	{key: "depends", kind: fieldStringList, required: true},
	{key: "constrains", kind: fieldStringList, required: true},
	{key: "flags", kind: fieldStringList},
	{key: "extra_depends", kind: fieldMap, nullable: true},
	{key: "track_features", kind: fieldFeatures},
	{key: "features", kind: fieldFeatures},
	{key: "noarch", kind: fieldNoarch, nullable: true},
	{key: "preferred_env", kind: fieldString, nullable: true},
	{key: "python_site_packages_path", kind: fieldString, nullable: true},
	{key: "license", kind: fieldString, nullable: true},
	{key: "license_family", kind: fieldString, nullable: true},
	{key: "package_type", kind: fieldPackageType, nullable: true},
	{key: "timestamp", kind: fieldNumber},
	{key: "indexed_timestamp", kind: fieldNumber},
	{key: "date", kind: fieldString},
	{key: "size", kind: fieldInteger},
	{key: "requested_spec", kind: fieldString},
	{key: "_requested_specs", alias: "requested_specs", kind: fieldStringList, nullable: true},
	{key: "package_tarball_full_path", kind: fieldString},
	{key: "extracted_package_dir", kind: fieldString},
	{key: "files", kind: fieldList},
	{key: "paths_data", kind: fieldEntity, nullable: true},
	{key: "link", kind: fieldEntity},
	{key: "auth", kind: fieldString, nullable: true},
}

// selfKey is a key PrefixRecord(**record) cannot take: PackageRecord.__init__ is
// `__init__(self, *args, **kwargs)`, so a member named self is a second value for its self
// parameter, and Python raises TypeError.
const selfKey = "self"

// recordFieldKeys are the keys parseRecord keeps the value of for recordFieldsBoxable.
var recordFieldKeys = func() map[string]bool {
	keys := map[string]bool{selfKey: true}
	for _, field := range recordFields {
		keys[field.key] = true
		if field.alias != "" {
			keys[field.alias] = true
		}
	}
	return keys
}()

// The enum values the enum fields accept. A noarch is also accepted as a boolean, and NoarchType
// lowercases a string first, which this table does not, so `Python` is not accepted.
var (
	noarchValues = map[string]bool{"python": true, "generic": true}
	// packageTypeValues are PackageType's values (conda/models/enums.py at 26.11.0). EnumField
	// also reads a member's name, such as NOARCH_PYTHON, which this table does not accept.
	packageTypeValues = map[string]bool{"noarch_generic": true, "noarch_python": true,
		"virtual_private_env": true, "virtual_python_wheel": true,
		"virtual_python_egg_manageable": true, "virtual_python_egg_unmanageable": true,
		"virtual_python_egg_link": true, "virtual_system": true}
	// platformValues are Platform's values and names (conda/models/enums.py at 26.11.0), as
	// EnumField reads either.
	platformValues = map[string]bool{"freebsd": true, "linux": true, "win32": true, "win": true,
		"openbsd5": true, "openbsd": true, "darwin": true, "osx": true, "zos": true,
		"emscripten": true, "wasi": true}
)

// recordFieldsBoxable reports whether PrefixRecord can box each field of recordFields a record
// states, values holding the raw JSON of each key in recordFieldKeys, absent keys holding nil.
func recordFieldsBoxable(values map[string][]byte) bool {
	if values[selfKey] != nil {
		return false
	}
	for _, field := range recordFields {
		raw, viaAlias := values[field.key], false
		if raw == nil && field.alias != "" {
			raw, viaAlias = values[field.alias], true
		}
		if raw == nil {
			// An absent field is unset, or takes its default.
			continue
		}
		if jsonNull(raw) {
			if field.nullable || field.kind == fieldMap {
				continue
			}
			if field.required || viaAlias || field.kind == fieldFeatures {
				return false
			}
			continue
		}
		if !fieldValueBoxable(field.kind, raw) {
			return false
		}
	}
	return true
}

// fieldValueBoxable reports whether a field of kind accepts raw, a JSON value that is not null.
func fieldValueBoxable(kind fieldKind, raw []byte) bool {
	isBool := bytes.Equal(raw, []byte("true")) || bytes.Equal(raw, []byte("false"))
	switch kind {
	case fieldString:
		return raw[0] != '{' && raw[0] != '['
	case fieldInteger:
		return isBool || jsonIntegerRe.Match(raw)
	case fieldNumber:
		return isBool || raw[0] == '-' || (raw[0] >= '0' && raw[0] <= '9')
	case fieldStringList:
		return raw[0] == '[' && jsonAllStrings(raw)
	case fieldList:
		return raw[0] == '['
	case fieldFeatures:
		return raw[0] == '"' || (raw[0] == '[' && jsonAllStrings(raw))
	case fieldMap, fieldEntity:
		return raw[0] == '{'
	case fieldNoarch:
		return isBool || enumValue(raw, noarchValues)
	case fieldPackageType:
		return enumValue(raw, packageTypeValues)
	case fieldPlatform:
		return enumValue(raw, platformValues)
	}
	return false
}

// enumValue reports whether raw is a JSON string that is one of values. The longest value is 31
// bytes, so a longer raw value is not decoded.
func enumValue(raw []byte, values map[string]bool) bool {
	if len(raw) > 64 {
		return false
	}
	value, isString := jsonString(raw)
	return isString && values[value]
}

// jsonAllStrings reports whether the valid JSON array array has only strings as items.
func jsonAllStrings(array []byte) bool {
	for index := jsonSpace(array, 1); index < len(array) && array[index] != ']'; {
		if array[index] != '"' {
			return false
		}
		index = jsonSpace(array, jsonSkip(array, index))
		if index < len(array) && array[index] == ',' {
			index = jsonSpace(array, index+1)
		}
	}
	return true
}
