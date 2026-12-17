package conda_packages

import (
	"bytes"
	"strings"
	"unicode/utf8"
)

// conda lists an environment by building a PrefixRecord from each record it read:
// PrefixData.iter_records returns the values of a PrefixRecordDict, whose __getitem__ calls
// PrefixRecord(**record) (conda/core/prefix_data.py at 26.11.0), and conda list sorts them all
// (conda/cli/main_list.py). Entity.__init__ boxes and validates each field the record states
// (conda/auxlib/entity.py), so a field whose value conda's field type cannot box raises, and conda
// lists nothing in that environment. recordFieldsVerdict checks every field PrefixRecord and its
// parents declare that parseRecord does not decide itself, and sorts each value into one of three
// verdicts: a form conda is known to accept, one it is known to refuse, and one this table does
// not model, such as a noarch string conda's boolify reads, which is left unchecked. A key
// PrefixRecord does not declare is ignored, as Entity.__init__ reads only its fields.

// fieldVerdict is what recordFieldsVerdict and fieldValueVerdict made of a record's fields.
type fieldVerdict int

const (
	// fieldAccepted is a form conda's field type is known to box and validate.
	fieldAccepted fieldVerdict = iota
	// fieldUnchecked is a form conda may accept that this table does not model. The record is
	// listed, incomplete, and its siblings are not affected.
	fieldUnchecked
	// fieldRefused is a form conda is known to raise for, so conda cannot list the environment.
	fieldRefused
)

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
	// validation raises for a falsy one. Its box also divides an int over 253402300799 by 1000,
	// which raises OverflowError when the quotient is past the largest float, see timestampVerdict.
	fieldNumber
	// fieldStringList is a ListField of str. Its box makes a tuple of any iterable that is not a
	// string, so it accepts an array whose items are all strings, and an object, whose keys, all
	// strings in JSON, are the items. Its validation raises for any other item.
	fieldStringList
	// fieldFeatures is a _FeaturesField, whose box splits a string, and otherwise calls strip on
	// each item of an iterable, an array's items or an object's keys, so a null, a number or an
	// item that is not a string raises.
	fieldFeatures
	// fieldMap is a MapField, which accepts an object, and boxes a null as an empty map.
	fieldMap
	// fieldPathsData and fieldLink are a ComposableField of an Entity, PathsData or Link, which
	// builds the Entity from an object's members, see entityVerdict.
	fieldPathsData
	fieldLink
	// fieldNoarch is a NoarchField: NoarchType.coerce (conda/models/enums.py at 26.11.0) reads a
	// boolean as generic or none, and "python" and "generic" as themselves.
	fieldNoarch
	// fieldPackageType is a PackageTypeField, an EnumField of PackageType's values.
	fieldPackageType
	// fieldPlatform is the legacy platform, an EnumField of Platform's values and names.
	fieldPlatform
)

// recordField is one field of PrefixRecord that recordFieldsVerdict checks.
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
	{key: "files", kind: fieldStringList},
	{key: "paths_data", kind: fieldPathsData, nullable: true},
	{key: "link", kind: fieldLink},
	{key: "auth", kind: fieldString, nullable: true},
}

// selfKey is a key PrefixRecord(**record) cannot take: PackageRecord.__init__ is
// `__init__(self, *args, **kwargs)`, so a member named self is a second value for its self
// parameter, and Python raises TypeError.
const selfKey = "self"

// recordFieldKeys are the keys parseRecord keeps the value of for recordFieldsVerdict.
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

// The enum values the enum fields accept. A noarch is also accepted as a boolean.
var (
	// noarchValues are the strings NoarchType.coerce reads as a NoarchType after str.lower
	// (conda/models/enums.py at 26.11.0). fieldValueVerdict lowercases an ASCII string first.
	noarchValues = map[string]bool{"python": true, "generic": true}
	// packageTypeValues are PackageType's values and names (conda/models/enums.py at 26.11.0),
	// as EnumField.box reads either.
	packageTypeValues = map[string]bool{"noarch_generic": true, "noarch_python": true,
		"virtual_private_env": true, "virtual_python_wheel": true,
		"virtual_python_egg_manageable": true, "virtual_python_egg_unmanageable": true,
		"virtual_python_egg_link": true, "virtual_system": true,
		"NOARCH_GENERIC": true, "NOARCH_PYTHON": true, "VIRTUAL_PRIVATE_ENV": true,
		"VIRTUAL_PYTHON_WHEEL": true, "VIRTUAL_PYTHON_EGG_MANAGEABLE": true,
		"VIRTUAL_PYTHON_EGG_UNMANAGEABLE": true, "VIRTUAL_PYTHON_EGG_LINK": true,
		"VIRTUAL_SYSTEM": true}
	// platformValues are Platform's values and names (conda/models/enums.py at 26.11.0), as
	// EnumField reads either.
	platformValues = map[string]bool{"freebsd": true, "linux": true, "win32": true, "win": true,
		"openbsd5": true, "openbsd": true, "darwin": true, "osx": true, "zos": true,
		"emscripten": true, "wasi": true}
)

// recordFieldsVerdict reports whether PrefixRecord can box each field of recordFields a record
// states, values holding the raw JSON of each key in recordFieldKeys, absent keys holding nil. One
// refused field refuses the record, as conda raises for it whatever the other fields hold, and
// otherwise one unchecked field leaves the record unchecked.
func recordFieldsVerdict(values map[string][]byte) fieldVerdict {
	if values[selfKey] != nil {
		return fieldRefused
	}
	verdict := fieldAccepted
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
				return fieldRefused
			}
			continue
		}
		switch fieldValueVerdict(field.kind, raw) {
		case fieldRefused:
			return fieldRefused
		case fieldUnchecked:
			verdict = fieldUnchecked
		}
	}
	return verdict
}

// verdictOf is fieldAccepted when accepted, and fieldRefused otherwise.
func verdictOf(accepted bool) fieldVerdict {
	if accepted {
		return fieldAccepted
	}
	return fieldRefused
}

// fieldValueVerdict reports whether a field of kind accepts raw, a JSON value that is not null.
func fieldValueVerdict(kind fieldKind, raw []byte) fieldVerdict {
	isBool := bytes.Equal(raw, []byte("true")) || bytes.Equal(raw, []byte("false"))
	switch kind {
	case fieldString:
		return verdictOf(raw[0] != '{' && raw[0] != '[')
	case fieldInteger:
		return verdictOf(isBool || jsonIntegerRe.Match(raw))
	case fieldNumber:
		if isBool {
			return fieldAccepted
		}
		return timestampVerdict(raw)
	case fieldStringList:
		return verdictOf(raw[0] == '{' || (raw[0] == '[' && jsonAllStrings(raw)))
	case fieldFeatures:
		return verdictOf(raw[0] == '"' || raw[0] == '{' || (raw[0] == '[' && jsonAllStrings(raw)))
	case fieldMap:
		return verdictOf(raw[0] == '{')
	case fieldPathsData:
		return entityVerdict(raw, pathsDataFields, false)
	case fieldLink:
		return entityVerdict(raw, linkFields, false)
	case fieldNoarch:
		return noarchVerdict(raw, isBool)
	case fieldPackageType:
		return verdictOf(enumValue(raw, packageTypeValues))
	case fieldPlatform:
		return verdictOf(enumValue(raw, platformValues))
	}
	return fieldRefused
}

// Integer timestamps: TimestampField._make_seconds divides an int over 253402300799 by 1000 with
// Python's true division (conda/models/records.py at 26.11.0), which raises OverflowError when the
// quotient is past the largest float, about 1.7977e308, and Entity.__init__ does not catch it. So
// a positive int of at most maxSafeTimestampDigits digits, under 1e311, is boxed, one of
// minRefusedTimestampDigits digits or more, at least 1e312, raises, and one between, whose result
// depends on where the float rounding falls, is left unchecked.
const (
	maxSafeTimestampDigits    = 311
	minRefusedTimestampDigits = 313
)

// timestampVerdict reports whether a TimestampField boxes raw, a JSON value that is not null or a
// boolean. A float, which json.loads reads as a float, inf for one past the largest, is boxed, as
// dividing a float never raises. A negative int is not divided. Any other value, a string, an
// object or an array, raises: a truthy one is compared with an int, which raises TypeError, and a
// falsy one fails validation.
func timestampVerdict(raw []byte) fieldVerdict {
	if raw[0] != '-' && (raw[0] < '0' || raw[0] > '9') {
		return fieldRefused
	}
	if !jsonIntegerRe.Match(raw) || raw[0] == '-' {
		return fieldAccepted
	}
	switch {
	case len(raw) <= maxSafeTimestampDigits:
		return fieldAccepted
	case len(raw) >= minRefusedTimestampDigits:
		return fieldRefused
	}
	return fieldUnchecked
}

// noarchVerdict reports whether a NoarchField boxes raw, a JSON value that is not null.
// NoarchType.coerce reads a boolean as generic or none, and lowercases a string, reading `python`
// and `generic` as themselves and any other string with boolify (conda/models/enums.py at
// 26.11.0), which this table does not model, so such a string, or one that is not ASCII, whose
// lowercase form Go and Python may differ on, is left unchecked. A number, an object or an array
// is passed to EnumField.box, which raises for each.
func noarchVerdict(raw []byte, isBool bool) fieldVerdict {
	if isBool {
		return fieldAccepted
	}
	if raw[0] != '"' {
		return fieldRefused
	}
	if len(raw) > 64 {
		return fieldUnchecked
	}
	value, _ := jsonString(raw)
	for index := 0; index < len(value); index++ {
		if value[index] >= utf8.RuneSelf {
			return fieldUnchecked
		}
	}
	if noarchValues[strings.ToLower(value)] {
		return fieldAccepted
	}
	return fieldUnchecked
}

// enumValue reports whether raw is a JSON string that is one of values. Every value is ASCII, and
// JSON writes an ASCII byte in at most 6 bytes, as a `\u00XX` escape, so a raw string longer than
// the quotes and 6 bytes for each byte of the longest value, see maxEnumRawLen, decodes to no value
// and is not decoded.
func enumValue(raw []byte, values map[string]bool) bool {
	if len(raw) > maxEnumRawLen(values) {
		return false
	}
	if len(raw) >= 2 && raw[0] == '"' && bytes.IndexByte(raw, '\\') < 0 {
		// A valid JSON string without an escape is its own text, looked up without a copy.
		return values[string(raw[1:len(raw)-1])]
	}
	value, isString := jsonString(raw)
	return isString && values[value]
}

// maxEnumRawLen is the longest JSON string that can decode to one of values, all ASCII: the two
// quotes and a 6-byte `\u00XX` escape for each byte of the longest value.
func maxEnumRawLen(values map[string]bool) int {
	longest := 0
	for value := range values {
		longest = max(longest, len(value))
	}
	return 2 + 6*longest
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
