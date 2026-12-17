package conda_packages

import (
	"bytes"
	"math/big"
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
// verdicts: a form conda is known to accept, one it is known to refuse, and one conda may accept
// or refuse, which this table does not model, and which is undecided. A key PrefixRecord does not declare is ignored, as
// Entity.__init__ reads only its fields.

// fieldVerdict is what recordFieldsVerdict and fieldValueVerdict made of a record's fields.
type fieldVerdict int

const (
	// fieldAccepted is a form conda's field type is known to box and validate.
	fieldAccepted fieldVerdict = iota
	// fieldUndecided is a form conda may accept or raise for, as this table does not model how
	// conda reads it, such as a noarch string Python's complex may parse. The record is listed,
	// incomplete, and its siblings are incomplete too, as conda may not list the environment.
	fieldUndecided
	// fieldRefused is a form conda is known to raise for, so conda cannot list the environment.
	fieldRefused
)

// worseVerdict is the verdict of a value made of two parts with verdicts a and b: refused when
// either is, and otherwise the less certain of the two. The verdicts are ordered by how little
// they establish.
func worseVerdict(a, b fieldVerdict) fieldVerdict { return max(a, b) }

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

// clsKey is a key no Entity and no Channel can take as a keyword argument. PrefixRecord(**record)
// calls EntityType.__call__, declared `__call__(cls, *args, **kwargs)`, and ComposableField.box and
// ListField.box build Link, PathsData and PathDataV1 the same way, and a channel object as
// Channel(**value), whose `__new__(cls, *args, **kwargs)` binds cls first too (conda/auxlib/entity.py
// and conda/models/channel.py at 26.11.0). So a member named cls is a second value for the cls
// parameter, and Python raises TypeError before any field is boxed, whatever the value is.
const clsKey = "cls"

// recordFieldKeys are the keys parseRecord keeps the value of for recordFieldsVerdict.
var recordFieldKeys = func() map[string]bool {
	keys := map[string]bool{selfKey: true, clsKey: true}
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
// otherwise the least certain field decides the record's verdict.
func recordFieldsVerdict(values map[string][]byte) fieldVerdict {
	if values[selfKey] != nil || values[clsKey] != nil {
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
		value := fieldValueVerdict(field.kind, raw)
		if value == fieldRefused {
			return fieldRefused
		}
		verdict = worseVerdict(verdict, value)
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
// a positive int of at most maxSafeTimestampDigits digits, under 1e311, is boxed, and one of
// minRefusedTimestampDigits digits or more, at least 1e312, raises. One between is compared with
// minRefusedTimestamp.
const (
	maxSafeTimestampDigits    = 311
	minRefusedTimestampDigits = 313
)

// minRefusedTimestamp is the least int whose true division by 1000 raises OverflowError:
// 1000 * (2**1024 - 2**970). `val /= 1000` divides an int by an int, which is long_true_divide
// (Objects/longobject.c at CPython v3.13.5, lines 4493 to 4747). An int this large is not small
// enough for its fast path, so it computes x, the quotient shifted to 55 or 56 bits with the bits
// shifted out and the remainder kept as an inexact flag, and rounds x to 53 bits half to even
// (lines 4717 to 4722: a round up when the half bit is set and the inexact flag, a lower bit or
// the last kept bit is), and raises when the rounded quotient is 2**1024 (lines 4731 to 4734). The
// largest float is 2**1024 - 2**971, whose last bit is odd, so a quotient exactly halfway between
// it and 2**1024 rounds up and raises, and any quotient below that rounds to a float.
var minRefusedTimestamp = func() *big.Int {
	limit := new(big.Int).Lsh(big.NewInt(1), 1024)
	limit.Sub(limit, new(big.Int).Lsh(big.NewInt(1), 970))
	return limit.Mul(limit, big.NewInt(1000))
}()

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
	value, _ := new(big.Int).SetString(string(raw), 10)
	return verdictOf(value.Cmp(minRefusedTimestamp) < 0)
}

// noarchVerdict reports whether a NoarchField boxes raw, a JSON value that is not null.
// NoarchType.coerce (conda/models/enums.py at 26.11.0) reads a boolean as generic or none, and
// lowercases a string, reading `python` and `generic` as themselves and passing any other string
// to boolify(value, nullable=True) (conda/auxlib/type_coercion.py), which strips it of white
// space, lowercases it and removes its first `.`. boolify reads a string of digits as a number,
// and `true`, `yes`, `on`, `y`, `false`, `off`, `n`, `no`, `non`, `none`, the empty string, `~`,
// `null` and NUL as booleans or none, so each of these is accepted. Any other string is passed
// to Python's complex, and when that raises ValueError, coerce raises CondaUpgradeError, which
// Entity.__init__ does not catch. complex reads only digits, `.`, `+`, `-`, `_`, parentheses,
// white space, an `e` exponent, a `j` and `inf`, `infinity` or `nan`, so a string with any other
// printable character, such as `java`, raises and is refused. A string of those characters only,
// such as `1e5` or `1+`, may parse or not, which this table does not model, and is undecided, as
// is a string that is not ASCII, whose lowercase form Go and Python may differ on, and one longer
// than maxUndecodedEnumLen, which is not decoded. A number, an object or an array is passed to
// EnumField.box, which raises for each.
func noarchVerdict(raw []byte, isBool bool) fieldVerdict {
	if isBool {
		return fieldAccepted
	}
	if raw[0] != '"' {
		return fieldRefused
	}
	value, ascii := asciiString(raw)
	if !ascii {
		return fieldUndecided
	}
	value = strings.ToLower(value)
	if noarchValues[value] {
		return fieldAccepted
	}
	value = strings.Replace(strings.Trim(value, pyASCIISpace), ".", "", 1)
	if noarchBoolish[value] || (value != "" && strings.Trim(value, "0123456789") == "") {
		return fieldAccepted
	}
	for index := 0; index < len(value); index++ {
		if char := value[index]; char > ' ' && char < 0x7f && !strings.ContainsRune(complexChars, rune(char)) {
			return fieldRefused
		}
	}
	return fieldUndecided
}

// pyASCIISpace are the ASCII characters Python's str.strip removes, those str.isspace is true for.
const pyASCIISpace = " \t\n\v\f\r\x1c\x1d\x1e\x1f"

// complexChars are the printable characters a lowercase string Python's complex reads can hold
// (complex_subtype_from_string in Objects/complexobject.c and _Py_string_to_number_with_underscores
// in CPython): digits, a sign, a decimal point, an exponent, an imaginary unit, underscores between
// digits, enclosing parentheses, and the letters of `inf`, `infinity` and `nan`.
const complexChars = "0123456789.+-_()ejinfaty"

// noarchBoolish are the strings boolify reads as a boolean or, with nullable, as none, once it has
// stripped and lowercased them: BOOLISH_TRUE, BOOLISH_FALSE and NULL_STRINGS
// (conda/auxlib/type_coercion.py at 26.11.0).
var noarchBoolish = map[string]bool{"true": true, "yes": true, "on": true, "y": true,
	"false": true, "off": true, "n": true, "no": true, "non": true, "none": true, "": true,
	"~": true, "null": true, "\x00": true}

// maxUndecodedEnumLen is the longest JSON string asciiString decodes, so a record at the read cap
// does not cost a copy of its size for a field conda reads as a short word.
const maxUndecodedEnumLen = 4096

// asciiString decodes raw, a JSON string, and reports whether it is ASCII and at most
// maxUndecodedEnumLen bytes long as JSON. An ASCII string is lowercased the same by Go and Python.
func asciiString(raw []byte) (string, bool) {
	if len(raw) > maxUndecodedEnumLen {
		return "", false
	}
	value, isString := jsonString(raw)
	if !isString {
		return "", false
	}
	for index := 0; index < len(value); index++ {
		if value[index] >= utf8.RuneSelf {
			return "", false
		}
	}
	return value, true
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
