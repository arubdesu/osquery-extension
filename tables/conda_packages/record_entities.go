package conda_packages

import (
	"bytes"
	"errors"
	"math"
	"strconv"
	"strings"
)

// paths_data and link are each a ComposableField of an Entity (conda/models/records.py at
// 26.11.0), whose box builds the Entity from the members of an object, PathsData(**value) or
// Link(**value), and paths_data's paths is a ListField of PathDataV1, whose box builds each item
// the same way. Entity.__init__ raises ValidationError for a field it requires that is absent or
// null, and for a value its field cannot box, unless the value is null and the field is not
// required (conda/auxlib/entity.py at 26.11.0). PrefixRecord's own Entity.__init__ then re-raises
// it, as the object is not null, so conda cannot list the environment. entityVerdict checks the
// fields each Entity declares the same way recordFieldsVerdict checks a record's. A key the Entity
// does not declare is ignored, as Entity.__init__ reads only its fields.

// entityField is one field of an Entity that entityVerdict checks.
type entityField struct {
	key string
	// verdict is what the field makes of a value that is not null.
	verdict func(raw []byte) fieldVerdict
	// required is a field Entity.__init__ raises for when it is absent or null.
	required bool
}

// maxEntityFields is the most fields one Entity entityVerdict checks declares, PathDataV1's nine.
const maxEntityFields = 9

// The fields of Link, PathsData and PathDataV1, set in init, as each refers to fieldValueVerdict,
// which refers to them.
var linkFields, pathsDataFields, pathDataFields []entityField

func init() {
	// stringVerdict is a StringField's, which boxes a number, a boolean included, as str() of it.
	stringVerdict := func(raw []byte) fieldVerdict { return fieldValueVerdict(fieldString, raw) }
	// linkFields are Link's: a StringField source, and type, a LinkTypeField.
	linkFields = []entityField{
		{key: "source", verdict: stringVerdict, required: true},
		{key: "type", verdict: linkTypeVerdict},
	}
	// pathsDataFields are PathsData's: an IntegerField paths_version, and paths, a ListField of
	// PathDataV1.
	pathsDataFields = []entityField{
		{key: "paths_version", verdict: func(raw []byte) fieldVerdict {
			return fieldValueVerdict(fieldInteger, raw)
		}, required: true},
		{key: "paths", verdict: pathsVerdict, required: true},
	}
	// pathDataFields are PathDataV1's and its parent PathData's.
	pathDataFields = []entityField{
		{key: "_path", verdict: stringVerdict, required: true},
		{key: "prefix_placeholder", verdict: stringVerdict},
		// file_mode and path_type are EnumFields of FileMode and PathEnum, whose values are their
		// names. EnumField.box looks a value up as an Enum value and then as a name, and raises
		// ValidationError, or TypeError for an object or an array, for any other value
		// (conda/auxlib/entity.py at 26.11.0).
		{key: "file_mode", verdict: func(raw []byte) fieldVerdict {
			return verdictOf(enumValue(raw, fileModeValues))
		}},
		// no_link is a BooleanField, whose box is bool() of any value.
		{key: "no_link", verdict: func([]byte) fieldVerdict { return fieldAccepted }},
		{key: "path_type", verdict: func(raw []byte) fieldVerdict {
			return verdictOf(enumValue(raw, pathTypeValues))
		}, required: true},
		{key: "sha256", verdict: stringVerdict},
		{key: "size_in_bytes", verdict: func(raw []byte) fieldVerdict {
			return fieldValueVerdict(fieldInteger, raw)
		}},
		{key: "inode_paths", verdict: func(raw []byte) fieldVerdict {
			return fieldValueVerdict(fieldStringList, raw)
		}},
		{key: "sha256_in_prefix", verdict: stringVerdict},
	}
}

var (
	// fileModeValues are FileMode's values, which are also its names, and pathTypeValues
	// PathEnum's (conda/models/enums.py at 26.11.0).
	fileModeValues = map[string]bool{"text": true, "binary": true}
	pathTypeValues = map[string]bool{"hardlink": true, "softlink": true, "directory": true,
		"linked_package_record": true, "pyc_file": true, "unix_python_entry_point": true,
		"windows_python_entry_point_script": true, "windows_python_entry_point_exe": true}
	// linkTypeNames are the strings LinkTypeField.box reads as a LinkType once it has removed `-`
	// and `_` and lowercased the string: LinkType's names, and `hard` and `soft`.
	linkTypeNames = map[string]bool{"hardlink": true, "softlink": true, "copy": true,
		"directory": true, "hard": true, "soft": true}
)

// entityVerdict reports whether an Entity of fields can be built from raw, a JSON value that is
// not null. Any value but an object raises: ComposableField.box passes an array to the Entity as
// positional arguments and anything else as one, which Entity.__init__ does not take, and
// ListField.box passes an item with `**`, which raises TypeError for any value but an object.
// selfRaises is an item of a ListField, whose box does not rename a member named self as
// ComposableField.box does, so Python raises TypeError for a second value of __init__'s self. A
// member named cls raises TypeError in every Entity, see clsKey.
func entityVerdict(raw []byte, fields []entityField, selfRaises bool) fieldVerdict {
	// The members are walked here rather than with jsonMembers, and a key without an escape is
	// compared as bytes, so a paths list of many items allocates nothing for each.
	var values [maxEntityFields][]byte
	index := jsonSpace(raw, 0)
	if index >= len(raw) || raw[index] != '{' {
		return fieldRefused
	}
	for index = jsonSpace(raw, index+1); index < len(raw) && raw[index] != '}'; {
		keyEnd := jsonSkip(raw, index)
		key := raw[index+1 : keyEnd-1]
		if bytes.IndexByte(key, '\\') >= 0 {
			decoded, _ := jsonString(raw[index:keyEnd])
			key = []byte(decoded)
		}
		start := jsonSpace(raw, jsonSpace(raw, keyEnd)+1)
		end := jsonSkip(raw, start)
		if (selfRaises && string(key) == selfKey) || string(key) == clsKey {
			return fieldRefused
		}
		for field := range fields {
			if string(key) == fields[field].key {
				// json.loads keeps the last of a repeated key.
				values[field] = raw[start:end]
			}
		}
		index = jsonSpace(raw, end)
		if index < len(raw) && raw[index] == ',' {
			index = jsonSpace(raw, index+1)
		}
	}
	verdict := fieldAccepted
	for index, field := range fields {
		value := values[index]
		if jsonNull(value) {
			if field.required {
				return fieldRefused
			}
			// A null raises ValidationError only in a field that is not nullable, which
			// Entity.__init__ catches for a value that is null and a field it does not require.
			continue
		}
		fieldValue := field.verdict(value)
		if fieldValue == fieldRefused {
			return fieldRefused
		}
		verdict = worseVerdict(verdict, fieldValue)
	}
	return verdict
}

// pathsVerdict reports whether a ListField of PathDataV1 boxes raw, a JSON value that is not
// null: an array whose items each build a PathDataV1. ListField.box raises ValidationError for a
// string, a number or a boolean. It iterates an object, whose items are its keys, each a string,
// which it passes to PathDataV1 with `**`, and Python raises TypeError for a string, so an empty
// object, an empty list, is accepted, and any other object is refused (conda/auxlib/entity.py at
// 26.11.0).
func pathsVerdict(raw []byte) fieldVerdict {
	switch raw[0] {
	case '[':
	case '{':
		return verdictOf(raw[jsonSpace(raw, 1)] == '}')
	default:
		return fieldRefused
	}
	verdict := fieldAccepted
	for index := jsonSpace(raw, 1); index < len(raw) && raw[index] != ']'; {
		end := jsonSkip(raw, index)
		item := entityVerdict(raw[index:end], pathDataFields, true)
		if item == fieldRefused {
			return fieldRefused
		}
		verdict = worseVerdict(verdict, item)
		index = jsonSpace(raw, end)
		if index < len(raw) && raw[index] == ',' {
			index = jsonSpace(raw, index+1)
		}
	}
	return verdict
}

// linkTypeVerdict reports whether a LinkTypeField boxes raw, a JSON value that is not null.
// LinkTypeField.box removes `-` and `_` from a string, lowercases it and reads `hard` and `soft`
// as hardlink and softlink, and EnumField.box then looks the value up as one of LinkType's values,
// the integers 1 to 4, and then as one of its names, and raises ValidationError, or TypeError for
// an object or an array, for any other value (conda/models/records.py and conda/auxlib/entity.py
// at 26.11.0). Python's Enum finds a value by hash and equality, so true, equal to 1, and a float
// equal to 1 to 4 are accepted, and false, any other number, an object, an array and an ASCII
// string that is no name once LinkTypeField.box has changed it are refused. A string that is not
// ASCII, whose lowercase form Go and Python may differ on, or one longer than
// maxUndecodedEnumLen, which is not decoded, is undecided.
func linkTypeVerdict(raw []byte) fieldVerdict {
	switch {
	case bytes.Equal(raw, []byte("true")):
		return fieldAccepted
	case raw[0] == '"':
		value, ascii := asciiString(raw)
		if !ascii {
			return fieldUndecided
		}
		value = strings.ToLower(strings.NewReplacer("-", "", "_", "").Replace(value))
		return verdictOf(linkTypeNames[value])
	case raw[0] == '-' || (raw[0] >= '0' && raw[0] <= '9'):
		// A JSON number, which json.loads reads as an int, or as a float when it has a fraction
		// or an exponent. ParseFloat rounds as Python's float does, and reads an integer too
		// long to be one of 1 to 4 as some other value.
		number, err := strconv.ParseFloat(string(raw), 64)
		return verdictOf((err == nil || errors.Is(err, strconv.ErrRange)) && number == math.Trunc(number) &&
			number >= 1 && number <= 4)
	}
	return fieldRefused
}
