package conda_packages

import (
	"bytes"
	"encoding/json"
	"regexp"
	"strconv"
	"strings"
	"unicode/utf8"
)

// pixi writes conda-meta/pixi in each environment it installs, its EnvironmentFile serialized with
// serde_json (write_environment_file in crates/pixi_core/src/environment/mod.rs at pixi v0.87.0),
// and reads a marker that does not deserialize as one as no marker and removes it
// (read_environment_file there). pixiMarkerValid accepts only a marker pixi's derived
// deserializer reads, so a marker it accepts is one pixi wrote or would read as its own. A marker
// it does not accept may be one pixi reads, such as one whose detector_virtual_packages lists a
// detected version that is not dotted numbers, and is left undecided, which leaves linked_by
// empty.

// pixiSubdirs are the subdirs rattler_conda_types parses (FromStr for Subdir in
// crates/rattler_conda_types/src/subdir.rs at rattler_conda_types-v0.60.0, the version pixi
// v0.87.0's Cargo.lock pins). Any other string fails the marker's deserialization.
var pixiSubdirs = map[string]struct{}{"noarch": {}, "linux-32": {}, "linux-64": {},
	"linux-aarch64": {}, "linux-armv6l": {}, "linux-armv7l": {}, "linux-loongarch64": {},
	"linux-ppc64le": {}, "linux-ppc64": {}, "linux-ppc": {}, "linux-s390x": {},
	"linux-riscv32": {}, "linux-riscv64": {}, "freebsd-32": {}, "freebsd-64": {},
	"freebsd-arm64": {}, "freebsd-ppc64le": {}, "freebsd-ppc64": {}, "osx-64": {},
	"osx-arm64": {}, "ios-arm64": {}, "iossimulator-arm64": {}, "iossimulator-64": {},
	"android-aarch64": {}, "android-armv7a": {}, "android-64": {}, "android-32": {},
	"win-32": {}, "win-64": {}, "win-arm64": {}, "emscripten-wasm32": {},
	"emscripten-wasm64": {}, "wasi-wasm32": {}, "zos-z": {}}

var (
	// pixiVirtualPackageRe is a GenericVirtualPackage as its Deserialize reads one,
	// `<name>[=<version>[=<build>]]` (generic_virtual_package.rs at rattler_conda_types-v0.60.0):
	// a PackageName, which is ASCII letters, digits, `-`, `_` and `.`, a version narrowed to the
	// dotted numbers every version parser reads, and a build that is not checked.
	pixiVirtualPackageRe = regexp.MustCompile(`^[A-Za-z0-9_.-]+(=[0-9]+(\.[0-9]+)*(=[^\x00-\x1f]*)?)?$`)
	// pixiPackageNameRe is a PackageName as its TryFrom reads one (package_name.rs at
	// rattler_conda_types-v0.60.0): one or more ASCII letters, digits, `-`, `_` and `.`.
	pixiPackageNameRe = regexp.MustCompile(`^[A-Za-z0-9_.-]+$`)
	// pixiPlatformNameRe is a PixiPlatformName (valid_pixi_platform_name in
	// crates/pixi_manifest/src/platform.rs at pixi v0.87.0): a letter, then letters, digits and
	// `-`, ending in a letter or digit, at most 256 bytes.
	pixiPlatformNameRe = regexp.MustCompile(`^[A-Za-z]([A-Za-z0-9-]{0,254}[A-Za-z0-9])?$`)
)

// pixiVersionWithoutHashRe is the versions of pixi whose marker has no environment_lock_file_hash,
// see pixiMarkerWithoutHash.
var pixiVersionWithoutHashRe = regexp.MustCompile(`^0\.(2[4-9]|3[0-5])\.[0-9]{1,9}$`)

// pixiReservedNames are the family selectors a platform name cannot be (family_name_to_selector
// in crates/pixi_manifest/src/target.rs at pixi v0.87.0).
var pixiReservedNames = map[string]struct{}{"linux": {}, "unix": {}, "win": {}, "osx": {},
	"macos": {}}

// pixiMarkerValid reports whether conda-meta/pixi deserializes as pixi's EnvironmentFile: a JSON
// object with a string manifest_path, environment_name, pixi_version and
// environment_lock_file_hash (LockedEnvironmentHash is a String), no field the struct names
// stated twice, which serde's derived deserializer refuses, and each optional field absent or of
// the type it deserializes as. The hash may be absent from a marker an older pixi wrote, see
// pixiMarkerWithoutHash.
func pixiMarkerValid(data []byte) bool {
	if !utf8.Valid(data) || jsonTooDeep(data) || !json.Valid(data) || jsonLoneSurrogate(data) {
		return false
	}
	fields, ok := jsonUniqueMembers(data, "manifest_path", "environment_name", "pixi_version",
		"environment_lock_file_hash", "resolved_platform", "minimum_supported_platform",
		"detector_virtual_packages", "source_fingerprints")
	if !ok {
		return false
	}
	required := []string{"manifest_path", "environment_name", "pixi_version"}
	if !pixiMarkerWithoutHash(fields) {
		required = append(required, "environment_lock_file_hash")
	}
	for _, key := range required {
		if _, isString := jsonString(fields[key]); !isString {
			return false
		}
	}
	// Option fields with serde(default): absent or null is None.
	if raw := fields["resolved_platform"]; !jsonNull(raw) && !pixiPlatformDataValid(raw) {
		return false
	}
	if raw := fields["minimum_supported_platform"]; !jsonNull(raw) && !pixiRequiredPlatformValid(raw) {
		return false
	}
	// BTreeMap fields with serde(default): absent is empty, and null is refused.
	// detector_virtual_packages maps a PackageName to an Option<DetectedVersion>, where null
	// records that the detector found the package absent (EnvironmentFile in
	// crates/pixi_core/src/environment/mod.rs at pixi v0.87.0), and a value is the version the
	// detector found, see pixiDetectedVersion.
	if raw := fields["detector_virtual_packages"]; raw != nil {
		entries := true
		isObject := jsonMembers(raw, func(key string, value []byte) bool {
			entries = pixiPackageNameRe.MatchString(key) &&
				(bytes.Equal(value, []byte("null")) || pixiDetectedVersion(value))
			return entries
		})
		if !isObject || !entries {
			return false
		}
	}
	if raw := fields["source_fingerprints"]; raw != nil {
		numbers := true
		isObject := jsonMembers(raw, func(_ string, value []byte) bool {
			numbers = jsonUint64(value)
			return numbers
		})
		if !isObject || !numbers {
			return false
		}
	}
	return true
}

// pixiMarkerWithoutHash reports whether a marker's fields are those pixi v0.24.0 to v0.35.0 wrote:
// a pixi_version in that range and none of the fields added later. Their EnvironmentFile had only
// manifest_path, environment_name and pixi_version, and v0.36.0 added environment_lock_file_hash
// (src/environment.rs at each tag). pixi v0.87.0 reads such a marker as none and installs the
// environment again, but it is still one pixi wrote.
func pixiMarkerWithoutHash(fields map[string][]byte) bool {
	version, _ := jsonString(fields["pixi_version"])
	return pixiVersionWithoutHashRe.MatchString(version) &&
		fields["environment_lock_file_hash"] == nil && fields["resolved_platform"] == nil &&
		fields["minimum_supported_platform"] == nil && fields["detector_virtual_packages"] == nil &&
		fields["source_fingerprints"] == nil
}

// pixiDetectedVersion reports whether a raw JSON value deserializes as a DetectedVersion, a struct
// with serde's derived Deserialize (crates/rattler_virtual_package_detectors/src/report.rs at
// rattler_virtual_package_detectors-v0.3.13, the version pixi v0.87.0's Cargo.lock pins): an
// object with a version and a build_string, each stated once, the version a string narrowed to
// the dotted numbers every version parser reads, each numeral fitting in a u64, and the
// build_string any string.
func pixiDetectedVersion(raw []byte) bool {
	fields, ok := jsonUniqueMembers(raw, "version", "build_string")
	if !ok {
		return false
	}
	version, isString := jsonString(fields["version"])
	if _, hasBuild := jsonString(fields["build_string"]); !isString || !hasBuild {
		return false
	}
	return !strings.Contains(version, "=") && pixiVirtualPackage("v="+version)
}

// pixiPlatformDataValid reports whether a marker's resolved_platform deserializes as PlatformData:
// an optional PixiPlatformName name, a Subdir subdir and an array of GenericVirtualPackage.
func pixiPlatformDataValid(raw []byte) bool {
	fields, ok := jsonUniqueMembers(raw, "name", "subdir", "virtual_packages")
	if !ok || !pixiSubdir(fields["subdir"]) {
		return false
	}
	if name := fields["name"]; !jsonNull(name) {
		value, isString := jsonString(name)
		if _, reserved := pixiReservedNames[value]; !isString || reserved ||
			!pixiPlatformNameRe.MatchString(value) {
			return false
		}
	}
	return fields["virtual_packages"] != nil && jsonStrings(fields["virtual_packages"],
		pixiVirtualPackage)
}

// pixiVirtualPackage reports whether rattler reads value as a GenericVirtualPackage: it matches
// pixiVirtualPackageRe, and each numeral of its version fits in a u64, as rattler's numeral_parser
// refuses a larger one (crates/rattler_conda_version/src/version/parse.rs at
// rattler_conda_types-v0.60.0).
func pixiVirtualPackage(value string) bool {
	if !pixiVirtualPackageRe.MatchString(value) {
		return false
	}
	parts := strings.SplitN(value, "=", 3)
	if len(parts) < 2 {
		return true
	}
	for _, numeral := range strings.Split(parts[1], ".") {
		if _, err := strconv.ParseUint(numeral, 10, 64); err != nil {
			return false
		}
	}
	return true
}

// pixiRequiredPlatformValid reports whether a marker's minimum_supported_platform deserializes as
// RequiredPlatformRaw: a Subdir subdir and requirements, constrains and virtual_packages each
// absent or an array of strings, as a spec pixi cannot parse is dropped rather than refused.
func pixiRequiredPlatformValid(raw []byte) bool {
	fields, ok := jsonUniqueMembers(raw, "subdir", "requirements", "constrains", "virtual_packages")
	if !ok || !pixiSubdir(fields["subdir"]) {
		return false
	}
	for _, key := range []string{"requirements", "constrains", "virtual_packages"} {
		if raw := fields[key]; raw != nil && !jsonStrings(raw, func(string) bool { return true }) {
			return false
		}
	}
	return true
}

func pixiSubdir(raw []byte) bool {
	value, isString := jsonString(raw)
	_, known := pixiSubdirs[value]
	return isString && known
}

// jsonUniqueMembers returns the raw values of the named members of the JSON object data, and
// false when data is not an object or states one of them twice, as serde's derived deserializer
// refuses a duplicate field. Other members are ignored, as the derived deserializer ignores an
// unknown field.
func jsonUniqueMembers(data []byte, names ...string) (map[string][]byte, bool) {
	fields := make(map[string][]byte, len(names))
	wanted := make(map[string]struct{}, len(names))
	for _, name := range names {
		wanted[name] = struct{}{}
	}
	unique := true
	isObject := jsonMembers(data, func(key string, value []byte) bool {
		if _, keep := wanted[key]; keep {
			if _, twice := fields[key]; twice {
				unique = false
				return false
			}
			fields[key] = value
		}
		return true
	})
	return fields, isObject && unique
}

// jsonStrings reports whether a raw JSON value is an array of strings each check accepts.
func jsonStrings(raw []byte, check func(string) bool) bool {
	index := jsonSpace(raw, 0)
	if index >= len(raw) || raw[index] != '[' {
		return false
	}
	for index = jsonSpace(raw, index+1); index < len(raw) && raw[index] != ']'; {
		end := jsonSkip(raw, index)
		value, isString := jsonString(raw[index:end])
		if !isString || !check(value) {
			return false
		}
		index = jsonSpace(raw, end)
		if index < len(raw) && raw[index] == ',' {
			index = jsonSpace(raw, index+1)
		}
	}
	return true
}

// jsonUint64 reports whether a raw JSON value is an integer serde_json reads as a u64: digits with
// no sign, fraction or exponent, at most 18446744073709551615.
func jsonUint64(raw []byte) bool {
	if len(raw) == 0 || raw[0] < '0' || raw[0] > '9' {
		return false
	}
	_, err := strconv.ParseUint(string(raw), 10, 64)
	return err == nil
}

// jsonLoneSurrogate reports whether a JSON document has a string escape for a UTF-16 surrogate
// that is not half of a pair, which serde_json refuses and encoding/json replaces.
func jsonLoneSurrogate(data []byte) bool {
	hex := func(at int) (rune, bool) {
		if at+6 > len(data) || data[at] != '\\' || data[at+1] != 'u' {
			return 0, false
		}
		value, err := strconv.ParseUint(string(data[at+2:at+6]), 16, 32)
		return rune(value), err == nil
	}
	inString := false
	for index := 0; index < len(data); index++ {
		switch char := data[index]; {
		case !inString:
			inString = char == '"'
		case char == '"':
			inString = false
		case char == '\\':
			unit, isUnicode := hex(index)
			switch {
			case !isUnicode:
				index++
			case unit >= 0xd800 && unit <= 0xdbff:
				low, paired := hex(index + 6)
				if !paired || low < 0xdc00 || low > 0xdfff {
					return true
				}
				index += 11
			case unit >= 0xdc00 && unit <= 0xdfff:
				return true
			default:
				index += 5
			}
		}
	}
	return false
}
