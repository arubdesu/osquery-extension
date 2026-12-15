package js_packages

import (
	"encoding/hex"
	"encoding/json"
	"regexp"
	"strconv"
	"strings"

	"github.com/macadmins/osquery-extension/pkg/devclients"
)

// parseManifest reads the package manager a project's package.json pins, the one Corepack
// downloads and runs for the project (loadSpecAndEnv and parsePackageJSON in specUtils.ts in
// nodejs/corepack at v0.37.0), as one row: `packageManager`, such as `yarn@4.5.0+sha512.<hex>`,
// when one is set. `devEngines.packageManager`, which Corepack reads when that is absent, null or
// empty, gives no row of its own: an exact `version` is dropped and counted, as described below.
// Nothing else in the file is read, so no other value of it reaches a row.
//
// Corepack reads the file with JSON.parse, which matches a key exactly and keeps the last value of
// a repeated key, as for an npm lockfile. A file that starts with a byte order mark is malformed,
// because Corepack reads it as UTF-8 text that keeps the mark, JSON.parse refuses it, and Corepack
// stops with "Invalid package.json" (`loadSpecAndEnv` in `specUtils.ts` at v0.37.0). npm removes
// the mark, but npm only checks `devEngines` and downloads nothing. A file that is not JSON, or not
// an object, is malformed. A pin Corepack would act on that this table cannot report exactly, such
// as a custom URL, a major version past JavaScript's largest safe integer, or a name other than
// npm, pnpm or yarn, is
// dropped and counted. A `devEngines.packageManager` version that is a range pins nothing, as
// Corepack then resolves the range itself, and lists nothing. An exact one is dropped and
// counted when packageManager is empty, because Corepack keeps walking up to the nearest
// package.json with a packageManager, or the topmost one, and reads devEngines only there
// (`loadSpecAndEnv` in `specUtils.ts` at v0.37.0), and this table reads no parent directory's
// package.json for it.
func parseManifest(data []byte) parseResult {
	if len(devclients.StripBOM(data)) != len(data) {
		return parseResult{Malformed: true, ErrorLine: 1}
	}
	if result, malformed := malformedJSON(data); malformed {
		return result
	}
	var managerRaw, enginesRaw, pnpmRaw []byte
	isObject := jsonMembers(data, func(key string, value []byte) bool {
		switch key {
		case "packageManager":
			managerRaw = value
		case "devEngines":
			enginesRaw = value
		case "pnpm":
			pnpmRaw = value
		}
		return true
	})
	if !isObject {
		return parseResult{Malformed: true}
	}
	gathered := newCollector("")
	unset := pnpmPatchFailuresUnset(pnpmRaw)
	unchecked := false
	finish := func() parseResult {
		result := gathered.finish()
		result.PatchFailuresUnset, result.EnginesUnchecked = unset, unchecked
		return result
	}
	found := candidate{kind: kindRemote, relationship: relationshipDirectRoot,
		dependencyType: dependencyTypePackageManager}
	engines := readDevEngines(enginesRaw)
	// Corepack takes an empty packageManager as none (`!packageManagerField`), and devEngines then.
	var spec string
	if !jsonNull(managerRaw) && (managerRaw[0] != '"' || json.Unmarshal(managerRaw, &spec) != nil) {
		gathered.drop()
		return finish()
	}
	verdict := engines.check(spec)
	// A range this table does not evaluate is read as met, and flagged, so no pin is dropped or
	// left out on a guess.
	unchecked = verdict == enginesUnchecked
	switch {
	case verdict == enginesRefused:
		// Corepack stops with an error, so no package manager runs for the project. A
		// verdict this table cannot reach is counted the same way.
		gathered.drop()
		return finish()
	case spec != "":
		if !manifestPackageManager(&found, spec) {
			gathered.drop()
			return finish()
		}
	case verdict == enginesIgnored || engines.version == "":
		return finish()
	default:
		// Corepack installs only an exact version, and resolves a range itself. Its search reads
		// devEngines only in the package.json it stops at, which may be a parent's.
		if _, _, _, exact := corepackSemver(engines.version); exact {
			gathered.drop()
		}
		return finish()
	}
	gathered.add(found)
	return finish()
}

// corepackManagers are the package managers Corepack supports by name (SupportedPackageManagers in
// types.ts). Any other name needs a URL, which pins no version.
var corepackManagers = map[string]bool{"npm": true, "pnpm": true, "yarn": true}

// maxCorepackSpecLen is node-semver's MAX_LENGTH, past which semver.valid, and so Corepack,
// refuses a version: its length in UTF-16 code units, build metadata included.
const maxCorepackSpecLen = 256

// maxSafeInteger is JavaScript's Number.MAX_SAFE_INTEGER, past which node-semver refuses a major,
// minor or patch number.
const maxSafeInteger = 1<<53 - 1

// corepackSemverRe is node-semver's FULL expression (internal/re.js at v7.8.6, the version
// Corepack 0.37.0 locks): an optional `v`, the three numbers, a pre-release and build metadata.
var corepackSemverRe = regexp.MustCompile(`^v?(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)` +
	`((?:-` + preReleaseIdentifier + `(?:\.` + preReleaseIdentifier + `)*)?)` +
	`(?:\+([0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?$`)

// corepackSemver reads a version as Corepack's semver.valid does (classes/semver.js at v7.8.6):
// at most maxCorepackSpecLen UTF-16 code units, then trimmed as JavaScript's String.trim trims,
// matched against corepackSemverRe, with each of the three numbers at most maxSafeInteger. It
// returns the version Corepack installs, SemVer.version, which is the three numbers and the
// pre-release, and the build metadata.
func corepackSemver(raw string) (version, build string, hasBuild, ok bool) {
	// A rune past U+FFFF is two UTF-16 code units. The count stops past the limit, so a long
	// value allocates nothing.
	units := 0
	for _, char := range raw {
		units++
		if char > 0xffff {
			units++
		}
		if units > maxCorepackSpecLen {
			return "", "", false, false
		}
	}
	trimmed := strings.TrimFunc(raw, javascriptSpace)
	match := corepackSemverRe.FindStringSubmatchIndex(trimmed)
	if match == nil {
		return "", "", false, false
	}
	for part := 1; part <= 3; part++ {
		number, err := strconv.ParseUint(trimmed[match[2*part]:match[2*part+1]], 10, 64)
		if err != nil || number > maxSafeInteger {
			return "", "", false, false
		}
	}
	// Group 4 is the pre-release, and the last group the build metadata.
	version = trimmed[match[2]:match[9]]
	if start := match[len(match)-2]; start >= 0 {
		build, hasBuild = trimmed[start:match[len(match)-1]], true
	}
	return version, build, hasBuild, true
}

// javascriptSpace reports whether String.prototype.trim removes a rune: ECMAScript's WhiteSpace
// and LineTerminator, which include U+FEFF and not U+0085, as unicode.IsSpace does.
func javascriptSpace(char rune) bool {
	switch char {
	case '\t', '\n', '\v', '\f', '\r', ' ', '\u00a0', '\u1680', '\u2028', '\u2029', '\u202f',
		'\u205f', '\u3000', '\ufeff':
		return true
	}
	return char >= '\u2000' && char <= '\u200a'
}

// manifestPackageManager reads a `packageManager` value, `<name>@<version>[+<algorithm>.<hex>]`,
// into found, and reports whether it can be listed. Corepack splits it at the first `@`
// (parseSpec), requires a supported name and a version semver.valid accepts unless the version
// is a URL, and installs SemVer.version, without a leading `v` or the build metadata, which is
// the hash (installVersion in corepackUtils.ts), so that is the row's version. The version is
// read as semver.valid reads it (corepackSemver), listed only when it is in the table's version
// grammar, and a credential format anywhere in the value drops it.
func manifestPackageManager(found *candidate, spec string) bool {
	name, reference, separated := strings.Cut(spec, "@")
	if !separated || !corepackManagers[name] || !credentialFree(spec) {
		return false
	}
	version, build, hasBuild, valid := corepackSemver(reference)
	if !valid || !validVersion(version) {
		return false
	}
	found.name, found.version = name, version
	if hasBuild {
		corepackDigest(found, build)
	}
	return true
}

// corepackDigestSizes are the hex lengths of the digests this table checks, by Node's hash
// algorithm name. Corepack passes the algorithm to crypto.createHash, so it accepts any Node
// supports, and others are counted as unread.
var corepackDigestSizes = map[string]int{"sha1": 40, "sha224": 56, "sha256": 64, "sha384": 96,
	"sha512": 128}

// corepackDigest reads a Corepack hash, `<algorithm>.<hex>`, from a version's build metadata.
// Corepack compares the hex digest of the download with the second part as a string and ignores
// any part after it, so a hash is recorded whenever there is a second part, and the record is
// never reported, as its form is not the integrity column's. One in lowercase hex of its
// algorithm's length, with no further part, is checked. Any other is counted as a value not read,
// and build metadata with no second part records no hash, as Corepack then checks none.
func corepackDigest(found *candidate, build string) {
	parts := strings.Split(build, ".")
	if len(parts) < 2 {
		found.checksumUnread = true
		return
	}
	found.checksumOnly = true
	size, known := corepackDigestSizes[parts[0]]
	_, err := hex.DecodeString(parts[1])
	if len(parts) != 2 || !known || len(parts[1]) != size || err != nil ||
		strings.ToLower(parts[1]) != parts[1] {
		found.checksumUnread = true
	}
}

// devEngines is `devEngines.packageManager` as parsePackageJSON in Corepack's specUtils.ts reads
// it: present only when it is an object and not an array, which Corepack otherwise ignores with a
// warning, with its name, version and onFail.
type devEngines struct {
	present, nameValid bool
	name               string
	// version is the version when it is a string, and versionInvalid marks one that is present
	// and not a string, which semverValidRange refuses.
	version        string
	versionInvalid bool
	hasVersion     bool
	failureRefuses bool
}

// enginesVerdict is what Corepack does with the manifest given its devEngines.
type enginesVerdict int

const (
	// enginesUsed: devEngines applies, as the pin when packageManager is empty.
	enginesUsed enginesVerdict = iota
	// enginesIgnored: Corepack warns or stays silent and reads packageManager alone.
	enginesIgnored
	// enginesRefused: Corepack throws.
	enginesRefused
	// enginesUnchecked: Corepack throws unless a range this table does not evaluate is valid and
	// met, so the manifest is read as when it is, and flagged.
	enginesUnchecked
)

// readDevEngines reads `devEngines.packageManager`. warnOrThrow throws when onFail is absent or
// "error", does nothing for "ignore", and warns for any other value, null included.
func readDevEngines(enginesRaw []byte) devEngines {
	var engines devEngines
	if jsonNull(enginesRaw) || enginesRaw[0] != '{' {
		return engines
	}
	var managerRaw []byte
	jsonMembers(enginesRaw, func(key string, value []byte) bool {
		if key == "packageManager" {
			managerRaw = value
		}
		return true
	})
	if jsonNull(managerRaw) || managerRaw[0] != '{' {
		return engines
	}
	engines.present = true
	var nameRaw, versionRaw, onFailRaw []byte
	jsonMembers(managerRaw, func(key string, value []byte) bool {
		switch key {
		case "name":
			nameRaw = value
		case "version":
			versionRaw = value
		case "onFail":
			onFailRaw = value
		}
		return true
	})
	engines.nameValid = !jsonNull(nameRaw) && nameRaw[0] == '"' &&
		json.Unmarshal(nameRaw, &engines.name) == nil && !strings.Contains(engines.name, "@")
	if !jsonNull(versionRaw) {
		engines.hasVersion = true
		engines.versionInvalid = versionRaw[0] != '"' ||
			json.Unmarshal(versionRaw, &engines.version) != nil
	}
	var onFail string
	engines.failureRefuses = onFailRaw == nil ||
		(onFailRaw[0] == '"' && json.Unmarshal(onFailRaw, &onFail) == nil && onFail == "error")
	return engines
}

// check returns what Corepack does with devEngines beside a packageManager value, spec, which is
// empty when the manifest has none. A name that is not a string or has an `@`, a version that
// is not a valid range, and a packageManager that does not start with `<name>@` or whose version
// does not satisfy the range each make Corepack warn or throw. Whether a version satisfies a
// range is read for an exact version, which matches only itself, and for the ranges
// nodeSemverSatisfies reads. Where the answer decides whether Corepack throws and the range is
// another, the verdict is unchecked, read as met and flagged rather than guessed.
func (engines devEngines) check(spec string) enginesVerdict {
	if !engines.present {
		return enginesIgnored
	}
	fail := func() enginesVerdict {
		if engines.failureRefuses {
			return enginesRefused
		}
		return enginesIgnored
	}
	exactVersion, _, _, isExact := corepackSemver(engines.version)
	if !engines.nameValid || engines.versionInvalid {
		return fail()
	}
	if spec == "" {
		// A version semverValidRange refuses makes Corepack warn or throw, and validity is read
		// only for the ranges nodeSemverSatisfies reads, so another one is flagged when a
		// failure throws.
		_, known, invalid := nodeSemverSatisfies("0.0.0", engines.version)
		switch {
		case !engines.hasVersion || isExact:
		case invalid:
			return fail()
		case !known && engines.failureRefuses:
			return enginesUnchecked
		}
		return enginesUsed
	}
	reference, named := strings.CutPrefix(spec, engines.name+"@")
	if !named {
		return fail()
	}
	if !engines.hasVersion {
		return enginesUsed
	}
	pinned, _, _, valid := corepackSemver(reference)
	satisfied, known, invalid := pinned == exactVersion, isExact, false
	if !isExact {
		satisfied, known, invalid = nodeSemverSatisfies(pinned, engines.version)
	}
	switch {
	case !valid, invalid, known && !satisfied:
		return fail()
	case !known && engines.failureRefuses:
		return enginesUnchecked
	}
	return enginesUsed
}

// nodeSemverRangeRe is the subset of node-semver's range grammar nodeSemverSatisfies reads: one
// comparator, a caret, a tilde, `>=` or no operator, before one to three parts, each a number or
// an x, X or `*`.
var nodeSemverRangeRe = regexp.MustCompile(`^(\^|~|>=)?(0|[1-9][0-9]*|[xX*])` +
	`(?:\.(0|[1-9][0-9]*|[xX*])(?:\.(0|[1-9][0-9]*|[xX*]))?)?$`)

// nodeSemverSatisfies reads whether a version, as corepackSemver returns it, satisfies a range as
// node-semver's satisfies does (functions/satisfies.js and classes/range.js at v7.8.6), and known
// is false for a range other than nodeSemverRangeRe's, `*`, the empty range and a union of them.
// Each of those is a lower bound and, but for `>=`, an upper one: `^1.2.3` is >=1.2.3 <2.0.0,
// `^0.2.3` >=0.2.3 <0.3.0, `^0.0.3` >=0.0.3 <0.0.4, `~1.2.3` and `1.2` >=1.2.3 or 1.2.0 <1.3.0,
// `~1` and `1` >=1.0.0 <2.0.0. None has a pre-release, so a pre-release version satisfies none
// of them. invalid reports a range node-semver refuses, which validRange returns null for and
// Corepack checks before the version: a bound past MAX_SAFE_INTEGER, which SemVer refuses, or a
// number after an x part with no caret or tilde, which Comparator refuses. A union, split on `||`
// with each alternative trimmed as Range does, is satisfied by any alternative, is invalid when
// one alternative is, and is not known when one is not known and none is invalid.
func nodeSemverSatisfies(version, versionRange string) (satisfied, known, invalid bool) {
	versionRange = strings.TrimFunc(versionRange, javascriptSpace)
	if strings.Contains(versionRange, "||") {
		unread := false
		for alternative := range strings.SplitSeq(versionRange, "||") {
			matched, read, refused := nodeSemverSatisfies(version, alternative)
			if refused {
				return false, true, true
			}
			satisfied, unread = satisfied || matched, unread || !read
		}
		return satisfied && !unread, !unread, false
	}
	if versionRange == "" || versionRange == "*" {
		return !strings.Contains(version, "-"), true, false
	}
	match := nodeSemverRangeRe.FindStringSubmatch(versionRange)
	if match == nil {
		return false, false, false
	}
	operator, given := match[1], 1
	// isX is node-semver's isX: an absent part, an x, an X or `*`.
	isX := func(part string) bool { return part == "" || strings.ContainsAny(part, "xX*") }
	// replaceCaret and replaceTilde, which run first, cut the range at its first x part, and
	// replaceXRange leaves a range with a number after an x part as written (invalidXRangeOrder),
	// which Comparator then refuses. Otherwise an x part and those after it are left out, so
	// `9.x` is `9`, `>=9.x` is `>=9.0.0`, and an x major is `*` for each operator read here.
	// node-semver's safe regexes take at most 257 digits in a number, so a longer part fails
	// every pattern, one after an x part that a caret or tilde would cut included.
	for _, part := range match[2:5] {
		if !isX(part) && len(part) > 257 {
			return false, true, true
		}
	}
	if operator != "^" && operator != "~" &&
		(isX(match[2]) && !isX(match[3]) || isX(match[3]) && !isX(match[4])) {
		return false, true, true
	}
	if isX(match[2]) {
		return !strings.Contains(version, "-"), true, false
	}
	var low [3]uint64
	for part := range 3 {
		if isX(match[2+part]) {
			break
		}
		number, err := strconv.ParseUint(match[2+part], 10, 64)
		if err != nil || number > maxSafeInteger {
			return false, true, true
		}
		low[part], given = number, part+1
	}
	// The upper bound raises the first number the range lets change and zeroes those after it.
	// node-semver builds it whatever the version, and refuses the range when it passes
	// MAX_SAFE_INTEGER, so it is checked before the version is compared.
	bounded := operator != ">=" && (operator != "" || given < 3)
	bump := given - 1
	switch {
	case operator == "^" && low[0] == 0 && given >= 2 && (low[1] != 0 || given == 2):
		bump = 1
	case operator == "^" && low[0] == 0 && given == 3:
		bump = 2
	case operator == "^":
		bump = 0
	case operator == "~":
		bump = min(given-1, 1)
	}
	high := low
	if high[bump]++; bounded && high[bump] > maxSafeInteger {
		return false, true, true
	}
	for part := bump + 1; part < 3; part++ {
		high[part] = 0
	}
	if strings.Contains(version, "-") {
		return false, true, false
	}
	var pinned [3]uint64
	for part, text := range strings.SplitN(version, ".", 3) {
		pinned[part], _ = strconv.ParseUint(text, 10, 64)
	}
	// less compares two versions by their three numbers.
	less := func(left, right [3]uint64) bool {
		for part := range 3 {
			if left[part] != right[part] {
				return left[part] < right[part]
			}
		}
		return false
	}
	switch {
	case less(pinned, low):
		return false, true, false
	case operator == ">=":
		return true, true, false
	case operator == "" && given == 3:
		return pinned == low, true, false
	}
	return less(pinned, high), true, false
}

// pnpmPatchFailuresUnset reports whether package.json's `pnpm` field leaves ignorePatchFailures
// unset, null or false, which pnpm 10.7.0 and later read from it (getOptionsFromRootManifest in
// config/config at v10.7.0 and v10.33.0) and pnpm 9 does not have. A `pnpm` value that is not an
// object, or a setting of another value, is not read as unset.
func pnpmPatchFailuresUnset(pnpmRaw []byte) bool {
	if jsonNull(pnpmRaw) {
		return true
	}
	if pnpmRaw[0] != '{' {
		return false
	}
	// pnpm picks the keys it knows before it expands ${...} in them (getOptionsFromRootManifest
	// at v10.7.0 and v10.33.0), so only the key itself is the setting.
	var setting []byte
	jsonMembers(pnpmRaw, func(key string, value []byte) bool {
		if key == "ignorePatchFailures" {
			setting = value
		}
		return true
	})
	return jsonNull(setting) || string(setting) == "false"
}
