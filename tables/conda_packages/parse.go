package conda_packages

import (
	"bytes"
	"encoding/json"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/macadmins/osquery-extension/pkg/redact"
)

// A package record is the JSON file conda, mamba, micromamba and pixi write into an environment's
// conda-meta directory for each package they link into it, named `<name>-<version>-<build>.json`.
// Its schema is conda's PrefixRecord, which extends PackageRecord (conda/models/records.py at
// conda 26.11.0, commit 9b0a02e). PackageRecord's name, version, build, build_number, channel,
// subdir, url, md5 and sha256 are the fields this table reads. PrefixRecord adds files,
// paths_data, link and auth. files is read only for the link scripts it names, see linkScripts,
// and the others are never read: files and paths_data list every file the package installed and
// are most of the record's size, and auth is where conda would keep a channel credential. Rattler, which pixi uses, writes the same fields (PrefixRecord in
// crates/rattler_conda_types/src/prefix_record.rs at py-rattler-v0.30.2).
//
// conda reads an environment's records in PrefixData.load and _load_single_record
// (conda/core/prefix_data.py at conda 26.11.0): every entry of conda-meta whose name ends in
// `.json` and does not start with `._`, parsed with json.loads. A record that is not JSON raises
// CorruptedEnvironmentError for the whole environment. The file name without `.json` is split
// at its last two hyphens, and a record whose name, version and build differ from those parts is
// skipped with the log message "Ignoring malformed prefix record". A name with fewer than two
// hyphens, or a record without one of the three keys, raises.

// Caps on what one environment's records can cost.
const (
	// maxRecordSize bounds the read of one package record. A record's files and paths_data list
	// each file the package installs, with a digest and size for each, so a package of about
	// fifteen thousand files, as the largest CUDA and deep learning packages have, writes a
	// record of a few MiB. The cap is several times that.
	maxRecordSize = 32 << 20
	// maxHistorySize bounds the read of conda-meta/history, which grows by every package linked
	// or unlinked over an environment's life. A base environment updated for years reaches a
	// few MiB.
	maxHistorySize = 16 << 20
	// maxHistoryEntries bounds the revisions, and the distinct dists, a history is read with, as
	// the read cap admits millions of short lines. A real history has a revision for each change
	// to the environment and a dist for each package build it ever linked, a few thousand of each.
	maxHistoryEntries = 100000
	// maxJSONDepth bounds the objects and arrays a record nests, checked before it is decoded.
	// paths_data nests three deep and link two.
	maxJSONDepth = 32
)

// Length caps on the values reported. conda's own names, versions and build strings are far
// shorter. A longer value is one this table does not report.
const (
	maxNameLen    = 200
	maxVersionLen = 128
	maxBuildLen   = 128
	maxChannelLen = 512
	maxSubdirLen  = 32
	maxHostLen    = 253
	// maxLocationLen bounds a record's channel and url, as JSON text with its quotes, before
	// either is decoded or parsed. A channel or a download URL conda writes is well under 1 KiB,
	// and a longer value is withheld and counted rather than parsed, so a record of the 32 MiB
	// read cap cannot make a URL parser or a lowercased copy cost its size.
	maxLocationLen = 4 << 10
	// maxChannelNameSlashes bounds the slashes in a channel that is decided, a plain name, a local
	// path or a URL, far below the recursion depth at which conda's lookup of the name it forms
	// raises, see plainChannelName and channelURLUndecided, and far above the few segments of a
	// channel conda writes, such as `pkgs/main` or `https://conda.anaconda.org/conda-forge`.
	maxChannelNameSlashes = 100
)

// The grammars of the values reported. A package name in a conda channel is lowercase letters,
// digits, `_`, `-` and `.`, and the grammar also admits uppercase and `+`, which older channels
// used. A version and a build string cannot contain a hyphen, because the record's file name is
// split at its last two (conda's version grammar in conda/models/version.py at 26.11.0 admits
// letters, digits, `.`, `_`, `+` and `!`). A build string may be empty, as conda builds a record
// with `build: ""` and names its file `<name>-<version>-.json`, which `str.rsplit("-", 2)` splits
// back into an empty build (PackageRecord._get_json_fn in conda/models/records.py and
// PrefixData._load_single_record in conda/core/prefix_data.py at 26.11.0). A subdir is a platform and an architecture, such as
// `osx-arm64`, or `noarch`. A channel is a name such as `conda-forge` or `pkgs/main`, or an http
// or https URL of the same path segments.
var (
	nameRe    = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9_.+-]*$`)
	versionRe = regexp.MustCompile(`^[A-Za-z0-9_.+!]+$`)
	buildRe   = regexp.MustCompile(`^[A-Za-z0-9_.+]*$`)
	subdirRe  = regexp.MustCompile(`^[a-z0-9]+(-[a-z0-9_]+)?$`)
	segmentRe = regexp.MustCompile(`^[A-Za-z0-9_-]+$`)
	// subdirSegmentRe is a channel segment that is, or looks like, a subdir: `noarch`, or an
	// operating system conda, libmamba or rattler names a subdir after, a hyphen and an
	// architecture, in any case. It covers each of conda's KNOWN_SUBDIRS (PLATFORMS in
	// conda/base/constants.py at 26.11.0) and rattler's subdirs.
	subdirSegmentRe = regexp.MustCompile(`(?i)^(noarch|(linux|osx|macos|win|freebsd|zos|emscripten|wasi|ios|iossimulator|android|unix)-[a-z0-9_]+)$`)
	hostRe          = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?(\.[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*(:[1-9][0-9]{0,4})?$`)
	hexRe           = regexp.MustCompile(`^[0-9a-f]+$`)
	numberRe        = regexp.MustCompile(`^(0|[1-9][0-9]{0,17})$`)
)

// knownSubdirs are conda's KNOWN_SUBDIRS, noarch and the PLATFORMS in conda/base/constants.py at
// 26.11.0, the subdirs split_platform (conda/common/url.py) reads as a channel's platform.
var knownSubdirs = map[string]bool{"noarch": true, "emscripten-wasm32": true, "wasi-wasm32": true,
	"freebsd-64": true, "linux-32": true, "linux-64": true, "linux-aarch64": true,
	"linux-armv6l": true, "linux-armv7l": true, "linux-ppc64": true, "linux-ppc64le": true,
	"linux-riscv64": true, "linux-s390x": true, "osx-64": true, "osx-arm64": true, "win-32": true,
	"win-64": true, "win-arm64": true, "zos-z": true}

// unknownChannel is what conda writes as the channel of a package whose channel it does not know.
// It is reported as no channel, and is not a dropped value.
const unknownChannel = "<unknown>"

// The url_kind column's values: a package fetched over http or https, and one from a local file
// channel, such as a package the user built.
const (
	kindRemote = "remote"
	kindLocal  = "local"
)

// recordOutcome is what parseRecord made of one package record.
type recordOutcome int

const (
	// recordListed is a record listed as a row.
	recordListed recordOutcome = iota
	// recordIgnored is one conda skips: its file name does not match the name, version and build
	// it states.
	recordIgnored
	// recordUnparsed is one this table cannot read as conda would: not a JSON object it parses,
	// nested deeper than maxJSONDepth, a file name without two hyphens, no name, version or
	// build key, a build_number that is absent, null or not an integer, a channel, or schannel
	// in its place, that is stated and neither null nor a string, or any other field PrefixRecord
	// declares in a form recordFieldsBoxable does not accept.
	recordUnparsed
	// recordDropped is one whose name, version or build is outside the grammar, longer than this
	// table reports, or contains a known credential format, or whose file name contains one.
	recordDropped
	// recordUnsupported is one that is JSON as json.loads reads it only because it states NaN,
	// Infinity or -Infinity, which this table does not read.
	recordUnsupported
	// recordUndecoded is one json.loads decodes as UTF-16 or UTF-32, or as UTF-8 with an encoded
	// surrogate, see pyDecodedOtherwise, which this table does not decode, or one whose file name's
	// name, version or build is not UTF-8 and states a string for it. It is not listed and
	// is counted as undecided, so no row of its environment is complete.
	recordUndecoded
)

// parsedRecord is one package record's package and what was left out of it.
type parsedRecord struct {
	entry         condaEntry
	outcome       recordOutcome
	droppedValues int
	// subdirMissing is a record that states no subdir, or a null one.
	subdirMissing bool
	// channelMissing is a record whose channel conda derives from its download URL.
	channelMissing bool
	// undecided is a listed record with a field in a form conda may accept or refuse, see
	// fieldUndecided, or a channel that is an object conda may build a channel from. It is
	// listed incomplete, its siblings are incomplete, and its channel is not reported when the
	// channel is the field in that form.
	undecided bool
	// linkScriptsUndecided is a record whose has_link_scripts is withheld, see linkScripts.
	linkScriptsUndecided bool
	// urlDir is the remote download URL up to its last `/`, when what follows is the package file
	// the record's name, version and build give, for historyNamesRecord. It is never reported.
	urlDir string
}

// utf8BOM is the byte order mark json.loads skips at the start of a UTF-8 document it is given as
// bytes (detect_encoding in Lib/json/__init__.py returns utf-8-sig for it).
var utf8BOM = []byte("\xef\xbb\xbf")

// parseRecord reads one package record, fileName being its name in conda-meta. Each member is
// visited without decoding the others, so a record's large files and paths_data cost one scan for
// where they end and nothing more. A repeated key keeps its last value, as json.loads does.
func parseRecord(fileName string, data []byte) parsedRecord {
	// conda passes the record's bytes to json.loads (PrefixData._load_single_record in
	// conda/core/prefix_data.py at 26.11.0), which decodes them with the encoding detect_encoding
	// picks and the surrogatepass error handler, skipping one leading UTF-8 byte order mark. A
	// record json.loads decodes otherwise than as UTF-8 this table reads is not decoded here, see
	// pyDecodedOtherwise, and one that is not UTF-8 by either reading raises UnicodeDecodeError.
	if pyDecodedOtherwise(data) {
		return parsedRecord{outcome: recordUndecoded}
	}
	data = bytes.TrimPrefix(data, utf8BOM)
	if !utf8.Valid(data) {
		if utf8WithSurrogates(data) {
			return parsedRecord{outcome: recordUndecoded}
		}
		return parsedRecord{outcome: recordUnparsed}
	}
	if jsonTooDeep(data) || jsonIntegerTooLong(data) {
		return parsedRecord{outcome: recordUnparsed}
	}
	if !json.Valid(data) {
		// json.loads also reads NaN, Infinity and -Infinity as floats, which conda may then box
		// into a value, such as "nan" for a subdir. Such a record is not modeled, and is counted
		// apart from one conda cannot read.
		if jsonValidWithNonFinite(data) {
			return parsedRecord{outcome: recordUnsupported}
		}
		return parsedRecord{outcome: recordUnparsed}
	}
	wanted := map[string][]byte{"name": nil, "version": nil, "build": nil, "build_number": nil,
		"channel": nil, "schannel": nil, "subdir": nil, "url": nil, "md5": nil, "sha256": nil}
	if !jsonMembers(data, func(key string, value []byte) bool {
		if _, keep := wanted[key]; keep || recordFieldKeys[key] {
			wanted[key] = value
		}
		return true
	}) {
		return parsedRecord{outcome: recordUnparsed}
	}
	// str.rsplit("-", 2) on the name without ".json": fewer than three parts raises in conda.
	stem := strings.TrimSuffix(fileName, ".json")
	cut := strings.LastIndexByte(stem, '-')
	if cut < 0 {
		return parsedRecord{outcome: recordUnparsed}
	}
	cutVersion := strings.LastIndexByte(stem[:cut], '-')
	if cutVersion < 0 {
		return parsedRecord{outcome: recordUnparsed}
	}
	parts := [3]string{stem[:cutVersion], stem[cutVersion+1 : cut], stem[cut+1:]}
	// conda builds the tuple of all three values before it compares it with the file name's, so a
	// record without one of the keys raises KeyError whatever the others state.
	for _, key := range []string{"name", "version", "build"} {
		if wanted[key] == nil {
			return parsedRecord{outcome: recordUnparsed}
		}
	}
	// conda compares the whole tuple, so every part is checked before a part that is not UTF-8
	// makes the record undecided, and a mismatch any encoding gives ignores the record.
	var stated [3]string
	undecodedPart := false
	for _, part := range parts {
		undecodedPart = undecodedPart || !utf8.ValidString(part)
	}
	for index, key := range []string{"name", "version", "build"} {
		// A value that is not a string, null included, never equals the file name's part. A part
		// that is not UTF-8 is decoded by os.scandir with the file system encoding, with surrogate
		// escapes under UTF-8 and as other characters under an encoding such as Latin-1, so any
		// string can equal it, and it is not compared. With such a part, the encoding is unknown,
		// so only an ASCII part, which every file system encoding decodes as itself, is compared,
		// and a mismatch there ignores the record. Otherwise a value with a lone surrogate escape,
		// which json.loads keeps as that code point and encoding/json reads as U+FFFD, never equals
		// a UTF-8 part, as a UTF-8 file name never decodes to a surrogate.
		value, isString := jsonString(wanted[key])
		switch {
		case !isString:
			return parsedRecord{outcome: recordIgnored}
		case undecodedPart && !asciiOnly(parts[index]):
			continue
		case value != parts[index] || jsonLoneSurrogate(wanted[key]):
			return parsedRecord{outcome: recordIgnored}
		}
		stated[index] = value
	}
	if undecodedPart {
		return parsedRecord{outcome: recordUndecoded}
	}
	// PackageRecord's build_number is an IntegerField, required and not nullable, so conda cannot
	// build a record without one, with a null one, or with one json.loads does not read as an int or
	// a bool (Field.validate and Entity.__init__ in conda/auxlib/entity.py at 26.11.0), and this
	// table does not list it.
	buildNumber := wanted["build_number"]
	if jsonNull(buildNumber) || (!jsonIntegerRe.Match(buildNumber) &&
		!bytes.Equal(buildNumber, []byte("true")) && !bytes.Equal(buildNumber, []byte("false"))) {
		return parsedRecord{outcome: recordUnparsed}
	}
	// conda list builds a PrefixRecord from every record of the environment, so a record with a
	// field PrefixRecord cannot box, such as a subdir that is an object or a size that is a
	// string, is one conda cannot list, and this table does not list it, see recordFieldsVerdict.
	// A record with a field in a form conda may accept or refuse is listed and undecided.
	verdict := recordFieldsVerdict(wanted)
	if verdict == fieldRefused {
		return parsedRecord{outcome: recordUnparsed}
	}
	// Entity.__init__ reads the channel field's alias, schannel, only when channel is absent, and a
	// null schannel then raises KeyError, as it looks up the channel key to decide whether to
	// re-raise the ValidationError the null raised (conda/auxlib/entity.py at 26.11.0).
	channelRaw, channelStated := wanted["channel"], wanted["channel"] != nil
	if !channelStated && wanted["schannel"] != nil {
		if jsonNull(wanted["schannel"]) {
			return parsedRecord{outcome: recordUnparsed}
		}
		channelRaw, channelStated = wanted["schannel"], true
	}
	// The channel is a ChannelField, whose box passes a number or a boolean to Channel, and
	// Channel.from_value then raises TypeError in has_scheme's re.match (ComposableField.box in
	// conda/auxlib/entity.py, conda/models/channel.py and conda/common/url.py at 26.11.0), which
	// Entity.__init__ does not catch, so conda cannot build the record. ComposableField.box first
	// calls `value.pop('self')` on a value with a pop method, which for an array, a Python list,
	// raises TypeError, as list.pop takes an integer, and only KeyError is caught, so every array
	// is refused too. An object is passed as Channel(**value), see channelObjectVerdict.
	channelUndecided := false
	if channelStated && !jsonNull(channelRaw) && channelRaw[0] != '"' {
		if channelRaw[0] != '{' || channelObjectVerdict(channelRaw) == fieldRefused {
			return parsedRecord{outcome: recordUnparsed}
		}
		channelUndecided = true
	}
	name, version, build := stated[0], stated[1], stated[2]
	// The name, version and build are reported in their own columns and joined as source_file, so
	// a credential format that only their joined form spells, such as `sk-proj-<key>`, is checked
	// on the whole file name.
	if !validName(name) || !validVersion(version) || !validBuild(build) || !credentialFree(fileName) {
		return parsedRecord{outcome: recordDropped}
	}
	scripts, scriptsUndecided := linkScripts(name, wanted["files"])
	result := parsedRecord{entry: condaEntry{Name: name, Version: version, Build: build,
		RecordFile: fileName, LinkScripts: scripts},
		undecided: verdict == fieldUndecided || channelUndecided, linkScriptsUndecided: scriptsUndecided}
	drop := func() { result.droppedValues++ }
	// subdir is decoded once, for the channel and its own column, and only when its JSON text can
	// decode to a value validSubdir accepts, see jsonFits.
	subdirRaw := wanted["subdir"]
	subdir, subdirString := "", false
	if jsonFits(subdirRaw, maxSubdirLen) {
		subdir, subdirString = jsonStringField(subdirRaw)
	}
	// An int is its digits, with `-0` as `0`. A negative one, one longer than the column holds, and
	// a bool, which conda reads as an int, are not reported.
	switch {
	case bytes.Equal(buildNumber, []byte("-0")):
		result.entry.BuildNumber = "0"
	case numberRe.Match(buildNumber):
		result.entry.BuildNumber = string(buildNumber)
	default:
		drop()
	}
	// A channel that is absent, or null, which Entity.__init__ leaves unset, is derived from the
	// download URL (ChannelField.__get__ in conda/models/records.py at 26.11.0), with the channel
	// aliases and custom channels conda is configured with. Without a URL it is Channel(None), the
	// unknown channel, reported as no channel. With one it is not reported, and the record is
	// counted, so its environment is not complete.
	if channelUndecided {
		// Not reported, and the record is undecided.
	} else if !channelStated || jsonNull(channelRaw) {
		result.channelMissing = !jsonNull(wanted["url"])
	} else if len(channelRaw) > maxLocationLen {
		// A channel longer than any conda writes is not decoded, see maxLocationLen, so whether
		// conda builds a channel from it is not checked, and the record is undecided.
		drop()
		result.undecided = true
	} else {
		// parseRecord returned already for a channel that is not a string.
		channel, _ := jsonString(channelRaw)
		// conda writes a record's channel as str(Channel), its base_url joined with its platform,
		// the record's subdir (ChannelField.dump in conda/models/records.py and Channel.__str__ in
		// conda/models/channel.py at 26.11.0), and reads a channel's platform back only when its
		// last segment is one of KNOWN_SUBDIRS (split_platform in conda/common/url.py). So a last
		// segment that is exactly the subdir the record states, when that subdir is one conda
		// knows, is not part of the channel, and the channel is reported without it. A subdir
		// conda does not know, such as `main` or `t`, is part of the channel, which validChannel
		// then decides on as written. A base that ends in `/`, from a `//` before the subdir, is
		// not the base_url conda joins, which join_url strips of slashes, and is withheld. Any
		// other subdir segment is withheld by validChannel.
		reported := channel
		if subdirString && knownSubdirs[subdir] {
			if base, cut := strings.CutSuffix(channel, "/"+subdir); cut {
				reported = base
				if strings.HasSuffix(base, "/") {
					reported = ""
				}
			}
		}
		switch {
		case channel == unknownChannel || channel == "None:///<unknown>" || channel == "None":
			// Channel.from_value reads each of these as the unknown channel
			// (conda/models/channel.py at 26.11.0).
		case channelURLUndecided(channel):
			// Not reported, and the record is undecided, see channelURLUndecided.
			result.undecided = true
		case reported != "" && validChannel(reported):
			result.entry.Channel = reported
		case localChannel(channel):
		case localChannelUnsafe(channel):
			// Not reported, and the record is undecided, see localChannelUnsafe.
			result.undecided = true
		default:
			drop()
		}
	}
	// conda derives an absent or null subdir from the download URL or the legacy platform and arch
	// keys (SubdirField in conda/models/records.py at 26.11.0, and Entity.__init__ in
	// conda/auxlib/entity.py, which leaves a field that is not required unset for None). It is not
	// reported, and the record is counted, so its environment is not complete. A number is read as
	// str() of it (StringField.box), which for an integer is its decimal digits, and any other
	// number or a boolean is not reported.
	if jsonNull(subdirRaw) {
		result.subdirMissing = true
	} else if subdirString && validSubdir(subdir) {
		result.entry.Subdir = subdir
	} else {
		drop()
	}
	if raw := wanted["url"]; !jsonNull(raw) {
		kind, host, ok := "", "", false
		// conda derives an absent channel from the url, and an absent subdir as Channel(url).subdir
		// (ChannelField and SubdirField in conda/models/records.py at 26.11.0), so for either the
		// url is checked as a channel, see channelURLUndecided. A url longer than any conda writes
		// is not decoded or parsed, see maxLocationLen, and so not checked, which leaves such a
		// record undecided.
		derived := result.channelMissing || result.subdirMissing
		if len(raw) <= maxLocationLen {
			if location, isString := jsonString(raw); isString {
				kind, host, ok = locationParts(location)
				if derived && channelURLUndecided(location) {
					result.undecided = true
				}
			}
		} else if derived {
			result.undecided = true
		}
		result.entry.URLKind, result.entry.URLHost = kind, host
		if !ok {
			drop()
		}
		if kind == kindRemote {
			location, _ := jsonString(raw)
			cut := strings.LastIndexByte(location, '/')
			if file := location[cut+1:]; file == stem+".conda" || file == stem+".tar.bz2" {
				result.urlDir = location[:cut]
			}
		}
	}
	for _, digest := range []struct {
		key    string
		length int
		field  *string
	}{{"md5", 32, &result.entry.MD5}, {"sha256", 64, &result.entry.SHA256}} {
		raw := wanted[digest.key]
		if jsonNull(raw) {
			continue
		}
		value, isString := "", false
		if jsonFits(raw, digest.length) {
			value, isString = jsonString(raw)
		}
		switch {
		case isString && value == "":
			// conda writes an empty digest for a package whose channel states none, and the column
			// is as empty as the record's value, so nothing is left out.
		case isString && len(value) == digest.length && hexRe.MatchString(value):
			*digest.field = value
		default:
			drop()
		}
	}
	return result
}

// pyDecodedOtherwise reports whether json.loads, given data as bytes, decodes it as UTF-16 or
// UTF-32, as detect_encoding in Lib/json/__init__.py at CPython v3.13.5 picks: for a UTF-32 or
// UTF-16 byte order mark, and, with no UTF-8 one, for a zero first or second byte of a document of
// four bytes or more, or of exactly two bytes. A record conda writes is UTF-8, so such a record
// was written by another tool, and this table does not decode it.
func pyDecodedOtherwise(data []byte) bool {
	for _, mark := range []string{"\x00\x00\xfe\xff", "\xff\xfe", "\xfe\xff"} {
		if bytes.HasPrefix(data, []byte(mark)) {
			return true
		}
	}
	if bytes.HasPrefix(data, utf8BOM) {
		return false
	}
	return (len(data) >= 4 || len(data) == 2) && (data[0] == 0 || data[1] == 0)
}

// utf8WithSurrogates reports whether data, which is not valid UTF-8, is UTF-8 once the three-byte
// encodings of the surrogates U+D800 to U+DFFF are admitted, which the surrogatepass error handler
// json.loads decodes with accepts (Lib/json/__init__.py at CPython v3.13.5).
func utf8WithSurrogates(data []byte) bool {
	for index := 0; index < len(data); {
		char, size := utf8.DecodeRune(data[index:])
		if char == utf8.RuneError && size <= 1 {
			if index+2 < len(data) && data[index] == 0xed && data[index+1] >= 0xa0 &&
				data[index+1] <= 0xbf && data[index+2] >= 0x80 && data[index+2] <= 0xbf {
				index += 3
				continue
			}
			return false
		}
		index += size
	}
	return true
}

// jsonIntegerRe is a JSON number json.loads reads as an int: no fraction and no exponent.
var jsonIntegerRe = regexp.MustCompile(`^-?(0|[1-9][0-9]*)$`)

// jsonStringField returns the value a conda StringField holds for a raw JSON value, and whether it
// holds one this table reports: a string as it is, and an integer as Python's str() writes the int
// json.loads reads, which is its digits, with `-0` as `0`. A float, whose str() form depends on
// Python's float formatting, and a boolean, which str() writes as `True` or `False`, are not.
func jsonStringField(raw []byte) (string, bool) {
	if value, isString := jsonString(raw); isString {
		return value, true
	}
	if !jsonIntegerRe.Match(raw) {
		return "", false
	}
	if string(raw) == "-0" {
		return "0", true
	}
	return string(raw), true
}

// credentialFree reports whether no value contains a known credential format.
func credentialFree(values ...string) bool {
	for _, value := range values {
		if redact.ContainsDistinctiveToken(value) {
			return false
		}
	}
	return true
}

// validName, validVersion and validBuild report whether a package's name, version and build string
// can be reported. The length check runs first, so the other checks never scan an oversized value.
func validName(name string) bool {
	return len(name) <= maxNameLen && nameRe.MatchString(name) && credentialFree(name)
}

func validVersion(version string) bool {
	return len(version) <= maxVersionLen && versionRe.MatchString(version) && credentialFree(version)
}

func validBuild(build string) bool {
	return len(build) <= maxBuildLen && buildRe.MatchString(build) && credentialFree(build)
}

func validSubdir(subdir string) bool {
	return len(subdir) <= maxSubdirLen && subdirRe.MatchString(subdir) && credentialFree(subdir)
}

// validRecordFile reports whether a record's file name can be reported: the name, version and
// build it states, which parseRecord checked, and `.json`, with no known credential format in the
// whole name.
func validRecordFile(name string) bool {
	stem, isRecord := strings.CutSuffix(name, ".json")
	cut := strings.LastIndexByte(stem, '-')
	if !isRecord || cut < 0 || !credentialFree(name) {
		return false
	}
	cutVersion := strings.LastIndexByte(stem[:cut], '-')
	return cutVersion >= 0 && validName(stem[:cutVersion]) &&
		validVersion(stem[cutVersion+1:cut]) && validBuild(stem[cut+1:])
}

// validChannel reports whether a record's channel can be reported as written. Only two forms are
// reported, an allowlist rather than a model of how conda reads a channel: a name of `/`-separated
// segments of ASCII letters, digits, `_` and `-`, such as `conda-forge` or `pkgs/main`, and a
// lowercase `http://` or `https://` URL with a host validHost accepts and a path of such segments,
// an optional trailing slash included, as rattler writes one. No `.` is admitted in a name or a
// path segment, so a package file or repodata name conda would strip from the channel
// (strip_pkg_extension in conda/common/path/__init__.py and split_conda_url_easy_parts in
// conda/common/url.py at 26.11.0), a relative path is_path reads, such as `..local` or `./x`, and
// any other form whose reading depends on conda's parser are not reported, and are counted as a
// dropped value. So is one with a segment that is, or looks like, a subdir, see subdirSegmentRe,
// such as `conda-forge/linux-64`, which conda's split_platform strips from the channel
// (conda/common/url.py at 26.11.0), so the text as written is not the channel conda uses.
// parseRecord removes a last segment that is the record's own subdir before it calls this. A host containing `.conda`, `.tar.bz2`, `.json` or `.msgpack.zst`, in any case,
// is not reported either, as conda strips such a name after it splits off a trailing subdir.
//
// A channel that could carry an anaconda.org token under any reading is not reported, because
// removing the credential would report a channel the record does not state: one containing `/t/`
// anywhere, which is where conda's split_anaconda_token finds a token
// (re.search(r"/t/([a-zA-Z0-9-]*)", url) in conda/common/url.py at 26.11.0), a host named `t`
// included, and one with a `t` path segment, which the channel alias and the subdir conda joins
// to a name or URL would turn into `/t/`. libmamba (token_prefix in libmamba/src/specs/conda_url.cpp
// at mamba 2.10.0) and rattler (rattler_redaction) also match `t` case-sensitively, so `T` is a
// path segment. A host is compared without case, as conda lowercases it. A URL with user
// information, a query or a fragment is not reported either.
func validChannel(channel string) bool {
	if len(channel) > maxChannelLen || !credentialFree(channel) || strings.Contains(channel, "/t/") {
		return false
	}
	lower := strings.ToLower(channel)
	for _, extension := range []string{".conda", ".tar.bz2", ".json", ".msgpack.zst"} {
		if strings.Contains(lower, extension) {
			return false
		}
	}
	path := channel
	if scheme, rest, isURL := strings.Cut(channel, "://"); isURL {
		if scheme != "http" && scheme != "https" {
			return false
		}
		host, below, _ := strings.Cut(rest, "/")
		// A host named t is `/t/` once conda joins a subdir to the URL. conda lowercases the host
		// (Url.__new__ in conda/common/url.py at 26.11.0) before split_anaconda_token reads the
		// URL, so a host `T` is `t` too.
		if strings.EqualFold(host, "t") || !validHost(host) {
			return false
		}
		if below == "" {
			return true
		}
		if path = strings.TrimSuffix(below, "/"); path == "" {
			return false
		}
	}
	for _, segment := range strings.Split(path, "/") {
		if segment == "t" || !segmentRe.MatchString(segment) || subdirSegmentRe.MatchString(segment) {
			return false
		}
	}
	return true
}

// pyHasSchemeRe is conda's has_scheme (conda/common/url.py at 26.11.0), matched at the start.
var pyHasSchemeRe = regexp.MustCompile(`^[a-z][a-z0-9]{0,11}://`)

// channelURLUndecided reports whether a channel, or a url conda derives a channel from, is one
// that conda may fail to build a channel from. Channel.from_value passes a value conda's
// has_scheme reads as a URL, a file URL first through
// win_path_backout, to Channel.from_url, whose parse_conda_channel_url (conda/models/channel.py,
// conda/common/url.py and conda/common/path/windows.py at 26.11.0) raises ValueError, or
// UnicodeError, which Entity.__init__ does not catch, so conda list may fail for the whole
// environment:
//   - split_conda_url_easy_parts reads the port of urlparse's result, and ParseResult.port raises
//     for a port that is not ASCII digits or is over 65535 (Lib/urllib/parse.py at CPython
//     v3.13.5), and urlsplit for a netloc with `[` or `]` it does not read as an IPv6 literal.
//   - _read_channel_configuration raises for a port with an empty host, such as
//     `https://:80/conda-forge`, unless the URL matches a configured channel.
//   - percent_decode decodes the channel's name and the package file name, parts of the path,
//     and raises for a path with an escape and a non-ASCII character, or whose escapes do not
//     decode to UTF-8, such as `%FF`, see percentDecodeRaises. Which part of the path is the name
//     depends on the channels conda is configured with, so the whole path is checked.
//   - urlsplit removes each tab, carriage return and line feed before it splits, so
//     `/conda-forge/%F\nF` is read as `/conda-forge/%FF`, raises for `[` or `]` anywhere in the
//     netloc, user information included, and _checknetloc raises for a non-ASCII netloc that NFKC
//     normalization gives a `/`, `?`, `#`, `@` or `:`, such as a fullwidth colon.
//
// split_conda_url_easy_parts removes the first `/t/<token>` with split_anaconda_token before it
// parses the URL, which can join a `:` or a `[` after the token to the host, so
// `https://example.com/t/tok:65536/conda-forge` is read with the port 65536, and the URL is read
// with that token removed, unless it then no longer has a scheme, as for a host named t, when it
// is read as written. The netloc is then read after those three characters are removed, up to the first `/`, `?` or `#`,
// and is undecided when it has a `[`, a `]` or a non-ASCII character. The host and port are the
// netloc after its last `@`, and the port follows the first `:`. split_conda_url_easy_parts takes
// the package file name from the whole URL, its query and fragment included, when the URL ends in
// a package or repodata extension, see pyHasPackageExtension, and percent_decode decodes it, so
// the path is checked up to a `?` or `#` only when the URL has no such extension. The extension
// is looked for after the tabs, carriage returns and line feeds and the trailing slashes are
// removed, as conda finds it after split_anaconda_token strips trailing slashes and
// split_platform's urlparse removes those characters, and the file name is then checked as the
// whole URL after its scheme, netloc included, a superset of the name conda's rsplit takes, as
// for `https://example.com%FF.conda`, whose name conda takes from the second slash of `://`.
// split_conda_url_easy_parts looks for the extension after split_platform removes a trailing
// known subdir, as platform removal can expose a file name, so the extension is looked for both
// with and without such a subdir, see withoutTrailingSubdir, so a URL such as
// `https://example.com%FF.conda/linux-64` is undecided too. split_platform reads the path with
// urlparse, which splits `;` parameters off its last segment and a query and a fragment off the
// URL, detaches a trailing file name before it looks for the subdir, and rebuilds the URL with
// geturl, which drops an empty parameter, query or fragment, so `https://example.com%FF.conda/linux-64?`
// becomes `https://example.com%FF.conda`. That rebuilding is not modeled: a URL with a `;`, `?` or
// `#` and a segment that is a known subdir, compared without case, is undecided.
//
// A value has_scheme does not read as a URL, such as one with an uppercase scheme, reaches
// Channel.from_url too when is_path reads it as a path, through path_to_url, or when it has a
// package extension, through a urlparse that puts `//` before it, and reaches urllib's urlsplit
// otherwise, through split_platform (Channel.from_value in conda/models/channel.py and
// PATH_MATCH_REGEX in conda/common/path/__init__.py at 26.11.0). path_to_url turns `\` into `/`
// and puts `file://` before the path, and split_anaconda_token then removes the first
// `/t/<token>`, which can leave a port with no host, so `/t/tok:99999/a` is read as
// `file://:99999/a`, which ParseResult.port or _read_channel_configuration refuses. Rather than
// model each of those readings, such a value is decided only in two forms, an allowlist: a plain
// name, see plainChannelName, which is neither a path is_path reads nor a package file and so is
// read by from_channel_name, and a local path localChannel accepts, whose bytes leave no port,
// escape or separator for conda to read. Any other value with no scheme is undecided, such as
// `./x`, `..local`, `~/x`, `//server/share`, a backslash path, `file:x`, a package file name, a
// `%`, a `[` or `]`, a non-ASCII character, a tab, a carriage return or a line feed, or a `:`
// other than the colon of a leading drive letter, such as `example.com:65536/x.conda`,
// `C:65536/x.conda`, `a:b.conda` or `/t/tok:99999/a`.
//
// Such a record is undecided rather than refused, as conda resolves a channel against its
// configured channels before it is built.
func channelURLUndecided(value string) bool {
	start := pyHasSchemeRe.FindStringIndex(value)
	if start == nil {
		return strings.Count(value, "/") > maxChannelNameSlashes ||
			(!plainChannelName(value) && !localChannel(value))
	}
	// Channel.from_value backs out a file URL's backslashes when has_scheme reads it as a URL, so
	// `file:\\host\channel`, with no `://`, is a value with no scheme above. It also backs them
	// out for a package file with no scheme, such as `file:\\host\x.conda`, which is undecided
	// above as neither a plain name nor a local channel, without modeling that back-out.
	if strings.HasPrefix(value, "file:") {
		value = pyWinPathBackout(value)
	}
	// A URL or local channel under a configured migrated_custom_channels entry is resolved by
	// _get_channel_for_name too, one recursive call for each `/` of the name it forms from the
	// URL's path (_read_channel_configuration in conda/models/channel.py at 26.11.0), so a URL
	// with more slashes than a plain name may have is undecided as a deep plain name is.
	if strings.Count(value, "/") > maxChannelNameSlashes {
		return true
	}
	// split_platform's urlparse removes tabs and line ends from what split_anaconda_token leaves,
	// so `http://t/tok\n/[bad`, which leaves `http:/\n/[bad`, is read as `http://[bad`.
	lineEnds := strings.NewReplacer("\t", "", "\r", "", "\n", "")
	if stripped := lineEnds.Replace(pySplitAnacondaToken(value)); pyHasSchemeRe.MatchString(stripped) {
		value = stripped
	}
	start = pyHasSchemeRe.FindStringIndex(value)
	rest := lineEnds.Replace(value[start[1]:])
	// split_platform reads the path with urlparse, which splits `;` parameters, a query and a
	// fragment off it, and rebuilds the URL with geturl, which drops each of them that is empty,
	// so a URL with a `;`, `?` or `#` and a known subdir segment is not modeled.
	if strings.ContainsAny(rest, ";?#") && hasKnownSubdirSegment(rest) {
		return true
	}
	packaged := pyHasPackageExtension(strings.TrimRight(rest, "/")) ||
		pyHasPackageExtension(withoutTrailingSubdir(rest))
	if packaged && percentDecodeRaises(rest) {
		return true
	}
	netloc, path := rest, ""
	if end := strings.IndexAny(rest, "/?#"); end >= 0 {
		netloc, path = rest[:end], rest[end:]
	}
	if end := strings.IndexAny(path, "?#"); end >= 0 && !packaged {
		path = path[:end]
	}
	if strings.ContainsAny(netloc, "[]") || !asciiOnly(netloc) {
		return true
	}
	hostinfo := netloc[strings.LastIndexByte(netloc, '@')+1:]
	host, port, _ := strings.Cut(hostinfo, ":")
	if port != "" {
		if host == "" {
			return true
		}
		for index := 0; index < len(port); index++ {
			if port[index] < '0' || port[index] > '9' {
				return true
			}
		}
		digits := strings.TrimLeft(port, "0")
		if number, _ := strconv.Atoi("0" + digits); len(digits) > 5 || number > 65535 {
			return true
		}
	}
	return percentDecodeRaises(path)
}

// plainChannelName reports whether a channel with no scheme is a plain name: ASCII letters,
// digits, `_`, `-` and `/`, not starting with `/`, such as `conda-forge`, `pkgs/main` or
// `conda-forge/`. is_path reads none of them as a path, as none starts with `.`, `~`, `/` or a
// drive letter and a colon, none has a package extension, and none has a `:`, so urlparse reads
// no scheme, netloc or port in it, and Channel.from_value reads it with from_channel_name, which
// joins it to the channel alias (Channel.from_value and _get_channel_for_name in
// conda/models/channel.py at 26.11.0). validChannel then decides whether it is reported.
// _get_channel_for_name looks up each shorter prefix of the name in a recursive helper, one call
// for each `/`, so a name with more slashes than CPython's default recursion limit of 1,000, less
// the frames below it, raises RecursionError, which PrefixData.load does not catch, before
// `conda list` lists the environment. A name with more than maxChannelNameSlashes is not plain, so
// it is undecided.
func plainChannelName(value string) bool {
	if value == "" || value[0] == '/' || strings.Count(value, "/") > maxChannelNameSlashes {
		return false
	}
	for index := 0; index < len(value); index++ {
		char := value[index]
		switch {
		case char >= 'a' && char <= 'z', char >= 'A' && char <= 'Z', char >= '0' && char <= '9':
		case char == '_', char == '-', char == '/':
		default:
			return false
		}
	}
	return true
}

// hasKnownSubdirSegment reports whether a segment after the first of rest, a URL after its scheme,
// is one of knownSubdirs, compared without case, up to its first `;`, `?` or `#`.
func hasKnownSubdirSegment(rest string) bool {
	_, path, _ := strings.Cut(rest, "/")
	for segment := range strings.SplitSeq(path, "/") {
		if end := strings.IndexAny(segment, ";?#"); end >= 0 {
			segment = segment[:end]
		}
		if knownSubdirs[strings.ToLower(segment)] {
			return true
		}
	}
	return false
}

// withoutTrailingSubdir is rest, a URL after its scheme with its tabs, carriage returns and line
// feeds removed, as split_platform leaves it when the path ends in a known subdir, compared without
// case and with trailing slashes removed (conda/common/url.py at 26.11.0): that subdir and the
// trailing slashes are removed from the path, and the query and fragment kept. rest with its
// trailing slashes removed is returned when the path ends in no known subdir.
func withoutTrailingSubdir(rest string) string {
	tail := ""
	if end := strings.IndexAny(rest, "?#"); end >= 0 {
		rest, tail = rest[:end], rest[end:]
	}
	slash := strings.IndexByte(rest, '/')
	if slash < 0 {
		return strings.TrimRight(rest+tail, "/")
	}
	path := strings.TrimRight(rest[slash:], "/")
	cut := strings.LastIndexByte(path, '/')
	if cut < 0 || !knownSubdirs[strings.ToLower(path[cut+1:])] {
		return strings.TrimRight(rest+tail, "/")
	}
	return strings.TrimRight(rest[:slash]+path[:cut]+tail, "/")
}

// pyHasPackageExtension reports whether conda's strip_pkg_extension finds an extension at the end
// of value (conda/common/path/__init__.py at 26.11.0): `.conda` or `.tar.bz2` in any case, the
// package extensions conda's own extractors register, or `.json`, `.json.zst` or `.msgpack.zst`
// as written.
func pyHasPackageExtension(value string) bool {
	lower := strings.ToLower(value)
	return strings.HasSuffix(lower, ".conda") || strings.HasSuffix(lower, ".tar.bz2") ||
		strings.HasSuffix(value, ".json") || strings.HasSuffix(value, ".json.zst") ||
		strings.HasSuffix(value, ".msgpack.zst")
}

// pyAnacondaTokenRe is where conda's split_anaconda_token finds a token (conda/common/url.py at
// 26.11.0).
var pyAnacondaTokenRe = regexp.MustCompile(`/t/([a-zA-Z0-9-]*)`)

// pySplitAnacondaToken is the URL conda's split_anaconda_token returns (conda/common/url.py at
// 26.11.0): the first `/t/<token>` removed, which can join what came before it to what follows,
// and trailing slashes then removed.
func pySplitAnacondaToken(url string) string {
	match := pyAnacondaTokenRe.FindStringIndex(url)
	if match == nil {
		return strings.TrimRight(url, "/")
	}
	return strings.TrimRight(url[:match[0]]+url[match[1]:], "/")
}

// asciiOnly reports whether text has only ASCII bytes.
func asciiOnly(text string) bool {
	for index := 0; index < len(text); index++ {
		if text[index] >= utf8.RuneSelf {
			return false
		}
	}
	return true
}

// pyWinPathBackout is conda's win_path_backout (conda/common/path/windows.py at 26.11.0): each
// backslash not followed by a space becomes `/`, and `:////` then becomes `://`.
func pyWinPathBackout(value string) string {
	var out strings.Builder
	for index := 0; index < len(value); index++ {
		if value[index] == '\\' && (index+1 == len(value) || value[index+1] != ' ') {
			out.WriteByte('/')
			continue
		}
		out.WriteByte(value[index])
	}
	return strings.ReplaceAll(out.String(), ":////", "://")
}

// pyPercentEscapeRe is an escape conda's percent_decode decodes (conda/common/url.py at 26.11.0).
var pyPercentEscapeRe = regexp.MustCompile(`%[0-9A-Fa-f]{2}`)

// percentDecodeRaises reports whether conda's percent_decode raises for text: one with an escape
// pyPercentEscapeRe matches, read left to right as its re.finditer finds them, and a non-ASCII
// character, which it encodes as ASCII, or whose decoded bytes are not UTF-8, which
// codecs.utf_8_decode refuses, an encoded surrogate included. Text with no escape is returned as
// it is.
func percentDecodeRaises(text string) bool {
	if !pyPercentEscapeRe.MatchString(text) {
		return false
	}
	decoded := make([]byte, 0, len(text))
	for index := 0; index < len(text); index++ {
		char := text[index]
		switch {
		case char >= utf8.RuneSelf:
			return true
		case char == '%' && pyPercentEscapeRe.MatchString(text[index:min(index+3, len(text))]):
			value, _ := strconv.ParseUint(text[index+1:index+3], 16, 8)
			decoded = append(decoded, byte(value))
			index += 2
		default:
			decoded = append(decoded, char)
		}
	}
	return !utf8.Valid(decoded)
}

// localChannel reports whether a channel is a local one, which conda writes for a package from a
// channel on this computer's disk: `file:///` followed by a path localFileURL accepts, or a path
// starting with exactly one `/` that localPath accepts, or one starting with an ASCII drive letter,
// a colon and `/`. Its path is not reported, because it names a directory of the user's, and
// url_kind is then `local`. Any other form is not reported and is counted, an allowlist rather
// than a model of conda's is_path and url_to_path (conda/common/path/__init__.py at 26.11.0): an
// empty `file://`, a `file://` URL with any host, which url_to_path reads as a Windows UNC share
// for a host other than localhost, a UNC path starting with `//` or `\\`, a backslash, a
// drive-relative form such as `C:foo` or `file:///C:foo`, and a relative path such as `./x` or
// `~/x`. A path in one of those forms with a byte localPathSafe does not accept is undecided, see
// localChannelUnsafe. A path with `/t/` is not local either: conda builds a channel from a local
// path with path_to_url and from a file URL with Channel.from_url, and both reach
// split_anaconda_token, which removes the first `/t/<token>` (conda/common/url.py at 26.11.0), so
// `/t/tok@example.com/a` is read as a channel on the host example.com with a token, and
// `file:///t/tok` as `https://file`.
func localChannel(channel string) bool {
	path, isLocal := localChannelPath(channel)
	return isLocal && !strings.Contains(channel, "/t/") && localPathSafe(path)
}

// localChannelUnsafe reports whether a channel is in a form localChannel accepts but for a byte
// localPathSafe does not accept. conda builds a channel from a local path with path_to_url and
// parse_conda_channel_url (conda/models/channel.py and conda/common/url.py at 26.11.0), and each
// such byte is one whose reading this table does not model: a `%`, which percent_decode decodes
// in the channel's name and which raises UnicodeDecodeError for escapes that are not UTF-8, such
// as `%ff`, and UnicodeEncodeError for a name with a non-ASCII character and an escape, a
// non-ASCII character, which path_to_url encodes from its UTF-8 bytes and which raises
// UnicodeEncodeError for a lone surrogate, such as `\ud800`, that Go's JSON decoder reads as
// U+FFFD, and a tab, carriage return or line feed, which CPython's urlsplit removes before it
// splits (_UNSAFE_URL_BYTES_TO_REMOVE in Lib/urllib/parse.py at v3.13.5), so `/\n/server/share`
// is read as the UNC share `//server/share` and `file:///\t` as an empty URL. Entity.__init__
// catches none of these errors, so conda list may fail for the whole environment, and such a
// record is undecided rather than refused.
func localChannelUnsafe(channel string) bool {
	path, isLocal := localChannelPath(channel)
	return isLocal && !localPathSafe(path)
}

// localChannelPath returns the path a channel in a local form states, as localPathForm reads it,
// and whether the channel is in such a form.
func localChannelPath(channel string) (string, bool) {
	if strings.HasPrefix(channel, "file:") {
		path, isFile := strings.CutPrefix(channel, "file:///")
		return path, isFile && localPathForm(path)
	}
	if strings.Contains(channel, "://") {
		return "", false
	}
	if rest, rooted := strings.CutPrefix(channel, "/"); rooted {
		return rest, localPathForm(rest)
	}
	return channel, windowsDrive(channel) && localPathForm(channel)
}

// windowsDrive reports whether a path starts with an ASCII drive letter and a colon.
func windowsDrive(path string) bool {
	return len(path) >= 2 && ((path[0] >= 'A' && path[0] <= 'Z') || (path[0] >= 'a' && path[0] <= 'z')) &&
		path[1] == ':'
}

// localPath reports whether an absolute path with its leading `/` removed, as a local channel or a
// `file:///` URL states it, names a directory on this computer's disk the same way on every
// reading: one localPathForm accepts whose every byte localPathSafe accepts.
func localPath(path string) bool {
	return localPathForm(path) && localPathSafe(path)
}

// localPathSafe reports whether every byte of a local path is one of a small set whose reading
// does not depend on conda's percent decoding, its encoding of non-ASCII text or CPython's URL
// parser: ASCII letters and digits, `/`, `-`, `_`, `.`, `~`, `+`, `@`, a space, and a `:` only as
// the colon of a leading drive letter. This is an allowlist, so any other byte, such as a `%`, a
// control character, a non-ASCII character or a `:` later in the path, is not accepted. A space
// is kept as it is by path_to_url, urlparse and parse_conda_channel_url (conda/common/url.py and
// conda/models/channel.py at 26.11.0), so a local channel such as `C:/Users/Alice Smith/conda-bld`
// is local. A `.` is accepted although abspath removes `.` and `..` segments, as the path is not
// reported.
func localPathSafe(path string) bool {
	for index := 0; index < len(path); index++ {
		char := path[index]
		switch {
		case char >= 'a' && char <= 'z', char >= 'A' && char <= 'Z', char >= '0' && char <= '9':
		case strings.IndexByte("/-_.~+@ ", char) >= 0:
		case char == ':' && index == 1 && windowsDrive(path):
		default:
			return false
		}
	}
	return true
}

// localPathForm reports whether a path, as localPath reads it, is not empty, has no other `/` at
// its start, no `//` anywhere, no backslash, no `|`, no `?` or `#`, which start a file URL's query
// or fragment, so the text after them is no part of the path conda reads, and a first segment
// with a colon only when it is a drive letter and a colon followed by `/`, so `C:pkgs`, a path
// relative to drive C's current directory, is not one.
func localPathForm(path string) bool {
	if path == "" || strings.HasPrefix(path, "/") || strings.Contains(path, "//") ||
		strings.ContainsAny(path, `\|?#`) {
		return false
	}
	first, _, below := strings.Cut(path, "/")
	if !strings.Contains(first, ":") {
		return true
	}
	return len(first) == 2 && windowsDrive(first) && below
}

// validHost reports whether a host, with an optional port, can be reported: DNS labels of letters,
// digits and hyphens, and a port from 1 to 65535 with no leading zero, as a URL reader reads the
// port as a number, so `:08080` is port 8080 and the text as written is not the host. An IPv6 literal, a label that starts with
// `xn--`, whose meaning depends on an IDNA implementation, an IPv4 address in any form but four
// decimal numbers from 0 to 255 without leading zeros, such as `127.1` or `0x7f.0.0.1`, which a
// URL reader takes for an address the text does not spell, and a known credential format are not
// reported.
func validHost(host string) bool {
	if len(host) > maxHostLen+6 || !hostRe.MatchString(host) || !credentialFree(host) {
		return false
	}
	name, port, hasPort := strings.Cut(host, ":")
	if len(name) > maxHostLen {
		return false
	}
	if number, err := strconv.Atoi(port); hasPort && (err != nil || number < 1 || number > 65535) {
		return false
	}
	labels := strings.Split(name, ".")
	for _, label := range labels {
		if strings.HasPrefix(strings.ToLower(label), "xn--") {
			return false
		}
	}
	// A host whose last label is a number, decimal or `0x` hexadecimal, is an IPv4 address to a
	// URL reader (the ends-in-a-number checker of the WHATWG URL standard, and inet_aton, which
	// getaddrinfo uses).
	last := strings.ToLower(labels[len(labels)-1])
	if !decimalRe.MatchString(last) && !hexNumberRe.MatchString(last) {
		return true
	}
	if len(labels) != 4 {
		return false
	}
	for _, label := range labels {
		if number, err := strconv.Atoi(label); err != nil || number > 255 ||
			strconv.Itoa(number) != label {
			return false
		}
	}
	return true
}

// decimalRe and hexNumberRe are a host label that is a decimal or a `0x` hexadecimal number.
var (
	decimalRe   = regexp.MustCompile(`^[0-9]+$`)
	hexNumberRe = regexp.MustCompile(`^0x[0-9a-f]*$`)
)

// locationParts returns the kind and host of a record's url, and whether both were reported as
// the record states them. Only two forms are reported: a lowercase `http://` or `https://` URL
// with a host validHost accepts is remote, with that host, and a `file:///` URL, whose host is
// empty, followed by an absolute path, see localFileURL, is local, with no host. Any other
// location has no kind and no host, and is counted: an
// http or https URL whose host is not reported, an uppercase scheme, which conda's has_scheme
// does not read as one (conda/common/url.py at 26.11.0), a file URL with a host, which conda's
// url_to_path reads as a Windows UNC share for any host but localhost and the loopback addresses
// (conda/common/path/__init__.py at 26.11.0), an opaque `file:` path, which url_to_path refuses,
// and any other scheme, such as ftp or s3. The URL's user information, path, query and fragment
// are never reported, so an anaconda.org token or a password in it never reaches a column. The
// host is returned as a copy: url.Parse slices it out of location, so a row keeping that slice
// would keep the whole url alive.
func locationParts(location string) (kind, host string, ok bool) {
	parsed, err := url.Parse(location)
	switch {
	case err != nil:
		return "", "", false
	case localFileURL(location) && parsed.Host == "":
		return kindLocal, "", true
	case (strings.HasPrefix(location, "http://") || strings.HasPrefix(location, "https://")) &&
		validHost(parsed.Host):
		return kindRemote, strings.Clone(parsed.Host), true
	}
	return "", "", false
}

// localFileURL reports whether a location is `file:///` followed by a path localPath accepts, so a
// path with no host in it: conda's url_to_path percent-decodes the path and keeps a leading `//`
// or `\\` (conda/common/path/__init__.py and percent_decode in conda/common/url.py at 26.11.0), so
// `file:////fileserver/share/x.conda`, `file:///%2ffileserver/share/x.conda` and
// `file:///\\fileserver\share\x.conda` name a Windows UNC share, not this computer's disk, and
// `file:///C:pkgs/x.conda` names a path relative to drive C's current directory.
func localFileURL(location string) bool {
	path, isFile := strings.CutPrefix(location, "file:///")
	return isFile && localPath(path)
}

// The tools conda-meta/history can name as linking a package, the linked_by column's values.
const (
	linkedByConda = "conda"
	linkedByMamba = "mamba"
)

// libmambaCondaVersion is the conda version libmamba writes in each history revision it adds,
// its default for CommandParams.conda_version (libmamba/include/mamba/core/context_params.hpp at
// mamba 2.10.0), which mamba 2 and micromamba leave as it is. conda added the `# conda version:`
// line in 4.4.0 (conda/history.py at 4.3.34 writes no such line), so no conda revision has 3.8.0.
const libmambaCondaVersion = "3.8.0"

// historyResult is what parseHistory made of an environment's conda-meta/history.
type historyResult struct {
	// undecided is a history that does not establish which tool linked each package: one that is
	// not UTF-8, which conda cannot read, one with a `# cmd:` line cmdSplittable does not
	// accept in a revision whose version is not libmamba's, or one with more revisions or
	// distinct dists than maxHistoryEntries.
	undecided bool
	// revisions counts the revision headers, `==> <date> <==`.
	revisions int
	// linkedBy maps each `<name>-<version>-<build>` whose last mention is a `+` line to the tool
	// that wrote that revision, or "" when the revision does not establish one.
	linkedBy map[string]string
	// versionUnknown holds each dist in linkedBy whose revision states a conda version that is
	// neither libmamba's nor one historyVersionKnown accepts, so its tool is withheld rather than
	// not established.
	versionUnknown map[string]bool
	// channel maps each dist in linkedBy to the text its last mention states before its last `::`,
	// the channel and, when the line states one, the subdir, or holds no entry when that mention has
	// no `::`. linked_by is reported only when this text spells the record's channel and subdir,
	// see historyNamesRecord.
	channel map[string]string
	// libmamba holds each dist in channel whose last mention is in a revision with libmamba's
	// version marker, see historyNamesRecord.
	libmamba map[string]bool
	// relinkUnconfirmed holds each dist whose last mention is a `+` line of a revision that
	// established a tool, followed by a revision another tool wrote, or one whose tool is not
	// established, or that is not the dist's only line in the history and so may restate it, or
	// that is in a revision listing every package the environment holds that did not create it,
	// or that is in a revision conda's History class wrote, see parseHistory. Its linkedBy is "".
	relinkUnconfirmed map[string]bool
	// lineAmbiguous holds each dist whose last mention is a `+` line with more than one `::`,
	// which conda's dist_str_to_quad splits at the first and this table at the last, or whose last
	// mention's revision has more than one line about it, see parseHistory. Its linkedBy is "".
	lineAmbiguous map[string]bool
}

// pySpace is the whitespace Python's str.strip, str.split and a `\s` in a str pattern take, the
// characters str.isspace accepts: Go's unicode.IsSpace and the four separators U+001C to U+001F.
const pySpace = `[\t-\r\x1c-\x20\x{85}\x{a0}\x{1680}\x{2000}-\x{200a}\x{2028}\x{2029}\x{202f}\x{205f}\x{3000}]`

// historyHeaderRe, historyCmdRe and historyVersionRe match the lines conda's History.parse reads
// (com_pat, conda_v_pat and sep_pat in conda/history.py at 26.11.0), with re.match, on a line with
// its surrounding whitespace removed.
var (
	historyHeaderRe  = regexp.MustCompile(`^==>` + pySpace + `*(.+?)` + pySpace + `*<==`)
	historyCmdRe     = regexp.MustCompile(`^#` + pySpace + `*cmd:` + pySpace + `*(.+)`)
	historyVersionRe = regexp.MustCompile(`^#` + pySpace + `*conda version:` + pySpace + `*(.+)`)
)

// pyIsSpace reports whether Python's str.isspace accepts r.
func pyIsSpace(r rune) bool { return unicode.IsSpace(r) || (r >= 0x1c && r <= 0x1f) }

// pyLines calls visit with each line of text as Python reads a file opened in text mode and splits
// it with str.splitlines: universal newlines turn `\r\n` and `\r` into `\n`, and splitlines also
// ends a line at `\v`, `\f`, U+001C to U+001E, U+0085, U+2028 and U+2029. Each line is a slice of
// text and none is kept, so a history of millions of empty lines costs no allocation per line.
func pyLines(text string, visit func(line string)) {
	start := 0
	for index := 0; index < len(text); {
		char, size := utf8.DecodeRuneInString(text[index:])
		switch char {
		case '\n', '\r', '\v', '\f', 0x1c, 0x1d, 0x1e, 0x85, 0x2028, 0x2029:
			visit(text[start:index])
			if char == '\r' && index+1 < len(text) && text[index+1] == '\n' {
				size++
			}
			start = index + size
		}
		index += size
	}
	if start < len(text) {
		visit(text[start:])
	}
}

// parseHistory reads conda-meta/history, the ledger conda and libmamba append a revision to each
// time they change an environment: a `==> <date> <==` header, `# cmd: <argv joined by spaces>`,
// `# conda version: <version>`, then a `-<dist>` line for each package unlinked and a `+<dist>`
// line for each package linked (write_head and write_changes in conda/history.py at 26.11.0,
// History::add_entry in libmamba/src/core/history.cpp at mamba 2.10.0). A dist is
// `<channel>::<name>-<version>-<build>`, or `<name>-<version>-<build>` in revisions conda wrote
// before 4.3.
//
// The lines are read as History.parse reads them: the file decoded as UTF-8, which a file that is
// not raises for, split into lines by pyLines, each stripped of Python's whitespace and skipped
// when empty. A line before the first header is dropped, a comment included. In a revision, a line
// starting with `#` is a comment, and any other line is part of the revision's content, a `+` or
// `-` diff line or, in revisions conda wrote before diffs, a dist of the environment's whole
// state, which names no tool that linked it.
//
// A revision's tool is mamba when its conda version is libmambaCondaVersion, which only libmamba
// writes, so mamba 2 or micromamba. Otherwise, when the version is one historyVersionKnown accepts,
// release candidates and development builds included, conda's History class wrote it, which conda and
// mamba 1 both use, and the tool is the one the program, argv[0], names: its last path component,
// without `.exe` or `-script.py`, when that is conda, mamba or micromamba. The command is argv
// joined by spaces, so a program path with a space in it cannot be split from its arguments, and
// a command in which argv[0] could name either conda or a mamba is left undetermined rather than
// guessed, as is one whose first word names neither, such as conda-env or conda-build. Only a
// libmamba revision establishes linkedBy, see historyClassRevision, and a revision conda's
// History class wrote has a tool only so a later revision can be compared with an earlier one.
func parseHistory(data []byte) historyResult {
	if !utf8.Valid(data) {
		return historyResult{undecided: true, linkedBy: map[string]string{},
			versionUnknown: map[string]bool{}}
	}
	type mention struct {
		revision int
		linked   bool
		// state is a dist a revision lists as part of the environment's whole state.
		state bool
		// channel is the text before the line's last `::`, when hasChannel.
		channel    string
		hasChannel bool
		// ambiguous is a line with more than one `::`.
		ambiguous bool
		// duplicate is a dist with more than one line in this revision.
		duplicate bool
		// lines counts the dist's lines in the whole history, see the single-line rule below.
		lines int
	}
	type revision struct {
		cmd, version string
		hasVersion   bool
		// unsplit is a `# cmd:` line that this table does not split into words as conda does,
		// see cmdSplittable.
		unsplit bool
		// diff is a revision with a `+` or `-` line, and state one with a line that is neither,
		// a dist of the environment's whole state, see wholeState.
		diff, state bool
	}
	var revisions []revision
	mentions := make(map[string]mention)
	// overflow is a history with more revisions or distinct dists than maxHistoryEntries, which
	// is undecided, and nothing more is kept once it is reached.
	overflow := false
	pyLines(string(data), func(line string) {
		text := strings.TrimFunc(line, pyIsSpace)
		current := len(revisions) - 1
		switch {
		case overflow || text == "":
		case historyHeaderRe.MatchString(text) && len(revisions) == maxHistoryEntries:
			overflow = true
		case historyHeaderRe.MatchString(text):
			revisions = append(revisions, revision{})
		case current < 0:
			// History.parse adds a line to a revision only once there is one.
		case strings.HasPrefix(text, "#"):
			if match := historyCmdRe.FindStringSubmatch(text); match != nil {
				revisions[current].cmd = match[1]
				revisions[current].unsplit = revisions[current].unsplit || !cmdSplittable(text)
			}
			if match := historyVersionRe.FindStringSubmatch(text); match != nil {
				revisions[current].version = strings.TrimFunc(match[1], pyIsSpace)
				revisions[current].hasVersion = true
			}
		default:
			dist, diff := text, text[0] == '+' || text[0] == '-'
			if diff {
				dist = text[1:]
				revisions[current].diff = true
			} else {
				revisions[current].state = true
			}
			channel, hasChannel := "", false
			ambiguous := strings.Count(dist, "::") > 1
			if cut := strings.LastIndex(dist, "::"); cut >= 0 {
				channel, hasChannel = dist[:cut], true
				dist = dist[cut+2:]
			}
			previous, seen := mentions[dist]
			if !seen && len(mentions) == maxHistoryEntries {
				overflow = true
				return
			}
			// History.parse keeps a revision's lines in a set and construct_states applies them in
			// the set's order (conda/history.py at 26.11.0), so a second line about the same dist in
			// one revision, such as the `-` and `+` conda writes when it spells a libmamba line's
			// channel URL as its canonical name, leaves which line wins unknown, and the revision does
			// not establish a link.
			duplicate := seen && previous.revision == current
			mentions[dist] = mention{revision: current, linked: text[0] != '-', state: !diff,
				channel: channel, hasChannel: hasChannel, ambiguous: ambiguous, duplicate: duplicate,
				lines: previous.lines + 1}
		}
	})
	// A command this table does not split leaves the whole history undecided, but only in a
	// revision whose tool the command decides: libmamba's version marker decides a revision's
	// tool whatever its command is, as libmamba writes the command and the version on lines of
	// their own (History::add_entry in libmamba/src/core/history.cpp at mamba 2.10.0).
	// History.construct_states raises CondaHistoryError for a line that is neither a `+` nor a
	// `-` line in a revision that has one (is_diff in conda/history.py at 26.11.0), and
	// History.update then returns without writing a revision, so conda stops recording what it
	// links in that environment, and no later revision, nor its absence, establishes anything. A
	// revision mixing both forms leaves the whole history undecided.
	unsplit, mixed := false, false
	for _, entry := range revisions {
		unsplit = unsplit || (entry.unsplit && entry.version != libmambaCondaVersion)
		mixed = mixed || (entry.diff && entry.state)
	}
	if unsplit || overflow || mixed {
		return historyResult{undecided: true, linkedBy: map[string]string{},
			versionUnknown: map[string]bool{}}
	}
	tools := make([]string, len(revisions))
	unknown := make([]bool, len(revisions))
	for index, entry := range revisions {
		tools[index] = revisionTool(entry.cmd, entry.version)
		unknown[index] = entry.hasVersion && entry.version != libmambaCondaVersion &&
			!historyVersionKnown(entry.version)
	}
	// conda's history records only the difference between the dists installed before and after a
	// revision (History.update and write_changes in conda/history.py at 26.11.0), so a revision
	// that relinks a package without changing its dist writes no line for it, such as
	// `--force-reinstall`, or conda relinking each noarch Python package when Python's minor
	// version changes (conda/core/solve.py at 26.11.0). A later revision by the same writer keeps
	// that writer as the one that last linked the package. Revisions are compared by writer, not
	// by tool: a mamba 1 revision is labeled mamba like a libmamba one, but conda's History class
	// writes it (mamba 1 links through conda's UnlinkLinkTransaction, to_txn_precs in
	// mamba/mamba/utils.py at mamba 1.5.9), so it may relink a package without a line just as
	// conda does. A later revision conda's History class wrote, conda's or mamba 1's, or one
	// whose tool is not established, may have relinked the package, so its tool is withheld.
	// later[index] is the one tool every revision after index established, laterNone when there
	// is none, and laterMixed when they differ, one established none, or one is not libmamba's.
	const laterNone, laterMixed = "\x00none", "\x00mixed"
	later := make([]string, len(revisions))
	next := laterNone
	for index := len(revisions) - 1; index >= 0; index-- {
		later[index] = next
		switch {
		case tools[index] == "", revisions[index].version != libmambaCondaVersion:
			next = laterMixed
		case next == laterNone || next == tools[index]:
			next = tools[index]
		default:
			next = laterMixed
		}
	}
	// History.construct_states replaces the set of dists with a revision's own lines when none of
	// them is a `+` or `-` line (is_diff in conda/history.py at 26.11.0). So a package whose last
	// mention comes before the last revision of whole-state lines is not in the state the history
	// ends with, and its earlier `+` line does not establish who linked it. A revision with no
	// package line replaces the set with an empty one too, but conda writes one for a transaction
	// that changed no dist, such as `--force-reinstall` (write_changes writes the header whatever
	// the difference is), so it is a relink, which the later-revision rule below covers.
	wholeState := -1
	for index, entry := range revisions {
		if entry.state && !entry.diff {
			wholeState = index
		}
	}
	// conda's History.update writes a `+` line for each dist the environment holds that the state
	// construct_states builds from the history lacks (write_changes in conda/history.py at
	// 26.11.0), and what that state holds depends on how construct_states replays every earlier
	// line: a revision with no package line, which conda writes for a transaction that changed no
	// dist, such as `--force-reinstall`, reads as an empty state, and a revision with two lines
	// about a dist is applied in the order of a Python set. So a `+` line for a dist with any
	// other line in the history may restate it rather than record a link, and this table does not
	// replay the history to tell. linked_by is decided only for a dist with exactly one line in
	// the whole history, and a dist with more than one, in any revisions and by any tool, is
	// withheld and counted as an unconfirmed relink, or as ambiguous when its last revision holds
	// two of them.
	// A revision conda's History class writes when the state construct_states builds holds
	// nothing, the first such revision in the history or the first after a revision with no
	// package line, with only libmamba revisions between, has a `+` line for every dist the
	// environment then holds, as the state it diffs against holds at most libmamba's own lines.
	// So its `+` lines may restate packages a tool that writes no history linked, such as
	// conda-pack, rattler or pixi, or that were linked before the history was removed, and do not
	// establish who linked them, whatever its command is. A create is no exception: conda reads a
	// prefix as an environment only when conda-meta/history is there (PrefixData.is_environment in
	// conda/core/prefix_data.py at 26.11.0), so `conda create` into a directory that holds records
	// and no history continues into it without removing them (conda/cli/main_create.py), and its
	// revision has a `+` line for each record already there. Such a line is withheld and counted as
	// an unconfirmed relink.
	// historyClassRevision: conda's History class, which conda and mamba 1 use, writes no record
	// of its own transaction. History.update writes the difference between the state
	// construct_states builds from the history and the records the prefix holds (conda/history.py
	// at 26.11.0), so a package a tool that writes no history linked between two of its
	// revisions, such as rattler or conda-pack, gets a `+` line in the next one, which may be the
	// package's only line, as if that revision had linked it. libmamba writes the packages its own
	// transaction linked and unlinked (MTransaction's link_dists and unlink_dists, written by
	// History::add_entry, in libmamba/src/core/transaction.cpp and history.cpp at mamba 2.10.0).
	// So only a libmamba revision establishes a tool, and a `+` line in any other revision that
	// would otherwise have been attributed is withheld and counted as an unconfirmed relink.
	baseline := make([]bool, len(revisions))
	pending := true
	for index, entry := range revisions {
		switch {
		case !entry.diff && !entry.state:
			pending = true
		case entry.version == libmambaCondaVersion && !entry.state:
		default:
			baseline[index] = pending && !entry.state
			pending = false
		}
	}
	result := historyResult{revisions: len(revisions), linkedBy: make(map[string]string),
		versionUnknown: make(map[string]bool), channel: make(map[string]string),
		libmamba: make(map[string]bool), relinkUnconfirmed: make(map[string]bool),
		lineAmbiguous: make(map[string]bool)}
	for dist, last := range mentions {
		// A dist whose last revision has a `-` and a `+` line about it is counted as ambiguous
		// whichever line comes last.
		if (!last.linked && !last.duplicate) || last.revision < wholeState {
			continue
		}
		tool := ""
		if !last.state {
			tool = tools[last.revision]
			if unknown[last.revision] && last.linked {
				result.versionUnknown[dist] = true
			}
			switch {
			case tool == "":
			case last.ambiguous || last.duplicate:
				// conda's dist_str_to_quad splits a dist at its first `::` (conda/models/dist.py
				// at 26.11.0), and this table at its last, so the line may name another package.
				// A dist with two lines in its revision is applied in an order this table cannot
				// know, see duplicate above.
				result.lineAmbiguous[dist] = true
				tool = ""
			case last.lines > 1,
				baseline[last.revision] && last.linked,
				later[last.revision] != laterNone && later[last.revision] != tool,
				revisions[last.revision].version != libmambaCondaVersion:
				// The last case is a revision conda's History class wrote, conda's or mamba 1's,
				// see historyClassRevision.
				result.relinkUnconfirmed[dist] = true
				tool = ""
			}
		}
		result.linkedBy[dist] = tool
		if last.hasChannel {
			result.channel[dist] = last.channel
			result.libmamba[dist] = revisions[last.revision].version == libmambaCondaVersion
		}
	}
	return result
}

// cmdSplittable reports whether a `# cmd:` line has only ASCII bytes and, of the whitespace
// Python's str.split takes, only spaces and tabs. conda splits the command with str.split
// (History._parse_comment_line in conda/history.py at 26.11.0), which also splits at U+001F,
// U+00A0 and the other whitespace str.isspace accepts, so a command with any other whitespace or
// a non-ASCII byte is withheld rather than split as Python would split it.
func cmdSplittable(line string) bool {
	for index := 0; index < len(line); index++ {
		char := line[index]
		if char >= utf8.RuneSelf || (char != ' ' && char != '\t' && pyIsSpace(rune(char))) {
			return false
		}
	}
	return true
}

// condaAliasPrefix is conda's default channel_alias with the `/` join_url adds
// (DEFAULT_CHANNEL_ALIAS in conda/base/constants.py at 26.11.0).
const condaAliasPrefix = "https://conda.anaconda.org/"

// defaultsChannels are the channels conda's default `defaults` multichannel holds
// (DEFAULT_CHANNELS_WIN in conda/base/constants.py at 26.11.0), whose canonical name is `defaults`
// (Channel.canonical_name and Context.custom_multichannels).
var defaultsChannels = map[string]bool{"https://repo.anaconda.com/pkgs/main": true,
	"https://repo.anaconda.com/pkgs/r": true, "https://repo.anaconda.com/pkgs/msys2": true}

// historyNamesRecord reports whether the text a history line states before its last `::` spells
// the channel and subdir of a record as reported, its channel without its subdir, so the line is
// about this record. libmamba writes the package's channel exactly as it writes it in the record
// (PackageInfo::long_str and to_json in libmamba/src/specs/package_info.cpp at mamba 2.10.0), which
// mamba 2 writes without the subdir, such as `conda-forge` (Channel::id in
// libmamba/src/specs/channel.cpp), and mamba 1 with it, so a line of a revision with libmamba's
// version marker, libmambaRevision, matches the record's channel exactly when the channel has no
// `/`, or the channel and `/<subdir>`. A channel with a `/`, such as `conda-forge/label/dev`,
// `pkgs/main` or a URL, is not matched exactly, as any `/` before `::` may state a subdir, and
// MTransaction::execute writes the channel's platform URL in the history line
// (libmamba/src/core/transaction.cpp at mamba 2.10.0), so the text alone does not say the line is
// for the record's platform. That platform URL is also the directory of the package's download URL
// (url_for_channel_platform in package_info.cpp), so a libmamba line also matches a record whose
// channel is a name, such as `conda-forge`, when the text is urlDir, the directory of the record's
// own download URL, and ends in `/<subdir>`. conda writes the channel's canonical name and `/<subdir>` (PackageRecord.dist_str in
// conda/models/records.py at 26.11.0, since conda 4.8.1), and the canonical name is the channel's
// URL for a channel that is no name under conda's configuration (Channel.canonical_name in
// conda/models/channel.py), so a line of any other revision matches exactly `<channel>/<subdir>`,
// or the canonical name conda writes with its default configuration: `<name>/<subdir>` for a
// channel below https://conda.anaconda.org/, and `defaults/<subdir>` for one of defaultsChannels.
// Any other text, a line with no `::`, and a record with no reported channel or subdir are not
// matched, even where some configuration of conda could have written the line for this record,
// such as another channel_alias, as the line may also be about a build of the same name, version
// and build from another channel or for another platform.
func historyNamesRecord(text, channel, subdir, urlDir string, libmambaRevision bool) bool {
	if channel == "" || subdir == "" {
		return false
	}
	if text == channel+"/"+subdir || (libmambaRevision && text == channel && !strings.Contains(text, "/")) {
		return true
	}
	if libmambaRevision && text == urlDir && strings.HasSuffix(urlDir, "/"+subdir) {
		return true
	}
	if name, below := strings.CutPrefix(channel, condaAliasPrefix); below && name != "" &&
		text == name+"/"+subdir {
		return true
	}
	return defaultsChannels[channel] && text == "defaults/"+subdir
}

// condaVersionRe is the conda versions a history revision's `# conda version:` line is accepted
// with: dot-separated numbers, with an optional `rc<N>`, `a<N>` or `b<N>`, or `.dev<N>` or
// `.post<N>`. conda writes the first three dot-separated parts of its own version (write_head in
// conda/history.py at 26.11.0), which is such a form for each release, release candidate and
// development build, such as `26.11.0`, `4.8.0rc0`, or `0.0.0` for a source checkout without
// version metadata (conda/__init__.py). Any other text, even one conda's version grammar reads,
// such as `1!2`, is not a version conda writes there.
var condaVersionRe = regexp.MustCompile(`^[0-9]{1,9}(\.[0-9]{1,9})*((rc|a|b)[0-9]{1,9}|\.(dev|post)[0-9]{1,9})?$`)

// condaLocalVersionRe is a conda version with a PEP 440 local label, which a conda built from a
// worktree with changes has: hatch-vcs's `dirty-tag` local scheme (pyproject.toml in conda at
// 26.11.0) makes it `26.11.0+dirty`. write_head keeps the first three dot-separated parts of the
// whole version, so a label is written only after three numbers, with an optional `rc<N>`, `a<N>`
// or `b<N>`, and the third part ends at the label's first dot, so `24.1.2+gf.123` is written as
// `24.1.2+gf`. A development build's `.dev<N>` is
// the fourth part, so its label is never written.
var condaLocalVersionRe = regexp.MustCompile(`^[0-9]{1,9}\.[0-9]{1,9}\.[0-9]{1,9}((rc|a|b)[0-9]{1,9})?\+[0-9A-Za-z]{1,64}$`)

// historyVersionKnown reports whether a revision's conda version is one conda writes.
func historyVersionKnown(version string) bool {
	return len(version) <= maxVersionLen &&
		(condaVersionRe.MatchString(version) || condaLocalVersionRe.MatchString(version))
}

// revisionTool is the tool a history revision establishes, or "", as parseHistory describes.
func revisionTool(cmd, version string) string {
	if version == libmambaCondaVersion {
		return linkedByMamba
	}
	// A revision with no version was not written by conda 4.4.0 or later, and one with a version
	// historyVersionKnown does not accept is not established as conda's.
	if !historyVersionKnown(version) {
		return ""
	}
	cmd = strings.TrimSpace(cmd)
	// The program is argv[0], which conda's own reading of the line takes as the first word
	// (History._parse_comment_line in conda/history.py at 26.11.0). Each longer run of words could
	// be argv[0] too, a program path with a space in it, so a run whose last path component names
	// a different tool leaves the revision undetermined. A later word that is only an argument,
	// such as the environment name in `conda-env create -n mamba`, has a path before it in the
	// same run and never names a tool on its own. The last two path separators are tracked as the
	// command is scanned, so each run costs no more than its last component.
	found := ""
	last, previous := -1, -1
	for end := 0; end <= len(cmd); end++ {
		if end < len(cmd) && cmd[end] != ' ' && cmd[end] != '\t' {
			if cmd[end] == '/' || cmd[end] == '\\' {
				previous, last = last, end
			}
			continue
		}
		if end == 0 || cmd[end-1] == ' ' || cmd[end-1] == '\t' {
			continue
		}
		tool := programToolAt(cmd, end, last, previous)
		if found == "" && tool == "" {
			// The first word names no tool, so the program is not one of them, or its path has a
			// space in it and is not established.
			return ""
		}
		if tool != "" && tool != found {
			if found != "" {
				return ""
			}
			found = tool
		}
	}
	return found
}

// programToolAt is the tool the program path cmd[:end] names, whose last two path separators are
// at last and previous, or -1 where there is none: its last path component, without `.exe` or
// `-script.py`, when that is conda, mamba or micromamba. `python -m conda` makes argv[0] the
// module's `conda/__main__.py`, and its directory then names the tool.
func programToolAt(cmd string, end, last, previous int) string {
	component := cmd[last+1 : end]
	if component == "__main__.py" && last >= 0 {
		component = cmd[previous+1 : last]
	}
	switch strings.TrimSuffix(strings.TrimSuffix(component, ".exe"), "-script.py") {
	case "conda":
		return linkedByConda
	case "mamba", "micromamba":
		return linkedByMamba
	}
	return ""
}

// parseEnvironmentsList returns the prefixes ~/.conda/environments.txt records, one per line, read
// the way conda and micromamba both read them, and the lines the two read as different prefixes.
// conda and libmamba append each environment they create to it (register_env in
// conda/core/envs_manager.py at 26.11.0, and libmamba/src/core/environments_manager.cpp at mamba
// 2.10.0). Rattler and pixi do not.
//
// conda's yield_lines (conda/gateways/disk/read.py at 26.11.0) opens the file in text mode, whose
// universal newlines end a line at `\n`, `\r\n` or a lone `\r`, removes what str.strip removes from
// both ends of each line, Unicode white space and U+001C to U+001F included, and skips empty lines
// and those starting with `#`. libmamba's read_lines (libmamba/src/core/util.cpp at mamba 2.10.0)
// ends a line only at `\n`, removes only the ASCII white space ` \t\n\v\f\r` from both ends, see
// inplace_strip in libmamba/src/util/string.cpp, and skips empty lines, those starting with `#`,
// and those starting with `@` other than `@EXPLICIT`, which conda reads as prefixes. So a line
// starting with `@`, such as `@comment`, is read by conda alone, a line ending in
// U+00A0 is one prefix to micromamba and another to conda, and a line with a lone `\r` inside it is
// one prefix to micromamba and two to conda. Such a line is not substituted for either reading:
// it is returned in undecided, as each prefix either tool reads from it, and is not read.
//
// conda opens the file with the locale's encoding and strict errors (Path.open in yield_lines), so
// with a UTF-8 locale a line that is not UTF-8 raises UnicodeDecodeError, and with a Windows code
// page its bytes are read as other characters, while libmamba reads the bytes as they are. Such a
// line is returned in undecided too, with the prefix micromamba reads from it, or with none for a
// line micromamba skips, such as a comment, so it is still counted.
func parseEnvironmentsList(data []byte) (prefixes []string, undecided [][]string) {
	for _, line := range strings.Split(string(data), "\n") {
		mamba := strings.Trim(line, " \t\n\v\f\r")
		if strings.HasPrefix(mamba, "#") ||
			(strings.HasPrefix(mamba, "@") && !strings.HasPrefix(mamba, "@EXPLICIT")) {
			mamba = ""
		}
		if !utf8.ValidString(line) {
			var spellings []string
			if mamba != "" {
				spellings = []string{mamba}
			}
			undecided = append(undecided, spellings)
			continue
		}
		var conda []string
		for _, part := range strings.Split(line, "\r") {
			text := strings.TrimFunc(part, pyIsSpace)
			if text != "" && !strings.HasPrefix(text, "#") {
				conda = append(conda, text)
			}
		}
		switch {
		case len(conda) == 0 && mamba == "":
		case len(conda) == 1 && conda[0] == mamba:
			prefixes = append(prefixes, mamba)
		default:
			spellings := conda
			if mamba != "" {
				spellings = append(spellings, mamba)
			}
			undecided = append(undecided, spellings)
		}
	}
	return prefixes, undecided
}

// jsonTooDeep reports whether a JSON document nests objects and arrays deeper than maxJSONDepth,
// skipping brackets inside strings. It runs before the document is decoded, so a crafted record
// nested thousands deep is refused in one linear pass.
func jsonTooDeep(data []byte) bool {
	depth, inString, escaped := 0, false, false
	for _, char := range data {
		switch {
		case escaped:
			escaped = false
		case inString:
			switch char {
			case '\\':
				escaped = true
			case '"':
				inString = false
			}
		case char == '"':
			inString = true
		case char == '{' || char == '[':
			depth++
			if depth > maxJSONDepth {
				return true
			}
		case char == '}' || char == ']':
			if depth > 0 {
				depth--
			}
		}
	}
	return false
}

// pyMaxIntDigits is the most digits CPython converts a decimal string to an int with by default,
// _PY_LONG_DEFAULT_MAX_STR_DIGITS in Include/internal/pycore_long.h (3.11 and later, and the 3.10.7,
// 3.9.14 and 3.8.14 security releases).
const pyMaxIntDigits = 4300

// jsonIntegerTooLong reports whether a JSON document has a number token outside a string with no
// fraction and no exponent and more than pyMaxIntDigits digits. json.loads converts such a token
// with PyLong_FromString (_match_number_unicode in Modules/_json.c), which raises ValueError past
// the limit, counting digits only, not a leading minus sign, so conda cannot read the whole
// record, whichever member the token is in. A token with a fraction or an exponent is a float,
// which has no such limit.
func jsonIntegerTooLong(data []byte) bool {
	inString, escaped := false, false
	for index := 0; index < len(data); index++ {
		char := data[index]
		switch {
		case escaped:
			escaped = false
			continue
		case inString:
			switch char {
			case '\\':
				escaped = true
			case '"':
				inString = false
			}
			continue
		case char == '"':
			inString = true
			continue
		case char != '-' && (char < '0' || char > '9'):
			continue
		}
		digits, float := 0, false
		for ; index < len(data); index++ {
			char = data[index]
			if char >= '0' && char <= '9' {
				digits++
			} else if char == '.' || char == 'e' || char == 'E' {
				float = true
			} else if char != '-' && char != '+' {
				break
			}
		}
		if !float && digits > pyMaxIntDigits {
			return true
		}
		// The byte that ended the token is visited again by the outer loop.
		index--
	}
	return false
}

// jsonValidWithNonFinite reports whether data is valid JSON once each NaN, Infinity and
// -Infinity outside a string, the literals json.loads accepts besides JSON's (Lib/json/scanner.py
// in CPython), is read as null. Only a whole value token is replaced: one with a JSON delimiter,
// whitespace or the document's start before it and a delimiter, whitespace or the end after it.
// Text such as `--Infinity`, `1NaN`, `1eInfinity` or `-NaN`, which json.loads refuses, is left
// as it is, so the document stays invalid, and null cannot join a number next to it as a digit
// would. data is copied only when it has such a literal.
func jsonValidWithNonFinite(data []byte) bool {
	var out []byte
	inString, escaped, last := false, false, 0
	for index := 0; index < len(data); index++ {
		char := data[index]
		switch {
		case escaped:
			escaped = false
			continue
		case inString:
			switch char {
			case '\\':
				escaped = true
			case '"':
				inString = false
			}
			continue
		case char == '"':
			inString = true
			continue
		}
		var literal int
		switch {
		case bytes.HasPrefix(data[index:], []byte("-Infinity")):
			literal = len("-Infinity")
		case bytes.HasPrefix(data[index:], []byte("Infinity")):
			literal = len("Infinity")
		case bytes.HasPrefix(data[index:], []byte("NaN")):
			literal = len("NaN")
		default:
			continue
		}
		if (index > 0 && !jsonDelimiter(data[index-1])) ||
			(index+literal < len(data) && !jsonDelimiter(data[index+literal])) {
			continue
		}
		out = append(append(out, data[last:index]...), "null"...)
		index += literal - 1
		last = index + 1
	}
	if out == nil {
		return false
	}
	return json.Valid(append(out, data[last:]...))
}

// jsonDelimiter reports whether a byte can stand next to a whole JSON value: JSON whitespace or a
// structural character.
func jsonDelimiter(char byte) bool {
	switch char {
	case ' ', '\t', '\n', '\r', ',', ':', '[', ']', '{', '}':
		return true
	}
	return false
}

// jsonMembers calls visit with the key and the raw value of each member of the JSON object data,
// in order, until visit returns false, and reports false when data is not an object. data must be
// valid JSON, which json.Valid checks first, so the scan only finds where each value ends. A value
// is a slice of data rather than a copy.
func jsonMembers(data []byte, visit func(key string, value []byte) bool) bool {
	index := jsonSpace(data, 0)
	if index >= len(data) || data[index] != '{' {
		return false
	}
	for index = jsonSpace(data, index+1); index < len(data) && data[index] != '}'; {
		keyEnd := jsonSkip(data, index)
		key, ok := jsonKey(data[index:keyEnd])
		if !ok {
			return false
		}
		start := jsonSpace(data, jsonSpace(data, keyEnd)+1)
		end := jsonSkip(data, start)
		if !visit(key, data[start:end]) {
			return true
		}
		index = jsonSpace(data, end)
		if index < len(data) && data[index] == ',' {
			index = jsonSpace(data, index+1)
		}
	}
	return true
}

// jsonKey decodes a member's key. A key with no escape and valid UTF-8 is its own text.
func jsonKey(raw []byte) (string, bool) {
	if len(raw) >= 2 && raw[0] == '"' && raw[len(raw)-1] == '"' &&
		bytes.IndexByte(raw, '\\') < 0 && utf8.Valid(raw) {
		return string(raw[1 : len(raw)-1]), true
	}
	return jsonString(raw)
}

// jsonString decodes a raw JSON value that is a string, and reports false for any other value.
func jsonString(raw []byte) (string, bool) {
	if len(raw) == 0 || raw[0] != '"' {
		return "", false
	}
	var value string
	err := json.Unmarshal(raw, &value)
	return value, err == nil
}

// jsonFits reports whether raw, a JSON value, is short enough to decode to a value of at most
// limit bytes. JSON writes each byte of a string in at most 6 bytes, as a `\u` escape, so a string
// longer than its quotes and 6 bytes for each byte of the limit decodes to a longer value, and is
// not decoded, which keeps a record at the read cap from costing a copy of its size for a field
// that holds a few bytes.
func jsonFits(raw []byte, limit int) bool {
	return len(raw) <= 2+6*limit
}

// jsonNull reports whether a raw JSON value is absent or null.
func jsonNull(value []byte) bool {
	return value == nil || bytes.Equal(value, []byte("null"))
}

// jsonSpace returns the index of the first byte at or after index that is not JSON whitespace.
func jsonSpace(data []byte, index int) int {
	for index < len(data) && (data[index] == ' ' || data[index] == '\t' || data[index] == '\n' ||
		data[index] == '\r') {
		index++
	}
	return index
}

// jsonSkip returns the index just past the valid JSON value that starts at index: a string to its
// closing quote, an object or array to its matching bracket, counting brackets outside strings,
// and a number or literal to the next delimiter.
func jsonSkip(data []byte, index int) int {
	depth, inString, escaped := 0, false, false
	for position := index; position < len(data); position++ {
		char := data[position]
		switch {
		case escaped:
			escaped = false
		case inString:
			switch char {
			case '\\':
				escaped = true
			case '"':
				inString = false
				if depth == 0 {
					return position + 1
				}
			}
		case char == '"':
			inString = true
		case char == '{' || char == '[':
			depth++
		case char == '}' || char == ']':
			// At depth 0 the bracket closes the container a number or literal is in.
			if depth == 0 {
				return position
			}
			depth--
			if depth == 0 {
				return position + 1
			}
		case depth == 0 && (char == ',' || char == ':' || char == ' ' || char == '\t' ||
			char == '\n' || char == '\r'):
			return position
		}
	}
	return len(data)
}

// channelParameters are the keyword arguments Channel.__init__ takes (conda/models/channel.py at
// 26.11.0).
var channelParameters = map[string]bool{"scheme": true, "auth": true, "location": true,
	"token": true, "name": true, "platform": true, "package_filename": true}

// channelObjectVerdict reports whether conda may build a channel from raw, a JSON object, which
// ComposableField.box passes as Channel(**value) once it has renamed a member named self to slf
// (conda/auxlib/entity.py at 26.11.0). Channel.__new__ builds a MultiChannel for an object with a
// channels member, which this table does not model, and otherwise Channel.__init__ raises
// TypeError for a member that is none of its seven parameters, slf included, which Entity.__init__
// does not catch, so that record is refused. A member named cls is refused whatever the others
// are, as Channel.__new__ binds cls before it reads channels, see clsKey. Any other object may
// build a channel or raise later,
// depending on its values, which this table does not model, so it is undecided.
func channelObjectVerdict(raw []byte) fieldVerdict {
	multi, unknown, cls := false, false, false
	jsonMembers(raw, func(key string, _ []byte) bool {
		switch {
		case key == clsKey:
			cls = true
		case key == "channels":
			multi = true
		case !channelParameters[key]:
			unknown = true
		}
		return true
	})
	if cls || (unknown && !multi) {
		return fieldRefused
	}
	return fieldUndecided
}

// linkScriptActions are the scripts conda and libmamba run from a package's bin or Scripts
// directory, named `.<name>-<action>.sh` on macOS and Linux and `.<name>-<action>.bat` on Windows
// (run_script in conda/core/link.py at 26.11.0 and libmamba/src/core/link.cpp at mamba 2.10.0):
// pre-link, run from the package cache before the package's files are linked, post-link, run in
// the environment after they are, and pre-unlink, run before they are removed. post-unlink is not
// one: libmamba skips it, and conda looks for it after the package's files, the script included,
// are removed.
var linkScriptActions = []string{"pre-link", "post-link", "pre-unlink"}

// linkScripts is the has_link_scripts value of a record whose name is name and whose files member
// is raw: "1" when an item of the files array names one of linkScriptActions' scripts for the
// package, `bin/.<name>-<action>.sh` or `Scripts/.<name>-<action>.bat`, compared with ASCII letters
// matched without case and with a backslash read as `/`, as on a case-insensitive volume or
// Windows the same file is found, "0" when the array is read and names none, and "" when there is
// no files member or it is not an array, such as an object, whose keys conda's ListField would
// take as the list. parseRecord has refused an array with an item that is not a string. No script
// is opened, so 1 says the record lists such a script, not that it ran, and 0 says it lists none.
//
// conda and libmamba run a script found at that exact path (run_script in conda/core/link.py at
// 26.11.0 and libmamba/src/core/link.cpp at mamba 2.10.0), so whether another spelling is the same
// file is the volume's decision. Unicode case folding also matches U+212A KELVIN SIGN with `k` and
// U+017F LATIN SMALL LETTER LONG S with `s`, which every target contains, and whether a
// case-insensitive volume folds them is not something this table models. conda also keeps a
// package's path as the package spells it (LinkPathAction in conda/core/path_actions.py), so an
// item such as `bin/./.<name>-post-link.sh`, with an empty, `.` or `..` segment, can be the script
// at another spelling, and resolving such a path is not something this table models either. So an
// item that matches a target only under Unicode case folding, or that has a segment that is a
// target's file name and an empty, `.` or `..` segment, leaves the value "" and undecided true, for
// the caller to count, unless another item matches with ASCII case alone, which gives "1". Every
// item with an escape is decoded, so the cost is in proportion to the files list's length.
func linkScripts(name string, raw []byte) (value string, undecided bool) {
	if len(raw) == 0 || raw[0] != '[' {
		return "", false
	}
	var targets, scripts [][]byte
	for _, action := range linkScriptActions {
		for _, target := range []string{"bin/." + name + "-" + action + ".sh",
			"scripts/." + name + "-" + action + ".bat"} {
			targets = append(targets, []byte(target))
			scripts = append(scripts, []byte(target[strings.IndexByte(target, '/')+1:]))
		}
	}
	other := false
	matches := func(item []byte) bool {
		for _, target := range targets {
			if asciiEqualFold(item, target) {
				return true
			}
			other = other || bytes.EqualFold(item, target)
		}
		other = other || (hasDotSegment(item) && namesScript(item, scripts))
		return false
	}
	// An item with no escape is compared as it is written, with no copy, as most of a large
	// package's thousands of items are. One with an escape, such as the `\\` of a Windows path, is
	// decoded, with a backslash read as `/`.
	found := false
	for index := jsonSpace(raw, 1); index < len(raw) && raw[index] != ']' && !found; {
		end := jsonSkip(raw, index)
		content := raw[index+1 : end-1]
		if bytes.IndexByte(content, '\\') < 0 {
			found = matches(content)
		} else if item, isString := jsonString(raw[index:end]); isString {
			found = matches([]byte(strings.ReplaceAll(item, "\\", "/")))
		}
		index = jsonSpace(raw, end)
		if index < len(raw) && raw[index] == ',' {
			index = jsonSpace(raw, index+1)
		}
	}
	switch {
	case found:
		return "1", false
	case other:
		return "", true
	}
	return "0", false
}

// namesScript reports whether a segment of a `/`-separated path is one of scripts, compared with
// Unicode case folding.
func namesScript(path []byte, scripts [][]byte) bool {
	for segment := range bytes.SplitSeq(path, []byte("/")) {
		for _, script := range scripts {
			if bytes.EqualFold(segment, script) {
				return true
			}
		}
	}
	return false
}

// hasDotSegment reports whether a `/`-separated path has an empty, `.` or `..` segment, such as
// `bin/./x`, `bin//x`, `a/../bin/x` or `/bin/x`.
func hasDotSegment(path []byte) bool {
	for segment := range bytes.SplitSeq(path, []byte("/")) {
		if len(segment) == 0 || string(segment) == "." || string(segment) == ".." {
			return true
		}
	}
	return false
}

// asciiEqualFold reports whether two byte strings are equal once ASCII letters are lowercased,
// with no Unicode case folding.
func asciiEqualFold(first, second []byte) bool {
	if len(first) != len(second) {
		return false
	}
	for index := range first {
		one, other := first[index], second[index]
		if one >= 'A' && one <= 'Z' {
			one += 'a' - 'A'
		}
		if other >= 'A' && other <= 'Z' {
			other += 'a' - 'A'
		}
		if one != other {
			return false
		}
	}
	return true
}
