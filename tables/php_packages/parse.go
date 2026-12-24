package php_packages

import (
	"bytes"
	"net/url"
	"regexp"
	"strconv"
	"strings"

	"github.com/macadmins/osquery-extension/pkg/jsonscan"
	"github.com/macadmins/osquery-extension/pkg/redact"
	"github.com/macadmins/osquery-extension/pkg/valuecheck"
)

// phpEntry is one listed row: a package a lock file pins or an install record lists, or a
// composer.phar present at a project root.
type phpEntry struct {
	Name    string
	Version string
	// Type is the package's `type` as written, empty when the entry has none, which Composer reads
	// as `library`. TypeWithheld is set when the entry has a type this table does not report, so
	// whether the package is a plugin is not known.
	Type         string
	TypeWithheld bool
	// DependencyType is prod or dev, or empty when the file does not record it.
	DependencyType string
	// SourceFile is the file the row comes from, from a closed set.
	SourceFile       string
	PluginAPIVersion string
	// Kind is remote, git or local, and Host the host of the location Composer fetches from.
	Kind, Host string
	Reference  string
	// ChecksumRecorded is "1" when the dist records a shasum, and "0" when it records none or
	// there is no dist.
	ChecksumRecorded string
	Checksum         string
	PharSHA256       string
	// PluginAllowed is "1", "0" or "" for NULL, set on plugin rows once the settings are merged.
	PluginAllowed string
	// ByPreference is set when Kind and Host describe the dist, taken over a source the entry
	// also has because preferred-install is `dist`, the default, so another value of it withholds
	// them.
	ByPreference bool
	// LocationDropped is set when the location is already counted in DroppedValues, so withholding
	// it for preferred-install does not count it again.
	LocationDropped bool
	// APIConfirmed is set when the entry has the composer-plugin-api requirement
	// PluginManager::registerPackage checks before isPluginAllowed, and ClassConfirmed when it has
	// the extra.class registerPackage checks after it, as pluginRegistrable confirms them.
	APIConfirmed, ClassConfirmed bool
	// RecordUnconfirmed is set on an install record's entry with a link constraint linksConfirmed
	// does not confirm, or a version that is not a string, either of which may make Composer
	// refuse the record, or a `target-dir` with a NUL character, which may stop Composer when it
	// checks the package is installed.
	RecordUnconfirmed bool
	// AutoloadUnconfirmed is set on an install record's entry whose `autoload` autoloadConfirmed
	// does not confirm, which may make Composer stop when it loads a plugin.
	AutoloadUnconfirmed bool
	// ClassmapListed is set on an install record's entry whose `autoload` has a non-empty
	// `classmap`, each path of which parseAutoloadsType puts after the install path.
	ClassmapListed bool
}

// Listed reports whether the entry describes a package or a composer.phar.
func (entry phpEntry) Listed() bool { return entry.Name != "" || entry.PharSHA256 != "" }

// plugin reports whether the package is a plugin Composer loads, as composer_plugin reports it:
// "1" for the types composer-plugin and composer-installer, compared in lowercase because
// ArrayLoader::configureObject lowercases the type and PluginManager compares it with these
// (registerPackage and loadRepository at 2.11.4), "0" for any other, and "" when the type is
// withheld or the row is a composer.phar.
func (entry phpEntry) plugin() string {
	if entry.TypeWithheld || entry.PharSHA256 != "" {
		return ""
	}
	switch strings.ToLower(entry.Type) {
	case "composer-plugin", "composer-installer":
		return "1"
	}
	return "0"
}

// parseResult is what one source file yielded.
type parseResult struct {
	Entries []phpEntry
	// Present is set when the file was read and parsed. Noted is set by the scan on a file that
	// has a finding or that a stop left unread, so it is not taken for an absent one.
	Present, Noted bool
	// Settings is what a composer.json says about vendor-dir, allow-plugins, lock and
	// preferred-install.
	Settings settingsLayer
	// Malformed is set for a file Composer 2.11.4 refuses or does not use, and Unsupported for one
	// it reads in a form this table does not model. Neither lists anything.
	Malformed, Unsupported bool
	// Dropped counts entries not listed, DroppedValues values not reported, and Truncated is set
	// when the file has more entries than are read.
	Dropped, DroppedValues int
	Truncated              bool
	// NoDevList is set for a composer.lock whose `packages-dev` is absent or null, which
	// Locker::getLockedRepository(true) refuses (Locker.php:183-189 at 2.11.4).
	NoDevList bool
	// AutoloadUnconfirmed is set on a composer.json whose `autoload` rootAutoloadConfirmed does not
	// confirm, which may make Composer stop when it loads a plugin.
	AutoloadUnconfirmed bool
}

// maxEntriesPerFile bounds the package entries read from one lock file or install record. A large
// project's lock file has a few hundred.
const maxEntriesPerFile = 20000

// The longest value of each kind reported. A longer one is dropped and counted.
const (
	maxNameLen    = 214
	maxVersionLen = 128
	maxTypeLen    = 64
	maxURLLen     = 2048
	maxTagLen     = 64
)

// The kinds of location resolved_kind reports.
const (
	kindRemote = "remote"
	kindGit    = "git"
	kindLocal  = "local"
)

// The dependency types dependency_type reports.
const (
	dependencyProd = "prod"
	dependencyDev  = "dev"
)

// versionModifier is VersionParser's $modifierRegex with each run of digits repeated at most four
// times, followed by optional build metadata.
const versionModifier = `[._-]?((stable|beta|b|rc|alpha|a|patch|pl|p)([.-]?[0-9]{1,9}){0,4})?([.-]?dev)?(\+[0-9a-z._-]{1,64})?`

// The parts of tagRe: a number, a number or `x`, and a stability with an optional number, in any
// ASCII letter case.
const (
	tagNumber   = `[0-9]{1,8}`
	tagPart     = `([0-9]{1,8}|x)`
	tagModifier = `([._-]?(?i:stable|beta|b|rc|alpha|a|patch|pl|p|dev)([.-]?[0-9]{1,4})?)`
)

var (
	// nameRe is a package name as Composer writes one, vendor and project, each starting and
	// ending with a letter or digit, as ValidatingArrayLoader's name rule allows in either case.
	nameRe = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9_.-]*[A-Za-z0-9])?/[A-Za-z0-9]([A-Za-z0-9_.-]*[A-Za-z0-9])?$`)
	// The version forms reported, each one composer/semver 3.6.0's VersionParser::normalize, which
	// Composer 2.11.4 locks, accepts, with its case-insensitive matching (src/VersionParser.php): a
	// classical version with an optional `v`, up to four numbers, its stability modifier
	// ($modifierRegex) and build metadata, a date version, a numbered branch such as `2.x-dev`, a
	// `dev-` branch, and `master`, `trunk` and `default`, which normalize reads as `dev-` branches.
	// Each run of digits and the build metadata are bounded, and the build metadata is a subset of
	// what normalize strips: letters, digits, `.`, `_` and `-`. Another form normalize accepts,
	// such as a `dev-` branch with a `+`, an `@dev` flag, an `as` alias or surrounding spaces,
	// fails, so its entry is dropped and counted.
	classicalVersionRe = regexp.MustCompile(`(?i)^v?[0-9]{1,5}(\.[0-9]{1,9}){0,3}` + versionModifier + `$`)
	dateVersionRe      = regexp.MustCompile(`(?i)^v?[0-9]{4}([.:-]?[0-9]{2}){1,6}([.:-]?[0-9]{1,3}){0,2}` + versionModifier + `$`)
	branchVersionRe    = regexp.MustCompile(`(?i)^v?[0-9]{1,9}(\.([0-9]{1,9}|x|\*)){0,3}[.-]?dev$`)
	devVersionRe       = regexp.MustCompile(`^((?i:dev)-[A-Za-z0-9][A-Za-z0-9._/-]*|master|trunk|default)$`)
	typeRe             = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]*$`)
	commitRe           = regexp.MustCompile(`^([0-9a-f]{40}|[0-9a-f]{64})$`)
	// tagRe is a tag or Subversion path a reference can be instead of a commit ID, as
	// packages.drupal.org writes `8.x-1.5` and wpackagist.org `tags/1.16.1` and `trunk`: `trunk`,
	// or an optional `tags/` or `branches/` and a version of up to five numbers or `x`, or
	// Drupal's core and module versions, with at most two of versionModifier's stabilities. A
	// name with no path has a `.` or a leading `v`, so a number or an abbreviated commit ID is
	// not one, and every run of letters is one of a closed set.
	tagRe = regexp.MustCompile(`^(trunk|((tags|branches)/v?` + tagNumber + `(\.` + tagPart + `){0,4}|v` +
		tagNumber + `(\.` + tagPart + `){0,4}|` + tagNumber + `(\.` + tagPart + `){1,4}|` +
		tagNumber + `\.x-` + tagNumber + `(\.` + tagPart + `){1,2})` + tagModifier + `{0,2})$`)
	shasumRe    = regexp.MustCompile(`^[0-9a-f]{40}$`)
	pluginAPIRe = regexp.MustCompile(`^[0-9]{1,5}\.[0-9]{1,5}\.[0-9]{1,5}$`)
	sha256Re    = regexp.MustCompile(`^[0-9a-f]{64}$`)
	// scpRe is a git address in scp form, `user@host:path`, which git reads as ssh, with a path
	// relative to the user's home or an absolute one starting with one `/`.
	// driveRe is a Windows drive-absolute path with forward slashes, as an artifact repository
	// writes its archive's path (ArtifactRepository::getComposerInformation at 2.11.4), which
	// Filesystem::isLocalPath takes as local.
	driveRe = regexp.MustCompile(`^[A-Za-z]:/[^:]*$`)
	scpRe   = regexp.MustCompile(`^[A-Za-z0-9._-]+@([A-Za-z0-9.-]+):/?[^/]`)
	// localPathRe is Filesystem::isLocalPath's Windows pattern at 2.11.4, the stricter of its
	// two, without the file:// form locate reads as a scheme: a location with no separator,
	// such as `pkg.zip`, is one FileDownloader and GitDownloader do not take as local. Letters
	// are listed in both cases instead of `(?i)`, which in Go also matches `ſ` and the Kelvin
	// sign, where the byte-wise PCRE pattern does not. A leading `/` followed by `\`, which
	// isLocalPath takes, is left out: Windows reads `/\srv\share` as the network share
	// `\\srv\share`, which file_get_contents and realpath open.
	localPathRe = regexp.MustCompile(`^(?:/(?:[^/\\]|$)|/?[A-Za-z]:[\\/]|\.\.[\\/]|[A-Za-z0-9_.-]+[\\/])`)
)

// validName reports whether a package name can be reported.
func validName(name string) bool {
	return len(name) <= maxNameLen && nameRe.MatchString(name) && valuecheck.CredentialFree(name)
}

// validVersion reports whether a version can be reported as written. It is printable ASCII, as
// Go's case-insensitive matching folds `ſ` and the Kelvin sign into `s` and `k`, which the
// byte-wise PCRE patterns of VersionParser do not.
func validVersion(version string) bool {
	return len(version) <= maxVersionLen && printableASCII(version) && (classicalVersionRe.MatchString(version) ||
		dateVersionRe.MatchString(version) || branchVersionRe.MatchString(version) ||
		devVersionRe.MatchString(version)) &&
		valuecheck.CredentialFree(version)
}

// validType reports whether a package type can be reported.
func validType(packageType string) bool {
	return len(packageType) <= maxTypeLen && typeRe.MatchString(packageType) &&
		valuecheck.CredentialFree(packageType)
}

// validReference reports whether a reference can be reported: a git commit ID, SHA-1 or SHA-256, or
// a tag or Subversion path in tagRe's forms, which never has the form of a commit ID. It is
// printable ASCII, as Go's case-insensitive matching folds `ſ` into `s`.
func validReference(reference string) bool {
	return commitRe.MatchString(reference) || len(reference) <= maxTagLen &&
		printableASCII(reference) && tagRe.MatchString(reference) && valuecheck.CredentialFree(reference)
}

// validChecksum reports whether a dist shasum can be reported. Composer compares it with PHP's
// lowercase hash_file('sha1') output, so only that form is a checksum it verifies.
func validChecksum(checksum string) bool { return shasumRe.MatchString(checksum) }

// validPluginAPI reports whether a lock file's plugin-api-version can be reported.
func validPluginAPI(version string) bool { return pluginAPIRe.MatchString(version) }

// validPharSHA256 reports whether a composer.phar digest can be reported.
func validPharSHA256(digest string) bool { return sha256Re.MatchString(digest) }

// composerHost is the reading of a host before it is reported: lowercase DNS labels of 1 to 63
// characters with a letter or digit at each end, no `xn--` label and a last label that is not a
// number, or a dotted-decimal IPv4 address as written, and a port from 1 to 65535 when there is
// one. A last label of digits, or `0x` and hexadecimal digits, makes the host an IPv4 address for
// a URL parser such as curl's, which reads `0x7f000001` and `127.0.0.0x1` as 127.0.0.1, so such a
// host is reported only in the dotted-decimal form. A port written with a leading zero, such as
// `:080`, is refused: Composer 2.11.4's CurlDownloader passes the URL to curl as written
// (CURLOPT_URL), whose parse_port reads the port in decimal and accepts leading zeros
// (lib/urlapi.c at curl-8_24_0), and RemoteFilesystem's stream wrapper and Url::getOrigin read it
// with PHP's parse_url, which does the same (ZEND_STRTOL with base 10, ext/standard/url.c at
// php-8.4.29), so Composer connects to port 80, not the `:080` the URL writes. For a git source,
// git hands an http or https URL to curl and an ssh URL's port to ssh with `-p`, whose a2port
// reads it in decimal too (strtonum, misc.c at OpenSSH V_10_6_P2).
var composerHost = valuecheck.HostRules{URL: true, RefuseZeroLedPort: true}

// packageMembers are the members of a package entry this table reads: the last of each key, as
// json_decode keeps.
type packageMembers struct {
	name, version, packageType, source, dist, installationSource []byte
	// The members configureObject passes to a typed setter or a string function, checked only
	// for their type.
	targetDir, bin, autoload, autoloadDev, includePath, phpExt, notificationURL, archive,
	suggest, keywords []byte
	// The members registerPackage reads before it loads a plugin. require is also one of the
	// links ArrayLoader::load parses, with requireDev, conflict, provide and replace.
	require, extra                         []byte
	requireDev, conflict, provide, replace []byte
}

// readMembers returns an entry's members, and reports false when it is not an object.
func readMembers(raw []byte) (packageMembers, bool) {
	var members packageMembers
	ok := jsonscan.Members(raw, func(key string, value []byte) bool {
		switch key {
		case "name":
			members.name = value
		case "version":
			members.version = value
		case "type":
			members.packageType = value
		case "source":
			members.source = value
		case "dist":
			members.dist = value
		case "installation-source":
			members.installationSource = value
		case "target-dir":
			members.targetDir = value
		case "bin":
			members.bin = value
		case "autoload":
			members.autoload = value
		case "autoload-dev":
			members.autoloadDev = value
		case "include-path":
			members.includePath = value
		case "php-ext":
			members.phpExt = value
		case "notification-url":
			members.notificationURL = value
		case "archive":
			members.archive = value
		case "suggest":
			members.suggest = value
		case "keywords":
			members.keywords = value
		case "require":
			members.require = value
		case "extra":
			members.extra = value
		case "require-dev":
			members.requireDev = value
		case "conflict":
			members.conflict = value
		case "provide":
			members.provide = value
		case "replace":
			members.replace = value
		}
		return true
	})
	return members, ok
}

// readEntry reads one package entry as ArrayLoader::load does at 2.11.4 (createObject and
// configureObject in src/Composer/Package/Loader/ArrayLoader.php). It refuses, with malformed set,
// what Composer refuses: an entry that is not an object, as load takes an array and a list has no
// `name`, one with no name or no scalar version, a `source` without `type`, `url` and `reference`,
// or a `dist` without `type` and `url`, each checked with isset, so null is absent. ArrayLoader.php
// and Package.php declare strict_types, so a `name` that is not a string is a TypeError from the
// Package constructor, a non-null `type` that is not a string one from strtolower, a `source` or
// `dist` `type` or `url`, a non-null dist `shasum` or `installation-source` that is not a string
// one from its ?string setter, and an array `reference`, which configureObject casts with
// (string), is a warning Composer's ErrorHandler throws as an ErrorException. These are refused
// too, as is a member checkTypedMembers refuses, and an entry whose check is undecided is dropped
// and counted. installed is set for an install record's entry, whose `installation-source` says whether
// Composer installed the dist or the source, which then decides the location. It drops, with
// listed false, an entry whose name or string version fails its grammar, lists an entry whose
// version is a number or a boolean with the version withheld, and counts each value it does not
// report in result.DroppedValues.
func readEntry(raw []byte, installed bool, result *parseResult) (entry phpEntry, listed,
	malformed bool) {
	if len(raw) == 0 || raw[0] != '{' {
		return phpEntry{}, false, true
	}
	members, _ := readMembers(raw)
	if jsonscan.Null(members.name) || !jsonIsString(members.name) || jsonscan.Null(members.version) ||
		phpArray(members.version) ||
		!jsonscan.Null(members.packageType) && !jsonIsString(members.packageType) {
		return phpEntry{}, false, true
	}
	var source, dist [3][]byte
	if !jsonscan.Null(members.source) {
		if members.source[0] != '{' {
			return phpEntry{}, false, true
		}
		source = [3][]byte{jsonscan.Member(members.source, "type"),
			jsonscan.Member(members.source, "url"), jsonscan.Member(members.source, "reference")}
		if jsonscan.Null(source[0]) || jsonscan.Null(source[1]) || jsonscan.Null(source[2]) ||
			!jsonIsString(source[0]) || !jsonIsString(source[1]) || phpArray(source[2]) {
			return phpEntry{}, false, true
		}
	}
	var shasum []byte
	if !jsonscan.Null(members.dist) {
		if members.dist[0] != '{' {
			return phpEntry{}, false, true
		}
		dist = [3][]byte{jsonscan.Member(members.dist, "type"),
			jsonscan.Member(members.dist, "url"), jsonscan.Member(members.dist, "reference")}
		shasum = jsonscan.Member(members.dist, "shasum")
		if jsonscan.Null(dist[0]) || jsonscan.Null(dist[1]) || !jsonIsString(dist[0]) ||
			!jsonIsString(dist[1]) || phpArray(dist[2]) || !jsonscan.Null(shasum) && !jsonIsString(shasum) {
			return phpEntry{}, false, true
		}
	}
	typed := checkTypedMembers(members)
	if !jsonscan.Null(members.installationSource) && !jsonIsString(members.installationSource) ||
		typed == schemaRefused {
		return phpEntry{}, false, true
	}
	if typed == schemaUndecided {
		result.Dropped++
		return phpEntry{}, false, false
	}
	name, _ := jsonString(members.name)
	version, versionOK := jsonString(members.version)
	// createObject casts a number or a boolean to a string, false to "", and normalizes it only
	// when the entry has no string version_normalized (ArrayLoader.php:122-145 at 2.11.4). The
	// cast is not modeled, so the entry is listed with the version withheld and counted.
	versionWithheld := !jsonIsString(members.version)
	if !validName(name) || !versionWithheld && (!versionOK || !validVersion(version)) {
		result.Dropped++
		return phpEntry{}, false, false
	}
	if versionWithheld {
		version = ""
		result.DroppedValues++
	}
	entry = phpEntry{Name: name, Version: version}
	entry.APIConfirmed, entry.ClassConfirmed = pluginRegistrable(members)
	// createObject normalizes the cast version, which throws for false or "-1" unless a string
	// version_normalized is there, and FilesystemRepository::initialize loads each entry outside
	// its try (ArrayLoader.php:122-145 and FilesystemRepository.php:117-119 at 2.11.4), so a
	// withheld version leaves the record unconfirmed whatever version_normalized says. On Windows,
	// purgePackages, before any command reads composer.lock, and registerPackage, for each package
	// a plugin requires, check the package is installed, and Filesystem::isJunction passes the
	// install path, the target-dir at its end, to clearstatcache, whose ValueError on a NUL
	// character nothing catches (Factory.php:460-467,605-612, PluginManager.php:264-268,
	// LibraryInstaller.php:76-90,230-238 and Filesystem.php:877-884 at 2.11.4, and
	// ext/standard/filestat.c:709-719 at php-8.4.0). Elsewhere is_readable, is_file and is_dir
	// return false for such a path (filestat.c:739-745,811-817), so the record is left unconfirmed on
	// every platform, a false incomplete accepted outside Windows.
	if installed {
		entry.RecordUnconfirmed = versionWithheld || !linksConfirmed(members, members.version) ||
			targetDirHasNUL(members.targetDir)
		entry.AutoloadUnconfirmed = !autoloadConfirmed(members.autoload, members.targetDir)
		entry.ClassmapListed = classmapListed(members.autoload)
	}
	if !jsonscan.Null(members.packageType) {
		packageType, _ := jsonString(members.packageType)
		if validType(packageType) {
			entry.Type = packageType
		} else {
			entry.TypeWithheld = true
			result.DroppedValues++
		}
	}
	if !locateInstalled(&entry, source, dist, installed, members.installationSource) {
		entry.LocationDropped = true
		result.DroppedValues++
	}
	// Package::getUrls puts a preferred mirror before the recorded URL, and the downloaders take
	// the first URL (Package.php:779-794 and FileDownloader.php:152-182 at 2.11.4). Mirrors are not
	// modeled, so an entry whose chosen location lists any other than a mirror with `preferred`
	// false, as listsMirrors reports, has its location withheld, counted once. getSourceUrls reads only the source's mirrors and getDistUrls only the dist's
	// (Package.php:287-290,360-363), and only a source gives kindGit.
	selected := members.dist
	if entry.Kind == kindGit {
		selected = members.source
	}
	if entry.Kind != "" && listsMirrors(selected) {
		entry.Kind, entry.Host = "", ""
		if !entry.LocationDropped {
			entry.LocationDropped = true
			result.DroppedValues++
		}
	}
	// The source reference is the commit Composer checks out, and the dist reference the one its
	// archive is built from. Packagist writes the same commit in both. A repository such as
	// packages.drupal.org or wpackagist.org writes a tag or a Subversion path instead.
	referenceRaw := source[2]
	if members.source == nil || jsonscan.Null(members.source) {
		referenceRaw = dist[2]
	}
	if !jsonscan.Null(referenceRaw) {
		reference, ok := jsonString(referenceRaw)
		if ok && validReference(reference) {
			entry.Reference = reference
		} else if !ok || reference != "" {
			result.DroppedValues++
		}
	}
	entry.ChecksumRecorded = "0"
	if !jsonscan.Null(shasum) {
		checksum, _ := jsonString(shasum)
		switch {
		case checksum == "":
		case validChecksum(checksum):
			entry.ChecksumRecorded, entry.Checksum = "1", checksum
		default:
			entry.ChecksumRecorded = "1"
			result.DroppedValues++
		}
	}
	return entry, true, false
}

// checkTypedMembers reports whether the members configureObject passes to a typed setter or to a
// string function have a type Composer accepts at 2.11.4, as ArrayLoader.php and Package.php
// declare strict_types, so another type is a TypeError that refuses the file. Each is checked as
// configureObject tests it: `target-dir`, when set, is a string (setTargetDir). `bin`, when set,
// is a string or an array of strings (ltrim). `autoload`, `autoload-dev`, `include-path` and
// `php-ext`, when set, are arrays (setAutoload, setDevAutoload, setIncludePaths, setPhpExt), as
// are a source's and a dist's `mirrors` (setSourceMirrors, setDistMirrors). `notification-url`,
// when not empty, is a string (setNotificationUrl). An object `archive`'s `name`, when not empty,
// is a string, and its `exclude`, when not empty, an array (setArchiveName,
// setArchiveExcludes). An array `suggest` has string values (trim). An array `keywords` has no
// value that is an array, which array_map('strval') turns into an "Array to string conversion"
// warning Composer's ErrorHandler throws as an ErrorException. An array is a JSON object or list,
// which json_decode makes a PHP array. An array `require`, `require-dev`, `conflict`, `provide` or
// `replace` has no string at key 0, as stringAtKeyZero checks, and `extra.branch-alias` targets
// are strings where branchAliasTargets reads them. The other members configureObject reads, such
// as `extra`, `scripts`, `license`, `authors`, `support`, `funding`, `time` and `abandoned`, it
// guards with is_array or is_string, casts, or passes to an untyped setter, so no type refuses
// them. A `bin` or `suggest` object with more keys of a value that is not a string, or a
// `keywords` object with more keys whose value is an array, than phpValuesAll tracks is
// undecided, as is a later `branch-alias` target branchAliasTargets cannot decide.
func checkTypedMembers(members packageMembers) schemaResult {
	// undecided is kept until every member is checked, so a member Composer refuses still refuses
	// the file.
	undecided := false
	if !jsonscan.Null(members.targetDir) && !jsonIsString(members.targetDir) {
		return schemaRefused
	}
	for _, value := range [][]byte{members.autoload, members.autoloadDev, members.includePath,
		members.phpExt} {
		if !jsonscan.Null(value) && !phpArray(value) {
			return schemaRefused
		}
	}
	if !jsonscan.Null(members.bin) && !jsonIsString(members.bin) {
		if !phpArray(members.bin) {
			return schemaRefused
		}
		switch stringValues(members.bin) {
		case schemaRefused:
			return schemaRefused
		case schemaUndecided:
			undecided = true
		}
	}
	if !phpEmpty(members.notificationURL) && !jsonIsString(members.notificationURL) {
		return schemaRefused
	}
	if len(members.archive) > 0 && members.archive[0] == '{' {
		name := jsonscan.Member(members.archive, "name")
		exclude := jsonscan.Member(members.archive, "exclude")
		if !phpEmpty(name) && !jsonIsString(name) || !phpEmpty(exclude) && !phpArray(exclude) {
			return schemaRefused
		}
	}
	if phpArray(members.suggest) {
		switch stringValues(members.suggest) {
		case schemaRefused:
			return schemaRefused
		case schemaUndecided:
			undecided = true
		}
	}
	if phpArray(members.keywords) {
		all, decided := phpValuesAll(members.keywords, func(value []byte) bool { return !phpArray(value) })
		switch {
		case !decided:
			undecided = true
		case !all:
			return schemaRefused
		}
	}
	for _, location := range [][]byte{members.source, members.dist} {
		if len(location) > 0 && location[0] == '{' {
			mirrors := jsonscan.Member(location, "mirrors")
			if !jsonscan.Null(mirrors) && !phpArray(mirrors) {
				return schemaRefused
			}
		}
	}
	for _, links := range [][]byte{members.require, members.requireDev, members.conflict,
		members.provide, members.replace} {
		if stringAtKeyZero(links) {
			return schemaRefused
		}
	}
	switch branchAliasTargets(members) {
	case schemaRefused:
		return schemaRefused
	case schemaUndecided:
		undecided = true
	}
	if undecided {
		return schemaUndecided
	}
	return schemaPassed
}

// stringAtKeyZero reports whether a link array has a string constraint at PHP key 0: a list whose
// first element is a string, or an object whose last `"0"` member is a string, which json_decode
// stores under the integer key 0. parseLinks keeps that constraint under the key "0", PHP's
// integer 0 again, and each link setter takes a map with key 0 for a list and calls
// convertLinksToMap, whose trigger_error raises an E_USER_NOTICE that Composer's ErrorHandler
// throws (ArrayLoader.php:384-396, Package.php:478-481,805-807 and ErrorHandler.php:43-64 at
// 2.11.4). A value that is not a string is skipped by parseLinks and sets no key.
func stringAtKeyZero(links []byte) bool {
	switch {
	case len(links) == 0:
		return false
	case links[0] == '{':
		return jsonIsString(jsonscan.Member(links, "0"))
	case links[0] == '[':
		first := false
		jsonscan.Elements(links, func(element []byte) bool {
			first = jsonIsString(element)
			return false
		})
		return first
	}
	return false
}

// branchAliasTargets checks the `extra.branch-alias` targets getBranchAlias passes to substr,
// which under strict_types is a TypeError for a target that is not a string
// (ArrayLoader.php:437-456 at 2.11.4). getBranchAlias reads them only for a string version that
// starts with `dev-` or ends with `-dev`, compared case-sensitively, as a number or a boolean
// version casts to neither, and only when `extra` is an object and `branch-alias` an array. The
// first target is always reached, so one that is not a string refuses the file. A later one is
// reached only when no earlier target returned an alias, which is not modeled, so a later target
// that is not a string, or an object with more such keys than phpValuesAll tracks, is undecided.
func branchAliasTargets(members packageMembers) schemaResult {
	version, ok := jsonString(members.version)
	if !ok || !strings.HasPrefix(version, "dev-") && !strings.HasSuffix(version, "-dev") ||
		len(members.extra) == 0 || members.extra[0] != '{' {
		return schemaPassed
	}
	targets := jsonscan.Member(members.extra, "branch-alias")
	if !phpArray(targets) || phpEmptyArray(targets) {
		return schemaPassed
	}
	first := false
	phpValues(targets, 1, func(target []byte) bool {
		first = jsonIsString(target)
		return false
	})
	if !first {
		return schemaRefused
	}
	if all, decided := phpValuesAll(targets, jsonIsString); !all || !decided {
		return schemaUndecided
	}
	return schemaPassed
}

// pluginRegistrable reports whether a plugin entry has what PluginManager::registerPackage checks
// at 2.11.4 (PluginManager.php:181-192,211-228), so Composer does not stop on it. api: a
// `composer-plugin` requires `composer-plugin-api` with a string constraint, in any ASCII letter
// case, as parseLinks lowercases the target and keeps only string constraints, or registerPackage throws before it asks
// isPluginAllowed, so whether or not the plugin is allowed; any other plugin type has no such
// check. class: `extra` is an object whose `class` is a string other than "" and "0", or a
// non-empty list of strings, as registerPackage throws on an empty `class` after isPluginAllowed
// allows the plugin, and returns before that for a plugin it refuses. Any other form, including a
// `class` object, is not confirmed.
func pluginRegistrable(members packageMembers) (api, class bool) {
	packageType, _ := jsonString(members.packageType)
	api = strings.ToLower(packageType) != "composer-plugin" || requiresPluginAPI(members.require)
	if len(members.extra) == 0 || members.extra[0] != '{' {
		return api, false
	}
	value := jsonscan.Member(members.extra, "class")
	switch {
	case jsonIsString(value):
		text, ok := jsonString(value)
		return api, ok && text != "" && text != "0"
	case len(value) > 0 && value[0] == '[' && !phpEmptyArray(value):
		all, _ := phpValuesAll(value, jsonIsString)
		return api, all
	}
	return api, false
}

// requiresPluginAPI reports whether a `require` object has a `composer-plugin-api` link as
// parseLinks builds it at 2.11.4 (ArrayLoader.php:384-396): a key that is `composer-plugin-api`
// once its ASCII letters are lowercased, as strtolower does, whose value, the last one json_decode
// keeps for that exact key, is a string, as parseLinks skips any other value.
func requiresPluginAPI(require []byte) bool {
	if len(require) == 0 || require[0] != '{' {
		return false
	}
	last := map[string][]byte{}
	jsonscan.Members(require, func(key string, value []byte) bool {
		if asciiLower(key) == "composer-plugin-api" {
			last[key] = value
		}
		return true
	})
	for _, value := range last {
		if jsonIsString(value) {
			return true
		}
	}
	return false
}

// autoloadKinds are the `autoload` members AutoloadGenerator::parseAutoloads reads at 2.11.4.
var autoloadKinds = [...]string{"psr-0", "psr-4", "classmap", "files", "exclude-from-classmap"}

// autoloadConfirmed reports whether an install record entry's `autoload` is in a form the
// registration of a plugin reads without stopping. registerPackage passes the autoload of the
// plugin and of each package it requires to parseAutoloads and createLoader before it loads the
// class, and includes each `files` path (PluginManager.php:247-286,356-375 at 2.11.4).
// parseAutoloadsType skips a member that is absent, null or not an array, and otherwise reads each
// key and each path of it (AutoloadGenerator.php:1300-1368). AutoloadGenerator.php declares
// strict_types, so a `psr-0` or `psr-4` key PHP stores as an integer is a TypeError from ltrim, an
// `exclude-from-classmap` path that is not a string one from strtr and a `files` path one from
// getFileIdentifier, and a path that is an array is a warning Composer's ErrorHandler throws when
// it is joined to the install path. ClassLoader::addPsr4 throws on a prefix that is not empty and
// does not end in a backslash, and a `classmap` path with `*` that matches no directory is a
// DirectoryNotFoundException from symfony/finder, which createLoader does not catch
// (ClassLoader.php:246-251, AutoloadGenerator.php:685-691, Finder::in at v5.4.45). The forms
// confirmed are: an `autoload` that is absent, null or a list, which has none of these members, or
// an object whose last value of each autoloadKinds member is absent, null, not an array or empty,
// or else, for `psr-4`, an object whose keys, without their leading backslashes, are empty or end
// in a backslash, for `psr-0`, an object whose keys, without them, are empty or start with an
// ASCII letter or `_`, each with a path or a list of paths as its last value, and for the others,
// a list of paths. A path is a string with no NUL character, not empty for `files` and with no `*`
// for `classmap`, and the entry's `target-dir`, which parseAutoloadsType may put before a `files`
// or `classmap` path, is one targetDirConfirmed confirms. Any other form is not confirmed, whether
// Composer reads it or not. Whether the files a path names exist, and what the code in them does,
// is not checked.
func autoloadConfirmed(autoload, targetDir []byte) bool {
	return autoloadFormsConfirmed(autoload, targetDir, true)
}

// rootAutoloadConfirmed reports whether a composer.json's `autoload` is in a form autoloadConfirmed
// confirms. registerPackage registers the root package's autoload beside each plugin's, with its
// `files` emptied, and no `target-dir` is put before its paths (PluginManager.php:234-256 and
// AutoloadGenerator.php:1303-1322 at 2.11.4). It takes the root package of the Composer that runs,
// for a plugin of the global install too, so a Composer home's counts only in that home.
// `autoload-dev` is not read, as the generator's dev mode is not set until the autoloader is dumped,
// after the installed plugins are loaded.
func rootAutoloadConfirmed(manifest []byte) bool {
	return autoloadFormsConfirmed(jsonscan.Member(manifest[jsonscan.Space(manifest, 0):], "autoload"),
		nil, false)
}

// autoloadFormsConfirmed is autoloadConfirmed's check, which reads `files` only when readFiles is set.
func autoloadFormsConfirmed(autoload, targetDir []byte, readFiles bool) bool {
	if jsonscan.Null(autoload) || autoload[0] == '[' {
		return true
	}
	if autoload[0] != '{' {
		return false
	}
	var values [len(autoloadKinds)][]byte
	jsonscan.Members(autoload, func(key string, value []byte) bool {
		for index, kind := range autoloadKinds {
			if key == kind {
				values[index] = value
			}
		}
		return true
	})
	for index, kind := range autoloadKinds {
		value := values[index]
		if !phpArray(value) || phpEmptyArray(value) || kind == "files" && !readFiles {
			continue
		}
		switch kind {
		case "psr-0", "psr-4":
			if !namespacesConfirmed(value, kind == "psr-4") {
				return false
			}
		default:
			if value[0] != '[' || !targetDirConfirmed(targetDir, kind) {
				return false
			}
			all := true
			jsonscan.Elements(value, func(path []byte) bool {
				all = autoloadPathConfirmed(path, kind)
				return all
			})
			if !all {
				return false
			}
		}
	}
	return true
}

// classmapListed reports whether an `autoload` is an object whose `classmap`, the last of a
// repeated key, is a non-empty array, as parseAutoloadsType reads it.
func classmapListed(autoload []byte) bool {
	if len(autoload) == 0 || autoload[0] != '{' {
		return false
	}
	classmap := jsonscan.Member(autoload, "classmap")
	return phpArray(classmap) && !phpEmptyArray(classmap)
}

// namespacesConfirmed reports whether a non-empty `psr-0` or `psr-4` member is an object whose
// keys and last values autoloadConfirmed confirms.
func namespacesConfirmed(namespaces []byte, psr4 bool) bool {
	if namespaces[0] != '{' {
		return false
	}
	keys := true
	jsonscan.Members(namespaces, func(key string, _ []byte) bool {
		prefix := strings.TrimLeft(key, `\`)
		switch {
		case prefix == "":
		case psr4:
			keys = strings.HasSuffix(prefix, `\`)
		default:
			first := prefix[0]
			keys = first == '_' || first >= 'a' && first <= 'z' || first >= 'A' && first <= 'Z'
		}
		return keys
	})
	if !keys {
		return false
	}
	all, decided := phpValuesAll(namespaces, func(paths []byte) bool {
		if jsonIsString(paths) {
			return autoloadPathConfirmed(paths, "")
		}
		if len(paths) == 0 || paths[0] != '[' {
			return false
		}
		listed := true
		jsonscan.Elements(paths, func(path []byte) bool {
			listed = autoloadPathConfirmed(path, "")
			return listed
		})
		return listed
	})
	return all && decided
}

// targetDirConfirmed reports whether an entry's `target-dir` leaves each path of a non-empty
// autoload member kind in the forms autoloadPathConfirmed confirms. For a package other than the
// root, parseAutoloadsType puts getTargetDir and a slash before a `files`, `classmap` or
// `exclude-from-classmap` path that is not readable below the install path, which is not checked,
// and getTargetDir keeps every `*` and NUL character (AutoloadGenerator.php:1303-1322 and
// Package.php:171-182 at 2.11.4). So for `classmap` the `target-dir` has no `*` or NUL character,
// and for `files` no NUL character. An `exclude-from-classmap` path becomes a pattern Composer
// quotes, so neither character stops it there, and a null `target-dir` is never put before a path.
func targetDirConfirmed(targetDir []byte, kind string) bool {
	if kind == "exclude-from-classmap" || jsonscan.Null(targetDir) {
		return true
	}
	text, ok := jsonText(targetDir)
	return ok && bytes.IndexByte(text, 0) < 0 && (kind != "classmap" || bytes.IndexByte(text, '*') < 0)
}

// targetDirHasNUL reports whether an entry's `target-dir` is a string with a NUL character.
func targetDirHasNUL(targetDir []byte) bool {
	text, ok := jsonText(targetDir)
	return ok && bytes.IndexByte(text, 0) >= 0
}

// autoloadPathConfirmed reports whether a raw value is a path autoloadConfirmed confirms for the
// autoload member kind.
func autoloadPathConfirmed(raw []byte, kind string) bool {
	text, ok := jsonText(raw)
	switch {
	case !ok || bytes.IndexByte(text, 0) >= 0:
		return false
	case kind == "files":
		return len(text) > 0
	case kind == "classmap":
		return bytes.IndexByte(text, '*') < 0
	}
	return true
}

// The link constraint forms linksConfirmed confirms, each one composer/semver 3.6.0's
// VersionParser::parseConstraints accepts (src/VersionParser.php): alternatives joined by `|` or
// `||` with any spaces on each side, which it splits first (VersionParser.php:278), each one or more atoms joined
// by one space or by a comma with at most one space after it, which it splits next. An atom is
// `*`, a version with an optional `^`, `~` or comparison operator, or a version prefix followed by
// `.*`, `.x` or `.X`, which takes no operator (VersionParser.php:444), or by `.x-dev` after a `^` or
// `~` (VersionParser.php:353), each with an optional `@`
// stability flag, which parseConstraint strips first, or the flag alone, which it reads as `*`. A
// comparison operator may have spaces after it, which the atom split does not split at and the
// comparator pattern skips (VersionParser.php:285,506), and `^` and `~` may not. A flag after such
// a space is stripped by normalize instead. A version is an optional lowercase `v`, which the
// version, X range and normalize patterns take (VersionParser.php:158,353,444), and up to four
// numbers, the first with at most five
// digits as normalize's classical pattern takes it, then a `.`, which $modifierRegex takes as a
// separator with nothing after it (VersionParser.php:39), or an optional `alpha`, `beta` or `RC`
// modifier, with or without a `-` before it, with an optional number, which may have a `.` before it, and an optional `-dev` or
// `-DEV`, which the caret, tilde and comparison patterns and normalize all take. A `dev-` branch, with an optional `#` reference
// parseConstraint strips, or a numbered `.x-dev` branch, each with an optional flag, is confirmed
// only as a whole alternative, so a branch name ending in `as`, after which the atom split does
// not split, is never joined to another atom. A hyphen range, two versions with ` - ` between them,
// which the split leaves whole and which takes no flag (VersionParser.php:285,472), is confirmed
// only as a whole alternative too, and so is an atom or a branch with ` as ` and a version or a
// branch after it. parseConstraint keeps only the left side of an alias, or normalize does after an
// operator and a space (VersionParser.php:133,328), and ArrayLoader::createLink passes the whole
// text to it (ArrayLoader.php:405-424 at 2.11.4), so the left side decides whether Composer stops.
const (
	linkVersion = `v?[0-9]{1,5}(\.[0-9]{1,9}){0,3}(\.|(-?(alpha|beta|RC|rc)(\.?[0-9]{1,9})?)?(-(dev|DEV))?)`
	linkFlag    = `@(stable|RC|beta|alpha|dev|STABLE|rc|BETA|ALPHA|DEV)`
	linkAtom    = `((\*|((>=|<=|>|<|!=|==?) *|\^|~)?` + linkVersion + `|v?[0-9]{1,5}(\.[0-9]{1,9}){0,2}\.[xX*]|[~^]v?[0-9]{1,5}(\.[0-9]{1,9}){0,2}\.x-(dev|DEV))(` +
		linkFlag + `)?|` + linkFlag + `)`
	linkBranch = `(dev-[A-Za-z0-9][A-Za-z0-9._/-]*(#[0-9A-Za-z]{1,64})?|` +
		`v?[0-9]{1,5}(\.[0-9]{1,9}){0,2}\.x-(dev|DEV))(` + linkFlag + `)?`
	linkRange = linkVersion + ` - ` + linkVersion
	linkAlias = `(` + linkAtom + `|` + linkBranch + `) as (` + linkVersion + `|` + linkBranch + `)`
	linkGroup = `(` + linkAtom + `(( |, ?)` + linkAtom + `)*|` + linkBranch + `|` + linkRange + `|` +
		linkAlias + `)`
)

// linkConstraintRe is a whole link constraint in the forms linksConfirmed confirms.
var linkConstraintRe = regexp.MustCompile(`^` + linkGroup + `( *\|\|? *` + linkGroup + `)*$`)

// linksConfirmed reports whether every link constraint of an install record's entry is one
// VersionParser::parseConstraints accepts, as linkConstraintRe confirms. ArrayLoader::load passes
// each string value of an array `require`, `require-dev`, `conflict`, `provide` or `replace` to
// createLink, which takes `self.version` as the entry's version and throws on a constraint
// parseConstraints refuses, and FilesystemRepository::initialize loads each entry outside its try,
// so Composer stops while it loads the record, before it reads composer.lock (ArrayLoader.php:61-77,
// 384-424 and FilesystemRepository.php:117-119 at 2.11.4). A value that is not a string is
// skipped, as parseLinks skips it. For a repeated key, only the last value, which json_decode
// keeps, is checked, as phpValuesAll checks it, and an object with more failing keys than it
// tracks is unconfirmed.
func linksConfirmed(members packageMembers, version []byte) bool {
	check := func(value []byte) bool {
		return !jsonIsString(value) || linkConstraintOK(value, version)
	}
	for _, links := range [][]byte{members.require, members.requireDev, members.conflict,
		members.provide, members.replace} {
		if len(links) == 0 || links[0] != '{' && links[0] != '[' {
			continue
		}
		if all, decided := phpValuesAll(links, check); !all || !decided {
			return false
		}
	}
	return true
}

// linkConstraintOK reports whether a raw JSON string is a link constraint linkConstraintRe
// confirms, reading `self.version` as the raw JSON version, which must be a string in that form
// too. A string with no escape is matched in place.
func linkConstraintOK(raw, version []byte) bool {
	text := raw[1 : len(raw)-1]
	if bytes.IndexByte(raw, '\\') >= 0 {
		decoded, ok := jsonString(raw)
		if !ok {
			return false
		}
		text = []byte(decoded)
	}
	if string(text) == "self.version" {
		return jsonIsString(version) && bytes.IndexByte(version, '\\') < 0 &&
			linkConstraintRe.Match(version[1:len(version)-1])
	}
	return linkConstraintRe.Match(text)
}

// listsMirrors reports whether a `source` or `dist` object has a `mirrors` member that is a
// PHP array with elements, unless every element is an object with a string `url` and a
// `preferred` of false, which Package::getUrls puts after the recorded URL (Package.php:779-794
// at 2.11.4). Any other element, including one with no `preferred` key, counts.
func listsMirrors(location []byte) bool {
	if len(location) == 0 || location[0] != '{' {
		return false
	}
	mirrors := jsonscan.Member(location, "mirrors")
	if !phpArray(mirrors) || phpEmptyArray(mirrors) {
		return false
	}
	all, decided := phpValuesAll(mirrors, unpreferredMirror)
	return !all || !decided
}

// unpreferredMirror reports whether a mirror is an object with a string `url` and a `preferred`
// of false.
func unpreferredMirror(mirror []byte) bool {
	return len(mirror) > 0 && mirror[0] == '{' && jsonIsString(jsonscan.Member(mirror, "url")) &&
		string(jsonscan.Member(mirror, "preferred")) == "false"
}

// phpEmpty reports whether a raw value is one PHP's empty() takes as empty: absent, null, a falsy
// scalar or an empty array.
func phpEmpty(raw []byte) bool {
	return jsonscan.Null(raw) || phpFalsyScalar(raw) || phpEmptyArray(raw)
}

// stringValues checks that every value of a JSON list or object is a string, as json_decode
// stores it: for an object, the last value of a repeated key.
func stringValues(raw []byte) schemaResult {
	all, decided := phpValuesAll(raw, jsonIsString)
	switch {
	case !decided:
		return schemaUndecided
	case !all:
		return schemaRefused
	}
	return schemaPassed
}

// locate sets the entry's resolved_kind and resolved_host from where Composer fetches it: the
// dist, which it prefers because preferred-install defaults to dist (Config::$defaultConfig at
// 2.11.4), and otherwise the source. A dist of type path is local. A dist URL with an http or
// https scheme is remote with its host, and one with a file scheme in the form localFileURLPath
// models, or with no scheme and a path Filesystem::isLocalPath takes as local, such as a Windows
// drive letter with a forward slash or an artifact repository's relative path with a separator,
// is local. A git source is git, with the host of an http, https, ssh or git URL or an scp-style
// address, and is git with no host for a file URL or a local path with no `:`. Any other location
// with no scheme and a `:`, such as a drive path with a backslash or a git source on a drive, is
// not modeled. A path with no separator, such as `pkg.zip`, which isLocalPath does not take as
// local, is not modeled. A path starting with `/` and `\`, such as `/\srv\share`, and a git file
// URL whose path starts with two separators, `/` or `\` in any order, such as `file:////srv/share`
// or `file://\\srv\share`, are network shares on Windows, which realpath and file_get_contents
// open, and are not modeled. A source of type hg, svn, fossil or
// perforce, and any other form, is not modeled and reports false with no kind.
// Package::setDistType and setDistUrl store an empty string as null, so a dist with an empty type
// is no dist and the source decides, and one with an empty URL, like a source with one, is not
// modeled. A dist type is modeled only as one of the eight dist downloaders
// Factory::createDownloadManager registers, written in lowercase: getDownloader lowercases a type,
// so `PATH` picks the path downloader, getAvailableSources skips a falsy type such as `0`, which
// leaves a source with a truthy type as the location and is not modeled without one, a source downloader's type such as `git` is refused for a dist install, and a plugin
// can register another type, so any other type is not modeled. A URL with a user name, password or query is reported as its host, and reports false
// when that part contains a credential format, as a local location does when any of it does.
// A dist URL with a reference on a host referenceRewritesHost names is remote with no host.
// Package::getUrls passes a dist URL with a `%` to ComposerMirror::processUrl, which replaces
// `%package%`, `%version%`, `%reference%`, `%type%` and `%prettyVersion%` in it (Package.php:775-777
// and ComposerMirror.php:28-46 at 2.11.4), so a file URL or local path with a `%`, such as
// `/%reference%/srv/share/pkg.zip`, which becomes the network share `//srv/share/pkg.zip` with no
// reference, is not modeled. A `path` dist is read with getDistUrl, which does not replace them.
// VcsDownloader::prepareUrls strips `file://` from a local git URL only in lowercase, and passes a
// local git URL with a `%` through rawurldecode, so `/%2fsrv/share/repo.git` is the network share
// `//srv/share/repo.git` (VcsDownloader.php:350-375 at 2.11.4). A git file URL with its scheme in
// another case, and a git file URL or local path with a `%`, are not modeled.
// PathDownloader passes a `path` dist's URL to realpath (PathDownloader.php:45-50 at 2.11.4), so
// one starting with two separators, a network share on Windows, or with a scheme, which realpath
// does not resolve, is not modeled.
func locate(entry *phpEntry, source, dist [3][]byte) bool {
	distType, typeOK := jsonString(dist[0])
	sourceType, _ := jsonString(source[0])
	// getAvailableSources lists a location only when its type is truthy, so a dist of type `0`
	// beside a source of a truthy type leaves the source alone.
	skipDist := typeOK && (distType == "" ||
		distType == "0" && sourceType != "" && sourceType != "0")
	if dist[0] != nil && !skipDist {
		// getAvailableSources lists the source only when its type is truthy.
		entry.ByPreference = sourceType != "" && sourceType != "0"
		location, urlOK := jsonString(dist[1])
		if !typeOK || !urlOK || location == "" || !distDownloader(distType) {
			return false
		}
		if distType == "path" {
			if networkPath(location) || strings.Contains(location, "://") {
				return false
			}
			entry.Kind = kindLocal
			return valuecheck.CredentialFree(location)
		}
		scheme, rest, hasScheme := strings.Cut(location, "://")
		if !hasScheme {
			scheme = ""
		}
		switch strings.ToLower(scheme) {
		case "http", "https":
			clean := hostOf(entry, kindRemote, location)
			if !jsonscan.Null(dist[2]) && referenceRewritesHost(entry.Host) {
				entry.Host = ""
				return false
			}
			return clean
		case "file":
			if !localFileURLPath(rest) || strings.Contains(location, "%") {
				return false
			}
			entry.Kind = kindLocal
			return valuecheck.CredentialFree(location)
		}
		if !hasScheme && (!strings.Contains(location, ":") || driveRe.MatchString(location)) &&
			!strings.Contains(location, "%") && localPathRe.MatchString(location) {
			entry.Kind = kindLocal
			return valuecheck.CredentialFree(location)
		}
		return false
	}
	if source[0] == nil {
		return true
	}
	typeOK = jsonIsString(source[0])
	location, urlOK := jsonString(source[1])
	if !typeOK || !urlOK || sourceType != "git" || location == "" {
		return false
	}
	scheme, rest, hasScheme := strings.Cut(location, "://")
	if !hasScheme {
		scheme = ""
	}
	switch strings.ToLower(scheme) {
	case "http", "https", "ssh", "git":
		return hostOf(entry, kindGit, location)
	case "file":
		if scheme != "file" || networkPath(rest) || strings.Contains(location, "%") {
			return false
		}
		entry.Kind = kindGit
		return valuecheck.CredentialFree(location)
	}
	if match := scpRe.FindStringSubmatch(location); match != nil && !hasScheme {
		entry.Kind = kindGit
		if len(location) > maxURLLen || !valuecheck.ValidHost(match[1], composerHost) {
			return false
		}
		entry.Host = match[1]
		return valuecheck.CredentialFree(location) && !strings.Contains(location, "?")
	}
	if !hasScheme && !strings.Contains(location, ":") && !strings.Contains(location, "%") &&
		localPathRe.MatchString(location) {
		entry.Kind = kindGit
		return valuecheck.CredentialFree(location)
	}
	return false
}

// locateInstalled sets the location as locate does, except for an install record's entry with an
// `installation-source`, which Composer writes for each package it installed and reads back as
// the source it used (ArrayLoader::configureObject and DownloadManager at 2.11.4): `source` makes
// the source the location and `dist` the dist. Any other value, or `source` or `dist` naming a
// location the entry does not have, such as `dist` beside a dist with an empty type, which
// Package::setDistType stores as null, is not modeled and reports false with no kind.
func locateInstalled(entry *phpEntry, source, dist [3][]byte, installed bool,
	installationSource []byte) bool {
	if !installed || jsonscan.Null(installationSource) {
		return locate(entry, source, dist)
	}
	from, _ := jsonString(installationSource)
	distType, _ := jsonString(dist[0])
	switch {
	case from == "source" && source[0] != nil:
		return locate(entry, source, [3][]byte{})
	case from == "dist" && distType != "":
		return locate(entry, [3][]byte{}, dist)
	}
	return false
}

// networkPath reports whether a path starts with two separators, `/` or `\\` in any order, which
// Windows reads as a network share.
func networkPath(path string) bool {
	return len(path) >= 2 && (path[0] == '/' || path[0] == '\\') && (path[1] == '/' || path[1] == '\\')
}

// localFileURLPath reports whether rest, a dist file URL after `file://`, is the one form modeled:
// a `/` followed by a character that is neither `/` nor `\`. FileDownloader passes a dist file URL
// to file_get_contents (RemoteFilesystem.php:557-560 at 2.11.4), and PHP's file wrapper refuses
// one with a host other than `localhost`, or on Windows one without a drive letter after the
// host's place, and opens the path after the run of `/` that follows `file:`, with one `/` put back
// unless a drive letter follows (main/streams/streams.c:2112-2142 at php-8.4.29). So on Windows
// `file:///\srv\share\pkg.zip` and `file://localhost/\srv\share\pkg.zip` open the network share
// `\\srv\share\pkg.zip`. A `localhost` host, a drive letter after `file://` and any other form are not
// modeled.
func localFileURLPath(rest string) bool {
	return len(rest) >= 2 && rest[0] == '/' && rest[1] != '/' && rest[1] != '\\'
}

// referenceRewritesHost reports whether a dist URL with a reference may be fetched from another
// host than the one it names. FileDownloader::processUrl passes every dist URL of a package with a
// dist reference, `null` and absent excepted, to Url::updateDistReference (FileDownloader.php:545-547
// and ArrayLoader.php:219 at 2.11.4), which rewrites an archive URL on github.com or
// www.github.com to api.github.com, one on www.bitbucket.org to bitbucket.org, and one on
// www.gitlab.com to gitlab.com (Url.php:36-60). The URL forms it rewrites are not modeled, so any
// URL on these hosts, with or without a port, is withheld.
func referenceRewritesHost(host string) bool {
	name, _, _ := strings.Cut(host, ":")
	switch name {
	case "github.com", "www.github.com", "www.bitbucket.org", "www.gitlab.com":
		return true
	}
	return false
}

// distDownloader reports whether a dist type names one of the dist downloaders
// Factory::createDownloadManager registers at 2.11.4, as written in lowercase.
func distDownloader(distType string) bool {
	switch distType {
	case "path", "zip", "rar", "tar", "gzip", "xz", "phar", "file":
		return true
	}
	return false
}

// hostOf sets the kind and the host of a URL location, and reports false when the host fails its
// check or the URL's user name, password or query contains a credential format.
func hostOf(entry *phpEntry, kind, location string) bool {
	entry.Kind = kind
	if len(location) > maxURLLen {
		return false
	}
	parsed, err := url.Parse(location)
	if err != nil || !valuecheck.ValidHost(parsed.Host, composerHost) {
		return false
	}
	entry.Host = parsed.Host
	clean := valuecheck.CredentialFree(location) && redact.Secret(parsed.RawQuery) == parsed.RawQuery
	if parsed.User != nil {
		clean = clean && redact.Secret(parsed.User.String()) == parsed.User.String()
	}
	return clean
}

// conflictedContentHash matches the one merge conflict Composer 2.11.4 resolves when a lock file
// does not decode: a conflict whose sides each have only a content-hash line (JsonFile::parseJson
// in src/Composer/Json/JsonFile.php). PCRE's \s is written out, as Go's has no vertical tab.
var conflictedContentHash = regexp.MustCompile(`\r?\n<<<<<<< [^\r\n]+\r?\n[\t\n\v\f\r ]+"content-hash": *"[0-9a-f]+", *\r?\n(?:\|{7} [^\r\n]+\r?\n[\t\n\v\f\r ]+"content-hash": *"[0-9a-f]+", *\r?\n)?=======\r?\n[\t\n\v\f\r ]+"content-hash": *"[0-9a-f]+", *\r?\n>>>>>>> [^\r\n]+(\r?\n)`)

// resolveContentHashConflict returns a lock file with its first content-hash conflict replaced
// as parseJson replaces it, and reports false when it has none.
func resolveContentHashConflict(data []byte) ([]byte, bool) {
	if !bytes.Contains(data, []byte(`"content-hash"`)) {
		return nil, false
	}
	location := conflictedContentHash.FindSubmatchIndex(data)
	if location == nil {
		return nil, false
	}
	replaced := make([]byte, 0, len(data))
	replaced = append(replaced, data[:location[0]]...)
	replaced = append(replaced, `    "content-hash": "00000000000000000000000000000000",`...)
	replaced = append(replaced, data[location[2]:location[3]]...)
	replaced = append(replaced, data[location[1]:]...)
	return replaced, true
}

// phpFalsyScalar reports whether a JSON scalar decodes to a value PHP's empty() takes as empty:
// false, a number equal to zero, or the string "" or "0".
func phpFalsyScalar(raw []byte) bool {
	switch {
	case string(raw) == "false":
		return true
	case jsonIsString(raw):
		text, ok := jsonString(raw)
		return ok && (text == "" || text == "0")
	case len(raw) > 0 && (raw[0] == '-' || raw[0] >= '0' && raw[0] <= '9'):
		// A number too small for a float decodes to zero, as PHP's strtod rounds it, so the range
		// error ParseFloat returns with it is not a refusal.
		number, _ := strconv.ParseFloat(string(raw), 64)
		return number == 0
	}
	return false
}

// parseLock reads a composer.lock as Locker::getLockedRepository does at 2.11.4: the top level is
// an object, `packages` is set, and each entry of `packages` and `packages-dev` is one
// ArrayLoader::load reads. A file without `packages` is one Composer does not take as a lock file
// (Locker::isLocked), and one whose first package has no name, as very old Composer 1 files
// wrote, is one it refuses, so both are malformed. `packages` as an object with members, and
// `packages-dev` as anything but a list, are merged with array_merge, which renumbers integer keys
// and appends `packages-dev`, so whether Composer reads them depends on both lists and the run:
// both are unsupported. A scalar `packages` that PHP's empty() takes as empty is read as no
// packages by a run without dev requirements, so it is unsupported too. Once a package is loaded,
// Locker iterates `aliases` with foreach, which warns on a scalar, and Composer's ErrorHandler
// throws the warning, so a non-null scalar `aliases` beside any package is malformed. An alias
// aliasesModeled does not take is counted in DroppedValues. Locker loads every entry before it
// reads `aliases` (Locker.php:196-219), so undecided aliases make the file unsupported only when
// no entry is refused.
func parseLock(data []byte) parseResult {
	if !phpJSONValid(data) {
		resolved, found := resolveContentHashConflict(data)
		if !found || !phpJSONValid(resolved) {
			return parseResult{Malformed: true}
		}
		data = resolved
	}
	top := data[jsonscan.Space(data, 0):]
	if len(top) == 0 || top[0] != '{' {
		return parseResult{Malformed: true}
	}
	var packages, packagesDev, pluginAPI, aliases []byte
	jsonscan.Members(top, func(key string, value []byte) bool {
		switch key {
		case "packages":
			packages = value
		case "packages-dev":
			packagesDev = value
		case "aliases":
			aliases = value
		case "plugin-api-version":
			pluginAPI = value
		}
		return true
	})
	if jsonscan.Null(packages) {
		return parseResult{Malformed: true}
	}
	if !phpArray(packages) {
		if phpFalsyScalar(packages) {
			return parseResult{Unsupported: true}
		}
		return parseResult{Malformed: true}
	}
	if packages[0] == '{' && !phpEmptyArray(packages) {
		return parseResult{Unsupported: true}
	}
	if !jsonscan.Null(packagesDev) && (packagesDev[0] != '[' && !phpEmptyArray(packagesDev)) {
		return parseResult{Unsupported: true}
	}
	hasEntries := !phpEmptyArray(packages) ||
		!jsonscan.Null(packagesDev) && !phpEmptyArray(packagesDev)
	if hasEntries && !jsonscan.Null(aliases) && !phpArray(aliases) {
		return parseResult{Malformed: true}
	}
	var result parseResult
	result.NoDevList = jsonscan.Null(packagesDev)
	aliasesUndecided := false
	if hasEntries && phpArray(aliases) {
		aliasState, targets := aliasesModeled(aliases)
		switch {
		case aliasState == aliasRefused || namesLoaded(targets, packages, packagesDev):
			return parseResult{Malformed: true}
		case aliasState == aliasUndecided:
			aliasesUndecided = true
		case aliasState == aliasUnmodeled:
			result.DroppedValues++
		}
	}
	var version string
	if !jsonscan.Null(pluginAPI) {
		if text, ok := jsonString(pluginAPI); ok && validPluginAPI(text) {
			version = text
		} else {
			result.DroppedValues++
		}
	}
	for _, list := range []struct {
		raw        []byte
		dependency string
	}{{packages, dependencyProd}, {packagesDev, dependencyDev}} {
		if jsonscan.Null(list.raw) || list.raw[0] != '[' {
			continue
		}
		malformed := false
		jsonscan.Elements(list.raw, func(element []byte) bool {
			if len(result.Entries)+result.Dropped >= maxEntriesPerFile {
				result.Truncated = true
				return false
			}
			entry, listed, refused := readEntry(element, false, &result)
			if refused {
				malformed = true
				return false
			}
			if listed {
				entry.DependencyType, entry.SourceFile = list.dependency, lockFile
				entry.PluginAPIVersion = version
				result.Entries = append(result.Entries, entry)
			}
			return true
		})
		if malformed {
			return parseResult{Malformed: true}
		}
	}
	if aliasesUndecided {
		return parseResult{Unsupported: true}
	}
	return result
}

// aliasResult is what aliasesModeled decided about a lock file's `aliases`. The zero value means
// every alias is one Locker reads without an error.
type aliasResult int

const (
	// aliasUnmodeled: an alias with string `alias` and `alias_normalized` has a `package` that is
	// not a string, so whether Locker adds it is not modeled.
	aliasUnmodeled aliasResult = iota + 1
	// aliasRefused: an alias makes Locker throw, so Composer refuses the file.
	aliasRefused
	// aliasUndecided: an alias whose `package` is neither a string nor null has an `alias` or
	// `alias_normalized` CompleteAliasPackage refuses, or the aliases are past maxEntriesPerFile,
	// so whether Locker throws is not known.
	aliasUndecided
)

// aliasesModeled checks every alias of a lock file's `aliases` array as
// Locker::getLockedRepository reads it at 2.11.4 (Locker.php:211-219), with
// `isset($packageByName[$alias['package']])`. isset does not cover `$alias['package']`, so an
// alias that is not an array (a TypeError on a string, a warning on any other scalar), an array
// with no `package` (a warning) and a `package` that is an array (a TypeError for the offset) all
// stop Composer, as its ErrorHandler throws every warning, and the file is refused. A null
// `package` is read as no match. For an alias that matches a loaded package, Locker passes its
// `alias_normalized` and `alias` to CompleteAliasPackage, which takes strings under strict_types,
// so a missing one (a warning) or one that is not a string makes Locker throw. targets has the
// string `package` of each alias with such an `alias` or `alias_normalized`, which refuses the
// file when it names a loaded package. A `package` that is neither a string nor null is a PHP
// array key this table does not model. An undecided alias does not stop the check, as a later
// alias that refuses the file refuses it whatever Locker does with the earlier one.
func aliasesModeled(aliases []byte) (result aliasResult, targets map[string]struct{}) {
	visited := 0
	phpValues(aliases, maxEntriesPerFile+1, func(alias []byte) bool {
		if visited++; visited > maxEntriesPerFile {
			result = aliasUndecided
			return false
		}
		if alias[0] != '{' {
			result = aliasRefused
			return false
		}
		target := jsonscan.Member(alias, "package")
		fieldsRead := jsonIsString(jsonscan.Member(alias, "alias")) &&
			jsonIsString(jsonscan.Member(alias, "alias_normalized"))
		switch {
		case target == nil || phpArray(target):
			result = aliasRefused
			return false
		case jsonscan.Null(target) || fieldsRead && jsonIsString(target):
		case jsonIsString(target):
			name, _ := jsonString(target)
			if targets == nil {
				targets = map[string]struct{}{}
			}
			targets[name] = struct{}{}
		case !fieldsRead:
			result = aliasUndecided
		case result != aliasUndecided:
			result = aliasUnmodeled
		}
		return true
	})
	return result, targets
}

// namesLoaded reports whether an entry of packages or packages-dev has a `name` that is one of
// targets once lowercased, as Locker keys each loaded package by Package::getName, the name
// ArrayLoader lowercases with strtolower, which lowercases ASCII letters only. An entry whose
// `name` is not a string is one parseLock refuses.
func namesLoaded(targets map[string]struct{}, lists ...[]byte) bool {
	found := false
	if len(targets) == 0 {
		return false
	}
	for _, list := range lists {
		if found || jsonscan.Null(list) || list[0] != '[' {
			continue
		}
		jsonscan.Elements(list, func(element []byte) bool {
			if name, ok := jsonString(jsonscan.Member(element, "name")); ok {
				_, found = targets[asciiLower(name)]
			}
			return !found
		})
	}
	return found
}

// asciiLower lowercases the ASCII letters of text and leaves every other byte as it is.
func asciiLower(text string) string {
	lower := []byte(text)
	for index, char := range lower {
		if char >= 'A' && char <= 'Z' {
			lower[index] = char + 'a' - 'A'
		}
	}
	return string(lower)
}

// parseInstalled reads an install record as FilesystemRepository::initialize does at 2.11.4:
// Composer 2's object, whose `packages` is set, and Composer 1's bare list are both read, and an
// object without `packages` is read as the list of packages itself. `packages` must be an array,
// and each of its values an entry ArrayLoader::load reads. `dev-package-names`, when set, must be
// an array, as setDevPackageNames takes one, and a package it names is dev and any other prod,
// the lowercase name Package::getName returns compared exactly with each name, as
// FilesystemRepository matches them with in_array strict and array_flip, so a name written with
// an uppercase letter matches no package. Past
// maxEntriesPerFile names the rest are not read, and a package the names read do not match then
// has no dependency type and counts in DroppedValues. A record without it, such as Composer 1's,
// does not record dependency types. installed.php has the same packages and is PHP code Composer
// includes, so it is never read.
func parseInstalled(data []byte, sourceFile string) parseResult {
	if !phpJSONValid(data) {
		return parseResult{Malformed: true}
	}
	top := data[jsonscan.Space(data, 0):]
	if !phpArray(top) {
		return parseResult{Malformed: true}
	}
	packages := top
	var devNames map[string]struct{}
	// devNamesCut is set when dev-package-names has more names than are read, so a package it
	// does not match may be a dev one past the limit.
	devNamesCut := false
	if top[0] == '{' {
		if candidate := jsonscan.Member(top, "packages"); !jsonscan.Null(candidate) {
			packages = candidate
		}
		if names := jsonscan.Member(top, "dev-package-names"); !jsonscan.Null(names) {
			if !phpArray(names) {
				return parseResult{Malformed: true}
			}
			devNames = map[string]struct{}{}
			visited := 0
			phpValues(names, maxEntriesPerFile+1, func(value []byte) bool {
				if visited >= maxEntriesPerFile {
					devNamesCut = true
					return false
				}
				visited++
				if name, ok := jsonString(value); ok {
					devNames[name] = struct{}{}
				}
				return true
			})
		}
	}
	if !phpArray(packages) {
		return parseResult{Malformed: true}
	}
	var result parseResult
	malformed := false
	phpValues(packages, maxEntriesPerFile+1, func(element []byte) bool {
		if len(result.Entries)+result.Dropped >= maxEntriesPerFile {
			result.Truncated = true
			return false
		}
		entry, listed, refused := readEntry(element, true, &result)
		if refused {
			malformed = true
			return false
		}
		if listed {
			entry.SourceFile = sourceFile
			if devNames != nil {
				_, dev := devNames[strings.ToLower(entry.Name)]
				switch {
				case dev:
					entry.DependencyType = dependencyDev
				case devNamesCut:
					result.DroppedValues++
				default:
					entry.DependencyType = dependencyProd
				}
			}
			result.Entries = append(result.Entries, entry)
		}
		return true
	})
	if malformed {
		return parseResult{Malformed: true}
	}
	return result
}
