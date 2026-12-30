package python_project_packages

import (
	"net/url"
	"regexp"
	"strings"

	"github.com/macadmins/osquery-extension/pkg/tomlscan"
	"github.com/macadmins/osquery-extension/pkg/valuecheck"
)

// artifactKinds is what a lock file records for the files an install of a registry package uses,
// which tells whether an install from it runs the package's build backend, as the bits of a byte,
// so it fits the padding of the structs that carry it. wheel is one or more wheels and nothing to
// build, so an install unpacks a wheel or fails. sdist is a source archive and no wheel, so every
// install builds it. sdist,wheel is both, so an install builds the archive where no recorded wheel
// matches the platform or the installer is told not to use wheels. None is a file that does not
// say, and every package that is not from a registry.
type artifactKinds uint8

const (
	artifactSdist artifactKinds = 1 << iota
	artifactWheel
	artifactBoth = artifactSdist | artifactWheel
)

// The values of the artifact_kinds column, and the closed set it is checked against.
const (
	artifactKindsWheel = "wheel"
	artifactKindsSdist = "sdist"
	artifactKindsBoth  = "sdist,wheel"
)

var allowedArtifactKinds = setOf(artifactKindsWheel, artifactKindsSdist, artifactKindsBoth)

// String returns the artifact_kinds value, or empty for none.
func (kinds artifactKinds) String() string {
	switch kinds {
	case artifactWheel:
		return artifactKindsWheel
	case artifactSdist:
		return artifactKindsSdist
	case artifactBoth:
		return artifactKindsBoth
	}
	return ""
}

// artifactKindsOf returns the kinds of a package whose recorded files include a source archive, a
// wheel, both or neither.
func artifactKindsOf(sdist, wheel bool) artifactKinds {
	var kinds artifactKinds
	if sdist {
		kinds |= artifactSdist
	}
	if wheel {
		kinds |= artifactWheel
	}
	return kinds
}

// uvArchiveKind returns whether a path's last component, as Rust's `Path::file_name` reads it,
// names a wheel or a source archive by the extension `DistExtension::from_path` reads (crates/
// uv-distribution-filename/src/extension.rs), and reports whether that is decided. A name with no
// extension uv reads is neither, and uv builds nothing from it. A Windows path whose prefix this
// table does not port is not decided.
func uvArchiveKind(path string, backslashSeparates bool) (wheel, sdist, decided bool) {
	archive, unsure := uvDistExtension(path, backslashSeparates)
	if unsure {
		return false, false, false
	}
	if !archive {
		return false, false, true
	}
	name, _, _ := rustFileName(path, backslashSeparates)
	// uvDistExtension accepted the name, so it has a stem and its last extension decides.
	wheel = strings.HasSuffix(name, ".whl")
	return wheel, !wheel, true
}

// uvPlainFileNameRe is a file name this table reads the same way on every system: ASCII letters,
// digits, `.`, `_`, `+` and `-`, starting with a letter, digit or `_`, so with no separator, drive
// prefix, `.` or `..` component, or byte a percent-decoding or the system's path rules may change.
// A `!` is read only where an epoch has one, between two digits after a `-` and more digits, such
// as `demo-4!10.0.tar.gz`: uv takes the name after the last `/` as it is and reads only its
// extension (`SourceDistExtension::from_path` in `Package::to_source_dist`).
var uvPlainFileNameRe = regexp.MustCompile(
	`^[A-Za-z0-9_][A-Za-z0-9._+-]*(?:-[0-9]+![0-9][A-Za-z0-9._+-]*)?$`)

// uvFileURL reports whether a registry file's `url` is in the one simple form this table reads
// as a file uv 0.13.14 fetches: `http://` or `https://` in lowercase, then a host
// valuecheck.ValidHost accepts with pythonHost with no user information, and no `:` or `@`
// anywhere after the host. uv reads any string as the `url` and parses it only when it fetches
// the file (`UrlString::to_url` in crates/uv-distribution-types/src/file.rs), which fails on a
// relative or malformed URL (`ToUrlError::InvalidAbsolute`) and on a `:` followed later by `@` in
// the path or fragment, which `SafeUrl` reads as an ambiguous credential
// (crates/uv-redacted/src/lib.rs). Every other form is not decided, even one uv fetches, rather
// than modeled.
func uvFileURL(location string) bool {
	rest, found := strings.CutPrefix(location, "https://")
	if !found {
		rest, found = strings.CutPrefix(location, "http://")
	}
	if !found {
		return false
	}
	host := strings.IndexAny(rest, "/?#")
	if host < 0 {
		host = len(rest)
	}
	if strings.ContainsAny(rest[host:], ":@") {
		return false
	}
	parsed, err := url.Parse(location)
	return err == nil && parsed.Opaque == "" && parsed.User == nil &&
		valuecheck.ValidHost(parsed.Host, pythonHost)
}

// uvRegistryForm reads a registry source for its artifact kinds, as uv 0.13.14 reads it
// (`RegistrySourceWire`, with `split_scheme` and `Scheme::parse` in crates/uv-pep508/src/
// verbatim_url.rs), and reports whether this table decides it. A value that starts with `http://`
// or `https://` in lowercase is a URL index, decided only when uvFileURL accepts it, as uv stores
// the value unparsed and parses it with `UrlString::to_url` when it reads a wheel or the sdist
// (`Wheel::to_registry_wheel`, `Package::to_source_dist`), failing on a value such as `https://[`
// or `https://pypi.org/a:b@c` (`InvalidUrl`). A value with no scheme `split_scheme` finds, and no
// control character or space at either end, which uv trims before it looks, is an index on the
// disk, unless uvDiskFilePath does not decide it, as uv converts the index's folder with
// `VerbatimUrl::from_absolute_path(root.join(path))` as it does a wheel or sdist path. Every
// other value is not decided: another scheme `Scheme::parse` knows, such as `file` or
// `git+https`, which uv reads as a URL index this table does not model, and a scheme it does not
// know, such as `HTTPS` or a Windows drive letter, which uv reads as a path.
func uvRegistryForm(value string) (urlIndex, decided bool) {
	if strings.HasPrefix(value, "http://") || strings.HasPrefix(value, "https://") {
		return true, uvFileURL(value)
	}
	if value == "" || value[0] <= ' ' || value[len(value)-1] <= ' ' || !uvDiskFilePath(value) {
		return false, false
	}
	letters := "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ"
	scheme, _, found := strings.Cut(value, ":")
	hasScheme := found && scheme != "" && strings.ContainsRune(letters, rune(scheme[0])) &&
		strings.Trim(scheme, letters+"0123456789+-.") == ""
	return false, !hasScheme
}

// uvExtractedSdist reports whether uv 0.13.14 extracts a source archive with a plain name, which
// uvArchiveKind reads as a source archive. `uv_extract::stream::archive` (crates/uv-extract/src/
// stream.rs) extracts `.zip`, `.tar`, `.tgz`, `.tar.gz` and `.tar.zst`, with the `tar` before `gz`
// or `zst` in any case, and fails on every other source archive extension uv reads
// (`UnsupportedCompression`).
func uvExtractedSdist(name string) bool {
	dot := strings.LastIndexByte(name, '.')
	switch name[dot+1:] {
	case "zip", "tar", "tgz":
		return true
	case "gz", "zst":
		return strings.HasSuffix(strings.ToLower(name[:max(dot, 0)]), ".tar")
	}
	return false
}

// uvRegistrySdistName returns the file name uv 0.13.14 reads from a registry package's `sdist`
// entry (`Package::to_source_dist`, `SourceDist::filename` and `RemoteSource for UrlString` in
// crates/uv-distribution-types/src/lib.rs), and reports whether this table decides it. A `url`
// with no `?`, `#` or `%`, which uvFileURL accepts, names the part after its last `/`. An index on
// the disk also takes a `path` uvDiskFilePath decides when there is no `url`, and names it as Rust's
// `Path::file_name` does (rustFileName), so `dist/x-1.0.tar.gz/.` names `x-1.0.tar.gz`. A
// URL index with no `url` fails (`MissingUrl`), as does a disk index with neither (`MissingPath`),
// and so does a name uvPlainFileNameRe does not match, which this table does not decide.
func uvRegistrySdistName(sdist map[string]any, urlIndex bool) (string, bool) {
	if location, isURL := sdist["url"].(string); isURL {
		if strings.ContainsAny(location, "?#%") || !strings.Contains(location, "/") ||
			!uvFileURL(location) {
			return "", false
		}
		name := location[strings.LastIndexByte(location, '/')+1:]
		return name, uvPlainFileNameRe.MatchString(name)
	}
	location, isPath := sdist["path"].(string)
	if urlIndex || !isPath || !uvDiskFilePath(location) {
		return "", false
	}
	name, named, unsure := rustFileName(location, backslashSeparates)
	return name, named && !unsure && uvPlainFileNameRe.MatchString(name)
}

// uvDiskFilePath reports whether this table decides a disk index's wheel or sdist `path`, which
// uv joins to the index's folder and makes a file URL of (`SafeUrl::from_file_path`): one with no
// NUL byte and, on Windows, no `:` and no two leading separators. Rust's join replaces the folder
// with a path that has a drive prefix, and a drive-relative path such as `C:demo-1.0.tar.gz` is
// not absolute, so uv fails to make it a URL (`PathToUrl`). A prefix this table does not port
// (uvWindowsPrefix) is not decided, rather than modeled.
func uvDiskFilePath(path string) bool {
	return !strings.ContainsRune(path, 0) && (!backslashSeparates || !uvWindowsPrefix(path))
}

// uvRegistryArtifacts returns a uv.lock registry package's artifact_kinds and reports whether it
// is decided, as uv 0.13.14 installs it (`Package::to_dist`, `Wheel::to_registry_wheel` and
// `Package::to_source_dist` in crates/uv-lock/src/lock/mod.rs). uv takes the best matching wheel,
// after reading every wheel's location, which from a URL index is its `url` and from an index on
// the disk its `url` or `path`, and fails on a wheel without one or with a malformed `url`.
// Otherwise it builds the `sdist` entry, whose file name must have a source archive's extension uv
// extracts (uvExtractedSdist). A wheel without the location its index needs or with a `url`
// uvFileURL does not accept, and an `sdist` entry whose file name this table does not decide as a source archive uv extracts, leave
// the kinds not decided, as does a registry source uvRegistryForm does not decide. uv refuses
// the file over a wheel whose name is not a wheel's, so each listed wheel is one. A package with
// neither has no kinds, whatever its registry source, as uv fails on it before it reads the source
// (`NeitherSourceDistNorWheel`).
func uvRegistryArtifacts(index string, sdist map[string]any, wheels []map[string]any) (
	artifactKinds, bool) {
	if sdist == nil && len(wheels) == 0 {
		return 0, true
	}
	urlIndex, decided := uvRegistryForm(index)
	if !decided {
		return 0, false
	}
	for _, wheel := range wheels {
		location, hasURL := wheel["url"].(string)
		path, hasPath := wheel["path"].(string)
		if (hasURL && !uvFileURL(location)) ||
			(!hasURL && (urlIndex || !hasPath || !uvDiskFilePath(path))) {
			return 0, false
		}
	}
	if sdist != nil {
		name, decided := uvRegistrySdistName(sdist, urlIndex)
		if !decided {
			return 0, false
		}
		// A plain name has no separator or prefix, so the system's path rules do not matter.
		if _, isSdist, _ := uvArchiveKind(name, false); !isSdist || !uvExtractedSdist(name) {
			return 0, false
		}
	}
	return artifactKindsOf(sdist != nil, len(wheels) > 0), true
}

// uvArtifacts returns a uv.lock package's artifact_kinds and reports whether it is decided, as uv
// 0.13.14 installs the package (`Package::to_dist` and `to_source_dist` in crates/uv-lock/src/
// lock/mod.rs). Only a registry package has kinds, read by uvRegistryArtifacts. A git, url, path,
// directory, editable or virtual package has none, which is not a withheld value.
func uvArtifacts(read uvPackage, sdist map[string]any, wheels []map[string]any) (artifactKinds,
	bool) {
	if read.sourceKind == "registry" {
		return uvRegistryArtifacts(read.sourceValue, sdist, wheels)
	}
	return 0, true
}

// poetryWheelFileRe and poetrySdistFileRe are the file names Poetry 2.5.3's index readers take a
// package's name and version from (`wheel_file_re` and `sdist_file_re` in src/poetry/utils/
// patterns.py, used by `LinkSource._link_package_name_and_version` in src/poetry/repositories/
// link_sources/base.py), with the name and version as the first two submatches, and a wheel's
// build tag as the third. Go's leftmost-first submatches are the ones Python's backtracking
// matcher chooses.
var (
	poetryWheelFileRe = regexp.MustCompile(`^(.+?)-(\d[^-]*)(?:-(\d[^-]*))?-[^-]+-[^-]+-[^-]+\.whl$`)
	poetrySdistFileRe = regexp.MustCompile(
		`^(.+?)-(\d[^-]*?)(?:\.sdist)?\.(zip|tar\.gz|tar\.bz2)$`)
)

// poetryIndexFile reports whether Poetry 2.5.3 installs a file of an index package's `files` list
// as a wheel or builds it as a source archive, when this table decides it. The name is printable
// ASCII with no `/` or `\`, which poetry-core's `Link.filename` refuses, and has the name and
// version of the package, as the index readers file a link under the name and version its file
// name gives (`links_for_version`). A wheel matches poetryWheelFileRe, which `Wheel` in
// src/poetry/utils/wheel.py also reads. A source archive matches poetrySdistFileRe with the
// extension `.tar.gz`, `.tar.bz2` or `.zip`, which the index readers offer
// (`LinkSource.SUPPORTED_FORMATS`) and `ArtifactCache._get_cached_archives` (src/poetry/utils/
// cache.py) finds again after the download, so `Executor._download_link` builds it. The index
// readers also offer `.tar`, `.tar.xz` and `.tar.Z`, which the cache does not find, and Poetry
// fails on them. The extension is also the one poetry-core's `splitext(name, is_filename=True)`
// reads (poetryExtension), as the index readers skip a file whose extension that gives is not
// offered and `Link.is_wheel` reads it too. normalized is the package's name as pep503Name gives
// it, computed once for the whole list.
func poetryIndexFile(file, normalized, version string) (wheel, sdist bool) {
	for index := 0; index < len(file); index++ {
		if file[index] <= ' ' || file[index] > '~' || file[index] == '/' || file[index] == '\\' {
			return false, false
		}
	}
	same := func(parts []string) bool {
		return parts != nil && pep503Name(parts[1]) == normalized && parts[2] == version
	}
	extension := poetryExtension(file)
	if extension == ".whl" {
		parts := poetryWheelFileRe.FindStringSubmatch(file)
		return same(parts) && poetryBuildTagReadable(parts[3]), false
	}
	switch extension {
	case ".tar.gz", ".tar.bz2", ".zip":
		return false, same(poetrySdistFileRe.FindStringSubmatch(file))
	}
	return false, false
}

// poetryBuildTagReadable reports whether Python reads a wheel build tag's leading digits as a
// number: `Chooser._sort_key` (src/poetry/installation/chooser.py) converts them with `int()`,
// which refuses more digits than Python's limit (maxPythonIntDigits), so Poetry may fail on such
// a wheel before it chooses one.
func poetryBuildTagReadable(tag string) bool {
	digits := 0
	for digits < len(tag) && tag[digits] >= '0' && tag[digits] <= '9' {
		digits++
	}
	return digits <= maxPythonIntDigits
}

// poetryExtension returns a file name's extension as poetry-core 2.5.0's `splitext(name,
// is_filename=True)` reads it (src/poetry/core/packages/utils/utils.py): from the last `.`, with a
// `.tar` before it, in any case, taken in too, so `x-1.0-py3-none-any.tar.whl` has `.tar.whl`.
func poetryExtension(file string) string {
	dot := strings.LastIndexByte(file, '.')
	if dot <= 0 {
		return ""
	}
	if strings.HasSuffix(strings.ToLower(file[:dot]), ".tar") {
		return file[dot-4:]
	}
	return file[dot:]
}

// poetryLockedHash reports whether Poetry 2.5.3 reads a files list element's `hash` and can match
// it on any index: a sha256 digest in lowercase hexadecimal. Poetry reads `f["hash"]` of every
// element (`Chooser._is_link_hash_allowed_for_package`) and compares the locked hashes of a file
// with the link's advertised hash of an algorithm both have, or else with the sha256 it computes
// (`Chooser._choose_hash_verified_link`), so it fails on an element without one. PyPI's links
// advertise sha256 only (`PyPiRepository.find_links_for_package`), so a hash of another
// algorithm matches only on an index that advertises it, which the lock file does not say.
func poetryLockedHash(value any) bool {
	hash, isText := value.(string)
	algorithm, digest, found := strings.Cut(hash, ":")
	return isText && found && algorithm == "sha256" && validHash(hash) &&
		strings.Trim(digest, "0123456789abcdef") == ""
}

// poetryFilesArtifacts returns the artifact_kinds of an index package's poetry.lock files list
// and reports whether it is decided. Poetry's chooser installs only a file whose name is in the
// list when the list is not empty (`Chooser._choose_hash_verified_link`), and builds one whose
// suffix is not `.whl`. Each name is read by poetryIndexFile, and one it does not decide, an
// element without a string `file` or with a `hash` poetryLockedHash does not accept, or a value
// that is not a list of tables, leaves the kinds not decided. An empty list records nothing, as
// Poetry then installs whichever file the index offers.
func poetryFilesArtifacts(value any, name, version string) (artifactKinds, bool) {
	files, ok := tomlscan.TableList(value)
	if !ok {
		return 0, false
	}
	var sdist, wheel bool
	normalized := pep503Name(name)
	for _, file := range files {
		text, isText := file["file"].(string)
		if !isText || !poetryLockedHash(file["hash"]) {
			return 0, false
		}
		isWheel, isSdist := poetryIndexFile(text, normalized, version)
		if !isWheel && !isSdist {
			return 0, false
		}
		wheel, sdist = wheel || isWheel, sdist || isSdist
	}
	return artifactKindsOf(sdist, wheel), true
}

// poetryArtifacts returns a poetry.lock package's artifact_kinds and reports whether a value the
// file records was withheld, as Poetry 2.5.3 installs the package (`Executor._install`). Only a
// package from an index, with no source type or the type `legacy`, has kinds, read from its files
// list (poetryFilesArtifacts). A package with no files list of its own takes its name's
// [metadata.files] list in lock-version 1.0 and 1.1, which is read only when one record has that
// name, as the list holds the files of every version of the name. A `legacy` source without a
// `reference` that is a string other than empty is withheld, as Poetry's chooser looks up the
// source by that name (`assert package.source_reference is not None` and `name.lower()` in
// `Chooser._get_repository` and `RepositoryPool._get_prioritized_repository`) and fails without
// one. A git, directory, file or url source has none, which is not a withheld value. Any other
// type is withheld. A source whose type is not a string, whose location is already withheld,
// gives none. A package whose name or version the table cannot report is dropped, so its files
// are not read, whatever their number.
func poetryArtifacts(table map[string]any, source poetryPackageSource, typed bool,
	cache *poetrySharedFiles, name, version string) (artifactKinds, bool) {
	switch {
	case !validName(name) || !validVersion(version):
		return 0, false
	case !typed:
		return 0, false
	case source.kind == "git" || source.kind == "directory" || source.kind == "file" ||
		source.kind == "url":
		return 0, false
	case source.kind == "legacy":
		// poetrySource reads `resolved_reference` over `reference`, so the table is read here.
		fields, _ := table["source"].(map[string]any)
		if reference, isText := fields["reference"].(string); !isText || reference == "" {
			return 0, true
		}
	case source.kind != "":
		return 0, true
	}
	files, present := table["files"]
	if !present {
		shared := cache.byName[name]
		if shared == nil || !shared.ok || cache.names[name] != 1 {
			return 0, false
		}
		if !shared.listed {
			return 0, true
		}
		files = shared.all
	}
	kinds, decided := poetryFilesArtifacts(files, name, version)
	return kinds, !decided
}
