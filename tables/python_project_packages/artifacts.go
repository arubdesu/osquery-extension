package python_project_packages

import (
	"path/filepath"
	"strings"
)

// artifactKinds is what a lock file records for the files an install of a package uses, which
// tells whether an install from it runs the package's build backend, as the bits of a byte, so it
// fits the padding of the structs that carry it. wheel is one or more wheels and nothing to build,
// so an install unpacks a wheel or fails. sdist is a source archive and no wheel, so every install
// builds it. sdist,wheel is both, so an install builds the archive where no recorded wheel matches
// the platform or the installer is told not to use wheels. source_tree is a git checkout or a
// local directory, which every install builds. None is a file that does not say.
type artifactKinds uint8

const (
	artifactSdist artifactKinds = 1 << iota
	artifactWheel
	artifactSourceTree
	artifactBoth = artifactSdist | artifactWheel
)

// The values of the artifact_kinds column, and the closed set it is checked against.
const (
	artifactKindsWheel      = "wheel"
	artifactKindsSdist      = "sdist"
	artifactKindsBoth       = "sdist,wheel"
	artifactKindsSourceTree = "source_tree"
)

var allowedArtifactKinds = setOf(artifactKindsWheel, artifactKindsSdist, artifactKindsBoth,
	artifactKindsSourceTree)

// String returns the artifact_kinds value, or empty for none or a combination no format gives.
func (kinds artifactKinds) String() string {
	switch kinds {
	case artifactWheel:
		return artifactKindsWheel
	case artifactSdist:
		return artifactKindsSdist
	case artifactBoth:
		return artifactKindsBoth
	case artifactSourceTree:
		return artifactKindsSourceTree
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

// uvArtifacts returns a uv.lock package's artifact_kinds and reports whether it is decided, as uv
// 0.13.14 installs the package (`Package::to_dist` and `to_source_dist` in crates/uv-lock/src/lock/
// mod.rs). uv takes the best matching wheel from `wheels` for any source, and otherwise builds: a
// registry package from its `sdist` entry, which it needs, a url, path or git package with a
// `path` from the archive the source names, when its extension is a source archive's, whatever
// `sdist` says, and a git package without a `path`, a directory or an editable from the source
// tree. A virtual package is not installed, so it has none.
func uvArtifacts(read uvPackage, hasSdist, hasWheels bool) (artifactKinds, bool) {
	var sdist, decided bool
	switch read.sourceKind {
	case "registry":
		sdist, decided = hasSdist, true
	case "url":
		var path string
		if path, decided = uvDirectURLPath(read.sourceValue); decided {
			// Outside Windows a path is never unsure.
			_, sdist, decided = uvArchiveKind(path, false)
		}
	case "path":
		_, sdist, decided = uvArchiveKind(read.sourceValue, backslashSeparates)
	case "git":
		path, present := uvGitPath(read.sourceValue)
		if !present {
			return artifactSourceTree, true
		}
		_, sdist, decided = uvArchiveKind(path, backslashSeparates)
	case "directory", "editable":
		return artifactSourceTree, true
	case "virtual":
		return 0, true
	}
	if !decided {
		return 0, false
	}
	return artifactKindsOf(sdist, hasWheels), true
}

// poetrySkippedExtensions are the extensions Poetry's chooser passes over for a package from an
// index (`Chooser.choose_for` in src/poetry/installation/chooser.py at 2.5.3).
var poetrySkippedExtensions = map[string]struct{}{".egg": {}, ".exe": {}, ".msi": {}, ".rpm": {},
	".srpm": {}}

// poetryExtension returns a file name's extension as poetry-core's `splitext` reads it with
// `is_filename` (src/poetry/core/packages/utils/utils.py at 2.5.0): from the last dot, with a
// `.tar` before it in any case included, and none for a name with no dot or only a leading one.
func poetryExtension(name string) string {
	dot := strings.LastIndexByte(name, '.')
	if dot <= 0 {
		return ""
	}
	base, extension := name[:dot], name[dot:]
	if strings.HasSuffix(strings.ToLower(base), ".tar") {
		extension = base[len(base)-len(".tar"):] + extension
	}
	return extension
}

// poetryWheelSuffix reports whether a file name's suffix is `.whl` as Python's `PurePath.suffix`
// reads it, which Poetry's `Chef` and `Executor._download_link` use to decide whether to build
// an archive: the name ends `.whl` after at least one other character.
func poetryWheelSuffix(name string) bool {
	return strings.HasSuffix(name, ".whl") && len(name) > len(".whl")
}

// poetryFilesArtifacts returns the artifact_kinds of a poetry.lock files list and reports whether
// it is decided. Poetry installs only a file whose name is in the list when the list is not empty
// (`Chooser._choose_hash_verified_link` and `Executor._validate_archive_hash`), and builds a file
// whose suffix is not `.whl`. For an index package the chooser reads the name's extension, and
// passes over the ones in poetrySkippedExtensions, so a name whose extension and suffix disagree
// on whether it is a wheel is not decided. An element without a string `file`, or a value that is
// not a list of tables, is not decided either, as Poetry fails on it. An empty list records
// nothing, as Poetry then installs whichever file the index offers.
func poetryFilesArtifacts(value any, index bool) (artifactKinds, bool) {
	files, ok := tableList(value)
	if !ok {
		return 0, false
	}
	var sdist, wheel bool
	for _, file := range files {
		name, isText := file["file"].(string)
		if !isText {
			return 0, false
		}
		suffixWheel := poetryWheelSuffix(name)
		if index {
			extension := poetryExtension(name)
			if (extension == ".whl") != suffixWheel {
				return 0, false
			}
			if _, skipped := poetrySkippedExtensions[extension]; skipped {
				continue
			}
		}
		if suffixWheel {
			wheel = true
		} else {
			sdist = true
		}
	}
	return artifactKindsOf(sdist, wheel), true
}

// poetryFileArtifact returns the artifact_kinds of a poetry.lock `file` source, an archive on
// the disk that Poetry's `Chef.prepare` builds unless its suffix is `.whl`, and reports whether
// it is decided. Poetry appends a `subdirectory` to the path, and resolves `..` with the symbolic
// links on the disk, so a path with either, or with no last component, is not decided.
func poetryFileArtifact(path, subdirectory string) (artifactKinds, bool) {
	if subdirectory != "" || path == "" {
		return 0, false
	}
	for part := range strings.FieldsFuncSeq(path, func(char rune) bool {
		return char == '/' || char == filepath.Separator
	}) {
		if part == ".." {
			return 0, false
		}
	}
	name := filepath.Base(filepath.Clean(path))
	if name == "." || name == string(filepath.Separator) {
		return 0, false
	}
	wheel := poetryWheelSuffix(name)
	return artifactKindsOf(!wheel, wheel), true
}

// poetryArtifacts returns a poetry.lock package's artifact_kinds and reports whether a value the
// file records was withheld, as Poetry 2.5.3 installs the package (`Executor._install`): a git or
// directory source from its source tree, a file source from its path (poetryFileArtifact), and a
// url or index package from its files list (poetryFilesArtifacts). A package with no files list
// of its own takes its name's [metadata.files] list in lock-version 1.0 and 1.1, which is read
// only when one record has that name, as the list holds the files of every version of the name.
// A url package with no files list, and a source whose type is not a string, whose location is
// already withheld, give none.
func poetryArtifacts(table map[string]any, source poetryPackageSource, typed bool,
	cache *poetrySharedFiles, name string) (artifactKinds, bool) {
	if !typed {
		return 0, false
	}
	switch source.kind {
	case "git", "directory":
		return artifactSourceTree, false
	case "file":
		kinds, decided := poetryFileArtifact(source.url, source.subdirectory)
		return kinds, !decided
	}
	files, present := table["files"]
	if !present {
		shared := cache.byName[name]
		if source.kind == "url" || shared == nil || !shared.ok || cache.names[name] != 1 {
			return 0, false
		}
		if !shared.listed {
			return 0, true
		}
		files = shared.all
	}
	kinds, decided := poetryFilesArtifacts(files, source.kind != "url")
	return kinds, !decided
}
