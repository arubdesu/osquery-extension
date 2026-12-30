package rust_packages

import (
	"bytes"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"github.com/macadmins/osquery-extension/pkg/fsscan"
	"github.com/macadmins/osquery-extension/pkg/projectscan"
)

// Where Cargo 0.101.0 extracts a registry package it builds: `$CARGO_HOME/registry/src/<dir>/
// <name>-<version>`, where dir is the registry's host, `-`, and the short hash of its SourceId
// (`short_name` in src/sources/registry/mod.rs, `short_hash` in src/util/hex.rs), and the
// directory holds the package's normalized Cargo.toml, the one Cargo builds from, and a
// `.cargo-ok` file with `{"v":1}` once the extraction is complete (`unpack_package`). The lock
// file records crates.io as cratesIOSource whichever protocol Cargo fetches it with, so its
// packages are in the sparse registry's directory by default (`registries.crates-io.protocol`
// is sparse from Rust 1.70) and in the git registry's when that setting is git. A lock file
// records the sparse source only when a project names it, and then only the first directory
// applies. The table reads `.cargo` in the home, as it does for the install record, so a
// CARGO_HOME elsewhere is not read.
const (
	cratesIOSource       = "registry+https://github.com/rust-lang/crates.io-index"
	cratesIOSparseSource = "sparse+https://index.crates.io/"
	registrySrcDir       = "registry/src"
	cargoOKFile          = ".cargo-ok"
	cargoOKContent       = `{"v":1}`
	buildScriptFile      = "build.rs"
)

// maxPackageManifests caps the package manifests read for one project at the packages one lock
// file lists, so every listed package can be looked up, and the time budget is the bound in
// practice. A variable so a test can lower it.
var maxPackageManifests = maxEntriesPerFile

// cratesIOSourceDirs are the directories under registrySrcDir of crates.io fetched with the
// sparse protocol and with the git protocol: `index.crates.io` and `github.com` with the short
// hash of each SourceId, which TestCratesIOSourceDirectories computes with a port of
// rustc-stable-hash 0.1.2, checked against Cargo 0.101.0's `test_stable_hash` values.
var cratesIOSourceDirs = []string{"index.crates.io-1949cf8c6b5b557f", "github.com-25cdd57fae9f0462"}

// olderCratesIOSourceDirs are the same two directories as Cargo 1.84 and earlier name them, with
// the short hash Cargo computed before 1.85 moved to rustc-stable-hash: std's SipHasher over the
// SourceKind discriminant as eight bytes and then the URL, which TestCratesIOSourceDirectories
// computes too. A toolchain pinned to one of those versions extracts and builds there. The table
// does not read those copies, so a package found only there is withheld and counted.
var olderCratesIOSourceDirs = []string{"index.crates.io-6f17d22bba15001f", "github.com-1ecc6299db9ec823"}

// sourceDirs returns the directories under registrySrcDir a package of a lock file source may be
// extracted in, in the order they are tried, and the directories older Cargo versions extract it
// in, or none for a source this table does not place.
func sourceDirs(sourceText string) (dirs, older []string) {
	switch sourceText {
	case cratesIOSource:
		return cratesIOSourceDirs, olderCratesIOSourceDirs
	case cratesIOSparseSource:
		return cratesIOSourceDirs[:1], olderCratesIOSourceDirs[:1]
	}
	return nil, nil
}

// buildVerdict is what a package manifest says of code that runs at build: buildUnknown when it
// does not establish it, and buildWithheld when it is read and its build settings are outside the
// forms this table decides, or two extracted copies disagree, which leaves the row incomplete and
// counted.
type buildVerdict int

const (
	buildUnknown buildVerdict = iota
	buildNone
	buildRuns
	buildWithheld
)

// readBuildManifests sets RunsAtBuild on each lock file entry of a crates.io package whose
// extracted source is in the home's .cargo: it reads `.cargo-ok`, then Cargo.toml, then checks
// for build.rs when the manifest leaves the build script to it, each read through
// fsscan.ReadProjectFile, which refuses a link at any component, after scope.Continue, which
// is also checked before each probe of an extraction directory and each open of `.cargo-ok` for
// its identity. At most
// maxPackageManifests packages are read, in the entries' order. Each entry past the cap, left
// unread once the budget stops the reads, whose verdict is buildWithheld, or that is or may be one
// package with a record of another source (sourceUndecided), is marked
// buildWithheld and counted in one finding, which has the cap only when an entry was past it. A
// .cargo the storage checks refuse is not read, and every entry it would have been read for is
// buildWithheld, as is an extraction directory they refuse. A .cargo that is absent is not read
// and marks nothing, as it holds no extraction.
func readBuildManifests(scope projectscan.ProjectScope, lock *parseResult) {
	probed, readable, absent, halted, pastCap := false, false, false, false, false
	read, withheld := 0, 0
	withhold := func(entry *lockEntry) {
		entry.buildWithheld = true
		withheld++
	}
	for index := range lock.Entries {
		entry := &lock.Entries[index]
		if entry.Installed || entry.record < 0 || entry.record >= len(lock.records) {
			continue
		}
		dirs, older := sourceDirs(entry.buildSource)
		if len(dirs) == 0 || !validName(entry.Name) || !validVersion(entry.Version) {
			continue
		}
		if halted || read >= maxPackageManifests {
			pastCap = pastCap || !halted
			withhold(entry)
			continue
		}
		if !probed {
			probed = true
			if !scope.Continue() {
				halted = true
				withhold(entry)
				continue
			}
			readable, absent = cargoHomeReadable(scope)
		}
		if absent {
			return
		}
		if !readable {
			halted = true
			withhold(entry)
			continue
		}
		// Cargo extracts records that are one package into one directory, as short_name (through
		// `impl Hash for SourceId`) and SourceConfigMap::load both use the source's kind and
		// canonical URL. The value is withheld anyway: Cargo writes one record for each package,
		// so only an edited file has several, and a record that was not read may be another.
		if entry.sourceUndecided {
			withhold(entry)
			continue
		}
		read++
		verdict, stopped := packageBuildVerdict(scope, dirs, older, entry.Name, entry.Version)
		if stopped || verdict == buildWithheld {
			halted = halted || stopped
			withhold(entry)
			continue
		}
		entry.BuildKnown, entry.RunsAtBuild = verdict != buildUnknown, verdict == buildRuns
	}
	if withheld > 0 {
		warning := projectscan.Warning{Code: warnBuildManifestsUnread, Count: withheld}
		if pastCap {
			warning.Limit = int64(maxPackageManifests)
		}
		lock.manifestFindings = append(lock.manifestFindings, warning)
	}
}

// cargoHomeReadable reports whether the storage checks pass the home's .cargo, as installedRows
// probes it: not in a cloud storage provider's folder, and on the home's own kind of storage. It
// reports absent, and not readable, when there is no .cargo directory, as installedRows finds one
// absent.
func cargoHomeReadable(scope projectscan.ProjectScope) (readable, absent bool) {
	if seams.UnderCloudStorage(cargoHomeDir) {
		return false, false
	}
	probe := seams.ProbeProject(scope.Home, cargoHomeDir)
	switch storage := fsscan.ClassifyError(probe); {
	case storage == fsscan.ClassAbsent || fsscan.IsNotDirectory(probe):
		return false, true
	case storage == fsscan.ClassNone:
		return true, false
	case storage == fsscan.ClassNetworkFilesystem, storage == fsscan.ClassUserspaceFilesystem:
		return storage == scope.Storage, false
	}
	return false, false
}

// packageBuildVerdict reads one package's extracted source in each of dirs that has a
// `.cargo-ok`, and reports what their manifests say, and whether the budget stopped the reads.
// Which copy Cargo builds depends on the protocol it uses for crates.io, which this table does
// not read, so copies that give different verdicts are buildWithheld, and so is a package with a
// copy that is buildWithheld or establishes nothing, whatever the other copy says. Only a package
// with no copy is buildUnknown. Each copy's `.cargo-ok` is checked once its own files are read.
// Every lookup but the last, of a copy read or of one found absent, is checked again after the
// budget check when a verdict would be given, so the verdicts compared, and the absences they
// rely on, were on disk together: a copy whose `.cargo-ok` is no longer the same file, or one
// found absent that has since appeared, makes the package buildWithheld. When an earlier absence
// is checked again, the last copy's `.cargo-ok` is checked once more after it, after another
// budget check, and a change there makes the package buildWithheld too. A package with no copy
// in dirs is buildWithheld when any of older, the directories older Cargo versions extract in, has
// a directory for it or one whose storage is not established, after a budget check before each
// probe, as a toolchain pinned to one of those versions builds from a copy this table does not
// read.
func packageBuildVerdict(scope projectscan.ProjectScope, dirs, older []string, name, version string) (buildVerdict, bool) {
	result := buildUnknown
	// lookup is one copy as it was found: its `.cargo-ok` identity, or nil when it was absent.
	type lookup struct {
		base   string
		marker os.FileInfo
	}
	lookups := make([]lookup, 0, len(dirs))
	for _, dir := range dirs {
		verdict, marker, present, stopped := extractedBuildVerdict(scope, dir, name, version)
		switch {
		case stopped:
			return buildUnknown, true
		case !present:
			lookups = append(lookups, lookup{base: extractionBase(dir, name, version)})
			continue
		case verdict == buildUnknown, verdict == buildWithheld, result != buildUnknown && verdict != result:
			return buildWithheld, false
		}
		result = verdict
		lookups = append(lookups, lookup{base: extractionBase(dir, name, version), marker: marker})
	}
	if result == buildUnknown {
		for _, dir := range older {
			if !scope.Continue() {
				return buildUnknown, true
			}
			if absent, _ := extractionStorage(scope, extractionBase(dir, name, version)); !absent {
				return buildWithheld, false
			}
		}
		return result, false
	}
	absenceRechecked := false
	for _, earlier := range lookups[:len(lookups)-1] {
		if !scope.Continue() {
			return buildUnknown, true
		}
		if earlier.marker != nil {
			if !markerUnchanged(scope.Home, earlier.base, earlier.marker) {
				return buildWithheld, false
			}
			continue
		}
		switch absent, stopped := copyStillAbsent(scope, earlier.base); {
		case stopped:
			return buildUnknown, true
		case !absent:
			return buildWithheld, false
		}
		absenceRechecked = true
	}
	// An earlier absence checked again is the last observation, so the last copy's `.cargo-ok`,
	// checked before it, is checked once more: a copy that appeared and went again while the last
	// one was read leaves no moment its verdict and that absence held together otherwise.
	if last := lookups[len(lookups)-1]; absenceRechecked && last.marker != nil {
		if !scope.Continue() {
			return buildUnknown, true
		}
		if !markerUnchanged(scope.Home, last.base, last.marker) {
			return buildWithheld, false
		}
	}
	return result, false
}

// copyStillAbsent reports whether an extraction found absent still has no `.cargo-ok`, as
// extractedBuildVerdict finds one absent: no directory, or a directory on the home's own kind of
// storage with no `.cargo-ok`. A directory on other storage is not opened and is not absent. The
// budget is checked again between the directory probe and the open of `.cargo-ok`, as
// extractedBuildVerdict checks it, and stopped reports that it ran out there.
func copyStillAbsent(scope projectscan.ProjectScope, base string) (absent, stopped bool) {
	switch absent, readable := extractionStorage(scope, base); {
	case absent:
		return true, false
	case !readable:
		return false, false
	}
	if !scope.Continue() {
		return false, true
	}
	_, err := markerIdentity(scope.Home, base)
	return fsscan.ClassifyError(err) == fsscan.ClassAbsent, false
}

// extractionStorage probes an extraction directory, relative to the home, before any file in it is
// opened. It reports absent when there is no directory, and readable only when the probe succeeds
// or finds the network or userspace filesystem the home is on. Any other result, a cloud
// placeholder, other storage, or a probe that fails without establishing the storage, such as an
// I/O error or a denial, is neither, so the copy is not opened and establishes nothing.
func extractionStorage(scope projectscan.ProjectScope, base string) (absent, readable bool) {
	switch storage := fsscan.ClassifyError(seams.ProbeProject(scope.Home, base)); storage {
	case fsscan.ClassAbsent:
		return true, false
	case fsscan.ClassNone:
		return false, true
	case fsscan.ClassNetworkFilesystem, fsscan.ClassUserspaceFilesystem:
		return false, storage == scope.Storage
	}
	return false, false
}

// extractionBase is the directory, relative to the home, Cargo extracts a package of the registry
// source directory dir in.
func extractionBase(dir, name, version string) string {
	return filepath.Join(cargoHomeDir, filepath.FromSlash(registrySrcDir), dir, name+"-"+version)
}

// extractedBuildVerdict reads one package's extracted source in dir, reporting false in present
// when it has no directory or no `.cargo-ok`, and the identity its `.cargo-ok` had before its
// bytes were read. A directory on a network or userspace filesystem the home is not on is not
// read and establishes nothing. A `.cargo-ok` with other content, which Cargo extracts again, or
// a file that cannot be read, establishes nothing. So does an extraction whose `.cargo-ok` is not
// the same file after the last read as before its bytes were read, by its identity, size and
// modification time: Cargo removes a package's directory before it extracts it again and writes a new
// `.cargo-ok` with `create_new` only after the files (`unpack_package`), so the files read may be
// from an extraction Cargo had not completed, even when the new `.cargo-ok` has the same bytes.
func extractedBuildVerdict(scope projectscan.ProjectScope, dir, name, version string) (verdict buildVerdict, marker os.FileInfo, present, stopped bool) {
	base := extractionBase(dir, name, version)
	if !scope.Continue() {
		return buildUnknown, nil, false, true
	}
	// The directory is probed before any file in it is opened, as a mount inside .cargo is not
	// one the probe of .cargo sees: on a network or userspace filesystem the home is not on, the
	// copy is not read and establishes nothing.
	switch absent, readable := extractionStorage(scope, base); {
	case absent:
		return buildUnknown, nil, false, false
	case !readable:
		return buildUnknown, nil, true, false
	}
	if !scope.Continue() {
		return buildUnknown, nil, true, true
	}
	// The identity is taken before the bytes are read, so a `.cargo-ok` replaced after the read
	// differs from it at the last check rather than becoming the one compared.
	marker, err := markerIdentity(scope.Home, base)
	switch {
	case fsscan.ClassifyError(err) == fsscan.ClassAbsent:
		return buildUnknown, nil, false, false
	case err != nil:
		return buildUnknown, nil, true, false
	}
	if !scope.Continue() {
		return buildUnknown, nil, true, true
	}
	ok, err := fsscan.ReadProjectFile(scope.Home, base, cargoOKFile,
		seams.ReadOpts(int64(len(cargoOKContent)), scope.Owner))
	if err != nil || string(ok) != cargoOKContent || !marker.Mode().IsRegular() ||
		marker.Size() != int64(len(cargoOKContent)) {
		return buildUnknown, nil, true, false
	}
	verdict, stopped = extractionVerdict(scope, base, name, version)
	if stopped || verdict == buildUnknown || verdict == buildWithheld {
		return buildUnknown, nil, true, stopped
	}
	if !scope.Continue() {
		return buildUnknown, nil, true, true
	}
	if !markerUnchanged(scope.Home, base, marker) {
		return buildUnknown, nil, true, false
	}
	return verdict, marker, true, false
}

// markerUnchanged reports whether the `.cargo-ok` in base is still the file marker describes, by
// its identity, size and modification time.
func markerUnchanged(home, base string, marker os.FileInfo) bool {
	after, err := markerIdentity(home, base)
	return err == nil && os.SameFile(marker, after) && marker.Size() == after.Size() &&
		marker.ModTime().Equal(after.ModTime())
}

// markerIdentity opens the `.cargo-ok` in base, with links refused at every component as the
// reads refuse them, and returns what its descriptor reports, reading none of its bytes.
func markerIdentity(home, base string) (os.FileInfo, error) {
	file, err := fsscan.OpenBeneath(home, filepath.Join(base, cargoOKFile))
	if err != nil {
		return nil, err
	}
	defer func() { _ = file.Close() }()
	return file.Stat()
}

// extractionVerdict reads the Cargo.toml of an extracted package in base, and the build script
// file when the manifest leaves the verdict to it, and reports what they say, and whether the
// budget stopped the reads.
func extractionVerdict(scope projectscan.ProjectScope, base, name, version string) (verdict buildVerdict, stopped bool) {
	if !scope.Continue() {
		return buildUnknown, true
	}
	data, err := fsscan.ReadProjectFile(scope.Home, base, cargoManifestFile,
		seams.ReadOpts(maxLockfileSize, scope.Owner))
	if err != nil {
		return buildUnknown, false
	}
	manifest := manifestBuildVerdict(data, name, version)
	if manifest.script == "" {
		return manifest.verdict, false
	}
	// A script in a subdirectory may be on a mount inside the extraction, which the probe of the
	// extraction does not see, so its directory is probed with the same rules before the script is
	// opened. A directory that is not there leaves the script absent, as the read below finds it.
	if dir := filepath.Dir(filepath.FromSlash(manifest.script)); dir != "." {
		if !scope.Continue() {
			return buildUnknown, true
		}
		if absent, readable := extractionStorage(scope, filepath.Join(base, dir)); !absent && !readable {
			return buildWithheld, false
		}
	}
	if !scope.Continue() {
		return buildUnknown, true
	}
	// Cargo takes the build script's file when it is a file (normalize_build, `is_file`, which
	// follows a link, for build.rs, and the compiler's read for a path). Reading none of it, the
	// size cap refuses any file with content, so a regular file is one either way.
	_, err = fsscan.ReadProjectFile(scope.Home, base, filepath.FromSlash(manifest.script),
		seams.ReadOpts(0, scope.Owner))
	switch fsscan.ClassifyError(err) {
	case fsscan.ClassNone, fsscan.ClassTooLarge:
		return buildRuns, false
	case fsscan.ClassAbsent, fsscan.ClassNotRegular:
		if manifest.scriptRequired {
			return buildWithheld, false
		}
		return manifest.verdict, false
	}
	return buildUnknown, false
}

// packageKeys are the keys of TomlPackage in Cargo 0.101.0 (crates/cargo-util-schemas/src/
// manifest/mod.rs) that the normalized manifest `cargo package` writes may have, other than
// `metabuild`, a build target this table does not read, `im-a-teapot`, `default-target` and
// `forced-target`, which Manifest::feature_gate refuses without a `cargo-features` entry, and
// `default-run`, which Cargo refuses when no binary target has its name. `workspace` is not
// among them, as prepare_toml_for_publish removes it. libKeys are TomlTarget's, without the old
// spellings `crate_type` and `proc_macro`.
var (
	packageKeys = keySet("edition", "rust-version", "name", "version", "authors", "build",
		"links", "exclude", "include", "publish", "autolib", "autobins",
		"autoexamples", "autotests", "autobenches", "description", "homepage", "documentation",
		"readme", "keywords", "categories", "license", "license-file", "repository", "resolver",
		"metadata")
	libKeys = keySet("name", "crate-type", "path", "filename", "test", "doctest", "bench", "doc",
		"doc-scrape-examples", "proc-macro", "harness", "required-features", "edition")
	// packageForms are the values this table takes for packageKeys other than name and version,
	// which must be the directory's, build, which buildScriptVerdict reads, and metadata, which
	// may be any value: the types the writer emits, with no `{ workspace = true }`, which it
	// replaces with the value, and for `edition`, `rust-version` and `resolver` the values Cargo
	// takes (stable editions, RustVersion, ResolveBehavior::from_manifest). libForms are the same
	// for libKeys other than name, crate-type, path and proc-macro, which procMacroVerdict reads.
	packageForms = map[string]func(any) bool{
		"edition": isEdition, "rust-version": isRustVersion, "authors": isStrings,
		"links": isText, "exclude": isStrings, "include": isStrings, "publish": isStringsOrBool,
		"autolib": isBool, "autobins": isBool, "autoexamples": isBool,
		"autotests": isBool, "autobenches": isBool, "description": isText, "homepage": isText,
		"documentation": isText, "readme": isTextOrBool, "keywords": isStrings,
		"categories": isStrings, "license": isText, "license-file": isText, "repository": isText,
		"resolver": func(value any) bool { return value == "1" || value == "2" || value == "3" },
	}
	libForms = map[string]func(any) bool{
		"filename": isText, "test": isBool, "doctest": isBool, "bench": isBool, "doc": isBool,
		"doc-scrape-examples": isBool, "harness": isBool, "required-features": isStrings,
		"edition": isEdition,
	}
	// libCrateTypes are the crate types CrateType::from reads as themselves that a library which
	// is not a proc-macro takes. `procmacro`, which it reads as proc-macro, `bin`, and any other
	// value are withheld.
	libCrateTypes = keySet("lib", "rlib", "dylib", "cdylib", "staticlib")
	// buildPathSegment is one component of a build script path this table decides: no `.` or
	// `..`, which Path::file_stem reads otherwise, and no separator or drive of another platform.
	buildPathSegment = regexp.MustCompile(`^[A-Za-z0-9_.-]+$`)
)

func keySet(keys ...string) map[string]bool {
	set := make(map[string]bool, len(keys))
	for _, key := range keys {
		set[key] = true
	}
	return set
}

func isText(value any) bool       { return isString(value) }
func isBool(value any) bool       { _, ok := value.(bool); return ok }
func isStrings(value any) bool    { _, ok := stringList(value); return ok }
func isTextOrBool(value any) bool { return isString(value) || isBool(value) }
func isStringsOrBool(value any) bool {
	return isStrings(value) || isBool(value)
}
func isEdition(value any) bool {
	return value == "2015" || value == "2018" || value == "2021" || value == "2024"
}
func isRustVersion(value any) bool {
	text, ok := value.(string)
	return ok && rustVersionRe.MatchString(text)
}

// formsHold reports whether every key of table that forms names has a value it takes.
func formsHold(table map[string]any, forms map[string]func(any) bool) bool {
	for key, value := range table {
		if form, checked := forms[key]; checked && !form(value) {
			return false
		}
	}
	return true
}

// onlyKeys reports whether every key of table is in allowed.
func onlyKeys(table map[string]any, allowed map[string]bool) bool {
	for key := range table {
		if !allowed[key] {
			return false
		}
	}
	return true
}

// manifestBuild is what a package's extracted Cargo.toml says of code that runs at build. When
// script is set, the verdict depends on that file, relative to the manifest's directory: buildRuns
// when it is a file, and otherwise buildWithheld when scriptRequired is set, as Cargo then has a
// build script it cannot compile or refuses the manifest, and verdict when it is not.
type manifestBuild struct {
	verdict        buildVerdict
	script         string
	scriptRequired bool
}

// manifestBuildVerdict reads a package's normalized Cargo.toml for a build script and a
// proc-macro library, the two kinds of code Cargo runs while it builds a package that depends on
// this one. A verdict is given only for a manifest in the form `cargo package` writes for
// crates.io that publishedForm checks: the generated preamble, only the tables the writer emits,
// each of the type it emits, and a `[package]` that names a crates.io package name and the
// version the directory does, with only packageKeys of the values packageForms takes and a
// `rust-version` editionAllows takes. Any other manifest is buildWithheld, whatever its build
// settings say. Within the form, buildScriptVerdict and procMacroVerdict read the build settings.
// Cargo refuses `package.links` without a build script, so with `links` a manifest is
// buildWithheld when `package.build` is false, and its build script file must exist when
// `package.build` is absent.
func manifestBuildVerdict(data []byte, name, version string) manifestBuild {
	withheld := manifestBuild{verdict: buildWithheld}
	if !bytes.HasPrefix(data, []byte(generatedPreamble)) || !cratesIONameRe.MatchString(name) {
		return withheld
	}
	document, _, ok := decodeTOML(data)
	if !ok {
		return withheld
	}
	pkg, isTable := document["package"].(map[string]any)
	if !isTable || pkg["name"] != name || pkg["version"] != version {
		return withheld
	}
	edition, _ := pkg["edition"].(string)
	rustVersion, _ := pkg["rust-version"].(string)
	if !onlyKeys(pkg, packageKeys) || !formsHold(pkg, packageForms) || !editionAllows(edition, rustVersion) ||
		!publishedForm(document) {
		return withheld
	}
	_, links := pkg["links"]
	script, build := buildScriptVerdict(pkg)
	library := procMacroVerdict(document)
	switch {
	case build == buildWithheld || library == buildWithheld, links && build == buildNone:
		return withheld
	case script != "" && build == buildRuns:
		// An explicit path: Cargo compiles that file, which must exist.
		return manifestBuild{verdict: buildWithheld, script: script, scriptRequired: true}
	case script != "" && (links || library != buildRuns):
		// No `package.build`: build.rs decides, and with `links` it must be a file.
		return manifestBuild{verdict: library, script: script, scriptRequired: links}
	case script != "":
		return manifestBuild{verdict: buildRuns}
	}
	return manifestBuild{verdict: max(build, library)}
}

// buildScriptVerdict reads `package.build` in the forms the writer emits, as normalize_build and
// validate_build_name read them: false is no build script, and one relative path of segments
// buildPathSegment matches, none `.` or `..`, which always has a file stem, is one, whose file
// must then exist. An absent key leaves it to build.rs beside the manifest. script is the file
// that decides, empty for false. Any other value, `true`, which prepare_toml_for_publish writes as
// the path, and a list, which Cargo reads only with the `multiple-build-scripts` feature,
// included, is buildWithheld.
func buildScriptVerdict(pkg map[string]any) (script string, verdict buildVerdict) {
	value, present := pkg["build"]
	if !present {
		return buildScriptFile, buildUnknown
	}
	switch typed := value.(type) {
	case bool:
		if !typed {
			return "", buildNone
		}
	case string:
		if validBuildPath(typed) {
			return typed, buildRuns
		}
	}
	return "", buildWithheld
}

// validBuildPath reports whether path is a relative path of segments buildPathSegment matches,
// none of them `.` or `..`.
func validBuildPath(path string) bool {
	segments := strings.Split(path, "/")
	for _, segment := range segments {
		if segment == "." || segment == ".." || !buildPathSegment.MatchString(segment) {
			return false
		}
	}
	return true
}

// procMacroVerdict reads `[lib]` as TomlTarget::proc_macro, to_lib_target and configure do: no
// library, or a table with neither `proc-macro` nor `crate-type`, is not a proc-macro, and
// `proc-macro = true`, or a `crate-type` of only `proc-macro` with no `proc-macro` key, is one.
// `proc-macro = false` or no `proc-macro`, beside a `crate-type` of distinct libCrateTypes without
// both `dylib` and `cdylib`, which Cargo refuses together, is not one. The library must be a table
// of libKeys whose `name`, if any, libNameRe matches, as Cargo refuses an empty name or one with
// `-`, and whose `path`, if any, is a string. Any other form is buildWithheld.
func procMacroVerdict(document map[string]any) buildVerdict {
	value, present := document["lib"]
	if !present {
		return buildNone
	}
	lib, isTable := value.(map[string]any)
	if !isTable || !onlyKeys(lib, libKeys) || !formsHold(lib, libForms) {
		return buildWithheld
	}
	if libName, set := lib["name"]; set {
		if text, isString := libName.(string); !isString || !libNameRe.MatchString(text) {
			return buildWithheld
		}
	}
	if path, set := lib["path"]; set {
		if _, isString := path.(string); !isString {
			return buildWithheld
		}
	}
	procMacro, isBool := lib["proc-macro"].(bool)
	_, procMacroSet := lib["proc-macro"]
	if procMacroSet && !isBool {
		return buildWithheld
	}
	kinds, hasKinds := lib["crate-type"]
	if !hasKinds {
		if procMacro {
			return buildRuns
		}
		return buildNone
	}
	types, isList := stringList(kinds)
	switch {
	case !isList || len(types) == 0:
		return buildWithheld
	case len(types) == 1 && types[0] == "proc-macro":
		if procMacroSet {
			return buildWithheld
		}
		return buildRuns
	case procMacro || (slices.Contains(types, "dylib") && slices.Contains(types, "cdylib")):
		return buildWithheld
	}
	seen := map[string]bool{}
	for _, kind := range types {
		if !libCrateTypes[kind] || seen[kind] {
			return buildWithheld
		}
		seen[kind] = true
	}
	return buildNone
}
