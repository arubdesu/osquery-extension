package rust_packages

import (
	"path/filepath"
	"slices"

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

// sourceDirs returns the directories under registrySrcDir a package of a lock file source may be
// extracted in, in the order they are tried, or none for a source this table does not place.
func sourceDirs(sourceText string) []string {
	switch sourceText {
	case cratesIOSource:
		return cratesIOSourceDirs
	case cratesIOSparseSource:
		return cratesIOSourceDirs[:1]
	}
	return nil
}

// buildVerdict is what a package manifest says of code that runs at build: buildUnknown when it
// does not establish it.
type buildVerdict int

const (
	buildUnknown buildVerdict = iota
	buildNone
	buildRuns
)

// readBuildManifests sets RunsAtBuild on each lock file entry of a crates.io package whose
// extracted source is in the home's .cargo: it reads `.cargo-ok`, then Cargo.toml, then checks
// for build.rs when the manifest leaves the build script to it, each read through
// fsscan.ReadProjectFile, which refuses a link at any component, after scope.Continue. At most
// maxPackageManifests packages are read, in the entries' order. Each entry past the cap, or left
// unread once the budget stops the reads, is marked buildCapped and counted in one finding. A
// .cargo the storage checks refuse is not read.
func readBuildManifests(scope projectscan.ProjectScope, lock *parseResult) {
	probed, readable, halted := false, false, false
	read, capped := 0, 0
	unread := func(entry *lockEntry) {
		entry.buildCapped = true
		capped++
	}
	for index := range lock.Entries {
		entry := &lock.Entries[index]
		if entry.Installed || entry.record < 0 || entry.record >= len(lock.records) {
			continue
		}
		dirs := sourceDirs(lock.records[entry.record].sourceText)
		if len(dirs) == 0 || !validName(entry.Name) || !validVersion(entry.Version) {
			continue
		}
		if halted || read >= maxPackageManifests {
			unread(entry)
			continue
		}
		if !probed {
			probed = true
			if !scope.Continue() {
				halted = true
				unread(entry)
				continue
			}
			readable = cargoHomeReadable(scope)
		}
		if !readable {
			return
		}
		read++
		verdict, stopped := packageBuildVerdict(scope, dirs, entry.Name, entry.Version)
		if stopped {
			halted = true
			unread(entry)
			continue
		}
		entry.BuildKnown, entry.RunsAtBuild = verdict != buildUnknown, verdict == buildRuns
	}
	if capped > 0 {
		warning := projectscan.Warning{Code: warnBuildManifestsUnread, Count: capped}
		if read >= maxPackageManifests {
			warning.Limit = int64(maxPackageManifests)
		}
		lock.manifestFindings = append(lock.manifestFindings, warning)
	}
}

// cargoHomeReadable reports whether the storage checks pass the home's .cargo, as installedRows
// probes it: not in a cloud storage provider's folder, and on the home's own kind of storage.
func cargoHomeReadable(scope projectscan.ProjectScope) bool {
	if seams.UnderCloudStorage(cargoHomeDir) {
		return false
	}
	switch storage := fsscan.ClassifyError(seams.ProbeProject(scope.Home, cargoHomeDir)); storage {
	case fsscan.ClassNone, fsscan.ClassRefusedPath:
		return storage == fsscan.ClassNone
	case fsscan.ClassNetworkFilesystem, fsscan.ClassUserspaceFilesystem:
		return storage == scope.Storage
	}
	return false
}

// packageBuildVerdict reads one package's extracted source from the first of dirs that has a
// `.cargo-ok`, and reports what its manifest says, and whether the budget stopped the reads.
// A `.cargo-ok` with other content is one Cargo extracts again, so its directory establishes
// nothing.
func packageBuildVerdict(scope projectscan.ProjectScope, dirs []string, name, version string) (buildVerdict, bool) {
	opts := seams.ReadOpts(maxLockfileSize, scope.Owner)
	for _, dir := range dirs {
		base := filepath.Join(cargoHomeDir, filepath.FromSlash(registrySrcDir), dir, name+"-"+version)
		if !scope.Continue() {
			return buildUnknown, true
		}
		ok, err := fsscan.ReadProjectFile(scope.Home, base, cargoOKFile,
			seams.ReadOpts(int64(len(cargoOKContent)), scope.Owner))
		switch {
		case fsscan.ClassifyError(err) == fsscan.ClassAbsent:
			continue
		case err != nil || string(ok) != cargoOKContent:
			return buildUnknown, false
		}
		if !scope.Continue() {
			return buildUnknown, true
		}
		data, err := fsscan.ReadProjectFile(scope.Home, base, cargoManifestFile, opts)
		if err != nil {
			return buildUnknown, false
		}
		verdict, needsBuildScript := manifestBuildVerdict(data, name, version)
		if !needsBuildScript {
			return verdict, false
		}
		if !scope.Continue() {
			return buildUnknown, true
		}
		// Cargo takes build.rs beside the manifest as the build script when it is a file
		// (normalize_build, `is_file`, which follows a link). Reading none of it, the size cap
		// refuses any file with content, so a regular file is one either way.
		_, err = fsscan.ReadProjectFile(scope.Home, base, buildScriptFile,
			seams.ReadOpts(0, scope.Owner))
		switch fsscan.ClassifyError(err) {
		case fsscan.ClassNone, fsscan.ClassTooLarge:
			return buildRuns, false
		case fsscan.ClassAbsent, fsscan.ClassNotRegular:
			return buildNone, false
		}
		return buildUnknown, false
	}
	return buildUnknown, false
}

// manifestBuildVerdict reads a package's normalized Cargo.toml for a build script and a
// proc-macro library, the two kinds of code Cargo runs while it builds a package that depends on
// this one. The manifest must name the package and version its directory does. needsBuildScript
// is set when the manifest has no `package.build` and is not a proc-macro, so whether build.rs
// is a file decides.
func manifestBuildVerdict(data []byte, name, version string) (verdict buildVerdict, needsBuildScript bool) {
	document, _, ok := decodeTOML(data)
	if !ok {
		return buildUnknown, false
	}
	pkg, isTable := document["package"].(map[string]any)
	if !isTable || pkg["name"] != name || pkg["version"] != version {
		return buildUnknown, false
	}
	build, buildSet := buildScriptVerdict(pkg)
	library := procMacroVerdict(document)
	switch {
	case build == buildRuns || library == buildRuns:
		return buildRuns, false
	case !buildSet && library == buildNone:
		return buildUnknown, true
	case build == buildNone && library == buildNone:
		return buildNone, false
	}
	return buildUnknown, false
}

// buildScriptVerdict reads `package.build` as normalize_build does: false is no build script,
// true is build.rs, and a non-empty path, or a non-empty list of them, is one. It reports false
// in set when the key is absent. Any other value is unknown.
func buildScriptVerdict(pkg map[string]any) (verdict buildVerdict, set bool) {
	value, present := pkg["build"]
	if !present {
		return buildUnknown, false
	}
	switch typed := value.(type) {
	case bool:
		if typed {
			return buildRuns, true
		}
		return buildNone, true
	case string:
		if typed != "" {
			return buildRuns, true
		}
	case []any:
		scripts, isList := stringList(typed)
		if isList && len(scripts) > 0 && !slices.Contains(scripts, "") {
			return buildRuns, true
		}
	}
	return buildUnknown, true
}

// procMacroVerdict reads `[lib]` as TomlTarget::proc_macro and to_lib_target do: no library, or
// one with neither `proc-macro` nor `crate-type`, is not a proc-macro, `proc-macro = true` or a
// `crate-type` of only `proc-macro` is one. The old spellings `proc_macro` and `crate_type`, a
// `crate-type` that mixes `proc-macro` with others, which Cargo refuses, and `proc-macro = true`
// beside a `crate-type` without it are unknown.
func procMacroVerdict(document map[string]any) buildVerdict {
	value, present := document["lib"]
	if !present {
		return buildNone
	}
	lib, isTable := value.(map[string]any)
	if !isTable {
		return buildUnknown
	}
	if _, old := lib["proc_macro"]; old {
		return buildUnknown
	}
	if _, old := lib["crate_type"]; old {
		return buildUnknown
	}
	procMacro, isBool := lib["proc-macro"].(bool)
	if _, set := lib["proc-macro"]; set && !isBool {
		return buildUnknown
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
	case !isList:
		return buildUnknown
	case len(types) == 1 && types[0] == "proc-macro":
		return buildRuns
	}
	for _, kind := range types {
		if kind == "proc-macro" {
			return buildUnknown
		}
	}
	if procMacro {
		return buildUnknown
	}
	return buildNone
}
