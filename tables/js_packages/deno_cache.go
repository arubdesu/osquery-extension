package js_packages

import (
	"encoding/base32"
	"errors"
	"io"
	"io/fs"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strings"

	"github.com/macadmins/osquery-extension/pkg/devclients"
	"github.com/macadmins/osquery-extension/pkg/fsscan"
	"github.com/macadmins/osquery-extension/pkg/projectscan"
)

// Deno keeps one copy of each npm package it downloads in the account's cache, in
// `<cache>/deno/npm/<registry>/<name>/<version>`, and runs a project's packages from it unless the
// project has a node_modules directory (package_folder_for_id in libs/cache_dir/npm.rs at v2.9.10,
// whose deno_cache_dir crate is 0.54.0). It unpacks a package in a sibling directory and moves it
// into place, so a version directory is a finished download (write_extracted_tarball in
// libs/npm_cache/tarball_extract.rs), and it takes any version directory that is there as one
// (create_setup_future in tarball.rs). Deno 1.28.0 to 1.43.0 unpacked in the version directory
// itself, with a `.deno_sync_lock` file in it until they finished (with_folder_sync_lock in
// cli/npm/cache.rs at v1.28.0), so a download they did not finish is listed too when its
// package.json was unpacked.
//
// `<cache>/deno` is `$DENO_DIR`, or `deno` under `$XDG_CACHE_HOME` or the operating system's cache
// folder (resolve_deno_dir in libs/cache_dir/deno_dir.rs). An environment variable is the
// account's own and is not visible here, so only the default folder is read.

// denoCacheFolder is the source_file of a row from Deno's cache: the folder of npm packages, whose
// directory names are the record.
const denoCacheFolder = "deno/npm"

// maxDenoCacheEntries bounds the directory entries read in one cache, files and links included, and
// so the listings it makes, as maxRecordsPerFile bounds a lockfile's records.
const maxDenoCacheEntries = maxRecordsPerFile

// maxDenoCacheDepth is how many levels below the cache's npm folder are listed: the registry's
// host, each segment of its path, the package's scope and its name. A private registry's path has
// up to about five segments, as in `/artifactory/api/npm/npm-virtual/`.
const maxDenoCacheDepth = 12

// maxDenoManifestSize bounds the read of one cached package.json.
const maxDenoManifestSize = 1 << 20

// denoCachePath returns the default npm folder of Deno's cache in a home, relative to it.
func denoCachePath() string {
	switch runtime.GOOS {
	case "darwin":
		return filepath.Join("Library", "Caches", "deno", "npm")
	case "windows":
		return filepath.Join("AppData", "Local", "deno", "npm")
	}
	return filepath.Join(".cache", "deno", "npm")
}

var (
	// denoCopyRe is the name of a copy of a version, `<version>_<n>`, which Deno makes with hard
	// links for a package it resolves with several sets of peer dependencies (ensure_copy_package
	// in libs/npm_cache/lib.rs).
	denoCopyRe = regexp.MustCompile(`^(.+)_[1-9][0-9]{0,2}$`)
	// denoPartialRe is the name of a directory a package is unpacked in, before it is moved into
	// place: the version with what follows its last dot replaced by eight hexadecimal digits and
	// `.tmp` (get_atomic_path in deno_path_util 0.6.4), such as `1.0.badc0de1.tmp` for 1.0.0 and
	// `1.0.0-rc.badc0de1.tmp` for 1.0.0-rc.1.
	denoPartialRe = regexp.MustCompile(`^` + denoNumber + `\.` + denoNumber + `(?:\.` + denoNumber + `[-+][0-9A-Za-z.+-]*)?\.[0-9a-f]{8}\.tmp$`)
	// denoHiddenPartialRe is the name Deno 1.44 to 2.0 give it (get_atomic_dir_path in
	// cli/util/path.rs at v1.44.0 and v2.0.0). No package name starts with a dot, but a segment of
	// a registry's path can.
	denoHiddenPartialRe = regexp.MustCompile(`^\.` + denoNumber + `\.` + denoNumber + `\.` + denoNumber + denoQualifier + `_[0-9a-f]{8}$`)
)

// homeRows lists the rows read once per home: Corepack's downloads, then Deno's cache.
func homeRows(scope projectscan.HomeScope) []row {
	return append(corepackRows(scope), denoCacheRows(scope)...)
}

// denoCacheRows lists one installed row per npm package version in Deno's default cache folder,
// with that folder as project_path and denoCacheFolder as source_file. The name and the version are
// the names of the directories, and a version directory is opened only to see that it has a
// package.json. The one file read is the package.json of a version below a directory that starts with
// `@`, for its name (scopedName). The checks, the budget and the findings are those of corepackRows:
// the folder and every directory below it that is listed is probed first, one stored elsewhere is a
// finding and is not listed, the budget is checked before each probe, listing and read, and a stop, a cap or a finding leaves every row incomplete. A folder a
// project_path constraint does not name is not read.
func denoCacheRows(scope projectscan.HomeScope) []row {
	folder := denoCachePath()
	path := filepath.Join(scope.Home, folder)
	if !scope.Wanted(path) || !scope.Continue() {
		return nil
	}
	cache := &denoCache{scope: scope, gathered: newCollector(""), room: maxDenoCacheEntries}
	if seams.UnderCloudStorage(folder) {
		cache.findings = append(cache.findings,
			projectscan.Warning{Code: warnDenoCacheElsewhere, Class: fsscan.ClassCloudPlaceholder})
	} else {
		cache.list(folder, "", 0)
	}
	result := cache.gathered.finish()
	findings := cache.findings
	if result.Truncated {
		findings = append(findings, projectscan.Warning{Code: warnEntriesTruncated, Limit: maxEntriesPerFile})
	} else if cache.full {
		findings = append(findings, projectscan.Warning{Code: warnEntriesTruncated, Limit: maxDenoCacheEntries})
	}
	if dropped := result.Dropped + cache.dropped; dropped > 0 {
		findings = append(findings, projectscan.Warning{Code: warnEntriesDropped, Count: dropped})
	}
	var rows []row
	for _, entry := range result.Entries {
		entry.SourceFile = denoCacheFolder
		rows = append(rows, row{Entry: entry, ProjectPath: path, SourceFile: denoCacheFolder,
			ScanComplete: len(findings) == 0 && !cache.stopped})
	}
	for _, finding := range findings {
		rows = append(rows, row{ProjectPath: path, SourceFile: denoCacheFolder, Warning: finding})
	}
	return rows
}

// denoCache is one listing of a Deno cache's npm folder.
type denoCache struct {
	scope    projectscan.HomeScope
	gathered *collector
	findings []projectscan.Warning
	// room is how many more directory entries may be read, full is set when there were more, and
	// stopped when the budget ended the listing.
	room          int
	full, stopped bool
	// listed counts the versions found, and dropped the directories with the name of a version, a
	// copy or a download that give no row and are not known to be a copy or a download.
	listed, dropped int
}

// find records a finding, once for each kind, so a cache of many links keeps one.
func (cache *denoCache) find(finding projectscan.Warning) {
	if !slices.Contains(cache.findings, finding) {
		cache.findings = append(cache.findings, finding)
	}
}

// list reads the directories in dir, depth levels below the npm folder, and those below them. name
// is the package dir's place gives it, `chalk` or `@types/node`, or empty where no package is. A
// directory below a registry can be a segment of the registry's path or a package, and only the
// version directories in it tell them apart, so each is listed, and one with no version directory
// gives no row. The name of a version, a copy or a download being unpacked is only a candidate,
// as a package or a segment can have it, and unpacked decides. One that is not a directory Deno
// unpacked in is listed as any other is, or counted when it could be a download that has no
// package.json yet, and one with no package below it is counted.
func (cache *denoCache) list(dir, name string, depth int) {
	if !cache.probe(dir) {
		return
	}
	children, links, entries, truncated, err := listDenoFolder(cache.scope.Home, dir, cache.room)
	if err != nil {
		cache.find(corepackFailure(err))
		return
	}
	if links > 0 {
		cache.find(projectscan.Warning{Code: projectscan.WarnSourceLinkRefused})
	}
	cache.full = cache.full || truncated
	cache.room -= entries
	versions := make(map[string]bool)
	ambiguous := strings.HasPrefix(filepath.Base(filepath.Dir(dir)), "@")
	for _, child := range children {
		if cache.stopped || cache.gathered.result.Truncated {
			return
		}
		version, partial := child, denoPartialRe.MatchString(child) || denoHiddenPartialRe.MatchString(child)
		copied := denoCopyRe.FindStringSubmatch(child)
		if copied != nil {
			version = copied[1]
		}
		path := filepath.Join(dir, child)
		switch versioned := denoVersionRe.MatchString(version); {
		case !partial && !versioned:
			cache.below(path, denoCacheName(filepath.Base(dir), child), depth)
		default:
			unpacked, read := cache.unpacked(path)
			switch {
			case !read:
			case partial:
				// `1.0.0-rc.badc0de1.tmp` can be a version too, and a directory with no package.json
				// a package or a segment of a registry's path, so only `1.0.badc0de1.tmp` or
				// `.1.0.0_badc0de1` with one is known to be a download. So is `.1.0.0-rc.1_badc0de1`,
				// as no version starts with a dot.
				if !unpacked || versioned {
					cache.dropped++
				}
			case !unpacked:
				listed := cache.listed
				if cache.below(path, denoCacheName(filepath.Base(dir), child), depth); cache.listed == listed {
					cache.dropped++
				}
			case copied != nil:
				// A copy is made from the version's own directory, so one with no version beside it is
				// counted. The names are sorted, so a version is read before its copies.
				if !versions[version] {
					cache.dropped++
				}
			default:
				named := name
				if ambiguous {
					if cache.stopped = !cache.scope.Continue(); cache.stopped {
						return
					}
					named = cache.scopedName(path, name)
				}
				versions[version] = true
				cache.listed++
				cache.gathered.add(candidate{name: named, version: version, kind: kindRemote})
			}
		}
	}
}

// maxDenoListingReads bounds the reads of one directory. One that returns every entry is followed
// by one that finds the end, so more are needed only when entries vanish.
const maxDenoListingReads = 8

// listDenoFolder lists the directories directly in rel, which is relative to home, sorted, with the
// containment OpenBeneath gives. At most limit entries of any type are read, entries is how many
// were, and truncated reports that there are more. An entry's type is the one the directory
// listing gives. links counts the entries that are neither a directory nor a regular file, such as
// a symbolic link or a Windows junction, and not a registry.json, the one file Deno writes beside
// versions, which Windows can store as a reparse point. A folder that is gone gives nothing.
// fsscan's ListSubdirNames does not say how many files it read. Tests replace it.
var listDenoFolder = func(home, rel string, limit int) (names []string, links, entries int, truncated bool, err error) {
	dir, err := fsscan.OpenBeneath(home, rel)
	if err != nil {
		if fsscan.ClassifyError(err) == fsscan.ClassAbsent || fsscan.IsNotDirectory(err) {
			err = nil
		}
		return nil, 0, 0, false, err
	}
	defer func() { _ = dir.Close() }()
	truncated = true
	for range maxDenoListingReads {
		// One entry past the limit tells a directory cut at it from one that ends there.
		read, err := dir.ReadDir(limit + 1 - entries)
		if err != nil && !errors.Is(err, io.EOF) {
			return nil, 0, entries, false, err
		}
		for _, entry := range read {
			if entries == limit {
				slices.Sort(names)
				return names, links, entries, true, nil
			}
			entries++
			switch kind := entry.Type(); {
			case kind == fs.ModeDir:
				names = append(names, entry.Name())
			case !kind.IsRegular() && entry.Name() != "registry.json":
				links++
			}
		}
		if err != nil {
			truncated = false
			break
		}
	}
	slices.Sort(names)
	return names, links, entries, truncated, nil
}

// below lists a directory one level below depth, unless a cap is reached.
func (cache *denoCache) below(dir, name string, depth int) {
	if depth+1 >= maxDenoCacheDepth || cache.room <= 0 {
		cache.full = true
		return
	}
	cache.list(dir, name, depth+1)
}

// probe checks where a directory is stored before it is read, and reports whether it can be. The
// probe can stall on a mount, so the budget is checked before it and after it.
func (cache *denoCache) probe(dir string) bool {
	if cache.stopped = cache.stopped || !cache.scope.Continue(); cache.stopped {
		return false
	}
	probe := seams.ProbeProject(cache.scope.Home, dir)
	// A regular file where the npm folder or a directory was is no cache, as a missing one is.
	if fsscan.IsNotDirectory(probe) {
		return false
	}
	if finding := corepackProbe(probe, cache.scope.Storage); finding != nil {
		if finding.Code == warnCorepackElsewhere {
			finding.Code = warnDenoCacheElsewhere
		}
		cache.find(*finding)
		return false
	}
	cache.stopped = !cache.scope.Continue()
	return !cache.stopped
}

// unpacked reports whether dir, whose name is one Deno gives a directory it unpacks a package in,
// is one: it has a package.json, which every npm package has and Deno writes in no other
// directory of the cache. A package, or a segment of a registry's path, can have such a name too,
// and has only directories and the package's registry.json. read is false when dir was not read.
func (cache *denoCache) unpacked(dir string) (unpacked, read bool) {
	if !cache.probe(dir) {
		return false, false
	}
	return denoManifestAt(cache.scope.Home, dir), true
}

// readDenoManifest reads a cached package.json, inside the home. Tests replace it.
var readDenoManifest = fsscan.ReadProjectFile

// scopedName returns the name of the package whose version directory is versionDir and whose own
// directory is in one that starts with `@`. That one is the package's scope, or the last segment of
// a registry's path: Deno puts chalk from `https://npm.pkg.github.com/@owner/` where it puts
// @owner/chalk from `https://npm.pkg.github.com/` (get_registry_url in libs/npmrc/lib.rs, and
// root_url_to_safe_local_dirname and package_name_folder in libs/cache_dir/npm.rs, at v2.9.10). The
// `name` of the package.json tells them apart: scoped, the name with the scope, or the directory's
// own. Each version is asked, because one directory can have versions of both packages. For any other
// name, or a file that is not read, the name is empty, which no row has, so the collector counts the
// version.
//
// A file with more than one link is read, as Deno links a version's files into each copy of it
// (ensure_copy_package in libs/npm_cache/lib.rs) and, on Linux and Windows, into node_modules
// (clone_dir_recursive in libs/npm_installer/fs.rs). A link can be to any file its maker can read,
// so nothing of the file is reported: the name returned is one the directories give.
func (cache *denoCache) scopedName(versionDir, scoped string) string {
	opts := seams.ReadOpts(maxDenoManifestSize, cache.scope.Owner)
	opts.RefuseHardLinks = false
	data, err := readDenoManifest(cache.scope.Home, versionDir, manifestFile, opts)
	if err != nil {
		return ""
	}
	data = devclients.StripBOM(data)
	if _, malformed := malformedJSON(data); malformed {
		return ""
	}
	var name string
	jsonMembers(data, func(key string, value []byte) bool {
		if key == "name" && !jsonString(value, &name) {
			name = ""
		}
		return true
	})
	for _, given := range []string{scoped, denoCacheName("", filepath.Base(filepath.Dir(versionDir)))} {
		if name == given {
			return given
		}
	}
	return ""
}

// denoManifestAt reports whether dir has a package.json that is a regular file. Nothing is read
// from it, and one that is there and that a check refuses to open, such as a file a storage
// provider placed or one this process may not open, counts. Tests replace it.
var denoManifestAt = func(home, dir string) bool {
	file, err := fsscan.OpenBeneath(home, filepath.Join(dir, manifestFile))
	switch class := fsscan.ClassifyError(err); {
	case class == fsscan.ClassNone:
	case class == fsscan.ClassAbsent, class == fsscan.ClassNotRegular, class == fsscan.ClassRefusedPath,
		fsscan.IsNotDirectory(err):
		return false
	default:
		return true
	}
	defer func() { _ = file.Close() }()
	info, err := file.Stat()
	return err == nil && info.Mode().IsRegular()
}

// denoCacheName returns the name of the package a directory is the folder of, if it is one: the
// scope and the directory for one in a scope's directory, which scopedName checks, the name a
// directory starting with an underscore encodes, as Deno encodes a name with an upper-case letter so
// it is unique on a filesystem that folds case, and otherwise the directory's own name
// (package_name_folder and mixed_case_package_name_encode in libs/cache_dir/npm.rs). An encoding
// Deno does not write gives the directory's name, which is outside the npm name grammar.
func denoCacheName(parent, dir string) string {
	if strings.HasPrefix(parent, "@") {
		return parent + "/" + dir
	}
	if encoded, found := strings.CutPrefix(dir, "_"); found {
		decoded, err := denoNameEncoding.DecodeString(encoded)
		if err == nil && denoNameEncoding.EncodeToString(decoded) == encoded &&
			strings.ToLower(string(decoded)) != string(decoded) {
			return string(decoded)
		}
	}
	return dir
}

// denoNameEncoding is the base32 encoding of a package name in lower case with no padding.
var denoNameEncoding = base32.NewEncoding("abcdefghijklmnopqrstuvwxyz234567").WithPadding(base32.NoPadding)
