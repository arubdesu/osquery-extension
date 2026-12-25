package js_packages

import (
	"encoding/base32"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strings"

	"github.com/macadmins/osquery-extension/pkg/fsscan"
	"github.com/macadmins/osquery-extension/pkg/projectscan"
)

// Deno keeps one copy of each npm package it downloads in the account's cache, in
// `<cache>/deno/npm/<registry>/<name>/<version>`, and runs a project's packages from it unless the
// project has a node_modules directory (package_folder_for_id in libs/cache_dir/npm.rs at v2.9.10,
// whose deno_cache_dir crate is 0.54.0). It unpacks a package in a sibling directory and moves it
// into place, so a version directory is a finished download (write_extracted_tarball in
// libs/npm_cache/tarball_extract.rs), and it takes any version directory that is there as one
// (create_setup_future in tarball.rs). Deno 1.28.0 unpacked in the version directory itself, with a
// `.deno_sync_lock` file in it until it finished (cli/npm/cache.rs), so a download it did not finish
// is listed too.
//
// `<cache>/deno` is `$DENO_DIR`, or `deno` under `$XDG_CACHE_HOME` or the operating system's cache
// folder (resolve_deno_dir in libs/cache_dir/deno_dir.rs). An environment variable is the
// account's own and is not visible here, so only the default folder is read.

// denoCacheFolder is the source_file of a row from Deno's cache: the folder of npm packages, whose
// directory names are the record.
const denoCacheFolder = "deno/npm"

// maxDenoCacheFolders bounds the directories the listing of one cache finds, and so the listings
// it makes, as maxRecordsPerFile bounds a lockfile's records.
const maxDenoCacheFolders = maxRecordsPerFile

// maxDenoCacheDepth is how many levels below the cache's npm folder are listed: the registry's
// host, each segment of its path, the package's scope and its name. A private registry's path has
// up to about five segments, as in `/artifactory/api/npm/npm-virtual/`.
const maxDenoCacheDepth = 12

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
	// denoPartialRe is the end of the name of a directory a package is unpacked in, before it is
	// moved into place (get_atomic_path in deno_path_util 0.6.4).
	denoPartialRe = regexp.MustCompile(`\.[0-9a-f]{8}\.tmp$`)
)

// homeRows lists the rows read once per home: Corepack's downloads, then Deno's cache.
func homeRows(scope projectscan.HomeScope) []row {
	return append(corepackRows(scope), denoCacheRows(scope)...)
}

// denoCacheRows lists one installed row per npm package version in Deno's default cache folder,
// with that folder as project_path and denoCacheFolder as source_file. No file is read: the name
// and the version are the names of the directories. The checks, the budget and the findings are
// those of corepackRows: the folder and every directory below it that is listed is probed first,
// one stored elsewhere is a finding and is not listed, the budget is checked before each probe and
// listing, and a stop, a cap or a finding leaves every row incomplete. A folder a project_path
// constraint does not name is not read.
func denoCacheRows(scope projectscan.HomeScope) []row {
	folder := denoCachePath()
	path := filepath.Join(scope.Home, folder)
	if !scope.Wanted(path) || !scope.Continue() {
		return nil
	}
	cache := &denoCache{scope: scope, gathered: newCollector(""), room: maxDenoCacheFolders}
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
		findings = append(findings, projectscan.Warning{Code: warnEntriesTruncated, Limit: maxDenoCacheFolders})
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
	// room is how many more directories the listing may find, full is set when it found more, and
	// stopped when the budget ended it.
	room          int
	full, stopped bool
	// dropped counts the directories of a version that are not listed.
	dropped int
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
// gives no row.
func (cache *denoCache) list(dir, name string, depth int) {
	if cache.stopped = cache.stopped || !cache.scope.Continue(); cache.stopped {
		return
	}
	if finding := corepackProbe(seams.ProbeProject(cache.scope.Home, dir), cache.scope.Storage); finding != nil {
		if finding.Code == warnCorepackElsewhere {
			finding.Code = warnDenoCacheElsewhere
		}
		cache.find(*finding)
		return
	}
	// The probe can stall on a mount, so the budget is checked again before the listing.
	if cache.stopped = !cache.scope.Continue(); cache.stopped {
		return
	}
	children, links, truncated, err := listSubdirNames(cache.scope.Home, dir, cache.room)
	if err != nil {
		cache.find(corepackFailure(err))
		return
	}
	if links > 0 {
		cache.find(projectscan.Warning{Code: projectscan.WarnSourceLinkRefused})
	}
	cache.full = cache.full || truncated
	cache.room -= len(children)
	versions := make(map[string]bool)
	var copies, below []string
	for _, child := range children {
		copied := denoCopyRe.FindStringSubmatch(child)
		switch {
		case denoPartialRe.MatchString(child):
		case denoVersionRe.MatchString(child):
			versions[child] = true
			cache.gathered.add(candidate{name: name, version: child, kind: kindRemote})
		case copied != nil && denoVersionRe.MatchString(copied[1]):
			copies = append(copies, copied[1])
		default:
			below = append(below, child)
		}
	}
	// A copy is made from the version's own directory, which is beside it, so a copy alone is
	// counted.
	for _, version := range copies {
		if !versions[version] {
			cache.dropped++
		}
	}
	for _, child := range below {
		if cache.stopped || cache.gathered.result.Truncated {
			return
		}
		if depth+1 >= maxDenoCacheDepth || cache.room <= 0 {
			cache.full = true
			return
		}
		cache.list(filepath.Join(dir, child), denoCacheName(filepath.Base(dir), child), depth+1)
	}
}

// denoCacheName returns the name of the package a directory is the folder of, if it is one: the
// scope and the directory for one in a scope's directory, the name a directory starting with an
// underscore encodes, as Deno encodes a name with an upper-case letter so it is unique on a
// filesystem that folds case, and otherwise the directory's own name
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
