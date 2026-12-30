package js_packages

import (
	"fmt"
	"os"
	"path"
	"path/filepath"
	"reflect"
	"slices"
	"sort"
	"strings"
	"testing"

	"github.com/osquery/osquery-go/plugin/table"

	"github.com/macadmins/osquery-extension/pkg/fsscan"
	"github.com/macadmins/osquery-extension/pkg/projectscan"
	"github.com/macadmins/osquery-extension/pkg/testutil"
)

// denoCached makes the directories of a Deno cache in a home, each with a package.json that has the
// name the directories give, unless it ends with a slash, and returns its npm folder.
func denoCached(t *testing.T, home string, dirs ...string) string {
	t.Helper()
	folder := filepath.Join(home, denoCachePath())
	for _, dir := range dirs {
		if err := os.MkdirAll(filepath.Join(folder, filepath.FromSlash(dir)), 0o700); err != nil {
			t.Fatal(err)
		}
		if !strings.HasSuffix(dir, "/") {
			name := denoCacheName(path.Base(path.Dir(path.Dir(dir))), path.Base(path.Dir(dir)))
			testutil.WriteFile(t, filepath.Join(folder, filepath.FromSlash(dir), manifestFile), `{"name": "`+name+`"}`)
		}
	}
	return folder
}

// denoScope is a scope that wants every folder and never stops.
func denoScope(home string) projectscan.HomeScope {
	return projectscan.HomeScope{Home: home, Wanted: func(string) bool { return true },
		Continue: func() bool { return true }}
}

// cachedRows splits rows into "<name>@<version> <scan_complete>" and warning codes.
func cachedRows(rows []row) (names []string, findings []projectscan.Warning) {
	for _, found := range rows {
		if found.Entry.Name != "" {
			names = append(names, fmt.Sprintf("%s@%s %v", found.Entry.Name, found.Entry.Version, found.ScanComplete))
		} else {
			findings = append(findings, found.Warning)
		}
	}
	sort.Strings(names)
	return names, findings
}

// TestDenoCachedPackagesAreInstalledRows: each version directory of Deno's npm cache is an
// installed row, for a scoped name, an encoded name and a registry whose URL has a path, with a
// copy and a download being unpacked passed over and nothing inside a version directory read.
func TestDenoCachedPackagesAreInstalledRows(t *testing.T) {
	home := filepath.Join(t.TempDir(), "alice")
	encoded := "_" + denoNameEncoding.EncodeToString([]byte("JSONStream"))
	folder := denoCached(t, home, "registry.npmjs.org/chalk/5.4.1", "registry.npmjs.org/chalk/5.4.1/vendor/2.0.0", "registry.npmjs.org/chalk/4.1.2",
		"registry.npmjs.org/@types/node/22.0.0", "registry.npmjs.org/"+encoded+"/1.3.5",
		"registry.npmjs.org/react-dom/19.1.0", "registry.npmjs.org/react-dom/19.1.0_1",
		"registry.npmjs.org/react-dom/19.2.0badc0de.tmp", "registry.npmjs.org/react-dom/.19.2.0-beta.1_0badc0de",
		"registry.npmjs.org/only-metadata/",
		"npm.example.com_8443/artifactory/api/npm/virtual/@example/tool/1.0.0-rc.1")
	rows := run(t, roster(map[string]string{"alice": home}), table.QueryContext{})
	var got []string
	for _, r := range rows {
		got = append(got, r["package_name"]+"@"+r["version"])
		if r["project_path"] != folder || r["source"] != sourceInstalled || r["source_file"] != "deno/npm" ||
			r["scan_complete"] != "1" || r["resolved_kind"] != kindRemote || r["resolved_host"] != "" ||
			r["relationship"] != "" || r["dependency_type"] != "" || r["has_install_script"] != "" ||
			r["integrity_recorded"] != "0" || r["patched"] != "0" || r["ecosystem"] != "npm" || r["lockfile_version"] != "" {
			t.Errorf("row = %v", r)
		}
	}
	sort.Strings(got)
	want := []string{"@example/tool@1.0.0-rc.1", "@types/node@22.0.0", "JSONStream@1.3.5", "chalk@4.1.2",
		"chalk@5.4.1", "react-dom@19.1.0"}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("rows = %q, want %q", got, want)
	}
}

// TestDenoCacheNames: an encoded name is decoded only when it is one Deno writes, and any other
// directory gives its own name, which is dropped and counted when npm's grammar refuses it.
func TestDenoCacheNames(t *testing.T) {
	encode := func(name string) string { return "_" + denoNameEncoding.EncodeToString([]byte(name)) }
	for _, test := range [][3]string{
		{"registry.npmjs.org", "chalk", "chalk"},
		{"@types", "node", "@types/node"},
		{"registry.npmjs.org", encode("JSONStream"), "JSONStream"},
		{"registry.npmjs.org", encode("@Example/Tool"), "@Example/Tool"},
		{"registry.npmjs.org", encode("chalk"), encode("chalk")},
		{"registry.npmjs.org", "_not base32", "_not base32"},
	} {
		if got := denoCacheName(test[0], test[1]); got != test[2] {
			t.Errorf("denoCacheName(%q, %q) = %q, want %q", test[0], test[1], got, test[2])
		}
	}
	home := filepath.Join(t.TempDir(), "alice")
	denoCached(t, home, "registry.npmjs.org/chalk/5.4.1", "registry.npmjs.org/_bad/1.0.0",
		"registry.npmjs.org/kleur/4.1.5_1")
	names, findings := cachedRows(denoCacheRows(denoScope(home)))
	if want := []projectscan.Warning{{Code: warnEntriesDropped, Count: 2}}; !reflect.DeepEqual(findings, want) ||
		!reflect.DeepEqual(names, []string{"chalk@5.4.1 false"}) {
		t.Errorf("rows %q, findings %+v, want chalk incomplete and %+v", names, findings, want)
	}
}

// TestDenoCacheFollowsTheScope: a folder a project_path constraint does not name is neither probed
// nor listed, and a stop leaves what is listed incomplete and lists nothing after it.
func TestDenoCacheFollowsTheScope(t *testing.T) {
	home := filepath.Join(t.TempDir(), "alice")
	denoCached(t, home, "registry.npmjs.org/a/1.0.0", "registry.npmjs.org/b/1.0.0")
	saved, savedList := seams, listDenoFolder
	t.Cleanup(func() { seams, listDenoFolder = saved, savedList })
	probes, lists := 0, 0
	seams.ProbeProject = func(base, rel string) error { probes++; return saved.ProbeProject(base, rel) }
	listDenoFolder = func(base, rel string, limit int) ([]string, int, int, bool, error) {
		lists++
		return savedList(base, rel, limit)
	}
	scope := denoScope(home)
	scope.Wanted = func(string) bool { return false }
	if rows := denoCacheRows(scope); len(rows) != 0 || probes != 0 || lists != 0 {
		t.Errorf("not wanted: rows %+v, %d probes, %d lists, want none", rows, probes, lists)
	}
	// One check for the folder, then two for each of the npm folder, the registry, a and its version.
	checks := 0
	scope = denoScope(home)
	scope.Continue = func() bool { checks++; return checks <= 9 }
	names, findings := cachedRows(denoCacheRows(scope))
	if !reflect.DeepEqual(names, []string{"a@1.0.0 false"}) || len(findings) != 0 || probes != 4 || lists != 3 {
		t.Errorf("stopped before b: rows %q, findings %+v, %d probes, %d lists", names, findings, probes, lists)
	}
	// A stop during a probe, which can stall on a mount, leaves the directory unlisted.
	stop := false
	lists = 0
	seams.ProbeProject = func(base, rel string) error { stop = true; return saved.ProbeProject(base, rel) }
	scope.Continue = func() bool { return !stop }
	if rows := denoCacheRows(scope); len(rows) != 0 || lists != 0 {
		t.Errorf("stopped during the probe: rows %+v, %d lists, want none", rows, lists)
	}
}

// TestDenoCacheStoredElsewhereIsNotListed: the cache folder, or a directory in it, on a network
// filesystem the home is not on is a finding and is not listed, and the rest of the cache is.
func TestDenoCacheStoredElsewhereIsNotListed(t *testing.T) {
	home := filepath.Join(t.TempDir(), "alice")
	denoCached(t, home, "registry.npmjs.org/a/1.0.0", "npm.example.com/b/1.0.0")
	saved, savedList := seams, listDenoFolder
	t.Cleanup(func() { seams, listDenoFolder = saved, savedList })
	for elsewhere, want := range map[string][]string{
		denoCachePath(): nil,
		filepath.Join(denoCachePath(), "npm.example.com"): {"a@1.0.0 false"},
	} {
		seams.ProbeProject = func(base, rel string) error {
			if rel == elsewhere {
				return fsscan.ErrNetworkFilesystem
			}
			return saved.ProbeProject(base, rel)
		}
		listDenoFolder = func(base, rel string, limit int) ([]string, int, int, bool, error) {
			if strings.HasPrefix(rel, elsewhere) {
				t.Errorf("%s was listed", rel)
			}
			return savedList(base, rel, limit)
		}
		names, findings := cachedRows(denoCacheRows(denoScope(home)))
		finding := []projectscan.Warning{{Code: warnDenoCacheElsewhere, Class: fsscan.ClassNetworkFilesystem}}
		if !reflect.DeepEqual(names, want) || !reflect.DeepEqual(findings, finding) {
			t.Errorf("%s: rows %q, findings %+v, want %q and %+v", elsewhere, names, findings, want, finding)
		}
	}
	// A folder a cloud storage provider stores is not opened at all.
	seams = saved
	seams.UnderCloudStorage = func(string) bool { return true }
	seams.ProbeProject = func(string, string) error { t.Error("a cloud folder was probed"); return nil }
	if _, findings := cachedRows(denoCacheRows(denoScope(home))); len(findings) != 1 ||
		findings[0].Class != fsscan.ClassCloudPlaceholder {
		t.Errorf("findings %+v, want one cloud placeholder", findings)
	}
}

// TestDenoCacheCaps: a cache with more entries, levels or packages than are read is reported
// with the cap it reached, and its rows are incomplete.
func TestDenoCacheCaps(t *testing.T) {
	savedList, savedManifest := listDenoFolder, denoManifestAt
	t.Cleanup(func() { listDenoFolder, denoManifestAt = savedList, savedManifest })
	denoManifestAt = func(string, string) bool { return true }
	// The registry has the given number of packages, and each the given number of versions.
	cache := func(packages, versions int) {
		names := func(prefix string, count, limit int) ([]string, int, int, bool, error) {
			var out []string
			for number := range min(count, limit) {
				out = append(out, fmt.Sprintf("%s%d", prefix, number))
			}
			return out, 0, len(out), count > limit, nil
		}
		listDenoFolder = func(_, rel string, limit int) ([]string, int, int, bool, error) {
			switch below, _ := filepath.Rel(denoCachePath(), rel); strings.Count(filepath.ToSlash(below), "/") {
			case 1:
				return names("1.0.", versions, limit)
			default:
				if below == "." {
					return []string{"registry.npmjs.org"}, 0, 1, false, nil
				}
				return names("package", packages, limit)
			}
		}
	}
	home := filepath.Join(t.TempDir(), "alice")
	for _, test := range []struct {
		packages, versions, rows int
		limit                    int64
	}{
		{10, 1000, maxEntriesPerFile, 0},
		{11, 1000, maxEntriesPerFile, maxEntriesPerFile},
		{maxDenoCacheEntries, 1, 0, maxDenoCacheEntries},
	} {
		cache(test.packages, test.versions)
		names, findings := cachedRows(denoCacheRows(denoScope(home)))
		var want []projectscan.Warning
		if test.limit > 0 {
			want = []projectscan.Warning{{Code: warnEntriesTruncated, Limit: test.limit}}
		}
		if len(names) != test.rows || !reflect.DeepEqual(findings, want) {
			t.Errorf("%d packages of %d versions: %d rows, findings %+v, want %d and %+v", test.packages,
				test.versions, len(names), findings, test.rows, want)
		}
		if test.rows > 0 && strings.HasSuffix(names[0], "true") != (test.limit == 0) {
			t.Errorf("%d packages of %d versions: first row %q", test.packages, test.versions, names[0])
		}
	}
	listDenoFolder, denoManifestAt = savedList, savedManifest
	denoCached(t, home, "npm.example.com/a/1.0.0", "npm.example.com/"+strings.Repeat("path/", maxDenoCacheDepth)+"b/1.0.0")
	names, findings := cachedRows(denoCacheRows(denoScope(home)))
	if want := []projectscan.Warning{{Code: warnEntriesTruncated, Limit: maxDenoCacheEntries}}; !reflect.DeepEqual(names, []string{"a@1.0.0 false"}) || !reflect.DeepEqual(findings, want) {
		t.Errorf("too many levels: rows %q, findings %+v, want a incomplete and %+v", names, findings, want)
	}
}

// TestDenoCacheLinksAreRefused: a package or version directory that is a symbolic link is not
// followed, and the links of one cache are one source_link_refused row.
func TestDenoCacheLinksAreRefused(t *testing.T) {
	home := filepath.Join(t.TempDir(), "alice")
	folder := denoCached(t, home, "registry.npmjs.org/a/1.0.0")
	target := t.TempDir()
	for _, link := range []string{"b", "a/2.0.0"} {
		if err := os.Symlink(target, filepath.Join(folder, "registry.npmjs.org", filepath.FromSlash(link))); err != nil {
			t.Skipf("symlinks unavailable here: %v", err)
		}
	}
	names, findings := cachedRows(denoCacheRows(denoScope(home)))
	if want := []projectscan.Warning{{Code: projectscan.WarnSourceLinkRefused}}; !reflect.DeepEqual(names, []string{"a@1.0.0 false"}) || !reflect.DeepEqual(findings, want) {
		t.Errorf("rows %q, findings %+v, want a@1.0.0 incomplete and %+v", names, findings, want)
	}
}

// TestDenoCacheNamesBelowAnAtSign: a package in a directory that starts with `@` has the name its
// package.json gives when that is the name with the scope or without it, as for a registry whose
// path ends in such a segment. One file is read for each version, and none for any other package.
// Versions whose name is not settled are counted.
func TestDenoCacheNamesBelowAnAtSign(t *testing.T) {
	savedRead := readDenoManifest
	t.Cleanup(func() { readDenoManifest = savedRead })
	reads := 0
	readDenoManifest = func(home, dir, file string, opts fsscan.ReadOpts) ([]byte, error) {
		reads++
		return savedRead(home, dir, file, opts)
	}
	mixed := "_" + denoNameEncoding.EncodeToString([]byte("JSONStream"))
	for name, test := range map[string]struct {
		dirs     []string
		manifest string
		want     []string
		dropped  int
		reads    int
	}{
		"a scoped package": {[]string{"@owner/pkg/1.0.0"}, `{"name": "@owner/pkg"}`, []string{"@owner/pkg@1.0.0 true"}, 0, 1},
		"an unscoped package of an @ path": {[]string{"@owner/chalk/1.0.0", "@owner/chalk/2.0.0", "@owner/chalk/2.0.0_1"},
			`{"name": "chalk"}`, []string{"chalk@1.0.0 true", "chalk@2.0.0 true"}, 0, 2},
		"a scoped package of an @ path":     {[]string{"@owner/@owner/pkg/1.0.0"}, `{"name": "@owner/pkg"}`, []string{"@owner/pkg@1.0.0 true"}, 0, 1},
		"an encoded name of an @ path":      {[]string{"@owner/" + mixed + "/1.0.0"}, `{"name": "JSONStream"}`, []string{"JSONStream@1.0.0 true"}, 0, 1},
		"a path that goes on after the @":   {[]string{"@owner/npm/chalk/1.0.0"}, `{"name": "other"}`, []string{"chalk@1.0.0 true"}, 0, 0},
		"no @":                              {[]string{"chalk/1.0.0"}, `{"name": "other"}`, []string{"chalk@1.0.0 true"}, 0, 0},
		"a byte order mark and a last name": {[]string{"@owner/pkg/1.0.0"}, "\ufeff" + `{"name": "x", "name": "pkg"}`, []string{"pkg@1.0.0 true"}, 0, 1},
		"another name":                      {[]string{"@owner/pkg/1.0.0", "@owner/pkg/2.0.0"}, `{"name": "@other/pkg"}`, nil, 2, 2},
		"no name":                           {[]string{"@owner/pkg/1.0.0"}, `{}`, nil, 1, 1},
		"a name that is not a string":       {[]string{"@owner/pkg/1.0.0"}, `{"name": "pkg", "name": ["pkg"]}`, nil, 1, 1},
		"not JSON":                          {[]string{"@owner/pkg/1.0.0"}, `{"name": "pkg"`, nil, 1, 1},
		"a file past the cap":               {[]string{"@owner/pkg/1.0.0"}, `{"name": "pkg"}` + strings.Repeat(" ", maxDenoManifestSize), nil, 1, 1},
	} {
		home := filepath.Join(t.TempDir(), "alice")
		for _, dir := range test.dirs {
			testutil.WriteFile(t, filepath.Join(home, denoCachePath(), "npm.pkg.github.com", filepath.FromSlash(dir), manifestFile), test.manifest)
		}
		reads = 0
		names, findings := cachedRows(denoCacheRows(denoScope(home)))
		var want []projectscan.Warning
		if test.dropped > 0 {
			want = []projectscan.Warning{{Code: warnEntriesDropped, Count: test.dropped}}
		}
		if !reflect.DeepEqual(names, test.want) || !reflect.DeepEqual(findings, want) || reads != test.reads {
			t.Errorf("%s: rows %q, findings %+v, %d reads, want %q, %+v and %d", name, names, findings, reads,
				test.want, want, test.reads)
		}
	}
	// The budget is checked before the read: two checks for each of the npm folder, the registry,
	// the scope, the package and its version, and one for the folder.
	home, checks := filepath.Join(t.TempDir(), "alice"), 0
	denoCached(t, home, "npm.example.com/@owner/pkg/1.0.0")
	scope := denoScope(home)
	scope.Continue = func() bool { checks++; return checks <= 11 }
	reads = 0
	if rows := denoCacheRows(scope); len(rows) != 0 || reads != 0 || checks != 12 {
		t.Errorf("stopped before the read: rows %+v, %d reads, %d checks, want none, none and 12", rows, reads, checks)
	}
}

// TestDenoCacheNamesEachVersion: `tool` from a registry whose path ends in `@owner` and
// `@owner/tool` from the registry above it have one directory, so each version has the name of its
// own package.json, and one that is not settled leaves the others listed.
func TestDenoCacheNamesEachVersion(t *testing.T) {
	home := filepath.Join(t.TempDir(), "alice")
	folder := filepath.Join(home, denoCachePath(), "localhost_4873", "@owner", "tool")
	for version, manifest := range map[string]string{"1.0.0": `{`, "1.1.0": `{"name": "tool"}`,
		"2.0.0": `{"name": "@owner/tool"}`, "3.0.0": `{"name": "tool"}`} {
		testutil.WriteFile(t, filepath.Join(folder, version, manifestFile), manifest)
	}
	want := []string{"@owner/tool@2.0.0 false", "tool@1.1.0 false", "tool@3.0.0 false"}
	names, findings := cachedRows(denoCacheRows(denoScope(home)))
	slices.Sort(names)
	if !reflect.DeepEqual(names, want) ||
		!reflect.DeepEqual(findings, []projectscan.Warning{{Code: warnEntriesDropped, Count: 1}}) {
		t.Errorf("rows %q, findings %+v, want %q and one dropped", names, findings, want)
	}
}

// TestDenoCacheOfARegistryAtAnAddress: Deno names no directory after an IP address, only after its
// port, so a registry at one without a port has its packages in the npm folder itself
// (root_url_to_safe_local_dirname in libs/cache_dir/npm.rs at v2.9.10).
func TestDenoCacheOfARegistryAtAnAddress(t *testing.T) {
	home := filepath.Join(t.TempDir(), "alice")
	denoCached(t, home, "chalk/5.0.0", "@owner/pkg/1.0.0", "4873/chalk/5.1.0")
	want := []string{"@owner/pkg@1.0.0 true", "chalk@5.0.0 true", "chalk@5.1.0 true"}
	names, findings := cachedRows(denoCacheRows(denoScope(home)))
	slices.Sort(names)
	if !reflect.DeepEqual(names, want) || len(findings) != 0 {
		t.Errorf("rows %q, findings %+v, want %q", names, findings, want)
	}
}

// TestDenoCacheReadsAHardLinkedManifest: Deno links a version's files into each copy of it, and into
// a project's node_modules on Linux and Windows, so the package.json read for a name can have more
// than one link. A symbolic link is refused still.
func TestDenoCacheReadsAHardLinkedManifest(t *testing.T) {
	home := filepath.Join(t.TempDir(), "alice")
	folder := denoCached(t, home, "registry.npmjs.org/@owner/pkg/1.0.0", "registry.npmjs.org/@owner/pkg/2.0.0",
		"registry.npmjs.org/@owner/pkg/1.0.0_1/")
	version := filepath.Join(folder, "registry.npmjs.org", "@owner", "pkg", "1.0.0", manifestFile)
	if err := os.Link(version, filepath.Join(filepath.Dir(version)+"_1", manifestFile)); err != nil {
		t.Skipf("hard links unavailable here: %v", err)
	}
	want := []string{"@owner/pkg@1.0.0 true", "@owner/pkg@2.0.0 true"}
	if names, findings := cachedRows(denoCacheRows(denoScope(home))); !reflect.DeepEqual(names, want) || len(findings) != 0 {
		t.Errorf("rows %q, findings %+v, want %q", names, findings, want)
	}
	outside := filepath.Join(t.TempDir(), manifestFile)
	testutil.WriteFile(t, outside, `{"name": "@owner/pkg"}`)
	if err := os.Remove(version); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, version); err != nil {
		t.Skipf("symlinks unavailable here: %v", err)
	}
	if names, _ := cachedRows(denoCacheRows(denoScope(home))); slices.Contains(names, "@owner/pkg@1.0.0 false") {
		t.Errorf("rows %q, want none for a version with a linked package.json", names)
	}
}

// TestDenoCacheVersionShapedNames: a directory named as a version, a copy or a download being
// unpacked is one only when it has a package.json. Without one it is a segment of a registry's path
// or a package, and what is below it is listed. A name that can be either is counted.
func TestDenoCacheVersionShapedNames(t *testing.T) {
	for name, test := range map[string]struct {
		dirs, want []string
		dropped    int
	}{
		"a registry path with a version": {dirs: []string{"npm.example.com/npm/1.0.0/is-number/7.0.0"},
			want: []string{"is-number@7.0.0 true"}},
		"packages named as versions, copies and downloads": {dirs: []string{"npm.example.com/1.0.0/2.0.0",
			"npm.example.com/1.0.0_1/3.0.0", "npm.example.com/tool.12345678.tmp/4.0.0", "npm.example.com/@types/1.2.3/5.0.0"},
			want: []string{"1.0.0@2.0.0 true", "1.0.0_1@3.0.0 true", "@types/1.2.3@5.0.0 true", "tool.12345678.tmp@4.0.0 true"}},
		"a package and a registry path named as copies beside a version": {dirs: []string{"npm.example.com/1.0.0",
			"npm.example.com/1.0.0_1/3.0.0", "npm.example.com/1.0.0_2/b/4.0.0"},
			want: []string{"1.0.0_1@3.0.0 true", "b@4.0.0 true", "npm.example.com@1.0.0 true"}},
		"a copy with no package.json": {dirs: []string{"npm.example.com/a/1.0.0", "npm.example.com/a/1.0.0_1/"},
			want: []string{"a@1.0.0 false"}, dropped: 1},
		"a prerelease being unpacked": {dirs: []string{"npm.example.com/a/1.0.0", "npm.example.com/a/1.0.0-rc.badc0de1.tmp",
			"npm.example.com/a/1.0.0+build.badc0de1.tmp"}, want: []string{"a@1.0.0 false"}, dropped: 2},
		"a download with no package.json yet": {dirs: []string{"npm.example.com/a/1.0.0", "npm.example.com/a/1.1.badc0de1.tmp/"},
			want: []string{"a@1.0.0 false"}, dropped: 1},
		"a hidden download": {dirs: []string{"npm.example.com/a/1.0.0", "npm.example.com/a/.1.1.0_badc0de1"},
			want: []string{"a@1.0.0 true"}},
		"a hidden prerelease download": {dirs: []string{"npm.example.com/a/1.0.0", "npm.example.com/a/.1.1.0-rc.1_badc0de1",
			"npm.example.com/a/.1.1.0+build.1_badc0de1"}, want: []string{"a@1.0.0 true"}},
		"a hidden download with no package.json yet": {dirs: []string{"npm.example.com/a/1.0.0", "npm.example.com/a/.1.1.0_badc0de1/"},
			want: []string{"a@1.0.0 false"}, dropped: 1},
		"registry paths named as downloads": {dirs: []string{"npm.example.com/a/1.0.0", "npm.example.com/.1.0.0_12345678/b/1.0.0",
			"npm.example.com/1.0.badc0de1.tmp/c/1.0.0"}, want: []string{"a@1.0.0 false"}, dropped: 2},
		"a version with no package.json": {dirs: []string{"npm.example.com/a/1.0.0", "npm.example.com/a/1.1.0/lib/"},
			want: []string{"a@1.0.0 false"}, dropped: 1},
	} {
		home := filepath.Join(t.TempDir(), "alice")
		denoCached(t, home, test.dirs...)
		names, findings := cachedRows(denoCacheRows(denoScope(home)))
		var want []projectscan.Warning
		if test.dropped > 0 {
			want = []projectscan.Warning{{Code: warnEntriesDropped, Count: test.dropped}}
		}
		if !reflect.DeepEqual(names, test.want) || !reflect.DeepEqual(findings, want) {
			t.Errorf("%s: rows %q, findings %+v, want %q and %+v", name, names, findings, test.want, want)
		}
	}
	// A directory named package.json is a package, not a manifest.
	home := filepath.Join(t.TempDir(), "alice")
	denoCached(t, home, "npm.example.com/1.0.0/package.json/2.0.0")
	if names, _ := cachedRows(denoCacheRows(denoScope(home))); !reflect.DeepEqual(names, []string{"package.json@2.0.0 true"}) {
		t.Errorf("rows %q, want package.json@2.0.0", names)
	}
}

// TestDenoCacheFolderThatIsAFile: a regular file at the npm folder's path, or at one above it, is
// no cache, so it gives no row, as a missing folder does.
func TestDenoCacheFolderThatIsAFile(t *testing.T) {
	for _, file := range []string{denoCachePath(), filepath.Dir(denoCachePath())} {
		home := filepath.Join(t.TempDir(), "alice")
		testutil.WriteFile(t, filepath.Join(home, file), "x")
		if rows := denoCacheRows(denoScope(home)); len(rows) != 0 {
			t.Errorf("%s is a file: %+v, want no row", file, rows)
		}
	}
}

// TestDenoCacheCountsEveryEntry: files and links use up the entries one cache is read for, as
// directories do, so a cache of many files is not read past the cap.
func TestDenoCacheCountsEveryEntry(t *testing.T) {
	home := filepath.Join(t.TempDir(), "alice")
	folder := denoCached(t, home, "npm.example.com/a/1.0.0", "npm.example.com/b/1.0.0")
	for number := range 5 {
		testutil.WriteFile(t, filepath.Join(folder, "npm.example.com", "a", fmt.Sprintf("file%d", number)), "")
	}
	// The registry, a and b, and a's version and five files are nine entries, and b's version one.
	for room, want := range map[int][]string{10: {"a@1.0.0", "b@1.0.0"}, 9: {"a@1.0.0"}, 2: nil} {
		cache := &denoCache{scope: denoScope(home), gathered: newCollector(""), room: room}
		cache.list(denoCachePath(), "", 0)
		var names []string
		for _, entry := range cache.gathered.finish().Entries {
			names = append(names, entry.Name+"@"+entry.Version)
		}
		if !reflect.DeepEqual(names, want) || cache.full != (room < 10) || cache.room < 0 {
			t.Errorf("room for %d entries: %q, full %v, %d left, want %q", room, names, cache.full, cache.room, want)
		}
	}
	names, links, entries, truncated, err := listDenoFolder(home, filepath.Join(denoCachePath(), "npm.example.com", "a"), 3)
	if len(names) > 1 || links != 0 || entries != 3 || !truncated || err != nil {
		t.Errorf("a folder of six entries read for three: %q, %d links, %d entries, truncated %v, %v",
			names, links, entries, truncated, err)
	}
}

// TestADenoCacheFolderIsNotAProject: Deno's cache folder that a client records, or a project_path
// constraint names, gives its deno/npm rows alone, though it has a lockfile at its root.
func TestADenoCacheFolderIsNotAProject(t *testing.T) {
	home := filepath.Join(t.TempDir(), "alice")
	folder := filepath.Join(home, denoCachePath())
	testutil.WriteFile(t, filepath.Join(folder, "registry.npmjs.org", "chalk", "5.3.0", "package.json"), `{}`)
	testutil.WriteFile(t, filepath.Join(folder, packageLockFile), minimalLock("lodash", "4.17.21"))
	claudeList(t, home, folder)
	for name, constraint := range map[string]table.QueryContext{"recorded": {}, "named": onPath(folder)} {
		packages := map[string]bool{}
		for _, r := range run(t, roster(map[string]string{"alice": home}), constraint) {
			if r["source_file"] != denoCacheFolder {
				t.Errorf("%s: row %v, want deno/npm rows alone", name, r)
			}
			packages[r["package_name"]] = true
		}
		if !packages["chalk"] {
			t.Errorf("%s: packages %v, want chalk", name, packages)
		}
	}
}
