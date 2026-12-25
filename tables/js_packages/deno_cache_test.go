package js_packages

import (
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strings"
	"testing"

	"github.com/osquery/osquery-go/plugin/table"

	"github.com/macadmins/osquery-extension/pkg/fsscan"
	"github.com/macadmins/osquery-extension/pkg/projectscan"
)

// denoCached makes the directories of a Deno cache in a home and returns its npm folder.
func denoCached(t *testing.T, home string, dirs ...string) string {
	t.Helper()
	folder := filepath.Join(home, denoCachePath())
	for _, dir := range dirs {
		if err := os.MkdirAll(filepath.Join(folder, filepath.FromSlash(dir)), 0o700); err != nil {
			t.Fatal(err)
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
	folder := denoCached(t, home, "registry.npmjs.org/chalk/5.4.1/source", "registry.npmjs.org/chalk/4.1.2",
		"registry.npmjs.org/@types/node/22.0.0", "registry.npmjs.org/"+encoded+"/1.3.5",
		"registry.npmjs.org/react-dom/19.1.0", "registry.npmjs.org/react-dom/19.1.0_1",
		"registry.npmjs.org/react-dom/19.2.0-beta.0badc0de.tmp", "registry.npmjs.org/only-metadata",
		"npm.example.com_8443/artifactory/api/npm/virtual/@example/tool/1.0.0-rc.1")
	rows := run(t, roster(map[string]string{"alice": home}), table.QueryContext{})
	var got []string
	for _, r := range rows {
		got = append(got, r["package_name"]+"@"+r["version"])
		if r["project_path"] != folder || r["source"] != sourceInstalled || r["source_file"] != "deno/npm" ||
			r["scan_complete"] != "1" || r["resolved_kind"] != kindRemote || r["resolved_host"] != "" ||
			r["relationship"] != "" || r["dependency_type"] != "" || r["has_install_script"] != "" ||
			r["integrity_recorded"] != "0" || r["patched"] != "0" || r["lockfile_version"] != "" {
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
	saved, savedList := seams, listSubdirNames
	t.Cleanup(func() { seams, listSubdirNames = saved, savedList })
	probes, lists := 0, 0
	seams.ProbeProject = func(base, rel string) error { probes++; return saved.ProbeProject(base, rel) }
	listSubdirNames = func(base, rel string, limit int) ([]string, int, bool, error) {
		lists++
		return savedList(base, rel, limit)
	}
	scope := denoScope(home)
	scope.Wanted = func(string) bool { return false }
	if rows := denoCacheRows(scope); len(rows) != 0 || probes != 0 || lists != 0 {
		t.Errorf("not wanted: rows %+v, %d probes, %d lists, want none", rows, probes, lists)
	}
	// One check for the folder, then two for each of the npm folder, the registry and a.
	checks := 0
	scope = denoScope(home)
	scope.Continue = func() bool { checks++; return checks <= 7 }
	names, findings := cachedRows(denoCacheRows(scope))
	if !reflect.DeepEqual(names, []string{"a@1.0.0 false"}) || len(findings) != 0 || probes != 3 || lists != 3 {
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
	saved, savedList := seams, listSubdirNames
	t.Cleanup(func() { seams, listSubdirNames = saved, savedList })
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
		listSubdirNames = func(base, rel string, limit int) ([]string, int, bool, error) {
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

// TestDenoCacheCaps: a cache with more directories, levels or packages than are read is reported
// with the cap it reached, and its rows are incomplete.
func TestDenoCacheCaps(t *testing.T) {
	savedList := listSubdirNames
	t.Cleanup(func() { listSubdirNames = savedList })
	// The registry has the given number of packages, and each the given number of versions.
	cache := func(packages, versions int) {
		names := func(prefix string, count, limit int) ([]string, int, bool, error) {
			var out []string
			for number := range min(count, limit) {
				out = append(out, fmt.Sprintf("%s%d", prefix, number))
			}
			return out, 0, count > limit, nil
		}
		listSubdirNames = func(_, rel string, limit int) ([]string, int, bool, error) {
			switch below, _ := filepath.Rel(denoCachePath(), rel); strings.Count(filepath.ToSlash(below), "/") {
			case 1:
				return names("1.0.", versions, limit)
			default:
				if below == "." {
					return []string{"registry.npmjs.org"}, 0, false, nil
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
		{maxDenoCacheFolders, 1, 0, maxDenoCacheFolders},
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
	listSubdirNames = savedList
	denoCached(t, home, "npm.example.com/a/1.0.0", "npm.example.com/"+strings.Repeat("path/", maxDenoCacheDepth)+"b/1.0.0")
	names, findings := cachedRows(denoCacheRows(denoScope(home)))
	if want := []projectscan.Warning{{Code: warnEntriesTruncated, Limit: maxDenoCacheFolders}}; !reflect.DeepEqual(names, []string{"a@1.0.0 false"}) || !reflect.DeepEqual(findings, want) {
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
