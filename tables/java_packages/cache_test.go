package java_packages

import (
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/macadmins/osquery-extension/pkg/devclients"
	"github.com/macadmins/osquery-extension/pkg/fsscan"
	"github.com/macadmins/osquery-extension/pkg/projectscan"
	"github.com/macadmins/osquery-extension/pkg/testutil"
)

// The SHA-1 folder names the cache tests use: a digest with no leading zero, and one Gradle wrote
// with its two leading zeros removed.
const (
	jarSHA1Dir    = "3b1d4f0a7c2e9b8d6f5a4c3e2d1b0a9f8e7d6c5b"
	strippedSHA1  = "1d4f0a7c2e9b8d6f5a4c3e2d1b0a9f8e7d6c5b"
	restoredSHA1  = "001d4f0a7c2e9b8d6f5a4c3e2d1b0a9f8e7d6c5b"
	log4jGroup    = "org.apache.logging.log4j"
	pluginID      = "com.diffplug.spotless"
	pluginVersion = "8.12.0"
)

// cacheFile writes one file into a home's Gradle cache at the path Gradle 9.9.4 stores it.
func cacheFile(t testing.TB, home, group, module, version, sha1Dir, name string) {
	t.Helper()
	testutil.WriteFile(t, filepath.Join(home, filepath.FromSlash(cacheFolder), group, module, version,
		sha1Dir, name), "content is never read")
}

// homeScope is a HomeScope for a home on this disk that every query asks about, with no budget.
func homeScope(home string) projectscan.HomeScope {
	return projectscan.HomeScope{Home: home, Owner: ownerID(), Storage: fsscan.ClassNone,
		Wanted: func(string) bool { return true }, Continue: func() bool { return true }}
}

// cacheSummary renders the listed rows as "group:module:version file sha1 complete" and the
// findings as their codes.
func cacheSummary(rows []row) (listed, findings []string) {
	for _, r := range rows {
		if r.Entry.Listed() {
			listed = append(listed, r.Entry.Group+":"+r.Entry.Artifact+":"+r.Entry.Version+" "+
				r.Entry.FileName+" "+r.Entry.SHA1+" "+strconv.FormatBool(r.ScanComplete))
		} else {
			findings = append(findings, string(r.Warning.Code))
		}
	}
	return listed, findings
}

// TestCacheRowsListEachFile: each file in the store is one row with its SHA-1 restored to 40
// digits, a plugin marker is listed like any module, and files Gradle never stores there are left
// out.
func TestCacheRowsListEachFile(t *testing.T) {
	home := t.TempDir()
	cacheFile(t, home, log4jGroup, "log4j-core", "2.17.1", jarSHA1Dir, "log4j-core-2.17.1.jar")
	cacheFile(t, home, log4jGroup, "log4j-core", "2.17.1", strippedSHA1, "log4j-core-2.17.1.pom")
	cacheFile(t, home, pluginID, pluginID+pluginMarkerSuffix, pluginVersion, jarSHA1Dir,
		pluginID+pluginMarkerSuffix+"-"+pluginVersion+".pom")
	// A file beside the groups, as Finder can leave, is not a group.
	testutil.WriteFile(t, filepath.Join(home, filepath.FromSlash(cacheFolder), ".DS_Store"), "")
	rows := cacheRows(homeScope(home), nil, nil)
	listed, findings := cacheSummary(rows)
	want := []string{
		pluginID + ":" + pluginID + pluginMarkerSuffix + ":" + pluginVersion + " " + pluginID +
			pluginMarkerSuffix + "-" + pluginVersion + ".pom " + jarSHA1Dir + " true",
		log4jGroup + ":log4j-core:2.17.1 log4j-core-2.17.1.pom " + restoredSHA1 + " true",
		log4jGroup + ":log4j-core:2.17.1 log4j-core-2.17.1.jar " + jarSHA1Dir + " true",
	}
	if !slices.Equal(listed, want) || findings != nil {
		t.Errorf("rows = %q with findings %q, want %q", listed, findings, want)
	}
	for _, r := range rows {
		if r.ProjectPath != filepath.Join(home, filepath.FromSlash(cacheFolder)) || r.SourceFile != cacheFolder {
			t.Errorf("row in %q from %q", r.ProjectPath, r.SourceFile)
		}
	}
}

// TestCacheRowsAbsentIsSilent: a home with no cache, or with .gradle and no store, gives nothing.
func TestCacheRowsAbsentIsSilent(t *testing.T) {
	home := t.TempDir()
	if rows := cacheRows(homeScope(home), nil, nil); rows != nil {
		t.Errorf("rows = %v", rows)
	}
	testutil.WriteFile(t, filepath.Join(home, ".gradle", "caches", "modules-2", "metadata-2.107", "x"), "")
	if rows := cacheRows(homeScope(home), nil, nil); rows != nil {
		t.Errorf("rows = %v", rows)
	}
}

// TestCacheRowsMarkShortFoldersIncomplete: a name outside the grammar and a listing past its cap
// are each a finding, and only the rows of the folders that contain them are incomplete. A SHA-1
// folder past its cap lists none of its files.
func TestCacheRowsMarkShortFoldersIncomplete(t *testing.T) {
	home := t.TempDir()
	cacheFile(t, home, "good", "lib", "1.0", jarSHA1Dir, "lib-1.0.jar")
	cacheFile(t, home, "other", "lib", "1.0", jarSHA1Dir, "lib-1.0.jar")
	cacheFile(t, home, "other", "lib", "1.0", "not-a-sha1", "lib-1.0.pom")
	cacheFile(t, home, "other", "lib", "2 0", jarSHA1Dir, "lib-2 0.jar")
	for index := range maxFiles + 1 {
		cacheFile(t, home, "wide", "lib", "1.0", jarSHA1Dir, "f"+strconv.Itoa(index))
	}
	listed, findings := cacheSummary(cacheRows(homeScope(home), nil, nil))
	completeByGroup := map[string][]bool{}
	for _, line := range listed {
		group, _, _ := strings.Cut(line, ":")
		completeByGroup[group] = append(completeByGroup[group], strings.HasSuffix(line, " true"))
	}
	if !slices.Equal(completeByGroup["good"], []bool{true}) ||
		!slices.Equal(completeByGroup["other"], []bool{false}) || len(completeByGroup["wide"]) != 0 {
		t.Errorf("completeness by group = %v", completeByGroup)
	}
	if want := []string{string(warnEntriesTruncated), string(warnEntriesDropped)}; !slices.Equal(findings, want) {
		t.Errorf("findings = %q, want %q", findings, want)
	}
}

// TestCacheRowsListEachSnapshotContent: a -SNAPSHOT version whose JAR, POM and module file changed
// each day for the 30 days Gradle keeps the older folders is listed in full.
func TestCacheRowsListEachSnapshotContent(t *testing.T) {
	home := t.TempDir()
	const days = 30
	for day := range days {
		for kind, name := range []string{"lib-1.0-SNAPSHOT.jar", "lib-1.0-SNAPSHOT.pom", "lib-1.0-SNAPSHOT.module"} {
			cacheFile(t, home, "g", "lib", "1.0-SNAPSHOT", strconv.Itoa(100+3*day+kind)+jarSHA1Dir[3:], name)
		}
	}
	rows := cacheRows(homeScope(home), nil, nil)
	listed, findings := cacheSummary(rows)
	if len(listed) != 3*days || findings != nil || !rows[0].ScanComplete {
		t.Errorf("%d rows with findings %q, want %d complete rows", len(listed), findings, 3*days)
	}
}

// TestCacheRowsCountAFolderInASHA1Folder: a folder inside a SHA-1 folder, where Gradle stores a
// file, is counted in gradle_cache_links and not read, and the rows of its version folder are
// incomplete.
func TestCacheRowsCountAFolderInASHA1Folder(t *testing.T) {
	home := t.TempDir()
	cacheFile(t, home, "g", "m", "1", jarSHA1Dir, "m-1.jar")
	cacheFile(t, home, "g", "m", "1", jarSHA1Dir, filepath.Join("extra", "m-1.pom"))
	cacheFile(t, home, "h", "m", "1", jarSHA1Dir, "m-1.jar")
	rows := cacheRows(homeScope(home), nil, nil)
	listed, findings := cacheSummary(rows)
	want := []string{"g:m:1 m-1.jar " + jarSHA1Dir + " false", "h:m:1 m-1.jar " + jarSHA1Dir + " true"}
	if !slices.Equal(listed, want) || !slices.Equal(findings, []string{string(warnCacheLinks)}) ||
		rows[len(rows)-1].Warning.Count != 1 {
		t.Errorf("rows = %q, findings %q, want %q and one gradle_cache_links", listed, findings, want)
	}
}

// TestCacheRowsCountAFolderThatVanishes: a version folder its module's listing named and that is
// gone, or a regular file, when it is opened, as Gradle's cache cleanup can leave it, is counted
// as absent, and the rows of the module's other versions are incomplete.
func TestCacheRowsCountAFolderThatVanishes(t *testing.T) {
	original := listSubdirNames
	t.Cleanup(func() { listSubdirNames = original })
	for _, replaced := range []bool{false, true} {
		home := t.TempDir()
		cacheFile(t, home, "g", "m", "1", jarSHA1Dir, "m-1.jar")
		cacheFile(t, home, "g", "m", "2", jarSHA1Dir, "m-2.jar")
		module := filepath.Join(filepath.FromSlash(cacheFolder), "g", "m")
		listSubdirNames = func(base, rel string, limit int) ([]string, int, bool, error) {
			names, links, truncated, err := original(base, rel, limit)
			if rel == module {
				if removeErr := os.RemoveAll(filepath.Join(base, rel, "2")); removeErr != nil {
					t.Fatal(removeErr)
				}
				if replaced {
					testutil.WriteFile(t, filepath.Join(base, rel, "2"), "a file")
				}
			}
			return names, links, truncated, err
		}
		rows := cacheRows(homeScope(home), nil, nil)
		listed, findings := cacheSummary(rows)
		want := []string{"g:m:1 m-1.jar " + jarSHA1Dir + " false"}
		if !slices.Equal(listed, want) || !slices.Equal(findings, []string{string(warnCacheUnreadable)}) {
			t.Errorf("replaced by a file %v: rows = %q, findings %q, want %q and %s", replaced, listed,
				findings, want, warnCacheUnreadable)
		}
		for _, r := range rows {
			if r.Warning.Code == warnCacheUnreadable && (r.Warning.Count != 1 || r.Warning.Class != fsscan.ClassAbsent) {
				t.Errorf("replaced by a file %v: warning = %+v, want count 1 and reason absent", replaced, r.Warning)
			}
		}
	}
}

// TestCacheInALongHomeIsListed: a files-2.1 folder whose path is longer than the longest project
// a query can name is listed like any other. pkg/projectscan's TestALongHomeFolderCanBeNamed shows
// that a query can name one of scanner.HomeFolders at that length.
func TestCacheInALongHomeIsListed(t *testing.T) {
	home := t.TempDir()
	for len(filepath.Join(home, filepath.FromSlash(cacheFolder))) <= devclients.MaxProjectPathLen {
		home = filepath.Join(home, strings.Repeat("h", 200))
	}
	path := filepath.Join(home, filepath.FromSlash(cacheFolder))
	// The path is too long to create on macOS, so the probe and the listings stand for a cache
	// with one file.
	originalSeams, originalDirs, originalFiles := seams, listSubdirNames, listFiles
	t.Cleanup(func() { seams, listSubdirNames, listFiles = originalSeams, originalDirs, originalFiles })
	seams.ProbeProject = func(string, string) error { return nil }
	tree := map[string]string{"files-2.1": "g", "g": "m", "m": "1", "1": jarSHA1Dir}
	listSubdirNames = func(_, rel string, _ int) ([]string, int, bool, error) {
		return []string{tree[filepath.Base(rel)]}, 0, false, nil
	}
	listFiles = func(string, string, int) ([]string, int, bool, error) {
		return []string{"m-1.jar"}, 0, false, nil
	}
	rows := cacheRows(homeScope(home), nil, nil)
	listed, findings := cacheSummary(rows)
	want := []string{"g:m:1 m-1.jar " + jarSHA1Dir + " true"}
	if !slices.Equal(listed, want) || findings != nil || rows[0].ProjectPath != path {
		t.Errorf("rows = %+v, want %q in %s", rows, want, path)
	}
}

// TestCacheRowsNarrowToNamedFolders: with groups and modules named, only their folders are read
// below the folders that list them, and a named folder that is absent lists nothing and is not a
// finding.
func TestCacheRowsNarrowToNamedFolders(t *testing.T) {
	home := t.TempDir()
	cacheFile(t, home, log4jGroup, "log4j-core", "2.17.1", jarSHA1Dir, "log4j-core-2.17.1.jar")
	cacheFile(t, home, log4jGroup, "log4j-api", "2.17.1", jarSHA1Dir, "log4j-api-2.17.1.jar")
	cacheFile(t, home, "other", "log4j-core", "1.0", jarSHA1Dir, "x.jar")
	var listedDirs []string
	original := listSubdirNames
	listSubdirNames = func(base, rel string, limit int) ([]string, int, bool, error) {
		listedDirs = append(listedDirs, filepath.ToSlash(rel))
		return original(base, rel, limit)
	}
	t.Cleanup(func() { listSubdirNames = original })
	listed, findings := cacheSummary(cacheRows(homeScope(home), []string{log4jGroup, "absent"},
		[]string{"log4j-core"}))
	if len(listed) != 1 || !strings.HasPrefix(listed[0], log4jGroup+":log4j-core:") || findings != nil {
		t.Errorf("rows = %q, findings %q", listed, findings)
	}
	for _, dir := range listedDirs {
		if strings.HasPrefix(dir, cacheFolder+"/other") || strings.HasPrefix(dir, cacheFolder+"/"+log4jGroup+"/log4j-api") {
			t.Errorf("listed %s, which the constraint does not name", dir)
		}
	}
}

// TestCacheRowsNamingNothingListsNothing: a constraint that names only values outside the
// grammar gives an empty list, which no folder matches, so the cache is not listed.
func TestCacheRowsNamingNothingListsNothing(t *testing.T) {
	home := t.TempDir()
	cacheFile(t, home, log4jGroup, "log4j-core", "2.17.1", jarSHA1Dir, "log4j-core-2.17.1.jar")
	listings := 0
	original := listSubdirNames
	listSubdirNames = func(base, rel string, limit int) ([]string, int, bool, error) {
		listings++
		return original(base, rel, limit)
	}
	t.Cleanup(func() { listSubdirNames = original })
	for _, named := range [][2][]string{{nil, {}}, {{}, nil}} {
		listings = 0
		if rows := cacheRows(homeScope(home), named[0], named[1]); rows != nil || listings != 0 {
			t.Errorf("groups %q, modules %q: rows = %v after %d listings, want none and none",
				named[0], named[1], rows, listings)
		}
	}
}

// TestCacheRowsMatchNamedFoldersWithoutCase: a named group matches a folder whose name differs
// only in ASCII case, which is read and reported by its own name, as the query's collation can be
// NOCASE, and a named file lists nothing and is not a finding.
func TestCacheRowsMatchNamedFoldersWithoutCase(t *testing.T) {
	home := t.TempDir()
	cacheFile(t, home, "Org.Example", "lib", "1.0", jarSHA1Dir, "lib-1.0.jar")
	testutil.WriteFile(t, filepath.Join(home, filepath.FromSlash(cacheFolder), ".DS_Store"), "")
	for _, named := range [][]string{{"org.example"}, {".ds_store"}, {"org.example", "other"}} {
		listed, findings := cacheSummary(cacheRows(homeScope(home), named, nil))
		want := []string(nil)
		if slices.Contains(named, "org.example") {
			want = []string{"Org.Example:lib:1.0 lib-1.0.jar " + jarSHA1Dir + " true"}
		}
		if !slices.Equal(listed, want) || findings != nil {
			t.Errorf("groups %q: rows = %q, findings %q, want %q", named, listed, findings, want)
		}
	}
}

// TestCacheRowsWithholdInProgressFiles: a file with Gradle's in-progress marker beside it, and
// the marker, are not listed, the marker is counted, and the rows of the version folder are
// incomplete.
func TestCacheRowsWithholdInProgressFiles(t *testing.T) {
	home := t.TempDir()
	cacheFile(t, home, "g", "m", "1", jarSHA1Dir, "m-1.jar")
	cacheFile(t, home, "g", "m", "1", jarSHA1Dir, "m-1.jar"+inProgressSuffix)
	cacheFile(t, home, "g", "m", "1", strippedSHA1, "m-1.pom")
	cacheFile(t, home, "g", "m", "2", jarSHA1Dir, "m-2.jar")
	rows := cacheRows(homeScope(home), nil, nil)
	listed, findings := cacheSummary(rows)
	want := []string{"g:m:1 m-1.pom " + restoredSHA1 + " false", "g:m:2 m-2.jar " + jarSHA1Dir + " true"}
	if !slices.Equal(listed, want) || !slices.Equal(findings, []string{string(warnCacheInProgress)}) {
		t.Errorf("rows = %q, findings %q, want %q", listed, findings, want)
	}
	for _, r := range rows {
		if r.Warning.Code == warnCacheInProgress && r.Warning.Count != 1 {
			t.Errorf("count = %d, want 1", r.Warning.Count)
		}
	}
}

// TestCacheRowsWithholdFilesAnyMarkerNames: a marker that is a directory still withholds the file
// it names, as Gradle asks only whether the marker's path exists, and a SHA-1 folder past its cap
// lists none of its files, as a marker past the cap could name any of them.
func TestCacheRowsWithholdFilesAnyMarkerNames(t *testing.T) {
	home := t.TempDir()
	cacheFile(t, home, "g", "m", "1", jarSHA1Dir, "m-1.jar")
	cacheFile(t, home, "g", "m", "1", jarSHA1Dir, filepath.Join("m-1.jar"+inProgressSuffix, "x"))
	cacheFile(t, home, "g", "m", "2", jarSHA1Dir, "m-2.jar")
	listed, findings := cacheSummary(cacheRows(homeScope(home), nil, nil))
	want := []string{"g:m:2 m-2.jar " + jarSHA1Dir + " true"}
	if !slices.Equal(listed, want) || !slices.Equal(findings, []string{string(warnCacheInProgress)}) {
		t.Errorf("directory marker: rows = %q, findings %q, want %q", listed, findings, want)
	}
	original := listFiles
	t.Cleanup(func() { listFiles = original })
	listFiles = func(base, rel string, limit int) ([]string, int, bool, error) {
		names, links, _, err := original(base, rel, limit)
		return names, links, true, err
	}
	listed, findings = cacheSummary(cacheRows(homeScope(home), nil, nil))
	if listed != nil || !slices.Equal(findings, []string{string(warnEntriesTruncated)}) {
		t.Errorf("SHA-1 folders past the cap: rows = %q, findings %q, want none", listed, findings)
	}
}

// TestCacheRowsWithholdFilesAVolumeCanMatchAMarkerTo: Gradle asks the volume whether a file's
// marker exists, and macOS and Windows volumes match names without regard to case, APFS also
// through Unicode case folding and normalization. So a marker in any ASCII case, and an entry
// with a byte outside ASCII, a directory included, withhold the files of their SHA-1 folder, and
// the rows of the version folder are incomplete.
func TestCacheRowsWithholdFilesAVolumeCanMatchAMarkerTo(t *testing.T) {
	for _, testCase := range []struct {
		marker  string
		dir     bool
		finding projectscan.Code
	}{
		{marker: "m-1.jar.FSLCK", finding: warnCacheInProgress},
		{marker: "M-1.jar.fslck", finding: warnCacheInProgress},
		{marker: "m-1.jar.FSLCK", dir: true, finding: warnCacheInProgress},
		{marker: "m-1.jar.fslcK", finding: warnEntriesDropped},
		{marker: "m-1.jar.fslcK", dir: true, finding: warnEntriesDropped},
	} {
		home := t.TempDir()
		cacheFile(t, home, "g", "m", "1", jarSHA1Dir, "m-1.jar")
		marker := testCase.marker
		if testCase.dir {
			marker = filepath.Join(marker, "x")
		}
		cacheFile(t, home, "g", "m", "1", jarSHA1Dir, marker)
		cacheFile(t, home, "g", "m", "1", strippedSHA1, "m-1.pom")
		cacheFile(t, home, "g", "m", "2", jarSHA1Dir, "m-2.jar")
		rows := cacheRows(homeScope(home), nil, nil)
		listed, findings := cacheSummary(rows)
		want := []string{"g:m:1 m-1.pom " + restoredSHA1 + " false", "g:m:2 m-2.jar " + jarSHA1Dir + " true"}
		if !slices.Equal(listed, want) || !slices.Equal(findings, []string{string(testCase.finding)}) {
			t.Errorf("%q (directory %v): rows = %q, findings %q, want %q and %s", testCase.marker,
				testCase.dir, listed, findings, want, testCase.finding)
		}
		for _, r := range rows {
			if r.Warning.Code != "" && r.Warning.Count != 1 {
				t.Errorf("%q (directory %v): count = %d, want 1", testCase.marker, testCase.dir, r.Warning.Count)
			}
		}
	}
}

// fakeEntry is a directory entry with a fixed type.
type fakeEntry struct{ kind fs.FileMode }

func (entry fakeEntry) Name() string               { return "m-1.jar" }
func (entry fakeEntry) IsDir() bool                { return entry.kind.IsDir() }
func (entry fakeEntry) Type() fs.FileMode          { return entry.kind }
func (entry fakeEntry) Info() (fs.FileInfo, error) { return nil, fs.ErrNotExist }

// TestProviderFilesAreFiles: on Windows a file a storage provider placed, which Go gives
// os.ModeIrregular, is a regular file, and a junction or another irregular entry is not.
func TestProviderFilesAreFiles(t *testing.T) {
	original := isProviderFile
	t.Cleanup(func() { isProviderFile = original })
	for _, provider := range []bool{true, false} {
		isProviderFile = func(fs.DirEntry) bool { return provider }
		if got := entryType(fakeEntry{fs.ModeIrregular}).IsRegular(); got != provider {
			t.Errorf("provider file %v: regular = %v", provider, got)
		}
		if got := entryType(fakeEntry{fs.ModeSymlink}); got != fs.ModeSymlink {
			t.Errorf("provider file %v: a link is %v", provider, got)
		}
	}
}

// shortReader is a directory of count entries whose every read skips the first ones it reaches, as
// Go does on Linux with entries that vanished and whose type the filesystem left out.
type shortReader struct{ next, count, skipped int }

func (reader *shortReader) ReadDir(count int) ([]fs.DirEntry, error) {
	var entries []fs.DirEntry
	for asked := 0; asked < count && reader.next < reader.count; asked++ {
		if asked >= reader.skipped {
			entries = append(entries, fs.FileInfoToDirEntry(namedInfo(strconv.Itoa(reader.next))))
		}
		reader.next++
	}
	if len(entries) == 0 {
		return nil, io.EOF
	}
	return entries, nil
}

// namedInfo is the fs.FileInfo of a file with a name and nothing else.
type namedInfo string

func (info namedInfo) Name() string  { return string(info) }
func (namedInfo) Size() int64        { return 0 }
func (namedInfo) Mode() fs.FileMode  { return 0 }
func (namedInfo) ModTime() time.Time { return time.Time{} }
func (namedInfo) IsDir() bool        { return false }
func (namedInfo) Sys() any           { return nil }

// TestReadEntriesReadsPastAShortRead: a read that returns fewer entries than asked, with no error
// and entries left, does not end the listing, and a directory past the limit or the number of
// reads is reported as cut.
func TestReadEntriesReadsPastAShortRead(t *testing.T) {
	for _, testCase := range []struct {
		name                  string
		count, limit, skipped int
		listed                int
		wantTruncated         bool
	}{
		{"one read and the end", 4, 4, 1, 3, false},
		{"entries past the first read", 8, 4, 1, 4, true},
		{"entries within the limit after a short read", 6, 4, 1, 4, false},
		{"empty", 0, 4, 1, 0, false},
		{"every read short", 1000, 20, 20, maxListingReads, true},
	} {
		entries, truncated, err := readEntries(&shortReader{count: testCase.count, skipped: testCase.skipped}, testCase.limit)
		if err != nil || len(entries) != testCase.listed || truncated != testCase.wantTruncated {
			t.Errorf("%s: %d entries, truncated %v, error %v, want %d and %v", testCase.name, len(entries),
				truncated, err, testCase.listed, testCase.wantTruncated)
		}
	}
}

// TestCacheRowsStopWithTheBudget: a stop part way leaves the rows read incomplete.
func TestCacheRowsStopWithTheBudget(t *testing.T) {
	home := t.TempDir()
	cacheFile(t, home, "a", "lib", "1.0", jarSHA1Dir, "lib-1.0.jar")
	cacheFile(t, home, "b", "lib", "1.0", jarSHA1Dir, "lib-1.0.jar")
	scope := homeScope(home)
	calls := 0
	// The first check, the group listing, the first group's four reads and the second group's
	// module listing, then a stop.
	scope.Continue = func() bool { calls++; return calls <= 7 }
	listed, _ := cacheSummary(cacheRows(scope, nil, nil))
	if len(listed) != 1 || !strings.HasSuffix(listed[0], " false") {
		t.Errorf("rows = %q, want the first group's file, incomplete", listed)
	}
}
