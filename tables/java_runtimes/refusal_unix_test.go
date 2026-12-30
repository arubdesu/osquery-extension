//go:build unix

package java_runtimes

import (
	"cmp"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/macadmins/osquery-extension/pkg/fsscan"
	"github.com/macadmins/osquery-extension/pkg/projectscan"
	"github.com/macadmins/osquery-extension/pkg/testutil"
)

// intellij is the folder the refusal tests read, with the tool homes.
var intellij = location{kind: locationIntelliJ, folder: ".jdks", homes: toolHomes}

// readFolder reads one location in home as the scan does for the test account.
func readFolder(t *testing.T, home string, loc location) []row {
	t.Helper()
	rd := reader{base: home, home: true, proceed: func() bool { return true }}
	rows, _ := rd.read(loc)
	return rows
}

// TestAHardLinkedReleaseFileIsRefused: a hard link passes every path check, so a release file
// with more than one link is refused and reported, and nothing of it is listed.
func TestAHardLinkedReleaseFileIsRefused(t *testing.T) {
	root := t.TempDir()
	home := filepath.Join(root, "alice")
	elsewhere := filepath.Join(root, "elsewhere")
	testutil.WriteFile(t, elsewhere, zuluRelease)
	if err := os.MkdirAll(filepath.Join(home, ".jdks", "a"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Link(elsewhere, filepath.Join(home, ".jdks", "a", releaseFile)); err != nil {
		t.Skipf("hard links unavailable here: %v", err)
	}
	rows := readFolder(t, home, intellij)
	if len(rows) != 1 || rows[0].Entry.Found || rows[0].Warning.Code != projectscan.WarnProjectRefused ||
		rows[0].Warning.Class != fsscan.ClassHardLink || rows[0].SourceFile != releaseFile {
		t.Errorf("rows %+v, want one project_read_refused about the release file", rows)
	}
}

// TestLinksAreReadNeverFollowed: a link to a directory beside it, by a relative or an absolute
// path, is an alias and passed over, as mise's and jabba's are. A link out of the folder is not
// followed, and is counted, marking the folder's rows incomplete. A runtime home that is a link,
// as mise's Contents/Home is, is passed over when the release file is at the directory itself.
func TestLinksAreReadNeverFollowed(t *testing.T) {
	root := t.TempDir()
	home := filepath.Join(root, "alice")
	folder := filepath.Join(home, ".jdks")
	testutil.WriteFile(t, filepath.Join(folder, "17.0.2", releaseFile), zuluRelease)
	if err := os.Symlink(filepath.Join(folder, "17.0.2"), filepath.Join(folder, "17.0.2", "Contents")); err != nil {
		t.Skipf("symlinks unavailable here: %v", err)
	}
	for link, target := range map[string]string{"17": "./17.0.2",
		"default": filepath.Join(folder, "17.0.2")} {
		if err := os.Symlink(target, filepath.Join(folder, link)); err != nil {
			t.Fatal(err)
		}
	}
	rows := readFolder(t, home, intellij)
	if len(rows) != 1 || !rows[0].ScanComplete || rows[0].Entry.JavaHome != filepath.Join(folder, "17.0.2") {
		t.Fatalf("aliases only: rows %+v, want the one runtime, complete", rows)
	}

	outside := filepath.Join(root, "shared-jdk")
	testutil.WriteFile(t, filepath.Join(outside, releaseFile), zuluRelease)
	if err := os.Symlink(outside, filepath.Join(folder, "local")); err != nil {
		t.Fatal(err)
	}
	rows = readFolder(t, home, intellij)
	if len(rows) != 2 || rows[0].ScanComplete || rows[1].Warning.Code != warnLinksNotFollowed ||
		rows[1].Warning.Count != 1 {
		t.Errorf("a link out of the folder: rows %+v, want the runtime incomplete and one link counted", rows)
	}
}

// TestALinkedReleaseFileIsNotRead: a release file that is a link is not followed, and the entry
// is counted as a link not followed, not as a directory with no release file.
func TestALinkedReleaseFileIsNotRead(t *testing.T) {
	root := t.TempDir()
	home := filepath.Join(root, "alice")
	outside := filepath.Join(root, "bob-release")
	testutil.WriteFile(t, outside, zuluRelease)
	if err := os.MkdirAll(filepath.Join(home, ".jdks", "a"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(home, ".jdks", "a", releaseFile)); err != nil {
		t.Skipf("symlinks unavailable here: %v", err)
	}
	rows := readFolder(t, home, intellij)
	if len(rows) != 1 || rows[0].Warning.Code != warnLinksNotFollowed {
		t.Errorf("rows %+v, want one java_runtime_links_not_followed", rows)
	}
}

// TestALinkedFolderIsAFinding: a home folder that is a link is not listed, and the refusal is
// reported.
func TestALinkedFolderIsAFinding(t *testing.T) {
	root := t.TempDir()
	home := filepath.Join(root, "alice")
	testutil.WriteFile(t, filepath.Join(root, "jdks", "a", releaseFile), zuluRelease)
	if err := os.MkdirAll(home, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(root, "jdks"), filepath.Join(home, ".jdks")); err != nil {
		t.Skipf("symlinks unavailable here: %v", err)
	}
	rows := readFolder(t, home, intellij)
	if len(rows) != 1 || rows[0].Warning.Code != warnFolderUnreadable ||
		rows[0].Warning.Class != fsscan.ClassRefusedPath {
		t.Errorf("rows %+v, want one java_folder_unreadable with reason refused_path", rows)
	}
}

// TestAReleaseFileOwnedByAnotherAccountIsRefused: a release file under a home whose account does
// not own it is refused and reported. Under the account that owns it the runtime is listed, so
// the refusal is the owner check and not the fixture.
func TestAReleaseFileOwnedByAnotherAccountIsRefused(t *testing.T) {
	home := filepath.Join(t.TempDir(), "alice")
	release := filepath.Join(home, ".jdks", "a", releaseFile)
	testutil.WriteFile(t, release, zuluRelease)
	if testutil.PrivilegedOwner(release) {
		t.Skip("a privileged account owns the fixture, and a privileged owner passes the check")
	}
	mine, _ := testutil.Account()
	rd := reader{base: home, owner: mine + "1", home: true, proceed: func() bool { return true }}
	rows, _ := rd.read(intellij)
	if len(rows) != 1 || rows[0].Warning.Code != projectscan.WarnProjectRefused ||
		rows[0].Warning.Class != fsscan.ClassOwnerMismatch {
		t.Errorf("rows %+v, want one project_read_refused with reason owner_mismatch", rows)
	}
	rd.owner = mine
	if rows, _ := rd.read(intellij); len(rows) != 1 || !rows[0].Entry.Found {
		t.Errorf("under the owner: rows %+v, want the runtime", rows)
	}
}

// TestLinkChainsAndTargets: a link names a directory beside it when its text, cleaned, is one
// name, directly or through other links beside it, as Debian's default-java names
// java-1.21.0-openjdk-amd64, itself a link to java-21-openjdk-amd64. A link into a directory, a
// cycle, and a chain longer than maxLinkHops name none, and are counted.
func TestLinkChainsAndTargets(t *testing.T) {
	for name, testCase := range map[string]struct {
		links      map[string]string
		unfollowed int
	}{
		"a trailing separator and a dot": {map[string]string{"17": "17.0.2/", "dot": "./17.0.2/."}, 0},
		"a Debian chain": {map[string]string{"java-1.17.0-openjdk-amd64": "17.0.2",
			"default-java": "java-1.17.0-openjdk-amd64"}, 0},
		"a link into the directory": {map[string]string{"inner": "17.0.2/Contents/Home"}, 1},
		"a cycle":                   {map[string]string{"a": "b", "b": "a"}, 2},
		// ".." after a link resolves from the link's target, so it is never cleaned away.
		"a parent after a link": {map[string]string{"ext": "/nonexistent/sub", "sneaky": "ext/../17.0.2"}, 2},
		"a parent after a name": {map[string]string{"sneaky": "missing/../17.0.2"}, 1},
		"a chain past the hop limit": {map[string]string{"l1": "l2", "l2": "l3", "l3": "l4", "l4": "l5",
			"l5": "17.0.2"}, 1},
	} {
		home := filepath.Join(t.TempDir(), "alice")
		folder := filepath.Join(home, ".jdks")
		testutil.WriteFile(t, filepath.Join(folder, "17.0.2", releaseFile), zuluRelease)
		for link, target := range testCase.links {
			if err := os.Symlink(target, filepath.Join(folder, link)); err != nil {
				t.Skipf("symlinks unavailable here: %v", err)
			}
		}
		rows := readFolder(t, home, intellij)
		got := 0
		for _, r := range rows {
			if r.Warning.Code == warnLinksNotFollowed {
				got = r.Warning.Count
			}
		}
		if got != testCase.unfollowed || !rows[0].Entry.Found ||
			rows[0].ScanComplete != (testCase.unfollowed == 0) {
			t.Errorf("%s: rows %+v, want %d links counted", name, rows, testCase.unfollowed)
		}
	}
}

// TestATruncatedListingComparesItsOwnLinks: the links compared with the directories are the ones
// in the same truncated listing, so a link past the limit is not read: one leading outside, which
// would be counted if it were, is not counted, while an alias in the listing is passed over. The
// listing is sorted by name before the cap, so zz-link is the entry past it.
func TestATruncatedListingComparesItsOwnLinks(t *testing.T) {
	home := filepath.Join(t.TempDir(), "alice")
	folder := filepath.Join(home, ".jdks")
	testutil.WriteFile(t, filepath.Join(folder, "a-jdk", releaseFile), zuluRelease)
	for index := range maxEntries - 2 {
		testutil.WriteFile(t, filepath.Join(folder, fmt.Sprintf("m%04d.txt", index)), "")
	}
	for name, target := range map[string]string{"b-link": "a-jdk", "zz-link": "/nonexistent/jdk"} {
		if err := os.Symlink(target, filepath.Join(folder, name)); err != nil {
			t.Skipf("symlinks unavailable here: %v", err)
		}
	}
	var codes []warnCode
	rows := readFolder(t, home, intellij)
	for _, r := range rows {
		if !r.Warning.Empty() {
			codes = append(codes, r.Warning.Code)
		}
	}
	if len(codes) != 1 || codes[0] != warnEntriesTruncated {
		t.Errorf("findings %v, want only entries_truncated", codes)
	}
	if !rows[0].Entry.Found || filepath.Base(rows[0].Entry.JavaHome) != "a-jdk" ||
		rows[0].ScanComplete {
		t.Errorf("first row %+v, want a-jdk listed, incomplete", rows[0])
	}
}

// TestAZulu8ArchiveKeptWhole: asdf-java, mise and Gradle keep a Zulu 8 macOS archive's top
// directory, whose 15 links beside zulu-8.jdk, with mise's Contents link and a marker file, are
// more entries than one level below an entry used to read. The runtime is listed, complete.
func TestAZulu8ArchiveKeptWhole(t *testing.T) {
	home := filepath.Join(t.TempDir(), "alice")
	asdf := location{kind: locationAsdf, folder: filepath.Join(".asdf", "installs", "java"),
		homes: toolHomes, nested: true}
	entry := filepath.Join(home, asdf.folder, "zulu-8.76.0.17")
	bundle := filepath.Join(entry, "zulu-8.jdk")
	testutil.WriteFile(t, filepath.Join(bundle, bundleHome, releaseFile), `JAVA_VERSION="1.8.0_402"`)
	testutil.WriteFile(t, filepath.Join(entry, ".ready"), "")
	for _, name := range []string{"ASSEMBLY_EXCEPTION", "CLASSPATH_EXCEPTION_NOTE", "DISCLAIMER",
		"LICENSE", "THIRD_PARTY_README", "Welcome.html", "bin", "demo", "include", "jre", "lib",
		"man", "readme.txt", "release", "sample", "src.zip"} {
		if err := os.Symlink(filepath.Join("zulu-8.jdk", "Contents", "Home", name),
			filepath.Join(entry, name)); err != nil {
			t.Skipf("symlinks unavailable here: %v", err)
		}
	}
	if err := os.Symlink(filepath.Join("zulu-8.jdk", "Contents"), filepath.Join(entry, "Contents")); err != nil {
		t.Fatal(err)
	}
	rows := readFolder(t, home, asdf)
	if len(rows) != 2 || rows[0].Entry.JavaHome != filepath.Join(bundle, bundleHome) ||
		rows[1].Warning.Code != warnReleaseLegacy {
		t.Errorf("rows %+v, want the Zulu 8 runtime and its JDK 8 finding only", rows)
	}
}

// TestARefusedLinkInANestedSiblingIsCounted: in a nested location, a subdirectory whose release
// file is a link is counted beside a sibling that has a runtime, and the runtime is incomplete.
func TestARefusedLinkInANestedSiblingIsCounted(t *testing.T) {
	root := t.TempDir()
	home := filepath.Join(root, "alice")
	gradle := location{kind: locationGradle, folder: filepath.Join(".gradle", "jdks"),
		homes: toolHomes, nested: true}
	entry := filepath.Join(home, gradle.folder, "jdk-17")
	testutil.WriteFile(t, filepath.Join(entry, "a", releaseFile), zuluRelease)
	testutil.WriteFile(t, filepath.Join(root, "outside"), zuluRelease)
	if err := os.MkdirAll(filepath.Join(entry, "b"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(root, "outside"), filepath.Join(entry, "b", releaseFile)); err != nil {
		t.Skipf("symlinks unavailable here: %v", err)
	}
	rows := readFolder(t, home, gradle)
	if len(rows) != 2 || rows[0].ScanComplete || rows[1].Warning.Code != warnLinksNotFollowed ||
		rows[1].Warning.Count != 1 {
		t.Errorf("rows %+v, want the runtime incomplete and one link counted", rows)
	}
}

// TestUnreadableRuntimeDirectories: a runtime directory that cannot be opened is a folder
// finding, with the count of such directories, in a system folder as in a home, and the folder's
// other runtimes are incomplete.
func TestUnreadableRuntimeDirectories(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("a privileged account opens a directory with no permissions")
	}
	root := t.TempDir()
	folder := filepath.Join(root, "usr", "lib", "jvm")
	testutil.WriteFile(t, filepath.Join(folder, "jdk-21", releaseFile), zuluRelease)
	for _, name := range []string{"locked-a", "locked-b"} {
		testutil.WriteFile(t, filepath.Join(folder, name, releaseFile), zuluRelease)
		if err := os.Chmod(filepath.Join(folder, name), 0); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.Chmod(filepath.Join(folder, name), 0o755) })
	}
	system := location{kind: locationSystem, folder: filepath.Join("usr", "lib", "jvm"),
		homes: []string{"."}}
	for _, rd := range []reader{{base: root, proceed: func() bool { return true }},
		{base: root, home: true, proceed: func() bool { return true }}} {
		rows, _ := rd.read(system)
		if len(rows) != 2 || !rows[0].Entry.Found || rows[0].ScanComplete ||
			rows[1].Warning.Code != warnFolderUnreadable || rows[1].Warning.Count != 2 ||
			rows[1].Warning.Class != fsscan.ClassDenied {
			t.Errorf("home %v: rows %+v, want jdk-21 incomplete and two denied directories counted",
				rd.home, rows)
		}
	}
}

// TestTheBudgetIsCheckedBeforeLinksAndInfoPlist: a stop before the links are read, or before a
// bundle's Info.plist is read, leaves the runtime incomplete and is reported. With one more call
// the Info.plist is read before the stop, so its value is kept.
func TestTheBudgetIsCheckedBeforeLinksAndInfoPlist(t *testing.T) {
	home := filepath.Join(t.TempDir(), "alice")
	folder := filepath.Join(home, ".jdks")
	testutil.WriteFile(t, filepath.Join(folder, "17.0.2", releaseFile), zuluRelease)
	if err := os.Symlink("17.0.2", filepath.Join(folder, "17")); err != nil {
		t.Skipf("symlinks unavailable here: %v", err)
	}
	testutil.WriteFile(t, filepath.Join(folder, "zulu", bundleHome, releaseFile), zuluRelease)
	testutil.WriteFile(t, filepath.Join(folder, "zulu", "Contents", plistFile),
		`<plist version="1.0"><dict><key>CFBundleVersion</key><string>1</string></dict></plist>`)
	// The calls: the folder, its listing, then one before each entry: 17, 17.0.2, with one before
	// its release file and one before the probe of its Contents, which is not there, and zulu,
	// with one before each of its two release files, one after each probe of its Contents and
	// Contents/Home and one before its Info.plist. The links are read after them.
	for _, limit := range []int{11, 12} {
		calls := 0
		rd := reader{base: home, home: true, proceed: func() bool { calls++; return calls <= limit }}
		rows, stopped := rd.read(intellij)
		if !stopped || len(rows) != 2 || rows[0].ScanComplete || rows[1].ScanComplete ||
			!rows[0].Entry.Found || rows[0].Entry.JavaHome != filepath.Join(folder, "17.0.2") ||
			!rows[1].Entry.Found || rows[1].Entry.JavaHome != filepath.Join(folder, "zulu", bundleHome) ||
			(limit == 11 && rows[1].Entry.BundleVersion != "") ||
			(limit == 12 && rows[1].Entry.BundleVersion != "1") {
			t.Errorf("limit %d: stopped %v rows %+v, want a stop, both runtimes incomplete and the "+
				"Info.plist value read only at limit 12", limit, stopped, rows)
		}
	}
}

// TestABudgetStopAfterABundleContentsProbeProbesNothingMore: a stop for the budget while a
// bundle's Contents is probed is reported, and its Contents/Home is not probed, whatever that
// probe would find.
func TestABudgetStopAfterABundleContentsProbeProbesNothingMore(t *testing.T) {
	home := filepath.Join(t.TempDir(), "alice")
	runtimeDir := filepath.Join(home, intellij.folder, "jdk-21")
	testutil.WriteFile(t, filepath.Join(runtimeDir, bundleHome, releaseFile), zuluRelease)
	saved := seams
	t.Cleanup(func() { seams = saved })
	expired, late := false, []string{}
	seams.ProbeProject = func(base, rel string) error {
		path := filepath.Join(base, rel)
		if expired {
			late = append(late, path)
		}
		switch path {
		case filepath.Join(runtimeDir, "Contents"):
			expired = true
		case filepath.Join(runtimeDir, bundleHome):
			return fsscan.ErrNetworkFilesystem
		}
		return saved.ProbeProject(base, rel)
	}
	rd := reader{base: home, home: true, proceed: func() bool { return !expired }}
	rows, stopped := rd.read(intellij)
	if !stopped || len(late) > 0 || slices.ContainsFunc(rows, func(r row) bool {
		return r.Warning.Code == warnFolderElsewhere
	}) {
		t.Errorf("stopped %v, probed after the stop %v, rows %+v, want a stop with nothing probed "+
			"after it", stopped, late, rows)
	}
}

// TestABudgetStopBeforeAGradleHomeLookupIsReported: on macOS Gradle, a stop while a directory's
// Contents is probed to decide whether its Contents/Home is there is reported, and no
// java_home_not_found is decided after it.
func TestABudgetStopBeforeAGradleHomeLookupIsReported(t *testing.T) {
	gradle := homeLocations("darwin")[1]
	home := filepath.Join(t.TempDir(), "alice")
	runtimeDir := filepath.Join(home, gradle.folder, "jdk-21")
	if err := os.MkdirAll(filepath.Join(runtimeDir, bundleHome), 0o755); err != nil {
		t.Fatal(err)
	}
	saved := seams
	t.Cleanup(func() { seams = saved })
	// The first probe of Contents is the read of Contents/Home, the second the lookup that
	// decides whether it is there.
	contentsProbes := 0
	seams.ProbeProject = func(base, rel string) error {
		if filepath.Join(base, rel) == filepath.Join(runtimeDir, "Contents") {
			contentsProbes++
		}
		return saved.ProbeProject(base, rel)
	}
	rd := reader{base: home, home: true, proceed: func() bool { return contentsProbes < 2 }}
	rows, stopped := rd.read(gradle)
	if contentsProbes != 2 || !stopped || slices.ContainsFunc(rows, func(r row) bool {
		return r.Warning.Code == warnHomeNotFound
	}) {
		t.Errorf("Contents probed %d times, stopped %v, rows %+v, want a stop at the second probe "+
			"and no java_home_not_found", contentsProbes, stopped, rows)
	}
}

// TestTheBudgetIsCheckedBeforeAForwardedHomeIsProbed: a Contents link to a subdirectory's
// Contents is read at that subdirectory, and a stop before it starts no probe of the subdirectory
// and is reported, whatever the probe would find.
func TestTheBudgetIsCheckedBeforeAForwardedHomeIsProbed(t *testing.T) {
	gradle := homeLocations("darwin")[1]
	home := filepath.Join(t.TempDir(), "alice")
	top := filepath.Join(home, gradle.folder, "jdk-21")
	testutil.WriteFile(t, filepath.Join(top, "archive", bundleHome, releaseFile), zuluRelease)
	if err := os.Symlink(filepath.Join("archive", "Contents"), filepath.Join(top, "Contents")); err != nil {
		t.Skipf("symlinks unavailable here: %v", err)
	}
	archive := filepath.Join(gradle.folder, "jdk-21", "archive")
	saved := seams
	defer func() { seams = saved }()
	probed := false
	seams.ProbeProject = func(base, rel string) error {
		probed = probed || rel == archive
		return saved.ProbeProject(base, rel)
	}
	// The seventh call is the one before the entry's own Contents/Home release file is read and
	// refused, so the next one is the stop.
	const limit = 7
	calls := 0
	rd := reader{base: home, home: true, proceed: func() bool { calls++; return calls <= limit }}
	rows, stopped := rd.read(gradle)
	if probed || !stopped || len(rows) != 0 {
		t.Errorf("probed %v, stopped %v, rows %+v, want a stop with no probe of archive and no rows",
			probed, stopped, rows)
	}
}

// TestTheBudgetIsCheckedAfterEachStorageProbe: a probe can end past the deadline, so in a home the
// budget is checked again after one, before the release file of a bundle home is read, before the
// Contents/Home link of a directory that may be its own home is looked up, and before a forwarded
// subdirectory's Contents/Home is looked for.
func TestTheBudgetIsCheckedAfterEachStorageProbe(t *testing.T) {
	t.Run("a bundle home's release file", func(t *testing.T) {
		home := filepath.Join(t.TempDir(), "alice")
		testutil.WriteFile(t, filepath.Join(home, ".jdks", "jdk-17", bundleHome, releaseFile),
			zuluRelease)
		calls := 0
		rd := reader{base: home, home: true, proceed: func() bool { calls++; return calls <= 1 }}
		rows, _, done, stopped := rd.runtime(intellij, filepath.Join(".jdks", "jdk-17", bundleHome),
			true)
		if len(rows) != 0 || done || !stopped {
			t.Errorf("rows %+v done %v stopped %v, want no row and a stop", rows, done, stopped)
		}
	})
	t.Run("a Contents/Home link lookup", func(t *testing.T) {
		if os.Geteuid() == 0 {
			t.Skip("a privileged account opens a directory with no permissions")
		}
		mise := homeLocations("darwin")[4]
		home := filepath.Join(t.TempDir(), "alice")
		top := filepath.Join(home, mise.folder, "temurin-21")
		testutil.WriteFile(t, filepath.Join(top, releaseFile), zuluRelease)
		testutil.WriteFile(t, filepath.Join(top, "Contents", plistFile),
			`<plist version="1.0"><dict><key>CFBundleVersion</key><string>13</string></dict></plist>`)
		if err := os.Symlink(top, filepath.Join(top, bundleHome)); err != nil {
			t.Skipf("symlinks unavailable here: %v", err)
		}
		// A Contents that cannot be opened makes the lookup report a finding, so a lookup after the
		// stop shows.
		if err := os.Chmod(filepath.Join(top, "Contents"), 0); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.Chmod(filepath.Join(top, "Contents"), 0o755) })
		// The calls: one before the release file and one before the probe of the Contents.
		calls := 0
		rd := reader{base: home, home: true, proceed: func() bool { calls++; return calls <= 2 }}
		rows, _, done, stopped := rd.runtime(mise, filepath.Join(mise.folder, "temurin-21"), false)
		if len(rows) != 1 || !rows[0].Entry.Found || rows[0].ScanComplete || !done || !stopped {
			t.Errorf("rows %+v done %v stopped %v, want the runtime incomplete with no lookup", rows,
				done, stopped)
		}
	})
	t.Run("a forwarded Contents/Home", func(t *testing.T) {
		gradle := homeLocations("darwin")[1]
		home := filepath.Join(t.TempDir(), "alice")
		top := filepath.Join(home, gradle.folder, "jdk-21")
		testutil.WriteFile(t, filepath.Join(top, "archive", bundleHome, releaseFile), zuluRelease)
		if err := os.Symlink(filepath.Join("archive", "Contents"), filepath.Join(top, "Contents")); err != nil {
			t.Skipf("symlinks unavailable here: %v", err)
		}
		contents := filepath.Join(gradle.folder, "jdk-21", "archive", "Contents")
		saved := seams
		t.Cleanup(func() { seams = saved })
		probed := false
		seams.ProbeProject = func(base, rel string) error {
			probed = probed || rel == contents
			return saved.ProbeProject(base, rel)
		}
		// The eighth call is the one before archive is probed, so the next one is the stop.
		const limit = 8
		calls := 0
		rd := reader{base: home, home: true, proceed: func() bool { calls++; return calls <= limit }}
		rows, stopped := rd.read(gradle)
		if probed || !stopped || len(rows) != 0 {
			t.Errorf("probed %v, stopped %v, rows %+v, want a stop before archive's Contents is "+
				"opened and no rows", probed, stopped, rows)
		}
	})
}

// TestASocketIsNotADirectory: a socket in a folder cannot be opened, and is passed over as a
// file is, not counted as a runtime directory that could not be opened.
func TestASocketIsNotADirectory(t *testing.T) {
	// A socket's path is limited to about a hundred bytes, which a test's own folder can pass.
	home, err := os.MkdirTemp("/tmp", "jr")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(home) })
	testutil.WriteFile(t, filepath.Join(home, ".jdks", "a", releaseFile), zuluRelease)
	listener, err := net.Listen("unix", filepath.Join(home, ".jdks", "s"))
	if err != nil {
		t.Skipf("unix sockets unavailable here: %v", err)
	}
	t.Cleanup(func() { _ = listener.Close() })
	if rows := readFolder(t, home, intellij); len(rows) != 1 || !rows[0].ScanComplete {
		t.Errorf("rows %+v, want the runtime, complete", rows)
	}
}

// TestNestedLinksBesideARuntime: in a nested location, a link beside a subdirectory that has a
// runtime is counted unless it names a path in a directory beside it, as a Zulu archive's
// top-level links do, and subdirectories whose release file is a link are each counted when no
// sibling has a runtime.
func TestNestedLinksBesideARuntime(t *testing.T) {
	gradle := location{kind: locationGradle, folder: filepath.Join(".gradle", "jdks"),
		homes: toolHomes, nested: true}
	for name, testCase := range map[string]struct {
		runtime    bool
		links      map[string]string
		releases   []string
		unfollowed int
	}{
		"an outside link beside a runtime": {runtime: true,
			links: map[string]string{"b": "/nonexistent/runtime"}, unfollowed: 1},
		"links into the runtime's directory": {runtime: true,
			links: map[string]string{"bin": "a/bin", "alias": "a"}, unfollowed: 0},
		"two linked release files and no runtime": {links: map[string]string{},
			releases: []string{"s1", "s2"}, unfollowed: 2},
	} {
		root := t.TempDir()
		home := filepath.Join(root, "alice")
		entry := filepath.Join(home, gradle.folder, "jdk-17")
		if err := os.MkdirAll(entry, 0o755); err != nil {
			t.Fatal(err)
		}
		if testCase.runtime {
			testutil.WriteFile(t, filepath.Join(entry, "a", releaseFile), zuluRelease)
		}
		testutil.WriteFile(t, filepath.Join(root, "outside"), zuluRelease)
		for _, sub := range testCase.releases {
			if err := os.MkdirAll(filepath.Join(entry, sub), 0o755); err != nil {
				t.Fatal(err)
			}
			testCase.links[filepath.Join(sub, releaseFile)] = filepath.Join(root, "outside")
		}
		for link, target := range testCase.links {
			if err := os.Symlink(target, filepath.Join(entry, link)); err != nil {
				t.Skipf("symlinks unavailable here: %v", err)
			}
		}
		got, listed, complete := 0, 0, false
		for _, r := range readFolder(t, home, gradle) {
			if r.Entry.Found {
				listed++
				complete = r.ScanComplete
			}
			if r.Warning.Code == warnLinksNotFollowed {
				got = r.Warning.Count
			}
		}
		if got != testCase.unfollowed || listed != btoi(testCase.runtime) ||
			(testCase.runtime && complete != (testCase.unfollowed == 0)) {
			t.Errorf("%s: %d links counted, %d listed, complete %v, want %d counted", name, got,
				listed, complete, testCase.unfollowed)
		}
	}
}

// TestStrayLinksKeepsAnOutsideLinkTheEarlierCountMissed: the link count strayLinks is given comes
// from an earlier listing, which can miss a forwarding link this listing reads, past a cap or
// written in between. Taking that link from the count must not hide an outside link read here.
func TestStrayLinksKeepsAnOutsideLinkTheEarlierCountMissed(t *testing.T) {
	home := filepath.Join(t.TempDir(), "alice")
	entry := filepath.Join(home, "entry")
	if err := os.MkdirAll(filepath.Join(entry, "a"), 0o755); err != nil {
		t.Fatal(err)
	}
	for name, target := range map[string]string{"bin": "a/bin", "escape": "/nonexistent/jdk"} {
		if err := os.Symlink(target, filepath.Join(entry, name)); err != nil {
			t.Skipf("symlinks unavailable here: %v", err)
		}
	}
	rd := reader{base: home, home: true, proceed: func() bool { return true }}
	count, outside, _, _, _ := rd.strayLinks("entry", []string{"a"}, 1)
	if count != 1 || !slices.Equal(outside, []string{"escape"}) {
		t.Errorf("count %d outside %v, want 1 and [escape]", count, outside)
	}
}

// TestALinkAddedBetweenListingsHidesNoOutsideLink: a runtime directory full to the cap has an
// outside link, zz-link, and a link into its bundle is added before one of the budget checks, each
// in turn. The outside link is there throughout, so whenever the link is added, before, between or
// after the two listings, no runtime is listed complete. Added between them, it puts zz-link past
// the second listing's cap and is itself taken from the first one's count, so entries_truncated is
// the only finding.
//
// Added before the first listing, it can put the bundle past that listing's cap, which falls in the
// order the file system lists entries in, and then entries_truncated is reported with no runtime.
// The two bundles cover both outcomes: tmpfs lists the newest entry first, so the one created first
// is past the cap, and APFS lists by a hash of the name, which puts a002.jdk last.
func TestALinkAddedBetweenListingsHidesNoOutsideLink(t *testing.T) {
	asdf := location{kind: locationAsdf, folder: filepath.Join(".asdf", "installs", "java"),
		homes: toolHomes, nested: true}
	truncated := projectscan.Warning{Code: warnEntriesTruncated, Limit: maxNested}
	for _, loc := range []location{asdf, homeLocations("darwin")[1]} {
		for _, bundle := range []struct {
			name  string
			first bool
		}{{"a.jdk", true}, {"a002.jdk", false}} {
			between := false
			for addAt := 1; ; addAt++ {
				about := fmt.Sprintf("%s, %s, link added at check %d", loc.kind, bundle.name, addAt)
				home := filepath.Join(t.TempDir(), "alice")
				entry := filepath.Join(home, loc.folder, "zulu-17")
				release := filepath.Join(entry, bundle.name, bundleHome, releaseFile)
				if bundle.first {
					testutil.WriteFile(t, release, zuluRelease)
				}
				for index := range maxNested - 2 {
					testutil.WriteFile(t, filepath.Join(entry, fmt.Sprintf("m%02d.txt", index)), "")
				}
				if err := os.Symlink("/nonexistent/jdk", filepath.Join(entry, "zz-link")); err != nil {
					t.Skipf("symlinks unavailable here: %v", err)
				}
				if !bundle.first {
					testutil.WriteFile(t, release, zuluRelease)
				}
				calls := 0
				rd := reader{base: home, home: true, proceed: func() bool {
					if calls++; calls == addAt {
						if err := os.Symlink(filepath.Join(bundle.name, bundleHome, "bin"),
							filepath.Join(entry, "b-link")); err != nil {
							t.Error(err)
						}
					}
					return true
				}}
				rows, _ := rd.read(loc)
				listed := 0
				var findings []projectscan.Warning
				for _, r := range rows {
					if !r.Entry.Found {
						findings = append(findings, r.Warning)
						continue
					}
					listed++
					if r.ScanComplete {
						t.Errorf("%s: the runtime is complete beside an outside link", about)
					}
				}
				if listed == 0 && !slices.Contains(findings, truncated) {
					t.Errorf("%s: findings %+v and no runtime, want entries_truncated", about, findings)
				}
				between = between || listed == 1 && slices.Equal(findings, []projectscan.Warning{truncated})
				if calls < addAt {
					break
				}
			}
			if !between {
				t.Errorf("%s, %s: no check fell between the two listings", loc.kind, bundle.name)
			}
		}
	}
}

// TestGradleZuluBundle: Gradle 8.8 and earlier keep a Zulu macOS archive's top directory below
// the entry, and Gradle 8.9 and later make that directory the entry itself. Either way zulu-8.jdk
// is in it beside a release link, or an empty release file where the tar reader wrote the link as
// a file. The runtime is the bundle's, with its version.
func TestGradleZuluBundle(t *testing.T) {
	gradle := homeLocations("darwin")[1]
	const archive = "zulu8.76.0.17-ca-jdk8.0.402-macosx_aarch64"
	for _, layout := range []string{"8.8", "8.9"} {
		for _, wrapper := range []string{"link", "empty file"} {
			home := filepath.Join(t.TempDir(), "alice")
			top := filepath.Join(home, gradle.folder, archive, archive)
			if layout == "8.9" {
				top = filepath.Join(home, gradle.folder, "azul_systems__inc_-8-aarch64-mac_os_x.2")
			}
			javaHome := filepath.Join(top, "zulu-8.jdk", bundleHome)
			testutil.WriteFile(t, filepath.Join(javaHome, releaseFile), `JAVA_VERSION="1.8.0_402"`)
			if wrapper == "empty file" {
				testutil.WriteFile(t, filepath.Join(top, releaseFile), "")
			} else if err := os.Symlink(filepath.Join("zulu-8.jdk", bundleHome, releaseFile),
				filepath.Join(top, releaseFile)); err != nil {
				t.Skipf("symlinks unavailable here: %v", err)
			}
			rows := readFolder(t, home, gradle)
			if len(rows) != 2 || rows[0].Entry.JavaHome != javaHome ||
				rows[0].Entry.JavaVersion != "1.8.0_402" || rows[1].Warning.Code != warnReleaseLegacy {
				t.Errorf("Gradle %s, %s: rows %+v, want the bundle's runtime and its JDK 8 finding "+
					"only", layout, wrapper, rows)
			}
		}
	}
}

// TestWhatIsBesideAGradleBundleIsReported: on macOS Gradle, a directory one level below an entry
// is listed for its bundles as the entry is listed for its subdirectories. A bundle on a network
// filesystem the home is not on is not read, and a listing past the cap, a bundle whose name is
// not reported and an outside link beside a bundle are each a finding that marks the folder's
// runtime incomplete.
func TestWhatIsBesideAGradleBundleIsReported(t *testing.T) {
	gradle := homeLocations("darwin")[1]
	for name, testCase := range map[string]struct {
		setup  func(t *testing.T, top string)
		listed bool
		// unlisted allows the runtime to be missing, for a listing whose cap falls in directory order.
		unlisted bool
		want     projectscan.Warning
	}{
		"a bundle on a network filesystem": {
			want: projectscan.Warning{Code: warnFolderElsewhere, Class: fsscan.ClassNetworkFilesystem,
				Count: 1}},
		"more entries than the cap": {listed: true, unlisted: true,
			setup: func(t *testing.T, top string) {
				for i := range maxNested {
					testutil.WriteFile(t, filepath.Join(top, fmt.Sprintf("f%03d", i)), "")
				}
			},
			want: projectscan.Warning{Code: warnEntriesTruncated, Limit: maxNested}},
		"a bundle name outside the grammar": {listed: true,
			setup: func(t *testing.T, top string) {
				testutil.WriteFile(t, filepath.Join(top, ".hidden.jdk", bundleHome, releaseFile),
					zuluRelease)
			},
			want: projectscan.Warning{Code: warnEntriesDropped, Count: 1}},
		"an outside link beside the bundle": {listed: true,
			setup: func(t *testing.T, top string) {
				if err := os.Symlink("/nonexistent/outside.jdk", filepath.Join(top, "linked.jdk")); err != nil {
					t.Skipf("symlinks unavailable here: %v", err)
				}
				if err := os.Symlink(filepath.Join("zulu-17.jdk", bundleHome, releaseFile),
					filepath.Join(top, releaseFile)); err != nil {
					t.Fatal(err)
				}
			},
			want: projectscan.Warning{Code: warnLinksNotFollowed, Count: 1}},
	} {
		home := filepath.Join(t.TempDir(), "alice")
		top := filepath.Join(home, gradle.folder, "download", "zulu17-macosx_aarch64")
		bundle := filepath.Join(top, "zulu-17.jdk")
		testutil.WriteFile(t, filepath.Join(bundle, bundleHome, releaseFile), zuluRelease)
		saved := seams
		if testCase.setup != nil {
			testCase.setup(t, top)
		} else {
			mounted, err := filepath.Rel(home, bundle)
			if err != nil {
				t.Fatal(err)
			}
			seams.ProbeProject = func(base, rel string) error {
				if rel == mounted {
					return fsscan.ErrNetworkFilesystem
				}
				return saved.ProbeProject(base, rel)
			}
		}
		rows := readFolder(t, home, gradle)
		seams = saved
		want := 1 + btoi(testCase.listed)
		if testCase.unlisted && len(rows) == 1 {
			want = 1
		}
		if len(rows) != want || rows[want-1].Warning != testCase.want ||
			(want == 2 && (rows[0].Entry.JavaHome != filepath.Join(bundle, bundleHome) ||
				rows[0].ScanComplete)) {
			t.Errorf("%s: rows %+v, want %s the finding %+v", name, rows,
				map[bool]string{true: "the runtime incomplete and", false: "only"}[testCase.listed],
				testCase.want)
		}
	}
}

// TestLinksAmongBundlesInAGradleSubdirectory: on macOS Gradle, in a directory one level below an
// entry, each bundle whose release file is behind a link, and each linked *.jdk, is counted once
// as a link not followed, beside a bundle with a runtime too, and the directory's own release
// file is not read when a bundle was passed over for a link.
func TestLinksAmongBundlesInAGradleSubdirectory(t *testing.T) {
	gradle := homeLocations("darwin")[1]
	for name, testCase := range map[string]struct {
		links  map[string]string
		files  map[string]string
		listed bool
		want   int
		// undecided reports two bundles with a Contents/Home, of which Gradle takes the first.
		undecided bool
	}{
		"a linked bundle beside one with a runtime": {listed: true, want: 1, undecided: true,
			files: map[string]string{filepath.Join("a.jdk", bundleHome, releaseFile): zuluRelease},
			links: map[string]string{filepath.Join("b.jdk", bundleHome, releaseFile): "/nonexistent/release"}},
		"two linked bundles": {want: 2, undecided: true,
			links: map[string]string{
				filepath.Join("a.jdk", bundleHome, releaseFile): "/nonexistent/release",
				filepath.Join("b.jdk", bundleHome, releaseFile): "/nonexistent/release"}},
		"a linked bundle beside an empty wrapper release file": {want: 1,
			files: map[string]string{releaseFile: ""},
			links: map[string]string{filepath.Join("zulu-17.jdk", bundleHome, releaseFile): "/nonexistent/release"}},
		"an outside release link beside an empty bundle": {want: 1,
			files: map[string]string{filepath.Join("empty.jdk", "Contents", "MacOS"): ""},
			links: map[string]string{releaseFile: "/nonexistent/release"}},
		"a linked *.jdk with no bundle beside it": {want: 1,
			links: map[string]string{"zulu-17.jdk": "/nonexistent/zulu-17.jdk"}},
	} {
		home := filepath.Join(t.TempDir(), "alice")
		top := filepath.Join(home, gradle.folder, "azul-17", "zulu17-macosx_aarch64")
		if err := os.MkdirAll(top, 0o755); err != nil {
			t.Fatal(err)
		}
		for rel, content := range testCase.files {
			testutil.WriteFile(t, filepath.Join(top, rel), content)
		}
		for rel, target := range testCase.links {
			if err := os.MkdirAll(filepath.Dir(filepath.Join(top, rel)), 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(target, filepath.Join(top, rel)); err != nil {
				t.Skipf("symlinks unavailable here: %v", err)
			}
		}
		listed, complete := 0, false
		var findings []projectscan.Warning
		for _, r := range readFolder(t, home, gradle) {
			switch {
			case r.Entry.Found:
				listed++
				complete = r.ScanComplete
			case r.Entry.JavaHome == "":
				findings = append(findings, r.Warning)
			default:
				t.Errorf("%s: runtime finding %+v, want none", name, r)
			}
		}
		wantFindings := []projectscan.Warning{{Code: warnLinksNotFollowed, Count: testCase.want}}
		if testCase.undecided {
			wantFindings = append(wantFindings, projectscan.Warning{Code: warnGradleHomeUndecided, Count: 1})
		}
		if listed != btoi(testCase.listed) || complete || !slices.Equal(findings, wantFindings) {
			t.Errorf("%s: %d listed, complete %v, folder findings %+v, want %d listed and %+v",
				name, listed, complete, findings, btoi(testCase.listed), wantFindings)
		}
	}
}

// TestAnAppNameOutsideTheGrammarWithNoRuntimeIsSilent: ~/Applications is shared with other
// software, so an app whose name is outside the grammar is counted in entries_dropped only when it
// holds a runtime, and the runtimes beside it stay complete otherwise.
func TestAnAppNameOutsideTheGrammarWithNoRuntimeIsSilent(t *testing.T) {
	apps := homeLocations("darwin")[6]
	jbr := filepath.Join("Contents", "jbr", bundleHome, releaseFile)
	for _, withRuntime := range []bool{false, true} {
		home := filepath.Join(t.TempDir(), "alice")
		testutil.WriteFile(t, filepath.Join(home, apps.folder, "IntelliJ IDEA.app", jbr), zuluRelease)
		other := filepath.Join(home, apps.folder, "Photo Editor (Beta).app")
		if withRuntime {
			testutil.WriteFile(t, filepath.Join(other, jbr), zuluRelease)
		} else if err := os.MkdirAll(filepath.Join(other, "Contents"), 0o755); err != nil {
			t.Fatal(err)
		}
		rows := readFolder(t, home, apps)
		ok := len(rows) == 1 && rows[0].Entry.Found && rows[0].ScanComplete
		if withRuntime {
			ok = len(rows) == 2 && rows[0].Entry.Found && !rows[0].ScanComplete &&
				rows[1].Warning == (projectscan.Warning{Code: warnEntriesDropped, Count: 1})
		}
		if !ok {
			t.Errorf("other app with a runtime %v: rows %+v", withRuntime, rows)
		}
	}
}

// TestALinkBesideADroppedSubdirectoryIsCounted: in a nested location, an outside link beside a
// subdirectory dropped for its name is counted, as it is beside one with a runtime.
func TestALinkBesideADroppedSubdirectoryIsCounted(t *testing.T) {
	home := filepath.Join(t.TempDir(), "alice")
	gradle := location{kind: locationGradle, folder: filepath.Join(".gradle", "jdks"),
		homes: toolHomes, nested: true}
	entry := filepath.Join(home, gradle.folder, "jdk-17")
	if err := os.MkdirAll(filepath.Join(entry, ".hidden"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("/nonexistent/jdk", filepath.Join(entry, "escape")); err != nil {
		t.Skipf("symlinks unavailable here: %v", err)
	}
	rows := readFolder(t, home, gradle)
	if len(rows) != 2 || rows[0].Warning != (projectscan.Warning{Code: warnEntriesDropped, Count: 1}) ||
		rows[1].Warning != (projectscan.Warning{Code: warnLinksNotFollowed, Count: 1}) {
		t.Errorf("rows %+v, want entries_dropped and java_runtime_links_not_followed, each 1", rows)
	}
}

// TestGradleHomeOrder: on macOS Gradle takes a directory's own Contents/Home first, then the
// Contents/Home of a bundle in it, then the directory itself (getJavaHome in
// DefaultJdkCacheDirectory.java). A shallow home read before the bundle listing ends keeps that
// listing's truncation, a bundle passed over for its storage leaves its empty wrapper release file
// unread, and two directories with a Contents/Home in one directory are two runtimes, which one
// Gradle uses undecided.
func TestGradleHomeOrder(t *testing.T) {
	gradle := homeLocations("darwin")[1]
	type want struct {
		homes []string
		// before are findings listed before finding.
		before  []projectscan.Warning
		finding projectscan.Warning
	}
	for name, testCase := range map[string]struct {
		setup func(t *testing.T, folder string) want
	}{
		"Contents/Home beside a bundle": {func(t *testing.T, folder string) want {
			entry := filepath.Join(folder, "azul_systems__inc_-17-aarch64-mac_os_x.2")
			testutil.WriteFile(t, filepath.Join(entry, bundleHome, releaseFile), zuluRelease)
			testutil.WriteFile(t, filepath.Join(entry, "zulu-17.jdk", bundleHome, releaseFile),
				`JAVA_VERSION="8.0.0"`)
			return want{homes: []string{filepath.Join(entry, bundleHome)}}
		}},
		"the entry beside a bundle with no release file": {func(t *testing.T, folder string) want {
			entry := filepath.Join(folder, "jdk-17")
			testutil.WriteFile(t, filepath.Join(entry, releaseFile), zuluRelease)
			if err := os.MkdirAll(filepath.Join(entry, "pending.jdk"), 0o755); err != nil {
				t.Fatal(err)
			}
			return want{homes: []string{entry}}
		}},
		// A directory past the cap may have the Contents/Home Gradle takes before the directory's
		// own release file, at the entry and one level below it.
		"a release file in a listing past the cap": {func(t *testing.T, folder string) want {
			entry := filepath.Join(folder, "jdk-17")
			testutil.WriteFile(t, filepath.Join(entry, releaseFile), zuluRelease)
			for i := range maxNested {
				testutil.WriteFile(t, filepath.Join(entry, fmt.Sprintf("f%03d", i)), "")
			}
			return want{finding: projectscan.Warning{Code: warnEntriesTruncated, Limit: maxNested}}
		}},
		"a release file one level below an entry in a listing past the cap": {func(t *testing.T, folder string) want {
			top := filepath.Join(folder, "download", "top")
			testutil.WriteFile(t, filepath.Join(top, releaseFile), zuluRelease)
			for i := range maxNested {
				testutil.WriteFile(t, filepath.Join(top, fmt.Sprintf("f%03d", i)), "")
			}
			return want{finding: projectscan.Warning{Code: warnEntriesTruncated, Limit: maxNested}}
		}},
		"a Contents/Home in a listing past the cap": {func(t *testing.T, folder string) want {
			entry := filepath.Join(folder, "jdk-17")
			testutil.WriteFile(t, filepath.Join(entry, bundleHome, releaseFile), zuluRelease)
			for i := range maxNested {
				testutil.WriteFile(t, filepath.Join(entry, fmt.Sprintf("f%03d", i)), "")
			}
			return want{homes: []string{filepath.Join(entry, bundleHome)},
				finding: projectscan.Warning{Code: warnEntriesTruncated, Limit: maxNested}}
		}},
		"a bundle on a network filesystem beside an empty wrapper": {func(t *testing.T, folder string) want {
			top := filepath.Join(folder, "download", "zulu17")
			bundle := filepath.Join(top, "zulu-17.jdk")
			testutil.WriteFile(t, filepath.Join(bundle, bundleHome, releaseFile), zuluRelease)
			testutil.WriteFile(t, filepath.Join(top, releaseFile), "")
			saved := seams
			t.Cleanup(func() { seams = saved })
			seams.ProbeProject = func(base, rel string) error {
				if filepath.Join(base, rel) == bundle {
					return fsscan.ErrNetworkFilesystem
				}
				return saved.ProbeProject(base, rel)
			}
			return want{finding: projectscan.Warning{Code: warnFolderElsewhere,
				Class: fsscan.ClassNetworkFilesystem, Count: 1}}
		}},
		"two bundles in a directory": {func(t *testing.T, folder string) want {
			top := filepath.Join(folder, "download", "archive")
			var homes []string
			for _, name := range []string{"a.jdk", "b.jdk"} {
				testutil.WriteFile(t, filepath.Join(top, name, bundleHome, releaseFile), zuluRelease)
				homes = append(homes, filepath.Join(top, name, bundleHome))
			}
			return want{homes: homes, finding: projectscan.Warning{Code: warnGradleHomeUndecided,
				Count: 1}}
		}},
		// Gradle takes the first directory with a Contents/Home in listing order, which is not
		// established, even when that Contents/Home has no release file.
		"a Contents/Home with no release file beside a runtime": {func(t *testing.T, folder string) want {
			top := filepath.Join(folder, "download", "archive")
			testutil.WriteFile(t, filepath.Join(top, "jdk-17", bundleHome, releaseFile), zuluRelease)
			if err := os.MkdirAll(filepath.Join(top, "other", bundleHome), 0o755); err != nil {
				t.Fatal(err)
			}
			testutil.WriteFile(t, filepath.Join(top, releaseFile), `JAVA_VERSION="8.0.402"`)
			return want{homes: []string{filepath.Join(top, "jdk-17", bundleHome)},
				before:  []projectscan.Warning{{Code: warnHomeNotFound, Count: 1}},
				finding: projectscan.Warning{Code: warnGradleHomeUndecided, Count: 1}}
		}},
		"two entries each with two directories with a Contents/Home": {func(t *testing.T, folder string) want {
			var homes []string
			for _, entry := range []string{"a", "b"} {
				for _, name := range []string{"jdk-17", "jdk-21"} {
					home := filepath.Join(folder, entry, "archive", name, bundleHome)
					testutil.WriteFile(t, filepath.Join(home, releaseFile), zuluRelease)
					homes = append(homes, home)
				}
			}
			return want{homes: homes, finding: projectscan.Warning{Code: warnGradleHomeUndecided,
				Count: 2}}
		}},
		// An entry listed one level further: its own release file is not Gradle's home when a
		// directory in it has a Contents/Home, and two such directories leave it undecided.
		"an entry's release beside a directory's Contents/Home": {func(t *testing.T, folder string) want {
			entry := filepath.Join(folder, "eclipse_adoptium-21-aarch64-mac_os_x.2")
			testutil.WriteFile(t, filepath.Join(entry, releaseFile), `JAVA_VERSION="8.0.402"`)
			testutil.WriteFile(t, filepath.Join(entry, "jdk-21", bundleHome, releaseFile),
				`JAVA_VERSION="21.0.2"`)
			return want{homes: []string{filepath.Join(entry, "jdk-21", bundleHome)}}
		}},
		"an entry with two directories with a Contents/Home": {func(t *testing.T, folder string) want {
			entry := filepath.Join(folder, "eclipse_adoptium-21-aarch64-mac_os_x.2")
			var homes []string
			for _, name := range []string{"jdk-17", "jdk-21"} {
				testutil.WriteFile(t, filepath.Join(entry, name, bundleHome, releaseFile), zuluRelease)
				homes = append(homes, filepath.Join(entry, name, bundleHome))
			}
			return want{homes: homes, finding: projectscan.Warning{Code: warnGradleHomeUndecided,
				Count: 1}}
		}},
		// Gradle 8.8 keeps the archive's top directory below the entry, and getJavaHome takes the
		// Contents/Home of any directory in it before the top directory's own release file.
		"a directory's Contents/Home one level below an entry": {func(t *testing.T, folder string) want {
			top := filepath.Join(folder, "eclipse_adoptium-21-aarch64-mac_os_x", "jdk-21.0.2+13")
			testutil.WriteFile(t, filepath.Join(top, releaseFile), `JAVA_VERSION="8.0.402"`)
			testutil.WriteFile(t, filepath.Join(top, "jdk-21", bundleHome, releaseFile),
				`JAVA_VERSION="21.0.2"`)
			return want{homes: []string{filepath.Join(top, "jdk-21", bundleHome)}}
		}},
		// A *.jdk with no Contents/Home does not hide a directory beside it that has one.
		"a bundle with no Contents/Home beside a directory with one": {func(t *testing.T, folder string) want {
			entry := filepath.Join(folder, "azul_systems__inc_-17-aarch64-mac_os_x.2")
			if err := os.MkdirAll(filepath.Join(entry, "empty.jdk"), 0o755); err != nil {
				t.Fatal(err)
			}
			testutil.WriteFile(t, filepath.Join(entry, "jdk-17", bundleHome, releaseFile), zuluRelease)
			return want{homes: []string{filepath.Join(entry, "jdk-17", bundleHome)}}
		}},
		"the same one level below an entry": {func(t *testing.T, folder string) want {
			top := filepath.Join(folder, "download", "archive")
			if err := os.MkdirAll(filepath.Join(top, "empty.jdk"), 0o755); err != nil {
				t.Fatal(err)
			}
			testutil.WriteFile(t, filepath.Join(top, "jdk-17", bundleHome, releaseFile), zuluRelease)
			return want{homes: []string{filepath.Join(top, "jdk-17", bundleHome)}}
		}},
	} {
		t.Run(name, func(t *testing.T) {
			home := filepath.Join(t.TempDir(), "alice")
			expected := testCase.setup(t, filepath.Join(home, gradle.folder))
			var homes []string
			var findings []projectscan.Warning
			for _, r := range readFolder(t, home, gradle) {
				if r.Entry.Found {
					homes = append(homes, r.Entry.JavaHome)
					if r.ScanComplete != expected.finding.Empty() {
						t.Errorf("row %+v complete %v beside the finding %+v", r, r.ScanComplete,
							expected.finding)
					}
				} else {
					findings = append(findings, r.Warning)
				}
			}
			wantFindings := expected.before
			if !expected.finding.Empty() {
				wantFindings = append(wantFindings, expected.finding)
			}
			if !slices.Equal(homes, expected.homes) || !slices.Equal(findings, wantFindings) {
				t.Errorf("homes %v findings %+v, want %v and %+v", homes, findings, expected.homes,
					wantFindings)
			}
		})
	}
}

// TestEveryOutsideLinkInAGradleEntryIsCounted: an outside link beside a Gradle bundle is counted
// when the bundle is dropped for its name, passed over for its storage or has no release file, and
// each outside link in an entry with no runtime is counted, not the entry once.
func TestEveryOutsideLinkInAGradleEntryIsCounted(t *testing.T) {
	gradle := homeLocations("darwin")[1]
	links := func(count int) projectscan.Warning {
		return projectscan.Warning{Code: warnLinksNotFollowed, Count: count}
	}
	for name, testCase := range map[string]struct {
		bundle  string
		mounted bool
		outside []string
		want    []projectscan.Warning
	}{
		"beside a bundle dropped for its name": {bundle: ".hidden.jdk", outside: []string{"outside"},
			want: []projectscan.Warning{{Code: warnEntriesDropped, Count: 1}, links(1)}},
		"beside a bundle on a network filesystem": {bundle: "zulu-17.jdk", mounted: true,
			outside: []string{"outside"}, want: []projectscan.Warning{links(1),
				{Code: warnFolderElsewhere, Class: fsscan.ClassNetworkFilesystem, Count: 1}}},
		"beside a bundle with no release file": {bundle: "empty.jdk", outside: []string{"outside"},
			want: []projectscan.Warning{links(1)}},
		"two outside links and nothing else": {outside: []string{"a", "b"},
			want: []projectscan.Warning{links(2)}},
	} {
		t.Run(name, func(t *testing.T) {
			home := filepath.Join(t.TempDir(), "alice")
			top := filepath.Join(home, gradle.folder, "download", "zulu17")
			if err := os.MkdirAll(top, 0o755); err != nil {
				t.Fatal(err)
			}
			switch testCase.bundle {
			case "":
				top = filepath.Dir(top)
				if err := os.Remove(filepath.Join(top, "zulu17")); err != nil {
					t.Fatal(err)
				}
			case "empty.jdk":
				if err := os.Mkdir(filepath.Join(top, testCase.bundle), 0o755); err != nil {
					t.Fatal(err)
				}
			default:
				testutil.WriteFile(t, filepath.Join(top, testCase.bundle, bundleHome, releaseFile),
					zuluRelease)
			}
			for _, link := range testCase.outside {
				if err := os.Symlink("/nonexistent/"+link, filepath.Join(top, link)); err != nil {
					t.Skipf("symlinks unavailable here: %v", err)
				}
			}
			if testCase.mounted {
				saved := seams
				t.Cleanup(func() { seams = saved })
				bundle := filepath.Join(top, testCase.bundle)
				seams.ProbeProject = func(base, rel string) error {
					if filepath.Join(base, rel) == bundle {
						return fsscan.ErrNetworkFilesystem
					}
					return saved.ProbeProject(base, rel)
				}
			}
			var findings []projectscan.Warning
			for _, r := range readFolder(t, home, gradle) {
				if r.Entry.Found {
					t.Errorf("row %+v listed, want findings only", r)
				}
				findings = append(findings, r.Warning)
			}
			if !slices.Equal(findings, testCase.want) {
				t.Errorf("findings %+v, want %+v", findings, testCase.want)
			}
		})
	}
}

// topMarker, in a link's text in TestOneRuleForEachGradleDirectory, is replaced by the absolute
// path of the case's top directory.
const topMarker = "<top>"

// TestOneRuleForEachGradleDirectory: a macOS Gradle directory, an entry or a directory one level
// below one, is read by one rule, its own Contents/Home first. A *.jdk directory or an outside
// link named *.jdk makes it a bundled directory, whose own release file is read only when nothing
// in it was passed over, an outside link included. Every outside link in it is counted, beside a
// runtime too, and a refused home of its own is counted, beside a runtime or another finding too,
// unless that link is an outside link or one into a directory beside it. A refused Contents/Home
// of its own keeps its own release file from being read. Links that only point into its
// directories are not counted, so an entry with no runtime and only those links is a directory
// with no release file, in asdf too.
func TestOneRuleForEachGradleDirectory(t *testing.T) {
	gradle := homeLocations("darwin")[1]
	asdf := homeLocations("darwin")[3]
	mise := homeLocations("darwin")[4]
	contentsRelease := filepath.Join(bundleHome, releaseFile)
	for name, testCase := range map[string]struct {
		loc   location
		top   string
		files map[string]string
		dirs  []string
		links map[string]string
		// homes are the listed runtimes relative to top, each incomplete when findings is set.
		homes    []string
		findings []projectscan.Warning
	}{
		"8.9: a linked bundle beside an empty wrapper release file": {loc: gradle, top: "azul-17",
			files:    map[string]string{releaseFile: ""},
			links:    map[string]string{"zulu-17.jdk": "/nonexistent/zulu-17.jdk"},
			findings: []projectscan.Warning{{Code: warnLinksNotFollowed, Count: 1}}},
		"8.8: a linked bundle beside an empty wrapper release file": {loc: gradle,
			top:      filepath.Join("azul-17", "archive"),
			files:    map[string]string{releaseFile: ""},
			links:    map[string]string{"zulu-17.jdk": "/nonexistent/zulu-17.jdk"},
			findings: []projectscan.Warning{{Code: warnLinksNotFollowed, Count: 1}}},
		"8.9: a linked bundle beside an empty bundle and a wrapper": {loc: gradle, top: "azul-17",
			files: map[string]string{releaseFile: ""}, dirs: []string{"empty.jdk"},
			links:    map[string]string{"zulu-17.jdk": "/nonexistent/zulu-17.jdk"},
			findings: []projectscan.Warning{{Code: warnLinksNotFollowed, Count: 1}}},
		"8.8: a linked bundle beside an empty bundle and a wrapper": {loc: gradle,
			top:   filepath.Join("download", "zulu17"),
			files: map[string]string{releaseFile: ""}, dirs: []string{"empty.jdk"},
			links:    map[string]string{"zulu-17.jdk": "/nonexistent/zulu-17.jdk"},
			findings: []projectscan.Warning{{Code: warnLinksNotFollowed, Count: 1}}},
		"8.9: an outside link beside the entry's own Contents/Home": {loc: gradle, top: "azul-17",
			files: map[string]string{contentsRelease: zuluRelease,
				filepath.Join("zulu-17.jdk", contentsRelease): zuluRelease},
			links:    map[string]string{"linked.jdk": "/nonexistent/outside.jdk"},
			homes:    []string{bundleHome},
			findings: []projectscan.Warning{{Code: warnLinksNotFollowed, Count: 1}}},
		// Gradle follows a link to a directory whatever its name, so the directory's own release
		// file is undecided.
		"8.9: an outside link beside the entry's own release file": {loc: gradle, top: "jdk-17",
			files:    map[string]string{releaseFile: zuluRelease},
			links:    map[string]string{"escape": "/nonexistent/jdk"},
			findings: []projectscan.Warning{{Code: warnLinksNotFollowed, Count: 1}}},
		"8.8: an outside link beside the directory's own release file": {loc: gradle,
			top:      filepath.Join("download", "top"),
			files:    map[string]string{releaseFile: `JAVA_VERSION="17.0.6"`},
			links:    map[string]string{"runtime": "/nonexistent/other-runtime"},
			findings: []projectscan.Warning{{Code: warnLinksNotFollowed, Count: 1}}},
		"8.8: a link below a directory with a Contents/Home beside the directory's release file": {
			loc: gradle, top: filepath.Join("download", "top"),
			files: map[string]string{releaseFile: `JAVA_VERSION="8.0.402"`,
				filepath.Join("a", "jdk-21", contentsRelease): zuluRelease},
			links:    map[string]string{"current": filepath.Join("a", "jdk-21")},
			findings: []projectscan.Warning{{Code: warnLinksNotFollowed, Count: 1}}},
		"8.8: a link to a directory with no Contents/Home beside the directory's release file": {
			loc: gradle, top: filepath.Join("download", "top"),
			files: map[string]string{releaseFile: zuluRelease,
				filepath.Join("a", "jdk-21", releaseFile): zuluRelease},
			links: map[string]string{"current": filepath.Join("a", "jdk-21")},
			homes: []string{"."}},
		"8.8: an outside link beside a refused Contents/Home release": {loc: gradle,
			top:      filepath.Join("download", "top"),
			links:    map[string]string{"other": "/nonexistent/other", contentsRelease: "/nonexistent/release"},
			findings: []projectscan.Warning{{Code: warnLinksNotFollowed, Count: 2}}},
		"8.9: an outside link beside a refused Contents/Home release": {loc: gradle, top: "top",
			links:    map[string]string{"other": "/nonexistent/other", contentsRelease: "/nonexistent/release"},
			findings: []projectscan.Warning{{Code: warnLinksNotFollowed, Count: 2}}},
		"8.9: an outside link and an empty bundle beside a refused Contents/Home release": {
			loc: gradle, top: "top", dirs: []string{"empty.jdk"},
			links:    map[string]string{"other": "/nonexistent/other", contentsRelease: "/nonexistent/release"},
			findings: []projectscan.Warning{{Code: warnLinksNotFollowed, Count: 2}}},
		// The own Contents/Home is Gradle's home, so nothing else in the directory is read.
		"8.9: a dropped bundle beside a refused Contents/Home release": {loc: gradle, top: "top",
			dirs:     []string{".hidden.jdk"},
			links:    map[string]string{contentsRelease: "/nonexistent/release"},
			findings: []projectscan.Warning{{Code: warnLinksNotFollowed, Count: 1}}},
		"8.9: a refused Contents/Home beside an empty bundle and a release file": {loc: gradle,
			top: "top", files: map[string]string{releaseFile: zuluRelease},
			dirs:     []string{"empty.jdk", "Contents"},
			links:    map[string]string{bundleHome: "/nonexistent/jdk-21"},
			findings: []projectscan.Warning{{Code: warnLinksNotFollowed, Count: 1}}},
		"8.8: a refused Contents/Home beside an empty bundle and a release file": {loc: gradle,
			top: filepath.Join("download", "top"), files: map[string]string{releaseFile: zuluRelease},
			dirs:     []string{"empty.jdk", "Contents"},
			links:    map[string]string{bundleHome: "/nonexistent/jdk-21"},
			findings: []projectscan.Warning{{Code: warnLinksNotFollowed, Count: 1}}},
		"8.9: a refused Contents/Home beside a bundle with a runtime": {loc: gradle, top: "top",
			files:    map[string]string{filepath.Join("zulu-17.jdk", contentsRelease): zuluRelease},
			dirs:     []string{"Contents"},
			links:    map[string]string{bundleHome: "/nonexistent/jdk-21"},
			findings: []projectscan.Warning{{Code: warnLinksNotFollowed, Count: 1}}},
		"8.9: Contents/Home before the directory's own release file": {loc: gradle, top: "jdk-21",
			files: map[string]string{releaseFile: "", contentsRelease: zuluRelease},
			homes: []string{bundleHome}},
		"8.8: a Contents link into the bundle beside an outside link": {loc: gradle,
			top: filepath.Join("download", "zulu17"), dirs: []string{"zulu-17.jdk"},
			links: map[string]string{"Contents": filepath.Join("zulu-17.jdk", "Contents"),
				"other": "/nonexistent/other"},
			findings: []projectscan.Warning{{Code: warnLinksNotFollowed, Count: 1}}},
		"8.9: an outside Contents link beside the entry's own release file": {loc: gradle,
			top: "jdk-17", files: map[string]string{releaseFile: zuluRelease},
			links:    map[string]string{"Contents": "/nonexistent/outside/Contents"},
			findings: []projectscan.Warning{{Code: warnLinksNotFollowed, Count: 1}}},
		"8.8: an outside Contents link beside the directory's own release file": {loc: gradle,
			top: filepath.Join("jdk-17", "jdk-17"), files: map[string]string{releaseFile: zuluRelease},
			links:    map[string]string{"Contents": "/nonexistent/outside/Contents"},
			findings: []projectscan.Warning{{Code: warnLinksNotFollowed, Count: 1}}},
		"8.9: an outside Contents link beside a subdirectory with a runtime": {loc: gradle,
			top: "jdk-17", files: map[string]string{filepath.Join("sub", releaseFile): zuluRelease},
			links:    map[string]string{"Contents": "/nonexistent/outside/Contents"},
			findings: []projectscan.Warning{{Code: warnLinksNotFollowed, Count: 1}}},
		"8.9: a Contents/Home link back to the entry": {loc: gradle,
			top: "eclipse_adoptium-21-aarch64-mac_os_x.2", files: map[string]string{releaseFile: zuluRelease},
			dirs: []string{"Contents"}, links: map[string]string{bundleHome: ".."}, homes: []string{"."}},
		"8.9: mise's absolute Contents/Home link to the entry": {loc: gradle, top: "temurin-21",
			files: map[string]string{releaseFile: zuluRelease}, dirs: []string{"Contents"},
			links: map[string]string{bundleHome: topMarker}, homes: []string{"."}},
		"8.8: a Contents/Home link back to the directory beside a sibling runtime": {loc: gradle,
			top: "entry", files: map[string]string{filepath.Join("a", releaseFile): zuluRelease,
				filepath.Join("b", releaseFile): zuluRelease},
			dirs:  []string{filepath.Join("a", "Contents")},
			links: map[string]string{filepath.Join("a", bundleHome): ".."}, homes: []string{"a"}},
		"8.9: mise's absolute Contents/Home link with a trailing separator": {loc: gradle,
			top: "temurin-21", files: map[string]string{releaseFile: zuluRelease}, dirs: []string{"Contents"},
			links: map[string]string{bundleHome: topMarker + "/./"}, homes: []string{"."}},
		"8.9: a Contents/Home link back to the entry through a . element": {loc: gradle,
			top: "jdk-21", files: map[string]string{releaseFile: zuluRelease}, dirs: []string{"Contents"},
			links: map[string]string{bundleHome: "./../."}, homes: []string{"."}},
		"8.8: mise's absolute Contents/Home link to the directory": {loc: gradle,
			top: filepath.Join("download", "temurin-21"), files: map[string]string{releaseFile: zuluRelease},
			dirs: []string{"Contents"}, links: map[string]string{bundleHome: topMarker},
			homes: []string{"."}},
		"8.9: a Contents/Home link back to an entry whose release file links outside": {loc: gradle,
			top: "temurin-21", dirs: []string{"Contents"},
			links:    map[string]string{bundleHome: "..", releaseFile: "/nonexistent/outside-release"},
			findings: []projectscan.Warning{{Code: warnLinksNotFollowed, Count: 1}}},
		"8.8: a Contents/Home link back to a directory whose release file links outside": {
			loc: gradle, top: filepath.Join("download", "temurin-21"), dirs: []string{"Contents"},
			links:    map[string]string{bundleHome: "..", releaseFile: "/nonexistent/outside-release"},
			findings: []projectscan.Warning{{Code: warnLinksNotFollowed, Count: 1}}},
		"8.9: a Contents/Home link back to an entry with no release file": {loc: gradle,
			top: "jdk-21", files: map[string]string{filepath.Join("sub", releaseFile): zuluRelease},
			dirs: []string{"Contents"}, links: map[string]string{bundleHome: ".."},
			findings: []projectscan.Warning{{Code: warnHomeNotFound, Count: 1}}},
		"8.9: a Contents/Home link back to a Zulu entry whose release file is the bundle's": {
			loc: gradle, top: "azul-17",
			files: map[string]string{filepath.Join("zulu-17.jdk", contentsRelease): zuluRelease},
			dirs:  []string{"Contents"},
			links: map[string]string{bundleHome: "..",
				releaseFile: filepath.Join("zulu-17.jdk", contentsRelease)},
			homes: []string{filepath.Join("zulu-17.jdk", bundleHome)}},
		"8.9: a Contents/Home link back to an entry whose release file is a subdirectory's": {
			loc: gradle, top: "azul-17",
			files: map[string]string{filepath.Join("archive", contentsRelease): zuluRelease},
			dirs:  []string{"Contents"},
			links: map[string]string{bundleHome: "..",
				releaseFile: filepath.Join("archive", contentsRelease)},
			homes: []string{filepath.Join("archive", bundleHome)}},
		"8.8: a Contents/Home link back to a directory whose release file is a subdirectory's": {
			loc: gradle, top: filepath.Join("download", "top"),
			files: map[string]string{filepath.Join("archive", contentsRelease): zuluRelease},
			dirs:  []string{"Contents"},
			links: map[string]string{bundleHome: "..",
				releaseFile: filepath.Join("archive", contentsRelease)},
			homes: []string{filepath.Join("archive", bundleHome)}},
		"8.9: a Contents/Home link into a subdirectory": {loc: gradle, top: "jdk-21",
			files:    map[string]string{filepath.Join("Contents", "Real", releaseFile): zuluRelease},
			links:    map[string]string{bundleHome: "Real"},
			findings: []projectscan.Warning{{Code: warnLinksNotFollowed, Count: 1}}},
		"8.9: a Contents/Home link into a subdirectory with no release file beside a release file": {
			loc: gradle, top: "jdk-21", files: map[string]string{releaseFile: zuluRelease},
			dirs:     []string{filepath.Join("Contents", "Real")},
			links:    map[string]string{bundleHome: "Real"},
			findings: []projectscan.Warning{{Code: warnLinksNotFollowed, Count: 1}}},
		"8.9: a Contents/Home link to a name with no release file beside a subdirectory": {
			loc: gradle, top: "jdk-21",
			files: map[string]string{releaseFile: zuluRelease,
				filepath.Join("archive", releaseFile): zuluRelease},
			dirs:     []string{"Contents"},
			links:    map[string]string{bundleHome: "notahome"},
			findings: []projectscan.Warning{{Code: warnLinksNotFollowed, Count: 1}}},
		"8.9: a Contents/Home link to a hidden directory beside it": {loc: gradle, top: "jdk-21",
			files:    map[string]string{filepath.Join("Contents", ".real", releaseFile): zuluRelease},
			links:    map[string]string{bundleHome: ".real"},
			findings: []projectscan.Warning{{Code: warnLinksNotFollowed, Count: 1}}},
		"8.9: a Contents/Home link to a hidden directory in the entry": {loc: gradle, top: "jdk-21",
			files:    map[string]string{filepath.Join(".hidden", releaseFile): zuluRelease},
			dirs:     []string{"Contents"},
			links:    map[string]string{bundleHome: filepath.Join("..", ".hidden")},
			findings: []projectscan.Warning{{Code: warnLinksNotFollowed, Count: 1}}},
		"8.9: a Contents/Home link to a name outside the grammar": {loc: gradle, top: "jdk-21",
			files: map[string]string{
				filepath.Join("Contents", "Real JDK (old)", releaseFile): zuluRelease},
			links:    map[string]string{bundleHome: "Real JDK (old)"},
			findings: []projectscan.Warning{{Code: warnLinksNotFollowed, Count: 1}}},
		// Gradle follows the link to the bundle beside it, which is read in its place.
		"8.9: a Contents/Home link into a bundle": {loc: gradle, top: "jdk-21",
			files: map[string]string{filepath.Join("zulu-21.jdk", contentsRelease): zuluRelease},
			dirs:  []string{"Contents"},
			links: map[string]string{bundleHome: "../zulu-21.jdk/Contents/Home"},
			homes: []string{filepath.Join("zulu-21.jdk", bundleHome)}},
		"8.8: a Contents/Home link into a bundle": {loc: gradle,
			top:   filepath.Join("download", "top"),
			files: map[string]string{filepath.Join("zulu-21.jdk", contentsRelease): zuluRelease},
			dirs:  []string{"Contents"},
			links: map[string]string{bundleHome: "../zulu-21.jdk/./Contents/Home"},
			homes: []string{filepath.Join("zulu-21.jdk", bundleHome)}},
		"8.9: an absolute Contents/Home link into a bundle": {loc: gradle, top: "jdk-21",
			files: map[string]string{filepath.Join("zulu-21.jdk", contentsRelease): zuluRelease},
			dirs:  []string{"Contents"},
			links: map[string]string{bundleHome: topMarker + "/zulu-21.jdk/Contents/Home"},
			homes: []string{filepath.Join("zulu-21.jdk", bundleHome)}},
		"8.9: a Contents/Home link into a bundle with no release file": {loc: gradle,
			top: "jdk-21", dirs: []string{"Contents", filepath.Join("zulu-21.jdk", bundleHome)},
			links:    map[string]string{bundleHome: "../zulu-21.jdk/Contents/Home"},
			findings: []projectscan.Warning{{Code: warnHomeNotFound, Count: 1}}},
		// A link to a bundle with no Contents/Home leads nowhere, so Gradle goes on to the
		// directory itself.
		"8.9: a Contents/Home link into a bundle with no Contents/Home": {loc: gradle,
			top: "jdk-21", files: map[string]string{releaseFile: zuluRelease},
			dirs:  []string{"Contents", "zulu-21.jdk"},
			links: map[string]string{bundleHome: "../zulu-21.jdk/Contents/Home"},
			homes: []string{"."}},
		"8.9: a Contents/Home link into a bundle that is not there": {loc: gradle, top: "jdk-21",
			files: map[string]string{releaseFile: zuluRelease}, dirs: []string{"Contents"},
			links:    map[string]string{bundleHome: "../zulu-21.jdk/Contents/Home"},
			findings: []projectscan.Warning{{Code: warnLinksNotFollowed, Count: 1}}},
		"8.9: a Contents/Home link into a bundle whose name is outside the grammar": {
			loc: gradle, top: "jdk-21",
			files:    map[string]string{filepath.Join(".hidden.jdk", contentsRelease): zuluRelease},
			dirs:     []string{"Contents"},
			links:    map[string]string{bundleHome: "../.hidden.jdk/Contents/Home"},
			findings: []projectscan.Warning{{Code: warnLinksNotFollowed, Count: 1}}},
		"8.9: a Contents/Home link into a bundle's Contents": {loc: gradle, top: "jdk-21",
			files:    map[string]string{filepath.Join("zulu-21.jdk", contentsRelease): zuluRelease},
			dirs:     []string{"Contents"},
			links:    map[string]string{bundleHome: "../zulu-21.jdk/Contents"},
			findings: []projectscan.Warning{{Code: warnLinksNotFollowed, Count: 1}}},
		"8.9: a Contents/Home link to a bundle's own directory": {loc: gradle, top: "jdk-21",
			files:    map[string]string{filepath.Join("zulu-21.jdk", releaseFile): zuluRelease},
			dirs:     []string{"Contents"},
			links:    map[string]string{bundleHome: filepath.Join("..", "zulu-21.jdk")},
			findings: []projectscan.Warning{{Code: warnLinksNotFollowed, Count: 1}}},
		"8.9: a Contents/Home link to a forwarding link into a subdirectory": {loc: gradle,
			top: "jdk-21",
			files: map[string]string{releaseFile: zuluRelease,
				filepath.Join("other", "sub", releaseFile): zuluRelease},
			dirs: []string{"Contents"},
			links: map[string]string{bundleHome: filepath.Join("..", "fwd"),
				"fwd": filepath.Join("other", "sub")},
			findings: []projectscan.Warning{{Code: warnLinksNotFollowed, Count: 1}}},
		"8.9: an absolute Contents/Home link to the folder the entry is in": {loc: gradle,
			top: "jdk-21", files: map[string]string{releaseFile: zuluRelease}, dirs: []string{"Contents"},
			links:    map[string]string{bundleHome: topMarker + "/.."},
			findings: []projectscan.Warning{{Code: warnLinksNotFollowed, Count: 1}}},
		"8.9: an absolute Contents/Home link back to the entry through a .. element": {loc: gradle,
			top: "jdk-21", files: map[string]string{releaseFile: zuluRelease}, dirs: []string{"Contents"},
			links:    map[string]string{bundleHome: topMarker + "/Contents/.."},
			findings: []projectscan.Warning{{Code: warnLinksNotFollowed, Count: 1}}},
		"8.9: a Contents/Home link out of the entry": {loc: gradle, top: "jdk-21",
			files: map[string]string{releaseFile: zuluRelease}, dirs: []string{"Contents"},
			links:    map[string]string{bundleHome: filepath.Join("..", "..", "other")},
			findings: []projectscan.Warning{{Code: warnLinksNotFollowed, Count: 1}}},
		"8.9: a Contents/Home link to itself": {loc: gradle, top: "jdk-21",
			files: map[string]string{releaseFile: zuluRelease}, dirs: []string{"Contents"},
			links:    map[string]string{bundleHome: "Home"},
			findings: []projectscan.Warning{{Code: warnLinksNotFollowed, Count: 1}}},
		"8.9: a Contents/Home link through another element back to the entry": {loc: gradle,
			top: "jdk-21", files: map[string]string{releaseFile: zuluRelease},
			dirs:     []string{"Contents", filepath.Join("Contents", "MacOS")},
			links:    map[string]string{bundleHome: "MacOS/../.."},
			findings: []projectscan.Warning{{Code: warnLinksNotFollowed, Count: 1}}},
		"8.9: a Contents link to a subdirectory's Contents beside a wrapper release file": {
			loc: gradle, top: "jdk-21",
			files: map[string]string{releaseFile: zuluRelease,
				filepath.Join("archive", contentsRelease): zuluRelease},
			links: map[string]string{"Contents": filepath.Join("archive", "Contents")},
			homes: []string{filepath.Join("archive", bundleHome)}},
		"8.9: an absolute Contents link to a subdirectory's Contents beside a wrapper release file": {
			loc: gradle, top: "jdk-21",
			files: map[string]string{releaseFile: zuluRelease,
				filepath.Join("archive", contentsRelease): zuluRelease},
			links: map[string]string{"Contents": topMarker + "/archive/Contents"},
			homes: []string{filepath.Join("archive", bundleHome)}},
		"8.9: a Contents link deeper into a subdirectory beside a wrapper release file": {
			loc: gradle, top: "jdk-21",
			files: map[string]string{releaseFile: zuluRelease,
				filepath.Join("archive", "deeper", contentsRelease): zuluRelease},
			links:    map[string]string{"Contents": filepath.Join("archive", "deeper", "Contents")},
			findings: []projectscan.Warning{{Code: warnLinksNotFollowed, Count: 1}}},
		"8.8: a Contents link to a subdirectory's Contents beside the directory's release file": {
			loc: gradle, top: filepath.Join("download", "top"),
			files: map[string]string{releaseFile: zuluRelease,
				filepath.Join("archive", contentsRelease): zuluRelease},
			links: map[string]string{"Contents": filepath.Join("archive", "Contents")},
			homes: []string{filepath.Join("archive", bundleHome)}},
		"8.8: a Contents link to a subdirectory's Contents": {loc: gradle,
			top:   filepath.Join("vendor-21", "inner"),
			files: map[string]string{filepath.Join("jdk-21.0.2+13", contentsRelease): zuluRelease},
			links: map[string]string{"Contents": filepath.Join("jdk-21.0.2+13", "Contents")},
			homes: []string{filepath.Join("jdk-21.0.2+13", bundleHome)}},
		"8.8: a Contents link deeper into a subdirectory beside the directory's release file": {
			loc: gradle, top: filepath.Join("download", "top"),
			files: map[string]string{releaseFile: zuluRelease,
				filepath.Join("archive", "deeper", contentsRelease): zuluRelease},
			links:    map[string]string{"Contents": filepath.Join("archive", "deeper", "Contents")},
			findings: []projectscan.Warning{{Code: warnLinksNotFollowed, Count: 1}}},
		"8.9: a Contents link to a subdirectory's Contents beside a bundle": {loc: gradle,
			top: "jdk-21",
			files: map[string]string{filepath.Join("archive", contentsRelease): zuluRelease,
				filepath.Join("zulu-17.jdk", contentsRelease): zuluRelease},
			links: map[string]string{"Contents": filepath.Join("archive", "Contents")},
			homes: []string{filepath.Join("archive", bundleHome)}},
		"8.9: a Contents link to an empty bundle's Contents beside a wrapper release file": {
			loc: gradle, top: "entry", files: map[string]string{releaseFile: zuluRelease},
			dirs:     []string{filepath.Join("zulu-17.jdk", bundleHome)},
			links:    map[string]string{"Contents": filepath.Join("zulu-17.jdk", "Contents")},
			findings: []projectscan.Warning{{Code: warnHomeNotFound, Count: 1}}},
		"8.8: a Contents link to an empty bundle's Contents beside a wrapper release file": {
			loc: gradle, top: filepath.Join("download", "entry"),
			files:    map[string]string{releaseFile: zuluRelease},
			dirs:     []string{filepath.Join("zulu-17.jdk", bundleHome)},
			links:    map[string]string{"Contents": filepath.Join("zulu-17.jdk", "Contents")},
			findings: []projectscan.Warning{{Code: warnHomeNotFound, Count: 1}}},
		"8.8: a release link into a subdirectory's Contents/Home": {loc: gradle,
			top:   filepath.Join("download", "top"),
			files: map[string]string{filepath.Join("jdk-21", contentsRelease): zuluRelease},
			links: map[string]string{releaseFile: filepath.Join("jdk-21", contentsRelease)},
			homes: []string{filepath.Join("jdk-21", bundleHome)}},
		"8.9: a release link deeper into a subdirectory beside its own release file": {loc: gradle,
			top: "jdk-21",
			files: map[string]string{filepath.Join("a", releaseFile): zuluRelease,
				filepath.Join("a", "extra", releaseFile): zuluRelease},
			links:    map[string]string{releaseFile: filepath.Join("a", "extra", releaseFile)},
			findings: []projectscan.Warning{{Code: warnLinksNotFollowed, Count: 1}}},
		"asdf: a release link deeper into a subdirectory beside its own release file": {loc: asdf,
			top: "temurin-21",
			files: map[string]string{filepath.Join("a", releaseFile): zuluRelease,
				filepath.Join("a", "extra", releaseFile): zuluRelease},
			links:    map[string]string{releaseFile: filepath.Join("a", "extra", releaseFile)},
			homes:    []string{"a"},
			findings: []projectscan.Warning{{Code: warnLinksNotFollowed, Count: 1}}},
		"mise: a Contents link deeper into a subdirectory beside another runtime": {loc: mise,
			top: "jdk-21",
			files: map[string]string{filepath.Join("archive", "deeper", contentsRelease): zuluRelease,
				filepath.Join("other", releaseFile): zuluRelease},
			links:    map[string]string{"Contents": filepath.Join("archive", "deeper", "Contents")},
			homes:    []string{"other"},
			findings: []projectscan.Warning{{Code: warnLinksNotFollowed, Count: 1}}},
		"mise: a Contents link deeper into a subdirectory": {loc: mise, top: "jdk-21",
			files:    map[string]string{filepath.Join("archive", "deeper", contentsRelease): zuluRelease},
			links:    map[string]string{"Contents": filepath.Join("archive", "deeper", "Contents")},
			findings: []projectscan.Warning{{Code: warnLinksNotFollowed, Count: 1}}},
		"mise: a Contents link to a subdirectory's Contents read at its own release file": {
			loc: mise, top: "jdk-21",
			files: map[string]string{filepath.Join("archive", releaseFile): zuluRelease,
				filepath.Join("archive", contentsRelease): zuluRelease},
			links:    map[string]string{"Contents": filepath.Join("archive", "Contents")},
			homes:    []string{"archive"},
			findings: []projectscan.Warning{{Code: warnLinksNotFollowed, Count: 1}}},
		"mise: Zulu's Contents link to the bundle's Contents": {loc: mise, top: "zulu-17",
			files: map[string]string{filepath.Join("zulu-17.jdk", contentsRelease): zuluRelease},
			links: map[string]string{"Contents": filepath.Join("zulu-17.jdk", "Contents"),
				releaseFile: filepath.Join("zulu-17.jdk", contentsRelease)},
			homes: []string{filepath.Join("zulu-17.jdk", bundleHome)}},
		"linux gradle: a Contents link deeper into a subdirectory beside another runtime": {
			loc: homeLocations("linux")[1], top: "jdk-21",
			files: map[string]string{filepath.Join("archive", "deeper", contentsRelease): zuluRelease,
				filepath.Join("other", releaseFile): zuluRelease},
			links:    map[string]string{"Contents": filepath.Join("archive", "deeper", "Contents")},
			homes:    []string{"other"},
			findings: []projectscan.Warning{{Code: warnLinksNotFollowed, Count: 1}}},
		"asdf: an outside release link beside a bundle's Contents/Home release": {loc: asdf,
			top: "zulu-17", files: map[string]string{filepath.Join("zulu-17.jdk", contentsRelease): zuluRelease},
			links:    map[string]string{filepath.Join("zulu-17.jdk", releaseFile): "/nonexistent/release"},
			homes:    []string{filepath.Join("zulu-17.jdk", bundleHome)},
			findings: []projectscan.Warning{{Code: warnLinksNotFollowed, Count: 1}}},
		"mise: an outside release link beside a subdirectory's Contents/Home release": {loc: mise,
			top: "temurin-21", files: map[string]string{filepath.Join("jdk-21", contentsRelease): zuluRelease},
			links:    map[string]string{filepath.Join("jdk-21", releaseFile): "/nonexistent/release"},
			homes:    []string{filepath.Join("jdk-21", bundleHome)},
			findings: []projectscan.Warning{{Code: warnLinksNotFollowed, Count: 1}}},
		"mise: two refused homes of a subdirectory": {loc: mise, top: "jdk-21",
			dirs: []string{filepath.Join("sub", "Contents")},
			links: map[string]string{filepath.Join("sub", releaseFile): "/nonexistent/a",
				filepath.Join("sub", bundleHome): "/nonexistent/b"},
			findings: []projectscan.Warning{{Code: warnLinksNotFollowed, Count: 2}}},
		"mise: two links of the entry's own deeper into a subdirectory": {loc: mise, top: "jdk-21",
			files: map[string]string{filepath.Join("sub", "extra", releaseFile): zuluRelease,
				filepath.Join("sub", "deeper", contentsRelease): zuluRelease},
			links: map[string]string{releaseFile: filepath.Join("sub", "extra", releaseFile),
				"Contents": filepath.Join("sub", "deeper", "Contents")},
			findings: []projectscan.Warning{{Code: warnLinksNotFollowed, Count: 2}}},
		"mise: a refused Contents/Home beside an outside link, with no runtime": {loc: mise,
			top: "temurin-21", dirs: []string{"Contents"},
			links:    map[string]string{bundleHome: "/nonexistent/home", "other": "/nonexistent/other"},
			findings: []projectscan.Warning{{Code: warnLinksNotFollowed, Count: 2}}},
		"asdf: a forwarding release link into an empty bundle": {loc: asdf, top: "broken-zulu",
			dirs: []string{"zulu-17.jdk"},
			links: map[string]string{releaseFile: filepath.Join("zulu-17.jdk", contentsRelease),
				"bin": filepath.Join("zulu-17.jdk", bundleHome, "bin")},
			findings: []projectscan.Warning{{Code: warnHomeNotFound, Count: 1}}},
		"gradle: a forwarding release link into an empty bundle": {loc: gradle, top: "broken-zulu",
			dirs: []string{"zulu-17.jdk"},
			links: map[string]string{releaseFile: filepath.Join("zulu-17.jdk", contentsRelease),
				"bin": filepath.Join("zulu-17.jdk", bundleHome, "bin")},
			findings: []projectscan.Warning{{Code: warnHomeNotFound, Count: 1}}},
		"asdf: only forwarding links into an empty bundle": {loc: asdf, top: "broken-zulu",
			dirs:     []string{"zulu-17.jdk"},
			links:    map[string]string{"bin": filepath.Join("zulu-17.jdk", bundleHome, "bin")},
			findings: []projectscan.Warning{{Code: warnHomeNotFound, Count: 1}}},
		// getJavaHome takes an existing Contents/Home whether or not it has a release file, and reads
		// nothing else in the directory.
		"8.9: an own Contents/Home with no release file beside the entry's release file": {
			loc: gradle, top: "jdk-21", files: map[string]string{releaseFile: zuluRelease},
			dirs:     []string{bundleHome},
			findings: []projectscan.Warning{{Code: warnHomeNotFound, Count: 1}}},
		"8.9: an own Contents/Home with no release file beside a subdirectory's": {loc: gradle,
			top: "jdk-21", files: map[string]string{filepath.Join("sub", contentsRelease): zuluRelease},
			dirs:     []string{bundleHome},
			findings: []projectscan.Warning{{Code: warnHomeNotFound, Count: 1}}},
		"8.8: an own Contents/Home with no release file beside the directory's release file": {
			loc: gradle, top: filepath.Join("download", "top"),
			files:    map[string]string{releaseFile: zuluRelease},
			dirs:     []string{bundleHome},
			findings: []projectscan.Warning{{Code: warnHomeNotFound, Count: 1}}},
		"8.9: a Contents link into a bundle beside another bundle": {loc: gradle, top: "azul-17",
			files: map[string]string{filepath.Join("zulu-17.jdk", contentsRelease): zuluRelease,
				filepath.Join("other.jdk", contentsRelease): `JAVA_VERSION="8.0.402"`},
			links: map[string]string{"Contents": filepath.Join("zulu-17.jdk", "Contents")},
			homes: []string{filepath.Join("zulu-17.jdk", bundleHome)}},
		"8.9: a Contents/Home link back to an entry with no release file beside two bundles": {
			loc: gradle, top: "azul-17",
			files: map[string]string{filepath.Join("a.jdk", contentsRelease): zuluRelease,
				filepath.Join("b.jdk", contentsRelease): zuluRelease},
			dirs: []string{"Contents"}, links: map[string]string{bundleHome: ".."},
			findings: []projectscan.Warning{{Code: warnHomeNotFound, Count: 1}}},
		"8.9: a Contents link to a subdirectory's Contents beside another subdirectory": {
			loc: gradle, top: "jdk-21",
			files: map[string]string{filepath.Join("archive", contentsRelease): zuluRelease,
				filepath.Join("other", releaseFile): `JAVA_VERSION="17.0.1"`},
			links: map[string]string{"Contents": filepath.Join("archive", "Contents")},
			homes: []string{filepath.Join("archive", bundleHome)}},
		"8.9: a Contents link to a subdirectory's Contents/Home with no release file": {
			loc: gradle, top: "jdk-21",
			files:    map[string]string{filepath.Join("other", releaseFile): `JAVA_VERSION="17.0.1"`},
			dirs:     []string{filepath.Join("archive", bundleHome)},
			links:    map[string]string{"Contents": filepath.Join("archive", "Contents")},
			findings: []projectscan.Warning{{Code: warnHomeNotFound, Count: 1}}},
		"8.9: a Contents link to a subdirectory with no Contents/Home beside a release file": {
			loc: gradle, top: "jdk-21", files: map[string]string{releaseFile: zuluRelease},
			dirs:  []string{"archive"},
			links: map[string]string{"Contents": filepath.Join("archive", "Contents")},
			homes: []string{"."}},
		"8.9: the entry's release file beside a dropped directory with a Contents/Home": {
			loc: gradle, top: "jdk-21",
			files: map[string]string{releaseFile: `JAVA_VERSION="8.0.402"`,
				filepath.Join("bad!jdk", contentsRelease): zuluRelease},
			findings: []projectscan.Warning{{Code: warnEntriesDropped, Count: 1}}},
		"8.8: the directory's release file beside a dropped directory with a Contents/Home": {
			loc: gradle, top: filepath.Join("download", "top"),
			files: map[string]string{releaseFile: `JAVA_VERSION="8.0.402"`,
				filepath.Join("bad!jdk", contentsRelease): zuluRelease},
			findings: []projectscan.Warning{{Code: warnEntriesDropped, Count: 1}}},
		"gradle: only forwarding links into an empty bundle": {loc: gradle,
			top:      filepath.Join("download", "zulu17"),
			dirs:     []string{"zulu-17.jdk"},
			links:    map[string]string{"bin": filepath.Join("zulu-17.jdk", bundleHome, "bin")},
			findings: []projectscan.Warning{{Code: warnHomeNotFound, Count: 1}}},
		// Gradle follows a link to a directory in an order this scan does not establish, so a link
		// whose path has a Contents/Home leaves a home found in step 2 incomplete.
		"8.9: a link below a directory with a Contents/Home beside a directory with one": {
			loc: gradle, top: "mixed",
			files: map[string]string{filepath.Join("jdk-17", contentsRelease): `JAVA_VERSION="17.0.6"`,
				filepath.Join("a", "jdk-21", contentsRelease): `JAVA_VERSION="21.0.2"`},
			links:    map[string]string{"current": filepath.Join("a", "jdk-21")},
			homes:    []string{filepath.Join("jdk-17", bundleHome)},
			findings: []projectscan.Warning{{Code: warnLinksNotFollowed, Count: 1}}},
		"8.8: a link below a directory with a Contents/Home beside a directory with one": {
			loc: gradle, top: filepath.Join("download", "mixed"),
			files: map[string]string{filepath.Join("jdk-17", contentsRelease): `JAVA_VERSION="17.0.6"`,
				filepath.Join("a", "jdk-21", contentsRelease): `JAVA_VERSION="21.0.2"`},
			links:    map[string]string{"current": filepath.Join("a", "jdk-21")},
			homes:    []string{filepath.Join("jdk-17", bundleHome)},
			findings: []projectscan.Warning{{Code: warnLinksNotFollowed, Count: 1}}},
		"8.9: a link to a directory with a Contents/Home beside it": {loc: gradle, top: "jdk-17",
			files:    map[string]string{filepath.Join("jdk-17.0.6", contentsRelease): zuluRelease},
			links:    map[string]string{"current": "jdk-17.0.6"},
			homes:    []string{filepath.Join("jdk-17.0.6", bundleHome)},
			findings: []projectscan.Warning{{Code: warnLinksNotFollowed, Count: 1}}},
		"8.9: an outside link and a link below a directory with a Contents/Home": {loc: gradle,
			top: "jdk-17",
			files: map[string]string{releaseFile: zuluRelease,
				filepath.Join("a", "jdk-21", contentsRelease): zuluRelease},
			links: map[string]string{"current": filepath.Join("a", "jdk-21"),
				"escape": "/nonexistent/jdk"},
			homes:    []string{filepath.Join("a", "jdk-21", bundleHome)},
			findings: []projectscan.Warning{{Code: warnLinksNotFollowed, Count: 2}}},
		"8.9: a Zulu archive's links into its bundle": {loc: gradle, top: "azul-17",
			files: map[string]string{filepath.Join("zulu-17.jdk", contentsRelease): zuluRelease},
			dirs:  []string{filepath.Join("zulu-17.jdk", bundleHome, "bin")},
			links: map[string]string{"bin": filepath.Join("zulu-17.jdk", bundleHome, "bin"),
				releaseFile: filepath.Join("zulu-17.jdk", contentsRelease)},
			homes: []string{filepath.Join("zulu-17.jdk", bundleHome)}},
		// Gradle takes a subdirectory only when its Contents/Home is there, so one whose name is
		// outside the grammar with none leaves the directory's own release file to be read.
		"8.9: an empty directory whose name is outside the grammar beside a release file": {
			loc: gradle, top: "jdk-17", files: map[string]string{releaseFile: zuluRelease},
			dirs: []string{".hidden"}, homes: []string{"."}},
		"8.8: directories with no Contents/Home beside a release file": {loc: gradle,
			top:   filepath.Join("download", "jdk-17.0.6+10"),
			files: map[string]string{releaseFile: zuluRelease},
			dirs:  []string{"legal", ".hidden"}, homes: []string{"."}},
		"8.9: a directory outside the grammar with a Contents/Home beside a release file": {
			loc: gradle, top: "jdk-17", files: map[string]string{releaseFile: zuluRelease},
			dirs:     []string{filepath.Join(".hidden", bundleHome)},
			findings: []projectscan.Warning{{Code: warnEntriesDropped, Count: 1}}},
	} {
		t.Run(name, func(t *testing.T) {
			home := filepath.Join(t.TempDir(), "alice")
			top := filepath.Join(home, testCase.loc.folder, testCase.top)
			for _, dir := range append([]string{"."}, testCase.dirs...) {
				if err := os.MkdirAll(filepath.Join(top, dir), 0o755); err != nil {
					t.Fatal(err)
				}
			}
			for rel, content := range testCase.files {
				testutil.WriteFile(t, filepath.Join(top, rel), content)
			}
			for rel, target := range testCase.links {
				if err := os.MkdirAll(filepath.Dir(filepath.Join(top, rel)), 0o755); err != nil {
					t.Fatal(err)
				}
				target = strings.ReplaceAll(target, topMarker, top)
				if err := os.Symlink(target, filepath.Join(top, rel)); err != nil {
					t.Skipf("symlinks unavailable here: %v", err)
				}
			}
			var homes []string
			var findings []projectscan.Warning
			for _, r := range readFolder(t, home, testCase.loc) {
				switch {
				case r.Entry.Found:
					rel, err := filepath.Rel(top, r.Entry.JavaHome)
					if err != nil {
						t.Fatal(err)
					}
					homes = append(homes, rel)
					if r.ScanComplete != (len(testCase.findings) == 0) {
						t.Errorf("row %+v complete %v beside %+v", r, r.ScanComplete, testCase.findings)
					}
				case r.Entry.JavaHome == "":
					findings = append(findings, r.Warning)
				default:
					t.Errorf("runtime finding %+v, want none", r)
				}
			}
			if !slices.Equal(homes, testCase.homes) || !slices.Equal(findings, testCase.findings) {
				t.Errorf("homes %v findings %+v, want %v and %+v", homes, findings, testCase.homes,
					testCase.findings)
			}
		})
	}
}

// TestAGradleContentsHomeLinkIntoTheEntryIsNotProbedOrRead: on macOS Gradle, a Contents/Home link
// to a directory in the entry other than the entry itself is counted, and the directory it names
// is neither probed for its storage nor read, so one on a network filesystem the home is not on
// is not read either.
func TestAGradleContentsHomeLinkIntoTheEntryIsNotProbedOrRead(t *testing.T) {
	gradle := homeLocations("darwin")[1]
	home := filepath.Join(t.TempDir(), "alice")
	top := filepath.Join(home, gradle.folder, "jdk-21")
	testutil.WriteFile(t, filepath.Join(top, "remote", releaseFile), zuluRelease)
	if err := os.MkdirAll(filepath.Join(top, "Contents"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join("..", "remote"), filepath.Join(top, bundleHome)); err != nil {
		t.Skipf("symlinks unavailable here: %v", err)
	}
	mounted := filepath.Join(gradle.folder, "jdk-21", "remote")
	probed := false
	saved := seams
	seams.ProbeProject = func(base, rel string) error {
		if rel == mounted {
			probed = true
			return fsscan.ErrNetworkFilesystem
		}
		return saved.ProbeProject(base, rel)
	}
	rows := readFolder(t, home, gradle)
	seams = saved
	if probed || len(rows) != 1 || rows[0].Entry.Found ||
		rows[0].Warning != (projectscan.Warning{Code: warnLinksNotFollowed, Count: 1}) {
		t.Errorf("probed %v, rows %+v, want only the link counted", probed, rows)
	}
}

// TestTheInfoPlistOfADirectoryThatIsItsOwnHome: mise moves a macOS bundle's Contents/Home up,
// keeps the rest of Contents, Info.plist included, and links Contents/Home back to the directory.
// The runtime's Info.plist is read from Contents without following the link, in mise's folder and
// on macOS Gradle, and one that cannot be read marks the row incomplete.
func TestTheInfoPlistOfADirectoryThatIsItsOwnHome(t *testing.T) {
	plist, err := os.ReadFile(filepath.Join("testdata", "synthetic", "openjdk-21-macos", plistFile))
	if err != nil {
		t.Fatal(err)
	}
	locations := homeLocations("darwin")
	for _, loc := range []location{locations[1], locations[4]} {
		t.Run(loc.kind, func(t *testing.T) {
			home := filepath.Join(t.TempDir(), "alice")
			top := filepath.Join(home, loc.folder, "temurin-21")
			testutil.WriteFile(t, filepath.Join(top, releaseFile), zuluRelease)
			testutil.WriteFile(t, filepath.Join(top, "Contents", plistFile), string(plist))
			if err := os.Symlink(top, filepath.Join(top, bundleHome)); err != nil {
				t.Skipf("symlinks unavailable here: %v", err)
			}
			rows := readFolder(t, home, loc)
			if len(rows) != 1 || !rows[0].ScanComplete || rows[0].Entry.JavaHome != top ||
				rows[0].Entry.BundleID != "net.java.openjdk.jdk" || rows[0].Entry.BundleVersion != "13" {
				t.Errorf("rows %+v, want the runtime with its Info.plist values, complete", rows)
			}
			if err := os.Chmod(filepath.Join(top, "Contents", plistFile), 0); err != nil {
				t.Fatal(err)
			}
			if os.Geteuid() == 0 {
				t.Skip("root reads a file with no permissions")
			}
			rows = readFolder(t, home, loc)
			if len(rows) != 2 || rows[0].ScanComplete || rows[0].Entry.BundleVersion != "" ||
				rows[1].SourceFile != plistFile || rows[1].Warning.Code != projectscan.WarnSourceUnreadable {
				t.Errorf("rows %+v, want the runtime incomplete and its Info.plist unreadable", rows)
			}
		})
	}
}

// TestAContentsThatCannotBeOpenedLeavesTheInfoPlistUndecided: when a runtime's Contents cannot be
// opened, whether its Contents/Home link names the directory itself, as mise writes it, and so
// whether it has an Info.plist, is undecided, so the runtime is incomplete and the Info.plist is
// reported as not read. A Contents that is not there, or is a file, has no Info.plist, and the
// runtime is complete.
func TestAContentsThatCannotBeOpenedLeavesTheInfoPlistUndecided(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("a privileged account opens a directory with no permissions")
	}
	mise := homeLocations("darwin")[4]
	home := filepath.Join(t.TempDir(), "alice")
	top := filepath.Join(home, mise.folder, "temurin-21")
	testutil.WriteFile(t, filepath.Join(top, releaseFile), zuluRelease)
	rows := readFolder(t, home, mise)
	if len(rows) != 1 || !rows[0].ScanComplete {
		t.Errorf("no Contents: rows %+v, want the runtime complete", rows)
	}
	testutil.WriteFile(t, filepath.Join(top, "Contents"), "")
	rows = readFolder(t, home, mise)
	if len(rows) != 1 || !rows[0].ScanComplete {
		t.Errorf("Contents a file: rows %+v, want the runtime complete", rows)
	}
	if err := os.Remove(filepath.Join(top, "Contents")); err != nil {
		t.Fatal(err)
	}
	testutil.WriteFile(t, filepath.Join(top, "Contents", plistFile),
		`<plist version="1.0"><dict><key>CFBundleVersion</key><string>13</string></dict></plist>`)
	if err := os.Symlink(top, filepath.Join(top, bundleHome)); err != nil {
		t.Skipf("symlinks unavailable here: %v", err)
	}
	if err := os.Chmod(filepath.Join(top, "Contents"), 0); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(filepath.Join(top, "Contents"), 0o755) })
	rows = readFolder(t, home, mise)
	if len(rows) != 2 || !rows[0].Entry.Found || rows[0].ScanComplete ||
		rows[0].Entry.BundleVersion != "" || rows[1].SourceFile != plistFile ||
		rows[1].Warning.Code != projectscan.WarnSourceUnreadable {
		t.Errorf("Contents denied: rows %+v, want the runtime incomplete and its Info.plist not read",
			rows)
	}
}

// TestABundleHomeOrContentsOnAnotherFilesystemIsNotRead: in a home, a bundle's Contents/Home and
// its Contents, and the Contents of a directory that may be its own home, can be mount points
// below the runtime directory that was probed. A probe sees only the filesystem of the directory
// it opens, so each is probed before anything in it is read or looked up. One on a network
// filesystem the home is not on is counted in java_folder_stored_elsewhere and nothing in it is
// read, while one on the home's own storage, and a system folder's, is read wherever it is stored.
func TestABundleHomeOrContentsOnAnotherFilesystemIsNotRead(t *testing.T) {
	elsewhere := projectscan.Warning{Code: warnFolderElsewhere, Class: fsscan.ClassNetworkFilesystem,
		Count: 1}
	darwin := homeLocations("darwin")
	gradle, sdkman, asdf, mise, jabba, apps := darwin[1], darwin[2], darwin[3], darwin[4], darwin[5],
		darwin[6]
	jbr := filepath.Join("Contents", "jbr", bundleHome)
	toBundle := filepath.Join("..", "zulu-17.jdk", bundleHome)
	for name, testCase := range map[string]struct {
		loc location
		// entry is the runtime directory's name, jdk-21 when empty.
		entry string
		// release is the directory with the release file, relative to the entry, Contents/Home
		// when empty.
		release string
		// homeLink makes the entry's Contents/Home a link with this text.
		homeLink string
		// mounted is the only path probed as a network mount, relative to the entry.
		mounted string
		// selfHome makes the entry its own home, as mise writes it, with an Info.plist in Contents.
		selfHome      bool
		home          bool
		storage       fsscan.ErrClass
		wantRuntime   bool
		wantElsewhere bool
	}{
		"an IntelliJ bundle home": {loc: intellij, mounted: bundleHome, home: true,
			wantElsewhere: true},
		"a Gradle directory's own Contents/Home": {loc: gradle, mounted: bundleHome, home: true,
			wantElsewhere: true},
		"an IntelliJ bundle's Contents": {loc: intellij, mounted: "Contents", home: true,
			wantElsewhere: true},
		"a jabba bundle's Contents": {loc: jabba, mounted: "Contents", home: true,
			wantElsewhere: true},
		"an SDKMAN bundle's Contents": {loc: sdkman, mounted: "Contents", home: true,
			wantElsewhere: true},
		"an asdf bundle's Contents": {loc: asdf, mounted: "Contents", home: true,
			wantElsewhere: true},
		"a mise bundle's Contents": {loc: mise, mounted: "Contents", home: true,
			wantElsewhere: true},
		"a Gradle directory's own Contents": {loc: gradle, mounted: "Contents", home: true,
			wantElsewhere: true},
		"an app's runtime Contents": {loc: apps, entry: "IDE.app", release: jbr,
			mounted: filepath.Dir(jbr), home: true, wantElsewhere: true},
		"a Gradle Contents with a Home link into a bundle": {loc: gradle,
			release: filepath.Join("zulu-17.jdk", bundleHome), homeLink: toBundle, mounted: "Contents",
			home: true, wantElsewhere: true},
		"the Contents of a bundle a Gradle Home link leads to": {loc: gradle,
			release: filepath.Join("zulu-17.jdk", bundleHome), homeLink: toBundle,
			mounted: filepath.Join("zulu-17.jdk", "Contents"), home: true, wantElsewhere: true},
		"the Contents of a directory that is its own home": {loc: mise, mounted: "Contents",
			selfHome: true, home: true, wantRuntime: true, wantElsewhere: true},
		"a bundle home on the home's own storage": {loc: intellij, mounted: bundleHome, home: true,
			storage: fsscan.ClassNetworkFilesystem, wantRuntime: true},
		"a bundle's Contents on the home's own storage": {loc: intellij, mounted: "Contents",
			home: true, storage: fsscan.ClassNetworkFilesystem, wantRuntime: true},
		"a bundle home in a system folder": {loc: intellij, mounted: bundleHome, wantRuntime: true},
		"a bundle's Contents in a system folder": {loc: intellij, mounted: "Contents",
			wantRuntime: true},
	} {
		t.Run(name, func(t *testing.T) {
			base := filepath.Join(t.TempDir(), "alice")
			entry := cmp.Or(testCase.entry, "jdk-21")
			top := filepath.Join(base, testCase.loc.folder, entry)
			if testCase.selfHome {
				testutil.WriteFile(t, filepath.Join(top, releaseFile), zuluRelease)
				testutil.WriteFile(t, filepath.Join(top, "Contents", plistFile),
					`<plist version="1.0"><dict><key>CFBundleVersion</key><string>13</string></dict></plist>`)
				if err := os.Symlink(top, filepath.Join(top, bundleHome)); err != nil {
					t.Skipf("symlinks unavailable here: %v", err)
				}
			} else {
				testutil.WriteFile(t, filepath.Join(top, cmp.Or(testCase.release, bundleHome),
					releaseFile), zuluRelease)
			}
			if testCase.homeLink != "" {
				if err := os.MkdirAll(filepath.Join(top, "Contents"), 0o755); err != nil {
					t.Fatal(err)
				}
				if err := os.Symlink(testCase.homeLink, filepath.Join(top, bundleHome)); err != nil {
					t.Skipf("symlinks unavailable here: %v", err)
				}
			}
			mountRel, err := filepath.Rel(base, filepath.Join(top, testCase.mounted))
			if err != nil {
				t.Fatal(err)
			}
			saved := seams
			t.Cleanup(func() { seams = saved })
			// Only a probe of the mount point itself reports the mount's filesystem, as for a
			// directory below it that is a mount of the home's own storage, such as a local
			// Contents/Home in a network Contents.
			seams.ProbeProject = func(probeBase, rel string) error {
				if rel == mountRel {
					return fsscan.ErrNetworkFilesystem
				}
				return saved.ProbeProject(probeBase, rel)
			}
			rd := reader{base: base, home: testCase.home, storage: testCase.storage,
				proceed: func() bool { return true }}
			rows, _ := rd.read(testCase.loc)
			want := btoi(testCase.wantRuntime) + btoi(testCase.wantElsewhere)
			if len(rows) != want ||
				(testCase.wantRuntime && (!rows[0].Entry.Found ||
					rows[0].ScanComplete == testCase.wantElsewhere)) ||
				(testCase.wantElsewhere && rows[want-1].Warning != elsewhere) ||
				(testCase.selfHome && testCase.wantElsewhere && rows[0].Entry.BundleVersion != "") {
				t.Errorf("rows %+v, want runtime %v, complete when nothing is elsewhere, and the "+
					"finding %+v %v", rows, testCase.wantRuntime, elsewhere, testCase.wantElsewhere)
			}
		})
	}
}

// TestARefusedOwnHomeBesideARuntimeInASubdirectoryIsCounted: in a nested location, an entry whose
// own Contents/Home is a link elsewhere, beside a subdirectory with a runtime, has the link
// counted and the runtime incomplete, as it is when the entry has no other runtime.
func TestARefusedOwnHomeBesideARuntimeInASubdirectoryIsCounted(t *testing.T) {
	root := t.TempDir()
	home := filepath.Join(root, "alice")
	mise := homeLocations("darwin")[4]
	entry := filepath.Join(home, mise.folder, "temurin-21")
	testutil.WriteFile(t, filepath.Join(entry, "jdk-21.0.2", releaseFile), zuluRelease)
	testutil.WriteFile(t, filepath.Join(root, "elsewhere", releaseFile), zuluRelease)
	if err := os.MkdirAll(filepath.Join(entry, "Contents"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(root, "elsewhere"), filepath.Join(entry, bundleHome)); err != nil {
		t.Skipf("symlinks unavailable here: %v", err)
	}
	rows := readFolder(t, home, mise)
	if len(rows) != 2 || !rows[0].Entry.Found || rows[0].ScanComplete ||
		rows[0].Entry.JavaHome != filepath.Join(entry, "jdk-21.0.2") ||
		rows[1].Warning.Code != warnLinksNotFollowed || rows[1].Warning.Count != 1 {
		t.Errorf("rows %+v, want the runtime incomplete and one link counted", rows)
	}
}

// TestAGradleDirectoryNotProbedLeavesItsReleaseUndecided: on macOS Gradle, a directory in a Gradle
// directory that is stored elsewhere may have the Contents/Home getJavaHome takes before the
// directory's own release file, so that release file is not read and the directory is counted,
// at the entry and one level below it. A directory is probed for its storage before anything in
// it is opened, one whose name is outside the grammar too.
func TestAGradleDirectoryNotProbedLeavesItsReleaseUndecided(t *testing.T) {
	gradle := homeLocations("darwin")[1]
	elsewhere := projectscan.Warning{Code: warnFolderElsewhere, Class: fsscan.ClassNetworkFilesystem,
		Count: 1}
	for name, testCase := range map[string]struct {
		top, mounted string
		release      bool
		// want is the finding when it is not the storage one: an entry listed one level further
		// drops a name outside the grammar before probing it, and opens nothing in it.
		want projectscan.Warning
	}{
		"an entry's release file beside a mounted directory": {top: "jdk-21", mounted: "remote",
			release: true},
		"a release file one level below an entry beside a mounted directory": {
			top: filepath.Join("download", "top"), mounted: "runtime", release: true},
		"a mounted directory whose name is outside the grammar": {
			top: filepath.Join("download", "archive"), mounted: "bad!name"},
		"an entry's release file beside a mounted directory whose name is outside the grammar": {
			top: "jdk-21", mounted: "bad!name", release: true,
			want: projectscan.Warning{Code: warnEntriesDropped, Count: 1}},
	} {
		t.Run(name, func(t *testing.T) {
			home := filepath.Join(t.TempDir(), "alice")
			top := filepath.Join(home, gradle.folder, testCase.top)
			if testCase.release {
				testutil.WriteFile(t, filepath.Join(top, releaseFile), `JAVA_VERSION="8.0.402"`)
			}
			mounted := filepath.Join(top, testCase.mounted)
			testutil.WriteFile(t, filepath.Join(mounted, bundleHome, releaseFile), zuluRelease)
			saved := seams
			t.Cleanup(func() { seams = saved })
			seams.ProbeProject = func(base, rel string) error {
				if filepath.Join(base, rel) == mounted {
					return fsscan.ErrNetworkFilesystem
				}
				return saved.ProbeProject(base, rel)
			}
			rows := readFolder(t, home, gradle)
			want := elsewhere
			if !testCase.want.Empty() {
				want = testCase.want
			}
			if len(rows) != 1 || rows[0].Entry.Found || rows[0].Warning != want {
				t.Errorf("rows %+v, want only %+v", rows, want)
			}
		})
	}
}

// TestAGradleBudgetStopKeepsTheRowsAlreadyRead: on macOS Gradle, a stop for the budget at any
// point after a directory's Contents/Home was read, before the next directory is listed too,
// keeps that runtime, incomplete, so a row kept with fewer calls is kept with more. The scan
// with no stop lists both runtimes.
func TestAGradleBudgetStopKeepsTheRowsAlreadyRead(t *testing.T) {
	gradle := homeLocations("darwin")[1]
	home := filepath.Join(t.TempDir(), "alice")
	top := filepath.Join(home, gradle.folder, "download", "archive")
	first := filepath.Join(top, "a.jdk", bundleHome)
	second := filepath.Join(top, "b.jdk", bundleHome)
	testutil.WriteFile(t, filepath.Join(first, releaseFile), zuluRelease)
	testutil.WriteFile(t, filepath.Join(second, releaseFile), zuluRelease)
	kept := false
	for limit := 1; ; limit++ {
		calls := 0
		rd := reader{base: home, home: true, proceed: func() bool { calls++; return calls <= limit }}
		rows, stopped := rd.read(gradle)
		listed := func(javaHome string) bool {
			return slices.ContainsFunc(rows, func(r row) bool {
				return r.Entry.Found && r.Entry.JavaHome == javaHome
			})
		}
		found := listed(first)
		if kept && !found {
			t.Errorf("limit %d: rows %+v, want %s kept as with fewer calls", limit, rows, first)
		}
		kept = kept || found
		if stopped && slices.ContainsFunc(rows, func(r row) bool { return r.ScanComplete }) {
			t.Errorf("limit %d: rows %+v, want every row kept at a stop incomplete", limit, rows)
		}
		if !stopped {
			if !found || !listed(second) {
				t.Errorf("limit %d: rows %+v, want %s and %s listed with no stop", limit, rows,
					first, second)
			}
			break
		}
	}
	if !kept {
		t.Errorf("%s never listed", first)
	}
}
