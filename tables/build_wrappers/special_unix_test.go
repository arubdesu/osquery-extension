//go:build unix

package build_wrappers

import (
	"maps"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"testing"

	"github.com/osquery/osquery-go/plugin/table"

	"github.com/macadmins/osquery-extension/pkg/devclients"
	"github.com/macadmins/osquery-extension/pkg/fsscan"
	"github.com/macadmins/osquery-extension/pkg/projectscan"
	"github.com/macadmins/osquery-extension/pkg/testutil"
)

// TestAWrapperJarBehindALink: a wrapper jar that is a symbolic link to a file in the same home is
// followed one hop and its target hashed, so the row is complete. One to a file outside the home, or
// to another link, is not followed, so the row has no hash and is incomplete. One whose target
// does not exist is an absent jar.
func TestAWrapperJarBehindALink(t *testing.T) {
	skipWithoutMD5(t)
	for name, testCase := range map[string]struct{ link, hash, complete string }{
		"inside the home":  {"shared.jar", sha256Hex(syntheticJar), "1"},
		"outside the home": {"../outside.jar", "", "0"},
		"another link":     {"link.jar", "", "0"},
		"missing target":   {"missing.jar", "", "1"},
	} {
		home, project := projectWith(t, map[string]string{gradlePropertiesFile: gradleProperties})
		testutil.WriteFile(t, filepath.Join(home, "shared.jar"), syntheticJar)
		testutil.WriteFile(t, filepath.Join(home, "..", "outside.jar"), syntheticJar)
		if err := os.Symlink(filepath.Join(home, "shared.jar"), filepath.Join(home, "link.jar")); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(filepath.Join(home, testCase.link), filepath.Join(project, gradleJarFile)); err != nil {
			t.Fatal(err)
		}
		rows := run(t, roster(map[string]string{"alice": home}), table.QueryContext{})
		got, found := listed(rows), warnings(rows)
		if len(got) != 1 || got[0]["wrapper_file_sha256"] != testCase.hash || got[0]["scan_complete"] != testCase.complete {
			t.Errorf("%s: rows = %v, want hash %q and scan_complete %s", name, rows, testCase.hash, testCase.complete)
		}
		refused := len(found) == 1 && strings.HasPrefix(found[0], gradleJarFile+": "+warnSentences[projectscan.WarnSourceLinkRefused])
		if refused != (testCase.complete == "0") || !refused && len(found) != 0 {
			t.Errorf("%s: warnings = %v", name, found)
		}
	}
}

// TestMavenArchiveOfAnyType: the jar checks only Files.notExists for its archive, so a FIFO at
// the archive's name beside one directory is reused, installed 1, and a socket, which open
// refuses, leaves installed NULL. A FIFO at a Gradle marker's name is not markerFile.isFile(), so
// Gradle downloads again, installed 0.
func TestMavenArchiveOfAnyType(t *testing.T) {
	home := filepath.Join(t.TempDir(), "alice")
	m := ".m2/wrapper/dists/corp-maven/"
	g := ".gradle/wrapper/dists/gradle-8.5-bin/aaa111/"
	layout := map[string]string{
		m + "1a1a1a1a/corp-maven-3.9.6": "/",
		m + "2b2b2b2b/corp-maven-3.9.6": "/",
	}
	for rel, content := range gradleLib(t, g+"gradle-8.5", "8.5", "8.5") {
		layout[rel] = content
	}
	homeLayout(t, home, layout)
	for _, rel := range []string{m + "1a1a1a1a/corp-maven.zip", g + "gradle-8.5-bin.zip.ok"} {
		if err := syscall.Mkfifo(filepath.Join(home, filepath.FromSlash(rel)), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	// A temporary directory's path can be longer than a socket address allows, so the socket is
	// bound by its name from inside its directory.
	t.Chdir(filepath.Join(home, filepath.FromSlash(m+"2b2b2b2b")))
	listener, err := net.Listen("unix", "corp-maven.zip")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = listener.Close() }()
	want := "1a1a1a1a 1 0,2b2b2b2b  0,aaa111 0 1"
	got, found := homeRowsIn(t, home, "distribution_hash", "installed", "scan_complete")
	if strings.Join(got, ",") != want || strings.Count(found, warnSentences[warnInstallUndecided]) != 1 {
		t.Errorf("rows = %v, warnings = %s", got, found)
	}
}

// TestANonRegularGradleMarkerBesideARegularOne: without a lock, the URL's file name is not known,
// so a FIFO marker beside a regular one may be the one Gradle opens, which is not
// markerFile.isFile(), so Gradle downloads again for that URL and reuses the directory for the
// other: installed is NULL. Two regular markers agree, installed 1.
func TestANonRegularGradleMarkerBesideARegularOne(t *testing.T) {
	home := filepath.Join(t.TempDir(), "alice")
	g := ".gradle/wrapper/dists/gradle-8.5-bin/"
	layout := map[string]string{
		g + "aaa111/gradle-8.5-bin.tar.ok": "",
		g + "bbb222/gradle-8.5-bin.tar.ok": "",
		g + "bbb222/gradle-8.5-bin.zip.ok": "",
	}
	for _, hash := range []string{"aaa111", "bbb222"} {
		maps.Copy(layout, gradleLib(t, g+hash+"/gradle-8.5", "8.5", "8.5"))
	}
	homeLayout(t, home, layout)
	if err := syscall.Mkfifo(filepath.Join(home, filepath.FromSlash(g+"aaa111/gradle-8.5-bin.zip.ok")), 0o644); err != nil {
		t.Fatal(err)
	}
	got, found := homeRowsIn(t, home, "distribution_hash", "installed", "scan_complete")
	if strings.Join(got, ",") != "aaa111  0,bbb222 1 1" ||
		!strings.Contains(found, warnSentences[warnInstallUndecided]+" [count=1]") {
		t.Errorf("rows = %v, warnings = %s", got, found)
	}
}

// TestANonRegularGradleLockIsUndecided: Gradle opens the lock with RandomAccessFile(lockFile, "rw")
// and locks it, which a FIFO allows on Linux and not on macOS, so a FIFO lock beside a marker
// leaves installed NULL.
func TestANonRegularGradleLockIsUndecided(t *testing.T) {
	home := filepath.Join(t.TempDir(), "alice")
	g := ".gradle/wrapper/dists/gradle-8.5-bin/"
	layout := map[string]string{
		g + "aaa111/gradle-8.5-bin.zip.ok": "",
		g + "bbb222/gradle-8.5-bin.tar.ok": "",
	}
	for _, hash := range []string{"aaa111", "bbb222"} {
		maps.Copy(layout, gradleLib(t, g+hash+"/gradle-8.5", "8.5", "8.5"))
	}
	homeLayout(t, home, layout)
	for _, rel := range []string{g + "aaa111/gradle-8.5-bin.zip.lck", g + "bbb222/gradle-8.5-bin.zip.lck"} {
		if err := syscall.Mkfifo(filepath.Join(home, filepath.FromSlash(rel)), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	got, found := homeRowsIn(t, home, "distribution_hash", "installed", "scan_complete")
	if strings.Join(got, ",") != "aaa111  0,bbb222  0" ||
		!strings.Contains(found, warnSentences[warnInstallUndecided]+" [count=2]") {
		t.Errorf("rows = %v, warnings = %s", got, found)
	}
}

// TestBazelWrapperSpecialNames: an executable FIFO at a name Bazelisk tries before tools/bazel is
// the wrapper it selects, and fails to run, and a workspace marker that is a dangling link or a link
// to a directory is not one ws.FindWorkspaceRoot stops at, so in each case tools/bazel's hash is not
// reported.
func TestBazelWrapperSpecialNames(t *testing.T) {
	files := map[string]string{bazelVersionFile: "7.4.1", bazelWrapperFile: wrapperScript}
	for name, prepare := range map[string]func(project string) error{
		"fifo wrapper": func(project string) error {
			testutil.WriteFile(t, filepath.Join(project, "MODULE.bazel"), "")
			return syscall.Mkfifo(filepath.Join(project, filepath.FromSlash(bazelWrapperCandidates(runtime.GOOS)[0])), 0o755)
		},
		"dangling marker": func(project string) error {
			return os.Symlink(filepath.Join(project, "missing"), filepath.Join(project, "MODULE.bazel"))
		},
		"directory marker": func(project string) error {
			return os.Symlink(filepath.Join(project, "tools"), filepath.Join(project, "MODULE.bazel"))
		},
	} {
		home, project := projectWith(t, files)
		if err := prepare(project); err != nil {
			t.Fatal(err)
		}
		rows, warned := bazelRows(t, home)
		if len(rows) != 1 || rows[0]["wrapper_file_sha256"] != "" || rows[0]["scan_complete"] != "0" ||
			!strings.Contains(warned, "tools/bazel: which tools/bazel wrapper") {
			t.Errorf("%s: rows = %v, warnings = %s", name, rows, warned)
		}
	}
}

// TestBazelWrapperNotExecutable: Bazelisk skips a candidate without an execute bit on macOS and
// Linux, so a mode 0644 wrapper it tries before tools/bazel leaves tools/bazel's hash reported.
func TestBazelWrapperNotExecutable(t *testing.T) {
	home, project := projectWith(t, map[string]string{bazelVersionFile: "7.4.1", "MODULE.bazel": "",
		bazelWrapperFile: wrapperScript, bazelWrapperCandidates(runtime.GOOS)[0]: wrapperScript})
	if err := os.Chmod(filepath.Join(project, filepath.FromSlash(bazelWrapperCandidates(runtime.GOOS)[0])), 0o644); err != nil {
		t.Fatal(err)
	}
	executableWrapper(t, project)
	rows, warned := bazelRows(t, home)
	if len(rows) != 1 || rows[0]["wrapper_file_sha256"] != sha256Hex(wrapperScript) ||
		rows[0]["scan_complete"] != "1" || warned != "" {
		t.Errorf("rows = %v, warnings = %s", rows, warned)
	}
}

// TestBazelWrapperFileNotExecutable: Bazelisk skips a tools/bazel without an execute bit on macOS
// and Linux and runs Bazel, so no wrapper hash is reported and the row is complete.
func TestBazelWrapperFileNotExecutable(t *testing.T) {
	home, project := projectWith(t, map[string]string{bazelVersionFile: "7.4.1", "MODULE.bazel": "",
		bazelWrapperFile: wrapperScript})
	if err := os.Chmod(filepath.Join(project, filepath.FromSlash(bazelWrapperFile)), 0o644); err != nil {
		t.Fatal(err)
	}
	rows, warned := bazelRows(t, home)
	if len(rows) != 1 || rows[0]["wrapper_file_sha256"] != "" || rows[0]["scan_complete"] != "1" || warned != "" {
		t.Errorf("rows = %v, warnings = %s", rows, warned)
	}
}

// TestBazelWrapperLinkNotExecutable: a tools/bazel link to a file without an execute bit, which
// Bazelisk's os.Stat follows and skips, is no wrapper, so the target's hash is not reported, and a
// link to an executable file reports it.
func TestBazelWrapperLinkNotExecutable(t *testing.T) {
	for _, mode := range []os.FileMode{0o644, 0o755} {
		home, project := projectWith(t, map[string]string{bazelVersionFile: "7.4.1", "MODULE.bazel": "",
			"tools/real.sh": wrapperScript})
		if err := os.Chmod(filepath.Join(project, "tools", "real.sh"), mode); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink("real.sh", filepath.Join(project, filepath.FromSlash(bazelWrapperFile))); err != nil {
			t.Fatal(err)
		}
		want := ""
		if mode&0o111 != 0 {
			want = sha256Hex(wrapperScript)
		}
		rows, warned := bazelRows(t, home)
		if len(rows) != 1 || rows[0]["wrapper_file_sha256"] != want || rows[0]["scan_complete"] != "1" || warned != "" {
			t.Errorf("mode %o: rows = %v, warnings = %s", mode, rows, warned)
		}
	}
}

// TestBazeliskrcFIFO: Bazelisk's ws.FindFile stops at a .bazeliskrc that is a FIFO, which the
// upward search walks past, so the row does not take ~/.bazeliskrc's settings as the nearest
// file's and is incomplete, with bazeliskrc_unread.
func TestBazeliskrcFIFO(t *testing.T) {
	home, project := projectWith(t, map[string]string{bazelVersionFile: "7.4.1", "MODULE.bazel": ""})
	testutil.WriteFile(t, filepath.Join(home, bazeliskrcFile), "USE_BAZEL_VERSION=8.0.0\n")
	if err := syscall.Mkfifo(filepath.Join(project, bazeliskrcFile), 0o644); err != nil {
		t.Fatal(err)
	}
	rows, warned := bazelRows(t, home)
	if len(rows) != 1 || rows[0]["version"] != "" || rows[0]["scan_complete"] != "0" ||
		!strings.Contains(warned, bazeliskrcFile+": "+warnSentences[warnBazeliskrcUnread]) {
		t.Errorf("rows = %v, warnings = %s", rows, warned)
	}
}

// TestBazeliskrcFIFOBesideLinkedVersion: a .bazelversion that is a link the scan follows still
// has the project's .bazeliskrc looked at, so a FIFO there leaves the row incomplete.
func TestBazeliskrcFIFOBesideLinkedVersion(t *testing.T) {
	home, project := projectWith(t, map[string]string{"MODULE.bazel": ""})
	testutil.WriteFile(t, filepath.Join(home, "shared-bazelversion"), "7.4.1\n")
	if err := os.Symlink(filepath.Join(home, "shared-bazelversion"), filepath.Join(project, bazelVersionFile)); err != nil {
		t.Fatal(err)
	}
	testutil.WriteFile(t, filepath.Join(home, bazeliskrcFile), "USE_BAZEL_VERSION=8.0.0\n")
	if err := syscall.Mkfifo(filepath.Join(project, bazeliskrcFile), 0o644); err != nil {
		t.Fatal(err)
	}
	rows, warned := bazelRows(t, home)
	if len(rows) != 1 || rows[0]["version"] != "" || rows[0]["scan_complete"] != "0" ||
		!strings.Contains(warned, bazeliskrcFile+": "+warnSentences[warnBazeliskrcUnread]) {
		t.Errorf("rows = %v, warnings = %s", rows, warned)
	}
}

// TestBazeliskrcFIFOAboveDanglingLink: Bazelisk's ws.FindFile and the upward search both pass a
// dangling .bazeliskrc link, so a FIFO .bazeliskrc above it, which Bazelisk stops at, leaves the
// row incomplete.
func TestBazeliskrcFIFOAboveDanglingLink(t *testing.T) {
	home := filepath.Join(t.TempDir(), "alice")
	project := filepath.Join(home, "work", "app")
	testutil.WriteFile(t, filepath.Join(project, bazelVersionFile), "7.4.1\n")
	testutil.WriteFile(t, filepath.Join(project, "MODULE.bazel"), "")
	claudeList(t, home, project)
	if err := os.Symlink(filepath.Join(project, "missing-rc"), filepath.Join(project, bazeliskrcFile)); err != nil {
		t.Fatal(err)
	}
	if err := syscall.Mkfifo(filepath.Join(home, "work", bazeliskrcFile), 0o644); err != nil {
		t.Fatal(err)
	}
	testutil.WriteFile(t, filepath.Join(home, bazeliskrcFile), "USE_BAZEL_VERSION=8.0.0\n")
	rows, warned := bazelRows(t, home)
	if len(rows) != 1 || rows[0]["version"] != "" || rows[0]["scan_complete"] != "0" ||
		!strings.Contains(warned, bazeliskrcFile+": "+warnSentences[warnBazeliskrcUnread]) {
		t.Errorf("rows = %v, warnings = %s", rows, warned)
	}
}

// TestBazeliskrcFIFOAboveFollowedLink: a .bazeliskrc link to a regular file, which Bazelisk's
// ws.FindFile and the upward search both stop at and read, settles the row from that file, so a
// FIFO .bazeliskrc above it does not leave the row incomplete.
func TestBazeliskrcFIFOAboveFollowedLink(t *testing.T) {
	home := filepath.Join(t.TempDir(), "alice")
	project := filepath.Join(home, "work", "app")
	testutil.WriteFile(t, filepath.Join(project, bazelVersionFile), "7.4.1\n")
	testutil.WriteFile(t, filepath.Join(project, "MODULE.bazel"), "")
	testutil.WriteFile(t, filepath.Join(project, "pinned-rc"), "USE_BAZEL_VERSION=8.0.0\n")
	claudeList(t, home, project)
	if err := os.Symlink("pinned-rc", filepath.Join(project, bazeliskrcFile)); err != nil {
		t.Fatal(err)
	}
	if err := syscall.Mkfifo(filepath.Join(home, "work", bazeliskrcFile), 0o644); err != nil {
		t.Fatal(err)
	}
	rows, warned := bazelRows(t, home)
	if len(rows) != 1 || rows[0]["version"] != "8.0.0" || rows[0]["scan_complete"] != "1" ||
		strings.Contains(warned, warnSentences[warnBazeliskrcUnread]) {
		t.Errorf("rows = %v, warnings = %s", rows, warned)
	}
}

// TestBazeliskrcProbeStorageChecks: the probe does not open a .bazeliskrc in a directory above the
// project that projectscan's storage checks refuse, such as one on a network filesystem, so a FIFO
// there is not looked at, and projectscan reports the settings unread.
func TestBazeliskrcProbeStorageChecks(t *testing.T) {
	home := filepath.Join(t.TempDir(), "alice")
	project := filepath.Join(home, "netmount", "app")
	testutil.WriteFile(t, filepath.Join(project, bazelVersionFile), "7.4.1\n")
	testutil.WriteFile(t, filepath.Join(project, "MODULE.bazel"), "")
	if err := syscall.Mkfifo(filepath.Join(home, "netmount", bazeliskrcFile), 0o644); err != nil {
		t.Fatal(err)
	}
	saved := seams
	t.Cleanup(func() { seams = saved })
	seams = projectscan.DefaultSeams()
	seams.ProbeProject = func(base, rel string) error {
		if rel == "netmount" {
			return fsscan.ErrNetworkFilesystem
		}
		return saved.ProbeProject(base, rel)
	}
	scanner := newScanner(map[string]*bazelHome{}, func() bool { return true })
	projectRel := filepath.Join("netmount", "app")
	scanner.Observe(home, fsscan.ClassNone, projectRel)
	values := make([]parsed, bazeliskrcIndex+1)
	values[bazelVersionIndex] = parsed{present: true, bazelVersion: bazelVersionLine{text: "7.4.1"}}
	rows := scanner.Build(devclients.Project{Rel: projectRel}, values)
	if len(rows) != 1 || rows[0].Entry.Bazel == nil || rows[0].Entry.Bazel.nearestUnread {
		t.Errorf("rows = %+v", rows)
	}
	// The whole scan: the upward search reports the settings unread at the refused directory.
	claudeList(t, home, project)
	published, warned := bazelRows(t, home)
	if len(published) != 1 || published[0]["version"] != "" || published[0]["scan_complete"] != "0" ||
		!strings.Contains(warned, warnSentences[warnBazeliskrcUnread]) {
		t.Errorf("rows = %v, warnings = %s", published, warned)
	}
}
