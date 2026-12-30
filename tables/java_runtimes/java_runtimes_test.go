package java_runtimes

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/osquery/osquery-go/plugin/table"

	"github.com/macadmins/osquery-extension/pkg/fsscan"
	"github.com/macadmins/osquery-extension/pkg/projectscan"
	"github.com/macadmins/osquery-extension/pkg/testutil"
	"github.com/macadmins/osquery-extension/pkg/utils"
)

// zuluRelease is a JDK 17 release file in the form the build writes.
const zuluRelease = `IMPLEMENTOR="Azul Systems, Inc."
IMPLEMENTOR_VERSION="Zulu17.40+19-CA"
JAVA_RUNTIME_VERSION="17.0.6+10-LTS"
JAVA_VERSION="17.0.6"
OS_ARCH="aarch64"
OS_NAME="Darwin"
`

// roster is an osquery client whose users table lists the given accounts and homes.
func roster(homes map[string]string) utils.OsqueryClienter {
	names := make([]string, 0, len(homes))
	for name := range homes {
		names = append(names, name)
	}
	sort.Strings(names)
	var rows []map[string]string
	uid, uuid := testutil.Account()
	for _, name := range names {
		rows = append(rows, map[string]string{"uid": uid, "uuid": uuid, "username": name,
			"directory": homes[name], "shell": "/bin/zsh"})
	}
	return &utils.MockOsqueryClienter{Data: map[string][]map[string]string{fsscan.UsersQuery: rows}}
}

// withSystemRoot points the system locations at root for one test.
func withSystemRoot(t *testing.T, root string) {
	saved := systemRoot
	systemRoot = func() (string, bool) { return root, true }
	t.Cleanup(func() { systemRoot = saved })
}

func run(t *testing.T, clienter utils.OsqueryClienter, qc table.QueryContext) []map[string]string {
	t.Helper()
	rows, err := generate(context.Background(), qc, clienter)
	if err != nil {
		t.Fatal(err)
	}
	return rows
}

// runtimesOf returns "<location> <java_version> <java_home>" for each runtime row.
func runtimesOf(rows []map[string]string) []string {
	var out []string
	for _, r := range rows {
		if r["java_home"] != "" && r["warning"] == "" {
			out = append(out, r["location"]+" "+r["java_version"]+" "+r["java_home"])
		}
	}
	sort.Strings(out)
	return out
}

func warnings(rows []map[string]string) []string {
	var out []string
	for _, r := range rows {
		if r["warning"] != "" {
			out = append(out, r["warning"])
		}
	}
	sort.Strings(out)
	return out
}

// everything reads every directory and never stops.
func everything(home string) projectscan.HomeScope {
	return projectscan.HomeScope{Home: home, Wanted: func(string) bool { return true },
		Continue: func() bool { return true }}
}

// TestEachHomeLocationIsRead: a runtime in each of this platform's home locations, at the
// deepest home the location reads, is one row for the account, with its location, java_home
// and release values, complete. The system locations are empty, so they add nothing.
func TestEachHomeLocationIsRead(t *testing.T) {
	withSystemRoot(t, t.TempDir())
	home := filepath.Join(t.TempDir(), "alice")
	var want []string
	for _, loc := range homeLocations(runtime.GOOS) {
		entry := "jdk-17.0.6"
		if loc.suffix != "" {
			entry = "IntelliJ IDEA" + loc.suffix
		}
		javaHome := filepath.Join(home, loc.folder, entry, loc.homes[len(loc.homes)-1])
		testutil.WriteFile(t, filepath.Join(javaHome, releaseFile), zuluRelease)
		want = append(want, loc.kind+" 17.0.6 "+javaHome)
	}
	sort.Strings(want)
	rows := run(t, roster(map[string]string{"alice": home}), table.QueryContext{})
	if got := runtimesOf(rows); strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Fatalf("runtimes =\n%s\nwant\n%s\nrows %v", strings.Join(got, "\n"), strings.Join(want, "\n"), rows)
	}
	uid, _ := testutil.Account()
	for _, r := range rows {
		for column, value := range map[string]string{"vendor": "Azul Systems, Inc.",
			"vendor_version": "Zulu17.40+19-CA", "runtime_version": "17.0.6+10-LTS",
			"os_name": "Darwin", "os_arch": "aarch64", "user": "alice", "uid": uid,
			"scan_complete": "1", "warning": ""} {
			if r[column] != value {
				t.Errorf("%s %s = %q, want %q", r["java_home"], column, r[column], value)
			}
		}
		if !strings.HasPrefix(r["java_home"], r["location_path"]+string(filepath.Separator)) {
			t.Errorf("java_home %q is not below location_path %q", r["java_home"], r["location_path"])
		}
	}
}

// TestEachSystemLocationIsRead: a runtime in each of this platform's system locations is a row
// with no account, and `user =` skips them.
func TestEachSystemLocationIsRead(t *testing.T) {
	root := t.TempDir()
	withSystemRoot(t, root)
	var want []string
	for _, loc := range systemLocations(runtime.GOOS) {
		entry := "zulu-17.jdk"
		if loc.names != nil {
			entry = loc.names[0]
		}
		if loc.suffix != "" {
			entry = "Android Studio" + loc.suffix
		}
		javaHome := filepath.Join(root, loc.folder, entry, loc.homes[0])
		testutil.WriteFile(t, filepath.Join(javaHome, releaseFile), zuluRelease)
		want = append(want, loc.kind+" 17.0.6 "+javaHome)
	}
	sort.Strings(want)
	rows := run(t, roster(nil), table.QueryContext{})
	if got := runtimesOf(rows); strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Fatalf("runtimes = %v, want %v", got, want)
	}
	for _, r := range rows {
		if r["java_home"] == "" {
			continue
		}
		if r["user"] != "" || r["uid"] != "" || r["scan_complete"] != "1" {
			t.Errorf("system row %v, want no account and complete", r)
		}
	}
	alice := table.QueryContext{Constraints: map[string]table.ConstraintList{"user": {
		Constraints: []table.Constraint{{Operator: table.OperatorEquals, Expression: "alice"}}}}}
	if got := runtimesOf(run(t, roster(nil), alice)); len(got) != 0 {
		t.Errorf("user = 'alice': system runtimes %v were read", got)
	}
}

// TestNestedHomesAndBundles: Gradle keeps an archive's top directory below its own, and a macOS
// bundle home has the bundle's Info.plist beside it. A directory with no release file is counted
// and marks the folder's rows incomplete, and a name outside the grammar is counted too.
func TestNestedHomesAndBundles(t *testing.T) {
	home := filepath.Join(t.TempDir(), "alice")
	gradle := location{kind: locationGradle, folder: filepath.Join(".gradle", "jdks"),
		homes: toolHomes, nested: true}
	folder := filepath.Join(home, gradle.folder)
	flat := filepath.Join(folder, "eclipse_adoptium-21-x86_64-linux.2")
	testutil.WriteFile(t, filepath.Join(flat, releaseFile), zuluRelease)
	bundle := filepath.Join(folder, "azul_systems__inc_-17-aarch64-mac_os_x.2", "zulu-17.jdk")
	testutil.WriteFile(t, filepath.Join(bundle, bundleHome, releaseFile), zuluRelease)
	plist, err := os.ReadFile(filepath.Join("testdata", "synthetic", "openjdk-21-macos", plistFile))
	if err != nil {
		t.Fatal(err)
	}
	testutil.WriteFile(t, filepath.Join(bundle, "Contents", plistFile), string(plist))
	rd := reader{base: home, home: true, proceed: func() bool { return true }}
	rows, stopped := rd.read(gradle)
	if stopped || len(rows) != 2 {
		t.Fatalf("rows %+v, want two runtimes", rows)
	}
	if got := rows[0].Entry; got.JavaHome != filepath.Join(bundle, bundleHome) ||
		got.BundleID != "net.java.openjdk.jdk" || got.BundleVersion != "13" || !rows[0].ScanComplete {
		t.Errorf("bundle row %+v, want its Info.plist values, complete", rows[0])
	}
	if got := rows[1].Entry; got.JavaHome != flat || got.BundleID != "" {
		t.Errorf("flat row %+v, want no bundle values", rows[1])
	}

	if err := os.MkdirAll(filepath.Join(folder, "partial-download"), 0o755); err != nil {
		t.Fatal(err)
	}
	testutil.WriteFile(t, filepath.Join(folder, ".hidden", releaseFile), zuluRelease)
	rows, _ = rd.read(gradle)
	var codes []string
	for _, r := range rows {
		if r.Entry.Found && r.ScanComplete {
			t.Errorf("row %+v complete beside a directory with no release file", r)
		}
		if !r.Warning.Empty() {
			codes = append(codes, string(r.Warning.Code)+"="+strconv.Itoa(r.Warning.Count))
		}
	}
	if strings.Join(codes, " ") != "entries_dropped=1 java_home_not_found=1" {
		t.Errorf("findings %v, want one dropped name and one directory with no release file", codes)
	}

	// An entry whose only subdirectory has a name that is dropped is counted as dropped only.
	testutil.WriteFile(t, filepath.Join(folder, "only-dropped", ".hidden", releaseFile), zuluRelease)
	rows, _ = rd.read(gradle)
	codes = nil
	for _, r := range rows {
		if !r.Warning.Empty() {
			codes = append(codes, string(r.Warning.Code)+"="+strconv.Itoa(r.Warning.Count))
		}
	}
	if strings.Join(codes, " ") != "entries_dropped=2 java_home_not_found=1" {
		t.Errorf("findings %v, want two dropped names and one directory with no release file", codes)
	}
}

// TestReleaseFindingsAreAboutTheirRuntime: a JDK 8 release file, one with no JAVA_VERSION, one
// with a line in neither form and one that is not text are each a finding with the runtime's
// java_home, and only that runtime is incomplete.
func TestReleaseFindingsAreAboutTheirRuntime(t *testing.T) {
	withSystemRoot(t, t.TempDir())
	home := filepath.Join(t.TempDir(), "alice")
	// IntelliJ IDEA's folder on this platform, so the table's own scan publishes these rows too.
	loc := homeLocations(runtime.GOOS)[0]
	folder := filepath.Join(home, loc.folder)
	jdk8, err := os.ReadFile(filepath.Join("testdata", "synthetic", "openjdk-8-linux", releaseFile))
	if err != nil {
		t.Fatal(err)
	}
	for name, content := range map[string]string{"good": zuluRelease, "jdk8": string(jdk8),
		"noversion": `IMPLEMENTOR="Example"`, "oddline": zuluRelease + "not a key\n",
		"binary": "JAVA_VERSION=\"17\"\x00"} {
		testutil.WriteFile(t, filepath.Join(folder, name, releaseFile), content)
	}
	rd := reader{base: home, home: true, proceed: func() bool { return true }}
	rows, _ := rd.read(loc)
	complete := map[string]bool{}
	findings := map[string]warnCode{}
	for _, r := range rows {
		name := filepath.Base(r.Entry.JavaHome)
		if r.Entry.Found {
			complete[name] = r.ScanComplete
		} else {
			findings[name] = r.Warning.Code
		}
	}
	wantComplete := map[string]bool{"good": true, "jdk8": false, "noversion": false, "oddline": false}
	for name, want := range wantComplete {
		if got, listed := complete[name]; !listed || got != want {
			t.Errorf("%s: listed %v complete %v, want listed and complete %v", name, listed, got, want)
		}
	}
	if _, listed := complete["binary"]; listed {
		t.Errorf("a release file with a NUL byte was listed")
	}
	wantFindings := map[string]warnCode{"jdk8": warnReleaseLegacy, "noversion": warnReleaseNoVersion,
		"oddline": warnReleaseLinesUnread, "binary": warnReleaseMalformed}
	for name, want := range wantFindings {
		if findings[name] != want {
			t.Errorf("%s: finding %q, want %q", name, findings[name], want)
		}
	}
	published := run(t, roster(map[string]string{"alice": home}), table.QueryContext{})
	legacy := 0
	for _, r := range published {
		if !strings.HasSuffix(r["java_home"], "jdk8") || r["warning"] == "" {
			continue
		}
		if !strings.HasPrefix(r["warning"], releaseFile+": "+warnSentences[warnReleaseLegacy]) {
			t.Errorf("jdk8 warning %q, want the release file prefix and the JDK 8 sentence", r["warning"])
		}
		legacy++
	}
	if legacy != 1 {
		t.Errorf("%d published JDK 8 findings, want 1", legacy)
	}
}

// TestTheBudgetStopsTheFolder: a stop leaves the folder being read incomplete and the rest
// unread, and the table reports it.
func TestTheBudgetStopsTheFolder(t *testing.T) {
	home := filepath.Join(t.TempDir(), "alice")
	for _, name := range []string{"a", "b"} {
		testutil.WriteFile(t, filepath.Join(home, ".jdks", name, releaseFile), zuluRelease)
	}
	calls := 0
	scope := everything(home)
	// The calls: the folder, its listing, entry a, a's release file, then a's Contents/Home
	// lookup, which stops.
	scope.Continue = func() bool { calls++; return calls <= 4 }
	rows := homeRowsFor(scope, []location{{kind: locationIntelliJ, folder: ".jdks", homes: toolHomes},
		{kind: locationJabba, folder: filepath.Join(".jabba", "jdk"), homes: toolHomes}})
	if len(rows) != 1 || rows[0].Entry.JavaHome != filepath.Join(home, ".jdks", "a") || rows[0].ScanComplete {
		t.Errorf("rows %+v, want a, incomplete, and nothing after it", rows)
	}
}

// homeRowsFor is homeRows over the given locations.
func homeRowsFor(scope projectscan.HomeScope, locations []location) []row {
	rd := reader{base: scope.Home, owner: scope.Owner, home: true, storage: scope.Storage,
		proceed: scope.Continue}
	var rows []row
	for _, loc := range locations {
		found, stopped := rd.read(loc)
		rows = append(rows, found...)
		if stopped {
			break
		}
	}
	return rows
}

// TestAFolderStoredElsewhereIsNotRead: a home folder on a network filesystem the home is not on
// is one finding and nothing in it is read.
func TestAFolderStoredElsewhereIsNotRead(t *testing.T) {
	home := filepath.Join(t.TempDir(), "alice")
	testutil.WriteFile(t, filepath.Join(home, ".jdks", "a", releaseFile), zuluRelease)
	saved := seams
	seams.ProbeProject = func(string, string) error { return fsscan.ErrNetworkFilesystem }
	t.Cleanup(func() { seams = saved })
	rows := homeRowsFor(everything(home), []location{{kind: locationIntelliJ, folder: ".jdks",
		homes: toolHomes}})
	if len(rows) != 1 || rows[0].Warning.Code != warnFolderElsewhere ||
		rows[0].Warning.Class != fsscan.ClassNetworkFilesystem {
		t.Errorf("rows %+v, want one java_folder_stored_elsewhere", rows)
	}
}

// TestRuntimeDirectoriesStoredElsewhereAreCounted: runtime directories in a local home folder
// that are on a network filesystem the home is not on are one finding with their count, and the
// folder's other runtimes are listed, incomplete.
func TestRuntimeDirectoriesStoredElsewhereAreCounted(t *testing.T) {
	home := filepath.Join(t.TempDir(), "alice")
	for _, name := range []string{"local", "nfs1", "nfs2"} {
		testutil.WriteFile(t, filepath.Join(home, ".jdks", name, releaseFile), zuluRelease)
	}
	saved := seams
	seams.ProbeProject = func(base, rel string) error {
		if strings.HasPrefix(filepath.Base(rel), "nfs") {
			return fsscan.ErrNetworkFilesystem
		}
		return saved.ProbeProject(base, rel)
	}
	t.Cleanup(func() { seams = saved })
	rows := homeRowsFor(everything(home), []location{{kind: locationIntelliJ, folder: ".jdks",
		homes: toolHomes}})
	if len(rows) != 2 || rows[0].ScanComplete || rows[1].Warning.Code != warnFolderElsewhere ||
		rows[1].Warning.Class != fsscan.ClassNetworkFilesystem || rows[1].Warning.Count != 2 {
		t.Errorf("rows %+v, want the local runtime and one java_folder_stored_elsewhere, count 2",
			rows)
	}
}

// TestTheSystemRowsFitTheCaps: system rows past what the home rows left are not listed, the kept
// rows of the folder the cap cut are incomplete, and the cap is reported.
func TestTheSystemRowsFitTheCaps(t *testing.T) {
	rows := []row{
		{ProjectPath: "/a", ScanComplete: true, Entry: runtimeEntry{Found: true, JavaHome: "/a/1"}},
		{ProjectPath: "/a", ScanComplete: true, Entry: runtimeEntry{Found: true, JavaHome: "/a/2"}},
		{ProjectPath: "/a", Warning: projectscan.Warning{Code: warnHomeNotFound, Count: 1}},
	}
	kept := fitSystemRows(rows, projectscan.Limits{Rows: 1, Bytes: maxOutputBytes})
	if len(kept) != 3 || kept[0].ScanComplete || kept[1].Warning.Code != warnHomeNotFound ||
		kept[2].Warning.Code != warnSystemRowLimit {
		t.Errorf("kept %+v, want the first runtime incomplete, the finding and the cap", kept)
	}
}

// TestAnUnreachableRosterStillListsTheSystemRuntimes: the system locations do not need the
// roster.
func TestAnUnreachableRosterStillListsTheSystemRuntimes(t *testing.T) {
	root := t.TempDir()
	withSystemRoot(t, root)
	loc := systemLocations(runtime.GOOS)[0]
	entry := "jdk-17"
	if loc.names != nil {
		entry = loc.names[0]
	}
	testutil.WriteFile(t, filepath.Join(root, loc.folder, entry, loc.homes[0], releaseFile), zuluRelease)
	rows := run(t, unreachable{}, table.QueryContext{})
	if got := runtimesOf(rows); len(got) != 1 {
		t.Errorf("runtimes %v, want the system one", got)
	}
	if got := warnings(rows); len(got) != 1 || !strings.HasPrefix(got[0],
		warnSentences[projectscan.WarnRosterUnreachable]) {
		t.Errorf("warnings %v, want roster_unreachable", got)
	}
}

// TestAnAlreadyCancelledQueryReadsNothing: a query cancelled before it starts lists no runtime,
// and reports the cancellation for the account and for the system locations, whose sentence
// covers a cancellation before they were read.
func TestAnAlreadyCancelledQueryReadsNothing(t *testing.T) {
	root := t.TempDir()
	withSystemRoot(t, root)
	loc := systemLocations(runtime.GOOS)[0]
	entry := "jdk-17"
	if loc.names != nil {
		entry = loc.names[0]
	}
	testutil.WriteFile(t, filepath.Join(root, loc.folder, entry, loc.homes[0], releaseFile), zuluRelease)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	rows, err := generate(ctx, table.QueryContext{},
		roster(map[string]string{"alice": filepath.Join(root, "alice")}))
	if err != nil {
		t.Fatal(err)
	}
	want := []string{warnSentences[projectscan.WarnCancelledPreHome],
		warnSentences[warnSystemCancelled]}
	sort.Strings(want)
	if got := warnings(rows); len(runtimesOf(rows)) != 0 ||
		strings.Join(got, "|") != strings.Join(want, "|") ||
		strings.Contains(warnSentences[warnSystemCancelled], "part way") {
		t.Errorf("rows %v, want no runtime and the warnings %q", rows, want)
	}
}

type unreachable struct{}

func (unreachable) NewOsqueryClient() (utils.OsqueryClient, error) {
	return nil, errors.New("no socket")
}

// TestConcurrentQueries: queries can run at once, as osquery's thread pool runs them, and share
// no state. Under -race this checks the scan for data races.
func TestConcurrentQueries(t *testing.T) {
	withSystemRoot(t, t.TempDir())
	home := filepath.Join(t.TempDir(), "alice")
	testutil.WriteFile(t, filepath.Join(home, ".jdks", "a", releaseFile), zuluRelease)
	clienter := roster(map[string]string{"alice": home})
	var group sync.WaitGroup
	for range 4 {
		group.Add(1)
		go func() {
			defer group.Done()
			if _, err := generate(context.Background(), table.QueryContext{}, clienter); err != nil {
				t.Error(err)
			}
		}()
	}
	group.Wait()
}

// TestPublishedValuesAreChecked: a value that fails its grammar, a location outside the closed
// set, a system folder this table does not read, and a java_home outside its folder are each
// reported empty.
func TestPublishedValuesAreChecked(t *testing.T) {
	root := t.TempDir()
	withSystemRoot(t, root)
	folder := filepath.Join(root, systemLocations(runtime.GOOS)[0].folder)
	published := publish(row{ProjectPath: folder, Entry: runtimeEntry{Found: true,
		Location: "elsewhere", JavaHome: filepath.Join(folder, "..", "x"), Vendor: "bad\nvendor",
		JavaVersion: "17.0.6"}})
	for column, want := range map[string]string{"location": "", "vendor": "", "java_home": "",
		"java_version": "17.0.6", "location_path": folder} {
		if published[column] != want {
			t.Errorf("%s = %q, want %q", column, published[column], want)
		}
	}
	if _, present := published["project_path"]; present {
		t.Errorf("project_path reported: %v", published)
	}
	other := publish(row{ProjectPath: filepath.Join(root, "Other"), Entry: runtimeEntry{Found: true,
		JavaHome: filepath.Join(root, "Other", "x")}})
	if other["location_path"] != "" || other["java_home"] != "" {
		t.Errorf("a folder this table does not read was reported: %v", other)
	}
	if len(published) != len(JavaRuntimesColumns()) {
		t.Errorf("reported %d columns, the schema has %d", len(published), len(JavaRuntimesColumns()))
	}
}

// TestNoSentenceNamesAProject: this table has no projects, so no sentence it can render names
// one. The scan's sentences about project lists and named project paths are not reachable here.
func TestNoSentenceNamesAProject(t *testing.T) {
	unreachable := map[warnCode]bool{}
	for _, code := range []warnCode{projectscan.WarnNamedPathNotPublished,
		projectscan.WarnNamedPathOutsideHomes, projectscan.WarnNamedPathNoRows,
		projectscan.WarnAppDataUndetermined, projectscan.WarnAppDataRedirectedOut,
		projectscan.WarnProjectListUnreadable, projectscan.WarnProjectListTruncated,
		projectscan.WarnWorkspaceListUnreadable, projectscan.WarnWorkspaceListTruncated,
		projectscan.WarnWorkspaceRecordUnreadable, projectscan.WarnWorkspaceRecordMalformed,
		projectscan.WarnWorkspaceRecordsOlder, projectscan.WarnProjectOutsideHome,
		projectscan.WarnProjectRemoteOrigin, projectscan.WarnProjectMalformed,
		projectscan.WarnProjectInCloudStorage, projectscan.WarnProjectOnNetworkFS,
		projectscan.WarnProjectOnUserspaceFS, projectscan.WarnProjectDirUnreadable,
		projectscan.WarnSourceUnusable} {
		unreachable[code] = true
	}
	for code, sentence := range warnSentences {
		if !unreachable[code] && strings.Contains(sentence, "project") {
			t.Errorf("%s: %q names a project", code, sentence)
		}
	}
}

// TestARefusedLinkNamesThePath: fsscan refuses a link, or a Windows junction, at any element of
// the path to a release file or Info.plist, so the finding does not say the file itself is the
// link.
func TestARefusedLinkNamesThePath(t *testing.T) {
	sentence := warnSentences[projectscan.WarnSourceLinkRefused]
	if !strings.Contains(sentence, "or a directory on its path") || !strings.Contains(sentence, "junction") {
		t.Errorf("%q, want a sentence naming a link or junction on the file's path", sentence)
	}
}

// TestValuesDroppedNamesItsFile: a value dropped from a release file, and one dropped from an
// Info.plist, are each a finding prefixed with the file's name.
func TestValuesDroppedNamesItsFile(t *testing.T) {
	withSystemRoot(t, t.TempDir())
	home := filepath.Join(t.TempDir(), "alice")
	bundle := filepath.Join(home, ".jabba", "jdk", "zulu@1.17.0")
	testutil.WriteFile(t, filepath.Join(bundle, bundleHome, releaseFile),
		"JAVA_VERSION=\"17\"\nOS_ARCH=\"x86 64\"\n")
	testutil.WriteFile(t, filepath.Join(bundle, "Contents", plistFile),
		`<plist version="1.0"><dict><key>CFBundleVersion</key><string>1 2</string></dict></plist>`)
	var dropped []string
	for _, w := range warnings(run(t, roster(map[string]string{"alice": home}), table.QueryContext{})) {
		if strings.Contains(w, warnSentences[warnValuesDropped]) {
			dropped = append(dropped, w)
		}
	}
	if len(dropped) != 2 || !strings.HasPrefix(dropped[0], plistFile+": ") ||
		!strings.HasPrefix(dropped[1], releaseFile+": ") {
		t.Errorf("values_dropped warnings %q, want one prefixed Info.plist: and one release:", dropped)
	}
}

// TestInfoPlistFindings: an Info.plist outside the form this table reads, and one macOS reads as
// no property list, each leave the bundle columns empty and the row incomplete, with a finding
// prefixed with the file's name.
func TestInfoPlistFindings(t *testing.T) {
	for code, plist := range map[warnCode]string{
		warnPlistUnsupported: plistStart + "<dict><key>A</key><data>\u00e9</data>" +
			"<key>CFBundleVersion</key><string>13</string></dict></plist>",
		warnPlistMalformed: plistStart + "<dict><key>CFBundleVersion</key><string>13</key></dict></plist>",
	} {
		withSystemRoot(t, t.TempDir())
		home := filepath.Join(t.TempDir(), "alice")
		bundle := filepath.Join(home, ".jabba", "jdk", "zulu@1.17.0")
		testutil.WriteFile(t, filepath.Join(bundle, bundleHome, releaseFile), "JAVA_VERSION=\"17\"\n")
		testutil.WriteFile(t, filepath.Join(bundle, "Contents", plistFile), plist)
		rows := run(t, roster(map[string]string{"alice": home}), table.QueryContext{})
		var listed []map[string]string
		for _, r := range rows {
			if r["java_home"] != "" && r["warning"] == "" {
				listed = append(listed, r)
			}
		}
		want := plistFile + ": " + warnSentences[code]
		if len(listed) != 1 || listed[0]["bundle_version"] != "" || listed[0]["scan_complete"] != "0" ||
			!slices.ContainsFunc(warnings(rows), func(w string) bool { return strings.HasPrefix(w, want) }) {
			t.Errorf("%s: rows %v, want the runtime incomplete with no bundle version and %q", code,
				rows, want)
		}
	}
}

// TestANestedMountIsNotRead: a subdirectory one level below a home folder's entry is probed as
// the entry is, so one on a network filesystem the home is not on is a finding and not read.
func TestANestedMountIsNotRead(t *testing.T) {
	home := filepath.Join(t.TempDir(), "alice")
	gradle := location{kind: locationGradle, folder: filepath.Join(".gradle", "jdks"),
		homes: toolHomes, nested: true}
	mounted := filepath.Join(gradle.folder, "download", "jdk")
	testutil.WriteFile(t, filepath.Join(home, mounted, releaseFile), zuluRelease)
	saved := seams
	seams.ProbeProject = func(base, rel string) error {
		if rel == mounted {
			return fsscan.ErrNetworkFilesystem
		}
		return saved.ProbeProject(base, rel)
	}
	t.Cleanup(func() { seams = saved })
	rows := homeRowsFor(everything(home), []location{gradle})
	if len(rows) != 1 || rows[0].Warning.Code != warnFolderElsewhere ||
		rows[0].Warning.Class != fsscan.ClassNetworkFilesystem {
		t.Errorf("rows %+v, want one java_folder_stored_elsewhere", rows)
	}
}

// TestTheBudgetIsCheckedBeforeEachRuntimeRead: a stop before a runtime's release file is read
// gives no row, and one before its Contents/Home link is looked up leaves its row incomplete,
// because whether it has an Info.plist is then undecided.
func TestTheBudgetIsCheckedBeforeEachRuntimeRead(t *testing.T) {
	home := filepath.Join(t.TempDir(), "alice")
	testutil.WriteFile(t, filepath.Join(home, ".jdks", "jdk-17", releaseFile), zuluRelease)
	loc := location{kind: locationIntelliJ, folder: ".jdks", homes: toolHomes}
	for _, limit := range []int{0, 1} {
		calls := 0
		rd := reader{base: home, home: true, proceed: func() bool { calls++; return calls <= limit }}
		rows, _, done, stopped := rd.runtime(loc, filepath.Join(".jdks", "jdk-17"), false)
		switch {
		case limit == 0 && (len(rows) != 0 || done || !stopped):
			t.Errorf("limit 0: rows %+v done %v stopped %v, want no row and a stop", rows, done, stopped)
		case limit == 1 && (len(rows) != 1 || !rows[0].Entry.Found || rows[0].ScanComplete ||
			!done || !stopped):
			t.Errorf("limit 1: rows %+v done %v stopped %v, want the row incomplete and a stop",
				rows, done, stopped)
		}
	}
}

// TestACancelledQueryIsReportedBeforeTheSystemRoot: a query already cancelled reports the
// cancellation for the system locations, not a system root that could not be resolved, which a
// live query still reports.
func TestACancelledQueryIsReportedBeforeTheSystemRoot(t *testing.T) {
	saved := systemRoot
	systemRoot = func() (string, bool) { return "", false }
	t.Cleanup(func() { systemRoot = saved })
	deadline := time.Now().Add(time.Minute)
	if rows := systemRows(context.Background(), deadline); len(rows) != 1 ||
		rows[0].Warning.Code != warnSystemRootUndetermined {
		t.Errorf("live: rows %+v, want the root undetermined", rows)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if rows := systemRows(ctx, deadline); len(rows) != 1 || rows[0].Warning.Code != warnSystemCancelled {
		t.Errorf("cancelled: rows %+v, want the cancellation", rows)
	}
}

// TestARuntimeInADirectoryNamedHomeIsNotABundle: in a location listed one level further, an
// entry named Contents with a runtime in its subdirectory Home is a runtime directory, not a
// bundle, so the Info.plist in the entry is not the runtime's and is not read.
func TestARuntimeInADirectoryNamedHomeIsNotABundle(t *testing.T) {
	home := filepath.Join(t.TempDir(), "alice")
	loc := location{kind: locationSDKMAN, folder: filepath.Join(".sdkman", "candidates", "java"),
		homes: toolHomes, nested: true}
	entry := filepath.Join(home, loc.folder, "Contents")
	testutil.WriteFile(t, filepath.Join(entry, "Home", releaseFile), zuluRelease)
	testutil.WriteFile(t, filepath.Join(entry, plistFile),
		`<plist version="1.0"><dict><key>CFBundleVersion</key><string>99</string></dict></plist>`)
	rd := reader{base: home, home: true, proceed: func() bool { return true }}
	rows, _ := rd.read(loc)
	if len(rows) != 1 || !rows[0].Entry.Found || !rows[0].ScanComplete ||
		rows[0].Entry.BundleVersion != "" || rows[0].Entry.JavaHome != filepath.Join(entry, "Home") {
		t.Errorf("rows %+v, want one complete row at Contents/Home with no bundle version", rows)
	}
}

// TestEveryColumnDeclaresHowOsqueryUsesIt: user, the constraint the scan narrows by, is indexed
// only, and every other column is optimized only (see JavaRuntimesColumns), so a column added with
// neither option or with both fails here.
func TestEveryColumnDeclaresHowOsqueryUsesIt(t *testing.T) {
	narrowing := map[string]bool{"user": true}
	found := 0
	for _, column := range JavaRuntimesColumns() {
		want := table.NewColumn(column.Name, column.Type, table.OptimizedColumn())
		if narrowing[column.Name] {
			found++
			want = table.NewColumn(column.Name, column.Type, table.IndexColumn())
		}
		if column != want {
			t.Errorf("%s column = %+v, want %+v", column.Name, column, want)
		}
	}
	if found != len(narrowing) {
		t.Errorf("found %d user columns, want %d", found, len(narrowing))
	}
}
