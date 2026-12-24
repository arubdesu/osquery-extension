package swift_packages

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"testing"

	"github.com/osquery/osquery-go/plugin/table"

	"github.com/macadmins/osquery-extension/pkg/devclients"
	"github.com/macadmins/osquery-extension/pkg/fsscan"
	"github.com/macadmins/osquery-extension/pkg/projectscan"
	"github.com/macadmins/osquery-extension/pkg/testutil"
	"github.com/macadmins/osquery-extension/pkg/utils"
)

// roster answers the users query with one login account per home. Every account is the account
// running the test, because the files under its home belong to that account and a different
// identity would make the table refuse them.
func roster(homes map[string]string) utils.OsqueryClienter {
	names := make([]string, 0, len(homes))
	for name := range homes {
		names = append(names, name)
	}
	sort.Strings(names)
	var rows []map[string]string
	uid, uuid := testutil.Account()
	for _, name := range names {
		rows = append(rows, map[string]string{
			"uid": uid, "uuid": uuid, "username": name,
			"directory": homes[name], "shell": "/bin/zsh",
		})
	}
	return &utils.MockOsqueryClienter{Data: map[string][]map[string]string{fsscan.UsersQuery: rows}}
}

// run generates the table's rows.
func run(t *testing.T, clienter utils.OsqueryClienter, qc table.QueryContext) []map[string]string {
	t.Helper()
	rows, err := generate(context.Background(), qc, clienter)
	if err != nil {
		t.Fatal(err)
	}
	return rows
}

// onPath constrains project_path to the given paths.
func onPath(paths ...string) table.QueryContext {
	var constraints []table.Constraint
	for _, path := range paths {
		constraints = append(constraints, table.Constraint{Operator: table.OperatorEquals, Expression: path})
	}
	return table.QueryContext{Constraints: map[string]table.ConstraintList{"project_path": {Constraints: constraints}}}
}

// claudeList writes a ~/.claude.json recording the given project directories.
func claudeList(t testing.TB, home string, projects ...string) {
	t.Helper()
	var entries []string
	for _, project := range projects {
		entries = append(entries, strconv.Quote(project)+`:{"lastSessionFirstPrompt":"never read"}`)
	}
	testutil.WriteFile(t, filepath.Join(home, ".claude.json"), `{"projects":{`+strings.Join(entries, ",")+`}}`)
}

// copyFixture writes a file under testdata to path.
func copyFixture(t *testing.T, path string, parts ...string) {
	t.Helper()
	testutil.WriteFile(t, path, string(readFixture(t, parts...)))
}

// infoPlist is the synthetic DerivedData info.plist naming workspace, a path in place of its
// placeholder project.
func infoPlist(t *testing.T, workspace string) string {
	t.Helper()
	data := string(readFixture(t, "synthetic", "derived-data", "info.plist"))
	return strings.Replace(data, "HOME_PLACEHOLDER/Code/App/App.xcodeproj", xmlText(workspace), 1)
}

// xmlText escapes a path as XML text with the named references plistxml reads, so a temporary
// directory with `&` or `<` in its path still gives an info.plist in Xcode's form.
func xmlText(text string) string {
	return strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;").Replace(text)
}

// hash is a DerivedData directory's 28-letter suffix.
const hash = "abcdefghijklmnopqrstuvwxyzab"

// derivedState is a version 7 workspace state Xcode keeps for a project: one checkout and an
// executable artifact bundle.
var derivedState = stateV7([]string{dependency("swiftlint", "remoteSourceControl",
	"https://github.com/realm/SwiftLint.git", `{"checkoutState":{"revision":"`+revisionA+
		`","version":"0.63.2"},"name":"sourceControlCheckout"}`)},
	[]string{artifact("swiftlint", "SwiftLintBinary", `{"checksum":"`+checksumA+`","type":"remote",`+
		`"url":"https://github.com/realm/SwiftLint/releases/download/0.63.2/SwiftLintBinary.artifactbundle.zip"}`,
		"/opt/a/SwiftLintBinary.artifactbundle", `{"typedArtifactsArchive":{"_0":["executable"]}}`)})

// countBy counts the rows by "<source_file> <source> <scan_complete>" for those with a source,
// and by warning for the others.
func countBy(rows []map[string]string, project string) map[string]int {
	counts := map[string]int{}
	for _, r := range rows {
		if r["project_path"] != project {
			continue
		}
		if r["source"] != "" {
			counts[r["source_file"]+" "+r["source"]+" "+r["scan_complete"]]++
		} else {
			counts["warning: "+r["warning"]]++
		}
	}
	return counts
}

// withDerivedData makes the DerivedData listing run for one test on macOS and Linux. Xcode writes
// POSIX paths, which a Windows home cannot contain. On macOS the scanner is left as it is, so a
// test there runs with the folders it sets itself.
func withDerivedData(t *testing.T) {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("Xcode does not run on Windows")
	}
	if derivedDataEnabled {
		return
	}
	folders := scanner.HomeFolders
	derivedDataEnabled = true
	scanner.HomeFolders = derivedDataFolders()
	t.Cleanup(func() { derivedDataEnabled, scanner.HomeFolders = false, folders })
}

// TestProjectAndXcodeRows: a recorded project's Package.resolved and .build/workspace-state.json,
// and an Xcode project DerivedData names, are each listed with their own source_file, and a
// DerivedData directory whose info.plist is outside Xcode's form still has its workspace state
// read, under its own path, and is counted.
func TestProjectAndXcodeRows(t *testing.T) {
	withDerivedData(t)
	home := filepath.Join(t.TempDir(), "alice")
	pkg := filepath.Join(home, "Code", "Pkg")
	copyFixture(t, filepath.Join(pkg, fileResolved), "real", "resolved-2", "swiftlint", fileResolved)
	copyFixture(t, filepath.Join(pkg, ".build", "workspace-state.json"), "real", "workspace-state-7",
		"whisperkit-bridge", "workspace-state.json")
	claudeList(t, home, pkg)

	app := filepath.Join(home, "Code", "App")
	copyFixture(t, filepath.Join(app, "App.xcodeproj", filepath.FromSlash(xcodeprojResolved)), "real",
		"resolved-3", "codeedit", fileResolved)
	derived := filepath.Join(home, filepath.FromSlash(derivedDataRel))
	appData := filepath.Join(derived, "App-"+hash)
	testutil.WriteFile(t, filepath.Join(appData, fileInfoPlist),
		infoPlist(t, filepath.Join(app, "App.xcodeproj")))
	testutil.WriteFile(t, filepath.Join(appData, filepath.FromSlash(fileDerivedState)), derivedState)
	otherData := filepath.Join(derived, "Other-"+strings.Repeat("q", 28))
	testutil.WriteFile(t, filepath.Join(otherData, fileInfoPlist), strings.Replace(
		infoPlist(t, filepath.Join(app, "App.xcodeproj")), "<dict>",
		"<dict><key>Extra</key><true/>", 1))
	testutil.WriteFile(t, filepath.Join(otherData, filepath.FromSlash(fileDerivedState)), derivedState)
	if err := os.MkdirAll(filepath.Join(derived, "CompilationCache.noindex"), 0o755); err != nil {
		t.Fatal(err)
	}

	rows := run(t, roster(map[string]string{"alice": home}), table.QueryContext{})
	for project, want := range map[string]map[string]int{
		pkg: {"Package.resolved resolved 1": 9, ".build/workspace-state.json installed 1": 5},
		app: {fileXcodeprojResolved + " resolved 1": 34, fileDerivedState + " installed 1": 1,
			fileDerivedState + " artifact 1": 1},
		otherData: {fileDerivedState + " installed 1": 1, fileDerivedState + " artifact 1": 1},
		derived:   {"warning: " + warnSentences[warnDerivedDataRecordUnsupported] + " [count=1]": 1},
	} {
		if got := countBy(rows, project); !equalCounts(got, want) {
			t.Errorf("%s: rows %v, want %v", project, got, want)
		}
	}
	for _, r := range rows {
		if r["source"] == sourceInstalled && r["project_path"] == app && r["install_path"] != appData {
			t.Errorf("installed row %v, want install_path %s", r, appData)
		}
		if r["source_file"] == fileProjectState && r["install_path"] != filepath.Join(pkg, ".build") {
			t.Errorf("installed row %v, want install_path in the project's .build", r)
		}
	}

	// A project_path constraint naming the Xcode project reads only its rows.
	named := run(t, roster(map[string]string{"alice": home}), onPath(app))
	if got := countBy(named, app); got[fileXcodeprojResolved+" resolved 1"] != 34 || len(named) != 36 {
		t.Errorf("rows under the constraint %v (%d), want the Xcode project's 36", got, len(named))
	}
}

// equalCounts reports whether two counts are equal.
func equalCounts(got, want map[string]int) bool {
	if len(got) != len(want) {
		return false
	}
	for key, count := range want {
		if got[key] != count {
			return false
		}
	}
	return true
}

// TestDerivedDataRecordForms: an info.plist outside Xcode's form names no project, and is
// counted.
func TestDerivedDataRecordForms(t *testing.T) {
	withDerivedData(t)
	for name, edit := range map[string]func(home, plist string) string{
		"a relative path": func(_, plist string) string {
			return strings.Replace(plist, "<string>/", "<string>", 1)
		},
		"a package directory": func(home, plist string) string {
			return strings.Replace(plist, xmlText(filepath.Join(home, "Code", "App", "App.xcodeproj")),
				xmlText(filepath.Join(home, "Code", "App")), 1)
		},
		"a path outside the home": func(home, plist string) string {
			return strings.Replace(plist, xmlText(home), "/opt/other", 1)
		},
		"a home in another case": func(home, plist string) string {
			return strings.Replace(plist, xmlText(home), xmlText(filepath.Join(filepath.Dir(home), "ALICE")), 1)
		},
		"a project directory past the path bound": func(home, plist string) string {
			return strings.Replace(plist, xmlText(filepath.Join(home, "Code", "App")),
				xmlText(filepath.Join(home, strings.Repeat("d/", 520)+"App")), 1)
		},
		"a missing date": func(_, plist string) string {
			return strings.Replace(plist, "<key>LastAccessedDate</key>", "<key>LastOpened</key>", 1)
		},
		"a date out of range": func(_, plist string) string {
			return strings.Replace(plist, "2026-12-01", "2026-13-01", 1)
		},
		"a path written twice with one text": func(_, plist string) string {
			start := strings.Index(plist, "\t<key>WorkspacePath</key>")
			end := strings.Index(plist, "</dict>")
			return plist[:end] + plist[start:end] + plist[end:]
		},
		"a date written twice with one text": func(_, plist string) string {
			start := strings.Index(plist, "\t<key>LastAccessedDate</key>")
			end := strings.Index(plist, "\t<key>WorkspacePath</key>")
			return plist[:end] + plist[start:end] + plist[end:]
		},
		"a binary property list": func(_, _ string) string { return "bplist00" },
		"cut short":              func(_, plist string) string { return plist[:len(plist)-20] },
	} {
		home := filepath.Join(t.TempDir(), "alice")
		app := filepath.Join(home, "Code", "App")
		copyFixture(t, filepath.Join(app, "App.xcodeproj", filepath.FromSlash(xcodeprojResolved)),
			"real", "resolved-3", "codeedit", fileResolved)
		dir := filepath.Join(home, filepath.FromSlash(derivedDataRel), "App-"+hash)
		testutil.WriteFile(t, filepath.Join(dir, fileInfoPlist),
			edit(home, infoPlist(t, filepath.Join(app, "App.xcodeproj"))))
		rows := run(t, roster(map[string]string{"alice": home}), table.QueryContext{})
		want := warnSentences[warnDerivedDataRecordUnsupported] + " [count=1]"
		if len(rows) != 1 || rows[0]["warning"] != want {
			t.Errorf("%s: rows %v, want one record_unsupported row", name, rows)
		}
	}
}

// TestStopBeforeXcodeResolved: a stop for the time budget or a cancellation before the Xcode
// project's Package.resolved is read, at either check before it, leaves that file unread and marks
// the rows already read from the DerivedData workspace state incomplete.
func TestStopBeforeXcodeResolved(t *testing.T) {
	withDerivedData(t)
	home := filepath.Join(t.TempDir(), "alice")
	app := filepath.Join(home, "Code", "App")
	copyFixture(t, filepath.Join(app, "App.xcodeproj", filepath.FromSlash(xcodeprojResolved)), "real",
		"resolved-3", "codeedit", fileResolved)
	appData := filepath.Join(home, filepath.FromSlash(derivedDataRel), "App-"+hash)
	testutil.WriteFile(t, filepath.Join(appData, fileInfoPlist), infoPlist(t, filepath.Join(app, "App.xcodeproj")))
	testutil.WriteFile(t, filepath.Join(appData, filepath.FromSlash(fileDerivedState)), derivedState)
	// derivedDataRows checks Continue five times before the workspace state is read, then twice in
	// resolvedRows before the Package.resolved is read.
	for _, allowed := range []int{5, 6, 7} {
		calls := 0
		scope := projectscan.HomeScope{Home: home, Wanted: func(string) bool { return true },
			Continue: func() bool {
				calls++
				return calls <= allowed
			}}
		rows := derivedDataRows(scope)
		listed, complete, resolved := 0, 0, 0
		for _, r := range rows {
			if !r.Entry.Listed() {
				continue
			}
			listed++
			if r.ScanComplete {
				complete++
			}
			if r.SourceFile == fileXcodeprojResolved {
				resolved++
			}
		}
		wantComplete, wantResolved := 0, 0
		if allowed == 7 {
			wantComplete, wantResolved = 36, 34
		}
		if listed != 2+wantResolved || complete != wantComplete || resolved != wantResolved {
			t.Errorf("%d checks allowed: %d rows listed, %d complete, %d from the Xcode Package.resolved, "+
				"want %d, %d, %d", allowed, listed, complete, resolved, 2+wantResolved, wantComplete, wantResolved)
		}
	}
}

// TestDerivedDataListing: DerivedData's own entries other than project directories are skipped,
// the most recently modified are read first up to the cap, and a link is counted.
func TestDerivedDataListing(t *testing.T) {
	withDerivedData(t)
	home := filepath.Join(t.TempDir(), "alice")
	derived := filepath.Join(home, filepath.FromSlash(derivedDataRel))
	for _, name := range []string{"SymbolCache.noindex", "App-short", "App-" + strings.ToUpper(hash)} {
		if err := os.MkdirAll(filepath.Join(derived, name), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Symlink(t.TempDir(), filepath.Join(derived, "Linked-"+hash)); err != nil {
		t.Fatal(err)
	}
	rows := run(t, roster(map[string]string{"alice": home}), table.QueryContext{})
	want := warnSentences[warnDerivedDataLinks] + " [count=1]"
	if len(rows) != 1 || rows[0]["warning"] != want || rows[0]["project_path"] != derived {
		t.Errorf("rows %v, want one links row about DerivedData", rows)
	}
}

// TestDerivedDataIsNotAProject: the DerivedData directory is listed as DerivedData alone, even when
// a client records it or a project_path constraint names it, so a Package.resolved in it is not
// read as a project's, and a directory in it that a client records is still a project.
func TestDerivedDataIsNotAProject(t *testing.T) {
	withDerivedData(t)
	home := filepath.Join(t.TempDir(), "alice")
	derived := filepath.Join(home, filepath.FromSlash(derivedDataRel))
	inside := filepath.Join(derived, "Pkg")
	for _, project := range []string{derived, inside} {
		copyFixture(t, filepath.Join(project, fileResolved), "real", "resolved-1",
			"accessibilitysnapshot", fileResolved)
	}
	testutil.WriteFile(t, filepath.Join(derived, "App-"+hash, fileInfoPlist), "bplist00")
	claudeList(t, home, derived, inside)
	want := map[string]int{
		"warning: " + warnSentences[warnDerivedDataRecordUnsupported] + " [count=1]": 1}
	for name, constraint := range map[string]table.QueryContext{"recorded": {}, "named": onPath(derived)} {
		rows := run(t, roster(map[string]string{"alice": home}), constraint)
		if got := countBy(rows, derived); !equalCounts(got, want) {
			t.Errorf("%s: rows %v, want %v", name, got, want)
		}
	}
	rows := run(t, roster(map[string]string{"alice": home}), table.QueryContext{})
	if got := countBy(rows, inside); !equalCounts(got, map[string]int{"Package.resolved resolved 1": 5}) {
		t.Errorf("a project inside: rows %v, want its 5 pins", got)
	}
}

// TestALongDerivedDataCanBeNamed: a project_path constraint that names a DerivedData directory whose
// path is longer than devclients.MaxProjectPathLen gets the rows an unconstrained query lists there.
func TestALongDerivedDataCanBeNamed(t *testing.T) {
	withDerivedData(t)
	home := t.TempDir()
	for len(home)+1+len(derivedDataRel) <= devclients.MaxProjectPathLen {
		missing := devclients.MaxProjectPathLen - len(home) - len(derivedDataRel)
		home = filepath.Join(home, strings.Repeat("h", min(missing, 200)))
	}
	if err := os.MkdirAll(home, 0o755); err != nil {
		t.Fatal(err)
	}
	// The directory's own path is longer than macOS opens, so it is made from the home down.
	root, err := os.OpenRoot(home)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = root.Close() }()
	if err := root.MkdirAll(derivedDataRel, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := root.Symlink("App", filepath.Join(derivedDataRel, "Linked-"+hash)); err != nil {
		t.Fatal(err)
	}
	derived := filepath.Join(home, derivedDataRel)
	want := warnSentences[warnDerivedDataLinks] + " [count=1]"
	for name, constraint := range map[string]table.QueryContext{"unconstrained": {}, "named": onPath(derived)} {
		rows := run(t, roster(map[string]string{"alice": home}), constraint)
		if len(rows) != 1 || rows[0]["warning"] != want || rows[0]["project_path"] != derived {
			t.Errorf("%s: rows %v, want one links row about DerivedData", name, rows)
		}
	}
}

// TestDerivedDataOffMacOS: where Xcode does not run, DerivedData is not listed.
func TestDerivedDataOffMacOS(t *testing.T) {
	enabled := derivedDataEnabled
	derivedDataEnabled = false
	t.Cleanup(func() { derivedDataEnabled = enabled })
	home := filepath.Join(t.TempDir(), "alice")
	testutil.WriteFile(t, filepath.Join(home, filepath.FromSlash(derivedDataRel), "App-"+hash,
		filepath.FromSlash(fileDerivedState)), derivedState)
	if rows := run(t, roster(map[string]string{"alice": home}), table.QueryContext{}); len(rows) != 0 {
		t.Errorf("rows %v, want none", rows)
	}
}

// TestFindingsAreAboutOneFile: a malformed workspace state is a warning row prefixed with its
// name, and the same project's Package.resolved rows stay complete.
func TestFindingsAreAboutOneFile(t *testing.T) {
	home := filepath.Join(t.TempDir(), "alice")
	pkg := filepath.Join(home, "Pkg")
	copyFixture(t, filepath.Join(pkg, fileResolved), "real", "resolved-1", "accessibilitysnapshot",
		fileResolved)
	testutil.WriteFile(t, filepath.Join(pkg, ".build", "workspace-state.json"), `{"version":7}`)
	claudeList(t, home, pkg)
	got := countBy(run(t, roster(map[string]string{"alice": home}), table.QueryContext{}), pkg)
	want := map[string]int{"Package.resolved resolved 1": 5,
		"warning: .build/workspace-state.json: " + warnSentences[warnStateMalformed]: 1}
	if !equalCounts(got, want) {
		t.Errorf("rows %v, want %v", got, want)
	}
}

// TestLoneRefusedLink: a recorded project whose only SwiftPM file is a symbolic link the scan
// does not follow is a source_link_refused row, not silence.
func TestLoneRefusedLink(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("creating a symbolic link needs a privilege on Windows")
	}
	home := filepath.Join(t.TempDir(), "alice")
	pkg := filepath.Join(home, "Pkg")
	outside := filepath.Join(t.TempDir(), fileResolved)
	copyFixture(t, outside, "real", "resolved-1", "accessibilitysnapshot", fileResolved)
	if err := os.MkdirAll(pkg, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(pkg, fileResolved)); err != nil {
		t.Fatal(err)
	}
	claudeList(t, home, pkg)
	got := countBy(run(t, roster(map[string]string{"alice": home}), table.QueryContext{}), pkg)
	want := map[string]int{"warning: Package.resolved: " + warnSentences[projectscan.WarnSourceLinkRefused]: 1}
	if !equalCounts(got, want) {
		t.Errorf("rows %v, want %v", got, want)
	}
}

// TestExampleOutput shows the rows the issue's example query returns, with the account and its
// home replaced by placeholders.
func TestExampleOutput(t *testing.T) {
	withDerivedData(t)
	home := filepath.Join(t.TempDir(), "alice")
	app := filepath.Join(home, "Code", "App")
	testutil.WriteFile(t, filepath.Join(app, "App.xcodeproj", filepath.FromSlash(xcodeprojResolved)),
		resolvedV2("3", pinV2(`"identity":"swiftlint","kind":"remoteSourceControl",`+
			`"location":"https://github.com/realm/SwiftLint.git","state":{"revision":"`+revisionA+
			`","version":"0.63.2"}`)))
	dir := filepath.Join(home, filepath.FromSlash(derivedDataRel), "App-"+hash)
	testutil.WriteFile(t, filepath.Join(dir, fileInfoPlist), infoPlist(t, filepath.Join(app, "App.xcodeproj")))
	testutil.WriteFile(t, filepath.Join(dir, filepath.FromSlash(fileDerivedState)), derivedState)
	columns := []string{"package_identity", "version", "revision", "state", "resolved_kind",
		"resolved_host", "artifact_types", "source", "source_file", "install_path", "project_path",
		"scan_complete"}
	var selected []map[string]string
	for _, r := range run(t, roster(map[string]string{"alice": home}), table.QueryContext{}) {
		if r["package_identity"] != "swiftlint" {
			continue
		}
		picked := map[string]string{}
		for _, column := range columns {
			picked[column] = strings.ReplaceAll(r[column], home, "/Users/USER")
		}
		selected = append(selected, picked)
	}
	out, err := json.Marshal(selected)
	if err != nil {
		t.Fatal(err)
	}
	want := `[{"artifact_types":"","install_path":"/Users/USER/Library/Developer/Xcode/DerivedData/App-abcdefghijklmnopqrstuvwxyzab","package_identity":"swiftlint","project_path":"/Users/USER/Code/App","resolved_host":"github.com","resolved_kind":"remote","revision":"0123456789abcdef0123456789abcdef01234567","scan_complete":"1","source":"installed","source_file":"SourcePackages/workspace-state.json","state":"checkout","version":"0.63.2"},` +
		`{"artifact_types":"executable","install_path":"/Users/USER/Library/Developer/Xcode/DerivedData/App-abcdefghijklmnopqrstuvwxyzab","package_identity":"swiftlint","project_path":"/Users/USER/Code/App","resolved_host":"github.com","resolved_kind":"remote","revision":"","scan_complete":"1","source":"artifact","source_file":"SourcePackages/workspace-state.json","state":"","version":""},` +
		`{"artifact_types":"","install_path":"","package_identity":"swiftlint","project_path":"/Users/USER/Code/App","resolved_host":"github.com","resolved_kind":"remote","revision":"0123456789abcdef0123456789abcdef01234567","scan_complete":"1","source":"resolved","source_file":"*.xcodeproj/project.xcworkspace/xcshareddata/swiftpm/Package.resolved","state":"","version":"0.63.2"}]`
	if string(out) != want {
		t.Errorf("rows\n%s\nwant\n%s", out, want)
	}
}

// TestEveryColumnDeclaresHowOsqueryUsesIt: user and project_path, the constraints the scan narrows
// by, are indexed only, and every other column is optimized only (see SwiftPackagesColumns), so a
// column added with neither option or with both fails here.
func TestEveryColumnDeclaresHowOsqueryUsesIt(t *testing.T) {
	narrowing := map[string]bool{"user": true, "project_path": true}
	found := 0
	for _, column := range SwiftPackagesColumns() {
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
		t.Errorf("found %d of the user and project_path columns, want %d", found, len(narrowing))
	}
}
