package php_packages

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"io/fs"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"slices"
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

// wantUID is the uid column the test account reports.
var wantUID, _ = testutil.Account()

// ownerID is the owner the test account's files have, in the form the scan's reads take: the
// whole SID on Windows and the uid on POSIX.
func ownerID() string {
	uid, sid := testutil.Account()
	if sid != "" {
		return sid
	}
	return uid
}

// roster answers the users query with one login account per home, each the account running the
// test, which owns the files.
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

// run generates the table's rows, with /etc/xdg taken as absent so the Composer home choice does
// not depend on the computer.
func run(t *testing.T, clienter utils.OsqueryClienter, qc table.QueryContext) []map[string]string {
	t.Helper()
	withSystemXDG(t, false)
	rows, err := generate(context.Background(), qc, clienter)
	if err != nil {
		t.Fatal(err)
	}
	return rows
}

// composerHomeRel is the Composer home this platform reads when only one exists, relative to the
// home: the roaming one on Windows and .composer elsewhere.
func composerHomeRel() string {
	if runtime.GOOS == "windows" {
		return windowsComposerDir
	}
	return dotComposerDir
}

// withSystemXDG substitutes whether /etc/xdg is a directory for one test.
func withSystemXDG(t *testing.T, present bool) {
	saved := systemXDGDir
	systemXDGDir = func() bool { return present }
	t.Cleanup(func() { systemXDGDir = saved })
}

// onPath constrains project_path to each of paths.
func onPath(paths ...string) table.QueryContext {
	var constraints []table.Constraint
	for _, path := range paths {
		constraints = append(constraints, table.Constraint{Operator: table.OperatorEquals, Expression: path})
	}
	return table.QueryContext{Constraints: map[string]table.ConstraintList{
		"project_path": {Constraints: constraints}}}
}

// homeRowsOf is homeRows as newScanner sets it for a query with no project_path constraint.
func homeRowsOf(states *homeStates) func(projectscan.HomeScope) []row {
	return homeRows(states, projectRows(states, func(string) bool { return true }, true), nil)
}

// claudeList records projects in Claude Code's project list.
func claudeList(t testing.TB, home string, projects ...string) {
	t.Helper()
	var entries []string
	for _, project := range projects {
		entries = append(entries, strconv.Quote(project)+`:{}`)
	}
	testutil.WriteFile(t, filepath.Join(home, ".claude.json"), `{"projects":{`+strings.Join(entries, ",")+`}}`)
}

// projectWith writes files in a recorded project and returns the home and the project.
func projectWith(t *testing.T, files map[string]string) (home, project string) {
	t.Helper()
	home = filepath.Join(t.TempDir(), "alice")
	project = filepath.Join(home, "site")
	for name, content := range files {
		testutil.WriteFile(t, filepath.Join(project, filepath.FromSlash(name)), content)
	}
	claudeList(t, home, project)
	return home, project
}

// packages returns "<name>@<version> <source_file> plugin=<composer_plugin>/<plugin_allowed>" for
// each package row.
func packages(rows []map[string]string) []string {
	var out []string
	for _, r := range rows {
		if r["package_name"] != "" {
			out = append(out, r["package_name"]+"@"+r["version"]+" "+r["source_file"]+" plugin="+
				r["composer_plugin"]+"/"+r["plugin_allowed"]+" complete="+r["scan_complete"])
		}
	}
	sort.Strings(out)
	return out
}

// warnings returns each row's warning.
func warnings(rows []map[string]string) []string {
	var out []string
	for _, r := range rows {
		if r["warning"] != "" {
			out = append(out, r["warning"])
		}
	}
	return out
}

// hasWarning reports whether a row's warning starts with prefix, a file name and a sentence. A
// code with no sentence panics, failing the calling test, so a prefix of only the file name
// cannot match another warning, nor a negated check pass without checking anything.
func hasWarning(rows []map[string]string, file string, code warnCode) bool {
	want := warnSentences[code]
	if want == "" {
		panic("hasWarning: " + string(code) + " has no sentence")
	}
	if file != "" {
		want = file + ": " + want
	}
	for _, got := range warnings(rows) {
		if strings.HasPrefix(got, want) {
			return true
		}
	}
	return false
}

// lockWith is a composer.lock with the given package entries in packages.
func lockWith(entries ...string) string {
	return `{"content-hash":"0f","packages":[` + strings.Join(entries, ",") +
		`],"packages-dev":[],"plugin-api-version":"2.6.0"}`
}

// installedWith is a Composer 2 install record with the given entries, the dev ones named.
func installedWith(devNames []string, entries ...string) string {
	quoted := make([]string, 0, len(devNames))
	for _, name := range devNames {
		quoted = append(quoted, strconv.Quote(name))
	}
	return `{"packages":[` + strings.Join(entries, ",") + `],"dev":true,"dev-package-names":[` +
		strings.Join(quoted, ",") + `]}`
}

const (
	refA = "12fb2dfe5e16183de69e784a7b84046c43d97e8e"
	refB = "3d37e8597c2290c095433b4260563986f857a274"
	// installersEntry is a plugin as Packagist writes it, with an empty shasum.
	installersEntry = `{"name":"composer/installers","version":"v2.3.0","type":"composer-plugin",` +
		`"require":{"composer-plugin-api":"^1.0 || ^2.0"},"extra":{"class":"Composer\\Installers\\Plugin"},` +
		`"source":{"type":"git","url":"https://github.com/composer/installers.git","reference":"` + refA + `"},` +
		`"dist":{"type":"zip","url":"https://api.github.com/repos/composer/installers/zipball/` + refA +
		`","reference":"` + refA + `","shasum":""}}`
	monologEntry = `{"name":"monolog/monolog","version":"3.9.0","type":"library",` +
		`"source":{"type":"git","url":"https://github.com/Seldaek/monolog.git","reference":"` + refB + `"},` +
		`"dist":{"type":"zip","url":"https://api.github.com/repos/Seldaek/monolog/zipball/` + refB +
		`","reference":"` + refB + `","shasum":"0123456789abcdef0123456789abcdef01234567"}}`
	allowInstallers = `{"config":{"allow-plugins":{"composer/installers":true}}}`
)

// TestListsAProjectsLockAndInstallRecord: a recorded project lists the lock file's packages and
// the install record's, each with every column, and a plugin the project allows reads 1.
func TestListsAProjectsLockAndInstallRecord(t *testing.T) {
	home, project := projectWith(t, map[string]string{
		manifestFile:         allowInstallers,
		lockFile:             lockWith(installersEntry, monologEntry),
		installedDefaultFile: installedWith([]string{"monolog/monolog"}, installersEntry, monologEntry),
	})
	rows := run(t, roster(map[string]string{"alice": home}), table.QueryContext{})
	if got := warnings(rows); len(got) != 0 {
		t.Fatalf("warnings = %v", got)
	}
	want := []string{
		"composer/installers@v2.3.0 composer.lock plugin=1/1 complete=1",
		"composer/installers@v2.3.0 vendor/composer/installed.json plugin=1/1 complete=1",
		"monolog/monolog@3.9.0 composer.lock plugin=0/ complete=1",
		"monolog/monolog@3.9.0 vendor/composer/installed.json plugin=0/ complete=1",
	}
	if got := packages(rows); strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Fatalf("packages =\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
	for _, r := range rows {
		if len(r) != len(PHPPackagesColumns()) {
			t.Errorf("a row has %d columns, the schema %d", len(r), len(PHPPackagesColumns()))
		}
		if r["package_name"] == "composer/installers" && r["source_file"] == lockFile {
			for column, value := range map[string]string{
				"source": sourceLockfile, "package_type": "composer-plugin", "relationship": "", "dependency_type": "prod",
				"plugin_api_version": "2.6.0", "resolved_kind": "remote",
				"resolved_host": "api.github.com", "reference": refA, "checksum_recorded": "0",
				"checksum": "", "phar_sha256": "", "project_path": project, "user": "alice",
				"uid": wantUID,
			} {
				if r[column] != value {
					t.Errorf("%s = %q, want %q", column, r[column], value)
				}
			}
		}
		if r["package_name"] == "monolog/monolog" && r["source_file"] == installedDefaultFile {
			if r["source"] != sourceInstalled || r["dependency_type"] != "dev" || r["checksum_recorded"] != "1" ||
				r["checksum"] != "0123456789abcdef0123456789abcdef01234567" {
				t.Errorf("installed monolog = %v", r)
			}
		}
	}
}

// TestPluginAllowedFollowsTheMergedSettings: the Composer home's config.json is merged under the
// project's composer.json as Config::merge does, and each case reads the plugin_allowed Composer
// decides.
func TestPluginAllowedFollowsTheMergedSettings(t *testing.T) {
	for name, testCase := range map[string]struct {
		home, project string
		want          string
	}{
		"neither sets it":              {"", `{}`, ""},
		"an empty object is unset":     {"", `{"config":{"allow-plugins":{}}}`, ""},
		"the project allows":           {"", allowInstallers, "1"},
		"the project denies":           {"", `{"config":{"allow-plugins":{"composer/*":false}}}`, "0"},
		"no pattern matches":           {"", `{"config":{"allow-plugins":{"other/x":true}}}`, ""},
		"case is ignored":              {"", `{"config":{"allow-plugins":{"Composer/Install*":true}}}`, "1"},
		"the home allows":              {`{"config":{"allow-plugins":{"composer/installers":true}}}`, `{}`, "1"},
		"the project's pattern first":  {`{"config":{"allow-plugins":{"composer/*":true}}}`, `{"config":{"allow-plugins":{"composer/installers":false}}}`, "0"},
		"the home's pattern after":     {`{"config":{"allow-plugins":{"composer/*":true}}}`, `{"config":{"allow-plugins":{"other/x":false}}}`, "1"},
		"the project's true wins":      {`{"config":{"allow-plugins":false}}`, `{"config":{"allow-plugins":true}}`, "1"},
		"the home's false is replaced": {`{"config":{"allow-plugins":false}}`, `{"config":{"allow-plugins":{"other/x":true}}}`, ""},
		"a repeated key keeps its last": {"", `{"config":{"allow-plugins":{"composer/installers":true,` +
			`"composer/installers":false}}}`, "0"},
		"an unknown home the project cannot decide": {`{"config":{"allow-plugins":{"x/y":"yes"}}}`, allowInstallers, ""},
		"an unknown home undecided":                 {`{"config":{"allow-plugins":{"x/y":"yes"}}}`, `{}`, ""},
		"a home list Composer stops on":             {`{"config":{"allow-plugins":["other/pkg"]}}`, allowInstallers, ""},
		"a home integer key Composer stops on":      {`{"config":{"allow-plugins":{"0":true}}}`, allowInstallers, ""},
		"a home list is no settings":                {`[{"config":{"allow-plugins":false}}]`, allowInstallers, "1"},
		"package-versions-deprecated unset":         {"", `{}`, ""},
		"package-versions-deprecated allowed":       {"", `{"config":{"allow-plugins":{"composer/*":true}}}`, "1"},
		"package-versions-deprecated unmatched":     {"", `{"config":{"allow-plugins":{"other/x":true}}}`, "0"},
		"package-versions-deprecated unknown":       {`{"config":{"allow-plugins":{"x/y":"yes"}}}`, `{}`, ""},
	} {
		t.Run(name, func(t *testing.T) {
			entry, plugin := installersEntry, "composer/installers"
			if strings.HasPrefix(name, "package-versions-deprecated") {
				plugin = "composer/package-versions-deprecated"
				entry = strings.Replace(entry, "composer/installers", plugin, 1)
			}
			home, _ := projectWith(t, map[string]string{manifestFile: testCase.project,
				lockFile: lockWith(entry)})
			if testCase.home != "" {
				testutil.WriteFile(t, filepath.Join(home, composerHomeRel(), homeConfigFile), testCase.home)
			}
			rows := run(t, roster(map[string]string{"alice": home}), table.QueryContext{})
			var got []string
			for _, r := range rows {
				if r["package_name"] == plugin {
					got = append(got, r["plugin_allowed"])
					// A NULL plugin_allowed is counted, and its file is never complete.
					if r["plugin_allowed"] == "" && (r["scan_complete"] != "0" ||
						!hasWarning(rows, lockFile, warnValuesDropped)) {
						t.Errorf("a NULL plugin_allowed listed complete or not counted: %v", rows)
					}
				}
			}
			if len(got) != 1 || got[0] != testCase.want {
				t.Errorf("plugin_allowed = %v, want %q; rows %v", got, testCase.want, rows)
			}
		})
	}
}

// TestPreferredInstallDecidesTheLocation: a lock file entry with a dist and a source reports the
// dist only when the merged preferred-install is `dist`, the default, and is withheld and counted
// otherwise. An entry with only a dist, and an install record's installation-source, do not
// depend on it.
func TestPreferredInstallDecidesTheLocation(t *testing.T) {
	distOnly := `{"name":"a/b","version":"1.0.0","dist":{"type":"zip","url":"https://dist.example.com/a.zip"}}`
	installed := strings.Replace(monologEntry, `"type":"library",`, `"type":"library","installation-source":"dist",`, 1)
	for name, testCase := range map[string]struct {
		home, project string
		withheld      bool
		// homeUnsure is set when the home's config.json leaves the home unsure, so the install
		// record's rows are incomplete too.
		homeUnsure bool
	}{
		"unset":                                {"", `{}`, false, false},
		"dist":                                 {"", `{"config":{"preferred-install":"dist"}}`, false, false},
		"a dist wildcard":                      {"", `{"config":{"preferred-install":{"*":"dist"}}}`, false, false},
		"source":                               {"", `{"config":{"preferred-install":"source"}}`, true, false},
		"auto":                                 {"", `{"config":{"preferred-install":"auto"}}`, true, false},
		"a source pattern":                     {"", `{"config":{"preferred-install":{"monolog/*":"source","*":"dist"}}}`, true, false},
		"dist without a wildcard":              {"", `{"config":{"preferred-install":{"monolog/*":"dist"}}}`, false, false},
		"dist patterns over the home's source": {`{"config":{"preferred-install":"source"}}`, `{"config":{"preferred-install":{"monolog/*":"dist"}}}`, true, false},
		"dist patterns over the home's dist":   {`{"config":{"preferred-install":{"x/*":"dist"}}}`, `{"config":{"preferred-install":{"monolog/*":"dist"}}}`, false, false},
		"the home's source":                    {`{"config":{"preferred-install":"source"}}`, `{}`, true, false},
		"the project replaces":                 {`{"config":{"preferred-install":"source"}}`, `{"config":{"preferred-install":{"*":"dist"}}}`, false, false},
		"an object is not undone":              {`{"config":{"preferred-install":{"x/*":"source"}}}`, `{"config":{"preferred-install":"dist"}}`, true, false},
		"an integer key":                       {"", `{"config":{"preferred-install":{"0":"dist","*":"dist"}}}`, true, false},
		"the home's integer key is not undone": {`{"config":{"preferred-install":{"0":"dist"}}}`, `{"config":{"preferred-install":"dist"}}`, true, true},
	} {
		t.Run(name, func(t *testing.T) {
			home, _ := projectWith(t, map[string]string{manifestFile: testCase.project,
				lockFile:             lockWith(monologEntry, distOnly),
				installedDefaultFile: installedWith(nil, installed)})
			if testCase.home != "" {
				testutil.WriteFile(t, filepath.Join(home, composerHomeRel(), homeConfigFile), testCase.home)
			}
			rows := run(t, roster(map[string]string{"alice": home}), table.QueryContext{})
			seen := map[string]int{}
			for _, r := range rows {
				if r["package_name"] != "" {
					seen[r["package_name"]+" "+r["source_file"]]++
				}
				switch {
				case r["package_name"] == "a/b":
					if r["resolved_host"] != "dist.example.com" {
						t.Errorf("dist only: %v", r)
					}
				case r["package_name"] == "monolog/monolog" && r["source_file"] == installedDefaultFile:
					if r["resolved_host"] != "api.github.com" || (r["scan_complete"] == "1") == testCase.homeUnsure {
						t.Errorf("installed: %v", r)
					}
				case r["package_name"] == "monolog/monolog":
					wantKind, wantHost := "remote", "api.github.com"
					if testCase.withheld {
						wantKind, wantHost = "", ""
					}
					if r["resolved_kind"] != wantKind || r["resolved_host"] != wantHost ||
						(r["scan_complete"] == "1") == testCase.withheld {
						t.Errorf("lock: %v", r)
					}
				}
			}
			want := map[string]int{"a/b " + lockFile: 1, "monolog/monolog " + lockFile: 1,
				"monolog/monolog " + installedDefaultFile: 1}
			if !reflect.DeepEqual(seen, want) {
				t.Errorf("package rows = %v, want %v", seen, want)
			}
			if hasWarning(rows, lockFile, warnValuesDropped) != testCase.withheld {
				t.Errorf("warnings = %v", warnings(rows))
			}
		})
	}
}

// TestASourceWithAnEmptyTypeLeavesTheDist: a source whose type is empty is one
// getAvailableSources does not list, so preferred-install does not withhold the dist.
func TestASourceWithAnEmptyTypeLeavesTheDist(t *testing.T) {
	entry := `{"name":"a/b","version":"1.0.0","dist":{"type":"zip","url":"https://dist.example.com/a.zip"},` +
		`"source":{"type":"","url":"https://github.com/a/b.git","reference":"` + refA + `"}}`
	home, _ := projectWith(t, map[string]string{manifestFile: `{"config":{"preferred-install":"source"}}`,
		lockFile: lockWith(entry)})
	rows := run(t, roster(map[string]string{"alice": home}), table.QueryContext{})
	found := 0
	for _, r := range rows {
		if r["package_name"] == "a/b" {
			found++
			if r["resolved_host"] != "dist.example.com" || r["scan_complete"] != "1" {
				t.Errorf("row = %v", r)
			}
		}
	}
	if found != 1 {
		t.Errorf("a/b rows = %d, want 1; rows %v", found, rows)
	}
}

// TestAnUndecidedHomeLeavesPreferredInstallToTheProject: when two undecided Composer homes give
// different preferred-install values in modeled forms, a project's string `dist` replaces either,
// so the dist's location is reported.
func TestAnUndecidedHomeLeavesPreferredInstallToTheProject(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Windows has one Composer home")
	}
	for project, withheld := range map[string]bool{
		`{"config":{"preferred-install":"dist"}}`:       false,
		`{"config":{"preferred-install":{"*":"dist"}}}`: false,
		`{}`: true,
		`{"config":{"preferred-install":{"monolog/*":"dist"}}}`: true,
	} {
		home, _ := projectWith(t, map[string]string{manifestFile: project, lockFile: lockWith(monologEntry)})
		withSystemXDG(t, false)
		testutil.WriteFile(t, filepath.Join(home, xdgComposerDir, homeConfigFile), `{"config":{"preferred-install":"source"}}`)
		testutil.WriteFile(t, filepath.Join(home, dotComposerDir, homeConfigFile), `{}`)
		rows := run(t, roster(map[string]string{"alice": home}), table.QueryContext{})
		found := 0
		for _, r := range rows {
			if r["package_name"] == "monolog/monolog" {
				found++
				if (r["resolved_host"] == "") != withheld {
					t.Errorf("%s: row = %v", project, r)
				}
			}
		}
		if found != 1 {
			t.Errorf("%s: monolog/monolog rows = %d, want 1", project, found)
		}
	}
}

// TestAnUndecidedHomeComparesTheVendorDirPath: two undecided Composer homes whose vendor-dir
// differs only by a trailing separator give one install record path, which a project follows,
// with its rows incomplete beside php_composer_home_undecided, as an undecided home is unsure.
func TestAnUndecidedHomeComparesTheVendorDirPath(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Windows has one Composer home")
	}
	home, _ := projectWith(t, map[string]string{manifestFile: `{}`,
		"deps/composer/installed.json": installedWith(nil, monologEntry)})
	withSystemXDG(t, false)
	testutil.WriteFile(t, filepath.Join(home, xdgComposerDir, homeConfigFile), `{"config":{"vendor-dir":"deps"}}`)
	testutil.WriteFile(t, filepath.Join(home, dotComposerDir, homeConfigFile), `{"config":{"vendor-dir":"deps/"}}`)
	rows := run(t, roster(map[string]string{"alice": home}), table.QueryContext{})
	want := []string{"monolog/monolog@3.9.0 composer/installed.json plugin=0/ complete=0"}
	if got := packages(rows); !reflect.DeepEqual(got, want) || !hasWarning(rows, homeConfigFile, warnHomeUndecided) {
		t.Errorf("packages = %v, warnings %v", got, warnings(rows))
	}
}

// TestAWithheldLocationIsCountedOnce: a dist location whose host is already withheld and counted
// is not counted again when preferred-install withholds the location.
func TestAWithheldLocationIsCountedOnce(t *testing.T) {
	entry := `{"name":"a/b","version":"1.0.0","dist":{"type":"zip","url":"https://0x7f000001/a.zip"},` +
		`"source":{"type":"git","url":"https://github.com/a/b.git","reference":"` + refA + `"}}`
	home, _ := projectWith(t, map[string]string{manifestFile: `{"config":{"preferred-install":"source"}}`,
		lockFile: lockWith(entry)})
	rows := run(t, roster(map[string]string{"alice": home}), table.QueryContext{})
	want := lockFile + ": " + warnSentences[warnValuesDropped]
	matched := 0
	for _, warning := range warnings(rows) {
		if strings.HasPrefix(warning, want) {
			matched++
			if warning != want+" [count=1]" {
				t.Errorf("warning = %q", warning)
			}
		}
	}
	if matched != 1 {
		t.Errorf("values_dropped warnings = %d, want 1: %v", matched, warnings(rows))
	}
}

// TestAComposerJSONOutsideTheSchemaDecidesNothing: a composer.json with a top-level or config
// member of a type the schema does not allow, such as a config of null or an empty list, an
// allow-plugins of an empty list, a vendor-dir that is a number or a require that is a list, is
// one Composer refuses, so its other settings decide nothing either: plugin_allowed is withheld
// and counted, and the lock file's rows are incomplete.
func TestAComposerJSONOutsideTheSchemaDecidesNothing(t *testing.T) {
	for _, project := range []string{`{"config":null}`, `{"config":[]}`, `{"config":{"allow-plugins":[]}}`,
		`{"config":{"vendor-dir":123,"allow-plugins":true}}`, `{"config":{"lock":"no","allow-plugins":true}}`,
		`{"config":{"preferred-install":[],"allow-plugins":true}}`, `{"config":{"allow-plugins":{"composer/installers":1}}}`,
		`{"config":{"preferred-install":{"*":true},"allow-plugins":true}}`, `{"require":[],"config":{"allow-plugins":true}}`,
		`{"name":5,"config":{"allow-plugins":true}}`, `{"config":{"process-timeout":1.5,"allow-plugins":true}}`,
		`{"config":{"bin-compat":"other","allow-plugins":true}}`, `{"\u0000x":1,"config":{"allow-plugins":true}}`} {
		home, _ := projectWith(t, map[string]string{manifestFile: project, lockFile: lockWith(installersEntry)})
		testutil.WriteFile(t, filepath.Join(home, composerHomeRel(), homeConfigFile), `{"config":{"allow-plugins":true}}`)
		rows := run(t, roster(map[string]string{"alice": home}), table.QueryContext{})
		if got := packages(rows); len(got) != 1 || got[0] != "composer/installers@v2.3.0 composer.lock plugin=1/ complete=0" {
			t.Errorf("%s: packages = %v", project, got)
		}
		if !hasWarning(rows, manifestFile, warnSettingsUnusable) || !hasWarning(rows, lockFile, warnValuesDropped) {
			t.Errorf("%s: warnings = %v", project, warnings(rows))
		}
	}
}

// TestAnUnusableSettingsFileIsReported: a home config.json Composer would read differently makes
// plugin_allowed NULL, counted in the lock file's values_dropped, with php_settings_unusable about
// config.json, and the lock file's rows incomplete.
func TestAnUnusableSettingsFileIsReported(t *testing.T) {
	home, _ := projectWith(t, map[string]string{manifestFile: `{}`, lockFile: lockWith(installersEntry)})
	testutil.WriteFile(t, filepath.Join(home, composerHomeRel(), homeConfigFile),
		`{"config":{"allow-plugins":["composer/installers"]}}`)
	rows := run(t, roster(map[string]string{"alice": home}), table.QueryContext{})
	if got := packages(rows); len(got) != 1 || got[0] != "composer/installers@v2.3.0 composer.lock plugin=1/ complete=0" {
		t.Errorf("packages = %v", got)
	}
	if !hasWarning(rows, homeConfigFile, warnSettingsUnusable) || !hasWarning(rows, lockFile, warnValuesDropped) {
		t.Errorf("warnings = %v", warnings(rows))
	}
}

// TestAHomeConfigComposerMayStopAtIsReported: a home config.json form Composer may stop on
// before it merges the project's composer.json, such as a member of a type the schema refuses, a
// non-empty list or integer key in `config`, a `bin-compat` outside its enum or a repository
// definition, leaves plugin_allowed NULL whatever the project
// allows, counted in the lock file's values_dropped, with php_settings_unusable about config.json,
// and the lock file's rows incomplete.
func TestAHomeConfigComposerMayStopAtIsReported(t *testing.T) {
	for _, config := range []string{`{"config":{"github-oauth":"not-an-array"}}`,
		`{"config":{"vendor-dir":[]}}`, `{"config":{"process-timeout":"bad"}}`,
		`{"config":["x"]}`, `{"config":{"0":"x"}}`, `{"config":{"bin-compat":"x"}}`,
		`{"repositories":[{"url":"https://example.com"}]}`} {
		home, _ := projectWith(t, map[string]string{
			manifestFile: `{"config":{"allow-plugins":{"composer/installers":true}}}`,
			lockFile:     lockWith(installersEntry)})
		testutil.WriteFile(t, filepath.Join(home, composerHomeRel(), homeConfigFile), config)
		rows := run(t, roster(map[string]string{"alice": home}), table.QueryContext{})
		if got := packages(rows); len(got) != 1 || got[0] != "composer/installers@v2.3.0 composer.lock plugin=1/ complete=0" {
			t.Errorf("%s: packages = %v", config, got)
		}
		if !hasWarning(rows, homeConfigFile, warnSettingsUnusable) || !hasWarning(rows, lockFile, warnValuesDropped) {
			t.Errorf("%s: warnings = %v", config, warnings(rows))
		}
	}
}

// TestAComposerJSONComposerMayStopOnIsReported: a composer.json the schema check passes that
// Composer stops on before it loads any plugin, with a `config` key the schema does not list, such
// as an integer key, or an `allow-plugins` key PHP stores as an integer, is taken as refused: every
// lock file row reads scan_complete = 0, not only the plugin rows, with php_settings_unusable about
// composer.json.
func TestAComposerJSONComposerMayStopOnIsReported(t *testing.T) {
	for _, manifest := range []string{
		`{"config":{"0":"x","allow-plugins":{"composer/installers":true}}}`,
		`{"config":{"allow-plugins":{"0":true}}}`,
	} {
		home, _ := projectWith(t, map[string]string{manifestFile: manifest,
			lockFile: lockWith(`{"name":"monolog/monolog","version":"3.5.0","type":"library"}`)})
		rows := run(t, roster(map[string]string{"alice": home}), table.QueryContext{})
		if got := packages(rows); len(got) != 1 || got[0] != "monolog/monolog@3.5.0 composer.lock plugin=0/ complete=0" {
			t.Errorf("%s: packages = %v", manifest, got)
		}
		if !hasWarning(rows, manifestFile, warnSettingsUnusable) {
			t.Errorf("%s: warnings = %v", manifest, warnings(rows))
		}
	}
}

// TestAComposerJSONWithAnUnlistedConfigKeyIsUsed: a `config` key the schema does not list, such as
// one a plugin reads or a misspelled one, is one Composer stores and goes on, so the project's
// allow-plugins decides and the lock file's rows are complete.
func TestAComposerJSONWithAnUnlistedConfigKeyIsUsed(t *testing.T) {
	home, _ := projectWith(t, map[string]string{manifestFile: `{"config":{"fxp-asset":{"enabled":false},` +
		`"cache-dir:":"x","allow-plugins":{"composer/installers":true}}}`, lockFile: lockWith(installersEntry)})
	rows := run(t, roster(map[string]string{"alice": home}), table.QueryContext{})
	if got := packages(rows); len(got) != 1 ||
		got[0] != "composer/installers@v2.3.0 composer.lock plugin=1/1 complete=1" || len(warnings(rows)) != 0 {
		t.Errorf("packages = %v, warnings = %v", got, warnings(rows))
	}
}

// TestARepositoryComposerMayStopOnIsReported: a composer.json repository outside the forms the
// table checked, such as one of type pear, whose constructor always throws, artifact, whose
// constructor throws without PHP's zip extension, forgejo, which RepositoryFactory::manager does
// not register, or a vcs one with `only-branches`, may stop Composer when it creates the root
// package's repositories, before it loads any plugin, so the composer.json is taken as refused:
// the plugin's plugin_allowed is withheld and counted and every lock file and install record row
// is incomplete. A type a later repeated key replaces, in the entry or in a named `repositories`
// object, does not count.
func TestARepositoryComposerMayStopOnIsReported(t *testing.T) {
	const allow = `"config":{"allow-plugins":{"composer/installers":true}}`
	for repositories, refused := range map[string]bool{
		`[{"type":"pear","url":"https://pear.corp.example.com"}]`:                                  true,
		`[{"type":"artifact","url":"./zips"}]`:                                                     true,
		`{"local":{"type":"artifact","url":"./zips"}}`:                                             true,
		`[{"type":"vcs","type":"pe\u0061r","url":"https://pear.corp.example.com"}]`:                true,
		`[{"type":"pear","type":"vcs","url":"https://git.corp.example.com/a.git"}]`:                false,
		`{"x":{"type":"pear","url":"u"},"x":{"type":"path","url":"../lib"}}`:                       false,
		`[{"type":"composer","url":"https://packagist.corp.example.com"},{"packagist.org":false}]`: false,
		`[{"type":"forgejo","url":"https://codeberg.org/vendor/pkg"}]`:                             true,
		`[{"type":"vcs","url":"https://git.corp.example.com/a.git","only-branches":["main"]}]`:     true,
	} {
		home, _ := projectWith(t, map[string]string{
			manifestFile:         `{` + allow + `,"repositories":` + repositories + `}`,
			lockFile:             lockWith(installersEntry, monologEntry),
			installedDefaultFile: installedWith(nil, installersEntry),
		})
		rows := run(t, roster(map[string]string{"alice": home}), table.QueryContext{})
		want := []string{"composer/installers@v2.3.0 composer.lock plugin=1/1 complete=1",
			"composer/installers@v2.3.0 vendor/composer/installed.json plugin=1/1 complete=1",
			"monolog/monolog@3.9.0 composer.lock plugin=0/ complete=1"}
		if refused {
			want = []string{"composer/installers@v2.3.0 composer.lock plugin=1/ complete=0",
				"composer/installers@v2.3.0 vendor/composer/installed.json plugin=1/ complete=0",
				"monolog/monolog@3.9.0 composer.lock plugin=0/ complete=0"}
		}
		if got := packages(rows); !reflect.DeepEqual(got, want) {
			t.Errorf("%s: packages = %v", repositories, got)
		}
		if hasWarning(rows, manifestFile, warnSettingsUnusable) != refused {
			t.Errorf("%s: warnings = %v", repositories, warnings(rows))
		}
	}
	// In the Composer home's composer.json the throw stops only the global install, which
	// createGlobalComposer catches, and the home is unsure.
	for _, repository := range []string{`{"type":"pear","url":"https://pear.corp.example.com"}`,
		`{"type":"forgejo","url":"https://codeberg.org/vendor/pkg"}`} {
		home, _ := projectWith(t, map[string]string{manifestFile: `{` + allow + `}`,
			lockFile: lockWith(monologEntry)})
		composerHome := filepath.Join(home, composerHomeRel())
		testutil.WriteFile(t, filepath.Join(composerHome, manifestFile),
			`{`+allow+`,"repositories":[`+repository+`]}`)
		testutil.WriteFile(t, filepath.Join(composerHome, filepath.FromSlash(installedDefaultFile)),
			installedWith(nil, installersEntry))
		rows := run(t, roster(map[string]string{"alice": home}), table.QueryContext{})
		want := []string{"composer/installers@v2.3.0 vendor/composer/installed.json plugin=1/ complete=0",
			"monolog/monolog@3.9.0 composer.lock plugin=0/ complete=0"}
		if got := packages(rows); !reflect.DeepEqual(got, want) {
			t.Errorf("home composer.json %s: packages = %v, warnings %v", repository, got, warnings(rows))
		}
		if !hasWarning(rows, manifestFile, warnSettingsUnusable) {
			t.Errorf("home composer.json %s: warnings = %v", repository, warnings(rows))
		}
	}
}

// TestAnAllowPluginsComposerStopsOnLeavesTheLockIncomplete:a merged allow-plugins Composer stops
// on in PluginManager's constructor, a home config.json value with an integer key the project's
// patterns keep or a null the project does not replace, or a home composer.json the global install
// loads with an integer key, leaves every lock file row incomplete, not only the plugin rows, with
// php_settings_unusable about the file. A home settings file the table did not fully check leaves
// the home unsure, so a project boolean does not decide over it.
func TestAnAllowPluginsComposerStopsOnLeavesTheLockIncomplete(t *testing.T) {
	monolog := lockWith(`{"name":"monolog/monolog","version":"3.5.0","type":"library"}`)
	for _, test := range []struct {
		config, homeManifest, manifest, source string
		complete                               bool
	}{
		{`{"config":{"allow-plugins":null}}`, "", `{}`, homeConfigFile, false},
		{`{"config":{"allow-plugins":[true]}}`, "", `{"config":{"allow-plugins":{"acme/*":true}}}`, homeConfigFile, false},
		{"", `{"config":{"allow-plugins":{"0":true}}}`, `{"config":{"allow-plugins":true}}`, manifestFile, false},
		{`{"config":{"allow-plugins":"x"}}`, `{}`, `{"config":{"allow-plugins":true}}`, homeConfigFile, false},
		{`{"config":{"allow-plugins":null}}`, "", `{"config":{"allow-plugins":true}}`, homeConfigFile, false},
		{`{"config":{"allow-plugins":"x"}}`, `{"config":{"allow-plugins":true}}`, `{"config":{"allow-plugins":true}}`, homeConfigFile, false},
		{"", `{"config":{"allow-plugins":true}}`, `{"config":{"allow-plugins":true}}`, "", true},
	} {
		home, _ := projectWith(t, map[string]string{manifestFile: test.manifest, lockFile: monolog})
		if test.config != "" {
			testutil.WriteFile(t, filepath.Join(home, composerHomeRel(), homeConfigFile), test.config)
		}
		if test.homeManifest != "" {
			testutil.WriteFile(t, filepath.Join(home, composerHomeRel(), manifestFile), test.homeManifest)
		}
		rows := run(t, roster(map[string]string{"alice": home}), table.QueryContext{})
		want := "monolog/monolog@3.5.0 composer.lock plugin=0/ complete=0"
		if test.complete {
			want = "monolog/monolog@3.5.0 composer.lock plugin=0/ complete=1"
		}
		if got := packages(rows); len(got) != 1 || got[0] != want {
			t.Errorf("%+v: packages = %v, warnings %v", test, got, warnings(rows))
		}
		if test.source != "" && !hasWarning(rows, test.source, warnSettingsUnusable) {
			t.Errorf("%+v: warnings = %v", test, warnings(rows))
		}
	}
}

// TestAHomeComposerJSONComposerMayStopOnIsReported: a Composer home's composer.json taken as
// refused, such as one with an integer config key or a `{$` string, may throw a TypeError past the
// try around the global install, stopping Composer in every project, so the project's lock rows
// read scan_complete = 0 beside php_settings_unusable about composer.json.
func TestAHomeComposerJSONComposerMayStopOnIsReported(t *testing.T) {
	for _, homeManifest := range []string{`{"config":{"0":"x"}}`,
		`{"config":{"vendor-dir":"{$vendor-dir}"}}`, `{"config":{"home":null}}`} {
		home, _ := projectWith(t, map[string]string{manifestFile: allowInstallers,
			lockFile: lockWith(installersEntry)})
		testutil.WriteFile(t, filepath.Join(home, composerHomeRel(), manifestFile), homeManifest)
		rows := run(t, roster(map[string]string{"alice": home}), table.QueryContext{})
		if got := packages(rows); len(got) != 1 || got[0] != "composer/installers@v2.3.0 composer.lock plugin=1/ complete=0" {
			t.Errorf("%s: packages = %v", homeManifest, got)
		}
		if !hasWarning(rows, manifestFile, warnSettingsUnusable) || !hasWarning(rows, lockFile, warnValuesDropped) {
			t.Errorf("%s: warnings = %v", homeManifest, warnings(rows))
		}
	}
}

// TestAHomeComposerJSONIsReportedBesideAnInstallRecord: a Composer home's composer.json that
// leaves the home's settings unknown is named beside a project's install record, when the
// project has no lock file.
func TestAHomeComposerJSONIsReportedBesideAnInstallRecord(t *testing.T) {
	home, _ := projectWith(t, map[string]string{manifestFile: allowInstallers,
		installedDefaultFile: installedWith(nil, installersEntry)})
	testutil.WriteFile(t, filepath.Join(home, composerHomeRel(), manifestFile),
		`{"config":{"allow-plugins":{"0":true}}}`)
	rows := run(t, roster(map[string]string{"alice": home}), table.QueryContext{})
	if got := packages(rows); len(got) != 1 || got[0] != "composer/installers@v2.3.0 vendor/composer/installed.json plugin=1/ complete=0" {
		t.Errorf("packages = %v", got)
	}
	if !hasWarning(rows, manifestFile, warnSettingsUnusable) {
		t.Errorf("warnings = %v", warnings(rows))
	}
}

// TestAHomeIntegerKeyStopsUnderAnUnmodeledProjectObject: a home allow-plugins key PHP stores as
// an integer stays in the merge with a composer.json allow-plugins object the table does not
// model, such as one with a non-ASCII pattern, so Composer stops, in the project and, from the
// home's composer.json, in every project.
func TestAHomeIntegerKeyStopsUnderAnUnmodeledProjectObject(t *testing.T) {
	unmodeled := `{"config":{"allow-plugins":{"vendor/café":true}}}`
	home, _ := projectWith(t, map[string]string{manifestFile: unmodeled,
		lockFile: lockWith(monologEntry)})
	composerHome := filepath.Join(home, composerHomeRel())
	testutil.WriteFile(t, filepath.Join(composerHome, homeConfigFile),
		`{"config":{"allow-plugins":{"0":true}}}`)
	rows := run(t, roster(map[string]string{"alice": home}), table.QueryContext{})
	if got := packages(rows); len(got) != 1 || got[0] != "monolog/monolog@3.9.0 composer.lock plugin=0/ complete=0" {
		t.Errorf("project: packages = %v, warnings %v", got, warnings(rows))
	}
	if !hasWarning(rows, homeConfigFile, warnSettingsUnusable) {
		t.Errorf("project: warnings = %v", warnings(rows))
	}
	testutil.WriteFile(t, filepath.Join(home, "site", manifestFile), `{"config":{"allow-plugins":true}}`)
	testutil.WriteFile(t, filepath.Join(composerHome, manifestFile), unmodeled)
	rows = run(t, roster(map[string]string{"alice": home}), table.QueryContext{})
	if got := packages(rows); len(got) != 1 || got[0] != "monolog/monolog@3.9.0 composer.lock plugin=0/ complete=0" {
		t.Errorf("global: packages = %v, warnings %v", got, warnings(rows))
	}
}

// TestAHomeConfigAllowPluginsTheHomeComposerJSONKeepsIsBlamed: a home config.json allow-plugins
// of null, which a usable home composer.json without allow-plugins keeps, stops Composer in every
// project, and config.json, not composer.json, is named.
func TestAHomeConfigAllowPluginsTheHomeComposerJSONKeepsIsBlamed(t *testing.T) {
	home, _ := projectWith(t, map[string]string{manifestFile: `{"config":{"allow-plugins":true}}`,
		lockFile: lockWith(monologEntry)})
	composerHome := filepath.Join(home, composerHomeRel())
	testutil.WriteFile(t, filepath.Join(composerHome, homeConfigFile), `{"config":{"allow-plugins":null}}`)
	testutil.WriteFile(t, filepath.Join(composerHome, manifestFile), `{}`)
	rows := run(t, roster(map[string]string{"alice": home}), table.QueryContext{})
	if got := packages(rows); len(got) != 1 || got[0] != "monolog/monolog@3.9.0 composer.lock plugin=0/ complete=0" {
		t.Errorf("packages = %v, warnings %v", got, warnings(rows))
	}
	if !hasWarning(rows, homeConfigFile, warnSettingsUnusable) || hasWarning(rows, manifestFile, warnSettingsUnusable) {
		t.Errorf("warnings = %v", warnings(rows))
	}
}

// TestAHomeAuthJSONLeavesTheHomeSettingsUnknown: Composer merges a Composer home's auth.json over
// config.json without a filter, so a present one, which the table never opens, leaves the home's
// allow-plugins, lock and vendor-dir unknown for the projects and the global install, beside
// php_composer_auth_unread about auth.json. A project that sets its own vendor-dir still has its
// install record read.
func TestAHomeAuthJSONLeavesTheHomeSettingsUnknown(t *testing.T) {
	home, _ := projectWith(t, map[string]string{
		manifestFile:         `{"config":{"allow-plugins":{"composer/installers":true},"vendor-dir":"vendor"}}`,
		lockFile:             lockWith(installersEntry, monologEntry),
		installedDefaultFile: installedWith(nil, installersEntry)})
	composerHome := filepath.Join(home, composerHomeRel())
	testutil.WriteFile(t, filepath.Join(composerHome, manifestFile), allowInstallers)
	testutil.WriteFile(t, filepath.Join(composerHome, filepath.FromSlash(installedDefaultFile)),
		installedWith(nil, installersEntry))
	auth := filepath.Join(composerHome, authFile)
	testutil.WriteFile(t, auth, `{"allow-plugins":{"composer/installers":false},"lock":false}`)
	if runtime.GOOS != "windows" {
		// The table looks at auth.json without opening it.
		if err := os.Chmod(auth, 0); err != nil {
			t.Fatal(err)
		}
	}
	rows := run(t, roster(map[string]string{"alice": home}), table.QueryContext{})
	want := []string{"composer/installers@v2.3.0 composer.lock plugin=1/ complete=0",
		"composer/installers@v2.3.0 vendor/composer/installed.json plugin=1/ complete=0",
		"composer/installers@v2.3.0 vendor/composer/installed.json plugin=1/ complete=0",
		"monolog/monolog@3.9.0 composer.lock plugin=0/ complete=0"}
	if got := packages(rows); !reflect.DeepEqual(got, want) {
		t.Errorf("packages = %v, warnings %v", got, warnings(rows))
	}
	if !hasWarning(rows, authFile, warnHomeAuthUnread) || hasWarning(rows, homeConfigFile, warnSettingsUnusable) {
		t.Errorf("warnings = %v", warnings(rows))
	}
}

// TestAnUnsureHomeReportsEachFinding: a home with a config.json finding and a present auth.json
// is unsure, and both findings are reported beside the lock file it left incomplete.
func TestAnUnsureHomeReportsEachFinding(t *testing.T) {
	home, _ := projectWith(t, map[string]string{
		manifestFile: `{"config":{"vendor-dir":"vendor","allow-plugins":true}}`,
		lockFile:     lockWith(monologEntry)})
	composerHome := filepath.Join(home, composerHomeRel())
	testutil.WriteFile(t, filepath.Join(composerHome, homeConfigFile),
		`{"config":{"allow-plugins":{"other/*":"yes"}}}`)
	testutil.WriteFile(t, filepath.Join(composerHome, authFile), `{}`)
	rows := run(t, roster(map[string]string{"alice": home}), table.QueryContext{})
	if got := packages(rows); len(got) != 1 || got[0] != "monolog/monolog@3.9.0 composer.lock plugin=0/ complete=0" {
		t.Errorf("packages = %v, warnings %v", got, warnings(rows))
	}
	if !hasWarning(rows, authFile, warnHomeAuthUnread) || !hasWarning(rows, homeConfigFile, warnSettingsUnusable) {
		t.Errorf("warnings = %v", warnings(rows))
	}
}

// TestAProjectAuthJSONLeavesTheLockIncomplete: Composer stops on a project auth.json it cannot
// read or decode before it reads composer.lock, so a present one, which the table never opens,
// lists the lock file's rows incomplete and withholds plugin_allowed, beside
// php_project_auth_unread. So does a composer.json that is a symbolic link, as Composer reads the
// auth.json beside its target.
func TestAProjectAuthJSONLeavesTheLockIncomplete(t *testing.T) {
	home, project := projectWith(t, map[string]string{manifestFile: `{"config":{"allow-plugins":true}}`,
		lockFile: lockWith(installersEntry, monologEntry), installedDefaultFile: installedWith(nil, installersEntry)})
	auth := filepath.Join(project, authFile)
	testutil.WriteFile(t, auth, `{`)
	if runtime.GOOS != "windows" {
		// The table looks at auth.json without opening it.
		if err := os.Chmod(auth, 0); err != nil {
			t.Fatal(err)
		}
	}
	rows := run(t, roster(map[string]string{"alice": home}), table.QueryContext{})
	want := []string{"composer/installers@v2.3.0 composer.lock plugin=1/ complete=0",
		"composer/installers@v2.3.0 vendor/composer/installed.json plugin=1/ complete=0",
		"monolog/monolog@3.9.0 composer.lock plugin=0/ complete=0"}
	if got := packages(rows); !reflect.DeepEqual(got, want) {
		t.Errorf("packages = %v, warnings %v", got, warnings(rows))
	}
	if !hasWarning(rows, authFile, warnProjectAuthUnread) || hasWarning(rows, authFile, warnHomeAuthUnread) {
		t.Errorf("warnings = %v", warnings(rows))
	}
	if runtime.GOOS == "windows" {
		return
	}
	if err := os.Remove(auth); err != nil {
		t.Fatal(err)
	}
	target := filepath.Join(home, "shared", manifestFile)
	testutil.WriteFile(t, target, `{"config":{"allow-plugins":true}}`)
	if err := os.Remove(filepath.Join(project, manifestFile)); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, filepath.Join(project, manifestFile)); err != nil {
		t.Fatal(err)
	}
	rows = run(t, roster(map[string]string{"alice": home}), table.QueryContext{})
	if got := packages(rows); !reflect.DeepEqual(got, want) {
		t.Errorf("linked composer.json: packages = %v, warnings %v", got, warnings(rows))
	}
}

// TestAnUnsureHomeWithholdsEveryPluginAllowed: a home config.json with `home`, which moves the
// home whose auth.json Composer merges, or a home auth.json, leaves the home unsure even without a
// home composer.json: every global and project plugin_allowed is NULL and counted, every package
// row is incomplete, and an absent global install record is reported as php_vendor_dir_unread.
func TestAnUnsureHomeWithholdsEveryPluginAllowed(t *testing.T) {
	for name, file := range map[string]string{
		"a config.json home": homeConfigFile,
		"an auth.json":       authFile,
	} {
		t.Run(name, func(t *testing.T) {
			home, _ := projectWith(t, map[string]string{manifestFile: `{"config":{"allow-plugins":false}}`,
				installedDefaultFile: installedWith(nil, installersEntry, monologEntry)})
			composerHome := filepath.Join(home, composerHomeRel())
			if file == homeConfigFile {
				testutil.WriteFile(t, filepath.Join(composerHome, homeConfigFile),
					`{"config":{"home":"/srv/other"}}`)
			} else {
				testutil.WriteFile(t, filepath.Join(composerHome, authFile), `{}`)
			}
			testutil.WriteFile(t, filepath.Join(composerHome, filepath.FromSlash(installedDefaultFile)),
				installedWith(nil, installersEntry))
			rows := run(t, roster(map[string]string{"alice": home}), table.QueryContext{})
			for _, r := range rows {
				if r["package_name"] != "" && (r["scan_complete"] != "0" ||
					r["package_type"] == "composer-plugin" && r["plugin_allowed"] != "") {
					t.Errorf("row %v, warnings %v", r, warnings(rows))
				}
			}
			if len(packages(rows)) != 3 {
				t.Errorf("packages = %v", packages(rows))
			}
			if err := os.Remove(filepath.Join(composerHome, filepath.FromSlash(installedDefaultFile))); err != nil {
				t.Fatal(err)
			}
			rows = run(t, roster(map[string]string{"alice": home}), table.QueryContext{})
			unread := 0
			for _, r := range rows {
				if r["project_path"] == composerHome && strings.HasPrefix(r["warning"], installedOtherFile+": ") {
					unread++
				}
			}
			if unread != 1 {
				t.Errorf("an absent global install record: warnings %v", warnings(rows))
			}
		})
	}
}

// TestAnUndecidedHomeIntegerKeyWithholdsAProjectRefusal: two undecided homes, one with an
// allow-plugins integer key, leave the home unsure, so a project pattern that refuses a plugin
// does not give 0 on the install record or the lock file.
func TestAnUndecidedHomeIntegerKeyWithholdsAProjectRefusal(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Windows has one Composer home")
	}
	withSystemXDG(t, false)
	home, _ := projectWith(t, map[string]string{
		manifestFile:         `{"config":{"allow-plugins":{"composer/installers":false}}}`,
		lockFile:             lockWith(installersEntry),
		installedDefaultFile: installedWith(nil, installersEntry)})
	testutil.WriteFile(t, filepath.Join(home, xdgComposerDir, homeConfigFile), `{"config":{"allow-plugins":{"0":true}}}`)
	testutil.WriteFile(t, filepath.Join(home, dotComposerDir, homeConfigFile), `{}`)
	rows := run(t, roster(map[string]string{"alice": home}), table.QueryContext{})
	want := []string{"composer/installers@v2.3.0 composer.lock plugin=1/ complete=0",
		"composer/installers@v2.3.0 vendor/composer/installed.json plugin=1/ complete=0"}
	if got := packages(rows); !reflect.DeepEqual(got, want) ||
		!hasWarning(rows, installedDefaultFile, warnValuesDropped) || !hasWarning(rows, lockFile, warnValuesDropped) {
		t.Errorf("packages = %v, warnings %v", got, warnings(rows))
	}
}

// TestAProjectComposerJSONOfUnknownKindMayHaveAnAuthJSON: a project composer.json whose kind
// lstat cannot report, for any reason but its absence, may be a link with an auth.json beside its
// target, so the lock file's rows are incomplete and plugin_allowed is withheld.
func TestAProjectComposerJSONOfUnknownKindMayHaveAnAuthJSON(t *testing.T) {
	home, project := projectWith(t, map[string]string{manifestFile: `{"config":{"allow-plugins":true}}`,
		lockFile: lockWith(installersEntry)})
	original := lstatBelow
	t.Cleanup(func() { lstatBelow = original })
	manifest := filepath.Join(project, manifestFile)
	lstatBelow = func(root, rel string) (os.FileInfo, error) {
		if filepath.Join(root, rel) == manifest {
			return nil, &os.PathError{Op: "lstat", Path: rel, Err: os.ErrPermission}
		}
		return original(root, rel)
	}
	rows := run(t, roster(map[string]string{"alice": home}), table.QueryContext{})
	if got := packages(rows); len(got) != 1 || got[0] != "composer/installers@v2.3.0 composer.lock plugin=1/ complete=0" ||
		!hasWarning(rows, authFile, warnProjectAuthUnread) {
		t.Errorf("packages = %v, warnings %v", got, warnings(rows))
	}
}

// TestAHomeComposerJSONLinkedBetweenReadsWithholdsGlobalPlugins: a Composer home that is also a
// project, whose composer.json the home's read saw as a regular file and the project's read as a
// symbolic link, takes the project's observation, so the global plugin reads plugin_allowed NULL.
func TestAHomeComposerJSONLinkedBetweenReadsWithholdsGlobalPlugins(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("creating a symbolic link needs a privilege on Windows")
	}
	home := filepath.Join(t.TempDir(), "alice")
	composerHome := filepath.Join(home, composerHomeRel())
	testutil.WriteFile(t, filepath.Join(composerHome, manifestFile), allowInstallers)
	testutil.WriteFile(t, filepath.Join(composerHome, filepath.FromSlash(installedDefaultFile)),
		installedWith(nil, installersEntry))
	claudeList(t, home, composerHome)
	link := filepath.Join(t.TempDir(), "link")
	if err := os.Symlink(filepath.Join(composerHome, manifestFile), link); err != nil {
		t.Fatal(err)
	}
	linkInfo, err := os.Lstat(link)
	if err != nil {
		t.Fatal(err)
	}
	original := lstatBelow
	t.Cleanup(func() { lstatBelow = original })
	manifest, looks := filepath.Join(composerHome, manifestFile), 0
	lstatBelow = func(root, rel string) (os.FileInfo, error) {
		if filepath.Join(root, rel) == manifest {
			looks++
			if looks > 1 {
				return linkInfo, nil
			}
		}
		return original(root, rel)
	}
	rows := run(t, roster(map[string]string{"alice": home}), table.QueryContext{})
	want := []string{"composer/installers@v2.3.0 vendor/composer/installed.json plugin=1/ complete=0"}
	if got := packages(rows); !reflect.DeepEqual(got, want) || looks < 2 {
		t.Errorf("packages = %v, looks %d, warnings %v", got, looks, warnings(rows))
	}
}

// TestAnAbsentInstallRecordAHomeAuthJSONMayMoveIsReported: a home auth.json may set vendor-dir,
// so an absent install record below the default one is reported as php_vendor_dir_unread, not
// taken as no install record.
func TestAnAbsentInstallRecordAHomeAuthJSONMayMoveIsReported(t *testing.T) {
	home, _ := projectWith(t, map[string]string{manifestFile: `{}`, lockFile: lockWith(monologEntry)})
	testutil.WriteFile(t, filepath.Join(home, composerHomeRel(), authFile), `{}`)
	rows := run(t, roster(map[string]string{"alice": home}), table.QueryContext{})
	if !hasWarning(rows, installedOtherFile, warnVendorDirUnread) || !hasWarning(rows, authFile, warnHomeAuthUnread) {
		t.Errorf("warnings = %v", warnings(rows))
	}
}

// TestAHomeAuthJSONFoundAfterALinkLookMayMoveTheVendorDir: a Composer home whose own read found
// no auth.json and could not look at its composer.json's kind, so it may be a link, takes an
// auth.json its project's scan then finds beside that composer.json as the home's own, which may
// set vendor-dir, so the absent install record is reported as php_vendor_dir_unread and the
// home's lock file is unchecked. A scan that finds none leaves both out.
func TestAHomeAuthJSONFoundAfterALinkLookMayMoveTheVendorDir(t *testing.T) {
	original := lstatBelow
	t.Cleanup(func() { lstatBelow = original })
	for _, added := range []bool{true, false} {
		home := filepath.Join(t.TempDir(), "alice")
		composerHome := filepath.Join(home, composerHomeRel())
		testutil.WriteFile(t, filepath.Join(composerHome, manifestFile), `{}`)
		testutil.WriteFile(t, filepath.Join(composerHome, lockFile), lockWith(monologEntry))
		claudeList(t, home, composerHome)
		manifest, auth := filepath.Join(composerHome, manifestFile), filepath.Join(composerHome, authFile)
		manifestLooks, authLooks := 0, 0
		lstatBelow = func(root, rel string) (os.FileInfo, error) {
			switch filepath.Join(root, rel) {
			case manifest:
				if manifestLooks++; manifestLooks == 1 {
					return nil, &os.PathError{Op: "lstat", Path: rel, Err: os.ErrPermission}
				}
			case auth:
				if authLooks++; authLooks == 2 && added {
					// The auth.json added after the home's read.
					testutil.WriteFile(t, auth, `{}`)
				}
			}
			return original(root, rel)
		}
		rows := run(t, roster(map[string]string{"alice": home}), table.QueryContext{})
		unread := hasWarning(rows, installedOtherFile, warnVendorDirUnread)
		unchecked := hasWarning(rows, lockFile, warnLockfileRecordUnchecked)
		if unread != added || unchecked != added || manifestLooks < 2 || authLooks < 2 ||
			!hasWarning(rows, authFile, warnHomeAuthUnread) {
			t.Errorf("added %v: %d composer.json and %d auth.json looks, warnings %v", added,
				manifestLooks, authLooks, warnings(rows))
		}
	}
}

// TestAHomeAuthJSONFoundBesideAStillLinkedComposerJSONMayMoveTheVendorDir: a Composer home whose
// own read found no auth.json and took its composer.json as a symbolic link, or could not look at
// its kind, takes an auth.json its project's scan then finds beside that composer.json, which the
// scan still sees as a link or cannot look at, as the home's own, which Factory::createConfig
// merges whatever the composer.json is and which may set vendor-dir, so the absent install record
// is reported as php_vendor_dir_unread and the home's lock file is unchecked. A scan that finds
// none leaves both out.
func TestAHomeAuthJSONFoundBesideAStillLinkedComposerJSONMayMoveTheVendorDir(t *testing.T) {
	looks := map[string]func(t *testing.T) (os.FileInfo, error){
		"an unreadable kind": func(*testing.T) (os.FileInfo, error) {
			return nil, &os.PathError{Op: "lstat", Path: manifestFile, Err: os.ErrPermission}
		},
	}
	if runtime.GOOS != "windows" {
		looks["a link"] = func(t *testing.T) (os.FileInfo, error) {
			link := filepath.Join(t.TempDir(), "link")
			if err := os.Symlink(filepath.Join(t.TempDir(), manifestFile), link); err != nil {
				t.Fatal(err)
			}
			return os.Lstat(link)
		}
	}
	original := lstatBelow
	t.Cleanup(func() { lstatBelow = original })
	for name, look := range looks {
		info, lookErr := look(t)
		for _, added := range []bool{true, false} {
			home := filepath.Join(t.TempDir(), "alice")
			composerHome := filepath.Join(home, composerHomeRel())
			testutil.WriteFile(t, filepath.Join(composerHome, manifestFile), `{}`)
			testutil.WriteFile(t, filepath.Join(composerHome, lockFile), lockWith(monologEntry))
			claudeList(t, home, composerHome)
			manifest, auth := filepath.Join(composerHome, manifestFile), filepath.Join(composerHome, authFile)
			manifestLooks, authLooks := 0, 0
			lstatBelow = func(root, rel string) (os.FileInfo, error) {
				switch filepath.Join(root, rel) {
				case manifest:
					if manifestLooks++; manifestLooks == 2 && added {
						// The auth.json added after the home's read, before the project's scan.
						testutil.WriteFile(t, auth, `{}`)
					}
					return info, lookErr
				case auth:
					authLooks++
				}
				return original(root, rel)
			}
			rows := run(t, roster(map[string]string{"alice": home}), table.QueryContext{})
			unread := hasWarning(rows, installedOtherFile, warnVendorDirUnread)
			unchecked := hasWarning(rows, lockFile, warnLockfileRecordUnchecked)
			if unread != added || unchecked != added || manifestLooks < 2 ||
				!hasWarning(rows, authFile, warnHomeAuthUnread) {
				t.Errorf("%s, added %v: %d composer.json and %d auth.json looks, warnings %v", name,
					added, manifestLooks, authLooks, warnings(rows))
			}
		}
	}
}

// TestALinkedHomeComposerJSONMakesTheHomeOpaque: Composer reads the auth.json beside the target
// of a Composer home's composer.json that is a symbolic link, and the table never looks there, so
// the global plugin and the project's plugin read plugin_allowed NULL, the lock file's rows are
// incomplete, and php_composer_auth_unread is reported, while the vendor-dir is still followed.
func TestALinkedHomeComposerJSONMakesTheHomeOpaque(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("creating a symbolic link needs a privilege on Windows")
	}
	// The second target has a pattern the table does not model, so the home's composer.json also
	// has a finding, and the auth.json beside its target is still reported.
	for _, targetSettings := range []string{`{"config":{"allow-plugins":true}}`,
		`{"config":{"allow-plugins":{"vendor/caf\u00e9":true,"composer/installers":true}}}`} {
		home, _ := projectWith(t, map[string]string{manifestFile: `{"config":{"allow-plugins":true}}`,
			lockFile: lockWith(installersEntry, monologEntry)})
		composerHome := filepath.Join(home, dotComposerDir)
		testutil.WriteFile(t, filepath.Join(composerHome, filepath.FromSlash(installedDefaultFile)),
			installedWith(nil, installersEntry))
		target := filepath.Join(home, "dotfiles", manifestFile)
		testutil.WriteFile(t, target, targetSettings)
		testutil.WriteFile(t, filepath.Join(home, "dotfiles", authFile), `{`)
		if err := os.Symlink(target, filepath.Join(composerHome, manifestFile)); err != nil {
			t.Fatal(err)
		}
		rows := run(t, roster(map[string]string{"alice": home}), table.QueryContext{})
		want := []string{"composer/installers@v2.3.0 composer.lock plugin=1/ complete=0",
			"composer/installers@v2.3.0 vendor/composer/installed.json plugin=1/ complete=0",
			"monolog/monolog@3.9.0 composer.lock plugin=0/ complete=0"}
		if got := packages(rows); !reflect.DeepEqual(got, want) {
			t.Errorf("%s: packages = %v, warnings %v", targetSettings, got, warnings(rows))
		}
		if !hasWarning(rows, authFile, warnHomeAuthUnread) || hasWarning(rows, installedOtherFile, warnVendorDirUnread) {
			t.Errorf("%s: warnings = %v", targetSettings, warnings(rows))
		}
	}
}

// TestAVendorDirIsFollowedOrWithheld: a relative vendor-dir in composer.json or the home's
// config.json moves the install record, an absolute or `..` one is withheld with
// php_vendor_dir_unread, and an unreadable config.json leaves the record unread unless the
// project sets its own.
func TestAVendorDirIsFollowedOrWithheld(t *testing.T) {
	// An install record Composer 2 writes names the source it installed, so its location does
	// not depend on preferred-install, which an unparsable home leaves unknown.
	record := installedWith(nil, strings.Replace(monologEntry, `"type":"library",`,
		`"type":"library","installation-source":"dist",`, 1))
	for name, testCase := range map[string]struct {
		home, project, recordAt string
		wantFile                string
		wantUnread              bool
		// wantComplete is the scan_complete of the record's row, when it is read.
		wantComplete string
	}{
		"the default":        {"", `{}`, "vendor", installedDefaultFile, false, "1"},
		"the project's":      {"", `{"config":{"vendor-dir":"lib/deps/"}}`, "lib/deps", installedOtherFile, false, "1"},
		"the home's":         {`{"config":{"vendor-dir":"deps"}}`, `{}`, "deps", installedOtherFile, false, "1"},
		"the project wins":   {`{"config":{"vendor-dir":"deps"}}`, `{"config":{"vendor-dir":"vendor"}}`, "vendor", installedDefaultFile, false, "1"},
		"an absolute path":   {"", `{"config":{"vendor-dir":"/opt/vendor"}}`, "vendor", "", true, ""},
		"a parent":           {"", `{"config":{"vendor-dir":"../vendor"}}`, "vendor", "", true, ""},
		"a reference":        {"", `{"config":{"vendor-dir":"{$home}/v"}}`, "vendor", "", true, ""},
		"an unparsable home": {`{"config":`, `{}`, "vendor", "", true, ""},
		// An unparsable home is unsure, so the record's rows are incomplete.
		"a home overridden": {`{"config":`, `{"config":{"vendor-dir":"vendor"}}`, "vendor", installedDefaultFile, false, "0"},
	} {
		t.Run(name, func(t *testing.T) {
			home, _ := projectWith(t, map[string]string{manifestFile: testCase.project,
				testCase.recordAt + "/composer/installed.json": record})
			if testCase.home != "" {
				testutil.WriteFile(t, filepath.Join(home, composerHomeRel(), homeConfigFile), testCase.home)
			}
			rows := run(t, roster(map[string]string{"alice": home}), table.QueryContext{})
			got := packages(rows)
			switch {
			case testCase.wantUnread:
				if len(got) != 0 || !hasWarning(rows, installedOtherFile, warnVendorDirUnread) {
					t.Errorf("packages %v, warnings %v, want the record unread", got, warnings(rows))
				}
			case len(got) != 1 || !strings.Contains(got[0], " "+testCase.wantFile+" ") ||
				!strings.HasSuffix(got[0], "complete="+testCase.wantComplete):
				t.Errorf("packages = %v, warnings %v, want one row from %s with complete=%s", got,
					warnings(rows), testCase.wantFile, testCase.wantComplete)
			}
		})
	}
}

// recordedHome writes a recorded project with a lock file, an install record in recordDir and the
// composer.json manifest, and a Composer home with a global install, and returns the home. Every
// package row of the scan is complete, and there is no warning.
func recordedHome(t *testing.T, manifest, recordDir string) string {
	t.Helper()
	home, _ := projectWith(t, map[string]string{manifestFile: manifest, lockFile: lockWith(monologEntry),
		recordDir + "/composer/installed.json": installedWith(nil, monologEntry)})
	composerHome := filepath.Join(home, composerHomeRel())
	testutil.WriteFile(t, filepath.Join(composerHome, manifestFile), allowInstallers)
	testutil.WriteFile(t, filepath.Join(composerHome, filepath.FromSlash(installedDefaultFile)),
		installedWith(nil, installersEntry))
	return home
}

// filesBelow records the files below dir, and returns a function that gives the path of an open file
// that is one of them, or "". It matches by identity, because os.Root on Windows names a file it
// opens by its last component.
func filesBelow(t *testing.T, dir string) func(file *os.File) string {
	t.Helper()
	files := map[string]os.FileInfo{}
	_ = filepath.WalkDir(dir, func(path string, entry fs.DirEntry, err error) error {
		if err == nil && entry.Type().IsRegular() {
			files[path], err = entry.Info()
		}
		return err
	})
	return func(file *os.File) string {
		opened, err := file.Stat()
		if err != nil {
			t.Error(err)
			return ""
		}
		for path, info := range files {
			if os.SameFile(opened, info) {
				return path
			}
		}
		return ""
	}
}

// mountAt substitutes the storage check for one test: probe answers for the directory mount,
// relative to the home, and every other directory is checked as usual. A file opened or a directory
// probed below mount fails the test. It returns how often each directory was probed.
func mountAt(t *testing.T, home, mount string, probe func() error) map[string]int {
	t.Helper()
	saved := seams
	t.Cleanup(func() { seams = saved })
	probes := map[string]int{}
	seams.ProbeProject = func(base, rel string) error {
		probes[rel]++
		if strings.HasPrefix(rel, mount+string(filepath.Separator)) {
			t.Errorf("%s was probed", rel)
		}
		if rel == mount {
			return probe()
		}
		return saved.ProbeProject(base, rel)
	}
	// The placeholder check runs on each file a read opens, so it sees every one.
	onMount := filesBelow(t, filepath.Join(home, mount))
	seams.CloudPlaceholder = func(file *os.File) (bool, error) {
		if path := onMount(file); path != "" {
			t.Errorf("%s was opened", path)
		}
		return false, nil
	}
	return probes
}

// TestAnInstallRecordStoredElsewhereIsNotRead: a directory between a project's root or a Composer
// home and its install record that is on a network or userspace filesystem the account's home is
// not on, or whose probe fails, is probed once and nothing below it is opened or probed. The record
// is one finding, not an absent file, so the lock file's rows, which depend on it, are incomplete,
// and the other install record's stay complete.
func TestAnInstallRecordStoredElsewhereIsNotRead(t *testing.T) {
	const locked, inProject = "monolog/monolog@3.9.0 composer.lock plugin=0/ complete=0",
		"monolog/monolog@3.9.0 vendor/composer/installed.json plugin=0/ complete=1"
	const inHome = "composer/installers@v2.3.0 vendor/composer/installed.json plugin=1/1 complete=1"
	elsewhere := func(class fsscan.ErrClass) string {
		return warnSentences[warnSourceDirElsewhere] + " [reason=" + string(class) + "]"
	}
	for name, testCase := range map[string]struct {
		vendorDir string // the project's vendor-dir setting, when it is not the default
		global    bool   // the mount is in the Composer home, not the project
		mount     string // relative to the project or the Composer home
		probe     error
		file      string
		warning   string
		packages  []string
	}{
		"vendor on a network mount": {mount: "vendor", probe: fsscan.ErrNetworkFilesystem,
			warning: elsewhere(fsscan.ClassNetworkFilesystem), packages: []string{inHome, locked}},
		"vendor/composer on a network mount": {mount: "vendor/composer", probe: fsscan.ErrNetworkFilesystem,
			warning: elsewhere(fsscan.ClassNetworkFilesystem), packages: []string{inHome, locked}},
		"vendor on a userspace mount": {mount: "vendor", probe: fsscan.ErrUserspaceFilesystem,
			warning: elsewhere(fsscan.ClassUserspaceFilesystem), packages: []string{inHome, locked}},
		"above another vendor-dir": {vendorDir: "lib/deps", mount: "lib", probe: fsscan.ErrNetworkFilesystem,
			file: installedOtherFile, warning: elsewhere(fsscan.ClassNetworkFilesystem),
			packages: []string{inHome, locked}},
		"vendor denied": {mount: "vendor", probe: os.ErrPermission,
			warning:  warnSentences[projectscan.WarnSourceUnreadable] + " [reason=" + string(fsscan.ClassDenied) + "]",
			packages: []string{inHome, locked}},
		"vendor held by a cloud provider": {mount: "vendor", probe: fsscan.ErrCloudPlaceholder,
			warning: warnSentences[projectscan.WarnSourceCloudPlaceholder], packages: []string{inHome, locked}},
		"the global vendor on a network mount": {global: true, mount: "vendor", probe: fsscan.ErrNetworkFilesystem,
			warning: elsewhere(fsscan.ClassNetworkFilesystem), packages: []string{locked, inProject}},
		"the global vendor/composer on a network mount": {global: true, mount: "vendor/composer",
			probe: fsscan.ErrNetworkFilesystem, warning: elsewhere(fsscan.ClassNetworkFilesystem),
			packages: []string{locked, inProject}},
	} {
		t.Run(name, func(t *testing.T) {
			manifest, recordDir := `{}`, "vendor"
			if testCase.vendorDir != "" {
				manifest, recordDir = `{"config":{"vendor-dir":"`+testCase.vendorDir+`"}}`, testCase.vendorDir
			}
			home := recordedHome(t, manifest, recordDir)
			directory, file := "site", installedDefaultFile
			if testCase.global {
				directory = composerHomeRel()
			}
			if testCase.file != "" {
				file = testCase.file
			}
			mount := filepath.Join(directory, filepath.FromSlash(testCase.mount))
			probes := mountAt(t, home, mount, func() error { return testCase.probe })
			rows := run(t, roster(map[string]string{"alice": home}), table.QueryContext{})
			if got := packages(rows); !reflect.DeepEqual(got, testCase.packages) {
				t.Errorf("packages = %v, want %v", got, testCase.packages)
			}
			found := map[string]string{}
			for _, r := range rows {
				if r["warning"] != "" {
					found[r["warning"]] = r["project_path"]
				}
			}
			want := map[string]string{file + ": " + testCase.warning: filepath.Join(home, directory),
				lockFile + ": " + warnSentences[warnLockfileRecordUnchecked]: filepath.Join(home, "site")}
			if !reflect.DeepEqual(found, want) || len(warnings(rows)) != len(want) {
				t.Errorf("warnings = %v, want %v", found, want)
			}
			if probes[mount] != 1 {
				t.Errorf("the directory was probed %d times, want once", probes[mount])
			}
		})
	}
}

// TestAnAbsentVendorIsNotLookedForTwice: when the probe finds no vendor directory, or something
// there that is not a directory, the install record is absent and no file below it is opened. The
// record is there in this test, so an open after the probe fails it.
func TestAnAbsentVendorIsNotLookedForTwice(t *testing.T) {
	file := filepath.Join(t.TempDir(), "file")
	testutil.WriteFile(t, file, "")
	notDirectory := fsscan.ProbeProjectDir(filepath.Dir(file), "file")
	if !fsscan.IsNotDirectory(notDirectory) {
		t.Fatalf("probing a regular file: %v, want not a directory", notDirectory)
	}
	for name, probe := range map[string]error{"absent": os.ErrNotExist, "a regular file": notDirectory} {
		t.Run(name, func(t *testing.T) {
			home := recordedHome(t, `{}`, "vendor")
			mountAt(t, home, filepath.Join("site", "vendor"), func() error { return probe })
			rows := run(t, roster(map[string]string{"alice": home}), table.QueryContext{})
			want := []string{"composer/installers@v2.3.0 vendor/composer/installed.json plugin=1/1 complete=1",
				"monolog/monolog@3.9.0 composer.lock plugin=0/ complete=1"}
			if got := packages(rows); !reflect.DeepEqual(got, want) || len(warnings(rows)) != 0 {
				t.Errorf("packages = %v, warnings = %v, want %v and none", got, warnings(rows), want)
			}
		})
	}
}

// TestAMountedVendorWithNoComposerFilesIsAFinding: whether a project with no composer.json or
// composer.lock has an install record on a mount is not known, so it reports the directory, and
// nothing else.
func TestAMountedVendorWithNoComposerFilesIsAFinding(t *testing.T) {
	home, project := projectWith(t, map[string]string{"go.mod": "module example.com/app\n",
		"vendor/modules.txt": ""})
	mountAt(t, home, filepath.Join("site", "vendor"), func() error { return fsscan.ErrNetworkFilesystem })
	rows := run(t, roster(map[string]string{"alice": home}), table.QueryContext{})
	if len(rows) != 1 || rows[0]["project_path"] != project ||
		!hasWarning(rows, installedDefaultFile, warnSourceDirElsewhere) {
		t.Errorf("rows = %v", rows)
	}
}

// TestAnInstallRecordOnTheHomesFilesystemIsRead: with the account's home and everything in it on one
// kind of network or userspace filesystem, the install records' directories are entered, as the
// project's is.
func TestAnInstallRecordOnTheHomesFilesystemIsRead(t *testing.T) {
	home := recordedHome(t, `{}`, "vendor")
	saved := seams
	t.Cleanup(func() { seams = saved })
	probes := map[string]int{}
	seams.ProbeProject = func(base, rel string) error {
		probes[rel]++
		if err := saved.ProbeProject(base, rel); err != nil {
			return err
		}
		return fsscan.ErrNetworkFilesystem
	}
	rows := run(t, roster(map[string]string{"alice": home}), table.QueryContext{})
	want := []string{"composer/installers@v2.3.0 vendor/composer/installed.json plugin=1/1 complete=1",
		"monolog/monolog@3.9.0 composer.lock plugin=0/ complete=1",
		"monolog/monolog@3.9.0 vendor/composer/installed.json plugin=0/ complete=1"}
	if got := packages(rows); !reflect.DeepEqual(got, want) || len(warnings(rows)) != 0 {
		t.Errorf("packages = %v, warnings = %v, want %v and no warning", got, warnings(rows), want)
	}
	for _, directory := range []string{"site", composerHomeRel()} {
		for _, below := range []string{"vendor", filepath.Join("vendor", "composer")} {
			if rel := filepath.Join(directory, below); probes[rel] != 1 {
				t.Errorf("%s was probed %d times, want once", rel, probes[rel])
			}
		}
	}
}

// TestAStopDuringARecordDirectoryProbeReadsNothingBelowIt: a probe can stall on a mount, so a query
// cancelled during one opens nothing below that directory, and the project's rows are incomplete
// beside the scan's own row for the stop.
func TestAStopDuringARecordDirectoryProbeReadsNothingBelowIt(t *testing.T) {
	for _, mount := range []string{"site/vendor", "site/vendor/composer",
		filepath.ToSlash(composerHomeRel()) + "/vendor"} {
		t.Run(mount, func(t *testing.T) {
			home := recordedHome(t, `{}`, "vendor")
			withSystemXDG(t, false)
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			probes := mountAt(t, home, filepath.FromSlash(mount), func() error { cancel(); return nil })
			rows, err := generate(ctx, table.QueryContext{}, roster(map[string]string{"alice": home}))
			if err != nil {
				t.Fatal(err)
			}
			if probes[filepath.FromSlash(mount)] != 1 || !hasWarning(rows, "", projectscan.WarnCancelledInHome) {
				t.Errorf("probes = %v, warnings = %v", probes, warnings(rows))
			}
			for _, r := range rows {
				if r["scan_complete"] != "0" {
					t.Errorf("a complete row after the stop: %v", r)
				}
			}
		})
	}
}

// TestAVendorDirInACloudFolderIsNotProbed: a vendor-dir a project recorded at the home itself puts
// in a cloud storage provider's folder is refused by its path, so nothing in that folder is opened,
// the directory included.
func TestAVendorDirInACloudFolderIsNotProbed(t *testing.T) {
	home := recordedHome(t, `{}`, "vendor")
	testutil.WriteFile(t, filepath.Join(home, manifestFile), `{"config":{"vendor-dir":"synced/deps"}}`)
	testutil.WriteFile(t, filepath.Join(home, "synced", "deps", "composer", "installed.json"),
		installedWith(nil, monologEntry))
	probes := mountAt(t, home, "synced", func() error { return nil })
	seams.UnderCloudStorage = func(rel string) bool {
		return rel == "synced" || strings.HasPrefix(rel, "synced"+string(filepath.Separator))
	}
	rows := run(t, roster(map[string]string{"alice": home}), onPath(home))
	if got := packages(rows); len(got) != 0 ||
		!hasWarning(rows, installedOtherFile, projectscan.WarnSourceCloudPlaceholder) {
		t.Errorf("packages = %v, warnings = %v", got, warnings(rows))
	}
	if probes["synced"] != 0 {
		t.Errorf("probes = %v, want none in the cloud folder", probes)
	}
}

// TestAVendorThatIsNoDirectoryIsLeftToTheRead: a regular file named vendor means there is no install
// record, so the lock file's rows are complete, and a vendor that is a symbolic link is refused, as
// the read of the record reports it.
func TestAVendorThatIsNoDirectoryIsLeftToTheRead(t *testing.T) {
	files := map[string]string{manifestFile: `{}`, lockFile: lockWith(monologEntry)}
	home, project := projectWith(t, files)
	testutil.WriteFile(t, filepath.Join(project, "vendor"), "")
	rows := run(t, roster(map[string]string{"alice": home}), table.QueryContext{})
	if got := packages(rows); len(got) != 1 || !strings.HasSuffix(got[0], "complete=1") || len(warnings(rows)) != 0 {
		t.Errorf("a file: packages = %v, warnings = %v", got, warnings(rows))
	}
	if runtime.GOOS == "windows" {
		return
	}
	home, project = projectWith(t, files)
	testutil.WriteFile(t, filepath.Join(home, "shared", "composer", "installed.json"),
		installedWith(nil, monologEntry))
	if err := os.Symlink(filepath.Join(home, "shared"), filepath.Join(project, "vendor")); err != nil {
		t.Fatal(err)
	}
	rows = run(t, roster(map[string]string{"alice": home}), table.QueryContext{})
	if got := packages(rows); len(got) != 1 || !strings.HasSuffix(got[0], "complete=0") ||
		!hasWarning(rows, installedDefaultFile, projectscan.WarnSourceLinkRefused) {
		t.Errorf("a link: packages = %v, warnings = %v", got, warnings(rows))
	}
}

// TestALockWithoutComposerJSONIsNotSelected: Composer reads composer.lock only beside a
// composer.json, so a lock file alone is listed incomplete with php_lockfile_not_selected.
func TestALockWithoutComposerJSONIsNotSelected(t *testing.T) {
	home, _ := projectWith(t, map[string]string{lockFile: lockWith(monologEntry)})
	rows := run(t, roster(map[string]string{"alice": home}), table.QueryContext{})
	if got := packages(rows); len(got) != 1 || !strings.HasSuffix(got[0], "complete=0") {
		t.Errorf("packages = %v", got)
	}
	if !hasWarning(rows, lockFile, warnLockfileNotSelected) {
		t.Errorf("warnings = %v", warnings(rows))
	}
}

// TestAProjectWithoutComposerJSONRunsNoPlugin: Composer refuses to run in a directory without a
// composer.json, so a plugin in its lock file or install record reads plugin_allowed = 0 even when
// the home's config.json allows every plugin.
func TestAProjectWithoutComposerJSONRunsNoPlugin(t *testing.T) {
	home, _ := projectWith(t, map[string]string{lockFile: lockWith(installersEntry),
		installedDefaultFile: installedWith(nil, installersEntry)})
	testutil.WriteFile(t, filepath.Join(home, composerHomeRel(), homeConfigFile),
		`{"config":{"allow-plugins":true}}`)
	rows := run(t, roster(map[string]string{"alice": home}), table.QueryContext{})
	want := []string{
		"composer/installers@v2.3.0 composer.lock plugin=1/0 complete=0",
		"composer/installers@v2.3.0 vendor/composer/installed.json plugin=1/0 complete=1",
	}
	if got := packages(rows); !reflect.DeepEqual(got, want) {
		t.Errorf("packages = %v, want %v; warnings %v", got, want, warnings(rows))
	}
}

// TestALockFileTheSettingsDisableIsIncomplete: Composer ignores composer.lock when the merged
// lock setting is false, so its packages are listed incomplete with php_lockfile_disabled, and a
// lock setting this table does not read leaves them incomplete beside php_settings_unusable.
func TestALockFileTheSettingsDisableIsIncomplete(t *testing.T) {
	for name, testCase := range map[string]struct {
		manifest, config string
		complete         string
		file             string
		code             warnCode
	}{
		"the project disables it": {`{"config":{"lock":false}}`, ``, "0", lockFile, warnLockfileDisabled},
		"the home disables it":    {`{}`, `{"config":{"lock":false}}`, "0", lockFile, warnLockfileDisabled},
		"the project enables it":  {`{"config":{"lock":true}}`, `{"config":{"lock":false}}`, "1", "", ""},
		"a string lock":           {`{"config":{"lock":"no"}}`, ``, "0", manifestFile, warnSettingsUnusable},
		"no lock setting":         {`{}`, `{"config":{}}`, "1", "", ""},
	} {
		home, _ := projectWith(t, map[string]string{manifestFile: testCase.manifest,
			lockFile: lockWith(monologEntry)})
		if testCase.config != "" {
			testutil.WriteFile(t, filepath.Join(home, composerHomeRel(), homeConfigFile), testCase.config)
		}
		rows := run(t, roster(map[string]string{"alice": home}), table.QueryContext{})
		want := []string{"monolog/monolog@3.9.0 composer.lock plugin=0/ complete=" + testCase.complete}
		got := packages(rows)
		if !reflect.DeepEqual(got, want) {
			t.Errorf("%s: packages = %v, warnings %v", name, got, warnings(rows))
		}
		if testCase.code == "" && len(warnings(rows)) != 0 ||
			testCase.code != "" && !hasWarning(rows, testCase.file, testCase.code) {
			t.Errorf("%s: warnings = %v", name, warnings(rows))
		}
	}
}

// TestALockWithoutADevListIsIncomplete: a composer.lock whose packages-dev is absent or null,
// which Composer refuses for a default install, lists its packages incomplete with
// php_lockfile_no_dev_list.
func TestALockWithoutADevListIsIncomplete(t *testing.T) {
	for _, lock := range []string{`{"packages":[` + monologEntry + `]}`,
		`{"packages":[` + monologEntry + `],"packages-dev":null}`} {
		home, _ := projectWith(t, map[string]string{manifestFile: `{}`, lockFile: lock})
		rows := run(t, roster(map[string]string{"alice": home}), table.QueryContext{})
		if got := packages(rows); len(got) != 1 || got[0] != "monolog/monolog@3.9.0 composer.lock plugin=0/ complete=0" {
			t.Errorf("%s: packages = %v", lock, got)
		}
		if !hasWarning(rows, lockFile, warnLockfileNoDevList) {
			t.Errorf("%s: warnings = %v", lock, warnings(rows))
		}
	}
}

// TestAMalformedLockListsNothing: a lock file Composer refuses lists nothing and is reported,
// and the project's install record is still listed.
func TestAMalformedLockListsNothing(t *testing.T) {
	home, _ := projectWith(t, map[string]string{manifestFile: `{}`,
		lockFile:             `{"packages":[{"version":"1.0.0"}]}`,
		installedDefaultFile: installedWith(nil, monologEntry)})
	rows := run(t, roster(map[string]string{"alice": home}), table.QueryContext{})
	if got := packages(rows); len(got) != 1 || !strings.Contains(got[0], installedDefaultFile) {
		t.Errorf("packages = %v", got)
	}
	if !hasWarning(rows, lockFile, warnLockfileMalformed) {
		t.Errorf("warnings = %v", warnings(rows))
	}
}

// TestAPresentPharIsHashed: a composer.phar at the root is a phar row with its SHA-256, and is
// never parsed.
func TestAPresentPharIsHashed(t *testing.T) {
	home, _ := projectWith(t, map[string]string{pharFile: "#!/usr/bin/env php\n<?php"})
	rows := run(t, roster(map[string]string{"alice": home}), table.QueryContext{})
	var phar []map[string]string
	for _, r := range rows {
		if r["source"] == sourcePhar {
			phar = append(phar, r)
		}
	}
	digest := sha256.Sum256([]byte("#!/usr/bin/env php\n<?php"))
	if len(phar) != 1 || phar[0]["phar_sha256"] != hex.EncodeToString(digest[:]) ||
		phar[0]["scan_complete"] != "1" || phar[0]["composer_plugin"] != "" ||
		phar[0]["package_name"] != "" || phar[0]["source_file"] != pharFile {
		t.Errorf("phar rows = %v", phar)
	}
}

// TestGlobalRowsComeFromEachComposerHome: the global install in a Composer home is listed with the
// home as project_path, merged from its config.json and composer.json, and a global plugin with no
// composer.json in the home reads 0, as Composer creates no global install without one.
func TestGlobalRowsComeFromEachComposerHome(t *testing.T) {
	home := filepath.Join(t.TempDir(), "alice")
	claudeList(t, home)
	composerHome := filepath.Join(home, composerHomeRel())
	testutil.WriteFile(t, filepath.Join(composerHome, filepath.FromSlash(installedDefaultFile)),
		installedWith(nil, installersEntry))
	testutil.WriteFile(t, filepath.Join(composerHome, manifestFile), allowInstallers)
	rows := run(t, roster(map[string]string{"alice": home}), table.QueryContext{})
	if got := packages(rows); len(got) != 1 || got[0] !=
		"composer/installers@v2.3.0 vendor/composer/installed.json plugin=1/1 complete=1" {
		t.Fatalf("packages = %v, warnings %v", got, warnings(rows))
	}
	for _, r := range rows {
		if r["package_name"] != "" && (r["project_path"] != composerHome || r["source"] != sourceInstalled) {
			t.Errorf("global row = %v", r)
		}
	}
	if err := os.Remove(filepath.Join(composerHome, manifestFile)); err != nil {
		t.Fatal(err)
	}
	rows = run(t, roster(map[string]string{"alice": home}), table.QueryContext{})
	if got := packages(rows); len(got) != 1 || !strings.Contains(got[0], "plugin=1/0") {
		t.Errorf("without composer.json: packages = %v", got)
	}
	rows = run(t, roster(map[string]string{"alice": home}), onPath(filepath.Join(home, "elsewhere")))
	if got := packages(rows); len(got) != 0 {
		t.Errorf("a project_path naming another directory listed %v", got)
	}
}

// TestAHomeConfigComposerStopsAtDecidesNothingAfter: a home config.json that is not JSON is one
// Factory::createConfig throws on before any composer.json is merged, so neither the project's
// composer.json nor the home's own decides allow-plugins or lock over it, and a vendor-dir they
// set is still followed.
func TestAHomeConfigComposerStopsAtDecidesNothingAfter(t *testing.T) {
	settings := `{"config":{"allow-plugins":true,"vendor-dir":"vendor","lock":true}}`
	home, _ := projectWith(t, map[string]string{manifestFile: settings,
		lockFile:             lockWith(installersEntry),
		installedDefaultFile: installedWith(nil, installersEntry)})
	composerHome := filepath.Join(home, composerHomeRel())
	testutil.WriteFile(t, filepath.Join(composerHome, homeConfigFile), `{`)
	testutil.WriteFile(t, filepath.Join(composerHome, manifestFile), settings)
	testutil.WriteFile(t, filepath.Join(composerHome, filepath.FromSlash(installedDefaultFile)),
		installedWith(nil, installersEntry))
	rows := run(t, roster(map[string]string{"alice": home}), table.QueryContext{})
	for _, r := range rows {
		if r["package_name"] != "" && (r["plugin_allowed"] != "" || r["scan_complete"] != "0") {
			t.Errorf("row = %v", r)
		}
	}
	if got := packages(rows); len(got) != 3 {
		t.Errorf("packages = %v", got)
	}
	if !hasWarning(rows, homeConfigFile, warnSettingsUnusable) || !hasWarning(rows, lockFile, warnValuesDropped) {
		t.Errorf("warnings = %v", warnings(rows))
	}
}

// TestAComposerHomeNamedAsAProjectIsListedOnce: a project_path naming the Composer home lists its
// global install once, with the global rule that no composer.json in the home loads no plugin.
func TestAComposerHomeNamedAsAProjectIsListedOnce(t *testing.T) {
	home := filepath.Join(t.TempDir(), "alice")
	composerHome := filepath.Join(home, composerHomeRel())
	testutil.WriteFile(t, filepath.Join(composerHome, homeConfigFile), `{"config":{"allow-plugins":true}}`)
	testutil.WriteFile(t, filepath.Join(composerHome, filepath.FromSlash(installedDefaultFile)),
		installedWith(nil, installersEntry))
	claudeList(t, home, composerHome)
	for name, qc := range map[string]table.QueryContext{"named": onPath(composerHome), "recorded": {}} {
		rows := run(t, roster(map[string]string{"alice": home}), qc)
		if got := packages(rows); len(got) != 1 || got[0] !=
			"composer/installers@v2.3.0 vendor/composer/installed.json plugin=1/0 complete=1" {
			t.Errorf("%s: packages = %v, warnings %v", name, got, warnings(rows))
		}
	}
}

// TestAComposerHomeAsAProjectReportsItsComposerJSONOnce: a Composer home that is also a project,
// whose composer.json the scan refuses, has that finding reported once, by the project's scan,
// not again beside the install record it left unread.
func TestAComposerHomeAsAProjectReportsItsComposerJSONOnce(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("creating a symbolic link needs a privilege on Windows")
	}
	home := filepath.Join(t.TempDir(), "alice")
	composerHome := filepath.Join(home, dotComposerDir)
	testutil.WriteFile(t, filepath.Join(composerHome, filepath.FromSlash(installedDefaultFile)),
		installedWith(nil, installersEntry))
	outside := filepath.Join(t.TempDir(), manifestFile)
	testutil.WriteFile(t, outside, allowInstallers)
	if err := os.Symlink(outside, filepath.Join(composerHome, manifestFile)); err != nil {
		t.Fatal(err)
	}
	claudeList(t, home, composerHome)
	refused := manifestFile + ": " + warnSentences[projectscan.WarnSourceLinkRefused]
	for name, qc := range map[string]table.QueryContext{"named": onPath(composerHome), "recorded": {}} {
		rows := run(t, roster(map[string]string{"alice": home}), qc)
		count := 0
		for _, warning := range warnings(rows) {
			if strings.HasPrefix(warning, refused) {
				count++
			}
		}
		if count != 1 || !hasWarning(rows, installedOtherFile, warnVendorDirUnread) {
			t.Errorf("%s: warnings = %v", name, warnings(rows))
		}
	}
}

// TestAComposerHomeRecordedInAnotherCaseReportsItsComposerJSON: a Composer home recorded as a
// project in another letter case, on a volume where both spellings open one directory, still has
// its unread composer.json reported beside its own install record.
func TestAComposerHomeRecordedInAnotherCaseReportsItsComposerJSON(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("creating a symbolic link needs a privilege on Windows")
	}
	home := filepath.Join(t.TempDir(), "alice")
	composerHome := filepath.Join(home, dotComposerDir)
	testutil.WriteFile(t, filepath.Join(composerHome, filepath.FromSlash(installedDefaultFile)),
		installedWith(nil, installersEntry))
	outside := filepath.Join(t.TempDir(), manifestFile)
	testutil.WriteFile(t, outside, allowInstallers)
	if err := os.Symlink(outside, filepath.Join(composerHome, manifestFile)); err != nil {
		t.Fatal(err)
	}
	recorded := filepath.Join(home, ".COMPOSER")
	if _, err := os.Stat(recorded); err != nil {
		t.Skip("this filesystem tells letter case apart")
	}
	claudeList(t, home, recorded)
	rows := run(t, roster(map[string]string{"alice": home}), table.QueryContext{})
	refused := manifestFile + ": " + warnSentences[projectscan.WarnSourceLinkRefused]
	found := false
	for _, r := range rows {
		found = found || r["project_path"] == composerHome && strings.HasPrefix(r["warning"], refused)
	}
	if !found || !hasWarning(rows, installedOtherFile, warnVendorDirUnread) {
		t.Errorf("rows = %v", rows)
	}
}

// TestAComposerHomeAsAProjectReportsEachSettingsFindingOnce: a Composer home that is also a
// project, whose lock file and install record both depend on an unusable settings file, has that
// file reported once under its project_path.
func TestAComposerHomeAsAProjectReportsEachSettingsFindingOnce(t *testing.T) {
	for name, testCase := range map[string]struct {
		manifest, config, file string
	}{
		"composer.json": {`{"config":{"allow-plugins":["bad"]}}`, `{}`, manifestFile},
		"config.json":   {`{}`, `{"config":{"allow-plugins":["bad"]}}`, homeConfigFile},
	} {
		home := filepath.Join(t.TempDir(), "alice")
		composerHome := filepath.Join(home, composerHomeRel())
		testutil.WriteFile(t, filepath.Join(composerHome, manifestFile), testCase.manifest)
		testutil.WriteFile(t, filepath.Join(composerHome, homeConfigFile), testCase.config)
		testutil.WriteFile(t, filepath.Join(composerHome, lockFile), lockWith(installersEntry))
		testutil.WriteFile(t, filepath.Join(composerHome, filepath.FromSlash(installedDefaultFile)),
			installedWith(nil, installersEntry))
		claudeList(t, home, composerHome)
		rows := run(t, roster(map[string]string{"alice": home}), table.QueryContext{})
		unusable := testCase.file + ": " + warnSentences[warnSettingsUnusable]
		count := 0
		for _, warning := range warnings(rows) {
			if strings.HasPrefix(warning, unusable) {
				count++
			}
		}
		if len(packages(rows)) != 2 || count != 1 {
			t.Errorf("%s: packages = %v, warnings %v", name, packages(rows), warnings(rows))
		}
	}
}

// TestAnUndecidedHomeAsAProjectReportsItsOwnConfigFinding: when the lock file's rows of an
// undecided Composer home that is also a project report a different finding about config.json,
// the home's own php_settings_unusable is still reported beside its install record.
func TestAnUndecidedHomeAsAProjectReportsItsOwnConfigFinding(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Windows has one Composer home")
	}
	home := filepath.Join(t.TempDir(), "alice")
	withSystemXDG(t, false)
	testutil.WriteFile(t, filepath.Join(home, xdgComposerDir, homeConfigFile), `{"config":{"lock":false}}`)
	dot := filepath.Join(home, dotComposerDir)
	testutil.WriteFile(t, filepath.Join(dot, homeConfigFile), `{"config":{"vendor-dir":123}}`)
	testutil.WriteFile(t, filepath.Join(dot, manifestFile), `{}`)
	testutil.WriteFile(t, filepath.Join(dot, lockFile), lockWith(monologEntry))
	testutil.WriteFile(t, filepath.Join(dot, filepath.FromSlash(installedDefaultFile)),
		installedWith(nil, installersEntry))
	claudeList(t, home, dot)
	rows := run(t, roster(map[string]string{"alice": home}), table.QueryContext{})
	unusable := homeConfigFile + ": " + warnSentences[warnSettingsUnusable]
	found := false
	for _, r := range rows {
		found = found || r["project_path"] == dot && strings.HasPrefix(r["warning"], unusable)
	}
	if !found || !hasWarning(rows, homeConfigFile, warnHomeUndecided) {
		t.Errorf("warnings = %v", warnings(rows))
	}
}

// TestAnUndecidedHomeAsAProjectReportsItsOwnComposerJSONFinding: another undecided home's
// composer.json finding, reported beside the lock file's rows, does not stop this home's own
// composer.json finding beside its install record.
func TestAnUndecidedHomeAsAProjectReportsItsOwnComposerJSONFinding(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Windows has one Composer home")
	}
	root := t.TempDir()
	home := filepath.Join(root, "alice")
	withSystemXDG(t, false)
	outside := filepath.Join(root, "outside.json")
	testutil.WriteFile(t, outside, `{}`)
	testutil.WriteFile(t, filepath.Join(home, dotComposerDir, homeConfigFile), `{}`)
	if err := os.Symlink(outside, filepath.Join(home, dotComposerDir, manifestFile)); err != nil {
		t.Fatal(err)
	}
	xdg := filepath.Join(home, xdgComposerDir)
	testutil.WriteFile(t, filepath.Join(xdg, manifestFile), `{"config":{"allow-plugins":{"vendor/café":true}}}`)
	testutil.WriteFile(t, filepath.Join(xdg, lockFile), lockWith(monologEntry))
	testutil.WriteFile(t, filepath.Join(xdg, filepath.FromSlash(installedDefaultFile)),
		installedWith(nil, installersEntry))
	claudeList(t, home, xdg)
	rows := run(t, roster(map[string]string{"alice": home}), table.QueryContext{})
	unusable := manifestFile + ": " + warnSentences[warnSettingsUnusable]
	found := false
	for _, r := range rows {
		found = found || r["project_path"] == xdg && strings.HasPrefix(r["warning"], unusable)
	}
	if !found {
		t.Errorf("warnings = %v", warnings(rows))
	}
}

// TestAComposerHomeAsAProjectReadsOneComposerJSON: a Composer home that is also a project reads
// its composer.json with one cap for its lock file and its install record, so a composer.json the
// project's scan reads is not too large for the install record.
func TestAComposerHomeAsAProjectReadsOneComposerJSON(t *testing.T) {
	home := filepath.Join(t.TempDir(), "alice")
	composerHome := filepath.Join(home, composerHomeRel())
	testutil.WriteFile(t, filepath.Join(composerHome, manifestFile),
		allowInstallers+strings.Repeat(" ", maxSettingsSize))
	testutil.WriteFile(t, filepath.Join(composerHome, lockFile), lockWith(installersEntry))
	testutil.WriteFile(t, filepath.Join(composerHome, filepath.FromSlash(installedDefaultFile)),
		installedWith(nil, installersEntry))
	claudeList(t, home, composerHome)
	rows := run(t, roster(map[string]string{"alice": home}), table.QueryContext{})
	want := []string{"composer/installers@v2.3.0 composer.lock plugin=1/1 complete=1",
		"composer/installers@v2.3.0 vendor/composer/installed.json plugin=1/1 complete=1"}
	if got := packages(rows); !reflect.DeepEqual(got, want) || len(warnings(rows)) != 0 {
		t.Errorf("packages = %v, warnings %v", got, warnings(rows))
	}
}

// TestAComposerHomeAsAProjectUsesOneComposerJSON: the global install of a Composer home that is
// also a project is decided from the composer.json the project's scan read, so a file saved
// between the two reads cannot give its lock file and its install record two plugin_allowed
// values, and as the home's settings came from the other read, its plugin_allowed is withheld.
func TestAComposerHomeAsAProjectUsesOneComposerJSON(t *testing.T) {
	home := filepath.Join(t.TempDir(), "alice")
	composerHome := filepath.Join(home, composerHomeRel())
	testutil.WriteFile(t, filepath.Join(composerHome, manifestFile), allowInstallers)
	testutil.WriteFile(t, filepath.Join(composerHome, filepath.FromSlash(installedDefaultFile)),
		installedWith(nil, installersEntry))
	withSystemXDG(t, false)
	states := &homeStates{}
	always := func() bool { return true }
	scanned := parseResult{Present: true,
		Settings: readSettings([]byte(`{"config":{"allow-plugins":{"composer/installers":false}}}`), true)}
	projectRows(states, func(string) bool { return true }, true)(projectscan.ProjectScope{Home: home,
		Owner: ownerID(), Project: devclients.Project{Rel: composerHomeRel(), Abs: composerHome},
		Continue: always}, []parseResult{scanned, {}, {}})
	rows := homeRowsOf(states)(projectscan.HomeScope{Home: home, Owner: ownerID(),
		Wanted: func(string) bool { return true }, Continue: always})
	got := make([]map[string]string, 0, len(rows))
	for _, r := range rows {
		if r.Entry.Name != "" {
			got = append(got, map[string]string{"name": r.Entry.Name, "allowed": r.Entry.PluginAllowed})
		}
	}
	if len(got) != 1 || got[0]["allowed"] != "" {
		t.Errorf("global rows = %v", got)
	}
}

// TestAChangedHomeComposerJSONWithholdsTheHomesLockRows: a Composer home scanned as a project
// whose scan read a different composer.json from the home's own read has its global rows withhold
// plugin_allowed, so its lock file's rows withhold it too and are incomplete, and an unchanged
// one keeps the decision.
func TestAChangedHomeComposerJSONWithholdsTheHomesLockRows(t *testing.T) {
	for name, testCase := range map[string]struct {
		scanned, allowed string
		complete         bool
	}{
		"changed":   {scanned: `{"config":{"allow-plugins":{"composer/installers":false}}}`},
		"unchanged": {scanned: allowInstallers, allowed: "1", complete: true},
	} {
		t.Run(name, func(t *testing.T) {
			home := filepath.Join(t.TempDir(), "alice")
			composerHome := filepath.Join(home, composerHomeRel())
			testutil.WriteFile(t, filepath.Join(composerHome, manifestFile), allowInstallers)
			withSystemXDG(t, false)
			always := func() bool { return true }
			lock := parseLock([]byte(lockWith(installersEntry, monologEntry)))
			lock.Present = true
			manifest := parseResult{Present: true, Settings: readSettings([]byte(testCase.scanned), true)}
			rows := projectRows(&homeStates{}, func(string) bool { return true }, true)(projectscan.ProjectScope{
				Home: home, Owner: ownerID(),
				Project: devclients.Project{Rel: composerHomeRel(), Abs: composerHome}, Continue: always},
				[]parseResult{manifest, lock, {}})
			listed := 0
			for _, r := range rows {
				if r.SourceFile != lockFile || r.Entry.Name == "" {
					continue
				}
				listed++
				if r.ScanComplete != testCase.complete ||
					r.Entry.Name == "composer/installers" && r.Entry.PluginAllowed != testCase.allowed {
					t.Errorf("lock row %+v", r)
				}
			}
			if listed != 2 {
				t.Errorf("%d lock rows in %+v", listed, rows)
			}
		})
	}
}

// TestAChangedHomeComposerJSONLeavesLaterLocksUnchecked: once a Composer home scanned as a
// project read a different composer.json from the home's own read, the global install's plugins
// are no longer decided from one snapshot, so a later project's lock file is unchecked, as the
// global rows withhold plugin_allowed.
func TestAChangedHomeComposerJSONLeavesLaterLocksUnchecked(t *testing.T) {
	home := filepath.Join(t.TempDir(), "alice")
	composerHome := filepath.Join(home, composerHomeRel())
	testutil.WriteFile(t, filepath.Join(composerHome, manifestFile), allowInstallers)
	testutil.WriteFile(t, filepath.Join(composerHome, filepath.FromSlash(installedDefaultFile)),
		installedWith(nil, installersEntry))
	withSystemXDG(t, false)
	states := &homeStates{}
	always := func() bool { return true }
	scan := projectRows(states, func(string) bool { return true }, true)
	manifest := parseResult{Present: true, Settings: readSettings([]byte(`{"config":{"allow-plugins":true}}`), true)}
	lock := parseLock([]byte(lockWith(monologEntry)))
	lock.Present = true
	lockChecked := func(rel string) bool {
		rows := scan(projectscan.ProjectScope{Home: home, Owner: ownerID(),
			Project: devclients.Project{Rel: rel, Abs: filepath.Join(home, rel)}, Continue: always},
			[]parseResult{manifest, lock, {}})
		for _, r := range rows {
			if r.Warning.Code == warnLockfileRecordUnchecked {
				return false
			}
		}
		return true
	}
	if !lockChecked("a") {
		t.Fatal("first project's lock unchecked")
	}
	changed := parseResult{Present: true,
		Settings: readSettings([]byte(`{"config":{"allow-plugins":{"composer/installers":false}}}`), true)}
	scan(projectscan.ProjectScope{Home: home, Owner: ownerID(),
		Project: devclients.Project{Rel: composerHomeRel(), Abs: composerHome}, Continue: always},
		[]parseResult{changed, {}, {}})
	if lockChecked("b") {
		t.Error("later project's lock checked after the home composer.json changed")
	}
}

// TestAStopBeforeTheAuthLookWithholdsPluginAllowed: a stop before the project's auth.json is
// looked at skips the look and leaves it not ruled out, so plugin_allowed is withheld beside
// php_project_auth_unread.
func TestAStopBeforeTheAuthLookWithholdsPluginAllowed(t *testing.T) {
	home, project := projectWith(t, map[string]string{manifestFile: allowInstallers})
	// The account's Composer homes are already read, so the look is the first read left.
	states := &homeStates{accounts: map[string]*homeState{home + "\x00" + ownerID(): &homeState{}}}
	looks := 0
	manifest := parseResult{Present: true, Settings: readSettings([]byte(allowInstallers), true)}
	lock := parseLock([]byte(lockWith(installersEntry)))
	lock.Present = true
	rows := projectRows(states, func(string) bool { return false }, false)(projectscan.ProjectScope{
		Home: home, Owner: ownerID(), Project: devclients.Project{Rel: "site", Abs: project},
		Continue: func() bool { looks++; return false }},
		[]parseResult{manifest, lock, {}})
	allowed, warned := "unset", false
	for _, r := range rows {
		if r.Entry.Name == "composer/installers" {
			allowed = r.Entry.PluginAllowed
		}
		warned = warned || r.SourceFile == authFile && r.Warning.Code == warnProjectAuthUnread
	}
	if looks == 0 || allowed != "" || !warned {
		t.Errorf("looks %d, plugin_allowed %q, rows %+v", looks, allowed, rows)
	}
}

// hasWarningRow reports whether rows has the warning code about file.
func hasWarningRow(rows []row, file string, code warnCode) bool {
	for _, candidate := range rows {
		if candidate.SourceFile == file && candidate.Warning.Code == code {
			return true
		}
	}
	return false
}

// TestAComposerJSONThatChangedBetweenReadsWithholdsGlobalPlugins: when the Composer home's
// composer.json a project's scan read differs from the one the home's read gave, the lock file's
// rows came from the first and the install record would come from the second, so a global
// plugin's plugin_allowed is withheld, beside php_settings_changed.
func TestAComposerJSONThatChangedBetweenReadsWithholdsGlobalPlugins(t *testing.T) {
	first := readSettings([]byte(`{"config":{"0":"x"}}`), true)
	second := readSettings([]byte(allowInstallers), true)
	for _, manifest := range []parseResult{{Present: true, Settings: second}, {}} {
		dir := composerHome{rel: dotComposerDir, exists: true, manifest: first, manifestPresent: true}
		dir.withManifest(manifest, false)
		report := newReporter("")
		if settings, _ := globalSettings(report, dir, false, homeReported{}); !settings.homeUnsure ||
			!hasWarningRow(report.rows, manifestFile, warnSettingsChanged) {
			t.Errorf("present %v: %+v, rows %v", manifest.Present, settings, report.rows)
		}
	}
	dir := composerHome{rel: dotComposerDir, exists: true, manifest: second, manifestPresent: true}
	dir.withManifest(parseResult{Present: true, Settings: readSettings([]byte(allowInstallers), true)}, false)
	if settings, allow := globalSettings(newReporter(""), dir, false, homeReported{}); allow.state != layerSet ||
		settings.homeUnsure {
		t.Errorf("an unchanged composer.json: %+v", settings)
	}
}

// TestAnUnreadComposerHomeIsNotLookedAtInAnotherCase: a Composer home whose probe was refused is
// matched only by its path key, so the refused spelling is never looked at to compare it with a
// project's.
func TestAnUnreadComposerHomeIsNotLookedAtInAnotherCase(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("the path key folds letter case on Windows")
	}
	saved := sameDirectory
	looked := 0
	sameDirectory = func(string, string, string, func() bool) bool { looked++; return true }
	t.Cleanup(func() { sameDirectory = saved })
	state := &homeState{dirs: []composerHome{{rel: dotComposerDir, exists: true, unread: true}}}
	if _, found := state.composerHomeOf(t.TempDir(), strings.ToUpper(dotComposerDir), reading); found || looked != 0 {
		t.Errorf("found %v after %d looks", found, looked)
	}
	state.dirs[0].unread = false
	if _, found := state.composerHomeOf(t.TempDir(), strings.ToUpper(dotComposerDir), reading); !found {
		t.Error("a read home in another case is not found")
	}
}

// reading is a continueReads that never stops the scan.
func reading() bool { return true }

// TestAStoppedScanComparesTheComposerHomeByPathKeyOnly: once the scan is stopped, a project in
// another letter case is compared with the Composer home by the path key alone, with no read.
func TestAStoppedScanComparesTheComposerHomeByPathKeyOnly(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("the path key folds letter case on Windows")
	}
	saved := sameDirectory
	looked := 0
	sameDirectory = func(string, string, string, func() bool) bool { looked++; return true }
	t.Cleanup(func() { sameDirectory = saved })
	stopped := func() bool { return false }
	state := &homeState{dirs: []composerHome{{rel: dotComposerDir, exists: true}}}
	if _, found := state.composerHomeOf(t.TempDir(), strings.ToUpper(dotComposerDir), stopped); found || looked != 0 {
		t.Errorf("found %v after %d looks", found, looked)
	}
	if _, found := state.composerHomeOf(t.TempDir(), dotComposerDir, stopped); !found {
		t.Error("the same spelling is not found after a stop")
	}
}

// TestAComposerHomeInAnotherCaseIsListedOnce: on Windows, where letter case does not tell two
// directories apart, a project recorded as the Composer home in another case is the Composer home.
func TestAComposerHomeInAnotherCaseIsListedOnce(t *testing.T) {
	saved := samePathKey
	samePathKey = strings.ToLower
	t.Cleanup(func() { samePathKey = saved })
	state := homeState{dirs: []composerHome{{rel: windowsComposerDir, exists: true}}}
	if _, found := state.composerHomeOf(t.TempDir(), strings.ToLower(windowsComposerDir), reading); !found {
		t.Errorf("%q is not taken for %q", strings.ToLower(windowsComposerDir), windowsComposerDir)
	}
	if _, found := state.composerHomeOf(t.TempDir(), filepath.Join("AppData", "Roaming", "Other"), reading); found {
		t.Error("another directory is taken for the Composer home")
	}
}

// TestAComposerHomeNamedInAnotherCaseListsItsInstallRecord: on Windows, a project_path constraint
// naming the Composer home in another letter case is a directory homeRows does not list, so the
// project lists the home's install record itself, with the global install's rules. The test runs
// where the filesystem ignores case, with letter case folded as on Windows.
func TestAComposerHomeNamedInAnotherCaseListsItsInstallRecord(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("the Windows Composer home needs the roaming folder seam, and is covered by the fold below")
	}
	saved := samePathKey
	samePathKey = strings.ToLower
	t.Cleanup(func() { samePathKey = saved })
	home := filepath.Join(t.TempDir(), "alice")
	composerHome := filepath.Join(home, xdgComposerDir)
	testutil.WriteFile(t, filepath.Join(composerHome, manifestFile), allowInstallers)
	testutil.WriteFile(t, filepath.Join(composerHome, lockFile), lockWith(monologEntry))
	testutil.WriteFile(t, filepath.Join(composerHome, filepath.FromSlash(installedDefaultFile)),
		installedWith(nil, installersEntry))
	claudeList(t, home)
	named := filepath.Join(home, ".CONFIG", "composer")
	if _, err := os.Stat(named); err != nil {
		t.Skip("this filesystem tells letter case apart")
	}
	withSystemXDG(t, true)
	rows, err := generate(context.Background(), onPath(named), roster(map[string]string{"alice": home}))
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"composer/installers@v2.3.0 vendor/composer/installed.json plugin=1/1 complete=1",
		"monolog/monolog@3.9.0 composer.lock plugin=0/ complete=1"}
	if got := packages(rows); !reflect.DeepEqual(got, want) {
		t.Errorf("packages = %v, warnings %v", got, warnings(rows))
	}
}

// TestHomeMetadataChecksStayBelowTheHome: the auth.json and same-directory checks never follow a
// symbolic link in a parent component out of the home, so a home whose path leaves it counts as
// having an auth.json, and two such paths are not the same directory.
func TestHomeMetadataChecksStayBelowTheHome(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("creating symbolic links needs a privilege on Windows")
	}
	root := t.TempDir()
	home := filepath.Join(root, "alice")
	outside := filepath.Join(root, "outside")
	testutil.WriteFile(t, filepath.Join(outside, "composer", homeConfigFile), `{}`)
	testutil.WriteFile(t, filepath.Join(home, "keep"), "")
	for _, link := range []string{"first", "second"} {
		if err := os.Symlink(outside, filepath.Join(home, link)); err != nil {
			t.Fatal(err)
		}
	}
	if !authPresent(home, filepath.Join("first", "composer")) {
		t.Error("a Composer home path that leaves the home is taken as having no auth.json")
	}
	if sameDirectory(home, filepath.Join("first", "composer"), filepath.Join("second", "composer"),
		func() bool { return true }) {
		t.Error("two paths that leave the home are taken as one directory")
	}
}

// TestAComposerHomeNamedInAnotherCaseIsTheSameDirectory: on a case-insensitive volume, where
// letter case is part of the path key, a project_path naming the Composer home in another letter
// case opens the same directory, so its install record has the global install's rules: no
// composer.json in the home loads no plugin.
func TestAComposerHomeNamedInAnotherCaseIsTheSameDirectory(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Windows folds letter case in the path key, covered above")
	}
	home := filepath.Join(t.TempDir(), "alice")
	composerHome := filepath.Join(home, xdgComposerDir)
	testutil.WriteFile(t, filepath.Join(composerHome, homeConfigFile), `{"config":{"allow-plugins":true}}`)
	testutil.WriteFile(t, filepath.Join(composerHome, filepath.FromSlash(installedDefaultFile)),
		installedWith(nil, installersEntry))
	claudeList(t, home)
	named := filepath.Join(home, ".CONFIG", "composer")
	if _, err := os.Stat(named); err != nil {
		t.Skip("this filesystem tells letter case apart")
	}
	withSystemXDG(t, true)
	rows, err := generate(context.Background(), onPath(named), roster(map[string]string{"alice": home}))
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"composer/installers@v2.3.0 vendor/composer/installed.json plugin=1/0 complete=1"}
	if got := packages(rows); !reflect.DeepEqual(got, want) {
		t.Errorf("packages = %v, warnings %v", got, warnings(rows))
	}
}

// TestAnUndecidedHomeNamedInAnotherCaseReportsItsOwnFindings: a project_path naming an undecided
// Composer home in another letter case lists its install record with php_composer_home_undecided,
// and blames only that home's own config.json, not the other home's findings.
func TestAnUndecidedHomeNamedInAnotherCaseReportsItsOwnFindings(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Windows has one Composer home, and creating a symbolic link needs a privilege")
	}
	home := filepath.Join(t.TempDir(), "alice")
	composerHome := filepath.Join(home, xdgComposerDir)
	testutil.WriteFile(t, filepath.Join(composerHome, manifestFile), `{}`)
	testutil.WriteFile(t, filepath.Join(composerHome, homeConfigFile), `{"config":{"allow-plugins":["bad"]}}`)
	testutil.WriteFile(t, filepath.Join(composerHome, filepath.FromSlash(installedDefaultFile)),
		installedWith(nil, installersEntry))
	outside := filepath.Join(t.TempDir(), homeConfigFile)
	testutil.WriteFile(t, outside, `{}`)
	if err := os.MkdirAll(filepath.Join(home, dotComposerDir), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(home, dotComposerDir, homeConfigFile)); err != nil {
		t.Fatal(err)
	}
	claudeList(t, home)
	named := filepath.Join(home, ".CONFIG", "composer")
	if _, err := os.Stat(named); err != nil {
		t.Skip("this filesystem tells letter case apart")
	}
	rows := run(t, roster(map[string]string{"alice": home}), onPath(named))
	want := []string{"composer/installers@v2.3.0 vendor/composer/installed.json plugin=1/ complete=0"}
	if got := packages(rows); !reflect.DeepEqual(got, want) {
		t.Errorf("packages = %v, warnings %v", got, warnings(rows))
	}
	if !hasWarning(rows, "", warnHomeUndecided) || !hasWarning(rows, homeConfigFile, warnSettingsUnusable) ||
		hasWarning(rows, homeConfigFile, warnHomeUndecided) ||
		hasWarning(rows, homeConfigFile, projectscan.WarnSourceLinkRefused) {
		t.Errorf("warnings = %v", warnings(rows))
	}
}

// TestAnUndecidedComposerHomeIsReported: with .config/composer and no /etc/xdg, which home
// Composer uses depends on its environment: both are listed with php_composer_home_undecided, and
// a setting that differs between them is not reported for the projects.
func TestAnUndecidedComposerHomeIsReported(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Windows has one Composer home")
	}
	home, _ := projectWith(t, map[string]string{manifestFile: `{}`, lockFile: lockWith(installersEntry)})
	testutil.WriteFile(t, filepath.Join(home, ".config", "composer", homeConfigFile),
		`{"config":{"allow-plugins":true}}`)
	testutil.WriteFile(t, filepath.Join(home, ".composer", homeConfigFile), `{}`)
	rows := run(t, roster(map[string]string{"alice": home}), table.QueryContext{})
	if got := packages(rows); len(got) != 1 || !strings.Contains(got[0], "plugin=1/ complete=0") {
		t.Errorf("packages = %v", got)
	}
	if !hasWarning(rows, homeConfigFile, warnHomeUndecided) || !hasWarning(rows, "", warnHomeUndecided) {
		t.Errorf("warnings = %v", warnings(rows))
	}
	withSystemXDG(t, true)
	found, err := generate(context.Background(), table.QueryContext{}, roster(map[string]string{"alice": home}))
	if err != nil {
		t.Fatal(err)
	}
	if got := packages(found); len(got) != 1 || !strings.Contains(got[0], "plugin=1/1 complete=1") {
		t.Errorf("with /etc/xdg: packages = %v", got)
	}
}

// TestTheHomeChoiceLooksAtSystemXDGOnce: /etc/xdg appearing during the choice leaves both homes
// listed as undecided, as the first look found it absent, and never picks .composer alone.
func TestTheHomeChoiceLooksAtSystemXDGOnce(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Windows has one Composer home")
	}
	home, _ := projectWith(t, map[string]string{manifestFile: `{}`, lockFile: lockWith(installersEntry)})
	testutil.WriteFile(t, filepath.Join(home, ".config", "composer", homeConfigFile),
		`{"config":{"allow-plugins":true}}`)
	testutil.WriteFile(t, filepath.Join(home, ".composer", homeConfigFile), `{}`)
	looks := 0
	saved := systemXDGDir
	systemXDGDir = func() bool { looks++; return looks > 1 }
	t.Cleanup(func() { systemXDGDir = saved })
	rows, err := generate(context.Background(), table.QueryContext{}, roster(map[string]string{"alice": home}))
	if err != nil {
		t.Fatal(err)
	}
	if looks != 1 || !hasWarning(rows, "", warnHomeUndecided) {
		t.Errorf("looks = %d, warnings = %v", looks, warnings(rows))
	}
}

// TestAnUndecidedHomeWithholdsGlobalPluginAllowed: an undecided home is unsure, so its global
// plugin's plugin_allowed is withheld and counted and its rows are incomplete, whatever its
// allow-plugins says and with or without a composer.json.
func TestAnUndecidedHomeWithholdsGlobalPluginAllowed(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Windows has one Composer home")
	}
	home := filepath.Join(t.TempDir(), "alice")
	claudeList(t, home)
	testutil.WriteFile(t, filepath.Join(home, xdgComposerDir, filepath.FromSlash(installedDefaultFile)),
		installedWith(nil, installersEntry))
	testutil.WriteFile(t, filepath.Join(home, xdgComposerDir, manifestFile), allowInstallers)
	rows := run(t, roster(map[string]string{"alice": home}), table.QueryContext{})
	if got := packages(rows); len(got) != 1 || !strings.Contains(got[0], "plugin=1/ complete=0") {
		t.Errorf("packages = %v, warnings %v", got, warnings(rows))
	}
	testutil.WriteFile(t, filepath.Join(home, xdgComposerDir, manifestFile),
		`{"config":{"allow-plugins":false}}`)
	rows = run(t, roster(map[string]string{"alice": home}), table.QueryContext{})
	if got := packages(rows); len(got) != 1 || !strings.Contains(got[0], "plugin=1/ complete=0") {
		t.Errorf("refused by allow-plugins: packages = %v, warnings %v", got, warnings(rows))
	}
	if err := os.Remove(filepath.Join(home, xdgComposerDir, manifestFile)); err != nil {
		t.Fatal(err)
	}
	rows = run(t, roster(map[string]string{"alice": home}), table.QueryContext{})
	if got := packages(rows); len(got) != 1 || !strings.Contains(got[0], "plugin=1/ complete=0") ||
		!hasWarning(rows, installedDefaultFile, warnValuesDropped) {
		t.Errorf("without composer.json: packages = %v", got)
	}
}

// TestAnUndecidedHomeThatIsAProjectIsReportedOnce: a Composer home of an undecided account that
// is also a project with a lock file has php_composer_home_undecided reported once under its
// path, beside the lock file's rows, whether the query names it, names it in another letter
// case, or lists everything, and the other home still reports it under its own path.
func TestAnUndecidedHomeThatIsAProjectIsReportedOnce(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Windows has one Composer home")
	}
	home := filepath.Join(t.TempDir(), "alice")
	testutil.WriteFile(t, filepath.Join(home, xdgComposerDir, homeConfigFile), `{}`)
	dot := filepath.Join(home, dotComposerDir)
	testutil.WriteFile(t, filepath.Join(dot, manifestFile), `{"config":{"allow-plugins":true}}`)
	testutil.WriteFile(t, filepath.Join(dot, lockFile), lockWith(`{"name":"acme/pkg","version":"1.0.0",`+
		`"dist":{"type":"zip","url":"https://dist.example.com/pkg.zip"}}`))
	claudeList(t, home, dot)
	undecidedRows := func(rows []map[string]string, path string) int {
		count := 0
		for _, found := range rows {
			if found["project_path"] == path && strings.Contains(found["warning"], warnSentences[warnHomeUndecided]) {
				count++
			}
		}
		return count
	}
	named := filepath.Join(home, ".COMPOSER")
	contexts := map[string]table.QueryContext{"named": onPath(dot), "everything": {}}
	if _, err := os.Stat(named); err == nil {
		contexts["another case"] = onPath(named)
	}
	for name, context := range contexts {
		rows := run(t, roster(map[string]string{"alice": home}), context)
		path := dot
		if name == "another case" {
			path = named
		}
		if got := undecidedRows(rows, path); got != 1 {
			t.Errorf("%s: %d php_composer_home_undecided rows under %s, want 1: %v", name, got, path, warnings(rows))
		}
		if got := packages(rows); len(got) != 1 || !strings.Contains(got[0], "complete=0") {
			t.Errorf("%s: packages = %v", name, got)
		}
		if name == "everything" && undecidedRows(rows, filepath.Join(home, xdgComposerDir)) != 1 {
			t.Errorf("%s: .config/composer warnings = %v", name, warnings(rows))
		}
	}
}

// TestAnUndecidedHomeKeepsTheSettingsThatAgree: when the two Composer homes differ only in
// allow-plugins, the vendor-dir both give is still followed, and a home setting the default
// explicitly agrees with one that leaves it unset. The rows are incomplete, as an undecided home
// is unsure.
func TestAnUndecidedHomeKeepsTheSettingsThatAgree(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Windows has one Composer home")
	}
	home, _ := projectWith(t, map[string]string{manifestFile: `{}`, lockFile: lockWith(installersEntry),
		installedDefaultFile: installedWith(nil, monologEntry)})
	testutil.WriteFile(t, filepath.Join(home, xdgComposerDir, homeConfigFile),
		`{"config":{"allow-plugins":true,"vendor-dir":"vendor"}}`)
	testutil.WriteFile(t, filepath.Join(home, dotComposerDir, homeConfigFile), `{}`)
	rows := run(t, roster(map[string]string{"alice": home}), table.QueryContext{})
	want := []string{"composer/installers@v2.3.0 composer.lock plugin=1/ complete=0",
		"monolog/monolog@3.9.0 vendor/composer/installed.json plugin=0/ complete=0"}
	if got := packages(rows); !reflect.DeepEqual(got, want) {
		t.Errorf("packages = %v, warnings %v", got, warnings(rows))
	}
	if hasWarning(rows, installedOtherFile, warnVendorDirUnread) {
		t.Errorf("warnings = %v", warnings(rows))
	}
}

// TestAnUndecidedHomeKeepsAnAllowPluginsComposerStopsOn: when one of two undecided homes sets an
// allow-plugins Composer stops on, such as null, and the other does not, a project that sets none
// lists every lock row incomplete, as Composer stops when it uses the first.
func TestAnUndecidedHomeKeepsAnAllowPluginsComposerStopsOn(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Windows has one Composer home")
	}
	home, _ := projectWith(t, map[string]string{manifestFile: `{}`,
		lockFile: lockWith(`{"name":"monolog/monolog","version":"3.5.0","type":"library"}`)})
	testutil.WriteFile(t, filepath.Join(home, xdgComposerDir, homeConfigFile),
		`{"config":{"allow-plugins":null}}`)
	testutil.WriteFile(t, filepath.Join(home, dotComposerDir, homeConfigFile), `{}`)
	rows := run(t, roster(map[string]string{"alice": home}), table.QueryContext{})
	if got := packages(rows); len(got) != 1 || got[0] != "monolog/monolog@3.5.0 composer.lock plugin=0/ complete=0" {
		t.Errorf("packages = %v, warnings %v", got, warnings(rows))
	}
	if !hasWarning(rows, homeConfigFile, warnSettingsUnusable) {
		t.Errorf("warnings = %v", warnings(rows))
	}
}

// TestAnUndecidedHomeWithholdsAProjectPluginTheHomesMayDecide: an undecided home is unsure, so a
// project plugin is withheld and counted whatever the project's allow-plugins says, a refusal
// included.
func TestAnUndecidedHomeWithholdsAProjectPluginTheHomesMayDecide(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Windows has one Composer home")
	}
	for _, test := range []struct {
		project, want string
	}{
		{`{"config":{"allow-plugins":{"other/plugin":true}}}`, "plugin=1/ complete=0"},
		{`{"config":{"allow-plugins":{"composer/installers":true}}}`, "plugin=1/ complete=0"},
		{`{"config":{"allow-plugins":true}}`, "plugin=1/ complete=0"},
		{`{"config":{"allow-plugins":{"composer/*":false,"*":true}}}`, "plugin=1/ complete=0"},
		{`{"config":{"allow-plugins":false}}`, "plugin=1/ complete=0"},
	} {
		home, _ := projectWith(t, map[string]string{manifestFile: test.project,
			lockFile: lockWith(installersEntry)})
		testutil.WriteFile(t, filepath.Join(home, xdgComposerDir, homeConfigFile),
			`{"config":{"allow-plugins":null}}`)
		testutil.WriteFile(t, filepath.Join(home, dotComposerDir, homeConfigFile),
			`{"config":{"allow-plugins":{"vendor/caf\u00e9":true,"composer/installers":true}}}`)
		rows := run(t, roster(map[string]string{"alice": home}), table.QueryContext{})
		got := packages(rows)
		if len(got) != 1 || !strings.HasSuffix(got[0], test.want) {
			t.Errorf("%s: packages = %v, warnings %v", test.project, got, warnings(rows))
		}
		if !hasWarning(rows, homeConfigFile, warnHomeUndecided) || !hasWarning(rows, lockFile, warnValuesDropped) {
			t.Errorf("%s: warnings = %v", test.project, warnings(rows))
		}
	}
}

// TestAnUndecidedHomeReportsEachFinding: each home's own finding about its config.json is
// reported beside php_composer_home_undecided, and two homes' different findings are both kept.
func TestAnUndecidedHomeReportsEachFinding(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Windows has one Composer home")
	}
	home, project := projectWith(t, map[string]string{manifestFile: `{"config":{"vendor-dir":"vendor"}}`,
		lockFile: lockWith(installersEntry)})
	testutil.WriteFile(t, filepath.Join(home, xdgComposerDir, homeConfigFile),
		`{"config":{"vendor-dir":"a","allow-plugins":["bad"]}}`)
	testutil.WriteFile(t, filepath.Join(home, dotComposerDir, homeConfigFile),
		`{"config":{"vendor-dir":"b","allow-plugins":["bad"]}}`)
	rows := run(t, roster(map[string]string{"alice": home}), table.QueryContext{})
	if !hasWarning(rows, homeConfigFile, warnSettingsUnusable) ||
		!hasWarning(rows, homeConfigFile, warnHomeUndecided) {
		t.Errorf("differing vendor-dir: warnings = %v", warnings(rows))
	}
	testutil.WriteFile(t, filepath.Join(home, xdgComposerDir, homeConfigFile), `{`)
	testutil.WriteFile(t, filepath.Join(home, dotComposerDir, homeConfigFile),
		`{"config":{}}`+strings.Repeat(" ", maxSettingsSize))
	rows = run(t, roster(map[string]string{"alice": home}), table.QueryContext{})
	blamed := 0
	for _, r := range rows {
		if r["project_path"] == project && strings.HasPrefix(r["warning"], homeConfigFile+": ") {
			blamed++
		}
	}
	if !hasWarning(rows, homeConfigFile, warnSettingsUnusable) || blamed != 3 {
		t.Errorf("two findings: warnings = %v", warnings(rows))
	}
}

// TestAStopWhileReadingAComposerHomeListsNoHome: a stop for the time budget or a cancellation
// partway through the Composer homes is not reported as php_composer_home_unread, and no home is
// listed, since which one Composer uses was not decided. The scan reports the stop itself.
func TestAStopWhileReadingAComposerHomeListsNoHome(t *testing.T) {
	home := filepath.Join(t.TempDir(), "alice")
	composerHome := filepath.Join(home, composerHomeRel())
	testutil.WriteFile(t, filepath.Join(composerHome, homeConfigFile), `{}`)
	testutil.WriteFile(t, filepath.Join(composerHome, filepath.FromSlash(installedDefaultFile)),
		installedWith(nil, installersEntry))
	withSystemXDG(t, false)
	for allowed := 0; allowed < 6; allowed++ {
		calls := 0
		scope := projectscan.HomeScope{Home: home, Owner: ownerID(),
			Wanted: func(string) bool { return true },
			Continue: func() bool {
				calls++
				return calls <= allowed
			}}
		rows := homeRowsOf(&homeStates{})(scope)
		for _, r := range rows {
			if r.Warning.Code == warnHomeUnread || calls > allowed && r.Entry.Listed() {
				t.Errorf("%d reads allowed: rows %+v", allowed, rows)
			}
		}
	}
}

// TestAStopInAComposerHomesFilesLeavesItsRowsIncomplete: a Composer home's lock file and
// composer.phar are complete only when no read of its files, and no look for its auth.json, was
// stopped.
func TestAStopInAComposerHomesFilesLeavesItsRowsIncomplete(t *testing.T) {
	home := filepath.Join(t.TempDir(), "alice")
	composerHomeFiles(t, filepath.Join(home, composerHomeRel()))
	withSystemXDG(t, false)
	project := devclients.Project{Rel: composerHomeRel(), Abs: filepath.Join(home, composerHomeRel())}
	complete := 0
	for allowed := 0; allowed < 20; allowed++ {
		states, calls := &homeStates{}, 0
		states.stateFor(home, ownerID(), "", reading)
		scope := projectscan.HomeScope{Home: home, Owner: ownerID(),
			Wanted:   func(string) bool { return true },
			Continue: func() bool { calls++; return calls <= allowed }}
		list := projectRows(states, func(string) bool { return true }, true)
		rows, stopped := homeProjectRows(scope, project, list)
		if stopped != (calls > allowed) {
			t.Errorf("%d checks allowed, %d made: stopped %v", allowed, calls, stopped)
		}
		for _, r := range rows {
			if r.ProjectPath != project.Abs || r.ScanComplete != (calls <= allowed) {
				t.Errorf("%d checks allowed, %d made: row %+v", allowed, calls, r)
			}
			if r.ScanComplete {
				complete++
			}
		}
	}
	if complete == 0 {
		t.Error("no row is ever complete")
	}
}

// TestAWindowsComposerHomeNamedInAnotherCaseIsListed: the scan leaves a folder it takes as the
// Windows Composer home, in any letter case, to homeRows, which lists the spelling a project_path
// constraint names, once, and no other path.
func TestAWindowsComposerHomeNamedInAnotherCaseIsListed(t *testing.T) {
	saved := samePathKey
	samePathKey = strings.ToLower
	t.Cleanup(func() { samePathKey = saved })
	withSystemXDG(t, false)
	home := filepath.Join(t.TempDir(), "alice")
	named := filepath.Join(home, "appdata", "roaming", "composer")
	composerHomeFiles(t, named)
	filter := map[string]struct{}{named: {}, filepath.Join(home, "other"): {}}
	wanted := func(dir string) bool { _, found := filter[dir]; return found }
	states := &homeStates{}
	rows := homeRows(states, projectRows(states, wanted, false), filter)(projectscan.HomeScope{
		Home: home, Owner: ownerID(), Wanted: wanted, Continue: reading})
	listed := map[string]int{}
	for _, r := range rows {
		if r.ProjectPath != named {
			t.Errorf("row %+v", r)
		}
		listed[r.SourceFile]++
	}
	want := map[string]int{lockFile: 1, pharFile: 1, installedDefaultFile: 1}
	if !reflect.DeepEqual(listed, want) {
		t.Errorf("rows for each file %v, want %v", listed, want)
	}
}

// TestAnUnwantedComposerHomeIsNotRead: when the project_path constraint names no directory
// homeRows can list rows under, it reads nothing and never checks the budget, so a stop after
// the project scan is not reported for the account.
func TestAnUnwantedComposerHomeIsNotRead(t *testing.T) {
	home := filepath.Join(t.TempDir(), "alice")
	composerHome := filepath.Join(home, composerHomeRel())
	testutil.WriteFile(t, filepath.Join(composerHome, manifestFile), allowInstallers)
	testutil.WriteFile(t, filepath.Join(composerHome, filepath.FromSlash(installedDefaultFile)),
		installedWith(nil, installersEntry))
	withSystemXDG(t, false)
	calls := 0
	scope := projectscan.HomeScope{Home: home, Owner: ownerID(),
		Wanted: func(dir string) bool { return dir == filepath.Join(home, "missing") },
		Continue: func() bool {
			calls++
			return true
		}}
	states := &homeStates{}
	if rows := homeRowsOf(states)(scope); len(rows) != 0 || calls != 0 || len(states.accounts) != 0 {
		t.Errorf("rows %+v, %d budget checks, %d accounts read", rows, calls, len(states.accounts))
	}
}

// TestADecidedComposerHomeIgnoresALeftoverDotComposer: with /etc/xdg a directory and
// .config/composer present, a leftover .composer is never read, so a budget that covers reading
// .config/composer alone still lists its global install.
func TestADecidedComposerHomeIgnoresALeftoverDotComposer(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Windows has one Composer home")
	}
	home := filepath.Join(t.TempDir(), "alice")
	testutil.WriteFile(t, filepath.Join(home, xdgComposerDir, manifestFile), allowInstallers)
	testutil.WriteFile(t, filepath.Join(home, xdgComposerDir, filepath.FromSlash(installedDefaultFile)),
		installedWith(nil, installersEntry))
	withSystemXDG(t, true)
	scan := func(allowed int) (rows []row, calls int) {
		scope := projectscan.HomeScope{Home: home, Owner: ownerID(),
			Wanted: func(string) bool { return true },
			Continue: func() bool {
				calls++
				return allowed < 0 || calls <= allowed
			}}
		return homeRowsOf(&homeStates{})(scope), calls
	}
	_, needed := scan(-1)
	testutil.WriteFile(t, filepath.Join(home, dotComposerDir, homeConfigFile), `{}`)
	testutil.WriteFile(t, filepath.Join(home, dotComposerDir, manifestFile), `{}`)
	rows, _ := scan(needed)
	listed := 0
	for _, r := range rows {
		if r.Entry.Listed() {
			listed++
		}
	}
	if listed != 1 {
		t.Errorf("%d reads allowed: rows %+v", needed, rows)
	}
}

// TestADecidedComposerHomeListsOnlyItself: with /etc/xdg a directory and .config/composer present,
// Composer uses .config/composer and never loads a leftover .composer, so only the first is listed.
func TestADecidedComposerHomeListsOnlyItself(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Windows has one Composer home")
	}
	home := filepath.Join(t.TempDir(), "alice")
	claudeList(t, home)
	for _, dir := range []string{xdgComposerDir, dotComposerDir} {
		entry := monologEntry
		if dir == dotComposerDir {
			entry = installersEntry
		}
		testutil.WriteFile(t, filepath.Join(home, dir, filepath.FromSlash(installedDefaultFile)),
			installedWith(nil, entry))
		testutil.WriteFile(t, filepath.Join(home, dir, manifestFile), allowInstallers)
	}
	withSystemXDG(t, true)
	rows, err := generate(context.Background(), table.QueryContext{}, roster(map[string]string{"alice": home}))
	if err != nil {
		t.Fatal(err)
	}
	if got := packages(rows); len(got) != 1 || !strings.HasPrefix(got[0], "monolog/monolog@3.9.0 ") {
		t.Errorf("packages = %v, warnings %v", got, warnings(rows))
	}
}

// TestAnUnreadXDGHomeLeavesTheChoiceUndecided: with /etc/xdg a directory, a .config/composer that
// is a symbolic link is not read, and Composer's is_dir may not find it, as for a link whose
// target is gone, and then takes .composer. So .composer's global install is listed, its plugin's
// plugin_allowed withheld and counted beside php_composer_home_undecided. Without .composer,
// Composer uses .config/composer whatever is_dir says, so nothing else is listed.
func TestAnUnreadXDGHomeLeavesTheChoiceUndecided(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Windows has one Composer home")
	}
	home := filepath.Join(t.TempDir(), "alice")
	claudeList(t, home)
	if err := os.MkdirAll(filepath.Join(home, ".config"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(home, "gone"), filepath.Join(home, xdgComposerDir)); err != nil {
		t.Fatal(err)
	}
	testutil.WriteFile(t, filepath.Join(home, dotComposerDir, filepath.FromSlash(installedDefaultFile)),
		installedWith(nil, installersEntry))
	testutil.WriteFile(t, filepath.Join(home, dotComposerDir, manifestFile), allowInstallers)
	withSystemXDG(t, true)
	rows, err := generate(context.Background(), table.QueryContext{}, roster(map[string]string{"alice": home}))
	if err != nil {
		t.Fatal(err)
	}
	if got := packages(rows); len(got) != 1 ||
		got[0] != "composer/installers@v2.3.0 vendor/composer/installed.json plugin=1/ complete=0" ||
		!hasWarning(rows, installedDefaultFile, warnValuesDropped) ||
		!hasWarning(rows, "", warnHomeUndecided) || !hasWarning(rows, "", warnHomeUnread) {
		t.Errorf("packages = %v, warnings %v", got, warnings(rows))
	}
	if err := os.RemoveAll(filepath.Join(home, dotComposerDir)); err != nil {
		t.Fatal(err)
	}
	rows, err = generate(context.Background(), table.QueryContext{}, roster(map[string]string{"alice": home}))
	if err != nil {
		t.Fatal(err)
	}
	if got := warnings(rows); len(got) != 1 || !hasWarning(rows, "", warnHomeUnread) {
		t.Errorf("without .composer: warnings %v", got)
	}
}

// TestACraftedValueNeverReachesAColumn:a credential in a URL, an unmodeled source type and values
// outside their grammar are dropped and counted, and the package is still listed.
func TestACraftedValueNeverReachesAColumn(t *testing.T) {
	token := "ghp_" + strings.Repeat("A1b2", 9)
	const userMarker = "deployuserq7x"
	entries := []string{
		`{"name":"corp/private","version":"1.0.0","dist":{"type":"zip","url":"https://` + userMarker + `:` + token +
			`@repo.corp.example.com/dist.zip?token=` + token + `"}}`,
		`{"name":"corp/hg","version":"1.0.0","source":{"type":"hg","url":"https://hg.example.com/r","reference":"tip"}}`,
		`{"name":"corp/typed","version":"1.0.0","type":"Bad Type","dist":{"type":"zip","url":"https://h.example.com/a.zip","shasum":"XYZ"}}`,
		`{"name":"corp/badversion","version":"not a version"}`,
	}
	home, _ := projectWith(t, map[string]string{manifestFile: `{}`, lockFile: lockWith(entries...)})
	rows := run(t, roster(map[string]string{"alice": home}), table.QueryContext{})
	for _, r := range rows {
		for column, value := range r {
			if strings.Contains(value, token) || strings.Contains(value, userMarker) {
				t.Errorf("%s = %q contains the credential", column, value)
			}
		}
		switch r["package_name"] {
		case "corp/private":
			if r["resolved_host"] != "repo.corp.example.com" || r["resolved_kind"] != "remote" {
				t.Errorf("private row = %v", r)
			}
		case "corp/hg":
			if r["resolved_kind"] != "" || r["resolved_host"] != "" || r["reference"] != "" {
				t.Errorf("hg row = %v", r)
			}
		case "corp/typed":
			if r["package_type"] != "" || r["composer_plugin"] != "" || r["checksum_recorded"] != "1" ||
				r["checksum"] != "" {
				t.Errorf("typed row = %v", r)
			}
		}
	}
	if len(packages(rows)) != 3 || !hasWarning(rows, lockFile, warnEntriesDropped) ||
		!hasWarning(rows, lockFile, warnValuesDropped) {
		t.Errorf("packages %v, warnings %v", packages(rows), warnings(rows))
	}
}

// TestEveryWarningHasASentence: each code this table reports renders from the catalog.
func TestEveryWarningHasASentence(t *testing.T) {
	for _, code := range []warnCode{warnLockfileMalformed, warnLockfileUnsupported,
		warnInstalledMalformed, warnLockfileNotSelected, warnSettingsUnusable, warnVendorDirUnread,
		warnHomeUndecided, warnHomeUnread, warnHomeUndetermined, warnEntriesDropped,
		warnValuesDropped, warnEntriesTruncated, warnHomeAuthUnread, warnLockfileNoDevList,
		warnLockfileDisabled, warnSettingsChanged, warnProjectAuthUnread, warnLockfileRecordUnchecked,
		projectscan.WarnSourceLinkRefused, warnSourceDirElsewhere} {
		if warnSentences[code] == "" {
			t.Errorf("%s has no sentence", code)
		}
	}
}

// TestTheRecordUncheckedSentenceNamesEachCause: php_lockfile_install_record_unchecked also names a
// plugin without the members registerPackage needs, a constraint and an autoload the table does
// not check, so an operator does not look only at allow-plugins.
func TestTheRecordUncheckedSentenceNamesEachCause(t *testing.T) {
	for _, cause := range []string{"extra.class", "composer-plugin-api", "dependency constraint",
		"autoload"} {
		if !strings.Contains(warnSentences[warnLockfileRecordUnchecked], cause) {
			t.Errorf("the sentence does not name %s", cause)
		}
	}
}

// TestExampleOutput shows a plugin row as the table reports it, with placeholder paths, for the
// README and the issue.
func TestExampleOutput(t *testing.T) {
	home, _ := projectWith(t, map[string]string{manifestFile: allowInstallers,
		lockFile: lockWith(installersEntry), installedDefaultFile: installedWith(nil, installersEntry)})
	rows := run(t, roster(map[string]string{"alice": home}), table.QueryContext{})
	for _, r := range rows {
		if r["composer_plugin"] == "1" {
			t.Logf("%s %s %s %s %s %s %s %s", r["package_name"], r["version"], r["source"],
				r["resolved_host"], r["composer_plugin"], r["plugin_allowed"], r["reference"],
				r["scan_complete"])
		}
	}
}

// TestRealProjectsThroughTheTable: Serendipity's composer.json names `bundled-libs` as its
// vendor-dir, so its install record is read there, and symfony/demo's allow-plugins allows both
// plugins its lock file pins.
func TestRealProjectsThroughTheTable(t *testing.T) {
	copyFixture := func(project, fixture string) {
		root := filepath.Join("testdata", "real", fixture)
		err := filepath.WalkDir(root, func(path string, entry os.DirEntry, err error) error {
			if err != nil || entry.IsDir() || entry.Name() == "COPIED_FROM.md" {
				return err
			}
			data, err := os.ReadFile(path)
			if err != nil {
				return err
			}
			rel, err := filepath.Rel(root, path)
			if err != nil {
				return err
			}
			testutil.WriteFile(t, filepath.Join(project, rel), string(data))
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	home := filepath.Join(t.TempDir(), "alice")
	blog, demo := filepath.Join(home, "blog"), filepath.Join(home, "demo")
	copyFixture(blog, filepath.Join("composer-2.6", "serendipity"))
	copyFixture(demo, filepath.Join("composer-2.9", "symfony-demo"))
	claudeList(t, home, blog, demo)
	rows := run(t, roster(map[string]string{"alice": home}), table.QueryContext{})
	if got := warnings(rows); len(got) != 0 {
		t.Fatalf("warnings = %v", got)
	}
	counts := map[string]int{}
	for _, r := range rows {
		counts[r["project_path"]+" "+r["source_file"]]++
		if r["scan_complete"] != "1" {
			t.Errorf("incomplete row %v", r)
		}
		if r["composer_plugin"] == "1" && r["plugin_allowed"] != "1" {
			t.Errorf("plugin row %v", r)
		}
	}
	want := map[string]int{blog + " " + lockFile: 11, blog + " " + installedOtherFile: 11,
		demo + " " + lockFile: 154}
	if len(counts) != len(want) {
		t.Errorf("counts = %v, want %v", counts, want)
	}
	for key, count := range want {
		if counts[key] != count {
			t.Errorf("%s: %d rows, want %d", key, counts[key], count)
		}
	}
}

// TestAFileOwnedByAnotherAccountIsRefused: an install record read under an account whose roster
// identity does not own it is refused with project_read_refused, as a project's source file is.
// The project has no composer.json, so vendor-dir is the default and the scan reaches the record.
func TestAFileOwnedByAnotherAccountIsRefused(t *testing.T) {
	home, project := projectWith(t, map[string]string{
		installedDefaultFile: installedWith(nil, monologEntry)})
	if testutil.PrivilegedOwner(filepath.Join(project, filepath.FromSlash(installedDefaultFile))) {
		t.Skip("a privileged account owns the fixture, and a privileged owner passes the check")
	}
	mine, sid := testutil.Account()
	uid, uuid := "1001", "S-1-5-21-1-2-3-1001"
	if sid == "" {
		number, err := strconv.Atoi(mine)
		if err != nil {
			t.Fatal(err)
		}
		uid, uuid = strconv.Itoa(number+1), ""
	}
	notOwner := &utils.MockOsqueryClienter{Data: map[string][]map[string]string{fsscan.UsersQuery: {
		{"uid": uid, "uuid": uuid, "username": "alice", "directory": home, "shell": "/bin/zsh"}}}}
	rows := run(t, notOwner, onPath(project))
	if got := packages(rows); len(got) != 0 {
		t.Errorf("packages were listed from another account's files: %v", got)
	}
	if !hasWarning(rows, installedDefaultFile, projectscan.WarnProjectRefused) {
		t.Errorf("warnings = %v", warnings(rows))
	}
}

// TestAnUnsureHomeIsReportedOnlyBesideRows: an unsure Composer home's findings, and an install
// record its vendor-dir leaves unread, are not reported for a project with no Composer files or
// only a composer.phar, and are reported beside an install record a project lists.
func TestAnUnsureHomeIsReportedOnlyBesideRows(t *testing.T) {
	for name, homeFile := range map[string][2]string{
		"config.json": {homeConfigFile, `{"config":{"github-oauth":{"github.com":"x"}}}`},
		"auth.json":   {authFile, `{}`},
	} {
		t.Run(name, func(t *testing.T) {
			home := filepath.Join(t.TempDir(), "alice")
			goApp, pharOnly, site := filepath.Join(home, "go-app"), filepath.Join(home, "phar-only"),
				filepath.Join(home, "site")
			testutil.WriteFile(t, filepath.Join(goApp, "go.mod"), "module example.com/app\n")
			testutil.WriteFile(t, filepath.Join(pharOnly, pharFile), "phar")
			testutil.WriteFile(t, filepath.Join(site, filepath.FromSlash(installedDefaultFile)),
				installedWith(nil, monologEntry))
			testutil.WriteFile(t, filepath.Join(home, composerHomeRel(), homeFile[0]), homeFile[1])
			claudeList(t, home, goApp, pharOnly, site)
			rows := run(t, roster(map[string]string{"alice": home}), table.QueryContext{})
			byProject := map[string][]string{}
			for _, r := range rows {
				byProject[r["project_path"]] = append(byProject[r["project_path"]],
					r["source_file"]+" "+r["package_name"]+" "+r["phar_sha256"]+" "+r["warning"])
			}
			if got := byProject[goApp]; len(got) != 0 {
				t.Errorf("go-app rows = %v", got)
			}
			if got := byProject[pharOnly]; len(got) != 1 || !strings.HasPrefix(got[0], pharFile+"  ") {
				t.Errorf("phar-only rows = %v", got)
			}
			found := false
			for _, line := range byProject[site] {
				found = found || strings.Contains(line, " "+homeFile[0]+": ")
			}
			if !found {
				t.Errorf("site rows = %v, want the %s finding", byProject[site], homeFile[0])
			}
		})
	}
}

// TestAnInstallRecordComposerMayStopOnLeavesTheLockIncomplete: Composer loads the project's
// install record, and the global install's beside a Composer home with a composer.json, and runs
// isPluginAllowed on each plugin before it reads composer.lock, so the lock file's rows are
// complete only when each record was fully read, every plugin in it is allowed or denied and no
// entry has a target-dir with a NUL character, which stops Composer on Windows, and, beside a
// plugin not refused in either record, every package in both has an autoload in the confirmed
// forms, and incomplete beside one php_lockfile_install_record_unchecked otherwise.
func TestAnInstallRecordComposerMayStopOnLeavesTheLockIncomplete(t *testing.T) {
	deprecated := strings.Replace(installersEntry, "composer/installers",
		"composer/package-versions-deprecated", 1)
	badName := strings.Replace(installersEntry, `"composer/installers"`, `"Not A Name"`, 1)
	withExtra := func(entry, extra string) string {
		return strings.Replace(entry, `"extra":{"class":"Composer\\Installers\\Plugin"},`, extra, 1)
	}
	noClass := withExtra(installersEntry, "")
	installer := strings.Replace(noClass, `"composer-plugin"`, `"composer-installer"`, 1)
	noAPI := strings.Replace(installersEntry, `"composer-plugin-api"`, `"php"`, 1)
	linked := func(links string) string {
		return strings.Replace(monologEntry, `"type":"library",`, `"type":"library",`+links+`,`, 1)
	}
	autoloaded := func(entry, autoload string) string {
		return `{"autoload":` + autoload + `,` + entry[1:]
	}
	targeted := func(entry, targetDir string) string {
		return `{"target-dir":` + strconv.Quote(targetDir) + `,` + entry[1:]
	}
	nested := `{"psr-4":{"A\\":[["src/"]]}}`
	confirmedForms := `{"psr-4":{"Composer\\Installers\\":"src/Composer/Installers","\\":["src/",""]},` +
		`"psr-0":{"Twig_":"lib/","":["x"]},"classmap":["src/",""],"files":["bootstrap.php"],` +
		`"exclude-from-classmap":["/Tests/"],"psr-5":[[1]],"files":["helpers.php"]}`
	for name, testCase := range map[string]struct {
		manifest, pluginAPI, installed string
		// homeManifest and homeInstalled are the Composer home's composer.json and install
		// record, none when empty.
		homeManifest, homeInstalled string
		incomplete                  bool
	}{
		"pre-2.2 and empty":   {manifest: `{}`, pluginAPI: "2.1.0", installed: installedWith(nil, installersEntry), incomplete: true},
		"2.6 and empty":       {manifest: `{}`, pluginAPI: "2.6.0", installed: installedWith(nil, installersEntry), incomplete: true},
		"an allowing pattern": {manifest: allowInstallers, pluginAPI: "2.1.0", installed: installedWith(nil, installersEntry)},
		"false":               {manifest: `{"config":{"allow-plugins":false}}`, pluginAPI: "2.1.0", installed: installedWith(nil, installersEntry)},
		"a missing pattern": {manifest: `{"config":{"allow-plugins":{"other/*":true}}}`, pluginAPI: "2.6.0",
			installed: installedWith(nil, installersEntry), incomplete: true},
		"package-versions-deprecated unmatched": {manifest: `{"config":{"allow-plugins":{"other/*":true}}}`,
			pluginAPI: "2.6.0", installed: installedWith(nil, deprecated)},
		"a malformed record": {manifest: `{"config":{"allow-plugins":true}}`, pluginAPI: "2.6.0",
			installed: `{bad`, incomplete: true},
		"a dropped entry": {manifest: `{"config":{"allow-plugins":true}}`, pluginAPI: "2.6.0",
			installed: installedWith(nil, badName), incomplete: true},
		"an unread vendor-dir": {manifest: `{"config":{"allow-plugins":true,"vendor-dir":"/opt/v"}}`,
			pluginAPI: "2.6.0", incomplete: true},
		"no record": {manifest: `{"config":{"allow-plugins":true}}`, pluginAPI: "2.6.0"},
		"a global plugin the home does not decide": {manifest: `{"config":{"allow-plugins":true}}`,
			pluginAPI: "2.6.0", homeManifest: `{"config":{"allow-plugins":{"other/*":true}}}`,
			homeInstalled: installedWith(nil, installersEntry), incomplete: true},
		"a global plugin the home allows": {manifest: `{"config":{"allow-plugins":true}}`,
			pluginAPI: "2.6.0", homeManifest: allowInstallers, homeInstalled: installedWith(nil, installersEntry)},
		"a malformed global record": {manifest: `{"config":{"allow-plugins":true}}`, pluginAPI: "2.6.0",
			homeManifest: `{}`, homeInstalled: `{bad`, incomplete: true},
		"a global record without a home composer.json": {manifest: `{"config":{"allow-plugins":true}}`,
			pluginAPI: "2.6.0", homeInstalled: `{bad`},
		"an allowed installer with no class": {manifest: `{"config":{"allow-plugins":true}}`,
			pluginAPI: "2.6.0", installed: installedWith(nil, installer), incomplete: true},
		"an allowed plugin with no class": {manifest: `{"config":{"allow-plugins":true}}`,
			pluginAPI: "2.6.0", installed: installedWith(nil, noClass), incomplete: true},
		"a denied plugin with no class": {manifest: `{"config":{"allow-plugins":false}}`,
			pluginAPI: "2.6.0", installed: installedWith(nil, noClass)},
		"a plugin denied by pattern with no class": {manifest: `{"config":{"allow-plugins":{"composer/*":false}}}`,
			pluginAPI: "2.6.0", installed: installedWith(nil, noClass)},
		"a denied installer with no class": {manifest: `{"config":{"allow-plugins":false}}`,
			pluginAPI: "2.6.0", installed: installedWith(nil, installer)},
		"an empty class": {manifest: `{"config":{"allow-plugins":true}}`, pluginAPI: "2.6.0",
			installed: installedWith(nil, withExtra(installersEntry, `"extra":{"class":"0"},`)), incomplete: true},
		"an empty class list": {manifest: `{"config":{"allow-plugins":true}}`, pluginAPI: "2.6.0",
			installed: installedWith(nil, withExtra(installersEntry, `"extra":{"class":[]},`)), incomplete: true},
		"a class list": {manifest: `{"config":{"allow-plugins":true}}`, pluginAPI: "2.6.0",
			installed: installedWith(nil, withExtra(installersEntry, `"extra":{"class":["A\\B","C\\D"]},`))},
		"a plugin with no composer-plugin-api": {manifest: `{"config":{"allow-plugins":false}}`,
			pluginAPI: "2.6.0", installed: installedWith(nil, noAPI), incomplete: true},
		"a plugin API constraint Composer refuses": {manifest: `{"config":{"allow-plugins":false}}`,
			pluginAPI: "2.6.0", installed: installedWith(nil, strings.Replace(installersEntry,
				`"^1.0 || ^2.0"`, `"not a constraint"`, 1)), incomplete: true},
		"a library constraint Composer refuses": {manifest: `{"config":{"allow-plugins":true}}`,
			pluginAPI: "2.6.0", installed: installedWith(nil, linked(`"conflict":{"psr/log":"~>1.0"}`)),
			incomplete: true},
		"a constraint outside the confirmed forms": {manifest: `{"config":{"allow-plugins":true}}`,
			pluginAPI: "2.6.0", installed: installedWith(nil, linked(`"require":{"psr/log":">=4.x-dev"}`)),
			incomplete: true},
		"confirmed constraints": {manifest: `{"config":{"allow-plugins":true}}`, pluginAPI: "2.6.0",
			installed: installedWith(nil, installersEntry,
				linked(`"require":{"php":">=8.1","psr/log":"^2.0 || ^3.0"},"replace":{"a/b":"self.version"}`))},
		"a global constraint Composer refuses": {manifest: `{"config":{"allow-plugins":true}}`,
			pluginAPI: "2.6.0", homeManifest: `{}`,
			homeInstalled: installedWith(nil, linked(`"require":{"psr/log":"nope"}`)), incomplete: true},
		"a global installer with no class": {manifest: `{"config":{"allow-plugins":true}}`,
			pluginAPI: "2.6.0", homeManifest: `{"config":{"allow-plugins":true}}`,
			homeInstalled: installedWith(nil, installer), incomplete: true},
		"an allowed plugin with a nested autoload path": {manifest: `{"config":{"allow-plugins":true}}`,
			pluginAPI: "2.6.0", installed: installedWith(nil, autoloaded(installersEntry, nested)),
			incomplete: true},
		"a denied plugin with a nested autoload path": {manifest: `{"config":{"allow-plugins":false}}`,
			pluginAPI: "2.6.0", installed: installedWith(nil, autoloaded(installersEntry, nested))},
		"an allowed plugin with confirmed autoload forms": {manifest: `{"config":{"allow-plugins":true}}`,
			pluginAPI: "2.6.0", installed: installedWith(nil, autoloaded(installersEntry, confirmedForms))},
		"a PSR-4 prefix without a separator beside an allowed plugin": {
			manifest: `{"config":{"allow-plugins":true}}`, pluginAPI: "2.6.0",
			installed: installedWith(nil, installersEntry,
				autoloaded(monologEntry, `{"psr-4":{"Monolog":"src"}}`)), incomplete: true},
		"a classmap pattern beside an allowed plugin": {manifest: `{"config":{"allow-plugins":true}}`,
			pluginAPI: "2.6.0", installed: installedWith(nil, installersEntry,
				autoloaded(monologEntry, `{"classmap":["src/*/"]}`)), incomplete: true},
		"a PSR-4 list beside an allowed plugin": {manifest: `{"config":{"allow-plugins":true}}`,
			pluginAPI: "2.6.0", installed: installedWith(nil, installersEntry,
				autoloaded(monologEntry, `{"psr-4":["src/"]}`)), incomplete: true},
		"a target-dir pattern before an allowed plugin's classmap": {
			manifest: `{"config":{"allow-plugins":true}}`, pluginAPI: "2.6.0",
			installed:  installedWith(nil, targeted(autoloaded(installersEntry, `{"classmap":["src"]}`), "a*b")),
			incomplete: true},
		"a target-dir pattern before an allowed plugin's PSR-4 path": {
			manifest: `{"config":{"allow-plugins":true}}`, pluginAPI: "2.6.0",
			installed: installedWith(nil, targeted(autoloaded(installersEntry, `{"psr-4":{"A\\":"src/"}}`), "a*b"))},
		"a target-dir with a NUL character and no plugin": {manifest: `{}`, pluginAPI: "2.6.0",
			installed: installedWith(nil, `{"target-dir":"a\u0000b",`+monologEntry[1:]), incomplete: true},
		"a nested autoload path and no plugin": {manifest: `{"config":{"allow-plugins":true}}`,
			pluginAPI: "2.6.0", installed: installedWith(nil, autoloaded(monologEntry, nested))},
		"a nested autoload path beside a denied plugin": {manifest: `{"config":{"allow-plugins":false}}`,
			pluginAPI: "2.6.0", installed: installedWith(nil, installersEntry, autoloaded(monologEntry, nested))},
		"a global nested autoload path beside an allowed plugin": {
			manifest: `{"config":{"allow-plugins":true}}`, pluginAPI: "2.6.0",
			installed: installedWith(nil, installersEntry), homeManifest: `{}`,
			homeInstalled: installedWith(nil, autoloaded(monologEntry, nested)), incomplete: true},
		"a nested autoload path beside an allowed global plugin": {
			manifest: `{"config":{"allow-plugins":true}}`, pluginAPI: "2.6.0",
			installed: installedWith(nil, autoloaded(monologEntry, nested)), homeManifest: allowInstallers,
			homeInstalled: installedWith(nil, installersEntry), incomplete: true},
	} {
		t.Run(name, func(t *testing.T) {
			lock := strings.Replace(lockWith(monologEntry), `"2.6.0"`, strconv.Quote(testCase.pluginAPI), 1)
			files := map[string]string{manifestFile: testCase.manifest, lockFile: lock}
			if testCase.installed != "" {
				files[installedDefaultFile] = testCase.installed
			}
			home, _ := projectWith(t, files)
			composerHome := filepath.Join(home, composerHomeRel())
			if testCase.homeManifest != "" {
				testutil.WriteFile(t, filepath.Join(composerHome, manifestFile), testCase.homeManifest)
			}
			if testCase.homeInstalled != "" {
				testutil.WriteFile(t, filepath.Join(composerHome, filepath.FromSlash(installedDefaultFile)),
					testCase.homeInstalled)
			}
			rows := run(t, roster(map[string]string{"alice": home}), table.QueryContext{})
			wantComplete := "1"
			if testCase.incomplete {
				wantComplete = "0"
			}
			found := false
			for _, r := range rows {
				if r["package_name"] == "monolog/monolog" && r["source_file"] == lockFile {
					found = true
					if r["scan_complete"] != wantComplete {
						t.Errorf("lock row = %v", r)
					}
				}
			}
			if !found {
				t.Errorf("no lock row: %v", rows)
			}
			if hasWarning(rows, lockFile, warnLockfileRecordUnchecked) != testCase.incomplete {
				t.Errorf("warnings = %v", warnings(rows))
			}
		})
	}
}

// TestAComposerHomeProjectChecksItsOwnInstallRecord: Composer run in the Composer home is the
// global install, which loads the home's install record before composer.lock, so a plugin no rule
// decides there leaves the home's lock file incomplete, with its global row NULL and counted,
// both when homeRows lists the home and when a project_path constraint names it.
func TestAComposerHomeProjectChecksItsOwnInstallRecord(t *testing.T) {
	home := filepath.Join(t.TempDir(), "alice")
	composerHome := filepath.Join(home, composerHomeRel())
	testutil.WriteFile(t, filepath.Join(composerHome, manifestFile),
		`{"config":{"allow-plugins":{"other/*":true}}}`)
	testutil.WriteFile(t, filepath.Join(composerHome, lockFile), lockWith(monologEntry))
	testutil.WriteFile(t, filepath.Join(composerHome, filepath.FromSlash(installedDefaultFile)),
		installedWith(nil, installersEntry))
	claudeList(t, home, composerHome)
	for name, qc := range map[string]table.QueryContext{"every row": {}, "the home's path": onPath(composerHome)} {
		t.Run(name, func(t *testing.T) {
			rows := run(t, roster(map[string]string{"alice": home}), qc)
			want := []string{"composer/installers@v2.3.0 vendor/composer/installed.json plugin=1/ complete=0",
				"monolog/monolog@3.9.0 composer.lock plugin=0/ complete=0"}
			if got := packages(rows); !reflect.DeepEqual(got, want) ||
				!hasWarning(rows, lockFile, warnLockfileRecordUnchecked) {
				t.Errorf("packages = %v, warnings %v", got, warnings(rows))
			}
		})
	}
}

// TestAClassmapBelowAStarredPathLeavesTheLockUnchecked: a classmap path below a vendor-dir whose
// absolute path has `*` reaches Finder::in when it names no directory, which stops Composer when
// it registers an allowed plugin, so beside one the lock file is unchecked when the record with
// the classmap is below such a path: the project's when the project's path has `*`, the global
// install's when the account's home has, and neither when no path has.
func TestAClassmapBelowAStarredPathLeavesTheLockUnchecked(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("a Windows path cannot have *")
	}
	classmapped := `{"autoload":{"classmap":["src/"]},` + monologEntry[1:]
	for name, testCase := range map[string]struct {
		account, project string
		// global is set when the classmap is in the global install's record, not the project's.
		global, incomplete bool
	}{
		"a project path with *":                     {account: "alice", project: "si*te", incomplete: true},
		"a home path with *":                        {account: "al*ce", project: "site", incomplete: true},
		"a global classmap below a home with *":     {account: "al*ce", project: "site", global: true, incomplete: true},
		"a global classmap beside a project with *": {account: "alice", project: "si*te", global: true},
		"no path with *":                            {account: "alice", project: "site"},
	} {
		t.Run(name, func(t *testing.T) {
			home := filepath.Join(t.TempDir(), testCase.account)
			project := filepath.Join(home, testCase.project)
			projectRecord, globalRecord := installedWith(nil, installersEntry, classmapped),
				installedWith(nil, installersEntry)
			if testCase.global {
				projectRecord, globalRecord = globalRecord, projectRecord
			}
			testutil.WriteFile(t, filepath.Join(project, manifestFile), `{"config":{"allow-plugins":true}}`)
			testutil.WriteFile(t, filepath.Join(project, lockFile), lockWith(monologEntry))
			testutil.WriteFile(t, filepath.Join(project, filepath.FromSlash(installedDefaultFile)), projectRecord)
			composerHome := filepath.Join(home, composerHomeRel())
			testutil.WriteFile(t, filepath.Join(composerHome, manifestFile), allowInstallers)
			testutil.WriteFile(t, filepath.Join(composerHome, filepath.FromSlash(installedDefaultFile)),
				globalRecord)
			claudeList(t, home, project)
			rows := run(t, roster(map[string]string{"alice": home}), table.QueryContext{})
			want := "monolog/monolog@3.9.0 composer.lock plugin=0/ complete=1"
			if testCase.incomplete {
				want = "monolog/monolog@3.9.0 composer.lock plugin=0/ complete=0"
			}
			if got := packages(rows); !slices.Contains(got, want) ||
				hasWarning(rows, lockFile, warnLockfileRecordUnchecked) != testCase.incomplete {
				t.Errorf("packages = %v, warnings %v", got, warnings(rows))
			}
		})
	}
}

// TestAComposerHomeProjectChecksItsOwnAutoloads: Composer run in the Composer home loads the
// home's install record before composer.lock, so an allowed plugin there with an autoload path
// that is an array, which registerPackage stops on, leaves the home's lock file incomplete, while
// its install record's rows stay complete.
func TestAComposerHomeProjectChecksItsOwnAutoloads(t *testing.T) {
	home := filepath.Join(t.TempDir(), "alice")
	composerHome := filepath.Join(home, composerHomeRel())
	testutil.WriteFile(t, filepath.Join(composerHome, manifestFile), allowInstallers)
	testutil.WriteFile(t, filepath.Join(composerHome, lockFile), lockWith(monologEntry))
	testutil.WriteFile(t, filepath.Join(composerHome, filepath.FromSlash(installedDefaultFile)),
		installedWith(nil, `{"autoload":{"psr-4":{"A\\":[["src/"]]}},`+installersEntry[1:]))
	claudeList(t, home, composerHome)
	rows := run(t, roster(map[string]string{"alice": home}), table.QueryContext{})
	want := []string{"composer/installers@v2.3.0 vendor/composer/installed.json plugin=1/1 complete=1",
		"monolog/monolog@3.9.0 composer.lock plugin=0/ complete=0"}
	if got := packages(rows); !reflect.DeepEqual(got, want) ||
		!hasWarning(rows, lockFile, warnLockfileRecordUnchecked) {
		t.Errorf("packages = %v, warnings %v", got, warnings(rows))
	}
}

// TestAHomeComposerJSONReadThroughALinkStaysLinked: a home composer.json the read followed as a
// symbolic link leaves the home unsure even when a later lstat finds a regular file, as when the
// link was replaced in between, since the target's directory was not looked at.
func TestAHomeComposerJSONReadThroughALinkStaysLinked(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("creating a symbolic link needs a privilege on Windows")
	}
	home, _ := projectWith(t, map[string]string{manifestFile: `{"config":{"allow-plugins":true}}`,
		lockFile: lockWith(monologEntry)})
	composerHome := filepath.Join(home, dotComposerDir)
	testutil.WriteFile(t, filepath.Join(composerHome, filepath.FromSlash(installedDefaultFile)),
		installedWith(nil, installersEntry))
	target := filepath.Join(home, "dotfiles", manifestFile)
	testutil.WriteFile(t, target, `{"config":{"allow-plugins":true}}`)
	link := filepath.Join(composerHome, manifestFile)
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
	original := lstatBelow
	t.Cleanup(func() { lstatBelow = original })
	lstatBelow = func(root, rel string) (os.FileInfo, error) {
		if filepath.Join(root, rel) == link {
			// The link replaced by a regular file after the read.
			return os.Lstat(target)
		}
		return original(root, rel)
	}
	rows := run(t, roster(map[string]string{"alice": home}), table.QueryContext{})
	want := []string{"composer/installers@v2.3.0 vendor/composer/installed.json plugin=1/ complete=0",
		"monolog/monolog@3.9.0 composer.lock plugin=0/ complete=0"}
	if got := packages(rows); !reflect.DeepEqual(got, want) || !hasWarning(rows, authFile, warnHomeAuthUnread) {
		t.Errorf("packages = %v, warnings %v", got, warnings(rows))
	}
}

// TestGlobalRecordFollowsTheGlobalRowsPredicate: once a project's scan finds an auth.json beside the
// Composer home's composer.json, or does not read it, the global rows withhold plugin_allowed, so a
// later project's lock file does not reuse the global decision cached before.
func TestGlobalRecordFollowsTheGlobalRowsPredicate(t *testing.T) {
	layer := readSettings([]byte(`{"config":{"allow-plugins":true}}`), true)
	for name, testCase := range map[string]struct {
		manifest parseResult
		auth     bool
	}{
		"an auth.json found later": {manifest: parseResult{Present: true, Settings: layer}, auth: true},
		"a composer.json not read": {manifest: parseResult{Noted: true}},
		"the same composer.json":   {manifest: parseResult{Present: true, Settings: layer}},
	} {
		t.Run(name, func(t *testing.T) {
			state := &homeState{dirs: []composerHome{{rel: ".composer", exists: true, manifest: layer,
				manifestPresent: true}}, globalChecked: true, global: recordCheck{sure: true}}
			state.useManifest(".composer", testCase.manifest, testCase.auth, testCase.auth)
			settings, _ := globalSettings(newReporter(""), state.dirs[0], state.unsure, homeReported{})
			sure := state.globalRecord(t.TempDir(), "alice", fsscan.ClassNone, func() bool { return true }).sure
			if sure == settings.homeUnsure {
				t.Errorf("globalRecord sure %v, global rows homeUnsure %v", sure, settings.homeUnsure)
			}
		})
	}
}

// TestAChangedHomeInAnotherCaseLeavesLaterLocksUnchecked: a project_path constraint that names
// the Composer home in another letter case, and not the home's own spelling, still gives the
// changed composer.json to the account's homes, so a later project's lock file is unchecked, as
// when the home's own spelling is listed.
func TestAChangedHomeInAnotherCaseLeavesLaterLocksUnchecked(t *testing.T) {
	home := filepath.Join(t.TempDir(), "alice")
	composerHome := filepath.Join(home, composerHomeRel())
	testutil.WriteFile(t, filepath.Join(composerHome, manifestFile), allowInstallers)
	testutil.WriteFile(t, filepath.Join(composerHome, filepath.FromSlash(installedDefaultFile)),
		installedWith(nil, installersEntry))
	withSystemXDG(t, false)
	saved := sameDirectory
	sameDirectory = func(string, string, string, func() bool) bool { return true }
	t.Cleanup(func() { sameDirectory = saved })
	states := &homeStates{}
	always := func() bool { return true }
	scan := projectRows(states, func(dir string) bool { return dir != composerHome }, false)
	manifest := parseResult{Present: true, Settings: readSettings([]byte(`{"config":{"allow-plugins":true}}`), true)}
	lock := parseLock([]byte(lockWith(monologEntry)))
	lock.Present = true
	lockChecked := func(rel string) bool {
		rows := scan(projectscan.ProjectScope{Home: home, Owner: ownerID(),
			Project: devclients.Project{Rel: rel, Abs: filepath.Join(home, rel)}, Continue: always},
			[]parseResult{manifest, lock, {}})
		return !hasWarningRow(rows, lockFile, warnLockfileRecordUnchecked)
	}
	if !lockChecked("a") {
		t.Fatal("first project's lock unchecked")
	}
	otherCase := strings.ToUpper(composerHomeRel())
	changed := parseResult{Present: true,
		Settings: readSettings([]byte(`{"config":{"allow-plugins":{"composer/installers":false}}}`), true)}
	rows := scan(projectscan.ProjectScope{Home: home, Owner: ownerID(),
		Project: devclients.Project{Rel: otherCase, Abs: filepath.Join(home, otherCase)}, Continue: always},
		[]parseResult{changed, {}, {}})
	if !hasWarningRow(rows, manifestFile, warnSettingsChanged) {
		t.Fatalf("no php_settings_changed beside the home in another case: %+v", rows)
	}
	if lockChecked("b") {
		t.Error("later project's lock checked after the home composer.json changed")
	}
}

// TestAHomeAuthJSONSeenByTheHomesScanWithholdsLaterInstalledPlugins: an auth.json that the
// Composer home's own read did not find but its scan as a project did makes the home unsure for
// every later project too, as Factory::createConfig reads it before any plugin loads, so a later
// project's installed plugin reads plugin_allowed NULL beside php_composer_auth_unread.
func TestAHomeAuthJSONSeenByTheHomesScanWithholdsLaterInstalledPlugins(t *testing.T) {
	home := filepath.Join(t.TempDir(), "alice")
	composerHome := filepath.Join(home, composerHomeRel())
	testutil.WriteFile(t, filepath.Join(composerHome, manifestFile), allowInstallers)
	testutil.WriteFile(t, filepath.Join(home, "z", filepath.FromSlash(installedDefaultFile)),
		installedWith(nil, installersEntry))
	withSystemXDG(t, false)
	states := &homeStates{}
	always := func() bool { return true }
	scan := projectRows(states, func(string) bool { return true }, true)
	manifest := parseResult{Present: true, Settings: readSettings([]byte(`{"config":{"allow-plugins":true}}`), true)}
	scanAt := func(rel string, values parseResult) []row {
		return scan(projectscan.ProjectScope{Home: home, Owner: ownerID(),
			Project: devclients.Project{Rel: rel, Abs: filepath.Join(home, rel)}, Continue: always},
			[]parseResult{values, {}, {}})
	}
	scanAt("a", manifest)
	testutil.WriteFile(t, filepath.Join(composerHome, authFile), `{`)
	scanAt(composerHomeRel(), parseResult{Present: true, Settings: readSettings([]byte(allowInstallers), true)})
	rows := scanAt("z", manifest)
	allowed, complete := "unset", true
	for _, r := range rows {
		if r.Entry.Name == "composer/installers" {
			allowed, complete = r.Entry.PluginAllowed, r.ScanComplete
		}
	}
	if allowed != "" || complete || !hasWarningRow(rows, authFile, warnHomeAuthUnread) {
		t.Errorf("plugin_allowed %q, complete %v, rows %+v", allowed, complete, rows)
	}
}

// TestAHomeAuthJSONSeenByTheHomesScanLeavesLaterSettingsUnknown: an auth.json the Composer home's
// own read did not find but its scan as a project did makes the home's config.json layer opaque
// for later projects too, as Factory::createConfig merges it whole, so a later project's location
// preferred-install decides is withheld and counted, and an absent install record the auth.json
// may move is reported.
func TestAHomeAuthJSONSeenByTheHomesScanLeavesLaterSettingsUnknown(t *testing.T) {
	home := filepath.Join(t.TempDir(), "alice")
	composerHome := filepath.Join(home, composerHomeRel())
	testutil.WriteFile(t, filepath.Join(composerHome, manifestFile), allowInstallers)
	withSystemXDG(t, false)
	states := &homeStates{}
	always := func() bool { return true }
	scan := projectRows(states, func(string) bool { return true }, true)
	manifest := parseResult{Present: true, Settings: readSettings([]byte(`{"config":{"allow-plugins":true}}`), true)}
	scanAt := func(rel string, lock parseResult) []row {
		return scan(projectscan.ProjectScope{Home: home, Owner: ownerID(),
			Project: devclients.Project{Rel: rel, Abs: filepath.Join(home, rel)}, Continue: always},
			[]parseResult{manifest, lock, {}})
	}
	scanAt("a", parseResult{})
	testutil.WriteFile(t, filepath.Join(composerHome, authFile), `{"preferred-install":"source","vendor-dir":"alt"}`)
	scanAt(composerHomeRel(), parseResult{})
	lock := parseLock([]byte(lockWith(monologEntry)))
	lock.Present = true
	rows := scanAt("z", lock)
	found := false
	for _, r := range rows {
		if r.Entry.Name == "monolog/monolog" {
			found = true
			if r.Entry.Kind != "" || r.Entry.Host != "" || !r.Entry.ByPreference {
				t.Errorf("location kept: %+v", r.Entry)
			}
		}
	}
	if !found || !hasWarningRow(rows, installedOtherFile, warnVendorDirUnread) {
		t.Errorf("rows %+v", rows)
	}
}

// TestAHomeComposerJSONUnreadByTheHomesScanIsReportedLater: a Composer home's composer.json its
// own read parsed but its scan as a project could not read leaves the home unsure for later
// projects, and each reports php_settings_changed about it beside the install record rows it left
// incomplete.
func TestAHomeComposerJSONUnreadByTheHomesScanIsReportedLater(t *testing.T) {
	home := filepath.Join(t.TempDir(), "alice")
	composerHome := filepath.Join(home, composerHomeRel())
	testutil.WriteFile(t, filepath.Join(composerHome, manifestFile), allowInstallers)
	testutil.WriteFile(t, filepath.Join(home, "z", filepath.FromSlash(installedDefaultFile)),
		installedWith(nil, installersEntry))
	withSystemXDG(t, false)
	states := &homeStates{}
	always := func() bool { return true }
	scan := projectRows(states, func(string) bool { return true }, true)
	manifest := parseResult{Present: true, Settings: readSettings([]byte(`{"config":{"allow-plugins":true}}`), true)}
	scanAt := func(rel string, values parseResult) []row {
		return scan(projectscan.ProjectScope{Home: home, Owner: ownerID(),
			Project: devclients.Project{Rel: rel, Abs: filepath.Join(home, rel)}, Continue: always},
			[]parseResult{values, {}, {}})
	}
	scanAt("a", manifest)
	scanAt(composerHomeRel(), parseResult{Noted: true})
	rows := scanAt("z", manifest)
	allowed, complete := "unset", true
	for _, r := range rows {
		if r.Entry.Name == "composer/installers" {
			allowed, complete = r.Entry.PluginAllowed, r.ScanComplete
		}
	}
	if allowed != "" || complete || !hasWarningRow(rows, manifestFile, warnSettingsChanged) {
		t.Errorf("plugin_allowed %q, complete %v, rows %+v", allowed, complete, rows)
	}
}

// TestAnotherAccountsHomeStateIsDropped: accounts are scanned one at a time, so reading the next
// account's Composer homes drops the previous account's state, its settings included, and the
// memory kept stays one account's whatever the number of accounts.
func TestAnotherAccountsHomeStateIsDropped(t *testing.T) {
	withSystemXDG(t, false)
	root := t.TempDir()
	states := &homeStates{}
	always := func() bool { return true }
	for _, name := range []string{"alice", "bob", "carol"} {
		home := filepath.Join(root, name)
		testutil.WriteFile(t, filepath.Join(home, composerHomeRel(), manifestFile), allowInstallers)
		states.stateFor(home, ownerID(), fsscan.ErrClass(""), always)
		if _, found := states.accounts[home+"\x00"+ownerID()]; len(states.accounts) != 1 || !found {
			t.Fatalf("states after %s: %d kept", name, len(states.accounts))
		}
	}
}

// TestAHomeAuthJSONSeenByTheHomesScanLeavesItsOwnRowsSettingsUnknown: an auth.json the Composer
// home's own read did not find but its scan as a project did is the home's auth.json, which
// Factory::createConfig merges whole over config.json, so the home's own lock file withholds a
// location preferred-install decides, its absent install record leaves the lock unchecked, and in
// another letter case its absent install record is reported as one auth.json may move, each beside
// php_composer_auth_unread alone. The other spelling is made one directory with the home's, for
// the directory comparison and for every lstat below the home, as on a case-insensitive volume, so
// the test reads the same on the case-sensitive Linux volume.
func TestAHomeAuthJSONSeenByTheHomesScanLeavesItsOwnRowsSettingsUnknown(t *testing.T) {
	savedSame, savedLstat := sameDirectory, lstatBelow
	t.Cleanup(func() { sameDirectory, lstatBelow = savedSame, savedLstat })
	sameDirectory = func(string, string, string, func() bool) bool { return true }
	own := composerHomeRel()
	lstatBelow = func(home, rel string) (os.FileInfo, error) {
		if len(rel) >= len(own) && strings.EqualFold(rel[:len(own)], own) {
			rel = own + rel[len(own):]
		}
		return savedLstat(home, rel)
	}
	for _, otherCase := range []bool{false, true} {
		home := filepath.Join(t.TempDir(), "alice")
		composerHome := filepath.Join(home, own)
		testutil.WriteFile(t, filepath.Join(composerHome, manifestFile), allowInstallers)
		withSystemXDG(t, false)
		states := &homeStates{}
		always := func() bool { return true }
		scan := projectRows(states, func(dir string) bool { return !otherCase }, false)
		manifest := parseResult{Present: true, Settings: readSettings([]byte(allowInstallers), true)}
		scanAt := func(rel string, lock parseResult) []row {
			return scan(projectscan.ProjectScope{Home: home, Owner: ownerID(),
				Project: devclients.Project{Rel: rel, Abs: filepath.Join(home, rel)}, Continue: always},
				[]parseResult{manifest, lock, {}})
		}
		scanAt("a", parseResult{})
		testutil.WriteFile(t, filepath.Join(composerHome, authFile), `{"preferred-install":"source","vendor-dir":"alt"}`)
		lock := parseLock([]byte(lockWith(monologEntry)))
		lock.Present = true
		rel := own
		if otherCase {
			rel = strings.ToUpper(rel)
		}
		rows := scanAt(rel, lock)
		for _, r := range rows {
			if r.Entry.Name == "monolog/monolog" && (r.Entry.Kind != "" || r.Entry.Host != "") {
				t.Errorf("other case %v: location kept: %+v", otherCase, r.Entry)
			}
		}
		if !hasWarningRow(rows, authFile, warnHomeAuthUnread) || hasWarningRow(rows, authFile, warnProjectAuthUnread) ||
			!hasWarningRow(rows, lockFile, warnLockfileRecordUnchecked) ||
			otherCase && !hasWarningRow(rows, installedOtherFile, warnVendorDirUnread) {
			t.Errorf("other case %v: rows %+v", otherCase, rows)
		}
	}
}

// TestAHomeAuthJSONBesideItsLockIsReportedOnce: a Composer home with an auth.json recorded as a
// project reports the auth.json once, as the home's, not again as a project auth.json.
func TestAHomeAuthJSONBesideItsLockIsReportedOnce(t *testing.T) {
	home := filepath.Join(t.TempDir(), "alice")
	composerHome := filepath.Join(home, composerHomeRel())
	testutil.WriteFile(t, filepath.Join(composerHome, manifestFile), allowInstallers)
	testutil.WriteFile(t, filepath.Join(composerHome, lockFile), lockWith(monologEntry))
	testutil.WriteFile(t, filepath.Join(composerHome, authFile), `{}`)
	claudeList(t, home, composerHome)
	rows := run(t, roster(map[string]string{"alice": home}), table.QueryContext{})
	if !hasWarning(rows, authFile, warnHomeAuthUnread) || hasWarning(rows, authFile, warnProjectAuthUnread) {
		t.Errorf("warnings = %v", warnings(rows))
	}
}

// countingLstat substitutes lstatBelow with one that counts its looks and calls look with each
// path below the home before it looks, the other spelling of dotComposerDir taken as its own.
func countingLstat(t *testing.T, look func(rel string)) {
	t.Helper()
	original := lstatBelow
	t.Cleanup(func() { lstatBelow = original })
	lstatBelow = func(home, rel string) (os.FileInfo, error) {
		look(rel)
		if len(rel) >= len(dotComposerDir) && strings.EqualFold(rel[:len(dotComposerDir)], dotComposerDir) {
			rel = dotComposerDir + rel[len(dotComposerDir):]
		}
		return original(home, rel)
	}
}

// TestAComposerHomeReadStopsBeforeTheLinkLook: a stop after the home's auth.json look stops the
// home's read before it looks at whether composer.json is a symbolic link.
func TestAComposerHomeReadStopsBeforeTheLinkLook(t *testing.T) {
	home := filepath.Join(t.TempDir(), "alice")
	testutil.WriteFile(t, filepath.Join(home, dotComposerDir, manifestFile), `{}`)
	looks := 0
	countingLstat(t, func(string) { looks++ })
	_, stopped := readComposerHome(home, ownerID(), fsscan.ErrClass(""), dotComposerDir,
		func() bool { return looks == 0 })
	if !stopped || looks != 1 {
		t.Errorf("stopped = %v after %d looks", stopped, looks)
	}
}

// TestTheSameDirectoryCheckStopsBetweenItsLooks: a stop after the first spelling's look ends the
// comparison before the second spelling is looked at, and the two are not taken as one.
func TestTheSameDirectoryCheckStopsBetweenItsLooks(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Windows folds letter case in the path key, which needs no look")
	}
	home := filepath.Join(t.TempDir(), "alice")
	testutil.WriteFile(t, filepath.Join(home, dotComposerDir, homeConfigFile), `{}`)
	looks := 0
	countingLstat(t, func(string) { looks++ })
	state := &homeState{dirs: []composerHome{{rel: dotComposerDir, exists: true}}}
	_, found := state.composerHomeOf(home, strings.ToUpper(dotComposerDir), func() bool { return looks == 0 })
	if found || looks != 1 {
		t.Errorf("found = %v after %d looks", found, looks)
	}
}

// TestAProjectAuthLookStopsAfterTheComposerJSONLook: a stop after a project's composer.json look
// leaves its auth.json not ruled out without looking at it, so the lock file's rows are incomplete
// beside php_project_auth_unread.
func TestAProjectAuthLookStopsAfterTheComposerJSONLook(t *testing.T) {
	withSystemXDG(t, false)
	home := filepath.Join(t.TempDir(), "alice")
	testutil.WriteFile(t, filepath.Join(home, "a", manifestFile), `{}`)
	stopped, authLooked := false, false
	countingLstat(t, func(rel string) {
		switch rel {
		case filepath.Join("a", manifestFile):
			stopped = true
		case filepath.Join("a", authFile):
			authLooked = true
		}
	})
	lock := parseLock([]byte(lockWith(monologEntry)))
	lock.Present = true
	manifest := parseResult{Present: true, Settings: readSettings([]byte(`{}`), true)}
	rows := projectRows(&homeStates{}, func(string) bool { return false }, false)(projectscan.ProjectScope{Home: home,
		Owner: ownerID(), Project: devclients.Project{Rel: "a", Abs: filepath.Join(home, "a")},
		Continue: func() bool { return !stopped }}, []parseResult{manifest, lock, {}})
	if authLooked || !hasWarningRow(rows, authFile, warnProjectAuthUnread) {
		t.Errorf("auth.json looked at: %v, rows %+v", authLooked, rows)
	}
}

// TestTheRootAutoloadLeavesTheLockUnchecked: an autoload of the project's own composer.json Composer
// may stop on when it registers a plugin leaves the lock file's rows incomplete beside
// php_lockfile_install_record_unchecked, when the project's or the global install record lists a
// plugin that is not refused, and in a Composer home, and not otherwise.
func TestTheRootAutoloadLeavesTheLockUnchecked(t *testing.T) {
	withAutoload := func(allow, autoload string) string {
		return `{"config":{"allow-plugins":` + allow + `},"autoload":` + autoload + `}`
	}
	const starred, plain = `{"classmap":["missing*/"]}`, `{"classmap":["src/"]}`
	for _, test := range []struct {
		name                string
		manifest            string
		record, global      string
		home, wantUnchecked bool
	}{
		{"plugin", withAutoload("true", starred), installersEntry, "", false, true},
		{"plugin, plain autoload", withAutoload("true", plain), installersEntry, "", false, false},
		{"refused plugin", withAutoload("false", starred), installersEntry, "", false, false},
		{"library", withAutoload("true", starred), monologEntry, "", false, false},
		{"no install record", withAutoload("true", starred), "", "", false, false},
		{"global plugin", withAutoload("true", starred), "", allowInstallers, false, true},
		{"global plugin, plain autoload", withAutoload("true", plain), "", allowInstallers, false, false},
		// The global install's own root package is not registered in another project.
		{"global root autoload", withAutoload("true", plain), "", withAutoload("true", starred), false, false},
		{"Composer home", withAutoload("true", starred), installersEntry, "", true, true},
		{"Composer home, plain autoload", withAutoload("true", plain), installersEntry, "", true, false},
	} {
		home := filepath.Join(t.TempDir(), "alice")
		composerHome := filepath.Join(home, composerHomeRel())
		project := filepath.Join(home, "app")
		if test.home {
			project = composerHome
		}
		testutil.WriteFile(t, filepath.Join(project, manifestFile), test.manifest)
		testutil.WriteFile(t, filepath.Join(project, lockFile), lockWith(monologEntry))
		if test.record != "" {
			testutil.WriteFile(t, filepath.Join(project, filepath.FromSlash(installedDefaultFile)),
				installedWith(nil, test.record))
		}
		if test.global != "" {
			testutil.WriteFile(t, filepath.Join(composerHome, manifestFile), test.global)
			testutil.WriteFile(t, filepath.Join(composerHome, filepath.FromSlash(installedDefaultFile)),
				installedWith(nil, installersEntry))
		}
		claudeList(t, home, project)
		rows := run(t, roster(map[string]string{"alice": home}), table.QueryContext{})
		var complete []string
		for _, r := range rows {
			if r["project_path"] == project && r["source_file"] == lockFile && r["package_name"] != "" {
				complete = append(complete, r["scan_complete"])
			}
		}
		want := []string{"1"}
		if test.wantUnchecked {
			want = []string{"0"}
		}
		if hasWarning(rows, lockFile, warnLockfileRecordUnchecked) != test.wantUnchecked ||
			!slices.Equal(complete, want) {
			t.Errorf("%s: scan_complete of the lock file's package rows %q, want %q, warnings %q",
				test.name, complete, want, warnings(rows))
		}
	}
}

// TestEveryColumnDeclaresHowOsqueryUsesIt: user and project_path, the constraints the scan narrows
// by, are indexed only, and every other column is optimized only (see PHPPackagesColumns), so a
// column added with neither option or with both fails here.
func TestEveryColumnDeclaresHowOsqueryUsesIt(t *testing.T) {
	narrowing := map[string]bool{"user": true, "project_path": true}
	found := 0
	for _, column := range PHPPackagesColumns() {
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
