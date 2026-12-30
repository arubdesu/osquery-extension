//go:build unix

package nix_packages

import (
	"context"
	"encoding/json"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/osquery/osquery-go/plugin/table"

	"github.com/macadmins/osquery-extension/pkg/devclients"
	"github.com/macadmins/osquery-extension/pkg/fsscan"
	"github.com/macadmins/osquery-extension/pkg/projectscan"
	"github.com/macadmins/osquery-extension/pkg/testutil"
	"github.com/macadmins/osquery-extension/pkg/utils"
)

// wantUID is the uid column the test account reports.
var wantUID, _ = testutil.Account()

// roster answers the users query with one login account per home, each the account running the
// test, because the files under its home belong to that account.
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

func run(t *testing.T, clienter utils.OsqueryClienter, qc table.QueryContext) []map[string]string {
	t.Helper()
	rows, err := generate(context.Background(), qc, clienter)
	if err != nil {
		t.Fatal(err)
	}
	return rows
}

func constrained(column string, values ...string) table.QueryContext {
	var constraints []table.Constraint
	for _, value := range values {
		constraints = append(constraints, table.Constraint{Operator: table.OperatorEquals, Expression: value})
	}
	return table.QueryContext{Constraints: map[string]table.ConstraintList{column: {Constraints: constraints}}}
}

// claudeList writes a ~/.claude.json recording the given project directories.
func claudeList(t testing.TB, home string, projects ...string) {
	t.Helper()
	var entries []string
	for _, project := range projects {
		entries = append(entries, strconv.Quote(project)+`:{}`)
	}
	testutil.WriteFile(t, filepath.Join(home, ".claude.json"), `{"projects":{`+strings.Join(entries, ",")+`}}`)
}

// symlink makes a symbolic link at link naming target.
func symlink(t *testing.T, target, link string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(link), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
}

// nixRoot points the table at a temporary store and state directory, and returns the root.
func nixRoot(t *testing.T) string {
	t.Helper()
	root := t.TempDir()
	oldStore, oldState, oldParent := storeDir, nixStateDir, nixParent
	storeDir, nixStateDir = filepath.Join(root, "nix", "store"), filepath.Join(root, "nix", "var", "nix")
	nixParent = root
	t.Cleanup(func() { storeDir, nixStateDir, nixParent = oldStore, oldState, oldParent })
	if err := os.MkdirAll(storeDir, 0o755); err != nil {
		t.Fatal(err)
	}
	return root
}

// generationIn makes profile in dir name generation number in the store, with the given
// manifest.json when it is not empty, and returns the store path.
func generationIn(t *testing.T, dir, profile string, number int64, storeName, manifest string) string {
	t.Helper()
	storePath := filepath.Join(storeDir, storeName)
	if err := os.MkdirAll(storePath, 0o755); err != nil {
		t.Fatal(err)
	}
	if manifest != "" {
		testutil.WriteFile(t, filepath.Join(storePath, manifestFile), manifest)
	}
	linkName := profile + "-" + strconv.FormatInt(number, 10) + "-link"
	symlink(t, storePath, filepath.Join(dir, linkName))
	symlink(t, linkName, filepath.Join(dir, profile))
	return storePath
}

// onPath links home's ~/.nix-profile to profile in dir, which puts it on the account's PATH, so
// its generation rows have default_profile.
func onPath(t *testing.T, home, dir, profile string) {
	t.Helper()
	symlink(t, filepath.Join(dir, profile), filepath.Join(home, userProfileLink))
}

// profileManifest is a version 3 manifest listing ripgrep from nixpkgs.
func profileManifest() string {
	return `{"version":3,"elements":{"ripgrep":{"active":true,"priority":5,"storePaths":[` +
		jsonText(filepath.Join(storeDir, "0c7rhnxzkq9rsy6ig4g0dkawp5kz8b2f-ripgrep-15.1.0")) + `],` +
		`"attrPath":"legacyPackages.aarch64-darwin.ripgrep","originalUrl":"flake:nixpkgs","url":"` +
		lockedRipgrep + `","outputs":null}}}`
}

// jsonText is value written as a JSON string, so a fixture stays valid JSON whatever characters
// the temporary directory's path has.
func jsonText(value string) string {
	encoded, _ := json.Marshal(value)
	return string(encoded)
}

func bySource(rows []map[string]string, source string) []map[string]string {
	var out []map[string]string
	for _, r := range rows {
		if r["source"] == source {
			out = append(out, r)
		}
	}
	return out
}

func warnings(rows []map[string]string) []string {
	var out []string
	for _, r := range rows {
		if r["warning"] != "" {
			out = append(out, r["warning"])
		}
	}
	return out
}

// TestListsLockfileInputsFromARecordedProject: a recorded project's flake.lock is listed under the
// account that recorded it.
func TestListsLockfileInputsFromARecordedProject(t *testing.T) {
	nixRoot(t)
	home := filepath.Join(t.TempDir(), "alice")
	project := filepath.Join(home, "src", "app")
	data, err := os.ReadFile(filepath.Join("testdata", "real", "flake-lock-7", "nixvim", "flake.lock"))
	if err != nil {
		t.Fatal(err)
	}
	testutil.WriteFile(t, filepath.Join(project, lockFile), string(data))
	claudeList(t, home, project)
	rows := bySource(run(t, roster(map[string]string{"alice": home}), table.QueryContext{}), sourceLockfile)
	if len(rows) != 3 {
		t.Fatalf("rows = %v", rows)
	}
	for column, want := range map[string]string{
		"name": "flake-parts", "input_type": "github", "source_host": "github.com",
		"repo": "hercules-ci/flake-parts", "rev": "ea2630b7470978622c7689a1ff75d2b389175399",
		"relationship": "direct", "is_flake": "1", "source_file": lockFile, "format_version": "7",
		"project_path": project, "user": "alice", "uid": wantUID, "scan_complete": "1", "warning": "",
		"store_path": "", "version": "", "generation": "",
	} {
		if got := rows[0][column]; got != want {
			t.Errorf("%s = %q, want %q", column, got, want)
		}
	}
}

// TestMalformedLockfileIsAWarning: a malformed flake.lock lists nothing and says so.
func TestMalformedLockfileIsAWarning(t *testing.T) {
	nixRoot(t)
	home := filepath.Join(t.TempDir(), "alice")
	project := filepath.Join(home, "app")
	testutil.WriteFile(t, filepath.Join(project, lockFile), `{"version":7,"nodes":{}}`)
	claudeList(t, home, project)
	rows := run(t, roster(map[string]string{"alice": home}), table.QueryContext{})
	got := warnings(rows)
	if len(bySource(rows, sourceLockfile)) != 0 || len(got) != 1 ||
		!strings.HasPrefix(got[0], "flake.lock: Nix refuses this flake.lock") {
		t.Errorf("warnings = %v", got)
	}
}

// TestListsHomeProfile: a profile in ~/.local/state/nix/profiles gives a generation row and a row
// for each store path its manifest lists, each naming the profile, and the profile ~/.nix-profile
// names is the default.
func TestListsHomeProfile(t *testing.T) {
	nixRoot(t)
	home := filepath.Join(t.TempDir(), "alice")
	dir := filepath.Join(home, homeProfilesRel)
	old := generationIn(t, dir, "old", 1, "1c7rhnxzkq9rsy6ig4g0dkawp5kz8b2f-profile", profileManifest())
	_ = old
	storePath := generationIn(t, dir, "profile", 7, "2c7rhnxzkq9rsy6ig4g0dkawp5kz8b2f-profile", profileManifest())
	symlink(t, filepath.Join(dir, "profile"), filepath.Join(home, userProfileLink))
	testutil.WriteFile(t, filepath.Join(dir, "profile.lock"), "")
	rows := run(t, roster(map[string]string{"alice": home}), table.QueryContext{})
	generations := bySource(rows, sourceGeneration)
	if len(generations) != 2 {
		t.Fatalf("generations = %v", generations)
	}
	current := generations[1]
	for column, want := range map[string]string{
		"name": "profile", "generation": "7", "store_path": storePath, "default_profile": "1",
		"project_path": dir, "user": "alice", "scan_complete": "1", "source_file": "",
	} {
		if got := current[column]; got != want {
			t.Errorf("generation %s = %q, want %q", column, got, want)
		}
	}
	if generations[0]["default_profile"] != "0" {
		t.Errorf("old default_profile = %q", generations[0]["default_profile"])
	}
	packages := bySource(rows, sourceProfile)
	if len(packages) != 2 {
		t.Fatalf("packages = %v", packages)
	}
	for column, want := range map[string]string{
		"name": "ripgrep", "version": "15.1.0", "element_name": "ripgrep", "active": "1",
		"priority": "5", "input_type": "github", "repo": "NixOS/nixpkgs", "rev": revA,
		"source_file": manifestFile, "format_version": "3", "project_path": dir, "scan_complete": "1",
	} {
		if got := packages[0][column]; got != want {
			t.Errorf("package %s = %q, want %q", column, got, want)
		}
	}
	// Each package row names the profile it belongs to, as its generation row does.
	var profiles []string
	for _, r := range packages {
		profiles = append(profiles, r["profile"])
	}
	sort.Strings(profiles)
	if !slices.Equal(profiles, []string{"old", "profile"}) || current["profile"] != "profile" {
		t.Errorf("package profiles = %q, generation profile = %q", profiles, current["profile"])
	}
	if got := warnings(rows); len(got) != 0 {
		t.Errorf("warnings = %v", got)
	}
}

// TestAProfilesDirectoryIsNotAProject: a home's profiles directory a client records, or a
// project_path constraint names, gives its generation and profile rows alone, though it has a
// flake.lock at its root.
func TestAProfilesDirectoryIsNotAProject(t *testing.T) {
	nixRoot(t)
	home := filepath.Join(t.TempDir(), "alice")
	dir := filepath.Join(home, homeProfilesRel)
	generationIn(t, dir, "profile", 7, "2c7rhnxzkq9rsy6ig4g0dkawp5kz8b2f-profile", profileManifest())
	onPath(t, home, dir, "profile")
	testutil.WriteFile(t, filepath.Join(dir, lockFile), lockWith(`"nixpkgs":"nixpkgs"`,
		`"nixpkgs":`+githubNode("NixOS", "nixpkgs", "", "")))
	claudeList(t, home, dir)
	for name, constraint := range map[string]table.QueryContext{"recorded": {}, "named": constrained("project_path", dir)} {
		rows := run(t, roster(map[string]string{"alice": home}), constraint)
		if len(rows) != 2 || len(bySource(rows, sourceGeneration)) != 1 || len(bySource(rows, sourceProfile)) != 1 {
			t.Errorf("%s: rows = %v, want the generation and its one package alone", name, rows)
		}
	}
}

// TestALongProfilesDirectoryCanBeNamed: a project_path constraint that names a home's profiles
// directory whose path is longer than devclients.MaxProjectPathLen gives the rows an
// unconstrained query lists there.
func TestALongProfilesDirectoryCanBeNamed(t *testing.T) {
	nixRoot(t)
	// The home's own path is one the test can create, and the profiles directory's is past the
	// limit, so it is made relative to the home.
	home := t.TempDir()
	for want := devclients.MaxProjectPathLen - len(homeProfilesRel) + 1; len(home) < want; {
		home = filepath.Join(home, strings.Repeat("a", min(200, max(1, want-len(home)-1))))
	}
	dir := filepath.Join(home, homeProfilesRel)
	if err := os.MkdirAll(home, 0o755); err != nil {
		t.Fatal(err)
	}
	root, err := os.OpenRoot(home)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := root.Close(); err != nil {
			t.Error(err)
		}
	}()
	storePath := filepath.Join(storeDir, "2c7rhnxzkq9rsy6ig4g0dkawp5kz8b2f-profile")
	testutil.WriteFile(t, filepath.Join(storePath, manifestFile), profileManifest())
	if err := root.MkdirAll(homeProfilesRel, 0o755); err != nil {
		t.Fatal(err)
	}
	for link, target := range map[string]string{"profile-7-link": storePath, "profile": "profile-7-link"} {
		if err := root.Symlink(target, filepath.Join(homeProfilesRel, link)); err != nil {
			t.Fatal(err)
		}
	}
	for name, constraint := range map[string]table.QueryContext{"unconstrained": {}, "named": constrained("project_path", dir)} {
		rows := run(t, roster(map[string]string{"alice": home}), constraint)
		generations, packages := bySource(rows, sourceGeneration), bySource(rows, sourceProfile)
		if len(dir) <= devclients.MaxProjectPathLen || len(generations) != 1 || generations[0]["generation"] != "7" ||
			len(packages) != 1 || packages[0]["name"] != "ripgrep" || packages[0]["project_path"] != dir {
			t.Errorf("%s: a path of %d bytes gives rows %v, want generation 7 and ripgrep", name, len(dir), rows)
		}
	}
}

// TestProfileLinkFindings: a profile link not in the form Nix writes, a dangling generation link,
// a generation in another store, a nix-env profile and a profile with no manifest each give the
// row they should.
func TestProfileLinkFindings(t *testing.T) {
	root := nixRoot(t)
	home := filepath.Join(t.TempDir(), "alice")
	dir := filepath.Join(home, homeProfilesRel)
	symlink(t, "/elsewhere/profile", filepath.Join(dir, "absolute"))
	symlink(t, "dangling-1-link", filepath.Join(dir, "dangling"))
	symlink(t, filepath.Join(root, "other", "store", "0c7rhnxzkq9rsy6ig4g0dkawp5kz8b2f-x"), filepath.Join(dir, "elsewhere-1-link"))
	symlink(t, "elsewhere-1-link", filepath.Join(dir, "elsewhere"))
	envPath := generationIn(t, dir, "channels", 1, "3c7rhnxzkq9rsy6ig4g0dkawp5kz8b2f-user-environment", "")
	testutil.WriteFile(t, filepath.Join(envPath, manifestNixFile), "[ ]")
	generationIn(t, dir, "home-manager", 2, "4c7rhnxzkq9rsy6ig4g0dkawp5kz8b2f-home-manager-generation", "")
	generationIn(t, dir, "broken", 1, "5c7rhnxzkq9rsy6ig4g0dkawp5kz8b2f-profile", `{"version":9}`)
	rows := run(t, roster(map[string]string{"alice": home}), table.QueryContext{})
	gotNames := []string{}
	for _, r := range bySource(rows, sourceGeneration) {
		gotNames = append(gotNames, r["name"])
	}
	if strings.Join(gotNames, ",") != "broken,channels,home-manager" {
		t.Errorf("generations = %v", gotNames)
	}
	joined := strings.Join(warnings(rows), "\n")
	for _, want := range []string{
		"manifest.nix: this profile's generation has a manifest.nix",
		"manifest.json: this manifest.json declares a version outside 1 to 3",
		"such as a relative one, so they are not listed [count=1]",
		"naming a generation link that does not exist, so they are not listed [count=1]",
		"store other than /nix/store, which this table does not read, so they are not listed [count=1]",
	} {
		if !strings.Contains(joined, want) {
			t.Errorf("warnings lack %q:\n%s", want, joined)
		}
	}
}

// TestGenerationLinkWrittenAnotherWay: a generation link Nix does not write but the kernel can
// still resolve to a store path, such as one naming a path inside a store path, a relative,
// doubled-separator or trailing-separator target, or a link to another link, and a generation
// entry that is a directory, are counted as unmodeled, not as malformed or in another store, and
// not listed.
func TestGenerationLinkWrittenAnotherWay(t *testing.T) {
	const base = "2c7rhnxzkq9rsy6ig4g0dkawp5kz8b2f-profile"
	for name, target := range map[string]func(dir, storePath string) string{
		"inside a store path": func(_, storePath string) string {
			return filepath.Join(storePath, "1c7rhnxzkq9rsy6ig4g0dkawp5kz8b2f-inner")
		},
		"doubled separator":  func(_, _ string) string { return storeDir + "//" + base },
		"trailing separator": func(_, storePath string) string { return storePath + "/" },
		"relative": func(dir, storePath string) string {
			relative, err := filepath.Rel(dir, storePath)
			if err != nil {
				t.Fatal(err)
			}
			return relative
		},
		"link to a link": func(dir, storePath string) string {
			alias := filepath.Join(filepath.Dir(dir), "alias")
			symlink(t, storePath, alias)
			return alias
		},
		"directory": func(dir, _ string) string {
			if err := os.MkdirAll(filepath.Join(dir, "profile-1-link"), 0o755); err != nil {
				t.Fatal(err)
			}
			return ""
		},
	} {
		t.Run(name, func(t *testing.T) {
			nixRoot(t)
			home := filepath.Join(t.TempDir(), "alice")
			dir := filepath.Join(home, homeProfilesRel)
			storePath := filepath.Join(storeDir, base)
			testutil.WriteFile(t, filepath.Join(storePath, manifestFile), profileManifest())
			if err := os.MkdirAll(dir, 0o755); err != nil {
				t.Fatal(err)
			}
			if link := target(dir, storePath); link != "" {
				symlink(t, link, filepath.Join(dir, "profile-1-link"))
			}
			symlink(t, "profile-1-link", filepath.Join(dir, "profile"))
			rows := run(t, roster(map[string]string{"alice": home}), table.QueryContext{})
			if generations, packages := bySource(rows, sourceGeneration), bySource(rows, sourceProfile); len(generations)+len(packages) != 0 {
				t.Errorf("generation rows %v, package rows %v, want none", generations, packages)
			}
			joined := strings.Join(warnings(rows), "\n")
			if !strings.Contains(joined, "such as a relative one, so they are not listed [count=1]") ||
				strings.Contains(joined, "does not exist") || strings.Contains(joined, "store other than /nix/store") {
				t.Errorf("warnings:\n%s", joined)
			}
		})
	}
}

// TestManifestNameUnchecked: a version 2 element whose attrPath has a character the table has
// not established Nix accepts in the name it derives is listed incomplete, with one counted
// warning, and the manifest is not dropped.
func TestManifestNameUnchecked(t *testing.T) {
	nixRoot(t)
	home := filepath.Join(t.TempDir(), "alice")
	dir := filepath.Join(home, homeProfilesRel)
	manifest := `{"version":2,"elements":[{"active":true,"storePaths":[` +
		jsonText(filepath.Join(storeDir, "0c7rhnxzkq9rsy6ig4g0dkawp5kz8b2f-ripgrep-15.1.0")) + `],` +
		`"attrPath":"legacyPackages.x86_64-linux.rip?grep","originalUrl":"flake:nixpkgs","url":"` +
		lockedRipgrep + `","outputs":["out"]}]}`
	generationIn(t, dir, "profile", 1, "5c7rhnxzkq9rsy6ig4g0dkawp5kz8b2f-profile", manifest)
	rows := run(t, roster(map[string]string{"alice": home}), table.QueryContext{})
	packages := bySource(rows, sourceProfile)
	if len(packages) != 1 || packages[0]["name"] != "ripgrep" || packages[0]["scan_complete"] != "0" {
		t.Fatalf("package rows = %v", packages)
	}
	named := 0
	for _, warning := range warnings(rows) {
		if strings.Contains(warning, "has not established that Nix accepts") {
			named++
			if !strings.Contains(warning, "[count=1]") {
				t.Errorf("name warning = %s, want [count=1]", warning)
			}
		}
	}
	if named != 1 {
		t.Errorf("%d name warnings in %q, want 1", named, warnings(rows))
	}
}

// TestStoreProbeChecksBudget: a budget that runs out at the last check a full read makes stops
// the read before the store path of the profile on PATH is opened, so default_profile is left out
// rather than set to 1 on a stopped read. That check comes after the manifest is read, so the
// stopped read still has the manifest's package rows, which a stop at an earlier check would not.
func TestStoreProbeChecksBudget(t *testing.T) {
	nixRoot(t)
	home := filepath.Join(t.TempDir(), "alice")
	dir := filepath.Join(home, homeProfilesRel)
	generationIn(t, dir, "profile", 1, "5c7rhnxzkq9rsy6ig4g0dkawp5kz8b2f-profile", profileManifest())
	onPath(t, home, dir, "profile")
	read := func(allowed int) ([]row, bool, int) {
		calls := 0
		reader := profileReader{base: home, rel: homeProfilesRel, dir: dir, readManifests: true, home: home,
			proceed: func() bool { calls++; return calls <= allowed }}
		rows, stopped, _ := reader.read()
		return rows, stopped, calls
	}
	_, stopped, full := read(1 << 30)
	if stopped {
		t.Fatal("an unlimited read stopped")
	}
	rows, stopped, _ := read(full - 1)
	if !stopped {
		t.Errorf("a budget out at check %d did not stop the read", full)
	}
	packages := 0
	for _, r := range rows {
		if r.Entry.Source == sourceGeneration && r.Entry.DefaultProfile == "1" {
			t.Errorf("default_profile 1 on a stopped read: %+v", r)
		}
		if r.Entry.Source == sourceProfile {
			packages++
		}
	}
	if packages == 0 {
		t.Errorf("the stopped read has no package rows, so it stopped before the store probe: %+v", rows)
	}
}

// TestSystemProfiles: the system profiles are listed with no account, a per-user directory is
// attributed to the rostered account of its name, and one for an account not in the roster is
// counted.
func TestSystemProfiles(t *testing.T) {
	nixRoot(t)
	home := filepath.Join(t.TempDir(), "alice")
	if err := os.MkdirAll(home, 0o755); err != nil {
		t.Fatal(err)
	}
	profiles := filepath.Join(nixStateDir, systemProfilesRel)
	systemPath := generationIn(t, profiles, "system", 42, "4y1x0nvzh0wd3vl5kq2bf7wxa1pnm6qs-darwin-system-26.11.4748a9b", "")
	symlink(t, filepath.Join(profiles, "per-user", "root", "profile"), filepath.Join(profiles, "default"))
	perUser := filepath.Join(profiles, "per-user", "alice")
	generationIn(t, perUser, "profile", 3, "6c7rhnxzkq9rsy6ig4g0dkawp5kz8b2f-profile", profileManifest())
	symlink(t, filepath.Join(perUser, "profile"), filepath.Join(home, userProfileLink))
	generationIn(t, filepath.Join(profiles, "per-user", "bob"), "profile", 1, "7c7rhnxzkq9rsy6ig4g0dkawp5kz8b2f-profile", "")
	rows := run(t, roster(map[string]string{"alice": home}), table.QueryContext{})
	var system, aliceGeneration map[string]string
	for _, r := range bySource(rows, sourceGeneration) {
		switch r["name"] {
		case "system":
			system = r
		case "profile":
			aliceGeneration = r
		}
	}
	if system == nil || system["store_path"] != systemPath || system["version"] != "26.11.4748a9b" ||
		system["generation"] != "42" || system["user"] != "" || system["project_path"] != profiles ||
		system["scan_complete"] != "1" {
		t.Errorf("system = %v", system)
	}
	if aliceGeneration == nil || aliceGeneration["user"] != "alice" || aliceGeneration["uid"] != wantUID ||
		aliceGeneration["project_path"] != perUser || aliceGeneration["default_profile"] != "1" {
		t.Errorf("alice's per-user generation = %v", aliceGeneration)
	}
	if packages := bySource(rows, sourceProfile); len(packages) != 1 || packages[0]["user"] != "alice" {
		t.Errorf("packages = %v", packages)
	}
	joined := strings.Join(warnings(rows), "\n")
	if !strings.Contains(joined, "per-user Nix profiles are not listed because the directory's name is not an account in the roster") ||
		!strings.Contains(joined, "such as a relative one, so they are not listed [count=1]") {
		t.Errorf("warnings = %s", joined)
	}
	// A user constraint reads only that account's per-user directory.
	filtered := run(t, roster(map[string]string{"alice": home}), constrained("user", "alice"))
	for _, r := range filtered {
		if r["user"] != "alice" {
			t.Errorf("a row of another account under user = alice: %v", r)
		}
	}
	// A project_path constraint naming the system directory is answered by the system pass alone.
	named := run(t, roster(map[string]string{"alice": home}), constrained("project_path", profiles))
	if generations := bySource(named, sourceGeneration); len(generations) != 1 || generations[0]["name"] != "system" {
		t.Errorf("named = %v", named)
	}
	for _, r := range named {
		if strings.Contains(r["warning"], "not inside the home") {
			t.Errorf("the system directory was reported as outside every home: %v", r)
		}
	}
}

// TestPerUserProfileOwnedByAnotherAccount: a per-user profile whose link another account owns is
// counted and not listed.
func TestPerUserProfileOwnedByAnotherAccount(t *testing.T) {
	nixRoot(t)
	home := filepath.Join(t.TempDir(), "alice")
	perUser := filepath.Join(nixStateDir, systemProfilesRel, "per-user", "alice")
	generationIn(t, perUser, "profile", 1, "6c7rhnxzkq9rsy6ig4g0dkawp5kz8b2f-profile", profileManifest())
	uid, uuid := testutil.Account()
	other := map[string]string{"uid": uid + "1", "uuid": uuid, "username": "alice", "directory": home,
		"shell": "/bin/zsh"}
	if err := os.MkdirAll(home, 0o755); err != nil {
		t.Fatal(err)
	}
	clienter := &utils.MockOsqueryClienter{Data: map[string][]map[string]string{fsscan.UsersQuery: {other}}}
	rows := run(t, clienter, table.QueryContext{})
	if len(bySource(rows, sourceGeneration)) != 0 || len(bySource(rows, sourceProfile)) != 0 {
		t.Errorf("rows = %v", rows)
	}
	if !strings.Contains(strings.Join(warnings(rows), "\n"), "per-user Nix profiles are not listed") {
		t.Errorf("warnings = %v", warnings(rows))
	}
}

// TestPerUserNameWithUnderscore: a per-user directory of a rostered account whose name starts with
// `_` is attributed to that account, not counted as unattributed.
func TestPerUserNameWithUnderscore(t *testing.T) {
	nixRoot(t)
	home := filepath.Join(t.TempDir(), "_alice")
	if err := os.MkdirAll(home, 0o755); err != nil {
		t.Fatal(err)
	}
	perUser := filepath.Join(nixStateDir, systemProfilesRel, "per-user", "_alice")
	generationIn(t, perUser, "profile", 1, "6c7rhnxzkq9rsy6ig4g0dkawp5kz8b2f-profile", profileManifest())
	rows := run(t, roster(map[string]string{"_alice": home}), table.QueryContext{})
	generations := bySource(rows, sourceGeneration)
	if len(generations) != 1 || generations[0]["user"] != "_alice" || generations[0]["project_path"] != perUser {
		t.Errorf("generation rows = %v", generations)
	}
	if packages := bySource(rows, sourceProfile); len(packages) != 1 || packages[0]["user"] != "_alice" {
		t.Errorf("package rows = %v", packages)
	}
	if joined := strings.Join(warnings(rows), "\n"); strings.Contains(joined, "not listed because the directory's name") {
		t.Errorf("warnings = %s", joined)
	}
	if got := publishedSystemPath(perUser); got != perUser {
		t.Errorf("publishedSystemPath(%q) = %q", perUser, got)
	}
}

// TestPerUserNameTheRosterRepeats: a per-user directory whose name the roster lists twice, with
// two homes whose user profile links name different profiles or with two uids, is counted as
// unattributed with no uid, not listed under the last of them.
func TestPerUserNameTheRosterRepeats(t *testing.T) {
	uid, uuid := testutil.Account()
	for name, otherUID := range map[string]string{"two homes": uid, "two uids": uid + "1"} {
		t.Run(name, func(t *testing.T) {
			nixRoot(t)
			first, second := filepath.Join(t.TempDir(), "alice1"), filepath.Join(t.TempDir(), "alice2")
			perUser := filepath.Join(nixStateDir, systemProfilesRel, "per-user", "alice")
			generationIn(t, perUser, "profile", 1, "6c7rhnxzkq9rsy6ig4g0dkawp5kz8b2f-profile", profileManifest())
			generationIn(t, perUser, "work", 1, "7c7rhnxzkq9rsy6ig4g0dkawp5kz8b2f-profile", profileManifest())
			for home, profile := range map[string]string{first: "profile", second: "work"} {
				if err := os.MkdirAll(home, 0o755); err != nil {
					t.Fatal(err)
				}
				symlink(t, filepath.Join(perUser, profile), filepath.Join(home, userProfileLink))
			}
			clienter := &utils.MockOsqueryClienter{Data: map[string][]map[string]string{fsscan.UsersQuery: {
				{"uid": uid, "uuid": uuid, "username": "alice", "directory": first, "shell": "/bin/zsh"},
				{"uid": otherUID, "uuid": uuid, "username": "alice", "directory": second, "shell": "/bin/zsh"},
			}}}
			for _, qc := range []table.QueryContext{{}, constrained("user", "alice")} {
				rows := run(t, clienter, qc)
				if generations, packages := bySource(rows, sourceGeneration), bySource(rows, sourceProfile); len(generations)+len(packages) != 0 {
					t.Errorf("generation rows %v, package rows %v, want none", generations, packages)
				}
				var unattributed []map[string]string
				for _, r := range rows {
					if strings.Contains(r["warning"], "not listed because the directory's name") {
						unattributed = append(unattributed, r)
					}
				}
				if len(unattributed) != 1 || unattributed[0]["uid"] != "" || unattributed[0]["scan_complete"] != "0" ||
					!strings.HasSuffix(unattributed[0]["warning"], "[count=1]") {
					t.Errorf("unattributed rows = %v, want one with count 1 and no uid", unattributed)
				}
			}
		})
	}
}

// TestRosterByName: a name the roster lists again with the same uid and home is attributed, and
// one it lists again with another uid, identity or home, among the accounts it skips too, is not.
func TestRosterByName(t *testing.T) {
	alice := fsscan.UserHome{Name: "alice", ID: "501", UID: "501", Path: "/Users/alice"}
	for name, test := range map[string]struct {
		homes     fsscan.UserHomes
		ambiguous bool
	}{
		"once":         {fsscan.UserHomes{Homes: []fsscan.UserHome{alice}}, false},
		"same twice":   {fsscan.UserHomes{Homes: []fsscan.UserHome{alice, alice}}, false},
		"another home": {fsscan.UserHomes{Homes: []fsscan.UserHome{alice, {Name: "alice", ID: "501", UID: "501", Path: "/Users/a"}}}, true},
		"skipped uid": {fsscan.UserHomes{Homes: []fsscan.UserHome{alice},
			Skipped: []fsscan.Omission{{Name: "alice", ID: "502", UID: "502", Path: "/Users/alice"}}}, true},
		"non-login home": {fsscan.UserHomes{Homes: []fsscan.UserHome{alice},
			NonLogin: []fsscan.Omission{{Name: "alice", ID: "501", UID: "501", Path: "/var/empty"}}}, true},
		"non-login same": {fsscan.UserHomes{Homes: []fsscan.UserHome{alice},
			NonLogin: []fsscan.Omission{{Name: "alice", ID: "501", UID: "501", Path: "/Users/alice"}}}, false},
		"skipped other": {fsscan.UserHomes{Homes: []fsscan.UserHome{alice},
			Skipped: []fsscan.Omission{{Name: "bob", ID: "502", UID: "502"}}}, false},
	} {
		accounts, ambiguous := rosterByName(test.homes)
		if _, rostered := accounts["alice"]; !rostered || ambiguous["alice"] != test.ambiguous || ambiguous["bob"] {
			t.Errorf("%s: accounts %v ambiguous %v, want alice rostered and ambiguous %v", name, accounts,
				ambiguous, test.ambiguous)
		}
	}
}

// TestPublishedSystemPath: only the system profiles directories are reported for a row with no
// home.
func TestPublishedSystemPath(t *testing.T) {
	nixRoot(t)
	profiles := filepath.Join(nixStateDir, systemProfilesRel)
	for path, want := range map[string]string{
		profiles: profiles,
		filepath.Join(profiles, "per-user", "alice"):  filepath.Join(profiles, "per-user", "alice"),
		filepath.Join(profiles, "system-profiles"):    filepath.Join(profiles, "system-profiles"),
		filepath.Join(profiles, "per-user", "a", "b"): "",
		"/etc": "",
	} {
		if got := publishedSystemPath(path); got != want {
			t.Errorf("publishedSystemPath(%q) = %q, want %q", path, got, want)
		}
	}
}

// TestFitSystemRows: listed system rows past the room are not kept, the directory they stop in is
// marked incomplete, and the limit is reported.
func TestFitSystemRows(t *testing.T) {
	listed := func(dir string) row {
		return row{ProjectPath: dir, ScanComplete: true, Entry: nixEntry{Name: "system",
			Source: sourceGeneration, Generation: "1"}}
	}
	kept := fitSystemRows([]row{listed("/a"), listed("/b"), listed("/b")}, projectscan.Limits{Rows: 2, Bytes: 1 << 20})
	if len(kept) != 3 || !kept[0].ScanComplete || kept[1].ScanComplete || kept[2].Warning.Code != warnSystemRowLimit {
		t.Errorf("kept = %+v", kept)
	}
}

// TestCatalogueCoversEveryCode: every code this table reports has a sentence.
func TestCatalogueCoversEveryCode(t *testing.T) {
	for _, code := range []warnCode{warnLockMalformed, warnLockUnsupported, warnLockVersionUnmodeled,
		warnLockUnmodeled, warnValuesUnchecked, warnEntriesDropped, warnValuesDropped,
		warnEntriesTruncated, warnProfileDirUnreadable, warnProfileLinkMalformed,
		warnProfileLinkUnmodeled, warnStoreDirUnmodeled, warnProfilesTruncated,
		warnProfilesUnattributed, warnManifestMalformed, warnManifestUnsupported,
		warnManifestVersionUnmodeled, warnManifestUnmodeled, warnManifestSourceUnchecked, warnManifestNameUnchecked,
		warnManifestNixUnmodeled, warnSystemBudget, warnSystemCancelled, warnSystemRowLimit,
		warnSystemOutputSize} {
		if warnSentences[code] == "" {
			t.Errorf("no sentence for %s", code)
		}
	}
}

// TestExampleOutput shows the rows the draft's example query returns, with the temporary paths
// replaced by placeholders. Run with -v to see them.
func TestExampleOutput(t *testing.T) {
	root := nixRoot(t)
	home := filepath.Join(t.TempDir(), "alice")
	project := filepath.Join(home, "src", "app")
	testutil.WriteFile(t, filepath.Join(project, lockFile), lockWith(`"nixpkgs":"nixpkgs"`,
		`"nixpkgs":`+githubNode("NixOS", "nixpkgs", "", `,"ref":"nixos-26.11"`)))
	claudeList(t, home, project)
	dir := filepath.Join(home, homeProfilesRel)
	generationIn(t, dir, "profile", 7, "2c7rhnxzkq9rsy6ig4g0dkawp5kz8b2f-profile", profileManifest())
	generationIn(t, filepath.Join(nixStateDir, systemProfilesRel), "system", 42,
		"4y1x0nvzh0wd3vl5kq2bf7wxa1pnm6qs-darwin-system-26.11.4748a9b", "")
	rows := run(t, roster(map[string]string{"alice": home}), table.QueryContext{})
	columns := []string{"name", "version", "source", "input_type", "source_host", "repo", "rev",
		"store_path", "generation", "project_path", "scan_complete"}
	replacer := strings.NewReplacer(home, "/Users/alice", root, "")
	var lines []string
	for _, r := range rows {
		if r["name"] != "nixpkgs" && r["name"] != "ripgrep" && r["name"] != "system" {
			continue
		}
		selected := map[string]string{}
		for _, column := range columns {
			selected[column] = replacer.Replace(r[column])
		}
		encoded, err := json.Marshal(selected)
		if err != nil {
			t.Fatal(err)
		}
		lines = append(lines, string(encoded))
	}
	if len(lines) != 3 {
		t.Fatalf("lines = %v", lines)
	}
	t.Logf("\n%s", strings.Join(lines, ",\n"))
}

// TestNixEnvManifestLink: a nix-env generation's manifest.nix, which buildenv writes as a symbolic
// link to the manifest's store path, gives a nix_manifest_nix_unmodeled row, and the link is not
// followed.
func TestNixEnvManifestLink(t *testing.T) {
	nixRoot(t)
	home := filepath.Join(t.TempDir(), "alice")
	dir := filepath.Join(home, homeProfilesRel)
	envPath := generationIn(t, dir, "profile", 1, "3c7rhnxzkq9rsy6ig4g0dkawp5kz8b2f-user-environment", "")
	onPath(t, home, dir, "profile")
	manifestNix := filepath.Join(storeDir, "4c7rhnxzkq9rsy6ig4g0dkawp5kz8b2f-env-manifest.nix")
	testutil.WriteFile(t, manifestNix, "[ ]")
	symlink(t, manifestNix, filepath.Join(envPath, manifestNixFile))
	rows := run(t, roster(map[string]string{"alice": home}), table.QueryContext{})
	got := warnings(rows)
	if len(bySource(rows, sourceGeneration)) != 1 || len(got) != 1 ||
		!strings.HasPrefix(got[0], "manifest.nix: this profile's generation has a manifest.nix") {
		t.Errorf("warnings = %v", got)
	}
}

// TestNixEnvManifestLinkDangling: a manifest.nix link naming a store path that is absent, such as
// one garbage collected, is no manifest.nix to std::filesystem::exists, so the generation has a
// generation row only. A dangling link naming a path outside the store is still reported.
func TestNixEnvManifestLinkDangling(t *testing.T) {
	nixRoot(t)
	home := filepath.Join(t.TempDir(), "alice")
	dir := filepath.Join(home, homeProfilesRel)
	envPath := generationIn(t, dir, "profile", 1, "3c7rhnxzkq9rsy6ig4g0dkawp5kz8b2f-user-environment", "")
	onPath(t, home, dir, "profile")
	symlink(t, filepath.Join(storeDir, "4c7rhnxzkq9rsy6ig4g0dkawp5kz8b2f-env-manifest.nix"),
		filepath.Join(envPath, manifestNixFile))
	rows := run(t, roster(map[string]string{"alice": home}), table.QueryContext{})
	if got := warnings(rows); len(bySource(rows, sourceGeneration)) != 1 || len(got) != 0 {
		t.Errorf("store path absent: warnings = %v", got)
	}
	otherPath := generationIn(t, dir, "other", 1, "5c7rhnxzkq9rsy6ig4g0dkawp5kz8b2f-user-environment", "")
	symlink(t, "/no/such/manifest.nix", filepath.Join(otherPath, manifestNixFile))
	rows = run(t, roster(map[string]string{"alice": home}), table.QueryContext{})
	if got := warnings(rows); len(got) != 1 ||
		!strings.HasPrefix(got[0], "manifest.nix: this profile's generation has a manifest.nix") {
		t.Errorf("outside the store: warnings = %v", got)
	}
}

// TestNixEnvManifestLinkDanglingForms: a manifest.nix link whose target, resolved against the
// generation's store path and cleaned, names an absent path in the store is no manifest.nix, in
// any spelling. A target with `..` after a named component, which the kernel resolves through that
// component, one with a trailing `/` or `/.`, which requires a directory, and one naming a path
// that exists, are reported.
func TestNixEnvManifestLinkDanglingForms(t *testing.T) {
	nixRoot(t)
	home := filepath.Join(t.TempDir(), "alice")
	dir := filepath.Join(home, homeProfilesRel)
	envPath := generationIn(t, dir, "profile", 1, "3c7rhnxzkq9rsy6ig4g0dkawp5kz8b2f-user-environment", "")
	onPath(t, home, dir, "profile")
	absent := "4c7rhnxzkq9rsy6ig4g0dkawp5kz8b2f-env-manifest.nix"
	present := "6c7rhnxzkq9rsy6ig4g0dkawp5kz8b2f-env-manifest.nix"
	testutil.WriteFile(t, filepath.Join(storeDir, present), "[ ]")
	clienter := roster(map[string]string{"alice": home})
	for target, reported := range map[string]bool{
		absent:                             false,
		"../" + absent:                     false,
		storeDir + "/./" + absent:          false,
		storeDir + "//" + absent:           false,
		"../" + present:                    true,
		"missing/../../" + absent:          true,
		storeDir + "/missing/../" + absent: true,
		"../" + present + "/":              true,
		"../" + present + "/.":             true,
	} {
		link := filepath.Join(envPath, manifestNixFile)
		symlink(t, target, link)
		rows := run(t, clienter, table.QueryContext{})
		got := warnings(rows)
		if len(bySource(rows, sourceGeneration)) != 1 || (len(got) == 1) != reported || len(got) > 1 {
			t.Errorf("%s: warnings = %v", target, got)
		}
		if err := os.Remove(link); err != nil {
			t.Fatal(err)
		}
	}
}

// TestUnreadableManifestNix: a manifest.nix that cannot be opened is still present, so the
// generation gets the nix_manifest_nix_unmodeled row rather than reading as one with no manifest.
func TestUnreadableManifestNix(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root opens a file with no permissions")
	}
	nixRoot(t)
	home := filepath.Join(t.TempDir(), "alice")
	dir := filepath.Join(home, homeProfilesRel)
	envPath := generationIn(t, dir, "profile", 1, "3c7rhnxzkq9rsy6ig4g0dkawp5kz8b2f-user-environment", "")
	onPath(t, home, dir, "profile")
	manifestNix := filepath.Join(envPath, manifestNixFile)
	testutil.WriteFile(t, manifestNix, "[ ]")
	if err := os.Chmod(manifestNix, 0); err != nil {
		t.Fatal(err)
	}
	rows := run(t, roster(map[string]string{"alice": home}), table.QueryContext{})
	got := warnings(rows)
	if len(bySource(rows, sourceGeneration)) != 1 || len(got) != 1 ||
		!strings.HasPrefix(got[0], "manifest.nix: this profile's generation has a manifest.nix") {
		t.Errorf("warnings = %v", got)
	}
}

// TestGenerationNumberForms: a profile link naming a generation number with a leading zero or a
// leading `+`, which string2Int<uint64_t> reads and makeName never writes, or one past 64
// unsigned bits, which it refuses, is counted as unmodeled rather than listed with an empty
// generation, and each is counted once: a generation link with a long number or a `+` is not
// read as a profile.
func TestGenerationNumberForms(t *testing.T) {
	nixRoot(t)
	home := filepath.Join(t.TempDir(), "alice")
	dir := filepath.Join(home, homeProfilesRel)
	for profile, number := range map[string]string{"zero": "01", "long": "18446744073709551616", "plus": "+1"} {
		storePath := filepath.Join(storeDir, "2c7rhnxzkq9rsy6ig4g0dkawp5kz8b2f-"+profile)
		if err := os.MkdirAll(storePath, 0o755); err != nil {
			t.Fatal(err)
		}
		symlink(t, storePath, filepath.Join(dir, profile+"-"+number+"-link"))
		symlink(t, profile+"-"+number+"-link", filepath.Join(dir, profile))
	}
	rows := run(t, roster(map[string]string{"alice": home}), table.QueryContext{})
	got := warnings(rows)
	if len(bySource(rows, sourceGeneration)) != 0 || len(got) != 1 ||
		!strings.HasSuffix(got[0], "so they are not listed [count=3]") ||
		!strings.Contains(got[0], "does not name a generation link beside it") {
		t.Errorf("generations %v, warnings %v", bySource(rows, sourceGeneration), got)
	}
}

// TestGenerationNumberPastInt64: a generation number Nix writes as a uint64 is listed, and one
// past the largest int64, which the BIGINT generation column cannot hold, is left out of the row,
// counted in values_dropped, and the row is incomplete.
func TestGenerationNumberPastInt64(t *testing.T) {
	nixRoot(t)
	home := filepath.Join(t.TempDir(), "alice")
	dir := filepath.Join(home, homeProfilesRel)
	generationIn(t, dir, "big", 9223372036854775807, "2c7rhnxzkq9rsy6ig4g0dkawp5kz8b2f-big", "")
	storePath := filepath.Join(storeDir, "3c7rhnxzkq9rsy6ig4g0dkawp5kz8b2f-over")
	if err := os.MkdirAll(storePath, 0o755); err != nil {
		t.Fatal(err)
	}
	symlink(t, storePath, filepath.Join(dir, "over-18446744073709551615-link"))
	symlink(t, "over-18446744073709551615-link", filepath.Join(dir, "over"))
	onPath(t, home, dir, "big")
	rows := run(t, roster(map[string]string{"alice": home}), table.QueryContext{})
	got := map[string]string{}
	for _, r := range bySource(rows, sourceGeneration) {
		got[r["name"]] = r["generation"] + "|" + r["scan_complete"]
	}
	want := map[string]string{"big": "9223372036854775807|1", "over": "|0"}
	if len(got) != len(want) || got["big"] != want["big"] || got["over"] != want["over"] {
		t.Errorf("generations %v, want %v", got, want)
	}
	if joined := strings.Join(warnings(rows), "\n"); !strings.Contains(joined, "[count=1]") ||
		!strings.Contains(joined, "priority, generation or default_profile") {
		t.Errorf("warnings %s, want one value dropped, naming generation", joined)
	}
}

// TestGenerationStorePathWithCredential: a generation whose store path name contains a credential
// format is counted in entries_dropped, not listed complete with an empty store_path.
func TestGenerationStorePathWithCredential(t *testing.T) {
	nixRoot(t)
	home := filepath.Join(t.TempDir(), "alice")
	dir := filepath.Join(home, homeProfilesRel)
	generationIn(t, dir, "secret", 1, "0c7rhnxzkq9rsy6ig4g0dkawp5kz8b2f-ghp_"+strings.Repeat("A", 36), "")
	rows := run(t, roster(map[string]string{"alice": home}), table.QueryContext{})
	got := warnings(rows)
	if len(bySource(rows, sourceGeneration)) != 0 || len(got) != 1 || !strings.Contains(got[0], "[count=1]") {
		t.Errorf("generations %v, warnings %v", bySource(rows, sourceGeneration), got)
	}
}

// TestProfilesTruncatedLimit: a directory with more entries than maxProfileEntries reports that
// limit, not maxProfiles.
func TestProfilesTruncatedLimit(t *testing.T) {
	nixRoot(t)
	home := filepath.Join(t.TempDir(), "alice")
	dir := filepath.Join(home, homeProfilesRel)
	generationIn(t, dir, "profile", 1, "2c7rhnxzkq9rsy6ig4g0dkawp5kz8b2f-profile", "")
	for number := 2; number <= maxProfileEntries+1; number++ {
		symlink(t, filepath.Join(storeDir, "2c7rhnxzkq9rsy6ig4g0dkawp5kz8b2f-profile"),
			filepath.Join(dir, "profile-"+strconv.Itoa(number)+"-link"))
	}
	got := strings.Join(warnings(run(t, roster(map[string]string{"alice": home}), table.QueryContext{})), "\n")
	if !strings.Contains(got, "[limit=4096]") || strings.Contains(got, "[limit=64]") {
		t.Errorf("warnings = %s", got)
	}
}

// countingClienter counts the osquery clients a query opens.
type countingClienter struct {
	inner utils.OsqueryClienter
	opens int
}

func (counting *countingClienter) NewOsqueryClient() (utils.OsqueryClient, error) {
	counting.opens++
	return counting.inner.NewOsqueryClient()
}

// TestSystemPathConstraintSplit: a project_path inside a system profiles directory is reported as
// the account scan reports a path outside every home, one written another way as a path not
// written as project_path reports it, and one naming only the system profiles directory reads no
// account and no per-user directory.
func TestSystemPathConstraintSplit(t *testing.T) {
	nixRoot(t)
	home := filepath.Join(t.TempDir(), "alice")
	if err := os.MkdirAll(home, 0o755); err != nil {
		t.Fatal(err)
	}
	profiles := filepath.Join(nixStateDir, systemProfilesRel)
	generationIn(t, profiles, "system", 42, "4y1x0nvzh0wd3vl5kq2bf7wxa1pnm6qs-darwin-system-26.11.4748a9b", "")
	generationIn(t, filepath.Join(profiles, "per-user", "alice"), "profile", 3, "6c7rhnxzkq9rsy6ig4g0dkawp5kz8b2f-profile", "")
	for path, want := range map[string]string{
		filepath.Join(profiles, "default"): "not inside the home of any account",
		profiles + "/":                     "not written as project_path publishes it",
	} {
		rows := run(t, roster(map[string]string{"alice": home}), constrained("project_path", path))
		if len(rows) == 0 || len(warnings(rows)) != len(rows) {
			t.Errorf("project_path %q: rows %v", path, rows)
		}
		for _, found := range warnings(rows) {
			if !strings.Contains(found, want) {
				t.Errorf("project_path %q: warning %q, want %q", path, found, want)
			}
		}
	}
	counting := &countingClienter{inner: roster(map[string]string{"alice": home})}
	rows := run(t, counting, constrained("project_path", profiles))
	if generations := bySource(rows, sourceGeneration); len(generations) != 1 || counting.opens != 0 {
		t.Errorf("%d osquery clients opened, rows %v", counting.opens, rows)
	}
}

// TestSystemDiagnosticsKeepTheQueryScope: a per-user profile refused for its link's owner is
// reported under the account and its directory, and an accountless system finding is given the
// requested user, so a user or project_path constraint does not filter out the explanation.
func TestSystemDiagnosticsKeepTheQueryScope(t *testing.T) {
	nixRoot(t)
	home := filepath.Join(t.TempDir(), "alice")
	if err := os.MkdirAll(home, 0o755); err != nil {
		t.Fatal(err)
	}
	perUser := filepath.Join(nixStateDir, systemProfilesRel, "per-user", "alice")
	generationIn(t, perUser, "profile", 1, "6c7rhnxzkq9rsy6ig4g0dkawp5kz8b2f-profile", "")
	generationIn(t, filepath.Join(nixStateDir, systemProfilesRel, "per-user", "bob"), "profile", 1,
		"7c7rhnxzkq9rsy6ig4g0dkawp5kz8b2f-profile", "")
	uid, uuid := testutil.Account()
	other := map[string]string{"uid": uid + "1", "uuid": uuid, "username": "alice", "directory": home,
		"shell": "/bin/zsh"}
	clienter := &utils.MockOsqueryClienter{Data: map[string][]map[string]string{fsscan.UsersQuery: {other}}}
	has := func(rows []map[string]string, user, path, warning string) bool {
		for _, r := range rows {
			if r["user"] == user && r["project_path"] == path && strings.Contains(r["warning"], warning) {
				return true
			}
		}
		return false
	}
	const unattributed = "per-user Nix profiles are not listed"
	byUser := run(t, clienter, constrained("user", "alice"))
	if !has(byUser, "alice", perUser, unattributed) {
		t.Errorf("user = alice: %v", warnings(byUser))
	}
	byPath := run(t, clienter, constrained("project_path", perUser))
	if !has(byPath, "alice", perUser, unattributed) {
		t.Errorf("project_path = per-user/alice: %v", warnings(byPath))
	}
	bobDir := filepath.Join(nixStateDir, systemProfilesRel, "per-user", "bob")
	byBob := run(t, clienter, constrained("project_path", bobDir))
	if !has(byBob, "", bobDir, unattributed) {
		t.Errorf("project_path = per-user/bob: %v", warnings(byBob))
	}
}

// TestParentDiagnosticKeepsToItsChildren: a per-user directory that cannot be listed is reported
// under each requested directory inside it, and not under a requested system-profiles directory,
// which was read and is not what the warning describes.
func TestParentDiagnosticKeepsToItsChildren(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root lists a directory with no permissions")
	}
	nixRoot(t)
	home := filepath.Join(t.TempDir(), "alice")
	if err := os.MkdirAll(home, 0o755); err != nil {
		t.Fatal(err)
	}
	perUserDir := filepath.Join(nixStateDir, perUserRel)
	alice := filepath.Join(perUserDir, "alice")
	extra := filepath.Join(nixStateDir, systemExtraRel)
	generationIn(t, alice, "profile", 1, "6c7rhnxzkq9rsy6ig4g0dkawp5kz8b2f-profile", "")
	generationIn(t, extra, "work", 1, "7c7rhnxzkq9rsy6ig4g0dkawp5kz8b2f-profile", "")
	if err := os.Chmod(perUserDir, 0); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(perUserDir, 0o755) })
	rows := run(t, roster(map[string]string{"alice": home}), constrained("project_path", extra, alice))
	const unreadable = "Nix profiles directory could not be read"
	var paths []string
	for _, r := range rows {
		if strings.Contains(r["warning"], unreadable) {
			paths = append(paths, r["project_path"])
		}
	}
	if len(paths) != 1 || paths[0] != alice || len(bySource(rows, sourceGeneration)) != 1 {
		t.Errorf("unreadable warning under %v, rows %v", paths, rows)
	}
	// A query that names the per-user directory too gets the warning under both directories.
	paths = nil
	for _, r := range run(t, roster(map[string]string{"alice": home}), constrained("project_path", perUserDir, alice)) {
		if strings.Contains(r["warning"], unreadable) {
			paths = append(paths, r["project_path"])
		}
	}
	sort.Strings(paths)
	if !slices.Equal(paths, []string{perUserDir, alice}) {
		t.Errorf("unreadable warning with per-user named under %v", paths)
	}
}

// TestPerUserRosterFailure: a roster that cannot be read is reported, not counted as per-user
// directories whose name is not an account.
func TestPerUserRosterFailure(t *testing.T) {
	nixRoot(t)
	generationIn(t, filepath.Join(nixStateDir, systemProfilesRel, "per-user", "alice"), "profile", 1,
		"6c7rhnxzkq9rsy6ig4g0dkawp5kz8b2f-profile", "")
	rows := run(t, &utils.MockOsqueryClienter{Err: os.ErrPermission}, table.QueryContext{})
	joined := strings.Join(warnings(rows), "\n")
	if strings.Contains(joined, "per-user Nix profiles are not listed") {
		t.Errorf("a roster failure counted as unattributed: %s", joined)
	}
	perUserDir := filepath.Join(nixStateDir, perUserRel)
	found := false
	for _, r := range rows {
		found = found || (r["project_path"] == perUserDir && strings.Contains(r["warning"], "osquery could not be reached"))
	}
	if !found {
		t.Errorf("no roster failure for the per-user directory: %v", rows)
	}
}

// fullProfiles makes count profiles in dir, each with a manifest listing maxEntriesPerFile store
// paths.
func fullProfiles(t *testing.T, dir string, count int) {
	t.Helper()
	paths := make([]string, 0, maxEntriesPerFile)
	for index := range maxEntriesPerFile {
		hash := []byte("0c7rhnxzkq9rsy6ig4g0dkawp5kz8b2f")
		for position, digit := 0, index; position < 4; position, digit = position+1, digit/len(nix32Alphabet) {
			hash[position] = nix32Alphabet[digit%len(nix32Alphabet)]
		}
		paths = append(paths, jsonText(filepath.Join(storeDir, string(hash)+"-p-1")))
	}
	manifest := `{"version":3,"elements":{"p":{"active":true,"storePaths":[` + strings.Join(paths, ",") + `]}}}`
	for profile := range count {
		generationIn(t, dir, "p"+strconv.Itoa(profile), 1,
			"1c7rhnxzkq9rsy6ig4g0dkawp5kz8b2"+string(nix32Alphabet[profile])+"-profile", manifest)
	}
}

// TestHomeProfilesStopPastTheCaps: a home's profiles stop being read once their listed rows pass
// the row cap on their own, so the profiles after that are not read, and the rows read are
// incomplete. The shared scanner then cuts them to the cap.
func TestHomeProfilesStopPastTheCaps(t *testing.T) {
	nixRoot(t)
	home := filepath.Join(t.TempDir(), "alice")
	fullProfiles(t, filepath.Join(home, homeProfilesRel), maxRows/maxEntriesPerFile+3)
	rows := homeRows(projectscan.HomeScope{Home: home, Owner: strconv.Itoa(os.Getuid()),
		Wanted: func(string) bool { return true }, Continue: func() bool { return true }})
	listed := 0
	for _, r := range rows {
		if r.Entry.Listed() {
			listed++
			if r.ScanComplete {
				t.Fatalf("row %+v complete, want every row incomplete", r)
			}
		}
	}
	if listed <= maxRows || listed > maxRows+maxEntriesPerFile+1 {
		t.Errorf("%d listed rows, want past %d by at most one profile", listed, maxRows)
	}
}

// TestSystemPassStopsAtTheCaps: once the accounts fill the row cap, the system pass reads nothing,
// opens no osquery client for the per-user roster, and reports the cap.
func TestSystemPassStopsAtTheCaps(t *testing.T) {
	nixRoot(t)
	home := filepath.Join(t.TempDir(), "alice")
	fullProfiles(t, filepath.Join(home, homeProfilesRel), maxRows/maxEntriesPerFile+1)
	generationIn(t, filepath.Join(nixStateDir, perUserRel, "alice"), "profile", 1,
		"6c7rhnxzkq9rsy6ig4g0dkawp5kz8b2f-profile", "")
	counting := &countingClienter{inner: roster(map[string]string{"alice": home})}
	rows := run(t, counting, table.QueryContext{})
	// The account scan reaches the cap, so the per-user pass reads nothing, and its roster is
	// not queried.
	if counting.opens != 1 {
		t.Errorf("%d osquery clients opened, want only the account scan's", counting.opens)
	}
	if !strings.Contains(strings.Join(warnings(rows), "\n"), "so some Nix system profile rows are not listed") {
		t.Errorf("no system row limit among %d rows", len(rows))
	}
}

// TestPerUserDirectoryConstraintKeepsTheUnattributedCount: a project_path constraint naming the
// per-user directory keeps the count of its directories that are not a rostered account, which
// is reported under that directory.
func TestPerUserDirectoryConstraintKeepsTheUnattributedCount(t *testing.T) {
	nixRoot(t)
	home := filepath.Join(t.TempDir(), "alice")
	if err := os.MkdirAll(home, 0o755); err != nil {
		t.Fatal(err)
	}
	perUserDir := filepath.Join(nixStateDir, perUserRel)
	generationIn(t, filepath.Join(perUserDir, "bob"), "profile", 1, "7c7rhnxzkq9rsy6ig4g0dkawp5kz8b2f-profile", "")
	rows := run(t, roster(map[string]string{"alice": home}), constrained("project_path", perUserDir))
	found := false
	for _, r := range rows {
		found = found || (r["project_path"] == perUserDir &&
			strings.Contains(r["warning"], "per-user Nix profiles are not listed") &&
			strings.Contains(r["warning"], "[count=1]"))
	}
	if !found {
		t.Errorf("no unattributed count for the per-user directory: %v", rows)
	}
}

// TestUserConstraintKeepsTheUnattributedCountOnItsUser: a query naming the per-user directory and
// two users, of whom only bob has a per-user directory no rostered account has, reports that
// directory's count under bob alone, so alice gets no warning about bob's directory.
func TestUserConstraintKeepsTheUnattributedCountOnItsUser(t *testing.T) {
	nixRoot(t)
	home := filepath.Join(t.TempDir(), "alice")
	if err := os.MkdirAll(home, 0o755); err != nil {
		t.Fatal(err)
	}
	perUserDir := filepath.Join(nixStateDir, perUserRel)
	generationIn(t, filepath.Join(perUserDir, "bob"), "profile", 1, "7c7rhnxzkq9rsy6ig4g0dkawp5kz8b2f-profile", "")
	query := constrained("project_path", perUserDir)
	query.Constraints["user"] = constrained("user", "alice", "bob").Constraints["user"]
	rows := run(t, roster(map[string]string{"alice": home}), query)
	var counted []string
	for _, r := range rows {
		if strings.Contains(r["warning"], "per-user Nix profiles are not listed") {
			counted = append(counted, r["user"]+" "+r["project_path"]+" "+r["warning"])
		}
	}
	if len(counted) != 1 || !strings.HasPrefix(counted[0], "bob "+perUserDir+" ") ||
		!strings.Contains(counted[0], "[count=1]") {
		t.Errorf("unattributed rows = %q, want one for bob", counted)
	}
}

// TestPerUserChildConstraintKeepsTheUnattributedCountOnItsDirectory: a project_path constraint
// naming a rostered account's per-user directory and one that is not a rostered account, and not
// the per-user directory, reports the count under the unattributed directory alone.
func TestPerUserChildConstraintKeepsTheUnattributedCountOnItsDirectory(t *testing.T) {
	nixRoot(t)
	home := filepath.Join(t.TempDir(), "alice")
	if err := os.MkdirAll(home, 0o755); err != nil {
		t.Fatal(err)
	}
	perUserDir := filepath.Join(nixStateDir, perUserRel)
	alice, stranger := filepath.Join(perUserDir, "alice"), filepath.Join(perUserDir, "stranger")
	generationIn(t, alice, "profile", 1, "8c7rhnxzkq9rsy6ig4g0dkawp5kz8b2f-profile", "")
	onPath(t, home, alice, "profile")
	generationIn(t, stranger, "profile", 1, "9c7rhnxzkq9rsy6ig4g0dkawp5kz8b2f-profile", "")
	rows := run(t, roster(map[string]string{"alice": home}), constrained("project_path", alice, stranger))
	var counted []string
	for _, r := range rows {
		if strings.Contains(r["warning"], "per-user Nix profiles are not listed") {
			counted = append(counted, r["project_path"]+" "+r["warning"])
		}
	}
	if len(counted) != 1 || !strings.HasPrefix(counted[0], stranger+" ") || !strings.Contains(counted[0], "[count=1]") {
		t.Errorf("unattributed rows = %v, want one for %s", counted, stranger)
	}
	generations := bySource(rows, sourceGeneration)
	if len(generations) != 1 || generations[0]["project_path"] != alice || generations[0]["scan_complete"] != "1" {
		t.Errorf("generations = %v", generations)
	}
}

// TestGenerationVersionWithEmptyPackageName: a generation's store path whose name DrvName splits
// into an empty name still gives the row its version, since the row's name is the profile's.
func TestGenerationVersionWithEmptyPackageName(t *testing.T) {
	nixRoot(t)
	home := filepath.Join(t.TempDir(), "alice")
	generationIn(t, filepath.Join(home, homeProfilesRel), "profile", 1, "2c7rhnxzkq9rsy6ig4g0dkawp5kz8b2f--1.0", "")
	onPath(t, home, filepath.Join(home, homeProfilesRel), "profile")
	generations := bySource(run(t, roster(map[string]string{"alice": home}), table.QueryContext{}), sourceGeneration)
	if len(generations) != 1 || generations[0]["name"] != "profile" || generations[0]["version"] != "1.0" ||
		generations[0]["scan_complete"] != "1" {
		t.Errorf("generations = %v", generations)
	}
}

// TestPerUserProfileOfAnAccountWithNoUID: a per-user profile of an account whose roster row has
// no uid is counted and not listed, since no link owner can be matched to the account.
func TestPerUserProfileOfAnAccountWithNoUID(t *testing.T) {
	nixRoot(t)
	home := filepath.Join(t.TempDir(), "alice")
	if err := os.MkdirAll(home, 0o755); err != nil {
		t.Fatal(err)
	}
	perUser := filepath.Join(nixStateDir, perUserRel, "alice")
	generationIn(t, perUser, "profile", 1, "6c7rhnxzkq9rsy6ig4g0dkawp5kz8b2f-profile", "")
	account := map[string]string{"uid": "", "uuid": "", "username": "alice", "directory": home,
		"shell": "/bin/zsh"}
	clienter := &utils.MockOsqueryClienter{Data: map[string][]map[string]string{fsscan.UsersQuery: {account}}}
	rows := run(t, clienter, table.QueryContext{})
	if generations := bySource(rows, sourceGeneration); len(generations) != 0 {
		t.Errorf("generations = %v", generations)
	}
	found := false
	for _, r := range rows {
		found = found || (r["project_path"] == perUser &&
			strings.Contains(r["warning"], "per-user Nix profiles are not listed"))
	}
	if !found {
		t.Errorf("no unattributed count for the account: %v", warnings(rows))
	}
}

// TestProfileNamedLikeAGenerationLink: a profile named `work-1-link`, whose generations Nix names
// `work-1-link-<N>-link`, is listed, and its generation links are not read as profiles.
func TestProfileNamedLikeAGenerationLink(t *testing.T) {
	nixRoot(t)
	home := filepath.Join(t.TempDir(), "alice")
	generationIn(t, filepath.Join(home, homeProfilesRel), "work-1-link", 2, "2c7rhnxzkq9rsy6ig4g0dkawp5kz8b2f-profile", "")
	onPath(t, home, filepath.Join(home, homeProfilesRel), "work-1-link")
	rows := run(t, roster(map[string]string{"alice": home}), table.QueryContext{})
	generations := bySource(rows, sourceGeneration)
	if len(generations) != 1 || generations[0]["name"] != "work-1-link" || generations[0]["generation"] != "2" ||
		generations[0]["scan_complete"] != "1" || len(warnings(rows)) != 0 {
		t.Errorf("rows = %v", rows)
	}
}

// TestRelativeUserProfileLink: a ~/.nix-profile written as a clean relative link marks the profile
// it names once resolved against the home. The same target written with a `.` component is left
// out and counted.
func TestRelativeUserProfileLink(t *testing.T) {
	nixRoot(t)
	home := filepath.Join(t.TempDir(), "alice")
	generationIn(t, filepath.Join(home, homeProfilesRel), "profile", 1, "2c7rhnxzkq9rsy6ig4g0dkawp5kz8b2f-profile", "")
	link := filepath.Join(home, userProfileLink)
	for target, want := range map[string]string{
		homeProfilesRel + "/profile":   "1",
		homeProfilesRel + "/./profile": "",
	} {
		symlink(t, target, link)
		generations := bySource(run(t, roster(map[string]string{"alice": home}), table.QueryContext{}), sourceGeneration)
		if len(generations) != 1 || generations[0]["default_profile"] != want {
			t.Errorf("%s: generations = %v", target, generations)
		}
		if err := os.Remove(link); err != nil {
			t.Fatal(err)
		}
	}
}

// TestUserProfileLinkDotDot: a link target with a `..` component, such as
// `missing/../profiles/profile`, which reaches the profile only when `missing` is a directory, or
// a leading `..`, is not the one-hop form the reader confirms, so default_profile is left out and
// counted.
func TestUserProfileLinkDotDot(t *testing.T) {
	nixRoot(t)
	home := filepath.Join(t.TempDir(), "alice")
	dir := filepath.Join(home, homeProfilesRel)
	generationIn(t, dir, "profile", 1, "2c7rhnxzkq9rsy6ig4g0dkawp5kz8b2f-profile", "")
	clienter := roster(map[string]string{"alice": home})
	for target, want := range map[string][2]string{
		"missing/../profiles/profile": {"", "0"},
		dir + "/../profiles/profile":  {"", "0"},
		"../nix/profiles/profile":     {"", "0"},
	} {
		link := filepath.Join(home, homeStateRel, xdgProfileLink)
		symlink(t, target, link)
		rows := run(t, clienter, table.QueryContext{})
		generations := bySource(rows, sourceGeneration)
		if len(generations) != 1 || generations[0]["default_profile"] != want[0] ||
			generations[0]["scan_complete"] != want[1] {
			t.Errorf("%s: generations = %v", target, generations)
		}
		if err := os.Remove(link); err != nil {
			t.Fatal(err)
		}
	}
}

// TestUserProfileLinkClimbsAboveHome: a relative ~/.nix-profile target whose leading `..` climbs
// above the home resolves through the home's real parents, which cleaning the path skips, so with
// a parent that is a symbolic link the kernel reaches another path and default_profile is left out
// and counted. A leading `..` that stays inside ~/.local/state/nix is resolved.
func TestUserProfileLinkClimbsAboveHome(t *testing.T) {
	root := nixRoot(t)
	realHomes := filepath.Join(root, "real", "deeper", "homes")
	if err := os.MkdirAll(filepath.Join(realHomes, "alice"), 0o755); err != nil {
		t.Fatal(err)
	}
	symlink(t, realHomes, filepath.Join(root, "homes"))
	home := filepath.Join(root, "homes", "alice")
	generationIn(t, filepath.Join(nixStateDir, perUserRel, "alice"), "profile", 1,
		"7c7rhnxzkq9rsy6ig4g0dkawp5kz8b2f-profile", "")
	symlink(t, "../../nix/var/nix/profiles/per-user/alice/profile", filepath.Join(home, userProfileLink))
	rows := run(t, roster(map[string]string{"alice": home}), table.QueryContext{})
	generations := bySource(rows, sourceGeneration)
	if len(generations) != 1 || generations[0]["default_profile"] != "" || generations[0]["scan_complete"] != "0" ||
		!strings.Contains(strings.Join(warnings(rows), "\n"), "[count=1]") {
		t.Errorf("rows = %v", rows)
	}
}

// TestPerUserProfileOfAccountWithoutHome: a per-user directory of a rostered account whose home is
// missing, which the roster query skips, is counted as not attributed, and the warning names an
// account whose home the scan reads.
func TestPerUserProfileOfAccountWithoutHome(t *testing.T) {
	nixRoot(t)
	missingHome := filepath.Join(t.TempDir(), "bob")
	perUser := filepath.Join(nixStateDir, perUserRel, "bob")
	generationIn(t, perUser, "profile", 1, "7c7rhnxzkq9rsy6ig4g0dkawp5kz8b2f-profile", "")
	rows := run(t, roster(map[string]string{"bob": missingHome}), table.QueryContext{})
	if generations := bySource(rows, sourceGeneration); len(generations) != 0 {
		t.Errorf("generations = %v", generations)
	}
	joined := strings.Join(warnings(rows), "\n")
	if !strings.Contains(joined, "is not an account in the roster whose home this scan reads") ||
		!strings.Contains(joined, "[count=1]") {
		t.Errorf("warnings = %s", joined)
	}
}

// TestBothUserProfileLinks: Nix's profile scripts put ~/.local/state/nix/profile on PATH when it
// exists, and ~/.nix-profile otherwise. Both naming one profile marks it, and both naming different
// profiles marks the one ~/.local/state/nix/profile names, while its store path opens. With that
// store path missing, default_profile is left out of both rows and counted, whether or not
// ~/.nix-profile names the same profile.
func TestBothUserProfileLinks(t *testing.T) {
	nixRoot(t)
	home := filepath.Join(t.TempDir(), "alice")
	dir := filepath.Join(home, homeProfilesRel)
	generationIn(t, dir, "profile", 1, "2c7rhnxzkq9rsy6ig4g0dkawp5kz8b2f-profile", "")
	generationIn(t, dir, "other", 1, "3c7rhnxzkq9rsy6ig4g0dkawp5kz8b2f-profile", "")
	symlink(t, filepath.Join(dir, "profile"), filepath.Join(home, homeStateRel, xdgProfileLink))
	symlink(t, homeProfilesRel+"/profile", filepath.Join(home, userProfileLink))
	clienter := roster(map[string]string{"alice": home})
	// both returns the generation rows of both profiles, so a scenario that loses one fails.
	both := func(scenario string, rows []map[string]string) []map[string]string {
		t.Helper()
		generations := bySource(rows, sourceGeneration)
		names := map[string]bool{}
		for _, r := range generations {
			names[r["name"]] = true
		}
		if len(generations) != 2 || !names["profile"] || !names["other"] {
			t.Errorf("%s: generations = %v", scenario, generations)
		}
		return generations
	}
	for _, r := range both("same profile", run(t, clienter, table.QueryContext{})) {
		if want := map[string]string{"profile": "1", "other": "0"}[r["name"]]; r["default_profile"] != want {
			t.Errorf("same profile: %s default_profile = %q, want %q", r["name"], r["default_profile"], want)
		}
	}
	if err := os.Remove(filepath.Join(home, userProfileLink)); err != nil {
		t.Fatal(err)
	}
	symlink(t, filepath.Join(dir, "other"), filepath.Join(home, userProfileLink))
	rows := run(t, clienter, table.QueryContext{})
	for _, r := range both("different profiles", rows) {
		want := map[string]string{"profile": "1", "other": "0"}[r["name"]]
		if r["default_profile"] != want || r["scan_complete"] != "1" {
			t.Errorf("different profiles: %v", r)
		}
	}
	if found := warnings(rows); len(found) != 0 {
		t.Errorf("warnings = %v", found)
	}
	// With the store path of the profile ~/.local/state/nix/profile names missing, the scripts'
	// `[ -e ]` fails, so neither row is marked, for either ~/.nix-profile.
	if err := os.Remove(filepath.Join(storeDir, "2c7rhnxzkq9rsy6ig4g0dkawp5kz8b2f-profile")); err != nil {
		t.Fatal(err)
	}
	for _, legacy := range []string{"other", "profile"} {
		if err := os.Remove(filepath.Join(home, userProfileLink)); err != nil {
			t.Fatal(err)
		}
		symlink(t, filepath.Join(dir, legacy), filepath.Join(home, userProfileLink))
		rows = run(t, clienter, table.QueryContext{})
		scenario := "missing store path, ~/.nix-profile naming " + legacy
		for _, r := range both(scenario, rows) {
			if r["default_profile"] != "" || r["scan_complete"] != "0" {
				t.Errorf("%s: %v", scenario, r)
			}
		}
		if joined := strings.Join(warnings(rows), "\n"); !strings.Contains(joined, "[count=2]") {
			t.Errorf("%s: warnings = %s", scenario, joined)
		}
	}
}

// TestSystemProfileHasNoDefaultProfile: a system profile's generation row belongs to no account,
// so default_profile, which is about one account's links, is empty rather than 0.
func TestSystemProfileHasNoDefaultProfile(t *testing.T) {
	nixRoot(t)
	generationIn(t, filepath.Join(nixStateDir, systemProfilesRel), "default", 1,
		"2c7rhnxzkq9rsy6ig4g0dkawp5kz8b2f-profile", "")
	generations := bySource(run(t, roster(map[string]string{}), table.QueryContext{}), sourceGeneration)
	if len(generations) != 1 || generations[0]["default_profile"] != "" || generations[0]["scan_complete"] != "1" {
		t.Errorf("generations = %v", generations)
	}
}

// TestPerUserPathWrittenAnotherWay: a per-user path written with a doubled separator, a `.` or a
// `..` is not the directory the table reports, so it goes to the account scan and is reported as
// a path not written as project_path reports it rather than returning nothing.
func TestPerUserPathWrittenAnotherWay(t *testing.T) {
	nixRoot(t)
	home := filepath.Join(t.TempDir(), "alice")
	if err := os.MkdirAll(home, 0o755); err != nil {
		t.Fatal(err)
	}
	perUser := filepath.Join(nixStateDir, perUserRel)
	generationIn(t, filepath.Join(perUser, "alice"), "profile", 3, "6c7rhnxzkq9rsy6ig4g0dkawp5kz8b2f-profile", "")
	for _, path := range []string{perUser + "//alice", perUser + "/./alice", perUser + "/../per-user/alice"} {
		rows := run(t, roster(map[string]string{"alice": home}), constrained("project_path", path))
		if len(rows) == 0 || len(warnings(rows)) != len(rows) {
			t.Errorf("project_path %q: rows %v", path, rows)
		}
		for _, found := range warnings(rows) {
			if !strings.Contains(found, "not written as project_path publishes it") {
				t.Errorf("project_path %q: warning %q", path, found)
			}
		}
	}
}

// TestGenerationThatIsAStoreFile: a generation naming a store path that is a file has no
// manifest, so it has a generation row only, not a refused symbolic link warning.
func TestGenerationThatIsAStoreFile(t *testing.T) {
	nixRoot(t)
	home := filepath.Join(t.TempDir(), "alice")
	dir := filepath.Join(home, homeProfilesRel)
	storePath := filepath.Join(storeDir, "2c7rhnxzkq9rsy6ig4g0dkawp5kz8b2f-single-file-1.0")
	testutil.WriteFile(t, storePath, "data")
	symlink(t, storePath, filepath.Join(dir, "profile-1-link"))
	symlink(t, "profile-1-link", filepath.Join(dir, "profile"))
	onPath(t, home, dir, "profile")
	rows := run(t, roster(map[string]string{"alice": home}), table.QueryContext{})
	generations := bySource(rows, sourceGeneration)
	if len(generations) != 1 || generations[0]["scan_complete"] != "1" || len(warnings(rows)) != 0 {
		t.Errorf("rows = %v", rows)
	}
}

// TestRegularFileOnTheXDGProfilePath: a regular file at ~/.local means ~/.local/state/nix/profile
// does not exist, so ~/.nix-profile names the profile on PATH, as the profile scripts find.
func TestRegularFileOnTheXDGProfilePath(t *testing.T) {
	nixRoot(t)
	home := filepath.Join(t.TempDir(), "alice")
	perUser := filepath.Join(nixStateDir, perUserRel, "alice")
	generationIn(t, perUser, "profile", 1, "2c7rhnxzkq9rsy6ig4g0dkawp5kz8b2f-profile", "")
	symlink(t, filepath.Join(perUser, "profile"), filepath.Join(home, userProfileLink))
	testutil.WriteFile(t, filepath.Join(home, ".local"), "not a directory")
	rows := run(t, roster(map[string]string{"alice": home}), table.QueryContext{})
	generations := bySource(rows, sourceGeneration)
	if len(generations) != 1 || generations[0]["default_profile"] != "1" ||
		generations[0]["scan_complete"] != "1" || len(warnings(rows)) != 0 {
		t.Errorf("rows = %v", rows)
	}
}

// TestRegularFileInPerUserIsNotCounted: a regular file in the per-user directory, such as a
// README, holds no profiles, so it is neither counted as an unattributed directory nor, when it
// has a rostered account's name, reported as an unreadable profiles directory.
func TestRegularFileInPerUserIsNotCounted(t *testing.T) {
	nixRoot(t)
	home := filepath.Join(t.TempDir(), "alice")
	if err := os.MkdirAll(home, 0o755); err != nil {
		t.Fatal(err)
	}
	perUserDir := filepath.Join(nixStateDir, perUserRel)
	testutil.WriteFile(t, filepath.Join(perUserDir, "README"), "not a profiles directory")
	testutil.WriteFile(t, filepath.Join(perUserDir, "alice"), "not a profiles directory")
	rows := run(t, roster(map[string]string{"alice": home}), table.QueryContext{})
	if found := warnings(rows); len(found) != 0 {
		t.Errorf("warnings = %v", found)
	}
}

// TestXDGProfileWithMissingStorePath: the profile scripts' `[ -e ]` on ~/.local/state/nix/profile
// fails when the generation's store path is missing, and with no ~/.nix-profile no profile is on
// PATH, so default_profile is left out and counted while the store path is missing, and 1 once
// it exists.
func TestXDGProfileWithMissingStorePath(t *testing.T) {
	nixRoot(t)
	home := filepath.Join(t.TempDir(), "alice")
	dir := filepath.Join(home, homeProfilesRel)
	storePath := generationIn(t, dir, "profile", 1, "2c7rhnxzkq9rsy6ig4g0dkawp5kz8b2f-profile", "")
	symlink(t, filepath.Join(dir, "profile"), filepath.Join(home, homeStateRel, xdgProfileLink))
	clienter := roster(map[string]string{"alice": home})
	generations := bySource(run(t, clienter, table.QueryContext{}), sourceGeneration)
	if len(generations) != 1 || generations[0]["default_profile"] != "1" || generations[0]["scan_complete"] != "1" {
		t.Errorf("store path present: %v", generations)
	}
	if err := os.Remove(storePath); err != nil {
		t.Fatal(err)
	}
	rows := run(t, clienter, table.QueryContext{})
	generations = bySource(rows, sourceGeneration)
	if len(generations) != 1 || generations[0]["default_profile"] != "" || generations[0]["scan_complete"] != "0" {
		t.Errorf("store path missing: %v", generations)
	}
	if joined := strings.Join(warnings(rows), "\n"); !strings.Contains(joined, "[count=1]") ||
		!strings.Contains(joined, "default_profile") {
		t.Errorf("warnings = %s", joined)
	}
}

// TestXDGProfileLinkRequiringADirectory: a ~/.local/state/nix/profile target ending in `/` or `/.`
// requires the generation's store path to be a directory, so the profile scripts' `[ -e ]` fails
// on a store path that is a regular file, which the cleaned path opens. default_profile is left
// out and counted for that spelling, and 1 for the target written without it.
func TestXDGProfileLinkRequiringADirectory(t *testing.T) {
	nixRoot(t)
	home := filepath.Join(t.TempDir(), "alice")
	dir := filepath.Join(home, homeProfilesRel)
	storePath := filepath.Join(storeDir, "7c7rhnxzkq9rsy6ig4g0dkawp5kz8b2f-regular-file")
	testutil.WriteFile(t, storePath, "data")
	symlink(t, storePath, filepath.Join(dir, "profile-1-link"))
	symlink(t, "profile-1-link", filepath.Join(dir, "profile"))
	link := filepath.Join(home, homeStateRel, xdgProfileLink)
	clienter := roster(map[string]string{"alice": home})
	for target, want := range map[string][2]string{
		"profiles/profile":   {"1", "1"},
		"profiles/profile/":  {"", "0"},
		"profiles/profile/.": {"", "0"},
		dir + "/profile//":   {"", "0"},
	} {
		symlink(t, target, link)
		rows := run(t, clienter, table.QueryContext{})
		generations := bySource(rows, sourceGeneration)
		if len(generations) != 1 || generations[0]["default_profile"] != want[0] ||
			generations[0]["scan_complete"] != want[1] {
			t.Errorf("%s: rows = %v", target, rows)
		}
		if counted := strings.Contains(strings.Join(warnings(rows), "\n"), "[count=1]"); counted != (want[0] == "") {
			t.Errorf("%s: warnings = %v", target, warnings(rows))
		}
		if err := os.Remove(link); err != nil {
			t.Fatal(err)
		}
	}
}

// TestPerUserOutputCapKeepsCounting: an output cap reached in one account's per-user profiles
// stops listing, but the per-user directories after it are still counted.
func TestPerUserOutputCapKeepsCounting(t *testing.T) {
	nixRoot(t)
	home := filepath.Join(t.TempDir(), "alice")
	if err := os.MkdirAll(home, 0o755); err != nil {
		t.Fatal(err)
	}
	perUserDir := filepath.Join(nixStateDir, perUserRel)
	generationIn(t, filepath.Join(perUserDir, "alice"), "a", 1, "6c7rhnxzkq9rsy6ig4g0dkawp5kz8b2f-profile", "")
	generationIn(t, filepath.Join(perUserDir, "alice"), "b", 1, "7c7rhnxzkq9rsy6ig4g0dkawp5kz8b2f-profile", "")
	generationIn(t, filepath.Join(perUserDir, "alice"), "c", 1, "8c7rhnxzkq9rsy6ig4g0dkawp5kz8b2f-profile", "")
	if err := os.MkdirAll(filepath.Join(perUserDir, "zed"), 0o755); err != nil {
		t.Fatal(err)
	}
	rows := systemRows(systemScope{ctx: context.Background(), deadline: time.Now().Add(time.Minute),
		clienter: roster(map[string]string{"alice": home}), room: projectscan.Limits{Rows: 1, Bytes: maxOutputBytes}})
	codes := make([]warnCode, 0, len(rows))
	counted := false
	for _, found := range rows {
		codes = append(codes, found.Warning.Code)
		counted = counted || (found.Warning.Code == warnProfilesUnattributed && found.ProjectPath == perUserDir &&
			found.Warning.Count == 1)
	}
	if !counted || !slices.Contains(codes, warnSystemRowLimit) {
		t.Errorf("codes = %v, want %s for %s and %s", codes, warnProfilesUnattributed, perUserDir, warnSystemRowLimit)
	}
}

// TestSystemCapKeepsPerUserCount: an output cap the system profiles reach does not skip the
// per-user pass, so a directory that is not a rostered account is still counted.
func TestSystemCapKeepsPerUserCount(t *testing.T) {
	nixRoot(t)
	home := filepath.Join(t.TempDir(), "alice")
	if err := os.MkdirAll(home, 0o755); err != nil {
		t.Fatal(err)
	}
	generationIn(t, systemProfilesDir(), "a", 1, "6c7rhnxzkq9rsy6ig4g0dkawp5kz8b2f-profile", "")
	generationIn(t, systemProfilesDir(), "b", 1, "7c7rhnxzkq9rsy6ig4g0dkawp5kz8b2f-profile", "")
	perUserDir := filepath.Join(nixStateDir, perUserRel)
	if err := os.MkdirAll(filepath.Join(perUserDir, "zed"), 0o755); err != nil {
		t.Fatal(err)
	}
	rows := systemRows(systemScope{ctx: context.Background(), deadline: time.Now().Add(time.Minute),
		clienter: roster(map[string]string{"alice": home}), room: projectscan.Limits{Rows: 1, Bytes: maxOutputBytes}})
	codes := make([]warnCode, 0, len(rows))
	counted := false
	for _, found := range rows {
		codes = append(codes, found.Warning.Code)
		counted = counted || (found.Warning.Code == warnProfilesUnattributed && found.ProjectPath == perUserDir &&
			found.Warning.Count == 1)
	}
	if !counted || !slices.Contains(codes, warnSystemRowLimit) {
		t.Errorf("codes = %v, want %s for %s and %s", codes, warnProfilesUnattributed, perUserDir, warnSystemRowLimit)
	}
}

// slowClienter waits until a time before it answers, so a budget runs out while the roster is
// read. It records whether it was asked before the budget ran out, which shows the per-user pass
// reached the roster.
type slowClienter struct {
	utils.OsqueryClienter
	deadline, until time.Time
	askedInBudget   bool
}

func (slow *slowClienter) NewOsqueryClient() (utils.OsqueryClient, error) {
	slow.askedInBudget = time.Now().Before(slow.deadline)
	time.Sleep(time.Until(slow.until))
	return slow.OsqueryClienter.NewOsqueryClient()
}

// budgetSpentDuringRoster runs systemRows with a budget that runs out while the roster is read.
// A run whose budget ran out before the roster was asked for, on a slow or loaded computer,
// stopped before the per-user loop, so it is repeated with a longer budget.
func budgetSpentDuringRoster(t *testing.T, scope systemScope, homes map[string]string) []row {
	t.Helper()
	for _, margin := range []time.Duration{50 * time.Millisecond, 500 * time.Millisecond, 5 * time.Second} {
		deadline := time.Now().Add(margin)
		clienter := &slowClienter{OsqueryClienter: roster(homes), deadline: deadline,
			until: deadline.Add(20 * time.Millisecond)}
		scope.deadline, scope.clienter = deadline, clienter
		rows := systemRows(scope)
		if clienter.askedInBudget {
			return rows
		}
	}
	t.Fatal("the budget ran out before the roster was asked for, with every margin")
	return nil
}

// TestPerUserBudgetStop: a budget spent while the roster query runs, after the client opened
// within it, stops the per-user pass before it opens an entry, and the stop is reported. bob's
// directory, which no rostered account has, is counted as unattributed when the pass reads it, so
// a stop before it leaves that count out. A run whose budget ran out before the roster was asked
// for is repeated with a longer budget.
func TestPerUserBudgetStop(t *testing.T) {
	nixRoot(t)
	if err := os.MkdirAll(filepath.Join(nixStateDir, perUserRel, "bob"), 0o755); err != nil {
		t.Fatal(err)
	}
	scope := systemScope{ctx: context.Background(), room: projectscan.Limits{Rows: maxRows, Bytes: maxOutputBytes},
		clienter: roster(map[string]string{"alice": t.TempDir()})}
	codes := func(rows []row) []warnCode {
		found := make([]warnCode, 0, len(rows))
		for _, each := range rows {
			found = append(found, each.Warning.Code)
		}
		return found
	}
	scope.deadline = time.Now().Add(time.Minute)
	if got := codes(systemRows(scope)); !slices.Contains(got, warnProfilesUnattributed) {
		t.Fatalf("codes within the budget = %v, want %s", got, warnProfilesUnattributed)
	}
	original := listUserHomes
	t.Cleanup(func() { listUserHomes = original })
	askedInBudget := false
	listUserHomes = func(ctx context.Context, client utils.OsqueryClient,
		filter map[string]struct{}) (fsscan.UserHomes, error) {
		askedInBudget = time.Now().Before(scope.deadline)
		time.Sleep(time.Until(scope.deadline.Add(20 * time.Millisecond)))
		return original(ctx, client, filter)
	}
	for _, margin := range []time.Duration{50 * time.Millisecond, 500 * time.Millisecond, 5 * time.Second} {
		scope.deadline = time.Now().Add(margin)
		got := codes(systemRows(scope))
		if !askedInBudget {
			continue
		}
		if !slices.Contains(got, warnSystemBudget) || slices.Contains(got, warnProfilesUnattributed) {
			t.Errorf("codes = %v, want %s and no %s", got, warnSystemBudget, warnProfilesUnattributed)
		}
		return
	}
	t.Fatal("the budget ran out before the roster was asked for, with every margin")
}

// failingSlowClienter fails to open a client after a time, so the budget runs out while the
// client is opened. It records whether it was asked before the budget ran out.
type failingSlowClienter struct {
	deadline, until time.Time
	askedInBudget   bool
}

func (failing *failingSlowClienter) NewOsqueryClient() (utils.OsqueryClient, error) {
	failing.askedInBudget = time.Now().Before(failing.deadline)
	time.Sleep(time.Until(failing.until))
	return nil, os.ErrClosed
}

// TestPerUserClientFailsAfterBudget: a roster client that fails to open once the budget is spent
// is a budget stop, reported as one, not an unreachable roster.
func TestPerUserClientFailsAfterBudget(t *testing.T) {
	nixRoot(t)
	if err := os.MkdirAll(filepath.Join(nixStateDir, perUserRel, "bob"), 0o755); err != nil {
		t.Fatal(err)
	}
	for _, margin := range []time.Duration{50 * time.Millisecond, 500 * time.Millisecond, 5 * time.Second} {
		deadline := time.Now().Add(margin)
		clienter := &failingSlowClienter{deadline: deadline, until: deadline.Add(20 * time.Millisecond)}
		rows := systemRows(systemScope{ctx: context.Background(), deadline: deadline, clienter: clienter,
			room: projectscan.Limits{Rows: maxRows, Bytes: maxOutputBytes}})
		if !clienter.askedInBudget {
			continue
		}
		codes := make([]warnCode, 0, len(rows))
		for _, found := range rows {
			codes = append(codes, found.Warning.Code)
		}
		if !slices.Contains(codes, warnSystemBudget) || slices.Contains(codes, projectscan.WarnRosterUnreachable) {
			t.Errorf("codes = %v, want %s and no %s", codes, warnSystemBudget, projectscan.WarnRosterUnreachable)
		}
		return
	}
	t.Fatal("the budget ran out before the client was opened, with every margin")
}

// TestScopeDiagnosticsPerUserChild: a diagnostic about a per-user directory whose name is a
// requested user is copied to that user alone, one about a per-user directory of a user not
// requested is not copied to another user, and one about no account's directory, such as a
// budget stop, is copied to each requested per-user directory under that directory's user alone.
func TestScopeDiagnosticsPerUserChild(t *testing.T) {
	perUserDir := filepath.Join(nixStateDir, perUserRel)
	alice, carol := filepath.Join(perUserDir, "alice"), filepath.Join(perUserDir, "carol")
	users := map[string]struct{}{"alice": {}, "bob": {}}
	wanted := map[string]struct{}{alice: {}, carol: {}}
	rows := []row{
		{ProjectPath: alice, Warning: projectscan.Warning{Code: warnProfilesUnattributed, Count: 1}},
		{ProjectPath: perUserDir, Warning: projectscan.Warning{Code: warnProfileDirUnreadable}},
		{Warning: projectscan.Warning{Code: warnSystemBudget}},
	}
	var got []string
	for _, scoped := range scopeDiagnostics(rows, users, wanted) {
		got = append(got, string(scoped.Warning.Code)+"|"+scoped.User+"|"+filepath.Base(scoped.ProjectPath))
	}
	want := []string{
		"nix_profiles_unattributed|alice|alice",
		"nix_profile_dir_unreadable|alice|alice",
		string(warnSystemBudget) + "|alice|alice",
	}
	sort.Strings(got)
	sort.Strings(want)
	if !slices.Equal(got, want) {
		t.Errorf("got %q\nwant %q", got, want)
	}
}

// TestScopeDiagnosticsSkipsAccountlessWithUser: with a user constraint the system pass reads no
// accountless directory, so a row with no directory, such as a budget stop, is copied to the
// requested per-user directory and not to a named accountless one.
func TestScopeDiagnosticsSkipsAccountlessWithUser(t *testing.T) {
	alice := filepath.Join(nixStateDir, perUserRel, "alice")
	users := map[string]struct{}{"alice": {}}
	wanted := map[string]struct{}{alice: {}, systemProfilesDir(): {}, filepath.Join(nixStateDir, systemExtraRel): {}}
	var got []string
	for _, scoped := range scopeDiagnostics([]row{{Warning: projectscan.Warning{Code: warnSystemBudget}}}, users, wanted) {
		got = append(got, scoped.User+"|"+scoped.ProjectPath)
	}
	if want := []string{"alice|" + alice}; !slices.Equal(got, want) {
		t.Errorf("got %q, want %q", got, want)
	}
	var unconstrained int
	for _, scoped := range scopeDiagnostics([]row{{Warning: projectscan.Warning{Code: warnSystemBudget}}}, nil, wanted) {
		if scoped.ProjectPath != "" {
			unconstrained++
		}
	}
	if unconstrained != 3 {
		t.Errorf("without a user constraint: %d copies, want 3", unconstrained)
	}
}

// TestSystemCapNotReportedWhenNothingIsRead: a query that names a user and only an accountless
// system directory reads no system directory, so a cap the account scan reached gives no system
// cap warning.
func TestSystemCapNotReportedWhenNothingIsRead(t *testing.T) {
	nixRoot(t)
	generationIn(t, systemProfilesDir(), "a", 1, "6c7rhnxzkq9rsy6ig4g0dkawp5kz8b2f-profile", "")
	rows := systemRows(systemScope{ctx: context.Background(), deadline: time.Now().Add(time.Minute),
		clienter: roster(map[string]string{}), userFilter: map[string]struct{}{"alice": {}},
		wanted: map[string]struct{}{systemProfilesDir(): {}}, room: projectscan.Limits{Rows: 0, Bytes: maxOutputBytes}})
	if len(rows) != 0 {
		t.Errorf("rows = %+v, want none", rows)
	}
}

// TestSystemNothingReadForOtherUsersDirectory: a query naming a user and only the per-user
// directory of another user reads no system directory, so a cap the account scan reached, a
// cancellation or a spent budget gives no system warning row.
func TestSystemNothingReadForOtherUsersDirectory(t *testing.T) {
	nixRoot(t)
	alice := filepath.Join(nixStateDir, perUserRel, "alice")
	if err := os.MkdirAll(alice, 0o755); err != nil {
		t.Fatal(err)
	}
	cancelled, cancel := context.WithCancel(context.Background())
	cancel()
	for name, scope := range map[string]systemScope{
		"cap reached":  {ctx: context.Background(), deadline: time.Now().Add(time.Minute), room: projectscan.Limits{Rows: 0, Bytes: maxOutputBytes}},
		"cancelled":    {ctx: cancelled, deadline: time.Now().Add(time.Minute), room: projectscan.Limits{Rows: maxRows, Bytes: maxOutputBytes}},
		"budget spent": {ctx: context.Background(), deadline: time.Now().Add(-time.Minute), room: projectscan.Limits{Rows: maxRows, Bytes: maxOutputBytes}},
	} {
		scope.clienter = roster(map[string]string{"alice": t.TempDir(), "bob": t.TempDir()})
		scope.userFilter = map[string]struct{}{"bob": {}}
		scope.wanted = map[string]struct{}{alice: {}}
		rows := systemRows(scope)
		if scoped := scopeDiagnostics(rows, scope.userFilter, scope.wanted); len(rows) != 0 || len(scoped) != 0 {
			t.Errorf("%s: rows = %+v, scoped = %+v, want none", name, rows, scoped)
		}
	}
}

// TestPerUserSkipsUnrequestedEntries: a query naming one per-user directory does not open the
// other entries, and when none of the entries is one the query reads, the roster client is not
// opened, so no budget is spent on it and no stop is reported.
func TestPerUserSkipsUnrequestedEntries(t *testing.T) {
	nixRoot(t)
	perUserDir := filepath.Join(nixStateDir, perUserRel)
	if err := os.MkdirAll(filepath.Join(perUserDir, "bob"), 0o755); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(time.Minute)
	clienter := &slowClienter{OsqueryClienter: roster(map[string]string{"alice": t.TempDir()}),
		deadline: deadline, until: time.Now()}
	rows := systemRows(systemScope{ctx: context.Background(), deadline: deadline, clienter: clienter,
		wanted: map[string]struct{}{filepath.Join(perUserDir, "alice"): {}},
		room:   projectscan.Limits{Rows: maxRows, Bytes: maxOutputBytes}})
	if len(rows) != 0 || clienter.askedInBudget {
		t.Errorf("rows = %+v, client opened %v, want none", rows, clienter.askedInBudget)
	}
}

// TestPerUserTruncatedWithNoNamedEntry: a per-user listing that stops at the cap with none of
// the directories the query names among the entries read reports the cap under each named
// directory, since the entries past the cap may include them.
func TestPerUserTruncatedWithNoNamedEntry(t *testing.T) {
	nixRoot(t)
	perUserDir := filepath.Join(nixStateDir, perUserRel)
	for number := 0; number <= maxProfileEntries; number++ {
		if err := os.MkdirAll(filepath.Join(perUserDir, fmt.Sprintf("a%04d", number)), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	zoe := filepath.Join(perUserDir, "zoe")
	wanted := map[string]struct{}{zoe: {}}
	rows := systemRows(systemScope{ctx: context.Background(), deadline: time.Now().Add(time.Minute),
		clienter: roster(map[string]string{}), wanted: wanted,
		room: projectscan.Limits{Rows: maxRows, Bytes: maxOutputBytes}})
	scoped := scopeDiagnostics(rows, nil, wanted)
	if len(scoped) != 1 || scoped[0].Warning.Code != warnProfilesTruncated || scoped[0].ProjectPath != zoe {
		t.Errorf("rows = %+v, want %s under %s", scoped, warnProfilesTruncated, zoe)
	}
}

// TestPerUserTruncatedWithParentNamed: a per-user listing that stops at the cap reports the cap
// under the per-user directory and, when the query names that directory too, under each named
// directory the listing did not reach, but not under one it read.
func TestPerUserTruncatedWithParentNamed(t *testing.T) {
	nixRoot(t)
	perUserDir := filepath.Join(nixStateDir, perUserRel)
	for number := 0; number <= maxProfileEntries; number++ {
		if err := os.MkdirAll(filepath.Join(perUserDir, fmt.Sprintf("a%04d", number)), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	names, _, err := fsscan.ListDirNamesCapped(nixParent, underNixParent(nixStateDir, perUserRel), maxProfileEntries)
	if err != nil || len(names) == 0 {
		t.Fatalf("listing: %v, %d names", err, len(names))
	}
	zoe, read := filepath.Join(perUserDir, "zoe"), filepath.Join(perUserDir, names[0])
	wanted := map[string]struct{}{perUserDir: {}, zoe: {}, read: {}}
	rows := systemRows(systemScope{ctx: context.Background(), deadline: time.Now().Add(time.Minute),
		clienter: roster(map[string]string{"alice": t.TempDir()}), wanted: wanted,
		room: projectscan.Limits{Rows: maxRows, Bytes: maxOutputBytes}})
	var truncatedUnder []string
	for _, scoped := range scopeDiagnostics(rows, nil, wanted) {
		if scoped.Warning.Code == warnProfilesTruncated {
			truncatedUnder = append(truncatedUnder, scoped.ProjectPath)
		}
	}
	sort.Strings(truncatedUnder)
	if want := []string{perUserDir, zoe}; !slices.Equal(truncatedUnder, want) {
		t.Errorf("%s under %q, want %q", warnProfilesTruncated, truncatedUnder, want)
	}
	// Without per-user named, the cap goes only under the named directories the listing did not
	// reach, so a directory it read gets no copy, and naming only that one gets no row.
	for _, test := range []struct {
		wanted map[string]struct{}
		want   []string
	}{
		{map[string]struct{}{zoe: {}, read: {}}, []string{zoe}},
		{map[string]struct{}{read: {}}, nil},
	} {
		rows := systemRows(systemScope{ctx: context.Background(), deadline: time.Now().Add(time.Minute),
			clienter: roster(map[string]string{"alice": t.TempDir()}), wanted: test.wanted,
			room: projectscan.Limits{Rows: maxRows, Bytes: maxOutputBytes}})
		var under []string
		for _, scoped := range scopeDiagnostics(rows, nil, test.wanted) {
			if scoped.Warning.Code == warnProfilesTruncated {
				under = append(under, scoped.ProjectPath)
			}
		}
		if !slices.Equal(under, test.want) {
			t.Errorf("wanted %v: %s under %q, want %q", test.wanted, warnProfilesTruncated, under, test.want)
		}
	}
}

// TestPerUserRosterNotAskedPastBudget: a budget that runs out while the roster client opens
// stops the per-user pass before the roster is asked for, and the stop is reported.
func TestPerUserRosterNotAskedPastBudget(t *testing.T) {
	nixRoot(t)
	if err := os.MkdirAll(filepath.Join(nixStateDir, perUserRel, "bob"), 0o755); err != nil {
		t.Fatal(err)
	}
	asked := false
	original := listUserHomes
	t.Cleanup(func() { listUserHomes = original })
	listUserHomes = func(ctx context.Context, client utils.OsqueryClient,
		filter map[string]struct{}) (fsscan.UserHomes, error) {
		asked = true
		return original(ctx, client, filter)
	}
	rows := budgetSpentDuringRoster(t, systemScope{ctx: context.Background(),
		room: projectscan.Limits{Rows: maxRows, Bytes: maxOutputBytes}}, map[string]string{"bob": t.TempDir()})
	if asked {
		t.Error("the roster was asked for after the budget ran out")
	}
	if !slices.ContainsFunc(rows, func(r row) bool { return r.Warning.Code == warnSystemBudget }) {
		t.Errorf("rows = %+v, want %s", rows, warnSystemBudget)
	}
}

// TestPerUserRosterAsksForNamedAccounts: a query naming one per-user directory asks the roster
// for that account alone, so the roster does not stat the homes of the others.
func TestPerUserRosterAsksForNamedAccounts(t *testing.T) {
	nixRoot(t)
	perUserDir := filepath.Join(nixStateDir, perUserRel)
	for _, name := range []string{"alice", "bob"} {
		if err := os.MkdirAll(filepath.Join(perUserDir, name), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	var asked []map[string]struct{}
	original := listUserHomes
	t.Cleanup(func() { listUserHomes = original })
	listUserHomes = func(ctx context.Context, client utils.OsqueryClient,
		filter map[string]struct{}) (fsscan.UserHomes, error) {
		asked = append(asked, filter)
		return original(ctx, client, filter)
	}
	homes := map[string]string{"alice": t.TempDir(), "bob": t.TempDir()}
	for _, test := range []struct {
		wanted map[string]struct{}
		want   []string
	}{
		{map[string]struct{}{filepath.Join(perUserDir, "alice"): {}}, []string{"alice"}},
		{map[string]struct{}{perUserDir: {}}, nil},
		{nil, nil},
	} {
		asked = nil
		systemRows(systemScope{ctx: context.Background(), deadline: time.Now().Add(time.Minute),
			clienter: roster(homes), wanted: test.wanted,
			room: projectscan.Limits{Rows: maxRows, Bytes: maxOutputBytes}})
		if len(asked) != 1 {
			t.Fatalf("wanted %v: roster read %d times", test.wanted, len(asked))
		}
		got := slices.Sorted(maps.Keys(asked[0]))
		if (asked[0] == nil) != (test.want == nil) || !slices.Equal(got, test.want) {
			t.Errorf("wanted %v: roster filter %v, want %v", test.wanted, asked[0], test.want)
		}
	}
}

// TestDefaultProfileThroughAnotherLink: a ~/.nix-profile naming an entry whose link is not a
// generation link, such as one to another profile, reaches a profile the reader does not
// establish, so default_profile is left out and counted on every generation row, and the rows are
// incomplete.
func TestDefaultProfileThroughAnotherLink(t *testing.T) {
	nixRoot(t)
	home := filepath.Join(t.TempDir(), "alice")
	dir := filepath.Join(home, homeProfilesRel)
	generationIn(t, dir, "profile", 1, "2c7rhnxzkq9rsy6ig4g0dkawp5kz8b2f-profile", "")
	generationIn(t, dir, "other", 1, "3c7rhnxzkq9rsy6ig4g0dkawp5kz8b2f-profile", "")
	symlink(t, "profile", filepath.Join(dir, "alias"))
	symlink(t, filepath.Join(dir, "alias"), filepath.Join(home, userProfileLink))
	rows := run(t, roster(map[string]string{"alice": home}), table.QueryContext{})
	generations := bySource(rows, sourceGeneration)
	if len(generations) != 2 {
		t.Fatalf("generations = %v", generations)
	}
	for _, generation := range generations {
		if generation["default_profile"] != "" || generation["scan_complete"] != "0" {
			t.Errorf("generation %s = %v, want default_profile left out and incomplete", generation["name"], generation)
		}
	}
	if joined := strings.Join(warnings(rows), "\n"); !strings.Contains(joined, "[count=2]") {
		t.Errorf("warnings = %s", joined)
	}
}

// TestDefaultProfileOtherCase: a ~/.nix-profile naming a profile with other case reaches it on a
// volume that ignores case and not on one that does not, so default_profile is left out and
// counted, and the row is incomplete.
func TestDefaultProfileOtherCase(t *testing.T) {
	nixRoot(t)
	home := filepath.Join(t.TempDir(), "alice")
	dir := filepath.Join(home, homeProfilesRel)
	generationIn(t, dir, "profile", 1, "2c7rhnxzkq9rsy6ig4g0dkawp5kz8b2f-profile", "")
	symlink(t, filepath.Join(dir, "Profile"), filepath.Join(home, userProfileLink))
	rows := run(t, roster(map[string]string{"alice": home}), table.QueryContext{})
	generations := bySource(rows, sourceGeneration)
	if len(generations) != 1 || generations[0]["default_profile"] != "" || generations[0]["scan_complete"] != "0" {
		t.Errorf("generations = %v, want default_profile left out and incomplete", generations)
	}
	if joined := strings.Join(warnings(rows), "\n"); !strings.Contains(joined, "[count=1]") {
		t.Errorf("warnings = %s", joined)
	}
}

// TestDefaultProfileOneHop: default_profile is reported only when the user profile link on PATH
// names, in one hop, a profile in the directory read whose link is a generation link whose store
// path opens. Every other way the links can reach a profile leaves it out of every generation row
// of the account and counts it: an alias whose name the table drops, an alias named like a
// generation link, an alias through a generation-shaped link, an alias past the profile cap, a
// link through another link in the home, a link to an alias in another profiles directory, and no
// link at all. A valid ~/.local/state/nix/profile decides alone, whatever ~/.nix-profile names.
func TestDefaultProfileOneHop(t *testing.T) {
	type scenario struct {
		setup func(t *testing.T, home, dir, perUser string)
		// want is default_profile by profile directory and name. A profile missing from want has
		// it left out and its row incomplete.
		want map[string]string
	}
	legacyTo := func(target string) func(*testing.T, string) {
		return func(t *testing.T, home string) { symlink(t, target, filepath.Join(home, userProfileLink)) }
	}
	for name, test := range map[string]scenario{
		"dropped alias name": {setup: func(t *testing.T, home, dir, _ string) {
			symlink(t, "profile", filepath.Join(dir, "_alias"))
			legacyTo(filepath.Join(dir, "_alias"))(t, home)
		}},
		"alias named like a generation link": {setup: func(t *testing.T, home, dir, _ string) {
			symlink(t, "profile", filepath.Join(dir, "alias-1-link"))
			legacyTo(filepath.Join(dir, "alias-1-link"))(t, home)
		}},
		"alias through a generation-shaped link": {setup: func(t *testing.T, home, dir, _ string) {
			symlink(t, "profile", filepath.Join(dir, "alias-1-link"))
			symlink(t, "alias-1-link", filepath.Join(dir, "alias"))
			legacyTo(filepath.Join(dir, "alias"))(t, home)
		}},
		"alias past the profile cap": {setup: func(t *testing.T, home, dir, _ string) {
			for index := range maxProfiles {
				symlink(t, "profile", filepath.Join(dir, fmt.Sprintf("q%02d", index)))
			}
			symlink(t, "profile", filepath.Join(dir, "zalias"))
			legacyTo(filepath.Join(dir, "zalias"))(t, home)
		}},
		"link through another link in the home": {setup: func(t *testing.T, home, dir, _ string) {
			symlink(t, filepath.Join(dir, "profile"), filepath.Join(home, "my-nix-profile"))
			legacyTo("my-nix-profile")(t, home)
		}},
		"alias to another profiles directory": {setup: func(t *testing.T, home, dir, perUser string) {
			symlink(t, filepath.Join(perUser, "work"), filepath.Join(dir, "alias"))
			legacyTo(filepath.Join(dir, "alias"))(t, home)
		}},
		"no user profile link": {setup: func(*testing.T, string, string, string) {}},
		"xdg decides alone": {setup: func(t *testing.T, home, dir, _ string) {
			symlink(t, "other", filepath.Join(dir, "alias"))
			symlink(t, filepath.Join(dir, "profile"), filepath.Join(home, homeStateRel, xdgProfileLink))
			legacyTo(filepath.Join(dir, "alias"))(t, home)
		}, want: map[string]string{"home profile": "1", "home other": "0"}},
		"one hop to the per-user directory": {setup: func(t *testing.T, home, _, perUser string) {
			legacyTo(filepath.Join(perUser, "work"))(t, home)
		}, want: map[string]string{"per-user work": "1"}},
	} {
		t.Run(name, func(t *testing.T) {
			nixRoot(t)
			home := filepath.Join(t.TempDir(), "alice")
			dir := filepath.Join(home, homeProfilesRel)
			perUser := filepath.Join(nixStateDir, perUserRel, "alice")
			generationIn(t, dir, "profile", 1, "2c7rhnxzkq9rsy6ig4g0dkawp5kz8b2f-profile", "")
			generationIn(t, dir, "other", 1, "3c7rhnxzkq9rsy6ig4g0dkawp5kz8b2f-profile", "")
			generationIn(t, perUser, "work", 1, "4c7rhnxzkq9rsy6ig4g0dkawp5kz8b2f-profile", "")
			test.setup(t, home, dir, perUser)
			rows := run(t, roster(map[string]string{"alice": home}), table.QueryContext{})
			generations := 0
			for _, r := range bySource(rows, sourceGeneration) {
				where := "home "
				if r["project_path"] == perUser {
					where = "per-user "
				}
				if r["name"] != "profile" && r["name"] != "other" && r["name"] != "work" {
					continue
				}
				generations++
				want, reported := test.want[where+r["name"]]
				if reported && (r["default_profile"] != want || r["scan_complete"] != "1") ||
					!reported && (r["default_profile"] != "" || r["scan_complete"] != "0") {
					t.Errorf("%s%s = %v, want default_profile %q", where, r["name"], r, want)
				}
			}
			if generations != 3 {
				t.Errorf("generations = %v", bySource(rows, sourceGeneration))
			}
		})
	}
}

// TestUserProfileLinksNotReadPastTheCap: once an output cap stops the per-user listing, the user
// profile links of the accounts after it are not read.
func TestUserProfileLinksNotReadPastTheCap(t *testing.T) {
	nixRoot(t)
	homes := map[string]string{}
	perUserDir := filepath.Join(nixStateDir, perUserRel)
	for index, name := range []string{"alice", "bob"} {
		homes[name] = filepath.Join(t.TempDir(), name)
		if err := os.MkdirAll(homes[name], 0o755); err != nil {
			t.Fatal(err)
		}
		generationIn(t, filepath.Join(perUserDir, name), "a", 1, strconv.Itoa(index+6)+"c7rhnxzkq9rsy6ig4g0dkawp5kz8b2f-profile", "")
		generationIn(t, filepath.Join(perUserDir, name), "b", 1, strconv.Itoa(index+8)+"c7rhnxzkq9rsy6ig4g0dkawp5kz8b2f-profile", "")
	}
	var read []string
	old := userProfileLinks
	userProfileLinks = func(home string, proceed func() bool) (defaultProfile, bool) {
		read = append(read, home)
		return old(home, proceed)
	}
	t.Cleanup(func() { userProfileLinks = old })
	systemRows(systemScope{ctx: context.Background(), deadline: time.Now().Add(time.Minute),
		clienter: roster(homes), room: projectscan.Limits{Rows: 1, Bytes: maxOutputBytes}})
	if !slices.Equal(read, []string{homes["alice"]}) {
		t.Errorf("user profile links read for %v, want alice's alone", read)
	}
}

// TestHomeRowsStopBeforeTheProbe: a spent budget stops an account's profiles before the storage
// probe of its profiles directory.
func TestHomeRowsStopBeforeTheProbe(t *testing.T) {
	nixRoot(t)
	home := filepath.Join(t.TempDir(), "alice")
	generationIn(t, filepath.Join(home, homeProfilesRel), "profile", 1, "2c7rhnxzkq9rsy6ig4g0dkawp5kz8b2f-profile", "")
	old := seams
	probed := false
	seams.ProbeProject = func(home, rel string) error {
		probed = true
		return old.ProbeProject(home, rel)
	}
	t.Cleanup(func() { seams = old })
	rows := homeRows(projectscan.HomeScope{Home: home, Wanted: func(string) bool { return true },
		Continue: func() bool { return false }})
	if probed || len(rows) != 0 {
		t.Errorf("probed = %v, rows = %v", probed, rows)
	}
}

// TestGenerationNamedFileIsNoEvidence: a regular file named like a generation of a generation
// link, such as `work-1-link-2-link`, does not make `work-1-link` a profile, so the generation
// link is not read as one.
func TestGenerationNamedFileIsNoEvidence(t *testing.T) {
	nixRoot(t)
	home := filepath.Join(t.TempDir(), "alice")
	dir := filepath.Join(home, homeProfilesRel)
	generationIn(t, dir, "work", 1, "2c7rhnxzkq9rsy6ig4g0dkawp5kz8b2f-profile", "")
	onPath(t, home, dir, "work")
	testutil.WriteFile(t, filepath.Join(dir, "work-1-link-2-link"), "not a link")
	rows := run(t, roster(map[string]string{"alice": home}), table.QueryContext{})
	generations := bySource(rows, sourceGeneration)
	if len(generations) != 1 || generations[0]["name"] != "work" || len(warnings(rows)) != 0 {
		t.Errorf("rows = %v", rows)
	}
}

// TestManifestNixFallbackStopsAtBudget: a budget spent once a generation's manifest.json is found
// absent stops before manifest.nix is opened, so no row comes from a read past the budget and
// the directory's rows are incomplete. With the budget left, the manifest.nix row is reported.
func TestManifestNixFallbackStopsAtBudget(t *testing.T) {
	nixRoot(t)
	home := filepath.Join(t.TempDir(), "alice")
	dir := filepath.Join(home, homeProfilesRel)
	envPath := generationIn(t, dir, "channels", 1, "3c7rhnxzkq9rsy6ig4g0dkawp5kz8b2f-user-environment", "")
	testutil.WriteFile(t, filepath.Join(envPath, manifestNixFile), "[ ]")
	// The XDG link is present, so reading the user profile links checks no budget, and the calls
	// before the fallback are the read, the entry, the generation link and the manifest.json read.
	symlink(t, filepath.Join(dir, "channels"), filepath.Join(home, homeStateRel, xdgProfileLink))
	readWith := func(allowed int) (codes []warnCode, stopped bool) {
		calls := 0
		reader := profileReader{base: home, rel: homeProfilesRel, dir: dir, readManifests: true, home: home,
			proceed: func() bool { calls++; return calls <= allowed }}
		rows, stopped, _ := reader.read()
		for _, found := range rows {
			codes = append(codes, found.Warning.Code)
		}
		return codes, stopped
	}
	if codes, stopped := readWith(4); stopped == false || slices.Contains(codes, warnManifestNixUnmodeled) {
		t.Errorf("budget spent before manifest.nix: codes %v, stopped %v, want a stop and no %s", codes, stopped,
			warnManifestNixUnmodeled)
	}
	if codes, stopped := readWith(1 << 20); stopped || !slices.Contains(codes, warnManifestNixUnmodeled) {
		t.Errorf("budget left: codes %v, stopped %v, want %s", codes, stopped, warnManifestNixUnmodeled)
	}
}

// TestUserProfileLinksStopAtBudget: a budget spent once ~/.local/state/nix/profile is found
// absent stops before ~/.nix-profile is read.
func TestUserProfileLinksStopAtBudget(t *testing.T) {
	home := t.TempDir()
	dir := filepath.Join(home, homeProfilesRel)
	onPath(t, home, dir, "work")
	if target, halted := defaultProfileTarget(home, func() bool { return false }); !halted || target.name != "" {
		t.Errorf("spent budget: %+v, halted %v, want a stop", target, halted)
	}
	if target, halted := defaultProfileTarget(home, func() bool { return true }); halted || target.name != "work" {
		t.Errorf("budget left: %+v, halted %v, want work", target, halted)
	}
}

// TestEveryColumnDeclaresHowOsqueryUsesIt: user and project_path, the constraints the scan narrows
// by, are indexed only, and every other column is optimized only (see NixPackagesColumns), so a
// column added with neither option or with both fails here.
func TestEveryColumnDeclaresHowOsqueryUsesIt(t *testing.T) {
	narrowing := map[string]bool{"user": true, "project_path": true}
	found := 0
	for _, column := range NixPackagesColumns() {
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
