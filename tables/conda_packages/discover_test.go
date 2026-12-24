package conda_packages

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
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
)

// systemAt points the system locations at rels below root for one test.
func systemAt(t *testing.T, root string, rels ...string) {
	t.Helper()
	saved := systemLocations
	systemLocations = func() (string, []string, error) { return root, rels, nil }
	t.Cleanup(func() { systemLocations = saved })
	ownedByTest(t)
}

// onReadClosed sets readClosed for the test, so a fixture is changed once the scan closed a file
// rather than while the file is open, which on Windows keeps its directory from being renamed.
func onReadClosed(t *testing.T, closed func(name string)) {
	t.Helper()
	saved := readClosed
	readClosed = closed
	t.Cleanup(func() { readClosed = saved })
}

// ownedByTest lets the system scan read the files a test writes. On Windows they belong to the
// account running the test, which the production check against LocalSystem refuses unless the
// account is an elevated administrator, so the owner check is left out there. On macOS and Linux
// the location's directory belongs to that account, which is the owner the check uses.
func ownedByTest(t *testing.T) {
	t.Helper()
	if runtime.GOOS != "windows" {
		return
	}
	saved := systemOwnerOf
	systemOwnerOf = func(root, rel string) (string, bool, error) {
		_, present, err := systemOwner(root, rel)
		return "", present, err
	}
	t.Cleanup(func() { systemOwnerOf = saved })
}

// TestSystemOwnerIsTheLocationsOrLocalSystem: the production owner check uses the location
// directory's owner on macOS and Linux, and LocalSystem, which also admits Administrators and
// TrustedInstaller, on Windows.
func TestSystemOwnerIsTheLocationsOrLocalSystem(t *testing.T) {
	root := t.TempDir()
	if err := os.MkdirAll(filepath.Join(root, "opt", "conda"), 0o755); err != nil {
		t.Fatal(err)
	}
	owner, present, err := systemOwner(root, filepath.Join("opt", "conda"))
	want := strconv.Itoa(os.Getuid())
	if runtime.GOOS == "windows" {
		want = "S-1-5-18"
	}
	if err != nil || !present || owner != want {
		t.Errorf("systemOwner = %q, %v, %v, want %q present", owner, present, err, want)
	}
	if _, present, err := systemOwner(root, "absent"); present || err != nil {
		t.Errorf("an absent location: present %v, error %v, want neither", present, err)
	}
}

// recordsRead returns the set of record file names closed after a read from here on in the test,
// each once however often it is read.
func recordsRead(t *testing.T) map[string]struct{} {
	t.Helper()
	read := make(map[string]struct{})
	onReadClosed(t, func(name string) {
		if strings.HasSuffix(name, ".json") {
			read[name] = struct{}{}
		}
	})
	return read
}

// probeWith substitutes the storage probe for one test.
func probeWith(t *testing.T, probe func(root, rel string) error) {
	t.Helper()
	saved := seams
	seams.ProbeProject = probe
	t.Cleanup(func() { seams = saved })
}

// TestAnEnvironmentFoundTwiceIsReadOnce: an environment pixi keeps in a recorded project and
// environments.txt records is listed once, under the project, and a prefix environments.txt
// writes in another case than a base location is read once where the volume ignores case.
func TestAnEnvironmentFoundTwiceIsReadOnce(t *testing.T) {
	noSystem(t)
	home := filepath.Join(t.TempDir(), "alice")
	project := filepath.Join(home, "app")
	env := filepath.Join(project, ".pixi", "envs", "default")
	writeRecord(t, env, "openssl", "3.4.0", "h39f12f2_0")
	writeClaudeProjects(t, home, project)
	base := filepath.Join(home, "miniforge3")
	writeRecord(t, base, "zlib", "1.3.1", "h8359307_2")
	listed := []string{env}
	otherCase := filepath.Join(home, "Miniforge3")
	if _, err := os.Stat(otherCase); err == nil {
		listed = append(listed, otherCase)
	}
	testutil.WriteFile(t, filepath.Join(home, ".conda", "environments.txt"), strings.Join(listed, "\n"))
	rows := run(t, roster(map[string]string{"alice": home}), table.QueryContext{})
	want := []string{"openssl@3.4.0 project  1", "zlib@1.3.1 home_location  1"}
	if got := packages(rows); !reflect.DeepEqual(got, want) {
		t.Errorf("packages = %q, want %q", got, want)
	}
}

// TestPixiMarkerMustBePixis: a conda-meta/pixi that is a directory, or a file that is not pixi's
// EnvironmentFile, is a finding that leaves linked_by empty. pixi's own marker leaves linked_by
// empty too, without a finding.
func TestPixiMarkerMustBePixis(t *testing.T) {
	noSystem(t)
	home := filepath.Join(t.TempDir(), "alice")
	dirMarker := filepath.Join(home, ".conda", "envs", "dir")
	writeRecord(t, dirMarker, "openssl", "3.4.0", "h39f12f2_0")
	if err := os.MkdirAll(filepath.Join(dirMarker, condaMetaDir, pixiMarker), 0o755); err != nil {
		t.Fatal(err)
	}
	other := filepath.Join(home, ".conda", "envs", "other")
	writeRecord(t, other, "zlib", "1.3.1", "h8359307_2")
	testutil.WriteFile(t, filepath.Join(other, condaMetaDir, pixiMarker), `{"environment_name": "x"}`)
	marked := filepath.Join(home, ".conda", "envs", "marked")
	writeRecord(t, marked, "tk", "8.6.13", "h5083fa2_1")
	testutil.WriteFile(t, filepath.Join(marked, historyFile), pixiHistory)
	testutil.WriteFile(t, filepath.Join(marked, condaMetaDir, pixiMarker), pixiMarkerJSON)
	rows := run(t, roster(map[string]string{"alice": home}), table.QueryContext{})
	got := packages(rows)
	want := []string{"tk@8.6.13 home_location  1", "zlib@1.3.1 home_location  0"}
	if len(got) != 3 || got[0] != "openssl@3.4.0 home_location  0" || !reflect.DeepEqual(got[1:], want) {
		t.Errorf("packages = %q, want openssl undetermined and incomplete, then %q", got, want)
	}
}

// TestSystemEnvironmentsPastTheCapAreReported: a system location with more environments than
// one location reads reports the cap.
func TestSystemEnvironmentsPastTheCapAreReported(t *testing.T) {
	noSystem(t)
	root := t.TempDir()
	base := filepath.Join("opt", "miniconda3")
	systemAt(t, root, base)
	writeRecord(t, filepath.Join(root, base), "conda", "26.11.0", "py312hca03da5_0")
	for index := range maxEnvironmentsPerHome {
		if err := os.MkdirAll(filepath.Join(root, base, envsDir, "e"+strconv.Itoa(index), condaMetaDir), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	home := filepath.Join(t.TempDir(), "alice")
	if err := os.MkdirAll(home, 0o755); err != nil {
		t.Fatal(err)
	}
	rows := run(t, roster(map[string]string{"alice": home}), table.QueryContext{})
	if got := warnings(rows); len(got) != 1 || !strings.Contains(got[0], "more candidate conda environment") {
		t.Errorf("warnings = %q, want the environments cap", got)
	}
}

// TestAConstraintIsAppliedBeforeTheEnvironmentCap: an environment a project_path constraint names
// is read though unrelated environments in the home fill the cap.
func TestAConstraintIsAppliedBeforeTheEnvironmentCap(t *testing.T) {
	noSystem(t)
	home := filepath.Join(t.TempDir(), "alice")
	for index := range maxEnvironmentsPerHome {
		if err := os.MkdirAll(filepath.Join(home, "miniforge3", envsDir, "e"+strconv.Itoa(index)), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	recorded := filepath.Join(home, "work", "proj", ".conda")
	writeRecord(t, recorded, "nodejs", "22.11.0", "h08fde81_0")
	testutil.WriteFile(t, filepath.Join(home, ".conda", "environments.txt"), recorded)
	rows := run(t, roster(map[string]string{"alice": home}), constrained("project_path", recorded))
	want := []string{"nodejs@22.11.0 environments_list  1"}
	if got := packages(rows); !reflect.DeepEqual(got, want) || len(warnings(rows)) != 0 {
		t.Errorf("packages = %q, warnings %q, want %q and no warning", got, warnings(rows), want)
	}
}

// TestRecordsStopAtTheOutputCap: the records of an environment are read only until one row past
// the output caps was collected, and the rows read are incomplete.
func TestRecordsStopAtTheOutputCap(t *testing.T) {
	home := filepath.Join(t.TempDir(), "alice")
	env := filepath.Join(home, ".conda", "envs", "many")
	for index := range 5 {
		writeRecord(t, env, "p"+strconv.Itoa(index), "1.0", "0")
	}
	read := recordsRead(t)
	out := budget{rows: 1, bytes: maxOutputBytes}
	rows, stopped := environmentRows(home, "", fsscan.ClassNone,
		environment{rel: filepath.Join(".conda", "envs", "many"), abs: env, source: sourceHomeLocation},
		func() bool { return true }, &identities{}, &out)
	if stopped || len(rows) != 2 || rows[0].ScanComplete || rows[1].ScanComplete || !out.full() ||
		len(read) != 2 {
		t.Errorf("rows = %+v, stopped %v, budget %+v, records read %q, want two incomplete rows, a "+
			"full budget and two records read", rows, stopped, out, read)
	}
}

// TestTwoRecordsOfOneNameAreIncomplete: two records stating one package name are both listed,
// neither complete, with a finding, as which one conda keeps depends on the directory's order.
func TestTwoRecordsOfOneNameAreIncomplete(t *testing.T) {
	noSystem(t)
	home := filepath.Join(t.TempDir(), "alice")
	env := filepath.Join(home, ".conda", "envs", "twice")
	writeRecord(t, env, "openssl", "3.3.2", "h0_0")
	writeRecord(t, env, "openssl", "3.4.0", "h0_0")
	writeRecord(t, filepath.Join(home, ".conda", "envs", "once"), "zlib", "1.3.1", "h8359307_2")
	rows := run(t, roster(map[string]string{"alice": home}), table.QueryContext{})
	want := []string{"openssl@3.3.2 home_location  0", "openssl@3.4.0 home_location  0",
		"zlib@1.3.1 home_location  1"}
	if got := packages(rows); !reflect.DeepEqual(got, want) {
		t.Errorf("packages = %q, want %q", got, want)
	}
	if got := warnings(rows); len(got) != 1 || !strings.Contains(got[0], "same package name") ||
		!strings.HasSuffix(got[0], "[count=2]") {
		t.Errorf("warnings = %q, want one same-name finding counting two", got)
	}
}

// TestAMissingSubdirIsCounted: a record without a subdir, which conda derives, leaves its
// environment incomplete.
func TestAMissingSubdirIsCounted(t *testing.T) {
	noSystem(t)
	home := filepath.Join(t.TempDir(), "alice")
	env := filepath.Join(home, ".conda", "envs", "old")
	testutil.WriteFile(t, filepath.Join(env, condaMetaDir, "openssl-3.4.0-h0_0.json"),
		`{"name": "openssl", "version": "3.4.0", "build": "h0_0", "build_number": 0, "channel": "conda-forge",
		  "url": "https://conda.anaconda.org/conda-forge/noarch/openssl-3.4.0-h0_0.conda"}`)
	rows := run(t, roster(map[string]string{"alice": home}), table.QueryContext{})
	if got := packages(rows); len(got) != 1 || got[0] != "openssl@3.4.0 home_location  0" {
		t.Errorf("packages = %q, want openssl incomplete", got)
	}
	if got := warnings(rows); len(got) != 1 || !strings.Contains(got[0], "state no subdir") {
		t.Errorf("warnings = %q, want the missing subdir", got)
	}
}

// TestEachDirectoryIsProbedBeforeItIsListed: an envs directory and a conda-meta on a network
// filesystem unlike the home are reported and not listed, and a system base a constraint does not
// concern is not probed.
func TestEachDirectoryIsProbedBeforeItIsListed(t *testing.T) {
	noSystem(t)
	home := filepath.Join(t.TempDir(), "alice")
	for _, name := range []string{"env0", "env1", "env2"} {
		writeRecord(t, filepath.Join(home, "miniforge3", envsDir, name), "zlib", "1.3.1", "h8359307_2")
	}
	remoteMeta := filepath.Join(home, ".conda", "envs", "tools")
	writeRecord(t, remoteMeta, "ripgrep", "14.1.1", "h0716509_0")
	var probed []string
	probeWith(t, func(root, rel string) error {
		probed = append(probed, rel)
		if rel == filepath.Join("miniforge3", envsDir) ||
			rel == filepath.Join(".conda", "envs", "tools", condaMetaDir) {
			return fsscan.ErrNetworkFilesystem
		}
		return fsscan.ProbeProjectDir(root, rel)
	})
	rows := run(t, roster(map[string]string{"alice": home}), table.QueryContext{})
	if got := packages(rows); len(got) != 0 {
		t.Errorf("packages = %q, want none", got)
	}
	var elsewhere []string
	for _, r := range rows {
		if strings.Contains(r["warning"], "network or userspace filesystem") {
			elsewhere = append(elsewhere, r["project_path"])
		}
	}
	want := []string{filepath.Join(home, "miniforge3", envsDir), remoteMeta}
	if !reflect.DeepEqual(elsewhere, want) {
		t.Errorf("stored elsewhere at %q, want %q", elsewhere, want)
	}

	root := t.TempDir()
	systemAt(t, root, filepath.Join("opt", "anaconda3"), filepath.Join("opt", "miniconda3"))
	writeRecord(t, filepath.Join(root, "opt", "miniconda3"), "conda", "26.11.0", "py312hca03da5_0")
	probed = nil
	rows = run(t, roster(map[string]string{"alice": home}),
		constrained("project_path", filepath.Join(root, "opt", "miniconda3")))
	if got := packages(rows); len(got) != 1 {
		t.Errorf("packages = %q, want conda", got)
	}
	for _, rel := range probed {
		if strings.Contains(rel, "anaconda3") {
			t.Errorf("probed %s, which the constraint does not concern", rel)
		}
	}
}

// TestANamedSystemLocationThatIsALinkHasOneWarning: a project_path constraint naming a system
// location that is a symbolic link has the refused link as its only warning.
func TestANamedSystemLocationThatIsALinkHasOneWarning(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("creating a symbolic link needs a privilege on Windows")
	}
	root := t.TempDir()
	systemAt(t, root, filepath.Join("opt", "miniconda3"))
	real := filepath.Join(root, "real")
	writeRecord(t, real, "conda", "26.11.0", "py312hca03da5_0")
	if err := os.MkdirAll(filepath.Join(root, "opt"), 0o755); err != nil {
		t.Fatal(err)
	}
	base := filepath.Join(root, "opt", "miniconda3")
	if err := os.Symlink(real, base); err != nil {
		t.Fatal(err)
	}
	home := filepath.Join(t.TempDir(), "alice")
	if err := os.MkdirAll(home, 0o755); err != nil {
		t.Fatal(err)
	}
	rows := run(t, roster(map[string]string{"alice": home}), constrained("project_path", base))
	if got := warnings(rows); len(got) != 1 || !strings.Contains(got[0], "symbolic link") {
		t.Errorf("warnings = %q, want only the refused link", got)
	}
}

// TestWindowsDefaultLocations: the domain account installs in %LOCALAPPDATA% and conda's envs
// directory there are read on Windows.
func TestWindowsDefaultLocations(t *testing.T) {
	bases := strings.Join(homeBasesFor("windows"), "\n")
	for _, name := range []string{"anaconda3", "mambaforge", "miniconda3", "miniforge3"} {
		if !strings.Contains(bases, filepath.Join("AppData", "Local", name)) {
			t.Errorf("Windows home bases %q lack AppData/Local/%s", bases, name)
		}
	}
	if dirs := homeEnvsDirsFor("windows"); !reflect.DeepEqual(dirs[len(dirs)-1],
		filepath.Join("AppData", "Local", "conda", "conda", "envs")) {
		t.Errorf("Windows envs dirs = %q, want conda's local application data envs last", dirs)
	}
	if strings.Contains(strings.Join(homeBasesFor("darwin"), "\n"), "AppData") {
		t.Error("macOS home bases include a Windows location")
	}
}

// TestOutsideHomeWarningSaysWhatIsRead: a prefix environments.txt records outside the home is
// reported as not read, without claiming a system row lists it.
func TestOutsideHomeWarningSaysWhatIsRead(t *testing.T) {
	noSystem(t)
	home := filepath.Join(t.TempDir(), "alice")
	shared := filepath.Join(filepath.Dir(home), "shared", "env")
	writeRecord(t, shared, "openssl", "3.4.0", "h0_0")
	testutil.WriteFile(t, filepath.Join(home, ".conda", "environments.txt"), shared)
	rows := run(t, roster(map[string]string{"alice": home}), table.QueryContext{})
	if got := warnings(rows); len(got) != 1 || strings.Contains(got[0], "listed with no user") ||
		!strings.Contains(got[0], "not read for it") {
		t.Errorf("warnings = %q, want the prefix outside the home as not read", got)
	}
}

// TestTheOutputCapChargesThePublishedRow: each collected row is charged as it is published, its
// environment and project paths and linked_by included, so the reads stop one row past a byte
// cap of one published row however long the environment's path is.
func TestTheOutputCapChargesThePublishedRow(t *testing.T) {
	home := filepath.Join(t.TempDir(), "alice")
	rel := filepath.Join(strings.Repeat("a", 200), strings.Repeat("b", 200), strings.Repeat("c", 200))
	env := filepath.Join(home, rel)
	for index := range 6 {
		writeRecord(t, env, "p"+strconv.Itoa(index), "1.0", "0")
	}
	testutil.WriteFile(t, filepath.Join(env, historyFile), "==> 2026-12-01 16:40:02 <==\n"+
		createdFirst+"# cmd: micromamba install p0\n# conda version: 3.8.0\n+conda-forge/osx-arm64::p0-1.0-0\n")
	target := environment{rel: rel, abs: env, source: sourceEnvironmentsList}
	all, _ := environmentRows(home, "", fsscan.ClassNone, target, func() bool { return true },
		&identities{}, &budget{rows: maxRows, bytes: maxOutputBytes})
	if len(all) != 6 || all[0].Entry.LinkedBy != linkedByMamba {
		t.Fatalf("rows = %+v, want six with p0 linked by mamba", all)
	}
	published := all[0]
	published.Home = home
	size := scanner.RowBytes(published, fsscan.UserHome{})
	out := budget{rows: maxRows, bytes: size}
	read := recordsRead(t)
	rows, _ := environmentRows(home, "", fsscan.ClassNone, target, func() bool { return true },
		&identities{}, &out)
	if len(rows) != 2 || !out.full() || len(read) != 2 {
		t.Errorf("collected %d rows within a cap of one %d-byte row, records read %q, want 2 of each "+
			"(one past the cap)", len(rows), size, read)
	}
}

// TestACapAtAnEnvironmentBoundaryIsReported: an environment read in full before the row cap is
// complete, and the next environment, which the cap leaves out, is reported by the cap warning.
func TestACapAtAnEnvironmentBoundaryIsReported(t *testing.T) {
	noSystem(t)
	saved := scanner.MaxRows
	scanner.MaxRows = 2
	t.Cleanup(func() { scanner.MaxRows = saved })
	home := filepath.Join(t.TempDir(), "alice")
	writeRecord(t, filepath.Join(home, ".conda", "envs", "a"), "aaa", "1.0", "0")
	writeRecord(t, filepath.Join(home, ".conda", "envs", "a"), "aab", "1.0", "0")
	writeRecord(t, filepath.Join(home, ".conda", "envs", "b"), "bbb", "1.0", "0")
	writeRecord(t, filepath.Join(home, ".conda", "envs", "b"), "bbc", "1.0", "0")
	rows := run(t, roster(map[string]string{"alice": home}), table.QueryContext{})
	want := []string{"aaa@1.0 home_location  1", "aab@1.0 home_location  1"}
	if got := packages(rows); !reflect.DeepEqual(got, want) {
		t.Errorf("packages = %q, want %q", got, want)
	}
	if got := warnings(rows); len(got) == 0 || !strings.Contains(strings.Join(got, "\n"), "limit=2") {
		t.Errorf("warnings = %q, want the row cap", got)
	}
}

// TestAHomeEnvironmentsListRecordsIsRead: a prefix environments.txt records that is the home
// itself is read as conda reads it, and a home with no conda-meta lists nothing and warns of
// nothing.
func TestAHomeEnvironmentsListRecordsIsRead(t *testing.T) {
	noSystem(t)
	home := filepath.Join(t.TempDir(), "alice")
	testutil.WriteFile(t, filepath.Join(home, ".conda", "environments.txt"), home+"\n")
	rows := run(t, roster(map[string]string{"alice": home}), table.QueryContext{})
	if len(packages(rows)) != 0 || len(warnings(rows)) != 0 {
		t.Errorf("no conda-meta: packages %q, warnings %q, want neither", packages(rows), warnings(rows))
	}
	writeRecord(t, home, "openssl", "3.4.0", "h39f12f2_0")
	rows = run(t, roster(map[string]string{"alice": home}), table.QueryContext{})
	want := []string{"openssl@3.4.0 environments_list  1"}
	if got := packages(rows); !reflect.DeepEqual(got, want) || len(warnings(rows)) != 0 {
		t.Errorf("packages = %q, warnings %q, want %q and no warning", got, warnings(rows), want)
	}
	rows = run(t, roster(map[string]string{"alice": home}), constrained("project_path", home))
	if got := packages(rows); !reflect.DeepEqual(got, want) {
		t.Errorf("project_path = home: packages = %q, want %q", got, want)
	}
}

// TestAMarkerNotEstablishedLeavesLinkedByEmpty: a pixi marker that pixi's deserializer would
// refuse, or that this table cannot establish it reads, or that was not read, leaves linked_by
// empty with a finding, rather than pixi or the history's tool.
func TestAMarkerNotEstablishedLeavesLinkedByEmpty(t *testing.T) {
	noSystem(t)
	history := "==> 2026-12-01 16:40:02 <==\n" + createdFirst + "# cmd: micromamba install openssl\n" +
		"# conda version: 3.8.0\n+conda-forge/osx-arm64::openssl-3.4.0-h39f12f2_0\n"
	for name, marker := range map[string]string{
		"number hash": `{"manifest_path": "/a/pixi.toml", "environment_name": "default",
			"pixi_version": "0.87.0", "environment_lock_file_hash": 17}`,
		"object hash": `{"manifest_path": "/a/pixi.toml", "environment_name": "default",
			"pixi_version": "0.87.0", "environment_lock_file_hash": {}}`,
		"repeated field": `{"manifest_path": "/a/pixi.toml", "environment_name": "default",
			"environment_name": "test", "pixi_version": "0.87.0",
			"environment_lock_file_hash": "00"}`,
		"unknown subdir": `{"manifest_path": "/a/pixi.toml", "environment_name": "default",
			"pixi_version": "0.87.0", "environment_lock_file_hash": "00",
			"resolved_platform": {"subdir": "osx-arm65", "virtual_packages": []}}`,
		"detector values": `{"manifest_path": "/a/pixi.toml", "environment_name": "default",
			"pixi_version": "0.87.0", "environment_lock_file_hash": "00",
			"detector_virtual_packages": {"__cuda": "12.4"}}`,
	} {
		for _, withHistory := range []bool{false, true} {
			home := filepath.Join(t.TempDir(), "alice")
			env := filepath.Join(home, ".conda", "envs", "e")
			writeRecord(t, env, "openssl", "3.4.0", "h39f12f2_0")
			testutil.WriteFile(t, filepath.Join(env, condaMetaDir, pixiMarker), marker)
			if withHistory {
				testutil.WriteFile(t, filepath.Join(env, historyFile), history)
			}
			rows := run(t, roster(map[string]string{"alice": home}), table.QueryContext{})
			got, warned := packages(rows), warnings(rows)
			if len(got) != 1 || got[0] != "openssl@3.4.0 home_location  0" || len(warned) != 1 ||
				!strings.HasPrefix(warned[0], pixiMarkerFile+": ") {
				t.Errorf("%s, history %v: packages %q, warnings %q, want openssl with no linked_by, "+
					"incomplete, and the marker finding", name, withHistory, got, warned)
			}
		}
	}
	if runtime.GOOS == "windows" {
		return
	}
	home := filepath.Join(t.TempDir(), "alice")
	env := filepath.Join(home, ".conda", "envs", "linked")
	writeRecord(t, env, "openssl", "3.4.0", "h39f12f2_0")
	testutil.WriteFile(t, filepath.Join(env, historyFile), history)
	testutil.WriteFile(t, filepath.Join(env, condaMetaDir, "marker.txt"), pixiMarkerJSON)
	if err := os.Symlink("marker.txt", filepath.Join(env, condaMetaDir, pixiMarker)); err != nil {
		t.Fatal(err)
	}
	rows := run(t, roster(map[string]string{"alice": home}), table.QueryContext{})
	if got := packages(rows); len(got) != 1 || got[0] != "openssl@3.4.0 home_location  0" {
		t.Errorf("refused marker: packages %q, want openssl with no linked_by and incomplete", got)
	}
}

// TestAHistoryNotUTF8LeavesLinkedByEmpty: a history conda cannot decode is a finding, and
// establishes no tool.
func TestAHistoryNotUTF8LeavesLinkedByEmpty(t *testing.T) {
	noSystem(t)
	home := filepath.Join(t.TempDir(), "alice")
	env := filepath.Join(home, ".conda", "envs", "e")
	writeRecord(t, env, "openssl", "3.4.0", "h39f12f2_0")
	testutil.WriteFile(t, filepath.Join(env, historyFile), "==> 2026-12-01 16:40:02 <==\n"+
		createdFirst+"# cmd: /opt/bin/conda install openssl \xff\n# conda version: 26.11.0\n"+
		"+conda-forge/osx-arm64::openssl-3.4.0-h39f12f2_0\n")
	rows := run(t, roster(map[string]string{"alice": home}), table.QueryContext{})
	got, warned := packages(rows), warnings(rows)
	if len(got) != 1 || got[0] != "openssl@3.4.0 home_location  0" || len(warned) != 1 ||
		!strings.HasPrefix(warned[0], historyFile+": ") {
		t.Errorf("packages %q, warnings %q, want openssl with no linked_by, incomplete, and the "+
			"history finding", got, warned)
	}
}

// TestAHistoryVersionCondaDoesNotWriteIsCounted: a revision whose conda version is not one conda
// writes, such as `1!!2`, does not establish linked_by, and the package it linked is counted.
func TestAHistoryVersionCondaDoesNotWriteIsCounted(t *testing.T) {
	noSystem(t)
	home := filepath.Join(t.TempDir(), "alice")
	env := filepath.Join(home, ".conda", "envs", "e")
	writeRecord(t, env, "openssl", "3.4.0", "0")
	testutil.WriteFile(t, filepath.Join(env, historyFile), "==> 2026-12-01 16:40:02 <==\n"+
		createdFirst+"# cmd: conda install openssl\n# conda version: 1!!2\n+openssl-3.4.0-0\n")
	rows := run(t, roster(map[string]string{"alice": home}), table.QueryContext{})
	got, warned := packages(rows), warnings(rows)
	if len(got) != 1 || got[0] != "openssl@3.4.0 home_location  0" || len(warned) != 1 ||
		!strings.HasPrefix(warned[0], historyFile+": ") || !strings.Contains(warned[0], "not one conda writes") ||
		!strings.HasSuffix(warned[0], "[count=1]") {
		t.Errorf("packages %q, warnings %q, want openssl with no linked_by, incomplete and counted",
			got, warned)
	}
}

// TestAChannelCondaDerivesIsCounted: a record with a null channel, whose channel conda derives
// from its download URL, is listed without a channel and leaves its environment incomplete, and a
// legacy record's schannel is its channel.
func TestAChannelCondaDerivesIsCounted(t *testing.T) {
	noSystem(t)
	home := filepath.Join(t.TempDir(), "alice")
	env := filepath.Join(home, ".conda", "envs", "e")
	testutil.WriteFile(t, filepath.Join(env, condaMetaDir, "zlib-1.3.1-h8359307_2.json"),
		`{"name": "zlib", "version": "1.3.1", "build": "h8359307_2", "build_number": 2,
		  "subdir": "osx-arm64", "channel": null,
		  "url": "https://conda.anaconda.org/conda-forge/osx-arm64/zlib-1.3.1-h8359307_2.conda"}`)
	legacy := filepath.Join(home, ".conda", "envs", "legacy")
	testutil.WriteFile(t, filepath.Join(legacy, condaMetaDir, "openssl-3.4.0-h39f12f2_0.json"),
		`{"name": "openssl", "version": "3.4.0", "build": "h39f12f2_0", "build_number": 0,
		  "subdir": "osx-arm64", "schannel": "conda-forge"}`)
	rows := run(t, roster(map[string]string{"alice": home}), table.QueryContext{})
	want := []string{"openssl@3.4.0 home_location  1", "zlib@1.3.1 home_location  0"}
	if got := packages(rows); !reflect.DeepEqual(got, want) {
		t.Errorf("packages = %q, want %q", got, want)
	}
	for _, r := range rows {
		if r["package_name"] == "openssl" && r["channel"] != "conda-forge" {
			t.Errorf("legacy record channel = %q, want its schannel, conda-forge", r["channel"])
		}
		if r["package_name"] == "zlib" && r["channel"] != "" {
			t.Errorf("null channel = %q, want it empty rather than derived from the url", r["channel"])
		}
	}
	if got := warnings(rows); len(got) != 1 || !strings.Contains(got[0], "state no channel") {
		t.Errorf("warnings = %q, want the derived channel counted", got)
	}
}

// TestANamedSystemPathGetsOnlyTheStopThatAffectedIt: a named system environment read in full and
// then trimmed by the output cap gets the cap finding alone, whether or not one of its rows was
// kept, and the environment a cancellation stopped in, which the cap trimmed too, gets both.
func TestANamedSystemPathGetsOnlyTheStopThatAffectedIt(t *testing.T) {
	for _, keepOne := range []bool{false, true} {
		root := t.TempDir()
		base := filepath.Join("opt", "miniconda3")
		systemAt(t, root, base)
		first, second := filepath.Join(root, base, envsDir, "a"), filepath.Join(root, base, envsDir, "b")
		writeRecord(t, first, "aaa", "1.0", "0")
		if keepOne {
			writeRecord(t, first, "aab", "1.0", "0")
		}
		testutil.WriteFile(t, filepath.Join(first, historyFile), "==> 2026-12-01 16:40:02 <==\n"+
			createdFirst+"# cmd: micromamba install aaa\n# conda version: 3.8.0\n+conda-forge/osx-arm64::aaa-1.0-0\n")
		writeRecord(t, second, "bbb", "1.0", "0")
		named := map[string]struct{}{first: {}, second: {}}
		deadline := time.Now().Add(time.Minute)
		all, _ := newQuery(named).systemRows(context.Background(), deadline,
			projectscan.Limits{Rows: maxRows, Bytes: maxOutputBytes})
		linked, sizes := false, 0
		for _, r := range all {
			if r.ProjectPath == first && r.Entry.Listed() {
				sizes += scanner.RowBytes(r, fsscan.UserHome{})
				linked = linked || (r.Entry.Name == "aaa" && r.Entry.LinkedBy == linkedByMamba)
			}
		}
		if !linked {
			t.Fatalf("rows = %+v, want aaa linked by mamba", all)
		}
		// The reads charge a row without its linked_by, and the cap keeps one with it, so a cap one
		// byte short of a's rows lets the reads go on into b, and trims a: its only row, or the
		// second of its two.
		ctx, cancel := context.WithCancel(context.Background())
		onReadClosed(t, func(name string) {
			if name == "bbb-1.0-0.json" {
				cancel()
			}
		})
		rows, _ := newQuery(named).systemRows(ctx, deadline,
			projectscan.Limits{Rows: maxRows, Bytes: sizes - 1})
		cancel()
		codes, kept := make(map[string][]warnCode), 0
		for _, r := range rows {
			if r.NamedPath && r.Warning.Code != "" {
				codes[r.ProjectPath] = append(codes[r.ProjectPath], r.Warning.Code)
			}
			if r.ProjectPath == first && r.Entry.Listed() {
				kept++
			}
		}
		want := map[string][]warnCode{first: {warnSystemOutputSize},
			second: {warnSystemCancelled, warnSystemOutputSize}}
		if !reflect.DeepEqual(codes, want) || kept != countRows(all, first)-1 {
			t.Errorf("a's rows kept %d of %d: findings at named paths = %q, want %q", kept,
				countRows(all, first), codes, want)
		}
	}
}

// countRows returns how many package rows in rows have path as their project_path.
func countRows(rows []row, path string) int {
	count := 0
	for _, r := range rows {
		if r.ProjectPath == path && r.Entry.Listed() {
			count++
		}
	}
	return count
}

// TestANamedSystemPathAlwaysHasARow: a project_path constraint naming a system environment gets a
// row carrying that path when the cap or a cancellation left it unread, when its base location
// or the environment is a refused link, and when it is absent, never the warning that the path is
// in no scanned home.
func TestANamedSystemPathAlwaysHasARow(t *testing.T) {
	root := t.TempDir()
	base := filepath.Join("opt", "miniconda3")
	systemAt(t, root, base)
	named := filepath.Join(root, base)
	writeRecord(t, named, "conda", "26.11.0", "py312hca03da5_0")
	at := func(rows []row, path string, code warnCode) bool {
		for _, r := range rows {
			if r.ProjectPath == path && r.NamedPath && r.Warning.Code == code {
				return true
			}
		}
		return false
	}
	q := newQuery(map[string]struct{}{named: {}})
	deadline := time.Now().Add(time.Minute)
	rows, _ := q.systemRows(context.Background(), deadline, projectscan.Limits{Rows: 0, Bytes: maxOutputBytes})
	if !at(rows, named, warnSystemRowLimit) {
		t.Errorf("no rows left: rows = %+v, want the row cap at %s", rows, named)
	}
	cancelled, cancel := context.WithCancel(context.Background())
	cancel()
	rows, _ = newQuery(map[string]struct{}{named: {}}).systemRows(cancelled, deadline,
		projectscan.Limits{Rows: maxRows, Bytes: maxOutputBytes})
	if !at(rows, named, warnSystemCancelled) {
		t.Errorf("cancelled: rows = %+v, want the cancellation at %s", rows, named)
	}
	absentEnv := filepath.Join(named, envsDir, "gone")
	home := filepath.Join(t.TempDir(), "alice")
	if err := os.MkdirAll(home, 0o755); err != nil {
		t.Fatal(err)
	}
	outside := func(rows []map[string]string) bool {
		for _, r := range rows {
			if strings.Contains(r["warning"], "not inside the home of any account") {
				return true
			}
		}
		return false
	}
	result := run(t, roster(map[string]string{"alice": home}), constrained("project_path", absentEnv))
	if got := warnings(result); outside(result) || len(got) != 1 || !strings.Contains(got[0], "envs directory") {
		t.Errorf("absent environment: warnings %q, want only that no row matches it", got)
	}
	if runtime.GOOS == "windows" {
		return
	}
	real := filepath.Join(root, "real")
	writeRecord(t, real, "zlib", "1.3.1", "h8359307_2")
	if err := os.MkdirAll(filepath.Join(named, envsDir), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(real, filepath.Join(named, envsDir, "linked")); err != nil {
		t.Fatal(err)
	}
	linked := filepath.Join(named, envsDir, "linked")
	result = run(t, roster(map[string]string{"alice": home}), constrained("project_path", linked))
	if outside(result) || !strings.Contains(strings.Join(warnings(result), "\n"), "symbolic link") {
		t.Errorf("linked environment: warnings %q, want the refused link and no outside-homes row",
			warnings(result))
	}
	moved := filepath.Join(root, "moved")
	if err := os.Rename(named, moved); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(moved, named); err != nil {
		t.Fatal(err)
	}
	env := filepath.Join(named, envsDir, "ml")
	writeRecord(t, filepath.Join(moved, envsDir, "ml"), "numpy", "2.1.3", "py312h0")
	result = run(t, roster(map[string]string{"alice": home}), constrained("project_path", env))
	var at2 []string
	for _, r := range result {
		if r["project_path"] == env {
			at2 = append(at2, r["warning"])
		}
	}
	if outside(result) || len(at2) != 1 || !strings.Contains(at2[0], "symbolic link") {
		t.Errorf("linked base: rows at %s = %q, all warnings %q, want the base's refused link",
			env, at2, warnings(result))
	}
}

// TestACondaMetaThatIsAFileIsAFinding: a conda-meta that is a regular file is a prefix conda
// reads and fails to list, so it is a finding rather than no environment.
func TestACondaMetaThatIsAFileIsAFinding(t *testing.T) {
	noSystem(t)
	home := filepath.Join(t.TempDir(), "alice")
	testutil.WriteFile(t, filepath.Join(home, "miniforge3", condaMetaDir), "not a directory")
	rows := run(t, roster(map[string]string{"alice": home}), table.QueryContext{})
	if got := warnings(rows); len(got) != 1 || !strings.HasPrefix(got[0], condaMetaDir+": ") {
		t.Errorf("warnings = %q, want one finding about conda-meta", got)
	}
}

// TestARefusedBaseInTheEnvironmentsListIsReportedOnce: a base location that is a refused link,
// which environments.txt also records, has one finding.
func TestARefusedBaseInTheEnvironmentsListIsReportedOnce(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("creating a symbolic link needs a privilege on Windows")
	}
	noSystem(t)
	home := filepath.Join(t.TempDir(), "alice")
	real := filepath.Join(home, "real")
	writeRecord(t, real, "openssl", "3.4.0", "h39f12f2_0")
	base := filepath.Join(home, "miniforge3")
	if err := os.Symlink(real, base); err != nil {
		t.Fatal(err)
	}
	testutil.WriteFile(t, filepath.Join(home, ".conda", "environments.txt"), base+"\n")
	rows := run(t, roster(map[string]string{"alice": home}), table.QueryContext{})
	if got := warnings(rows); len(got) != 1 || !strings.Contains(got[0], "symbolic link") {
		t.Errorf("warnings = %q, want one refused link", got)
	}
}

// TestADirectoryWithNoCondaMetaIsNotKept: a directory with no conda-meta is no environment, and is
// not kept among the directories read, and an environment found again is read once.
func TestADirectoryWithNoCondaMetaIsNotKept(t *testing.T) {
	home := filepath.Join(t.TempDir(), "alice")
	if err := os.MkdirAll(filepath.Join(home, "empty"), 0o755); err != nil {
		t.Fatal(err)
	}
	writeRecord(t, filepath.Join(home, "env"), "zlib", "1.3.1", "h8359307_2")
	var ids identities
	read := func(rel string) []row {
		rows, _ := environmentRows(home, "", fsscan.ClassNone, environment{rel: rel,
			abs: filepath.Join(home, rel), source: sourceHomeLocation}, func() bool { return true },
			&ids, &budget{rows: maxRows, bytes: maxOutputBytes})
		return rows
	}
	if rows := read("empty"); len(rows) != 0 || len(ids.keys)+len(ids.others) != 0 {
		t.Errorf("empty: rows %+v, identities %+v, want none kept", rows, ids)
	}
	if rows := read("env"); len(rows) != 1 {
		t.Errorf("env: rows %+v, want one", rows)
	}
	if rows := read(filepath.Join("env", ".", "")); len(rows) != 0 || len(ids.keys)+len(ids.others) != 1 {
		t.Errorf("env again: rows %+v, identities %+v, want it read once", rows, ids)
	}
}

// TestANamedSystemPathNotReadForGetsNoSystemRow: a project_path constraint naming a path at a
// system location that redaction would change, that is longer than any published project_path or
// that is not clean gets no system row, as pkg/projectscan answers it, and nothing below the
// location is opened for it.
func TestANamedSystemPathNotReadForGetsNoSystemRow(t *testing.T) {
	root := t.TempDir()
	base := filepath.Join("opt", "miniconda3")
	systemAt(t, root, base)
	named := filepath.Join(root, base)
	writeRecord(t, named, "conda", "26.11.0", "py312hca03da5_0")
	home := filepath.Join(t.TempDir(), "alice")
	if err := os.MkdirAll(home, 0o755); err != nil {
		t.Fatal(err)
	}
	separator := string(filepath.Separator)
	token := filepath.Join(named, envsDir, "ghp_"+strings.Repeat("a", 36))
	long := filepath.Join(named, envsDir, strings.Repeat("a", 1100))
	unclean := named + separator + envsDir + separator + ".."
	// Each probe at the system root is recorded, so a rejected path that discovery opened before
	// rejecting it fails, and the valid named path is the control that the recorder sees one.
	var probed []string
	probeWith(t, func(probeRoot, rel string) error {
		if probeRoot == root {
			probed = append(probed, rel)
		}
		return fsscan.ProbeProjectDir(probeRoot, rel)
	})
	for _, path := range []string{token, long, unclean} {
		probed = nil
		rows := run(t, roster(map[string]string{"alice": home}), constrained("project_path", path))
		for _, r := range rows {
			if strings.Contains(r["project_path"], "ghp_") || len(r["project_path"]) > 1024 ||
				strings.Contains(r["warning"], "envs directory") || r["package_name"] != "" {
				t.Errorf("%.60s: row %v, want no system row", path, r)
			}
		}
		if len(probed) != 0 {
			t.Errorf("%.60s: probed %q at the system root, want nothing opened", path, probed)
		}
	}
	probed = nil
	if rows := run(t, roster(map[string]string{"alice": home}), constrained("project_path", named)); len(packages(rows)) != 1 || len(probed) == 0 {
		t.Errorf("the named base: packages %q, probes %q, want its package and a probe", packages(rows), probed)
	}
	if got := newQuery(map[string]struct{}{token: {}, long: {}, unclean: {}, named: {}}).pathFilter; !reflect.DeepEqual(got, map[string]struct{}{named: {}}) {
		t.Errorf("pathFilter = %v, want only the clean, unredacted path", got)
	}
}

// TestANamedSystemPathGetsOnlyItsOwnReasons: a refused link beside a named environment in the
// envs directory is not a reason the named base or environment has no rows, and a named
// environment the environment cap left out is answered with the cap, the same one on every run.
func TestANamedSystemPathGetsOnlyItsOwnReasons(t *testing.T) {
	root := t.TempDir()
	base := filepath.Join("opt", "anaconda3")
	systemAt(t, root, base)
	named := filepath.Join(root, base)
	envs := filepath.Join(named, envsDir)
	if err := os.MkdirAll(envs, 0o755); err != nil {
		t.Fatal(err)
	}
	codes := func(rows []row, path string) []warnCode {
		var out []warnCode
		for _, r := range rows {
			if r.ProjectPath == path && r.NamedPath {
				out = append(out, r.Warning.Code)
			}
		}
		return out
	}
	deadline := time.Now().Add(time.Minute)
	limits := projectscan.Limits{Rows: maxRows, Bytes: maxOutputBytes}
	if runtime.GOOS != "windows" {
		real := filepath.Join(root, "real")
		writeRecord(t, real, "zlib", "1.3.1", "h8359307_2")
		if err := os.Symlink(real, filepath.Join(envs, "other")); err != nil {
			t.Fatal(err)
		}
		absent := filepath.Join(envs, "absent")
		rows, _ := newQuery(map[string]struct{}{named: {}, absent: {}}).systemRows(
			context.Background(), deadline, limits)
		for _, path := range []string{named, absent} {
			if got := codes(rows, path); !reflect.DeepEqual(got, []warnCode{warnSystemPathNoRows}) {
				t.Errorf("%s: codes %q, want only %s", path, got, warnSystemPathNoRows)
			}
		}
	}
	filter := make(map[string]struct{})
	for index := range maxEnvironmentsPerHome + 1 {
		path := filepath.Join(envs, fmt.Sprintf("env%04d", index))
		filter[path] = struct{}{}
		if err := os.MkdirAll(filepath.Join(path, condaMetaDir), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	for range 3 {
		rows, _ := newQuery(filter).systemRows(context.Background(), deadline, limits)
		last := filepath.Join(envs, fmt.Sprintf("env%04d", maxEnvironmentsPerHome))
		if got := codes(rows, last); !reflect.DeepEqual(got, []warnCode{warnEnvironmentsTruncated}) {
			t.Fatalf("%s: codes %q, want only %s", last, got, warnEnvironmentsTruncated)
		}
		if got := codes(rows, filepath.Join(envs, "env0000")); !reflect.DeepEqual(got, []warnCode{warnSystemPathNoRows}) {
			t.Fatalf("env0000: codes %q, want only %s", got, warnSystemPathNoRows)
		}
	}
}

// TestAConstrainedSystemCapHasNoRowAtEnvs: with a project_path constraint, the cap on a system
// location's environments is reported at each named environment it left out, and not also at
// the envs directory, which the constraint may name and which is answered as nothing read.
func TestAConstrainedSystemCapHasNoRowAtEnvs(t *testing.T) {
	root := t.TempDir()
	base := filepath.Join("opt", "anaconda3")
	systemAt(t, root, base)
	envs := filepath.Join(root, base, envsDir)
	if err := os.MkdirAll(envs, 0o755); err != nil {
		t.Fatal(err)
	}
	filter := map[string]struct{}{envs: {}}
	for index := range maxEnvironmentsPerHome + 1 {
		path := filepath.Join(envs, fmt.Sprintf("env%04d", index))
		filter[path] = struct{}{}
		if err := os.MkdirAll(filepath.Join(path, condaMetaDir), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	rows, _ := newQuery(filter).systemRows(context.Background(), time.Now().Add(time.Minute),
		projectscan.Limits{Rows: maxRows, Bytes: maxOutputBytes})
	capped := 0
	for _, r := range rows {
		if r.Warning.Code != warnEnvironmentsTruncated {
			continue
		}
		capped++
		if r.ProjectPath == envs {
			t.Errorf("a cap row at the envs directory: %+v", r)
		}
	}
	if capped != 1 {
		t.Errorf("%d cap rows, want one, at the environment the cap left out", capped)
	}
}

// TestAnEnvironmentInAHomeAndASystemLocationIsListedOnce: an environment at a system location
// that is also in an account's home, such as one whose home is /opt, is listed once, for the
// account, and a project_path constraint naming it is answered by that row alone.
func TestAnEnvironmentInAHomeAndASystemLocationIsListedOnce(t *testing.T) {
	root := t.TempDir()
	systemAt(t, root, filepath.Join("opt", "miniforge3"))
	home := filepath.Join(root, "opt")
	base := filepath.Join(home, "miniforge3")
	writeRecord(t, base, "openssl", "3.4.0", "h39f12f2_0")
	clienter := roster(map[string]string{"alice": home})
	rows := run(t, clienter, table.QueryContext{})
	want := []string{"openssl@3.4.0 home_location  1"}
	if got := packages(rows); !reflect.DeepEqual(got, want) || len(warnings(rows)) != 0 {
		t.Errorf("packages %q, warnings %q, want %q once and no warning", got, warnings(rows), want)
	}
	rows = run(t, clienter, constrained("project_path", base))
	if got := packages(rows); !reflect.DeepEqual(got, want) || len(warnings(rows)) != 0 {
		t.Errorf("project_path = the base: packages %q, warnings %q, want %q and no warning", got,
			warnings(rows), want)
	}
}

// TestAnUnreadableEnvironmentFoundTwiceIsReportedOnce: an environment whose conda-meta is a file,
// in a project's .pixi/envs and recorded in environments.txt, has one finding, under the project.
func TestAnUnreadableEnvironmentFoundTwiceIsReportedOnce(t *testing.T) {
	noSystem(t)
	home := filepath.Join(t.TempDir(), "alice")
	project := filepath.Join(home, "app")
	env := filepath.Join(project, ".pixi", "envs", "default")
	testutil.WriteFile(t, filepath.Join(env, condaMetaDir), "not a directory")
	writeClaudeProjects(t, home, project)
	testutil.WriteFile(t, filepath.Join(home, environmentsListFile), env+"\n")
	rows := run(t, roster(map[string]string{"alice": home}), table.QueryContext{})
	var found []string
	for _, r := range rows {
		if r["warning"] != "" {
			found = append(found, r["source"]+" "+r["warning"])
		}
	}
	if len(found) != 1 || !strings.HasPrefix(found[0], sourceProject+" "+condaMetaDir+": ") {
		t.Errorf("findings = %q, want one about conda-meta under the project", found)
	}
}

// TestEnvironmentsWhoseNamesDifferInCaseAreEachKept: two directories whose names differ only in
// case, which a case-sensitive directory holds, are two environments, and one path is kept once.
// On Windows, path keys folded case before.
func TestEnvironmentsWhoseNamesDifferInCaseAreEachKept(t *testing.T) {
	found := newEnvironmentSet(t.TempDir(), nil)
	found.add(filepath.Join(envsDir, "ml"), sourceHomeLocation)
	found.add(filepath.Join(envsDir, "ML"), sourceHomeLocation)
	found.add(filepath.Join(envsDir, "ml"), sourceHomeLocation)
	if len(found.environments) != 2 {
		t.Errorf("environments = %+v, want ml and ML", found.environments)
	}
}

// TestANamedHomeEnvironmentPastTheListingCapIsRead: a project_path constraint naming a home
// environment that the 1,000-entry envs listing leaves out reads it by name.
func TestANamedHomeEnvironmentPastTheListingCapIsRead(t *testing.T) {
	noSystem(t)
	home := filepath.Join(t.TempDir(), "alice")
	envs := filepath.Join(home, ".pixi", "envs")
	for index := range maxEnvironmentDirs + 5 {
		if err := os.MkdirAll(filepath.Join(envs, fmt.Sprintf("env%04d", index)), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	listed, _, truncated, err := fsscan.ListSubdirNames(home, filepath.Join(".pixi", "envs"),
		maxEnvironmentDirs)
	if err != nil || !truncated {
		t.Fatalf("listing: truncated %v, err %v, want it cut", truncated, err)
	}
	kept := make(map[string]struct{}, len(listed))
	for _, name := range listed {
		kept[name] = struct{}{}
	}
	target := ""
	for index := range maxEnvironmentDirs + 5 {
		if name := fmt.Sprintf("env%04d", index); target == "" {
			if _, in := kept[name]; !in {
				target = filepath.Join(envs, name)
			}
		}
	}
	writeRecord(t, target, "openssl", "3.4.0", "h39f12f2_0")
	rows := run(t, roster(map[string]string{"alice": home}), constrained("project_path", target))
	want := []string{"openssl@3.4.0 home_location  1"}
	if got := packages(rows); !reflect.DeepEqual(got, want) || len(warnings(rows)) != 0 {
		t.Errorf("packages %q, warnings %q, want %q and no warning", got, warnings(rows), want)
	}
}

// TestANamedEnvironmentInARefusedEnvsDirectoryIsNotOpened: a project_path constraint naming an
// environment in an envs directory on a network filesystem gets that finding, and nothing in the
// envs directory is opened, at a system location and in a home.
func TestANamedEnvironmentInARefusedEnvsDirectoryIsNotOpened(t *testing.T) {
	root := t.TempDir()
	base := filepath.Join("opt", "miniconda3")
	systemAt(t, root, base)
	writeRecord(t, filepath.Join(root, base), "conda", "26.11.0", "py312hca03da5_0")
	home := filepath.Join(t.TempDir(), "alice")
	if err := os.MkdirAll(filepath.Join(home, "miniforge3"), 0o755); err != nil {
		t.Fatal(err)
	}
	refused := []string{filepath.Join(base, envsDir), filepath.Join("miniforge3", envsDir)}
	var inside []string
	probeWith(t, func(probeRoot, rel string) error {
		for _, dir := range refused {
			if rel == dir {
				return fsscan.ErrNetworkFilesystem
			}
			if strings.HasPrefix(rel, dir+string(filepath.Separator)) {
				inside = append(inside, rel)
			}
		}
		return fsscan.ProbeProjectDir(probeRoot, rel)
	})
	// pkg/projectscan probes a named path inside a home itself, which is not this table's read.
	for _, testCase := range []struct {
		named  string
		probes int
	}{{filepath.Join(root, base, envsDir, "ml"), 0}, {filepath.Join(home, "miniforge3", envsDir, "ml"), 1}} {
		named := testCase.named
		inside = nil
		rows := run(t, roster(map[string]string{"alice": home}), constrained("project_path", named))
		var at []string
		for _, r := range rows {
			if r["project_path"] == named {
				at = append(at, r["warning"])
			}
		}
		if len(inside) != testCase.probes || len(at) != 1 ||
			!strings.Contains(at[0], "network or userspace filesystem") {
			t.Errorf("%s: opened %q, rows at it %q, want nothing opened and the stored-elsewhere finding",
				named, inside, at)
		}
	}
}

// TestACheckedNamedSystemPathIsNotAnsweredByALaterCap: a named system location found absent, and a
// named environment read with no rows, before the row cap stopped another named environment, are
// answered as having no rows, not with the cap. The named environment the cap cut keeps its row,
// incomplete, and gets the cap at its own path, as the cap finding has no project_path.
func TestACheckedNamedSystemPathIsNotAnsweredByALaterCap(t *testing.T) {
	root := t.TempDir()
	absent, present := filepath.Join("opt", "anaconda3"), filepath.Join("opt", "miniconda3")
	systemAt(t, root, absent, present)
	full := filepath.Join(root, present, envsDir, "full")
	writeRecord(t, full, "aaa", "1.0", "0")
	writeRecord(t, full, "bbb", "1.0", "0")
	empty := filepath.Join(root, present, envsDir, "empty")
	if err := os.MkdirAll(empty, 0o755); err != nil {
		t.Fatal(err)
	}
	named := map[string]struct{}{filepath.Join(root, absent): {}, empty: {}, full: {}}
	rows, _ := newQuery(named).systemRows(context.Background(), time.Now().Add(time.Minute),
		projectscan.Limits{Rows: 1, Bytes: maxOutputBytes})
	got := make(map[string][]warnCode)
	var packages []row
	for _, r := range rows {
		if r.NamedPath {
			got[r.ProjectPath] = append(got[r.ProjectPath], r.Warning.Code)
		}
		if r.Entry.Name != "" {
			packages = append(packages, r)
		}
	}
	want := map[string][]warnCode{filepath.Join(root, absent): {warnSystemPathNoRows},
		empty: {warnSystemPathNoRows}, full: {warnSystemRowLimit}}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("named path rows = %v, want %v", got, want)
	}
	if len(packages) != 1 || packages[0].Entry.Name != "aaa" || packages[0].ProjectPath != full ||
		packages[0].ScanComplete {
		t.Errorf("package rows = %+v, want only aaa at %s, incomplete", packages, full)
	}
}

// createdFirst is a revision conda wrote creating the environment with a package no test lists,
// and the start of the next revision's header, so a test's own revision after it is not conda's
// first, which establishes no tool, see parseHistory.
const createdFirst = "# cmd: /bin/conda create -n env base0\n# conda version: 26.11.0\n" +
	"+conda-forge/noarch::base0-1.0-0\n==> 2026-12-01 16:40:01 <==\n"

// TestAHistoryLineNotNamingTheRecordHasNoTool: linked_by is reported only for a history line that
// spells the record's channel and subdir, `<channel>/<subdir>`, or conda's canonical name with its
// default configuration. A line naming another subdir, another channel, no subdir or no channel
// may be about another build of the same name, version and build, so linked_by is empty. The
// history was read in full, so the row is complete, with no warning.
func TestAHistoryLineNotNamingTheRecordHasNoTool(t *testing.T) {
	noSystem(t)
	home := filepath.Join(t.TempDir(), "alice")
	for _, test := range []struct{ channel, line, want string }{
		{"", "+conda-forge/linux-64::demo-1.0-0", "demo@1.0 home_location  1"},
		{"", "+https://conda.anaconda.org/conda-forge/win-64::demo-1.0-0", "demo@1.0 home_location  1"},
		{"", "+conda-forge/osx-arm64::demo-1.0-0", "demo@1.0 home_location mamba 1"},
		{"", "+https://conda.anaconda.org/conda-forge/osx-arm64::demo-1.0-0", "demo@1.0 home_location mamba 1"},
		{"", "+conda-forge::demo-1.0-0", "demo@1.0 home_location  1"},
		{"", "+pkgs/main::demo-1.0-0", "demo@1.0 home_location  1"},
		{"", "+pkgs/main/osx-arm64::demo-1.0-0", "demo@1.0 home_location  1"},
		{"", "+bioconda/osx-arm64::demo-1.0-0", "demo@1.0 home_location  1"},
		{"", "+conda-forge/linux-riscv32::demo-1.0-0", "demo@1.0 home_location  1"},
		{"", "+conda-forge/label/dev::demo-1.0-0", "demo@1.0 home_location  1"},
		{"", "+https://conda.anaconda.org/conda-forge/::demo-1.0-0", "demo@1.0 home_location  1"},
		{"", "+https://conda.anaconda.org/conda-forge/osx-arm64/::demo-1.0-0", "demo@1.0 home_location  1"},
		{"", "+defaults/osx-arm64::demo-1.0-0", "demo@1.0 home_location  1"},
		{"", "+demo-1.0-0", "demo@1.0 home_location  1"},
		{"https://repo.anaconda.com/pkgs/main", "+defaults/osx-arm64::demo-1.0-0", "demo@1.0 home_location mamba 1"},
		{"https://repo.anaconda.com/pkgs/main", "+pkgs/main/osx-arm64::demo-1.0-0", "demo@1.0 home_location  1"},
		{"https://repo.example.com/conda-forge", "+https://repo.example.com/conda-forge/osx-arm64::demo-1.0-0",
			"demo@1.0 home_location mamba 1"},
		{"https://repo.example.com/conda-forge", "+conda-forge/osx-arm64::demo-1.0-0", "demo@1.0 home_location  1"},
		{"https://conda.anaconda.org/conda-forge/label/dev", "+conda-forge/label/dev/osx-arm64::demo-1.0-0",
			"demo@1.0 home_location mamba 1"},
		// A channel with a `/` is not matched exactly, as the line may be for another platform.
		{"conda-forge/label/dev", "+conda-forge/label/dev::demo-1.0-0", "demo@1.0 home_location  1"},
		{"pkgs/main", "+pkgs/main::demo-1.0-0", "demo@1.0 home_location  1"},
		{"https://repo.example.com/conda-forge", "+https://repo.example.com/conda-forge::demo-1.0-0",
			"demo@1.0 home_location  1"},
		{"conda-forge/label/dev", "+conda-forge/label/dev/osx-arm64::demo-1.0-0", "demo@1.0 home_location mamba 1"},
	} {
		env := filepath.Join(home, ".conda", "envs", "e")
		if err := os.RemoveAll(env); err != nil {
			t.Fatal(err)
		}
		writeRecord(t, env, "demo", "1.0", "0")
		if test.channel != "" {
			path := filepath.Join(env, condaMetaDir, "demo-1.0-0.json")
			testutil.WriteFile(t, path, `{"name": "demo", "version": "1.0", "build": "0", "build_number": 0,
			  "channel": "`+test.channel+`", "subdir": "osx-arm64", "files": []}`)
			backdate(t, path)
		}
		testutil.WriteFile(t, filepath.Join(env, historyFile), "==> 2026-12-01 16:40:02 <==\n"+
			createdFirst+"# cmd: micromamba install demo\n# conda version: 3.8.0\n"+test.line+"\n")
		rows := run(t, roster(map[string]string{"alice": home}), table.QueryContext{})
		got, warned := packages(rows), warnings(rows)
		if len(got) != 1 || got[0] != test.want || len(warned) != 0 {
			t.Errorf("channel %q, %s: packages %q, warnings %q, want %q", test.channel, test.line, got, warned, test.want)
		}
	}
}

// TestALibmambaLineNamesTheRecordsChannelExactly: mamba 2 writes the channel name it writes in the
// record, with no subdir, in its history line, which establishes mamba for that record only.
func TestALibmambaLineNamesTheRecordsChannelExactly(t *testing.T) {
	noSystem(t)
	home := filepath.Join(t.TempDir(), "alice")
	mamba := "# cmd: micromamba install demo\n# conda version: 3.8.0\n"
	for _, test := range []struct{ head, line, want string }{
		{mamba, "+conda-forge::demo-1.0-0", "demo@1.0 home_location mamba 1"},
		{mamba, "+conda-forge/osx-arm64::demo-1.0-0", "demo@1.0 home_location mamba 1"},
		{mamba, "+bioconda::demo-1.0-0", "demo@1.0 home_location  1"},
		{mamba, "+https://conda.anaconda.org/conda-forge::demo-1.0-0", "demo@1.0 home_location  1"},
	} {
		env := filepath.Join(home, ".conda", "envs", "e")
		if err := os.RemoveAll(env); err != nil {
			t.Fatal(err)
		}
		path := filepath.Join(env, condaMetaDir, "demo-1.0-0.json")
		testutil.WriteFile(t, path, `{"name": "demo", "version": "1.0", "build": "0", "build_number": 0,
		  "channel": "conda-forge", "subdir": "osx-arm64", "files": []}`)
		backdate(t, path)
		testutil.WriteFile(t, filepath.Join(env, historyFile), "==> 2026-12-01 16:40:02 <==\n"+test.head+
			test.line+"\n")
		rows := run(t, roster(map[string]string{"alice": home}), table.QueryContext{})
		got, warned := packages(rows), warnings(rows)
		if len(got) != 1 || got[0] != test.want || len(warned) != 0 {
			t.Errorf("%q in %q: packages %q, warnings %q, want %q", test.line, test.head, got, warned, test.want)
		}
	}
}

// TestALibmambaLineNamesTheRecordsDownloadURL: mamba 2 writes the channel's name in the record and
// the channel's platform URL, the directory of the record's download URL, in the history line, as
// `micromamba create -c conda-forge` does, which establishes mamba. A line naming the directory of
// another URL, a URL that is not for the record's subdir or its package file, and the same line in
// a revision conda's History class wrote do not.
func TestALibmambaLineNamesTheRecordsDownloadURL(t *testing.T) {
	noSystem(t)
	home := filepath.Join(t.TempDir(), "alice")
	const forge = "https://conda.anaconda.org/conda-forge/"
	for _, test := range []struct{ version, line, url, want string }{
		{"3.8.0", forge + "osx-arm64", forge + "osx-arm64/demo-1.0-0.conda", "demo@1.0 home_location mamba 1"},
		{"3.8.0", forge + "osx-arm64", forge + "osx-arm64/demo-1.0-0.tar.bz2", "demo@1.0 home_location mamba 1"},
		{"3.8.0", "https://conda.anaconda.org/bioconda/osx-arm64", forge + "osx-arm64/demo-1.0-0.conda",
			"demo@1.0 home_location  1"},
		{"3.8.0", forge + "linux-64", forge + "linux-64/demo-1.0-0.conda", "demo@1.0 home_location  1"},
		{"3.8.0", forge + "osx-arm64", forge + "osx-arm64/other-1.0-0.conda", "demo@1.0 home_location  1"},
		{"26.11.0", forge + "osx-arm64", forge + "osx-arm64/demo-1.0-0.conda", "demo@1.0 home_location  1"},
	} {
		env := filepath.Join(home, ".conda", "envs", "e")
		if err := os.RemoveAll(env); err != nil {
			t.Fatal(err)
		}
		path := filepath.Join(env, condaMetaDir, "demo-1.0-0.json")
		testutil.WriteFile(t, path, `{"name": "demo", "version": "1.0", "build": "0", "build_number": 0,
		  "channel": "conda-forge", "subdir": "osx-arm64", "url": "`+test.url+`", "files": []}`)
		backdate(t, path)
		testutil.WriteFile(t, filepath.Join(env, historyFile), "==> 2026-12-01 16:40:02 <==\n"+
			"# cmd: micromamba create -n e -c conda-forge demo\n# conda version: "+test.version+"\n+"+
			test.line+"::demo-1.0-0\n")
		rows := run(t, roster(map[string]string{"alice": home}), table.QueryContext{})
		got := packages(rows)
		if len(got) != 1 || got[0] != test.want || len(warnings(rows)) != 0 {
			t.Errorf("version %s, line %s, url %s: packages %q, warnings %q, want %q", test.version,
				test.line, test.url, got, warnings(rows), test.want)
		}
	}
}

// TestARecordWithNoReportedSubdirHasNoTool: a record whose subdir is absent, null, empty or a
// value this table does not report gets no linked_by from any history line, a local channel's
// line that states no subdir included, as the line may be about a build for another platform. The
// row is incomplete for the subdir, not for linked_by. A record whose channel is the same local channel the line names is no
// exception.
func TestARecordWithNoReportedSubdirHasNoTool(t *testing.T) {
	noSystem(t)
	for _, testCase := range []struct{ subdir, channel, recordChannel string }{
		{``, "conda-forge/linux-64", ""},
		{``, "https://conda.anaconda.org/conda-forge/", ""},
		{`, "subdir": null`, "https://conda.anaconda.org/conda-forge/", ""},
		{`, "subdir": "OSX ARM"`, "https://conda.anaconda.org/conda-forge/", ""},
		{`, "subdir": ""`, "file:///home/alice/conda-bld", ""},
		{``, "/home/alice/conda-bld", ""},
		{`, "subdir": "INVALID_SUBDIR"`, "file:///home/alice/conda-bld/other", ""},
		{``, "conda-forge", ""},
		{``, "file:///home/alice/conda-bld", "file:///home/alice/conda-bld"},
		{`, "subdir": ""`, "file:///home/alice/conda-bld", "file:///home/alice/conda-bld"},
		{``, "/home/alice/conda-bld", "/home/alice/conda-bld"},
	} {
		recordChannel := testCase.recordChannel
		if recordChannel == "" {
			recordChannel = "conda-forge"
		}
		home := filepath.Join(t.TempDir(), "alice")
		env := filepath.Join(home, ".conda", "envs", "e")
		testutil.WriteFile(t, filepath.Join(env, condaMetaDir, "demo-1.0-0.json"),
			`{"name": "demo", "version": "1.0", "build": "0", "build_number": 0, "channel": "`+recordChannel+`"`+
				testCase.subdir+`}`)
		backdate(t, filepath.Join(env, condaMetaDir, "demo-1.0-0.json"))
		testutil.WriteFile(t, filepath.Join(env, historyFile), "==> 2026-12-01 16:40:02 <==\n"+
			createdFirst+"# cmd: micromamba install demo\n# conda version: 3.8.0\n+"+testCase.channel+"::demo-1.0-0\n")
		rows := run(t, roster(map[string]string{"alice": home}), table.QueryContext{})
		got, warned := packages(rows), strings.Join(warnings(rows), "\n")
		if len(got) != 1 || got[0] != "demo@1.0 home_location  0" || !strings.Contains(warned, "subdir") {
			t.Errorf("record subdir %q, channel %q, line %q: packages %q, warnings %q, want linked_by "+
				"withheld and the subdir counted", testCase.subdir, recordChannel, testCase.channel, got, warned)
		}
	}
}

// TestALinkByAToolThatWritesNoHistoryIsNotConda: conda's History class writes the difference
// between the history's state and the records the prefix holds, so a package a tool that writes no
// history linked between two conda revisions gets a `+` line, its only one, in the next conda
// revision, beside the package that revision linked. Neither establishes conda, so both are
// withheld. The history was read in full, so the rows are complete.
func TestALinkByAToolThatWritesNoHistoryIsNotConda(t *testing.T) {
	noSystem(t)
	home := filepath.Join(t.TempDir(), "alice")
	env := filepath.Join(home, ".conda", "envs", "e")
	for _, name := range []string{"zlib", "demo", "xz"} {
		writeRecord(t, env, name, "1.0", "0")
	}
	testutil.WriteFile(t, filepath.Join(env, historyFile), "==> 2026-12-01 16:40:01 <==\n"+
		"# cmd: /bin/conda create -n e zlib\n# conda version: 26.11.0\n+conda-forge/osx-arm64::zlib-1.0-0\n"+
		"==> 2026-12-01 16:40:02 <==\n# cmd: /bin/conda install xz\n# conda version: 26.11.0\n"+
		"+conda-forge/osx-arm64::demo-1.0-0\n+conda-forge/osx-arm64::xz-1.0-0\n")
	rows := run(t, roster(map[string]string{"alice": home}), table.QueryContext{})
	got, warned := packages(rows), warnings(rows)
	want := []string{"demo@1.0 home_location  1", "xz@1.0 home_location  1", "zlib@1.0 home_location  1"}
	if !reflect.DeepEqual(got, want) || len(warned) != 0 {
		t.Errorf("packages %q, warnings %q, want %q and no warning", got, warned, want)
	}
}

// TestAnEnvironmentReplacedWhileReadWithholdsLinkedBy: when the history read first is gone once
// the records are read, as when another tool removed the environment and created it again, the
// records are not attributed to the history's tool, and the packages are counted. With the
// history unchanged, the same environment establishes linked_by.
func TestAnEnvironmentReplacedWhileReadWithholdsLinkedBy(t *testing.T) {
	noSystem(t)
	for _, replace := range []bool{false, true} {
		home := filepath.Join(t.TempDir(), "alice")
		env := filepath.Join(home, ".conda", "envs", "e")
		writeRecord(t, env, "demo", "1.0", "0")
		history := filepath.Join(env, historyFile)
		testutil.WriteFile(t, history, "==> 2026-12-01 16:40:02 <==\n"+
			createdFirst+"# cmd: micromamba install demo\n# conda version: 3.8.0\n+conda-forge/osx-arm64::demo-1.0-0\n")
		saved := seams
		seams.CloudPlaceholder = func(file *os.File) (bool, error) {
			if replace && filepath.Base(file.Name()) == "demo-1.0-0.json" {
				if err := os.Remove(history); err != nil && !os.IsNotExist(err) {
					t.Error(err)
				}
			}
			return false, nil
		}
		rows := run(t, roster(map[string]string{"alice": home}), table.QueryContext{})
		seams = saved
		got, warned := packages(rows), strings.Join(warnings(rows), "\n")
		want, wantWarned := "demo@1.0 home_location mamba 1", ""
		if replace {
			want = "demo@1.0 home_location  0"
		}
		if len(got) != 1 || got[0] != want || (replace != strings.Contains(warned, "was replaced")) ||
			(!replace && warned != wantWarned) {
			t.Errorf("replaced %v: packages %q, warnings %q, want %q", replace, got, warned, want)
		}
	}
}

// TestARecordWithNaNIsUnsupported: a record json.loads reads only because it states NaN is not
// listed, is counted in conda_records_unsupported rather than as one conda cannot read, and leaves
// its environment incomplete.
func TestARecordWithNaNIsUnsupported(t *testing.T) {
	noSystem(t)
	home := filepath.Join(t.TempDir(), "alice")
	env := filepath.Join(home, ".conda", "envs", "e")
	writeRecord(t, env, "zlib", "1.3.1", "0")
	testutil.WriteFile(t, filepath.Join(env, condaMetaDir, "openssl-3.4.0-h0_0.json"),
		`{"name":"openssl","version":"3.4.0","build":"h0_0","build_number":0,"subdir":NaN,"channel":"conda-forge"}`)
	rows := run(t, roster(map[string]string{"alice": home}), table.QueryContext{})
	got, warned := packages(rows), warnings(rows)
	if len(got) != 1 || got[0] != "zlib@1.3.1 home_location  0" || len(warned) != 1 ||
		!strings.Contains(warned[0], "Python's JSON reader accepts") || !strings.HasSuffix(warned[0], "[count=1]") {
		t.Errorf("packages %q, warnings %q, want zlib incomplete and the record counted as unsupported",
			got, warned)
	}
}

// TestANamedHomeEnvironmentPastTheCapGetsTheCap: a project_path constraint naming more home
// environments than one location reads answers each one the cap left out with the cap, at its
// own path, not with the warning that the path has no rows.
func TestANamedHomeEnvironmentPastTheCapGetsTheCap(t *testing.T) {
	noSystem(t)
	home := filepath.Join(t.TempDir(), "alice")
	envs := filepath.Join(home, "miniforge3", envsDir)
	var named []string
	for index := range maxEnvironmentsPerHome + 1 {
		named = append(named, filepath.Join(envs, fmt.Sprintf("e%04d", index)))
	}
	last := named[len(named)-1]
	writeRecord(t, last, "zlib", "1.3.1", "0")
	for _, path := range named {
		if err := os.MkdirAll(filepath.Join(path, condaMetaDir), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	rows := run(t, roster(map[string]string{"alice": home}), constrained("project_path", named...))
	var atLast []string
	for _, r := range rows {
		if r["project_path"] == last {
			atLast = append(atLast, r["warning"])
		}
	}
	if len(atLast) != 1 || !strings.Contains(atLast[0], "more candidate conda environment") {
		t.Errorf("rows at %s = %q, want only the environments cap", last, atLast)
	}
	// Without a constraint the cap is one row at the home.
	rows = run(t, roster(map[string]string{"alice": home}), table.QueryContext{})
	var capped []string
	for _, r := range rows {
		if strings.Contains(r["warning"], "more candidate conda environment") {
			capped = append(capped, r["project_path"])
		}
	}
	if len(capped) != 1 || capped[0] != home {
		t.Errorf("unconstrained: cap rows at %q, want one at %s", capped, home)
	}
}

// TestAHomeEnvironmentIsOpenedWithoutFollowingALink: a home read as an environment is opened with
// its symbolic link refused, so a link in its place, swapped in after probeDir, is a refused link
// rather than followed, and a home that is a directory is opened and keyed.
func TestAHomeEnvironmentIsOpenedWithoutFollowingALink(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("creating a symbolic link needs a privilege on Windows")
	}
	parent := t.TempDir()
	target := filepath.Join(parent, "elsewhere")
	if err := os.Mkdir(target, 0o700); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(parent, "home")
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
	if _, err := directoryIdentity(link, "."); fsscan.ClassifyError(err) != fsscan.ClassRefusedPath {
		t.Errorf("home that is a link: error %v (%s), want a refused link", err, fsscan.ClassifyError(err))
	}
	if home, err := directoryIdentity(target, "."); err != nil || !home.keyed || !home.info.IsDir() {
		t.Errorf("home that is a directory: %+v, %v, want it opened and keyed", home, err)
	}
	file := filepath.Join(parent, "file")
	testutil.WriteFile(t, file, "x")
	if _, err := directoryIdentity(file, "."); fsscan.ClassifyError(err) != fsscan.ClassNotRegular {
		t.Errorf("home that is a file: error %v, want not regular", err)
	}
}

// TestARootEnvironmentReplacedByAFileIsReplaced: an environment read at its root, as a home is,
// that is a regular file when it is opened again is replaced, as one below its root is, not a
// not_regular read failure that keeps the identity of the directory moved away.
func TestARootEnvironmentReplacedByAFileIsReplaced(t *testing.T) {
	parent := t.TempDir()
	for index, rel := range []string{".", "e"} {
		root := filepath.Join(parent, "root"+strconv.Itoa(index))
		path := filepath.Join(root, rel)
		if err := os.MkdirAll(path, 0o700); err != nil {
			t.Fatal(err)
		}
		first, err := directoryIdentity(root, rel)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.Rename(path, path+".moved"); err != nil {
			t.Fatal(err)
		}
		testutil.WriteFile(t, path, "x")
		if replaced, failure := reopened(root, rel, first); !replaced || failure != nil {
			t.Errorf("rel %q: replaced %v, failure %+v, want replaced", rel, replaced, failure)
		}
	}
}

// TestADirectoryReplacedByAFileWithItsInodeIsReplaced: a directory below root that is removed and
// replaced by a regular file can have its inode reused, as ext4 does, and OpenBeneath opens the
// file without error, so the file is a replacement although its device and inode are the ones
// first opened. The first identity is taken from the file itself, as that reuse gives.
func TestADirectoryReplacedByAFileWithItsInodeIsReplaced(t *testing.T) {
	root := t.TempDir()
	testutil.WriteFile(t, filepath.Join(root, "conda-meta"), "x")
	first, err := directoryIdentity(root, "conda-meta")
	if err != nil {
		t.Fatal(err)
	}
	if replaced, failure := reopened(root, "conda-meta", first); !replaced || failure != nil {
		t.Errorf("replaced %v, failure %+v, want replaced", replaced, failure)
	}
}

// TestAnOpenedEnvironmentHasAKey: an environment directory opened beneath its root has a key, on
// Windows its volume serial number and file index, so identities finds it in one lookup. The same
// directory has the same key, another directory another, and the same directory recorded once
// with a key and once without, as a home read as an environment is, is read once.
func TestAnOpenedEnvironmentHasAKey(t *testing.T) {
	root := t.TempDir()
	for _, name := range []string{"a", "b"} {
		if err := os.MkdirAll(filepath.Join(root, name), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	first, err := directoryIdentity(root, "a")
	if err != nil {
		t.Fatal(err)
	}
	again, _ := directoryIdentity(root, "a")
	other, _ := directoryIdentity(root, "b")
	if !first.keyed || !again.keyed || !other.keyed || first.key != again.key || first.key == other.key {
		t.Fatalf("keys %+v, %+v, %+v, want a, a again and b keyed, a's two equal and b's different",
			first, again, other)
	}
	var read identities
	if !read.first(first) || read.first(again) || !read.first(other) {
		t.Errorf("a, a again, b: want a and b read once each")
	}
	unkeyed := directory{info: first.info}
	if read.first(unkeyed) {
		t.Errorf("a without a key was read again, want it found by os.SameFile")
	}
	var reversed identities
	if !reversed.first(unkeyed) || reversed.first(first) {
		t.Errorf("a without a key, then with one: want it read once")
	}
}

// TestAWithheldLinkedByIsNotChargedToTheOutputCap: rows are charged without linked_by, which the
// history's second read can withhold, so a cap that the published rows leave room in does not stop
// the reads without its finding. The named system location the budget reaches next is read, and
// the cap that leaves its row out is reported at its path.
func TestAWithheldLinkedByIsNotChargedToTheOutputCap(t *testing.T) {
	root := t.TempDir()
	first, second := filepath.Join("opt", "anaconda3"), filepath.Join("opt", "miniconda3")
	systemAt(t, root, first, second)
	firstAbs, secondAbs := filepath.Join(root, first), filepath.Join(root, second)
	for _, name := range []string{"pkg1", "pkg2", "pkg3"} {
		writeRecord(t, firstAbs, name, "1.0", "0")
	}
	writeRecord(t, secondAbs, "other", "1.0", "0")
	history := filepath.Join(firstAbs, historyFile)
	// A micromamba revision, which establishes mamba for each package, so the rows carry
	// linked_by bytes until the history's second read withholds them.
	writeHistory := func() {
		testutil.WriteFile(t, history, "==> 2026-12-01 16:40:02 <==\n"+
			createdFirst+"# cmd: micromamba install pkg1 pkg2 pkg3\n# conda version: 3.8.0\n"+
			"+conda-forge/osx-arm64::pkg1-1.0-0\n+conda-forge/osx-arm64::pkg2-1.0-0\n"+
			"+conda-forge/osx-arm64::pkg3-1.0-0\n")
	}
	saved := seams
	t.Cleanup(func() { seams = saved })
	otherRead, remove := false, false
	seams.CloudPlaceholder = func(file *os.File) (bool, error) {
		switch filepath.Base(file.Name()) {
		case "pkg3-1.0-0.json":
			if !remove {
				break
			}
			if err := os.Remove(history); err != nil && !os.IsNotExist(err) {
				t.Error(err)
			}
		case "other-1.0-0.json":
			otherRead = true
		}
		return false, nil
	}
	named := map[string]struct{}{firstAbs: {}, secondAbs: {}}
	deadline := time.Now().Add(time.Minute)
	writeHistory()
	unchanged, _ := newQuery(named).systemRows(context.Background(), deadline,
		projectscan.Limits{Rows: maxRows, Bytes: maxOutputBytes})
	var attributed []string
	for _, r := range unchanged {
		if r.Entry.Listed() && r.Entry.Environment == firstAbs {
			attributed = append(attributed, r.Entry.Name+" "+r.Entry.LinkedBy)
		}
	}
	if want := []string{"pkg1 mamba", "pkg2 mamba", "pkg3 mamba"}; !reflect.DeepEqual(attributed, want) {
		t.Fatalf("with the history unchanged, rows %q, want %q", attributed, want)
	}
	remove = true
	all, _ := newQuery(named).systemRows(context.Background(), deadline,
		projectscan.Limits{Rows: maxRows, Bytes: maxOutputBytes})
	size := 0
	for _, r := range all {
		if r.Entry.Listed() && r.Entry.Environment == firstAbs {
			if r.Entry.LinkedBy != "" {
				t.Fatalf("row %+v, want linked_by withheld after the history changed", r)
			}
			size += scanner.RowBytes(r, fsscan.UserHome{})
		}
	}
	writeHistory()
	otherRead = false
	rows, _ := newQuery(named).systemRows(context.Background(), deadline,
		projectscan.Limits{Rows: maxRows, Bytes: size + 5})
	var at []warnCode
	var firstRows []string
	for _, r := range rows {
		if r.ProjectPath == secondAbs && r.NamedPath {
			at = append(at, r.Warning.Code)
		}
		if r.Entry.Listed() && r.Entry.Environment == firstAbs {
			firstRows = append(firstRows, r.Entry.Name+" "+r.Entry.LinkedBy)
		}
	}
	// The second location's record was read, so the cap at its path is the one its row met, not
	// one the first location's provisional linked_by bytes reached before it was opened.
	if !otherRead {
		t.Errorf("other-1.0-0.json was not read, want the second location read up to the cap")
	}
	if want := []string{"pkg1 ", "pkg2 ", "pkg3 "}; !reflect.DeepEqual(firstRows, want) {
		t.Errorf("first location rows %q, want %q, each kept with linked_by withheld", firstRows, want)
	}
	if !reflect.DeepEqual(at, []warnCode{warnSystemOutputSize}) {
		t.Errorf("rows at %s = %v, all rows %+v, want the output size cap", secondAbs, at, rows)
	}
}

// TestAStopBeforeTheHistoryIsReadAgainIsAStop: a stop before either of the second reads of the
// history and pixi's marker opens nothing more, leaves the rows incomplete without linked_by, and
// reports the stop rather than a changed history. The history establishes conda, so each case
// reaches the recheck: the first stops before the history's time is read, so it is read once,
// the second before the marker's second read, after the history's time read and second read, so
// it is opened three times, where a missing check would leave the absent marker read as unchanged
// and keep conda.
func TestAStopBeforeTheHistoryIsReadAgainIsAStop(t *testing.T) {
	for stopAt, reads := range map[int]int{1: 1, 2: 3} {
		home := filepath.Join(t.TempDir(), "alice")
		env := filepath.Join(home, ".conda", "envs", "e")
		writeRecord(t, env, "demo", "1.0", "0")
		testutil.WriteFile(t, filepath.Join(env, historyFile), "==> 2026-12-01 16:40:02 <==\n"+
			createdFirst+"# cmd: micromamba install demo\n# conda version: 3.8.0\n+conda-forge/osx-arm64::demo-1.0-0\n")
		historyReads, recordRead := 0, false
		saved := seams
		seams.CloudPlaceholder = func(file *os.File) (bool, error) {
			switch filepath.Base(file.Name()) {
			case filepath.Base(historyFile):
				historyReads++
			case "demo-1.0-0.json":
				recordRead = true
			}
			return false, nil
		}
		cont := func() bool {
			return !recordRead || (stopAt == 2 && historyReads < 3)
		}
		rows, stopped := environmentRows(home, "", fsscan.ClassNone,
			environment{rel: filepath.Join(".conda", "envs", "e"), abs: env, source: sourceHomeLocation},
			cont, &identities{}, &budget{rows: maxRows, bytes: maxOutputBytes})
		seams = saved
		if !stopped || len(rows) != 1 || rows[0].ScanComplete || rows[0].Entry.LinkedBy != "" ||
			historyReads != reads {
			t.Errorf("stop at %d: rows %+v, stopped %v, history read %d times, want one incomplete "+
				"row without linked_by, a stop, and the history read %d times",
				stopAt, rows, stopped, historyReads, reads)
		}
	}
}

// TestANamedHomeEnvironmentAStopLeftUnreadGetsTheStop: a project_path constraint naming two home
// environments, when the query is cancelled after the first is read and before the second is
// opened, answers the second with the cancellation at its own path, not with the warning that it
// has no rows, and the first, whose history was not read again, with its rows and the stop.
func TestANamedHomeEnvironmentAStopLeftUnreadGetsTheStop(t *testing.T) {
	noSystem(t)
	home := filepath.Join(t.TempDir(), "alice")
	first := filepath.Join(home, ".conda", "envs", "aaa")
	second := filepath.Join(home, ".conda", "envs", "zzz")
	absent := filepath.Join(home, ".conda", "envs", "000")
	writeRecord(t, first, "demo", "1.0", "0")
	writeRecord(t, second, "other", "1.0", "0")
	testutil.WriteFile(t, filepath.Join(first, historyFile), "==> 2026-12-01 16:40:02 <==\n"+
		createdFirst+"# cmd: micromamba install demo\n# conda version: 3.8.0\n+conda-forge/osx-arm64::demo-1.0-0\n")
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	saved := seams
	t.Cleanup(func() { seams = saved })
	seams.CloudPlaceholder = func(file *os.File) (bool, error) {
		if filepath.Base(file.Name()) == "demo-1.0-0.json" {
			cancel()
		}
		return false, nil
	}
	rows, err := generate(ctx, constrained("project_path", first, second, absent),
		roster(map[string]string{"alice": home}))
	if err != nil {
		t.Fatal(err)
	}
	at := make(map[string][]string)
	for _, r := range rows {
		value := r["package_name"] + " " + r["scan_complete"]
		if r["package_name"] == "" {
			value = r["warning"]
		}
		at[r["project_path"]] = append(at[r["project_path"]], value)
	}
	cancelled := "the query was cancelled part way through this account"
	if got := at[second]; len(got) != 1 || !strings.HasPrefix(got[0], cancelled) {
		t.Errorf("rows at %s = %q, want only the cancellation", second, got)
	}
	// The stop came before the first environment's history was read again, so its row is
	// incomplete.
	if got := at[first]; len(got) != 2 || got[0] != "demo 0" || !strings.HasPrefix(got[1], cancelled) {
		t.Errorf("rows at %s = %q, want demo incomplete and the cancellation", first, got)
	}
	if got := at[absent]; len(got) != 1 || !strings.HasPrefix(got[0], "no package row matches") {
		t.Errorf("rows at %s = %q, want the warning that it has no rows, as it was found absent", absent, got)
	}
}

// TestANamedPathTheListQueuesAfterAnAbsenceGetsTheStop: a named environment found absent in an
// envs directory that was not there yet, and then queued by environments.txt, is probed again, so
// a stop before that probe answers it with the stop rather than as absent.
func TestANamedPathTheListQueuesAfterAnAbsenceGetsTheStop(t *testing.T) {
	noSystem(t)
	home := filepath.Join(t.TempDir(), "alice")
	base := filepath.Join(home, "miniforge3")
	named := filepath.Join(home, ".conda", "envs", "ml")
	writeRecord(t, base, "demo", "1.0", "0")
	testutil.WriteFile(t, filepath.Join(home, ".conda", "environments.txt"), named+"\n")
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	saved := seams
	t.Cleanup(func() { seams = saved })
	seams.CloudPlaceholder = func(file *os.File) (bool, error) {
		// conda creates and registers ml after ~/.conda/envs was found absent, and the query is
		// cancelled before ml is probed.
		if filepath.Base(file.Name()) == "environments.txt" {
			writeRecord(t, named, "other", "1.0", "0")
			cancel()
		}
		return false, nil
	}
	rows, err := generate(ctx, constrained("project_path", base, named), roster(map[string]string{"alice": home}))
	if err != nil {
		t.Fatal(err)
	}
	var at []string
	for _, r := range rows {
		if r["project_path"] == named {
			at = append(at, r["warning"])
		}
	}
	if len(at) != 1 || !strings.HasPrefix(at[0], "the query was cancelled part way through this account") {
		t.Errorf("rows at %s = %q, want only the cancellation", named, at)
	}
}

// TestAnEnvironmentMovedBeforeItsListingIsReadWhereItMoved: an environment moved to another
// candidate path after its identity was recorded and before its conda-meta was listed has that
// identity forgotten, with a finding at the old path, so it is read at the new one.
func TestAnEnvironmentMovedBeforeItsListingIsReadWhereItMoved(t *testing.T) {
	noSystem(t)
	home := filepath.Join(t.TempDir(), "alice")
	from := filepath.Join(home, ".conda", "envs", "a")
	to := filepath.Join(home, "elsewhere", "b")
	writeRecord(t, from, "demo", "1.0", "0")
	testutil.WriteFile(t, filepath.Join(home, ".conda", "environments.txt"), to+"\n")
	metaRel := filepath.Join(".conda", "envs", "a", condaMetaDir)
	moved := false
	probeWith(t, func(root, rel string) error {
		if rel == metaRel && !moved {
			moved = true
			if err := os.MkdirAll(filepath.Dir(to), 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.Rename(from, to); err != nil {
				t.Fatal(err)
			}
			return nil
		}
		return fsscan.ProbeProjectDir(root, rel)
	})
	rows := run(t, roster(map[string]string{"alice": home}), table.QueryContext{})
	var listed, replaced []string
	for _, r := range rows {
		if r["package_name"] != "" {
			listed = append(listed, r["package_name"]+" "+r["environment_path"])
		}
		if strings.Contains(r["warning"], "moved, removed or replaced") {
			replaced = append(replaced, r["project_path"])
		}
	}
	if !moved || !reflect.DeepEqual(listed, []string{"demo " + to}) || !reflect.DeepEqual(replaced, []string{from}) {
		t.Errorf("listed %q, replaced at %q, want demo at %s and the finding at %s", listed, replaced, to, from)
	}
}

// TestAnEmptySystemLocationInAHomeHasOneAnswer: a project_path constraint naming a system location
// that is also a base location in a home at /opt, with no package in it, is answered once, by the
// account's project_path_without_rows, not also by system_path_without_rows.
func TestAnEmptySystemLocationInAHomeHasOneAnswer(t *testing.T) {
	root := t.TempDir()
	systemAt(t, root, filepath.Join("opt", "miniconda3"))
	home := filepath.Join(root, "opt")
	base := filepath.Join(home, "miniconda3")
	if err := os.MkdirAll(filepath.Join(base, condaMetaDir), 0o755); err != nil {
		t.Fatal(err)
	}
	rows := run(t, roster(map[string]string{"alice": home}), constrained("project_path", base))
	var at []string
	for _, r := range rows {
		if r["project_path"] == base {
			at = append(at, r["user"]+": "+r["warning"])
		}
	}
	if len(at) != 1 || !strings.HasPrefix(at[0], "alice: no package row matches") {
		t.Errorf("rows at %s = %q, want only alice's project_path_without_rows", base, at)
	}
}

// TestASystemLocationInAHomeWithPackagesHasNoNoRowsAnswer: a project_path constraint naming a
// system location in a home at /opt that the account scan does not read but the system scan
// lists packages from is answered by those rows alone, not also by the account's
// project_path_without_rows.
func TestASystemLocationInAHomeWithPackagesHasNoNoRowsAnswer(t *testing.T) {
	root := t.TempDir()
	systemAt(t, root, filepath.Join("opt", "conda"))
	home := filepath.Join(root, "opt")
	base := filepath.Join(home, "conda")
	writeRecord(t, base, "openssl", "3.4.0", "h39f12f2_0")
	rows := run(t, roster(map[string]string{"alice": home}), constrained("project_path", base))
	var at []string
	for _, r := range rows {
		if r["project_path"] == base {
			at = append(at, r["package_name"]+" "+r["source"]+": "+r["warning"])
		}
	}
	if !reflect.DeepEqual(at, []string{"openssl system_location: "}) {
		t.Errorf("rows at %s = %q, want only the system package row", base, at)
	}
}

// TestARecordCondaCannotBoxLeavesItsEnvironmentIncomplete: a record whose size is a string is one
// conda list refuses, so it is counted as unparsed, and its sibling, which conda cannot list
// either, is listed incomplete.
func TestARecordCondaCannotBoxLeavesItsEnvironmentIncomplete(t *testing.T) {
	noSystem(t)
	home := filepath.Join(t.TempDir(), "alice")
	env := filepath.Join(home, ".conda", "envs", "e")
	writeRecord(t, env, "ca-certificates", "2024.8.30", "hf0a4a13_0")
	testutil.WriteFile(t, filepath.Join(env, condaMetaDir, "openssl-3.4.0-h39f12f2_0.json"),
		`{"name": "openssl", "version": "3.4.0", "build": "h39f12f2_0", "build_number": 0, "size": "10"}`)
	rows := run(t, roster(map[string]string{"alice": home}), table.QueryContext{})
	got, warned := packages(rows), strings.Join(warnings(rows), "\n")
	if !reflect.DeepEqual(got, []string{"ca-certificates@2024.8.30 home_location  0"}) ||
		!strings.Contains(warned, "[count=1]") || !strings.Contains(warned, "not UTF-8 JSON") {
		t.Errorf("packages %q, warnings %q, want the sibling incomplete and one record unparsed", got, warned)
	}
}

// TestARecordAddedWhileReadLeavesItsEnvironmentIncomplete: a record written after conda-meta was
// listed, which the scan does not read, leaves the rows it read incomplete and is counted, even
// when no row has a linked_by.
func TestARecordAddedWhileReadLeavesItsEnvironmentIncomplete(t *testing.T) {
	noSystem(t)
	home := filepath.Join(t.TempDir(), "alice")
	env := filepath.Join(home, ".conda", "envs", "e")
	writeRecord(t, env, "demo", "1.0", "0")
	saved := seams
	seams.CloudPlaceholder = func(file *os.File) (bool, error) {
		if filepath.Base(file.Name()) == "demo-1.0-0.json" {
			writeRecord(t, env, "zlib", "1.3.1", "h8359307_2")
		}
		return false, nil
	}
	rows := run(t, roster(map[string]string{"alice": home}), table.QueryContext{})
	seams = saved
	got, warned := packages(rows), strings.Join(warnings(rows), "\n")
	if !reflect.DeepEqual(got, []string{"demo@1.0 home_location  0"}) ||
		!strings.Contains(warned, "added to or removed from") || !strings.Contains(warned, "[count=1]") {
		t.Errorf("packages %q, warnings %q, want demo incomplete and one record counted as changed", got, warned)
	}
}

// pixiHistory is the history pixi v0.87.0 writes after it links an environment's packages
// (create_history_file in crates/pixi_core/src/environment/conda_metadata.rs).
const pixiHistory = "// not relevant for pixi but for `conda run -p`"

// TestAPixiEnvironmentNeverClaimsPixi: pixi erases the history's revisions after each update and
// keeps a record conda linked that matches its lock file, so nothing establishes pixi as the tool
// that linked a package, whatever the records' and the history's modification times are. Its
// rows have no linked_by, are complete, and nothing is counted.
func TestAPixiEnvironmentNeverClaimsPixi(t *testing.T) {
	noSystem(t)
	for _, withHistory := range []bool{true, false} {
		home := filepath.Join(t.TempDir(), "alice")
		env := filepath.Join(home, ".conda", "envs", "e")
		writeRecord(t, env, "tk", "8.6.13", "h5083fa2_1")
		testutil.WriteFile(t, filepath.Join(env, condaMetaDir, pixiMarker), pixiMarkerJSON)
		recordTime := time.Now().Add(-time.Hour)
		if err := os.Chtimes(filepath.Join(env, condaMetaDir, "tk-8.6.13-h5083fa2_1.json"), recordTime, recordTime); err != nil {
			t.Fatal(err)
		}
		if withHistory {
			testutil.WriteFile(t, filepath.Join(env, historyFile), pixiHistory)
		}
		rows := run(t, roster(map[string]string{"alice": home}), table.QueryContext{})
		if got, warned := packages(rows), warnings(rows); !reflect.DeepEqual(got, []string{"tk@8.6.13 home_location  1"}) ||
			len(warned) != 0 {
			t.Errorf("history %v: packages %q, warnings %q, want tk complete without linked_by", withHistory, got, warned)
		}
	}
}

// TestAnUndecidedRecordLeavesItsEnvironmentIncomplete: a record with a form conda may accept or
// refuse, a channel object Channel takes, is listed without its channel and counted, and the other
// rows of its environment are incomplete too, as conda may not list the environment. A depends
// object, which conda reads as its keys, is accepted.
func TestAnUndecidedRecordLeavesItsEnvironmentIncomplete(t *testing.T) {
	noSystem(t)
	home := filepath.Join(t.TempDir(), "alice")
	env := filepath.Join(home, ".conda", "envs", "e")
	writeRecord(t, env, "zlib", "1.3.1", "0")
	testutil.WriteFile(t, filepath.Join(env, condaMetaDir, "demo-1.0-0.json"),
		`{"name":"demo","version":"1.0","build":"0","build_number":0,"subdir":"osx-arm64",
		  "depends":{"python >=3.12":1}}`)
	testutil.WriteFile(t, filepath.Join(env, condaMetaDir, "openssl-3.4.0-h0_0.json"),
		`{"name":"openssl","version":"3.4.0","build":"h0_0","build_number":0,"subdir":"osx-arm64",
		  "channel":{"name":"conda-forge"}}`)
	rows := run(t, roster(map[string]string{"alice": home}), table.QueryContext{})
	got, warned := packages(rows), warnings(rows)
	want := []string{"demo@1.0 home_location  0", "openssl@3.4.0 home_location  0",
		"zlib@1.3.1 home_location  0"}
	if !reflect.DeepEqual(got, want) || len(warned) != 1 ||
		!strings.Contains(warned[0], "may accept or refuse") || !strings.HasSuffix(warned[0], "[count=1]") {
		t.Errorf("packages %q, warnings %q, want %q and openssl counted as undecided", got, warned, want)
	}
	// A record conda always refuses, a channel array, leaves the environment incomplete too.
	testutil.WriteFile(t, filepath.Join(env, condaMetaDir, "openssl-3.4.0-h0_0.json"),
		`{"name":"openssl","version":"3.4.0","build":"h0_0","build_number":0,"subdir":"osx-arm64",
		  "channel":["conda-forge"]}`)
	refused := run(t, roster(map[string]string{"alice": home}), table.QueryContext{})
	if got := packages(refused); !reflect.DeepEqual(got, []string{"demo@1.0 home_location  0",
		"zlib@1.3.1 home_location  0"}) {
		t.Errorf("channel array: packages %q, want demo and zlib incomplete", got)
	}
	for _, r := range rows {
		if r["package_name"] == "openssl" && r["channel"] != "" {
			t.Errorf("openssl channel = %q, want none", r["channel"])
		}
	}
}

// TestALocalChannelLineHasNoTool: a local channel's path is not reported, so no history line
// matches it, and the package has no linked_by. The row is complete.
func TestALocalChannelLineHasNoTool(t *testing.T) {
	noSystem(t)
	for _, channel := range []string{"file:///home/alice/conda-bld/osx-arm64", "file:///home/alice/conda-bld/linux-64",
		"file:///home/alice/conda-bld/", "/home/alice/conda-bld/noarch", "C:/conda-bld/win-64"} {
		home := filepath.Join(t.TempDir(), "alice")
		env := filepath.Join(home, ".conda", "envs", "e")
		testutil.WriteFile(t, filepath.Join(env, condaMetaDir, "demo-1.0-0.json"),
			`{"name": "demo", "version": "1.0", "build": "0", "build_number": 0,
			  "channel": "file:///home/alice/conda-bld", "subdir": "osx-arm64",
			  "url": "file:///home/alice/conda-bld/osx-arm64/demo-1.0-0.conda"}`)
		backdate(t, filepath.Join(env, condaMetaDir, "demo-1.0-0.json"))
		testutil.WriteFile(t, filepath.Join(env, historyFile), "==> 2026-12-01 16:40:02 <==\n"+
			createdFirst+"# cmd: micromamba install demo\n# conda version: 3.8.0\n+"+channel+"::demo-1.0-0\n")
		rows := run(t, roster(map[string]string{"alice": home}), table.QueryContext{})
		got, warned := packages(rows), warnings(rows)
		if len(got) != 1 || got[0] != "demo@1.0 home_location  1" || len(warned) != 0 {
			t.Errorf("line %q: packages %q, warnings %q, want no linked_by, complete, and no warning", channel, got, warned)
		}
	}
}

// TestANamedProjectAStopInterruptsGetsTheStop: a project_path constraint naming a project whose
// .pixi/envs read is cancelled part way gets the cancellation at the project, beside the row the
// stop left incomplete, or alone when it came before any record was read, rather than no finding
// or the warning that the path has no rows.
func TestANamedProjectAStopInterruptsGetsTheStop(t *testing.T) {
	noSystem(t)
	for _, cancelAt := range []string{filepath.Base(historyFile), "beta-1.0.0-0.json"} {
		home := filepath.Join(t.TempDir(), "alice")
		project := filepath.Join(home, "work", "app")
		env := filepath.Join(project, ".pixi", "envs", "default")
		writeRecord(t, env, "alpha", "1.0.0", "0")
		writeRecord(t, env, "beta", "1.0.0", "0")
		testutil.WriteFile(t, filepath.Join(env, historyFile), pixiHistory)
		writeClaudeProjects(t, home, project)
		ctx, cancel := context.WithCancel(context.Background())
		saved := seams
		seams.CloudPlaceholder = func(file *os.File) (bool, error) {
			if filepath.Base(file.Name()) == cancelAt {
				cancel()
			}
			return false, nil
		}
		rows, err := generate(ctx, constrained("project_path", project),
			roster(map[string]string{"alice": home}))
		seams = saved
		cancel()
		if err != nil {
			t.Fatal(err)
		}
		var at []string
		for _, r := range rows {
			if r["project_path"] == project {
				at = append(at, r["package_name"]+r["scan_complete"]+":"+r["warning"])
			}
		}
		cancelled := "0:the query was cancelled part way through this account"
		// The package rows a stop interrupts are each incomplete.
		want := []string{}
		if cancelAt != filepath.Base(historyFile) {
			want = []string{"alpha0:", "beta0:"}
		}
		if len(at) != len(want)+1 || !reflect.DeepEqual(at[:len(at)-1], want) ||
			!strings.HasPrefix(at[len(at)-1], cancelled) {
			t.Errorf("cancelled at %s: rows at the project %q, want %q incomplete and the cancellation",
				cancelAt, at, want)
		}
	}
}

// TestAStopDuringAProjectsLastProbeGetsTheStopAtThePath: a cancellation during the probe of an
// absent .pixi/solve-group-envs, the last read projectRows makes, gives a named pixi project its
// incomplete row and the cancellation at its path, and a named home environment, which
// pkg/projectscan probes as a project and then ends the account's scan before homeRows reads it,
// the cancellation rather than project_path_without_rows.
func TestAStopDuringAProjectsLastProbeGetsTheStopAtThePath(t *testing.T) {
	noSystem(t)
	for _, named := range []string{"app", "miniforge3"} {
		home := filepath.Join(t.TempDir(), "alice")
		path := filepath.Join(home, named)
		want := []string{"zlib0:"}
		if named == "app" {
			writeRecord(t, filepath.Join(path, ".pixi", "envs", "default"), "zlib", "1.3.1", "0")
			writeClaudeProjects(t, home, path)
		} else {
			writeRecord(t, path, "zlib", "1.3.1", "0")
			want = []string{}
		}
		ctx, cancel := context.WithCancel(context.Background())
		probeWith(t, func(root, rel string) error {
			if rel == filepath.Join(named, ".pixi", "solve-group-envs") {
				cancel()
			}
			return fsscan.ProbeProjectDir(root, rel)
		})
		rows, err := generate(ctx, constrained("project_path", path),
			roster(map[string]string{"alice": home}))
		cancel()
		if err != nil {
			t.Fatal(err)
		}
		var at []string
		for _, r := range rows {
			if r["project_path"] == path {
				at = append(at, r["package_name"]+r["scan_complete"]+":"+r["warning"])
			}
		}
		cancelled := "0:the query was cancelled part way through this account"
		if len(at) != len(want)+1 || !reflect.DeepEqual(at[:len(at)-1], want) ||
			!strings.HasPrefix(at[len(at)-1], cancelled) {
			t.Errorf("%s: rows at the path %q, want %q and the cancellation", named, at, want)
		}
	}
}

// TestAStopBeforeTheHomeGetsTheStopAtEveryNamedPath: a cancellation while the first of two named
// home environments is probed as a project ends the account's scan before homeRows reads the home,
// so the second, never read, gets the cancellation at its path rather than
// project_path_without_rows, as the first does.
func TestAStopBeforeTheHomeGetsTheStopAtEveryNamedPath(t *testing.T) {
	noSystem(t)
	home := filepath.Join(t.TempDir(), "alice")
	first, second := filepath.Join(home, "micromamba"), filepath.Join(home, "miniforge3")
	for _, path := range []string{first, second} {
		writeRecord(t, path, "zlib", "1.3.1", "0")
	}
	ctx, cancel := context.WithCancel(context.Background())
	probeWith(t, func(root, rel string) error {
		if rel == filepath.Join("micromamba", ".pixi", "envs") {
			cancel()
		}
		return fsscan.ProbeProjectDir(root, rel)
	})
	rows, err := generate(ctx, constrained("project_path", first, second),
		roster(map[string]string{"alice": home}))
	cancel()
	if err != nil {
		t.Fatal(err)
	}
	cancelled := "the query was cancelled part way through this account"
	for _, path := range []string{first, second} {
		var at []string
		for _, r := range rows {
			if r["project_path"] == path {
				at = append(at, r["package_name"]+r["scan_complete"]+":"+r["warning"])
			}
		}
		if len(at) != 1 || !strings.HasPrefix(at[0], "0:"+cancelled) {
			t.Errorf("rows at %s: %q, want only the cancellation", path, at)
		}
	}
}

// TestProgramDataLocations: the all-users installations are read below the ProgramData known
// folder on whichever drive it is, and a folder that is not on a drive is not read.
func TestProgramDataLocations(t *testing.T) {
	for dir, want := range map[string][]string{
		`D:\ProgramData`: {`D:\`, `ProgramData\anaconda3`, `ProgramData\mambaforge`, `ProgramData\miniconda3`,
			`ProgramData\miniforge3`},
		`C:\Data\Shared\`: {`C:\`, `Data\Shared\anaconda3`, `Data\Shared\mambaforge`, `Data\Shared\miniconda3`,
			`Data\Shared\miniforge3`},
		`E:\`:                 {`E:\`, "anaconda3", "mambaforge", "miniconda3", "miniforge3"},
		`\\server\share\data`: {""},
		`C:ProgramData`:       {""},
	} {
		root, rels := programDataLocations(dir)
		if got := append([]string{root}, rels...); !reflect.DeepEqual(got, want) {
			t.Errorf("%s: got %q, want %q", dir, got, want)
		}
	}
}

// TestTheUnixSystemLocationsAreTheInstallersOptDefaults: constructor's shell installers fall
// back to `/opt/<name>` with the name lowercased, and miniforge built a Mambaforge installer for
// macOS and Linux as well as Miniforge3.
func TestTheUnixSystemLocationsAreTheInstallersOptDefaults(t *testing.T) {
	for _, goos := range []string{"darwin", "linux"} {
		root, rels, err := defaultSystemLocations(goos, nil)
		if err != nil || root != "/" {
			t.Fatalf("%s: %q, %v, want /", goos, root, err)
		}
		for _, want := range []string{"opt/anaconda3", "opt/mambaforge", "opt/miniconda3", "opt/miniforge3"} {
			if !slices.Contains(rels, want) {
				t.Errorf("%s: %q, want %s", goos, rels, want)
			}
		}
	}
}

// TestAnUnresolvedProgramDataFolderIsAFinding: on Windows the system locations are below the
// ProgramData known folder, and when it cannot be resolved nothing is read and the system rows
// say so, rather than list no package as a computer with no all-users installation does.
func TestAnUnresolvedProgramDataFolderIsAFinding(t *testing.T) {
	failed := func() (string, error) { return "", errors.New("no known folder") }
	if root, rels, err := defaultSystemLocations("windows", failed); err == nil || root != "" || rels != nil {
		t.Errorf("unresolved: %q, %q, %v, want no location and the error", root, rels, err)
	}
	resolved := func() (string, error) { return `D:\ProgramData`, nil }
	if root, rels, err := defaultSystemLocations("windows", resolved); err != nil || root != `D:\` || len(rels) != 4 {
		t.Errorf("resolved: %q, %q, %v, want four locations on D:", root, rels, err)
	}
	if _, rels, err := defaultSystemLocations("linux", failed); err != nil || len(rels) == 0 {
		t.Errorf("linux: %q, %v, want the /opt locations, ProgramData not asked", rels, err)
	}
	saved := systemLocations
	t.Cleanup(func() { systemLocations = saved })
	systemLocations = func() (string, []string, error) { return defaultSystemLocations("windows", failed) }
	rows, _ := newQuery(nil).systemRows(context.Background(), time.Now().Add(time.Minute),
		projectscan.Limits{Rows: maxRows, Bytes: maxOutputBytes})
	if len(rows) != 1 || rows[0].Warning.Code != warnSystemLocationsUnresolved {
		t.Errorf("rows %+v, want one system_locations_unresolved finding", rows)
	}
}

// TestACondaEnvironmentIsComplete: the history of an environment conda, mamba 1 or an older conda
// made is read in full and can't prove which tool linked a package, so each package is listed
// complete with an empty linked_by and no warning. That holds for a command with a non-ASCII
// environment name, which this table does not split.
func TestACondaEnvironmentIsComplete(t *testing.T) {
	noSystem(t)
	home := filepath.Join(t.TempDir(), "alice")
	for name, history := range map[string]string{
		"conda": "# cmd: /opt/conda/bin/conda create -n e zlib\n# conda version: 26.11.0\n" +
			"+conda-forge/osx-arm64::zlib-1.0-0\n",
		"mamba 1": "# cmd: /opt/mambaforge/bin/mamba create -n e zlib\n# conda version: 23.11.0\n" +
			"+conda-forge/osx-arm64::zlib-1.0-0\n",
		"conda before 4.4": "# cmd: /opt/conda/bin/conda create -n e zlib\n+zlib-1.0-0\n",
		"a non-ASCII name": "# cmd: /opt/conda/bin/conda create -n caf\u00e9 zlib\n# conda version: 26.11.0\n" +
			"+conda-forge/osx-arm64::zlib-1.0-0\n",
		"a channel spelled again": "# cmd: micromamba create -n e zlib\n# conda version: 3.8.0\n" +
			"+https://conda.anaconda.org/conda-forge/osx-arm64::zlib-1.0-0\n==> 2026-12-02 16:40:02 <==\n" +
			"# cmd: /opt/conda/bin/conda install xz\n# conda version: 26.11.0\n" +
			"-https://conda.anaconda.org/conda-forge/osx-arm64::zlib-1.0-0\n+conda-forge/osx-arm64::zlib-1.0-0\n",
	} {
		env := filepath.Join(home, ".conda", "envs", "e")
		writeRecord(t, env, "zlib", "1.0", "0")
		testutil.WriteFile(t, filepath.Join(env, historyFile), "==> 2026-12-01 16:40:02 <==\n"+history)
		rows := run(t, roster(map[string]string{"alice": home}), table.QueryContext{})
		if got := packages(rows); len(got) != 1 || got[0] != "zlib@1.0 home_location  1" || len(warnings(rows)) != 0 {
			t.Errorf("%s: packages %q, warnings %q, want zlib complete with no linked_by", name, got, warnings(rows))
		}
	}
}

// TestAHistoryAppendedToWhileReadIsCountedWithoutATool: the history is read again also when no
// listed package has a linked_by, as in an environment conda made or one whose history is not
// written yet, so a revision libmamba appends while the records are read, which may establish a
// tool, leaves the rows incomplete and counted.
func TestAHistoryAppendedToWhileReadIsCountedWithoutATool(t *testing.T) {
	noSystem(t)
	first := "==> 2026-12-01 16:40:02 <==\n# cmd: /opt/conda/bin/conda create -n e zlib\n" +
		"# conda version: 26.11.0\n+conda-forge/osx-arm64::zlib-1.0-0\n"
	appended := "==> 2026-12-02 16:40:02 <==\n# cmd: micromamba install xz\n# conda version: 3.8.0\n" +
		"+conda-forge/osx-arm64::xz-1.0-0\n"
	for name, before := range map[string]string{"conda's history": first, "no history": ""} {
		home := filepath.Join(t.TempDir(), "alice")
		env := filepath.Join(home, ".conda", "envs", "e")
		writeRecord(t, env, "xz", "1.0", "0")
		writeRecord(t, env, "zlib", "1.0", "0")
		history := filepath.Join(env, historyFile)
		if before != "" {
			testutil.WriteFile(t, history, before)
		}
		saved := seams
		seams.CloudPlaceholder = func(file *os.File) (bool, error) {
			if filepath.Base(file.Name()) == "zlib-1.0-0.json" {
				testutil.WriteFile(t, history, before+appended)
			}
			return false, nil
		}
		rows := run(t, roster(map[string]string{"alice": home}), table.QueryContext{})
		seams = saved
		got, warned := packages(rows), warnings(rows)
		want := []string{"xz@1.0 home_location  0", "zlib@1.0 home_location  0"}
		if !reflect.DeepEqual(got, want) || len(warned) != 1 ||
			!strings.HasPrefix(warned[0], condaMetaDir+": "+warnSentences[warnHistoryChanged]) ||
			!strings.HasSuffix(warned[0], "[count=2]") {
			t.Errorf("%s: packages %q, warnings %q, want both incomplete and counted as changed", name, got, warned)
		}
	}
}

// TestAHistoryReplacedBeforeItsTimeIsReadIsCounted: a history replaced after it was read by a copy
// with the same bytes is not the file that was read, so its time confirms nothing. The history
// changed during the scan, so linked_by is withheld and counted in conda_history_changed, and the
// row is incomplete.
func TestAHistoryReplacedBeforeItsTimeIsReadIsCounted(t *testing.T) {
	noSystem(t)
	home := filepath.Join(t.TempDir(), "alice")
	env := filepath.Join(home, ".conda", "envs", "e")
	writeRecord(t, env, "zlib", "1.3.1", "0")
	history := filepath.Join(env, historyFile)
	text := "==> 2026-12-01 16:40:02 <==\n# cmd: micromamba install zlib\n# conda version: 3.8.0\n" +
		"+conda-forge/osx-arm64::zlib-1.3.1-0\n"
	testutil.WriteFile(t, history, text)
	saved := seams
	t.Cleanup(func() { seams = saved })
	seams.CloudPlaceholder = func(file *os.File) (bool, error) {
		if filepath.Base(file.Name()) == "zlib-1.3.1-0.json" {
			testutil.WriteFile(t, history+".new", text)
			if err := os.Rename(history+".new", history); err != nil {
				t.Error(err)
			}
		}
		return false, nil
	}
	rows := run(t, roster(map[string]string{"alice": home}), table.QueryContext{})
	got, warned := packages(rows), warnings(rows)
	if len(got) != 1 || got[0] != "zlib@1.3.1 home_location  0" || len(warned) != 1 ||
		!strings.HasPrefix(warned[0], condaMetaDir+": "+warnSentences[warnHistoryChanged]) {
		t.Errorf("packages %q, warnings %q, want zlib withheld and counted as changed", got, warned)
	}
}

// TestARecordNewerThanTheHistoryHasNoTool: conda writes a package's record before it appends the
// revision that links it, and a forced reinstall writes the record again under the same name, so
// a record modified later than the history may be one whose revision is not written yet. Its
// linked_by is withheld, with the row complete, as it is for a record with the history's time, which a file
// system with coarse times gives a record written just after the history. A record older than
// the history keeps its tool.
func TestARecordNewerThanTheHistoryHasNoTool(t *testing.T) {
	noSystem(t)
	earlier, later := time.Now().Add(-time.Hour), time.Now()
	for name, testCase := range map[string]struct {
		recordTime, historyTime time.Time
		withheld                bool
	}{
		"record later":   {later, earlier, true},
		"same time":      {later, later, true},
		"record earlier": {earlier, later, false},
	} {
		home := filepath.Join(t.TempDir(), "alice")
		env := filepath.Join(home, ".conda", "envs", "e")
		writeRecord(t, env, "zlib", "1.3.1", "0")
		history := filepath.Join(env, historyFile)
		testutil.WriteFile(t, history, "==> 2026-12-01 16:40:02 <==\n"+
			"# cmd: /opt/bin/micromamba install zlib\n# conda version: 3.8.0\n"+
			"+https://conda.anaconda.org/conda-forge/osx-arm64::zlib-1.3.1-0\n")
		if err := os.Chtimes(filepath.Join(env, condaMetaDir, "zlib-1.3.1-0.json"), testCase.recordTime,
			testCase.recordTime); err != nil {
			t.Fatal(err)
		}
		if err := os.Chtimes(history, testCase.historyTime, testCase.historyTime); err != nil {
			t.Fatal(err)
		}
		rows := run(t, roster(map[string]string{"alice": home}), table.QueryContext{})
		got, warned := packages(rows), warnings(rows)
		want := "zlib@1.3.1 home_location mamba 1"
		if testCase.withheld {
			want = "zlib@1.3.1 home_location  1"
		}
		if len(got) != 1 || got[0] != want || len(warned) != 0 {
			t.Errorf("%s: packages %q, warnings %q, want %q", name, got, warned, want)
		}
	}
}

// TestARecordReplacedAfterItWasReadHasNoTool: the time a record's linked_by is checked with is
// that of a file holding the bytes the row came from. A record replaced after it was read, such
// as by an older record a rollback restored under the same name, whose time is older than the
// history's, does not lend its time to the row read from the record it replaced.
func TestARecordReplacedAfterItWasReadHasNoTool(t *testing.T) {
	noSystem(t)
	home := filepath.Join(t.TempDir(), "alice")
	env := filepath.Join(home, ".conda", "envs", "e")
	record := filepath.Join(env, condaMetaDir, "zlib-1.3.1-0.json")
	writeRecord(t, env, "zlib", "1.3.1", "0")
	history := filepath.Join(env, historyFile)
	testutil.WriteFile(t, history, "==> 2026-12-01 16:40:02 <==\n"+
		"# cmd: /opt/bin/micromamba install zlib\n# conda version: 3.8.0\n"+
		"+https://conda.anaconda.org/conda-forge/osx-arm64::zlib-1.3.1-0\n")
	saved := seams
	t.Cleanup(func() { seams = saved })
	historyReads := 0
	seams.CloudPlaceholder = func(file *os.File) (bool, error) {
		// The history's time is read after the records, when the record is replaced by another
		// one with other bytes, older than the history, before the history is read again.
		if filepath.Base(file.Name()) == filepath.Base(historyFile) {
			if historyReads++; historyReads == 2 {
				restored := record + ".restored"
				testutil.WriteFile(t, restored, `{"name": "zlib", "version": "1.3.1", "build": "0", "build_number": 0}`)
				backdate(t, restored)
				if err := os.Rename(restored, record); err != nil {
					t.Error(err)
				}
			}
		}
		return false, nil
	}
	rows := run(t, roster(map[string]string{"alice": home}), table.QueryContext{})
	got, warned := packages(rows), strings.Join(warnings(rows), "\n")
	if historyReads != 3 || len(got) != 1 || got[0] != "zlib@1.3.1 home_location  0" ||
		!strings.Contains(warned, "written again under their names") {
		t.Errorf("history read %d times, packages %q, warnings %q, want zlib without linked_by and counted",
			historyReads, got, warned)
	}
}

// TestATimeReadRefusesAHardLink: a record replaced by a hard link to a copy of its bytes after
// it was read, and before its time is read, is refused as the first read would refuse it, so the
// copy's time does not confirm linked_by, which is withheld, and the refusal is counted.
func TestATimeReadRefusesAHardLink(t *testing.T) {
	home := filepath.Join(t.TempDir(), "alice")
	rel := filepath.Join(".conda", "envs", "e")
	env := filepath.Join(home, rel)
	writeRecord(t, env, "demo", "1.0", "0")
	testutil.WriteFile(t, filepath.Join(env, historyFile), "==> 2026-12-01 16:40:02 <==\n"+
		createdFirst+"# cmd: micromamba install demo\n# conda version: 3.8.0\n+conda-forge/osx-arm64::demo-1.0-0\n")
	record := filepath.Join(env, condaMetaDir, "demo-1.0-0.json")
	data, err := os.ReadFile(record)
	if err != nil {
		t.Fatal(err)
	}
	copied := filepath.Join(home, "copy.json")
	testutil.WriteFile(t, copied, string(data))
	backdate(t, copied)
	historyReads := 0
	saved := seams
	t.Cleanup(func() { seams = saved })
	seams.CloudPlaceholder = func(file *os.File) (bool, error) {
		if filepath.Base(file.Name()) == filepath.Base(historyFile) {
			historyReads++
			// After the first read, and before the record's time is read.
			if historyReads == 2 {
				if err := os.Remove(record); err != nil {
					t.Error(err)
				}
				if err := os.Link(copied, record); err != nil {
					t.Error(err)
				}
			}
		}
		return false, nil
	}
	rows, stopped := environmentRows(home, "", fsscan.ClassNone,
		environment{rel: rel, abs: env, source: sourceHomeLocation},
		func() bool { return true }, &identities{}, &budget{rows: maxRows, bytes: maxOutputBytes})
	var linkedBy []string
	var refusals []projectscan.Warning
	for _, r := range rows {
		if r.Entry.Listed() {
			linkedBy = append(linkedBy, r.Entry.Name+" "+r.Entry.LinkedBy)
		} else if r.Warning.Class == fsscan.ClassHardLink {
			refusals = append(refusals, r.Warning)
		}
	}
	if stopped || !reflect.DeepEqual(linkedBy, []string{"demo "}) || len(refusals) != 1 {
		t.Errorf("rows %+v, want demo without linked_by and one hard link refusal", rows)
	}
}

// TestCheckedModTimeRefusesWhatTheFirstReadRefuses: the time of a history or record is not read
// from a file with more than one link or one another account owns, and a file that no longer
// holds the bytes parsed gives no time and is not a refusal.
func TestCheckedModTimeRefusesWhatTheFirstReadRefuses(t *testing.T) {
	root := t.TempDir()
	testutil.WriteFile(t, filepath.Join(root, "history"), "==> 2026-12-01 16:40:02 <==\n")
	// A privileged owner passes the owner check for any account, so the fixture is given to the
	// account running the test, as Windows makes the Administrators group the owner of a file an
	// elevated administrator creates, and the refusal is asserted only when it is not privileged,
	// which it stays when the test runs as LocalSystem or root.
	if err := testutil.OwnAsTestAccount(root); err != nil {
		t.Logf("the fixture keeps the owner Windows gave it: %v", err)
	}
	info, err := os.Stat(filepath.Join(root, "history"))
	if err != nil {
		t.Fatal(err)
	}
	content := contentOf([]byte("==> 2026-12-01 16:40:02 <==\n"), info)
	if _, err := checkedModTime(root, "history", "", content); err != nil {
		t.Fatalf("a single link: %v, want a time", err)
	}
	if testutil.PrivilegedOwner(filepath.Join(root, "history")) {
		t.Log("a privileged account owns the fixture, which passes the owner check, so the refusal is not asserted")
	} else if _, err := checkedModTime(root, "history", "4242424", content); !errors.Is(err, fsscan.ErrOwnerMismatch) {
		t.Errorf("another owner: %v, want %v", err, fsscan.ErrOwnerMismatch)
	}
	if _, err := checkedModTime(root, "history", "", contentOf([]byte("x"), info)); !errors.Is(err, errContentChanged) || timeRefusal(err) {
		t.Errorf("other bytes: %v, want %v, not a refusal", err, errContentChanged)
	}
	if err := os.Link(filepath.Join(root, "history"), filepath.Join(root, "other")); err != nil {
		t.Fatal(err)
	}
	if _, err := checkedModTime(root, "history", "", content); !errors.Is(err, fsscan.ErrHardLink) || !timeRefusal(err) {
		t.Errorf("a hard link: %v, want %v, a refusal", err, fsscan.ErrHardLink)
	}
}

// TestStalePrefixesDoNotUseUpTheEnvironmentCap: prefixes environments.txt still records after
// their environments were removed, or that are no environment, are probed and not counted
// against maxEnvironmentsPerHome, so a live environment recorded after them is read, while more
// candidates than maxEnvironmentCandidates are reported with that limit.
func TestStalePrefixesDoNotUseUpTheEnvironmentCap(t *testing.T) {
	noSystem(t)
	home := filepath.Join(t.TempDir(), "alice")
	var lines []string
	for index := range maxEnvironmentsPerHome {
		lines = append(lines, filepath.Join(home, "gone", fmt.Sprintf("e%04d", index)))
	}
	empty := filepath.Join(home, "not-an-environment")
	if err := os.MkdirAll(empty, 0o755); err != nil {
		t.Fatal(err)
	}
	live := filepath.Join(home, "work", "live")
	writeRecord(t, live, "zlib", "1.3.1", "0")
	lines = append(lines, empty, live)
	listFile := filepath.Join(home, ".conda", "environments.txt")
	testutil.WriteFile(t, listFile, strings.Join(lines, "\n")+"\n")
	rows := run(t, roster(map[string]string{"alice": home}), table.QueryContext{})
	if got, want := packages(rows), []string{"zlib@1.3.1 environments_list  1"}; !reflect.DeepEqual(got, want) ||
		len(warnings(rows)) != 0 {
		t.Errorf("packages %q, warnings %q, want %q and no warning", got, warnings(rows), want)
	}
	lines = lines[:0]
	for index := range maxEnvironmentCandidates {
		lines = append(lines, filepath.Join(home, "gone", fmt.Sprintf("e%04d", index)))
	}
	lines = append(lines, live)
	testutil.WriteFile(t, listFile, strings.Join(lines, "\n")+"\n")
	rows = run(t, roster(map[string]string{"alice": home}), table.QueryContext{})
	// The candidates past the cap are not opened, so the finding says they were not checked and
	// does not claim that the location holds more environments, which the scan has not found.
	if got := warnings(rows); len(got) != 1 || !strings.Contains(got[0], "more candidate conda environment") ||
		!strings.Contains(got[0], "not checked") || strings.Contains(got[0], "more conda environments") ||
		!strings.Contains(got[0], strconv.Itoa(maxEnvironmentCandidates)) {
		t.Errorf("warnings %q, want the cap at %d unchecked candidates", got, maxEnvironmentCandidates)
	}
}

// TestAUTF16RecordLeavesItsEnvironmentIncomplete: a UTF-16 record, which conda reads, is not
// listed and is counted as undecided, so its siblings are incomplete.
func TestAUTF16RecordLeavesItsEnvironmentIncomplete(t *testing.T) {
	noSystem(t)
	home := filepath.Join(t.TempDir(), "alice")
	env := filepath.Join(home, ".conda", "envs", "e")
	writeRecord(t, env, "zlib", "1.3.1", "0")
	text := `{"name":"demo","version":"1.0","build":"0","build_number":0,"subdir":"osx-arm64"}`
	encoded := []byte{0xff, 0xfe}
	for _, char := range []byte(text) {
		encoded = append(encoded, char, 0)
	}
	testutil.WriteFile(t, filepath.Join(env, condaMetaDir, "demo-1.0-0.json"), string(encoded))
	rows := run(t, roster(map[string]string{"alice": home}), table.QueryContext{})
	got, warned := packages(rows), warnings(rows)
	if want := []string{"zlib@1.3.1 home_location  0"}; !reflect.DeepEqual(got, want) ||
		len(warned) != 1 || !strings.Contains(warned[0], "UTF-16") ||
		!strings.HasSuffix(warned[0], "[count=1]") {
		t.Errorf("packages %q, warnings %q, want %q and demo counted as undecided", got, warned, want)
	}
}

// TestAHistoryLineWithTwoSeparatorsHasNoTool: a `+` line with more than one `::` leaves the
// package's linked_by empty. The row is complete.
func TestAHistoryLineWithTwoSeparatorsHasNoTool(t *testing.T) {
	noSystem(t)
	home := filepath.Join(t.TempDir(), "alice")
	env := filepath.Join(home, ".conda", "envs", "e")
	writeRecord(t, env, "openssl", "3.4.0", "0")
	testutil.WriteFile(t, filepath.Join(env, historyFile), "==> 2026-12-01 16:40:02 <==\n"+
		createdFirst+"# cmd: conda install openssl\n# conda version: 26.11.0\n+weird::name::openssl-3.4.0-0\n")
	rows := run(t, roster(map[string]string{"alice": home}), table.QueryContext{})
	got, warned := packages(rows), warnings(rows)
	if len(got) != 1 || got[0] != "openssl@3.4.0 home_location  1" || len(warned) != 0 {
		t.Errorf("packages %q, warnings %q, want openssl with no linked_by, complete, and no warning",
			got, warned)
	}
}

// TestBothEnvironmentCapsNameTheEnvironmentCap: when the candidate cap left candidates out and
// reading then stopped at the environment cap, the set's finding names the environment cap, and
// each named candidate left out carries the cap that left it out.
func TestBothEnvironmentCapsNameTheEnvironmentCap(t *testing.T) {
	root := t.TempDir()
	set := newEnvironmentSet(root, func(string) bool { return true })
	for index := range maxEnvironmentCandidates + 1 {
		set.add(fmt.Sprintf("e%04d", index), sourceEnvironmentsList)
	}
	if !set.truncated || set.limit != maxEnvironmentCandidates || len(set.dropped) != 1 ||
		set.dropped[0].limit != maxEnvironmentCandidates {
		t.Fatalf("past the candidate cap: %v, %d, %+v, want truncated at %d", set.truncated,
			set.limit, set.dropped, maxEnvironmentCandidates)
	}
	set.leaveOut(set.environments[maxEnvironmentsPerHome:])
	if set.limit != maxEnvironmentsPerHome {
		t.Errorf("limit %d, want %d once reading stopped at the environment cap", set.limit,
			maxEnvironmentsPerHome)
	}
	if got := set.dropped[1]; got.abs != filepath.Join(root, fmt.Sprintf("e%04d", maxEnvironmentsPerHome)) ||
		got.limit != maxEnvironmentsPerHome {
		t.Errorf("first left out by the environment cap: %+v, want e%04d at %d", got,
			maxEnvironmentsPerHome, maxEnvironmentsPerHome)
	}
	if set.dropped[0].limit != maxEnvironmentCandidates {
		t.Errorf("left out by the candidate cap: %+v, want %d", set.dropped[0], maxEnvironmentCandidates)
	}
}

// TestARecordReplacedByAnIdenticalCopyHasNoTool: a record replaced after it was read by a copy
// with the same bytes and an older time, as a rollback could restore, is not the file the bytes
// were read from, so its time does not confirm linked_by, which is withheld and counted. A copy's
// time is compared with the one the first read's descriptor stated.
func TestARecordReplacedByAnIdenticalCopyHasNoTool(t *testing.T) {
	noSystem(t)
	home := filepath.Join(t.TempDir(), "alice")
	env := filepath.Join(home, ".conda", "envs", "e")
	record := filepath.Join(env, condaMetaDir, "zlib-1.3.1-0.json")
	writeRecord(t, env, "zlib", "1.3.1", "0")
	history := filepath.Join(env, historyFile)
	testutil.WriteFile(t, history, "==> 2026-12-01 16:40:02 <==\n"+
		"# cmd: /opt/bin/micromamba install zlib\n# conda version: 3.8.0\n"+
		"+https://conda.anaconda.org/conda-forge/osx-arm64::zlib-1.3.1-0\n")
	// The record read first is newer than the history, so its revision may not be written yet.
	historyTime := time.Now().Add(-time.Hour)
	if err := os.Chtimes(history, historyTime, historyTime); err != nil {
		t.Fatal(err)
	}
	if err := os.Chtimes(record, time.Now(), time.Now()); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(record)
	if err != nil {
		t.Fatal(err)
	}
	saved := seams
	t.Cleanup(func() { seams = saved })
	historyReads := 0
	seams.CloudPlaceholder = func(file *os.File) (bool, error) {
		if filepath.Base(file.Name()) == filepath.Base(historyFile) {
			if historyReads++; historyReads == 2 {
				restored := record + ".restored"
				testutil.WriteFile(t, restored, string(data))
				older := time.Now().Add(-2 * time.Hour)
				if err := os.Chtimes(restored, older, older); err != nil {
					t.Error(err)
				}
				if err := os.Rename(restored, record); err != nil {
					t.Error(err)
				}
			}
		}
		return false, nil
	}
	rows := run(t, roster(map[string]string{"alice": home}), table.QueryContext{})
	got, warned := packages(rows), strings.Join(warnings(rows), "\n")
	if historyReads != 3 || len(got) != 1 || got[0] != "zlib@1.3.1 home_location  0" ||
		!strings.Contains(warned, "written again under their names") {
		t.Errorf("history read %d times, packages %q, warnings %q, want zlib without linked_by and counted",
			historyReads, got, warned)
	}
}

// TestAnEnvironmentMovedWhileReadIsReadWhereItMoved: an environment moved from one path
// environments.txt records to another while it was read, with another environment put in its
// place, leaves the first path's rows incomplete with a finding, and its identity is forgotten, so
// it is read again at the path it moved to rather than skipped as read.
func TestAnEnvironmentMovedWhileReadIsReadWhereItMoved(t *testing.T) {
	noSystem(t)
	home := filepath.Join(t.TempDir(), "alice")
	first, second := filepath.Join(home, "work", "a"), filepath.Join(home, "work", "b")
	writeRecord(t, first, "zlib", "1.3.1", "0")
	testutil.WriteFile(t, filepath.Join(home, ".conda", "environments.txt"), first+"\n"+second+"\n")
	moved := false
	onReadClosed(t, func(name string) {
		if !moved && name == "zlib-1.3.1-0.json" {
			moved = true
			if err := os.Rename(first, second); err != nil {
				t.Error(err)
			}
			writeRecord(t, first, "openssl", "3.4.0", "0")
		}
	})
	rows := run(t, roster(map[string]string{"alice": home}), table.QueryContext{})
	var atFirst, atSecond, replaced []string
	for _, r := range rows {
		if r["package_name"] != "" && r["project_path"] == first {
			atFirst = append(atFirst, r["package_name"]+" "+r["scan_complete"])
		}
		if r["package_name"] != "" && r["project_path"] == second {
			atSecond = append(atSecond, r["package_name"]+" "+r["scan_complete"])
		}
		if strings.Contains(r["warning"], "moved, removed or replaced") {
			replaced = append(replaced, r["project_path"])
		}
	}
	if !moved || !reflect.DeepEqual(atFirst, []string{"zlib 0"}) ||
		!reflect.DeepEqual(atSecond, []string{"zlib 1"}) || !reflect.DeepEqual(replaced, []string{first}) {
		t.Errorf("moved %v, rows at %s %q, at %s %q, replaced at %q, want zlib incomplete at the first, "+
			"complete at the second and the finding at the first", moved, first, atFirst, second, atSecond, replaced)
	}
}

// TestAReplacedEnvironmentHasNoTool: an environment whose directory is replaced after its
// records and history were read and checked again, with its conda-meta moved into the new
// directory, is listed incomplete with conda_environment_replaced, and the linked_by its history
// gave is withheld and counted in conda_history_changed, as that history may be another
// directory's.
func TestAReplacedEnvironmentHasNoTool(t *testing.T) {
	noSystem(t)
	home := filepath.Join(t.TempDir(), "alice")
	env := filepath.Join(home, ".conda", "envs", "e")
	writeRecord(t, env, "zlib", "1.3.1", "0")
	history := filepath.Join(env, historyFile)
	testutil.WriteFile(t, history, "==> 2026-12-01 16:40:02 <==\n"+
		"# cmd: /opt/bin/micromamba install zlib\n# conda version: 3.8.0\n"+
		"+https://conda.anaconda.org/conda-forge/osx-arm64::zlib-1.3.1-0\n")
	older := time.Now().Add(-time.Hour)
	if err := os.Chtimes(filepath.Join(env, condaMetaDir, "zlib-1.3.1-0.json"), older, older); err != nil {
		t.Fatal(err)
	}
	recordOpens := 0
	onReadClosed(t, func(name string) {
		if name == "zlib-1.3.1-0.json" {
			if recordOpens++; recordOpens == 3 {
				// The record's last check is done, so the conda-meta listed again is the one
				// read, in a new directory put in the environment's place.
				fresh := env + ".new"
				if err := os.MkdirAll(fresh, 0o755); err != nil {
					t.Error(err)
				}
				if err := os.Rename(filepath.Join(env, condaMetaDir), filepath.Join(fresh, condaMetaDir)); err != nil {
					t.Error(err)
				}
				if err := os.Rename(env, env+".old"); err != nil {
					t.Error(err)
				}
				if err := os.Rename(fresh, env); err != nil {
					t.Error(err)
				}
			}
		}
	})
	rows := run(t, roster(map[string]string{"alice": home}), table.QueryContext{})
	got, warned := packages(rows), strings.Join(warnings(rows), "\n")
	if recordOpens != 3 || !reflect.DeepEqual(got, []string{"zlib@1.3.1 home_location  0"}) ||
		!strings.Contains(warned, "moved, removed or replaced") ||
		!strings.Contains(warned, warnSentences[warnHistoryChanged]) {
		t.Errorf("record opened %d times, packages %q, warnings %q, want zlib incomplete without "+
			"linked_by, the environment replaced and its history changed", recordOpens, got, warned)
	}
}

// TestAnEnvironmentDeniedWhenOpenedAgainIsNotReplaced: an environment whose directory can't be
// opened again once its records are read, because its permissions were taken away, is listed
// incomplete with the denial, not as moved, removed or replaced, and the linked_by its history
// gave is withheld and counted in conda_history_changed, as the directory read is not confirmed.
func TestAnEnvironmentDeniedWhenOpenedAgainIsNotReplaced(t *testing.T) {
	if runtime.GOOS == "windows" || os.Geteuid() == 0 {
		t.Skip("permission bits do not deny the owner here")
	}
	noSystem(t)
	home := filepath.Join(t.TempDir(), "alice")
	env := filepath.Join(home, ".conda", "envs", "e")
	writeRecord(t, env, "zlib", "1.3.1", "0")
	testutil.WriteFile(t, filepath.Join(env, historyFile), "==> 2026-12-01 16:40:02 <==\n"+
		"# cmd: /opt/bin/micromamba install zlib\n# conda version: 3.8.0\n"+
		"+https://conda.anaconda.org/conda-forge/osx-arm64::zlib-1.3.1-0\n")
	older := time.Now().Add(-time.Hour)
	if err := os.Chtimes(filepath.Join(env, condaMetaDir, "zlib-1.3.1-0.json"), older, older); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(env, 0o755) })
	recordOpens := 0
	onReadClosed(t, func(name string) {
		if name == "zlib-1.3.1-0.json" {
			if recordOpens++; recordOpens == 3 {
				if err := os.Chmod(env, 0); err != nil {
					t.Error(err)
				}
			}
		}
	})
	rows := run(t, roster(map[string]string{"alice": home}), table.QueryContext{})
	got, warned := packages(rows), strings.Join(warnings(rows), "\n")
	if recordOpens != 3 || !reflect.DeepEqual(got, []string{"zlib@1.3.1 home_location  0"}) ||
		strings.Contains(warned, "moved, removed or replaced") || !strings.Contains(warned, "denied") ||
		!strings.Contains(warned, warnSentences[warnHistoryChanged]) {
		t.Errorf("record opened %d times, packages %q, warnings %q, want zlib incomplete without "+
			"linked_by, the denial, its history counted, and no replacement", recordOpens, got, warned)
	}
}

// TestAStopWithholdsEveryLinkedBy: a stop at any of the environment read's budget checks, the
// final directory checks included, leaves no linked_by on the rows it left incomplete, as the
// directories the history came from were not confirmed.
func TestAStopWithholdsEveryLinkedBy(t *testing.T) {
	home := filepath.Join(t.TempDir(), "alice")
	rel := filepath.Join(".conda", "envs", "e")
	env := filepath.Join(home, rel)
	writeRecord(t, env, "p0", "1.0", "0")
	testutil.WriteFile(t, filepath.Join(env, historyFile), "==> 2026-12-01 16:40:02 <==\n"+
		createdFirst+"# cmd: micromamba install p0\n# conda version: 3.8.0\n+conda-forge/osx-arm64::p0-1.0-0\n")
	target := environment{rel: rel, abs: env, source: sourceHomeLocation}
	checks := 0
	all, stopped := environmentRows(home, "", fsscan.ClassNone, target,
		func() bool { checks++; return true }, &identities{}, &budget{rows: maxRows, bytes: maxOutputBytes})
	if stopped || len(all) != 1 || all[0].Entry.LinkedBy != linkedByMamba || !all[0].ScanComplete {
		t.Fatalf("rows = %+v, want p0 complete and linked by mamba", all)
	}
	for stopAt := 1; stopAt <= checks; stopAt++ {
		calls := 0
		rows, stopped := environmentRows(home, "", fsscan.ClassNone, target,
			func() bool { calls++; return calls < stopAt }, &identities{},
			&budget{rows: maxRows, bytes: maxOutputBytes})
		if !stopped {
			t.Errorf("stop at check %d of %d: not stopped", stopAt, checks)
		}
		for _, r := range rows {
			if r.Entry.LinkedBy != "" || r.ScanComplete {
				t.Errorf("stop at check %d of %d: row %+v, want it incomplete with no linked_by",
					stopAt, checks, r)
			}
		}
	}
}

// TestAStopBeforeCondaMetaIsListedListsNothing: the budget is checked between the open of
// conda-meta for its identity, after the fourth check, and its listing, so a stop there gives no
// finding from a listing, such as the cap on records, which the next stop does.
func TestAStopBeforeCondaMetaIsListedListsNothing(t *testing.T) {
	home := t.TempDir()
	rel := filepath.Join("envs", "e")
	meta := filepath.Join(home, rel, condaMetaDir)
	if err := os.MkdirAll(meta, 0o755); err != nil {
		t.Fatal(err)
	}
	for index := range maxRecordsPerEnvironment + 1 {
		if err := os.WriteFile(filepath.Join(meta, fmt.Sprintf("p%d-1.0-0.json", index)), nil, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	for stopAt, findings := range map[int]int{5: 0, 6: 1} {
		calls := 0
		rows, stopped := environmentRows(home, "", fsscan.ClassNone,
			environment{rel: rel, abs: filepath.Join(home, rel), source: sourceHomeLocation},
			func() bool { calls++; return calls < stopAt }, &identities{},
			&budget{rows: maxRows, bytes: maxOutputBytes})
		if !stopped || calls != stopAt || len(rows) != findings {
			t.Errorf("stop at check %d: rows %+v, stopped %v after %d checks, want %d rows and a stop",
				stopAt, rows, stopped, calls, findings)
		}
	}
}

// TestAStopAfterAProbeIsAStop: the budget is checked again after a directory passed its storage
// probe and before it is listed, and a stop there lists nothing and is reported as a stop, not as
// an empty directory.
func TestAStopAfterAProbeIsAStop(t *testing.T) {
	home := t.TempDir()
	if err := os.MkdirAll(filepath.Join(home, "envs", "e", condaMetaDir), 0o755); err != nil {
		t.Fatal(err)
	}
	found := newEnvironmentSet(home, nil)
	var noted []projectscan.Warning
	note := func(_, _ string, w projectscan.Warning) { noted = append(noted, w) }
	// The budget runs out during the probe, so only a check after the probe sees it.
	probes := 0
	probeWith(t, func(root, rel string) error {
		probes++
		return fsscan.ProbeProjectDir(root, rel)
	})
	if stopped := listEnvironments(home, "envs", sourceHomeLocation, fsscan.ClassNone, found, note,
		func() bool { return probes == 0 }); !stopped || probes != 1 || len(found.environments) != 0 ||
		len(noted) != 0 {
		t.Errorf("stopped %v after %d probes, environments %+v, findings %+v, want a stop after one "+
			"probe and nothing listed", stopped, probes, found.environments, noted)
	}
	if stopped := listEnvironments(home, "envs", sourceHomeLocation, fsscan.ClassNone, found, note,
		func() bool { return true }); stopped || len(found.environments) != 1 {
		t.Errorf("stopped %v, environments %+v, want e listed", stopped, found.environments)
	}
	calls := 0
	rows, stopped := environmentRows(home, "", fsscan.ClassNone,
		environment{rel: filepath.Join("envs", "e"), abs: filepath.Join(home, "envs", "e"),
			source: sourceHomeLocation}, func() bool { calls++; return calls == 1 }, &identities{},
		&budget{rows: maxRows, bytes: maxOutputBytes})
	if !stopped || rows != nil || calls != 2 {
		t.Errorf("rows %+v, stopped %v after %d checks, want a stop at the check after the probe",
			rows, stopped, calls)
	}
}

// TestACondaMetaRemovedAfterItsProbeIsAFinding: a conda-meta found by the probe and gone when it
// is listed, as when the environment is removed while it is read, is a finding rather than an
// environment with no packages, and the other environment is still read.
func TestACondaMetaRemovedAfterItsProbeIsAFinding(t *testing.T) {
	noSystem(t)
	home := filepath.Join(t.TempDir(), "alice")
	gone := filepath.Join(home, ".conda", "envs", "a")
	kept := filepath.Join(home, ".conda", "envs", "b")
	writeRecord(t, gone, "demo", "1.0", "0")
	writeRecord(t, kept, "other", "1.0", "0")
	metaRel := filepath.Join(".conda", "envs", "a", condaMetaDir)
	removed := false
	probeWith(t, func(root, rel string) error {
		err := fsscan.ProbeProjectDir(root, rel)
		if rel == metaRel && !removed {
			removed = true
			if removeErr := os.RemoveAll(filepath.Join(gone, condaMetaDir)); removeErr != nil {
				t.Fatal(removeErr)
			}
		}
		return err
	})
	rows := run(t, roster(map[string]string{"alice": home}), table.QueryContext{})
	var listed, changed []string
	for _, r := range rows {
		if r["package_name"] != "" {
			listed = append(listed, r["package_name"]+" "+r["scan_complete"])
		}
		if strings.Contains(r["warning"], warnSentences[warnRecordsChanged]) {
			changed = append(changed, r["project_path"])
		}
	}
	if !removed || !reflect.DeepEqual(listed, []string{"other 1"}) || !reflect.DeepEqual(changed, []string{gone}) {
		t.Errorf("listed %q, changed at %q, want other complete and the finding at %s", listed, changed, gone)
	}
}

// TestAListLineCondaAndMicromambaReadDifferentlyIsNotRead: micromamba registers a prefix ending in
// U+00A0 as written, and conda strips it, so the line names a different environment to each. The
// table reads neither, rather than the unregistered directory conda's spelling names, counts the
// line at the list, and, with a constraint naming either spelling, reports the finding there
// rather than leave the path answered as having no rows.
func TestAListLineCondaAndMicromambaReadDifferentlyIsNotRead(t *testing.T) {
	noSystem(t)
	home := filepath.Join(t.TempDir(), "alice")
	unregistered := filepath.Join(home, "work", "demo")
	registered := unregistered + " "
	writeRecord(t, unregistered, "demo", "1", "0")
	writeRecord(t, registered, "demo", "2", "0")
	testutil.WriteFile(t, filepath.Join(home, ".conda", "environments.txt"), registered+"\n")
	rows := run(t, roster(map[string]string{"alice": home}), table.QueryContext{})
	sentence := warnSentences[warnEnvironmentsUndecided]
	if got := warnings(rows); len(packages(rows)) != 0 || len(got) != 1 ||
		!strings.Contains(got[0], sentence) || !strings.Contains(got[0], "[count=1]") {
		t.Errorf("packages %q, warnings %q, want no package and the line counted", packages(rows), got)
	}
	for _, named := range []string{unregistered, registered} {
		rows = run(t, roster(map[string]string{"alice": home}), constrained("project_path", named))
		var at []string
		for _, r := range rows {
			at = append(at, r["project_path"]+" "+r["package_name"]+" "+r["warning"])
		}
		if len(rows) != 1 || rows[0]["project_path"] != named || !strings.Contains(rows[0]["warning"], sentence) {
			t.Errorf("named %q: rows %q, want only the finding at the path", named, at)
		}
	}
}

// TestAListLineThatIsNotUTF8SaysSo: a line that is not UTF-8 is counted in
// conda_environments_undecided, and the finding's sentence names that reason too, not only the
// white space and line ends conda and micromamba read differently.
func TestAListLineThatIsNotUTF8SaysSo(t *testing.T) {
	noSystem(t)
	home := filepath.Join(t.TempDir(), "alice")
	testutil.WriteFile(t, filepath.Join(home, ".conda", "environments.txt"),
		filepath.Join(home, "work")+"/\xffenv\n")
	rows := run(t, roster(map[string]string{"alice": home}), table.QueryContext{})
	if got := warnings(rows); len(got) != 1 || !strings.Contains(got[0], "that are not UTF-8") ||
		!strings.Contains(got[0], "[count=1]") {
		t.Errorf("warnings %q, want the line counted with a sentence naming UTF-8", got)
	}
}

// writeChannelRecord writes a record for name 1-0 in metaDir that states channel.
func writeChannelRecord(t *testing.T, metaDir, name, channel string) {
	t.Helper()
	path := filepath.Join(metaDir, name+"-1-0.json")
	testutil.WriteFile(t, path, `{"name": "`+name+`", "version": "1", "build": "0", "build_number": 0, `+
		`"channel": "https://`+channel+`.example.com/conda-forge", "subdir": "osx-arm64", "files": []}`)
	backdate(t, path)
}

// TestACondaMetaReplacedWhileReadIsAFinding: a conda-meta replaced after a record was read, by
// one with the same record names stating another channel, keeps the environment's directory and
// the second listing's names, and is found by its identity, so neither row is complete and the
// change is counted, rather than an inventory of two directories reported as complete.
func TestACondaMetaReplacedWhileReadIsAFinding(t *testing.T) {
	noSystem(t)
	home := filepath.Join(t.TempDir(), "alice")
	env := filepath.Join(home, ".conda", "envs", "e")
	meta := filepath.Join(env, condaMetaDir)
	writeChannelRecord(t, meta, "a", "mirrora")
	writeChannelRecord(t, meta, "b", "mirrora")
	replaced := false
	onReadClosed(t, func(name string) {
		if !replaced && name == "a-1-0.json" {
			replaced = true
			if err := os.Rename(meta, filepath.Join(env, "conda-meta.old")); err != nil {
				t.Error(err)
			}
			writeChannelRecord(t, meta, "a", "mirrorb")
			writeChannelRecord(t, meta, "b", "mirrorb")
		}
	})
	rows := run(t, roster(map[string]string{"alice": home}), table.QueryContext{})
	var listed, changed []string
	for _, r := range rows {
		if r["package_name"] != "" {
			listed = append(listed, r["package_name"]+" "+r["scan_complete"])
		}
		if strings.HasPrefix(r["warning"], condaMetaDir+": "+warnSentences[warnRecordsChanged]) {
			changed = append(changed, r["project_path"])
		}
	}
	sort.Strings(listed)
	if !replaced || !reflect.DeepEqual(listed, []string{"a 0", "b 0"}) ||
		!reflect.DeepEqual(changed, []string{env}) {
		t.Errorf("replaced %v, listed %q, changed at %q, want both incomplete and the change at %s",
			replaced, listed, changed, env)
	}
}

// TestACondaMetaReplacedAfterTheLastRecheckWithholdsLinkedBy: a conda-meta replaced after every
// record was checked again, by one with the same record names and another history, is found by
// the final identity check, and each linked_by the first history gave is withheld and counted in
// conda_history_changed, as for a replaced environment directory, beside conda_records_changed.
func TestACondaMetaReplacedAfterTheLastRecheckWithholdsLinkedBy(t *testing.T) {
	noSystem(t)
	home := filepath.Join(t.TempDir(), "alice")
	env := filepath.Join(home, ".conda", "envs", "e")
	meta := filepath.Join(env, condaMetaDir)
	mamba := "==> 2026-12-01 16:40:02 <==\n" + createdFirst +
		"# cmd: micromamba install demo\n# conda version: 3.8.0\n+conda-forge/osx-arm64::demo-1.0-0\n"
	writeRecord(t, env, "demo", "1.0", "0")
	testutil.WriteFile(t, filepath.Join(env, historyFile), mamba)
	// The record is closed after its first read, after its time is taken for linked_by, and after
	// the recheck before the second listing, the last read before the final identity check.
	closes, replaced := 0, false
	onReadClosed(t, func(name string) {
		if name != "demo-1.0-0.json" {
			return
		}
		if closes++; closes == 3 {
			replaced = true
			if err := os.Rename(meta, filepath.Join(env, "conda-meta.old")); err != nil {
				t.Error(err)
			}
			writeRecord(t, env, "demo", "1.0", "0")
			testutil.WriteFile(t, filepath.Join(env, historyFile), "")
		}
	})
	rows := run(t, roster(map[string]string{"alice": home}), table.QueryContext{})
	got, warned := packages(rows), strings.Join(warnings(rows), "\n")
	if !replaced || !reflect.DeepEqual(got, []string{"demo@1.0 home_location  0"}) ||
		!strings.Contains(warned, condaMetaDir+": "+warnSentences[warnRecordsChanged]) ||
		!strings.Contains(warned, condaMetaDir+": "+warnSentences[warnHistoryChanged]) {
		t.Errorf("replaced %v, packages %q, warnings %q, want demo incomplete with no linked_by",
			replaced, got, warned)
	}
}

// TestACondaMetaReplacedOutsideTheIdentityCheckWithholdsLinkedBy: a conda-meta replaced after its
// records were read, where the final identity check after the second listing is not reached, as
// the second listing finds a name added, or a regular file, or can't list a conda-meta denied
// meanwhile, or another finding left the rows incomplete first, still has each linked_by the first history gave withheld and counted in
// conda_history_changed, as the history it came from may be the other directory's.
func TestACondaMetaReplacedOutsideTheIdentityCheckWithholdsLinkedBy(t *testing.T) {
	for _, test := range []struct {
		name     string
		unparsed bool
		deny     bool
		atClose  int
		replace  func(t *testing.T, env, meta string)
	}{
		{name: "name added", atClose: 3, replace: func(t *testing.T, env, meta string) {
			writeRecord(t, env, "demo", "1.0", "0")
			writeRecord(t, env, "other", "2.0", "0")
			testutil.WriteFile(t, filepath.Join(env, historyFile), "")
		}},
		{name: "regular file", atClose: 3, replace: func(t *testing.T, env, meta string) {
			testutil.WriteFile(t, meta, "")
		}},
		{name: "denied", deny: true, atClose: 3},
		{name: "another finding", unparsed: true, atClose: 2, replace: func(t *testing.T, env, meta string) {
			writeRecord(t, env, "demo", "1.0", "0")
			testutil.WriteFile(t, filepath.Join(meta, "bad-1.0-0.json"), "{")
			testutil.WriteFile(t, filepath.Join(env, historyFile), "")
		}},
	} {
		t.Run(test.name, func(t *testing.T) {
			if test.deny && (runtime.GOOS == "windows" || os.Geteuid() == 0) {
				t.Skip("permission bits do not deny the owner here")
			}
			noSystem(t)
			home := filepath.Join(t.TempDir(), "alice")
			env := filepath.Join(home, ".conda", "envs", "e")
			meta := filepath.Join(env, condaMetaDir)
			t.Cleanup(func() { _ = os.Chmod(meta, 0o755) })
			mamba := "==> 2026-12-01 16:40:02 <==\n" + createdFirst +
				"# cmd: micromamba install demo\n# conda version: 3.8.0\n+conda-forge/osx-arm64::demo-1.0-0\n"
			writeRecord(t, env, "demo", "1.0", "0")
			if test.unparsed {
				testutil.WriteFile(t, filepath.Join(meta, "bad-1.0-0.json"), "{")
			}
			testutil.WriteFile(t, filepath.Join(env, historyFile), mamba)
			closes, replaced := 0, false
			onReadClosed(t, func(name string) {
				if name != "demo-1.0-0.json" {
					return
				}
				if closes++; closes == test.atClose {
					replaced = true
					if test.deny {
						if err := os.Chmod(meta, 0); err != nil {
							t.Error(err)
						}
						return
					}
					if err := os.Rename(meta, filepath.Join(env, "conda-meta.old")); err != nil {
						t.Error(err)
					}
					test.replace(t, env, meta)
				}
			})
			rows := run(t, roster(map[string]string{"alice": home}), table.QueryContext{})
			got, warned := packages(rows), strings.Join(warnings(rows), "\n")
			if !replaced || !reflect.DeepEqual(got, []string{"demo@1.0 home_location  0"}) ||
				!strings.Contains(warned, condaMetaDir+": "+warnSentences[warnHistoryChanged]) {
				t.Errorf("replaced %v, packages %q, warnings %q, want demo incomplete with no linked_by",
					replaced, got, warned)
			}
		})
	}
}

// TestRecordsRewrittenUnderTheirNamesWhileReadAreAFinding: two records written again under their
// own names after the first was read, with the same length and time and another channel, keep
// the listing's names and the directory, and are found by their bytes, so neither row is
// complete and the change is counted, rather than the first record's old state and the second's
// new one reported as complete.
func TestRecordsRewrittenUnderTheirNamesWhileReadAreAFinding(t *testing.T) {
	noSystem(t)
	home := filepath.Join(t.TempDir(), "alice")
	env := filepath.Join(home, ".conda", "envs", "e")
	meta := filepath.Join(env, condaMetaDir)
	writeChannelRecord(t, meta, "a", "mirrora")
	writeChannelRecord(t, meta, "b", "mirrora")
	saved := seams
	t.Cleanup(func() { seams = saved })
	rewritten := false
	seams.CloudPlaceholder = func(file *os.File) (bool, error) {
		if !rewritten && filepath.Base(file.Name()) == "b-1-0.json" {
			rewritten = true
			writeChannelRecord(t, meta, "a", "mirrorb")
			writeChannelRecord(t, meta, "b", "mirrorb")
		}
		return false, nil
	}
	rows := run(t, roster(map[string]string{"alice": home}), table.QueryContext{})
	var listed, changed []string
	for _, r := range rows {
		if r["package_name"] != "" {
			listed = append(listed, r["package_name"]+" "+r["scan_complete"])
		}
		if strings.HasPrefix(r["warning"], condaMetaDir+": "+warnSentences[warnRecordsChanged]) {
			changed = append(changed, r["project_path"]+" "+r["warning"])
		}
	}
	sort.Strings(listed)
	// The sentence names the in-place rewrite it reports, not only an addition or removal.
	if !rewritten || !reflect.DeepEqual(listed, []string{"a 0", "b 0"}) || len(changed) != 1 ||
		!strings.HasPrefix(changed[0], env+" ") || !strings.Contains(changed[0], "written again under their names") {
		t.Errorf("rewritten %v, listed %q, changed %q, want both incomplete and the change at %s",
			rewritten, listed, changed, env)
	}
}

// TestAnEmptyCondaMetaRemovedWhileReadIsAFinding: an environment with no records whose conda-meta
// is gone when it is listed again lists no names either time, and is reported as changed rather
// than as an environment with no packages.
func TestAnEmptyCondaMetaRemovedWhileReadIsAFinding(t *testing.T) {
	noSystem(t)
	home := filepath.Join(t.TempDir(), "alice")
	base := filepath.Join(home, "miniforge3")
	testutil.WriteFile(t, filepath.Join(base, historyFile), "")
	removed := false
	onReadClosed(t, func(name string) {
		if !removed && name == filepath.Base(historyFile) {
			removed = true
			if err := os.Rename(filepath.Join(base, condaMetaDir), filepath.Join(base, "gone")); err != nil {
				t.Error(err)
			}
		}
	})
	rows := run(t, roster(map[string]string{"alice": home}), table.QueryContext{})
	if got := warnings(rows); !removed || len(rows) != 1 || rows[0]["project_path"] != base || len(got) != 1 ||
		!strings.HasPrefix(got[0], condaMetaDir+": "+warnSentences[warnRecordsChanged]) ||
		!strings.Contains(got[0], "[count=1]") {
		t.Errorf("removed %v, rows %v, want one conda_records_changed row at %s", removed, rows, base)
	}
}

// TestACondaMetaReplacedByAFileWhileReadIsAFinding: a conda-meta replaced by a regular file
// before it is listed again is no longer a directory, and is reported as changed rather than as a
// conda-meta that could not be read.
func TestACondaMetaReplacedByAFileWhileReadIsAFinding(t *testing.T) {
	noSystem(t)
	home := filepath.Join(t.TempDir(), "alice")
	base := filepath.Join(home, "miniforge3")
	testutil.WriteFile(t, filepath.Join(base, historyFile), "")
	replaced := false
	onReadClosed(t, func(name string) {
		if !replaced && name == filepath.Base(historyFile) {
			replaced = true
			if err := os.Rename(filepath.Join(base, condaMetaDir), filepath.Join(base, "gone")); err != nil {
				t.Error(err)
			}
			testutil.WriteFile(t, filepath.Join(base, condaMetaDir), "")
		}
	})
	rows := run(t, roster(map[string]string{"alice": home}), table.QueryContext{})
	if got := warnings(rows); !replaced || len(rows) != 1 || rows[0]["project_path"] != base || len(got) != 1 ||
		!strings.HasPrefix(got[0], condaMetaDir+": "+warnSentences[warnRecordsChanged]) ||
		!strings.Contains(got[0], "[count=1]") {
		t.Errorf("replaced %v, rows %v, want one conda_records_changed row at %s", replaced, rows, base)
	}
}

// TestACondaMetaGoneAtTheSecondListingIsOneChange: a conda-meta holding records that is replaced
// by a regular file after each record was read again is counted as one change, as the README
// states, not as one per record.
func TestACondaMetaGoneAtTheSecondListingIsOneChange(t *testing.T) {
	noSystem(t)
	home := filepath.Join(t.TempDir(), "alice")
	env := filepath.Join(home, ".conda", "envs", "e")
	meta := filepath.Join(env, condaMetaDir)
	writeChannelRecord(t, meta, "a", "mirrora")
	writeChannelRecord(t, meta, "b", "mirrora")
	opened := 0
	onReadClosed(t, func(name string) {
		if name == "b-1-0.json" {
			if opened++; opened == 2 {
				if err := os.Rename(meta, filepath.Join(env, "gone")); err != nil {
					t.Error(err)
				}
				testutil.WriteFile(t, meta, "")
			}
		}
	})
	rows := run(t, roster(map[string]string{"alice": home}), table.QueryContext{})
	var listed []string
	for _, r := range rows {
		if r["package_name"] != "" {
			listed = append(listed, r["package_name"]+" "+r["scan_complete"])
		}
	}
	sort.Strings(listed)
	if got := warnings(rows); opened != 2 || !reflect.DeepEqual(listed, []string{"a 0", "b 0"}) || len(got) != 1 ||
		!strings.HasPrefix(got[0], condaMetaDir+": "+warnSentences[warnRecordsChanged]) ||
		!strings.Contains(got[0], "[count=1]") {
		t.Errorf("opened %d, listed %q, warnings %q, want both incomplete and one change", opened, listed, got)
	}
}

// TestTheEnvironmentCapCoversAnAccountsProjectsAndHome: the environments read in an account's
// recorded projects and in its home share one count, so a project with fewer environments than
// the cap and a home with fewer still reach it together, and the home's are left out with the cap
// reported at the home.
func TestTheEnvironmentCapCoversAnAccountsProjectsAndHome(t *testing.T) {
	noSystem(t)
	home := filepath.Join(t.TempDir(), "alice")
	project := filepath.Join(home, "app")
	writeClaudeProjects(t, home, project)
	inProject := maxEnvironmentsPerHome - 1
	for index := range inProject {
		if err := os.MkdirAll(filepath.Join(project, ".pixi", "envs", "e"+strconv.Itoa(index), condaMetaDir), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	writeRecord(t, filepath.Join(home, ".conda", "envs", "first"), "zlib", "1.3.1", "0")
	writeRecord(t, filepath.Join(home, ".conda", "envs", "second"), "openssl", "3.4.0", "0")
	rows := run(t, roster(map[string]string{"alice": home}), table.QueryContext{})
	var capped []string
	for _, r := range rows {
		if strings.Contains(r["warning"], warnSentences[warnEnvironmentsTruncated]) {
			capped = append(capped, r["project_path"]+" "+r["warning"])
		}
	}
	if got := packages(rows); !reflect.DeepEqual(got, []string{"zlib@1.3.1 home_location  1"}) ||
		len(capped) != 1 || !strings.HasPrefix(capped[0], home+" ") ||
		!strings.Contains(capped[0], strconv.Itoa(maxEnvironmentsPerHome)) {
		t.Errorf("packages %q, cap findings %q, want zlib only and the cap of %d at the home", got, capped,
			maxEnvironmentsPerHome)
	}
}

// TestALinkScriptMatchOnlyByUnicodeFoldingIsCounted: a files item that names a link script only
// under Unicode case folding leaves has_link_scripts empty and is counted, so the row is
// incomplete rather than reported as listing a script.
func TestALinkScriptMatchOnlyByUnicodeFoldingIsCounted(t *testing.T) {
	noSystem(t)
	home := filepath.Join(t.TempDir(), "alice")
	path := filepath.Join(home, ".conda", "envs", "e", condaMetaDir, "demo-1.0-0.json")
	testutil.WriteFile(t, path, `{"name": "demo", "version": "1.0", "build": "0", "build_number": 0, `+
		`"channel": "conda-forge", "subdir": "osx-arm64", "files": ["bin/.demo-post-linK.sh"]}`)
	rows := run(t, roster(map[string]string{"alice": home}), table.QueryContext{})
	var listed []string
	for _, r := range rows {
		if r["package_name"] != "" {
			listed = append(listed, r["package_name"]+" ["+r["has_link_scripts"]+"] "+r["scan_complete"])
		}
	}
	if got := warnings(rows); !reflect.DeepEqual(listed, []string{"demo [] 0"}) || len(got) != 1 ||
		!strings.Contains(got[0], warnSentences[warnLinkScriptsUndecided]) || !strings.Contains(got[0], "[count=1]") {
		t.Errorf("rows %q, warnings %q, want demo incomplete with no value and the record counted", listed, got)
	}
}

// TestForgettingASharedIdentityKeepsAnotherAccountsRead: a directory one account's read recorded
// in the query-wide set first stays there when a second account's read of it is forgotten, so the
// system scan still skips it, and is removed when the read that recorded it is forgotten.
func TestForgettingASharedIdentityKeepsAnotherAccountsRead(t *testing.T) {
	root := t.TempDir()
	if err := os.Mkdir(filepath.Join(root, "env"), 0o755); err != nil {
		t.Fatal(err)
	}
	dir, err := directoryIdentity(root, "env")
	if err != nil {
		t.Fatal(err)
	}
	var shared identities
	first, second := identities{shared: &shared}, identities{shared: &shared}
	if !first.first(dir) || !second.first(dir) {
		t.Fatal("each account's first read of the directory is not its first")
	}
	second.forget(dir)
	if shared.count() != 1 {
		t.Error("the second account's forget removed the first account's read from the shared set")
	}
	if !second.first(dir) {
		t.Error("the second account's forgotten read is still recorded for it")
	}
	second.forget(dir)
	first.forget(dir)
	if shared.count() != 0 {
		t.Error("the first account's forget left its read in the shared set")
	}
}

// TestAPixiSolveGroupEnvironmentIsRead: pixi v0.87.0 installs the environment of a solve group in
// the project's .pixi/solve-group-envs/<group>, which is read as .pixi/envs is, with the project as
// project_path and the group's directory as environment_path.
func TestAPixiSolveGroupEnvironmentIsRead(t *testing.T) {
	noSystem(t)
	home := filepath.Join(t.TempDir(), "alice")
	project := filepath.Join(home, "app")
	env := filepath.Join(project, ".pixi", "solve-group-envs", "prod")
	writeRecord(t, env, "openssl", "3.4.0", "h39f12f2_0")
	writeClaudeProjects(t, home, project)
	rows := run(t, roster(map[string]string{"alice": home}), table.QueryContext{})
	if got, want := packages(rows), []string{"openssl@3.4.0 project  1"}; !reflect.DeepEqual(got, want) {
		t.Fatalf("packages = %q, want %q", got, want)
	}
	for _, r := range rows {
		if r["package_name"] == "openssl" && (r["project_path"] != project || r["environment_path"] != env) {
			t.Errorf("row %v, want project_path %s and environment_path %s", r, project, env)
		}
	}
}

// TestANamedPixiEnvironmentIsRead: a project_path constraint naming a pixi environment in a
// project's .pixi/envs or .pixi/solve-group-envs lists its packages, with the environment as
// project_path, which the constraint keeps, rather than the warning that the path has no rows. One
// that is a link is refused at its own path.
func TestANamedPixiEnvironmentIsRead(t *testing.T) {
	noSystem(t)
	home := filepath.Join(t.TempDir(), "alice")
	project := filepath.Join(home, "app")
	writeClaudeProjects(t, home, project)
	for _, envs := range pixiEnvironmentDirs {
		env := filepath.Join(project, envs, "default")
		writeRecord(t, env, "cuda-version", "12.4", "h3060b56_3")
		rows := run(t, roster(map[string]string{"alice": home}), constrained("project_path", env))
		var at []string
		for _, r := range rows {
			if r["project_path"] == env {
				at = append(at, r["package_name"]+" "+r["source"]+" "+r["environment_path"]+" "+
					r["scan_complete"]+":"+r["warning"])
			}
		}
		if want := []string{"cuda-version project " + env + " 1:"}; !reflect.DeepEqual(at, want) {
			t.Errorf("%s: rows at it %q, want %q", env, at, want)
		}
	}
	if runtime.GOOS == "windows" {
		return
	}
	linked := filepath.Join(project, ".pixi", "envs", "linked")
	if err := os.Symlink(filepath.Join(project, ".pixi", "envs", "default"), linked); err != nil {
		t.Fatal(err)
	}
	rows := run(t, roster(map[string]string{"alice": home}), constrained("project_path", linked))
	var at []string
	for _, r := range rows {
		if r["project_path"] == linked {
			at = append(at, r["package_name"]+r["warning"])
		}
	}
	if len(at) != 1 || !strings.Contains(at[0], "symbolic link") {
		t.Errorf("a linked environment: rows at it %q, want only the refused link", at)
	}
}

// TestANamedPixiEnvironmentIsNotReadAsAProject: a project_path constraint naming a pixi
// environment, a project's or pixi global's, reads it only as an environment, so a .pixi/envs or
// .pixi/solve-group-envs inside it, which a scan with no constraint does not read, lists nothing.
func TestANamedPixiEnvironmentIsNotReadAsAProject(t *testing.T) {
	noSystem(t)
	home := filepath.Join(t.TempDir(), "alice")
	for _, env := range []string{filepath.Join(home, "app", ".pixi", "envs", "default"),
		filepath.Join(home, "app", ".pixi", "solve-group-envs", "prod"),
		filepath.Join(home, ".pixi", "envs", "tools")} {
		writeRecord(t, env, "cuda-version", "12.4", "h3060b56_3")
		for _, envs := range pixiEnvironmentDirs {
			writeRecord(t, filepath.Join(env, envs, "inner"), "openssl", "3.4.0", "h39f12f2_0")
		}
		rows := run(t, roster(map[string]string{"alice": home}), constrained("project_path", env))
		var listed []string
		for _, r := range rows {
			if r["package_name"] != "" {
				listed = append(listed, r["package_name"]+" "+r["project_path"]+" "+r["environment_path"])
			}
		}
		if want := []string{"cuda-version " + env + " " + env}; !reflect.DeepEqual(listed, want) {
			t.Errorf("%s: packages %q, want %q", env, listed, want)
		}
	}
}

// TestAProjectReportsTheEnvironmentCapOnceAndStopsAtTheOutputCap: a project whose .pixi/envs and
// .pixi/solve-group-envs both hold candidates the shared environment cap leaves out gets one
// conda_environments_truncated finding, not one per directory, and once the output caps are
// reached in .pixi/envs, .pixi/solve-group-envs is not listed, so a link there adds no finding.
func TestAProjectReportsTheEnvironmentCapOnceAndStopsAtTheOutputCap(t *testing.T) {
	scope := func(home, project string) projectscan.ProjectScope {
		return projectscan.ProjectScope{Home: home, Storage: fsscan.ClassNone,
			Project:  devclients.Project{Abs: project, Rel: "app"},
			Continue: func() bool { return true }}
	}
	home := filepath.Join(t.TempDir(), "alice")
	project := filepath.Join(home, "app")
	writeRecord(t, filepath.Join(project, ".pixi", "envs", "a"), "zlib", "1.3.1", "0")
	writeRecord(t, filepath.Join(project, ".pixi", "solve-group-envs", "g"), "zlib", "1.3.1", "0")
	q := newQuery(nil)
	q.identities(home, "")
	q.environments = maxEnvironmentsPerHome
	var capped []projectscan.Warning
	for _, r := range q.projectRows(scope(home, project), nil) {
		if r.Warning.Code == warnEnvironmentsTruncated {
			capped = append(capped, r.Warning)
		}
	}
	if len(capped) != 1 || capped[0].Limit != maxEnvironmentsPerHome {
		t.Errorf("cap findings %+v, want one with the limit %d", capped, maxEnvironmentsPerHome)
	}
	if runtime.GOOS == "windows" {
		return
	}
	home = filepath.Join(t.TempDir(), "bob")
	project = filepath.Join(home, "app")
	env := filepath.Join(project, ".pixi", "envs", "a")
	writeRecord(t, env, "zlib", "1.3.1", "0")
	writeRecord(t, env, "openssl", "3.4.0", "0")
	groups := filepath.Join(project, ".pixi", "solve-group-envs")
	if err := os.MkdirAll(groups, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(env, filepath.Join(groups, "linked")); err != nil {
		t.Fatal(err)
	}
	q = newQuery(nil)
	q.out = budget{rows: 1, bytes: maxOutputBytes}
	var findings []projectscan.Code
	for _, r := range q.projectRows(scope(home, project), nil) {
		if r.Warning.Code != "" {
			findings = append(findings, r.Warning.Code)
		}
	}
	if !q.out.full() || len(findings) != 0 {
		t.Errorf("output full %v, findings %v, want the caps reached and no finding after them",
			q.out.full(), findings)
	}
}

// TestAnUnreadableEnvironmentsListIsReportedAtNamedPaths: environments.txt, or the .conda
// directory it is in, that could not be read leaves a named prefix only the list could record
// with the finding at its own path, which the constraint keeps, rather than answered as having no
// rows. A named environment another location found does not get it.
func TestAnUnreadableEnvironmentsListIsReportedAtNamedPaths(t *testing.T) {
	if runtime.GOOS == "windows" || os.Geteuid() == 0 {
		t.Skip("needs a mode that refuses the test's own account")
	}
	noSystem(t)
	for _, refuse := range []string{".conda", filepath.Join(".conda", "environments.txt")} {
		home := filepath.Join(t.TempDir(), "alice")
		listedOnly := filepath.Join(home, "work", "env")
		found := filepath.Join(home, "miniforge3", "envs", "ml")
		writeRecord(t, listedOnly, "zlib", "1.3.1", "0")
		writeRecord(t, found, "openssl", "3.4.0", "0")
		testutil.WriteFile(t, filepath.Join(home, ".conda", "environments.txt"), listedOnly+"\n")
		refused := filepath.Join(home, refuse)
		if err := os.Chmod(refused, 0); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.Chmod(refused, 0o755) })
		rows := run(t, roster(map[string]string{"alice": home}), constrained("project_path", listedOnly, found))
		at := map[string][]string{}
		for _, r := range rows {
			at[r["project_path"]] = append(at[r["project_path"]], r["package_name"]+r["warning"])
		}
		if got := at[listedOnly]; len(got) != 1 || !strings.HasPrefix(got[0], environmentsListFile+": ") {
			t.Errorf("%s refused: rows at %s %q, want only the list's finding", refuse, listedOnly, got)
		}
		if got := at[found]; !reflect.DeepEqual(got, []string{"openssl"}) {
			t.Errorf("%s refused: rows at %s %q, want only openssl", refuse, found, got)
		}
	}
}

// TestANamedCondaDirectoryGetsOneListFinding: a project_path constraint naming ~/.conda, where
// the finding that environments.txt was not read, or that some of its lines are undecided, is
// noted for the list, gets that finding once, not once for the list and again as a named path
// the list could record.
func TestANamedCondaDirectoryGetsOneListFinding(t *testing.T) {
	noSystem(t)
	home := filepath.Join(t.TempDir(), "alice")
	listed := filepath.Join(home, ".conda")
	listFile := filepath.Join(listed, "environments.txt")
	at := func() []string {
		var got []string
		for _, r := range run(t, roster(map[string]string{"alice": home}),
			constrained("project_path", listed)) {
			if r["project_path"] == listed {
				got = append(got, r["warning"])
			}
		}
		return got
	}
	// conda strips the U+00A0 and micromamba keeps it, so both lines are undecided, and the first
	// is ~/.conda in conda's reading.
	testutil.WriteFile(t, listFile, listed+"\u00a0\n"+filepath.Join(home, "other")+"\u00a0\n")
	if got := at(); len(got) != 1 || !strings.Contains(got[0], "[count=2]") {
		t.Errorf("undecided lines: rows at %s = %q, want one finding with both lines counted", listed, got)
	}
	if runtime.GOOS == "windows" {
		return // creating a symbolic link needs a privilege on Windows
	}
	if err := os.Remove(listFile); err != nil {
		t.Fatal(err)
	}
	testutil.WriteFile(t, filepath.Join(home, "real.txt"), "")
	if err := os.Symlink(filepath.Join(home, "real.txt"), listFile); err != nil {
		t.Fatal(err)
	}
	if got := at(); len(got) != 1 || !strings.Contains(got[0], "environments.txt") {
		t.Errorf("a refused list: rows at %s = %q, want one finding", listed, got)
	}
}

// TestAStopAfterProbingTheListDirectoryIsTheStop: a stop right after ~/.conda is probed, with the
// account's environment cap already reached by its projects, ends the home's read there, so a named
// base location queued before it is answered with the stop, not with the cap, which the scan did
// not apply to it.
func TestAStopAfterProbingTheListDirectoryIsTheStop(t *testing.T) {
	noSystem(t)
	home := filepath.Join(t.TempDir(), "alice")
	base := filepath.Join(home, "miniconda3")
	writeRecord(t, base, "demo", "1.0", "0")
	if err := os.MkdirAll(filepath.Join(home, ".conda"), 0o755); err != nil {
		t.Fatal(err)
	}
	stopped := false
	probe := seams.ProbeProject
	probeWith(t, func(root, rel string) error {
		if rel == ".conda" {
			stopped = true
		}
		return probe(root, rel)
	})
	q := newQuery(map[string]struct{}{base: {}})
	scope := projectscan.HomeScope{Home: home, Owner: strconv.Itoa(os.Getuid()), Storage: fsscan.ClassNone,
		Wanted: func(dir string) bool { return dir == base }, Continue: func() bool { return !stopped }}
	q.identities(scope.Home, scope.Owner)
	q.environments = maxEnvironmentsPerHome
	var got []string
	for _, r := range q.homeRows(scope) {
		got = append(got, r.ProjectPath+" "+string(r.Warning.Code))
	}
	want := []string{base + " " + string(projectscan.WarnBudgetExhaustedInHome)}
	if !stopped || !reflect.DeepEqual(got, want) {
		t.Errorf("stopped %v, rows %q, want %q", stopped, got, want)
	}
}
