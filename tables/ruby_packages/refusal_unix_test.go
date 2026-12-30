//go:build unix

package ruby_packages

import (
	"context"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/osquery/osquery-go/plugin/table"

	"github.com/macadmins/osquery-extension/pkg/fsscan"
	"github.com/macadmins/osquery-extension/pkg/projectscan"
	"github.com/macadmins/osquery-extension/pkg/testutil"
)

// TestAHardLinkedLockfileIsRefused: a hard link to another file passes every path check, so the
// read refuses a file with more than one link. The table reports the refusal and outputs
// nothing from the linked file.
func TestAHardLinkedLockfileIsRefused(t *testing.T) {
	root := t.TempDir()
	home := filepath.Join(root, "alice")
	project := filepath.Join(home, "web")
	claudeList(t, home, project)
	elsewhere := filepath.Join(root, "elsewhere.lock")
	testutil.WriteFile(t, elsewhere, minimalLock("a", "1.0"))
	testutil.WriteFile(t, filepath.Join(project, gemfileFile), "")
	if err := os.Link(elsewhere, filepath.Join(project, gemfileLockFile)); err != nil {
		t.Skipf("hard links unavailable here: %v", err)
	}

	rows := run(t, roster(map[string]string{"alice": home}), table.QueryContext{})
	if got := packages(rows); len(got) != 0 {
		t.Errorf("gems from a hard-linked file were listed: %v", got)
	}
	got := warnings(rows)
	if len(got) != 1 || !strings.HasPrefix(got[0], gemfileLockFile+": "+warnSentences[projectscan.WarnProjectRefused]) {
		t.Errorf("warnings = %v, want one project_read_refused", got)
	}
}

// TestASymlinkedLockfileOutsideTheHomeIsReported: a link out of the home is not followed. The
// refusal is reported even when no other lockfile is readable, rather than read as a project
// with no gems.
func TestASymlinkedLockfileOutsideTheHomeIsReported(t *testing.T) {
	root := t.TempDir()
	home := filepath.Join(root, "alice")
	project := filepath.Join(home, "web")
	claudeList(t, home, project)
	outside := filepath.Join(root, "bob", "shared.lock")
	testutil.WriteFile(t, outside, minimalLock("a", "1.0"))
	testutil.WriteFile(t, filepath.Join(project, gemfileFile), "")
	if err := os.Symlink(outside, filepath.Join(project, gemfileLockFile)); err != nil {
		t.Skipf("symlinks unavailable here: %v", err)
	}

	rows := run(t, roster(map[string]string{"alice": home}), table.QueryContext{})
	if got := packages(rows); len(got) != 0 {
		t.Errorf("gems from outside the home were listed: %v", got)
	}
	got := warnings(rows)
	if len(got) != 1 || !strings.HasPrefix(got[0], gemfileLockFile+": "+warnSentences[projectscan.WarnSourceLinkRefused]) {
		t.Errorf("warnings = %v, want one source_link_refused", got)
	}
}

// TestAnInHomeSymlinkedLockfileIsFollowedOneHop: a lockfile shared between checkouts by a link
// inside the home is read, and a link to a link is not.
func TestAnInHomeSymlinkedLockfileIsFollowedOneHop(t *testing.T) {
	home := filepath.Join(t.TempDir(), "alice")
	project := filepath.Join(home, "web")
	claudeList(t, home, project)
	testutil.WriteFile(t, filepath.Join(home, "shared", "Gemfile.lock"), minimalLock("a", "1.0"))
	testutil.WriteFile(t, filepath.Join(project, gemfileFile), "")
	link := filepath.Join(project, gemfileLockFile)
	if err := os.Symlink(filepath.Join("..", "shared", "Gemfile.lock"), link); err != nil {
		t.Skipf("symlinks unavailable here: %v", err)
	}
	rows := run(t, roster(map[string]string{"alice": home}), table.QueryContext{})
	if got := packages(rows); len(got) != 1 || len(warnings(rows)) != 0 || rows[0]["scan_complete"] != "1" {
		t.Errorf("rows = %v, want the shared lockfile's gem and no warning", rows)
	}

	if err := os.Symlink("Gemfile.lock", filepath.Join(home, "shared", "chain.lock")); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(link); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join("..", "shared", "chain.lock"), link); err != nil {
		t.Fatal(err)
	}
	rows = run(t, roster(map[string]string{"alice": home}), table.QueryContext{})
	if got := warnings(rows); len(packages(rows)) != 0 || len(got) != 1 ||
		!strings.HasPrefix(got[0], gemfileLockFile+": "+warnSentences[projectscan.WarnSourceLinkRefused]) {
		t.Errorf("rows = %v, want a link to a link refused", rows)
	}
}

// TestARefusedLinkBesideAReadableLockfileIsReported: the readable lockfile's rows are listed,
// complete because scan_complete describes their own lockfile, with a finding that names the
// refused one.
func TestARefusedLinkBesideAReadableLockfileIsReported(t *testing.T) {
	root := t.TempDir()
	home := filepath.Join(root, "alice")
	project := filepath.Join(home, "web")
	testutil.WriteFile(t, filepath.Join(project, gemfileLockFile), minimalLock("a", "1.0"))
	testutil.WriteFile(t, filepath.Join(project, gemfileFile), "")
	testutil.WriteFile(t, filepath.Join(root, "bob", "gems.locked"), minimalLock("b", "1.0"))
	if err := os.Symlink(filepath.Join(root, "bob", "gems.locked"), filepath.Join(project, gemsLockedFile)); err != nil {
		t.Skipf("symlinks unavailable here: %v", err)
	}
	claudeList(t, home, project)
	rows := run(t, roster(map[string]string{"alice": home}), table.QueryContext{})
	got := warnings(rows)
	if len(got) != 1 || !strings.HasPrefix(got[0], gemsLockedFile+": "+warnSentences[projectscan.WarnSourceLinkRefused]) {
		t.Errorf("warnings = %v, want one gems.locked source_link_refused", got)
	}
	if listed := packages(rows); !reflect.DeepEqual(listed, []string{"a@1.0-ruby " + gemfileLockFile}) {
		t.Errorf("packages = %v, want the Gemfile.lock row", listed)
	}
	for _, r := range rows {
		if want := map[bool]string{true: "1", false: "0"}[r["package_name"] != ""]; r["scan_complete"] != want {
			t.Errorf("row = %v, want scan_complete = %s", r, want)
		}
	}
}

// TestAnUnreadableHomeIsOneRow: a home this process cannot open is one row for the account, not
// one per client list.
func TestAnUnreadableHomeIsOneRow(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root opens any directory")
	}
	home := filepath.Join(t.TempDir(), "alice")
	if err := os.MkdirAll(home, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(home, 0); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(home, 0o755) })
	rows := run(t, roster(map[string]string{"alice": home}), table.QueryContext{})
	if len(rows) != 1 || !strings.HasPrefix(rows[0]["warning"], warnSentences[projectscan.WarnHomeUnreadable]) ||
		rows[0]["uid"] != wantUID {
		t.Errorf("rows = %v, want one home_unreadable row", rows)
	}
}

// TestALinkedGemfileLeavesTheSelectionUndecided: Bundler takes a gems.rb or Gemfile only when
// File.file? follows it to a regular file, and this table does not follow links, so a lockfile
// whose selection depends on a linked one is listed incomplete with a
// ruby_lockfile_selection_undecided row, whatever the link points at.
func TestALinkedGemfileLeavesTheSelectionUndecided(t *testing.T) {
	undecided := warnSentences[warnLockfileSelectionUndecided]
	notSelected := warnSentences[warnLockfileNotSelected]
	for name, testCase := range map[string]struct {
		files map[string]string
		link  string
		want  []string
	}{
		"a dangling Gemfile":         {map[string]string{gemfileLockFile: minimalLock("a", "1.0")}, gemfileFile, []string{gemfileLockFile + ": " + undecided}},
		"a Gemfile linked to a file": {map[string]string{gemfileLockFile: minimalLock("a", "1.0"), "real": ""}, gemfileFile, []string{gemfileLockFile + ": " + undecided}},
		"a dangling gems.rb": {map[string]string{gemfileFile: "", gemfileLockFile: minimalLock("a", "1.0"),
			gemsLockedFile: minimalLock("b", "1.0")}, gemsRBFile, []string{gemfileLockFile + ": " + undecided, gemsLockedFile + ": " + undecided}},
		"a linked Gemfile beside a gems.rb": {map[string]string{gemsRBFile: "", gemfileLockFile: minimalLock("a", "1.0"),
			gemsLockedFile: minimalLock("b", "1.0")}, gemfileFile, []string{gemfileLockFile + ": " + notSelected}},
		"a linked gems.rb and no Gemfile": {map[string]string{gemfileLockFile: minimalLock("a", "1.0"),
			gemsLockedFile: minimalLock("b", "1.0")}, gemsRBFile, []string{gemfileLockFile + ": " + notSelected, gemsLockedFile + ": " + undecided}},
	} {
		home, project := projectWith(t, testCase.files)
		if err := os.Symlink(filepath.Join(project, "real"), filepath.Join(project, testCase.link)); err != nil {
			t.Fatal(err)
		}
		rows := run(t, roster(map[string]string{"alice": home}), table.QueryContext{})
		if got, want := packages(rows), lockPackages(testCase.files); len(want) == 0 || !reflect.DeepEqual(got, want) {
			t.Errorf("%s: packages = %v, want %v", name, got, want)
		}
		want := append([]string(nil), testCase.want...)
		sort.Strings(want)
		if got := warnings(rows); !reflect.DeepEqual(got, want) {
			t.Errorf("%s: warnings = %v, want %v", name, got, want)
		}
		for _, r := range rows {
			marked := false
			for _, warning := range want {
				marked = marked || strings.HasPrefix(warning, r["source_file"]+": ")
			}
			if wantComplete := map[bool]string{true: "0", false: "1"}[marked || r["warning"] != ""]; r["scan_complete"] != wantComplete {
				t.Errorf("%s: row %v, want scan_complete = %s", name, r, wantComplete)
			}
		}
	}
}

// TestAnUninspectableSystemDirectoryIsReported: a system directory the querying account cannot
// inspect, here below a parent it cannot search, is a row about it rather than skipped silently,
// and an absent one is skipped.
func TestAnUninspectableSystemDirectoryIsReported(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root opens any directory")
	}
	t.Cleanup(func() { systemRoots = func() []systemRoot { return nil } })
	parent := filepath.Join(systemTempDir(t), "rvm")
	installGem(t, filepath.Join(parent, "gems", "ruby-3.4.5"), "a", "1.0", "ruby", false, false)
	if err := os.Chmod(parent, 0); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(parent, 0o755) })
	root := filepath.Join(parent, "gems")
	systemRoots = func() []systemRoot {
		return []systemRoot{{root, []step{list(anyName)}}, {filepath.Join(systemTempDir(t), "absent"), []step{list(anyName)}}}
	}
	rows := systemRows(context.Background(), time.Now().Add(time.Minute), collectCaps)
	if len(rows) != 1 || rows[0].Entry.GemDir != root || rows[0].Warning.Code == "" {
		t.Errorf("rows = %+v, want one finding about %s", rows, root)
	}
}

// TestASystemDirectoryBelowALinkIsRefused: a symbolic link in a folder above a system gem
// directory's fixed path, which an Lstat of the last component does not see, is refused and
// reported, and no gem is read through it.
func TestASystemDirectoryBelowALinkIsRefused(t *testing.T) {
	t.Cleanup(func() { systemRoots = func() []systemRoot { return nil } })
	base := systemTempDir(t)
	installGem(t, filepath.Join(base, "other", "lib", "ruby", "gems", "3.4.0"), "rack", "3.0.0",
		"ruby", false, false)
	alias := filepath.Join(base, "alias")
	if err := os.Symlink(filepath.Join(base, "other"), alias); err != nil {
		t.Fatal(err)
	}
	root := filepath.Join(alias, "lib", "ruby", "gems")
	systemRoots = func() []systemRoot { return []systemRoot{{root, []step{list(anyName)}}} }
	rows := systemRows(context.Background(), time.Now().Add(time.Minute), collectCaps)
	if len(rows) != 1 || rows[0].Entry.Listed() || rows[0].Entry.GemDir != root ||
		rows[0].Warning.Code != warnGemDirLinkRefused {
		t.Errorf("rows = %+v, want one ruby_gem_dir_link_refused row about %s", rows, root)
	}
}

// TestALinkedSpecificationsInASystemDirectoryIsOneFinding: a symbolic link where a system gem
// directory has specifications, which the system reads do not probe for storage, is one finding
// about specifications, and specifications/default inside it is not opened.
func TestALinkedSpecificationsInASystemDirectoryIsOneFinding(t *testing.T) {
	base := systemTempDir(t)
	installGem(t, filepath.Join(base, "real"), "rack", "3.0.0", "ruby", false, false)
	if err := os.MkdirAll(filepath.Join(base, "Gems", "3.4.0"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(base, "real", specDir),
		filepath.Join(base, "Gems", "3.4.0", specDir)); err != nil {
		t.Fatal(err)
	}
	reader := gemReader{base: base, cont: func() bool { return true },
		read: func(string) ([]byte, error) { return nil, os.ErrNotExist }}
	items, stopped := readGemDir(reader, filepath.Join("Gems", "3.4.0"))
	if stopped || len(items) != 1 || items[0].source != specDir || items[0].warning.Code != warnGemDirLinkRefused {
		t.Errorf("stopped %v, items %+v, want one finding about specifications", stopped, items)
	}
}

// TestALinkDoesNotMakeARegularFileARubyABIDirectory: a link in specifications, which the second
// listing does not follow, leaves a regular file named like a Ruby ABI directory uncounted, while
// a link with such a name is counted.
func TestALinkDoesNotMakeARegularFileARubyABIDirectory(t *testing.T) {
	home := filepath.Join(t.TempDir(), "alice")
	rel := filepath.Join(".gem", "ruby", "3.4.0", specDir)
	testutil.WriteFile(t, filepath.Join(home, rel, "3.4"), "")
	target := t.TempDir()
	for _, name := range []string{"old-specs", "3.3"} {
		if err := os.Symlink(target, filepath.Join(home, rel, name)); err != nil {
			t.Fatal(err)
		}
	}
	count, stopped := abiDirCount(homeReader(home, ownerID(), func() bool { return true }), rel,
		[]string{"3.3", "3.4"})
	if count != 1 || stopped {
		t.Errorf("count %d, stopped %v, want the link 3.3 counted and the file 3.4 not", count, stopped)
	}
}

// TestAStopBeforeTheBundleConfigLinkFollowsNothing: the budget is checked again before a
// .bundle/config link is followed, so a stop after the first open probes nothing at its target.
func TestAStopBeforeTheBundleConfigLinkFollowsNothing(t *testing.T) {
	home, project := projectWith(t, map[string]string{"conf/config": "---\nBUNDLE_PATH: custom\n"})
	if err := os.MkdirAll(filepath.Join(project, ".bundle"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join("..", "conf", "config"), filepath.Join(project, bundleConfigFile)); err != nil {
		t.Fatal(err)
	}
	saved := seams
	t.Cleanup(func() { seams = saved })
	var probed []string
	probe := seams.ProbeProject
	seams.ProbeProject = func(base, rel string) error {
		probed = append(probed, rel)
		return probe(base, rel)
	}
	// Three checks pass: before the .bundle probe, after it and before the first open.
	scope := projectscan.ProjectScope{Home: home, Owner: ownerID(), Storage: fsscan.ClassNone,
		Continue: budgetOf(3)}
	scope.Project.Abs, scope.Project.Rel = project, filepath.Base(project)
	installedProjectRows(scope)
	want := []string{filepath.Join(filepath.Base(project), ".bundle")}
	if !reflect.DeepEqual(probed, want) {
		t.Errorf("probed %v, want only %v", probed, want)
	}
}

// TestALinkedBundleConfigIsNotAnEngineDirectoryLink: a .bundle/config link, which
// readBundleConfig follows, is not an engine directory, so listing .bundle for `<engine>` does not
// count it as a refused link, while a link named like an engine still is.
func TestALinkedBundleConfigIsNotAnEngineDirectoryLink(t *testing.T) {
	home, project := projectWith(t, map[string]string{gemfileFile: "",
		"conf/config": "---\nBUNDLE_PATH: \"custom\"\n"})
	installGem(t, filepath.Join(project, "custom", "ruby", "3.4.0"), "rack", "3.0.0", "ruby", false, false)
	if err := os.MkdirAll(filepath.Join(project, ".bundle"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join("..", "conf", "config"), filepath.Join(project, bundleConfigFile)); err != nil {
		t.Fatal(err)
	}
	rows := run(t, roster(map[string]string{"alice": home}), table.QueryContext{})
	if got := warnings(rows); len(got) != 0 {
		t.Errorf("warnings = %v, want none", got)
	}
	if got := installedRows(rows); len(got) != 1 || !strings.HasPrefix(got[0], "rack@") {
		t.Errorf("installed = %v, want rack", got)
	}
	if err := os.Symlink(t.TempDir(), filepath.Join(project, ".bundle", "jruby")); err != nil {
		t.Fatal(err)
	}
	rows = run(t, roster(map[string]string{"alice": home}), table.QueryContext{})
	want := []string{warnSentences[warnGemDirLinkRefused] + " [count=1]"}
	if got := warnings(rows); !reflect.DeepEqual(got, want) {
		t.Errorf("warnings = %v, want %v", got, want)
	}
}

// TestARubyABILinkRenamedBetweenListingsIsCounted: a link the first listing of specifications
// saw as 3.4, renamed to 3.5 before the second, is still counted, as the second listing gives
// each entry's name and type together.
func TestARubyABILinkRenamedBetweenListingsIsCounted(t *testing.T) {
	home := filepath.Join(t.TempDir(), "alice")
	rel := filepath.Join(".gem", "ruby", "3.4.0", specDir)
	if err := os.MkdirAll(filepath.Join(home, rel), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(t.TempDir(), filepath.Join(home, rel, "3.5")); err != nil {
		t.Fatal(err)
	}
	count, stopped := abiDirCount(homeReader(home, ownerID(), func() bool { return true }), rel,
		[]string{"3.4"})
	if count != 1 || stopped {
		t.Errorf("count %d, stopped %v, want the renamed link counted", count, stopped)
	}
}

// TestAGemAGroupMemberInstalledIsListed: rvm's multi-user installation belongs to root and the rvm
// group, and a gem a member installs without sudo belongs to the member. It is listed when every
// directory down to it can be written by that group and not by every account. Any other gem that
// neither the directory's owner nor root owns is refused and counted: one whose specification is of
// another group or writable by every account, and every such gem in a system directory no group
// installs in. dirOwner gives the directory another owner than the
// account running the test, which owns the files.
func TestAGemAGroupMemberInstalledIsListed(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root owns the fixture, and root's files pass the owner check")
	}
	savedOwner, savedRoots := dirOwner, groupInstallRoots
	t.Cleanup(func() {
		systemRoots, dirOwner, groupInstallRoots = func() []systemRoot { return nil }, savedOwner, savedRoots
	})
	if !reflect.DeepEqual(savedRoots, []string{"/usr/local/rvm/rubies", "/usr/local/rvm/gems"}) {
		t.Errorf("a group installs in %q", savedRoots)
	}
	dirOwner = func(path string) (string, bool, error) {
		_, ok, err := savedOwner(path)
		uid, _ := otherAccount()
		return uid, ok, err
	}
	for name, testCase := range map[string]struct {
		base, gemDir, specs os.FileMode
		group, listed       bool
		// file is the specification's mode, 0664 as rvm's umask leaves it when 0, and otherGroup
		// gives it another group of the test account's.
		file       os.FileMode
		otherGroup bool
	}{
		"rvm's modes": {base: 0o775, gemDir: 0o775, specs: 0o775, group: true, listed: true},
		"rvm's modes with setgid": {base: 0o775 | os.ModeSetgid, gemDir: 0o775 | os.ModeSetgid,
			specs: 0o775 | os.ModeSetgid, group: true, listed: true},
		"a specification without group write":  {base: 0o775, gemDir: 0o775, specs: 0o775, group: true, listed: true, file: 0o640},
		"a specification every account writes": {base: 0o775, gemDir: 0o775, specs: 0o775, group: true, file: 0o666},
		"a specification of another group":     {base: 0o775, gemDir: 0o775, specs: 0o775, group: true, otherGroup: true},
		"no group installs there":              {base: 0o775, gemDir: 0o775, specs: 0o775},
		"specifications not the group's":       {base: 0o775, gemDir: 0o775, specs: 0o755, group: true},
		"a gem directory not the group's":      {base: 0o775, gemDir: 0o755, specs: 0o775, group: true},
		"specifications every account writes":  {base: 0o775, gemDir: 0o775, specs: 0o777, group: true},
		"a gem directory every account writes": {base: 0o775, gemDir: 0o777, specs: 0o775, group: true},
		"a sticky root every account writes":   {base: 0o777 | os.ModeSticky, gemDir: 0o775, specs: 0o775, group: true},
	} {
		base := filepath.Join(systemTempDir(t), "gems")
		gemDir := filepath.Join(base, "ruby-3.4.5")
		installGem(t, gemDir, "rack", "3.0.0", "ruby", false, false)
		for dir, mode := range map[string]os.FileMode{base: testCase.base, gemDir: testCase.gemDir,
			filepath.Join(gemDir, specDir): testCase.specs} {
			if err := os.Chmod(dir, mode); err != nil {
				t.Fatal(err)
			}
		}
		specification := filepath.Join(gemDir, specDir, "rack-3.0.0.gemspec")
		mode := testCase.file
		if mode == 0 {
			mode = 0o664
		}
		if err := os.Chmod(specification, mode); err != nil {
			t.Fatal(err)
		}
		if testCase.otherGroup && !giveAnotherGroup(t, specification) {
			t.Logf("%s: the test account is in one group, so only TestAGroupsFileIsItsMembers covers it", name)
			continue
		}
		systemRoots = func() []systemRoot { return []systemRoot{{base, []step{list(anyName)}}} }
		groupInstallRoots = nil
		if testCase.group {
			groupInstallRoots = []string{base}
		}
		rows := run(t, roster(map[string]string{"alice": t.TempDir()}), table.QueryContext{})
		if testCase.listed {
			want := []string{"rack@3.0.0 specifications " + gemDir + " "}
			if got := installedRows(rows); !reflect.DeepEqual(got, want) || len(warnings(rows)) != 0 {
				t.Errorf("%s: installed = %v, warnings %q, want %v", name, got, warnings(rows), want)
			}
			continue
		}
		if got := warnings(rows); len(installedRows(rows)) != 0 || len(got) != 1 ||
			!strings.Contains(got[0], "reason="+string(fsscan.ClassOwnerMismatch)) {
			t.Errorf("%s: rows = %v, want one row with reason=owner_mismatch and no gem", name, rows)
		}
	}
}

// giveAnotherGroup gives a file a group of the test account's other than its own, and reports
// whether there was one, as only root can give a file any other.
func giveAnotherGroup(t *testing.T, path string) bool {
	t.Helper()
	groups, err := os.Getgroups()
	if err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	for _, group := range groups {
		if stat, ok := info.Sys().(*syscall.Stat_t); ok && uint32(group) != stat.Gid &&
			os.Chown(path, -1, group) == nil {
			return true
		}
	}
	return false
}

// TestAGroupsFileIsItsMembers: a file in a folder a group installs in is taken for a member's only
// when it is of that group and not every account can write it.
func TestAGroupsFileIsItsMembers(t *testing.T) {
	const rvm, nogroup = 1001, 65534
	for name, testCase := range map[string]struct {
		mode, group uint32
		want        bool
	}{
		"as rvm's umask leaves it": {0o100664, rvm, true}, "a member's own umask": {0o100640, rvm, true},
		"another group": {0o100644, nogroup, false}, "root's group": {0o100644, 0, false},
		"every account writes it": {0o100666, rvm, false}, "both": {0o100666, nogroup, false},
	} {
		if got := groupInstalled(testCase.mode, testCase.group, rvm); got != testCase.want {
			t.Errorf("%s: %v, want %v", name, got, testCase.want)
		}
	}
}
