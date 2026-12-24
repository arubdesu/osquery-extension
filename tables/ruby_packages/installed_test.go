package ruby_packages

import (
	"context"
	"fmt"
	"io"
	"maps"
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

// gemspec is a gem specification as RubyGems writes it for an installed gem, with an extensions
// stub line when extensions is set.
func gemspec(name, version, platform string, extensions bool) string {
	stub := "# stub: " + name + " " + version + " " + platform + " lib\n"
	if extensions {
		stub += "# stub: ext/" + name + "/extconf.rb\n"
	}
	return generated(stub)
}

// installGem writes a gem's specification into a gem directory, and its build marker when built.
func installGem(t *testing.T, gemDir, name, version, platform string, extensions, built bool) {
	t.Helper()
	fullName := name + "-" + version
	if platform != "ruby" {
		fullName += "-" + platform
	}
	testutil.WriteFile(t, filepath.Join(gemDir, specDir, fullName+".gemspec"),
		gemspec(name, version, platform, extensions))
	if built {
		testutil.WriteFile(t, filepath.Join(gemDir, extensionsDir, "arm64-darwin-24", "3.4.0", fullName,
			buildComplete), "")
	}
}

// systemTempDir is a test directory for a system gem directory, with any symbolic link in its
// path resolved, such as macOS's /var, since a system directory is opened from the filesystem
// root with a link in any folder refused.
func systemTempDir(t *testing.T) string {
	t.Helper()
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	return dir
}

// installedRows returns "<name>@<version> <source_file> <gem_dir> <extension_built>" for each
// installed gem row.
func installedRows(rows []map[string]string) []string {
	var out []string
	for _, r := range rows {
		if r["source"] == sourceInstalled && r["package_name"] != "" {
			out = append(out, r["package_name"]+"@"+r["version"]+" "+r["source_file"]+" "+r["gem_dir"]+
				" "+r["extension_built"])
		}
	}
	sort.Strings(out)
	return out
}

// TestListsGemsInstalledInAHome: the user installation directory and version managers' Rubies
// are read, `~/.gem/specs` is not, and each row names its gem directory as gem_dir and
// project_path, with extension_built for a gem with extensions that is not a default gem, and
// has_extensions for each gem from its stub line of extensions.
func TestListsGemsInstalledInAHome(t *testing.T) {
	home := filepath.Join(t.TempDir(), "alice")
	user := filepath.Join(home, ".gem", "ruby", "3.4.0")
	rbenv := filepath.Join(home, ".rbenv", "versions", "3.4.5", "lib", "ruby", "gems", "3.4.0")
	installGem(t, user, "rack", "3.0.8", "ruby", false, false)
	installGem(t, user, "nokogiri", "1.16.0", "arm64-darwin", true, true)
	installGem(t, user, "sqlite3", "2.0.0", "ruby", true, false)
	asdf := filepath.Join(home, ".asdf", "installs", "ruby", "3.3.6", "lib", "ruby", "gems", "3.3.0")
	installGem(t, asdf, "bcrypt", "3.1.20", "ruby", true, false)
	testutil.WriteFile(t, filepath.Join(rbenv, defaultSpecDir, "json-2.9.1.gemspec"),
		gemspec("json", "2.9.1", "ruby", true))
	testutil.WriteFile(t, filepath.Join(home, ".gem", "specs", "rubygems.org%443", "1.0.0", specDir,
		"a-1.0.gemspec"), gemspec("a", "1.0", "ruby", false))
	testutil.WriteFile(t, filepath.Join(user, specDir, ".hidden.gemspec"), gemspec("b", "1.0", "ruby", false))
	testutil.WriteFile(t, filepath.Join(user, specDir, "readme.txt"), "never read")
	rows := run(t, roster(map[string]string{"alice": home}), table.QueryContext{})
	want := []string{
		"bcrypt@3.1.20 specifications " + asdf + " 0",
		"json@2.9.1 specifications/default " + rbenv + " ",
		"nokogiri@1.16.0 specifications " + user + " 1",
		"rack@3.0.8 specifications " + user + " ",
		"sqlite3@2.0.0 specifications " + user + " 0",
	}
	if got := installedRows(rows); !reflect.DeepEqual(got, want) || len(warnings(rows)) != 0 {
		t.Fatalf("installed = %v, warnings %v, want %v", got, warnings(rows), want)
	}
	for _, r := range rows {
		if len(r) != len(RubyPackagesColumns()) || r["project_path"] != r["gem_dir"] ||
			r["scan_complete"] != "1" || r["user"] != "alice" || r["checksum_recorded"] != "" ||
			r["relationship"] != "" {
			t.Errorf("row %v", r)
		}
	}
	declared := map[string]string{}
	for _, r := range rows {
		declared[r["package_name"]] = r["has_extensions"]
	}
	if want := map[string]string{"bcrypt": "1", "json": "1", "nokogiri": "1", "rack": "0",
		"sqlite3": "1"}; !reflect.DeepEqual(declared, want) {
		t.Errorf("has_extensions = %v, want %v", declared, want)
	}
	rows = run(t, roster(map[string]string{"alice": home}), onPath(rbenv))
	if got := installedRows(rows); len(got) != 1 || !strings.HasPrefix(got[0], "json@") {
		t.Errorf("narrowed to %s: %v", rbenv, got)
	}
}

// TestListsTheDefaultGemDirectoriesOfOtherEngines: a version manager's JRuby installs into
// `<prefix>/lib/ruby/gems/shared` and its TruffleRuby into `<prefix>/lib/gems`, their engines'
// Gem.default_dir, and the gems of both are listed.
func TestListsTheDefaultGemDirectoriesOfOtherEngines(t *testing.T) {
	home := filepath.Join(t.TempDir(), "alice")
	jruby := filepath.Join(home, ".rbenv", "versions", "jruby-9.4.8.0", "lib", "ruby", "gems", "shared")
	truffle := filepath.Join(home, ".rbenv", "versions", "truffleruby-25.0.0", "lib", "gems")
	rvmTruffle := filepath.Join(home, ".rvm", "rubies", "truffleruby-25.0.0", "lib", "gems")
	installGem(t, jruby, "rake", "13.0.0", "ruby", false, false)
	installGem(t, truffle, "rack", "3.0.8", "ruby", false, false)
	installGem(t, rvmTruffle, "json", "2.9.1", "ruby", false, false)
	rows := run(t, roster(map[string]string{"alice": home}), table.QueryContext{})
	want := []string{
		"json@2.9.1 specifications " + rvmTruffle + " ",
		"rack@3.0.8 specifications " + truffle + " ",
		"rake@13.0.0 specifications " + jruby + " ",
	}
	if got := installedRows(rows); !reflect.DeepEqual(got, want) || len(warnings(rows)) != 0 {
		t.Fatalf("installed = %v, warnings %v, want %v", got, warnings(rows), want)
	}
}

// TestCountsGemSpecificationsNotRead: a specification with no stub line, one with a stub line
// RubyGems raises an error reading and one with a value this table does not report are each
// counted, and the directory's other gems are incomplete.
func TestCountsGemSpecificationsNotRead(t *testing.T) {
	home := filepath.Join(t.TempDir(), "alice")
	user := filepath.Join(home, ".gem", "ruby", "3.4.0")
	installGem(t, user, "rack", "3.0.8", "ruby", false, false)
	for name, content := range map[string]string{
		"old-1.0.gemspec":       "Gem::Specification.new do |s|\n  s.name = \"old\"\nend\n",
		"other-1.0.gemspec":     "# -*- encoding: utf-8 -*-\nGem::Specification.new\n",
		"empty-1.0.gemspec":     generated("# stub: \n"),
		"current-1.0.gemspec":   gemspec("current", "1.0", "current", false),
		"unwritten-1.gemspec":   gemspec("unwritten", "1.0-rc1", "ruby", false),
		"truncated-1.0.gemspec": "# -*- encoding: utf-8 -*-\n# stub: truncated 1.0 ruby lib\n",
	} {
		testutil.WriteFile(t, filepath.Join(user, specDir, name), content)
	}
	rows := run(t, roster(map[string]string{"alice": home}), table.QueryContext{})
	want := []string{
		"specifications: " + warnSentences[warnEntriesDropped] + " [count=2]",
		"specifications: " + warnSentences[warnGemspecStubMalformed] + " [count=1]",
		"specifications: " + warnSentences[warnGemspecStubMissing] + " [count=3]",
	}
	sort.Strings(want)
	if got := warnings(rows); !reflect.DeepEqual(got, want) {
		t.Errorf("warnings = %v, want %v", got, want)
	}
	for _, r := range rows {
		if r["scan_complete"] != "0" || r["gem_dir"] != user {
			t.Errorf("row %v", r)
		}
	}
}

// TestListsGemsInstalledInAProject: vendor/bundle's `<engine>/<ABI version>` and the BUNDLE_PATH
// .bundle/config names inside the project are read, with the project as project_path, and a
// BUNDLE_PATH outside it, or a .bundle/config outside the set of forms read, is a finding.
func TestListsGemsInstalledInAProject(t *testing.T) {
	for name, testCase := range map[string]struct {
		config    string
		installed []string
		warning   string
	}{
		"vendor/bundle": {"", []string{"a@1.0 vendor/bundle/ruby/3.4.0"}, ""},
		"BUNDLE_PATH inside": {"---\nBUNDLE_PATH: \"gems\"\n",
			[]string{"a@1.0 vendor/bundle/ruby/3.4.0", "b@1.0 gems/ruby/3.4.0"}, ""},
		"BUNDLE_PATH a gem directory": {"---\nBUNDLE_PATH: \"gems/ruby/3.4.0\"\n",
			[]string{"a@1.0 vendor/bundle/ruby/3.4.0", "b@1.0 gems/ruby/3.4.0"}, ""},
		"BUNDLE_PATH outside": {"---\nBUNDLE_PATH: \"../shared\"\n",
			[]string{"a@1.0 vendor/bundle/ruby/3.4.0"},
			bundleConfigFile + ": " + warnSentences[warnBundlePathOutside]},
		"unread": {"---\nBUNDLE_PATH: ~\n", []string{"a@1.0 vendor/bundle/ruby/3.4.0"},
			bundleConfigFile + ": " + warnSentences[warnBundleConfigUnread]},
	} {
		files := map[string]string{gemfileFile: "", gemfileLockFile: minimalLock("a", "1.0"),
			"vendor/bundle/ruby/3.4.0/specifications/a-1.0.gemspec": gemspec("a", "1.0", "ruby", false),
			"gems/ruby/3.4.0/specifications/b-1.0.gemspec":          gemspec("b", "1.0", "ruby", false),
			"vendor/bundle/ruby/specs/specifications/c-1.0.gemspec": gemspec("c", "1.0", "ruby", false)}
		if testCase.config != "" {
			files[bundleConfigFile] = testCase.config
		}
		home, project := projectWith(t, files)
		rows := run(t, roster(map[string]string{"alice": home}), table.QueryContext{})
		var got []string
		for _, r := range rows {
			if r["source"] == sourceInstalled && r["package_name"] != "" {
				rel, _ := filepath.Rel(project, r["gem_dir"])
				got = append(got, r["package_name"]+"@"+r["version"]+" "+filepath.ToSlash(rel))
				if r["project_path"] != project || r["scan_complete"] != "1" {
					t.Errorf("%s: row %v", name, r)
				}
			}
		}
		sort.Strings(got)
		if !reflect.DeepEqual(got, testCase.installed) {
			t.Errorf("%s: installed = %v, want %v", name, got, testCase.installed)
		}
		var want []string
		if testCase.warning != "" {
			want = []string{testCase.warning}
		}
		if got := warnings(rows); !reflect.DeepEqual(got, want) {
			t.Errorf("%s: warnings = %v, want %v", name, got, want)
		}
	}
}

// TestALinkedGemDirectoryIsRefused: a symbolic link where a gem directory is found is not
// followed, and is a ruby_gem_dir_link_refused row.
func TestALinkedGemDirectoryIsRefused(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("creating a symbolic link needs a privilege the test may not have")
	}
	home := filepath.Join(t.TempDir(), "alice")
	elsewhere := filepath.Join(t.TempDir(), "gems")
	installGem(t, elsewhere, "a", "1.0", "ruby", false, false)
	if err := os.MkdirAll(filepath.Join(home, ".gem", "ruby"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(elsewhere, filepath.Join(home, ".gem", "ruby", "3.4.0")); err != nil {
		t.Fatal(err)
	}
	rows := run(t, roster(map[string]string{"alice": home}), table.QueryContext{})
	got := warnings(rows)
	if len(installedRows(rows)) != 0 || len(got) != 1 ||
		!strings.Contains(got[0], warnSentences[warnGemDirLinkRefused]) {
		t.Errorf("installed %v, warnings %v", installedRows(rows), got)
	}
}

// TestSystemGemDirectories: a system gem directory's gems are rows with no user or project_path
// and the directory as gem_dir, and a query naming a user or project path does not read them.
func TestSystemGemDirectories(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("dirOwner reports no system directory on Windows, which has none at a fixed path")
	}
	root := filepath.Join(systemTempDir(t), "Gems")
	gemDir := filepath.Join(root, "2.6.0")
	installGem(t, gemDir, "nokogiri", "1.13.8", "ruby", true, true)
	testutil.WriteFile(t, filepath.Join(gemDir, defaultSpecDir, "json-2.1.0.gemspec"),
		gemspec("json", "2.1.0", "ruby", false))
	systemRoots = func() []systemRoot { return []systemRoot{{root, []step{list(anyName)}}} }
	t.Cleanup(func() { systemRoots = func() []systemRoot { return nil } })
	home := filepath.Join(t.TempDir(), "alice")
	if err := os.MkdirAll(home, 0o755); err != nil {
		t.Fatal(err)
	}
	clienter := roster(map[string]string{"alice": home})
	rows := run(t, clienter, table.QueryContext{})
	want := []string{"json@2.1.0 specifications/default " + gemDir + " ",
		"nokogiri@1.13.8 specifications " + gemDir + " 1"}
	if got := installedRows(rows); !reflect.DeepEqual(got, want) {
		t.Fatalf("installed = %v, want %v", got, want)
	}
	for _, r := range rows {
		if r["user"] != "" || r["project_path"] != "" || r["scan_complete"] != "1" {
			t.Errorf("row %v", r)
		}
	}
	if rows := run(t, clienter, onPath(gemDir)); len(installedRows(rows)) != 0 {
		t.Errorf("a project_path query read the system directories: %v", installedRows(rows))
	}
}

// TestTheGemInstallDirectoriesOfLinuxPackagesAreRead: the directories a distribution's packaged
// Ruby installs into with `sudo gem install`, which no package lists, are system directories on
// Linux, and one below another base with the same steps gives the gems in it.
func TestTheGemInstallDirectoriesOfLinuxPackagesAreRead(t *testing.T) {
	if runtime.GOOS != "linux" && runtime.GOOS != "darwin" {
		t.Skip("dirOwner reports no system directory on Windows")
	}
	t.Cleanup(func() { systemRoots = func() []systemRoot { return nil } })
	for _, testCase := range []struct{ base, below string }{
		// rubygems-integration's operating_system.rb, on Debian and Ubuntu.
		{"/var/lib/gems", "3.3.0"},
		// operating_system.rb in Fedora's ruby package, for gem install run as root.
		{"/usr/local/share/gems", ""},
		// The same file in RHEL 10's ruby4.0, Amazon Linux's ruby3.2-rubygems and ruby3.4-rubygems,
		// the first build of the latter, the first two of ruby4.0-rubygems, and RHEL 7's
		// rh-ruby30-rubygems.
		{"/usr/local/share", "ruby4.0/gems/ruby4.0"},
		{"/usr/local/share", "ruby3.2-gems"},
		{"/usr/local/share", "ruby3.4-gems"},
		{"/usr/local/share", "ruby3.4/share/gems"},
		{"/usr/share/gems/ruby4.0", ""},
		{"/opt/rh", "rh-ruby30/root/usr/local/share/gems"},
		// Gem.default_dir where the same file names another directory for the gem command alone.
		{"/usr/share/gems", ""},
		{"/usr/share/ruby3.2-gems", ""},
		{"/opt/rh", "rh-ruby30/root/usr/share/gems"},
		{"/opt/rh", "rh-ruby24/root/usr/share/gems"},
		// The packaged default gems of RHEL 10's ruby4.0, where setup.rb of a newer RubyGems puts
		// the Bundler it comes with.
		{"/usr/share/ruby4.0/gems/ruby4.0", ""},
		// gentoo-defaults-5.rb in dev-ruby/rubygems, on a 64-bit platform and a 32-bit one.
		{"/usr/local/lib64/ruby/gems", "3.4.0"},
		{"/usr/local/lib/ruby/gems", "3.4.0"},
		// GEM_HOME in docker-library/ruby's Dockerfile.template.
		{"/usr/local/bundle", ""},
		// Ruby's own Gem.default_dir on Alpine, Arch and Void, and on openSUSE, Slackware and Solus,
		// and on Debian and Ubuntu with DEBIAN_DISABLE_RUBYGEMS_INTEGRATION set.
		{"/usr/lib/ruby/gems", "4.0.0"},
		{"/usr/lib64/ruby/gems", "3.4.0"},
	} {
		var found []systemRoot
		for _, root := range systemRootsOn("linux") {
			if root.base == testCase.base {
				found = append(found, root)
			}
		}
		if len(found) == 0 {
			t.Errorf("%s: not a system directory on Linux", testCase.base)
			continue
		}
		for _, root := range systemRootsOn("darwin") {
			if root.base == testCase.base && root.base != "/usr/local/lib/ruby/gems" {
				t.Errorf("%s is read on macOS", testCase.base)
			}
		}
		base := filepath.Join(systemTempDir(t), "gems")
		gemDir := filepath.Join(base, filepath.FromSlash(testCase.below))
		installGem(t, gemDir, "nokogiri", "1.16.0", "ruby", true, true)
		systemRoots = func() []systemRoot {
			roots := slices.Clone(found)
			for index := range roots {
				roots[index].base = base
			}
			return roots
		}
		rows := run(t, roster(map[string]string{"alice": t.TempDir()}), table.QueryContext{})
		want := []string{"nokogiri@1.16.0 specifications " + gemDir + " 1"}
		if got := installedRows(rows); !reflect.DeepEqual(got, want) || len(warnings(rows)) != 0 {
			t.Errorf("%s: installed = %v, warnings %q, want %v", testCase.base, got, warnings(rows), want)
		}
	}
}

// TestALinkedLibDirectoryIsReadOnce: Arch and Void link /usr/lib64 to lib, and Solus /usr/lib to
// lib64, so the gems are listed under the directory itself, with no row about the link. A link to
// anything else is reported.
func TestALinkedLibDirectoryIsReadOnce(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("dirOwner reports no system directory on Windows")
	}
	t.Cleanup(func() { systemRoots = func() []systemRoot { return nil } })
	for _, testCase := range []struct {
		real, link, target string
		refused            int
	}{
		{"lib", "lib64", "lib", 0}, {"lib64", "lib", "lib64", 0}, {"lib", "lib64", "/lib", 0},
		{"lib", "lib64", "other", 1},
	} {
		prefix := systemTempDir(t)
		gemDir := filepath.Join(prefix, testCase.real, "ruby", "gems", "3.4.0")
		installGem(t, gemDir, "rack", "3.0.0", "ruby", false, false)
		target := testCase.target
		if filepath.IsAbs(target) {
			target = filepath.Join(prefix, target)
		}
		if err := os.Symlink(target, filepath.Join(prefix, testCase.link)); err != nil {
			t.Fatal(err)
		}
		systemRoots = func() []systemRoot {
			return []systemRoot{{filepath.Join(prefix, "lib", "ruby", "gems"), []step{list(anyName)}},
				{filepath.Join(prefix, "lib64", "ruby", "gems"), []step{list(anyName)}}}
		}
		rows := run(t, roster(map[string]string{"alice": t.TempDir()}), table.QueryContext{})
		want := []string{"rack@3.0.0 specifications " + gemDir + " "}
		if got := installedRows(rows); !reflect.DeepEqual(got, want) || len(warnings(rows)) != testCase.refused {
			t.Errorf("%+v: installed = %v, warnings %q, want %v", testCase, got, warnings(rows), want)
		}
	}
}

// TestAFindingAboutADirectoryTwoRootsListIsOneRow: /usr/local/share is listed for the two layouts
// of a versioned Ruby, so a listing past its cap is reported once.
func TestAFindingAboutADirectoryTwoRootsListIsOneRow(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("dirOwner reports no system directory on Windows")
	}
	t.Cleanup(func() { systemRoots = func() []systemRoot { return nil } })
	base := systemTempDir(t)
	for index := range maxListedEntries + 1 {
		if err := os.Mkdir(filepath.Join(base, fmt.Sprintf("folder%d", index)), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	systemRoots = func() []systemRoot {
		var roots []systemRoot
		for _, root := range systemRootsOn("linux") {
			if root.base == "/usr/local/share" {
				roots = append(roots, systemRoot{base, root.steps})
			}
		}
		return roots
	}
	rows := systemRows(context.Background(), time.Now().Add(time.Minute), collectCaps)
	if len(rows) != 1 || rows[0].Entry.GemDir != base || rows[0].Warning.Code != warnEntriesTruncated {
		t.Errorf("rows = %+v, want one entries_truncated row about %s", rows, base)
	}
}

// TestManyOtherFoldersDoNotHideRubys: Homebrew's Cellar has a folder for every formula, and other
// listed folders have more than Ruby's too, so more than 256 of others' neither hide Ruby's nor give
// a warning.
func TestManyOtherFoldersDoNotHideRubys(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("dirOwner reports no system directory on Windows")
	}
	t.Cleanup(func() { systemRoots = func() []systemRoot { return nil } })
	for _, testCase := range []struct {
		platform, base string
		below          []string
	}{
		{"darwin", "/opt/homebrew/Cellar", []string{"ruby/3.4.1/lib/ruby/gems/3.4.0", "ruby@3.3/3.3.6/lib/ruby/gems/3.3.0"}},
		{"darwin", "/usr/local/Cellar", []string{"ruby/3.4.1/lib/ruby/gems/3.4.0"}},
		{"linux", "/home/linuxbrew/.linuxbrew/Cellar", []string{"ruby/3.4.1/lib/ruby/gems/3.4.0"}},
		{"linux", "/usr/local/share", []string{"ruby3.4-gems", "ruby4.0/gems/ruby4.0"}},
		{"linux", "/opt/rh", []string{"rh-ruby30/root/usr/share/gems"}},
	} {
		base := systemTempDir(t)
		for index := range 300 {
			if err := os.Mkdir(filepath.Join(base, fmt.Sprintf("aaa%03d", index)), 0o755); err != nil {
				t.Fatal(err)
			}
		}
		var want []string
		for _, below := range testCase.below {
			gemDir := filepath.Join(base, filepath.FromSlash(below))
			installGem(t, gemDir, "rack", "3.0.0", "ruby", false, false)
			want = append(want, "rack@3.0.0 specifications "+gemDir+" ")
		}
		var roots []systemRoot
		for _, root := range systemRootsOn(testCase.platform) {
			if root.base == testCase.base {
				roots = append(roots, systemRoot{base, root.steps})
			}
		}
		systemRoots = func() []systemRoot { return roots }
		rows := run(t, roster(map[string]string{"alice": t.TempDir()}), table.QueryContext{})
		got := installedRows(rows)
		slices.Sort(got)
		if !reflect.DeepEqual(got, want) || len(warnings(rows)) != 0 {
			t.Errorf("%s: installed = %v, warnings %q, want %v", testCase.base, got, warnings(rows), want)
		}
	}
}

// TestTheFoldersFollowedFromOneListingAreCapped: past 256 folders a listing keeps, the later ones
// are not followed, and one row says so.
func TestTheFoldersFollowedFromOneListingAreCapped(t *testing.T) {
	home := filepath.Join(t.TempDir(), "alice")
	versions := filepath.Join(home, ".rbenv", "versions")
	for index := range maxGemDirEntries + 1 {
		installGem(t, filepath.Join(versions, fmt.Sprintf("3.4.%03d", index), "lib", "ruby", "gems", "3.4.0"),
			"rack", "3.0.0", "ruby", false, false)
	}
	rows := run(t, roster(map[string]string{"alice": home}), table.QueryContext{})
	if got := warnings(rows); len(installedRows(rows)) != maxGemDirEntries || len(got) != 1 ||
		!strings.Contains(got[0], "limit=256") {
		t.Errorf("%d gems, warnings %q, want %d and one with limit=256", len(installedRows(rows)), got, maxGemDirEntries)
	}
}

// TestEachCapOfAListingIsReported: a listing past 4,096 entries, whose names are checked after it
// stops, and one with more than 256 folders to follow, each give a warning with that limit, and a
// listing past both gives the two. No more than 256 folders are followed.
func TestEachCapOfAListingIsReported(t *testing.T) {
	saved := readDirEntries
	t.Cleanup(func() { readDirEntries = saved })
	for name, testCase := range map[string]struct {
		others, versions, followed int
		limits                     []int64
	}{
		"neither cap":                      {others: maxListedEntries - 256, versions: 256, followed: 256},
		"more to follow":                   {versions: 257, followed: 256, limits: []int64{256}},
		"more entries, none to follow":     {others: maxListedEntries + 1, limits: []int64{4096}},
		"more entries, some to follow":     {others: maxListedEntries - 9, versions: 10, followed: 9, limits: []int64{4096}},
		"more entries, all to follow":      {versions: maxListedEntries + 1, followed: 256, limits: []int64{4096, 256}},
		"more entries, over 256 to follow": {others: 3800, versions: 300, followed: 256, limits: []int64{4096, 256}},
	} {
		base := t.TempDir()
		cellar := filepath.Join(base, "Cellar")
		if err := os.Mkdir(cellar, 0o755); err != nil {
			t.Fatal(err)
		}
		for index := range testCase.others {
			testutil.WriteFile(t, filepath.Join(cellar, fmt.Sprintf("aaa%04d", index)), "")
		}
		for index := range testCase.versions {
			if err := os.Mkdir(filepath.Join(cellar, fmt.Sprintf("ruby@%04d", index)), 0o755); err != nil {
				t.Fatal(err)
			}
		}
		// The order a directory is read in is its file system's, so the others come first here.
		readDirEntries = sortedDirEntries()
		reader := gemReader{base: base, cont: func() bool { return true }}
		dirs, findings, stopped := gemDirs(reader, "Cellar", []step{list(homebrewRubyName)})
		var limits []int64
		for _, finding := range findings {
			if finding.warning.Code != warnEntriesTruncated || finding.rel != "Cellar" {
				t.Errorf("%s: finding %+v", name, finding)
			}
			limits = append(limits, finding.warning.Limit)
		}
		if len(dirs) != testCase.followed || !slices.Equal(limits, testCase.limits) || stopped {
			t.Errorf("%s: %d followed, limits %v, stopped %v, want %d and %v", name, len(dirs), limits,
				stopped, testCase.followed, testCase.limits)
		}
	}
}

// sortedDirEntries reads a directory as File.ReadDir does, in the order of the names.
func sortedDirEntries() func(*os.File, int) ([]os.DirEntry, error) {
	var rest []os.DirEntry
	read := false
	return func(dir *os.File, count int) ([]os.DirEntry, error) {
		if !read {
			all, err := dir.ReadDir(-1)
			if err != nil {
				return nil, err
			}
			slices.SortFunc(all, func(left, right os.DirEntry) int { return strings.Compare(left.Name(), right.Name()) })
			rest, read = all, true
		}
		if len(rest) == 0 {
			return nil, io.EOF
		}
		batch := rest[:min(count, len(rest))]
		rest = rest[len(batch):]
		return batch, nil
	}
}

// TestGemsInTheUserFoldersOfPackagedRubiesAreRead: the ruby snap's GEM_HOME is ~/.gem itself, and
// RHEL 10's ruby4.0 has its name where others have the ABI version, in a home and in a project.
func TestGemsInTheUserFoldersOfPackagedRubiesAreRead(t *testing.T) {
	home := filepath.Join(t.TempDir(), "alice")
	project := filepath.Join(home, "web")
	snap := filepath.Join(home, ".gem")
	named := filepath.Join(home, ".local", "share", "gem", "ruby", "ruby4.0")
	vendored := filepath.Join(project, "vendor", "bundle", "ruby", "ruby4.0")
	installGem(t, snap, "rack", "3.0.0", "ruby", false, false)
	installGem(t, named, "rake", "13.2.1", "ruby", false, false)
	installGem(t, vendored, "sinatra", "4.0.0", "ruby", false, false)
	claudeList(t, home, project)
	rows := run(t, roster(map[string]string{"alice": home}), table.QueryContext{})
	want := []string{"rack@3.0.0 specifications " + snap + " ", "rake@13.2.1 specifications " + named + " ",
		"sinatra@4.0.0 specifications " + vendored + " "}
	got := installedRows(rows)
	slices.Sort(got)
	if !reflect.DeepEqual(got, want) || len(warnings(rows)) != 0 {
		t.Errorf("installed = %v, warnings %q, want %v", got, warnings(rows), want)
	}
}

// TestAUsersGemsOfDebiansRubyStandaloneAreRead: ruby-standalone installs a user's gems in
// ~/.ruby-standalone/gems/<engine>/<ABI version>, with their extensions in it, and a project_path
// constraint can name that gem directory.
func TestAUsersGemsOfDebiansRubyStandaloneAreRead(t *testing.T) {
	home := filepath.Join(t.TempDir(), "alice")
	gemDir := filepath.Join(home, ".ruby-standalone", "gems", "ruby", "3.3.0")
	installGem(t, gemDir, "nokogiri", "1.16.0", "ruby", true, true)
	want := []string{"nokogiri@1.16.0 specifications " + gemDir + " 1"}
	for name, constraint := range map[string]table.QueryContext{"unconstrained": {}, "named": onPath(gemDir)} {
		rows := run(t, roster(map[string]string{"alice": home}), constraint)
		if got := installedRows(rows); len(rows) != 1 || !reflect.DeepEqual(got, want) ||
			rows[0]["scan_complete"] != "1" {
			t.Errorf("%s: rows = %v, want %v alone and complete", name, rows, want)
		}
	}
	for _, folder := range []string{".ruby-standalone/gems", ".ruby-standalone/gems/ruby"} {
		if !slices.Contains(homeFolders(), filepath.FromSlash(folder)) {
			t.Errorf("%s is read as a project when a client records it", folder)
		}
	}
}

// TestTheCurrentLinkOfRubyFrameworkGivesNoWarning: Ruby.framework's Versions has a `Current` link
// to the one version directory on every Mac, which is not followed and not reported, so the
// version's gems are listed once, complete and with no warning.
func TestTheCurrentLinkOfRubyFrameworkGivesNoWarning(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("dirOwner reports no system directory on Windows")
	}
	const versions = "/System/Library/Frameworks/Ruby.framework/Versions"
	var steps []step
	for _, root := range systemRootsOn("darwin") {
		if root.base == versions {
			steps = root.steps
		}
	}
	if steps == nil {
		t.Fatalf("%s is not read on macOS", versions)
	}
	base := filepath.Join(systemTempDir(t), "Versions")
	gemDir := filepath.Join(base, "2.6", "usr", "lib", "ruby", "gems", "2.6.0")
	testutil.WriteFile(t, filepath.Join(gemDir, defaultSpecDir, "json-2.1.0.gemspec"),
		gemspec("json", "2.1.0", "ruby", false))
	if err := os.Symlink("2.6", filepath.Join(base, "Current")); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { systemRoots = func() []systemRoot { return nil } })
	systemRoots = func() []systemRoot { return []systemRoot{{base, steps}} }
	rows := run(t, roster(map[string]string{"alice": t.TempDir()}), table.QueryContext{})
	want := []string{"json@2.1.0 specifications/default " + gemDir + " "}
	if got := installedRows(rows); len(rows) != 1 || !reflect.DeepEqual(got, want) ||
		rows[0]["scan_complete"] != "1" {
		t.Errorf("rows = %v, want %v alone and complete", rows, want)
	}
}

// TestExtensionsBuiltOutsideASystemGemDirectoryAreFound: Fedora builds the extensions of the gems
// in /usr/local/share/gems in /usr/local/lib64/gems/ruby, so extension_built comes from there: 1
// with the build marker, 0 without it, and NULL with a finding when that directory is a link.
func TestExtensionsBuiltOutsideASystemGemDirectoryAreFound(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("dirOwner reports no system directory on Windows")
	}
	t.Cleanup(func() { systemRoots = func() []systemRoot { return nil } })
	for gemDir, want := range map[string][]string{
		"/usr/local/share/gems": {"/usr/local/lib64/gems/ruby", "/usr/local/lib/gems/ruby",
			"/usr/local/lib64/gems/ruby4.0"},
		"/usr/local/share/ruby3.4/share/gems": {"/usr/local/share/ruby3.4/lib64/gems/ruby",
			"/usr/local/share/ruby3.4/lib/gems/ruby"},
		"/usr/share/gems/ruby4.0":               {"/usr/lib64/gems/ruby4.0", "/usr/share/ruby4.0/lib64/gems/ruby/ruby"},
		"/usr/local/share/ruby3.4-gems":         {"/usr/local/lib64/gems/ruby3.4", "/usr/local/lib/gems/ruby3.4"},
		"/usr/local/share/ruby4.0/gems/ruby4.0": {"/usr/local/lib64/gems/ruby4.0", "/usr/local/lib/gems/ruby4.0"},
		"/usr/share/ruby4.0/gems/ruby4.0":       {"/usr/lib64/gems/ruby4.0", "/usr/lib/gems/ruby4.0"},
		"/opt/rh/rh-ruby30/root/usr/local/share/gems": {"/opt/rh/rh-ruby30/root/usr/local/lib64/gems/ruby",
			"/opt/rh/rh-ruby30/root/usr/local/lib/gems/ruby"},
		"/usr/local/bundle":   nil,
		"/var/lib/gems/3.3.0": nil,
	} {
		if got := systemExtensionDirs(gemDir); !reflect.DeepEqual(got, want) {
			t.Errorf("extension directories of %s = %q, want %q", gemDir, got, want)
		}
	}
	for name, testCase := range map[string]struct {
		lib     string
		built   string
		warning warnCode
	}{
		"built on a 64-bit platform": {lib: "lib64", built: checksumYes},
		"built on a 32-bit platform": {lib: "lib", built: checksumYes},
		"not built":                  {built: checksumNo},
		"a link":                     {lib: "link", warning: warnGemDirLinkRefused},
	} {
		local := systemTempDir(t)
		gemDir := filepath.Join(local, "share", "gems")
		installGem(t, gemDir, "nokogiri", "1.16.0", "ruby", true, false)
		lib64 := filepath.Join(local, "lib64", "gems", "ruby")
		switch testCase.lib {
		case "lib", "lib64":
			testutil.WriteFile(t, filepath.Join(local, testCase.lib, "gems", "ruby", "nokogiri-1.16.0",
				buildComplete), "")
		case "link":
			testutil.WriteFile(t, filepath.Join(local, "other", "nokogiri-1.16.0", buildComplete), "")
			if err := os.MkdirAll(filepath.Dir(lib64), 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(filepath.Join(local, "other"), lib64); err != nil {
				t.Fatal(err)
			}
		}
		systemRoots = func() []systemRoot { return []systemRoot{{gemDir, nil}} }
		rows := run(t, roster(map[string]string{"alice": t.TempDir()}), table.QueryContext{})
		want := []string{"nokogiri@1.16.0 specifications " + gemDir + " " + testCase.built}
		if got := installedRows(rows); !reflect.DeepEqual(got, want) {
			t.Errorf("%s: installed = %v, want %v", name, got, want)
		}
		wantComplete, wantWarnings := "1", 0
		if testCase.warning != "" {
			wantComplete, wantWarnings = "0", 1
		}
		if got := warnings(rows); len(got) != wantWarnings || (wantWarnings == 1 &&
			!strings.Contains(got[0], warnSentences[testCase.warning])) {
			t.Errorf("%s: warnings %q, want %d", name, got, wantWarnings)
		}
		for _, r := range rows {
			if r["package_name"] != "" && r["scan_complete"] != wantComplete {
				t.Errorf("%s: scan_complete %s, want %s", name, r["scan_complete"], wantComplete)
			}
		}
	}
}

// TestAnotherRubysExtensionDirectoryIsNotLookedIn: Amazon Linux's ruby4.0 builds the extensions of
// the gems in /usr/local/share/gems in /usr/local/lib64/gems/ruby4.0, and RHEL 10's builds there
// those of its own gem directory, so with that one or the packaged one there the build says nothing
// about a gem in /usr/local/share/gems. When neither is there and one cannot be looked for,
// extension_built is NULL and counted.
func TestAnotherRubysExtensionDirectoryIsNotLookedIn(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Windows has no system gem directory")
	}
	const shared, own, packaged = "usr/local/share/gems", "usr/local/share/ruby4.0/gems/ruby4.0",
		"usr/share/ruby4.0/gems/ruby4.0"
	for name, testCase := range map[string]struct {
		gemDir, other, link string
		built               string
		complete            bool
	}{
		"Amazon Linux":                    {gemDir: shared, built: checksumYes, complete: true},
		"RHEL 10, both Rubies":            {gemDir: shared, other: own, built: checksumNo, complete: true},
		"RHEL 10, no gem of ruby4.0's":    {gemDir: shared, other: packaged, built: checksumNo, complete: true},
		"RHEL 10, ruby4.0's own gem":      {gemDir: own, built: checksumYes, complete: true},
		"RHEL 10, ruby4.0's packaged gem": {gemDir: own, other: packaged, built: checksumYes, complete: true},
		"a link":                          {gemDir: shared, link: own},
		"a link to the packaged folder":   {gemDir: shared, link: packaged},
		"a link and the packaged folder":  {gemDir: shared, link: own, other: packaged, built: checksumNo, complete: true},
		"a link beside its own folder":    {gemDir: shared, link: packaged, other: own, built: checksumNo, complete: true},
	} {
		base := systemTempDir(t)
		installGem(t, filepath.Join(base, testCase.gemDir), "ffi", "1.17.0", "ruby", true, false)
		testutil.WriteFile(t, filepath.Join(base, "usr/local/lib64/gems/ruby4.0/ffi-1.17.0", buildComplete), "")
		if testCase.link != "" {
			if err := os.MkdirAll(filepath.Dir(filepath.Join(base, testCase.link)), 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(base, filepath.Join(base, testCase.link)); err != nil {
				t.Fatal(err)
			}
		}
		if testCase.other != "" {
			if err := os.MkdirAll(filepath.Join(base, testCase.other), 0o755); err != nil {
				t.Fatal(err)
			}
		}
		reader := gemReader{base: base, cont: func() bool { return true },
			read: func(rel string) ([]byte, error) { return os.ReadFile(filepath.Join(base, rel)) }}
		for _, dir := range systemExtensionDirs("/" + testCase.gemDir) {
			reader.extensionDirs = append(reader.extensionDirs, strings.TrimPrefix(dir, "/"))
		}
		items, stopped := readGemDir(reader, testCase.gemDir)
		wantItems := 1
		if !testCase.complete {
			wantItems = 2
		}
		if stopped || len(items) != wantItems {
			t.Errorf("%s: items = %+v, stopped %v, want %d", name, items, stopped, wantItems)
		}
		for _, item := range items {
			if item.entry.Name != "" && (item.entry.ExtensionBuilt != testCase.built || item.complete != testCase.complete) {
				t.Errorf("%s: extension_built %q, complete %v, want %q, %v", name,
					item.entry.ExtensionBuilt, item.complete, testCase.built, testCase.complete)
			}
		}
	}
}

// TestAnEngineFolderInAHomeIsAGemDirectory: the packaged Ruby of Fedora and CentOS Stream leaves the
// ABI version out of Gem.user_dir, so an engine's folder in a user gem folder is a gem directory
// itself, with the extensions of its gems in it, beside those with an ABI version below it. Each
// is read once, whether a client records it, a project_path constraint names it or neither.
func TestAnEngineFolderInAHomeIsAGemDirectory(t *testing.T) {
	for _, folder := range userGemFolders {
		home := filepath.Join(t.TempDir(), "alice")
		engine := filepath.Join(home, folder, "ruby")
		installGem(t, engine, "nokogiri", "1.16.0", "ruby", true, true)
		installGem(t, engine, "bcrypt", "3.1.20", "ruby", true, false)
		installGem(t, filepath.Join(engine, "3.4.0"), "rake", "13.2.1", "ruby", false, false)
		own := []string{"bcrypt@3.1.20 specifications " + engine + " 0",
			"nokogiri@1.16.0 specifications " + engine + " 1"}
		all := append(slices.Clone(own),
			"rake@13.2.1 specifications "+filepath.Join(engine, "3.4.0")+" ")
		check := func(name string, constraint table.QueryContext, want []string) {
			t.Helper()
			rows := run(t, roster(map[string]string{"alice": home}), constraint)
			if got := installedRows(rows); len(rows) != len(want) || !reflect.DeepEqual(got, want) {
				t.Errorf("%s %s: rows %v, want %v", folder, name, rows, want)
			}
			for _, r := range rows {
				if r["scan_complete"] != "1" || r["project_path"] != r["gem_dir"] {
					t.Errorf("%s %s: row %v", folder, name, r)
				}
			}
		}
		check("unconstrained", table.QueryContext{}, all)
		check("named", onPath(engine), own)
		claudeList(t, home, engine)
		check("recorded", table.QueryContext{}, all)
	}
}

// TestAHomeFolderIsNotAProject: a folder of a home that is listed to find gem directories gives the
// rows of the gem directories below it, or its one finding, when a client records it or a
// project_path constraint names it, and is not read as a project too, though it has a lockfile.
func TestAHomeFolderIsNotAProject(t *testing.T) {
	for _, folder := range homeFolders() {
		home := filepath.Join(t.TempDir(), "alice")
		path := filepath.Join(home, folder)
		gemDir := filepath.Join(home, ".gem", "ruby", "3.4.0")
		installGem(t, gemDir, "rake", "13.2.1", "ruby", false, false)
		testutil.WriteFile(t, filepath.Join(path, gemfileLockFile), minimalLock("rack", "3.1.8"))
		claudeList(t, home, path)
		clienter := roster(map[string]string{"alice": home})
		rows := run(t, clienter, table.QueryContext{})
		if got := installedRows(rows); len(rows) != 1 || !reflect.DeepEqual(got,
			[]string{"rake@13.2.1 specifications " + gemDir + " "}) {
			t.Errorf("%s recorded: rows %v, want the installed gem alone", folder, rows)
		}
		rows = run(t, clienter, onPath(path))
		if len(rows) != 1 || rows[0]["package_name"] != "" || rows[0]["project_path"] != path ||
			!strings.Contains(rows[0]["warning"], warnSentences[projectscan.WarnNamedPathNoRows]) {
			t.Errorf("%s named: rows %v, want one row saying it has no gem", folder, rows)
		}
	}
}

// TestAnUnreadableHomeFolderIsOneFinding: a folder of a home that is listed to find gem directories
// and cannot be opened is one finding about the folder, recorded as a project or named, and is not
// also counted as a project directory that could not be opened.
func TestAnUnreadableHomeFolderIsOneFinding(t *testing.T) {
	if runtime.GOOS == "windows" || os.Geteuid() == 0 {
		t.Skip("mode bits do not stop this account")
	}
	for _, folder := range homeFolders() {
		home := filepath.Join(t.TempDir(), "alice")
		path := filepath.Join(home, folder)
		if err := os.MkdirAll(path, 0o755); err != nil {
			t.Fatal(err)
		}
		claudeList(t, home, path)
		if err := os.Chmod(path, 0); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.Chmod(path, 0o755) })
		for name, constraint := range map[string]table.QueryContext{"recorded": {}, "named": onPath(path)} {
			rows := run(t, roster(map[string]string{"alice": home}), constraint)
			if len(rows) != 1 || rows[0]["gem_dir"] != path || rows[0]["warning"] == "" {
				t.Errorf("%s %s: rows %v, want one finding about the folder", folder, name, rows)
			}
		}
	}
}

// TestALongHomeFolderCanBeNamed: a project_path constraint that names a folder listed to find gem
// directories, longer than devclients.MaxProjectPathLen, gets the finding an unconstrained query
// reports there.
func TestALongHomeFolderCanBeNamed(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("a path this long needs the extended form on Windows")
	}
	base := t.TempDir()
	// The home is short enough to open by its path, and the folder in it is past the cap, so it is
	// created relative to an open directory.
	home := base
	for room := devclients.MaxProjectPathLen - 10 - len(home); room > 1; room = devclients.MaxProjectPathLen - 10 - len(home) {
		home = filepath.Join(home, strings.Repeat("a", min(room-1, 200)))
	}
	if err := os.MkdirAll(home, 0o755); err != nil {
		t.Fatal(err)
	}
	folder := filepath.FromSlash(".local/share/mise/installs/ruby")
	path := filepath.Join(home, folder)
	if len(path) <= devclients.MaxProjectPathLen {
		t.Fatalf("the folder's path is %d bytes, want it past the cap", len(path))
	}
	root, err := os.OpenRoot(home)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = root.Close() }()
	if err := root.MkdirAll(folder, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := root.Symlink(base, filepath.Join(folder, "3.4.4")); err != nil {
		t.Fatal(err)
	}
	for name, constraint := range map[string]table.QueryContext{"unconstrained": {}, "named": onPath(path)} {
		rows := run(t, roster(map[string]string{"alice": home}), constraint)
		if len(rows) != 1 || rows[0]["project_path"] != path ||
			!strings.Contains(rows[0]["warning"], warnSentences[warnGemDirLinkRefused]) {
			t.Errorf("%s: rows %v, want the finding about the folder", name, rows)
		}
	}
}

// budgetOf is a budget that allows calls reads and then stops.
func budgetOf(calls int) func() bool {
	return func() bool {
		calls--
		return calls >= 0
	}
}

// TestTheBudgetStopsTheBuildMarkerSearch: the budget is checked before each extensions listing
// and each build marker looked for, and a stop there leaves the gem's extension_built unset and
// the directory's gems incomplete.
func TestTheBudgetStopsTheBuildMarkerSearch(t *testing.T) {
	home := filepath.Join(t.TempDir(), "alice")
	gemDir := filepath.Join(home, ".gem", "ruby", "3.4.0")
	installGem(t, gemDir, "sqlite3", "2.0.0", "ruby", true, false)
	if err := os.MkdirAll(filepath.Join(gemDir, extensionsDir, "arm64-darwin-24", "3.4.0"), 0o755); err != nil {
		t.Fatal(err)
	}
	rel := filepath.Join(".gem", "ruby", "3.4.0")
	// Two listings of extensions, the API version directory, the specifications source and the
	// gem specification's read, and then the build marker's look is refused.
	items, stopped := readGemDir(homeReader(home, ownerID(), budgetOf(5)), rel)
	if !stopped || len(items) != 1 || items[0].entry.Name != "sqlite3" {
		t.Fatalf("stopped %v, items %+v, want sqlite3 kept and a stop", stopped, items)
	}
	if items[0].complete || items[0].entry.ExtensionBuilt != "" {
		t.Errorf("item %+v after the budget ran out", items[0])
	}
}

// TestAnExtensionsDirectoryNotListedInFullIsAFinding: a symbolic link in extensions, which is not
// followed, and more API version directories than maxExtensionDirs in all leave extension_built
// unset for a gem with extensions, with a finding, and its directory's gems incomplete.
func TestAnExtensionsDirectoryNotListedInFullIsAFinding(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("creating a symbolic link needs a privilege the test may not have")
	}
	for name, testCase := range map[string]struct {
		layout func(t *testing.T, extensions string)
		code   warnCode
	}{
		"a linked platform directory": {func(t *testing.T, extensions string) {
			elsewhere := t.TempDir()
			testutil.WriteFile(t, filepath.Join(elsewhere, "3.4.0", "nokogiri-1.16.0-arm64-darwin",
				buildComplete), "")
			if err := os.Symlink(elsewhere, filepath.Join(extensions, "arm64-darwin-24")); err != nil {
				t.Fatal(err)
			}
		}, warnGemDirLinkRefused},
		"more API version directories than the cap": {func(t *testing.T, extensions string) {
			for index := range maxExtensionDirs + 2 {
				dir := filepath.Join(extensions, "p"+strconv.Itoa(index%2), "3.4."+strconv.Itoa(index))
				if err := os.MkdirAll(dir, 0o755); err != nil {
					t.Fatal(err)
				}
			}
		}, warnEntriesTruncated},
	} {
		home := filepath.Join(t.TempDir(), "alice")
		gemDir := filepath.Join(home, ".gem", "ruby", "3.4.0")
		installGem(t, gemDir, "nokogiri", "1.16.0", "arm64-darwin", true, false)
		installGem(t, gemDir, "rack", "3.0.8", "ruby", false, false)
		extensions := filepath.Join(gemDir, extensionsDir)
		if err := os.MkdirAll(extensions, 0o755); err != nil {
			t.Fatal(err)
		}
		testCase.layout(t, extensions)
		rows := run(t, roster(map[string]string{"alice": home}), table.QueryContext{})
		want := []string{"nokogiri@1.16.0 specifications " + gemDir + " ",
			"rack@3.0.8 specifications " + gemDir + " "}
		if got := installedRows(rows); !reflect.DeepEqual(got, want) {
			t.Errorf("%s: installed = %v, want %v", name, got, want)
		}
		got := warnings(rows)
		if len(got) != 1 || !strings.HasPrefix(got[0], specDir+": "+warnSentences[testCase.code]) {
			t.Errorf("%s: warnings = %v, want one %s", name, got, testCase.code)
		}
		for _, r := range rows {
			if r["scan_complete"] != "0" {
				t.Errorf("%s: row %v is complete", name, r)
			}
		}
	}
}

// TestAStopBetweenSpecificationDirectoriesLeavesTheGemsIncomplete: a stop before
// specifications/default is read leaves the gems already read from specifications incomplete.
func TestAStopBetweenSpecificationDirectoriesLeavesTheGemsIncomplete(t *testing.T) {
	home := filepath.Join(t.TempDir(), "alice")
	gemDir := filepath.Join(home, ".gem", "ruby", "3.4.0")
	installGem(t, gemDir, "rack", "3.0.8", "ruby", false, false)
	// The extensions listing, the specifications source and the gem specification's read, and
	// then specifications/default is refused.
	items, stopped := readGemDir(homeReader(home, ownerID(), budgetOf(3)),
		filepath.Join(".gem", "ruby", "3.4.0"))
	if !stopped || len(items) != 1 || items[0].complete {
		t.Errorf("stopped %v, items %+v, want rack listed incomplete", stopped, items)
	}
}

// TestASystemDirectoryCutShortKeepsItsDiagnostics: the system row cap leaves out the gem rows of
// the directory it stops in, and keeps that directory's diagnostic rows, such as a gem
// specification with no stub line, before the truncation row.
func TestASystemDirectoryCutShortKeepsItsDiagnostics(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("dirOwner reports no system directory on Windows, which has none at a fixed path")
	}
	t.Cleanup(func() { systemRoots, maxSystemRows = func() []systemRoot { return nil }, maxRows })
	root := filepath.Join(systemTempDir(t), "Gems")
	installGem(t, filepath.Join(root, "2.6.0"), "a", "1.0", "ruby", false, false)
	installGem(t, filepath.Join(root, "2.6.0"), "b", "1.0", "ruby", false, false)
	testutil.WriteFile(t, filepath.Join(root, "2.6.0", specDir, "c-1.0.gemspec"), "Gem::Specification.new\n")
	systemRoots = func() []systemRoot { return []systemRoot{{root, []step{list(anyName)}}} }
	maxSystemRows = 1
	rows := systemRows(context.Background(), time.Now().Add(time.Minute), collectCaps)
	var codes []warnCode
	listed := 0
	for _, r := range rows {
		if r.Entry.Listed() {
			listed++
		} else {
			codes = append(codes, r.Warning.Code)
		}
		if r.ScanComplete {
			t.Errorf("row %+v is complete", r)
		}
	}
	if want := []warnCode{warnGemspecStubMissing, warnSystemRowsTruncated}; listed != 1 ||
		!reflect.DeepEqual(codes, want) {
		t.Errorf("%d gems, findings %v, want 1 gem and %v", listed, codes, want)
	}
}

// TestTheSystemRowCapNamesTheDirectoryItStoppedIn: a later system gem directory whose gems,
// default gems included, the row cap leaves out has no gem row, so the ruby_system_rows_truncated
// row names it.
func TestTheSystemRowCapNamesTheDirectoryItStoppedIn(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("dirOwner reports no system directory on Windows, which has none at a fixed path")
	}
	t.Cleanup(func() { systemRoots, maxSystemRows = func() []systemRoot { return nil }, maxRows })
	root := filepath.Join(systemTempDir(t), "Gems")
	installGem(t, filepath.Join(root, "2.6.0"), "a", "1.0", "ruby", false, false)
	testutil.WriteFile(t, filepath.Join(root, "3.4.0", defaultSpecDir, "json-2.1.0.gemspec"),
		gemspec("json", "2.1.0", "ruby", false))
	systemRoots = func() []systemRoot { return []systemRoot{{root, []step{list(anyName)}}} }
	maxSystemRows = 1
	rows := systemRows(context.Background(), time.Now().Add(time.Minute), collectCaps)
	if len(rows) != 2 || rows[0].Entry.Name != "a" || !rows[0].ScanComplete ||
		rows[1].Warning.Code != warnSystemRowsTruncated ||
		rows[1].Entry.GemDir != filepath.Join(root, "3.4.0") {
		t.Errorf("rows = %+v, want a complete and a truncation row naming 3.4.0", rows)
	}
}

// TestSystemDirectoriesCutShortAreIncomplete: the kept rows of the directory the system row cap
// stops in are incomplete, and so are the rows of a directory whose path gem_dir does not report,
// which a ruby_gem_dir_not_reported row reports.
func TestSystemDirectoriesCutShortAreIncomplete(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("dirOwner reports no system directory on Windows, which has none at a fixed path")
	}
	t.Cleanup(func() { systemRoots, maxSystemRows = func() []systemRoot { return nil }, maxRows })
	root := filepath.Join(systemTempDir(t), "Gems")
	installGem(t, filepath.Join(root, "2.6.0"), "a", "1.0", "ruby", false, false)
	installGem(t, filepath.Join(root, "2.6.0"), "b", "1.0", "ruby", false, false)
	systemRoots = func() []systemRoot { return []systemRoot{{root, []step{list(anyName)}}} }
	maxSystemRows = 1
	rows := systemRows(context.Background(), time.Now().Add(time.Minute), collectCaps)
	if len(rows) != 2 || rows[0].ScanComplete || rows[1].Warning.Code != warnSystemRowsTruncated {
		t.Errorf("rows past the cap = %+v", rows)
	}
	cut := filepath.Join(systemTempDir(t), "Cut Gems")
	installGem(t, filepath.Join(cut, "2.6.0"), "a", "1.0", "ruby", false, false)
	installGem(t, filepath.Join(cut, "2.6.0"), "b", "1.0", "ruby", false, false)
	systemRoots = func() []systemRoot { return []systemRoot{{cut, []step{list(anyName)}}} }
	rows = systemRows(context.Background(), time.Now().Add(time.Minute), collectCaps)
	if len(rows) != 3 || rows[0].ScanComplete || rows[1].Warning.Code != warnGemDirNotReported ||
		rows[2].Warning.Code != warnSystemRowsTruncated {
		t.Errorf("rows past the cap in an unreported directory = %+v", rows)
	}
	// With no room for any row, the truncation row still comes with the ruby_gem_dir_not_reported
	// row, as it names the directory gem_dir does not report.
	rows = systemRows(context.Background(), time.Now().Add(time.Minute), projectscan.Limits{})
	if len(rows) != 2 || rows[0].Warning.Code != warnGemDirNotReported ||
		rows[1].Warning.Code != warnSystemRowsTruncated {
		t.Errorf("rows with no room in an unreported directory = %+v", rows)
	}
	maxSystemRows = maxRows
	spaced := filepath.Join(systemTempDir(t), "Ruby Gems")
	installGem(t, filepath.Join(spaced, "2.6.0"), "a", "1.0", "ruby", false, false)
	systemRoots = func() []systemRoot { return []systemRoot{{spaced, []step{list(anyName)}}} }
	clienter := roster(map[string]string{"alice": t.TempDir()})
	published := run(t, clienter, table.QueryContext{})
	got := warnings(published)
	if len(got) != 1 || !strings.HasPrefix(got[0], warnSentences[warnGemDirNotReported]) {
		t.Errorf("warnings = %v", got)
	}
	for _, r := range published {
		if r["scan_complete"] != "0" || r["gem_dir"] != "" {
			t.Errorf("row %v", r)
		}
	}
}

// TestSystemRowsCountAgainstTheQueryCaps: the system gem directories get what the accounts' rows
// leave of the query's row and byte caps, so with the account's one gem at either cap the system
// gem is not listed, and a ruby_system_rows_truncated row reports the cap.
func TestSystemRowsCountAgainstTheQueryCaps(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("dirOwner reports no system directory on Windows, which has none at a fixed path")
	}
	saved := collectCaps
	t.Cleanup(func() { systemRoots, collectCaps = func() []systemRoot { return nil }, saved })
	root := filepath.Join(systemTempDir(t), "Gems")
	installGem(t, filepath.Join(root, "2.6.0"), "json", "2.7.0", "ruby", false, false)
	systemRoots = func() []systemRoot { return []systemRoot{{root, []step{list(anyName)}}} }
	home, _ := projectWith(t, map[string]string{gemfileFile: "", gemfileLockFile: minimalLock("rack", "3.0.0")})
	accountBytes := 0
	for _, r := range run(t, roster(map[string]string{"alice": home}), table.QueryContext{}) {
		if r["package_name"] == "rack" {
			accountBytes = 2 + len(r) - 1
			for column, value := range r {
				accountBytes += projectscan.JSONWidth(column) + projectscan.JSONWidth(value) + 5
			}
		}
	}
	for name, testCase := range map[string]struct {
		caps  projectscan.Limits
		limit int
	}{
		"rows":  {projectscan.Limits{Rows: 1, Bytes: saved.Bytes}, 1},
		"bytes": {projectscan.Limits{Rows: saved.Rows, Bytes: accountBytes + 10}, accountBytes + 10},
	} {
		collectCaps = testCase.caps
		rows := run(t, roster(map[string]string{"alice": home}), table.QueryContext{})
		if got := packages(rows); !reflect.DeepEqual(got, []string{"rack@3.0.0-ruby Gemfile.lock"}) {
			t.Errorf("%s: packages = %v, want the account's rack only", name, got)
		}
		want := warnSentences[warnSystemRowsTruncated] + " [limit=" + strconv.Itoa(testCase.limit) + "]"
		if got := warnings(rows); !slices.Contains(got, want) {
			t.Errorf("%s: warnings = %v, want %q", name, got, want)
		}
	}
}

// TestProjectGemDirectoriesAreReportedOnce: a linked vendor/bundle is one finding, also when
// BUNDLE_PATH names it again, and a regular file where a gem directory is looked for is none.
func TestProjectGemDirectoriesAreReportedOnce(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("creating a symbolic link needs a privilege the test may not have")
	}
	linked := warnSentences[warnGemDirLinkRefused] + " [count=1]"
	for name, testCase := range map[string]struct {
		config string
		layout func(t *testing.T, project string)
		want   []string
	}{
		"a linked vendor/bundle": {"", func(t *testing.T, project string) {
			if err := os.Symlink(t.TempDir(), filepath.Join(project, "vendor", "bundle")); err != nil {
				t.Fatal(err)
			}
		}, []string{linked}},
		"BUNDLE_PATH naming a linked vendor/bundle": {"---\nBUNDLE_PATH: \"vendor/bundle\"\n",
			func(t *testing.T, project string) {
				if err := os.Symlink(t.TempDir(), filepath.Join(project, "vendor", "bundle")); err != nil {
					t.Fatal(err)
				}
			}, []string{linked}},
		"a regular file at vendor/bundle": {"", func(t *testing.T, project string) {
			testutil.WriteFile(t, filepath.Join(project, "vendor", "bundle"), "")
		}, nil},
	} {
		files := map[string]string{gemfileFile: "", gemfileLockFile: minimalLock("a", "1.0"),
			"vendor/keep": ""}
		if testCase.config != "" {
			files[bundleConfigFile] = testCase.config
		}
		home, project := projectWith(t, files)
		testCase.layout(t, project)
		rows := run(t, roster(map[string]string{"alice": home}), table.QueryContext{})
		if got := warnings(rows); !reflect.DeepEqual(got, testCase.want) {
			t.Errorf("%s: warnings = %v, want %v", name, got, testCase.want)
		}
	}
}

// TestACloudStoredGemDirectoryIsReportedAsCloudStored: a listing a cloud provider's placeholder
// refuses is a source_cloud_placeholder finding, as for a file.
func TestACloudStoredGemDirectoryIsReportedAsCloudStored(t *testing.T) {
	if got := dirFailure(fsscan.ErrCloudPlaceholder); got.Code != projectscan.WarnSourceCloudPlaceholder {
		t.Errorf("finding = %+v", got)
	}
}

// TestADirectoryStoredElsewhereIsNotListed: a directory listed to find gem directories is probed
// for where it is stored before it is listed, so one on a network filesystem is a finding about
// that directory and nothing below it is listed.
func TestADirectoryStoredElsewhereIsNotListed(t *testing.T) {
	home := filepath.Join(t.TempDir(), "alice")
	rbenv := filepath.Join(home, ".rbenv", "versions")
	installGem(t, filepath.Join(rbenv, "3.4.5", "lib", "ruby", "gems", "3.4.0"), "a", "1.0", "ruby",
		false, false)
	saved := seams
	t.Cleanup(func() { seams = saved })
	probe := seams.ProbeProject
	seams.ProbeProject = func(home, rel string) error {
		if strings.HasPrefix(rel, filepath.Join(".rbenv", "versions")) {
			return fsscan.ErrNetworkFilesystem
		}
		return probe(home, rel)
	}
	rows := run(t, roster(map[string]string{"alice": home}), table.QueryContext{})
	var about []string
	for _, r := range rows {
		if r["warning"] != "" {
			about = append(about, r["gem_dir"])
		}
	}
	if len(installedRows(rows)) != 0 || !reflect.DeepEqual(about, []string{rbenv}) {
		t.Errorf("installed %v, findings about %v, want one about %s", installedRows(rows), about, rbenv)
	}
}

// TestAnInstalledRowKeepsOnlyItsValues: the name and version of an installed row are copies, so
// rows from gem specifications with long stub lines keep only what they report.
func TestAnInstalledRowKeepsOnlyItsValues(t *testing.T) {
	if raceEnabled {
		t.Skip("the race detector inflates allocation, so the run without it checks this")
	}
	const gems = 32
	paths := strings.Repeat("x", 1<<20)
	runtime.GC()
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	entries := make([]lockEntry, 0, gems)
	for index := range gems {
		stub, outcome := readStub([]byte(generated("# stub: g" + strconv.Itoa(index) + " 1.0 ruby lib\x00" +
			paths + "\n")))
		entry, _, dropped := installedEntry(stub)
		if outcome != stubRead || dropped {
			t.Fatalf("gem %d: outcome %d, dropped %v", index, outcome, dropped)
		}
		entries = append(entries, entry)
	}
	runtime.GC()
	runtime.ReadMemStats(&after)
	if kept := int64(after.HeapAlloc) - int64(before.HeapAlloc); kept > 8<<20 {
		t.Errorf("%d rows keep %d bytes, want at most %d", gems, kept, 8<<20)
	}
	runtime.KeepAlive(entries)
}

// TestReadingStopsPastTheOutputCaps: a home's or a project's gem directories are not read once
// the rows already read are past the query's row cap, which the scan then reports.
func TestReadingStopsPastTheOutputCaps(t *testing.T) {
	saved := collectCaps
	t.Cleanup(func() { collectCaps = saved })
	collectCaps.Rows = 1
	home := filepath.Join(t.TempDir(), "alice")
	for _, abi := range []string{"3.2.0", "3.3.0", "3.4.0"} {
		installGem(t, filepath.Join(home, ".gem", "ruby", abi), "a", abi, "ruby", false, false)
		installGem(t, filepath.Join(home, "app", "vendor", "bundle", "ruby", abi), "a", abi, "ruby",
			false, false)
	}
	homeScope := projectscan.HomeScope{Home: home, Owner: ownerID(), Storage: fsscan.ClassNone,
		Wanted: func(string) bool { return true }, Continue: func() bool { return true }}
	projectScope := projectscan.ProjectScope{Home: home, Owner: ownerID(), Storage: fsscan.ClassNone,
		Continue: func() bool { return true }}
	projectScope.Project.Abs, projectScope.Project.Rel = filepath.Join(home, "app"), "app"
	for name, rows := range map[string][]row{
		"home":    installedHomeRows(homeScope),
		"project": installedProjectRows(projectScope),
	} {
		listed := 0
		for _, r := range rows {
			if r.Entry.Listed() {
				listed++
			}
		}
		if listed != 2 {
			t.Errorf("%s: %d gems read, want 2, the first past the cap of 1", name, listed)
		}
	}
}

// TestNothingIsProbedPastTheOutputCaps: once a gem directory's rows take a home or a project past
// the query's row cap, no later root or base is probed or listed to find another gem directory.
func TestNothingIsProbedPastTheOutputCaps(t *testing.T) {
	saved, savedSeams := collectCaps, seams
	t.Cleanup(func() { collectCaps, seams = saved, savedSeams })
	collectCaps.Rows = 1
	home := filepath.Join(t.TempDir(), "alice")
	for _, abi := range []string{"3.3.0", "3.4.0"} {
		installGem(t, filepath.Join(home, ".gem", "ruby", abi), "a", abi, "ruby", false, false)
		installGem(t, filepath.Join(home, "app", "vendor", "bundle", "ruby", abi), "a", abi, "ruby",
			false, false)
	}
	installGem(t, filepath.Join(home, ".local", "share", "gem", "ruby", "3.4.0"), "b", "1.0", "ruby",
		false, false)
	installGem(t, filepath.Join(home, "app", ".bundle", "ruby", "3.4.0"), "b", "1.0", "ruby", false,
		false)
	var probed []string
	seams.ProbeProject = func(base, rel string) error {
		probed = append(probed, rel)
		return savedSeams.ProbeProject(base, rel)
	}
	homeScope := projectscan.HomeScope{Home: home, Owner: ownerID(), Storage: fsscan.ClassNone,
		Wanted: func(string) bool { return true }, Continue: func() bool { return true }}
	projectScope := projectscan.ProjectScope{Home: home, Owner: ownerID(), Storage: fsscan.ClassNone,
		Continue: func() bool { return true }}
	projectScope.Project.Abs, projectScope.Project.Rel = filepath.Join(home, "app"), "app"
	for name, testCase := range map[string]struct {
		read  func() []row
		after string
	}{
		"home":    {func() []row { return installedHomeRows(homeScope) }, filepath.Join(".local", "share")},
		"project": {func() []row { return installedProjectRows(projectScope) }, filepath.Join("app", ".bundle", "ruby")},
	} {
		probed = nil
		testCase.read()
		for _, rel := range probed {
			if strings.HasPrefix(rel, testCase.after) {
				t.Errorf("%s: probed %s past the cap", name, rel)
			}
		}
	}
}

// TestABuildMarkerThatCannotBeLookedForIsNotReported: a build marker, or the gem's directory in
// extensions, that is a symbolic link, which RubyGems follows and this scan does not, leaves
// extension_built NULL with a finding and the directory's gems incomplete, and a marker that is
// there as a directory is built, as File.exist? reports it.
func TestABuildMarkerThatCannotBeLookedForIsNotReported(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("creating a symbolic link needs a privilege the test may not have")
	}
	linkedMarker := specDir + ": " + warnSentences[projectscan.WarnSourceLinkRefused]
	linkedDir := specDir + ": " + warnSentences[warnGemDirLinkRefused] + " [count=1]"
	for name, testCase := range map[string]struct {
		layout  func(t *testing.T, gemExtensions string)
		built   string
		warning string
	}{
		"a linked marker": {func(t *testing.T, gemExtensions string) {
			target := filepath.Join(t.TempDir(), "marker")
			testutil.WriteFile(t, target, "")
			if err := os.Symlink(target, filepath.Join(gemExtensions, buildComplete)); err != nil {
				t.Fatal(err)
			}
		}, "", linkedMarker},
		"a linked gem directory": {func(t *testing.T, gemExtensions string) {
			target := t.TempDir()
			testutil.WriteFile(t, filepath.Join(target, buildComplete), "")
			if err := os.Remove(gemExtensions); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(target, gemExtensions); err != nil {
				t.Fatal(err)
			}
		}, "", linkedDir},
		"a marker that is a directory": {func(t *testing.T, gemExtensions string) {
			if err := os.Mkdir(filepath.Join(gemExtensions, buildComplete), 0o755); err != nil {
				t.Fatal(err)
			}
		}, "1", ""},
	} {
		home := filepath.Join(t.TempDir(), "alice")
		gemDir := filepath.Join(home, ".gem", "ruby", "3.4.0")
		installGem(t, gemDir, "sqlite3", "2.0.0", "ruby", true, false)
		gemExtensions := filepath.Join(gemDir, extensionsDir, "arm64-darwin-24", "3.4.0", "sqlite3-2.0.0")
		if err := os.MkdirAll(gemExtensions, 0o755); err != nil {
			t.Fatal(err)
		}
		testCase.layout(t, gemExtensions)
		rows := run(t, roster(map[string]string{"alice": home}), table.QueryContext{})
		want := []string{"sqlite3@2.0.0 specifications " + gemDir + " " + testCase.built}
		if got := installedRows(rows); !reflect.DeepEqual(got, want) {
			t.Errorf("%s: installed = %v, want %v", name, got, want)
		}
		var wantWarnings []string
		if testCase.warning != "" {
			wantWarnings = []string{testCase.warning}
		}
		if got := warnings(rows); !reflect.DeepEqual(got, wantWarnings) {
			t.Errorf("%s: warnings = %v, want %v", name, got, wantWarnings)
		}
		for _, r := range rows {
			if complete := r["scan_complete"] == "1"; complete != (testCase.built != "" && r["warning"] == "") {
				t.Errorf("%s: row %v", name, r)
			}
		}
	}
}

// TestExtensionBuiltNeedsEveryDirectoryToAgree: RubyGems looks for a gem's build marker only in
// the extension directory of the Ruby running, which the table does not pick, so extension_built
// is 1 only when every `<full name>` directory the gem has holds the marker, and NULL, with a
// finding and the gem incomplete, when they disagree or one is refused.
func TestExtensionBuiltNeedsEveryDirectoryToAgree(t *testing.T) {
	arm := filepath.Join(extensionsDir, "arm64-darwin-24", "3.4.0", "nokogiri-1.16.0")
	linux := filepath.Join(extensionsDir, "x86_64-linux", "3.4.0", "nokogiri-1.16.0")
	for name, testCase := range map[string]struct {
		armMarker, armRefused bool
		built                 string
		warning               warnCode
	}{
		"each built":             {armMarker: true, built: checksumYes},
		"built for one":          {built: "", warning: warnValuesDropped},
		"refused beside a built": {armRefused: true, built: "", warning: projectscan.WarnSourceUnreadable},
	} {
		home := filepath.Join(t.TempDir(), "alice")
		rel := filepath.Join(".gem", "ruby", "3.4.0")
		installGem(t, filepath.Join(home, rel), "nokogiri", "1.16.0", "ruby", true, false)
		testutil.WriteFile(t, filepath.Join(home, rel, linux, buildComplete), "")
		if err := os.MkdirAll(filepath.Join(home, rel, arm), 0o755); err != nil {
			t.Fatal(err)
		}
		if testCase.armMarker {
			testutil.WriteFile(t, filepath.Join(home, rel, arm, buildComplete), "")
		}
		reader := homeReader(home, ownerID(), func() bool { return true })
		reader.storage = func(dir string) (bool, *projectscan.Warning) {
			if testCase.armRefused && dir == filepath.Join(rel, arm) {
				return false, &projectscan.Warning{Code: projectscan.WarnSourceUnreadable}
			}
			return true, nil
		}
		items, stopped := readGemDir(reader, rel)
		var codes []warnCode
		gems := 0
		for _, item := range items {
			if item.entry.Name == "nokogiri" {
				gems++
				if item.entry.ExtensionBuilt != testCase.built || item.complete != (testCase.warning == "") {
					t.Errorf("%s: extension_built %q, complete %v, want %q", name,
						item.entry.ExtensionBuilt, item.complete, testCase.built)
				}
			} else {
				codes = append(codes, item.warning.Code)
			}
		}
		var want []warnCode
		if testCase.warning != "" {
			want = []warnCode{testCase.warning}
		}
		if gems != 1 {
			t.Errorf("%s: %d nokogiri rows, want 1", name, gems)
		}
		if stopped || !reflect.DeepEqual(codes, want) {
			t.Errorf("%s: stopped %v, findings %v, want %v", name, stopped, codes, want)
		}
	}
}

// TestABuildMarkerFailureIsKeptWhenTheBudgetRunsOut: a build marker that could not be looked for
// in the first extension directory decides extension_built NULL, so it is reported and no later
// directory is looked in, even with the budget for one look only.
func TestABuildMarkerFailureIsKeptWhenTheBudgetRunsOut(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("creating a symbolic link needs a privilege the test may not have")
	}
	home := filepath.Join(t.TempDir(), "alice")
	first := filepath.Join("ext", "arm64-darwin-24", "3.3.0")
	second := filepath.Join("ext", "arm64-darwin-24", "3.4.0")
	for _, dir := range []string{first, second} {
		if err := os.MkdirAll(filepath.Join(home, dir, "sqlite3-2.0.0"), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	target := filepath.Join(t.TempDir(), "marker")
	testutil.WriteFile(t, target, "")
	if err := os.Symlink(target, filepath.Join(home, first, "sqlite3-2.0.0", buildComplete)); err != nil {
		t.Fatal(err)
	}
	// One check before the look and one after the open of `<full name>`.
	built, findings, stopped := extensionBuilt(homeReader(home, ownerID(), budgetOf(2)),
		[]string{first, second}, "sqlite3-2.0.0")
	if built != "" || stopped || len(findings) != 1 || findings[0].Code != projectscan.WarnSourceLinkRefused {
		t.Errorf("built %q, findings %+v, stopped %v, want the refused marker, with no stop",
			built, findings, stopped)
	}
}

// TestADisagreementIsKeptWhenTheBudgetRunsOut: extension directories that already disagree on a
// gem's build marker leave a values_dropped finding when the budget runs out before the next one.
func TestADisagreementIsKeptWhenTheBudgetRunsOut(t *testing.T) {
	home := filepath.Join(t.TempDir(), "alice")
	var dirs []string
	for _, version := range []string{"3.2.0", "3.3.0", "3.4.0"} {
		dir := filepath.Join("ext", "arm64-darwin-24", version)
		if err := os.MkdirAll(filepath.Join(home, dir, "sqlite3-2.0.0"), 0o755); err != nil {
			t.Fatal(err)
		}
		dirs = append(dirs, dir)
	}
	testutil.WriteFile(t, filepath.Join(home, dirs[0], "sqlite3-2.0.0", buildComplete), "")
	// Two checks for each directory, one before the look and one after the probe, so the budget
	// runs out before the third.
	reader := homeReader(home, ownerID(), budgetOf(4))
	reader.storage = func(string) (bool, *projectscan.Warning) { return true, nil }
	built, findings, stopped := extensionBuilt(reader, dirs, "sqlite3-2.0.0")
	if built != "" || !stopped || len(findings) != 1 || findings[0].Code != warnValuesDropped {
		t.Errorf("built %q, findings %+v, stopped %v, want values_dropped kept with the stop",
			built, findings, stopped)
	}
}

// TestADisagreementIsKeptBesideARefusalAtTheStop: extension directories that already disagree on
// a gem's build marker leave a values_dropped finding when the budget runs out at the probe of a
// later `<full name>` directory that is refused, beside that refusal.
func TestADisagreementIsKeptBesideARefusalAtTheStop(t *testing.T) {
	home := filepath.Join(t.TempDir(), "alice")
	var dirs []string
	for _, version := range []string{"3.2.0", "3.3.0", "3.4.0"} {
		dir := filepath.Join("ext", "arm64-darwin-24", version)
		if err := os.MkdirAll(filepath.Join(home, dir, "sqlite3-2.0.0"), 0o755); err != nil {
			t.Fatal(err)
		}
		dirs = append(dirs, dir)
	}
	testutil.WriteFile(t, filepath.Join(home, dirs[0], "sqlite3-2.0.0", buildComplete), "")
	refused := filepath.Join(dirs[2], "sqlite3-2.0.0")
	// Two checks for each directory, one before the look and one after the probe, so the budget
	// runs out after the third probe.
	reader := homeReader(home, ownerID(), budgetOf(5))
	reader.storage = func(rel string) (bool, *projectscan.Warning) {
		if rel == refused {
			return false, &projectscan.Warning{Code: projectscan.WarnSourceCloudPlaceholder}
		}
		return true, nil
	}
	built, findings, stopped := extensionBuilt(reader, dirs, "sqlite3-2.0.0")
	var codes []warnCode
	for _, finding := range findings {
		codes = append(codes, finding.Code)
	}
	want := []warnCode{projectscan.WarnSourceCloudPlaceholder, warnValuesDropped}
	if built != "" || !stopped || !reflect.DeepEqual(codes, want) {
		t.Errorf("built %q, findings %v, stopped %v, want %v with the stop", built, codes, stopped, want)
	}
}

// TestAnAbsentFullNameDirectoryInASystemGemDirectoryIsSkipped: a system gem directory's reader
// checks no storage, so an extension directory with no `<full name>` directory for the gem, or a
// regular file with that name, is not taken for one without the build marker, and a symbolic link
// with that name is refused as a directory is.
func TestAnAbsentFullNameDirectoryInASystemGemDirectoryIsSkipped(t *testing.T) {
	other := filepath.Join(extensionsDir, "x86_64-darwin-24", "3.4.0")
	for name, testCase := range map[string]struct {
		entry   string
		built   string
		warning warnCode
	}{
		"absent":       {built: checksumYes},
		"regular file": {entry: "file", built: checksumYes},
		"link":         {entry: "link", built: "", warning: warnGemDirLinkRefused},
	} {
		if testCase.entry == "link" && runtime.GOOS == "windows" {
			continue
		}
		base := systemTempDir(t)
		rel := filepath.Join("Gems", "3.4.0")
		installGem(t, filepath.Join(base, rel), "nokogiri", "1.16.0", "ruby", true, true)
		testutil.WriteFile(t, filepath.Join(base, rel, other, "other-1.0", buildComplete), "")
		switch testCase.entry {
		case "file":
			testutil.WriteFile(t, filepath.Join(base, rel, other, "nokogiri-1.16.0"), "")
		case "link":
			if err := os.Symlink(filepath.Join(base, rel, other, "other-1.0"),
				filepath.Join(base, rel, other, "nokogiri-1.16.0")); err != nil {
				t.Fatal(err)
			}
		}
		items, stopped := readGemDir(homeReader(base, ownerID(), func() bool { return true }), rel)
		var codes []warnCode
		gems := 0
		for _, item := range items {
			if item.entry.Name == "nokogiri" {
				gems++
				if item.entry.ExtensionBuilt != testCase.built || item.complete != (testCase.warning == "") {
					t.Errorf("%s: extension_built %q, complete %v, want %q", name,
						item.entry.ExtensionBuilt, item.complete, testCase.built)
				}
			} else {
				codes = append(codes, item.warning.Code)
			}
		}
		var want []warnCode
		if testCase.warning != "" {
			want = []warnCode{testCase.warning}
		}
		if gems != 1 {
			t.Errorf("%s: %d nokogiri rows, want 1", name, gems)
		}
		if stopped || !reflect.DeepEqual(codes, want) {
			t.Errorf("%s: stopped %v, findings %v, want %v", name, stopped, codes, want)
		}
	}
}

// TestRubyABISpecificationDirectoriesAreReported: a content-addressed gem's specification in
// specifications/<Ruby ABI>, which RubyGems 4.1.2 reads for the Ruby of that ABI only, is not
// read, and the directory's other gems are incomplete with a finding.
func TestRubyABISpecificationDirectoriesAreReported(t *testing.T) {
	home := filepath.Join(t.TempDir(), "alice")
	gemDir := filepath.Join(home, ".gem", "ruby", "3.4.0")
	installGem(t, gemDir, "rack", "3.0.8", "ruby", false, false)
	testutil.WriteFile(t, filepath.Join(gemDir, specDir, "3.4", "native-1-deadbeef.gemspec"),
		generated("# stub: native 1 deadbeef lib\n# stub-target: platform=x86_64-linux\n"))
	rows := run(t, roster(map[string]string{"alice": home}), table.QueryContext{})
	want := []string{specDir + ": " + warnSentences[warnGemABISpecsUnread] + " [count=1]"}
	if got := warnings(rows); !reflect.DeepEqual(got, want) {
		t.Errorf("warnings = %v, want %v", got, want)
	}
	if got := installedRows(rows); len(got) != 1 || !strings.HasPrefix(got[0], "rack@") {
		t.Errorf("installed = %v", got)
	}
	for _, r := range rows {
		if r["scan_complete"] != "0" {
			t.Errorf("row %v is complete", r)
		}
	}
}

// TestADirectoryInAGemDirectoryStoredElsewhereIsNotListed: specifications, a platform directory
// in extensions, and a gem's own directory below an API version directory, are each probed for
// where they are stored before they are listed or a build marker is opened in them, so one on a
// network filesystem is a finding, with no gems from it, or extension_built NULL.
func TestADirectoryInAGemDirectoryStoredElsewhereIsNotListed(t *testing.T) {
	home := filepath.Join(t.TempDir(), "alice")
	gemDir := filepath.Join(home, ".gem", "ruby", "3.4.0")
	installGem(t, gemDir, "nokogiri", "1.16.0", "arm64-darwin", true, true)
	saved := seams
	t.Cleanup(func() { seams = saved })
	for name, testCase := range map[string]struct {
		refused string
		want    []string
	}{
		"specifications": {specDir, nil},
		"a platform directory": {filepath.Join(extensionsDir, "arm64-darwin-24"),
			[]string{"nokogiri@1.16.0 specifications " + gemDir + " "}},
		"an API version directory": {filepath.Join(extensionsDir, "arm64-darwin-24", "3.4.0"),
			[]string{"nokogiri@1.16.0 specifications " + gemDir + " "}},
		"a gem's extension directory": {filepath.Join(extensionsDir, "arm64-darwin-24", "3.4.0",
			"nokogiri-1.16.0-arm64-darwin"), []string{"nokogiri@1.16.0 specifications " + gemDir + " "}},
	} {
		probe := saved.ProbeProject
		seams.ProbeProject = func(home, rel string) error {
			if rel == filepath.Join(".gem", "ruby", "3.4.0", testCase.refused) {
				return fsscan.ErrNetworkFilesystem
			}
			return probe(home, rel)
		}
		rows := run(t, roster(map[string]string{"alice": home}), table.QueryContext{})
		if got := installedRows(rows); !reflect.DeepEqual(got, testCase.want) {
			t.Errorf("%s: installed = %v, want %v", name, got, testCase.want)
		}
		got := warnings(rows)
		if len(got) != 1 || !strings.HasPrefix(got[0], specDir+": ") {
			t.Errorf("%s: warnings = %v, want one about specifications", name, got)
		}
		for _, r := range rows {
			if r["scan_complete"] != "0" {
				t.Errorf("%s: row %v is complete", name, r)
			}
		}
	}
}

// TestGemspecsSharingARefusedExtensionDirectoryAreAllWithheld: two gem specifications with the
// same full name share `<full name>` below an API version directory, so when it is stored where
// the scan does not read, neither gem's extension_built is reported, and the refusal is one row.
func TestGemspecsSharingARefusedExtensionDirectoryAreAllWithheld(t *testing.T) {
	home := filepath.Join(t.TempDir(), "alice")
	gemDir := filepath.Join(home, ".gem", "ruby", "3.4.0")
	for _, name := range []string{"nokogiri-1.16.0.gemspec", "nokogiri-1.16.0-copy.gemspec"} {
		testutil.WriteFile(t, filepath.Join(gemDir, specDir, name), gemspec("nokogiri", "1.16.0", "ruby", true))
	}
	refused := filepath.Join(extensionsDir, "arm64-darwin-24", "3.4.0", "nokogiri-1.16.0")
	testutil.WriteFile(t, filepath.Join(gemDir, refused, buildComplete), "")
	saved := seams
	t.Cleanup(func() { seams = saved })
	seams.ProbeProject = func(home, rel string) error {
		if rel == filepath.Join(".gem", "ruby", "3.4.0", refused) {
			return fsscan.ErrNetworkFilesystem
		}
		return saved.ProbeProject(home, rel)
	}
	rows := run(t, roster(map[string]string{"alice": home}), table.QueryContext{})
	want := []string{"nokogiri@1.16.0 specifications " + gemDir + " ", "nokogiri@1.16.0 specifications " + gemDir + " "}
	if got := installedRows(rows); !reflect.DeepEqual(got, want) {
		t.Errorf("installed = %v, want %v", got, want)
	}
	if got := warnings(rows); len(got) != 1 || !strings.HasPrefix(got[0], specDir+": ") ||
		strings.Contains(got[0], "[count=") {
		t.Errorf("warnings = %v, want one about specifications, reported once", got)
	}
}

// TestExtensionDirectoryProbesAreNotKept: a home's reader keeps each directory's storage result
// so a directory reached twice is probed once, but not `<full name>` below each API version
// directory, which is one for each gem in each, so what the scan keeps does not grow with
// gems times API versions. Reading the gem directory twice with the same reader shows what was
// kept: the second read probes again each path that was not.
func TestExtensionDirectoryProbesAreNotKept(t *testing.T) {
	const gems, versions = 40, 4
	home := filepath.Join(t.TempDir(), "alice")
	rel := filepath.Join(".gem", "ruby", "3.4.0")
	for index := range gems {
		installGem(t, filepath.Join(home, rel), "gem"+strconv.Itoa(index), "1.0.0", "ruby", true, false)
	}
	for index := range versions {
		if err := os.MkdirAll(filepath.Join(home, rel, extensionsDir, "arm64-darwin-24",
			"3."+strconv.Itoa(index)+".0"), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	saved := seams
	t.Cleanup(func() { seams = saved })
	probed := map[string]int{}
	seams.ProbeProject = func(home, rel string) error {
		probed[rel]++
		return saved.ProbeProject(home, rel)
	}
	reader := homeReader(home, ownerID(), func() bool { return true })
	reader.storage = storageCheck(home, fsscan.ClassNone)
	if _, stopped := readGemDir(reader, rel); stopped {
		t.Fatal("first read stopped")
	}
	first := maps.Clone(probed)
	clear(probed)
	if _, stopped := readGemDir(reader, rel); stopped {
		t.Fatal("second read stopped")
	}
	var kept []string
	for dir := range first {
		if probed[dir] == 0 {
			kept = append(kept, dir)
		}
	}
	// extensions, its platform directory, each API version directory, specifications and
	// specifications/default.
	if limit := 2 + versions + 2; len(kept) > limit {
		t.Errorf("kept %d storage results, want at most %d, not one for each gem in each API "+
			"version directory", len(kept), limit)
	}
}

// TestARefusedSpecificationsDirectoryIsNotEntered: specifications/default is inside
// specifications, so it is not probed when specifications is stored where the scan does not read.
func TestARefusedSpecificationsDirectoryIsNotEntered(t *testing.T) {
	home := filepath.Join(t.TempDir(), "alice")
	gemDir := filepath.Join(home, ".gem", "ruby", "3.4.0")
	installGem(t, gemDir, "rack", "3.0.8", "ruby", false, false)
	testutil.WriteFile(t, filepath.Join(gemDir, defaultSpecDir, "json-2.1.0.gemspec"),
		gemspec("json", "2.1.0", "ruby", false))
	reader := homeReader(home, ownerID(), func() bool { return true })
	rel := filepath.Join(".gem", "ruby", "3.4.0")
	var probed []string
	reader.storage = func(dir string) (bool, *projectscan.Warning) {
		probed = append(probed, dir)
		if dir == filepath.Join(rel, specDir) {
			return false, &projectscan.Warning{Code: projectscan.WarnSourceUnreadable}
		}
		return true, nil
	}
	items, stopped := readGemDir(reader, rel)
	for _, dir := range probed {
		if dir == filepath.Join(rel, filepath.FromSlash(defaultSpecDir)) {
			t.Errorf("specifications/default was probed: %v", probed)
		}
	}
	if stopped || len(items) != 1 || items[0].entry.Listed() || items[0].source != specDir {
		t.Errorf("stopped %v, items %+v, want one finding about specifications", stopped, items)
	}
}

// TestTheSystemScanChecksTheBudgetBeforeEachRoot: a stop before the system directories are
// looked at is reported, with none of them inspected.
func TestTheSystemScanChecksTheBudgetBeforeEachRoot(t *testing.T) {
	t.Cleanup(func() { systemRoots = func() []systemRoot { return nil } })
	systemRoots = func() []systemRoot {
		return []systemRoot{{filepath.Join(t.TempDir(), "absent"), []step{list(anyName)}}}
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	rows := systemRows(ctx, time.Now().Add(time.Minute), collectCaps)
	if len(rows) != 1 || rows[0].Warning.Code != warnSystemScanStopped {
		t.Errorf("rows = %+v, want one ruby_system_scan_stopped", rows)
	}
}

// TestTheBudgetIsCheckedAfterAProbe: a directory whose storage probe ran past the budget is not
// listed, and the stop is reported.
func TestTheBudgetIsCheckedAfterAProbe(t *testing.T) {
	home := filepath.Join(t.TempDir(), "alice")
	if err := os.MkdirAll(filepath.Join(home, "gems", "3.4.0"), 0o755); err != nil {
		t.Fatal(err)
	}
	reader := homeReader(home, ownerID(), budgetOf(1))
	reader.storage = func(string) (bool, *projectscan.Warning) { return true, nil }
	dirs, _, stopped := gemDirs(reader, "gems", []step{list(anyName)})
	if !stopped || len(dirs) != 0 {
		t.Errorf("dirs %v, stopped %v, want none and a stop", dirs, stopped)
	}
}

// TestABundlePathOfTheHomeRecordedAsAProject: a home recorded as a project, with a .bundle/config
// that sets BUNDLE_PATH to its root, has the `<engine>/<ABI version>` gem directories in it read.
func TestABundlePathOfTheHomeRecordedAsAProject(t *testing.T) {
	home := filepath.Join(t.TempDir(), "alice")
	for name, content := range map[string]string{gemfileFile: "", gemfileLockFile: minimalLock("rack", "3.1.8"),
		bundleConfigFile: "---\nBUNDLE_PATH: \".\"\n"} {
		testutil.WriteFile(t, filepath.Join(home, name), content)
	}
	gemDir := filepath.Join(home, "ruby", "3.4.0")
	installGem(t, gemDir, "rack", "3.1.8", "ruby", false, false)
	claudeList(t, home, home)
	rows := run(t, roster(map[string]string{"alice": home}), table.QueryContext{})
	if got, want := installedRows(rows), []string{"rack@3.1.8 specifications " + gemDir + " "}; !reflect.DeepEqual(got, want) {
		t.Errorf("installed = %v, want %v", got, want)
	}
	if got := warnings(rows); len(got) != 0 {
		t.Errorf("warnings = %v", got)
	}
}

// TestAStopBeforeTheSelectionIsDecidedLeavesItOut: a stop for the time budget before gems.rb or
// Gemfile is opened gives no selection row, as the scan marks the project's rows incomplete for
// the stop itself.
func TestAStopBeforeTheSelectionIsDecidedLeavesItOut(t *testing.T) {
	home, project := projectWith(t, map[string]string{gemfileFile: "", gemfileLockFile: minimalLock("a", "1.0")})
	for _, calls := range []int{0, 1} {
		scope := projectscan.ProjectScope{Home: home, Owner: ownerID(), Storage: fsscan.ClassNone,
			Continue: budgetOf(calls)}
		scope.Project.Abs, scope.Project.Rel = project, filepath.Base(project)
		files := make([]parseResult, len(projectFiles))
		files[0].Present = true
		if rows := selectionRows(scope, files); len(rows) != 0 {
			t.Errorf("a stop after %d opens: rows %+v, want none", calls, rows)
		}
	}
}

// TestAGemsRBCreatedWithTheGemfileDuringTheSelectionDecidesIt: gems.rb and a Gemfile created
// together after gems.rb was looked for, as a checkout does, select gems.locked, which Bundler
// reads beside both, and not Gemfile.lock, which it never read while the two were looked for.
func TestAGemsRBCreatedWithTheGemfileDuringTheSelectionDecidesIt(t *testing.T) {
	home, project := projectWith(t, map[string]string{gemfileLockFile: minimalLock("a", "1.0"),
		gemsLockedFile: minimalLock("b", "1.0")})
	calls := 0
	scope := projectscan.ProjectScope{Home: home, Owner: ownerID(), Storage: fsscan.ClassNone,
		Continue: func() bool {
			calls++
			if calls == 2 {
				for _, name := range []string{gemsRBFile, gemfileFile} {
					if err := os.WriteFile(filepath.Join(project, name), nil, 0o600); err != nil {
						t.Fatal(err)
					}
				}
			}
			return true
		}}
	scope.Project.Abs, scope.Project.Rel = project, filepath.Base(project)
	files := make([]parseResult, len(projectFiles))
	files[0].Present, files[1].Present = true, true
	rows := selectionRows(scope, files)
	if len(rows) != 1 || rows[0].SourceFile != gemfileLockFile ||
		rows[0].Warning.Code != warnLockfileNotSelected {
		t.Errorf("rows %+v, want one ruby_lockfile_not_selected row for %s", rows, gemfileLockFile)
	}
}

// TestABundleConfigInARefusedDirectoryIsNotUsed: a .bundle directory stored on another
// filesystem than the home is refused before its .bundle/config is read, so the file is not
// read, which a config outside the forms this table reads would otherwise show as a finding, and
// no gem is read through its BUNDLE_PATH. The lockfile's rows are unchanged.
func TestABundleConfigInARefusedDirectoryIsNotUsed(t *testing.T) {
	saved := seams
	t.Cleanup(func() { seams = saved })
	for _, config := range []string{"---\nBUNDLE_PATH: \"custom\"\n", "---\nBUNDLE_PATH: 'private'\n"} {
		home, project := projectWith(t, map[string]string{gemfileFile: "",
			gemfileLockFile: minimalLock("rack", "3.0.0"), bundleConfigFile: config})
		installGem(t, filepath.Join(project, "custom", "ruby", "3.4.0"), "json", "2.7.0", "ruby", false, false)
		installGem(t, filepath.Join(project, "private", "ruby", "3.4.0"), "json", "2.7.0", "ruby", false, false)
		seams.ProbeProject = func(base, rel string) error {
			if rel == filepath.Join("web", ".bundle") {
				return fsscan.ErrNetworkFilesystem
			}
			return saved.ProbeProject(base, rel)
		}
		rows := run(t, roster(map[string]string{"alice": home}), table.QueryContext{})
		if got := packages(rows); !reflect.DeepEqual(got, []string{"rack@3.0.0-ruby Gemfile.lock"}) {
			t.Errorf("%q: packages = %v, want the lockfile's rack only", config, got)
		}
		var about []string
		for _, r := range rows {
			if r["warning"] != "" {
				about = append(about, r["gem_dir"])
			} else if r["scan_complete"] != "1" {
				t.Errorf("%q: row %v is incomplete", config, r)
			}
		}
		if want := []string{filepath.Join(project, ".bundle")}; !reflect.DeepEqual(about, want) {
			t.Errorf("%q: findings about %v, want %v", config, about, want)
		}
	}
}

// TestARefusedExtensionsDirectoryNamedByBundlePathIsReported: a gem directory with no gem that
// needs a build marker drops the refusal of its extensions directory, so a BUNDLE_PATH naming that
// directory, probed later, still reports the refusal instead of leaving its gems out unreported.
func TestARefusedExtensionsDirectoryNamedByBundlePathIsReported(t *testing.T) {
	extensions := filepath.Join("vendor", "bundle", "ruby", "3.4.0", extensionsDir)
	home, project := projectWith(t, map[string]string{gemfileFile: "",
		gemfileLockFile:  minimalLock("rack", "3.0.0"),
		bundleConfigFile: "---\nBUNDLE_PATH: \"" + filepath.ToSlash(extensions) + "\"\n"})
	installGem(t, filepath.Join(project, "vendor", "bundle", "ruby", "3.4.0"), "json", "2.7.0", "ruby",
		false, false)
	installGem(t, filepath.Join(project, extensions, "ruby", "3.4.0"), "nokogiri", "1.16.0", "ruby",
		false, false)
	saved := seams
	t.Cleanup(func() { seams = saved })
	seams.ProbeProject = func(base, rel string) error {
		if rel == filepath.Join("web", extensions) {
			return fsscan.ErrNetworkFilesystem
		}
		return saved.ProbeProject(base, rel)
	}
	rows := run(t, roster(map[string]string{"alice": home}), table.QueryContext{})
	if got := packages(rows); !reflect.DeepEqual(got, []string{"json@2.7.0-ruby specifications",
		"rack@3.0.0-ruby Gemfile.lock"}) {
		t.Errorf("packages = %v", got)
	}
	var about []string
	for _, r := range rows {
		if r["warning"] != "" {
			about = append(about, r["gem_dir"])
		}
	}
	if want := []string{filepath.Join(project, extensions)}; !reflect.DeepEqual(about, want) {
		t.Errorf("findings about %v, want %v", about, want)
	}
}

// TestARefusedExtensionsDirectoryIsReportedOnce: a gem directory whose gem needs a build marker
// reports the refusal of its extensions directory, so a BUNDLE_PATH naming that directory, probed
// later, finds the kept result and does not report it a second time.
func TestARefusedExtensionsDirectoryIsReportedOnce(t *testing.T) {
	gemDir := filepath.Join("vendor", "bundle", "ruby", "3.4.0")
	extensions := filepath.Join(gemDir, extensionsDir)
	home, project := projectWith(t, map[string]string{gemfileFile: "",
		gemfileLockFile:  minimalLock("rack", "3.0.0"),
		bundleConfigFile: "---\nBUNDLE_PATH: \"" + filepath.ToSlash(extensions) + "\"\n"})
	installGem(t, filepath.Join(project, gemDir), "json", "2.7.0", "ruby", true, false)
	installGem(t, filepath.Join(project, extensions, "ruby", "3.4.0"), "nokogiri", "1.16.0", "ruby",
		false, false)
	saved := seams
	t.Cleanup(func() { seams = saved })
	probes := 0
	seams.ProbeProject = func(base, rel string) error {
		if rel == filepath.Join("web", extensions) {
			probes++
			return fsscan.ErrNetworkFilesystem
		}
		return saved.ProbeProject(base, rel)
	}
	rows := run(t, roster(map[string]string{"alice": home}), table.QueryContext{})
	if got := packages(rows); !reflect.DeepEqual(got, []string{"json@2.7.0-ruby specifications",
		"rack@3.0.0-ruby Gemfile.lock"}) {
		t.Errorf("packages = %v", got)
	}
	var about []string
	for _, r := range rows {
		if r["warning"] != "" {
			about = append(about, r["gem_dir"])
		}
		if r["package_name"] == "json" && (r["extension_built"] != "" || r["scan_complete"] != "0") {
			t.Errorf("json extension_built %q, scan_complete %q, want NULL and 0", r["extension_built"],
				r["scan_complete"])
		}
	}
	if want := []string{filepath.Join(project, gemDir)}; !reflect.DeepEqual(about, want) {
		t.Errorf("findings about %v, want %v", about, want)
	}
	if probes != 1 {
		t.Errorf("extensions probed %d times, want 1", probes)
	}
}

// TestAnExtensionsDirectoryReportedRefusedIsNotReadAsAbsent: a directory whose refusal a probe
// already reported, read later as a gem directory's extensions directory, leaves extension_built
// NULL and its gems incomplete, with no second row about it.
func TestAnExtensionsDirectoryReportedRefusedIsNotReadAsAbsent(t *testing.T) {
	home := filepath.Join(t.TempDir(), "alice")
	rel := filepath.Join(".gem", "ruby", "3.4.0")
	installGem(t, filepath.Join(home, rel), "json", "2.7.0", "ruby", true, false)
	extensions := filepath.Join(rel, extensionsDir)
	reader := homeReader(home, ownerID(), func() bool { return true })
	reader.storage = func(dir string) (bool, *projectscan.Warning) {
		if dir == extensions {
			return false, &projectscan.Warning{Code: projectscan.WarnSourceUnreadable}
		}
		return true, nil
	}
	if _, finding, _ := reader.probe(extensions); finding == nil {
		t.Fatal("the first probe gave no finding")
	}
	items, stopped := readGemDir(reader, rel)
	if stopped || len(items) != 1 {
		t.Fatalf("stopped %v, items %+v, want the json gem alone", stopped, items)
	}
	if item := items[0]; item.entry.Name != "json" || item.entry.ExtensionBuilt != "" || item.complete {
		t.Errorf("item %+v, want json with extension_built NULL, incomplete", item)
	}
}

// TestADefaultSpecDirInsideAReportedRefusalIsNotProbed: a directory whose refusal a gem
// directory's extension lookup reported, read later as a BUNDLE_PATH gem directory's
// specifications, is not entered: specifications/default inside it is not probed, and no second
// row is added about it.
func TestADefaultSpecDirInsideAReportedRefusalIsNotProbed(t *testing.T) {
	gemDir := filepath.Join("vendor", "bundle")
	extensions := filepath.Join(gemDir, extensionsDir)
	refused := filepath.Join(extensions, specDir)
	home, project := projectWith(t, map[string]string{gemfileFile: "",
		gemfileLockFile:  minimalLock("rack", "3.0.0"),
		bundleConfigFile: "---\nBUNDLE_PATH: \"" + filepath.ToSlash(extensions) + "\"\n"})
	installGem(t, filepath.Join(project, gemDir), "json", "2.7.0", "ruby", true, false)
	testutil.WriteFile(t, filepath.Join(project, refused, "default", "psych-5.1.0.gemspec"),
		gemspec("psych", "5.1.0", "ruby", false))
	saved := seams
	t.Cleanup(func() { seams = saved })
	var inside []string
	seams.ProbeProject = func(base, rel string) error {
		switch {
		case rel == filepath.Join("web", refused):
			return fsscan.ErrNetworkFilesystem
		case strings.HasPrefix(rel, filepath.Join("web", refused)+string(filepath.Separator)):
			inside = append(inside, rel)
			return fsscan.ErrNetworkFilesystem
		}
		return saved.ProbeProject(base, rel)
	}
	rows := run(t, roster(map[string]string{"alice": home}), table.QueryContext{})
	if len(inside) > 0 {
		t.Errorf("probed %v inside the refused directory", inside)
	}
	if got := packages(rows); !reflect.DeepEqual(got, []string{"json@2.7.0-ruby specifications",
		"rack@3.0.0-ruby Gemfile.lock"}) {
		t.Errorf("packages = %v", got)
	}
	var about []string
	for _, r := range rows {
		if r["warning"] != "" {
			about = append(about, r["gem_dir"]+" "+r["source_file"])
		}
	}
	if want := []string{filepath.Join(project, gemDir) + " " + specDir}; !reflect.DeepEqual(about, want) {
		t.Errorf("findings about %v, want %v", about, want)
	}
}

// TestACancellationDuringARefusedProbeMarksTheProjectIncomplete: the budget is checked after a
// storage probe that refuses its directory too, so a cancellation during the last probe of a
// project marks its rows incomplete, and the refusal is still reported.
func TestACancellationDuringARefusedProbeMarksTheProjectIncomplete(t *testing.T) {
	home, project := projectWith(t, map[string]string{gemfileFile: "",
		gemfileLockFile: minimalLock("rack", "3.0.0")})
	installGem(t, filepath.Join(project, ".bundle"), "json", "2.7.0", "ruby", false, false)
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	saved := seams
	t.Cleanup(func() { seams = saved })
	seams.ProbeProject = func(base, rel string) error {
		if rel == filepath.Join("web", ".bundle", "specifications", "default") {
			cancel()
			return fsscan.ErrNetworkFilesystem
		}
		return saved.ProbeProject(base, rel)
	}
	rows, err := generate(ctx, table.QueryContext{}, roster(map[string]string{"alice": home}))
	if err != nil {
		t.Fatal(err)
	}
	if got := packages(rows); !reflect.DeepEqual(got, []string{"json@2.7.0-ruby specifications",
		"rack@3.0.0-ruby Gemfile.lock"}) {
		t.Errorf("packages = %v", got)
	}
	refused := false
	for _, r := range rows {
		if r["package_name"] != "" && r["scan_complete"] != "0" {
			t.Errorf("row %v is complete after the cancellation", r)
		}
		refused = refused || strings.HasPrefix(r["warning"], defaultSpecDir+": ")
	}
	if !refused {
		t.Errorf("warnings = %v, want the refusal of specifications/default", warnings(rows))
	}
}

// TestBuiltExtensionDirsChecksTheBudgetBeforeEachProbe: the budget is checked before each API
// version directory is probed, so a stop after the platform directory's listing probes nothing
// more.
func TestBuiltExtensionDirsChecksTheBudgetBeforeEachProbe(t *testing.T) {
	home := filepath.Join(t.TempDir(), "alice")
	rel := filepath.Join(".gem", "ruby", "3.4.0")
	version := filepath.Join(rel, extensionsDir, "arm64-darwin-24", "3.4.0")
	if err := os.MkdirAll(filepath.Join(home, version), 0o755); err != nil {
		t.Fatal(err)
	}
	var probed []string
	// The extensions check and probe, the platform's check and probe, and nothing after.
	reader := homeReader(home, ownerID(), budgetOf(4))
	reader.storage = func(dir string) (bool, *projectscan.Warning) {
		probed = append(probed, dir)
		return true, nil
	}
	if _, _, _, stopped := builtExtensionDirs(reader, rel); !stopped || slices.Contains(probed, version) {
		t.Errorf("stopped %v, probed %v, want a stop before %s", stopped, probed, version)
	}
}

// TestABundlePathInTheHomeStartingWithATilde: a BUNDLE_PATH starting with `~/` is expanded
// against the account's home, so for a project at the home it is inside the project and read,
// and for a project below the home one outside it is outside.
func TestABundlePathInTheHomeStartingWithATilde(t *testing.T) {
	home := filepath.Join(t.TempDir(), "alice")
	for name, content := range map[string]string{gemfileFile: "", gemfileLockFile: minimalLock("rack", "3.0.0"),
		bundleConfigFile: "---\nBUNDLE_PATH: ~/custom\n"} {
		testutil.WriteFile(t, filepath.Join(home, name), content)
	}
	gemDir := filepath.Join(home, "custom", "ruby", "3.3.0")
	installGem(t, gemDir, "rack", "3.0.0", "ruby", false, false)
	claudeList(t, home, home)
	rows := run(t, roster(map[string]string{"alice": home}), table.QueryContext{})
	if got, want := installedRows(rows), []string{"rack@3.0.0 specifications " + gemDir + " "}; !reflect.DeepEqual(got, want) {
		t.Errorf("installed = %v, want %v", got, want)
	}
	if got := warnings(rows); len(got) != 0 {
		t.Errorf("warnings = %v", got)
	}
	project := filepath.Join(home, "web")
	testutil.WriteFile(t, filepath.Join(project, bundleConfigFile), "---\nBUNDLE_PATH: ~/custom\n")
	claudeList(t, home, project)
	rows = run(t, roster(map[string]string{"alice": home}), table.QueryContext{})
	if got := warnings(rows); len(got) != 1 || !strings.HasPrefix(got[0], bundleConfigFile+": "+warnSentences[warnBundlePathOutside]) {
		t.Errorf("warnings = %v, want the BUNDLE_PATH outside web", got)
	}
}

// TestTheWindowsMiseInstallsAreRead: on Windows, the Rubies mise installs in Local AppData, its
// default data directory there, are read.
func TestTheWindowsMiseInstallsAreRead(t *testing.T) {
	saved := hostOS
	t.Cleanup(func() { hostOS = saved })
	hostOS = "windows"
	home := filepath.Join(t.TempDir(), "alice")
	gemDir := filepath.Join(home, "AppData", "Local", "mise", "installs", "ruby", "3.4.4", "lib", "ruby",
		"gems", "3.4.0")
	installGem(t, gemDir, "rack", "3.0.0", "ruby", false, false)
	rows := run(t, roster(map[string]string{"alice": home}), table.QueryContext{})
	if got, want := installedRows(rows), []string{"rack@3.0.0 specifications " + gemDir + " "}; !reflect.DeepEqual(got, want) {
		t.Errorf("installed = %v, want %v", got, want)
	}
}

// TestAGemDirectoryNamedTwiceIsReadOnce: a BUNDLE_PATH that names vendor/bundle in another case,
// on a volume that ignores case, is the same directory, and its gems are listed once.
func TestAGemDirectoryNamedTwiceIsReadOnce(t *testing.T) {
	home, project := projectWith(t, map[string]string{gemfileFile: "",
		bundleConfigFile: "---\nBUNDLE_PATH: Vendor/Bundle\n"})
	gemDir := filepath.Join(project, "vendor", "bundle", "ruby", "3.4.0")
	installGem(t, gemDir, "rack", "3.0.0", "ruby", false, false)
	if _, err := os.Stat(filepath.Join(project, "Vendor", "Bundle")); err != nil {
		t.Skip("this volume tells names apart by case")
	}
	rows := run(t, roster(map[string]string{"alice": home}), table.QueryContext{})
	if got := installedRows(rows); len(got) != 1 {
		t.Errorf("installed = %v, want rack once", got)
	}
}

// TestAGemDirectoryReplacedDuringItsReadIsReadOnce: a gem directory put in the place of
// vendor/bundle between the look at it and its read is the one read, and a BUNDLE_PATH naming it
// in another case, on a volume that ignores case, does not read it again.
func TestAGemDirectoryReplacedDuringItsReadIsReadOnce(t *testing.T) {
	home, project := projectWith(t, map[string]string{gemfileFile: "",
		bundleConfigFile: "---\nBUNDLE_PATH: Vendor/Bundle\n"})
	bundle := filepath.Join(project, "vendor", "bundle")
	if err := os.MkdirAll(bundle, 0o755); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(project, "Vendor", "Bundle")); err != nil {
		t.Skip("this volume tells names apart by case")
	}
	next := filepath.Join(project, "vendor", "next")
	installGem(t, next, "rack", "3.0.0", "ruby", false, false)
	projectRel, err := filepath.Rel(home, project)
	if err != nil {
		t.Fatal(err)
	}
	saved := seams
	t.Cleanup(func() { seams = saved })
	swapped := false
	seams.ProbeProject = func(base, rel string) error {
		if !swapped && rel == filepath.Join(projectRel, "vendor", "bundle", specDir) {
			swapped = true
			if err := os.Rename(bundle, filepath.Join(project, "vendor", "old")); err != nil {
				t.Fatal(err)
			}
			if err := os.Rename(next, bundle); err != nil {
				t.Fatal(err)
			}
		}
		return saved.ProbeProject(base, rel)
	}
	rows := run(t, roster(map[string]string{"alice": home}), table.QueryContext{})
	if got := installedRows(rows); !swapped || len(got) != 1 {
		t.Errorf("swapped %v, installed = %v, want rack once", swapped, got)
	}
}

// TestAStopDuringAGemDirectoryOpensNothingMore: once the budget has said stop, whichever check in
// or after the read of a project's gem directory it was, the directory is not opened again to
// keep its identity, and the rows read before the stop are kept.
func TestAStopDuringAGemDirectoryOpensNothingMore(t *testing.T) {
	home, project := projectWith(t, map[string]string{gemfileFile: ""})
	installGem(t, filepath.Join(project, "vendor", "bundle"), "rack", "3.0.0", "ruby", false, false)
	saved := dirIdentity
	t.Cleanup(func() { dirIdentity = saved })
	most, kept := 0, false
	for calls := range 60 {
		budget, stopped := budgetOf(calls), false
		dirIdentity = func(base, rel string) (os.FileInfo, error) {
			if stopped {
				t.Errorf("a stop after %d checks: %s is opened", calls, rel)
			}
			return saved(base, rel)
		}
		scope := projectscan.ProjectScope{Home: home, Owner: ownerID(), Storage: fsscan.ClassNone,
			Continue: func() bool {
				more := budget()
				stopped = stopped || !more
				return more
			}}
		scope.Project.Abs, scope.Project.Rel = project, filepath.Base(project)
		listed := 0
		for _, r := range installedProjectRows(scope) {
			if r.Entry.Listed() {
				listed++
			}
		}
		if listed < most {
			t.Errorf("a stop after %d checks lists %d gems, want the %d an earlier stop does", calls, listed, most)
		}
		most, kept = listed, kept || stopped && listed == 1
	}
	if most != 1 || !kept {
		t.Errorf("%d gems without a stop, kept %v, want rack with and without one", most, kept)
	}
}

// TestAStopBeforeTheBundleProbeProbesNothing: the budget is checked before .bundle is probed for
// where it is stored, so a project stopped before ProjectRows' first read probes nothing.
func TestAStopBeforeTheBundleProbeProbesNothing(t *testing.T) {
	home, project := projectWith(t, map[string]string{bundleConfigFile: "---\nBUNDLE_PATH: custom\n"})
	saved := seams
	t.Cleanup(func() { seams = saved })
	var probed []string
	seams.ProbeProject = func(base, rel string) error {
		probed = append(probed, rel)
		return fsscan.ErrNetworkFilesystem
	}
	scope := projectscan.ProjectScope{Home: home, Owner: ownerID(), Storage: fsscan.ClassNone,
		Continue: budgetOf(0)}
	scope.Project.Abs, scope.Project.Rel = project, filepath.Base(project)
	if rows := installedProjectRows(scope); len(rows) != 0 || len(probed) != 0 {
		t.Errorf("rows %+v, probed %v, want neither after a stop", rows, probed)
	}
}

// TestARegularFileInASystemGemDirectoryHoldsNothing: a regular file at extensions,
// specifications or specifications/default in a system gem directory holds nothing, as in a
// home's, so it gives no row, and a gem with extensions has extension_built 0.
func TestARegularFileInASystemGemDirectoryHoldsNothing(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("dirOwner reports no system directory on Windows, which has none at a fixed path")
	}
	root := filepath.Join(systemTempDir(t), "Gems")
	extensions, specifications, defaults := filepath.Join(root, "a"), filepath.Join(root, "b"),
		filepath.Join(root, "c")
	installGem(t, extensions, "nokogiri", "1.16.0", "ruby", true, false)
	testutil.WriteFile(t, filepath.Join(extensions, extensionsDir), "")
	testutil.WriteFile(t, filepath.Join(specifications, specDir), "")
	installGem(t, defaults, "rack", "3.0.0", "ruby", false, false)
	testutil.WriteFile(t, filepath.Join(defaults, defaultSpecDir), "")
	systemRoots = func() []systemRoot { return []systemRoot{{root, []step{list(anyName)}}} }
	t.Cleanup(func() { systemRoots = func() []systemRoot { return nil } })
	home := filepath.Join(t.TempDir(), "alice")
	if err := os.MkdirAll(home, 0o755); err != nil {
		t.Fatal(err)
	}
	rows := run(t, roster(map[string]string{"alice": home}), table.QueryContext{})
	want := []string{"nokogiri@1.16.0 specifications " + extensions + " 0",
		"rack@3.0.0 specifications " + defaults + " "}
	if got := installedRows(rows); !reflect.DeepEqual(got, want) {
		t.Errorf("installed = %v, want %v", got, want)
	}
	if got := warnings(rows); len(got) != 0 {
		t.Errorf("warnings = %v, want none", got)
	}
	for _, r := range rows {
		if r["scan_complete"] != "1" {
			t.Errorf("row %v is incomplete", r)
		}
	}
}

// TestARegularFileNamedLikeARubyABIDirectoryIsNotOne: a regular file in specifications with the
// name of a Ruby ABI directory holds no gem specification, so it gives no finding and leaves the
// gems complete, while a directory with that name, or a link, is still reported.
func TestARegularFileNamedLikeARubyABIDirectoryIsNotOne(t *testing.T) {
	home := filepath.Join(t.TempDir(), "alice")
	gemDir := filepath.Join(home, ".gem", "ruby", "3.4.0")
	installGem(t, gemDir, "rack", "3.0.0", "ruby", false, false)
	testutil.WriteFile(t, filepath.Join(gemDir, specDir, "3.4"), "")
	rows := run(t, roster(map[string]string{"alice": home}), table.QueryContext{})
	if got := warnings(rows); len(got) != 0 {
		t.Errorf("warnings = %v, want none", got)
	}
	if got := installedRows(rows); len(got) != 1 || !strings.HasPrefix(got[0], "rack@") {
		t.Errorf("installed = %v", got)
	}
	for _, r := range rows {
		if r["scan_complete"] != "1" {
			t.Errorf("row %v is incomplete", r)
		}
	}
	if err := os.MkdirAll(filepath.Join(gemDir, specDir, "3.3"), 0o755); err != nil {
		t.Fatal(err)
	}
	rows = run(t, roster(map[string]string{"alice": home}), table.QueryContext{})
	want := []string{specDir + ": " + warnSentences[warnGemABISpecsUnread] + " [count=1]"}
	if got := warnings(rows); !reflect.DeepEqual(got, want) {
		t.Errorf("warnings = %v, want %v", got, want)
	}
}

// TestARubyABIDirectoryRenamedBetweenListingsIsCounted: a Ruby ABI directory the first listing
// of specifications saw as 3.4, renamed to 3.5 before the second, is still counted.
func TestARubyABIDirectoryRenamedBetweenListingsIsCounted(t *testing.T) {
	home := filepath.Join(t.TempDir(), "alice")
	rel := filepath.Join(".gem", "ruby", "3.4.0", specDir)
	if err := os.MkdirAll(filepath.Join(home, rel, "3.5"), 0o755); err != nil {
		t.Fatal(err)
	}
	count, stopped := abiDirCount(homeReader(home, ownerID(), func() bool { return true }), rel,
		[]string{"3.4"})
	if count != 1 || stopped {
		t.Errorf("count %d, stopped %v, want the renamed directory counted", count, stopped)
	}
}

// TestAGemDirectoryNamedTwiceIsListedOnce: a BUNDLE_PATH that names vendor/bundle in another
// case, on a volume that ignores case, is skipped before it is listed, so a finding from listing
// it is reported once.
func TestAGemDirectoryNamedTwiceIsListedOnce(t *testing.T) {
	home, project := projectWith(t, map[string]string{gemfileFile: "",
		bundleConfigFile: "---\nBUNDLE_PATH: Vendor/Bundle\n"})
	base := filepath.Join(project, "vendor", "bundle")
	installGem(t, filepath.Join(base, "ruby", "3.4.0"), "rack", "3.0.0", "ruby", false, false)
	if _, err := os.Stat(filepath.Join(project, "Vendor", "Bundle")); err != nil {
		t.Skip("this volume tells names apart by case")
	}
	if err := os.Symlink(t.TempDir(), filepath.Join(base, "jruby")); err != nil {
		t.Skip("symbolic links are not available: ", err)
	}
	rows := run(t, roster(map[string]string{"alice": home}), table.QueryContext{})
	if got := warnings(rows); len(got) != 1 {
		t.Errorf("warnings = %v, want the link once", got)
	}
	if got := installedRows(rows); len(got) != 1 {
		t.Errorf("installed = %v, want rack once", got)
	}
}

// TestABundlePathNamingAGemDirectoryAlreadyReadIsListed: a BUNDLE_PATH of
// vendor/bundle/ruby/3.4.0, which the vendor/bundle listing reads as a gem directory, is still
// listed for its own `<engine>/<ABI version>`, where Bundler installs into for it
// (Settings::Path#path joins Bundler.ruby_scope).
func TestABundlePathNamingAGemDirectoryAlreadyReadIsListed(t *testing.T) {
	home, project := projectWith(t, map[string]string{gemfileFile: "",
		gemfileLockFile:  minimalLock("a", "1.0"),
		bundleConfigFile: "---\nBUNDLE_PATH: \"vendor/bundle/ruby/3.4.0\"\n",
		"vendor/bundle/ruby/3.4.0/specifications/a-1.0.gemspec":            gemspec("a", "1.0", "ruby", false),
		"vendor/bundle/ruby/3.4.0/ruby/3.4.0/specifications/b-1.0.gemspec": gemspec("b", "1.0", "ruby", false)})
	rows := run(t, roster(map[string]string{"alice": home}), table.QueryContext{})
	var got []string
	for _, r := range rows {
		if r["source"] == sourceInstalled && r["package_name"] != "" {
			rel, _ := filepath.Rel(project, r["gem_dir"])
			got = append(got, r["package_name"]+"@"+r["version"]+" "+filepath.ToSlash(rel))
		}
	}
	sort.Strings(got)
	want := []string{"a@1.0 vendor/bundle/ruby/3.4.0", "b@1.0 vendor/bundle/ruby/3.4.0/ruby/3.4.0"}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("installed = %v, want %v", got, want)
	}
	if got := warnings(rows); len(got) != 0 {
		t.Errorf("warnings = %v, want none", got)
	}
}

// TestARubyABINameGoneBetweenListingsIsNotCounted: a name the first listing of specifications
// saw, gone before the second, is not counted when the second listing has a symbolic link with
// another name, as the second listing gives each entry's name and type together.
func TestARubyABINameGoneBetweenListingsIsNotCounted(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("creating a symbolic link needs a privilege the test may not have")
	}
	home := filepath.Join(t.TempDir(), "alice")
	rel := filepath.Join(".gem", "ruby", "3.4.0", specDir)
	if err := os.MkdirAll(filepath.Join(home, rel), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(t.TempDir(), filepath.Join(home, rel, "other")); err != nil {
		t.Fatal(err)
	}
	count, stopped := abiDirCount(homeReader(home, ownerID(), func() bool { return true }), rel,
		[]string{"3.4"})
	if count != 0 || stopped {
		t.Errorf("count %d, stopped %v, want the name that is gone not counted", count, stopped)
	}
}
