package ruby_packages

import (
	"context"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/macadmins/osquery-extension/pkg/fsscan"
	"github.com/macadmins/osquery-extension/pkg/projectscan"
	"github.com/macadmins/osquery-extension/pkg/redact"
)

// The system gem directories are the ones outside every home that a Ruby installed for every
// account uses, at fixed paths with a listing only where a component is a version:
//
//   - macOS's own Ruby: its default gem directory in Ruby.framework, and `/Library/Ruby/Gems/<ABI
//     version>`, where `sudo gem install` installs for it (Gem.default_dir as /usr/bin/ruby
//     reports it on macOS 27)
//   - Homebrew's Ruby: `<prefix>/lib/ruby/gems/<ABI version>`, where its operating_system.rb
//     makes `gem install` install, and the default gems in each keg,
//     `<prefix>/Cellar/ruby[@<version>]/<version>/lib/ruby/gems/<ABI version>` (Formula/r/ruby.rb
//     in Homebrew/homebrew-core), for the prefixes /opt/homebrew and /usr/local on macOS and
//     /home/linuxbrew/.linuxbrew on Linux
//   - a Ruby built with its default prefix, `/usr/local/lib/ruby/gems/<ABI version>`
//   - ruby-install run as root, `/opt/rubies/<ruby>-<version>` (ruby-install.sh at v0.10.2), which
//     chruby reads too, and rvm's multi-user installation in /usr/local/rvm (scripts/initialize
//     at 1.29.12), with TruffleRuby's `<prefix>/lib/gems` below each Ruby there as well
//   - Debian's and Ubuntu's packaged Ruby: `/var/lib/gems/<ABI version>`, where `sudo gem install`
//     installs for it (Gem.default_dir in lib/rubygems/defaults/operating_system.rb of
//     rubygems-integration, the same from 1.5 to 1.20.1). Packaged gems are not in it: gem2deb
//     puts them in rubygems-integration directories in /usr/share and /usr/lib
//   - the packaged Ruby of Fedora, Mageia, CentOS Stream, RHEL and its rebuilds:
//     `/usr/local/share/gems`, a gem directory itself, where `gem install` run as root installs for
//     it (Gem.default_dirs in operating_system.rb of Fedora's ruby package), with the extensions
//     built for its gems in the directories systemExtensionDirs names. Packaged gems are in
//     /usr/share/gems. RHEL 10's ruby4.0 has `/usr/local/share/ruby4.0/gems/ruby4.0` instead, and
//     RHEL 7's software collections `/opt/rh/rh-ruby30/root/usr/local/share/gems`
//   - Amazon Linux 2023's versioned Rubies, whose operating_system.rb gives another directory in
//     some builds: `/usr/local/share/ruby3.2-gems` and `/usr/local/share/ruby3.4-gems`, or
//     `/usr/local/share/ruby3.4/share/gems` in the first ruby3.4 build, and for ruby4.0
//     `/usr/local/share/gems`, or `/usr/share/gems/ruby4.0`, where its packages put gems too, in
//     its first two builds
//   - Gentoo's packaged Ruby: `/usr/local/<libdir>/ruby/gems/<ABI version>`, where root's
//     `gem install` installs (gentoo-defaults-5.rb of dev-ruby/rubygems), <libdir> being lib64 on a
//     64-bit platform and lib on a 32-bit one
//   - where root's `bundle install` installs when it is not where root's `gem install` does, as
//     the Ruby's operating_system.rb changes only the gem command: `/usr/share/gems` for Ruby 2.5 to
//     3.1 on RHEL 8 and 9 and their rebuilds, and on the other distributions packagedGemsOnly
//     names, `/usr/share/ruby3.2-gems` for Amazon Linux's ruby3.2,
//     `/opt/rh/rh-ruby30/root/usr/share/gems` for the software collections, and
//     `/usr/<libdir>/ruby/gems/<ABI version>` on Gentoo. Packages put gems there too
//   - where root's `gem update --system` puts Bundler when it is in neither: the directory of the
//     packaged default gems (install_default_bundler_gem in RubyGems' setup_command.rb), which is
//     `/usr/share/ruby4.0/gems/ruby4.0` for RHEL 10's ruby4.0
//   - the official Docker image: `/usr/local/bundle`, its GEM_HOME and a gem directory itself
//   - the packaged Ruby of a distribution that sets no directory for root's gems, such as Alpine,
//     Arch, openSUSE, Slackware, Solus and Void: `/usr/<libdir>/ruby/gems/<ABI version>`, where its
//     packages put gems too. Both are listed, as nothing in the directory tells them apart. It is
//     not read on Debian, where root's gems have a directory of their own (packagedGemsOnly)
//
// Any other directory a Linux distribution puts packaged gems in is not read, as the OS package
// tables list the packages. A system directory is read with its own owner as the owner its files
// must have, or root, as a home's are read with the account's, except where a group installs
// (groupInstallRoots), and its symbolic links, such as Ruby.framework's Current, are not followed and
// not reported. Its fixed path is opened from the filesystem root one component at a time, so a
// symbolic link in any folder on that path, such as /home/linuxbrew, is refused and is a
// ruby_gem_dir_link_refused row about the fixed path. Its rows belong to no account, so `user` and `project_path` are empty, and a
// query that names a user or a project path does not read them.

// systemRoot is a fixed directory and the steps from it to gem directories.
type systemRoot struct {
	base  string
	steps []step
}

// homebrewRubyName is a keg directory of Homebrew's Ruby formula or a versioned one.
var homebrewRubyName = func(name string) bool { return name == "ruby" || strings.HasPrefix(name, "ruby@") }

// systemRoots returns the system directories read on this platform, a variable so tests can
// substitute directories of their own.
var systemRoots = func() []systemRoot { return systemRootsOn(runtime.GOOS) }

// systemRootsOn are the system directories read on a platform.
func systemRootsOn(platform string) []systemRoot {
	homebrew := func(prefix string) []systemRoot {
		return []systemRoot{
			{prefix + "/lib/ruby/gems", []step{list(anyName)}},
			{prefix + "/Cellar", append([]step{list(homebrewRubyName), list(anyName)}, rubyPrefix...)},
		}
	}
	shared := []systemRoot{
		{"/usr/local/lib/ruby/gems", []step{list(anyName)}},
		{"/opt/rubies", []step{list(anyName), managedPrefix}},
		{rvmRubies, []step{list(anyName), managedPrefix}},
		{rvmGems, []step{list(anyName)}},
	}
	switch platform {
	case "darwin":
		roots := []systemRoot{
			{"/Library/Ruby/Gems", []step{list(anyName)}},
			{"/System/Library/Frameworks/Ruby.framework/Versions",
				[]step{list(anyName), fixed("usr/lib/ruby/gems"), list(anyName)}},
		}
		roots = append(roots, homebrew("/opt/homebrew")...)
		// /usr/local/lib/ruby/gems is Intel Homebrew's and a source build's alike.
		roots = append(roots, systemRoot{"/usr/local/Cellar",
			append([]step{list(homebrewRubyName), list(anyName)}, rubyPrefix...)})
		return append(roots, shared...)
	case "linux":
		roots := append(homebrew("/home/linuxbrew/.linuxbrew"), shared...)
		return append(roots, systemRoot{"/var/lib/gems", []step{list(anyName)}},
			systemRoot{localGems, nil},
			systemRoot{"/usr/local/share", []step{list(versionedGemsRe.MatchString)}},
			systemRoot{"/usr/local/share", []step{list(versionedRubyRe.MatchString),
				{branches: [][]step{{fixed("gems"), list(versionedRubyRe.MatchString)},
					{fixed("share/gems")}}}}},
			systemRoot{amazonRuby40Gems, nil},
			systemRoot{"/usr/share/ruby3.2-gems", nil},
			systemRoot{"/usr/share/ruby4.0/gems/ruby4.0", nil},
			systemRoot{usrShareGems, nil},
			systemRoot{"/opt/rh", []step{list(collectionRubyRe.MatchString), fixed("root/usr/share/gems")}},
			systemRoot{"/opt/rh", []step{list(collectionRubyRe.MatchString),
				fixed("root/usr/local/share/gems")}},
			systemRoot{"/usr/local/lib64/ruby/gems", []step{list(anyName)}},
			systemRoot{"/usr/local/bundle", nil},
			systemRoot{usrLibGems, []step{list(anyName)}},
			systemRoot{usrLib64Gems, []step{list(anyName)}})
	}
	return nil
}

// The system directories a rule of their own applies to.
const (
	rvmRubies    = "/usr/local/rvm/rubies"
	rvmGems      = "/usr/local/rvm/gems"
	usrLibGems   = "/usr/lib/ruby/gems"
	usrShareGems = "/usr/share/gems"
	// localGems is where root's gems go with the operating_system.rb of Fedora and others.
	localGems = "/usr/local/share/gems"
	// amazonRuby40Gems is where root's gems went with Amazon Linux's first two ruby4.0 builds.
	amazonRuby40Gems = "/usr/share/gems/ruby4.0"
	usrLib64Gems     = "/usr/lib64/ruby/gems"
)

var (
	// versionedGemsRe is a gem directory of Amazon Linux's versioned Ruby, `ruby3.4-gems`.
	versionedGemsRe = regexp.MustCompile(`^ruby[0-9]+\.[0-9]+-gems$`)
	// versionedRubyRe is the directory name of a versioned Ruby, `ruby4.0`.
	versionedRubyRe = regexp.MustCompile(`^ruby[0-9]+\.[0-9]+$`)
	// collectionRubyRe is a Ruby software collection in /opt/rh, `rh-ruby30`.
	collectionRubyRe = regexp.MustCompile(`^rh-ruby[0-9]+$`)
	// localGemsRe is a gem directory of a Ruby that builds extensions outside it: the folder with
	// share in it, and the versioned Ruby's name in one of the two forms, or neither.
	localGemsRe = regexp.MustCompile(
		`^(.*)/share/(?:gems|(ruby[0-9]+\.[0-9]+)-gems|ruby[0-9]+\.[0-9]+/gems/(ruby[0-9]+\.[0-9]+))$`)
)

// groupInstallRoots are the system directories a group's members install in without sudo: rvm's
// multi-user installation, which its installer gives to root and the rvm group with mode 2775 and
// whose /etc/rvmrc sets a umask that keeps what a member installs writable by the group
// (setup_rvm_path_permissions_root and setup_etc_rvmrc in scripts/functions/installer at
// 1.29.12). A gem specification there belongs to the member who installed it, so the owner it must
// have is its own when groupInstalls says that only the group can have put it there and
// groupFileOwner that it is the group's. A variable so tests can substitute directories of their own.
var groupInstallRoots = []string{rvmRubies, rvmGems}

// osReleaseFile is where a distribution names itself, relative to systemBase. /etc/os-release is
// a symbolic link to it.
const osReleaseFile = "usr/lib/os-release"

// readOSRelease reads osReleaseFile, a variable so tests can substitute one. It is empty when the
// file cannot be read.
var readOSRelease = func() string {
	data, err := fsscan.ReadBoundedUnder(systemBase, osReleaseFile, seams.ReadOpts(1<<16, "0"))
	if err != nil {
		return ""
	}
	return string(data)
}

// sharedGemDirs are the directories packages put gems in that root's gems go to as well on some
// distributions and not on others. Each is read unless packagedGemsOnly knows the distribution.
var sharedGemDirs = []string{usrLibGems, usrLib64Gems, usrShareGems}

// debianFamily are the names os-release gives Debian and Ubuntu in ID or ID_LIKE, and the IDs of
// distributions derived from them whose os-release has no ID_LIKE.
var debianFamily = []string{"debian", "ubuntu", "deepin", "devuan", "pureos", "vyos"}

// packagedGemsOnly reports whether base, one of sharedGemDirs, has only packaged gems on the
// distribution os-release names. A distribution it does not know has base read, as its packaged
// gems listed with root's are true rows, and root's gems left out would be missing with no warning.
// /usr/<libdir>/ruby/gems has only packaged gems on Debian and what is derived from it, whose
// rubygems-integration names /var/lib/gems for root's. /usr/share/gems has root's too where
// operating_system.rb gives `gem install` another directory and leaves Gem.default_dir, where root's
// `bundle install` installs (Bundler::Settings::Path#base_path), at /usr/share/gems: Fedora 28 to
// 39, RHEL 8 and 9 and their rebuilds, Amazon Linux 2, Azure Linux and openEuler. It has only
// packaged gems where Gem.default_dir is /usr/local/share/gems: Fedora from 40 on, RHEL 7, RHEL 10
// and Mageia 10, and Amazon Linux 2023, whose Rubies have directories of their own.
func packagedGemsOnly(base, osRelease string) bool {
	var id string
	var names []string
	var major int
	for _, line := range strings.Split(osRelease, "\n") {
		key, value, _ := strings.Cut(strings.TrimSpace(line), "=")
		value = strings.ToLower(strings.Trim(value, `"'`))
		switch key {
		case "ID":
			id = value
			names = append(names, value)
		case "ID_LIKE":
			names = append(names, strings.Fields(value)...)
		case "VERSION_ID":
			number, _, _ := strings.Cut(value, ".")
			// A version that is not a number, such as Kylin's V10, is none this function knows.
			major, _ = strconv.Atoi(number)
		}
	}
	named := func(wanted ...string) bool {
		return slices.ContainsFunc(names, func(name string) bool { return slices.Contains(wanted, name) })
	}
	if base != usrShareGems {
		return named(debianFamily...)
	}
	switch id {
	case "fedora":
		return major >= 40
	case "amzn":
		return major == 2023
	case "mageia":
		return major >= 10
	}
	return named("rhel", "centos", "ol") && (major == 7 || major >= 10)
}

// aliasedLibDir reports whether base, a `<prefix>/lib/ruby/gems` or `<prefix>/lib64/ruby/gems`,
// is below a lib or lib64 that is a symbolic link to the other, whose directory is among roots, so
// what it names is read there: Arch and Void link /usr/lib64 to lib, and Solus /usr/lib to lib64.
func aliasedLibDir(base string, roots []systemRoot) bool {
	const below = "/ruby/gems"
	libDir, isGems := strings.CutSuffix(base, below)
	other := map[string]string{"lib": "lib64", "lib64": "lib"}[filepath.Base(libDir)]
	if !isGems || other == "" {
		return false
	}
	sibling := filepath.Join(filepath.Dir(libDir), other)
	if !slices.ContainsFunc(roots, func(root systemRoot) bool { return root.base == sibling+below }) {
		return false
	}
	target, err := os.Readlink(libDir)
	if err != nil {
		return false
	}
	if !filepath.IsAbs(target) {
		target = filepath.Join(filepath.Dir(libDir), target)
	}
	return filepath.Clean(target) == sibling
}

// systemExtensionDirs are the directories outside a system gem directory that have a `<full name>`
// directory for each gem built there, as an `extensions/<platform>/<API version>` directory of a
// gem directory has. The operating_system.rb of Fedora, and the ones of Amazon Linux, RHEL's
// versioned Ruby and its software collections, build the extensions of the gems in
// `<prefix>/share` in `<prefix>/<libdir>/gems/<Ruby's name>` instead (Gem.default_ext_dir_for),
// where <libdir> is lib64 on a 64-bit platform and lib on a 32-bit one, and the name is ruby, or
// the versioned Ruby's, such as ruby3.4. Amazon Linux's ruby4.0 has no name of its own in the gem
// directory, so its directories are named here.
func systemExtensionDirs(gemDir string) []string {
	if gemDir == amazonRuby40Gems {
		return []string{"/usr/lib64/gems/ruby4.0", "/usr/share/ruby4.0/lib64/gems/ruby/ruby"}
	}
	match := localGemsRe.FindStringSubmatch(gemDir)
	if match == nil {
		return nil
	}
	name := match[2] + match[3]
	if name == "" {
		name = "ruby"
	}
	dirs := []string{match[1] + "/lib64/gems/" + name, match[1] + "/lib/gems/" + name}
	if gemDir == localGems {
		dirs = append(dirs, "/usr/local/lib64/gems/ruby4.0")
	}
	return dirs
}

// maxSystemRows bounds the gem rows the system directories give one query, as maxRows bounds the
// homes'. It is a variable so tests can lower it.
var maxSystemRows = maxRows

// systemRows lists the gems of the system gem directories, within the time budget the query
// started with and room, what the accounts' rows left of the query's row and byte caps. A stop
// for the budget or a cancellation is a ruby_system_scan_stopped row, and the rows of the
// directory it stopped in are incomplete, as are the kept rows of the directory maxSystemRows or
// room stopped in, which a ruby_system_rows_truncated row with the cap reached and that directory
// as gem_dir reports. A directory whose path gem_dir does not report has its rows incomplete and a
// ruby_gem_dir_not_reported row. A system directory that could not be inspected, for
// another reason than its absence, is a row about it.
func systemRows(ctx context.Context, deadline time.Time, room projectscan.Limits) []row {
	cont := func() bool { return fsscan.BudgetRemains(ctx, deadline) }
	var rows []row
	listed, size := 0, 0
	roots := systemRoots()
	var osRelease string
	var releaseRead bool
	// reported are the findings about the directories listed, as two roots can list the same one.
	reported := map[dirFinding]bool{}
	for _, root := range roots {
		if !cont() {
			return append(rows, row{Entry: lockEntry{Installed: true, SystemDir: true},
				Warning: projectscan.Warning{Code: warnSystemScanStopped}})
		}
		if slices.Contains(sharedGemDirs, root.base) {
			if !releaseRead {
				osRelease, releaseRead = readOSRelease(), true
			}
			if packagedGemsOnly(root.base, osRelease) {
				continue
			}
		}
		// The reads start at systemBase, as OpenBeneath refuses a symbolic link only in the
		// components below its base, so one in a folder above the fixed path is refused too.
		base, start := systemBase, strings.TrimPrefix(root.base, systemBase)
		owner, ok, err := dirOwner(root.base)
		if err != nil && aliasedLibDir(root.base, roots) {
			continue
		}
		if err != nil {
			finding := dirFinding{start, dirFailure(err)}
			if !reported[finding] {
				reported[finding] = true
				rows = append(rows, row{Entry: lockEntry{GemDir: root.base, Installed: true, SystemDir: true},
					Warning: finding.warning})
			}
		}
		if !ok {
			continue
		}
		// groups keeps, for each directory read, the group whose members install there, if any.
		type installers struct {
			group uint32
			ok    bool
		}
		groups := map[string]installers{}
		reader := gemReader{base: base, owner: owner, cont: cont,
			read: func(rel string) ([]byte, error) {
				dir := filepath.Dir(rel)
				members, known := groups[dir]
				if !known && slices.Contains(groupInstallRoots, root.base) {
					members.group, members.ok = groupInstalls(root.base, filepath.Join(base, dir))
					groups[dir] = members
				}
				expected := owner
				if members.ok {
					// The read checks this owner on the file it opens.
					if installer, ok := groupFileOwner(filepath.Join(base, rel), members.group); ok {
						expected = installer
					}
				}
				return fsscan.ReadBoundedUnder(base, rel, seams.ReadOpts(maxGemspecSize, expected))
			}}
		dirs, findings, stopped := gemDirs(reader, start, root.steps)
		for _, finding := range findings {
			if reported[finding] {
				continue
			}
			reported[finding] = true
			rows = append(rows, row{Entry: lockEntry{GemDir: filepath.Join(base, finding.rel),
				Installed: true, SystemDir: true}, Warning: finding.warning})
		}
		for _, dir := range dirs {
			abs := filepath.Join(base, dir)
			reader.extensionDirs = nil
			for _, outside := range systemExtensionDirs(filepath.ToSlash(abs)) {
				reader.extensionDirs = append(reader.extensionDirs, strings.TrimPrefix(outside, systemBase))
			}
			items, halted := readGemDir(reader, dir)
			unreported := publishedSystemDir(abs) == ""
			start := len(rows)
			gems := gemRows(items, "", abs)
			for index, r := range gems {
				r.Entry.SystemDir = true
				r.ScanComplete = r.ScanComplete && !unreported
				if r.Entry.Listed() {
					bytes := publishedBytes(publish(r))
					var limit int
					switch {
					case listed >= maxSystemRows:
						limit = maxSystemRows
					case listed >= room.Rows:
						limit = collectCaps.Rows
					case size+bytes > room.Bytes:
						limit = collectCaps.Bytes
					}
					if limit > 0 {
						for kept := start; kept < len(rows); kept++ {
							rows[kept].ScanComplete = false
						}
						// The directory's diagnostic rows past the cap are kept, as the scan keeps
						// diagnostics whatever the caps, and only its gem rows are left out.
						for _, rest := range gems[index:] {
							if !rest.Entry.Listed() {
								rest.Entry.SystemDir, rest.ScanComplete = true, false
								rows = append(rows, rest)
							}
						}
						// The truncation row below names this directory, so a directory gem_dir
						// does not report is explained even when no row of it fits.
						if unreported {
							rows = append(rows, row{Entry: lockEntry{Installed: true, SystemDir: true},
								Warning: projectscan.Warning{Code: warnGemDirNotReported}})
						}
						// The truncation row names the directory the cap stopped in, as its gems
						// past the cap, a later default gem included, have no row of their own.
						return append(rows, row{Entry: lockEntry{GemDir: abs, Installed: true,
							SystemDir: true}, Warning: projectscan.Warning{Code: warnSystemRowsTruncated,
							Limit: int64(limit)}})
					}
					listed, size = listed+1, size+bytes
				}
				rows = append(rows, r)
			}
			if unreported && len(rows) > start {
				rows = append(rows, row{Entry: lockEntry{Installed: true, SystemDir: true},
					Warning: projectscan.Warning{Code: warnGemDirNotReported}})
			}
			stopped = stopped || halted
			if stopped {
				break
			}
		}
		if stopped {
			return append(rows, row{Entry: lockEntry{Installed: true, SystemDir: true},
				Warning: projectscan.Warning{Code: warnSystemScanStopped}})
		}
	}
	return rows
}

// systemComponentRe is one component of a system gem directory's path that can be reported.
var systemComponentRe = regexp.MustCompile(`^[A-Za-z0-9._][A-Za-z0-9._@+-]*$`)

// publishedSystemDir is a system gem directory as the gem_dir column reports it: absolute, clean,
// unchanged by redaction, and each component of letters, digits and `._@+-`, since the version
// directories in it are named by whoever installed the Ruby. Any other is empty.
func publishedSystemDir(path string) string {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path ||
		redact.Secret(redact.Path(path)) != path {
		return ""
	}
	for _, component := range strings.Split(strings.TrimPrefix(filepath.ToSlash(path), "/"), "/") {
		if !systemComponentRe.MatchString(component) {
			return ""
		}
	}
	return path
}
