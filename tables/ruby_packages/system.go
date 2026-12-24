package ruby_packages

import (
	"context"
	"path/filepath"
	"regexp"
	"runtime"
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
//   - Fedora's and CentOS Stream's packaged Ruby: `/usr/local/share/gems`, a gem directory itself,
//     where `gem install` run as root installs for it (Gem.default_dirs in operating_system.rb of
//     Fedora's ruby package), with the extensions built for its gems in the directories
//     systemExtensionDirs names. Packaged gems are in /usr/share/gems
//
// The gems a Linux distribution packages are not read: the OS package tables list the
// packages, and their gem directories are the distribution's own layout. A system directory is
// read with its own owner as the owner its files must have, or root, as a home's are read with
// the account's, and its symbolic links, such as Ruby.framework's Current, are not followed and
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
		{"/usr/local/rvm/rubies", []step{list(anyName), managedPrefix}},
		{"/usr/local/rvm/gems", []step{list(anyName)}},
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
			systemRoot{"/usr/local/share/gems", nil})
	}
	return nil
}

// systemExtensionDirs are the directories, by the base of a system root, that have a `<full name>`
// directory for each gem built there, as an `extensions/<platform>/<API version>` directory of a
// gem directory has. Fedora's operating_system.rb builds the extensions of the gems in
// /usr/local/share/gems in `/usr/local/<libdir>/gems/ruby` instead (Gem.default_ext_dir_for),
// where <libdir> is lib64 on a 64-bit platform and lib on a 32-bit one. A variable so tests can
// substitute directories of their own.
var systemExtensionDirs = map[string][]string{
	"/usr/local/share/gems": {"/usr/local/lib64/gems/ruby", "/usr/local/lib/gems/ruby"},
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
	for _, root := range systemRoots() {
		if !cont() {
			return append(rows, row{Entry: lockEntry{Installed: true, SystemDir: true},
				Warning: projectscan.Warning{Code: warnSystemScanStopped}})
		}
		owner, ok, err := dirOwner(root.base)
		if err != nil {
			rows = append(rows, row{Entry: lockEntry{GemDir: root.base, Installed: true, SystemDir: true},
				Warning: dirFailure(err)})
		}
		if !ok {
			continue
		}
		// The reads start at systemBase, as OpenBeneath refuses a symbolic link only in the
		// components below its base, so one in a folder above the fixed path is refused too.
		base, start := systemBase, strings.TrimPrefix(root.base, systemBase)
		reader := gemReader{base: base, owner: owner, cont: cont,
			read: func(rel string) ([]byte, error) {
				return fsscan.ReadBoundedUnder(base, rel, seams.ReadOpts(maxGemspecSize, owner))
			}}
		for _, dir := range systemExtensionDirs[root.base] {
			reader.extensionDirs = append(reader.extensionDirs, strings.TrimPrefix(dir, systemBase))
		}
		dirs, findings, stopped := gemDirs(reader, start, root.steps)
		for _, finding := range findings {
			rows = append(rows, row{Entry: lockEntry{GemDir: filepath.Join(base, finding.rel),
				Installed: true, SystemDir: true}, Warning: finding.warning})
		}
		for _, dir := range dirs {
			items, halted := readGemDir(reader, dir)
			abs := filepath.Join(base, dir)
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
