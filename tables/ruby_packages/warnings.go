package ruby_packages

import "github.com/macadmins/osquery-extension/pkg/projectscan"

// warnCode is the scan's finding code, which this table extends with its own.
type warnCode = projectscan.Code

// The warning column contains a sentence chosen from a closed catalog plus integers and values
// from closed sets, and nothing else. pkg/projectscan owns the codes for the account roster, the
// project lists, storage and the output caps, and this file adds the ones for what the lockfile
// parser finds. The codes for conditions the go_modules, terraform_providers, js_packages and
// python_project_packages tables report too, such as a truncated file or a dropped value, keep
// their names.
const (
	warnLockfileMalformed          warnCode = "ruby_lockfile_malformed"
	warnLockfileUnsupported        warnCode = "ruby_lockfile_version_unsupported"
	warnLockfileLayoutUnread       warnCode = "ruby_lockfile_layout_unread"
	warnLockfileLinesUnread        warnCode = "ruby_lockfile_lines_unread"
	warnLockfileRemoteUndecided    warnCode = "ruby_lockfile_remote_undecided"
	warnLockfileNotSelected        warnCode = "ruby_lockfile_not_selected"
	warnLockfileSelectionUndecided warnCode = "ruby_lockfile_selection_undecided"
	warnEntriesTruncated           warnCode = "entries_truncated"
	warnEntriesDropped             warnCode = "entries_dropped"
	warnValuesDropped              warnCode = "values_dropped"
	warnValuesUnchecked            warnCode = "values_unchecked"
	warnGemspecStubMissing         warnCode = "ruby_gemspec_stub_missing"
	warnGemspecStubMalformed       warnCode = "ruby_gemspec_stub_malformed"
	warnGemDirLinkRefused          warnCode = "ruby_gem_dir_link_refused"
	warnBundleConfigUnread         warnCode = "ruby_bundle_config_unread"
	warnBundlePathOutside          warnCode = "ruby_bundle_path_outside_project"
	warnSystemRowsTruncated        warnCode = "ruby_system_rows_truncated"
	warnSystemScanStopped          warnCode = "ruby_system_scan_stopped"
	warnGemDirNotReported          warnCode = "ruby_gem_dir_not_reported"
	warnGemABISpecsUnread          warnCode = "ruby_gem_abi_specs_unread"
)

// warnSentences has the one sentence each code renders as: the scan's, worded for gems, and this
// table's own.
var warnSentences = projectscan.Catalogue(projectscan.Vocabulary{
	Row:     "gem row",
	Rows:    "gem rows",
	Items:   "gems",
	File:    "lockfile, gem specification or gem directory",
	Files:   "lockfiles, gem specifications and gem directories",
	Sources: "Gemfile.lock, gems.locked or installed gem",
	Unread:  "its lockfiles and gem directories list no gems or were not read",
}, map[warnCode]string{
	warnLockfileMalformed: "Bundler 4.1.2 raises an error reading this lockfile, for a merge " +
		"conflict marker, a byte sequence that is not UTF-8, a version, requirement, checksum, " +
		"override, gem server URI with no scheme, no host, a byte that is not ASCII or a query " +
		"escape it refuses, path, " +
		"git remote, path root_path option or git " +
		"sparse_checkout option it refuses, or two checksums of one gem that differ, so none of " +
		"its gems are listed",
	warnLockfileUnsupported: "this lockfile's BUNDLED WITH section records a major release of " +
		"Bundler after 4, which may write a format this table does not read, so none of its gems " +
		"are listed",
	warnLockfileLayoutUnread: "this lockfile has a line Bundler never writes, a gem before its " +
		"section's specs line, a git or path section with other than one remote, a path section " +
		"with a root_path option or a remote starting with ~ and an account name, the current " +
		"platform, or more " +
		"sections or remotes than this scan reads, whose effect this table does not establish, so " +
		"none of its gems are listed",
	warnLockfileLinesUnread: "this lockfile has lines at the top level that are not a section " +
		"Bundler 4.1.2 reads, which it skips with the lines below them up to the next section, " +
		"and a later Bundler may read them, so gems they list are not listed",
	warnLockfileRemoteUndecided: "this lockfile has gem server or git remotes outside the remote " +
		"forms this table reads, which it does not check against Bundler's URI parser, which " +
		"refuses some such remotes, failing the whole lockfile, reads some as another host and " +
		"reads others as written, so the gems of those sources are listed without a host",
	warnLockfileNotSelected: "Bundler run at this project's root reads gems.locked when the " +
		"root has a gems.rb, and Gemfile.lock when it has a Gemfile and no gems.rb, so it does " +
		"not read this lockfile unless BUNDLE_GEMFILE or BUNDLE_LOCKFILE names it, and its gems " +
		"are listed as the file states them",
	warnLockfileSelectionUndecided: "the gems.rb or Gemfile beside this lockfile, which decides " +
		"whether Bundler run at this project's root reads it, is a symbolic link, which this " +
		"table does not follow, or could not be opened, so whether Bundler reads this lockfile is " +
		"not known, and its gems are listed as the file states them",
	warnEntriesDropped: "gems in this lockfile or gem directory have a name, version or platform " +
		"outside the RubyGems grammar or in a form Bundler and RubyGems never write, longer than " +
		"this table reports, containing a known credential format, no version or one RubyGems " +
		"reads as 0, or the current platform, and are not listed",
	warnValuesDropped: "values in this lockfile or gem directory, a gem server remote with user " +
		"information, a git remote with a user other than git, a password or a query, a known " +
		"credential format, a checksum in a form " +
		"other than sha256 in lowercase hexadecimal, a checksum on a CONTENT ADDRESSES line in a " +
		"file with no CHECKSUMS section, a BUNDLED WITH version in a form Bundler " +
		"never writes, or an extension_built that a gem's extension directories disagree on, " +
		"are not reported, and the gems are listed without them, and a remote's " +
		"kind and host are still reported when they pass their checks",
	warnValuesUnchecked: "values in this lockfile, a gem server or git remote outside the URL " +
		"allowlist, are in a form Bundler's URI parser or git reads by rules this table does not " +
		"port, so Bundler may fetch from another host, and its gems are listed without that host",
	warnEntriesTruncated: "this lockfile or directory lists more gems, declared names, checksums or " +
		"directories than this scan reads, so gems past the limit are not listed, checksums past " +
		"it are not checked against each other, which Bundler refuses a file for when they " +
		"differ, and relationships are left empty where the unread declarations may change them",
	warnGemspecStubMissing: "gem specifications in this gem directory have no stub line, which " +
		"RubyGems reads without running the file, so RubyGems runs their Ruby code to read them " +
		"and this table, which never runs it, does not list their gems",
	warnGemspecStubMalformed: "gem specifications in this gem directory have a stub line RubyGems " +
		"4.1.2 raises an error reading, for a byte sequence that is not UTF-8 or no gem name, so " +
		"their gems are not listed",
	warnGemDirLinkRefused: "directories this scan reads to find gem directories, or in a gem " +
		"directory, are symbolic links, which it does not follow, so gems installed through them " +
		"are not listed",
	warnBundleConfigUnread: "this project's .bundle/config is not in the set of forms this table " +
		"reads, the ones Bundler writes for a string setting that its reader gives back as written, " +
		"so a BUNDLE_PATH it may set is not read, and gems installed there are not listed",
	warnBundlePathOutside: "the BUNDLE_PATH this project's .bundle/config sets is outside the " +
		"project, which this table does not read for it, so gems installed there are not listed " +
		"unless another gem directory this table reads is the same",
	warnSystemRowsTruncated: "the system gem directories have more gem rows, or bytes of them, " +
		"than this table returns, alone or after the rows of the accounts read before them, so " +
		"gems past the limit are not listed",
	warnSystemScanStopped: "the query budget ran out or the query was cancelled while the system " +
		"gem directories were read, so the gems of the directories not read are not listed",
	warnGemDirNotReported: "a system gem directory's path has a component other than letters, " +
		"digits and ._@+-, which this table does not report, so its gems are listed with gem_dir " +
		"empty",
	warnGemABISpecsUnread: "this gem directory's specifications has Ruby ABI directories, such as " +
		"3.4, where RubyGems 4.1.2 installs content-addressed gems and reads only the one of the " +
		"Ruby running, which this table cannot tell, so the gems in them are not listed",
})
