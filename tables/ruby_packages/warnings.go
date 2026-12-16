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
	warnLockfileMalformed    warnCode = "ruby_lockfile_malformed"
	warnLockfileUnsupported  warnCode = "ruby_lockfile_version_unsupported"
	warnLockfileLayoutUnread warnCode = "ruby_lockfile_layout_unread"
	warnLockfileLinesUnread  warnCode = "ruby_lockfile_lines_unread"
	warnLockfileNotSelected  warnCode = "ruby_lockfile_not_selected"
	warnEntriesTruncated     warnCode = "entries_truncated"
	warnEntriesDropped       warnCode = "entries_dropped"
	warnValuesDropped        warnCode = "values_dropped"
	warnValuesUnchecked      warnCode = "values_unchecked"
)

// warnSentences has the one sentence each code renders as: the scan's, worded for gems, and this
// table's own.
var warnSentences = projectscan.Catalogue(projectscan.Vocabulary{
	Row:     "gem row",
	Rows:    "gem rows",
	Items:   "gems",
	File:    "lockfile",
	Files:   "lockfiles",
	Sources: "Gemfile.lock or gems.locked",
	Unread:  "its lockfiles list no gems or were not read",
}, map[warnCode]string{
	warnLockfileMalformed: "Bundler 4.1.2 raises an error reading this lockfile, for a merge " +
		"conflict marker, a byte sequence that is not UTF-8, a version, requirement, checksum, " +
		"override or gem server URI it refuses, or two checksums of one gem that differ, so none " +
		"of its gems are listed",
	warnLockfileUnsupported: "this lockfile's BUNDLED WITH section records a major release of " +
		"Bundler after 4, which may write a format this table does not read, so none of its gems " +
		"are listed",
	warnLockfileLayoutUnread: "this lockfile has a line Bundler never writes, a gem before its " +
		"section's specs line, a git or path section with other than one remote, the current " +
		"platform, or more sections or remotes than this scan reads, whose effect this table does " +
		"not establish, so none of its gems are listed",
	warnLockfileLinesUnread: "this lockfile has lines at the top level that are not a section " +
		"Bundler 4.1.2 reads, which it skips with the lines below them up to the next section, " +
		"and a later Bundler may read them, so gems they list are not listed",
	warnLockfileNotSelected: "Bundler run at this project's root reads gems.locked when the " +
		"root has a gems.rb, and Gemfile.lock when it has a Gemfile and no gems.rb, so it does " +
		"not read this lockfile unless BUNDLE_GEMFILE or BUNDLE_LOCKFILE names it, and its gems " +
		"are listed as the file states them",
	warnEntriesDropped: "specs in this lockfile have a name, version or platform outside the " +
		"RubyGems grammar or in a form Bundler never writes, longer than this table reports, " +
		"containing a known credential format, or no version, and are not listed",
	warnValuesDropped: "values in this lockfile, a gem server or git remote with user " +
		"information other than git, a query or a known credential format, a checksum in a form " +
		"other than sha256 in lowercase hexadecimal, or a BUNDLED WITH version in a form Bundler " +
		"never writes, are not reported, and the gems are listed without them, and a remote's " +
		"kind and host are still reported when they pass their checks",
	warnValuesUnchecked: "values in this lockfile, a gem server or git remote outside the URL " +
		"allowlist, are in a form Bundler's URI parser or git reads by rules this table does not " +
		"port, so Bundler may refuse the file or fetch from another host, and its gems are listed " +
		"without that host",
	warnEntriesTruncated: "this lockfile lists more gems, declared names or checksums than this " +
		"scan reads, so gems past the limit are not listed, checksums past it are not checked " +
		"against each other, which Bundler refuses a file for when they differ, and relationships " +
		"are left empty where the unread declarations may change them",
})
