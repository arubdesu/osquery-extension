package rust_packages

import "github.com/macadmins/osquery-extension/pkg/projectscan"

// warnCode is the scan's finding code, which this table extends with its own.
type warnCode = projectscan.Code

// The warning column contains a sentence chosen from a closed catalog plus integers and values
// from closed sets, and nothing else. pkg/projectscan owns the codes for the account roster, the
// project lists, storage and the output caps, and this file adds the ones for what the Cargo.lock
// parser finds. The codes for conditions the other project tables report too, such as a truncated
// file or a dropped value, keep their names.
const (
	warnLockfileMalformed     warnCode = "rust_lockfile_malformed"
	warnLockfileUnsupported   warnCode = "rust_lockfile_version_unsupported"
	warnLockfileTooManyValues warnCode = "rust_lockfile_too_many_values"
	// warnLockfileNumberUnreadable is a lock file with a number this scan's decoder refuses.
	warnLockfileNumberUnreadable warnCode = "rust_lockfile_number_unreadable"
	// warnChecksumsIgnored is a lock file whose checksums Cargo discards, or may discard.
	warnChecksumsIgnored warnCode = "rust_lockfile_checksums_ignored"
	warnEntriesTruncated warnCode = "entries_truncated"
	warnEntriesDropped   warnCode = "entries_dropped"
	warnValuesDropped    warnCode = "values_dropped"
	warnValuesUnchecked  warnCode = "values_unchecked"
)

// warnSentences has the one sentence each code renders as: the scan's, worded for packages, and
// this table's own.
var warnSentences = projectscan.Catalogue(projectscan.Vocabulary{
	Row:     "package row",
	Rows:    "package rows",
	Items:   "packages",
	File:    "lock file",
	Files:   "lock files",
	Sources: "Cargo.lock",
	Unread:  "its Cargo.lock lists no packages or was not read",
}, map[warnCode]string{
	warnLockfileMalformed: "this Cargo.lock could not be parsed as TOML, or has a structure, " +
		"source, package ID or version Cargo refuses, so none of its packages are listed",
	warnLockfileUnsupported: "this Cargo.lock declares a format version this table does not " +
		"read, so none of its packages are listed",
	warnLockfileTooManyValues: "this Cargo.lock has more TOML keys, values and tables, more dots " +
		"in a key, or deeper nesting of TOML arrays and tables than this scan decodes, or would " +
		"take more memory to decode than this scan allows, so none of its packages are listed",
	warnLockfileNumberUnreadable: "this Cargo.lock has a number past the range this scan's " +
		"decoder reads, so none of its packages are listed",
	warnChecksumsIgnored: "this Cargo.lock records checksums in its [metadata] table, and Cargo " +
		"discards every checksum the file records when it reads the file as format 2 or later, " +
		"which it does here or may do depending on the workspace, or matches a [metadata] key to " +
		"a package by rules that depend on the workspace, so no checksum is reported for its " +
		"packages, and checksum_recorded is NULL where whether Cargo keeps one is not established",
	warnEntriesDropped: "entries in this Cargo.lock have a name or version outside the Rust " +
		"package grammar, longer than this table reports, or containing a known credential " +
		"format, or are replaced through a [replace] table, whose replacement is listed in its " +
		"place when the file records it, and are not listed",
	warnValuesDropped: "values in this Cargo.lock, a package's source or checksum, are outside " +
		"their grammar, longer than this table reports, or contain a known credential format, a " +
		"query a git reference does not explain, a password or a user name other than git, so " +
		"they are not reported, and the packages are listed without them, and a source's kind " +
		"and host are still reported when they pass their checks",
	warnValuesUnchecked: "values in this Cargo.lock, a source URL outside the URL allowlist in a " +
		"package, a dependency, a [replace] target, an unused patch or a [metadata] key, or a " +
		"replaced package on this disk that also lists dependencies, are in a form Cargo reads " +
		"and this table does not check, so Cargo may refuse the file, and its packages are " +
		"listed, without the host of a URL outside the URL allowlist",
	warnEntriesTruncated: "this Cargo.lock lists more packages than this scan reads, so " +
		"packages past the limit are not listed, and its format version and checksums are " +
		"reported only where the packages read establish them",
})
