package bazel_modules

import "github.com/macadmins/osquery-extension/pkg/projectscan"

// warnCode is the scan's finding code, which this table extends with its own.
type warnCode = projectscan.Code

// The warning column contains a sentence chosen from a closed catalog plus integers and values
// from closed sets, and nothing else. pkg/projectscan owns the codes for the account roster, the
// project lists, storage and the output caps, and this file adds the ones for what the lock file
// parser finds. The codes for conditions other tables report too keep their names.
const (
	warnLockMalformed          warnCode = "bazel_lockfile_malformed"
	warnLockVersionUnsupported warnCode = "bazel_lockfile_version_unsupported"
	warnLockNotModeled         warnCode = "bazel_lockfile_not_modeled"
	warnValuesDropped          warnCode = "values_dropped"
	warnEntriesTruncated       warnCode = "entries_truncated"
	warnYankedTruncated        warnCode = "bazel_yanked_versions_truncated"
)

// warnSentences has the one sentence each code renders as: the scan's, worded for modules, and
// this table's own.
var warnSentences = projectscan.Catalogue(projectscan.Vocabulary{
	Row:     "module row",
	Rows:    "module rows",
	Items:   "modules",
	File:    "lock file",
	Files:   "lock files",
	Sources: "MODULE.bazel.lock",
	Unread:  "its lock file lists no modules or was not read",
}, map[warnCode]string{
	warnLockMalformed: "this MODULE.bazel.lock is not a JSON object whose lockFileVersion Bazel " +
		"reads as an integer, or has a key twice in one JSON object, or a registry file hash or " +
		"yanked version Bazel refuses, so none of its modules are listed",
	warnLockVersionUnsupported: "this MODULE.bazel.lock has a lockFileVersion other than 11 " +
		"to 28, 30 and 31, the versions Bazel 7.2.0 to 10.0.0 and prereleases of 11.0.0 write, so " +
		"none of its modules are listed",
	warnLockNotModeled: "this MODULE.bazel.lock has moduleExtensions, " +
		"facts or factsVersions in a form this table does not check against Bazel's reader, which " +
		"can ignore or refuse the file, or has a key Bazel can read as different text, or a number " +
		"or boolean where Bazel reads text, or a registryFileHashes or selectedYankedVersions " +
		"array, or a top-level lockFileVersion other than the digits Bazel finds first, or a " +
		"yanked version identifier past an int in version 18 or earlier, so none of its modules " +
		"are listed",
	warnValuesDropped: "registry file hashes or yanked versions in this lock file have a URL, " +
		"module name, version or hash outside the form this table reads, so those entries or " +
		"values are not reported",
	warnEntriesTruncated: "this lock file lists more module versions or registry file hashes " +
		"than this scan reads, so those past the limit are not listed",
	warnYankedTruncated: "this lock file lists more yanked versions than this scan reads, so " +
		"none of its modules are listed",
})
