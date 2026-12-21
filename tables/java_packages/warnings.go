package java_packages

import "github.com/macadmins/osquery-extension/pkg/projectscan"

// warnCode is the scan's finding code, which this table extends with its own.
type warnCode = projectscan.Code

// The warning column contains a sentence chosen from a closed catalog plus integers and values
// from closed sets, and nothing else. pkg/projectscan owns the codes for the account roster, the
// project lists, storage and the output caps, and this file adds the ones for what the lock file
// parser and the cache listing find. The codes for conditions the other project tables report
// too, such as a truncated file or a dropped value, keep their names.
const (
	// warnLockfileMalformed is a lock file Gradle refuses.
	warnLockfileMalformed warnCode = "gradle_lockfile_malformed"
	// warnCacheElsewhere is a home's Gradle cache stored where the scan does not read.
	warnCacheElsewhere warnCode = "gradle_cache_stored_elsewhere"
	// warnCacheUnreadable is a folder in the cache that exists and could not be listed.
	warnCacheUnreadable warnCode = "gradle_cache_unreadable"
	// warnCacheLinks is a symbolic link, a folder inside a SHA-1 folder, or another entry that is
	// neither a file nor a directory, in the cache, which the scan does not follow.
	warnCacheLinks warnCode = "gradle_cache_links"
	// warnCacheInProgress is a file in the cache with Gradle's in-progress marker beside it.
	warnCacheInProgress warnCode = "gradle_cache_in_progress"
	// warnCachePathTooLong is a home's Gradle cache whose path is longer than a project_path a
	// query can name.
	warnCachePathTooLong warnCode = "gradle_cache_path_too_long"
	// warnAccountNameDropped is an account whose name contains a known credential format.
	warnAccountNameDropped warnCode = "account_name_dropped"
	warnEntriesTruncated   warnCode = "entries_truncated"
	warnEntriesDropped     warnCode = "entries_dropped"
	warnValuesDropped      warnCode = "values_dropped"
)

// warnSentences has the one sentence each code renders as: the scan's, worded for packages, and
// this table's own.
var warnSentences = projectscan.Catalogue(projectscan.Vocabulary{
	Row:     "package row",
	Rows:    "package rows",
	Items:   "packages",
	File:    "lock file",
	Files:   "lock files",
	Sources: "gradle.lockfile, buildscript-gradle.lockfile or settings-gradle.lockfile",
	Unread:  "its lock files list no packages or were not read",
}, map[warnCode]string{
	warnLockfileMalformed: "this lock file is not UTF-8, or has a line that does not split into " +
		"two parts on = or a module notation that does not split into three parts on :, which " +
		"Gradle refuses, so none of its packages are listed",
	warnCacheElsewhere: "this Gradle cache is stored with a cloud storage provider, or on a " +
		"network or userspace filesystem unlike this account's home, and was not read, so the " +
		"files Gradle downloaded for this account are not listed",
	warnCacheUnreadable: "folders in this Gradle cache could not be listed, so the files " +
		"below them are not listed, and the rows of the folders that contain them are incomplete",
	warnCacheLinks: "this Gradle cache has symbolic links, folders inside a SHA-1 folder, or " +
		"entries that are neither a file nor a directory, which this scan does not follow, so " +
		"what they lead to or contain is not listed, and the rows of the folders that contain " +
		"them are incomplete",
	warnCacheInProgress: "files in this Gradle cache have the marker Gradle writes beside a " +
		"file while it stores it, so the file may be partly written and may not have the " +
		"SHA-1 its folder names, and neither it nor the marker is listed, and the rows of its " +
		"version folder are incomplete",
	warnCachePathTooLong: "this account's Gradle cache folder has a path longer than the " +
		"longest project_path a query can name, so it was not read, and the files Gradle " +
		"downloaded for this account are not listed",
	warnAccountNameDropped: "this account's name contains a known credential format, so user " +
		"is empty on its rows, and uid and user_id identify it",
	warnEntriesDropped: "entries in this lock file or Gradle cache have a group, module, " +
		"version, file name or SHA-1 folder name outside the grammar this table reports, longer " +
		"than it reports, or containing a known credential format, and are not listed",
	warnValuesDropped: "values in this lock file, the lock IDs of an entry, are outside the " +
		"lock ID grammar, more numerous than this table reports, or contain a known credential " +
		"format, so configurations is empty on those packages' rows",
	warnEntriesTruncated: "this lock file lists more packages, or a folder in this Gradle " +
		"cache has more entries, than this scan reads, so packages past the limit, and every " +
		"file in a SHA-1 folder past it, are not listed, and the rows of that file or folder " +
		"are incomplete",
})
