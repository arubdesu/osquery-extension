package java_runtimes

import "github.com/macadmins/osquery-extension/pkg/projectscan"

// warnCode is the scan's finding code, which this table extends with its own.
type warnCode = projectscan.Code

// The warning column contains a sentence chosen from a closed catalog plus integers and values
// from closed sets, and nothing else. pkg/projectscan owns the codes for the account roster,
// storage, the budget and the output caps in a home, and this file adds the ones for what the
// release and Info.plist readers find and for the system locations, which belong to no account.
// The codes for conditions other tables report too, such as a dropped value, keep their names.
const (
	warnReleaseMalformed       warnCode = "java_release_malformed"
	warnReleaseLinesUnread     warnCode = "java_release_lines_unread"
	warnReleaseLegacy          warnCode = "java_release_jdk8_format"
	warnReleaseNoVersion       warnCode = "java_release_version_missing"
	warnPlistMalformed         warnCode = "java_info_plist_malformed"
	warnPlistUnsupported       warnCode = "java_info_plist_unsupported"
	warnHomeNotFound           warnCode = "java_home_not_found"
	warnGradleHomeUndecided    warnCode = "java_gradle_home_undecided"
	warnLinksNotFollowed       warnCode = "java_runtime_links_not_followed"
	warnFolderElsewhere        warnCode = "java_folder_stored_elsewhere"
	warnEntriesTruncated       warnCode = "entries_truncated"
	warnEntriesDropped         warnCode = "entries_dropped"
	warnValuesDropped          warnCode = "values_dropped"
	warnSystemRowLimit         warnCode = "row_limit_reached_system"
	warnSystemOutputSize       warnCode = "output_size_reached_system"
	warnSystemBudget           warnCode = "budget_exhausted_system"
	warnSystemCancelled        warnCode = "cancelled_system"
	warnFolderUnreadable       warnCode = "java_folder_unreadable"
	warnSystemRootUndetermined warnCode = "java_system_root_undetermined"
)

// fileUnread ends the sentences of the findings about one file, which are prefixed with the
// file's name: what a release file or an Info.plist that was not read leaves out.
const fileUnread = "so the runtime is not listed when it is a release file, and is listed " +
	"without its bundle identifier and version when it is an Info.plist"

// warnSentences has the one sentence each code renders as: the scan's, worded for runtimes, and
// this table's own. The scan's sentences that name projects, which this table has none of, are
// replaced with ones that name runtimes.
var warnSentences = projectscan.Catalogue(projectscan.Vocabulary{
	Row:     "runtime row",
	Rows:    "runtime rows",
	Items:   "runtimes",
	File:    "release or Info.plist file",
	Files:   "release and Info.plist files",
	Sources: "release file",
	Unread:  "its release files were not read",
}, map[warnCode]string{
	projectscan.WarnRosterUnreachable: "osquery could not be reached to list user accounts, so " +
		"no account's home was inspected",
	projectscan.WarnHomeUnreadable: "this account's home directory could not be opened, so " +
		"none of its runtimes are listed",
	projectscan.WarnBudgetExhaustedPreHome: "the query budget was exhausted before this " +
		"account was scanned, so none of its runtimes are listed",
	projectscan.WarnCancelledPreHome: "the query was cancelled before this account was " +
		"scanned, so none of its runtimes are listed",
	projectscan.WarnBudgetExhaustedInHome: "the query budget was exhausted part way through " +
		"this account, so some of its runtimes may not be listed",
	projectscan.WarnCancelledInHome: "the query was cancelled part way through this account, " +
		"so some of its runtimes may not be listed",
	projectscan.WarnSourceDirElsewhere: "the directory of this file is on a network or " +
		"userspace filesystem, unlike this account's home, and was not read, " + fileUnread,
	projectscan.WarnSourceUnreadable: "this file could not be read, " + fileUnread,
	projectscan.WarnSourceLinkRefused: "this file, or a directory on its path, is a symbolic " +
		"link or junction this scan did not follow, " + fileUnread,
	projectscan.WarnSourceTooLarge: "this file is larger than the limit this scan reads, " + fileUnread,
	projectscan.WarnSourceCloudPlaceholder: "the content of this file is stored by a cloud " +
		"storage provider and was not read, " + fileUnread,
	projectscan.WarnSourceUserspaceFS: "this file is on a filesystem implemented in userspace, " +
		"where a read may fetch its contents on demand, and was not read, " + fileUnread,
	projectscan.WarnProjectRefused: "this file was refused by a safety check rather than being " +
		"absent, so it exists and was deliberately not read, " + fileUnread,
	warnReleaseMalformed: "this release file is not text in the KEY=\"value\" form the JDK " +
		"build writes, so the runtime it describes is not listed",
	warnReleaseLinesUnread: "lines in this release file are not in the KEY=\"value\" form the " +
		"JDK build writes and were not read, so the runtime is listed without what they say",
	warnReleaseLegacy: "this release file is in the JDK 8 format, which the OpenJDK 8 build " +
		"writes without IMPLEMENTOR or JAVA_RUNTIME_VERSION, so the vendor and runtime version " +
		"listed are the vendor build's own additions, when it made any, and are not established " +
		"for every JDK 8 build",
	warnReleaseNoVersion: "this release file has no JAVA_VERSION, which every JDK 9 and later " +
		"image and the OpenJDK 8 build write, so which Java version the runtime is cannot be " +
		"established from it",
	warnPlistMalformed: "this Info.plist is cut short or has tags that do not match, which " +
		"macOS reads as no property list, so the runtime is listed without its bundle " +
		"identifier and version",
	warnPlistUnsupported: "this Info.plist uses a form this table does not read, so the " +
		"runtime is listed without its bundle identifier and version, which macOS may read " +
		"from it",
	warnHomeNotFound: "directories in this folder have no release file at the paths this table " +
		"reads, so whether they contain a runtime is not established and they are not listed",
	warnGradleHomeUndecided: "directories in this folder each hold more than one directory with " +
		"a Contents/Home, and Gradle uses the first of them in an order this scan cannot " +
		"establish, so which runtime Gradle uses for them is not established",
	warnLinksNotFollowed: "entries in this folder, or in runtime directories in it, are " +
		"symbolic links this scan did not follow and could not establish as names of a directory " +
		"beside them, or that Gradle could take for a runtime's home, so the runtimes they name " +
		"are listed only where they are installed in a location this table reads",
	warnFolderElsewhere: "this folder, or runtime directories in it, are stored with a cloud " +
		"storage provider, or on a network or userspace filesystem unlike this account's home, " +
		"and were not read, so the runtimes in them are not listed",
	warnEntriesTruncated: "this folder has more entries than this scan reads, so runtimes past " +
		"the limit are not listed",
	warnEntriesDropped: "directories in this folder have a name outside the grammar this table " +
		"reports or containing a known credential format, and are not listed",
	warnValuesDropped: "values in this release file or Info.plist are outside their grammar, " +
		"longer than this table reports, recorded twice with different values, or contain a " +
		"known credential format, so they are not reported, and the runtime is listed without " +
		"them",
	warnSystemRowLimit: "the query reached the number of runtime rows this table returns part " +
		"way through the system locations, so some of their runtimes are not listed",
	warnSystemOutputSize: "the query reached the number of bytes this table returns part way " +
		"through the system locations, so some of their runtimes are not listed",
	warnSystemBudget: "the query budget was exhausted part way through the system locations, " +
		"so some of their runtimes may not be listed",
	warnSystemCancelled: "the query was cancelled before or while the system locations were " +
		"read, so some or all of their runtimes may not be listed",
	warnFolderUnreadable: "this folder, or runtime directories in it, could not be opened, so " +
		"the runtimes in them are not listed",
	warnSystemRootUndetermined: "the Program Files folder could not be determined, so the " +
		"runtimes installed there are not listed",
})
