package conda_packages

import "github.com/macadmins/osquery-extension/pkg/projectscan"

// warnCode is the scan's finding code, which this table extends with its own.
type warnCode = projectscan.Code

// The warning column contains a sentence chosen from a closed catalog plus integers and values
// from closed sets, and nothing else. pkg/projectscan owns the codes for the account roster, the
// project lists, storage, the output caps and a file that could not be read, and this file adds
// the ones for what the environment and record readers find. The codes for conditions the other
// package tables report too, such as a dropped value, keep their names.
const (
	warnRecordsIgnored            warnCode = "conda_records_ignored"
	warnRecordsUnparsed           warnCode = "conda_records_unparsed"
	warnRecordsUnsupported        warnCode = "conda_records_unsupported"
	warnRecordsUndecided          warnCode = "conda_records_undecided"
	warnRecordsSameName           warnCode = "conda_records_same_name"
	warnRecordsVanished           warnCode = "conda_records_vanished"
	warnRecordsChanged            warnCode = "conda_records_changed"
	warnSubdirNotStated           warnCode = "subdir_not_stated"
	warnChannelNotStated          warnCode = "channel_not_stated"
	warnLinkScriptsUndecided      warnCode = "link_scripts_undecided"
	warnPixiMarkerUndecided       warnCode = "pixi_marker_undecided"
	warnHistoryUndecided          warnCode = "conda_history_undecided"
	warnHistoryVersionUnknown     warnCode = "conda_history_version_unknown"
	warnHistoryLineUnmatched      warnCode = "conda_history_line_unmatched"
	warnHistoryChanged            warnCode = "conda_history_changed"
	warnHistoryRelinkUnconfirmed  warnCode = "conda_history_relink_unconfirmed"
	warnHistoryLineAmbiguous      warnCode = "conda_history_line_ambiguous"
	warnHistoryOlderThanRecord    warnCode = "conda_history_older_than_record"
	warnEntriesDropped            warnCode = "entries_dropped"
	warnValuesDropped             warnCode = "values_dropped"
	warnEntriesTruncated          warnCode = "entries_truncated"
	warnEnvironmentsTruncated     warnCode = "conda_environments_truncated"
	warnEnvironmentsOutsideHome   warnCode = "conda_environments_outside_home"
	warnEnvironmentsMalformed     warnCode = "conda_environments_malformed"
	warnEnvironmentsUndecided     warnCode = "conda_environments_undecided"
	warnEnvironmentElsewhere      warnCode = "conda_environment_stored_elsewhere"
	warnEnvironmentReplaced       warnCode = "conda_environment_replaced"
	warnSystemRowLimit            warnCode = "system_row_limit_reached"
	warnSystemOutputSize          warnCode = "system_output_size_reached"
	warnSystemBudgetExhausted     warnCode = "system_budget_exhausted"
	warnSystemCancelled           warnCode = "system_cancelled"
	warnSystemPathNoRows          warnCode = "system_path_without_rows"
	warnSystemLocationsUnresolved warnCode = "system_locations_unresolved"
)

// warnSentences has the one sentence each code renders as: the scan's, worded for conda
// packages, and this table's own.
var warnSentences = projectscan.Catalogue(projectscan.Vocabulary{
	Row:     "package row",
	Rows:    "package rows",
	Items:   "packages",
	File:    "conda environment file",
	Files:   "conda environment files",
	Sources: "conda environment in .pixi/envs or .pixi/solve-group-envs",
	Unread:  "its environments list no packages or were not read",
}, map[warnCode]string{
	warnRecordsIgnored: "package records in this environment's conda-meta are named for a " +
		"different name, version or build than they state, which conda skips as malformed, so " +
		"they are not listed",
	warnRecordsUnparsed: "package records in this environment's conda-meta are not UTF-8 JSON " +
		"objects this table parses, are nested deeper than it reads, have a file name without " +
		"a version and a build, have no name, version or build, have no integer build number, " +
		"state a channel that is a number, a boolean, an array or an object conda cannot build " +
		"a channel from, or " +
		"state another field in a form conda cannot " +
		"build a package record from, which conda cannot read or this table does not read as conda does, so they " +
		"are not listed",
	warnRecordsUndecided: "package records in this environment's conda-meta state a field in " +
		"a form conda may accept or refuse, such as a channel that is an object or a local " +
		"path with a byte this table does not read, or are UTF-16 or UTF-32 text, which conda " +
		"reads and this table does not decode, and when conda refuses one it cannot list the " +
		"environment, so the packages whose records this table decodes are listed, no row of " +
		"this environment is complete, and a channel is left out only when it is that field",
	warnRecordsUnsupported: "package records in this environment's conda-meta state NaN, " +
		"Infinity or -Infinity, which Python's JSON reader accepts and this table does not " +
		"read, so they are not listed",
	warnRecordsSameName: "package records in this environment's conda-meta state the same " +
		"package name, and conda keeps the one it reads last, in an order this table cannot " +
		"know, so each is listed and which one conda reports is not established",
	warnRecordsVanished: "package records listed in this environment's conda-meta were " +
		"removed before they were read, as the environment changed during the scan, so they " +
		"are not listed",
	warnRecordsChanged: "package records were added to or removed from this environment's " +
		"conda-meta, written again under their names, or its conda-meta was replaced, while it " +
		"was read, so the packages listed may not be all it has, may describe another state of " +
		"it, or may come from more than one conda-meta",
	warnSubdirNotStated: "package records in this environment state no subdir, which conda " +
		"derives from the download URL or the platform, so it is not reported, and the " +
		"packages are listed without it",
	warnChannelNotStated: "package records in this environment state no channel, or a null " +
		"one, which conda derives from the download URL with its configured channel aliases, " +
		"so it is not reported, and the packages are listed without it",
	warnLinkScriptsUndecided: "package records in this environment list a file whose name " +
		"matches a link script's only under Unicode case folding, which a case-insensitive " +
		"volume may or may not treat as the script, or a path to a link script with an empty, " +
		"`.` or `..` segment, which this table does not resolve, so has_link_scripts is not " +
		"reported, and the packages are listed without it",
	warnPixiMarkerUndecided: "this environment has a pixi marker that is not an environment file " +
		"this table establishes pixi reads, so which tool linked its packages is not " +
		"established and linked_by is empty",
	warnHistoryUndecided: "this environment's history is not UTF-8 text, which conda cannot " +
		"read, has a revision mixing + or - lines with whole-state lines, which conda refuses " +
		"to read or append to, or has a command line with a non-ASCII character or whitespace other than " +
		"spaces and tabs, which this table does not split into words as conda does, or has more " +
		"revisions or distinct packages than this table reads, so which tool linked its " +
		"packages is not established and linked_by is empty",
	warnHistoryVersionUnknown: "packages in this environment were last linked by a history " +
		"revision whose conda version is not one conda writes, so which tool linked them is not " +
		"established and their linked_by is empty",
	warnHistoryLineUnmatched: "packages in this environment were last linked by a history " +
		"line that does not name their record's channel and subdir in a spelling this table " +
		"matches, or their record's channel or subdir is not reported, so the line may be about " +
		"a package from another channel or built for another platform, which tool linked them " +
		"is not established, and their linked_by is empty",
	warnHistoryRelinkUnconfirmed: "packages in this environment were last linked by a history " +
		"revision followed by a revision another tool wrote, one whose tool is not " +
		"established, or one conda's History class wrote, mamba 1's included, which may have relinked them without writing a line, such as a forced " +
		"reinstall, or by a line that is not their only line in the history and so may " +
		"restate them, or that is in conda's first revision, or its first after one with no " +
		"package line, which lists every package the environment holds, or that conda's " +
		"History class wrote, which conda and mamba 1 use and which records the difference " +
		"between the history and the records the environment holds rather than its own " +
		"transaction, so a package a tool that writes no history linked gets a line too, " +
		"so which tool last linked them is not established and their linked_by is empty",
	warnHistoryLineAmbiguous: "packages in this environment were last linked by a history " +
		"line with more than one ::, which conda and this table split at different places, so " +
		"the line may name another package, or by a revision with more than one line about " +
		"them, which conda applies in an order this table cannot know, so which tool linked " +
		"them is not established, and their linked_by is empty",
	warnHistoryOlderThanRecord: "package records in this environment were modified later than " +
		"its conda-meta/history or at the same time, no longer hold the bytes they were read " +
		"with, or their time or the history's could not be read, so the " +
		"revision that linked them may not be written yet, which tool linked them is not " +
		"established, and their linked_by is empty",
	warnHistoryChanged: "this environment's conda-meta/history or pixi marker changed, or the " +
		"environment or its conda-meta was replaced or could not be opened again to confirm it " +
		"was not, while its " +
		"package records were read, so which tool linked them is not established and their " +
		"linked_by is empty",
	warnEntriesDropped: "package records in this environment have a name, version or build " +
		"outside the conda package grammar, longer than this table reports, or containing a " +
		"known credential format, or a file name containing one, and are not listed",
	warnValuesDropped: "values in this environment's package records, a channel, subdir, " +
		"build number, download URL, md5 or sha256, are outside their grammar, longer than " +
		"this table reports, or contain a known credential format, a channel token or user " +
		"information, so they are not reported, and the packages are listed without them",
	warnEntriesTruncated: "this environment's conda-meta has more entries or package records " +
		"than this scan reads, so packages past the limit are not listed",
	warnEnvironmentsTruncated: "this location has more candidate conda environment directories " +
		"than this scan reads, so those past the limit were not checked for a conda-meta, and " +
		"the packages of any environment among them are not listed",
	warnEnvironmentsOutsideHome: "~/.conda/environments.txt records environments outside " +
		"this account's home, which are not read for it, so their packages are not listed " +
		"for this account",
	warnEnvironmentsMalformed: "~/.conda/environments.txt records lines that are not usable " +
		"absolute paths, so those environments are not read",
	warnEnvironmentsUndecided: "~/.conda/environments.txt records lines that conda and " +
		"micromamba read as different prefixes, as conda removes Unicode white space from a " +
		"line's ends and ends a line at a lone carriage return and micromamba does neither, or " +
		"that are not UTF-8, which conda reads with the locale's encoding and micromamba as " +
		"bytes, so this table does not choose a reading and those environments are not read from it",
	warnEnvironmentElsewhere: "this conda environment is stored with a cloud storage provider, " +
		"or on a network or userspace filesystem unlike this account's home, and was not read, " +
		"so its packages are not listed",
	warnEnvironmentReplaced: "this conda environment's directory was moved, removed or replaced " +
		"while it was read, so the packages listed may not be all it has or may be another " +
		"environment's, and an environment moved to another path this scan reads is read there",
	warnSystemRowLimit: "the query reached the number of package rows this table returns at " +
		"the system locations, so some of their packages are not listed",
	warnSystemOutputSize: "the query reached the number of bytes this table returns at the " +
		"system locations, so some of their packages are not listed",
	warnSystemBudgetExhausted: "the query budget was exhausted before or while the system " +
		"locations were read, so some of their environments may not be listed",
	warnSystemCancelled: "the query was cancelled before or while the system locations were " +
		"read, so some of their environments may not be listed",
	warnSystemLocationsUnresolved: "the folder the system locations are in, the ProgramData " +
		"known folder on Windows, could not be resolved, so the all-users installations were " +
		"not read and their packages are not listed",
	warnSystemPathNoRows: "no package row matches the project_path this query names, which is " +
		"a system location this table reads or a directory in its envs directory: the " +
		"directory is absent, has no conda-meta, or its environment lists no packages",
})
