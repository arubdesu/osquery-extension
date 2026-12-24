package swift_packages

import "github.com/macadmins/osquery-extension/pkg/projectscan"

// warnCode is the scan's finding code, which this table extends with its own.
type warnCode = projectscan.Code

// The warning column contains a sentence chosen from a closed catalog plus integers and values
// from closed sets, and nothing else. pkg/projectscan owns the codes for the account roster, the
// project lists, storage and the output caps, and this file adds the ones for what the parsers
// and the DerivedData listing find. The codes for conditions other tables report too, such as a
// truncated file or a dropped value, keep those tables' names.
const (
	warnResolvedMalformed   warnCode = "swift_resolved_malformed"
	warnResolvedUnsupported warnCode = "swift_resolved_version_unsupported"
	warnStateMalformed      warnCode = "swift_workspace_state_malformed"
	warnStateUnsupported    warnCode = "swift_workspace_state_version_unsupported"
	warnFormUnsupported     warnCode = "swift_json_form_unsupported"

	warnDerivedDataUnreadable        warnCode = "swift_derived_data_unreadable"
	warnDerivedDataTruncated         warnCode = "swift_derived_data_truncated"
	warnDerivedDataLinks             warnCode = "swift_derived_data_links"
	warnDerivedDataOlder             warnCode = "swift_derived_data_older"
	warnDerivedDataRecordUnsupported warnCode = "swift_derived_data_record_unsupported"

	warnEntriesTruncated warnCode = "entries_truncated"
	warnEntriesDropped   warnCode = "entries_dropped"
	warnValuesDropped    warnCode = "values_dropped"
	warnValuesUnchecked  warnCode = "values_unchecked"
)

// warnSentences has the one sentence each code renders as: the scan's, worded for Swift
// packages, and this table's own.
var warnSentences = projectscan.Catalogue(projectscan.Vocabulary{
	Row:     "package row",
	Rows:    "package rows",
	Items:   "packages",
	File:    "SwiftPM file",
	Files:   "SwiftPM files",
	Sources: "Package.resolved or .build/workspace-state.json",
	Unread:  "its SwiftPM files list no packages or were not read",
}, map[warnCode]string{
	warnResolvedMalformed: "this Package.resolved is one SwiftPM refuses, such as a pin with no " +
		"version, branch or revision, an unknown kind, a version that is not semantic or two pins " +
		"with one identity, so none of its packages are listed",
	warnResolvedUnsupported: "this Package.resolved has a version other than 1, 2 or 3, which " +
		"SwiftPM refuses, so none of its packages are listed",
	warnStateMalformed: "this workspace state is one SwiftPM discards and rebuilds at the next " +
		"resolve, so none of its packages are listed and what is checked out may not match it",
	warnStateUnsupported: "this workspace state has a version this table does not read, 1 to 4, " +
		"which SwiftPM reads, or one SwiftPM refuses, so none of its packages are listed",
	warnFormUnsupported: "this SwiftPM file is JSON in a form this table does not read, such as a " +
		"key repeated in an object, a byte order mark, deep nesting or a number SwiftPM may read " +
		"differently, so none of its packages are listed",

	warnDerivedDataUnreadable: "Xcode's DerivedData directory, or a project directory in it, could " +
		"not be listed or read, or is stored elsewhere than this account's home, so the packages " +
		"its Xcode projects use are not listed",
	warnDerivedDataTruncated: "Xcode's DerivedData directory has more entries than this scan " +
		"reads, so project directories past the limit were not inspected",
	warnDerivedDataLinks: "entries in Xcode's DerivedData directory are symbolic links, which this " +
		"scan does not follow, so the project directories they stand for were not inspected",
	warnDerivedDataOlder: "recorded project directories in Xcode's DerivedData older than the most " +
		"recently modified ones this scan reads were not inspected",
	warnDerivedDataRecordUnsupported: "project directories in Xcode's DerivedData have an " +
		"info.plist outside the form Xcode writes, two keys LastAccessedDate and WorkspacePath " +
		"with an absolute .xcodeproj or .xcworkspace path inside this home, so their Xcode " +
		"project's Package.resolved was not read, while their workspace state was",

	warnEntriesDropped: "entries in this SwiftPM file have an identity outside the package " +
		"identity grammar, containing a known credential format, or are the root package or a " +
		"prebuilt library this table does not list, so they are not listed",
	warnValuesDropped: "values in this SwiftPM file, a name, version, branch, revision, target, " +
		"checksum or location, are outside their grammar, contain a known credential format, or " +
		"have a password, a user name other than git, a query or a fragment, so they are not " +
		"reported and the packages are listed without them",
	warnValuesUnchecked: "locations in this SwiftPM file are in a form this table does not read " +
		"a host from, or belong to local pins and are not absolute paths, which SwiftPM reads only " +
		"where a dependency mirror gives a path for them, so the packages are listed without " +
		"resolved_host",
	warnEntriesTruncated: "this SwiftPM file lists more packages than this scan reads, so " +
		"packages past the limit are not listed",
})
