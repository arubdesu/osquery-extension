package nix_packages

import "github.com/macadmins/osquery-extension/pkg/projectscan"

// warnCode is the scan's finding code, which this table extends with its own.
type warnCode = projectscan.Code

// The warning column contains a sentence chosen from a closed catalog plus integers and values
// from closed sets, and nothing else. pkg/projectscan owns the codes for the account roster, the
// project lists, storage and the output caps, and this file adds the ones for what the flake.lock,
// profile and manifest readers find. The codes for conditions other tables report too, such as a
// truncated file or a dropped value, keep their names.
const (
	warnLockMalformed        warnCode = "nix_lockfile_malformed"
	warnLockUnsupported      warnCode = "nix_lockfile_version_unsupported"
	warnLockVersionUnmodeled warnCode = "nix_lockfile_version_unmodeled"
	warnLockUnmodeled        warnCode = "nix_lockfile_unmodeled"
	warnValuesUnchecked      warnCode = "values_unchecked"
	warnEntriesDropped       warnCode = "entries_dropped"
	warnValuesDropped        warnCode = "values_dropped"
	warnEntriesTruncated     warnCode = "entries_truncated"

	warnProfileDirUnreadable     warnCode = "nix_profile_dir_unreadable"
	warnProfileLinkMalformed     warnCode = "nix_profile_link_malformed"
	warnProfileLinkUnmodeled     warnCode = "nix_profile_link_unmodeled"
	warnStoreDirUnmodeled        warnCode = "nix_store_dir_unmodeled"
	warnProfilesTruncated        warnCode = "nix_profiles_truncated"
	warnProfilesUnattributed     warnCode = "nix_profiles_unattributed"
	warnManifestMalformed        warnCode = "nix_manifest_malformed"
	warnManifestUnsupported      warnCode = "nix_manifest_version_unsupported"
	warnManifestVersionUnmodeled warnCode = "nix_manifest_version_unmodeled"
	warnManifestUnmodeled        warnCode = "nix_manifest_unmodeled"
	warnManifestSourceUnchecked  warnCode = "nix_manifest_source_unchecked"
	warnManifestNameUnchecked    warnCode = "nix_manifest_name_unchecked"
	warnManifestNixUnmodeled     warnCode = "nix_manifest_nix_unmodeled"

	warnSystemBudget     warnCode = "system_budget_exhausted"
	warnSystemCancelled  warnCode = "system_cancelled"
	warnSystemRowLimit   warnCode = "system_row_limit_reached"
	warnSystemOutputSize warnCode = "system_output_size_reached"
)

// warnSentences has the one sentence each code renders as: the scan's, worded for Nix, and this
// table's own.
var warnSentences = projectscan.Catalogue(projectscan.Vocabulary{
	Row:     "Nix row",
	Rows:    "Nix rows",
	Items:   "Nix packages and inputs",
	File:    "flake.lock or manifest.json",
	Files:   "flake.lock files and manifests",
	Sources: "flake.lock",
	Unread:  "its flake.lock locks no inputs or was not read",
}, map[warnCode]string{
	warnLockMalformed: "Nix refuses this flake.lock: it is not JSON, has a number too large " +
		"for Nix's JSON parser, or lacks a root, a locked or " +
		"original input, or a node an input names, or names the root as an input, or has a " +
		"value of a type Nix does not read there, so none of its inputs are listed",
	warnLockUnsupported: "this flake.lock declares a version outside 5 to 7, which Nix refuses, so " +
		"none of its inputs are listed",
	warnLockVersionUnmodeled: "this flake.lock declares version 5 or 6, or writes its version as a " +
		"boolean, an integer outside 32 bits or a number with a fraction or an exponent that " +
		"truncates outside 32 bits, which Nix converts and this table does not, so none of its " +
		"inputs are listed",
	warnLockUnmodeled: "this flake.lock nests deeper than this table reads, so whether Nix " +
		"reads it the same way is not established and none of its inputs are listed",
	warnValuesUnchecked: "inputs in this flake.lock have a type, attribute or value this table " +
		"does not model, so whether Nix accepts them, and so this file, is not established, and " +
		"they are not listed",
	warnEntriesDropped: "entries are not listed because a name or store path is outside the form " +
		"this table reports, longer than it reports, or contains a known credential format",
	warnValuesDropped: "values, an element name, attrPath, input path, host, repository, ref, " +
		"nar_hash, priority, generation or default_profile, are outside their form, longer than this table reports, " +
		"contain a known credential format, or are not established as Nix reads them, so they " +
		"are not reported and the rows are listed without them",
	warnEntriesTruncated: "this file lists more inputs or store paths than this scan reads, so " +
		"those past the limit are not listed",

	warnProfileDirUnreadable: "this Nix profiles directory could not be read, or is stored on a " +
		"filesystem this account's home is not on, so its profiles are not listed, or a link in it " +
		"could not be read, so the profile that link belongs to is not listed",
	warnProfileLinkMalformed: "profiles in this directory have a profile link naming a generation " +
		"link that does not exist, so they are not listed",
	warnProfileLinkUnmodeled: "profiles in this directory have a profile link that does not name " +
		"a generation link beside it in the form Nix writes, such as one naming another profile, " +
		"or a generation link that is not a link to a store path written as the absolute path Nix " +
		"writes, such as a relative one, so they are not listed",
	warnStoreDirUnmodeled: "profiles in this directory name a generation in a store other than " +
		"/nix/store, which this table does not read, so they are not listed",
	warnProfilesTruncated: "this Nix profiles directory has more entries or profiles than this " +
		"scan reads, so profiles past the limit are not listed",
	warnProfilesUnattributed: "per-user Nix profiles are not listed because the directory's name " +
		"is not an account in the roster whose home this scan reads, the roster lists that name " +
		"with more than one uid or home, or the profile link's owner is not that account",
	warnManifestMalformed: "Nix refuses this manifest.json, so none of this profile's packages " +
		"are listed",
	warnManifestUnsupported: "this manifest.json declares a version outside 1 to 3, which Nix " +
		"refuses, so none of this profile's packages are listed",
	warnManifestVersionUnmodeled: "this manifest.json writes its version as a boolean, an integer " +
		"outside 32 bits or a number with a fraction or an exponent that truncates outside 32 " +
		"bits, which Nix converts and this table does not, so none of this profile's packages " +
		"are listed",
	warnManifestUnmodeled: "this manifest.json is in a form this table does not read as Nix reads " +
		"it, such as a store path in another store, so none of this profile's packages are listed",
	warnManifestSourceUnchecked: "elements of this manifest.json name a flake reference or " +
		"outputs in a form this table does not model, so whether Nix reads this manifest is not " +
		"established, and their packages are listed without a source",
	warnManifestNameUnchecked: "elements of this manifest.json have an attrPath or outputs with " +
		"a ? where this table has not established that Nix accepts it in the name it derives, so " +
		"whether Nix reads this manifest is not established, and their packages are listed",
	warnManifestNixUnmodeled: "this profile's generation has a manifest.nix, the Nix expression " +
		"nix-env evaluates, which this table does not read, so its packages are not listed",

	warnSystemBudget: "the query budget was exhausted while the Nix system profiles were read, " +
		"so some are not listed",
	warnSystemCancelled: "the query was cancelled while the Nix system profiles were read, so " +
		"some are not listed",
	warnSystemRowLimit: "the query reached the number of Nix rows this table returns, so some " +
		"Nix system profile rows are not listed",
	warnSystemOutputSize: "the query reached the number of bytes this table returns, so some Nix " +
		"system profile rows are not listed",
})
