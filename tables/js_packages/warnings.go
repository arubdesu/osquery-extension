package js_packages

import "github.com/macadmins/osquery-extension/pkg/projectscan"

// warnCode is the scan's finding code, which this table extends with its own.
type warnCode = projectscan.Code

// The warning column contains a sentence chosen from a closed catalog plus integers and values
// from closed sets, and nothing else. pkg/projectscan owns the codes for the account roster, the
// project lists, storage and the output caps, and this file adds the ones for what the lockfile
// and install record parsers find. The codes for conditions the go_modules and terraform_providers
// tables report too, such as a truncated file or a dropped value, keep their names.
const (
	warnLockfileMalformed    warnCode = "js_lockfile_malformed"
	warnLockfileUnsupported  warnCode = "js_lockfile_version_unsupported"
	warnLockfileTabAmbiguous warnCode = "js_lockfile_tab_ambiguous"
	warnManifestMalformed    warnCode = "js_manifest_malformed"
	warnEnginesUnchecked     warnCode = "js_dev_engines_range_unchecked"
	warnBinaryBunLockfile    warnCode = "bun_lockb_unsupported"
	warnEntriesTruncated     warnCode = "entries_truncated"
	warnWorkspacesTruncated  warnCode = "js_workspace_patterns_truncated"
	warnEntriesDropped       warnCode = "entries_dropped"
	warnValuesDropped        warnCode = "values_dropped"
	warnCommentUnchecked     warnCode = "js_lockfile_comment_unchecked"
	warnPnpmModulesUnread    warnCode = "pnpm_modules_unread"
	warnPnpScriptUnread      warnCode = "pnp_script_unread"
	warnPnpDataMissing       warnCode = "pnp_data_missing"
	warnCorepackElsewhere    warnCode = "corepack_folder_stored_elsewhere"
)

// warnSentences has the one sentence each code renders as: the scan's, worded for packages,
// and this table's own.
var warnSentences = projectscan.Catalogue(projectscan.Vocabulary{
	Row:   "package row",
	Rows:  "package rows",
	Items: "packages",
	File:  "lockfile or install record",
	Files: "lockfiles and install records",
	Sources: "package-lock.json, npm-shrinkwrap.json, pnpm-lock.yaml, yarn.lock, bun.lock or " +
		"install record",
	Unread: "its lockfiles and install records list no packages or were not read",
}, map[warnCode]string{
	warnLockfileMalformed: "this lockfile or install record could not be parsed as the format " +
		"its name says, so none of its packages are listed",
	warnLockfileUnsupported: "this lockfile or install record declares a format version this " +
		"table does not read, so none of its packages are listed",
	warnLockfileTabAmbiguous: "this yarn.lock has a tab that Yarn's readers do not read the " +
		"same way, so which packages Yarn reads from it cannot be established and none of its " +
		"packages are listed",
	warnManifestMalformed: "Corepack does not read this package.json as a JSON object, so the " +
		"package manager it pins is not listed",
	warnEnginesUnchecked: "this package.json's devEngines.packageManager version is a range " +
		"this table does not evaluate, so whether Corepack accepts the package manager pinned " +
		"here is not established, and it is listed or left out as if Corepack did",
	warnBinaryBunLockfile: "recorded projects have a binary bun.lockb, which this table does " +
		"not read: the packages of a bun.lock beside it are listed, and a project with only a " +
		"bun.lockb lists none",
	warnEntriesDropped: "entries in this lockfile, install record or package.json have a name " +
		"or version " +
		"outside the npm package grammar, longer than this table reports, containing a known " +
		"credential format, or no semantic version, pin a package manager Corepack does not " +
		"install, are not structured as the format writes an " +
		"entry, or are nested deeper than this scan reads, and are not listed",
	warnValuesDropped: "values in this lockfile, install record or package.json, a package's " +
		"resolved location or integrity record, are outside their grammar, longer than this table " +
		"reports, or contain a known credential format, a query, a password or a user name " +
		"other than git, so they are not reported, and the packages are listed without them; a " +
		"location's kind and host are still reported when they pass their checks",
	warnCommentUnchecked: "lines in this lockfile or install record have a comment after " +
		"their content, which pnpm and Yarn never write, and the comments are not read the way " +
		"pnpm and Yarn read them, so the packages listed from it can be incomplete or misread",
	warnEntriesTruncated: "this lockfile or install record lists more packages or declared " +
		"names than this scan reads, so packages past the limit are not listed, or are listed " +
		"with relationships that can be incomplete, or, in a Yarn Classic file, an entry that a " +
		"later entry replaces can still be listed",
	warnWorkspacesTruncated: "this lockfile's workspace patterns are more than this scan " +
		"reads, include an extglob or POSIX class it does not read, or are longer than it matches " +
		"against the lockfile's paths, so a workspace member they name can be listed as a package",
	warnPnpmModulesUnread: "pnpm's record of the optional packages it skipped is missing or " +
		"could not be read in full, so the packages this install record lists can include ones " +
		"pnpm did not install",
	warnPnpScriptUnread: "the .pnp.cjs beside this install record could not be read or " +
		"parsed, so whether Yarn loads the packages this file lists, rather than a state the " +
		"script embeds, cannot be established",
	warnPnpDataMissing: "this .pnp.cjs loads its packages from a .pnp.data.json beside it, " +
		"which is missing, so the packages Yarn would load cannot be listed",
	warnCorepackElsewhere: "this Corepack folder is stored with a cloud storage provider, or " +
		"on a network or userspace filesystem unlike this account's home, and was not read, so " +
		"the package manager versions in it are not listed",
})
