package precommit_hooks

import "github.com/macadmins/osquery-extension/pkg/projectscan"

// warnCode is the scan's finding code, which this table extends with its own.
type warnCode = projectscan.Code

// The warning column contains a sentence chosen from a closed catalog plus integers and values
// from closed sets, and nothing else. pkg/projectscan owns the codes for the account roster, the
// project lists, storage and the output caps, and this file adds the ones for what the
// configuration parser and the cache read find. The codes for conditions other tables report too,
// such as a truncated file or a dropped value, keep those tables' names.
const (
	warnConfigMalformed  warnCode = "precommit_config_malformed"
	warnEntriesTruncated warnCode = "entries_truncated"
	warnEntriesDropped   warnCode = "entries_dropped"
	warnValuesDropped    warnCode = "values_dropped"
	warnMergeOrder       warnCode = "precommit_merge_order_ambiguous"
	warnByteOrderMark    warnCode = "precommit_config_byte_order_mark"
	warnUnreadableYAML   warnCode = "precommit_config_unreadable_yaml"
	warnRootUndecided    warnCode = "precommit_repository_root_undecided"

	warnCacheUnreadable   warnCode = "precommit_cache_unreadable"
	warnCacheLinks        warnCode = "precommit_cache_links"
	warnCacheTruncated    warnCode = "precommit_cache_truncated"
	warnCloneUnreadable   warnCode = "precommit_clone_unreadable"
	warnCloneIncomplete   warnCode = "precommit_clone_incomplete"
	warnGitFileMissing    warnCode = "precommit_git_file_missing"
	warnGitFileUnreadable warnCode = "precommit_git_file_unreadable"
	warnGitFileMalformed  warnCode = "precommit_git_file_malformed"
	warnGitReftable       warnCode = "precommit_git_reftable"
)

// warnSentences has the one sentence each code renders as: the scan's, worded for hooks, and
// this table's own.
var warnSentences = projectscan.Catalogue(projectscan.Vocabulary{
	Row:     "hook row",
	Rows:    "hook rows",
	Items:   "hooks",
	File:    "pre-commit configuration",
	Files:   "pre-commit configurations",
	Sources: ".pre-commit-config.yaml",
	Unread:  "its configuration lists no hooks or was not read",
}, map[warnCode]string{
	warnConfigMalformed: "this .pre-commit-config.yaml is not a configuration pre-commit " +
		"loads, so none of its hooks are listed",
	warnEntriesTruncated: "this configuration lists more hooks or names its entries through " +
		"more aliases or merge keys, or nests deeper, than this scan reads, so hooks past the " +
		"hook limit are not listed, and past a work limit none are",
	warnEntriesDropped: "hooks in this configuration have an id or a revision outside the " +
		"grammar this table reports, longer than it reports, or containing a known credential " +
		"format, and are not listed",
	warnValuesDropped: "values in this file or cached hook repository, a repository location, " +
		"a revision or a language version, are outside their grammar, longer than this table " +
		"reports, contain something that could be a credential, are a repository location in a " +
		"form whose host this table does not read, or are a revision or location that git's files " +
		"do not show this clone was checked out from, so they are not reported and the rows are " +
		"listed without them",
	warnMergeOrder: "PyYAML 6.0.3, 6.0.4 and 6.0.5 read this configuration differently, because " +
		"of a YAML merge key (<<) or a base 60 integer of more than 1,000 places, so a hook whose " +
		"id, revision or hooks list depends on the version is not listed, a language, language " +
		"version or repository kind or host that depends on it is left out of the hook's row, and " +
		"when one version loads the file and another refuses it, no hook is listed",
	warnByteOrderMark: "this configuration has a byte order mark after its first character, " +
		"which this table does not read, so none of its hooks are listed",
	warnUnreadableYAML: "this configuration uses YAML that this table's parser reads " +
		"differently from pre-commit's, that pre-commit reads differently depending on " +
		"whether PyYAML has libyaml, or a YAML tag, a directive other than one leading " +
		"%YAML 1.1 or 1.2 line, or a tab outside a comment, quoted text or block text, which a " +
		"pre-commit configuration does not need, so none of its hooks are listed",
	warnRootUndecided: "whether this project's folder has an entry named .git could not be " +
		"checked, so at_repository_root is NULL on its rows",
	warnCacheUnreadable: "pre-commit's cache directory could not be listed, or is in a cloud " +
		"storage provider's folder or on a network or userspace filesystem this account's home " +
		"is not on, so the hook repositories it contains are not listed",
	warnCacheLinks: "entries in pre-commit's cache directory are symbolic links, which this " +
		"scan does not follow, so what they contain is not listed",
	warnCacheTruncated: "pre-commit's cache directory has more entries than this scan reads, " +
		"so hook repositories past the limit are not listed",
	warnCloneUnreadable: "this hook repository in pre-commit's cache could not be listed, or " +
		"is in a cloud storage provider's folder or on a network or userspace filesystem this " +
		"account's home is not on, so nothing of it is listed",
	warnCloneIncomplete: "this hook repository in pre-commit's cache has more entries than " +
		"this scan reads, symbolic links, a hook environment whose install state this scan " +
		"cannot read, or a hook environment in a cloud storage provider's folder or on a " +
		"network or userspace filesystem this account's home is not on, so hook environments " +
		"in it, and what it was cloned from, may not be listed",
	warnGitFileMissing: "this file, which pre-commit's clone of a hook repository writes, is " +
		"missing, so nothing of this hook repository is listed",
	warnGitFileUnreadable: "this file, in a hook repository in pre-commit's cache, could not be " +
		"read, was refused by a safety check or is larger than this scan reads, so nothing of " +
		"this hook repository is listed",
	warnGitFileMalformed: "this file is not in the form git writes it, so nothing of this hook " +
		"repository is listed",
	warnGitReftable: "this hook repository keeps its refs in git's reftable format, which this " +
		"scan does not read, so the commit it has checked out is not reported",
})
