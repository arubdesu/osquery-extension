package home_toolchain_binaries

import "github.com/macadmins/osquery-extension/pkg/projectscan"

// warnCode is the scan's finding code, which this table extends with its own.
type warnCode = projectscan.Code

// The warning column contains a sentence chosen from a closed catalog plus integers and values
// from closed sets, and nothing else. pkg/projectscan owns the codes for the account roster, the
// home, the budget and the output caps, and this file adds the ones for the directories and
// files this table reads. A warning on a binary's row is about that binary, and one on a row with
// a directory and no name is about the directory.
const (
	warnDirectoryUnreadable warnCode = "directory_unreadable"
	warnDirectoryTruncated  warnCode = "directory_truncated"
	warnEntriesDropped      warnCode = "entries_dropped"
	warnVersionsNotListed   warnCode = "node_versions_not_listed"
	warnLinkUnreadable      warnCode = "link_unreadable"
	warnFileUnreadable      warnCode = "file_unreadable"
	warnFileChanged         warnCode = "file_changed_during_read"
	warnFileTooLargeToHash  warnCode = "file_too_large_to_hash"
	warnHashBudgetReached   warnCode = "hash_budget_reached"
	warnSignatureNoSlice    warnCode = "signature_no_matching_slice"
	warnSignatureNotRead    warnCode = "signature_not_read"
	warnSignatureUndecided  warnCode = "signature_undecided"
	warnValuesDropped       warnCode = "values_dropped"
	warnVersionNotRead      warnCode = "version_not_read"
)

// warnSentences has the one sentence each code renders as: the scan's, worded for binaries, and
// this table's own. The scan's sentences that speak of projects are replaced, since this table
// reads none.
var warnSentences = projectscan.Catalogue(projectscan.Vocabulary{
	Row:     "binary row",
	Rows:    "binary rows",
	Items:   "binaries",
	File:    "binary",
	Files:   "binaries",
	Sources: "toolchain directories",
	Unread:  "its directories were not read",
}, map[warnCode]string{
	projectscan.WarnRosterUnreachable: "osquery could not be reached to list user accounts, so " +
		"no account's directories were inspected",
	projectscan.WarnAccountNotInspected: "this account's home was not inspected, for the reason " +
		"given, so none of the binaries in it are listed",
	projectscan.WarnAccountsHomeUnusable: "accounts with no usable home directory did not have " +
		"one inspected, and a query for a specific user says why",
	projectscan.WarnHomeUnreadable: "this account's home directory could not be opened, so none " +
		"of the binaries in it are listed",
	projectscan.WarnBudgetExhaustedPreHome: "the query budget was exhausted before this account " +
		"was scanned, so none of its binaries are listed",
	projectscan.WarnCancelledPreHome: "the query was cancelled before this account was scanned, " +
		"so none of its binaries are listed",
	projectscan.WarnBudgetExhaustedInHome: "the query budget was exhausted part way through this " +
		"account, so some of its binaries may not be listed",
	projectscan.WarnCancelledInHome: "the query was cancelled part way through this account, so " +
		"some of its binaries may not be listed",
	projectscan.WarnBudgetExhaustedPreShared: "the query budget was exhausted before the " +
		"Homebrew prefix's bin directory was listed, so its binaries are not listed",
	projectscan.WarnCancelledPreShared: "the query was cancelled before the Homebrew prefix's " +
		"bin directory was listed, so its binaries are not listed",
	projectscan.WarnRowLimitPreShared: "the query reached the number of binary rows this table " +
		"returns before the Homebrew prefix's bin directory was listed, so its " +
		"binaries are not listed",
	projectscan.WarnOutputSizePreShared: "the query reached the number of bytes this table " +
		"returns before the Homebrew prefix's bin directory was listed, so its " +
		"binaries are not listed",

	warnDirectoryUnreadable: "this directory exists and could not be listed, is a symbolic " +
		"link, which is not followed, or is on a network or userspace filesystem, unlike this " +
		"account's home or Homebrew's prefix, so its binaries are not listed",
	warnDirectoryTruncated: "this directory has more entries than this table reads, so " +
		"binaries past the limit are not listed",
	warnEntriesDropped: "entries in this directory have a name outside the grammar this table " +
		"reports, or containing a known credential format or credential-named assignment, and are " +
		"not listed",
	warnVersionsNotListed: "Node.js versions nvm installed were not listed: more than this table " +
		"reads, the least recently modified first, a version directory that is a symbolic link, " +
		"or a name that is not a version",
	warnLinkUnreadable: "this symbolic link could not be read, so the binary it names is not " +
		"described",
	warnFileUnreadable: "this binary could not be read, so its hash and signature are not " +
		"reported",
	warnFileChanged: "this binary changed while it was read, so nothing read from it is " +
		"reported, and the next query reads it again",
	warnFileTooLargeToHash: "this binary is larger than the limit this table hashes, so its " +
		"sha256 is not reported",
	warnHashBudgetReached: "this query read as many bytes for hashes, signatures and versions as " +
		"one query reads before reaching this binary, so its sha256 is not reported, nor its " +
		"signature or Go version when those were not yet read. A later query reads it " +
		"once the binaries before it are cached, which they are not on Windows or on a network " +
		"filesystem, and there a query with a name constraint for fewer binaries reads it",
	warnSignatureNoSlice: "this universal binary has no slice this Mac runs, so its signature " +
		"is not reported",
	warnSignatureNotRead: "this binary's load commands, slices or signature are larger than this " +
		"table reads, so its signature is not reported",
	warnSignatureUndecided: "whether macOS accepts this binary's signature depends on whether " +
		"it treats the binary as a platform binary, which the file does not say, so its " +
		"signature is not reported",
	warnValuesDropped: "values of this binary, its link target, signing identifier, Team ID or " +
		"Go build information, are outside their grammar or contain a known credential format, " +
		"so they are not reported",
	warnVersionNotRead: "this binary's Go build information is past the bytes this table reads " +
		"from one binary for it, a read of it failed, it has a line Go does not read, its section " +
		"is outside the segment that has it or states a wrong length, or the binary has more segments than this table " +
		"searches, so its version is not reported",
})
