package rust_packages

import "github.com/macadmins/osquery-extension/pkg/projectscan"

// warnCode is the scan's finding code, which this table extends with its own.
type warnCode = projectscan.Code

// The warning column contains a sentence chosen from a closed catalog plus integers and values
// from closed sets, and nothing else. pkg/projectscan owns the codes for the account roster, the
// project lists, storage and the output caps, and this file adds the ones for what the Cargo.lock
// and install record parsers find. The codes for conditions the other project tables report too,
// such as a truncated file or a dropped value, keep their names.
const (
	warnLockfileMalformed     warnCode = "rust_lockfile_malformed"
	warnLockfileUnsupported   warnCode = "rust_lockfile_version_unsupported"
	warnLockfileTooManyValues warnCode = "rust_lockfile_too_many_values"
	// warnLockfileNumberUnreadable is a TOML file with a number this scan's decoder refuses, and
	// warnLockfileDecoderDiffers one this scan's decoder reads differently from Cargo.
	warnLockfileNumberUnreadable warnCode = "rust_lockfile_number_unreadable"
	warnLockfileDecoderDiffers   warnCode = "rust_lockfile_decoder_differs"
	// warnChecksumsIgnored is a lock file whose checksums Cargo discards, or may discard.
	warnChecksumsIgnored warnCode = "rust_lockfile_checksums_ignored"
	// warnInstallRecordMalformed is a .crates.toml or .crates2.json Cargo refuses, and
	// warnInstallRecordUnchecked a .crates2.json Cargo may refuse.
	warnInstallRecordMalformed warnCode = "rust_install_record_malformed"
	warnInstallRecordUnchecked warnCode = "rust_install_record_unchecked"
	// warnInstallRecordChanged is a .crates.toml or .crates2.json that changed between the reads.
	warnInstallRecordChanged warnCode = "rust_install_record_changed"
	// warnCargoHomeElsewhere is a home's .cargo folder stored where the scan does not read.
	warnCargoHomeElsewhere warnCode = "cargo_home_stored_elsewhere"
	// warnManifestMalformed is a root Cargo.toml Cargo refuses, warnManifestUnresolved manifests that
	// leave the workspace members or declarations undecided, and warnDependencyTypeUnresolved
	// packages whose dependency type they leave undecided.
	warnManifestMalformed        warnCode = "rust_manifest_malformed"
	warnManifestUnresolved       warnCode = "rust_manifest_unresolved"
	warnDependencyTypeUnresolved warnCode = "rust_dependency_type_unresolved"
	// warnMemberStoredElsewhere is a workspace member directory stored where the scan does not read.
	warnMemberStoredElsewhere warnCode = "rust_member_stored_elsewhere"
	// warnBuildManifestsUnread is packages whose extracted manifest the package manifest cap, the
	// budget, another record that is or may be the same package, or a refused .cargo left unread,
	// with a copy that could not be read or establishes nothing, or whose build settings it leaves
	// undecided.
	warnBuildManifestsUnread warnCode = "rust_build_manifests_unread"
	warnEntriesTruncated     warnCode = "entries_truncated"
	warnEntriesDropped       warnCode = "entries_dropped"
	warnValuesDropped        warnCode = "values_dropped"
	warnValuesUnchecked      warnCode = "values_unchecked"
)

// warnSentences has the one sentence each code renders as: the scan's, worded for packages, and
// this table's own.
var warnSentences = projectscan.Catalogue(projectscan.Vocabulary{
	Row:     "package row",
	Rows:    "package rows",
	Items:   "packages",
	File:    "lock file or install record",
	Files:   "lock files and install records",
	Sources: "Cargo.lock",
	Unread:  "its Cargo.lock lists no packages or was not read",
}, map[warnCode]string{
	warnLockfileMalformed: "this Cargo.lock could not be parsed as TOML, or has a structure, " +
		"source, package ID or version Cargo refuses, so none of its packages are listed",
	warnLockfileUnsupported: "this Cargo.lock declares a format version this table does not " +
		"read, so none of its packages are listed",
	warnLockfileTooManyValues: "this TOML file has more keys, values and tables, more dots " +
		"in a key, or deeper nesting of TOML arrays and tables than this scan decodes, or would " +
		"take more memory to decode than this scan allows, so none of its packages are listed",
	warnLockfileNumberUnreadable: "this TOML file has a number past the range this scan's " +
		"decoder reads, so none of its packages are listed",
	warnLockfileDecoderDiffers: "this TOML file has a form Cargo reads and this scan's decoder " +
		"reads differently, an empty quoted key, a key the decoder drops, or a line end or comment " +
		"beside the = of a key in an inline table, so none of its packages are listed",
	warnChecksumsIgnored: "this Cargo.lock records checksums in its [metadata] table, and Cargo " +
		"discards every checksum the file records when it reads the file as format 2 or later, " +
		"which it does here or may do depending on the workspace, or matches a [metadata] key to " +
		"a package by rules that depend on the workspace, so no checksum is reported for its " +
		"packages, and checksum_recorded is NULL where whether Cargo keeps one is not established",
	warnInstallRecordMalformed: "Cargo refuses this install record, as it is not UTF-8, TOML or " +
		"JSON, or has a structure, package ID or version Cargo does not read, and Cargo will not " +
		"install or uninstall for this account until it is fixed, so a .crates.toml Cargo refuses " +
		"lists no packages, and with a .crates2.json Cargo refuses the packages .crates.toml " +
		"lists are listed without how they were built",
	warnInstallRecordUnchecked: "this .crates2.json has a value Cargo may refuse that this " +
		"table does not check, an unpaired UTF-16 surrogate escape, a number past the range of a 64-bit " +
		"float or deep nesting, so the packages .crates.toml lists are listed without how they " +
		"were built",
	warnInstallRecordChanged: "this install record changed between this scan's reads of " +
		".crates.toml and .crates2.json, so the two files may describe different installs, and " +
		"the packages .crates.toml lists are listed without how they were built",
	warnManifestMalformed: "this Cargo.toml could not be parsed as TOML, or has a structure Cargo " +
		"refuses, so which packages the workspace declares is not established, relationship and " +
		"dependency_type are empty on the rows of this project's Cargo.lock, and its packages with " +
		"no source are listed as local packages",
	warnManifestUnresolved: "this project's Cargo.lock has no Cargo.toml beside it, or the " +
		"Cargo.toml or a workspace member's Cargo.toml it names could not be read or is in a form " +
		"this table does not resolve, such as a members pattern with ** or a character class, a " +
		"member Cargo.lock does not list, or a dependency it does not decide, so which packages are " +
		"workspace members and which the workspace declares is not established, relationship and " +
		"dependency_type are empty on the rows of this project's Cargo.lock, and its packages with " +
		"no source are listed as local packages",
	warnDependencyTypeUnresolved: "packages in this project's Cargo.lock are linked from a " +
		"workspace member that declares one name in tables of different kinds which resolve to " +
		"several packages, so their dependency_type is empty",
	warnMemberStoredElsewhere: "a workspace member directory this Cargo.toml names is stored with " +
		"a cloud storage provider, or on a network or userspace filesystem unlike this account's " +
		"home, and was not read, so which packages are workspace members and which the workspace " +
		"declares is not established, relationship and dependency_type are empty on the rows of " +
		"this project's Cargo.lock, and its packages with no source are listed as local packages",
	warnBuildManifestsUnread: "the extracted Cargo.toml of crates.io packages this project's " +
		"Cargo.lock pins in the home's .cargo was not read for some packages, past the number this " +
		"scan reads for one project, after the time budget ran out, because the package has, or may " +
		"have, another record in this Cargo.lock, or because the home's .cargo is a link, could not " +
		"be checked or is stored where this scan does not read, or has a copy whose .cargo-ok, " +
		"Cargo.toml or build script file could not be read or establishes nothing, or was read and " +
		"is outside the form of the normalized manifest this table decides, or differs between the " +
		"sparse and git registry copies, or is only in the directory Cargo 1.84 and earlier extract " +
		"it in, so runs_at_build is NULL on their rows, and those rows are incomplete",
	warnCargoHomeElsewhere: "this .cargo folder is stored with a cloud storage provider, or on " +
		"a network or userspace filesystem unlike this account's home, and was not read, so the " +
		"packages installed with cargo install are not listed",
	warnEntriesDropped: "entries in this Cargo.lock or install record have a name or version " +
		"outside the Rust package grammar, longer than this table reports, or containing a known " +
		"credential format, or are replaced through a [replace] table by a package the file " +
		"may record, which is listed in its place, and are not listed",
	warnValuesDropped: "values in this Cargo.lock or install record, a package's source, " +
		"checksum, executables, profile, target or features, are outside their grammar, longer " +
		"or more numerous than this table reports, or contain a known credential format, a " +
		"query a git reference does not explain, a password or a user name other than git, so " +
		"they are not reported, and the packages are listed without them, and a source's kind " +
		"and host are still reported when they pass their checks",
	warnValuesUnchecked: "values in this Cargo.lock or install record, a source URL outside the " +
		"URL allowlist in a package, a dependency, a [replace] target, an unused patch or a " +
		"[metadata] key, a replaced package on this disk that also lists dependencies, an unused " +
		"patch on this disk with a version the semver crate refuses, a checksum on a package with " +
		"no source, lock file records or install record keys Cargo reads, or may read, as one package, " +
		"or a package record, [patch] table or unused patch written as an array, which Cargo reads " +
		"field by field, are in a form Cargo reads and this table does not check, so Cargo may refuse " +
		"the file or read it differently, and its packages are listed, without the host of a URL " +
		"outside the URL allowlist, without the checksum of a package several records name or with " +
		"no source, without the executables or build details of a package whose record is not " +
		"established, and, when a package record is written as an array, without that package, " +
		"the format version, checksums, github.com hosts and relationships",
	warnEntriesTruncated: "this Cargo.lock or install record lists more packages than this " +
		"scan reads, so packages past the limit are not listed, and a Cargo.lock's format " +
		"version, checksums and github.com hosts are reported only where the packages read " +
		"establish them",
})
