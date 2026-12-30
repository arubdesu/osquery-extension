package python_project_packages

import "github.com/macadmins/osquery-extension/pkg/projectscan"

// warnCode is the scan's finding code, which this table extends with its own.
type warnCode = projectscan.Code

// The warning column contains a sentence chosen from a closed catalog plus integers and values
// from closed sets, and nothing else. pkg/projectscan owns the codes for the account roster, the
// project lists, storage and the output caps, and this file adds the ones for what the lock file
// parsers find. The codes for conditions the go_modules, terraform_providers and js_packages
// tables report too, such as a truncated file or a dropped value, keep their names.
const (
	warnLockfileMalformed     warnCode = "python_lockfile_malformed"
	warnLockfileUnsupported   warnCode = "python_lockfile_version_unsupported"
	warnLockfileTooManyValues warnCode = "python_lockfile_too_many_values"
	// warnLockfileNumberUnreadable is a lock file with a number this scan's decoder refuses.
	warnLockfileNumberUnreadable warnCode = "python_lockfile_number_unreadable"
	// warnLockfileMisread is a lock file this scan's decoder reads differently from the tool that
	// reads it (tomlscan.Refusal.Misread).
	warnLockfileMisread warnCode = "python_lockfile_misread"
	// warnLockfileFormUnmodeled is a lock file with a value in a form the tool that reads it may
	// accept and does not write, which this scan does not read.
	warnLockfileFormUnmodeled warnCode = "python_lockfile_form_unmodeled"
	// warnPipfileTooManyValues, warnPipfileNumberUnreadable, warnPipfileRedefinition and
	// warnPipfileMisread are a Pipfile this scan refused for a limit, a number its decoder
	// refuses, a key or table defined twice or TOML its decoder reads differently from pipenv,
	// which pipenv may read.
	// warnLockfileSyncRefused is a Pipfile.lock pipenv sync refuses and pipenv install rewrites.
	warnLockfileSyncRefused     warnCode = "python_lockfile_sync_refused"
	warnPipfileTooManyValues    warnCode = "python_pipfile_too_many_values"
	warnPipfileNumberUnreadable warnCode = "python_pipfile_number_unreadable"
	warnPipfileRedefinition     warnCode = "python_pipfile_redefinition"
	warnPipfileMisread          warnCode = "python_pipfile_misread"
	warnEntriesTruncated        warnCode = "entries_truncated"
	warnEntriesDropped          warnCode = "entries_dropped"
	warnValuesDropped           warnCode = "values_dropped"
	warnValuesUnchecked         warnCode = "values_unchecked"
)

// warnSentences has the one sentence each code renders as: the scan's, worded for packages, and
// this table's own.
var warnSentences = projectscan.Catalogue(projectscan.Vocabulary{
	Row:     "package row",
	Rows:    "package rows",
	Items:   "packages",
	File:    "lock file, Pipfile or pyproject.toml",
	Files:   "lock files",
	Sources: "uv.lock, poetry.lock or Pipfile.lock",
	Unread:  "its lock files list no packages or were not read",
}, map[warnCode]string{
	warnLockfileMalformed: "this lock file could not be parsed as the format its name says, " +
		"or has a structure the tool that writes it refuses, so none of its packages are listed",
	warnLockfileUnsupported: "this lock file declares a format version this table does not " +
		"read, or none, so none of its packages are listed",
	warnLockfileTooManyValues: "this lock file has more TOML keys, values and tables, more dots " +
		"in a key, or deeper nesting of TOML arrays and tables or JSON objects and arrays than " +
		"this scan decodes, or would take more memory to decode than this scan allows, so none of " +
		"its packages are listed",
	warnLockfileNumberUnreadable: "this lock file has a number this scan's decoder does not read, " +
		"one past its range or a NaN or Infinity, which the tool that reads it may accept, so none " +
		"of its packages are listed, and the file after that number is not checked",
	warnLockfileMisread: "this lock file has TOML that this scan's decoder does not read as the " +
		"tool that reads it does, which may accept it, so none of its packages are listed",
	warnLockfileFormUnmodeled: "this lock file writes a value in a form the tool that reads it " +
		"may accept and does not write, such as a uv.lock manifest, sdist or wheel written as an " +
		"array or a poetry.lock lock-version other than one to four numbers of one to three " +
		"digits, which this scan does not read, so none of its packages are listed",
	warnLockfileSyncRefused: "this Pipfile.lock has no _meta, a _meta that reads as false, or a " +
		"null default or develop, which pipenv sync refuses and pipenv install rewrites from the " +
		"Pipfile before it installs, so its packages are listed from the file as read, without the " +
		"sources pipenv install may take from the Pipfile into a rewritten _meta",
	warnPipfileTooManyValues: "this Pipfile has more TOML keys, values and tables, more dots in " +
		"a key, or deeper nesting than this scan decodes, or would take more memory to decode than " +
		"this scan allows, so whether it sets install_search_all_sources is not known, and the " +
		"Pipfile.lock packages whose kind or host depends on it are listed without them",
	warnPipfileNumberUnreadable: "this Pipfile has a number past the range this scan's decoder " +
		"reads, which pipenv may accept, so whether it sets install_search_all_sources is not " +
		"known, and the Pipfile.lock packages whose kind or host depends on it are listed without " +
		"them",
	warnPipfileRedefinition: "this Pipfile defines a key or table twice, which pipenv refuses " +
		"in some orders and reads in others, so whether it sets install_search_all_sources is not " +
		"known, and the Pipfile.lock packages whose kind or host depends on it are listed without " +
		"them",
	warnPipfileMisread: "this Pipfile has TOML that this scan's decoder does not read as pipenv " +
		"does, which may accept it, so whether it sets install_search_all_sources is not known, and " +
		"the Pipfile.lock packages whose kind or host depends on it are listed without them",
	warnEntriesDropped: "entries in this lock file have a name or version outside the Python " +
		"package grammar, longer than this table reports, or containing a known credential " +
		"format, or are not structured as the format writes an entry, or are uv.lock packages " +
		"that may be the project's root when more than one may be, when uv does not count it as " +
		"a workspace member, or beside manifest requirements or dependency groups, and are not " +
		"listed",
	warnValuesDropped: "values in this lock file, a package's location, file hashes, artifact " +
		"kinds or group names, or a uv.lock package's relationship, dependency type or groups from a manifest " +
		"requirement that may name another package of that name, or none, or a poetry.lock " +
		"package's dependency type or groups, or a Pipfile.lock package's dependency type or " +
		"groups that the unread install_search_all_sources setting decides, are outside their " +
		"grammar or of a type the tool " +
		"keeps without reading, longer than this table reports, or contain a known credential format, a query, " +
		"a password or a user name other than git, or are a host the tool may not fetch the " +
		"package from, or a file name, path or url whose artifact kind this table does not " +
		"decide, or artifact kinds two records of one package give differently, so they are not " +
		"reported, and the packages are listed without them, and a " +
		"location's kind and host are still reported when they pass their checks",
	warnValuesUnchecked: "values in this lock file, a uv.lock marker nested more than 32 deep, a " +
		"dependency-metadata requirement with a URL, a manifest or metadata requirement whose url or host this table does not decide, " +
		"two dependency edges to one package with different marker text, a wheel file name with " +
		"a + in a tag, a tag ending in a dot, a variant label or a version other than the package's, a " +
		"conflict item, package metadata, dependency-metadata entry or override or exclusion target " +
		"written as an array, a git, url or " +
		"registry URL outside the URL " +
		"allowlist, a " +
		"requires-preview-features list, a resolver option or a Windows path prefix this " +
		"table does not port, or an upload time " +
		"in a form uv may read, or a poetry.lock version, python-versions or marker that only an " +
		"older packaging release or another Python version reads, a python-versions constraint " +
		"whose emptiness is not decided, or a marker nested more than 100 deep, with a number of " +
		"more than 640 digits, whose and and or multiply past 4096 clauses or terms or whose " +
		"conjunctive normal form may expand past 4096 terms or whose operands may cost Poetry's " +
		"pairwise merging past 4096^2 steps, a dependency whose markers, python " +
		"and platform may expand past 4096 clauses or terms as Poetry intersects them, with " +
		"comparisons Poetry may merge into one it reads back differently, with an in or not in comparison on a version-like name, or with a " +
		"comparison another marker in the file has with the string on the other side, or a " +
		"Pipfile.lock integer of more than 640 digits, a _meta hash other than an object whose " +
		"last sha256 is a string or absent, a markers or os_markers string this table " +
		"does not parse or decide or pip's requirements file reader may rewrite, or two true " +
		"markers and os_markers of which one is not a string, or a poetry.lock source URL outside " +
		"the URL allowlist or a source field Poetry's re-resolution may fail to hash, or a dependency or extra requirement " +
		"read from a git URL outside the URL allowlist, from the disk or in a form this table " +
		"does not follow, are in a form the tool reads and this table does not check, so the " +
		"tool may refuse the file, and its packages are listed, without the host of a URL " +
		"outside the URL allowlist",
	warnEntriesTruncated: "this lock file lists more packages or declared names than this scan " +
		"reads, so packages past the limit are not listed, or are listed without the " +
		"relationships, dependency types and groups that the unread declarations may change",
})
