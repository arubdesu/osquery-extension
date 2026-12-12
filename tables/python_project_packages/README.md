# `python_project_packages`

One row per package that a project on this host pins in a Python lock file at its root: uv's `uv.lock`, Poetry's `poetry.lock` or pipenv's `Pipfile.lock`. It is an inventory of the lock files the Python project managers write: which package, at which version, fetched from which host, with which file hashes. It does not resolve packages, contact an index or verify installed content, and its hashes are what the file states, not a verification of anything installed. Security uses it to hunt for vulnerable or compromised package versions when an advisory comes out, platform teams use the range of versions in use, and IT and operations use it to find packages fetched from somewhere other than the public index.

Core osquery's `python_packages` reads the metadata of what is installed in `site-packages` directories: the system's and those of pyenv, uv tools, pipx, Poetry's cache, pipenv, virtualenvwrapper and conda. This table reads what a project's lock file pins, which exists before an install and after the environment is gone. The name says project because `python_packages` already names installed packages. "Installed packages with core osquery's `python_packages`" describes how to read a project's own `.venv` with the core table.

## What a row establishes

A row records what a lock file states, not what an install resolved. Treat it as a candidate to confirm, and confirm it with `uv tree`, `poetry show --tree` or `pipenv graph` in that project.

- A lock file is written by `uv lock`, `poetry lock` or `pipenv lock` and the commands that run them, and can lag `pyproject.toml` or the Pipfile: a dependency added by hand, or one whose range changed, appears only after the next lock. A project can also install from a different lock file than the one at its root.
- `version` is the version the lock file pins and the project manager will install again. It does not say the package is installed on this host, and a package a lock file lists can be one only a dev group or an extra needs, which `dependency_type` and `dependency_groups` say where the file records them. uv and Poetry lock files are universal: they pin a package for every platform and Python version the project supports, so they can list a package only another platform installs.
- Only the project root is read. A monorepo whose projects each have their own lock file contributes only the one at the root, and the lock file of a uv workspace root already lists the packages of every member.
- The project's own package, and each workspace member, is its own code and is not listed. A package with no version in the lock file, a source tree whose version is dynamic, is skipped without a count: it adds nothing to `entries_dropped` and leaves `scan_complete` alone, and this table does not cover it.
- A row is one artifact a lock file pins: a name, a version, a source and its hashes. The same `name==version` from two indexes, from an index and git, or from one git repository at two commits is a separate row for each. A Poetry git source's commit is its `resolved_reference`, or its `reference` when it has none, as Poetry 1.0 writes the commit there. Two indexes on one host give two rows with the same `resolved_host` when no hash tells their files apart, and one row when both list the same hashes, as they serve the same files. The index's URL is never reported.

A query for an advisory can therefore give a false positive for a package that is pinned and not installed and a false negative for a project whose lock file is not at its root. `scan_complete` says the row's lock file was read in full, not that it describes what is installed.

### Package names

`package_name` is the name as the lock file writes it, never rewritten. uv writes every name normalized, as PEP 503 defines it: lowercase, with each run of `-`, `_` and `.` replaced by one `-`. Poetry writes the name as the package's metadata declares it, and pipenv writes it as it resolved it, usually normalized. Core `python_packages` reports the name a package's own metadata declares, such as `PyYAML` or `typing_extensions`, so compare names normalized on both sides. osquery's SQLite has no regular expressions, and this form matches every name that has no run of two separators, such as `a._b`:

```sql
lower(replace(replace(package_name, '_', '-'), '.', '-'))
```

### Comparing versions

`version` is the version the file writes, in any spelling PEP 440 accepts. osquery's `version_compare()` and `COLLATE version` ([osquery/sql/sqlite_version.cpp](https://github.com/osquery/osquery/blob/master/osquery/sql/sqlite_version.cpp)) do not order PEP 440 versions the way pip does when a version has a pre-release, post-release, development release, epoch or local label: pip sorts `1.0rc1` before `1.0`. They also differ for release numbers PEP 440 treats as equal: PEP 440 pads the shorter release with zeros, so `1.0` equals `1.0.0`, while osquery orders `1.0` before `1.0.0`. A range query can therefore miss an affected pin, and no spelling is safe for one. Compare versions with a PEP 440 implementation, such as the `packaging` library's `Version`, or check with the project manager in the project, and use osquery's comparison only to narrow the rows.

## Installed packages with core osquery's `python_packages`

Core `python_packages` reads a project's virtual environment when a query names it in `directory`. It searches the named directory's `site-packages` recursively (`genSiteDirectories` in `osquery/tables/system/python_packages.cpp`), so naming the environment itself lists its packages without naming the Python version, and the row's `directory` is the named path. A join from this table's `project_path` lists what is installed in each project's `.venv`, the environment `uv`, `python -m venv` and Poetry's in-project mode create:

```sql
SELECT p.user, p.project_path, i.name, i.version, i.path
FROM (SELECT DISTINCT user, project_path FROM python_project_packages WHERE project_path != '') AS p
JOIN python_packages AS i ON i.directory = p.project_path || '/.venv';
```

That was tested with osquery 5.24.1 on macOS, against an environment `python3 -m venv` created, which lists its own pip and setuptools. `directory = project_path` alone does not reach `.venv`, because the core search skips a name that starts with `.` at the first level and walks every other subdirectory, `node_modules` included. The Windows layout, `.venv\Lib\site-packages`, has not been tested, and an environment kept elsewhere, such as Poetry's default under its cache directory, is covered by the core table's own search without a `directory` constraint.

## Sources

The table reads the projects that clients record, then the lock files at each project root. It never walks a directory tree.

| Client | Where it records projects |
| --- | --- |
| VS Code, Code - Insiders, Cursor, Windsurf, VSCodium | the `folder` of each `workspaceStorage/*/workspace.json` under the editor's application-support directory, for the 500 most recently used records, or for a multi-root workspace the `folders` of the `.code-workspace` file the record names |
| IntelliJ IDEA and every other JetBrains IDE, PyCharm included | the keys of `RecentProjectsManager` in `JetBrains/<product><version>/options/recentProjects.xml` under the application-support directory |
| Claude Code | the keys of `projects` in `~/.claude.json` |
| Codex | the `[projects."<path>"]` tables in `~/.codex/config.toml` |

The lists are read in that order, and the order decides which projects are dropped when the project cap is reached. The application-support directory is `~/Library/Application Support` on macOS, the account's roaming application data on Windows, and `~/.config` on Linux, plus the snap and flatpak locations for the forks that ship in those formats. The lists, their caps, the editor's workspace records and the JetBrains format are read by the same code as the [go_modules](../go_modules/README.md) table, which documents them in full: the same list that is unreadable or truncated there is a warning row here, with the same sentence.

In each recorded project the table reads these lock files at the project root, in this order. A project without any of them is silent: most recorded projects are not Python projects, and a project list keeps directories that have since been deleted.

| File | Written by | Versions |
| --- | --- | --- |
| `uv.lock` | uv | `version = 1`, which every uv release that writes the file writes, at any `revision`. uv marks a change it makes backwards compatible with a new `revision`, 0 when absent and 5 at uv 0.13.14, and a uv that knows an older revision reads a newer one (`REVISION` in `crates/uv-lock/src/lock/mod.rs`), so every revision is read. Another `version` is `python_lockfile_version_unsupported`, as uv refuses it |
| `poetry.lock` | Poetry | `[metadata] lock-version` `1.0`, which Poetry 1.0.10 writes, `1.1`, which Poetry 1.1 and 1.2 write, `2.0`, which Poetry 1.3 to 1.8 write, and `2.1`, which Poetry 2.0 and later write (`Locker._VERSION` in `src/poetry/packages/locker.py` at each release tag). A file with no `lock-version`, which Poetry before 1.0.10 wrote and Poetry 2.5.3 refuses, or with another version, is `python_lockfile_version_unsupported` |
| `Pipfile.lock` | pipenv | `_meta.pipfile-spec` `6`, which pipenv writes from v7.6.0 (`PIPFILE_SPEC_CURRENT` in plette's `lockfiles.py`, vendored at pipenv v2026.12.6). pipenv 6 and early 7 releases wrote 2 to 5. pipenv reads the file without checking the value, and this table reads only 6, as a number, so `6.0` is read too, as Python compares them equal: a file with another value, a string, or a `_meta` with none, is `python_lockfile_version_unsupported`. A file with no `_meta`, or one Python reads as false, such as `{}` or `[]` with any whitespace inside, `null`, `0` or `""`, is read as 6, as pipenv replaces it with one of spec 6 from the Pipfile, and its packages' `index` names no source this table can read |

`requirements.txt` is not read. It is not a lock file: it is a list of pip requirement specifiers, which can be ranges, unpinned names, `-r` includes of other files, URLs and options such as `--index-url` with a credential in it, and nothing in the file says whether a tool generated it with every version pinned or a person wrote it with ranges. A row from it would claim a pin the file may not make. The same is true of `pyproject.toml`'s dependency lists. PEP 751's `pylock.toml`, which `uv export` and pipenv can write, is not read either.

### How each format is read

- **uv** writes `uv.lock` as TOML, and it is decoded with a TOML parser and checked against the structure uv's own reader requires (`LockWire`, `PackageWire`, `SourceWire` and `DependencyWire` in uv's `crates/uv-lock/src/lock/mod.rs` at 0.13.14): a `version` and, when present, a `revision` that are each a number from 0 to 4,294,967,295, as uv reads them as unsigned 32-bit numbers, a string `requires-python`, each `[[package]]` with a string `name` that uv's name grammar accepts (`PackageName` in `crates/uv-normalize`: ASCII letters, digits, `-`, `_` and `.`, starting and ending with a letter or digit), as are each dependency's, requirement's and workspace member's name and each extra's and group's (`ExtraName` and `GroupName`), including the names in fields the table reads only for this check: a dependency's `extra` list, a requirement's `extras` and `groups`, each package's and the manifest's `default-groups` (the string `all` or a list of groups) and `group-requires-python` keys, `[package.metadata]` `requires-dist`, `provides-extras` and `requires-dev` (or its alias `dependency-groups`, not both), the `[options]` `prerelease-package` and `exclude-newer-package` keys, the manifest's `constraints`, `build-constraints`, `overrides` (a table refused only when it is neither a package override nor a requirement), `excludes` (a name or a package's table) and `dependency-metadata` names, extras and the name and extras that begin each PEP 508 `requires-dist` string, and `conflicts`, a list of sets of at least two different items, each a table of only a `package` and an optional `extra` or `group`. A file with a name outside the grammar is `python_lockfile_malformed` while a name uv accepts that is too long or reads as a credential is dropped and counted, a non-empty string `version` when present, as uv reads it as a PEP 440 version, with no number in its epoch, release, pre-release, post-release or development part of 18,446,744,073,709,551,615 or more, which uv's parser refuses, and always for a `registry` source, as uv refuses a registry package with no version, and a `source` table with one of `registry`, `git`, `url`, `path`, `directory`, `editable` or `virtual`, read in that order as uv's untagged reader reads it, a git source that is an `http`, `https`, `ssh` or `file` URL as uv's URL parser (rust-url) reads it, after removing each tab, line feed and carriage return and trimming control characters and spaces from both ends, the cleaned URL being the source the table matches and reports: `http` and `https` read a `\` as a `/` and the authority after any run of slashes, so `https:github.com/o/r` is `https://github.com/o/r`, and need a host, `file` reads a host only after `//`, with no user information or port, and reads a Windows drive letter there as a path, and `ssh` reads an authority only after `//`. A host of `http`, `https` or `file`, percent-decoded, has no control character, space, `#`, `%`, `/`, `:`, `<`, `>`, `?`, `@`, `[`, `\`, `]`, `^` or `|`, and is an IPv4 address the WHATWG parser accepts when its last label is a number, `08` included, such as `127.1` but not `256.1.1.1` or `foo.08` (`Host::parse_cow`, without the IDNA mapping of a host past ASCII, which is never reported). An `ssh` host has no space, `#`, `<`, `>`, `@`, `[`, `\`, `]`, `^` or `|` (`parse_opaque_cow`). A bracketed host is an IPv6 address with no zone, a port is at most 65535 and follows a host, userinfo follows a host in `http`, `https` and `ssh`, a `file` host has no `@` and no port, and the source has a `:` after its scheme. uv also refuses a URL other than `file` with no password whose path, after the parser removes its `.` and `..` segments (`%2e` in any case included), has a `:`, not followed by `//`, and a later `@`, so `https://h/a:b/../@c` is read, such as `https://user/name:secret@host/r`, as its credentials are ambiguous (`SafeUrl::reject_ambiguous_credentials`). The git source also has the 40-digit SHA-1 commit uv locked in its fragment, and a requested `rev`, when it is itself a full commit, equal to that commit (`GitSource::from_url` and `GitUrl::from_fields`), so a `git+https:` or `git@host:path` source is malformed. The file also needs each wheel with a `url`, `path` or `filename`, which uv names it by, each of them a string when present, a file name ending `.whl` with five to seven `-`-separated parts and a version equal to the package's, with or without the wheel's local label, as uv refuses a wheel with another version, each `sdist` and `wheels` hash one uv reads (`md5`, `sha256`, `sha384`, `sha512` or `blake2b` with a hexadecimal digest of that algorithm's length), and each dependency a table with a string `name`, a non-empty string `version` with the same number limit when present, and a `source` table read the same way when present. The requirements of `[manifest]` are uv's `Requirement`, which has its source's keys beside its name and ignores keys it does not know, so only their `name` is read. Each package's dependency must pick one package as uv's `PackageIdForDependency` reads it: by name alone when one package has that name, and with a source, and a version unless the source is a source tree, when several do or none does. The package it picks, with the version and source of the one package of that name where the dependency leaves them out, must be in the file, as uv's `Lock::new` refuses an unrecognized dependency. Names are compared as uv compares them, normalized as PEP 503 defines it, so a dependency on `my-dep` names the package `My_Dep`, a `[manifest]` member `my-pkg` is the package `My_Pkg`, and `My_Dep` and `my-dep` at one version and source are one package twice. Versions are compared as uv compares them, with spellings PEP 440 defines as equal, such as `1.0` and `1.0.0`, the same version, a local label's segment of digits a number when it fits 64 bits and text otherwise, and a path, a source tree's, a local registry's or a `url` source's `subdirectory`, is compared by its components as uv compares paths, so `vendor/./demo` is `vendor/demo` and `.` is the empty path, while `..` and a leading `./` are kept, while a `url` source with no `subdirectory` is another source than one with an empty one. Sources are otherwise compared as written, as uv writes both from the same package. Two packages with one name, version and source are malformed, as uv refuses a duplicate package. That check is skipped when a record or declaration limit is reached, as the package a declaration names can be past it. Anything else is `python_lockfile_malformed`. uv reads `[[distribution]]`, the name uv 0.2 wrote, as `[[package]]`, and `dependency-groups` as `dev-dependencies`, and refuses a file or package with both, and so does this table. The project's own package is the one whose source is `editable = "."` or `virtual = "."`, or the member whose source is `directory = "."`, as uv's `Lock::root` finds it, and each workspace member is named in `[manifest] members`. Neither is listed. The root's `dependencies`, and the `requirements` of `[manifest]` for a workspace root with no `[project]` table, make a package `direct_root` with `dependency_type` `prod`, an extra in `[package.optional-dependencies]` makes it `optional`, and a group in `[package.dev-dependencies]`, or in `[manifest.dependency-groups]`, makes it `dev` and adds the group's name to `dependency_groups`. A member's declarations make a package `direct_workspace` the same way, and every other package is `indirect`, with no `dependency_type`, because uv records groups and extras only where they are declared. uv names a dependency by its name alone when one package has that name, and adds its version and source when several do (`write_package_id` in `crates/uv-lock/src/lock/serialize.rs`), so a declaration of `sphinx` at `9.0.4` from one index makes only that version from that index direct. The declarations are gathered once for each name, version and source they give, so a name declared many times costs the same as one declared once. The groups of the root and of each package are read in sorted order, so when the declared-name limit is reached the same file keeps the same declarations. Only the root's and the members' declarations count toward that limit, as every other package's are read only to check that they resolve. A `registry` source with a URL is `remote` with the index's host, and one with a path, a local index, is `local`. A `git` source is `git` with the repository's host. uv writes the requested reference, a subdirectory, the path of an archive in the repository and Git LFS as a query, such as `?rev=main`, which is not counted when its only parameters are `tag`, `branch`, `rev`, `subdirectory`, `path` and `lfs` and their values pass the credential check, and the commit as the fragment. A `git` source at a `file://` URL, a repository on this disk, is `git` with no host, and the same query is not counted on it. A `url` source is `remote` with the URL's host, and its `subdirectory`, which is never reported, tells apart two packages built from different directories of one archive, in matching a dependency's source too, and `path`, `directory`, `editable` and `virtual` sources are `local`. `hashes` are the `sdist` hash and then each wheel's, in the order uv writes them. The wheel and sdist URLs, usually on `files.pythonhosted.org`, are not read for the host, because the package's source names the index it resolves from.
- **Poetry** writes `poetry.lock` as TOML, read as Poetry 2.5.3's `Locker` reads it (`src/poetry/packages/locker.py`): a `[metadata]` table with a string `lock-version`, and each `[[package]]` with a string `name`, `version` and `python-versions` and a boolean `optional`. A file with no `[metadata]` table, or a package without one of those, or with a `file` or `directory` source that has no `url`, which Poetry joins to the lock file's directory, is `python_lockfile_malformed`, as Poetry fails to read it. A package's file hashes are its own `files` list, which lock-version `2.0` and `2.1` write, each a table with `file` and `hash`. A lock-version `1.0` or `1.1` file keeps them under `[metadata.files]`, keyed by the package's name, and Poetry reads that list for a package with no `files`: all of it for a package from an index, and only the file whose name is the last part of the package's `url` for a `file` source, as Python's `Path(url).name` gives it, so `\` separates parts on Windows and is part of a name elsewhere, while a `git`, `directory` or `url` package has none. A package that needs `[metadata.files]` and has no entry there is `python_lockfile_malformed`, as Poetry fails on it, and so is a `file` package whose shared list has an element with no `file`, as Poetry reads each element's `file` to find the one it names. Each name's shared list is read and checked once, however many packages have that name. A file with a `hash` that is present and empty has a hash recorded that is not a digest, so it sets `hashes_recorded` and is counted in `values_dropped`, while a file with no `hash` records none. lock-version `1.0` and `1.1` record hashes per name, so a name pinned at two versions has both versions' file hashes on each row, as Poetry itself reads them. A package's `[package.source]` gives its location, and its `subdirectory`, which is never reported, tells apart two packages built from different directories of one repository or archive: `git` is `git` with the repository's host, `legacy`, a package index other than PyPI, is `remote` with the index's host, `url` is `remote` with the archive's host, and `file` and `directory` are `local`. A package with no `[package.source]` comes from PyPI or the source Poetry treats as primary, which the file does not name, so it is `remote` with no host. Poetry records no declarations of the project itself, so `relationship` is empty. Poetry 2.0 and later write each package's `groups`, such as `["main", "dev"]`, which `dependency_groups` reports, and `dependency_type` is `prod` when `main` is one of them and `dev` otherwise, as Poetry defines every group but `main` as one only development needs. Poetry 1.4 and earlier write a `category`, `main` or `dev`, which gives `prod` or `dev` and is reported in `dependency_groups`, and Poetry 1.5 to 1.8 write neither, so both columns are empty. A package with `optional = true` that would be `prod` is `optional`, because Poetry installs it only for an extra.
- **pipenv** writes `Pipfile.lock` as JSON, read as pipenv's `Lockfile.load` reads it (`pipenv/utils/lockfile.py` at v2026.12.6): a leading UTF-8 byte order mark is removed, as pipenv opens the file as `utf-8-sig`, a top level that is not a JSON object is `python_lockfile_malformed`, and objects and arrays nest at most 128 deep. Each top-level key other than `_meta` is a category: `default` for the Pipfile's `packages`, `develop` for its `dev-packages`, and any other name for a custom category. A category whose value is `null` lists nothing, as pipenv reads it as empty, and `default` or `develop` whose last value is another value that is not an object is `python_lockfile_malformed`, as pipenv reads both for every project. A custom category whose last value is not an object is counted once in `entries_dropped` and the rest of the file is read, as pipenv reads a custom category only when the Pipfile names it. Each member of a category is a package, keyed by its name. Its `version` is pipenv's `==` specifier, such as `"==2.32.3"`, and the version after `==` is reported. A package with no `version` that names another source, a `git`, `hg`, `svn` or `bzr` repository (pipenv's `VCS_LIST`), a `file` or a `path`, is skipped without a count. A package with no `version` and no such source, one from an index, is counted in `entries_dropped`, as pipenv writes a version for every index package. A `version` with another operator, or a package that is not an object or has a field of a type pipenv does not write, is counted in `entries_dropped`. A repeated key keeps its last value, as Python's JSON reader does, so a repeated category lists only its last value, and a category that is not an object and is followed by an object of the same name is read as that object. A package whose later value is past the record cap is not listed, as the value pipenv reads is not kept, and each category is a record, so many empty categories reach the cap too. A file with a byte that is not UTF-8, even in a value pipenv does not use, is `python_lockfile_malformed`, as pipenv decodes it as strict UTF-8. A number past the range of a 64-bit float, which Python reads as infinity, is read past where pipenv does not use it. `dependency_groups` is the category, and `dependency_type` is `prod` for `default`, `dev` for `develop`, and empty for a custom category. A package both categories list with the same version, location and hashes, in any order, is one row, with both categories and the broader type. Its `index` names one of `_meta.sources`, whose `url` gives a `remote` kind and the index's host, or `local` for a `file:` index on this disk, and a package with no `index` installs from the first source, unless the Pipfile, which this table does not read, sets `install_search_all_sources`, which lets pip take it from any source. Such a package therefore takes the only source's kind and host when `_meta.sources` has one, and when it has several, it is `remote` with its host withheld and counted in `values_dropped`, as the table cannot know which source applies. Each source is read once, however many packages name it. A `git` package is `git` with the repository's host, and a pinned `svn`, `hg` or `bzr` package, read from the first of them in pipenv's order when an entry has several, is `remote`, with the host the location reading gives, for `http`, `https`, `ssh`, `git` and scp-like addresses, and none for another scheme such as `svn://`, or `local` for a `file:` URL, each with its `ref` checked for a credential. A repository's URL, `ref` and `subdirectory` tell apart two packages, and none but the host is reported. A repository field or `subdirectory` that is not a string or `null` is counted in `entries_dropped`, and an empty one names no repository. A `file` with a URL scheme is read as a URL, `remote` with its host for `http` or `https` and `local` with no host for `file:`, with or without `//`, and a `file` or `path` with no scheme, a Windows drive letter such as `C:` included, is `local`. `hashes` are the package's `hashes` list. pipenv expands each source's `url` as it reads the file, so `_meta.sources` that is `null`, a non-empty object, or a list with an item that is not an object or has no `url`, or a `url` that is not a string or `null`, is `python_lockfile_malformed`, and a `url` of `null` gives no host. A source whose last `name` is `null` has no name. `_meta` is read as a stream after the packages, and only the sources a package names are kept. pipenv writes the source URL as the Pipfile has it, including an environment variable such as `${PYPI_TOKEN}` in its user information, which is withheld and counted in `values_dropped`. Pipfile.lock records no declarations of its own, so `relationship` is empty.

Each format's parser is tested against unmodified files from public repositories, in `testdata/real`, with counts and rows checked against each file.

### What the project lists do not cover

- A project that the user never opened in one of the clients above. A Python project worked on only from a terminal is not listed, unless a query names it with `project_path` (see [Narrowing by project](#narrowing-by-project)).
- A lock file that is not at the project root.
- A package for which the lock file records no version and that comes from somewhere other than an index: a uv source tree with a dynamic version, or a Pipfile.lock git, Mercurial, Subversion, Bazaar, file or path dependency. It is skipped without a count.
- A recorded project outside the account's home, on another host, or recorded as an unusable path. Each is counted in a `warning` row and not read.
- A recorded project stored somewhere other than this computer's disk: in a cloud storage provider's folder, on a network filesystem or, on Linux, a userspace filesystem such as sshfs or rclone. Such a project is counted in a `warning` row and not read, because reading it would download its content or fetch it over the network. A project stored the same way as the home is read.
- A lock file whose content a cloud provider stores. It is not read, and a `source_cloud_placeholder` row about that file reports it. The project's other lock files are still read, and their rows keep their own `scan_complete`.

## Columns

| Column | Content |
| --- | --- |
| `package_name` | the package's name as the lock file writes it, not normalized (see "Package names") |
| `version` | the version the lock file pins, as it writes it |
| `relationship` | `direct_root` means the project's root package, or a workspace root's own requirements in uv's `[manifest]`, declares the package, `direct_workspace` means only another workspace member declares it, and `indirect` means it is only there because another package needs it, where the root wins when both declare it. Only `uv.lock` records declarations, so it is empty for `poetry.lock` or `Pipfile.lock` |
| `dependency_type` | the package's dependency type, where the lock file records it. `prod` is a dependency the project needs to run. `dev` is in a dependency group, only for developing, building or testing. `optional` is in an extra, installed only when the extra is asked for. A package listed in more than one place takes the broadest type, ranked `prod`, `optional`, `dev`. uv records it only for the packages a root or member declares, so an indirect package has none. Poetry 2.0 and later give `prod` for a package in the `main` group and `dev` for one only in other groups, and Poetry 1.4 and earlier give it from `category`, `main` or `dev`. `optional = true` makes a `prod` Poetry package `optional`. Pipfile.lock gives `prod` for `default`, `dev` for `develop`, and none for a custom category. It is empty where the lock file does not say |
| `dependency_groups` | the dependency groups the file assigns the package to, as written, sorted and separated by commas, such as `docs,tests`. uv records the groups in `[package.dev-dependencies]` and `[manifest.dependency-groups]` that declare a package, so only a direct package has any. Poetry 2.0 and later write each package's `groups`, and Poetry 1.4 and earlier its `category`. Pipfile.lock's are the categories that list the package, such as `default` and `develop`. It is empty where the file assigns none |
| `source` | `lockfile` on every package row, and empty on a diagnostic row |
| `source_file` | the lock file the row came from: `uv.lock`, `poetry.lock` or `Pipfile.lock`. It is empty on a diagnostic row, whose `warning` names the file in its prefix |
| `lockfile_version` | the format version the file declares: `1` for uv, `1.0`, `1.1`, `2.0` or `2.1` for Poetry, and `6` for Pipfile.lock |
| `resolved_kind` | `remote` for a package from an index or an `http` or `https` URL, `git`, or `local` for a path on this disk, a local index included. It is empty when the lock file does not say |
| `resolved_host` | the host the lock file fetches the package from, with a port when it has one: the index's host, the URL's or the git repository's. It is empty when the lock file records no location, as Poetry does for a package from PyPI and pipenv for one with no `index`, and for a `local` kind |
| `hashes_recorded` | `1` when the lock file has a hash for any of the package's files, whether or not it could be used, and `0` when it has none. It is never NULL |
| `hash_count` | the number of hashes in `hashes` |
| `hashes` | the hashes of the package's files, each `<algorithm>:<hex digest>` with the algorithm `md5`, `sha1`, `sha224`, `sha256`, `sha384`, `sha512` or `blake2b` and a digest of the length it produces, in the order the file writes them, without repeats, separated by commas. Two records of one package with the same hashes in another order are one row, in the first record's order. The wheel and sdist URLs, and the file names, the hashes belong to are never reported. uv refuses a file with a hash it does not read, so every uv hash is reported, while Poetry and pipenv do not check theirs, so one in another form is counted in `values_dropped`. It is empty when none is recorded or none is in that form |
| `project_path` | the absolute path of the project directory, or empty on a warning row about the user rather than one project |
| `user` | the account name, as osquery's `users` table reports it: the account whose recorded projects led to the row, and the column a `user` constraint narrows the scan by |
| `uid` | matches the `uid` of core osquery's per-user tables, for `JOIN users USING (uid)` (see "Joining with `users`"). On Windows it is only the last part of the SID, which two accounts can share |
| `user_id` | the whole SID on Windows, where `uid` is only its last part, and the uid on macOS and Linux, or empty when it is in neither form |
| `scan_complete` | `1` (yes) when the lock file the row comes from was read in full with nothing left out and the scan of its project was not stopped partway, and `0` (no) otherwise and on every diagnostic row. It is never NULL |
| `warning` | empty on a package row. On a diagnostic row, it is a fixed sentence for the kind of problem, followed in brackets by whichever details apply (`count=`, `limit=`, `line=`, `reason=` or `source=`), and prefixed with the file's name and a colon when the problem is in one lock file, so `warning LIKE 'Pipfile.lock:%'` selects them |

### Column order

The columns run in the order `js_packages` uses: the package a hunt filters on, its version, how the lock file records the project's dependence on it, the kind of record and the file it comes from, where it is fetched from, what the lock file records to verify it, the project and user it was found for, and whether the project's listing is complete. `SELECT *` and fleet consoles show columns in declared order, so the values a query filters on come first and the long ones, `hashes` and `warning`, come last.

`hashes_recorded` and `hash_count` tell an absent record from an unusable one. `0` means the lock file records no hash, as for a package from git or a local path. `1` with a `hash_count` of `0` means the hashes it records are not in a form this table reports, which a `values_dropped` row also counts.

### What `scan_complete` means

`scan_complete`, like every yes-or-no column in this table and in core osquery, is an INTEGER: `1` means yes and `0` means no. On a package row, `scan_complete = 1` means the table read the row's own lock file, the one `source_file` names, to the end and left nothing in it out, and the scan of the project was not stopped partway. It describes that file, not the project's other lock files, each of which has its own rows and its own `scan_complete`. Every diagnostic row reads `0`.

`scan_complete = 0` on a package row means the listing from its file is short: an entry or a value in it was dropped, the file was past a per-file cap (see "How a value is checked"), or the query's row cap, byte cap or time budget, or its cancellation, stopped partway through that project. A finding about a lock file is reported in a warning row that names the project and the file, and marks only that file's rows. A cap, the time budget or a cancelled query is reported in a warning row for the user, and marks every package row of the project it stopped in.

A file that does not parse, or whose structure the tool that writes it refuses, is `python_lockfile_malformed`, one that declares a format version this table does not read is `python_lockfile_version_unsupported`, and a TOML file with more values than this table decodes is `python_lockfile_too_many_values`: none lists a package, so the project has only that warning row for the file, and the package rows from its other lock files keep their own `scan_complete`. The same is true for a lock file that could not be read, is over the size cap, is a symbolic link this scan did not follow, has its content stored with a cloud storage provider, or was refused by a safety check (a hard link, another account's ownership, or on Linux a FUSE filesystem). A project with no lock file has no rows at all.

So a project's inventory of the packages this table lists is complete when every one of its package rows reads `scan_complete = 1` and it has no warning row about one of its lock files. This query lists the projects with such a warning row:

```sql
SELECT DISTINCT user, project_path, warning FROM python_project_packages
WHERE project_path != '' AND warning != '' AND package_name = '';
```

`scan_complete` does not describe the user's other projects. A problem finding a user's projects is reported as a warning row for that user, with `project_path` empty. So a user's inventory is complete when that user has no warning rows other than the descriptive ones (`project_outside_home`, `project_remote_origin`, `project_path_malformed`, `project_in_cloud_storage`, `project_on_network_filesystem`, `project_on_userspace_filesystem` and `workspace_records_older`), which describe what the table reads rather than something it failed to read. Every descriptive sentence starts with "recorded project", and no other sentence does:

```sql
SELECT DISTINCT user FROM python_project_packages
WHERE warning != '' AND warning NOT LIKE 'recorded project%';
```

### How a value is checked

Every value passes these checks before it reaches a column, and nothing that fails is reported altered: no value is normalized, lowercased, trimmed, truncated or redacted to make it pass. An entry that fails is left out and counted in `entries_dropped`. A value that fails on an entry that is still listed is left out and counted in `values_dropped`, once for each of the entry's location, hash list and group list, whichever of the records merged into the entry it came from. A merged entry has `hashes_recorded` when any of its records has a hash.

| Checked | Rule | Failing is |
| --- | --- | --- |
| the file | at most 8 MiB, valid TOML for `uv.lock` and `poetry.lock`, with arrays and inline tables nested at most 32 deep, at most 8 dots in one key or table header, at most 150,000 keys, dots, array separators, inline tables and table headers, and at most 256 MiB of estimated decoder allocation, each checked before the file is decoded and after a leading UTF-8 or UTF-16 byte order mark, which the decoder skips, valid JSON for `Pipfile.lock` with objects and arrays nested at most 128 deep, and the structure the tool's own reader requires (see "How each format is read") | the file: `python_lockfile_malformed`, `python_lockfile_too_many_values` or `source_too_large`, and nothing is listed from it |
| the format version | uv `version = 1`, Poetry `lock-version` `1.0`, `1.1`, `2.0` and `2.1`, Pipfile.lock `pipfile-spec` `6` | the file: `python_lockfile_version_unsupported`, and nothing is listed from it |
| `package_name` | a name as PEP 508 defines it: letters, digits, `.`, `_` and `-`, beginning and ending with a letter or digit, at most 214 bytes | an entry |
| `version` | a version in a spelling PEP 440 accepts, as the `packaging` library's `VERSION_PATTERN` reads it: an optional `v` and epoch, a release of dot-separated numbers, and optional pre-release, post-release, development release and local labels, with no surrounding white space, at most 128 bytes. In Pipfile.lock the version after `==` | an entry |
| `dependency_groups` | each name in the PEP 508 name grammar, at most 128 bytes, at most 64 distinct names for one package, counted after its records merge, with a repeated name counted once. Past 64 the first 64 in sorted order are reported | a value |
| the location | at most 2,048 bytes, read for its scheme and host: `http`, `https`, `git`, `ssh`, `git+` forms and scp-like `user@host:path` and `user@host:/path` are remote or git, except a `file:` or `git+file:` value such as `file:user@host:pkg.whl`, which is a URL, and `file:` and a path with no scheme are local, and `git+file:` is git, with no host for either. Another scheme, such as `svn://`, reports no host, and its user information and query are counted. The host is a DNS name in lowercase or an IPv4 address, each dot-separated label 1 to 63 characters with a letter or digit at both ends, with an optional port from 1 to 65535. A host in another case, an IPv6 literal, a name past ASCII or with a label starting `xn--`, which each tool maps or checks with its own IDNA implementation, and an IPv4 address in any form other than four decimal numbers without leading zeros, such as `127.1` or `0x7f.0.0.1`, which URL parsers rewrite, is dropped and counted, as it may not be the host the tool uses, and the kind is still reported | a value |
| the location, for a credential | a query string other than the `tag`, `branch`, `rev`, `subdirectory`, `path` and `lfs` parameters uv writes on a git source, a password, a user name other than `git`, a known credential format anywhere in the value, or a redactable string in the user information or query | only the kind and the host are reported, and the package is listed: each is counted in `values_dropped`, and the host is reported when it is valid |
| `hashes` | each `<algorithm>:<hex digest>`, an algorithm above and a digest of its length in either case, at most 1,024 for one package. In `uv.lock`, a hash uv does not read makes the file `python_lockfile_malformed` instead, as uv refuses it | a value |
| any of the above, and `lockfile_version` | contains a known credential format, such as `ghp_` followed by thirty-six characters or an AWS access key id | the same as for the value |
| packages in one file | at most 10,000 | `entries_truncated` |
| records in one file | at most 40,000 package records read, and 40,000 declared dependency names kept, counting records that are later dropped or merged | `entries_truncated` with `limit=40000`, and the rest of the file is not read, or its packages are listed with relationships that can be incomplete |

The table reports the host and kind of a location only. Userinfo, path, query and fragment are never reported, so a package pinned at a private index shows that index's host without an authentication token, a password or a path. A removed fragment and the `git@` user are not counted: a fragment names a commit or a digest, and the user is not a secret. A `local` location reports a kind and no host, because its path is one the user chose.

### Warning codes

Every warning row contains one sentence from a fixed list in `warnings.go`, followed by details in brackets, such as `[count=4]` or `[reason=denied]`. The code names below are the identifiers this documentation and the source use, but the column reports the sentence, so a query selects a kind of warning with `LIKE` on the sentence's opening words, or on the file-name prefix. Every warning row reads `scan_complete = 0`.

**About a project's lock file.** `project_path` names the project, and the sentence starts with the file's name and a colon and a space, such as `uv.lock:`. That file's package rows read `scan_complete = 0`, and the rows of the project's other lock files are unchanged.

| Code | Sentence | Details |
| --- | --- | --- |
| `source_unreadable` | this lock file could not be read, so what it records is missing from this project's rows | `reason=`, the failure class |
| `source_too_large` | this lock file is larger than the limit this scan reads, so what it records is missing from this project's rows | `limit=`, in bytes |
| `source_link_refused` | this lock file is a symbolic link this scan did not follow, so what it records is missing from this project's rows | none |
| `project_read_refused` | a lock file in a recorded project was refused by a safety check rather than being absent, so it exists and was deliberately not read | `reason=hard_link` or `reason=owner_mismatch` |
| `source_userspace_filesystem` | a lock file in a recorded project is on a filesystem implemented in userspace, where a read may fetch its contents on demand, and was not read | `count=1` |
| `python_lockfile_malformed` | this lock file could not be parsed as the format its name says, or has a structure the tool that writes it refuses, so none of its packages are listed | `line=`, the line of the first syntax error, when it is known |
| `python_lockfile_version_unsupported` | this lock file declares a format version this table does not read, or none, so none of its packages are listed | none |
| `python_lockfile_too_many_values` | this lock file has more TOML keys, values and tables than this scan decodes, so none of its packages are listed | `limit=150000` for the value count, or `limit=268435456` for the estimated decoder allocation |
| `entries_dropped` | entries in this lock file have a name or version outside the Python package grammar, longer than this table reports, or containing a known credential format, or are not structured as the format writes an entry, and are not listed | `count=` |
| `values_dropped` | values in this lock file, a package's location, file hashes or group names, are outside their grammar, longer than this table reports, or contain a known credential format, a query, a password or a user name other than git, so they are not reported, and the packages are listed without them, and a location's kind and host are still reported when they pass their checks | `count=` |
| `source_cloud_placeholder` | the content of this lock file is stored by a cloud storage provider and was not read, so its packages are missing from this project's rows | none |
| `entries_truncated` | this lock file lists more packages or declared names than this scan reads, so packages past the limit are not listed, or are listed with relationships that can be incomplete | `limit=10000` for the package cap, or `limit=40000` when the record cap stopped the read |

**About finding the user's projects.** `project_path` is empty. Package rows are unchanged, except that the project a `_during_home` code stopped partway through reads `scan_complete = 0`.

| Code | Sentence | Details |
| --- | --- | --- |
| `project_list_unreadable` | the list of projects this client records could not be read, so those projects are not listed | `source=`, the client's list (`claude_json`, `codex_toml` or `jetbrains_recent`). It comes with `reason=`, the failure class, when the file could not be read, `count=` for unreadable or unfamiliar JetBrains lists, and nothing more when `~/.claude.json` or `~/.codex/config.toml` could not be parsed |
| `project_list_truncated` | the list of projects this client records was longer than this scan will follow, so projects past the limit were not inspected | `count=` and `limit=`, plus `source=jetbrains_recent` when the JetBrains product directories were capped, and no source when the 1,000-project cap across every client was reached |
| `project_directory_unreadable` | project directories this account recorded could not be opened, so their lock files were not read | `count=`, `reason=`: one row per reason, such as `denied` for a directory macOS protects when `osqueryd` lacks Full Disk Access |
| `workspace_list_unreadable` | an editor's workspace list could not be read, so the projects it records are not listed | `reason=`, `source=`: `vscode_workspace`, `cursor_workspace` or `windsurf_workspace` |
| `workspace_list_truncated` | an editor's workspace list held more entries than this scan reads, so projects past the limit are not inspected | `count=`, `limit=`, `source=`: `limit=5000` for a `workspaceStorage` directory, `limit=100` for one `.code-workspace` file's folders, `limit=1000` for every workspace file's folders together |
| `workspace_record_unreadable` | workspace records exist and could not be read, so the projects they name are not listed | `count=` |
| `workspace_record_malformed` | workspace records could not be parsed, so the projects they name are not listed | `count=` |
| `appdata_undetermined` | the roaming application data location could not be determined for this account, so projects its editors record may not be listed; the conventional location was inspected instead | none |
| `appdata_redirected_outside_profile` | roaming application data for this account is redirected outside the profile, which is not inspected, so projects its editors record are not listed | none |
| `budget_exhausted_during_home` | the query budget was exhausted part way through this account, so some of its projects may not be listed | none |
| `cancelled_during_home` | the query was cancelled part way through this account, so some of its projects may not be listed | none |
| `row_limit_reached_during_home` | the query reached the number of package rows this table returns part way through this account, so some of its packages are not listed | `limit=` |
| `output_size_reached_during_home` | the query reached the number of bytes this table returns part way through this account, so some of its packages are not listed | `limit=`, in bytes |

**About a `project_path` the query names.** Only a query with a `project_path` equality constraint gets these, one for each named path no row matches as reported. `project_path` has the named path exactly as the query wrote it. A user's inventory is not described by them, so the incomplete-inventory query above is for a query with no `project_path` constraint.

| Code | Sentence | Details |
| --- | --- | --- |
| `project_path_not_published_form` | the project_path this query names is not written as project_path publishes it, an absolute path with no trailing separator and no . or .. component, so no row can match it and nothing was read for it | none. `user` is empty, or each user a `user` constraint names |
| `project_path_without_rows` | no package row matches the project_path this query names, which is inside this account's home: the directory has no uv.lock, poetry.lock or Pipfile.lock, or its lock files list no packages or were not read; if a client records the directory as a project, the same query without the project_path constraint shows any warning about it | none |
| `project_path_outside_scanned_homes` | the project_path this query names is not inside the home of any account this query scanned, so nothing was read for it | none. `user` is empty, or each user a `user` constraint names |

**About a user that was not scanned.** `project_path` is empty, and the user has no package rows. The exception is `roster_account_unnamed`, which a constrained query receives under each user it asked about, whether or not that user was scanned, because the account the roster could not name may be any of them.

| Code | Sentence | Details |
| --- | --- | --- |
| `roster_unreachable` | osquery could not be reached to list user accounts, so no account's projects were inspected | none |
| `roster_query_failed` | the osquery users table could not be read, so no account could be confirmed or ruled out | none |
| `roster_account_unnamed` | the roster returned an account with no username, so it could not be attributed or inspected and this account may be it | none |
| `account_not_inspected` | this account was not inspected; the reason gives the roster's explanation | `reason=`, the roster's reason |
| `accounts_home_unusable` | accounts with no usable home directory were not inspected; query a specific user to see which | `count=` |
| `account_not_in_roster` | no account of this name is in the roster osquery returned, so nothing was scanned for it: the name may be misspelled, the account may have been removed, or it may be one the roster does not enumerate | none |
| `home_unreadable` | this account's home directory could not be opened, so none of its projects are listed | `reason=`, the failure class |
| `budget_exhausted_before_home` | the query budget was exhausted before this account was scanned, so none of its projects are listed | none |
| `cancelled_before_home` | the query was cancelled before this account was scanned, so none of its projects are listed | none. When the query was cancelled before the roster was read, `user` is empty, or each user a `user` constraint names |
| `row_limit_reached_before_home` | the query reached the number of package rows this table returns before this account was scanned, so none of its packages are listed | `limit=` |
| `output_size_reached_before_home` | the query reached the number of bytes this table returns before this account was scanned, so none of its packages are listed | `limit=`, in bytes |

**Descriptive: what the table reads.** `project_path` is empty. These describe what the table covers, not a failure, so a user whose only warnings are these has a complete inventory.

| Code | Sentence | Details |
| --- | --- | --- |
| `project_outside_home` | recorded projects lie outside this account's home and were not inspected | `count=` |
| `project_remote_origin` | recorded projects are on another host rather than this filesystem and were not inspected | `count=` |
| `project_path_malformed` | recorded project locations were not usable absolute paths and were not inspected | `count=` |
| `project_in_cloud_storage` | recorded projects are stored with a cloud storage provider rather than on this machine's disk and were not read, so nothing was downloaded | `count=` |
| `project_on_network_filesystem` | recorded projects are on a network filesystem, unlike this account's home, and were not read, so nothing was read over the network | `count=` |
| `project_on_userspace_filesystem` | recorded projects are on a filesystem implemented in userspace, unlike this account's home, where a read may fetch their contents on demand, and were not read | `count=` |
| `workspace_records_older` | recorded project records older than the most recently used ones this scan reads were not inspected | `count=` (the records not read, summed across the directories one editor has), `limit=500` and `source=` |

## What reaches a column

Every column has a value from a closed set, an integer, a value checked against the package name, version, group, host or hash grammar above, the account's name and identifiers as osquery's `users` table reports them, or the project path. Each grammar is checked when the file is parsed and again when the row is reported.

- **The project path** is the one value with no grammar, because a user names their directories. It is redacted for issuer token formats and for assignments whose option name announces a credential, and it is emptied unless it is absolute, clean and inside the home it was found in. A recorded project whose absolute path is longer than 1,024 bytes is counted in `project_path_malformed` and not read. A directory that a user names after an opaque secret still reaches the column. The redaction and the emptying mean `project_path` is not a unique key. The one exception is the three warning rows about a path a `project_path` constraint names, which contain that path as the query wrote it: it is the query writer's own text, not a byte any scanned account chose.
- **The grammars are not a guarantee against free text.** A package name, a group name or a local version label can still be an opaque string a user chose, and only the distinctive credential formats are dropped.
- **The location** is reported as a kind and a host only. A lock file can contain a URL with a token in its query, a password in its user information, or a token in its path. None of them is reported, the host still is when it is valid, and each is counted in `values_dropped`.
- **The warning column** contains a fixed sentence the table defines for each kind of problem, integers, values from closed sets, and the file-name prefix, which is `uv.lock`, `poetry.lock` or `Pipfile.lock`. No parser or filesystem error text reaches it, because that text can quote the file or the path.

## Containment and reads

Each lock file is read the way every file in this family of tables is: from the account's home down, one component at a time with symbolic links refused, with hard links and another account's files refused, with its size bounded, and without opening a file a cloud provider stores. [Containment and reads in the go_modules README](../go_modules/README.md#containment-and-reads) describes each rule, and they apply here unchanged:

- A recorded project outside the home is not read, and containment folds case on macOS and Windows.
- A lock file that is a symbolic link is followed one hop on macOS and Linux when its target is a regular file in the same home. A link that is not followed, such as one to another account's file, a link to a link, or any link on Windows, is a `source_link_refused` row, because a project that keeps its lock file behind a link would otherwise read as one with no packages.
- A lock file another account owns is refused and reported as `project_read_refused` with `reason=owner_mismatch`. A file owned by the home's account, or by root on POSIX or SYSTEM, Administrators or TrustedInstaller on Windows, is read.
- A project in a cloud storage provider's folder, or on a network or userspace filesystem the home is not on, is counted and not read, and a lock file whose content a provider stores is not read and is reported in a `source_cloud_placeholder` row, so a read never makes a cloud storage provider download a file.

## Size caps

| What | Cap | When it is reached |
| --- | --- | --- |
| each lock file | 8 MiB | the file is not read, and a `source_too_large` row reports it |
| keys, dots, array separators, inline tables and table headers in a TOML lock file, counted before it is decoded | 150,000. apache/airflow's `uv.lock`, 3.3 MB with 1,006 packages, has about 122,800 | the file is not decoded, and a `python_lockfile_too_many_values` row reports it. The TOML decoder builds the whole document, at up to about 960 bytes of allocation for each. The estimate in the next row bounds the rest |
| arrays and inline tables nested in a TOML lock file | 32 deep | the file is `python_lockfile_malformed`, and nothing is listed from it |
| what decoding a TOML lock file allocates, estimated before it is decoded as an upper bound on what BurntSushi/toml v1.6.0 allocates | 256 MiB. apache/airflow's `uv.lock`, 3.3 MB and the largest of 42 real lock files measured, is estimated at about 121 MiB and allocates about 52 MiB, and langflow-ai/langflow's, 2.6 MB, at about 90 MiB | the file is not decoded, and a `python_lockfile_too_many_values` row reports it. The decoder builds the full path of every table header, key, inline table and value array as a new string, sized at 25 bytes a part, up to 32 with the allocator's size classes, and grown as it is written, up to about six times the path's bytes, and builds it again for each table a dotted key or header implies: up to 4k-3 times for a header or key of k parts, four times for an inline table or array right after its key, and once for each one in an array. The estimate charges each of those builds by the path's parts and bytes, with quoted parts at 24 times their bytes, as a TOML 1.1 `\e` escape is written back three times as long, the path's slices, which a key or header copies again for each table its dots imply, a fixed size for each key, header, inline table, array and element, 16 KiB for the decoder itself, five times the file's size for its copies, 32 bytes for each line, which an error's position splits the file into, and eight times the bytes of each basic string with a backslash and of each multi-line basic string. Each value is charged by its kind and length, the same whether the file is valid or not, as the decoder allocates before it finds an error: a date or time, digits followed by a `-` or `:`, which the lexer reads on through spaces and is tried against up to seven layouts with an error for each miss, 1,024 bytes and 48 a byte, a float, which is split and rewritten, 192 bytes and 80 a byte, a bare word, which is `true`, `false`, `inf`, `nan` or an error that collects it four bytes a character, 192 bytes and 48 a byte, an integer 128 bytes and 16 a byte, and a string 128 bytes. A long table name or key above many keys, empty inline tables or empty arrays costs its length once for each, which the value count does not bound: a 256 KB table name above 2,000 empty inline tables would allocate about 1.1 GB. A random test checks that the estimate is at or above what decoding allocates |
| dots in one key or table header of a TOML lock file | 8. uv and Poetry write at most 2. The decoder's allocation for a key grows with the square of its parts | the file is `python_lockfile_malformed`, and nothing is listed from it |
| packages from one file | 10,000 | the rest of the file is not listed, an `entries_truncated` row reports it, and that file's rows are incomplete |
| records read from one file: package records, and separately the dependency names the root and workspace members declare | 40,000 of each | the rest is not read, an `entries_truncated` row with `limit=40000` reports it, and that file's rows are incomplete |
| hashes of one package | 1,024 | the rest are not reported and the hash list is counted in `values_dropped` |
| a package name, a version, a group name, a location, a host | 214, 128, 128, 2,048 and 253 bytes | the entry, or the value, is dropped and counted |
| package rows in one query, one per package per lock file per project | 100,000 | the user being read stops: the project it stops in keeps the rows that fit, marked incomplete, a `row_limit_reached_during_home` row reports it, and each user after it gets a `row_limit_reached_before_home` row |
| bytes of package rows in one query, each row measured as it is reported | 64 MiB | as for the row cap, reported as `output_size_reached_during_home` and `output_size_reached_before_home`. A package with a wheel for every platform reports about a hundred hashes, about 7 KB |
| `~/.claude.json` | 4 MiB | the list is not read, and a `project_list_unreadable` row reports it |
| `~/.codex/config.toml`, each `workspace.json`, each `recentProjects.xml`, each `.code-workspace` | 1 MiB | the file is not read, which a `project_list_unreadable` row or a `workspace_record_unreadable` count reports |
| a recorded project's absolute path | 1,024 bytes | the project is counted in `project_path_malformed` and not read |
| recorded projects per account, counting each distinct directory once across every client | 1,000 | projects past the cap are not inspected, and a `project_list_truncated` row reports them |
| `workspaceStorage` records read per editor | 500, the most recently modified directories | older records are not read, and a descriptive `workspace_records_older` row reports them |

The caps bound the extension's work and are not set to fit a log pipeline. A project with hundreds of packages is hundreds of rows, and a query writer concerned about a transport limit can narrow with `project_path` or `user`, leave `hashes` out of the select list, and rely on osquery's default differential mode in a scheduled query. Diagnostic rows are kept whatever the row and byte caps, so that a stopped scan still says what it missed.

## Query budget

One time budget covers every account in a query, set by `MACADMINS_EXTENSION_WALK_TIMEOUT` and 60 seconds by default. An account the budget does not reach gets a row saying so rather than no rows. The budget is cooperative: it is checked before each list read, directory probe and file read, and it does not interrupt an operation already under way.

## Accounts that share a home

Two accounts in osquery's `users` table can have the same home directory, such as `root` and `daemon` on macOS. The table scans a home once for each identity that has it and reports that scan's rows under every account with the same identity and home. [Accounts that share a home in the go_modules README](../go_modules/README.md#accounts-that-share-a-home) gives the details, which are the same.

## Narrowing by user

`WHERE user = 'alice'` reaches the table as an equality constraint and only that account is read. A query that mixes `=` with another operator on `user` reads every account and lets SQLite filter. A requested account that the roster does not contain gets an `account_not_in_roster` row. `user = ''` selects the rows that belong to no account, such as `accounts_home_unusable`, so it reads every account.

## Narrowing by project

`WHERE project_path = '/Users/alice/code/service'` reaches the table as an equality constraint, and only the named directory is read. No client's list is read, so a project opened only from a terminal, which no list records, is listed when it is named. A named path goes through the checks a recorded project does: containment in the home, the 1,024-byte path cap, the storage checks, and the caps on rows and bytes.

- Only the reported form matches: absolute, clean, with no trailing separator, using the roster's spelling of the home in its exact case, on Windows without a `\\?\` or `\\.\` prefix, and unchanged by redaction.
- Rows about the user have an empty `project_path`, so a `project_path` constraint drops them. `project_path = ''` selects exactly those rows, so it reads every list.
- A named path in the reported form that no row matches gets a warning row that contains the path exactly as the query wrote it: `project_path_without_rows` under each account whose home contains the path, and `project_path_outside_scanned_homes` for any other path. A path not written in the reported form gets `project_path_not_published_form`.
- Equality only, and all of it or none, as for `user`.

## Joining with `users`

Put this table first and join with `LEFT JOIN`, so the table is scanned once and the diagnostic rows with no `uid` are kept:

```sql
SELECT u.username, u.description, t.*
FROM python_project_packages t LEFT JOIN users u USING (uid);
```

On Windows, `uid` is the last component of the SID, which two accounts can share, so join on the whole SID, which `user_id` has and osquery's `users` table reports as `uuid`:

```sql
SELECT u.username, u.description, t.*
FROM python_project_packages t LEFT JOIN users u ON u.uuid = t.user_id;
```

## Example queries

Every project that pins a version of a package an advisory names, compared with the name normalized, with the file's completeness so a reader knows what to trust:

```sql
SELECT user, project_path, source_file, package_name, version, relationship, scan_complete
FROM python_project_packages
WHERE lower(replace(replace(package_name, '_', '-'), '.', '-')) = 'pyyaml' AND version = '5.3.1';
```

The `version` comparison matches that spelling only. PEP 440 treats other spellings as the same version, such as `5.3.1.0` or `v5.3.1`, which this query misses. To catch them, select the package's rows by name alone and compare `version` with a PEP 440 implementation.

The range of versions of one package that lock files pin, without the long `hashes` column:

```sql
SELECT version, COUNT(DISTINCT project_path) AS projects
FROM python_project_packages
WHERE package_name = 'requests'
GROUP BY version ORDER BY projects DESC;
```

Packages whose recorded source is a host other than the public index, which is where a private index, a URL or a git dependency shows up. `resolved_host` is the host the lock file names as the package's source: the index for a uv `registry` source, a Poetry `legacy` source or a pipenv `index`, and the URL's or repository's host otherwise. uv's wheel and sdist URLs are not read, so a package whose index is `pypi.org` and whose files are served from another host is not listed, and a Poetry or pipenv package with no recorded source has no host and is not listed either:

```sql
SELECT DISTINCT resolved_kind, resolved_host, package_name, version FROM python_project_packages
WHERE resolved_host != '' AND resolved_host NOT IN ('pypi.org', 'files.pythonhosted.org');
```

Packages pinned from a remote source with no hash, which the project manager cannot verify on the next install:

```sql
SELECT user, project_path, source_file, package_name, version, resolved_kind FROM python_project_packages
WHERE package_name != '' AND hashes_recorded = 0 AND resolved_kind != 'local';
```

Dependencies a project declares itself, as opposed to the ones it inherits:

```sql
SELECT project_path, package_name, version, dependency_type, dependency_groups FROM python_project_packages
WHERE relationship IN ('direct_root', 'direct_workspace');
```

One project, including one no client recorded:

```sql
SELECT package_name, version, source_file, scan_complete, warning FROM python_project_packages
WHERE project_path = '/Users/alice/code/service';
```
