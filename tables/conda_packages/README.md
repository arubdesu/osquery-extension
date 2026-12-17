# `conda_packages`

One row per package installed in a conda environment on this host, read from the package record conda, mamba, micromamba or pixi wrote into the environment's `conda-meta` directory when it linked the package. A conda environment contains executable code of any language: Python and R packages, and compilers, CUDA, OpenSSL and other native libraries, with link scripts that ran at install. Core osquery's `python_packages` reads only the Python packages' `.dist-info` and `.egg-info` metadata in some environments' `site-packages`, so the other packages of an environment are in no core table. This table never runs conda or any other tool.

The table is named `conda_packages` because every tool it reads writes the same conda package record, `conda-meta/<name>-<version>-<build>.json`, and lists packages in the same conda package format, whichever tool installed them. `linked_by` says which tool last linked a package where that can be established.

## What a row establishes

A row is what an environment's package record states, as conda reads it, which is what `conda list` reports. A package removed by hand, or files changed by a tool that does not write `conda-meta`, such as pip, leave the record as it was, so a row is a candidate for a package advisory, to confirm in the environment, rather than proof that the version is in use. `md5` and `sha256` are the digests the record states for the package file that was downloaded, not a verification of the files on disk.

## How the records are read

The schema is conda's `PrefixRecord`, which extends `PackageRecord` (`conda/models/records.py` at conda 26.11.0). conda reads an environment in `PrefixData.load` (`conda/core/prefix_data.py` at 26.11.0): every entry of `conda-meta` whose name ends in `.json` and does not start with `._`, passed as bytes to `json.loads`, which skips one leading UTF-8 byte order mark. This table reads the same entries, one member at a time, skips the same byte order mark, and never decodes a record's `files`, `paths_data`, `link` or `auth`.

- A record whose file name differs from the name, version and build it states is one conda skips with "Ignoring malformed prefix record". It is not listed and is counted in `conda_records_ignored`.
- A record that is not UTF-8 JSON, is not an object, has a file name without two hyphens or lacks any of `name`, `version` or `build` is counted in `conda_records_unparsed`. conda raises an error for most of these, and this table does not claim which. conda builds the tuple of all three values before it compares them with the file name, so a record without one of them raises whatever the others state.
- A record that is JSON as `json.loads` reads it only because it states `NaN`, `Infinity` or `-Infinity` outside a string, which Python's JSON reader accepts as floats (`Lib/json/scanner.py` in CPython) and JSON does not, is not listed and is counted in `conda_records_unsupported`, not in `conda_records_unparsed`, as conda may read it. conda's `StringField.box` would read such a `subdir` as `str()` of the float, such as `nan`, and this table does not model those values. `-NaN` and `+Infinity`, which `json.loads` refuses, stay in `conda_records_unparsed`.
- A record whose name, version or build is outside the grammar, longer than this table reports or contains a known credential format is counted in `entries_dropped`. So is a record whose whole file name contains one, such as `sk-proj-<key>.json` with the name `sk`, the version `proj` and the build `<key>`, as the three columns and `source_file` would spell the credential together.
- conda keeps one record per package name, the one it reads last in the order `os.scandir` returns the entries, which this table cannot know. Each record of a name two records state is listed, the environment is not complete, and the records are counted in `conda_records_same_name`.
- A record that is listed and removed before it is read, because the environment changed during the scan, is counted in `conda_records_vanished`.
- A record that states no `subdir`, or a null one, is listed with an empty `subdir` and counted in `subdir_not_stated`. conda derives both from the download URL or the legacy `platform` and `arch` keys (`SubdirField` in `conda/models/records.py`), as `Entity.__init__` in `conda/auxlib/entity.py` leaves a field that is not required unset for a null value. A `subdir` that is a JSON integer is read as conda's `StringField` reads it, as `str()` of the int, such as `64`. Any other number, and a boolean, is not reported and is counted in `values_dropped`.
- A record with no `channel` takes its legacy `schannel`, as `Entity.__init__` reads a field's alias only when the field is absent, and a null `schannel` then raises `KeyError`, so that record is counted in `conda_records_unparsed`. A `channel` that is absent with no `schannel`, or null, is derived by conda from the download URL with its configured channel aliases (`ChannelField.__get__` in `conda/models/records.py`), so it is listed with an empty `channel` and counted in `channel_not_stated`. Without a download URL it is the unknown channel, an empty `channel` that is not counted, as are `<unknown>`, `None` and `None:///<unknown>`, which `Channel.from_value` reads as the unknown channel.
- A record without a `build_number`, with a null one, or with one that is not a JSON integer or a boolean is one conda cannot build, as `build_number` is a required `IntegerField` that is not nullable (`PackageRecord` in `conda/models/records.py`, `Field.validate` and `Entity.__init__` in `conda/auxlib/entity.py`), and is counted in `conda_records_unparsed`. rattler also requires it (`PackageRecord` in `crates/rattler_conda_types/src/repo_data/mod.rs` at `rattler_conda_types` 0.60.0). A negative build number, one longer than 18 digits and a boolean, which conda reads as an int, are listed without it and counted in `values_dropped`.
- A record whose `subdir`, `url`, `md5` or `sha256` is an object or an array is one conda cannot build, as each is a `StringField` whose validation raises `ValidationError` for it, and is counted in `conda_records_unparsed`.
- A record whose `channel`, or `schannel` in its place, is stated and is neither null nor a string is counted in `conda_records_unparsed`. The channel is a `ChannelField`, whose `ComposableField.box` passes a number or a boolean to `Channel`, and `Channel.from_value` then raises `TypeError` in `has_scheme`'s `re.match` (`conda/auxlib/entity.py`, `conda/models/channel.py` and `conda/common/url.py` at 26.11.0), which `Entity.__init__` does not catch. An object or an array is unpacked into `Channel`'s arguments, which raises for most of them, such as an unknown key or more than seven items, and otherwise builds a channel this table does not report, so this table does not list it either.

Each counted record or value leaves every row of its environment with `scan_complete = 0`.

## Where environments are found

The table never walks a directory tree. An environment is a directory with a `conda-meta` directory in it. Each account is scanned in the order of the table below, then the system locations.

| Where | `source` | Read |
| --- | --- | --- |
| Each recorded project | `project` | The environments pixi keeps in `.pixi/envs`, in the projects the VS Code family, JetBrains IDEs, Claude Code and Codex record, as the other package tables find projects |
| Each home | `home_location` | `~/anaconda3`, `~/mambaforge`, `~/micromamba`, `~/miniconda3`, `~/miniforge3`, `~/opt/anaconda3`, `~/opt/miniconda3`, on Windows `%LOCALAPPDATA%\anaconda3`, `mambaforge`, `miniconda3` and `miniforge3`, and micromamba 2's root prefix, `~/.local/share/mamba` or `%APPDATA%\mamba` on Windows, each and the environments in its `envs` directory, then the environments in `~/.conda/envs`, in pixi global's `~/.pixi/envs` and, on Windows, in `%LOCALAPPDATA%\conda\conda\envs` |
| Each home | `environments_list` | Each prefix `~/.conda/environments.txt` records inside the home. conda and libmamba append each environment they create to it, an environment created with `--prefix` included, such as the `.conda` environment VS Code creates in a workspace, and the home itself when it is recorded as a prefix |
| Outside every home | `system_location` | `/opt/anaconda3`, `/opt/miniconda3`, `/opt/miniforge3`, and `/opt/conda` on Linux, the Homebrew casks' `<prefix>/Caskroom/miniconda/base`, `<prefix>/Caskroom/miniforge/base` and `<prefix>/anaconda3` on macOS for both Homebrew prefixes, and `C:\ProgramData\anaconda3`, `miniconda3` and `miniforge3` on Windows, each and the environments in its `envs` directory |

The home locations are the single-user defaults of the shell installers, `~/<name>`, of the macOS package installers built with `default_location_pkg: opt`, `~/opt/<name>`, and of the Windows installers for a domain account, `%LOCALAPPDATA%\<name>` (`default_prefix` and `default_prefix_domain_user` in `CONSTRUCT.md` in conda/constructor at 3.18.0). conda adds `%LOCALAPPDATA%\conda\conda\envs` to its default `envs_dirs` on Windows (`mockable_context_envs_dirs` in `conda/base/context.py` at 26.11.0). `%LOCALAPPDATA%` is read at its default place in the profile.

An environment found more than once for an account, in a project and in `environments.txt` or at two spellings of one path, is read once, under the first way it was found, in the order of the table above. The environments are compared by what the filesystem says each directory is, its device and inode, or on Windows the volume serial number and file index `GetFileInformationByHandle` states for the open directory, which are what `os.SameFile` compares there, not by their paths' text, each found in one lookup across the query. A home read as an environment is only stated, not opened, so on Windows it has no such key and is compared with `os.SameFile` against each directory read, and a directory is recorded only once its `conda-meta` is there, so a prefix `environments.txt` writes in another case than a base location on a case-insensitive volume is one environment. It is recorded before a finding about its `conda-meta`, such as one that is a file, so an environment found twice has that finding once, under the first way it was found. Two directories whose names differ only in case, which a case-sensitive directory on Windows or macOS can hold, are two environments, each read. A base location that is a finding and that `environments.txt` records in another case is reported for each spelling, as the directory was not opened to compare it. `environments.txt` is read as conda's `yield_lines` reads it (`conda/gateways/disk/read.py` at 26.11.0): opened in text mode, whose universal newlines end a line at `\n`, `\r\n` or a lone `\r`, each line stripped of what `str.strip` removes, U+001C to U+001F included, and empty lines and lines starting with `#` skipped. A prefix `environments.txt` records outside the home is counted in `conda_environments_outside_home` and not read for the account, so its packages are not listed for it. One at a system location is listed by the system rows. An environment an account's scan read is not read again by the system scan, so one at a system location that is also in a home, such as a base location in a home at `/opt`, is listed once, for the account, and a `project_path` constraint naming it is answered by the account's rows, not also by `system_path_without_rows`.

A query with a `project_path` constraint does not open a location none of whose environments the constraint names, and an environment the constraint does not name is not counted against the cap on environments, so unrelated environments cannot crowd out the one the query asks about. With a constraint, each environment it names in an `envs` directory, in a home or at a system location, is read by name once the `envs` directory passes the storage checks, without listing the directory, so one past the 1,000-entry listing cap is read, and one that is a link is refused as itself. A finding that left a base location or its `envs` directory unopened, such as one stored elsewhere, is reported at each environment the constraint names in it, which is not opened. When the constraint names more environments in one home than the cap of 500, each named environment the cap left out gets `conda_environments_truncated` at its own path, as at the system locations, not `project_path_without_rows`. Without a constraint the cap is one `conda_environments_truncated` row at the home.

Every directory passes the storage checks before it is listed or read: the location, its `envs` directory, each environment, its `conda-meta` and the `.conda` directory `environments.txt` is in. A directory a cloud storage provider stores, or on a network or userspace filesystem unlike the home, is reported in `conda_environment_stored_elsewhere` and not opened. A `conda-meta` that is there and is not a directory is a finding, as conda reads a prefix whose `conda-meta` exists (`os.path.lexists` in `PrefixData.load`) and then fails to list it. A base location that is a finding is not read again, or reported again, when `environments.txt` records it.

A system location's rows have no user, and `project_path` is the environment. Each file must belong to the owner of the location's directory or to root, as only root, or an administrator through Homebrew, can create one. On Windows each file must belong to LocalSystem, Administrators or TrustedInstaller. A location whose owner could not be read, for a reason other than its absence, is a finding and not read. A query a `user` constraint narrows does not read the system locations. A named path pkg/projectscan does not read for, one that is not absolute and clean, that redaction would change or that is longer than any published `project_path`, is never opened at a system location or answered with a system row, as pkg/projectscan answers it, with no row or `project_path_not_published_form`. A query whose `project_path` names a system location, or a directory in its `envs` directory, gets the system rows and findings for it, without the warning that the path is in no scanned home, and always gets at least one row carrying the path as the query wrote it. An environment the constraint names is read by name, as above. The named environments are added in path order, so the cap of 500 environments leaves out the same ones on every run. A named path with no row of its own gets the findings that stopped its base location from being read, such as a base that is a refused link, or, for a named environment the cap of 500 left out, `conda_environments_truncated`, or for a named environment whose `envs` directory was not opened, that finding, or else the output cap, time budget or cancellation finding that left it unread, or else `system_path_without_rows` when the directory is absent, has no `conda-meta` or lists no packages. A path the scan found absent, or read in full with no rows, before a stop or a cap gets `system_path_without_rows`, not that stop or cap. A named environment that is itself a link or unreadable has that finding as its own row.

### What is not covered

- An environment outside the locations above that `environments.txt` does not record is not found: one a rattler-based tool other than pixi created, one in a location `envs_dirs` or `root_prefix` configure that conda did not record, or one whose line was removed from the file.
- pixi environments configured with `detached-environments` are kept outside the project and are not read, nor are environments pixi caches for `pixi exec`.
- An environment in a project that no developer client recorded, and not in `environments.txt`, is not found.

## `linked_by`

`linked_by` is `conda`, `mamba` (mamba or micromamba) or `pixi` when the environment's own ledger establishes which tool last linked this exact package, and empty otherwise.

- Each revision conda or libmamba appends to `conda-meta/history` starts with `==> <date> <==`, `# cmd: <argv joined by spaces>` and `# conda version: <version>`, then a `+<channel>::<name>-<version>-<build>` line for each package linked and a `-` line for each unlinked. A package whose last mention is a `+` line takes that revision's tool. A `<channel>` that ends in a subdir conda knows (`KNOWN_SUBDIRS` in `conda/base/constants.py` at 26.11.0), as conda writes `<channel>/<subdir>` (`PackageRecord.dist_str` in `conda/models/records.py`) and libmamba writes a channel that ends in its subdir (`PackageInfo::long_str` in `libmamba/src/specs/package_info.cpp` at mamba 2.10.0), states that subdir. When it is another subdir than the record states, such as `conda-forge/linux-64::demo-1.0-0` for an `osx-arm64` record, the line is about a package built for another platform, so `linked_by` is empty and the package is counted in `conda_history_subdir_contradicted`. A line that states no subdir, such as `conda-forge::demo-1.0-0`, `pkgs/main::demo-1.0-0` or one conda wrote before 4.3, is matched by name, version and build. The file is read as `History.parse` reads it (`conda/history.py` at 26.11.0): decoded as UTF-8, split into lines as Python's universal newlines and `str.splitlines` split them, which includes `\v`, `\f`, U+001C to U+001E, U+0085, U+2028 and U+2029, each line stripped of what `str.strip` removes and skipped when empty. A line before the first header is dropped, as `History.parse` adds a line to a revision only once there is one. A line in a revision that is neither a comment nor a `+` or `-` line is a dist of the whole state, which conda wrote before diffs, and names no tool. A history that is not UTF-8, which conda cannot read, is counted in `conda_history_undecided` and leaves `linked_by` empty. The lines are visited one at a time and none is kept, so a history of millions of empty lines costs no allocation per line, and the command is scanned once, with the last two path separators tracked, so its cost is in proportion to its length.
- A revision with `# conda version: 3.8.0` is libmamba's, which mamba 2 and micromamba write (`CommandParams` in `libmamba/include/mamba/core/context_params.hpp` at mamba 2.10.0). conda first wrote the line in 4.4.0, so no conda revision has it. Any other revision whose version is one conda writes was written by conda's `History` class, which conda and mamba 1 both use, with `sys.argv` joined by spaces and the first three dot-separated parts of conda's own version (`write_head` in `conda/history.py` at 26.11.0). This table accepts the forms that yields for a release, a release candidate or a development build: dot-separated numbers, with an optional `rc<N>`, `a<N>` or `b<N>`, or `.dev<N>` or `.post<N>`, such as `26.11.0`, `4.8.0rc0`, or `0.0.0`, which conda reports for a source checkout without version metadata (`conda/__init__.py`). A revision with no version line, which conda wrote before 4.4.0, leaves the tool undetermined. A revision with a version line in any other form, even one conda's version grammar reads, such as `1!2`, or one it refuses, such as `1!!2`, leaves the tool of each package it last linked empty, and those packages are counted in `conda_history_version_unknown`. Its tool is the one the program, argv[0], names: the last path component of the first word, without `.exe` or `-script.py`, is `conda`, or `mamba` or `micromamba`, as conda's own reading of the line takes the first word (`History._parse_comment_line`). `python -m conda` makes argv[0] `.../conda/__main__.py`, which names conda. A first word that names neither, such as `conda-env` or `conda-build`, leaves the tool undetermined, whatever its arguments are, so `conda-env create -n mamba` is not mamba. A program path with a space in it cannot be split from its arguments, so a longer run of words from the start whose last path component names the other tool also leaves it undetermined.
- pixi writes a `conda-meta/pixi` marker, its `EnvironmentFile` as a JSON object with `manifest_path`, `environment_name`, `pixi_version` and `environment_lock_file_hash` (`write_environment_file` in `crates/pixi_core/src/environment/mod.rs` at pixi v0.87.0), and rewrites the history with a line that is no revision each time it updates an environment, and makes the environment match its lock file. The marker establishes pixi only when it is a regular file, read with the same link, owner and size checks as a record, that pixi's derived serde deserializer reads as an `EnvironmentFile`: the four fields as strings (`LockedEnvironmentHash` is a `String`), no field the struct names stated twice, `resolved_platform` and `minimum_supported_platform` absent, null, or objects with a subdir rattler knows (`FromStr for Subdir` in `rattler_conda_types` 0.60.0, the version pixi v0.87.0 pins) and their arrays of strings, with each of `resolved_platform`'s virtual packages a version whose numerals each fit in an unsigned 64-bit integer, as rattler's `numeral_parser` refuses a larger one, `detector_virtual_packages` absent or empty, and `source_fingerprints` absent or a map of unsigned 64-bit integers. A marked environment whose history has no revision is `pixi` for every package. One with revisions was changed by conda or mamba since, and its packages are left empty. A marker that is there and is not accepted, either because pixi would refuse it or because this table cannot establish that pixi reads it, such as one whose `detector_virtual_packages` lists a value, is counted in `pixi_marker_undecided` and leaves `linked_by` empty, not taken from the history, which a marker pixi reads would overrule. A marker or history that is there and could not be read is a finding, and leaves `linked_by` empty in the same way.
- The history and the marker are opened by name, so a `conda-meta` with more entries than this table lists still has both read.

The history adds this and the user's requested specs to what the records state. The records alone say nothing about the tool, so `linked_by` is the only column the history decides. The history is never reported, as its command lines can contain channel URLs with credentials.

## With core osquery's `python_packages`

`python_packages` (at osquery commit 6120b19) reads `site-packages` under `/opt/conda`, `/opt/miniconda3` and `/opt/anaconda3`, and on macOS and Linux under `miniforge3`, `miniconda3`, `anaconda3` and `mambaforge` in each home, with the environments in their `envs` directories. A Python package in such an environment is a row in both tables, and the table does not suppress either. A conda package name is often the PyPI name, but not always, such as `pytorch` for `torch`. On macOS and Linux `python_packages` reads another account's home only when the query constrains its `uid` (`usersFromContext` in `python_packages.cpp`), so the join passes each row's `uid`. To compare them:

```sql
SELECT c.user, c.environment_path, c.package_name, c.version AS conda_version, p.version AS dist_info_version
FROM conda_packages c
JOIN python_packages p
  ON p.uid = c.uid
 AND substr(p.directory, 1, length(c.environment_path) + 1) = c.environment_path || '/'
 AND rtrim(substr(p.directory, length(c.environment_path) + 2), '/') LIKE 'lib/python%'
 AND lower(p.name) = c.package_name;
```

The environment's path is compared literally, and only the part below it with `LIKE`, as `_` and `%` in a path would otherwise be wildcards, so an environment `ml_1` would match the Python packages of `mla1`. `python_packages` reports a named environment's `directory` as `lib/python<version>/site-packages`, from its `envs` patterns, and a home base environment's as `lib/python<version>` itself, from the `miniforge3/lib/python%` patterns in `kUserDirectoryPaths`, so the part below the environment is matched as `lib/python%` with any trailing `/` removed, which accepts both. The system locations' rows have no `uid`, so they are compared with the same query with `WHERE c.user = ''` and without `p.uid = c.uid`.

## Columns

| Column | Type | Description |
| --- | --- | --- |
| `package_name` | TEXT | The package's name |
| `version` | TEXT | Its version |
| `build` | TEXT | Its build string, such as `py312h7e3f9b1_0` |
| `build_number` | BIGINT | Its build number. Empty only when the value is one this table does not report, which `values_dropped` counts |
| `channel` | TEXT | The channel as the record writes it, or its legacy `schannel`, a name such as `conda-forge` or an http or https URL. Empty when the record has none, writes the unknown channel, or names a local channel. `url_kind` comes only from the download URL, so it is `local` only when the record's `url` is a file URL, and a local channel in a record with no `url`, or a remote one, is not shown by it. A local channel is a `file://` URL, or a path starting with `/` or an ASCII drive letter, a colon and a separator with no `://` in it, as `Channel.from_value`, `has_scheme` and `is_path` read one (`conda/models/channel.py`, `conda/common/url.py` and `conda/common/path/__init__.py` at 26.11.0). conda reads `file:x` and `1:/x` as channel names and `c://x` as a URL, so those, and the relative paths `is_path` accepts, such as `./x`, `~/x` and `..x`, as `PATH_MATCH_REGEX` matches `..` with no separator after it, are not reported and are counted in `values_dropped`. A channel ending, in any case, in `.conda` or `.tar.bz2`, which `Channel.from_value` reads as a package file (`has_package_extension` in `conda/plugins/manager.py`), is not reported either and is counted in `values_dropped`. So is a channel with a path segment ending, in any case, in `.conda` or `.tar.bz2` anywhere, such as `https://example.com/pkg-1.0-0.conda/` or `https://example.com/pkg-1.0-0.conda/linux-64`, as conda strips a trailing slash and a trailing subdir from a URL before it looks for a package file name (`split_conda_url_easy_parts` in `conda/common/url.py`). A name that starts with one `.`, such as `.local`, is a channel name to conda and is reported |
| `subdir` | TEXT | The platform subdirectory, such as `osx-arm64` or `noarch` |
| `url_kind` | TEXT | `remote` for an http, https, ftp or s3 download URL, `local` for a file URL |
| `url_host` | TEXT | The host of a remote download URL, with its port. The URL itself is never reported. A host with an `xn--` label, or an IPv4 address in any form but four decimal numbers from 0 to 255 without leading zeros, such as `127.1` or `0x7f.0.0.1`, which a URL reader takes for an address the text does not spell, is not reported and is counted in `values_dropped` |
| `md5`, `sha256` | TEXT | The digests the record states, lowercase hexadecimal |
| `linked_by` | TEXT | `conda`, `mamba` or `pixi`, see above |
| `environment_path` | TEXT | The environment's directory |
| `source` | TEXT | `home_location`, `environments_list`, `project` or `system_location` |
| `source_file` | TEXT | `conda-meta/<name>-<version>-<build>.json`, relative to `environment_path` |
| `project_path` | TEXT | The recorded project for a `project` row, and the environment for the others |
| `user`, `uid`, `user_id` | TEXT, BIGINT, TEXT | The account, as osquery's `users` table reports it, empty for a system location |
| `scan_complete` | INTEGER | 1 when the row's environment was read in full with nothing left out and the scan was not stopped |
| `warning` | TEXT | A finding, on a row that lists no package |

### Credentials

Every column has a value from a closed set, an integer, a value checked against its grammar, the account's identifiers or a path. A channel is reported only as a name or an http or https URL with no user information, query or fragment, and only when no reading of it could carry an anaconda.org token: it does not contain `/t/` anywhere, which is where `split_anaconda_token` finds one (`re.search(r"/t/([a-zA-Z0-9-]*)", url)` in `conda/common/url.py` at 26.11.0), so a host named `t` counts too, in either case, as conda lowercases the host (`Url.__new__` in `conda/common/url.py`), with or without a path after it, as conda joins a subdir to it, and it has no `t` path segment, which the channel alias or the subdir conda joins to it would turn into `/t/`. conda, libmamba and rattler all match the path's `t` case-sensitively, so a `T` path segment is reported. Any other channel is not reported and is counted in `values_dropped`, because removing the token would report a channel the record does not state. The download URL is reported as a kind and a host only. A value with a known credential format is never reported.

### Warning codes

| Code | Meaning |
| --- | --- |
| `conda_records_ignored` | Records conda skips as malformed, with a count |
| `conda_records_unparsed` | Records this table could not read as conda would, with a count |
| `conda_records_unsupported` | Records that state `NaN`, `Infinity` or `-Infinity`, which Python's JSON reader accepts and this table does not read, with a count |
| `conda_records_same_name` | Records that state a package name another record states, each listed, with a count |
| `conda_records_vanished` | Records listed and removed before they were read, with a count |
| `subdir_not_stated` | Records that state no subdir, which conda derives, with a count |
| `channel_not_stated` | Records with no channel, or a null one, which conda derives from the download URL, with a count |
| `conda_history_undecided` | A `conda-meta/history` that is not UTF-8, which leaves `linked_by` empty |
| `conda_history_version_unknown` | Packages last linked by a history revision whose conda version is not one conda writes, which leaves their `linked_by` empty, with a count |
| `conda_history_subdir_contradicted` | Packages last linked by a history line that names another subdir than their record states, which leaves their `linked_by` empty, with a count |
| `pixi_marker_undecided` | A `conda-meta/pixi` this table does not establish as pixi's environment file, which leaves `linked_by` empty |
| `entries_dropped` | Records whose name, version, build or whole file name is not reported, with a count |
| `values_dropped` | Channel, subdir, build number, host or digest values not reported, with a count |
| `entries_truncated` | More `conda-meta` entries or records than this scan reads |
| `conda_environments_truncated` | More environments in a home, a project, a system location or an `envs` directory than this scan reads |
| `conda_environments_outside_home` | `environments.txt` prefixes outside the home, with a count |
| `conda_environments_malformed` | `environments.txt` lines that are not usable absolute paths, with a count |
| `conda_environment_stored_elsewhere` | A location, `envs` directory, environment or `conda-meta` in cloud storage, or on a network or userspace filesystem unlike the home, not read |
| `system_row_limit_reached`, `system_output_size_reached` | The output caps stopped the system rows |
| `system_budget_exhausted`, `system_cancelled` | The time budget or a cancellation stopped the system rows |
| `system_path_without_rows` | No row matches a named system location or environment, which is absent, has no `conda-meta` or lists no packages |

The codes pkg/projectscan reports, for the roster, the project lists, a file that could not be read, a symbolic link that was refused and the output caps, are the ones the other package tables report. A finding about an environment's records names `conda-meta`, one about its history `conda-meta/history`, and one about pixi's marker `conda-meta/pixi`.

## Caps

| Cap | Value |
| --- | --- |
| One package record | 32 MiB |
| `conda-meta/history` | 16 MiB |
| `conda-meta/pixi` | 1 MiB |
| `environments.txt` | 1 MiB |
| Entries read in one `conda-meta` | 20,000 |
| Records read in one environment | 10,000 |
| Entries read in one `envs` directory | 1,000 |
| Environments read in one home or project | 500 |
| Package rows per query | 100,000 |
| Bytes of package rows per query | 64 MiB |

A record's `files` and `paths_data` list every file the package installs, so the largest CUDA and deep learning packages write records of a few MiB.

The output caps are charged as each package row is collected, across every account and then the system locations, and the reads stop once one row past a cap was collected. Each row is charged as it will be published, with its `project_path`, `environment_path`, `linked_by` and `user_id`, as `linked_by` is decided from the history and pixi's marker before the records are read. The account's name, and on Windows the `uid`, which is the last part of the SID, are not known while the records are read, so the charge leaves them out and is never more than the scan's own measure of the row. The scan then trims the rows to the caps, reports the cap reached, and marks the kept rows the cap cut incomplete, so a host with many environments does not hold more rows in memory than the caps. The rows are grouped by `project_path`: for a home or system environment that is the environment, and for a `project` row the recorded project, which all of a project's pixi environments share. A group whose rows all fit keeps its completeness, and every kept row of the group the cap cut is incomplete, so an environment read in full before the cap in a project whose next environment the cap cut is incomplete too. One the cap left unread is in the cap warning. A row that fills a cap exactly is kept, and the cap is reported only when a later row does not fit, at the system locations as in each home. A cap the accounts reached leaves nothing of it for the system rows.

## Example queries

Packages that are not Python, in every environment:

```sql
SELECT user, environment_path, package_name, version, channel
FROM conda_packages
WHERE scan_complete = 1 AND package_name IN ('openssl', 'libcurl', 'cuda-version', 'nodejs');
```

Packages from a channel other than the public ones:

```sql
SELECT user, environment_path, package_name, version, url_host
FROM conda_packages
WHERE url_host NOT IN ('conda.anaconda.org', 'repo.anaconda.com', '');
```
