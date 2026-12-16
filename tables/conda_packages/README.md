# `conda_packages`

One row per package installed in a conda environment on this host, read from the package record conda, mamba, micromamba or pixi wrote into the environment's `conda-meta` directory when it linked the package. A conda environment contains executable code of any language: Python and R packages, and compilers, CUDA, OpenSSL and other native libraries, with link scripts that ran at install. Core osquery's `python_packages` reads only the Python packages' `.dist-info` and `.egg-info` metadata in some environments' `site-packages`, so the other packages of an environment are in no core table. This table never runs conda or any other tool.

The table is named `conda_packages` because every tool it reads writes the same conda package record, `conda-meta/<name>-<version>-<build>.json`, and lists packages in the same conda package format, whichever tool installed them. `linked_by` says which tool last linked a package where that can be established.

## What a row establishes

A row is what an environment's package record states, as conda reads it, which is what `conda list` reports. A package removed by hand, or files changed by a tool that does not write `conda-meta`, such as pip, leave the record as it was, so a row is a candidate for a package advisory, to confirm in the environment, rather than proof that the version is in use. `md5` and `sha256` are the digests the record states for the package file that was downloaded, not a verification of the files on disk.

## How the records are read

The schema is conda's `PrefixRecord`, which extends `PackageRecord` (`conda/models/records.py` at conda 26.11.0). conda reads an environment in `PrefixData.load` (`conda/core/prefix_data.py` at 26.11.0): every entry of `conda-meta` whose name ends in `.json` and does not start with `._`. This table reads the same entries, one member at a time, and never decodes a record's `files`, `paths_data`, `link` or `auth`.

- A record whose file name differs from the name, version and build it states is one conda skips with "Ignoring malformed prefix record". It is not listed and is counted in `conda_records_ignored`.
- A record that is not UTF-8 JSON, is not an object, has a file name without two hyphens or has no `name`, `version` or `build` is counted in `conda_records_unparsed`. conda raises an error for most of these, and this table does not claim which.
- A record whose name, version or build is outside the grammar, longer than this table reports or contains a known credential format is counted in `entries_dropped`.

## Where environments are found

The table never walks a directory tree. An environment is a directory with a `conda-meta` directory in it.

| Where | `source` | Read |
| --- | --- | --- |
| Each home | `home_location` | `~/anaconda3`, `~/mambaforge`, `~/micromamba`, `~/miniconda3`, `~/miniforge3`, `~/opt/anaconda3`, `~/opt/miniconda3` and micromamba 2's root prefix, `~/.local/share/mamba` or `%APPDATA%\mamba` on Windows, each and the environments in its `envs` directory, then the environments in `~/.conda/envs` and in pixi global's `~/.pixi/envs` |
| Each home | `environments_list` | Each prefix `~/.conda/environments.txt` records inside the home. conda and libmamba append each environment they create to it, an environment created with `--prefix` included, such as the `.conda` environment VS Code creates in a workspace |
| Each recorded project | `project` | The environments pixi keeps in `.pixi/envs`, in the projects the VS Code family, JetBrains IDEs, Claude Code and Codex record, as the other package tables find projects |
| Outside every home | `system_location` | `/opt/anaconda3`, `/opt/miniconda3`, `/opt/miniforge3`, and `/opt/conda` on Linux, the Homebrew casks' `<prefix>/Caskroom/miniconda/base`, `<prefix>/Caskroom/miniforge/base` and `<prefix>/anaconda3` on macOS for both Homebrew prefixes, and `C:\ProgramData\anaconda3`, `miniconda3` and `miniforge3` on Windows, each and the environments in its `envs` directory |

The home locations are the single-user defaults of the shell installers, `~/<name>`, and of the macOS package installers built with `default_location_pkg: opt`, `~/opt/<name>` (`CONSTRUCT.md` in conda/constructor at 3.18.0). A prefix found more than once is read once, under the first way it was found, in the order of the table above. A prefix `environments.txt` records outside the home is counted in `conda_environments_outside_home` and not read for the account. One at a system location is listed by the system rows instead.

A system location's rows have no user, and `project_path` is the environment. Each file must belong to the owner of the location's directory or to root, as only root, or an administrator through Homebrew, can create one. On Windows each file must belong to LocalSystem, Administrators or TrustedInstaller. A query a `user` constraint narrows does not read the system locations.

### What is not covered

- An environment outside the locations above that `environments.txt` does not record is not found: one a rattler-based tool other than pixi created, one in a location `envs_dirs` or `root_prefix` configure that conda did not record, or one whose line was removed from the file.
- pixi environments configured with `detached-environments` are kept outside the project and are not read, nor are environments pixi caches for `pixi exec`.
- An environment in a project that no developer client recorded, and not in `environments.txt`, is not found.

## `linked_by`

`linked_by` is `conda`, `mamba` (mamba or micromamba) or `pixi` when the environment's own ledger establishes which tool last linked this exact package, and empty otherwise.

- Each revision conda or libmamba appends to `conda-meta/history` starts with `==> <date> <==`, `# cmd: <argv joined by spaces>` and `# conda version: <version>`, then a `+<channel>::<name>-<version>-<build>` line for each package linked and a `-` line for each unlinked. A package whose last mention is a `+` line takes that revision's tool.
- A revision with `# conda version: 3.8.0` is libmamba's, which mamba 2 and micromamba write (`CommandParams` in `libmamba/include/mamba/core/context_params.hpp` at mamba 2.10.0). conda first wrote the line in 4.4.0, so no conda revision has it. Any other revision was written by conda's `History` class, which conda and mamba 1 both use, and its tool is the one the command's words name: `conda`, or `mamba` or `micromamba`. A command whose words name both, or neither, leaves the tool undetermined, as argv is joined by spaces and a path with a space in it cannot be split.
- pixi writes a `conda-meta/pixi` marker and rewrites the history with a line that is no revision each time it updates an environment, and makes the environment match its lock file. A marked environment whose history has no revision is `pixi` for every package. One with revisions was changed by conda or mamba since, and its packages are left empty.

The history adds this and the user's requested specs to what the records state. The records alone say nothing about the tool, so `linked_by` is the only column the history decides. The history is never reported, as its command lines can contain channel URLs with credentials.

## With core osquery's `python_packages`

`python_packages` (at osquery commit 6120b19) reads `site-packages` under `/opt/conda`, `/opt/miniconda3` and `/opt/anaconda3`, and on macOS and Linux under `miniforge3`, `miniconda3`, `anaconda3` and `mambaforge` in each home, with the environments in their `envs` directories. A Python package in such an environment is a row in both tables, and the table does not suppress either. A conda package name is often the PyPI name, but not always, such as `pytorch` for `torch`. To compare them:

```sql
SELECT c.environment_path, c.package_name, c.version AS conda_version, p.version AS dist_info_version
FROM conda_packages c
JOIN python_packages p
  ON p.directory LIKE c.environment_path || '/lib/python%/site-packages'
 AND lower(p.name) = c.package_name;
```

## Columns

| Column | Type | Description |
| --- | --- | --- |
| `package_name` | TEXT | The package's name |
| `version` | TEXT | Its version |
| `build` | TEXT | Its build string, such as `py312h7e3f9b1_0` |
| `build_number` | BIGINT | Its build number, NULL when the record has none |
| `channel` | TEXT | The channel as the record writes it, a name such as `conda-forge` or an http or https URL. Empty when the record has none, writes `<unknown>`, or names a local channel, which `url_kind = 'local'` then shows |
| `subdir` | TEXT | The platform subdirectory, such as `osx-arm64` or `noarch` |
| `url_kind` | TEXT | `remote` for an http, https, ftp or s3 download URL, `local` for a file URL |
| `url_host` | TEXT | The host of a remote download URL, with its port. The URL itself is never reported |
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

Every column has a value from a closed set, an integer, a value checked against its grammar, the account's identifiers or a path. A channel is reported only as a name or an http or https URL with no user information, query, fragment or `t` segment, which is where an anaconda.org token goes (`split_anaconda_token` in `conda/common/url.py` at 26.11.0). Any other channel is not reported and is counted in `values_dropped`, because removing the token would report a channel the record does not state. The download URL is reported as a kind and a host only. A value with a known credential format is never reported.

### Warning codes

| Code | Meaning |
| --- | --- |
| `conda_records_ignored` | Records conda skips as malformed, with a count |
| `conda_records_unparsed` | Records this table could not read as conda would, with a count |
| `entries_dropped` | Records whose name, version or build is not reported, with a count |
| `values_dropped` | Channel, subdir, build number, host or digest values not reported, with a count |
| `entries_truncated` | More `conda-meta` entries or records than this scan reads |
| `conda_environments_truncated` | More environments in a home or an `envs` directory than this scan reads |
| `conda_environments_outside_home` | `environments.txt` prefixes outside the home, with a count |
| `conda_environments_malformed` | `environments.txt` lines that are not usable absolute paths, with a count |
| `conda_environment_stored_elsewhere` | An environment in cloud storage, or on a network or userspace filesystem unlike the home, not read |
| `system_row_limit_reached`, `system_output_size_reached` | The output caps stopped the system rows |
| `system_budget_exhausted`, `system_cancelled` | The time budget or a cancellation stopped the system rows |

The codes pkg/projectscan reports, for the roster, the project lists, a file that could not be read, a symbolic link that was refused and the output caps, are the ones the other package tables report. A finding about an environment's records names `conda-meta`, and one about its history `conda-meta/history`.

## Caps

| Cap | Value |
| --- | --- |
| One package record | 32 MiB |
| `conda-meta/history` | 16 MiB |
| `environments.txt` | 1 MiB |
| Entries read in one `conda-meta` | 20,000 |
| Records read in one environment | 10,000 |
| Entries read in one `envs` directory | 1,000 |
| Environments read in one home or project | 500 |
| Package rows per query | 100,000 |
| Bytes of package rows per query | 64 MiB |

A record's `files` and `paths_data` list every file the package installs, so the largest CUDA and deep learning packages write records of a few MiB.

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
