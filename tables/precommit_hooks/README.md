# `precommit_hooks`

One row per hook that a project on this host lists in its `.pre-commit-config.yaml`, and one per hook environment that [pre-commit](https://pre-commit.com) installed in an account's cache, or per cached hook repository with none. It is an inventory of what pre-commit's configuration pins and what pre-commit has cloned and installed: which hook, from which repository host, at which revision, with which language. It does not run pre-commit or git, contact a repository, or read or run the executables in a hook environment. Security uses it to hunt for hook repositories pinned at a vulnerable or compromised revision, platform teams use the range of revisions in use, and IT and operations use it to find hooks fetched from somewhere other than the expected hosts.

Core osquery has no pre-commit reader.

## What a row establishes

A configuration row, `source = 'config'`, records what a configuration states, not what ran. A cache row, `source = 'cache'`, records what pre-commit cloned and installed for the account, not that a configuration still uses it. Treat a row as a candidate to confirm, and confirm it without running a hook: read the configuration in that project, and for a cache row read the clone's `.git/FETCH_HEAD` and `.git/HEAD`. `pre-commit validate-config .pre-commit-config.yaml` checks separately that pre-commit loads the configuration, and runs nothing (with no file name it checks nothing). It does not confirm a row, because it succeeds for any valid configuration, whatever hooks and revisions it names. Do not confirm a row with `pre-commit run` or `pre-commit install-hooks`: they clone and install each hook at its pinned revision, and `pre-commit run` then runs it, so for a row an advisory names they run the code the query found, as the account that runs the command.

- pre-commit runs only where its git hook is installed in the repository, by a user who ran `pre-commit install` there or through a git template directory that `pre-commit init-templatedir` set up, which installs it in each repository created or cloned afterward, or where a user runs it by hand, and the configuration can change before the next run. A configuration row does not say pre-commit has ever run there.
- `rev` on a configuration row is the revision as written. A tag or branch can move, and pre-commit never updates a clone once it exists (pre-commit warns about a mutable revision, `WarnMutableRev` in `pre_commit/clientlib.py`). `commit_id` on a cache row is the commit pre-commit checked out for that revision.
- A cache row stays until `pre-commit gc` or `pre-commit clean` removes the clone, so it can describe a revision no configuration on the host pins any more. pre-commit's `gc` removes the clones no configuration it has recorded uses.
- Only the project root is read, where pre-commit reads its configuration by default. A configuration another file names with `pre-commit run --config` is not read.
- A configuration row lists the values the configuration writes for the hook. A hook's language, and its entry, come from the hook repository's `.pre-commit-hooks.yaml` unless the configuration overrides them, so `language` on a hook from a repository is usually empty.
- `additional_dependencies` are not reported. They are package specifications for the hook environment's own package manager, such as `types-requests==2.31.0`, and pre-commit installs them into the environment.

A query for an advisory can therefore give a false positive for a revision a configuration pins and no one runs, and a false negative for a configuration that is not at a project's root or a cache that is not at its default location. `scan_complete` says the row's own files were read in full, not that the row describes what runs.

## Sources

The table reads the projects that clients record, then one file in each project, then pre-commit's cache in each home. It never walks a directory tree.

| Client | Where it records projects |
| --- | --- |
| VS Code, Code - Insiders, Cursor, Windsurf, VSCodium | the `folder` of each `workspaceStorage/*/workspace.json` under the editor's application-support directory, for the 500 most recently used records, or for a multi-root workspace the `folders` of the `.code-workspace` file the record names |
| IntelliJ IDEA and every other JetBrains IDE | the keys of `RecentProjectsManager` in `JetBrains/<product><version>/options/recentProjects.xml` under the application-support directory |
| Claude Code | the keys of `projects` in `~/.claude.json` |
| Codex | the `[projects."<path>"]` tables in `~/.codex/config.toml` |

The lists are read in that order, and the order decides which projects are dropped when the project cap is reached. The application-support directory is `~/Library/Application Support` on macOS, the account's roaming application data on Windows, and `~/.config` on Linux, plus the snap and flatpak locations for the forks that ship in those formats. The lists, their caps, the editor's workspace records and the JetBrains format are read by the same code as the [go_modules](../go_modules/README.md) table, which documents them in full: the same list that is unreadable or truncated there is a warning row here, with the same sentence.

In each recorded project the table reads `.pre-commit-config.yaml` at the project root. A project without one is silent: most recorded projects do not use pre-commit, and a project list keeps directories that have since been deleted.

### pre-commit's cache

After the projects, the table reads the account's pre-commit cache at `~/.cache/pre-commit`, the default location in pre-commit 4.7.0 (`_get_default_directory` in [`pre_commit/store.py`](https://github.com/pre-commit/pre-commit/blob/65bb884a567e8be6adc51e8bfbcf26f708eb35a2/pre_commit/store.py#L25-L36)), which is `.cache\pre-commit` in the profile on Windows. pre-commit uses `PRE_COMMIT_HOME`, or `$XDG_CACHE_HOME/pre-commit`, instead when either variable is set. Both exist only in the environment of the process that ran pre-commit, which this table cannot read for an account, so a cache they move is not read. `project_path` on a cache row, and on a warning row about one clone, is the clone's directory, the same path as `cache_path`, such as `/Users/alice/.cache/pre-commit/repo1tmbqn9_`, and on a warning row about the cache directory as a whole it is that directory, such as `/Users/alice/.cache/pre-commit`, as a Corepack row's `project_path` in [js_packages](../js_packages/README.md) is the folder it was read in. So the row and byte caps apply to each clone on its own, as they do to each project, and a `project_path` constraint that names a clone's directory reads that clone. See [Narrowing by project](#narrowing-by-project).

pre-commit records each hook repository it clones in the SQLite database `db.db` in the cache: the repository, the revision and the clone's directory (the `repos` table that `Store.__init__` creates). This table does not read `db.db`, which is meant to be read with osquery's automatic table construction (ATC), as [Reading `db.db` with ATC](#reading-dbdb-with-atc) describes. It reads what git wrote in each clone instead: the location git fetched from and the ref as git names it, which can differ from what `db.db` stores. A `url.<base>.insteadOf` rewrite in the account's git configuration changes the location git fetches from, so `repo_kind` and `repo_host` describe the rewritten location, and a revision written as `refs/heads/main` is reported as git names it, `main`. git writes a remote-tracking ref such as `refs/remotes/upstream/main` without its `refs/remotes/`, and git resolves `upstream/main` alone to a tag or branch of that name before a remote-tracking ref (`ref_rev_parse_rules` in git's `refs.c`), so such a revision is reported with `refs/remotes/` before it:

- The storage checks a project's directory gets, before anything in the cache directory, a clone or a hook environment directory is listed or read: one in a cloud storage provider's folder, which is checked by name so nothing in it is opened, or on a network or userspace filesystem the home is not on, is not listed or read, as the `corepack` rows in [js_packages](../js_packages/README.md) do for Corepack's folder. The cache directory is then one `precommit_cache_unreadable` row and a clone one `precommit_clone_unreadable` row, with `reason=cloud_placeholder`, `reason=network_filesystem` or `reason=userspace_filesystem`, and a hook environment directory makes its clone incomplete with a `precommit_clone_incomplete` row with that reason, one for each reason. A check that fails for another reason, such as `denied`, leaves the storage undecided, so the directory is not read either and the row has that reason. A directory that is absent or a symbolic link is left for the listing or the read, which reports it.
- One listing of the cache directory. Each directory named `repo` followed by eight characters from `a` to `z`, `0` to `9` and `_` is a clone: `Store._new_repo` creates it with Python's `tempfile.mkdtemp(prefix='repo')`. The `db.db` file, the lock file and the log are not read. Under a `project_path` constraint, a clone whose directory the constraint does not name is not opened.
- In each clone, one listing of its top directory, `.git/FETCH_HEAD` and `.git/HEAD`, and, when FETCH_HEAD has one for-merge line and tags besides it, `.gitmodules`, `.git/logs/HEAD`, `.git/shallow` and, for a branch, its remote-tracking ref's log, or otherwise whether `.git/logs/refs` exists. `Store.clone` runs `git init`, `git remote add origin <repo>`, `git fetch origin <rev> --depth=1` and `git checkout FETCH_HEAD`, so FETCH_HEAD has one line naming the location and the revision fetched, marked for merge because the command line names it (`get_ref_map` in `builtin/fetch.c`), and HEAD the commit checked out. git writes a FETCH_HEAD line as the object, a tab, `not-for-merge` or nothing, a tab, a note such as `tag 'v6.0.0' of` and a space, or no note for `HEAD`, which pre-commit fetches for `rev: HEAD`, so a single for-merge line with no note reports `rev = 'HEAD'`, and the location with its user information removed (`append_fetch_head` and `transport_anonymize_url` in [git 2.52.0's `builtin/fetch.c`](https://github.com/git/git/blob/8273149fa7c8cbc30474b3d0028b62e2a474e152/builtin/fetch.c#L1033-L1075)). git also writes the location without its trailing `/` characters and then without a trailing `.git` (`display_state_init`), even when that `.git` ends the host, so `http://hooks.example.git` is written as `http://hooks.example`. A cache row whose location is a URL with nothing after its host therefore has an empty `repo_host`, and `values_dropped` counts it. git removes the text up to the first `@` of an scp-like address, so `[git@example.com:2222]:org/repo` is written as `example.com:2222]:org/repo`. A location with a bracket has no host, as in a configuration, so such a cache row also has an empty `repo_host`, counted the same way. git writes a ref name with a `'` in it as it is, so the name ends at the `' of` and space after it, and a note with that text more than once is one this table cannot split, so its revision and location are left out, and `values_dropped` counts the location once however many lines have such a note, and the revision once more when it is the single for-merge line. Lines whose text after the last `' of` differs name different locations, as does a line that can be split whose location does not end in `' of` and that text, and a FETCH_HEAD whose lines name different locations is refused with a `precommit_git_file_malformed` row. So the `HEAD` line and the tag lines of a shallow fetch of `HEAD` from a location with `' of` in it are one location, which is left out. When the shallow fetch fails, pre-commit fetches every branch and tag and checks out the revision (`_complete_clone`), so FETCH_HEAD has a line per ref, each not-for-merge, and `rev` is empty, even when there is only one. A `remote.origin.tagOpt` of `--tags` in the account's git configuration adds a not-for-merge line per tag to the shallow fetch. The fallback fetch marks a line for merge when the account's git configuration names a branch to merge for the repository's initial branch (`branch.<name>.remote` and `branch.<name>.merge`) or a first fetch refspec that is not a pattern, and then FETCH_HEAD can look like the shallow fetch, a single line included. So the revision of the one for-merge line is reported only when the files show the layout a shallow clone that succeeded writes, and in every other case `rev` is empty and counted in `values_dropped`, as it is when a file this check reads cannot be opened. That layout is all of these. Every other FETCH_HEAD line is a tag (`tag '<name>' of`), as the fallback fetch writes a line per branch. `.git/logs/HEAD` has exactly one entry, the `checkout: moving from <branch> to FETCH_HEAD` that `git checkout FETCH_HEAD` writes (`update_refs_for_switch` in `builtin/checkout.c`) from the branch a new clone's HEAD names, so its old object is all zeros, to the commit `.git/HEAD` names. git turns white space in a log message into single spaces (`copy_reflog_msg` in `refs.c`), so the message starts after the entry's last tab, and a tab in the committer's name is part of the identity. `.git/shallow` is that commit and a line feed, the one line a fetch with `--depth=1` writes (`write_one_shallow` in `shallow.c`), and the fallback fetch has no `--depth`, so only a shallow fetch that succeeded writes it. When the revision is a branch (`branch '<name>' of`), `.git/logs/refs/remotes/origin/<name>` has exactly one entry, from all zeros to FETCH_HEAD's object, with the message `fetch origin <rev> --depth=1: storing head`, where `<rev>` is the branch name, `heads/` and the name or `refs/heads/` and the name: the shallow fetch of a branch updates its remote-tracking ref through the refspec `git remote add` writes (`get_ref_map`, `s_update_ref` and `update_local_ref` in `builtin/fetch.c`), and the fallback fetch logs each branch as `fetch origin --tags: storing head`. When the revision is not a branch, `.git/logs/refs` does not exist, as the shallow fetch of a tag, a commit or `HEAD` stores no ref git logs and the fallback fetch logs each branch. The clone has no `.gitmodules`, as the fallback that follows a failed `git submodule update` can check out the commit already checked out, which logs no entry. This rules out `rev: FETCH_HEAD`, whose shallow fetch fails and whose fallback `git checkout FETCH_HEAD` logs the same entry as the shallow clone. One case these files do not tell apart: a remote with no branch, an account git configuration whose `branch.<name>.merge` names a tag, and a `git checkout FETCH_HEAD` that moved HEAD and then failed, for example in a post-checkout hook from `core.hooksPath`, then succeeded at the same commit after the fallback fetch. When that checkout leaves HEAD on a branch, `commit_id` is empty. A HEAD that names a ref is read only when the name is one git's `check_refname_format` accepts (`refs.c`), as git writes no other, so `ref: refs/heads/main..old` or `ref: refs/` is a `precommit_git_file_malformed` row about `.git/HEAD` and the clone lists nothing. A clone whose git keeps its refs in the reftable format has the HEAD file `ref: refs/heads/.invalid` that git writes there (`reftable_be_create` in `refs/reftable-backend.c`), and its real HEAD, which can be the commit checked out, is in reftable files this table does not read. Such a clone is listed with an empty `commit_id`, `scan_complete = 0` and a `precommit_git_reftable` row about `.git/HEAD`.
- A directory with no `.git` is the one `Store.make_local` creates for `repo: local` hooks that need an environment, and is reported with `repo_kind = 'local'`, when it has `setup.py`, one of the files `_make_local_repo` writes in it in every version, since 3.0.0 without making it a git repository. pre-commit 2.x made that directory a git repository with `git init`, `git add` and `git commit` and no fetch, and pre-commit 4.7.0 still uses it, as `LOCAL_REPO_VERSION` is `1` in both. pre-commit 2.x gave it the remote `<<unknown>>` (`git.init_repo(directory, '<<unknown>>')`), which `git remote add` writes in `.git/config` as the line `url = <<unknown>>` right after `[remote "origin"]`, so a directory with a `.git`, no FETCH_HEAD, `setup.py` and that remote is local too, its HEAD is not read and `commit_id` is empty. A fetch writes FETCH_HEAD before the checkout writes any of the hook repository's files. A clone of a hook repository has the repository's location as its remote, so one with `setup.py` that has lost its FETCH_HEAD is not local. One with neither FETCH_HEAD nor `setup.py`, or with a `.git` and another remote, such as a clone before pre-commit runs `git init` or `git fetch` in it, is a `precommit_git_file_missing` row about its FETCH_HEAD, and lists nothing. `.git` is opened by name, not looked for in the listing, so a `.git` the listing leaves out, as a symbolic link, a file or an entry past its cap, is still read as a clone: a `.git` this table refuses to open is a `precommit_git_file_unreadable` row about its FETCH_HEAD, and the clone lists nothing.
- Each directory in a clone named after a language's environment directory, a hyphen and a language version, such as `py_env-python3.12` (`environment_dir` in `pre_commit/lang_base.py`), that contains `.install_state_v2` or `.install_state_v1`, is an installed hook environment, one row each. pre-commit writes both files when an install finishes (`_hook_install` in `pre_commit/repository.py`), and pre-commit 2.x and earlier wrote only `.install_state_v1`. `_hook_installed` takes any `.install_state_v2` that `os.path.exists` finds, so any entry of that name that is not a symbolic link counts. Otherwise it reads `.install_state_v1` with `json.load` and takes it only when it is `{"additional_dependencies": [...]}` with the hook's own list, which the cache does not record, so a v1 marker of that form whose items are all strings counts, as `CONFIG_SCHEMA` requires the hook's list to be strings, at most 64 KiB is read of it, and JSON of any other form does not count. A marker that is a symbolic link, which this table does not follow, or that cannot be read, or a v1 marker that is not UTF-8, is not JSON, has an integer of more than 4,300 digits, which Python's `int()` refuses by default, has arrays or objects nested more than 100 deep, on which Python's `json.load` can raise `RecursionError` (at about 1,000 levels on CPython 3.11), or is a directory, on which pre-commit's read raises, leaves the environment undecided, unless the environment has a v1 marker that counts, which makes it installed whatever its `.install_state_v2` is, and so does an environment directory followed by a path, such as `py_env-/usr/bin/python3` for a `language_version` of `/usr/bin/python3`, which pre-commit accepts for Python and which puts the install state further down than this table reads. So does a Python environment directory with no install state and a directory in it, or with more than 4,096 entries of any type, which may be the first directory of a path such as `py_env-~/bin/python3` or an install pre-commit did not finish, which this table cannot tell apart. Each makes the clone incomplete with a `precommit_clone_incomplete` row. A clone with no installed environment, because its hooks need none or were never installed, is one row with an empty `language`.

| Environment directory | `language` |
| --- | --- |
| `conda` | `conda` |
| `coursier` | `coursier` |
| `dartenv` | `dart` |
| `docker` | `docker` |
| `dotnetenv` | `dotnet` |
| `golangenv` | `golang` |
| `hs_env` | `haskell` |
| `juliaenv` | `julia` |
| `lua_env` | `lua` |
| `node_env` | `node` |
| `perl_env` | `perl` |
| `py_env` | `python` |
| `renv` | `r` |
| `rbenv` | `ruby` |
| `rustenv` | `rust` |
| `swift_env` | `swift` |

These are the `ENVIRONMENT_DIR` values in `pre_commit/languages/*.py` at 4.7.0. `docker_image`, `fail`, `pygrep`, `unsupported` (`system`) and `unsupported_script` (`script`) create no environment.

### Reading `db.db` with ATC

`db.db` is pre-commit's own record of what it cloned, so it is read with osquery's automatic table construction rather than by this table. pre-commit 4.7.0's `Store.__init__` creates two tables in it ([`pre_commit/store.py`](https://github.com/pre-commit/pre-commit/blob/65bb884a567e8be6adc51e8bfbcf26f708eb35a2/pre_commit/store.py#L88-L98) and [`_create_configs_table`](https://github.com/pre-commit/pre-commit/blob/65bb884a567e8be6adc51e8bfbcf26f708eb35a2/pre_commit/store.py#L217-L223)):

- `repos (repo TEXT NOT NULL, ref TEXT NOT NULL, path TEXT NOT NULL, PRIMARY KEY (repo, ref))`. `Store._new_repo` inserts the repository as the configuration writes it, followed by `:` and the hook's `additional_dependencies` joined with `,` when it has any (`db_repo_name`), the `rev` as written, and the clone's directory, which is under the `os.path.realpath` of the store.
- `configs (path TEXT NOT NULL, PRIMARY KEY (path))`. `mark_config_used` inserts the `os.path.realpath` of each configuration pre-commit ran with.

ATC at osquery 5.24.1 ([`plugins/config/parsers/auto_constructed_tables.cpp`](https://github.com/osquery/osquery/blob/5.24.1/plugins/config/parsers/auto_constructed_tables.cpp) and [`osquery/sql/virtual_sqlite_table.cpp`](https://github.com/osquery/osquery/blob/5.24.1/osquery/sql/virtual_sqlite_table.cpp)) works as follows:

- `path` is a reserved column name. A table that lists a column named `path` is not registered, and each row gets the path of the database file it came from in a `path` column. So the query renames `db.db`'s own `path` columns.
- The `path` setting goes through `resolveFilePattern` in [`osquery/filesystem/filesystem.cpp`](https://github.com/osquery/osquery/blob/5.24.1/osquery/filesystem/filesystem.cpp): each `%` becomes `*`, and on macOS and Linux the result is passed to `glob(3)` with `GLOB_TILDE` and `GLOB_BRACE` ([`osquery/filesystem/posix/fileops.cpp`](https://github.com/osquery/osquery/blob/5.24.1/osquery/filesystem/posix/fileops.cpp)). On Windows, `*`, `?` and braces are matched one path component at a time. `~` is the home of the osquery process, not of each user, so a pattern has to name the directories the homes are in.
- Each database is opened read-only, and opened again with `immutable=1` when a query on it cannot be prepared. Every column is `TEXT`.

A minimal configuration for macOS and Linux:

```json
{
  "auto_table_construction": {
    "precommit_db_repos": {
      "query": "SELECT repo, ref, path AS clone_path FROM repos",
      "path": "/{Users/%,home/%,root,var/root}/.cache/pre-commit/db.db",
      "columns": ["repo", "ref", "clone_path"],
      "platform": "posix"
    },
    "precommit_db_configs": {
      "query": "SELECT path AS config_path FROM configs",
      "path": "/{Users/%,home/%,root,var/root}/.cache/pre-commit/db.db",
      "columns": ["config_path"],
      "platform": "posix"
    }
  }
}
```

On Windows, the same tables use `"path": "C:\\Users\\%\\.cache\\pre-commit\\db.db"` and `"platform": "windows"`.

ATC does not cover every home. A pattern reads only the homes under the directories it names, so a home elsewhere, such as a service account's or one on another volume, needs its own pattern, and a store that `PRE_COMMIT_HOME` or `XDG_CACHE_HOME` moved is not read, as it is not read by this table. ATC reports `repo` as pre-commit stored it, with no grammar or credential check, so a location with a token in it is reported as written, which this table never does.

ATC follows symbolic links, which this table never does in the cache (see [Containment and reads](#containment-and-reads)). `glob(3)` follows a link anywhere in the pattern, a linked home, `.cache` or `pre-commit` directory included, and osquery opens the database with `sqlite3_open_v2` without `SQLITE_OPEN_NOFOLLOW`, so a `db.db` that is a link is opened at its target. osquery runs as root, so the target can be a database the account itself cannot read, such as another account's `db.db`. Each row's `path` is still the path the pattern matched, so that database's repositories, with their locations as written, are reported under the linking account's path. To keep only databases that are regular files owned by the account whose home the pattern matched, join the `file` table, whose `symlink` comes from `lstat` and whose `uid` comes from `stat`, which follows every link on the way, on macOS and Linux:

```sql
SELECT users.username, ledger.repo, ledger.ref, ledger.clone_path
FROM precommit_db_repos AS ledger
JOIN users ON ledger.path = users.directory || '/.cache/pre-commit/db.db'
JOIN file ON file.path = ledger.path
WHERE file.symlink = 0 AND file.uid = users.uid;
```

A link to a database the same account owns still passes, as that account could have written the database itself. The filter is not race-safe: ATC reads the database and the `file` table reads the path's metadata in separate operations, so an account that replaces its `db.db` between the two, for example a link to another account's database swapped for a regular file it owns, gets the other database's rows past the filter. Treat it as a filter for paths that do not change during the query, not as an ownership guarantee, and read the database from a trusted copy where that guarantee is needed.

A cache row joins the ATC table on the clone's directory:

```sql
SELECT hooks.user, hooks.cache_path, hooks.language, hooks.language_version, hooks.commit_id,
       ledger.repo, ledger.ref
FROM precommit_hooks AS hooks
JOIN precommit_db_repos AS ledger ON ledger.clone_path = hooks.cache_path
WHERE hooks.source = 'cache';
```

The two paths match when the home is reached by the path the user roster records. A home reached through a symbolic link gives a `clone_path` under the link's target, because pre-commit stores the real path.

### What is not covered

- A project that the user never opened in one of the clients above. A project worked on only from a terminal is not listed, unless a query names it with `project_path`. See [Narrowing by project](#narrowing-by-project).
- A configuration that is not at the project root, or that `--config` names.
- A pre-commit cache that `PRE_COMMIT_HOME` or `XDG_CACHE_HOME` moved, and a `~/.cache` or cache directory that is a symbolic link, which is a `precommit_cache_unreadable` row.
- The repository and revision of a cached clone that git's files do not record, as after the complete clone above. `db.db` records them, and ATC reads them, as [Reading `db.db` with ATC](#reading-dbdb-with-atc) describes.
- A recorded project outside the account's home, on another host, or recorded as an unusable path. Each is counted in a `warning` row and not read.
- A recorded project stored somewhere other than this computer's disk: in a cloud storage provider's folder, on a network filesystem or, on Linux, a userspace filesystem such as sshfs or rclone, or with a configuration whose content is stored by a cloud provider. Such a project is counted in a `warning` row and not read. A project stored the same way as the home is read.

## Columns

| Column | Content |
| --- | --- |
| `hook_id` | the hook's `id` on a configuration row, such as `check-yaml`. Empty on a cache row, because the cache records repositories, not hooks |
| `repo_kind` | how pre-commit fetches the hook repository: `remote` (http or https), `git` (ssh, `git://`, or an scp-like `user@host:path` address), `file` (a `file:` URL or a path on this computer), or `local` or `meta` for the hooks a configuration defines itself or pre-commit's own checks |
| `repo_host` | the host the repository is fetched from, with a port when it has one. Empty for `file`, `local` and `meta`. The rest of the location is never reported. A host whose dot-separated parts are all numbers is reported only as four decimal numbers from 0 to 255 with no leading zeros, such as `192.168.1.20`, because curl and the system resolver read `127.1`, `0x7f.1` or `10.0.0.010` as a different spelling of an IPv4 address (`10.0.0.010` is `10.0.0.8`). Any other all-number host is left empty and counted in `values_dropped`, as a host in uppercase is |
| `rev` | the revision a configuration pins, as written, or the revision pre-commit fetched into the cache, as git names it. Empty for `local` and `meta`, and on a cache row whose FETCH_HEAD does not record one |
| `commit_id` | on a cache row, the commit the clone checked out, 40 or 64 lowercase hex digits. Empty on a configuration row |
| `language` | on a configuration row, the `language` the configuration writes for the hook, as written (`system` and `script` included), empty when it takes the hook repository's. On a cache row, the language of the hook environment |
| `language_version` | the `language_version` a configuration writes, or the version in a hook environment's directory name, such as `python3.12`, `default` or `system` |
| `source` | `config` for a configuration's hook, `cache` for a hook repository in pre-commit's cache |
| `cache_path` | on a cache row, and on a warning row about one clone, the clone's directory |
| `project_path` | the absolute path of the project directory, or on a cache row and a warning row about one clone the clone's directory, the same as `cache_path`, or on a warning row about pre-commit's cache directory as a whole that directory. Empty on a warning row about the user rather than one project or clone |
| `user` | the account name, as osquery's `users` table reports it: the account whose recorded projects or cache led to the row, and the column a `user` constraint narrows the scan by |
| `uid` | matches the `uid` of core osquery's per-user tables, for `JOIN users USING (uid)` (see "Joining with `users`"). On Windows it is only the last part of the SID, which two accounts can share |
| `user_id` | the whole SID on Windows, where `uid` is only its last part, and the uid on macOS and Linux. Empty when it is in neither form |
| `scan_complete` | `1` (yes) when the row's own files were read in full with nothing left out, and `0` (no) otherwise, and on every diagnostic row |
| `warning` | empty on a hook row. On a diagnostic row, a fixed sentence for the kind of problem, followed in brackets by whichever details apply (`count=`, `limit=`, `line=`, `reason=` or `source=`), and prefixed with `.pre-commit-config.yaml:`, `.git/FETCH_HEAD:` or `.git/HEAD:` and a space when the problem is in that file |

### Column order

The columns run in the order the other project tables use: the hook and the repository and revision a hunt filters on, what it runs with, where it was found, the user it was found for, and whether the row's files were read in full. `SELECT *` and fleet consoles show columns in declared order, so the values a query filters on come first and `warning` comes last.

### What `scan_complete` means

`scan_complete`, like every yes-or-no column in this table and in core osquery, is an INTEGER: `1` means yes and `0` means no. Every diagnostic row reads `0`.

- On a configuration row, `scan_complete = 1` means the table read that project's `.pre-commit-config.yaml` to the end and left nothing in it out. A hook or value dropped or left undecided by merge order, a file past the hook cap, or the query's row cap, byte cap, time budget or cancellation stopping partway through the project makes it `0`.
- On a cache row, `scan_complete = 1` means the clone's directory was listed in full, its FETCH_HEAD and HEAD were read in full when it has a FETCH_HEAD, and no value was dropped. A directory for `repo: local` hooks has no FETCH_HEAD, so neither file is read for it: pre-commit 3.0.0 and later create it with no `.git`, and pre-commit 2.x created it with a `.git` and no fetch, whose HEAD is not read either (see [pre-commit's cache](#pre-commits-cache)). A clone with a `.git` whose git files are missing, unreadable or not in git's form, or a directory with neither `.git` nor `setup.py`, lists nothing, and has only a warning row with its `cache_path`. A FETCH_HEAD whose revision or location cannot be reported still lists the clone, without that value.

A file that is not a configuration pre-commit loads is `precommit_config_malformed`: it lists no hook, so the project has only that warning row. A file that one PyYAML version loads and the other refuses is the same with `precommit_merge_order_ambiguous`. A file with a byte order mark anywhere but its very first character is the same with `precommit_config_byte_order_mark`. A file with a YAML tag, a directive or a tab outside a comment or a quoted scalar, or with YAML that yaml.v3 reads differently from libyaml or that PyYAML's two loaders read differently, is the same with `precommit_config_unreadable_yaml`. A project with no configuration, and an account with no cache, have no rows at all.

`scan_complete` does not describe the user's other projects or the cache as a whole. A problem finding a user's projects is reported as a warning row for that user, with `project_path` empty, and a problem listing the cache as a warning row with the cache directory as `project_path`. Neither changes the rows that were read. So a user's inventory is complete when that user has no warning rows other than the descriptive ones (`project_outside_home`, `project_remote_origin`, `project_path_malformed`, `project_in_cloud_storage`, `project_on_network_filesystem`, `project_on_userspace_filesystem` and `workspace_records_older`), which describe what the table reads rather than something it failed to read.

Every descriptive sentence starts with "recorded project", and no other sentence does, so one predicate separates them. The users with an incomplete inventory, in a query with no `project_path` constraint, are:

```sql
SELECT DISTINCT user FROM precommit_hooks
WHERE warning != '' AND warning NOT LIKE 'recorded project%';
```

### How a value is checked

A configuration is parsed as YAML with `gopkg.in/yaml.v3`, then read as pre-commit 4.7.0 reads it: the file read as text, so a CR LF or a lone CR is a line feed, a single leading byte order mark is dropped, as libyaml's reader drops it, a file with any other byte order mark lists nothing, as described below, and one document loaded with PyYAML's safe loader (`pre_commit/yaml.py`) and checked against `CONFIG_SCHEMA` in [`pre_commit/clientlib.py`](https://github.com/pre-commit/pre-commit/blob/65bb884a567e8be6adc51e8bfbcf26f708eb35a2/pre_commit/clientlib.py#L465-L551). A value pre-commit requires to be a string must be one PyYAML constructs as a Python `str`: quoted, or a plain scalar that none of PyYAML's implicit resolvers claims as a boolean, number, null or timestamp ([`resolver.py` at PyYAML 6.0.3](https://github.com/yaml/pyyaml/blob/6.0.3/lib/yaml/resolver.py)). So an unquoted `rev: 1.0` or `rev: yes` is refused, as pre-commit refuses it. A file with a YAML tag, a directive or a tab outside a comment or a quoted scalar is withheld, as described below, so every node is typed as PyYAML types an untagged node. The document is constructed as PyYAML's `SafeConstructor` constructs it, in the same order: `construct_document` fills mappings and sequences level by level, in the order it first reaches them, and constructs a node reached again through an alias only once. `flatten_mapping` is followed step for step, so merge keys give the pairs PyYAML gives, a mapping that merges itself directly or through others included. A merge key is a plain `<<` or an alias to one, its value is only flattened, and a repeated key takes its last value. A `=` key is retagged as a string when its mapping is flattened, so an alias to it is a string only where PyYAML constructs the alias after that. Each scalar is typed once and checked once, however many aliases or merge keys name it, as PyYAML constructs an anchored node once: its tag is resolved by the implicit resolvers' patterns the first time it is reached, and the result is kept for that node. A plain scalar whose first character no resolver is registered for is a string, which takes no pattern and no constructor check, so no result is kept for it. So the work a file costs through aliases and merge keys is the pairs the work budget below counts, each a few table lookups, and each distinct repository location is read as a kind and a host once, and each distinct hook id, revision and language version checked once, however many hooks name it. A value longer than its check accepts, a location longer than 2,048 bytes included, is refused from its length before it is looked up, so a long value many hooks name is not hashed again for each. Deleting a merge key costs the same however many pairs follow it.

**Byte order marks after the first.** cfgv reads the file as UTF-8 text and keeps every byte order mark (U+FEFF) in it. libyaml 0.2.5, which PyYAML's CSafeLoader uses, drops one mark at the very start of the file, and this table drops it too. libyaml reads any other mark as a column it skips at the start of a line between tokens and as an ordinary character everywhere else, which yaml.v3 3.0.1 does not reproduce: its `is_bom` looks at the start of its read buffer instead of the character being read. Real configurations do not contain such a mark, so this table does not try to read one. Before any YAML is parsed, after the file is checked as UTF-8, the leading mark dropped and CR LF and CR read as LF, the text is searched once for another mark. When there is one, the file lists nothing and is reported as `precommit_config_byte_order_mark`, with `count=` the number of marks after the leading one and `line=` the line of the first, a NEL, LS or PS counted as a line break, as libyaml counts it. Such a file is never reported as malformed and never lists a hook, whether libyaml would load it, refuse it or read the mark as text.

PyYAML 6.0.3 and 6.0.4 construct merge keys differently, and a fresh pre-commit install gets 6.0.4, while an existing one can still have 6.0.3. `flatten_mapping` is the only constructor code that changed between the two ([the 6.0.3 to 6.0.4 comparison](https://github.com/yaml/pyyaml/compare/6.0.3...6.0.4)), and libyaml, which pre-commit's loader uses when PyYAML has it, only parses: both loaders construct with the same Python code. 6.0.3 collects the mappings of a merged sequence in reverse, so the first mapping that writes a key wins. 6.0.4 collects them in order and skips a merged pair whose key is the same Python object as an earlier merged pair's key: the string of a scalar key, or the pair list of a mapping key, which `flatten_mapping` replaces with a new list each time it merges pairs into that mapping. CPython shares one object for the empty string and for each one-character string below U+0100, and an alias names the same key node, so the first mapping wins for such keys and the last wins for every other key. This also changes a mapping that merges one mapping which has merges of its own, for those short keys. So a file with a merge key is constructed twice, once as each version constructs it, and read in both:

- Where both versions give a value with the same text, the hook is listed as usual. This includes a key the hook or `repos` item writes itself, which wins over merged keys in both versions, merged mappings that all write the same value, and a key this table does not read. A key that only one merged mapping writes once, and a key that two separate merge keys in one mapping write, where the later wins in both, agree too, except for a key that 6.0.4 counts as one object with an earlier merged pair's key, as above: there 6.0.4 keeps the earlier value and 6.0.3 the later, so they can disagree. For the keys this table reads, that happens only when an alias names the key, as in `{<<: {&k language: python}, <<: {*k : node}}`.
- Where they give different values, the value is undecided, and the file is counted in `precommit_merge_order_ambiguous` and its rows read `scan_complete = 0`. A hook whose `id` or `rev` is undecided, or that one version lists and the other drops, is not listed, because those values say which hook it is, as with `entries_dropped`. A `repos` item or top-level mapping whose `hooks` or `repos` sequence is undecided lists none of its hooks, unless both sequences list the same hooks, those past the 2,000-hook limit compared too, and each hook of the longer one is counted, those past the 2,000-hook limit included. When either sequence goes past the 2,000-hook limit, the file also gets `entries_truncated`, because the configuration lists more hooks than the table reads. A `language`, `language_version`, `repo_kind` or `repo_host` that is undecided is left out of a row that is still listed, as with `values_dropped`, so the hook's other columns are still reported. The repository location is compared by the kind and host it reports, so two locations on the same host agree.
- Where one version loads the file and the other refuses it, for example because only one version's merged `language` is one pre-commit knows, or because 6.0.4 skips a merged pair that 6.0.3 constructs and refuses, nothing is listed from the file, with one `precommit_merge_order_ambiguous` row. Where both refuse it, the file is `precommit_config_malformed`.

PyYAML has the regression open as [yaml/pyyaml#953](https://github.com/yaml/pyyaml/issues/953) and [yaml/pyyaml#1013](https://github.com/yaml/pyyaml/issues/1013). Once a PyYAML release restores one order for every key, this table can follow that release alone and report these values again.

| Checked | Rule | Failing is |
| --- | --- | --- |
| the file | at most 128 KiB, UTF-8, one YAML document, and anywhere in the document: no anchor defined twice, every scalar PyYAML constructs accepted by its `SafeConstructor` for the tag its implicit resolvers give it, so a plain `2024-02-30` and a decimal integer longer than CPython's default 4,300 digits are refused, a `=` or `<<` only as a mapping key, no mapping or sequence as a mapping key, and a merge key's value a mapping or a sequence of mappings. Then a top-level mapping with a `repos` sequence, and only string keys in the top-level mapping and each `repos` item, merged keys included, because `warn_unknown_keys_root` and `warn_unknown_keys_repo` in `pre_commit/clientlib.py` raise `TypeError` for any other | the file: `precommit_config_malformed` or `source_too_large`, and nothing is listed from it |
| each `repos` item | a mapping with a string `repo`, for a hook repository a string `rev` and for `local` and `meta` no `rev`, and a `hooks` sequence | the file |
| each hook | a mapping with a string `id`. For `local`, string `name` and `entry` and a `language`. For `meta`, an `id` of `check-hooks-apply`, `check-useless-excludes` or `identity`, no `entry`, and a `language` of `unsupported` if any. A `language`, when written, one pre-commit knows, and a `language_version`, when written, a string | the file |
| `hook_id` | a letter or digit, then letters, digits, `.`, `_`, `+` and `-`, at most 128 bytes. pre-commit loads an empty id, written `id: ''`, because `cfgv.check_string` accepts any string, and this grammar fails it, so the entry is counted rather than listed with an empty `hook_id` that reads like a withheld one. | an entry |
| `rev` | a letter or digit, then letters, digits, `.`, `_`, `/`, `+` and `-`, with no `..`, `//` or trailing `/`, at most 128 bytes, so an empty `rev`, which pre-commit accepts, fails | an entry on a configuration row, and a value on a cache row |
| the repository location | read as a kind and a host. The kinds are http and https (`remote`), ssh, git, `git+ssh` and `ssh+git` or an scp-like address (`git`), and a `file:` URL or a path (`file`), which on Windows includes a drive and a colon followed by a path Windows accepts, as git for Windows reads it (`url_is_local_not_ssh` in `connect.c`, with `win32_has_dos_drive_prefix` and `is_valid_win32_path`). git checks for a URL and a remote helper first (`transport_get` in `transport.c`, `parse_connect_url` in `connect.c`), so `c://host/repo` and `c::hooks` name the remote helper `git-remote-c` there and have neither kind nor host. git for Windows takes any one character as the drive, but only an ASCII letter names a drive Windows has, so a location whose drive is another character, such as `1:hooks`, `é:hooks` or a NUL, has neither kind nor host and is counted. After a letter, the path is refused when a component is a reserved device name such as `con` or `nul.txt`, ends in a space or a period, or contains `:`, `<`, `>`, `"`, `|`, `?`, `*` or a control character, which makes the location an scp-like address with neither kind nor host, as described below. git does not take `\` as a separator there, so a UNC path such as `\\server\share\hooks` is a path because it has no colon, and `\\server\share:x` is an scp-like address. Outside Windows git reads a drive letter and a colon, `c:/srv/hooks` included, as an scp-like address with that letter as the host. git refuses any location that starts with `rsync:` (`transport_get` in `transport.c`), and git versions differ in the prefixes they treat specially, so an scp-like address whose text before the first colon could be a scheme name, a letter or digit followed by letters, digits, `+` and `-` with no `.` or `@`, such as `rsync:host/repo`, `localhost:repo`, `c:hooks` or, on Windows, a drive and a colon followed by a path Windows refuses, has neither kind nor host and is counted. A host name with a `.`, as in `example.com:org/repo`, or a user and `@` is read as an scp-like address. Any other location with no `/` before its first colon, such as `.host:org/hooks` or `~host:org/hooks`, is an scp-like address too (`url_is_local_not_ssh` in git's `connect.c`), and one with no colon or a `/` before it is a path. The host is reported only for the forms whose host git, ssh and curl all read the same way, and any other form has no host and is counted. In an scp-like address the host is the text before the first colon (`parse_connect_url` in git's `connect.c`). In an `ssh`, `git+ssh`, `ssh+git` or `git` URL it is the text after the `://` up to the first `/`, and a port after its colon is the port git uses (`get_host_and_port`). In an `http` or `https` URL it is the text after the `://` up to the first `/`, `?` or `#`, as curl reads it. That text must be an optional user and `@`, the host, and an optional port. The user is letters, digits, `.`, `_` and `-`, not starting with `-`, and only an `http` or `https` URL can have a password after it, in letters, digits, `.`, `_`, `~` and `-`. The port is one to five digits with no leading zero. So `git@example.com:org/repo` and `ssh://git@example.com:2222/org/repo` have the hosts `example.com` and `example.com:2222`, while each of these has no host: a second `@` or a `#` in the user, as in `alice@corp.com@example.com:org/repo` or `ssh://git#build@example.com/repo`, an empty user or host, as in `:org/repo`, a password in an ssh URL, an empty, signed or zero-padded port, as in `ssh://host:/repo` or `ssh://host:022/repo`, a `git://` URL with a user, as git connects to `git@example.com` as a host name, and an `ssh` or `git` URL with no `/` after the host, which git refuses. git decodes every `%` escape in an `ssh` or `git` URL before it reads the host (`url_decode`), so such a URL with a `%` anywhere has no host, and in an `http` or `https` URL a `%` before the path withholds the host too. git also removes a `[` at the start, or after the first `@[` anywhere in the location, and the `]` that closes it (`host_end`), so an scp-like address or an `ssh` or `git` URL with a bracket anywhere has no host, `[git@example.com:2222]:org/repo` and IPv6 addresses included. git refuses an scp-like address with `://` in it, as it reads the text before the `://` as a scheme, so such an address has neither kind nor host. The host is a lowercase DNS name or a dotted-decimal IPv4 address with an optional port from 1 to 65535, each label at most 63 bytes. A location is read as a URL only when the text before its first colon is a scheme as git reads one, a letter or digit followed by letters, digits, `+`, `.` and `-`, and `//` follows that colon (`is_url` in git's `url.c`), so `vendor/hooks://repo` is a path. A scheme, or nothing, followed by `::` names a git remote helper (`transport_get` in git's `transport.c`): `https::` or `http::` followed by an `http` or `https` URL is read as that URL, and any other has neither kind nor host, `::https://host/repo` and a second helper prefix after the first, as in `https::https::https://host/repo`, included. `https::https://host/repo` is read as `https://host/repo`, because git passes the text after the first `::` to `git-remote-https` (`remove_ext_force` in git's `transport-helper.c`). A scheme is matched as written, as git matches it, so `HTTPS://host/repo` names a remote helper `HTTPS` and has neither kind nor host. An empty location, one longer than 2,048 bytes, one with a NUL, which Python refuses in the `git` command pre-commit runs, or a URL in another scheme has neither kind nor host, and a host that fails its check, in another case or an IPv6 literal is left out with the kind still reported. A location in one of the forms above with a user name other than `git`, an `http` or `https` password, a `?` after the `://` or a known credential format still reports its kind and valid host, because neither contains the secret, and is counted | a value |
| `language_version` | when written, a letter or digit, then letters, digits, `.`, `_`, `+` and `-`, at most 64 bytes, so a path, which pre-commit accepts for Python, and an empty value are left out | a value |
| `commit_id` | 40 or 64 lowercase hex digits | the clone: `precommit_git_file_malformed` |
| any of the above | contains a known credential format, such as `ghp_` followed by thirty-six characters or an AWS access key id | the same as for the value |
| hooks in one file | at most 2,000 listed, with the rest still checked, so a later hook pre-commit refuses still makes the file `precommit_config_malformed` | `entries_truncated` |
| work in one file | at most 262,144 repository and hook mappings visited and 1,048,576 pairs constructed, flattened or compared, counted through aliases and merge keys, and merge keys followed at most 256 deep at once. A file with a merge key is constructed and read for both PyYAML versions, and the pairs are counted for each version, while the mappings visited are counted once for both | `entries_truncated` with the limit reached, and nothing is listed from the file, because the part not checked can make pre-commit refuse it |

An entry that fails is a hook left out and counted in `entries_dropped`. A value that fails is left out of a row that is still listed and counted in `values_dropped`. A value that depends on PyYAML's merge order is left out, or its hook is, and counted in `precommit_merge_order_ambiguous`. Any of these marks the row `scan_complete = 0`.

The table checks the parts of the schema it reads and the keys each kind of entry requires. A configuration that pre-commit refuses for another key, such as `fail_fast: maybe`, an `args` that is not a list, or a `minimum_pre_commit_version` above the installed pre-commit, is still listed. yaml.v3 and libyaml, which pre-commit's loader uses, can disagree on a document that is not valid YAML, and PyYAML's pure-Python loader, which pre-commit uses when PyYAML has no libyaml, can disagree with both. Tags, directives and tabs are where they disagree most, and a pre-commit configuration needs none of them, so a file with any of these lists nothing and is reported as `precommit_config_unreadable_yaml`, with `count=` the places and `line=` the first, never as malformed:

- a tag: a `!` at the start of the file or after white space, a line break, `[`, `{`, `,` or `:`, outside a comment and a quoted scalar, such as `!!str x`, `id: !` or `[!, x]`. When yaml.v3 loads the file, any node it gives a tag is one too.
- a directive: any line that starts with `%`, such as `%YAML 1.1` or `%TAG ! tag:x`, wherever it is.
- a tab outside a comment and a quoted scalar, such as `repo:<tab>local`.

A comment is a `#` at the start of a line or after white space, to the end of its line. When yaml.v3 loads the file, its quoted scalars are found from yaml.v3's nodes, and a `!` after the first character of a plain scalar on one line, as in `sys_platform != 'win32'` or `name: say hi !`, is text. A `!` in a quoted scalar, as in `entry: bash -c '! grep x'`, is text too. The check is one pass over the text, which reads a block scalar and a plain scalar over more than one line as if they were outside a scalar, so a tab in one, a `!` in one at the start of a line or after white space, as in `echo hi !`, or a quoted line that starts with `%`, withholds the file too. A `!` after another character in one, as in `echo hi!`, is text and the file is listed. Some files that pre-commit loads with one or both of its loaders, and some that it refuses, are withheld this way.

When yaml.v3 loads the file, two more forms withhold it the same way, as `precommit_config_unreadable_yaml`:

- a plain scalar in a flow collection that ends with `:`, as in `{id: h, extra: b:}`, `{id: h, extra:}` or `[b:, c]`. yaml.v3 ends a plain scalar at a `:` only before white space or a line break, so it reads `b:` as the string `b:` and `extra:` as a key. libyaml refuses a `:` before `,`, `?`, `[`, `]`, `{` or `}` in a flow plain scalar (`found unexpected ':'` in `yaml_parser_scan_plain_scalar`), and PyYAML's pure-Python loader ends the scalar before the `:`, refusing `{id: h, extra: b:}` and reading `{id: h, extra:}` as `extra: None`.
- a block scalar header followed by `#` with no space, as in `entry: |#comment` or `>-#c`. yaml.v3 and libyaml read the `#` as a comment, and the pure-Python loader refuses it (`expected chomping or indentation indicators`).

A file yaml.v3 loads is first checked for an anchor defined twice and for `\'` in a double-quoted scalar, which both of PyYAML's loaders refuse, so the file is `precommit_config_malformed` whatever else it has. yaml.v3 reads `\'` as `'` and libyaml refuses it (`yaml_parser_scan_flow_scalar` in `scanner.c`), and it is found by reading each double-quoted scalar's source once from its opening quote, after any anchor and comments before it, to its closing quote.

When yaml.v3 refuses the file, a quoted scalar is taken to start at a quote after white space, a line break, `[`, `{` or `,`, and the file is checked for the text above. Then it is checked for text yaml.v3 refuses and one of PyYAML's loaders reads:

- two escapes in a double-quoted scalar. yaml.v3 refuses `\/`, which libyaml 0.2.5 and the pure-Python loader both read as `/`. libyaml and yaml.v3 refuse a `\u` or `\U` escape of a UTF-16 surrogate, from U+D800 to U+DFFF, which the pure-Python loader reads as that code point. Each such escape whose backslash is not itself escaped is rewritten with the same length as one all three read, `\/` as `\\` and a surrogate's digits as those of a space, which is plain text outside a double-quoted scalar too.
- in a flow collection, a `?` after a character other than white space, a line break, `[`, `{`, `,` or `:`, as in `args: [https://example.com/?a=b]`. yaml.v3 and the pure-Python loader end a plain scalar at a `?` in a flow collection and then refuse the file, and libyaml keeps the `?` in the scalar and loads it. Each is rewritten as `x`.
- in a flow collection, a `:` followed by `[` or `{`, as in `{id: h, x:[1]}`. libyaml and yaml.v3 refuse it, and the pure-Python loader reads it as `x: [1]`. A space is added after each.

Outside comments and quoted scalars, a `[` or `{` at the start of the file or after white space, a line break, `[`, `{`, `,` or `:`, or one inside a flow collection, opens a flow collection, and a `]` or `}` inside one closes it. All the rewrites are made at once, so yaml.v3 reads the file once more at most. Text in a comment or a scalar can look like an escape, so the places count only when yaml.v3 then loads the rewritten file and it has no `\'` escape. Then `count=` is the escapes inside a double-quoted scalar, or every escape when none is found inside one, plus the `?` and `:` rewritten. Any other refusal by yaml.v3 is `precommit_config_malformed`. A float too large for a double is infinity, as in Python. A float with more than 174 colon-separated base-60 parts is refused, because PyYAML multiplies the first part by 60 to the power of the parts after it, and Python raises `OverflowError` converting that integer to a float.

### Warning codes

Every warning row contains one sentence from a fixed list in `warnings.go`, followed by details in brackets, such as `[count=4]` or `[reason=denied]`. The code names below are the identifiers this documentation and the source use. The column reports the sentence, so a query selects a kind of warning with `LIKE` on the sentence's opening words, or on a file prefix. Every warning row reads `scan_complete = 0`.

**About the project's configuration.** `project_path` names the project, and the sentence starts with `.pre-commit-config.yaml:` and a space. That project's hook rows read `scan_complete = 0`.

| Code | Sentence | Details |
| --- | --- | --- |
| `source_unreadable` | this pre-commit configuration could not be read, so what it records is missing from this project's rows | `reason=`, the failure class |
| `source_too_large` | this pre-commit configuration is larger than the limit this scan reads, so what it records is missing from this project's rows | `limit=`, in bytes |
| `source_link_refused` | this pre-commit configuration is a symbolic link this scan did not follow, so what it records is missing from this project's rows | none |
| `project_read_refused` | a pre-commit configuration in a recorded project was refused by a safety check rather than being absent, so it exists and was deliberately not read | `reason=hard_link` or `reason=owner_mismatch` |
| `source_userspace_filesystem` | a pre-commit configuration in a recorded project is on a filesystem implemented in userspace, where a read may fetch its contents on demand, and was not read | `count=1` |
| `precommit_config_malformed` | this .pre-commit-config.yaml is not a configuration pre-commit loads, so none of its hooks are listed | `line=`, the line of the node that decided it, when there is one and it does not depend on the Python release |
| `entries_dropped` | hooks in this configuration have an id or a revision outside the grammar this table reports, longer than it reports, or containing a known credential format, and are not listed | `count=` |
| `values_dropped` | values in this file or cached hook repository, a repository location, a revision or a language version, are outside their grammar, longer than this table reports, contain something that could be a credential, or are a repository location in a form whose host this table does not read, so they are not reported and the rows are listed without them | `count=` |
| `entries_truncated` | this configuration lists more hooks or names its entries through more aliases or merge keys than this scan reads, so hooks past the hook limit are not listed, and past a work limit none are | `limit=`: 2000 for the hook limit, or the work limit reached, 262144, 1048576 or 256 |
| `precommit_merge_order_ambiguous` | this configuration takes a value from more than one mapping a YAML merge key (<<) names, and PyYAML 6.0.3 and 6.0.4 choose different ones, so a hook whose id, revision or hooks list depends on that is not listed, a language, language version or repository kind or host that depends on it is left out of the hook's row, and when one version loads the file and the other refuses it, no hook is listed | `count=`, the hooks not listed or listed without a value, or none when the file lists nothing |
| `precommit_config_byte_order_mark` | this configuration has a byte order mark after its first character, which this table does not read, so none of its hooks are listed | `count=`, the marks after a leading one, and `line=`, the line of the first |
| `precommit_config_unreadable_yaml` | this configuration uses YAML that this table's parser reads differently from pre-commit's, that pre-commit reads differently depending on whether PyYAML has libyaml, or a YAML tag, a directive or a tab outside a comment or quoted text, which a pre-commit configuration does not need, so none of its hooks are listed | `count=`, the places, and `line=`, the line of the first |

**About pre-commit's cache.** A row about the cache directory, the three `precommit_cache_` codes, has that directory as `project_path` and an empty `cache_path`. A row about one clone has the clone's directory as both `project_path` and `cache_path`, and the rows about a git file start with `.git/FETCH_HEAD:` or `.git/HEAD:` and a space. Nothing is listed from a clone whose git file is missing, unreadable or not in git's form. A clone with another finding, a `values_dropped` row about `.git/FETCH_HEAD` included, is still listed and reads `scan_complete = 0`.

| Code | Sentence | Details |
| --- | --- | --- |
| `precommit_cache_unreadable` | pre-commit's cache directory could not be listed, or is in a cloud storage provider's folder or on a network or userspace filesystem this account's home is not on, so the hook repositories it contains are not listed | `reason=`, the failure class, or where the directory is stored: `cloud_placeholder`, `network_filesystem` or `userspace_filesystem` |
| `precommit_cache_links` | entries in pre-commit's cache directory are symbolic links, which this scan does not follow, so what they contain is not listed | `count=`, the links named as a clone |
| `precommit_cache_truncated` | pre-commit's cache directory has more entries than this scan reads, so hook repositories past the limit are not listed | `limit=` |
| `precommit_clone_unreadable` | this hook repository in pre-commit's cache could not be listed, or is in a cloud storage provider's folder or on a network or userspace filesystem this account's home is not on, so nothing of it is listed | `reason=`, the failure class, or where the directory is stored: `cloud_placeholder`, `network_filesystem` or `userspace_filesystem` |
| `precommit_clone_incomplete` | this hook repository in pre-commit's cache has more entries than this scan reads, symbolic links, a hook environment whose install state this scan cannot read, or a hook environment in a cloud storage provider's folder or on a network or userspace filesystem this account's home is not on, so hook environments in it, and what it was cloned from, may not be listed | `count=`, the symbolic links named as a hook environment directory, when there are any, and `limit=` when the listing stopped at its cap. Neither for an environment whose install state was not read. `reason=` for a hook environment directory not read because of where it is stored, `cloud_placeholder`, `network_filesystem` or `userspace_filesystem`, or because the check of where it is stored failed, the failure class, such as `denied`, one row for each |
| `precommit_git_file_missing` | this file, which pre-commit's clone of a hook repository writes, is missing, so nothing of this hook repository is listed | none |
| `precommit_git_file_unreadable` | this file, in a hook repository in pre-commit's cache, could not be read, was refused by a safety check or is larger than this scan reads, so nothing of this hook repository is listed | `reason=`, the failure class, and `limit=` for a file over the cap |
| `precommit_git_file_malformed` | this file is not in the form git writes it, so nothing of this hook repository is listed | none |
| `precommit_git_reftable` | this hook repository keeps its refs in git's reftable format, which this scan does not read, so the commit it has checked out is not reported | none |
| `values_dropped` | values in this file or cached hook repository, a repository location, a revision or a language version, are outside their grammar, longer than this table reports, contain something that could be a credential, or are a repository location in a form whose host this table does not read, so they are not reported and the rows are listed without them | `count=`: about `.git/FETCH_HEAD`, a revision or location, and with no prefix, a language version in an environment directory name |

**About finding the user's projects.** `project_path` is empty. Hook rows are unchanged, except that the project a `_during_home` code stopped partway through reads `scan_complete = 0`.

| Code | Sentence | Details |
| --- | --- | --- |
| `project_list_unreadable` | the list of projects this client records could not be read, so those projects are not listed | `source=`, the client's list (`claude_json`, `codex_toml` or `jetbrains_recent`), with `reason=`, the failure class, when the file could not be read, `count=` for unreadable or unfamiliar JetBrains lists, and nothing more when `~/.claude.json` or `~/.codex/config.toml` could not be parsed |
| `project_list_truncated` | the list of projects this client records was longer than this scan will follow, so projects past the limit were not inspected | `count=`, `limit=`, and `source=jetbrains_recent` when the JetBrains product directories were capped, and no source when the 1,000-project cap across every client was reached |
| `project_directory_unreadable` | project directories this account recorded could not be opened, so their pre-commit configurations were not read | `count=`, `reason=`: one row per reason, such as `denied` for a directory macOS protects when `osqueryd` lacks Full Disk Access |
| `workspace_list_unreadable` | an editor's workspace list could not be read, so the projects it records are not listed | `reason=`, `source=`: `vscode_workspace`, `cursor_workspace` or `windsurf_workspace` |
| `workspace_list_truncated` | an editor's workspace list held more entries than this scan reads, so projects past the limit are not inspected | `count=`, `limit=`, `source=`: `limit=5000` for a `workspaceStorage` directory, `limit=100` for one `.code-workspace` file's folders, `limit=1000` for every workspace file's folders together |
| `workspace_record_unreadable` | workspace records exist and could not be read, so the projects they name are not listed | `count=` |
| `workspace_record_malformed` | workspace records could not be parsed, so the projects they name are not listed | `count=` |
| `appdata_undetermined` | the roaming application data location could not be determined for this account, so projects its editors record may not be listed; the conventional location was inspected instead | none |
| `appdata_redirected_outside_profile` | roaming application data for this account is redirected outside the profile, which is not inspected, so projects its editors record are not listed | none |
| `budget_exhausted_during_home` | the query budget was exhausted part way through this account, so some of its projects may not be listed | none |
| `cancelled_during_home` | the query was cancelled part way through this account, so some of its projects may not be listed | none |
| `row_limit_reached_during_home` | the query reached the number of hook rows this table returns part way through this account, so some of its hooks are not listed | `limit=` |
| `output_size_reached_during_home` | the query reached the number of bytes this table returns part way through this account, so some of its hooks are not listed | `limit=`, in bytes |

**About a `project_path` the query names.** Only a query with a `project_path` equality constraint gets these, one for each named path no row matches in the form the table reports. `project_path` contains the named path exactly as the query wrote it. A user's inventory is not described by them, so the incomplete-inventory query above is for a query with no `project_path` constraint. If the scan stops before it reads any account, because osquery cannot be reached, its `users` table cannot be read, or the query is cancelled first, that warning is reported once for each named path, with the path as the query wrote it as `project_path`, so the constraint does not filter it out. It does not say whether the path is inside any home.

| Code | Sentence | Details |
| --- | --- | --- |
| `project_path_not_published_form` | the project_path this query names is not written as project_path publishes it, an absolute path with no trailing separator and no . or .. component, so no row can match it and nothing was read for it | none. `user` is empty, or each user a `user` constraint names |
| `project_path_without_rows` | no hook row matches the project_path this query names, which is inside this account's home: the directory has no .pre-commit-config.yaml, or its configuration lists no hooks or was not read; if a client records the directory as a project, the same query without the project_path constraint shows any warning about it | none |
| `project_path_outside_scanned_homes` | the project_path this query names is not inside the home of any account this query scanned, so nothing was read for it | none. `user` is empty, or each user a `user` constraint names |

**About a user that was not scanned.** `project_path` is empty, and the user has no hook rows. The exception is `roster_account_unnamed`, which a constrained query receives under each user it asked about, whether or not that user was scanned, because the account the roster could not name may be any of them.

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
| `cancelled_before_home` | the query was cancelled before this account was scanned, so none of its projects are listed | none. when the query was cancelled before the roster was read, `user` is empty, or each user a `user` constraint names |
| `row_limit_reached_before_home` | the query reached the number of hook rows this table returns before this account was scanned, so none of its hooks are listed | `limit=` |
| `output_size_reached_before_home` | the query reached the number of bytes this table returns before this account was scanned, so none of its hooks are listed | `limit=`, in bytes |

**Descriptive: what the table reads.** `project_path` is empty. These describe the scope of the table, not a failure, so a user whose only warnings are these has a complete inventory.

| Code | Sentence | Details |
| --- | --- | --- |
| `project_outside_home` | recorded projects lie outside this account's home and were not inspected | `count=` |
| `project_remote_origin` | recorded projects are on another host rather than this filesystem and were not inspected | `count=` |
| `project_path_malformed` | recorded project locations were not usable absolute paths and were not inspected | `count=` |
| `project_in_cloud_storage` | recorded projects are stored with a cloud storage provider rather than on this machine's disk and were not read, so nothing was downloaded | `count=` |
| `project_on_network_filesystem` | recorded projects are on a network filesystem, unlike this account's home, and were not read, so nothing was read over the network | `count=` |
| `project_on_userspace_filesystem` | recorded projects are on a filesystem implemented in userspace, unlike this account's home, where a read may fetch their contents on demand, and were not read | `count=` |
| `workspace_records_older` | recorded project records older than the most recently used ones this scan reads were not inspected | `count=`, the records not read, summed across the directories one editor has, `limit=500` and `source=` |

## What reaches a column

Every column has a value from a closed set, an integer, a value checked against the hook id, revision, language version, host or commit grammar above, the account's name and identifiers as osquery's `users` table reports them, or a path. Each grammar is checked when the file is parsed and again when the row is reported.

- **The repository location** is reported as `repo_kind` and `repo_host` only. Its user information, path, query and fragment never reach a column, so a token in a location's URL is never reported, and neither is the repository's name.
- **The project path and the clone path** are the values with no grammar, because a user names their directories. Each is redacted for issuer token formats and for assignments whose option name announces a credential, and it is emptied unless it is absolute, clean and inside the home it was found in. `cache_path` is also emptied unless its last component is a name pre-commit gives a clone. A recorded project whose absolute path is longer than 1,024 bytes is counted in `project_path_malformed` and not read. A directory that a user names after an opaque secret still reaches `project_path`. The one exception is the three warning rows about a path a `project_path` constraint names, which contain that path as the query wrote it: it is the query writer's own text, not a byte any scanned account chose.
- **The grammars are not a guarantee against free text.** A hook id or a revision can still be an opaque string a user chose, and only the distinctive credential formats are dropped.
- **The warning column** contains a fixed sentence the table defines for each kind of problem, integers, values from closed sets, and a file-name prefix, which is `.pre-commit-config.yaml`, `.git/FETCH_HEAD` or `.git/HEAD`. No parser or filesystem error text reaches it, because that text can quote the file or the path.

## Containment and reads

Every file is read the way every file in this family of tables is: from the account's home down, one component at a time with symbolic links refused, with hard links and another account's files refused, with its size bounded, and without opening a file a cloud provider stores. [Containment and reads in the go_modules README](../go_modules/README.md#containment-and-reads) describes each rule, and they apply here unchanged:

- A recorded project outside the home is not read, and containment folds case on macOS and Windows.
- A `.pre-commit-config.yaml` that is a symbolic link is followed one hop on macOS and Linux when its target is a regular file in the same home. A link that is not followed, such as one to another account's file, a link to a link, or any link on Windows, is a `source_link_refused` row.
- A configuration another account owns is refused and reported as `project_read_refused` with `reason=owner_mismatch`, and a clone's git file another account owns as `precommit_git_file_unreadable`. A file owned by the home's account, or by root on POSIX or SYSTEM, Administrators or TrustedInstaller on Windows, is read. The account is identified by its uid on POSIX and by its whole SID on Windows.
- A cache directory, a clone or a hook environment directory in a cloud storage provider's folder, or on a network or userspace filesystem the home is not on, is not listed or read, as [Sources](#sources) describes.
- In the cache, nothing is followed through a symbolic link: not `~/.cache`, the cache directory, a clone, `.git` or an environment directory. A link in the cache directory named as a clone, `repo` and eight characters, is counted in `precommit_cache_links`, and a link in a clone named as a hook environment directory, such as `py_env-python3` or `py_env-`, in `precommit_clone_incomplete`. Any other link in either is not part of the cache inventory, such as a link a hook repository tracks, and is not counted, so it leaves the rows complete. A linked `.git` is a `precommit_git_file_unreadable` row about FETCH_HEAD, as described above. An environment's `.install_state_v2` is checked by opening it, without reading it, and its `.install_state_v1` is read, at most 64 KiB, only when `.install_state_v2` is absent or this table refuses to open it.
- A project in a cloud storage provider's folder, on a network or userspace filesystem the home is not on, or whose configuration's content a provider stores, is counted and not read, so reading never downloads or fetches over the network.

## Size caps

| What | Cap | When it is reached |
| --- | --- | --- |
| `.pre-commit-config.yaml` | 128 KiB | the file is not read, with a `source_too_large` row |
| hooks from one configuration | 2,000 | the rest of the file is checked and not listed, with an `entries_truncated` row, and the file's rows are incomplete |
| repository and hook mappings visited in one configuration, through aliases | 262,144 | nothing in the file is listed, with an `entries_truncated` row with `limit=262144` |
| pairs constructed, flattened or compared in one configuration, through aliases and merge keys, for each PyYAML version in a file with a merge key | 1,048,576 | as for the mappings visited, with `limit=1048576` |
| merge keys followed at once from one mapping | 256 deep | as for the mappings visited, with `limit=256` |
| entries in pre-commit's cache directory | 4,096 | entries past the cap are not read, with a `precommit_cache_truncated` row |
| entries in one clone's top directory | 4,096 | environments past the cap are not listed, with a `precommit_clone_incomplete` row, and the clone's rows are incomplete |
| entries in a Python environment directory with no install state | 4,096 | the environment is undecided, with a `precommit_clone_incomplete` row, and the clone's rows are incomplete |
| `.git/FETCH_HEAD` | 1 MiB | the clone lists nothing, with a `precommit_git_file_unreadable` row |
| `.git/HEAD` | 1 KiB | as for FETCH_HEAD |
| `.git/logs/HEAD` and a remote-tracking ref's log | 64 KiB each | `rev` is empty and counted in `values_dropped` |
| `.git/shallow` | 1 KiB | as for the logs |
| `.git/config` of a clone with no FETCH_HEAD | 64 KiB | the clone lists nothing, with a `precommit_git_file_missing` row about its FETCH_HEAD |
| `.install_state_v1` | 64 KiB | the environment is undecided and not listed, with a `precommit_clone_incomplete` row, and the clone's rows are incomplete |
| hook rows in one query | 50,000 | the user being read stops: the project it stops in keeps the rows that fit, marked incomplete, and no project after it is read. The cache is read after the projects and its rows count against the cap one clone at a time, as each project's do: when they do not all fit, the cache rows that fit are kept, a clone whose rows all fit keeps its own `scan_complete`, and the clone the cap cuts reads `scan_complete = 0`. The cache read stops once it has listed 50,001 rows of its own, one past the cap, partway through a clone if need be, so no clone or hook environment after that row is read. When the projects already used part of the cap, the cut comes before that: a clone read after the cut lists no row, and its warning rows are still returned, as every warning row is. A `row_limit_reached_during_home` row reports it, and each user after it gets a `row_limit_reached_before_home` row |
| bytes of hook rows in one query, each row measured as the table reports it, at the most it takes as a JSON object | 32 MiB | as for the row cap, reported as `output_size_reached_during_home` and `output_size_reached_before_home` |
| recorded projects per account, and the client lists | as in [go_modules](../go_modules/README.md#size-caps) | as in go_modules |

The YAML parser builds a tree of the whole document, and the construction keeps the tag of each scalar a resolver pattern types, which together take up to about 140 bytes of memory for each byte of the densest file a user could craft, so the configuration cap is lower than the lock file tables use. The pairs merge keys collect are also held in memory, at most the 1,048,576 the work budget allows, each counted before it is collected. Diagnostic rows are kept whatever the row and byte caps, so that a stopped scan still says what it missed.

## Query budget

One time budget covers every account in a query, set by `MACADMINS_EXTENSION_WALK_TIMEOUT` and 60 seconds by default. An account the budget does not reach gets a row saying so rather than no rows. The budget is checked before each list read, directory probe and file read, and it does not interrupt an operation already under way. In the cache it is checked before the storage check of the cache directory, of each clone and of each hook environment directory, and again after each storage check, before the listing or the read that follows it, before a clone's `.git` is opened, before its FETCH_HEAD, its `.gitmodules`, its `.git/logs/HEAD` and its HEAD are read, once before its `.git/shallow` and its remote-tracking ref's log or `.git/logs/refs` are read, before `setup.py` is looked for in a clone with no `.git` or no FETCH_HEAD, before `.git/config` is read in a clone with a `.git`, no FETCH_HEAD and `setup.py`, before an environment's `.install_state_v1` is read after its `.install_state_v2` was not found, and before a Python environment directory with no install state is listed. The cache is read after the projects, so a budget the projects use up leaves the cache unread, with a `budget_exhausted_during_home` row. A clone the budget stops before its git files or its `setup.py` are read has no rows. A clone the budget stops later lists the environments read so far, marked incomplete, no clone after it is read, and a `budget_exhausted_during_home` or `cancelled_during_home` row with an empty `cache_path` and `project_path` reports the stop.

## Accounts that share a home

Two accounts in osquery's `users` table can have the same home directory, such as `root` and `daemon` on macOS. The table scans a home once for each identity that has it, the projects and the cache together, and reports that scan's rows under every account with the same identity and home. [Accounts that share a home in the go_modules README](../go_modules/README.md#accounts-that-share-a-home) gives the details, which are the same.

## Narrowing by user

`WHERE user = 'alice'` reaches the table as an equality constraint and only that account is read. A query that mixes `=` with another operator on `user` reads every account and lets SQLite filter. A requested account that the roster does not contain gets an `account_not_in_roster` row. `user = ''` selects the rows that belong to no account, such as `accounts_home_unusable`, so it reads every account.

## Narrowing by project

`WHERE project_path = '/Users/alice/code/svc'` reaches the table as an equality constraint, and only the named directory is read. No client's list is read, so a project opened only from a terminal, which no list records, is listed when it is named. The cache directory is listed in each home that contains a named path, because pre-commit names each clone at random and the listing is the only way to find a named clone, and no clone the constraint does not name is opened. A home that contains none of the named paths is not opened. A named path goes through the checks a recorded project does: containment in the home, the 1,024-byte path cap, the storage checks, and the caps on rows and bytes.

- Only the reported form matches. SQLite still compares each row's `project_path` with the literal, so the literal has to be what the column reports: absolute, clean, with no trailing separator, using the roster's spelling of the home in its exact case, on Windows without a `\\?\` or `\\.\` prefix, and unchanged by redaction.
- A constraint that names a clone's directory, such as `project_path = '/Users/alice/.cache/pre-commit/repo1tmbqn9_'`, returns that clone's cache rows and warning rows. The named directory is also read as a project, so a hook repository with its own `.pre-commit-config.yaml` at its root, as many have, also lists `source = 'config'` rows, and `source = 'cache'` selects the cache rows alone. A constraint that names the cache directory returns the warning rows about it, and one that names neither returns no cache row.
- Rows about the user have an empty `project_path`, so a `project_path` constraint drops them. `project_path = ''` selects exactly those rows, so it reads every list and the cache, and SQLite drops every cache row, as each has a `project_path`.
- A finding about the named project's configuration keeps its `project_path`, so it is returned with the project's rows.
- A named path in the reported form that no row matches gets a warning row that contains the path exactly as the query wrote it, so the filter keeps it: `project_path_without_rows` under each account whose home contains the path and has no row at it, and `project_path_outside_scanned_homes` for any other path. A path not written in the reported form gets `project_path_not_published_form`. A path that redaction would change, or one longer than 1,024 bytes, gets no row and is not read for.
- Equality only, and all of it or none, as for `user`.

## Joining with `users`

Put this table first and join with `LEFT JOIN`, so the table is scanned once and every row is kept, including the diagnostic rows about no single account, which have no `uid`:

```sql
SELECT u.username, u.description, p.*
FROM precommit_hooks p LEFT JOIN users u USING (uid);
```

On Windows, join on the whole SID, which `user_id` has and osquery's `users` table reports as `uuid`:

```sql
SELECT u.username, u.description, p.*
FROM precommit_hooks p LEFT JOIN users u ON u.uuid = p.user_id;
```

## Example queries

Every project that pins a hook repository host at a revision an advisory names, and every cached clone of it:

```sql
SELECT user, source, project_path, cache_path, hook_id, rev, commit_id, scan_complete
FROM precommit_hooks
WHERE repo_host = 'github.com' AND rev IN ('v0.4.9', 'v0.4.10') AND source != '';
```

The revisions of one hook in use, by number of projects:

```sql
SELECT rev, COUNT(DISTINCT project_path) AS projects FROM precommit_hooks
WHERE source = 'config' AND hook_id = 'ruff-check'
GROUP BY rev ORDER BY projects DESC;
```

Hooks fetched from a host other than the expected ones, or from a path on the computer:

```sql
SELECT DISTINCT user, source, repo_kind, repo_host, rev FROM precommit_hooks
WHERE repo_kind IN ('remote', 'git', 'file') AND repo_host NOT IN ('github.com', 'gitlab.com');
```

Hook environments pre-commit installed, by language and version, which says which interpreters and toolchains hooks run with:

```sql
SELECT language, language_version, COUNT(*) AS environments FROM precommit_hooks
WHERE source = 'cache' AND language != ''
GROUP BY language, language_version ORDER BY environments DESC;
```

One project, including one no client recorded:

```sql
SELECT hook_id, repo_kind, repo_host, rev, language, scan_complete, warning FROM precommit_hooks
WHERE project_path = '/Users/alice/code/svc';
```
