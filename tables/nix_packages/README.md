# `nix_packages`

One row per store path that the manifest of a Nix profile lists, one row per profile's current generation, and one row per input that a project's `flake.lock` locks. It reads what Nix wrote and never runs `nix`, `nix-env` or a profile's activation script. Security uses it to find which computers have a vulnerable build installed in a profile and which projects pin a compromised nixpkgs revision, and IT and operations use it to see which nix-darwin, NixOS or home-manager generation is current on a computer.

Core osquery has no Nix reader. The table is registered on macOS and Linux only, because Nix has no native Windows install.

## What a row establishes

- A `profile` row records what the manifest of the profile's current generation lists. A package `nix-env` installed is not listed, because that profile's manifest is a Nix expression (see [Sources](#sources)).
- A `generation` row records which store path a profile's current generation link names. It does not say what that store path contains. The store database does, through osquery's automatic table construction (see [What the store database adds](#what-the-store-database-adds)).
- A `lockfile` row records what a `flake.lock` pins. `nix develop`, `nix run` and `nix build` fetch and evaluate these inputs on the developer's computer, and a dev shell's `shellHook` runs in the user's shell. A row is a candidate to confirm with Nix in that project, not proof that a build used the input.

## Sources

| `source` | Where | What is read |
| --- | --- | --- |
| `generation` | each profile in `~/.local/state/nix/profiles`, `/nix/var/nix/profiles`, `/nix/var/nix/profiles/system-profiles` and `/nix/var/nix/profiles/per-user/<user>` | the profile link and the generation link it names, never followed |
| `profile` | each profile in `~/.local/state/nix/profiles` and `/nix/var/nix/profiles/per-user/<user>` | `manifest.json` in the store path of the current generation, the manifest `nix profile` writes |
| `lockfile` | each recorded project's root | `flake.lock` |

Projects come from the lists that the VS Code family, JetBrains IDEs, Claude Code and Codex record, as in the [go_modules](../go_modules/README.md) table, which documents them. It never walks a directory tree.

A profile is a symbolic link `<profile>` beside generation links `<profile>-<N>-link`. An entry named in the generation link form, such as `work-1-link`, is read as a profile when another entry that is a symbolic link, such as `work-1-link-2-link`, is a generation of it, and as a generation link otherwise, including when that entry is a regular file. The profile link names the current generation link, written as that name alone, and the generation link names a store path such as `/nix/store/<hash>-profile`. `name` on a generation row is the profile's name, `generation` is `N`, and `version` is the version Nix derives from the store path's name, including a name such as `-1.0` whose package name is empty. `default_profile = 1` marks the profile Nix's profile scripts put on `PATH`, and `0` the account's other profiles in the same directory. The scripts take `~/.local/state/nix/profile` when `[ -e ]` finds it, and `~/.nix-profile` otherwise. The table takes `~/.local/state/nix/profile` whenever it is a symbolic link, and `~/.nix-profile` only when `~/.local/state/nix/profile` is absent, including when a directory on its path, such as `~/.local`, is a file. It reports `default_profile` only when the link it takes names, in one hop, a profile in the profiles directory it is reading, whose own link it reads as a generation link of that profile, and whose generation's store path opens. The link's target must be a clean absolute path, or a clean relative path with no `.` or `..` component, which is resolved against the link's directory, and must name the profile with the same case. In every other case `default_profile` is left out of every generation row of the account in that directory, counted in `values_dropped`, and the rows are incomplete: no user profile link, a link that is not a symbolic link or cannot be read, a target written another way, such as `profiles/./profile`, `missing/../profiles/profile` or `profiles/profile/`, a target in another directory, such as a link in the home or the account's other profiles directory, an entry whose own link names another profile or is not read, such as one past the profile cap, or a generation whose store path is missing or is a symbolic link.

The profiles in `/nix/var/nix/profiles` and `system-profiles` include `default` and the `system` profile that nix-darwin's `darwin-rebuild` and NixOS set. Their rows have no user and no `default_profile`, and their manifests are not read. A directory in `per-user` is attributed to the account in osquery's `users` table with the same name whose home the scan reads, and each profile in it only when that account owns the profile link. A directory of an account the scan skips, such as one that cannot log in or whose home is missing, is counted as not attributed. A regular file in `per-user`, such as a `README`, holds no profiles and is skipped, while a symbolic link there is counted or reported as a directory that cannot be read. An account with no uid in the `users` table owns none. The link's owner and target are read from the same open directory, and a link replaced between the two reads is a `nix_profile_dir_unreadable` row. Root's profiles are in `per-user/root`, and accounts from before Nix 2.14 moved profiles to the home have theirs there too.

Not read:

- `manifest.nix`, the manifest of a profile `nix-env` manages, which is a Nix expression. Such a profile has a generation row and a `nix_manifest_nix_unmodeled` row instead of package rows, whether `manifest.nix` is a file, including one that cannot be opened, or the symbolic link `nix-env` writes, which is checked and not followed. `std::filesystem::exists` in `src/nix/profile.cc` follows the link, so a link whose target names a path in `/nix/store` that is absent, such as a store path garbage collected, is no `manifest.nix`. A relative target is resolved against the generation's store path and the path cleaned. A target with `..` after a named component, which the kernel resolves through that component, a target ending in `/` or `/.`, which requires a directory, and a target outside `/nix/store`, a path that opens, or one that cannot be opened for another reason, such as a symbolic link on the way, are reported. A generation with neither manifest, such as a home-manager generation or one whose store path is a file, has a generation row only.
- The trees with no manifest: nix-darwin and NixOS `sw`, home-manager's `home-path`, and nix-darwin's `/etc/profiles/per-user/<user>`.
- A profiles directory set through `$XDG_STATE_HOME` or `$NIX_STATE_HOME`, which are the user's environment and which the table cannot see.

### What the project lists do not cover

- A project the user never opened in one of the clients above, unless a query names it with `project_path`.
- A `flake.lock` that is not at the project root.
- A recorded project outside the home, on another host, in a cloud storage provider's folder, or on a network or userspace filesystem the home is not on. Each is counted in a warning row and not read.

### What the store database adds

The store database `/nix/var/nix/db/db.sqlite` is Nix's own record of every valid store path and its references. A buildEnv refers to each package it links, so the references of the environments named `profile` (`nix profile`), `user-environment` (`nix-env` and nix-darwin's per-user packages), `system-path` (nix-darwin and NixOS) and `home-manager-path` (home-manager) list each one's direct store references, including in the environments this table does not list. These are references, not exactly the linked packages: a `nix profile` environment also refers to its inactive elements, which it does not link, and a `nix-env` environment to its manifest's store path. Read it with automatic table construction, renaming `path`, which ATC reserves:

```json
{
  "auto_table_construction": {
    "nix_env_members": {
      "query": "SELECT env.path AS env_path, member.path AS member_path, member.registrationTime AS registration_time FROM Refs JOIN ValidPaths env ON env.id = Refs.referrer JOIN ValidPaths member ON member.id = Refs.reference WHERE env.path LIKE '/nix/store/%' AND substr(env.path, 45) IN ('profile', 'user-environment', 'system-path', 'home-manager-path') AND substr(env.path, 44, 1) = '-'",
      "path": "/nix/var/nix/db/db.sqlite",
      "columns": ["env_path", "member_path", "registration_time"],
      "platform": "posix"
    }
  }
}
```

## Columns

| Column | Type | Rows | Value |
| --- | --- | --- | --- |
| `name` | TEXT | all | the package name from a store path's name on a profile row, as `nix profile list` derives it (the name ends at the first `-` not followed by a letter), the profile's name on a generation row, and the input's name on a lockfile row |
| `version` | TEXT | profile, generation | the rest of the store path's name |
| `source` | TEXT | all | `profile`, `generation` or `lockfile` |
| `profile` | TEXT | profile, generation | the name of the profile's link in its profiles directory, so the rows of two profiles in one directory can be told apart and a package row joined to its generation row |
| `element_name` | TEXT | profile | the element's key in a version 3 manifest. An empty key is left out and counted in `values_dropped` |
| `attr_path` | TEXT | profile, lockfile | the element's `attrPath`, or the input's path from the root with its names joined by `/` |
| `store_path` | TEXT | profile, generation | the store path |
| `active`, `priority` | INTEGER | profile | the element's `active` and `priority` |
| `generation` | BIGINT | generation | the current generation's number |
| `default_profile` | INTEGER | generation | `1` for the profile the user profile links put on `PATH` and `0` for the account's other profiles in its directory, left out when the link on `PATH` does not name, in one hop, a profile in the row's directory whose generation link and store path the table reads, and empty on a row from `/nix/var/nix/profiles` or `system-profiles`, which belongs to no account |
| `input_type` | TEXT | profile, lockfile | the fetcher type: `github`, `gitlab`, `sourcehut`, `git`, `hg`, `tarball`, `file` or `path` |
| `source_host` | TEXT | profile, lockfile | the host the input is fetched from, never the URL, and the default host Nix uses for a `github`, `gitlab` or `sourcehut` input that names none |
| `repo` | TEXT | profile, lockfile | `owner/repo` on a forge, left out and counted in `values_dropped` when either is empty |
| `rev`, `ref`, `nar_hash`, `last_modified` | TEXT, BIGINT | profile, lockfile | what the lock records; `ref` is the original's when the locked input has none, and a ref or NAR hash that contains a credential format is left out of a listed row and counted in `values_dropped`, with no other ref reported in its place |
| `relationship` | TEXT | lockfile | `direct` for an input the root node names, `indirect` otherwise |
| `is_flake` | INTEGER | lockfile | `0` for an input with `flake = false` |
| `source_file` | TEXT | profile, lockfile | `manifest.json` or `flake.lock` |
| `format_version` | INTEGER | profile, lockfile | the version the file declares |
| `project_path` | TEXT | all | the project on a lockfile row, and the profiles directory on a profile or generation row |
| `user`, `uid`, `user_id` | TEXT, BIGINT, TEXT | home and per-user rows | the account, as osquery's `users` table reports it |
| `scan_complete` | INTEGER | all | `1` when the row's own file, or its own links, were read in full with nothing left out, and `0` on every warning row |
| `warning` | TEXT | warning rows | a fixed sentence, prefixed with the file it is about |

### How the files are read

Every rule is taken from Nix 2.36.1.

- `flake.lock` follows `LockFile::LockFile` in `src/libflake/lockfile.cc`. Both `flake.lock` and `manifest.json` are read as nlohmann::json 3.12.0 reads them, which skips one UTF-8 byte order mark at the start of the file, so a file that starts with one is read as the same file without it. nlohmann::json also ends its input at the first NUL byte and reads nothing after it, so a file whose document is complete before a NUL is read as that document, and one whose NUL comes inside a string or before the document is complete is one Nix refuses. Version 7, the only version `LockFile::toJSON` writes, is listed. Versions 5 and 6, which Nix still reads, and a version written as a number with a fraction or an exponent, as a boolean, or as an integer outside 32 bits, which Nix converts to an `int`, list nothing and are a `nix_lockfile_version_unmodeled` row. Any other version is one Nix refuses. Only the nodes a string input reaches from the root are read, as Nix reads them, and a node only `follows` arrays name is not listed. Nix keeps an edge for each input, so a node that more than one input names is listed once for each, under that input's name and path, and its own inputs are followed from the shortest path that reaches it. Nix iterates `inputs` with nlohmann::json's `items()`, so an `inputs` array is read as inputs named by the members' indexes, and an `inputs` string as one input with an empty name, so a member that names a node, or such a string, gives an input whose name is outside the flake input form, which is counted in `entries_dropped`. An `inputs` number or boolean is one Nix refuses. A node's `parent` that is null is read as absent, as Nix reads it.
- Each input's `locked` and `original` attributes are checked against the fetcher their `type` names, in `src/libfetchers`: the attributes each fetcher allows, its value checks, and, for `locked`, `isLocked`, under which a git input with the revision of 40 zeros is not locked and a Mercurial one is. The table models a subset of each: a revision of 40 lowercase hexadecimal digits, a SHA-256 NAR hash in SRI form, a branch or tag name in a conservative form that libgit2 accepts, a forge input with the NAR hash Nix writes beside its revision, an indirect original with a ref, a revision or both, as `IndirectInputScheme` accepts, and a git, Mercurial, tarball or file URL written as `scheme://` with only the characters RFC 3986 allows in a URL, at most one `@` before the host, at most one `:` after the user information, and a port, when there is one, from 1 to 65535 written with no leading zero. A node with an `info` member, whose attributes Nix lays over `locked` for every version before it looks for `type`, is outside it too, whether or not `locked` names the type. Such a node is a file Nix refuses when `locked` is missing, when `locked` or `info` has an object, array or null value or array member, or when neither names a `type`. Nix reads `type`, `ref` and `dir` as strings and `revCount` and `lastModified` as integers in every input, whatever its type (`fixupInput` in `src/libfetchers/fetchers.cc` and `FlakeRef::fromAttrs`), and makes any JSON number an integer, so a reachable node whose `original`, or `locked` with `info` laid over it, gives one of these as a value of another JSON type is a file Nix refuses. A GitHub, GitLab or SourceHut input in `original`, `locked`, or `locked` with `info` laid over it, is a file Nix refuses too when `Input::fromAttrs` or `GitArchiveInputScheme::inputFromAttrs` (`src/libfetchers/github.cc`) refuses it: an attribute outside the forge's allowed attributes, `type`, `__final` and `dir`, including the index-named attributes of an `info` array, an `owner` or `repo` that is absent or not a string, a `rev` or `host` that is not a string, both a `ref` and a `rev`, a `host` with a character outside letters, digits, `.` and `-`, or a `rev` with no `:` or `-` prefix whose length is not 40, 32 or 28, which `Hash::parseAny` cannot read as SHA-1. A forge `ref` libgit2 refuses, and a `rev` of one of those lengths that does not decode, are inside the withheld class below. An input outside it is withheld and counted in `values_unchecked`, and the file's other rows are marked incomplete, since whether Nix accepts the file is not established.
- `manifest.json` follows the `ProfileManifest` constructor in `src/nix/profile.cc`. Versions 1, 2 and 3 are read, with a version in another form treated as for a lock file. Nix converts any number or boolean `priority` to an `int`, so a `priority` written other than as an integer, outside 32 bits, which the conversion wraps, or as `-0`, is left out of the row and counted in `values_dropped`. Elements are an array in versions 1 and 2 and an object keyed by element name in 3, and version 1 names the locked flake reference `uri` where 2 and 3 name it `url`. Nix iterates `elements` with `items()` and each element's `storePaths` with a range-for loop, which nlohmann::json 3.12.0 runs over an object's values in key order, over nothing for null, and over any other value once, as itself. So `storePaths` written as an object or a single string lists its store paths, and an `elements` or `storePaths` that is a number, a boolean or, for `elements`, a string is one Nix refuses, a `nix_manifest_malformed` row. A store path must be one `StorePath` accepts (`src/libstore/path.cc`) in `/nix/store`. `parseStorePath` cleans each path as written, without reading links, and refuses one that is empty, relative, or whose last component after cleaning is not a store path name, such as `/nix/store/` or a file inside a store path, so the manifest is a `nix_manifest_malformed` row. A store path written another way that cleans to a path in `/nix/store`, such as with `.`, `..` or a doubled separator, is not listed and is counted in `entries_dropped`. One that cleans to a store path name in another directory is in another store, which makes the manifest a `nix_manifest_unmodeled` row. A store path an element lists twice is one row, as Nix keeps an element's store paths in a set. An element with a locked reference whose `outputs` is neither null nor a list, or is a list with a member that is not a string, is one Nix refuses, so the manifest is a `nix_manifest_malformed` row. Nix names an element of an `elements` array that has a locked reference by parsing `<original>#<attrPath>^<outputs>` as a URL, with no `^<outputs>` when `outputs` is null, and refuses the manifest when that parse fails. Its lenient parsing (`parseURL` in `src/libutil/url.cc`) looks for the first `?`, percent-encodes a space and `"` in the query from there to the next `#`, and a space, `"` and `^` in the fragment after that `#`, and then boost::urls parses the result, whose fragment rule allows the characters RFC 3986 allows plus `#`. Each name falls in one of three classes. With a character outside those, a space, `"`, `^` and `#`, such as `<`, `>`, `[`, `\`, `]`, a backquote, `{`, `|`, `}`, a control character or a byte outside ASCII, or with a `%` not followed by two hexadecimal digits, the name is one boost::urls refuses wherever a `?` is, so the manifest is a `nix_manifest_unmodeled` row. Otherwise, when the `attrPath` and outputs have no `?`, they are all fragment text, and the name is read. An `attrPath` with a `?` is read when `outputs` is null or absent, the text before its first `?` has no space, `"`, `^` or `#`, and the text after it has no `^` or `#`, which Nix accepts whether or not the original as Nix writes it again has a query. Any other name with a `?`, such as an output with a `?` or an `attrPath` with a `?` and outputs, is one this table has not established either way, because whether Nix encodes a `^` after the `?` depends on whether the original has a query. Such an element is listed, the manifest's rows are incomplete, and a `nix_manifest_name_unchecked` row counts the elements. The source columns come from the locked flake reference in the forms `nix profile` writes for GitHub, GitLab, SourceHut, git and path flakes, with a git remote written as a `git+` URL, or as a `git://` URL, which Nix writes with its scheme unchanged. Query parameters are percent-decoded as Nix decodes them, with `+` kept as `+`, and a parameter with no `=`, which Nix ignores, is outside these forms. A git reference with a query parameter that Nix keeps on the remote URL rather than reading as an attribute, such as `narHash`, `lastModified` or `revCount`, is outside these forms, as are a reference with a character RFC 3986 does not allow, a forge or `path:` reference with a percent escape outside its query, such as a branch `release%2Fstable` or a path `/srv/my%20flake`, a git URL with more than one `@` before the host or more than one `:` after the user information, a flake id followed by more than one segment, and a segment of 40 hexadecimal digits with an uppercase letter, which Nix reads as a revision. An element whose references are in another form is listed without a source, with a `nix_manifest_source_unchecked` row.
- A store file is read under `/nix/store` with every symbolic link refused, with hard links allowed, since `auto-optimise-store` and `nix-store --optimise` hard-link identical files, and with the owner check, which a root-owned store and a store the account owns both pass. Every read of the store and of `/nix/var/nix` starts at `/` with a symbolic link refused at each component, so a `/nix`, `/nix/store` or `/nix/var` that is a link, which Nix refuses for the store and its parents unless `allow-symlinked-store` is set, is not followed. A manifest behind it is a `source_link_refused` row, and a system profiles directory behind it a `nix_profile_dir_unreadable` row.
- A value is checked against its grammar and the credential check before it is kept, and again when it is reported. A value that fails is left out and counted, never rewritten.

### Warning codes

| Code | Meaning |
| --- | --- |
| `nix_lockfile_malformed` | Nix refuses the `flake.lock`: not JSON, invalid UTF-8, at any nesting depth, an unpaired UTF-16 surrogate escape, a number anywhere in it that overflows a double, which nlohmann::json refuses, no root, no `locked` or `original`, a `github`, `gitlab` or `sourcehut` `locked` or `original`, with `info` laid over `locked`, whose `owner` or `repo` is absent or not a string, or that the forge refuses as the source list above says, a `type`, `ref` or `dir` that is not a string or a `revCount` or `lastModified` that is not a number, a reference to a missing node, a cycle to the root, or a value of a type Nix does not read there |
| `nix_lockfile_version_unsupported` | a version outside 5 to 7 |
| `nix_lockfile_version_unmodeled` | version 5 or 6, or a version that is not written as an integer that fits in 32 bits |
| `nix_lockfile_unmodeled` | nesting deeper than 16 in a file that is otherwise valid UTF-8 |
| `values_unchecked` | inputs outside the modeled subset, withheld |
| `entries_dropped` | names that are outside their form or contain a credential format, manifest store paths in `/nix/store` written other than as `/nix/store/<name>`, and generations whose store path contains a credential format, withheld |
| `values_dropped` | values left out of listed rows: an element name, attrPath, input path, host, repository, `ref`, `nar_hash`, `priority` or `default_profile` |
| `entries_truncated` | more than 5,000 inputs, elements or store paths in one file. The inputs of a `flake.lock` past the cap are not listed but are still read, so one Nix refuses makes the file `nix_lockfile_malformed` |
| `nix_profile_dir_unreadable` | a profiles directory that could not be read or is stored on a filesystem the home is not on, so none of its profiles is listed, or a link in it that could not be read, so the profile that link belongs to is not listed |
| `nix_profile_link_malformed` | a generation link that is missing or does not name a store path |
| `nix_profile_link_unmodeled` | a profile link that does not name `<profile>-<N>-link` beside it, with `N` an integer of at most 18 digits and no leading zero, such as `default` naming `per-user/root/profile` |
| `nix_store_dir_unmodeled` | a generation in a store other than `/nix/store` |
| `nix_profiles_truncated` | more than 4,096 entries or 64 profiles in one directory |
| `nix_profiles_unattributed` | per-user profiles whose directory is not a rostered account whose home the scan reads, including an account that cannot log in or whose home is missing, or whose link another account owns, which is reported under that account and its directory |
| `nix_manifest_malformed`, `nix_manifest_version_unsupported`, `nix_manifest_version_unmodeled`, `nix_manifest_unmodeled` | as for a lock file, about a `manifest.json` |
| `nix_manifest_source_unchecked` | elements whose flake references are in a form not modeled |
| `nix_manifest_name_unchecked` | elements of an `elements` array whose `attrPath` or outputs have a `?` where this table has not established that Nix accepts it in the name it derives |
| `nix_manifest_nix_unmodeled` | a generation with a `manifest.nix` |
| `system_budget_exhausted`, `system_cancelled`, `system_row_limit_reached`, `system_output_size_reached` | the system profiles were cut short |

The project, account, storage and read failure codes are the ones every table on this scan reports, as [go_modules](../go_modules/README.md) documents.

## Size caps

| What | Cap |
| --- | --- |
| `flake.lock`, `manifest.json` | 4 MiB |
| nesting in one file | 16 |
| inputs, elements or store paths from one file | 5,000 |
| entries read in one profiles directory | 4,096 |
| profiles read in one directory | 64 |
| rows in one query | 20,000 |
| bytes of rows in one query | 32 MiB |

Both readers walk each JSON array and object in place, as slices of the file, and copy no array or object out of it, so parsing one file at the 4 MiB cap allocates at most 96 MiB whatever the file holds. A test builds a file at the cap for each array and object either reader decodes and checks that bound.

## Query budget

One time budget covers every account, set by `MACADMINS_EXTENSION_WALK_TIMEOUT` and 60 seconds by default, and the system profiles have a budget of their own after it. The system pass checks its budget and a cancellation before each profile, before it opens the roster client, before it asks for the roster, and before each entry of `per-user` it opens, so a stop while the roster is read leaves the remaining entries unopened. A roster client that fails to open, or a roster query that fails, once the budget is spent or the query cancelled is reported as that stop, not as `roster_unreachable` or `roster_query_failed`. A query that reads none of the `per-user` entries opens no roster client. A query that names directories in `per-user`, and not `per-user` itself, opens only those entries, and asks the roster for those accounts alone, so the homes of the other accounts are not checked. A stop is a warning row. The system profiles' rows are fitted to what the accounts leave of the row and byte caps as each profile is read, and reading stops once a cap is reached, with a `system_row_limit_reached` or `system_output_size_reached` row. A cap reached while the system profiles or one account's `per-user` profiles are read stops the listing, and the `per-user` directories are still counted in `nix_profiles_unattributed`. A spent budget or a cancellation stops an account before its profiles directory's storage is checked. An account's user profile links are read only once its profiles directory passes the budget and cap checks before its first profile, so a directory a stop or a cap skips opens neither link. The budget is also checked before each generation link read to tell a profile named like a generation link from a generation, and before the store path of the profile on PATH is opened, so a stop there leaves that profile's `default_profile` out and the directory's rows incomplete. A cap the accounts already reached reads no system profile and no `per-user` directory. A query that names a user and no `per-user` directory, or only `per-user` directories of other users, reads no system directory, so it gets no `system_row_limit_reached` or `system_output_size_reached` row, and no stop row for a budget or a cancellation. An account's own profiles directory stops being read once the rows read from it pass the row or byte cap on their own, so the profiles after that one are not read, and the shared row and byte caps then cut its rows, report the cap and mark the rows kept incomplete.

## Narrowing by user and project

`WHERE user = 'alice'` reads only that account, including its `per-user` directory, and skips the system profiles, whose rows have no user. `WHERE project_path = '/nix/var/nix/profiles'` reads only that system directory, with no account or `per-user` directory. `WHERE project_path = '/nix/var/nix/profiles/per-user'` reads no profile, and reports the `nix_profiles_unattributed` count of the directories in it that are not a rostered account. A `project_path` naming a directory in `per-user` that is not a rostered account, without naming `per-user` itself, reports a `nix_profiles_unattributed` row with a count of 1 for that directory alone, so the other named directories do not get it. A `project_path` in a home reads only that directory, as in [go_modules](../go_modules/README.md#narrowing-by-project). A warning row from the system profiles that belongs to no account is repeated under each requested user and, when its directory is not one the query names, under each named directory inside it, such as `/nix/var/nix/profiles/per-user/alice` for a `per-user` directory that cannot be listed, so the constraint does not filter out the row that explains an empty result. A `per-user` listing that stops at 4,096 entries reports `nix_profiles_truncated` even when none of the entries it read is a directory the query names, since a named directory may be past the cap. When the query names `per-user` too, that row is reported under `per-user` and under each named directory in it that the listing did not reach, within the user constraint, and not under a named directory it read. A `per-user` directory that cannot be listed, or whose roster cannot be read, is also repeated under each named directory inside it when the query names `per-user` too. A named directory outside it, such as `system-profiles`, does not get a copy, since the warning is not about it. A copy under a `per-user` directory whose name is a requested user, such as `alice`, is under that user alone, not under each requested user, and a query with a user constraint that does not name that directory's user gets no copy under it, so `WHERE user = 'bob' AND project_path = '/nix/var/nix/profiles/per-user/alice'` gets no warning about Alice's directory under Bob. A row with no directory, such as a time budget stop or a cancellation, is repeated under each named directory, except, with a user constraint, `/nix/var/nix/profiles` and `system-profiles`, which such a query does not read, and its copy under a `per-user` directory follows the same user rule, so `WHERE user IN ('alice', 'bob') AND project_path IN ('/nix/var/nix/profiles/per-user/alice', '/nix/var/nix/profiles/per-user/carol')` gets the stop under Alice's directory and Alice alone. A roster that cannot be read while the `per-user` directories are attributed is a `roster_unreachable` or `roster_query_failed` row for `/nix/var/nix/profiles/per-user`. A `project_path` inside a system profiles directory that the table does not report as a directory of its own, such as `/nix/var/nix/profiles/default`, is reported as a path outside every home. One written another way, such as `/nix/var/nix/profiles/per-user//alice` or `/nix/var/nix/profiles/per-user/./alice`, is a `project_path_not_published_form` row, since it is not written as `project_path` reports it.

## Example queries

Which computers have a package of a given name installed in a profile, leaving out inactive elements, which Nix does not link into the profile, and the repository and revision of the flake each came from, which is nixpkgs only for a package installed from nixpkgs:

```sql
SELECT user, name, version, store_path, repo, rev, scan_complete
FROM nix_packages
WHERE source = 'profile' AND name = 'ripgrep' AND active = 1;
```

Which projects pin a given nixpkgs revision:

```sql
SELECT user, project_path, name, rev, relationship
FROM nix_packages
WHERE source = 'lockfile' AND repo = 'NixOS/nixpkgs'
  AND rev = 'd33083e70a19ddc785e800fe616d5458c4651efb';
```

Which system generation is current:

```sql
SELECT name, generation, store_path, version FROM nix_packages
WHERE source = 'generation' AND project_path = '/nix/var/nix/profiles' AND name = 'system';
```
