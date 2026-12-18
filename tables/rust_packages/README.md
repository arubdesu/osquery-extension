# `rust_packages`

One row per package that a project on this host pins in the `Cargo.lock` at its root, and one per package `cargo install` installed for an account into its home's `.cargo`, with the executables it put there. It is an inventory of the lock files Cargo writes: which package, at which version, fetched from which registry index or git host, with which checksum. It does not resolve packages, contact a registry or verify downloaded content, and its checksums are what the file states, not a verification of anything built. Security uses it to hunt for vulnerable or compromised crate versions when an advisory comes out, platform teams use the range of versions in use, and IT and operations use it to find packages fetched from git or from a registry other than crates.io.

Core osquery has no table for Rust packages. The name says rust rather than cargo because the rows are Rust packages, as `js_packages` names the language its several package managers serve, and Cargo is the one tool that writes them.

## What a row establishes

A row records what a lock file states, not what a build resolved. Treat it as a candidate to confirm, and confirm it with `cargo tree` in that project.

- A `Cargo.lock` is written by `cargo build`, `cargo update`, `cargo generate-lockfile` and the other commands that resolve the workspace, and can lag `Cargo.toml`: a dependency added by hand appears only after the next of them. A project can also be built from a different lock file than the one at its root.
- `version` is the version the lock file pins and Cargo will build again. It does not say the package is built on this host: a lock file pins every package any target, platform or feature of the workspace can use, so it can list a package only another platform or an optional feature builds.
- Only the project root is read. A workspace's `Cargo.lock` at its root lists the packages of every member, and a member directory recorded on its own has no `Cargo.lock`.
- A row is one package: a name, a version and a source as Cargo compares them (see "Sources Cargo reads as one"). The same `name` and `version` from crates.io and from git, or from one git repository on two branches, is a separate row for each. The source URL is never reported.
- Workspace members and path dependencies are written with no source. The manifests say which are members (see "How the manifests are read"): members are left out, the way `js_packages` and `python_project_packages` leave out the project's own packages, and a path dependency of a workspace of one, which is no member, is listed as a `local` package. A path dependency outside the root of a workspace leaves the members unresolved. When the manifests do not establish the members, both are listed as `local` packages.

A query for an advisory can therefore give a false positive for a package that is pinned and not built and a false negative for a project whose lock file is not at its root. `scan_complete` says the row's lock file was read in full, not that it describes what is built.

## Sources

The table reads the projects that clients record, then the `Cargo.lock` at each project root. It never walks a directory tree.

| Client | Where it records projects |
| --- | --- |
| VS Code, Code - Insiders, Cursor, Windsurf, VSCodium | the `folder` of each `workspaceStorage/*/workspace.json` under the editor's application-support directory, for the 500 most recently used records, or for a multi-root workspace the `folders` of the `.code-workspace` file the record names |
| IntelliJ IDEA, RustRover and every other JetBrains IDE | the keys of `RecentProjectsManager` in `JetBrains/<product><version>/options/recentProjects.xml` under the application-support directory |
| Claude Code | the keys of `projects` in `~/.claude.json` |
| Codex | the `[projects."<path>"]` tables in `~/.codex/config.toml` |

The lists are read in that order, and the order decides which projects are dropped when the project cap is reached. The application-support directory is `~/Library/Application Support` on macOS, the account's roaming application data on Windows, and `~/.config` on Linux, plus the snap and flatpak locations for the forks that ship in those formats. The lists, their caps, the editor's workspace records and the JetBrains format are read by the same code as the [go_modules](../go_modules/README.md) table, which documents them in full: the same list that is unreadable or truncated there is a warning row here, with the same sentence.

A project without a `Cargo.lock` is silent: most recorded projects are not Rust projects, and a project list keeps directories that have since been deleted. The one exception is a root `Cargo.toml` the scan reads and could not read, such as a symbolic link it did not follow, a cloud placeholder or a file over the size cap, which is one warning row about `Cargo.toml` even with no `Cargo.lock`, as the scan reads each project's files before it knows whether the lock file is there.

### How a Cargo.lock is read

The file is read as Cargo 0.101.0 (Rust 1.100) reads it: `TomlLockfile` in `crates/cargo-util-schemas/src/lockfile.rs` for the structure, `into_resolve` in `src/resolver/encode.rs` for what Cargo makes of it, and `SourceId::from_url` in `src/workspace/source_id.rs` for sources. A file Cargo refuses there is `rust_lockfile_malformed`. Keys Cargo does not know are ignored, as Cargo ignores them.

| Format | How the file says it | How it is read |
| --- | --- | --- |
| 1 | no `version`, checksums as `"checksum <name> <version> (<source>)"` keys of `[metadata]`, dependency edges with the version and source of each package, and in the earliest files the project's own package as `[root]` | written for a new file by Cargo 1.40 and earlier. Each package's checksum is the `[metadata]` value of the key that names it, where `<none>` is no checksum. `[root]` is read as a package |
| 2 | no `version`, a `checksum` on each package, and short dependency edges | written for a new file by Cargo 1.41 to 1.52. Cargo tells it apart from format 1 by what the file contains: a package with a `checksum`, a dependency edge with no version, or an edge with a version and no source that names exactly one package from a registry or git. A format 1 file that ends with exactly one newline and has exactly one package is read as format 2 too, after Cargo has read its `[metadata]` checksums, so it keeps them. Packages are counted as Cargo counts them (see "Sources Cargo reads as one") |
| 3 | `version = 3` | written for a new file by Cargo 1.53 to 1.82 |
| 4 | `version = 4` | written for a new file by Cargo 1.83 and later. Git reference parameters are percent-encoded |

Cargo 0.101.0 refuses every other version, except 5, which only a nightly Cargo run with `-Znext-lockfile-bump` reads, so any other version is `rust_lockfile_version_unsupported`, not malformed. A `version` that is not an integer from 0 to 4,294,967,295 is malformed, as Cargo reads it as an unsigned 32-bit number.

`lockfile_version` is the format Cargo reads the file as. For a file with no version it is `1` or `2` only when every reading of its packages with no source agrees, and empty otherwise (see below).

| Source | Example | Reported as |
| --- | --- | --- |
| `registry+` | `registry+https://github.com/rust-lang/crates.io-index` | `remote` and the index's host, here `github.com` for crates.io's git index. A `file:` index is `local` |
| `sparse+` | `sparse+https://index.crates.io/` | `remote` and the index's host. A `file:` index is `local` |
| `git+` | `git+https://github.com/o/r?rev=abc#<commit>` | `git` and the repository's host. The query is the git reference, `branch`, `ref`, `rev` or `tag`, and the fragment is the commit Cargo checks out. A `file:` repository is `git` with no host |
| `path+` | `path+file:///home/alice/crates/demo` | `local`. Cargo never writes it |
| none | | `local`: a workspace member or a path dependency |

`resolved_host` is the host of the registry index or the git repository the lock file names, not the host crate files are downloaded from: crates.io's index at `github.com` or `index.crates.io` serves files from `static.crates.io`, which the lock file does not record.

A source with no `+`, with a kind other than those four, or with no URL scheme where rust-url needs one makes the file `rust_lockfile_malformed`, in a package, a dependency edge, a `[replace]` target, an unused patch or a `[metadata]` key. So does an edge whose third part is not in parentheses, a duplicate package with the same name, version and source, or with sources rust-url parses to one URL, which Cargo compares (see "Sources Cargo reads as one"), a version the semver crate refuses on a package with a source, a `[metadata]` value that is not a string, a `[patch]` table with no `unused` list, and a package with both `replace` and `dependencies`, which Cargo asserts against.

#### Packages with no source

Which packages with no source are workspace members and which are path dependencies, and whether the workspace still has each one, is in the manifests, which the format and checksum rules here do not read. Cargo skips a package with no source that the workspace no longer has, so whether a file with no version is format 1 or 2, and so which checksums Cargo keeps, can depend on the workspace:

- A file with checksums in `[metadata]` that Cargo reads as format 2 or later keeps none of the checksums the file records (`checksums.drain()` in `into_resolve`): `checksum_recorded` is `0` and a `rust_lockfile_checksums_ignored` row reports it.
- When the format, or which package a `[metadata]` key names, depends on the workspace, no checksum is reported, `checksum_recorded` is NULL, `lockfile_version` is empty, and a `rust_lockfile_checksums_ignored` row reports it. A file Cargo wrote has one or the other form, so this is a file a merge or a person combined. A `[metadata]` key whose name, or name and version, no package record has is skipped, as `lookup_id` finds nothing for it, whatever its source.
- A package with no source and a version the semver crate refuses is not listed and is counted in `entries_dropped`: Cargo skips it when the workspace no longer has it and refuses the file otherwise.

A `Cargo.lock` records which package depends on which, but not which packages are the project's own nor whether a dependency is a normal, build or dev dependency, so `relationship` and `dependency_type` come from the manifests (see "How the manifests are read").

A package that a `[replace]` table replaces is not listed and is counted in `entries_dropped`: Cargo builds the replacement, which the file records as a package of its own and which is listed. Cargo keys a replacement by the package ID, so when any record of one package, compared as in "Sources Cargo reads as one", has a `replace` the file may have the target of, every record of that package is left out and counted. Cargo applies a replacement only when `lookup_id` finds its target, so a package whose target the file certainly does not have, as no record has the target's name, version or source, is built itself, and is listed. A target with a `path+` source may name a package with no source, whose path Cargo takes from the workspace, so it counts as absent only when no record has its name and version, and otherwise the package it replaces is left out and counted. In a file past the record cap, the records past it are not read and any of them may be a target, so every package with a `replace` is left out and counted. Unused patches in `[[patch.unused]]` are checked as Cargo reads them, the sources of their dependency edges and replacement included, and not listed, as Cargo does not build them. An unused patch with no source and a version the semver crate refuses is counted in `values_unchecked`: Cargo reads its version, and refuses the file, when the workspace has a path package of its name, and skips it otherwise.

#### Sources Cargo reads as one

Cargo keeps one package for each package ID: a name, a version and a source, where two sources are the same when their kinds, their git references and their canonical URLs are (`SourceId::cmp` in `src/workspace/source_id.rs` and `CanonicalUrl::new` in `src/util/canonical_url.rs`). The table compares sources in the URL allowlist the same way:

- A git source's reference is its last `branch` or `ref` (both a branch), `rev` or `tag` query pair, with each name and value decoded as `form_urlencoded` decodes them (`GitReference::from_query`), so `?%62ranch=main` is the branch `main`. No such pair is the default branch.
- The canonical URL has no query and no fragment for git, so two commits of one repository and branch are one source, and one trailing `/` is removed from the path.
- For a URL whose scheme has no `+`, so every one but a sparse registry's, a `github.com` host, whatever its port, takes the `https` scheme, where `443` is then the default port and is dropped, and a lowercase path, and a `.git` at the end of the path is removed.
- The path is otherwise compared as written, `%` escapes included, as rust-url keeps them: `a%2Fb`, `a%2fb` and `a/b` are three sources, except on `github.com`, where the lowercase path makes the first two one. A `%2e` is not a `.` there either, so `bar%2Egit` and `bar%2egit` are one source that keeps its last segment, and neither is `bar`.

Records of one package, such as one registry written with and without a trailing `/`, are listed once, and counted once when Cargo's format rules count packages. Which record's checksum Cargo keeps depends on their order and form, so the row has no checksum, `checksum_recorded` is NULL, and a `values_unchecked` row counts it, and the host is empty when the records' hosts differ. A checksum one of the records fails its check with is not also counted in `values_dropped`, whichever record comes first. A record whose source is outside the URL allowlist may be the same package as another with its name and version, or one of its own: it is listed, and counted in `values_unchecked` as every such source is. When that decides the format, `lockfile_version` is empty and checksums are reported as for a format that depends on the workspace, and a `[metadata]` key with its name and version leaves its checksum NULL. Two records of one name and version whose sources rust-url parses to one URL are one package ID before Cargo canonicalizes them, and Cargo refuses the file as listing the package twice, so it is `rust_lockfile_malformed`. The table follows the rewrites rust-url applies to every `registry+` or `git+` source with an `http` or `https` URL: it strips leading and trailing C0 controls and spaces, removes tabs and newlines, lowercases the scheme and the host, reads the port as a number, so `0443` is `443`, drops an empty port such as `example.com:` and the default port, `443` for `https` and `80` for `http`, writes an empty path as `/` and removes `.` and `..` path segments. A port that is not digits or is past 65535 is one rust-url refuses, and is not compared. Two sources rust-url may read as one by a rewrite this table does not follow, such as a backslash, a `%2e` segment or an encoded byte beside the plain one, are not compared. When two records have one name, version and source kind, the text before the `+`, and either has a source neither in the allowlist nor compared this way, both rows have `resolved_host` empty and are counted in `values_unchecked`, as they may be one package ID that Cargo refuses. A `sparse+` source is not compared this way, as rust-url reads its `sparse+https` scheme as one with no default port. A source withheld from one record of a package, as a possible credential, is counted once in `values_dropped` for the package whatever the order of its records. A file past the cap of 20,000 records reports no checksum, as a record it did not read may be another record of a listed package. Past the cap of 10,000 packages a file lists no more packages, but a later record of a package it lists is still merged with it, so that package's checksum is withheld as above. A git reference that does not decode to UTF-8, and a `.git` whose removal leaves an empty or dot last segment or one with a `%`, are compared by rules this table does not port, and are counted in `values_unchecked` like a URL outside the allowlist. Cargo removes the `.git` by pushing the last segment back onto the URL, which encodes its `%` as `%25`, so `my%20repo.git` is the canonical `my%2520repo`.

#### URL allowlist

Cargo reads URLs with rust-url, the WHATWG URL parser, which rewrites some URLs, by IDNA, percent-decoding, IPv4 forms, default ports or dot segments, and refuses others, by rules this table does not port. So a host is reported only for a URL in a small allowlist that rust-url reads and writes back unchanged, and any other URL has its host withheld and is counted in `values_unchecked` with `scan_complete = 0`, as Cargo may refuse the file. These are the rules `python_project_packages` applies to uv's URLs.

- The scheme is `http`, `https` or `ssh`, in lowercase, then `://`.
- User information, when present, is a user and, for `http` and `https`, a password, each of ASCII letters, digits, `_`, `.`, `~` and `-` and not empty, then one `@`.
- The host is lowercase ASCII letters, digits, `-` and `.`, in labels of 1 to 63 characters with no `-` at either end and none starting `xn--`, and its last label starts with a letter, so no IP address, `%` or IDNA name.
- A port, when present, has no leading zero, is at most 65535 and is not the scheme's default, `80` or `443`.
- The path starts with `/` and has only ASCII letters, digits, `_`, `%` before two hexadecimal digits, `~`, `.`, `-`, `+`, `/` and `$`, with no `//` and no `.` or `..` segment in any spelling.
- A git URL may end in a query and a fragment of those characters and `=` and `&`, with the same `%` rule, such as `?branch=main` and a commit. A registry URL has none.
- `file:///` and such a path, optionally starting with a Windows drive letter and a colon such as `file:///C:/cargo/index`, with no host, is in the allowlist too, and reports no host. A registry with a `file:` URL is `local` whether or not the URL is in the allowlist, read as rust-url reads the scheme, after it strips leading spaces and C0 controls and removes tabs and newlines, so `registry+ file:///srv/index` is `local` too.

The parser is tested against unmodified files from public repositories, one for each format, in `testdata/real`, with counts and rows checked against each file.

### How the manifests are read

Beside a `Cargo.lock` with packages, the table reads the project root's `Cargo.toml`, and the manifest of each workspace member it names, to tell workspace members from path dependencies and to fill `relationship` and `dependency_type`. Every rule here comes from Cargo 0.101.0: `TomlManifest` in `crates/cargo-util-schemas/src/manifest/mod.rs`, the manifest checks in `src/workspace/parser/mod.rs` and `src/workspace/parser/targets.rs`, `build_feature_map` in `src/workspace/summary.rs`, and `find_members`, `find_path_deps`, `members_paths` and `is_excluded` in `src/workspace/workspace.rs`. A `Cargo.toml` in a project with no `Cargo.lock` is read by the scan but not parsed.

1. The root `Cargo.toml` is read with the same containment and caps as the lock file, and decoded within the same TOML limits. Relationships come only from a manifest in a small subset this table checks strictly against Cargo's source, described in steps 2 and 3. Anything outside the subset is `rust_manifest_unresolved`, whether or not Cargo reads it, so a rule of Cargo's this table does not port cannot make a reported relationship wrong. Every key of a table, and every table in the subset, is checked before the verdict is taken, so a manifest with a value Cargo refuses beside a key or a top-level table outside the subset, such as `edition = 2018` beside `[lints]`, is `rust_manifest_malformed` whatever order its keys are read in. Projects whose manifests use more of Cargo lose their relationships, which are withheld and counted, not reported wrong.
2. The subset has these top-level tables, and any other, such as `[patch]`, `[replace]`, `[lints]`, `[badges]`, `[[test]]`, `[[bench]]`, `[[example]]`, `cargo-features` or an underscored table such as `[dev_dependencies]`, is unresolved:
   - `[package]`, or its old name `[project]` when `[package]` is absent and the edition is 2015, 2018 or 2021 as written (Cargo refuses `[project]` from the 2024 edition on). It has a `name` in the package name grammar, a `version` that is a semantic version, with spaces around it trimmed as Cargo trims them, or none, which Cargo reads as `0.0.0`, `workspace`, any `metadata`, and these keys of these types: `edition` (2015, 2018, 2021 or 2024), `rust-version` (one to three numbers), `authors`, `keywords`, `categories`, `exclude` and `include` (lists of strings), `description`, `homepage`, `documentation`, `license`, `license-file` and `repository` (strings), `readme` (a string or a boolean), `publish` (a boolean or a list of strings), `build` (`false` or a plain relative path, while `build = true`, which Cargo's `normalized_build` refuses, and a list of strings, the unstable `multiple-build-scripts` form, are unresolved), and `resolver` (1, 2 or 3). The `auto` target keys, `autolib`, `autobins`, `autoexamples`, `autotests` and `autobenches`, are unresolved: with all of them false and no `[lib]` or `[[bin]]` Cargo finds no target and refuses the package, and which targets the others leave depends on the files. Any of the inheritable ones, every key here but `build` and `resolver`, may be `{ workspace = true }` instead, read only when the workspace root's `[workspace.package]` defines that key, as Cargo requires. An inherited `readme` must be a string there: Cargo reads `readme = false` as no readme, so inheriting it fails, and it is unresolved. A `rust-version` below the first version of the edition, its own or inherited (1.31 for 2018, 1.56 for 2021, 1.85 for 2024), is unresolved, as Cargo refuses it, and so is a `rust-version` of one number or another major version for those editions. `publish` other than `false` without a `version` is unresolved, as Cargo refuses it, and so is a `resolver` in both `[package]` and `[workspace]`.
   - `[dependencies]`, `[dev-dependencies]` and `[build-dependencies]`, and the same three tables, and nothing else, under `[target.<platform>]`, where the platform is a target name of letters, digits, `_`, `-` and `.`, or a cfg expression of identifiers, `name = "value"` pairs with no escape, `all(...)` and `any(...)` of zero or more expressions with an optional trailing comma after the last one, so `cfg(all())` and `cfg(any())` are read as cargo-platform 0.101.0 reads them, and `not(...)` of exactly one expression.
   - `[workspace]` with `members`, `exclude`, `resolver`, any `metadata`, `[workspace.package]` with `version` and the inheritable keys above, and `[workspace.dependencies]`. Any other key, such as `default-members` or `lints`, is unresolved.
   - `[features]`, where each key is in the ASCII part of `validate_feature_name`'s grammar and each value a list of strings, each one a feature, `dep:` and an optional dependency, a dependency other than a dev-dependency then `/` and a feature name, with `?` before the `/` only for an optional dependency, or the implicit feature of an optional dependency. An optional dependency with no feature of its name and no `dep:` has an implicit feature in every edition, 2024 included, as `build_feature_map` in Cargo 0.101.0 `src/workspace/summary.rs` lines 232 to 241 adds it with no edition check, so a 2024 manifest reads like an older one. Every optional dependency must be used by a feature, its implicit feature included, as Cargo requires. A feature that lists its own name, such as `default = ["default"]`, is unresolved, as Cargo refuses it when it resolves the features (`require_feature` in `src/resolver/dep_cache.rs`). Cargo stops at a feature it has already enabled, so features that reach each other through others, such as `a = ["b"]` with `b = ["a"]`, and a dependency feature in a feature of the dependency's name, such as `serde = ["dep:serde", "serde/std"]`, are read. A feature-metadata table is unresolved.
   - `[profile]` with only `dev`, `release`, `test` and `bench`, each with only `opt-level` (0 to 3, `s` or `z`), `debug`, `lto`, `codegen-units`, `debug-assertions`, `rpath`, `overflow-checks`, `incremental`, `panic` (`unwind` or `abort`), `strip` and `split-debuginfo`, each with the values Cargo documents.
   - `[lib]` and `[[bin]]` with only `name`, `path`, `test`, `doctest`, `bench`, `doc` and `harness`. A library name has letters, digits and `_`. A binary needs a name of letters, digits, `_` and `-`, unique among the binaries and not `deps`, `examples`, `build` or `incremental`, as Cargo requires.
3. Each dependency is a version requirement or a table. A requirement is a bare `*` on its own, or at most 16 comparators the semver crate reads in their plain form, an operator and a version, or a version ending in `.*` with no operator, separated by commas, with no leading zero in a number, a numeric pre-release identifier included. The semver crate refuses a bare `*` beside another comparator and more than 32 comparators, so `>=1, *` and a longer list are unresolved. A table has only `version`, `path`, `git`, one of `branch`, `tag` and `rev` with `git`, `features` (feature names, so no `/` or `dep:`), `optional`, `default-features` and `package`, and has a `version`, a `path` or a `git`, but not both `path` and `git`, as Cargo requires. A `git` URL is `https://`, a DNS host with an optional numeric port and a path in the URL allowlist, with no user, query or fragment. A path is plain relative segments, as described in step 6. Instead, a dependency may be `{ workspace = true }` with only `features`, `optional` and `default-features`, which takes the package, path, version requirement and source of the `[workspace.dependencies]` entry of its name, read only when the workspace root defines one. A `[workspace.dependencies]` entry has the same form without `optional` or `workspace`. Every declaration of one key, in any table, names the same source as written, as Cargo requires one source per name, except that a path is compared after its `.` and `..` segments are removed as Cargo's `normalize_path` removes them, so `tmp/../sub` and `sub` are one source. Any other key, such as `registry`, `registry-index`, `artifact`, `base` or `public`, and an optional dev dependency, are unresolved. From each dependency the table takes its package, its `package` key or its name, whether it is `optional`, its version requirement, its `path`, its `git` URL and reference, and `workspace = true`.
4. A manifest with neither `[package]` nor `[workspace]`, a TOML error, a value of a type Cargo's deserializer refuses on a key in the subset, a manifest with no package that has a section Cargo's `requires_package` names (`[badges]`, `[features]`, `[lib]`, `[[bin]]`, `[[example]]`, `[[test]]`, `[[bench]]`, a dependency table, `[target]`, `[lints]` or `[hints]`), and `package.workspace` beside `[workspace]` are `rust_manifest_malformed`, as Cargo refuses each. So is an ASCII package name, dependency key or `package` value outside `validate_package_name`'s grammar, a letter or `_` and then letters, digits, `_` and `-`, though a name with `:`, which the unstable open-namespaces feature reads, and a non-ASCII name are unresolved. A type mismatch is for example `edition = 2018`, `authors = "alice"`, `resolver = 2`, `version = false` or `features = "x"` in a dependency, or `incremental = "no"` in a profile. A malformed manifest establishes nothing: the rows have no relationship, and the project's own package is listed as a local package. Cargo validates more after it deserializes, such as whether a target's file exists and whether a dependency has the features a manifest asks for, which needs the filesystem or the dependency's own manifest and which this table does not check, a known limit.
5. A root manifest with no `[workspace]` is a workspace of one: the root package is its only member, as Cargo reads it, and its path dependencies are not members. A dependency or key with `workspace = true` there is unresolved, as Cargo refuses it, and so is a root package with `package.workspace`, whose workspace root is elsewhere. Each path dependency's path is checked as in step 6, though it is no member, so a path that is not plain relative segments, such as `""`, `./sub` or an absolute path, or one that comes back into the root, is unresolved. A root manifest with `[workspace]` has the members Cargo finds. Each `members` and `exclude` entry must be plain relative segments separated by single `/`: no empty segment, so no leading, trailing or doubled separator, no `.` or `..` segment, no backslash and no `:`, so no absolute, root-relative or Windows drive form, and no `**` or `Cargo.toml` segment. Cargo joins each entry to the root and compares it with the member's `Cargo.toml` path by `Path::starts_with`, which keeps `.` segments and separators as written, so any other entry, `.` and the empty entry included, leaves the workspace unresolved. A `members` component with `*` or `?` is matched against the names of the directories one level down, listed one at a time, `*` matching a leading dot too, as the glob crate's default options do. A pattern with a character class or `{`, no match, or a link beside the directories a component could match is unresolved, because Cargo then refuses the workspace or reads it in a way this table does not follow. Expanding the patterns of one workspace takes at most 16,777,216 steps, each one pattern character matched against one name character, one byte copied to join a literal component, or a name a wildcard matched, to a directory, or one byte of a path hashed to check it against `exclude` and `members` (step 6), so the paths a pattern keeps are bounded too, and reaching the bound is unresolved. The root's own package, when it has one, is a member too.
6. Each member's `Cargo.toml` is read and checked as in steps 1 to 4. One that is missing, cannot be read, is outside the subset or malformed, has its own `[workspace]` or names its workspace root with `package.workspace` is unresolved. Each path dependency of a member, including one it inherits from `[workspace.dependencies]`, whose path is then relative to the root, is a member too when its `..` segments never go above the root, such as `sub` or `a/../sub`, and its manifest is read the same way. A path is plain relative segments as for `members`, except that `..` segments are allowed, and is resolved lexically as `normalize_path` does. A path dependency outside the root leaves the workspace unresolved: Cargo makes it a member when its own manifest names this workspace root with `package.workspace` (`find_path_deps` and `find_root`), and that manifest is outside the project, which this table does not read. A path that leaves the root and, in the root's parent, names the root's own directory, such as `../project/sub`, comes back into the root, which Cargo decides by the root's absolute path, and is unresolved. The name is compared with case folded, as the filesystem may fold it. A path whose `..` segments go above the filesystem root, where `normalize_path` stops, is unresolved too, and so is a path whose `..` segments go above the root and whose join to the root's absolute path, cleaned, comes back inside the root. A directory `exclude` covers, by whole path segments, is not a member unless a `members` entry as written starts it.
7. Each member with a package is matched to the one package record with no source, its name and its version in the lock file. No such record, or several, means the lock file lags the manifests, and is unresolved. Two members with one package name, whatever their versions, are unresolved, as Cargo refuses the workspace (`validate_unique_names`).
8. Each edge of a member's record names a package the member declares, resolved as Cargo's `lookup_id` resolves it. An edge with no source names the one path package of its name and version, a record with no source or a `path+` one, as Cargo writes a path dependency's edge with no source, so a path dependency beside a registry package of one name and version is matched to the path package. With no path package, it names the one record of that name and version. The package is `direct_root` when the member is the root package, otherwise `direct_workspace`, and `direct_root` wins when both declare it. Every other listed package is `indirect`. An edge that names no record or several, two path packages included, is unresolved. So is an edge to a package a lock file `replace` replaces: `[replace]` is outside the subset, so the lock file lags the manifests. Cargo writes the lock file from a resolve of every feature and platform, so each declaration of the member has an edge to a package its source and version requirement select, and each edge is to a package a declaration selects. Anything else means the manifest changed after the lock file was written, and is unresolved: a declaration with no edge, an edge no declaration selects, such as one to a package the manifest no longer declares, and a declared version requirement the locked version does not match, such as `serde = "=1.0.219"` beside a lock file that pins `serde` 1.0.200. The source is compared as in "Sources Cargo reads as one": a path dependency selects a package with no source, a `git` dependency the package from that repository with the declared `branch`, `tag` or `rev`, or none, and any other dependency selects crates.io as the lock file writes it, `registry+https://github.com/rust-lang/crates.io-index`. An inherited dependency takes its requirement and source from `[workspace.dependencies]`. Requirements are matched as the semver crate's `VersionReq::matches` matches them, so a pre-release version matches only a comparator of the same major, minor and patch with a pre-release, and a dependency with a `path` or `git` and no `version` matches any version. A path dependency whose `version` does not match the package's version is unresolved too, as Cargo refuses it when it resolves. An exact requirement of a full version is looked up, and every other requirement is compared with each locked package of its name, at most 4,194,304 comparisons for one member, and reaching that bound is unresolved.
9. `dependency_type` comes from the tables of the member's manifest that declare the package by its package name: `[dependencies]` gives `prod`, or `optional` with `optional = true`, `[build-dependencies]` gives `build`, and `[dev-dependencies]` gives `dev`. A package declared in several gives the first of `prod`, `optional`, `build` and `dev`, across every member that declares it. A table under `[target.<platform>]` counts with its kind whatever the platform: the lock file pins the packages of every platform, so no `cfg()` expression needs evaluating. A name the member declares in tables of different kinds that its edges resolve to several packages, such as `rand` 0.8 as a normal dependency and `rand` 0.7 renamed as a dev dependency, or a workspace member `util` as a path dependency and `util` from crates.io renamed as a dev dependency, give no type, and a `rust_dependency_type_unresolved` row counts them. An indirect package has no type.
10. When the members are established, they are not listed, as `js_packages` and `python_project_packages` leave out the project's own packages, and a path dependency of a workspace of one, which is no member, is listed as a `local` package with its relationship. When they are not, every package is listed as before, with `relationship` and `dependency_type` empty and `scan_complete = 0`, and one warning row about `Cargo.toml` says why. A project with a `Cargo.lock` and no `Cargo.toml` is unresolved too. A root `Cargo.toml` the scan could not read has the scan's row about it instead.

Before it lists a directory below the project root for a `members` pattern, or reads a member's `Cargo.toml` in one, the scan probes that directory as it probes a recorded project's: one in a cloud storage provider's folder, or on a network or userspace filesystem the home is not on, is not read, so a read never crosses onto storage that would download or fetch it, and the workspace is not established, with a `rust_member_stored_elsewhere` row. A member's `Cargo.toml` in a directory the probe passed that the read refuses as a cloud placeholder, or as on a network or userspace filesystem the home is not on, gives the same row. The budget is checked again after each probe. Matching the members to records, resolving each edge and finding each declaration take constant time each, from indexes built once per lock file and member manifest, so relating a lock file takes time proportional to its records and edges. The scan checks the time budget before each member manifest it reads and each directory it lists. A stop before the member manifests are read, after the project's own files, marks every row of the project incomplete, as a stop while they are read does, since `pkg/projectscan` marks a project whose Expand hook it skipped for a stop as partial. At most 256 member manifests are read and 64 directories listed, of 1,000 entries each, for one project, expanding members patterns takes at most 16,777,216 steps, as in step 5, and reaching a cap is unresolved. Each directory is checked against `exclude` and `members` by looking up each of its leading paths, so the number of lookups is proportional to its depth, not to the number of entries. Each lookup hashes the whole leading path, so a deep path dependency costs bytes proportional to the square of its length: the bytes hashed count toward the same 16,777,216 steps, reaching the bound is unresolved, and the time budget is checked after every 65,536 bytes hashed, so a crafted path cannot hold the scan past its deadline.

### What the project lists do not cover

- A project that the user never opened in one of the clients above. A Rust project worked on only from a terminal is not listed, unless a query names it with `project_path` (see [Narrowing by project](#narrowing-by-project)).
- A lock file that is not at the project root, such as the workspace root's `Cargo.lock` above a member directory a client recorded.
- The dependencies `cargo auditable` embeds in a binary's `.dep-v0` section, and the packages an installed binary was built from. Installed packages themselves are read from each home (see "Installed packages").
- A value whose grammar this table does not port: a source URL outside the URL allowlist. Cargo may refuse a file with one that this table lists, so its packages are listed with `scan_complete = 0` and a `values_unchecked` row.
- A recorded project outside the account's home, on another host, or recorded as an unusable path. Each is counted in a `warning` row and not read.
- A recorded project stored somewhere other than this computer's disk: in a cloud storage provider's folder, on a network filesystem or, on Linux, a userspace filesystem such as sshfs or rclone. Such a project is counted in a `warning` row and not read, because reading it would download its content or fetch it over the network. A project stored the same way as the home is read.
- A lock file whose content a cloud provider stores. It is not read, and a `source_cloud_placeholder` row about that file reports it.

## Installed packages

`cargo install` builds a package and copies its executables into the install root's `bin` folder, and records what it installed in two files in the install root. Rows for them come from each account's home, after its projects, and are read whether or not the account recorded any project. Every rule here comes from `InstallTracker` in `src/ops/common_for_install_and_uninstall.rs` in Cargo 0.101.0.

- `.crates.toml` has a `[v1]` table that maps each installed package's ID, `"<name> <version> (<source>)"`, to the executables it installed. It decides which packages are installed: when Cargo loads the record it removes every `.crates2.json` entry `.crates.toml` does not list and replaces each entry's executables with the ones `.crates.toml` lists (`sync_v1`).
- `.crates2.json` has an `installs` object that maps the same IDs to how each package was built: `bins`, `features`, `all_features`, `no_default_features`, `profile`, and optionally `version_req`, `target` and `rustc`.
- Cargo reads both files every time it installs or uninstalls, and stops with an error when either does not parse. An empty file is an empty record, and a missing one is created empty.

### How the install record is read

1. The table checks the query's `project_path` constraint, if any, and reads nothing for a home whose `.cargo` it does not name. It then checks the time budget.
2. `.cargo` is probed as a project's directory is. A missing `.cargo` is silent. One in a cloud storage provider's folder, or on a network or userspace filesystem the home is not on, is one `cargo_home_stored_elsewhere` row and is not read. A probe that fails for another reason is one row with the read failure's code.
3. After checking the budget again, `.crates.toml` is read with the same containment and caps as a lock file, at most 4 MiB. A missing file lists nothing. A read failure is one row about `.crates.toml` and lists nothing.
4. `.crates.toml` is parsed as Cargo's `CrateListingV1`: UTF-8, TOML within the same decode limits as a lock file, and a `v1` table whose keys are package IDs and whose values are arrays of strings. Each key is read as Cargo's `PackageId` deserializer reads one: the name up to the first space, a semantic version up to the next, and a source in parentheses that `SourceId::from_url` reads (`registry+`, `sparse+`, `git+` or `path+`). A file Cargo refuses is one `rust_install_record_malformed` row and lists nothing. Other top-level keys are ignored, as Cargo ignores them.
5. Each package's name and version are checked as on a lock file row, and its source gives `resolved_kind` and `resolved_host` by the rules in "How a Cargo.lock is read". Its executables are deduplicated and sorted, as Cargo's set keeps them, and each is checked against the executable grammar. Two keys Cargo reads as the same package ID, compared as in "Sources Cargo reads as one", such as the same registry written with and without a trailing `/`, are one package to Cargo, which keeps the last list in file order: they are one row with `binaries` empty, and `resolved_host` empty when their hosts differ. So are two keys whose sources rust-url parses to one URL, by the rewrites in "Sources Cargo reads as one". Both rules join keys transitively, so a key that matches one key by its canonical source and another by its parsed URL makes all three one row. Keys with the same name and version where one source is outside the URL allowlist may be one package ID, whose entry Cargo's map may have written over, and are each listed with `binaries` and `resolved_host` empty. Both are counted in `values_unchecked`.
6. After checking the budget again, `.crates2.json` is read the same way. A missing or empty file gives no build details, which is what Cargo has then too.
7. `.crates2.json` is parsed as Cargo's `CrateListingV2`: UTF-8, one JSON object with a required `installs` object, each value an object with the required fields above of the types serde reads (arrays of strings, booleans and a string), the optional ones a string or null, other keys any JSON value, and nothing after the object. A named field written twice is refused, as serde refuses it, and a package ID written twice in `installs` keeps its last value, as serde_json does. Each key must be a package ID Cargo reads. A file Cargo refuses is a `rust_install_record_malformed` row about `.crates2.json`. A file with a UTF-16 surrogate escape that is not a high surrogate followed at once by an escaped low one, a number past a 64-bit float's range, or nesting past 120 levels, near serde_json's limit of 128, is a value Cargo may refuse and this table does not decide, and is a `rust_install_record_unchecked` row. In both cases the packages `.crates.toml` lists are still listed, without build details and with `scan_complete = 0`, because they are still installed and Cargo will refuse to install or uninstall until the file is fixed.
8. Each package's build details come from the `.crates2.json` record whose key Cargo reads as the same package ID. A package with no such record has no build details, as Cargo then fills in defaults rather than reading them. A record with exactly those defaults, a `release` profile, no features, both feature flags false, and a null or absent `version_req`, `target` and `rustc`, with no other key, is the one Cargo writes for such a package when it next saves the file (`InstallInfo::from_v1`), and gives no build details either. Each `.crates2.json` key whose source is outside the URL allowlist is counted in `values_unchecked`, whatever package it names, as Cargo reads every key's source before it removes the records `.crates.toml` does not list, so it may refuse the whole file, and then no package has build details, as for a file this table does not decide. A package with several such records gets none, and is counted in `values_unchecked`. The executables always come from `.crates.toml`, which Cargo keeps over `.crates2.json`'s. A record whose `bins` lack an executable `.crates.toml` lists, one the `binaries` column drops, such as a name past 128 bytes, included, or a package whose executables are not reported, gets no build details and is counted in `values_unchecked`: Cargo saves `.crates.toml` before `.crates2.json`, and a Cargo before 1.41 writes only `.crates.toml`, so the record may describe an earlier build. Extra executables in the record alone still match.
9. The profile, target and each feature are checked against their grammars. A value that fails is left out and its record is counted once in `values_dropped`. A feature list longer than 1,024 is not reported and is counted the same way.
10. Each package is a row with `source = 'installed'`, `project_path` the home's `.cargo`, `source_file = '.crates.toml'`, an empty `lockfile_version` and a NULL `checksum_recorded`, as the record has no checksum. Its rows are complete when neither file had a finding and the budget did not stop the read. Each finding is one warning row naming the file it is about.

### What the install record does not cover

- An install root other than `.cargo` in the home. Cargo installs into the `--root` given to `cargo install`, otherwise `CARGO_INSTALL_ROOT`, otherwise the `install.root` setting of a Cargo configuration file, otherwise `CARGO_HOME`, and only otherwise the home's `.cargo`. The first three and `CARGO_HOME` belong to the account's environment or command line, or to configuration files this table does not read, so packages installed elsewhere are not listed and nothing reports them.
- Whether the executables are still in `bin`, or were changed after Cargo installed them. The record says what Cargo installed, and an executable removed by hand stays in it.
- Executables installed other ways, such as `cargo binstall` without its Cargo record, `rustup` components or a system package manager.
- A consistent pair of files while Cargo rewrites them. Cargo writes `.crates.toml` and then `.crates2.json` while it holds a lock on both, and the table reads them one after the other without taking that lock, as it does not write to an account's files, so a read during a `cargo install` can pair one install's executables with another's build details.

## Columns

| Column | Type | Description |
| --- | --- | --- |
| `package_name` | TEXT | The package name as the lock file writes it, which is the name the package's own manifest uses. crates.io does not allow two names that differ only by `-` and `_` |
| `version` | TEXT | The version the lock file pins, a semantic version |
| `relationship` | TEXT | On a lock file row, `direct_root` when the root package declares the package, `direct_workspace` when only another workspace member does, and `indirect` otherwise (see "How the manifests are read"). Empty when the manifests do not establish it, and on an installed row |
| `dependency_type` | TEXT | For a package a workspace member declares, `prod`, `optional`, `build` or `dev`, from the manifest tables that declare it, the first of these when there are several. Empty for an `indirect` package, on an installed row, and when the manifests do not establish it |
| `source` | TEXT | `lockfile` for a package a project's `Cargo.lock` pins, `installed` for a package a home's `.crates.toml` lists, empty on a diagnostic row |
| `source_file` | TEXT | `Cargo.lock` or `.crates.toml` on a package row, and empty on a warning row, whose sentence starts with the file it is about |
| `lockfile_version` | TEXT | `1`, `2`, `3` or `4`: the format Cargo reads the file as, empty when it depends on the workspace, and on an installed row |
| `resolved_kind` | TEXT | `remote` for a registry, `git` for a git repository, `local` for a package on this disk or a registry on this disk |
| `resolved_host` | TEXT | The host of the registry index or git repository, with a port when the URL has one. Empty for a `local` package and for a URL outside the allowlist |
| `checksum_recorded` | INTEGER | `1` when the file has a checksum Cargo keeps for the package, `0` when it has none, as for a package from git or on this disk, and NULL when whether Cargo keeps one depends on the workspace or on which of several records of one package it reads, and on every installed row, as the install record has no checksum |
| `checksum` | TEXT | The SHA-256 digest of the package's `.crate` file in lowercase hexadecimal, as Cargo writes it. `checksum_recorded = 1` with no checksum is a value this table does not report, which a `values_dropped` row also counts |
| `binaries` | TEXT | On an installed row, the executables `.crates.toml` records the install put in the install root's `bin` folder, with the platform's suffix such as `.exe`, sorted and joined by commas. Empty when which list Cargo reads is not established, and on a lock file row |
| `install_profile` | TEXT | On an installed row, the profile `.crates2.json` records the package was built with, such as `release` or `debug`. Empty when `.crates2.json` has no record Cargo keeps for the package, or only the defaults Cargo writes for a package whose build it did not record, and on a lock file row |
| `install_target` | TEXT | The target triple `.crates2.json` records, empty when it records none, as for a package installed before Cargo recorded it |
| `install_features` | TEXT | The features named with `--features` that `.crates2.json` records, sorted and joined by commas |
| `install_all_features` | INTEGER | `1` when `.crates2.json` records `--all-features`, `0` when it records that it was not given, NULL when there is no record |
| `install_no_default_features` | INTEGER | `1` when `.crates2.json` records `--no-default-features`, `0` when it records that it was not given, NULL when there is no record |
| `project_path` | TEXT | The project's directory, or the home's `.cargo` on an installed row (see "What reaches a column") |
| `user` | TEXT | The account the project was found for |
| `uid` | BIGINT | The account's uid, matching core osquery's per-user tables. On Windows the last part of the SID |
| `user_id` | TEXT | The whole SID on Windows, the uid on macOS and Linux |
| `scan_complete` | INTEGER | `1` when the row's lock file or install record was read in full with nothing left out and the scan of its project was not stopped partway, `0` otherwise and on every diagnostic row |
| `warning` | TEXT | Empty on a package row. A diagnostic sentence on a warning row (see "Warning codes") |

### Column order

The columns run in the order `js_packages` uses: the package a hunt filters on, its version, how the project depends on it and of which kind, the kind of record and the file it comes from, where it is fetched from, what the lock file records to verify it, what an install put on disk and how it was built, the project and user it was found for, and whether the project's listing is complete.

### What `scan_complete` means

`scan_complete`, like every yes-or-no column in this table and in core osquery, is an INTEGER: `1` means yes and `0` means no. On a package row, `scan_complete = 1` means the table read the row's lock file to the end and left nothing in it out, and the scan of the project was not stopped partway. Every diagnostic row reads `0`.

`scan_complete = 0` on a package row means the listing from its file is short or not certain: an entry or a value in it was dropped or not checked, its checksums are not reported, the file was past a per-file cap, or the query's row cap, byte cap or time budget, or its cancellation, stopped partway through that project. A finding about a lock file is reported in a warning row that names the project and the file. A cap, the time budget or a cancelled query is reported in a warning row for the user.

A file Cargo refuses is `rust_lockfile_malformed`, one that declares a format version this table does not read is `rust_lockfile_version_unsupported`, a file past one of the decode limits below is `rust_lockfile_too_many_values`, and a file with a number past the range of BurntSushi/toml, an integer past int64's or a float past float64's, is `rust_lockfile_number_unreadable`: none lists a package, so the project has only that warning row. The same is true for a lock file that could not be read, is over the size cap, is a symbolic link this scan did not follow, has its content stored with a cloud storage provider, or was refused by a safety check (a hard link, another account's ownership, or on Linux a FUSE filesystem). A project with no lock file has no package rows, and only a warning row about a root `Cargo.toml` the scan could not read.

So a project's inventory is complete when every one of its package rows reads `scan_complete = 1` and it has no warning row about its lock file. This query lists the projects with such a warning row:

```sql
SELECT DISTINCT user, project_path, warning FROM rust_packages
WHERE project_path != '' AND warning != '' AND package_name = '';
```

`scan_complete` does not describe the user's other projects. A problem finding a user's projects is reported as a warning row for that user, with `project_path` empty. A user's inventory is complete when that user has no warning rows other than the descriptive ones, whose sentences start with "recorded project":

```sql
SELECT DISTINCT user FROM rust_packages
WHERE warning != '' AND warning NOT LIKE 'recorded project%';
```

### How a value is checked

Every value passes these checks before it reaches a column, and nothing that fails is reported altered: no value is normalized, lowercased, trimmed, truncated or redacted to make it pass. An entry that fails is left out and counted in `entries_dropped`. A value that fails on an entry that is still listed is left out and counted in `values_dropped`, once for each of the entry's source and checksum.

| Checked | Rule | Failing is |
| --- | --- | --- |
| the file | at most 8 MiB, UTF-8, as Cargo reads it, valid TOML with arrays and inline tables nested at most 32 deep, at most 8 dots in one key or table header, at most 150,000 keys, dots, array separators, inline tables and table headers, and at most 256 MiB of estimated decoder allocation, each checked before the file is decoded and after a leading UTF-8 byte order mark, which the decoder skips, and the structure Cargo requires (see "How a Cargo.lock is read") | the file: `rust_lockfile_malformed`, `rust_lockfile_too_many_values`, `rust_lockfile_number_unreadable` or `source_too_large`, and nothing is listed from it |
| the format version | `3`, `4` or none | the file: `rust_lockfile_version_unsupported` |
| `package_name` | ASCII letters, digits, `_` and `-`, not starting with `-`, at most 128 bytes. Cargo checks a name when it reads a manifest, not a lock file, and crates.io accepts only these characters | an entry |
| `version` | a version the semver crate reads: three numbers with no leading zero that fit 64 bits, an optional pre-release of dot-separated identifiers, where a numeric one has no leading zero, and optional build metadata, at most 128 bytes. On a package with a source, a version the semver crate refuses makes the file malformed instead | an entry |
| the source | at most 2,048 bytes, read for its kind and host as above. The host is reported only from a URL in the URL allowlist | a URL outside the allowlist: `values_unchecked`, and the kind is still reported. A longer source: a value |
| the source, for a credential | a query other than the `branch`, `ref`, `rev` and `tag` of a git reference, a password, a user name other than `git`, a known credential format anywhere in the value, or a redactable string in the query or fragment | only the kind and the host are reported, and the package is listed: each is counted in `values_dropped` |
| `checksum` | 64 lowercase hexadecimal digits | a value |
| `binaries`, each | ASCII letters, digits, `_`, `.` and `-`, not starting with `.` or `-`, at most 128 bytes, at most 1,024 in one package. Cargo writes a target name with the platform's suffix | a value, counted once for the package, and the others are still reported. A list past the cap is not reported |
| `install_profile` | ASCII letters, digits, `_` and `-`, not starting with `-`, at most 64 bytes | a value |
| `install_target` | ASCII letters, digits, `_`, `.` and `-`, not starting with `.` or `-`, at most 128 bytes. A path to a target specification file and an empty string are outside it. A null or absent target is not checked | a value |
| `install_features`, each | a feature as `--features` names it: `name`, `dep:name`, `package/name` or `package?/name`, with `dep:` never beside `/`, of ASCII letters, digits, `_`, `+`, `.` and `-`, at most 128 bytes, at most 1,024 in one package | a value, counted once for the package with the profile and target, and the others are still reported. A list past the cap is not reported |
| any of the above | contains a known credential format, such as `ghp_` followed by thirty-six characters or an AWS access key id | the same as for the value |
| packages in one file | at most 10,000 | `entries_truncated` |
| records in one file | at most 20,000 package records read, counting records that are later dropped | `entries_truncated` with `limit=20000`, and the rest of the file is not read |

The table reports the host and kind of a source only. User information, path, query and fragment are never reported, so a package from a private registry shows that registry's host without a token, a password or a path. A git commit and the `git@` user are not counted: a fragment names a commit, and the user is not a secret.

### Warning codes

Every warning row contains one sentence from a fixed list in `warnings.go`, followed by details in brackets, such as `[count=4]`. The column reports the sentence, so a query selects a kind of warning with `LIKE` on the sentence's opening words, or on the file-name prefix.

**About a project's lock file.** `project_path` names the project, and the sentence starts with `Cargo.lock: `. The file's package rows read `scan_complete = 0`.

| Code | Sentence | Details |
| --- | --- | --- |
| `source_unreadable` | this lock file or install record could not be read, so what it records is missing from this project's rows | `reason=`, the failure class |
| `source_too_large` | this lock file or install record is larger than the limit this scan reads, so what it records is missing from this project's rows | `limit=`, in bytes |
| `source_link_refused` | this lock file or install record is a symbolic link this scan did not follow, so what it records is missing from this project's rows | none |
| `project_read_refused` | a lock file or install record in a recorded project was refused by a safety check rather than being absent, so it exists and was deliberately not read | `reason=hard_link` or `reason=owner_mismatch` |
| `source_userspace_filesystem` | a lock file or install record in a recorded project is on a filesystem implemented in userspace, where a read may fetch its contents on demand, and was not read | `count=1` |
| `source_cloud_placeholder` | the content of this lock file or install record is stored by a cloud storage provider and was not read, so its packages are missing from this project's rows | none |
| `rust_lockfile_malformed` | this Cargo.lock could not be parsed as TOML, or has a structure, source, package ID or version Cargo refuses, so none of its packages are listed | `line=`, the line of the first syntax error, when it is known |
| `rust_lockfile_version_unsupported` | this Cargo.lock declares a format version this table does not read, so none of its packages are listed | none |
| `rust_lockfile_too_many_values` | this TOML file has more keys, values and tables, more dots in a key, or deeper nesting of TOML arrays and tables than this scan decodes, or would take more memory to decode than this scan allows, so none of its packages are listed | `limit=32` for the nesting depth, `limit=8` for the dots in a key, `limit=150000` for the values, `limit=268435456` for the decode estimate |
| `rust_lockfile_number_unreadable` | this TOML file has a number past the range this scan's decoder reads, so none of its packages are listed | `line=`, the line of the number |
| `rust_lockfile_checksums_ignored` | this Cargo.lock records checksums in its [metadata] table, and Cargo discards every checksum the file records when it reads the file as format 2 or later, which it does here or may do depending on the workspace, or matches a [metadata] key to a package by rules that depend on the workspace, so no checksum is reported for its packages, and checksum_recorded is NULL where whether Cargo keeps one is not established | none |
| `entries_dropped` | entries in this Cargo.lock or install record have a name or version outside the Rust package grammar, longer than this table reports, or containing a known credential format, or are replaced through a [replace] table by a package the file may record, which is listed in its place, and are not listed | `count=` |
| `values_dropped` | values in this Cargo.lock or install record, a package's source, checksum, executables, profile, target or features, are outside their grammar, longer or more numerous than this table reports, or contain a known credential format, a query a git reference does not explain, a password or a user name other than git, so they are not reported, and the packages are listed without them, and a source's kind and host are still reported when they pass their checks | `count=` |
| `values_unchecked` | values in this Cargo.lock or install record, a source URL outside the URL allowlist in a package, a dependency, a [replace] target, an unused patch or a [metadata] key, a replaced package on this disk that also lists dependencies, an unused patch on this disk with a version the semver crate refuses, or lock file records or install record keys Cargo reads, or may read, as one package, are in a form Cargo reads and this table does not check, so Cargo may refuse the file or read it differently, and its packages are listed, without the host of a URL outside the URL allowlist, without the checksum of a package several records name, and without the executables or build details of a package whose record is not established | `count=` |
| `entries_truncated` | this Cargo.lock or install record lists more packages than this scan reads, so packages past the limit are not listed, and a Cargo.lock's format version and checksums are reported only where the packages read establish them | `limit=10000` for the package cap, or `limit=20000` when the record cap stopped the read |

**About a project's manifests.** `project_path` names the project, and the sentence starts with `Cargo.toml: `. The read failure codes above are reported about the root `Cargo.toml` too. Each marks the rows of the project's `Cargo.lock` `scan_complete = 0`: every row for `rust_manifest_malformed`, `rust_manifest_unresolved` and `rust_member_stored_elsewhere`, the counted rows for `rust_dependency_type_unresolved`.

| Code | Sentence | Details |
| --- | --- | --- |
| `rust_manifest_malformed` | this Cargo.toml could not be parsed as TOML, or has a structure Cargo refuses, so which packages the workspace declares is not established, relationship and dependency_type are empty on the rows of this project's Cargo.lock, and its packages with no source are listed as local packages | none |
| `rust_manifest_unresolved` | this project's Cargo.lock has no Cargo.toml beside it, or the Cargo.toml or a workspace member's Cargo.toml it names could not be read or is in a form this table does not resolve, such as a members pattern with ** or a character class, a member Cargo.lock does not list, or a dependency it does not decide, so which packages are workspace members and which the workspace declares is not established, relationship and dependency_type are empty on the rows of this project's Cargo.lock, and its packages with no source are listed as local packages | none |
| `rust_member_stored_elsewhere` | a workspace member directory this Cargo.toml names is stored with a cloud storage provider, or on a network or userspace filesystem unlike this account's home, and was not read, so which packages are workspace members and which the workspace declares is not established, relationship and dependency_type are empty on the rows of this project's Cargo.lock, and its packages with no source are listed as local packages | `reason=cloud_placeholder`, `network_filesystem` or `userspace_filesystem`, for the first directory refused |
| `rust_dependency_type_unresolved` | packages in this project's Cargo.lock are linked from a workspace member that no table of its Cargo.toml declares them in, or that declares one name in tables of different kinds which resolve to several packages, so their dependency_type is empty | `count=` |

**About an account's install record.** `project_path` is the home's `.cargo`, and the sentence starts with `.crates.toml: ` or `.crates2.json: `. The read failure codes above, and `entries_dropped`, `values_dropped`, `values_unchecked`, `entries_truncated`, `rust_lockfile_too_many_values` and `rust_lockfile_number_unreadable`, are reported about these files too. A finding about either file marks the account's installed rows `scan_complete = 0`.

| Code | Sentence | Details |
| --- | --- | --- |
| `rust_install_record_malformed` | Cargo refuses this install record, as it is not UTF-8, TOML or JSON, or has a structure, package ID or version Cargo does not read, and Cargo will not install or uninstall for this account until it is fixed, so a .crates.toml Cargo refuses lists no packages, and with a .crates2.json Cargo refuses the packages .crates.toml lists are listed without how they were built | `line=`, for a `.crates.toml` TOML syntax error, when it is known |
| `rust_install_record_unchecked` | this .crates2.json has a value Cargo may refuse that this table does not check, an unpaired UTF-16 surrogate escape, a number past the range of a 64-bit float or deep nesting, so the packages .crates.toml lists are listed without how they were built | none |
| `cargo_home_stored_elsewhere` | this .cargo folder is stored with a cloud storage provider, or on a network or userspace filesystem unlike this account's home, and was not read, so the packages installed with cargo install are not listed | `reason=cloud_placeholder`, `network_filesystem` or `userspace_filesystem`. It names `.crates.toml` |

**About finding the user's projects, a named `project_path`, and a user that was not scanned, and the descriptive rows.** These codes and sentences are the ones the [go_modules](../go_modules/README.md) table reports, worded for packages and lock files, with `Cargo.lock` as the file a `project_path_without_rows` row names. A `_during_home` code marks the package rows of the project it stopped in `scan_complete = 0`. The descriptive rows, whose sentences start with "recorded project", describe what the table reads rather than something it failed to read.

## What reaches a column

Every column has a value from a closed set, an integer, a value checked against the package name, version, host, checksum, executable, profile, target or feature grammar above, the account's name and identifiers as osquery's `users` table reports them, or the project path. Each grammar is checked when the file is parsed and again when the row is reported.

- **The project path** is the one value with no grammar, because a user names their directories. It is redacted for issuer token formats and for assignments whose option name announces a credential, and it is emptied unless it is absolute, clean and inside the home it was found in. A recorded project whose absolute path is longer than 1,024 bytes is counted in `project_path_malformed` and not read. A directory that a user names after an opaque secret still reaches the column. The redaction and the emptying mean `project_path` is not a unique key. The one exception is the three warning rows about a path a `project_path` constraint names, which contain that path as the query wrote it: it is the query writer's own text, not a byte any scanned account chose.
- **The grammars are not a guarantee against free text.** A package name or a version's build metadata, an executable name or a feature can still be an opaque string a user chose, and only the distinctive credential formats are dropped.
- **The source** is reported as a kind and a host only. A lock file can contain a URL with a token in its query, a password in its user information, or a token in its path. None of them is reported, the host still is when it is valid, and each is counted in `values_dropped`.
- **The warning column** contains a fixed sentence the table defines for each kind of problem, integers, values from closed sets, and the file-name prefix, which is `Cargo.lock`, `Cargo.toml`, `.crates.toml` or `.crates2.json`. No parser or filesystem error text reaches it, because that text can quote the file or the path.

## Containment and reads

The lock file is read the way every file in this family of tables is: from the account's home down, one component at a time with symbolic links refused, with hard links and another account's files refused, with its size bounded, and without opening a file a cloud provider stores. [Containment and reads in the go_modules README](../go_modules/README.md#containment-and-reads) describes each rule, and they apply here unchanged:

- A recorded project outside the home is not read, and containment folds case on macOS and Windows.
- A lock file that is a symbolic link is followed one hop on macOS and Linux when its target is a regular file in the same home. A link that is not followed, such as one to another account's file, a link to a link, or any link on Windows, is a `source_link_refused` row, because a project that keeps its lock file behind a link would otherwise read as one with no packages.
- A lock file another account owns is refused and reported as `project_read_refused` with `reason=owner_mismatch`. A file owned by the home's account, or by root on POSIX or SYSTEM, Administrators or TrustedInstaller on Windows, is read.
- A project in a cloud storage provider's folder, or on a network or userspace filesystem the home is not on, is counted and not read, and a lock file whose content a provider stores is not read and is reported in a `source_cloud_placeholder` row, so a read never makes a cloud storage provider download a file.

## Size caps

| What | Cap | When it is reached |
| --- | --- | --- |
| each lock file | 8 MiB. The largest public `Cargo.lock` files, of workspaces with about 1,500 packages, are under 1 MB | the file is not read, and a `source_too_large` row reports it |
| each `.crates.toml` and `.crates2.json` | 4 MiB. One installed package's record is a few hundred bytes | the file is not read, and a `source_too_large` row about it reports it. A `.crates.toml` over the cap lists nothing, and one `.crates2.json` over it leaves the packages without build details |
| packages from one `.crates.toml` | 10,000 | the rest are not listed, and an `entries_truncated` row reports it |
| executables and features of one installed package | 1,024 each, of 128 bytes each | the list is not reported and is counted in `values_dropped` |
| nesting in `.crates2.json` | 120 levels, under serde_json's limit of 128 | the file is a `rust_install_record_unchecked` row |
| keys, dots, array separators, inline tables and table headers, counted before the file is decoded | 150,000. A `Cargo.lock` has about ten for each package | the file is not decoded, and a `rust_lockfile_too_many_values` row reports it |
| arrays and inline tables nested | 32 deep. Cargo nests two deep | the file is not decoded, and a `rust_lockfile_too_many_values` row with `limit=32` reports it, as Cargo may read it |
| dots in one key or table header | 8. Cargo writes at most one. The decoder's allocation for a key grows with the square of its parts | the file is not decoded, and a `rust_lockfile_too_many_values` row with `limit=8` reports it, as Cargo may read it |
| what decoding the file allocates, estimated before it is decoded as an upper bound on what BurntSushi/toml v1.6.0 allocates | 256 MiB | the file is not decoded, and a `rust_lockfile_too_many_values` row reports it. The estimate is the one `python_project_packages` applies to `uv.lock` and `poetry.lock`, whose README describes what it charges, and is tested there against random documents. A comment is charged once as file bytes, and not again in the path of a key that follows it inside a multi-line inline table or array, which the decoder builds without it. The near-cap tests here allocate at most about 102 MiB |
| packages from one file | 10,000 | the rest of the file is not listed, an `entries_truncated` row reports it, and that file's rows are incomplete |
| package records read from one file | 20,000 | the rest is not read, an `entries_truncated` row with `limit=20000` reports it, no checksum is reported, and that file's rows are incomplete |
| a package name, a version, a source, a host | 128, 128, 2,048 and 253 bytes | the entry, or the value, is dropped and counted |
| member manifests read, directories listed for `members` patterns, and steps matching those patterns, in one project | 256 manifests, 64 listings of at most 1,000 entries each, and 16,777,216 steps | the workspace is unresolved: a `rust_manifest_unresolved` row, and the lock file's rows have no relationship and read `scan_complete = 0` |
| package rows in one query, one per package per project | 100,000 | the user being read stops: the project it stops in keeps the rows that fit, marked incomplete, a `row_limit_reached_during_home` row reports it, and each user after it gets a `row_limit_reached_before_home` row |
| bytes of package rows in one query, each row measured as it is reported | 64 MiB | as for the row cap, reported as `output_size_reached_during_home` and `output_size_reached_before_home` |

The project list caps (`~/.claude.json` at 4 MiB, the other lists at 1 MiB, 1,000 recorded projects per account, 500 `workspaceStorage` records per editor, and 1,024 bytes for a project's path) are the ones the go_modules README describes. Diagnostic rows are kept whatever the row and byte caps, so that a stopped scan still says what it missed.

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
FROM rust_packages t LEFT JOIN users u USING (uid);
```

On Windows, `uid` is the last component of the SID, which two accounts can share, so join on the whole SID, which `user_id` has and osquery's `users` table reports as `uuid`:

```sql
SELECT u.username, u.description, t.*
FROM rust_packages t LEFT JOIN users u ON u.uuid = t.user_id;
```

## Example queries

Every project that pins a version of a crate an advisory names, with the file's completeness so a reader knows what to trust. crates.io does not allow two names that differ only by `-` and `_`, and an advisory can spell a name either way, so the comparison folds them:

```sql
SELECT user, project_path, package_name, version, resolved_kind, resolved_host, scan_complete
FROM rust_packages
WHERE replace(package_name, '_', '-') = 'openssl-src' AND version = '300.1.0+3.1.0';
```

The range of versions of one crate that lock files pin:

```sql
SELECT version, COUNT(DISTINCT project_path) AS projects FROM rust_packages
WHERE source = 'lockfile' AND package_name = 'tokio' GROUP BY version ORDER BY projects DESC;
```

Packages from git, or from a registry whose index host is neither `github.com`, where crates.io's git index is, nor `index.crates.io`, where its sparse index is. A source outside the URL allowlist has an empty `resolved_host`, so the query leaves it out, as it may be crates.io under another spelling. `resolved_host` is a host only, so this query does not tell crates.io from another registry whose index is on `github.com`, such as `registry+https://github.com/acme/private-index`, which it leaves out. A host is reported with its port when the URL gives one, so the query compares the host without it:

```sql
SELECT DISTINCT resolved_kind, resolved_host, package_name, version FROM rust_packages
WHERE resolved_kind = 'git' OR (resolved_kind = 'remote' AND (CASE WHEN instr(resolved_host, ':') > 0
    THEN substr(resolved_host, 1, instr(resolved_host, ':') - 1) ELSE resolved_host END)
  NOT IN ('', 'github.com', 'index.crates.io'));
```

Packages from a registry with no checksum Cargo keeps, which Cargo then cannot check against the registry's on the next build:

```sql
SELECT user, project_path, package_name, version, resolved_host FROM rust_packages
WHERE resolved_kind = 'remote' AND checksum_recorded = 0;
```

One project, including one no client recorded:

```sql
SELECT package_name, version, resolved_kind, scan_complete, warning FROM rust_packages
WHERE project_path = '/Users/alice/code/service';
```

Every package installed with `cargo install` into a home's `.cargo`, with the executables it put on disk and how it was built:

```sql
SELECT user, package_name, version, resolved_kind, resolved_host, binaries, install_profile,
  install_features, scan_complete
FROM rust_packages WHERE source = 'installed';
```

The packages each project declares directly, by kind, which `relationship` and `dependency_type` give when its manifests establish them:

```sql
SELECT project_path, package_name, version, relationship, dependency_type FROM rust_packages
WHERE source = 'lockfile' AND relationship IN ('direct_root', 'direct_workspace')
ORDER BY project_path, dependency_type, package_name;
```
