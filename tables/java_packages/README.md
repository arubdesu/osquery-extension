# `java_packages`

One row per module that a project on this host locks in a Gradle lock file at its root, and one per file Gradle downloaded into an account's Gradle cache, with the SHA-1 Gradle names the file's folder after. It is an inventory of the files Gradle writes: which module, at which version, locked for which configurations, and which file Gradle downloaded at which SHA-1. It never runs Gradle, Java or a build script, never contacts a repository, and never opens or hashes a cached file. Security uses it to find which computers downloaded a module an advisory names, such as a compromised plugin release or a vulnerable library version, and which projects lock it. Plugins and build script modules run inside the build with the developer's credentials, and `runs_at_build` marks the rows that establish one.

Core osquery has no table for Java dependencies. The name says java rather than gradle because the rows are Maven coordinates, as `js_packages` and `rust_packages` name the language, and Maven's local repository can be a later `source` value.

## What a row establishes

- A lock file row records what the lock file states, not what a build resolved. Gradle uses a lock file only for the configurations the build locks, and a lock file can lag the build scripts. Confirm a match by reading files: the entry in the lock file `source_file` names, the versions the build scripts and `gradle/libs.versions.toml` declare, and the project's CI build logs. Don't run Gradle to confirm it, the `dependencies` and `buildEnvironment` tasks included: running any task runs the project's settings and build scripts and the plugins they apply, so it would run the plugin or build script module under suspicion with the credentials of whoever runs it.
- A cache row records that Gradle downloaded the file for this account, not that a build still uses it. The cache also contains modules of projects the account no longer builds, until Gradle's cache cleanup removes them.
- `file_sha1` is the name of the file's folder, which Gradle computed from the file's content when it stored it. The table does not hash the file, so the row is what Gradle recorded, not a verification of the bytes on disk.

## Sources

The table reads the projects that clients record, then the lock files at each project root, and then each account's Gradle cache. It never walks a directory tree: the cache is listed one fixed level at a time.

| Client | Where it records projects |
| --- | --- |
| VS Code, Code - Insiders, Cursor, Windsurf, VSCodium | the `folder` of each `workspaceStorage/*/workspace.json` under the editor's application-support directory, for the 500 most recently used records, or for a multi-root workspace the `folders` of the `.code-workspace` file the record names |
| IntelliJ IDEA and every other JetBrains IDE | the keys of `RecentProjectsManager` in `JetBrains/<product><version>/options/recentProjects.xml` under the application-support directory |
| Claude Code | the keys of `projects` in `~/.claude.json` |
| Codex | the `[projects."<path>"]` tables in `~/.codex/config.toml` |

The lists, their caps, the editor's workspace records and the JetBrains format are read by the same code as the [go_modules](../go_modules/README.md) table, which documents them in full. A project without a lock file is silent.

### How a lock file is read

Gradle writes one lock file per project for each kind of classpath it locks (`LockFileReaderWriter` in gradle/gradle at `v9.9.4`):

| File | What it locks | `runs_at_build` |
| --- | --- | --- |
| `gradle.lockfile` | the project's own configurations, such as `compileClasspath` and `runtimeClasspath` | NULL |
| `buildscript-gradle.lockfile` | the build script's classpath, with the prefix `ProjectScopeServices` passes | `1` |
| `settings-gradle.lockfile` | the settings script's classpath, with the prefix `DefaultScriptHandlerFactory` passes for the script handler `SettingsFactory` creates | `1` |

Each is read as `LockFileReaderWriter.readUniqueLockFile` and `DependencyLockingNotationConverter` read it at `v9.9.4`:

- The file is decoded as UTF-8, and a byte that is not UTF-8 makes Gradle refuse it. Lines end at `\n`, `\r` and `\r\n`.
- A line that is empty or starts with `#` is skipped, and so is a line that starts with `empty=`, which lists lock IDs with no entries. Nothing is trimmed, so a line of spaces and an indented comment are entry lines.
- Every other line is split on `=` with Java's `String.split`, which drops trailing empty parts. Gradle refuses the file unless that gives two parts: the module notation and the lock IDs.
- The lock IDs are split on `,` the same way, and each lock ID maps to the notation. An empty lock ID maps it to a lock ID that no configuration has.
- When Gradle resolves a locked configuration, it splits each notation its lock ID maps to on `:`, again dropping trailing empty parts, and refuses one that does not give three parts: group, module and version. A notation that only empty lock IDs map to is never split, so it is neither checked nor listed.
- The same notation on several lines is one row with every lock ID, and so are notations that split to the same three parts, such as `g:m:1` and `g:m:1:`, as Gradle collects the modules it converts in a set (`DefaultDependencyLockingProvider.loadLockState`).

A file Gradle refuses is `gradle_lockfile_malformed`, with the number of the line Gradle refuses, and lists nothing. Gradle reads every line before it splits a notation (`readUniqueLockFile`, then `loadLockState`), so a line that does not split on `=` is the one reported, even when a notation before it does not split into three parts. A notation that does not split into three parts makes Gradle refuse the file only when it resolves a configuration whose lock ID maps to it, and the table refuses the file whatever the build locks.

The per-configuration files under `gradle/dependency-locks/` that Gradle 6.3 and earlier wrote (`readLegacyLockFile`), which Gradle 9.9.4 still reads for a lock ID that `gradle.lockfile` does not list, are not read. Neither is a lock file a build script moves with `dependencyLocking { lockFile = ... }`.

### What the project lists do not cover

- A project that the user never opened in one of the clients above, unless a query names it with `project_path`.
- A subproject's lock files: Gradle writes them in each subproject's directory, so they are read only when a client records the subproject itself.
- The modules a build declares in `build.gradle`, `build.gradle.kts`, `settings.gradle` or `settings.gradle.kts`, which are code and are not evaluated, and the version catalog in `gradle/libs.versions.toml`.
- A recorded project outside the account's home, on another host, or recorded as an unusable path, and a project stored with a cloud storage provider or on a network or userspace filesystem the home is not on. Each is counted in a `warning` row and not read.

## The Gradle cache

Gradle downloads every module file a build resolves from a remote repository, its plugins and build script classpath included, into one store in the Gradle user home, at `caches/modules-2/files-2.1/<group>/<module>/<version>/<sha1>/<file>` (gradle/gradle at `v9.9.4`):

- `caches` is `DefaultCacheScopeMapping.GLOBAL_CACHE_DIR_NAME`, and `modules-2` is the cross-version cache that `DefaultArtifactCacheMetadata` names with `CacheLayout.MODULES`. `files-2.1` is `CacheLayout.FILE_STORE`, whose version is the version of `MODULES` with `.1` appended.
- `DefaultArtifactIdentifierFileStore` groups a file by group, module and version, and names it with the artifact's file name. `GroupedAndNamedUniqueFileStore` puts a folder between them named by the SHA-1 of the file's content: `HashCode.toString`'s lowercase hexadecimal, two digits for each byte, with the leading zeros removed (`stripLeadingZeros`). `file_sha1` restores them to 40 digits.
- A plugin that the `plugins {}` block requests resolves through a marker module whose group is the plugin ID and whose module is the ID with `.gradle.plugin` appended (`ArtifactRepositoriesPluginResolver.PLUGIN_MARKER_SUFFIX`), unless a `pluginManagement` resolution rule names the plugin's implementation module with `useModule`, which Gradle then resolves with no marker module (`getMarkerDependency`). A cache row of a marker module reads `runs_at_build = 1`. The plugin's implementation module, which the marker module depends on, is a separate row that reads NULL, as the table does not read the marker's POM.

A module from a local repository is not in this store, as [What the cache does not cover](#what-the-cache-does-not-cover) says.

The Gradle user home is the one `GradleUserHomeLookup` returns: the `gradle.user.home` system property, then `GRADLE_USER_HOME`, then `~/.gradle`. The first two, and the read-only cache that `GRADLE_RO_DEP_CACHE` names (`ArtifactCachesProvider`), exist only in the environment of the process that ran Gradle, so only `~/.gradle` in each home is read, as `build_wrappers` reads only the default distribution folders. The `metadata-2.107` folder beside `files-2.1` is Kryo-encoded and is not read.

### How the cache is listed

The `files-2.1` folder is probed as a project's directory is. One stored with a cloud storage provider, or on a network or userspace filesystem the home is not on, is one `gradle_cache_stored_elsewhere` row and is not listed. A missing folder is silent. Then each level is listed once, with links refused at every component, and only directories are kept at the first four levels:

| Level | Kept when | Cap |
| --- | --- | --- |
| groups | the name passes the group grammar | 10,000 |
| modules in a group | the name passes the module grammar | 1,000 |
| versions in a module | the name passes the version grammar | 1,000 |
| SHA-1 folders in a version | the name is 1 to 40 lowercase hexadecimal digits with no leading zero | 1,000 |
| files in a SHA-1 folder | a regular file whose name passes the file name grammar, in a folder with no entry that may be an in-progress marker | 64 |

The cap counts every entry in the folder, files and links included. A folder is read until its end or its cap, and one that still has entries after eight reads, which only entries vanishing during the reads can cause, is reported as past its cap. A version has one SHA-1 folder for each artifact file, and one more each time a `-SNAPSHOT` version's file changes: Gradle asks for changes once a day by default (`DefaultCachePolicy`), and the older folders stay until they have not been used for 30 days (`CacheConfigurationsInternal`, `LeastRecentlyUsedCacheCleanup`), or for good where cache cleanup is turned off. A SHA-1 folder past its cap lists none of its files: Gradle stores one file in each, and a marker past the cap could name any file the listing reached. Each entry's type is the one the directory listing gives, so an entry is kept or counted even when the scan could not stat it. On Windows, a file a storage provider placed, a file `compact /exe` compressed (WOF) or a Cloud Files file, is a file, though Go reports it as an irregular entry as it does a junction or a WSL symbolic link: the table reads the reparse tag the directory listing gives, and an entry without the directory attribute whose tag is `IO_REPARSE_TAG_WOF`, or `IO_REPARSE_TAG_CLOUD` to `IO_REPARSE_TAG_CLOUD_F`, is a file. Any other irregular entry is counted with the links, such as a WSL symbolic link (`IO_REPARSE_TAG_LX_SYMLINK`), which Windows programs cannot follow, or a file of another provider, such as ProjFS or an HSM, though Gradle can read it. A folder past its cap is `entries_truncated` with the cap as `limit`. A name outside its grammar is counted in `entries_dropped`. A symbolic link, a Windows junction, any entry that is neither a file nor a directory, and a folder inside a SHA-1 folder, where Gradle stores a file, are counted in `gradle_cache_links` and not followed, and a `files-2.1` folder that is itself behind a link, such as a `~/.gradle` that is a link to another volume, is one `gradle_cache_links` row and lists nothing. A folder that could not be listed is counted in `gradle_cache_unreadable` with the reason, and so is a folder that its parent's listing named and that is gone or no longer a directory when the scan opens it, such as one Gradle's cache cleanup removed meanwhile, with `reason=absent`. Each of these makes the rows of the folder it is in incomplete: a link among a group's modules makes every row of that group read `scan_complete = 0`, and leaves the rows of other groups as they are, and a version folder that could not be listed makes the rows of its module's other versions incomplete. A file in a SHA-1 folder that is short makes the rows of its version folder incomplete.

Gradle writes a marker named after a file with `.fslck` appended while it stores the file, and removes it after (`DefaultPathKeyFileStore.IN_PROGRESS_MARKER_FILE_SUFFIX` at `v9.9.4`). Gradle's search leaves out the marker and the file it names, and a lookup deletes both, as the file may be partly written. Gradle asks the volume whether a path with the marker's name exists (`isInProgressFile`), so the volume decides which entry is the marker: macOS and Windows volumes match names without regard to case, and APFS also matches Unicode case variants and normalization forms, such as KELVIN SIGN (U+212A) for `K`. The table does not ask the volume. A name that ends in `.fslck` in any ASCII case is a marker, whatever its type, a directory or a link included, and is counted in `gradle_cache_in_progress` and not in `gradle_cache_links`. A name with a byte outside ASCII in a SHA-1 folder, whatever its type, can be a marker the volume matches, and is outside the file name grammar, so it is counted in `entries_dropped` and not in `gradle_cache_links`. Gradle stores one file in a SHA-1 folder, so a SHA-1 folder with either lists none of its files, and the rows of its version folder are incomplete. On a case-sensitive volume, a file whose marker's name differs from it in case is withheld, though Gradle reads it.

A storage check is made on `files-2.1` only, not on each folder below it, so a network mount inside the cache is listed.

### What the cache does not cover

- A cache in another Gradle user home, the read-only cache, and Maven's `~/.m2/repository`.
- A module a build resolves from a repository in a local folder, such as `mavenLocal()`, which reads `~/.m2/repository`, a `flatDir` folder, or a repository at a `file:` URL. Gradle reads its files where they are and keeps only in-memory caches for it (`ExternalModuleComponentResolverFactory` at `v9.9.4`), so they are not in `files-2.1`.
- Which repository a module came from: no file the table reads records it, so there is no host column.
- Which project downloaded a file.

## Columns

| Column | Type | Description |
| --- | --- | --- |
| `group_id` | TEXT | the module's group, as the lock file or the cache folder writes it. Indexed |
| `artifact_id` | TEXT | the module's name. Indexed |
| `version` | TEXT | the exact version the lock file pins or the cache folder names |
| `configurations` | TEXT | on a lock file row, the lock IDs, which are configuration names, sorted and joined by commas, such as `compileClasspath,runtimeClasspath`. Empty when a lock ID is outside the lock ID grammar or past the cap, and on a cache row |
| `source` | TEXT | `lockfile` or `cache`, empty on a diagnostic row |
| `source_file` | TEXT | the lock file the row comes from, relative to the project, or `.gradle/caches/modules-2/files-2.1`, relative to the home |
| `runs_at_build` | INTEGER | `1` on a `buildscript-gradle.lockfile` or `settings-gradle.lockfile` row and on a cache row of a plugin marker module, NULL otherwise, as the table does not establish whether the module runs at build. A `gradle.lockfile` row for `annotationProcessor`, `kapt` or `kotlinCompilerClasspath` also runs at build and reads NULL |
| `file_name` | TEXT | on a cache row, the file's name, such as `log4j-core-2.17.1.jar` |
| `file_sha1` | TEXT | on a cache row, the SHA-1 of the file's content as its folder's name states it, 40 lowercase hexadecimal digits |
| `project_path` | TEXT | the project's directory, or on a cache row the home's `files-2.1` folder. Indexed |
| `user` | TEXT | the account the row was found for. Indexed |
| `uid` | BIGINT | the account's uid, as osquery's per-user tables report it |
| `user_id` | TEXT | the whole SID on Windows, the uid on macOS and Linux |
| `scan_complete` | INTEGER | see below |
| `warning` | TEXT | on a diagnostic row, a fixed sentence and its details |

### Column order

The columns run in the order `rust_packages` uses: the module a hunt filters on, its version, how the project depends on it, the kind of record and the file it comes from, whether it runs at build, what identifies the downloaded file, the project and user it was found for, and whether the listing is complete.

### What `scan_complete` means

On a lock file row, `scan_complete = 1` means the table read the row's lock file to the end and left nothing in it out, and the scan of the project was not stopped partway. On a cache row, it means every folder that contains the file was listed in full, with nothing dropped, cut at a cap or left behind a link, and the cache listing was not stopped. Every diagnostic row reads `0`.

A finding about a lock file is a warning row that names the project and starts with the file's name and a colon, such as `gradle.lockfile:`. A finding about the cache names the `files-2.1` folder as `project_path` and starts with `.gradle/caches/modules-2/files-2.1:`. A cap, the time budget or a cancelled query is a warning row for the user.

### How a value is checked

Every value passes these checks before it reaches a column, and nothing that fails is reported altered. Gradle restricts almost nothing in a group, module or version, so the grammars are narrower than what it accepts, and a value outside one is dropped and counted.

| Checked | Rule | Failing is |
| --- | --- | --- |
| the lock file | at most 4 MiB, UTF-8, and the line rules above | the file: `gradle_lockfile_malformed` or `source_too_large`, and nothing is listed from it |
| `group_id`, `artifact_id` | ASCII letters, digits, `.`, `_` and `-`, not `.` or `..`, at most 256 bytes | an entry: `entries_dropped` |
| `version` | printable ASCII without a space, `/`, `\` or `:`, at most 256 bytes | an entry: `entries_dropped` |
| a lock ID | printable ASCII without a space, `,`, `=` or a character Gradle refuses in a configuration's name (`/`, `\`, `:`, `<`, `>`, `"`, `?`, `*` and the vertical bar, `NameValidator` at `v9.9.4`), such as `compileClasspath`, the Dokka plugin's `dokkaHtmlGeneratorRuntimeResolver~internal` and the Asciidoctor plugin's `__$$asciidoctorj$$___r`, at most 128 bytes, at most 256 distinct for one entry, a repeat not counted | a value: `values_dropped`, and `configurations` is empty on that row |
| `file_name` | the version grammar, not `.` or `..`, at most 255 bytes | an entry: `entries_dropped` |
| a SHA-1 folder | 1 to 40 lowercase hexadecimal digits with no leading zero | its files: `entries_dropped` |
| every value | contains no known credential format (`redact.ContainsDistinctiveToken`) | as for its grammar |
| `user` | contains no known credential format. It has no grammar, as osquery's `users` table supplies it | the account: `account_name_dropped` once, and `user` is empty on its rows, which keep `uid` and `user_id` |

### Warning codes

| Code | About | Meaning |
| --- | --- | --- |
| `gradle_lockfile_malformed` | a lock file | Gradle refuses the file, with `line=`. Nothing is listed from it |
| `account_name_dropped` | an account | the account's name contains a known credential format, so `user` is empty on its rows. `uid` and `user_id` identify it |
| `entries_dropped` | a lock file or the cache | entries outside the grammar, with `count=` |
| `values_dropped` | a lock file | entries listed without their lock IDs, with `count=` |
| `entries_truncated` | a lock file or the cache | more than 20,000 entries in a lock file, or a cache folder past its cap, with `limit=`. A SHA-1 folder past its cap lists none of its files |
| `gradle_cache_stored_elsewhere` | the cache | the cache is stored with a cloud storage provider or on a network or userspace filesystem the home is not on, with `reason=`, and is not listed |
| `gradle_cache_unreadable` | the cache | folders that could not be listed, with `count=` and `reason=` |
| `gradle_cache_links` | the cache | links, folders inside a SHA-1 folder, and other entries that are neither a file nor a directory, with `count=`, not followed |
| `gradle_cache_in_progress` | the cache | Gradle's in-progress markers, names ending in `.fslck` in any ASCII case, with `count=`. No file of a SHA-1 folder with one is listed |

The read failures (`source_unreadable`, `source_too_large`, `source_link_refused`, `project_read_refused`, `source_cloud_placeholder`), the project discovery codes, the `project_path` codes and the account codes are the ones `js_packages` reports, with the same sentences in this table's words.

## What reaches a column

Every column has a value from a closed set, a value checked against the grammars above, the account's name and identifiers as osquery's `users` table reports them, or the project path. An account name that contains a known credential format is withheld, as "How a value is checked" describes. The project path is the one value with no grammar, because a user names their directories. It is redacted for known token formats and credential-named assignments and emptied unless it is absolute, clean and inside the home it was found in. The warning column contains a fixed sentence for each code, integers, values from closed sets and the file-name prefix. The warning rows about a path a `project_path` constraint names contain that path as the query wrote it, and the warning rows under a `group_id` or `artifact_id` constraint contain a group and module it names (see "Narrowing by group and module").

## Containment and reads

A lock file is read the way every file in this family of tables is: from the account's home down, one component at a time with symbolic links refused, with hard links and another account's files refused, with its size bounded, and without opening a file a cloud provider stores. [Containment and reads in the go_modules README](../go_modules/README.md#containment-and-reads) describes each rule. A lock file that is a symbolic link the scan does not follow is a `source_link_refused` row, so the project does not read as one with no packages. No file in the cache is opened: each folder is opened only to list its entries.

## Size caps

| What | Cap | When it is reached |
| --- | --- | --- |
| each lock file | 4 MiB. A large project's is under 100 KB | the file is not read, and a `source_too_large` row reports it |
| entries from one lock file | 20,000 | the rest are not listed, an `entries_truncated` row reports it, and the file's rows are incomplete. The rest of the file is still checked for lines Gradle refuses |
| distinct lock IDs of one entry | 256 | `configurations` is empty on the row, counted in `values_dropped` |
| cache folders | the caps in "How the cache is listed" | `entries_truncated`, and the rows of that folder are incomplete. A SHA-1 folder past its cap lists none of its files |
| package rows in one query | 100,000 | the account being read stops, its last project or cache keeps the rows that fit, marked incomplete, a `row_limit_reached_during_home` row reports it, and each account after it gets a `row_limit_reached_before_home` row. A cache with more files than the cap fills it: name a `group_id` to list less |
| bytes of package rows in one query | 64 MiB | as for the row cap, reported as `output_size_reached_during_home` and `output_size_reached_before_home` |

## Query budget

One time budget covers every account in a query, set by `MACADMINS_EXTENSION_WALK_TIMEOUT` and 60 seconds by default. It is checked before each list read, directory probe, file read and cache listing. A stop during the cache listing is a `budget_exhausted_during_home` row, and every cache row of that account reads `scan_complete = 0`.

A query that scans the table more than once, as an `IN` list on `user` or `project_path` or a join can (see [Joining with other tables](#joining-with-other-tables)), has the budget and the row and byte caps for each scan.

## Narrowing by user

`WHERE user = 'alice'` reaches the table as an equality constraint and only that account is read, as in `js_packages`. `user IN ('alice', 'bob')` runs one scan per name, and each scan reads only that account.

Only `user`, `project_path`, `group_id` and `artifact_id` narrow the scan. A constraint on any other column, such as `version IN (...)`, is one scan that SQLite filters.

## Narrowing by project

`WHERE project_path = '/Users/alice/code/service'` reads only the named directory, as in `js_packages`. Naming a home's `files-2.1` folder returns only that cache's rows. Gradle writes no lock file in `files-2.1`, so the folder is never read as a project, whether a query names it or a client records it: a lock file someone put there is not read, and a folder that could not be opened or is stored elsewhere is reported once, as the cache. The 1,024-byte limit on a named project's path does not apply to it, so a `files-2.1` folder in a home with a longer path can be named too. Naming it with a `group_id` or `artifact_id` that the cache has no file of returns nothing, as naming a project whose lock files do not list the module does, and not the `project_path_without_rows` row, whose sentence is about lock files. A cache that was not read in full returns its own warning rows. When the home could not be read, or the query stopped before its cache was read, the `project_path_without_rows` row is returned with the named group and module, because the home's own warning row has an empty `project_path`, which the constraint drops. A warning about another named directory in the home, such as one that could not be opened, does not keep it, as the cache was still read in full. `project_path IN (...)` runs one scan per path it names.

## Narrowing by group and module

`WHERE group_id = 'org.apache.logging.log4j'` lists `files-2.1` and reads only the group folder named `org.apache.logging.log4j` in each home, and adding `artifact_id = 'log4j-core'` reads only its `log4j-core` folder. `artifact_id` alone reads every group and only that module in each. The folder above a named one is listed, rather than the named folder opened, because macOS and Windows match names without regard to case: opening `org.Example` through `org.example` would report a group the folder is not named, and a named file such as `.DS_Store` would read as an unreadable folder. A listing that is short, such as one past its cap, makes the named folder's rows incomplete, and a named folder the listing did not reach is not read. A folder the constraint does not name is not opened, so a sibling module folder that could not be listed, which without the constraint makes its group's rows incomplete, leaves the named module's rows as they are: it has no file of the named module. The lock files are read in full either way, as they are small, and SQLite filters their rows. Equality only, and all of it or none, as for `user`. `group_id = ''`, or spaces alone, selects the diagnostic rows, so it lists the whole cache.

`group_id IN (...)`, `artifact_id IN (...)` or both is one scan with any number of values. It reads only the folders they name, and returns each diagnostic row once:

```sql
SELECT user, source, project_path, group_id, artifact_id, version, scan_complete, warning FROM java_packages
WHERE group_id IN ('org.apache.logging.log4j', 'org.springframework');
```

osquery 5.14 through 5.24.0 loses that list after the first scan of a query that scans the table more than once, as a join or an `IN` list on `user` or `project_path` can ([osquery#9230](https://github.com/osquery/osquery/pull/9230)). 5.24.1 has none of the problems below. On the earlier versions, each later scan reads the whole cache of the accounts it covers rather than the named folders, and its diagnostic rows have an empty `group_id` and `artifact_id`, so SQLite drops them. Two things can then go wrong with no warning row to show it:

- The scan can reach the row, byte or time cap before it reaches a named group, and that group's packages are missing.
- A problem in a group the query does not name, such as a folder that could not be listed, can make a named package's row read `scan_complete = 0`.

On those versions, run one query per account or project, with `=` rather than `IN` on `user` or `project_path` and no join. That is one scan, which keeps the list and reads only the named folders:

```sql
SELECT user, source, project_path, group_id, artifact_id, version, scan_complete, warning FROM java_packages
WHERE user = 'alice' AND group_id IN ('org.apache.logging.log4j', 'org.springframework');
```

Writing the list as `(group_id IN (...) OR warning != '')` returns the diagnostic rows of every scan, but not the missing packages, because osquery then passes no list at all and each scan reads the whole cache.

A named value matches a folder whose name is the same once trailing spaces are removed from both and ASCII letters are lowercased. osquery-go gives the table only each constraint's operator and value, not the collation SQLite compares with, so `group_id = 'org.example' COLLATE NOCASE` reaches the table as `group_id = 'org.example'`. Every folder that SQLite's built-in collations `BINARY`, `NOCASE` and `RTRIM` would match is read, each under its own name, such as `Org.Example`, and SQLite keeps the rows that the query's collation matches. osquery's own `version`, `version_arch`, `version_dpkg` and `version_rhel` collations compare by version segments, so a folder that only one of them matches, such as `org-example` for `org.example` under `version`, is not read.

SQLite applies the constraint to every row the table returns, and a diagnostic row has an empty `group_id`, so it would drop every warning and leave an empty answer that reads as "not downloaded". So under a `group_id` or `artifact_id` constraint each diagnostic row is returned once, with a group and module that every `=` and `IN` term on each column keeps, whether the term compares with `BINARY`, `NOCASE` or `RTRIM`, and the warning still reaches the query. osquery passes each `=` term on a column, and each value of an `IN` list, to the table as one value, without the term it came from or the collation it compares with. A term keeps a row only when it names a value equal to the row's once trailing spaces are removed and ASCII letters lowercased, and SQLite builds an `IN` list into an index, which has each value once, so a term names a value at most once. So the label is a value without trailing spaces that meets two conditions: every named value equal to it in that comparison is the label itself, with or without trailing spaces, and the label is named exactly at least as many times as the values of any other such group. Every term that a row can pass then keeps the label: `group_id IN ('A', 'Org.Example') AND group_id = 'Org.Example'` labels the row `Org.Example`, and `group_id IN ('', 'Z') AND group_id = 'Z'` labels it `Z`. A named value that differs only in ASCII case from no name in the grammar once its trailing spaces are removed, such as `bad/1`, matches no row, so it is left out of both conditions: `group_id IN ('bad/1', 'BAD/1', 'org.example')` labels the row `org.example`, and `group_id COLLATE RTRIM IN (' ', 'bad/1')` lists the whole cache, as `group_id = ' ' COLLATE RTRIM` does. There are at least as many terms as the most times one value is named, so a group with fewer named values than that has none in some term, and no row of it passes every term. It is left out of both conditions too: `group_id COLLATE RTRIM IN ('org.example ', 'com.other') AND group_id COLLATE RTRIM = 'org.example '` labels the row `org.example`. The label is the first such value in sorted order. A diagnostic row's own `group_id` is empty, and when the empty value and values of spaces alone are named at least as many times as the most times one value is named, every term can keep it, so SQLite can keep the diagnostic row of any folder. The whole cache is then listed, and each diagnostic row is returned with the label, or with an empty value when there is none: `group_id IN ('Org.Example', 'org.example', '')` lists the whole cache and returns the diagnostic rows with an empty `group_id`, and `group_id IN ('', 'A') AND group_id IN (' ', 'A')` lists the whole cache and labels the rows `A`, which both terms keep under `BINARY`. When no named value meets both conditions, no value is certain to pass every term: `group_id IN ('Org.Example', 'org.example')` reaches the table as the same two values as `group_id = 'Org.Example' AND group_id = 'org.example' COLLATE NOCASE`, which keeps only `Org.Example`, and as the reverse, which keeps only `org.example`. The diagnostic rows then keep an empty `group_id` or `artifact_id`, which SQLite drops, and the cache listing still reads only the named folders, unless the empty value and spaces alone are named as often as above. A term osquery does not pass the table can still drop the row: one that compares with a column of a table joined after this one, and `group_id = ''`, as osquery leaves out an `=` term whose value is empty, so `group_id = '' AND group_id COLLATE RTRIM IN (' ', 'A')` labels the rows `A`, which `group_id = ''` drops. One copy rather than one for each named pair keeps the rows a query gets within the caps however many values it names. A named value that differs only in ASCII case from no name in the grammar once its trailing spaces are removed matches no folder by these collations, and a constraint that names only such values lists no cache and gets no diagnostic row. The credential check depends on case, so a named value that only it refuses, such as one in the access key ID format, reads the folders it matches without regard to case, and a folder whose name the check refuses is dropped and counted.

## Joining with `users`

Put this table first and join with `LEFT JOIN`, so the table is scanned once and the diagnostic rows with no `uid` are kept:

```sql
SELECT u.username, u.description, t.*
FROM java_packages t LEFT JOIN users u USING (uid);
```

A plain `JOIN users USING (uid)` also scans once, and drops the rows that have no `uid`: osquery indexes `uid` in `users` and not here, so SQLite reads this table first and looks up each row's account.

## Joining with other tables

SQLite scans the table on the inner side of a join once per row of the outer side, unless it can build an index of its own on the inner side. `LEFT JOIN` and `CROSS JOIN` let the query fix the order, because the table on their left is the outer side. A join on `group_id` with this table on the inner side runs one scan per row of the other table, each reading only that group. An `IN` list on `group_id` or `artifact_id` in a join can be lost on osquery 5.14 through 5.24.0, as [Narrowing by group and module](#narrowing-by-group-and-module) describes.

## Example queries

Every computer and project with a module an advisory names, from the cache and the lock files, with the completeness of each row:

```sql
SELECT user, source, project_path, version, configurations, runs_at_build, file_name, file_sha1, scan_complete, warning
FROM java_packages WHERE group_id = 'org.apache.logging.log4j' AND artifact_id = 'log4j-core';
```

The plugin marker modules each account's builds downloaded for the `plugins {}` block. A plugin that a `useModule` resolution rule resolves has no marker module, so this query leaves it out:

```sql
SELECT DISTINCT user, group_id AS plugin_id, version FROM java_packages
WHERE source = 'cache' AND runs_at_build = 1;
```

The modules projects lock for build logic:

```sql
SELECT project_path, group_id, artifact_id, version, source_file FROM java_packages
WHERE source = 'lockfile' AND runs_at_build = 1;
```
