# `bazel_modules`

A table of the registry module versions that projects on this host pin in `MODULE.bazel.lock`: one row per module version that a recorded project's lock file records. Bazel resolves a project's modules from a registry, such as the Bazel Central Registry, and runs the selected modules' module extensions and repository rules, which are Starlark code that downloads and runs tools during a fetch. Security uses the table to find projects that pin a module version an advisory names, modules from a registry other than the expected one, and versions the project allows although the registry yanked them.

The table never runs Bazel and never contacts a registry. Core osquery has no Bazel reader.

## What a row establishes

A row records what a lock file states, not what a build fetched.

- Bazel writes `MODULE.bazel.lock` when it resolves the project's modules, and it can lag `MODULE.bazel`.
- `selected = 1` means the lock file records the version's `source.json`, which Bazel fetches only for the version resolution selected, with a hash, or as `not found`, which `source_json_sha256` shows empty and which fails the fetch of that module. `selected = 0` means it records only the version's `MODULE.bazel`, which Bazel fetches for every version it considered. Bazel evaluates a considered version's `MODULE.bazel`, which is restricted Starlark with no file or network access, and runs nothing else of it.
- Dependencies a `WORKSPACE` file declares are not in the lock file. This repository's own lock file, written by Bazel 7.4.1, lists only the modules Bazel itself depends on, because its rules_go and Gazelle come from `WORKSPACE`.

## Sources

The table reads the projects that clients record, then `MODULE.bazel.lock` at each project root. It never walks a directory tree. The lists, their caps, the editor's workspace records and the JetBrains format are read by the same code as the [go_modules](../go_modules/README.md) table, which documents them in full.

### How the lock file is read

The lock file is read as Bazel 7.2.0 to 10.0.0rc5 read it (`BazelLockFileFunction.java`, `BazelLockFileValue.java`, `GsonTypeAdapterUtil.java` and `IndexRegistry.java` in `src/main/java/com/google/devtools/build/lib/bazel/bzlmod` at 9.3.3, checked against 7.2.0, 8.9.0, 10.0.0rc4, 10.0.0rc5 and 11.0.0-pre.20261206.2):

- Bazel finds the lock file version with the regular expression `"lockFileVersion":\s*(\d+)` on the file's text, and ignores a file with no match or with another version than its own. It never compares that version with the top-level `lockFileVersion`, which Gson reads with `JsonReader.nextInt`, and which can be missing or null, as the reader skips it and the builder sets Bazel's own version. The table reads `lockFileVersion` 11, which Bazel 7.2.0 writes, to 28, which Bazel 8.9.0, 9.3.3 and 10.0.0rc4 write, 30, which 11.0.0-pre.20261028.2 to 11.0.0-pre.20261206.2 write, and 31, which 10.0.0rc5 writes, when the first match fits an `int` and is also the top-level `lockFileVersion` integer, in the same digits. When the first match is one of those versions and the top-level `lockFileVersion` is another value Gson reads, such as `28.0`, `28e0`, another integer that fits an `int`, null or none, as when the first match is in a nested object, or is a string, whose text the table does not check, the file lists nothing, with `bazel_lockfile_not_modeled`. A top-level value `nextInt` refuses, such as `28.5`, an integer past an `int`, an object or `true`, fails the read, so the file lists nothing, with `bazel_lockfile_malformed`. Any other first match gives `bazel_lockfile_version_unsupported` whatever the top-level value, as those Bazels ignore the file before Gson reads it. Version 30 differs from 28 only in how non-ASCII text in `facts` is encoded, and 31 only in the repo names in `moduleExtensionMetadata`, which can be a map as well as an array (`REPO_NAME_MAPPING_TYPE_ADAPTER` in `GsonTypeAdapterUtil.java`), and the table checks neither. No Bazel writes 29, and no release writes 32, which Bazel's main branch writes from commit 9fa6df1b28.
- `registryFileHashes` maps the URL of each registry file Bazel fetched to its SHA-256, or to `not found` when the file did not exist. A module's file URLs are `<registry>/modules/<name>/<version>/MODULE.bazel` and `.../source.json` (`IndexRegistry.constructUrl`), with `modules` a whole path component, so a host or directory whose name ends in `modules` is not read as a registry, and one file name, so a URL ending in `source.json/MODULE.bazel` is no module file. A registry with `?` or `#` before `modules` is no module file either, nor is a URL whose authority is `modules`, such as `file://modules/...`, which only a registry URI with no authority, which Bazel refuses, would give. Nor is a URL whose registry is `file:` followed by anything but `/`, such as `file:opaque/modules/...`, an opaque URI with no path, which Bazel refuses as a registry (`RegistryFactoryImpl.createRegistry`). Nor is a URL whose registry does not start with `https://`, `http://` or `file:`, such as `relative/modules/...` or `ftp://...`, as Bazel refuses a registry with no scheme or another one, and this table reads those schemes only in the lowercase form Bazel writes. Each module version in one registry is one row. The registry's own `bazel_registry.json` is no module and is skipped.
- A missing or null `registryFileHashes`, `selectedYankedVersions`, `moduleExtensions`, `facts` or `factsVersions` is an empty map, as the reader auto-value-gson 1.3.1 generates for `BazelLockFileValue` skips a null member and its builder sets each of these to an empty map.
- `selectedYankedVersions` maps `<name>@<version>` to the reason a selected version was yanked, for each yanked version the project allows. `yanked` is `1` for a selected row whose name and version it lists, `0` for a selected row it does not list, and NULL for a row that is not selected, since the map says nothing about those, even when it lists the same name and version selected from another registry. Bazel 7.2 keeps a version's `+<build>` part in `Version.toString` and `equals`, and Bazel 7.3 and 7.4 leave it out, and all three write version 11. So in a version 11 file a registry file URL with a build part, which only 7.2 writes, is counted in `values_dropped`, and a `selectedYankedVersions` key with a build part leaves `yanked` NULL, counted. Two such keys that differ only in a build part, such as `a@1.0` and `a@1.0+b`, are two module versions to 7.2 and one key twice to 7.3 and 7.4, which refuse the file, so the file lists nothing, with `bazel_lockfile_not_modeled`. Bazel 7.2.0 to 7.5.0 and 8.0.0 to 8.1.1 parse a digits-only version identifier with `Integer.parseInt` and fail the read on one past 2147483647, and later releases parse it with `Long.parseUnsignedLong`, so up to version 18, which Bazel 8.1.1 writes, a `selectedYankedVersions` key with a digits-only identifier past 2147483647 lists nothing, with `bazel_lockfile_not_modeled`. Bazel 7.6.0 to 7.7.3, which write 13 and 14, and 8.2.0 to 8.4.2, which write 18, parse it with `Long.parseUnsignedLong` and read such a file, but which Bazel reads a project's lock file is not known, so it lists nothing in those versions too. Every Bazel that writes version 20 or later parses it with `Long.parseUnsignedLong`, so such a key is read there.
- A module name must match Bazel's `VALID_MODULE_NAME`, `[a-z]([a-z0-9._-]*[a-z0-9])?`, with no known credential format, and a version the normalized form of Bazel's `Version`: dot-separated identifiers of letters and digits, then optionally `-` and a prerelease of dot-separated identifiers that can contain `-`, with each digits-only identifier small enough for an unsigned 64-bit number. A key outside these forms, an uppercase hash, which Bazel accepts and never writes, and a registry URL whose host is not reported are counted in `values_dropped`.

`moduleExtensions` is read only to decide whether Bazel uses the file, and nothing in it is reported. Gson reads each extension ID as `<label>%<name>`, with an optional `%<isolation key>`, and fails the whole read on a label `Label.parseCanonical` refuses. Each key under an ID is the os and arch the extension was evaluated for, which `ModuleExtensionEvalFactors.parse` reads. A missing or null `moduleExtensions` is an empty map, as `BazelLockFileValue`'s builder sets one and its type adapter skips a null member. From Bazel 8.8.0, the first to write version 28, `isValidLockfile` ignores the file's content when an extension's `generatedRepoSpecs` is null or a repo spec has no `repoRuleId`. The table lists nothing, with `bazel_lockfile_not_modeled`, from a file outside a narrow form of `moduleExtensions`: extension IDs that are a canonical label of letters, digits and `_.+-` path segments, none of them only dots, as in `//.github:ext.bzl` but not `//..:ext.bzl` (`LabelValidator.validatePackageName`), with no isolation key or the one Bazel writes for `use_extension(..., isolate = True)` in the root module or in a module with a non-registry override, `<root>` or `<name>@_`, then a separator and an identifier, the separator `~` in versions 11, 13 and 14, as Bazel 7's `IsolationKey.fromString` splits the key at `~`, and `+` from version 16, as Bazel 8.0.0rc3 and later split it at `+` (a key in version 12, which Bazel 7.4 and 8.0.0rc1 and rc2 write and split differently, is outside the form), whose repo name `RepositoryName.validate` accepts in every Bazel that writes the file's version (never `.` or `..`, `~` but not first and no `+` in versions 11 and 13, Bazel 7's, as 7.2.0 refuses `+` and 7.4.1 accepts it while both write version 11, `+` and no `~` in version 12, which Bazel 8.0.0rc1 and rc2 write, and Bazel 7.4 with `--incompatible_use_plus_in_repo_names`, in version 14, which Bazel 7.5 to 7.7 write with that flag, as `BazelLockFileModule` writes `LOCK_FILE_VERSION + 1` when the repo name separator is `+`, and from version 16, Bazel 8.0.0rc3 and later's, and neither in 15), no main repo ID written both as `//<package>:<target>%<name>` and `@@//<package>:<target>%<name>`, which Gson reads as one key twice, factor keys as `ModuleExtensionEvalFactors.toString` writes them (`general`, `os:<os>`, `arch:<arch>` or `os:<os>,arch:<arch>`), each with an object, as Gson reads a `LockFileModuleExtension` and `ImmutableMap.copyOf` refuses a null one, that has `bzlTransitiveDigest` and `usagesDigest` as padded Base64 text, as `Base64.getEncoder` writes them, since Bazel decodes both with `Base64.getDecoder` and fails on other text, and every other member the version's `LockFileModuleExtension` requires, as its builder fails the read on a missing one and its setters on a null one. In every version that is a `generatedRepoSpecs` object, whose every repo spec is an object with an `attributes` object, as `AttributeValuesAdapter` reads it with `getAsJsonObject`, and, up to version 15, which Bazel 7 and 8.0.0rc1 and rc2 write, a `ruleClassName` string and a `bzlFile` that is a string or null when there is one, as their `RepoSpec` requires, or, from version 16, which Bazel 8.0.0rc3 and later write, a `repoRuleId` that is a rule's name of letters, digits and `_`, after a canonical label in the same form as an extension ID's and `%` for a rule a `.bzl` file defines, as Bazel reads the label with `Label.parseCanonicalUnchecked` and fails on one it refuses. From version 26 the label and `%` are required: Bazel 9 and later, which write 26, 28, 30 and 31, have no native repository rules and read a rule ID with no `%` with a null label, which their `RepoRuleId` never has, while Bazel 8.8 and 8.9, which also write 28, read it as a native rule. Up to version 24, which Bazel 8.7 and earlier write, it is also `recordedFileInputs`, `recordedDirentsInputs` and `envVariables` objects, with a `recordedRepoMappingEntries` array or null when there is one, as Gson reads that table from an array and skips a null member, and in versions 26, 28, 30 and 31, which Bazel 8.8 and later and 9 and later write, a `recordedInputs` array. No release writes version 25 or 27, so a file of either with any extension record lists nothing, with `bazel_lockfile_not_modeled`. The contents of the recorded inputs, of `attributes` and of `moduleExtensionMetadata` are not checked. Numbers in those contents and in `facts` are skipped as text, so one past the range of a `double`, such as an integer of 311 digits, which Starlark reads, does not refuse the file. Bazel 8.8.0 and later, which write version 28, 30 or 31, also read `factsVersions` as a map of extension ID to an `int` and fail the whole read on a key or value Gson refuses, so a file of version 28 or later whose `factsVersions` is present and is not an object of extension IDs in the form above, each with a JSON integer that fits an `int`, lists nothing, with `bazel_lockfile_not_modeled`. Bazel 8.5.0 and later, which write version 24 or later, and development builds that write 22, read `facts` as a map of extension ID to a fact, which `Facts.validateAndCreate` refuses unless it is a dict within `MAX_FACTS_DEPTH`, and fail the whole read on a key or value they refuse, so a file of version 22 or later whose `facts` is present and is not an object of extension IDs in the form above, each with an object with no value nested in more than 7 objects or arrays, the fact included, lists nothing, with `bazel_lockfile_not_modeled`.

These files Bazel refuses list nothing, with `bazel_lockfile_malformed`: a hash that is neither 64 hex digits nor `not found`, a key that appears twice in any JSON object in the file, which Bazel never writes and Gson refuses in a map or can fail on in a record, two `selectedYankedVersions` keys `ModuleKey.fromString` reads as one, such as `<root>` and `@_`, and a `selectedYankedVersions` key with no `@` or a version `Version.parse` refuses. Bazel reads each hash and each yanked reason with Gson's `nextString`, which also reads a JSON number as its text, and Bazel 8.6.0 and earlier read a yanked reason with Gson's own String adapter, which also reads `true` or `false` as text. Bazel never writes either, so a file with a number for a hash or a yanked reason, or a boolean for a yanked reason, lists nothing, with `bazel_lockfile_not_modeled`. Gson's map adapter also reads a map from an array of `[key, value]` arrays (`MapTypeAdapterFactory.Adapter.read` in Gson 2.9.0, which Bazel 7.2.0 uses, and 2.11.0, which 9.3.3 uses), so a `registryFileHashes` or `selectedYankedVersions` array, empty or not, which Bazel never writes, lists nothing, with `bazel_lockfile_not_modeled`. The table needs strict JSON, so a file that Gson's lenient reader accepts and strict JSON does not, such as one with comments, which Bazel never writes, is reported as malformed too. A file with a JSON key that is not valid UTF-8, or that escapes a UTF-16 surrogate (`\ud800` to `\udfff`), lists nothing, with `bazel_lockfile_not_modeled`: Bazel decodes the file with Java's UTF-8 decoder, which replaces malformed bytes, and Gson keeps a lone surrogate, so whether two such keys are one key twice is not decided the same way, and Bazel never writes one.

### What is not covered

- A project that the user never opened in one of the recorded clients, unless a query names it with `project_path`. A lock file that is not at a project root.
- The lock file's `moduleExtensions` and `facts` beyond the form above, which record what module extensions generated, dependencies a `WORKSPACE` file declares, and modules with a non-registry override, which have no registry file.
- A file Bazel refuses for a value in `moduleExtensions` or `facts` other than those checked above, such as an attribute value Gson cannot read, is listed.
- Bazel's output bases and the repositories it fetched there, and the hidden lock file in the output base.
- A recorded project outside the account's home, on another host, recorded as an unusable path, or stored with a cloud provider, on a network filesystem or on a userspace filesystem unlike the home. Each is counted in a warning row and not read.

## Columns

| Column | Content |
| --- | --- |
| `module_name` | the module's name, as the registry file URL names it |
| `version` | the module version, as the registry file URL names it |
| `selected` | `1` when the lock file records this version's `source.json`, with a hash or as `not found`, `0` when it records only its `MODULE.bazel`, NULL in place of `0` when the registry file hashes were cut at 40,000, as its `source.json` can be past the cut |
| `yanked` | `1` when `selectedYankedVersions` lists this version and it is selected, `0` when it does not and the version is selected, NULL for a version that is not selected or whose selection is not known, as the map lists only selected versions, and NULL when a key there has a second `@`, or a build part in a version 11 file |
| `registry_host` | the registry's host, with its port when it has one and it is no larger than 65535, for an `https://` or `http://` registry. Empty for a `file:` registry and a URL this table does not read. A host with a label that starts `xn--`, which shows an internationalized name only encoded, is withheld and counted in `values_dropped`, although Bazel looks it up in DNS as written. So is a host whose every label is a number, decimal or `0x` and hexadecimal digits, unless it is an IPv4 address in dotted decimal: Bazel leaves the host to the JDK's `InetAddress`, which reads `127.1` as 127.0.0.1, `1.2.3.04` as 1.2.3.4 and `010.0.0.1` as 10.0.0.1 and, as of JDK 21, refuses `0x7f.0.0.1`. A name such as `build.0xabc`, which it looks up in DNS, is reported. A `file:` registry with no authority, such as `file:///srv/registry`, or the authority `localhost` is local, and the row can be complete, unless its path starts with two separators once `/modules/` is added: the path `/` itself, or `/` followed by `/`, `\` or a `%` escape, such as `file:////server/share` or `file:///%2Fserver/share`. On Windows the JDK's file handler opens such a path as a UNC path to the network share `\\server\share`, so on every operating system, as a lock file can be copied between them, its host is withheld and counted in `values_dropped`. A `file://` registry with any other authority, such as `file://example.com/registry`, is fetched from that host (`HttpConnector.connect` opens it with the JDK's file handler, which connects to the host over FTP or, on Windows, a UNC path), so its host, and any user information, is withheld and counted in `values_dropped` |
| `source_file` | `MODULE.bazel.lock` |
| `lockfile_version` | the lock file's `lockFileVersion` |
| `project_path` | the project directory. Empty on a warning row about the user |
| `user` | the account name, as osquery's `users` table reports it |
| `uid` | matches the `uid` of core osquery's per-user tables, for `JOIN users USING (uid)`. On Windows it is only the last part of the SID |
| `user_id` | the whole SID on Windows, and the uid on macOS and Linux |
| `module_file_sha256` | the SHA-256 the lock file records for the version's `MODULE.bazel`, empty when it records `not found` |
| `source_json_sha256` | the SHA-256 the lock file records for the version's `source.json`, empty when it records `not found` or none |
| `scan_complete` | `1` when the lock file was read in full with nothing left out, `0` otherwise and on every warning row |
| `warning` | empty on a listed row. On a warning row, a fixed sentence followed in brackets by the details that apply, prefixed with the file and a colon when the problem is in one |

### What `scan_complete` means

On a listed row, `scan_complete = 1` means the lock file was read in full and every entry and value in it was listed or reported. A value counted in `values_dropped`, entries past the cap, and a stop partway through the project make every row of the lock file `0`. A problem finding a user's projects is a warning row for that user, as in [go_modules](../go_modules/README.md#what-scan_complete-means).

### Warning codes

| Code | Sentence starts | About |
| --- | --- | --- |
| `bazel_lockfile_malformed` | this MODULE.bazel.lock is not a JSON object whose lockFileVersion Bazel reads as an integer, or has a key twice in one JSON object, or a registry file hash or yanked version Bazel refuses | a lock file |
| `bazel_lockfile_version_unsupported` | this MODULE.bazel.lock has a lockFileVersion other than 11 to 28, 30 and 31 | a lock file |
| `bazel_lockfile_not_modeled` | this MODULE.bazel.lock has moduleExtensions, facts or factsVersions in a form this table does not check against Bazel's reader, which can ignore or refuse the file, or has a key Bazel can read as different text, or a number or boolean where Bazel reads text, or a registryFileHashes or selectedYankedVersions array, or a top-level lockFileVersion other than the digits Bazel finds first, or a yanked version identifier past an int in version 18 or earlier | a lock file |
| `values_dropped` | registry file hashes or yanked versions in this lock file have a URL, module name, version or hash outside the form this table reads | a lock file, `count=` |
| `entries_truncated` | this lock file lists more module versions or registry file hashes than this scan reads | a lock file, one row for each cap reached, `limit=` with that cap, 10,000 or 40,000 |
| `bazel_yanked_versions_truncated` | this lock file lists more yanked versions than this scan reads | a lock file, `limit=` |
| `source_too_large`, `source_unreadable`, `source_link_refused`, `project_read_refused`, `source_cloud_placeholder` | as in [go_modules](../go_modules/README.md) | a lock file |

The scan's own codes, for the roster, the project lists, storage, the caps and the budget, are the ones [go_modules](../go_modules/README.md) documents, in this table's words.

## Size caps

| Cap | Value | Reaching it |
| --- | --- | --- |
| each lock file | 16 MiB | `source_too_large` |
| module versions listed from one lock file | 10,000 | `entries_truncated` |
| registry file hashes read from one lock file | 40,000 | `entries_truncated`, and `selected` NULL on each row with no `source.json` read |
| `selectedYankedVersions` keys read from one lock file | 10,000 | `bazel_yanked_versions_truncated`, and none of its modules are listed, as two keys that name one version past the cap are not checked |
| rows per query | 50,000 | `row_limit_reached_during_home` |
| bytes per query | 64 MiB | `output_size_reached_during_home` |

## Narrowing by project and user

A `project_path` constraint reads only the named directories, and a `user` constraint only the named accounts, as in [go_modules](../go_modules/README.md#narrowing-by-project). `project_path IN (...)` and `user IN (...)` run one scan per value, and each scan reads only what its value names. A constraint on any other column does not narrow the scan: the table reads every recorded project, and SQLite filters the rows.

## Example queries

To confirm a row, read the project's `MODULE.bazel.lock` and `MODULE.bazel` in a text viewer. Don't run `bazel` or `bazelisk` in the project to check it, `bazel mod graph` included: resolving the modules evaluates the project's `MODULE.bazel` and can run module extensions, and Bazelisk runs the project's `tools/bazel` script in place of Bazel when there is one.

Selected versions of modules an advisory names:

```sql
SELECT user, project_path, module_name, version, registry_host, scan_complete
FROM bazel_modules
WHERE selected = 1 AND module_name IN ('abseil-cpp', 'protobuf');
```

Modules from a registry other than the Bazel Central Registry:

```sql
SELECT user, project_path, module_name, version, registry_host
FROM bazel_modules
WHERE selected = 1 AND registry_host <> 'bcr.bazel.build';
```

Yanked versions that projects allow:

```sql
SELECT user, project_path, module_name, version
FROM bazel_modules
WHERE yanked = 1;
```
