# `swift_packages`

One row per package that a project on this host pins in a `Package.resolved`, per package SwiftPM checked out or downloaded for a project as its workspace state records, and per binary artifact the workspace state records. It covers projects built with the Swift Package Manager and, on macOS, Xcode projects, which use SwiftPM for their packages. It is an inventory of the files SwiftPM writes. It does not run `swift`, `xcodebuild` or git, read a `Package.swift`, which is Swift code that can only be evaluated by running it, or read a checkout's files. Security uses it to hunt for a compromised or vulnerable package when an advisory is published, because a package SwiftPM fetches can run code on the developer's computer at build: a build tool or command plugin, a macro, which the compiler loads and runs, and a binary artifact such as an executable artifact bundle that a plugin runs.

Core osquery has no Swift Package Manager reader.

## What a row establishes

A row records what a file states. Treat it as a candidate to confirm, and confirm it by reading the package's entry in the file `source_file` names, a JSON text file. Do not run `swift package show-dependencies`, `swift package resolve` or `swift build` in the project, or open it in Xcode, to confirm a match: each loads the package graph, which compiles and runs the `Package.swift` of the project and of its dependencies, and can fetch packages and rewrite both files.

- `source = 'resolved'`: a pin in a `Package.resolved`. It is what the next resolve fetches, and so whose plugins and macros the next build runs. It can lag `Package.swift`, and it says nothing about what is checked out on this host.
- `source = 'installed'`: a dependency SwiftPM's workspace state records it checked out or downloaded beside the state file, into `checkouts/` or `registry/downloads/`. It is what SwiftPM last resolved for the project on this host, not a check that the checkout is still there unchanged: SwiftPM clones again when a checkout is missing.
- `source = 'artifact'`: a binary artifact the workspace state records, an XCFramework or an artifact bundle downloaded and extracted beside the checkouts, with the host it came from and its checksum. An artifact bundle whose `artifact_types` has `executable` is code a plugin runs at build.

### Comparing versions

SwiftPM versions are semantic versions. osquery's `version_compare()` and `COLLATE version` order a pre-release after its release and order build metadata, which semantic versioning ignores, so a range query is safe for bare `MAJOR.MINOR.PATCH` versions only. A version with a pre-release or build metadata needs an exact match.

## Sources

The table reads the projects that clients record, then two files at each project root, and on macOS the account's Xcode DerivedData directory. It never walks a directory tree.

| Source | Where it is | What is read |
| --- | --- | --- |
| a recorded project | the lists the VS Code family, JetBrains IDEs, Claude Code and Codex record, read by the same code as [go_modules](../go_modules/README.md) | `Package.resolved` and `.build/workspace-state.json` at the project root |
| Xcode | `~/Library/Developer/Xcode/DerivedData` on macOS | in each project directory, `info.plist` to learn the Xcode project, `SourcePackages/workspace-state.json`, and the Xcode project's `Package.resolved` |

`.build` is SwiftPM's scratch directory (`Workspace.DefaultLocations.scratchDirectory` in `Sources/Workspace/Workspace+Configuration.swift` at `swift-6.4.4-RELEASE`), and its `checkouts`, `registry/downloads` and `artifacts` directories are beside the workspace state.

No project list the other tables read records Xcode, so the table finds Xcode projects through DerivedData. Xcode makes one directory there per project or workspace it opens, named `<ProjectName>-<28 lowercase letters>`. The table lists DerivedData, keeps the directories with a name of that form, which leaves out Xcode's own entries such as `CompilationCache.noindex` and `SymbolCache.noindex`, and reads the 200 most recently modified. Each directory's `info.plist` is read only in the form Xcode writes: an XML 1.0 property list with exactly two keys, each written once, `LastAccessedDate`, a date, and `WorkspacePath`, a string. A key written twice is outside the form even with the same value both times. `WorkspacePath` must be an absolute, clean path ending in `.xcodeproj` or `.xcworkspace` whose directory is inside the home, spelled with the home exactly as osquery's `users.directory` spells it, letter case included, and at most 1,024 bytes, the bound a recorded project's path has. The `Package.resolved` read for it is `<name>.xcodeproj/project.xcworkspace/xcshareddata/swiftpm/Package.resolved` or `<name>.xcworkspace/xcshareddata/swiftpm/Package.resolved`, with every check a project's files get, and the directory containing `WorkspacePath` is the rows' `project_path`. An `info.plist` in any other form, or none, is counted in `swift_derived_data_record_unsupported`, that directory's Xcode project is not read, and its workspace state is still read, with the DerivedData directory's own path as `project_path`.

On macOS, `~/Library/Developer/Xcode/DerivedData` itself is not read as a project, even when a client records it or a `project_path` constraint names it, so a `Package.resolved` directly in it is not read. A directory inside it that a client records is read as any project is.

Xcode is closed source and links SwiftPM's library for its package support, so its files are read with the rules SwiftPM's own files are read with.

### What the sources do not cover

- An Xcode project that has no DerivedData directory, or whose DerivedData is in a location other than the default, set in Xcode's settings.
- A package opened directly in Xcode, whose `WorkspacePath` is the package directory rather than an `.xcodeproj` or `.xcworkspace`, which is counted in `swift_derived_data_record_unsupported`. Its `Package.resolved` is read only when a client records the directory as a project.
- An `.xcodeproj` under a recorded project, because finding one needs a listing of the project root.
- A `.build` moved with `--scratch-path`.
- SwiftPM's shared cache (`~/Library/Caches/org.swift.swiftpm` on macOS, `~/.cache/org.swift.swiftpm` on Linux). Its `repositories/` are bare git mirrors that contain every fetched tag and record no version in use, and the workspace state already names what each project checked out from them. Its registry downloads are not read either.
- Compiled plugins in `.build/plugins/cache`.
- A dependency mirror (`.swiftpm/configuration/mirrors.json`, the shared one, or `SWIFTPM_MIRROR_CONFIG`), which makes SwiftPM fetch a pin from another location. `resolved_host` is the host the file records, and a version 1 pin's identity is derived from the location the file records. Two version 1 pins with one derived identity are `swift_json_form_unsupported`, since a mirror may make them distinct. When a mirror replaces a URL with a path on disk, SwiftPM writes the pin with `kind` `localSourceControl` and the original URL as its `location` (`V2.Pin` in `ResolvedPackagesStore.swift`), and reads it back only where the mirror is configured. Such a pin is listed with `resolved_kind` `local` and no host, and counted in `values_unchecked`, so the file's rows are `scan_complete = 0`, since SwiftPM refuses the file on a host without the mirror.
- A workspace state of versions 1 to 4, which SwiftPM 6.4.4 still reads, and the `prebuilts` of version 7, prebuilt swift-syntax libraries for macros, which are counted in `entries_dropped`. Each prebuilt is still checked as SwiftPM decodes it (an `identity`, a `version` SwiftPM reads, a `libraryName`, an absolute `path`, an optional absolute `checkoutPath`, `products` and `cModules` arrays of strings, and an optional `includePath` array of relative paths, no two with one identity and library name), and one SwiftPM refuses makes the file malformed.

## Columns

| Column | Content |
| --- | --- |
| `package_identity` | SwiftPM's identity for the package, as the file records it, or for a version 1 pin as SwiftPM derives it from `repositoryURL`: the last path component with `.git` removed, lowercased; on an artifact row, the package whose manifest declares the binary target, which is the project itself for a target in its own manifest |
| `package_name` | the name a version 1 pin (`package`) or the workspace state (`name`) records; empty otherwise |
| `version` | the version pinned, checked out or downloaded; empty when the record has none |
| `branch` | the branch a pin or checkout follows; empty when it has none |
| `revision` | the commit, 40 or 64 lowercase hex digits; empty when the record has none, as for a registry package |
| `state` | on an installed row: `checkout`, `registry_download`, `local` (a directory dependency), `edited` (`swift package edit`) or `custom` |
| `resolved_kind` | `remote` (a git repository), `local` (a repository or directory on this disk, a pin whose URL a dependency mirror replaces with a path included) or `registry` |
| `resolved_host` | the host of a remote location, with a port when it has one; never the URL, and empty for a registry package, because `Package.resolved` records no registry location |
| `artifact_target` | on an artifact row, the binary target's name |
| `artifact_kind` | on an artifact row: `xcframework`, `artifacts_archive` or `unknown`; empty when a version 5 path is outside the form read |
| `artifact_types` | on an artifact row, the artifact bundle's types SwiftPM keeps, such as `executable`, joined by commas; empty for a file that records none, a version 5 or 6 workspace state or a version 7 one SwiftPM 6.1 wrote; empty, and counted in `values_dropped`, when more than 8 of the types are ones SwiftPM keeps, or a type is not ASCII, since SwiftPM matches types as Swift strings, which treat canonically equivalent Unicode forms as equal |
| `source` | `resolved`, `installed` or `artifact`; empty on a diagnostic row |
| `source_file` | the file the row comes from: `Package.resolved` or `.build/workspace-state.json` relative to `project_path`, `*.xcodeproj/project.xcworkspace/xcshareddata/swiftpm/Package.resolved` or `*.xcworkspace/xcshareddata/swiftpm/Package.resolved` relative to `project_path`, with `*` for the name the user chose, or `SourcePackages/workspace-state.json` relative to `install_path` |
| `file_version` | the format version the file declares: 1, 2 or 3 for `Package.resolved`, 5, 6 or 7 for a workspace state |
| `install_path` | on an installed or artifact row, the directory the workspace state is in: the project's `.build`, or the project's DerivedData directory |
| `project_path` | the absolute path of the project directory, or of the DerivedData directory when its `info.plist` names no project this table reads; empty on a warning row about the user |
| `user` | the account name, as osquery's `users` table reports it |
| `uid` | matches the `uid` of core osquery's per-user tables, for `JOIN users USING (uid)`; on Windows it is only the last part of the SID |
| `user_id` | the whole SID on Windows, and the uid on macOS and Linux |
| `artifact_checksum` | on an artifact row, the SHA-256 checksum the workspace state records, 64 lowercase hex digits |
| `scan_complete` | `1` (yes) when the file the row comes from was read in full with nothing left out; `0` (no) otherwise, and on every diagnostic row |
| `warning` | empty on a package row; on a diagnostic row, a fixed sentence for the kind of problem, followed in brackets by whichever details apply, and prefixed with the file's `source_file` name, a colon and a space when the problem is in one file |

### Column order

The columns run in the order `go_modules` uses: the package, its state, where it is fetched from, its artifact, the kind of record and the file it comes from, the project and user it was found for, the artifact's checksum, and whether the file's listing is complete.

### What `scan_complete` means

`scan_complete` describes the row's own `source_file`, as in `js_packages`: a malformed workspace state leaves the same project's `Package.resolved` rows complete. On a package row, `scan_complete = 0` means that the file could not be read in full or something in it was left out (an entry dropped, a value not reported, a location whose host was not read, or entries past the per-file cap), or that the scan's row cap, byte cap or time budget, or the query's cancellation, stopped partway through the project. A stop before an Xcode project's `Package.resolved` is read marks the rows already read from its DerivedData workspace state `0` too, since a `project_path` constraint would otherwise leave them without the home's stop warning. Every diagnostic row reads `0`.

A problem finding a user's projects, or listing DerivedData, is a warning row with no package row of its own, and does not change the rows of the files that were read. The descriptive warning rows, which describe what the table reads rather than something it failed to read, start with "recorded project", as in every table of this family, `swift_derived_data_older` included.

### How a value is checked

Both files are JSON, which SwiftPM reads with Foundation's `JSONDecoder` (`JSONDecoder.makeWithDefaults` in `Sources/Basics/JSON+Extensions.swift`). The table reads the narrow form both are written in: valid UTF-8 JSON with no byte order mark, no NUL in the first four bytes, which Foundation takes as UTF-16 or UTF-32 with no byte order mark, and JSON Go reads, nested at most 16 deep, no key repeated in any object, no `\u` escape of a UTF-16 surrogate outside a high and low pair, which Go reads as U+FFFD and Foundation refuses, and the version written as decimal digits. A document outside that form, which Foundation may read differently, is `swift_json_form_unsupported` and lists nothing. Foundation's `JSONScanner` (`Sources/FoundationEssentials/JSON/JSONScanner.swift` in swift-foundation at `swift-6.4.4-RELEASE`) reads a trailing comma, and skips a string or number without checking its characters until the decoder reads that value, so a leading zero, an invalid escape or a control byte in a member SwiftPM ignores still leaves a file SwiftPM reads. A document Go refuses is therefore `swift_json_form_unsupported`, and malformed only when the scanner refuses it whatever the decoder reads: nothing but white space, a string with no closing quote, a `\u` escape with fewer than four bytes or a quote among them, a closing bracket that does not match or a bracket left open, a byte outside a string that starts no JSON token, or anything but white space after the top-level value.

`Package.resolved` is read as `ResolvedPackagesStorage.load` in `Sources/PackageGraph/ResolvedPackagesStore.swift` at `swift-6.4.4-RELEASE` reads it. SwiftPM writes version 3 for a tools version after 5.9, 2 for 5.6 to 5.9 and 1 before that, and refuses any other version. Version 1 nests pins under `object.pins` with `package`, `repositoryURL` and `state`, and versions 2 and 3 have a top-level `pins` array of `identity`, `kind` (`remoteSourceControl`, `localSourceControl` or `registry`), `location` and `state`, version 3 adding `originHash`. A pin's state is a version, with an optional revision, a branch, which needs a revision, or a revision alone, and SwiftPM refuses a pin with none of them.

The workspace state is read as `WorkspaceStateStorage.load` in `Sources/Workspace/Workspace+State.swift` reads it. SwiftPM always writes version 7, reads 1 to 4 with one decoder, 5, 6 and 7 with their own, and discards a file it cannot read, rebuilding it at the next resolve. A dependency has a `packageRef` (`identity`, `kind`, `location`, `name`), a `subpath`, a `basedOn` and a `state` named `local` or `fileSystem`, `checkout` or `sourceControlCheckout`, `registryDownload`, `edited` or `custom`. A checkout's state is a branch, then a version, then the revision alone. A registry download's `scmUrl` is read, as an optional string, only in version 7, and versions 5 and 6 ignore it. An artifact has a `packageRef`, a `targetName`, a `source` (`local`, or `remote` with a `url` and a `checksum`), an absolute `path` and, from version 6, a `kind`. An artifact row's `resolved_kind` and `resolved_host` come from its `source`, and its `packageRef` location, which the row does not report, is not read. Version 5 takes the kind from the extension of the path's last component, compared exactly (`xcframework`, `artifactbundle`, and anything else `unknown`, a leading `.` not starting an extension), and a version 5 path with an empty, `.` or `..` component or a trailing `/`, which SwiftPM normalizes first, or any version 5 path on Windows, has its kind dropped and counted in `values_dropped`. Version 6 writes the kind as a string. Version 7 has two forms: SwiftPM 6.1 writes the string too (`Workspace+State.swift` at `swift-6.1-RELEASE`), and 6.2 and later write an object with one key naming the case, `typedArtifactsArchive` with the bundle's types under `_0`. Each refuses the other's form, so 6.2 and later discard a file 6.1 wrote that has an artifact and rebuild it at the next resolve. Until then the file is still the record of what SwiftPM last resolved for the project, so the table lists it, with `artifact_types` empty since 6.1 records none. A file with both forms is one no SwiftPM reads, and is malformed. SwiftPM keeps the types it knows (`executable`, `staticLibrary`, `swiftSDK`, `experimentalWindowsDLL` and `crossCompilationDestination`) and drops the others as it decodes them, and so does this table.

| Checked | Rule | Failing is |
| --- | --- | --- |
| the file | what SwiftPM's decoder and the code after it accept: each member of the type SwiftPM decodes, present unless optional, not null unless optional, a known `kind` and state, a semantic version where SwiftPM parses one, an absolute path, and an absolute location for a local package in a workspace state (starting with `/` on macOS and Linux), a relative subpath, and no two pins or dependencies with one identity compared without regard to case (version 1 pins excepted, below), or two artifacts with one identity and target, and a version 7 artifact `kind` object with exactly one key that names a case | the file: `swift_resolved_malformed` or `swift_workspace_state_malformed`; nothing is listed from it |
| the file's version | 1, 2 or 3 for `Package.resolved`, 5, 6 or 7 for a workspace state | the file: `swift_resolved_version_unsupported` or `swift_workspace_state_version_unsupported` |
| the forms read | a `basedOn` that is null, or on an edited dependency a dependency whose own `basedOn` is null; a version 7 artifact `kind` object with no key beside the one that names its case, which SwiftPM would ignore; a subpath that is not empty and does not start with `~`; on macOS and Linux, an absolute path, a subpath or an include path that does not start with `/` and a non-ASCII character, which Swift may read as one character with a combining mark that is not `/`; an ASCII identity, so lowercasing it is the same in Swift and here; version 1 pins whose identities, derived from the recorded `repositoryURL`, are all different, since SwiftPM derives them from the location a dependency mirror gives, which this table does not read, so two pins with one derived identity may be distinct to SwiftPM; an ASCII artifact `targetName` and prebuilt `libraryName`, since SwiftPM compares two of them as Swift strings, which treat canonically equivalent Unicode forms as equal; on Windows, where SwiftPM reads paths by Windows rules, an absolute path only as a drive letter, a colon and a backslash (`C:\`), a relative path with no `\`, `:` or leading `/`, and a version 1 `repositoryURL` with no `\` | the file: `swift_json_form_unsupported` |
| `package_identity` | ASCII letters, digits, `.`, `_`, `+` and `-`, starting with a letter or digit, at most 128 bytes, which leaves out one with a percent escape, such as an Azure DevOps repository whose name has a space; not the root package itself, except on an artifact row for a binary target the project's own manifest declares | an entry: `entries_dropped` |
| `package_name`, `artifact_target` | ASCII letters, digits, `.`, `_` and `-`, and `+` in `package_name`, starting with a letter, digit or `_`, at most 128 bytes | a value: `values_dropped` |
| `version` | a semantic version as SwiftPM writes it back: three decimal identifiers with no leading zero, then optional pre-release and build identifiers, at most 128 bytes. A version SwiftPM reads that it writes differently, such as `01.2.3`, is dropped | a value; a version SwiftPM refuses, such as one with a second `+` or a core number past 9223372036854775807, makes the file malformed |
| `branch` | ASCII letters, digits, `.`, `_`, `/`, `+` and `-`, starting with a letter, digit or `_`, at most 255 bytes | a value |
| `revision` | 40 or 64 lowercase hex digits | a value |
| `artifact_checksum` | 64 lowercase hex digits | a value |
| `resolved_host` | read from `https://`, `http://`, `ssh://`, `git://` and the scp form `git@host:path`: a host of lowercase ASCII letters, digits, `-` and `.`, each `.`-separated label 1 to 63 bytes with a letter or digit at both ends and not starting with `xn--`, an IPv4 address only in dotted decimal (any host whose last label is a number, such as `127.1`, `0x7f.0.0.1` or `2130706433`, which git's libcurl and `inet_aton` read as `127.0.0.1`, is not), an optional port from 1 to 65535 with no leading zero, since libcurl reads `0443` as 443, and a path of plain characters | a location with a password, a user name other than `git` (in `ssh://`, where the user name and password run to the last `@`, and the scp form), a query, a fragment or a known credential format is a dropped value; any other form, such as `file://`, an uppercase host or a host outside these rules, is `values_unchecked`, and the package is listed without a host. So is a `localSourceControl` pin whose location is not an absolute path |
| any of the above | contains a known credential format | the same as for the value |
| entries in one file | at most 5,000 | `entries_truncated` |

### Warning codes

Every warning row contains one sentence from a fixed list in `warnings.go`, followed by details in brackets. The column reports the sentence, so a query selects a kind of warning with `LIKE` on its opening words, or on the file-name prefix.

**About one file.** The sentence starts with the file's `source_file` name, a colon and a space. That file's rows read `scan_complete = 0`.

| Code | Means |
| --- | --- |
| `swift_resolved_malformed` | a `Package.resolved` SwiftPM refuses |
| `swift_resolved_version_unsupported` | a `Package.resolved` version other than 1, 2 or 3 |
| `swift_workspace_state_malformed` | a workspace state SwiftPM discards and rebuilds |
| `swift_workspace_state_version_unsupported` | a workspace state version 1 to 4, which this table does not read, or one SwiftPM refuses |
| `swift_json_form_unsupported` | JSON outside the narrow form, or outside the forms read |
| `entries_dropped` | entries not listed, with `count=` |
| `values_dropped` | values not reported on a listed entry, with `count=`; a dropped entry's values are not counted |
| `values_unchecked` | locations of listed entries whose host was not read, or a local pin's location that is not an absolute path, with `count=` |
| `entries_truncated` | entries past the per-file cap, with `limit=` |
| `source_unreadable`, `source_too_large`, `source_link_refused`, `source_cloud_placeholder`, `project_read_refused`, `source_userspace_filesystem`, `source_unusable` | the read failures every table of this family reports |

**About DerivedData.** `project_path` is the DerivedData directory, or one project directory in it.

| Code | Means |
| --- | --- |
| `swift_derived_data_unreadable` | DerivedData, or a project directory in it, could not be listed, or is stored elsewhere than the home, with `reason=` |
| `swift_derived_data_truncated` | more entries than the listing reads, with `limit=` |
| `swift_derived_data_links` | entries that are symbolic links, which are not followed, with `count=` |
| `swift_derived_data_older` | descriptive: project directories past the 200 most recently modified, with `count=` |
| `swift_derived_data_record_unsupported` | project directories whose `info.plist` is outside Xcode's form or missing, with `count=` |

The project discovery, `project_path` and account warnings are the ones `js_packages` reports, worded for SwiftPM files.

## What reaches a column

Every column has a value from a closed set, an integer, a value checked against a grammar above, the account's name and identifiers as osquery's `users` table reports them, the project path or the install path. Each grammar is checked when the file is parsed and again when the row is reported.

- **The project path and the install path** have no grammar, because a user names their directories. Each is redacted for issuer token formats and credential-named assignments, and emptied unless it is absolute, clean and inside the home it was found in. A directory a user names after an opaque secret still reaches the column.
- **A location** is reported as a kind and a host only, so its userinfo, path, query and fragment never reach a column.
- **The warning column** contains a fixed sentence, integers, values from closed sets, and the file-name prefix from a closed set. No parser or filesystem error text reaches it.

## Containment and reads

Every file is read from the account's home down, one component at a time with symbolic links refused, except as below, with hard links and another account's files refused, with its size bounded, and without opening a file a cloud provider stores, as [Containment and reads in the go_modules README](../go_modules/README.md#containment-and-reads) describes. On macOS and Linux, a `Package.resolved` or `workspace-state.json` that is itself a symbolic link is followed one hop when its target is a regular file in the same home, as projects do to share one `Package.resolved` between an Xcode project or workspace and the repository's root. The target gets every check above, its directory gets the storage checks a project's directory gets first, and the rows keep the link's `source_file` and `project_path`. A link elsewhere on the path, such as a `swiftpm` directory that is one, a target that is another link, and a target outside the home are not followed. One the scan does not follow is a `source_link_refused` row for that file, whether or not the project's other file exists, because each file's rows stand alone. A DerivedData `info.plist` that is a symbolic link is never followed, and is a `source_link_refused` row. DerivedData, each project directory in it, and the directory containing an Xcode project get the storage checks a recorded project gets before anything in them is listed or read.

## Size caps

| What | Cap | When it is reached |
| --- | --- | --- |
| `Package.resolved`, a workspace state | 4 MiB | the file is not read; a `source_too_large` row |
| a DerivedData `info.plist` | 64 KiB | the file is not read; a `source_too_large` row |
| JSON nesting | 16 | the file is not read; a `swift_json_form_unsupported` row |
| entries from one file | 5,000 | the rest of the file is checked but not listed, so a file SwiftPM refuses for an entry past the cap still lists nothing; an `entries_truncated` row |
| entries listed in DerivedData | 5,000 | entries past it are not read; a `swift_derived_data_truncated` row |
| project directories read in DerivedData | 200, the most recently modified | older ones are not read; a descriptive `swift_derived_data_older` row |
| package rows in one scan | 20,000 | as in `js_packages`: `row_limit_reached_during_home` and `row_limit_reached_before_home` rows |
| bytes of package rows in one scan | 32 MiB | as in `js_packages`: `output_size_reached_during_home` and `output_size_reached_before_home` rows |

The project list caps, the time budget, accounts that share a home, narrowing by user and joining with `users` are as in [go_modules](../go_modules/README.md).

## Narrowing by project

`WHERE project_path = '/Users/alice/code/App'` reads only that directory's files when a client records it or the query names it, as in `go_modules`. DerivedData is still listed and each project directory's `info.plist` read, because the project it names is only known from it, and only the directories whose project is the named one have their workspace state and Xcode `Package.resolved` read. Naming `~/Library/Developer/Xcode/DerivedData` itself, by its absolute path, returns the rows about the listing, such as `swift_derived_data_links`, and does so when that path is longer than the 1,024 bytes a named project's path can have.

Only `user` and `project_path` narrow the scan. An `IN` list on either runs one scan per value, each reading only what it names, with the time budget and the row and byte caps for each scan. A constraint on any other column, such as `package_identity IN (...)`, is one scan that SQLite filters.

## Control flow

1. `generate` reads the `user` and `project_path` constraints and calls `projectscan.Scanner.DiscoverAll`, which reads the account roster from osquery's `users` table.
2. For each account's home, the scan reads the recorded project lists (`pkg/devclients`), then for each project reads `Package.resolved` and `.build/workspace-state.json` through `parseFile`, which runs `parseResolved` or `parseState`. `buildRows` lists one row per entry with its `source_file`, and the workspace state's rows with the project's `.build` as `install_path`. Each finding about a file is a diagnostic row prefixed with its name, a symbolic link the scan does not follow included (`ReportRefusedLink`).
3. After the project rows, the scan calls `derivedDataRows`, the scanner's `HomeRows`. On macOS it checks the storage of `~/Library/Developer/Xcode/DerivedData`, lists it with `fsscan.ListRecentDirNames`, keeps the 200 most recently modified directories with a project name, and reports links, truncation and older directories.
4. For each kept directory, after its storage check, `readRecord` reads `info.plist` with `pkg/plistxml` and checks Xcode's form. The rows' `project_path` is the directory containing `WorkspacePath`, or the DerivedData directory when the record is not in the form, which is counted.
5. When the query asks about that `project_path`, `readFile` reads `SourcePackages/workspace-state.json` with the DerivedData directory as `install_path`, and, for a record in the form, `resolvedRows` checks the storage of the Xcode project's directory and reads its `Package.resolved`. A file that is a symbolic link is read through `fsscan.ReadLinkTarget`. Each row's `scan_complete` is set from its own file's findings.
6. The scan applies the row and byte caps and the time budget, and `publish` checks each column again against its grammar or closed set before the row is reported.

## Example queries

Every project that pins or has checked out a package an advisory names:

```sql
SELECT user, project_path, source, version, revision, source_file, scan_complete
FROM swift_packages WHERE package_identity = 'swiftlint';
```

Executable artifact bundles, which plugins run at build:

```sql
SELECT user, project_path, package_identity, artifact_target, resolved_host, artifact_checksum
FROM swift_packages WHERE source = 'artifact' AND artifact_types LIKE '%executable%';
```

Packages fetched from a host other than GitHub:

```sql
SELECT DISTINCT resolved_host, package_identity FROM swift_packages
WHERE resolved_kind = 'remote' AND resolved_host NOT IN ('', 'github.com')
  AND resolved_host NOT LIKE 'github.com:%';
```

Packages a project's workspace state records at a different version from its `Package.resolved`, for one account, matched by `user_id`, since two Windows accounts can share a `uid`. A pin or checkout with no version, such as one on a branch or a revision, has an empty `version` and is left out. The `source_file` condition pairs a SwiftPM project's two files with each other and an Xcode project's two with each other, since a SwiftPM project and an Xcode project in one directory share a `project_path`:

```sql
SELECT r.user, r.project_path, r.package_identity, r.version AS resolved, i.version AS installed
FROM swift_packages r JOIN swift_packages i
  ON i.user_id = r.user_id AND i.project_path = r.project_path AND i.package_identity = r.package_identity
WHERE r.source = 'resolved' AND i.source = 'installed'
  AND (r.source_file = 'Package.resolved') = (i.source_file = '.build/workspace-state.json')
  AND r.version != '' AND i.version != '' AND r.version != i.version;
```

SQLite scans the table once for one side of the join, and once for each row of that side it matches, reading only that row's project.

Two Xcode projects in one directory share a `project_path`, and the table reports nothing that tells which DerivedData workspace state belongs to which, so for them this query also pairs one project's pin with the other's installed record.
