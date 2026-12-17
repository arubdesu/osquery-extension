# `java_runtimes`

One row per Java runtime, a JDK or a JRE, installed at a location this table knows: the system folders installers and packages use, the JetBrains Runtime that JetBrains IDEs bundle, and the folders in each account's home that IntelliJ IDEA, Gradle's toolchain provisioning, SDKMAN, asdf, mise and jabba download runtimes to. Each row reports what the runtime's `release` file states and, for a macOS bundle, its `Info.plist`.

Core osquery has no table for this. The table lists each folder and reads files at fixed paths below each entry. It never walks a directory tree, and it never runs a runtime: `java -version` would execute the code this table inventories.

## What a row establishes

A row records what the runtime's `release` file states. Every JDK 9 and later build writes the file at the top of each image it makes, and the OpenJDK 8 build writes a shorter one. Nothing on the computer updates it, so a runtime patched in place by replacing its files still reads as the version it was built as.

- `vendor` is `IMPLEMENTOR`, the vendor name the build was configured with, such as `Azul Systems, Inc.`, `Eclipse Adoptium`, `Amazon.com Inc.` or `JetBrains s.r.o.`. An unbranded OpenJDK build writes `N/A`, which is reported as written.
- `vendor_version` is `IMPLEMENTOR_VERSION`, such as `Zulu17.40+19-CA` or `Temurin-17.0.13+11`, which identifies the vendor's release. Not every vendor writes it.
- `java_version` is `JAVA_VERSION`: the feature, interim, update and patch numbers, such as `21.0.2`, and the up to three extra numbers a build can add with `--with-version-extra1` to `--with-version-extra3`, such as `21.0.2.0.0.0.1`, with no pre-release or build part, or `1.8.0_402` for JDK 8. The build writes at most seven numbers (`make/autoconf/jdk-version.m4` in openjdk/jdk21u), and jlink writes every one (`ReleaseInfoPlugin.java`), so a value with more is dropped and counted in `values_dropped`, not cut short.
- `runtime_version` is `JAVA_RUNTIME_VERSION`, the full version string, such as `21.0.2+13-LTS`. JDK 8 builds and some jlinked runtimes do not write it, and the column is then empty, never inferred from `java_version`.
- `os_name` and `os_arch` are `OS_NAME` and `OS_ARCH`, the platform the runtime was built for, which can differ from the computer's, for example an `x86_64` runtime under Rosetta.
- `bundle_identifier` and `bundle_version` are `CFBundleIdentifier` and `CFBundleVersion` from the bundle's `Contents/Info.plist`, for a runtime whose home is a macOS bundle's `Contents/Home`, or a directory whose `Contents/Home` link names the directory itself, as mise writes it, read from that directory's `Contents/Info.plist` without following the link, and empty when there is no `Info.plist`. When a runtime directory's `Contents` cannot be opened, whether its `Contents/Home` link names the directory itself, and so whether it has an `Info.plist`, is undecided: the bundle columns are empty, the row is incomplete, and the `Info.plist` is reported as not read, such as `Info.plist: source_unreadable`. A `Contents` that is not there, is a file or is a link, such as mise's Zulu `Contents` link, and a `Contents/Home` that is not there or is not a link, leaves no `Info.plist` to read, and the row stays complete.

### JDK 8

The OpenJDK 8 build writes only `JAVA_VERSION`, `OS_NAME`, `OS_VERSION`, `OS_ARCH` and `SOURCE`, with the legacy architecture names, such as `amd64`. Vendors add keys of their own to some JDK 8 builds and not others. A release file whose `JAVA_VERSION` starts `1.`, whether the value is reported or dropped, is listed with what it states, marked `scan_complete = 0`, beside a `java_release_jdk8_format` row, so the vendor and runtime version columns of a JDK 8 row are never taken as complete.

## Sources

| Location | `location` | Folder | Where the release file is |
| --- | --- | --- | --- |
| macOS installers | `system` | `/Library/Java/JavaVirtualMachines` | `<entry>/Contents/Home/release` |
| Oracle JRE 8 Internet plug-in | `system` | `/Library/Internet Plug-Ins` | `JavaAppletPlugin.plugin/Contents/Home/release` |
| JetBrains Runtime in apps, macOS | `app_bundled` | `/Applications`, `~/Applications` | `<name>.app/Contents/jbr/Contents/Home/release` |
| Linux packages | `system` | `/usr/lib/jvm` | `<entry>/release` |
| Windows installers | `system` | `Program Files\Java`, `Eclipse Adoptium`, `Zulu`, `Amazon Corretto`, `BellSoft`, `Microsoft` | `<entry>\release` |
| IntelliJ IDEA downloads | `intellij` | `~/Library/Java/JavaVirtualMachines` on macOS, `~/.jdks` elsewhere | `<entry>/release` or `<entry>/Contents/Home/release` |
| Gradle toolchains | `gradle` | `~/.gradle/jdks` | `<entry>/release`, `<entry>/Contents/Home/release`, or either one directory below `<entry>`. On macOS `<entry>`, or `<entry>/<dir>` when `<entry>` has neither, is read at its `Contents/Home/release`, then, where it holds a `<name>.jdk` bundle, each bundle's `Contents/Home/release`, then its own `release` |
| SDKMAN | `sdkman` | `~/.sdkman/candidates/java` (macOS, Linux) | `<entry>/release`, or on macOS one directory below |
| asdf | `asdf` | `~/.asdf/installs/java` (macOS, Linux) | `<entry>/release`, or on macOS one directory below |
| mise | `mise` | `~/.local/share/mise/installs/java`, `%LOCALAPPDATA%\mise\installs\java` on Windows | `<entry>/release`, or on macOS one directory below |
| jabba | `jabba` | `~/.jabba/jdk` | `<entry>/release` or `<entry>/Contents/Home/release` |

Each tool's layout comes from its source:

- IntelliJ IDEA names the folder after the download and keeps `Contents/Home` for most macOS archives (`JdkInstaller.kt` in JetBrains/intellij-community at `idea/2026.3.1`).
- Gradle 8.9 and later name the folder `<vendor>-<major>-<arch>-<os>.2` and keep a macOS archive's top directory, except a Zulu archive's, whose top directory is the folder itself. Gradle 8.8 and earlier keep every archive's top directory (`DefaultJdkCacheDirectory.java` in gradle/gradle at `v9.9.4` and `v8.8.0`). On macOS Gradle takes a runtime's home to be the folder's `Contents/Home`, or the `Contents/Home` of a directory in it. A Zulu macOS archive's top directory holds its `zulu-<major>.jdk` bundle beside links into the bundle, `release` among them, and a link Gradle wrote as an empty file would read as a release file with no version. So on macOS every Gradle entry, and every directory one level below one, is read in Gradle's order: its own `Contents/Home`, then, where it holds a `<name>.jdk` directory, the `Contents/Home` of each bundle, each one a runtime of its own, then the directory itself. When its own `Contents/Home` is a link whose text names the directory itself, the layout mise writes (`handle_macos_integration` in `java.rs` in jdx/mise at `v2026.12.9`), the directory is its own home: its own `release` is read as that home's, and its `Contents/Info.plist` as the bundle's, with the name and storage checks the directory already passed, and with no `release` there the directory has no runtime of its own, the link is not counted, and an entry is not listed one level further, so an entry with nothing else in it is counted in `java_home_not_found`. The text names the directory itself when it is the directory's absolute path, or `..`, which climbs from `Contents`, once `.` elements are removed. Absolute text with a `..` element does not, because the system resolves `..` from where the element before it leads. No other cited tool writes a `Contents/Home` link inside a runtime directory: asdf-java writes one from `~/Library/Java/JavaVirtualMachines` or `/Library/Java/JavaVirtualMachines` to its install directory, outside it. When its own `Contents/Home` is any other link, a link to a path in the directory or to a bundle in it included, or the `release` in it is a link, which Gradle would follow, the directory itself is not read, and an entry is not listed one level further. Gradle follows a link to a directory, so a link named `<name>.jdk` that is not followed makes the directory a bundled one too. The directory itself is read only when no bundle has a release file, none was passed over for its name, its storage, a link or the listing cap, and no link in it is counted, so the release file beside a bundle that was passed over, or beside a link Gradle would follow, is not listed as a runtime. A shallow home found first keeps the finding for a listing past the cap.
- SDKMAN moves a macOS archive's `Contents/Home` up, unless the bundle is two levels down (`java_post_osx_tarball` in sdkman/sdkman-hooks).
- asdf-java does the same, except for Zulu and Liberica on macOS, which it keeps whole (`bin/functions` in halcyon/asdf-java).
- mise moves `Contents/Home` up, keeps the rest of `Contents`, `Info.plist` included, and adds a `Contents/Home` link back to the directory, and keeps Zulu's top directory on macOS (`java.rs` in jdx/mise at `v2026.12.9`). Such a directory's `Contents/Info.plist` is read for its bundle columns.
- jabba always keeps `Contents/Home` on macOS (`install.go` in shyiko/jabba at `0.11.2`).

An entry's homes are tried shallowest first, and the first with a release file is the runtime, so mise's `Contents/Home` link back to the same directory is not read twice. macOS Gradle is the exception: as described above, a Gradle directory is read at its `Contents/Home/release` first, as Gradle's `getJavaHome` does, so when a directory has both `release` and `Contents/Home/release`, the row's version is the one in `Contents/Home/release`. A location that keeps an archive's top directory below the entry is listed one level further when the entry has none.

Each tool's folder can be moved by an environment variable, such as `GRADLE_USER_HOME`, `SDKMAN_DIR`, `ASDF_DATA_DIR`, `MISE_DATA_DIR` or `JABBA_HOME`, or by IntelliJ's `jdk.downloader.home` property. Those settings are the account's own and not visible here, so only the default folder is read.

### What these locations do not cover

- jenv: `~/.jenv/versions` contains only links to runtimes installed elsewhere, which `jenv add` makes (`libexec/jenv-add` in jenv/jenv at `0.6.0`).
- Homebrew's `openjdk` formulae, in the Homebrew prefix, which core osquery's `homebrew_packages` lists.
- Runtimes other apps bundle at paths other than `Contents/jbr`, such as Eclipse's JustJ runtime or a jpackage app's `Contents/runtime`, and the JetBrains Runtime of an IDE that JetBrains Toolbox installs on Linux or Windows, whose paths are not fixed.
- Oracle's older Linux RPMs in `/usr/java`, and a runtime a user unpacks anywhere else.
- mise's experimental identity layout (`docs/dev-tools/install-layout.md` in jdx/mise at `v2026.12.9`), which installs each runtime in a directory named `<label>-<hash>` beside `installs/java`, or in `%LOCALAPPDATA%\mise\i` on Windows, and leaves only version links in `installs/java`. On Windows `experimental = true` turns it on by itself, and elsewhere it also needs `install_layout = "identity"`. The mise row in the sources table covers the legacy layout, and the version links, junctions on Windows, are counted in `java_runtime_links_not_followed` and not followed, so a runtime installed in the identity layout is not listed.

## Links

A link is read, never followed. A link in a folder that names a directory beside it, by a relative or an absolute path, is an alias for a runtime listed in its own right and is passed over: mise's `17 -> ./17.0.2` and `latest`, SDKMAN's `current`, jabba's `default` and a Linux package's alternative name beside its directory in `/usr/lib/jvm`. A link's text names a directory beside it when, cleaned, it is one name, so `17.0.2/` and `./17.0.2/.` do and `17.0.2/Contents/Home` does not. Text with a `..` element, such as `other/../17.0.2`, names none, because the system resolves `..` from where `other` leads, which can be a link elsewhere. A link can name another link beside it, as Debian's `default-java` names `java-1.21.0-openjdk-amd64`, itself a link to `java-21-openjdk-amd64`. Each link's text is read in turn, up to 4 links, and the chain is an alias when it ends at a directory beside them. A longer chain, or one that comes back to a link it passed, is not. The folder is listed once, and the links compared with its directories are the ones in that listing, so a link past the 1000-entry cap is neither listed nor counted. Any other link, such as SDKMAN's `sdk install java <name> <path>` for a runtime elsewhere, jabba's `system@` links, or a link through `/etc/alternatives`, is counted in a `java_runtime_links_not_followed` row and marks the folder's rows incomplete. On Windows, fsscan has no link reader, so every junction in a folder, mise's version aliases included, is counted. Microsoft's Program Files folder, `/Applications` and `~/Applications` are shared with other software, so a link in them is passed over and not counted.

A release file, or a directory on the way to it, that is a link is not read. An entry whose only release file is behind a link is counted the same way, and so is a subdirectory one level below an entry, in a location listed one level further, whose release file is behind a link, even when another subdirectory of the entry, or a deeper home of the same subdirectory, has a runtime. Each directory adds every link it refused to one count that a runtime found later never resets: an entry with no runtime counts its own refused home and each counted link beside its subdirectories, not one of them. A link beside the subdirectories is counted too, unless its text names a path in one of them, as a Zulu macOS archive's `bin -> zulu-8.jdk/Contents/Home/bin` and its other top-level links do. Such a link is not a finding, so an entry with no runtime whose only links name paths in its subdirectories is counted in `java_home_not_found`. On macOS every Gradle entry, and every directory one level below one, is listed once and read by one rule, whether a bundle in it is read, dropped, passed over for its storage or has no release file, and whether a runtime is found in it or not: each link in it is counted unless its text names a path in a directory beside it, a bundle whose release file is behind a link is counted, beside a bundle with a runtime too, a bundle whose name is outside the grammar is counted in `entries_dropped`, and a listing past the cap is reported. A refused `Contents/Home` or `release` of the directory's own, other than a `Contents/Home` link whose text names the directory itself, which makes the directory its own home, is counted, beside a runtime or another finding too, unless the link refused is one of the links in it already classified: an outside link, such as a linked `Contents`, which is counted once, or a link into a directory beside it that leads to that directory's `Contents/Home`: a Zulu archive's `release -> zulu-17.jdk/Contents/Home/release`, or a `Contents` link to `<dir>/Contents`, such as `Contents -> zulu-17.jdk/Contents` or `Contents -> jdk-21.0.2+13/Contents`. Gradle's `getJavaHome` takes the `Contents/Home` behind such a link for the directory's home, so the directory's own `release` is not read, and that `Contents/Home` is read once, at every depth: a bundle's with the other bundles, another directory's when an entry with no bundle is listed one level further, except when the entry is its own home through a `Contents/Home` link that names it, because such an entry is not listed one level further, and otherwise as a runtime of its own, probed for its storage as a bundle is, beside any bundles. Any other link into a directory beside it, such as `Contents -> <dir>/deeper/Contents` or `release -> <dir>/extra/release`, names a home this scan does not read, so it is counted and blocks the directory as an outside link does. A refused home behind an outside link, a linked `Contents` too, means the directory itself is not read and an entry is not listed one level further, as for any other link Gradle would follow. So a linked `<name>.jdk` is counted and not taken for a directory with no release file, and a Zulu archive whose bundle is empty is counted in `java_home_not_found`. In the other nested locations, an entry's own `release` or `Contents/Home` behind a link into one of its subdirectories is passed over only when the release file the link leads to is one tried in that subdirectory: its own `release`, or its `Contents/Home/release` when it has no `release` of its own, as for asdf-java's Zulu `release -> zulu-17.jdk/Contents/Home/release` and mise's Zulu `Contents -> zulu-17.jdk/Contents`. A link that leads anywhere else, such as `Contents -> <dir>/deeper/Contents`, `release -> <dir>/extra/release`, or `Contents -> <dir>/Contents` when `<dir>` has a `release` of its own, which is read first, names a home this scan does not read, so it is counted. Any other refused `release` or `Contents/Home` of the entry's own is counted, beside a runtime found in a subdirectory or at the entry's other home too, unless the link refused is one beside the subdirectories already counted.

## Columns

| Column | Type | Description |
| --- | --- | --- |
| `vendor` | TEXT | `IMPLEMENTOR` |
| `vendor_version` | TEXT | `IMPLEMENTOR_VERSION` |
| `java_version` | TEXT | `JAVA_VERSION` |
| `runtime_version` | TEXT | `JAVA_RUNTIME_VERSION` |
| `os_name` | TEXT | `OS_NAME` |
| `os_arch` | TEXT | `OS_ARCH` |
| `bundle_identifier` | TEXT | `CFBundleIdentifier` of the bundle's `Info.plist` |
| `bundle_version` | TEXT | `CFBundleVersion` of the bundle's `Info.plist` |
| `java_home` | TEXT | The runtime's home, the directory its `release` file is in |
| `location` | TEXT | `system`, `app_bundled`, `intellij`, `gradle`, `sdkman`, `asdf`, `mise` or `jabba` |
| `location_path` | TEXT | The folder that was listed |
| `user` | TEXT | The account whose home the folder is in, empty for a system location |
| `uid` | BIGINT | The account's uid as core osquery's per-user tables report it |
| `user_id` | TEXT | The whole SID on Windows, the uid on macOS and Linux |
| `scan_complete` | INTEGER | 1 when the row's `release` file, and its `Info.plist` where there is one, were read in full with nothing left out, and its folder was listed in full |
| `warning` | TEXT | A finding, on a row that lists no runtime |

A finding about one runtime has its `java_home`, `location` and `location_path`. A finding about a folder has its `location` and `location_path`. A finding about the roster, the budget or a cap has neither.

### What `scan_complete` means

`WHERE scan_complete = 1` selects the runtimes whose listing is complete. A runtime row is 0 when its `release` file had a line not in the `KEY="value"` form, no `JAVA_VERSION`, the JDK 8 form, or a value that was dropped, when its `Info.plist` could not be read or parsed, or when its folder had a finding: more entries than the cap, a name that was dropped, a directory with no release file, a link not followed, a runtime directory that could not be opened, in a system folder or a home, or a stop for the budget or a cap. Every finding row is 0.

### How a value is checked

Every reported value is checked against its grammar when the file is parsed and again when the row is reported, and a value that contains a known credential format is dropped. A value that fails is counted in a `values_dropped` row and the runtime is listed without it. A key that appears twice with different values is dropped too, because a reader could take either, in a release file and in an `Info.plist`, and so is a release file key whose other line has a value in neither form, such as `JAVA_VERSION="17.0.16` with no closing quote beside `JAVA_VERSION="21.0.8"`. An `Info.plist` value that is not a string is dropped and counted the same way.

- `vendor`: letters, digits, spaces and `. , & ( ) ' / + _ -`, at most 80 characters.
- `vendor_version`: printable ASCII with no space or quote, at most 80 characters, as the JDK's configure script requires.
- `java_version`: a dotted version number, with JDK 8's `_<update>` and a short pre-release suffix.
- `runtime_version`: a version string of digits, letters and `. + _ -`, starting with a digit.
- `os_name` and `os_arch`: short identifiers.
- `bundle_identifier`: reverse-DNS characters, as Apple requires. `bundle_version`: a dotted version with `+ _ -`.
- Each directory name in `java_home` below `location_path`: letters, digits, spaces and `. _ + @ -`, starting with a letter or digit, at most 128 characters. A directory with another name is counted in an `entries_dropped` row and not read. In Microsoft's Program Files folder, `/Applications` and `~/Applications`, which are shared with other software, such a directory is read for a release file at its home and counted only when it has one, and nothing of it is listed, so an app with another name and no runtime is passed over.

`location_path` is one of the fixed folders in the sources table. For a home folder, the home part comes from the roster, and is redacted for known token formats and emptied unless the folder is inside that home, as `project_path` is in the other tables built on `pkg/projectscan`. A system folder is reported only when it is one this table reads on this platform.

The `release` file format: one `KEY="value"` line per key, as `make/ReleaseFile.gmk` in openjdk/jdk writes them, or `KEY=value` with no quotes, as jlink writes a `--release-info` value it was given unquoted (`ReleaseInfoPlugin.java`). Lines can end in CR LF, and the line feed that ends the last line starts no line of its own. A key is the text before a line's first `=`: a letter, then letters, digits, `_`, `.` or `-`, in either case. A line with no `=` or another key is counted in `java_release_lines_unread`. A blank line is passed over, and so is a line whose key this table does not report, such as `MODULES`, `SOURCE` and the keys vendors add, such as GraalVM's `COMMIT_INFO`, whose value is unquoted JSON, and lower-case ones such as `component_catalog`. Their values are not read, so their form is not checked. A reported key's value cannot contain a quote, and a reported key whose value is in neither form is counted in `java_release_lines_unread`.

The `Info.plist` format: the JDK build writes it as XML text from a template (`make/MacBundles.gmk` in openjdk/jdk). macOS reads it with CoreFoundation's XML property list parser (`CFPropertyList.c` in apple-oss-distributions/CF), and this table refuses a document wherever that parser does in the rules below, so it does not report a value macOS does not read. Only an XML property list whose top element is a dictionary is read, after one UTF-8 byte order mark if the file starts with one, and only that dictionary's `CFBundleIdentifier` and `CFBundleVersion`. A file with no byte order mark that starts with `<?xml` and names an encoding other than UTF-8 before its first `?` or `>`, in `encoding="..."` or `encoding='...'`, is refused, because CoreFoundation's `encodingForXMLData` converts the document from that encoding, even in an instruction such as `<?xml-stylesheet`, whose encoding an XML decoder does not read. Before the `plist` element there can be white space, comments, processing instructions such as the XML declaration, and a `DOCTYPE` declaration with no `[` and no `>` before its end, because CoreFoundation's `skipDTD` reads only `DOCTYPE`, ends a declaration at its first `>`, and reads an internal subset from its first `[`, even inside a quoted literal. A `DOCTYPE` with a `[` is refused, although CoreFoundation reads some internal subsets. White space is checked in the file's text, not as an XML decoder decodes it: between elements, before and inside the `plist` element and after its end, only a literal space, tab, carriage return or line feed counts, the characters CoreFoundation's `skipWhitespace` passes over, so a character reference such as `&#32;` or `&#x0A;`, a no-break space or a CDATA section there is refused. Inside the `plist` element only white space, comments and processing instructions can be between elements, as CoreFoundation's `getContentObject` reads them, so a declaration there is refused, and so is a comment that starts `<!--->`, because `getContentObject` looks for the comment's `-->` from the opener's second dash and ends it there, where an XML decoder reads on. Each tag must name its element as CoreFoundation reads it, up to the first white space, `/` or `>`, and end at its first `>`, so a prefixed tag such as `<x:string>`, which CoreFoundation reports as an unknown tag, and a `>` in an attribute value, where CoreFoundation ends the tag, are refused. A default namespace, which leaves the tag names as they are, is read. After the `plist` element closes there can be literal white space, comments, processing instructions and declarations. CoreFoundation reads nothing after it (`parseXMLPropertyList` notes that it does not check what follows the first element), so its values are the ones reported, and a second element or text there is still refused, although CoreFoundation would read the document. A key or string must be text, character references and CDATA sections included, as CoreFoundation's `parseStringTag` reads them, with no comment or processing instruction inside it that would hide text. Its source text is read as `parseStringTag` does: bytes as they are, a CDATA section's content, `&lt;`, `&gt;`, `&amp;`, `&apos;` and `&quot;`, and a decimal or `x` hexadecimal character reference, whose value `parseEntityReference_pl` keeps in 16 bits, so `&#x1006E;` is `n` to CoreFoundation. A reference CoreFoundation refuses, or one to a surrogate, which it converts to nothing, is refused anywhere. A key, and a reported key's string, is read only when CoreFoundation and an XML decoder read the same text from it, so a reference above `&#xFFFF;`, which an XML decoder reads as another character, and a carriage return, which an XML decoder turns into a line feed, are refused there, because otherwise a key CoreFoundation reads as `CFBundleVersion` could replace the value this table reports. Each key in the dictionary must be followed by a value element of Apple's `PropertyList-1.0.dtd` (`array`, `data`, `date`, `dict`, `real`, `integer`, `string`, `true` or `false`), so a key with no value is refused. Anything else is reported as `java_info_plist_malformed` and none of its values are reported. Every other value is checked element by element against the same DTD, at any depth: a nested dictionary holds keys each followed by a value element, an array holds value elements, `true` and `false` are empty, with no white space before their end tag, and the other value elements hold text only. A `date`, `integer` or `real` must also be text CoreFoundation reads as one, because it refuses the whole document for one it cannot read: a date in the `YYYY-MM-DDThh:mm:ssZ` form with no white space, a decimal integer of up to 18 digits or a hexadecimal one of up to 15, with an optional sign, and a decimal real with an optional exponent, or `nan`, `inf` or `infinity` with an optional sign. A `data`, `date`, `integer` or `real` written as an empty element, such as `<data/>`, or holding a CDATA section is refused, as CoreFoundation refuses it. `data` text is otherwise not checked, because CoreFoundation passes over every character that is not base64. Nothing of these values is kept. A binary property list is not read, because its objects can be shared, so a few kilobytes can describe a tree many megabytes large, and is reported as `java_info_plist_malformed`.

### Warning codes

| Code | Scope | Meaning |
| --- | --- | --- |
| `java_release_malformed` | runtime | The release file is not text, contains a NUL byte or has more than 1000 lines, and the runtime is not listed |
| `java_release_lines_unread` | runtime | Lines with no key, or a reported key whose value is in neither form, were not read, with a count |
| `java_release_jdk8_format` | runtime | The release file is in the JDK 8 form, see [JDK 8](#jdk-8) |
| `java_release_version_missing` | runtime | The release file has no `JAVA_VERSION` |
| `java_info_plist_malformed` | runtime | The `Info.plist` is not an XML property list with a dictionary at its top that CoreFoundation reads, with nothing after it but white space, comments, processing instructions and declarations, a binary property list or a truncated one included |
| `values_dropped` | runtime | Values failed their grammar, were recorded twice, are beside a line for the same key in neither form, are not a string, or contain a credential, with a count, one finding for the release file and one for the `Info.plist` |
| `java_home_not_found` | folder | Directories with no release file at the paths this table reads, with a count. Microsoft's Program Files folder and the app folders are shared with other software, so they are not counted there |
| `java_runtime_links_not_followed` | folder | Links this scan did not follow and could not establish as names of a directory beside them, in the folder or in runtime directories in it, with a count. Links in Microsoft's Program Files folder and the app folders are not counted |
| `entries_dropped` | folder | Directory names outside the grammar, with a count |
| `entries_truncated` | folder | The folder has more than 1000 entries, or a runtime directory listed one level further, or a directory listed for its bundles, has more than 64 |
| `java_folder_stored_elsewhere` | folder | The home folder, with the reason, or runtime directories in it, with the reason and their count, are stored with a cloud provider, or on a network or userspace filesystem the home is not on, and were not read |
| `java_folder_unreadable` | folder | The folder could not be opened, with the reason, or runtime directories in it could not be opened, with the reason and their count |
| `java_system_root_undetermined` | system | The Program Files folder could not be determined |
| `budget_exhausted_system`, `cancelled_system` | system | The query budget ran out while the system locations were read, or the query was cancelled before or while they were read |
| `row_limit_reached_system`, `output_size_reached_system` | system | A cap was reached while the system rows were added |

The findings about one runtime's file, this table's own and those `pkg/projectscan` reports (`source_link_refused`, `source_unreadable`, `source_too_large`, `source_cloud_placeholder`, `source_userspace_filesystem` and `project_read_refused`), are prefixed with the file's name, `release:` or `Info.plist:` and a space. The account, budget and cap findings in a home are those of the other tables built on `pkg/projectscan`. This table words the shared sentences that name projects for runtimes, since it has no projects: a release file that was not read leaves its runtime unlisted, and an `Info.plist` that was not read leaves the runtime listed without its bundle identifier and version.

## Containment and reads

Every read goes through `pkg/fsscan`: each path component is opened with symbolic links refused, a file with more than one hard link is refused, and a file in a home must be owned by that account or a privileged owner. A file in a system location belongs to no account, so the owner check does not apply there, and the hard link refusal does. A home folder, each runtime directory in it, each subdirectory one level below a runtime directory in a location listed one level further, and on macOS each Gradle bundle, is probed before it is listed or read, so one stored with a cloud provider or on a network or userspace filesystem the home is not on is reported and not read. Each entry of a system folder is opened the same way before it is read, so a link is told from a directory, and a runtime directory that cannot be opened is counted, but a system folder's directories are read wherever they are stored.

On Windows, Program Files is the folder the shell reports for `FOLDERID_ProgramFiles`, not an environment variable.

## Size caps

| Cap | Value |
| --- | --- |
| `release` file | 64 KiB |
| `Info.plist` | 256 KiB |
| Lines in a `release` file | 1000 |
| Entries listed in one folder | 1000 |
| Entries listed one level below a runtime directory, or in a directory listed for its bundles | 64 |
| Runtime rows per query | 10000 |
| Bytes of runtime rows per query | 16 MiB |

## Query budget

The homes are read first within the query budget `pkg/fsscan` sets, then the system locations within a budget of their own, so one query can take up to twice the budget. The budget is checked before each read: a folder's listing, each entry, each release file, the `Contents/Home` link that decides whether a runtime directory is its own bundle home, the links' text and a bundle's `Info.plist`. A stop before a release file is read gives no row for it, and a stop after it leaves that row incomplete. A stop leaves the folder being read incomplete and the rest unread, and is reported. The system budget is checked before the Program Files folder is determined, so a query already cancelled or out of time reports `cancelled_system` or `budget_exhausted_system`, not `java_system_root_undetermined`.

## Narrowing by user

`WHERE user = 'alice'` reads only that account's home and skips the system locations, whose rows have no account.

## Example queries

Which computers have a given vendor and version:

```sql
SELECT vendor, java_version, runtime_version, java_home, location, user
FROM java_runtimes
WHERE vendor = 'Azul Systems, Inc.' AND java_version LIKE '17.0.%';
```

Every runtime Gradle provisioned, with whose home it is in:

```sql
SELECT user, vendor, java_version, os_arch, java_home
FROM java_runtimes
WHERE location = 'gradle' AND warning = '';
```

Intel runtimes, which run under Rosetta on an Apple silicon Mac:

```sql
SELECT java_home, os_arch
FROM java_runtimes
WHERE os_arch = 'x86_64' AND scan_complete = 1;
```

The findings, to see what was not listed:

```sql
SELECT location, location_path, java_home, warning
FROM java_runtimes
WHERE warning != '';
```
