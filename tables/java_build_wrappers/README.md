# `java_build_wrappers`

One row per Gradle or Maven wrapper that a project on this host configures, and one per Gradle, Maven or mvnd distribution that a wrapper downloaded into an account's home. `gradlew` and `mvnw` run a jar or script committed to the project, and that code downloads a build tool distribution from the URL in the project's properties file into the account's home and runs it, outside any package manager the host's management tools see. Security uses the table to find projects whose wrapper downloads from an unexpected host, distributions with no SHA-256 pinned, committed wrapper jars that do not match a known checksum, and the distributions already on disk when an advisory names a build tool version.

The table never runs a wrapper, a build tool or Java, never contacts a host, and never hashes a distribution. Core osquery has no wrapper reader.

## What a row establishes

A project row, `source = 'project'`, records what a project's properties file configures, not what ran. A home row, `source = 'home'`, records a distribution directory a wrapper created in the account's home, not that a project still uses it.

- A wrapper runs only when a user or a build runs `gradlew` or `mvnw`, and the properties file can change before the next run.
- `version` is the version the distribution's file or directory name states, such as `8.5` for `gradle-8.5-bin.zip`. The wrapper does not read a version: it runs whatever the archive contains. A distribution with a custom name, such as a private mirror's `gradle-8.5-corp-a1b2c3-bin.zip`, has no `version`, and its row stays complete, because nothing was misread. `distribution_name` names it.
- `distribution_version`, on a home row, is the version the downloaded distribution's own files state, read from a file inside one of its jars. It is the version that runs, whatever the distribution is named. A project row has none. A Gradle project row gets it by joining a home row on `distribution_hash` (see [Example queries](#example-queries)). A Maven project row has no `distribution_hash`, so it has no such join.
- A home row can disappear without the user deleting it. Gradle's own cleanup of the Gradle user home, which a build runs from time to time, deletes a distribution whose version is older than the Gradle running the cleanup and that has no version-specific cache directory left under the Gradle user home's `caches` (`UsedGradleVersionsFromGradleUserHomeCaches`), once its URL directory was last modified over a day ago. It deletes the `.ok` markers first, so a directory it stopped partway reads `installed = 0` (`WrapperDistributionCleanupAction` at v9.9.4). The Maven wrapper never removes an old distribution.
- `wrapper_jar_sha256` is the SHA-256 of the jar in the project. Gradle lists the checksum of each official wrapper jar at <https://gradle.org/release-checksums/>, and the Maven wrapper jar is in Maven Central with its checksum.

## Sources

The table reads the projects that clients record, then up to four files at fixed paths in each project, then two folders in each home. It never walks a directory tree.

| Client | Where it records projects |
| --- | --- |
| VS Code, Code - Insiders, Cursor, Windsurf, VSCodium | the `folder` of each `workspaceStorage/*/workspace.json` under the editor's application-support directory, for the 500 most recently used records, or for a multi-root workspace the `folders` of the `.code-workspace` file the record names |
| IntelliJ IDEA and every other JetBrains IDE | the keys of `RecentProjectsManager` in `JetBrains/<product><version>/options/recentProjects.xml` under the application-support directory |
| Claude Code | the keys of `projects` in `~/.claude.json` |
| Codex | the `[projects."<path>"]` tables in `~/.codex/config.toml` |

The lists, their caps, the editor's workspace records and the JetBrains format are read by the same code as the [go_modules](../go_modules/README.md) table, which documents them in full.

In each recorded project the table reads, relative to the project root:

| File | Read by |
| --- | --- |
| `gradle/wrapper/gradle-wrapper.properties` | the Gradle wrapper jar beside it (`wrapperProperties` in `GradleWrapperMain.java` at Gradle v9.9.4) |
| `gradle/wrapper/gradle-wrapper.jar` | hashed with SHA-256, never opened as a jar |
| `.mvn/wrapper/maven-wrapper.properties` | the `mvnw` and `mvnw.cmd` scripts and the Maven wrapper jar (maven-wrapper-3.3.4) |
| `.mvn/wrapper/maven-wrapper.jar` | hashed with SHA-256, never opened as a jar |

A project with neither properties file is silent. A jar without its properties file is not listed, because neither wrapper runs without one.

### How a properties file is read

The Gradle wrapper and the Maven wrapper jar read the file with `java.util.Properties.load(InputStream)` (`loadProperties` in each `WrapperExecutor.java`). The table follows `LineReader.readLine`, `load0` and `loadConvert` in `java/util/Properties.java` at jdk-21-ga step by step:

- Each byte is an ISO-8859-1 character. A line ends at a line feed, a carriage return, or both.
- Spaces, tabs and form feeds at the start of a line are skipped, and so are blank lines. A line whose first character is `#` or `!` is a comment, and a backslash at its end does not continue it.
- An odd number of backslashes at the end of a line joins the next line to it, without that line's leading whitespace.
- The key ends at the first unescaped `=`, `:`, space, tab or form feed. Whitespace after it, and one `=` or `:` in that whitespace, are skipped, and the rest of the line, trailing whitespace included, is the value.
- `\uXXXX` is that UTF-16 unit, `\t`, `\r`, `\n` and `\f` are those characters, and a backslash before any other character is that character, so the `https\://` that Gradle writes is `https://`.
- A later key replaces an earlier one.

`\u` followed by four characters that are not all hexadecimal makes `Properties.load` throw, so the wrapper refuses the file: `wrapper_properties_refused`. So does `\u` with fewer than four characters after it when one of the characters that follow it on the line is not hexadecimal, such as `\uZZ` or a key's `\u0` before its `=`: Java 21 throws on any short escape, and Java 8 reads the characters in order and throws at that one. Two constructs are read differently by Java 8 (jdk8u), Java 11 (jdk-11+28) and Java 21, and a wrapper can run on any of them: `\u` whose characters to the end of the line are all hexadecimal and fewer than four, such as `\u0` at the end of a value, which Java 21 refuses and Java 8 reads past into stale characters of its line buffer, and a comment or an emptied continuation before a line whose reading depends on the old or new `LineReader` rules. Java 8 keeps the backslash state of a comment that ends in a backslash, which changes how the next line ends only when that line is nothing but backslashes, and reads `#` right after an emptied continuation as a key where Java 21 reads a comment. That line is undecided only when it has a backslash, which can join the next line to the key or hold an escape Java 8 refuses: without one, the key starts with `#` or `!`, so it is no key the table reads, and every release reads the next line the same way. Java 9 to 12 do the same, and also skip a comment's characters up to its first backslash without changing that state, so after `# a\` a comment `#x` keeps it in Java 11 and clears it in Java 8, unless the skip reaches the end of their 8192-byte read buffer, where they clear it as well. A blank line after the emptied continuation starts a new line in both, so a comment after it is a comment in both. A file with either construct is `wrapper_properties_undecided`, and no URL or checksum value is listed from it.

A Gradle file without `distributionUrl` is refused, as `readDistroUrl` throws. `validate_distribution_url` is `validateDistributionUrl` as `Boolean.parseBoolean` reads it, so `TRUE` is `1` and `true` followed by a space is `0`. Gradle 8.3 and later validate the URL when the key is absent, and earlier wrappers do not read it, so an absent key is NULL.

A Maven file has three readers at maven-wrapper-3.3.4. The wrapper jar reads it with `Properties.load`. The `mvnw` scripts read it with a `while IFS="=" read -r key value` loop, which compares the text before the first `=` with the key as written, takes the rest of the line with every whitespace character removed, ignores a last line with no line feed, and applies no escapes (`only-mvnw`, and `mvnw` for `wrapperUrl` and `wrapperSha256Sum`). `only-mvnw` keeps the last line that sets a key, and `mvnw` stops at the first `wrapperSha256Sum`. A shell drops a NUL byte or ends the line at it: dash, ksh93 and bash 4.3 and later drop it, and bash 3.2.57, which is `/bin/sh` on macOS and runs the scripts' `#!/bin/sh`, ends the line at it. So a line whose key is the key once its NUL bytes are removed or once the line ends at its first NUL makes the key one the readers disagree on. On macOS `wrapperSha256Sum<NUL>=x` reads as an empty `wrapperSha256Sum` that skips the check, and `distributionUrl<NUL>Backup=x` as an empty `distributionUrl`, which replaces an earlier one, so `only-mvnw` stops there and reads the earlier URL under dash. A NUL in a line that is another key either way, such as `distributionUrlBackup=x<NUL>`, changes nothing for `distributionUrl`. The only-script `mvnw.cmd` reads it with `Get-Content -Raw`, which removes a leading byte order mark and decodes a file that starts with a UTF-16 or UTF-32 byte order mark, and PowerShell's `ConvertFrom-StringData`, which trims names and values, matches a name with its ASCII letters in any case (`StringComparer.OrdinalIgnoreCase`, whose ordinal casing maps no character outside ASCII to an ASCII letter, so `diſtributionUrl` with U+017F is another name), unescapes backslashes, and refuses a name set twice and a line without `=` or that starts with `=`. `only-mvnw.cmd` runs `powershell`, which is Windows PowerShell 5.1, and its `Get-Content` reads a file with no byte order mark in the system's ANSI code page (`Encoding.Default` on .NET Framework), where PowerShell 7 reads it as UTF-8. Every single-byte Windows ANSI code page decodes the byte `0xA0` as a no-break space, which `ConvertFrom-StringData` trims, so in such a file `0xA0` around a name or value is trimmed as well as the whitespace PowerShell 7 trims, and a line counts as setting a key when either version reads it so. The double-byte code pages of Chinese, Japanese and Korean system locales are not modeled. The jar-based `mvnw.cmd` reads `wrapperSha256Sum` with `FOR /F "tokens=1,2 delims=="`, which skips `=` at the start of a line, takes the second token up to the next `=`, and keeps whitespace, so `=wrapperSha256Sum=<sum>` sets it and `wrapperSha256Sum=<sum>=x` reads as `<sum>`. It starts from `SET WRAPPER_SHA_256_SUM=""` and checks the jar only `IF NOT %WRAPPER_SHA_256_SUM%==""`, so `wrapperSha256Sum=""` skips the check there, and is read as no value. Which reader runs depends on the committed script and the operating system, so a value is reported only when the jar's reading, the scripts' reading and, for `wrapperSha256Sum`, the `FOR /F` reading agree, and the line that sets it is the key as written at the start of the line, with no byte order mark before it, `=`, and no backslash, with no other line whose name is the key in any case. In a file that starts with a UTF-16 or UTF-32 byte order mark, a key the jar sets is one the readers disagree on, as PowerShell decodes the bytes the jar reads as an ASCII line as other characters or as part of a comment. Each key read that fails this is counted in `maven_wrapper_readers_differ`, its values are not reported, and its `_recorded` column is NULL. Every Maven reader that runs on an empty checksum treats it as none and skips the check, so an empty `distributionSha256Sum` or `wrapperSha256Sum` that the readers agree on is `_recorded = 0`. The jar-based `mvnw.cmd` sets an empty `wrapperSha256Sum` with `SET WRAPPER_SHA_256_SUM=`, which removes the variable, so its unquoted `IF NOT %WRAPPER_SHA_256_SUM%==""` is a syntax error and it stops before it runs Maven.

A Maven file in which no reader finds a `distributionUrl` that is not empty is refused, as the scripts stop and the jar resolves an empty one to the wrapper's own directory, which it cannot download. A `distributionUrl` that only PowerShell reads, such as `DistributionUrl=`, one after a byte order mark, or one in a UTF-16 file, and one on a line that is the key once a shell drops its NUL bytes or ends the line at the first one, such as `distributionUrl<NUL>=`, are listed with `maven_wrapper_readers_differ` when that shell's last line that is the key has a value. Whether a script finds a URL comes from following both shell readings, dropping the NUL bytes and ending the line at the first one, through every line to the last line each reading takes as the key, with or without a NUL byte. So a later `distributionUrl<NUL>=` with nothing after it clears an earlier URL under both readings, even one on a line without a NUL byte, and a later line without a NUL byte that is the key, which every shell reads the same way, replaces it. A file that `Properties.load` refuses or that Java 8 and Java 21 read differently, in which a script still finds a `distributionUrl`, is listed as well, because the only-script `mvnw` runs without Java: the row has `wrapper_properties_refused` or `wrapper_properties_undecided` and `maven_wrapper_readers_differ` with `count=3`, and no URL or checksum value. Its `distribution_url_credential` is read from the scripts' readings: on a refused file it is `1` or `0`, and on an undecided file it is `1` when a script's URL has a credential and NULL otherwise, as the jar runs with a URL this table does not read.

### The distribution URL

Of `distributionUrl` the table reports the host, whether a part looks like a credential, the Gradle directory name, the distribution's name, and the version and type the file name states. The rest of the URL never reaches a column.

- `distribution_host` is the host, with its port when the URL has one, when the URL is in a form `java.net.URI` reads as written: a scheme and `//`, optional user information, a host name of letters, digits and inner hyphens whose last label starts with a letter when there are several, so `123` is a host name, with one trailing dot allowed, or four dot-separated runs of digits that each read as at most 255, leading zeros included, a port from 0 to 2147483647, which `java.net.URI` reads with `Integer.parseInt`, and a path, query and fragment of the characters `java.net.URI` accepts and does not quote, with `%` escapes, where the query and fragment also accept `[` and `]`. `getHost` returns the host as written, so `services.gradle.org.` and `127.0.0.01` are reported as written, and `Download.safeUri` writes them, and a port above 65535, back into the string `PathAssembler.getHash` hashes. The fragment starts at the first `#` and the query at the first `?` before it, as `java.net.URI` splits them. `java.net.URI` reads the port with `Integer.parseInt` and `safeUri` writes it back as a number, so `corp.example.com:0443` is reported as `corp.example.com:443`, and an empty port, as in `corp.example.com:/`, as no port. An IPv6 literal, a host name `java.net.URI` reads as a registry-based authority, a relative path and a URL with no authority, such as `file:///tmp/a.zip`, have no host. `java.net.URI` reads an authority of registry-name characters (letters, digits, `-_.!~*'()$,;:@&=+`, `%` escapes, and characters outside ASCII that are not spaces or control characters) that does not parse as a server, such as one with `_`, two `@`, an IPv4 byte above 255 or a signed port, as registry-based, with no host. An authority with `[` or `]` must be optional user information of registry-name characters other than `@`, an IPv6 literal `java.net.URI` reads, with an optional scope of letters, digits, `_` and `.`, and an optional port, or `java.net.URI` refuses the URL and nothing but the credential bit is read. A URL with an IPv6 literal, a registry-based authority or no authority still has a path, from which `version` and `distribution_name` are read, as both wrappers take the file name from `URI.getPath`. A URL with an authority and no reported host is counted in `values_dropped`.
- `distribution_url_credential` is `1` when the URL has user information anywhere in it, in a URL of any length, a known credential format, or a name before any `=` that contains `token`, `secret`, `password`, `passwd`, `pwd`, `auth`, `key`, `sig`, `credential`, `session`, `jwt` or `bearer`, in any case. The name of an `=` is the text after the previous `?`, `&`, `;`, `/`, `#`, `=` or line break, so a separator the table does not know is part of the name: in `?a=1,token=x` the name `1,token` contains `token`. User information anywhere is an `@` after any `://` before the next `/`, `?` or `#`, so a URL inside the query or fragment counts, or an `@` after a `:` that has text before it, both in one part between `/`, `?`, `#` and line breaks, as `user:pass@host` has. User information can contain `,`, `;`, `&`, `=`, `+` and `$`, so those do not end a part, and `?next=user:pa;ss@host` counts. Both rules are conservative: a false `1`, such as for `?a=b:c@d` that is not user information, is preferred to a missed credential. No reader sends a URL inside the query as its own credentials, but every reader requests the outer URL as written, so the password in `?next=https://user:pass@host/` reaches the outer host. The URL is checked as written and with its `%` escapes decoded, because `getQuery` and `getPath` decode them before `safeUri` writes the URL back, so `?%74oken=x` is requested as `?token=x`. When a Maven file's readers disagree on the URL, every reader's value is checked: the jar's after its escapes and continuations, each line the scripts' loop reads as `distributionUrl` once its NUL bytes are removed, as written and with its whitespace removed as `trim` removes it, so `?to ken=x` is requested as `?token=x`, and each value `ConvertFrom-StringData` reads for it, with the `Regex.Unescape` escapes `\uXXXX`, `\xXX`, octal, and the control escapes such as `\n`, `\r` and `\cJ` applied, so `?a=1\ntoken=x` is read as a `token` parameter on its own line. A comment or another key does not set the column. A Maven file Java releases read differently (`wrapper_properties_undecided`) runs the jar with a URL this table does not read, so when no script's reading has a credential the column is NULL. A file Java refuses runs no jar, and only the scripts' readings set its column.
- `distribution_hash` on a Gradle project row is the directory the Gradle wrapper keeps the distribution in: the URL without its user information, as `Download.safeUri` rebuilds it, MD5-hashed and written in base 36 with no leading zeros (`PathAssembler.getHash` at v9.9.4). Gradle wrappers before 6.1 hash the URL as written (`URI.toString`, as at v6.0.1), so for a URL with user information, a port with a leading zero or an empty port, which `safeUri` rewrites, such a wrapper's directory has another name and the project row does not join its home row. It is computed only when the URL has a host, which includes an IPv6 literal, written back with its brackets and scope as `getHost` returns it, and no `%` escape and no fragment, which `safeUri` can rewrite, and is otherwise empty and counted in `values_dropped`. Under `GODEBUG=fips140=only`, where Go refuses MD5, it is empty and counted in `distribution_hash_unavailable`, not in `values_dropped`, as the URL is not the cause, and the row is still listed, with `scan_complete = 0`. It is never computed for Maven, whose jar names the directory by `URI.hashCode`, and whose scripts use a 32-bit hash on macOS and Linux and SHA-256 on Windows.
- `version` and `distribution_type` come from the last segment of the path, decoded. `URI.getPath` decodes `%2F` to `/` before the wrappers take the text after the last `/`, so the segment starts after the last `/` or `%2F`. For Gradle, the segment with the text from its last dot removed, as `PathAssembler.removeExtension` does, must be `gradle-<version>-bin` or `gradle-<version>-all`. A URL that ends in `gradle-8.5-bin` with no extension gives `gradle-8`, as it does for Gradle, and no version. A segment with `%00` lists no version, as `java.io.File` refuses the archive's name with a NUL in it. A last segment with `%00` or an escape that decodes to a byte outside ASCII lists no version or `distribution_name` for either tool, counted in `values_dropped`, and the host is still reported. For Maven, the file name is the one the wrapper jar takes (`PathAssembler.getBaseName`): the last segment of the decoded path after trailing slashes are removed, as `Paths.get` removes them, and for a `file:` URL only when it has no authority, query or fragment, which `Paths.get` refuses. A Maven URL from which no file name is taken this way, such as a relative path, a path with a byte outside ASCII anywhere, which `Paths.get` refuses on Linux when the file name encoding cannot represent it, a path with a `%00` anywhere, which `Paths.get` refuses on every system, or a decoded path that `Paths.get` on Windows refuses or takes another file name from (`WindowsPathParser`): one with a character below U+0020 or one of `<>:"|?*`, a segment ending in a space, a backslash, which separates segments there, or a leading `//`, which starts a UNC path, lists no name or version and is counted in `values_dropped`. A `file:` URL may start with a drive, as in `file:///C:/m/apache-maven-3.9.6-bin.zip`. A second `/` after the drive, as in `file:///C://apache-maven-3.9.6-bin.zip`, does not start a UNC path, so the file name is `apache-maven-3.9.6-bin.zip`. The name must be `apache-maven-<version>-bin.zip` or `.tar.gz`, `maven-mvnd-<version>-bin.zip`, or `maven-mvnd-<version>-<platform>.zip` or `.tar.gz`, the archives mvnd publishes. Any other name is a custom distribution, which lists no version and is not a finding. A name that starts with `maven-mvnd-`, for which the scripts run mvnd, is `tool = 'mvnd'` whatever follows. The scripts choose mvnd by the text past the URL's last `/` as written, so when that text and the jar's file name disagree on the `maven-mvnd-` prefix, as for `%6Daven-mvnd-1.0.2-bin.zip`, a trailing `/` or a query after the name, the row is listed with `tool` empty and no version, type or `distribution_name`, and the URL is counted in `maven_wrapper_readers_differ`. A URL from which no file name is taken as the jar takes it is counted only in `values_dropped`, and its `tool` is empty when it may name mvnd: it has `mvnd` in any case or a `%` escape. A Maven file whose readers disagree on the URL, that Java refuses, or that Java releases read differently, is listed with `tool` empty when a reader's URL may name mvnd: the file has `mvnd` in any case once NUL bytes, backslashes and whitespace are removed, a `%` escape, or a backslash before `u`, `x` or an octal digit. Otherwise its `tool` is `maven`.
- `distribution_name` is the name the wrapper jar gives the distribution's directory: the last segment of the path with the text from its last dot removed, for Maven only when that dot is not the first character (`PathAssembler.removeExtension` in both wrappers). Because it comes from the URL, it is reported only when it is 1 to 128 characters of letters, digits, `.`, `_`, `+` and `-`, starting with a letter or digit, matches no known credential format, is not a JWT's header and payload, whose signature removing the extension cut off, and contains none of the words the credential column looks for, such as `token` or `key`. Any other name is counted in `values_dropped`.

| Tool | Version forms |
| --- | --- |
| `gradle` | releases, release candidates, milestones and nightly snapshots: `8.5`, `8.6-rc-1`, `8.6-milestone-1`, `8.6-20231120230000+0000`, and `1.0-milestone-2a` and `1.0-milestone-8a`, the published versions outside those forms |
| `maven` | releases and pre-releases: `3.9.6`, `4.0.0-rc-4`, `4.0.0-alpha-13`, `3.9.7-SNAPSHOT` |
| `mvnd` | `1.0.2`, `2.0.0-rc-3`, `1.0-m8-m39` |

### Distributions in the home

After the projects, the table reads `.gradle/wrapper/dists` and `.m2/wrapper/dists` in each home. Each directory two levels down, `<name>/<hash>`, is one home row, with the `dists` folder, not the `<name>/<hash>` directory, as `project_path`, and the `dists` folder, relative to the home, such as `.gradle/wrapper/dists`, as `source_file`. The `<name>` directory is `distribution_name`, under the same rule as on a project row.

- The Gradle wrapper at v9.9.4 keeps a distribution in `<GRADLE_USER_HOME>/wrapper/dists/<name>/<hash>`, `~/.gradle` by default (`GradleUserHomeLookup`), with `<name>` and `<hash>` derived from the URL as above (`PathAssembler.getDistribution`). It downloads the archive there, unpacks it, checks that the directory has exactly one directory, and creates `<file>.ok` beside it, where `<file>` is the URL's file name (`Install.createDist`). It reuses the directory on the next run only when `<file>.ok` is a file and there is exactly one directory, with a launcher jar in it, and otherwise downloads the distribution again. Before it reuses the directory it checks the launcher jar: `lib` in the one directory must list exactly one name that matches `gradle-launcher-.*\.jar` (`BootstrapMainStarter.findLauncherJar`, through `Install.verifyDistributionRoot`). `<file>.lck`, the lock `ExclusiveFileAccessManager` takes, stays after the run, and its name is the URL's file name and `.lck`. `installed` is `1` when there is a regular file named `<file>.ok`, exactly one directory, and exactly one launcher jar name in its `lib`, and `0` otherwise. Gradle keeps the lock and the marker beside the archive, in `zipStorePath`, which a project's properties file can set apart from `distributionPath`, so the marker is known to belong in the URL directory only when a lock or a marker of any type is there. A URL directory with neither, whose one directory Gradle would accept, is `installed` NULL, counted in `distribution_install_undecided`, as its marker can be in another `zipStorePath`. `<file>` is the name of a lock without `.lck` when there is a lock whose name `<name>` derives from, a regular file opened by the path Gradle opens, with a lowercase `.lck`, so on a case-sensitive filesystem `gradle-8.5-bin.zip.LCK` is not a lock, and otherwise any file name `<name>` derives from: `<name>`, a dot and an extension without a dot, or `<name>` alone when it has no dot. So with `gradle-8.5-bin.zip.lck`, neither `gradle-8.5-bin.ok` nor `gradle-8.5-bin.rar.ok` makes it `1`. With several such locks, each names a URL that used the directory: markers for all of them make it `1`, none makes it `0`, and a marker for some and not others leaves `installed` NULL, counted in `distribution_install_undecided`. A lock that cannot be opened or is a symbolic link may be the one that names the marker, so beside one, a marker that would otherwise count leaves `installed` NULL, counted in `distribution_install_undecided`. Beside a regular lock, only a marker named by a lock, regular or not, counts, and when every lock cannot be inspected any marker whose name `<name>` derives from counts. A URL directory listed in full that does not have exactly one directory, or whose one directory's `lib` was listed and does not have exactly one launcher jar name, is `installed = 0` whatever its markers and locks, because Gradle downloads it again even with the marker (`Install.createDist` deletes the marker when `verifyDistributionRoot` fails), so an undecided marker does not leave it NULL. `gradle-launcher-.*\.jar` is matched as Java matches it, so `.` matches no line terminator.
- The Maven wrapper jar keeps a distribution in `<MAVEN_USER_HOME>/wrapper/dists/<name>/<hash>`, `~/.m2` by default (`MavenWrapperMain`), where `<name>` is the file name without its extension, such as `apache-maven-3.9.6-bin`, and `<hash>` is `Integer.toHexString(URI.hashCode())`, at most 8 hex digits (`PathAssembler`). It keeps the downloaded archive, named by the URL's file name, in `zipStorePath`, which is this directory unless the project's properties file sets another. It downloads to the archive's name with `.part` added and renames it when the download ends, unpacks into this directory, and runs its one directory (`Installer.createDist`). It downloads again when the archive does not exist, and checks only `Files.notExists`, so an archive of any type counts, a FIFO or device included. It unpacks again when there is no directory, and fails when there is more than one. A file named `<name>` and a dot and an extension has the extension removed from its last dot, so `apache-maven-3.9.6-bin` alone would be the archive of the directory `apache-maven-3.9`, not of `apache-maven-3.9.6-bin`. The jar-based `mvnw` and `mvnw.cmd` run the jar and do not read the folder themselves.
- The only-script `mvnw` moves the root of the unpacked distribution itself to `~/.m2/wrapper/dists/<name>/<hash>`, with `-bin` removed from `<name>`, and `<hash>` a 32-bit hash of the URL, at most 8 hex digits (`hash_string`). It reuses the directory whenever it exists (`[ -d "$MAVEN_HOME" ]`), whatever it holds, and then fails if the command is not there. It moves only a root whose `bin` has the command it runs, but `mv` across filesystems copies entries one at a time, so an interrupted move leaves any part of a root, an empty directory included, which it then reuses. `only-mvnw.cmd` names `<hash>` with the URL's SHA-256, 64 hex digits, and reuses the directory whenever it is a directory (`Test-Path -PathType Container`). The script and `only-mvnw.cmd` name `<name>` after the text past the URL's last `/`, its query and fragment included, so for `https://corp.example.com/a.zip?x=/private-bin.zip` the directory is `private`. The `mvnw.url` file `only-mvnw` writes there contains the URL and is never read.

The Gradle marker and the Maven archive are opened by the path Java opens, refusing symbolic links, so on a filesystem that matches names in any case, such as the default macOS one, `gradle-8.5-bin.zip.OK` counts as it does for Gradle.

#### Maven `installed`

Each Maven wrapper decides on its own whether to reuse a URL directory, so `installed` comes from each wrapper that can run against it.

Which wrappers can run:

- A `<hash>` of 64 lowercase hex digits, as `only-mvnw.cmd` writes the SHA-256 with `ToString("x2")`: `only-mvnw.cmd` alone, as the jar and `only-mvnw` name directories with at most 8.
- A `<hash>` of 1 to 8 lowercase hex digits: the jar and `only-mvnw` both name directories so, and what the directory holds decides. A directory named `bin`, in any case, beside another directory is the root of a distribution, which the jar never unpacks into its URL directory, so the jar does not run against it. A `bin` directory that is the only directory the listing observed can be the jar's one directory, unpacked from an archive whose top directory is `bin`, as `Installer.createDist` runs whatever its one directory is named, so it excludes neither. A symbolic link the listing refuses, or an entry past its cap, is not an observed directory, so `bin` beside one still lets the jar run, and the jar's reading of that listing is NULL. A file the jar writes, an archive or a download (an archive's name and `.part`), as anything but a directory, is never part of a distribution's root, so `only-mvnw` does not run against it. With neither, or both, either can run.
- Any other `<hash>`, such as 64 characters that are not all lowercase hex digits, is no wrapper's name, so `installed` is NULL, counted in `distribution_install_undecided`, and the `<hash>` is counted in `values_dropped`. Its version is read as for 1 to 8 digits.
- Another URL whose hash names the same directory is not modeled.

What each wrapper does:

| Wrapper | Reuses, `1` | Downloads, unpacks or fails, `0` | Not known, NULL |
| --- | --- | --- | --- |
| `only-mvnw.cmd` | always | never | never |
| `only-mvnw` | always | never | never |
| the jar | exactly one directory and exactly one archive, with no download of another archive beside it | no directory, or more than one, whatever else is there, or exactly one directory beside a download whose archive is gone | a listing that refused a link or was cut short, a candidate file that is a symbolic link or cannot be inspected, two archives, a download of another archive beside one, no file the jar writes at all, as the archive can be in another `zipStorePath`, or `<name>.part` as the one archive when `<name>` has no dot after its first character and `<name>.part` exists by the exact path the jar writes, as it is then the archive of a URL ending in `.part` or the download of the extensionless URL `<name>` |

`installed` is `1` or `0` only when every wrapper that can run has that reading, and otherwise NULL, counted in `distribution_install_undecided`. So:

| The URL directory holds | Wrappers that can run | `installed` |
| --- | --- | --- |
| anything, with a 64-digit `<hash>` | `only-mvnw.cmd` | `1` |
| anything, with a `<hash>` no wrapper writes | none known | NULL |
| a `bin` directory beside another directory, and no file the jar writes | `only-mvnw` | `1` |
| a `bin` directory alone, and no file the jar writes | the jar and `only-mvnw` | NULL, as it can be the jar's one directory with its archive in another `zipStorePath` |
| a `bin` directory beside a symbolic link or past the listing's cap, and no file the jar writes | the jar and `only-mvnw` | NULL, as the jar's reading of a listing that is not complete is unknown |
| one directory and one archive | the jar | `1` |
| an archive and no directory, or several | the jar | `0` |
| one directory and the download of an archive that is gone | the jar | `0` |
| one directory and nothing the jar writes, or nothing at all | the jar and `only-mvnw` | NULL |
| a directory at the archive's name, `corp-maven.zip` or `corp-maven` alone, and no file | the jar and `only-mvnw` | NULL, as it is the archive or the top directory of an archive in another `zipStorePath` |
| a `bin` directory that is the jar's one directory, and its archive | the jar | `1` |
| a `bin` directory beside the jar's directory, and its archive | the jar and `only-mvnw` | NULL |

A project whose properties file sets `alwaysDownload` or `alwaysUnpack`, or a `zipStorePath` other than the one the directory's files show, makes the jar download, unpack or look elsewhere, and `installed` describes a run without them. The archive and downloads are opened by the path the jar opens, so on a filesystem that matches names in any case, `corp-maven.PART` is the download `corp-maven.part`, and on a case-sensitive one it is not.

`distribution_version` is read from the URL directory itself when only a script can run against it, and from its one directory otherwise, whatever that directory is named, `bin` and `mvn` included. A Maven `distribution_name` is reported when `<name>` is in the naming rule of an official distribution, or when only the jar can run against a directory listed in full, as the jar names it from the URL's path. Any other name is counted in `values_dropped`. A directory whose listing refused a link or was cut short while `installed` is still decided, such as one only `only-mvnw` can run against, is reported with its row incomplete and each finding of the listing in a warning row, `source_link_refused` for a refused link and `entries_truncated` for a listing cut short, both when both happen, not in `distribution_install_undecided`.

#### The version a distribution's files state

`distribution_version` is read from inside the one directory of a Gradle URL directory, and for Maven from the directory the section above names. The jar is read with Go's `archive/zip` from its central directory, at most 16 MiB of it and at most 64 KiB of the one entry, and nothing is extracted.

- Gradle writes a build receipt, `org/gradle/build-receipt.properties` with `versionNumber` and `baseVersion`, into the base-services jar, and reads its own version from it. The table reads it as Gradle's own cleanup of old wrapper distributions does (`WrapperDistributionCleanupAction` at v9.9.4): in `lib`, the one jar named `gradle-base-services-<digit>...jar`, else `gradle-version-info-...`, else `gradle-core-...`, the first whose receipt it finds, with the name matched as Java matches the pattern `-\d.+.jar$` after the prefix: the dot before `jar` is any character, and no character in the name after the digit is a line terminator, so `gradle-base-services-8.5Xjar` is a second candidate, which leaves the version unreported, and a name with a carriage return in it is not one, read as `Properties.load` does. `distribution_version` is its `versionNumber`, when it is in the version grammar and agrees with the other markers there are: `baseVersion` with the version in the jar's name, which Gradle builds with the base version, and `versionNumber` with the top directory's name, `gradle-<version>`. Gradle's `baseVersion` is `versionNumber` without the text from its first hyphen, such as `8.6` for `8.6-rc-1`, so a receipt whose `baseVersion` is another version states different versions, and a receipt without `baseVersion` must agree with the jar's name, as either `versionNumber` or its base.
- Maven reports its version from `org/apache/maven/messages/build.properties`, key `version`, in `lib/maven-core-<version>.jar` (`CLIReportingUtils.getBuildProperties` at maven-3.9.11). `distribution_version` is that value when there is exactly one `maven-core-...jar`, and it agrees with the jar's name, even a name outside the version grammar, such as `maven-core-3.8.1-corp.jar`, and, when it is read from the URL directory's one directory, with that directory's name, `apache-maven-<version>`.
- An mvnd distribution embeds a Maven whose version is not mvnd's, so its files are not read. A name that starts with `maven-mvnd-` is mvnd.

The name's `version`, `distribution_version`, the version in the top directory's name, and the versions in the names of the jars that carry one, `gradle-launcher-`, `gradle-base-services-`, `gradle-version-info-`, `gradle-core-` and `maven-core-`, are compared whether or not a receipt is read. A Gradle jar's name has the base version, so it must be the full version or its base. Without a full version, the jars' names must state one base version, and those that state a full version, such as `gradle-launcher-8.6-rc-1.jar`, one full version. A directory or jar name whose version is outside the tool's version grammar, such as `gradle-internal`, states none. Markers that state different versions list none of the versions in question and are counted in `distribution_version_differs`, as is `gradle-8.3` under `gradle-8.4-bin`, or `gradle-launcher-8.4.jar` beside an 8.5 receipt. A distribution whose files state nothing, such as one with no `lib` or whose `lib` is a file, which Gradle reads as having no launcher, so it is `installed = 0`, lists no `distribution_version` and stays complete. Two jars of one kind, a jar that is not a zip, names the entry twice or cannot be read, or a receipt outside the version grammar leaves `distribution_version` empty, counted in `distribution_install_undecided`. A `lib` that cannot be listed in full does as well, and the top directory's name is still compared, so `gradle-8.4` under `gradle-8.5-bin` lists neither version and is counted in `distribution_version_differs` too.

A Gradle `.ok` marker counts only as a regular file, as Gradle checks `markerFile.isFile()`, so a FIFO there is `installed = 0`. A marker, archive or directory that is a symbolic link, which Gradle's `File.isFile` and `File.isDirectory` and the Maven jar's `Files.notExists` follow and this table does not, or that cannot be inspected, such as a socket, which cannot be opened, leaves `installed` NULL, counted in `distribution_install_undecided`. A Gradle URL directory with a lock and no marker is `installed = 0` whatever else it has, and when its listing refused a link or was cut short its files were not read, so the row is incomplete and counted in `distribution_install_undecided` as well. One with no lock and no marker is `installed = 0` only when it was listed in full and Gradle would reject it, and otherwise NULL. Each distribution is counted once in each warning. A directory name outside the hash grammar, 1 to 25 characters of `0-9a-z` for Gradle and 1 to 8 or 64 lowercase hex digits for Maven, leaves `distribution_hash` empty, counted in `values_dropped`.

`GRADLE_USER_HOME`, the `gradle.user.home` system property, which a project's `gradle.properties` or the command line can set, a `distributionBase` of `PROJECT` or a non-default `distributionPath`, and `MAVEN_USER_HOME` move these folders. The first ones exist only in the environment and configuration of the process that ran the wrapper, so only the default folders are read, and `distributionBase` and `distributionPath` are not reported. A query with a `project_path` constraint reads a folder only when the constraint names it.

### What is not covered

- A project that the user never opened in one of the clients above, unless a query names it with `project_path`. A wrapper that is not at a project root.
- Distribution folders that the variables and properties above moved.
- A Maven file whose PowerShell reading fails for a line other than the ones that set the keys this table reads, such as a line with no `=`: the scripts and the jar still read it, and the row is listed. `mvnw.cmd` stops on such a file rather than reading another value.
- Which `mvnw` script a project commits. The scripts are not read, so a value that only the jar reads, such as a `distributionUrl` written with `https\://` under a jar-based `mvnw`, is still counted in `maven_wrapper_readers_differ`.
- The JDK a wrapper runs on, and the build's own dependencies and plugins.
- A recorded project outside the account's home, on another host, recorded as an unusable path, or stored with a cloud provider, on a network filesystem or on a userspace filesystem unlike the home. Each is counted in a warning row and not read.

## Columns

| Column | Content |
| --- | --- |
| `tool` | `gradle`, `maven` or `mvnd`, empty on a Maven project row whose readers may choose different tools |
| `version` | the version the distribution's file or directory name states, empty for a custom name |
| `distribution_version` | on a home row, the version the distribution's own files state, empty when they state none or disagree, and on a project row |
| `distribution_type` | `bin` or `all` for Gradle, `bin` for a Maven or mvnd name with `-bin`, otherwise empty |
| `distribution_name` | the distribution's file name without its extension, as the wrapper jar names its directory |
| `distribution_host` | the host of `distributionUrl`, with its port when it has one. Empty on a home row |
| `distribution_url_credential` | `1` when `distributionUrl` has a part that looks like a credential, `0` when it has none, NULL on a home row and on a Maven project row whose file Java releases read differently, when no script's reading has a credential |
| `distribution_hash` | on a Gradle project row, the directory name the wrapper derives from the URL, and on a home row, the directory's name |
| `distribution_sha256_recorded` | `1` when the file sets `distributionSha256Sum`, `0` when it does not or, in a Maven file, sets it empty, NULL when a Maven file's readers disagree on it and on a home row |
| `distribution_sha256` | the value of `distributionSha256Sum` when it is 64 hex digits. Gradle compares it with lowercase hex, so an uppercase value never matches |
| `validate_distribution_url` | Gradle's `validateDistributionUrl`, `1` or `0`, NULL when unset and on Maven and home rows |
| `wrapper_jar_sha256` | the SHA-256 of `gradle-wrapper.jar` or `maven-wrapper.jar` beside the properties file, empty when there is none |
| `wrapper_sha256_recorded` | on a Maven project row, `1` when the file sets `wrapperSha256Sum`, which the `mvnw` scripts check a downloaded jar against, and `0` when it does not or sets it empty. NULL when the readers disagree on it and on other rows |
| `wrapper_sha256` | the value of `wrapperSha256Sum` when it is 64 hex digits |
| `wrapper_version` | Maven's `wrapperVersion`, which the wrapper plugin writes and no wrapper reads |
| `installed` | on a home row, `1` when the wrapper reuses the distribution, `0` when it downloads it again or fails, NULL when undecided and on a project row |
| `source` | `project` or `home` |
| `source_file` | the properties file of a project row, or the `dists` folder of a home row, relative to the project or the home |
| `project_path` | the project directory, or the distribution folder of a home row. Empty on a warning row about the user |
| `user` | the account name, as osquery's `users` table reports it |
| `uid` | matches the `uid` of core osquery's per-user tables, for `JOIN users USING (uid)`. On Windows it is only the last part of the SID |
| `user_id` | the whole SID on Windows, and the uid on macOS and Linux |
| `scan_complete` | `1` when the row's own file or directory was read in full with nothing left out, and `0` otherwise, and on every warning row |
| `warning` | empty on a listed row. On a warning row, a fixed sentence followed in brackets by the details that apply, prefixed with the file or folder and a colon when the problem is in one |

### What `scan_complete` means

On a project row, `scan_complete = 1` means the properties file was read in full, every value this table reports from it was reported, and the jar beside it, if any, was hashed. A value counted in `values_dropped`, `maven_wrapper_readers_differ` or `distribution_hash_unavailable`, a jar that exists and was not read, such as one over the size cap or a symbolic link, or a stop partway through the project makes it `0`.

On a home row, `scan_complete = 1` means its directory was listed in full and its name, hash, versions and installed state were all reported, and its files did not state different versions. A custom name with no `version` is complete. A folder listing that was cut short or refused a link makes every row of the folder `0`. A distribution directory stored with a cloud storage provider or on a network or userspace filesystem unlike the home is out of scope, as such a project is: it is counted in `wrapper_dists_stored_elsewhere`, a descriptive warning, and the rows that were read stay complete. A Maven distribution name outside the official naming rule in a directory a script can run against is not reported, so its row is `0`, as is a Maven row whose directory listing refused a link or was cut short.

A problem finding a user's projects is a warning row for that user, with `project_path` empty, and does not change the rows that were read. The descriptive sentences, which describe what the table reads rather than something it failed to read, all start with "recorded project", as in [go_modules](../go_modules/README.md#what-scan_complete-means).

### Warning codes

Every warning row contains one sentence from the fixed list in `warnings.go` and in pkg/projectscan, followed by details in brackets. Every warning row reads `scan_complete = 0`.

| Code | Sentence starts | About |
| --- | --- | --- |
| `wrapper_properties_refused` | the wrapper refuses this properties file | a properties file Java cannot load, or with no `distributionUrl` |
| `wrapper_properties_undecided` | the Java releases a wrapper can run on read this properties file differently | a properties file Java 8 and Java 21 read differently |
| `maven_wrapper_readers_differ` | the wrapper jar, the mvnw script and mvnw.cmd read | a Maven file, `count=` keys |
| `values_dropped` | values in this file, or names on disk | a file or folder, `count=` values |
| `entries_truncated` | this folder, or a distribution directory in it, has more entries than this scan reads | a folder, `limit=` |
| `distribution_install_undecided` | a distribution directory in this folder has a marker, directory or jar | a folder, `count=` |
| `distribution_version_differs` | a distribution in this folder has names or files that state different versions | a folder, `count=` |
| `distribution_hash_unavailable` | this process cannot compute MD5 | a Gradle properties file under `GODEBUG=fips140=only` |
| `wrapper_dists_stored_elsewhere` | recorded project distributions in this folder are stored with a cloud storage provider | a folder, `reason=` |
| `source_too_large`, `source_unreadable`, `source_link_refused`, `project_read_refused`, `source_cloud_placeholder` | as in [go_modules](../go_modules/README.md) | a file, or a folder or directory in it |

The scan's own codes, for the roster, the project lists, storage, the caps and the budget, are the ones [go_modules](../go_modules/README.md) documents, in this table's words.

## Size caps

| Cap | Value | Reaching it |
| --- | --- | --- |
| each project file | 1 MiB. A properties file is under 1 KiB and a wrapper jar under 100 KiB | `source_too_large` |
| rows per query | 50,000 | `row_limit_reached_during_home` |
| bytes per query | 64 MiB | `output_size_reached_during_home` |
| distribution names in a folder, directories under one name | 1,000 each | `entries_truncated`, and every row of the folder is `0` |
| entries in one distribution directory | 1,000 | `distribution_install_undecided` when that decides `installed`, otherwise `entries_truncated`, as for a Maven directory only `only-mvnw.cmd` or `only-mvnw` can run against, and that row is `0` |
| entries in a distribution's `lib` | 4,000 | `distribution_install_undecided` |
| the jar read for a version, and the entry in it | 16 MiB and 64 KiB | `distribution_install_undecided` |
| `distributionUrl` | 2,048 bytes, past which nothing of it is reported but the credential column | `values_dropped` |

## Narrowing by project and user

A `project_path` constraint reads only the named directories, as in [go_modules](../go_modules/README.md#narrowing-by-project). Naming `~/.gradle/wrapper/dists` or `~/.m2/wrapper/dists` reads that folder's home rows. A `user` constraint reads only the named accounts.

## Example queries

Projects whose wrapper downloads from a host other than the official ones:

```sql
SELECT user, project_path, tool, version, distribution_host, distribution_url_credential
FROM java_build_wrappers
WHERE source = 'project'
  AND distribution_host NOT IN ('services.gradle.org', 'repo.maven.apache.org', 'repo1.maven.org');
```

Wrappers with no distribution checksum pinned:

```sql
SELECT user, project_path, tool, version, distribution_host
FROM java_build_wrappers
WHERE source = 'project' AND distribution_sha256_recorded = 0;
```

Gradle distributions on disk with the projects that configure them, joined on the directory name the wrapper derives from the URL, which needs no URL. A project row or home row whose hash was not established has an empty one, so empty hashes are left out of the join. The join gives a project row with a custom distribution name the version its downloaded distribution states:

```sql
SELECT home.user, home.distribution_name, home.version, home.distribution_version, home.installed,
  project.project_path, project.distribution_host
FROM java_build_wrappers AS home
LEFT JOIN java_build_wrappers AS project
  ON project.source = 'project' AND project.tool = 'gradle'
  AND project.distribution_hash != '' AND project.distribution_hash = home.distribution_hash
  AND project.user = home.user
WHERE home.source = 'home' AND home.tool = 'gradle';
```

Committed Gradle wrapper jars, to compare with the checksums Gradle lists:

```sql
SELECT wrapper_jar_sha256, COUNT(*) AS projects
FROM java_build_wrappers
WHERE source = 'project' AND tool = 'gradle' AND wrapper_jar_sha256 != ''
GROUP BY wrapper_jar_sha256;
```
