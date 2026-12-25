# `ruby_packages`

One row per gem that a Bundler lockfile at the root of a project on this host pins, `Gemfile.lock` or `gems.locked`, and one per gem installed in a gem directory the table reads: in each home, in a version manager's Rubies, in each recorded project, and in the system directories of macOS's and Homebrew's Ruby and those where `sudo gem install` installs for a Linux distribution's packaged Ruby. It is an inventory of the lockfiles Bundler writes, which gem, at which version and for which platform, fetched from which host, with which checksum, and of the gems RubyGems can load, with the directory each is in and whether its native extension was built. It does not resolve gems, contact a gem server or run Ruby, and its checksums are what the file states, not a verification of anything installed. Security uses it to hunt for vulnerable or compromised gem versions when an advisory comes out, platform teams use the range of versions in use, and IT and operations use it to find gems fetched from somewhere other than rubygems.org.

No core osquery table reads Ruby gems. A lockfile row, `source = 'lockfile'`, says what a project pins, which exists before `bundle install` and after the installed gems are gone. An installed row, `source = 'installed'`, says a gem is in a gem directory, which is where a Ruby loads its code from, whether or not any project pins it.

## What a row establishes

A row records what a lockfile states, not what an install resolved. Treat it as a candidate to confirm, and confirm it by reading the lockfile, `source_file` in `project_path`, in a text viewer. Do not run `bundle list` or `bundle info <gem>` in a project you do not trust: both run the project's Gemfile, and any `.gemspec` it names, which are Ruby code, before they print anything (`Bundler.definition` and `Bundler::Definition.build` at v4.1.2, called from `lib/bundler/cli/list.rb` and `lib/bundler/cli/info.rb`), and `bundle info` can write the lockfile (`Bundler::Runtime#lock`).

- A lockfile is written by `bundle install`, `bundle lock` or `bundle update`, and can lag the Gemfile: a gem added by hand appears only after the next of them. A project can also be installed from another lockfile than the one at its root (see "Which lockfile Bundler reads").
- A lockfile lists a variant of a gem for each platform it was resolved for, such as `nokogiri (1.16.0)`, `nokogiri (1.16.0-arm64-darwin)` and `nokogiri (1.16.0-x86_64-linux-gnu)`, and an install picks the one for its own platform. Each variant is a row, with the variant in `platform`, so a version query matches each of them once. `platform = 'ruby'` selects the variant built from source on any platform.
- A gem a lockfile lists can be one only a development or test group needs. The lockfile does not record groups, so the table cannot say.
- Only the project root is read. A monorepo whose subdirectories each have their own Gemfile contributes only the lockfile at the root.
- A gem from a PATH section, such as the project's own gem in a gem's repository, is listed with `resolved_kind = 'local'`, because the lockfile pins it like any other gem and a project can vendor a gem by path.

An installed row records that a gem specification is in a gem directory, read from its stub lines (see "Installed gems"). It does not say which Ruby, project or process loads the gem: a gem directory serves the Ruby whose `GEM_HOME` or `GEM_PATH` names it, a gem in `~/.gem` serves every Ruby of that ABI version the account runs, and a vendored gem serves the project only when Bundler is set to install there. Confirm it by reading the gem's specification in a text viewer, `<gem_dir>/<source_file>/<name>-<version>.gemspec`, with `-<platform>` after the version for a gem whose platform is not `ruby`, and its code in `<gem_dir>/gems`. Do not run `gem list` with a Ruby whose gems you do not trust: `gem` runs every `rubygems_plugin.rb` on Ruby's load path and every plugin the installed gems put in a gem directory's `plugins` folder before any command (`Gem::GemRunner#run`, `Gem.load_env_plugins` and `Gem.load_plugins` at v4.1.2), and it runs a gem specification that has no stub line.

A query for a lockfile advisory can therefore give a false positive for a gem that is pinned for another platform or group and a false negative for a project whose lockfile is not at its root. `scan_complete` says the row's lockfile was read in full and that Bundler run at the root with its default selection reads it, not that it describes what is installed. `BUNDLE_GEMFILE` or `BUNDLE_LOCKFILE`, in the environment or a `.bundle/config`, can select another lockfile, and the table does not read them (see "Which lockfile Bundler reads").

### Comparing versions

A version is reported as Gem::Version#to_s writes it, which is how Bundler writes it on a spec line, such as `7.1.3.4` or `8.0.0.beta1`. osquery's `version_compare()` and `COLLATE version` order each dot-separated part as a number where it is one, and RubyGems sorts a version with a letter in it before the release it precedes, so `version_compare('8.0.0.beta1', '8.0.0')` is not the order RubyGems uses. Versions of digits and dots compare as RubyGems compares them when they have the same number of parts and no part starts with a zero followed by another digit. RubyGems reads each part as a number and keeps the version as written, so `1.02.0` is below `1.3.0` to it, while `version_compare` puts a part with more characters after a shorter one, so it puts `1.02.0` above `1.3.0`. RubyGems ignores trailing zero parts, so `1.0` and `1.0.0` are the same version to it, while `version_compare('1.0', '1.0.0')` puts `1.0` first (osquery's `versionCompare` in `osquery/sql/sqlite_version.cpp` orders the shorter of two equal prefixes first), so a range bound written with fewer or more parts than the versions it is compared with can include or leave out the bound itself. Compare a range in RubyGems' order, with `Gem::Version`, or check the boundary versions with an exact match. A pre-release needs an exact match.

## Sources

The table reads the projects that clients record, then up to two lockfiles and a `.bundle/config` in each project, and looks for two more files without reading them. It reads installed gems at the fixed paths in "Installed gems". It never walks a directory tree.

| Client | Where it records projects |
| --- | --- |
| VS Code, Code - Insiders, Cursor, Windsurf, VSCodium | the `folder` of each `workspaceStorage/*/workspace.json` under the editor's application-support directory, for the 500 most recently used records, or for a multi-root workspace the `folders` of the `.code-workspace` file the record names |
| IntelliJ IDEA, RubyMine and every other JetBrains IDE | the keys of `RecentProjectsManager` in `JetBrains/<product><version>/options/recentProjects.xml` under the application-support directory |
| Claude Code | the keys of `projects` in `~/.claude.json` |
| Codex | the `[projects."<path>"]` tables in `~/.codex/config.toml` |

The lists, their caps, the editor's workspace records and the JetBrains format are read by the same code as the [go_modules](../go_modules/README.md) table, which documents them in full: the same list that is unreadable or truncated there is a warning row here, with the same sentence.

In each recorded project the table reads these files at the project root, in this order. A project without either is silent: most recorded projects are not Ruby projects, and a project list keeps directories that have since been deleted.

| File | How it is used |
| --- | --- |
| `Gemfile.lock` | read and listed |
| `gems.locked` | read and listed |
| `gems.rb` | opened to see whether it is there, never read, because it is Ruby code |
| `Gemfile` | opened to see whether it is there, never read, because it is Ruby code |
| `.bundle/config` | read for `BUNDLE_PATH` only (see "Gem directories in a project") |

### Which lockfile Bundler reads

Bundler run in a directory searches from there up for a Gemfile, taking `gems.rb` before `Gemfile` in each directory, and reads the lockfile named after it: `gems.locked` beside `gems.rb` and `Gemfile.lock` beside `Gemfile` (`Bundler::SharedHelpers#find_gemfile`, `#search_up` and `#default_lockfile` at v4.1.2). So Bundler run at the project root does not read a `Gemfile.lock` beside a `gems.rb`, a `Gemfile.lock` with no `Gemfile`, or a `gems.locked` with no `gems.rb`. Such a lockfile is still listed, as the file states it, and has a `ruby_lockfile_not_selected` row, and its gem rows read `scan_complete = 0`, because they may not be what Bundler uses. A project with both lockfiles beside the matching Gemfile lists both, each row with its `source_file`.

Bundler takes a `gems.rb` or `Gemfile` only when `File.file?` is true for it, which follows a symbolic link to a regular file. This table does not follow links, so a lockfile whose selection depends on a `gems.rb` or `Gemfile` that is a symbolic link, or that cannot be opened, has a `ruby_lockfile_selection_undecided` row instead, and its gem rows read `scan_complete = 0`. `gems.rb` decides both lockfiles, and `Gemfile` decides `Gemfile.lock` when there is no `gems.rb`. A `Gemfile.lock` with no `Gemfile` beside it is not read whatever `gems.rb` is, so it is `ruby_lockfile_not_selected` beside a `gems.rb` that is a link. `gems.rb` is opened first, then `Gemfile` when `gems.rb` is not a regular file, and when `gems.rb` was missing and `Gemfile` is a regular file, `gems.rb` is opened again and that second result decides, so a `gems.rb` and `Gemfile` created together between the first two opens, as a checkout does, select `gems.locked` and not `Gemfile.lock`. Both rows are decided after the project's files are read, so a stop for the time budget or a cancellation before then, or before `gems.rb` or `Gemfile` is opened, leaves them out, and every row of the project reads `scan_complete = 0` with the stop's own row.

`BUNDLE_GEMFILE` and `BUNDLE_LOCKFILE`, in the environment or a `.bundle/config`, and the Gemfile's `lockfile` method can name another Gemfile or lockfile. The table reads none of them, because the environment is a per-shell setting, the table keeps only `BUNDLE_PATH` from `.bundle/config`, and the Gemfile is Ruby code. A lockfile a project selects that way, and not at the root, is not listed.

### How a lockfile is read

The file is read as `Bundler::LockfileParser` reads it in rubygems/rubygems at tag v4.1.2, Bundler 4.1.2, the latest release when this table was written. Every section that release reads is read: `GIT`, `GEM`, `PATH`, `PLUGIN SOURCE`, `DEPENDENCIES`, `CHECKSUMS`, `CONTENT ADDRESSES`, `OVERRIDES`, `PLATFORMS`, `RUBY VERSION`, `RUBY ABIS` and `BUNDLED WITH`. The lockfiles each Bundler release from 1.x to 4.1 writes are in this format, and the tests read one written by Bundler 1.15, 2.2, 4.0 and 4.1.

- Lines are split as Bundler splits them, on `\n` with one trailing `\r` removed, so a file with Windows line endings reads the same. A blank line is skipped.
- A gem is a spec line in a `GIT`, `GEM`, `PATH` or `PLUGIN SOURCE` section, indented four spaces, `name (version)` or `name (version-platform)`. The section's `remote` option, and for a GEM section each of them, says where it is fetched from.
- A spec of the same name, version and platform as an earlier one replaces it, as Bundler's spec table does, so it is one row with the later spec's source.
- `from_lock` removes the `remote` option from a GEM, GIT or PATH section's options when it builds the source, so a second `specs:` line in one section, which Bundler never writes, builds another source from the remotes given after the first, and the specs below it are listed with that source, a GEM source with none having no kind and no host. A GIT or PATH source built that way follows the rule for one remote below.
- A GEM section that names one server more than once has that server, as Bundler adds each remote once (`Bundler::Source::Rubygems#add_remote`).
- A line at the top level that is not a section Bundler 4.1.2 reads is skipped with the lines under it, as Bundler skips them, and counted in a `ruby_lockfile_lines_unread` row, because a later Bundler may read gems from them.
- `CHECKSUMS` follows the spec each line names. A checksum for a spec the file does not list is not used, as Bundler does not use it.
- Bundler 4.1.2 writes a content-addressed gem's checksums on its `CONTENT ADDRESSES` lines, one for each address, and leaves the gem out of `CHECKSUMS` when it has no checksum of its own (`Bundler::LockfileGenerator#add_checksums`). Such a gem's checksum is reported only in the plain case: one spec in the file has that name, version and platform, every address of it has a checksum, each address has the same sha256 in the form this table reports, the gem's own `CHECKSUMS` line, when it has one, has that sha256 too, and no cap in "Size caps" left an address or a checksum unkept. That gives `checksum_recorded = 1` and the sha256 as `checksum`, and a checksum of another algorithm beside it is counted in `values_dropped`. In every other case `checksum_recorded` is NULL, `checksum` is empty and a `values_dropped` row counts the gem, such as when only some addresses have a checksum, two addresses have different sha256 checksums, one is written in uppercase hexadecimal or base64 or has another algorithm only, or a later spec of the same full name replaced the one an address named. A content-addressed gem none of whose addresses has a checksum is in that other case too when it has a `CHECKSUMS` line of its own, because that line is the checksum of the platform gem and not of the variant Bundler installs for an address, and so is one whose `CHECKSUMS` line was kept when the checksum cap left a later checksum unkept, which may be one of its addresses'. One with neither has `checksum_recorded = 0`, as the file records no checksum for it.
- Bundler 4.1.2 marks a lockfile as recording checksums only for a `CHECKSUMS` header (`LockfileParser#initialize` sets `checksums` for that header alone, and `Definition#initialize` reads it as `locked_checksums`), and it writes the checksums on `CONTENT ADDRESSES` lines only when it also writes a `CHECKSUMS` section (`LockfileGenerator#add_content_addresses` and `#add_checksums`). It still registers the checksums on `CONTENT ADDRESSES` lines in the source's checksum store in a file with no `CHECKSUMS` section (`LockfileParser#parse_content_address`), and checks a gem it installs against them, because `SourceList#replace_sources!` uses the lockfile's own source object, with that store, for a matching Gemfile source, and `Source::Rubygems#install` registers the downloaded gem's checksum in it under the same content-addressed full name, which raises `ChecksumMismatchError` when the digests differ. A spec that replaces another of the same full name starts with no content addresses, as Bundler's new `LazySpecification` does, so an address both name is kept for the replacing spec. In such a file a content-addressed gem's `checksum_recorded` is NULL, as any other gem's is, the checksums on its `CONTENT ADDRESSES` lines are still checked where Bundler raises for them, and a gem with at least one such checksum is counted in a `values_dropped` row, because its checksum is withheld.
- `PLATFORMS`, `RUBY VERSION`, `RUBY ABIS`, `OVERRIDES` and `CONTENT ADDRESSES` are read and checked where Bundler raises for them, and are not columns. A GIT section's `revision`, `branch`, `tag` and `ref` are not columns.

A file Bundler 4.1.2 raises an error reading lists nothing and is a `ruby_lockfile_malformed` row: a merge conflict marker anywhere in it, a GIT section's `sparse_checkout` that is not one or more nonempty strings (`Bundler::Source::Git#normalize_sparse_checkout`), such as `true`, a PATH remote with a NUL, which `Pathname.new` refuses, a GIT remote with a NUL, which `File.exist?` refuses in `Bundler::URICredentialsFilter.credential_filtered_uri`, a PATH section's `root_path` option that `File.expand_path` refuses as its directory, `true`, more than one `root_path` line or a string with a NUL, which it refuses whatever the remote is, a byte sequence that is not UTF-8, a version Gem::Version refuses, a requirement Gem::Requirement refuses on a dependency line, a checksum line Bundler's checksum parser refuses, two checksums of one algorithm for one gem that differ, an `OVERRIDES` line Bundler refuses, a dependency line before any spec, or a GEM remote with no scheme, such as `rubygems.org`, which is not an absolute URI, an http or https scheme with no `//` after it, such as `https:rubygems.org/`, which Gem::URI reads with no host, or a byte that is not ASCII, which `Gem::URI::RFC3986_Parser#split` refuses before it reads the URI, or a remote in the forms in "Remote forms" but for a query with a `%` followed by two characters that are not hexadecimal digits, such as `https://gems.example/?%ZZ` or `https://gems.example/?a=100%&x=2`, which `Gem::URI::Generic#query=` refuses after it deletes each tab, carriage return and line feed. A `%` followed by one hexadecimal digit, as in `%2Z`, or by only the `/` that is appended, as in `https://gems.example/?100%`, is accepted. Bundler builds every GEM section's source as it reads the file, so such a remote in any section, even one with no specs, makes the whole file malformed. Gem::URI refuses many other remotes by rules this table does not port, so any other GEM or GIT remote outside the forms in "Remote forms" has its source's gems listed with no host and a `ruby_lockfile_remote_undecided` row instead (see "Remote forms").

A file with a line Bundler never writes, whose effect this table does not establish, lists nothing and is a `ruby_lockfile_layout_unread` row: a spec before its section's `specs:` line, a GIT or PATH section with other than one remote or a remote of `true` or `false`, a PATH section with a `root_path` option that `File.expand_path` accepts, which `Bundler::Source::Path` resolves a relative remote against and this table does not model, a PATH remote starting with `~` and an account name, such as `~deploy/gems`, which `expand_path` resolves to that account's home and raises for when there is none, and which is not looked up, while `~` alone and `~/` are read, and on Windows `~\` is not read either, a spec for the `current` platform, a `CHECKSUMS` or `CONTENT ADDRESSES` checksum Bundler's checksum parser refuses on a line naming a spec this table neither keeps nor knows, in a file past the spec cap and the cap on unkept names in "Size caps", which Bundler refuses the file for when the line names a spec past those caps and skips when it names none, more than 4,096 sections or more than 64 remotes in one section. A single `root_path: false` is read as no option, as Bundler uses the project root for it, and a `root_path` in a GIT section, which `Bundler::Source::Git` does not use, is skipped. Bundler reads some of these, and the table does not list gems it would read differently.

A `BUNDLED WITH` version of Bundler 5 or later lists nothing and is a `ruby_lockfile_version_unsupported` row, because a later major release may write a format this table does not read.

## Installed gems

A gem directory is the `GEM_HOME` layout RubyGems installs into: `specifications/` with one gem specification per installed gem, `specifications/default/` with the default gems a Ruby ships, and `extensions/<platform>/<extension API version>/<full name>/` with the native extensions built for a gem. The table lists each gem specification of a gem directory as a row, with `source_file` `specifications` or `specifications/default` and the directory in `gem_dir`.

### Gem directories in a home

Gem directories are found at fixed paths, with a one-level listing where a component is a version that varies. Each layout is the one the tool's source sets at the version named. Each listing made to find gem directories gives every entry's name and type together. A symbolic link, or on Windows a junction, in a listing is not followed, and it is counted in a `ruby_gem_dir_link_refused` row only when its name is one that listing reads, such as `jruby`, `ruby` or `truffleruby` when `.bundle` or a `BUNDLE_PATH` is listed for `<engine>`. A `.bundle/config` link, which is read as "Containment and reads" describes, is not an engine directory, so it gives no such row. On Windows, Go reports a regular file a storage provider holds as a reparse point, such as a WOF-compressed, Cloud Files (OneDrive) or ProjFS file, with the same irregular type as a junction. An irregular entry without the Windows directory attribute is read as the regular file it is, so it is skipped as any other file is, and is never counted as a link.

| Where | Path in the home | Source |
| --- | --- | --- |
| the user installation directory, `gem install --user-install` | `.gem/<engine>/<ABI version>` | `Gem.user_dir`, RubyGems 4.1.2 |
| the same when `~/.gem` is absent | `.local/share/gem/<engine>/<ABI version>` | `Gem.user_dir`, with `XDG_DATA_HOME` at its default |
| both, for the packaged Ruby of Fedora and CentOS Stream, where any account but root installs by default | `.gem/<engine>` and `.local/share/gem/<engine>` | `Gem.user_dir` as their `ruby-2.3.0-ruby_version.patch` changes it, and `operating_system.rb` |
| both, for RHEL 10's `ruby4.0` | `.gem/<engine>/ruby4.0` and `.local/share/gem/<engine>/ruby4.0` | `Gem.user_dir`, with `--with-ruby-version` in `ruby4.0.spec` |
| Debian's `ruby-standalone`, where any account but root installs | `.ruby-standalone/gems/<engine>/<ABI version>` | `Gem.user_dir` in `debian_ruby_standalone.rb`, ruby-standalone 0.5+deb8u1 to 2.7~0, and in `operating_system.rb`, rubygems-integration 1.17 to 1.20.1. Root's gems go to `/var/lib/gems/<ABI version>`, a system gem directory |
| the `ruby` snap's `GEM_HOME` | `.gem` | `snapcraft.yaml` in ruby/snap.ruby |
| chruby's `GEM_HOME` | `.gem/<engine>/<Ruby version>` | `chruby.sh`, chruby 0.3.9 |
| rbenv | `.rbenv/versions/<version>/lib/ruby/gems/<ABI version>` | `libexec/rbenv` and `rbenv-prefix`, rbenv 1.3.2 |
| asdf | `.asdf/installs/ruby/<version>/lib/ruby/gems/<ABI version>` | `internal/config` and `internal/installs`, asdf 0.20.2 |
| mise | `.local/share/mise/installs/ruby/<version>/lib/ruby/gems/<ABI version>`, and on Windows also `AppData/Local/mise/installs/ruby/<version>/lib/ruby/gems/<ABI version>`, the default data directory there (`%LOCALAPPDATA%\mise`), read at its place in the profile | `crates/mise-util/src/env.rs`, mise 2026.12.9 |
| ruby-install, which chruby also reads | `.rubies/<ruby>-<version>/lib/ruby/gems/<ABI version>` | `ruby-install.sh`, ruby-install 0.10.2 |
| rvm | `.rvm/rubies/<ruby>/lib/ruby/gems/<ABI version>` and `.rvm/gems/<ruby>[@<gemset>]` | `scripts/initialize`, rvm 1.29.12 |

Below each version manager's Ruby prefix, every directory in `lib/ruby/gems` is read, which holds MRI's `<ABI version>` and JRuby's `shared` (`Gem.default_dir` in JRuby's `rubygems/defaults/jruby.rb` at 9.4.8.0), and `lib/gems` is read as one gem directory, TruffleRuby's, which has no ABI directory (`Gem.default_dir` in TruffleRuby's `rubygems/defaults/truffleruby.rb` at vm-25.0.0). A prefix without one of them is skipped without a row. In `.gem` and `.local/share/gem`, `<engine>` is read as a gem directory itself and each ABI or Ruby version directory in it as another, since Fedora and CentOS Stream build Ruby with an empty version directory name and `Gem.user_dir` then ends at `<engine>`. Only that directory name is empty there. `RbConfig::CONFIG['ruby_version']` is still the ABI version, so their Ruby builds the extensions of a gem in a home in `extensions/<platform>/<API version>` as any other does, and their Bundler installs into `<path>/<engine>/<ABI version>` (`Bundler.ruby_scope`). `<engine>` is read only when it is `ruby`, `jruby` or `truffleruby`, and an ABI or Ruby version directory only when it starts with three dot-separated numbers or is `ruby` and two, such as `ruby4.0`, so `~/.gem/specs`, RubyGems' cache of remote specifications, is not taken for a gem directory. A version manager root moved with an environment variable, such as `RBENV_ROOT`, `ASDF_DATA_DIR` or `MISE_DATA_DIR`, is not read, because the environment is a per-shell setting. Each row of a gem directory in a home has that directory as `project_path` as well as `gem_dir`, so `WHERE project_path = '<gem dir>'` reads that directory only.

The fixed folders listed to find gem directories are `.gem`, `.local/share/gem`, `.ruby-standalone/gems`, the `ruby`, `jruby` and `truffleruby` folders in each, `.rbenv/versions`, `.asdf/installs/ruby`, `.local/share/mise/installs/ruby`, `.rubies`, `.rvm/rubies`, `.rvm/gems` and on Windows `AppData/Local/mise/installs/ruby`. None of them is read as a project, even when a client records it or a `project_path` constraint names it, so a warning about one, such as a folder that cannot be opened, is one row, and a lockfile or `vendor/bundle` someone put directly in one is not listed. The gem directories below them, and `.gem` and an engine's folder as gem directories themselves, are read as they are for any query, and a constraint can name one of these folders whose path is longer than 1,024 bytes to get the gems in it or the warning about it. A directory inside one that a client records, such as an installed gem's own folder, is read as any other project. So is any other gem directory, such as `~/.gem/ruby/3.4.0`, whose path has a version and is not fixed: recording one also reads a lockfile at its root, one that cannot be opened is also counted in `project_directory_unreadable`, and a constraint naming one longer than 1,024 bytes returns no row.

### Gem directories in a project

In each recorded project the table reads `vendor/bundle`, the path `bundle config set deployment true` installs into, `.bundle`, the path Bundler 5 installs into by default, and the `BUNDLE_PATH` the project's `.bundle/config` sets. Bundler installs into `<path>/<engine>/<ABI version>` (`Bundler::Settings::Path#path` and `Bundler.ruby_scope` at v4.1.2), or into the path itself when `path.system` is set, so each of them is read as a gem directory and each `<engine>/<ABI version>` in it. These rows have the project as `project_path`.

`.bundle/config` can contain gem server credentials, so only `BUNDLE_PATH` is kept from it. Bundler's YAML reader (`Gem::YAMLSerializer::Parser` at v4.1.2) takes much more than Bundler writes, with its own rules for comments, continuation lines, quoting and type conversion, so the table reads only a small set of forms: the ones `bundle config` writes for a string setting (`Gem::YAMLSerializer::Emitter` at v4.1.2), where `Parser#coerce` gives back the string written. A file in any other form is a `ruby_bundle_config_unread` row about `.bundle/config`, its `BUNDLE_PATH` is not read and no path is guessed. The set is:

- An empty file, or a first line `---` followed by setting lines, or `--- {}` alone, which Bundler writes when every setting has been unset.
- Lines ending in `\n`, or in `\r\n` as Ruby writes them on Windows, in UTF-8.
- Each setting on a line of its own: a key, a colon, one space and the value. A blank line, a `#` comment line, a tab or a second space after the colon, a comment after a value or a value continued on the next line is not in the set.
- A plain key, as Bundler writes its keys, starting with a letter, a digit or `_`, with no space and not ending with a colon, which can have the characters Bundler keeps from a mirror URI, such as `+` in `BUNDLE_MIRROR__HTTPS://GEMS__EXAMPLE__ORG/TEAM+PROD/`. A double-quoted key with only `\\` and `\"` escaped, as the Emitter quotes a mirror key with `[`, such as `"BUNDLE_MIRROR__HTTPS://[::1]/"`, is skipped with its value. A quoted `BUNDLE_PATH` key, which the Emitter never writes, is not in the set.
- `BUNDLE_PATH` once, on one line, with a value that is double-quoted with only `\\` and `\"` escaped, such as a Windows path, or plain where the Emitter leaves it plain, such as `vendor/my gems`. The Emitter quotes a value with a colon, one of `#[]{},`, a control character, a space at either end, a leading indicator such as `-`, `&`, `*`, `!` or `|`, a number, or `true`, `false`, `nil`, `null` or `~`. A plain value starting with a date, such as `2024-01-01` or `2026-12-18-gems`, is not in the set, because `Parser#coerce` hands it to Ruby's `Time.new` and `Time.utc` and keeps the string or a time depending on the Ruby version and the rest of the value. The Emitter writes such a value plain, so Bundler can write a `BUNDLE_PATH` the table does not read. An empty value, a `|` block value, a quoted value with another escape or a character other than a letter, mark, number, punctuation, symbol or space is not in the set either.
- Any other setting with a plain value on one line that does not start with a date, a double-quoted value with any escape the Emitter writes, such as `\t` or `\x01`, or a value spanning lines in the `|` block form the Emitter writes for one with a line break: a `|`, `|2`, `|-`, `|+` or similar header followed by lines indented two spaces and empty lines. Its value is skipped. A plain value starting with a date is not in the set for any setting, because `Parser#coerce` raises for some, such as `2024-99-99` in `Time.utc`, and Bundler then reads none of the file (`Bundler::Settings#load_config`), so a `BUNDLE_PATH` beside it is not used. A quoted date is skipped like any other quoted value.
- A `...` line, which the Emitter writes after the settings when a block value keeps its trailing line breaks. It ends the file, as Bundler's reader drops it and every line after it.

A quoted `"false"` is converted to false for every setting (`Bundler::Settings#converted_value`), and Bundler installs as though no path were set, so it is read as no `BUNDLE_PATH`. A plain `false`, which Bundler reads as the path `false`, is not in the set. The file is read line by line, so what the read allocates is proportional to its size. A `BUNDLE_PATH` is resolved against the project root, as Bundler's `expand_path` resolves it. One that is `~` alone or starts with `~/`, or `~\` on Windows, is expanded against the account's home, as `expand_path` expands it against the home of the account running Bundler, taken to be the one whose project it is, so `~/custom` is inside a project recorded at the home. One starting with `~` and an account name, or resolving outside the project, is not read and is a `ruby_bundle_path_outside_project` row. The project path is compared byte for byte, so an absolute `BUNDLE_PATH` whose project part differs from the recorded project path only in letter case, such as `/Users/alice/Web/custom` for a project at `/Users/alice/web`, is outside too, on a volume that ignores case as well, because on a case-sensitive directory it names another directory. Only a Windows drive letter, which is never case sensitive, is compared in any case. On Windows, `expand_path` resolves a `BUNDLE_PATH` rooted at the current drive, such as `/gems` or `\gems`, against the project's drive, so `\work\web\gems` is inside a project at `C:\work\web` and `\gems` is outside. It resolves one relative to a drive's own directory, such as `C:gems`, against the project root when the project is on that drive, so `C:gems` is `gems` in a project on `C:`. A drive alone, such as `C:`, is outside, because Bundler joins `<engine>/<ABI version>` to it before `expand_path` (`Bundler::Settings::Path#path`), and Ruby's `File.join` writes `C:/ruby/3.4.0`, which is rooted at that drive. On another drive it resolves against that drive's current directory, a setting of the process running Bundler, so such a path is outside. A `BUNDLE_PATH` starting with two separators is a UNC path to `expand_path`, which then ignores the project root, so one with `..` as its server or share, such as `//host/../work/web/gems`, which Go's `filepath` does not read as a UNC volume, is outside too (`rb_file_expand_path_internal` in Ruby's `win32/file.c`). A `BUNDLE_PATH` naming `vendor/bundle` or `.bundle` is read once, and so is a gem directory it names in another spelling that is the same directory, such as `Vendor/Bundle` on a volume that ignores case, as each gem directory in a project is opened before it is read and one already read is skipped. It is opened again after it is read, unless the time budget or a cap ended the read, so a directory put in its place during the read, which is the one read, is skipped in another spelling too. A base already listed in another spelling, such as `Vendor/Bundle`, is skipped before it is listed, so a row about a listing in it, such as a symbolic link refused, is reported once. Bases are compared only with other bases, so a `BUNDLE_PATH` naming a gem directory that another base's listing already read, such as `vendor/bundle/ruby/3.4.0`, is still listed for the `<engine>/<ABI version>` Bundler installs into below it, such as `vendor/bundle/ruby/3.4.0/ruby/3.4.0`, and the gem directory itself is not read again. A home recorded as a project, with a `BUNDLE_PATH` of its own root, has `ruby`, `jruby` and `truffleruby` looked for by name in the home rather than the home listed. `BUNDLE_PATH` in the environment or in `~/.bundle/config` is not read.

### System gem directories

These are outside every home, at fixed paths, with a listing only where a component is a version. They belong here because they are where a Ruby every account runs loads gems from, and `sudo gem install` and Homebrew's `gem install` write to them.

| Platform | Ruby | Path |
| --- | --- | --- |
| macOS | macOS's own Ruby, where `sudo gem install` installs | `/Library/Ruby/Gems/<ABI version>` |
| macOS | macOS's own Ruby, its default gems | `/System/Library/Frameworks/Ruby.framework/Versions/<version>/usr/lib/ruby/gems/<ABI version>` |
| macOS | Homebrew's Ruby, where its `gem install` installs (`operating_system.rb` in `Formula/r/ruby.rb`) | `/opt/homebrew/lib/ruby/gems/<ABI version>`, and `/usr/local/lib/ruby/gems/<ABI version>` on Intel |
| macOS | Homebrew's Ruby, the default gems in each keg | `/opt/homebrew/Cellar/ruby[@<version>]/<version>/lib/ruby/gems/<ABI version>`, and the same in `/usr/local/Cellar` |
| Linux | Homebrew's Ruby | the same paths in `/home/linuxbrew/.linuxbrew` |
| macOS and Linux | a Ruby built with its default prefix | `/usr/local/lib/ruby/gems/<ABI version>` |
| macOS and Linux | ruby-install run as root, and rvm's multi-user installation | `/opt/rubies/<ruby>/lib/ruby/gems/<ABI version>`, `/usr/local/rvm/rubies/<ruby>/lib/ruby/gems/<ABI version>` and `/usr/local/rvm/gems/<ruby>` |
| Linux | the packaged Ruby of a distribution, where `sudo gem install` and root's `bundle install` install, with the distribution's own gems where they share the folder | see "Where a Linux distribution's Ruby installs gems" and "Which rows are the distribution's own gems" |
| Linux | the official Docker image, whose `GEM_HOME` it is for every account | `/usr/local/bundle`, a gem directory itself |

Below `/opt/rubies/<ruby>` and `/usr/local/rvm/rubies/<ruby>`, `lib/gems`, TruffleRuby's default gem directory, is read as well, as it is below a version manager's Ruby in a home.

Windows has no system gem directory this table reads.

A gem specification in a system directory must belong to the owner of the directory listed in the table, or to root. Homebrew gives its prefix to the account that installed it, so that account's gems are read. A gem specification another account owns is not read, so its gem is not listed, and it is counted in a `project_read_refused` row about `specifications` with `reason=owner_mismatch`, which makes the other gems in `specifications` read `scan_complete = 0`. An example is a gem in a Ruby in `/opt/rubies` that root gave to another account.

rvm's multi-user installation is the exception, because every member of its group installs there without `sudo` and owns what they install. Its installer gives `/usr/local/rvm` to root and the `rvm` group with mode 2775, and `/etc/rvmrc` sets a umask that keeps new files writable by the group (`setup_rvm_path_permissions_root` and `setup_etc_rvmrc` in `scripts/functions/installer`, rvm 1.29.12). A file a member writes there gets the `rvm` group from its folder and is not writable by every account. In `/usr/local/rvm/rubies` and `/usr/local/rvm/gems`, a gem specification is read whoever owns it when both of these are true:

- Every directory from there down to the one it is in belongs to the same group, is writable by it and is not writable by every account, so only root, the directory's owner or a member of that group can have put it there.
- The gem specification itself belongs to that group and is not writable by every account.

Otherwise the owner is checked as in any other system directory. A file with more than one hard link is refused in both cases.

The symbolic links in a system directory, such as Ruby.framework's `Current`, are not followed and not reported. The fixed path itself is opened from the filesystem root one folder at a time, so a symbolic link in any folder on it, such as `/home/linuxbrew` or `/opt`, or the fixed directory itself as a link, is refused, no gem is read through it, and it is a `ruby_gem_dir_link_refused` row about the fixed path. Its rows have `user`, `uid`, `user_id` and `project_path` empty. A system gem directory whose path has a component other than letters, digits and `._@+-` has its gems listed with `gem_dir` empty and `scan_complete = 0`, and a `ruby_gem_dir_not_reported` row, also when the system row cap stops in it. A fixed system directory that is absent, or has a file on its path, is skipped without a row, and one the querying account cannot inspect for another reason, such as a parent it cannot search, is a `source_` row about it. A query with a `user` or `project_path` constraint does not read the system directories.

### Where a Linux distribution's Ruby installs gems

A gem `gem install` adds is in no package, so the OS package tables do not list it. Where it goes is set by each distribution's Ruby package: by its build options, from which RubyGems takes `Gem.default_dir`, and by an `operating_system.rb` or a patch that changes it. Each row below was read from the package's own source or files. `<ABI>` is a version such as `3.4.0`, and "the user folders" are `~/.gem/ruby/<ABI>` and `~/.local/share/gem/ruby/<ABI>`, which are read in every home.

| Distribution and version checked | Where root's `gem install` installs | Where another account's installs |
| --- | --- | --- |
| Debian 11 to 13 and Ubuntu from 14.04, rubygems-integration 1.5 to 1.20.1 | `/var/lib/gems/<ABI>` | the user folders |
| Fedora 43 to 45 and Rawhide, CentOS Stream, RHEL, Rocky, Alma and Oracle Linux 8 to 10 with their `ruby` module streams, and Mageia Cauldron | `/usr/local/share/gems` | the user folders without `<ABI>` |
| RHEL 10's `ruby4.0` package | `/usr/local/share/ruby4.0/gems/ruby4.0` | the user folders with `ruby4.0` as `<ABI>` |
| Amazon Linux 2023, all 18 builds of `ruby3.2-rubygems` and `ruby3.4-rubygems` from 3.6.9-27.amzn2023.0.4 to 0.9 | `/usr/local/share/ruby3.2-gems` and `/usr/local/share/ruby3.4-gems` | the user folders without `<ABI>` |
| the same, `ruby3.4-rubygems` 3.6.9-27.amzn2023.0.2 | `/usr/local/share/ruby3.4/share/gems` | the user folders without `<ABI>` |
| the same, `ruby4.0-rubygems` from 4.0.3-32.amzn2023.0.3 to 4.0.20-41.amzn2023.0.1 | `/usr/local/share/gems` | the user folders without `<ABI>` |
| the same, `ruby4.0-rubygems` 4.0.3-32.amzn2023.0.1 and 0.2 | `/usr/share/gems/ruby4.0` | the user folders without `<ABI>` |
| RHEL 7 software collections, `rh-ruby30` | `/opt/rh/rh-ruby30/root/usr/local/share/gems` | the user folders without `<ABI>` |
| Gentoo, dev-ruby/rubygems 4.0.4 | `/usr/local/lib64/ruby/gems/<ABI>`, or `/usr/local/lib/ruby/gems/<ABI>` on a 32-bit platform | the user folders |
| Alpine (ruby 4.0.10) and Void (3.4.13) | `/usr/lib/ruby/gems/<ABI>` | the user folders |
| openSUSE Tumbleweed (ruby 4.0.10) and Leap 15 and 16 (2.5.9 and 3.4.13), Slackware64-current and Solus (4.0.10) | `/usr/lib64/ruby/gems/<ABI>` | the user folders |
| Arch (ruby 3.4.13), and Manjaro, which uses its package | the user folders in root's home, or `/usr/lib/ruby/gems/<ABI>` with `--no-user-install` | the user folders |
| NixOS, rubygems 3.7.2 | the user folders in root's home | the user folders |
| the `ruby` snap, 4.0.10 | `~/.gem` in root's home | `~/.gem` |

The folders for Mageia, CentOS Stream 8 to 10, RHEL 10's `ruby4.0`, Amazon Linux and the software collections come from running each package's `operating_system.rb` with the `vendordir`, `sitedir` and `RUBY_INSTALL_NAME` its `rbconfig.rb` has. The file finds `/usr/local` by looking in `sitedir`, such as `/usr/local/share/ruby3.4/site_ruby`, for a folder named `RUBY_INSTALL_NAME`. Amazon Linux's `ruby3.2` and later `ruby3.4` builds have that name, `ruby3.4`, and the first `ruby3.4` build has `ruby` there, which is why its folder is another one ([amazon-linux-2023 issue 1117](https://github.com/amazonlinux/amazon-linux-2023/issues/1117) describes the same mismatch in `ruby4.0`).

Every folder in the table is read, with a listing only where a component is a version. Root's home is read when osquery's `users` table lists root.

Root's `bundle install` with no `path` set installs into `Gem.dir` (`Bundler::Settings::Path#base_path` and `Bundler::RubygemsIntegration#gem_dir` at v3.2.33, v3.4.19 and v4.1.2), which is `GEM_HOME` when that is set and `Gem.default_dir` otherwise. `Gem.default_dir` is the folder `gem install` uses on most distributions. It is another one where `operating_system.rb` changes only the `gem` command, with `operating_system_defaults`. These folders are read too:

| Distribution and version checked | Where root's `bundle install` installs |
| --- | --- |
| RHEL 8 and 9 and their rebuilds with Ruby 2.5 to 3.1, Fedora 28 to 39, Amazon Linux 2 with `ruby2.6` or `ruby3.0`, openEuler 20.03 to 25.09, and Azure Linux 2.0 and 3.0 | `/usr/share/gems` |
| Amazon Linux 2023, `ruby3.2` | `/usr/share/ruby3.2-gems` |
| RHEL 7 software collections, `rh-ruby25` to `rh-ruby30` | `/opt/rh/rh-ruby30/root/usr/share/gems` |
| Gentoo, dev-ruby/rubygems 4.0.4 | `/usr/lib64/ruby/gems/<ABI>`, or `/usr/lib/ruby/gems/<ABI>` on a 32-bit platform |

Root's `gem update --system` and `update_rubygems` put the Bundler that comes with the new RubyGems in the folder of the packaged default gems (`install_default_bundler_gem` in `setup_command.rb` at v3.6.9 and v4.1.2), a version no package lists. RHEL 10's `ruby4.0` has those in `/usr/share/ruby4.0/gems/ruby4.0`, and Debian and Ubuntu in `/usr/lib/ruby/gems/<ABI>`, which are read for that reason. On Debian and Ubuntu, root's `gem install` installs in `/usr/lib/ruby/gems/<ABI>` too when `DEBIAN_DISABLE_RUBYGEMS_INTEGRATION` is set.

When `/usr/lib64` is a symbolic link to `lib`, as on Arch and Void, or `/usr/lib` one to `lib64`, as on Solus, the gems are listed once, under the directory itself, with no row about the link.

### Which rows are the distribution's own gems

These folders have the gems the distribution's packages installed as well as the ones root installed, and the table lists both:

- `/usr/share/gems`, and Amazon Linux's `/usr/share/gems/ruby4.0`
- `/usr/lib/ruby/gems/<ABI>` and `/usr/lib64/ruby/gems/<ABI>`
- `/usr/share/ruby3.2-gems` and `/usr/share/ruby4.0/gems/ruby4.0`
- `/opt/rh/<collection>/root/usr/share/gems`

The packaged ones are at least the gems Ruby ships with, and on Fedora, RHEL and openSUSE every `rubygem-` package. Each folder is read on every distribution where it exists, whatever its version. A gem root's `bundle install` put in `/usr/share/gems` on Fedora 39 stays there after an upgrade to Fedora 40, whose Ruby installs in `/usr/local/share/gems` and still loads gems from both (`Gem.default_path` in its `operating_system.rb`), so the current version does not show that a folder has only packaged gems.

Nothing in the folder says which gem came from a package. To tell them apart, ask the package manager who owns the gem specification, `<gem_dir>/specifications/<full name>.gemspec`, or the one in `specifications/default`:

| Distribution | Command |
| --- | --- |
| Fedora, RHEL and its rebuilds, Amazon Linux, Mageia, openEuler, openSUSE | `rpm -qf <file>` |
| Debian and Ubuntu | `dpkg -S <file>` |
| Alpine | `apk info --who-owns <file>` |
| Arch | `pacman -Qo <file>` |
| Void | `xbps-query -o <file>` |

A file no package owns was installed by `gem install`, `bundle install` or `gem update --system`. A packaged gem is also in the OS package tables, under the package's name, and a distribution can fix a vulnerability in it without changing the gem version the row reports.

### Folders of packaged gems that are not read

Only packages write to these, so the OS package tables list everything in them. An option can still put a gem in one: `gem install --install-dir`, as in any other folder, and `gem install --vendor`, in the last one.

| Folder | Why no gem of root's or a user's is in it |
| --- | --- |
| `/usr/share/rubygems-integration`, `/usr/lib/<architecture>/rubygems-integration` and `/usr/lib/<architecture>/ruby/gems` on Debian and Ubuntu | gem2deb puts packaged gems in the first two (`lib/gem2deb/gem_installer.rb`). In rubygems-integration 1.5, 1.11, 1.18 and 1.20.1 they are only in `Gem.default_path`, which RubyGems loads from. `Gem.default_dir`, `Gem.user_dir` and `Gem.default_specifications_dir`, which it installs to, name others |
| `/usr/share/ruby3.4-gems` on Amazon Linux 2023 | in every `ruby3.4-rubygems` build, `Gem.default_dir` is in `/usr/local/share` for root and in the home for any other account. No `ruby3.4-default-gems` build, 3.4.8-27.amzn2023.0.2 to 3.4.13-27.amzn2023.0.9, has Bundler as a default gem, so `gem update --system` puts its Bundler in `Gem.default_dir` as well |
| `/usr/share/gems/ruby3.4` and `/usr/share/ruby3.4/share/gems` on Amazon Linux 2023 | the packages of the first `ruby3.4` build put gems in the first, which its Ruby does not load from, and its Ruby loads from the second, which is not its `Gem.default_dir` either |
| `/nix/store` on NixOS | the store is mounted read-only, and only the Nix daemon writes to it |
| `<vendordir>/gems/<ABI>`, such as `/usr/lib/ruby/vendor_ruby/gems/3.3.0` on Debian (`Gem.vendor_dir`) | only `gem install --vendor` installs there, which RubyGems describes as "Only for use by gem repackagers" (`install_update_options.rb` at v4.1.2). RubyGems loads gems from it when it exists (`Gem.default_path`) |

Not read are a gem installed in a Flatpak application's own data, `~/.var/app/<application>/data/gem`, whose path has the application's name, since no Ruby on Flathub was found that installs there, and the Rubies of Remi's repositories, which have no Ruby collection in `/opt/remi`. Clear Linux, discontinued in August 2025, put root's gems in `/usr/lib64/ruby/gems/<ABI>`, which is read.

### How a gem specification is read

A gem specification RubyGems installs is Ruby code with comment lines at the top that RubyGems reads instead of running the file, `Gem::StubSpecification#data` in rubygems/rubygems at tag v4.1.2. The table loads the whole file into memory, up to the 1 MiB cap in "Size caps", and parses only those lines, exactly as that method reads them. The Ruby below them is never parsed or run:

- The file is read as UTF-8. The first line is skipped, whatever it is.
- The second line has to start with `# stub: `. It is `name version platform require_paths`, split on ASCII whitespace into at most four fields as Ruby's `String#split(" ", 4)` splits it.
- When the third line also starts with `# stub: `, it lists the gem's extensions, and the gem has a native extension when that list is not empty.
- When the next line starts with `# stub-target: `, its `platform=` value is the gem's platform, and the stub's platform field is a content address when it is 8 to 64 lowercase hexadecimal digits. RubyGems writes a `stub-target` line only for a content-addressed gem, so a gem with one whose platform field is not a content address, whose target is `ruby`, or that gives no `platform=` value, as `# stub-target: platform` or a line with no `platform` key, is counted in `entries_dropped`, since the field would name a directory of its build marker this table does not check.
- A file with no stub line on its second line, or that ends right after the stub or extensions line, is one RubyGems runs to read. The table does not run it, does not list the gem, and counts it in a `ruby_gemspec_stub_missing` row. RubyGems 4.1.2 writes stub lines in every gem specification it installs (`Gem::Specification#to_ruby`).
- A stub line with no gem name, or a byte sequence that is not UTF-8 where RubyGems raises an error for one, is counted in a `ruby_gemspec_stub_malformed` row. RubyGems raises for one anywhere in the stub line, the require paths included, since `StubLine` splits them on NUL unless they are `lib`, and in the extensions and `stub-target` lines.
- A version that is absent, that Gem::Version refuses or that is not written as Gem::Version#to_s writes it, a platform not written as Gem::Platform#to_s writes it, and the `current` platform, which means the platform of whichever Ruby reads it, are counted in `entries_dropped`.

Only names ending in `.gemspec` and not starting with a dot are read, as `Gem::Util.glob_files_in_dir("*.gemspec")` matches them.

### Native extensions

A gem with a native extension runs code built on this host when it is loaded. RubyGems builds it into `extensions/<platform>/<extension API version>/<full name>/` and writes `gem.build_complete` there when the build succeeds (`Gem::BasicSpecification#extension_dir` and `#missing_extensions?` at v4.1.2). RubyGems looks for the file only in the directory of the platform and API version of the Ruby running, which this table does not pick, so the value is reported only where every directory agrees. `extension_built` is `1` when the gem has a `<full name>` directory in at least one `extensions/<platform>/<API version>` directory of the gem's directory and each such `<full name>` directory has that file, as `File.exist?` reports any entry, and `0` when the gem lists extensions and no `<full name>` directory has it, including when there is none. It is NULL when some `<full name>` directories have the file and others do not, as for a gem directory shared by Rubies of two platforms with the gem built for one, which is counted in a `values_dropped` row about `specifications`, so the directory's gems read `scan_complete = 0`. It is also NULL for a gem with no extensions, a default gem, which RubyGems treats as built with its Ruby, or a gem in a gem directory whose `extensions` directory was not listed in full. A listing is not in full when it fails, holds a symbolic link, which is not followed, or is past a cap in "Size caps", and a gem with extensions it leaves NULL makes that a finding about `specifications`, a `ruby_gem_dir_link_refused`, `entries_truncated` or `source_` row, so the directory's gems read `scan_complete = 0`. The gem's own directory below an API version directory, `<full name>`, is checked for where it is stored before the build marker in it is opened. Fedora's `operating_system.rb`, which RHEL, its rebuilds and Mageia have too, builds the extensions of the gems in `/usr/local/share/gems` outside it, in `/usr/local/lib64/gems/ruby/<full name>/`, or `/usr/local/lib/gems/ruby/<full name>/` on a 32-bit platform (`Gem.default_ext_dir_for`). A versioned Ruby uses its own name in place of `ruby`, such as `/usr/local/lib64/gems/ruby3.4/<full name>/` on Amazon Linux, and a software collection the same folders below its `root`. The gems in the folders root's `bundle install` uses have theirs in `/usr/lib64/gems/ruby/<full name>/` for `/usr/share/gems`, `/usr/lib64/gems/ruby3.2/<full name>/` for `/usr/share/ruby3.2-gems` and `/opt/rh/<collection>/root/usr/lib64/gems/ruby/<full name>/` for `/opt/rh/<collection>/root/usr/share/gems`, or in `/usr/lib` in place of `/usr/lib64` on a 32-bit platform. Amazon Linux's `ruby4.0` installs into `/usr/local/share/gems` and builds in `/usr/local/lib64/gems/ruby4.0`, so that is looked in for this gem directory too, unless `/usr/local/share/ruby4.0/gems/ruby4.0` or `/usr/share/ruby4.0/gems/ruby4.0` is there. Those are the gem directories of RHEL 10's `ruby4.0`, which builds its own gems' extensions in the same folder and does not load gems from `/usr/local/share/gems`. One of them being there is enough, whatever the other is. When neither is a directory and one cannot be opened, or is a symbolic link, `extension_built` is NULL with a row about `specifications`. For `/usr/share/gems/ruby4.0` it is `/usr/lib64/gems/ruby4.0`, and `/usr/share/ruby4.0/lib64/gems/ruby/ruby`, where its first two builds put them. So for each of those gem directories both are looked in as an API version directory is, one that is absent is skipped, and one that is a symbolic link or cannot be opened leaves `extension_built` NULL with a row about `specifications`, as an `extensions` directory not listed in full does. In a system gem directory, whose storage is not checked, it is opened with symbolic links refused instead. Either way an API version directory with no `<full name>` directory, or with a regular file of that name, is skipped, as the gem was not built there. One that is a symbolic link, which RubyGems follows and this table does not, or that is stored with a cloud provider or on another filesystem than its home, leaves `extension_built` NULL even when another directory has the marker, with a `ruby_gem_dir_link_refused` or `source_` row about `specifications`, and no later directory is looked in for that gem. A build marker that is a symbolic link or that cannot be opened does the same, with a `source_link_refused` or other `source_` row about `specifications`. Either way the directory's gems read `scan_complete = 0`. Gem specifications that share a full name, such as two `.gemspec` files for the same gem, share its extension directories, so each reads the value the first one read, NULL included, and a refusal there is one row. The time budget is checked before each listing of `extensions`, before each build marker is looked for and after each `<full name>` directory is checked, and a stop there leaves `extension_built` NULL, with the `values_dropped` row still reported when the directories looked in before the stop disagree, also when the `<full name>` directory checked at the stop is refused and its row is reported too. `<full name>` is `name-version`, with `-platform` for a gem that is not `ruby`, or with the content address when there is one.

`has_extensions` says whether a gem has native extensions, which RubyGems compiles on this host when it installs the gem. On an installed row it is `1` when the gem specification's stub line of extensions, a second `# stub: ` line right after the first, names at least one extension, and `0` when the specification has no such line or it names none, as `Gem::StubSpecification#extensions` reads it at v4.1.2. RubyGems decides from that line alone whether a gem needs a build (`Gem::StubSpecification#build_extensions` and `#missing_extensions?`). `has_extensions = 1` says only that the gem declares extensions, not that a build ran: an install can skip the build, as Bundler does with its `no_build_extension` setting (`Bundler::Source::Rubygems#rubygems_gem_installer` and `Bundler::RubyGemsGemInstaller#install` at v4.1.2), and a default gem, in `specifications/default`, can have `has_extensions = 1`, but RubyGems never builds it, since it was built with its Ruby. `extension_built` says whether a build finished for a gem in `specifications` that declares extensions.

A lockfile row's `has_extensions` is NULL, because a lockfile does not record whether a gem has extensions. Its `platform` tells which variant Bundler installs. `ruby` is the source gem, which RubyGems compiles at install only if it has extensions. A gem from a GIT or PATH section is installed from its own gemspec, which runs any extension build the same way. Any other platform, such as `arm64-darwin` or `x86_64-linux-gnu`, is a precompiled gem for that platform, which usually has no extensions to compile, though nothing in the lockfile promises that. Bundler installs the variant that matches the host's platform, and the `ruby` variant when the lockfile lists no matching one. To tell whether a `ruby` lockfile gem compiles anything, join it with installed rows of the same name and version whose `platform` is `ruby` too, since a precompiled variant installed beside it says nothing about the source gem.

### What the table does not cover

- A project that the user never opened in one of the clients above. A Ruby project worked on only from a terminal is not listed, unless a query names it with `project_path` (see [Narrowing by project](#narrowing-by-project)).
- A lockfile that is not at the project root, or that `BUNDLE_GEMFILE`, `BUNDLE_LOCKFILE` or the Gemfile's `lockfile` method names.
- Installed gems in a gem directory other than those in "Installed gems", such as one a `GEM_HOME`, `GEM_PATH` or `BUNDLE_PATH` in the environment names, a version manager root moved with an environment variable, a directory only a distribution's packages write to (see "Folders of packaged gems that are not read"), or a `BUNDLE_PATH` outside its project. A lockfile row does not say whether the gem is installed.
- A gem installed by a RubyGems older than 2.1, or one whose specification someone edited, without stub lines.
- A content-addressed gem, whose specification RubyGems 4.1.2 installs in `specifications/<Ruby ABI>`, such as `specifications/3.4`, and reads only for the Ruby of that ABI (`Gem::SpecificationRecord.specification_dir_for` and `.dirs_from`). Which Ruby reads a gem directory is not something the table can tell, so such a directory is not read, and a `ruby_gem_abi_specs_unread` row about `specifications` counts them and marks the gem directory's `specifications` rows `scan_complete = 0`. A regular file with such a name is not a directory and holds no gem specification, as `Dir.glob` finds none below it, so it is not counted. To tell them apart, `specifications` is listed a second time, only when it has such a name, with the time budget checked first, for each entry's name and type together, and each directory or symbolic link with such a name in that second listing is counted, as a link, which is not followed, may stand for a directory. One renamed between the two listings is still counted, a regular file named `3.4` is not, and a name removed between the two listings is not. On Windows, a junction with such a name is counted as a link is. When that listing fails or is past its cap, every such name is counted.
- A recorded project outside the account's home, on another host, or recorded as an unusable path. Each is counted in a `warning` row and not read.
- A recorded project stored somewhere other than this computer's disk: in a cloud storage provider's folder, on a network filesystem or, on Linux, a userspace filesystem such as sshfs or rclone. Such a project is counted in a `warning` row and not read. A lockfile whose content a cloud provider stores is not read, and a `source_cloud_placeholder` row about that file reports it.

## Remote forms

Bundler 4.1.2 parses every GEM remote with `Gem::URI` as it reads the file (`Bundler::Source::Rubygems#normalize_uri`), and every GIT remote that does not name an existing file (`Bundler::URICredentialsFilter.credential_filtered_uri`), and some of those parses raise an error. This table does not port `Gem::URI`. It reads only a small set of remote forms that `Gem::URI` parses without an error. A GEM or GIT remote in any other form, apart from the GEM remotes in "How a lockfile is read" that are always malformed, is undecided: `Gem::URI` raises for some such remotes, such as the GIT remote `mailto:not-an-email`, which fails the whole file, reads some as another host, such as `HTTPS://gems.example/`, which `Gem::URI.for` reads as `https`, or `https://gems.example:/`, whose empty port `Gem::URI::Generic#set_port` reads as the default, and reads others as written, such as `git+ssh://git@github.com/rack/rack.git`, and this table does not check which. The file is still read, the gems of that remote's source are listed with `resolved_host` empty, and one `ruby_lockfile_remote_undecided` row about the file counts the undecided remotes, in any section, even one with no specs, so every gem row of the file reads `scan_complete = 0`. Such a source's host is not also counted in `values_unchecked`.

A GEM remote is read in these forms, after a `/` is appended when it does not end with one (`Bundler::URINormalizer.normalize_suffix`):

- A lowercase `http://` or `https://`, optional user information of ASCII letters, digits, `-`, `.`, `_`, `~`, `!`, `$`, `&`, `'`, `(`, `)`, `*`, `+`, `,`, `;`, `=`, `:` and `%` before one `@`, the characters of `Gem::URI::RFC3986_Parser::USERINFO`, a host of ASCII letters, digits, `-`, `.`, `_`, `~`, `!`, `$`, `&`, `'`, `(`, `)`, `*`, `+`, `,`, `;`, `=` and `%`, the characters of the `reg-name` part of `Gem::URI::RFC3986_Parser::HOST`, not empty, such as `https://gems_internal.example/`, or a plain IPv6 address in brackets that the `IPv6address` part of `Gem::URI::RFC3986_Parser::HOST` matches, such as `[2001:db8::1]` or `[::ffff:192.0.2.1]`, an optional `:` and a port of one or more digits, and a path from a `/` of ASCII letters, digits, `-`, `.`, `_`, `~`, `!`, `$`, `&`, `'`, `(`, `)`, `*`, `+`, `,`, `;`, `=`, `:`, `@`, `/` and `%`, the characters of a path segment in `Gem::URI::RFC3986_Parser` (`SEG`), such as `https://gems.example/team@ruby/`, with each `%` in the user information, the host or the path before two hexadecimal digits, which `Gem::URI::RFC3986_Parser` reads as an escape, such as `https://gems.example/team%20ruby/` or `https://build:p%40ss@gems.example/`. A `?` and a query of any characters but `#` may follow the path, or the authority with no path, as `RFC3986_URI` reads a query up to a `#`, such as `https://gems.example/team/?channel=stable`, unless a `%` in the query is followed by two characters that are not hexadecimal digits, which makes the file `ruby_lockfile_malformed` (see "How a lockfile is read"). Such a remote's query never reaches a column, and the remote is outside the URL allowlist, so its host is withheld and counted in `values_unchecked`.
- `file:///` and such a path, with no query.

A GEM remote with any other character outside the query, such as `[`, `]`, `#` or a space, another scheme, such as `s3:`, `ftp:` or `mailto:`, an uppercase scheme, an empty host, an empty port, a host in brackets other than such an IPv6 address, such as `[192.0.2.1]`, a zone as in `[fe80::1%25en0]`, IPvFuture as in `[v1.x]`, or `[::1:2:3:4:5:6]`, which `HOST` does not match because its `\h{1,4}?::` before four groups is a reluctant quantifier in Ruby that needs at least one digit, a `%` not before two hexadecimal digits, such as `%zz`, or `file:` with a host or without `//`, is undecided.

A GIT remote is read in these forms, where `credential_filtered_uri` either finds the file or `Gem::URI` parses a generic, `HTTP`, `HTTPS` or `File` URI or raises the `Gem::URI::InvalidURIError` it rescues:

- A path with no colon, such as `../rack` or `/srv/rack`, or with a `/` before its first colon, such as `/srv/repos/gems:archive`, which git reads as a local path (`url_is_local_not_ssh` in git's `path.c`) and `Gem::URI` reads as a relative reference with no scheme or refuses with the `Gem::URI::InvalidURIError` that `credential_filtered_uri` rescues. Such a remote is reported with no host, as a local repository.
- git's scp-like form, with an `@` before the first colon, such as `git@github.com:rack/rack.git`.
- A single letter and a colon, a Windows drive, such as `c:/src/rack`.
- A name of ASCII letters, digits, `-` and `.`, not empty, then a colon, when the name is not a scheme `Gem::URI` has a class for, `file`, `ftp`, `http`, `https`, `ldap`, `ldaps`, `mailto`, `ws` or `wss`, in any case. This is git's scp-like `host:path` with no user, such as `github.com:rack/rack.git` or `gitserver:/srv/rack.git`, and also a URL such as `SSH://host/rack.git`. `Gem::URI.for` builds a generic URI for a scheme with no class, which raises no error, and a name that is not a scheme, such as one starting with a digit, makes `Gem::URI` raise the `Gem::URI::InvalidURIError` that `credential_filtered_uri` rescues.
- An `http`, `https`, `ssh`, `git` or `file` scheme in any case and `://`, as `Gem::URI.for` finds a scheme's class whatever its case, so `HTTPS://github.com/rack/rack.git` is the same `HTTPS` URI as `https://github.com/rack/rack.git`. A scheme not in lowercase has its host withheld and counted in `values_unchecked` (see "URL allowlist").

A GIT remote in another form, such as `mailto:x`, `ftp:repo.git`, `FTP://host/rack.git`, `svn+ssh://host/rack` or `git+ssh://git@github.com/rack/rack.git`, is undecided, because `Gem::URI` raises `Gem::URI::InvalidComponentError` for some of the schemes it has a class for, such as `mailto:`, which `credential_filtered_uri` does not rescue, and this table does not port which.

## URL allowlist

A section's remote, in one of the forms in "Remote forms", is reported as a kind and a host only, and the host only for a URL in a small allowlist that Bundler's URI parser and git read as written: a lowercase `http`, `https`, `file` scheme, and for a GIT section also `ssh` and `git`, then `://`, optional user information, except for `git`, a host of lowercase letters, digits, `-` and `.` whose last label starts with a letter, an optional port that is not the scheme's default (80 for http, 443 for https, 22 for ssh and 9418 for git), and a path with no `//`, no dot segment in any spelling, each `%` before two hexadecimal digits and, apart from the case below, no `@`. A GEM remote's path can have an `@` that starts a segment, such as gem.coop's `https://gem.coop/@team/`, when the host has a dot and no port. `Gem::URI::RFC3986_Parser` ends the user information and the host at the first `/`, so such an `@` is never part of the login and Bundler connects to the host before it. With a port or without a dot, as in `https://alice:1234/@gems.example/`, the text before the `/` may be an account name and part of a password that has a `/` in it, which `Gem::URI` reads as a host and a port, so the host is withheld and counted, as it is for an `@` elsewhere in a path. A `file` URL is in the allowlist only as `file:///` and such a path, with no host, and is reported with no host, in a GIT section as in a GEM section, and its user information is checked as for any URL. git's scp-like `git@host:path` is read the same way, with a path relative to the remote account's home or absolute, such as `git@host:/srv/repo.git`. The scp-like `host:path` with no user, such as `github.com:rack/rack.git`, is listed with its host withheld and counted, as is any remote with `://` after an `@`, such as `alice@host:http://repo.git`, whose user is checked as the scp-like form's. A single letter before the colon, as in `c:/src/rack`, is a drive letter to git on Windows, where the remote is a local path, so its host is withheld and counted. git's native `git://` transport passes user information to the resolver as part of the host (`get_host_and_port` in git's `connect.c`), so a `git://` URL with user information, such as `git://git@example.com/repo.git`, has its host withheld and counted. A GIT URL whose scheme is not in lowercase, such as `SSH://host/rack.git`, is listed with its host withheld and counted: `Gem::URI` reads it as a generic URI with the scheme `ssh` and the host `host`, but Bundler passes the remote to git as written (`configured_uri` in `Bundler::Source::Git::GitProxy`), and git matches `file://`, `git://` and `ssh://` in lowercase only (`transport_get` in git's `transport.c`) and hands any other scheme to a remote helper named after it, such as `git-remote-SSH`, so git does not fetch that host over ssh. Any other remote in those forms, such as one with an uppercase host, an IP address, an IPv6 address in brackets, as in `https://[::1]:8443/`, a default port, a port with a leading zero, user information with no user, a `//` or a dot segment in its path, or for a GIT section a query, has its host withheld and is counted in a `values_unchecked` row, because Bundler and git rewrite or refuse such URLs by rules this table does not port, so the host this table would report may not be the one they fetch from.

## Columns

| Column | Type | Value |
| --- | --- | --- |
| `package_name` | TEXT | the gem's name |
| `version` | TEXT | the version the lockfile pins, as Gem::Version#to_s writes it |
| `platform` | TEXT | `ruby` for a gem with no platform, or the platform as Gem::Platform#to_s writes it, such as `arm64-darwin`, `x86_64-linux-gnu` or `java` |
| `relationship` | TEXT | `direct_root` when the lockfile's `DEPENDENCIES` lists the gem, `direct_workspace` when only a gem from a PATH section declares it, `indirect` when the file has `DEPENDENCIES` and it is neither, and empty when the file has none or a cap leaves it unknown |
| `resolved_kind` | TEXT | `remote` for a GEM section whose remotes are http or https, `git` for a GIT section, `local` for a PATH section or a GEM section with `file` remotes, `plugin` for a PLUGIN SOURCE section, and empty for a GEM section with remotes of mixed kinds or with none |
| `resolved_host` | TEXT | the host, with a port when the URL names one, of a GEM section's one remote or a GIT section's remote, when it is in the URL allowlist. A GEM remote is read as Bundler normalizes it, with a `/` appended when it does not end with one (`Bundler::URINormalizer.normalize_suffix`), so `https://gems.example/team` and `https://gems.example/team/` are one remote |
| `extension_built` | INTEGER | on an installed row, whether the gem's native extension was built in every extension directory it has (see "Native extensions"), NULL where those directories disagree or one could not be looked in, and NULL on a lockfile row |
| `has_extensions` | INTEGER | on an installed row, `1` when the gem's stub line of extensions names at least one native extension and `0` when it names none, and NULL on a lockfile row, as a lockfile does not record extensions (see "Native extensions") |
| `source` | TEXT | `lockfile` on a lockfile's gem row, `installed` on an installed gem's row, empty on a diagnostic row |
| `source_file` | TEXT | `Gemfile.lock` or `gems.locked`, or for an installed gem `specifications` or `specifications/default` |
| `gem_dir` | TEXT | the gem directory an installed gem is in, empty on a lockfile row, checked as `project_path` is for a directory in a home and against a path grammar for a system directory |
| `bundler_version` | TEXT | the version the file's `BUNDLED WITH` records, empty when it has none |
| `project_path` | TEXT | the project directory, the gem directory for a gem directory in a home, and empty for a system gem directory |
| `user` | TEXT | the account the project or gem directory was found for, empty for a system gem directory |
| `uid` | BIGINT | the account's uid, or on Windows the last part of its SID |
| `user_id` | TEXT | the whole SID on Windows, the uid on macOS and Linux |
| `checksum_recorded` | INTEGER | `1` when the file's `CHECKSUMS` section, or for a content-addressed gem with none there each of its `CONTENT ADDRESSES` lines, records a checksum for the gem, `0` when it has a `CHECKSUMS` section that records none, as for a gem from git or a path, and NULL when the file has no `CHECKSUMS` section, which Bundler before 2.5 never writes, or when the checksum cap in "Size caps" was reached and none was kept for the gem, since the record may be one past the cap, or a content-addressed gem's checksum is not reported in the plain case in "How a lockfile is read" |
| `checksum` | TEXT | the sha256 checksum as `sha256=<hex>`, empty when none is recorded or it is not reported |
| `scan_complete` | INTEGER | see below |
| `warning` | TEXT | a diagnostic sentence, empty on a gem row |

### Column order

The columns run in the order `go_modules` uses: the gem a hunt filters on, its version and platform, how the lockfile records the project's dependence on it, where it is fetched from, whether its native extension was built and whether it has one, the kind of record, the file and gem directory it comes from and the Bundler version the lockfile records, the project and user it was found for, what the lockfile records to verify it, and whether the file's listing is complete.

`checksum_recorded` and `checksum` tell an absent record from an unusable one. `0` and empty means the `CHECKSUMS` section records none for the gem. `1` and empty means a record exists and is not in a form this table reports, such as one of another algorithm, which is counted in a `values_dropped` row.

### What `scan_complete` means

On a gem row, `scan_complete = 1` means the table read the row's own lockfile, the one `source_file` names, to the end and left nothing in it out, Bundler run at the project root with its default selection reads that lockfile, with no `BUNDLE_GEMFILE` or `BUNDLE_LOCKFILE` taken into account, and the scan of the project was not stopped partway. It describes that file, not the project's other lockfile. On an installed row it means every gem specification in the row's `source_file` directory of that gem directory was listed and read, each had a stub line with values the table reports, and the scan was not stopped partway. A stop anywhere in a gem directory, including before its `specifications/default` is read, marks every row of that gem directory `0`. Every diagnostic row reads `0`.

`scan_complete = 0` on a gem row means one of these:

- A spec or a value in the file was dropped, a remote was outside the URL allowlist or the remote forms, the file had top-level lines Bundler skips, or the file was past a per-file cap. A row about the file reports which.
- Bundler run at the project root does not read the file, which a `ruby_lockfile_not_selected` row reports, or the `gems.rb` or `Gemfile` that decides it is a symbolic link or could not be opened, which a `ruby_lockfile_selection_undecided` row reports.
- The scan's row cap, byte cap or time budget, or the query's cancellation, stopped partway through that project.

A lockfile that is malformed, of an unsupported version, in a layout this table does not read, unreadable, over the size cap, a symbolic link this scan did not follow, stored with a cloud provider, or refused by a safety check (a hard link, another account's ownership, or on Linux a FUSE filesystem) has a warning row and no gem rows.

So a project's inventory is complete when every one of its gem rows reads `scan_complete = 1` and it has no warning row about one of its lockfiles:

```sql
SELECT DISTINCT user, project_path, warning FROM ruby_packages
WHERE project_path != '' AND warning != '' AND package_name = '';
```

A problem finding a user's projects is reported as a warning row for that user, with `project_path` empty, as in `js_packages`. The descriptive sentences, which describe what the table reads rather than a failure, all start with "recorded project", so the users with an incomplete inventory, in a query with no `project_path` constraint, are:

```sql
SELECT DISTINCT user FROM ruby_packages
WHERE warning != '' AND warning NOT LIKE 'recorded project%' AND user != '';
```

The warning rows of a system gem directory, and any other warning row about no account, have `user` empty, so that query leaves them out. They are:

```sql
SELECT gem_dir, warning FROM ruby_packages
WHERE warning != '' AND user = '';
```

### How a value is checked

Every value passes these checks before it reaches a column, and nothing that fails is reported altered. A spec that fails is left out and counted in `entries_dropped`. A value that fails on a gem that is still listed is left out and counted in `values_dropped`, once per gem for each kind of value.

| Checked | Rule | Failing is |
| --- | --- | --- |
| the file | at most 8 MiB, UTF-8 with no merge conflict marker, and read by Bundler 4.1.2 without an error (see "How a lockfile is read") | the file: `ruby_lockfile_malformed`, `ruby_lockfile_layout_unread` or `source_too_large`, and nothing is listed from it |
| `BUNDLED WITH` | a major release of 4 or earlier | the file: `ruby_lockfile_version_unsupported`, and nothing is listed from it |
| `package_name` | letters, digits, `.`, `_` and `-`, beginning with a letter or digit and with at least one letter, at most 128 bytes | a spec |
| `version` | required, at most 128 bytes, digits then dot-separated parts of letters and digits, and written as Gem::Version#to_s writes it, so `1.0.0-rc1`, which RubyGems reads as `1.0.0.pre.rc1`, fails | a spec |
| `platform` | at most 64 bytes, lowercase letters, digits and `_` in parts joined by `-`, any of which may have dots, the first only between other characters, as in `universal.x86_64-darwin-16` or `java1.8`, and written as Gem::Platform#to_s at RubyGems 4.1.2 writes it, so `i686-linux`, which it reads as `x86-linux`, fails | a spec |
| the remote, for a credential | any user information in a gem server remote, a user other than `git` or a password in a git remote, a query in a git remote, or a known credential format anywhere in it | only the kind and the host are reported: each is counted in `values_dropped`, and the host is reported when it is in the allowlist |
| the remote, for its form | see "Remote forms" | the source's host is withheld and the remote counted in `ruby_lockfile_remote_undecided` |
| the remote, for the allowlist | see "URL allowlist" | the host is withheld and counted in `values_unchecked` |
| `resolved_host` | a DNS name in lowercase, each label 1 to 63 characters with a letter or digit at both ends and none starting with `xn--`, with an optional port from 1 to 65535, at most 253 bytes | the host is withheld |
| `checksum` | `sha256=` and 64 lowercase hexadecimal digits. Bundler also reads the digest in uppercase hexadecimal or base64, and such a checksum is checked against the others for the gem as Bundler checks it, and not reported. When the gem's checksums spell one sha256 digest in both forms, Bundler merges them, so the lowercase hexadecimal spelling is reported whichever comes first, and the other is counted in `values_dropped` | a value |
| `bundler_version` | as for `version` | a value |
| any of the above | contains a known credential format, such as `ghp_` followed by thirty-six characters or an AWS access key id | the same as for the value |

### Warning codes

Every warning row contains one sentence from a fixed list in `warnings.go`, followed by details in brackets, such as `[count=4]` or `[line=12]`. The column reports the sentence, so a query selects a kind of warning with `LIKE` on the sentence's opening words, or on the file-name prefix. Every warning row reads `scan_complete = 0`.

**About a project's lockfile or `.bundle/config`.** `project_path` names the project, and the sentence starts with `Gemfile.lock: `, `gems.locked: ` or `.bundle/config: `. A row about a lockfile marks that file's gem rows `scan_complete = 0`. A row about `.bundle/config`, `ruby_bundle_config_unread` or `ruby_bundle_path_outside_project`, leaves the lockfiles' rows as they are, since it says only which gem directories were read.

| Code | Sentence | Details |
| --- | --- | --- |
| `ruby_lockfile_malformed` | Bundler 4.1.2 raises an error reading this lockfile, for a merge conflict marker, a byte sequence that is not UTF-8, a version, requirement, checksum, override, gem server URI with no scheme, no host, a byte that is not ASCII or a query escape it refuses, path, git remote, path root_path option or git sparse_checkout option it refuses, or two checksums of one gem that differ, so none of its gems are listed | `line=` when one line decides it |
| `ruby_lockfile_version_unsupported` | this lockfile's BUNDLED WITH section records a major release of Bundler after 4, which may write a format this table does not read, so none of its gems are listed | none |
| `ruby_lockfile_layout_unread` | this lockfile has a line Bundler never writes, a gem before its section's specs line, a git or path section with other than one remote, a path section with a root_path option or a remote starting with ~ and an account name, the current platform, or more sections or remotes than this scan reads, whose effect this table does not establish, so none of its gems are listed | `line=` |
| `ruby_lockfile_lines_unread` | this lockfile has lines at the top level that are not a section Bundler 4.1.2 reads, which it skips with the lines below them up to the next section, and a later Bundler may read them, so gems they list are not listed | `count=`, the top-level lines |
| `ruby_lockfile_remote_undecided` | this lockfile has gem server or git remotes outside the remote forms this table reads, which it does not check against Bundler's URI parser, which refuses some such remotes, failing the whole lockfile, reads some as another host and reads others as written, so the gems of those sources are listed without a host | `count=`, the remotes |
| `ruby_lockfile_not_selected` | Bundler run at this project's root reads gems.locked when the root has a gems.rb, and Gemfile.lock when it has a Gemfile and no gems.rb, so it does not read this lockfile unless BUNDLE_GEMFILE or BUNDLE_LOCKFILE names it, and its gems are listed as the file states them | none |
| `ruby_lockfile_selection_undecided` | the gems.rb or Gemfile beside this lockfile, which decides whether Bundler run at this project's root reads it, is a symbolic link, which this table does not follow, or could not be opened, so whether Bundler reads this lockfile is not known, and its gems are listed as the file states them | none |
| `entries_dropped` | gems in this lockfile or gem directory have a name, version or platform outside the RubyGems grammar or in a form Bundler and RubyGems never write, longer than this table reports, containing a known credential format, no version or one RubyGems reads as 0, or the current platform, and are not listed | `count=` |
| `values_dropped` | values in this lockfile or gem directory, a gem server remote with user information, a git remote with a user other than git, a password or a query, a known credential format, a checksum in a form other than sha256 in lowercase hexadecimal, a checksum on a CONTENT ADDRESSES line in a file with no CHECKSUMS section, a BUNDLED WITH version in a form Bundler never writes, or an extension_built that a gem's extension directories disagree on, are not reported, and the gems are listed without them, and a remote's kind and host are still reported when they pass their checks | `count=` |
| `values_unchecked` | values in this lockfile, a gem server or git remote outside the URL allowlist, are in a form Bundler's URI parser or git reads by rules this table does not port, so Bundler may fetch from another host, and its gems are listed without that host | `count=`, the gems |
| `entries_truncated` | this lockfile or directory lists more gems, declared names, checksums or directories than this scan reads, so gems past the limit are not listed, checksums past it are not checked against each other, which Bundler refuses a file for when they differ, and relationships are left empty where the unread declarations may change them | `limit=` |
| `ruby_bundle_config_unread` | this project's .bundle/config is not in the set of forms this table reads, the ones Bundler writes for a string setting that its reader gives back as written, so a BUNDLE_PATH it may set is not read, and gems installed there are not listed | none |
| `ruby_bundle_path_outside_project` | the BUNDLE_PATH this project's .bundle/config sets is outside the project, which this table does not read for it, so gems installed there are not listed unless another gem directory this table reads is the same | none |
| `source_unreadable`, `source_too_large`, `source_link_refused`, `source_cloud_placeholder`, `project_read_refused`, `source_userspace_filesystem` | as in [js_packages](../js_packages/README.md#warning-codes), worded for lockfiles | as there |

**About a gem directory.** `gem_dir` names the directory, and the sentence starts with `specifications: ` or `specifications/default: ` when it is about that directory's gem specifications. That directory's gem rows read `scan_complete = 0`. `entries_dropped`, `entries_truncated` and the `source_` codes above apply to a gem directory too.

| Code | Sentence | Details |
| --- | --- | --- |
| `ruby_gemspec_stub_missing` | gem specifications in this gem directory have no stub line, which RubyGems reads without running the file, so RubyGems runs their Ruby code to read them and this table, which never runs it, does not list their gems | `count=` |
| `ruby_gemspec_stub_malformed` | gem specifications in this gem directory have a stub line RubyGems 4.1.2 raises an error reading, for a byte sequence that is not UTF-8 or no gem name, so their gems are not listed | `count=` |
| `ruby_gem_dir_link_refused` | directories this scan reads to find gem directories, or in a gem directory, are symbolic links, which it does not follow, so gems installed through them are not listed | `count=` |
| `ruby_system_rows_truncated` | the system gem directories have more gem rows, or bytes of them, than this table returns, alone or after the rows of the accounts read before them, so gems past the limit are not listed | `limit=`, the cap reached: 100000 for the system directories' own row cap or the scan's row cap, or 67108864 for the scan's byte cap |
| `ruby_system_scan_stopped` | the query budget ran out or the query was cancelled while the system gem directories were read, so the gems of the directories not read are not listed | none |
| `ruby_gem_abi_specs_unread` | this gem directory's specifications has Ruby ABI directories, such as 3.4, where RubyGems 4.1.2 installs content-addressed gems and reads only the one of the Ruby running, which this table cannot tell, so the gems in them are not listed | `count=`, the directories |
| `ruby_gem_dir_not_reported` | a system gem directory's path has a component other than letters, digits and ._@+-, which this table does not report, so its gems are listed with gem_dir empty | none |

The budget is checked before each system directory is looked at, so `ruby_system_scan_stopped` also reports a stop before the first one was read.

The rows about a user, an unscanned user, a constraint and the descriptive rows are the scan's, with the same codes, sentences and details as in [js_packages](../js_packages/README.md#warning-codes), worded for gems.

## What reaches a column

Every column has a value from a closed set, an integer, a value checked against the RubyGems name, version, platform, host or checksum grammar above, the account's name and identifiers as osquery's `users` table reports them, the project path, or a gem directory. Each grammar is checked when the file is parsed and again when the row is reported.

- **The project path** and a gem directory in a home are the values with no grammar, because a user names their directories. A system gem directory is reported only when each component is letters, digits and `._@+-`, and its rows are incomplete with a `ruby_gem_dir_not_reported` row when it is not. It is checked as in every table of this family (see [js_packages](../js_packages/README.md#what-reaches-a-column)).
- **The grammars are not a guarantee against free text.** A gem name or a pre-release part can still be an opaque string a user chose, and only the distinctive credential formats are dropped.
- **The remote** is reported as a kind and a host only. Its user information, path, query and fragment never reach a column. A GEM section's remote often has a token as its user, such as `https://TOKEN@gems.example.com/`, which is counted in `values_dropped`, and the host is still reported.
- **`.bundle/config`** can contain gem server credentials. Only `BUNDLE_PATH` is kept from it, and only to find a gem directory. The setting is not reported as a value of its own, but a gem directory it names, or one below it, is reported in the `gem_dir` of that directory's rows.
- **A gem specification** is read only for its stub lines, and only the name, version and platform from them reach a column.
- **The warning column** contains a fixed sentence, integers, values from closed sets, and the file-name prefix. No parser or filesystem error text reaches it.

## Containment and reads

Each lockfile is read the way every file in this family of tables is: from the account's home down, one component at a time with symbolic links refused, with hard links and another account's files refused, with its size bounded, and without opening a file a cloud provider stores. [Containment and reads in the go_modules README](../go_modules/README.md#containment-and-reads) describes each rule, and they apply here unchanged. A lockfile that is a symbolic link is followed one hop on macOS and Linux when its target is a regular file in the same home, and any other link is a `source_link_refused` row, reported even when no other lockfile is readable, because a project that keeps its lockfile behind a link would otherwise read as one with no gems.

`.bundle/config` is read with the same rules, at most 8 MiB, after the lockfiles and the selection check. Its `.bundle` directory is checked for where it is stored before the file is read, with the time budget checked before the check, again before the read, and again before a symbolic link at `.bundle/config` is followed, so a stopped scan does not check, read or follow it, and a read never waits on a refused mount. When `.bundle` is stored with a cloud provider or on another filesystem than its home, the file is not read, so no `BUNDLE_PATH` is used and no row about the file is reported, and the refusal is one row about `.bundle`. A gem directory in a home or project, every directory listed to find one, and each gem specification in it are opened the same way, with symbolic links refused and reported in a `ruby_gem_dir_link_refused` or `source_link_refused` row, and the account's ownership required. A build marker is only opened to see whether it is there, with symbolic links refused. Each directory listed to find a gem directory, each gem directory, and in a home or project each `specifications`, `specifications/default`, `extensions`, `extensions/<platform>`, `extensions/<platform>/<API version>` and `extensions/<platform>/<API version>/<full name>` directory in it, is checked for where it is stored before it is listed, read or has a build marker opened in it, with the time budget checked again after the check whatever it found, so a cancellation during the last check still marks the rows incomplete, and one stored with a cloud provider or on another filesystem than its home is a warning row, reported once however many paths reach it, and is not listed or read. A gem directory with no gem that needs a build marker drops the row about a refused `extensions`, `extensions/<platform>` or API version directory, so that refusal is kept as not yet reported, and the next path that reaches the directory, such as a `BUNDLE_PATH` naming it, gives the row about it. A refused directory of these three whose row another path already gave is not reported again, and the gems whose `extension_built` it leaves NULL still read `scan_complete = 0`. When `specifications` is absent, refused or cannot be listed, such as a symbolic link in a system gem directory, `specifications/default` inside it is not checked or read, and the row about `specifications` covers both, so the default gems are not listed. This holds when another path already gave the row about a refused `specifications`, such as a gem directory's extension lookup that read it as `extensions/<platform>` before a `BUNDLE_PATH` named the `extensions` directory as a gem directory: nothing inside it is checked, and no second row is added. An API version directory refused leaves `extension_built` NULL with the row about `specifications`, as an `extensions` listing not in full does. A regular file where such a directory is looked for holds nothing and is skipped without a row, in a system gem directory too: a regular file at `specifications` or `specifications/default` lists no gems from it, as `Dir.glob` finds none, and one at `extensions` gives `extension_built = 0`, as `File.exist?` finds no build marker below it. A system gem directory is opened from the filesystem root with symbolic links refused in every folder of its fixed path and below it, hard links refused, and each gem specification owned by the directory's owner or root.

`gems.rb` and `Gemfile` are opened only to see whether each is a regular file, with symbolic links refused, and never read. A regular file counts as there, and a directory, device or missing name does not. A symbolic link, or one that cannot be opened, is neither, and the lockfiles it decides are undecided (see "Which lockfile Bundler reads").

## Size caps

| What | Cap | When it is reached |
| --- | --- | --- |
| each lockfile | 8 MiB | the file is not read, and a `source_too_large` row reports it |
| distinct specs in one file | 10,000 | later specs are not listed, an `entries_truncated` row reports it, and that file's rows are incomplete. The full names of up to 10,000 later specs, with their sources, are still kept, so their `CHECKSUMS` and `CONTENT ADDRESSES` checksums are checked as a listed gem's are, and one Bundler's checksum parser refuses, or two of one algorithm that differ, make the file `ruby_lockfile_malformed`. A line naming a spec the file does not have is skipped, as `LockfileParser#parse_checksum` and `#parse_content_address` skip it. Past those 10,000 names, a line naming no spec this table knows may name a later spec, so a checksum Bundler's checksum parser refuses on it makes the file `ruby_lockfile_layout_unread`, and two that differ are not compared |
| declared names, checksums and content addresses kept from one file | 40,000 of each | later ones are not kept, an `entries_truncated` row with `limit=40000` reports it, relationships that may depend on them are left empty, including `direct_workspace` for a gem when a `DEPENDENCIES` name was not kept, since it may be that gem's, and a later checksum is compared only with one of its algorithm already kept. A content address past the cap still has its checksums checked, and its gem's checksum is NULL. In a file with no `CHECKSUMS` section, a gem with a `CONTENT ADDRESSES` line that lists a checksum is counted in `values_dropped` whether or not a cap left the address or the checksum unkept, and a line that lists only commas, which Bundler splits into no checksum, is not counted |
| sections in one file, and remotes in one section | 4,096 and 64 | the file is `ruby_lockfile_layout_unread` |
| a gem name, a version, a platform, a host | 128, 128, 64 and 253 bytes | the spec, or the value, is dropped and counted |
| each gem specification | 1 MiB | the file is not read, and a `source_too_large` row reports it |
| entries in one `specifications` or `specifications/default` directory, of any name, counted before names that do not end in `.gemspec` are skipped | 10,000 | later entries are not read, so a gem specification among them is not listed, and an `entries_truncated` row reports it. This directory and those of the next rows are read to their end or past the cap, so an entry removed during the read does not hide the ones after it |
| entries in one listing made to find gem directories, of any name | 4,096 | later ones are not read, and an `entries_truncated` row with `limit=4096` reports it. Homebrew's `Cellar` has a folder for every installed formula, and `/usr/local/share`, `/opt/rh` and a `BUNDLE_PATH` can have folders that are not Ruby's, so the names are checked after this cap and before the next |
| directories followed from one such listing, those with a name the table looks for there, such as `ruby` and `ruby@3.4` in `Cellar` | 256 | later ones by name are not followed, and an `entries_truncated` row with `limit=256` reports it, beside the one with `limit=4096` when the listing is past that cap too |
| platform directories in `extensions`, API version directories in one platform directory, and API version directories of one gem directory in all | 64 each | `extension_built` is NULL for every gem with extensions in that gem directory, and an `entries_truncated` row about `specifications` reports it |
| gem rows from the system directories in one scan | 100,000, and no more than the accounts' rows leave of the scan's row and byte caps below, as the system directories are read after every account | later ones are not listed, a `ruby_system_rows_truncated` row with the cap reached reports it, and the kept rows of the gem directory it stopped in read `scan_complete = 0`. That directory's warning rows, such as `ruby_gemspec_stub_missing`, are still reported, before the `ruby_system_rows_truncated` row, which names that directory as `gem_dir`, as its gems past the cap, its default gems included, have no row of their own |
| gem rows in one scan | 100,000 | the user being read stops, as in `js_packages`, reported as `row_limit_reached_during_home` and `row_limit_reached_before_home`, and the gem directories of a home or a project are not read once the gems already read from them are past it, nor is any later directory checked or listed to find one |
| bytes of gem rows in one scan | 64 MiB | as for the row cap, reported as `output_size_reached_during_home` and `output_size_reached_before_home` |

A listing of directories, made to find gem directories or to count Ruby ABI directories in `specifications`, reads the directory until its end or past the cap, however many reads that takes, because on Linux a read can return fewer entries than it asked for before the end when an entry vanishes while Go looks up its type.

The project list caps are the ones in [js_packages](../js_packages/README.md#size-caps). A parse at the size cap allocates at most 64 MiB and runs in linear time, which the tests check for each kind of line. A checksum line keeps its gem's full name once however many algorithms it lists, so a long name with many checksums does not multiply what the parse keeps. The full names kept for specs past the spec cap are at most 10,000, as many as the listed specs, so checking their checksums at most doubles what the parse keeps for spec names. Platform variants of a gem that share a content address share its checksums, since the address's full name has no platform, and each variant looks up the sha256 by its algorithm, so a line of many algorithms for a shared address is not read again for each variant. A gem's build marker is looked for in at most 64 directories, so the storage checks and opens one gem directory makes are at most 64 of each for each gem with extensions. The storage result of each directory checked, and whether its row was reported, is kept for the rest of the home or project, so a directory reached twice is checked once and its row is reported once, except a gem's own directory below an API version directory, of which there is one for each gem in each. What the scan keeps for that is one value for each full name in the gem directory being read, so it grows with the gem directory's layout and its gem specifications, not with gems times API version directories. A remote's host is checked against the host length cap before it is split into labels, so a long remote does not allocate in proportion to its length. An installed row keeps copies of its name and version, not the stub line they come from, so what the rows keep is proportional to what they report. The extensions and `stub-target` lines are read in place rather than split into a field for each separator, so reading a gem specification at the size cap allocates at most twice its size, however many NUL or comma separators those lines have.

## Query budget

One time budget covers every account and the system gem directories in a scan, set by `MACADMINS_EXTENSION_WALK_TIMEOUT` and 60 seconds by default. An account the budget does not reach gets a row saying so rather than no rows. The budget is cooperative and does not interrupt a read already under way.

A query that scans the table more than once, as an `IN` list on `user` or `project_path` or a join can (see [Narrowing by user](#narrowing-by-user), [Narrowing by project](#narrowing-by-project) and [Joining with other tables](#joining-with-other-tables)), has the budget and the row and byte caps for each scan.

## Accounts that share a home

As in [go_modules](../go_modules/README.md#accounts-that-share-a-home): a home is scanned once for each identity that has it, and that scan's rows are reported under every account with the same identity and home.

## Narrowing by user

`WHERE user = 'alice'` reaches the table as an equality constraint and only that account is read, without the system gem directories. A query that mixes `=` with another operator on `user` reads every account and lets SQLite filter. A requested account that the roster does not contain gets an `account_not_in_roster` row.

`user IN ('alice', 'bob')` runs one scan per name, and each scan reads only that account.

Only `user` and `project_path` narrow the scan. A constraint on any other column, such as `package_name IN (...)`, does not narrow the scan or add one, and SQLite filters the rows. A scan covers every account and system gem directory only when no `user` or `project_path` constraint narrows it.

## Narrowing by project

`WHERE project_path = '/Users/alice/code/web'` reaches the table as an equality constraint, and only the named directory is read, as a project or, when it is a gem directory in a home, as that gem directory. To find a named gem directory, the directories in "Gem directories in a home" are listed as for any query, and only the named one is read. No client's list and no system gem directory is read, so a project opened only from a terminal is listed when it is named. The literal has to be what the column reports: absolute, clean, with no trailing separator, using the roster's spelling of the home in its exact case. A named path no row matches gets a `project_path_without_rows` or `project_path_outside_scanned_homes` row, and one not in the reported form a `project_path_not_published_form` row, as in [js_packages](../js_packages/README.md#narrowing-by-project).

`project_path IN (...)` runs one scan per path it names, and each scan reads only that path.

## Joining with `users`

Put this table first and join with `LEFT JOIN`, so the table is scanned once and the rows with no `uid` are kept:

```sql
SELECT u.username, u.description, t.*
FROM ruby_packages t LEFT JOIN users u USING (uid);
```

On Windows, join on the whole SID:

```sql
WITH u AS MATERIALIZED (SELECT uuid, username, description FROM users WHERE uuid != '')
SELECT u.username, u.description, t.*
FROM ruby_packages t LEFT JOIN u ON u.uuid = t.user_id;
```

`MATERIALIZED` lists the accounts once. Without it, a system where osquery cannot look an account up by `uuid`, such as macOS, lists every account again for each row of this table. The rows about no account, such as those of a system gem directory, have an empty `user_id`, and `WHERE uuid != ''` leaves out the accounts osquery reports with an empty `uuid`, each of which would repeat those rows: every account on Linux, and on macOS one that Open Directory lists and `getpwnam` does not find (`users.cpp` and `user_groups.mm` in osquery 5.24.0). Use the first query on macOS and Linux, because `user_id` is the uid there, and `uuid` is the account's UUID on macOS and empty on Linux.

## Joining with other tables

SQLite scans the table on the inner side of a join once per row of the outer side. `LEFT JOIN` and `CROSS JOIN` let the query fix the order, because the table on their left is the outer side. A plain `JOIN` leaves the order to SQLite, and one with another table of this extension on a column other than `user` or `project_path` can rescan that table once per row of this one. To look for a list of gems, use `package_name IN (SELECT ...)`, which is one scan whatever the length of the list.

## Example queries

Every project whose lockfile pins a version of a gem an advisory names, with each platform variant and the file's completeness. `source = 'lockfile'` leaves out installed rows, whose `project_path` is a gem directory for one in a home (see "Installed gems"):

```sql
SELECT user, project_path, source_file, package_name, version, platform, relationship, scan_complete
FROM ruby_packages
WHERE source = 'lockfile' AND package_name = 'nokogiri' AND version = '1.16.0';
```

The range of versions of one gem that lockfiles pin, counting a project once however many platform variants it pins:

```sql
SELECT version, COUNT(DISTINCT project_path) AS projects
FROM ruby_packages
WHERE source = 'lockfile' AND package_name = 'rails'
GROUP BY version ORDER BY projects DESC;
```

Gems fetched from a host other than rubygems.org, which is where a private gem server or a git dependency shows up:

```sql
SELECT DISTINCT resolved_kind, resolved_host, package_name, version FROM ruby_packages
WHERE resolved_host != '' AND resolved_host != 'rubygems.org';
```

Gems from a lockfile with a `CHECKSUMS` section that records no checksum for them, leaving out gems from git and paths, which Bundler never records one for:

```sql
SELECT user, project_path, source_file, package_name, version, platform FROM ruby_packages
WHERE checksum_recorded = 0 AND resolved_kind = 'remote';
```

Lockfiles with gems whose checksum status is unknown, with the Bundler version each records. `checksum_recorded` is NULL for every gem of a file with no `CHECKSUMS` section, and also for a gem whose checksum is withheld in a file that has one: a content-addressed gem outside the plain case in "How a lockfile is read", or a gem with no checksum kept when the checksum cap in "Size caps" was reached. These columns do not tell those cases apart, and a `values_dropped` or `entries_truncated` row about the file tells that the file has a withheld checksum. Bundler before 2.5 never writes a `CHECKSUMS` section, and Bundler 4.1.2 writes one in a new lockfile unless `lockfile_checksums` is turned off, but does not add one to a lockfile that has none (`Bundler::Definition#initialize` and `Settings::DEFAULT_CONFIG` at v4.1.2), so the absence alone does not date the file:

```sql
SELECT DISTINCT user, project_path, source_file, bundler_version FROM ruby_packages
WHERE source = 'lockfile' AND checksum_recorded IS NULL;
```

Every installed copy of a gem an advisory names, with where it is and whether its native extension was built:

```sql
SELECT user, gem_dir, package_name, version, platform, extension_built, scan_complete
FROM ruby_packages
WHERE source = 'installed' AND package_name = 'nokogiri';
```

Installed gems that declare native extensions, with `extension_built` saying whether a build finished for each. `has_extensions = 1` does not show that a build ran, since an install can skip it:

```sql
SELECT user, gem_dir, package_name, version, platform, extension_built FROM ruby_packages
WHERE source = 'installed' AND source_file = 'specifications' AND has_extensions = 1;
```

Gems a lockfile pins as the source gem, `ruby`, with whether an installed copy of the source gem on this host declares native extensions, which RubyGems compiles at install unless the install skips the build. `has_extensions` is NULL where no installed `ruby` copy was found. Only `user` and `project_path` narrow the scan, and SQLite builds no automatic index on a virtual table, so a plain self-join would read every gem directory again for each lockfile row. The installed side is read once, in a `MATERIALIZED` common table expression:

```sql
WITH installed AS MATERIALIZED (
  SELECT package_name, version, MAX(has_extensions) AS has_extensions
  FROM ruby_packages
  WHERE source = 'installed' AND source_file = 'specifications' AND platform = 'ruby'
  GROUP BY package_name, version
)
SELECT DISTINCT l.user, l.project_path, l.package_name, l.version, l.resolved_kind, i.has_extensions
FROM ruby_packages l
LEFT JOIN installed i ON i.package_name = l.package_name AND i.version = l.version
WHERE l.source = 'lockfile' AND l.platform = 'ruby';
```

Gem directories with gems this table could not list because their specifications have no stub line:

```sql
SELECT user, gem_dir, warning FROM ruby_packages
WHERE warning LIKE 'specifications%no stub line%';
```
