# `php_packages`

One row per PHP package Composer records on this host: each package a recorded project's `composer.lock` pins, each package the project's install record lists, each package the global install in each Composer home lists, and each `composer.phar` present at a project root, whether or not source control tracks it. The table never runs Composer or PHP, never contacts a repository and never verifies installed content. Every rule below was read from composer/composer at the tag 2.11.4, and the version grammar from composer/semver 3.6.0, which that tag locks.

## What a row establishes

A `lockfile` row says a `composer.lock` pins the package, which the next `composer install` in that project installs. An `installed` row says Composer's record of its last install or update lists the package, which another tool changing `vendor` afterwards can leave stale. A `phar` row says a `composer.phar` is present at the project root, tracked by source control or not, as the table never reads source control, which `php composer.phar install` runs in place of an installed Composer. A row is a candidate for an advisory, to confirm with `composer show` in that project.

A package of type `composer-plugin` or `composer-installer` is PHP code Composer loads and runs on every Composer command once it is installed and allowed (`PluginManager::registerPackage` in `src/Composer/Plugin/PluginManager.php`). A plugin in a Composer home's global install runs in every project the user runs Composer in, because Composer loads the global install's plugins beside the project's (`PluginManager::loadInstalledPlugins`). Only the root package's own `scripts` run, never a dependency's (`EventDispatcher::getScriptListeners`), so a plugin is the way a dependency runs code at install. `composer_plugin` and `plugin_allowed` report both facts.

## Sources

| `source` | File | Where |
| --- | --- | --- |
| `lockfile` | `composer.lock` | The project root. Composer reads it only beside a `composer.json` (`Factory::getLockFile`), and ignores it when the merged `lock` setting is false (`Factory::createComposer`). |
| `installed` | `vendor/composer/installed.json` | Below the project's `vendor-dir`, which Composer writes after every install or update (`FilesystemRepository::write`). `source_file` is `vendor/composer/installed.json` for the default `vendor-dir` and `composer/installed.json` for one the settings name, whose own path is not reported. |
| `installed` | `vendor/composer/installed.json` | Below each Composer home's `vendor-dir`, the tools `composer global require` installs. `project_path` is the Composer home. |
| `phar` | `composer.phar` | The project root. Hashed with SHA-256 and never parsed. getcomposer.org publishes `download/<version>/composer.phar.sha256sum` for each release (`update.sh` in composer/getcomposer.org at `e3a2d96`), so the hash names the release. |

`composer.json` and the Composer home's `config.json` are read for `config.vendor-dir`, `config.allow-plugins`, `config.lock` and `config.preferred-install` only, and have no rows of their own. `vendor/composer/installed.php` has the same packages as `installed.json` and is PHP code Composer and the project's autoloader include, so it is never read.

### Composer homes

The Composer home is `$COMPOSER_HOME`, or `%APPDATA%/Composer` on Windows, or elsewhere `$XDG_CONFIG_HOME/composer` (`.config/composer` without it) when Composer uses the XDG layout and that directory exists, and `.composer` otherwise. Composer uses the XDG layout when any `XDG_` environment variable is set or `/etc/xdg` is a directory (`Factory::getHomeDir` and `Factory::useXdg`). The table cannot see an account's environment, so it reads `.composer` and `.config/composer` on macOS and Linux and `AppData/Roaming/Composer` on Windows, where the roaming folder must be the conventional one inside the profile. `/etc/xdg` is looked at once per account, so the choice comes from one observation. When `/etc/xdg` is a directory, `.config/composer` is the home when it exists, and `.composer` otherwise. When `/etc/xdg` is not a directory, `.composer` is the home when `.config/composer` does not exist, and which home Composer uses is undecided when it does. A decided home is the only one listed, so a leftover `.composer` beside a used `.config/composer` is not, and it is not read, so a stop that would come while reading it does not discard the used home. When it is undecided, both are listed, with `php_composer_home_undecided`, and a global plugin row in either reads `plugin_allowed` NULL, counted in `values_dropped`, because Composer may not load that home's plugins at all, unless the home has no `composer.json`, where it reads `0` either way. `php_settings_unusable` names a home's settings file beside such a row only when that file also left the value unknown, so not for a plugin a pattern in the home's `composer.json` decides. Each of `vendor-dir`, `allow-plugins` and `lock` is compared on its own, an unset value read as Composer's default, so a setting both homes give is used for the projects and only one that differs between them is not reported. A project value the homes left unknown is reported beside `php_composer_home_undecided` when that setting differs between them, and beside each home's own finding about its `config.json` when that home left that setting unknown, so a finding about one setting is not reported beside a value another setting left unknown. When the time budget or a cancellation stops the scan while it reads the Composer homes, no home is listed and the projects read the home's settings as unknown, and the stop is reported as in `js_packages`.

The global install is created with the Composer home as its project (`Factory::createGlobalComposer`), so its settings are the home's `config.json` merged with the home's `composer.json`. Without a `composer.json` in the home, `createComposer` fails and Composer loads no global plugin, so a global plugin row reads `plugin_allowed = 0`. A listed Composer home that is also a recorded project, or that a `project_path` constraint names, has its install record listed once, as the global install, and its `composer.lock` and `composer.phar` as a project's, both decided from the one `composer.json` the project's scan read, so a file saved between two reads cannot give them two `plugin_allowed` values. A `composer.json` in it that could not be read is reported once, by the project's scan, and a `composer.json` or `config.json` finding the lock file's rows reported is not reported again beside the install record, when both list the same `project_path`. A project names the Composer home in another letter case on Windows, and elsewhere when both spellings open the same directory, as on the default case-insensitive macOS volume, which is looked at only for a Composer home that was read, so the spelling of one refused as `php_composer_home_unread` is never opened. A `project_path` constraint that names the home in another letter case lists the install record under that path, with the global install's settings, as the home's own spelling is not asked for, and with `php_composer_home_undecided` when which home Composer uses is undecided. Its rows name only that home's own settings files, not the other home's.

### How the settings merge

Composer loads the home's `config.json` and then merges the project's `composer.json` over it (`Factory::createConfig`, `Factory::createComposer` and `Config::merge` in `src/Composer/Config.php`), starting from `vendor-dir = vendor`, `allow-plugins = {}`, `lock = true` and `preferred-install = dist`.

- `vendor-dir`: a later value replaces an earlier one. It is followed only when it is a relative path of plain components (letters, digits, `.`, `_` and `-`, separated by `/`), resolved from the project root or the Composer home. An absolute path, a `.` or `..` component, a leading `~`, a `$NAME` or `%NAME%` prefix or a `{$name}` reference, which `Config::get` expands, is withheld: the install record is not read, `php_vendor_dir_unread` says so and the value counts in `values_dropped` on the file that set it.
- `lock`: a later value replaces an earlier one. Only `true` and `false` are read. When the merged value is `false`, Composer ignores `composer.lock`, so its packages are listed with `scan_complete = 0` and `php_lockfile_disabled`. Another value, which `Config::get` casts with PHP's truthiness, is not read: the file is reported with `php_settings_unusable` and the lock file's packages read `scan_complete = 0`, as they do when a settings file the lock depends on could not be read.
- `preferred-install`: a later string replaces an earlier one. When either is an object, `Config::merge` merges them as arrays, the later `*` pattern replacing the earlier one. Only the string `dist` and an object whose values are all `dist` with a `*` pattern, such as Symfony's `{"*": "dist"}`, are read as `dist`, which `DownloadManager::resolvePackageInstallPreference` reads the same way for every package. Any other value, such as `source`, `auto` or a pattern of `source`, is not modeled, and one in an object or a file that could not be read stays unknown whatever a later file sets. When the merged value is not `dist`, the location of a lock file entry with both a dist and a source is withheld, as `resolved_kind` describes.
- `allow-plugins`: when both values are objects, the result is `array_merge(project, home, project)`, the project's patterns first in its order with its values, then the home's patterns the project does not name. A `true` or `false` replaces the earlier value, and an object replaces an earlier boolean.

`plugin_allowed` follows `PluginManager::isPluginAllowed`: `true` or `false` decides for every plugin, and in an object the first pattern that matches decides, `*` matching any characters and case ignored (`BasePackage::packageNameToRegexp`), and only the boolean `true` allows. With patterns and no match, Composer skips the plugin or asks an interactive user, so the row reads `0`. An empty object, which is also what Composer has when neither file sets `allow-plugins`, reads NULL, because Composer then asks or stops depending on the run and the lock file's `plugin-api-version` (`PluginManager::parseAllowedPlugins`). The exception is `composer/package-versions-deprecated`, which `isPluginAllowed` refuses without asking when no pattern matches it, so it reads `0` then. A project with no `composer.json` reads `0` for every plugin, whatever the home's `config.json` sets, as `createComposer` fails without one before it loads the install record or any plugin (`Factory::createComposer`), the same rule as a Composer home without one. A `composer.json` the scan could not read leaves `plugin_allowed` unknown instead.

A file that cannot be read or parsed, or that sets `vendor-dir`, `allow-plugins` or `lock` outside the forms above, such as a non-boolean pattern value, a list with elements or a key PHP stores as an integer, never changes a value silently. A `plugin_allowed` it could decide reads NULL and counts in `values_dropped` on the row's own file, whose rows then read `scan_complete = 0`, and `php_settings_unusable` names the settings file. In a `composer.json`, a `config` of `null` or `[]` and an `allow-plugins` of `[]` are such forms, as `Factory::createComposer` refuses a `composer.json` outside the schema `JsonFile::validateSchema` checks with objects kept apart from lists, and in a `config.json`, which Composer only warns about, they leave the values unset. A `vendor-dir` it could set leaves the install record unread, with `php_vendor_dir_unread`, unless the project's `composer.json` sets a usable one. A home `config.json` that could not be read or is not a JSON object, and a Composer home that could not be read or determined, may be one Composer stops at: `Factory::createConfig` reads `config.json` with `JsonFile::read`, which throws on a file it cannot read or decode, before any `composer.json` is merged. So no later file decides `allow-plugins` or `lock` over it: a plugin's `plugin_allowed` reads NULL, counted in `values_dropped`, and the lock file's rows read `scan_complete = 0`, beside the finding about it. A `vendor-dir` a later file sets is still followed, as the install record there is on disk whatever Composer does. A missing `config.json` is Composer's default and changes nothing.

### How each file is read

Each file is read as plain JSON as `JsonFile::parseJson` decodes it with PHP's `json_decode`: keys are matched exactly, the last of a repeated key is kept, at its first key's position for `allow-plugins` order, invalid UTF-8, an unpaired UTF-16 surrogate escape and 512 or more nested arrays and objects are refused, as `json_decode` decodes 511 and refuses 512, and a lock file whose only merge conflict is in its `content-hash` lines is read as `parseJson` reads it. Go's `encoding/json` struct decoding matches keys case-insensitively, so it is not used.

- `composer.lock` (`Locker::getLockedRepository`): the top level is an object with `packages` set, and each entry of `packages` and `packages-dev` is one `ArrayLoader::load` reads. A file without `packages` is one Composer does not take as a lock file (`Locker::isLocked`), and a first entry without a name, as very old Composer 1 files wrote, is one it refuses, so both are `php_lockfile_malformed`. `packages` as a non-empty object, `packages-dev` as anything but a list and a falsy scalar `packages` are forms Composer reads with PHP array semantics this table does not model, so they are `php_lockfile_unsupported`.
- `installed.json` (`FilesystemRepository::initialize`): Composer 2's `{"packages": [...], "dev": ..., "dev-package-names": [...]}`, Composer 1's bare list, and an object without `packages`, read as the packages themselves. `dev-package-names`, when set, must be an array.
- A package entry (`ArrayLoader::createObject` and `configureObject`): an object with a `name` and a scalar `version`, a `source` with `type`, `url` and `reference`, and a `dist` with `type` and `url`, each checked with PHP's `isset`, so `null` is absent. `ArrayLoader` and `Package` declare `strict_types`, so a `name`, a non-null `type`, a `source` or `dist` `type` or `url`, a non-null `shasum` or an `installation-source` that is not a string is a `TypeError`, and a `reference` that is an object or a list is a warning Composer's `ErrorHandler` throws. The members `configureObject` passes to a typed setter or a string function are checked for their type the same way: `target-dir` a string, `bin` a string or an array of strings, `autoload`, `autoload-dev`, `include-path`, `php-ext` and a source's or dist's `mirrors` arrays, `notification-url` a string when not empty, an object `archive`'s `name` a string and `exclude` an array when not empty, and an array `suggest` of strings, where an array is a JSON object or list. An entry outside these forms makes Composer refuse the file, `php_lockfile_malformed` or `php_installed_malformed`, and nothing in it is listed.

## Columns

| Column | Meaning |
| --- | --- |
| `package_name` | The name as written. |
| `version` | The version as written, such as `v6.4.3` or `dev-main`. |
| `package_type` | The type as written, such as `library`, `composer-plugin` or `wordpress-plugin`, empty when the entry has none, which Composer reads as `library`. |
| `relationship` | Empty in this version: only `composer.json` records what the root package requires, and its `require` and `require-dev` are not read. |
| `dependency_type` | `prod` or `dev`, from `packages` or `packages-dev` in a lock file and `dev-package-names` in an install record, where a name must match the lowercase package name exactly, as `FilesystemRepository` compares them, empty when the file does not record it, as in Composer 1's install record. Past 20,000 names in `dev-package-names` the rest are not read, and a package the names read do not match has an empty `dependency_type`, counted in `values_dropped`. |
| `source` | `lockfile`, `installed` or `phar`. |
| `source_file` | `composer.lock`, `vendor/composer/installed.json`, `composer/installed.json` or `composer.phar`. |
| `plugin_api_version` | The Plugin API version of the Composer that wrote a lock file, from `plugin-api-version`. |
| `resolved_kind` | `remote`, `git` or `local`: the `dist` Composer downloads by default, as `preferred-install` defaults to `dist` (`Config::$defaultConfig`), else the `source`. When the merged `preferred-install` is not `dist`, an entry with both a dist and a source and no `installation-source` has an empty `resolved_kind` and `resolved_host`, counted in `values_dropped`, as Composer may take the source first (`DownloadManager::getAvailableSources`). An install record's entry uses its `installation-source`, which Composer writes as the one it installed: `source` or `dist`, and any other value, or one naming a location the entry does not have, such as `dist` beside a dist with an empty `type`, is not modeled and counts in `values_dropped`. A `path` dist, a dist URL with a `file` scheme, or a dist URL with no scheme that `Filesystem::isLocalPath` takes as local (its stricter Windows pattern: a path starting with one `/`, `../`, a name and a `/` or `\`, such as `artifacts/pkg.zip` or `./pkg.zip`, or a Windows drive letter and a slash, such as an artifact repository's `C:/artifacts/pkg.zip`, with ASCII letters as its byte-wise match reads them), is `local`, and a git source URL of that form with no `:` is `git` with no host. Any other location with no scheme that contains a `:`, such as `artifacts/x:y.zip`, a drive path with a backslash, `C:\artifacts\pkg.zip`, or a git source `C:/repos/pkg.git`, which git outside Windows reads as an scp-style address, is not modeled, so `resolved_kind` is empty and counts in `values_dropped`. A `file` URL followed by `//`, such as `file:////srv/share/pkg.zip`, which is a network share on Windows and which `isLocalPath`'s Windows pattern refuses, is not modeled, so `resolved_kind` is empty and counts in `values_dropped`. A location with no scheme and no separator, such as `pkg.zip` or `repo.git`, which `isLocalPath` does not take as local, is not modeled, so `resolved_kind` is empty and counts in `values_dropped`. A dist `type` other than the eight dist downloaders `Factory::createDownloadManager` registers, `path`, `zip`, `rar`, `tar`, `gzip`, `xz`, `phar` and `file`, written in lowercase, is not modeled, so `resolved_kind` is empty and counts in `values_dropped`: `DownloadManager::getDownloader` lowercases a type, so that `PATH` is a `path` dist, `getAvailableSources` skips a falsy type such as `0` for the source, a source type such as `git` is refused for a dist install, and a plugin can register another type. A dist with an empty `type` is no dist, as `Package::setDistType` stores it as null, and an empty dist or source URL is not modeled, so `resolved_kind` is empty and counts in `values_dropped`. |
| `resolved_host` | The host of that URL, or of a git source's scp-style address such as `git@git.corp.example.com:a/b.git` or `git@git.corp.example.com:/srv/b.git`, never the URL itself: lowercase DNS labels, or a dotted-decimal IPv4 address as written. A host whose last label is a number in another form, such as `0x7f000001` or `10.1`, which a URL parser reads as an IPv4 address, is not reported and counts in `values_dropped`. |
| `composer_plugin` | `1` when `package_type` is `composer-plugin` or `composer-installer` in any case, as `ArrayLoader` lowercases the type, `0` for another type, NULL when the type is not reported and on `phar` rows. |
| `plugin_allowed` | On a plugin row, `1`, `0` or NULL as above. NULL on every other row. |
| `reference` | The commit ID the entry pins: the `source` reference, or the `dist` reference when there is no source. Packagist writes the same commit in both. |
| `checksum_recorded`, `checksum` | `1` and the SHA-1 when the dist records a `shasum`. Packagist leaves it empty for the archives GitHub serves, so most rows read `0` and `reference` is the pin. |
| `phar_sha256` | The SHA-256 of a `composer.phar` present at the project root. |
| `project_path`, `user`, `uid`, `user_id`, `scan_complete`, `warning` | As `js_packages` reports them. |

### What `scan_complete` means

A package row reads `1` when its own file was read in full with nothing left out, the settings it depends on were read, and its project's scan was not stopped. A lock file without a `composer.json` beside it, or one the `lock` setting disables or leaves unknown, reads `0`. Diagnostic rows read `0`.

### How a value is checked

Every value is checked against a grammar and `redact.ContainsDistinctiveToken` and is never rewritten. A value that fails is dropped and counted. A name is a vendor and project of letters, digits, `_`, `.` and `-`. A version is printable ASCII in one of the forms `VersionParser::normalize` accepts, in any ASCII letter case as it matches them: a classical version with an optional `v`, up to four numbers, an optional stability modifier such as `-beta.1`, `-stable` or `-dev` and optional build metadata of letters, digits, `.`, `_` and `-` after a `+`, a date version such as `2024-01-15` with the same suffixes, a numbered branch such as `2.x-dev`, `dev-` and a branch name, or `master`, `trunk` or `default`. These are a subset of what `normalize` accepts: another form it accepts, such as a `dev-` branch name with a `+`, a trailing `@dev` flag, an `as` alias, surrounding spaces or a stability modifier with more than four numbers, is not reported. An entry whose name or version fails is dropped and counted in `entries_dropped`. A `source` of type `hg`, `svn`, `fossil` or `perforce` is not modeled, so its row has an empty `resolved_kind` and `resolved_host` and counts in `values_dropped`. A URL with a user name, password or query is reported as its host only, and a known credential format in it, or anywhere in a `local` location such as a `path` dist's URL, counts in `values_dropped`. A lock file can contain HTTP headers in `transport-options`, which the table never reads.

### Warning codes

| Code | Meaning |
| --- | --- |
| `php_lockfile_malformed` | A `composer.lock` Composer 2.11.4 refuses or does not take as a lock file. Nothing in it is listed. |
| `php_lockfile_unsupported` | A `composer.lock` in a form Composer reads and this table does not model. Nothing in it is listed. |
| `php_installed_malformed` | An install record Composer 2.11.4 refuses. Nothing in it is listed. |
| `php_lockfile_not_selected` | A `composer.lock` with no `composer.json` beside it. Its packages are listed with `scan_complete = 0`. |
| `php_lockfile_disabled` | The merged `lock` setting is `false`, so Composer ignores this `composer.lock`. Its packages are listed with `scan_complete = 0`. |
| `php_settings_unusable` | A `composer.json` or `config.json` that could not be parsed, or sets `vendor-dir`, `allow-plugins` or `lock` in a form this table does not model, reported only when that left a value unknown. |
| `php_vendor_dir_unread` | The `vendor-dir` is withheld or depends on an unusable file, so the install record is not read. |
| `php_composer_home_undecided` | Which Composer home Composer uses depends on its environment. The global plugins of each home that has a `composer.json` read `plugin_allowed` NULL. |
| `php_composer_home_unread` | A Composer home that is a symbolic link, could not be opened, or is stored elsewhere. Its global packages are not listed and its settings are unknown. |
| `php_composer_home_undetermined` | On Windows, the roaming folder could not be determined or is not the conventional `AppData\Roaming` in the profile, including one redirected to another folder inside the profile. |
| `entries_dropped`, `values_dropped`, `entries_truncated` | As in the other lockfile tables. |

The project discovery, account, read failure and output cap warnings are the ones `js_packages` reports.

## What is not covered

- `COMPOSER_HOME`, `COMPOSER_VENDOR_DIR`, `XDG_CONFIG_HOME` and `APPDATA` set in an account's environment, which the table cannot see.
- The Composer home's `auth.json`, which Composer merges into its settings too and can set `vendor-dir`, `allow-plugins` and `lock`. It contains credentials, so it is never read.
- Schema violations in `composer.json` outside `vendor-dir`, `allow-plugins` and `lock`, which make Composer refuse the project. A row can read `plugin_allowed = 1` for a project Composer would refuse to run in.
- A `--prefer-source`, `--prefer-dist` or `--prefer-install` option on the command line, which overrides `preferred-install` for one run.
- `install-path`, where `composer/installers` put a WordPress plugin or theme outside `vendor`, and `bin`, the commands a global tool installs.
- Package entry values Composer parses further, such as a `require` constraint `VersionParser::parseConstraints` refuses (`ArrayLoader::createLink`) or an `extra.branch-alias` target that is not a string (`ArrayLoader::getBranchAlias`). Either makes Composer refuse the file, and the file's rows are still listed.
- A project's own `composer.json` packages in a subdirectory: only the recorded project root is read.

## Containment and reads

Every file is read through `pkg/fsscan` as a project's source file is: each component opened with symbolic links refused, hard links refused, and a file owned by another account refused. On macOS and Linux, a link in the last component is followed one hop when its target stays in the home. On Windows no link is followed, and a file that is a symbolic link or reparse point is refused. A Composer home is probed as a project directory is, so one stored with a cloud storage provider or on a network or userspace filesystem unlike the home is not read.

## Size caps

| Cap | Value |
| --- | --- |
| `composer.lock`, `installed.json`, `composer.phar` | 16 MiB |
| `composer.json` | 16 MiB, in a project and in a Composer home |
| `config.json` | 1 MiB |
| Package entries per file | 20,000 |
| `allow-plugins` patterns per file | 64, each up to 256 bytes |
| Package rows per query | 100,000 and 64 MiB |

## Example queries

```sql
SELECT package_name, version, source, resolved_host, composer_plugin, plugin_allowed, reference, project_path, scan_complete
FROM php_packages WHERE composer_plugin = 1;
```

```sql
SELECT project_path, phar_sha256 FROM php_packages WHERE source = 'phar';
```

## Example output

From `TestExampleOutput`, with the project path replaced by a placeholder:

```json
[
  {"composer_plugin":"1","package_name":"composer/installers","plugin_allowed":"1","project_path":"/Users/alex/src/site","reference":"12fb2dfe5e16183de69e784a7b84046c43d97e8e","resolved_host":"api.github.com","scan_complete":"1","source":"lockfile","version":"v2.3.0"},
  {"composer_plugin":"1","package_name":"composer/installers","plugin_allowed":"1","project_path":"/Users/alex/src/site","reference":"12fb2dfe5e16183de69e784a7b84046c43d97e8e","resolved_host":"api.github.com","scan_complete":"1","source":"installed","version":"v2.3.0"}
]
```
