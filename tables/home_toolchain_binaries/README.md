# `home_toolchain_binaries`

One row per command in the directories toolchain installers and version managers create in each home, such as `~/.local/bin`, `~/go/bin`, `~/.cargo/bin`, the pyenv, rbenv, asdf and mise shims and each nvm Node.js version, and in the Homebrew prefix's `bin` directory for the account that owns each entry, with its format, size, modification time and SHA-256, and on macOS the CDHash, signature kind, signing identifier and Team ID its embedded code signature states. It finds the candidate binaries for a command name in a user's configuration, such as the `command_basename` of an `mcp_servers` row, in the scanned directories, though not which one a client runs when several match, whether two computers have the same build of it, and which home-installed tools are unsigned, ad hoc signed or signed with a CMS signature. Security uses it to find a known-bad build by hash or CDHash and to write Santa rules, and IT and platform teams use it to see which self-updating tools are installed where.

Core osquery's `file` and `hash` tables can hash any path a query names, and `signature` checks a path's code signature on macOS. This table finds the paths: it lists the fixed directories in every account's home, follows a link one hop inside the home, and reports the signature without running anything.

## What a row establishes

A row records that a directory in a home, or the Homebrew prefix's `bin` directory, contains a file or a symbolic link with that name, and what the file's bytes are. It does not record that the command is on anyone's `$PATH`, that it has run, or which of two same-named commands a shell would pick. Nothing is executed: the format comes from the file's first bytes, a Go binary's version from the build information it embeds, and the signature is parsed from the file rather than by running `codesign`. No binary is run with `--version`, so a binary that is not Go has an empty `version`, and `version_source` says which binaries were read.

The signature columns are what the code signature states, not a verification. A file can state any identifier and any Team ID, and `signing_status = 'cms'` means the signature has a CMS signature blob, not that its certificate chain is valid or that the code matches its hashes. `codesign --verify` alone checks that the signature is valid, not who signed it, since without `-R` it checks only the requirement the signature states for itself. Confirm a row's publisher with a requirement that names it: `codesign --verify --strict -R='anchor apple generic and certificate leaf[subject.OU] = "TEAMID"' <path>`. The CDHash is a digest of the code directory itself, so it identifies one build exactly, which is what a Santa CDHASH rule names, and it is the only stable identity an ad hoc or linker-signed binary has.

## Sources

Each directory below is listed with one bounded directory read, relative to the account's home, and nothing below it is entered. The list is fixed per platform rather than taken from `$PATH`, because `$PATH` is the environment of whichever process queries the table, so two computers with identical disks would report differently.

| Directory | Written by | Platforms |
| --- | --- | --- |
| `.local/bin` | uv tool, pipx, pip install --user on Linux, the Claude Code installer | all |
| `bin` | the user | macOS, Linux |
| `go/bin` | go install with `GOPATH` and `GOBIN` unset | all |
| `.cargo/bin` | rustup and cargo install | all |
| `.bun/bin` | Bun and bun install --global | all |
| `.deno/bin` | deno install --global | all |
| `.dotnet/tools` | dotnet tool install --global | all |
| `.volta/bin` | Volta's shims | macOS, Linux |
| `.yarn/bin` | yarn global add, Yarn 1 | macOS, Linux |
| `.pyenv/shims`, `.rbenv/shims`, `.nodenv/shims`, `.asdf/shims`, `.local/share/mise/shims` | pyenv, rbenv, nodenv, asdf and mise | macOS, Linux |
| `Library/pnpm` | pnpm add --global with `PNPM_HOME` unset | macOS |
| `.local/share/pnpm` | pnpm add --global with `PNPM_HOME` unset | Linux |
| `.goenv/shims`, `.jenv/shims` | goenv and jEnv | macOS, Linux |
| `.pyenv/bin`, `.rbenv/bin`, `.nodenv/bin`, `.goenv/bin`, `.jenv/bin`, `.asdf/bin` | the version manager itself, installed by cloning its repository, which asdf is before 0.16 | macOS, Linux |
| `.proto/shims`, `.proto/bin` | proto | all |
| `.krew/bin` | krew, for kubectl's plugins | all |
| `.pixi/bin` | pixi and pixi global install | all |
| `.ghcup/bin` | GHCup | macOS, Linux |
| `.tfenv/bin` | tfenv | macOS, Linux |
| `.swiftly/bin` | swiftly | macOS |
| `.local/share/swiftly/bin` | swiftly | Linux |
| `.pub-cache/bin` | dart pub global activate | macOS, Linux |
| `AppData/Local/Pub/Cache/bin` | dart pub global activate | Windows |
| `.composer/vendor/bin` | composer global require | macOS, Linux |
| `.config/composer/vendor/bin` | composer global require, where Composer uses the XDG folders or this one exists | macOS, Linux |
| `AppData/Roaming/Composer/vendor/bin` | composer global require | Windows |
| `.nvm/versions/node/<version>/bin` | nvm, one directory per installed Node.js version | macOS, Linux |
| `.pyenv/pyenv-win/bin` | pyenv-win itself | Windows |
| `scoop/shims` | Scoop | Windows |
| `.pyenv/pyenv-win/shims` | pyenv-win | Windows |
| `AppData/Local/Microsoft/WinGet/Links` | winget, for portable packages | Windows |

The nvm versions are the one generated name: `.nvm/versions/node` is listed once, the 32 most recently modified directories whose names are a version such as `v22.11.0`, or a prerelease nvm installs such as `v24.0.0-rc.2`, `v27.0.0-alpha.1.0.0` or a nightly, are kept, and each one's `bin` directory is listed. A tool installed somewhere a setting chose, such as a `GOBIN`, a `CARGO_HOME`, an npm prefix or a `PNPM_HOME`, is not listed, and neither is a system directory such as `/usr/bin`, except for the Homebrew prefix's entries below.

### The Homebrew prefix

The `bin` directory of Homebrew's default prefix is listed once per scan, outside every home: `/opt/homebrew/bin` on Apple silicon, `/usr/local/bin` on an Intel Mac, and `/home/linuxbrew/.linuxbrew/bin` on Linux. Homebrew's installer gives the prefix to the account that installs it, but the prefix's `bin` directory itself can have entries other installers wrote, so each entry is attributed on its own, by its owner as `lstat` reports it, to the rostered account with that uid, with that account's `user`, `uid` and `user_id`. The prefix is outside every home, so an account whose home was not inspected, because it is missing, a link or not declared, or because the account cannot log in, still gets the rows of the entries it owns, beside the `account_not_inspected` or `accounts_home_unusable` row about its home when there is one. Accounts that share the uid each get the row. An account the roster lists twice, with the same name, uid and `user_id` and two homes, is one account for the prefix, so it gets each prefix row once. The rows are built account by account, from one inspection of each entry, and once one more binary row than the row cap is built, each later account gets only its first binary row, beside its diagnostics, which is all `pkg/projectscan`'s output caps need to keep the same rows and report the same cap findings. `pkg/projectscan` still groups the rows it is given by account, copying them, before it applies the caps, so the copies are bounded by the row cap plus one row per account and the diagnostics, not by the entries times the accounts that share a uid. Every eligible entry is still inspected, within the time and byte budgets, since the rows the homes already returned decide how many prefix rows fit and that count is not passed to the prefix. An entry owned by root, or by an account not on the roster, is skipped without a row, so the root-owned files package installers write into `/usr/local/bin` are left out while Homebrew's own links stay. Root-owned system directories are left to core osquery's `hash` and `signature` tables (see "Other directories in each home").

A row from the prefix has the absolute path of the directory, such as `/opt/homebrew/bin`, in `directory`, which a home's relative directory never is, so `WHERE directory LIKE '/%'` selects the prefix rows. A link is followed one hop with the rules a home's links follow, the prefix standing in for the home: Homebrew's links into `../Cellar` or `../Caskroom` are followed, and a link that leaves the prefix, such as a cask's link into `/Applications`, is `not_followed`. The file read must be owned by the entry's owner or by root. A link is checked without following it before and after its text is read, and one that changed in between, or whose owner is not the one its listing gave, such as alice's link replaced by root's, was replaced since the listing, so its row is `file_changed_during_read` with no link columns rather than root's file under alice. The owner is compared before the text is read, and when the read fails, the link is checked again, so a link replaced by a regular file or another account's link while it is read is `file_changed_during_read` rather than `link_unreadable`. The row and byte caps, the time budget, the byte budget and the cache are the ones the homes use, and a cap the prefix meets is reported under the account whose row met it, unless the homes already reported that account as incomplete. When a cap or the time budget is spent before the prefix, the prefix is not listed, since none of its rows could be kept, and each account the homes did not already report as incomplete gets `row_limit_reached_before_shared_directory`, `output_size_reached_before_shared_directory` or `budget_exhausted_before_shared_directory`, because which accounts own an entry is not known without the listing. These say only that the account's binaries in the prefix are not listed, not that its home went unscanned, which the before-home codes would. When no requested account has a home to scan, the prefix is still listed for the accounts that own its entries, within the same time budget and caps, and a budget spent before it is reported once under each account the query names, or in one row with no account when it names none. A time budget spent after that check and before the prefix is probed, or while it is probed, which can block on a network filesystem, is reported as `budget_exhausted_before_shared_directory`, or `cancelled_before_shared_directory` for a cancellation, with the prefix's directory under the same accounts as `directory_unreadable`, and the prefix is not listed. One spent after the listing and before an entry is `budget_exhausted_during_home`, once under each account that owns an entry left unread. Windows, which has no prefix, never gets one of these prefix findings. A diagnostic row about the prefix's directory itself has an account, so `WHERE user = 'alice'` keeps it: `directory_unreadable` and `directory_truncated` are reported under every account an entry can be attributed to whose home was scanned or that the query names, and with no such account in one row with no account, since which accounts own the entries they leave unlisted is not known, and `entries_dropped` under each account that owns an entry whose name is outside the grammar, with that account's count. Root, and an account with no POSIX uid, are never attributed an entry, so the prefix gives them none of its rows, and a roster with only them does not probe or list it. The before-shared row cap, byte cap and time budget rows `pkg/projectscan` writes before the prefix is consulted still name every account the homes did not report as incomplete, root included. Windows has no prefix, and a prefix that does not exist gives no row. The prefix is not configurable: a Homebrew installed elsewhere, or an Intel Homebrew under `/usr/local` on Apple silicon, is not listed.

### Other directories in each home

The list has no vendor directories, such as `.orbstack/bin`, `.rd/bin`, `.docker/bin` or `.amp/bin`, and no search for others. Core osquery's `hash` table, and on macOS its `signature` table, read any of them in every home with a `LIKE` pattern, in which `%` matches within one path component:

```sql
-- macOS
SELECT path, sha256 FROM hash WHERE path LIKE '/Users/%/.orbstack/bin/%';
SELECT path, arch, signed, identifier, team_identifier, cdhash FROM signature
WHERE path LIKE '/Users/%/.orbstack/bin/%' AND hash_resources = 0 AND hash_executable = 0;
-- Linux
SELECT path, sha256 FROM hash WHERE path LIKE '/home/%/.amp/bin/%';
-- Windows
SELECT path, sha256 FROM hash WHERE path LIKE 'C:\Users\%\.amp\bin\%';
```

Those tables report no account (core osquery's `file` table has the `uid`). On osquery 5.24.1, `hash` returns empty hashes for a symbolic link, such as `~/.local/bin/claude`, and `signature` reads through a link wherever it leads and validates each file once per architecture it tries, with network access, inside the osqueryd worker (see "Confirming rows with core osquery's `signature` table"). Keep such a pattern to one directory, and on macOS turn off the resource and executable hashing as above.

### What is listed in a directory

- A regular file with an execute bit on macOS and Linux, and every regular file on Windows, which has no execute bit. A regular file with no execute bit, such as the `env` script uv writes into `~/.local/bin`, is not a command and is not listed. The execute bits come from the directory listing's `lstat`, before the file is opened, so such a file gives no row even when another account owns it, is not counted in `entries_dropped` nor in a budget or cancellation row, and the open file's mode is checked again.
- A symbolic link, whatever it names (see "Symbolic links").
- A hidden file, such as `.DS_Store`, a directory, a FIFO, a socket, a device and on Windows a junction are not listed.
- A name outside the grammar in "What reaches a column", or that fails the credential check there, is counted in an `entries_dropped` row for the directory and not listed.

### Symbolic links

A link is listed as `type = 'symlink'` with its text, as written, in `link_target`. On macOS and Linux it is followed one hop when the file it names is in the same home, with the rule the other tables in this family apply to a linked file: the target's directory must not be a cloud storage folder, must be on storage like the home's, and is opened from the home one component at a time with symbolic links refused, so a link to a link is not followed. The remaining columns then describe the target, `link_status = 'followed'`. This is how the Claude Code installer's `~/.local/bin/claude`, a link to a versioned file under `~/.local/share/claude/versions`, gets the release's hash and signature.

A link out of the home, such as `~/bin/code` naming an application bundle or `~/bin/node` naming `/usr/local/bin/node`, is `not_followed` with its text and nothing else, because osquery runs as root and following it would let a user make the table read another account's files. A link whose target does not exist is `dangling`, and so is a link whose text ends in `/`, `/.` or `/..` and names a regular file, such as `data/` beside a file `data`, since the kernel's lookup of such a path fails with ENOTDIR. A link like that to a directory is `not_followed`. On Windows, where `pkg/fsscan` has no link reader, every link is `not_followed` with no `link_target`. A link that is not followed is a complete row: its own file, the link, was read in full.

### Code signatures on macOS

On macOS a Mach-O file's embedded signature is parsed from the same open file the hash is read from, so the two describe one file. For a universal binary, the slice this Mac runs is read, in the kernel's order of preference: on Apple silicon arm64e.x1 when the Mac can run it, then arm64e, then arm64, then the generic x86_64 slice for Rosetta, which does not run x86_64h, and on an Intel Mac x86_64h when the CPU has the Haswell feature set, then x86_64. An arm64e.x1 slice needs checked pointer arithmetic, so it is read only when `hw.cpusubtype` reports arm64e.x1 or `hw.optional.arm.FEAT_CPA2` is 1, and otherwise never, as Apple's xnu-12377 source grades it. macOS 27 has arm64e.x1 slices in its own binaries, but an M4 Pro without FEAT_CPA2 refuses an arm64e.x1-only file with "bad CPU type in executable" and runs the arm64e slice beside it. Plain `codesign -dvvv` on such a file shows the arm64e.x1 slice, which is not the one that runs, so compare a row with `codesign -dvvv --arch arm64e`. No Mac with FEAT_CPA2 has been tested. The parser follows the kernel's own checks in Apple's xnu, on the slice table, the chosen slice's header, whose CPU type and subtype must be its table entry's, its segment commands, each of the width its CPU type implies, as long as its structure and with room for its sections, the first signature command, which must be as long as its structure, the signature's blobs, every code directory, and the range the chosen code directory signs, which must not be empty, and a signature those checks would refuse is `malformed`. A code directory's page size must be 4 KiB or this Mac's page size, 16 KiB on Apple silicon. A thin image of a CPU type this Mac cannot run, such as an arm64 binary on an Intel Mac, is never checked by this Mac's kernel, so it is read as its own CPU type's kernel would read it, with 16 KiB pages accepted for arm64 and 4 KiB for x86_64. `signing_status` describes the signature only, not whether the kernel would load the image: `malformed` reports the load command checks made: each command's size, each segment command's width and structure size, that its sections fit it and that its file range ends inside the image, as `load_segment` checks, and that an `LC_BUILD_VERSION` is at least 24 bytes, an `LC_VERSION_MIN_*` at least 16, and that the image has only one of these commands. `load_segment`'s page alignment and memory range checks, and the size checks of the other commands, such as `LC_UUID`, `LC_MAIN` and `LC_LOAD_DYLINKER`, are not made, so a binary the kernel refuses for those reasons can still read `adhoc` or `cms`. The kernel reads as many load commands as the header counts, while `codesign` reads on to the end of the bytes the header gives them, so a signature command there, with none before it, is one `codesign` shows and the kernel does not see, and the file is `malformed`. In other places `codesign` refuses what the kernel accepts. It says "code object is not signed at all" for a code directory with no superblob around it, with a hash fewer than its pages need or with a 64-bit code limit past the end of the file, while macOS runs each of them under the CDHash this table reports, as measured on macOS 27.4. `codesign --verify` also refuses a universal binary for damage in a slice this Mac does not run, and macOS runs the slice beside it. Zero padding or other bytes there that are no command end `codesign`'s search too, so the file is `unsigned`, and the space between the load commands and the first section is read by neither. A launch or library constraint blob needs a special slot in the chosen code directory holding its hash, and a constraint's special slot with no blob must be zeros, as `validate_auxiliary_signed_blobs` checks, or the signature is `malformed`. A blob in a slot the kernel leaves out of the superblob it rebuilds, such as the requirements, can claim a length shorter than its header, as `cs_validate_blob` allows, and a code directory, auxiliary blob or the first signature wrapper that short is `malformed`. A signature slot entry with another magic, or after the first wrapper, is left out of the rebuilt superblob too, so one that short is accepted. A thin 32-bit `CPU_TYPE_ARM` image is read with 4 KiB pages, though its CPU type differs from arm64's only in the 64-bit flag. On Apple silicon the kernel rebuilds a platform binary's code directory with 4 KiB pages into 16 KiB pages, from the code directory's bytes before its hashes, and checks it again. Whether a binary is a platform binary is a policy decision, from Apple's signature or the trust cache, that the file alone does not settle, so when the rebuild could change the verdict, because the identifier, Team ID, scatter vector or linkage lies after the hashes, because the identifier or Team ID starts in the code directory's first 40 bytes, where the rebuild writes the length, the code slot count and the page size, because the scatter vector starts in the code directory's first 40 bytes, or has entries to rescale and starts in its first 112 bytes, its fixed fields, which the rebuild writes before it reads the vector and rescales in place where entries overlap them, because the count or base of a scatter vector's entry, the first 8 of its 24 bytes, which the rebuild rescales in place, overlaps the special slots, the identifier, the Team ID or the linkage, or because the rebuilt directory's signed range would be empty when the original's is not, or the original's is empty and the rebuilt one is not known, because codeLimit, the version, the scatter offset or the first scatter entry lies at or after the hashes, where the rebuild writes new ones, the signing columns are empty with `signature_undecided`. A scatter vector that is only its terminator, starting at or after byte 40 and before the hashes, is not rescaled, so it is decided wherever it starts. A launch or library constraint that fails its check is `malformed` even then, since the rebuild copies the special slots unchanged and the check runs after it, unless the constraint slots start in the first 40 bytes, the scatter vector starts in the fixed fields, or a scatter entry's count or base overlaps the constraint slots. The rebuild walks the vector forward from its start, so constraint slots that end at or before the scatter vector's start are kept wherever the vector ends. A value in an entry's `targetOffset` or spare bytes, which the rebuild does not write, is kept too. An original whose signed range is empty is `malformed` when the rebuilt directory, the bytes before the hashes and one hash for each 16 KiB of code, is under the 112 bytes of the fixed fields, since the kernel refuses the rebuilt directory and so the signature with the rebuild too. When everything checked lies before the hashes, the rebuilt directory passes as the original does, and the signed range measures the same, so the status is the same either way and is reported.

| `signing_status` | Meaning |
| --- | --- |
| `unsigned` | no code signature |
| `adhoc` | an ad hoc signature, with no certificate and no Team ID |
| `linker_signed` | an ad hoc signature the linker wrote, as the Go and Rust toolchains do on Apple silicon |
| `cms` | a code directory beside a CMS signature, not verified. The name is distinct from core osquery's `signature` and `certificates` tables, so a join does not read it as either |
| `malformed` | a signature the kernel would refuse, one that is neither ad hoc nor CMS signed, or a signature load command past the number of commands the header states |

`signing_id` is the code directory's identifier, such as `com.example.tool` or a linker's `a.out`, and `team_id` is reported only for `cms`. On Linux and Windows the signing columns are empty.

### Go build information

A Go binary embeds the module path and version of its main module and the toolchain that built it, which Go's `debug/buildinfo` reads from the file the hash is read from, the same way `go version -m` does. For a universal Mach-O it reads the slice the signature is read from, since `debug/buildinfo` alone would read the first slice. A Mach-O is parsed only when its load commands have the Go linker's `__go_buildinfo` section and pass the load command checks the signature's parser makes, the first `LC_CODE_SIGNATURE`'s size and data range and the check for one past the counted commands included, so a large binary that is not Go costs only its load commands. Its header and load commands are read once, the section is looked for in those bytes, and Go's Mach-O parser is given the same bytes with the symbol table commands hidden and every section's relocation offset and count zeroed, since the build information needs neither, the parser copies each symbol's name, so many symbols naming one long string would multiply it, and it reads and allocates each section's relocations from the count its header claims, which can point into the load commands it reads from memory. Scripts and other formats are not read for it. The reads count toward the scan's byte budget and stop at 32 MiB per file, and the result is cached with the hash. The bytes `debug/buildinfo` is given also stop at 32 MiB per file, counting those served from the headers held in memory, which are not read from the file again: without that, a Mach-O of 1 MiB whose 256 segments each map its load commands would have the build information search copy 256 MiB from memory. A file stopped there gets `version_not_read`. So does a Mach-O whose `__go_buildinfo` section is not inside the segment that has it, when `debug/buildinfo` finds nothing at the section's address, and one whose section starts with Go's header and gives no version, such as one that states a length it does not have. A section that claims more bytes than its segment has is read as `go version -m` reads it. `runtime/debug.ParseBuildInfo` refuses the whole module information for one broken line, such as a build setting with no value, so when it does, the lines through the first `mod` line are parsed alone, and the version, module path and toolchain are reported when those are sound. When they are not, the row is `version_not_read`, which tells the binary from one that is not Go. Once a read has returned the build information magic, `\xff Go buildinf:`, anywhere in its bytes, each later read, the toolchain version and the module information, stops at 256 KiB. The magic is looked for anywhere in a read, not only at its start, because `debug/buildinfo` finds it inside a search chunk and then reads the header without checking the magic again, through the first segment or section that maps its address, so with overlapping segments neither read need start with it. A file whose data holds the magic out of alignment before its real blob gets `version_not_read` when the search's next chunk is refused. The limit is there since `runtime/debug.ParseBuildInfo` splits the module information into a string for each line and each tab-separated field before it checks a line's field count, about 16 bytes for each byte at worst: 2 MiB of tabs in one module record would allocate 37 MiB. The largest module information measured on the development Mac, of `go-test-coverage` in `~/go/bin`, is under 3 KB. A string past that gets `version_not_read` with `limit=262144`. A read of the file that fails, which Go's parsers report as a file with no build information, gives `version_not_read` with its `reason=` and keeps the row out of the cache, and the SHA-256 read after it is still reported. On macOS a read that fails during the signature read gives `file_unreadable` with its `reason=`, and a signature read stopped by the byte budget is `hash_budget_reached` whatever error the parser reports for it. Go's parsers read a size a header claims through a reader that allocates at most about 10 MiB ahead of the bytes a file has, but they copy names out of a string table once per symbol or section that names them, and debug/pe also allocates each section's relocations from the count its header claims, so a small file can make them allocate gigabytes, and the byte budget, which counts bytes read, does not bound that. A Mach-O with more than 256 segment commands is not parsed, and one that has the Go section gets `version_not_read` with `limit=256`, since the build information search reads at most one segment per step and zeroes a 1 MiB buffer for each, so 14,000 segments of one byte each at successive 1 MiB addresses, which fit in 1 MiB of load commands, would zero 14 GB while reading 14 KB. Go's linker writes about 5. A PE file's DOS header, PE signature, COFF file header, optional header and section headers are read first, as one block from the file's start, and Go's PE parser then reads that block from memory with the COFF symbol table's offset and count zeroed, and in each section header the relocations' offset and count zeroed and a long name, a slash and a string table offset, zeroed, since `debug/buildinfo` finds a PE file's build information from the image base and the sections' addresses, sizes and flags, never their names, the symbols or the relocations. A PE file is not parsed when that block does not lie inside the file or the first 1 MiB, when the PE signature is not where the DOS header says, or when it has more than 96 sections, the Windows loader's limit. Go's linker writes its headers in the first 1 KiB and about 16 sections, and the long names of its DWARF sections still parse, empty. An ELF file's header, program and section headers and section name table are read first and checked, and Go's ELF parser then reads those bytes from memory rather than the file, so a file rewritten between the check and the parse is parsed as checked. An ELF file is not parsed when its program headers, section headers or section name table do not lie inside the file, so a header claiming more than the file has allocates nothing for them, or when it has more than 1,024 sections or 256 program headers, section or program headers of any size but the one its class defines, which would let a header claim 84 MB of tables in a file large enough to hold them, uses the extended counts or index, has a section name table that is not a string table, is compressed or is over 1 MiB, or has section names that add up to more than 64 KiB, since Go's ELF parser copies each section's name and would expand a compressed table to whatever size its compression header claims. Nor is one parsed when any two of its header, program headers, section headers and section name table overlap, since each is read separately, so a rewrite between two reads could give the bytes they share two values. Go's linker writes none of these. Nor is an ELF or PE file parsed when the headers read for these checks do not start with its format's magic, `\x7fELF` or `MZ`, in each read of the file's start, since its format is decided from an earlier read and `debug/buildinfo` chooses its parser by the magic it reads, so a file rewritten in between would reach another format's parser without these checks. A value kept from the build information is a copy of at most 256 bytes, so the cache does not keep the whole build information string, such as a long `-ldflags`, alive, and a longer value still fails its grammar. Any other file whose build information cannot be parsed, like a binary that is not Go, has empty version columns and no warning.

### Confirming rows with core osquery's `signature` table

Core osquery's `signature` table gives a verified reading of a path: `signed = 1` means the Security framework's `SecStaticCodeCheckValidityWithErrors` accepted the signature. This table does not call it for every binary, because of what each call costs and what it reports:

- It always validates with `kSecCSStrictValidate`, `kSecCSCheckAllArchitectures` and `kSecCSCheckNestedCode`, and hashes every executable page unless the query sets `hash_executable = 0`.
- It never sets `kSecCSNoNetworkAccess`, so a validation can wait on an online revocation check.
- It tries up to 6 architectures per file, the default slice then `i386`, `ppc`, `arm`, `x86_64` and `arm64`, and each call validates every slice of a universal file. All of it runs inside the osqueryd worker, where the watchdog's CPU and memory limits apply.
- It does not try `arm64e`.
- It has no signature kind column: a malformed signature and no signature both read `signed = 0`,.

To confirm a few rows, join on the path built from the account's home, or for a Homebrew prefix row from its absolute `directory`, with the resource and executable hashing turned off, which still checks the code directory and its CMS signature. A link is followed. It returns a row with an empty `arch` for the Security framework's default slice, and one for each named architecture it found. The default slice of a file with an arm64e.x1 slice is that slice, even on a Mac that runs arm64e, and the `arm64` row of an arm64e file is its arm64e slice, so compare the row for the slice this table read. The join with `users` matches the account name as well as `uid`, for the reasons in "Joining with `users`":

```sql
SELECT b.user, b.directory, b.name, b.signing_status, b.cdhash, s.arch, s.signed,
       s.cdhash AS verified_cdhash, s.team_identifier, s.authority
FROM home_toolchain_binaries b
LEFT JOIN users u ON u.uid = b.uid AND u.username = b.user
JOIN signature s ON s.path = CASE WHEN b.directory LIKE '/%' THEN b.directory
    ELSE u.directory || '/' || b.directory END || '/' || b.name
  AND s.hash_resources = 0 AND s.hash_executable = 0
WHERE b.name = 'claude' AND b.format = 'mach_o';
```

## Columns

| Column | Type | Description |
| --- | --- | --- |
| `name` | TEXT | The file name as listed: the command a user types |
| `type` | TEXT | `file` or `symlink` |
| `link_target` | TEXT | A link's text as written, empty for a file |
| `link_status` | TEXT | `followed`, `not_followed` or `dangling` for a link, empty for a file |
| `format` | TEXT | `mach_o`, `elf`, `pe`, `script` (a `#!` line) or `other`, from the file's first bytes. A Java class file, and a universal file with 64-bit offsets, which the kernel does not run, are `other` |
| `signing_status` | TEXT | macOS only, for a Mach-O: what its embedded signature is, not whether macOS would run the binary. A binary the kernel refuses for reasons in the image itself, such as a segment's page alignment or memory range, can still read `adhoc` or `cms`. See "Code signatures on macOS" |
| `signing_id` | TEXT | macOS only: the code directory's identifier |
| `team_id` | TEXT | macOS only, for `cms`: the Team ID the code directory states |
| `version` | TEXT | A Go binary's main module version as written, such as `v1.4.2`, a pseudo-version, or `(devel)` for a build outside a tagged module |
| `module_path` | TEXT | A Go binary's main module path, such as `golang.org/x/tools/gopls` |
| `go_version` | TEXT | The Go toolchain that built it, such as `go1.27.5` |
| `version_source` | TEXT | `go_buildinfo` when the Go build information was read, empty otherwise, so an empty `version` means it is not knowable without running the binary |
| `directory` | TEXT | The directory relative to the home, with forward slashes on every platform, or the absolute path of the Homebrew prefix's `bin` directory for a row from there |
| `user` | TEXT | The account, as osquery's `users` table reports it |
| `uid` | BIGINT | The account's uid, the last component of the SID on Windows |
| `user_id` | TEXT | The uid on macOS and Linux, the whole SID on Windows |
| `size` | BIGINT | The file's size in bytes, NULL for a link not followed |
| `mtime` | BIGINT | The file's modification time in seconds since the epoch, NULL for a link not followed |
| `sha256` | TEXT | The SHA-256 of the whole file |
| `cdhash` | TEXT | macOS only: the CDHash of a signed Mach-O's slice this Mac runs, as `codesign -dvvv --arch` shows it for that slice |
| `scan_complete` | INTEGER | 1 when everything this table reports about the row's own file was read |
| `warning` | TEXT | Why a row is incomplete, or a diagnostic row's finding |

### Column order

The columns run in the order the other inventory tables use: the binary, what its signature states and its Go build information, the directory and account it was found for, its size, time and hashes, and last `scan_complete` and `warning`.

### What `scan_complete` means

`scan_complete` describes a row's own file. It is 1 when the file was read and every value this table reports about it was reported, and 0 on a binary row with a warning, such as a file too large to hash or a value dropped by its grammar, and on every diagnostic row. It is also 0 on the rows kept from a directory an output cap cut (see [Size caps](#size-caps)). A diagnostic row about a directory, such as one that could not be listed or had more entries than the table reads, has the directory and no name, and it does not change the rows listed from that directory.

### Warning codes

The warning column contains a fixed sentence for each code, integers and values from closed sets, and nothing else: no filesystem error text, which can quote a path. A binary row whose warning is about something else, such as `hash_budget_reached`, and that also had values dropped by their grammar, reports their number as `dropped=` beside it.

| Code | Row | Meaning |
| --- | --- | --- |
| `directory_unreadable` | directory | the directory exists and could not be listed, including an entry whose type or owner could not be read for a reason other than its removal, is a symbolic link, or is on a network or userspace filesystem the home is not on, or for Homebrew's `bin` the prefix is not on, with `reason=` from the closed set of refusals, such as `refused_path`, `denied` or `network_filesystem` |
| `directory_truncated` | directory | the directory has more entries than the table reads, with `limit=` |
| `entries_dropped` | directory | entries whose name is outside the grammar or fails the credential check, with `count=` |
| `node_versions_not_listed` | directory | nvm versions not listed: older than the 32 kept, a link, or not a version name or failing the credential check, with `count=`, or more entries than are read, with `limit=` |
| `link_unreadable` | binary | the link could not be read, with `reason=` |
| `file_unreadable` | binary | the file could not be opened or read, with `reason=`, such as `owner_mismatch` or `cloud_placeholder` |
| `file_changed_during_read` | binary | the file changed while it was read, so nothing read from it is reported |
| `file_too_large_to_hash` | binary | the file is larger than the hash cap, with `limit=`, so `sha256` is empty |
| `hash_budget_reached` | binary | the scan read its byte budget for hashes, signatures and Go build information before this file, with `limit=`. It replaces a warning found earlier in the same file, such as `signature_no_matching_slice`, since it is the reason the SHA-256 is missing and a later query can clear it |
| `signature_no_matching_slice` | binary | a universal binary with no slice this Mac runs |
| `signature_not_read` | binary | load commands, slices, a signature index, a code directory or constraint blobs past the parser's bounds |
| `signature_undecided` | binary | whether macOS accepts the signature depends on whether it treats the binary as a platform binary, which the file does not say, so `signing_status` and the other signing columns are empty |
| `values_dropped` | binary | a link target, signing identifier, Team ID, version, module path or Go version outside its grammar, with `count=` |
| `version_not_read` | binary | reading the Go build information went past the bytes read for it from one file, or a string in it was longer than 256 KiB, with `limit=`, a read of the file failed, with `reason=`, or a Mach-O with the `__go_buildinfo` section has more than 256 segments, with `limit=256`. With no detail, that section is outside the segment that has it or states a length it does not have, or the module information has a line Go does not read and no sound `mod` line before it. The SHA-256 is still reported when its own read succeeds, and a row whose read failed is not cached |

The codes for the account roster, the home, the time budget and the output caps are shared with the other tables in this family: `roster_unreachable`, `roster_query_failed`, `roster_account_unnamed`, `account_not_inspected`, `accounts_home_unusable`, `home_unreadable`, `account_not_in_roster`, `budget_exhausted_before_home`, `budget_exhausted_during_home`, `cancelled_before_home`, `cancelled_during_home`, `row_limit_reached_before_home`, `row_limit_reached_during_home`, `output_size_reached_before_home` and `output_size_reached_during_home`, and, for the Homebrew prefix only, `budget_exhausted_before_shared_directory`, `cancelled_before_shared_directory`, `row_limit_reached_before_shared_directory` and `output_size_reached_before_shared_directory`.

## What reaches a column

Every column has a value from a closed set, an integer, a hash in lowercase hex, the account's name and identifiers as osquery's `users` table reports them, or a value checked against a grammar and the credential check. A value that fails is dropped and counted, never rewritten.

The credential check is the same for `name`, `directory`, an nvm version's name, `signing_id`, `version` and `go_version`: a value that `redact.Secret` would change is dropped. That is a value with a credential-named assignment, such as `tool.--api-key=value`, or with a known credential format, such as a bare `sk-` key, whatever the assignment holds. The one exception is a value with no equals sign whose only credential format is `gitlab-` and a word, such as `gitlab-ci-multi-runner-darwin-arm64`, which command names and the signing identifiers linkers derive from them share, and which is kept. A bare `sk-` key with `gitlab-` inside it or before it, such as `sk-gitlab-<token>`, has a second format and is dropped. A value with an equals sign gets no exception, so `tool.--api-key=gitlab-ci-<token>` and `tool.--out=gitlab-ci-<token>` are dropped. `link_target` gets no `gitlab-` exception, and `module_path` is not checked for a bare `sk-` or `gitlab-` and a word, as their entries say.

- **`name`** is an ASCII letter, digit or underscore first, then those, dots, dashes, plus signs, at signs, commas, equals signs and tildes, at most 128 bytes. A name with a space or a non-ASCII character, or one that fails the credential check, is counted in `entries_dropped` and its file is not read.
- **`directory`** is one of the fixed paths above, an nvm version directory whose version matches `v` and three numbers, optionally followed by a hyphen, up to 40 letters, digits or hyphens, and up to four dot-separated numbers and that passes the credential check, or the absolute path of the Homebrew prefix's `bin` directory, such as `/opt/homebrew/bin`.
- **`link_target`** is printable ASCII, a space included, at most 1,024 bytes, with no known credential format and no credential-named assignment. It is the one value written by hand with no narrower grammar, because a user names their directories, so a directory a user names after an opaque secret still reaches the column.
- **`signing_id`** is an ASCII letter or digit first, then those, dots, dashes, underscores and plus signs, at most 255 bytes, that passes the credential check, and `team_id` is ten uppercase letters or digits.
- **`version`** is `(devel)`, or `v` and three numbers, optionally followed by `-` or `+` and up to 120 ASCII letters, digits, dots, dashes and plus signs, as a pre-release, pseudo-version, `+incompatible` or `+dirty` suffix, that passes the credential check. It must also be a valid semantic version, as `golang.org/x/mod/semver` checks, since the go command writes no other, so `v01.2.3` or `v1.2.3-01` is dropped. The one exception is `+incompatible+dirty`, which Go 1.24 toolchains before go.dev/issue/71971 wrote for an uncommitted checkout of a `+incompatible` version, and which is kept.
- **`module_path`** is an ASCII letter or digit first, then those, dots, dashes, underscores, tildes, plus signs and slashes, at most 255 bytes, with no known credential format. A path is not checked for a bare `sk-` or `gitlab-` and a word, the prefixes repository names such as `sk-payments-service-client` share, and has no assignment to check. It must also pass `module.CheckImportPath` from `golang.org/x/mod`, the check the go command makes on a main module's path, so a path with an empty element, such as `example.com//tool`, or an element ending in a dot is dropped.
- **`go_version`** is `go` and two or three numbers, optionally `rc` or `beta` and a number, and optionally the non-default experiments it was built with, which the linker appends after a hyphen, such as `go1.27.5-X:arenas`, or after a space, such as `go1.25.0 X:arenas`, that passes the credential check. A development toolchain's version, which has spaces and a date, is dropped.
- **`version_source`** is `go_buildinfo` or empty.

## Containment and reads

- Every directory and file is opened from the account's home one component at a time with symbolic links refused, so a toolchain directory that is a link, such as a `~/bin` a dotfile manager links into place, is `directory_unreadable` with `reason=refused_path`, and nothing in it is listed.
- An executable file another account owns is not read and is reported as `file_unreadable` with `reason=owner_mismatch`. A regular file whose owner when opened differs from the owner its listing gave was replaced since the listing and is `file_changed_during_read` with nothing read from it reported, so a Homebrew prefix entry of alice's replaced by a root-owned file, which the owner check passes, is not reported under alice. A file owned by the account, or by root on macOS and Linux or SYSTEM, Administrators or TrustedInstaller on Windows, is read.
- Hard links are read, unlike the configuration files the other tables read, because rustup links `cargo`, `rustc` and its other proxies to one file. A file is read only when it has an execute bit or is a followed link's target, and the owner check applies, so a hard link to another account's file is refused.
- A file whose content a cloud storage provider stores is not read, so a read never makes a provider download a file.
- The format, the SHA-256 and the signature are read from one open descriptor, which is checked again afterwards, and a file whose identity, size or modification time changed meanwhile is `file_changed_during_read` with nothing read from it reported.
- A followed link's target is opened by the path its text gives, so after the target is read the link is checked again, its identity without following it and its text, and a link repointed or replaced meanwhile is `file_changed_during_read` with no link columns and nothing read from the target reported. Without this, a link repointed after its text was read, whose old target was then rewritten, would pair the old text with the new content.
- A home on a network filesystem is read, as the other tables read it, so every query hashes its binaries over the network. A listed directory on a network or userspace filesystem that the home is not on, such as `~/go/bin` mounted from a server, is `directory_unreadable` with `reason=network_filesystem` or `reason=userspace_filesystem`, and nothing in it is read.

## Size caps

| What | Cap | When it is reached |
| --- | --- | --- |
| entries read from one directory | 1,024 | the rest are not listed, and a `directory_truncated` row reports it |
| nvm version directories | 32 listed, the most recently modified, of at most 256 entries read | the rest are not listed, and a `node_versions_not_listed` row reports it |
| a file hashed | 512 MiB | `sha256` is empty, and the row is `file_too_large_to_hash`, and the signature is still read, and the Go build information is not |
| bytes read for hashes, signatures and Go build information in one scan that the cache did not have | 4 GiB | a signature or build information read stops at what is left, and later files have no `sha256`, nor a signature or build information when it was not yet read, and are `hash_budget_reached`, and the next query, with the earlier files cached, hashes them. Where nothing is cached, on Windows and on a network filesystem, the same files are read first each time, and a `name =` constraint reads the others |
| a Mach-O's load commands, its slices, its signature's blobs, a code directory, its code directories together and its launch and library constraint blobs together | 1 MiB, 16 slices, 64 blobs, 32 MiB, 64 MiB and 1 MiB | the signature is not read, and the row is `signature_not_read` |
| the signing identifier and Team ID read | 256 bytes | the value is dropped and counted in `values_dropped` |
| bytes read from one binary for its Go build information | 32 MiB | the version columns are empty, and the row is `version_not_read` |
| bytes of each string read from a binary's Go build information blob, the toolchain version and the module information | 256 KiB | the version columns are empty, and the row is `version_not_read` |
| binary rows in one scan | 50,000 | the account being read keeps the rows that fit, with those of the directory the cap cut marked incomplete and those of each directory listed whole before it unchanged, a `row_limit_reached_during_home` row reports it, and each later account gets `row_limit_reached_before_home` |
| bytes of binary rows in one scan | 32 MiB | as for the row cap, reported as `output_size_reached_during_home` and `output_size_reached_before_home` |

## Query budget and cost

One time budget covers every account in a scan, set by `MACADMINS_EXTENSION_WALK_TIMEOUT` and 60 seconds by default, checked before each directory and each file. An account it does not reach gets a row saying so. In a home, the table checks it through `pkg/projectscan`'s `HomeScope.Continue` and stops reading at the first check that fails. `pkg/projectscan` then adds one `budget_exhausted_during_home` or `cancelled_during_home` row for the home after the rows already listed, so a stop part way through a directory and the check before the next directory give one row, not two. The Homebrew prefix reports its own stops, as "The Homebrew prefix" describes.

The cost is reading each binary once: hashing is about 2 GB/s on Apple silicon, and the signature is a few small reads. What a query reads is cached in the extension's memory, keyed by each file's device, inode, size, modification time and status change time, so an unchanged file is not read again, and a file that self-updates or is replaced is read on the next query. A file is cached only when both of its times are more than 3 seconds before the query read it. Every write after that read sets the status change time to the time of the write, so on a filesystem whose timestamps tick at least every 3 seconds, as APFS, ext4 and FAT do, the write's status change time is later than the cached one and the file is read again, even when the write keeps its size. A file written less than 3 seconds before a query is read by that query and not cached, so a same-size rewrite within one tick of its last write is read again by the next query. The cache keeps at most 4,096 files, and when full one entry, chosen at random, makes room for each new one, so a query that visits more files than it holds still finds most of them cached on the next query. Nothing is cached on Windows, or for a home on a network or userspace filesystem, whose times come from another computer's clock, so there every query reads every file. The open file's own filesystem is checked too, so a file on a network or userspace filesystem mounted inside a local home, whose directory is not on one, is neither stored in the cache nor taken from it. A Mac whose clock is set back by more than 3 seconds after a file was cached can match a later rewrite to the cached times until the cache starts over. On the development Mac, with 36 rows and 1.4 GB of binaries already in the page cache, the first query took 1.2 seconds and later ones 0.3 seconds, most of it the roster query through the extension socket. A `name =` constraint reads only the files with that name.

A query that scans the table more than once, as an `IN` list on `user` or a join can, has the time budget, the byte budget for hashes and the row and byte caps for each scan. A file an earlier scan read is cached for the later ones, as above.

## Accounts that share a home

Two accounts with the same identity and home are scanned once, and the rows reported under each, as in the other tables in this family.

## Narrowing by user

`WHERE user = 'alice'` reaches the table as an equality constraint and only that account is read. A requested account the roster does not contain gets an `account_not_in_roster` row. `user IN ('alice', 'bob')` runs one scan per name.

Only `user` and `name` narrow the scan. A constraint on any other column, such as `signing_status IN (...)`, is one scan that SQLite filters.

## Narrowing by name

`WHERE name = 'claude'` reaches the table as an equality constraint. Each directory is still listed, and only the entries with that name are read, so a join from another table's command name reads only the files it names. `name = ''` selects the diagnostic rows, so it reads everything. `name IN (...)` is one scan with any number of names, and reads only the files with those names:

```sql
SELECT user, directory, name, signing_status, team_id, sha256, warning FROM home_toolchain_binaries
WHERE name IN ('claude', 'uv', 'node');
```

osquery 5.14 through 5.24.0 loses that list after the first scan of a query that scans the table more than once, as a join or an `IN` list on `user` can ([osquery#9230](https://github.com/osquery/osquery/pull/9230), fixed in 5.24.1). The later scans read every file, and SQLite filters their rows. A budget or cap such a scan reaches can leave out a named file or its hash, and the row that reports a stopped scan has an empty name, so the query needs `OR warning != ''` to show it.

## Joining with `users`

Put this table first and join with `LEFT JOIN`, which scans it once and keeps the diagnostic rows that have no `uid`. On macOS and Linux join on `uid` and the account name. Two accounts can share a uid, and a Homebrew prefix row is given to each of them, so a join on `uid` alone pairs a row with every account that has the uid. `user` is indexed, so in a plain `JOIN` SQLite can scan the table once for each `users` row instead, which `LEFT JOIN` prevents:

```sql
SELECT u.username, u.description, t.*
FROM home_toolchain_binaries t LEFT JOIN users u ON u.uid = t.uid AND u.username = t.user;
```

An account the roster lists twice, with the same name and uid and two homes, has both homes scanned, and their rows have the same `user`, `uid` and `user_id`. The table has no column that names the home, and `directory` is relative to it, so each of those rows pairs with both of the account's `users` rows, and a path built from `u.directory`, as in "Confirming rows with core osquery's `signature` table", names a file in each home. Such a row cannot be matched to its home by a join.

On Windows join on `user_id`, the whole SID, which osquery's `users` table reports as `uuid`. A local and a domain account can have the same `uid`, the SID's last part, so a join on `uid` can repeat a row with another account's details:

```sql
WITH u AS MATERIALIZED (SELECT uuid, username, description FROM users WHERE uuid != '')
SELECT u.username, u.description, t.*
FROM home_toolchain_binaries t LEFT JOIN u ON u.uuid = t.user_id;
```

`MATERIALIZED` lists the accounts once. Without it, a system where osquery cannot look an account up by `uuid`, such as macOS, lists every account again for each row of this table. The diagnostic rows about no single account have an empty `user_id`, and `WHERE uuid != ''` leaves out the accounts osquery reports with an empty `uuid`, each of which would repeat those rows: every account on Linux, and on macOS one that Open Directory lists and `getpwnam` does not find (`users.cpp` and `user_groups.mm` in osquery 5.24.0). Use the first query on macOS and Linux, because `user_id` is the uid there, and `uuid` is the account's UUID on macOS and empty on Linux.

## Example queries

The candidate binaries for each MCP server's command. A name can be in several directories, and this lists each, since the table does not know which directory the client searches first. The `command_basename != ''` condition keeps the two tables' diagnostic rows, which both have an empty name, from matching each other, and `user_id` keeps two accounts with the same name and different uids apart:

```sql
SELECT m.user, m.server_name, m.command_basename, b.directory, b.signing_status, b.team_id,
       b.cdhash, b.sha256
FROM mcp_servers m
JOIN home_toolchain_binaries b ON b.name = m.command_basename AND b.user = m.user
  AND b.user_id = m.user_id
WHERE m.command_basename != '';
```

Home-installed Mach-O binaries no Team ID can name, which a Santa TEAMID or SIGNINGID rule cannot cover. Santa matches a CDHASH rule only for a process with a valid signature whose pages the kernel enforces ([`SNTPolicyProcessor.mm`](https://github.com/northpolesec/santa/blob/5d9cfbfb72d8420867b5514ac8b8162fe4e526ee/Source/santad/SNTPolicyProcessor.mm#L874-L903)), with `CS_HARD` or `CS_KILL` set, so an `unsigned` or `malformed` binary needs a BINARY rule on its `sha256`, and an `adhoc` or `linker_signed` one a CDHASH rule on `cdhash` only when it runs with that enforcement, and otherwise a BINARY rule:

```sql
SELECT user, directory, name, signing_status, signing_id, cdhash, sha256 FROM home_toolchain_binaries
WHERE format = 'mach_o' AND signing_status IN ('unsigned', 'adhoc', 'linker_signed', 'malformed');
```

Every computer with a build a bulletin names, by SHA-256 or CDHash:

```sql
SELECT user, directory, name, link_target FROM home_toolchain_binaries
WHERE sha256 = '<sha256>' OR cdhash = '<cdhash>';
```

The Claude Code releases installed, from the link its installer maintains:

```sql
SELECT user, link_target, team_id, cdhash FROM home_toolchain_binaries
WHERE directory = '.local/bin' AND name = 'claude';
```

Go tools installed in homes, by module and version:

```sql
SELECT user, directory, name, module_path, version, go_version FROM home_toolchain_binaries
WHERE version_source = 'go_buildinfo';
```

Diagnostics, with the columns that say where:

```sql
SELECT user, directory, name, warning FROM home_toolchain_binaries WHERE warning != '';
```
