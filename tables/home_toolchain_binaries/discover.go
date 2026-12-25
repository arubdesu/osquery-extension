package home_toolchain_binaries

import (
	"context"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"

	"github.com/macadmins/osquery-extension/pkg/fsscan"
	"github.com/macadmins/osquery-extension/pkg/projectscan"
)

// Discovery lists a fixed set of directories in each home, the ones toolchain installers and
// version managers put commands in, with one bounded listing each. It never walks a directory
// tree: the only generated names are nvm's installed Node.js versions, read with one bounded
// listing of ~/.nvm/versions/node. Each directory is opened one component at a time from the
// home with symbolic links refused, so a directory that is itself a link, such as a ~/bin a
// dotfile manager links into place, is reported as unreadable rather than followed.

// homeBinDirs returns the directories listed in every home on this platform, relative to the
// home, with forward slashes. Each is a default install location of a tool, not a $PATH entry:
// $PATH belongs to whichever process queries the table, so two computers with identical disks
// would report differently.
func homeBinDirs(goos string) []string {
	switch goos {
	case "windows":
		return []string{
			".local/bin",                           // uv tool and pipx
			"go/bin",                               // go install, with GOPATH and GOBIN unset
			".cargo/bin",                           // rustup and cargo install
			".bun/bin",                             // Bun and bun install --global
			".deno/bin",                            // deno install --global
			".dotnet/tools",                        // dotnet tool install --global
			".krew/bin",                            // krew, kubectl's plugins
			".pixi/bin",                            // pixi and pixi global install
			".proto/shims",                         // proto
			".proto/bin",                           // proto
			"AppData/Local/Pub/Cache/bin",          // dart pub global activate
			"AppData/Roaming/Composer/vendor/bin",  // composer global require
			"scoop/shims",                          // Scoop
			".pyenv/pyenv-win/shims",               // pyenv-win
			".pyenv/pyenv-win/bin",                 // pyenv-win itself
			"AppData/Local/Microsoft/WinGet/Links", // winget's links to portable packages
		}
	case "darwin", "linux":
		dirs := []string{
			".local/bin",              // uv tool, pipx, pip install --user on Linux, Claude Code
			"bin",                     // the user's own
			"go/bin",                  // go install, with GOPATH and GOBIN unset
			".cargo/bin",              // rustup and cargo install
			".bun/bin",                // Bun and bun install --global
			".deno/bin",               // deno install --global
			".volta/bin",              // Volta's shims
			".yarn/bin",               // yarn global add, Yarn 1
			".dotnet/tools",           // dotnet tool install --global
			".pyenv/shims",            // pyenv
			".pyenv/bin",              // pyenv itself
			".rbenv/shims",            // rbenv
			".rbenv/bin",              // rbenv itself
			".nodenv/shims",           // nodenv
			".nodenv/bin",             // nodenv itself
			".asdf/shims",             // asdf
			".asdf/bin",               // asdf itself, before 0.16
			".local/share/mise/shims", // mise
			".goenv/shims",            // goenv
			".goenv/bin",              // goenv itself
			".jenv/shims",             // jEnv
			".jenv/bin",               // jEnv itself
			".proto/shims",            // proto
			".proto/bin",              // proto
			".krew/bin",               // krew, kubectl's plugins
			".pixi/bin",               // pixi and pixi global install
			".ghcup/bin",              // GHCup
			".pub-cache/bin",          // dart pub global activate
			".tfenv/bin",              // tfenv
			".composer/vendor/bin",    // composer global require
			// The same, where Composer uses the XDG folders or this one exists.
			".config/composer/vendor/bin",
		}
		if goos == "darwin" {
			return append(dirs,
				"Library/pnpm", // pnpm add --global, PNPM_HOME unset
				".swiftly/bin", // swiftly
			)
		}
		return append(dirs,
			".local/share/pnpm",        // pnpm add --global, PNPM_HOME unset
			".local/share/swiftly/bin", // swiftly
		)
	}
	return nil
}

// nvmVersionsDir contains one directory per Node.js version nvm installed, each with a bin
// directory. nvm-windows installs elsewhere, under the roaming application data, which is not read.
const nvmVersionsDir = ".nvm/versions/node"

// maxNodeVersions bounds the nvm versions listed, the most recently modified first, and
// maxVersionEntries the entries read from nvmVersionsDir to choose them.
const (
	maxNodeVersions   = 32
	maxVersionEntries = 256
)

// nodeVersion is the form nvm names a version directory, such as v22.11.0, or a prerelease such
// as v24.0.0-rc.2, v27.0.0-alpha.1.0.0 or v25.0.0-nightly2025010151cb7f83f8: nvm v0.42.0 accepts
// letters, digits, hyphens and dots after the hyphen, with only digits after a dot. The bounds
// keep the longest version directory inside the directory column's 128 characters.
var nodeVersion = regexp.MustCompile(
	`^v[0-9]{1,6}\.[0-9]{1,6}\.[0-9]{1,6}(-[0-9A-Za-z-]{1,40}(\.[0-9]{1,6}){0,4})?$`)

// maxDirectoryEntries bounds the entries read from one directory. A crowded ~/bin or a version
// manager's shims directory has a few hundred.
const maxDirectoryEntries = 1024

// homeRows lists the binaries in one home's directories. It is projectscan.Scanner.HomeRows, so
// the roster, the home probe and the output caps are the scan's. It calls scope.Continue before
// each listing and file read and returns once that is false; projectscan then adds the one
// budget_exhausted_in_home or cancelled_in_home row for the home. Each row's ProjectPath is the
// directory it was read in, so an output cap that cuts one directory leaves the rows of the
// directories before it complete. The table has no project_path column, so publish leaves it out,
// and it passes the scan no project_path constraint, so scope.Wanted, which keeps every directory
// then, is not called.
func (query *queryState) homeRows(scope projectscan.HomeScope) []row {
	// The reads check only the home's path and the owner the scan found for the account.
	account := fsscan.UserHome{Path: scope.Home, ID: scope.Owner}
	// The nvm versions are listed before the first directory, so the budget is checked first.
	if !scope.Continue() {
		return nil
	}
	var out []row
	add := func(dir string, rows ...row) {
		for _, found := range rows {
			found.ProjectPath = filepath.Join(account.Path, filepath.FromSlash(dir))
			out = append(out, found)
		}
	}
	dirs := homeBinDirs(runtime.GOOS)
	if runtime.GOOS != "windows" {
		versions, finding := query.nodeVersionDirs(account.Path, scope.Storage, scope.Continue)
		if !finding.Empty() {
			add(nvmVersionsDir, row{Entry: binaryEntry{Directory: nvmVersionsDir}, Warning: finding})
		}
		dirs = append(dirs, versions...)
	}
	for _, dir := range dirs {
		if !scope.Continue() {
			return out
		}
		rows, stopped := query.directoryRows(account, scope.Storage, scope.Continue, dir)
		add(dir, rows...)
		if stopped {
			return out
		}
	}
	return out
}

// budgetRow is the one row for an account whose Homebrew prefix reads the time budget or a
// cancellation stopped.
func budgetRow(ctx context.Context) row {
	code := projectscan.WarnBudgetExhaustedInHome
	if ctx.Err() != nil {
		code = projectscan.WarnCancelledInHome
	}
	return row{Warning: projectscan.Warning{Code: code}}
}

// nodeVersionDirs returns the bin directory of each nvm version to list, and a finding when
// some were not: more versions than maxNodeVersions, a version directory that is a link, a
// name that is not a version, or nvmVersionsDir stored elsewhere than the home.
func (query *queryState) nodeVersionDirs(home string,
	homeStorage fsscan.ErrClass, continueReads func() bool) ([]string, projectscan.Warning) {
	if finding, absent := query.storedElsewhere(home, homeStorage, nvmVersionsDir); absent || !finding.Empty() {
		return nil, finding
	}
	// The check opens the directory, which can take the rest of the time.
	if !continueReads() {
		return nil, projectscan.Warning{}
	}
	// Every directory read is ranked, and the versions are kept from it newest first, so
	// directories with other names cannot push a version past the keep.
	names, _, links, truncated, err := fsscan.ListRecentDirNames(home,
		filepath.FromSlash(nvmVersionsDir), maxVersionEntries, maxVersionEntries)
	if err != nil {
		return nil, projectscan.Warning{Code: warnDirectoryUnreadable, Class: fsscan.ClassifyError(err)}
	}
	var dirs []string
	dropped, older := 0, 0
	for _, name := range names {
		switch {
		case !nodeVersion.MatchString(name) || !credentialFree(name):
			dropped++
		case len(dirs) == maxNodeVersions:
			older++
		default:
			dirs = append(dirs, path.Join(nvmVersionsDir, name, "bin"))
		}
	}
	switch {
	case truncated:
		return dirs, projectscan.Warning{Code: warnVersionsNotListed, Limit: maxVersionEntries}
	case older+links+dropped > 0:
		return dirs, projectscan.Warning{Code: warnVersionsNotListed, Count: older + links + dropped}
	}
	return dirs, projectscan.Warning{}
}

// storedElsewhere is the finding for a directory on a network or userspace filesystem the home is not
// on, such as ~/go/bin over NFS, and empty for any other. Nothing read there can be cached, so every
// query would read each of its binaries over the network again. It is the check a recorded project's
// directory gets, and a link's target. absent reports that there is no such directory to list.
func (query *queryState) storedElsewhere(home string, homeStorage fsscan.ErrClass,
	dir string) (finding projectscan.Warning, absent bool) {
	class := fsscan.ClassifyError(query.seams.ProbeProject(home, filepath.FromSlash(dir)))
	if class != homeStorage &&
		(class == fsscan.ClassNetworkFilesystem || class == fsscan.ClassUserspaceFilesystem) {
		return projectscan.Warning{Code: warnDirectoryUnreadable, Class: class}, false
	}
	return projectscan.Warning{}, class == fsscan.ClassAbsent
}

// directoryRows lists one directory: a row for each executable regular file and each symbolic
// link, and a diagnostic row for each reason the listing is short. stopped reports that the
// time budget or a cancellation ended the listing, as continueReads reported, which projectscan
// reports once for the home.
func (query *queryState) directoryRows(account fsscan.UserHome, homeStorage fsscan.ErrClass,
	continueReads func() bool, dir string) (rows []row, stopped bool) {
	diagnostic := func(w projectscan.Warning) row {
		return row{Entry: binaryEntry{Directory: dir}, Warning: w}
	}
	finding, absent := query.storedElsewhere(account.Path, homeStorage, dir)
	if absent {
		return nil, false
	}
	if !finding.Empty() {
		return []row{diagnostic(finding)}, false
	}
	if !continueReads() {
		return nil, true
	}
	entries, truncated, err := fsscan.ListEntriesUnder(account.Path, filepath.FromSlash(dir),
		maxDirectoryEntries)
	if err != nil {
		return []row{diagnostic(projectscan.Warning{Code: warnDirectoryUnreadable,
			Class: fsscan.ClassifyError(err)})}, false
	}
	var out []row
	dropped := 0
	for _, entry := range entries {
		switch {
		case strings.HasPrefix(entry.Name, "."):
			// A hidden file, such as .DS_Store, is not a command a user types.
			continue
		case entry.Kind != 0 && entry.Kind != os.ModeSymlink:
			// Not a regular file or a symbolic link: a directory, a FIFO, socket or device, or on
			// Windows a junction, which only names a directory.
			continue
		case query.notExecutable(entry):
			continue
		case !validName(entry.Name):
			dropped++
			continue
		}
		if _, wanted := query.names[entry.Name]; query.names != nil && !wanted {
			continue
		}
		if !continueReads() {
			stopped = true
			break
		}
		if inspected, listed := query.inspectEntry(account, homeStorage, dir, entry); listed {
			out = append(out, inspected)
		}
	}
	if dropped > 0 {
		out = append(out, diagnostic(projectscan.Warning{Code: warnEntriesDropped, Count: dropped}))
	}
	if truncated {
		out = append(out, diagnostic(projectscan.Warning{Code: warnDirectoryTruncated,
			Limit: maxDirectoryEntries}))
	}
	return out, stopped
}
