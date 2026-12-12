package home_toolchain_binaries

import (
	"context"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"time"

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
			"scoop/shims",                          // Scoop
			".pyenv/pyenv-win/shims",               // pyenv-win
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
			".rbenv/shims",            // rbenv
			".nodenv/shims",           // nodenv
			".asdf/shims",             // asdf
			".local/share/mise/shims", // mise
		}
		if goos == "darwin" {
			return append(dirs, "Library/pnpm") // pnpm add --global, PNPM_HOME unset
		}
		return append(dirs, ".local/share/pnpm")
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

// nodeVersion is the form nvm names a version directory, such as v22.11.0.
var nodeVersion = regexp.MustCompile(`^v[0-9]{1,6}\.[0-9]{1,6}\.[0-9]{1,6}$`)

// maxDirectoryEntries bounds the entries read from one directory. A crowded ~/bin or a version
// manager's shims directory has a few hundred.
const maxDirectoryEntries = 1024

// homeRows lists the binaries in one home's directories. It is projectscan.Scanner.HomeRows, so
// the roster, the home probe and the output caps are the scan's.
func (query *queryState) homeRows(ctx context.Context, account fsscan.UserHome,
	homeStorage fsscan.ErrClass, deadline time.Time) []row {
	var out []row
	dirs := homeBinDirs(runtime.GOOS)
	if runtime.GOOS != "windows" {
		versions, finding := nodeVersionDirs(account.Path)
		if !finding.Empty() {
			out = append(out, row{Entry: binaryEntry{Directory: nvmVersionsDir}, Warning: finding})
		}
		dirs = append(dirs, versions...)
	}
	for _, dir := range dirs {
		if !fsscan.BudgetRemains(ctx, deadline) {
			code := projectscan.WarnBudgetExhaustedInHome
			if ctx.Err() != nil {
				code = projectscan.WarnCancelledInHome
			}
			return append(out, row{Warning: projectscan.Warning{Code: code}})
		}
		out = append(out, query.directoryRows(ctx, account, homeStorage, deadline, dir)...)
	}
	return out
}

// nodeVersionDirs returns the bin directory of each nvm version to list, and a finding when
// some were not: more versions than maxNodeVersions, a version directory that is a link, or a
// name that is not a version.
func nodeVersionDirs(home string) ([]string, projectscan.Warning) {
	names, older, links, truncated, err := fsscan.ListRecentDirNames(home,
		filepath.FromSlash(nvmVersionsDir), maxNodeVersions, maxVersionEntries)
	if err != nil {
		return nil, projectscan.Warning{Code: warnDirectoryUnreadable, Class: fsscan.ClassifyError(err)}
	}
	var dirs []string
	dropped := 0
	for _, name := range names {
		if !nodeVersion.MatchString(name) {
			dropped++
			continue
		}
		dirs = append(dirs, path.Join(nvmVersionsDir, name, "bin"))
	}
	switch {
	case truncated:
		return dirs, projectscan.Warning{Code: warnVersionsNotListed, Limit: maxVersionEntries}
	case older+links+dropped > 0:
		return dirs, projectscan.Warning{Code: warnVersionsNotListed, Count: older + links + dropped}
	}
	return dirs, projectscan.Warning{}
}

// directoryRows lists one directory: a row for each executable regular file and each symbolic
// link, and a diagnostic row for each reason the listing is short.
func (query *queryState) directoryRows(ctx context.Context, account fsscan.UserHome,
	homeStorage fsscan.ErrClass, deadline time.Time, dir string) []row {
	diagnostic := func(w projectscan.Warning) row {
		return row{Entry: binaryEntry{Directory: dir}, Warning: w}
	}
	entries, truncated, err := fsscan.ListEntriesUnder(account.Path, filepath.FromSlash(dir),
		maxDirectoryEntries)
	if err != nil {
		return []row{diagnostic(projectscan.Warning{Code: warnDirectoryUnreadable,
			Class: fsscan.ClassifyError(err)})}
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
		case !validName(entry.Name):
			dropped++
			continue
		}
		if _, wanted := query.names[entry.Name]; query.names != nil && !wanted {
			continue
		}
		if !fsscan.BudgetRemains(ctx, deadline) {
			code := projectscan.WarnBudgetExhaustedInHome
			if ctx.Err() != nil {
				code = projectscan.WarnCancelledInHome
			}
			out = append(out, row{Warning: projectscan.Warning{Code: code}})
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
	return out
}
