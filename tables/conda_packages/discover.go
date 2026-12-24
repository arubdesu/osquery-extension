package conda_packages

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/macadmins/osquery-extension/pkg/devclients"
	"github.com/macadmins/osquery-extension/pkg/fsscan"
	"github.com/macadmins/osquery-extension/pkg/projectscan"
	"github.com/macadmins/osquery-extension/pkg/redact"
)

// Discovery finds conda environments without walking a directory tree, at three kinds of place:
//
//   - In each account's home: the prefixes conda and libmamba record in ~/.conda/environments.txt,
//     the default locations of the conda installers and of micromamba, and the environments in
//     each of their envs directories, in ~/.conda/envs and in pixi global's ~/.pixi/envs.
//   - In each project a developer client recorded, as the other package tables find projects:
//     the environments pixi keeps in .pixi/envs and .pixi/solve-group-envs. A prefix conda or
//     micromamba created in a project, such as the .conda one VS Code creates, is in
//     environments.txt and is read from there.
//   - At the system locations the conda installers and Homebrew casks install to, outside every
//     home, read once per query with no user.
//
// An environment is a directory with a conda-meta directory in it. Every directory and file is
// opened one component at a time with symbolic links refused, through pkg/fsscan.

// Names in an environment.
const (
	// condaMetaDir is the directory of package records, and the file a finding about the records
	// as a whole names.
	condaMetaDir = "conda-meta"
	// historyFile is the environment's revision ledger, relative to the environment.
	historyFile = condaMetaDir + "/history"
	// pixiMarker is the file pixi writes in each environment it installs, its EnvironmentFile
	// (ENVIRONMENT_FILE_NAME in crates/pixi_consts/src/consts.rs at pixi v0.87.0).
	pixiMarker = "pixi"
	// pixiMarkerFile is the marker relative to the environment, the file a finding about it names.
	pixiMarkerFile = condaMetaDir + "/" + pixiMarker
	// envsDir is the directory of named environments under a base installation.
	envsDir = "envs"
)

// environmentsListFile is conda's record of the environments it created, relative to the home
// (get_user_environments_txt_file in conda/core/envs_manager.py at 26.11.0).
var environmentsListFile = filepath.ToSlash(filepath.Join(".conda", "environments.txt"))

// The source column's values.
const (
	sourceEnvironmentsList = "environments_list"
	sourceHomeLocation     = "home_location"
	sourceProject          = "project"
	sourceSystemLocation   = "system_location"
)

// Caps on what one query reads and returns.
const (
	// maxMetaEntries bounds the entries read in one conda-meta directory, and
	// maxRecordsPerEnvironment the package records read from them. A full Anaconda
	// distribution's base environment has about 550 packages.
	maxMetaEntries = 20000
	// maxMarkerSize bounds the read of pixi's marker, a JSON object of a few hundred bytes.
	maxMarkerSize            = 1 << 20
	maxRecordsPerEnvironment = 10000
	// maxEnvironmentDirs bounds the entries read in one envs directory.
	maxEnvironmentDirs = 1000
	// maxEnvironmentsPerHome bounds the environments read for one account, across its recorded
	// projects and every location in its home, and those read at one system location: the
	// candidates found to be environments, with a conda-meta. A candidate that is absent or has no
	// conda-meta, such as a prefix environments.txt still records after the environment was
	// removed, is not counted against it, and maxEnvironmentCandidates bounds the candidates
	// probed, so stale prefixes cannot use up the environment limit and the probes stay bounded.
	maxEnvironmentsPerHome   = 500
	maxEnvironmentCandidates = 4 * maxEnvironmentsPerHome
	// maxRows bounds the package rows one query returns across every account and the system
	// locations, and maxOutputBytes their bytes, so a host where users control many environments
	// cannot grow the extension's memory without limit. A row takes about 700 bytes.
	maxRows        = 100000
	maxOutputBytes = 64 << 20
)

// homeBases are the base installations read in each home, relative to it: where the Miniconda,
// Anaconda, Miniforge and Mambaforge installers put one by default for a single user, `~/<name>`
// from the shell installers and `~/opt/<name>` from a package installer built with
// `default_location_pkg: opt`, and on Windows `%LOCALAPPDATA%\<name>`, the default for a domain
// account (default_prefix and default_prefix_domain_user in CONSTRUCT.md in conda/constructor at
// 3.18.0), micromamba 1's root prefix, ~/micromamba, and micromamba 2's, ~/.local/share/mamba or
// %APPDATA%\mamba on Windows (get_root_prefix in libmamba/src/api/configuration.cpp and
// user_data_dir in libmamba/src/util/environment.cpp at mamba 2.10.0). Each base and each
// environment in its envs directory are read.
func homeBases() []string { return homeBasesFor(runtime.GOOS) }

// homeBasesFor is homeBases for the operating system goos, so a test asserts the Windows locations
// on every host.
func homeBasesFor(goos string) []string {
	bases := []string{"anaconda3", "mambaforge", "micromamba", "miniconda3", "miniforge3",
		filepath.Join("opt", "anaconda3"), filepath.Join("opt", "miniconda3")}
	if goos == "windows" {
		for _, name := range []string{"anaconda3", "mambaforge", "miniconda3", "miniforge3"} {
			bases = append(bases, filepath.Join("AppData", "Local", name))
		}
		return append(bases, filepath.Join("AppData", "Roaming", "mamba"))
	}
	return append(bases, filepath.Join(".local", "share", "mamba"))
}

// homeEnvsDirs are directories of environments read in each home, relative to it: conda's
// envs directory in the home, ~/.conda/envs, and on Windows its envs directory in the user's
// local application data, %LOCALAPPDATA%\conda\conda\envs (mockable_context_envs_dirs in
// conda/base/context.py at 26.11.0, user_data_dir("conda", "conda") in platformdirs), and pixi
// global's, ~/.pixi/envs.
func homeEnvsDirs() []string { return homeEnvsDirsFor(runtime.GOOS) }

func homeEnvsDirsFor(goos string) []string {
	dirs := []string{filepath.Join(".conda", "envs"), filepath.Join(".pixi", "envs")}
	if goos == "windows" {
		dirs = append(dirs, filepath.Join("AppData", "Local", "conda", "conda", "envs"))
	}
	return dirs
}

// systemLocations returns the system locations read, and an error when they could not be
// determined. Tests replace it, as they cannot write below /opt.
var systemLocations = func() (root string, rels []string, err error) {
	return defaultSystemLocations(runtime.GOOS, programDataDir)
}

// defaultSystemLocations are the base installations read outside every home, a root and a path
// below it for each: the shell installers' fallback when HOME is unset, `/opt/<name>` with the
// installer's name lowercased (`${HOME:-/opt}/<name>` in constructor/shar.py in conda/constructor
// at 3.18.0), for Anaconda, Miniconda, Miniforge and Mambaforge, whose installer miniforge built
// for macOS and Linux until its deprecation (MINIFORGE_NAME in .github/workflows/ci.yml in
// conda-forge/miniforge at 24.9.2-0), and the Docker images' /opt/conda on Linux, and on macOS the
// Homebrew casks', `<prefix>/Caskroom/miniconda/base`, `<prefix>/Caskroom/miniforge/base` and
// `<prefix>/anaconda3` (Casks/m/miniconda.rb, Casks/m/miniforge.rb and Casks/a/anaconda.rb in
// Homebrew/homebrew-cask), for both Homebrew prefixes. On Windows they are the all-users
// defaults in the ProgramData known folder, see programDataLocations, which programData
// resolves. When it cannot, no location is read and the error is returned, so the system rows
// say the all-users installations were not read rather than list none.
func defaultSystemLocations(goos string, programData func() (string, error)) (root string,
	rels []string, err error) {
	switch goos {
	case "windows":
		dir, err := programData()
		if err != nil {
			return "", nil, err
		}
		root, rels := programDataLocations(dir)
		return root, rels, nil
	case "darwin":
		return "/", []string{"opt/anaconda3", "opt/mambaforge", "opt/miniconda3", "opt/miniforge3",
			"opt/homebrew/Caskroom/miniconda/base", "opt/homebrew/Caskroom/miniforge/base",
			"opt/homebrew/anaconda3", "usr/local/Caskroom/miniconda/base",
			"usr/local/Caskroom/miniforge/base", "usr/local/anaconda3"}, nil
	}
	return "/", []string{"opt/anaconda3", "opt/conda", "opt/mambaforge", "opt/miniconda3",
		"opt/miniforge3"}, nil
}

// programDataLocations splits the ProgramData known folder, such as `C:\ProgramData` or
// `D:\ProgramData`, into its drive's root and the all-users installation directories below it:
// the Windows installers' all-users default, `%ALLUSERSPROFILE%\<name>` with the installer's name
// lowercased (default_prefix_all_users in constructor/winexe.py in conda/constructor at 3.18.0),
// for Anaconda, Miniconda, Miniforge and Mambaforge, whose installer miniforge built for Windows
// until its deprecation (MINIFORGE_NAME in .github/workflows/ci.yml in conda-forge/miniforge at
// 24.9.2-0). A folder that is not a path on a drive, such as a UNC path, is not read, and nothing
// is returned.
func programDataLocations(dir string) (root string, rels []string) {
	if len(dir) < 3 || !windowsDrive(dir) || dir[2] != '\\' {
		return "", nil
	}
	below := strings.Trim(dir[3:], `\`)
	for _, name := range []string{"anaconda3", "mambaforge", "miniconda3", "miniforge3"} {
		if below == "" {
			rels = append(rels, name)
		} else {
			rels = append(rels, below+`\`+name)
		}
	}
	return dir[:3], rels
}

// systemOwnerOf is systemOwner, a variable so a test on Windows, whose files belong to the account
// running it rather than to LocalSystem or Administrators, can read a system location it wrote.
var systemOwnerOf = systemOwner

// seams are the storage checks the scan makes, a variable so tests can substitute them: a network
// mount and a cloud placeholder cannot be created in a test.
var seams = projectscan.DefaultSeams()

// scanner is the scan of each account's projects and home. It reads no file at a project root.
// generate gives each query a copy whose ProjectRows and HomeRows share that query's state, see
// query: a project's environments are listed by projectRows, and the home's by homeRows.
var scanner = projectscan.Scanner[condaEntry, struct{}, struct{}]{
	MaxRows:        maxRows,
	MaxOutputBytes: maxOutputBytes,
	Seams:          func() projectscan.Seams { return seams },
	Build:          func(devclients.Project, []struct{}) []row { return nil },
	Publish:        publish,
}

// environment is one environment to read: its path relative to the root the reads are made
// beneath, its absolute path, and how it was found. project is the recorded project's root for an
// environment pixi keeps in a project, which the scan reports as each row's project_path, and
// account the owner of the account its rows are published for, empty at a system location.
type environment struct {
	rel, abs, source, project, account string
}

// query is what one query's scan shares between an account's projects and home, and the output
// caps it shares with every account.
type query struct {
	// pathFilter is the query's project_path constraint, nil when it has none. osquery runs one scan
	// per path of an IN list, as project_path is not an OptimizedColumn, so it has several paths only
	// when `=` terms are joined with AND or another caller passes them.
	pathFilter map[string]struct{}
	// account is the home and owner the identities in read belong to, and read the environments
	// read for that account so far. The scan lists one account's projects and then its home, so
	// an environment pixi keeps in a project and environments.txt records is read once.
	// environments counts the candidates read for that account that were environments, across
	// its projects and its home, which maxEnvironmentsPerHome bounds, see readCandidates.
	account      string
	read         identities
	environments int
	// accountsRead is every environment read for any account, which the system scan does not read
	// again, so an environment at a system location that is also in a home, such as one whose home
	// is /opt, is listed once, for the account. accountPaths is the project_path of each row the
	// accounts returned, which generate sets before the system scan, so a named system path the
	// accounts answered is not also answered as having no rows.
	accountsRead identities
	accountPaths map[string]struct{}
	// accountNoRows is each named path pkg/projectscan answered for an account with
	// project_path_without_rows, which the system scan does not answer again with
	// system_path_without_rows.
	accountNoRows map[string]struct{}
	// homesRead is each home homeRows was called for, by homeKey, so a named path in a home whose
	// account's scan stopped before homeRows can be told from one homeRows answered.
	homesRead map[string]struct{}
	// ctx is the query's context, which tells a cancellation from the time budget running out.
	ctx context.Context
	// out is what the rows collected so far left of the output caps.
	out budget
}

// newQuery returns the state of a query whose project_path constraint is pathFilter. Only the named
// paths a published project_path can equal are kept, see publishableNamedPath, so a path the scan
// does not read for is neither opened nor answered with a system row carrying it.
func newQuery(pathFilter map[string]struct{}) *query {
	var kept map[string]struct{}
	if pathFilter != nil {
		kept = make(map[string]struct{}, len(pathFilter))
		for path := range pathFilter {
			if publishableNamedPath(path) {
				kept[path] = struct{}{}
			}
		}
	}
	return &query{pathFilter: kept,
		out: budget{rows: scanner.MaxRows, bytes: scanner.MaxOutputBytes}}
}

// publishableNamedPath reports whether a path a project_path constraint names is one pkg/projectscan
// reads for: absolute, clean, on Windows not starting with two separators, unchanged by redaction
// and no longer than devclients.MaxProjectPathLen (namedPathForm and DiscoverWithin in
// pkg/projectscan). pkg/projectscan answers each other named path itself, with no row for one
// redaction would change or that is too long, and project_path_not_published_form for the rest.
// A system row carrying such a path would publish what redaction exists to remove, or a second
// answer that contradicts that one.
func publishableNamedPath(path string) bool {
	doubleSeparator := runtime.GOOS == "windows" &&
		(strings.HasPrefix(path, `\\`) || strings.HasPrefix(path, "//"))
	return len(path) <= devclients.MaxProjectPathLen && filepath.IsAbs(path) &&
		filepath.Clean(path) == path && !doubleSeparator &&
		redact.Secret(redact.Path(path)) == path
}

// identities returns the environments read for the account whose home and owner are given,
// starting a new set when the scan moved on to another account.
func (q *query) identities(home, owner string) *identities {
	if key := home + "\x00" + owner; key != q.account {
		q.account, q.read, q.environments = key, identities{shared: &q.accountsRead}, 0
	}
	return &q.read
}

// wants reports whether the query asks about path, and wantsChildOf whether it asks about a
// directory in dir, so a location none of whose environments it names is not opened.
func (q *query) wants(path string) bool {
	_, named := q.pathFilter[path]
	return q.pathFilter == nil || named
}

func (q *query) wantsChildOf(dir string) bool {
	if q.pathFilter == nil {
		return true
	}
	for path := range q.pathFilter {
		if filepath.Dir(path) == dir {
			return true
		}
	}
	return false
}

// identities are the environment directories read, each compared by what the filesystem says it
// is, so a prefix written in two ways, such as in another case on a case-insensitive volume, is
// read once. A directory with a key, its device and inode, or on Windows its volume serial number
// and 128-bit file ID, is found in keys in one lookup, and one without, see identityKey, is compared
// with os.SameFile against each directory recorded. The directories without a key, in others, are
// at most the homes read as environments, so a directory with a key is compared against few.
// shared, when not nil, also records each directory recorded here, and inserted holds those this
// set was the first to record in shared, so forgetting one leaves another account's read in shared.
type identities struct {
	keys     map[[3]uint64]os.FileInfo
	others   []os.FileInfo
	shared   *identities
	inserted *identities
}

// directory is what identities compares of one directory: its information and, when identityKey
// gives one, its key.
type directory struct {
	info  os.FileInfo
	key   [3]uint64
	keyed bool
}

// count is the number of directories recorded, so a caller can tell whether a read recorded one.
func (ids *identities) count() int {
	return len(ids.keys) + len(ids.others)
}

// first reports whether dir is a directory not read before, and records it, in shared as well.
func (ids *identities) first(dir directory) bool {
	if !ids.record(dir) {
		return false
	}
	if ids.shared != nil && ids.shared.record(dir) {
		if ids.inserted == nil {
			ids.inserted = &identities{}
		}
		ids.inserted.record(dir)
	}
	return true
}

// forget removes dir, recorded by first, from ids, and from shared when first recorded it there,
// so a directory found at another path later is read. A directory another account's read
// recorded in shared first stays there, as that read is not undone.
func (ids *identities) forget(dir directory) {
	ids.remove(dir)
	if ids.shared != nil && ids.inserted != nil && ids.inserted.remove(dir) {
		ids.shared.remove(dir)
	}
}

// remove is forget without shared, and reports whether dir was recorded.
func (ids *identities) remove(dir directory) bool {
	if dir.keyed {
		_, seen := ids.keys[dir.key]
		delete(ids.keys, dir.key)
		return seen
	}
	for index, seen := range ids.others {
		if os.SameFile(seen, dir.info) {
			ids.others = append(ids.others[:index], ids.others[index+1:]...)
			return true
		}
	}
	return false
}

// same reports whether two directories are one, by key when both have one.
func (dir directory) same(other directory) bool {
	if dir.keyed && other.keyed {
		return dir.key == other.key
	}
	return os.SameFile(dir.info, other.info)
}

// record is first without shared.
func (ids *identities) record(dir directory) bool {
	if dir.keyed {
		if _, seen := ids.keys[dir.key]; seen {
			return false
		}
	} else {
		for _, seen := range ids.keys {
			if os.SameFile(seen, dir.info) {
				return false
			}
		}
	}
	for _, seen := range ids.others {
		if os.SameFile(seen, dir.info) {
			return false
		}
	}
	if !dir.keyed {
		ids.others = append(ids.others, dir.info)
		return true
	}
	if ids.keys == nil {
		ids.keys = make(map[[3]uint64]os.FileInfo)
	}
	ids.keys[dir.key] = dir.info
	return true
}

// budget is what is left of the output caps. Each package row collected is charged as it is
// listed, as it will be published, and the reads stop once one row past a cap was collected, so
// the scan that trims the rows to the caps sees that a cap was reached and reports it.
type budget struct{ rows, bytes int }

func (b *budget) full() bool { return b.rows < 0 || b.bytes < 0 }

// charge counts one listed row, published for the account owner names. The account's name, and
// on Windows the uid, which is the last part of the SID, are not known here, so they are left
// out, and so is the row's linked_by, which the history's second read can still withhold. A
// charge is never more than the scan's own measure of the row, so the reads stop only once the
// scan will also find a cap reached and report it.
func (b *budget) charge(r row, owner string) {
	r.Entry.LinkedBy = ""
	account := fsscan.UserHome{}
	if owner != "" && owner != (fsscan.UserHome{}).OwnerID() {
		account.ID = owner
		if runtime.GOOS != "windows" {
			account.UID = owner
		}
	}
	b.rows--
	b.bytes -= scanner.RowBytes(r, account)
}

// homeRows lists the packages of the environments in one home, in the order homeRows finds them:
// each base location and its envs directory, then ~/.conda/envs, ~/.pixi/envs and, on Windows,
// %LOCALAPPDATA%\conda\conda\envs, then the pixi environments in projects a project_path
// constraint names, see namedPixiDirs, then environments.txt. A prefix found twice, here or in one of
// the account's projects, is read once, under the first way it was found. A directory or file
// that could not be read is a finding row with the directory as project_path. A location none of
// whose environments a project_path constraint names is not opened, and an environment the
// constraint does not name is not counted against maxEnvironmentsPerHome. A stop for the time
// budget or a cancellation is reported at each named path it left unread, see namedStops.
func (q *query) homeRows(scope projectscan.HomeScope) []row {
	home := scope.Home
	if q.homesRead == nil {
		q.homesRead = make(map[string]struct{})
	}
	q.homesRead[homeKey(home, scope.Owner)] = struct{}{}
	read := q.identities(scope.Home, scope.Owner)
	// The scan moves on to another account after its home, so the next account starts afresh.
	defer func() { q.account, q.read, q.environments = "", identities{}, 0 }()
	var rows []row
	stopped := false
	cont := func() bool {
		stopped = stopped || !scope.Continue()
		return !stopped
	}
	// checked are the named paths found absent, or read in full with no row, before any stop, and
	// short the named environments a stop left incomplete. listRead is set once environments.txt
	// was read, or found absent or refused, so a named path it does not record is not an
	// environment this home has.
	checked, short := make(map[string]struct{}), make(map[string]struct{})
	listRead := false
	check := func(paths ...string) {
		for _, path := range paths {
			checked[path] = struct{}{}
		}
	}
	note := func(dir, sourceFile string, w projectscan.Warning) {
		rows = append(rows, row{ProjectPath: filepath.Join(home, dir), SourceFile: sourceFile,
			Warning: w})
	}
	// scope.Wanted accepts every directory when the query has no constraint, and the set then
	// takes none, so the cap is reported at the home.
	var wanted func(abs string) bool
	if q.pathFilter != nil {
		wanted = scope.Wanted
	}
	found := newEnvironmentSet(home, wanted)
	finish := func() []row {
		if !stopped {
			return rows
		}
		return append(rows, q.namedStops(home, rows, found, checked, short, listRead)...)
	}
	// unread notes a finding that left the directory envs unopened at each environment the
	// constraint names in it, as a row at envs is one the constraint does not keep, and records
	// each as found, so environments.txt does not open it either.
	unread := func(envs string, w projectscan.Warning) {
		for _, path := range q.namedIn(home, envs) {
			rel := filepath.Join(envs, filepath.Base(path))
			note(rel, "", w)
			found.skip(rel)
		}
	}
	for _, base := range homeBases() {
		envs := filepath.Join(base, envsDir)
		listEnvs := q.wantsChildOf(filepath.Join(home, envs))
		if !q.wants(filepath.Join(home, base)) && !listEnvs {
			continue
		}
		if !cont() {
			return finish()
		}
		readable, finding := probeDir(home, base, scope.Storage)
		if finding != nil {
			// Reported here, so the same prefix in environments.txt is not reported again.
			note(base, "", *finding)
			found.skip(base)
			unread(envs, *finding)
		} else if !readable {
			check(append(q.namedIn(home, envs), filepath.Join(home, base))...)
		}
		if !readable {
			continue
		}
		found.add(base, sourceHomeLocation)
		if !listEnvs {
			continue
		}
		if !cont() {
			return finish()
		}
		readable, finding = q.environmentsIn(home, envs, sourceHomeLocation, scope.Storage, found,
			note, cont)
		if finding != nil {
			unread(envs, *finding)
		} else if !readable {
			check(q.namedIn(home, envs)...)
		}
	}
	for _, dir := range homeEnvsDirs() {
		if !q.wantsChildOf(filepath.Join(home, dir)) {
			continue
		}
		if !cont() {
			return finish()
		}
		readable, finding := q.environmentsIn(home, dir, sourceHomeLocation, scope.Storage, found,
			note, cont)
		if finding != nil {
			unread(dir, *finding)
		} else if !readable {
			check(q.namedIn(home, dir)...)
		}
	}
	// A pixi environment the constraint names, `<project>/.pixi/envs/<name>` or
	// `<project>/.pixi/solve-group-envs/<group>`. pkg/projectscan takes a named path for a project
	// root and sets the project's root as each ProjectRows row's project_path, so a project read
	// that way would look for `.pixi/envs` inside the environment, and one that is a link is
	// skipped without a finding. The environment is read here instead, by name, with itself as
	// project_path, as the constraint keeps only a row carrying the path it names.
	for _, dir := range q.namedPixiDirs(home) {
		if !cont() {
			return finish()
		}
		readable, finding := q.environmentsIn(home, dir, sourceProject, scope.Storage, found,
			note, cont)
		if finding != nil {
			unread(dir, *finding)
		} else if !readable {
			check(q.namedIn(home, dir)...)
		}
	}
	if !cont() {
		return finish()
	}
	listed := filepath.Dir(environmentsListFile)
	// listUnread notes a finding that left environments.txt unread at ~/.conda, and, as a
	// project_path constraint does not keep a row there, at each path the constraint names in the
	// home that no location found and that was not found absent or read in full with no row, as
	// the list could record it as an environment, so it is not answered as having no rows. A
	// named ~/.conda has the finding at the list already.
	listUnread := func(w projectscan.Warning) {
		note(listed, environmentsListFile, w)
		for _, path := range sortedPaths(q.pathFilter) {
			rel, err := fsscan.ContainProjectPath(home, path, false)
			if err != nil || rel == listed || filepath.Join(home, rel) != path {
				continue
			}
			_, listedAt := found.seen[rel]
			_, done := checked[path]
			if !listedAt && !done {
				note(rel, environmentsListFile, w)
			}
		}
	}
	readable, finding := probeDir(home, listed, scope.Storage)
	if finding != nil {
		listUnread(*finding)
	}
	// A stop here ends the read, as before each other read, so the environments found are not
	// left out by the environment cap, which was not applied to them.
	if readable && !cont() {
		return finish()
	}
	if readable {
		data, err := fsscan.ReadProjectFile(home, listed, filepath.Base(environmentsListFile),
			seams.ReadOpts(projectscan.MaxListSize, scope.Owner))
		switch {
		case err == nil:
			outside, malformed := 0, 0
			prefixes, undecided := parseEnvironmentsList(data)
			if len(undecided) > 0 {
				q.undecidedLines(home, undecided, note)
			}
			for _, prefix := range prefixes {
				rel, containErr := fsscan.ContainProjectPath(home, prefix, false)
				switch {
				case errors.Is(containErr, fsscan.ErrNotContained):
					outside++
				case containErr != nil:
					malformed++
				default:
					// A named path found absent earlier, such as in an envs directory that was
					// not there yet, is probed again when the list queues it, so a stop before
					// that probe reports it unread rather than absent.
					if found.add(rel, sourceEnvironmentsList) {
						delete(checked, filepath.Join(home, rel))
					}
				}
			}
			if outside > 0 {
				note(listed, environmentsListFile,
					projectscan.Warning{Code: warnEnvironmentsOutsideHome, Count: outside})
			}
			if malformed > 0 {
				note(listed, environmentsListFile,
					projectscan.Warning{Code: warnEnvironmentsMalformed, Count: malformed})
			}
		case fsscan.ClassifyError(err) == fsscan.ClassAbsent, fsscan.IsNotDirectory(err):
		default:
			listUnread(readFailure(err, projectscan.MaxListSize))
		}
	}
	listRead = !stopped
	readCandidates(found, read, &q.environments, q.out.full, func(env environment) bool {
		env.account = scope.Owner
		environment, envStopped := environmentRows(home, scope.Owner, scope.Storage, env, cont,
			read, &q.out)
		rows = append(rows, environment...)
		if envStopped {
			short[env.abs] = struct{}{}
			return true
		}
		if len(environment) == 0 {
			check(env.abs)
		}
		return false
	})
	if found.truncated {
		capped := projectscan.Warning{Code: warnEnvironmentsTruncated, Limit: found.limit}
		if found.wanted == nil {
			rows = append(rows, row{ProjectPath: home, Warning: capped})
		}
		// With a constraint, a row at the home is one it does not keep, so each named
		// environment the cap left out is answered with the cap at its own path, as at the
		// system locations, not with the warning that it has no rows.
		for _, dropped := range found.dropped {
			rows = append(rows, row{ProjectPath: dropped.abs, Warning: projectscan.Warning{
				Code: warnEnvironmentsTruncated, Limit: dropped.limit}})
		}
	}
	return finish()
}

// namedPixiDirs returns the directories, relative to home and sorted, that hold an environment
// the query's constraint names as a project's pixi environment: a path in home whose parent is a
// `.pixi/envs` or `.pixi/solve-group-envs` directory, see pixiEnvironmentDirs, other than pixi
// global's `~/.pixi/envs`, which homeEnvsDirs lists. A query with no constraint gets none, as
// projectRows reads each recorded project's environments.
func (q *query) namedPixiDirs(home string) []string {
	if q.pathFilter == nil {
		return nil
	}
	pixiDirs := make(map[string]struct{}, len(pixiEnvironmentDirs))
	for _, dir := range pixiEnvironmentDirs {
		pixiDirs[dir] = struct{}{}
	}
	global := filepath.Join(".pixi", "envs")
	seen := make(map[string]struct{})
	var dirs []string
	for path := range q.pathFilter {
		rel, err := fsscan.ContainProjectPath(home, path, false)
		if err != nil || filepath.Join(home, rel) != path {
			continue
		}
		dir := filepath.Dir(rel)
		_, isPixi := pixiDirs[filepath.Join(filepath.Base(filepath.Dir(dir)), filepath.Base(dir))]
		if _, dup := seen[dir]; !isPixi || dup || dir == global {
			continue
		}
		seen[dir] = struct{}{}
		dirs = append(dirs, dir)
	}
	sort.Strings(dirs)
	return dirs
}

// undecidedLines notes the lines of environments.txt that conda and micromamba read as different
// prefixes, see parseEnvironmentsList, which are not read: one finding at the list with their
// count, and, as a project_path constraint does not keep a row at the list, the same finding at
// each prefix the constraint names that either tool reads from such a line, so a named
// environment is not answered as having no rows. A named ~/.conda has the finding at the list
// already.
func (q *query) undecidedLines(home string, undecided [][]string,
	note func(dir, sourceFile string, w projectscan.Warning)) {
	listed := filepath.Dir(environmentsListFile)
	note(listed, environmentsListFile,
		projectscan.Warning{Code: warnEnvironmentsUndecided, Count: len(undecided)})
	if q.pathFilter == nil {
		return
	}
	noted := map[string]struct{}{filepath.Join(home, listed): {}}
	for _, spellings := range undecided {
		for _, prefix := range spellings {
			rel, err := fsscan.ContainProjectPath(home, prefix, false)
			if err != nil {
				continue
			}
			abs := filepath.Join(home, rel)
			if _, seen := noted[abs]; seen || !q.wants(abs) {
				continue
			}
			noted[abs] = struct{}{}
			note(rel, environmentsListFile, projectscan.Warning{Code: warnEnvironmentsUndecided,
				Count: 1})
		}
	}
}

// namedStops returns a row with the stop finding, budget_exhausted_during_home or
// cancelled_during_home, at each path the constraint names in home that the stop left unread, as
// pkg/projectscan reports the stop with no project_path, which the constraint does not keep, and
// would otherwise answer such a path with project_path_without_rows. A path is unread unless it has
// a row, was found absent or read in full with no row, or is known to be no environment of the
// home, as environments.txt was read and no location found it. A named project root that
// pkg/projectscan read gets the finding too when the stop came before environments.txt was read,
// as that list could record it as an environment.
// A named environment the stop left incomplete gets the finding beside its rows, as at the system
// locations.
func (q *query) namedStops(home string, rows []row, found *environmentSet, checked,
	short map[string]struct{}, listRead bool) []row {
	if q.pathFilter == nil {
		return nil
	}
	code := q.homeStopCode()
	answered := make(map[string]struct{}, len(rows))
	for _, r := range rows {
		answered[r.ProjectPath] = struct{}{}
	}
	var stops []row
	for _, path := range sortedPaths(q.pathFilter) {
		rel, err := fsscan.ContainProjectPath(home, path, false)
		if err != nil || filepath.Join(home, rel) != path {
			continue
		}
		_, cut := short[path]
		_, has := answered[path]
		_, done := checked[path]
		_, listed := found.seen[rel]
		if !cut && (has || done || (listRead && !listed)) {
			continue
		}
		stops = append(stops, row{ProjectPath: path, Warning: projectscan.Warning{Code: code}})
	}
	return stops
}

// homeKey identifies an account's home by its path and the owner ID HomeScope states for it,
// fsscan.UserHome.OwnerID, so two accounts that share a home are told apart.
func homeKey(home, owner string) string {
	return home + "\x00" + owner
}

// stopsBeforeHome gives the stop finding, budget_exhausted_during_home or cancelled_during_home,
// in place of project_path_without_rows to each named path in a home whose account's scan
// pkg/projectscan stopped before homeRows was called, such as during a project's reads. That
// stop ends the account's scan, so nothing in the home, environments.txt included, was read, and
// pkg/projectscan answers each named path with no row as having none. A home homeRows read keeps
// what namedStops decided for it.
func (q *query) stopsBeforeHome(found []row) {
	if q.pathFilter == nil {
		return
	}
	stops := make(map[string]projectscan.Code)
	for _, r := range found {
		key := homeKey(r.Home, fsscan.UserHome{ID: r.UserID}.OwnerID())
		if _, read := q.homesRead[key]; read || r.ProjectPath != "" {
			continue
		}
		if r.Warning.Code == projectscan.WarnBudgetExhaustedInHome ||
			r.Warning.Code == projectscan.WarnCancelledInHome {
			stops[key] = r.Warning.Code
		}
	}
	for index := range found {
		r := &found[index]
		if !r.NamedPath || r.Warning.Code != projectscan.WarnNamedPathNoRows {
			continue
		}
		if code, stopped := stops[homeKey(r.Home, fsscan.UserHome{ID: r.UserID}.OwnerID())]; stopped {
			r.Warning = projectscan.Warning{Code: code}
		}
	}
}

// sortedPaths returns the paths in set, sorted, so findings at them come in the same order on
// every run.
func sortedPaths(set map[string]struct{}) []string {
	paths := make([]string, 0, len(set))
	for path := range set {
		paths = append(paths, path)
	}
	sort.Strings(paths)
	return paths
}

// homeStopCode is the finding pkg/projectscan reports for a stop part way through a home:
// cancelled_during_home when the query was cancelled, and budget_exhausted_during_home otherwise.
func (q *query) homeStopCode() projectscan.Code {
	if q.ctx != nil && q.ctx.Err() != nil {
		return projectscan.WarnCancelledInHome
	}
	return projectscan.WarnBudgetExhaustedInHome
}

// pixiEnvironmentDirs are the directories of environments pixi keeps in a project, relative to its
// root: .pixi/envs, one directory per environment the project's manifest defines, and
// .pixi/solve-group-envs, one directory per solve group, where pixi installs the environment of a
// group the manifest sets with solve-group (ENVIRONMENTS_DIR and SOLVE_GROUP_ENVIRONMENTS_DIR in
// crates/pixi_consts/src/consts.rs, Workspace::solve_group_environments_dir in
// crates/pixi_core/src/workspace/mod.rs and SolveGroup::dir in solve_group.rs at pixi v0.87.0).
var pixiEnvironmentDirs = []string{filepath.Join(".pixi", "envs"), filepath.Join(".pixi", "solve-group-envs")}

// inPixiEnvironmentsDir reports whether rel, relative to a home, is a directory in one of
// pixiEnvironmentDirs, a project's or pixi global's `~/.pixi/envs`.
func inPixiEnvironmentsDir(rel string) bool {
	dir := filepath.Dir(rel)
	parent := filepath.Join(filepath.Base(filepath.Dir(dir)), filepath.Base(dir))
	for _, envs := range pixiEnvironmentDirs {
		if parent == envs {
			return true
		}
	}
	return false
}

// projectRows lists the packages of the environments pixi keeps in a project's .pixi/envs and
// .pixi/solve-group-envs, see pixiEnvironmentDirs. An environment pixi was configured to keep
// outside the project, with its detached-environments setting, is not read. A path a project_path
// constraint names that is itself in a pixi environments directory is no project: homeRows reads
// it as an environment, see namedPixiDirs, so it lists nothing here, and a `.pixi/envs` inside it,
// which a scan with no constraint does not read, is not read either.
func (q *query) projectRows(scope projectscan.ProjectScope, _ []struct{}) []row {
	project := scope.Project
	if q.pathFilter != nil && inPixiEnvironmentsDir(project.Rel) {
		return nil
	}
	home := scope.Home
	read := q.identities(scope.Home, scope.Owner)
	var rows []row
	note := func(_, sourceFile string, w projectscan.Warning) {
		rows = append(rows, row{SourceFile: sourceFile, Warning: w})
	}
	// pkg/projectscan reports a stop with no project_path, which a project_path constraint does
	// not keep, so with a constraint the stop finding is added here too, where the scan sets the
	// project's root as its project_path, beside any rows the stop left incomplete, rather than
	// leaving the project answered with project_path_without_rows or with no finding.
	stop := func() []row {
		if q.pathFilter != nil {
			rows = append(rows, row{Warning: projectscan.Warning{Code: q.homeStopCode()}})
		}
		return rows
	}
	// The environment cap is shared across the project's directories and the account, so once it
	// left a candidate out it is reported once for the project, whose root both findings would
	// carry. Once the output caps are reached, the next directory is not probed or listed, as the
	// reads stop there.
	capped := false
	for _, envs := range pixiEnvironmentDirs {
		if q.out.full() {
			break
		}
		if !scope.Continue() {
			return stop()
		}
		dir := filepath.Join(project.Rel, envs)
		found := newEnvironmentSet(home, nil)
		if listEnvironments(home, dir, sourceProject, scope.Storage, found, note, scope.Continue) {
			return stop()
		}
		stopped := false
		readCandidates(found, read, &q.environments, q.out.full, func(env environment) bool {
			env.project, env.account = project.Abs, scope.Owner
			var environment []row
			environment, stopped = environmentRows(home, scope.Owner, scope.Storage, env,
				scope.Continue, read, &q.out)
			rows = append(rows, environment...)
			return stopped
		})
		if found.truncated && !capped {
			capped = true
			note(dir, "", projectscan.Warning{Code: warnEnvironmentsTruncated, Limit: found.limit})
		}
		if stopped {
			return stop()
		}
	}
	// pkg/projectscan checks the budget once more after ProjectRows returns, marks the project's
	// rows incomplete and ends the account's scan, with its stop finding at no project_path. A
	// stop during the last read above, such as the probe of an absent .pixi/solve-group-envs,
	// which no check above saw, is checked here, so the project gets the stop finding at its own
	// path too, and a named home environment probed as a project is not left with
	// project_path_without_rows when the stop keeps homeRows from reading it.
	if !scope.Continue() {
		return stop()
	}
	return rows
}

// environmentSet is the candidate environments found in one location, each once, in the order
// found, up to maxEnvironmentCandidates, of those wanted accepts. Which of them are environments
// is decided as each is read, and readCandidates stops once maxEnvironmentsPerHome were.
type environmentSet struct {
	root         string
	wanted       func(abs string) bool
	seen         map[string]struct{}
	environments []environment
	truncated    bool
	// limit is the cap that left candidates out, for the truncation finding:
	// maxEnvironmentsPerHome when reading stopped there, as the candidates past it are left out
	// whatever the candidate cap left out besides, and otherwise maxEnvironmentCandidates.
	limit int64
	// dropped are the candidates wanted accepted and a cap left out, each once, with the cap that
	// left each out, kept only when wanted is not nil, as each is then a path the query names.
	dropped []droppedEnvironment
}

// droppedEnvironment is a candidate a cap left out, by its absolute path, and that cap.
type droppedEnvironment struct {
	abs   string
	limit int64
}

// newEnvironmentSet returns an empty set below root. wanted, when not nil, picks the environments
// a project_path constraint names, and the others are neither recorded nor counted.
func newEnvironmentSet(root string, wanted func(abs string) bool) *environmentSet {
	return &environmentSet{root: root, wanted: wanted, seen: make(map[string]struct{})}
}

// add records the environment at rel, below the set's root, unless it was found already or is
// not wanted, and reports whether it was queued to be read.
func (set *environmentSet) add(rel, source string) bool {
	abs := filepath.Join(set.root, rel)
	if set.wanted != nil && !set.wanted(abs) {
		return false
	}
	// Compared by the path's exact text: two spellings of one directory are read once by its
	// identity, see identities, and two directories whose names differ only in case, which a
	// case-sensitive directory on Windows or macOS can hold, are each read.
	if _, seen := set.seen[rel]; seen {
		return false
	}
	if len(set.environments) >= maxEnvironmentCandidates {
		set.truncated = true
		if set.limit == 0 {
			set.limit = maxEnvironmentCandidates
		}
		if set.wanted != nil {
			set.seen[rel] = struct{}{}
			set.dropped = append(set.dropped, droppedEnvironment{abs, maxEnvironmentCandidates})
		}
		return false
	}
	set.seen[rel] = struct{}{}
	set.environments = append(set.environments, environment{rel: rel, abs: abs, source: source})
	return true
}

// leaveOut records the candidates rest as left out by maxEnvironmentsPerHome, unread. Whether each
// is an environment is not known, as it is not opened, so the set is truncated whenever any is
// left.
func (set *environmentSet) leaveOut(rest []environment) {
	if len(rest) == 0 {
		return
	}
	set.truncated, set.limit = true, maxEnvironmentsPerHome
	if set.wanted != nil {
		for _, env := range rest {
			set.dropped = append(set.dropped, droppedEnvironment{env.abs, maxEnvironmentsPerHome})
		}
	}
}

// readCandidates calls read for each candidate in found, in order, until read reports a stop or
// full reports that the output caps are reached, or identified, the count of candidates that were
// environments, recorded in ids as read finds each, reaches maxEnvironmentsPerHome, and leaves the
// rest out, see leaveOut. A candidate that ids already held, or that is absent or has no
// conda-meta, is not counted. An account's projects and home share one count, the query's, so the
// cap bounds the environments read for the account across all of them, and each system location
// has its own.
func readCandidates(found *environmentSet, ids *identities, identified *int, full func() bool,
	read func(env environment) (stopped bool)) {
	for index, env := range found.environments {
		if *identified >= maxEnvironmentsPerHome {
			found.leaveOut(found.environments[index:])
			return
		}
		if full() {
			return
		}
		before := ids.count()
		if read(env) {
			return
		}
		if ids.count() > before {
			*identified++
		}
	}
}

// skip records rel, below the set's root, as found, without listing it, for a directory a finding
// was already reported about.
func (set *environmentSet) skip(rel string) {
	set.seen[rel] = struct{}{}
}

// namedIn returns the paths the query's constraint names in dir, relative to root, sorted, so the
// environment cap leaves out the same ones on every run.
func (q *query) namedIn(root, dir string) []string {
	var named []string
	for path := range q.pathFilter {
		if filepath.Dir(path) == filepath.Join(root, dir) {
			named = append(named, path)
		}
	}
	sort.Strings(named)
	return named
}

// environmentsIn adds the environments in dir, relative to root, to found. A query without a
// project_path constraint lists dir, see listEnvironments. One with a constraint adds each
// environment the constraint names in dir by name, once dir passed probeDir's storage checks,
// without listing it, so an environment past maxEnvironmentDirs is read, and one that is a link,
// which the listing leaves out, is refused as itself. readable reports whether dir was opened,
// and finding is what stopped it from being opened, which the caller reports at each named
// environment, as the constraint does not keep a row at dir. Without a constraint, cont is checked
// after the probe and before the listing, and a stop there returns readable with no finding, so
// the caller does not take dir for absent and its own next check reports the stop.
func (q *query) environmentsIn(root, dir, source string, storage fsscan.ErrClass,
	found *environmentSet, note func(dir, sourceFile string, w projectscan.Warning),
	cont func() bool) (readable bool, finding *projectscan.Warning) {
	if q.pathFilter == nil {
		listEnvironments(root, dir, source, storage, found, note, cont)
		return true, nil
	}
	readable, finding = probeDir(root, dir, storage)
	if !readable {
		return false, finding
	}
	for _, path := range q.namedIn(root, dir) {
		found.add(filepath.Join(dir, filepath.Base(path)), source)
	}
	return true, nil
}

// listEnvironments adds each directory in dir, relative to root, as an environment, once dir
// passed probeDir's storage checks. An entry that is a symbolic link, a directory stored
// elsewhere, a listing that failed and one longer than maxEnvironmentDirs are each a finding about
// dir. An absent dir is silent. cont is checked after the probe, and stopped reports a stop
// before the listing, which leaves dir unlisted.
func listEnvironments(root, dir, source string, storage fsscan.ErrClass, found *environmentSet,
	note func(dir, sourceFile string, w projectscan.Warning), cont func() bool) (stopped bool) {
	readable, finding := probeDir(root, dir, storage)
	if finding != nil {
		note(dir, "", *finding)
	}
	if !readable {
		return false
	}
	if !cont() {
		return true
	}
	names, links, truncated, err := fsscan.ListSubdirNames(root, dir, maxEnvironmentDirs)
	if err != nil {
		note(dir, "", readFailure(err, 0))
		return false
	}
	if links > 0 {
		note(dir, "", projectscan.Warning{Code: projectscan.WarnSourceLinkRefused, Count: links})
	}
	if truncated {
		note(dir, "", projectscan.Warning{Code: warnEnvironmentsTruncated, Limit: maxEnvironmentDirs})
	}
	for _, name := range names {
		found.add(filepath.Join(dir, name), source)
	}
	return false
}

// probeDir opens a directory, relative to root, before anything in it is listed or read, and
// reports whether it can be read. An absent directory, or a path through a regular file, is
// silent. One a cloud storage provider stores, or on a network or userspace filesystem root is not
// on, is a finding and not read, so nothing is downloaded or read over the network, and so is a
// symbolic link, which is refused, and one that could not be opened.
func probeDir(root, rel string, storage fsscan.ErrClass) (bool, *projectscan.Warning) {
	readable, _, finding := probeDirKind(root, rel, storage)
	return readable, finding
}

// probeDirKind is probeDir, and also reports whether rel, or a component on the way to it, is
// there and not a directory.
func probeDirKind(root, rel string, storage fsscan.ErrClass) (readable, notDirectory bool,
	finding *projectscan.Warning) {
	if seams.UnderCloudStorage(rel) {
		return false, false, &projectscan.Warning{Code: warnEnvironmentElsewhere,
			Class: fsscan.ClassCloudPlaceholder}
	}
	probe := seams.ProbeProject(root, rel)
	switch class := fsscan.ClassifyError(probe); {
	case fsscan.IsNotDirectory(probe):
		return false, true, nil
	case class == fsscan.ClassAbsent:
		return false, false, nil
	case class == fsscan.ClassNone, class == storage:
		return true, false, nil
	case class == fsscan.ClassCloudPlaceholder, class == fsscan.ClassNetworkFilesystem,
		class == fsscan.ClassUserspaceFilesystem:
		return false, false, &projectscan.Warning{Code: warnEnvironmentElsewhere, Class: class}
	}
	failure := readFailure(probe, 0)
	return false, false, &failure
}

// readFailure is the finding for a directory or file that exists and was not read: a symbolic
// link this scan does not follow, content a cloud storage provider stores, or another failure as
// a project's source file reports it. maxSize is the limit a file larger than it exceeded.
func readFailure(err error, maxSize int64) projectscan.Warning {
	switch fsscan.ClassifyError(err) {
	case fsscan.ClassRefusedPath:
		return projectscan.Warning{Code: projectscan.WarnSourceLinkRefused}
	case fsscan.ClassCloudPlaceholder:
		return projectscan.Warning{Code: projectscan.WarnSourceCloudPlaceholder}
	}
	if failure, report := projectscan.ReadFailure(err, maxSize); report {
		return failure
	}
	return projectscan.Warning{Code: projectscan.WarnSourceUnreadable,
		Class: fsscan.ClassifyError(err)}
}

// absent reports whether err says a file or directory is not there.
func absent(err error) bool {
	return fsscan.ClassifyError(err) == fsscan.ClassAbsent || fsscan.IsNotDirectory(err)
}

// directoryIdentity returns what the filesystem says the directory at rel, below root, is, opened
// with symbolic links refused. rel is "." for an environment whose prefix is root itself, such as
// a home environments.txt records, which has no component to open beneath root. probeDir opened
// root then with its symbolic link refused, and root is opened again here with openRootDir, which
// refuses a symbolic link swapped in since rather than following it, and never blocks on a FIFO.
// A refusal is returned, so it is reported as a refused link and the environment is not read.
func directoryIdentity(root, rel string) (directory, error) {
	var dir *os.File
	var err error
	if filepath.Clean(rel) == "." {
		dir, err = openRootDir(root)
	} else {
		dir, err = fsscan.OpenBeneath(root, rel)
	}
	if err != nil {
		return directory{}, err
	}
	defer func() { _ = dir.Close() }()
	info, err := dir.Stat()
	if err != nil {
		return directory{}, err
	}
	key, keyed := identityKey(dir, info)
	return directory{info: info, key: key, keyed: keyed}, nil
}

// reopened opens the directory at rel, below root, again and compares it with first. replaced is
// true when it is gone, no longer a directory, a symbolic link refused in its place, or another
// directory. Any other error, such as a denial after its permissions changed, leaves whether it is
// the directory first opened undecided, and failure is that error's finding, so the read is
// reported as unconfirmed rather than as a replacement.
func reopened(root, rel string, first directory) (replaced bool, failure *projectscan.Warning) {
	again, err := directoryIdentity(root, rel)
	switch {
	case err == nil:
		// OpenBeneath opens a regular file without error, and a file put in place of a removed
		// directory can reuse its inode, so it is replaced when it is no directory, whatever its
		// identity.
		return !again.info.IsDir() || !first.same(again), nil
	case absent(err), fsscan.ClassifyError(err) == fsscan.ClassRefusedPath,
		errors.Is(err, fsscan.ErrNotRegular):
		// openRootDir gives ErrNotRegular for a root that is no longer a directory, so it is a
		// replacement, as a regular file below root is.
		return true, nil
	}
	warning := readFailure(err, 0)
	return false, &warning
}

// metaRead is what one read of a file in conda-meta gave: its bytes, that it is absent, or the
// reason it failed.
type metaRead struct {
	data   []byte
	absent bool
	failed projectscan.Warning
}

// readOf is the metaRead of a read that returned data and err.
func readOf(data []byte, err error) metaRead {
	switch {
	case err == nil:
		return metaRead{data: data}
	case absent(err):
		return metaRead{absent: true}
	}
	return metaRead{failed: readFailure(err, 0)}
}

// recordContent is the length and SHA-256 digest of a file's bytes as they were parsed, and the
// information of the descriptor they were read from, stated before the read, or nil.
type recordContent struct {
	size int64
	sum  [sha256.Size]byte
	info os.FileInfo
}

// contentOf is the recordContent of data, read from a descriptor whose information was info.
func contentOf(data []byte, info os.FileInfo) recordContent {
	return recordContent{size: int64(len(data)), sum: sha256.Sum256(data), info: info}
}

// readStated reads the file name in metaRel, below root, with fsscan.ReadProjectFile and opts, and
// also returns the information of the descriptor the bytes were read from, stated on that open
// file before a byte was read, through the CloudPlaceholder check fsscan makes on it, which then
// makes the check opts chose. The information is nil when the read failed before that check or
// the file could not be stated.
func readStated(root, metaRel, name string, opts fsscan.ReadOpts) ([]byte, os.FileInfo, error) {
	var info os.FileInfo
	placeholder := opts.CloudPlaceholder
	if placeholder == nil {
		placeholder = fsscan.IsCloudPlaceholder
	}
	opts.CloudPlaceholder = func(file *os.File) (bool, error) {
		info = nil
		if stated, err := file.Stat(); err == nil {
			info = stated
		}
		return placeholder(file)
	}
	data, err := fsscan.ReadProjectFile(root, metaRel, name, opts)
	if readClosed != nil {
		readClosed(name)
	}
	return data, info, err
}

// readClosed is nil in production. A test sets it to change the fixture once readStated or
// checkedModTime closed the file name, a record or the history, rather than from the
// CloudPlaceholder check while it is open, as Windows refuses to rename a directory holding an
// open file.
var readClosed func(name string)

// errContentChanged is a file that no longer holds the bytes parsed, which is not a refusal.
var errContentChanged = errors.New("conda_packages: the file no longer holds the bytes parsed")

// checkedModTime returns the modification time of the file at rel below root, a record or the
// history, when the open file holds the bytes parsed, content, or why it does not give one. The
// bytes were read by an earlier open, so the file at rel now may be another one, such as an older
// record a rollback restored under the same name, and its time says nothing about the file the
// bytes came from. The file is opened with links refused at every component, and refused, before
// a byte is read, for what fsscan.ReadProjectFile with seams.ReadOpts refuses: a path below a
// cloud storage provider's folder, a file that is not regular, has more than one link, belongs to
// an account other than owner or a privileged one, is on a userspace filesystem, see
// descriptorRefusal, or is a cloud placeholder, whose read could fetch it. Such a refusal is
// returned, so the caller counts it as a read failure, as it would for the first read. The open
// file is then read again and compared with content, and its time is taken from that open file,
// before and after the read, so the time is that of a file holding the bytes parsed. A file that
// differs in length, bytes or time gives errContentChanged. So does one that is not the file the
// bytes were first read from, by os.SameFile, or whose time differs from that file's as stated on
// the first read's descriptor, or a first read that stated none, so a byte-identical copy with
// another time, such as an older record a rollback restored, never lends its time to the bytes
// read from the file it replaced.
func checkedModTime(root, rel, owner string, content recordContent) (time.Time, error) {
	if seams.UnderCloudStorage(rel) {
		return time.Time{}, fsscan.ErrCloudPlaceholder
	}
	file, err := fsscan.OpenBeneath(root, rel)
	if err != nil {
		return time.Time{}, err
	}
	defer func() {
		_ = file.Close()
		if readClosed != nil {
			readClosed(filepath.Base(rel))
		}
	}()
	placeholder := seams.CloudPlaceholder
	if placeholder == nil {
		placeholder = fsscan.IsCloudPlaceholder
	}
	if cloud, err := placeholder(file); err == nil && cloud {
		return time.Time{}, fsscan.ErrCloudPlaceholder
	}
	before, err := file.Stat()
	if err != nil {
		return time.Time{}, err
	}
	if !before.Mode().IsRegular() {
		return time.Time{}, fsscan.ErrNotRegular
	}
	if err := descriptorRefusal(file, before, owner); err != nil {
		return time.Time{}, err
	}
	if before.Size() != content.size || content.info == nil || !os.SameFile(content.info, before) ||
		!before.ModTime().Equal(content.info.ModTime()) {
		return time.Time{}, errContentChanged
	}
	digest := sha256.New()
	read, err := io.Copy(digest, io.LimitReader(file, content.size+1))
	if err != nil {
		return time.Time{}, err
	}
	if read != content.size || !bytes.Equal(digest.Sum(nil), content.sum[:]) {
		return time.Time{}, errContentChanged
	}
	after, err := file.Stat()
	if err != nil {
		return time.Time{}, err
	}
	if !after.ModTime().Equal(before.ModTime()) {
		return time.Time{}, errContentChanged
	}
	return before.ModTime(), nil
}

// timeRefusal reports whether err, from checkedModTime, is a refusal or a failure to count as the
// read failure it is, rather than a file that changed or went away meanwhile.
func timeRefusal(err error) bool {
	return err != nil && !errors.Is(err, errContentChanged) && !absent(err)
}

// equal reports whether two reads of one file gave the same result.
func (read metaRead) equal(other metaRead) bool {
	return read.absent == other.absent && read.failed == other.failed &&
		bytes.Equal(read.data, other.data)
}

// historyUnchanged reports whether the history and pixi's marker in metaRel read as they first
// did, history and marker. cont is checked before each read, and stopped reports a stop, which
// decides nothing about the files.
func historyUnchanged(root, metaRel, owner string, history, marker metaRead,
	cont func() bool) (unchanged, stopped bool) {
	if !cont() {
		return false, true
	}
	data, err := fsscan.ReadProjectFile(root, metaRel, filepath.Base(historyFile),
		seams.ReadOpts(maxHistorySize, owner))
	if !history.equal(readOf(data, err)) {
		return false, false
	}
	if !cont() {
		return false, true
	}
	data, err = fsscan.ReadProjectFile(root, metaRel, pixiMarker, seams.ReadOpts(maxMarkerSize, owner))
	return marker.equal(readOf(data, err)), false
}

// environmentRows lists the packages of one environment, root being the home or system root its
// path is relative to and owner the account each file must belong to. A directory with no
// conda-meta is no environment and lists nothing, and one read already, which read records, lists
// nothing again. The environment and its conda-meta each pass probeDir's storage checks before
// they are opened. Each record that is listed is a row, charged to out, and what was left out is
// one finding row each: a record that could not be read is counted by why, and one parseRecord
// did not list by its outcome. The rows are complete when there is no finding, no two records
// state one package name, and neither the scan nor the output caps stopped the reads. cont is
// checked before each listing and read, and stopped reports a stop, which leaves the rows read so
// far incomplete. Once out is full no further record is read, and the rows are incomplete.
func environmentRows(root, owner string, storage fsscan.ErrClass, env environment,
	cont func() bool, read *identities, out *budget) (rows []row, stopped bool) {
	diag := func(sourceFile string, w projectscan.Warning) row {
		return row{ProjectPath: env.abs, SourceFile: sourceFile,
			Entry: condaEntry{Environment: env.abs, Source: env.source}, Warning: w}
	}
	if !cont() {
		return nil, true
	}
	readable, finding := probeDir(root, env.rel, storage)
	if finding != nil {
		return []row{diag("", *finding)}, false
	}
	if !readable {
		return nil, false
	}
	if !cont() {
		return nil, true
	}
	identity, err := directoryIdentity(root, env.rel)
	switch {
	case absent(err):
		return nil, false
	case err != nil:
		return []row{diag("", readFailure(err, 0))}, false
	}
	metaRel := filepath.Join(env.rel, condaMetaDir)
	if !cont() {
		return nil, true
	}
	// conda reads a prefix whose conda-meta lexists, and os.scandir then raises for one that is
	// not a directory (PrefixData.load in conda/core/prefix_data.py at 26.11.0), so a conda-meta
	// that is a file is a finding rather than no environment.
	readable, notDirectory, finding := probeDirKind(root, metaRel, storage)
	if !readable && finding == nil && !notDirectory {
		return nil, false
	}
	// Recorded only once conda-meta is there, so a directory that is no environment is not kept,
	// and before a finding about conda-meta, so an environment found twice is reported once.
	if !read.first(identity) {
		return nil, false
	}
	// leave ends the read before the records with the rows given, once the directory is opened
	// again, as at the end of the read below: when it is not the one first opened, it was moved
	// or replaced after its identity was recorded, so the identity is forgotten, and the
	// directory is read at the path it moved to, and the finding is added. A stop leaves the
	// identity recorded, with the stop as the reason.
	leave := func(rows []row) ([]row, bool) {
		if !cont() {
			return rows, true
		}
		switch replaced, failure := reopened(root, env.rel, identity); {
		case failure != nil:
			rows = append(rows, diag("", *failure))
		case replaced:
			read.forget(identity)
			rows = append(rows, diag("", projectscan.Warning{Code: warnEnvironmentReplaced}))
		}
		return rows, false
	}
	switch {
	case finding != nil:
		return leave([]row{diag(condaMetaDir, *finding)})
	case notDirectory:
		return leave([]row{diag(condaMetaDir, projectscan.Warning{Code: projectscan.WarnSourceUnreadable,
			Class: fsscan.ClassNotRegular})})
	}
	if !cont() {
		return nil, true
	}
	// conda-meta was there when it was probed, so finding it gone, or no longer a directory, when
	// it is opened for its identity or listed means a package was unlinked meanwhile, as when the
	// environment is removed, and the environment is not read as one with no packages. Its
	// identity is taken before the first listing and compared in the final check, so a conda-meta
	// replaced part way through the reads, such as one a restore put in its place with the same
	// record names, is not taken for the one listed.
	gone := func() ([]row, bool) {
		return leave([]row{diag(condaMetaDir, projectscan.Warning{Code: warnRecordsChanged, Count: 1})})
	}
	metaIdentity, err := directoryIdentity(root, metaRel)
	switch {
	case absent(err):
		return gone()
	case err != nil:
		return leave([]row{diag(condaMetaDir, readFailure(err, 0))})
	case !metaIdentity.info.IsDir():
		return gone()
	}
	if !cont() {
		return nil, true
	}
	// ListDirNamesUnder returns ErrNotRegular only for a path it opened that is not a directory,
	// such as a conda-meta replaced by a regular file since it was opened for its identity.
	names, truncated, err := fsscan.ListDirNamesCapped(root, metaRel, maxMetaEntries)
	if err != nil && !errors.Is(err, fsscan.ErrNotRegular) {
		return leave([]row{diag(condaMetaDir, readFailure(err, 0))})
	}
	if names == nil {
		return gone()
	}
	var findings []row
	if truncated {
		findings = append(findings, diag(condaMetaDir,
			projectscan.Warning{Code: warnEntriesTruncated, Limit: maxMetaEntries}))
	}
	records := recordNames(names)
	if len(records) > maxRecordsPerEnvironment {
		records = records[:maxRecordsPerEnvironment]
		findings = append(findings, diag(condaMetaDir,
			projectscan.Warning{Code: warnEntriesTruncated, Limit: maxRecordsPerEnvironment}))
	}
	// The history and pixi's marker are opened by name rather than looked for in the listing,
	// which stops at maxMetaEntries in the order the directory returns its entries. A stop keeps
	// the findings collected so far, as the loop over the records does.
	if !cont() {
		return findings, true
	}
	var history historyResult
	historyRead := false
	data, historyInfo, readErr := readStated(root, metaRel, filepath.Base(historyFile),
		seams.ReadOpts(maxHistorySize, owner))
	historyFirst := readOf(data, readErr)
	switch {
	case readErr == nil:
		history = parseHistory(data)
		historyRead = !history.undecided
		if history.undecided {
			findings = append(findings, diag(historyFile,
				projectscan.Warning{Code: warnHistoryUndecided}))
		}
	case absent(readErr):
	default:
		findings = append(findings, diag(historyFile, readFailure(readErr, maxHistorySize)))
	}
	if !cont() {
		return findings, true
	}
	// pixi is a marker that is pixi's EnvironmentFile, which leaves linked_by empty, see below. A
	// marker that is there and was not read, or that pixiMarkerValid does not accept, is a
	// finding, and leaves linked_by empty rather than taken from the history, as the environment
	// may be pixi's.
	pixi, markerUndecided := false, false
	data, readErr = fsscan.ReadProjectFile(root, metaRel, pixiMarker,
		seams.ReadOpts(maxMarkerSize, owner))
	markerFirst := readOf(data, readErr)
	switch {
	case readErr == nil:
		pixi = pixiMarkerValid(data)
		if !pixi {
			markerUndecided = true
			findings = append(findings, diag(pixiMarkerFile,
				projectscan.Warning{Code: warnPixiMarkerUndecided}))
		}
	case absent(readErr):
	default:
		markerUndecided = true
		findings = append(findings, diag(pixiMarkerFile, readFailure(readErr, maxMarkerSize)))
	}
	// pixi's marker never establishes pixi as the tool that linked a package. pixi rewrites
	// conda-meta/history with a line that is no revision after each update, erasing the revisions
	// conda or a mamba wrote, and rattler's installer keeps an installed record that matches the
	// lock file (create_history_file after install_pixi_environment in update_prefix_conda,
	// crates/pixi_core/src/environment/conda_prefix.rs and conda_metadata.rs at pixi v0.87.0).
	// So a package conda linked into a pixi environment, such as with `--force-reinstall`, is
	// kept by pixi's next update, and nothing in the environment, its records' or the history's
	// modification times included, tells it from one pixi linked. A marked environment's
	// linked_by is empty, as for any environment whose ledger does not establish the tool, and
	// not counted.
	// versionUnknown counts the listed packages whose linked_by the history leaves empty because
	// their revision, or a later one, states a conda version neither conda nor libmamba writes. A
	// history read in full that does not establish the tool for any other reason leaves linked_by
	// empty and is no finding, as nothing was left unread: see parseHistory, and
	// historyNamesRecord for a line that does not spell the record's channel and subdir.
	versionUnknown := 0
	linkedBy := func(entry condaEntry, urlDir string) string {
		switch {
		case !pixi && !markerUndecided && historyRead:
			dist := entry.Name + "-" + entry.Version + "-" + entry.Build
			if history.versionUnknown[dist] {
				versionUnknown++
			}
			tool := history.linkedBy[dist]
			text, stated := history.channel[dist]
			if tool != "" && (!stated ||
				!historyNamesRecord(text, entry.Channel, entry.Subdir, urlDir, history.libmamba[dist])) {
				return ""
			}
			return tool
		}
		return ""
	}
	projectPath := env.abs
	if env.project != "" {
		projectPath = env.project
	}
	var listed []condaEntry
	// contents holds what was parsed for each listed record, by record file, so its time is taken
	// from a file holding those bytes, see checkedModTime, and the records are checked again for
	// those bytes before the rows are complete.
	contents := make(map[string]recordContent)
	// undecided counts the listed records conda may refuse, a finding like any other count, so
	// no row of the environment is complete, as conda may not list any of them.
	undecided := 0
	outcomes := make(map[recordOutcome]int)
	droppedValues, vanished, subdirMissing, channelMissing, scriptsUndecided := 0, 0, 0, 0, 0
	capped := false
	failures := make(map[projectscan.Warning]int)
	for _, name := range records {
		if !cont() {
			stopped = true
			break
		}
		if out.full() {
			capped = true
			break
		}
		data, recordInfo, readErr := readStated(root, metaRel, name,
			seams.ReadOpts(maxRecordSize, owner))
		if readErr != nil {
			// A record removed since the listing was unlinked meanwhile, and this query does not
			// list that package, so the environment is not complete.
			if fsscan.ClassifyError(readErr) == fsscan.ClassAbsent {
				vanished++
			} else {
				failures[readFailure(readErr, maxRecordSize)]++
			}
			continue
		}
		parsed := parseRecord(name, data)
		if parsed.outcome == recordUndecoded {
			// Counted with the listed records conda may refuse, as conda may read it.
			undecided++
			continue
		}
		if parsed.outcome != recordListed {
			outcomes[parsed.outcome]++
			continue
		}
		droppedValues += parsed.droppedValues
		if parsed.subdirMissing {
			subdirMissing++
		}
		if parsed.channelMissing {
			channelMissing++
		}
		if parsed.linkScriptsUndecided {
			scriptsUndecided++
		}
		if parsed.undecided {
			undecided++
		}
		parsed.entry.Environment, parsed.entry.Source = env.abs, env.source
		parsed.entry.LinkedBy = linkedBy(parsed.entry, parsed.urlDir)
		contents[name] = contentOf(data, recordInfo)
		out.charge(row{Home: root, ProjectPath: projectPath, Entry: parsed.entry}, env.account)
		listed = append(listed, parsed.entry)
	}
	// The history and the marker are read again once the records are, and when either read differs
	// from the first, the history was appended to or the environment was replaced, such as removed
	// and created again by another tool, meanwhile, so the records may not be the ones the first
	// reads were about. Each linked_by is then withheld rather than taken from another state of
	// the environment, and every listed package is counted, one with no linked_by included, as the
	// line that would establish its tool may be the one appended. An environment with pixi's
	// marker is not read again, as its linked_by is empty whatever the history says, nor is one
	// whose history or marker is a finding already. A stop before or
	// between the second reads leaves the rows incomplete, with the stop as the reason, and
	// withholds each linked_by, which was not read again.
	historyChanged, attributed := 0, 0
	for _, entry := range listed {
		if entry.LinkedBy != "" {
			attributed++
		}
	}
	// conda and libmamba write a package's record before they append the revision that links it
	// (the record action group runs before the register group, which holds UpdateHistoryAction,
	// in conda/core/link.py at 26.11.0), and a revision that relinks a package without changing
	// its dist, such as `--force-reinstall`, writes the record again with the same file name. So
	// a record modified later than the history is one whose revision may not be written yet, and
	// the history does not establish who linked it. The history is stated before it is read
	// again, so a revision appended after the second read is never taken for one that covers a
	// record, and each attributed record is stated after that, its linked_by withheld when it was
	// modified later than the history, which is no finding, as in an environment copied without
	// its modification times. A record with the same time as the history is withheld too: file systems keep coarse times,
	// such as Linux's, taken from a clock that advances once a scheduler tick, and FAT's, two
	// seconds apart, so a record written just after the history was can have the history's time.
	// The record's time, and the history's, is that of a file holding the bytes parsed, opened
	// with the refusals of the first read, see checkedModTime. A refusal is counted as a read
	// failure, a history that changed or is gone in conda_history_changed, and a record that did
	// in conda_records_changed. A stop leaves the rest withheld, with the stop as the reason.
	recordsRewritten := 0
	if len(listed) > 0 && !pixi && !markerUndecided && (historyRead || historyFirst.absent) {
		historyTime, historyStated, historyRewritten := time.Time{}, false, false
		if attributed == 0 {
			// No time is needed, as no linked_by is confirmed with it.
		} else if cont() {
			var err error
			historyTime, err = checkedModTime(root, filepath.Join(metaRel, filepath.Base(historyFile)),
				owner, contentOf(historyFirst.data, historyInfo))
			historyStated = err == nil
			if timeRefusal(err) {
				failures[readFailure(err, maxHistorySize)]++
			} else {
				historyRewritten = err != nil
			}
		} else {
			stopped = true
		}
		unchanged, recheckStopped := false, true
		if !stopped {
			unchanged, recheckStopped = historyUnchanged(root, metaRel, owner, historyFirst,
				markerFirst, cont)
		}
		if recheckStopped {
			stopped = true
		} else if !unchanged || historyRewritten {
			historyChanged = len(listed)
		}
		for index := range listed {
			switch {
			case listed[index].LinkedBy == "":
			case !unchanged || !historyStated:
				listed[index].LinkedBy = ""
			case !cont():
				stopped = true
				listed[index].LinkedBy = ""
			default:
				recordTime, err := checkedModTime(root,
					filepath.Join(metaRel, listed[index].RecordFile), owner,
					contents[listed[index].RecordFile])
				if timeRefusal(err) {
					failures[readFailure(err, maxRecordSize)]++
				} else if err != nil {
					recordsRewritten++
				}
				if err != nil || !recordTime.Before(historyTime) {
					listed[index].LinkedBy = ""
				}
			}
		}
	}
	// conda keeps one record per package name, the one PrefixData.load reads last in the order
	// os.scandir returns the directory's entries (conda/core/prefix_data.py at 26.11.0), which
	// this table cannot know, so each record of a name stated twice is listed and none is
	// complete.
	perName := make(map[string]int)
	for _, entry := range listed {
		perName[entry.Name]++
	}
	sameName := 0
	for _, count := range perName {
		if count > 1 {
			sameName += count
		}
	}
	// A count about the history's lines names conda-meta/history, and one about the records, or
	// about both the history and the marker, as conda_history_changed is, names conda-meta.
	for _, counted := range []struct {
		code   warnCode
		count  int
		source string
	}{{warnRecordsIgnored, outcomes[recordIgnored], condaMetaDir},
		{warnRecordsUnparsed, outcomes[recordUnparsed], condaMetaDir},
		{warnRecordsUnsupported, outcomes[recordUnsupported], condaMetaDir},
		{warnRecordsUndecided, undecided, condaMetaDir},
		{warnEntriesDropped, outcomes[recordDropped], condaMetaDir},
		{warnRecordsSameName, sameName, condaMetaDir}, {warnRecordsVanished, vanished, condaMetaDir},
		{warnValuesDropped, droppedValues, condaMetaDir},
		{warnSubdirNotStated, subdirMissing, condaMetaDir},
		{warnChannelNotStated, channelMissing, condaMetaDir},
		{warnLinkScriptsUndecided, scriptsUndecided, condaMetaDir},
		{warnHistoryVersionUnknown, versionUnknown, historyFile},
		{warnHistoryChanged, historyChanged, condaMetaDir},
		{warnRecordsChanged, recordsRewritten, condaMetaDir}} {
		if counted.count > 0 {
			findings = append(findings, diag(counted.source,
				projectscan.Warning{Code: counted.code, Count: counted.count}))
		}
	}
	for _, failure := range countedFailures(failures) {
		findings = append(findings, diag(condaMetaDir, failure))
	}
	// The record names are listed again once nothing else leaves the environment incomplete, and
	// when they differ from the first listing, a package was linked or unlinked meanwhile, such
	// as a record conda wrote after the first listing, which this scan did not read. The rows
	// are then incomplete, and the names added or removed are counted. A conda-meta gone or no
	// longer a directory at the second listing, which lists no names, is counted as one change,
	// as the first listing's names may be none. So is a conda-meta that is not the directory
	// whose identity was taken before the first listing, or that could not be opened again, as
	// the records read may come from two directories, each with the same names, and each
	// linked_by is then withheld, as the history it came from may be the other one's. A stop before
	// the second listing leaves them incomplete with the stop as the reason.
	//
	// Before that, each listed record is opened again and compared with the bytes parsed, see
	// checkedModTime, as the second listing finds only names added or removed, and a record
	// written again under its name meanwhile, such as by a relink of the same dist, would leave
	// the rows read before it describing another state of the environment than those read after
	// it. A record that no longer holds the bytes parsed, or is gone, is counted in
	// conda_records_changed, and one refused as the first read would refuse it is counted as that
	// read failure. A stop before or between those reads leaves the rows incomplete, with the stop
	// as the reason.
	if len(findings) == 0 && !stopped && !capped {
		rewritten := 0
		refused := make(map[projectscan.Warning]int)
		for _, entry := range listed {
			if !cont() {
				stopped = true
				break
			}
			_, err := checkedModTime(root, filepath.Join(metaRel, entry.RecordFile), owner,
				contents[entry.RecordFile])
			switch {
			case timeRefusal(err):
				refused[readFailure(err, maxRecordSize)]++
			case err != nil:
				rewritten++
			}
		}
		if rewritten > 0 {
			findings = append(findings, diag(condaMetaDir,
				projectscan.Warning{Code: warnRecordsChanged, Count: rewritten}))
		}
		for _, failure := range countedFailures(refused) {
			findings = append(findings, diag(condaMetaDir, failure))
		}
	}
	// withholdLinkedBy empties each linked_by still held and counts them in conda_history_changed,
	// for a read whose environment directory or conda-meta is not confirmed to be the one the
	// history came from.
	withholdLinkedBy := func() {
		withheld := 0
		for index := range listed {
			if listed[index].LinkedBy != "" {
				listed[index].LinkedBy = ""
				withheld++
			}
		}
		if withheld > 0 {
			findings = append(findings, diag(condaMetaDir,
				projectscan.Warning{Code: warnHistoryChanged, Count: withheld}))
		}
	}
	metaConfirmed := false
	if len(findings) == 0 && !stopped && !capped {
		if !cont() {
			stopped = true
		} else if again, againTruncated, err := fsscan.ListDirNamesCapped(root, metaRel,
			maxMetaEntries); err != nil && !errors.Is(err, fsscan.ErrNotRegular) {
			findings = append(findings, diag(condaMetaDir, readFailure(err, 0)))
		} else if again == nil {
			// Gone, or no longer a directory, is one change, as for the first listing.
			findings = append(findings, diag(condaMetaDir,
				projectscan.Warning{Code: warnRecordsChanged, Count: 1}))
		} else if changed := namesChanged(records, recordNames(again)); changed > 0 || againTruncated {
			findings = append(findings, diag(condaMetaDir,
				projectscan.Warning{Code: warnRecordsChanged, Count: max(changed, 1)}))
		} else if !cont() {
			stopped = true
		} else if replaced, failure := reopened(root, metaRel, metaIdentity); failure != nil {
			findings = append(findings, diag(condaMetaDir, *failure))
			withholdLinkedBy()
		} else if replaced {
			findings = append(findings, diag(condaMetaDir,
				projectscan.Warning{Code: warnRecordsChanged, Count: 1}))
			withholdLinkedBy()
		} else {
			metaConfirmed = true
		}
	}
	// A read that did not reach the identity check above, as another finding, a changed second
	// listing or the output cap left it incomplete, has not confirmed that conda-meta is the
	// directory the history came from. When a linked_by is still held, conda-meta is opened again,
	// and when it is not that directory, or can't be opened, each linked_by is withheld and
	// counted in conda_history_changed. The rows are already incomplete, so that count is the only
	// finding added. A stop leaves the rows incomplete with the stop as the reason.
	if !metaConfirmed && !stopped && slices.ContainsFunc(listed, func(entry condaEntry) bool {
		return entry.LinkedBy != ""
	}) {
		if !cont() {
			stopped = true
		} else if replaced, failure := reopened(root, metaRel, metaIdentity); replaced || failure != nil {
			withholdLinkedBy()
		}
	}
	// The environment's identity was recorded before its conda-meta was read by path, so a
	// directory moved away meanwhile, with another put in its place, would have its identity
	// recorded for what was read from the other one, and be skipped where it was found next. The
	// directory is opened again once the reads are done, and when it is not the one first opened,
	// the rows are incomplete, with a finding, and the first identity is forgotten, so the
	// directory is read at the path it moved to. Each linked_by still held is then withheld and
	// counted in conda_history_changed, as the history it came from may be another directory's.
	// A directory that can't be opened again for another reason, see reopened, gets that read
	// failure instead, keeps its identity, and has its linked_by withheld the same way. A stop leaves the identity recorded and the rows incomplete, with the stop as the reason.
	if !stopped {
		if !cont() {
			stopped = true
		} else if replaced, failure := reopened(root, env.rel, identity); replaced || failure != nil {
			// A directory that can't be opened again is not confirmed to be the one read, so its
			// linked_by is withheld as for a replaced one, but its identity is kept, as nothing
			// says it moved.
			if failure != nil {
				findings = append(findings, diag("", *failure))
			} else {
				read.forget(identity)
				findings = append(findings, diag("", projectscan.Warning{Code: warnEnvironmentReplaced}))
			}
			withholdLinkedBy()
		}
	}
	// A stop at any check above, the final directory checks included, leaves the directories the
	// history came from unconfirmed, so each linked_by still held is withheld, with the stop as
	// the reason.
	if stopped {
		for index := range listed {
			listed[index].LinkedBy = ""
		}
	}
	complete := len(findings) == 0 && !stopped && !capped
	rows = make([]row, 0, len(listed)+len(findings))
	for _, entry := range listed {
		rows = append(rows, row{ProjectPath: env.abs, Entry: entry,
			ScanComplete: complete})
	}
	return append(rows, findings...), stopped
}

// countedFailures returns each read failure in failures with its count, sorted by code and then
// reason, so the row order is the same on every run.
func countedFailures(failures map[projectscan.Warning]int) []projectscan.Warning {
	kinds := make([]projectscan.Warning, 0, len(failures))
	for failure, count := range failures {
		failure.Count = count
		kinds = append(kinds, failure)
	}
	sort.Slice(kinds, func(i, j int) bool {
		if kinds[i].Code != kinds[j].Code {
			return kinds[i].Code < kinds[j].Code
		}
		return kinds[i].Class < kinds[j].Class
	})
	return kinds
}

// recordNames returns the names in a conda-meta listing that conda reads as package records:
// those ending in `.json` that do not start with `._` (PrefixData.load in
// conda/core/prefix_data.py at 26.11.0).
func recordNames(names []string) []string {
	var records []string
	for _, name := range names {
		if strings.HasSuffix(name, ".json") && !strings.HasPrefix(name, "._") {
			records = append(records, name)
		}
	}
	return records
}

// namesChanged counts the names in one of two sorted listings and not the other.
func namesChanged(first, second []string) int {
	changed, index, other := 0, 0, 0
	for index < len(first) || other < len(second) {
		switch {
		case other == len(second) || (index < len(first) && first[index] < second[other]):
			changed++
			index++
		case index == len(first) || second[other] < first[index]:
			changed++
			other++
		default:
			index++
			other++
		}
	}
	return changed
}

// systemRows lists the packages of the environments at the system locations, with no user, and
// the paths a project_path constraint names that it answers for, keyed by absolute path. Each base
// location and each environment in its envs directory is read, within remaining and the time
// budget deadline ends. A base none of whose environments a project_path constraint names is not
// opened, and the constraint narrows the environments read to those it names. Each file must
// belong to the base location's owner, or to root, see systemOwner. Each named path at a system
// location, a base or a directory in its envs directory, gets at least one row: its own rows, or
// else the findings about its base, the stop or the cap that left it unread, or
// warnSystemPathNoRows, each carrying the path as the query wrote it.
func (q *query) systemRows(ctx context.Context, deadline time.Time,
	remaining projectscan.Limits) (rows []row, answered map[string]struct{}) {
	root, rels, locationsErr := systemLocations()
	if locationsErr != nil {
		// The all-users installations were not looked for, which is a finding, not an absence.
		rows = append(rows, row{Warning: projectscan.Warning{Code: warnSystemLocationsUnresolved}})
	}
	out := budget{rows: remaining.Rows, bytes: remaining.Bytes}
	// Seeded with every environment the accounts read, which is listed for its account.
	ids := &q.accountsRead
	stopped := false
	cont := func() bool {
		stopped = stopped || !fsscan.BudgetRemains(ctx, deadline)
		return !stopped
	}
	note := func(dir, sourceFile string, w projectscan.Warning) {
		rows = append(rows, row{Home: root, ProjectPath: filepath.Join(root, dir),
			SourceFile: sourceFile, Warning: w})
	}
	// reasons are the findings that left a named path unread, keyed by absolute path: a finding
	// that stopped a base location from being read, under the base, which applies to the base and
	// to each directory in its envs directory, and the environment cap, under each named
	// environment it left out. A finding about the envs directory's listing, such as a sibling
	// that is a refused link, does not stop a named environment from being read, as each is read
	// by name, and is not one of them.
	reasons := make(map[string][]row)
	noteBase := func(base string, w projectscan.Warning) {
		abs := filepath.Join(root, base)
		reasons[abs] = append(reasons[abs], row{Home: root, Warning: w})
		if q.wants(abs) {
			note(base, "", w)
		}
	}
	// checked are the named paths the scan found absent, or read in full with no row, so a stop or
	// a cap reached later is not their answer: a base location that is absent, and each named
	// environment in its envs directory, each named environment in an absent envs directory, and
	// each environment that listed nothing and was not stopped.
	checked := make(map[string]struct{})
	// short are the environments whose rows the stop left incomplete, or the caps trimmed, keyed
	// by absolute path, with which of the two did, so a named one that has rows also gets the
	// finding of that stop or cap at its path, and not one that did not affect it.
	short := make(map[string]shortBy)
	checkBase := func(base string) {
		checked[filepath.Join(root, base)] = struct{}{}
		for _, path := range q.namedIn(root, filepath.Join(base, envsDir)) {
			checked[path] = struct{}{}
		}
	}
	for _, base := range rels {
		envs := filepath.Join(base, envsDir)
		listEnvs := q.wantsChildOf(filepath.Join(root, envs))
		if !q.wants(filepath.Join(root, base)) && !listEnvs {
			continue
		}
		if out.full() || !cont() {
			break
		}
		readable, finding := probeDir(root, base, fsscan.ClassNone)
		if finding != nil {
			noteBase(base, *finding)
		} else if !readable {
			checkBase(base)
		}
		if !readable || !cont() {
			continue
		}
		owner, present, err := systemOwnerOf(root, base)
		if err != nil {
			noteBase(base, readFailure(err, 0))
		} else if !present {
			checkBase(base)
		}
		if !present {
			continue
		}
		found := newEnvironmentSet(root, q.wants)
		found.add(base, sourceSystemLocation)
		if listEnvs && cont() {
			// A finding that left envs unopened is the answer for each environment the constraint
			// names in it, which is not opened, and an absent envs leaves each of them checked.
			readable, finding := q.environmentsIn(root, envs, sourceSystemLocation,
				fsscan.ClassNone, found, note, cont)
			for _, path := range q.namedIn(root, envs) {
				switch {
				case finding != nil:
					reasons[path] = append(reasons[path], row{Home: root, Warning: *finding})
				case !readable:
					checked[path] = struct{}{}
				}
			}
		}
		identified := 0
		readCandidates(found, ids, &identified, out.full, func(env environment) bool {
			environment, envStopped := environmentRows(root, owner, fsscan.ClassNone, env, cont,
				ids, &out)
			if len(environment) == 0 && !envStopped {
				checked[env.abs] = struct{}{}
			}
			for index := range environment {
				environment[index].Home = root
			}
			rows = append(rows, environment...)
			if envStopped {
				short[env.abs] |= shortByStop
			}
			return envStopped
		})
		if found.truncated {
			capped := projectscan.Warning{Code: warnEnvironmentsTruncated, Limit: found.limit}
			// With a constraint, a row at envs is one it may not name, or names as a path nothing
			// was read for, so the cap is reported only at each named path it left out.
			if q.pathFilter == nil {
				note(envs, "", capped)
			}
			// Each named path a cap left out is answered with the cap.
			for _, dropped := range found.dropped {
				if _, named := q.pathFilter[dropped.abs]; named {
					reasons[dropped.abs] = append(reasons[dropped.abs], row{Home: root,
						Warning: projectscan.Warning{Code: warnEnvironmentsTruncated,
							Limit: dropped.limit}})
				}
			}
		}
	}
	if stopped {
		code := warnSystemBudgetExhausted
		if ctx.Err() != nil {
			code = warnSystemCancelled
		}
		rows = append(rows, row{Home: root, Warning: projectscan.Warning{Code: code}})
	}
	kept, trimmed := keepWithin(rows, remaining)
	for path := range trimmed {
		short[path] |= shortByCap
	}
	return q.answerNamedSystemPaths(kept, root, rels, reasons, checked, short)
}

// shortBy says what left an environment's rows incomplete in the system scan: the time budget or
// cancellation, the output caps, or both.
type shortBy uint8

const (
	shortByStop shortBy = 1 << iota
	shortByCap
)

// answerNamedSystemPaths returns rows with a row for each path the constraint names at a system
// location that no row has as its project_path, and the named paths at a system location, which
// the system rows answer instead of the warning that a path is in no scanned home. Such a path
// gets the findings in reasons that left it or its base location unread, or else, unless it is in
// checked, the finding that left it unread, or else warnSystemPathNoRows, unless an account
// answered it with project_path_without_rows, which says the same. The finding that left a path
// unread is the stop or cap that left the environment's rows incomplete when it was read and
// none of its rows were kept, and otherwise the stop when there was one, as the reads end at the
// stop and nothing is read after it, or else the cap. A named path that has rows and is in short, an environment the stop
// or a cap left incomplete, also gets the finding of the stop or cap that did, which otherwise
// has no project_path the constraint keeps.
func (q *query) answerNamedSystemPaths(rows []row, root string, rels []string,
	reasons map[string][]row, checked map[string]struct{},
	short map[string]shortBy) ([]row, map[string]struct{}) {
	answered := make(map[string]struct{})
	if q.pathFilter == nil {
		return rows, answered
	}
	withRows := make(map[string]struct{}, len(q.accountPaths))
	for path := range q.accountPaths {
		withRows[path] = struct{}{}
	}
	var stops, caps []row
	for _, r := range rows {
		withRows[r.ProjectPath] = struct{}{}
		switch r.Warning.Code {
		case warnSystemBudgetExhausted, warnSystemCancelled:
			stops = append(stops, r)
		case warnSystemRowLimit, warnSystemOutputSize:
			caps = append(caps, r)
		}
	}
	paths := make([]string, 0, len(q.pathFilter))
	for path := range q.pathFilter {
		paths = append(paths, path)
	}
	sort.Strings(paths)
	for _, path := range paths {
		base := ""
		for _, rel := range rels {
			abs := filepath.Join(root, rel)
			if path == abs || filepath.Dir(path) == filepath.Join(abs, envsDir) {
				base = abs
				break
			}
		}
		if base == "" {
			continue
		}
		answered[path] = struct{}{}
		var cut []row
		if short[path]&shortByStop != 0 {
			cut = append(cut, stops...)
		}
		if short[path]&shortByCap != 0 {
			cut = append(cut, caps...)
		}
		if _, has := withRows[path]; has {
			for _, reason := range cut {
				reason.ProjectPath, reason.NamedPath = path, true
				rows = append(rows, reason)
			}
			continue
		}
		unread := append([]row(nil), reasons[path]...)
		if path != base {
			unread = append(unread, reasons[base]...)
		}
		if _, done := checked[path]; len(unread) == 0 && !done {
			switch {
			case len(cut) > 0:
				// Read, and every row the stop or a cap left was trimmed.
				unread = cut
			case len(stops) > 0:
				unread = stops
			default:
				unread = caps
			}
		}
		if len(unread) == 0 {
			// An account whose home holds the path answered it with project_path_without_rows
			// already, which says the same, so only a finding the system scan adds is reported.
			if _, said := q.accountNoRows[path]; said {
				continue
			}
			unread = []row{{Home: root, Warning: projectscan.Warning{Code: warnSystemPathNoRows}}}
		}
		for _, reason := range unread {
			reason.ProjectPath, reason.NamedPath = path, true
			rows = append(rows, reason)
		}
	}
	return rows, answered
}

// keepWithin returns rows with every finding and the listed rows that fit remaining, in order,
// stopping at the first that does not, and a finding for the limit it met. The kept rows of the
// environment the limit stopped in are marked incomplete. trimmed are the environments, by
// absolute path, that lost a listed row.
func keepWithin(rows []row, remaining projectscan.Limits) (kept []row, trimmed map[string]struct{}) {
	kept = make([]row, 0, len(rows))
	trimmed = make(map[string]struct{})
	cut, byRows, byBytes := "", false, false
	for _, r := range rows {
		if r.Entry.Listed() {
			if cut != "" {
				trimmed[r.Entry.Environment] = struct{}{}
				continue
			}
			size := scanner.RowBytes(r, fsscan.UserHome{})
			if remaining.Rows <= 0 || size > remaining.Bytes {
				cut, byRows, byBytes = r.Entry.Environment, remaining.Rows <= 0, size > remaining.Bytes
				trimmed[cut] = struct{}{}
				continue
			}
			remaining.Rows--
			remaining.Bytes -= size
		}
		kept = append(kept, r)
	}
	if cut == "" {
		return kept, trimmed
	}
	for index := range kept {
		if kept[index].Entry.Environment == cut {
			kept[index].ScanComplete = false
		}
	}
	root, _, _ := systemLocations()
	if byRows {
		kept = append(kept, row{Home: root,
			Warning: projectscan.Warning{Code: warnSystemRowLimit, Limit: int64(scanner.MaxRows)}})
	}
	if byBytes {
		kept = append(kept, row{Home: root,
			Warning: projectscan.Warning{Code: warnSystemOutputSize,
				Limit: int64(scanner.MaxOutputBytes)}})
	}
	return kept, trimmed
}
