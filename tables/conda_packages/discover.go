package conda_packages

import (
	"context"
	"errors"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"time"

	"github.com/macadmins/osquery-extension/pkg/devclients"
	"github.com/macadmins/osquery-extension/pkg/fsscan"
	"github.com/macadmins/osquery-extension/pkg/projectscan"
)

// Discovery finds conda environments without walking a directory tree, at three kinds of place:
//
//   - In each account's home: the prefixes conda and libmamba record in ~/.conda/environments.txt,
//     the default locations of the conda installers and of micromamba, and the environments in
//     each of their envs directories, in ~/.conda/envs and in pixi global's ~/.pixi/envs.
//   - In each project a developer client recorded, as the other package tables find projects:
//     the environments pixi keeps in .pixi/envs. A prefix conda or micromamba created in a project,
//     such as the .conda one VS Code creates, is in environments.txt and is read from there.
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
	maxMetaEntries           = 20000
	maxRecordsPerEnvironment = 10000
	// maxEnvironmentDirs bounds the entries read in one envs directory.
	maxEnvironmentDirs = 1000
	// maxEnvironmentsPerHome bounds the environments read in one home, across every location.
	maxEnvironmentsPerHome = 500
	// maxRows bounds the package rows one query returns across every account and the system
	// locations, and maxOutputBytes their bytes, so a host where users control many environments
	// cannot grow the extension's memory without limit. A row takes about 700 bytes.
	maxRows        = 100000
	maxOutputBytes = 64 << 20
)

// homeBases are the base installations read in each home, relative to it: where the Miniconda,
// Anaconda, Miniforge and Mambaforge installers put one by default for a single user, `~/<name>`
// from the shell installers and `~/opt/<name>` from a package installer built with
// `default_location_pkg: opt` (CONSTRUCT.md in conda/constructor at 3.18.0), micromamba 1's root
// prefix, ~/micromamba, and micromamba 2's, ~/.local/share/mamba or %APPDATA%\mamba on Windows
// (get_root_prefix in libmamba/src/api/configuration.cpp and user_data_dir in
// libmamba/src/util/environment.cpp at mamba 2.10.0). Each base and each environment in its envs
// directory are read.
func homeBases() []string {
	bases := []string{"anaconda3", "mambaforge", "micromamba", "miniconda3", "miniforge3",
		filepath.Join("opt", "anaconda3"), filepath.Join("opt", "miniconda3")}
	if runtime.GOOS == "windows" {
		return append(bases, filepath.Join("AppData", "Roaming", "mamba"))
	}
	return append(bases, filepath.Join(".local", "share", "mamba"))
}

// homeEnvsDirs are directories of environments read in each home, relative to it: conda's
// envs directory in the home, ~/.conda/envs (context.envs_dirs in conda/base/context.py at
// 26.11.0), and pixi global's, ~/.pixi/envs.
func homeEnvsDirs() []string {
	return []string{filepath.Join(".conda", "envs"), filepath.Join(".pixi", "envs")}
}

// systemLocations returns the system locations read. Tests replace it, as they cannot write
// below /opt.
var systemLocations = defaultSystemLocations

// defaultSystemLocations are the base installations read outside every home, a root and a path
// below it for each: the installers' all-users defaults, `/opt/<name>` (CONSTRUCT.md in
// conda/constructor at 3.18.0) and the Docker images' /opt/conda on Linux, and on macOS the
// Homebrew casks', `<prefix>/Caskroom/miniconda/base`, `<prefix>/Caskroom/miniforge/base` and
// `<prefix>/anaconda3` (Casks/m/miniconda.rb, Casks/m/miniforge.rb and Casks/a/anaconda.rb in
// Homebrew/homebrew-cask), for both Homebrew prefixes. On Windows they are the all-users
// defaults under C:\ProgramData.
func defaultSystemLocations() (root string, rels []string) {
	switch runtime.GOOS {
	case "windows":
		return `C:\`, []string{`ProgramData\anaconda3`, `ProgramData\miniconda3`,
			`ProgramData\miniforge3`}
	case "darwin":
		return "/", []string{"opt/anaconda3", "opt/miniconda3", "opt/miniforge3",
			"opt/homebrew/Caskroom/miniconda/base", "opt/homebrew/Caskroom/miniforge/base",
			"opt/homebrew/anaconda3", "usr/local/Caskroom/miniconda/base",
			"usr/local/Caskroom/miniforge/base", "usr/local/anaconda3"}
	}
	return "/", []string{"opt/anaconda3", "opt/conda", "opt/miniconda3", "opt/miniforge3"}
}

// seams are the storage checks the scan makes, a variable so tests can substitute them: a network
// mount and a cloud placeholder cannot be created in a test.
var seams = projectscan.DefaultSeams()

// scanner is the scan of each account's projects and home. It reads no file at a project root:
// a project's environments are listed by projectRows, and the home's by homeRows.
var scanner = projectscan.Scanner[condaEntry, struct{}, struct{}]{
	MaxRows:        maxRows,
	MaxOutputBytes: maxOutputBytes,
	Seams:          func() projectscan.Seams { return seams },
	Build:          func(devclients.Project, []struct{}) []row { return nil },
	Publish:        publish,
	ProjectRows:    projectRows,
	HomeRows:       homeRows,
}

// environment is one environment to read: its path relative to the root the reads are made
// beneath, its absolute path, and how it was found.
type environment struct {
	rel, abs, source string
}

// homeRows lists the packages of the environments in one home, in the order homeRows finds them:
// each base location and its envs directory, then ~/.conda/envs and ~/.pixi/envs, then
// environments.txt. A prefix found twice is read once, under the first way it was found. A
// directory or file that could not be read is a finding row with the directory as project_path.
func homeRows(scope projectscan.HomeScope) []row {
	home := scope.Home
	var rows []row
	note := func(dir, sourceFile string, w projectscan.Warning) {
		rows = append(rows, row{ProjectPath: filepath.Join(home, dir), SourceFile: sourceFile,
			Warning: w})
	}
	found := newEnvironmentSet(home)
	for _, base := range homeBases() {
		if !scope.Continue() {
			return rows
		}
		readable, finding := probeDir(home, base, scope.Storage)
		if finding != nil {
			note(base, "", *finding)
		}
		if !readable {
			continue
		}
		found.add(base, sourceHomeLocation)
		if !scope.Continue() {
			return rows
		}
		listEnvironments(home, filepath.Join(base, envsDir), sourceHomeLocation, found, note)
	}
	for _, dir := range homeEnvsDirs() {
		if !scope.Continue() {
			return rows
		}
		if readable, finding := probeDir(home, dir, scope.Storage); finding != nil {
			note(dir, "", *finding)
		} else if readable {
			if !scope.Continue() {
				return rows
			}
			listEnvironments(home, dir, sourceHomeLocation, found, note)
		}
	}
	if !scope.Continue() {
		return rows
	}
	listed := filepath.Dir(environmentsListFile)
	data, err := fsscan.ReadProjectFile(home, listed, filepath.Base(environmentsListFile),
		seams.ReadOpts(projectscan.MaxListSize, scope.Owner))
	switch {
	case err == nil:
		outside, malformed := 0, 0
		for _, prefix := range parseEnvironmentsList(data) {
			rel, containErr := fsscan.ContainProjectPath(home, prefix, false)
			switch {
			case errors.Is(containErr, fsscan.ErrNotContained):
				outside++
			case containErr != nil:
				malformed++
			default:
				found.add(rel, sourceEnvironmentsList)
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
		note(listed, environmentsListFile, readFailure(err, projectscan.MaxListSize))
	}
	if found.truncated {
		rows = append(rows, row{ProjectPath: home, Warning: projectscan.Warning{
			Code: warnEnvironmentsTruncated, Limit: maxEnvironmentsPerHome}})
	}
	for _, env := range found.environments {
		if !scope.Wanted(env.abs) {
			continue
		}
		read, stopped := environmentRows(home, scope.Owner, scope.Storage, env, scope.Continue)
		rows = append(rows, read...)
		if stopped {
			break
		}
	}
	return rows
}

// projectRows lists the packages of the environments pixi keeps in a project's .pixi/envs, one
// directory per environment the project's manifest defines (ENVIRONMENTS_DIR in
// crates/pixi_consts/src/consts.rs at pixi v0.87.0). An environment pixi was configured to keep
// outside the project, with its detached-environments setting, is not read.
func projectRows(scope projectscan.HomeScope, project devclients.Project) []row {
	home := scope.Home
	var rows []row
	note := func(_, sourceFile string, w projectscan.Warning) {
		rows = append(rows, row{SourceFile: sourceFile, Warning: w})
	}
	dir := filepath.Join(project.Rel, ".pixi", "envs")
	if !scope.Continue() {
		return nil
	}
	readable, finding := probeDir(home, dir, scope.Storage)
	if finding != nil {
		note(dir, "", *finding)
	}
	if !readable || !scope.Continue() {
		return rows
	}
	found := newEnvironmentSet(home)
	listEnvironments(home, dir, sourceProject, found, note)
	if found.truncated {
		note(dir, "", projectscan.Warning{Code: warnEnvironmentsTruncated,
			Limit: maxEnvironmentsPerHome})
	}
	for _, env := range found.environments {
		read, stopped := environmentRows(home, scope.Owner, scope.Storage, env, scope.Continue)
		rows = append(rows, read...)
		if stopped {
			break
		}
	}
	return rows
}

// environmentSet is the environments found in one home or project, each once, in the order found,
// up to maxEnvironmentsPerHome.
type environmentSet struct {
	root         string
	seen         map[string]struct{}
	environments []environment
	truncated    bool
}

func newEnvironmentSet(root string) *environmentSet {
	return &environmentSet{root: root, seen: make(map[string]struct{})}
}

// add records the environment at rel, below the set's root, unless it was found already.
func (set *environmentSet) add(rel, source string) {
	key := fsscan.SamePathKey(rel)
	if _, seen := set.seen[key]; seen {
		return
	}
	if len(set.environments) >= maxEnvironmentsPerHome {
		set.truncated = true
		return
	}
	set.seen[key] = struct{}{}
	set.environments = append(set.environments,
		environment{rel: rel, abs: filepath.Join(set.root, rel), source: source})
}

// listEnvironments adds each directory in dir, relative to the set's root, as an environment. An
// entry that is a symbolic link, a listing that failed and one longer than maxEnvironmentDirs are
// each a finding about dir. An absent dir is silent.
func listEnvironments(root, dir, source string, found *environmentSet,
	note func(dir, sourceFile string, w projectscan.Warning)) {
	names, links, truncated, err := fsscan.ListSubdirNames(root, dir, maxEnvironmentDirs)
	if err != nil {
		note(dir, "", readFailure(err, 0))
		return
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
}

// probeDir opens a directory, relative to root, before anything in it is listed, and reports
// whether it can be read. An absent directory, or a path through a regular file, is silent. One a
// cloud storage provider stores, or on a network or userspace filesystem root is not on, is a
// finding and not read, so nothing is downloaded or read over the network, and so is a symbolic
// link, which is refused, and one that could not be opened.
func probeDir(root, rel string, storage fsscan.ErrClass) (bool, *projectscan.Warning) {
	if seams.UnderCloudStorage(rel) {
		return false, &projectscan.Warning{Code: warnEnvironmentElsewhere,
			Class: fsscan.ClassCloudPlaceholder}
	}
	probe := seams.ProbeProject(root, rel)
	switch class := fsscan.ClassifyError(probe); {
	case class == fsscan.ClassAbsent || fsscan.IsNotDirectory(probe):
		return false, nil
	case class == fsscan.ClassNone, class == storage:
		return true, nil
	case class == fsscan.ClassCloudPlaceholder, class == fsscan.ClassNetworkFilesystem,
		class == fsscan.ClassUserspaceFilesystem:
		return false, &projectscan.Warning{Code: warnEnvironmentElsewhere, Class: class}
	}
	failure := readFailure(probe, 0)
	return false, &failure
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

// environmentRows lists the packages of one environment, root being the home or system root its
// path is relative to and owner the account each file must belong to. A directory with no
// conda-meta is no environment and lists nothing. Each record that is listed is a row, and what
// was left out is one finding row each: a record that could not be read is counted by why, and
// one parseRecord did not list by its outcome. The rows are complete when there is no finding and
// the scan was not stopped. cont is checked before each listing and read, and stopped reports a
// stop, which leaves the rows read so far incomplete.
func environmentRows(root, owner string, storage fsscan.ErrClass, env environment,
	cont func() bool) (rows []row, stopped bool) {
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
	metaRel := filepath.Join(env.rel, condaMetaDir)
	names, truncated, err := fsscan.ListDirNamesCapped(root, metaRel, maxMetaEntries)
	if err != nil {
		return []row{diag(condaMetaDir, readFailure(err, 0))}, false
	}
	if names == nil {
		return nil, false
	}
	var findings []row
	if truncated {
		findings = append(findings, diag(condaMetaDir,
			projectscan.Warning{Code: warnEntriesTruncated, Limit: maxMetaEntries}))
	}
	var records []string
	hasHistory, pixi := false, false
	for _, name := range names {
		switch {
		case name == filepath.Base(historyFile):
			hasHistory = true
		case name == pixiMarker:
			pixi = true
		case strings.HasSuffix(name, ".json") && !strings.HasPrefix(name, "._"):
			records = append(records, name)
		}
	}
	if len(records) > maxRecordsPerEnvironment {
		records = records[:maxRecordsPerEnvironment]
		findings = append(findings, diag(condaMetaDir,
			projectscan.Warning{Code: warnEntriesTruncated, Limit: maxRecordsPerEnvironment}))
	}
	var history historyResult
	historyRead := false
	if hasHistory {
		if !cont() {
			return nil, true
		}
		data, readErr := fsscan.ReadProjectFile(root, metaRel, filepath.Base(historyFile),
			seams.ReadOpts(maxHistorySize, owner))
		switch {
		case readErr == nil:
			history, historyRead = parseHistory(data), true
		case fsscan.ClassifyError(readErr) == fsscan.ClassAbsent:
			hasHistory = false
		default:
			findings = append(findings, diag(historyFile, readFailure(readErr, maxHistorySize)))
		}
	}
	var listed []condaEntry
	outcomes := make(map[recordOutcome]int)
	droppedValues := 0
	failures := make(map[projectscan.Warning]int)
	for _, name := range records {
		if !cont() {
			stopped = true
			break
		}
		data, readErr := fsscan.ReadProjectFile(root, metaRel, name,
			seams.ReadOpts(maxRecordSize, owner))
		if readErr != nil {
			// A record removed since the listing was unlinked meanwhile.
			if fsscan.ClassifyError(readErr) != fsscan.ClassAbsent {
				failures[readFailure(readErr, maxRecordSize)]++
			}
			continue
		}
		parsed := parseRecord(name, data)
		if parsed.outcome != recordListed {
			outcomes[parsed.outcome]++
			continue
		}
		droppedValues += parsed.droppedValues
		listed = append(listed, parsed.entry)
	}
	// pixi rewrites conda-meta/history with a line that is no revision each time it updates an
	// environment, and makes the environment match its lock file, so a marked environment whose
	// history has no revision is one pixi last changed. One with revisions was changed by conda or
	// a mamba since, and which of its packages pixi linked is not established.
	pixiLinked := pixi && (historyRead || !hasHistory) && history.revisions == 0
	for index := range listed {
		entry := &listed[index]
		switch {
		case pixiLinked:
			entry.LinkedBy = linkedByPixi
		case !pixi && historyRead:
			entry.LinkedBy = history.linkedBy[entry.Name+"-"+entry.Version+"-"+entry.Build]
		}
	}
	for _, counted := range []struct {
		outcome recordOutcome
		code    warnCode
	}{{recordIgnored, warnRecordsIgnored}, {recordUnparsed, warnRecordsUnparsed},
		{recordDropped, warnEntriesDropped}} {
		if count := outcomes[counted.outcome]; count > 0 {
			findings = append(findings, diag(condaMetaDir,
				projectscan.Warning{Code: counted.code, Count: count}))
		}
	}
	if droppedValues > 0 {
		findings = append(findings, diag(condaMetaDir,
			projectscan.Warning{Code: warnValuesDropped, Count: droppedValues}))
	}
	kinds := make([]projectscan.Warning, 0, len(failures))
	for failure := range failures {
		kinds = append(kinds, failure)
	}
	// Sorted by code and then reason, so the row order is the same on every run.
	sort.Slice(kinds, func(i, j int) bool {
		if kinds[i].Code != kinds[j].Code {
			return kinds[i].Code < kinds[j].Code
		}
		return kinds[i].Class < kinds[j].Class
	})
	for _, failure := range kinds {
		failure.Count = failures[failure]
		findings = append(findings, diag(condaMetaDir, failure))
	}
	complete := len(findings) == 0 && !stopped
	rows = make([]row, 0, len(listed)+len(findings))
	for _, entry := range listed {
		entry.Environment, entry.Source = env.abs, env.source
		rows = append(rows, row{ProjectPath: env.abs, Entry: entry, ScanComplete: complete})
	}
	return append(rows, findings...), stopped
}

// systemRows lists the packages of the environments at the system locations, with no user, and
// the system locations read, keyed by absolute path. Each base location and each environment in
// its envs directory is read, within remaining and the time budget deadline ends. A
// project_path constraint narrows the environments read to those it names. Each file must belong
// to the base location's owner, or to root, see systemOwner.
func systemRows(ctx context.Context, deadline time.Time, remaining projectscan.Limits,
	pathFilter map[string]struct{}) (rows []row, read map[string]struct{}) {
	root, rels := systemLocations()
	read = make(map[string]struct{})
	stopped := false
	cont := func() bool {
		stopped = stopped || !fsscan.BudgetRemains(ctx, deadline)
		return !stopped
	}
	note := func(dir, sourceFile string, w projectscan.Warning) {
		rows = append(rows, row{Home: root, ProjectPath: filepath.Join(root, dir),
			SourceFile: sourceFile, Warning: w})
	}
	wanted := func(path string) bool {
		_, named := pathFilter[path]
		return pathFilter == nil || named
	}
	for _, base := range rels {
		if !cont() {
			break
		}
		readable, finding := probeDir(root, base, fsscan.ClassNone)
		if finding != nil && wanted(filepath.Join(root, base)) {
			note(base, "", *finding)
		}
		if !readable || !cont() {
			continue
		}
		owner, present := systemOwner(root, base)
		if !present {
			continue
		}
		found := newEnvironmentSet(root)
		found.add(base, sourceSystemLocation)
		listEnvironments(root, filepath.Join(base, envsDir), sourceSystemLocation, found,
			func(dir, sourceFile string, w projectscan.Warning) {
				if wanted(filepath.Join(root, dir)) || pathFilter == nil {
					note(dir, sourceFile, w)
				}
			})
		for _, env := range found.environments {
			if !wanted(env.abs) {
				continue
			}
			read[env.abs] = struct{}{}
			environment, envStopped := environmentRows(root, owner, fsscan.ClassNone, env, cont)
			for index := range environment {
				environment[index].Home = root
			}
			rows = append(rows, environment...)
			if envStopped {
				break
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
	return keepWithin(rows, remaining), read
}

// keepWithin returns rows with every finding and the listed rows that fit remaining, in order,
// stopping at the first that does not, and a finding for the limit it met. The kept rows of the
// environment the limit stopped in are marked incomplete.
func keepWithin(rows []row, remaining projectscan.Limits) []row {
	kept := make([]row, 0, len(rows))
	cut, byRows, byBytes := "", false, false
	for _, r := range rows {
		if r.Entry.Listed() {
			if cut != "" {
				continue
			}
			size := scanner.RowBytes(r, fsscan.UserHome{})
			if remaining.Rows <= 0 || size > remaining.Bytes {
				cut, byRows, byBytes = r.Entry.Environment, remaining.Rows <= 0, size > remaining.Bytes
				continue
			}
			remaining.Rows--
			remaining.Bytes -= size
		}
		kept = append(kept, r)
	}
	if cut == "" {
		return kept
	}
	for index := range kept {
		if kept[index].Entry.Environment == cut {
			kept[index].ScanComplete = false
		}
	}
	root, _ := systemLocations()
	if byRows {
		kept = append(kept, row{Home: root,
			Warning: projectscan.Warning{Code: warnSystemRowLimit, Limit: maxRows}})
	}
	if byBytes {
		kept = append(kept, row{Home: root,
			Warning: projectscan.Warning{Code: warnSystemOutputSize, Limit: maxOutputBytes}})
	}
	return kept
}
