package php_packages

import (
	"crypto/sha256"
	"encoding/hex"
	"path/filepath"
	"runtime"
	"strings"

	"github.com/macadmins/osquery-extension/pkg/devclients"
	"github.com/macadmins/osquery-extension/pkg/projectscan"
)

// Discovery reads the projects each client recorded for an account, then composer.json,
// composer.lock and composer.phar at each project root, then the install record below the
// vendor-dir the project's composer.json and the Composer home's config.json give, and then each
// Composer home's global install. It never walks a directory tree. The scan itself is
// pkg/projectscan's, and this file supplies what is specific to Composer.

// The files read at each project root, in the order they are read.
const (
	lockFile = "composer.lock"
	pharFile = "composer.phar"
)

// The source_file of an install record: below the default vendor-dir, or below a vendor-dir the
// settings name, whose own path is not reported.
var (
	installedDefaultFile = "vendor/composer/installed.json"
	installedOtherFile   = "composer/installed.json"
)

// sourceFiles are the files read at each project root, in order.
var sourceFiles = []string{manifestFile, lockFile, pharFile}

// maxLockfileSize bounds the read of one composer.lock, install record or composer.phar. A large
// project's lock file is under 1 MiB and composer.phar about 3 MiB.
const maxLockfileSize = 16 << 20

// maxRows and maxOutputBytes bound the package rows, and their bytes, one scan returns across
// every account. A query with an IN list on user or project_path, or a join, can make several.
const (
	maxRows        = 100000
	maxOutputBytes = 64 << 20
)

// seams are the storage checks the scan makes, a variable so tests can substitute them.
var seams = projectscan.DefaultSeams()

// row is one package, or one diagnostic, before publish converts it.
type row = projectscan.Row[phpEntry, struct{}]

// newScanner returns the scan for one query, whose project_path constraint is pathFilter, nil
// without one. The Composer homes' settings are read once per account and query, and shared by
// the account's projects and its global rows.
func newScanner(pathFilter map[string]struct{}) projectscan.Scanner[phpEntry, struct{}, parseResult] {
	states := &homeStates{}
	if runtime.GOOS != "windows" {
		// One look decides homeFolders and which home each account uses, so the two cannot disagree.
		present := systemXDGDir()
		states.systemXDG = func() bool { return present }
	}
	// homeListed reports whether homeRows lists a Composer home, by its absolute path, as the
	// scan's HomeScope.Wanted decides it.
	homeListed := func(dir string) bool {
		_, named := pathFilter[dir]
		return pathFilter == nil || named
	}
	projects := projectRows(states, homeListed, pathFilter == nil)
	return projectscan.Scanner[phpEntry, struct{}, parseResult]{
		Files:          sourceFiles,
		MaxFileSize:    maxLockfileSize,
		MaxRows:        maxRows,
		MaxOutputBytes: maxOutputBytes,
		// A Composer file refused as a symbolic link is reported even beside no readable one.
		ReportRefusedLink: true,
		CompletePerSource: true,
		Seams:             func() projectscan.Seams { return seams },
		Parse:             parseFile,
		// Every row is listed by ProjectRows, after the Composer home's settings are read.
		Build:       func(devclients.Project, []parseResult) []row { return nil },
		Noted:       func(value parseResult) parseResult { value.Noted = true; return value },
		Publish:     publish,
		ProjectRows: projects,
		HomeRows:    homeRows(states, projects, pathFilter),
		HomeFolders: homeFolders(states.systemXDG),
	}
}

// parseFile parses one file read in full at a project root. A composer.lock Composer refuses is
// the one finding reported here, and every other finding about it is reported by projectRows,
// which adds the values that depend on the settings.
func parseFile(file string, data []byte) projectscan.Parsed[parseResult] {
	switch file {
	case manifestFile:
		settings := readSettings(data, true)
		return projectscan.Parsed[parseResult]{Value: parseResult{Present: true, Settings: settings,
			AutoloadUnconfirmed: !settings.unparsed && !rootAutoloadConfirmed(data)}}
	case pharFile:
		digest := sha256.Sum256(data)
		return projectscan.Parsed[parseResult]{Value: parseResult{Present: true,
			Entries: []phpEntry{{PharSHA256: hex.EncodeToString(digest[:]), SourceFile: pharFile}}}}
	}
	result := parseLock(data)
	switch {
	case result.Malformed:
		return projectscan.Parsed[parseResult]{Unusable: true,
			Findings: []projectscan.Warning{{Code: warnLockfileMalformed}}}
	case result.Unsupported:
		return projectscan.Parsed[parseResult]{Unusable: true,
			Findings: []projectscan.Warning{{Code: warnLockfileUnsupported}}}
	}
	result.Present = true
	return projectscan.Parsed[parseResult]{Value: result}
}

// projectRows lists a project's rows: the lock file's packages, the install record's packages and
// the composer.phar. The project's composer.json is merged over the Composer home's config.json
// for vendor-dir, allow-plugins, lock and preferred-install. Composer reads composer.lock only beside a composer.json
// (Factory::getLockFile at 2.11.4), so a lock file without one is listed incomplete, with
// php_lockfile_not_selected, and every plugin of a project without one reads plugin_allowed = 0,
// as Composer does not run there, unless the Composer home is unsure, which withholds every
// plugin_allowed and leaves every package row incomplete, and Composer ignores the lock file when the merged lock is false (Factory::createComposer
// at 2.11.4), so a lock file is listed incomplete then, with php_lockfile_disabled, and when the
// lock a settings file gives is not known, beside that file's finding. A project that is a Composer home, recorded or named by
// project_path, has its install record listed with the global install's rules: by homeRows alone
// when homeListed says homeRows lists that home, so it is not listed twice with two plugin_allowed
// values, and here otherwise, as when a project_path constraint names the home in another letter
// case, whether or not it names the home's own spelling too, as each path named gets its rows. The scan does not call this for a directory homeFolders names: homeRows does, for each
// Composer home whose files no project's scan listed, which state.listed tells it. everyPath is
// set when the query has no project_path constraint, so a home's files listed under another
// spelling of its path are not listed again under its own.
func projectRows(states *homeStates, homeListed func(dir string) bool,
	everyPath bool) func(projectscan.ProjectScope, []parseResult) []row {
	return func(scope projectscan.ProjectScope, values []parseResult) []row {
		manifest, lock, phar := values[0], values[1], values[2]
		state := states.stateFor(scope.Home, scope.Owner, scope.Storage, scope.Continue)
		report := newReporter("")
		dir, isHome := state.composerHomeOf(scope.Home, scope.Project.Rel, scope.Continue)
		if isHome {
			state.markReported(&state.listed, filepath.Clean(scope.Project.Abs))
			if everyPath {
				state.markReported(&state.listed, filepath.Join(scope.Home, dir.rel))
			}
		}
		// A finding about the home's settings files is there only when the home is unsure,
		// which withholds every plugin_allowed and leaves every package row incomplete, so
		// each is reported once beside the project's lock file or install record, except the
		// composer.json finding of a project that is that Composer home, which the scan
		// reported when it did not read the file.
		homeDone := false
		reportHome := func() {
			if homeDone {
				return
			}
			homeDone = true
			for _, finding := range state.findings {
				if finding.file == manifestFile && isHome && manifest.Noted &&
					dir.manifestFinding != nil && *dir.manifestFinding == finding.warning {
					continue
				}
				report.now(finding.file, finding.warning)
			}
		}
		notSelected := !manifest.Present && !manifest.Noted
		// Composer stops on a project auth.json it cannot read or decode before it reads the lock
		// file or loads a plugin, and a valid one sets only credentials, so the lock file's rows
		// are incomplete and plugin_allowed is withheld. A stop before the look leaves it
		// not ruled out, and the scan marks the project's rows incomplete.
		projectAuth, authBeside := false, false
		if !notSelected {
			projectAuth, authBeside = projectAuthPresent(scope.Home, scope.Project.Rel, scope.Continue)
		}
		// A project that is a Composer home has the home's auth.json, which Composer merges whole
		// over config.json, so one the home's own read did not find makes the home's settings
		// unknown for this project's rows too, and it is reported as the home's.
		homeAuth := isHome && projectAuth && !dir.unread
		if homeAuth {
			dir = state.homeAuthSeen(dir.rel, authBeside)
		}
		project := settingsLayer{}
		switch {
		case manifest.Present:
			project = manifest.Settings
			if project.unusable() {
				report.note(manifestFile, projectscan.Warning{Code: warnSettingsUnusable},
					project.unknownSettings())
			}
		case manifest.Noted:
			// The scan reported why composer.json was not read.
			project = opaqueLayer
		}
		settings := mergeSettings(state.layer, homeConfigFile, project, manifestFile)
		settings.homeUnsure = state.unsure
		if notSelected {
			// Without a composer.json, createComposer throws before it loads the install record
			// or any plugin (Factory.php:303-311 at 2.11.4), so no plugin here runs.
			settings.allow = allowLayer{state: layerSet, isBoolean: true, boolean: false}
			settings.allowFrom = ""
		}
		if projectAuth {
			// A Composer home's auth.json is reported as the home's, by reportHome too, once.
			authFinding := projectscan.Warning{Code: warnProjectAuthUnread}
			if homeAuth {
				authFinding = authWarning
			}
			report.note(authFile, authFinding, settingAllow|settingLock)
			settings.allow, settings.allowFrom = allowLayer{state: layerUnknown}, authFile
		}
		// A project that is a Composer home whose scan read a different composer.json from the
		// home's own read, or found one it did not or the reverse, has its global rows withhold
		// plugin_allowed beside php_settings_changed, so the lock file's rows, which this
		// snapshot decides, withhold it too and are incomplete, and the two cannot disagree.
		probe := dir
		probe.withManifest(manifest, projectAuth)
		homeChanged := isHome && !dir.unread && probe.manifestChanged
		if homeChanged {
			settings.allow, settings.allowFrom = allowLayer{state: layerUnknown}, ""
		}
		if lock.Present {
			reportHome()
			disabled := !notSelected && settings.lock.state == layerSet && !settings.lock.value
			lockUnknown := !notSelected && settings.lock.state == layerUnknown
			report.entries(lock, lockFile, settings,
				notSelected || disabled || lockUnknown || lock.NoDevList || projectAuth || homeChanged)
			if lock.NoDevList {
				// A default install reads the lock file with its dev requirements and refuses
				// one without them (InstallCommand.php:137, Installer.php:787 at 2.11.4), and
				// only --no-dev reads its packages.
				report.rows = append(report.rows, row{SourceFile: lockFile,
					Warning: projectscan.Warning{Code: warnLockfileNoDevList}})
			}
			switch {
			case notSelected:
				report.rows = append(report.rows, row{SourceFile: lockFile,
					Warning: projectscan.Warning{Code: warnLockfileNotSelected}})
			case disabled:
				report.rows = append(report.rows, row{SourceFile: lockFile,
					Warning: projectscan.Warning{Code: warnLockfileDisabled}})
			case lockUnknown:
				report.blame(settings.lockFrom, settingLock)
			}
			if projectAuth {
				report.blame(authFile, settingLock)
			}
		}
		read := func(rel string) ([]byte, *projectscan.Warning, bool, bool) {
			if !scope.Continue() {
				return nil, nil, false, true
			}
			data, finding, present := readBelow(scope.Home, scope.Owner, scope.Storage,
				scope.Project.Rel, rel, maxLockfileSize)
			return data, finding, present, false
		}
		// A composer.json the scan reported as not read, and the home's own config.json finding
		// when the lock file's rows reported that finding, are not reported again beside the
		// home's install record.
		path := filepath.Join(scope.Home, dir.rel)
		// checkRecords is set when the lock file's rows depend on the install records Composer
		// loads first: Factory::createComposer runs PluginManager::loadInstalledPlugins, which
		// reads the project's install record and, beside a Composer home with a composer.json,
		// the global one, and runs isPluginAllowed on each plugin, before any command reads
		// composer.lock (Factory.php:444-457 and PluginManager.php:107-117,542-586 at 2.11.4).
		// recordsSure is set when each was fully read and lists no plugin that no allow-plugins
		// value or rule decides or whose registration members pluginRegistrable does not confirm,
		// the extra.class only on a plugin not refused, as installed reports it, and, when any
		// of them lists a plugin not refused, neither composer.json nor any of them has an autoload
		// autoloadConfirmed does not confirm, as recordsComplete decides. The skip of a local
		// plugin the root package no longer requires is not modeled, so such a plugin leaves the
		// rows incomplete too.
		checkRecords := lock.Present && !notSelected
		recordsSure := true
		// The composer.json counts as a record that lists no plugin: its autoload is registered
		// beside each plugin's.
		root := recordCheck{sure: true, autoloadUnconfirmed: manifest.AutoloadUnconfirmed}
		homeRead := state.homeRead(scope.Home, scope.Owner, scope.Storage, dir.rel, scope.Continue)
		if checkRecords && isHome {
			// Composer run in the Composer home is the global install, so it loads only the
			// home's install record, with the project's merged settings, and no other global
			// install (Factory.php:329,446). The read is kept for the global install's rows.
			recordsSure = !dir.unread &&
				recordsComplete(root,
					newReporter("").installed(settings, settings.allow, path, homeRead, true))
		}
		switch {
		case !isHome:
			// A project with no composer.json or composer.lock, which may be no PHP project,
			// reports no install record it did not find, and the home's findings are reported
			// only beside an install record row.
			composerFiles := manifest.Present || manifest.Noted || lock.Present || lock.Noted
			before := len(report.rows)
			projectRecord := report.installed(settings, settings.allow,
				filepath.Join(scope.Home, scope.Project.Rel), read, !composerFiles)
			if len(report.rows) > before {
				reportHome()
			}
			// An unsure home already leaves every row incomplete beside its findings, and its
			// global install record is not looked at for the lock file.
			if checkRecords {
				globalRecord := recordCheck{sure: true}
				if !state.unsure {
					globalRecord = state.globalRecord(scope.Home, scope.Owner, scope.Storage,
						scope.Continue)
				}
				recordsSure = recordsComplete(root, projectRecord, globalRecord)
			}
		case homeListed(path) && (everyPath || filepath.Clean(scope.Project.Abs) == path):
			// homeRows runs after every project of the account, so it lists the install record
			// with the composer.json the lock file's rows were decided from.
			state.useManifest(dir.rel, manifest, projectAuth, authBeside)
			if homeChanged && lock.Present && filepath.Clean(scope.Project.Abs) != path {
				// homeRows reports the change under the home's own spelling only.
				report.now(manifestFile, projectscan.Warning{Code: warnSettingsChanged})
			}
			// The finding compared is this home's own, so another undecided home's composer.json
			// finding the lock file's rows reported does not stop it.
			dir.withManifest(manifest, projectAuth)
			if filepath.Clean(scope.Project.Abs) == path {
				if manifest.Noted || report.reportedFinding(manifestFile, dir.manifestFinding) {
					state.markReported(&state.manifestReported, dir.rel)
				}
				if report.reportedFinding(homeConfigFile, dir.configFinding) {
					state.markReported(&state.configReported, dir.rel)
				}
				if dir.auth && report.reported[authFile] {
					state.markReported(&state.authReported, dir.rel)
				}
				if report.reportedFinding(homeConfigFile, &undecidedFinding) {
					state.markReported(&state.undecidedReported, dir.rel)
				}
			}
		case dir.unread:
			report.rows = append(report.rows, row{Warning: dir.finding})
			if state.undecided && !report.reportedFinding(homeConfigFile, &undecidedFinding) {
				report.rows = append(report.rows, row{Warning: undecidedFinding})
			}
		default:
			// The install record has the global install's settings, so its findings are this
			// home's own, not the other undecided home's that the project's config.json findings
			// include, and one the project's rows already reported is not reported again.
			if state.undecided && !report.reportedFinding(homeConfigFile, &undecidedFinding) {
				report.rows = append(report.rows, row{Warning: undecidedFinding})
			}
			globalReport := newReporter("")
			// The account's homes take the observation too, as for the home's own spelling, so a
			// later project's lock file is decided by the same test of whether the global install
			// is unsure.
			state.useManifest(dir.rel, manifest, projectAuth, authBeside)
			dir.withManifest(manifest, projectAuth)
			global, allow := globalSettings(globalReport, dir, state.unsure, homeReported{
				manifestFile:   manifest.Noted || report.reportedFinding(manifestFile, dir.manifestFinding),
				homeConfigFile: report.reportedFinding(homeConfigFile, dir.configFinding),
				authFile:       dir.auth && report.reported[authFile]})
			globalReport.installed(global, allow, path, homeRead, false)
			report.rows = append(report.rows, globalReport.rows...)
		}
		if checkRecords && !recordsSure {
			report.installedPluginBlocks()
		}
		if phar.Present {
			for _, entry := range phar.Entries {
				report.rows = append(report.rows, row{Entry: entry, SourceFile: pharFile,
					ScanComplete: true})
			}
		}
		// homeRows does not report php_composer_home_undetermined again under the same
		// project_path.
		if state.undetermined && report.reportedFinding(homeConfigFile, &undeterminedFinding) &&
			filepath.Clean(scope.Project.Abs) == filepath.Join(scope.Home, windowsComposerDir) {
			state.undeterminedReported = true
		}
		return report.rows
	}
}

// undecidedFinding and undeterminedFinding are the findings a project's rows report about the
// account's Composer home that homeRows also reports under the home's path, so each is reported
// once when that path is the project's.
var (
	undecidedFinding    = projectscan.Warning{Code: warnHomeUndecided}
	undeterminedFinding = projectscan.Warning{Code: warnHomeUndetermined}
)

// reporter gathers the rows of one project or Composer home, and reports each finding about a
// settings file once, beside the first value of the settings it names that it made unknown.
type reporter struct {
	// path is the ProjectPath of a Composer home's rows, and empty for a project's, which the
	// scan sets.
	path             string
	rows             []row
	settingsFindings map[string][]notedFinding
	// reported names each settings file with a finding reported.
	reported map[string]bool
}

// notedFinding is a finding about a settings file, the settings it left unknown, and whether it
// was reported.
type notedFinding struct {
	scopedFinding
	reported bool
}

// newReporter returns a reporter for rows with the ProjectPath path.
func newReporter(path string) *reporter {
	return &reporter{path: path, settingsFindings: map[string][]notedFinding{},
		reported: map[string]bool{}}
}

// note records a finding about a settings file and the settings it left unknown, once, for blame
// to report. A file can have more than one, such as a config.json from each of two Composer homes.
func (report *reporter) note(file string, finding projectscan.Warning, settings settingMask) {
	findings := report.settingsFindings[file]
	for index := range findings {
		if findings[index].warning == finding {
			findings[index].settings |= settings
			return
		}
	}
	report.settingsFindings[file] = append(findings,
		notedFinding{scopedFinding: scopedFinding{finding, settings}})
}

// reportedFinding reports whether finding, about the settings file file, was reported, so a
// finding about one Composer home's config.json is not taken for another home's.
func (report *reporter) reportedFinding(file string, finding *projectscan.Warning) bool {
	if finding == nil {
		return false
	}
	for _, noted := range report.settingsFindings[file] {
		if noted.reported && noted.warning == *finding {
			return true
		}
	}
	return false
}

// now reports a finding about a settings file at once, unless it was reported.
func (report *reporter) now(file string, finding projectscan.Warning) {
	findings := report.settingsFindings[file]
	index := 0
	for index < len(findings) && findings[index].warning != finding {
		index++
	}
	if index == len(findings) {
		findings = append(findings, notedFinding{scopedFinding: scopedFinding{warning: finding}})
		report.settingsFindings[file] = findings
	}
	if findings[index].reported {
		return
	}
	findings[index].reported, report.reported[file] = true, true
	report.rows = append(report.rows, row{ProjectPath: report.path, SourceFile: file,
		Warning: finding})
}

// blame reports the findings about the settings file that made a value of setting unknown, each
// once. A file with no such finding, such as a composer.json the scan already reported, adds no
// row.
func (report *reporter) blame(file string, setting settingMask) {
	if file == "" {
		return
	}
	findings := report.settingsFindings[file]
	for index := range findings {
		if findings[index].reported || findings[index].settings&setting == 0 {
			continue
		}
		findings[index].reported, report.reported[file] = true, true
		report.rows = append(report.rows, row{ProjectPath: report.path, SourceFile: file,
			Warning: findings[index].warning})
	}
}

// entries lists a lock file's or install record's packages, with plugin_allowed decided on each
// plugin row, and the findings about the file. A plugin_allowed that is NULL is counted in the
// file's values_dropped, and the settings file that left it unknown, if any, is blamed. When
// settings.homeUnsure is set, every plugin_allowed is NULL and every row incomplete, and the
// findings about the home's files are already reported. Its rows are complete when nothing was
// left out and neither incomplete nor settings.homeUnsure is set. undecided is set when a plugin
// row's plugin_allowed is NULL, a plugin's registration members are not confirmed, a package's
// type is withheld, or an install record's entry is one RecordUnconfirmed describes.
func (report *reporter) entries(result parseResult, sourceFile string, settings merged,
	incomplete bool) (undecided bool) {
	dropped := result.DroppedValues
	matcher := newAllowMatcher(settings.allow)
	for index := range result.Entries {
		entry := &result.Entries[index]
		if entry.ByPreference && entry.Kind != "" && !settings.preferDist() {
			// Composer may take the source first, so the dist's location is withheld, counted
			// once.
			entry.Kind, entry.Host = "", ""
			if !entry.LocationDropped {
				dropped++
			}
			report.blame(settings.preferFrom, settingPrefer)
		}
		if entry.RecordUnconfirmed {
			// Composer may stop while it loads the install record or checks the package is
			// installed.
			undecided = true
		}
		switch entry.plugin() {
		case "0":
			continue
		case "":
			undecided = true
			continue
		}
		value, unknown := matcher.pluginAllowed(entry.Name)
		if settings.homeUnsure {
			value, unknown = "", true
		}
		if !entry.APIConfirmed || !entry.ClassConfirmed && value != "0" {
			// registerPackage may stop on the plugin: on its composer-plugin-api requirement
			// whatever plugin_allowed reads, and on its extra.class unless it refuses the plugin
			// first.
			undecided = true
		}
		entry.PluginAllowed = value
		if unknown {
			undecided = true
			dropped++
			report.blame(settings.allowFrom, settingAllow)
		}
	}
	var findings []projectscan.Warning
	if result.Truncated {
		findings = append(findings, projectscan.Warning{Code: warnEntriesTruncated,
			Limit: maxEntriesPerFile})
	}
	if result.Dropped > 0 {
		findings = append(findings, projectscan.Warning{Code: warnEntriesDropped, Count: result.Dropped})
	}
	if dropped > 0 {
		findings = append(findings, projectscan.Warning{Code: warnValuesDropped, Count: dropped})
	}
	complete := len(findings) == 0 && !incomplete && !settings.homeUnsure
	for _, entry := range result.Entries {
		report.rows = append(report.rows, row{Entry: entry, ProjectPath: report.path,
			SourceFile: sourceFile, ScanComplete: complete})
	}
	for _, finding := range findings {
		report.rows = append(report.rows, row{ProjectPath: report.path, SourceFile: sourceFile,
			Warning: finding})
	}
	return undecided
}

// installedPluginBlocks marks the lock file's package rows incomplete, beside
// php_lockfile_install_record_unchecked, when there are any.
func (report *reporter) installedPluginBlocks() {
	found := false
	for index := range report.rows {
		if report.rows[index].SourceFile == lockFile && report.rows[index].Entry.Name != "" {
			report.rows[index].ScanComplete, found = false, true
		}
	}
	if found {
		report.rows = append(report.rows, row{ProjectPath: report.path, SourceFile: lockFile,
			Warning: projectscan.Warning{Code: warnLockfileRecordUnchecked}})
	}
}

// installed lists the install record below the merged vendor-dir, which read reads relative to
// the project root or Composer home. A vendor-dir that is unknown, or outside the relative paths
// vendorDirRel accepts, is not followed: php_vendor_dir_unread says so, beside the finding about
// the settings file that made it unknown or a values_dropped row about the one that set it,
// unless quiet is set, for a project with no composer.json or composer.lock, which reports only
// an install record it found. Its recordCheck is sure when the install record was fully read,
// absent or read with no entry dropped and none past the limit, below a vendor-dir no unread
// settings file can move, and every plugin it lists has a plugin_allowed of 1 or 0, the
// composer-plugin-api requirement pluginRegistrable confirms and, unless plugin_allowed is 0, the
// extra.class it confirms, with no package's type withheld. Composer loads that record's plugins
// before it reads composer.lock, and stops on one it cannot read, on a plugin no rule decides, or
// on a plugin registerPackage refuses (PluginManager::loadInstalledPlugins and registerPackage at
// 2.11.4).
func (report *reporter) installed(settings merged, allow allowLayer, base string,
	read func(rel string) (data []byte, finding *projectscan.Warning, present, stopped bool),
	quiet bool) recordCheck {
	unread := row{ProjectPath: report.path, SourceFile: installedOtherFile,
		Warning: projectscan.Warning{Code: warnVendorDirUnread}}
	if settings.vendor.state == layerUnknown {
		if !quiet {
			report.rows = append(report.rows, unread)
			report.blame(settings.vendorFrom, settingVendor)
		}
		return recordCheck{}
	}
	rel, ok := vendorDirRel(settings.vendor.value)
	if !ok {
		if !quiet {
			report.rows = append(report.rows, unread, row{ProjectPath: report.path,
				SourceFile: settings.vendorSetBy,
				Warning:    projectscan.Warning{Code: warnValuesDropped, Count: 1}})
		}
		return recordCheck{}
	}
	sourceFile := installedOtherFile
	if rel == "vendor" {
		sourceFile = installedDefaultFile
	}
	data, finding, present, stopped := read(filepath.Join(filepath.FromSlash(rel), "composer",
		"installed.json"))
	switch {
	case stopped:
		return recordCheck{}
	case !present && finding == nil:
		if settings.vendorUnsure && !quiet {
			// The install record may be below another vendor-dir the home's settings give.
			report.rows = append(report.rows, unread)
			report.blame(homeConfigFile, settingVendor)
		}
		return recordCheck{sure: !settings.vendorUnsure}
	case finding != nil:
		report.rows = append(report.rows, row{ProjectPath: report.path, SourceFile: sourceFile,
			Warning: *finding})
		return recordCheck{}
	}
	result := parseInstalled(data, sourceFile)
	if result.Malformed {
		report.rows = append(report.rows, row{ProjectPath: report.path, SourceFile: sourceFile,
			Warning: projectscan.Warning{Code: warnInstalledMalformed}})
		return recordCheck{}
	}
	settings.allow = allow
	if settings.vendorUnsure {
		report.blame(homeConfigFile, settingVendor)
	}
	undecided := report.entries(result, sourceFile, settings, settings.vendorUnsure)
	check := recordCheck{sure: !undecided && !settings.vendorUnsure && !result.Truncated &&
		result.Dropped == 0}
	// parseAutoloadsType puts each classmap path after the install path, the realpath of the
	// vendor-dir with the package name, and ClassMapGenerator::scanPaths passes a path with `*`
	// that is not a file to Finder::in, whose DirectoryNotFoundException for a path that names no
	// directory createLoader does not catch (LibraryInstaller.php:230-238,330-334 and
	// AutoloadGenerator.php:1355-1363,685-691 at 2.11.4, ClassMapGenerator.php:125-139 at 1.9.0,
	// Finder.php:581-594 at v5.4.45). Whether a path names a directory is not checked, so below a
	// vendor-dir whose path has `*`, every classmap counts as an autoload not confirmed.
	starred := strings.Contains(filepath.Join(base, filepath.FromSlash(rel)), "*")
	// entries set each plugin's plugin_allowed in place.
	for _, entry := range result.Entries {
		check.registers = check.registers || entry.plugin() == "1" && entry.PluginAllowed != "0"
		check.autoloadUnconfirmed = check.autoloadUnconfirmed || entry.AutoloadUnconfirmed ||
			starred && entry.ClassmapListed
	}
	return check
}

// recordCheck is what installed reports about an install record for a lock file's rows: sure as
// installed describes it, registers when the record lists a plugin whose plugin_allowed is not 0,
// and autoloadUnconfirmed when it lists a package whose `autoload` autoloadConfirmed does not
// confirm. registerPackage reads the autoload of the plugin it loads and of each package the
// plugin requires, found in the project's install record, the root package or the global
// install's, and may stop on one (PluginManager.php:247-286 at 2.11.4).
type recordCheck struct {
	sure, registers, autoloadUnconfirmed bool
}

// recordsComplete reports whether a lock file's rows can be complete as far as the install records
// Composer loads before it are concerned: each is sure, and, when any of them lists a plugin that
// is not refused, none of them lists a package whose autoload is not confirmed. Which packages a
// plugin requires is not modeled, so every package of every record counts.
func recordsComplete(records ...recordCheck) bool {
	registers, unconfirmed := false, false
	for _, record := range records {
		if !record.sure {
			return false
		}
		registers = registers || record.registers
		unconfirmed = unconfirmed || record.autoloadUnconfirmed
	}
	return !registers || !unconfirmed
}
