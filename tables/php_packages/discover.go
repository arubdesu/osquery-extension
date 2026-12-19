package php_packages

import (
	"crypto/sha256"
	"encoding/hex"
	"path/filepath"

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

// maxRows and maxOutputBytes bound the package rows, and their bytes, one query returns across
// every account.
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
	states := homeStates{}
	// homeListed reports whether homeRows lists a Composer home, by its absolute path, as the
	// scan's HomeScope.Wanted decides it.
	homeListed := func(dir string) bool {
		_, named := pathFilter[dir]
		return pathFilter == nil || named
	}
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
		ProjectRows: projectRows(states, homeListed),
		HomeRows:    homeRows(states),
	}
}

// parseFile parses one file read in full at a project root. A composer.lock Composer refuses is
// the one finding reported here, and every other finding about it is reported by projectRows,
// which adds the values that depend on the settings.
func parseFile(file string, data []byte) projectscan.Parsed[parseResult] {
	switch file {
	case manifestFile:
		return projectscan.Parsed[parseResult]{Value: parseResult{Present: true,
			Settings: readSettings(data, true)}}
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
// as Composer does not run there, and Composer ignores the lock file when the merged lock is false (Factory::createComposer
// at 2.11.4), so a lock file is listed incomplete then, with php_lockfile_disabled, and when the
// lock a settings file gives is not known, beside that file's finding. A project that is a Composer home, recorded or named by
// project_path, has its install record listed with the global install's rules: by homeRows alone
// when homeListed says homeRows lists that home, so it is not listed twice with two plugin_allowed
// values, and here otherwise, as when a project_path constraint names the home in another letter
// case.
func projectRows(states homeStates,
	homeListed func(dir string) bool) func(projectscan.ProjectScope, []parseResult) []row {
	return func(scope projectscan.ProjectScope, values []parseResult) []row {
		manifest, lock, phar := values[0], values[1], values[2]
		state := states.stateFor(scope.Home, scope.Owner, scope.Storage, scope.Continue)
		report := newReporter("")
		for _, finding := range state.findings {
			report.note(homeConfigFile, finding.warning, finding.settings)
		}
		for _, finding := range state.manifestFindings {
			report.note(manifestFile, finding.warning, finding.settings)
		}
		for _, finding := range state.authFindings {
			report.note(authFile, finding.warning, finding.settings)
		}
		// The home's composer.json or auth.json, not only its config.json, made the home's
		// values unknown.
		if len(state.manifestFindings) > 0 {
			report.homeAlso = append(report.homeAlso, manifestFile)
		}
		if len(state.authFindings) > 0 {
			report.homeAlso = append(report.homeAlso, authFile)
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
		notSelected := !manifest.Present && !manifest.Noted
		if notSelected {
			// Without a composer.json, createComposer throws before it loads the install record
			// or any plugin (Factory.php:303-311 at 2.11.4), so no plugin here runs.
			settings.allow = allowLayer{state: layerSet, isBoolean: true, boolean: false}
			settings.allowFrom, settings.homeAllowUnknown = "", false
		}
		// Composer stops on a project auth.json it cannot read or decode before it reads the lock
		// file or loads a plugin, and a valid one sets only credentials, so the lock file's rows
		// are incomplete and plugin_allowed is withheld. A stop before the look leaves it
		// not ruled out, and the scan marks the project's rows incomplete.
		projectAuth := !notSelected &&
			(!scope.Continue() || projectAuthPresent(scope.Home, scope.Project.Rel))
		if projectAuth {
			report.note(authFile, projectscan.Warning{Code: warnProjectAuthUnread},
				settingAllow|settingLock)
			settings.allow, settings.allowFrom = allowLayer{state: layerUnknown}, authFile
			settings.homeAllowUnknown = false
		}
		if lock.Present {
			disabled := !notSelected && settings.lock.state == layerSet && !settings.lock.value
			lockUnknown := !notSelected && settings.lock.state == layerUnknown
			// Composer stops in PluginManager's constructor on such an allow-plugins before it
			// reads composer.lock for any command, so every row is incomplete.
			allowStops := !notSelected && settings.allow.mayStop()
			report.entries(lock, lockFile, settings,
				notSelected || disabled || lockUnknown || allowStops || lock.NoDevList || projectAuth)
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
			if allowStops {
				report.blame(settings.allowFrom, settingAllow)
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
		dir, isHome := state.composerHomeOf(scope.Home, scope.Project.Rel)
		path := filepath.Join(scope.Home, dir.rel)
		switch {
		case !isHome:
			report.installed(settings, settings.allow, read)
		case homeListed(path):
			// homeRows runs after every project of the account, so it lists the install record
			// with the composer.json the lock file's rows were decided from.
			state.useManifest(dir.rel, manifest)
			// The finding compared is this home's own, so another undecided home's composer.json
			// finding the lock file's rows reported does not stop it.
			dir.withManifest(manifest)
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
			}
		case dir.unread:
			report.rows = append(report.rows, row{Warning: dir.finding})
		default:
			// The install record has the global install's settings, so its findings are this
			// home's own, not the other undecided home's that the project's config.json findings
			// include, and one the project's rows already reported is not reported again.
			if state.undecided {
				report.rows = append(report.rows, row{Warning: projectscan.Warning{
					Code: warnHomeUndecided}})
			}
			globalReport := newReporter("")
			dir.withManifest(manifest)
			global, allow := globalSettings(globalReport, dir, state.undecided, homeReported{
				manifest: manifest.Noted || report.reportedFinding(manifestFile, dir.manifestFinding),
				config:   report.reportedFinding(homeConfigFile, dir.configFinding),
				auth:     dir.auth && report.reported[authFile]})
			globalReport.installed(global, allow, read)
			report.rows = append(report.rows, globalReport.rows...)
		}
		if phar.Present {
			for _, entry := range phar.Entries {
				report.rows = append(report.rows, row{Entry: entry, SourceFile: pharFile,
					ScanComplete: true})
			}
		}
		return report.rows
	}
}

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
	// homeAlso names the Composer home's composer.json or auth.json when either made the home's
	// values unknown, so blaming the home's config.json, which the opaque layer names, blames
	// them too.
	homeAlso []string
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

// blame reports the findings about the settings file that made a value of setting unknown, each
// once. A file with no such finding, such as a composer.json the scan already reported, adds no
// row.
func (report *reporter) blame(file string, setting settingMask) {
	report.blameFrom(file, setting, false)
}

// blameFrom is blame, with viaHome set when the home's config.json is blamed, which blames the
// home's composer.json and auth.json and not the project's auth.json.
func (report *reporter) blameFrom(file string, setting settingMask, viaHome bool) {
	if file == "" {
		return
	}
	if file == homeConfigFile {
		for _, also := range report.homeAlso {
			report.blameFrom(also, setting, true)
		}
	}
	findings := report.settingsFindings[file]
	for index := range findings {
		if findings[index].reported || findings[index].settings&setting == 0 ||
			viaHome && findings[index].warning.Code == warnProjectAuthUnread {
			continue
		}
		findings[index].reported, report.reported[file] = true, true
		report.rows = append(report.rows, row{ProjectPath: report.path, SourceFile: file,
			Warning: findings[index].warning})
	}
}

// entries lists a lock file's or install record's packages, with plugin_allowed decided on each
// plugin row, and the findings about the file. A plugin_allowed a settings file left unknown, or
// that settings.withheld withholds, is counted in the file's values_dropped, and only the settings
// file that left it unknown is blamed. Its rows are complete when nothing was left out and
// incomplete is false.
func (report *reporter) entries(result parseResult, sourceFile string, settings merged,
	incomplete bool) {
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
		if entry.plugin() != "1" {
			continue
		}
		value, unknown := matcher.pluginAllowed(entry.Name)
		entry.PluginAllowed = value
		switch {
		case unknown:
			dropped++
			report.blame(settings.allowFrom, settingAllow)
		case settings.withheld && value != "0":
			// php_composer_home_undecided reports why. A plugin this home's settings refuse
			// does not run whichever home Composer uses, so its 0 is kept.
			entry.PluginAllowed = ""
			dropped++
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
	complete := len(findings) == 0 && !incomplete
	for _, entry := range result.Entries {
		report.rows = append(report.rows, row{Entry: entry, ProjectPath: report.path,
			SourceFile: sourceFile, ScanComplete: complete})
	}
	for _, finding := range findings {
		report.rows = append(report.rows, row{ProjectPath: report.path, SourceFile: sourceFile,
			Warning: finding})
	}
}

// installed lists the install record below the merged vendor-dir, which read reads relative to
// the project root or Composer home. A vendor-dir that is unknown, or outside the relative paths
// vendorDirRel accepts, is not followed: php_vendor_dir_unread says so, beside the finding about
// the settings file that made it unknown or a values_dropped row about the one that set it.
func (report *reporter) installed(settings merged, allow allowLayer,
	read func(rel string) (data []byte, finding *projectscan.Warning, present, stopped bool)) {
	unread := row{ProjectPath: report.path, SourceFile: installedOtherFile,
		Warning: projectscan.Warning{Code: warnVendorDirUnread}}
	if settings.vendor.state == layerUnknown {
		report.rows = append(report.rows, unread)
		report.blame(settings.vendorFrom, settingVendor)
		return
	}
	rel, ok := vendorDirRel(settings.vendor.value)
	if !ok {
		report.rows = append(report.rows, unread, row{ProjectPath: report.path,
			SourceFile: settings.vendorSetBy,
			Warning:    projectscan.Warning{Code: warnValuesDropped, Count: 1}})
		return
	}
	sourceFile := installedOtherFile
	if rel == "vendor" {
		sourceFile = installedDefaultFile
	}
	data, finding, present, stopped := read(filepath.Join(filepath.FromSlash(rel), "composer",
		"installed.json"))
	switch {
	case stopped:
		return
	case !present && finding == nil:
		if settings.vendorUnsure {
			// The install record may be below another vendor-dir the home's settings give.
			report.rows = append(report.rows, unread)
			report.blame(homeConfigFile, settingVendor)
		}
		return
	case finding != nil:
		report.rows = append(report.rows, row{ProjectPath: report.path, SourceFile: sourceFile,
			Warning: *finding})
		return
	}
	result := parseInstalled(data, sourceFile)
	if result.Malformed {
		report.rows = append(report.rows, row{ProjectPath: report.path, SourceFile: sourceFile,
			Warning: projectscan.Warning{Code: warnInstalledMalformed}})
		return
	}
	settings.allow = allow
	if settings.vendorUnsure {
		report.blame(homeConfigFile, settingVendor)
	}
	report.entries(result, sourceFile, settings, settings.vendorUnsure)
}
