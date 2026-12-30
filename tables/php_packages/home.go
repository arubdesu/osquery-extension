package php_packages

import (
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"slices"
	"strings"

	"github.com/macadmins/osquery-extension/pkg/devclients"
	"github.com/macadmins/osquery-extension/pkg/fsscan"
	"github.com/macadmins/osquery-extension/pkg/projectscan"
)

// The Composer home is `$COMPOSER_HOME`, or on Windows `%APPDATA%/Composer`, or elsewhere
// `$XDG_CONFIG_HOME/composer` (`.config/composer` in the home without it) when Composer uses the
// XDG layout and that directory exists, and `.composer` in the home otherwise. Composer uses the
// XDG layout when any environment variable starting with `XDG_` is set or `/etc/xdg` is a
// directory (Factory::getHomeDir and Factory::useXdg in src/Composer/Factory.php at 2.11.4). The
// account's environment is not visible here, so `$COMPOSER_HOME` and `$XDG_CONFIG_HOME` are not
// known and only the default directories are read. When `/etc/xdg` is not a directory and
// `.config/composer` exists, or `/etc/xdg` is a directory and `.config/composer` is there but was
// not read while `.composer` exists, which of the two Composer uses is undecided.

// The Composer home directories read in a home on macOS and Linux, relative to it.
var (
	dotComposerDir = ".composer"
	xdgComposerDir = filepath.Join(".config", "composer")
)

// windowsComposerDir is the Composer home in the conventional roaming application data folder.
var windowsComposerDir = filepath.Join("AppData", "Roaming", "Composer")

// homeFolders are the directories homeRows lists alone, as the scan's HomeFolders: every Composer
// home it can list for any account, so none is scanned as a project too, and a project_path
// constraint can name one past devclients.MaxProjectPathLen. When /etc/xdg is a directory,
// .composer is left out. An account that has .config/composer does not use it, so homeRows does not
// list it, and one a client recorded or the query names is an ordinary project.
func homeFolders(systemXDG func() bool) []string {
	switch {
	case runtime.GOOS == "windows":
		return []string{windowsComposerDir}
	case systemXDG():
		return []string{xdgComposerDir}
	}
	return []string{xdgComposerDir, dotComposerDir}
}

// systemXDGDir reports whether /etc/xdg is a directory, which makes Composer use the XDG layout
// for every account. Tests substitute it.
var systemXDGDir = func() bool {
	info, err := os.Stat("/etc/xdg")
	return err == nil && info.IsDir()
}

// The Composer home's settings files. config.json is the home's own settings, and composer.json
// the global install's root package, which `composer global` uses as its project.
const (
	homeConfigFile = "config.json"
	manifestFile   = "composer.json"
)

// authFile is the Composer home's auth.json. Factory::createConfig merges it over config.json as
// a whole `config` object, without the filter it applies to a project's auth.json, after
// JsonFile::read, which throws on a file it cannot read or decode (Factory.php:210-217 at 2.11.4).
// So it can set vendor-dir, allow-plugins, lock and preferred-install, or stop Composer, before
// any composer.json is merged. It contains credentials and is never opened: one that is present,
// or whose presence could not be ruled out, makes the home's settings opaque.
const authFile = "auth.json"

// maxSettingsSize bounds the read of a config.json. A composer.json in a Composer home is read
// with maxLockfileSize, the cap the scan reads a project's composer.json with, so a Composer home
// that is also a project reads one composer.json the same way for its lock file and its install
// record.
const maxSettingsSize = 1 << 20

// composerHome is one Composer home directory and what was read in it.
type composerHome struct {
	rel string
	// exists is set when the directory is there, and unread when it is there and was not opened,
	// with finding saying why.
	exists, unread bool
	finding        projectscan.Warning
	// config is config.json's layer, and configFinding the finding about it, if any.
	config        settingsLayer
	configFinding *projectscan.Warning
	// manifest is composer.json's layer, manifestPresent set when the file is there.
	manifest        settingsLayer
	manifestPresent bool
	manifestFinding *projectscan.Warning
	// auth is set when auth.json is present, or its presence could not be ruled out, beside the
	// home's composer.json or beside the target of a composer.json that is a symbolic link, and
	// config is then opaque.
	auth bool
	// manifestChanged is set when a project's scan read a different composer.json from the one
	// the home's read gave, so the global install's plugin_allowed, which the project's snapshot
	// would decide, may disagree with the lock file's rows the first read decided.
	manifestChanged bool
}

// homeState is what one account's Composer homes gave, read once per query.
type homeState struct {
	// dirs are the Composer homes Composer can use: the one it uses when that is decided, and
	// both when it is undecided.
	dirs []composerHome
	// undetermined is set on Windows when the roaming folder could not be determined or is not
	// the conventional one in the profile, and undecided when which of two directories Composer
	// uses is not known.
	undetermined, undecided bool
	// unsure is set when a home layer is opaque, undecided, linked or has a settings file the
	// table did not fully check, as composerHome.unsure decides it, or the homes could not be
	// read. Every project's plugin_allowed is then withheld and every package row incomplete.
	unsure bool
	// layer is the home's config.json as every project of the account reads it, for vendor-dir,
	// lock and preferred-install, and findings the rows about the home's settings files, each
	// reported once beside every project's rows. There is a finding only when unsure is set.
	layer    settingsLayer
	findings []fileFinding
	// manifestReported names, by rel, each Composer home a project's scan, under the project_path
	// homeRows uses, reported its composer.json was not read or unusable, and configReported and
	// authReported each one whose config.json or auth.json findings a project's rows reported
	// there, and undecidedReported each one beside which a project's rows reported
	// php_composer_home_undecided there, so a finding is not reported twice.
	manifestReported, configReported, authReported, undecidedReported map[string]bool
	// listed names, by absolute path, each spelling of a Composer home whose composer.lock and
	// composer.phar projectRows was called for, so homeRows does not list them again.
	listed map[string]bool
	// undeterminedReported is set when a project's rows under the Windows Composer home's path
	// reported php_composer_home_undetermined.
	undeterminedReported bool
	// reads keeps each read of a file below a Composer home, keyed by the home's rel and the
	// file's path below it, so every project's lock file and the global install's rows are
	// decided from one read of its install record. homeRows drops them.
	reads map[string]keptRead
	// globalChecked is set once globalRecord is decided, as global.
	globalChecked bool
	global        recordCheck
}

// keptRead is one read of a file below a Composer home, as readRecord returns it.
type keptRead struct {
	data    []byte
	finding *projectscan.Warning
	present bool
}

// homeRead returns the read of files below the Composer home dirRel, each read once and kept
// until homeRows drops them. A stop before a read is not kept.
func (state *homeState) homeRead(home, owner string, storage fsscan.ErrClass, dirRel string,
	continueReads func() bool) func(rel string) ([]byte, *projectscan.Warning, bool, bool) {
	return func(rel string) ([]byte, *projectscan.Warning, bool, bool) {
		// The scan's stop is checked for a kept read too, so a stopped scan lists nothing from it.
		if !continueReads() {
			return nil, nil, false, true
		}
		key := filepath.Clean(dirRel) + "\x00" + rel
		if kept, found := state.reads[key]; found {
			return kept.data, kept.finding, kept.present, false
		}
		data, finding, present, stopped := readRecord(home, owner, storage, dirRel, rel, continueReads)
		if stopped {
			return nil, nil, false, true
		}
		if state.reads == nil {
			state.reads = map[string]keptRead{}
		}
		state.reads[key] = keptRead{data, finding, present}
		return data, finding, present, false
	}
}

// globalRecord reports what the Composer home's global install gives every project's lock file,
// as recordsComplete decides with it. Composer loads the global install's plugins, with the
// global install's own allow-plugins, before any project's composer.lock, and stops on an install
// record it cannot read or on a plugin no rule decides (Factory::createComposer and
// PluginManager::loadInstalledPlugins at 2.11.4), but only when the home has a composer.json, as
// Factory::createGlobalComposer gives no global install without one. So it is sure when the home
// Composer uses is absent or has no composer.json, or its install record is fully read with every
// plugin decided, as installed reports it. An unsure home reports a record that is not sure, and
// its findings already leave every row incomplete. So does a home globalUnsure reports, the
// predicate the global rows withhold plugin_allowed by, checked on every call, so a project
// scanned after a project's scan made the home unsure does not reuse the decision the first read
// gave.
func (state *homeState) globalRecord(home, owner string, storage fsscan.ErrClass,
	continueReads func() bool) recordCheck {
	if len(state.dirs) != 1 || globalUnsure(state.unsure, state.dirs[0]) {
		return recordCheck{}
	}
	if !state.globalChecked {
		state.globalChecked = true
		dir := state.dirs[0]
		state.global = recordCheck{sure: true}
		if dir.exists && dir.manifestPresent {
			settings, allow := globalSettings(newReporter(""), dir, false, homeReported{})
			state.global = newReporter("").installed(settings, allow, filepath.Join(home, dir.rel),
				state.homeRead(home, owner, storage, dir.rel, continueReads), false)
		}
	}
	return state.global
}

// fileFinding is a finding about one of a Composer home's settings files.
type fileFinding struct {
	file    string
	warning projectscan.Warning
}

// scopedFinding is a finding about a project's settings file and the settings it left unknown,
// the only ones it is reported beside.
type scopedFinding struct {
	warning  projectscan.Warning
	settings settingMask
}

// markReported records in reported, made on first use, that the Composer home rel had a finding
// reported by a project's rows.
func (state *homeState) markReported(reported *map[string]bool, rel string) {
	if *reported == nil {
		*reported = map[string]bool{}
	}
	(*reported)[rel] = true
}

// samePathKey is the key two relative paths that name the same directory share, letter case
// folded on Windows. Tests substitute it.
var samePathKey = fsscan.SamePathKey

// sameDirectory reports whether two directories below the home, neither a symbolic link, are one
// directory, as two spellings that differ in letter case are on a case-insensitive volume.
// continueReads is checked before each look, and a stop leaves the two not taken as one, as after
// a stop composerHomeOf compares only by the path key. Tests substitute it.
var sameDirectory = func(home, first, second string, continueReads func() bool) bool {
	if !continueReads() {
		return false
	}
	firstInfo, err := lstatBelow(home, first)
	if err != nil || !firstInfo.IsDir() || !continueReads() {
		return false
	}
	secondInfo, err := lstatBelow(home, second)
	return err == nil && secondInfo.IsDir() && os.SameFile(firstInfo, secondInfo)
}

// lstatBelow describes rel, relative to home, without following a symbolic link in its last
// component. It resolves the path below home with os.Root, so a component replaced by a link
// after the directory was probed cannot make it look at anything outside home. Tests substitute
// it.
var lstatBelow = func(home, rel string) (os.FileInfo, error) {
	root, err := os.OpenRoot(home)
	if err != nil {
		return nil, err
	}
	defer func() { _ = root.Close() }()
	return root.Lstat(rel)
}

// composerHomeOf returns the Composer home a directory, relative to the home, is among those
// homeRows can list for the account, compared as the same directory, so a project list or a
// project_path constraint that names the Composer home in another letter case still names it: by
// the path key on Windows, and elsewhere when the two spellings open one directory, as on the
// default case-insensitive macOS volume. A home that was not read is compared only by the path
// key, so its refused spelling is never looked at, and so is every home once continueReads stops
// the scan, as the path key needs no read.
func (state *homeState) composerHomeOf(home, rel string,
	continueReads func() bool) (composerHome, bool) {
	for _, dir := range state.dirs {
		if !dir.exists {
			continue
		}
		dirRel, projectRel := filepath.Clean(dir.rel), filepath.Clean(rel)
		if samePathKey(dirRel) == samePathKey(projectRel) ||
			(!dir.unread && strings.EqualFold(dirRel, projectRel) && continueReads() &&
				sameDirectory(home, dirRel, projectRel, continueReads)) {
			return dir, true
		}
	}
	return composerHome{}, false
}

// useManifest replaces the composer.json of the Composer home rel with what a project's scan read
// of it, and whether that scan could rule out an auth.json beside it, so the home's lock file and
// its install record are decided from one snapshot. When the observation leaves the home unsure,
// as an auth.json the home's own read did not find does, the account's homes become unsure with
// its findings, so every later project's plugin_allowed is withheld beside them, as Composer
// reads the home's auth.json before it loads any plugin (Factory.php:210-217,444-457 at 2.11.4).
// beside is projectAuthPresent's, as homeAuthSeen takes it.
func (state *homeState) useManifest(rel string, manifest parseResult, auth, beside bool) {
	for index := range state.dirs {
		if state.dirs[index].rel != rel {
			continue
		}
		if auth {
			state.homeAuthSeen(rel, beside)
		}
		state.dirs[index].withManifest(manifest, auth)
		if !state.dirs[index].unsure() {
			continue
		}
		state.unsure = true
		for _, finding := range state.dirs[index].findings() {
			if !slices.Contains(state.findings, finding) {
				state.findings = append(state.findings, finding)
			}
		}
	}
}

// homeAuthSeen records that a project's scan of the Composer home rel found an auth.json beside
// its composer.json, or could not rule one out, and returns the home as it then is. When the
// home's own read found none, the home's config.json layer becomes opaque, as Factory::createConfig
// merges the home's auth.json whole over it (Factory.php:210-217 at 2.11.4), the account's
// config.json layer is recomputed, and the account's homes become unsure with the home's
// findings, so the home's own lock file and install record and every later project's rows read
// the same settings. The project's scan cannot tell the home's own auth.json from one beside a
// linked composer.json's target, so the vendor-dir is taken as one it may move. When the home's
// own read took an auth.json as possible only beside a linked composer.json's target, which
// cannot move the vendor-dir, and the project's scan found one beside the home's composer.json
// itself (beside), as when one was added between the two looks, the vendor-dir is taken as one it
// may move too.
func (state *homeState) homeAuthSeen(rel string, beside bool) composerHome {
	for index := range state.dirs {
		dir := &state.dirs[index]
		if dir.rel != rel {
			continue
		}
		if !dir.unread && (!dir.auth || beside && !dir.config.vendorUnsure) {
			dir.authOpaque(true)
			dir.auth = true
			state.relayer()
			state.unsure = true
			for _, finding := range dir.findings() {
				if !slices.Contains(state.findings, finding) {
					state.findings = append(state.findings, finding)
				}
			}
		}
		return *dir
	}
	return composerHome{}
}

// relayer recomputes the config.json layer the projects merge from the homes' layers, as
// readHomeState decides it: the one home's when which home Composer uses is decided, and the
// values the two agree on when it is undecided.
func (state *homeState) relayer() {
	switch {
	case state.undecided && len(state.dirs) == 2:
		state.layer = agreeingLayer(homeLayerOf(state.dirs[0]), homeLayerOf(state.dirs[1]))
	case !state.undecided && len(state.dirs) == 1:
		state.layer = homeLayerOf(state.dirs[0])
	default:
		state.layer = opaqueLayer
	}
}

// withManifest sets the directory's composer.json from a project's scan of it: the layer and the
// unusable finding of one it parsed, an unknown layer for one it reported as not read, keeping
// the home's own finding about it, which the global install reports unless the project's rows
// reported it under the same project_path, and an absent one otherwise. auth is set when the
// project's scan found an auth.json beside the composer.json, or beside the target of one that is
// a symbolic link, or could not rule one out, which leaves the home unsure even when the home's
// own read found none, as when the composer.json became a link between the two reads.
func (dir *composerHome) withManifest(manifest parseResult, auth bool) {
	dir.auth = dir.auth || auth
	switch {
	case manifest.Present:
		dir.manifestChanged = dir.manifestChanged || !dir.manifestPresent ||
			!reflect.DeepEqual(dir.manifest, manifest.Settings)
		dir.manifest, dir.manifestPresent, dir.manifestFinding = manifest.Settings, true, nil
		if manifest.Settings.unusable() {
			dir.manifestFinding = &projectscan.Warning{Code: warnSettingsUnusable}
		}
	case manifest.Noted:
		dir.manifest, dir.manifestPresent = opaqueLayer, true
		if dir.manifestFinding == nil {
			// The home's own read found no fault with it, so the composer.json changed between
			// the two reads, and later projects, which take the home as unsure, report why.
			dir.manifestFinding = &projectscan.Warning{Code: warnSettingsChanged}
		}
	default:
		dir.manifestChanged = dir.manifestChanged || dir.manifestPresent
		dir.manifest, dir.manifestPresent, dir.manifestFinding = settingsLayer{}, false, nil
	}
}

// homeStates caches the current account's homeState for one query, keyed by home and owner.
// systemXDG is the query's one look at /etc/xdg, and systemXDGDir when it is nil.
type homeStates struct {
	accounts  map[string]*homeState
	systemXDG func() bool
}

// stateFor returns the account's homeState, reading it on first use. continueReads is checked
// before each read, and a stop leaves the state's unread parts unknown.
func (states *homeStates) stateFor(home, owner string, storage fsscan.ErrClass,
	continueReads func() bool) *homeState {
	key := home + "\x00" + owner
	if state, found := states.accounts[key]; found {
		return state
	}
	// Accounts are scanned one at a time, and an account's projects and homeRows come before the
	// next account's, so another account's state, its settings and the reads it kept included,
	// is dropped here, and at most one account's is kept, whatever the number of accounts.
	look := states.systemXDG
	if look == nil {
		look = systemXDGDir
	}
	state := readHomeState(home, owner, storage, look, continueReads)
	states.accounts = map[string]*homeState{key: state}
	return state
}

// readHomeState reads an account's Composer homes and decides the config.json layer its projects
// merge.
func readHomeState(home, owner string, storage fsscan.ErrClass, systemXDG,
	continueReads func() bool) *homeState {
	state := &homeState{}
	var candidates []string
	if runtime.GOOS == "windows" {
		if !continueReads() {
			// The roaming folder lookup reads the account's registry, so a stop before it is a
			// stop, which the scan reports, not an undetermined home.
			state.layer, state.unsure = opaqueLayer, true
			return state
		}
		_, redirected, ok := seams.RoamingAppDataFor(owner, home)
		if !ok || redirected {
			state.undetermined, state.unsure, state.layer = true, true, opaqueLayer
			state.findings = []fileFinding{{homeConfigFile,
				projectscan.Warning{Code: warnHomeUndetermined}}}
			return state
		}
		candidates = []string{windowsComposerDir}
	} else {
		candidates = []string{xdgComposerDir, dotComposerDir}
	}
	// /etc/xdg is looked at once, and only when .config/composer exists, so both decisions below
	// come from one observation.
	xdgLooked, xdgSystem := false, false
	useXDG := func() bool {
		if !xdgLooked {
			xdgLooked, xdgSystem = true, systemXDG()
		}
		return xdgSystem
	}
	for _, rel := range candidates {
		dir, stopped := readComposerHome(home, owner, storage, rel, continueReads)
		if stopped {
			// Which home Composer uses, and its settings, are not known, and the scan reports
			// the stop, so no home is listed.
			state.dirs, state.layer, state.unsure = nil, opaqueLayer, true
			return state
		}
		state.dirs = append(state.dirs, dir)
		if runtime.GOOS == "windows" || rel == xdgComposerDir && dir.exists && !dir.unread && useXDG() {
			// Composer uses this home and never looks at .composer (Factory::getHomeDir at
			// 2.11.4), so a stop while reading it cannot discard this one.
			state.layer, state.findings, state.unsure = homeLayerOf(dir), dir.findings(), dir.unsure()
			return state
		}
	}
	// getHomeDir takes the first of the two that is_dir finds, and .config/composer when it finds
	// neither (Factory.php:91-98 at 2.11.4). A .config/composer that is there and was not read,
	// such as a symbolic link or one below a linked .config, may be one is_dir finds or not: it
	// follows a link to a directory, and fails on a link whose target is gone or is not a directory.
	// So with /etc/xdg a directory, that .config/composer is the home when .composer is not
	// there, and which of the two Composer uses is undecided when it is.
	xdg, dot := state.dirs[0], state.dirs[1]
	switch {
	case !xdg.exists:
		state.dirs = state.dirs[1:]
		state.layer, state.findings, state.unsure = homeLayerOf(dot), dot.findings(), dot.unsure()
	case !dot.exists && useXDG():
		state.dirs = state.dirs[:1]
		state.layer, state.findings, state.unsure = homeLayerOf(xdg), xdg.findings(), xdg.unsure()
	default:
		state.undecided, state.unsure = true, true
		state.layer = agreeingLayer(homeLayerOf(xdg), homeLayerOf(dot))
		state.findings = append([]fileFinding{{homeConfigFile,
			projectscan.Warning{Code: warnHomeUndecided}}}, xdg.findings()...)
		state.findings = append(state.findings, dot.findings()...)
	}
	return state
}

// agreeingLayer is the config.json layer the projects merge when either of two Composer homes may
// be the one Composer uses: each of vendor-dir, lock and preferred-install whose effective value
// is the same in both, with an unset value read as Composer's default and a vendor-dir as the
// relative path vendorDirRel gives (`vendor`, a lock of true and a preferred-install of `dist`),
// and unknown where they differ. allow-plugins is unknown, as an undecided home withholds every
// plugin_allowed.
func agreeingLayer(first, second settingsLayer) (layer settingsLayer) {
	defaultVendor := vendorLayer{state: layerSet, value: "vendor"}
	// A vendor-dir vendorDirRel follows is compared as the path it gives, so `deps` and `deps/`
	// agree.
	effectiveVendor := func(vendor vendorLayer) vendorLayer {
		if vendor.state == layerUnset {
			return defaultVendor
		}
		if rel, ok := vendorDirRel(vendor.value); vendor.state == layerSet && ok {
			vendor.value = rel
		}
		return vendor
	}
	// Either home may be the one Composer uses, so one it may stop at makes the layer opaque.
	layer.opaque = first.opaque || second.opaque
	layer.vendorUnsure = first.vendorUnsure || second.vendorUnsure
	layer.vendor = effectiveVendor(first.vendor)
	if layer.vendor != effectiveVendor(second.vendor) {
		layer.vendor = vendorLayer{state: layerUnknown}
	}
	effectiveLock := func(lock lockLayer) lockLayer {
		if lock.state == layerUnset {
			return lockLayer{state: layerSet, value: true}
		}
		return lock
	}
	layer.lock = effectiveLock(first.lock)
	if layer.lock != effectiveLock(second.lock) {
		layer.lock = lockLayer{state: layerUnknown}
	}
	// An all-`dist` object without `*` merges over the default `dist` as `dist`.
	effectivePrefer := func(prefer preferLayer) preferLayer {
		if prefer.state == layerUnset || prefer.patterns {
			return preferLayer{state: layerSet, value: "dist"}
		}
		return prefer
	}
	firstPrefer, secondPrefer := effectivePrefer(first.prefer), effectivePrefer(second.prefer)
	layer.prefer = firstPrefer
	if firstPrefer != secondPrefer {
		// Two values in modeled forms are each replaced by a later string or `*` object.
		replaceable := firstPrefer.state == layerSet && secondPrefer.state == layerSet && !layer.opaque
		layer.prefer = preferLayer{state: layerUnknown, replaceable: replaceable}
	}
	layer.allow = allowLayer{state: layerUnknown}
	return layer
}

// authWarning is the finding about a Composer home's auth.json.
var authWarning = projectscan.Warning{Code: warnHomeAuthUnread}

// homeLayerOf is the config.json layer a Composer home gives the projects: Composer's defaults for
// a directory that is absent, and an opaque layer for one that could not be read.
func homeLayerOf(dir composerHome) settingsLayer {
	if dir.unread {
		return opaqueLayer
	}
	return dir.config
}

// unsure reports whether the Composer home leaves its projects' and its global install's
// plugin_allowed unknown: it could not be read, or a settings file is one the table did not fully
// check, an opaque or refused one included, or an auth.json is or may be beside its composer.json
// or the target of a linked one. A home composer.json counts for every project, as
// PluginManager's constructor parses the global install's merged allow-plugins outside the try
// that Factory::createGlobalComposer puts around reading it, and that try catches only \Exception
// (PluginManager.php:96, Factory.php:505-509 at 2.11.4).
func (dir composerHome) unsure() bool {
	return dir.unread || dir.configFinding != nil || dir.manifestFinding != nil || dir.auth ||
		dir.config.opaque || dir.manifest.opaque || dir.manifest.refused
}

// findings are the findings about the Composer home's settings files, each with the file it
// names.
func (dir composerHome) findings() []fileFinding {
	if dir.unread {
		return []fileFinding{{homeConfigFile, dir.finding}}
	}
	var findings []fileFinding
	if dir.configFinding != nil {
		findings = append(findings, fileFinding{homeConfigFile, *dir.configFinding})
	}
	if dir.manifestFinding != nil {
		findings = append(findings, fileFinding{manifestFile, *dir.manifestFinding})
	}
	if dir.auth {
		findings = append(findings, fileFinding{authFile, authWarning})
	}
	return findings
}

// readComposerHome probes one Composer home directory as a project's directory is probed, so one
// a cloud storage provider holds, or on a network or userspace filesystem the home is not on, is
// not read, and reads its config.json and composer.json. stopped is set when continueReads
// stopped it before a read, and the directory is then not described.
func readComposerHome(home, owner string, storage fsscan.ErrClass, rel string,
	continueReads func() bool) (dir composerHome, stopped bool) {
	dir = composerHome{rel: rel}
	if !continueReads() {
		return dir, true
	}
	if seams.UnderCloudStorage(rel) {
		dir.exists, dir.unread = true, true
		dir.finding = projectscan.Warning{Code: warnHomeUnread, Class: fsscan.ClassCloudPlaceholder}
		return dir, false
	}
	probe := seams.ProbeProject(home, rel)
	switch class := fsscan.ClassifyError(probe); {
	case class == fsscan.ClassAbsent || fsscan.IsNotDirectory(probe):
		return dir, false
	case class == fsscan.ClassNone, class == storage:
	default:
		dir.exists, dir.unread = true, true
		dir.finding = projectscan.Warning{Code: warnHomeUnread, Class: class}
		return dir, false
	}
	dir.exists = true
	// manifestReadLinked is set when the read of composer.json followed a symbolic link, which a
	// later lstat of a file replaced since then would not show.
	manifestReadLinked := false
	for _, file := range []string{homeConfigFile, manifestFile} {
		if !continueReads() {
			return dir, true
		}
		layer, present, finding, linked := readSettingsFile(home, owner, storage, rel, file)
		if file == homeConfigFile {
			dir.config, dir.configFinding = layer, finding
		} else {
			dir.manifest, dir.manifestPresent, dir.manifestFinding = layer, present, finding
			manifestReadLinked = linked
		}
	}
	if !continueReads() {
		return dir, true
	}
	ownAuth := authPresent(home, rel)
	// The composer.json link look is a read like any other, so a stop before it stops the read.
	if !ownAuth && dir.manifestPresent && !manifestReadLinked && !continueReads() {
		return dir, true
	}
	// Factory::createComposer reads the auth.json beside the realpath of the global install's
	// composer.json (Factory.php:341-346 at 2.11.4), so a composer.json read through a symbolic
	// link, as the read or a later lstat finds it, or one whose kind could not be looked at, may
	// have one beside its target. One it
	// cannot read or decode stops the global install, and a non-array credential key raises a
	// TypeError createGlobalComposer does not catch, which stops Composer in every project
	// (Factory.php:505-510). The target's directory is not looked at, and the home is unsure,
	// as for the home's own auth.json. That auth.json's non-credential keys are
	// filtered out, so it cannot move the vendor-dir.
	dir.auth = ownAuth || dir.manifestPresent && (manifestReadLinked || manifestLinked(home, rel))
	if dir.auth {
		dir.authOpaque(ownAuth)
	}
	return dir, false
}

// authOpaque makes the Composer home's config.json layer opaque for an auth.json that is or may
// be there, as Factory::createConfig merges the home's auth.json whole into the config
// (Factory.php:210-218 at 2.11.4), so it can set allow-plugins, lock and preferred-install. The
// vendor-dir config.json gives, or the default, is still followed, so the install record there is
// listed, and with ownAuth, an auth.json that may be the home's own rather than one beside a
// linked composer.json's target, whose non-credential keys are filtered out,
// php_vendor_dir_unread is reported when there is none, as that auth.json may move it.
func (dir *composerHome) authOpaque(ownAuth bool) {
	dir.config.vendorUnsure = dir.config.vendorUnsure || ownAuth
	dir.config.allow = allowLayer{state: layerUnknown}
	dir.config.lock = lockLayer{state: layerUnknown}
	dir.config.prefer = preferLayer{state: layerUnknown}
	dir.config.opaque = true
}

// authPresent reports whether the Composer home rel has an auth.json, or one may be there: it is
// looked at with lstatBelow, never opened or followed, and any answer but absent, such as a path
// that leaves home, counts as present.
func authPresent(home, rel string) bool {
	_, err := lstatBelow(home, filepath.Join(rel, authFile))
	return err == nil || fsscan.ClassifyError(err) != fsscan.ClassAbsent && !fsscan.IsNotDirectory(err)
}

// manifestLinked reports whether the Composer home rel's composer.json is a symbolic link, or its
// kind could not be looked at, with lstatBelow.
func manifestLinked(home, rel string) bool {
	info, err := lstatBelow(home, filepath.Join(rel, manifestFile))
	return err != nil || info.Mode()&os.ModeSymlink != 0
}

// projectAuthPresent reports whether a project whose composer.json is there has an auth.json, or
// may have one, beside it. Factory::createComposer reads the auth.json beside the composer.json's
// realpath, and JsonFile::validateSchema and JsonFile::read throw on one it cannot read or decode,
// before it reads composer.lock or loads any plugin (Factory.php:341-346 and JsonFile.php:99-106,
// 205-215 at 2.11.4). auth.json is looked at as authPresent looks at a Composer home's, never
// opened, and a composer.json that is a symbolic link, whose target's directory is not looked
// at, counts as one that may have an auth.json beside it, and so does one whose kind could not be
// looked at for any reason but its absence. continueReads is checked before each look, and a stop
// leaves the auth.json not ruled out. beside is set when the look at the auth.json beside the
// composer.json itself found one or could not rule it out, and not for a stop, which leaves it not
// ruled out without that look. That look is made for a link and a kind not looked at too, as a
// Composer home's own auth.json is the one beside the composer.json, which Factory::createConfig
// merges whatever the composer.json is (Factory.php:210-217 at 2.11.4).
func projectAuthPresent(home, rel string, continueReads func() bool) (present, beside bool) {
	if !continueReads() {
		return true, false
	}
	info, err := lstatBelow(home, filepath.Join(rel, manifestFile))
	linked := err == nil && info.Mode()&os.ModeSymlink != 0 ||
		err != nil && fsscan.ClassifyError(err) != fsscan.ClassAbsent && !fsscan.IsNotDirectory(err)
	if !continueReads() {
		return true, false
	}
	beside = authPresent(home, rel)
	return linked || beside, beside
}

// readSettingsFile reads a composer.json or config.json in a directory below the home. An absent
// file is the unset layer. One that could not be read is unknown, with the read's finding, and
// one that could not be parsed is unknown, with php_settings_unusable. linked is set when the
// read followed a symbolic link.
func readSettingsFile(home, owner string, storage fsscan.ErrClass, dirRel,
	file string) (layer settingsLayer, present bool, finding *projectscan.Warning, linked bool) {
	maxSize := int64(maxSettingsSize)
	if file == manifestFile {
		maxSize = maxLockfileSize
	}
	data, finding, present, linked := readBelowLinked(home, owner, storage, dirRel, file, maxSize)
	if finding != nil {
		return opaqueLayer, true, finding, linked
	}
	if !present {
		return settingsLayer{}, false, nil, false
	}
	layer = readSettings(data, file == manifestFile)
	if layer.unusable() {
		return layer, true, &projectscan.Warning{Code: warnSettingsUnusable}, linked
	}
	return layer, true, nil, linked
}

// readBelow reads a file at a fixed path below a directory in the home, as the scan reads a
// project's source file: each component opened with symbolic links refused, a link in the last
// component followed one hop when fsscan accepts its target, and the owner and hard link checks
// applied. present is false for an absent file, and finding is set for one that is there and was
// not read.
func readBelow(home, owner string, storage fsscan.ErrClass, dirRel, file string,
	maxSize int64) (data []byte, finding *projectscan.Warning, present bool) {
	data, finding, present, _ = readBelowLinked(home, owner, storage, dirRel, file, maxSize)
	return data, finding, present
}

// readBelowLinked reads a file as readBelow does, and reports whether the read went on to a
// symbolic link's target.
func readBelowLinked(home, owner string, storage fsscan.ErrClass, dirRel, file string,
	maxSize int64) (data []byte, finding *projectscan.Warning, present, linked bool) {
	opts := seams.ReadOpts(maxSize, owner)
	data, err := fsscan.ReadProjectFile(home, dirRel, file, opts)
	if fsscan.IsNotDirectory(err) {
		return nil, nil, false, false
	}
	if fsscan.ClassifyError(err) == fsscan.ClassRefusedPath {
		linked = true
		linkDir := filepath.Join(dirRel, filepath.Dir(file))
		data, err = fsscan.ReadLinkTarget(home, storage, linkDir, filepath.Base(file), opts,
			seams.LinkChecks(), err)
	}
	if err == nil {
		return data, nil, true, linked
	}
	switch fsscan.ClassifyError(err) {
	case fsscan.ClassAbsent:
		return nil, nil, false, false
	case fsscan.ClassCloudPlaceholder:
		return nil, &projectscan.Warning{Code: projectscan.WarnSourceCloudPlaceholder}, true, linked
	case fsscan.ClassRefusedPath:
		return nil, &projectscan.Warning{Code: projectscan.WarnSourceLinkRefused}, true, linked
	}
	if warning, report := projectscan.ReadFailure(err, maxSize); report {
		return nil, &warning, true, linked
	}
	return nil, nil, false, false
}

// readRecord reads an install record, at a path below a project or Composer home whose own directory
// was probed, as readBelow does. Each directory on the way, such as vendor and vendor/composer, can
// be a mount of its own, so it gets the storage checks that directory got, topmost first, before
// anything in it is opened, and nothing below the first one not read is looked at. continueReads is
// checked before each probe and again before the read, because a probe can stall on a mount, and
// stopped is set when it stopped the read.
//
// A directory on a network or userspace filesystem is read when the home is on that kind of
// filesystem too, as a project is. Below a directory that is absent or is not a directory, the
// record is absent. Nothing is opened in one that is a symbolic link, or whose probe failed for
// another reason, which leaves its storage undecided.
func readRecord(home, owner string, storage fsscan.ErrClass, dirRel, file string,
	continueReads func() bool) (data []byte, finding *projectscan.Warning, present, stopped bool) {
	for index := range len(file) {
		if !os.IsPathSeparator(file[index]) {
			continue
		}
		if !continueReads() {
			return nil, nil, false, true
		}
		// A vendor-dir can name a cloud storage provider's folder, which is refused by its path.
		dir, probe := filepath.Join(dirRel, file[:index]), fsscan.ErrCloudPlaceholder
		if !seams.UnderCloudStorage(dir) {
			probe = seams.ProbeProject(home, dir)
		}
		class := fsscan.ClassifyError(probe)
		if class == fsscan.ClassAbsent || fsscan.IsNotDirectory(probe) {
			return nil, nil, false, false
		}
		if class != fsscan.ClassNone && class != storage {
			return nil, unreadDirFinding(probe), true, false
		}
	}
	if !continueReads() {
		return nil, nil, false, true
	}
	data, finding, present = readBelow(home, owner, storage, dirRel, file, maxLockfileSize)
	return data, finding, present, false
}

// unreadDirFinding is the finding about an install record below a directory readRecord does not
// read, for the error its probe gave.
func unreadDirFinding(probe error) *projectscan.Warning {
	switch class := fsscan.ClassifyError(probe); class {
	case fsscan.ClassNetworkFilesystem, fsscan.ClassUserspaceFilesystem:
		return &projectscan.Warning{Code: warnSourceDirElsewhere, Class: class}
	case fsscan.ClassCloudPlaceholder:
		return &projectscan.Warning{Code: projectscan.WarnSourceCloudPlaceholder}
	case fsscan.ClassRefusedPath:
		return &projectscan.Warning{Code: projectscan.WarnSourceLinkRefused}
	}
	finding, _ := projectscan.ReadFailure(probe, maxLockfileSize)
	return &finding
}

// homeRows lists the global install of each Composer home Composer can use that exists, with the
// home directory as project_path: one installed row per package its install record lists. Its vendor-dir and
// allow-plugins come from the home's config.json merged with its composer.json, as Composer
// creates the global install with the home as its project (Factory::createGlobalComposer at
// 2.11.4). Without a composer.json in the home, createComposer fails and Composer loads no global
// plugin, so plugin_allowed is 0, unless the home is unsure. When which of two directories
// Composer uses is undecided, each of the two that is there is listed and
// php_composer_home_undecided is reported beside them. Each home listed is also a Composer project,
// whose composer.lock and composer.phar list gives through homeProjectRows, unless a project's scan
// listed them. pathFilter is the query's project_path constraint, nil without one: on Windows, one
// that names the home in another letter case is no project of the scan's, so it is listed here
// under the spelling the query has.
func homeRows(states *homeStates, list func(projectscan.ProjectScope, []parseResult) []row,
	pathFilter map[string]struct{}) func(scope projectscan.HomeScope) []row {
	return func(scope projectscan.HomeScope) []row {
		spellings := namedSpellings(scope, pathFilter)
		if !composerHomeWanted(scope) && len(spellings) == 0 {
			// No directory a row could be listed under is asked about, so nothing is read and
			// the budget is not checked, and a read a project's scan kept is dropped.
			if state, found := states.accounts[scope.Home+"\x00"+scope.Owner]; found {
				state.reads = nil
			}
			return nil
		}
		// Once a check stops the read, every later one does, so nothing after it is read.
		allowed, stopped := scope.Continue, false
		scope.Continue = func() bool {
			stopped = stopped || !allowed()
			return !stopped
		}
		state := states.stateFor(scope.Home, scope.Owner, scope.Storage, scope.Continue)
		defer func() { state.reads = nil }()
		var rows []row
		// add lists one directory. A stop while it is read leaves all of its rows incomplete,
		// and the directories after it are not listed.
		add := func(directoryRows func() []row) {
			if stopped {
				return
			}
			listed := directoryRows()
			for index := range listed {
				listed[index].ScanComplete = listed[index].ScanComplete && !stopped
			}
			rows = append(rows, listed...)
		}
		for _, spelling := range spellings {
			add(func() []row { return spellingRows(state, scope, spelling, list) })
		}
		if state.undetermined {
			add(func() []row { return undeterminedRows(state, scope, list) })
			return rows
		}
		for index := range state.dirs {
			add(func() []row { return composerHomeRows(state, scope, index, list) })
		}
		return rows
	}
}

// spellingRows lists the Windows Composer home under a spelling a project_path constraint names it
// by. A home that was not read, or that could not be determined, is reported under that spelling, as
// it is under its own.
func spellingRows(state *homeState, scope projectscan.HomeScope, spelling devclients.Project,
	list func(projectscan.ProjectScope, []parseResult) []row) []row {
	if state.listed[spelling.Abs] {
		return nil
	}
	for _, dir := range state.dirs {
		if dir.unread && samePathKey(dir.rel) == samePathKey(spelling.Rel) {
			return []row{{ProjectPath: spelling.Abs, Warning: dir.finding}}
		}
	}
	var rows []row
	if folderReadable(scope, spelling.Rel) {
		rows, _ = homeProjectRows(scope, spelling, list)
	}
	// The lock file's or the install record's rows report an undetermined home beside them.
	if state.undetermined && !slices.ContainsFunc(rows, func(listed row) bool {
		return listed.Warning.Code == warnHomeUndetermined
	}) {
		rows = append(rows, row{ProjectPath: spelling.Abs, Warning: undeterminedFinding})
	}
	return rows
}

// undeterminedRows lists the conventional Windows Composer home when the roaming folder could not
// be determined. The folder is there or not whatever the roaming folder is, and its files are
// listed as a project's are, incomplete, as the home is unsure.
func undeterminedRows(state *homeState, scope projectscan.HomeScope,
	list func(projectscan.ProjectScope, []parseResult) []row) []row {
	path := filepath.Join(scope.Home, windowsComposerDir)
	var rows []row
	if scope.Wanted(path) && folderReadable(scope, windowsComposerDir) {
		rows, _ = homeProjectRows(scope, devclients.Project{Rel: windowsComposerDir, Abs: path}, list)
	}
	if !state.undeterminedReported {
		rows = append(rows, row{ProjectPath: path,
			Warning: projectscan.Warning{Code: warnHomeUndetermined}})
	}
	return rows
}

// composerHomeRows lists the Composer home state.dirs[index]: its composer.lock and composer.phar,
// unless a project's scan listed them, and its global install. A stop while the first two are read
// leaves the global install unlisted, also when a project's scan kept its install record. A home that
// was not read is one finding, beside php_composer_home_undecided when it may not be the home.
func composerHomeRows(state *homeState, scope projectscan.HomeScope, index int,
	list func(projectscan.ProjectScope, []parseResult) []row) []row {
	dir := state.dirs[index]
	path := filepath.Join(scope.Home, dir.rel)
	if !dir.exists || !scope.Wanted(path) {
		return nil
	}
	var rows []row
	stopped := false
	if dir.unread {
		rows = append(rows, row{ProjectPath: path, Warning: dir.finding})
	} else if !state.listed[path] {
		rows, stopped = homeProjectRows(scope, devclients.Project{Rel: dir.rel, Abs: path}, list)
		// The project's rows leave what they read and reported in the home's state.
		dir = state.dirs[index]
	}
	if state.undecided && !state.undecidedReported[dir.rel] {
		rows = append(rows, row{ProjectPath: path,
			Warning: projectscan.Warning{Code: warnHomeUndecided}})
	}
	if stopped || dir.unread {
		return rows
	}
	return append(rows, globalRows(state, scope, dir, path, homeReported{
		manifestFile: state.manifestReported[dir.rel], homeConfigFile: state.configReported[dir.rel],
		authFile: state.authReported[dir.rel]})...)
}

// homeProjectRows lists a Composer home's composer.lock and composer.phar as the scan lists a
// project's: composer.json, composer.lock and composer.phar are read with the same checks, a file
// that was not read or parsed is one finding, and list, which projectRows returned, gives the rows.
// A stop, which it reports, leaves the files after it unread and the rows incomplete, and one before
// list skips it.
func homeProjectRows(scope projectscan.HomeScope, project devclients.Project,
	list func(projectscan.ProjectScope, []parseResult) []row) ([]row, bool) {
	stopped := false
	projectScope := projectscan.ProjectScope{Home: scope.Home, Owner: scope.Owner,
		Storage: scope.Storage, Project: project, Continue: func() bool {
			stopped = stopped || !scope.Continue()
			return !stopped
		}}
	var rows []row
	values := make([]parseResult, len(sourceFiles))
	for index, file := range sourceFiles {
		if !projectScope.Continue() {
			break
		}
		data, unread, present := readBelow(scope.Home, scope.Owner, scope.Storage, project.Rel, file,
			maxLockfileSize)
		var findings []projectscan.Warning
		switch {
		case unread != nil:
			findings = []projectscan.Warning{*unread}
		case present:
			parsed := parseFile(file, data)
			values[index], findings = parsed.Value, parsed.Findings
		}
		values[index].Noted = len(findings) > 0
		for _, finding := range findings {
			rows = append(rows, row{SourceFile: file, Warning: finding})
		}
	}
	if !stopped {
		rows = append(rows, list(projectScope, values)...)
	}
	for index := range rows {
		rows[index].ProjectPath = project.Abs
		rows[index].ScanComplete = rows[index].ScanComplete && !stopped
	}
	return rows, stopped
}

// namedSpellings are the paths of pathFilter that name the Windows Composer home in another letter
// case, which the scan leaves to homeRows as it folds case there. Elsewhere such a path is a
// project the scan reads, so there are none. One the scan lists no row under, such as one longer than
// a project path can be, is left out, so it is not read.
func namedSpellings(scope projectscan.HomeScope, pathFilter map[string]struct{}) []devclients.Project {
	var spellings []devclients.Project
	for path := range pathFilter {
		if !scope.Wanted(path) {
			continue
		}
		rel, err := fsscan.ContainProjectPath(scope.Home, path, false)
		if err != nil || filepath.Join(scope.Home, rel) != path || rel == windowsComposerDir ||
			samePathKey(rel) != samePathKey(windowsComposerDir) {
			continue
		}
		spellings = append(spellings, devclients.Project{Rel: rel, Abs: path})
	}
	slices.SortFunc(spellings, func(first, second devclients.Project) int {
		return strings.Compare(first.Abs, second.Abs)
	})
	return spellings
}

// folderReadable reports whether a directory below the home is there and stored where the scan
// reads a project's, once the scope allows the look.
func folderReadable(scope projectscan.HomeScope, rel string) bool {
	if !scope.Continue() || seams.UnderCloudStorage(rel) {
		return false
	}
	class := fsscan.ClassifyError(seams.ProbeProject(scope.Home, rel))
	return class == fsscan.ClassNone || class == scope.Storage
}

// composerHomeWanted reports whether the query asks about a directory homeRows can list rows
// under: the Windows Composer home, or on macOS and Linux either of the two Composer homes.
func composerHomeWanted(scope projectscan.HomeScope) bool {
	candidates := []string{xdgComposerDir, dotComposerDir}
	if runtime.GOOS == "windows" {
		candidates = []string{windowsComposerDir}
	}
	for _, rel := range candidates {
		if scope.Wanted(filepath.Join(scope.Home, rel)) {
			return true
		}
	}
	return false
}

// globalSettings is the merged settings of one Composer home's global install, and the
// allow-plugins its plugin rows are decided by, as globalRows describes. When the home is unsure,
// as the account's homes are (unsure) or as this one is after a project's scan read its
// composer.json, each finding about this home's settings files is reported, except one reported
// says a project's rows reported under the same project_path.
func globalSettings(report *reporter, dir composerHome, unsure bool,
	reported homeReported) (merged, allowLayer) {
	settings := mergeSettings(dir.config, homeConfigFile, dir.manifest, manifestFile)
	settings.homeUnsure = globalUnsure(unsure, dir)
	if settings.homeUnsure {
		for _, finding := range dir.findings() {
			if !reported[finding.file] {
				report.now(finding.file, finding.warning)
			}
		}
	}
	if dir.manifestChanged {
		// The vendor-dir is still followed, as the install record there is on disk.
		report.now(manifestFile, projectscan.Warning{Code: warnSettingsChanged})
	}
	allow := settings.allow
	if !dir.manifestPresent {
		allow = allowLayer{state: layerSet, isBoolean: true, boolean: false}
		settings.allowFrom = ""
	}
	return settings, allow
}

// globalUnsure reports whether a Composer home's global install has its plugin_allowed withheld
// and its rows incomplete: the account's homes are unsure (accountUnsure), the home is unsure, as
// after a project's scan found an auth.json beside its composer.json or did not read it, or a
// project's scan read its composer.json differently from the home's own read. globalSettings, for
// the global rows, and globalRecord, for every project's lock file, both decide with it, so the two
// cannot disagree.
func globalUnsure(accountUnsure bool, dir composerHome) bool {
	return accountUnsure || dir.unsure() || dir.manifestChanged
}

// homeReported names each of a Composer home's settings files, by file name, that had a finding a
// project's rows reported under the project_path its global install uses.
type homeReported map[string]bool

// globalRows lists one Composer home's global install, from the read of its install record the
// projects' lock files were decided from, if any. When the account's homes are unsure, every plugin_allowed
// is withheld and counted and every row is incomplete. Otherwise a home without a composer.json
// loads no plugin, so its plugins read 0.
func globalRows(state *homeState, scope projectscan.HomeScope, dir composerHome, path string,
	reported homeReported) []row {
	report := newReporter(path)
	settings, allow := globalSettings(report, dir, state.unsure, reported)
	report.installed(settings, allow, path,
		state.homeRead(scope.Home, scope.Owner, scope.Storage, dir.rel, scope.Continue), false)
	return report.rows
}
