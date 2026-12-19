package php_packages

import (
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"slices"
	"strings"

	"github.com/macadmins/osquery-extension/pkg/fsscan"
	"github.com/macadmins/osquery-extension/pkg/projectscan"
)

// The Composer home is `$COMPOSER_HOME`, or on Windows `%APPDATA%/Composer`, or elsewhere
// `$XDG_CONFIG_HOME/composer` (`.config/composer` in the home without it) when Composer uses the
// XDG layout and that directory exists, and `.composer` in the home otherwise. Composer uses the
// XDG layout when any environment variable starting with `XDG_` is set or `/etc/xdg` is a
// directory (Factory::getHomeDir and Factory::useXdg in src/Composer/Factory.php at 2.11.4). The
// account's environment is not visible here, so `$COMPOSER_HOME` and `$XDG_CONFIG_HOME` are not
// known and only the default directories are read, and when `/etc/xdg` is not a directory and
// `.config/composer` exists, which of the two Composer uses is undecided.

// The Composer home directories read in a home on macOS and Linux, relative to it.
var (
	dotComposerDir = ".composer"
	xdgComposerDir = filepath.Join(".config", "composer")
)

// windowsComposerDir is the Composer home in the conventional roaming application data folder.
var windowsComposerDir = filepath.Join("AppData", "Roaming", "Composer")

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
	// config is config.json's layer, configFinding the finding about it, if any, and
	// configUnknown the settings config.json itself left unknown, before an auth.json made config
	// opaque, which the finding is reported beside.
	config        settingsLayer
	configFinding *projectscan.Warning
	configUnknown settingMask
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
	// the conventional one in the profile, and undecided when which of two directories Composer uses is not known.
	undetermined, undecided bool
	// layer is the home's config.json as every project of the account reads it, and findings the
	// rows to report about it, beside a project's rows, when it made a value one names unknown.
	layer    settingsLayer
	findings []scopedFinding
	// manifestFindings are the findings about a Composer home's composer.json that made layer
	// opaque, reported beside a project's rows as composer.json findings, and authFindings those
	// about a Composer home's auth.json, reported as auth.json findings.
	manifestFindings, authFindings []scopedFinding
	// manifestReported names, by rel, each Composer home a project's scan, under the project_path
	// homeRows uses, reported its composer.json was not read or unusable, and configReported and
	// authReported each one whose config.json or auth.json findings a project's rows reported
	// there, so a finding is not reported twice.
	manifestReported, configReported, authReported map[string]bool
}

// scopedFinding is a finding about a settings file and the settings it left unknown, the only
// ones it is reported beside.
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
// directory, as two spellings that differ in letter case are on a case-insensitive volume. Tests
// substitute it.
var sameDirectory = func(home, first, second string) bool {
	firstInfo, err := lstatBelow(home, first)
	if err != nil || !firstInfo.IsDir() {
		return false
	}
	secondInfo, err := lstatBelow(home, second)
	return err == nil && secondInfo.IsDir() && os.SameFile(firstInfo, secondInfo)
}

// lstatBelow describes rel, relative to home, without following a symbolic link in its last
// component. It resolves the path below home with os.Root, so a component replaced by a link
// after the directory was probed cannot make it look at anything outside home.
func lstatBelow(home, rel string) (os.FileInfo, error) {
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
// key, so its refused spelling is never looked at.
func (state *homeState) composerHomeOf(home, rel string) (composerHome, bool) {
	for _, dir := range state.dirs {
		if !dir.exists {
			continue
		}
		dirRel, projectRel := filepath.Clean(dir.rel), filepath.Clean(rel)
		if samePathKey(dirRel) == samePathKey(projectRel) ||
			(!dir.unread && strings.EqualFold(dirRel, projectRel) &&
				sameDirectory(home, dirRel, projectRel)) {
			return dir, true
		}
	}
	return composerHome{}, false
}

// useManifest replaces the composer.json of the Composer home rel with what a project's scan read
// of it, so the home's lock file and its install record are decided from one snapshot.
func (state *homeState) useManifest(rel string, manifest parseResult) {
	for index := range state.dirs {
		if state.dirs[index].rel == rel {
			state.dirs[index].withManifest(manifest)
		}
	}
}

// withManifest sets the directory's composer.json from a project's scan of it: the layer and the
// unusable finding of one it parsed, an unknown layer for one it reported as not read, keeping
// the home's own finding about it, which the global install reports unless the project's rows
// reported it under the same project_path, and an absent one otherwise.
func (dir *composerHome) withManifest(manifest parseResult) {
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
	default:
		dir.manifestChanged = dir.manifestChanged || dir.manifestPresent
		dir.manifest, dir.manifestPresent, dir.manifestFinding = settingsLayer{}, false, nil
	}
}

// homeStates caches each account's homeState for one query, keyed by home and owner.
type homeStates map[string]*homeState

// stateFor returns the account's homeState, reading it on first use. continueReads is checked
// before each read, and a stop leaves the state's unread parts unknown.
func (states homeStates) stateFor(home, owner string, storage fsscan.ErrClass,
	continueReads func() bool) *homeState {
	key := home + "\x00" + owner
	if state, found := states[key]; found {
		return state
	}
	state := readHomeState(home, owner, storage, continueReads)
	states[key] = state
	return state
}

// readHomeState reads an account's Composer homes and decides the config.json layer its projects
// merge.
func readHomeState(home, owner string, storage fsscan.ErrClass,
	continueReads func() bool) *homeState {
	state := &homeState{}
	var candidates []string
	if runtime.GOOS == "windows" {
		_, redirected, ok := seams.RoamingAppDataFor(owner, home)
		if !ok || redirected {
			state.undetermined = true
			state.layer = opaqueLayer
			state.findings = []scopedFinding{{projectscan.Warning{Code: warnHomeUndetermined},
				opaqueLayer.unknownSettings()}}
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
			xdgLooked, xdgSystem = true, systemXDGDir()
		}
		return xdgSystem
	}
	for _, rel := range candidates {
		dir, stopped := readComposerHome(home, owner, storage, rel, continueReads)
		if stopped {
			// Which home Composer uses, and its settings, are not known, and the scan reports
			// the stop, so no home is listed.
			state.dirs, state.layer = nil, opaqueLayer
			return state
		}
		state.dirs = append(state.dirs, dir)
		if runtime.GOOS == "windows" || rel == xdgComposerDir && dir.exists && useXDG() {
			// Composer uses this home and never looks at .composer (Factory::getHomeDir at
			// 2.11.4), so a stop while reading it cannot discard this one.
			state.layer, state.findings, state.manifestFindings = projectLayerOf(dir)
			state.authFindings = authFindingsOf(dir)
			return state
		}
	}
	xdg, dot := state.dirs[0], state.dirs[1]
	switch {
	case !xdg.exists || useXDG():
		state.dirs = state.dirs[1:]
		state.layer, state.findings, state.manifestFindings = projectLayerOf(dot)
		state.authFindings = authFindingsOf(dot)
	default:
		state.undecided = true
		xdgLayer, xdgFindings, xdgManifestFindings := projectLayerOf(xdg)
		dotLayer, dotFindings, dotManifestFindings := projectLayerOf(dot)
		state.manifestFindings = append(xdgManifestFindings, dotManifestFindings...)
		state.authFindings = authFindingsOf(xdg, dot)
		var differ settingMask
		state.layer, differ = agreeingLayer(xdgLayer, dotLayer)
		// A setting that differs is unknown because of the undecided home, and any setting can
		// still be unknown because of either home's own finding, so each is kept with the
		// settings it left unknown.
		if differ != 0 {
			state.findings = []scopedFinding{{projectscan.Warning{Code: warnHomeUndecided}, differ}}
		}
		state.findings = append(state.findings, xdgFindings...)
		state.findings = append(state.findings, dotFindings...)
	}
	return state
}

// agreeingLayer is the config.json layer the projects merge when either of two Composer homes may
// be the one Composer uses: each setting whose effective value is the same in both, with an unset
// value read as Composer's default and a vendor-dir as the relative path vendorDirRel gives (`vendor`, an empty allow-plugins, which merges as an unset one
// does, a lock of true and a preferred-install of `dist`), and unknown where they differ. differ names the settings that differ.
func agreeingLayer(first, second settingsLayer) (layer settingsLayer, differ settingMask) {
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
	effectiveAllow := func(allow allowLayer) allowLayer {
		if allow.state == layerUnset {
			return allowLayer{state: layerSet}
		}
		return allow
	}
	// Either home may be the one Composer uses, so one it may stop at makes the layer opaque.
	layer.opaque = first.opaque || second.opaque
	layer.vendorUnsure = first.vendorUnsure || second.vendorUnsure
	layer.vendor = effectiveVendor(first.vendor)
	if layer.vendor != effectiveVendor(second.vendor) {
		layer.vendor, differ = vendorLayer{state: layerUnknown}, differ|settingVendor
	}
	effectiveLock := func(lock lockLayer) lockLayer {
		if lock.state == layerUnset {
			return lockLayer{state: layerSet, value: true}
		}
		return lock
	}
	layer.lock = effectiveLock(first.lock)
	if layer.lock != effectiveLock(second.lock) {
		layer.lock, differ = lockLayer{state: layerUnknown}, differ|settingLock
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
		differ |= settingPrefer
	}
	// Two allow-plugins that differ in any way are not compared further: which home's value
	// decides a plugin is not computed, and mergeSettings keeps only a refusal the project gives
	// whichever home Composer uses. Either home's value Composer stops on stops it when that home
	// is the one it uses.
	firstAllow, secondAllow := effectiveAllow(first.allow), effectiveAllow(second.allow)
	layer.allow = firstAllow
	if firstAllow.state != secondAllow.state || firstAllow.isBoolean != secondAllow.isBoolean ||
		firstAllow.boolean != secondAllow.boolean || firstAllow.integerKey != secondAllow.integerKey ||
		firstAllow.scalar != secondAllow.scalar || !slices.Equal(firstAllow.rules, secondAllow.rules) {
		layer.allow = allowLayer{state: layerUnknown, undecided: true,
			integerKey: firstAllow.integerKey || secondAllow.integerKey,
			scalar:     firstAllow.scalar || secondAllow.scalar}
		differ |= settingAllow
	}
	return layer, differ
}

// authFinding is the finding about a Composer home's auth.json, which leaves every setting unknown.
var authFinding = scopedFinding{projectscan.Warning{Code: warnHomeAuthUnread},
	opaqueLayer.unknownSettings()}

// authFindingsOf returns the auth.json finding when any of dirs has an auth.json.
func authFindingsOf(dirs ...composerHome) []scopedFinding {
	for _, dir := range dirs {
		if dir.auth {
			return []scopedFinding{authFinding}
		}
	}
	return nil
}

// projectLayerOf is the config.json layer a Composer home gives the projects, the findings to
// report when it makes a value unknown, each with the settings it left unknown, and the findings
// about the home's composer.json when that made the layer opaque. A directory that is absent gives
// Composer's defaults. A project's PluginManager constructor also parses the global install's
// merged allow-plugins (PluginManager.php:96 at 2.11.4), outside the try that
// Factory::createGlobalComposer puts around reading the home's composer.json, so a home
// composer.json the global install loads with an allow-plugins key PHP stores as an integer, or
// whose merge with config.json keeps an allow-plugins Composer stops on, stops Composer in every
// project, and so may one that could not be read. createGlobalComposer catches only \Exception
// (Factory.php:505-509), so a composer.json readSettings takes as refused, such as one with an
// integer `config` key, a `{$` string or a `home` of null, may throw a TypeError past it; one the
// schema check alone refuses, which Composer catches, is taken the same way, a false incomplete.
// Each makes the layer opaque.
func projectLayerOf(dir composerHome) (settingsLayer, []scopedFinding, []scopedFinding) {
	layer, findings := dir.config, []scopedFinding(nil)
	switch {
	case dir.unread:
		return opaqueLayer, []scopedFinding{{dir.finding, opaqueLayer.unknownSettings()}}, nil
	case dir.configFinding != nil:
		findings = []scopedFinding{{*dir.configFinding, dir.configUnknown}}
	}
	manifest := dir.manifest
	global := mergeSettings(dir.config, homeConfigFile, manifest, manifestFile)
	manifestStops := manifest.allow.integerKey || manifest.refused || manifest.opaque && !manifest.unparsed
	if !dir.manifestPresent || !global.allow.mayStop() && !manifestStops {
		return layer, findings, nil
	}
	layer.allow = allowLayer{state: layerUnknown}
	layer.lock = lockLayer{state: layerUnknown}
	layer.prefer = preferLayer{state: layerUnknown}
	layer.opaque = true
	opaqueSettings := opaqueLayer.unknownSettings() &^ settingVendor
	if !manifestStops && dir.manifestFinding == nil && global.allowFrom == homeConfigFile &&
		len(findings) > 0 {
		// config.json's allow-plugins, which a usable composer.json without one keeps, is the
		// value Composer stops on, so config.json's finding is the one reported.
		findings[0].settings |= opaqueSettings
		return layer, findings, nil
	}
	finding := projectscan.Warning{Code: warnSettingsUnusable}
	if dir.manifestFinding != nil {
		finding = *dir.manifestFinding
	}
	return layer, findings, []scopedFinding{{finding, opaqueSettings}}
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
	for _, file := range []string{homeConfigFile, manifestFile} {
		if !continueReads() {
			return dir, true
		}
		layer, present, finding := readSettingsFile(home, owner, storage, rel, file)
		if file == homeConfigFile {
			dir.config, dir.configFinding, dir.configUnknown = layer, finding, layer.unknownSettings()
		} else {
			dir.manifest, dir.manifestPresent, dir.manifestFinding = layer, present, finding
		}
	}
	if !continueReads() {
		return dir, true
	}
	ownAuth := authPresent(home, rel)
	// Factory::createComposer reads the auth.json beside the realpath of the global install's
	// composer.json (Factory.php:341-346 at 2.11.4), so a composer.json read through a symbolic
	// link, or one whose kind could not be looked at, may have one beside its target. One it
	// cannot read or decode stops the global install, and a non-array credential key raises a
	// TypeError createGlobalComposer does not catch, which stops Composer in every project
	// (Factory.php:505-510). The target's directory is not looked at, and the home's settings
	// are opaque, as for the home's own auth.json. That auth.json's non-credential keys are
	// filtered out, so it cannot move the vendor-dir.
	dir.auth = ownAuth || dir.manifestPresent && dir.manifestFinding == nil && manifestLinked(home, rel)
	if dir.auth {
		// The vendor-dir config.json gives, or the default, is still followed, so the install
		// record there is listed, and its rows are incomplete when the home's own auth.json may
		// move it.
		dir.config.vendorUnsure = ownAuth
		dir.config.allow = allowLayer{state: layerUnknown}
		dir.config.lock = lockLayer{state: layerUnknown}
		dir.config.prefer = preferLayer{state: layerUnknown}
		dir.config.opaque = true
	}
	return dir, false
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
// at, counts as one that may have an auth.json beside it.
func projectAuthPresent(home, rel string) bool {
	if info, err := lstatBelow(home, filepath.Join(rel, manifestFile)); err == nil &&
		info.Mode()&os.ModeSymlink != 0 {
		return true
	}
	return authPresent(home, rel)
}

// readSettingsFile reads a composer.json or config.json in a directory below the home. An absent
// file is the unset layer. One that could not be read is unknown, with the read's finding, and
// one that could not be parsed is unknown, with php_settings_unusable.
func readSettingsFile(home, owner string, storage fsscan.ErrClass, dirRel,
	file string) (settingsLayer, bool, *projectscan.Warning) {
	maxSize := int64(maxSettingsSize)
	if file == manifestFile {
		maxSize = maxLockfileSize
	}
	data, finding, present := readBelow(home, owner, storage, dirRel, file, maxSize)
	if finding != nil {
		return opaqueLayer, true, finding
	}
	if !present {
		return settingsLayer{}, false, nil
	}
	layer := readSettings(data, file == manifestFile)
	if layer.unusable() {
		return layer, true, &projectscan.Warning{Code: warnSettingsUnusable}
	}
	return layer, true, nil
}

// readBelow reads a file at a fixed path below a directory in the home, as the scan reads a
// project's source file: each component opened with symbolic links refused, a link in the last
// component followed one hop when fsscan accepts its target, and the owner and hard link checks
// applied. present is false for an absent file, and finding is set for one that is there and was
// not read.
func readBelow(home, owner string, storage fsscan.ErrClass, dirRel, file string,
	maxSize int64) (data []byte, finding *projectscan.Warning, present bool) {
	opts := seams.ReadOpts(maxSize, owner)
	data, err := fsscan.ReadProjectFile(home, dirRel, file, opts)
	if fsscan.IsNotDirectory(err) {
		return nil, nil, false
	}
	if fsscan.ClassifyError(err) == fsscan.ClassRefusedPath {
		linkDir := filepath.Join(dirRel, filepath.Dir(file))
		data, err = fsscan.ReadLinkTarget(home, storage, linkDir, filepath.Base(file), opts,
			seams.LinkChecks(), err)
	}
	if err == nil {
		return data, nil, true
	}
	switch fsscan.ClassifyError(err) {
	case fsscan.ClassAbsent:
		return nil, nil, false
	case fsscan.ClassCloudPlaceholder:
		return nil, &projectscan.Warning{Code: projectscan.WarnSourceCloudPlaceholder}, true
	case fsscan.ClassRefusedPath:
		return nil, &projectscan.Warning{Code: projectscan.WarnSourceLinkRefused}, true
	}
	if warning, report := projectscan.ReadFailure(err, maxSize); report {
		return nil, &warning, true
	}
	return nil, nil, false
}

// homeRows lists the global install of each Composer home Composer can use that exists, with the
// home directory as project_path: one installed row per package its install record lists. Its vendor-dir and
// allow-plugins come from the home's config.json merged with its composer.json, as Composer
// creates the global install with the home as its project (Factory::createGlobalComposer at
// 2.11.4). Without a composer.json in the home, createComposer fails and Composer loads no global
// plugin, so plugin_allowed is 0. When which of two directories Composer uses is undecided, both
// are listed and php_composer_home_undecided is reported beside them.
func homeRows(states homeStates) func(scope projectscan.HomeScope) []row {
	return func(scope projectscan.HomeScope) []row {
		state := states.stateFor(scope.Home, scope.Owner, scope.Storage, scope.Continue)
		var rows []row
		if state.undetermined {
			rows = append(rows, row{ProjectPath: filepath.Join(scope.Home, windowsComposerDir),
				Warning: projectscan.Warning{Code: warnHomeUndetermined}})
			return rows
		}
		for _, dir := range state.dirs {
			path := filepath.Join(scope.Home, dir.rel)
			if !dir.exists || !scope.Wanted(path) {
				continue
			}
			if dir.unread {
				rows = append(rows, row{ProjectPath: path, Warning: dir.finding})
				continue
			}
			if state.undecided {
				rows = append(rows, row{ProjectPath: path,
					Warning: projectscan.Warning{Code: warnHomeUndecided}})
			}
			rows = append(rows, globalRows(scope, dir, path, state.undecided, homeReported{
				manifest: state.manifestReported[dir.rel], config: state.configReported[dir.rel],
				auth: state.authReported[dir.rel]})...)
		}
		return rows
	}
}

// globalSettings is the merged settings of one Composer home's global install, and the
// allow-plugins its plugin rows are decided by, as globalRows describes. The findings about the
// home's settings files are noted on report, except a composer.json, config.json or auth.json
// finding reported says a project's rows reported under the same project_path.
func globalSettings(report *reporter, dir composerHome, undecided bool,
	reported homeReported) (merged, allowLayer) {
	manifestReported, configReported := reported.manifest, reported.config
	settings := mergeSettings(dir.config, homeConfigFile, dir.manifest, manifestFile)
	if dir.configFinding != nil && !configReported {
		report.note(homeConfigFile, *dir.configFinding, dir.configUnknown)
	}
	if dir.auth {
		// Blaming config.json, which the opaque layer names, blames auth.json.
		report.homeAlso = append(report.homeAlso, authFile)
		if !reported.auth {
			report.note(authFile, authFinding.warning, authFinding.settings)
		}
	}
	if dir.manifestFinding != nil && !manifestReported {
		report.note(manifestFile, *dir.manifestFinding, dir.manifest.unknownSettings())
	}
	allow := settings.allow
	if dir.manifestChanged {
		// The vendor-dir is still followed, as the install record there is on disk.
		report.note(manifestFile, projectscan.Warning{Code: warnSettingsChanged}, settingAllow)
		allow = allowLayer{state: layerUnknown}
		settings.allowFrom, settings.homeAllowUnknown = manifestFile, false
	} else if !dir.manifestPresent {
		allow = allowLayer{state: layerSet, isBoolean: true, boolean: false}
		settings.allowFrom, settings.homeAllowUnknown = "", false
	} else if undecided {
		settings.withheld = true
	}
	return settings, allow
}

// homeReported says which of a Composer home's settings files had a finding a project's rows
// reported under the project_path its global install uses.
type homeReported struct {
	manifest, config, auth bool
}

// globalRows lists one Composer home's global install. When undecided is set, Composer may not
// use this home, so a plugin it would allow may never load: plugin_allowed is withheld and
// counted, except that a home without a composer.json loads no plugin in either case, and a plugin
// the home's allow-plugins refuses does not run in either case.
func globalRows(scope projectscan.HomeScope, dir composerHome, path string, undecided bool,
	reported homeReported) []row {
	report := newReporter(path)
	settings, allow := globalSettings(report, dir, undecided, reported)
	read := func(rel string) ([]byte, *projectscan.Warning, bool, bool) {
		if !scope.Continue() {
			return nil, nil, false, true
		}
		data, finding, present := readBelow(scope.Home, scope.Owner, scope.Storage, dir.rel, rel,
			maxLockfileSize)
		return data, finding, present, false
	}
	report.installed(settings, allow, read)
	return report.rows
}
