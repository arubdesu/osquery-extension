package swift_packages

import (
	"path/filepath"
	"regexp"
	"runtime"
	"strings"

	"github.com/macadmins/osquery-extension/pkg/devclients"
	"github.com/macadmins/osquery-extension/pkg/fsscan"
	"github.com/macadmins/osquery-extension/pkg/plistxml"
	"github.com/macadmins/osquery-extension/pkg/projectscan"
)

// Xcode keeps one directory per project or workspace it opens in the account's DerivedData, named
// after the project with a hash of its path, and in it an info.plist naming the project's path
// and SourcePackages, where its SwiftPM workspace state and checkouts are. No project list the
// other tables read records Xcode, so this listing is how the table finds Xcode projects. Xcode is
// closed source and links SwiftPM's library for its package support, so its workspace state and
// its project's Package.resolved are read with the rules SwiftPM's own files are read with.

// derivedDataEnabled is set where Xcode runs, a variable so tests on other systems can read a
// DerivedData directory they write.
var derivedDataEnabled = runtime.GOOS == "darwin"

// derivedDataRel is Xcode's default DerivedData location, relative to the home. A location set in
// Xcode's settings is not read.
const derivedDataRel = "Library/Developer/Xcode/DerivedData"

// derivedDataFolders is the scan's HomeFolders: the DerivedData directory, which derivedDataRows
// lists alone, where it is listed, and none on other systems, where a directory at that path is a
// project like any other.
func derivedDataFolders() []string {
	if !derivedDataEnabled {
		return nil
	}
	return []string{derivedDataRel}
}

const (
	// maxDerivedDataDirs bounds the project directories read in one DerivedData, the most recently
	// modified first, as devclients.MaxWorkspaceDirs bounds an editor's workspace records. Xcode
	// does not prune them, so most are projects nobody has opened in a long time.
	maxDerivedDataDirs = 200
	// maxDerivedDataEntries bounds the entries listed in DerivedData before the most recent are
	// chosen, the bound an editor's workspaceStorage listing has.
	maxDerivedDataEntries = devclients.MaxWorkspaceEntries
	// maxInfoPlistSize bounds the read of one directory's info.plist, a few hundred bytes.
	maxInfoPlistSize = 64 << 10
)

// derivedDirRe is a project directory's name, the project's name, a `-` and 28 lowercase letters.
// Xcode's other entries in DerivedData, such as CompilationCache.noindex and
// SymbolCache.noindex, do not match it.
var derivedDirRe = regexp.MustCompile(`^.+-[a-z]{28}$`)

// The keys of the info.plist Xcode writes, and the subpaths of the Package.resolved below the
// project or workspace WorkspacePath names.
const (
	keyLastAccessed     = "LastAccessedDate"
	keyWorkspacePath    = "WorkspacePath"
	xcodeprojResolved   = "project.xcworkspace/xcshareddata/swiftpm/Package.resolved"
	xcworkspaceResolved = "xcshareddata/swiftpm/Package.resolved"
)

// record is what a project directory's info.plist says, in the form this table reads.
type record struct {
	// projectAbs and projectRel are the directory containing the project or workspace, absolute
	// and relative to the home. resolvedRel is the Package.resolved's path relative to it, and
	// sourceFile its source_file.
	projectAbs, projectRel, resolvedRel, sourceFile string
}

// derivedDataRows lists the rows of each project directory in the account's DerivedData. It is
// the scanner's HomeRows. A directory's rows have the directory containing its Xcode project as
// their ProjectPath, or the DerivedData directory's own path when its info.plist is not in the
// form this table reads, and a finding about the listing has the DerivedData directory's path.
// The DerivedData directory and each project directory get the storage checks a project's
// directory gets before anything in them is listed or read, and so does the directory containing
// the Xcode project before its Package.resolved is read. It calls scope.Continue before each
// check, listing and read, and once that returns false stops: the scan then reports the stop. It
// stops reading once it has listed more rows than the table returns, so the scan reports the cap.
func derivedDataRows(scope projectscan.HomeScope) []row {
	if !derivedDataEnabled || !scope.Continue() {
		return nil
	}
	listing := filepath.Join(scope.Home, derivedDataRel)
	if class, skip := storedElsewhere(scope, derivedDataRel); skip {
		return []row{{ProjectPath: listing,
			Warning: projectscan.Warning{Code: warnDerivedDataUnreadable, Class: class}}}
	}
	if !scope.Continue() {
		return nil
	}
	names, _, links, truncated, err := fsscan.ListRecentDirNames(scope.Home, derivedDataRel,
		maxDerivedDataEntries, maxDerivedDataEntries)
	if err != nil {
		return []row{{ProjectPath: listing, Warning: projectscan.Warning{
			Code: warnDerivedDataUnreadable, Class: fsscan.ClassifyError(err)}}}
	}
	// names are newest first, so the first project directories are the most recently modified.
	var kept []string
	older := 0
	for _, name := range names {
		switch {
		case !derivedDirRe.MatchString(name):
		case len(kept) < maxDerivedDataDirs:
			kept = append(kept, name)
		default:
			older++
		}
	}
	var rows []row
	note := func(warning projectscan.Warning) {
		rows = append(rows, row{ProjectPath: listing, Warning: warning})
	}
	if links > 0 {
		note(projectscan.Warning{Code: warnDerivedDataLinks, Count: links})
	}
	if truncated {
		note(projectscan.Warning{Code: warnDerivedDataTruncated, Limit: maxDerivedDataEntries})
	}
	if older > 0 {
		note(projectscan.Warning{Code: warnDerivedDataOlder, Count: older})
	}
	unsupported := 0
	// room is the listed rows still read: the cap and the one row past it.
	room := maxRows + 1
	for _, name := range kept {
		if !scope.Continue() {
			break
		}
		dirRel := filepath.Join(derivedDataRel, name)
		dirAbs := filepath.Join(scope.Home, dirRel)
		if class, skip := storedElsewhere(scope, dirRel); skip {
			if scope.Wanted(dirAbs) {
				rows = append(rows, row{ProjectPath: dirAbs,
					Warning: projectscan.Warning{Code: warnDerivedDataUnreadable, Class: class}})
			}
			continue
		}
		if !scope.Continue() {
			break
		}
		found, ok, finding := readRecord(scope, dirRel)
		projectPath := dirAbs
		switch {
		case finding != nil:
			if scope.Wanted(dirAbs) {
				rows = append(rows, row{ProjectPath: dirAbs, SourceFile: fileInfoPlist, Warning: *finding})
			}
		case !ok:
			unsupported++
		default:
			projectPath = found.projectAbs
		}
		if !scope.Wanted(projectPath) || !scope.Continue() {
			continue
		}
		read := readFile(scope, dirRel, fileDerivedState, fileDerivedState, projectPath, dirAbs)
		stopped := false
		if ok && finding == nil {
			var resolved []row
			resolved, stopped = resolvedRows(scope, found)
			read = append(read, resolved...)
		}
		if stopped {
			// The Xcode project's Package.resolved was left unread, so the rows of its directory
			// are incomplete, as HomeScope.Continue asks.
			for index := range read {
				read[index].ScanComplete = false
			}
			rows = append(rows, read...)
			break
		}
		for _, r := range read {
			if r.Entry.Listed() {
				room--
			}
		}
		rows = append(rows, read...)
		if room <= 0 {
			break
		}
	}
	if unsupported > 0 {
		note(projectscan.Warning{Code: warnDerivedDataRecordUnsupported, Count: unsupported})
	}
	return rows
}

// resolvedRows reads the Package.resolved of the Xcode project a record names, after the storage
// checks on the directory containing it. One stored elsewhere is counted as a recorded project
// is, and not read. stopped is set when scope.Continue returned false before the read.
func resolvedRows(scope projectscan.HomeScope, found record) (rows []row, stopped bool) {
	if !scope.Continue() {
		return nil, true
	}
	if class, skip := storedElsewhere(scope, found.projectRel); skip {
		code := projectscan.WarnProjectDirUnreadable
		switch class {
		case fsscan.ClassCloudPlaceholder:
			code = projectscan.WarnProjectInCloudStorage
		case fsscan.ClassNetworkFilesystem:
			code = projectscan.WarnProjectOnNetworkFS
		case fsscan.ClassUserspaceFilesystem:
			code = projectscan.WarnProjectOnUserspaceFS
		}
		warning := projectscan.Warning{Code: code, Count: 1}
		if code == projectscan.WarnProjectDirUnreadable {
			warning.Class = class
		}
		return []row{{ProjectPath: found.projectAbs, Warning: warning}}, false
	}
	if !scope.Continue() {
		return nil, true
	}
	return readFile(scope, found.projectRel, found.resolvedRel, found.sourceFile, found.projectAbs, ""), false
}

// readRecord reads a project directory's info.plist. ok is set for a record in the form Xcode
// writes: an XML property list with exactly the two keys, each once, LastAccessedDate, a date, and
// WorkspacePath, a string that is an absolute, clean path ending in .xcodeproj or .xcworkspace,
// whose directory is inside the home and at most devclients.MaxProjectPathLen bytes, the bound a
// recorded project's path has. finding is a read failure other than absence. An absent
// info.plist, or one in any other form, is neither, and is counted.
func readRecord(scope projectscan.HomeScope, dirRel string) (found record, ok bool,
	finding *projectscan.Warning) {
	data, err := fsscan.ReadProjectFile(scope.Home, dirRel, fileInfoPlist,
		seams.ReadOpts(maxInfoPlistSize, scope.Owner))
	if err != nil {
		if warning, report := readWarning(err, maxInfoPlistSize); report {
			return record{}, false, &warning
		}
		return record{}, false, nil
	}
	dict, outcome := plistxml.Parse(data, keyLastAccessed, keyWorkspacePath)
	accessed, workspace := dict.Values[keyLastAccessed], dict.Values[keyWorkspacePath]
	if outcome != plistxml.Read || dict.Other != 0 || len(dict.Values) != 2 ||
		accessed.Repeated || workspace.Repeated || workspace.Kind != "string" {
		return record{}, false, nil
	}
	if _, isDate := accessed.Date(); !isDate {
		return record{}, false, nil
	}
	path := workspace.Text
	if !filepath.IsAbs(path) || filepath.Clean(path) != path {
		return record{}, false, nil
	}
	base := filepath.Base(path)
	switch {
	case len(base) > len(".xcodeproj") && strings.HasSuffix(base, ".xcodeproj"):
		found.resolvedRel = filepath.Join(base, filepath.FromSlash(xcodeprojResolved))
		found.sourceFile = fileXcodeprojResolved
	case len(base) > len(".xcworkspace") && strings.HasSuffix(base, ".xcworkspace"):
		found.resolvedRel = filepath.Join(base, filepath.FromSlash(xcworkspaceResolved))
		found.sourceFile = fileXcworkspaceResolved
	default:
		return record{}, false, nil
	}
	found.projectAbs = filepath.Dir(path)
	if len(found.projectAbs) > devclients.MaxProjectPathLen {
		return record{}, false, nil
	}
	found.projectRel, err = fsscan.ContainProjectPath(scope.Home, found.projectAbs, false)
	// ContainProjectPath folds case on macOS, but the rows report projectAbs and the files are
	// read below the home as osquery spells it, so a path that names the home in another case is
	// withheld: it would report a project_path outside the home, and on a case-sensitive volume
	// name another directory.
	if err != nil || filepath.Join(scope.Home, found.projectRel) != found.projectAbs {
		return record{}, false, nil
	}
	return found, true, nil
}

// readFile reads and parses one SwiftPM file at rel, relative to the home, and lists its rows
// with projectPath and installPath, and a diagnostic row for each finding about it. Its rows are
// complete when it has no finding. An absent file has no rows. A file that is a symbolic link is
// followed one hop when fsscan.ReadLinkTarget accepts its target, as projectscan's scan of a
// recorded project does, since projects link an Xcode project's Package.resolved to the
// repository's own. A symbolic link anywhere else on the path is refused.
func readFile(scope projectscan.HomeScope, rel, file, sourceFile, projectPath,
	installPath string) []row {
	data, err := fsscan.ReadProjectFile(scope.Home, rel, file,
		seams.ReadOpts(maxFileSize, scope.Owner))
	if fsscan.ClassifyError(err) == fsscan.ClassRefusedPath {
		data, err = fsscan.ReadLinkTarget(scope.Home, scope.Storage, filepath.Join(rel, filepath.Dir(file)),
			filepath.Base(file), seams.ReadOpts(maxFileSize, scope.Owner), seams.LinkChecks(), err)
	}
	if err != nil {
		if warning, report := readWarning(err, maxFileSize); report {
			return []row{{ProjectPath: projectPath, SourceFile: sourceFile, Warning: warning}}
		}
		return nil
	}
	resolved := isResolved(sourceFile)
	result := parsed(resolved, parse(resolved, data))
	rows := make([]row, 0, len(result.Value.Entries)+len(result.Findings))
	for _, found := range result.Value.Entries {
		found.InstallPath = installPath
		rows = append(rows, row{ProjectPath: projectPath, SourceFile: sourceFile, Entry: found,
			ScanComplete: len(result.Findings) == 0})
	}
	for _, warning := range result.Findings {
		rows = append(rows, row{ProjectPath: projectPath, SourceFile: sourceFile, Warning: warning})
	}
	return rows
}

// readWarning classifies a failed read of a file in DerivedData or an Xcode project, or reports
// that there is nothing to say. Absence, and a regular file where a directory on the way should
// be, are silent. A symbolic link that was not followed is reported, as is content a cloud storage
// provider stores.
func readWarning(err error, maxSize int64) (projectscan.Warning, bool) {
	if fsscan.IsNotDirectory(err) {
		return projectscan.Warning{}, false
	}
	switch fsscan.ClassifyError(err) {
	case fsscan.ClassCloudPlaceholder:
		return projectscan.Warning{Code: projectscan.WarnSourceCloudPlaceholder}, true
	case fsscan.ClassRefusedPath:
		return projectscan.Warning{Code: projectscan.WarnSourceLinkRefused}, true
	}
	return projectscan.ReadFailure(err, maxSize)
}

// storedElsewhere decides whether a directory, relative to the home, is read, as corepackRows
// in js_packages decides for Corepack's folders. One in a cloud storage
// provider's folder, which is checked by name first so nothing in it is opened, or on a network or
// userspace filesystem the home is not on, is not listed or read, and class says where it is. A
// probe that failed for another reason leaves its storage undecided, so the directory is not read
// either, and class is the failure. A directory that is absent, not one or a symbolic link is
// left for the listing or the read, which reports it.
func storedElsewhere(scope projectscan.HomeScope, rel string) (class fsscan.ErrClass, skip bool) {
	if seams.UnderCloudStorage(rel) {
		return fsscan.ClassCloudPlaceholder, true
	}
	probe := seams.ProbeProject(scope.Home, rel)
	switch storage := fsscan.ClassifyError(probe); {
	case storage == fsscan.ClassNone, storage == fsscan.ClassAbsent,
		storage == fsscan.ClassRefusedPath, storage == scope.Storage, fsscan.IsNotDirectory(probe):
		return "", false
	default:
		return storage, true
	}
}
