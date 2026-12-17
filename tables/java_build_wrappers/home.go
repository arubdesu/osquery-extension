package java_build_wrappers

import (
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"github.com/macadmins/osquery-extension/pkg/fsscan"
	"github.com/macadmins/osquery-extension/pkg/projectscan"
)

// The wrappers download each distribution into a folder in the account's home, one directory per
// distribution name and one below it per URL:
//
//   - The Gradle wrapper at v9.9.4 keeps a distribution in
//     <GRADLE_USER_HOME>/wrapper/dists/<name>/<hash> (PathAssembler.getDistribution), where the
//     default GRADLE_USER_HOME is ~/.gradle (GradleUserHomeLookup), <name> is the last segment of
//     the URL's path with the text from its last dot removed, and <hash> the URL without its user
//     information, MD5-hashed and written in base 36 (getHash, Download.safeUri). It downloads
//     the file into that directory, unpacks it there, checks that the directory then has exactly
//     one directory, and creates `<file>.ok` beside it (Install.createDist). On the next run it
//     reuses the directory only when it is a directory, `<file>.ok` is a file, and the directory
//     has exactly one directory with a Gradle launcher jar in its lib directory, and otherwise
//     downloads it again. `<file>.lck` is the lock it takes meanwhile (ExclusiveFileAccessManager)
//     and stays.
//   - The Maven wrapper jar at maven-wrapper-3.3.4 keeps a distribution in
//     <MAVEN_USER_HOME>/wrapper/dists/<name>/<hash>, ~/.m2 by default (MavenWrapperMain), where
//     <name> is the URL's file name without its extension and <hash> the hexadecimal
//     URI.hashCode of the URL (PathAssembler). It keeps the downloaded file there and unpacks it
//     beside it, and runs the one directory there, failing when there is more than one, and
//     downloading the file again and replacing the directory when the file is gone
//     (Installer.createDist).
//   - The only-script mvnw at maven-wrapper-3.3.4 makes <hash> the distribution itself: it
//     unpacks the file in a temporary directory and moves its top directory to
//     ~/.m2/wrapper/dists/<name>/<hash>, where <name> also drops -bin and <hash> is a 32-bit
//     hash of the URL in hexadecimal, and runs it whenever that directory exists. It moves only a
//     directory whose bin has the command it runs. mvnw.cmd names it by the SHA-256 of the URL
//     instead.
//
// GRADLE_USER_HOME, the gradle.user.home system property, which a project's gradle.properties
// can set, and MAVEN_USER_HOME relocate these folders. They exist only in the environment and
// configuration of the process that ran the wrapper, so only the default folders are read.
const (
	gradleDistsFolder = ".gradle/wrapper/dists"
	mavenDistsFolder  = ".m2/wrapper/dists"
)

// The caps on what one folder listing reads: distribution names in a folder, URL directories
// under one name, and entries in one URL directory.
const (
	maxDistNames   = 1000
	maxHashDirs    = 1000
	maxHashEntries = 1000
)

// The hash grammars: Gradle's base-36 MD5, at most 25 characters, and Maven's, the 32-bit hash
// in hexadecimal of the jar and of mvnw, or mvnw.cmd's SHA-256.
var (
	gradleHashRe  = regexp.MustCompile(`^[0-9a-z]{1,25}$`)
	mavenHashRe   = regexp.MustCompile(`^([0-9a-f]{1,8}|[0-9a-f]{64})$`)
	lowerSHA256Re = regexp.MustCompile(`^[0-9a-f]{64}$`)
)

// listSubdirNames and listDirNames list a directory. Tests replace them to see when the scan
// lists one.
var (
	listSubdirNames = fsscan.ListSubdirNames
	listDirNames    = fsscan.ListDirNamesCapped
)

// validVersion reports whether version is in the grammar of tool's versions.
func validVersion(tool, version string) bool {
	switch tool {
	case toolGradle:
		return gradleVersionRe.MatchString(version)
	case toolMaven:
		return mavenVersionRe.MatchString(version)
	case toolMvnd:
		return mvndVersionRe.MatchString(version)
	}
	return false
}

// validHash reports whether hash is in the grammar of tool's distribution directory names.
func validHash(tool, hash string) bool {
	if tool == toolGradle {
		return gradleHashRe.MatchString(hash)
	}
	return mavenHashRe.MatchString(hash)
}

// homeFolder is one distribution folder and the wrapper family that writes it.
type homeFolder struct {
	rel  string
	tool string
}

// distributionRows lists, for each distribution folder, one home row per URL directory, with the
// folder as project_path. A distribution name this table does not recognize, which a custom
// distribution has, and a URL directory name outside the wrapper's hash grammar, are listed with
// the value left empty and counted in values_dropped. A folder this scan cannot open, such as
// one behind a symbolic link, a directory in it that is a link, and a marker it cannot inspect
// are each a finding. A row is complete unless its own directory has a finding or the folder's
// listing was cut short. A folder a project_path constraint does not name is not read. The
// budget is checked before each probe, listing and marker check, and a stop leaves the folder
// being read incomplete and the rest unread.
func distributionRows(scope projectscan.HomeScope) []row {
	var rows []row
	for _, folder := range []homeFolder{{gradleDistsFolder, toolGradle}, {mavenDistsFolder, toolMaven}} {
		folderRows, stopped := folderRowsFor(scope, folder)
		rows = append(rows, folderRows...)
		if stopped {
			break
		}
	}
	return rows
}

// folderScan is what reading one folder gathered: its rows, the findings that make every row of
// the folder incomplete, the descriptive findings about directories stored elsewhere, which do
// not, and the findings about one directory, counted.
type folderScan struct {
	scope       projectscan.HomeScope
	folder      homeFolder
	path        string
	entries     []wrapperEntry
	partial     []bool
	shared      []projectscan.Warning
	descriptive []projectscan.Warning
	dropped     int
	unsure      int
	differ      int
	stopped     bool
}

// folderRowsFor reads one folder and reports whether a stop ended it.
func folderRowsFor(scope projectscan.HomeScope, folder homeFolder) ([]row, bool) {
	path := filepath.Join(scope.Home, filepath.FromSlash(folder.rel))
	if !scope.Wanted(path) {
		return nil, false
	}
	if !scope.Continue() {
		return nil, true
	}
	rel := filepath.FromSlash(folder.rel)
	note := func(w projectscan.Warning) []row {
		return []row{{ProjectPath: path, SourceFile: folder.rel, Warning: w}}
	}
	// The folder is probed as a project's directory is before anything in it is listed, so one
	// on a network or userspace filesystem the home is not on, or that a cloud storage provider
	// stores, is reported and not enumerated. A missing folder is silent, and a symbolic link is
	// left for the listing, which reports it.
	cloud := seams.UnderCloudStorage(rel)
	var probe error
	if !cloud {
		probe = seams.ProbeProject(scope.Home, rel)
	}
	switch storage := fsscan.ClassifyError(probe); {
	case cloud, storage == fsscan.ClassCloudPlaceholder:
		return note(projectscan.Warning{Code: warnDistsElsewhere, Class: fsscan.ClassCloudPlaceholder}), false
	case storage == fsscan.ClassAbsent || fsscan.IsNotDirectory(probe):
		return nil, false
	case storage == fsscan.ClassNone, storage == fsscan.ClassRefusedPath, storage == scope.Storage:
	case storage == fsscan.ClassNetworkFilesystem, storage == fsscan.ClassUserspaceFilesystem:
		return note(projectscan.Warning{Code: warnDistsElsewhere, Class: storage}), false
	default:
		return note(listFailure(probe)), false
	}
	scan := &folderScan{scope: scope, folder: folder, path: path}
	scan.read(rel)
	return scan.rows(), scan.stopped
}

// read lists the folder's distribution names and the URL directories under each.
func (scan *folderScan) read(rel string) {
	names, links, truncated, err := listSubdirNames(scan.scope.Home, rel, maxDistNames)
	if err != nil {
		scan.shared = append(scan.shared, listFailure(err))
		return
	}
	scan.listingFindings(links, truncated, maxDistNames)
	for _, name := range names {
		if scan.stopped = !scan.scope.Continue(); scan.stopped {
			return
		}
		nameRel := filepath.Join(rel, name)
		if scan.elsewhere(nameRel) {
			continue
		}
		if scan.stopped = !scan.scope.Continue(); scan.stopped {
			return
		}
		hashes, links, truncated, err := listSubdirNames(scan.scope.Home, nameRel, maxHashDirs)
		if err != nil {
			scan.shared = append(scan.shared, listFailure(err))
			continue
		}
		scan.listingFindings(links, truncated, maxHashDirs)
		for _, hash := range hashes {
			if scan.stopped = !scan.scope.Continue(); scan.stopped {
				return
			}
			hashRel := filepath.Join(nameRel, hash)
			if scan.elsewhere(hashRel) {
				continue
			}
			scan.inspect(name, hash, hashRel)
			if scan.stopped {
				return
			}
		}
	}
}

// listingFindings notes a listing that left out links or entries past its cap.
func (scan *folderScan) listingFindings(links int, truncated bool, limit int) {
	if links > 0 {
		scan.shared = append(scan.shared, projectscan.Warning{Code: projectscan.WarnSourceLinkRefused})
	}
	if truncated {
		scan.shared = append(scan.shared, projectscan.Warning{Code: warnEntriesTruncated, Limit: int64(limit)})
	}
}

// elsewhere probes a directory in the folder and reports whether it was not read because it is
// stored elsewhere or the probe failed, noting why. A directory stored elsewhere is out of scope,
// as a project stored elsewhere is, so its finding is descriptive and leaves the rows that were
// read complete.
func (scan *folderScan) elsewhere(rel string) bool {
	probe := seams.ProbeProject(scan.scope.Home, rel)
	switch storage := fsscan.ClassifyError(probe); {
	case storage == fsscan.ClassCloudPlaceholder,
		(storage == fsscan.ClassNetworkFilesystem || storage == fsscan.ClassUserspaceFilesystem) &&
			storage != scan.scope.Storage:
		scan.descriptive = append(scan.descriptive, projectscan.Warning{Code: warnDistsElsewhere, Class: storage})
		return true
	case storage == fsscan.ClassNone, storage == fsscan.ClassAbsent,
		storage == fsscan.ClassRefusedPath, storage == scan.scope.Storage, fsscan.IsNotDirectory(probe):
		return false
	}
	scan.shared = append(scan.shared, listFailure(probe))
	return true
}

// inspect reads one URL directory: its name, the name of the distribution above it, what the
// wrapper looks for in it, and the version the distribution's own files state.
func (scan *folderScan) inspect(name, hash, hashRel string) {
	home := scan.scope.Home
	entry := wrapperEntry{Tool: scan.folder.tool, Source: sourceHome, SourceFile: scan.folder.rel}
	partial := false
	var found distribution
	var known bool
	if scan.folder.tool == toolGradle {
		found, known = gradleDistribution(name)
	} else {
		found, known = mavenDistribution(name)
	}
	// A name the stock rule does not read, such as a private mirror's, is reported as it is and
	// lists no version, which is not a misreading.
	if known {
		entry.Tool, entry.Version, entry.DistributionType = found.tool, found.version, found.kind
	}
	if validDistributionName(name) {
		entry.DistributionName = name
	} else {
		scan.dropped++
		partial = true
	}
	if validHash(scan.folder.tool, hash) {
		entry.Hash = hash
	} else {
		scan.dropped++
		partial = true
	}
	if scan.stopped = !scan.scope.Continue(); scan.stopped {
		return
	}
	dirs, links, truncated, err := listSubdirNames(home, hashRel, maxHashEntries)
	listed := err == nil && links == 0 && !truncated
	undecided := !listed
	// unsure is set when installed or the version the files state is not established, and
	// differs when names or files state different versions. Each counts a distribution once.
	unsure, differs := false, false
	var content distributionContent
	// An mvnd distribution embeds a Maven whose version is not the distribution's, so its files
	// are not read for one.
	mvnd := entry.Tool == toolMvnd || slices.Contains(dirs, "mvn")
	if scan.folder.tool == toolMaven {
		undecided, content = scan.mavenLayout(name, hashRel, dirs, listed, mvnd, &entry)
	} else {
		ok, markerUndecided := scan.gradleMarker(name, hashRel)
		if scan.stopped {
			return
		}
		launcher := false
		if listed && len(dirs) == 1 {
			content = scan.gradleContent(filepath.Join(hashRel, dirs[0]), dirs[0])
			launcher = content.launcher
		}
		// Without the marker Gradle downloads the distribution again, whatever the directory has.
		// A listing that was refused or cut short still leaves its files unread.
		switch {
		case !ok && !markerUndecided:
			unsure = undecided
			undecided = false
		case listed && len(dirs) == 1:
			undecided = markerUndecided || content.launcherUndecided
		default:
			undecided = undecided || markerUndecided
		}
		entry.Installed = installedBit(ok && len(dirs) == 1 && launcher)
	}
	if scan.stopped {
		return
	}
	if undecided {
		entry.Installed = ""
		unsure = true
	}
	switch {
	case content.differs:
		// The files contradict each other, so the name's version may be the wrong one as well.
		entry.Version = ""
		differs = true
	case content.undecided:
		unsure = true
	default:
		entry.DistributionVersion = content.version
	}
	// The name's version and the files' version are two statements about one distribution. When
	// they differ, neither is established, so neither is reported.
	if entry.Version != "" && entry.DistributionVersion != "" && entry.Version != entry.DistributionVersion {
		entry.Version, entry.DistributionVersion = "", ""
		differs = true
	}
	if unsure {
		scan.unsure++
		partial = true
	}
	if differs {
		scan.differ++
		partial = true
	}
	scan.entries = append(scan.entries, entry)
	scan.partial = append(scan.partial, partial)
}

// mavenCommands are the commands the only-script mvnw and mvnw.cmd run from bin at
// maven-wrapper-3.3.4, mvn or mvnDebug for Maven and mvnd.sh or mvnd.cmd for mvnd, which they
// require as a file in the directory they move into place.
var mavenCommands = []string{"mvn", "mvnDebug", "mvnd.sh", "mvn.cmd", "mvnDebug.cmd", "mvnd.cmd"}

// mavenLayout decides which wrapper wrote a Maven URL directory, sets installed, and reads the
// version its files state. It returns whether installed is undecided.
//
//   - The only-script mvnw moves a directory whose bin has the command it runs to the URL
//     directory, and runs it whenever the URL directory exists. A bin directory with one of
//     mavenCommands as a regular file is this layout, and installed is 1.
//   - The wrapper jar keeps the archive it downloaded, named by the URL's file name, beside the
//     one directory it unpacks. It downloads the archive again, and replaces the directory, when
//     the archive is gone, and fails when there is more than one directory
//     (Installer.createDist). installed is 1 when there is exactly one directory and one archive
//     as a regular file.
//
// Anything else is 0: the script runs a directory without a command, and the jar downloads again
// or fails. A candidate command or archive that is a symbolic link, which Files.notExists and
// `[ -f ]` follow and this scan does not, or that cannot be inspected, leaves installed undecided.
func (scan *folderScan) mavenLayout(name, hashRel string, dirs []string, listed, mvnd bool,
	entry *wrapperEntry) (bool, distributionContent) {
	undecided := !listed
	var content distributionContent
	if listed && slices.Contains(dirs, "bin") {
		commands, commandUndecided := scan.regularFiles(filepath.Join(hashRel, "bin"), func(entry string) bool {
			return slices.Contains(mavenCommands, entry)
		})
		if scan.stopped {
			return false, content
		}
		if commands > 0 {
			entry.Installed = "1"
			if !mvnd {
				content = scan.mavenContent(hashRel, "")
			}
			return false, content
		}
		if commandUndecided {
			return true, content
		}
	}
	entry.Installed = "0"
	if len(dirs) != 1 {
		return undecided, content
	}
	archives, archiveUndecided := scan.regularFiles(hashRel, func(entry string) bool {
		return archiveName(entry, name)
	})
	if scan.stopped {
		return false, content
	}
	entry.Installed = installedBit(archives == 1)
	undecided = undecided || archiveUndecided || archives > 1
	if listed && !mvnd {
		content = scan.mavenContent(filepath.Join(hashRel, dirs[0]), dirs[0])
	}
	return undecided, content
}

// archiveName reports whether entry can be the URL's file name for a distribution directory
// named name: the name, or the name, a dot and an extension with no dot, which may be empty, since
// both wrappers name the directory by removing the text from the file name's last dot.
func archiveName(entry, name string) bool {
	if entry == name {
		return true
	}
	extension, dotted := strings.CutPrefix(entry, name+".")
	return dotted && !strings.Contains(extension, ".")
}

// gradleMarker reports whether the URL directory has the `<file>.ok` marker Gradle creates, as a
// regular file, and whether that is undecided. The marker's name is the URL's file name and
// ".ok" (Install.createDist).
func (scan *folderScan) gradleMarker(name, hashRel string) (ok, undecided bool) {
	markers, undecided := scan.regularFiles(hashRel, func(entry string) bool {
		base, isMarker := strings.CutSuffix(entry, ".ok")
		return isMarker && archiveName(base, name)
	})
	return markers > 0, undecided && markers == 0
}

// regularFiles counts the entries of dirRel that match and are regular files, and reports whether
// a match is undecided: a symbolic link, which Java's File.isFile and Files.exists follow and this
// scan does not, or an entry that cannot be inspected. A listing that fails or is cut short is
// undecided.
func (scan *folderScan) regularFiles(dirRel string, match func(string) bool) (count int, undecided bool) {
	if scan.stopped = !scan.scope.Continue(); scan.stopped {
		return 0, false
	}
	entries, truncated, err := listDirNames(scan.scope.Home, dirRel, maxHashEntries)
	if err != nil || truncated {
		return 0, true
	}
	for _, entry := range entries {
		if !match(entry) {
			continue
		}
		if scan.stopped = !scan.scope.Continue(); scan.stopped {
			return 0, false
		}
		file, err := fsscan.OpenBeneath(scan.scope.Home, filepath.Join(dirRel, entry))
		if err != nil {
			undecided = true
			continue
		}
		info, err := file.Stat()
		_ = file.Close()
		switch {
		case err != nil:
			undecided = true
		case info.Mode().IsRegular():
			count++
		}
	}
	return count, undecided
}

// installedBit is the installed column for a condition.
func installedBit(installed bool) string {
	if installed {
		return "1"
	}
	return "0"
}

// listFailure is the finding for a folder or directory the scan found and did not read: a link it
// does not follow, content a cloud storage provider holds, or another failure as a project's
// source file reports it.
func listFailure(err error) projectscan.Warning {
	switch fsscan.ClassifyError(err) {
	case fsscan.ClassRefusedPath:
		return projectscan.Warning{Code: projectscan.WarnSourceLinkRefused}
	case fsscan.ClassCloudPlaceholder:
		return projectscan.Warning{Code: projectscan.WarnSourceCloudPlaceholder}
	}
	if failure, report := projectscan.ReadFailure(err, 0); report {
		return failure
	}
	return projectscan.Warning{Code: projectscan.WarnSourceUnreadable}
}

// rows turns what the folder gathered into rows, one finding of each kind.
func (scan *folderScan) rows() []row {
	findings := append([]projectscan.Warning(nil), scan.shared...)
	findings = append(findings, scan.descriptive...)
	for _, counted := range []struct {
		code  warnCode
		count int
	}{{warnValuesDropped, scan.dropped}, {warnInstallUndecided, scan.unsure},
		{warnVersionDiffers, scan.differ}} {
		if counted.count > 0 {
			findings = append(findings, projectscan.Warning{Code: counted.code, Count: counted.count})
		}
	}
	seen := make(map[projectscan.Warning]bool, len(findings))
	// Keeps the first of each finding, in order.
	findings = slices.DeleteFunc(findings, func(finding projectscan.Warning) bool {
		repeated := seen[finding]
		seen[finding] = true
		return repeated
	})
	complete := len(scan.shared) == 0 && !scan.stopped
	rows := make([]row, 0, len(scan.entries)+len(findings))
	for index, entry := range scan.entries {
		rows = append(rows, row{Entry: entry, ProjectPath: scan.path, SourceFile: scan.folder.rel,
			ScanComplete: complete && !scan.partial[index]})
	}
	for _, finding := range findings {
		rows = append(rows, row{ProjectPath: scan.path, SourceFile: scan.folder.rel, Warning: finding})
	}
	return rows
}
