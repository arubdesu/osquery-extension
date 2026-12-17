package java_build_wrappers

import (
	"io/fs"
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
// are each a finding. A row is complete unless its own directory has a finding or a listing in the
// folder was cut short or refused a link. A folder a project_path constraint does not name is not read. The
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
	if scan.stopped = !scan.scope.Continue(); scan.stopped {
		return
	}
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
		// The scripts run mvnd for a file name that starts with maven-mvnd-, whatever follows.
		if strings.HasPrefix(name, mvndPrefix) {
			entry.Tool = toolMvnd
		}
	}
	// A name the stock rule does not read, such as a private mirror's, is reported as it is and
	// lists no version, which is not a misreading.
	if known {
		entry.Tool, entry.Version, entry.DistributionType = found.tool, found.version, found.kind
	}
	if scan.stopped = !scan.scope.Continue(); scan.stopped {
		return
	}
	dirs, links, truncated, err := listSubdirNames(home, hashRel, maxHashEntries)
	listed := err == nil && links == 0 && !truncated
	undecided := !listed
	// unsure is set when installed or the version the files state is not established, and
	// differs when names or files state different versions. Each counts a distribution once.
	// pathName is set when the directory's name is the one a wrapper derives from the URL's path:
	// every Gradle name, and a Maven name in the jar's layout.
	unsure, differs, pathName := false, false, scan.folder.tool == toolGradle
	var content distributionContent
	if scan.folder.tool == toolMaven {
		undecided, content, pathName = scan.mavenLayout(name, hash, hashRel, dirs, listed, &entry)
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
		// A listing that was refused or cut short still leaves its files unread. With it, Gradle
		// still downloads again when the listed directory does not have exactly one directory
		// whose lib lists one launcher jar (verifyDistributionRoot), so that decides an undecided
		// marker.
		rejected := listed && (len(dirs) != 1 || !launcher && !content.launcherUndecided)
		switch {
		case !ok && !markerUndecided:
			unsure = undecided
			undecided = false
		case rejected:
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
	// The only-script mvnw and mvnw.cmd name the directory after the text past the URL's last /,
	// its query and fragment included, so a Maven name is reported only when it is in the naming
	// rule of an official distribution, which no query value is private in, or the directory is
	// in the jar's layout, whose name comes from the URL's path.
	if validDistributionName(name) && (known || pathName) {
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
	// The name's version, the files' version, the top directory's name and the jars' names are
	// statements about one distribution. When any two differ, none is established, so neither
	// version is reported.
	if !versionsAgree(entry.Tool, []string{entry.Version, entry.DistributionVersion, content.inner},
		content.jars) {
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

// versionsAgree reports whether the full versions that are set are one version, and every jar
// version is that version or, for Gradle, whose jars are named by the base version, its base:
// the text before its first hyphen. Without a full version the jars must state one base version,
// and the jar versions that are full versions must be one version.
func versionsAgree(tool string, full, jars []string) bool {
	if tool == toolMaven {
		full = append(full, jars...)
		jars = nil
	}
	stated := ""
	for _, version := range full {
		switch {
		case version == "":
		case stated == "":
			stated = version
		case version != stated:
			return false
		}
	}
	statedBase, _, _ := strings.Cut(stated, "-")
	fullJar := ""
	for _, jar := range jars {
		jarBase, _, pre := strings.Cut(jar, "-")
		switch {
		case stated != "" && jar != stated && jar != statedBase:
			return false
		case stated == "" && jarBase != statedBase && statedBase != "":
			return false
		case stated == "" && pre && fullJar != "" && jar != fullJar:
			return false
		case stated == "":
			statedBase = jarBase
			if pre {
				fullJar = jar
			}
		}
	}
	return true
}

// The commands the only-script mvnw and mvnw.cmd run from bin at maven-wrapper-3.3.4, which they
// require as a file in the directory they move into place: for Maven, mvn, or mvnDebug from
// mvnwDebug, and mvn.cmd or mvnDebug.cmd from mvnw.cmd, and for mvnd, mvnd.sh or mvnd.cmd.
var (
	mavenCommands        = []string{"mvn", "mvnDebug"}
	mvndCommands         = []string{"mvnd.sh"}
	mavenWindowsCommands = []string{"mvn.cmd", "mvnDebug.cmd"}
	mvndWindowsCommands  = []string{"mvnd.cmd"}
)

// windowsHashLen is the length of the name only-mvnw.cmd gives a URL directory, the SHA-256 of
// the URL in hex. The only-script mvnw (hash_string) and the jar (PathAssembler.getHash) use a
// 32-bit hash in hex, at most 8 digits, so the name's length decides which wrapper wrote it.
const windowsHashLen = 64

// mavenLayout decides which wrapper wrote a Maven URL directory, sets installed, and reads the
// version its files state. It returns whether installed is undecided, and whether the directory
// is in the jar's layout: listed in full, with one directory and one archive.
//
//   - The only-script mvnw moves a directory whose bin has the command it runs to the URL
//     directory, and runs it whenever the URL directory exists. A bin directory with the
//     command for the tool the name selects as a regular file is this layout, and installed is
//     1. The command is opened by its path, so a case-insensitive filesystem matches it as the
//     script's exec does. A hash of 64 digits is only-mvnw.cmd's, which runs a .cmd command,
//     and any other is the POSIX script's or the jar's, which never run one, so the hash
//     selects the commands, and a 64-digit directory without its command is 0, as no jar wrote it.
//   - The wrapper jar keeps the archive it downloaded, named by the URL's file name, beside the
//     one directory it unpacks. It downloads the archive again, and replaces the directory, when
//     the archive is gone, and fails when there is more than one directory
//     (Installer.createDist). It checks only Files.notExists for the archive, so an archive of
//     any type counts, a FIFO or device included. The one directory counts as the archive when
//     nothing else does and its name has an extension, and leaves installed undecided when it is
//     named <name> alone, the name an archive with an extension also unpacks to. installed is 1 when there is exactly one directory and one archive, and
//     undecided when a <name>.part file, which is either the archive or
//     an unfinished download, is one of the candidates.
//
// Anything else is 0: the script runs a directory without a command, and the jar downloads again
// or fails. A candidate command or archive that is a symbolic link, which Files.notExists and
// `[ -f ]` follow and this scan does not, or that cannot be inspected, leaves installed undecided.
func (scan *folderScan) mavenLayout(name, hash, hashRel string, dirs []string, listed bool,
	entry *wrapperEntry) (undecided bool, content distributionContent, jar bool) {
	undecided = !listed
	mvnd := entry.Tool == toolMvnd
	windows := len(hash) == windowsHashLen
	// The script runs bin/<command> whatever else the directory holds, so a link or a listing cut
	// short beside bin does not leave this undecided.
	if slices.ContainsFunc(dirs, func(dir string) bool { return strings.EqualFold(dir, "bin") }) {
		commands := mavenCommands
		switch {
		case windows && mvnd:
			commands = mvndWindowsCommands
		case windows:
			commands = mavenWindowsCommands
		case mvnd:
			commands = mvndCommands
		}
		found, commandUndecided := false, false
		for _, command := range commands {
			regular, unsure := scan.probeRegular(filepath.Join(hashRel, "bin", command))
			if scan.stopped {
				return false, content, false
			}
			found, commandUndecided = found || regular, commandUndecided || unsure
		}
		if found {
			entry.Installed = "1"
			// An mvnd distribution embeds a Maven whose version is not the distribution's, so
			// its files are not read for one.
			if !mvnd {
				content = scan.mavenContent(hashRel, "")
			}
			return false, content, false
		}
		if commandUndecided {
			return true, content, false
		}
	}
	entry.Installed = "0"
	if windows || len(dirs) != 1 {
		return undecided, content, false
	}
	// The jar downloads to the archive's name with .part added and renames it once the download
	// ends (Installer.createDist), so for an extensionless URL file name, <name>.part is a download
	// that did not finish, and for a URL whose file name ends in .part it is the archive. Which
	// one it is, and so installed, is undecided.
	part := false
	archives, archiveUndecided := scan.fileNamed(hashRel, nil, func(entry string) (string, bool) {
		path, matched := mavenFileName(entry, name)
		part = part || matched && strings.EqualFold(path[len(name):], ".part")
		return path, matched
	}, func(mode fs.FileMode) bool { return !mode.IsDir() })
	if scan.stopped {
		return false, content, false
	}
	// With no other candidate, the one directory can be the archive: one named <name> and an
	// extension is, as the jar opens it by that path. One named <name> alone is also the top
	// directory an archive with an extension unpacks to, so it is the archive only for an
	// extensionless URL, and installed is undecided.
	if dirArchive, matched := mavenFileName(dirs[0], name); archives == 0 && !archiveUndecided && listed && matched {
		if dirArchive == name {
			undecided = true
		} else {
			archives = 1
		}
	}
	entry.Installed = installedBit(archives == 1)
	undecided = undecided || archiveUndecided || archives > 1 || part && archives == 1
	if listed && !mvnd {
		content = scan.mavenContent(filepath.Join(hashRel, dirs[0]), dirs[0])
	}
	return undecided, content, listed && archives == 1 && !archiveUndecided
}

// gradleFileName reports whether entry, in any case, can be the URL's file name for a
// distribution directory named name, which Gradle derives by removing the text from the file
// name's last dot (PathAssembler.removeExtension), and returns the path Java opens for it on a
// case-insensitive filesystem: name followed by entry's extension.
func gradleFileName(entry, name string) (string, bool) {
	dot := strings.LastIndex(entry, ".")
	if dot < 0 {
		return name, strings.EqualFold(entry, name) && !strings.Contains(name, ".")
	}
	return name + entry[dot:], strings.EqualFold(entry[:dot], name)
}

// mavenFileName is gradleFileName for the Maven wrapper jar, whose removeExtension ignores a dot
// that is the name's first character.
func mavenFileName(entry, name string) (string, bool) {
	dot := strings.LastIndex(entry, ".")
	if dot <= 0 {
		return name, strings.EqualFold(entry, name) && strings.LastIndex(name, ".") <= 0
	}
	return name + entry[dot:], strings.EqualFold(entry[:dot], name)
}

// gradleMarker reports whether the URL directory has the `<file>.ok` marker Gradle opens, as a
// regular file, and whether that is undecided. The marker's name is the URL's file name and
// ".ok" (Install.createDist), and the lock Gradle takes is that name and ".lck"
// (ExclusiveFileAccessManager), which it does not remove, so the locks' names decide the markers
// that count. A lock is opened by the path Gradle opens, so the filesystem decides whether a name
// in another case is it, and counts only as a regular file. Without one, any marker whose name the
// directory's name derives from counts. With several, each names a URL that used the directory,
// and a marker for some of them and not others leaves installed undecided. A lock that cannot be
// inspected may be one that names a marker, so a marker found without it leaves installed
// undecided. A marker that counts and cannot be inspected leaves installed undecided as well,
// even beside a regular one, as Gradle opens only the one its URL names.
func (scan *folderScan) gradleMarker(name, hashRel string) (ok, undecided bool) {
	var lock []string
	lockUndecided, regularLock := false, false
	markers, undecided := scan.fileNamed(hashRel, func(entries []string) {
		for _, entry := range entries {
			base, found := cutSuffixFold(entry, ".lck")
			file, named := gradleFileName(base, name)
			if !found || !named || slices.Contains(lock, file+".ok") {
				continue
			}
			regular, unsure := scan.probeRegular(filepath.Join(hashRel, file+".lck"))
			if scan.stopped {
				return
			}
			lockUndecided = lockUndecided || unsure
			regularLock = regularLock || regular
			if regular || unsure {
				lock = append(lock, file+".ok")
			}
		}
		// Beside a regular lock only a lock's marker can count. Beside locks that all cannot be
		// inspected, any marker the directory's name derives from may.
		if lockUndecided && !regularLock {
			lock = nil
		}
	}, func(entry string) (string, bool) {
		base, found := cutSuffixFold(entry, ".ok")
		if !found {
			return "", false
		}
		file, named := gradleFileName(base, name)
		if lock != nil {
			// A marker named as a lock is written takes that lock, and another case takes the
			// first lock it matches in any case.
			if named && slices.Contains(lock, entry) {
				return entry, true
			}
			for _, marker := range lock {
				if named && strings.EqualFold(file+".ok", marker) {
					return marker, true
				}
			}
			return "", false
		}
		return file + ".ok", named
		// Install.createDist reuses the directory only when markerFile.isFile().
	}, fs.FileMode.IsRegular)
	if undecided || (lockUndecided || len(lock) > 1 && markers < len(lock)) && markers > 0 {
		return false, true
	}
	return markers > 0, false
}

// cutSuffixFold is strings.CutSuffix with the suffix matched in any case.
func cutSuffixFold(text, suffix string) (string, bool) {
	if len(text) < len(suffix) || !strings.EqualFold(text[len(text)-len(suffix):], suffix) {
		return text, false
	}
	return text[:len(text)-len(suffix)], true
}

// fileNamed lists dirRel and counts the distinct paths that match returns for its entries whose
// type wanted accepts, opened by those paths, so the filesystem decides whether a name in another
// case is the one Java opens. look, when set, sees the listing first. undecided is set when a
// match is a symbolic link, which Java's File.isFile and Files.exists follow and this scan does
// not, or cannot be inspected, and when the listing fails or is cut short.
func (scan *folderScan) fileNamed(dirRel string, look func([]string),
	match func(string) (string, bool), wanted func(fs.FileMode) bool) (count int, undecided bool) {
	if scan.stopped = !scan.scope.Continue(); scan.stopped {
		return 0, false
	}
	entries, truncated, err := listDirNames(scan.scope.Home, dirRel, maxHashEntries)
	if err != nil || truncated {
		return 0, true
	}
	if look != nil {
		look(entries)
	}
	seen := map[string]bool{}
	for _, entry := range entries {
		path, matched := match(entry)
		if !matched || seen[path] {
			continue
		}
		seen[path] = true
		mode, found, unsure := scan.probeEntry(filepath.Join(dirRel, path))
		if scan.stopped {
			return 0, false
		}
		if found && wanted(mode) {
			count++
		}
		undecided = undecided || unsure
	}
	return count, undecided
}

// probeRegular opens rel, refusing symbolic links, and reports whether it is a regular file, and
// whether that is undecided: a link or an entry that cannot be inspected. An absent path is not
// a file.
func (scan *folderScan) probeRegular(rel string) (regular, undecided bool) {
	mode, found, undecided := scan.probeEntry(rel)
	return found && mode.IsRegular(), undecided
}

// probeEntry opens rel, refusing symbolic links, and reports its type and whether it exists, or
// that this is undecided: a link or an entry that cannot be opened or inspected, such as a
// socket, which open refuses. An absent path does not exist.
func (scan *folderScan) probeEntry(rel string) (mode fs.FileMode, found, undecided bool) {
	if scan.stopped = !scan.scope.Continue(); scan.stopped {
		return 0, false, false
	}
	file, err := fsscan.OpenBeneath(scan.scope.Home, rel)
	if err != nil {
		absent := fsscan.ClassifyError(err) == fsscan.ClassAbsent || fsscan.IsNotDirectory(err)
		return 0, false, !absent
	}
	info, err := file.Stat()
	_ = file.Close()
	if err != nil {
		return 0, false, true
	}
	return info.Mode(), true, false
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
