package build_wrappers

import (
	"io/fs"
	"path/filepath"
	"regexp"
	"runtime"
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
//     directory whose bin has the command it runs. only-mvnw.cmd names it by the SHA-256 of the
//     URL instead. maven_home.go lists what each of the three does with a directory.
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

// The hash grammars: Gradle's base-36 MD5, at most 25 characters with no leading zero, as
// BigInteger.toString(36) writes it (base36GradleHash also bounds its value), or a
// base-32 one of 25 or 26 characters, and Maven's, the 32-bit hash in hexadecimal with no leading
// zero, as the jar's Integer.toHexString and only-mvnw's printf %x write it, or mvnw.cmd's
// SHA-256, two digits per byte.
var (
	gradleHashRe = regexp.MustCompile(`^(?:0|[1-9a-z][0-9a-z]{0,24})$`)
	// base32HashRe is an MD5 of 25 or 26 characters as Gradle wrappers before 2.2 write it, with
	// BigInteger.toString(32) (PathAssembler.getMd5Hash at v1.0 and v2.1.0). The largest MD5 is 7
	// and 25 times v, so every number of this form is an MD5. A shorter one is also in gradleHashRe.
	base32HashRe  = regexp.MustCompile(`^(?:[1-9a-v][0-9a-v]{24}|[1-7][0-9a-v]{25})$`)
	mavenHashRe   = regexp.MustCompile(`^(?:0|[1-9a-f][0-9a-f]{0,7}|[0-9a-f]{64})$`)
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
	case toolBazel:
		return validBazelVersion(version)
	}
	return false
}

// maxGradleHash is the largest MD5, 2^128-1, in base 36.
const maxGradleHash = "f5lxx1zz5pnorynqglhzmsp33"

// base36GradleHash reports whether hash is a name a wrapper from Gradle 2.2 can give a directory
// (PathAssembler.getHash): a base-36 number no larger than an MD5. Numbers of one length sort as
// text, as the digits sort before the letters.
func base36GradleHash(hash string) bool {
	return gradleHashRe.MatchString(hash) && (len(hash) < len(maxGradleHash) || hash <= maxGradleHash)
}

// validGradleHash reports whether distribution_hash lists hash: a base36GradleHash name, or a
// base-32 one from a wrapper before 2.2, which most MD5s give 26 characters.
func validGradleHash(hash string) bool {
	return base36GradleHash(hash) || base32HashRe.MatchString(hash)
}

// validHash reports whether hash is in the grammar of tool's distribution directory names.
func validHash(tool, hash string) bool {
	if tool == toolGradle {
		return validGradleHash(hash)
	}
	if tool == toolBazel {
		return lowerSHA256Re.MatchString(hash)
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
	for _, folder := range []homeFolder{{gradleDistsFolder, toolGradle}, {mavenDistsFolder, toolMaven},
		{bazeliskFolderFor(runtime.GOOS), toolBazel}} {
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
// not, the findings about one directory whose row is already incomplete (own), and the findings
// about one directory, counted.
type folderScan struct {
	scope       projectscan.HomeScope
	folder      homeFolder
	path        string
	entries     []wrapperEntry
	partial     []bool
	shared      []projectscan.Warning
	descriptive []projectscan.Warning
	own         []projectscan.Warning
	dropped     int
	unsure      int
	differ      int
	stopped     bool
	// contentProbed is set once Bazelisk's folder of binaries was probed, and contentElsewhere when
	// that found it stored elsewhere or failed, so that no binary in it is opened.
	contentProbed, contentElsewhere bool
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
		if folder.tool != toolBazel {
			return nil, false
		}
		// A cache with only the legacy layout has no metadata folder, and its binaries are
		// counted all the same.
		scan := &folderScan{scope: scope, folder: folder, path: path}
		scan.countLegacy(filepath.Dir(rel))
		return scan.rows(), scan.stopped
	case storage == fsscan.ClassNone, storage == fsscan.ClassRefusedPath, storage == scope.Storage:
	case storage == fsscan.ClassNetworkFilesystem, storage == fsscan.ClassUserspaceFilesystem:
		return note(projectscan.Warning{Code: warnDistsElsewhere, Class: storage}), false
	default:
		return note(listFailure(probe)), false
	}
	scan := &folderScan{scope: scope, folder: folder, path: path}
	if folder.tool == toolBazel {
		scan.readBazelisk(rel)
	} else {
		scan.read(rel)
	}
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
	unsure, differs := false, false
	var content distributionContent
	if scan.folder.tool == toolMaven {
		undecided, content = scan.mavenLayout(name, hash, hashRel, dirs, listed, &entry)
		// A decided install with a listing that refused a link or was cut short still leaves
		// entries unread, so the row is incomplete and the listing is a finding.
		if !undecided && !listed && !scan.stopped {
			partial = true
			if err != nil {
				scan.own = append(scan.own, listFailure(err))
			}
			if links > 0 {
				scan.own = append(scan.own, projectscan.Warning{Code: projectscan.WarnSourceLinkRefused})
			}
			if truncated {
				scan.own = append(scan.own, projectscan.Warning{Code: warnEntriesTruncated, Limit: maxHashEntries})
			}
		}
	} else {
		ok, markerUndecided, stored, refused := scan.gradleMarker(name, hashRel)
		if scan.stopped {
			return
		}
		launcher := false
		if listed && len(dirs) == 1 {
			content = scan.gradleContent(filepath.Join(hashRel, dirs[0]), dirs[0])
			launcher = content.launcher
		}
		// Gradle keeps the marker and the lock beside the archive, in zipStorePath, which a
		// project can set apart from distributionPath, so only a lock or a marker here shows
		// that the marker belongs here. Without the marker Gradle downloads the distribution again,
		// whatever the directory has. A listing that was refused or cut short still leaves its
		// files unread. With it, Gradle still downloads again when the listed directory does not
		// have exactly one directory whose lib lists one launcher jar (verifyDistributionRoot),
		// so that decides an undecided marker, or one in another zipStorePath.
		rejected := listed && (len(dirs) != 1 || !launcher && !content.launcherUndecided)
		switch {
		case refused, !ok && !markerUndecided && (stored || rejected):
			unsure = undecided
			undecided = false
		case !ok && !markerUndecided:
			undecided = true
		case rejected:
			undecided = false
		case listed && len(dirs) == 1:
			undecided = markerUndecided || content.launcherUndecided
		default:
			undecided = undecided || markerUndecided
		}
		entry.Installed = installedBit(ok && len(dirs) == 1 && launcher)
		// Gradle from 2.2 names the directory with the URL's MD5 in base 36 (PathAssembler.getHash),
		// and earlier wrappers in base 32, which can take 26 characters or be above the largest
		// base-36 MD5 and whose reuse rules are not checked, so whether a wrapper reuses a
		// directory with another name is not known.
		if !base36GradleHash(hash) {
			undecided = true
		}
	}
	if scan.stopped {
		return
	}
	// The scripts run mvnd for a maven-mvnd- name and the jar runs Maven's launcher whatever the
	// name (BootstrapMainStarter), so a directory with that name whose files are Maven's, an
	// apache-maven- top directory or a maven-core jar in lib, states two tools. Neither the tool
	// nor a version is reported. Maven's files that were found count as differing even when
	// another could not be read, and files that could not be read leave it undecided as well.
	if mavenFound := content.differs || content.version != "" || content.mavenFiles ||
		len(content.jars) > 0; entry.Tool == toolMvnd && (content.undecided || mavenFound) {
		entry.ToolUnknown = true
		entry.Version, entry.DistributionType = "", ""
		unsure = unsure || content.undecided
		differs = differs || mavenFound
		content = distributionContent{}
	}
	// The only-script mvnw and mvnw.cmd name the directory after the text past the URL's last /,
	// its query and fragment included, and a directory they write can have the files of the jar's
	// layout, as they move the archive's top directory there whatever it has. So a Maven name is
	// reported only when it is in the naming rule of an official distribution, which no query
	// value is private in. Gradle names every directory from the URL's path.
	if validDistributionName(name) && (known || scan.folder.tool == toolGradle) {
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
	// The files can both contradict each other and leave a later one unread, which counts in
	// both warnings.
	if content.differs {
		// The files contradict each other, so the name's version may be the wrong one as well.
		entry.Version = ""
		differs = true
	}
	if content.undecided {
		unsure = true
	}
	if !content.differs && !content.undecided {
		entry.DistributionVersion = content.version
	}
	// The name's version, the files' version, the top directory's name and the jars' names are
	// statements about one distribution. When any two differ, none is established, so neither
	// version is reported. The files' version is compared even when it is not reported, as a
	// receipt read beside one that was not still states a version.
	if !versionsAgree(entry.Tool, []string{entry.Version, content.version, content.inner},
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
// and the jar versions that are full versions must be one version. A Maven timestamped snapshot
// version equals only itself and its base with -SNAPSHOT.
func versionsAgree(tool string, full, jars []string) bool {
	if tool == toolMaven {
		// A snapshot archive named 4.1.0-20250710.120440-1 has 4.1.0-SNAPSHOT inside it, so a
		// timestamp is compared as -SNAPSHOT once every timestamp stated is the same build.
		stamp := ""
		stated := make([]string, 0, len(full)+len(jars))
		for _, version := range append(full, jars...) {
			if mavenSnapshotBuildRe.MatchString(version) {
				if stamp != "" && version != stamp {
					return false
				}
				stamp = version
			}
			stated = append(stated, mavenSnapshotBuildRe.ReplaceAllString(version, "-SNAPSHOT"))
		}
		full, jars = stated, nil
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

// gradleMarker reports whether the URL directory has the `<file>.ok` marker Gradle opens, as a
// regular file, and whether that is undecided. The marker's name is the URL's file name and
// ".ok" (Install.createDist), and the lock Gradle takes is that name and ".lck"
// (ExclusiveFileAccessManager), which it does not remove, so the locks' names decide the markers
// that count. A lock is opened by the path Gradle opens, so the filesystem decides whether a name
// in another case is it. Without one, any marker whose name the
// directory's name derives from counts. With several, each names a URL that used the directory,
// and a marker for some of them and not others leaves installed undecided. A lock that cannot be
// inspected may be one that names a marker, so a marker found without it leaves installed
// undecided, and so may a lock that is not a regular file or has no owner write bit, which Gradle
// may be unable to open for writing or lock. A marker that counts and cannot be inspected leaves installed undecided as well,
// even beside a regular one, as Gradle opens only the one its URL names, and so does one that is
// not a regular file, such as a FIFO, beside a regular one. stored is set when a
// lock or a marker that counts, of any type or one that cannot be inspected, is in the
// directory, which shows that Gradle keeps its archive and marker there. refused is set when the
// only lock is a directory, which RandomAccessFile refuses to open on every platform (handleOpen
// on Unix, CreateFileW without FILE_FLAG_BACKUP_SEMANTICS on Windows), so Gradle stops there
// whatever the directory holds.
func (scan *folderScan) gradleMarker(name, hashRel string) (ok, undecided, stored, refused bool) {
	var lock []string
	lockUndecided, regularLock := false, false
	locks, dirLocks, notRegular := 0, 0, 0
	markers, undecided := scan.fileNamed(hashRel, func(entries []string) {
		for _, entry := range entries {
			base, found := cutSuffixFold(entry, ".lck")
			file, named := gradleFileName(base, name)
			if !found || !named || slices.Contains(lock, file+".ok") {
				continue
			}
			mode, found, unsure := scan.probeEntry(filepath.Join(hashRel, file+".lck"))
			if scan.stopped {
				return
			}
			regular := found && mode.IsRegular()
			// Gradle opens the lock with RandomAccessFile(lockFile, "rw"), locks it, and stops
			// when either fails. A lock with no owner write bit, or one that is not a regular
			// file, such as a FIFO, may be one it cannot open or lock, depending on the account,
			// its ACLs and the platform, so it is undecided rather than reusable. A directory is
			// never opened, which decides installed 0 when it is the only lock. Beside another
			// lock it is undecided as well, as another URL's lock and marker can still count.
			if found && (!regular || mode.Perm()&0o200 == 0) {
				regular, unsure = false, true
			}
			if found || unsure {
				locks++
			}
			if found && mode.IsDir() {
				dirLocks++
			}
			stored = stored || found || unsure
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
	}, func(mode fs.FileMode) bool {
		stored = true
		if !mode.IsRegular() {
			notRegular++
		}
		return mode.IsRegular()
	})
	refused = locks == 1 && dirLocks == 1
	// A marker that is not a regular file beside a regular one names a URL Gradle downloads again
	// for, beside one it reuses the directory for.
	if undecided || (lockUndecided || len(lock) > 1 && markers < len(lock) || notRegular > 0) && markers > 0 {
		return false, true, stored, refused
	}
	return markers > 0, false, stored, refused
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
	findings = append(findings, scan.own...)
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
