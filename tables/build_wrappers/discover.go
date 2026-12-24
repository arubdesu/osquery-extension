package build_wrappers

import (
	"path/filepath"
	"runtime"

	"github.com/macadmins/osquery-extension/pkg/devclients"
	"github.com/macadmins/osquery-extension/pkg/fsscan"
	"github.com/macadmins/osquery-extension/pkg/projectscan"
)

// Discovery reads the projects each client recorded for an account, then the wrapper files at
// fixed paths in each, then the distribution folders in each home. It never walks a directory
// tree. See pkg/devclients for why the project lists replace a walk. The scan itself is
// pkg/projectscan's, and this file supplies what is specific to the build wrappers.
//
// gradlew runs gradle/wrapper/gradle-wrapper.jar, which reads gradle-wrapper.properties beside
// it (wrapperProperties in GradleWrapperMain.java at Gradle v9.9.4). mvnw reads
// .mvn/wrapper/maven-wrapper.properties under the directory it is in, and the script and bin
// types run .mvn/wrapper/maven-wrapper.jar (maven-wrapper-3.3.4). Only the project root is
// read, where both scripts are generated.

// The files read in each project, in the order they are read, each a fixed path relative to the
// project root, opened as projectscan.Scanner opens each of its Files.
const (
	gradlePropertiesFile = "gradle/wrapper/gradle-wrapper.properties"
	gradleJarFile        = "gradle/wrapper/gradle-wrapper.jar"
	mavenPropertiesFile  = ".mvn/wrapper/maven-wrapper.properties"
	mavenJarFile         = ".mvn/wrapper/maven-wrapper.jar"
)

// sourceFiles are the files read in each project, in order: the Gradle and Maven files, then
// .bazelversion and tools/bazel for Bazelisk. The nearest .bazeliskrc follows them in Build's
// values.
var sourceFiles = []string{gradlePropertiesFile, gradleJarFile, mavenPropertiesFile, mavenJarFile,
	bazelVersionFile, bazelWrapperFile}

// The positions of the Bazelisk values Build receives.
const (
	bazelVersionIndex = 4
	bazelWrapperIndex = 5
	bazeliskrcIndex   = 6
)

// maxFileSize bounds the read of each file. A properties file is under 1 KiB and a wrapper jar
// under 100 KiB (gradle-wrapper.jar is about 45 KiB at Gradle 8 and 9, maven-wrapper.jar about
// 60 KiB at 3.3.4), so 1 MiB is ten times the largest and keeps a crafted file from costing more.
// .bazelversion, .bazeliskrc and a tools/bazel script are a few hundred bytes.
const maxFileSize = 1 << 20

// maxRows bounds the rows one scan returns across every account. A project has at most two
// wrapper rows, and a home a few distribution rows per wrapper version it ran.
const maxRows = 50000

// maxOutputBytes bounds the bytes of rows one scan returns across every account, as maxRows
// bounds their number. A row takes about 800 bytes with a project path, so this is above the
// output at the row cap.
const maxOutputBytes = 64 << 20

// seams are the storage checks the scan makes, a variable so tests can substitute them: a
// network mount and a cloud placeholder cannot be created in a test.
var seams = projectscan.DefaultSeams()

// row is one wrapper or distribution, or one diagnostic, before publish converts it.
type row = projectscan.Row[wrapperEntry, struct{}]

// newScanner is the scan of the wrapper files in each recorded project and the distribution
// folders in each home. homes receives what each home's ~/.bazeliskrc gave, keyed by homeKey,
// which generate needs to settle the Bazelisk project rows: the home rows are read after the
// projects, and Build cannot read a file outside the project. budget reports whether the scan's
// time budget and the query remain, for the upward .bazeliskrc probe, which Observe makes after a
// single budget check.
func newScanner(homes map[string]*bazelHome, budget func() bool) projectscan.Scanner[wrapperEntry, struct{}, parsed] {
	probe := &wrapperProbe{budget: budget}
	return projectscan.Scanner[wrapperEntry, struct{}, parsed]{
		Files:          sourceFiles,
		MaxFileSize:    maxFileSize,
		MaxRows:        maxRows,
		MaxOutputBytes: maxOutputBytes,
		// A wrapper file refused as a symbolic link is reported even beside no readable one: a
		// project that keeps its wrapper behind a link would otherwise read as one with none.
		ReportRefusedLink: true,
		// Each row comes from one properties file or .bazelversion, so its scan_complete describes
		// that file, and buildRows marks it incomplete when its jar was not read.
		CompletePerSource: true,
		// Bazelisk reads the nearest .bazeliskrc at or above the directory it runs in.
		Nearest: &projectscan.Nearest{File: bazeliskrcFile},
		// The scan calls Observe for a project just before Build, unless it stopped first, so
		// probe hands Build what the names Bazelisk stats at the project root are.
		Observe: func(home string, homeStorage fsscan.ErrClass, projectRel string) bool {
			probe.observe(home, homeStorage, projectRel)
			return false
		},
		Seams: func() projectscan.Seams { return seams },
		Parse: parseFile,
		Build: func(project devclients.Project, values []parsed) []row {
			return buildRows(values, probe.take(project.Rel))
		},
		Noted:    func(value parsed) parsed { value.noted = true; return value },
		Publish:  measured,
		HomeRows: func(scope projectscan.HomeScope) []row { return scanHome(scope, homes) },
		// A distribution folder, or Bazelisk's metadata folder, is listed by distributionRows alone,
		// never as a project too.
		HomeFolders: []string{filepath.FromSlash(gradleDistsFolder), filepath.FromSlash(mavenDistsFolder),
			filepath.FromSlash(bazeliskFolderFor(runtime.GOOS))},
	}
}

// scanHome reads ~/.bazeliskrc into homes, then lists the distribution folders.
func scanHome(scope projectscan.HomeScope, homes map[string]*bazelHome) []row {
	home, rows := readHomeBazeliskrc(scope)
	homes[homeKey(scope.Owner, scope.Home)] = &home
	return append(rows, distributionRows(scope)...)
}

// homeKey names an account's ~/.bazeliskrc read: the account the read checked as the owner, and
// the home. Two accounts can share a home, and each read refuses a file the other owns.
func homeKey(owner, home string) string {
	return owner + "\x00" + home
}

// buildRows lists one row for each wrapper properties file in the project, with the SHA-256 of
// the jar beside it. A jar that exists and was not read, such as one over maxFileSize or a
// symbolic link the scan did not follow, leaves the row's jar column empty and the row incomplete.
func buildRows(values []parsed, stats *wrapperStats) []row {
	var rows []row
	for _, pair := range [][2]int{{0, 1}, {2, 3}} {
		properties, jar := values[pair[0]], values[pair[1]]
		if !properties.present {
			continue
		}
		entry := properties.entry
		entry.JarSHA256 = jar.jarSHA256
		rows = append(rows, row{Entry: entry, SourceFile: sourceFiles[pair[0]], Incomplete: jar.noted})
	}
	if version := values[bazelVersionIndex]; version.present {
		rows = append(rows, bazelRow(version, values[bazelWrapperIndex], values[bazeliskrcIndex], stats))
	}
	return rows
}

// bazelRow is the Bazelisk project row of a project with .bazelversion, to be settled once
// ~/.bazeliskrc is known. Its wrapper is decided only when the project root is a workspace root,
// so that Bazelisk looks for it there, and no wrapper it tries first can be there: then it is
// tools/bazel when that was read, and none when the probe finds it absent, a directory or, except
// on Windows, without an execute bit. stats is nil when the names were not looked at, so which
// .bazeliskrc Bazelisk reads is not known either.
func bazelRow(version, wrapper, rc parsed, stats *wrapperStats) row {
	// Bazel's launcher reads this .bazelversion only at a root with one of its markers, and
	// another file or none elsewhere, so the first lines are compared only where it reads this one.
	readersDiffer := version.bazelReadersDiffer && (stats == nil || !stats.launcherElsewhere)
	project := &bazelProject{version: version.bazelVersion, readersDiffer: readersDiffer,
		nearest: rc.bazeliskrc, nearestUnread: rc.noted || stats == nil || stats.rcNotFile,
		nearestAtHome: stats != nil && stats.rcAtHome}
	switch {
	case stats == nil || !stats.root || stats.earlier || (wrapper.noted && !stats.noWrapper):
		project.wrapperUndecided = true
	case wrapper.present && bazelGOOS == "windows":
		// On Windows Bazelisk picks tools/bazel without an extension last, then refuses to run
		// it: makeBazelCmd runs only a .ps1 or .bat wrapper there.
		project.wrapperUndecided = true
	case !wrapper.present && !stats.noWrapper:
		// The scan read no tools/bazel, and the probe after it found one Bazelisk runs, or could
		// not tell, as when the file is created in between, so there is no hash of it.
		project.wrapperUndecided = true
	case wrapper.present && !stats.noWrapper:
		project.wrapperSHA256 = wrapper.jarSHA256
	}
	entry := wrapperEntry{Tool: toolBazel, Source: sourceProject, SourceFile: bazelVersionFile,
		Bazel: project}
	return row{Entry: entry, SourceFile: bazelVersionFile}
}

// bazelGOOS is the operating system Bazelisk runs on, which is this one, a variable so tests can
// check another's wrapper rule.
var bazelGOOS = runtime.GOOS

// wrapperStats is what the names Bazelisk stats at a project root are: root when one of the
// workspace markers is there and not a directory, as ws.FindWorkspaceRoot's os.Stat finds it, and
// earlier when a wrapper Bazelisk tries before tools/bazel can be there.
type wrapperStats struct {
	root, earlier bool
	// rcNotFile is set when the first .bazeliskrc from the project root up to the home that is
	// not absent or a directory, which Bazelisk's ws.FindFile stops at, is not a regular file,
	// such as a FIFO, which projectscan's upward search walks past, and when none was looked at
	// because .bazelversion was not there.
	rcNotFile bool
	// rcAtHome is set when that .bazeliskrc is a regular file or a symbolic link in the home
	// itself, ~/.bazeliskrc, which the home scan reads again.
	rcAtHome bool
	// launcherElsewhere is set when the project root has none of bazelLauncherMarkers, in any
	// form, so Bazel's launcher reads the .bazelversion of a workspace above it, or none.
	launcherElsewhere bool
	// noWrapper is set when tools/bazel opened as a directory, is absent or, except on Windows,
	// has no execute bit, which Bazelisk skips, so a directory's not_regular finding does not
	// leave the wrapper undecided, and no hash is reported for a file Bazelisk does not run.
	noWrapper bool
}

// wrapperProbe keeps what Observe found at one project root until Build takes it.
type wrapperProbe struct {
	rel    string
	stats  *wrapperStats
	budget func() bool
}

// observe looks at the names Bazelisk stats at the project root, opened as a source file is,
// symbolic links refused at every component, and never read. A marker counts only once opened
// and found not to be a directory, and an earlier wrapper counts unless it is absent, a
// directory or, except on Windows, without an execute bit, so a link, an executable FIFO or
// device, or a name that cannot be opened decides neither way toward a hash. tools/bazel itself,
// when it is a link, is decided by the file projectscan's read follows it to (wrapperStat).
func (probe *wrapperProbe) observe(home string, homeStorage fsscan.ErrClass, projectRel string) {
	stats := &wrapperStats{}
	for _, name := range bazelWorkspaceFiles {
		if there, _, known := statBeneath(home, filepath.Join(projectRel, name)); there && known {
			stats.root = true
			break
		}
	}
	stats.launcherElsewhere = true
	for _, name := range bazelLauncherMarkers {
		if !absentBeneath(home, filepath.Join(projectRel, name)) {
			stats.launcherElsewhere = false
			break
		}
	}
	for _, name := range bazelWrapperCandidates(bazelGOOS) {
		// Except on Windows, Bazelisk skips a candidate without an execute bit.
		there, executable, known := statBeneath(home, filepath.Join(projectRel, name))
		if !known || (there && (bazelGOOS == "windows" || executable)) {
			stats.earlier = true
			break
		}
	}
	// Except on Windows, Bazelisk skips tools/bazel without an execute bit too.
	there, executable, known := wrapperStat(home, homeStorage, projectRel)
	stats.noWrapper = known && (!there || (bazelGOOS != "windows" && !executable))
	// A .bazelversion that is a link, which the scan can follow, is not known here, and the row
	// can exist all the same.
	if there, _, known := statBeneath(home, filepath.Join(projectRel, bazelVersionFile)); there || !known {
		stats.rcNotFile, stats.rcAtHome = nearestRcNotFile(home, homeStorage, projectRel, probe.budget)
	} else {
		// Build makes a Bazel row only from a .bazelversion the scan read, so one that is absent
		// here changed in between, and no .bazeliskrc was looked at for it.
		stats.rcNotFile = true
	}
	probe.rel, probe.stats = projectRel, stats
}

// wrapperStat is statBeneath for tools/bazel, and when that is a symbolic link, for the file
// projectscan's read hashes: the target fsscan.FollowLink finds one hop away with the same storage
// checks, as Bazelisk's os.Stat follows the link to check the target's execute bit. A link it
// declines, and a target that is itself a link, are not known.
func wrapperStat(home string, homeStorage fsscan.ErrClass, projectRel string) (there, executable, known bool) {
	rel := filepath.Join(projectRel, bazelWrapperFile)
	if there, executable, known = statBeneath(home, rel); known {
		return there, executable, known
	}
	target, result := fsscan.FollowLink(home, homeStorage, filepath.Dir(rel), filepath.Base(rel),
		seams.LinkChecks())
	switch result {
	case fsscan.LinkAbsent:
		return false, false, true
	case fsscan.LinkFollowed:
		return statBeneath(home, target)
	}
	return false, false, false
}

// nearestRcNotFile reports whether the first .bazeliskrc from projectRel up to the home that
// ws.FindFile stops at, anything but an absent name or a directory, is not a regular file. One
// that cannot be opened or inspected ends the search as projectscan's does, which reports it
// unread. A symbolic link ends it unless projectscan's one-hop follow finds its target absent:
// ws.FindFile and projectscan both pass a dangling link, and projectscan stops at any other,
// reading the file it names or reporting the settings unread, so a FIFO above it is not what
// either reads. A directory above the project root first passes the storage checks projectscan's
// upward search makes, and one they refuse ends the search unopened, as projectscan reports the
// settings unread there. A search the budget stops before a directory reports true, as what
// Bazelisk reads is then not known, and the settings are reported unread. atHome reports whether
// the search stopped at a regular file or a symbolic link in the home itself.
func nearestRcNotFile(home string, homeStorage fsscan.ErrClass, projectRel string, budget func() bool) (notFile, atHome bool) {
	for _, dir := range bazelAncestorDirs(projectRel) {
		if !budget() {
			return true, false
		}
		if dir != projectRel && dir != "." && !ancestorStoredAlike(home, homeStorage, dir) {
			return false, false
		}
		file, err := fsscan.OpenBeneath(home, filepath.Join(dir, bazeliskrcFile))
		if err != nil {
			class := fsscan.ClassifyError(err)
			if fsscan.IsNotDirectory(err) || class == fsscan.ClassAbsent ||
				(class == fsscan.ClassRefusedPath && danglingLink(home, homeStorage, dir)) {
				continue
			}
			// ~/.bazeliskrc as a symbolic link the two scans each follow is read twice too.
			return false, class == fsscan.ClassRefusedPath && dir == "."
		}
		info, err := file.Stat()
		_ = file.Close()
		switch {
		case err != nil:
			return false, false
		case info.IsDir():
			continue
		}
		return !info.Mode().IsRegular(), info.Mode().IsRegular() && dir == "."
	}
	return false, false
}

// danglingLink reports whether the .bazeliskrc link in dir names nothing as projectscan's read
// follows it, one hop with fsscan.FollowLink and the same storage checks, so that the upward
// search passes it. A link it declines, or whose target is anything but absent, it stops at.
func danglingLink(home string, homeStorage fsscan.ErrClass, dir string) bool {
	target, result := fsscan.FollowLink(home, homeStorage, dir, bazeliskrcFile, seams.LinkChecks())
	switch result {
	case fsscan.LinkAbsent:
		return true
	case fsscan.LinkFollowed:
		file, err := fsscan.OpenBeneath(home, target)
		if err != nil {
			return fsscan.IsNotDirectory(err) || fsscan.ClassifyError(err) == fsscan.ClassAbsent
		}
		_ = file.Close()
	}
	return false
}

// ancestorStoredAlike reports whether dir, a directory above a project root, passes the storage
// checks pkg/projectscan's upward search makes before it opens anything there: not stored with a
// cloud provider, and on a network or userspace filesystem only when the home is on the same kind.
func ancestorStoredAlike(home string, homeStorage fsscan.ErrClass, dir string) bool {
	if seams.UnderCloudStorage(dir) {
		return false
	}
	switch storage := fsscan.ClassifyError(seams.ProbeProject(home, dir)); storage {
	case fsscan.ClassNone:
		return true
	case fsscan.ClassNetworkFilesystem, fsscan.ClassUserspaceFilesystem:
		return storage == homeStorage
	}
	return false
}

// bazelAncestorDirs is rel, then each parent up to the home, ".", as projectscan's upward search
// visits them. A path the home does not contain is itself only.
func bazelAncestorDirs(rel string) []string {
	if rel != "." && !filepath.IsLocal(rel) {
		return []string{rel}
	}
	dirs := []string{rel}
	for rel != "." {
		rel = filepath.Dir(rel)
		dirs = append(dirs, rel)
	}
	return dirs
}

// take returns what observe found at projectRel, or nil when it did not look there last, and
// forgets it.
func (probe *wrapperProbe) take(projectRel string) *wrapperStats {
	stats := probe.stats
	if probe.rel != projectRel {
		stats = nil
	}
	probe.rel, probe.stats = "", nil
	return stats
}

// bazelLauncherMarkers are the names get_workspace_root in Bazel's packaged launcher,
// scripts/packages/bazel.sh at Bazel 9.3.3, tests with -e to find the directory whose
// .bazelversion it reads. It has no REPO.bazel, which ws.FindWorkspaceRoot has.
var bazelLauncherMarkers = []string{"WORKSPACE", "WORKSPACE.bazel", "MODULE.bazel"}

// absentBeneath reports whether rel, beneath home, is known to be absent. A symbolic link, which
// -e follows, and a name that cannot be opened are not known to be absent.
func absentBeneath(home, rel string) bool {
	file, err := fsscan.OpenBeneath(home, rel)
	if err != nil {
		return fsscan.IsNotDirectory(err) || fsscan.ClassifyError(err) == fsscan.ClassAbsent
	}
	_ = file.Close()
	return false
}

// statBeneath reports whether rel, beneath home, is something other than an absent name or a
// directory, whether it has an execute bit, and whether that is known: a symbolic link, which
// Bazelisk's os.Stat follows, and a name that cannot be opened or inspected are not known.
func statBeneath(home, rel string) (there, executable, known bool) {
	file, err := fsscan.OpenBeneath(home, rel)
	if err != nil {
		if fsscan.IsNotDirectory(err) || fsscan.ClassifyError(err) == fsscan.ClassAbsent {
			return false, false, true
		}
		return false, false, false
	}
	defer func() { _ = file.Close() }()
	info, err := file.Stat()
	if err != nil {
		return false, false, false
	}
	return !info.IsDir(), info.Mode().Perm()&0o111 != 0, true
}
