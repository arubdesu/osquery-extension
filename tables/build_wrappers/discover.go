package build_wrappers

import (
	"path/filepath"
	"runtime"

	"github.com/macadmins/osquery-extension/pkg/devclients"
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
// values, then one value for each of bazelStats.
var sourceFiles = []string{gradlePropertiesFile, gradleJarFile, mavenPropertiesFile, mavenJarFile,
	bazelVersionFile, bazelWrapperFile}

// The positions of the Bazelisk values Build receives.
const (
	bazelVersionIndex = 4
	bazelWrapperIndex = 5
	bazeliskrcIndex   = 6
	bazelStatsIndex   = 7
)

// bazelStats are the names at each project root that are only looked for: the workspace root
// markers, then the wrappers Bazelisk tries before tools/bazel on this operating system.
var bazelStats = append(append([]string(nil), bazelWorkspaceFiles...),
	bazelWrapperCandidates(runtime.GOOS)...)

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
// projects, and Build cannot read a file outside the project.
func newScanner(homes map[string]*bazelHome) projectscan.Scanner[wrapperEntry, struct{}, parsed] {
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
		Nearest:  &projectscan.Nearest{File: bazeliskrcFile},
		Stat:     bazelStats,
		Seams:    func() projectscan.Seams { return seams },
		Parse:    parseFile,
		Build:    buildRows,
		Noted:    func(value parsed) parsed { value.noted = true; return value },
		Publish:  measured,
		HomeRows: func(scope projectscan.HomeScope) []row { return scanHome(scope, homes) },
		// A distribution folder is listed by distributionRows alone, never as a project too.
		HomeFolders: []string{filepath.FromSlash(gradleDistsFolder), filepath.FromSlash(mavenDistsFolder)},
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
func buildRows(_ devclients.Project, values []parsed) []row {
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
		rows = append(rows, bazelRow(version, values[bazelWrapperIndex], values[bazeliskrcIndex],
			values[bazelStatsIndex:]))
	}
	return rows
}

// bazelRow is the Bazelisk project row of a project with .bazelversion, to be settled once
// ~/.bazeliskrc is known. Its wrapper is decided only when the project root is a workspace root,
// so that Bazelisk looks for it there, and no wrapper it tries first is there: then it is
// tools/bazel when that was read, and none when it is absent.
func bazelRow(version, wrapper, rc parsed, stats []parsed) row {
	project := &bazelProject{version: version.bazelVersion, readersDiffer: version.bazelReadersDiffer,
		nearest: rc.bazeliskrc, nearestUnread: rc.noted}
	root, earlier := false, false
	for index, stat := range stats {
		if index < len(bazelWorkspaceFiles) {
			root = root || stat.noted
		} else {
			earlier = earlier || stat.noted
		}
	}
	switch {
	case !root || earlier || wrapper.noted:
		project.wrapperUndecided = true
	case wrapper.present:
		project.wrapperSHA256 = wrapper.jarSHA256
	}
	entry := wrapperEntry{Tool: toolBazel, Source: sourceProject, SourceFile: bazelVersionFile,
		Bazel: project}
	return row{Entry: entry, SourceFile: bazelVersionFile}
}
