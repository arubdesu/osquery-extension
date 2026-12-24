package build_wrappers

import (
	"path/filepath"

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

// sourceFiles are the files read in each project, in order.
var sourceFiles = []string{gradlePropertiesFile, gradleJarFile, mavenPropertiesFile, mavenJarFile}

// maxFileSize bounds the read of each file. A properties file is under 1 KiB and a wrapper jar
// under 100 KiB (gradle-wrapper.jar is about 45 KiB at Gradle 8 and 9, maven-wrapper.jar about
// 60 KiB at 3.3.4), so 1 MiB is ten times the largest and keeps a crafted file from costing more.
const maxFileSize = 1 << 20

// maxRows bounds the rows one query returns across every account. A project has at most two
// wrapper rows, and a home a few distribution rows per wrapper version it ran.
const maxRows = 50000

// maxOutputBytes bounds the bytes of rows one query returns across every account, as maxRows
// bounds their number. A row takes about 800 bytes with a project path, so this is above the
// output at the row cap.
const maxOutputBytes = 64 << 20

// seams are the storage checks the scan makes, a variable so tests can substitute them: a
// network mount and a cloud placeholder cannot be created in a test.
var seams = projectscan.DefaultSeams()

// row is one wrapper or distribution, or one diagnostic, before publish converts it.
type row = projectscan.Row[wrapperEntry, struct{}]

// scanner is the scan of the wrapper files in each recorded project and the distribution folders
// in each home.
var scanner = projectscan.Scanner[wrapperEntry, struct{}, parsed]{
	Files:          sourceFiles,
	MaxFileSize:    maxFileSize,
	MaxRows:        maxRows,
	MaxOutputBytes: maxOutputBytes,
	// A wrapper file refused as a symbolic link is reported even beside no readable one: a
	// project that keeps its wrapper behind a link would otherwise read as one with none.
	ReportRefusedLink: true,
	// Each row comes from one properties file, so its scan_complete describes that file, and
	// buildRows marks it incomplete when its jar was not read.
	CompletePerSource: true,
	Seams:             func() projectscan.Seams { return seams },
	Parse:             parseFile,
	Build:             buildRows,
	Noted:             func(value parsed) parsed { value.noted = true; return value },
	Publish:           publish,
	HomeRows:          distributionRows,
	// A distribution folder is listed by distributionRows alone, never as a project too.
	HomeFolders: []string{filepath.FromSlash(gradleDistsFolder), filepath.FromSlash(mavenDistsFolder)},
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
	return rows
}
