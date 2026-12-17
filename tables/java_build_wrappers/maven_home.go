package java_build_wrappers

import (
	"path/filepath"
	"slices"
	"strings"
)

// Three Maven wrappers at maven-wrapper-3.3.4 can run against a URL directory under
// ~/.m2/wrapper/dists, and each decides on its own whether to reuse it:
//
//   - only-mvnw.cmd names the directory with the SHA-256 of the URL, 64 hex digits, and reuses
//     it whenever it is a directory (Test-Path -PathType Container), whatever it holds.
//   - The only-script mvnw names it with a 32-bit hash of the URL, at most 8 hex digits
//     (hash_string), and reuses it whenever it exists ([ -d "$MAVEN_HOME" ]), whatever it
//     holds. It moves the distribution's root, bin and lib among its directories, into place
//     with mv, which across filesystems copies entries one at a time, so an interrupted move
//     leaves any part of a root, an empty directory included, which it then reuses.
//   - The wrapper jar, which the jar-based mvnw and mvnw.cmd run, names it with
//     Integer.toHexString(URI.hashCode()), also at most 8 hex digits (PathAssembler). It keeps
//     the archive, named by the URL's file name, in zipStorePath, this directory by default,
//     downloads to that name and .part, unpacks into this directory, and runs its one
//     directory. It downloads again when the archive does not exist (Files.notExists), unpacks
//     again when there is no directory, and fails when there is more than one
//     (Installer.createDist).
//
// A directory with 64 lowercase hex digits (ToString("x2")) is only-mvnw.cmd's. For one of at
// most 8, a bin directory beside another directory is a distribution's root, which the jar
// never unpacks to, so the jar does not run against it. A file the jar writes, the archive or its
// download, includes the jar, and rules out only-mvnw only beside exactly one directory, as an
// interrupted move can leave a root's file of that name beside any other set of directories,
// where only-mvnw reuses what is there. A bin directory that is the
// only directory observed can be the jar's one directory, unpacked from an archive whose top
// directory is bin, so it excludes neither, even when a symbolic link this scan refuses is beside
// it. With neither, or both, either can run. A name no wrapper writes is not known to be any
// wrapper's, so its installed is NULL. Another URL that hashes to the
// same name is not modeled. installed is 1 or 0 only when every wrapper that can run reuses the
// directory, or none does, and otherwise NULL.

// mavenReading is what one Maven wrapper does with a URL directory on its next run.
type mavenReading int

const (
	// readingUnknown is a decision this scan cannot establish.
	readingUnknown mavenReading = iota
	// readingDownloads is a download, an unpack or a failure: installed 0.
	readingDownloads
	// readingReuses runs the directory as it is: installed 1.
	readingReuses
)

// mavenWhoRuns reports whether the jar and a script can run against a Maven URL directory:
// windows when its name is 64 hex digits, bin when a directory named bin is beside another
// directory, jarFiles when a file the jar writes is in it, jarLayout when that is an archive
// beside exactly one directory in a listing that is complete, and unsure when the files in it
// are not all known. A file named as the jar writes it can also be part of a distribution's root
// that only-mvnw moved, so it rules out only-mvnw only in the jar's own layout, where only-mvnw
// would reuse the directory too and installed is the same either way.
func mavenWhoRuns(windows, bin, jarFiles, jarLayout, unsure bool) (jar, script bool) {
	if windows {
		return false, true
	}
	return !bin || jarFiles || unsure, bin || !jarLayout
}

// mavenInstalled is the reading every wrapper that can run shares, or readingUnknown.
func mavenInstalled(readings []mavenReading) mavenReading {
	shared := readingUnknown
	for index, reading := range readings {
		if reading == readingUnknown || index > 0 && reading != shared {
			return readingUnknown
		}
		shared = reading
	}
	return shared
}

// jarReading is what the jar does with a URL directory that was listed in full when listed is
// set, with dirs directories, given the archives and downloads in it, the paths of the files the
// jar writes, unsure when those are not all known, and tempAmbiguous when the one archive can be
// the download of an extensionless URL.
func jarReading(listed bool, dirs int, unsure bool, archives, temps []string, tempAmbiguous bool) mavenReading {
	switch {
	case !listed:
		return readingUnknown
	case dirs != 1:
		// No directory is unpacked again, and more than one fails, with or without the archive.
		return readingDownloads
	case unsure:
		return readingUnknown
	case len(archives)+len(temps) == 0:
		// The archive can be in another zipStorePath, where the jar finds it and reuses the
		// directory.
		return readingUnknown
	case len(archives) == 0:
		// A download names the archive, which is gone.
		return readingDownloads
	case len(archives) > 1:
		// Only one of them is the URL's.
		return readingUnknown
	}
	for _, temp := range temps {
		if temp != archives[0]+".part" {
			return readingUnknown
		}
	}
	if tempAmbiguous {
		return readingUnknown
	}
	return readingReuses
}

// mavenLayout decides which wrappers can run against a Maven URL directory, sets installed, and
// reads the version its files state: the directory's own when only a script can run, and its
// one directory's otherwise. It returns whether installed is undecided, and jarNamed when only
// the jar can run against a directory whose name a wrapper writes, so the directory's name comes
// from the URL's path.
func (scan *folderScan) mavenLayout(name, hash, hashRel string, dirs []string, listed bool,
	entry *wrapperEntry) (undecided bool, content distributionContent, jarNamed bool) {
	windows := lowerSHA256Re.MatchString(hash)
	// A bin directory alone can be the jar's one directory, so only one beside another directory
	// the listing observed is a distribution's root. A symbolic link the listing refused, or an
	// entry past its cap, is not an observed directory, so with only bin observed the jar can
	// still run, and its reading of a listing that is not complete is unknown.
	bin := slices.ContainsFunc(dirs, func(dir string) bool { return strings.EqualFold(dir, "bin") }) &&
		len(dirs) > 1
	var archives, temps []string
	filesUnsure := false
	if !windows {
		archives, temps, filesUnsure = scan.mavenFiles(hashRel, name)
		if scan.stopped {
			return false, content, false
		}
	}
	jarLayout := listed && !filesUnsure && len(dirs) == 1 && len(archives) > 0
	jarRuns, scriptRuns := mavenWhoRuns(windows, bin, len(archives)+len(temps) > 0, jarLayout, filesUnsure)
	var readings []mavenReading
	if scriptRuns {
		readings = append(readings, readingReuses)
	}
	if jarRuns {
		// For a name with no dot after its first character, <name>.part is the archive of a URL
		// ending in .part or the download of the extensionless URL <name>, which the jar names
		// with .part in that case.
		tempAmbiguous := false
		if len(archives) == 1 && strings.LastIndex(name, ".") <= 0 &&
			strings.EqualFold(archives[0][len(name):], ".part") {
			mode, found, unsure := scan.probeEntry(filepath.Join(hashRel, name+".part"))
			if scan.stopped {
				return false, content, false
			}
			tempAmbiguous = unsure || found && !mode.IsDir()
		}
		readings = append(readings, jarReading(listed, len(dirs), filesUnsure, archives, temps, tempAmbiguous))
	}
	validHash := mavenHashRe.MatchString(hash)
	if !validHash {
		readings = append(readings, readingUnknown)
	}
	installed := mavenInstalled(readings)
	entry.Installed = installedBit(installed == readingReuses)
	// An mvnd distribution embeds a Maven whose version is not the distribution's, so its files
	// are not read for one.
	switch {
	case entry.Tool == toolMvnd:
	case !jarRuns:
		content = scan.mavenContent(hashRel, "")
	case listed && len(dirs) == 1:
		content = scan.mavenContent(filepath.Join(hashRel, dirs[0]), dirs[0])
	}
	// A name no wrapper writes is not known to be the jar's, so the URL directory's name is not
	// taken from the URL's path either.
	return installed == readingUnknown, content, listed && jarRuns && !scriptRuns && validHash
}

// mavenFiles lists a Maven URL directory and returns the files the jar writes for a directory
// named name that are in it, as anything but a directory, as Files.notExists counts any type:
// archives, named <name> and an extension, or <name> alone when it has no dot after its first
// character, and downloads, an archive's name and .part. Each is opened by the path the jar
// opens, so the filesystem decides whether a name in another case is it. unsure is set when the
// listing fails or is cut short, or a candidate is a symbolic link, which the jar follows and
// this scan does not, or cannot be inspected.
func (scan *folderScan) mavenFiles(hashRel, name string) (archives, temps []string, unsure bool) {
	if scan.stopped = !scan.scope.Continue(); scan.stopped {
		return nil, nil, false
	}
	entries, truncated, err := listDirNames(scan.scope.Home, hashRel, maxHashEntries)
	if err != nil || truncated {
		return nil, nil, true
	}
	seen := map[string]bool{}
	for _, entry := range entries {
		path, matched := mavenFileName(entry, name)
		temp := false
		if !matched {
			if base, found := cutSuffixFold(entry, ".part"); found {
				if path, matched = mavenFileName(base, name); matched {
					path, temp = path+".part", true
				}
			}
		}
		if !matched || seen[path] {
			continue
		}
		seen[path] = true
		mode, found, inspectUnsure := scan.probeEntry(filepath.Join(hashRel, path))
		if scan.stopped {
			return nil, nil, false
		}
		unsure = unsure || inspectUnsure
		switch {
		case !found || mode.IsDir():
		case temp:
			temps = append(temps, path)
		default:
			archives = append(archives, path)
		}
	}
	return archives, temps, unsure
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
