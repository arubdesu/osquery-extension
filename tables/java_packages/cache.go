package java_packages

import (
	"errors"
	"io"
	"io/fs"
	"path/filepath"
	"slices"
	"strings"
	"unicode/utf8"

	"github.com/macadmins/osquery-extension/pkg/fsscan"
	"github.com/macadmins/osquery-extension/pkg/projectscan"
)

// Gradle downloads every module file a build resolves from a remote repository, the plugins and
// build script classpath included, into one store in the Gradle user home, at
// caches/modules-2/files-2.1/<group>/<module>/<version>/<sha1>/<file> (v9.9.4):
//
//   - caches is DefaultCacheScopeMapping.GLOBAL_CACHE_DIR_NAME, and modules-2 the cross-version
//     cache DefaultArtifactCacheMetadata names with CacheLayout.MODULES.getKey(). files-2.1 is
//     CacheLayout.FILE_STORE, whose version is MODULES' with .1 appended.
//   - DefaultArtifactIdentifierFileStore groups a file by group, module and version, and names it
//     with the artifact's file name. GroupedAndNamedUniqueFileStore puts the folder named by the
//     file content's SHA-1 between them: HashCode.toString's lowercase hexadecimal, two digits
//     per byte, with the leading zeros removed.
//   - A plugin the plugins {} block requests resolves through a marker module whose group is the
//     plugin ID and whose module is the ID with ".gradle.plugin" appended
//     (ArtifactRepositoriesPluginResolver.PLUGIN_MARKER_SUFFIX), unless a resolution rule names
//     its implementation module with useModule, which resolves with no marker module
//     (getMarkerDependency).
//
// Gradle reads a repository in a local folder, such as mavenLocal(), where it is, with in-memory
// caches only (ExternalModuleComponentResolverFactory), so its files are not in the store.
//
// The Gradle user home is GradleUserHomeLookup's: the gradle.user.home system property, then
// GRADLE_USER_HOME, then ~/.gradle. The first two, and the read-only cache GRADLE_RO_DEP_CACHE
// names (ArtifactCachesProvider.READONLY_CACHE_ENV_VAR), exist only in the environment of the
// process that ran Gradle, so only ~/.gradle is read, as build_wrappers reads its distributions.
// The metadata-2.107 folder beside files-2.1 is Kryo-encoded and is not read, and no file is
// opened or hashed.
const cacheFolder = ".gradle/caches/modules-2/files-2.1"

// pluginMarkerSuffix ends the module of a plugin marker.
const pluginMarkerSuffix = ".gradle.plugin"

// inProgressSuffix ends the name of the marker Gradle writes beside a file while it stores the
// file, and removes after (DefaultPathKeyFileStore.IN_PROGRESS_MARKER_FILE_SUFFIX at v9.9.4).
// Gradle's search leaves out the marker and the file it names, and a lookup deletes both, as the
// file may be partly written.
const inProgressSuffix = ".fslck"

// markerName reports whether name ends in inProgressSuffix in any ASCII case. Gradle asks the
// volume whether a path with the file's name and the suffix exists
// (DefaultPathKeyFileStore.isInProgressFile at v9.9.4), and macOS and Windows volumes match names
// without regard to case. strings.EqualFold matches a 6-byte suffix only to ASCII, as a rune that
// folds to an ASCII letter is longer than one byte.
func markerName(name string) bool {
	return len(name) >= len(inProgressSuffix) &&
		strings.EqualFold(name[len(name)-len(inProgressSuffix):], inProgressSuffix)
}

// mayBeMarker reports whether an entry of a SHA-1 folder can be the marker of a file beside it: a
// name that markerName matches, or a name with a byte outside ASCII, which a volume's Unicode case
// folding or normalization can match to a marker's ASCII name, as APFS matches KELVIN SIGN
// (U+212A) to K.
func mayBeMarker(name string) bool {
	if markerName(name) {
		return true
	}
	for index := range len(name) {
		if name[index] >= utf8.RuneSelf {
			return true
		}
	}
	return false
}

// The caps on what one listing reads: groups in the store, modules in a group, versions in a
// module, SHA-1 folders in a version and files in a SHA-1 folder. Gradle stores one file per
// SHA-1 folder, and a version has one folder per artifact file and per content the file has had: a
// -SNAPSHOT version keeps its base version as the folder name (MavenUniqueSnapshotComponentIdentifier),
// Gradle looks for a changed one once a day by default (DefaultCachePolicy), and the folder of an
// older content stays until it was last used 30 days ago
// (CacheConfigurationsInternal.DEFAULT_MAX_AGE_IN_DAYS_FOR_DOWNLOADED_CACHE_ENTRIES), all at v9.9.4.
// A JAR, POM, module, sources and Javadoc file changed on each of 30 days make 150 folders, and a
// build that checks for changes more often makes more.
const (
	maxGroups   = 10000
	maxModules  = 1000
	maxVersions = 1000
	maxHashDirs = 1000
	maxFiles    = 64
)

// listSubdirNames and listFiles list a directory. Tests replace them to see when the scan lists
// one.
var (
	listSubdirNames = listDirectories
	listFiles       = listRegularFiles
)

// cacheScan is what reading one home's cache gathered: the rows, the findings, and whether the
// time budget or the row cap stopped it.
type cacheScan struct {
	scope projectscan.HomeScope
	path  string
	// groups and modules are the names a group_id or artifact_id constraint gives, as foldName
	// compares them, or nil.
	groups, modules map[string]struct{}
	rows            []row
	unreadable      map[fsscan.ErrClass]int
	truncated       map[int64]bool
	links, dropped  int
	inProgress      int
	stopped         bool
}

// cacheRows lists one row per file in the home's Gradle cache, with the files-2.1 folder as
// project_path and its path in the home as source_file. groups and modules, when set, are the
// names, as foldName compares them, of the only group and module folders read below the folder
// that lists them, and an empty one reads nothing. A folder this scan cannot list, a link in one, an entry
// outside the grammar and a listing past its cap are each a finding, and make the rows of the
// folders that contain it incomplete. The folder is probed as a project's directory is, and one
// stored elsewhere is one row and is not read. The budget is checked before the probe and each
// listing, and a stop leaves every row incomplete.
func cacheRows(scope projectscan.HomeScope, groups, modules []string) []row {
	path := filepath.Join(scope.Home, filepath.FromSlash(cacheFolder))
	// An empty list names no folder, so no row can match, and generate returns no diagnostic row.
	namesNone := (groups != nil && len(groups) == 0) || (modules != nil && len(modules) == 0)
	if namesNone || !scope.Wanted(path) || !scope.Continue() {
		return nil
	}
	rel := filepath.FromSlash(cacheFolder)
	note := func(warning projectscan.Warning) []row {
		return []row{{ProjectPath: path, SourceFile: cacheFolder, Warning: warning}}
	}
	cloud := seams.UnderCloudStorage(rel)
	var probe error
	if !cloud {
		probe = seams.ProbeProject(scope.Home, rel)
	}
	switch storage := fsscan.ClassifyError(probe); {
	case cloud, storage == fsscan.ClassCloudPlaceholder:
		return note(projectscan.Warning{Code: warnCacheElsewhere, Class: fsscan.ClassCloudPlaceholder})
	case storage == fsscan.ClassAbsent || fsscan.IsNotDirectory(probe):
		return nil
	case storage == fsscan.ClassRefusedPath:
		return note(projectscan.Warning{Code: warnCacheLinks, Count: 1})
	case storage == fsscan.ClassNone, storage == scope.Storage:
	case storage == fsscan.ClassNetworkFilesystem, storage == fsscan.ClassUserspaceFilesystem:
		return note(projectscan.Warning{Code: warnCacheElsewhere, Class: storage})
	default:
		return note(projectscan.Warning{Code: warnCacheUnreadable, Count: 1, Class: storage})
	}
	scan := &cacheScan{scope: scope, path: path, groups: namedSet(groups), modules: namedSet(modules),
		unreadable: map[fsscan.ErrClass]int{}, truncated: map[int64]bool{}}
	scan.readGroups(rel)
	return scan.result()
}

// level lists the directories in rel and reports whether the listing is short: refused, cut at
// its cap, or with a link left out, and whether it failed: refused or not read. A failed folder
// has no rows of its own, so the folder that contains it marks its rows incomplete. When a
// constraint names directories, only the listed ones whose names foldName makes a named one are
// kept, and each is read and reported by its own name. The folder is listed rather than each
// named directory opened, as macOS and Windows match names without regard to case, and opening
// org.Example through org.example would report a group that differs from the folder's name. A
// named directory that is absent lists nothing.
func (scan *cacheScan) level(rel string, named map[string]struct{}, limit int) (names []string, short,
	failed bool) {
	if scan.stopped = scan.stopped || !scan.scope.Continue(); scan.stopped {
		return nil, true, false
	}
	names, links, truncated, err := listSubdirNames(scan.scope.Home, rel, limit)
	short = scan.listed(err, links, truncated, limit)
	if named != nil {
		names = slices.DeleteFunc(names, func(name string) bool {
			_, wanted := named[foldName(name)]
			return !wanted
		})
	}
	return names, short, err != nil
}

// foldName returns the form in which a value a constraint names and a folder's name are matched:
// without trailing spaces and with ASCII letters lowercased. osquery-go gives the table only each
// constraint's operator and value (table.Constraint), not the collation SQLite compares with, and
// SQLite then keeps the rows that pass the query's collation. A folder BINARY, NOCASE or RTRIM
// (SQLite's built-in collations) would match is read, and SQLite drops the rows of one the
// query's collation does not match.
func foldName(name string) string {
	folded := []byte(strings.TrimRight(name, " "))
	for index, char := range folded {
		if 'A' <= char && char <= 'Z' {
			folded[index] = char + 'a' - 'A'
		}
	}
	return string(folded)
}

// namedSet returns the names as a set, or nil when the column is not constrained.
func namedSet(names []string) map[string]struct{} {
	if names == nil {
		return nil
	}
	return setOf(names...)
}

// listed notes what a listing left out and reports whether it is short. A folder the listing of
// its parent named, or the probe found, and that is gone or no longer a directory when it is
// opened, such as one Gradle's cache cleanup removed meanwhile, could not be listed, and is
// counted as absent.
func (scan *cacheScan) listed(err error, links int, truncated bool, limit int) bool {
	if err != nil {
		// listEntries reports a folder that is a file when it is opened as not regular.
		switch class := fsscan.ClassifyError(err); {
		case fsscan.IsNotDirectory(err), class == fsscan.ClassNotRegular:
			scan.unreadable[fsscan.ClassAbsent]++
		case class == fsscan.ClassRefusedPath:
			scan.links++
		default:
			scan.unreadable[class]++
		}
		return true
	}
	scan.links += links
	if truncated {
		scan.truncated[int64(limit)] = true
	}
	return links > 0 || truncated
}

// readGroups reads every group in the store, or the named ones.
func (scan *cacheScan) readGroups(rel string) {
	groups, short, _ := scan.level(rel, scan.groups, maxGroups)
	start := len(scan.rows)
	for _, group := range groups {
		if scan.stopped {
			break
		}
		if !validCoordinate(group) {
			scan.dropped++
			short = true
			continue
		}
		if scan.readModules(filepath.Join(rel, group), group) {
			short = true
		}
	}
	scan.finish(start, short)
}

// readModules reads the modules of one group and reports whether the group's folder could not be
// listed. A short listing marks only the rows below it incomplete, as each level's own does, and
// a module folder that could not be listed marks the group's rows.
func (scan *cacheScan) readModules(rel, group string) bool {
	modules, short, failed := scan.level(rel, scan.modules, maxModules)
	start := len(scan.rows)
	for _, module := range modules {
		if scan.stopped {
			break
		}
		if !validCoordinate(module) {
			scan.dropped++
			short = true
			continue
		}
		if scan.readVersions(filepath.Join(rel, module), group, module) {
			short = true
		}
	}
	scan.finish(start, short)
	return failed
}

// readVersions reads the versions of one module and reports whether the module's folder could
// not be listed.
func (scan *cacheScan) readVersions(rel, group, module string) bool {
	versions, short, failed := scan.level(rel, nil, maxVersions)
	start := len(scan.rows)
	for _, version := range versions {
		if scan.stopped {
			break
		}
		if !validVersion(version) {
			scan.dropped++
			short = true
			continue
		}
		if scan.readHashes(filepath.Join(rel, version), packageEntry{Group: group, Artifact: module,
			Version: version, Cache: true, SourceFile: cacheFolder}) {
			short = true
		}
	}
	scan.finish(start, short)
	return failed
}

// readHashes reads the SHA-1 folders of one version and the files in each, and reports whether
// the version's folder could not be listed.
func (scan *cacheScan) readHashes(rel string, base packageEntry) bool {
	hashes, short, failed := scan.level(rel, nil, maxHashDirs)
	start := len(scan.rows)
	for _, hash := range hashes {
		if scan.stopped = scan.stopped || !scan.scope.Continue(); scan.stopped {
			break
		}
		if !sha1DirRe.MatchString(hash) {
			scan.dropped++
			short = true
			continue
		}
		files, links, truncated, err := listFiles(scan.scope.Home, filepath.Join(rel, hash), maxFiles)
		if scan.listed(err, links, truncated, maxFiles) {
			short = true
		}
		// Gradle stores one file in a SHA-1 folder. A marker past the cap could name any file the
		// listing reached, so a folder past its cap lists none of its files.
		if truncated {
			continue
		}
		sha1 := strings.Repeat("0", 40-len(hash)) + hash
		// The volume decides which file a marker names, and Gradle stores one file in a SHA-1
		// folder, so a folder with an entry that may be a marker lists none of its files.
		withheld := slices.ContainsFunc(files, mayBeMarker)
		for _, name := range files {
			switch {
			case markerName(name):
				scan.inProgress++
				short = true
				continue
			case !validFileName(name):
				scan.dropped++
				short = true
				continue
			case withheld:
				short = true
				continue
			}
			entry := base
			entry.FileName, entry.SHA1 = name, sha1
			scan.rows = append(scan.rows, row{Entry: entry, ProjectPath: scan.path,
				SourceFile: cacheFolder, ScanComplete: true})
			// One row past the cap is enough for the scan to report it.
			if len(scan.rows) > maxRows {
				scan.stopped = true
				break
			}
		}
	}
	scan.finish(start, short)
	return failed
}

// finish marks the rows a short listing contains incomplete.
func (scan *cacheScan) finish(start int, short bool) {
	if !short {
		return
	}
	for index := start; index < len(scan.rows); index++ {
		scan.rows[index].ScanComplete = false
	}
}

// result returns the rows and one finding of each kind. A stop leaves every row incomplete.
func (scan *cacheScan) result() []row {
	if scan.stopped {
		scan.finish(0, true)
	}
	rows := scan.rows
	note := func(warning projectscan.Warning) {
		rows = append(rows, row{ProjectPath: scan.path, SourceFile: cacheFolder, Warning: warning})
	}
	if scan.links > 0 {
		note(projectscan.Warning{Code: warnCacheLinks, Count: scan.links})
	}
	classes := make([]fsscan.ErrClass, 0, len(scan.unreadable))
	for class := range scan.unreadable {
		classes = append(classes, class)
	}
	slices.Sort(classes)
	for _, class := range classes {
		note(projectscan.Warning{Code: warnCacheUnreadable, Count: scan.unreadable[class], Class: class})
	}
	limits := make([]int64, 0, len(scan.truncated))
	for limit := range scan.truncated {
		limits = append(limits, limit)
	}
	slices.Sort(limits)
	for _, limit := range limits {
		note(projectscan.Warning{Code: warnEntriesTruncated, Limit: limit})
	}
	if scan.dropped > 0 {
		note(projectscan.Warning{Code: warnEntriesDropped, Count: scan.dropped})
	}
	if scan.inProgress > 0 {
		note(projectscan.Warning{Code: warnCacheInProgress, Count: scan.inProgress})
	}
	return rows
}

// listDirectories lists the directories directly inside rel, which is relative to base, as
// listEntries does. A regular file is skipped, as Gradle stores none at the folder levels above a
// SHA-1 folder.
func listDirectories(base, rel string, readLimit int) ([]string, int, bool, error) {
	return listEntries(base, rel, readLimit, true)
}

// listRegularFiles lists the regular files directly inside rel, which is relative to base, and
// every entry that may be an in-progress marker whatever its type, as listEntries does. Any other
// directory is counted with the links, as Gradle stores files in a SHA-1 folder and the scan does
// not read below it.
func listRegularFiles(base, rel string, readLimit int) ([]string, int, bool, error) {
	return listEntries(base, rel, readLimit, false)
}

// isProviderFile is providerFile, which tests replace to stand for Windows.
var isProviderFile = providerFile

// entryType is the type the directory listing gives entry, except that a file a storage provider
// placed on Windows, a WOF-compressed or Cloud Files file, is a regular file: Go gives it
// os.ModeIrregular, as it gives a junction or a WSL symbolic link, and Gradle wrote it as a file.
func entryType(entry fs.DirEntry) fs.FileMode {
	kind := entry.Type()
	if kind == fs.ModeIrregular && isProviderFile(entry) {
		return 0
	}
	return kind
}

// maxListingReads bounds the reads one listing makes. A first read that returns every entry is
// followed by one that finds the end, so more than two are needed only when entries vanish.
const maxListingReads = 8

// entryReader is the part of *os.File readEntries reads a directory with.
type entryReader interface {
	ReadDir(count int) ([]fs.DirEntry, error)
}

// readEntries reads at most readLimit entries of dir, and reports whether it left any unread. It
// reads until the end of the directory or past the limit, as one ReadDir can return fewer entries
// than it was asked for with no error while more remain: on Linux it counts an entry against the
// number asked for before it looks up a type the filesystem left out, and skips the entry when it
// is gone (os/dir_unix.go at go1.27.3). Each read asks for one entry past the
// whole limit, so one that finds nothing is at the end, unless more entries than the limit vanished
// during it. A directory still short of its end after maxListingReads reads is reported as cut.
func readEntries(dir entryReader, readLimit int) (entries []fs.DirEntry, truncated bool, err error) {
	for range maxListingReads {
		read, err := dir.ReadDir(readLimit + 1)
		if err != nil && !errors.Is(err, io.EOF) {
			return nil, false, err
		}
		entries = append(entries, read...)
		if len(entries) > readLimit {
			return entries[:readLimit], true, nil
		}
		if err != nil {
			return entries, false, nil
		}
	}
	return entries, true, nil
}

// listEntries lists the directories, or the regular files and the entries that may be in-progress
// markers, directly inside rel, which is relative to base, sorted. An entry mayBeMarker matches is
// listed whatever its type, as Gradle asks only whether a path with the marker's name exists
// (DefaultPathKeyFileStore.isInProgressFile at v9.9.4). At most readLimit entries are read, and
// truncated reports that the directory held more. Each entry's type is the one the directory
// listing gives, without a stat of the entry, so an entry the scan cannot stat is still counted.
// links counts the symbolic links and the entries that are neither a file nor a directory, such as
// a Windows junction, a WSL symbolic link, a FIFO or a socket, and the directories when it lists
// files, which the caller reports. pkg/fsscan's ListSubdirNames skips an entry it cannot stat and
// counts only links, so it is not used. Every directory listed was found by the probe or named
// by its parent's listing, so an absent directory, one with a regular file partway down its path,
// and a refusal, such as a link on the path, are each an error.
func listEntries(base, rel string, readLimit int, dirs bool) (names []string, links int,
	truncated bool, err error) {
	dir, err := fsscan.OpenBeneath(base, rel)
	if err != nil {
		return nil, 0, false, err
	}
	defer func() { _ = dir.Close() }()
	info, err := dir.Stat()
	if err != nil {
		return nil, 0, false, err
	}
	if !info.IsDir() {
		return nil, 0, false, fsscan.ErrNotRegular
	}
	entries, truncated, err := readEntries(dir, readLimit)
	if err != nil {
		return nil, 0, false, err
	}
	for _, entry := range entries {
		if !dirs && mayBeMarker(entry.Name()) {
			names = append(names, entry.Name())
			continue
		}
		switch kind := entryType(entry); {
		case kind == fs.ModeDir && dirs, kind.IsRegular() && !dirs:
			names = append(names, entry.Name())
		case kind.IsRegular():
		default:
			links++
		}
	}
	slices.Sort(names)
	return names, links, truncated, nil
}
