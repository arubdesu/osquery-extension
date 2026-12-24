package java_packages

import (
	"bytes"
	"regexp"
	"slices"
	"unicode/utf8"

	"github.com/macadmins/osquery-extension/pkg/redact"
)

// Gradle writes one lock file per project for each kind of classpath it locks
// (LockFileReaderWriter at v9.9.4): gradle.lockfile for the project's own configurations, and the
// same name with the prefix DefaultDependencyLockingProvider is created with for a detached
// classpath. ProjectScopeServices passes "buildscript-" for the build script's classpath, and
// DefaultScriptHandlerFactory passes "settings-" for the settings script's, which SettingsFactory
// creates it for. Both classpaths are code Gradle loads into the build.
const (
	projectLockfile     = "gradle.lockfile"
	buildscriptLockfile = "buildscript-gradle.lockfile"
	settingsLockfile    = "settings-gradle.lockfile"
)

// The caps on one lock file. A Gradle lock file of a large project has a few hundred entries.
const (
	maxEntriesPerFile = 20000
	maxLockIDs        = 256
	maxCoordinateLen  = 256
	maxLockIDLen      = 128
	maxFileNameLen    = 255
)

// The grammars of the values reported. Gradle restricts almost nothing in a group, module or
// version, so these are narrower than what it accepts, and a value outside one is dropped and
// counted.
var (
	// A group or module: ASCII letters, digits, `.`, `_` and `-`, as Maven Central's coordinates
	// use. Neither is `.` or `..`, which as a directory name is no module's.
	coordinateRe = regexp.MustCompile(`^[A-Za-z0-9._-]+$`)
	// A version or file name: printable ASCII without a space, `/`, `\` or `:`.
	versionRe = regexp.MustCompile(`^[!-.0-9;-\[\]-~]+$`)
	// A lock ID, which is a configuration's name, such as compileClasspath: printable ASCII without
	// a space, without the characters Gradle refuses in a name, / \ : < > " ? * and |
	// (NameValidator.FORBIDDEN_CHARACTERS at v9.9.4), and without the , and = the lock file splits
	// on. Plugins use more than letters and digits: Dokka's dokkaHtmlGeneratorRuntimeResolver~internal
	// (INTERNAL_CONF_NAME_TAG at v2.3.1) and Asciidoctor's __$$asciidoctorj$$___r
	// (AsciidoctorJExtension at release_5_2_0).
	lockIDRe = regexp.MustCompile(`^[!#-)+.0-9;@-\[\]-{}~-]+$`)
	// The SHA-1 a cache row reports, with its leading zeros restored.
	sha1Re = regexp.MustCompile(`^[0-9a-f]{40}$`)
	// The name of a SHA-1 folder in the cache: the digest's lowercase hexadecimal digits with the
	// leading zeros removed (GroupedAndNamedUniqueFileStore.stripLeadingZeros and
	// HashCode.toString at v9.9.4).
	sha1DirRe = regexp.MustCompile(`^[1-9a-f][0-9a-f]{0,39}$`)
)

// validCoordinate, validVersion, validLockID and validFileName report whether a value can be
// reported. The length check runs first.
func validCoordinate(value string) bool {
	return len(value) <= maxCoordinateLen && value != "." && value != ".." &&
		coordinateRe.MatchString(value) && !redact.ContainsDistinctiveToken(value)
}

// foldableCoordinate reports whether a name that differs from value only in ASCII case can pass
// validCoordinate: value passes its length, character and dot checks, which do not depend on
// case. The credential check does: AKIA followed by 16 uppercase letters or digits is an access
// key ID format, and the same name in lowercase is not.
func foldableCoordinate(value string) bool {
	return len(value) <= maxCoordinateLen && value != "." && value != ".." && coordinateRe.MatchString(value)
}

func validVersion(value string) bool {
	return len(value) <= maxCoordinateLen && versionRe.MatchString(value) &&
		!redact.ContainsDistinctiveToken(value)
}

// checkLockID is validLockID, which tests replace to count the checks a parse makes.
var checkLockID = validLockID

func validLockID(value string) bool {
	return len(value) <= maxLockIDLen && lockIDRe.MatchString(value) &&
		!redact.ContainsDistinctiveToken(value)
}

func validFileName(value string) bool {
	return len(value) <= maxFileNameLen && value != "." && value != ".." &&
		versionRe.MatchString(value) && !redact.ContainsDistinctiveToken(value)
}

// packageEntry is one listed row's package: a lock file entry or a file in the cache. The zero
// value is the entry of a diagnostic row.
type packageEntry struct {
	Group, Artifact, Version string
	// Configurations are a lock file entry's lock IDs, sorted, when ConfigurationsKnown.
	Configurations      []string
	ConfigurationsKnown bool
	// Cache is set on a row from the Gradle cache, with the file's name and its SHA-1 as the
	// folder above it states it, leading zeros restored.
	Cache          bool
	FileName, SHA1 string
	SourceFile     string
}

// Listed reports whether the entry describes a package.
func (entry packageEntry) Listed() bool { return entry.Group != "" }

// lockResult is what a lock file parse kept, and the reasons its listing is short.
type lockResult struct {
	Entries   []packageEntry
	Malformed bool
	ErrorLine int
	Truncated bool
	// Dropped counts entries outside the grammar, and DroppedValues entries listed without
	// their lock IDs.
	Dropped, DroppedValues int
}

// parseLockfile reads a lock file as LockFileReaderWriter.readUniqueLockFile and
// DependencyLockingNotationConverter read it at v9.9.4. Files.lines decodes UTF-8 and refuses a
// malformed byte, and splits lines at \n, \r and \r\n. A line that is empty or starts with # is
// skipped, with no trimming, and so is one that starts with `empty=`, which lists lock IDs with
// no entries. Every other line is split on = with String.split, which drops trailing empty
// parts, and Gradle refuses the file unless that gives two parts. The second part's lock IDs are
// split on , the same way, and each is mapped to the first part, the module notation. When Gradle
// resolves a configuration it splits each notation its lock ID maps to on : and refuses one that
// does not give three parts, group, module and version, after it has read every line, so a line
// that does not split on = is refused first wherever it is. A notation no lock ID maps to, such as
// one whose lock IDs are all empty, is never split, so it is neither checked nor listed. The same
// notation on several lines, or notations that split to the same parts, are one entry with every
// lock ID.
func parseLockfile(data []byte) lockResult {
	var result lockResult
	if !utf8.Valid(data) {
		result.Malformed = true
		result.ErrorLine = invalidLine(data)
		return result
	}
	index := map[string]int{}
	// lineIDs is a set reused for each line, so a lock ID is looked up once rather than compared
	// with every ID kept before it.
	lineIDs := map[string]struct{}{}
	// lockIDs are each entry's lock IDs, which can repeat between compactions.
	var lockIDs [][]string
	var unclean []bool
	// notationLine is the first line whose notation does not split into three parts. Gradle reads
	// every line before it converts a notation (readUniqueLockFile, then loadLockState), so a later
	// line that does not split on = is the one it refuses, and the rest of the file is checked for
	// one.
	line, notationLine := 0, 0
	for rest := data; len(rest) > 0; {
		end := bytes.IndexAny(rest, "\r\n")
		text := rest
		if end < 0 {
			rest = nil
		} else {
			text = rest[:end]
			next := end + 1
			if rest[end] == '\r' && next < len(rest) && rest[next] == '\n' {
				next++
			}
			rest = rest[next:]
		}
		line++
		if len(text) == 0 || text[0] == '#' || bytes.HasPrefix(text, []byte("empty=")) {
			continue
		}
		notation, ids, ok := splitTwo(text, '=')
		if !ok {
			return lockResult{Malformed: true, ErrorLine: line}
		}
		if notationLine > 0 {
			continue
		}
		kept, valid, nonEmpty := readLockIDs(ids, lineIDs)
		if !nonEmpty {
			continue
		}
		group, module, version, ok := splitThree(notation, ':')
		if !ok {
			notationLine = line
			continue
		}
		// Gradle converts each notation to a module identifier and collects them in a set
		// (DefaultDependencyLockingProvider.loadLockState), so notations that split to the same
		// three parts, such as g:m:1 and g:m:1:, are one entry.
		key := string(bytes.TrimRight(notation, ":"))
		position, seen := index[key]
		if !seen {
			if len(result.Entries) >= maxEntriesPerFile {
				result.Truncated = true
				continue
			}
			position = len(result.Entries)
			index[key] = position
			result.Entries = append(result.Entries, packageEntry{Group: string(group),
				Artifact: string(module), Version: string(version)})
			lockIDs = append(lockIDs, nil)
			unclean = append(unclean, false)
		}
		unclean[position] = unclean[position] || !valid
		if !unclean[position] {
			// The line's IDs are appended, and the list is sorted with its repeats removed only
			// when it is past twice the cap. A compaction follows at least the cap's worth of
			// appended IDs, so the work is linear in the file's size, and not one pass over the
			// entry's IDs for each of its lines.
			lockIDs[position] = append(lockIDs[position], kept...)
			if len(lockIDs[position]) > 2*maxLockIDs {
				lockIDs[position] = compactIDs(lockIDs[position])
				unclean[position] = len(lockIDs[position]) > maxLockIDs
			}
		}
		if unclean[position] {
			lockIDs[position] = nil
		}
	}
	if notationLine > 0 {
		return lockResult{Malformed: true, ErrorLine: notationLine}
	}
	listed := result.Entries[:0]
	for position, entry := range result.Entries {
		if !validCoordinate(entry.Group) || !validCoordinate(entry.Artifact) ||
			!validVersion(entry.Version) {
			result.Dropped++
			continue
		}
		ids := compactIDs(lockIDs[position])
		if unclean[position] || len(ids) > maxLockIDs {
			result.DroppedValues++
		} else {
			entry.Configurations = ids
			entry.ConfigurationsKnown = true
		}
		listed = append(listed, entry)
	}
	result.Entries = listed
	return result
}

// compactIDs sorts ids and removes the repeats.
func compactIDs(ids []string) []string {
	slices.Sort(ids)
	return slices.Compact(ids)
}

// invalidLine returns the number of the line, counted as Gradle counts lines, that has the
// first byte that is not UTF-8.
func invalidLine(data []byte) int {
	line := 1
	for offset := 0; offset < len(data); {
		char, size := utf8.DecodeRune(data[offset:])
		if char == utf8.RuneError && size <= 1 {
			return line
		}
		switch {
		case char == '\n':
			line++
		case char == '\r' && (offset+1 >= len(data) || data[offset+1] != '\n'):
			line++
		}
		offset += size
	}
	return line
}

// splitTwo splits text on sep as Java's String.split does when it gives two parts, and reports
// whether it does. split drops trailing empty parts, so it is a split of text without its
// trailing separators, except that text of separators alone gives none.
func splitTwo(text []byte, sep byte) (first, second []byte, ok bool) {
	trimmed := bytes.TrimRight(text, string(sep))
	if len(trimmed) == 0 || bytes.Count(trimmed, []byte{sep}) != 1 {
		return nil, nil, false
	}
	at := bytes.IndexByte(trimmed, sep)
	return trimmed[:at], trimmed[at+1:], true
}

// splitThree splits text on sep as Java's String.split does when it gives three parts, and
// reports whether it does. An empty text gives one part, which is not three.
func splitThree(text []byte, sep byte) (first, second, third []byte, ok bool) {
	trimmed := bytes.TrimRight(text, string(sep))
	if len(trimmed) == 0 || bytes.Count(trimmed, []byte{sep}) != 2 {
		return nil, nil, nil, false
	}
	first, rest, _ := bytes.Cut(trimmed, []byte{sep})
	second, third, _ = bytes.Cut(rest, []byte{sep})
	return first, second, third, true
}

// readLockIDs splits a line's lock IDs on , as String.split does, without building a list of
// every part: a line can have millions. It returns the distinct IDs that pass the grammar, up to
// the cap, whether every ID does, with no distinct ID past the cap, and whether any is not empty.
// A repeat of a kept ID is not a new one, so it does not count against the cap and is not checked
// again. An empty ID maps the notation to a lock ID no configuration has, so it is skipped. seen
// is a set the caller reuses, emptied here. The first ID that fails ends the reading, as the
// caller then uses none of the line's IDs.
func readLockIDs(ids []byte, seen map[string]struct{}) (kept []string, valid, nonEmpty bool) {
	clear(seen)
	rest := bytes.TrimRight(ids, ",")
	for {
		part, after, found := bytes.Cut(rest, []byte{','})
		if len(part) > 0 {
			nonEmpty = true
			if _, repeat := seen[string(part)]; !repeat {
				if len(kept) >= maxLockIDs || !checkLockID(string(part)) {
					return nil, false, true
				}
				id := string(part)
				seen[id] = struct{}{}
				kept = append(kept, id)
			}
		}
		if !found {
			return kept, true, nonEmpty
		}
		rest = after
	}
}
