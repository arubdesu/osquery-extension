package build_wrappers

import "bytes"

// Java 21 parses the main section of a jar's manifest when it opens the jar for a class path,
// if the manifest has Multi-Release: true in ASCII in any case: URLClassPath.getLoader asks the
// jar for its Class-Path (JarLoader.getClassPath), which runs JarFile.checkForSpecialAttributes,
// and that reads the main attributes with Attributes.read and lets its IOException through, so
// getLoader leaves the jar off the class path (jdk-21-ga). Java 8 has no multi-release jars and
// reads such a manifest only for Class-Path (JarFile in jdk8u), so it keeps the jar.

// manifestLineBytes is the line buffer Attributes.read reads each manifest line into, its line
// break included (checkForSpecialAttributes at jdk-21-ga).
const manifestLineBytes = 512

// manifestMainRead reports whether Attributes.read at jdk-21-ga reads the main section of
// manifest, the lines before the first blank line, without throwing, in the narrow form this
// table reads: each line ends in CR, LF or CRLF within manifestLineBytes, its line break
// included, and is either a continuation, a space and any text after a header line, or a header
// line, a name of 1 to 70 ASCII letters, digits, hyphens and underscores (Attributes.Name), then
// ": " and its value. The section ends at a blank line or at the end of the manifest after a
// line break. Attributes.read throws on a line that fills the buffer with no line break, a
// continuation before any header line, a header line whose first : is not followed by a space,
// and a name outside that form. A last line with no line break, which FastInputStream.readLine
// drops when it is shorter than the buffer, and a CRLF whose LF is past the buffer, which ends
// the section there or not depending on where the 8192-byte read buffer ends, are outside the
// form, so their jar is read as one Java may leave off the class path.
func manifestMainRead(manifest []byte) bool {
	header := false
	for rest := manifest; len(rest) > 0; {
		end := bytes.IndexAny(rest, "\r\n")
		if end < 0 {
			return false
		}
		next := end + 1
		if rest[end] == '\r' && next < len(rest) && rest[next] == '\n' {
			next++
		}
		if next > manifestLineBytes {
			return false
		}
		line := rest[:end]
		rest = rest[next:]
		switch {
		case len(line) == 0:
			return true
		case line[0] == ' ':
			if !header {
				return false
			}
		default:
			// A name with a : in it is outside the form, so the first ": " ends a valid name
			// where the first : does.
			name, _, found := bytes.Cut(line, []byte(": "))
			if !found || !manifestNameValid(name) {
				return false
			}
			header = true
		}
	}
	return true
}

// manifestNameValid reports whether Attributes.Name accepts name at jdk-21-ga: 1 to 70 ASCII
// letters, digits, hyphens and underscores.
func manifestNameValid(name []byte) bool {
	if len(name) == 0 || len(name) > 70 {
		return false
	}
	for _, char := range name {
		if (char < 'a' || char > 'z') && (char < 'A' || char > 'Z') && (char < '0' || char > '9') &&
			char != '-' && char != '_' {
			return false
		}
	}
	return true
}
