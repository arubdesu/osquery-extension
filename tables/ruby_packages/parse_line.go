package ruby_packages

import "strings"

// This file reads a line with the patterns Bundler::LockfileParser matches lines with at v4.1.2:
// NAME_VERSION, NAME_VERSION_CONTENT_ADDRESS and Override's LOCK_LINE. Each is matched by hand,
// with the result Ruby's backtracking matcher gives, so the read takes time linear in the line and
// allocates nothing.

// nameVersion is what NAME_VERSION captures from a line: the name, and the version, platform,
// pinned marker and checksum when present.
type nameVersion struct {
	name, version, platform, checksum    string
	hasVersion, hasPlatform, hasChecksum bool
	pinned                               bool
}

// leadingSpaces counts the spaces a line starts with.
func leadingSpaces(line string) int {
	count := 0
	for count < len(line) && line[count] == ' ' {
		count++
	}
	return count
}

// matchNameVersion matches NAME_VERSION:
//
//	^( {2}| {4}| {6})(?! )(.*?)(?: \(([^-]*)(?:-(.*))?\))?(!)?(?: ([^ ]+))?$
//
// spaces is 2, 4 or 6, the indentation, or 0 when the line does not match. The `(?! )` makes the
// indentation exactly the line's leading spaces.
func matchNameVersion(line string) (int, nameVersion) {
	spaces := leadingSpaces(line)
	if spaces != 2 && spaces != 4 && spaces != 6 {
		return 0, nameVersion{}
	}
	return spaces, splitNameVersion(line[spaces:])
}

// tailEnds lists the offsets k of rest at which `(!)?(?: ([^ ]+))?$` matches rest[k:]: the end,
// a final `!`, the last space when a nonempty run without spaces follows it, and a `!` before
// that space. There are at most four.
func tailEnds(rest string) (ends [4]int, count int) {
	length := len(rest)
	ends[count], count = length, count+1
	if length > 0 && rest[length-1] == '!' {
		ends[count], count = length-1, count+1
	}
	if space := strings.LastIndexByte(rest, ' '); space >= 0 && space < length-1 {
		ends[count], count = space, count+1
		if space > 0 && rest[space-1] == '!' {
			ends[count], count = space-1, count+1
		}
	}
	return ends, count
}

// readTail reads `(!)?(?: ([^ ]+))?$` at an offset tailEnds returned, trying the `!` first.
func readTail(tail string, read *nameVersion) {
	if strings.HasPrefix(tail, "!") && (len(tail) == 1 || tail[1] == ' ') {
		read.pinned, tail = true, tail[1:]
	}
	if tail != "" {
		read.checksum, read.hasChecksum = tail[1:], true
	}
}

// splitNameVersion matches the part of NAME_VERSION after the indentation. The lazy name takes
// the shortest prefix after which the rest matches. At one length the version group is tried
// before it is skipped, and within it the platform group, whose greedy `(.*)` ends at the last `)`
// the tail can follow, before a version that ends at a `)` before the first `-`.
func splitNameVersion(rest string) nameVersion {
	ends, count := tailEnds(rest)
	tailAt := func(offset int) bool {
		for index := range count {
			if ends[index] == offset {
				return true
			}
		}
		return false
	}
	shortest := len(rest)
	for index := range count {
		shortest = min(shortest, ends[index])
	}
	dash := -1
	for from := 0; ; {
		found := strings.Index(rest[from:], " (")
		if found < 0 || from+found > shortest {
			break
		}
		start := from + found
		from = start + 1
		versionStart := start + 2
		if dash < versionStart {
			dash = len(rest)
			if next := strings.IndexByte(rest[versionStart:], '-'); next >= 0 {
				dash = versionStart + next
			}
		}
		// The platform group: the largest `)` after the dash that a tail end follows.
		closing := -1
		if dash < len(rest) {
			for index := range count {
				candidate := ends[index] - 1
				if candidate > dash && rest[candidate] == ')' && candidate > closing {
					closing = candidate
				}
			}
		}
		if closing >= 0 {
			read := nameVersion{name: rest[:start], version: rest[versionStart:dash],
				hasVersion: true, platform: rest[dash+1 : closing], hasPlatform: true}
			readTail(rest[closing+1:], &read)
			return read
		}
		// No platform: the largest `)` before the dash that a tail end follows.
		for index := range count {
			candidate := ends[index] - 1
			if candidate >= versionStart && candidate < dash && rest[candidate] == ')' &&
				candidate > closing && tailAt(candidate+1) {
				closing = candidate
			}
		}
		if closing >= 0 {
			read := nameVersion{name: rest[:start], version: rest[versionStart:closing],
				hasVersion: true}
			readTail(rest[closing+1:], &read)
			return read
		}
	}
	read := nameVersion{name: rest[:shortest]}
	readTail(rest[shortest:], &read)
	return read
}

// contentAddress is what NAME_VERSION_CONTENT_ADDRESS captures.
type contentAddress struct {
	name, version, platform, address, checksums string
	hasChecksums                                bool
}

// matchContentAddress matches NAME_VERSION_CONTENT_ADDRESS:
//
//	^ {2}(?! )(.*?) \(([^-]*)-(.*)\) ([0-9a-f]{8,64})(?: abi=(\d+\.\d+))?(?: ([^ ]+))?$
//
// The tail after the `)` starts with a space and has at most two more, so it starts at one of the
// last three spaces, and the lazy name takes the first ` (` at which a `-` and such a `)` follow.
func matchContentAddress(line string) (contentAddress, bool) {
	if leadingSpaces(line) != 2 {
		return contentAddress{}, false
	}
	rest := line[2:]
	var spaces [3]int
	count := 0
	for index := len(rest) - 1; index >= 0 && count < 3; index-- {
		if rest[index] == ' ' {
			spaces[count], count = index, count+1
		}
	}
	type tail struct {
		ok                 bool
		address, checksums string
		hasChecksums       bool
	}
	var tails [3]tail
	for index := range count {
		tails[index].ok, tails[index].address, tails[index].checksums, tails[index].hasChecksums =
			contentAddressTail(rest[spaces[index]:])
	}
	dash := -1
	for from := 0; ; {
		found := strings.Index(rest[from:], " (")
		if found < 0 {
			return contentAddress{}, false
		}
		start := from + found
		from = start + 1
		versionStart := start + 2
		if dash < versionStart {
			next := strings.IndexByte(rest[versionStart:], '-')
			if next < 0 {
				return contentAddress{}, false
			}
			dash = versionStart + next
		}
		// spaces runs from the last space back, so the first that fits ends the greedy `(.*)`
		// latest.
		for index := range count {
			closing := spaces[index] - 1
			if closing > dash && rest[closing] == ')' && tails[index].ok {
				return contentAddress{name: rest[:start], version: rest[versionStart:dash],
					platform: rest[dash+1 : closing], address: tails[index].address,
					checksums: tails[index].checksums, hasChecksums: tails[index].hasChecksums}, true
			}
		}
	}
}

// contentAddressTail matches ` ([0-9a-f]{8,64})(?: abi=(\d+\.\d+))?(?: ([^ ]+))?$`. The address
// must be the whole run of hexadecimal digits, as anything after it starts with a space.
func contentAddressTail(tail string) (ok bool, address, checksums string, hasChecksums bool) {
	if tail == "" || tail[0] != ' ' {
		return false, "", "", false
	}
	end := runEnd(tail, 1, func(char byte) bool {
		return isDigit(char) || (char >= 'a' && char <= 'f')
	})
	if end-1 < 8 || end-1 > 64 {
		return false, "", "", false
	}
	address, after := tail[1:end], tail[end:]
	lastPart := func(part string) (bool, string, bool) {
		if part == "" {
			return true, "", false
		}
		if part[0] == ' ' && len(part) > 1 && strings.IndexByte(part[1:], ' ') < 0 {
			return true, part[1:], true
		}
		return false, "", false
	}
	if abi, found := strings.CutPrefix(after, " abi="); found {
		major := runEnd(abi, 0, isDigit)
		if major > 0 && major+1 < len(abi) && abi[major] == '.' && isDigit(abi[major+1]) {
			minor := runEnd(abi, major+1, isDigit)
			if matched, part, has := lastPart(abi[minor:]); matched {
				return true, address, part, has
			}
		}
	}
	matched, part, has := lastPart(after)
	return matched, address, part, has
}

// supportedOverrideFields are Bundler::Dsl::SUPPORTED_OVERRIDE_FIELDS.
var supportedOverrideFields = map[string]bool{"version": true, "required_ruby_version": true,
	"required_rubygems_version": true}

// overrideValid reports whether Bundler reads an OVERRIDES line without raising: parse_override
// requires two spaces and no third, and Override.from_lock matches LOCK_LINE,
//
//	\A(:all|"[a-zA-Z0-9._-]+")((?:, ([a-z_]+): ("[^"\\]*"|:[a-z_]+|nil))+)\z
//
// refuses a repeated key, requires `with:` and a string `in:` and nothing but `version:` beside
// them, or else one supported field, and parses each string requirement it normalizes with
// Gem::Requirement.new.
func overrideValid(line string) bool {
	if leadingSpaces(line) != 2 {
		return false
	}
	text := line[2:]
	switch {
	case strings.HasPrefix(text, ":all"):
		text = text[len(":all"):]
	case strings.HasPrefix(text, `"`):
		closing := strings.IndexByte(text[1:], '"')
		if closing < 1 || strings.Trim(text[1:1+closing], gemNameChars) != "" {
			return false
		}
		text = text[closing+2:]
	default:
		return false
	}
	type field struct {
		key, value string
		quoted     bool
	}
	var fields [4]field
	count := 0
	for text != "" {
		after, found := strings.CutPrefix(text, ", ")
		if !found {
			return false
		}
		keyEnd := runEnd(after, 0, lowerOrUnderscore)
		value, found := strings.CutPrefix(after[keyEnd:], ": ")
		if keyEnd == 0 || !found {
			return false
		}
		read := field{key: after[:keyEnd]}
		switch {
		case strings.HasPrefix(value, `"`):
			closing := strings.IndexByte(value[1:], '"')
			if closing < 0 || strings.IndexByte(value[1:1+closing], '\\') >= 0 {
				return false
			}
			read.value, read.quoted, text = value[1:1+closing], true, value[closing+2:]
		case strings.HasPrefix(value, ":"):
			end := runEnd(value, 1, lowerOrUnderscore)
			if end == 1 {
				return false
			}
			read.value, text = value[:end], value[end:]
		case strings.HasPrefix(value, "nil"):
			read.value, text = "nil", value[len("nil"):]
		default:
			return false
		}
		for index := range count {
			if fields[index].key == read.key {
				return false
			}
		}
		// Four distinct keys can never be valid, as at most three are allowed.
		if count == len(fields) {
			return false
		}
		fields[count], count = read, count+1
	}
	if count == 0 {
		return false
	}
	byKey := func(key string) (field, bool) {
		for index := range count {
			if fields[index].key == key {
				return fields[index], true
			}
		}
		return field{}, false
	}
	if in, hasIn := byKey("in"); hasIn {
		_, hasWith := byKey("with")
		for index := range count {
			switch fields[index].key {
			case "in", "with", "version":
			default:
				return false
			}
		}
		if !hasWith || !in.quoted {
			return false
		}
		version, hasVersion := byKey("version")
		return !hasVersion || !version.quoted || requirementValid(version.value)
	}
	if count != 1 || !supportedOverrideFields[fields[0].key] {
		return false
	}
	return !fields[0].quoted || requirementValid(fields[0].value)
}

// gemNameChars are the characters of a quoted override target, `[a-zA-Z0-9._-]`.
const gemNameChars = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789._-"

func lowerOrUnderscore(char byte) bool { return char == '_' || (char >= 'a' && char <= 'z') }
