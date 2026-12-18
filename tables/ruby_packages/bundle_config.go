package ruby_packages

import (
	"regexp"
	"strings"
	"unicode"
	"unicode/utf8"
)

// A project's .bundle/config is Bundler's local settings, read by Bundler::Settings through
// Gem::YAMLSerializer at v4.1.2, and the local level comes before the environment and the global
// file (Settings#configs). This table reads one setting from it, BUNDLE_PATH, the directory
// `bundle install` installs into, which Bundler expands against the directory of the Gemfile
// (Bundler.bundle_path), here the project root. The file can contain credentials for gem servers,
// so no other value is kept, and none is reported.
//
// Bundler's YAML reader takes much more than Bundler writes, with its own rules for comments,
// continuation lines, quoting and type conversion. This table reads only a small set of forms,
// the ones Gem::YAMLSerializer::Emitter at v4.1.2 writes for Bundler's string settings, where
// Parser#coerce gives back the string written. Anything else leaves the file unread, which a
// ruby_bundle_config_unread row reports, and no path is guessed. The set:
//
//   - an empty file, or a first line `---` followed by setting lines, or `--- {}` alone
//   - lines ending in `\n`, or `\r\n` as Ruby's text mode writes them on Windows, in UTF-8
//   - a setting line: a key, a colon, one space and a value
//   - a key that is plain, as Emitter#needs_quoting? leaves Bundler's keys, or double-quoted with
//     only `\\` and `\"` escaped, as it quotes a mirror key with `[`, which is skipped unless it
//     is BUNDLE_PATH; a quoted BUNDLE_PATH, which the Emitter never writes, leaves the file unread
//   - for BUNDLE_PATH, one line only, with a value that is either double-quoted with only `\\`
//     and `\"` escaped, or plain where needs_quoting? leaves it plain and it does not start with a
//     date, which Parser#coerce may turn into a Time
//   - for any other setting, a plain value on one line that does not start with a date, a
//     double-quoted value with any escape the Emitter writes, or a `|` block value the Emitter
//     writes, with lines indented two spaces. A plain value starting with a date is refused for
//     every setting, as Parser#coerce raises for some, such as `2024-99-99` in Time.utc, and
//     the file is then not read at all (Settings#load_config)
//   - a `...` line, which the Emitter writes after a block value that keeps its trailing line
//     breaks, and which ends the file, as the reader drops it and every line after it
//
// A quoted `"false"` is converted to false (Settings#converted_value), and Bundler installs as
// though no path were set (Settings::Path#base_path), so it is read as no BUNDLE_PATH.

// bundleConfigFile is the local settings file, relative to the project root.
const bundleConfigFile = ".bundle/config"

// bundlePathKey is the key Settings.key_for gives the path setting.
const bundlePathKey = "BUNDLE_PATH"

var (
	// settingLine is one setting: a plain key, or a double-quoted one, a colon, one space and the
	// value. A plain key starts with a letter, a digit or `_`, as Bundler's keys start with
	// BUNDLE_, has no space and does not end with a colon, so the reader's MAPPING_KEY_RE ends it
	// at the same colon. It can have the characters of a mirror URI that Settings.key_for keeps,
	// such as `+` in `BUNDLE_MIRROR__HTTPS://GEMS__EXAMPLE__ORG/TEAM+PROD/`.
	settingLine = regexp.MustCompile(`^(?:([A-Za-z0-9_](?:[A-Za-z0-9_.:/+%~@=&?!$'()*;\[\]-]*[A-Za-z0-9_./+%~@=&?!$'()*;\[\]-])?)|("(?:[^"\\\x00-\x1f\x7f]|\\["\\])*")): (\S.*)$`)
	// simpleQuoted is a double-quoted string with only the escapes Emitter#quote_string writes
	// for a printable string, `\\` and `\"`.
	simpleQuoted = regexp.MustCompile(`^"(?:[^"\\\x00-\x1f\x7f]|\\["\\])*"$`)
	// escapedQuoted is a double-quoted string with any escape Emitter#quote_string writes, the
	// control characters' among them, which the reader reads. Such a value is skipped, for
	// another setting than BUNDLE_PATH.
	escapedQuoted = regexp.MustCompile(`^"(?:[^"\\\x00-\x1f\x7f]|\\(?:["\\0abtnvfre]|x[0-9A-Fa-f]{2}))*"$`)
	// plainScalar is a value the reader reads as one plain scalar on its line: no control
	// character, no space at either end, none of `#[]{},`, and not starting with an indicator,
	// one of `!*&:@%$|<>=-`, a quote or a backquote. It is skipped, for another setting than
	// BUNDLE_PATH, unless it starts with a date, whatever else the reader converts it to.
	plainScalar = regexp.MustCompile("^[^\\x00-\\x20\\x7f!*&:@%$\"'|`<>=#\\[\\]{},-]" +
		"([^\\x00-\\x1f\\x7f#\\[\\]{},]*[^\\x00-\\x20\\x7f#\\[\\]{},])?$")
	// emitterQuotes is what Emitter#needs_quoting? quotes beside what plainScalar refuses: a
	// colon anywhere, a number, and the words it reads as other than a string.
	emitterQuotes = regexp.MustCompile(`:|^[0-9]+(\.[0-9]+)?$|^(true|false|nil|null|~)$`)
	// datePrefix is Parser#coerce's test for a value it passes to Time.new,
	// `\A\d{4}-\d{2}-\d{2}([ T]\d{2}:\d{2}:\d{2})?` with the optional part never deciding it.
	datePrefix = regexp.MustCompile(`^[0-9]{4}-[0-9]{2}-[0-9]{2}`)
	// blockHeader is the header Emitter#emit_block_scalar writes for a value with a line break
	// and no carriage return: `|`, an indentation indicator 2 when the value starts with a space
	// or a line break, and `-` or `+` for its chomping.
	blockHeader = regexp.MustCompile(`^\|2?[-+]?$`)
)

// parseBundleConfig reads BUNDLE_PATH from a .bundle/config. unread reports a file not in the
// set of forms this table reads.
func parseBundleConfig(data []byte) (bundlePath string, unread bool) {
	if len(data) == 0 {
		// Settings#load_config reads an empty file as no settings.
		return "", false
	}
	if !utf8.Valid(data) {
		// The reader splits the text at line breaks with a regular expression, which raises
		// for a byte sequence that is not UTF-8.
		return "", true
	}
	text := string(data)
	empty, block, seen := false, false, false
	for index := 0; text != ""; index++ {
		var line string
		line, text, _ = strings.Cut(text, "\n")
		line = strings.TrimSuffix(line, "\r")
		switch {
		case index == 0 && line == "---":
			continue
		case index == 0 && line == "--- {}":
			empty = true
			continue
		case index == 0, empty:
			return "", true
		}
		if block {
			// The Emitter indents each line of a block value by two spaces and writes an empty
			// line as it is. Parser#parse_block_scalar takes them into the value, up to the
			// next line that is not indented.
			if line == "" || strings.HasPrefix(line, "  ") {
				continue
			}
			block = false
		}
		if line == "..." {
			return bundlePath, false
		}
		match := settingLine.FindStringSubmatch(line)
		if match == nil {
			return "", true
		}
		key, value := match[1], match[3]
		if key == "" {
			if unquote(match[2]) == bundlePathKey {
				return "", true
			}
			key = match[2]
		}
		if key != bundlePathKey {
			switch {
			case blockHeader.MatchString(value):
				block = true
			case plainScalar.MatchString(value) && !datePrefix.MatchString(value),
				escapedQuoted.MatchString(value):
			default:
				return "", true
			}
			continue
		}
		if seen {
			// The Emitter writes each key once.
			return "", true
		}
		seen = true
		switch {
		case simpleQuoted.MatchString(value):
			value = unquote(value)
			if value == "false" {
				continue
			}
		case !plainScalar.MatchString(value) || emitterQuotes.MatchString(value) ||
			datePrefix.MatchString(value):
			return "", true
		}
		if value == "" || !printable(value) {
			// An empty path joins the ruby scope to the filesystem root (Settings::Path#path),
			// and the Emitter escapes a control character.
			return "", true
		}
		bundlePath = value
	}
	return bundlePath, false
}

// printable reports whether a value has no control character, as [[:cntrl:]] in
// Emitter#needs_quoting? finds one: ASCII printable characters, and other characters that are
// letters, marks, numbers, punctuation, symbols or spaces.
func printable(value string) bool {
	for _, char := range value {
		if char < 0x20 || char == 0x7f || (char >= 0x80 && !unicode.IsGraphic(char)) {
			return false
		}
	}
	return true
}

// unquote removes the quotes around a value simpleQuoted matched, and the backslash of each `\\`
// and `\"`.
func unquote(value string) string {
	inner := value[1 : len(value)-1]
	if !strings.Contains(inner, `\`) {
		return inner
	}
	var out strings.Builder
	for index := 0; index < len(inner); index++ {
		if inner[index] == '\\' {
			index++
		}
		out.WriteByte(inner[index])
	}
	return out.String()
}
