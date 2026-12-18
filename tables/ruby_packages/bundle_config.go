package ruby_packages

import (
	"regexp"
	"strings"
	"unicode/utf8"
)

// A project's .bundle/config is Bundler's local settings, read by Bundler::Settings through
// Gem::YAMLSerializer at v4.1.2, and the local level comes before the environment and the global
// file (Settings#configs). This table reads one setting from it, BUNDLE_PATH, the directory
// `bundle install` installs into, which Bundler expands against the directory of the Gemfile
// (Bundler.bundle_path), here the project root. The file can contain credentials for gem servers,
// so no other value is kept, and none is reported.
//
// Bundler's YAML reader takes more than Bundler writes, with its own rules for quoting,
// multi-line values and type conversion. This table reads the form Bundler writes for string
// settings, Gem::YAMLSerializer::Emitter at v4.1.2: a `---` line, or `--- {}` when no setting is
// left, then one `KEY: value` line per setting, with lines ending in `\n`, or `\r\n` as Ruby's
// text mode writes them on Windows. A value is plain unless Emitter#needs_quoting? quotes it, so a
// plain one can have spaces inside it, and a quoted one is in double quotes with `\\` and `\"`
// escaped. A single-quoted value, blank lines, comment lines and spaces or tabs after the colon,
// which the reader reads the same way, are read too. Any other line leaves the file unread, which
// a ruby_bundle_config_unread row reports, and a BUNDLE_PATH that is not a plain string is
// treated the same way.

// bundleConfigFile is the local settings file, relative to the project root.
const bundleConfigFile = ".bundle/config"

var (
	// bundleConfigLine is one setting: a key with no space or colon-space, as the keys Bundler
	// writes are, the colon, spaces or tabs, and the value. After its first character a key can
	// have the characters of a mirror URI's path or query that Emitter#needs_quoting? leaves
	// plain, as Settings.key_for keeps them, such as `+` in
	// `BUNDLE_MIRROR__HTTPS://GEMS__EXAMPLE__ORG/TEAM+PROD/`, which the reader reads as a plain
	// key up to the colon and space.
	bundleConfigLine = regexp.MustCompile(`^([A-Za-z0-9_.:/-][A-Za-z0-9_.:/+%~@=&?!$'()*;-]*):[ \t]+(.+)$`)
	// quotedValue is a double-quoted string with only the escapes Emitter#quote_string writes for
	// a printable string, or a single-quoted string with no quote inside it.
	quotedValue = regexp.MustCompile(`^("(?:[^"\\\x00-\x1f\x7f]|\\["\\])*"|'[^'\x00-\x1f\x7f]*')$`)
	// escapedValue is a double-quoted string with any escape Emitter#quote_string writes, the
	// control characters' among them, which the reader reads. Such a value is never a path this
	// table reads, so it is only skipped, for another setting than BUNDLE_PATH.
	escapedValue = regexp.MustCompile(`^"(?:[^"\\\x00-\x1f\x7f]|\\(?:["\\0abtnvfre]|x[0-9A-Fa-f]{2}))*"$`)
	// plainValue is a string the reader reads back unchanged unless plainSpecial matches it: no
	// control character, no space at either end, none of `#[]{},`, and not starting with an
	// indicator, one of `!*&:@%$|<>=-`, a quote or a backquote. Emitter#needs_quoting? leaves
	// each of these plain except one with a colon, which the reader still reads as written.
	plainValue = regexp.MustCompile("^[^\\x00-\\x20\\x7f!*&:@%$\"'|`<>=#\\[\\]{},-]" +
		"([^\\x00-\\x1f\\x7f#\\[\\]{},]*[^\\x00-\\x20\\x7f#\\[\\]{},])?$")
	// plainSpecial is a plain value Bundler's reader converts to something other than the
	// string: true, false, null or an integer. A date is dateCoerced's.
	plainSpecial = regexp.MustCompile(`^(true|false|~|null|-?[0-9]+)$`)
	// datePrefix is the reader's test for a value it passes to Time.new,
	// `\A\d{4}-\d{2}-\d{2}([ T]\d{2}:\d{2}:\d{2})?` with the optional part never deciding it.
	datePrefix = regexp.MustCompile(`^[0-9]{4}-[0-9]{2}-[0-9]{2}`)
	// blockHeader is the header Emitter#emit_block_scalar writes for a value with a line break
	// and no carriage return: `|`, an indentation indicator 2 when the value starts with a space
	// or a line break, and `-` or `+` for its chomping.
	blockHeader = regexp.MustCompile(`^\|2?[-+]?$`)
	// documentEnd is the reader's DOCUMENT_END_RE, a `...` line, which the Emitter writes after
	// the settings when a block scalar keeps its trailing line breaks. The reader drops it and
	// every line after it.
	documentEnd = regexp.MustCompile(`^\.\.\.([ \t]|$)`)
	// timeOfDay is the time Time.new reads after a date and a space or T followed by a digit:
	// two-digit hours, minutes and seconds separated by colons. It raises for anything else
	// there, a missing colon after the hour included (time_init_parse at Ruby 3.2 to 3.4).
	timeOfDay = regexp.MustCompile(`^[0-9]{2}:[0-9]{2}:[0-9]{2}`)
	// zoneLike is a whole zone Time.new may read: a UTC offset, `+HH`, `+HHMM`, `+HH:MM`,
	// `+HHMMSS` or `+HH:MM:SS` with either sign (utc_offset_arg at Ruby 3.4), or a name of up to
	// three letters, such as Z, a military letter or UTC. A sign and one digit, as in
	// `2026-12-18-2/gems`, is not a zone, and Time.new raises for it.
	zoneLike = regexp.MustCompile(`^([+-][0-9]{2}(:?[0-9]{2}(:?[0-9]{2})?)?|[A-Za-z]{1,3})$`)
)

// dateCoerced reports whether Bundler's reader may convert a plain value to a Time
// (Gem::YAMLSerializer::Parser#coerce at v4.1.2): one datePrefix matches that Time.new parses, or
// a date alone, which it converts when Time.new raises. For another value Time.new raises and the
// reader keeps the string. Time.new reads the date, then, after a space or T followed by a digit,
// a time of day, and raises when that is not timeOfDay, as for `2024-01-01T12-build`. Otherwise it
// reads a zone up to the next space, after any spaces, and raises for anything after the zone or
// for a zone it does not read, as at Ruby 3.2 to 3.4 (time_init_parse), so a date followed by a
// zone zoneLike does not match, or by a space and more, stays a string, such as
// `2026-12-18-gems`. Any other value datePrefix matches is taken as converted.
func dateCoerced(value string) bool {
	if !datePrefix.MatchString(value) {
		return false
	}
	rest := value[len("2026-12-18"):]
	if rest == "" {
		return true
	}
	if (rest[0] == ' ' || rest[0] == 'T') && len(rest) > 1 && isDigit(rest[1]) {
		return timeOfDay.MatchString(rest[1:])
	}
	zone, after, _ := strings.Cut(strings.TrimLeft(rest, " "), " ")
	return strings.Trim(after, " ") == "" && zoneLike.MatchString(zone)
}

// parseBundleConfig reads BUNDLE_PATH from a .bundle/config. unread reports a file not in the
// form this table reads, or a BUNDLE_PATH it does not read as a string.
func parseBundleConfig(data []byte) (bundlePath string, unread bool) {
	if !utf8.Valid(data) {
		// The reader splits the text at line breaks with a regular expression, which raises
		// for a byte sequence that is not UTF-8.
		return "", true
	}
	text := string(data)
	empty, block := false, false
	for index := 0; text != ""; index++ {
		var line string
		line, text, _ = strings.Cut(text, "\n")
		line = strings.TrimSuffix(line, "\r")
		if block {
			// Parser#parse_block_scalar takes blank lines and indented ones into the value, up
			// to the next line that is not indented. The Emitter indents each line by two
			// spaces and writes an empty line as it is.
			switch {
			case strings.TrimLeft(line, " \t") == "", strings.HasPrefix(line, "  "):
				continue
			case line[0] == ' ' || line[0] == '\t':
				return "", true
			}
			block = false
		}
		switch {
		case documentEnd.MatchString(line):
			return bundlePath, false
		case index == 0 && line == "---":
			continue
		case index == 0 && line == "--- {}":
			empty = true
			continue
		case strings.TrimLeft(line, " \t") == "", strings.HasPrefix(line, "#"):
			continue
		}
		match := bundleConfigLine.FindStringSubmatch(line)
		if empty || match == nil {
			return "", true
		}
		value, plain := match[2], false
		if blockHeader.MatchString(value) {
			// A value spanning lines is never a path this table reads, so it is only skipped,
			// for another setting than BUNDLE_PATH.
			if match[1] == "BUNDLE_PATH" {
				return "", true
			}
			block = true
			continue
		}
		switch {
		case quotedValue.MatchString(value):
			value = unquote(value)
		case plainValue.MatchString(value):
			plain = true
		case match[1] != "BUNDLE_PATH" && escapedValue.MatchString(value):
			continue
		default:
			return "", true
		}
		if match[1] != "BUNDLE_PATH" {
			continue
		}
		if plain && (plainSpecial.MatchString(value) || dateCoerced(value)) {
			return "", true
		}
		if !plain && value == "false" {
			// Settings#converted_value converts the string false to false for every key, and a
			// path of false installs as no path is set (Settings::Path#base_path).
			bundlePath = ""
			continue
		}
		if value == "" {
			// An empty path joins the ruby scope to the filesystem root (Settings::Path#path).
			return "", true
		}
		bundlePath = value
	}
	return bundlePath, false
}

// unquote removes the quotes around a value quotedValue matched, and for a double-quoted one
// the backslash of each `\\` and `\"`.
func unquote(value string) string {
	inner := value[1 : len(value)-1]
	if value[0] == '\'' || !strings.Contains(inner, `\`) {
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
