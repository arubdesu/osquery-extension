package ruby_packages

import (
	"regexp"
	"strings"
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
	// writes are, the colon, spaces or tabs, and the value.
	bundleConfigLine = regexp.MustCompile(`^([A-Za-z0-9_.:/-]+):[ \t]+(.+)$`)
	// quotedValue is a double-quoted string with only the escapes Emitter#quote_string writes for
	// a printable string, or a single-quoted string with no quote inside it.
	quotedValue = regexp.MustCompile(`^("(?:[^"\\\x00-\x1f\x7f]|\\["\\])*"|'[^'\x00-\x1f\x7f]*')$`)
	// plainValue is a string the reader reads back unchanged unless plainSpecial matches it: no
	// control character, no space at either end, none of `#[]{},`, and not starting with an
	// indicator, one of `!*&:@%$|<>=-`, a quote or a backquote. Emitter#needs_quoting? leaves
	// each of these plain except one with a colon, which the reader still reads as written.
	plainValue = regexp.MustCompile("^[^\\x00-\\x20\\x7f!*&:@%$\"'|`<>=#\\[\\]{},-]" +
		"([^\\x00-\\x1f\\x7f#\\[\\]{},]*[^\\x00-\\x20\\x7f#\\[\\]{},])?$")
	// plainSpecial is a plain value Bundler's reader converts to something other than the
	// string: true, false, null, an integer or a date.
	plainSpecial = regexp.MustCompile(`^(true|false|~|null|-?[0-9]+|[0-9]{4}-[0-9]{2}-[0-9]{2}.*)$`)
)

// parseBundleConfig reads BUNDLE_PATH from a .bundle/config. unread reports a file not in the
// form this table reads, or a BUNDLE_PATH it does not read as a string.
func parseBundleConfig(data []byte) (bundlePath string, unread bool) {
	text := string(data)
	empty := false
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
		case strings.TrimLeft(line, " \t") == "", strings.HasPrefix(line, "#"):
			continue
		}
		match := bundleConfigLine.FindStringSubmatch(line)
		if empty || match == nil {
			return "", true
		}
		value, plain := match[2], false
		switch {
		case quotedValue.MatchString(value):
			value = unquote(value)
		case plainValue.MatchString(value):
			plain = true
		default:
			return "", true
		}
		if match[1] != "BUNDLE_PATH" {
			continue
		}
		if plain && plainSpecial.MatchString(value) {
			return "", true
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
