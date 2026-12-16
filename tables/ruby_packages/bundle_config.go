package ruby_packages

import (
	"bytes"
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
// multi-line values and type conversion. This table reads only the form Bundler writes for
// string settings: an optional `---` line, then one `KEY: value` line per setting, the value
// plain or in double quotes with no escape, or in single quotes, with blank lines and comment
// lines allowed. Any other line leaves the file unread, which a ruby_bundle_config_unread row
// reports, and a BUNDLE_PATH that is not a plain string is treated the same way.

// bundleConfigFile is the local settings file, relative to the project root.
const bundleConfigFile = ".bundle/config"

var (
	// bundleConfigLine is one setting: a key with no space or colon-space, and a value that is a
	// closed double-quoted string with no backslash, a closed single-quoted string with no inner
	// quote, or a plain scalar that starts with none of YAML's indicator characters.
	bundleConfigLine = regexp.MustCompile(
		`^([A-Za-z0-9_.:/-]+): ("[^"\\]*"|'[^']*'|[A-Za-z0-9._/~+][A-Za-z0-9._/~+:=@,-]*)$`)
	// plainSpecial is a plain value Bundler's reader converts to something other than the
	// string: true, false, null, an integer or a date.
	plainSpecial = regexp.MustCompile(`^(true|false|~|null|-?[0-9]+|[0-9]{4}-[0-9]{2}-[0-9]{2}.*)$`)
)

// parseBundleConfig reads BUNDLE_PATH from a .bundle/config. unread reports a file not in the
// form this table reads, or a BUNDLE_PATH it does not read as a string.
func parseBundleConfig(data []byte) (bundlePath string, unread bool) {
	for index, raw := range bytes.Split(data, []byte("\n")) {
		line := string(raw)
		switch {
		case index == 0 && line == "---":
			continue
		case strings.TrimLeft(line, " \t") == "", strings.HasPrefix(line, "#"):
			continue
		}
		match := bundleConfigLine.FindStringSubmatch(line)
		if match == nil {
			return "", true
		}
		if match[1] != "BUNDLE_PATH" {
			continue
		}
		value := match[2]
		switch value[0] {
		case '"', '\'':
			value = value[1 : len(value)-1]
		default:
			if plainSpecial.MatchString(value) {
				return "", true
			}
		}
		if value == "" {
			// An empty path joins the ruby scope to the filesystem root (Settings::Path#path).
			return "", true
		}
		bundlePath = value
	}
	return bundlePath, false
}
