package python_project_packages

import (
	"bytes"
	"regexp"
	"strings"

	"github.com/macadmins/osquery-extension/pkg/tomlscan"
)

// Poetry 2.5.3 installs a package whose poetry.lock source type is `legacy` from the repository
// its source `reference` names in the pool (`Chooser._get_repository`), which `Factory.create_pool`
// builds from the `[[tool.poetry.source]]` tables of the project's pyproject.toml, never from the
// lock file's `url`. `LegacyRepository` fetches from its source's URL with `/` trimmed from the
// end. The lock file's host is reported only when pyproject.toml lists its sources in a strict
// form Poetry reads, exactly one of them is named by the lock file's reference, and that source's
// URL is the lock file's url, each with `/` trimmed from the end. `tool.poetry.source` is part of
// the lock file's content hash, so the two differ only in a lock file edited by hand.

// pyprojectSources is what pyproject.toml says about Poetry's sources: whether the scan read the
// file, whether its source list was read in the strict form, and the URL of each source by its
// name in lowercase, with `/` trimmed from the end once when it is read, empty for PyPI.
type pyprojectSources struct {
	present, read bool
	urls          map[string]string
}

// pyprojectSourceKeys are the keys Poetry's schema for a source allows (`repository` in
// src/poetry/json/schemas/poetry.json, `additionalProperties: false`).
var pyprojectSourceKeys = map[string]struct{}{"name": {}, "url": {}, "priority": {}, "links": {},
	"indexed": {}}

// pyprojectURIRe is an ASCII part of the `uri` format the schema gives a source's `url`, which
// fastjsonschema 2.22 checks with `^\w+:(\/?\/?)[^\s]+\Z`: word characters, a colon and one or
// more characters that are not white space, other than `[` and `]`. `create_pool` builds a
// repository for every source, and `AuthenticatorRepositoryConfig` splits its URL with
// `urllib.parse.urlsplit`, which raises on a bracket it does not read as an IPv6 host, such as
// `http://[::1` or `http://[127.0.0.1]/`, so a URL with a bracket anywhere is not read.
var pyprojectURIRe = regexp.MustCompile(`^[A-Za-z0-9_]+:[!-Z\\^-~]+$`)

// pyprojectPriorities are the `priority` values the schema allows.
var pyprojectPriorities = map[string]struct{}{"primary": {}, "supplemental": {}, "explicit": {}}

// parsePyproject reads the sources of a pyproject.toml as Poetry 2.5.3 does. poetry-core 2.5.0's
// `PyProjectTOML.data` opens the file in binary mode for `tomllib.load`, which refuses a byte
// order mark and a carriage return outside CRLF, and decodeTOML refuses the second. Poetry
// validates `tool.poetry` against its schema (`Factory.validate`), and `create_pool` fails on a
// source with no `url` other than PyPI, on PyPI with one, on two names alike in lowercase
// (`add_repository`), and on PyPI named with every source `explicit`. Only a strict form of
// what these accept is read: `tool.poetry.source` absent, or an array of tables, each with a
// non-empty `name` of ASCII characters, as Python's `lower` folds other characters in ways this
// table does not follow, a string `url` in the schema's `uri` format (pyprojectURIRe) on every
// source but PyPI and none on PyPI, a `priority`
// the schema lists, boolean `links` and `indexed`, no other key, no two names alike in
// lowercase, and a source other than `explicit` when PyPI is named, in a project in the form
// pyprojectPackageMode checks. Any other file, or one this
// table does not decode, is not read, so no host is reported from its sources.
func parsePyproject(data []byte) pyprojectSources {
	sources := readPyprojectSources(data)
	sources.present = true
	return sources
}

// readPyprojectSources reads the sources of a pyproject.toml for parsePyproject.
func readPyprojectSources(data []byte) pyprojectSources {
	if bytes.HasPrefix(data, utf8BOM) {
		return pyprojectSources{}
	}
	document, _, ok := decodeTOML(data)
	if !ok {
		return pyprojectSources{}
	}
	sources := pyprojectSources{read: true, urls: map[string]string{}}
	var poetryTable map[string]any
	if tool, present := document["tool"]; present {
		toolTable, isTable := tool.(map[string]any)
		if !isTable {
			return pyprojectSources{}
		}
		if poetry, present := toolTable["poetry"]; present {
			if poetryTable, isTable = poetry.(map[string]any); !isTable {
				return pyprojectSources{}
			}
		}
	}
	if !pyprojectPackageMode(document, poetryTable) {
		return pyprojectSources{}
	}
	value, present := poetryTable["source"]
	if !present {
		return sources
	}
	tables, isList := tomlscan.TableList(value)
	if !isList || value == nil {
		return pyprojectSources{}
	}
	pypi, usable := false, false
	for _, table := range tables {
		priority := "primary"
		for key, field := range table {
			if _, known := pyprojectSourceKeys[key]; !known {
				return pyprojectSources{}
			}
			switch key {
			case "priority":
				text, isText := field.(string)
				if _, listed := pyprojectPriorities[text]; !isText || !listed {
					return pyprojectSources{}
				}
				priority = text
			case "links", "indexed":
				if _, isBool := field.(bool); !isBool {
					return pyprojectSources{}
				}
			}
		}
		name, isText := table["name"].(string)
		lowered, plain := asciiLower(name)
		if !isText || !plain || name == "" {
			return pyprojectSources{}
		}
		location, hasURL := table["url"]
		url, urlIsText := location.(string)
		if _, repeated := sources.urls[lowered]; repeated ||
			(hasURL && (!urlIsText || !pyprojectURIRe.MatchString(url))) ||
			(lowered == "pypi") == hasURL {
			return pyprojectSources{}
		}
		sources.urls[lowered] = strings.TrimRight(url, "/")
		pypi = pypi || lowered == "pypi"
		usable = usable || priority != "explicit"
	}
	if pypi && !usable {
		return pyprojectSources{}
	}
	return sources
}

// pyprojectNameRe and pyprojectVersionRe are ASCII forms of the `name` and `version` patterns of
// poetry-core 2.5.0's project-schema.json, which `Factory.validate` checks `[project]` against.
// Python's `\w` and `\d` also match characters past ASCII, and `$` a final line feed, which these
// leave out.
var (
	pyprojectNameRe    = regexp.MustCompile(`^([a-zA-Z0-9]|[a-zA-Z0-9][A-Za-z0-9_.-]*[a-zA-Z0-9])$`)
	pyprojectVersionRe = regexp.MustCompile(`^v?((([0-9]+)!)?([0-9]+(\.[0-9]+)*)([-_.]?(alpha|a|beta|b|preview|pre|c|rc)[-_.]?([0-9]+)?)?((-([0-9]+))|([-_.]?(post|rev|r)[-_.]?([0-9]+)?))?([-_.]?(dev)[-_.]?([0-9]+)?)?)(\+([a-zA-Z0-9]+([-_.][a-zA-Z0-9]+)*))?$`)
)

// pyprojectProjectKeys and pyprojectPoetryKeys are the only `[project]` and `[tool.poetry]` keys
// a project whose sources are read may have. poetry-core 2.5.0's `Factory.validate` checks every
// key of both tables against its schemas, and `create_poetry` then parses more of them, such as
// each dependency, `requires-python` and `readme`, and refuses the whole project when one fails.
// This table checks only these keys, so a project with any other key, a dependency list
// included, has its sources unread rather than read on a guess.
var (
	pyprojectProjectKeys = map[string]struct{}{"name": {}, "version": {}, "description": {}}
	pyprojectPoetryKeys  = map[string]struct{}{"name": {}, "version": {}, "description": {},
		"package-mode": {}, "source": {}}
)

// pyprojectPackageMode reports whether a project is in a form this table fully checks against
// what poetry-core 2.5.0's `Factory.validate` and `create_poetry` accept, as Poetry refuses the
// whole project otherwise: no top-level `dependency-groups`, which `Factory.validate` and
// `configure_package` also read, a `[project]` that is absent or a table of keys in
// pyprojectProjectKeys with a `name` matching pyprojectNameRe, any `version` matching
// pyprojectVersionRe and any `description` a string, and a `[tool.poetry]` of keys in
// pyprojectPoetryKeys whose `name` and `version`, if present, are strings, the name not empty,
// whose `description`, if present, is a string with no line feed, as its schema's
// `\A[^\n]*\Z` requires, and whose `package-mode` is absent or a boolean. Unless `package-mode`
// is false, a `name` and `version` other than empty are required in `[project]` or
// `[tool.poetry]`. In either mode, the version `create_poetry` parses, which is `[project]`'s, or
// else `[tool.poetry]`'s, or else `0`, matches pyprojectVersionRe and has no run of digits
// poetryLongNumber flags, as `Version.parse` converts each number with Python's `int`.
func pyprojectPackageMode(document, poetry map[string]any) bool {
	if _, present := document["dependency-groups"]; present {
		return false
	}
	project, hasProject := document["project"]
	projectTable, isTable := project.(map[string]any)
	if hasProject && !isTable {
		return false
	}
	// Only poetry-schema.json gives `description` the pattern `\A[^\n]*\Z`, and project-schema.json
	// takes any string.
	for _, checked := range []struct {
		table    map[string]any
		keys     map[string]struct{}
		lineFeed bool
	}{{projectTable, pyprojectProjectKeys, true}, {poetry, pyprojectPoetryKeys, false}} {
		for key := range checked.table {
			if _, known := checked.keys[key]; !known {
				return false
			}
		}
		value, present := checked.table["description"]
		text, isText := value.(string)
		if present && (!isText || !checked.lineFeed && strings.Contains(text, "\n")) {
			return false
		}
	}
	text := func(table map[string]any, key string) (string, bool, bool) {
		value, present := table[key]
		textValue, isText := value.(string)
		return textValue, present, !present || isText
	}
	projectName, _, nameIsText := text(projectTable, "name")
	projectVersion, hasProjectVersion, versionIsText := text(projectTable, "version")
	if hasProject && (!nameIsText || !pyprojectNameRe.MatchString(projectName) ||
		!versionIsText || (hasProjectVersion && !pyprojectVersionRe.MatchString(projectVersion))) {
		return false
	}
	poetryName, hasPoetryName, poetryNameIsText := text(poetry, "name")
	poetryVersion, hasPoetryVersion, poetryVersionIsText := text(poetry, "version")
	if !poetryNameIsText || !poetryVersionIsText || (hasPoetryName && poetryName == "") {
		return false
	}
	packageMode := true
	if mode, present := poetry["package-mode"]; present {
		enabled, isBool := mode.(bool)
		if !isBool {
			return false
		}
		packageMode = enabled
	}
	if packageMode && ((projectName == "" && poetryName == "") ||
		(projectVersion == "" && poetryVersion == "")) {
		return false
	}
	version := projectVersion
	if version == "" {
		version = "0"
		if hasPoetryVersion {
			version = poetryVersion
		}
	}
	return pyprojectVersionRe.MatchString(version) && !poetryLongNumber(version)
}

// asciiLower returns text in lowercase and reports whether it is all ASCII.
func asciiLower(text string) (string, bool) {
	for index := 0; index < len(text); index++ {
		if text[index] >= 0x80 {
			return "", false
		}
	}
	return strings.ToLower(text), true
}

// poetryLegacyCheck is one poetry.lock record of a `legacy` source whose host is reported: its
// `reference`, valid only as a non-empty string, and its url.
type poetryLegacyCheck struct {
	reference, url string
	valid          bool
}

// poetryLegacySources are, for each listed poetry.lock package with a `legacy` source whose host
// is reported, its records' checks by poetryLegacyKey, and how many of the entries of each key
// already had their location counted as dropped. A key may cover more than one entry, which only
// withholds more.
type poetryLegacySources struct {
	checks  map[string][]poetryLegacyCheck
	counted map[string]int
}

// poetryLegacyKey is the key of a listed package with a remote host.
func poetryLegacyKey(name, version, host string) string {
	return name + "\x00" + version + "\x00" + host
}

// note records a package's `legacy` source reference and url when its host is reported. Poetry
// reads `source.get("reference")`, and fails on a reference that is missing or not a string, and
// an empty one names no source, so none of these is valid.
func (legacy *poetryLegacySources) note(table map[string]any, found candidate) {
	source, _ := table["source"].(map[string]any)
	if source == nil || source["type"] != "legacy" || found.location.Host == "" {
		return
	}
	reference, isText := source["reference"].(string)
	url, _ := source["url"].(string)
	key := poetryLegacyKey(found.name, found.version, found.location.Host)
	if legacy.checks == nil {
		legacy.checks = map[string][]poetryLegacyCheck{}
	}
	legacy.checks[key] = append(legacy.checks[key],
		poetryLegacyCheck{reference: reference, url: url, valid: isText && reference != ""})
}

// countLocations records, for each key with a check, how many of the collector's remote entries
// of that key already had their location counted as dropped. It marks each entry before the
// collector sorts its entries, while they still match its counts. Only a remote entry has a
// `legacy` source, and withhold clears every remote entry of a key or none, so the count for a
// key is the count of the entries it clears that were already counted.
func (legacy *poetryLegacySources) countLocations(gathered *collector) {
	for index, entry := range gathered.result.Entries {
		key := poetryLegacyKey(entry.Name, entry.Version, entry.Host)
		if _, checked := legacy.checks[key]; !checked || entry.Kind != kindRemote ||
			!gathered.counted[index][droppedLocation] {
			continue
		}
		if legacy.counted == nil {
			legacy.counted = map[string]int{}
		}
		legacy.counted[key]++
	}
}

// confirms reports whether pyproject.toml's sources confirm a record: its reference is valid, the
// one source of that name in lowercase is not PyPI, and its URL is the record's url, each with
// `/` trimmed from the end as `LegacyRepository` trims it. The source's URL was trimmed when it
// was read, so a long run of `/` is not scanned again for each record.
func (check poetryLegacyCheck) confirms(sources pyprojectSources) bool {
	lowered, plain := asciiLower(check.reference)
	url, named := sources.urls[lowered]
	return sources.read && check.valid && plain && named && url != "" &&
		url == strings.TrimRight(check.url, "/")
}

// confirmable reports whether some pyproject.toml could confirm every one of a key's records:
// each reference is valid, ASCII and not PyPI in lowercase, and the records that name one source
// in lowercase share one url with `/` trimmed from the end. A key that fails this is withheld
// whatever pyproject.toml says.
func confirmable(checks []poetryLegacyCheck) bool {
	urls := map[string]string{}
	for _, check := range checks {
		lowered, plain := asciiLower(check.reference)
		url := strings.TrimRight(check.url, "/")
		if known, named := urls[lowered]; !check.valid || !plain || lowered == "pypi" || url == "" ||
			named && known != url {
			return false
		}
		urls[lowered] = url
	}
	return true
}

// withhold clears the host of each listed remote package with a `legacy` source unless
// pyproject.toml's sources confirm every record of its key, and leaves a git entry of the same
// name, version and host alone, as Poetry reads no pyproject.toml source for it. A remote `url`
// entry of that key is cleared too, which only withholds more. It returns the entries, how many
// more values are counted as dropped: one for each entry whose host it clears, less those whose
// location was already counted, and whether a key it clears is confirmable, which another
// pyproject.toml might have confirmed. Each key's records are confirmed once, as many entries can
// share a key.
func (legacy poetryLegacySources) withhold(entries []lockEntry, sources pyprojectSources) (
	[]lockEntry, int, bool) {
	if len(legacy.checks) == 0 {
		return entries, 0, false
	}
	entries = append([]lockEntry(nil), entries...)
	cleared := map[string]int{}
	confirmedBy := map[string]bool{}
	for index, entry := range entries {
		key := poetryLegacyKey(entry.Name, entry.Version, entry.Host)
		checks := legacy.checks[key]
		if entry.Host == "" || entry.Kind != kindRemote || len(checks) == 0 {
			continue
		}
		confirmed, decided := confirmedBy[key]
		if !decided {
			confirmed = true
			for _, check := range checks {
				confirmed = confirmed && check.confirms(sources)
			}
			confirmedBy[key] = confirmed
		}
		if !confirmed {
			entries[index].Host = ""
			cleared[key]++
		}
	}
	dropped, pyprojectCould := 0, false
	for key, count := range cleared {
		dropped += max(0, count-legacy.counted[key])
		pyprojectCould = pyprojectCould || confirmable(legacy.checks[key])
	}
	return entries, dropped, pyprojectCould
}
