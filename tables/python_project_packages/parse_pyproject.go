package python_project_packages

import (
	"bytes"
	"strings"
)

// Poetry 2.5.3 installs a package whose poetry.lock source type is `legacy` from the repository
// its source `reference` names in the pool (`Chooser._get_repository`), which `Factory.create_pool`
// builds from the `[[tool.poetry.source]]` tables of the project's pyproject.toml, never from the
// lock file's `url`. The lock file's host is reported only when pyproject.toml names that source
// with a URL of the same host. `tool.poetry.source` is part of the lock file's content hash, so the
// two differ only in a lock file edited by hand.

// pyprojectSources is what pyproject.toml says about Poetry's sources: whether the file was read
// as one Poetry reads, and the host of each source's URL by its name in lowercase, empty for a
// source whose host this table does not report, such as PyPI or a URL outside the allowlist.
type pyprojectSources struct {
	read  bool
	hosts map[string]string
}

// pyprojectSourceKeys are the keys Poetry's schema for a source allows (`repository` in
// src/poetry/json/schemas/poetry.json, `additionalProperties: false`).
var pyprojectSourceKeys = map[string]struct{}{"name": {}, "url": {}, "priority": {}, "links": {},
	"indexed": {}}

// pyprojectPriorities are the `priority` values the schema allows.
var pyprojectPriorities = map[string]struct{}{"primary": {}, "supplemental": {}, "explicit": {}}

// parsePyproject reads the sources of a pyproject.toml as Poetry 2.5.3 does. poetry-core 2.5.0's
// `PyProjectTOML.data` opens the file in binary mode for `tomllib.load`, which refuses a byte
// order mark and a carriage return outside CRLF, and decodeTOML refuses the second. Poetry
// validates `tool.poetry` against its schema (`Factory.validate`), so `source` must be an array of
// tables with a string `name`, an optional string `url`, a `priority` the schema lists and boolean
// `links` and `indexed`, and no other key. `create_pool` then fails on a source with no `url`
// other than PyPI, on PyPI with one, and on two names alike in lowercase (`add_repository`). A file
// that breaks any of these, or that this table does not decode, is not read, so no host is
// reported from its sources. A file with no `tool.poetry.source` has no sources.
func parsePyproject(data []byte) pyprojectSources {
	if bytes.HasPrefix(data, utf8BOM) {
		return pyprojectSources{}
	}
	document, _, ok := decodeTOML(data)
	if !ok {
		return pyprojectSources{}
	}
	sources := pyprojectSources{read: true, hosts: map[string]string{}}
	tool, present := document["tool"]
	if !present {
		return sources
	}
	toolTable, isTable := tool.(map[string]any)
	if !isTable {
		return pyprojectSources{}
	}
	poetry, present := toolTable["poetry"]
	if !present {
		return sources
	}
	poetryTable, isTable := poetry.(map[string]any)
	if !isTable {
		return pyprojectSources{}
	}
	value, present := poetryTable["source"]
	if !present {
		return sources
	}
	tables, isList := tableList(value)
	if !isList || value == nil {
		return pyprojectSources{}
	}
	for _, table := range tables {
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
			case "links", "indexed":
				if _, isBool := field.(bool); !isBool {
					return pyprojectSources{}
				}
			}
		}
		name, isText := table["name"].(string)
		if !isText {
			return pyprojectSources{}
		}
		location, hasURL := table["url"]
		url, urlIsText := location.(string)
		if hasURL && !urlIsText {
			return pyprojectSources{}
		}
		// Python's `lower` also folds letters past ASCII, which this table does not follow, so a
		// name with one is kept under no key and matches no reference.
		lowered, plain := asciiLower(name)
		if !plain {
			continue
		}
		if _, repeated := sources.hosts[lowered]; repeated || (lowered == "pypi") == hasURL {
			return pyprojectSources{}
		}
		sources.hosts[lowered] = pyprojectHost(url)
	}
	return sources
}

// pyprojectHost returns the host of a source URL that `LegacyRepository` fetches from, when this
// table reports it: an http or https URL in the allowlist with no credential, read as the lock
// file's `legacy` url is.
func pyprojectHost(url string) string {
	if url == "" {
		return ""
	}
	if scheme, _, plain := plainURL(url, false); !plain || (scheme != "http" && scheme != "https") {
		return ""
	}
	location, ok := remoteLocation(url, nil)
	if !ok {
		return ""
	}
	return location.Host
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

// poetryLegacySources are, for each listed poetry.lock package with a `legacy` source whose host
// is reported, the source names its records' `reference` gives, by poetryLegacyKey, and whether a
// record already had its location counted. A key may cover more than one entry, which only
// withholds more.
type poetryLegacySources struct {
	references map[string][]string
	counted    map[string]bool
}

// poetryLegacyKey is the key of a listed package with a remote host.
func poetryLegacyKey(name, version, host string) string {
	return name + "\x00" + version + "\x00" + host
}

// note records a package's `legacy` source reference when its host is reported. Poetry reads
// `source.get("reference")`, and a reference that is missing or not a string is kept as empty,
// which names no source.
func (legacy *poetryLegacySources) note(table map[string]any, found candidate) {
	source, _ := table["source"].(map[string]any)
	if source == nil || source["type"] != "legacy" || found.location.Host == "" {
		return
	}
	reference, _ := source["reference"].(string)
	key := poetryLegacyKey(found.name, found.version, found.location.Host)
	if legacy.references == nil {
		legacy.references, legacy.counted = map[string][]string{}, map[string]bool{}
	}
	legacy.references[key] = append(legacy.references[key], reference)
	legacy.counted[key] = legacy.counted[key] || !found.locationOK
}

// withhold clears the host of each listed package with a `legacy` source unless pyproject.toml
// was read and every reference its records give names a source there whose URL has the same host,
// and returns the entries and how many more values are counted as dropped.
func (legacy poetryLegacySources) withhold(entries []lockEntry, sources pyprojectSources) (
	[]lockEntry, int) {
	if len(legacy.references) == 0 {
		return entries, 0
	}
	entries = append([]lockEntry(nil), entries...)
	dropped := 0
	for index, entry := range entries {
		key := poetryLegacyKey(entry.Name, entry.Version, entry.Host)
		references := legacy.references[key]
		if entry.Host == "" || len(references) == 0 {
			continue
		}
		matched := sources.read
		for _, reference := range references {
			lowered, plain := asciiLower(reference)
			host, named := sources.hosts[lowered]
			matched = matched && plain && named && host != "" && host == entry.Host
		}
		if matched {
			continue
		}
		entries[index].Host = ""
		if !legacy.counted[key] {
			dropped++
		}
	}
	return entries, dropped
}
