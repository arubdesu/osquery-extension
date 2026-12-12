package python_project_packages

import (
	"path"
	"strings"
)

// poetry.lock is TOML that Poetry writes and reads with its `Locker` (src/poetry/packages/
// locker.py at 2.5.3). Poetry reads a `lock-version` from 1 to below 3 and refuses a file with
// none. This table reads the versions a Poetry release writes, `Locker._VERSION` at each release
// tag: 1.1 from Poetry 1.1 to 1.2, 2.0 from 1.3 to 1.8, and 2.1 from 2.0.

// poetryVersions are the lock-version values a Poetry release writes.
var poetryVersions = map[string]struct{}{"1.1": {}, "2.0": {}, "2.1": {}}

// poetryGroupsVersion is the first lock-version that writes each package's `groups`, which Poetry
// then requires (`Locker.locked_packages`).
const poetryGroupsVersion = "2.1"

// poetryMainGroup is the group Poetry installs by default. Poetry defines every other group as one
// only development needs, and the `category` Poetry 1.4 and earlier wrote names it too.
const poetryMainGroup = "main"

// poetryNoFiles are the source types whose packages Poetry gives no files when the package has no
// `files` list of its own (`Locker._get_locked_package`).
var poetryNoFiles = map[string]struct{}{"git": {}, "directory": {}, "url": {}}

// parsePoetry parses a poetry.lock. A file that is not TOML, or that Poetry fails to read, is
// malformed, and one whose lock-version is missing or not one a Poetry release writes is
// unsupported.
func parsePoetry(data []byte) parseResult {
	document, refused, ok := decodeTOML(data)
	if !ok {
		return refused
	}
	malformed := parseResult{Malformed: true}
	metadata, ok := document["metadata"].(map[string]any)
	if !ok {
		return malformed
	}
	versionValue, present := metadata["lock-version"]
	if !present {
		return parseResult{Unsupported: true}
	}
	version, ok := versionValue.(string)
	if !ok {
		return malformed
	}
	if _, known := poetryVersions[version]; !known {
		return parseResult{Unsupported: true}
	}
	// lock-version 1.1 keeps each package's files under [metadata.files], keyed by name.
	sharedFiles, ok := metadata["files"].(map[string]any)
	if !ok && metadata["files"] != nil {
		return malformed
	}
	tables, ok := tableList(document["package"])
	if !ok || document["package"] == nil {
		return malformed
	}
	gathered := newCollector(version)
	var budget recordBudget
	for _, table := range tables {
		if !budget.record() {
			break
		}
		found, ok := readPoetryPackage(table, version, sharedFiles)
		if !ok {
			return malformed
		}
		gathered.add(found)
	}
	budget.mark(&gathered.result)
	return gathered.finish()
}

// readPoetryPackage reads one `[[package]]` table and reports whether Poetry reads it: a string
// name, version and python-versions, a boolean optional, groups in lock-version 2.1, and its file
// hashes from its own `files` or, failing that, from [metadata.files].
func readPoetryPackage(table map[string]any, version string,
	sharedFiles map[string]any) (candidate, bool) {
	var found candidate
	var ok bool
	if found.name, ok = table["name"].(string); !ok {
		return found, false
	}
	if found.version, ok = table["version"].(string); !ok {
		return found, false
	}
	if _, ok = table["python-versions"].(string); !ok {
		return found, false
	}
	optional, ok := table["optional"].(bool)
	if !ok {
		return found, false
	}
	sourceType, sourceURL, reference, ok := poetrySource(table["source"])
	if !ok {
		return found, false
	}
	found.location, found.locationOK, found.identity = poetryLocation(sourceType, sourceURL, reference)
	files, ok := tableList(table["files"])
	if !ok {
		return found, false
	}
	if table["files"] == nil {
		if _, none := poetryNoFiles[sourceType]; !none {
			listed, present := sharedFiles[found.name]
			if !present {
				return found, false
			}
			if files, ok = tableList(listed); !ok {
				return found, false
			}
			// Poetry keeps only the file a `file` source names, by the last part of its path.
			if sourceType == "file" {
				files = filesNamed(files, path.Base(strings.ReplaceAll(sourceURL, `\`, "/")))
			}
		}
	}
	for _, file := range files {
		hash, ok := optionalString(file["hash"])
		if !ok {
			return found, false
		}
		if hash != "" {
			found.hashes = append(found.hashes, hash)
		}
	}
	if version == poetryGroupsVersion {
		if found.groups, ok = stringList(table["groups"]); !ok || table["groups"] == nil {
			return found, false
		}
	} else if category, present := table["category"]; present {
		text, ok := category.(string)
		if !ok {
			return found, false
		}
		found.groups = []string{text}
	}
	for _, group := range found.groups {
		if group == poetryMainGroup {
			found.dependencyType = dependencyTypeProd
		}
	}
	if found.dependencyType == "" && len(found.groups) > 0 {
		found.dependencyType = dependencyTypeDev
	}
	if optional && found.dependencyType == dependencyTypeProd {
		found.dependencyType = dependencyTypeOptional
	}
	return found, true
}

// poetrySource reads a package's [package.source] table: its type, url and resolved reference,
// each a string when present.
func poetrySource(value any) (sourceType, sourceURL, reference string, ok bool) {
	if value == nil {
		return "", "", "", true
	}
	source, isTable := value.(map[string]any)
	if !isTable {
		return "", "", "", false
	}
	if sourceType, ok = optionalString(source["type"]); !ok {
		return "", "", "", false
	}
	if sourceURL, ok = optionalString(source["url"]); !ok {
		return "", "", "", false
	}
	if reference, ok = optionalString(source["resolved_reference"]); !ok {
		return "", "", "", false
	}
	return sourceType, sourceURL, reference, true
}

// poetryLocation reads a package's source as a kind and a host, with the source as written, and
// for git the commit it resolved, as its identity. A package with no source comes from PyPI or the
// source Poetry treats as primary, which the file does not name.
func poetryLocation(sourceType, sourceURL, reference string) (resolution, bool, string) {
	switch sourceType {
	case "":
		if sourceURL == "" {
			return resolution{Kind: kindRemote}, true, ""
		}
	case "git":
		location, ok := remoteLocation(sourceURL, nil)
		location.Kind = kindGit
		return location, ok && credentialFree(reference), sourceURL + "#" + reference
	case "legacy":
		location, ok := remoteLocation(sourceURL, nil)
		return location, ok, ""
	case "file", "directory":
		location, ok := localLocation(sourceURL)
		return location, ok, sourceURL
	}
	location, ok := remoteLocation(sourceURL, nil)
	return location, ok, sourceURL
}

// filesNamed returns the files whose `file` is name.
func filesNamed(files []map[string]any, name string) []map[string]any {
	var kept []map[string]any
	for _, file := range files {
		if file["file"] == name {
			kept = append(kept, file)
		}
	}
	return kept
}
