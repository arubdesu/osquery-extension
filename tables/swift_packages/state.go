package swift_packages

import (
	"strconv"
	"strings"
)

// workspace-state.json is read as WorkspaceStateStorage.load in Sources/Workspace/Workspace+State.swift
// at swift-6.4.4-RELEASE reads it. SwiftPM always writes version 7, reads 1 to 4 with one decoder
// and 5, 6 and 7 with their own, and refuses any other version. A file it cannot read is
// discarded and rebuilt at the next resolve. This table reads versions 5, 6 and 7. Each has an
// object with dependencies and artifacts, and version 7 adds prebuilts. A dependency has a
// packageRef (identity, kind, location, name), a subpath, a basedOn and a state named local or
// fileSystem, checkout or sourceControlCheckout, registryDownload, edited or custom. An artifact
// has a packageRef, a targetName, a source (local, or remote with a url and checksum), an absolute
// path and, from version 6, a kind. Two dependencies with one identity, or two artifacts with one
// identity and target name, are refused (ManagedDependencies and ManagedArtifacts in
// ManagedDependency.swift and ManagedArtifact.swift).

// The state column's values on an installed row.
const (
	stateCheckout         = "checkout"
	stateRegistryDownload = "registry_download"
	stateLocal            = "local"
	stateEdited           = "edited"
	stateCustom           = "custom"
)

// The artifact_kind column's values.
const (
	artifactXCFramework = "xcframework"
	artifactArchive     = "artifacts_archive"
	artifactUnknown     = "unknown"
)

// artifactTypes are the artifact bundle types SwiftPM keeps (ArtifactsArchiveMetadata.ArtifactType
// in Sources/PackageModel/ArtifactsArchiveMetadata.swift). A version 7 file's other types are
// dropped by SwiftPM as it decodes them (compactMap in Workspace+State.swift).
var artifactTypes = map[string]bool{"executable": true, "staticLibrary": true, "swiftSDK": true,
	"experimentalWindowsDLL": true, "crossCompilationDestination": true}

// artifactKindCases are the cases of a version 7 artifact's kind (V7.Artifact.Kind in
// Workspace+State.swift), the keys its object form can have.
var artifactKindCases = map[string]bool{"xcframework": true, "artifactsArchive": true,
	"typedArtifactsArchive": true, "unknown": true}

// parseState reads a workspace-state.json.
func parseState(data []byte) parseResult {
	if err := checkDocument(data); err != nil {
		return refusal(err)
	}
	top, ok := objectOf(data)
	if !ok {
		return parseResult{Malformed: true}
	}
	version, err := fileVersion(top)
	if err != nil {
		return refusal(err)
	}
	switch {
	case version >= 1 && version <= 4:
		return parseResult{Unsupported: true, FileVersion: strconv.Itoa(version)}
	case version < 5 || version > 7:
		return parseResult{Unsupported: true}
	}
	result := parseResult{FileVersion: strconv.Itoa(version)}
	container, err := requiredObject(top, "object")
	if err != nil {
		return refusal(err)
	}
	if version == 7 {
		// Prebuilt swift-syntax libraries for macros, which this table does not list. SwiftPM
		// decodes each, so each is checked, and counted as dropped.
		prebuilts := make(map[pairKey]struct{})
		var failure error
		isArray := elements(container["prebuilts"], func(raw []byte) bool {
			var key pairKey
			if key, failure = readPrebuilt(raw); failure != nil {
				return false
			}
			if _, duplicate := prebuilts[key]; duplicate {
				failure = errMalformed
				return false
			}
			prebuilts[key] = struct{}{}
			result.Dropped++
			return true
		})
		if !isArray {
			return parseResult{Malformed: true}
		}
		if failure != nil {
			return refusal(failure)
		}
	}
	seen := make(map[string]struct{})
	var failure error
	isArray := elements(container["dependencies"], func(raw []byte) bool {
		var dependency entry
		var identityKey string
		values, unchecked := result.DroppedValues, result.UncheckedValues
		dependency, identityKey, failure = readDependency(raw, version, true, &result)
		if failure != nil {
			return false
		}
		if _, duplicate := seen[identityKey]; duplicate {
			failure = errMalformed
			return false
		}
		seen[identityKey] = struct{}{}
		if dependency.Identity == "" {
			// A dependency not listed has no values reported, so its values are not counted.
			result.DroppedValues, result.UncheckedValues = values, unchecked
			result.Dropped++
			return true
		}
		if len(result.Entries) >= maxEntriesPerFile {
			// An entry past the cap is still checked, since SwiftPM refuses the whole file for
			// one it cannot read, and is not listed, so its values are not counted.
			result.DroppedValues, result.UncheckedValues = values, unchecked
			result.Truncated = true
			return true
		}
		dependency.Source, dependency.FileVersion = sourceInstalled, result.FileVersion
		result.Entries = append(result.Entries, dependency)
		return true
	})
	if !isArray {
		return parseResult{Malformed: true}
	}
	if failure != nil {
		return refusal(failure)
	}
	pairs := make(map[pairKey]struct{})
	isArray = elements(container["artifacts"], func(raw []byte) bool {
		var artifact entry
		var artifactKey pairKey
		values, unchecked := result.DroppedValues, result.UncheckedValues
		artifact, artifactKey, failure = readArtifact(raw, version, &result)
		if failure != nil {
			return false
		}
		if _, duplicate := pairs[artifactKey]; duplicate {
			failure = errMalformed
			return false
		}
		pairs[artifactKey] = struct{}{}
		if artifact.Identity == "" {
			// An artifact not listed has no values reported, so its values are not counted.
			result.DroppedValues, result.UncheckedValues = values, unchecked
			result.Dropped++
			return true
		}
		if len(result.Entries) >= maxEntriesPerFile {
			// An entry past the cap is still checked, since SwiftPM refuses the whole file for
			// one it cannot read, and is not listed, so its values are not counted.
			result.DroppedValues, result.UncheckedValues = values, unchecked
			result.Truncated = true
			return true
		}
		artifact.Source, artifact.FileVersion = sourceArtifact, result.FileVersion
		result.Entries = append(result.Entries, artifact)
		return true
	})
	if !isArray {
		return parseResult{Malformed: true}
	}
	if failure != nil {
		return refusal(failure)
	}
	if result.stringKinds && result.objectKinds {
		return parseResult{Malformed: true}
	}
	result.stringKinds, result.objectKinds = false, false
	return result
}

// readPackageRef reads a dependency's or an artifact's packageRef into target: its identity, its
// name and resolved_kind, and the host of a remote location. identityKey is the identity
// lowercased, which SwiftPM compares by. A reference whose identity or kind this table does not
// report leaves target's identity empty. forArtifact is true for an artifact's packageRef.
func readPackageRef(members object, target *entry, forArtifact bool, result *parseResult) (
	identityKey string, err error) {
	ref, err := requiredObject(members, "packageRef")
	if err != nil {
		return "", err
	}
	identity, err := requiredString(ref, "identity")
	if err != nil {
		return "", err
	}
	kind, err := requiredString(ref, "kind")
	if err != nil {
		return "", err
	}
	location, err := requiredString(ref, "location")
	if err != nil {
		return "", err
	}
	name, err := requiredString(ref, "name")
	if err != nil {
		return "", err
	}
	if !asciiOnly(identity) {
		return "", errUnsupported
	}
	identityKey = strings.ToLower(identity)
	reported := true
	switch kind {
	case refRoot, refFileSystem, refLocalSourceControl:
		if err := checkAbsolutePath(location); err != nil {
			return "", err
		}
		target.Kind = kindLocal
		// A root package is the project itself, not a dependency, and an artifact's package is
		// the root package when the project's own manifest declares the binary target
		// (parseArtifacts in Sources/Workspace/Workspace+BinaryArtifacts.swift).
		reported = kind != refRoot || forArtifact
	case refRemoteSourceControl:
		target.Kind = kindRemote
	case refRegistry:
		target.Kind = kindRegistry
	default:
		return "", errMalformed
	}
	if !reported || !valid(identity, identityRe) {
		*target = entry{}
		return identityKey, nil
	}
	target.Identity = identity
	// An artifact's row reports its own source's location, so its package's is not read.
	if kind == refRemoteSourceControl && !forArtifact {
		readHost(location, target, result)
	}
	if valid(name, nameRe) {
		target.Name = name
	} else if name != "" {
		result.DroppedValues++
	}
	return identityKey, nil
}

// checkRelativePath checks a path SwiftPM decodes as a RelativePath. RelativePath(validating:)
// refuses a path whose first Character is `/`, and how it reads an empty one, one starting with ~,
// or one starting with `/` and a non-ASCII byte, which may be one Character, is not modeled.
// On Windows it reads the path with PathIsRelativeW and refuses one starting with `\`
// (WindowsPath in Sources/TSCBasic/Path.swift in swift-tools-support-core at
// swift-6.4.4-RELEASE), which is not modeled, so a path there with `\`, `:` or a leading `/` is
// not read.
func checkRelativePath(path string) error {
	switch {
	case windowsPaths && (strings.ContainsAny(path, `\:`) || strings.HasPrefix(path, "/")):
		return errUnsupported
	case slashThenNonASCII(path):
		return errUnsupported
	case strings.HasPrefix(path, "/"):
		return errMalformed
	case path == "", strings.HasPrefix(path, "~"):
		return errUnsupported
	}
	return nil
}

// pairKey is an identity lowercased and a name within it, a target's or a library's, the two map
// keys ManagedArtifacts and ManagedPrebuilts nest (ManagedArtifact.swift and ManagedPrebuilt.swift
// in Sources/Workspace), which no value in either field can make collide.
type pairKey struct{ identity, name string }

// readPrebuilt checks one version 7 prebuilt as the synthesized decoder of V7.Prebuilt in
// Workspace+State.swift reads it: an identity, a version Version reads, a libraryName, an
// absolute path, an optional absolute checkoutPath, products and cModules arrays of strings, and
// an optional includePath array of relative paths. key is its identity lowercased and its library
// name, which ManagedPrebuilts refuses two prebuilts sharing (ManagedPrebuilt.swift). A non-ASCII
// library name is errUnsupported, as a non-ASCII target name is in readArtifact.
func readPrebuilt(raw []byte) (key pairKey, err error) {
	members, ok := objectOf(raw)
	if !ok {
		return pairKey{}, errMalformed
	}
	identity, err := requiredString(members, "identity")
	if err != nil {
		return pairKey{}, err
	}
	if !asciiOnly(identity) {
		return pairKey{}, errUnsupported
	}
	version, err := requiredString(members, "version")
	if err != nil {
		return pairKey{}, err
	}
	if checkVersion(version) == versionRefused {
		return pairKey{}, errMalformed
	}
	library, err := requiredString(members, "libraryName")
	if err != nil {
		return pairKey{}, err
	}
	if !asciiOnly(library) {
		// ManagedPrebuilts compares library names as Swift strings, by canonical equivalence.
		return pairKey{}, errUnsupported
	}
	path, err := requiredString(members, "path")
	if err != nil {
		return pairKey{}, err
	}
	if err := checkAbsolutePath(path); err != nil {
		return pairKey{}, err
	}
	checkout, hasCheckout, err := optionalString(members, "checkoutPath")
	if err != nil {
		return pairKey{}, err
	}
	if hasCheckout {
		if err := checkAbsolutePath(checkout); err != nil {
			return pairKey{}, err
		}
	}
	for _, list := range []string{"products", "cModules", "includePath"} {
		raw := members[list]
		if list == "includePath" && isNull(raw) {
			continue
		}
		var failure error
		isArray := elements(raw, func(element []byte) bool {
			var text string
			if text, failure = requiredString(object{list: element}, list); failure != nil {
				return false
			}
			if list == "includePath" {
				failure = checkRelativePath(text)
			}
			return failure == nil
		})
		if !isArray {
			return pairKey{}, errMalformed
		}
		if failure != nil {
			return pairKey{}, failure
		}
	}
	return pairKey{strings.ToLower(identity), library}, nil
}

// readDependency reads one dependency of a file of the given version. outer is false for an
// edited dependency's basedOn, which SwiftPM writes as a dependency whose own basedOn is null, the
// one form of it this table reads.
func readDependency(raw []byte, version int, outer bool, result *parseResult) (dependency entry,
	identityKey string, err error) {
	members, ok := objectOf(raw)
	if !ok {
		return entry{}, "", errMalformed
	}
	identityKey, err = readPackageRef(members, &dependency, false, result)
	if err != nil {
		return entry{}, "", err
	}
	subpath, err := requiredString(members, "subpath")
	if err != nil {
		return entry{}, "", err
	}
	if err := checkRelativePath(subpath); err != nil {
		return entry{}, "", err
	}
	// The decoder reads basedOn with decode rather than decodeIfPresent, so the key must be there,
	// and SwiftPM writes it, null unless the dependency is edited.
	basedOn, present := members["basedOn"]
	if !present {
		return entry{}, "", errMalformed
	}
	state, err := requiredObject(members, "state")
	if err != nil {
		return entry{}, "", err
	}
	name, err := requiredString(state, "name")
	if err != nil {
		return entry{}, "", err
	}
	if !isNull(basedOn) {
		if !outer || name != "edited" {
			return entry{}, "", errUnsupported
		}
		// SwiftPM decodes basedOn, and refuses the file if it cannot, so it is checked whole.
		var nested parseResult
		if _, _, err := readDependency(basedOn, version, false, &nested); err != nil {
			return entry{}, "", err
		}
	}
	switch name {
	case "local", "fileSystem":
		path, err := requiredString(state, "path")
		if err != nil {
			return entry{}, "", err
		}
		if err := checkAbsolutePath(path); err != nil {
			return entry{}, "", err
		}
		dependency.State = stateLocal
	case "checkout", "sourceControlCheckout":
		if err := readCheckout(state, &dependency, result); err != nil {
			return entry{}, "", err
		}
		dependency.State = stateCheckout
	case "registryDownload":
		registryVersion, err := requiredString(state, "version")
		if err != nil {
			return entry{}, "", err
		}
		if err := readVersion(registryVersion, &dependency, result); err != nil {
			return entry{}, "", err
		}
		// Only the version 7 decoder reads scmUrl, and versions 5 and 6 ignore it.
		if version == 7 {
			if _, _, err := optionalString(state, "scmUrl"); err != nil {
				return entry{}, "", err
			}
		}
		dependency.State = stateRegistryDownload
	case "edited":
		// The decoder reads path with decode rather than decodeIfPresent, so the key must be there,
		// null or an absolute path.
		path, present := state["path"]
		if !present {
			return entry{}, "", errMalformed
		}
		if !isNull(path) {
			text, err := requiredString(state, "path")
			if err != nil {
				return entry{}, "", err
			}
			if err := checkAbsolutePath(text); err != nil {
				return entry{}, "", err
			}
		}
		dependency.State = stateEdited
	case "custom":
		customVersion, err := requiredString(state, "version")
		if err != nil {
			return entry{}, "", err
		}
		path, err := requiredString(state, "path")
		if err != nil {
			return entry{}, "", err
		}
		if err := checkAbsolutePath(path); err != nil {
			return entry{}, "", err
		}
		if err := readVersion(customVersion, &dependency, result); err != nil {
			return entry{}, "", err
		}
		dependency.State = stateCustom
	default:
		return entry{}, "", errMalformed
	}
	return dependency, identityKey, nil
}

// readCheckout reads a checkout's checkoutState as CheckoutState's initializer does: a branch,
// then a version, then the revision alone. The revision is always there.
func readCheckout(state object, target *entry, result *parseResult) error {
	checkout, err := requiredObject(state, "checkoutState")
	if err != nil {
		return err
	}
	revision, err := requiredString(checkout, "revision")
	if err != nil {
		return err
	}
	branch, hasBranch, err := optionalString(checkout, "branch")
	if err != nil {
		return err
	}
	version, hasVersion, err := optionalString(checkout, "version")
	if err != nil {
		return err
	}
	switch {
	case hasBranch:
		readBranch(branch, target, result)
	case hasVersion:
		if err := readVersion(version, target, result); err != nil {
			return err
		}
	}
	readRevision(revision, target, result)
	return nil
}

// readArtifact reads one artifact. artifactKey is its identity lowercased and its target name,
// which SwiftPM refuses two artifacts sharing. A non-ASCII target name is errUnsupported, since
// Swift compares two by canonical equivalence, which this table does not model.
func readArtifact(raw []byte, version int, result *parseResult) (artifact entry, artifactKey pairKey,
	err error) {
	members, ok := objectOf(raw)
	if !ok {
		return entry{}, pairKey{}, errMalformed
	}
	identityKey, err := readPackageRef(members, &artifact, true, result)
	if err != nil {
		return entry{}, pairKey{}, err
	}
	target, err := requiredString(members, "targetName")
	if err != nil {
		return entry{}, pairKey{}, err
	}
	if !asciiOnly(target) {
		// ManagedArtifacts compares target names as Swift strings, by canonical equivalence.
		return entry{}, pairKey{}, errUnsupported
	}
	source, err := requiredObject(members, "source")
	if err != nil {
		return entry{}, pairKey{}, err
	}
	path, err := requiredString(members, "path")
	if err != nil {
		return entry{}, pairKey{}, err
	}
	if err := checkAbsolutePath(path); err != nil {
		return entry{}, pairKey{}, err
	}
	sourceType, err := requiredString(source, "type")
	if err != nil {
		return entry{}, pairKey{}, err
	}
	checksum, hasChecksum := "", false
	switch sourceType {
	case "local":
		if checksum, hasChecksum, err = optionalString(source, "checksum"); err != nil {
			return entry{}, pairKey{}, err
		}
		if artifact.Identity != "" {
			artifact.Kind = kindLocal
		}
	case "remote":
		url, err := requiredString(source, "url")
		if err != nil {
			return entry{}, pairKey{}, err
		}
		if checksum, err = requiredString(source, "checksum"); err != nil {
			return entry{}, pairKey{}, err
		}
		hasChecksum = true
		if artifact.Identity != "" {
			artifact.Kind = kindRemote
			readHost(url, &artifact, result)
		}
	default:
		return entry{}, pairKey{}, errMalformed
	}
	switch version {
	case 5:
		kind, read := kindForPath(path)
		if read {
			artifact.ArtifactKind = kind
		} else {
			result.DroppedValues++
		}
	case 6:
		if err := readKindName(members, &artifact); err != nil {
			return entry{}, pairKey{}, err
		}
	default:
		if err := readKindV7(members, &artifact, result); err != nil {
			return entry{}, pairKey{}, err
		}
	}
	artifactKey = pairKey{identityKey, target}
	if artifact.Identity == "" {
		return entry{}, artifactKey, nil
	}
	if valid(target, targetRe) {
		artifact.ArtifactTarget = target
	} else {
		result.DroppedValues++
	}
	if hasChecksum {
		if valid(checksum, checksumRe) {
			artifact.ArtifactChecksum = checksum
		} else {
			result.DroppedValues++
		}
	}
	return artifact, artifactKey, nil
}

// kindForPath is a version 5 artifact's kind, which the file does not record and SwiftPM takes
// from its path's extension (BinaryModule.Kind.forPath in Workspace+State.swift): xcframework,
// artifactbundle or unknown, compared exactly, each naming its case, and any other is unknown.
// The extension is the text after the last `.` in the last component, when that `.` is neither
// the component's first character nor its last (suffix in Sources/TSCBasic/Path.swift in
// swift-tools-support-core at swift-6.4.4-RELEASE). It reports false for a path AbsolutePath
// normalizes first, one with an empty, `.` or `..` component or a trailing `/`, and for any path
// on Windows, where the path rules differ, so the kind is not reported.
func kindForPath(path string) (string, bool) {
	if windowsPaths || strings.Contains(path, "//") || strings.Contains(path, "/./") ||
		strings.Contains(path, "/../") || strings.HasSuffix(path, "/") ||
		strings.HasSuffix(path, "/.") || strings.HasSuffix(path, "/..") {
		return "", false
	}
	component := path[strings.LastIndexByte(path, '/')+1:]
	dot := strings.LastIndexByte(component, '.')
	if dot <= 0 || dot == len(component)-1 {
		return artifactUnknown, true
	}
	switch component[dot+1:] {
	case "xcframework":
		return artifactXCFramework, true
	case "artifactbundle":
		return artifactArchive, true
	}
	return artifactUnknown, true
}

// readKindName reads an artifact's kind written as a string, as version 6 writes it and SwiftPM 6.1
// writes version 7.
func readKindName(members object, target *entry) error {
	kind, err := requiredString(members, "kind")
	if err != nil {
		return err
	}
	switch kind {
	case "xcframework":
		target.ArtifactKind = artifactXCFramework
	case "artifactsArchive":
		target.ArtifactKind = artifactArchive
	case "unknown":
		target.ArtifactKind = artifactUnknown
	default:
		return errMalformed
	}
	return nil
}

// readKindV7 reads a version 7 artifact's kind. SwiftPM 6.1 writes and reads it as a string
// (V7.Artifact.Kind in Workspace+State.swift at swift-6.1-RELEASE), and SwiftPM 6.2 and later as the
// object Swift's synthesized enum coding writes, with no new file version. Each refuses the other's
// form, so 6.2 and later discard a file 6.1 wrote at the next resolve, and no SwiftPM reads a file
// with both, which parseState refuses. The object has one key naming the case: {"xcframework":{}},
// {"artifactsArchive":{}}, {"unknown":{}}, or {"typedArtifactsArchive":{"_0":[types]}}. The decoder
// counts only the keys that name a case (KeyedContainer.allKeys in
// Sources/FoundationEssentials/JSON/JSONDecoder.swift in swift-foundation at swift-6.4.4-RELEASE) and
// refuses an object with none or more than one (lib/Sema/DerivedConformance/DerivedConformanceCodable.cpp
// in swift at the same tag), so such a file is malformed. It reads a case beside a key that names
// none, a form SwiftPM does not write, and this table does not. Types are not reported, and are
// counted, when there are more than maxArtifactTypes or one is not ASCII.
func readKindV7(members object, target *entry, result *parseResult) error {
	if raw := members["kind"]; len(raw) > 0 && raw[0] == '"' {
		result.stringKinds = true
		return readKindName(members, target)
	}
	kind, err := requiredObject(members, "kind")
	if err != nil {
		return err
	}
	result.objectKinds = true
	cases := 0
	for name := range kind {
		if artifactKindCases[name] {
			cases++
		}
	}
	switch {
	case cases != 1:
		return errMalformed
	case len(kind) != 1:
		return errUnsupported
	}
	for name, raw := range kind {
		payload, ok := objectOf(raw)
		if !ok {
			return errMalformed
		}
		switch name {
		case "xcframework":
			target.ArtifactKind = artifactXCFramework
		case "artifactsArchive":
			target.ArtifactKind = artifactArchive
		case "unknown":
			target.ArtifactKind = artifactUnknown
		case "typedArtifactsArchive":
			target.ArtifactKind = artifactArchive
			var types []string
			var failure error
			nonASCII := false
			isArray := elements(payload["_0"], func(element []byte) bool {
				value, err := requiredString(object{"type": element}, "type")
				if err != nil {
					failure = err
					return false
				}
				// ArtifactType(rawValue:) compares as Swift strings, by canonical equivalence, so
				// a non-ASCII value such as swiftSD followed by the Kelvin sign is swiftSDK.
				nonASCII = nonASCII || !asciiOnly(value)
				if artifactTypes[value] && len(types) <= maxArtifactTypes {
					types = append(types, value)
				}
				return true
			})
			if !isArray || failure != nil {
				return errMalformed
			}
			if nonASCII || len(types) > maxArtifactTypes {
				result.DroppedValues++
				break
			}
			target.ArtifactTypes = strings.Join(types, ",")
		}
	}
	return nil
}
