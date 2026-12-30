package swift_packages

import (
	"errors"
	"strconv"
	"strings"
)

// Package.resolved is read as ResolvedPackagesStorage.load in
// Sources/PackageGraph/ResolvedPackagesStore.swift at swift-6.4.4-RELEASE reads it. SwiftPM
// writes version 3 for a tools version after 5.9, 2 for 5.6 to 5.9 and 1 before that, and refuses
// any other version. Version 1 nests pins under object.pins, each with package (optional),
// repositoryURL and state (revision, optional branch and version). Versions 2 and 3 have a
// top-level pins array, each pin with identity, kind (localSourceControl, remoteSourceControl or
// registry), location, optional originalLocation and state (optional version, branch and
// revision), and version 3 adds an optional originHash. Two pins with one identity, compared
// without regard to case, are refused. A version 1 pin's identity comes from its location after
// mirrors are applied (ResolvedPackage's V1.Pin initializer), so two version 1 pins with one
// identity derived from the recorded locations are not read. A localSourceControl pin's location is
// an absolute path, or, when a dependency mirror gave the path, the location the mirror replaces,
// such as an https URL: V2.Pin's initializer writes mirrors.original(for:) with the mirrored
// package's kind, and ResolvedPackage's applies mirrors.effective(for:) before AbsolutePath reads it.

// The kinds a version 2 or 3 pin and a workspace state's package reference record, as SwiftPM
// writes them.
const (
	refLocalSourceControl  = "localSourceControl"
	refRemoteSourceControl = "remoteSourceControl"
	refRegistry            = "registry"
	refFileSystem          = "fileSystem"
	refRoot                = "root"
)

// The resolved_kind column's values.
const (
	kindRemote   = "remote"
	kindLocal    = "local"
	kindRegistry = "registry"
)

// parseResolved reads a Package.resolved. A file SwiftPM refuses is malformed, a version it does
// not read or this table does not is unsupported, and a document outside the narrow JSON form is
// formUnsupported. Each is read as a whole or not at all.
func parseResolved(data []byte) parseResult {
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
	result := parseResult{FileVersion: strconv.Itoa(version)}
	var pins []byte
	switch version {
	case 1:
		container, err := requiredObject(top, "object")
		if err != nil {
			return refusal(err)
		}
		pins = container["pins"]
	case 2, 3:
		if version == 3 {
			if _, _, err := optionalString(top, "originHash"); err != nil {
				return refusal(err)
			}
		}
		pins = top["pins"]
	default:
		return parseResult{Unsupported: true}
	}
	seen := make(map[string]struct{})
	var failure error
	isArray := elements(pins, func(raw []byte) bool {
		var pin entry
		var identityKey string
		values, unchecked := result.DroppedValues, result.UncheckedValues
		if version == 1 {
			pin, identityKey, failure = readPinV1(raw, &result)
		} else {
			pin, identityKey, failure = readPinV2(raw, &result)
		}
		if failure != nil {
			return false
		}
		if _, duplicate := seen[identityKey]; duplicate {
			failure = errMalformed
			if version == 1 {
				// SwiftPM derives a version 1 identity from the location a mirror gives, which
				// this table does not read, so two pins may be distinct to SwiftPM.
				failure = errUnsupported
			}
			return false
		}
		seen[identityKey] = struct{}{}
		if pin.Identity == "" {
			// A pin not listed has no values reported, so its values are not counted.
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
		pin.Source = sourceResolved
		pin.FileVersion = result.FileVersion
		result.Entries = append(result.Entries, pin)
		return true
	})
	if !isArray {
		return parseResult{Malformed: true}
	}
	if failure != nil {
		return refusal(failure)
	}
	return result
}

// refusal is the result for a file read as a whole or not at all.
func refusal(err error) parseResult {
	if errors.Is(err, errUnsupported) {
		return parseResult{FormUnsupported: true}
	}
	return parseResult{Malformed: true}
}

// readPinV1 reads one version 1 pin. Its identity is derived from repositoryURL, as SwiftPM
// derives it, and identityKey is that identity lowercased, which SwiftPM compares pins by. A pin
// whose identity this table does not report is returned with no identity.
func readPinV1(raw []byte, result *parseResult) (pin entry, identityKey string, err error) {
	members, ok := objectOf(raw)
	if !ok {
		return entry{}, "", errMalformed
	}
	name, hasName, err := optionalString(members, "package")
	if err != nil {
		return entry{}, "", err
	}
	location, err := requiredString(members, "repositoryURL")
	if err != nil {
		return entry{}, "", err
	}
	state, err := requiredObject(members, "state")
	if err != nil {
		return entry{}, "", err
	}
	revision, err := requiredString(state, "revision")
	if err != nil {
		return entry{}, "", err
	}
	if err := readPinState(state, revision, true, &pin, result); err != nil {
		return entry{}, "", err
	}
	identity, derived := derivedIdentity(location)
	if !derived {
		// A location that is not ASCII, whose identity Swift lowercases by Unicode rules, so two
		// such pins may or may not be one identity to SwiftPM, or one on Windows with a `\`.
		return entry{}, "", errUnsupported
	}
	identityKey = identity
	// SwiftPM reads the location as a local path when AbsolutePath(validating:) reads it.
	switch err := checkAbsolutePath(location); {
	case err == nil:
		pin.Kind = kindLocal
	case errors.Is(err, errUnsupported):
		return entry{}, "", err
	default:
		pin.Kind = kindRemote
		readHost(location, &pin, result)
	}
	if hasName {
		if valid(name, nameRe) {
			pin.Name = name
		} else {
			result.DroppedValues++
		}
	}
	if !valid(identity, identityRe) {
		return entry{}, identityKey, nil
	}
	pin.Identity = identity
	return pin, identityKey, nil
}

// readPinV2 reads one version 2 or 3 pin.
func readPinV2(raw []byte, result *parseResult) (pin entry, identityKey string, err error) {
	members, ok := objectOf(raw)
	if !ok {
		return entry{}, "", errMalformed
	}
	identity, err := requiredString(members, "identity")
	if err != nil {
		return entry{}, "", err
	}
	kind, err := requiredString(members, "kind")
	if err != nil {
		return entry{}, "", err
	}
	location, err := requiredString(members, "location")
	if err != nil {
		return entry{}, "", err
	}
	if _, _, err := optionalString(members, "originalLocation"); err != nil {
		return entry{}, "", err
	}
	state, err := requiredObject(members, "state")
	if err != nil {
		return entry{}, "", err
	}
	revision, hasRevision, err := optionalString(state, "revision")
	if err != nil {
		return entry{}, "", err
	}
	if err := readPinState(state, revision, hasRevision, &pin, result); err != nil {
		return entry{}, "", err
	}
	switch kind {
	case refLocalSourceControl:
		switch err := checkAbsolutePath(location); {
		case errors.Is(err, errUnsupported):
			return entry{}, "", err
		case err != nil:
			// SwiftPM reads the pin only where a dependency mirror gives a path for this location,
			// as on the host that wrote it.
			result.UncheckedValues++
		}
		pin.Kind = kindLocal
	case refRemoteSourceControl:
		pin.Kind = kindRemote
		readHost(location, &pin, result)
	case refRegistry:
		// SwiftPM writes an empty location for a registry pin and reads none.
		pin.Kind = kindRegistry
	default:
		return entry{}, "", errMalformed
	}
	if !asciiOnly(identity) {
		return entry{}, "", errUnsupported
	}
	identityKey = strings.ToLower(identity)
	if !valid(identity, identityRe) {
		return entry{}, identityKey, nil
	}
	pin.Identity = identity
	return pin, identityKey, nil
}

// readPinState reads a pin's state, as ResolutionState's initializers do: a version, with the
// revision when there is one, then a branch, which needs a revision, then a revision alone. A
// state with none of these, or a version Version(versionString:) refuses, is refused.
func readPinState(state object, revision string, hasRevision bool, pin *entry,
	result *parseResult) error {
	version, hasVersion, err := optionalString(state, "version")
	if err != nil {
		return err
	}
	branch, hasBranch, err := optionalString(state, "branch")
	if err != nil {
		return err
	}
	switch {
	case hasVersion:
		if err := readVersion(version, pin, result); err != nil {
			return err
		}
	case hasBranch && hasRevision:
		readBranch(branch, pin, result)
	case !hasRevision:
		return errMalformed
	}
	if hasRevision {
		readRevision(revision, pin, result)
	}
	return nil
}

// readVersion keeps a version SwiftPM reads and writes back as it is, counts one it reads that
// is not reported, and refuses one it refuses.
func readVersion(version string, target *entry, result *parseResult) error {
	switch checkVersion(version) {
	case versionReported:
		target.Version = version
	case versionNotReported:
		result.DroppedValues++
	default:
		return errMalformed
	}
	return nil
}

// readBranch keeps a branch name in its grammar and counts one that is not.
func readBranch(branch string, target *entry, result *parseResult) {
	if valid(branch, branchRe) {
		target.Branch = branch
		return
	}
	result.DroppedValues++
}

// readRevision keeps a revision in its grammar and counts one that is not. SwiftPM reads a
// revision as any string.
func readRevision(revision string, target *entry, result *parseResult) {
	if valid(revision, revisionRe) {
		target.Revision = revision
		return
	}
	result.DroppedValues++
}

// readHost keeps the host of a remote location, and counts a location it drops or does not read.
func readHost(location string, target *entry, result *parseResult) {
	host, verdict := locationHost(location)
	switch verdict {
	case hostRead:
		target.Host = host
	case hostDropped:
		result.DroppedValues++
	default:
		result.UncheckedValues++
	}
}

// asciiOnly reports whether a string is ASCII, so lowercasing it is the same in Swift and Go.
func asciiOnly(text string) bool {
	for _, char := range []byte(text) {
		if char >= 0x80 {
			return false
		}
	}
	return true
}
