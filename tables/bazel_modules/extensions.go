package bazel_modules

import (
	"bytes"
	"encoding/json"
	"regexp"
	"strconv"
	"strings"
)

// moduleExtensions is read only to decide whether Bazel uses the lock file, and nothing in it is
// reported (BazelLockFileFunction.java and GsonTypeAdapterUtil.java at 9.3.3):
//
//   - Gson reads each extension ID as <label>%<name>, with an optional %<isolation key>, and
//     fails the whole read on a label Label.parseCanonical refuses
//     (MODULE_EXTENSION_ID_TYPE_ADAPTER). Each key under an ID is the os and arch the extension
//     was evaluated for, general for neither, which ModuleExtensionEvalFactors.parse reads, and
//     two keys it reads as the same factors are one map key twice.
//   - A missing or null moduleExtensions is an empty map, as BazelLockFileValue's builder sets
//     one and its type adapter skips a null member, so isValidLockfile accepts it.
//   - From Bazel 8.8.0, which writes lockFileVersion 28, isValidLockfile ignores the lock file's
//     content when an extension's generatedRepoSpecs is null or a repo spec has no repoRuleId.
//
// The table models a narrow form of each and lists nothing from a file outside it: a canonical
// label of letters, digits and _.+- path segments, none of only dots, whose repo name RepositoryName.validate
// accepts in every Bazel that writes the version, with no isolation key or one in the form
// modeledIsolationKey reads, and no main repo ID written both with and without @@, factors written as
// ModuleExtensionEvalFactors.toString writes them, each with an object that has every member the
// version's LockFileModuleExtension requires: bzlTransitiveDigest and usagesDigest in the Base64
// form Bazel writes, a generatedRepoSpecs object whose every repo spec has the members its
// RepoSpec requires, from version 16 a repoRuleId that is a rule's name, after a label in the same
// form and % for a rule a .bzl file defines, which from version 26 it always is, and the recorded inputs as the containers Gson reads.
// The contents of the recorded inputs, attributes and moduleExtensionMetadata are not checked.

// labelPathPattern is a package path, or a target name, of letters, digits and _.+- segments, each
// with a character other than a dot, as in .github or ..x. LabelValidator.validatePackageName
// (LabelValidator.java, the same rule at 7.2.0 and 10.0.0rc5) refuses a package segment of only dots,
// and validateTargetName a target segment that is . or .., apart from a last one that is ., which is
// left out here with the other target segments of only dots.
const labelPathPattern = labelSegmentPattern + `(?:/` + labelSegmentPattern + `)*`

const labelSegmentPattern = `[.]*[A-Za-z0-9_+-][A-Za-z0-9_.+-]*`

// canonicalLabelPattern is a canonical label whose package, which can be empty, and target are in
// labelPathPattern, with the repo name, which can be empty, as its group when there is one.
const canonicalLabelPattern = `(?:@@([A-Za-z0-9_.+~-]*))?//(?:` + labelPathPattern + `)?:` + labelPathPattern

var (
	// extensionIDRe is a canonical label, @@<repo>//<package>:<target> or //<package>:<target>,
	// then % and the extension's name, without an isolation key, and repoRuleIDRe is a rule's name, after a canonical label
	// and % for a rule a .bzl file defines. The first group of each is the repo name, which
	// validRepoName checks.
	extensionIDRe = regexp.MustCompile(`^` + canonicalLabelPattern + `%[A-Za-z_][A-Za-z0-9_]*$`)
	repoRuleIDRe  = regexp.MustCompile(`^(?:` + canonicalLabelPattern + `%)?[A-Za-z_][A-Za-z0-9_]*$`)
	// base64DigestRe is what Base64.getEncoder writes: groups of four, the last padded with =.
	base64DigestRe = regexp.MustCompile(`^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$`)
	// extensionFactorsRe is what ModuleExtensionEvalFactors.toString writes.
	extensionFactorsRe = regexp.MustCompile(
		`^(?:general|os:[A-Za-z0-9_]+|arch:[A-Za-z0-9_]+|os:[A-Za-z0-9_]+,arch:[A-Za-z0-9_]+)$`)
	// tildeRepoNameRe is RepositoryName.VALID_REPO_NAME at Bazel 7.2.0, without the + that 7.4.1
	// adds, as both write lock file version 11, and plusRepoNameRe is the one at 8.0.0rc1 and
	// later, which has no ~. Java's \w matches ASCII only.
	tildeRepoNameRe = regexp.MustCompile(`^(?:[A-Za-z0-9_.-][A-Za-z0-9_.~-]*)?$`)
	plusRepoNameRe  = regexp.MustCompile(`^[A-Za-z0-9_.+-]*$`)
)

// The lock file versions whose Bazel's repo names allow ~, 11 and 13, which Bazel 7 writes, and +,
// 12, which Bazel 8.0.0rc1 and rc2 write, and Bazel 7.4 with --incompatible_use_plus_in_repo_names,
// 14, which Bazel 7.5 to 7.7 write with that flag (BazelLockFileModule writes LOCK_FILE_VERSION + 1
// when the repo name separator is +), and 16 and later, which Bazel 8.0.0rc3 and later write. A
// version between them, 15, is read with neither.
const (
	lastTildeRepoNameVersion = 13
	plusRepoNameRcVersion    = 12
	plusRepoNameFlagVersion  = 14
	firstPlusRepoNameVersion = 16
)

// validRepoName reports whether RepositoryName.validate accepts name in each Bazel that writes
// the lock file version: never . or .., and ~ or + as the patterns above allow.
func validRepoName(name string, version int) bool {
	switch {
	case name == "." || name == "..":
		return false
	case version == plusRepoNameRcVersion || version == plusRepoNameFlagVersion ||
		version >= firstPlusRepoNameVersion:
		return plusRepoNameRe.MatchString(name)
	case version <= lastTildeRepoNameVersion:
		return tildeRepoNameRe.MatchString(name)
	}
	return !strings.ContainsAny(name, "~+") && plusRepoNameRe.MatchString(name)
}

// labelRepo reports whether text matches pattern, whose first group is a label's repo name, with
// a repo name validRepoName accepts, and returns that name, empty for the main repo or no label.
func labelRepo(pattern *regexp.Regexp, text string, version int) (string, bool) {
	match := pattern.FindStringSubmatchIndex(text)
	if match == nil {
		return "", false
	}
	repo := ""
	if match[2] >= 0 {
		repo = text[match[2]:match[3]]
	}
	return repo, validRepoName(repo, version)
}

// isolationKeyRe is the isolation key Bazel writes for a use_extension with isolate = True: the
// module that has it, <root> or, for a module with a non-registry override, <name>@_, then the
// separator, its group, then the name the usage is exported as, a Starlark identifier. A module with
// a version, which ModuleKey.fromString also reads, is not modeled.
var isolationKeyRe = regexp.MustCompile(
	`^(?:<root>|[a-z](?:[a-z0-9._-]*[a-z0-9])?@_)([~+])[A-Za-z_][A-Za-z0-9_]*$`)

// modeledIsolationKey reports whether key is an isolation key in isolationKeyRe that
// IsolationKey.fromString reads in each Bazel that writes the lock file version
// (ModuleExtensionId.java at 7.2.0, 7.4.1, 7.5.0, 7.7.3, 8.0.0rc1 to rc3, 8.0.0, 8.1.1, 8.9.0, 9.0.0,
// 9.4.0, 10.0.0rc5 and 11.0.0-pre.20261206.2). Bazel 7, which writes 11, 13 and 14, splits it at ~
// whatever --incompatible_use_plus_in_repo_names says, and Bazel 8.0.0rc3 and later, which write 16
// and later, at +. Version 12 has writers of both kinds, Bazel 7.4 with that flag and 8.0.0rc1 and
// rc2, and 15 no writer, so a key in either is not modeled.
func modeledIsolationKey(key string, version int) bool {
	match := isolationKeyRe.FindStringSubmatch(key)
	switch {
	case match == nil || version == plusRepoNameRcVersion:
		return false
	case version <= plusRepoNameFlagVersion:
		return match[1] == "~"
	case version >= firstPlusRepoNameVersion:
		return match[1] == "+"
	}
	return false
}

// modeledExtensionID reports whether id is an extension ID in the modeled form for the lock file
// version, and returns the label's main repo form, the ID without a leading @@, when its repo is
// the main repo, which Label.parseCanonical reads the same with or without @@. An isolation key is
// part of the ID, so one extension with a key and without is two IDs.
func modeledExtensionID(id string, version int) (mainID string, ok bool) {
	plain := id
	_, name, _ := strings.Cut(id, "%")
	if _, key, isolated := strings.Cut(name, "%"); isolated {
		if !modeledIsolationKey(key, version) {
			return "", false
		}
		plain = id[:len(id)-len(key)-1]
	}
	repo, ok := labelRepo(extensionIDRe, plain, version)
	if !ok {
		return "", false
	}
	if repo == "" {
		return strings.TrimPrefix(id, "@@"), true
	}
	return "", true
}

// firstRepoRuleIDVersion is the first lock file version whose readers, Bazel 8.0.0rc3 and later,
// read a repo spec as a RepoSpec record of repoRuleId and attributes, and read repoRuleId with
// REPO_RULE_ID_TYPE_ADAPTER, which fails the read on a label it refuses. Bazel 8.0.0rc1 and rc2,
// which write 12, and Bazel 7 read an AutoValue RepoSpec of bzlFile, which can be null,
// ruleClassName and attributes, and fail the read on a missing or null ruleClassName or attributes.
const firstRepoRuleIDVersion = 16

// firstLabeledRuleIDVersion is the first lock file version a Bazel with no native repository rules
// writes: Bazel 9.0.0 writes 26, and 9.1.0 and later write 28, as 8.8 and 8.9 do. Bazel 9's
// RepoRuleId always has a label, which its toString dereferences, and REPO_RULE_ID_TYPE_ADAPTER
// reads a rule ID with no % with a null label, while 8.8 and 8.9 read it as a native rule
// (RepoRuleId.java at 8.9.0 and 9.3.3). So from this version a rule ID with no % is not modeled.
const firstLabeledRuleIDVersion = 26

// firstRecordedInputsVersion is the first lock file version whose LockFileModuleExtension has
// recordedInputs, as Bazel 8.8.0 and later and 9.0.0 and later write, and inputMapsVersion the last
// whose one has recordedFileInputs, recordedDirentsInputs and envVariables, Bazel 8.7 and earlier.
// No release writes 25 or 27, unwrittenVersion, so whose fields a record in those has is not known.
const (
	inputMapsVersion           = 24
	firstRecordedInputsVersion = 26
	unwrittenVersion           = 27
)

// recordFields are the members LockFileModuleExtension requires in a lock file version besides
// the digests and generatedRepoSpecs, each with the JSON delimiter its value starts with, and
// optional is the one with a builder default that is checked when present. Their contents are not
// checked, and a null optional one is skipped as missing, as LockFileModuleExtension's type adapter
// skips a null member and its builder sets an empty table. ok is false for a version whose fields
// are not known.
func recordFields(version int) (required map[string]json.Delim, optional map[string]json.Delim, ok bool) {
	switch {
	case version <= inputMapsVersion:
		return map[string]json.Delim{"recordedFileInputs": '{', "recordedDirentsInputs": '{', "envVariables": '{'},
			map[string]json.Delim{"recordedRepoMappingEntries": '['}, true
	case version >= firstRecordedInputsVersion && version != unwrittenVersion:
		return map[string]json.Delim{"recordedInputs": '['}, nil, true
	}
	return nil, nil, false
}

// modeledExtensions reports whether moduleExtensions is in the form this table models for the
// lock file version. raw is valid JSON, or nil when the member is missing or null, which Bazel
// reads as an empty map.
func modeledExtensions(raw json.RawMessage, version int) bool {
	if raw == nil {
		return true
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	// Numbers are skipped as text, so one past a float64, which Bazel reads, is not an error.
	decoder.UseNumber()
	modeledID := extensionIDChecker(version)
	return eachMember(decoder, func(id string) bool {
		if !modeledID(id) {
			return false
		}
		return eachMember(decoder, func(factors string) bool {
			if !extensionFactorsRe.MatchString(factors) {
				return false
			}
			return modeledExtension(decoder, version)
		})
	})
}

// extensionIDChecker returns a function that reports whether each ID of one map is in the modeled
// form for the lock file version, and false for a main repo ID seen before, as //x:y.bzl%e and
// @@//x:y.bzl%e are one map key twice, which Gson's map adapter refuses.
func extensionIDChecker(version int) func(id string) bool {
	mainIDs := map[string]struct{}{}
	return func(id string) bool {
		mainID, ok := modeledExtensionID(id, version)
		if !ok {
			return false
		}
		if mainID != "" {
			if _, seen := mainIDs[mainID]; seen {
				return false
			}
			mainIDs[mainID] = struct{}{}
		}
		return true
	}
}

// firstFactsVersionsVersion is the first lock file version whose readers have factsVersions, Bazel
// 8.8.0 and later, and factsVersionRe is an int as Gson writes one.
const firstFactsVersionsVersion = 28

var factsVersionRe = regexp.MustCompile(`^(?:0|-?[1-9][0-9]{0,9})$`)

// modeledFactsVersions reports whether factsVersions, which Gson reads from lock file version 28 on
// as an ImmutableMap of extension ID to Integer (BazelLockFileValue.java at 9.3.3) and fails the
// whole read on a key or value it refuses, is missing or an object of extension IDs in the
// modeled form, each with an integer that fits an int. raw is valid JSON, or nil when the member
// is missing or null, which Bazel reads as an empty map. Earlier versions' readers have no such
// field and skip it.
func modeledFactsVersions(raw json.RawMessage, version int) bool {
	if raw == nil || version < firstFactsVersionsVersion {
		return true
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.UseNumber()
	modeledID := extensionIDChecker(version)
	return eachMember(decoder, func(id string) bool {
		if !modeledID(id) {
			return false
		}
		token, err := decoder.Token()
		number, isNumber := token.(json.Number)
		if err != nil || !isNumber || !factsVersionRe.MatchString(string(number)) {
			return false
		}
		_, err = strconv.ParseInt(string(number), 10, 32)
		return err == nil
	})
}

// firstFactsVersion is the first lock file version whose readers can have facts, Bazel's
// development builds from 2025-10-15 that write 22 and every release that writes 24 or later, and
// maxFactsDepth is the number of containers Facts.validateAndNormalize allows around a value, the
// fact object included: MAX_FACTS_DEPTH is 7, the fact object starts at 7, and a value below 0
// fails.
const (
	firstFactsVersion = 22
	maxFactsDepth     = 7
)

// modeledFacts reports whether facts, which Gson reads from lock file version 22 or 24 on as an
// ImmutableMap of extension ID to Facts (BazelLockFileValue.java at 9.3.3) and fails the whole
// read on a key it refuses or a value FactsAdapter refuses, is missing or an object of extension
// IDs in the modeled form, each with an object, as Facts.validateAndCreate casts the value to a
// dict, with no value nested in more than maxFactsDepth containers. raw is valid JSON, or nil when
// the member is missing or null, which Bazel reads as an empty map. The scalars in a fact are not checked. Earlier versions' readers have no
// such field and skip it.
func modeledFacts(raw json.RawMessage, version int) bool {
	if raw == nil || version < firstFactsVersion {
		return true
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	// Numbers are skipped as text, so one past a float64, which Bazel reads, is not an error.
	decoder.UseNumber()
	modeledID := extensionIDChecker(version)
	return eachMember(decoder, func(id string) bool {
		return modeledID(id) && factWithinDepth(decoder)
	})
}

// factWithinDepth reads one fact value from decoder and reports whether it is an object with no
// value nested in more than maxFactsDepth containers.
func factWithinDepth(decoder *json.Decoder) bool {
	depth := 0
	for {
		token, err := decoder.Token()
		if err != nil {
			return false
		}
		switch token {
		case json.Delim('}'), json.Delim(']'):
			depth--
		default:
			if depth > maxFactsDepth || (depth == 0 && token != json.Delim('{')) {
				return false
			}
			if token == json.Delim('{') || token == json.Delim('[') {
				depth++
			}
		}
		if depth == 0 {
			return true
		}
	}
}

// modeledExtension reads one extension's record, which Gson reads into a LockFileModuleExtension
// in every version and ImmutableMap.copyOf refuses when null, and reports whether it is an object
// with every member the version's LockFileModuleExtension requires, as its builder fails the read
// on a missing one and its setters on a null one: both digests in the form Base64.getEncoder
// writes, as BYTE_ARRAY_TYPE_ADAPTER decodes them with Base64.getDecoder, which refuses other
// text, a generatedRepoSpecs object of repo specs in the modeled form (modeledRepoSpec), and the
// recordFields members as the containers Gson reads them from.
func modeledExtension(decoder *json.Decoder, version int) bool {
	required, optional, known := recordFields(version)
	if !known {
		return false
	}
	found, digests, fields := false, 0, 0
	ok := eachMember(decoder, func(key string) bool {
		if delim, isRequired := required[key]; isRequired {
			fields++
			return containerValue(decoder, delim)
		}
		if delim, isOptional := optional[key]; isOptional {
			return optionalContainerValue(decoder, delim)
		}
		switch key {
		case "bzlTransitiveDigest", "usagesDigest":
			digests++
			token, err := decoder.Token()
			text, isString := token.(string)
			return err == nil && isString && base64DigestRe.MatchString(text)
		case "generatedRepoSpecs":
			found = true
			return eachMember(decoder, func(string) bool { return modeledRepoSpec(decoder, version) })
		}
		return skipValue(decoder)
	})
	// A key twice makes the file malformed, so two digests are one of each.
	return ok && digests == 2 && found && fields == len(required)
}

// modeledRepoSpec reads one repo spec and reports whether it is an object with an attributes
// object and, from firstRepoRuleIDVersion, a repoRuleId in repoRuleIDRe, with a label from
// firstLabeledRuleIDVersion, and before it a
// ruleClassName string and a bzlFile that is a string or null when there is one. The attributes'
// contents are not checked.
func modeledRepoSpec(decoder *json.Decoder, version int) bool {
	ruleID, attributes := false, false
	ok := eachMember(decoder, func(key string) bool {
		switch {
		case key == "attributes":
			// AttributeValuesAdapter reads the value with getAsJsonObject, which throws on
			// anything but an object.
			attributes = true
			return containerValue(decoder, '{')
		case key == "repoRuleId" && version >= firstRepoRuleIDVersion:
			// REPO_RULE_ID_TYPE_ADAPTER reads the text before the first % with
			// Label.parseCanonicalUnchecked, which throws on a label it refuses.
			token, err := decoder.Token()
			text, isString := token.(string)
			if err != nil || !isString {
				return false
			}
			if version >= firstLabeledRuleIDVersion && !strings.Contains(text, "%") {
				return false
			}
			_, ruleID = labelRepo(repoRuleIDRe, text, version)
			return ruleID
		case key == "ruleClassName" && version < firstRepoRuleIDVersion:
			token, err := decoder.Token()
			_, ruleID = token.(string)
			return err == nil && ruleID
		case key == "bzlFile" && version < firstRepoRuleIDVersion:
			token, err := decoder.Token()
			_, isString := token.(string)
			return err == nil && (isString || token == nil)
		}
		return skipValue(decoder)
	})
	return ok && ruleID && attributes
}

// containerValue reads one value from decoder and reports whether it is an object or array that
// starts with delim.
func containerValue(decoder *json.Decoder, delim json.Delim) bool {
	token, err := decoder.Token()
	return err == nil && token == delim && skipNested(decoder, 1)
}

// optionalContainerValue reads one value from decoder and reports whether it is null or an object
// or array that starts with delim.
func optionalContainerValue(decoder *json.Decoder, delim json.Delim) bool {
	token, err := decoder.Token()
	if err != nil {
		return false
	}
	return token == nil || (token == delim && skipNested(decoder, 1))
}

// eachMember reads an object from decoder, calling visit with each key while the decoder is at
// its value, which visit reads. It reports false when the next value is not an object or visit
// returns false.
func eachMember(decoder *json.Decoder, visit func(key string) bool) bool {
	if token, err := decoder.Token(); err != nil || token != json.Delim('{') {
		return false
	}
	for decoder.More() {
		token, err := decoder.Token()
		key, isKey := token.(string)
		if err != nil || !isKey || !visit(key) {
			return false
		}
	}
	token, err := decoder.Token()
	return err == nil && token == json.Delim('}')
}

// skipValue reads one value from decoder.
func skipValue(decoder *json.Decoder) bool {
	return skipNested(decoder, 0)
}

// skipNested reads tokens from decoder until depth open objects and arrays, and then one whole
// value when depth is 0, are closed.
func skipNested(decoder *json.Decoder, depth int) bool {
	for {
		token, err := decoder.Token()
		if err != nil {
			return false
		}
		switch token {
		case json.Delim('{'), json.Delim('['):
			depth++
		case json.Delim('}'), json.Delim(']'):
			depth--
		}
		if depth == 0 {
			return true
		}
	}
}
