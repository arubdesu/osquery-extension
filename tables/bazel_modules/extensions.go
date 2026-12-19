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
//   - From Bazel 8.9.0, which writes lockFileVersion 28, isValidLockfile ignores the lock file's
//     content when moduleExtensions is missing or null, an extension's generatedRepoSpecs is
//     null, or a repo spec has no repoRuleId.
//
// The table models a narrow form of each and lists nothing from a file outside it: a canonical
// label of letters, digits and _.+- path segments, whose repo name RepositoryName.validate
// accepts in every Bazel that writes the version, with no isolation key and no main repo ID
// written both with and without @@, factors written as
// ModuleExtensionEvalFactors.toString writes them, each with an object that has bzlTransitiveDigest
// and usagesDigest in the Base64 form Bazel writes, and, for lockFileVersion 28, a
// generatedRepoSpecs object in every extension and, in every repo spec, a repoRuleId that is a
// rule's name, after a label in the same form and % for a rule a .bzl file defines.

// canonicalLabelPattern is a canonical label of letters, digits and _.+- path segments, with the
// repo name, which can be empty, as its group when there is one.
const canonicalLabelPattern = `(?:@@([A-Za-z0-9_.+~-]*))?//` +
	`(?:[A-Za-z0-9_][A-Za-z0-9_.+-]*(?:/[A-Za-z0-9_][A-Za-z0-9_.+-]*)*)?` +
	`:[A-Za-z0-9_][A-Za-z0-9_.+-]*(?:/[A-Za-z0-9_][A-Za-z0-9_.+-]*)*`

var (
	// extensionIDRe is a canonical label, @@<repo>//<package>:<target> or //<package>:<target>,
	// then % and the extension's name, and repoRuleIDRe is a rule's name, after a canonical label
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

// modeledExtensionID reports whether id is an extension ID in the modeled form for the lock file
// version, and returns the label's main repo form, the ID without a leading @@, when its repo is
// the main repo, which Label.parseCanonical reads the same with or without @@.
func modeledExtensionID(id string, version int) (mainID string, ok bool) {
	repo, ok := labelRepo(extensionIDRe, id, version)
	if !ok {
		return "", false
	}
	if repo == "" {
		return strings.TrimPrefix(id, "@@"), true
	}
	return "", true
}

// repoSpecsCheckedVersion is the lock file version whose readers ignore a file with no repo specs
// (isValidLockfile), and firstRepoRuleIDVersion the first whose readers, Bazel 8.0.0rc3 and later,
// read each repo spec's repoRuleId with REPO_RULE_ID_TYPE_ADAPTER, which fails the read on a label
// it refuses. Bazel 8.0.0rc1 and rc2, which write 12, and Bazel 7 read bzlFile and ruleClassName.
const (
	repoSpecsCheckedVersion = 28
	firstRepoRuleIDVersion  = 16
)

// modeledExtensions reports whether moduleExtensions is in the form this table models for the
// lock file version. raw is valid JSON, or nil when the member is missing.
func modeledExtensions(raw json.RawMessage, version int) bool {
	if raw == nil {
		return false
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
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

// factsVersionsVersion is the lock file version whose readers have factsVersions, Bazel 8.8.0 and
// later, and factsVersionRe is an int as Gson writes one.
const factsVersionsVersion = 28

var factsVersionRe = regexp.MustCompile(`^(?:0|-?[1-9][0-9]{0,9})$`)

// modeledFactsVersions reports whether factsVersions, which Gson reads in lock file version 28
// as an ImmutableMap of extension ID to Integer (BazelLockFileValue.java at 9.3.3) and fails the
// whole read on a key or value it refuses, is missing or an object of extension IDs in the
// modeled form, each with an integer that fits an int. raw is valid JSON, or nil when the member
// is missing. Other versions' readers have no such field and skip it.
func modeledFactsVersions(raw json.RawMessage, version int) bool {
	if raw == nil || version != factsVersionsVersion {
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
// fact object included, as MAX_FACTS_DEPTH is 7 and the fact object itself starts at 7.
const (
	firstFactsVersion = 22
	maxFactsDepth     = 8
)

// modeledFacts reports whether facts, which Gson reads from lock file version 22 or 24 on as an
// ImmutableMap of extension ID to Facts (BazelLockFileValue.java at 9.3.3) and fails the whole
// read on a key it refuses or a value FactsAdapter refuses, is missing or an object of extension
// IDs in the modeled form, each with an object, as Facts.validateAndCreate casts the value to a
// dict, with no value nested in more than maxFactsDepth containers. raw is valid JSON, or nil when
// the member is missing. The scalars in a fact are not checked. Earlier versions' readers have no
// such field and skip it.
func modeledFacts(raw json.RawMessage, version int) bool {
	if raw == nil || version < firstFactsVersion {
		return true
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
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
			if depth >= maxFactsDepth || (depth == 0 && token != json.Delim('{')) {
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
// with both digests in the form Base64.getEncoder writes, as BYTE_ARRAY_TYPE_ADAPTER decodes them
// with Base64.getDecoder, which refuses other text, and, in version 28, a generatedRepoSpecs
// object, and from version 16 one whose every repo spec has a repoRuleId in repoRuleIDRe.
func modeledExtension(decoder *json.Decoder, version int) bool {
	found, digests := false, 0
	ok := eachMember(decoder, func(key string) bool {
		switch {
		case key == "bzlTransitiveDigest" || key == "usagesDigest":
			digests++
			token, err := decoder.Token()
			text, isString := token.(string)
			return err == nil && isString && base64DigestRe.MatchString(text)
		case key != "generatedRepoSpecs" || version < firstRepoRuleIDVersion:
			return skipValue(decoder)
		}
		found = true
		return eachMember(decoder, func(string) bool {
			ruleID := false
			ok := eachMember(decoder, func(key string) bool {
				if key != "repoRuleId" {
					return skipValue(decoder)
				}
				// REPO_RULE_ID_TYPE_ADAPTER reads the text before the first % with
				// Label.parseCanonicalUnchecked, which throws on a label it refuses.
				token, err := decoder.Token()
				text, isString := token.(string)
				if err != nil || !isString {
					return false
				}
				_, ruleID = labelRepo(repoRuleIDRe, text, version)
				return ruleID
			})
			return ok && ruleID
		})
	})
	// A key twice makes the file malformed, so two digests are one of each.
	return ok && digests == 2 && (found || version != repoSpecsCheckedVersion)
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
	depth := 0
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
