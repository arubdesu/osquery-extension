package bazel_modules

import (
	"bytes"
	"encoding/json"
	"regexp"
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
// label of letters, digits and _.+- path segments, with no isolation key, factors written as
// ModuleExtensionEvalFactors.toString writes them, each with an object, and, for lockFileVersion 28, a
// generatedRepoSpecs object in every extension and a string repoRuleId in every repo spec.

var (
	// extensionIDRe is a canonical label, @@<repo>//<package>:<target> or //<package>:<target>,
	// then % and the extension's name.
	extensionIDRe = regexp.MustCompile(`^(?:@@[A-Za-z0-9_.+~-]*)?//` +
		`(?:[A-Za-z0-9_][A-Za-z0-9_.+-]*(?:/[A-Za-z0-9_][A-Za-z0-9_.+-]*)*)?` +
		`:[A-Za-z0-9_][A-Za-z0-9_.+-]*(?:/[A-Za-z0-9_][A-Za-z0-9_.+-]*)*` +
		`%[A-Za-z_][A-Za-z0-9_]*$`)
	// extensionFactorsRe is what ModuleExtensionEvalFactors.toString writes.
	extensionFactorsRe = regexp.MustCompile(
		`^(?:general|os:[A-Za-z0-9_]+|arch:[A-Za-z0-9_]+|os:[A-Za-z0-9_]+,arch:[A-Za-z0-9_]+)$`)
)

// repoSpecsCheckedVersion is the lock file version whose readers check the repo specs.
const repoSpecsCheckedVersion = 28

// modeledExtensions reports whether moduleExtensions is in the form this table models for the
// lock file version. raw is valid JSON, or nil when the member is missing.
func modeledExtensions(raw json.RawMessage, version int) bool {
	if raw == nil {
		return false
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	return eachMember(decoder, func(id string) bool {
		if !extensionIDRe.MatchString(id) {
			return false
		}
		return eachMember(decoder, func(factors string) bool {
			if !extensionFactorsRe.MatchString(factors) {
				return false
			}
			if version != repoSpecsCheckedVersion {
				// Gson reads each record into a LockFileModuleExtension in every version, and
				// ImmutableMap.copyOf refuses a null one.
				return eachMember(decoder, func(string) bool { return skipValue(decoder) })
			}
			return modeledExtension(decoder)
		})
	})
}

// modeledExtension reads one extension's record and reports whether it has a generatedRepoSpecs
// object whose every repo spec has a string repoRuleId.
func modeledExtension(decoder *json.Decoder) bool {
	found := false
	ok := eachMember(decoder, func(key string) bool {
		if key != "generatedRepoSpecs" {
			return skipValue(decoder)
		}
		found = true
		return eachMember(decoder, func(string) bool {
			ruleID := false
			ok := eachMember(decoder, func(key string) bool {
				if key != "repoRuleId" {
					return skipValue(decoder)
				}
				token, err := decoder.Token()
				_, ruleID = token.(string)
				return err == nil && ruleID
			})
			return ok && ruleID
		})
	})
	return ok && found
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
