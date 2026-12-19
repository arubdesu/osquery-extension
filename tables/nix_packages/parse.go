package nix_packages

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"math"
	"net/netip"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/macadmins/osquery-extension/pkg/redact"
)

// nixEntry is one row the table lists: a store path an element of a profile's manifest.json
// names, a profile's current generation, or an input a flake.lock locks. Every value is checked
// against its grammar before it is kept, and publish checks it again.
type nixEntry struct {
	// Name and Version are the package name and version Nix derives from a store path's name, on
	// profile rows. A generation row's Name is the profile's name and its Version the version of
	// its store path's name. A lockfile row's Name is the input's name and its Version is empty.
	Name, Version string
	// Source is sourceProfile, sourceGeneration or sourceLockfile.
	Source string
	// Profile is the name of the profile a profile or generation row belongs to, so the rows of
	// two profiles in one directory can be told apart.
	Profile string
	// ElementName is the key of the element in a version 3 manifest. AttrPath is the element's
	// attrPath on a profile row, and the input's path from the root, its names joined by `/`, on a
	// lockfile row.
	ElementName, AttrPath string
	// StorePath is the store path a profile row lists or a generation link names.
	StorePath string
	// Active is "1" or "0" and Priority an integer, on profile rows.
	Active, Priority string
	// Generation is the generation number and DefaultProfile "1" or "0", on generation rows.
	Generation, DefaultProfile string
	// InputType is the input's fetcher type. SourceHost is the host it is fetched from, Repo its
	// `owner/repo` on a forge, and Rev, Ref, NarHash and LastModified what the lock records.
	InputType, SourceHost, Repo, Rev, Ref, NarHash, LastModified string
	// Relationship is relationshipDirect or relationshipIndirect, and IsFlake "1" or "0", on
	// lockfile rows.
	Relationship, IsFlake string
	// FormatVersion is the version the lock file or manifest declares.
	FormatVersion string
}

// Listed reports whether the entry describes something, which a diagnostic row's does not.
func (entry nixEntry) Listed() bool { return entry.Source != "" }

// The values of the closed-set columns.
const (
	sourceProfile    = "profile"
	sourceGeneration = "generation"
	sourceLockfile   = "lockfile"

	relationshipDirect   = "direct"
	relationshipIndirect = "indirect"
)

// The input types a row reports: the fetcher types Nix 2.36.1 registers that this table models.
// Mercurial's is `hg`, the name its scheme registers (src/libfetchers/mercurial.cc).
const (
	typeGitHub    = "github"
	typeGitLab    = "gitlab"
	typeSourcehut = "sourcehut"
	typeGit       = "git"
	typeHg        = "hg"
	typeTarball   = "tarball"
	typeFile      = "file"
	typePath      = "path"
	typeIndirect  = "indirect"
)

// Bounds on what one file or directory can make the scan do.
const (
	maxHostLen = 253
	// maxJSONDepth bounds the objects and arrays a flake.lock or manifest.json nests, checked
	// before it is decoded. Nix writes both about four deep.
	maxJSONDepth = 16
	// jsonScannerDepth is the deepest nesting encoding/json's scanner reads (maxNestingDepth in
	// encoding/json/scanner.go). json.Valid refuses a document nested deeper whatever its syntax.
	jsonScannerDepth = 10000
	// maxEntriesPerFile bounds the inputs one lock file, and the store paths one manifest, lists.
	maxEntriesPerFile = 5000
	// maxAttrPathLen bounds an attrPath and an input path.
	maxAttrPathLen = 512
)

var (
	// hostRe is the form of a host this table reports, lowercase, with a port when there is one.
	hostRe = regexp.MustCompile(`^[a-z0-9]([a-z0-9.-]{0,251}[a-z0-9])?(:[0-9]{1,5})?$`)
	// flakeIDRe is flakeIdRegexS in src/libflake/flakeref.cc and flakeRegex in
	// src/libfetchers/indirect.cc: the form of a flake input name and of an indirect input's id.
	flakeIDRe = regexp.MustCompile(`^[a-zA-Z][a-zA-Z0-9_-]{0,127}$`)
	// revRe is a git revision as Nix writes it: 40 lowercase hexadecimal digits.
	revRe = regexp.MustCompile(`^[0-9a-f]{40}$`)
	// anyCaseRevRe is revRegexS in src/libutil/include/nix/util/url-parts.hh: 40 hexadecimal
	// digits in either case, which Nix reads as a revision where a URL names a ref or a revision.
	anyCaseRevRe = regexp.MustCompile(`^[0-9a-fA-F]{40}$`)
	// refRe is the form of a branch or tag name this table models: components of letters,
	// digits, `.`, `_`, `+` and `-`, each starting with a letter or digit, separated by `/`.
	// Every such name with no `..` component, no component ending in `.lock` or `.`, and at
	// most 255 bytes, which validRef adds, is a name libgit2's git_branch_name_is_valid accepts,
	// so isLegalRefName in src/libfetchers/git-utils.cc accepts it, and it matches refRegexS in
	// src/libutil/include/nix/util/url-parts.hh, which Mercurial inputs are checked against.
	refRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._+-]*(/[A-Za-z0-9][A-Za-z0-9._+-]*)*$`)
	// ownerRepoRe is the form of a forge owner or repository name this table reports. A
	// SourceHut owner starts with `~`.
	ownerRepoRe = regexp.MustCompile(`^~?[A-Za-z0-9][A-Za-z0-9._-]{0,99}$`)
	// forgeHostRe is hostRegexS in src/libfetchers/github.cc, the host Nix accepts for a forge
	// input: a host outside it makes Nix refuse the input.
	forgeHostRe = regexp.MustCompile(`^[a-zA-Z0-9.-]*$`)
	// attrPathRe is the form of an attrPath or element name this table reports.
	attrPathRe = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9_.+-]*$`)
	// integerRe is a JSON number written as a non-negative integer that fits in 63 bits.
	integerRe = regexp.MustCompile(`^(0|[1-9][0-9]{0,17})$`)
	// jsonFractionRe is a JSON number written with a fraction, an exponent or both, which
	// nlohmann::json reads as a double.
	jsonFractionRe = regexp.MustCompile(`^-?(0|[1-9][0-9]*)(\.[0-9]+([eE][+-]?[0-9]+)?|[eE][+-]?[0-9]+)$`)
	// nix32Alphabet is the alphabet of a store path's hash part (StorePath in
	// src/libstore/path.cc): digits and lowercase letters other than e, o, u and t.
	nix32Alphabet = "0123456789abcdfghijklmnpqrsvwxyz"
)

// generationFits reports whether a generation number is one the BIGINT generation column holds:
// a non-negative integer written with no leading zero, up to 9223372036854775807, the largest
// int64.
func generationFits(text string) bool {
	_, err := strconv.ParseInt(text, 10, 64)
	return err == nil && text != "" && text[0] != '-' && text[0] != '+' && (text == "0" || text[0] != '0')
}

// credentialFree reports whether no value contains a known credential format. A value that
// matches is dropped and counted, never reported rewritten.
func credentialFree(values ...string) bool {
	for _, value := range values {
		if redact.ContainsDistinctiveToken(value) {
			return false
		}
	}
	return true
}

// validRef reports whether a branch or tag name is in the form this table models and contains no
// credential format, so it can be reported.
func validRef(ref string) bool {
	return refForm(ref) && credentialFree(ref)
}

// refForm reports whether a branch or tag name is in the form this table models, which Nix
// accepts. A name in this form that contains a credential format is still a name Nix reads, so
// the input is listed and the name is left out and counted.
func refForm(ref string) bool {
	if len(ref) > 255 || !refRe.MatchString(ref) {
		return false
	}
	for _, component := range strings.Split(ref, "/") {
		if strings.Contains(component, "..") || strings.HasSuffix(component, ".lock") ||
			strings.HasSuffix(component, ".") {
			return false
		}
	}
	return true
}

// validNarHash reports whether a NAR hash is in the SRI form Nix writes, `sha256-` and the
// standard base64 encoding of 32 bytes, which Hash::parseSRI reads and Input::getNarHash
// requires to be SHA-256 (src/libfetchers/fetchers.cc).
func validNarHash(hash string) bool {
	payload, found := strings.CutPrefix(hash, "sha256-")
	if !found || len(payload) != 44 {
		return false
	}
	decoded, err := base64.StdEncoding.Strict().DecodeString(payload)
	return err == nil && len(decoded) == 32 && base64.StdEncoding.EncodeToString(decoded) == payload
}

// validAttrPath reports whether an attrPath or element name can be reported.
func validAttrPath(path string) bool {
	return len(path) <= maxAttrPathLen && attrPathRe.MatchString(path) && credentialFree(path)
}

// validOwnerRepo reports whether a forge owner and repository name can be reported.
func validOwnerRepo(owner, repo string) bool {
	return ownerRepoRe.MatchString(owner) && ownerRepoRe.MatchString(repo) &&
		!strings.HasPrefix(repo, "~") && credentialFree(owner, repo)
}

// validHost reports whether a fetch host can be reported as the package manager uses it: hostRe's
// characters, each dot-separated label 1 to 63 characters with a letter or digit at both ends, as
// a DNS name has, no label that starts with `xn--`, which each package manager's URL parser checks
// with its own IDNA implementation and can refuse, an address in the dotted-decimal form URL
// parsers write when the last label is a number, as the WHATWG URL parser reads `127.1` and
// `0x7f.0.0.1` as 127.0.0.1, and a port, when there is one, from 1 to 65535. The WHATWG rule is
// for an http or https location, urlRules. git and ssh resolve a host with getaddrinfo, and git
// over https with libcurl, which read it as an IPv4 address only when every label is a number
// (inet_aton), so for them a name such as `build.0xabc` is a DNS name and `127.1` is still an
// address not as written.
//
// Copied from tables/js_packages/parse.go, which has the same function.
func validHost(host string, urlRules bool) bool {
	if len(host) > maxHostLen+6 || !hostRe.MatchString(host) || !credentialFree(host) {
		return false
	}
	name, port, hasPort := strings.Cut(host, ":")
	if number, err := strconv.Atoi(port); hasPort && (err != nil || number < 1 || number > 65535) {
		return false
	}
	labels := strings.Split(name, ".")
	for _, label := range labels {
		if label == "" || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' ||
			strings.HasPrefix(label, "xn--") {
			return false
		}
	}
	// A label of digits, or `0x` and hexadecimal digits, is a number.
	number := func(label string) bool {
		hexadecimal := strings.HasPrefix(label, "0x") &&
			strings.Trim(label[2:], "0123456789abcdef") == ""
		return hexadecimal || strings.Trim(label, "0123456789") == ""
	}
	// Any label that is not a number makes the host a name, for getaddrinfo.
	named := slices.ContainsFunc(labels, func(label string) bool { return !number(label) })
	if (urlRules && !number(labels[len(labels)-1])) || (!urlRules && named) {
		return true
	}
	address, err := netip.ParseAddr(name)
	return err == nil && address.Is4() && address.String() == name
}

// resolution is what an input's location says: its type and the host it is fetched from.
type resolution struct {
	Kind, Host string
}

// locate builds the resolution for a host. A host that fails its check, an uppercase one or an
// IPv6 literal included, is left out and counted, and the kind is still reported.
//
// Copied from tables/js_packages/parse.go, which has the same function.
func locate(kind, host string, clean, urlRules bool) (resolution, bool) {
	if !validHost(host, urlRules) {
		return resolution{Kind: kind}, false
	}
	return resolution{Kind: kind, Host: host}, clean
}

// jsonTooDeep reports whether a JSON document nests objects and arrays deeper than maxJSONDepth,
// skipping brackets inside strings. It runs before the document is decoded, so a crafted file
// nested thousands deep is refused in one linear pass rather than handed to the decoder.
//
// Copied from tables/js_packages/parse.go, which has the same function, with the limit made a
// parameter of jsonDeeperThan.
func jsonTooDeep(data []byte) bool {
	return jsonDeeperThan(data, maxJSONDepth)
}

// jsonDeeperThan reports whether a JSON document nests objects and arrays deeper than limit,
// skipping brackets inside strings, in one linear pass that keeps nothing.
func jsonDeeperThan(data []byte, limit int) bool {
	depth, inString, escaped := 0, false, false
	for _, char := range data {
		switch {
		case escaped:
			escaped = false
		case inString:
			switch char {
			case '\\':
				escaped = true
			case '"':
				inString = false
			}
		case char == '"':
			inString = true
		case char == '{' || char == '[':
			depth++
			if depth > limit {
				return true
			}
		case char == '}' || char == ']':
			if depth > 0 {
				depth--
			}
		}
	}
	return false
}

// jsonForm is how a document's bytes stand against the JSON reader Nix uses, nlohmann::json.
type jsonForm int

const (
	// jsonModeled is a document this table decodes as nlohmann::json would.
	jsonModeled jsonForm = iota
	// jsonMalformed is a document nlohmann::json::parse refuses: invalid UTF-8, not JSON, an
	// unpaired surrogate escape, or a number that overflows a double.
	jsonMalformed
	// jsonUnmodeled is a document whose reading by nlohmann::json this table does not model: one
	// nested deeper than maxJSONDepth that is not established as malformed. A paired surrogate
	// escape is modeled, since encoding/json and nlohmann::json both decode it to the code point
	// it encodes.
	jsonUnmodeled
)

// utf8BOM is the UTF-8 byte order mark.
var utf8BOM = []byte("\xef\xbb\xbf")

// skipBOM returns a document without the one byte order mark it may start with, as nlohmann::json's
// lexer skips it before the first token (skip_bom in detail/input/lexer.hpp, v3.12.0). A second
// mark, or one after whitespace, stays and is invalid JSON to both readers.
func skipBOM(data []byte) []byte {
	return bytes.TrimPrefix(data, utf8BOM)
}

// beforeNUL returns the bytes of a document before its first NUL byte. nlohmann::json's lexer
// takes a NUL as the end of the input (scan in detail/input/lexer.hpp, v3.12.0) and never reads
// past it, so a complete document followed by a NUL and anything after it is the document, while
// a NUL inside a string or before the document is complete leaves an incomplete document, which
// both readers refuse.
func beforeNUL(data []byte) []byte {
	if end := bytes.IndexByte(data, 0); end >= 0 {
		return data[:end]
	}
	return data
}

// classifyJSON reports how a document stands against nlohmann::json, once skipBOM has removed a
// leading byte order mark and beforeNUL has ended it at a NUL. Each check is a linear pass. Every
// refusal nlohmann::json makes at any depth is checked before the depth limit decides, so a
// document both too deep and refused is one Nix refuses, not one this table does not model:
// invalid UTF-8, an unpaired surrogate, a number that overflows a double, and, for a document
// nested no deeper than encoding/json's scanner reads, 10,000 levels, invalid syntax. The
// scanner refuses deeper nesting whatever the rest of the document, so its syntax verdict is
// not used past that depth, and such a document stays unmodeled.
func classifyJSON(data []byte) jsonForm {
	if loneSurrogate(data) || !utf8.Valid(data) {
		return jsonMalformed
	}
	if jsonTooDeep(data) {
		if numberOverflows(data) || (!jsonDeeperThan(data, jsonScannerDepth) && !json.Valid(data)) {
			return jsonMalformed
		}
		return jsonUnmodeled
	}
	if !json.Valid(data) || numberOverflows(data) {
		return jsonMalformed
	}
	return jsonModeled
}

// numberOverflows reports whether a valid JSON document has a number, anywhere, that overflows a
// double. nlohmann::json's parser refuses the whole document for one (parse_error with
// out_of_range 406 in detail/input/parser.hpp, v3.12.0), though encoding/json accepts it and
// never decodes a member the readers skip. A number is parsed only when its magnitude can reach
// 1e308, so the pass allocates nothing for the numbers Nix writes.
func numberOverflows(data []byte) bool {
	inString, escaped := false, false
	for index := 0; index < len(data); index++ {
		char := data[index]
		switch {
		case escaped:
			escaped = false
		case inString:
			switch char {
			case '\\':
				escaped = true
			case '"':
				inString = false
			}
		case char == '"':
			inString = true
		case char == '-' || (char >= '0' && char <= '9'):
			end := index
			for end < len(data) && strings.IndexByte("+-.0123456789eE", data[end]) >= 0 {
				end++
			}
			if numberOverflowsDouble(data[index:end]) {
				return true
			}
			index = end - 1
		}
	}
	return false
}

// numberOverflowsDouble reports whether a JSON number's magnitude exceeds the largest double. It
// overflows for a scale above 309 and fits for one below, so only a number of scale 309 is
// parsed.
func numberOverflowsDouble(number []byte) bool {
	integer, fraction, scale, zero := decimalParts(number)
	switch {
	case zero || scale < 309:
		return false
	case scale > 309:
		return true
	}
	return math.IsInf(decimalMagnitude(integer, fraction, scale), 0)
}

// decimalParts splits a JSON number into 0.<integer><fraction> x 10^scale, where scale is its
// integer digits, leading zeros left out, or minus the zeros that lead its fraction when it has
// none, plus its exponent, and reports whether it is zero. The slices are parts of number, so
// nothing is copied. The exponent is capped far above any scale a capped file can reach.
func decimalParts(number []byte) (integer, fraction []byte, scale int64, zero bool) {
	mantissa, exponent := number, []byte(nil)
	if cut := bytes.IndexAny(number, "eE"); cut >= 0 {
		mantissa, exponent = number[:cut], number[cut+1:]
	}
	integer, fraction, _ = bytes.Cut(bytes.TrimPrefix(mantissa, []byte("-")), []byte("."))
	integer = bytes.TrimLeft(integer, "0")
	scale = int64(len(integer))
	if scale == 0 {
		trimmed := bytes.TrimLeft(fraction, "0")
		if len(trimmed) == 0 {
			return nil, nil, 0, true
		}
		scale = -int64(len(fraction) - len(trimmed))
		fraction = trimmed
	}
	power, negative := int64(0), false
	for _, char := range exponent {
		switch {
		case char == '-':
			negative = true
		case char >= '0' && char <= '9' && power < 1<<32:
			power = power*10 + int64(char-'0')
		}
	}
	if negative {
		power = -power
	}
	return integer, fraction, scale + power, false
}

// decimalMagnitude is the double strtod rounds 0.<integer><fraction> x 10^scale to, for a scale
// a double can reach. The number is rewritten with that scale as its exponent, since
// strconv.ParseFloat stops reading an exponent past five digits and would read
// 0.<10,000 zeros>1e100000 as a small number. 800 significant digits decide the rounding as
// strconv reads them, and a nonzero digit past them is kept as a final 1, so the digits that
// remain cannot round the value down, and the parse costs the same for any number of digits.
func decimalMagnitude(integer, fraction []byte, scale int64) float64 {
	const kept = 800
	digits := append(make([]byte, 0, kept+3), "0."...)
	sticky := false
	for _, part := range [][]byte{integer, fraction} {
		if room := kept + 2 - len(digits); len(part) > room {
			sticky = sticky || len(bytes.Trim(part[room:], "0")) > 0
			part = part[:room]
		}
		digits = append(digits, part...)
	}
	if sticky {
		digits = append(digits, '1')
	}
	value, _ := strconv.ParseFloat(string(digits)+"e"+strconv.FormatInt(scale, 10), 64)
	return value
}

// loneSurrogate reports whether data has a `\u` escape of an unpaired UTF-16 surrogate: a high
// surrogate, U+D800 to U+DBFF, not followed at once by a `\u` escape of a low one, U+DC00 to
// U+DFFF, or a low surrogate with no high one before it. nlohmann::json's lexer refuses an
// unpaired surrogate (detail/input/lexer.hpp, v3.12.0), and encoding/json replaces it with
// U+FFFD. It may report one outside a string too, in a document that is then not JSON at all.
func loneSurrogate(data []byte) bool {
	for index := 0; index+5 < len(data); index++ {
		if data[index] != '\\' {
			continue
		}
		switch surrogateAt(data, index) {
		case highSurrogate:
			if surrogateAt(data, index+6) != lowSurrogate {
				return true
			}
			index += 11
			continue
		case lowSurrogate:
			return true
		}
		// The escaped character is skipped, so `\\u` is not read as an escape.
		index++
	}
	return false
}

// Kinds of `\u` escape surrogateAt reports.
const (
	notSurrogate = iota
	highSurrogate
	lowSurrogate
)

// surrogateAt reports whether data has a `\u` escape of a high or low UTF-16 surrogate at index.
func surrogateAt(data []byte, index int) int {
	if index+5 >= len(data) || data[index] != '\\' || data[index+1] != 'u' ||
		(data[index+2] != 'd' && data[index+2] != 'D') || !isHex(data[index+4]) || !isHex(data[index+5]) {
		return notSurrogate
	}
	switch {
	case strings.IndexByte("89abAB", data[index+3]) >= 0:
		return highSurrogate
	case strings.IndexByte("cdefCDEF", data[index+3]) >= 0:
		return lowSurrogate
	}
	return notSurrogate
}
