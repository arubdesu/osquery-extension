// Package redact provides cross-ecosystem string sanitization used by every
// table plugin before values are emitted to osquery (and from there to the
// SIEM). The single guiding principle:
//
//	NO CREDENTIAL VALUE FROM A USER-WRITABLE FILE SHALL LEAK TO THE SIEM.
//
// We can't perfectly enforce that with regex: opaque tokens (no recognizable
// prefix or structure) will slip through. The strategy is layered:
//
//  1. Drop fields where bounded-format defense is impossible (e.g., MCP's
//     raw `args`, full URLs).
//  2. Restrict bounded fields to known-safe shapes (e.g., URL → scheme+host;
//     command → basename only; package_name → validated via package-spec
//     regex).
//  3. Apply this package's Secret as defense-in-depth on any remaining
//     string that originated from user-controlled input. It catches the
//     well-known token shapes (GitHub, AWS, JWT, OpenAI, Anthropic, …).
package redact

import (
	"regexp"
	"slices"
	"strings"
	"unicode/utf8"
)

// RedactedMark uses square brackets so the marker survives JSON encoding
// intact. Go's encoding/json HTML-escapes `<` and `>` by default: using
// `<REDACTED>` would land in JSON-encoded fields (env_keys,
// lifecycle_scripts) as `<REDACTED>`, breaking operator queries
// like `WHERE env_keys LIKE '%[REDACTED]%'`.
const RedactedMark = "[REDACTED]"

// knownTokenRe matches issuer-prefixed token shapes. False positives are
// rare; we'd rather over-redact in error messages and paths than leak.
//
// The sk- alternative alone carries a left-boundary group, because "sk" is a common letter
// pair and the prefix is only two characters plus a dash. Unanchored, it matched inside
// ordinary identifiers: task-management-service-client became ta[REDACTED], and a project
// directory named task-tracker-frontend-app mangled every source_path that contained it.
// disk-, risk- and desk- do the same.
//
// The boundary excludes alphanumerics only, not "-" or "_": a real key written after an
// ordinary separator -- server-sk-..., MY_sk-... -- must still be redacted. Every false
// positive above is blocked by the character before "sk" being a letter, so separators can
// safely delimit a token.
//
// The other prefixes are distinctive enough that matching mid-string is a feature rather
// than a hazard, so they are deliberately left unanchored.
//
// Group 1 is the consumed separator, replayed by String so only the credential is replaced.
// For every other alternative it captures nothing and the group expands to empty.
var knownTokenRe = regexp.MustCompile(strings.Join([]string{
	`(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}`,
	`github_pat_[A-Za-z0-9_]{20,}`,
	`gitlab-[a-z]+-[A-Za-z0-9_-]{20,}`,
	`glpat-[A-Za-z0-9_-]{20,}`,
	`xox[abprs]-[A-Za-z0-9-]{10,}`,
	`(^|[^A-Za-z0-9])(sk-(?:ant-|proj-)?[A-Za-z0-9_-]{20,})`,
	`AKIA[0-9A-Z]{16}`,
	`ASIA[0-9A-Z]{16}`,
	`AIza[0-9A-Za-z_-]{35}`,
	`eyJ[A-Za-z0-9_-]+\.eyJ[A-Za-z0-9_-]+\.(?:eyJ[A-Za-z0-9_-]*\.)*[A-Za-z0-9_-]+`, // JWT
}, "|"))

// distinctiveTokenRe is the subset of knownTokenRe whose prefixes ordinary identifiers do not
// share. It leaves out the bare sk- prefix and gitlab-<word>-, which match repository names
// such as sk-payments-service-client and gitlab-ci-pipeline-exporter-tools, and keeps the
// Anthropic and OpenAI forms of sk-, which carry a second distinctive prefix. A value checked
// against this pattern is one that already passed a grammar, such as a Go module path, where
// rewriting is not an option and a false positive loses a real value.
//
// The sk- forms keep knownTokenRe's left boundary, so a word that merely ends in "sk", such as
// task-proj-..., is not taken for a key, and every value this pattern matches String redacts.
var distinctiveTokenRe = regexp.MustCompile(strings.Join([]string{
	`(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}`,
	`github_pat_[A-Za-z0-9_]{20,}`,
	`glpat-[A-Za-z0-9_-]{20,}`,
	`xox[abprs]-[A-Za-z0-9-]{10,}`,
	`(?:^|[^A-Za-z0-9])sk-(?:ant|proj)-[A-Za-z0-9_-]{20,}`,
	`AKIA[0-9A-Z]{16}`,
	`ASIA[0-9A-Z]{16}`,
	`AIza[0-9A-Za-z_-]{35}`,
	`eyJ[A-Za-z0-9_-]+\.eyJ[A-Za-z0-9_-]+\.(?:eyJ[A-Za-z0-9_-]*\.)*[A-Za-z0-9_-]+`, // JWT
}, "|"))

// ContainsDistinctiveToken reports whether s contains a credential format that ordinary
// identifiers do not share. Every format it matches, String also redacts.
func ContainsDistinctiveToken(s string) bool { return distinctiveTokenRe.MatchString(s) }

// String returns s with any known-token-shape substrings replaced with
// the [REDACTED] marker. Idempotent.
func String(s string) string {
	if s == "" {
		return s
	}
	if !mayContainKnownToken(s) {
		return s
	}
	var out strings.Builder
	copied := 0
	var rest jwtRest
	for {
		// Searched from the end of the last token, so an sk- key right behind one has its boundary.
		found := knownTokenRe.FindStringSubmatchIndex(s[copied:])
		if found == nil {
			break
		}
		start, end := copied+found[0], copied+found[1]
		if found[2] >= 0 {
			// The separator the sk- alternative had to consume for want of lookbehind, which RE2
			// does not have.
			start = copied + found[3]
		}
		out.WriteString(s[copied:start])
		out.WriteString(RedactedMark)
		copied = throughAdjacentTokens(s, start, end, &rest)
	}
	out.WriteString(s[copied:])
	return out.String()
}

var (
	// tokenAtStartRe is knownTokenRe at the start of the text, with no boundary asked of sk-.
	tokenAtStartRe = regexp.MustCompile(`^(?:` + knownTokenRe.String() + `)`)
	// jwtAtStartRe is a JWT after a dot, and jwtRestAtStartRe one without its first part.
	jwtAtStartRe     = regexp.MustCompile(`^\.eyJ[A-Za-z0-9_-]+\.eyJ[A-Za-z0-9_-]+\.(?:eyJ[A-Za-z0-9_-]*\.)*[A-Za-z0-9_-]+`)
	jwtRestAtStartRe = regexp.MustCompile(`^\.eyJ[A-Za-z0-9_-]+\.(?:eyJ[A-Za-z0-9_-]*\.)*[A-Za-z0-9_-]+`)
)

// maxTokenOverlap is how far before the end of a token another one is looked for, which bounds the
// work on a long run of crafted ones. A token an issuer writes is shorter, except a JWT, whose first
// part can have any length and is looked for on its own.
const maxTokenOverlap = 512

// throughAdjacentTokens returns where the token at start ends, which is end, or where the tokens
// right behind it do. A token whose length is open takes the first characters of one with nothing
// between them, up to a character its own format does not have, which leaves the rest of that one
// with no prefix to know it by. So a token that starts inside the one before it and ends past it is
// taken whole. Nothing else after a token is taken, since it can name a credential, as in
// `AKIA..._API_KEY=xyz`, which Secret reads after this.
func throughAdjacentTokens(s string, start, end int, rest *jwtRest) int {
	// header is set once a JWT starts in the tokens taken so far, which a later one can hide. A token
	// of a fixed length can end inside the JWT's first three characters.
	startsJWT := func(from, to int) bool { return strings.Contains(s[from:min(to+2, len(s))], "eyJ") }
	header := startsJWT(start, end)
	for {
		next := end
		for at := max(start+1, end-maxTokenOverlap); at < end; at++ {
			if strings.HasPrefix(s[at:], "eyJ") || !startsWithMarker(s[at:]) {
				continue
			}
			if match := tokenAtStartRe.FindStringIndex(s[at:]); match != nil && at+match[1] > end {
				start, next = at, at+match[1]
				header = header || startsJWT(start, next)
				break
			}
		}
		if next == end && header {
			if through := rest.end(s, end); through > end {
				start, next = end, through
			}
		}
		if next == end {
			return end
		}
		end = next
	}
}

// jwtRest finds where a JWT ends whose first part a token took the start of. Every token in one run
// of the characters that part can have gets the same answer, so it is kept for the run.
type jwtRest struct{ run, through int }

// end returns where the JWT ends, or 0 when what follows end is not the rest of one.
func (rest *jwtRest) end(s string, end int) int {
	if end > rest.run || rest.run == 0 {
		rest.run, rest.through = end, 0
		for rest.run < len(s) && isJWTByte(s[rest.run]) {
			rest.run++
		}
		if !jwtAtStartRe.MatchString(s[rest.run:]) {
			if match := jwtRestAtStartRe.FindStringIndex(s[rest.run:]); match != nil {
				rest.through = rest.run + match[1]
			}
		}
	}
	return rest.through
}

func isJWTByte(c byte) bool {
	return c == '-' || c == '_' || '0' <= c && c <= '9' || 'A' <= c && c <= 'Z' || 'a' <= c && c <= 'z'
}

// knownTokenMarkers are the texts knownTokenRe's alternatives start with.
var knownTokenMarkers = []string{
	"ghp_", "gho_", "ghu_", "ghs_", "ghr_",
	"github_pat_", "gitlab-", "glpat-", "xoxa-", "xoxb-", "xoxp-", "xoxr-", "xoxs-",
	"sk-", "AKIA", "ASIA", "AIza", "eyJ",
}

func startsWithMarker(s string) bool {
	return slices.ContainsFunc(knownTokenMarkers, func(marker string) bool { return strings.HasPrefix(s, marker) })
}

func mayContainKnownToken(s string) bool {
	return slices.ContainsFunc(knownTokenMarkers, func(marker string) bool { return strings.Contains(s, marker) })
}

// Path is a safer wrapper for filesystem paths. Paths can contain
// directory or file names that are themselves secrets (a user might name a
// directory "api-key-XXXX"). The same known-token-shape regex catches the
// common cases. Trailing components are particularly suspect.
func Path(p string) string {
	return String(p)
}

// ErrorText is a safer wrapper for error message strings that may embed
// attacker-controlled bytes from a parsed file.
//
// Redaction runs before truncation, not after. The other order can cut a token in half at the
// byte limit, leaving a prefix too short for knownTokenRe to match, which passes partial
// credential material through in the one place we are least able to inspect it.
func ErrorText(s string) string {
	return Truncate(String(s), 500)
}

// Truncate caps s at limit bytes, appending "..." if cut. Used in error
// strings to bound row size when an attacker plants a 30 MiB lockfile key.
//
// The cut moves back to a rune boundary, so the result is never invalid UTF-8. A blind
// slice at the byte limit can land inside a multi-byte rune, and the trailing fragment
// travels: encoding/json rewrites it as U+FFFD, so a filename or error message that merely
// contained non-ASCII would be reported with a corrupted final character. The bound is on
// bytes because the point is to bound the row, so a string of multi-byte runes yields
// fewer characters than limit, by design.
func Truncate(s string, limit int) string {
	if len(s) <= limit {
		return s
	}
	cut := limit
	for cut > 0 && !utf8.RuneStart(s[cut]) {
		cut--
	}
	return s[:cut] + "..."
}
