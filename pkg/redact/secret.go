package redact

import (
	"regexp"
	"strings"
	"unicode"
)

// Secret redaction for free text a user typed: a flag assignment whose option name announces
// a credential, as well as the issuer token shapes String already recognizes. Shared by every
// table that publishes a value a user chose -- a server name, a project path -- because an
// opaque credential has no shape for String to match and is caught only by the option name
// that introduces it.

// Secret-detection regexes. Compiled once at package init; cheap to evaluate against
// short MCP args. The intent is conservative redaction: a false positive (over-redacting
// a benign value) is a much smaller failure than leaking a real credential into a
// security tool's table output.
var (
	// Flags whose name contains a specific secret-related keyword
	// (token/secret/password/etc.). Matches both inline `--token=VALUE` and
	// standalone `--token` forms (the two-argument case is the caller's to detect).
	secretFlagNameRe = regexp.MustCompile(`(?i)^--?[a-z0-9_-]*(?:token|secret|password|passwd|bearer|credential|(?:api|access|private)[_-]?key|access[_-]?token|auth[_-]?token|client[_-]?secret)[a-z0-9_-]*$`)

	// Flags ending in a delimited "key" word, to catch vendor-specific
	// names like `--dd-key` (Datadog), `--gcp-key`, `--anth-key`. The
	// delimiter requirement prevents over-matching on words that happen
	// to contain "key" as a substring (e.g., `--monkey-server`, `--keyword`).
	//
	// Pattern: optional prefix ending in `_-`, then `key`, then optional
	// suffix starting with `_-`. Matches: --key, --dd-key, --cache-key-id.
	// Does not match: --monkey, --keyword, --keystroke.
	secretFlagKeyRe = regexp.MustCompile(`(?i)^--?(?:[a-z0-9_-]+[_-])?key(?:[_-][a-z0-9_-]+)?$`)

	// A name with no dash in front, as an environment variable is written: a folder named
	// `API_KEY=xyz`, or `docker run -e GITHUB_TOKEN=xyz`. It is letters, digits, `_` and single
	// dashes, so `weird--token=x` is not one. It needs one of the words itself: a bare `key` is not
	// enough here, since `key=value` is ordinary text.
	secretVariableNameRe = regexp.MustCompile(`(?i)^(?:[a-z0-9_]+-)*[a-z0-9_]*` +
		`(?:token|secret|password|passwd|bearer|credential|(?:api|access|private)[_-]?key)` +
		`[a-z0-9_]*(?:-[a-z0-9_]+)*$`)

	// The rest of a version pin, after its first `=`.
	versionPinRe = regexp.MustCompile(`^=v?[0-9]+(?:\.[0-9A-Za-z*+!-]+)*(?:$|[^0-9A-Za-z_])`)
)

// IsSecretFlagName reports whether name (e.g. "--token", "--api-key", "--dd-key") looks like
// a flag whose value should be redacted.
//
// A single-letter flag is not one of them, and "-T" was listed here as though it were. Both
// patterns require a credential keyword or a delimited "key" in the name, which no
// single-letter option can carry. Adding one would mean redacting on a letter rather than on
// a word, and "-t" means something different in every tool that has it.
func IsSecretFlagName(name string) bool {
	return secretFlagNameRe.MatchString(name) || secretFlagKeyRe.MatchString(name)
}

// IsSecretName reports whether an assignment to name, a flag or a variable, holds a credential.
func IsSecretName(name string) bool {
	return IsSecretFlagName(name) || secretVariableNameRe.MatchString(name)
}

// Secret returns a sanitized copy of s with any known token shapes, and the value of any
// assignment to a name that announces a credential, replaced by the [REDACTED] marker. The
// assignment can be the whole string or sit inside a longer one: a server name, a project path, or
// a command line that reached a table as one field. Redacting a result again does not change it.
//
// The string is read once, left to right. At each `=` the name is the run of letters, digits, `_`
// and `-` before it, so any other character starts a name (`/--token=x`, `[/tmp/--token=x`,
// `--verbose=--token=x`) and `weird--token=x` is one word. valueEnd decides where the value ends.
func Secret(s string) string {
	s = String(s)
	if !strings.Contains(s, "=") {
		return s
	}
	firstQuote := strings.IndexAny(s, "\"'\\")
	var out strings.Builder
	copied := 0
	// chain is the index after the last `=` when only names and `=` come before it.
	chain := 0
	for equals := strings.IndexByte(s, '='); equals >= 0; {
		start := equals
		for start > copied && isNameByte(s[start-1]) {
			start--
		}
		wholeArgument := start == chain
		next := equals + 1
		if wholeArgument {
			chain = next
		}
		// `tiktoken==0.9.0` pins a version. A flag does not have one.
		comparison := versionPinRe.MatchString(s[next:]) && !IsSecretFlagName(s[start:equals])
		secret := !comparison && IsSecretName(s[start:equals])
		// A token whose length is open takes the name characters after it, or the first of them, and
		// those can name a credential, as in `sk-..._API_KEY=xyz`. `=` alone after a token is padding.
		if strings.HasSuffix(s[:start], RedactedMark) {
			value := strings.TrimLeft(s[next:], "=")
			secret = value != "" && !comparison && (start < equals || !isSpaceByte(value[0]))
		}
		if secret && strings.TrimLeftFunc(s[next:], unicode.IsSpace) != "" {
			end := len(s)
			if !wholeArgument {
				end = valueEnd(s, next, firstQuote)
			}
			out.WriteString(s[copied:next])
			out.WriteString(RedactedMark)
			copied, next = end, end
		}
		following := strings.IndexByte(s[next:], '=')
		if following < 0 {
			break
		}
		equals = next + following
	}
	out.WriteString(s[copied:])
	return out.String()
}

// valueEnd returns where the value that starts at start ends, in an assignment that is not the
// whole string. That is the next space after it, and white space before it is skipped. Where a
// space may be inside the value, it is the end of the string: a benign suffix costs a reader some
// context, and a missed one is a credential in a log.
//
//   - A quote or a backslash before that space, anywhere in the string, can put the value inside
//     quotes or escape the space. Deciding which would take a shell's own rules, and a wrong
//     answer leaves the rest of the value in the row.
//   - A value that ends with another credential name and its `=`, as in `API_KEY= AUTH_TOKEN= xyz`,
//     has that one's value after the space, so the next word is taken too.
func valueEnd(s string, start, firstQuote int) int {
	end := start
	for {
		end = len(s) - len(strings.TrimLeftFunc(s[end:], unicode.IsSpace))
		word := end
		for end < len(s) && !isSpaceByte(s[end]) {
			end++
		}
		if firstQuote >= 0 && firstQuote < end {
			return len(s)
		}
		if end == word || s[end-1] != '=' {
			return end
		}
		name := end - 1
		for name > word && isNameByte(s[name-1]) {
			name--
		}
		if !IsSecretName(s[name : end-1]) {
			return end
		}
	}
}

func isNameByte(c byte) bool {
	return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '_' || c == '-'
}

// isSpaceByte reports whether c ends an unquoted value.
func isSpaceByte(c byte) bool {
	return c == ' ' || c == '\t' || c == '\n' || c == '\f' || c == '\r'
}
