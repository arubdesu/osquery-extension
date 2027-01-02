package redact

import (
	"strings"
	"testing"
	"time"
	"unicode/utf8"
)

func TestString_KnownTokens(t *testing.T) {
	cases := []struct{ in, want string }{
		{"ghp_abcdefghijklmnopqrstuvwx12345", RedactedMark},
		{"AKIAIOSFODNN7EXAMPLE", RedactedMark},
		{"plain text with no token", "plain text with no token"},
		{"prefix sk-proj-abcdefghijklmnopqrstuvwxyz suffix", "prefix " + RedactedMark + " suffix"},
		{"", ""},
	}
	for _, c := range cases {
		if got := String(c.in); got != c.want {
			t.Errorf("String(%q) = %q, want %q", c.in, got, c.want)
		}
	}
}

func TestTruncate(t *testing.T) {
	if got := Truncate("hello world", 5); got != "hello..." {
		t.Errorf("got %q", got)
	}
	if got := Truncate("short", 100); got != "short" {
		t.Errorf("got %q", got)
	}
}

// TestTruncateKeepsValidUTF8 pins the cut to a rune boundary at every offset within a
// multi-byte rune.
//
// A blind slice at the byte limit leaves a fragment of that rune at the end of the string.
// It is not caught locally -- the value looks fine in Go -- but it reaches a row, and
// encoding/json rewrites the fragment as U+FFFD, so an error message or filename that
// merely contained an accent is reported with its last character corrupted. Non-ASCII in
// these strings is ordinary: they carry filenames chosen by the user.
func TestTruncateKeepsValidUTF8(t *testing.T) {
	// One 1-byte, one 2-byte, one 3-byte and one 4-byte rune, so a cut anywhere in the
	// string lands inside a rune of some width.
	const in = "aé☃🙂"
	for limit := 0; limit <= len(in); limit++ {
		got := Truncate(in, limit)
		if !utf8.ValidString(got) {
			t.Errorf("Truncate(%q, %d) = %q, which is not valid UTF-8", in, limit, got)
		}
		if !strings.HasPrefix(in, strings.TrimSuffix(got, "...")) {
			t.Errorf("Truncate(%q, %d) = %q, which is not a prefix of the input", in, limit, got)
		}
		if len(got) > limit+len("...") {
			t.Errorf("Truncate(%q, %d) = %q, longer than the limit allows", in, limit, got)
		}
	}
}

func TestErrorText_TruncatesAndRedacts(t *testing.T) {
	// 600-char string starting with a GitHub PAT.
	in := "ghp_abcdefghijklmnopqrstuvwx12345" + string(make([]byte, 600))
	got := ErrorText(in)
	if len(got) > 510 { // 500 + "..."
		t.Errorf("not truncated: %d chars", len(got))
	}
	if got[:len(RedactedMark)] != RedactedMark {
		t.Errorf("token not redacted at start: %q", got[:20])
	}
}

// Truncation must not be able to cut a token in half. ErrorText redacts first for this
// reason: a token straddling the byte limit would otherwise be left as a prefix too short
// for the regex to match, passing partial credential material through.
func TestErrorTextRedactsTokensStraddlingTheTruncationBoundary(t *testing.T) {
	token := "ghp_" + strings.Repeat("A", 36)
	// Position the token so that it starts before the 500-byte limit and ends after it.
	message := strings.Repeat("x", 480) + token + strings.Repeat("y", 200)
	got := ErrorText(message)
	if strings.Contains(got, "ghp_") {
		t.Errorf("a token prefix survived truncation: %q", got)
	}
	if len(got) > 503 {
		t.Errorf("result is not bounded: %d bytes", len(got))
	}
}

// "sk" is a common letter pair, so an unanchored sk- prefix matched inside ordinary
// identifiers: task-management-service-client became ta[REDACTED], and a project directory
// named task-tracker-frontend-app mangled every source_path containing it. Over-redaction is
// this package's stated preference over leaking, but destroying legitimate values in the two
// columns an operator navigates by is a different failure.
func TestStringLeavesOrdinaryNamesContainingSkAlone(t *testing.T) {
	for _, unchanged := range []string{
		"@company/task-management-service-client",
		"/Users/x/Documents/task-tracker-frontend-app/mcp.json",
		"disk-usage-reporter-for-macos",
		"risk-assessment-engine-v2-client",
		"desk-booking-service-integration",
	} {
		if got := String(unchanged); got != unchanged {
			t.Errorf("mangled an ordinary name: %q -> %q", unchanged, got)
		}
	}
}

// The boundary must not cost a real detection, including when the token is preceded by a
// separator that has to survive into the output.
func TestStringStillRedactsRealSkTokens(t *testing.T) {
	for _, testCase := range []struct{ in, want string }{
		{"sk-abcdefghijklmnopqrstuvwxyz", RedactedMark},
		{"sk-ant-abcdefghijklmnopqrstuvwxyz", RedactedMark},
		{"sk-proj-abcdefghijklmnopqrstuvwxyz", RedactedMark},
		{"--api-key=sk-abcdefghijklmnopqrstuvwxyz", "--api-key=" + RedactedMark},
		{"Bearer sk-abcdefghijklmnopqrstuvwxyz", "Bearer " + RedactedMark},
		{"/path/to/sk-abcdefghijklmnopqrstuvwxyz", "/path/to/" + RedactedMark},
	} {
		if got := String(testCase.in); got != testCase.want {
			t.Errorf("String(%q) = %q, want %q", testCase.in, got, testCase.want)
		}
	}
}

// TestSecretAfterASeparatorIsRedacted: a key written after a separator is redacted.
//
// The sk- alternative carries a left boundary because "sk" is a common letter pair: without
// one it mangles task-management-service-client and any path containing it. The boundary
// excludes only alphanumerics. If it also excluded "-" and "_", a real key written after an
// ordinary separator would be returned in the clear, which is the one outcome this package
// exists to prevent.
func TestSecretAfterASeparatorIsRedacted(t *testing.T) {
	key := "sk-" + strings.Repeat("a", 24)

	for _, in := range []string{
		key,             // bare
		"server-" + key, // after a hyphen
		"MY_" + key,     // after an underscore
		"/opt/" + key,   // after a slash
		"env=" + key,    // after an equals
	} {
		if got := String(in); strings.Contains(got, key) {
			t.Errorf("String(%q) = %q, the key survived", in, got)
		}
	}

	// And the false positives the boundary exists for must stay untouched. In each the
	// character before "sk" is a letter, which is what the boundary tests.
	for _, in := range []string{
		"task-management-service-client",
		"task-tracker-frontend-app",
		"disk-" + strings.Repeat("b", 24),
		"risk-" + strings.Repeat("c", 24),
		"desk-" + strings.Repeat("d", 24),
	} {
		if got := String(in); got != in {
			t.Errorf("String(%q) = %q, an ordinary identifier was mangled", in, got)
		}
	}
}

// TestTokensWithNothingBetweenThem: a token that starts right after another is replaced whole, where
// the first one's match takes its prefix and where it does not.
func TestTokensWithNothingBetweenThem(t *testing.T) {
	tokens := []string{
		"ghp_" + strings.Repeat("a", 36), "sk-ant-" + strings.Repeat("b", 30), "sk-" + strings.Repeat("c", 24),
		"AKIA" + strings.Repeat("F", 16), "AIza" + strings.Repeat("d", 35), "xoxb-" + strings.Repeat("1", 12),
		"eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJhbGljZSJ9.signature",
	}
	for _, first := range tokens {
		for _, second := range tokens {
			for _, between := range []string{"", "-", "."} {
				in := "/x/" + first + between + second + second + ".json"
				got := strings.ReplaceAll(String(in), "[REDACTED]", "")
				if got != "/x/"+between+".json" && got != "/x/.json" {
					t.Errorf("String(%q) = %q", in, String(in))
				}
			}
		}
	}
}

// TestTokensWithNothingBetweenThemLeaveNothing: one, two or three tokens of any formats side by
// side are replaced whole, one that starts inside the run of another included.
func TestTokensWithNothingBetweenThemLeaveNothing(t *testing.T) {
	word := "a1B2c3D4e5F6g7H8i9J0"
	tokens := []string{"ghp_" + word, "github_pat_" + word + "_x", "glpat-" + word + "_-x", "gitlab-ci-" + word,
		"xoxb-" + word + "-1", "sk-" + word, "sk-ant-" + word, "AKIA" + "IOSFODNN7EXAMPLE",
		"AIza" + strings.Repeat("aB-_9", 7), "eyJa.eyJb.c", "eyJ_-.eyJ-_.-_"}
	for _, first := range tokens {
		for _, second := range append(tokens, "") {
			for _, third := range append(tokens, "") {
				text := first + second + third
				if rest := strings.ReplaceAll(String(text), RedactedMark, ""); rest != "" {
					t.Errorf("String(%q) leaves %q", text, rest)
				}
			}
		}
	}
}

// TestAJWTWhoseStartAFixedLengthTokenTakes: a token of a fixed length can end one or two characters
// into the JWT behind it, which is still replaced whole.
func TestAJWTWhoseStartAFixedLengthTokenTakes(t *testing.T) {
	for _, short := range []string{"AIza" + strings.Repeat("0", 34), "AIza" + strings.Repeat("0", 33),
		"ghp_" + strings.Repeat("A", 20) + "-AIza" + strings.Repeat("0", 33)} {
		text := short + "eyJhbGci.eyJzdWIi.c2ln"
		if rest := strings.Trim(strings.ReplaceAll(String(text), RedactedMark, ""), "-"); rest != "" {
			t.Errorf("String(%q) leaves %q", text, rest)
		}
	}
}

// TestAJWTWithMorePartsIsRedactedWhole: every part that starts as a JWT's does is replaced with it,
// and text behind its last part is kept.
func TestAJWTWithMorePartsIsRedactedWhole(t *testing.T) {
	for text, want := range map[string]string{
		"eyJx.eyJa.eyJb.c": RedactedMark,
		"ghp_" + strings.Repeat("A", 20) + "eyJa.eyJb.eyJc.eyJd.e": RedactedMark + "." + RedactedMark,
		"eyJa.eyJb.c.json": RedactedMark + ".json",
		"eyJa.eyJb.eyJc":   RedactedMark,
	} {
		if got := String(text); got != want {
			t.Errorf("String(%q) = %q, want %q", text, got, want)
		}
	}
}

// TestALongTokenRunIsRedactedWhole: a JWT whose first part is longer than maxTokenOverlap is taken
// behind another token, and the time a long run of tokens takes grows with its length, not with its
// square.
func TestALongTokenRunIsRedactedWhole(t *testing.T) {
	token := "ghp_" + strings.Repeat("A", 20)
	for name, text := range map[string]string{
		"a long first part":     token + "eyJ" + strings.Repeat("a", 600) + ".eyJb.c",
		"one at the boundary":   token + "glpat-" + strings.Repeat("B", 20) + "eyJ" + strings.Repeat("C", 509) + ".eyJb.c",
		"behind a third token":  token + "eyJgithub_pat_" + strings.Repeat("B", 20) + ".eyJb.c",
		"with an underscore in": token + "eyJ" + strings.Repeat("a", 600) + "_b.eyJb_.c-",
	} {
		if got := String(text); got != RedactedMark {
			t.Errorf("%s: String gives %.80q, want %q", name, got, RedactedMark)
		}
	}
	took := func(tokens int) time.Duration {
		text := strings.Repeat("ghp_"+strings.Repeat("A", 20)+"eyJa_", tokens)
		best := time.Hour
		for range 3 {
			started := time.Now()
			String(text)
			best = min(best, time.Since(started))
		}
		return best
	}
	if short, long := took(500), took(4000); long > 30*short {
		t.Errorf("4,000 tokens took %v and 500 took %v, want about 8 times as long", long, short)
	}
}
