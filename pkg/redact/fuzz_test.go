package redact

import (
	"strings"
	"testing"
)

// FuzzSecret: a token is replaced whatever text is beside it, and redacting twice changes nothing
// more. `go test` tries the inputs added here, and `go test -fuzz=FuzzSecret ./pkg/redact` makes new ones.
func FuzzSecret(f *testing.F) {
	// The part of each token that must not be left. A JWT's signature alone is no credential.
	secrets := map[string]string{
		"ghp_" + "Q7w8E9r0T1y2U3i4O5p6": "U3i4O5p6", "glpat-" + "Q7w8E9r0T1y2U3i4O5p6": "U3i4O5p6",
		"xoxb-" + "Q7w8E9r0T1y2U3i4O5p6": "U3i4O5p6", "AKIA" + "Q7W8E9R0T1Y2U3I4": "T1Y2U3I4",
		"AIza" + "Q7w8E9r0T1y2U3i4O5p6Q7w8E9r0T1y2U3i": "T1y2U3i", "eyJQ7w8E9r0.eyJT1y2U3i4.O5p6Q7w8": "T1y2U3i4",
	}
	for _, before := range []string{"", "--token=", "x='", "\\", "AIza" + strings.Repeat("0", 33), "eyJx."} {
		for _, after := range []string{"", " b", "_API_KEY=xyz", "\" c"} {
			f.Add(before, after)
		}
	}
	f.Fuzz(func(t *testing.T, before, after string) {
		for token, secret := range secrets {
			if strings.Contains(before+"|"+after, secret) {
				continue
			}
			text := before + token + after
			for name, redacted := range map[string]func(string) string{"String": String, "Secret": Secret} {
				got := redacted(text)
				if strings.Contains(got, secret) {
					t.Errorf("%s(%q) = %q, which has the token", name, text, got)
				}
				if again := redacted(got); again != got {
					t.Errorf("%s(%q) = %q, and redacted again %q", name, text, got, again)
				}
			}
		}
	})
}
