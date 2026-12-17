package java_build_wrappers

import (
	"crypto/fips140"
	"testing"
)

// skipWithoutMD5 skips a test that expects a Gradle directory name when GODEBUG=fips140=only
// refuses MD5. TestFIPSOnlyKeepsRows checks what the table lists in that mode.
func skipWithoutMD5(t *testing.T) {
	t.Helper()
	if fips140.Enforced() {
		t.Skip("GODEBUG=fips140=only refuses MD5, so no Gradle directory name is derived")
	}
}

// hashFindings is the number of findings a Gradle properties file with a hashable URL has: none,
// or distribution_hash_unavailable when GODEBUG=fips140=only refuses MD5.
func hashFindings() int {
	if fips140.Enforced() {
		return 1
	}
	return 0
}
