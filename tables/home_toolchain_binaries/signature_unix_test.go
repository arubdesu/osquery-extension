//go:build unix

package home_toolchain_binaries

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/macadmins/osquery-extension/pkg/machosig"
	"github.com/macadmins/osquery-extension/pkg/testutil"
)

// TestASystemBinaryIsDescribed copies this computer's /usr/bin/true into a home. On macOS its row
// has the signature pkg/machosig reads from the original, and elsewhere the signing columns are
// empty and the format is the platform's.
func TestASystemBinaryIsDescribed(t *testing.T) {
	content, err := os.ReadFile("/usr/bin/true")
	if err != nil {
		t.Skipf("no /usr/bin/true to copy: %v", err)
	}
	home := filepath.Join(t.TempDir(), "alice")
	path := filepath.Join(home, "go", "bin", "true")
	testutil.WriteFile(t, path, string(content))
	makeExecutable(t, path)
	published := byName(query(t, home, nil))["go/bin/true"]
	if published == nil {
		t.Fatal("no row for go/bin/true")
	}
	if published["sha256"] != sha256Of(string(content)) || published["scan_complete"] != "1" {
		t.Errorf("row = %v, want the copy's sha256 and a complete row", published)
	}
	if runtime.GOOS != "darwin" {
		if published["format"] != formatELF || published["signing_status"] != "" ||
			published["cdhash"] != "" {
			t.Errorf("row = %v, want format elf and no signing columns", published)
		}
		return
	}
	original, err := os.Open("/usr/bin/true")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = original.Close() }()
	want, err := machosig.Read(original, int64(len(content)), currentHost())
	if err != nil {
		t.Fatal(err)
	}
	if published["format"] != formatMachO || published["signing_status"] != string(want.Status) ||
		published["cdhash"] != want.CDHash || published["signing_id"] != want.Identifier ||
		published["team_id"] != want.TeamID {
		t.Errorf("row = %v, want the signature %+v", published, want)
	}
}

// TestTheBudgetIsReportedWhenItStopsTheHash: a universal Mach-O with only a PowerPC slice gets
// signature_no_slice, and when the byte budget then has too little left for the SHA-256, the
// row says hash_budget_reached, the retryable reason its hash is missing, and is incomplete and
// not cached. With the budget left, the row keeps signature_no_slice and has its hash.
func TestTheBudgetIsReportedWhenItStopsTheHash(t *testing.T) {
	content := make([]byte, 4096+32)
	copy(content, "\xca\xfe\xba\xbe\x00\x00\x00\x01") // FAT_MAGIC, one slice
	copy(content[8:], []byte{0, 0, 0, 18, 0, 0, 0, 0, 0, 0, 0x10, 0, 0, 0, 0, 32, 0, 0, 0, 12})
	copy(content[4096:], "\xfe\xed\xfa\xce\x00\x00\x00\x12") // MH_MAGIC, CPU_TYPE_POWERPC
	path := filepath.Join(t.TempDir(), "tool")
	testutil.WriteFile(t, path, string(content))
	file, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = file.Close() }()
	info, err := file.Stat()
	if err != nil {
		t.Fatal(err)
	}
	for _, budget := range []int64{1024, 1 << 20} {
		state := settledState("darwin")
		state.maxHashBytes = budget
		found := state.inspectOpen(file, info)
		if budget < int64(len(content)) {
			if found.finding.Code != warnHashBudgetReached || found.complete || found.cacheable ||
				found.sha256 != "" {
				t.Errorf("budget %d: found %+v, want %s, incomplete and not cached", budget, found,
					warnHashBudgetReached)
			}
			continue
		}
		if found.finding.Code != warnSignatureNoSlice || found.complete || found.sha256 == "" {
			t.Errorf("budget %d: found %+v, want %s with the hash", budget, found,
				warnSignatureNoSlice)
		}
	}
}
