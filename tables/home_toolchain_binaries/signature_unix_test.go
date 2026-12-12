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
	want, err := machosig.Read(original, int64(len(content)), runtime.GOARCH)
	if err != nil {
		t.Fatal(err)
	}
	if published["format"] != formatMachO || published["signing_status"] != string(want.Status) ||
		published["cdhash"] != want.CDHash || published["signing_id"] != want.Identifier ||
		published["team_id"] != want.TeamID {
		t.Errorf("row = %v, want the signature %+v", published, want)
	}
}
