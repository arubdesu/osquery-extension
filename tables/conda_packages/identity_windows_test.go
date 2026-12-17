//go:build windows

package conda_packages

import (
	"os"
	"path/filepath"
	"testing"
)

// TestIdentityKeyIsTheFileIDInfo: the key of an open directory is the volume serial number and the
// 128-bit file ID FILE_ID_INFO states, the same for the directory opened twice and different for
// two directories.
func TestIdentityKeyIsTheFileIDInfo(t *testing.T) {
	root := t.TempDir()
	key := func(name string) [3]uint64 {
		t.Helper()
		dir, err := os.Open(filepath.Join(root, name))
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = dir.Close() }()
		got, ok := identityKey(dir, nil)
		if !ok {
			t.Fatalf("%s: no key", name)
		}
		return got
	}
	for _, name := range []string{"a", "b"} {
		if err := os.Mkdir(filepath.Join(root, name), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	if first, again, other := key("a"), key("a"), key("b"); first != again || first == other {
		t.Errorf("keys a %v, a again %v, b %v, want a stable and distinct from b", first, again, other)
	}
}
