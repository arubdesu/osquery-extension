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

// TestIdentityKeyKeepsAllThreeWords: the key keeps the volume serial number and both halves of the
// 128-bit file ID, so two directories whose IDs share one half, as ReFS IDs can, have two keys.
func TestIdentityKeyKeepsAllThreeWords(t *testing.T) {
	information := fileIDInfo{VolumeSerialNumber: 0x1122334455667788,
		FileID: [16]byte{0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08,
			0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18}}
	want := [3]uint64{0x1122334455667788, 0x0807060504030201, 0x1817161514131211}
	if got := information.key(); got != want {
		t.Errorf("key %#x, want %#x", got, want)
	}
	other := information
	other.FileID[15] = 0x28
	if information.key() == other.key() {
		t.Errorf("keys of IDs differing only in their high half are equal, %#x", other.key())
	}
}

// TestAHomeReadAsAnEnvironmentHasAKey: an environment whose prefix is its root, such as a home
// environments.txt records, is opened for its 128-bit file ID, so it is not compared with another
// environment by the 64-bit file index, which is not unique on ReFS.
func TestAHomeReadAsAnEnvironmentHasAKey(t *testing.T) {
	parent := t.TempDir()
	root := filepath.Join(parent, "home")
	if err := os.Mkdir(root, 0o700); err != nil {
		t.Fatal(err)
	}
	home, err := directoryIdentity(root, ".")
	if err != nil {
		t.Fatal(err)
	}
	opened, err := directoryIdentity(parent, "home")
	if err != nil {
		t.Fatal(err)
	}
	if !home.keyed || !opened.keyed || home.key != opened.key {
		t.Errorf("home %+v, opened beneath its parent %+v, want both keyed with one key", home, opened)
	}
}
