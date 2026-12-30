//go:build windows

package conda_packages

import (
	"os"
	"path/filepath"
	"testing"
	"unsafe"

	"github.com/macadmins/osquery-extension/pkg/fsscan"
	"github.com/macadmins/osquery-extension/pkg/testutil"
	"golang.org/x/sys/windows"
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

// TestOpenRootDirRefusesAReparsePoint: a root that is a junction or a symbolic link to a
// directory is refused from the handle opened without following it, and a directory is opened.
func TestOpenRootDirRefusesAReparsePoint(t *testing.T) {
	parent := t.TempDir()
	target := filepath.Join(parent, "target")
	if err := os.Mkdir(target, 0o700); err != nil {
		t.Fatal(err)
	}
	dir, err := openRootDir(target)
	if err != nil {
		t.Fatalf("a directory: %v", err)
	}
	if info, err := dir.Stat(); err != nil || !info.IsDir() {
		t.Errorf("a directory: stat %v, %v, want a directory", info, err)
	}
	_ = dir.Close()
	file := filepath.Join(parent, "file")
	if err := os.WriteFile(file, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if dir, err := openRootDir(file); err == nil {
		_ = dir.Close()
		t.Errorf("a file was opened")
	}
	// A host that cannot create symbolic links skips only this case.
	t.Run("symbolic link", func(t *testing.T) {
		link := filepath.Join(parent, "link")
		if err := os.Symlink(target, link); err != nil {
			t.Skipf("no symbolic link: %v", err)
		}
		if dir, err := openRootDir(link); err == nil {
			_ = dir.Close()
			t.Errorf("a symbolic link to a directory was opened")
		} else if fsscan.ClassifyError(err) != fsscan.ClassRefusedPath {
			t.Errorf("a symbolic link: %v, want a refused path", err)
		}
	})
}

// TestOpenRootDirRefusesAJunctionInAParent: FILE_FLAG_OPEN_REPARSE_POINT stops only at the last
// component, so a root reached through a junction in a parent is refused from the path the handle
// states, and the same directory by its own path, including from a temporary directory whose path
// may have short 8.3 names, is opened.
func TestOpenRootDirRefusesAJunctionInAParent(t *testing.T) {
	parent := t.TempDir()
	home := filepath.Join(parent, "real", "home")
	if err := os.MkdirAll(home, 0o700); err != nil {
		t.Fatal(err)
	}
	testutil.Junction(t, filepath.Join(parent, "link"), filepath.Join(parent, "real"))
	dir, err := openRootDir(filepath.Join(parent, "link", "home"))
	if err == nil {
		_ = dir.Close()
		t.Fatal("a root below a junction was opened")
	}
	if fsscan.ClassifyError(err) != fsscan.ClassRefusedPath {
		t.Errorf("a root below a junction: %v, want a refused path", err)
	}
	dir, err = openRootDir(home)
	if err != nil {
		t.Fatalf("the same directory by its own path: %v", err)
	}
	_ = dir.Close()
}

// TestOpenRootDirRefusesACaseDistinctJunction: in a directory with case sensitivity enabled, a
// junction `env` to its sibling `ENV` states a path that differs from the one opened only in case,
// which is refused, while a root written in another case in a directory that does not distinguish
// case is opened. A host that cannot enable case sensitivity skips the first case.
func TestOpenRootDirRefusesACaseDistinctJunction(t *testing.T) {
	parent := t.TempDir()
	mixed := filepath.Join(parent, "Mixed")
	if err := os.Mkdir(mixed, 0o700); err != nil {
		t.Fatal(err)
	}
	dir, err := openRootDir(filepath.Join(parent, "mixed"))
	if err != nil {
		t.Fatalf("a root in another case in a case-insensitive directory: %v", err)
	}
	_ = dir.Close()
	t.Run("case-sensitive parent", func(t *testing.T) {
		scan := filepath.Join(parent, "scan")
		if err := os.Mkdir(scan, 0o700); err != nil {
			t.Fatal(err)
		}
		name, err := windows.UTF16PtrFromString(scan)
		if err != nil {
			t.Fatal(err)
		}
		handle, err := windows.CreateFile(name, windows.FILE_WRITE_ATTRIBUTES|windows.FILE_READ_ATTRIBUTES,
			windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE, nil,
			windows.OPEN_EXISTING, windows.FILE_FLAG_BACKUP_SEMANTICS, 0)
		if err != nil {
			t.Fatal(err)
		}
		information := fileCaseSensitiveInfo{Flags: windows.FILE_CS_FLAG_CASE_SENSITIVE_DIR}
		err = windows.SetFileInformationByHandle(handle, windows.FileCaseSensitiveInfo,
			(*byte)(unsafe.Pointer(&information)), uint32(unsafe.Sizeof(information)))
		_ = windows.CloseHandle(handle)
		if err != nil {
			t.Skipf("no case-sensitive directory: %v", err)
		}
		if err := os.MkdirAll(filepath.Join(scan, "ENV", "prefix"), 0o700); err != nil {
			t.Fatal(err)
		}
		testutil.Junction(t, filepath.Join(scan, "env"), filepath.Join(scan, "ENV"))
		dir, err := openRootDir(filepath.Join(scan, "env", "prefix"))
		if err == nil {
			_ = dir.Close()
			t.Fatal("a root below a junction to a case-distinct sibling was opened")
		}
		if fsscan.ClassifyError(err) != fsscan.ClassRefusedPath {
			t.Errorf("a root below a case-distinct junction: %v, want a refused path", err)
		}
		dir, err = openRootDir(filepath.Join(scan, "ENV", "prefix"))
		if err != nil {
			t.Fatalf("the same directory by its own path: %v", err)
		}
		_ = dir.Close()
	})
}
