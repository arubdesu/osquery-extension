//go:build darwin || linux

package fsscan

import (
	"os"
	"path/filepath"
	"syscall"
	"testing"
)

// TestASocketIsNotARegularFile: a socket with the name of a file a table reads cannot be opened, and
// is reported as what it is.
func TestASocketIsNotARegularFile(t *testing.T) {
	// A socket's path has a short limit, which the test's own folder can be over.
	dir, err := os.MkdirTemp("/tmp", "fsscan")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	if dir, err = filepath.EvalSymlinks(dir); err != nil {
		t.Fatal(err)
	}
	socket, err := syscall.Socket(syscall.AF_UNIX, syscall.SOCK_STREAM, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = syscall.Close(socket) }()
	if err := syscall.Bind(socket, &syscall.SockaddrUnix{Name: filepath.Join(dir, "go.mod")}); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadBoundedUnder(dir, "go.mod", ReadOpts{MaxSize: 1024}); ClassifyError(err) != ClassNotRegular {
		t.Errorf("error = %v, class %s, want %s", err, ClassifyError(err), ClassNotRegular)
	}
}
