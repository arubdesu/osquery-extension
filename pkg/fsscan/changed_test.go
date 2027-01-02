package fsscan

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// TestAFileWrittenDuringItsReadIsRefused: a file whose size or modification time is not what it was
// before the read is refused, and one that stayed as it was is read.
func TestAFileWrittenDuringItsReadIsRefused(t *testing.T) {
	path := filepath.Join(t.TempDir(), "go.mod")
	for name, change := range map[string]func() error{
		"unchanged": func() error { return nil },
		"longer":    func() error { return os.WriteFile(path, []byte("module example"), 0o600) },
		"rewritten": func() error { return os.Chtimes(path, time.Time{}, time.Now().Add(time.Minute)) },
	} {
		if err := os.WriteFile(path, []byte("module x"), 0o600); err != nil {
			t.Fatal(err)
		}
		file, err := os.Open(path)
		if err != nil {
			t.Fatal(err)
		}
		before, err := file.Stat()
		if err != nil {
			t.Fatal(err)
		}
		if err := change(); err != nil {
			t.Fatal(err)
		}
		data, err := readUnchanged(file, before, 1024)
		_ = file.Close()
		if changed := errors.Is(err, ErrChangedDuringRead); changed != (name != "unchanged") ||
			(changed && ClassifyError(err) != ClassChangedDuringRead) {
			t.Errorf("%s: error %v", name, err)
		}
		if name == "unchanged" && (err != nil || string(data) != "module x") {
			t.Errorf("unchanged: %q, %v, want the file's bytes", data, err)
		}
	}
}
