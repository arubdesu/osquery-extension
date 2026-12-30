//go:build darwin || linux

package home_toolchain_binaries

import (
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"

	"github.com/macadmins/osquery-extension/pkg/fsscan"
	"github.com/macadmins/osquery-extension/pkg/testutil"
)

// TestSettledMeansBothTimesBeforeTheWindow: a file is settled only when its modification and
// status change times are both more than settleWindow before the read. A write after the read
// stamps a status change time after the read, which is more than settleWindow after the cached
// one, so it cannot equal it.
func TestSettledMeansBothTimesBeforeTheWindow(t *testing.T) {
	start := time.Now()
	at := func(offset time.Duration) syscall.Timespec {
		return syscall.NsecToTimespec(start.Add(offset).UnixNano())
	}
	old, recent := at(-settleWindow-time.Second), at(-settleWindow+time.Second)
	for name, test := range map[string]struct {
		id   fileID
		want bool
	}{
		"both old":           {fileID{modified: old, changed: old}, true},
		"recent change time": {fileID{modified: old, changed: recent}, false},
		"recent modified":    {fileID{modified: recent, changed: old}, false},
	} {
		if got := test.id.settledBefore(start); got != test.want {
			t.Errorf("%s: settledBefore = %v, want %v", name, got, test.want)
		}
	}
}

// TestALinkReplacedWhileItIsReadIsReportedChanged: a link replaced by a regular file after its
// identity is read fails readlinkat with EINVAL, and a link whose owner is not the listed one is
// refused before its text is read, so both rows are file_changed_during_read with no link
// columns rather than link_unreadable.
func TestALinkReplacedWhileItIsReadIsReportedChanged(t *testing.T) {
	home := filepath.Join(t.TempDir(), "alice")
	link := filepath.Join(home, "go", "bin", "tool")
	testutil.WriteFile(t, filepath.Join(home, "go", "bin", "real"), "#!/bin/sh\n")
	uid, _ := testutil.Account()
	for name, test := range map[string]struct {
		owner   string
		replace bool
	}{
		"replaced by a regular file": {uid, true},
		"another owner":              {"1" + uid, false},
	} {
		if err := os.RemoveAll(link); err != nil {
			t.Fatal(err)
		}
		symlink(t, "real", link)
		state := newQueryState(nil, testSeams(), "linux")
		read := false
		state.readLink = func(string, string, string) (string, error) {
			read = true
			if test.replace {
				if err := os.Remove(link); err != nil {
					t.Fatal(err)
				}
				testutil.WriteFile(t, link, "#!/bin/sh\n")
			}
			return "", syscall.EINVAL
		}
		entry := binaryEntry{}
		target, _, warning := state.followLink(home, fsscan.ClassNone, "go/bin", "tool", test.owner,
			&entry)
		if target != "" || warning.Code != warnFileChanged || entry.LinkStatus != "" ||
			entry.LinkTarget != "" {
			t.Errorf("%s: followLink = %q %+v, entry %+v, want file_changed_during_read with no "+
				"link columns", name, target, warning, entry)
		}
		if read != test.replace {
			t.Errorf("%s: text read %v, want %v", name, read, test.replace)
		}
	}
}

// TestAFullCacheEvictsOneEntry: storing into a full cache makes room by removing one entry, not
// every entry, so a query that visits one file more than the cache holds still finds the rest
// cached on the next query.
func TestAFullCacheEvictsOneEntry(t *testing.T) {
	clearCache()
	defer clearCache()
	for inode := range int64(maxCachedInspections) {
		store(fileID{inode: inode}, true, inspection{complete: true})
	}
	store(fileID{inode: maxCachedInspections}, true, inspection{complete: true})
	cacheMutex.Lock()
	size := len(cache)
	_, kept := cache[fileID{inode: maxCachedInspections}]
	cacheMutex.Unlock()
	if size != maxCachedInspections || !kept {
		t.Errorf("cache holds %d entries, new one kept %v, want %d and kept", size, kept,
			maxCachedInspections)
	}
}
