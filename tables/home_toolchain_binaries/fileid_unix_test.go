//go:build darwin || linux

package home_toolchain_binaries

import (
	"syscall"
	"testing"
	"time"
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
