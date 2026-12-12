//go:build !windows

package utils

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
)

// TestExecCmdCombinedRunner_Timeout_LetsCommandStopItsChild stands in for sudo, which runs the
// command as a child, forwards SIGTERM to it, and cannot forward SIGKILL. The child must be gone
// when RunCmd returns.
func TestExecCmdCombinedRunner_Timeout_LetsCommandStopItsChild(t *testing.T) {
	pidFile := filepath.Join(t.TempDir(), "child.pid")
	script := "sleep 30 & child=$!\necho \"$child\" > \"$1\"\n" +
		"trap 'kill $child; exit 143' TERM\nwait $child\n"
	runner := &ExecCmdCombinedRunner{Timeout: 300 * time.Millisecond}
	// The PID file is the script's $1, so a space in TMPDIR does not split it.
	_, err := runner.RunCmd("/bin/sh", "-c", script, "sh", pidFile)
	assert.ErrorIs(t, err, ErrCommandTimeout)

	pidText, readErr := os.ReadFile(pidFile)
	if !assert.NoError(t, readErr) {
		return
	}
	pid, convErr := strconv.Atoi(strings.TrimSpace(string(pidText)))
	if !assert.NoError(t, convErr) {
		return
	}
	// The trap's kill is delivered before sh exits, so the child is dead or exiting by now.
	// Allow a moment for it to be reaped by init.
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		gone, inspectErr := childGone(pid)
		if inspectErr != nil {
			_ = syscall.Kill(pid, syscall.SIGKILL)
			t.Fatal(inspectErr)
		}
		if gone {
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
	_ = syscall.Kill(pid, syscall.SIGKILL)
	t.Errorf("child %d still running after the timeout", pid)
}

// TestExecCmdCombinedRunner_Timeout_StopsChildThatIgnoresSIGTERM stands in for sudo running a
// command that ignores SIGTERM: the parent forwards SIGTERM and keeps waiting, so it is killed a
// second later, and the child must not outlive it.
func TestExecCmdCombinedRunner_Timeout_StopsChildThatIgnoresSIGTERM(t *testing.T) {
	pidFile := filepath.Join(t.TempDir(), "child.pid")
	script := "(trap '' TERM; exec sleep 30) & child=$!\necho \"$child\" > \"$1\"\n" +
		"trap 'kill -TERM $child' TERM\nwhile kill -0 $child 2>/dev/null; do wait $child; done\n"
	runner := &ExecCmdCombinedRunner{Timeout: 300 * time.Millisecond}
	// The PID file is the script's $1, so a space in TMPDIR does not split it.
	_, err := runner.RunCmd("/bin/sh", "-c", script, "sh", pidFile)
	assert.ErrorIs(t, err, ErrCommandTimeout)

	pidText, readErr := os.ReadFile(pidFile)
	if !assert.NoError(t, readErr) {
		return
	}
	pid, convErr := strconv.Atoi(strings.TrimSpace(string(pidText)))
	if !assert.NoError(t, convErr) {
		return
	}
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		gone, inspectErr := childGone(pid)
		if inspectErr != nil {
			_ = syscall.Kill(pid, syscall.SIGKILL)
			t.Fatal(inspectErr)
		}
		if gone {
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
	_ = syscall.Kill(pid, syscall.SIGKILL)
	t.Errorf("child %d still running after the timeout", pid)
}

// childGone reports whether pid no longer runs: it does not exist, or it is a zombie its new
// parent has not reaped yet. A ps that fails while pid still exists is an error, not a
// termination.
func childGone(pid int) (bool, error) {
	if errors.Is(syscall.Kill(pid, 0), syscall.ESRCH) {
		return true, nil
	}
	state, err := exec.Command("/bin/ps", "-o", "stat=", "-p", strconv.Itoa(pid)).Output()
	if err != nil {
		// ps exits non-zero when pid is gone, which it can be by now.
		if errors.Is(syscall.Kill(pid, 0), syscall.ESRCH) {
			return true, nil
		}
		return false, fmt.Errorf("inspecting child %d with ps: %w", pid, err)
	}
	return strings.HasPrefix(strings.TrimSpace(string(state)), "Z"), nil
}

func TestStartInOwnGroup_CancelAfterExitIsProcessDone(t *testing.T) {
	// Cancellation can run after Wait has reaped a command that exited 0. The group is gone, and
	// that must read as os.ErrProcessDone, not as a cancellation error that discards the output.
	cmd := exec.CommandContext(context.Background(), "/usr/bin/true")
	startInOwnGroup(cmd)
	if !assert.NoError(t, cmd.Run()) {
		return
	}
	assert.ErrorIs(t, cmd.Cancel(), os.ErrProcessDone)
}

func TestStartInOwnGroup_CancelThatSignalsAProcessIsNotProcessDone(t *testing.T) {
	// Once Cancel has sent SIGTERM to a process in the group, it must not return
	// os.ErrProcessDone, even when the leader is already reaped: a command that catches SIGTERM
	// and exits 0 would then read as a success with partial output instead of a timeout.
	cmd := exec.CommandContext(context.Background(), "/bin/sh", "-c", "sleep 30 & exit 0")
	startInOwnGroup(cmd)
	if !assert.NoError(t, cmd.Run()) {
		return
	}
	defer stopGroup(cmd)
	assert.NoError(t, cmd.Cancel())
}
