//go:build !windows

package utils

import (
	"errors"
	"os"
	"os/exec"
	"syscall"
	"time"
)

// groupGoneWait bounds how long stopGroup waits for a killed process group to be reaped.
const groupGoneWait = time.Second

// startInOwnGroup starts cmd in a session of its own, which is also a process group of its own,
// and makes cancellation send SIGTERM to the whole group. A command such as sudo can then forward
// the signal, and a child it started gets the signal even when the command itself is gone. The
// new session has no controlling terminal, so sudo does not move the child into a session on a
// pseudo-terminal, out of the group's reach.
func startInOwnGroup(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	cmd.Cancel = func() error {
		// Cancellation can run after Wait has reaped a command that exited, when the group is
		// gone. os.ErrProcessDone tells Wait that, so a successful run keeps its result.
		if err := syscall.Kill(-cmd.Process.Pid, syscall.SIGTERM); errors.Is(err, syscall.ESRCH) {
			return os.ErrProcessDone
		} else if err != nil {
			return err
		}
		return nil
	}
}

// stopGroup kills what is left of the process group led by cmd after a timeout, such as a child
// that ignored SIGTERM, which outlives a SIGKILL sent to its parent alone. It returns once no
// process is left in the group, or after groupGoneWait.
func stopGroup(cmd *exec.Cmd) {
	if cmd.Process == nil {
		return
	}
	group := -cmd.Process.Pid
	if errors.Is(syscall.Kill(group, syscall.SIGKILL), syscall.ESRCH) {
		return
	}
	deadline := time.Now().Add(groupGoneWait)
	for time.Now().Before(deadline) {
		if errors.Is(syscall.Kill(group, 0), syscall.ESRCH) {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
}
