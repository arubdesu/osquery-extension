package utils

import (
	"context"
	"os/exec"
	"syscall"
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestStartInOwnGroup_NewSession(t *testing.T) {
	// A command in a session of its own has no controlling terminal, so sudo runs the CLI in its
	// own process group rather than in a new session on a pseudo-terminal, and the group kill
	// reaches it.
	cmd := exec.CommandContext(context.Background(), "/bin/sleep", "5")
	startInOwnGroup(cmd)
	if !assert.NoError(t, cmd.Start()) {
		return
	}
	defer func() {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
	}()
	sid, err := syscall.Getsid(cmd.Process.Pid)
	assert.NoError(t, err)
	assert.Equal(t, cmd.Process.Pid, sid)
}
