package utils

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os/exec"
	"time"
)

type CmdRunner interface {
	RunCmd(name string, arg ...string) ([]byte, error)
	RunCmdWithStdin(name string, stdin string, arg ...string) ([]byte, error)
}

type ExecCmdRunner struct{}

type Runner struct {
	Runner CmdRunner
}

// New creates a new Runner struct
func NewRunner() Runner {
	return Runner{
		Runner: &ExecCmdRunner{},
	}
}

func (r ExecCmdRunner) RunCmd(name string, arg ...string) ([]byte, error) {
	cmd := exec.Command(name, arg...)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	output, err := cmd.Output()
	if err != nil {
		return output, errors.New(stderr.String())
	}
	return output, nil
}

func (r *ExecCmdRunner) RunCmdWithStdin(name string, stdin string, arg ...string) ([]byte, error) {
	cmd := exec.Command(name, arg...)
	cmd.Stdin = bytes.NewBuffer([]byte(stdin))
	var stderr bytes.Buffer
	cmd.Stderr = &stderr

	output, err := cmd.Output()
	if err != nil {
		return output, errors.New(stderr.String())
	}
	return output, nil
}

// ErrCommandTimeout is returned (wrapped) when a command run by
// ExecCmdCombinedRunner exceeds its Timeout and is killed.
var ErrCommandTimeout = errors.New("command timed out")

// ExecCmdCombinedRunner runs commands capturing stdout and stderr as one
// stream, for CLIs that write their output to stderr. A non-zero Timeout
// kills the command once the deadline passes.
type ExecCmdCombinedRunner struct {
	Timeout time.Duration
}

func NewCombinedRunner() Runner {
	return Runner{
		Runner: &ExecCmdCombinedRunner{},
	}
}

func NewCombinedRunnerWithTimeout(timeout time.Duration) Runner {
	return Runner{
		Runner: &ExecCmdCombinedRunner{Timeout: timeout},
	}
}

func (r *ExecCmdCombinedRunner) RunCmd(name string, arg ...string) ([]byte, error) {
	return r.run(name, nil, arg...)
}

func (r *ExecCmdCombinedRunner) RunCmdWithStdin(name string, stdin string, arg ...string) ([]byte, error) {
	return r.run(name, bytes.NewBufferString(stdin), arg...)
}

func (r *ExecCmdCombinedRunner) run(name string, stdin *bytes.Buffer, arg ...string) ([]byte, error) {
	ctx := context.Background()
	if r.Timeout > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, r.Timeout)
		defer cancel()
	}
	cmd := exec.CommandContext(ctx, name, arg...)
	// At the deadline, the command's process group gets SIGTERM rather than the command alone
	// getting SIGKILL, so a command that runs another as its child, as sudo does, can forward the
	// signal, and the child gets it directly as well. Windows keeps the default kill.
	startInOwnGroup(cmd)
	// A command still running a second after SIGTERM is killed, and a grandchild holding the
	// output pipe does not keep Wait blocked past that second.
	cmd.WaitDelay = time.Second
	if stdin != nil {
		cmd.Stdin = stdin
	}
	output, err := cmd.CombinedOutput()
	// A command that exited 0 before the deadline keeps its output, even when the deadline has
	// passed by the time this runs.
	if err != nil && ctx.Err() == context.DeadlineExceeded {
		// Whatever is left of the group, such as a child that ignored SIGTERM, is killed before
		// returning, so a retry never runs beside it.
		stopGroup(cmd)
		return output, fmt.Errorf("%s: %w after %s", name, ErrCommandTimeout, r.Timeout)
	}
	if err != nil {
		return output, &CommandError{Output: string(output), Err: err}
	}
	return output, nil
}

// CommandError is the error ExecCmdCombinedRunner returns for a command that ran and failed or
// could not start. Its text is the command's combined output, or the cause when there is none,
// and errors.As reaches the underlying *exec.ExitError, whose ExitCode method gives the exit
// status.
type CommandError struct {
	Output string
	Err    error
}

// Error returns the output, or the cause when the command wrote nothing, such as when it could not
// start.
func (commandErr *CommandError) Error() string {
	if commandErr.Output == "" && commandErr.Err != nil {
		return commandErr.Err.Error()
	}
	return commandErr.Output
}

func (commandErr *CommandError) Unwrap() error { return commandErr.Err }
