package utils

import "os/exec"

// startInOwnGroup keeps the default kill on Windows, which has no process groups to signal.
func startInOwnGroup(cmd *exec.Cmd) {}

// stopGroup has nothing to do on Windows.
func stopGroup(cmd *exec.Cmd) {}
