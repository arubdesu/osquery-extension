// Package profiles runs /usr/bin/profiles for its XML output and decodes it, for the tables that
// read installed configuration profiles.
package profiles

import (
	"fmt"
	"os/exec"

	"github.com/micromdm/plist"
)

const binaryPath = "/usr/bin/profiles"

var execCommand = exec.Command

// RunXML runs `/usr/bin/profiles <flag> -o stdout-xml` and returns its standard output, with the
// error exec.Cmd.Output returns, unwrapped, so callers keep their own messages.
func RunXML(flag string) ([]byte, error) {
	return execCommand(binaryPath, flag, "-o", "stdout-xml").Output()
}

// DecodeXML decodes the XML RunXML returns into out.
func DecodeXML(data []byte, out any) error {
	if err := plist.Unmarshal(data, out); err != nil {
		return fmt.Errorf("unmarshal profiles output: %w", err)
	}
	return nil
}
