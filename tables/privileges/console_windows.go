package privileges

import "errors"

// consoleOwnerUID has no Windows counterpart. privileges_events is registered on macOS only.
func consoleOwnerUID() (uint32, error) {
	return 0, errors.New("no console device on Windows")
}
