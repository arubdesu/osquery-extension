//go:build windows

package ruby_packages

// systemBase is unused on Windows, which has no system gem directories at a fixed path.
const systemBase = `\`

// dirOwner reports no owner on Windows, which has no system gem directories at a fixed path.
var dirOwner = func(string) (string, bool, error) { return "", false, nil }

// groupInstalls is false on Windows, which has no system gem directories at a fixed path.
func groupInstalls(string, string) bool { return false }
