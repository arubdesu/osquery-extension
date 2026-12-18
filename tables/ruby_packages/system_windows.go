//go:build windows

package ruby_packages

// systemBase is unused on Windows, which has no system gem directories at a fixed path.
const systemBase = `\`

// dirOwner reports no owner on Windows, which has no system gem directories at a fixed path.
func dirOwner(string) (string, bool, error) { return "", false, nil }
