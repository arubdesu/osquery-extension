//go:build windows

package ruby_packages

// dirOwner reports no owner on Windows, which has no system gem directories at a fixed path.
func dirOwner(string) (string, bool, error) { return "", false, nil }
