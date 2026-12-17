//go:build !windows

package conda_packages

import "errors"

// programDataDir is the ProgramData known folder, which only Windows has.
func programDataDir() (string, error) {
	return "", errors.New("ProgramData is a Windows known folder")
}
