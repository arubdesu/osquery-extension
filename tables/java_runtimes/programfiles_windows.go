//go:build windows

package java_runtimes

import "golang.org/x/sys/windows"

// defaultSystemRoot is the Program Files folder the shell reports for a 64-bit process, where the
// JDK installers put each vendor's folder, and ok is false when it cannot be determined. The
// shell answers from the system's own record of the folder, not from an environment variable.
func defaultSystemRoot() (root string, ok bool) {
	path, err := windows.KnownFolderPath(windows.FOLDERID_ProgramFiles, windows.KF_FLAG_DEFAULT)
	return path, err == nil && path != ""
}
