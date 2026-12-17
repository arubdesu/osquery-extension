package conda_packages

import "golang.org/x/sys/windows"

// programDataDir is the ProgramData known folder, `%ALLUSERSPROFILE%`, where the installers put
// an all-users installation (CONSTRUCT.md in conda/constructor at 3.18.0). Windows lets it be
// moved off drive C.
func programDataDir() (string, error) {
	return windows.KnownFolderPath(windows.FOLDERID_ProgramData, windows.KF_FLAG_DEFAULT)
}
