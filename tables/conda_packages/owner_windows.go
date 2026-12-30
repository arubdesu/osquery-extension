//go:build windows

package conda_packages

import "github.com/macadmins/osquery-extension/pkg/fsscan"

// localSystemSID is LocalSystem's SID. An owner check against it reads the files LocalSystem,
// BUILTIN\Administrators or TrustedInstaller own, the privileged owners fsscan.ReadOpts admits for
// any account, and refuses a file a regular account owns.
const localSystemSID = "S-1-5-18"

// systemOwner returns the account a system location's files must belong to, and whether the
// location is there. An all-users installation under C:\ProgramData is written by an elevated
// installer, so its files belong to a privileged owner.
//
// An absent location, or one that is not a directory, is not there, and is silent. A failure to
// open or stat one that is there is returned, so it is reported rather than taken for absence.
func systemOwner(root, rel string) (owner string, present bool, err error) {
	dir, err := fsscan.OpenBeneath(root, rel)
	if absent(err) {
		return "", false, nil
	}
	if err != nil {
		return "", false, err
	}
	defer func() { _ = dir.Close() }()
	info, err := dir.Stat()
	if err != nil {
		return "", false, err
	}
	if !info.IsDir() {
		return "", false, nil
	}
	return localSystemSID, true, nil
}
