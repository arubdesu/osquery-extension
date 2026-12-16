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
func systemOwner(root, rel string) (string, bool) {
	dir, err := fsscan.OpenBeneath(root, rel)
	if err != nil {
		return "", false
	}
	defer func() { _ = dir.Close() }()
	info, err := dir.Stat()
	if err != nil || !info.IsDir() {
		return "", false
	}
	return localSystemSID, true
}
