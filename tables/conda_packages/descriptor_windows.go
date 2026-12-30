//go:build windows

package conda_packages

import (
	"os"

	"github.com/macadmins/osquery-extension/pkg/fsscan"
	"golang.org/x/sys/windows"
)

// descriptorRefusal returns why an open file must not be read for owner, an account's whole SID,
// or nil, with the refusals seams.ReadOpts asks fsscan.ReadProjectFile to make, from the open
// handle, so no second lookup by name can answer about another file: a file with more than one
// link, from GetFileInformationByHandle, and a file whose owner, from GetSecurityInfo, is neither
// owner nor LocalSystem, BUILTIN\Administrators or TrustedInstaller, or cannot be read. owner ""
// skips the owner check, as fsscan does.
func descriptorRefusal(file *os.File, _ os.FileInfo, owner string) error {
	var information windows.ByHandleFileInformation
	if err := windows.GetFileInformationByHandle(windows.Handle(file.Fd()), &information); err != nil {
		return fsscan.ErrNotRegular
	}
	if information.NumberOfLinks > 1 {
		return fsscan.ErrHardLink
	}
	if owner == "" {
		return nil
	}
	descriptor, err := windows.GetSecurityInfo(windows.Handle(file.Fd()), windows.SE_FILE_OBJECT,
		windows.OWNER_SECURITY_INFORMATION)
	if err != nil {
		return fsscan.ErrOwnerMismatch
	}
	sid, _, err := descriptor.Owner()
	if err != nil || sid == nil {
		return fsscan.ErrOwnerMismatch
	}
	switch sid.String() {
	case owner, localSystemSID, "S-1-5-32-544",
		"S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464":
		return nil
	}
	return fsscan.ErrOwnerMismatch
}
