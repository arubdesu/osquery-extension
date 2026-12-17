//go:build windows

package conda_packages

import (
	"os"
	"syscall"
)

// identityKey is the volume serial number and file index GetFileInformationByHandle states for
// the open directory dir, the values os.SameFile compares on Windows (sameFile in
// os/types_windows.go), so identities finds a directory read before in one map lookup. They are
// not in the information os.File.Stat returns, so they are read from dir's handle. ok is false
// when there is no open directory, such as for a home read as an environment, which is only
// stated, or the call fails, and identities then compares with os.SameFile.
func identityKey(dir *os.File, _ os.FileInfo) (key [2]uint64, ok bool) {
	if dir == nil {
		return key, false
	}
	raw, err := dir.SyscallConn()
	if err != nil {
		return key, false
	}
	var information syscall.ByHandleFileInformation
	var callErr error
	if err := raw.Control(func(handle uintptr) {
		callErr = syscall.GetFileInformationByHandle(syscall.Handle(handle), &information)
	}); err != nil || callErr != nil {
		return key, false
	}
	return [2]uint64{uint64(information.VolumeSerialNumber),
		uint64(information.FileIndexHigh)<<32 | uint64(information.FileIndexLow)}, true
}
