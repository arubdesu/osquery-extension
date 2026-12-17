//go:build windows

package conda_packages

import (
	"encoding/binary"
	"os"
	"unsafe"

	"golang.org/x/sys/windows"
)

// fileIDInfo is FILE_ID_INFO (winbase.h): the volume serial number and the 128-bit file ID.
type fileIDInfo struct {
	VolumeSerialNumber uint64
	FileID             [16]byte
}

// identityKey is the volume serial number and 128-bit file ID GetFileInformationByHandleEx states
// with FileIdInfo for the open directory dir, so identities finds a directory read before in one
// map lookup. The 64-bit file index GetFileInformationByHandle states, which os.SameFile compares
// (sameFile in os/types_windows.go), is not guaranteed to be unique on ReFS, which has 128-bit file
// IDs (BY_HANDLE_FILE_INFORMATION in the Win32 documentation), so two environments on a ReFS
// volume, such as a Dev Drive, could share it and the second would be taken for the first. ok is
// false when there is no open directory, such as for a home read as an environment that could not
// be opened as the directory stated, or the call fails, as on a file system without file IDs, and
// identities then compares with os.SameFile.
func identityKey(dir *os.File, _ os.FileInfo) (key [3]uint64, ok bool) {
	if dir == nil {
		return key, false
	}
	raw, err := dir.SyscallConn()
	if err != nil {
		return key, false
	}
	var information fileIDInfo
	var callErr error
	if err := raw.Control(func(handle uintptr) {
		callErr = windows.GetFileInformationByHandleEx(windows.Handle(handle), windows.FileIdInfo,
			(*byte)(unsafe.Pointer(&information)), uint32(unsafe.Sizeof(information)))
	}); err != nil || callErr != nil {
		return key, false
	}
	return information.key(), true
}

// key is the volume serial number and the two 64-bit halves of the file ID, low half first, as
// FILE_ID_128 stores its bytes in little-endian order on Windows, each kept whole.
func (information fileIDInfo) key() [3]uint64 {
	return [3]uint64{information.VolumeSerialNumber,
		binary.LittleEndian.Uint64(information.FileID[:8]),
		binary.LittleEndian.Uint64(information.FileID[8:])}
}
