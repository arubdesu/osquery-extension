//go:build windows

package conda_packages

import (
	"encoding/binary"
	"os"
	"unsafe"

	"github.com/macadmins/osquery-extension/pkg/fsscan"
	"golang.org/x/sys/windows"
)

// openRootDir opens root, a directory, without following a reparse point at root itself:
// CreateFile with FILE_FLAG_OPEN_REPARSE_POINT opens a symbolic link, a junction or any other
// reparse point as itself, and FILE_FLAG_BACKUP_SEMANTICS opens a directory. The directory and
// reparse attributes are then read from that same handle, with GetFileInformationByHandle, so no
// second lookup by name can answer about another directory, as a check of an os.Lstat against
// the opened file would, since os.SameFile reads the file ID of an os.Lstat result by opening its
// path again (sameFile and loadFileId in os/types_windows.go). A reparse point is refused with
// ERROR_CANT_ACCESS_FILE, which fsscan.ClassifyError reports as a refused path, as it does for a
// reparse point it refuses, and a file that is not a directory as not regular.
func openRootDir(root string) (*os.File, error) {
	name, err := windows.UTF16PtrFromString(root)
	if err != nil {
		return nil, &os.PathError{Op: "open", Path: root, Err: err}
	}
	handle, err := windows.CreateFile(name, windows.GENERIC_READ,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE, nil,
		windows.OPEN_EXISTING, windows.FILE_FLAG_BACKUP_SEMANTICS|windows.FILE_FLAG_OPEN_REPARSE_POINT, 0)
	if err != nil {
		return nil, &os.PathError{Op: "open", Path: root, Err: err}
	}
	var information windows.ByHandleFileInformation
	if err := windows.GetFileInformationByHandle(handle, &information); err != nil {
		_ = windows.CloseHandle(handle)
		return nil, &os.PathError{Op: "open", Path: root, Err: err}
	}
	switch {
	case information.FileAttributes&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0:
		_ = windows.CloseHandle(handle)
		return nil, &os.PathError{Op: "open", Path: root, Err: windows.ERROR_CANT_ACCESS_FILE}
	case information.FileAttributes&windows.FILE_ATTRIBUTE_DIRECTORY == 0:
		_ = windows.CloseHandle(handle)
		return nil, &os.PathError{Op: "open", Path: root, Err: fsscan.ErrNotRegular}
	}
	return os.NewFile(uintptr(handle), root), nil
}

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
