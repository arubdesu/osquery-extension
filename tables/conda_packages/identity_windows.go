//go:build windows

package conda_packages

import (
	"encoding/binary"
	"os"
	"unsafe"

	"github.com/macadmins/osquery-extension/pkg/fsscan"
	"golang.org/x/sys/windows"
)

// openRootDir opens root, a directory, as fsscan opens the base of a path it reads beneath on
// Windows: root is stated without following a reparse point, one that is a symbolic link, a
// junction or another reparse point is refused, and the directory opened must be the one
// stated, so a link swapped in between is refused rather than taken for root. A refusal is
// ERROR_CANT_ACCESS_FILE, which fsscan.ClassifyError reports as a refused path, as it does for a
// reparse point it refuses.
func openRootDir(root string) (*os.File, error) {
	refused := &os.PathError{Op: "open", Path: root, Err: windows.ERROR_CANT_ACCESS_FILE}
	before, err := os.Lstat(root)
	switch {
	case err != nil:
		return nil, err
	case before.Mode()&(os.ModeSymlink|os.ModeIrregular) != 0:
		return nil, refused
	case !before.IsDir():
		return nil, &os.PathError{Op: "open", Path: root, Err: fsscan.ErrNotRegular}
	}
	dir, err := os.Open(root)
	if err != nil {
		return nil, err
	}
	after, err := dir.Stat()
	if err != nil || !os.SameFile(before, after) {
		_ = dir.Close()
		if err != nil {
			return nil, err
		}
		return nil, refused
	}
	return dir, nil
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
