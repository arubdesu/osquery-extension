//go:build windows

package conda_packages

import (
	"encoding/binary"
	"os"
	"path/filepath"
	"strings"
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
//
// FILE_FLAG_OPEN_REPARSE_POINT applies to the last component only, so a junction or symbolic link
// in a parent of root is still followed. The handle is therefore also refused, the same way, when
// the path GetFinalPathNameByHandle states for it, which resolves every reparse point on the way,
// differs from root with only its short 8.3 names expanded by GetLongPathName, which keeps each
// component's own name, compared as sameFinalPath does: a component in another case is accepted
// only in a directory that does not distinguish case. A reparse point in any parent, whether it
// was there before the open or was swapped in just before it, makes the two differ, so the
// directory opened is the one root names with no reparse point on the way. A root on a
// substituted drive, a mapped network drive or a volume mounted in a folder states another path
// too, and is refused. pkg/fsscan opens the base of the files it reads beneath by path, with
// os.Lstat and os.OpenRoot, so this check covers the identity handle only, not the reads that
// follow.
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
	case !openedAt(handle, root):
		_ = windows.CloseHandle(handle)
		return nil, &os.PathError{Op: "open", Path: root, Err: windows.ERROR_CANT_ACCESS_FILE}
	}
	return os.NewFile(uintptr(handle), root), nil
}

// fileNameNormalized and volumeNameDOS are GetFinalPathNameByHandle's FILE_NAME_NORMALIZED and
// VOLUME_NAME_DOS flags (fileapi.h): the normalized path, with a drive letter.
const (
	fileNameNormalized = 0x0
	volumeNameDOS      = 0x0
)

// openedAt reports whether the directory open at handle is at root with no reparse point on the
// way: the path GetFinalPathNameByHandle states for it, without its `\\?\` prefix, is root with
// its short names expanded, as sameFinalPath compares them, so a component written in another
// case than the directory's own name is accepted only in a directory that does not distinguish
// case. Either call failing is a mismatch.
func openedAt(handle windows.Handle, root string) bool {
	want, err := pathByCall(filepath.Clean(root), func(name *uint16, buffer []uint16) (uint32, error) {
		return windows.GetLongPathName(name, &buffer[0], uint32(len(buffer)))
	})
	if err != nil {
		return false
	}
	got, err := pathByCall("", func(_ *uint16, buffer []uint16) (uint32, error) {
		return windows.GetFinalPathNameByHandle(handle, &buffer[0], uint32(len(buffer)),
			fileNameNormalized|volumeNameDOS)
	})
	if err != nil {
		return false
	}
	if rest, unc := strings.CutPrefix(got, `\\?\UNC\`); unc {
		got = `\\` + rest
	} else {
		got = strings.TrimPrefix(got, `\\?\`)
	}
	got, want = filepath.Clean(got), filepath.Clean(want)
	return sameFinalPath(got, want, len(filepath.VolumeName(want)), distinguishesCase)
}

// fileCaseSensitiveInfo is FILE_CASE_SENSITIVE_INFO (winbase.h), which states in Flags whether a
// directory distinguishes the case of the names in it.
type fileCaseSensitiveInfo struct {
	Flags uint32
}

// distinguishesCase reports whether the directory at dir, opened without following a reparse
// point at it, has case sensitivity enabled: FILE_CS_FLAG_CASE_SENSITIVE_DIR in the
// FILE_CASE_SENSITIVE_INFO GetFileInformationByHandleEx states with FileCaseSensitiveInfo, which
// Windows 10 1803 and later state on NTFS. A directory that cannot be opened, is a reparse point,
// or whose file system states no such information, such as FAT, is reported as distinguishing
// case, so a path written in another case there is refused rather than taken for the same name.
func distinguishesCase(dir string) bool {
	name, err := windows.UTF16PtrFromString(dir)
	if err != nil {
		return true
	}
	handle, err := windows.CreateFile(name, windows.FILE_READ_ATTRIBUTES,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE, nil,
		windows.OPEN_EXISTING, windows.FILE_FLAG_BACKUP_SEMANTICS|windows.FILE_FLAG_OPEN_REPARSE_POINT, 0)
	if err != nil {
		return true
	}
	defer func() { _ = windows.CloseHandle(handle) }()
	var attributes windows.ByHandleFileInformation
	if err := windows.GetFileInformationByHandle(handle, &attributes); err != nil ||
		attributes.FileAttributes&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 {
		return true
	}
	var information fileCaseSensitiveInfo
	if err := windows.GetFileInformationByHandleEx(handle, windows.FileCaseSensitiveInfo,
		(*byte)(unsafe.Pointer(&information)), uint32(unsafe.Sizeof(information))); err != nil {
		return true
	}
	return information.Flags&windows.FILE_CS_FLAG_CASE_SENSITIVE_DIR != 0
}

// pathByCall returns the path call writes for path, growing the buffer when call reports, as
// GetLongPathName and GetFinalPathNameByHandle do, that it needs more room: a length that is not
// less than the buffer's, counting the terminating NUL.
func pathByCall(path string, call func(name *uint16, buffer []uint16) (uint32, error)) (string, error) {
	var name *uint16
	if path != "" {
		var err error
		if name, err = windows.UTF16PtrFromString(path); err != nil {
			return "", err
		}
	}
	buffer := make([]uint16, windows.MAX_PATH)
	for range 4 {
		length, err := call(name, buffer)
		if err != nil {
			return "", err
		}
		if length < uint32(len(buffer)) {
			return windows.UTF16ToString(buffer[:length]), nil
		}
		buffer = make([]uint16, length)
	}
	return "", windows.ERROR_INSUFFICIENT_BUFFER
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
