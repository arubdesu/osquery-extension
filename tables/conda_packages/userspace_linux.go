//go:build linux

package conda_packages

import (
	"os"
	"syscall"

	"github.com/macadmins/osquery-extension/pkg/fsscan"
)

// fuseSuperMagic is FUSE_SUPER_MAGIC (linux/magic.h), the type statfs reports for a FUSE mount.
const fuseSuperMagic = 0x65735546

// userspaceFilesystem returns fsscan.ErrUserspaceFilesystem for a file on a FUSE mount, as
// fsscan.ReadProjectFile refuses one, from the open file. A failure to identify the filesystem
// is not a refusal, as in fsscan.
func userspaceFilesystem(file *os.File) error {
	var stat syscall.Statfs_t
	if err := syscall.Fstatfs(int(file.Fd()), &stat); err != nil {
		return nil
	}
	// Type is an int64 on amd64 and an int32 on some other architectures.
	if int64(stat.Type) == fuseSuperMagic {
		return fsscan.ErrUserspaceFilesystem
	}
	return nil
}
