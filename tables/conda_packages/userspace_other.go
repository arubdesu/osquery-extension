//go:build !linux

package conda_packages

import "os"

// userspaceFilesystem refuses nothing outside Linux, as fsscan.ReadProjectFile's userspace
// filesystem check is Linux's alone.
func userspaceFilesystem(*os.File) error { return nil }
