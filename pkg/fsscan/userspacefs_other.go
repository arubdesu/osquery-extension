//go:build !linux && !darwin

package fsscan

import "os"

// fileOnUserspaceFilesystem reports nil everywhere else.
//
// Windows has userspace filesystems too. What this package checks there is the per-file attribute a
// cloud provider sets when content is not local, which IsCloudPlaceholder reads. A userspace
// filesystem whose files do not carry that attribute is read, not refused: no filesystem-type
// check is implemented for it.
func fileOnUserspaceFilesystem(*os.File) error { return nil }
