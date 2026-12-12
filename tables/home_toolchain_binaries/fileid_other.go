//go:build !darwin && !linux

package home_toolchain_binaries

import "os"

// fileID is empty where a descriptor reports no device and inode, and nothing is cached.
type fileID struct{}

// fileIdentity reports no identity, so every query reads every file.
func fileIdentity(os.FileInfo) (fileID, bool) { return fileID{}, false }
