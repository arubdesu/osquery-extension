//go:build !windows

package java_packages

import "io/fs"

// providerFile reports whether an entry Go gives os.ModeIrregular is a file a storage provider
// placed. Only Windows has such files.
func providerFile(fs.DirEntry) bool { return false }
