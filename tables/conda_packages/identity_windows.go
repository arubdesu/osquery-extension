//go:build windows

package conda_packages

import "os"

// identityKey has no key on Windows, where the volume serial number and file index os.SameFile
// compares are not in the information os.File.Stat returns, so identities compares with
// os.SameFile.
func identityKey(os.FileInfo) (key [2]uint64, ok bool) { return key, false }
