//go:build !windows

package ruby_packages

import "os"

// entryKind is the type of a listed entry. Outside Windows no regular file is reported as
// irregular, so the listed type is used as it is.
func entryKind(entry os.DirEntry) os.FileMode { return entry.Type() }
