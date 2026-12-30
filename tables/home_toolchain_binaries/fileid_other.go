//go:build !darwin && !linux

package home_toolchain_binaries

import (
	"errors"
	"os"
	"time"
)

// fileID is empty where a descriptor reports no device and inode, and nothing is cached.
type fileID struct{}

// fileIdentity reports no identity, so every query reads every file.
func fileIdentity(os.FileInfo) (fileID, bool) { return fileID{}, false }

// fileOwner reports no owner, as a listing gives none here.
func fileOwner(os.FileInfo) (string, bool) { return "", false }

// linkID is empty where a listing gives no owner.
type linkID struct{ owner string }

// errNotLink is never returned here.
var errNotLink = errors.New("home_toolchain_binaries: the entry is no longer a symbolic link")

// linkIdentity reports an empty identity, so a link's owner is not checked.
func linkIdentity(string, string, string) (linkID, error) { return linkID{}, nil }

// settledBefore is false, so nothing is stored.
func (fileID) settledBefore(time.Time) bool { return false }
