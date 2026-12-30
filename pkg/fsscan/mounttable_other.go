//go:build !darwin && !linux

package fsscan

// systemMounts reports no mounts on the remaining platforms, so every directory is left for the
// probe. Windows refuses a mount point as the reparse point it is, before it opens it.
func systemMounts() []mount { return nil }
