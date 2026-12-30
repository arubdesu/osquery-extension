//go:build !windows

package java_runtimes

// defaultSystemRoot is the filesystem root, below which the macOS and Linux system locations are.
func defaultSystemRoot() (root string, ok bool) { return "/", true }
