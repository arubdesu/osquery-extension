//go:build unix

package home_toolchain_binaries

import "syscall"

func mkfifo(path string) error { return syscall.Mkfifo(path, 0o644) }
