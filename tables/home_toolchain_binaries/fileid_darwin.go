package home_toolchain_binaries

import "syscall"

// changeTime is the status change time, which a rename or a permission change also moves.
func changeTime(stat *syscall.Stat_t) int64 { return stat.Ctimespec.Nano() }
