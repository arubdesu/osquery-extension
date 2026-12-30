package home_toolchain_binaries

import "syscall"

// statTimes is the modification and status change times. A rename, a permission change and
// every write move the status change time, and no call sets it to a chosen value.
func statTimes(stat *syscall.Stat_t) (syscall.Timespec, syscall.Timespec) {
	return stat.Mtimespec, stat.Ctimespec
}
