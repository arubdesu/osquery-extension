//go:build !windows

package privileges

import (
	"fmt"
	"os"
	"syscall"
)

// consolePath is the console device, owned by the user logged in at the console and by root at
// the login window.
const consolePath = "/dev/console"

// consoleOwnerUID returns the uid that owns the console device, as `stat -f %u /dev/console`
// reports it.
func consoleOwnerUID() (uint32, error) {
	info, err := os.Stat(consolePath)
	if err != nil {
		return 0, err
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return 0, fmt.Errorf("%s: no owner in its file information", consolePath)
	}
	return stat.Uid, nil
}
