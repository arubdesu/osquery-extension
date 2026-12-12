package machosig

import (
	"sync"

	"golang.org/x/sys/unix"
)

// currentHost reads the host once per process. It does not change while the process runs.
var currentHost = sync.OnceValues(func() (Host, error) {
	// A process Rosetta translates is told it runs on an Intel Mac, and the files it inspects
	// run natively on Apple silicon.
	if translated, err := unix.SysctlUint32("sysctl.proc_translated"); err == nil && translated == 1 {
		return HostAppleSilicon, nil
	}
	cpuType, err := unix.SysctlUint32("hw.cputype")
	if err != nil {
		return Host{}, err
	}
	subtype, err := unix.SysctlUint32("hw.cpusubtype")
	if err != nil {
		return Host{}, err
	}
	return Host{CPUType: cpuType, CPUSubtype: subtype}, nil
})

// CurrentHost is this Mac's CPU type and subtype, from hw.cputype and hw.cpusubtype.
func CurrentHost() (Host, error) { return currentHost() }
