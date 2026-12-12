package machosig

import (
	"sync"

	"golang.org/x/sys/unix"
)

// currentHost reads the host once per process. It does not change while the process runs.
var currentHost = sync.OnceValues(func() (Host, error) {
	// A process Rosetta translates is told it runs on an Intel Mac, and the files it inspects
	// run natively on Apple silicon.
	// hw.optional.arm.FEAT_CPA2 is absent on a Mac whose kernel does not know the feature.
	cpa2, err := unix.SysctlUint32("hw.optional.arm.FEAT_CPA2")
	hasCPA2 := err == nil && cpa2 == 1
	if translated, err := unix.SysctlUint32("sysctl.proc_translated"); err == nil && translated == 1 {
		host := HostAppleSilicon
		host.CPA2 = hasCPA2
		return host, nil
	}
	cpuType, err := unix.SysctlUint32("hw.cputype")
	if err != nil {
		return Host{}, err
	}
	subtype, err := unix.SysctlUint32("hw.cpusubtype")
	if err != nil {
		return Host{}, err
	}
	return Host{CPUType: cpuType, CPUSubtype: subtype, CPA2: hasCPA2}, nil
})

// CurrentHost is this Mac's CPU type and subtype, from hw.cputype and hw.cpusubtype, and
// whether it has FEAT_CPA2.
func CurrentHost() (Host, error) { return currentHost() }
