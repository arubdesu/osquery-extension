package java_build_wrappers

import "runtime"

// testingAllocatedBytes returns the bytes run allocates.
func testingAllocatedBytes(run func()) uint64 {
	var before, after runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&before)
	run()
	runtime.ReadMemStats(&after)
	return after.TotalAlloc - before.TotalAlloc
}
