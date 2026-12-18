//go:build !race

package build_wrappers

// raceEnabled is false when the tests run without the race detector.
const raceEnabled = false
