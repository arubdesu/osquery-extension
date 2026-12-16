//go:build !race

package java_runtimes

// raceEnabled is false when the tests run without the race detector.
const raceEnabled = false
