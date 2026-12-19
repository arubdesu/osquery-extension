//go:build !race

package bazel_modules

// raceEnabled is false when the tests run without the race detector.
const raceEnabled = false
