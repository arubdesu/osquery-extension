//go:build !race

package rust_packages

// raceEnabled is false when the tests run without the race detector.
const raceEnabled = false
