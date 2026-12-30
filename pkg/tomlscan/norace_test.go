//go:build !race

package tomlscan

// raceEnabled is false when the tests run without the race detector.
const raceEnabled = false
