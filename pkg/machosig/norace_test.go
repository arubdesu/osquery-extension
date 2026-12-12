//go:build !race

package machosig

// raceEnabled is false when the tests run without the race detector.
const raceEnabled = false
