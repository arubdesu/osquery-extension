//go:build !race

package precommit_hooks

// raceEnabled is false when the tests run without the race detector.
const raceEnabled = false
