//go:build race

package tomlscan

// raceEnabled is true when the tests run under the race detector, which inflates what each
// allocation costs, so a bound on the bytes a decode allocates does not apply.
const raceEnabled = true
