//go:build race

package jsonscan

// raceEnabled is true when the tests run under the race detector, which inflates what each
// allocation costs, so a bound on the bytes a scan allocates does not apply.
const raceEnabled = true
