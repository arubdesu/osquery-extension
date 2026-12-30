//go:build race

package machosig

// raceEnabled is true when the tests run under the race detector, which inflates what each
// allocation costs, so a bound on the bytes a read allocates does not apply.
const raceEnabled = true
