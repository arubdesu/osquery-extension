//go:build race

package plistxml

// raceEnabled is true when the tests run under the race detector, which inflates what each
// allocation costs, so a bound on the allocations a parse makes does not apply.
const raceEnabled = true
