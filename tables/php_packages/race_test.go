//go:build race

package php_packages

// raceEnabled is true when the tests run under the race detector, which inflates what each
// allocation costs, so a bound on what a parse allocates does not apply.
const raceEnabled = true
