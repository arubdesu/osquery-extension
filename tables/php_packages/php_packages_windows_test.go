//go:build windows

package php_packages

// init gives every test in this package the conventional roaming location on Windows. The
// tests' homes are temporary directories with no registry hive, so the real lookup would make
// each Composer home undetermined.
func init() {
	seams.RoamingAppDataFor = func(string, string) (string, bool, bool) { return "", false, true }
}
