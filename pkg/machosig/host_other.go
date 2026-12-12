//go:build !darwin

package machosig

import "errors"

// CurrentHost reports an error outside macOS, where no kernel checks a Mach-O signature.
func CurrentHost() (Host, error) {
	return Host{}, errors.New("machosig: the host CPU is read on macOS only")
}
