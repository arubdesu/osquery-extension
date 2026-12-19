//go:build !unix

package nix_packages

import "errors"

// errNoLinkOwner reports that this platform has no way to read a link's owner here. The table is
// registered on macOS and Linux only.
var errNoLinkOwner = errors.New("nix_packages: a link's owner is read on unix only")

// readOwnedLink is not available on this platform.
func readOwnedLink(string, string, string) (string, string, error) {
	return "", "", errNoLinkOwner
}
