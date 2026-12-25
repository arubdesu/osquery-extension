//go:build unix

package home_toolchain_binaries

import (
	"bytes"
	"reflect"
	"testing"

	"github.com/macadmins/osquery-extension/pkg/machosig"
)

// FuzzBinary: no file makes the readers of a Go version and a signature panic or read it two ways,
// as an account can put any bytes in these folders. `go test -fuzz=FuzzBinary -fuzzminimizetime=2s
// ./tables/home_toolchain_binaries` makes new inputs.
func FuzzBinary(f *testing.F) {
	f.Add(craftedGoELF(goodModules))
	f.Add([]byte("\xcf\xfa\xed\xfe\x0c\x00\x00\x01\x00\x00\x00\x00\x02\x00\x00\x00"))
	f.Add([]byte("\xca\xfe\xba\xbe\x00\x00\x00\x01"))
	f.Add([]byte("MZ\x00\x00"))
	f.Add([]byte("#!/bin/sh\n"))
	f.Fuzz(func(t *testing.T, data []byte) {
		read := func() any {
			state := newQueryState(nil, testSeams(), "linux")
			found := inspection{format: formatOf(data[:min(8, len(data))]), complete: true, cacheable: true}
			state.readVersion(bytes.NewReader(data), int64(len(data)), &found)
			signature, err := machosig.Read(bytes.NewReader(data), int64(len(data)), machosig.HostAppleSilicon)
			return []any{found.version, found.finding, found.complete, signature, err != nil}
		}
		if first, again := read(), read(); !reflect.DeepEqual(again, first) {
			t.Errorf("read as %+v, then as %+v", first, again)
		}
	})
}
