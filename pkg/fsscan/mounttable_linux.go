//go:build linux

package fsscan

import (
	"io"
	"os"
)

// maxMountInfoSize bounds the read of the mount table. A line is about 150 bytes, so this is more
// than 25,000 mounts.
const maxMountInfoSize = 4 << 20

// systemMounts lists the mounts this process sees. The kernel writes the file from memory and asks
// no filesystem, so a mount whose server is gone does not block it. A table over the size cap is
// not used, because a mount past the cap could be the one a directory is on.
func systemMounts() []mount {
	file, err := os.Open("/proc/self/mountinfo")
	if err != nil {
		return nil
	}
	defer func() { _ = file.Close() }()
	data, err := io.ReadAll(io.LimitReader(file, maxMountInfoSize+1))
	if err != nil || len(data) > maxMountInfoSize {
		return nil
	}
	return parseMountInfo(data)
}
