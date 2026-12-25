package fsscan

import (
	"errors"
	"io"
	"os"
)

// maxListingReads bounds the reads one listing makes. A read that returns every entry is
// followed by one that finds the end, so more than two are needed only when entries vanish.
const maxListingReads = 8

// readDirEntries is File.ReadDir, a variable so a test can return a short read.
var readDirEntries = (*os.File).ReadDir

// readEntries reads the entries of dir until its end, or until it has more than limit, and
// returns at most limit+1 of them. truncated reports that dir has more than limit entries, or was
// still short of its end after maxListingReads reads.
//
// One ReadDir is not enough, because it can return fewer entries than it was asked for, with no
// error, while more remain: on Linux it counts an entry against the number asked for before it
// looks up a type the filesystem left out, and skips the entry when it is gone (File.readdir in
// os/dir_unix.go at go1.27.5). Only io.EOF marks the end. Each read asks for limit+1 entries, so
// one that finds nothing is at the end, unless more than limit entries vanished during it, which
// Go also reports as io.EOF.
func readEntries(dir *os.File, limit int) (entries []os.DirEntry, truncated bool, err error) {
	for range maxListingReads {
		batch, err := readDirEntries(dir, limit+1)
		if err != nil && !errors.Is(err, io.EOF) {
			return nil, false, err
		}
		entries = append(entries, batch...)
		if len(entries) > limit {
			return entries[:limit+1], true, nil
		}
		if err != nil {
			return entries, false, nil
		}
	}
	return entries, true, nil
}
