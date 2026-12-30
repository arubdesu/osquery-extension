package ruby_packages

import (
	"errors"
	"fmt"
	"io"
	"os"
	"slices"

	"github.com/macadmins/osquery-extension/pkg/fsscan"
)

// listEntries lists at most limit entries directly inside rel, which is relative to base, opened
// with the scan's refusal of symbolic links on the way, and returns, sorted, the names of the
// directories and of the links: symbolic links and the entries entryKind reads as irregular, such
// as a junction on Windows, which a read does not go through. Each name comes from the same listing as
// its type, so a caller that filters by name counts a link by the name it has in that listing,
// never by a name from an earlier one. Any other entry, such as a regular file, is skipped.
// truncated reports that the directory held more than limit entries, however many reads that
// takes to see. An absent directory, or one
// with a regular file partway down its path, returns nothing and no error, a directory that is
// not one is fsscan.ErrNotRegular, and a refusal is an error, as in fsscan.ListSubdirNames.
func listEntries(base, rel string, limit int) (dirs, links []string, truncated bool, err error) {
	entries, err := readEntries(base, rel, limit)
	if err != nil {
		return nil, nil, false, err
	}
	if len(entries) > limit {
		entries, truncated = entries[:limit], true
	}
	for _, entry := range entries {
		switch kind := entryKind(entry); {
		case kind&(os.ModeSymlink|os.ModeIrregular) != 0:
			links = append(links, entry.Name())
		case kind.IsDir():
			dirs = append(dirs, entry.Name())
		}
	}
	slices.Sort(dirs)
	slices.Sort(links)
	return dirs, links, truncated, nil
}

// listNames lists the names of at most limit entries of any kind directly inside rel, sorted, read
// as listEntries reads them, with the same results for a directory that is absent, is not one or
// is refused.
func listNames(base, rel string, limit int) (names []string, truncated bool, err error) {
	entries, err := readEntries(base, rel, limit)
	if err != nil {
		return nil, false, err
	}
	for _, entry := range entries {
		names = append(names, entry.Name())
	}
	slices.Sort(names)
	if len(names) > limit {
		names, truncated = names[:limit], true
	}
	return names, truncated, nil
}

// readEntries reads the entries directly inside rel for listEntries and listNames: all of them, or
// limit and one more when the directory has more than limit. An absent directory, or one with a
// regular file partway down its path, has none.
func readEntries(base, rel string, limit int) ([]os.DirEntry, error) {
	dir, err := fsscan.OpenBeneath(base, rel)
	if err != nil {
		if fsscan.ClassifyError(err) == fsscan.ClassAbsent || fsscan.IsNotDirectory(err) {
			return nil, nil
		}
		return nil, err
	}
	defer func() { _ = dir.Close() }()
	info, err := dir.Stat()
	if err != nil {
		return nil, err
	}
	if !info.IsDir() {
		return nil, fmt.Errorf("%w: not a directory", fsscan.ErrNotRegular)
	}
	// A read can return fewer entries than it asked for before the end of the directory: on
	// Linux, Go counts an entry of unknown type that vanishes before its lstat against the
	// count and leaves it out (File.readdir in os/dir_unix.go). So the directory is read until
	// io.EOF or past the cap. Each read after the first goes on from where the last stopped, so
	// the reads together never list more of the directory than one read of it would.
	var entries []os.DirEntry
	for len(entries) <= limit {
		batch, err := readDirEntries(dir, limit+1-len(entries))
		entries = append(entries, batch...)
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, err
		}
	}
	return entries, nil
}

// readDirEntries is File.ReadDir, a variable so tests can return a short read.
var readDirEntries = (*os.File).ReadDir

// fileAttributeDirectory is FILE_ATTRIBUTE_DIRECTORY.
const fileAttributeDirectory = 0x10

// listedKind is the type an entry has in a listing on Windows, from the mode Go derives and the
// entry's Windows file attributes, as fsscan's listedKind gives it. Go gives every reparse point
// other than a symbolic link, a socket or a deduplicated file os.ModeIrregular, so a regular file
// a storage provider holds, such as a WOF-compressed, Cloud Files (OneDrive) or ProjFS file, is
// irregular too. Such a reparse point without FILE_ATTRIBUTE_DIRECTORY is the file it holds and is
// skipped as a regular file, and a junction, a symbolic link and a provider's directory keep their
// type.
func listedKind(mode os.FileMode, attributes uint32) os.FileMode {
	kind := mode.Type()
	if kind&os.ModeSymlink == 0 && kind&os.ModeIrregular != 0 && attributes&fileAttributeDirectory == 0 {
		kind &^= os.ModeIrregular
	}
	return kind
}
