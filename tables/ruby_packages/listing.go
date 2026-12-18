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
// truncated reports that the directory held more than limit entries. An absent directory, or one
// with a regular file partway down its path, returns nothing and no error, a directory that is
// not one is fsscan.ErrNotRegular, and a refusal is an error, as in fsscan.ListSubdirNames.
func listEntries(base, rel string, limit int) (dirs, links []string, truncated bool, err error) {
	dir, err := fsscan.OpenBeneath(base, rel)
	if err != nil {
		if fsscan.ClassifyError(err) == fsscan.ClassAbsent || fsscan.IsNotDirectory(err) {
			return nil, nil, false, nil
		}
		return nil, nil, false, err
	}
	defer func() { _ = dir.Close() }()
	info, err := dir.Stat()
	if err != nil {
		return nil, nil, false, err
	}
	if !info.IsDir() {
		return nil, nil, false, fmt.Errorf("%w: not a directory", fsscan.ErrNotRegular)
	}
	entries, err := dir.ReadDir(limit + 1)
	if err != nil && !errors.Is(err, io.EOF) {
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
