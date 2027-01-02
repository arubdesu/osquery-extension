package projectscan

import (
	"os"
	"slices"

	"github.com/macadmins/osquery-extension/pkg/fsscan"
	"golang.org/x/text/cases"
	"golang.org/x/text/unicode/norm"
)

// spellings are the project directories read so far in one home, by spellingKey, so a directory
// clients recorded under two spellings of its path is read once. A volume that ignores case, or the
// two ways Unicode writes an accented letter, opens one directory under both. The text cannot tell:
// a volume that keeps the spellings apart has two directories, so the open directories decide.
type spellings map[string][]spelling

type spelling struct {
	rel  string
	info os.FileInfo
}

// repeats reports whether rel, a directory in home, is one an earlier call had under another
// spelling. A directory is opened only when an earlier path could be a spelling of it, and one that
// cannot be opened is taken for a different one.
func (seen spellings) repeats(home, rel string) bool {
	key := spellingKey(rel)
	group := seen[key]
	if len(group) == 0 {
		seen[key] = []spelling{{rel: rel}}
		return false
	}
	if group[0].info == nil {
		group[0].info = directoryInfo(home, group[0].rel)
	}
	info := directoryInfo(home, rel)
	if info == nil {
		return false
	}
	if slices.ContainsFunc(group, func(earlier spelling) bool {
		return earlier.info != nil && os.SameFile(earlier.info, info)
	}) {
		return true
	}
	seen[key] = append(group, spelling{rel: rel, info: info})
	return false
}

// spellingKey is equal for every spelling of one path: its letters decomposed, which is one way to
// write an accented letter, and folded, so their case does not count.
func spellingKey(rel string) string {
	return norm.NFD.String(cases.Fold().String(norm.NFD.String(rel)))
}

// directoryInfo is what identifies the directory at rel in home, opened with symbolic links
// refused, or nil.
func directoryInfo(home, rel string) os.FileInfo {
	dir, err := fsscan.OpenBeneath(home, rel)
	if err != nil {
		return nil
	}
	defer func() { _ = dir.Close() }()
	info, err := dir.Stat()
	if err != nil {
		return nil
	}
	return info
}
