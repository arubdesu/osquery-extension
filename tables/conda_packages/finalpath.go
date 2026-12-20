package conda_packages

import "strings"

// sameFinalPath reports whether got, the path GetFinalPathNameByHandle states for an open
// directory, is want, the path it was opened at with its short 8.3 names expanded, so that no
// reparse point on the way led somewhere else. Both are Windows paths, separated by `\`, whose
// volume, such as `C:` or `\\server\share`, is the first volume bytes of want. The volume is
// compared without case, as drive letters and server and share names are. Each component after it
// must be the same bytes, or the same name without case in a directory that does not distinguish
// case. A directory with case sensitivity enabled names two directories by `env` and `ENV`, so a
// junction `env` there to its sibling `ENV` states a path that differs from want only in case.
// distinguishesCase is asked about the directory the component is in, as got spells it, and is
// true when that directory is case-sensitive or that cannot be read, which refuses the path.
func sameFinalPath(got, want string, volume int, distinguishesCase func(dir string) bool) bool {
	if volume > len(got) || volume > len(want) || !strings.EqualFold(got[:volume], want[:volume]) {
		return false
	}
	gotParts := strings.Split(got[volume:], `\`)
	wantParts := strings.Split(want[volume:], `\`)
	if len(gotParts) != len(wantParts) {
		return false
	}
	for index, part := range gotParts {
		switch {
		case part == wantParts[index]:
			continue
		case !strings.EqualFold(part, wantParts[index]):
			return false
		}
		dir := got[:volume] + strings.Join(gotParts[:index], `\`)
		if len(dir) == volume {
			dir += `\`
		}
		if distinguishesCase(dir) {
			return false
		}
	}
	return true
}
