package projectscan

import (
	"path/filepath"
	"slices"
	"sort"
	"strings"

	"github.com/macadmins/osquery-extension/pkg/devclients"
	"github.com/macadmins/osquery-extension/pkg/fsscan"
)

// namedPathRows reports each path a project_path constraint names that no row matches as
// published, so a query for one project that finds nothing says why instead of returning
// nothing. Each row carries the named path as the query wrote it, which SQLite's filter keeps.
// A path not written as project_path publishes it was not read, and is reported as such. A path
// inside the home of an account the query scanned gets one row for each such account with no row
// at that path, so two accounts that share a home are answered separately: a cap that stops the
// second one's scan leaves it this row, which the filter keeps, while its cap row has an empty
// project_path. Any other path is reported as a roster-level finding is, by rosterRows. A path
// redaction would change, and one longer than reportableLength allows, gets no row: carrying it
// would publish what redaction exists to remove, and a row carrying anything else is one
// SQLite's filter drops.
func (scan Scanner[E, P, F]) namedPathRows(pathFilter, userFilter map[string]struct{},
	homes []fsscan.UserHome, found []Row[E, P]) []Row[E, P] {
	if pathFilter == nil {
		return nil
	}
	type account struct{ user, path string }
	matched := make(map[account]struct{}, len(found))
	for _, r := range found {
		if r.ProjectPath != "" {
			matched[account{r.User, PublishedPath(r.ProjectPath, r.Home)}] = struct{}{}
		}
	}
	paths := make([]string, 0, len(pathFilter))
	for path := range pathFilter {
		paths = append(paths, path)
	}
	sort.Strings(paths)
	var out []Row[E, P]
	for _, path := range paths {
		publishedForm, redacted := namedPathForm(path)
		if redacted || !scan.reportableLength(path) {
			continue
		}
		if !publishedForm {
			for _, r := range scan.rosterRows(userFilter, Warning{Code: WarnNamedPathNotPublished}) {
				r.ProjectPath, r.NamedPath = path, true
				out = append(out, r)
			}
			continue
		}
		owners := 0
		for _, home := range homes {
			if !requested(userFilter, home.Name) {
				continue
			}
			if !namedPathIn(home.Path, path) {
				continue
			}
			owners++
			if _, ok := matched[account{home.Name, path}]; ok {
				continue
			}
			r := scan.diagnostic(home.Name, home.UID, home.ID, Warning{Code: WarnNamedPathNoRows})
			r.ProjectPath, r.Home, r.NamedPath = path, home.Path, true
			out = append(out, r)
		}
		if owners > 0 {
			continue
		}
		for _, r := range scan.rosterRows(userFilter, Warning{Code: WarnNamedPathOutsideHomes}) {
			r.ProjectPath, r.NamedPath = path, true
			out = append(out, r)
		}
	}
	return out
}

// reportableLength reports whether a row can have path as its project_path for all its length says:
// one the collector admits, or a longer one that ends as one of HomeFolders in some home does. The
// homes are not needed, so it answers when the roster could not be read too, and a path that ends so
// and is no HomeRows folder gets the row a shorter one with nothing at it gets, saying why, rather
// than silence. The path is the query's own text, so the query's length bounds it.
func (scan Scanner[E, P, F]) reportableLength(path string) bool {
	return len(path) <= devclients.MaxProjectPathLen ||
		slices.ContainsFunc(scan.HomeFolders, func(folder string) bool {
			return strings.HasSuffix(path, string(filepath.Separator)+folder)
		})
}

// namedPathIn reports whether a path a project_path constraint names is inside home in the form
// project_path publishes for a project there: the home spelled as the roster spells it, byte for
// byte. Containment folds case on macOS and Windows, so `/users/alice/code` is contained in the
// home `/Users/Alice`, but the rows read for it publish `/Users/Alice/code`, which SQLite's filter
// drops, and the path would then be reported as yielding no rows although it was read.
func namedPathIn(home, path string) bool {
	rel, err := fsscan.ContainProjectPath(home, path, false)
	return err == nil && filepath.Join(home, rel) == path
}
