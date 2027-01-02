package projectscan

import (
	"path/filepath"
	"slices"

	"github.com/macadmins/osquery-extension/pkg/fsscan"
)

// namedPathRows reports each path a project_path constraint names that no row matches as
// published, so a query for one project that finds nothing says why instead of returning
// nothing. Each row carries the named path as the query wrote it, which SQLite's filter keeps.
// A path not written as project_path publishes it was not read, and is reported as such. A path
// inside the home of an account the query scanned gets one row for each such account with no row
// at that path, so two accounts that share a home are answered separately: a cap that stops the
// second one's scan leaves it this row, which the filter keeps, while its cap row has an empty
// project_path. Any other path is reported as a roster-level finding is, by rosterRows. When the
// scan has a reason for the account, such as a home it could not open, that finding is repeated
// with the path in place of either row, because its own project_path is empty and the filter drops
// it. A path redaction would change gets no row: carrying it would publish what redaction exists to
// remove, and a row carrying anything else is one SQLite's filter drops.
func (scan Scanner[E, P, F]) namedPathRows(pathFilter, userFilter map[string]struct{},
	roster fsscan.UserHomes, found []Row[E, P]) []Row[E, P] {
	if pathFilter == nil {
		return nil
	}
	type account struct{ user, uid, id, path string }
	matched := make(map[account]struct{}, len(found))
	reasons := make(map[string][]Row[E, P])
	for _, r := range found {
		switch {
		case r.ProjectPath != "":
			matched[account{r.User, r.UID, r.UserID, PublishedPath(r.ProjectPath, r.Home)}] = struct{}{}
		case r.User != "" && !r.Warning.Empty():
			reasons[r.User] = append(reasons[r.User], r)
		}
	}
	// explained returns the account's own findings under the path, or the row given. A row about one
	// account takes the findings about that identity, because two accounts can share a name. With
	// byName, the row has only the name the query wrote and takes those of every account with it.
	explained := func(r Row[E, P], path string, byName bool) []Row[E, P] {
		rows := slices.Clone(reasons[r.User])
		if !byName {
			rows = slices.DeleteFunc(rows, func(reason Row[E, P]) bool {
				// An account listed twice can have one home that was scanned and one that was not.
				otherHome := reason.Warning.Code == WarnAccountNotInspected && r.Warning.Code != WarnAccountNotInspected
				return otherHome || reason.Warning.Code == WarnRosterAccountUnnamed || reason.UID != r.UID ||
					reason.UserID != r.UserID
			})
		}
		// That the roster has an account with no name says nothing about this path.
		if !slices.ContainsFunc(rows, func(reason Row[E, P]) bool {
			return reason.Warning.Code != WarnRosterAccountUnnamed
		}) {
			rows = append(rows, r)
		}
		for index := range rows {
			rows[index].ProjectPath, rows[index].NamedPath = path, true
		}
		return rows
	}
	paths := make([]string, 0, len(pathFilter))
	for path := range pathFilter {
		paths = append(paths, path)
	}
	slices.Sort(paths)
	var out []Row[E, P]
	for _, path := range paths {
		publishedForm, redacted := namedPathForm(path)
		if redacted {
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
		for _, home := range roster.Homes {
			if !requested(userFilter, home.Name) {
				continue
			}
			if !namedPathIn(home.Path, path) {
				continue
			}
			owners++
			if _, ok := matched[account{home.Name, home.UID, home.ID, path}]; ok {
				continue
			}
			r := scan.diagnostic(home.Name, home.UID, home.ID, Warning{Code: WarnNamedPathNoRows})
			r.Home = home.Path
			out = append(out, explained(r, path, false)...)
		}
		// An account whose home was not inspected owns the path as much as any other.
		for _, omission := range roster.Skipped {
			// A home that is not absolute and clean is not a place, so no path is in it.
			if omission.Name == "" || omission.Code == fsscan.OmittedHomeNotAbsolute ||
				!requested(userFilter, omission.Name) ||
				!namedPathIn(omission.Path, path) {
				continue
			}
			owners++
			out = append(out, explained(scan.diagnostic(omission.Name, omission.UID, omission.ID,
				Warning{Code: WarnAccountNotInspected, Reason: omission.Code}), path, false)...)
		}
		if owners > 0 {
			continue
		}
		for _, r := range scan.rosterRows(userFilter, Warning{Code: WarnNamedPathOutsideHomes}) {
			rows := explained(r, path, true)
			// The account that has a finding is not the only one of its name, and the path is outside
			// the home of one that was scanned with none.
			if rows[len(rows)-1].Warning.Code != WarnNamedPathOutsideHomes &&
				slices.ContainsFunc(roster.Homes, func(home fsscan.UserHome) bool {
					return home.Name == r.User && !slices.ContainsFunc(reasons[r.User], func(reason Row[E, P]) bool {
						return reason.Warning.Code != WarnRosterAccountUnnamed && reason.UID == home.UID &&
							reason.UserID == home.ID
					})
				}) {
				r.ProjectPath, r.NamedPath = path, true
				rows = append(rows, r)
			}
			out = append(out, rows...)
		}
	}
	return out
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

// containsNamedPath reports whether any of the named paths is in home, as namedPathIn decides it.
func containsNamedPath(home string, paths map[string]struct{}) bool {
	for path := range paths {
		if namedPathIn(home, path) {
			return true
		}
	}
	return false
}
