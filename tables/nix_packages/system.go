package nix_packages

import (
	"context"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/macadmins/osquery-extension/pkg/fsscan"
	"github.com/macadmins/osquery-extension/pkg/projectscan"
	"github.com/macadmins/osquery-extension/pkg/utils"
	"github.com/macadmins/osquery-extension/pkg/valuecheck"
)

// The system profiles are read after every account, within their own time budget, as java_runtimes
// and conda_packages read their system locations:
//
//   - /nix/var/nix/profiles: `default`, which the installer and root's profile set, and `system`,
//     which nix-darwin's darwin-rebuild and NixOS set, and any other profile there. Their
//     generations are listed and their manifests are not read, and the rows belong to no account.
//   - /nix/var/nix/profiles/system-profiles: the profiles `nixos-rebuild --profile-name` sets, the
//     same way.
//   - /nix/var/nix/profiles/per-user/<user>: root's profiles (rootProfilesDir in profiles.cc), and
//     the profiles of accounts from before Nix 2.14 moved them to the home. A directory is
//     attributed to the rostered account of its name, and each profile in it only when that
//     account owns the profile link. Its generations and manifests are listed as a home's are.

// systemScope is what the system profiles are read with.
type systemScope struct {
	ctx      context.Context
	deadline time.Time
	clienter utils.OsqueryClienter
	// userFilter is the query's `user =` constraint, or nil. With one, only the per-user
	// directories of those accounts are read.
	userFilter map[string]struct{}
	// wanted is the set of system directories a `project_path =` constraint names, or nil.
	wanted map[string]struct{}
	// room is what the account scan left of the output caps.
	room projectscan.Limits
}

// systemProfilesDir is the absolute system profiles directory.
func systemProfilesDir() string { return filepath.Join(nixStateDir, systemProfilesRel) }

// isSystemPath reports whether a path is one of the system profiles directories this table
// reports as a project_path, written as it reports it. Any other path, one inside those
// directories or written another way included, is left to the account scan, which reports it as
// it reports a path outside every home.
func isSystemPath(path string) bool {
	return publishedSystemPath(path) != ""
}

// wantsPerUser reports whether the per-user directories are read: with no project_path
// constraint, or with one that names the per-user directory or one inside it whose name is a
// requested user, when the query names users.
func wantsPerUser(wanted, userFilter map[string]struct{}) bool {
	if wanted == nil {
		return true
	}
	perUserDir := filepath.Join(nixStateDir, perUserRel)
	for path := range wanted {
		if path == perUserDir {
			return true
		}
		if filepath.Dir(path) != perUserDir {
			continue
		}
		if _, asked := userFilter[filepath.Base(path)]; userFilter == nil || asked {
			return true
		}
	}
	return false
}

// systemRows lists the system profiles within what the account scan left of the output caps,
// then reports a stop for the budget or a cancellation and the cap it reached. Each profile's rows
// are fitted as they are read, and reading stops once a cap is reached, so the pass never holds
// more rows than it can return. A query that names users and no per-user directory reads no
// system directory, so it gets no rows, and no cap warning for a pass that read nothing, as does
// one whose named per-user directories belong to none of the requested users.
func systemRows(scope systemScope) []row {
	if scope.userFilter != nil && !wantsPerUser(scope.wanted, scope.userFilter) {
		return nil
	}
	fitter := newSystemFitter(scope.room)
	stopped := false
	inBudget := func() bool {
		stopped = stopped || !fsscan.BudgetRemains(scope.ctx, scope.deadline)
		return !stopped
	}
	proceed := func() bool {
		return !fitter.full() && inBudget()
	}
	want := func(dir string) bool {
		_, named := scope.wanted[dir]
		return scope.wanted == nil || named
	}
	var rows []row
	if scope.userFilter == nil {
		for _, rel := range []string{systemProfilesRel, systemExtraRel} {
			dir := filepath.Join(nixStateDir, rel)
			if !want(dir) {
				continue
			}
			reader := profileReader{base: nixParent, rel: underNixParent(nixStateDir, rel), dir: dir, proceed: proceed,
				admit: fitter.admit, accountless: true}
			found, halted, _ := reader.read()
			rows = append(rows, found...)
			if halted {
				break
			}
		}
	}
	if !stopped && wantsPerUser(scope.wanted, scope.userFilter) {
		rows = append(rows, perUserRows(scope, want, proceed, inBudget, fitter.admit)...)
	}
	if stopped {
		code := warnSystemBudget
		if scope.ctx.Err() != nil {
			code = warnSystemCancelled
		}
		rows = append(rows, row{Warning: projectscan.Warning{Code: code}})
	}
	return fitter.finish(rows)
}

// listUserHomes reads the roster. A test replaces it to see which accounts are asked for.
var listUserHomes = fsscan.ListUserHomes

// perUserRows lists the profiles in each per-user directory attributed to a rostered account. The
// directories not attributed, and the profiles whose link another account owns, are counted.
// inBudget is checked before each entry the query reads is opened, and stops the pass when the
// budget is spent or the query is cancelled, which systemRows reports. An output cap the system profiles reach does
// not stop it, so the directories not attributed are still counted. A cap the account scan
// already reached reads nothing.
func perUserRows(scope systemScope, want func(string) bool, proceed, inBudget func() bool,
	admit func([]row) []row) []row {
	if scope.room.Rows <= 0 || scope.room.Bytes <= 0 || !inBudget() {
		return nil
	}
	names, truncated, err := fsscan.ListDirNamesCapped(nixParent, underNixParent(nixStateDir, perUserRel), maxProfileEntries)
	perUserDir := filepath.Join(nixStateDir, perUserRel)
	if err != nil {
		return []row{{ProjectPath: perUserDir, Warning: projectscan.Warning{
			Code: warnProfileDirUnreadable, Class: fsscan.ClassifyError(err)}}}
	}
	// An entry the query reads neither for the count nor for its profiles needs no roster, so a
	// query that reads none of the entries opens no client. A listing that stopped at the cap may
	// have left out the entries the query names, so it still reports the cap.
	needed := false
	for _, name := range names {
		if _, asked := scope.userFilter[name]; scope.userFilter != nil && !asked {
			continue
		}
		if want(perUserDir) || want(filepath.Join(perUserDir, name)) {
			needed = true
			break
		}
	}
	if !needed {
		if truncated {
			return truncatedRows(scope, names, perUserDir)
		}
		return nil
	}
	// A roster that cannot be read leaves every directory unattributed for a reason other than
	// its name, so the failure is reported in place of a count, and a cancellation is a stop. The
	// budget is checked before the client is opened and before the roster is asked for, so a
	// spent budget starts neither, and systemRows reports the stop.
	if !inBudget() {
		return nil
	}
	client, clientErr := scope.clienter.NewOsqueryClient()
	if clientErr != nil {
		// A client that fails to open once the budget is spent or the query cancelled is a stop,
		// which systemRows reports, as a failed roster query is.
		if !inBudget() {
			return nil
		}
		return []row{{ProjectPath: perUserDir, Warning: projectscan.Warning{Code: projectscan.WarnRosterUnreachable}}}
	}
	if !inBudget() {
		client.Close()
		return nil
	}
	homes, rosterErr := listUserHomes(scope.ctx, client, rosterFilter(scope.userFilter, scope.wanted, perUserDir))
	client.Close()
	if rosterErr != nil {
		if !inBudget() {
			return nil
		}
		return []row{{ProjectPath: perUserDir, Warning: projectscan.Warning{Code: projectscan.WarnRosterQueryFailed}}}
	}
	accounts, ambiguous := rosterByName(homes)
	var rows []row
	unattributed := 0
	for _, name := range names {
		dir := filepath.Join(perUserDir, name)
		account, rostered := accounts[name]
		if _, asked := scope.userFilter[name]; scope.userFilter != nil && !asked {
			continue
		}
		// An entry the query reads neither for the count nor for its profiles is not opened, so it
		// spends none of the budget.
		if !want(perUserDir) && !want(dir) {
			continue
		}
		if !inBudget() {
			break
		}
		if perUserEntryIsFile(name) {
			continue
		}
		// The count is reported under the per-user directory, so a constraint naming that directory
		// keeps the directories it covers. With a user constraint, which this name is in, the
		// directory's count goes under the user of its name alone, so another requested user gets
		// no warning about it. A constraint that names this directory and not the per-user one gets
		// the count under this directory alone, so it is not repeated under the other requested
		// directories, which want(dir) implies is a name publishedSystemPath accepts.
		if !rostered || ambiguous[name] || !validPerUserName(name) {
			switch {
			case want(perUserDir) && scope.userFilter != nil:
				rows = append(rows, row{ProjectPath: perUserDir, User: name, Warning: projectscan.Warning{
					Code: warnProfilesUnattributed, Count: 1}})
			case want(perUserDir):
				unattributed++
			case want(dir):
				rows = append(rows, row{ProjectPath: dir, Warning: projectscan.Warning{
					Code: warnProfilesUnattributed, Count: 1}})
			}
			continue
		}
		if !want(dir) {
			continue
		}
		reader := profileReader{base: nixParent, rel: underNixParent(nixStateDir, perUserRel, name), dir: dir,
			owner: account.OwnerID(), readManifests: true, linkOwner: account.OwnerID(),
			home: account.Path, proceed: proceed, admit: admit,
			account: &account}
		found, halted, refused := reader.read()
		rows = append(rows, found...)
		if refused > 0 {
			// The account's own directory, so a query about the account keeps the row.
			rows = append(rows, row{ProjectPath: dir, User: account.Name, UID: account.UID,
				UserID: account.ID, Warning: projectscan.Warning{Code: warnProfilesUnattributed,
					Count: refused}})
		}
		// A full output cap halts the account's read but not the pass, so the directories after it
		// are still counted. A spent budget or a cancellation stops it.
		if halted && !inBudget() {
			break
		}
	}
	if unattributed > 0 {
		rows = append(rows, row{ProjectPath: perUserDir, Warning: projectscan.Warning{
			Code: warnProfilesUnattributed, Count: unattributed}})
	}
	if truncated {
		rows = append(rows, truncatedRows(scope, names, perUserDir)...)
	}
	return rows
}

// rosterByName returns the roster's accounts whose home the scan reads by name, and the names
// the roster lists more than once with a different uid, identity or home, counting the accounts
// it skips. osquery's users table on Linux returns each /etc/passwd line, so a name can repeat,
// and a login takes the first line of the name, an order fsscan.ListUserHomes does not keep. For
// such a name, which account owns the per-user directory and which home's user profile link sets
// `default_profile` is not established, so the directory is left unattributed.
func rosterByName(homes fsscan.UserHomes) (map[string]fsscan.UserHome, map[string]bool) {
	accounts := map[string]fsscan.UserHome{}
	ambiguous := map[string]bool{}
	for _, home := range homes.Homes {
		if first, seen := accounts[home.Name]; seen && first != home {
			ambiguous[home.Name] = true
		}
		accounts[home.Name] = home
	}
	for _, omissions := range [][]fsscan.Omission{homes.Skipped, homes.NonLogin} {
		for _, omitted := range omissions {
			account, seen := accounts[omitted.Name]
			if seen && (account.ID != omitted.ID || account.UID != omitted.UID || account.Path != omitted.Path) {
				ambiguous[omitted.Name] = true
			}
		}
	}
	return accounts, ambiguous
}

// truncatedRows reports a per-user listing that stopped at the cap under the per-user directory,
// when the query names no directory or names that one. When the query names directories, the
// cap is also reported under each named directory in per-user that the listing did not reach,
// within the user constraint, since that directory may be past the cap. A named directory the
// listing reached was read, so it gets no row, and no per-user row is returned for
// scopeDiagnostics to copy to it when per-user is not named.
func truncatedRows(scope systemScope, names []string, perUserDir string) []row {
	truncation := projectscan.Warning{Code: warnProfilesTruncated, Limit: maxProfileEntries}
	var rows []row
	if _, named := scope.wanted[perUserDir]; scope.wanted == nil || named {
		rows = append(rows, row{ProjectPath: perUserDir, Warning: truncation})
	}
	if scope.wanted == nil {
		return rows
	}
	listed := make(map[string]struct{}, len(names))
	for _, name := range names {
		listed[name] = struct{}{}
	}
	paths := make([]string, 0, len(scope.wanted))
	for path := range scope.wanted {
		paths = append(paths, path)
	}
	sort.Strings(paths)
	for _, path := range paths {
		name := perUserChild(path)
		_, reached := listed[name]
		_, asked := scope.userFilter[name]
		if name == "" || reached || (scope.userFilter != nil && !asked) {
			continue
		}
		rows = append(rows, row{ProjectPath: path, Warning: truncation})
	}
	return rows
}

// perUserEntryIsFile reports whether a per-user entry opens as something other than a directory,
// such as a README, which holds no profiles. A symbolic link, which the open refuses, and an entry
// that cannot be opened are not taken as files, so they are still counted or reported.
func perUserEntryIsFile(name string) bool {
	file, err := fsscan.OpenBeneath(nixParent, underNixParent(nixStateDir, perUserRel, name))
	if err != nil {
		return false
	}
	defer func() { _ = file.Close() }()
	info, err := file.Stat()
	return err == nil && !info.IsDir()
}

// perUserNameRe is the form of a per-user directory name this table reports. Nix names the
// directory after the account, and an account name may start with `_`, as macOS service accounts
// and the useradd default on Linux allow.
var perUserNameRe = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9._+-]{0,127}$`)

// validPerUserName reports whether a per-user directory's name can be reported in project_path.
func validPerUserName(name string) bool {
	return perUserNameRe.MatchString(name) && valuecheck.CredentialFree(name)
}

// publishedSystemPath is the project_path of a row with no home: one of the system profiles
// directories this table reads, written as it reports it, and "" otherwise. A per-user path is
// checked as written, since filepath.Dir cleans `per-user//alice` or `per-user/./alice` to the
// per-user directory while the per-user pass matches the constraint as written.
func publishedSystemPath(path string) string {
	root := systemProfilesDir()
	switch path {
	case root, filepath.Join(nixStateDir, systemExtraRel), filepath.Join(nixStateDir, perUserRel):
		return path
	}
	if filepath.Clean(path) == path && filepath.Dir(path) == filepath.Join(nixStateDir, perUserRel) &&
		validPerUserName(filepath.Base(path)) {
		return path
	}
	return ""
}

// stopsPerUser reports whether r is a failure of the per-user directory that leaves every
// directory in it unread, which scopeDiagnostics copies to each requested directory inside it
// even when the query names the per-user directory too.
func stopsPerUser(r row) bool {
	switch r.Warning.Code {
	case warnProfileDirUnreadable, projectscan.WarnRosterUnreachable, projectscan.WarnRosterQueryFailed:
		return r.ProjectPath == filepath.Join(nixStateDir, perUserRel)
	}
	return false
}

// scopeDiagnostics gives each system diagnostic row that belongs to no account the query's
// constraints, as rosterFailureRows in pkg/projectscan does, so osquery's own filtering does not
// drop the row that explains an empty result: one copy for each requested user, and, when the
// row's directory is not one a project_path constraint names, or is a per-user failure stopsPerUser
// reports, one copy for each named directory inside it, such as a per-user directory under an unreadable per-user parent, or for each named
// directory when the row has none, such as a budget stop, except, with a user constraint, an
// accountless directory the pass does not read. A row whose directory holds no named
// directory keeps its own, so it does not describe a directory it is not about. A copy for a
// per-user directory, whether or not the row has a directory, goes to the user of that name alone
// when a user constraint names it, and is not made when the constraint does not, so it is never
// reported under another account.
func scopeDiagnostics(rows []row, userFilter, wanted map[string]struct{}) []row {
	sorted := func(set map[string]struct{}) []string {
		names := make([]string, 0, len(set))
		for name := range set {
			names = append(names, name)
		}
		sort.Strings(names)
		return names
	}
	users, paths := sorted(userFilter), sorted(wanted)
	perUserDir := filepath.Join(nixStateDir, perUserRel)
	out := make([]row, 0, len(rows))
	for _, r := range rows {
		if r.Entry.Listed() || r.User != "" {
			out = append(out, r)
			continue
		}
		rowUsers := []string{""}
		if userFilter != nil {
			rowUsers = users
		}
		rowPaths := []string{r.ProjectPath}
		if _, named := wanted[r.ProjectPath]; wanted != nil && (!named || stopsPerUser(r)) {
			if inside := pathsInside(paths, r.ProjectPath); len(inside) > 0 {
				rowPaths = inside
			}
		}
		for _, path := range rowPaths {
			// With a user constraint the pass reads no accountless directory, so a row with no
			// directory, such as a budget stop, is not copied to one.
			if r.ProjectPath == "" && userFilter != nil && path != "" && path != perUserDir &&
				perUserChild(path) == "" {
				continue
			}
			pathUsers := rowUsers
			if name := perUserChild(path); name != "" && userFilter != nil {
				if _, asked := userFilter[name]; !asked {
					continue
				}
				pathUsers = []string{name}
			}
			for _, user := range pathUsers {
				scoped := r
				scoped.User, scoped.ProjectPath = user, path
				out = append(out, scoped)
			}
		}
	}
	return out
}

// perUserChild returns the name of the per-user directory path is, or "" when it is not one.
func perUserChild(path string) string {
	if filepath.Dir(path) != filepath.Join(nixStateDir, perUserRel) {
		return ""
	}
	return filepath.Base(path)
}

// pathsInside returns the paths that are dir or inside it, or every path when dir is "".
func pathsInside(paths []string, dir string) []string {
	if dir == "" {
		return paths
	}
	var inside []string
	for _, path := range paths {
		if path == dir || strings.HasPrefix(path, dir+"/") {
			inside = append(inside, path)
		}
	}
	return inside
}

// rosterFilter limits the roster to the accounts whose per-user directories a project_path
// constraint names, within the user constraint, so the roster does not stat the home of an
// account whose directory the pass does not open. No constraint, or one naming the per-user
// directory itself, keeps the user constraint.
func rosterFilter(userFilter, wanted map[string]struct{}, perUserDir string) map[string]struct{} {
	if wanted == nil {
		return userFilter
	}
	if _, named := wanted[perUserDir]; named {
		return userFilter
	}
	names := map[string]struct{}{}
	for path := range wanted {
		if filepath.Dir(path) != perUserDir {
			continue
		}
		name := filepath.Base(path)
		if _, asked := userFilter[name]; userFilter != nil && !asked {
			continue
		}
		names[name] = struct{}{}
	}
	return names
}

// systemFitter applies what the account scan left of the output caps to the system rows, in
// order, as they are read. A listed row that does not fit, and every one after it, is not kept,
// the kept rows of the directory it was in are marked incomplete, and the cap it reached is
// reported. Findings are always kept.
type systemFitter struct {
	room            projectscan.Limits
	byRows, byBytes bool
	cutDir          string
}

// newSystemFitter starts from room. A cap the account scan already reached is reached here too,
// so the system profiles are not read.
func newSystemFitter(room projectscan.Limits) *systemFitter {
	return &systemFitter{room: room, byRows: room.Rows <= 0, byBytes: room.Bytes <= 0}
}

// full reports whether a cap is reached.
func (fitter *systemFitter) full() bool { return fitter.byRows || fitter.byBytes }

// admit keeps the findings in found and the listed rows that fit.
func (fitter *systemFitter) admit(found []row) []row {
	kept := make([]row, 0, len(found))
	for _, r := range found {
		if r.Entry.Listed() {
			if fitter.full() {
				continue
			}
			size := scanner.RowBytes(r, fsscan.UserHome{Name: r.User, UID: r.UID, ID: r.UserID})
			if fitter.room.Rows <= 0 || size > fitter.room.Bytes {
				fitter.byRows, fitter.byBytes = fitter.room.Rows <= 0, size > fitter.room.Bytes
				fitter.cutDir = r.ProjectPath
				continue
			}
			fitter.room.Rows--
			fitter.room.Bytes -= size
		}
		kept = append(kept, r)
	}
	return kept
}

// finish marks the kept rows of the directory a cap was reached in incomplete and reports the cap.
func (fitter *systemFitter) finish(rows []row) []row {
	for index := range rows {
		if fitter.cutDir != "" && rows[index].ProjectPath == fitter.cutDir {
			rows[index].ScanComplete = false
		}
	}
	if fitter.byRows {
		rows = append(rows, row{Warning: projectscan.Warning{Code: warnSystemRowLimit, Limit: maxRows}})
	}
	if fitter.byBytes {
		rows = append(rows, row{Warning: projectscan.Warning{Code: warnSystemOutputSize,
			Limit: maxOutputBytes}})
	}
	return rows
}

// fitSystemRows fits rows that were read in full to room.
func fitSystemRows(rows []row, room projectscan.Limits) []row {
	fitter := newSystemFitter(room)
	return fitter.finish(fitter.admit(rows))
}
