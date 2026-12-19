package nix_packages

import (
	"context"
	"path/filepath"
	"sort"
	"time"

	"github.com/macadmins/osquery-extension/pkg/fsscan"
	"github.com/macadmins/osquery-extension/pkg/projectscan"
	"github.com/macadmins/osquery-extension/pkg/utils"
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
// constraint, or with one that names the per-user directory or one inside it.
func wantsPerUser(wanted map[string]struct{}) bool {
	if wanted == nil {
		return true
	}
	perUserDir := filepath.Join(nixStateDir, perUserRel)
	for path := range wanted {
		if path == perUserDir || filepath.Dir(path) == perUserDir {
			return true
		}
	}
	return false
}

// systemRows lists the system profiles, then reports a stop for the budget or a cancellation.
func systemRows(scope systemScope) []row {
	stopped := false
	proceed := func() bool {
		stopped = stopped || !fsscan.BudgetRemains(scope.ctx, scope.deadline)
		return !stopped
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
			reader := profileReader{base: nixStateDir, rel: rel, dir: dir, proceed: proceed}
			found, halted, _ := reader.read()
			rows = append(rows, found...)
			if halted {
				break
			}
		}
	}
	if !stopped && wantsPerUser(scope.wanted) {
		rows = append(rows, perUserRows(scope, want, proceed)...)
	}
	if stopped {
		code := warnSystemBudget
		if scope.ctx.Err() != nil {
			code = warnSystemCancelled
		}
		rows = append(rows, row{Warning: projectscan.Warning{Code: code}})
	}
	return rows
}

// perUserRows lists the profiles in each per-user directory attributed to a rostered account. The
// directories not attributed, and the profiles whose link another account owns, are counted.
func perUserRows(scope systemScope, want func(string) bool, proceed func() bool) []row {
	if !proceed() {
		return nil
	}
	names, truncated, err := fsscan.ListDirNamesCapped(nixStateDir, perUserRel, maxProfileEntries)
	perUserDir := filepath.Join(nixStateDir, perUserRel)
	if err != nil {
		return []row{{ProjectPath: perUserDir, Warning: projectscan.Warning{
			Code: warnProfileDirUnreadable, Class: fsscan.ClassifyError(err)}}}
	}
	if len(names) == 0 {
		return nil
	}
	// A roster that cannot be read leaves every directory unattributed for a reason other than
	// its name, so the failure is reported in place of a count, and a cancellation is a stop.
	client, clientErr := scope.clienter.NewOsqueryClient()
	if clientErr != nil {
		return []row{{ProjectPath: perUserDir, Warning: projectscan.Warning{Code: projectscan.WarnRosterUnreachable}}}
	}
	homes, rosterErr := fsscan.ListUserHomes(scope.ctx, client, scope.userFilter)
	client.Close()
	if rosterErr != nil {
		if !proceed() {
			return nil
		}
		return []row{{ProjectPath: perUserDir, Warning: projectscan.Warning{Code: projectscan.WarnRosterQueryFailed}}}
	}
	accounts := map[string]fsscan.UserHome{}
	for _, home := range homes.Homes {
		accounts[home.Name] = home
	}
	var rows []row
	unattributed := 0
	for _, name := range names {
		dir := filepath.Join(perUserDir, name)
		account, rostered := accounts[name]
		if _, asked := scope.userFilter[name]; scope.userFilter != nil && !asked {
			continue
		}
		if !want(dir) {
			continue
		}
		if !rostered || !validPerUserName(name) {
			unattributed++
			continue
		}
		reader := profileReader{base: nixStateDir, rel: filepath.Join(perUserRel, name), dir: dir,
			owner: account.OwnerID(), readManifests: true, linkOwner: account.UID,
			defaultTarget: defaultProfileTarget(account.Path), proceed: proceed}
		found, halted, refused := reader.read()
		if refused > 0 {
			// The account's own directory, so a query about the account keeps the row.
			found = append(found, row{ProjectPath: dir, Warning: projectscan.Warning{
				Code: warnProfilesUnattributed, Count: refused}})
		}
		for _, listed := range found {
			listed.User, listed.UID, listed.UserID = account.Name, account.UID, account.ID
			rows = append(rows, listed)
		}
		if halted {
			break
		}
	}
	if unattributed > 0 {
		rows = append(rows, row{ProjectPath: perUserDir, Warning: projectscan.Warning{
			Code: warnProfilesUnattributed, Count: unattributed}})
	}
	if truncated {
		rows = append(rows, row{ProjectPath: perUserDir, Warning: projectscan.Warning{
			Code: warnProfilesTruncated, Limit: maxProfileEntries}})
	}
	return rows
}

// validPerUserName reports whether a per-user directory's name can be reported in project_path.
func validPerUserName(name string) bool {
	return profileNameRe.MatchString(name) && credentialFree(name)
}

// publishedSystemPath is the project_path of a row with no home: one of the system profiles
// directories this table reads, and "" otherwise.
func publishedSystemPath(path string) string {
	root := systemProfilesDir()
	switch path {
	case root, filepath.Join(nixStateDir, systemExtraRel), filepath.Join(nixStateDir, perUserRel):
		return path
	}
	if filepath.Dir(path) == filepath.Join(nixStateDir, perUserRel) && validPerUserName(filepath.Base(path)) {
		return path
	}
	return ""
}

// scopeDiagnostics gives each system diagnostic row that belongs to no account the query's
// constraints, as rosterFailureRows in pkg/projectscan does, so osquery's own filtering does not
// drop the row that explains an empty result: one copy for each requested user, and, when the
// row's directory is not one a project_path constraint names, one copy for each named directory.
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
		if _, named := wanted[r.ProjectPath]; wanted != nil && !named {
			rowPaths = paths
		}
		for _, user := range rowUsers {
			for _, path := range rowPaths {
				scoped := r
				scoped.User, scoped.ProjectPath = user, path
				out = append(out, scoped)
			}
		}
	}
	return out
}

// fitSystemRows keeps every finding and the listed system rows that fit room, in order, stopping
// at the first that does not. The kept rows of the directory it stops in are marked incomplete,
// and the limit it reached is reported.
func fitSystemRows(rows []row, room projectscan.Limits) []row {
	kept := make([]row, 0, len(rows))
	byRows, byBytes := false, false
	cutDir := ""
	for _, r := range rows {
		if r.Entry.Listed() {
			if byRows || byBytes {
				continue
			}
			size := scanner.RowBytes(r, fsscan.UserHome{Name: r.User, UID: r.UID, ID: r.UserID})
			if room.Rows <= 0 || size > room.Bytes {
				byRows, byBytes, cutDir = room.Rows <= 0, size > room.Bytes, r.ProjectPath
				continue
			}
			room.Rows--
			room.Bytes -= size
		}
		kept = append(kept, r)
	}
	for index := range kept {
		if cutDir != "" && kept[index].ProjectPath == cutDir {
			kept[index].ScanComplete = false
		}
	}
	if byRows {
		kept = append(kept, row{Warning: projectscan.Warning{Code: warnSystemRowLimit, Limit: maxRows}})
	}
	if byBytes {
		kept = append(kept, row{Warning: projectscan.Warning{Code: warnSystemOutputSize,
			Limit: maxOutputBytes}})
	}
	return kept
}
