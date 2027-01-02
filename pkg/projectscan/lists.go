package projectscan

import (
	"context"
	"path/filepath"
	"runtime"
	"time"

	"github.com/macadmins/osquery-extension/pkg/devclients"
	"github.com/macadmins/osquery-extension/pkg/fsscan"
)

// AddRecordedProjects adds the projects every client records for one account to collector, and
// counts in storedElsewhere the .code-workspace files stored somewhere other than this
// machine's disk. It returns false, after noting why, when the budget ran out partway.
func (scan Scanner[E, P, F]) AddRecordedProjects(ctx context.Context, account fsscan.UserHome,
	homeStorage fsscan.ErrClass, deadline time.Time, collector *devclients.Collector,
	storedElsewhere map[fsscan.ErrClass]int, note func(Warning)) bool {
	home, owner := account.Path, account.OwnerID()
	seams := scan.seams()
	// The AppData lookup reads the account's hive and opens a redirected directory, so it is not
	// started once the budget has run out during the home's checks.
	if !fsscan.BudgetRemains(ctx, deadline) {
		note(Warning{Code: budgetCode(ctx)})
		return false
	}
	appData, appDataNote, stopped := roamingRoot(ctx, seams, account, deadline)
	if !appDataNote.Empty() {
		note(appDataNote)
	}
	if stopped {
		return false
	}

	// The lists fill the collector in the order developers use the clients, so a project cap
	// reached early drops the least-used ones: the VS Code family, then JetBrains IDEs, then the
	// coding agents.
	workspaces := devclients.WorkspaceFolders(ctx, home, appData, homeStorage, deadline,
		seams.ReadOpts(MaxListSize, owner))
	for class, count := range workspaces.StoredElsewhere {
		storedElsewhere[class] += count
	}
	for _, listing := range workspaces.Listings {
		if listing.Class != fsscan.ClassNone {
			note(Warning{Code: WarnWorkspaceListUnreadable, Class: listing.Class,
				Source: listing.Origin})
			continue
		}
		if listing.Truncated {
			note(Warning{Code: WarnWorkspaceListTruncated, Count: listing.Count,
				Limit: int64(listing.Limit), Source: listing.Origin})
		}
		// Records past the most recent MaxWorkspaceDirs describe what the table reads.
		if listing.Older > 0 {
			note(Warning{Code: WarnWorkspaceRecordsOlder, Count: listing.Older,
				Limit: devclients.MaxWorkspaceDirs, Source: listing.Origin})
		}
	}
	for _, origin := range workspaces.UnreadableRecords.Origins() {
		note(Warning{Code: WarnWorkspaceRecordUnreadable, Count: workspaces.UnreadableRecords[origin],
			Source: origin})
	}
	for _, origin := range workspaces.MalformedRecords.Origins() {
		note(Warning{Code: WarnWorkspaceRecordMalformed, Count: workspaces.MalformedRecords[origin],
			Source: origin})
	}
	for _, folder := range workspaces.Folders {
		collector.Add(folder.Recorded, folder.Origin, folder.FileURL)
	}
	if workspaces.Stopped {
		note(Warning{Code: budgetCode(ctx)})
		return false
	}

	// JetBrains IDEs keep one recent-projects list per product and version. A list that exists
	// and cannot be read or parsed is a lost list of projects, so it is reported the way an
	// unreadable ~/.claude.json is.
	jetbrains := devclients.JetBrainsProjects(ctx, home, appData, deadline,
		seams.ReadOpts(MaxListSize, owner))
	for _, listing := range jetbrains.Listings {
		if listing.Truncated {
			note(Warning{Code: WarnProjectListTruncated, Count: listing.Count,
				Limit: int64(listing.Limit), Source: listing.Origin})
			continue
		}
		note(Warning{Code: WarnProjectListUnreadable, Class: listing.Class, Source: listing.Origin})
	}
	if lost := jetbrains.UnreadableRecords.Total() + jetbrains.MalformedRecords.Total(); lost > 0 {
		note(Warning{Code: WarnProjectListUnreadable, Count: lost,
			Source: devclients.OriginJetBrainsRecent})
	}
	for _, folder := range jetbrains.Folders {
		collector.Add(folder.Recorded, folder.Origin, folder.FileURL)
	}
	if jetbrains.Stopped {
		note(Warning{Code: budgetCode(ctx)})
		return false
	}

	return scan.AddAgentLists(ctx, home, owner, homeStorage, deadline, collector, note)
}

// AddAgentLists adds the projects Claude Code and Codex record, one fixed file each. The budget
// is checked before each read: the JetBrains reads before these can end after the deadline
// without reporting a stop, and a read under the home can block. It returns false, after noting
// why, when the budget ran out before a read.
func (scan Scanner[E, P, F]) AddAgentLists(ctx context.Context, home, owner string,
	homeStorage fsscan.ErrClass, deadline time.Time, collector *devclients.Collector,
	note func(Warning)) bool {
	seams := scan.seams()
	if !fsscan.BudgetRemains(ctx, deadline) {
		note(Warning{Code: budgetCode(ctx)})
		return false
	}
	if entries, w := readClaudeList(seams, home, owner, homeStorage); !w.Empty() {
		w.Source = devclients.OriginClaudeJSON
		note(w)
	} else {
		for _, entry := range entries {
			collector.Add(entry.Recorded, devclients.OriginClaudeJSON, false)
		}
	}
	if !fsscan.BudgetRemains(ctx, deadline) {
		note(Warning{Code: budgetCode(ctx)})
		return false
	}
	if entries, w := readCodexList(seams, home, owner, homeStorage); !w.Empty() {
		w.Source = devclients.OriginCodexTOML
		note(w)
	} else {
		for _, entry := range entries {
			collector.Add(entry.Recorded, devclients.OriginCodexTOML, false)
		}
	}
	return true
}

// readClaudeList reads the project paths from ~/.claude.json. Only the recorded paths are used;
// the entries' values are never decoded here, because they include the text the user last
// typed at the client.
func readClaudeList(seams Seams, home, owner string, homeStorage fsscan.ErrClass) (
	[]devclients.ClaudeEntry, Warning) {
	data, err := readListFile(seams, home, homeStorage, devclients.ClaudeListPath,
		seams.ReadOpts(devclients.ClaudeListMaxSize, owner))
	if err != nil {
		return nil, listReadFailure(err)
	}
	entries, err := devclients.ClaudeEntries(data)
	if err != nil {
		return nil, Warning{Code: WarnProjectListUnreadable}
	}
	return entries, Warning{}
}

// readCodexList reads the project paths from ~/.codex/config.toml.
func readCodexList(seams Seams, home, owner string, homeStorage fsscan.ErrClass) (
	[]devclients.CodexEntry, Warning) {
	data, err := readListFile(seams, home, homeStorage, devclients.CodexListPath,
		seams.ReadOpts(MaxListSize, owner))
	if err != nil {
		return nil, listReadFailure(err)
	}
	entries, err := devclients.CodexEntries(data)
	if err != nil {
		return nil, Warning{Code: WarnProjectListUnreadable}
	}
	return entries, Warning{}
}

// readListFile reads a project-list file, relative to the home. A list file that is a symbolic
// link is followed one hop under fsscan.ReadLinkTarget's rules, as a dotfile manager links one
// into place, and its target is read as the list itself is; a link it declines keeps the
// refusal.
func readListFile(seams Seams, home string, homeStorage fsscan.ErrClass, rel string,
	opts fsscan.ReadOpts) ([]byte, error) {
	data, err := fsscan.ReadBoundedUnder(home, rel, opts)
	if fsscan.ClassifyError(err) == fsscan.ClassRefusedPath {
		dir, name := filepath.Split(filepath.FromSlash(rel))
		checks := seams.LinkChecks()
		checks.Read = fsscan.ReadBoundedUnder
		data, err = fsscan.ReadLinkTarget(home, homeStorage, dir, name, opts, checks, err)
	}
	return data, err
}

// listReadFailure classifies a failed read of a project-list file. Only absence is silent, a
// file where the list's folder would be included: most accounts do not use every client.
//
// A refused symlink, one readListFile did not follow, is reported, unlike a source-file probe,
// where a refusal is silent. A refused list is not a missing project but a missing list of
// projects: every project it records disappears from the account, and without a row saying so
// the rows found through the other lists would read as a complete inventory.
func listReadFailure(err error) Warning {
	class := fsscan.ClassifyError(err)
	if class == fsscan.ClassAbsent || fsscan.IsNotDirectory(err) {
		return Warning{}
	}
	return Warning{Code: WarnProjectListUnreadable, Class: class}
}

// roamingRoot reports the account's redirected roaming application-data directory on
// Windows, where editors keep their workspace lists, or "" for the conventional location.
// The redirected path is never reported: it is read from the account's registry hive, so it
// is a value this table did not choose. stopped reports that the budget ran out before a
// redirected directory could be checked, with the budget warning, so the caller stops.
func roamingRoot(ctx context.Context, seams Seams, account fsscan.UserHome,
	deadline time.Time) (root string, note Warning, stopped bool) {
	if runtime.GOOS != "windows" {
		return "", Warning{}, false
	}
	resolved, redirected, ok := seams.RoamingAppDataFor(account.ID, account.Path)
	if !ok {
		return "", Warning{Code: WarnAppDataUndetermined}, false
	}
	if !redirected {
		return "", Warning{}, false
	}
	if !devclients.WithinHome(resolved, account.Path) {
		return resolved, Warning{Code: WarnAppDataRedirectedOut}, false
	}
	// The hive lookup can use the rest of the budget, and the check below opens a directory.
	if !fsscan.BudgetRemains(ctx, deadline) {
		return "", Warning{Code: budgetCode(ctx)}, true
	}
	// The hive's answer is probed as a recorded project is: a reparse point on the way, or a file
	// in place of the directory, is refused, and the conventional location is used as for an
	// answer that could not be read. Its owner is not checked, because each file read from it is.
	// Any other failure, such as a directory that does not exist yet or one that could not be
	// opened, is not a refusal: the redirect is still where the account's editors write, so it is
	// kept, each read under it reports its own failure, and nothing is read from the conventional
	// location the account no longer uses.
	rel, err := filepath.Rel(account.Path, resolved)
	if err == nil {
		err = seams.ProbeProject(account.Path, rel)
	}
	if fsscan.RefusesDirectory(err) {
		return "", Warning{Code: WarnAppDataUndetermined, Class: fsscan.ClassifyError(err)}, false
	}
	return resolved, Warning{}, false
}
