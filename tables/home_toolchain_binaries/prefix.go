package home_toolchain_binaries

import (
	"context"
	"os"
	"path"
	"strings"
	"time"

	"github.com/macadmins/osquery-extension/pkg/fsscan"
	"github.com/macadmins/osquery-extension/pkg/machosig"
	"github.com/macadmins/osquery-extension/pkg/projectscan"
)

// The Homebrew prefix's bin directory is listed once per query, outside every home. Homebrew's
// installer gives the prefix to the account that installs it, so each entry is attributed to the
// account that owns it, by its lstat uid, when that account is on the roster. An entry root or
// an account off the roster owns is skipped without a row: on an Intel Mac the prefix is
// /usr/local, whose bin directory also has root-owned files other installers wrote, which core
// osquery's hash and signature tables cover. A link is followed one hop inside the prefix, as a
// home's links are inside the home, so a formula's link into ../Cellar is described.

// prefixBinDir is the directory listed inside the prefix.
const prefixBinDir = "bin"

// rootOwner is root's uid, whose entries are not attributed to anyone.
const rootOwner = "0"

// homebrewPrefix is Homebrew's default prefix on goos and host: /opt/homebrew on Apple silicon,
// /usr/local on an Intel Mac, /home/linuxbrew/.linuxbrew on Linux, and none on Windows.
func homebrewPrefix(goos string, host machosig.Host) string {
	switch {
	case goos == "darwin" && host.Intel():
		return "/usr/local"
	case goos == "darwin":
		return "/opt/homebrew"
	case goos == "linux":
		return "/home/linuxbrew/.linuxbrew"
	}
	return ""
}

// prefixRows lists the Homebrew prefix's bin directory. It is projectscan.Scanner.SharedRows, so
// the roster and the output caps are the scan's, and the time budget, the byte budget and the
// inspection cache are the homes'. Only the accounts an entry can be attributed to, those with a POSIX uid
// other than root's, get its rows.
func (query *queryState) prefixRows(ctx context.Context, accounts []fsscan.UserHome,
	deadline time.Time) []row {
	if query.prefix == "" || query.goos == "windows" {
		return nil
	}
	// Root and an account with no POSIX uid are never attributed an entry, so neither gets a row
	// about the prefix, and with only them it is not probed.
	eligible := make([]fsscan.UserHome, 0, len(accounts))
	for _, account := range accounts {
		if account.ID != "" && account.ID != rootOwner {
			eligible = append(eligible, account)
		}
	}
	if len(eligible) == 0 {
		return nil
	}
	accounts = eligible
	dir := path.Join(query.prefix, prefixBinDir)
	// A finding about the prefix's directory itself is reported under every account, since which
	// accounts own the entries it leaves unlisted is not known, so a `user =` query keeps it.
	everyAccount := func(w projectscan.Warning) []row {
		out := make([]row, 0, len(accounts))
		for _, account := range accounts {
			diagnostic := row{Entry: binaryEntry{Directory: dir}, Warning: w}
			diagnostic.User, diagnostic.UID, diagnostic.UserID = account.Name, account.UID, account.ID
			out = append(out, diagnostic)
		}
		return out
	}
	// With the before-shared-directory codes, which say only that nothing of the prefix was
	// listed. A cancellation reaches the first check when it lands after projectscan's own check,
	// which returns before calling this, and the second when the probe, which can block on a
	// network filesystem, spends the budget.
	beforeListing := func() []row {
		code := projectscan.WarnBudgetExhaustedPreShared
		if ctx.Err() != nil {
			code = projectscan.WarnCancelledPreShared
		}
		return everyAccount(projectscan.Warning{Code: code})
	}
	if !fsscan.BudgetRemains(ctx, deadline) {
		return beforeListing()
	}
	// The prefix is probed as a home is: its storage decides what is cached and where a link may
	// lead.
	storage := fsscan.ClassifyError(query.seams.ProbeProject(query.prefix, "."))
	if storage == fsscan.ClassAbsent {
		return nil
	}
	if !fsscan.BudgetRemains(ctx, deadline) {
		return beforeListing()
	}
	switch storage {
	case fsscan.ClassNone, fsscan.ClassNetworkFilesystem, fsscan.ClassUserspaceFilesystem:
	default:
		return everyAccount(projectscan.Warning{Code: warnDirectoryUnreadable, Class: storage})
	}
	entries, truncated, err := query.listPrefix(query.prefix, prefixBinDir, maxDirectoryEntries)
	if err != nil {
		return everyAccount(projectscan.Warning{Code: warnDirectoryUnreadable,
			Class: fsscan.ClassifyError(err)})
	}
	owners := ownersByID(accounts)
	var out []row
	// The entries with a name outside the grammar, counted under each account that owns one, in
	// the order each first owns one.
	dropped := map[fsscan.UserHome]int{}
	var droppedOwners []fsscan.UserHome
	// The entries to read and the accounts each is reported under, chosen before any is read, so
	// a stop part way names every account with an entry left unread.
	type candidate struct {
		entry fsscan.ListedEntry
		owned []fsscan.UserHome
	}
	var candidates []candidate
	for _, entry := range entries {
		owned := attributedTo(entry.Owner, owners)
		switch {
		case len(owned) == 0, strings.HasPrefix(entry.Name, "."):
			continue
		case entry.Kind != 0 && entry.Kind != os.ModeSymlink:
			continue
		case !validName(entry.Name):
			for _, owner := range owned {
				if dropped[owner] == 0 {
					droppedOwners = append(droppedOwners, owner)
				}
				dropped[owner]++
			}
			continue
		}
		if _, wanted := query.names[entry.Name]; query.names != nil && !wanted {
			continue
		}
		candidates = append(candidates, candidate{entry, owned})
	}
	for index, next := range candidates {
		if !fsscan.BudgetRemains(ctx, deadline) {
			// Under each account with an entry left unread, once, so a `user =` query keeps it.
			stopped := budgetRow(ctx)
			stopped.Entry.Directory = dir
			told := map[fsscan.UserHome]bool{}
			for _, unread := range candidates[index:] {
				for _, owner := range unread.owned {
					if !told[owner] {
						told[owner] = true
						stopped.User, stopped.UID, stopped.UserID = owner.Name, owner.UID, owner.ID
						out = append(out, stopped)
					}
				}
			}
			break
		}
		// The prefix stands in for the home: links are followed inside it, and the file must be
		// the owner's or root's.
		account := next.owned[0]
		account.Path = query.prefix
		inspected, listed := query.inspectEntry(account, storage, prefixBinDir, next.entry)
		if !listed {
			continue
		}
		inspected.Entry.Directory = dir
		inspected.Home = query.prefix
		// Accounts that share a uid each get the row, as accounts that share a home do.
		for _, owner := range next.owned {
			inspected.User, inspected.UID, inspected.UserID = owner.Name, owner.UID, owner.ID
			out = append(out, inspected)
		}
	}
	for _, owner := range droppedOwners {
		finding := row{Entry: binaryEntry{Directory: dir}, Warning: projectscan.Warning{
			Code: warnEntriesDropped, Count: dropped[owner]}}
		finding.User, finding.UID, finding.UserID = owner.Name, owner.UID, owner.ID
		out = append(out, finding)
	}
	if truncated {
		out = append(out, everyAccount(projectscan.Warning{Code: warnDirectoryTruncated,
			Limit: maxDirectoryEntries})...)
	}
	return out
}

// ownersByID indexes the accounts by their POSIX uid, which an entry's owner is compared with.
func ownersByID(accounts []fsscan.UserHome) map[string][]fsscan.UserHome {
	owners := make(map[string][]fsscan.UserHome, len(accounts))
	for _, account := range accounts {
		if account.ID != "" {
			owners[account.ID] = append(owners[account.ID], account)
		}
	}
	return owners
}

// attributedTo returns the accounts an entry owned by owner is reported under: every rostered
// account with that uid, and none for root, an unknown owner or an account off the roster.
func attributedTo(owner string, owners map[string][]fsscan.UserHome) []fsscan.UserHome {
	if owner == "" || owner == rootOwner {
		return nil
	}
	return owners[owner]
}
