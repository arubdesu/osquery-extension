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

// The Homebrew prefix's bin directory is listed once per scan, outside every home. Homebrew's
// installer gives the prefix to the account that installs it, so each entry is attributed to the
// account that owns it, by its lstat uid, when that account is on the roster, whether or not its
// home was inspected, since the prefix is outside it. An entry root or an account off the roster
// owns is skipped without a row: on an Intel Mac the prefix is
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
// inspection cache are the homes'. accounts are the ones whose homes the scan listed, to which it
// adds the roster's others. Only the accounts an entry can be attributed to, those with a POSIX uid
// other than root's, get its rows.
func (query *queryState) prefixRows(ctx context.Context, accounts []fsscan.UserHome,
	deadline time.Time) []row {
	if query.prefix == "" || query.goos == "windows" {
		return nil
	}
	// Root and an account with no POSIX uid are never attributed an entry, so neither gets a row
	// about the prefix, and with only them it is not probed. An account the roster lists twice,
	// with two homes, is one account here, as projectscan groups its rows, so it is told each
	// entry and finding once. Its home is not kept, since the prefix stands in for it.
	eligible := make([]fsscan.UserHome, 0, len(accounts))
	seen := make(map[fsscan.UserHome]bool, len(accounts))
	include := func(accounts []fsscan.UserHome) {
		for _, account := range accounts {
			key := fsscan.UserHome{Name: account.Name, UID: account.UID, ID: account.ID}
			if key.ID != "" && key.ID != rootOwner && !seen[key] {
				seen[key] = true
				eligible = append(eligible, key)
			}
		}
	}
	include(accounts)
	scanned := len(eligible)
	include(query.rosterAccounts())
	if len(eligible) == 0 {
		return nil
	}
	accounts = eligible
	// The accounts a finding about the prefix's directory is reported under. One whose home was
	// not inspected is among them only when the query names it, since a Mac has over a hundred
	// service accounts, and with no others the finding is reported under none.
	told := accounts
	if query.users == nil {
		told = accounts[:scanned]
	}
	if len(told) == 0 {
		told = []fsscan.UserHome{{}}
	}
	dir := path.Join(query.prefix, prefixBinDir)
	// A finding about the prefix's directory itself is reported under each of them, since which
	// accounts own the entries it leaves unlisted is not known, so a `user =` query keeps it.
	everyTold := func(w projectscan.Warning) []row {
		out := make([]row, 0, len(told))
		for _, account := range told {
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
		return everyTold(projectscan.Warning{Code: code})
	}
	if !query.budgetRemains(ctx, deadline) {
		return beforeListing()
	}
	// The prefix is probed as a home is: its storage decides what is cached and where a link may
	// lead.
	storage := fsscan.ClassifyError(query.seams.ProbeProject(query.prefix, "."))
	if storage == fsscan.ClassAbsent {
		return nil
	}
	if !query.budgetRemains(ctx, deadline) {
		return beforeListing()
	}
	switch storage {
	case fsscan.ClassNone, fsscan.ClassNetworkFilesystem, fsscan.ClassUserspaceFilesystem:
	default:
		return everyTold(projectscan.Warning{Code: warnDirectoryUnreadable, Class: storage})
	}
	finding, absent := query.storedElsewhere(query.prefix, storage, prefixBinDir)
	if absent {
		return nil
	}
	if !finding.Empty() {
		return everyTold(finding)
	}
	if !query.budgetRemains(ctx, deadline) {
		return beforeListing()
	}
	entries, truncated, err := query.listPrefix(query.prefix, prefixBinDir, maxDirectoryEntries)
	if err != nil {
		return everyTold(projectscan.Warning{Code: warnDirectoryUnreadable,
			Class: fsscan.ClassifyError(err)})
	}
	owners := ownersByID(accounts)
	// The rows are collected by account, in the order each account first has one, as
	// references to one copy of each inspection, and labeled when the output is built, so
	// accounts that share a uid do not each hold a copy of every row.
	var inspected, labeled []row
	var order []fsscan.UserHome
	refs := map[fsscan.UserHome][]prefixRef{}
	add := func(account fsscan.UserHome, ref prefixRef) {
		if _, seen := refs[account]; !seen {
			order = append(order, account)
		}
		refs[account] = append(refs[account], ref)
	}
	addLabeled := func(diagnostics ...row) {
		for _, diagnostic := range diagnostics {
			labeled = append(labeled, diagnostic)
			add(fsscan.UserHome{Name: diagnostic.User, UID: diagnostic.UID, ID: diagnostic.UserID},
				prefixRef{index: len(labeled) - 1, labeled: true})
		}
	}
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
		case entry.Kind != 0 && entry.Kind != os.ModeSymlink, query.notExecutable(entry):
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
		if !query.budgetRemains(ctx, deadline) {
			// Under each account with an entry left unread, once, so a `user =` query keeps it.
			stopped := budgetRow(ctx)
			stopped.Entry.Directory = dir
			reported := map[fsscan.UserHome]bool{}
			for _, unread := range candidates[index:] {
				for _, owner := range unread.owned {
					if !reported[owner] {
						reported[owner] = true
						stopped.User, stopped.UID, stopped.UserID = owner.Name, owner.UID, owner.ID
						addLabeled(stopped)
					}
				}
			}
			break
		}
		// The prefix stands in for the home: links are followed inside it, and the file must be
		// the owner's or root's.
		account := next.owned[0]
		account.Path = query.prefix
		result, listed := query.inspectEntry(account, storage, prefixBinDir, next.entry)
		if !listed {
			continue
		}
		result.Entry.Directory = dir
		result.Home = query.prefix
		inspected = append(inspected, result)
		// Accounts that share a uid each get the row, as accounts that share a home do.
		for _, owner := range next.owned {
			add(owner, prefixRef{index: len(inspected) - 1})
		}
	}
	for _, owner := range droppedOwners {
		finding := row{Entry: binaryEntry{Directory: dir}, Warning: projectscan.Warning{
			Code: warnEntriesDropped, Count: dropped[owner]}}
		finding.User, finding.UID, finding.UserID = owner.Name, owner.UID, owner.ID
		addLabeled(finding)
	}
	if truncated {
		addLabeled(everyTold(projectscan.Warning{Code: warnDirectoryTruncated,
			Limit: maxDirectoryEntries})...)
	}
	return query.expandPrefixRows(order, refs, inspected, labeled)
}

// prefixRef is one row of an account's prefix rows: an inspection, reported under the account,
// or a diagnostic already labeled with it.
type prefixRef struct {
	index   int
	labeled bool
}

// expandPrefixRows builds the prefix's rows account by account, in the order each account first
// has a row, and each account's in the order it has them, which is how projectscan groups them
// before it applies the output caps. The caps keep at most maxRows binary rows across the
// accounts, stopping at the first that does not fit, and an account after that stop needs only
// its first binary row for projectscan to report which cap stopped it. So once maxRows+1 binary
// rows are built, a later account gets only its first, beside its diagnostics, which the caps
// always keep. The rows kept and the cap findings are the ones every row would give, and accounts
// that share a uid cannot multiply the rows built past the caps.
func (query *queryState) expandPrefixRows(order []fsscan.UserHome,
	refs map[fsscan.UserHome][]prefixRef, inspected, labeled []row) []row {
	var out []row
	built := 0
	for _, account := range order {
		first := true
		for _, ref := range refs[account] {
			if ref.labeled {
				out = append(out, labeled[ref.index])
				continue
			}
			if built > query.maxRows && !first {
				continue
			}
			first = false
			built++
			result := inspected[ref.index]
			result.User, result.UID, result.UserID = account.Name, account.UID, account.ID
			out = append(out, result)
		}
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
