package projectscan

import (
	"context"
	"time"

	"github.com/macadmins/osquery-extension/pkg/fsscan"
)

// sharedRows lists the rows Scanner.SharedRows returns, keeping the listed rows within remaining
// one account at a time, as homeRows does for one home, and reporting a cap under each account
// that met it. A directory whose listed rows of the account all fit keeps their completeness. An
// account that earlier, the rows the homes gave, already says is incomplete, by a cap, the time
// budget or cancellation, or that a stop SharedRows reports tells, is not told again. When the
// query is cancelled, or the deadline or a cap is spent, before SharedRows is called, it is not
// called, since every row it listed would be dropped, and each account not yet told gets the
// before-shared-directory finding, since which accounts the shared directory has entries for is
// not known without listing it. A cancellation is checked first, as RowsForHome checks it, and is
// the one finding then. With no accounts there is none to tell and SharedRows is called whatever
// the stop, since it reports its own.
func (scan Scanner[E, P, F]) sharedRows(ctx context.Context, accounts []fsscan.UserHome,
	deadline time.Time, remaining, limits Limits, earlier []Row[E, P]) []Row[E, P] {
	told := map[fsscan.UserHome]bool{}
	for _, r := range earlier {
		switch r.Warning.Code {
		case WarnRowLimitInHome, WarnRowLimitPreHome, WarnOutputSizeInHome, WarnOutputSizePreHome,
			WarnBudgetExhaustedInHome, WarnBudgetExhaustedPreHome, WarnCancelledInHome,
			WarnCancelledPreHome:
			told[fsscan.UserHome{Name: r.User, UID: r.UID, ID: r.UserID}] = true
		}
	}
	var stopped []Warning
	if ctx.Err() != nil {
		stopped = append(stopped, Warning{Code: WarnCancelledPreShared})
	} else {
		if remaining.Rows <= 0 {
			stopped = append(stopped, Warning{Code: WarnRowLimitPreShared, Limit: int64(limits.Rows)})
		}
		if remaining.Bytes <= 0 {
			stopped = append(stopped, Warning{Code: WarnOutputSizePreShared,
				Limit: int64(limits.Bytes)})
		}
		if len(stopped) == 0 && !time.Now().Before(deadline) {
			stopped = append(stopped, Warning{Code: WarnBudgetExhaustedPreShared})
		}
	}
	if len(stopped) > 0 && len(accounts) > 0 {
		var out []Row[E, P]
		for _, account := range accounts {
			// An account the roster lists twice, with two homes, is told once.
			key := fsscan.UserHome{Name: account.Name, UID: account.UID, ID: account.ID}
			if told[key] {
				continue
			}
			told[key] = true
			for _, w := range stopped {
				out = append(out, scan.diagnostic(account.Name, account.UID, account.ID, w))
			}
		}
		return out
	}
	rows := scan.SharedRows(ctx, accounts, deadline)
	// A row labeled with only an account's name gets the account's uid and user_id, as RowsForHome
	// labels a home's rows, so it groups with the account's other rows and a uid constraint keeps
	// it. A name two requested accounts share, with different uids, says neither, so the row keeps
	// the name alone rather than taking another account's uid.
	byName := make(map[string]fsscan.UserHome, len(accounts))
	shared := map[string]bool{}
	for _, account := range accounts {
		if first, seen := byName[account.Name]; !seen {
			byName[account.Name] = account
		} else if first.UID != account.UID || first.ID != account.ID {
			shared[account.Name] = true
		}
	}
	// Grouped by the account each row is labeled with, in the order each first appears. A stop
	// SharedRows reports under an account tells it, so the scan does not tell it again.
	var order []fsscan.UserHome
	groups := map[fsscan.UserHome][]Row[E, P]{}
	for _, r := range rows {
		roster, named := byName[r.User]
		if named && !shared[r.User] && r.User != "" && r.UID == "" && r.UserID == "" {
			r.UID, r.UserID = roster.UID, roster.ID
		}
		account := fsscan.UserHome{Name: r.User, UID: r.UID, ID: r.UserID}
		if _, seen := groups[account]; !seen {
			order = append(order, account)
		}
		groups[account] = append(groups[account], r)
		switch r.Warning.Code {
		case WarnBudgetExhaustedInHome, WarnCancelledInHome, WarnBudgetExhaustedPreShared,
			WarnCancelledPreShared:
			told[account] = true
		}
	}
	var out []Row[E, P]
	for _, account := range order {
		group := groups[account]
		kept, byRows, byBytes := group, false, false
		if scan.listedRows(group) > remaining.Rows || scan.outputBytes(group, account) > remaining.Bytes {
			kept, byRows, byBytes = scan.keepListedRows(group, remaining, account)
			restoreWholeDirectories(group, kept)
		}
		remaining.Rows -= scan.listedRows(kept)
		remaining.Bytes -= scan.outputBytes(kept, account)
		if byRows {
			remaining.Rows = 0
		}
		if byBytes {
			remaining.Bytes = 0
		}
		if byRows && !told[account] {
			kept = append(kept, scan.diagnostic(account.Name, account.UID, account.ID,
				Warning{Code: WarnRowLimitInHome, Limit: int64(limits.Rows)}))
		}
		if byBytes && !told[account] {
			kept = append(kept, scan.diagnostic(account.Name, account.UID, account.ID,
				Warning{Code: WarnOutputSizeInHome, Limit: int64(limits.Bytes)}))
		}
		out = append(out, kept...)
	}
	return out
}
