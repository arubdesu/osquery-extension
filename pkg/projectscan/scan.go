// Package projectscan is the scan shared by the tables that inventory known files in each project
// developer clients record: go_modules, terraform_providers and js_packages.
//
// A scan reads the projects each client recorded for an account (see pkg/devclients for why those
// lists replace a directory walk), then the named files in each project through pkg/fsscan: files
// at the project root, or at fixed paths below it, and, for a table with Nearest, named files in
// the directories from the project root up to the home. It never walks a directory tree.
//
// The scan owns everything that does not depend on what the files hold: the account roster from
// osquery's users table, the account and project_path filters, the home probe and the storage
// classification of homes and projects, the per-query time budget and cancellation, the project,
// row and byte caps, and the diagnostic rows that report each place the scan was short. A table
// supplies a Scanner: the files to read at a project root, how to parse one, and how to turn one
// project's parsed files into rows. Optional hooks read more with the same owner, storage and
// budget checks: Expand reads the files a project's parsed files name before Build, ProjectRows
// lists rows read below a project root at paths that depend on what is there after Build, and
// HomeRows reads fixed paths in each home after the projects. SharedRows lists a directory outside
// every home once per query, after the homes. A Scanner whose rows are all
// HomeRows', such as one for runtimes or binaries at fixed paths in each home, reads no project
// list.
//
// Every diagnostic is a Warning whose code is a closed set. The scan's codes and sentences live
// here; a table adds its own for what its parser finds and renders both from one catalogue.
package projectscan

import (
	"context"
	"errors"
	"sort"
	"time"

	"github.com/macadmins/osquery-extension/pkg/devclients"
	"github.com/macadmins/osquery-extension/pkg/fsscan"
	"github.com/macadmins/osquery-extension/pkg/utils"
)

// Limits is a number of listed rows and a number of bytes, either as the caps on one query or as
// what remains of them.
type Limits struct {
	Rows  int
	Bytes int
}

// MaxListSize bounds the read of ~/.codex/config.toml, each workspace.json and each
// recentProjects.xml, matching the cap mcp_servers applies to the same files.
const MaxListSize = 1 << 20

// Parsed is what a table's parser made of one source file. Value is what the table keeps of it
// and Findings are the reasons its listing is short, each reported as a diagnostic row about the
// file. Unusable is set when the file could not be parsed at all: Value is then not used and the
// file counts as not present. A parser gives a finding saying why; one that gives none gets
// WarnSourceUnusable, so the project's listing is still marked incomplete.
type Parsed[F any] struct {
	Value    F
	Findings []Warning
	Unusable bool
}

// Scanner is what a table supplies to scan projects. E and P are the types of the table's rows
// (see Row) and F is what its parser keeps of one source file.
type Scanner[E Entry, P, F any] struct {
	// Files are the paths read in each project, relative to its root, in the order they are read:
	// a name such as go.mod, or a fixed path below the root such as node_modules/.package-lock.json,
	// with no ".." component. Each is bounded by MaxFileSize.
	Files       []string
	MaxFileSize int64
	// MaxRows and MaxOutputBytes bound the listed rows, and their bytes, one query returns across
	// every account, so a host where users control many large files cannot grow the extension's
	// memory without limit. Reaching either is reported, and the rows kept from the project it
	// stops in are marked incomplete. Diagnostic rows are kept whatever the caps.
	MaxRows        int
	MaxOutputBytes int
	// Seams substitutes the storage checks, for tests: a network mount and a cloud placeholder
	// cannot be created in one. Nil selects the production checks.
	Seams func() Seams
	// Parse parses one source file that was read in full.
	Parse func(file string, data []byte) Parsed[F]
	// Build turns the parsed files of one project, in the order of Files and then those Nearest
	// finds, into its listed rows. A
	// file that is absent or unusable is the zero F. Build leaves Home, ProjectPath and
	// ScanComplete to the scan, which sets them: a project's rows are complete unless a finding
	// about any of its files, or a stop before all were read, says otherwise.
	// With CompletePerSource, Build sets each row's SourceFile to the file it comes from. Build
	// can also return a diagnostic row about one of the files, with SourceFile and Warning set, and
	// marks a row Incomplete when its listing depends on a file other than its own. A Scanner
	// whose project rows are all ProjectRows' can leave it nil.
	Build func(project devclients.Project, values []F) []Row[E, P]
	// Noted, when set, is applied to the value of each file that has a finding before Build sees
	// it, so Build can tell a file that is there but was not read or not usable, such as one over
	// MaxFileSize, a cloud placeholder, a refused link or a malformed file, from an absent one:
	// both are otherwise the zero F. It is applied as well to each file a stop for the time
	// budget or a cancellation left unread.
	Noted func(value F) F
	// Publish renders a row as the strings osquery receives, so the output cap measures what is
	// returned rather than what is stored.
	Publish func(r Row[E, P]) map[string]string
	// ReportRefusedLink makes a source file that is a symbolic link the scan did not follow a
	// finding in every case. Left false, it is a finding only beside a readable other file, and
	// otherwise silent, like a project behind a symlink: a table that reads several files uses
	// it so the readable ones are not mistaken for the whole project, and a table that reads one
	// file sets it, because there is nothing else the refusal could be reported beside.
	ReportRefusedLink bool
	// CompletePerSource makes a listed row's ScanComplete describe its own source file: a finding
	// about one file marks only the rows Build or ProjectRows gave that file as SourceFile, so a
	// malformed file leaves the rows of the project's other files complete. A stop that is not about one file, such
	// as a cap, the time budget or a cancellation, still marks every row of the project incomplete.
	// A table whose rows each come from one file sets it. Left false, a finding about any file
	// marks every row of the project incomplete, for a table whose rows combine several files.
	CompletePerSource bool
	// Observe is an optional per-project check that reads nothing, such as the presence of a
	// related file. The scan counts the projects it reports true for, and notes ObserveCode with
	// that count after the project rows.
	Observe     func(home string, homeStorage fsscan.ErrClass, projectRel string) bool
	ObserveCode Code
	// HomeRows, when set, lists rows read at fixed paths within each account's home that belong to
	// no recorded project, such as a package manager's cache, after the project rows. Each row
	// sets its ProjectPath to the directory it was read in, inside the home, and its own
	// ScanComplete. The rows count against the output caps as project rows do, per ProjectPath,
	// and are not listed once a cap, the time budget or a cancellation stopped the projects. A
	// Scanner that reads nothing in a project, with no Files, Nearest, Stat, Observe, Expand or
	// ProjectRows, reads no project list, and HomeRows is its whole listing, called once per home
	// after the home probe. A project_path constraint still applies to its rows' ProjectPath.
	HomeRows func(scope HomeScope) []Row[E, P]
	// HomeFolders are the directories HomeRows sets as ProjectPath, relative to the home and
	// clean, when they are fixed. Each is HomeRows' alone: one a client records, or a project_path
	// constraint names, is not read as a project too. Nor is one a client records in another case,
	// where the disk ignores case. A directory inside one can still be a project. A project_path constraint can name one longer than devclients.MaxProjectPathLen,
	// since HomeRows' rows have no such limit.
	HomeFolders []string
	// Nearest, when set, is a file looked for in the nearest directory at or above each project
	// root, up to and including the home. Build's values then go on, after one for each of Files,
	// with its value, those of the files read beside it, and one for each name it stats there;
	// see projectRows. A stop for the time budget or a cancellation before or during its reads,
	// the last included, marks the project's rows incomplete and ends the account's scan.
	Nearest *Nearest
	// Stat, when set, names files at each project root that are opened to see whether they are
	// there and never read, such as an .npmrc, which can hold credentials. Build's values then go
	// on, after those of Files and Nearest, with one for each: the zero F, passed through Noted
	// when an entry with the name is there, anything but a directory, device or FIFO, a link
	// included, or when a stop left it unchecked. A stop before or during them, the last included,
	// marks the project's rows incomplete and ends the account's scan.
	Stat []string
	// Expand, when set, reads files a project's parsed files name, such as the member manifests a
	// workspace manifest lists, after Files, Nearest, Stat and Observe and before Build. It gets a
	// scope to read in and the values Build would get, and returns the values Build gets instead.
	// It calls scope.Continue before each listing and read, and once that returns false it stops:
	// the scan notes the stop, marks the project's rows incomplete and ends the account's scan.
	// The scan checks the budget once more after it returns and before Build, so a stop during its
	// last read does the same, and one during Build does not. The scan also checks the budget before calling it, and a stop before it, such as one
	// while the last of Files is read, leaves it uncalled: Build gets the unexpanded
	// values, the ones Expand would have got, so it must not rely on any that only Expand adds,
	// and the project's rows are incomplete too.
	Expand func(scope ProjectScope, values []F) []F
	// ProjectRows, when set, lists rows read below each recorded project's root at paths that
	// depend on what is there, such as the version directories of an install tree or the
	// environments a tool keeps in the project, after Build's. It gets the values Build got, after
	// Expand. The scan checks the budget before calling it, and it calls scope.Continue before
	// each listing and read. Each row sets its SourceFile and its own ScanComplete, and the scan
	// sets Home and ProjectPath to the project's. A diagnostic row it returns with Incomplete set is
	// for a finding that only a read below the root establishes. With CompletePerSource, that row,
	// when it has a SourceFile, and a finding about a file Files names each mark every listed row of
	// the project with that SourceFile incomplete, Build's and its own. Left false, each marks every
	// listed row of the project incomplete. A stop for the time
	// budget or a cancellation while it reads, or one before it that skips it, marks every row of
	// the project incomplete and ends the account's scan, as a stop between Files does. The scan
	// checks the budget once more after it returns, so a stop during its last read does the same.
	ProjectRows func(scope ProjectScope, values []F) []Row[E, P]
	// SharedRows, when set, lists a directory outside every home once per query, after the homes,
	// such as a package manager's prefix whose entries belong to the accounts that own them. It
	// gets the query's context, the requested accounts whose homes the roster listed, and the
	// deadline, and labels each row with the account it attributes the row to, or none. A row
	// labeled with a name alone gets that account's uid and user_id when exactly one requested
	// account has the name, and keeps the name alone otherwise. It reports its own stops, under the
	// accounts they leave rows unlisted for, as only it knows which those are:
	// WarnBudgetExhaustedPreShared or WarnCancelledPreShared before it lists the directory, and
	// WarnBudgetExhaustedInHome or WarnCancelledInHome part way through it. It returns no row or
	// output cap code, which are the scan's to report, and gives a listing it cuts itself a code of
	// the table's. The scan applies the
	// output caps to the listed rows one account at a time, in the order each account first
	// appears, with what the homes left of them, and reports a cap under each account it cut that
	// neither the homes nor SharedRows had already told of a stop. It is not called when there are
	// no accounts, or under a project_path constraint, since a directory outside every home has an
	// empty project_path and no row of it could match. Once the query is cancelled, or the deadline
	// or a cap is spent, it is not called either, and each account the homes had not already told
	// of a stop gets WarnCancelledPreShared, WarnBudgetExhaustedPreShared, WarnRowLimitPreShared or
	// WarnOutputSizePreShared, since which accounts the directory has entries for is not known
	// without listing it.
	SharedRows func(ctx context.Context, accounts []fsscan.UserHome, deadline time.Time) []Row[E, P]
}

// ProjectScope is what Expand and ProjectRows read in one recorded project with.
type ProjectScope struct {
	// Home is the account's home and Owner the account the reads must find as each file's owner,
	// as for a project's files. A file at a path a tool fixes in the home, such as a package cache
	// the project's files name a package in, is read relative to Home with the same checks.
	Home, Owner string
	// Storage is where the home is stored.
	Storage fsscan.ErrClass
	// Project is the recorded project, contained in the home. Every read of a project file is
	// relative to Home and starts with Project.Rel.
	Project devclients.Project
	// Continue reports whether the time budget and the query allow another read, as HomeScope's
	// does.
	Continue func() bool
}

// HomeScope is what HomeRows reads in one home with.
type HomeScope struct {
	// Home is the account's home and Owner the account the reads must find as each file's owner,
	// as for a project's files.
	Home, Owner string
	// Storage is where the home is stored.
	Storage fsscan.ErrClass
	// Wanted reports whether the query asks about a directory, its absolute path, so HomeRows
	// skips one a project_path constraint does not name before reading it.
	Wanted func(dir string) bool
	// Named are the paths a project_path constraint names, sorted, in this home or not, and empty
	// with none, so HomeRows can answer for one it did not find in a listing.
	Named []string
	// Continue reports whether the time budget and the query allow another read. HomeRows calls
	// it before each listing and file read, and once it returns false stops, marking the rows of
	// the directory it was reading incomplete. The scan then reports the stop.
	Continue func() bool
}

// DiscoverAll lists the rows for every account the query asks about.
//
// The account roster comes from osquery's users table, through the extension socket. There is
// no filesystem fallback: if the socket cannot be reached osquery is not receiving rows
// either, and a guessed roster would only make that failure harder to see.
func (scan Scanner[E, P, F]) DiscoverAll(ctx context.Context, clienter utils.OsqueryClienter,
	userFilter, pathFilter map[string]struct{}) []Row[E, P] {
	return scan.DiscoverWithin(ctx, clienter, userFilter, pathFilter,
		Limits{Rows: scan.MaxRows, Bytes: scan.MaxOutputBytes})
}

// DiscoverWithin is DiscoverAll with the output limits supplied, so a test can reach them
// without writing tens of thousands of rows.
func (scan Scanner[E, P, F]) DiscoverWithin(ctx context.Context, clienter utils.OsqueryClienter,
	userFilter, pathFilter map[string]struct{}, limits Limits) []Row[E, P] {
	// osquery-go cancels the context only once osquery has closed the connection, so a query
	// already cancelled has no reader, and opening a client can wait out the client's timeout.
	if ctx.Err() != nil {
		return scan.rosterFailureRows(userFilter, pathFilter, Warning{Code: WarnCancelledPreHome})
	}
	client, err := clienter.NewOsqueryClient()
	if err != nil {
		return scan.rosterFailureRows(userFilter, pathFilter, Warning{Code: WarnRosterUnreachable})
	}
	defer client.Close()
	// Set before the roster is read, so the roster query is inside the budget.
	deadline := time.Now().Add(fsscan.WalkTimeout())
	enumerated, err := fsscan.ListUserHomes(ctx, client, userFilter)
	if err != nil {
		// A roster read the cancellation stopped reports it, with no account since none was
		// reached; any other failure is the roster's own, even when the query was cancelled
		// meanwhile.
		if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
			return scan.rosterFailureRows(userFilter, pathFilter, Warning{Code: WarnCancelledPreHome})
		}
		return scan.rosterFailureRows(userFilter, pathFilter, Warning{Code: WarnRosterQueryFailed})
	}

	var out []Row[E, P]
	answered := make(map[string]struct{})
	unusableHomes := 0
	for _, omission := range enumerated.Skipped {
		// Unconstrained, an account with no usable home is usually a service account that
		// never had one created, and a row each would bury the omissions that matter.
		if omission.HomeUnusable && userFilter == nil {
			unusableHomes++
			continue
		}
		// An omission with no name cannot be matched to a requested user, so it is reported
		// under each name the query asked about, as uncertainty about the roster rather than
		// as a statement that the requested account was not inspected.
		if omission.Name == "" {
			out = append(out, scan.rosterRows(userFilter, Warning{Code: WarnRosterAccountUnnamed})...)
			continue
		}
		if !requested(userFilter, omission.Name) {
			continue
		}
		out = append(out, scan.diagnostic(omission.Name, omission.UID, omission.ID,
			Warning{Code: WarnAccountNotInspected, Reason: omission.Code}))
		answered[omission.Name] = struct{}{}
	}
	if unusableHomes > 0 {
		out = append(out, scan.diagnostic("", "", "",
			Warning{Code: WarnAccountsHomeUnusable, Count: unusableHomes}))
	}
	// An account that cannot log in keeps no projects. It is silent unless asked for by name,
	// and then it gets a real answer: "cannot log in" and "does not exist" are different facts.
	if userFilter != nil {
		for _, omission := range enumerated.NonLogin {
			if requested(userFilter, omission.Name) {
				out = append(out, scan.diagnostic(omission.Name, omission.UID, omission.ID,
					Warning{Code: WarnAccountNotInspected, Reason: omission.Code}))
				answered[omission.Name] = struct{}{}
			}
		}
	}

	// A named path no published project_path can equal is not read for: one not written as
	// project_path publishes it, one redaction would change, or one longer than reportableLength
	// allows. namedPathRows reports the first kind. A set left empty reads nothing, which is
	// different from no constraint.
	scanFilter := pathFilter
	if pathFilter != nil {
		scanFilter = make(map[string]struct{}, len(pathFilter))
		for path := range pathFilter {
			publishedForm, redacted := namedPathForm(path)
			if publishedForm && !redacted && scan.reportableLength(path) {
				scanFilter[path] = struct{}{}
			}
		}
	}

	// Accounts that share an identity and a home are scanned once and reported once each; see
	// devclients.ScanKey.
	scanned := make(map[string][]Row[E, P], len(enumerated.Homes))
	remaining := limits
	var accounts []fsscan.UserHome
	for _, home := range enumerated.Homes {
		if !requested(userFilter, home.Name) {
			continue
		}
		accounts = append(accounts, home)
		answered[home.Name] = struct{}{}
		rows := scan.RowsForHome(ctx, home, deadline, remaining, limits, scanFilter, scanned)
		remaining.Rows -= scan.listedRows(rows)
		remaining.Bytes -= scan.outputBytes(rows, home)
		// A cap reached part way through this home leaves nothing for the next one, even when the
		// rows kept did not use the whole remainder, as they do not when the next row was too long
		// for the bytes left.
		byRows, byBytes := capReached(rows)
		if byRows {
			remaining.Rows = 0
		}
		if byBytes {
			remaining.Bytes = 0
		}
		out = append(out, rows...)
	}
	// A shared row's project_path, outside every home, is reported empty, so no row SharedRows
	// lists can match a project_path constraint.
	if scan.SharedRows != nil && pathFilter == nil {
		out = append(out, scan.sharedRows(ctx, accounts, deadline, remaining, limits, out)...)
	}

	// A requested name the roster never mentioned. An empty result would read as "this user
	// has nothing listed" when the users table has no such account.
	if userFilter != nil {
		missing := make([]string, 0, len(userFilter))
		for name := range userFilter {
			if _, ok := answered[name]; !ok {
				missing = append(missing, name)
			}
		}
		sort.Strings(missing)
		for _, name := range missing {
			out = append(out, scan.diagnostic(name, "", "", Warning{Code: WarnAccountNotInRoster}))
		}
	}
	return append(out, scan.namedPathRows(pathFilter, userFilter, enumerated.Homes, out)...)
}

// RowsForHome returns one rostered account's rows, labeled with its name and identity. A Scanner
// that reads nothing in a home, with no project reads and no HomeRows, gets none, not even a stop.
//
// A home already scanned for another account is reused before the time budget is consulted,
// because the budget bounds filesystem work and a cached result needs none: when two accounts
// share a home and the first scan finishes as the deadline passes, the second account still
// gets the rows. Cancellation is checked first, because a cancelled query wants nothing back.
// The output limits apply to cached rows too, since they count again for each account they are
// reported under.
//
// The cache is keyed by account identity and home, see devclients.ScanKey. pathFilter is the
// same for every account in one query, so a cached scan is the same scan another account
// sharing the home would make.
func (scan Scanner[E, P, F]) RowsForHome(ctx context.Context, home fsscan.UserHome,
	deadline time.Time, remaining, limits Limits, pathFilter map[string]struct{},
	scanned map[string][]Row[E, P]) []Row[E, P] {
	// A Scanner that reads nothing in a home, such as one with only SharedRows, has no rows here
	// and no stop to report: a before-home row would say projects went unlisted, and SharedRows'
	// own check reports a stop once for each account.
	if !scan.readsProjects() && scan.HomeRows == nil {
		return nil
	}
	if ctx.Err() != nil {
		return []Row[E, P]{scan.diagnostic(home.Name, home.UID, home.ID,
			Warning{Code: WarnCancelledPreHome})}
	}
	key := devclients.ScanKey(home)
	rows, cached := scanned[key]
	// Each cap the account cannot fit within is reported, both when both are spent.
	var limitRows []Row[E, P]
	if (!cached && remaining.Rows <= 0) || (cached && scan.listedRows(rows) > remaining.Rows) {
		limitRows = append(limitRows, scan.diagnostic(home.Name, home.UID, home.ID,
			Warning{Code: WarnRowLimitPreHome, Limit: int64(limits.Rows)}))
	}
	if (!cached && remaining.Bytes <= 0) || (cached && scan.outputBytes(rows, home) > remaining.Bytes) {
		limitRows = append(limitRows, scan.diagnostic(home.Name, home.UID, home.ID,
			Warning{Code: WarnOutputSizePreHome, Limit: int64(limits.Bytes)}))
	}
	if len(limitRows) > 0 {
		return limitRows
	}
	switch {
	case !cached:
		if !time.Now().Before(deadline) {
			return []Row[E, P]{scan.diagnostic(home.Name, home.UID, home.ID,
				Warning{Code: WarnBudgetExhaustedPreHome})}
		}
		rows = scan.DiscoverHome(ctx, home, deadline, remaining, limits, pathFilter)
		// A scan a cap stopped is this account's share of the output, not the home's inventory,
		// so it is not reused for another account sharing the home, which then meets the cap
		// before its own scan.
		if byRows, byBytes := capReached(rows); !byRows && !byBytes {
			scanned[key] = rows
		}
	}
	labeled := make([]Row[E, P], 0, len(rows))
	for _, r := range rows {
		r.User, r.UID, r.UserID = home.Name, home.UID, home.ID
		labeled = append(labeled, r)
	}
	return labeled
}

// diagnostic builds a row that reports a finding instead of a listed entry. It is never marked
// complete: it reports that something was not listed, and `WHERE scan_complete = 1` selects
// the rows an operator can rely on. A row about one account carries its uid and user_id, so
// `WHERE uid = ...` and `JOIN users USING (uid)` keep the rows explaining what is missing.
func (scan Scanner[E, P, F]) diagnostic(user, uid, userID string, w Warning) Row[E, P] {
	return Row[E, P]{User: user, UID: uid, UserID: userID, Warning: w}
}

// requested reports whether a query constrained to userFilter asked about name. A nil filter
// asks about every account.
func requested(userFilter map[string]struct{}, name string) bool {
	if userFilter == nil {
		return true
	}
	_, ok := userFilter[name]
	return ok
}

// rosterRows reports a roster-level finding. A constrained query gets the row under each name
// it asked about, because SQLite applies `WHERE user = 'alice'` to whatever the generator
// returns and would discard a row with an empty user. An unconstrained query gets one row.
func (scan Scanner[E, P, F]) rosterRows(userFilter map[string]struct{}, w Warning) []Row[E, P] {
	if userFilter == nil {
		return []Row[E, P]{scan.diagnostic("", "", "", w)}
	}
	names := make([]string, 0, len(userFilter))
	for name := range userFilter {
		names = append(names, name)
	}
	sort.Strings(names)
	rows := make([]Row[E, P], 0, len(names))
	for _, name := range names {
		rows = append(rows, scan.diagnostic(name, "", "", w))
	}
	return rows
}

// rosterFailureRows reports a stop before any account was read: under each requested user, and,
// when the query names project paths, once for each path a row could match, with that path as
// project_path, so the constraint does not filter the warning out and leave an empty result
// that reads as "no rows here". It does not say whether a path is inside any home, which the
// scan never learned. A path redaction would change, or one longer than reportableLength allows,
// gets none, as in namedPathRows.
func (scan Scanner[E, P, F]) rosterFailureRows(userFilter, pathFilter map[string]struct{},
	w Warning) []Row[E, P] {
	rows := scan.rosterRows(userFilter, w)
	if pathFilter == nil {
		return rows
	}
	paths := make([]string, 0, len(pathFilter))
	for path := range pathFilter {
		paths = append(paths, path)
	}
	sort.Strings(paths)
	out := make([]Row[E, P], 0, len(paths)*len(rows))
	for _, path := range paths {
		_, redacted := namedPathForm(path)
		if redacted || !scan.reportableLength(path) {
			continue
		}
		for _, r := range rows {
			r.ProjectPath, r.NamedPath = path, true
			out = append(out, r)
		}
	}
	return out
}

// budgetCode distinguishes the two ways a scan stops short: the query went away, or the host
// is too slow for the schedule it is on.
func budgetCode(ctx context.Context) Code {
	if ctx.Err() != nil {
		return WarnCancelledInHome
	}
	return WarnBudgetExhaustedInHome
}
