package precommit_hooks

import (
	"bytes"
	"encoding/json"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/macadmins/osquery-extension/pkg/fsscan"
	"github.com/macadmins/osquery-extension/pkg/projectscan"
)

// The cache rows come from pre-commit's per-user store, read at fixed paths in each home.
//
// pre-commit 4.7.0 keeps its store at PRE_COMMIT_HOME, else $XDG_CACHE_HOME/pre-commit, else
// ~/.cache/pre-commit (_get_default_directory in pre_commit/store.py). Both variables exist only in
// the environment of the process that ran pre-commit, which a table cannot read for an account, so
// only the default location is read. Store._new_repo clones each hook repository into
// tempfile.mkdtemp(prefix='repo') under the store, and records the repository, the revision and
// the clone's path in the SQLite database db.db. db.db is pre-commit's own ledger, which
// osquery's automatic table construction (ATC) reads, so this table reads what git wrote in each
// clone instead, and the README gives the ATC configuration and the join on the clone's path.
// Store.clone runs
// `git init`, `git remote add origin <repo>`, `git fetch origin <rev> --depth=1` and
// `git checkout FETCH_HEAD`, so .git/config records the location as the configuration wrote it,
// .git/FETCH_HEAD the revision fetched and .git/HEAD the commit checked out. When the shallow fetch fails, pre-commit fetches every branch
// and tag and checks out the revision, and FETCH_HEAD then lists every ref fetched, each
// not-for-merge unless the account's git configuration names one to merge, so the revision is
// reported only when the clone's files show the shallow clone. git names a ref such as
// refs/heads/main as main. Store.make_local creates the directory for `repo: local` hooks that need an
// environment, with no .git.
//
// Each hook environment is a directory in the clone named <ENVIRONMENT_DIR>-<language_version>
// (environment_dir in pre_commit/lang_base.py), and pre-commit writes .install_state_v1 and then
// .install_state_v2 in it when an install finishes (_hook_install in pre_commit/repository.py).

// cacheRel is pre-commit's default store, relative to the home. Python's os.path.expanduser
// gives the same path under the profile on Windows.
var cacheRel = filepath.Join(".cache", "pre-commit")

// The files read in each clone, relative to it, which are also the names a warning about one is
// prefixed with.
var (
	fetchHeadFile = filepath.ToSlash(filepath.Join(".git", "FETCH_HEAD"))
	headFile      = filepath.ToSlash(filepath.Join(".git", "HEAD"))
)

// The bounds on the cache read: entries listed in the store and in one clone, and the bytes of the
// two git files. A shallow fetch writes one FETCH_HEAD line, and a complete one a line per ref.
const (
	maxCacheEntries  = 4096
	maxCloneEntries  = 4096
	maxFetchHeadSize = 1 << 20
	maxHeadSize      = 1 << 10
	// maxInstallStateSize bounds a .install_state_v1, which lists a hook's additional
	// dependencies.
	maxInstallStateSize = 1 << 16
	installStateV1File  = ".install_state_v1"
	installStateV2File  = ".install_state_v2"
	// headLogFile is HEAD's log, which records each checkout, and maxHeadLogSize bounds it.
	headLogFile    = ".git/logs/HEAD"
	maxHeadLogSize = 1 << 16
	// shallowFile lists the commits a shallow fetch stopped at, and maxShallowSize bounds it.
	shallowFile    = ".git/shallow"
	maxShallowSize = 1 << 10
	// refLogsDir holds the log of each ref but HEAD.
	refLogsDir = ".git/logs/refs"
	// gitConfigFile is a clone's git configuration, and maxGitConfigSize bounds it.
	gitConfigFile    = ".git/config"
	maxGitConfigSize = 1 << 16
	// localRepoMarker is one of the files _make_local_repo writes in the directory for local
	// hooks.
	localRepoMarker = "setup.py"
)

var (
	// The name tempfile.mkdtemp gives a clone: the prefix, then eight characters from
	// _RandomNameSequence (Lib/tempfile.py in CPython 3.14).
	cloneNameRe = regexp.MustCompile(`^repo[a-z0-9_]{8}$`)
	// A commit as git writes it, SHA-1 or SHA-256.
	commitRe = regexp.MustCompile(`^(?:[0-9a-f]{40}|[0-9a-f]{64})$`)
	// One FETCH_HEAD line as git 2.52.0 writes it (append_fetch_head in builtin/fetch.c): the
	// object, a tab, `not-for-merge` or nothing, a tab, a note and the location.
	fetchHeadLineRe = regexp.MustCompile(`^([0-9a-f]{40}|[0-9a-f]{64})\t(not-for-merge)?\t(.*)$`)
	// The message `git checkout FETCH_HEAD` writes in HEAD's log, from the branch a new clone's
	// HEAD names.
	checkoutFetchHeadRe = regexp.MustCompile(`^checkout: moving from ([^ ]+) to FETCH_HEAD$`)
	// The message pre-commit's shallow fetch writes in the log of the remote-tracking ref it
	// stores for a branch: `fetch` and its arguments, then the action.
	shallowFetchMessageRe = regexp.MustCompile(`^fetch origin ([^ ]+) --depth=1: storing head$`)
	// A .git/config section header and key line as git writes them (originURL). A tab is
	// allowed only before a key, so a subsection name has none.
	configSectionRe = regexp.MustCompile(`^\[([A-Za-z0-9-]+)( "([^"\\\t]*)")?\]$`)
	configKeyRe     = regexp.MustCompile(`^\t([A-Za-z][A-Za-z0-9-]*) = (.*)$`)
	// A reflog entry before its tab: the old and new object, the identity, the time and zone.
	reflogFieldsRe = regexp.MustCompile(`^([0-9a-f]{40}|[0-9a-f]{64}) ([0-9a-f]{40}|[0-9a-f]{64}) .* ([0-9]+) [+-][0-9]{4}$`)
)

// environmentDirs maps each ENVIRONMENT_DIR in pre_commit/languages/*.py at 4.7.0 to its language.
// docker_image, fail, pygrep, unsupported and unsupported_script have none.
var environmentDirs = map[string]string{
	"conda": "conda", "coursier": "coursier", "dartenv": "dart", "docker": "docker",
	"dotnetenv": "dotnet", "golangenv": "golang", "hs_env": "haskell", "juliaenv": "julia",
	"lua_env": "lua", "node_env": "node", "perl_env": "perl", "py_env": "python", "renv": "r",
	"rbenv": "ruby", "rustenv": "rust", "swift_env": "swift",
}

// anyVersion are the languages whose language_version pre-commit 4.7.0 passes to environment_dir
// without lang_base.assert_version_default, so a version with `/` in it, which pre-commit
// accepts, puts the environment and its install state in a directory further down. The others
// accept only `default`.
var anyVersion = map[string]bool{
	"golang": true, "julia": true, "node": true, "python": true, "ruby": true, "rust": true,
}

// cacheRows lists one row per installed hook environment in each clone in an account's
// pre-commit store, and one row for a clone with none. It is the scanner's HomeRows. Each row
// about a clone, a finding included, has the clone's directory as its ProjectPath, so the scan's
// row and output caps apply to each clone on its own, and a finding about the store has the
// store's directory. Under a project_path constraint that names a clone and not the store, the
// link and listing cap findings have each named clone's directory instead, a link named as a clone
// included. A store that is refused or cannot be listed gives its one finding at the store's
// directory, and at each clone's the constraint names. The store is listed to learn the
// clones' names, which pre-commit chooses at random, and a clone a project_path constraint does
// not name is not opened. A named clone past the listing's cap is looked for by its name. The
// store, each clone and each environment directory get the storage checks a project's directory gets before
// anything in them is listed or read. It calls scope.Continue before each of those checks, and
// again before the listing or read that follows, and once that returns false stops: the scan then
// reports the stop. It stops reading once it has listed more rows than the table returns, the
// row after the cap included, so the scan reports the cap and marks the clone it cuts incomplete.
func cacheRows(scope projectscan.HomeScope) []row {
	return cacheRowsWithin(scope, maxRows)
}

// cacheRowsWithin is cacheRows with the row cap supplied, so a test can reach it without writing
// tens of thousands of environments.
func cacheRowsWithin(scope projectscan.HomeScope, rowCap int) []row {
	if !scope.Continue() {
		return nil
	}
	home, owner := scope.Home, scope.Owner
	store := filepath.Join(home, cacheRel)
	// namedClones are the clones' names a project_path constraint has.
	var namedClones []string
	for _, path := range scope.Named {
		if name := filepath.Base(path); filepath.Dir(path) == store && cloneNameRe.MatchString(name) {
			namedClones = append(namedClones, name)
		}
	}
	unreadable := func(class fsscan.ErrClass) []row {
		finding := projectscan.Warning{Code: warnCacheUnreadable, Class: class}
		rows := []row{{ProjectPath: store, Warning: finding}}
		for _, name := range namedClones {
			rows = append(rows, row{ProjectPath: filepath.Join(store, name), Warning: finding})
		}
		return rows
	}
	if class, skip := storedElsewhere(scope, cacheRel); skip {
		return unreadable(class)
	}
	if !scope.Continue() {
		return nil
	}
	names, linkNames, truncated, err := fsscan.ListSubdirNamesAndLinks(home, cacheRel,
		maxCacheEntries)
	if err != nil {
		return unreadable(fsscan.ClassifyError(err))
	}
	// halted is set when scope.Continue returned false.
	halted := false
	if truncated {
		for _, name := range namedClones {
			if slices.Contains(names, name) || slices.Contains(linkNames, name) {
				continue
			}
			if !scope.Continue() {
				halted = true
				break // what the listing said is still reported, and no clone is read
			}
			cloneRel := filepath.Join(cacheRel, name)
			if seams.UnderCloudStorage(cloneRel) {
				names = append(names, name)
				continue
			}
			probe := seams.ProbeProject(home, cloneRel)
			switch class := fsscan.ClassifyError(probe); {
			case class == fsscan.ClassAbsent, fsscan.IsNotDirectory(probe):
			case class == fsscan.ClassRefusedPath:
				linkNames = append(linkNames, name)
			default:
				names = append(names, name)
			}
		}
	}
	// Only a link named as a clone stands for one this scan does not read.
	links := 0
	for _, name := range linkNames {
		if cloneNameRe.MatchString(name) {
			links++
		}
	}
	var storeWarnings []projectscan.Warning
	if links > 0 {
		storeWarnings = append(storeWarnings, projectscan.Warning{Code: warnCacheLinks, Count: links})
	}
	if truncated {
		storeWarnings = append(storeWarnings, projectscan.Warning{Code: warnCacheTruncated,
			Limit: maxCacheEntries})
	}
	var rows []row
	// A project_path constraint that names a clone and not the store would drop the store's
	// warnings, so each clone read then gets a copy with its own directory as ProjectPath, and so
	// does each link named as a clone that the constraint names, which is not read.
	storeNamed := scope.Wanted(store)
	for _, name := range linkNames {
		linked := filepath.Join(store, name)
		if storeNamed || !cloneNameRe.MatchString(name) || !scope.Wanted(linked) {
			continue
		}
		for _, warning := range storeWarnings {
			rows = append(rows, row{ProjectPath: linked, Warning: warning})
		}
	}
	if storeNamed {
		for _, warning := range storeWarnings {
			rows = append(rows, row{ProjectPath: store, Warning: warning})
		}
	}
	// room is the listed rows still read: the cap and the one row past it.
	room := rowCap + 1
	for _, name := range names {
		if !cloneNameRe.MatchString(name) || !scope.Wanted(filepath.Join(store, name)) {
			continue
		}
		if !scope.Continue() {
			halted = true
			break
		}
		cloneRel := filepath.Join(cacheRel, name)
		if !storeNamed {
			for _, warning := range storeWarnings {
				rows = append(rows, row{ProjectPath: filepath.Join(home, cloneRel), Warning: warning})
			}
		}
		if class, skip := storedElsewhere(scope, cloneRel); skip {
			cachePath := filepath.Join(home, cloneRel)
			rows = append(rows, row{ProjectPath: cachePath, Entry: hookEntry{CachePath: cachePath},
				Warning: projectscan.Warning{Code: warnCloneUnreadable, Class: class}})
			continue
		}
		if !scope.Continue() {
			halted = true
			break
		}
		cloned, stopped := cloneRows(scope, owner, cloneRel, room)
		for _, r := range cloned {
			if r.Entry.Listed() {
				room--
			}
		}
		rows = append(rows, cloned...)
		halted = halted || stopped
		if stopped || room <= 0 {
			break
		}
	}
	if halted && !storeNamed {
		// A named clone the stop came before still gets what the listing said.
		for _, name := range namedClones {
			path := filepath.Join(store, name)
			if slices.ContainsFunc(rows, func(r row) bool { return r.ProjectPath == path }) {
				continue
			}
			for _, warning := range storeWarnings {
				rows = append(rows, row{ProjectPath: path, Warning: warning})
			}
		}
	}
	return rows
}

// storedElsewhere decides whether a directory in the cache, relative to the home, is read, as
// corepackRows in js_packages decides for Corepack's folders. One in a cloud storage provider's
// folder, which is checked by name first so nothing in it is opened, or on a network or
// userspace filesystem the home is not on, is not listed or read, and class says where it is.
// A probe that failed for another reason leaves its storage undecided, so the directory is not
// read either, and class is the failure. A directory that is absent, not one or a symbolic link
// is left for the listing or the read, which reports it.
func storedElsewhere(scope projectscan.HomeScope, rel string) (class fsscan.ErrClass, skip bool) {
	if seams.UnderCloudStorage(rel) {
		return fsscan.ClassCloudPlaceholder, true
	}
	probe := seams.ProbeProject(scope.Home, rel)
	switch storage := fsscan.ClassifyError(probe); {
	case storage == fsscan.ClassNone, storage == fsscan.ClassAbsent,
		storage == fsscan.ClassRefusedPath, storage == scope.Storage, fsscan.IsNotDirectory(probe):
		return "", false
	default:
		return storage, true
	}
}

// cloneRows lists one clone. Every row has the clone's directory as its ProjectPath and its
// CachePath. A finding about one of its files is a row too, and the clone's rows read
// scan_complete = 0. A clone whose git files pre-commit and git would not have written lists
// nothing. scope.Continue is called before .git is opened and before FETCH_HEAD, .gitmodules,
// HEAD's log, each of the shallow fetch's other files and times (shallowFetchRecorded), setup.py, HEAD and
// .git/config are read, and a clone it stops there has no rows. It is called
// again before each environment directory's storage check, its install state, its .install_state_v1 after no
// .install_state_v2 was found, the listing of an environment with no install state whose
// language takes any version (anyVersion),
// and stopped is set when it returned false, with the environments read so far, incomplete. room
// is the most listed rows it returns: once it has that many it reads no more environments, and
// its rows are incomplete.
func cloneRows(scope projectscan.HomeScope, owner, cloneRel string, room int) (rows []row,
	stopped bool) {
	home := scope.Home
	cachePath := filepath.Join(home, cloneRel)
	note := func(file string, w projectscan.Warning) []row {
		return []row{{ProjectPath: cachePath, SourceFile: file, Entry: hookEntry{CachePath: cachePath},
			Warning: w}}
	}
	names, linkNames, truncated, err := fsscan.ListSubdirNamesAndLinks(home, cloneRel,
		maxCloneEntries)
	if err != nil {
		unreadable := projectscan.Warning{Code: warnCloneUnreadable, Class: fsscan.ClassifyError(err)}
		return note("", unreadable), false
	}
	// Only a link named as a hook environment stands for one this scan does not read. A link the
	// hook repository tracks, such as a documentation link, is not part of the cache inventory,
	// and a linked .git is reported when it is opened below.
	links := 0
	for _, name := range linkNames {
		if _, _, isEnvironment := environmentOf(name); isEnvironment || isPathEnvironment(name) {
			links++
		}
	}
	var findings []row
	if links > 0 || truncated {
		incomplete := projectscan.Warning{Code: warnCloneIncomplete, Count: links}
		if truncated {
			incomplete.Limit = maxCloneEntries
		}
		findings = append(findings, note("", incomplete)...)
	}
	// .git is opened by name rather than looked for in the listing, which leaves out a symbolic
	// link, a file and an entry past its cap. Anything but an absent .git is read as a clone, so
	// a .git this scan refuses is a finding about its FETCH_HEAD. A directory with no .git is the
	// one Store.make_local created only when it has the files _make_local_repo writes, setup.py
	// among them in every version, and so is one with a .git, no FETCH_HEAD and the remote
	// <<unknown>> (hasLocalRemote): pre-commit 2.x made that directory a git repository with
	// `git init`, `git remote add origin <<unknown>>`, `git add` and `git commit` and no fetch,
	// and 4.7.0 still uses it, as its LOCAL_REPO_VERSION is unchanged. Without setup.py it
	// can be a clone pre-commit created and has not yet run `git init` or `git fetch` in, so it is
	// a clone whose FETCH_HEAD is missing. The fetch writes FETCH_HEAD before the checkout writes
	// any file of the hook repository.
	if !scope.Continue() {
		return nil, true
	}
	gitDir, gitErr := fsscan.OpenBeneath(home, filepath.Join(cloneRel, ".git"))
	if gitErr == nil {
		_ = gitDir.Close()
	}
	hasGit := gitErr == nil || fsscan.ClassifyError(gitErr) != fsscan.ClassAbsent
	entry := hookEntry{Source: sourceCache, CachePath: cachePath}
	var fetched fetchRecord
	var finding *projectscan.Warning
	if hasGit {
		if !scope.Continue() {
			return nil, true
		}
		// FETCH_HEAD's time before its contents are read, which fetchedBeforeCheckout compares with
		// the time it reads, so a fetch made while the clone is scanned cannot give the revision
		// read with the time of another fetch.
		readAt, _ := modTime(home, filepath.Join(cloneRel, fetchHeadFile))
		if !scope.Continue() {
			return nil, true
		}
		fetched, finding = readFetchHead(home, owner, cloneRel)
		fetched.readAt = readAt
	}
	if !hasGit || (finding != nil && finding.Code == warnGitFileMissing) {
		if !scope.Continue() {
			return nil, true
		}
		local, halted := isLocalRepo(home, cloneRel, scope.Continue)
		if halted {
			return nil, true
		}
		missing := !local
		if !missing && hasGit {
			if !scope.Continue() {
				return nil, true
			}
			missing = !hasLocalRemote(home, owner, cloneRel)
		}
		if missing {
			return append(findings, note(fetchHeadFile,
				projectscan.Warning{Code: warnGitFileMissing})...), false
		}
		entry.RepoKind, finding = kindLocal, nil
	}
	if finding != nil {
		return append(findings, note(fetchHeadFile, *finding)...), false
	}
	if entry.RepoKind != kindLocal {
		checkedOut, checkoutTime := "", int64(0)
		// fetchedAt is FETCH_HEAD's modification time as the order check read it.
		var fetchedAt time.Time
		if fetched.rev != "" && fetched.shallowShape {
			if !scope.Continue() {
				return nil, true
			}
			if !hasSubmodules(home, cloneRel) {
				if !scope.Continue() {
					return nil, true
				}
				checkedOut, checkoutTime = readCheckoutLog(home, owner, cloneRel)
			}
			if checkedOut != "" {
				if !scope.Continue() {
					return nil, true
				}
				recorded, at, halted := shallowFetchRecorded(home, owner, cloneRel, checkedOut,
					checkoutTime, fetched, scope.Continue)
				fetchedAt = at
				if halted {
					return nil, true
				}
				if !recorded {
					checkedOut = ""
				}
			}
		}
		if !scope.Continue() {
			return nil, true
		}
		commit, reftable, finding := readHead(home, owner, cloneRel)
		if finding != nil {
			return append(findings, note(headFile, *finding)...), false
		}
		if reftable {
			findings = append(findings, note(headFile, projectscan.Warning{Code: warnGitReftable})...)
		}
		if fetched.rev != "" && (checkedOut == "" || checkedOut != commit) {
			// The fetch that wrote FETCH_HEAD is not shown to be the shallow one.
			fetched.rev = ""
			fetched.dropped++
		}
		// The location is the one cloned only when the files show pre-commit's shallow clone and
		// .git/config was not written after the fetch those files show (configBeforeFetch), nor
		// while it was read.
		origin, clean := location{}, false
		if checkedOut != "" && checkedOut == commit {
			configTime, unchanged, halted := configBeforeFetch(home, cloneRel, fetchedAt,
				scope.Continue)
			if halted {
				return nil, true
			}
			if unchanged {
				if !scope.Continue() {
					return nil, true
				}
				origin, clean = readOrigin(home, owner, cloneRel)
				if !scope.Continue() {
					return nil, true
				}
				if again, ok := modTime(home, filepath.Join(cloneRel, gitConfigFile)); !ok ||
					!again.Equal(configTime) {
					origin, clean = location{}, false
				}
			}
		}
		entry.RepoKind, entry.RepoHost, entry.Rev, entry.Commit = origin.Kind, origin.Host,
			fetched.rev, commit
		if fetched.dropped > 0 {
			findings = append(findings, note(fetchHeadFile, projectscan.Warning{
				Code: warnValuesDropped, Count: fetched.dropped})...)
		}
		if !clean {
			findings = append(findings, note(gitConfigFile, projectscan.Warning{
				Code: warnValuesDropped, Count: 1})...)
		}
	}
	dropped, unread, capped := 0, false, false
	// elsewhere has where each environment directory not read for its storage is, once each.
	var elsewhere []fsscan.ErrClass
	for _, name := range names {
		language, version, isEnvironment := environmentOf(name)
		// juliaenv- is both julia's environment for `language_version: ''`, whose install state
		// is in it, and the first directory of one whose language_version is a path.
		emptyJulia := !isEnvironment && name == "juliaenv-"
		if emptyJulia {
			language, isEnvironment = "julia", true
		}
		if !isEnvironment {
			// An environment directory with an empty version is the first directory of one whose
			// language_version is a path, such as py_env-/usr/bin/python3, which pre-commit
			// accepts for python. Its install state is further down, where this scan does not
			// look.
			unread = unread || isPathEnvironment(name)
			continue
		}
		if len(rows) >= room {
			capped = true
			break
		}
		if !scope.Continue() {
			stopped = true
			break
		}
		envRel := filepath.Join(cloneRel, name)
		if class, skip := storedElsewhere(scope, envRel); skip {
			if !slices.Contains(elsewhere, class) {
				elsewhere = append(elsewhere, class)
			}
			continue
		}
		if !scope.Continue() {
			stopped = true
			break
		}
		isInstalled, known, halted := installed(home, owner, envRel, scope.Continue)
		if halted {
			stopped = true
			break
		}
		unread = unread || !known
		if !isInstalled && emptyJulia {
			unread = true
			continue
		}
		if !isInstalled && known && anyVersion[language] && !unread {
			if !scope.Continue() {
				stopped = true
				break
			}
			unread = hasSubdirectory(home, envRel)
		}
		if !isInstalled {
			continue
		}
		// pre-commit 4.7.0's julia install ignores language_version except to name the
		// directory (install_environment in pre_commit/languages/julia.py), so `system` and any
		// path below it, such as `system/custom` or `system/depot/packages/x`, all install, the
		// second into juliaenv-system/custom, whose install state is further down than this scan
		// looks. The install sets the package depot, depot, as JULIA_DEPOT_PATH (get_env_patch),
		// and Julia fills it with directories whose names vary with its version, such as
		// registries, packages, artifacts and compiled, any of which can also be a component of
		// another environment's path, at any depth. No bounded listing tells Julia's own depot
		// apart from another environment, so an installed julia environment always leaves the
		// clone incomplete.
		unread = unread || language == "julia"
		withEnvironment := entry
		withEnvironment.Language = language
		if validLanguageVersion(version) {
			withEnvironment.LanguageVersion = version
		} else {
			dropped++
		}
		rows = append(rows, row{ProjectPath: cachePath, Entry: withEnvironment})
	}
	if dropped > 0 {
		findings = append(findings, note("", projectscan.Warning{Code: warnValuesDropped,
			Count: dropped})...)
	}
	if unread && links == 0 && !truncated {
		findings = append(findings, note("", projectscan.Warning{Code: warnCloneIncomplete})...)
	}
	for _, class := range elsewhere {
		findings = append(findings, note("", projectscan.Warning{Code: warnCloneIncomplete,
			Class: class})...)
	}
	if len(rows) == 0 {
		rows = []row{{ProjectPath: cachePath, Entry: entry}}
	}
	complete := len(findings) == 0 && !stopped && !capped
	for index := range rows {
		rows[index].ScanComplete = complete
	}
	return append(rows, findings...), stopped
}

// hasSubmodules reports whether a clone may have submodules: it has .gitmodules, or whether it
// has one could not be decided. pre-commit's shallow clone runs `git submodule update` after
// `git checkout FETCH_HEAD`, and a failure there makes it fetch every ref and check out the
// revision again (Store.clone in pre_commit/store.py), which leaves no further entry in HEAD's log
// when the revision is the commit already checked out.
func hasSubmodules(home, cloneRel string) bool {
	file, err := fsscan.OpenBeneath(home, filepath.Join(cloneRel, ".gitmodules"))
	if err != nil {
		return fsscan.ClassifyError(err) != fsscan.ClassAbsent
	}
	_ = file.Close()
	return true
}

// readCheckoutLog returns the commit HEAD's log records, and the time in seconds since the epoch
// the entry records, when it has exactly one entry and that entry is the `git checkout FETCH_HEAD`
// of pre-commit's shallow clone, or "" and 0. git writes the
// entry as the old and new object, the identity and time, a tab and `checkout: moving from <old>
// to FETCH_HEAD` (update_refs_for_switch in builtin/checkout.c), and `git init` and `git fetch`
// write none to HEAD's log. In a new clone HEAD names a branch with no commit yet, so the old
// object is all zeros and <old> is that branch's name. The fetch of every ref after a failed
// shallow fetch is followed by `git checkout <rev>`, so its entry, when there is one, names the
// revision rather than FETCH_HEAD, except for `rev: FETCH_HEAD`, which shallowFetchRecorded
// rules out. A clone whose git keeps no log for HEAD (core.logAllRefUpdates) or keeps it in
// reftable has none.
func readCheckoutLog(home, owner, cloneRel string) (string, int64) {
	data, err := fsscan.ReadProjectFile(home, cloneRel, headLogFile,
		seams.ReadOpts(maxHeadLogSize, owner))
	if err != nil {
		return "", 0
	}
	entry, ok := singleReflogEntry(data)
	if !ok || strings.Trim(entry.old, "0") != "" {
		return "", 0
	}
	match := checkoutFetchHeadRe.FindStringSubmatch(entry.message)
	if match == nil || !validRefName("refs/heads/"+match[1]) {
		return "", 0
	}
	return entry.updated, entry.when
}

// reflogEntry is one entry of a reflog: the old and new object, the time in seconds since the
// epoch, and the message.
type reflogEntry struct {
	old, updated, message string
	when                  int64
}

// singleReflogEntry reads a reflog with exactly one entry, as git writes it (log_ref_write_fd in
// refs/files-backend.c): the old and new object, the identity, the time and zone, a tab and the
// message, and a line feed. git turns every run of white space in the message into one space
// (copy_reflog_msg in refs.c), so the message is the text after the last tab, and a tab before it
// is part of the identity, which keeps a tab in the name. A time past what an int64 holds is not
// git's form.
func singleReflogEntry(data []byte) (reflogEntry, bool) {
	line, found := bytes.CutSuffix(data, []byte("\n"))
	if !found || bytes.ContainsAny(line, "\n\r") {
		return reflogEntry{}, false
	}
	cut := bytes.LastIndexByte(line, '\t')
	if cut < 0 {
		return reflogEntry{}, false
	}
	match := reflogFieldsRe.FindSubmatch(line[:cut])
	if match == nil || len(match[1]) != len(match[2]) {
		return reflogEntry{}, false
	}
	when, err := strconv.ParseInt(string(match[3]), 10, 64)
	if err != nil {
		return reflogEntry{}, false
	}
	return reflogEntry{old: string(match[1]), updated: string(match[2]),
		message: string(line[cut+1:]), when: when}, true
}

// shallowFetchRecorded reports whether a clone holds what only a `git fetch origin <rev>
// --depth=1` that succeeded leaves, for the commit HEAD's log shows checked out. A fetch with
// --depth writes the commit fetched, the only one at depth 1, as the one line of .git/shallow
// (write_one_shallow in shallow.c), and pre-commit's fetch of every ref has no --depth, so only a
// shallow fetch that succeeded writes the file. A shallow fetch that succeeded can still be
// followed by the fetch of every ref when the checkout or submodule update after it fails, and
// that fetch rewrites FETCH_HEAD. The fetch of every ref uses the refspec `git remote add` writes,
// +refs/heads/*:refs/remotes/origin/*, so it stores each branch under refs/remotes/origin and
// logs it with the message `fetch origin --tags: storing head` (s_update_ref and update_local_ref
// in builtin/fetch.c). The shallow fetch of a branch updates that branch's remote-tracking ref
// opportunistically (get_ref_map), logged as `fetch origin <rev> --depth=1: storing head`, and
// the shallow fetch of anything else stores no ref git logs. So when FETCH_HEAD's revision is a
// branch, its remote-tracking ref must have the one log entry of that shallow fetch, to the
// object FETCH_HEAD records, and otherwise the clone must have no ref log but HEAD's. The one
// case these files do not tell apart is a remote with no branch, an account git configuration
// whose branch.<name>.merge names a tag, and a checkout that moved HEAD and then failed, for
// example in a post-checkout hook, then succeeded at the same commit after the fetch of every
// ref. FETCH_HEAD's line for merge must also name the commit checked out, which rules out an
// annotated tag, whose line names the tag object, and FETCH_HEAD must have been written before
// HEAD's log (fetchedBeforeCheckout), checkedAt being the time the checkout entry records. The
// caller calls proceed before .git/shallow is read, and this calls it again before each later
// read or open, and stopped is set, with nothing more read, when it returned false. fetchedAt is
// FETCH_HEAD's modification time as fetchedBeforeCheckout read it, when recorded is set.
func shallowFetchRecorded(home, owner, cloneRel, commit string, checkedAt int64,
	fetched fetchRecord, proceed func() bool) (recorded bool, fetchedAt time.Time, stopped bool) {
	if fetched.mergeObject != commit {
		return false, time.Time{}, false
	}
	opts := seams.ReadOpts(maxShallowSize, owner)
	shallow, err := fsscan.ReadProjectFile(home, cloneRel, shallowFile, opts)
	if err != nil || string(shallow) != commit+"\n" {
		return false, time.Time{}, false
	}
	ordered, fetchedAt, halted := fetchedBeforeCheckout(home, cloneRel, checkedAt, fetched.readAt,
		proceed)
	if !ordered {
		return false, time.Time{}, halted
	}
	if !proceed() {
		return false, time.Time{}, true
	}
	if fetched.mergeBranch == "" {
		refLogs, err := fsscan.OpenBeneath(home, filepath.Join(cloneRel, refLogsDir))
		if err == nil {
			_ = refLogs.Close()
		}
		return err != nil && fsscan.ClassifyError(err) == fsscan.ClassAbsent, fetchedAt, false
	}
	tracking := "refs/remotes/origin/" + fetched.mergeBranch
	if !validRefName(tracking) {
		return false, time.Time{}, false
	}
	data, err := fsscan.ReadProjectFile(home, cloneRel, ".git/logs/"+tracking,
		seams.ReadOpts(maxHeadLogSize, owner))
	if err != nil {
		return false, time.Time{}, false
	}
	entry, ok := singleReflogEntry(data)
	if !ok || strings.Trim(entry.old, "0") != "" || entry.updated != fetched.mergeObject {
		return false, time.Time{}, false
	}
	match := shallowFetchMessageRe.FindStringSubmatch(entry.message)
	if match == nil {
		return false, time.Time{}, false
	}
	switch match[1] {
	case fetched.mergeBranch, "heads/" + fetched.mergeBranch, "refs/heads/" + fetched.mergeBranch:
		return true, fetchedAt, false
	}
	return false, time.Time{}, false
}

// fetchedBeforeCheckout reports whether FETCH_HEAD was last modified before HEAD's log and no
// later than the second the checkout entry records, checkedAt, as in pre-commit's shallow clone,
// whose `git checkout FETCH_HEAD` follows the fetch. pre-commit never fetches into a clone that
// exists (Store._new_repo in pre_commit/store.py), but a `git fetch` run in it later rewrites
// FETCH_HEAD, and one of another tag at the commit checked out, of that commit or of HEAD changes
// nothing else these checks read: HEAD, its log and .git/shallow keep the same contents, and git
// keeps no log for a tag. FETCH_HEAD would then name a revision that was not the one installed.
// `git reflog expire`, which `git gc` runs, rewrites HEAD's log with the entries it keeps and a
// new modification time (files_reflog_expire in refs/files-backend.c), so the log's own time can
// follow a later fetch, and the time inside the entry, which the rewrite copies, bounds the fetch
// too. git records that time in whole seconds, so a FETCH_HEAD modified in the same second
// passes that bound, and is then taken as earlier only when HEAD's log was last modified in that
// second too: a log rewritten in a later second no longer orders a fetch made in the checkout's
// second. A log rewritten in that same second still passes, so a FETCH_HEAD modified in the
// checkout's second must also be older than .git/HEAD, which the checkout writes before its log
// entry (files_transaction_prepare and files_transaction_finish in refs/files-backend.c) and the
// log rewrite does not touch, and .git/HEAD must not be newer than HEAD's log. `git reflog expire
// --updateref` writes the log and then .git/HEAD again with the same commit (files_reflog_expire),
// so after it .git/HEAD can be the newer file, while the checkout leaves it the older. .git/HEAD
// and its log having equal times is accepted: the checkout writes them in one process well under
// a millisecond apart, so a clock that advances in steps of milliseconds, as Linux file times and
// NTFS commonly do, gives them the same time, and an --updateref rewrite that gives them the same
// time too is not told apart. Two equal modification times of FETCH_HEAD and a file it must
// precede, which a file system that keeps times to the second can give, or a time that cannot be
// read, leave the order undecided. readAt is
// FETCH_HEAD's modification time read before its contents, and a FETCH_HEAD modified since
// leaves the order undecided, as the contents read may be another fetch's. proceed is called
// before each time is read, and stopped is set when it returned false. fetchTime is FETCH_HEAD's
// modification time as read.
func fetchedBeforeCheckout(home, cloneRel string, checkedAt int64, readAt time.Time,
	proceed func() bool) (ordered bool, fetchTime time.Time, stopped bool) {
	if !proceed() {
		return false, time.Time{}, true
	}
	fetchTime, ok := modTime(home, filepath.Join(cloneRel, fetchHeadFile))
	if !ok || !fetchTime.Equal(readAt) || fetchTime.Unix() > checkedAt {
		return false, time.Time{}, false
	}
	if !proceed() {
		return false, time.Time{}, true
	}
	logTime, ok := modTime(home, filepath.Join(cloneRel, headLogFile))
	inSecond := fetchTime.Unix() == checkedAt
	if !ok || (inSecond && logTime.Unix() != checkedAt) || !fetchTime.Before(logTime) {
		return false, time.Time{}, false
	}
	if inSecond {
		if !proceed() {
			return false, time.Time{}, true
		}
		headTime, ok := modTime(home, filepath.Join(cloneRel, headFile))
		if !ok || !fetchTime.Before(headTime) || headTime.After(logTime) {
			return false, time.Time{}, false
		}
	}
	return true, fetchTime, false
}

// configBeforeFetch reports whether .git/config was last modified before fetchedAt, the
// modification time of the FETCH_HEAD that showed the shallow clone, as fetchedBeforeCheckout
// read it, and returns the time it read. `git remote add` writes it before pre-commit's fetch,
// and neither the fetch nor the checkout writes it again, while `git remote set-url` or `git
// config` run later rewrites it with a new modification time and leaves no other record, so the
// location it gives would not be the one the commit checked out was fetched from. The time is
// compared with the one already read rather than read again, so a fetch made after that read
// cannot make a later configuration look older. Equal times fail, as a `git remote set-url` in
// the same second as the fetch gives them on a file system that keeps times to the second, and
// so does a time that cannot be read. proceed is called before the time is read,
// and stopped is set when it returned false.
func configBeforeFetch(home, cloneRel string, fetchedAt time.Time,
	proceed func() bool) (configTime time.Time, unchanged, stopped bool) {
	if !proceed() {
		return time.Time{}, false, true
	}
	configTime, ok := modTime(home, filepath.Join(cloneRel, gitConfigFile))
	return configTime, ok && !fetchedAt.IsZero() && configTime.Before(fetchedAt), false
}

// modTime returns the modification time of a file, relative to the home, opened without
// following a link and not read.
func modTime(home, rel string) (time.Time, bool) {
	file, err := fsscan.OpenBeneath(home, rel)
	if err != nil {
		return time.Time{}, false
	}
	defer func() { _ = file.Close() }()
	info, err := file.Stat()
	if err != nil || !info.Mode().IsRegular() {
		return time.Time{}, false
	}
	return info.ModTime(), true
}

// isLocalRepo reports whether a clone directory with no .git has setup.py, which
// _make_local_repo in pre_commit/store.py writes in the directory it makes for local hooks. It does
// not have to be readable. proceed and stopped are as in isThere.
func isLocalRepo(home, cloneRel string, proceed func() bool) (local, stopped bool) {
	there, _, stopped := isThere(home, cloneRel, localRepoMarker, proceed)
	return there, stopped
}

// isThere reports whether a directory, relative to the home, has an entry called name that is not a
// symbolic link, and known is false when that could not be decided. The entry is opened, and one
// this process may not open is looked for in its directory, before which proceed is called. stopped
// is set when proceed returned false.
func isThere(home, dirRel, name string, proceed func() bool) (there, known, stopped bool) {
	file, err := fsscan.OpenBeneath(home, filepath.Join(dirRel, name))
	if err == nil {
		_ = file.Close()
		return true, true, false
	}
	switch fsscan.ClassifyError(err) {
	case fsscan.ClassAbsent:
		return false, true, false
	case fsscan.ClassDenied, fsscan.ClassOther: // Other is a file another program has locked, on Windows
		if !proceed() {
			return false, false, true
		}
		there, err = fsscan.EntryExistsBeneath(home, dirRel, name)
		return there, err == nil, false
	}
	return false, false, false
}

// hasLocalRemote reports whether a clone's .git/config has the remote pre-commit 2.x gave the
// directory for local hooks: make_local ran git.init_repo(directory, '<<unknown>>'), whose `git
// remote add origin <<unknown>>` writes the section `[remote "origin"]` and then the line
// `\turl = <<unknown>>`. A clone of a hook repository has the repository's location there, so a
// clone that has setup.py and has lost its FETCH_HEAD is not read as local.
func hasLocalRemote(home, owner, cloneRel string) bool {
	data, err := fsscan.ReadProjectFile(home, cloneRel, gitConfigFile,
		seams.ReadOpts(maxGitConfigSize, owner))
	if err != nil {
		return false
	}
	return bytes.Contains(data, []byte("\n[remote \"origin\"]\n\turl = <<unknown>>\n")) ||
		bytes.HasPrefix(data, []byte("[remote \"origin\"]\n\turl = <<unknown>>\n"))
}

// readOrigin returns the kind and host of the location a clone's .git/config gives the remote
// origin, and clean is false when either is left out. pre-commit 4.7.0's git.init_repo runs `git
// init --template=` and `git remote add origin <repo>`, with a directory made absolute, before any
// fetch, and nothing pre-commit runs later writes the location again. `git remote add` writes the
// section `[remote "origin"]` and the lines `\turl = <repo>` and `\tfetch =
// +refs/heads/*:refs/remotes/origin/*`, so this is the location as the configuration wrote it,
// before any url.<base>.insteadOf rewrite. A later `git fetch` names its location in FETCH_HEAD
// only, so FETCH_HEAD can name another location than the one cloned, and is not read for it. The
// location is withheld when the file is not in that form: any line git does not write
// (originURL), any origin key but those two, or a second url, an origin section written again or
// in another spelling, a `url`, `include` or `includeIf` section, which can change the location
// git uses, or a value git would have quoted or escaped. git writes a value in quotes when it starts or ends
// with a space or has `;` or `#`, and escapes `"`, `\`, a tab and a line feed (write_pair in
// config.c), so a value with any of those, or with a quote, is withheld rather than unquoted. A
// file that cannot be read withholds the location too. cloneRows reads it only when the clone's files show pre-commit's
// shallow clone and .git/config was not written after its fetch (configBeforeFetch).
func readOrigin(home, owner, cloneRel string) (location, bool) {
	data, err := fsscan.ReadProjectFile(home, cloneRel, gitConfigFile,
		seams.ReadOpts(maxGitConfigSize, owner))
	if err != nil {
		return location{}, false
	}
	url, ok := originURL(string(data))
	if !ok || url == repoLocal || url == repoMeta {
		return location{}, false
	}
	found, clean := repoLocation(url)
	if found.Kind == "" || found.Kind == kindLocal || found.Kind == kindMeta {
		return location{}, false
	}
	return location{Kind: found.Kind, Host: strings.Clone(found.Host)}, clean
}

// originURL returns the url of the one `[remote "origin"]` section in a git configuration in the
// form `git remote add` writes it (readOrigin), or false. Every line must be one git writes: a
// section header `[name]` or `[name "subsection"]`, with a name of letters, digits and `-` and one
// space before the quote, or a tab, a key of a letter then letters, digits and `-`, ` = ` and a
// value git would not have quoted or escaped. A blank line and a comment that starts the line with
// `#` or `;`, which git skips whole, are allowed too. Any other byte withholds the location: a CR,
// which git reads as white space, a byte order mark, which git skips at the start of the file, a
// tab or a control character other than the tab before a key, or a header with other spacing or
// the older `[name.subsection]` spelling, as git reads some of those as the same section.
func originURL(text string) (string, bool) {
	if strings.Contains(text, byteOrderMark) {
		return "", false
	}
	for index := 0; index < len(text); index++ {
		if char := text[index]; (char < 0x20 && char != '\n' && char != '\t') || char == 0x7f {
			return "", false
		}
	}
	url, origins, inOrigin, inSection := "", 0, false, false
	for _, line := range strings.Split(text, "\n") {
		switch {
		case line == "":
		case line[0] == '#' || line[0] == ';':
			if strings.IndexByte(line, '\t') >= 0 {
				return "", false
			}
		case line[0] == '[':
			match := configSectionRe.FindStringSubmatch(line)
			if match == nil {
				return "", false
			}
			inSection, inOrigin = true, false
			switch strings.ToLower(match[1]) {
			case "url", "include", "includeif":
				return "", false
			case "remote":
				if strings.EqualFold(match[3], "origin") {
					if origins++; line != `[remote "origin"]` {
						return "", false
					}
					inOrigin = true
				}
			}
		default:
			match := configKeyRe.FindStringSubmatch(line)
			if match == nil || !inSection {
				return "", false
			}
			value := match[2]
			if strings.ContainsAny(value, "\"\\;#\t") || strings.HasPrefix(value, " ") ||
				strings.HasSuffix(value, " ") {
				return "", false
			}
			switch {
			case !inOrigin, match[1] == "fetch":
			case match[1] == "url" && url == "" && value != "":
				url = value
			default:
				return "", false
			}
		}
	}
	return url, origins == 1 && url != ""
}

// environmentOf reads a directory name in a clone as a hook environment: a known
// ENVIRONMENT_DIR, a hyphen and the language version.
func environmentOf(name string) (language, version string, ok bool) {
	for dir, language := range environmentDirs {
		if version, found := strings.CutPrefix(name, dir+"-"); found && version != "" {
			return language, version, true
		}
	}
	return "", "", false
}

// isPathEnvironment reports whether a directory name is an ENVIRONMENT_DIR and a hyphen with
// nothing after it.
func isPathEnvironment(name string) bool {
	dir, found := strings.CutSuffix(name, "-")
	_, known := environmentDirs[dir]
	return found && known
}

// hasSubdirectory reports whether a directory has any entry a listing finds as a directory or a
// link, or could not be listed. An environment directory with no install state and such an entry,
// whose language takes any version (anyVersion), may be the first directory of one whose
// language_version has `/` in it, such as py_env-~/bin/python3 or juliaenv-env/custom, whose install state is further down than this scan looks, or an
// install pre-commit did not finish. The two cannot be told apart from here. The listing reads
// up to maxCloneEntries entries of any type, so a directory with more is undecided too.
func hasSubdirectory(home, dirRel string) bool {
	names, links, truncated, err := fsscan.ListSubdirNames(home, dirRel, maxCloneEntries)
	return err != nil || len(names) > 0 || links > 0 || truncated
}

// installed reports whether an environment directory has the install state pre-commit writes
// when an install finishes, and known is false when that could not be decided. _hook_installed in
// pre_commit/repository.py takes any .install_state_v2 that os.path.exists finds, and otherwise
// reads .install_state_v1, which pre-commit 2.x and earlier wrote alone, with json.load, and
// takes it only when it is {"additional_dependencies": [...]}, the hook's own list, which the
// cache does not record. JSON of another form is never installed. A marker this scan refuses to
// open, such as a symbolic link, and a v1 marker it cannot read or that is not UTF-8 or not JSON, on
// which pre-commit's read raises, are ones it cannot decide. A v2 marker nobody may read is there. A
// v1 marker that is installed decides the environment whatever .install_state_v2 is, as either one
// is enough. proceed is called before .install_state_v2 is looked for in its directory (isThere) and
// before .install_state_v1 is read, and stopped is set when it returned false.
func installed(home, owner, envRel string, proceed func() bool) (isInstalled, known, stopped bool) {
	there, known, halted := isThere(home, envRel, installStateV2File, proceed)
	if there || halted {
		return there, known, halted
	}
	if !proceed() {
		return false, false, true
	}
	opts := seams.ReadOpts(maxInstallStateSize, owner)
	data, err := fsscan.ReadProjectFile(home, envRel, installStateV1File, opts)
	if err != nil {
		return false, known && fsscan.ClassifyError(err) == fsscan.ClassAbsent, false
	}
	// pre-commit reads the file as UTF-8 text, which raises on bytes that are not UTF-8, while
	// Go's json replaces them.
	if !utf8.Valid(data) {
		return false, false, false
	}
	// Python's json converts an integer with int(), which raises past CPython's digit limit, and
	// raises RecursionError on deep nesting.
	if pythonJSONRaises(data) {
		return false, false, false
	}
	var state map[string]json.RawMessage
	if json.Unmarshal(data, &state) != nil {
		// Valid JSON that is not an object is never installed. Python's json also reads NaN and
		// Infinity, which Go's does not, so anything else is undecided.
		return false, known && json.Valid(data), false
	}
	// A null item decodes as a nil pointer. hook.additional_dependencies is a list of strings, as
	// CONFIG_SCHEMA and MANIFEST_SCHEMA check it with check_array(check_string), so a list with
	// None in it, or with any other item that is not a string, is never equal.
	var dependencies []*string
	listed, found := state["additional_dependencies"]
	if len(state) == 1 && found && json.Unmarshal(listed, &dependencies) == nil &&
		dependencies != nil && !slices.Contains(dependencies, nil) {
		return true, true, false
	}
	return false, known, false
}

// pythonJSONRaises reports whether valid JSON data has an integer with more decimal digits than
// CPython converts by default (maxIntDigits), on which Python's json.load raises ValueError, or
// arrays and objects nested deeper than maxJSONDepth, on which it can raise RecursionError.
func pythonJSONRaises(data []byte) bool {
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.UseNumber()
	depth := 0
	for {
		token, err := decoder.Token()
		if err != nil {
			return false
		}
		switch value := token.(type) {
		case json.Delim:
			if value == '[' || value == '{' {
				if depth++; depth > maxJSONDepth {
					return true
				}
			} else {
				depth--
			}
		case json.Number:
			if !strings.ContainsAny(string(value), ".eE") &&
				len(strings.TrimPrefix(string(value), "-")) > maxIntDigits {
				return true
			}
		}
	}
}

// maxJSONDepth is the deepest nesting of arrays and objects an install state is read with.
// Python's json.load recurses once for each level and raises RecursionError at about 1,000 levels
// on CPython 3.11 and 9,999 on 3.13, and pre-commit writes two.
const maxJSONDepth = 100

// fetchRecord is what one clone's FETCH_HEAD records.
type fetchRecord struct {
	rev string
	// dropped counts a revision not reported: outside its grammar, or in a note that cannot be
	// split. The location comes from .git/config (readOrigin), so FETCH_HEAD's is compared only.
	dropped int
	// shallowShape is true when FETCH_HEAD is in the form a shallow fetch of one revision writes:
	// one line for merge and only tags besides it. mergeObject is the object of the line for
	// merge, and mergeBranch the branch it names, if it names one.
	shallowShape             bool
	mergeObject, mergeBranch string
	// readAt is FETCH_HEAD's modification time read before its contents, zero when it could not
	// be read.
	readAt time.Time
}

// readFetchHead reads a clone's FETCH_HEAD. A file absent, unreadable or not in the form git
// writes is a finding, and nothing of the clone is listed.
func readFetchHead(home, owner, cloneRel string) (fetchRecord, *projectscan.Warning) {
	data, err := fsscan.ReadProjectFile(home, cloneRel, fetchHeadFile,
		seams.ReadOpts(maxFetchHeadSize, owner))
	if err != nil {
		return fetchRecord{}, readFinding(err, maxFetchHeadSize)
	}
	record, ok := parseFetchHead(data)
	if !ok {
		return fetchRecord{}, &projectscan.Warning{Code: warnGitFileMalformed}
	}
	return record, nil
}

// parseFetchHead reads FETCH_HEAD. Every line must be in git's form and name the same location.
// The revision is the one line marked for merge: in the shallow fetch of the one revision
// pre-commit asked for, git marks it for merge because the command line names it (get_ref_map in
// builtin/fetch.c), and a remote.origin.tagOpt of --tags adds a not-for-merge line for each tag.
// The fetch of every ref after a failed shallow fetch marks each line not-for-merge, unless the
// account's git configuration names a branch to merge (branch.<name>.merge) or a first fetch
// refspec that is not a pattern, so cloneRows keeps the revision only when FETCH_HEAD has tags
// alone besides that line (shallowShape) and the clone's other files show the shallow clone
// (readCheckoutLog and shallowFetchRecorded). A line whose note has more than one `' of ` gives
// only the text after the last, which is compared with the other such lines and must end each
// clear line's location. git writes the note as `branch '<name>' of `,
// `tag '<name>' of ` or `'<name>' of ` for a commit or another ref, and writes none for HEAD, which pre-commit fetches
// for `rev: HEAD` (store_updated_refs in builtin/fetch.c). A for-merge line with no note gives
// `HEAD` only when its location has no `'`, space or tab. The locations are compared and not
// reported, as a later fetch can name another one (readOrigin).
func parseFetchHead(data []byte) (fetchRecord, bool) {
	// git ends every line with a line feed (append_fetch_head in builtin/fetch.c), so a file
	// without one at the end was cut short.
	text, terminated := strings.CutSuffix(string(data), "\n")
	if !terminated || text == "" {
		return fetchRecord{}, false
	}
	var record fetchRecord
	// firstLocation is the location of the lines whose split is clear, and tail the text after
	// the last `' of ` of the lines whose split is not.
	var firstLocation, tail string
	hasTail := false
	lines, forMerge, mergeAmbiguous, untagged := 0, 0, false, false
	// Every line is matched, a blank one after the last line feed included.
	for more := true; more; {
		var line string
		line, text, more = strings.Cut(text, "\n")
		match := fetchHeadLineRe.FindStringSubmatch(line)
		if match == nil {
			return fetchRecord{}, false
		}
		rev, location, clear := splitNote(match[3])
		if clear && location == "" {
			// git always writes the location it fetched from.
			return fetchRecord{}, false
		}
		if match[2] == "" {
			forMerge++
			record.rev, mergeAmbiguous = rev, !clear
			record.mergeObject, record.mergeBranch = match[1], ""
			if clear && location == match[3] {
				// git writes no note for HEAD, so the text is the location alone. A text with a
				// `'`, a space or a tab can be a note git never writes, such as `tag 'v1'` with no
				// location, so its revision is withheld and counted.
				if strings.ContainsAny(location, "' \t") {
					mergeAmbiguous = true
				} else {
					record.rev = "HEAD"
				}
			}
			if clear && strings.HasPrefix(match[3], "branch '") {
				record.mergeBranch = rev
			}
		} else if !clear || !strings.HasPrefix(match[3], "tag '") {
			untagged = true
		}
		switch {
		case clear && firstLocation == "":
			firstLocation = location
		case !clear && !hasTail:
			tail, hasTail = location, true
		case clear && location != firstLocation, !clear && location != tail:
			return fetchRecord{}, false
		}
		lines++
	}
	// An unclear line names the clear lines' location only when that location ends in its text.
	if firstLocation != "" && hasTail && !strings.HasSuffix(firstLocation, "' of "+tail) {
		return fetchRecord{}, false
	}
	switch {
	case forMerge != 1:
		record.rev = ""
	case mergeAmbiguous:
		// The revision of the one for-merge line is not read.
		record.rev = ""
		record.dropped++
	}
	record.shallowShape = forMerge == 1 && !untagged
	if record.rev != "" && !validRev(record.rev) {
		record.rev = ""
		record.dropped++
	}
	// The revision is copied, so the row does not keep the whole file in memory.
	record.rev = strings.Clone(record.rev)
	record.mergeObject, record.mergeBranch = strings.Clone(record.mergeObject),
		strings.Clone(record.mergeBranch)
	return record, true
}

// splitNote separates a FETCH_HEAD note from the location after it. git writes a ref name with a
// `'` in it as it is, so the name ends at the `' of ` git writes after it, the only one in the text
// unless the name or the location contains one too. Then the split is not clear, no revision is
// returned, and the location returned is the text after the last `' of `, which is the same on
// every line that names the same location. git writes a remote-tracking ref without its
// `refs/remotes/` (store_updated_refs in builtin/fetch.c), and the name is returned with it, as
// git's ref_rev_parse_rules resolve `upstream/main` alone to a tag or branch of that name before a
// remote-tracking ref. git writes a note only when the name is not empty, so a clear split with an
// empty name returns no location.
func splitNote(text string) (rev, location string, clear bool) {
	for _, kind := range []struct{ note, ref string }{
		{"branch '", ""}, {"tag '", ""}, {"remote-tracking branch '", "refs/remotes/"}, {"'", ""},
	} {
		rest, found := strings.CutPrefix(text, kind.note)
		if !found {
			continue
		}
		switch strings.Count(rest, "' of ") {
		case 0:
			continue
		case 1:
			name, after, _ := strings.Cut(rest, "' of ")
			if name == "" {
				// git writes no note for an empty name, so the location returned is empty and
				// the file is refused.
				return "", "", true
			}
			return kind.ref + name, after, true
		}
		return "", rest[strings.LastIndex(rest, "' of ")+len("' of "):], false
	}
	return "", text, true
}

// readHead reads the commit a clone has checked out. A HEAD that names a branch, as after a
// complete clone of a branch name, gives no commit and no finding. The branch must be a name git
// accepts (validRefName), as git never writes another. reftable is true for the HEAD git writes
// in a repository that keeps its refs in the reftable format, `ref: refs/heads/.invalid`
// (reftable_be_create in refs/reftable-backend.c), whose real HEAD, a commit or a branch, is in
// the reftable files this table does not read.
func readHead(home, owner, cloneRel string) (commit string, reftable bool, finding *projectscan.Warning) {
	data, err := fsscan.ReadProjectFile(home, cloneRel, headFile, seams.ReadOpts(maxHeadSize, owner))
	if err != nil {
		return "", false, readFinding(err, maxHeadSize)
	}
	head := string(bytes.TrimSuffix(data, []byte("\n")))
	if commitRe.MatchString(head) {
		return head, false, nil
	}
	if head == "ref: refs/heads/.invalid" {
		return "", true, nil
	}
	if name, symbolic := strings.CutPrefix(head, "ref: "); symbolic &&
		strings.HasPrefix(name, "refs/") && validRefName(name) {
		return "", false, nil
	}
	return "", false, &projectscan.Warning{Code: warnGitFileMalformed}
}

// validRefName reports whether a full ref name passes git's check_refname_format with no flags
// (refs.c in git 2.52.0): no component starts with `.` or ends with `.lock`, no `..`, `@{`,
// `//`, control character, space, `~`, `^`, `:`, `?`, `*`, `[` or `\`, and the name neither ends
// with `/` or `.` nor is `@`.
func validRefName(name string) bool {
	if name == "" || name == "@" || strings.HasSuffix(name, "/") || strings.HasSuffix(name, ".") ||
		strings.Contains(name, "..") || strings.Contains(name, "@{") {
		return false
	}
	for _, component := range strings.Split(name, "/") {
		if component == "" || component[0] == '.' || strings.HasSuffix(component, ".lock") {
			return false
		}
	}
	for index := 0; index < len(name); index++ {
		char := name[index]
		if char < 0x20 || char == 0x7f || strings.IndexByte(" ~^:?*[\\", char) >= 0 {
			return false
		}
	}
	return true
}

// readFinding is the finding for a git file that could not be read. An absent one is a finding
// too, because pre-commit's clone writes both files.
func readFinding(err error, maxSize int64) *projectscan.Warning {
	class := fsscan.ClassifyError(err)
	switch class {
	case fsscan.ClassAbsent:
		return &projectscan.Warning{Code: warnGitFileMissing}
	case fsscan.ClassTooLarge:
		return &projectscan.Warning{Code: warnGitFileUnreadable, Class: class, Limit: maxSize}
	}
	return &projectscan.Warning{Code: warnGitFileUnreadable, Class: class}
}
