package precommit_hooks

import (
	"bytes"
	"encoding/json"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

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
// `git checkout FETCH_HEAD`, so .git/FETCH_HEAD records the location and the revision fetched and
// .git/HEAD the commit checked out. When the shallow fetch fails, pre-commit fetches every branch
// and tag and checks out the revision, and FETCH_HEAD then lists every ref fetched, each
// not-for-merge, so the revision is not reported. Both are git's view: an insteadOf rewrite
// changes the location, and git names a ref such as refs/heads/main as main. Store.make_local creates the directory for `repo: local` hooks that need an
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
)

// environmentDirs maps each ENVIRONMENT_DIR in pre_commit/languages/*.py at 4.7.0 to its language.
// docker_image, fail, pygrep, unsupported and unsupported_script have none.
var environmentDirs = map[string]string{
	"conda": "conda", "coursier": "coursier", "dartenv": "dart", "docker": "docker",
	"dotnetenv": "dotnet", "golangenv": "golang", "hs_env": "haskell", "juliaenv": "julia",
	"lua_env": "lua", "node_env": "node", "perl_env": "perl", "py_env": "python", "renv": "r",
	"rbenv": "ruby", "rustenv": "rust", "swift_env": "swift",
}

// cacheRows lists one row per installed hook environment in each clone in an account's
// pre-commit store, and one row for a clone with none. It is the scanner's HomeRows. Each row
// about a clone, a finding included, has the clone's directory as its ProjectPath, so the scan's
// row and output caps apply to each clone on its own, and a finding about the store has the
// store's directory. The store is listed to learn the clones' names, which pre-commit chooses at
// random, and a clone a project_path constraint does not name is not opened. It calls
// scope.Continue before the store's listing, before each clone and before each environment's
// install state, and once that returns false stops: the scan then reports the stop.
func cacheRows(scope projectscan.HomeScope) []row {
	if !scope.Continue() {
		return nil
	}
	home, owner := scope.Home, scope.Owner
	store := filepath.Join(home, cacheRel)
	names, links, truncated, err := fsscan.ListSubdirNames(home, cacheRel, maxCacheEntries)
	if err != nil {
		return []row{{ProjectPath: store, Warning: projectscan.Warning{Code: warnCacheUnreadable,
			Class: fsscan.ClassifyError(err)}}}
	}
	var rows []row
	if links > 0 {
		rows = append(rows, row{ProjectPath: store,
			Warning: projectscan.Warning{Code: warnCacheLinks, Count: links}})
	}
	if truncated {
		rows = append(rows, row{ProjectPath: store,
			Warning: projectscan.Warning{Code: warnCacheTruncated, Limit: maxCacheEntries}})
	}
	for _, name := range names {
		if !cloneNameRe.MatchString(name) || !scope.Wanted(filepath.Join(store, name)) {
			continue
		}
		if !scope.Continue() {
			break
		}
		cloned, stopped := cloneRows(scope.Continue, home, owner, filepath.Join(cacheRel, name))
		rows = append(rows, cloned...)
		if stopped {
			break
		}
	}
	return rows
}

// cloneRows lists one clone. Every row has the clone's directory as its ProjectPath and its
// CachePath. A finding about one of its files is a row too, and the clone's rows read
// scan_complete = 0. A clone whose git files pre-commit and git would not
// have written lists nothing. proceed, HomeScope.Continue, is called before each environment's
// install state is read, and stopped is set when it returned false, with the environments read so
// far, incomplete.
func cloneRows(proceed func() bool, home, owner, cloneRel string) (rows []row, stopped bool) {
	cachePath := filepath.Join(home, cloneRel)
	note := func(file string, w projectscan.Warning) []row {
		return []row{{ProjectPath: cachePath, SourceFile: file, Entry: hookEntry{CachePath: cachePath},
			Warning: w}}
	}
	names, links, truncated, err := fsscan.ListSubdirNames(home, cloneRel, maxCloneEntries)
	if err != nil {
		unreadable := projectscan.Warning{Code: warnCloneUnreadable, Class: fsscan.ClassifyError(err)}
		return note("", unreadable), false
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
	// link, a file and an entry past its cap. Only an absent .git is the directory
	// Store.make_local created. Anything else is read as a clone, so a .git this scan refuses
	// is a finding about its FETCH_HEAD.
	gitDir, gitErr := fsscan.OpenBeneath(home, filepath.Join(cloneRel, ".git"))
	if gitErr == nil {
		_ = gitDir.Close()
	}
	hasGit := gitErr == nil || fsscan.ClassifyError(gitErr) != fsscan.ClassAbsent
	entry := hookEntry{Source: sourceCache, CachePath: cachePath}
	if !hasGit {
		entry.RepoKind = kindLocal
	}
	if hasGit {
		entry.RepoKind = ""
		fetched, finding := readFetchHead(home, owner, cloneRel)
		if finding != nil {
			return append(findings, note(fetchHeadFile, *finding)...), false
		}
		commit, finding := readHead(home, owner, cloneRel)
		if finding != nil {
			return append(findings, note(headFile, *finding)...), false
		}
		entry.RepoKind, entry.RepoHost, entry.Rev, entry.Commit = fetched.kind, fetched.host,
			fetched.rev, commit
		if fetched.dropped > 0 {
			findings = append(findings, note(fetchHeadFile, projectscan.Warning{
				Code: warnValuesDropped, Count: fetched.dropped})...)
		}
	}
	dropped, unread := 0, false
	for _, name := range names {
		language, version, isEnvironment := environmentOf(name)
		if !isEnvironment {
			// An environment directory with an empty version is the first directory of one whose
			// language_version is a path, such as py_env-/usr/bin/python3, which pre-commit
			// accepts for python. Its install state is further down, where this scan does not
			// look.
			unread = unread || isPathEnvironment(name)
			continue
		}
		if !proceed() {
			stopped = true
			break
		}
		envRel := filepath.Join(cloneRel, name)
		isInstalled, known := installed(home, owner, envRel)
		unread = unread || !known || (!isInstalled && language == "python" &&
			hasSubdirectory(home, envRel))
		if !isInstalled {
			continue
		}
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
	if len(rows) == 0 {
		rows = []row{{ProjectPath: cachePath, Entry: entry}}
	}
	complete := len(findings) == 0 && !stopped
	for index := range rows {
		rows[index].ScanComplete = complete
	}
	return append(rows, findings...), stopped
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
// link, or could not be listed. A Python environment directory with no install state and such an
// entry may be the first directory of one whose language_version is a path with `/` in it, such
// as py_env-~/bin/python3, whose install state is further down than this scan looks, or an
// install pre-commit did not finish. The two cannot be told apart from here.
func hasSubdirectory(home, dirRel string) bool {
	names, links, truncated, err := fsscan.ListSubdirNames(home, dirRel, 1)
	return err != nil || len(names) > 0 || links > 0 || truncated
}

// installed reports whether an environment directory has the install state pre-commit writes
// when an install finishes, and known is false when that could not be decided. _hook_installed in
// pre_commit/repository.py takes any .install_state_v2 that os.path.exists finds, and otherwise
// reads .install_state_v1, which pre-commit 2.x and earlier wrote alone, with json.load, and
// takes it only when it is {"additional_dependencies": [...]}, the hook's own list, which the
// cache does not record. JSON of another form is never installed. A marker this scan refuses to
// open, such as a symbolic link, or cannot read, and a v1 marker that is not JSON, on which
// json.load raises, are ones it cannot decide.
func installed(home, owner, envRel string) (isInstalled, known bool) {
	file, err := fsscan.OpenBeneath(home, filepath.Join(envRel, installStateV2File))
	if err == nil {
		_ = file.Close()
		return true, true
	}
	known = fsscan.ClassifyError(err) == fsscan.ClassAbsent
	opts := seams.ReadOpts(maxInstallStateSize, owner)
	data, err := fsscan.ReadProjectFile(home, envRel, installStateV1File, opts)
	if err != nil {
		return false, known && fsscan.ClassifyError(err) == fsscan.ClassAbsent
	}
	var state map[string]json.RawMessage
	if json.Unmarshal(data, &state) != nil {
		// Valid JSON that is not an object is never installed. Python's json also reads NaN and
		// Infinity, which Go's does not, so anything else is undecided.
		return false, known && json.Valid(data)
	}
	// A null item decodes as a nil pointer. hook.additional_dependencies is a list of strings,
	// so a list with None in it, or with any other item that is not a string, is never equal.
	var dependencies []*string
	listed, found := state["additional_dependencies"]
	if len(state) == 1 && found && json.Unmarshal(listed, &dependencies) == nil &&
		dependencies != nil && !slices.Contains(dependencies, nil) {
		return true, true
	}
	return false, known
}

// fetchRecord is what one clone's FETCH_HEAD records.
type fetchRecord struct {
	kind, host, rev string
	// dropped counts values not reported: a revision outside its grammar, or a location with
	// something that could be a credential or a host this table does not report.
	dropped int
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
// The revision is reported only when there is one line and it is for merge: the shallow fetch of
// the one revision pre-commit asked for, which git marks for merge because the command line names
// it (get_ref_map in builtin/fetch.c). The fetch of every ref after a failed shallow fetch marks
// each not-for-merge. git writes the note as `branch '<name>' of `, `tag '<name>' of ` or
// `'<name>' of ` for a commit or another ref, and writes none for HEAD, which pre-commit fetches
// for `rev: HEAD` (store_updated_refs in builtin/fetch.c). git removes the user information from the location
// it writes (transport_anonymize_url), and writes a line break in it as `\n`.
func parseFetchHead(data []byte) (fetchRecord, bool) {
	text := strings.TrimSuffix(string(data), "\n")
	if text == "" {
		return fetchRecord{}, false
	}
	var record fetchRecord
	var firstLocation string
	lines, forMerge := 0, false
	for len(text) > 0 {
		var line string
		line, text, _ = strings.Cut(text, "\n")
		match := fetchHeadLineRe.FindStringSubmatch(line)
		if match == nil {
			return fetchRecord{}, false
		}
		rev, location, clear := splitNote(match[3])
		if !clear {
			record.dropped++
		} else if location == "" {
			// git always writes the location it fetched from.
			return fetchRecord{}, false
		}
		if lines == 0 {
			firstLocation, record.rev, forMerge = location, rev, match[2] == ""
			if clear && location == match[3] {
				record.rev = "HEAD"
			}
		} else if location != firstLocation {
			return fetchRecord{}, false
		}
		lines++
	}
	if lines > 1 || !forMerge {
		record.rev = ""
	}
	if record.rev != "" && !validRev(record.rev) {
		record.rev = ""
		record.dropped++
	}
	found, clean := repoLocation(firstLocation)
	if firstLocation == "" || firstLocation == repoLocal || firstLocation == repoMeta ||
		found.Kind == "" {
		found, clean = location{}, false
	}
	record.kind, record.host = found.Kind, found.Host
	if !clean {
		record.dropped++
	}
	return record, true
}

// splitNote separates a FETCH_HEAD note from the location after it. git writes a ref name with a
// `'` in it as it is, so the name ends at the `' of ` git writes after it, the only one in the text
// unless the name or the location contains one too. Then the split is not clear, and neither is
// returned.
func splitNote(text string) (rev, location string, clear bool) {
	for _, prefix := range []string{"branch '", "tag '", "remote-tracking branch '", "'"} {
		rest, found := strings.CutPrefix(text, prefix)
		if !found {
			continue
		}
		switch strings.Count(rest, "' of ") {
		case 0:
			continue
		case 1:
			name, after, _ := strings.Cut(rest, "' of ")
			return name, after, true
		}
		return "", "", false
	}
	return "", text, true
}

// readHead reads the commit a clone has checked out. A HEAD that names a branch, as after a
// complete clone of a branch name, gives no commit and no finding.
func readHead(home, owner, cloneRel string) (string, *projectscan.Warning) {
	data, err := fsscan.ReadProjectFile(home, cloneRel, headFile, seams.ReadOpts(maxHeadSize, owner))
	if err != nil {
		return "", readFinding(err, maxHeadSize)
	}
	head := string(bytes.TrimSuffix(data, []byte("\n")))
	if commitRe.MatchString(head) {
		return head, nil
	}
	if strings.HasPrefix(head, "ref: refs/") && !strings.ContainsAny(head, "\n\r") {
		return "", nil
	}
	return "", &projectscan.Warning{Code: warnGitFileMalformed}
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
