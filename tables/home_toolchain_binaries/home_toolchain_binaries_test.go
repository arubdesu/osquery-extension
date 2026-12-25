package home_toolchain_binaries

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/osquery/osquery-go/plugin/table"

	"github.com/macadmins/osquery-extension/pkg/fsscan"
	"github.com/macadmins/osquery-extension/pkg/machosig"
	"github.com/macadmins/osquery-extension/pkg/projectscan"
	"github.com/macadmins/osquery-extension/pkg/testutil"
	"github.com/macadmins/osquery-extension/pkg/utils"
)

// roster answers the users query with one login account, alice, at home, with the identity of
// the account running the test unless uid and uuid name another.
func roster(home, uid, uuid string) utils.OsqueryClienter {
	if uid == "" {
		uid, uuid = testutil.Account()
	}
	return &utils.MockOsqueryClienter{Data: map[string][]map[string]string{fsscan.UsersQuery: {
		{"uid": uid, "uuid": uuid, "username": "alice", "directory": home, "shell": "/bin/zsh"},
	}}}
}

// testSeams are the production checks without the cloud-folder rule, which on macOS would
// decline a link into a temporary directory under no cloud folder anyway, written out so a test
// does not depend on where the temporary directory is.
func testSeams() projectscan.Seams {
	seams := projectscan.DefaultSeams()
	seams.UnderCloudStorage = func(string) bool { return false }
	return seams
}

// query runs the table for alice at home with the given constraints and returns its rows.
func query(t *testing.T, home string, constraints map[string]string) []map[string]string {
	t.Helper()
	queryContext := table.QueryContext{Constraints: map[string]table.ConstraintList{}}
	for column, value := range constraints {
		queryContext.Constraints[column] = table.ConstraintList{Constraints: []table.Constraint{
			{Operator: table.OperatorEquals, Expression: value}}}
	}
	rows, err := generate(context.Background(), queryContext, roster(home, "", ""), testSeams(), "")
	if err != nil {
		t.Fatal(err)
	}
	return rows
}

// byName returns the rows with a name, keyed by directory and name.
func byName(rows []map[string]string) map[string]map[string]string {
	named := map[string]map[string]string{}
	for _, published := range rows {
		if published["name"] != "" {
			named[published["directory"]+"/"+published["name"]] = published
		}
	}
	return named
}

// warnings returns the warnings of the rows with no name, keyed by directory.
func warnings(rows []map[string]string) map[string]string {
	found := map[string]string{}
	for _, published := range rows {
		if published["name"] == "" && published["warning"] != "" {
			found[published["directory"]] = published["warning"]
		}
	}
	return found
}

func sha256Of(content string) string {
	sum := sha256.Sum256([]byte(content))
	return hex.EncodeToString(sum[:])
}

// TestPublishCoversEverySchemaColumn: a binary row has a value for every column and nothing
// else, project_path included in neither.
func TestPublishCoversEverySchemaColumn(t *testing.T) {
	published := publish(row{User: "alice", Entry: binaryEntry{Name: "tool", Stat: true}})
	columns := HomeToolchainBinariesColumns()
	for _, column := range columns {
		if _, ok := published[column.Name]; !ok {
			t.Errorf("column %q has no value", column.Name)
		}
	}
	if len(published) != len(columns) {
		t.Errorf("row has %d keys, schema has %d: %v", len(published), len(columns), published)
	}
}

// TestListsTheFilesOfEachDirectory: a file in a toolchain directory is listed with its format,
// size and SHA-256, and a file name outside the grammar or with a credential-named assignment is
// counted in a directory row.
func TestListsTheFilesOfEachDirectory(t *testing.T) {
	home := filepath.Join(t.TempDir(), "alice")
	script := "#!/bin/sh\nexec true\n"
	for _, name := range []string{"tool", "two words", ".hidden", "tool.--api-key=example-value"} {
		testutil.WriteFile(t, filepath.Join(home, "go", "bin", name), script)
		makeExecutable(t, filepath.Join(home, "go", "bin", name))
	}
	rows := query(t, home, nil)
	tool := byName(rows)["go/bin/tool"]
	if tool == nil {
		t.Fatalf("no row for go/bin/tool in %v", rows)
	}
	want := map[string]string{"type": typeFile, "format": formatScript, "user": "alice",
		"size": strconv.Itoa(len(script)), "sha256": sha256Of(script), "scan_complete": "1",
		"warning": "", "link_status": "", "signing_status": "", "cdhash": ""}
	for column, value := range want {
		if tool[column] != value {
			t.Errorf("%s = %q, want %q", column, tool[column], value)
		}
	}
	if len(byName(rows)) != 1 {
		t.Errorf("rows = %v, want only tool listed", byName(rows))
	}
	if warning := warnings(rows)["go/bin"]; !strings.HasPrefix(warning,
		warnSentences[warnEntriesDropped]) || !strings.Contains(warning, "count=2") {
		t.Errorf("go/bin warning = %q, want %s with count=2", warning, warnEntriesDropped)
	}
	// A command name that shares redact.String's gitlab-<word>- format has no assignment. A
	// credential-named assignment whose value is a bare sk- or gitlab-<word>- key, which
	// redact.Secret and redact.String both rewrite to the same text, and a bare sk- key as the
	// whole name, one with gitlab- inside it included, are withheld.
	for name, want := range map[string]bool{"tool.--api-key=example-value": false,
		"tool.--token=x": false, "gitlab-ci-multi-runner-darwin-arm64": true, "a=b": true,
		"tool.--api-key=sk-12345678901234567890":        false,
		"tool,--token=sk-12345678901234567890":          false,
		"tool.--api-key=gitlab-ci-12345678901234567890": false,
		"tool.--out=gitlab-ci-12345678901234567890":     false,
		"sk-12345678901234567890":                       false,
		"gitlab-sk-12345678901234567890":                false,
		"sk-gitlab-12345678901234567890":                false,
		"tool-sk-gitlab-ci-12345678901234567890":        false,
		"tool.--verbose=x":                              true} {
		if validName(name) != want || (publish(row{Entry: binaryEntry{Name: name}})["name"] == name) != want {
			t.Errorf("name %s reported = %v, want %v", name, !want, want)
		}
	}
}

// TestEveryValueGetsTheNameCredentialCheck: a signing identifier, module version, directory or nvm version with a bare sk- key, which redact.Secret rewrites and
// ContainsDistinctiveToken does not match, is dropped and counted as a name with one is, and one
// whose only credential format is gitlab- and a word is kept as such a name is.
func TestEveryValueGetsTheNameCredentialCheck(t *testing.T) {
	const key = "sk-12345678901234567890"
	entry := binaryEntry{Name: "tool", SigningID: "com.example." + key,
		Version: "v1.2.3-" + key, Directory: ".nvm/versions/node/v1.2.3-" + key + "/bin"}
	if dropped := checkValues(&entry); dropped != 2 || entry.SigningID != "" || entry.Version != "" {
		t.Errorf("dropped %d, entry %+v, want signing_id and version dropped", dropped, entry)
	}
	published := publish(row{Entry: binaryEntry{Name: "tool", SigningID: "com.example." + key,
		Version: "v1.2.3-" + key, Directory: ".nvm/versions/node/v1.2.3-" + key + "/bin"}})
	for _, column := range []string{"signing_id", "version", "directory"} {
		if published[column] != "" {
			t.Errorf("%s = %q, want it withheld", column, published[column])
		}
	}
	for value, valid := range map[string]func(string) bool{
		"gitlab-ci-multi-runner-darwin-arm64":        validSigningID,
		"v1.2.3-gitlab-ci-multi-runner-darwin-arm64": validVersion,
		"go/bin": func(value string) bool {
			return publish(row{Entry: binaryEntry{Directory: value}})["directory"] == value
		},
	} {
		if !valid(value) {
			t.Errorf("%s withheld, want it kept", value)
		}
	}
	if runtime.GOOS == "windows" {
		return
	}
	home := filepath.Join(t.TempDir(), "alice")
	versions := filepath.Join(home, ".nvm", "versions", "node")
	for _, name := range []string{"v22.11.0", "v1.2.3-" + key} {
		testutil.WriteFile(t, filepath.Join(versions, name, "bin", "node"), "x")
	}
	dirs, finding := newQueryState(nil, testSeams(), runtime.GOOS).nodeVersionDirs(home, fsscan.ClassNone, always)
	if len(dirs) != 1 || dirs[0] != ".nvm/versions/node/v22.11.0/bin" || finding.Count != 1 {
		t.Errorf("dirs = %v, finding = %+v, want v22.11.0 and 1 counted", dirs, finding)
	}
}

// TestANameConstraintLimitsTheFilesRead: with `name =`, only that name is listed.
func TestANameConstraintLimitsTheFilesRead(t *testing.T) {
	home := filepath.Join(t.TempDir(), "alice")
	for _, name := range []string{"tool", "other"} {
		testutil.WriteFile(t, filepath.Join(home, ".cargo", "bin", name), "MZ")
		makeExecutable(t, filepath.Join(home, ".cargo", "bin", name))
	}
	named := byName(query(t, home, map[string]string{"name": "tool"}))
	if len(named) != 1 || named[".cargo/bin/tool"] == nil {
		t.Errorf("rows = %v, want only .cargo/bin/tool", named)
	}
	if named[".cargo/bin/tool"]["format"] != formatPE {
		t.Errorf("format = %q, want %s", named[".cargo/bin/tool"]["format"], formatPE)
	}
}

// TestTheHashLimitsLeaveARowIncomplete: a file over the size cap and a file past the per-scan
// budget are listed without a sha256, incomplete, each with its warning, and the budget is not
// cached, so a later query hashes the file.
func TestTheHashLimitsLeaveARowIncomplete(t *testing.T) {
	home := filepath.Join(t.TempDir(), "alice")
	testutil.WriteFile(t, filepath.Join(home, "go", "bin", "aa-small"), "#!/bin/sh\n")
	testutil.WriteFile(t, filepath.Join(home, "go", "bin", "bb-large"), strings.Repeat("x", 64))
	makeExecutable(t, filepath.Join(home, "go", "bin", "aa-small"),
		filepath.Join(home, "go", "bin", "bb-large"))
	account := fsscan.UserHome{Name: "alice", Path: home}
	account.UID, account.ID = testutil.Account()
	if account.ID == "" {
		account.ID = account.UID
	}

	state := newQueryState(nil, testSeams(), runtime.GOOS)
	state.maxHashSize = 32
	rows := listDir(state, account, fsscan.ClassNone, "go/bin")
	if len(rows) != 2 || rows[0].Entry.SHA256 == "" || !rows[0].ScanComplete ||
		rows[1].Entry.SHA256 != "" || rows[1].ScanComplete ||
		rows[1].Warning.Code != warnFileTooLargeToHash {
		t.Errorf("rows = %+v, want aa-small hashed and bb-large over the cap", rows)
	}

	state = settledState(runtime.GOOS)
	state.maxHashBytes = 63
	clearCache()
	rows = listDir(state, account, fsscan.ClassNone, "go/bin")
	if len(rows) != 2 || rows[1].Entry.SHA256 != "" || rows[1].Warning.Code != warnHashBudgetReached {
		t.Fatalf("rows = %+v, want bb-large past the budget", rows)
	}
	state = settledState(runtime.GOOS)
	rows = listDir(state, account, fsscan.ClassNone, "go/bin")
	if len(rows) != 2 || rows[1].Entry.SHA256 == "" || !rows[1].ScanComplete {
		t.Errorf("a later query: rows = %+v, want bb-large hashed", rows)
	}
	if identified := runtime.GOOS != "windows"; identified && state.hashedBytes != 64 {
		t.Errorf("a later query hashed %d bytes, want 64: aa-small from the cache", state.hashedBytes)
	}
}

// TestACachedFileIsReadAgainWhenItChanges: with the real clock, a file whose status change time
// is recent is never cached, so a same-size rewrite at once, within one timestamp tick, is
// hashed again. With a clock a minute ahead the file counts as settled and comes from the
// cache, and a rewrite that changes its size is hashed again. Nothing in a home on a network
// filesystem is cached. That a write after a settled read moves the status change time out of
// the cached key is settledBefore's arithmetic, tested on its own.
func TestACachedFileIsReadAgainWhenItChanges(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("nothing is cached on Windows")
	}
	home := filepath.Join(t.TempDir(), "alice")
	path := filepath.Join(home, ".bun", "bin", "bun")
	testutil.WriteFile(t, path, "#!/bin/sh\necho one\n")
	makeExecutable(t, path)
	// An old modification time, so only the status change time, which no call can set, keeps
	// the file from settling.
	old := time.Now().Add(-time.Hour)
	if err := os.Chtimes(path, old, old); err != nil {
		t.Fatal(err)
	}
	account := fsscan.UserHome{Name: "alice", Path: home}
	account.UID, account.ID = testutil.Account()
	account.ID = account.UID
	clearCache()
	listDir(newQueryState(nil, testSeams(), runtime.GOOS), account, fsscan.ClassNone, ".bun/bin")
	testutil.WriteFile(t, path, "#!/bin/sh\necho two\n")
	state := newQueryState(nil, testSeams(), runtime.GOOS)
	rows := listDir(state, account, fsscan.ClassNone, ".bun/bin")
	if state.hashedBytes == 0 || len(rows) != 1 || rows[0].Entry.SHA256 != sha256Of("#!/bin/sh\necho two\n") {
		t.Errorf("same-size rewrite: hashed %d bytes, rows %+v, want the new hash", state.hashedBytes, rows)
	}

	listDir(settledState(runtime.GOOS), account, fsscan.ClassNone, ".bun/bin")
	state = settledState(runtime.GOOS)
	rows = listDir(state, account, fsscan.ClassNone, ".bun/bin")
	if state.hashedBytes != 0 || len(rows) != 1 || rows[0].Entry.SHA256 != sha256Of("#!/bin/sh\necho two\n") {
		t.Errorf("settled: hashed %d bytes, rows %+v, want the cached hash", state.hashedBytes, rows)
	}
	testutil.WriteFile(t, path, "#!/bin/sh\necho three\n")
	state = settledState(runtime.GOOS)
	rows = listDir(state, account, fsscan.ClassNone, ".bun/bin")
	if state.hashedBytes == 0 || len(rows) != 1 ||
		rows[0].Entry.SHA256 != sha256Of("#!/bin/sh\necho three\n") {
		t.Errorf("resized: hashed %d bytes, rows %+v, want the new hash", state.hashedBytes, rows)
	}

	clearCache()
	listDir(settledState(runtime.GOOS), account, fsscan.ClassNetworkFilesystem, ".bun/bin")
	state = settledState(runtime.GOOS)
	if listDir(state, account, fsscan.ClassNetworkFilesystem, ".bun/bin"); state.hashedBytes == 0 {
		t.Error("a file in a home on a network filesystem came from the cache")
	}
}

// TestSignatureReadsStopAtTheBudget: on macOS rules, a Mach-O reached with no budget left gets
// no signature, hash_budget_reached, and is not cached.
func TestSignatureReadsStopAtTheBudget(t *testing.T) {
	skipWithoutExecuteBits(t)
	home := filepath.Join(t.TempDir(), "alice")
	path := filepath.Join(home, "go", "bin", "thin")
	testutil.WriteFile(t, path, "\xcf\xfa\xed\xfe"+strings.Repeat("\x00", 60))
	makeExecutable(t, path)
	account := fsscan.UserHome{Name: "alice", Path: home}
	account.UID, account.ID = testutil.Account()
	if account.ID == "" {
		account.ID = account.UID
	}
	clearCache()
	state := settledState("darwin")
	state.maxHashBytes = 16
	rows := listDir(state, account, fsscan.ClassNone, "go/bin")
	if len(rows) != 1 || rows[0].Entry.SigningStatus != "" || rows[0].ScanComplete ||
		rows[0].Warning.Code != warnHashBudgetReached || state.hashedBytes > 16 {
		t.Errorf("rows = %+v, hashed %d, want no signature, %s, at most 16 bytes", rows,
			state.hashedBytes, warnHashBudgetReached)
	}
	state = settledState("darwin")
	if rows = listDir(state, account, fsscan.ClassNone, "go/bin"); len(rows) != 1 ||
		rows[0].Entry.SigningStatus == "" {
		t.Errorf("a later query: rows = %+v, want the signature read, not a cached refusal", rows)
	}
}

// TestAValueDroppedBesideAnotherWarningIsCounted: a value dropped on a row that already has a
// warning is counted in that warning.
func TestAValueDroppedBesideAnotherWarningIsCounted(t *testing.T) {
	checked := withValuesChecked(row{Entry: binaryEntry{Name: "tool", TeamID: "not-a-team!"},
		Warning: projectscan.Warning{Code: warnHashBudgetReached, Limit: 16}})
	if checked.Warning.Code != warnHashBudgetReached || checked.Warning.Dropped != 1 ||
		!strings.Contains(checked.Warning.Render(warnSentences), "dropped=1") {
		t.Errorf("warning = %+v, want %s with dropped=1", checked.Warning, warnHashBudgetReached)
	}
}

// TestTheBudgetIsReportedOncePerHome: a query cancelled part way through a directory gets one
// cancelled row for the home, not one from the directory and another from the next.
func TestTheBudgetIsReportedOncePerHome(t *testing.T) {
	home := filepath.Join(t.TempDir(), "alice")
	for _, name := range []string{"one", "two"} {
		testutil.WriteFile(t, filepath.Join(home, ".local", "bin", name), "#!/bin/sh\n")
		makeExecutable(t, filepath.Join(home, ".local", "bin", name))
	}
	testutil.WriteFile(t, filepath.Join(home, "go", "bin", "three"), "#!/bin/sh\n")
	account := fsscan.UserHome{Name: "alice", Path: home}
	account.UID, account.ID = testutil.Account()
	if account.ID == "" {
		account.ID = account.UID
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	seams := testSeams()
	// The first file's open cancels the query.
	seams.CloudPlaceholder = func(*os.File) (bool, error) { cancel(); return false, nil }
	rows := scanHome(ctx, newQueryState(nil, seams, runtime.GOOS), account, farDeadline())
	cancelled := 0
	for _, r := range rows {
		if r.Warning.Code == projectscan.WarnCancelledInHome {
			cancelled++
		}
	}
	if cancelled != 1 {
		t.Errorf("rows = %+v, want one %s row", rows, projectscan.WarnCancelledInHome)
	}
}

// TestACapLeavesTheDirectoriesBeforeItComplete: a row cap that cuts one directory marks the rows
// kept from it incomplete, and leaves the rows of a directory listed whole before it complete. The
// directory each row was read in is not reported as a project_path.
func TestACapLeavesTheDirectoriesBeforeItComplete(t *testing.T) {
	home := filepath.Join(t.TempDir(), "alice")
	for _, path := range []string{".local/bin/whole", "go/bin/cut", "go/bin/left"} {
		testutil.WriteFile(t, filepath.Join(home, filepath.FromSlash(path)), "#!/bin/sh\n")
		makeExecutable(t, filepath.Join(home, filepath.FromSlash(path)))
	}
	account := fsscan.UserHome{Name: "alice", Path: home}
	account.UID, account.ID = testutil.Account()
	if account.ID == "" {
		account.ID = account.UID
	}
	state := newQueryState(nil, testSeams(), runtime.GOOS)
	state.maxRows = 2
	var got []string
	for _, r := range scanHome(t.Context(), state, account, farDeadline()) {
		published := publish(r)
		if path, reported := published["project_path"]; reported {
			t.Errorf("project_path %q reported, want no such column", path)
		}
		got = append(got, published["directory"]+"/"+published["name"]+":"+
			published["scan_complete"]+":"+string(r.Warning.Code))
	}
	want := ".local/bin/whole:1:,go/bin/cut:0:,/:0:" + string(projectscan.WarnRowLimitInHome)
	if strings.Join(got, ",") != want {
		t.Errorf("rows %v, want %s", got, want)
	}
}

// TestBothTooLongSigningValuesAreCounted: an identifier and a Team ID both longer than the
// parser reads count as two dropped values.
func TestBothTooLongSigningValuesAreCounted(t *testing.T) {
	var entry binaryEntry
	entry.applyInspection(inspection{signed: true, signature: machosig.Signature{
		Status: machosig.StatusCMS, IdentifierTooLong: true, TeamIDTooLong: true}})
	if dropped := checkValues(&entry); dropped != 2 {
		t.Errorf("checkValues = %d, want 2", dropped)
	}
}

// TestFormatsAreDecidedFromTheFirstBytes: a Java class file, which shares a universal binary's
// magic number, is not a Mach-O and is complete, a Mach-O too short for its header is a Mach-O
// whose signature on macOS is malformed, and the signature's reads count toward the budget. On
// Windows, whose files have no execute bit for the macOS rules to list, its own rules are used,
// which read no signature.
func TestFormatsAreDecidedFromTheFirstBytes(t *testing.T) {
	home := filepath.Join(t.TempDir(), "alice")
	files := map[string]string{
		"Main":  "\xca\xfe\xba\xbe\x00\x00\x00\x41rest of a class file",
		"tiny":  "\xcf\xfa\xed\xfe",
		"thin":  "\xcf\xfa\xed\xfe" + strings.Repeat("\x00", 60),
		"elf64": "\x7fELF\x02\x01\x01\x00",
		"fat64": "\xca\xfe\xba\xbf\x00\x00\x00\x01" + strings.Repeat("\x00", 64),
	}
	for name, content := range files {
		testutil.WriteFile(t, filepath.Join(home, "go", "bin", name), content)
		makeExecutable(t, filepath.Join(home, "go", "bin", name))
	}
	account := fsscan.UserHome{Name: "alice", Path: home}
	account.UID, account.ID = testutil.Account()
	if account.ID == "" {
		account.ID = account.UID
	}
	clearCache()
	rules, malformed := "darwin", string(machosig.StatusMalformed)
	if runtime.GOOS == "windows" {
		rules, malformed = "windows", ""
	}
	state := newQueryState(nil, testSeams(), rules)
	got := map[string]row{}
	for _, r := range listDir(state, account, fsscan.ClassNone, "go/bin") {
		got[r.Entry.Name] = r
	}
	if main := got["Main"]; main.Entry.Format != formatOther || !main.ScanComplete ||
		main.Entry.SigningStatus != "" {
		t.Errorf("Main = %+v, want format other, complete, with no signature", main)
	}
	if tiny := got["tiny"]; tiny.Entry.Format != formatMachO ||
		tiny.Entry.SigningStatus != malformed || !tiny.ScanComplete {
		t.Errorf("tiny = %+v, want a complete Mach-O row with signing status %q", tiny, malformed)
	}
	// Where no signature is read, the first bytes alone decide.
	for _, r := range listDir(newQueryState(nil, testSeams(), "linux"), account, fsscan.ClassNone,
		"go/bin") {
		if r.Entry.Name == "Main" && r.Entry.Format != formatOther {
			t.Errorf("Main with Linux rules = %+v, want format other", r)
		}
	}
	if fat64 := got["fat64"]; fat64.Entry.Format != formatOther || fat64.Entry.SigningStatus != "" ||
		!fat64.ScanComplete {
		t.Errorf("fat64 = %+v, want a complete row of format other, which the kernel does not run", fat64)
	}
	if got["elf64"].Entry.Format != formatELF {
		t.Errorf("elf64 = %+v, want format elf", got["elf64"])
	}
	total := int64(0)
	for _, content := range files {
		total += int64(len(content))
	}
	if rules == "darwin" && state.hashedBytes <= total {
		t.Errorf("hashed %d bytes, want more than the files' %d, with the signature reads", state.hashedBytes, total)
	}
}

// TestTheBudgetSentenceSaysWhereNothingIsCached: the hash budget warning promises a later query
// only where the cache applies, and names the constraint that works where it does not.
func TestTheBudgetSentenceSaysWhereNothingIsCached(t *testing.T) {
	sentence := warnSentences[warnHashBudgetReached]
	if !strings.Contains(sentence, "Windows") || !strings.Contains(sentence, "name constraint") {
		t.Errorf("sentence = %q, want Windows and the name constraint named", sentence)
	}
}

// TestNodeVersionsAreListedByGrammar: each nvm version's bin directory is listed, and a
// directory whose name is not a version is counted.
func TestNodeVersionsAreListedByGrammar(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("nvm-windows installs outside the profile, which is not read")
	}
	home := filepath.Join(t.TempDir(), "alice")
	node := filepath.Join(home, ".nvm", "versions", "node", "v22.11.0", "bin", "node")
	testutil.WriteFile(t, node, "\x7fELF")
	makeExecutable(t, node)
	testutil.WriteFile(t, filepath.Join(home, ".nvm", "versions", "node", "lts", "bin", "node"), "x")
	rows := query(t, home, nil)
	if listed := byName(rows)[".nvm/versions/node/v22.11.0/bin/node"]; listed == nil ||
		listed["format"] != formatELF {
		t.Errorf("rows = %v, want node in v22.11.0 with format elf", byName(rows))
	}
	if warning := warnings(rows)[nvmVersionsDir]; !strings.HasPrefix(warning,
		warnSentences[warnVersionsNotListed]) || !strings.Contains(warning, "count=1") {
		t.Errorf("nvm warning = %q, want %s with count=1", warning, warnVersionsNotListed)
	}
}

// TestNodeVersionsAreKeptAfterTheGrammar: directories with other names, however recent, do not
// push the one version past the keep.
func TestNodeVersionsAreKeptAfterTheGrammar(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("nvm-windows installs outside the profile, which is not read")
	}
	home := filepath.Join(t.TempDir(), "alice")
	versions := filepath.Join(home, ".nvm", "versions", "node")
	testutil.WriteFile(t, filepath.Join(versions, "v1.2.3", "bin", "node"), "x")
	old := time.Now().Add(-time.Hour)
	if err := os.Chtimes(filepath.Join(versions, "v1.2.3"), old, old); err != nil {
		t.Fatal(err)
	}
	for index := 0; index <= maxNodeVersions; index++ {
		testutil.WriteFile(t, filepath.Join(versions, "other"+strconv.Itoa(index), "x"), "x")
	}
	dirs, finding := newQueryState(nil, testSeams(), runtime.GOOS).nodeVersionDirs(home, fsscan.ClassNone, always)
	if len(dirs) != 1 || dirs[0] != ".nvm/versions/node/v1.2.3/bin" ||
		finding.Count != maxNodeVersions+1 {
		t.Errorf("dirs = %v, finding = %+v, want v1.2.3 and %d counted", dirs, finding,
			maxNodeVersions+1)
	}
}

// TestNodePrereleasesAreListed: nvm v0.42.0 installs prereleases, such as release candidates,
// alphas and nightlies, beside the releases, so their bin directories are listed, and a name nvm
// refuses, with a letter after a dot or a hyphen and nothing after it, is counted.
func TestNodePrereleasesAreListed(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("nvm-windows installs outside the profile, which is not read")
	}
	home := filepath.Join(t.TempDir(), "alice")
	versions := filepath.Join(home, ".nvm", "versions", "node")
	listed := []string{"v22.11.0", "v24.0.0-rc.2", "v27.0.0-alpha.1.0.0",
		"v25.0.0-nightly2025010151cb7f83f8", "v26.0.0-v8-canary2025010151cb7f83f8"}
	for _, name := range append([]string{"v24.0.0-rc.1a", "v24.0.0-"}, listed...) {
		testutil.WriteFile(t, filepath.Join(versions, name, "bin", "node"), "x")
	}
	dirs, finding := newQueryState(nil, testSeams(), runtime.GOOS).nodeVersionDirs(home, fsscan.ClassNone, always)
	slices.Sort(dirs)
	var want []string
	for _, name := range listed {
		want = append(want, ".nvm/versions/node/"+name+"/bin")
	}
	slices.Sort(want)
	if !slices.Equal(dirs, want) || finding.Count != 2 {
		t.Errorf("dirs = %v, finding = %+v, want %v and 2 counted", dirs, finding, want)
	}
	for _, dir := range dirs {
		if !directory.MatchString(dir) {
			t.Errorf("%s does not pass the directory column's grammar", dir)
		}
	}
}

// TestHomeDirsAreFixedRelativePaths: every directory read is relative, clean, uses forward
// slashes, and passes the directory column's grammar, on every platform.
func TestHomeDirsAreFixedRelativePaths(t *testing.T) {
	for _, goos := range []string{"darwin", "linux", "windows"} {
		for _, dir := range homeBinDirs(goos) {
			if strings.HasPrefix(dir, "/") || strings.Contains(dir, `\`) || strings.Contains(dir, "..") ||
				!directory.MatchString(dir) {
				t.Errorf("%s: %q is not a clean relative path the directory grammar admits", goos, dir)
			}
		}
	}
}

// TestPackageManagerDirectoriesAreListed: the directory each of these package and version managers
// puts its commands in by default, and its own command where that is another directory, is read on
// the platforms it is the default on, and only there.
func TestPackageManagerDirectoriesAreListed(t *testing.T) {
	unix, all := []string{"darwin", "linux"}, []string{"darwin", "linux", "windows"}
	for dir, platforms := range map[string][]string{
		".krew/bin": all, ".pixi/bin": all, ".proto/shims": all, ".proto/bin": all,
		".goenv/shims": unix, ".goenv/bin": unix, ".jenv/shims": unix, ".jenv/bin": unix,
		".pyenv/shims": unix, ".pyenv/bin": unix, ".rbenv/shims": unix, ".rbenv/bin": unix,
		".nodenv/shims": unix, ".nodenv/bin": unix, ".asdf/shims": unix, ".asdf/bin": unix,
		".pyenv/pyenv-win/shims": {"windows"}, ".pyenv/pyenv-win/bin": {"windows"},
		".ghcup/bin": unix, ".tfenv/bin": unix,
		".pub-cache/bin": unix, "AppData/Local/Pub/Cache/bin": {"windows"},
		".composer/vendor/bin": unix, ".config/composer/vendor/bin": unix,
		"AppData/Roaming/Composer/vendor/bin": {"windows"},
		".swiftly/bin":                        {"darwin"}, ".local/share/swiftly/bin": {"linux"},
	} {
		for _, goos := range all {
			want := slices.Contains(platforms, goos)
			if got := slices.Contains(homeBinDirs(goos), dir); got != want {
				t.Errorf("%s on %s: listed %v, want %v", dir, goos, got, want)
			}
		}
	}
}

// TestHashingStreamsTheFile: reading a large binary allocates a small fraction of its size,
// because the SHA-256 is computed from the descriptor in chunks, never from a copy in memory.
func TestHashingStreamsTheFile(t *testing.T) {
	if raceEnabled {
		t.Skip("the race detector inflates allocations")
	}
	home := filepath.Join(t.TempDir(), "alice")
	const size = 16 << 20
	path := filepath.Join(home, "go", "bin", "large")
	testutil.WriteFile(t, path, strings.Repeat("\x00", size))
	makeExecutable(t, path)
	account := fsscan.UserHome{Name: "alice", Path: home}
	account.UID, account.ID = testutil.Account()
	if account.ID == "" {
		account.ID = account.UID
	}
	var before, after runtime.MemStats
	clearCache()
	runtime.ReadMemStats(&before)
	rows := listDir(newQueryState(nil, testSeams(), runtime.GOOS), account, fsscan.ClassNone,
		"go/bin")
	runtime.ReadMemStats(&after)
	if len(rows) != 1 || rows[0].Entry.SHA256 == "" {
		t.Fatalf("rows = %+v, want large hashed", rows)
	}
	if allocated := after.TotalAlloc - before.TotalAlloc; allocated > size/16 {
		t.Errorf("hashing a %d byte file allocated %d bytes, want at most %d", size, allocated,
			size/16)
	}
}

// TestAnUndecidedSignatureIsNotReported: a code directory whose verdict depends on whether macOS
// treats the binary as a platform binary, with 4 KiB pages, four code slots and one 16 KiB page
// of codeLimit on Apple silicon, and its identifier after its hashes, reports no signing status
// and signature_undecided, not adhoc.
func TestAnUndecidedSignatureIsNotReported(t *testing.T) {
	skipWithoutExecuteBits(t)
	directory := make([]byte, 112+4*32+5)
	binary.BigEndian.PutUint32(directory[0:], 0xfade0c02) // CSMAGIC_CODEDIRECTORY
	binary.BigEndian.PutUint32(directory[4:], uint32(len(directory)))
	binary.BigEndian.PutUint32(directory[8:], 0x20400)
	binary.BigEndian.PutUint32(directory[12:], 0x2)         // CS_ADHOC
	binary.BigEndian.PutUint32(directory[16:], 112)         // hashOffset
	binary.BigEndian.PutUint32(directory[20:], 112+4*32)    // identOffset, after the hashes
	binary.BigEndian.PutUint32(directory[28:], 4)           // nCodeSlots
	binary.BigEndian.PutUint32(directory[32:], 1<<14)       // codeLimit
	directory[36], directory[37], directory[39] = 32, 2, 12 // SHA-256, 4 KiB pages
	copy(directory[112+4*32:], "tool")
	signature := make([]byte, 20)
	binary.BigEndian.PutUint32(signature[0:], 0xfade0cc0) // CSMAGIC_EMBEDDED_SIGNATURE
	binary.BigEndian.PutUint32(signature[4:], uint32(20+len(directory)))
	binary.BigEndian.PutUint32(signature[8:], 1)
	binary.BigEndian.PutUint32(signature[16:], 20)
	signature = append(signature, directory...)
	image := make([]byte, 64)
	binary.LittleEndian.PutUint32(image[0:], 0xfeedfacf) // MH_MAGIC_64
	binary.LittleEndian.PutUint32(image[4:], 0x0100000c) // CPU_TYPE_ARM64
	binary.LittleEndian.PutUint32(image[12:], 2)         // MH_EXECUTE
	binary.LittleEndian.PutUint32(image[16:], 1)
	binary.LittleEndian.PutUint32(image[20:], 16)
	binary.LittleEndian.PutUint32(image[32:], 0x1d) // LC_CODE_SIGNATURE
	binary.LittleEndian.PutUint32(image[36:], 16)
	binary.LittleEndian.PutUint32(image[40:], 64)
	binary.LittleEndian.PutUint32(image[44:], uint32(len(signature)))
	image = append(image, signature...)
	home := filepath.Join(t.TempDir(), "alice")
	path := filepath.Join(home, "go", "bin", "tool")
	testutil.WriteFile(t, path, string(image))
	makeExecutable(t, path)
	account := fsscan.UserHome{Name: "alice", Path: home}
	account.UID, account.ID = testutil.Account()
	if account.ID == "" {
		account.ID = account.UID
	}
	clearCache()
	state := settledState("darwin")
	state.host = machosig.HostAppleSilicon
	rows := listDir(state, account, fsscan.ClassNone, "go/bin")
	if len(rows) != 1 || rows[0].Entry.SigningStatus != "" || rows[0].Entry.CDHash != "" ||
		rows[0].Warning.Code != warnSignatureUndecided || rows[0].ScanComplete ||
		rows[0].Entry.SHA256 == "" {
		t.Errorf("rows = %+v, want no signature, %s, and the hash", rows, warnSignatureUndecided)
	}
}

// TestEveryColumnDeclaresHowOsqueryUsesIt: user is indexed only. name, which the scan also narrows
// by, is indexed and optimized, so an IN list of names is one scan. Every other column is optimized
// only (see HomeToolchainBinariesColumns), so a column added with neither option or with both fails
// here.
func TestEveryColumnDeclaresHowOsqueryUsesIt(t *testing.T) {
	narrowing := map[string]bool{"user": true, "name": true}
	found := 0
	for _, column := range HomeToolchainBinariesColumns() {
		want := table.NewColumn(column.Name, column.Type, table.OptimizedColumn())
		if narrowing[column.Name] {
			found++
			want = table.NewColumn(column.Name, column.Type, table.IndexColumn())
		}
		if column.Name == "name" {
			want = table.NewColumn(column.Name, column.Type, table.IndexColumn(), table.OptimizedColumn())
		}
		if column != want {
			t.Errorf("%s column = %+v, want %+v", column.Name, column, want)
		}
	}
	if found != len(narrowing) {
		t.Errorf("found %d of the user and name columns, want %d", found, len(narrowing))
	}
}
