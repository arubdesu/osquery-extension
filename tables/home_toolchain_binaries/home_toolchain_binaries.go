// Package home_toolchain_binaries implements the home_toolchain_binaries table: one row per
// command in the directories toolchain installers and version managers create in each home,
// such as ~/.local/bin, ~/go/bin, ~/.cargo/bin and the pyenv and nvm directories, and in the
// Homebrew prefix's bin directory for the account that owns each entry, with its
// SHA-256, a Go binary's build information and, on macOS, the CDHash, signature kind, signing
// identifier and Team ID its embedded code signature states.
//
// It finds the candidate binaries for a command name in a user's configuration, such as the
// command_basename of an mcp_servers row, in the scanned directories, and whether two computers
// have the same build of one. It does not know which directory a client searches first, so a
// name in two directories is two rows, and neither is known to be the one that runs.
// Nothing is executed: a binary's identity comes from reading its bytes, and its signature is
// parsed from the file rather than by running codesign, so it is not verified (see pkg/machosig).
//
// Credential handling. Every column has a value from a closed set, an integer, a hash in
// lowercase hex, the account's name and identifiers as osquery's users table reports them, or a
// value checked against a grammar and the credential check: the file name, the directory's nvm
// version, a symbolic link's text, the signing identifier, the Team ID and a Go binary's module
// version, module path and toolchain. A value that fails is
// dropped and counted in the warning, never rewritten. A link's text is the one value written by
// hand with no grammar narrower than printable ASCII, because a user names their directories, so
// it is also dropped when redact.Secret would change it.
package home_toolchain_binaries

import (
	"context"
	"regexp"
	"runtime"
	"strconv"
	"strings"

	"github.com/osquery/osquery-go/plugin/table"
	"golang.org/x/mod/module"
	"golang.org/x/mod/semver"

	"github.com/macadmins/osquery-extension/pkg/projectscan"
	"github.com/macadmins/osquery-extension/pkg/redact"
	"github.com/macadmins/osquery-extension/pkg/utils"
)

// HomeToolchainBinariesColumns returns the table schema, in the order the other inventory tables
// use: the binary and what its signature states, the directory and user it was found for, its
// size, time and hashes, and whether its row is complete.
//
// The scan narrows by name and user, so they have IndexColumn, and name has OptimizedColumn too, so
// a list of names is one scan. OptimizedColumn alone keeps osquery from indexing every other
// column, as --extensions_default_index does one with no options: an index on a column the scan
// does not narrow by costs one full scan per value in an IN list.
func HomeToolchainBinariesColumns() []table.ColumnDefinition {
	return []table.ColumnDefinition{
		// The file name as listed, the command a user types. Indexed, because a `name =`
		// constraint, as a join from mcp_servers' command_basename makes, limits the files read.
		// The one column with both options, since a query for a list of commands is a likely one:
		// OptimizedColumn passes a whole IN list to one scan, where IndexColumn alone is one scan
		// for each name. The cost is on osquery 5.14 through 5.24.0, which drops the list when it
		// rescans the table (osquery#9230). The scan then reads every file, and SQLite filters.
		table.TextColumn("name", table.IndexColumn(), table.OptimizedColumn()),
		// file or symlink.
		table.TextColumn("type", table.OptimizedColumn()),
		// For a symlink, the link's text as written, and followed, not_followed or dangling.
		// A link is followed one hop to a file inside the same home, and the remaining columns
		// then describe that file. Empty for a file.
		table.TextColumn("link_target", table.OptimizedColumn()),
		table.TextColumn("link_status", table.OptimizedColumn()),
		// mach_o, elf, pe, script (a #! line) or other, from the file's first bytes.
		table.TextColumn("format", table.OptimizedColumn()),
		// macOS only, for a Mach-O: unsigned, adhoc, linker_signed, cms or malformed, with the
		// code directory's identifier and, for cms, its Team ID. Not verified: a file can state
		// any identifier and Team ID. `codesign --verify` alone checks that the signature is
		// valid, not who signed it. Confirming the publisher needs a requirement that names
		// them, such as -R='anchor apple generic and certificate leaf[subject.OU] = "TEAMID"'.
		table.TextColumn("signing_status", table.OptimizedColumn()),
		table.TextColumn("signing_id", table.OptimizedColumn()),
		table.TextColumn("team_id", table.OptimizedColumn()),
		// From the Go build information a Go binary embeds, read with debug/buildinfo and never
		// by running the binary: the main module's version as written, (devel) included, its
		// path and the toolchain, such as go1.27.5. version_source is go_buildinfo when it was
		// read and empty otherwise, so an empty version reads as not knowable without running
		// the binary.
		table.TextColumn("version", table.OptimizedColumn()),
		table.TextColumn("module_path", table.OptimizedColumn()),
		table.TextColumn("go_version", table.OptimizedColumn()),
		table.TextColumn("version_source", table.OptimizedColumn()),
		// The directory relative to the home, with forward slashes on every platform, such as
		// .local/bin or .nvm/versions/node/v22.11.0/bin, or the absolute path of the Homebrew
		// prefix's bin directory, such as /opt/homebrew/bin, for a row from there.
		table.TextColumn("directory", table.OptimizedColumn()),
		// Not OptimizedColumn: osquery 5.14 through 5.24.0 drops an optimized IN list when it
		// rescans the table (osquery#9230), so rows about a value the query names would be missing.
		table.TextColumn("user", table.IndexColumn()),
		// Matches the uid of core osquery's per-user tables, so `JOIN users USING (uid)` works.
		table.BigIntColumn("uid", table.OptimizedColumn()),
		// The whole SID on Windows, where uid is only its last part, and the uid on macOS and Linux.
		table.TextColumn("user_id", table.OptimizedColumn()),
		// The file's size in bytes and modification time in seconds since the epoch, NULL for a
		// link that was not followed.
		table.BigIntColumn("size", table.OptimizedColumn()),
		table.BigIntColumn("mtime", table.OptimizedColumn()),
		// The SHA-256 of the whole file, and on macOS the CDHash of a signed Mach-O: the first 20
		// bytes of the digest of the code directory the kernel chooses, as codesign -dvvv --arch
		// shows it for the slice this Mac runs.
		table.TextColumn("sha256", table.OptimizedColumn()),
		table.TextColumn("cdhash", table.OptimizedColumn()),
		// 1 when everything this table reports about the row's own file was read, 0 on a binary
		// row with a warning and on every diagnostic row.
		table.IntegerColumn("scan_complete", table.OptimizedColumn()),
		table.TextColumn("warning", table.OptimizedColumn()),
	}
}

// HomeToolchainBinariesGenerate generates the table's rows.
func HomeToolchainBinariesGenerate(ctx context.Context, queryContext table.QueryContext,
	socketPath string) ([]map[string]string, error) {
	prefix := homebrewPrefix(runtime.GOOS, currentHost())
	return generate(ctx, queryContext, utils.SocketClienter(socketPath), projectscan.DefaultSeams(),
		prefix)
}

// generate is HomeToolchainBinariesGenerate with the osquery client, the seams and the Homebrew
// prefix injected, so tests drive it through a mock and a temporary prefix. main.go registers
// the table through utils.RecoverPanics.
func generate(ctx context.Context, queryContext table.QueryContext,
	clienter utils.OsqueryClienter, seams projectscan.Seams, prefix string) ([]map[string]string,
	error) {
	userFilter, _ := projectscan.Filters(queryContext)
	names := utils.EqualityConstraints(queryContext, "name")
	// `name = ''` selects the diagnostic rows, which only a full scan produces.
	if _, wantsDiagnostics := names[""]; wantsDiagnostics {
		names = nil
	}
	query := newQueryState(names, seams, runtime.GOOS)
	query.prefix, query.users = prefix, userFilter
	found := query.scan(ctx, clienter)
	rows := make([]map[string]string, 0, len(found))
	for _, r := range found {
		rows = append(rows, publish(r))
	}
	return rows, nil
}

// scan lists the rows of every account the query asks about, keeping the roster it reads.
func (query *queryState) scan(ctx context.Context, clienter utils.OsqueryClienter) []row {
	return query.scanner().DiscoverAll(ctx, rosterRecorder{clienter, &query.roster}, query.users, nil)
}

// scanner is the scan of the homes, and of the Homebrew prefix where there is one. With no
// prefix SharedRows is left unset, so a cap or deadline spent after the homes does not report a
// prefix that was never going to be listed.
func (query *queryState) scanner() projectscan.Scanner[binaryEntry, struct{}, struct{}] {
	seams := query.seams
	scanner := projectscan.Scanner[binaryEntry, struct{}, struct{}]{
		MaxRows:        query.maxRows,
		MaxOutputBytes: query.maxOutputBytes,
		Seams:          func() projectscan.Seams { return seams },
		Publish:        publish,
		HomeRows:       query.homeRows,
	}
	if query.prefix != "" && query.goos != "windows" {
		scanner.SharedRows = query.prefixRows
	}
	return scanner
}

// maxRows bounds the binary rows one scan returns across every account, and maxOutputBytes
// their bytes. A home with every directory full without nvm contains about 35,000 entries, and real homes a few
// hundred, so the caps bind only on a host where users fill the directories on purpose.
const (
	maxRows        = 50000
	maxOutputBytes = 32 << 20
)

// binaryEntry is one binary row's own columns. The zero value, or one with only Directory set, is
// a diagnostic row.
type binaryEntry struct {
	Directory     string
	Name          string
	Type          string
	LinkTarget    string
	LinkStatus    string
	Format        string
	SigningStatus string
	SigningID     string
	TeamID        string
	Version       string
	ModulePath    string
	GoVersion     string
	VersionSource string
	// Stat is set when Size and Modified were read.
	Stat     bool
	Size     int64
	Modified int64
	SHA256   string
	CDHash   string
	// SigningValuesTooLong counts the identifier and Team ID the signature states that are longer
	// than pkg/machosig reads, which are then not reported.
	SigningValuesTooLong int
}

// Listed reports whether the entry describes a binary rather than a finding.
func (entry binaryEntry) Listed() bool { return entry.Name != "" }

// row is one binary, or one diagnostic, before publish converts it.
type row = projectscan.Row[binaryEntry, struct{}]

// The grammars a value passes before it is reported.
var (
	// fileName admits the names commands have: an ASCII letter, digit or underscore first, then
	// those, dots, dashes, plus signs, at signs, commas, equals signs and tildes. A space, a
	// separator and a control character are outside it, as is a hidden file's leading dot.
	fileName = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9._+@,=~-]{0,127}$`)
	// signingID admits the identifiers codesign and the linkers write: reverse-DNS names,
	// a.out, and a name with a hash suffix such as ruff-77fee548de33e81a.
	signingID = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._+-]{0,254}$`)
	teamID    = regexp.MustCompile(`^[A-Z0-9]{10}$`)
	sha256Hex = regexp.MustCompile(`^[0-9a-f]{64}$`)
	cdHashHex = regexp.MustCompile(`^[0-9a-f]{40}$`)
	directory = regexp.MustCompile(`^[A-Za-z0-9._/-]{1,128}$`)
	// moduleVersion admits a module version as the go command writes it: a semantic version
	// with a v, with any pre-release, pseudo-version or build suffix such as +incompatible or
	// +dirty, or (devel) for a binary built from a checkout.
	moduleVersion = regexp.MustCompile(`^(\(devel\)|v[0-9]{1,9}\.[0-9]{1,9}\.[0-9]{1,9}([-+][0-9A-Za-z.+-]{1,120})?)$`)
	// modulePath admits a module path: an ASCII letter or digit first, then those, dots,
	// dashes, underscores, tildes, plus signs and slashes, as golang.org/x/mod/module checks.
	modulePath = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._~+/-]{0,254}$`)
	// goToolchain admits a release toolchain, such as go1.27.5 or go1.28rc1, with the
	// non-default experiments it was built with, which the linker appends after a hyphen, as in
	// go1.27.5-X:arenas, or after a space when the version already has a hyphen
	// (cmd/link/internal/ld/main.go). A development toolchain's version, which has spaces and a
	// date, is outside it.
	goToolchain = regexp.MustCompile(`^go[0-9]{1,3}(\.[0-9]{1,3}){1,2}((rc|beta)[0-9]{1,3})?([- ]X:[A-Za-z0-9,]{1,64})?$`)
)

// maxLinkTargetLength bounds a link's text: macOS's PATH_MAX.
const maxLinkTargetLength = 1024

// validName reports whether a listed file name can be reported: one in its grammar that passes
// credentialFree.
func validName(name string) bool {
	return fileName.MatchString(name) && credentialFree(name)
}

// credentialFree is the credential check of every published value with a grammar but
// module_path: only a value redact.Secret leaves unchanged, so a value with a credential-named
// assignment, such as tool.--api-key=value, or with any of its credential formats, such as a
// bare sk- key, is not. The one exception is the gitlab-<word>- format in a value with no
// equals sign, which command names such as gitlab-ci-multi-runner-darwin-arm64, and the
// identifiers linkers derive from them, share: there gitlab- is read as gitlab_ before the
// check, so every other format still withholds the value. The underscore is a character a sk- key
// can contain and one that can come before a key, so sk-gitlab-<token> and gitlab-sk-<token> are
// still found. A value with an equals sign gets no
// exception, so tool.--api-key=gitlab-ci-<token> and tool.--api-key=sk-<token> are withheld.
func credentialFree(value string) bool {
	if redact.ContainsDistinctiveToken(value) {
		return false
	}
	checked := value
	if !strings.Contains(value, "=") {
		checked = strings.ReplaceAll(value, "gitlab-", "gitlab_")
	}
	return redact.Secret(checked) == checked
}

// checkValues drops each value of entry that fails its grammar or the credential check, and
// returns how many it dropped.
func checkValues(entry *binaryEntry) int {
	dropped := 0
	if entry.LinkTarget != "" && !validLinkTarget(entry.LinkTarget) {
		entry.LinkTarget = ""
		dropped++
	}
	if entry.SigningID != "" && !validSigningID(entry.SigningID) {
		entry.SigningID = ""
		dropped++
	}
	if entry.TeamID != "" && !teamID.MatchString(entry.TeamID) {
		entry.TeamID = ""
		dropped++
	}
	if entry.Version != "" && !validVersion(entry.Version) {
		entry.Version = ""
		dropped++
	}
	if entry.ModulePath != "" && !validModulePath(entry.ModulePath) {
		entry.ModulePath = ""
		dropped++
	}
	if entry.GoVersion != "" && !validGoVersion(entry.GoVersion) {
		entry.GoVersion = ""
		dropped++
	}
	dropped += entry.SigningValuesTooLong
	return dropped
}

func validSigningID(value string) bool {
	return signingID.MatchString(value) && credentialFree(value)
}

// validVersion also asks for a valid semantic version, as golang.org/x/mod/semver checks, since
// the go command writes only those: a tag, a pseudo-version, either with +dirty, or (devel). A
// version with a leading zero, such as v01.2.3, or an empty pre-release identifier, is not one.
// Go 1.24 toolchains before go.dev/issue/71971 wrote +incompatible+dirty, which semver refuses,
// for an uncommitted checkout of a +incompatible version, so that suffix is accepted on a valid
// +incompatible version.
func validVersion(value string) bool {
	if !moduleVersion.MatchString(value) || !credentialFree(value) {
		return false
	}
	incompatible, dirty := strings.CutSuffix(value, "+dirty")
	return value == "(devel)" || semver.IsValid(value) ||
		dirty && strings.HasSuffix(incompatible, "+incompatible") && semver.IsValid(incompatible)
}

// validModulePath leaves out redact.Secret. A module path has no assignment for it to find, and
// the formats it adds to ContainsDistinctiveToken, a bare sk- and gitlab-<word>-, are ones
// repository names such as sk-payments-service-client share. A path must also pass
// module.CheckImportPath, the check the go command makes on a main module's path, so a path
// with an empty element, such as example.com//tool, or an element ending in a dot, is dropped.
func validModulePath(value string) bool {
	return modulePath.MatchString(value) && !redact.ContainsDistinctiveToken(value) &&
		module.CheckImportPath(value) == nil
}

// validGoVersion checks the experiment list too, which a crafted binary can fill with anything
// its grammar admits.
func validGoVersion(value string) bool {
	return goToolchain.MatchString(value) && credentialFree(value)
}

// The closed sets of the type, link_status, format and signing_status columns.
var (
	allowedTypes           = map[string]struct{}{typeFile: {}, typeSymlink: {}}
	allowedLinkStatuses    = map[string]struct{}{linkFollowed: {}, linkNotFollowed: {}, linkDangling: {}}
	allowedFormats         = map[string]struct{}{formatMachO: {}, formatELF: {}, formatPE: {}, formatScript: {}, formatOther: {}}
	allowedSigningStatuses = map[string]struct{}{"unsigned": {}, "adhoc": {}, "linker_signed": {},
		"cms": {}, "malformed": {}}
	allowedVersionSources = map[string]struct{}{versionSourceGo: {}}
)

// publish converts a row to the strings osquery receives, checking each value again against its
// grammar or closed set, so its form is a fact at the point the row is reported.
func publish(r row) map[string]string {
	published := projectscan.PublishBase(r, warnSentences, nil)
	delete(published, "project_path")
	entry := r.Entry
	checked := func(value string, valid func(string) bool) string {
		if value != "" && valid(value) {
			return value
		}
		return ""
	}
	published["name"] = checked(entry.Name, validName)
	published["directory"] = checked(entry.Directory, func(value string) bool {
		return directory.MatchString(value) && credentialFree(value)
	})
	published["type"] = projectscan.ClosedValue(entry.Type, allowedTypes)
	published["link_target"] = checked(entry.LinkTarget, validLinkTarget)
	published["link_status"] = projectscan.ClosedValue(entry.LinkStatus, allowedLinkStatuses)
	published["format"] = projectscan.ClosedValue(entry.Format, allowedFormats)
	published["signing_status"] = projectscan.ClosedValue(entry.SigningStatus,
		allowedSigningStatuses)
	published["signing_id"] = checked(entry.SigningID, validSigningID)
	published["team_id"] = checked(entry.TeamID, teamID.MatchString)
	published["version"] = checked(entry.Version, validVersion)
	published["module_path"] = checked(entry.ModulePath, validModulePath)
	published["go_version"] = checked(entry.GoVersion, validGoVersion)
	published["version_source"] = projectscan.ClosedValue(entry.VersionSource,
		allowedVersionSources)
	published["sha256"] = checked(entry.SHA256, sha256Hex.MatchString)
	published["cdhash"] = checked(entry.CDHash, cdHashHex.MatchString)
	if entry.Stat {
		published["size"] = strconv.FormatInt(entry.Size, 10)
		published["mtime"] = strconv.FormatInt(entry.Modified, 10)
	}
	return published
}
