// Package home_toolchain_binaries implements the home_toolchain_binaries table: one row per
// command in the directories toolchain installers and version managers create in each home,
// such as ~/.local/bin, ~/go/bin, ~/.cargo/bin and the pyenv and nvm directories, and in the
// Homebrew prefix's bin directory for the account that owns each entry, with its
// SHA-256 and, on macOS, the CDHash, signature kind, signing identifier and Team ID its embedded
// code signature states.
//
// It answers which binary a command name in a user's configuration names, such as the
// command_basename of an mcp_servers row, and whether two computers have the same build of it.
// Nothing is executed: a binary's identity comes from reading its bytes, and its signature is
// parsed from the file rather than by running codesign, so it is not verified (see pkg/machosig).
//
// Credential handling. Every column has a value from a closed set, an integer, a hash in
// lowercase hex, the account's name and identifiers as osquery's users table reports them, or a
// value checked against a grammar and the credential check: the file name, the directory's nvm
// version, a symbolic link's text, the signing identifier and the Team ID. A value that fails is
// dropped and counted in the warning, never rewritten. A link's text is the one value written by
// hand with no grammar narrower than printable ASCII, because a user names their directories, so
// it is also dropped when redact.Secret would change it.
package home_toolchain_binaries

import (
	"context"
	"regexp"
	"runtime"
	"strconv"

	"github.com/osquery/osquery-go/plugin/table"

	"github.com/macadmins/osquery-extension/pkg/projectscan"
	"github.com/macadmins/osquery-extension/pkg/redact"
	"github.com/macadmins/osquery-extension/pkg/utils"
)

// HomeToolchainBinariesColumns returns the table schema, in the order the other inventory tables
// use: the binary and what its signature states, the directory and user it was found for, its
// size, time and hashes, and whether its row is complete.
func HomeToolchainBinariesColumns() []table.ColumnDefinition {
	return []table.ColumnDefinition{
		// The file name as listed, the command a user types. Indexed, because a `name =`
		// constraint, as a join from mcp_servers' command_basename makes, limits the files read.
		table.TextColumn("name", table.IndexColumn(), table.OptimizedColumn()),
		// file or symlink.
		table.TextColumn("type"),
		// For a symlink, the link's text as written, and followed, not_followed or dangling.
		// A link is followed one hop to a file inside the same home, and the remaining columns
		// then describe that file. Empty for a file.
		table.TextColumn("link_target"),
		table.TextColumn("link_status"),
		// mach_o, elf, pe, script (a #! line) or other, from the file's first bytes.
		table.TextColumn("format"),
		// macOS only, for a Mach-O: unsigned, adhoc, linker_signed, certificate or malformed,
		// with the code directory's identifier and, for certificate, its Team ID. Not verified:
		// a file can state any identifier and Team ID, and `codesign --verify` confirms them.
		table.TextColumn("signing_status"),
		table.TextColumn("signing_id"),
		table.TextColumn("team_id"),
		// The directory relative to the home, with forward slashes on every platform, such as
		// .local/bin or .nvm/versions/node/v22.11.0/bin, or the absolute path of the Homebrew
		// prefix's bin directory, such as /opt/homebrew/bin, for a row from there.
		table.TextColumn("directory"),
		table.TextColumn("user", table.IndexColumn(), table.OptimizedColumn()),
		// Matches the uid of core osquery's per-user tables, so `JOIN users USING (uid)` works.
		// OptimizedColumn alone keeps osquery from indexing it: the scan does not narrow by uid.
		table.BigIntColumn("uid", table.OptimizedColumn()),
		// The whole SID on Windows, where uid is only its last part, and the uid on macOS and Linux.
		table.TextColumn("user_id"),
		// The file's size in bytes and modification time in seconds since the epoch, NULL for a
		// link that was not followed.
		table.BigIntColumn("size"),
		table.BigIntColumn("mtime"),
		// The SHA-256 of the whole file, and on macOS the CDHash of a signed Mach-O: the first 20
		// bytes of the digest of the code directory the kernel chooses, as codesign -dvvv --arch
		// shows it for the slice this Mac runs.
		table.TextColumn("sha256"),
		table.TextColumn("cdhash"),
		// 1 when everything this table reports about the row's own file was read, 0 on a binary
		// row with a warning and on every diagnostic row.
		table.IntegerColumn("scan_complete"),
		table.TextColumn("warning"),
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
	query.prefix = prefix
	scanner := projectscan.Scanner[binaryEntry, struct{}, struct{}]{
		MaxRows:        maxRows,
		MaxOutputBytes: maxOutputBytes,
		Seams:          func() projectscan.Seams { return seams },
		Publish:        publish,
		HomeRows:       query.homeRows,
		SharedRows:     query.prefixRows,
	}
	found := scanner.DiscoverAll(ctx, clienter, userFilter, nil)
	rows := make([]map[string]string, 0, len(found))
	for _, r := range found {
		rows = append(rows, publish(r))
	}
	return rows, nil
}

// maxRows bounds the binary rows one query returns across every account, and maxOutputBytes
// their bytes. A home with every directory full contains about 20,000 entries, and real homes a few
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
)

// maxLinkTargetLength bounds a link's text: macOS's PATH_MAX.
const maxLinkTargetLength = 1024

// validName reports whether a listed file name can be reported.
func validName(name string) bool {
	return fileName.MatchString(name) && !redact.ContainsDistinctiveToken(name)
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
	dropped += entry.SigningValuesTooLong
	return dropped
}

func validSigningID(value string) bool {
	return signingID.MatchString(value) && !redact.ContainsDistinctiveToken(value)
}

// The closed sets of the type, link_status, format and signing_status columns.
var (
	allowedTypes           = map[string]struct{}{typeFile: {}, typeSymlink: {}}
	allowedLinkStatuses    = map[string]struct{}{linkFollowed: {}, linkNotFollowed: {}, linkDangling: {}}
	allowedFormats         = map[string]struct{}{formatMachO: {}, formatELF: {}, formatPE: {}, formatScript: {}, formatOther: {}}
	allowedSigningStatuses = map[string]struct{}{"unsigned": {}, "adhoc": {}, "linker_signed": {},
		"certificate": {}, "malformed": {}}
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
		return directory.MatchString(value) && !redact.ContainsDistinctiveToken(value)
	})
	published["type"] = projectscan.ClosedValue(entry.Type, allowedTypes)
	published["link_target"] = checked(entry.LinkTarget, validLinkTarget)
	published["link_status"] = projectscan.ClosedValue(entry.LinkStatus, allowedLinkStatuses)
	published["format"] = projectscan.ClosedValue(entry.Format, allowedFormats)
	published["signing_status"] = projectscan.ClosedValue(entry.SigningStatus,
		allowedSigningStatuses)
	published["signing_id"] = checked(entry.SigningID, validSigningID)
	published["team_id"] = checked(entry.TeamID, teamID.MatchString)
	published["sha256"] = checked(entry.SHA256, sha256Hex.MatchString)
	published["cdhash"] = checked(entry.CDHash, cdHashHex.MatchString)
	if entry.Stat {
		published["size"] = strconv.FormatInt(entry.Size, 10)
		published["mtime"] = strconv.FormatInt(entry.Modified, 10)
	}
	return published
}
