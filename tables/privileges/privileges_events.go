package privileges

import (
	"bytes"
	"context"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/macadmins/osquery-extension/pkg/redact"
	"github.com/macadmins/osquery-extension/pkg/utils"
	"github.com/micromdm/plist"
	"github.com/osquery/osquery-go/plugin/table"
)

// Per-attempt deadline for PrivilegesCLI, a safety net for a slow or
// unresponsive helper. Measured cold starts were mostly 2-5s and
// occasionally 13-14.5s, so 15s leaves headroom; one retry covers the
// rare unanswered attempt. Worst case 30s, well under osquery's 300s
// thrift_timeout.
const cliTimeout = 15 * time.Second

func PrivilegesEventsColumns() []table.ColumnDefinition {
	return []table.ColumnDefinition{
		// ADMIN_ADD / ADMIN_REMOVE for privilege changes, or one of CLONE,
		// CREATE, DELETE, RENAME, EXEC for the extension's tamper-protection
		// events on Privileges' own files and launchd jobs.
		table.TextColumn("event_type"),
		// privileges.id: the user or group whose membership changed; the
		// subject column says which. Empty for tamper-protection events.
		table.TextColumn("principal"),
		// "user" or "group" for privilege changes; the affected path for
		// tamper-protection events.
		table.TextColumn("subject"),
		table.TextColumn("executable"),
		table.TextColumn("signing_id"),
		table.TextColumn("team_id"),
		table.TextColumn("cdhash"),
		table.IntegerColumn("pid"),
		table.IntegerColumn("ppid"),
		// Effective uid/gid and audit uid of the acting process, from
		// esf.process.audit_token. -1 when the process has no audit session
		// (daemons). Named as in osquery's es_process_events.
		table.IntegerColumn("uid"),
		table.IntegerColumn("gid"),
		table.IntegerColumn("auid"),
		// pid of the responsible process (e.g. the terminal app behind a
		// shell), from esf.process.responsible_audit_token.
		table.IntegerColumn("responsible_pid"),
		table.IntegerColumn("is_platform_binary"),
		table.IntegerColumn("is_es_client"),
		// esf.process.start_time: the start time of the process that made
		// the change (not necessarily PrivilegesDaemon) — NOT the time of
		// the privilege change. The JSON stream carries no per-event
		// timestamp.
		table.TextColumn("process_start_time"),
		// Parameter column: WHERE last = '3h' maps to `--last 3h`.
		table.TextColumn("last", table.AdditionalColumn()),
	}
}

func PrivilegesEventsGenerate(ctx context.Context, queryContext table.QueryContext) ([]map[string]string, error) {
	// PrivilegesCLI writes all its output to stderr (with exit code 0), so a
	// combined stdout+stderr runner is required to capture it. The deadline
	// is a safety net for a slow or unresponsive helper; see cliTimeout.
	r := utils.NewCombinedRunnerWithTimeout(cliTimeout)
	return generateEvents(queryContext, r, utils.OSFileSystem{}, osHost)
}

// hostSeams reports the account the extension runs as and the account that owns the console,
// which decide how PrivilegesCLI is started, reads Privileges' Info.plist, and inspects a path
// without following a symlink.
type hostSeams struct {
	realUID    func() int
	consoleUID func() (uint32, error)
	readFile   func(path string) ([]byte, error)
	lstat      func(path string) (os.FileInfo, error)
}

var osHost = hostSeams{realUID: os.Getuid, consoleUID: consoleOwnerUID, readFile: readInfoPlist,
	lstat: os.Lstat}

// errNoConsoleUser starts the error returned when the extension runs as root, no user owns the
// console, and running PrivilegesCLI as nobody failed too.
var errNoConsoleUser = errors.New("privileges_events: no user is logged in at the console, " +
	"and PrivilegesCLI refuses to run as root")

// nobodyUser is the account PrivilegesCLI runs as when the extension runs as root and no user owns
// the console. macOS has it in its local directory with uid -2 (4294967294), and Privileges'
// helper checks a caller's code signature, not its uid or session.
const nobodyUser = "nobody"

// nobodyFailure is a failed run as nobody. Its text says that no user was at the console and that
// the run as nobody failed, and it unwraps to errNoConsoleUser and the run's own error.
type nobodyFailure struct {
	err error
}

func (failure nobodyFailure) Error() string {
	return errNoConsoleUser.Error() + ", so it was run as nobody, and that failed too: " +
		strings.TrimPrefix(failure.err.Error(), "privileges_events: ")
}

func (failure nobodyFailure) Unwrap() []error { return []error{errNoConsoleUser, failure.err} }

// errConsoleLookup prefixes the error returned when the owner of the console cannot be read.
var errConsoleLookup = errors.New("privileges_events: finding the console user")

// errUsageText is returned when PrivilegesCLI answers --history with its usage text.
var errUsageText = errors.New("privileges_events: PrivilegesCLI printed its usage text instead of " +
	"the history, as Privileges before 2.6.0 does")

// usageBanner starts the usage text PrivilegesCLI prints, the same in every version from 2.0
// through 2.6.0.
const usageBanner = "Usage: PrivilegesCLI "

// printedUsage reports whether output contains a line that starts with the usage banner.
func printedUsage(output []byte) bool {
	for _, line := range strings.Split(string(output), "\n") {
		if strings.HasPrefix(strings.TrimSpace(line), usageBanner) {
			return true
		}
	}
	return false
}

// helperFailurePrefix starts the line PrivilegesCLI prints when it cannot reach the Privileges
// helper. The CLI can print it and then not exit, so a timeout keeps the line.
const helperFailurePrefix = "Failed to access log entries"

// timeoutFailure describes two timeouts in a row. When the CLI printed the helper failure before
// it was stopped, the line is added, redacted and capped. The second attempt's output is searched
// first, then the first attempt's. Events it printed are left out.
func timeoutFailure(err error, outputs ...[]byte) error {
	for _, output := range outputs {
		for _, line := range strings.Split(string(output), "\n") {
			line = strings.TrimSpace(line)
			if strings.HasPrefix(line, helperFailurePrefix) {
				return fmt.Errorf("privileges_events: PrivilegesCLI: %w, after it printed: %s", err, capOutput(line))
			}
		}
	}
	return fmt.Errorf("privileges_events: PrivilegesCLI: %w", err)
}

// privilegesInstalled reports whether PrivilegesCLI or Privileges' Info.plist is there. Only
// both missing means Privileges is not installed. Any other error, such as a permission error,
// means the install could not be inspected, and is returned. Stat follows symlinks, so a path it
// reports missing goes to danglingSymlink, and a symlink whose target is missing, at the path or
// at any directory above it inside /Applications, is an error too.
func privilegesInstalled(fs utils.FileSystem, lstat func(path string) (os.FileInfo, error)) (bool, error) {
	installed := false
	for _, path := range []string{cliPath, infoPlistPath} {
		_, err := fs.Stat(path)
		if errors.Is(err, os.ErrNotExist) {
			err = danglingSymlink(path, fs, lstat)
		}
		switch {
		case err == nil:
			installed = true
		case !errors.Is(err, os.ErrNotExist):
			return false, fmt.Errorf("privileges_events: checking whether Privileges is installed: %w", err)
		}
	}
	return installed, nil
}

// danglingSymlink is called for a path that Stat reports missing. It finds the deepest entry on
// the way up to /Applications that lstat finds, and reports a symlink whose target is missing when
// that entry is a symlink that Stat still cannot follow.
func danglingSymlink(path string, fs utils.FileSystem, lstat func(path string) (os.FileInfo, error)) error {
	for entry := path; entry != applicationsDir && entry != filepath.Dir(entry); entry = filepath.Dir(entry) {
		info, err := lstat(entry)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return err
		}
		// The entry can have been put in place since Stat, so Stat is asked again. A file or
		// directory that is there, or a symlink Stat can follow, at the path is installed, and
		// above the path leaves the path itself missing.
		// Any error other than a missing entry, such as a permission error, means the entry could
		// not be inspected.
		_, statErr := fs.Stat(entry)
		if statErr != nil && !errors.Is(statErr, os.ErrNotExist) {
			return statErr
		}
		if info.Mode()&os.ModeSymlink == 0 || statErr == nil {
			if entry == path {
				return statErr
			}
			return os.ErrNotExist
		}
		return fmt.Errorf("%s is a symlink whose target is missing", entry)
	}
	return os.ErrNotExist
}

// applicationsDir is where danglingSymlink stops looking for a symlink above a Privileges path.
const applicationsDir = "/Applications"

// maxErrorOutput caps how much of PrivilegesCLI's output an error message quotes.
const maxErrorOutput = 1024

func generateEvents(queryContext table.QueryContext, r utils.Runner, fs utils.FileSystem,
	account hostSeams) ([]map[string]string, error) {
	last, lastGiven := "", false
	if constraintList, present := queryContext.Constraints["last"]; present {
		for _, constraint := range constraintList.Constraints {
			// osquery passes operators such as LIKE, GLOB, MATCH, REGEXP, != and IS on an
			// additional column, and SQLite filters the rows on them again. Rows carry only an =
			// value in last, so SQLite would drop every row, and such a constraint is refused
			// rather than answered with none. osquery keeps <, <=, > and >= on a text column, and
			// any constraint whose value is empty or NULL, from the extension.
			if constraint.Operator != table.OperatorEquals {
				return nil, errors.New("privileges_events: last takes only the = operator, such as last = '3h'")
			}
			// PrivilegesCLI ignores a --last value outside its grammar and lists the whole
			// history instead, so such a value is refused here rather than answered with every
			// event. An empty value is refused too, although osquery never passes one to an
			// extension, and every value is checked, because SQLite filters the rows on each one.
			if !validLast(constraint.Expression) {
				return nil, fmt.Errorf("privileges_events: last = %q is not a positive number of "+
					"minutes, or of hours or days with an h or d suffix, such as '15m', '3h' or '2d'",
					constraint.Expression)
			}
			last, lastGiven = constraint.Expression, true
		}
	}

	rows := []map[string]string{}

	// Privileges is not installed when neither its CLI nor its Info.plist is there, and the
	// table does not apply. Privileges 1.x keeps its CLI in Contents/Resources, so an app
	// without cliPath goes on to the version check, which refuses it, rather than reporting
	// zero rows.
	installed, err := privilegesInstalled(fs, account.lstat)
	if err != nil {
		return nil, err
	}
	if !installed {
		return rows, nil
	}
	if err := checkVersion(account.readFile); err != nil {
		return nil, err
	}

	// Deliberately not passing --privilege-changes-only: the system
	// extension only records events on Privileges' own protected paths, so
	// the CLONE / CREATE / DELETE / RENAME / EXEC lines are tamper attempts
	// against Privileges and are worth reporting alongside the ADMIN_* ones.
	// Filter on event_type in SQL if only privilege changes are wanted.
	args := []string{"--history", "--json"}
	if lastGiven {
		args = append(args, "--last", last)
	}

	// The console user is found for each attempt, so a retry never runs as a user who has logged
	// out since the first one.
	runAs := ""
	run := func() ([]byte, error) {
		name, cmdArgs, user, err := cliCommand(account, args)
		if err != nil {
			return nil, err
		}
		runAs = user
		return r.Runner.RunCmd(name, cmdArgs...)
	}

	// A timeout is retried once and then returned as an error. Any other
	// failure is returned with PrivilegesCLI's exit status and output, so a
	// failed run is never reported as an empty history.
	output, err := run()
	var firstOutput []byte
	if errors.Is(err, utils.ErrCommandTimeout) {
		// The helper occasionally does not answer an attempt; a fresh
		// attempt usually does, so retry once before giving up.
		firstOutput = output
		output, err = run()
	}
	if errors.Is(err, errConsoleLookup) {
		return nil, err
	}
	switch {
	case errors.Is(err, utils.ErrCommandTimeout):
		err = timeoutFailure(err, output, firstOutput)
	case err != nil:
		err = cliFailure(err, output, runAs)
	case printedUsage(output):
		// Privileges before 2.6.0 answers --history with its usage text and exit status 0. The
		// version check refuses it, but the app can be replaced after the check, so the usage
		// text is an error here too rather than an empty history.
		err = errUsageText
	}
	if err != nil && runAs == nobodyUser {
		return nil, nobodyFailure{err: err}
	}
	if err != nil {
		return nil, err
	}

	for _, event := range parseEvents(output) {
		rows = append(rows, map[string]string{
			"event_type":         event.Privileges.EventType,
			"principal":          event.Privileges.ID,
			"subject":            event.Privileges.Subject,
			"executable":         event.ESF.Process.Executable,
			"signing_id":         event.ESF.Process.SigningID,
			"team_id":            event.ESF.Process.TeamID,
			"cdhash":             event.ESF.Process.CDHash,
			"pid":                strconv.Itoa(event.ESF.Process.PID),
			"ppid":               strconv.Itoa(event.ESF.Process.PPID),
			"uid":                auditTokenField(event.ESF.Process.AuditToken, auditTokenEUID),
			"gid":                auditTokenField(event.ESF.Process.AuditToken, auditTokenEGID),
			"auid":               auditTokenField(event.ESF.Process.AuditToken, auditTokenAUID),
			"responsible_pid":    auditTokenField(event.ESF.Process.ResponsibleAuditToken, auditTokenPID),
			"is_platform_binary": boolToIntString(event.ESF.Process.IsPlatformBinary),
			"is_es_client":       boolToIntString(event.ESF.Process.IsESClient),
			"process_start_time": event.ESF.Process.StartTime,
			"last":               last,
		})
	}

	return rows, nil
}

// cliCommand returns the command that runs PrivilegesCLI with args, and the user sudo runs it as,
// empty for a direct run. PrivilegesCLI exits with status 3 when its real uid is 0, so as root it
// runs through sudo as the console user, or as nobody when root owns the console. The history it
// reads is system-wide, so any user's run returns the same events, whoever else has a session.
func cliCommand(account hostSeams, args []string) (string, []string, string, error) {
	if account.realUID() != 0 {
		return cliPath, args, "", nil
	}
	uid, err := account.consoleUID()
	if err != nil {
		return "", nil, "", fmt.Errorf("%w: %w", errConsoleLookup, err)
	}
	// sudo takes "#<uid>" as a user ID, so no account-name lookup is needed for the console user.
	// -n makes sudo fail rather than prompt.
	user := "#" + strconv.FormatUint(uint64(uid), 10)
	if uid == 0 {
		user = nobodyUser
	}
	sudoArgs := append([]string{"-n", "-u", user, cliPath}, args...)
	return sudoPath, sudoArgs, user, nil
}

// capOutput prepares output for an error message. The message reaches the query error, which
// Fleet stores, so credentials in it are redacted, before the cut, so a token that spans the cap
// leaves no fragment. Truncate cuts at a rune boundary, so the message stays valid UTF-8, and
// three bytes are kept for the "..." it adds, so the result is at most maxErrorOutput bytes.
func capOutput(output string) string {
	text := redact.String(strings.TrimSpace(output))
	if len(text) > maxErrorOutput {
		text = redact.Truncate(text, maxErrorOutput-len("..."))
	}
	return text
}

// cliFailure describes a PrivilegesCLI run that failed, with its exit status or, when it has none,
// the underlying cause, and its output, trimmed and capped. runAs is the user sudo was given, or
// empty for a direct run.
func cliFailure(err error, output []byte, runAs string) error {
	text := capOutput(string(output))
	// A process ended by a signal has exit code -1, and its cause names the signal instead.
	var exitErr interface{ ExitCode() int }
	if errors.As(err, &exitErr) && exitErr.ExitCode() >= 0 {
		// sudo exits with the status of the command it ran, and with 1 when it fails on its own,
		// such as a sudoers denial, whose message has no "sudo: " prefix. PrivilegesCLI's history
		// run exits only with 0, 3 or 8, so status 1 through sudo is sudo's own failure.
		if runAs != "" && exitErr.ExitCode() == 1 {
			return fmt.Errorf("privileges_events: sudo -u %s exited with status %d: %s", runAs, exitErr.ExitCode(), text)
		}
		return fmt.Errorf("privileges_events: PrivilegesCLI exited with status %d: %s", exitErr.ExitCode(), text)
	}
	// A CommandError's text is the output, so its cause is reported instead, and the output is
	// quoted only after the cap.
	cause := err
	var commandErr *utils.CommandError
	if errors.As(err, &commandErr) && commandErr.Err != nil {
		cause = commandErr.Err
	}
	if text == "" {
		return fmt.Errorf("privileges_events: running PrivilegesCLI: %w", cause)
	}
	return fmt.Errorf("privileges_events: running PrivilegesCLI: %w: %s", cause, text)
}

// validLast reports whether value matches PrivilegesCLI's --last grammar, ^([0-9]+)([mhd]?)$
// matched case-insensitively, with a number above zero. The CLI treats any other value as no
// time limit. The regex's $ also matches before a final line break, so the CLI accepts "1m\n",
// and this check refuses it: a line break in a constraint is a typing error. The CLI subtracts the
// number from the current date with NSCalendar, which narrows it to a signed 32-bit integer for
// ICU calendars such as the Japanese or Buddhist calendar, by wrapping it in macOS releases before
// swift-foundation c4308bea. A number past 32 bits could then give a start date in the future and
// an empty history, so such a number is refused: the CLI would not apply the window the row's
// last names.
func validLast(value string) bool {
	digits := strings.TrimRight(value, "mhdMHD")
	if len(value)-len(digits) > 1 || digits == "" {
		return false
	}
	nonZero := false
	for _, digit := range digits {
		if digit < '0' || digit > '9' {
			return false
		}
		if digit != '0' {
			nonZero = true
		}
	}
	if _, err := strconv.ParseInt(digits, 10, 32); err != nil {
		return false
	}
	return nonZero
}

// historyVersion is the first Privileges version whose CLI has --history.
var historyVersion = []int{2, 6, 0}

// checkVersion refuses a Privileges older than 2.6.0, whose CLI has no --history and answers it
// with its usage text and exit status 0, which would read as an empty history. An Info.plist that
// cannot be read, or has no version or one that is not a dotted number, is refused too.
func checkVersion(readFile func(path string) ([]byte, error)) error {
	data, err := readFile(infoPlistPath)
	if err != nil {
		return fmt.Errorf("privileges_events: reading Privileges' version from %s: %w", infoPlistPath, err)
	}
	var info struct {
		Version string `plist:"CFBundleShortVersionString"`
	}
	if err := decodeInfoPlist(data, &info); err != nil {
		// A decode error can quote the file's content, such as the bytes of a <data> value, so it
		// is redacted and capped like the CLI's output.
		return fmt.Errorf("privileges_events: reading Privileges' version from %s: %s", infoPlistPath,
			capOutput(err.Error()))
	}
	if info.Version == "" {
		return fmt.Errorf("privileges_events: %s has no CFBundleShortVersionString", infoPlistPath)
	}
	parts, ok := parseVersion(info.Version)
	if !ok {
		return fmt.Errorf("privileges_events: Privileges version %q in %s is not a dotted version number",
			redact.Truncate(redact.String(info.Version), 64), infoPlistPath)
	}
	if compareVersions(parts, historyVersion) < 0 {
		return fmt.Errorf("privileges_events: Privileges %s has no --history, which needs 2.6.0 or later", info.Version)
	}
	return nil
}

// decodeInfoPlist decodes an XML or binary plist into info. micromdm/plist's XML decoder stops at
// the end of the root element and keeps the last of several values inside <plist>, so an XML
// plist is checked with checkXMLPlist first.
func decodeInfoPlist(data []byte, info any) error {
	if !bytes.HasPrefix(data, []byte("bplist0")) {
		if err := checkXMLPlist(data); err != nil {
			return fmt.Errorf("malformed XML plist: %w", err)
		}
	}
	return plist.Unmarshal(data, info)
}

// checkXMLPlist requires well-formed XML with one root element and nothing but XML whitespace,
// comments and processing instructions outside it, and directives such as DOCTYPE only before it.
// A <plist> root must contain exactly one value, with only XML whitespace and comments around it,
// and no other <plist> below it.
func checkXMLPlist(data []byte) error {
	decoder := xml.NewDecoder(bytes.NewReader(data))
	depth, rootDone, rootIsPlist, plistValues := 0, false, false, 0
	for {
		start := decoder.InputOffset()
		token, err := decoder.Token()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return err
		}
		switch element := token.(type) {
		case xml.StartElement:
			if depth == 0 && rootDone {
				return errors.New("content after the end of the plist")
			}
			if depth == 0 {
				rootIsPlist = element.Name.Local == "plist"
			} else if element.Name.Local == "plist" {
				return errors.New("<plist> inside a plist")
			} else if depth == 1 && rootIsPlist {
				plistValues++
				if plistValues > 1 {
					return errors.New("<plist> has more than one value")
				}
			}
			depth++
		case xml.EndElement:
			depth--
			if depth == 0 {
				rootDone = true
				if rootIsPlist && plistValues == 0 {
					return errors.New("<plist> has no value")
				}
			}
		case xml.Directive:
			switch {
			case depth > 0:
				return errors.New("a directive inside the plist")
			case rootDone:
				return errors.New("content after the end of the plist")
			}
		case xml.CharData:
			// XML whitespace is space, tab, carriage return and line feed only, so a no-break
			// space is content. The raw bytes are checked, because the token has character
			// references and CDATA sections decoded.
			raw := data[start:decoder.InputOffset()]
			switch {
			case len(bytes.Trim(raw, " \t\r\n")) == 0:
			case depth == 0:
				return errors.New("content after the end of the plist")
			case depth == 1 && rootIsPlist:
				return errors.New("<plist> has more than one value")
			}
		}
	}
	if !rootDone {
		return errors.New("no root element")
	}
	return nil
}

// parseVersion splits a version such as 2.6 or 2.6.0 into its numbers. It accepts one to four
// parts of one to nine digits each.
func parseVersion(version string) ([]int, bool) {
	fields := strings.Split(version, ".")
	if len(fields) > 4 {
		return nil, false
	}
	parts := make([]int, 0, len(fields))
	for _, field := range fields {
		if field == "" || len(field) > 9 || strings.Trim(field, "0123456789") != "" {
			return nil, false
		}
		number, err := strconv.Atoi(field)
		if err != nil {
			return nil, false
		}
		parts = append(parts, number)
	}
	return parts, true
}

// compareVersions orders two parsed versions, with missing parts as zero.
func compareVersions(left, right []int) int {
	for index := 0; index < len(left) || index < len(right); index++ {
		leftPart, rightPart := 0, 0
		if index < len(left) {
			leftPart = left[index]
		}
		if index < len(right) {
			rightPart = right[index]
		}
		if leftPart != rightPart {
			if leftPart < rightPart {
				return -1
			}
			return 1
		}
	}
	return 0
}
