package privileges

import (
	"encoding/base64"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/macadmins/osquery-extension/pkg/redact"
	"github.com/macadmins/osquery-extension/pkg/utils"
	"github.com/osquery/osquery-go/plugin/table"
	"github.com/stretchr/testify/assert"
)

func eventsQueryContext(last string) table.QueryContext {
	constraints := map[string]table.ConstraintList{}
	if last != "" {
		constraints["last"] = table.ConstraintList{
			Constraints: []table.Constraint{
				{Operator: table.OperatorEquals, Expression: last},
			},
		}
	}
	return table.QueryContext{Constraints: constraints}
}

// userAccount is an extension running as an ordinary user, which runs PrivilegesCLI directly.
var userAccount = hostSeams{
	realUID:    func() int { return 501 },
	consoleUID: func() (uint32, error) { return 0, errors.New("console owner consulted") },
	readFile:   infoPlist("2.6.0"),
	lstat:      missingEntry,
}

// missingEntry is an lstat that finds nothing at any path.
func missingEntry(string) (os.FileInfo, error) { return nil, os.ErrNotExist }

// infoPlist returns a reader that gives an Info.plist with version as CFBundleShortVersionString.
func infoPlist(version string) func(string) ([]byte, error) {
	return func(path string) ([]byte, error) {
		if path != infoPlistPath {
			return nil, os.ErrNotExist
		}
		return []byte(`<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><dict><key>CFBundleIdentifier</key><string>corp.sap.privileges</string>` +
			`<key>CFBundleShortVersionString</key><string>` + version + `</string></dict></plist>`), nil
	}
}

// rootAccount is an extension running as root with consoleUID as the console owner.
func rootAccount(consoleUID uint32, consoleErr error) hostSeams {
	return hostSeams{
		realUID:    func() int { return 0 },
		consoleUID: func() (uint32, error) { return consoleUID, consoleErr },
		readFile:   infoPlist("2.6.0"),
		lstat:      missingEntry,
	}
}

const helperFailure = "Failed to access log entries: Error Domain=NSCocoaErrorDomain Code=4099"

// exitStatusError stands in for the *exec.ExitError a failed command returns.
type exitStatusError struct {
	code   int
	output string
}

func (statusErr exitStatusError) Error() string { return statusErr.output }

func (statusErr exitStatusError) ExitCode() int { return statusErr.code }

func TestPrivilegesEventsColumns(t *testing.T) {
	columns := PrivilegesEventsColumns()
	assert.Len(t, columns, 17)
	assert.Contains(t, columns, table.TextColumn("event_type"))
	assert.Contains(t, columns, table.TextColumn("principal"))
	assert.Contains(t, columns, table.TextColumn("subject"))
	assert.Contains(t, columns, table.TextColumn("executable"))
	assert.Contains(t, columns, table.TextColumn("signing_id"))
	assert.Contains(t, columns, table.TextColumn("team_id"))
	assert.Contains(t, columns, table.TextColumn("cdhash"))
	assert.Contains(t, columns, table.IntegerColumn("pid"))
	assert.Contains(t, columns, table.IntegerColumn("ppid"))
	assert.Contains(t, columns, table.IntegerColumn("uid"))
	assert.Contains(t, columns, table.IntegerColumn("gid"))
	assert.Contains(t, columns, table.IntegerColumn("auid"))
	assert.Contains(t, columns, table.IntegerColumn("responsible_pid"))
	assert.Contains(t, columns, table.IntegerColumn("is_platform_binary"))
	assert.Contains(t, columns, table.IntegerColumn("is_es_client"))
	assert.Contains(t, columns, table.TextColumn("process_start_time"))
	assert.Contains(t, columns, table.TextColumn("last", table.AdditionalColumn()))
}

func TestGenerateEventsFullHistory(t *testing.T) {
	runner := utils.Runner{Runner: utils.MultiMockCmdRunner{
		Commands: map[string]utils.MockCmdRunner{
			cliPath + " --history --json": {Output: validEventLine + "\n" + validEventLine + "\n"},
		},
	}}
	rows, err := generateEvents(eventsQueryContext(""), runner, utils.MockFileSystem{FileExists: true}, userAccount)
	assert.NoError(t, err)
	if !assert.Len(t, rows, 2) {
		return
	}
	assert.Equal(t, map[string]string{
		"event_type":         "ADMIN_ADD",
		"principal":          "henry",
		"subject":            "user",
		"executable":         "/Applications/Privileges.app/Contents/MacOS/PrivilegesDaemon",
		"signing_id":         "corp.sap.privileges.daemon",
		"team_id":            "7R5ZEU67FQ",
		"cdhash":             "330081dcbf4f3086cb71af1e1b0152be78fff23a",
		"pid":                "64557",
		"ppid":               "1",
		"uid":                "0",
		"gid":                "0",
		"auid":               "-1",
		"responsible_pid":    "64557",
		"is_platform_binary": "0",
		"is_es_client":       "0",
		"process_start_time": "2026-08-11T09:26:42Z",
		"last":               "",
	}, rows[0])
}

func TestGenerateEventsTamperEvent(t *testing.T) {
	// Tamper-protection events (CLONE, CREATE, DELETE, EXEC, RENAME) carry
	// the affected path in subject and have no principal. They must be
	// returned, not filtered out.
	runner := utils.Runner{Runner: utils.MultiMockCmdRunner{
		Commands: map[string]utils.MockCmdRunner{
			cliPath + " --history --json": {Output: tamperEventLine + "\n"},
		},
	}}
	rows, err := generateEvents(eventsQueryContext(""), runner, utils.MockFileSystem{FileExists: true}, userAccount)
	assert.NoError(t, err)
	if !assert.Len(t, rows, 1) {
		return
	}
	assert.Equal(t, "CLONE", rows[0]["event_type"])
	assert.Equal(t, "", rows[0]["principal"])
	assert.Equal(t, "/Applications/Privileges.app/Contents/Info.plist", rows[0]["subject"])
	assert.Equal(t, "/bin/cp", rows[0]["executable"])
	assert.Equal(t, "com.apple.cp", rows[0]["signing_id"])
	assert.Equal(t, "1", rows[0]["is_platform_binary"])
	assert.Equal(t, "2026-09-11T21:03:32Z", rows[0]["process_start_time"])
	assert.Equal(t, "501", rows[0]["uid"])
	assert.Equal(t, "20", rows[0]["gid"])
	assert.Equal(t, "501", rows[0]["auid"])
	assert.Equal(t, "21358", rows[0]["responsible_pid"], "the terminal that spawned cp")
}

func TestGenerateEventsLastConstraint(t *testing.T) {
	// Only the "--last 3h" invocation is registered: the test fails if the
	// constraint is not translated into CLI arguments.
	runner := utils.Runner{Runner: utils.MultiMockCmdRunner{
		Commands: map[string]utils.MockCmdRunner{
			cliPath + " --history --json --last 3h": {Output: validEventLine + "\n"},
		},
	}}
	rows, err := generateEvents(eventsQueryContext("3h"), runner, utils.MockFileSystem{FileExists: true}, userAccount)
	assert.NoError(t, err)
	if !assert.Len(t, rows, 1) {
		return
	}
	assert.Equal(t, "3h", rows[0]["last"])
}

func TestGenerateEventsNotInstalled(t *testing.T) {
	// The history command is registered with output that WOULD produce a row
	// if consulted, so this test fails if the installation check is removed
	// (MultiMockCmdRunner otherwise returns ("", nil) for unregistered
	// commands and would pass regardless of the guard).
	runner := utils.Runner{Runner: utils.MultiMockCmdRunner{
		Commands: map[string]utils.MockCmdRunner{
			cliPath + " --history --json": {Output: validEventLine + "\n", Err: nil},
		},
	}}
	rows, err := generateEvents(eventsQueryContext(""), runner, utils.MockFileSystem{FileExists: false}, userAccount)
	assert.NoError(t, err)
	assert.Empty(t, rows)
}

func TestGenerateEventsCLIFailure(t *testing.T) {
	// The helper connection failed: PrivilegesCLI prints why and exits 8.
	// The table returns the status and output rather than zero rows.
	runner := utils.Runner{Runner: utils.MultiMockCmdRunner{
		Commands: map[string]utils.MockCmdRunner{
			cliPath + " --history --json": {
				Output: helperFailure + "\n",
				Err:    exitStatusError{code: 8, output: helperFailure},
			},
		},
	}}
	rows, err := generateEvents(eventsQueryContext(""), runner, utils.MockFileSystem{FileExists: true}, userAccount)
	assert.EqualError(t, err, "privileges_events: PrivilegesCLI exited with status 8: "+helperFailure)
	assert.Nil(t, rows)
}

func TestGenerateEventsUsageTextIsAnError(t *testing.T) {
	// Privileges before 2.6.0 answers --history with its usage text on
	// stderr and exit status 0. The version check refuses such a version,
	// but the app can be replaced after the check, so the usage text is an
	// error too, never zero rows.
	usage := "\nUsage: PrivilegesCLI <arg>\n\n" +
		"  -a, --add [-n, --reason text]\n\n" +
		"           Adds the current user to the admin group.\n"
	runner := utils.Runner{Runner: utils.MultiMockCmdRunner{
		Commands: map[string]utils.MockCmdRunner{
			cliPath + " --history --json": {Output: usage},
		},
	}}
	rows, err := generateEvents(eventsQueryContext(""), runner, utils.MockFileSystem{FileExists: true}, userAccount)
	assert.EqualError(t, err, "privileges_events: PrivilegesCLI printed its usage text instead of the history, "+
		"as Privileges before 2.6.0 does")
	assert.Nil(t, rows)
}

func TestGenerateEventsUsageTextAfterTimeout(t *testing.T) {
	// The app is replaced with 2.5.3 while the first attempt times out.
	seq := &sequenceRunner{results: []utils.MockCmdRunner{
		{Err: fmt.Errorf("PrivilegesCLI: %w", utils.ErrCommandTimeout)},
		{Output: "\nUsage: PrivilegesCLI <arg>\n\n"},
	}}
	rows, err := generateEvents(eventsQueryContext(""), utils.Runner{Runner: seq}, utils.MockFileSystem{FileExists: true}, userAccount)
	assert.ErrorContains(t, err, "usage text")
	assert.Nil(t, rows)
}

func TestValidLastRejectsTrailingNewline(t *testing.T) {
	// SAP's regex end anchor would accept "1m\n". The table refuses it, as
	// its README says.
	assert.False(t, validLast("1m\n"))
}

// sequenceRunner returns one canned result per call, in order, and counts
// the calls, for exercising the retry-on-timeout path.
type sequenceRunner struct {
	results []utils.MockCmdRunner
	calls   int
	// users records each call's command and, for sudo, its -n -u argument.
	users []string
}

func (s *sequenceRunner) RunCmd(name string, arg ...string) ([]byte, error) {
	i := s.calls
	s.calls++
	user := name
	if name == sudoPath && len(arg) > 2 {
		user = strings.Join([]string{name, arg[0], arg[1], arg[2]}, " ")
	}
	s.users = append(s.users, user)
	if i >= len(s.results) {
		return nil, fmt.Errorf("unexpected call %d", i+1)
	}
	return s.results[i].RunCmd(name, arg...)
}

func (s *sequenceRunner) RunCmdWithStdin(name string, stdin string, arg ...string) ([]byte, error) {
	return s.RunCmd(name, arg...)
}

func TestGenerateEventsRetriesOnceAfterTimeout(t *testing.T) {
	// A stall means the helper never came up; the next attempt normally
	// answers within seconds, so one retry turns a stall into a delay.
	seq := &sequenceRunner{results: []utils.MockCmdRunner{
		{Err: fmt.Errorf("PrivilegesCLI: %w", utils.ErrCommandTimeout)},
		{Output: validEventLine + "\n"},
	}}
	rows, err := generateEvents(eventsQueryContext(""), utils.Runner{Runner: seq}, utils.MockFileSystem{FileExists: true}, userAccount)
	assert.NoError(t, err)
	assert.Len(t, rows, 1)
	assert.Equal(t, 2, seq.calls)
}

func TestGenerateEventsGivesUpAfterSecondTimeout(t *testing.T) {
	seq := &sequenceRunner{results: []utils.MockCmdRunner{
		{Err: fmt.Errorf("PrivilegesCLI: %w", utils.ErrCommandTimeout)},
		{Err: fmt.Errorf("PrivilegesCLI: %w", utils.ErrCommandTimeout)},
	}}
	rows, err := generateEvents(eventsQueryContext(""), utils.Runner{Runner: seq}, utils.MockFileSystem{FileExists: true}, userAccount)
	assert.ErrorIs(t, err, utils.ErrCommandTimeout)
	assert.Nil(t, rows)
	assert.Equal(t, 2, seq.calls, "exactly one retry")
}

func TestGenerateEventsNoRetryOnOtherErrors(t *testing.T) {
	// A failure other than a timeout is returned at once, not retried.
	seq := &sequenceRunner{results: []utils.MockCmdRunner{
		{Err: assert.AnError},
		{Output: validEventLine + "\n"},
	}}
	rows, err := generateEvents(eventsQueryContext(""), utils.Runner{Runner: seq}, utils.MockFileSystem{FileExists: true}, userAccount)
	assert.ErrorIs(t, err, assert.AnError)
	assert.Nil(t, rows)
	assert.Equal(t, 1, seq.calls)
}

func TestGenerateEventsCLITimeout(t *testing.T) {
	// A timeout is transient and worth surfacing, unlike the other CLI
	// failure modes, so it is returned as an error (osquery logs it) rather
	// than silently yielding zero rows.
	runner := utils.Runner{Runner: utils.MultiMockCmdRunner{
		Commands: map[string]utils.MockCmdRunner{
			cliPath + " --history --json": {Output: "", Err: fmt.Errorf("PrivilegesCLI: %w", utils.ErrCommandTimeout)},
		},
	}}
	rows, err := generateEvents(eventsQueryContext(""), runner, utils.MockFileSystem{FileExists: true}, userAccount)
	assert.ErrorIs(t, err, utils.ErrCommandTimeout)
	assert.Nil(t, rows)
}

func TestGenerateEventsEmptyOutput(t *testing.T) {
	runner := utils.Runner{Runner: utils.MultiMockCmdRunner{
		Commands: map[string]utils.MockCmdRunner{
			cliPath + " --history --json": {Output: ""},
		},
	}}
	rows, err := generateEvents(eventsQueryContext(""), runner, utils.MockFileSystem{FileExists: true}, userAccount)
	assert.NoError(t, err)
	assert.Empty(t, rows)
}

func TestGenerateEventsAsRootRunsAsConsoleUser(t *testing.T) {
	// Only the sudo invocation is registered: running PrivilegesCLI directly
	// as root returns nothing here and the test fails.
	runner := utils.Runner{Runner: utils.MultiMockCmdRunner{
		Commands: map[string]utils.MockCmdRunner{
			sudoPath + " -n -u #501 " + cliPath + " --history --json --last 2d": {Output: validEventLine + "\n"},
		},
	}}
	rows, err := generateEvents(eventsQueryContext("2d"), runner, utils.MockFileSystem{FileExists: true}, rootAccount(501, nil))
	assert.NoError(t, err)
	if assert.Len(t, rows, 1) {
		assert.Equal(t, "ADMIN_ADD", rows[0]["event_type"])
	}
}

func TestGenerateEventsRootRefused(t *testing.T) {
	// PrivilegesCLI prints its refusal and exits 3 when its real uid is 0.
	// The table returns the status and the refusal rather than zero rows.
	refusal := "You cannot run this application as root!"
	runner := utils.Runner{Runner: utils.MultiMockCmdRunner{
		Commands: map[string]utils.MockCmdRunner{
			sudoPath + " -n -u #501 " + cliPath + " --history --json": {
				Output: refusal + "\n",
				Err:    exitStatusError{code: 3, output: refusal},
			},
		},
	}}
	rows, err := generateEvents(eventsQueryContext(""), runner, utils.MockFileSystem{FileExists: true}, rootAccount(501, nil))
	assert.EqualError(t, err, "privileges_events: PrivilegesCLI exited with status 3: "+refusal)
	assert.Nil(t, rows)
}

func TestGenerateEventsNoConsoleUserRunsAsNobody(t *testing.T) {
	// root owns the console at the login window. Only the run as nobody is
	// registered, so the test fails if the table gives up or runs as root.
	runner := utils.Runner{Runner: utils.MultiMockCmdRunner{
		Commands: map[string]utils.MockCmdRunner{
			sudoPath + " -n -u nobody " + cliPath + " --history --json --last 2d": {Output: validEventLine + "\n"},
		},
	}}
	rows, err := generateEvents(eventsQueryContext("2d"), runner, utils.MockFileSystem{FileExists: true}, rootAccount(0, nil))
	assert.NoError(t, err)
	if assert.Len(t, rows, 1) {
		assert.Equal(t, "ADMIN_ADD", rows[0]["event_type"])
	}
}

func TestGenerateEventsNobodyFailsToo(t *testing.T) {
	// The error says both that nobody was at the console and that the run
	// as nobody failed, with that run's status and output.
	runner := utils.Runner{Runner: utils.MultiMockCmdRunner{
		Commands: map[string]utils.MockCmdRunner{
			sudoPath + " -n -u nobody " + cliPath + " --history --json": {
				Output: helperFailure + "\n",
				Err:    exitStatusError{code: 8, output: helperFailure},
			},
		},
	}}
	rows, err := generateEvents(eventsQueryContext(""), runner, utils.MockFileSystem{FileExists: true}, rootAccount(0, nil))
	assert.Nil(t, rows)
	assert.ErrorIs(t, err, errNoConsoleUser)
	assert.EqualError(t, err, "privileges_events: no user is logged in at the console, and PrivilegesCLI "+
		"refuses to run as root, so it was run as nobody, and that failed too: "+
		"PrivilegesCLI exited with status 8: "+helperFailure)
}

func TestGenerateEventsNobodySudoFailure(t *testing.T) {
	runner := utils.Runner{Runner: utils.MultiMockCmdRunner{
		Commands: map[string]utils.MockCmdRunner{
			sudoPath + " -n -u nobody " + cliPath + " --history --json": {
				Output: "sudo: unknown user nobody\n",
				Err:    exitStatusError{code: 1, output: "sudo: unknown user nobody"},
			},
		},
	}}
	_, err := generateEvents(eventsQueryContext(""), runner, utils.MockFileSystem{FileExists: true}, rootAccount(0, nil))
	assert.ErrorIs(t, err, errNoConsoleUser)
	assert.EqualError(t, err, "privileges_events: no user is logged in at the console, and PrivilegesCLI "+
		"refuses to run as root, so it was run as nobody, and that failed too: "+
		"sudo -u nobody exited with status 1: sudo: unknown user nobody")
}

func TestGenerateEventsNobodyTimesOutTwice(t *testing.T) {
	seq := &sequenceRunner{results: []utils.MockCmdRunner{
		{Err: fmt.Errorf("%s: %w", sudoPath, utils.ErrCommandTimeout)},
		{Err: fmt.Errorf("%s: %w", sudoPath, utils.ErrCommandTimeout)},
	}}
	_, err := generateEvents(eventsQueryContext(""), utils.Runner{Runner: seq}, utils.MockFileSystem{FileExists: true}, rootAccount(0, nil))
	assert.ErrorIs(t, err, errNoConsoleUser)
	assert.ErrorIs(t, err, utils.ErrCommandTimeout)
	assert.Contains(t, err.Error(), "so it was run as nobody, and that failed too: PrivilegesCLI: ")
	assert.Equal(t, []string{sudoPath + " -n -u nobody", sudoPath + " -n -u nobody"}, seq.users)
}

func TestGenerateEventsConsoleLookupFails(t *testing.T) {
	seq := &sequenceRunner{}
	rows, err := generateEvents(eventsQueryContext(""), utils.Runner{Runner: seq},
		utils.MockFileSystem{FileExists: true}, rootAccount(0, os.ErrNotExist))
	assert.ErrorIs(t, err, os.ErrNotExist)
	assert.Nil(t, rows)
	assert.Equal(t, 0, seq.calls)
}

func TestGenerateEventsNotInstalledAsRootWithoutConsoleUser(t *testing.T) {
	// A Mac without Privileges has no rows to report, logged in or not.
	rows, err := generateEvents(eventsQueryContext(""), utils.Runner{Runner: &sequenceRunner{}},
		utils.MockFileSystem{FileExists: false}, rootAccount(0, nil))
	assert.NoError(t, err)
	assert.Empty(t, rows)
}

func TestGenerateEventsCLIErrorWithoutExitStatus(t *testing.T) {
	// sudo or the CLI could not be started at all.
	runner := utils.Runner{Runner: utils.MultiMockCmdRunner{
		Commands: map[string]utils.MockCmdRunner{
			cliPath + " --history --json": {Err: os.ErrPermission},
		},
	}}
	rows, err := generateEvents(eventsQueryContext(""), runner, utils.MockFileSystem{FileExists: true}, userAccount)
	assert.ErrorIs(t, err, os.ErrPermission)
	assert.Nil(t, rows)
}

func TestGenerateEventsCLIFailureOutputCapped(t *testing.T) {
	long := strings.Repeat("x", maxErrorOutput+100)
	runner := utils.Runner{Runner: utils.MultiMockCmdRunner{
		Commands: map[string]utils.MockCmdRunner{
			cliPath + " --history --json": {Output: long, Err: exitStatusError{code: 1, output: long}},
		},
	}}
	_, err := generateEvents(eventsQueryContext(""), runner, utils.MockFileSystem{FileExists: true}, userAccount)
	assert.EqualError(t, err, "privileges_events: PrivilegesCLI exited with status 1: "+long[:maxErrorOutput-3]+"...")
}

func TestGenerateEventsInvalidLast(t *testing.T) {
	// The CLI would list the whole history for these, so the table refuses
	// them without running it.
	for _, last := range []string{"0", "0h", "3x", "h", "3hh", "-3h", "3 h", "--add"} {
		seq := &sequenceRunner{}
		rows, err := generateEvents(eventsQueryContext(last), utils.Runner{Runner: seq}, utils.MockFileSystem{FileExists: true}, userAccount)
		assert.Error(t, err, last)
		assert.Nil(t, rows, last)
		assert.Equal(t, 0, seq.calls, last)
	}
}

func TestValidLast(t *testing.T) {
	for _, last := range []string{"15", "15m", "3h", "2d", "2D", "007m", "2147483647", "0002147483647d"} {
		assert.True(t, validLast(last), last)
	}
	// NSCalendar narrows a number past 32 bits for ICU calendars, so the CLI
	// would not apply the window the row names.
	for _, last := range []string{"", "0", "00m", "m", "3hd", "1.5h", "3w", "３h", "2147483648", "4294967296m",
		"9223372036854775807", "99999999999999999999h"} {
		assert.False(t, validLast(last), last)
	}
}

// stderrRunner runs a shell script in place of whatever command it is given, through the
// combined runner PrivilegesEventsGenerate uses, so the script's stderr and exit status reach
// generateEvents as PrivilegesCLI's would.
type stderrRunner struct {
	script string
}

func (runner stderrRunner) RunCmd(name string, arg ...string) ([]byte, error) {
	return utils.NewCombinedRunnerWithTimeout(cliTimeout).Runner.RunCmd("/bin/sh", runner.script)
}

func (runner stderrRunner) RunCmdWithStdin(name string, stdin string, arg ...string) ([]byte, error) {
	return runner.RunCmd(name, arg...)
}

func writeScript(t *testing.T, body string) string {
	t.Helper()
	script := filepath.Join(t.TempDir(), "PrivilegesCLI.sh")
	if err := os.WriteFile(script, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return script
}

func TestGenerateEventsReadsEventsFromStderr(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("needs /bin/sh")
	}
	script := writeScript(t, "printf '%s\\n' '"+validEventLine+"' '"+tamperEventLine+"' 1>&2\n")
	rows, err := generateEvents(eventsQueryContext(""), utils.Runner{Runner: stderrRunner{script: script}},
		utils.MockFileSystem{FileExists: true}, userAccount)
	assert.NoError(t, err)
	if assert.Len(t, rows, 2) {
		assert.Equal(t, "ADMIN_ADD", rows[0]["event_type"])
		assert.Equal(t, "CLONE", rows[1]["event_type"])
	}
}

func TestGenerateEventsReportsStderrAndExitStatus(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("needs /bin/sh")
	}
	script := writeScript(t, "echo 'You cannot run this application as root!' 1>&2\nexit 3\n")
	rows, err := generateEvents(eventsQueryContext(""), utils.Runner{Runner: stderrRunner{script: script}},
		utils.MockFileSystem{FileExists: true}, userAccount)
	assert.EqualError(t, err, "privileges_events: PrivilegesCLI exited with status 3: You cannot run this application as root!")
	assert.Nil(t, rows)
}

func TestGenerateEventsRetryFindsConsoleUserAgain(t *testing.T) {
	// The console user logs out while the first attempt times out. The retry
	// runs as nobody, not as the user who left.
	consoleUIDs := []uint32{501, 0}
	account := hostSeams{
		readFile: infoPlist("2.6.0"),
		lstat:    missingEntry,
		realUID:  func() int { return 0 },
		consoleUID: func() (uint32, error) {
			uid := consoleUIDs[0]
			consoleUIDs = consoleUIDs[1:]
			return uid, nil
		},
	}
	seq := &sequenceRunner{results: []utils.MockCmdRunner{
		{Err: fmt.Errorf("PrivilegesCLI: %w", utils.ErrCommandTimeout)},
		{Output: validEventLine + "\n"},
	}}
	rows, err := generateEvents(eventsQueryContext(""), utils.Runner{Runner: seq}, utils.MockFileSystem{FileExists: true}, account)
	assert.NoError(t, err)
	assert.Len(t, rows, 1)
	assert.Equal(t, []string{sudoPath + " -n -u #501", sudoPath + " -n -u nobody"}, seq.users)
}

func TestGenerateEventsEmptyLastRefused(t *testing.T) {
	// WHERE last = '' is a constraint, not its absence, and the CLI would
	// read the whole history without --last.
	queryContext := table.QueryContext{Constraints: map[string]table.ConstraintList{
		"last": {Constraints: []table.Constraint{{Operator: table.OperatorEquals, Expression: ""}}},
	}}
	seq := &sequenceRunner{results: []utils.MockCmdRunner{{Output: validEventLine + "\n"}}}
	rows, err := generateEvents(queryContext, utils.Runner{Runner: seq}, utils.MockFileSystem{FileExists: true}, userAccount)
	assert.Error(t, err)
	assert.Nil(t, rows)
	assert.Equal(t, 0, seq.calls)
}

func TestGenerateEventsFailureWithoutExitStatusKeepsCauseAndCap(t *testing.T) {
	// A command that could not start, or that exited while a grandchild kept
	// the output pipe open, has no exit status. The error names the cause
	// and quotes at most maxErrorOutput bytes.
	long := strings.Repeat("y", 2*maxErrorOutput)
	for _, test := range []struct {
		output string
		cause  error
		want   string
	}{
		{"", os.ErrNotExist, "privileges_events: running PrivilegesCLI: " + os.ErrNotExist.Error()},
		{long, os.ErrDeadlineExceeded, "privileges_events: running PrivilegesCLI: " +
			os.ErrDeadlineExceeded.Error() + ": " + long[:maxErrorOutput-3] + "..."},
	} {
		runner := utils.Runner{Runner: utils.MultiMockCmdRunner{
			Commands: map[string]utils.MockCmdRunner{
				cliPath + " --history --json": {
					Output: test.output,
					Err:    &utils.CommandError{Output: test.output, Err: test.cause},
				},
			},
		}}
		_, err := generateEvents(eventsQueryContext(""), runner, utils.MockFileSystem{FileExists: true}, userAccount)
		assert.EqualError(t, err, test.want)
		assert.ErrorIs(t, err, test.cause)
	}
}

// missingRunner runs a path that does not exist through the combined runner
// PrivilegesEventsGenerate uses, as when PrivilegesCLI is removed after the
// installation check.
type missingRunner struct {
	path string
}

func (runner missingRunner) RunCmd(name string, arg ...string) ([]byte, error) {
	return utils.NewCombinedRunnerWithTimeout(cliTimeout).Runner.RunCmd(runner.path, arg...)
}

func (runner missingRunner) RunCmdWithStdin(name string, stdin string, arg ...string) ([]byte, error) {
	return runner.RunCmd(name, arg...)
}

func TestGenerateEventsStartupFailureThroughCombinedRunner(t *testing.T) {
	// The name has an extension because on Windows, os/exec looks up an extensionless path with
	// PATHEXT and reports exec.ErrNotFound rather than os.ErrNotExist when nothing matches.
	missing := filepath.Join(t.TempDir(), "PrivilegesCLI.exe")
	rows, err := generateEvents(eventsQueryContext(""), utils.Runner{Runner: missingRunner{path: missing}},
		utils.MockFileSystem{FileExists: true}, userAccount)
	assert.Nil(t, rows)
	assert.ErrorIs(t, err, os.ErrNotExist)
	if assert.Error(t, err) {
		assert.Contains(t, err.Error(), "privileges_events: running PrivilegesCLI: ")
		assert.Contains(t, err.Error(), missing)
		assert.NotEqual(t, "privileges_events: running PrivilegesCLI: ", err.Error())
	}
}

func TestGenerateEventsSudoFailureNamesSudo(t *testing.T) {
	// sudo's own failures start with "sudo: " and exit 1. They are not
	// PrivilegesCLI's exit status.
	for _, output := range []string{"sudo: unknown user #4294967294", "sudo: a password is required"} {
		runner := utils.Runner{Runner: utils.MultiMockCmdRunner{
			Commands: map[string]utils.MockCmdRunner{
				sudoPath + " -n -u #501 " + cliPath + " --history --json": {
					Output: output + "\n",
					Err:    exitStatusError{code: 1, output: output},
				},
			},
		}}
		_, err := generateEvents(eventsQueryContext(""), runner, utils.MockFileSystem{FileExists: true}, rootAccount(501, nil))
		assert.EqualError(t, err, "privileges_events: sudo -u #501 exited with status 1: "+output)
	}
}

func TestGenerateEventsEveryLastValueChecked(t *testing.T) {
	// SQLite filters rows on every equality, so a refused value must not be
	// hidden by a later valid one.
	for _, values := range [][]string{{"bad", ""}, {"bad", "3h"}, {"3h", "bad"}} {
		constraints := []table.Constraint{}
		for _, value := range values {
			constraints = append(constraints, table.Constraint{Operator: table.OperatorEquals, Expression: value})
		}
		queryContext := table.QueryContext{Constraints: map[string]table.ConstraintList{"last": {Constraints: constraints}}}
		seq := &sequenceRunner{}
		_, err := generateEvents(queryContext, utils.Runner{Runner: seq}, utils.MockFileSystem{FileExists: true}, userAccount)
		assert.ErrorContains(t, err, `last = "bad"`, values)
		assert.Equal(t, 0, seq.calls, values)
	}
}

func TestGenerateEventsNonEqualsLastRefused(t *testing.T) {
	// osquery 5.24.1 passes these operators on last with a non-empty value,
	// and SQLite filters the rows on them again, so rows without that last
	// would all be dropped. 68, 69 and 72 are SQLite's !=, IS NOT and IS.
	operators := []table.Operator{table.OperatorLike, table.OperatorGlob, table.OperatorMatch,
		table.OperatorRegexp, table.Operator(68), table.Operator(69), table.Operator(72)}
	for _, operator := range operators {
		queryContext := table.QueryContext{Constraints: map[string]table.ConstraintList{
			"last": {Constraints: []table.Constraint{{Operator: operator, Expression: "1d"}}},
		}}
		seq := &sequenceRunner{results: []utils.MockCmdRunner{{Output: validEventLine + "\n"}}}
		rows, err := generateEvents(queryContext, utils.Runner{Runner: seq}, utils.MockFileSystem{FileExists: true}, userAccount)
		assert.EqualError(t, err, "privileges_events: last takes only the = operator, such as last = '3h'", operator)
		assert.Nil(t, rows, operator)
		assert.Equal(t, 0, seq.calls, operator)
	}
}

func TestGenerateEventsWaitDelayKeepsCauseAndCap(t *testing.T) {
	long := strings.Repeat("z", 2000)
	runner := utils.Runner{Runner: utils.MultiMockCmdRunner{
		Commands: map[string]utils.MockCmdRunner{
			cliPath + " --history --json": {Output: long, Err: &utils.CommandError{Output: long, Err: exec.ErrWaitDelay}},
		},
	}}
	_, err := generateEvents(eventsQueryContext(""), runner, utils.MockFileSystem{FileExists: true}, userAccount)
	assert.ErrorIs(t, err, exec.ErrWaitDelay)
	assert.EqualError(t, err, "privileges_events: running PrivilegesCLI: "+exec.ErrWaitDelay.Error()+": "+long[:maxErrorOutput-3]+"...")
}

func TestGenerateEventsSignalNamedNotStatusMinusOne(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("needs /bin/sh")
	}
	script := writeScript(t, "echo partial 1>&2\nkill -KILL $$\n")
	_, err := generateEvents(eventsQueryContext(""), utils.Runner{Runner: stderrRunner{script: script}},
		utils.MockFileSystem{FileExists: true}, userAccount)
	assert.EqualError(t, err, "privileges_events: running PrivilegesCLI: signal: killed: partial")
}

func TestCliFailureCapKeepsUTF8Valid(t *testing.T) {
	// The euro sign spans the cut, three bytes before the cap.
	text := strings.Repeat("a", maxErrorOutput-4) + "€" + "bb"
	err := cliFailure(exitStatusError{code: 1, output: text}, []byte(text), "")
	assert.True(t, utf8.ValidString(err.Error()))
	assert.Equal(t, "privileges_events: PrivilegesCLI exited with status 1: "+strings.Repeat("a", maxErrorOutput-4)+"...", err.Error())
}

func TestCliFailureQuotesAtMostMaxErrorOutput(t *testing.T) {
	prefix := "privileges_events: PrivilegesCLI exited with status 1: "
	for _, size := range []int{maxErrorOutput, maxErrorOutput + 1, 3 * maxErrorOutput} {
		text := strings.Repeat("x", size)
		err := cliFailure(exitStatusError{code: 1, output: text}, []byte(text), "")
		quoted := strings.TrimPrefix(err.Error(), prefix)
		assert.LessOrEqual(t, len(quoted), maxErrorOutput, size)
		if size == maxErrorOutput {
			assert.Equal(t, text, quoted)
		}
	}
}

func TestGenerateEventsVersionCheck(t *testing.T) {
	for _, test := range []struct {
		name     string
		readFile func(string) ([]byte, error)
		wantErr  string
	}{
		{"2.5.3 is too old", infoPlist("2.5.3"),
			"privileges_events: Privileges 2.5.3 has no --history, which needs 2.6.0 or later"},
		{"1.5.4 is too old", infoPlist("1.5.4"),
			"privileges_events: Privileges 1.5.4 has no --history, which needs 2.6.0 or later"},
		{"2.6.0 has history", infoPlist("2.6.0"), ""},
		{"2.6 has history", infoPlist("2.6"), ""},
		{"2.10.1 has history", infoPlist("2.10.1"), ""},
		{"3.0 has history", infoPlist("3.0"), ""},
		{"missing plist", func(string) ([]byte, error) { return nil, os.ErrNotExist },
			"privileges_events: reading Privileges' version from " + infoPlistPath + ": " + os.ErrNotExist.Error()},
		{"not a plist", func(string) ([]byte, error) { return []byte("not a plist"), nil },
			"privileges_events: reading Privileges' version from " + infoPlistPath + ": "},
		{"no version key", func(string) ([]byte, error) {
			return []byte(`<?xml version="1.0" encoding="UTF-8"?><plist version="1.0"><dict></dict></plist>`), nil
		}, "privileges_events: " + infoPlistPath + " has no CFBundleShortVersionString"},
		{"malformed version", infoPlist("2.6.0b1"),
			`privileges_events: Privileges version "2.6.0b1" in ` + infoPlistPath + " is not a dotted version number"},
		{"empty part", infoPlist("2..6"),
			`privileges_events: Privileges version "2..6" in ` + infoPlistPath + " is not a dotted version number"},
	} {
		t.Run(test.name, func(t *testing.T) {
			account := userAccount
			account.readFile = test.readFile
			runner := utils.Runner{Runner: utils.MultiMockCmdRunner{
				Commands: map[string]utils.MockCmdRunner{
					cliPath + " --history --json": {Output: validEventLine + "\n"},
				},
			}}
			rows, err := generateEvents(eventsQueryContext(""), runner, utils.MockFileSystem{FileExists: true}, account)
			if test.wantErr == "" {
				assert.NoError(t, err)
				assert.Len(t, rows, 1)
				return
			}
			assert.Nil(t, rows)
			if assert.Error(t, err) {
				assert.True(t, strings.HasPrefix(err.Error(), test.wantErr), err.Error())
			}
		})
	}
}

func TestGenerateEventsNotInstalledSkipsVersionCheck(t *testing.T) {
	account := userAccount
	account.readFile = func(string) ([]byte, error) { return nil, os.ErrNotExist }
	rows, err := generateEvents(eventsQueryContext(""), utils.Runner{Runner: &sequenceRunner{}}, utils.MockFileSystem{FileExists: false}, account)
	assert.NoError(t, err)
	assert.Empty(t, rows)
}

func TestCliFailureRedactsBeforeTruncating(t *testing.T) {
	// The output reaches the query error, which Fleet stores. A credential
	// in it is replaced, and redaction runs before the cut, so a token that
	// spans the cap leaves no fragment either.
	token := "ghp_abcdefghijklmnopqrstuvwx12345"
	whole := "path /tmp/" + token + " was protected"
	err := cliFailure(exitStatusError{code: 1, output: whole}, []byte(whole), "")
	assert.NotContains(t, err.Error(), token)
	assert.Contains(t, err.Error(), redact.RedactedMark)

	spanning := strings.Repeat("a", maxErrorOutput-10) + " " + token
	err = cliFailure(exitStatusError{code: 1, output: spanning}, []byte(spanning), "")
	assert.NotContains(t, err.Error(), "ghp_")
	assert.True(t, utf8.ValidString(err.Error()))
}

func TestCheckVersionRedactsFileContent(t *testing.T) {
	// The version and a decode error reach the query error. A credential in either is
	// replaced, and the decode error is capped.
	token := "ghp_abcdefghijklmnopqrstuvwx12345"
	err := checkVersion(infoPlist(token))
	if assert.Error(t, err) {
		assert.NotContains(t, err.Error(), token)
		assert.Contains(t, err.Error(), redact.RedactedMark)
	}
	data := []byte(`<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><dict><key>CFBundleShortVersionString</key><data>` +
		base64.StdEncoding.EncodeToString([]byte(token+strings.Repeat("a", 2*maxErrorOutput))) +
		`</data></dict></plist>`)
	err = checkVersion(func(string) ([]byte, error) { return data, nil })
	if assert.Error(t, err) {
		assert.NotContains(t, err.Error(), token)
		assert.Contains(t, err.Error(), redact.RedactedMark)
		assert.Less(t, len(err.Error()), 2*maxErrorOutput)
	}
}

// pathFS reports the paths in exists as present and every other path as missing.
type pathFS struct {
	exists map[string]bool
}

func (filesystem pathFS) Stat(name string) (os.FileInfo, error) {
	return utils.MockFileSystem{FileExists: filesystem.exists[name]}.Stat(name)
}

func TestGenerateEventsPrivileges1xWithoutCLIAtTheNewPath(t *testing.T) {
	// Privileges 1.x has its CLI in Contents/Resources, not Contents/MacOS,
	// so the app is installed but cliPath is missing. That is the version
	// error, never zero rows.
	account := userAccount
	account.readFile = infoPlist("1.5.4")
	seq := &sequenceRunner{}
	rows, err := generateEvents(eventsQueryContext(""), utils.Runner{Runner: seq},
		pathFS{exists: map[string]bool{infoPlistPath: true}}, account)
	assert.EqualError(t, err, "privileges_events: Privileges 1.5.4 has no --history, which needs 2.6.0 or later")
	assert.Nil(t, rows)
	assert.Equal(t, 0, seq.calls)
}

func TestGenerateEventsNoAppAndNoCLIIsZeroRows(t *testing.T) {
	account := userAccount
	account.readFile = func(string) ([]byte, error) { return nil, os.ErrNotExist }
	rows, err := generateEvents(eventsQueryContext(""), utils.Runner{Runner: &sequenceRunner{}}, pathFS{}, account)
	assert.NoError(t, err)
	assert.Empty(t, rows)
}

func TestGenerateEventsSudoWarningThenCLIFailure(t *testing.T) {
	// sudo can warn and still run the command. A status other than 1 is
	// then PrivilegesCLI's, even when the output starts with "sudo: ".
	output := "sudo: unable to resolve host mac01\n" + helperFailure
	runner := utils.Runner{Runner: utils.MultiMockCmdRunner{
		Commands: map[string]utils.MockCmdRunner{
			sudoPath + " -n -u #501 " + cliPath + " --history --json": {
				Output: output,
				Err:    exitStatusError{code: 8, output: output},
			},
		},
	}}
	_, err := generateEvents(eventsQueryContext(""), runner, utils.MockFileSystem{FileExists: true}, rootAccount(501, nil))
	assert.EqualError(t, err, "privileges_events: PrivilegesCLI exited with status 8: "+output)
}

func TestGenerateEventsUnreadableInstallIsAnError(t *testing.T) {
	// A stat error other than "does not exist" means the install could not
	// be inspected, which is not the same as Privileges being absent.
	seq := &sequenceRunner{}
	rows, err := generateEvents(eventsQueryContext(""), utils.Runner{Runner: seq},
		utils.MockFileSystem{Err: os.ErrPermission}, userAccount)
	assert.ErrorIs(t, err, os.ErrPermission)
	assert.ErrorContains(t, err, "privileges_events: checking whether Privileges is installed: ")
	assert.Nil(t, rows)
	assert.Equal(t, 0, seq.calls)
}

func TestGenerateEventsTimeoutKeepsHelperFailure(t *testing.T) {
	// PrivilegesCLI can print the helper failure and then hang. The timeout
	// error keeps that line, and never the events printed before it.
	output := validEventLine + "\n" + helperFailure + "\n"
	seq := &sequenceRunner{results: []utils.MockCmdRunner{
		{Output: output, Err: fmt.Errorf("%s: %w", sudoPath, utils.ErrCommandTimeout)},
		{Output: output, Err: fmt.Errorf("%s: %w", sudoPath, utils.ErrCommandTimeout)},
	}}
	rows, err := generateEvents(eventsQueryContext(""), utils.Runner{Runner: seq}, utils.MockFileSystem{FileExists: true}, userAccount)
	assert.Nil(t, rows)
	assert.ErrorIs(t, err, utils.ErrCommandTimeout)
	assert.ErrorContains(t, err, ", after it printed: "+helperFailure)
	assert.NotContains(t, err.Error(), "ADMIN_ADD")
}

func TestGenerateEventsDanglingSymlinkIsAnError(t *testing.T) {
	// Stat follows a symlink, so a link whose target is missing reads as no file. The entry is
	// still there, so the install is not absent, and the table errors rather than reporting
	// zero rows.
	account := userAccount
	link := filepath.Join(t.TempDir(), "Info.plist")
	if err := os.Symlink(filepath.Join(t.TempDir(), "missing"), link); err != nil {
		t.Fatal(err)
	}
	account.lstat = func(path string) (os.FileInfo, error) {
		if path == infoPlistPath {
			return os.Lstat(link)
		}
		return nil, os.ErrNotExist
	}
	seq := &sequenceRunner{}
	rows, err := generateEvents(eventsQueryContext(""), utils.Runner{Runner: seq}, pathFS{}, account)
	assert.EqualError(t, err, "privileges_events: checking whether Privileges is installed: "+
		infoPlistPath+" is a symlink whose target is missing")
	assert.Nil(t, rows)
	assert.Equal(t, 0, seq.calls)
}

// appearingFS reports every path missing on its first Stat and present from then on, like an
// install that puts files in place while the table checks them.
type appearingFS struct {
	seen map[string]bool
}

func (filesystem appearingFS) Stat(name string) (os.FileInfo, error) {
	present := filesystem.seen[name]
	filesystem.seen[name] = true
	return utils.MockFileSystem{FileExists: present}.Stat(name)
}

func TestGenerateEventsFileThatAppearsIsNotADanglingSymlink(t *testing.T) {
	// The CLI and Info.plist are put in place as regular files between Stat and lstat. They are
	// installed, not dangling symlinks, so the table runs the CLI.
	account := userAccount
	account.lstat = func(path string) (os.FileInfo, error) {
		if path == cliPath || path == infoPlistPath {
			return os.Lstat(os.DevNull)
		}
		return nil, os.ErrNotExist
	}
	runner := utils.Runner{Runner: utils.MultiMockCmdRunner{
		Commands: map[string]utils.MockCmdRunner{
			cliPath + " --history --json": {Output: validEventLine + "\n"},
		},
	}}
	rows, err := generateEvents(eventsQueryContext(""), runner, appearingFS{seen: map[string]bool{}}, account)
	assert.NoError(t, err)
	assert.Len(t, rows, 1)
}

func TestGenerateEventsDanglingBundleSymlinkIsAnError(t *testing.T) {
	// /Applications/Privileges.app is a symlink whose target is missing, so Stat and lstat both
	// report the CLI and Info.plist missing. The bundle entry is there, so the install could not
	// be inspected, and the table errors rather than reporting zero rows. An app directory that is
	// there but empty is still not installed.
	link := filepath.Join(t.TempDir(), "Privileges.app")
	if err := os.Symlink(filepath.Join(t.TempDir(), "missing"), link); err != nil {
		t.Fatal(err)
	}
	bundle := filepath.Dir(filepath.Dir(infoPlistPath))
	target := t.TempDir()
	followed := filepath.Join(t.TempDir(), "Privileges.app")
	if err := os.Symlink(target, followed); err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct {
		name     string
		entry    string
		followed bool
		wantErr  string
	}{
		{"dangling bundle symlink", link, false, "privileges_events: checking whether Privileges is installed: " +
			bundle + " is a symlink whose target is missing"},
		{"empty app directory", t.TempDir(), true, ""},
		{"bundle symlink to an empty directory", followed, true, ""},
	} {
		t.Run(test.name, func(t *testing.T) {
			account := userAccount
			account.lstat = func(path string) (os.FileInfo, error) {
				if path == bundle {
					return os.Lstat(test.entry)
				}
				return nil, os.ErrNotExist
			}
			seq := &sequenceRunner{}
			rows, err := generateEvents(eventsQueryContext(""), utils.Runner{Runner: seq},
				pathFS{exists: map[string]bool{bundle: test.followed}}, account)
			assert.Equal(t, 0, seq.calls)
			if test.wantErr == "" {
				assert.NoError(t, err)
				assert.Empty(t, rows)
				return
			}
			assert.EqualError(t, err, test.wantErr)
			assert.Nil(t, rows)
		})
	}
}

// deniedFS reports a permission error for one path and every other path missing.
type deniedFS struct {
	denied string
}

func (filesystem deniedFS) Stat(name string) (os.FileInfo, error) {
	if name == filesystem.denied {
		return nil, os.ErrPermission
	}
	return nil, os.ErrNotExist
}

func TestGenerateEventsUnreadableBundleRecheckIsAnError(t *testing.T) {
	// Stat reports the CLI and Info.plist missing, lstat finds the bundle directory, and Stat
	// on the bundle then fails with a permission error. The install could not be inspected, so
	// the table errors rather than reporting zero rows.
	bundle := filepath.Dir(filepath.Dir(infoPlistPath))
	account := userAccount
	account.lstat = func(path string) (os.FileInfo, error) {
		if path == bundle {
			return os.Lstat(t.TempDir())
		}
		return nil, os.ErrNotExist
	}
	seq := &sequenceRunner{}
	rows, err := generateEvents(eventsQueryContext(""), utils.Runner{Runner: seq}, deniedFS{denied: bundle}, account)
	assert.ErrorIs(t, err, os.ErrPermission)
	assert.ErrorContains(t, err, "privileges_events: checking whether Privileges is installed: ")
	assert.Nil(t, rows)
	assert.Equal(t, 0, seq.calls)
}

func TestGenerateEventsKeepsFirstAttemptHelperFailure(t *testing.T) {
	// The first attempt prints the helper failure and times out, and the retry times out without
	// printing anything. The error keeps the first attempt's line.
	seq := &sequenceRunner{results: []utils.MockCmdRunner{
		{Output: helperFailure + "\n", Err: fmt.Errorf("PrivilegesCLI: %w", utils.ErrCommandTimeout)},
		{Err: fmt.Errorf("PrivilegesCLI: %w", utils.ErrCommandTimeout)},
	}}
	rows, err := generateEvents(eventsQueryContext(""), utils.Runner{Runner: seq}, utils.MockFileSystem{FileExists: true}, userAccount)
	assert.Nil(t, rows)
	assert.ErrorIs(t, err, utils.ErrCommandTimeout)
	assert.ErrorContains(t, err, ", after it printed: "+helperFailure)
}

func TestCheckVersionRefusesMalformedXML(t *testing.T) {
	// micromdm/plist stops at </plist> and keeps the last of several values inside <plist>, so
	// the XML is checked first: one value inside <plist>, and only XML whitespace and comments
	// outside it.
	const prefix = `<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
`
	const dict = `<dict><key>CFBundleShortVersionString</key><string>2.6.0</string></dict>`
	complete := prefix + `<plist version="1.0">` + dict + `</plist>`
	malformed := "privileges_events: reading Privileges' version from " + infoPlistPath + ": malformed XML plist: "
	for _, test := range []struct {
		name    string
		data    string
		wantErr string
	}{
		{"trailing newline", complete + "\n", ""},
		{"comments and whitespace", prefix + "<!-- a -->\n<plist version=\"1.0\">\n\t" + dict + "\n</plist>\n<!-- b -->\n", ""},
		{"bare dict", prefix + dict, ""},
		{"unterminated tag", complete + "\n<broken", malformed},
		{"second document", complete + complete, malformed + "content after the end of the plist"},
		{"no-break space after", complete + "\u00a0", malformed + "content after the end of the plist"},
		{"two values", prefix + `<plist version="1.0">` + dict + `<dict></dict></plist>`,
			malformed + "<plist> has more than one value"},
		{"text in plist", prefix + `<plist version="1.0">x` + dict + `</plist>`,
			malformed + "<plist> has more than one value"},
		{"empty plist", prefix + `<plist version="1.0"></plist>`, malformed + "<plist> has no value"},
		{"character reference after", complete + "&#x20;", malformed + "content after the end of the plist"},
		{"CDATA after", complete + "<![CDATA[ ]]>", malformed + "content after the end of the plist"},
		{"CDATA in plist", prefix + `<plist version="1.0"><![CDATA[ ]]>` + dict + `</plist>`,
			malformed + "<plist> has more than one value"},
		{"DOCTYPE after", complete + "\n<!DOCTYPE plist>", malformed + "content after the end of the plist"},
		{"nested plist", prefix + `<plist version="1.0"><plist><dict/>` + dict + `</plist></plist>`,
			malformed + "<plist> inside a plist"},
	} {
		t.Run(test.name, func(t *testing.T) {
			err := checkVersion(func(string) ([]byte, error) { return []byte(test.data), nil })
			if test.wantErr == "" {
				assert.NoError(t, err)
				return
			}
			if assert.Error(t, err) {
				assert.True(t, strings.HasPrefix(err.Error(), test.wantErr), err.Error())
			}
		})
	}
}

func TestGenerateEventsUsageTextAsNobodyKeepsContext(t *testing.T) {
	runner := utils.Runner{Runner: utils.MultiMockCmdRunner{
		Commands: map[string]utils.MockCmdRunner{
			sudoPath + " -n -u nobody " + cliPath + " --history --json": {Output: "\nUsage: PrivilegesCLI <arg>\n"},
		},
	}}
	_, err := generateEvents(eventsQueryContext(""), runner, utils.MockFileSystem{FileExists: true}, rootAccount(0, nil))
	assert.ErrorIs(t, err, errNoConsoleUser)
	assert.ErrorIs(t, err, errUsageText)
	assert.ErrorContains(t, err, "so it was run as nobody, and that failed too: PrivilegesCLI printed its usage text")
}

func TestReadInfoPlistLimits(t *testing.T) {
	dir := t.TempDir()
	large := filepath.Join(dir, "large.plist")
	if err := os.WriteFile(large, make([]byte, maxInfoPlistSize+1), 0o600); err != nil {
		t.Fatal(err)
	}
	_, err := readInfoPlist(large)
	assert.ErrorContains(t, err, "larger than")

	_, err = readInfoPlist(dir)
	assert.ErrorContains(t, err, "not a regular file")

	small := filepath.Join(dir, "Info.plist")
	if err := os.WriteFile(small, []byte("<plist/>"), 0o600); err != nil {
		t.Fatal(err)
	}
	data, err := readInfoPlist(small)
	assert.NoError(t, err)
	assert.Equal(t, "<plist/>", string(data))
}

func TestGenerateEventsSudoersDenialNamesSudo(t *testing.T) {
	// sudoers' denials have no "sudo: " prefix, and sudo exits 1. PrivilegesCLI's
	// history run exits only 0, 3 or 8, so status 1 through sudo is sudo's.
	denial := "Sorry, user root is not allowed to execute '" + cliPath + " --history --json' as nobody on mac01."
	runner := utils.Runner{Runner: utils.MultiMockCmdRunner{
		Commands: map[string]utils.MockCmdRunner{
			sudoPath + " -n -u nobody " + cliPath + " --history --json": {
				Output: denial + "\n",
				Err:    exitStatusError{code: 1, output: denial},
			},
		},
	}}
	_, err := generateEvents(eventsQueryContext(""), runner, utils.MockFileSystem{FileExists: true}, rootAccount(0, nil))
	assert.ErrorIs(t, err, errNoConsoleUser)
	assert.ErrorContains(t, err, "and that failed too: sudo -u nobody exited with status 1: "+denial)
}
