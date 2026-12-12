package privileges

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"
	"syscall"
)

// cliPath is the fixed location of the PrivilegesCLI binary bundled with
// SAP's Privileges.app.
const cliPath = "/Applications/Privileges.app/Contents/MacOS/PrivilegesCLI"

// infoPlistPath is the Info.plist of Privileges.app, whose CFBundleShortVersionString is the
// installed version. SAP installs the app at /Applications/Privileges.app.
const infoPlistPath = "/Applications/Privileges.app/Contents/Info.plist"

// sudoPath starts PrivilegesCLI as the console user when the extension runs as root.
const sudoPath = "/usr/bin/sudo"

// privilegesEvent models one line of NDJSON emitted by
// `PrivilegesCLI --history --json`.
type privilegesEvent struct {
	ESF struct {
		Process struct {
			CDHash           string `json:"cdhash"`
			PPID             int    `json:"ppid"`
			StartTime        string `json:"start_time"`
			Executable       string `json:"executable"`
			IsPlatformBinary bool   `json:"is_platform_binary"`
			TeamID           string `json:"team_id"`
			IsESClient       bool   `json:"is_es_client"`
			SigningID        string `json:"signing_id"`
			PID              int    `json:"pid"`
			// audit_token_t layout: auid, euid, egid, ruid, rgid, pid, asid, pidversion.
			AuditToken            []uint32 `json:"audit_token"`
			ResponsibleAuditToken []uint32 `json:"responsible_audit_token"`
		} `json:"process"`
	} `json:"esf"`
	Privileges struct {
		Subject   string `json:"subject"`
		EventType string `json:"event_type"`
		ID        string `json:"id"`
	} `json:"privileges"`
}

// maxInfoPlistSize caps how much of Info.plist readInfoPlist reads. Privileges 2.6.0's is a few
// kilobytes.
const maxInfoPlistSize = 1 << 20

// readInfoPlist reads the file at path, which must be a regular file of at most
// maxInfoPlistSize bytes. It opens without blocking, so a FIFO or a device in place of the plist
// is refused rather than waited on.
func readInfoPlist(path string) ([]byte, error) {
	file, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	defer func() { _ = file.Close() }()
	info, err := file.Stat()
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("%s is not a regular file", path)
	}
	if info.Size() > maxInfoPlistSize {
		return nil, fmt.Errorf("%s is larger than %d bytes", path, maxInfoPlistSize)
	}
	data, err := io.ReadAll(io.LimitReader(file, maxInfoPlistSize+1))
	if err != nil {
		return nil, err
	}
	if len(data) > maxInfoPlistSize {
		return nil, fmt.Errorf("%s is larger than %d bytes", path, maxInfoPlistSize)
	}
	return data, nil
}

func parseEvents(output []byte) []privilegesEvent {
	var events []privilegesEvent
	for _, line := range strings.Split(string(output), "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		var event privilegesEvent
		if err := json.Unmarshal([]byte(line), &event); err != nil {
			continue
		}
		events = append(events, event)
	}
	return events
}

// Indexes into an audit_token_t.
const (
	auditTokenAUID = 0
	auditTokenEUID = 1
	auditTokenEGID = 2
	auditTokenPID  = 5
)

// auditTokenNone is AUDIT_UID_NONE / (uid_t)-1, used by daemons that have
// no audit session. Rendered as -1 to match osquery's process tables.
const auditTokenNone = 4294967295

func auditTokenField(token []uint32, index int) string {
	if index >= len(token) {
		return ""
	}
	if token[index] == auditTokenNone {
		return "-1"
	}
	return strconv.FormatUint(uint64(token[index]), 10)
}

func boolToIntString(b bool) string {
	if b {
		return "1"
	}
	return "0"
}
