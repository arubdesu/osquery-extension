package mcp_servers

import (
	"context"
	"path/filepath"
	"testing"
	"time"

	"github.com/macadmins/osquery-extension/pkg/devclients"
	"github.com/macadmins/osquery-extension/pkg/fsscan"
	"github.com/macadmins/osquery-extension/pkg/testutil"
)

// cancelAfterChecks reports no error for its first checks calls to Err and context.Canceled
// after that, so a test can cancel a query between two particular budget checks.
type cancelAfterChecks struct {
	context.Context
	checks int
}

func (ctx *cancelAfterChecks) Err() error {
	if ctx.checks > 0 {
		ctx.checks--
		return nil
	}
	return context.Canceled
}

// TestApprovalSettingsAreNotReadAfterCancellation: a query cancelled after a project's .mcp.json
// was read opens no further approval settings file and reports the scan as stopped. The servers
// that file declared are still listed, complete, with the approval the files already read
// establish: a rejection stands, and an approval is unknown because a file was not read. Each of
// the three settings files rejects a different server, so a file read after the cancellation
// shows as a rejection the test does not expect.
func TestApprovalSettingsAreNotReadAfterCancellation(t *testing.T) {
	home := t.TempDir()
	testutil.WriteFile(t, filepath.Join(home, "proj", ".mcp.json"),
		`{"mcpServers":{"srv":{"command":"srv"},"off":{"command":"off"},"proj":{"command":"proj"}}}`)
	testutil.WriteFile(t, filepath.Join(home, claudeSettingsRel),
		`{"enabledMcpjsonServers":["srv","proj"],"disabledMcpjsonServers":["off"]}`)
	testutil.WriteFile(t, filepath.Join(home, "proj", ".claude", "settings.json"),
		`{"disabledMcpjsonServers":["proj"]}`)
	testutil.WriteFile(t, filepath.Join(home, "proj", ".claude", "settings.local.json"),
		`{"disabledMcpjsonServers":["srv"]}`)
	claude := map[devclients.Origin]struct{}{devclients.OriginClaudeJSON: {}}
	projects := []projectRef{{Rel: "proj", Abs: filepath.Join(home, "proj"), Origins: claude,
		TrustDialogAccepted: true, Approval: claudeApproval{Known: true}}}

	// The checks that pass before the cancellation: the project and its .mcp.json probe (2), then
	// the user settings file (3), the probe of the project's .claude directory (4) and its
	// settings.json (5), so the cancellation lands before the user settings, that probe, the
	// project's settings.json and its settings.local.json.
	for _, passing := range []int{2, 3, 4, 5} {
		ctx := &cancelAfterChecks{Context: context.Background(), checks: passing}
		rows, stopped := probeProjects(ctx, home, ownerID(), fsscan.ClassNone, "alice",
			time.Now().Add(time.Minute), map[string]struct{}{}, projects, nil)
		if !stopped {
			t.Errorf("%d checks passing: stopped = false, want true", passing)
		}
		// The user settings file, which rejects off, was read once three checks pass, and the
		// project's settings.json, which rejects proj, once five pass. settings.local.json, which
		// rejects srv, is never read.
		wantOff, wantProj := approvalUnknown, approvalUnknown
		if passing >= 3 {
			wantOff = approvalDisabled
		}
		if passing >= 5 {
			wantProj = approvalDisabled
		}
		got := map[string]Server{}
		for _, row := range rows {
			got[row.ServerName] = row
		}
		for name, want := range map[string]approvalState{"srv": approvalUnknown, "off": wantOff,
			"proj": wantProj} {
			row, listed := got[name]
			if !listed || row.Approval != want || !row.ScanComplete {
				t.Errorf("%d checks passing: %s listed = %v, approval %q, scan_complete %v; want listed, %q, complete",
					passing, name, listed, row.Approval, row.ScanComplete, want)
			}
		}
		if ctx.checks != 0 {
			t.Errorf("%d checks passing: %d were not used", passing, ctx.checks)
		}
	}

	// Uncancelled, the same fixture reads both project settings files and reports srv and proj as
	// rejected, so the test above is about the cancellation and not the fixture.
	rows, stopped := probeProjects(context.Background(), home, ownerID(), fsscan.ClassNone, "alice",
		time.Now().Add(time.Minute), map[string]struct{}{}, projects, nil)
	found := 0
	for _, row := range rows {
		if row.ServerName == "srv" || row.ServerName == "proj" {
			found++
			if row.Approval != approvalDisabled {
				t.Errorf("uncancelled %s approval = %q, want %q", row.ServerName, row.Approval,
					approvalDisabled)
			}
		}
	}
	if stopped || found != 2 {
		t.Errorf("uncancelled: stopped = %v, srv and proj found = %d; want false and 2", stopped, found)
	}
}

// TestDiagnosticsFromFilesReadSurviveCancellation: a query cancelled before a project's
// settings.local.json still reports what the files already read found wrong, the .mcp.json entry
// that could not be decoded and the project's settings.json that could not be parsed, as well as
// the server that file declared.
func TestDiagnosticsFromFilesReadSurviveCancellation(t *testing.T) {
	home := t.TempDir()
	testutil.WriteFile(t, filepath.Join(home, "proj", ".mcp.json"),
		`{"mcpServers":{"ok":{"command":"ok"},"bad":{"command":123}}}`)
	testutil.WriteFile(t, filepath.Join(home, "proj", ".claude", "settings.json"), `{"enabled`)
	claude := map[devclients.Origin]struct{}{devclients.OriginClaudeJSON: {}}
	projects := []projectRef{{Rel: "proj", Abs: filepath.Join(home, "proj"), Origins: claude,
		TrustDialogAccepted: true, Approval: claudeApproval{Known: true}}}

	// Five checks pass: the project, its .mcp.json, the user settings, the project's .claude
	// directory and its settings.json, so the cancellation lands before settings.local.json.
	ctx := &cancelAfterChecks{Context: context.Background(), checks: 5}
	rows, stopped := probeProjects(ctx, home, ownerID(), fsscan.ClassNone, "alice",
		time.Now().Add(time.Minute), map[string]struct{}{}, projects, nil)
	if !stopped {
		t.Error("stopped = false, want true")
	}
	found := map[warnCode]bool{}
	listed := false
	for _, row := range rows {
		if row.ServerName == "" && !row.Warning.empty() {
			found[row.Warning.Code] = true
		}
		listed = listed || row.rawName == "ok"
	}
	for _, code := range []warnCode{warnEntriesSkipped, warnApprovalSettingsUnreadable} {
		if !found[code] {
			t.Errorf("no %s row; diagnostics found: %v", code, found)
		}
	}
	if !listed {
		t.Error("server ok is not listed")
	}
	if ctx.checks != 0 {
		t.Errorf("%d checks were not used", ctx.checks)
	}
}

func alwaysRemains() bool { return true }
