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
// was read opens none of the approval settings files, and reports the scan as stopped rather
// than returning the server as complete.
func TestApprovalSettingsAreNotReadAfterCancellation(t *testing.T) {
	home := t.TempDir()
	testutil.WriteFile(t, filepath.Join(home, "proj", ".mcp.json"),
		`{"mcpServers":{"srv":{"command":"srv"}}}`)
	testutil.WriteFile(t, filepath.Join(home, claudeSettingsRel), `{"enabledMcpjsonServers":["srv"]}`)
	claude := map[devclients.Origin]struct{}{devclients.OriginClaudeJSON: {}}
	projects := []projectRef{{Rel: "proj", Abs: filepath.Join(home, "proj"), Origins: claude,
		TrustDialogAccepted: true, Approval: claudeApproval{Known: true}}}

	// The checks that pass before the cancellation: the project and its .mcp.json probe (2), then
	// the user settings file (3) and the project's settings.json (4), so the cancellation lands
	// before the user settings, the project's settings.json and its settings.local.json.
	for _, passing := range []int{2, 3, 4} {
		ctx := &cancelAfterChecks{Context: context.Background(), checks: passing}
		rows, stopped := probeProjects(ctx, home, ownerID(), fsscan.ClassNone, "alice",
			time.Now().Add(time.Minute), map[string]struct{}{}, projects, nil)
		if !stopped {
			t.Errorf("%d checks passing: stopped = false, want true", passing)
		}
		for _, row := range rows {
			if row.ServerName == "srv" {
				t.Errorf("%d checks passing: srv was reported after the cancellation: approval %q",
					passing, row.Approval)
			}
		}
		if ctx.checks != 0 {
			t.Errorf("%d checks passing: %d were not used", passing, ctx.checks)
		}
	}

	// Uncancelled, the same fixture reports srv as enabled, so the test above is about the
	// cancellation and not the fixture.
	rows, stopped := probeProjects(context.Background(), home, ownerID(), fsscan.ClassNone, "alice",
		time.Now().Add(time.Minute), map[string]struct{}{}, projects, nil)
	found := false
	for _, row := range rows {
		if row.ServerName == "srv" {
			found = true
			if row.Approval != approvalEnabled {
				t.Errorf("uncancelled srv approval = %q, want %q", row.Approval, approvalEnabled)
			}
		}
	}
	if stopped || !found {
		t.Errorf("uncancelled: stopped = %v, srv found = %v; want false and true", stopped, found)
	}
}

func alwaysRemains() bool { return true }
