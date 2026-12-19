package projectscan

import (
	"testing"

	"github.com/macadmins/osquery-extension/pkg/devclients"
)

// TestWarningRenderDropped: a dropped count is rendered after the other details, and a zero count
// is left out.
func TestWarningRenderDropped(t *testing.T) {
	w := Warning{Code: WarnProjectListUnreadable, Source: devclients.OriginClaudeJSON, Dropped: 2}
	want := fixtureSentences[WarnProjectListUnreadable] + " [source=" +
		string(devclients.OriginClaudeJSON) + "; dropped=2]"
	if got := w.Render(fixtureSentences); got != want {
		t.Errorf("render = %q, want %q", got, want)
	}
	if got := (Warning{Code: WarnProjectListUnreadable}).Render(fixtureSentences); got !=
		fixtureSentences[WarnProjectListUnreadable] {
		t.Errorf("render with no count = %q, want the sentence alone", got)
	}
}
