package projectscan

import (
	"context"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"

	"github.com/macadmins/osquery-extension/pkg/fsscan"
	"github.com/macadmins/osquery-extension/pkg/testutil"
)

// TestADirectoryInTwoSpellingsIsReadOnce: one directory recorded in two cases, or with an accented
// letter written in two ways, is listed once where the volume opens it under both, and two
// directories stay two. A query that names both spellings gets each.
func TestADirectoryInTwoSpellingsIsReadOnce(t *testing.T) {
	for name, paths := range map[string][2]string{
		"case":    {"Code/Svc", "code/svc"},
		"accent":  {"caf\u00e9/svc", "cafe\u0301/svc"},
		"folded":  {"\u017f/svc", "S/svc"},
		"kelvin":  {"\u212a/svc", "k/svc"},
		"another": {"caf\u00e9/svc", "th\u00e9/svc"},
	} {
		t.Run(name, func(t *testing.T) {
			if runtime.GOOS == "windows" && (name == "folded" || name == "kelvin") {
				t.Skip("NTFS keeps these letters apart, and the collector's key for Windows does not")
			}
			home := filepath.Join(t.TempDir(), "alice")
			first, second := filepath.Join(home, filepath.FromSlash(paths[0])), filepath.Join(home, filepath.FromSlash(paths[1]))
			testutil.WriteFile(t, filepath.Join(first, fixtureFile), "one")
			want := 1
			if _, err := os.Stat(second); err != nil {
				testutil.WriteFile(t, filepath.Join(second, fixtureFile), "two")
				want = 2
			}
			testutil.WriteFile(t, filepath.Join(home, ".claude.json"),
				`{"projects":{`+strconv.Quote(first)+`:{},`+strconv.Quote(second)+`:{}}}`)
			scan, roster := fixtureScanner(), fixtureRoster(map[string]string{"alice": home})
			if found := scan.DiscoverAll(context.Background(), roster, nil, nil); len(found) != want {
				t.Errorf("rows = %+v, want %d", found, want)
			}
			if found := scan.DiscoverAll(context.Background(), roster, nil,
				map[string]struct{}{first: {}, second: {}}); len(found) != 2 {
				t.Errorf("both named: rows = %+v, want one under each", found)
			}
		})
	}
}

// TestANamedDirectoryWithNoRowsSaysWhy: absent when no file the table reads is there, empty when it
// was read and lists nothing, and no reason when it is a link the scan did not follow.
func TestANamedDirectoryWithNoRowsSaysWhy(t *testing.T) {
	home := filepath.Join(t.TempDir(), "alice")
	at := func(name string) string { return filepath.Join(home, name) }
	testutil.WriteFile(t, filepath.Join(at("bare"), "README"), "x")
	testutil.WriteFile(t, filepath.Join(at("blank"), fixtureFile), " ")
	want := map[string]fsscan.ErrClass{at("gone"): fsscan.ClassAbsent, at("bare"): fsscan.ClassAbsent,
		at("blank"): ClassEmpty}
	outside := filepath.Join(t.TempDir(), "elsewhere")
	testutil.WriteFile(t, outside, "x")
	testutil.WriteFile(t, filepath.Join(at("linked"), "README"), "x")
	if os.Symlink(outside, filepath.Join(at("linked"), fixtureFile)) == nil {
		want[at("linked")] = ""
	}
	filter := map[string]struct{}{}
	for path := range want {
		filter[path] = struct{}{}
	}
	found := fixtureScanner().DiscoverAll(context.Background(), fixtureRoster(map[string]string{"alice": home}), nil, filter)
	if len(found) != len(want) {
		t.Errorf("rows = %+v, want %d", found, len(want))
	}
	for _, r := range found {
		if r.Warning.Code != WarnNamedPathNoRows || r.Warning.Class != want[r.ProjectPath] || r.User != "alice" {
			t.Errorf("row = %+v, want %s with reason %q", r, WarnNamedPathNoRows, want[r.ProjectPath])
		}
	}
}

// TestAFileInPlaceOfAListsFolderIsSilent: Codex's list cannot exist below a file called .codex.
func TestAFileInPlaceOfAListsFolderIsSilent(t *testing.T) {
	home, _ := fixtureHome(t, "one")
	testutil.WriteFile(t, filepath.Join(home, ".codex"), strings.Repeat("x", 3))
	found := fixtureScanner().DiscoverAll(context.Background(), fixtureRoster(map[string]string{"alice": home}), nil, nil)
	if codes := rowWarnings(found); len(codes) != 0 {
		t.Errorf("warnings = %v, want none", codes)
	}
}
