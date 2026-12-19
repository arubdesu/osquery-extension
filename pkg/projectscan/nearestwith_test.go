package projectscan

import (
	"context"
	"path/filepath"
	"reflect"
	"testing"

	"github.com/macadmins/osquery-extension/pkg/devclients"
	"github.com/macadmins/osquery-extension/pkg/testutil"
)

// TestNearestRereadsARootCompanionTheFirstReadFoundAbsent: a With file Files also reads at the
// project root, absent when Files read it and there when the search, finding no File up to the
// home, reads With at the root, is read again rather than taken as absent.
func TestNearestRereadsARootCompanionTheFirstReadFoundAbsent(t *testing.T) {
	home, project := fixtureHome(t, "x")
	scan := fixtureScanner()
	scan.Files = []string{"with.txt", fixtureFile}
	scan.Nearest = &Nearest{File: "settings.txt", With: []string{"with.txt"}}
	parse := scan.Parse
	scan.Parse = func(file string, data []byte) Parsed[[]string] {
		// with.txt appears after Files found it absent and before the search reads it.
		if file == fixtureFile {
			testutil.WriteFile(t, filepath.Join(project, "with.txt"), "w")
		}
		return parse(file, data)
	}
	scan.Build = func(_ devclients.Project, values [][]string) []Row[testEntry, struct{}] {
		var rows []Row[testEntry, struct{}]
		for _, name := range values[3] {
			rows = append(rows, Row[testEntry, struct{}]{Entry: testEntry{Name: "with:" + name}})
		}
		return rows
	}
	rows := scan.DiscoverAll(context.Background(), fixtureRoster(map[string]string{"alice": home}),
		nil, nil)
	if got := rowNames(rows, project); !reflect.DeepEqual(got, []string{"with:w"}) {
		t.Errorf("rows = %q, want the with.txt the search read", got)
	}
}
