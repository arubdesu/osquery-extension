package swift_packages

import (
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"

	"github.com/osquery/osquery-go/plugin/table"

	"github.com/macadmins/osquery-extension/pkg/projectscan"
	"github.com/macadmins/osquery-extension/pkg/testutil"
)

// allocated returns the bytes parse allocates.
func allocated(parse func()) uint64 {
	var before, after runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&before)
	parse()
	runtime.ReadMemStats(&after)
	return after.TotalAlloc - before.TotalAlloc
}

// filled repeats item, joined by commas, to nearly size bytes inside head and tail.
func filled(head, item, tail string, size int) string {
	count := (size - len(head) - len(tail)) / (len(item) + 1)
	return head + strings.TrimSuffix(strings.Repeat(item+",", count), ",") + tail
}

// TestParsersBoundTheirMemory: a Package.resolved and a workspace state at the size cap, every
// byte of them members this table does not read, are parsed in memory a small multiple of the
// file. The race detector inflates what each allocation costs, so the bound applies without it.
func TestParsersBoundTheirMemory(t *testing.T) {
	if raceEnabled {
		t.Skip("the race detector changes allocation sizes")
	}
	ignored := `{"k":"` + strings.Repeat("v", 60) + `"}`
	resolved := filled(`{"version":2,"pins":[],"x":[`, ignored, `]}`, maxFileSize)
	state := filled(`{"version":7,"object":{"artifacts":[],"dependencies":[],"prebuilts":[]},"x":[`,
		ignored, `]}`, maxFileSize)
	// Pins past the per-file cap, each still checked, to the size cap.
	var pins strings.Builder
	pins.WriteString(`{"version":2,"pins":[`)
	for index := 0; pins.Len() < maxFileSize-200; index++ {
		if index > 0 {
			pins.WriteString(",")
		}
		pins.WriteString(pinV2(`"identity":"p-` + strconv.Itoa(index) +
			`","kind":"registry","location":"","state":{"version":"1.0.0"}`))
	}
	pins.WriteString(`]}`)
	manyPins := pins.String()
	for name, parse := range map[string]func(){
		"Package.resolved of pins past the cap": func() {
			if result := parseResolved([]byte(manyPins)); !result.Truncated {
				t.Errorf("Package.resolved of pins past the cap not truncated: %+v", result.Truncated)
			}
		},
		"Package.resolved": func() {
			if result := parseResolved([]byte(resolved)); result.Malformed || result.FormUnsupported {
				t.Errorf("Package.resolved not read: %+v", result)
			}
		},
		"workspace state": func() {
			if result := parseState([]byte(state)); result.Malformed || result.FormUnsupported {
				t.Errorf("workspace state not read: %+v", result)
			}
		},
	} {
		if bytes := allocated(parse); bytes > 24*maxFileSize {
			t.Errorf("%s: %d bytes allocated parsing a %d byte file, want at most %d", name, bytes,
				maxFileSize, 24*maxFileSize)
		}
	}
}

// TestEntriesTruncated: a file with more pins than this scan reads lists the first ones and is
// reported truncated.
func TestEntriesTruncated(t *testing.T) {
	pins := make([]string, 0, maxEntriesPerFile+1)
	for index := 0; index <= maxEntriesPerFile; index++ {
		pins = append(pins, pinV2(`"identity":"p-`+strconv.Itoa(index)+`","kind":"registry","location":"","state":{"version":"1.0.0"}`))
	}
	result := parseResolved([]byte(resolvedV2("2", pins...)))
	if !result.Truncated || len(result.Entries) != maxEntriesPerFile || result.Malformed {
		t.Errorf("parsed %d entries (truncated %v, malformed %v), want %d truncated",
			len(result.Entries), result.Truncated, result.Malformed, maxEntriesPerFile)
	}
}

// TestEntriesPastCapChecked: SwiftPM refuses a file with one entry it cannot read, past this
// scan's cap included, so such a file lists nothing.
func TestEntriesPastCapChecked(t *testing.T) {
	pins := make([]string, 0, maxEntriesPerFile+2)
	dependencies := make([]string, 0, maxEntriesPerFile+2)
	for index := 0; index <= maxEntriesPerFile; index++ {
		identity := "p-" + strconv.Itoa(index)
		pins = append(pins, pinV2(`"identity":"`+identity+`","kind":"registry","location":"","state":{"version":"1.0.0"}`))
		dependencies = append(dependencies, dependency(identity, "registry", "",
			`{"name":"registryDownload","version":"1.0.0"}`))
	}
	resolvedRepeat := append(pins, pins[0])
	resolvedRefused := append(pins[:len(pins):len(pins)],
		pinV2(`"identity":"last","kind":"registry","location":"","state":{"version":"1.0"}`))
	stateRefused := append(dependencies, dependencies[0])
	for name, result := range map[string]parseResult{
		"Package.resolved, an identity repeated past the cap": parseResolved([]byte(resolvedV2("2", resolvedRepeat...))),
		"Package.resolved, a version refused past the cap":    parseResolved([]byte(resolvedV2("2", resolvedRefused...))),
		"workspace state, an identity repeated past the cap":  parseState([]byte(stateV7(stateRefused, nil))),
		"workspace state, an artifact refused past the cap": parseState([]byte(stateV7(dependencies,
			[]string{artifact("a", "T", `{"type":"local"}`, "relative", `{"xcframework":{}}`)}))),
	} {
		if !result.Malformed || len(result.Entries) != 0 {
			t.Errorf("%s: parsed %d entries (malformed %v), want malformed and nothing listed", name,
				len(result.Entries), result.Malformed)
		}
	}
}

// linkedXcodeProject writes an Xcode workspace in alice's home whose DerivedData directory names it,
// with a link to target, as written, for its Package.resolved, and returns the home and the
// workspace's directory. A Package.resolved with nine pins is at the root of the directory.
func linkedXcodeProject(t *testing.T, target string) (home, app string) {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("symbolic links need privileges on Windows, where none is followed")
	}
	withDerivedData(t)
	home = filepath.Join(t.TempDir(), "alice")
	app = filepath.Join(home, "Code", "App")
	copyFixture(t, filepath.Join(app, fileResolved), "real", "resolved-2", "swiftlint", fileResolved)
	link(t, target, filepath.Join(app, "App.xcworkspace", filepath.FromSlash(xcworkspaceResolved)))
	dir := filepath.Join(home, filepath.FromSlash(derivedDataRel), "App-"+hash)
	testutil.WriteFile(t, filepath.Join(dir, fileInfoPlist), infoPlist(t, filepath.Join(app, "App.xcworkspace")))
	return home, app
}

// link makes a symbolic link to target at path, with the directories above it.
func link(t *testing.T, target, path string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, path); err != nil {
		t.Fatal(err)
	}
}

// rootResolved is the link text public projects commit for a workspace's Package.resolved.
const rootResolved = "../../../" + fileResolved

// TestXcodeResolvedLinkFollowed: an Xcode workspace's Package.resolved and a DerivedData workspace
// state that are symbolic links to regular files in the home are read, with their own source_file.
func TestXcodeResolvedLinkFollowed(t *testing.T) {
	home, app := linkedXcodeProject(t, rootResolved)
	state := filepath.Join(home, "shared-state.json")
	testutil.WriteFile(t, state, derivedState)
	link(t, state, filepath.Join(home, filepath.FromSlash(derivedDataRel), "App-"+hash,
		filepath.FromSlash(fileDerivedState)))
	rows := run(t, roster(map[string]string{"alice": home}), table.QueryContext{})
	want := map[string]int{fileXcworkspaceResolved + " resolved 1": 9,
		fileDerivedState + " installed 1": 1, fileDerivedState + " artifact 1": 1}
	if got := countBy(rows, app); !equalCounts(got, want) {
		t.Errorf("rows %v, want %v", got, want)
	}
}

// TestXcodeResolvedLinkRefused: a link outside the home, to another link, below a linked directory,
// or into a cloud provider's folder is a source_link_refused row, a target past the size cap or with
// a second hard link keeps its own refusal, and a dangling link is absent.
func TestXcodeResolvedLinkRefused(t *testing.T) {
	refused := warnSentences[projectscan.WarnSourceLinkRefused]
	for name, testCase := range map[string]struct {
		target string
		setup  func(t *testing.T, home, app string)
		want   string
	}{
		"outside the home": {"../../../../../../outside.resolved", func(t *testing.T, home, _ string) {
			testutil.WriteFile(t, filepath.Join(filepath.Dir(home), "outside.resolved"), resolvedV2("2"))
		}, refused},
		"to another link": {"../../../second.resolved", func(t *testing.T, _, app string) {
			link(t, fileResolved, filepath.Join(app, "second.resolved"))
		}, refused},
		"below a linked directory": {rootResolved, func(t *testing.T, _, app string) {
			swiftpm := filepath.Join(app, "App.xcworkspace", "xcshareddata", "swiftpm")
			if err := os.Rename(swiftpm, filepath.Join(app, "swiftpm")); err != nil {
				t.Fatal(err)
			}
			link(t, "../../swiftpm", swiftpm)
		}, refused},
		"into a cloud folder": {"../../../cloud/" + fileResolved, func(t *testing.T, home, app string) {
			testutil.WriteFile(t, filepath.Join(app, "cloud", fileResolved), resolvedV2("2"))
			substituted := seams
			under := seams.UnderCloudStorage
			seams.UnderCloudStorage = func(rel string) bool {
				return under(rel) || strings.HasPrefix(rel, filepath.Join("Code", "App", "cloud"))
			}
			t.Cleanup(func() { seams = substituted })
		}, refused},
		"to a file past the size cap": {rootResolved, func(t *testing.T, _, app string) {
			testutil.WriteFile(t, filepath.Join(app, fileResolved), strings.Repeat(" ", maxFileSize+1))
		}, warnSentences[projectscan.WarnSourceTooLarge]},
		"to a file with a second hard link": {rootResolved, func(t *testing.T, _, app string) {
			if err := os.Link(filepath.Join(app, fileResolved), filepath.Join(app, "copy")); err != nil {
				t.Fatal(err)
			}
		}, warnSentences[projectscan.WarnProjectRefused]},
		"to nothing": {"../../../absent.resolved", func(*testing.T, string, string) {}, ""},
	} {
		t.Run(name, func(t *testing.T) {
			home, app := linkedXcodeProject(t, testCase.target)
			testCase.setup(t, home, app)
			rows := run(t, roster(map[string]string{"alice": home}), table.QueryContext{})
			if testCase.want == "" {
				if len(rows) != 0 {
					t.Errorf("rows %v, want none", rows)
				}
				return
			}
			if len(rows) != 1 || rows[0]["project_path"] != app ||
				!strings.HasPrefix(rows[0]["warning"], fileXcworkspaceResolved+": "+testCase.want) {
				t.Errorf("rows %v, want one row starting %q", rows, testCase.want)
			}
		})
	}
}
