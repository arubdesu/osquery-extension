package swift_packages

import (
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"

	"github.com/osquery/osquery-go/plugin/table"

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

// TestXcodeResolvedLinkRefused: an Xcode project's Package.resolved that is a symbolic link is not
// followed, and is reported.
func TestXcodeResolvedLinkRefused(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("symbolic links need privileges on Windows")
	}
	withDerivedData(t)
	home := filepath.Join(t.TempDir(), "alice")
	app := filepath.Join(home, "Code", "App")
	target := filepath.Join(home, "elsewhere.resolved")
	testutil.WriteFile(t, target, resolvedV2("2"))
	resolved := filepath.Join(app, "App.xcworkspace", filepath.FromSlash(xcworkspaceResolved))
	if err := os.MkdirAll(filepath.Dir(resolved), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, resolved); err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(home, filepath.FromSlash(derivedDataRel), "App-"+hash)
	testutil.WriteFile(t, filepath.Join(dir, fileInfoPlist), infoPlist(t, filepath.Join(app, "App.xcworkspace")))
	rows := run(t, roster(map[string]string{"alice": home}), table.QueryContext{})
	want := map[string]int{"warning: " + fileXcworkspaceResolved + ": " +
		warnSentences["source_link_refused"]: 1}
	if got := countBy(rows, app); !equalCounts(got, want) {
		t.Errorf("rows %v, want %v", got, want)
	}
}
