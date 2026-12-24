package swift_packages

import (
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

// TestMain reads paths by macOS and Linux rules in every test, since the fixtures record POSIX
// paths. TestWindowsPaths and the tests beside it set windowsPaths themselves.
func TestMain(tests *testing.M) {
	windowsPaths = false
	os.Exit(tests.Run())
}

// readFixture reads a file under testdata.
func readFixture(t *testing.T, parts ...string) []byte {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(append([]string{"testdata"}, parts...)...))
	if err != nil {
		t.Fatal(err)
	}
	return data
}

// summary is "identity version branch revision kind host" for each entry.
func summary(entries []entry) []string {
	var out []string
	for _, found := range entries {
		out = append(out, strings.Join([]string{found.Source, found.Identity, found.Name, found.Version,
			found.Branch, found.Revision[:min(len(found.Revision), 7)], found.State, found.Kind,
			found.Host}, " "))
	}
	return out
}

// TestRealResolvedFiles: Package.resolved files SwiftPM and Xcode wrote, versions 1, 2 and 3, are
// read in full, every pin listed with its version and revision and nothing dropped.
func TestRealResolvedFiles(t *testing.T) {
	for _, testCase := range []struct {
		dir, version string
		pins         int
		first        string
	}{
		{"resolved-1/accessibilitysnapshot", "1", 5,
			"resolved ios-snapshot-test-case iOSSnapshotTestCase 8.0.0  7b10770  remote github.com"},
		{"resolved-2/swiftlint", "2", 9,
			"resolved collectionconcurrencykit  0.2.0  b4f23e2  remote github.com"},
		{"resolved-3/codeedit", "3", 34, "resolved aboutwindow"},
	} {
		result := parseResolved(readFixture(t, "real", testCase.dir, fileResolved))
		if result.Malformed || result.Unsupported || result.FormUnsupported || result.Dropped != 0 ||
			result.DroppedValues != 0 || result.UncheckedValues != 0 || result.Truncated {
			t.Errorf("%s: parsed %+v, want every pin read", testCase.dir, result)
			continue
		}
		got := summary(result.Entries)
		if len(got) == 0 {
			t.Errorf("%s: version %s, no pins, want %d", testCase.dir, result.FileVersion,
				testCase.pins)
			continue
		}
		if len(got) != testCase.pins || result.FileVersion != testCase.version ||
			!strings.HasPrefix(got[0], testCase.first) {
			t.Errorf("%s: version %s, %d pins starting %q, want %s, %d starting %q", testCase.dir,
				result.FileVersion, len(got), got[0], testCase.version, testCase.pins, testCase.first)
		}
		for _, found := range result.Entries {
			if found.Revision == "" || (found.Version == "" && found.Branch == "") {
				t.Errorf("%s: pin %+v without its revision and version or branch", testCase.dir, found)
			}
		}
	}
	// CodeEdit pins one package to a branch.
	result := parseResolved(readFixture(t, "real", "resolved-3", "codeedit", fileResolved))
	branches := 0
	for _, found := range result.Entries {
		if found.Branch == "codeedit" && found.Version == "" {
			branches++
		}
	}
	if branches != 1 {
		t.Errorf("%d branch pins, want 1", branches)
	}
}

// TestRealStateFiles: workspace states SwiftPM wrote, versions 6 and 7, are read in full.
func TestRealStateFiles(t *testing.T) {
	for dir, want := range map[string][]string{
		"workspace-state-6/macos-ui-cli": {"installed swift-argument-parser swift-argument-parser " +
			"1.5.0  41982a3 checkout remote github.com"},
		"workspace-state-7/whisperkit-bridge": nil,
	} {
		result := parseState(readFixture(t, "real", dir, "workspace-state.json"))
		if result.Malformed || result.Unsupported || result.FormUnsupported || result.Dropped != 0 ||
			result.DroppedValues != 0 || result.UncheckedValues != 0 {
			t.Errorf("%s: parsed %+v, want every dependency read", dir, result)
			continue
		}
		if want != nil && !reflect.DeepEqual(summary(result.Entries), want) {
			t.Errorf("%s: %q, want %q", dir, summary(result.Entries), want)
		}
		if want == nil && len(result.Entries) != 5 {
			t.Errorf("%s: %q, want 5 dependencies", dir, summary(result.Entries))
		}
	}
}

// pinV2 is a version 2 pin with the given members inside its braces.
func pinV2(members string) string { return `{` + members + `}` }

// resolvedV2 is a version 2 or 3 Package.resolved with the given pins.
func resolvedV2(version string, pins ...string) string {
	return `{"pins":[` + strings.Join(pins, ",") + `],"version":` + version + `}`
}

const (
	revisionA = "0123456789abcdef0123456789abcdef01234567"
	revisionB = "89abcdef0123456789abcdef0123456789abcdef"
)

// TestResolvedForms: each pin form SwiftPM reads lists the values it records.
func TestResolvedForms(t *testing.T) {
	remote := `"kind":"remoteSourceControl","location":"https://github.com/apple/swift-syntax.git"`
	for name, testCase := range map[string]struct {
		file string
		want []string
	}{
		"a version and revision": {resolvedV2("2", pinV2(`"identity":"swift-syntax",`+remote+
			`,"state":{"version":"600.0.1","revision":"`+revisionA+`"}`)),
			[]string{"resolved swift-syntax  600.0.1  0123456  remote github.com"}},
		"a version with no revision": {resolvedV2("3", pinV2(`"identity":"swift-syntax",`+remote+
			`,"state":{"version":"1.0.0-beta.1+build.5"}`)),
			[]string{"resolved swift-syntax  1.0.0-beta.1+build.5    remote github.com"}},
		"a branch": {resolvedV2("2", pinV2(`"identity":"swift-syntax",`+remote+
			`,"state":{"branch":"release/6.0","revision":"`+revisionA+`"}`)),
			[]string{"resolved swift-syntax   release/6.0 0123456  remote github.com"}},
		"a revision": {resolvedV2("2", pinV2(`"identity":"swift-syntax",`+remote+
			`,"state":{"revision":"`+revisionA+`","branch":null}`)),
			[]string{"resolved swift-syntax    0123456  remote github.com"}},
		"a registry pin": {resolvedV2("2", pinV2(`"identity":"mona.linkedlist","kind":"registry",`+
			`"location":"","state":{"version":"1.1.0"}`)),
			[]string{"resolved mona.linkedlist  1.1.0    registry "}},
		"a local pin": {resolvedV2("2", pinV2(`"identity":"lib","kind":"localSourceControl",`+
			`"location":"/opt/src/lib","state":{"revision":"`+revisionB+`"}`)),
			[]string{"resolved lib    89abcde  local "}},
		"an scp location": {resolvedV2("2", pinV2(`"identity":"app","kind":"remoteSourceControl",`+
			`"location":"git@git.corp.example.com:mobile/app.git","state":{"revision":"`+revisionA+`"}`)),
			[]string{"resolved app    0123456  remote git.corp.example.com"}},
		"an ssh location with a port": {resolvedV2("2", pinV2(`"identity":"app",`+
			`"kind":"remoteSourceControl","location":"ssh://git@corp.example.com:7999/m/app.git",`+
			`"state":{"revision":"`+revisionA+`"}`)),
			[]string{"resolved app    0123456  remote corp.example.com:7999"}},
		"version 1 derives the identity": {`{"object":{"pins":[{"package":"Swift-Syntax",` +
			`"repositoryURL":"https://github.com/apple/Swift-Syntax.git/","state":{"branch":null,` +
			`"revision":"` + revisionA + `","version":"509.0.0"}}]},"version":1}`,
			[]string{"resolved swift-syntax Swift-Syntax 509.0.0  0123456  remote github.com"}},
		"version 1 local path": {`{"object":{"pins":[{"package":null,"repositoryURL":"/opt/lib",` +
			`"state":{"revision":"` + revisionA + `"}}]},"version":1}`,
			[]string{"resolved lib    0123456  local "}},
		"an unknown member": {resolvedV2("3", pinV2(`"identity":"swift-syntax",`+remote+
			`,"state":{"revision":"`+revisionA+`"},"future":[1,{"a":2}]`)),
			[]string{"resolved swift-syntax    0123456  remote github.com"}},
	} {
		result := parseResolved([]byte(testCase.file))
		if got := summary(result.Entries); !reflect.DeepEqual(got, testCase.want) ||
			result.Malformed || result.FormUnsupported || result.DroppedValues != 0 ||
			result.UncheckedValues != 0 {
			t.Errorf("%s: %q (%+v), want %q", name, got, result, testCase.want)
		}
	}
}

// TestResolvedRefused: a Package.resolved SwiftPM refuses lists nothing and is malformed, one with
// a version it does not read is unsupported, and one outside the narrow JSON form is
// formUnsupported.
func TestResolvedRefused(t *testing.T) {
	remote := `"kind":"remoteSourceControl","location":"https://github.com/a/b.git"`
	good := pinV2(`"identity":"b",` + remote + `,"state":{"revision":"` + revisionA + `"}`)
	for name, testCase := range map[string]struct {
		file string
		want parseResult
	}{
		"not JSON":          {`{"pins":[`, parseResult{Malformed: true}},
		"an array":          {`[]`, parseResult{Malformed: true}},
		"no version":        {`{"pins":[]}`, parseResult{Malformed: true}},
		"a string version":  {`{"pins":[],"version":"2"}`, parseResult{Malformed: true}},
		"version 4":         {resolvedV2("4", good), parseResult{Unsupported: true}},
		"version 0":         {resolvedV2("0", good), parseResult{Unsupported: true}},
		"a real version":    {resolvedV2("2.0", good), parseResult{FormUnsupported: true}},
		"no pins":           {`{"version":2}`, parseResult{Malformed: true}},
		"pins as an object": {`{"pins":{},"version":2}`, parseResult{Malformed: true}},
		"a repeated key":    {`{"pins":[],"pins":[],"version":2}`, parseResult{FormUnsupported: true}},
		"a byte order mark": {"\xef\xbb\xbf" + resolvedV2("2", good), parseResult{FormUnsupported: true}},
		"UTF-16LE with no byte order mark": {widened(resolvedV2("2", good), 1, false),
			parseResult{FormUnsupported: true}},
		"UTF-16BE with no byte order mark": {widened(resolvedV2("2", good), 1, true),
			parseResult{FormUnsupported: true}},
		"UTF-32LE with no byte order mark": {widened(resolvedV2("2", good), 3, false),
			parseResult{FormUnsupported: true}},
		"UTF-32BE with no byte order mark": {widened(resolvedV2("2", good), 3, true),
			parseResult{FormUnsupported: true}},
		"a NUL in the first four bytes": {"{\x00}", parseResult{FormUnsupported: true}},
		"a NUL after the fourth byte":   {`{"pins":[],"version":2}` + "\x00", parseResult{Malformed: true}},
		"two pins, one identity": {resolvedV2("2", good, strings.Replace(good, `"b"`, `"B"`, 1)),
			parseResult{Malformed: true}},
		"an unknown kind": {resolvedV2("2", strings.Replace(good, "remoteSourceControl", "git", 1)),
			parseResult{Malformed: true}},
		"a state with nothing": {resolvedV2("2", pinV2(`"identity":"b",`+remote+`,"state":{}`)),
			parseResult{Malformed: true}},
		"a branch with no revision": {resolvedV2("2", pinV2(`"identity":"b",`+remote+
			`,"state":{"branch":"main"}`)), parseResult{Malformed: true}},
		"a version that is not semantic": {resolvedV2("2", pinV2(`"identity":"b",`+remote+
			`,"state":{"version":"1.0"}`)), parseResult{Malformed: true}},
		"a numeric revision": {resolvedV2("2", pinV2(`"identity":"b",`+remote+
			`,"state":{"revision":5}`)), parseResult{Malformed: true}},
		"a null identity": {resolvedV2("2", pinV2(`"identity":null,`+remote+
			`,"state":{"revision":"`+revisionA+`"}`)), parseResult{Malformed: true}},
		"version 1 with no revision": {`{"object":{"pins":[{"repositoryURL":"https://a/b",` +
			`"state":{"version":"1.0.0"}}]},"version":1}`, parseResult{Malformed: true}},
		"version 1 with one identity twice, which a mirror may make distinct": {`{"object":{"pins":[` +
			`{"repositoryURL":"https://a/b","state":{"revision":"` + revisionA + `"}},` +
			`{"repositoryURL":"https://c/B.git","state":{"revision":"` + revisionA + `"}}]},"version":1}`,
			parseResult{FormUnsupported: true}},
		"a trailing comma in an array": {`{"pins":[` + good + `,],"version":2}`,
			parseResult{FormUnsupported: true}},
		"a trailing comma in an object": {`{"pins":[` + good + `],"version":2 , }`,
			parseResult{FormUnsupported: true}},
		"two trailing commas": {`{"pins":[` + good + `,,],"version":2}`, parseResult{FormUnsupported: true}},
		"a comma alone":       {`{"pins":[,],"version":2}`, parseResult{FormUnsupported: true}},
		"a comma in a string": {`{"pins":[` + good + `],"version":2,"x":",]"`, parseResult{Malformed: true}},
		"a leading zero in an ignored member": {`{"pins":[` + good + `],"version":2,"x":01}`,
			parseResult{FormUnsupported: true}},
		"an invalid escape in an ignored member": {`{"pins":[` + good + `],"version":2,"x":"\q"}`,
			parseResult{FormUnsupported: true}},
		"an invalid \\u escape in an ignored member": {`{"pins":[` + good + `],"version":2,"x":"\uZZZZ"}`,
			parseResult{FormUnsupported: true}},
		"a control byte in an ignored member": {`{"pins":[` + good + `],"version":2,"x":"a` + "\x01" + `"}`,
			parseResult{FormUnsupported: true}},
		"a \\u escape whose fourth byte is a backslash": {`{"pins":[` + good + `],"version":2,"x":"\uabc\"}`,
			parseResult{FormUnsupported: true}},
		"a short \\u escape at the end":      {`{"pins":[],"version":2,"x":"\u12`, parseResult{Malformed: true}},
		"a quote in a \\u escape":            {`{"pins":[],"version":2,"x":"\u1"2"}`, parseResult{Malformed: true}},
		"a mismatched bracket":               {`{"pins":[},"version":2}`, parseResult{Malformed: true}},
		"a closing bracket with none open":   {`]`, parseResult{Malformed: true}},
		"only white space":                   {" \n", parseResult{Malformed: true}},
		"a word outside a string":            {`{"pins":[],"version":2,"x":yes}`, parseResult{Malformed: true}},
		"a value after the top-level object": {`{"pins":[],"version":2}1`, parseResult{Malformed: true}},
		"an unpaired high surrogate": {`{"originHash":"\uD800","pins":[` + good + `],"version":3}`,
			parseResult{FormUnsupported: true}},
		"a high surrogate before a character": {`{"originHash":"\uD800x","pins":[],"version":3}`,
			parseResult{FormUnsupported: true}},
		"a lone low surrogate": {`{"originHash":"a\\\uDC00","pins":[],"version":3}`,
			parseResult{FormUnsupported: true}},
		"deep nesting": {`{"pins":[],"version":2,"x":` + strings.Repeat("[", 20) +
			strings.Repeat("]", 20) + `}`, parseResult{FormUnsupported: true}},
	} {
		got := parseResolved([]byte(testCase.file))
		got.FileVersion = ""
		if !reflect.DeepEqual(got, testCase.want) {
			t.Errorf("%s: parsed %+v, want %+v", name, got, testCase.want)
		}
	}
}

// widened encodes ASCII text as UTF-16 (zeros 1) or UTF-32 (zeros 3), big-endian or
// little-endian, with no byte order mark.
func widened(text string, zeros int, bigEndian bool) string {
	var out strings.Builder
	for _, char := range []byte(text) {
		if bigEndian {
			out.WriteString(strings.Repeat("\x00", zeros))
		}
		out.WriteByte(char)
		if !bigEndian {
			out.WriteString(strings.Repeat("\x00", zeros))
		}
	}
	return out.String()
}

// TestSurrogatePairsRead: an escaped surrogate pair, and an escaped backslash before the letter u,
// leave the file read.
func TestSurrogatePairsRead(t *testing.T) {
	for _, hash := range []string{`\uD83D\uDE00`, `\\uD800`, `\u00e9`} {
		result := parseResolved([]byte(`{"originHash":"` + hash + `","pins":[],"version":3}`))
		if result.Malformed || result.FormUnsupported {
			t.Errorf("%s: parsed %+v, want read", hash, result)
		}
	}
}

// TestResolvedValuesDropped: a value outside its grammar is dropped and counted, and the pin is
// listed without it. A pin whose identity is outside the grammar is dropped and counted.
func TestResolvedValuesDropped(t *testing.T) {
	pin := func(identity, location, state string) string {
		return pinV2(`"identity":"` + identity + `","kind":"remoteSourceControl","location":"` +
			location + `","state":` + state)
	}
	revision := `{"revision":"` + revisionA + `"}`
	for name, testCase := range map[string]struct {
		file                       string
		dropped, values, unchecked int
		want                       []string
	}{
		"a password": {resolvedV2("2", pin("b", "https://user:secret@github.com/a/b.git", revision)),
			0, 1, 0, []string{"resolved b    0123456  remote "}},
		"a user name": {resolvedV2("2", pin("b", "https://deploy@github.com/a/b.git", revision)),
			0, 1, 0, []string{"resolved b    0123456  remote "}},
		"a query": {resolvedV2("2", pin("b", "https://github.com/a/b.git?x=1", revision)),
			0, 1, 0, []string{"resolved b    0123456  remote "}},
		"a credential format": {resolvedV2("2", pin("b",
			"https://github.com/ghp_0123456789abcdefghijABCDEFGHIJ012345/b.git", revision)),
			0, 1, 0, []string{"resolved b    0123456  remote "}},
		"an uppercase host": {resolvedV2("2", pin("b", "https://GitHub.com/a/b.git", revision)),
			0, 0, 1, []string{"resolved b    0123456  remote "}},
		// SwiftPM writes the original URL with the kind of the path a dependency mirror gives.
		"a local pin with a mirrored URL": {resolvedV2("3", pin("a", "https://github.com/a/a", revision),
			strings.Replace(pin("b", "https://github.com/a/b", revision), "remoteSource", "localSource", 1)),
			0, 0, 1, []string{"resolved a    0123456  remote github.com", "resolved b    0123456  local "}},
		"a local pin with a relative location": {resolvedV2("2", strings.Replace(pin("b", "lib", revision),
			"remoteSource", "localSource", 1)), 0, 0, 1, []string{"resolved b    0123456  local "}},
		"a file URL": {resolvedV2("2", pin("b", "file:///opt/b", revision)),
			0, 0, 1, []string{"resolved b    0123456  remote "}},
		"a short revision": {resolvedV2("2", pin("b", "https://github.com/a/b", `{"revision":"abc"}`)),
			0, 1, 0, []string{"resolved b      remote github.com"}},
		"a version with a leading zero": {resolvedV2("2", pin("b", "https://github.com/a/b",
			`{"version":"01.2.3"}`)), 0, 1, 0, []string{"resolved b      remote github.com"}},
		"an identity outside the grammar": {resolvedV2("2", pin("b c", "https://github.com/a/b",
			revision)), 1, 0, 0, nil},
		"an identity outside the grammar with values outside theirs": {resolvedV2("2",
			pin("b c", "https://GitHub.com/a/b", `{"revision":"short"}`)), 1, 0, 0, nil},
		"version 1 with an identity outside the grammar": {`{"object":{"pins":[{"package":"b c",` +
			`"repositoryURL":"https://GitHub.com/a/b%20c","state":{"revision":"short"}}]},"version":1}`,
			1, 0, 0, nil},
	} {
		result := parseResolved([]byte(testCase.file))
		if got := summary(result.Entries); !reflect.DeepEqual(got, testCase.want) ||
			result.Malformed || result.Dropped != testCase.dropped ||
			result.DroppedValues != testCase.values || result.UncheckedValues != testCase.unchecked {
			t.Errorf("%s: %q (%+v), want %q, %d dropped, %d values, %d unchecked", name, got, result,
				testCase.want, testCase.dropped, testCase.values, testCase.unchecked)
		}
	}
}

// stateV7 is a version 7 workspace state with the given dependencies and artifacts.
func stateV7(dependencies, artifacts []string) string {
	return `{"object":{"artifacts":[` + strings.Join(artifacts, ",") + `],"dependencies":[` +
		strings.Join(dependencies, ",") + `],"prebuilts":[]},"version":7}`
}

// dependency is a workspace state dependency with the given state.
func dependency(identity, kind, location, state string) string {
	return `{"basedOn":null,"packageRef":{"identity":"` + identity + `","kind":"` + kind +
		`","location":"` + location + `","name":"` + identity + `"},"state":` + state +
		`,"subpath":"` + identity + `"}`
}

// artifact is a workspace state artifact with the given source and kind.
func artifact(identity, target, source, path, kind string) string {
	return `{"kind":` + kind + `,"packageRef":{"identity":"` + identity +
		`","kind":"remoteSourceControl","location":"https://github.com/a/` + identity +
		`","name":"` + identity + `"},"path":"` + path + `","source":` + source +
		`,"targetName":"` + target + `"}`
}

const checksumA = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"

// TestStateForms: each dependency state and artifact form SwiftPM reads lists what it records.
func TestStateForms(t *testing.T) {
	checkout := `{"checkoutState":{"revision":"` + revisionA + `","version":"1.2.3"},"name":"sourceControlCheckout"}`
	dependencies := []string{
		dependency("swiftlint", "remoteSourceControl", "https://github.com/realm/SwiftLint.git", checkout),
		dependency("branchy", "remoteSourceControl", "https://github.com/a/branchy",
			`{"checkoutState":{"branch":"main","revision":"`+revisionB+`","version":"9.9.9"},"name":"checkout"}`),
		dependency("mona.linkedlist", "registry", "mona.linkedlist",
			`{"name":"registryDownload","version":"1.1.0","scmUrl":"https://github.com/mona/l"}`),
		dependency("lib", "fileSystem", "/opt/lib", `{"name":"fileSystem","path":"/opt/lib"}`),
		dependency("edited", "remoteSourceControl", "https://github.com/a/edited",
			`{"name":"edited","path":null}`),
		dependency("custom", "remoteSourceControl", "https://github.com/a/custom",
			`{"name":"custom","path":"/opt/custom","version":"2.0.0"}`),
		dependency("root", "root", "/opt/root", `{"name":"fileSystem","path":"/opt/root"}`),
	}
	artifacts := []string{
		artifact("swiftlint", "SwiftLintBinary", `{"checksum":"`+checksumA+`","type":"remote",`+
			`"url":"https://github.com/realm/SwiftLint/releases/download/0.63.2/SwiftLintBinary.artifactbundle.zip"}`,
			"/opt/a/SwiftLintBinary.artifactbundle",
			`{"typedArtifactsArchive":{"_0":["executable","notAType"]}}`),
		artifact("sdk", "SDK", `{"type":"local"}`, "/opt/a/SDK.xcframework", `{"xcframework":{}}`),
	}
	result := parseState([]byte(stateV7(dependencies, artifacts)))
	want := []string{
		"installed swiftlint swiftlint 1.2.3  0123456 checkout remote github.com",
		"installed branchy branchy  main 89abcde checkout remote github.com",
		"installed mona.linkedlist mona.linkedlist 1.1.0   registry_download registry ",
		"installed lib lib    local local ",
		"installed edited edited    edited remote github.com",
		"installed custom custom 2.0.0   custom remote github.com",
		"artifact swiftlint swiftlint     remote github.com",
		"artifact sdk sdk     local ",
	}
	if got := summary(result.Entries); !reflect.DeepEqual(got, want) || result.Dropped != 1 ||
		result.DroppedValues != 0 || result.Malformed {
		t.Errorf("parsed %q (%+v), want %q and the root package dropped", got, result, want)
	}
	if len(result.Entries) == len(want) {
		bundle, framework := result.Entries[6], result.Entries[7]
		if bundle.ArtifactKind != artifactArchive || bundle.ArtifactTypes != "executable" ||
			bundle.ArtifactTarget != "SwiftLintBinary" || bundle.ArtifactChecksum != checksumA ||
			framework.ArtifactKind != artifactXCFramework || framework.ArtifactChecksum != "" {
			t.Errorf("artifacts %+v and %+v", bundle, framework)
		}
	}
}

// TestMirroredPinWarning: the warning for a local pin whose location is a URL says why the file's rows
// are incomplete, after the opening words every values_unchecked row has.
func TestMirroredPinWarning(t *testing.T) {
	result := parsed(true, parseResolved([]byte(resolvedV2("3", pinV2(`"identity":"b",`+
		`"kind":"localSourceControl","location":"https://github.com/a/b","state":{"revision":"`+
		revisionA+`"}`)))))
	if len(result.Findings) != 1 {
		t.Fatalf("findings %v, want one", result.Findings)
	}
	text := result.Findings[0].Render(warnSentences)
	if !strings.HasPrefix(text, "locations in this SwiftPM file are in a form this table does not read a host from") ||
		!strings.Contains(text, "local pins") || !strings.Contains(text, "dependency mirror") {
		t.Errorf("warning %q, want its opening words and the local pin's cause", text)
	}
}

// TestIdentityWithBuildNumber: a local package whose directory Flutter names by a plugin's version and
// build number is listed, and so is a version 1 package name with a `+`.
func TestIdentityWithBuildNumber(t *testing.T) {
	const directory = "/opt/app/ios/Flutter/ephemeral/Packages/.packages/demo_plugin-0.8.13+6"
	state := parseState([]byte(stateV7([]string{dependency("demo_plugin-0.8.13+6", "fileSystem", directory,
		`{"name":"fileSystem","path":"`+directory+`"}`)}, nil)))
	resolved := parseResolved([]byte(`{"object":{"pins":[{"package":"Demo+Extras","repositoryURL":` +
		`"https://github.com/a/demo","state":{"revision":"` + revisionA + `"}}]},"version":1}`))
	for want, result := range map[string]parseResult{
		"installed demo_plugin-0.8.13+6 demo_plugin-0.8.13+6    local local ": state,
		"resolved demo Demo+Extras   0123456  remote github.com":              resolved,
	} {
		if got := summary(result.Entries); len(got) != 1 || got[0] != want ||
			len(parsed(true, result).Findings) != 0 {
			t.Errorf("parsed %q (%+v), want %q alone", got, result, want)
		}
	}
	if published := publish(row{Entry: entry{Identity: "demo_plugin-0.8.13+6", Name: "Demo+Extras",
		Source: sourceInstalled}}); published["package_identity"] != "demo_plugin-0.8.13+6" ||
		published["package_name"] != "Demo+Extras" {
		t.Errorf("published %v, want the identity and name", published)
	}
}

// TestArtifactKindAsString: the version 7 workspace state SwiftPM 6.1 writes, which has an artifact's
// kind as a string where 6.2 and later write an object, is read in full.
func TestArtifactKindAsString(t *testing.T) {
	for kind, want := range map[string]string{"xcframework": artifactXCFramework,
		"artifactsArchive": artifactArchive, "unknown": artifactUnknown} {
		result := parseState([]byte(stateV7(nil, []string{artifact("sdk", "SDK", `{"checksum":"`+checksumA+
			`","type":"remote","url":"https://corp.example.com/SDK.zip"}`, "/opt/a/SDK", `"`+kind+`"`)})))
		if got := parsed(false, result); len(result.Entries) != 1 || len(got.Findings) != 0 ||
			result.Entries[0].ArtifactKind != want || result.Entries[0].ArtifactTypes != "" ||
			result.Entries[0].ArtifactTarget != "SDK" || result.Entries[0].Host != "corp.example.com" {
			t.Errorf("%s: parsed %+v, findings %v, want one %s artifact", kind, result, got.Findings, want)
		}
	}
}

// TestStateVersions: version 5 takes an artifact's kind from its path, version 6 from a string,
// versions 1 to 4 and 8 are not read, and version 7 counts its prebuilts as dropped.
func TestStateVersions(t *testing.T) {
	prebuilt := `{"cModules":["_SwiftSyntaxCShims"],"checkoutPath":null,"identity":"swift-syntax",` +
		`"includePath":["Sources/_SwiftSyntaxCShims/include"],"libraryName":"SwiftSyntax",` +
		`"path":"/Users/placeholder/App/.build/prebuilts/swift-syntax/600.0.1/lib",` +
		`"products":["SwiftSyntax"],"version":"600.0.1"}`
	art := `{"packageRef":{"identity":"a","kind":"remoteSourceControl","location":"https://h/a",` +
		`"name":"a"},"path":"/x/A.artifactbundle","source":{"type":"local"},"targetName":"A"%s}`
	for name, testCase := range map[string]struct {
		file string
		kind string
		want parseResult
	}{
		"version 5": {`{"object":{"artifacts":[` + strings.Replace(art, "%s", "", 1) +
			`],"dependencies":[]},"version":5}`, artifactArchive, parseResult{}},
		"version 6": {`{"object":{"artifacts":[` + strings.Replace(art, "%s", `,"kind":"xcframework"`, 1) +
			`],"dependencies":[]},"version":6}`, artifactXCFramework, parseResult{}},
		"version 6 with an unknown kind": {`{"object":{"artifacts":[` +
			strings.Replace(art, "%s", `,"kind":"zip"`, 1) + `],"dependencies":[]},"version":6}`, "",
			parseResult{Malformed: true}},
		"version 7 with two kinds": {stateV7(nil, []string{strings.Replace(art, "%s",
			`,"kind":{"xcframework":{},"unknown":{}}`, 1)}), "", parseResult{Malformed: true}},
		"version 7 with prebuilts": {`{"object":{"artifacts":[],"dependencies":[],` +
			`"prebuilts":[` + prebuilt + `,` + strings.Replace(prebuilt, `"SwiftSyntax"`, `"SwiftParser"`, 1) +
			`]},"version":7}`, "", parseResult{Dropped: 2}},
		"version 7 with no prebuilts": {`{"object":{"artifacts":[],"dependencies":[]},"version":7}`,
			"", parseResult{Malformed: true}},
		"version 4": {`{"object":{"artifacts":[],"dependencies":[]},"version":4}`, "",
			parseResult{Unsupported: true}},
		"version 8": {`{"object":{"artifacts":[],"dependencies":[]},"version":8}`, "",
			parseResult{Unsupported: true}},
	} {
		got := parseState([]byte(testCase.file))
		kind := ""
		if len(got.Entries) == 1 {
			kind = got.Entries[0].ArtifactKind
		}
		got.Entries, got.FileVersion = nil, ""
		if !reflect.DeepEqual(got, testCase.want) || kind != testCase.kind {
			t.Errorf("%s: parsed %+v with kind %q, want %+v with %q", name, got, kind, testCase.want,
				testCase.kind)
		}
	}
}

// TestKindForPath: a version 5 artifact's kind comes from its last component's extension, as
// AbsolutePath's extension reads it, and a path AbsolutePath normalizes reports no kind.
func TestKindForPath(t *testing.T) {
	type verdict struct {
		kind string
		read bool
	}
	for path, want := range map[string]verdict{
		"/x/A.xcframework":      {artifactXCFramework, true},
		"/x/A.artifactbundle":   {artifactArchive, true},
		"/x/A.unknown":          {artifactUnknown, true},
		"/x/A.XCFramework":      {artifactUnknown, true},
		"/x/.xcframework":       {artifactUnknown, true},
		"/x/A.zip.xcframework":  {artifactXCFramework, true},
		"/x/A.":                 {artifactUnknown, true},
		"/x/A":                  {artifactUnknown, true},
		"/x.xcframework/A":      {artifactUnknown, true},
		"/x/A.artifactbundle/":  {"", false},
		"/x/A.xcframework/.":    {"", false},
		"/x//A.xcframework":     {"", false},
		"/x/./A.xcframework":    {"", false},
		"/x/A/../B.xcframework": {"", false},
	} {
		kind, read := kindForPath(path)
		if (verdict{kind, read}) != want {
			t.Errorf("kindForPath(%q) = %q, %v, want %+v", path, kind, read, want)
		}
	}
	// A version 5 file whose artifact path ends in `/` lists the artifact with no kind.
	file := `{"object":{"artifacts":[{"packageRef":{"identity":"a","kind":"remoteSourceControl",` +
		`"location":"https://h/a","name":"a"},"path":"/x/A.artifactbundle/","source":{"type":"local"},` +
		`"targetName":"A"}],"dependencies":[]},"version":5}`
	result := parseState([]byte(file))
	if len(result.Entries) != 1 || result.Entries[0].ArtifactKind != "" || result.DroppedValues != 1 {
		t.Errorf("parsed %+v, want one artifact with its kind dropped", result)
	}
}

// TestScmURLVersions: a registry download's scmUrl is read by version 7 alone, and versions 5
// and 6 ignore one of any type.
func TestScmURLVersions(t *testing.T) {
	registry := dependency("m.l", "registry", "m.l", `{"name":"registryDownload","version":"1.1.0","scmUrl":5}`)
	for version, malformed := range map[string]bool{"5": false, "6": false, "7": true} {
		file := `{"object":{"artifacts":[],"dependencies":[` + registry + `],"prebuilts":[]},"version":` +
			version + `}`
		result := parseState([]byte(file))
		if result.Malformed != malformed || (!malformed && len(result.Entries) != 1) {
			t.Errorf("version %s: parsed %+v, want malformed %v", version, result, malformed)
		}
	}
}

// TestRootArtifact: an artifact the project's own manifest declares, whose packageRef is the root
// package, is listed.
func TestRootArtifact(t *testing.T) {
	root := strings.Replace(artifact("app", "Tool", `{"checksum":"`+checksumA+`","type":"remote",`+
		`"url":"https://corp.example.com/Tool.artifactbundle.zip"}`, "/opt/a/Tool.artifactbundle",
		`{"typedArtifactsArchive":{"_0":["executable"]}}`),
		`"kind":"remoteSourceControl","location":"https://github.com/a/app"`,
		`"kind":"root","location":"/Users/placeholder/App"`, 1)
	result := parseState([]byte(stateV7(nil, []string{root})))
	want := []string{"artifact app app     remote corp.example.com"}
	if got := summary(result.Entries); !reflect.DeepEqual(got, want) || result.Dropped != 0 ||
		result.Malformed {
		t.Errorf("parsed %q (%+v), want %q", got, result, want)
	}
}

// TestArtifactKeysDistinct: two artifacts whose identity and target name differ only around a NUL
// are different entries to ManagedArtifacts, so the file is read: the artifact whose identity is
// in the grammar is listed, and the other is dropped.
func TestArtifactKeysDistinct(t *testing.T) {
	local := func(identity, target string) string {
		return artifact(identity, target, `{"type":"local"}`, "/opt/a/T.xcframework", `{"xcframework":{}}`)
	}
	good := dependency("b", "remoteSourceControl", "https://h/b",
		`{"checkoutState":{"revision":"`+revisionA+`"},"name":"checkout"}`)
	result := parseState([]byte(stateV7([]string{good}, []string{local(`a\u0000b`, "c"), local("a", `b\u0000c`)})))
	if result.Malformed || len(result.Entries) != 2 || result.Dropped != 1 {
		t.Errorf("parsed %+v, want the dependency and one artifact listed and one dropped", result)
	}
}

// TestArtifactTargetsCanonicallyEquivalent: ManagedArtifacts compares target names as Swift
// strings, so two whose Unicode forms are canonically equivalent are one target, and SwiftPM
// refuses the file. A non-ASCII target name is not read.
func TestArtifactTargetsCanonicallyEquivalent(t *testing.T) {
	local := func(target string) string {
		return artifact("a", target, `{"type":"local"}`, "/opt/a/T.xcframework", `{"xcframework":{}}`)
	}
	result := parseState([]byte(stateV7(nil, []string{local(`\u00e9`), local(`e\u0301`)})))
	if !result.FormUnsupported || len(result.Entries) != 0 {
		t.Errorf("parsed %+v, want formUnsupported and nothing listed", result)
	}
}

// TestArtifactTypesCanonicallyEquivalent: ArtifactType(rawValue:) compares as Swift strings, so
// swiftSD followed by the Kelvin sign, canonically equivalent to K, is swiftSDK to SwiftPM. A
// non-ASCII type leaves artifact_types empty and is counted.
func TestArtifactTypesCanonicallyEquivalent(t *testing.T) {
	kelvin := artifact("a", "T", `{"type":"local"}`, "/opt/a/T.artifactbundle",
		`{"typedArtifactsArchive":{"_0":["executable","swiftSDK"]}}`)
	result := parseState([]byte(stateV7(nil, []string{kelvin})))
	if result.Malformed || result.FormUnsupported || len(result.Entries) != 1 ||
		result.Entries[0].ArtifactTypes != "" || result.DroppedValues != 1 {
		t.Errorf("parsed %+v, want the artifact listed with no types and one value dropped", result)
	}
}

// TestArtifactPackageLocationUnread:an artifact's package location, which its row does not
// report, is not read, so a form whose host this table does not read leaves the file complete.
func TestArtifactPackageLocationUnread(t *testing.T) {
	local := strings.Replace(artifact("sdk", "SDK", `{"type":"local"}`, "/opt/a/SDK.xcframework",
		`{"xcframework":{}}`), "https://github.com/a/sdk", "https://GitHub.com/Org/SDK.git", 1)
	result := parseState([]byte(stateV7(nil, []string{local})))
	want := []string{"artifact sdk sdk     local "}
	if got := summary(result.Entries); !reflect.DeepEqual(got, want) || result.UncheckedValues != 0 ||
		result.DroppedValues != 0 {
		t.Errorf("parsed %q (%+v), want %q with nothing counted", got, result, want)
	}
}

// TestPrebuiltsChecked: SwiftPM decodes each version 7 prebuilt and refuses the file for one it
// cannot decode, or two with one identity and library name.
func TestPrebuiltsChecked(t *testing.T) {
	prebuilt := `{"cModules":[],"identity":"swift-syntax","libraryName":"SwiftSyntax",` +
		`"path":"/opt/p/lib","products":["SwiftSyntax"],"version":"600.0.1"}`
	good := dependency("b", "remoteSourceControl", "https://h/b",
		`{"checkoutState":{"revision":"`+revisionA+`"},"name":"checkout"}`)
	for name, testCase := range map[string]struct {
		prebuilts string
		want      parseResult
	}{
		"a minimal prebuilt": {prebuilt, parseResult{Dropped: 1}},
		"a number":           {`123`, parseResult{Malformed: true}},
		"an empty object":    {`{}`, parseResult{Malformed: true}},
		"a relative path": {strings.Replace(prebuilt, `"/opt/p/lib"`, `"lib"`, 1),
			parseResult{Malformed: true}},
		"a version SwiftPM refuses": {strings.Replace(prebuilt, `"600.0.1"`, `"600.0"`, 1),
			parseResult{Malformed: true}},
		"a relative checkout path": {strings.Replace(prebuilt, `"cModules"`, `"checkoutPath":"c","cModules"`, 1),
			parseResult{Malformed: true}},
		"an absolute include path": {strings.Replace(prebuilt, `"cModules"`, `"includePath":["/i"],"cModules"`, 1),
			parseResult{Malformed: true}},
		"a numeric product": {strings.Replace(prebuilt, `["SwiftSyntax"]`, `[1]`, 1),
			parseResult{Malformed: true}},
		"no cModules": {strings.Replace(prebuilt, `"cModules":[],`, ``, 1), parseResult{Malformed: true}},
		"two with one library": {prebuilt + `,` + strings.Replace(prebuilt, `"swift-syntax"`, `"Swift-Syntax"`, 1),
			parseResult{Malformed: true}},
		"a non-ASCII identity": {strings.Replace(prebuilt, `"swift-syntax"`, `"swift-sýntax"`, 1),
			parseResult{FormUnsupported: true}},
		"two whose library names are canonically equivalent": {
			strings.Replace(prebuilt, `"SwiftSyntax",`, `"\u00e9",`, 1) + `,` +
				strings.Replace(prebuilt, `"SwiftSyntax",`, `"e\u0301",`, 1),
			parseResult{FormUnsupported: true}},
		"two whose identity and library differ around a NUL": {
			strings.Replace(strings.Replace(prebuilt, `"swift-syntax"`, `"a\u0000b"`, 1), `"SwiftSyntax",`, `"c",`, 1) +
				`,` + strings.Replace(strings.Replace(prebuilt, `"swift-syntax"`, `"a"`, 1), `"SwiftSyntax",`,
				`"b\u0000c",`, 1),
			parseResult{Dropped: 2}},
	} {
		file := `{"object":{"artifacts":[],"dependencies":[` + good + `],"prebuilts":[` +
			testCase.prebuilts + `]},"version":7}`
		got := parseState([]byte(file))
		if !got.Malformed && !got.FormUnsupported {
			got.Entries = nil
		}
		got.FileVersion = ""
		if !reflect.DeepEqual(got, testCase.want) {
			t.Errorf("%s: parsed %+v, want %+v", name, got, testCase.want)
		}
	}
}

// TestDroppedEntryValuesNotCounted: a dependency or artifact that is not listed does not count its
// values as dropped or unchecked.
func TestDroppedEntryValuesNotCounted(t *testing.T) {
	root := dependency("root", "root", "/opt/root",
		`{"checkoutState":{"revision":"short","version":"01.2.3"},"name":"checkout"}`)
	unlisted := artifact("b c", "T T", `{"checksum":"short","type":"remote","url":"https://GitHub.com/x"}`,
		"/x/T.xcframework", `{"typedArtifactsArchive":{"_0":["executable","staticLibrary","swiftSDK",`+
			`"executable","staticLibrary","swiftSDK","executable","staticLibrary","swiftSDK"]}}`)
	result := parseState([]byte(stateV7([]string{root}, []string{unlisted})))
	if result.Malformed || len(result.Entries) != 0 || result.Dropped != 2 || result.DroppedValues != 0 ||
		result.UncheckedValues != 0 {
		t.Errorf("parsed %+v, want two entries dropped and no values counted", result)
	}
}

// TestSlashThenCombiningMark: Swift reads `/` followed by a combining mark as one Character that is
// not `/`, so SwiftPM refuses it as an absolute path and reads it as a relative one. Such a path is
// not read either way.
func TestSlashThenCombiningMark(t *testing.T) {
	defer func(saved bool) { windowsPaths = saved }(windowsPaths)
	windowsPaths = false
	for _, path := range []string{"/\u0301", "/\u0301opt/lib", "/\u00e9"} {
		if got := checkAbsolutePath(path); !errors.Is(got, errUnsupported) {
			t.Errorf("checkAbsolutePath(%q) = %v, want %v", path, got, errUnsupported)
		}
		if got := checkRelativePath(path); !errors.Is(got, errUnsupported) {
			t.Errorf("checkRelativePath(%q) = %v, want %v", path, got, errUnsupported)
		}
	}
	pin := `{"version":2,"pins":[{"identity":"lib","kind":"localSourceControl","location":"/\u0301",` +
		`"state":{"revision":"` + revisionA + `"}}]}`
	good := dependency("b", "remoteSourceControl", "https://h/b",
		`{"checkoutState":{"revision":"`+revisionA+`"},"name":"checkout"}`)
	subpath := strings.Replace(good, `"subpath":"b"`, `"subpath":"/\u0301"`, 1)
	for name, got := range map[string]parseResult{
		"a local pin":            parseResolved([]byte(pin)),
		"a dependency's subpath": parseState([]byte(stateV7([]string{subpath}, nil))),
	} {
		if !got.FormUnsupported || len(got.Entries) != 0 {
			t.Errorf("%s: parsed %+v, want formUnsupported and nothing listed", name, got)
		}
	}
}

// TestWindowsPaths: on Windows a drive path is an absolute local path, a `\` in a version 1
// location or a relative path, and an absolute path in another form, are not read, and a path
// starting with `/` is not taken as absolute.
func TestWindowsPaths(t *testing.T) {
	defer func(saved bool) { windowsPaths = saved }(windowsPaths)
	for _, windows := range []bool{false, true} {
		windowsPaths = windows
		for path, want := range map[string][2]error{
			"/opt/lib":       {nil, errUnsupported},
			`C:\lib`:         {errMalformed, nil},
			`c:\lib`:         {errMalformed, nil},
			`C:lib`:          {errMalformed, errUnsupported},
			`C:/lib`:         {errMalformed, errUnsupported},
			`\\server\share`: {errMalformed, errUnsupported},
			"lib":            {errMalformed, errMalformed},
			"https://h/lib":  {errMalformed, errMalformed},
		} {
			index := 0
			if windows {
				index = 1
			}
			if got := checkAbsolutePath(path); !errors.Is(got, want[index]) || (got == nil) != (want[index] == nil) {
				t.Errorf("windows %v: checkAbsolutePath(%q) = %v, want %v", windows, path, got, want[index])
			}
		}
	}
	art := artifact("a", "T", `{"type":"local"}`, `C:\\Users\\placeholder\\T.artifactbundle`,
		`{"typedArtifactsArchive":{"_0":["executable"]}}`)
	good := dependency("b", "remoteSourceControl", "https://h/b",
		`{"checkoutState":{"revision":"`+revisionA+`"},"name":"checkout"}`)
	backslashSubpath := strings.Replace(good, `"subpath":"b"`, `"subpath":"C:\\b"`, 1)
	v1Local := `{"object":{"pins":[{"repositoryURL":"C:\\Users\\placeholder\\lib",` +
		`"state":{"revision":"` + revisionA + `"}}]},"version":1}`
	state := func(dependencies, artifacts []string) func() parseResult {
		return func() parseResult { return parseState([]byte(stateV7(dependencies, artifacts))) }
	}
	for _, testCase := range []struct {
		name    string
		windows bool
		parse   func() parseResult
		entries int
		want    parseResult
	}{
		{"a drive artifact path on Windows", true, state(nil, []string{art}), 1, parseResult{}},
		{"a drive artifact path elsewhere", false, state(nil, []string{art}), 0,
			parseResult{Malformed: true}},
		{"a backslash subpath on Windows", true, state([]string{backslashSubpath}, nil), 0,
			parseResult{FormUnsupported: true}},
		{"a backslash subpath elsewhere", false, state([]string{backslashSubpath}, nil), 1,
			parseResult{}},
		{"a version 1 drive location on Windows", true,
			func() parseResult { return parseResolved([]byte(v1Local)) }, 0,
			parseResult{FormUnsupported: true}},
	} {
		windowsPaths = testCase.windows
		got := testCase.parse()
		entries := len(got.Entries)
		got.Entries, got.FileVersion = nil, ""
		if entries != testCase.entries || !reflect.DeepEqual(got, testCase.want) {
			t.Errorf("%s: parsed %d entries %+v, want %d %+v", testCase.name, entries, got,
				testCase.entries, testCase.want)
		}
	}
}

// TestStateRefused: a workspace state SwiftPM discards is malformed, and one outside the forms
// this table reads is formUnsupported.
func TestStateRefused(t *testing.T) {
	checkout := `{"checkoutState":{"revision":"` + revisionA + `"},"name":"checkout"}`
	good := dependency("b", "remoteSourceControl", "https://h/b", checkout)
	for name, testCase := range map[string]struct {
		file string
		want parseResult
	}{
		"two dependencies, one identity": {stateV7([]string{good,
			dependency("B", "remoteSourceControl", "https://h/c", checkout)}, nil), parseResult{Malformed: true}},
		"an unknown state": {stateV7([]string{dependency("b", "remoteSourceControl", "https://h/b",
			`{"name":"downloaded"}`)}, nil), parseResult{Malformed: true}},
		"no basedOn": {stateV7([]string{strings.Replace(good, `"basedOn":null,`, "", 1)}, nil),
			parseResult{Malformed: true}},
		"a basedOn on a checkout": {stateV7([]string{strings.Replace(good, `"basedOn":null`,
			`"basedOn":`+good, 1)}, nil), parseResult{FormUnsupported: true}},
		"an absolute subpath": {stateV7([]string{strings.Replace(good, `"subpath":"b"`,
			`"subpath":"/b"`, 1)}, nil), parseResult{Malformed: true}},
		"a relative local path": {stateV7([]string{dependency("lib", "fileSystem", "/opt/lib",
			`{"name":"local","path":"lib"}`)}, nil), parseResult{Malformed: true}},
		"a registry version that is not semantic": {stateV7([]string{dependency("m.l", "registry",
			"m.l", `{"name":"registryDownload","version":"v1"}`)}, nil), parseResult{Malformed: true}},
		"two artifacts, one target": {stateV7(nil, []string{
			artifact("a", "T", `{"type":"local"}`, "/x/T.xcframework", `{"xcframework":{}}`),
			artifact("A", "T", `{"type":"local"}`, "/y/T.xcframework", `{"xcframework":{}}`)}),
			parseResult{Malformed: true}},
		"a remote artifact with no checksum": {stateV7(nil, []string{artifact("a", "T",
			`{"type":"remote","url":"https://h/T.zip"}`, "/x/T.xcframework", `{"xcframework":{}}`)}),
			parseResult{Malformed: true}},
		"an artifact kind string SwiftPM 6.1 does not name": {stateV7(nil, []string{artifact("a", "T",
			`{"type":"local"}`, "/x/T.artifactbundle", `"typedArtifactsArchive"`)}), parseResult{Malformed: true}},
		"an artifact kind as a string and one as an object": {stateV7(nil, []string{
			artifact("a", "T", `{"type":"local"}`, "/x/T.xcframework", `"xcframework"`),
			artifact("b", "U", `{"type":"local"}`, "/y/U.xcframework", `{"xcframework":{}}`)}),
			parseResult{Malformed: true}},
		"an artifact kind with two cases": {stateV7(nil, []string{artifact("a", "T", `{"type":"local"}`,
			"/x/T.xcframework", `{"xcframework":{},"unknown":{}}`)}), parseResult{Malformed: true}},
		"an artifact kind with no case": {stateV7(nil, []string{artifact("a", "T", `{"type":"local"}`,
			"/x/T.xcframework", `{}`)}), parseResult{Malformed: true}},
		"an artifact kind with an unknown case": {stateV7(nil, []string{artifact("a", "T", `{"type":"local"}`,
			"/x/T.xcframework", `{"macro":{}}`)}), parseResult{Malformed: true}},
		"an artifact kind with a case and an unknown key": {stateV7(nil, []string{artifact("a", "T",
			`{"type":"local"}`, "/x/T.xcframework", `{"xcframework":{},"macro":{}}`)}),
			parseResult{FormUnsupported: true}},
		// Foundation keeps the first of a repeated key, so SwiftPM reads this one.
		"an artifact kind with one case twice": {stateV7(nil, []string{artifact("a", "T",
			`{"type":"local"}`, "/x/T.xcframework", `{"xcframework":{},"xcframework":{}}`)}),
			parseResult{FormUnsupported: true}},
		"a relative artifact path": {stateV7(nil, []string{artifact("a", "T", `{"type":"local"}`,
			"T.xcframework", `{"xcframework":{}}`)}), parseResult{Malformed: true}},
	} {
		got := parseState([]byte(testCase.file))
		got.FileVersion = ""
		if !reflect.DeepEqual(got, testCase.want) {
			t.Errorf("%s: parsed %+v, want %+v", name, got, testCase.want)
		}
	}
}

// TestEditedBasedOn: an edited dependency's basedOn, a dependency with a null basedOn, is checked
// whole, and one SwiftPM refuses makes the file malformed.
func TestEditedBasedOn(t *testing.T) {
	based := dependency("b", "remoteSourceControl", "https://h/b",
		`{"checkoutState":{"revision":"`+revisionA+`"},"name":"checkout"}`)
	edited := strings.Replace(dependency("b", "remoteSourceControl", "https://h/b",
		`{"name":"edited","path":"/Users/placeholder/b"}`), `"basedOn":null`, `"basedOn":`+based, 1)
	if result := parseState([]byte(stateV7([]string{edited}, nil))); result.Malformed ||
		len(result.Entries) != 1 || result.Entries[0].State != stateEdited {
		t.Errorf("parsed %+v, want one edited dependency", result)
	}
	for _, broken := range []string{
		strings.Replace(edited, `"name":"checkout"`, `"name":"nothing"`, 1),
		strings.Replace(edited, `"},"name":"checkout"`, `","version":"1.2.3+a+b"},"name":"checkout"`, 1),
	} {
		if result := parseState([]byte(stateV7([]string{broken}, nil))); !result.Malformed {
			t.Errorf("parsed %+v, want malformed", result)
		}
	}
}

// TestCheckVersion: a version is reported, read and not reported, or refused, as
// Version(versionString:) reads it.
func TestCheckVersion(t *testing.T) {
	for version, want := range map[string]versionVerdict{
		"1.2.3": versionReported, "0.0.0": versionReported, "1.0.0-": versionReported,
		"1.0.0-rc.1+exp.sha.5114f85": versionReported, "1.0.0+20130313144700": versionReported,
		"01.2.3": versionNotReported, "1.2.03": versionNotReported,
		"1234567890123456789.0.0": versionNotReported,
		"1.2":                     versionRefused, "1.2.3.4": versionRefused, "v1.2.3": versionRefused,
		"1.2.3-a_b": versionRefused, "1..3": versionRefused, "": versionRefused,
		"1.2.3-é": versionRefused, "1.2.3+a+b": versionRefused, "1.2.3-rc+a+b": versionRefused,
		"9223372036854775807.0.0": versionNotReported, "00000000000000000009.0.0": versionNotReported,
		"9223372036854775808.0.0": versionRefused, "99999999999999999999.0.0": versionRefused,
		"1.0.0-" + strings.Repeat("a", maxVersionLen-6): versionReported,
		"1.0.0-" + strings.Repeat("a", maxVersionLen-5): versionNotReported,
	} {
		if got := checkVersion(version); got != want {
			t.Errorf("checkVersion(%q) = %d, want %d", version, got, want)
		}
	}
}

// TestPublishedHost: publish reports a host only in the form validHost accepts, so a host written
// as another address or port is never reported.
func TestPublishedHost(t *testing.T) {
	for host, want := range map[string]string{
		"github.com":            "github.com",
		"127.1":                 "",
		"github.com:0443":       "",
		"xn--bcher-kva.example": "",
	} {
		published := publish(row{Entry: entry{Identity: "demo", Source: sourceResolved, Kind: kindRemote,
			Host: host}})
		if published["resolved_host"] != want {
			t.Errorf("publish with host %q: resolved_host = %q, want %q", host, published["resolved_host"], want)
		}
	}
}

// TestLocationHost: the host is read from each location form this table reads.
func TestLocationHost(t *testing.T) {
	for location, want := range map[string]struct {
		host    string
		verdict hostVerdict
	}{
		"https://github.com/a/b.git":                      {"github.com", hostRead},
		"http://corp.example.com:8080/a/b":                {"corp.example.com:8080", hostRead},
		"ssh://git@corp.example.com/a/b":                  {"corp.example.com", hostRead},
		"git://corp.example.com/a/b":                      {"corp.example.com", hostRead},
		"git@github.com:a/b.git":                          {"github.com", hostRead},
		"https://github.com":                              {"github.com", hostRead},
		"ssh://deploy@corp.example.com/a/b":               {"", hostDropped},
		"deploy@github.com:a/b.git":                       {"", hostDropped},
		"https://u:p@github.com/a/b":                      {"", hostDropped},
		"ssh://git@user:pass@github.com/org/demo.git":     {"", hostDropped},
		"ssh://git@git@github.com/a/b":                    {"", hostDropped},
		"https://github.com/a/b#frag":                     {"", hostDropped},
		"github.com:a/b":                                  {"", hostUnchecked},
		"ftp://github.com/a/b":                            {"", hostUnchecked},
		"https://github.com/a b":                          {"", hostUnchecked},
		"https://[::1]/a/b":                               {"", hostUnchecked},
		"https://127.0.0.1/a/b":                           {"127.0.0.1", hostRead},
		"https://github.com:443/a/b":                      {"github.com:443", hostRead},
		"https://127.1/a/b":                               {"", hostUnchecked},
		"https://0x7f.0.0.1/a/b":                          {"", hostUnchecked},
		"https://1.2.3.04/a/b":                            {"", hostUnchecked},
		"https://2130706433/a/b":                          {"", hostUnchecked},
		"git@127.1:a/b.git":                               {"", hostUnchecked},
		"https://xn--bcher-kva.example/a/b":               {"", hostUnchecked},
		"https://github.com:0443/a/b":                     {"", hostUnchecked},
		"https://github.com:0/a/b":                        {"", hostUnchecked},
		"https://github.com:99999/a/b":                    {"", hostUnchecked},
		"https://github..com/a/b":                         {"", hostUnchecked},
		"https://a-.example.com/a/b":                      {"", hostUnchecked},
		"https://a.-b.com/a/b":                            {"", hostUnchecked},
		"https://" + strings.Repeat("a", 64) + ".com/a/b": {"", hostUnchecked},
	} {
		host, verdict := locationHost(location)
		if host != want.host || verdict != want.verdict {
			t.Errorf("locationHost(%q) = %q, %d, want %q, %d", location, host, verdict, want.host,
				want.verdict)
		}
	}
}
