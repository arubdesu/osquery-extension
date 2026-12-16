package java_runtimes

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestRealReleaseFiles: each copied release file gives the values its vendor build wrote, with
// nothing unread or dropped. The jlinked Zulu runtime has no JAVA_RUNTIME_VERSION, so its
// column is empty rather than inferred. The synthetic JDK 8 file is flagged, and its vendor and
// runtime version are empty.
func TestRealReleaseFiles(t *testing.T) {
	for dir, want := range map[string]release{
		"real/zulu-17-macos": {vendor: "Azul Systems, Inc.", vendorVersion: "Zulu17.40+19-CA",
			javaVersion: "17.0.6", osName: "Darwin", osArch: "x86_64"},
		"real/temurin-17-windows": {vendor: "Eclipse Adoptium", vendorVersion: "Temurin-17.0.13+11",
			javaVersion: "17.0.13", runtimeVersion: "17.0.13+11", osName: "Windows", osArch: "x86_64"},
		"real/corretto-17-linux": {vendor: "Amazon.com Inc.", vendorVersion: "Corretto-17.0.4.9.1",
			javaVersion: "17.0.4.1", osName: "Linux", osArch: "x86_64"},
		"real/jbr-17-windows": {vendor: "JetBrains s.r.o.", javaVersion: "17.0.11",
			runtimeVersion: "17.0.11+0--11852314", osName: "Windows", osArch: "x86_64"},
		"synthetic/openjdk-21-macos": {vendor: "N/A", javaVersion: "21.0.2",
			runtimeVersion: "21.0.2+13", osName: "Darwin", osArch: "aarch64"},
		"synthetic/openjdk-8-linux": {javaVersion: "1.8.0_402", osName: "Linux", osArch: "amd64",
			legacy: true},
	} {
		data, err := os.ReadFile(filepath.Join("testdata", dir, releaseFile))
		if err != nil {
			t.Fatal(err)
		}
		got, ok := parseRelease(data)
		if !ok || got != want {
			t.Errorf("%s: parsed %+v (ok %v), want %+v", dir, got, ok, want)
		}
	}
}

// TestReleaseLines: the forms a line can take, and what is counted rather than reported.
func TestReleaseLines(t *testing.T) {
	for name, testCase := range map[string]struct {
		content string
		want    release
		ok      bool
	}{
		"unquoted value jlink writes as given": {`JAVA_VERSION=21.0.2`,
			release{javaVersion: "21.0.2"}, true},
		"CR LF line ends": {"JAVA_VERSION=\"21\"\r\nOS_ARCH=\"aarch64\"\r\n",
			release{javaVersion: "21", osArch: "aarch64"}, true},
		"a line in neither form": {"JAVA_VERSION=\"21\"\nIMPLEMENTOR=\"a\"b\"\n# comment\n",
			release{javaVersion: "21", unread: 2}, true},
		"the same key twice with different values": {"JAVA_VERSION=\"21\"\nJAVA_VERSION=\"17\"\n",
			release{dropped: 1}, true},
		"the same key twice with one value": {"JAVA_VERSION=\"21\"\nJAVA_VERSION=\"21\"\n",
			release{javaVersion: "21"}, true},
		"a value outside its grammar": {"JAVA_VERSION=\"21\"\nOS_ARCH=\"x86 64\"\n",
			release{javaVersion: "21", dropped: 1}, true},
		"a credential in a value": {"JAVA_VERSION=\"21\"\nIMPLEMENTOR_VERSION=\"ghp_" +
			strings.Repeat("a", 36) + "\"\n", release{javaVersion: "21", dropped: 1}, true},
		"no JAVA_VERSION": {`IMPLEMENTOR="Example"`, release{vendor: "Example", noVersion: true}, true},
		"a NUL byte":      {"JAVA_VERSION=\"21\"\x00", release{}, false},
		"invalid UTF-8":   {"JAVA_VERSION=\"21\xff\"", release{}, false},
		"too many lines":  {strings.Repeat("A=\"b\"\n", maxReleaseLines), release{}, false},
	} {
		got, ok := parseRelease([]byte(testCase.content))
		if ok != testCase.ok || got != testCase.want {
			t.Errorf("%s: parsed %+v (ok %v), want %+v (ok %v)", name, got, ok, testCase.want, testCase.ok)
		}
	}
}

// TestInfoPlist: the bundle identifier and version are read from an XML property list, a value
// that is not a string or fails its grammar is counted, and data that is not a property list is
// reported as such.
func TestInfoPlist(t *testing.T) {
	data, err := os.ReadFile(filepath.Join("testdata", "synthetic", "openjdk-21-macos", plistFile))
	if err != nil {
		t.Fatal(err)
	}
	var found release
	if !parsePlist(data, &found) || found.bundleID != "net.java.openjdk.jdk" ||
		found.bundleVersion != "13" || found.dropped != 0 {
		t.Errorf("parsed %+v, want net.java.openjdk.jdk 13", found)
	}
	odd := `<?xml version="1.0" encoding="UTF-8"?><plist version="1.0"><dict>` +
		`<key>CFBundleIdentifier</key><integer>4</integer>` +
		`<key>CFBundleVersion</key><string>1 2</string></dict></plist>`
	found = release{}
	if !parsePlist([]byte(odd), &found) || found.dropped != 2 || found.bundleID != "" {
		t.Errorf("parsed %+v, want both values dropped", found)
	}
	if parsePlist([]byte("not a plist"), &release{}) {
		t.Errorf("text that is not a property list was parsed")
	}
}

// TestParseReleaseBoundsItsAllocations: a release file at the size cap is parsed in a bounded
// number of allocations, so a large file a user writes costs no more than the cap allows. The
// race detector inflates what each allocation costs, so the bound applies without it.
func TestParseReleaseBoundsItsAllocations(t *testing.T) {
	if raceEnabled {
		t.Skip("the race detector changes allocation counts")
	}
	line := "MODULES=\"" + strings.Repeat("java.base ", 60) + "\"\n"
	data := []byte(strings.Repeat(line, maxReleaseSize/len(line)))
	allocations := testing.AllocsPerRun(5, func() { parseRelease(data) })
	if allocations > 2000 {
		t.Errorf("%v allocations parsing a %d byte file, want at most 2000", allocations, len(data))
	}
}
