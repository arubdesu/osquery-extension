package java_runtimes

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// TestVendorReleaseFiles: each release file, written in the form a vendor build writes, gives
// the values in it, with nothing unread or dropped. The jlinked Zulu runtime has no
// JAVA_RUNTIME_VERSION, so its column is empty rather than inferred. The Temurin file has
// Adoptium's added keys and mixed CR LF and LF line ends, and the JBR file's keys are unsorted.
// The JDK 8 file is flagged, and its vendor and runtime version are empty.
func TestVendorReleaseFiles(t *testing.T) {
	for dir, want := range map[string]release{
		"synthetic/zulu-17-macos-jlinked": {vendor: "Azul Systems, Inc.", vendorVersion: "Zulu17.40+19-CA",
			javaVersion: "17.0.6", osName: "Darwin", osArch: "x86_64"},
		"synthetic/temurin-17-windows": {vendor: "Eclipse Adoptium", vendorVersion: "Temurin-17.0.13+11",
			javaVersion: "17.0.13", runtimeVersion: "17.0.13+11", osName: "Windows", osArch: "x86_64"},
		"synthetic/corretto-17-linux": {vendor: "Amazon.com Inc.", vendorVersion: "Corretto-17.0.4.9.1",
			javaVersion: "17.0.4.1", osName: "Linux", osArch: "x86_64"},
		"synthetic/jbr-17-windows-unsorted": {vendor: "JetBrains s.r.o.", javaVersion: "17.0.11",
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
		// The build's version number has up to seven positions, the last three set by
		// --with-version-extra1 to 3 (make/autoconf/jdk-version.m4 in openjdk/jdk21u), and jlink
		// writes every position (ReleaseInfoPlugin.java). An eighth is not one the build writes.
		"seven version positions": {`JAVA_VERSION="21.0.2.0.0.0.1"`,
			release{javaVersion: "21.0.2.0.0.0.1"}, true},
		"eight version positions": {`JAVA_VERSION="21.0.2.0.0.0.1.1"`, release{dropped: 1}, true},
		"CR LF line ends": {"JAVA_VERSION=\"21\"\r\nOS_ARCH=\"aarch64\"\r\n",
			release{javaVersion: "21", osArch: "aarch64"}, true},
		"a line in neither form": {"JAVA_VERSION=\"21\"\nIMPLEMENTOR=\"a\"b\"\n# comment\n",
			release{javaVersion: "21", unread: 2}, true},
		"the same key twice with different values": {"JAVA_VERSION=\"21\"\nJAVA_VERSION=\"17\"\n",
			release{dropped: 1}, true},
		"a valid value beside a malformed one for the same key": {
			"JAVA_VERSION=\"21.0.8\"\nJAVA_VERSION=\"17.0.16\n", release{unread: 1, dropped: 1}, true},
		"the same key twice with one value": {"JAVA_VERSION=\"21\"\nJAVA_VERSION=\"21\"\n",
			release{javaVersion: "21"}, true},
		"a value outside its grammar": {"JAVA_VERSION=\"21\"\nOS_ARCH=\"x86 64\"\n",
			release{javaVersion: "21", dropped: 1}, true},
		"a credential in a value": {"JAVA_VERSION=\"21\"\nIMPLEMENTOR_VERSION=\"ghp_" +
			strings.Repeat("a", 36) + "\"\n", release{javaVersion: "21", dropped: 1}, true},
		"no JAVA_VERSION": {`IMPLEMENTOR="Example"`, release{vendor: "Example", noVersion: true}, true},
		"a NUL byte":      {"JAVA_VERSION=\"21\"\x00", release{}, false},
		"invalid UTF-8":   {"JAVA_VERSION=\"21\xff\"", release{}, false},
		"too many lines":  {strings.Repeat("A=\"b\"\n", maxReleaseLines+1), release{}, false},
		"as many lines as the cap, the last ended by a line feed": {"JAVA_VERSION=\"21\"\n" +
			strings.Repeat("A=\"b\"\n", maxReleaseLines-1), release{javaVersion: "21"}, true},
		"a vendor's unquoted JSON and lower-case key": {"JAVA_VERSION=\"21\"\n" +
			`COMMIT_INFO={"compiler":{"commit.rev":"abc"}}` + "\ncomponent_catalog=\"https://x\"\n",
			release{javaVersion: "21"}, true},
		"a reported key whose value is in neither form": {"JAVA_VERSION=\"21\"\nOS_ARCH=\"a\"b\"\n",
			release{javaVersion: "21", unread: 1}, true},
		"a JDK 8 version written again as another": {"JAVA_VERSION=\"1.8.0_402\"\nJAVA_VERSION=\"17.0.6\"\n",
			release{dropped: 1, legacy: true}, true},
		"a JDK 8 version outside its grammar": {`JAVA_VERSION="1.8.0_402 extra"`,
			release{dropped: 1, legacy: true}, true},
	} {
		got, ok := parseRelease([]byte(testCase.content))
		if ok != testCase.ok || got != testCase.want {
			t.Errorf("%s: parsed %+v (ok %v), want %+v (ok %v)", name, got, ok, testCase.want, testCase.ok)
		}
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
	last := "JAVA_VERSION=\"21.0.2\"\n"
	data := []byte(strings.Repeat(line, (maxReleaseSize-len(last))/len(line)) + last)
	if found, ok := parseRelease(data); !ok || found.javaVersion != "21.0.2" {
		t.Fatalf("parsed %+v (ok %v) from a %d byte file, want JAVA_VERSION 21.0.2", found, ok,
			len(data))
	}
	allocations := testing.AllocsPerRun(5, func() { parseRelease(data) })
	if allocations > 2000 {
		t.Errorf("%v allocations parsing a %d byte file, want at most 2000", allocations, len(data))
	}
}

// TestReportedValuesDoNotKeepTheReleaseFile: a reported value is copied out of the release file,
// so a row keeps only its values and not the whole file it was read from. Each file is read into
// its own buffer after the first sample, as each release file of a scan is, so a value that keeps
// its buffer keeps one file each.
func TestReportedValuesDoNotKeepTheReleaseFile(t *testing.T) {
	content := `JAVA_VERSION="21.0.2"` + "\nMODULES=\"" + strings.Repeat("m", 60<<10) + "\"\n"
	const files = 64
	var before, after runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&before)
	kept := make([]release, files)
	for i := range kept {
		parsed, ok := parseRelease([]byte(content))
		if !ok || parsed.javaVersion != "21.0.2" {
			t.Fatalf("parsed %+v, %v", parsed, ok)
		}
		kept[i] = parsed
	}
	runtime.GC()
	runtime.ReadMemStats(&after)
	runtime.KeepAlive(kept)
	if grown := int64(after.HeapAlloc) - int64(before.HeapAlloc); grown > 1<<20 {
		t.Errorf("%d release values keep %d bytes of heap, want under 1 MiB", files, grown)
	}
}
