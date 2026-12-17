package java_runtimes

import (
	"os"
	"path/filepath"
	"runtime"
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

// TestInfoPlist: the bundle identifier and version are read from an XML property list, a value
// that is not a string or fails its grammar is counted, and data that is not a property list,
// whole, is reported as such.
func TestInfoPlist(t *testing.T) {
	data, err := os.ReadFile(filepath.Join("testdata", "synthetic", "openjdk-21-macos", plistFile))
	if err != nil {
		t.Fatal(err)
	}
	var found release
	if !parsePlist(data, &found) || found.bundleID != "net.java.openjdk.jdk" ||
		found.bundleVersion != "13" || found.plistDropped != 0 {
		t.Errorf("parsed %+v, want net.java.openjdk.jdk 13", found)
	}
	found = release{}
	if !parsePlist(append([]byte("\xef\xbb\xbf"), data...), &found) || found.bundleVersion != "13" {
		t.Errorf("parsed %+v after a byte order mark, want 13", found)
	}
	odd := `<?xml version="1.0" encoding="UTF-8"?><plist version="1.0"><dict>` +
		`<key>CFBundleIdentifier</key><integer>4</integer>` +
		`<key>CFBundleVersion</key><string>1 2</string></dict></plist>`
	found = release{}
	if !parsePlist([]byte(odd), &found) || found.plistDropped != 2 || found.bundleID != "" {
		t.Errorf("parsed %+v, want both values dropped", found)
	}
	for _, notPlist := range []string{"not a plist", "<plist><array/></plist>",
		"<plist><dict><key>CFBundleIdentifier</key></dict></plist>", string(binaryPlist),
		// Truncated after the dictionary, a second dictionary or text after it, and a
		// processing instruction inside a string, which the text on either side would hide.
		"<plist><dict><key>CFBundleVersion</key><string>13</string></dict>",
		"<plist><dict></dict><dict><key>CFBundleVersion</key><string>99</string></dict></plist>",
		"<plist><dict></dict></plist>trailing",
		// A key with no value, and a value that is not a property list element.
		"<plist><dict><key>A</key><key>B</key><key>CFBundleVersion</key><string>13</string>" +
			"</dict></plist>",
		"<plist><dict><key>CFBundleVersion</key><text>13</text></dict></plist>",
		"<plist><dict><key>CFBundleVersion</key><string>13<?pi ghp_x?></string></dict></plist>",
		// The same faults inside a value that is skipped.
		"<plist><dict><key>Other</key><dict><key>missing_value</key></dict>" +
			"<key>CFBundleVersion</key><string>13</string></dict></plist>",
		"<plist><dict><key>Other</key><array><key>A</key></array></dict></plist>",
		"<plist><dict><key>Other</key><array><text>A</text></array></dict></plist>",
		"<plist><dict><key>Other</key><string>a<b/>c</string></dict></plist>",
		"<plist><dict><key>Other</key><true>yes</true></dict></plist>",
		"<plist><dict><key>Other</key><dict><string>A</string></dict></dict></plist>",
		// What CoreFoundation's XML parser refuses (CFPropertyList.c in apple-oss-distributions/CF):
		// a prefixed tag, which it does not know, a ">" in an attribute value, where it ends the
		// tag, a DOCTYPE or a CDATA section between elements inside the plist element, content in
		// true, and a date, integer or real it cannot read.
		"<plist><dict><key>CFBundleVersion</key><p:string xmlns:p=\"urn:x\">13</p:string></dict></plist>",
		"<plist><dict><p:key xmlns:p=\"urn:x\">CFBundleVersion</p:key><string>13</string></dict></plist>",
		"<plist><p:dict xmlns:p=\"urn:x\"><key>CFBundleVersion</key><string>13</string></p:dict></plist>",
		"<plist xmlns=\"urn:x\" xmlns:p=\"urn:x\"><dict><key>CFBundleVersion</key><string>13</p:string>" +
			"</dict></plist>",
		"<plist><dict><key>CFBundleVersion</key><string a=\">\">13</string></dict></plist>",
		"<plist><dict><!DOCTYPE plist><key>CFBundleVersion</key><string>13</string></dict></plist>",
		"<!ENTITY x \"y\"><plist><dict><key>CFBundleVersion</key><string>13</string></dict></plist>",
		"<!DOCTYPE plist [<!ENTITY x \"y\">]><plist><dict><key>CFBundleVersion</key><string>13</string>" +
			"</dict></plist>",
		"<plist><dict><![CDATA[ ]]><key>CFBundleVersion</key><string>13</string></dict></plist>",
		"<plist><dict><key>Other</key><true> </true><key>CFBundleVersion</key><string>13</string>" +
			"</dict></plist>",
		"<plist><dict><key>Other</key><date>2024-01-01</date><key>CFBundleVersion</key>" +
			"<string>13</string></dict></plist>",
		"<plist><dict><key>Other</key><integer>12a</integer><key>CFBundleVersion</key>" +
			"<string>13</string></dict></plist>",
		"<plist><dict><key>Other</key><integer/><key>CFBundleVersion</key><string>13</string>" +
			"</dict></plist>",
		"<plist><dict><key>Other</key><real>1.5x</real><key>CFBundleVersion</key><string>13</string>" +
			"</dict></plist>",
		"<plist><dict><key>Other</key><data/><key>CFBundleVersion</key><string>13</string>" +
			"</dict></plist>",
		"<plist><dict><key>Other</key><integer><![CDATA[1]]></integer><key>CFBundleVersion</key>" +
			"<string>13</string></dict></plist>",
		// A no-break space between elements, which is Unicode white space but not CoreFoundation's.
		"<plist><dict>\u00a0<key>CFBundleVersion</key><string>13</string></dict></plist>"} {
		if parsePlist([]byte(notPlist), &release{}) {
			t.Errorf("%q was parsed as a property list", notPlist)
		}
	}
	// What CoreFoundation reads: anything after the plist element's end, which it does not read,
	// a default namespace, whose tags it reads by name, processing instructions inside the plist
	// element, CDATA and character references in a string, and the scalar values it accepts.
	for _, plist := range []string{
		"<plist><dict><key>CFBundleVersion</key><string>13</string></dict></plist>" +
			"<!DOCTYPE plist SYSTEM \"http://example.invalid/x.dtd\"><?pi x?><!-- c -->",
		"<plist xmlns=\"urn:x\"><dict><key>CFBundleVersion</key><string>13</string></dict></plist>",
		"<plist><dict><?pi x?><key>CFBundleVersion</key><string>1<![CDATA[3]]></string></dict></plist>",
		"<plist><dict><key>Other</key><true/><key>A</key><false></false><key>B</key>" +
			"<date>2024-01-01T00:00:00Z</date><key>C</key><integer>-0x1F</integer><key>D</key>" +
			"<real>-1.5e3</real><key>E</key><real>NaN</real><key>F</key><data>AAEC\n</data>" +
			"<key>G</key><data></data><key>CFBundleVersion</key><string>&#49;3</string></dict></plist>",
	} {
		found = release{}
		if !parsePlist([]byte(plist), &found) || found.bundleVersion != "13" || found.plistDropped != 0 {
			t.Errorf("%q parsed as %+v, want bundle version 13", plist, found)
		}
	}
}

// TestInfoPlistReadAsCoreFoundationReadsIt: a document CoreFoundation's XML property list parser
// refuses, or reads with other keys or values than an XML decoder does, is refused, and one it
// reads the same way is read (CFPropertyList.c in apple-oss-distributions/CF).
func TestInfoPlistReadAsCoreFoundationReadsIt(t *testing.T) {
	const dict = "<key>CFBundleVersion</key><string>13</string>"
	for name, notPlist := range map[string]string{
		// skipWhitespace passes over only literal space, tab, CR and LF, never a reference.
		"a reference to a space between elements": "<plist><dict>&#32;" + dict + "</dict></plist>",
		"a reference to a line feed before the plist element": "&#x0A;<plist><dict>" + dict +
			"</dict></plist>",
		"a reference to a tab in an array": "<plist><dict><key>A</key><array>&#9;</array>" + dict +
			"</dict></plist>",
		"a reference to a space after the plist element": "<plist><dict>" + dict +
			"</dict></plist>&#32;",
		"a CDATA section after the plist element": "<plist><dict>" + dict +
			"</dict></plist><![CDATA[ ]]>",
		// skipDTD parses an internal subset from the first "[", wherever it is.
		"an internal subset with no declaration": "<!DOCTYPE plist [x]><plist><dict>" + dict +
			"</dict></plist>",
		"an empty internal subset": "<!DOCTYPE plist []><plist><dict>" + dict + "</dict></plist>",
		"a [ in a DOCTYPE literal": "<!DOCTYPE plist PUBLIC \"a[b\" \"c\"><plist><dict>" + dict +
			"</dict></plist>",
		// getContentObject starts looking for "-->" at the opener's second dash, so "<!--->"
		// is a whole comment to it, and the "-->" an XML decoder ends the comment at is text.
		"a comment CoreFoundation ends at <!--->": "<plist><dict><!---><key>A</key><string>x" +
			"</string>-->" + dict + "</dict></plist>",
		// parseEntityReference_pl keeps a reference's value in 16 bits, so &#x1006E; is "n" and
		// the second key is CFBundleVersion, which replaces the first.
		"a key whose reference CoreFoundation reads as another character": "<plist><dict>" + dict +
			"<key>CFBundleVersio&#x1006E;</key><string>99</string></dict></plist>",
		"a value whose reference CoreFoundation reads as another character": "<plist><dict>" +
			"<key>CFBundleVersion</key><string>1&#x10033;</string></dict></plist>",
		"a surrogate reference in a skipped string": "<plist><dict><key>A</key>" +
			"<string>&#xD800;</string>" + dict + "</dict></plist>",
		// An XML decoder turns a CR in text into LF, and CoreFoundation keeps it.
		"a carriage return in a key": "<plist><dict><key>A\rB</key><string>x</string>" + dict +
			"</dict></plist>",
		// encodingForXMLData reads an encoding from any document starting with "<?xml" and
		// converts the document from it.
		"an encoding in a declaration an XML decoder does not read": "<?xmlx encoding=\"IBM037\"?>" +
			"<plist><dict>" + dict + "</dict></plist>",
		"an encoding in a stylesheet instruction": "<?xml-stylesheet encoding='latin1'?><plist><dict>" +
			dict + "</dict></plist>",
	} {
		if parsePlist([]byte(notPlist), &release{}) {
			t.Errorf("%s: %q was parsed as a property list", name, notPlist)
		}
	}
	for name, plist := range map[string]string{
		"literal white space between elements": "\r\n<plist>\t<dict>\n" + dict + " </dict>\r</plist>\n",
		"a DOCTYPE with no internal subset":    "<!DOCTYPE plist><plist><dict>" + dict + "</dict></plist>",
		"a UTF-8 declaration":                  "<?xml version='1.0' encoding='utf-8'?><plist><dict>" + dict + "</dict></plist>",
		"a declaration with no encoding":       "<?xml version=\"1.0\"?><plist><dict>" + dict + "</dict></plist>",
		"a byte order mark before a declaration": "\xef\xbb\xbf<?xml version=\"1.0\" encoding=\"UTF-8\"?>" +
			"<plist><dict>" + dict + "</dict></plist>",
		"references and CDATA in skipped strings": "<plist><dict><key>A&amp;B</key><string>&#32;&lt;" +
			"&gt;&apos;&quot;&#x10041;<![CDATA[<&]]></string>" + dict + "</dict></plist>",
		"a comment that is not <!--->": "<plist><dict><!-- - -->" + dict + "</dict></plist>",
		"a reference in the reported value": "<plist><dict><key>CFBundle&#86;ersion</key>" +
			"<string>&#x31;3</string></dict></plist>",
	} {
		found := release{}
		if !parsePlist([]byte(plist), &found) || found.bundleVersion != "13" || found.plistDropped != 0 {
			t.Errorf("%s: %q parsed as %+v, want bundle version 13", name, plist, found)
		}
	}
}

// binaryPlist is `plutil -convert binary1` of a dictionary whose CFBundleIdentifier is a.b.
var binaryPlist = []byte{
	0x62, 0x70, 0x6c, 0x69, 0x73, 0x74, 0x30, 0x30, 0xd1, 0x01, 0x02, 0x5f,
	0x10, 0x12, 0x43, 0x46, 0x42, 0x75, 0x6e, 0x64, 0x6c, 0x65, 0x49, 0x64,
	0x65, 0x6e, 0x74, 0x69, 0x66, 0x69, 0x65, 0x72, 0x53, 0x61, 0x2e, 0x62,
	0x08, 0x0b, 0x20, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x01, 0x00,
	0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x03, 0x00, 0x00, 0x00, 0x00, 0x00,
	0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x24,
}

// TestInfoPlistKeys: only the top dictionary's keys are read, a key recorded twice with
// different values is dropped, and recorded twice with one value is kept, as in a release file.
func TestInfoPlistKeys(t *testing.T) {
	const head = `<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>`
	for name, testCase := range map[string]struct {
		dict string
		want release
	}{
		"twice with different values": {`<key>CFBundleIdentifier</key><string>com.first.jdk</string>` +
			`<key>CFBundleIdentifier</key><string>com.second.jdk</string>`,
			release{plistDropped: 1}},
		"twice with one value": {`<key>CFBundleVersion</key><string>13</string>` +
			`<key>CFBundleVersion</key><string>13</string>`, release{bundleVersion: "13"}},
		"a key in a nested dictionary": {`<key>JavaVM</key><dict><key>CFBundleIdentifier</key>` +
			`<string>com.nested</string></dict><!-- a comment --><key>CFBundleVersion</key>` +
			`<string>1&#46;2</string>`, release{bundleVersion: "1.2"}},
	} {
		var found release
		if !parsePlist([]byte(head+testCase.dict+"</dict></plist>"), &found) || found != testCase.want {
			t.Errorf("%s: parsed %+v, want %+v", name, found, testCase.want)
		}
	}
}

// TestParsePlistBoundsItsMemory: an Info.plist at the size cap, every byte of it values this
// table does not report, is parsed in memory a small multiple of the file. The race detector
// inflates what each allocation costs, so the bound applies without it.
func TestParsePlistBoundsItsMemory(t *testing.T) {
	if raceEnabled {
		t.Skip("the race detector changes allocation sizes")
	}
	entry := "<key>K</key><array><string>" + strings.Repeat("v", 40) + "</string><dict/></array>"
	data := []byte(`<plist version="1.0"><dict>` + strings.Repeat(entry, (maxPlistSize-64)/len(entry)) +
		`</dict></plist>`)
	var before, after runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&before)
	if !parsePlist(data, &release{}) {
		t.Fatal("the property list was not parsed")
	}
	runtime.ReadMemStats(&after)
	if allocated := after.TotalAlloc - before.TotalAlloc; allocated > 32*maxPlistSize {
		t.Errorf("%d bytes allocated parsing a %d byte Info.plist, want at most %d", allocated,
			len(data), 32*maxPlistSize)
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
// so a row keeps only its values and not the whole file it was read from.
func TestReportedValuesDoNotKeepTheReleaseFile(t *testing.T) {
	data := []byte(`JAVA_VERSION="21.0.2"` + "\nMODULES=\"" + strings.Repeat("m", 60<<10) + "\"\n")
	const files = 64
	var before, after runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&before)
	kept := make([]release, files)
	for i := range kept {
		parsed, ok := parseRelease(data)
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
