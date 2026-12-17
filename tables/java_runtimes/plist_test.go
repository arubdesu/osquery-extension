package java_runtimes

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// The parts of a document in the form this table reads.
const (
	plistHead = plistDeclaration + "\n" + plistDoctype + "\n" + plistStart + "\n<dict>\n"
	plistTail = "</dict>\n</plist>\n"
	// plistVersion13 is the top dictionary's entry the read cases expect.
	plistVersion13 = "<key>CFBundleVersion</key><string>13</string>"
)

// TestInfoPlist: the bundle identifier and version are read from the JDK build's Info.plist, with
// or without a byte order mark, and a value that is not a string or fails its grammar is counted.
func TestInfoPlist(t *testing.T) {
	data, err := os.ReadFile(filepath.Join("testdata", "synthetic", "openjdk-21-macos", plistFile))
	if err != nil {
		t.Fatal(err)
	}
	for name, content := range map[string][]byte{"as written": data,
		"after a byte order mark": append([]byte(plistBOM), data...)} {
		var found release
		if outcome := parsePlist(content, &found); outcome != plistRead ||
			found.bundleID != "net.java.openjdk.jdk" || found.bundleVersion != "13" ||
			found.plistDropped != 0 {
			t.Errorf("%s: parsed %+v (outcome %d), want net.java.openjdk.jdk 13", name, found, outcome)
		}
	}
	odd := plistHead + `<key>CFBundleIdentifier</key><integer>4</integer>` +
		`<key>CFBundleVersion</key><string>1 2</string>` + plistTail
	var found release
	if outcome := parsePlist([]byte(odd), &found); outcome != plistRead || found.plistDropped != 2 ||
		found.bundleID != "" || found.bundleVersion != "" {
		t.Errorf("parsed %+v (outcome %d), want both values dropped", found, outcome)
	}
}

// TestInfoPlistForms: each part of the form this table reads gives the bundle version, as
// CoreFoundation's XML parser reads it (CFPropertyList.c in apple-oss-distributions/CF and
// swiftlang/swift-corelibs-foundation).
func TestInfoPlistForms(t *testing.T) {
	for name, plist := range map[string]string{
		"no declaration or DOCTYPE":              plistStart + "<dict>" + plistVersion13 + "</dict></plist>",
		"a declaration only":                     plistDeclaration + plistStart + "<dict>" + plistVersion13 + "</dict></plist>",
		"a DOCTYPE only":                         plistDoctype + "\r\n" + plistStart + "<dict>" + plistVersion13 + "</dict></plist>",
		"a byte order mark before a declaration": plistBOM + plistHead + plistVersion13 + plistTail,
		"literal white space between elements": plistStart + "\t<dict>\r\n " + plistVersion13 +
			"\n</dict>\r</plist>\t",
		"comments between elements": plistStart + "<!-- a -->" + "<dict><!---->" +
			"<key>CFBundleVersion</key><!-- b - c --><string>13</string><!--d--></dict></plist>",
		"every value element skipped": plistHead + "<key>A</key><true/><key>B</key><false/>" +
			"<key>C</key><date>2024-01-01T00:00:00Z</date><key>D</key><integer>-0012</integer>" +
			"<key>E</key><real>1.5</real><key>F</key><real>+3</real><key>G</key>" +
			"<data>\n\tAAEC\n\t</data><key>H</key><string/><key>I</key><array/><key>J</key><dict/>" +
			"<key>K</key><array><dict><key>L</key><string>x &gt; y</string></dict></array>" +
			plistVersion13 + plistTail,
		"named references in skipped text": plistHead + "<key>A&amp;B</key><string>&lt;&gt;" +
			"&apos;&quot;&amp;</string>" + plistVersion13 + plistTail,
		"nesting at the depth bound": plistHead + "<key>A</key>" +
			strings.Repeat("<array>", maxPlistDepth-1) + strings.Repeat("</array>", maxPlistDepth-1) +
			plistVersion13 + plistTail,
		"a CF$UID key in a nested dictionary": plistHead + "<key>A</key><dict><key>CF$UID</key>" +
			"<integer>1</integer></dict>" + plistVersion13 + plistTail,
	} {
		var found release
		if outcome := parsePlist([]byte(plist), &found); outcome != plistRead ||
			found.bundleVersion != "13" || found.plistDropped != 0 {
			t.Errorf("%s: %q parsed as %+v (outcome %d), want bundle version 13", name, plist, found,
				outcome)
		}
	}
}

// TestInfoPlistOutsideTheForm: a document outside the form this table reads, which macOS can
// read, is unsupported, and neither value is kept, whatever CoreFoundation reads from it. These
// include each property list rounds of review found CoreFoundation reads differently from an XML
// decoder.
func TestInfoPlistOutsideTheForm(t *testing.T) {
	dict := func(inside string) string { return plistHead + inside + plistTail }
	for name, plist := range map[string]string{
		"text":                     "CFBundleVersion = 13;",
		"a binary property list":   string(binaryPlist),
		"leading white space":      "\n" + dict(plistVersion13),
		"a plist with no version":  "<plist><dict>" + plistVersion13 + "</dict></plist>",
		"a plist with a namespace": "<plist version=\"1.0\" xmlns=\"urn:x\"><dict>" + plistVersion13 + "</dict></plist>",
		"a lower-case encoding": "<?xml version=\"1.0\" encoding=\"utf-8\"?>" + plistStart + "<dict>" +
			plistVersion13 + "</dict></plist>",
		"a declaration with no encoding": "<?xml version=\"1.0\"?>" + plistStart + "<dict>" +
			plistVersion13 + "</dict></plist>",
		"a byte order mark before a Latin-1 declaration": plistBOM +
			"<?xml version=\"1.0\" encoding=\"ISO-8859-1\"?>" + plistStart + "<dict>" + plistVersion13 +
			"</dict></plist>",
		"another DOCTYPE": "<!DOCTYPE plist>" + plistStart + "<dict>" + plistVersion13 + "</dict></plist>",
		"an internal subset": "<!DOCTYPE plist [<!ENTITY x \"y\">]>" + plistStart + "<dict>" +
			plistVersion13 + "</dict></plist>",
		"a comment before the plist element": plistDeclaration + "<!-- c -->" + plistStart +
			"<dict>" + plistVersion13 + "</dict></plist>",
		"an array at the top":          plistStart + "<array><string>13</string></array></plist>",
		"a key at the top":             plistStart + "<key>13</key></plist>",
		"a CF$UID top dictionary":      dict("<key>CF$UID</key><integer>1</integer>"),
		"text after the plist element": plistStart + "<dict>" + plistVersion13 + "</dict></plist>x",
		"a second plist after the end": plistStart + "<dict>" + plistVersion13 + "</dict></plist>" +
			plistStart + "<dict></dict></plist>",
		"a processing instruction inside":  dict("<?pi x?>" + plistVersion13),
		"a CDATA section between elements": dict("<![CDATA[ ]]>" + plistVersion13),
		"a DOCTYPE inside":                 dict("<!DOCTYPE plist>" + plistVersion13),
		"a comment CoreFoundation ends at <!--->": dict("<!---><key>A</key><string>x</string>-->" +
			plistVersion13),
		"a comment CoreFoundation ends at <!---> with no -- after it": dict("<!--->" +
			plistVersion13),
		"a comment starting with - and no end": dict("<!---x" + plistVersion13),
		"a comment with -- inside":             dict("<!-- a -- b -->" + plistVersion13),
		"a prefixed tag": dict("<key>CFBundleVersion</key><p:string xmlns:p=\"urn:x\">13" +
			"</p:string>"),
		"an attribute":           dict("<key>CFBundleVersion</key><string a=\">\">13</string>"),
		"white space in a tag":   dict("<key>CFBundleVersion</key><string >13</string >"),
		"an unknown element":     dict("<key>CFBundleVersion</key><text>13</text>"),
		"a nested plist element": dict("<key>A</key><plist><string>x</string></plist>" + plistVersion13),
		"a key as a value":       dict("<key>A</key><key>B</key>" + plistVersion13),
		"a key in an array":      dict("<key>A</key><array><key>B</key></array>" + plistVersion13),
		"an element in a string": dict("<key>A</key><string>a<b/>c</string>" + plistVersion13),
		"a CDATA section in a string": dict("<key>CFBundleVersion</key><string>1<![CDATA[3]]>" +
			"</string>"),
		"a numeric reference in a string": dict("<key>CFBundleVersion</key><string>&#49;3</string>"),
		"a nine-digit numeric reference": dict("<key>CFBundleVersion</key>" +
			"<string>&#0000000049;3</string>"),
		"a numeric reference in a key": dict("<key>CFBundle&#86;ersion</key><string>13</string>"),
		"a reference CoreFoundation reads as another character": dict(plistVersion13 +
			"<key>CFBundleVersio&#x1006E;</key><string>99</string>"),
		"an unknown named reference":    dict("<key>A</key><string>&nbsp;</string>" + plistVersion13),
		"a non-ASCII character in data": dict("<key>A</key><data>é</data>" + plistVersion13),
		"a non-ASCII character in a string": dict("<key>A</key><string>é</string>" +
			plistVersion13),
		"a no-break space between elements": dict(" " + plistVersion13),
		"a control character in a string":   dict("<key>A</key><string>\x01</string>" + plistVersion13),
		"nesting past the depth bound": dict("<key>A</key>" +
			strings.Repeat("<array>", maxPlistDepth) + strings.Repeat("</array>", maxPlistDepth) +
			plistVersion13),
		"520 nested arrays": dict("<key>A</key>" + strings.Repeat("<array>", 520) +
			strings.Repeat("</array>", 520) + plistVersion13),
		"<true></true>":               dict("<key>A</key><true></true>" + plistVersion13),
		"<false> </false>":            dict("<key>A</key><false> </false>" + plistVersion13),
		"an empty integer":            dict("<key>A</key><integer/>" + plistVersion13),
		"empty data":                  dict("<key>A</key><data></data>" + plistVersion13),
		"a hexadecimal integer":       dict("<key>A</key><integer>0x1F</integer>" + plistVersion13),
		"an integer with white space": dict("<key>A</key><integer> 1</integer>" + plistVersion13),
		"an integer with letters":     dict("<key>A</key><integer>12a</integer>" + plistVersion13),
		"a real with an exponent":     dict("<key>A</key><real>1.5e3</real>" + plistVersion13),
		"a real named nan":            dict("<key>A</key><real>nan</real>" + plistVersion13),
		"a real with a reference":     dict("<key>A</key><real>1&#46;5</real>" + plistVersion13),
		"a real in a CDATA section":   dict("<key>A</key><real><![CDATA[1.5]]></real>" + plistVersion13),
		"a date with no time":         dict("<key>A</key><date>2024-01-01</date>" + plistVersion13),
		"a date with a long year": dict("<key>A</key><date>12024-01-01T00:00:00Z</date>" +
			plistVersion13),
	} {
		var found release
		if outcome := parsePlist([]byte(plist), &found); outcome != plistUnsupported ||
			found != (release{}) {
			t.Errorf("%s: %q parsed as %+v (outcome %d), want unsupported with nothing kept", name,
				plist, found, outcome)
		}
	}
}

// TestInfoPlistMalformed: a document in the form this table reads up to a point CoreFoundation
// certainly refuses, so macOS reads no property list from it, is malformed, and neither value is
// kept.
func TestInfoPlistMalformed(t *testing.T) {
	dict := func(inside string) string { return plistHead + inside + plistTail }
	for name, plist := range map[string]string{
		"an empty file":                         "",
		"cut short in the declaration":          `<?xml version="1.0" enc`,
		"cut short in the DOCTYPE":              plistDeclaration + "\n<!DOCTYPE plist PUB",
		"cut short after the plist tag":         plistHead,
		"cut short after the dictionary":        plistHead + plistVersion13 + "</dict>",
		"cut short in a string":                 plistHead + "<key>CFBundleVersion</key><string>13",
		"cut short in a tag":                    plistHead + plistVersion13 + "</di",
		"cut short in a comment":                plistHead + plistVersion13 + "<!-- a",
		"cut short in data":                     plistHead + "<key>A</key><data>AAEC",
		"an empty plist element":                plistStart + "</plist>",
		"a second value in the plist":           plistStart + "<dict></dict><dict>" + plistVersion13 + "</dict></plist>",
		"a key after the dictionary":            plistStart + "<dict></dict><key>A</key></plist>",
		"a string ended as a key":               dict("<key>CFBundleVersion</key><string>13</key>"),
		"a dictionary ended as an array":        plistStart + "<dict>" + plistVersion13 + "</array></plist>",
		"a nested dictionary ended as an array": dict("<key>A</key><dict></array>" + plistVersion13),
		"an integer ended as a real":            dict("<key>A</key><integer>1</real>" + plistVersion13),
		"a key with no value":                   dict("<key>CFBundleIdentifier</key>"),
		"a key with no value in a nested dictionary": dict("<key>A</key><dict><key>B</key></dict>" +
			plistVersion13),
		"a value where a key is expected": dict("<string>A</string>" + plistVersion13),
		"text between elements":           dict("x" + plistVersion13),
		"a reference between elements":    dict("&#32;" + plistVersion13),
		"text after the dictionary":       plistStart + "<dict>" + plistVersion13 + "</dict>x</plist>",
	} {
		var found release
		if outcome := parsePlist([]byte(plist), &found); outcome != plistMalformed ||
			found != (release{}) {
			t.Errorf("%s: %q parsed as %+v (outcome %d), want malformed with nothing kept", name,
				plist, found, outcome)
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
			`<string>1.2</string>`, release{bundleVersion: "1.2"}},
	} {
		var found release
		if outcome := parsePlist([]byte(plistHead+testCase.dict+plistTail), &found); outcome != plistRead ||
			found != testCase.want {
			t.Errorf("%s: parsed %+v (outcome %d), want %+v", name, found, outcome, testCase.want)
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
	data := []byte(plistHead + strings.Repeat(entry, (maxPlistSize-256)/len(entry)) + plistTail)
	var before, after runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&before)
	if outcome := parsePlist(data, &release{}); outcome != plistRead {
		t.Fatalf("the property list was not read (outcome %d)", outcome)
	}
	runtime.ReadMemStats(&after)
	if allocated := after.TotalAlloc - before.TotalAlloc; allocated > 32*maxPlistSize {
		t.Errorf("%d bytes allocated parsing a %d byte Info.plist, want at most %d", allocated,
			len(data), 32*maxPlistSize)
	}
}
