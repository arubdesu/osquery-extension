package plistxml

import (
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"testing"
)

// The parts of a document in the form this package reads.
const (
	plistHead = Declaration + "\n" + Doctype + "\n" + Start + "\n<dict>\n"
	plistTail = "</dict>\n</plist>\n"
	// plistVersion13 is the top dictionary's entry the read cases expect.
	plistVersion13 = "<key>CFBundleVersion</key><string>13</string>"
	// maxTestSize is the size of the largest document the memory bound is tested at, the cap
	// java_runtimes applies to a bundle's Info.plist.
	maxTestSize = 256 << 10
)

// bundleKeys are the keys the tests ask for, the two a bundle's Info.plist identifies it by.
var bundleKeys = []string{"CFBundleIdentifier", "CFBundleVersion"}

// version13 is the CFBundleVersion value the read cases expect.
var version13 = Value{Kind: "string", Text: "13"}

// TestInfoPlist: the wanted keys are read from the JDK build's Info.plist, with or without a byte
// order mark, every other top-level key is counted, and a value of another kind is kept with its
// element and text.
func TestInfoPlist(t *testing.T) {
	data, err := os.ReadFile(filepath.Join("testdata", "jdk-Info.plist"))
	if err != nil {
		t.Fatal(err)
	}
	for name, content := range map[string][]byte{"as written": data,
		"after a byte order mark": append([]byte(BOM), data...)} {
		found, outcome := Parse(content, bundleKeys...)
		want := map[string]Value{"CFBundleIdentifier": {Kind: "string", Text: "net.java.openjdk.jdk"},
			"CFBundleVersion": version13}
		if outcome != Read || !reflect.DeepEqual(found.Values, want) || found.Other != 9 {
			t.Errorf("%s: parsed %+v (outcome %d), want %+v and 9 other keys", name, found, outcome, want)
		}
	}
	odd := plistHead + `<key>CFBundleIdentifier</key><integer>4</integer>` +
		`<key>CFBundleVersion</key><date>2024-01-02T03:04:05Z</date>` + plistTail
	found, outcome := Parse([]byte(odd), bundleKeys...)
	want := map[string]Value{"CFBundleIdentifier": {Kind: "integer", Text: "4"},
		"CFBundleVersion": {Kind: "date", Text: "2024-01-02T03:04:05Z"}}
	if outcome != Read || !reflect.DeepEqual(found.Values, want) || found.Other != 0 {
		t.Errorf("parsed %+v (outcome %d), want %+v", found, outcome, want)
	}
}

// TestDate: a date value reads as a time in UTC, and one CoreFoundation would normalize, or a
// value of another kind, does not.
func TestDate(t *testing.T) {
	if date, ok := (Value{Kind: "date", Text: "2026-12-19T01:02:03Z"}).Date(); !ok ||
		date.Format("2006-01-02 15:04:05 MST") != "2026-12-19 01:02:03 UTC" {
		t.Errorf("date %v (ok %v), want 2026-12-19 01:02:03 UTC", date, ok)
	}
	for _, value := range []Value{{Kind: "date", Text: "2026-13-01T00:00:00Z"},
		{Kind: "date", Text: "2026-02-30T00:00:00Z"}, {Kind: "date", Text: "2026-01-01T24:00:00Z"},
		{Kind: "string", Text: "2026-12-19T01:02:03Z"}} {
		if _, ok := value.Date(); ok {
			t.Errorf("%+v read as a date", value)
		}
	}
}

// TestInfoPlistForms: each part of the form this package reads gives the bundle version, as
// CoreFoundation's XML parser reads it (CFPropertyList.c in apple-oss-distributions/CF and
// swiftlang/swift-corelibs-foundation).
func TestInfoPlistForms(t *testing.T) {
	for name, plist := range map[string]string{
		"no declaration or DOCTYPE":              Start + "<dict>" + plistVersion13 + "</dict></plist>",
		"a declaration only":                     Declaration + Start + "<dict>" + plistVersion13 + "</dict></plist>",
		"a DOCTYPE only":                         Doctype + "\r\n" + Start + "<dict>" + plistVersion13 + "</dict></plist>",
		"a byte order mark before a declaration": BOM + plistHead + plistVersion13 + plistTail,
		"literal white space between elements": Start + "\t<dict>\r\n " + plistVersion13 +
			"\n</dict>\r</plist>\t",
		"comments between elements": Start + "<!-- a -->" + "<dict><!---->" +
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
			strings.Repeat("<array>", MaxDepth-1) + strings.Repeat("</array>", MaxDepth-1) +
			plistVersion13 + plistTail,
		"empty data as CoreFoundation writes it, beside a wanted key": plistHead +
			"<key>A</key><data>\n\t</data>" + plistVersion13 + plistTail,
		"empty data with no white space": plistHead + "<key>A</key><data></data>" + plistVersion13 +
			plistTail,
		"a CF$UID key in a nested dictionary": plistHead + "<key>A</key><dict><key>CF$UID</key>" +
			"<integer>1</integer></dict>" + plistVersion13 + plistTail,
	} {
		found, outcome := Parse([]byte(plist), bundleKeys...)
		if outcome != Read || found.Values["CFBundleVersion"] != version13 {
			t.Errorf("%s: %q parsed as %+v (outcome %d), want bundle version 13", name, plist, found,
				outcome)
		}
	}
}

// TestInfoPlistOutsideTheForm: a document outside the form this package reads, which macOS can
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
		"a lower-case encoding": "<?xml version=\"1.0\" encoding=\"utf-8\"?>" + Start + "<dict>" +
			plistVersion13 + "</dict></plist>",
		"a declaration with no encoding": "<?xml version=\"1.0\"?>" + Start + "<dict>" +
			plistVersion13 + "</dict></plist>",
		"a byte order mark before a Latin-1 declaration": BOM +
			"<?xml version=\"1.0\" encoding=\"ISO-8859-1\"?>" + Start + "<dict>" + plistVersion13 +
			"</dict></plist>",
		"another DOCTYPE": "<!DOCTYPE plist>" + Start + "<dict>" + plistVersion13 + "</dict></plist>",
		"an internal subset": "<!DOCTYPE plist [<!ENTITY x \"y\">]>" + Start + "<dict>" +
			plistVersion13 + "</dict></plist>",
		"a comment before the plist element": Declaration + "<!-- c -->" + Start +
			"<dict>" + plistVersion13 + "</dict></plist>",
		"an array at the top":          Start + "<array><string>13</string></array></plist>",
		"a key at the top":             Start + "<key>13</key></plist>",
		"a CF$UID top dictionary":      dict("<key>CF$UID</key><integer>1</integer>"),
		"text after the plist element": Start + "<dict>" + plistVersion13 + "</dict></plist>x",
		"a second plist after the end": Start + "<dict>" + plistVersion13 + "</dict></plist>" +
			Start + "<dict></dict></plist>",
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
			strings.Repeat("<array>", MaxDepth) + strings.Repeat("</array>", MaxDepth) +
			plistVersion13),
		"520 nested arrays": dict("<key>A</key>" + strings.Repeat("<array>", 520) +
			strings.Repeat("</array>", 520) + plistVersion13),
		"<true></true>":               dict("<key>A</key><true></true>" + plistVersion13),
		"<false> </false>":            dict("<key>A</key><false> </false>" + plistVersion13),
		"an empty integer":            dict("<key>A</key><integer/>" + plistVersion13),
		"self-closing data":           dict("<key>A</key><data/>" + plistVersion13),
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
		if found, outcome := Parse([]byte(plist), bundleKeys...); outcome != Unsupported ||
			found.Values != nil || found.Other != 0 {
			t.Errorf("%s: %q parsed as %+v (outcome %d), want unsupported with nothing kept", name,
				plist, found, outcome)
		}
	}
}

// TestInfoPlistMalformed: a document in the form this package reads up to a point CoreFoundation
// certainly refuses, so macOS reads no property list from it, is malformed, and neither value is
// kept.
func TestInfoPlistMalformed(t *testing.T) {
	dict := func(inside string) string { return plistHead + inside + plistTail }
	for name, plist := range map[string]string{
		"an empty file":                         "",
		"cut short in the declaration":          `<?xml version="1.0" enc`,
		"cut short in the DOCTYPE":              Declaration + "\n<!DOCTYPE plist PUB",
		"cut short after the plist tag":         plistHead,
		"cut short after the dictionary":        plistHead + plistVersion13 + "</dict>",
		"cut short in a string":                 plistHead + "<key>CFBundleVersion</key><string>13",
		"cut short in a tag":                    plistHead + plistVersion13 + "</di",
		"cut short in a comment":                plistHead + plistVersion13 + "<!-- a",
		"cut short in data":                     plistHead + "<key>A</key><data>AAEC",
		"an empty plist element":                Start + "</plist>",
		"a second value in the plist":           Start + "<dict></dict><dict>" + plistVersion13 + "</dict></plist>",
		"a key after the dictionary":            Start + "<dict></dict><key>A</key></plist>",
		"a string ended as a key":               dict("<key>CFBundleVersion</key><string>13</key>"),
		"a dictionary ended as an array":        Start + "<dict>" + plistVersion13 + "</array></plist>",
		"a nested dictionary ended as an array": dict("<key>A</key><dict></array>" + plistVersion13),
		"an integer ended as a real":            dict("<key>A</key><integer>1</real>" + plistVersion13),
		"a key with no value":                   dict("<key>CFBundleIdentifier</key>"),
		"a key with no value in a nested dictionary": dict("<key>A</key><dict><key>B</key></dict>" +
			plistVersion13),
		"a value where a key is expected": dict("<string>A</string>" + plistVersion13),
		"text between elements":           dict("x" + plistVersion13),
		"a reference between elements":    dict("&#32;" + plistVersion13),
		"text after the dictionary":       Start + "<dict>" + plistVersion13 + "</dict>x</plist>",
	} {
		if found, outcome := Parse([]byte(plist), bundleKeys...); outcome != Malformed ||
			found.Values != nil || found.Other != 0 {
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
// different values or kinds is conflicting, recorded twice with one value is not, and a key
// recorded twice is repeated either way.
func TestInfoPlistKeys(t *testing.T) {
	for name, testCase := range map[string]struct {
		dict  string
		want  map[string]Value
		other int
	}{
		"twice with different values": {`<key>CFBundleIdentifier</key><string>com.first.jdk</string>` +
			`<key>CFBundleIdentifier</key><string>com.second.jdk</string>`,
			map[string]Value{"CFBundleIdentifier": {Kind: "string", Text: "com.second.jdk",
				Conflicting: true, Repeated: true}}, 0},
		"twice with different kinds": {`<key>CFBundleVersion</key><string>13</string>` +
			`<key>CFBundleVersion</key><integer>13</integer>`,
			map[string]Value{"CFBundleVersion": {Kind: "integer", Text: "13", Conflicting: true,
				Repeated: true}}, 0},
		"a dictionary twice": {`<key>CFBundleVersion</key><dict/><key>CFBundleVersion</key><dict/>`,
			map[string]Value{"CFBundleVersion": {Kind: "dict", Conflicting: true, Repeated: true}}, 0},
		"twice with one value": {`<key>CFBundleVersion</key><string>13</string>` +
			`<key>CFBundleVersion</key><string>13</string>`,
			map[string]Value{"CFBundleVersion": {Kind: "string", Text: "13", Repeated: true}}, 0},
		"a key in a nested dictionary": {`<key>JavaVM</key><dict><key>CFBundleIdentifier</key>` +
			`<string>com.nested</string></dict><!-- a comment --><key>CFBundleVersion</key>` +
			`<string>1.2</string>`, map[string]Value{"CFBundleVersion": {Kind: "string", Text: "1.2"}}, 1},
		"another key twice": {`<key>A</key><true/><key>A</key><false/>`, map[string]Value{}, 2},
	} {
		found, outcome := Parse([]byte(plistHead+testCase.dict+plistTail), bundleKeys...)
		if outcome != Read || !reflect.DeepEqual(found.Values, testCase.want) ||
			found.Other != testCase.other {
			t.Errorf("%s: parsed %+v (outcome %d), want %+v and %d other", name, found, outcome,
				testCase.want, testCase.other)
		}
	}
}

// TestParseBoundsItsMemory: a property list of 256 KiB, every byte of it values the caller does
// not want, is parsed in memory a small multiple of the file. The race detector inflates what
// each allocation costs, so the bound applies without it.
func TestParseBoundsItsMemory(t *testing.T) {
	if raceEnabled {
		t.Skip("the race detector changes allocation sizes")
	}
	entry := "<key>K</key><array><string>" + strings.Repeat("v", 40) + "</string><dict/></array>"
	data := []byte(plistHead + strings.Repeat(entry, (maxTestSize-256)/len(entry)) + plistTail)
	var before, after runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&before)
	if _, outcome := Parse(data, bundleKeys...); outcome != Read {
		t.Fatalf("the property list was not read (outcome %d)", outcome)
	}
	runtime.ReadMemStats(&after)
	if allocated := after.TotalAlloc - before.TotalAlloc; allocated > 32*maxTestSize {
		t.Errorf("%d bytes allocated parsing a %d byte property list, want at most %d", allocated,
			len(data), 32*maxTestSize)
	}
}
