package java_runtimes

import (
	"bytes"
	"encoding/xml"
	"errors"
	"io"
	"regexp"
	"strings"
	"unicode/utf8"

	"github.com/macadmins/osquery-extension/pkg/redact"
)

// A JDK 9 or later build writes the release file at the top of each image it makes, one
// `KEY="value"` line each: SOURCE, IMPLEMENTOR (the --with-vendor-name configure option, "N/A"
// unless set), IMPLEMENTOR_VERSION (the --with-vendor-version-string option, which configure
// limits to printable characters with no space), JAVA_VERSION_DATE, JAVA_RUNTIME_VERSION (the
// full version string, such as 21.0.2+13-LTS), OS_NAME, OS_ARCH and LIBC (create-info-file in
// make/ReleaseFile.gmk in openjdk/jdk at jdk-25-ga). jlink then adds JAVA_VERSION, the version
// of java.base without its pre-release and build parts, and MODULES, and writes the keys sorted,
// with any a --release-info option adds, whose values it writes as given, so a vendor's key can
// be unquoted (ReleaseInfoPlugin.java). The OpenJDK 8 build writes only JAVA_VERSION, as
// 1.8.0_<update>, OS_NAME, OS_VERSION, OS_ARCH, with the legacy architecture names, SOURCE and,
// on some platforms, SUN_ARCH_ABI (create-info-file in jdk/make/Images.gmk in openjdk/jdk8u at
// jdk8u522-b03). Vendors add keys of their own to both, such as GraalVM's COMMIT_INFO, whose
// value is unquoted JSON (_get_metadata in sdk/mx.sdk/mx_sdk_vm_impl.py in oracle/graal), and
// lower-case ones, such as component_catalog.

// releaseFile is the file a runtime's home has, and the source_file of a finding about it.
const releaseFile = "release"

// plistFile is the macOS bundle's property list, beside its Contents/Home.
const plistFile = "Info.plist"

// maxReleaseSize bounds the read of one release file: a dozen keys and a MODULES list of about
// seventy module names, a few kilobytes.
const maxReleaseSize = 64 << 10

// maxPlistSize bounds the read of one bundle's Info.plist, a few kilobytes.
const maxPlistSize = 256 << 10

// maxReleaseLines bounds the lines read in one release file. The line feed that ends the last
// line starts no line of its own.
const maxReleaseLines = 1000

// release is what this table keeps of a release file and an Info.plist.
type release struct {
	vendor, vendorVersion, javaVersion, runtimeVersion, osName, osArch string
	bundleID, bundleVersion                                            string
	// unread counts lines not in the KEY=value form, and dropped values the release file's
	// reported keys had that fail their grammar, appear twice with different values, or contain
	// a credential. plistDropped counts the same for the Info.plist's two keys, and a value of
	// either that is not a string.
	unread, dropped, plistDropped int
	// legacy is a JAVA_VERSION in the JDK 8 form, 1.<feature>..., kept or dropped, and noVersion
	// a file with none.
	legacy, noVersion bool
}

// releaseKey is the form of a key before the first `=` of a line: the build's upper-case keys and
// the ones vendors add, which can be lower case or contain a dot or a hyphen, as jlink's
// --release-info writes any key it is given. A line with no `=` or another key is not read.
var releaseKey = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9_.-]{0,63}$`)

// reportedValue is the form of a reported key's value: quoted with no quote inside, as the build
// writes it, or unquoted with no quote, as jlink writes a --release-info value it was given
// unquoted. Another key's value, such as GraalVM's unquoted JSON, is not read, so its form is not
// checked.
var reportedValue = regexp.MustCompile(`^(?:"([^"]*)"|([^"]*))$`)

// The grammars of the reported values. Each is checked when the file is parsed and again when the
// row is reported. IMPLEMENTOR is free text a vendor configures, such as "Azul Systems, Inc.", so
// its grammar is the printable characters company names use. IMPLEMENTOR_VERSION is printable
// with no space, as configure requires. JAVA_VERSION is a version number, with JDK 8's _<update>
// and an early-access suffix allowed. JAVA_RUNTIME_VERSION is the JEP 223 version string, or JDK
// 8's 1.8.0_<update>-b<build>. An Info.plist's bundle identifier is reverse-DNS, as Apple
// requires, and its version a dotted version with the characters vendors add.
var (
	vendorGrammar         = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9 .,&()'/+_-]{0,79}$`)
	vendorVersionGrammar  = regexp.MustCompile(`^[!#-~]{1,80}$`)
	javaVersionGrammar    = regexp.MustCompile(`^[0-9]{1,4}(\.[0-9]{1,6}){0,6}(_[0-9]{1,4})?(-[A-Za-z0-9.]{1,16})?$`)
	runtimeVersionGrammar = regexp.MustCompile(`^[0-9]{1,4}[0-9A-Za-z.+_-]{0,79}$`)
	osNameGrammar         = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9_]{0,31}$`)
	osArchGrammar         = regexp.MustCompile(`^[a-z0-9_]{1,32}$`)
	bundleIDGrammar       = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9.-]{0,154}$`)
	bundleVersionGrammar  = regexp.MustCompile(`^[0-9A-Za-z][0-9A-Za-z.+_-]{0,63}$`)
)

// reportedKeys maps each release key this table reports to the grammar its value must match.
var reportedKeys = map[string]*regexp.Regexp{
	"IMPLEMENTOR":          vendorGrammar,
	"IMPLEMENTOR_VERSION":  vendorVersionGrammar,
	"JAVA_VERSION":         javaVersionGrammar,
	"JAVA_RUNTIME_VERSION": runtimeVersionGrammar,
	"OS_NAME":              osNameGrammar,
	"OS_ARCH":              osArchGrammar,
}

// validValue reports whether value matches grammar and contains no known credential format.
func validValue(value string, grammar *regexp.Regexp) bool {
	return grammar.MatchString(value) && redact.Secret(value) == value
}

// parseRelease reads a release file. ok is false for content that is not text, invalid UTF-8 or
// a NUL byte, or has more lines than this table reads, which is not a release file the build
// wrote, and nothing of it is used. A blank line is passed over, and so is a line whose key is
// not reported. A line with no key, or a reported key whose value is in neither form, is counted
// in unread, and a reported key's value that fails its grammar, or a key that appears twice with
// different values or once more with a value in neither form, which a reader could take either
// way, is counted in dropped and not reported.
func parseRelease(data []byte) (found release, ok bool) {
	if !utf8.Valid(data) || bytes.IndexByte(data, 0) >= 0 {
		return release{}, false
	}
	lines := strings.Split(strings.TrimSuffix(string(data), "\n"), "\n")
	if len(lines) > maxReleaseLines {
		return release{}, false
	}
	values := map[string]string{}
	conflicting := map[string]bool{}
	for _, line := range lines {
		// A Windows build's file can end its lines with CR LF.
		line = strings.TrimSuffix(line, "\r")
		if strings.TrimSpace(line) == "" {
			continue
		}
		key, raw, hasValue := strings.Cut(line, "=")
		if !hasValue || !releaseKey.MatchString(key) {
			found.unread++
			continue
		}
		if _, reported := reportedKeys[key]; !reported {
			continue
		}
		match := reportedValue.FindStringSubmatch(raw)
		if match == nil {
			// A reader can take this line's value for the key, so another value of it is not
			// reported either.
			found.unread++
			conflicting[key] = true
			continue
		}
		value := match[1] + match[2]
		// A JDK 8 version is flagged even when the value is dropped, so the empty columns of the
		// row are not taken as complete.
		if key == "JAVA_VERSION" && strings.HasPrefix(value, "1.") {
			found.legacy = true
		}
		if previous, seen := values[key]; seen && previous != value {
			conflicting[key] = true
		}
		values[key] = value
	}
	fields := map[string]*string{"IMPLEMENTOR": &found.vendor,
		"IMPLEMENTOR_VERSION": &found.vendorVersion, "JAVA_VERSION": &found.javaVersion,
		"JAVA_RUNTIME_VERSION": &found.runtimeVersion, "OS_NAME": &found.osName,
		"OS_ARCH": &found.osArch}
	for key, field := range fields {
		value, present := values[key]
		if !present {
			continue
		}
		if conflicting[key] || !validValue(value, reportedKeys[key]) {
			found.dropped++
			continue
		}
		// A copy, so the row does not keep the whole file the value was cut from.
		*field = strings.Clone(value)
	}
	_, hasVersion := values["JAVA_VERSION"]
	found.noVersion = !hasVersion
	return found, true
}

// plistKeys maps each Info.plist key this table reports to the grammar its value must match.
var plistKeys = map[string]*regexp.Regexp{
	"CFBundleIdentifier": bundleIDGrammar,
	"CFBundleVersion":    bundleVersionGrammar,
}

// plistValues are the elements a dictionary value can be (PropertyList-1.0.dtd).
var plistValues = map[string]bool{"array": true, "data": true, "date": true, "dict": true,
	"real": true, "integer": true, "string": true, "true": true, "false": true}

// The forms of a skipped scalar value's text that CoreFoundation's XML property list parser
// accepts (parseDateTag, parseIntegerTag and parseRealTag in CFPropertyList.c in
// apple-oss-distributions/CF), narrowed to what it certainly accepts: a date with no white space,
// a decimal or hexadecimal integer that fits in 64 bits, and a decimal real or one of the names
// parseRealTag knows.
var (
	plistDate    = regexp.MustCompile(`^-?[0-9]*-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z$`)
	plistInteger = regexp.MustCompile(`^[+-]?(?:0[xX][0-9A-Fa-f]{1,15}|[0-9]{1,18})$`)
	plistReal    = regexp.MustCompile(`^(?i:[+-]?[0-9]{1,30}(?:\.[0-9]{1,30})?(?:e[+-]?[0-9]{1,3})?|nan|[+-]?inf(?:inity)?)$`)
)

// errPlistForm is a property list that is not an XML plist element with a dictionary at its top.
var errPlistForm = errors.New("not an XML property list with a top-level dictionary")

// Where a token is read, relative to the plist element: before it, inside it, or after its end.
const (
	beforePlist = iota
	inPlist
	afterPlist
)

// plistDecoder reads the tokens of an Info.plist and keeps the source text of the last one, so
// a token can be checked the way CoreFoundation reads that text, which an XML decoder does not.
type plistDecoder struct {
	*xml.Decoder
	data []byte
	// raw is the source text of the token last read, empty for the end of an element written
	// as <name/>.
	raw []byte
}

// token returns the next token and keeps its source text in raw.
func (d *plistDecoder) token() (xml.Token, error) {
	start := d.InputOffset()
	token, err := d.Token()
	d.raw = d.data[start:d.InputOffset()]
	return token, err
}

// parsePlist reads a bundle's identifier and version into found, and reports whether the data is
// an XML property list with a dictionary at its top. The JDK build writes Info.plist as XML text
// from a template (make/MacBundles.gmk in openjdk/jdk). A binary property list is not read: its
// objects can be shared, so a few kilobytes can describe a tree many megabytes large. Only the
// top dictionary's two reported keys are kept. Every other value is checked against the DTD's
// structure, element by element, and nothing of it is kept. A document macOS reads as no property
// list, as CoreFoundation's parser reads it, is refused, so its values are not reported. A
// reported value that is not a string or fails its grammar, or a key that appears twice with
// different values, is counted in plistDropped.
func parsePlist(data []byte, found *release) bool {
	if !utf8.Valid(data) || bytes.HasPrefix(data, []byte("bplist")) {
		return false
	}
	// XML allows a UTF-8 byte order mark before the document, which the decoder reads as text.
	// With one, CoreFoundation reads the document as UTF-8 whatever it declares.
	if bom := []byte("\xef\xbb\xbf"); bytes.HasPrefix(data, bom) {
		data = data[len(bom):]
	} else if declaresOtherEncoding(data) {
		return false
	}
	values, invalid, err := topDictionary(&plistDecoder{
		Decoder: xml.NewDecoder(bytes.NewReader(data)), data: data})
	if err != nil {
		return false
	}
	for key, into := range map[string]*string{"CFBundleIdentifier": &found.bundleID,
		"CFBundleVersion": &found.bundleVersion} {
		value, present := values[key]
		if !present && !invalid[key] {
			continue
		}
		if invalid[key] || !validValue(value, plistKeys[key]) {
			found.plistDropped++
			continue
		}
		*into = value
	}
	return true
}

// declaresOtherEncoding reports whether CoreFoundation reads data in an encoding other than UTF-8,
// or refuses it, for its XML declaration. encodingForXMLData in CFPropertyList.c looks only at a
// document that starts with "<?xml", including "<?xml-stylesheet", whose encoding an XML decoder
// does not read, takes the first "encoding=" before the first "?" or ">", and refuses the document
// when fewer than 9 bytes follow a byte it reads. A name other than UTF-8 converts the document,
// so it is refused here rather than read as UTF-8.
func declaresOtherEncoding(data []byte) bool {
	if !bytes.HasPrefix(data, []byte("<?xml")) {
		return false
	}
	at := 5
	for {
		if at >= len(data) || data[at] == '?' || data[at] == '>' {
			return false
		}
		at++
		if at+8 >= len(data) {
			return true
		}
		if data[at-1] == 'e' && bytes.HasPrefix(data[at:], []byte("ncoding=")) {
			at += 8
			break
		}
	}
	if at >= len(data) || data[at] != '\'' && data[at] != '"' {
		return false
	}
	end := bytes.IndexByte(data[at+1:], data[at])
	if end < 0 {
		return false
	}
	name := data[at+1 : at+1+end]
	return len(name) != 5 || !bytes.EqualFold(name, []byte("utf-8"))
}

// topDictionary reads the plist element and the dictionary at its top, keeping the string value
// of each reported key, then the plist element's end and the end of the document. invalid is a
// reported key whose value is not a string, or that appears twice with different values.
func topDictionary(decoder *plistDecoder) (values map[string]string, invalid map[string]bool,
	err error) {
	for i, name := range []string{"plist", "dict"} {
		start, isStart, err := nextElement(decoder, beforePlist+i)
		if err != nil || !isStart || start.Name.Local != name {
			return nil, nil, errPlistForm
		}
	}
	values, invalid = map[string]string{}, map[string]bool{}
	for {
		keyStart, isStart, err := nextElement(decoder, inPlist)
		if err != nil {
			return nil, nil, err
		}
		if !isStart {
			// The dictionary's end. The plist element's end is next, and after it only white space,
			// comments, processing instructions and declarations, so a truncated document or a
			// second value is refused, although CoreFoundation reads nothing after the plist
			// element's end.
			if _, isStart, err := nextElement(decoder, inPlist); err != nil || isStart {
				return nil, nil, errPlistForm
			}
			if _, _, err := nextElement(decoder, afterPlist); !errors.Is(err, io.EOF) {
				return nil, nil, errPlistForm
			}
			return values, invalid, nil
		}
		if keyStart.Name.Local != "key" {
			return nil, nil, errPlistForm
		}
		key, err := elementText(decoder)
		if err != nil {
			return nil, nil, err
		}
		// A key with no value, followed by the next key, is not a property list.
		valueStart, isStart, err := nextElement(decoder, inPlist)
		if err != nil || !isStart || !plistValues[valueStart.Name.Local] {
			return nil, nil, errPlistForm
		}
		_, reported := plistKeys[key]
		if !reported || valueStart.Name.Local != "string" {
			if err := skipValue(decoder, valueStart.Name.Local); err != nil {
				return nil, nil, err
			}
			if reported {
				invalid[key] = true
			}
			continue
		}
		value, err := elementText(decoder)
		if err != nil {
			return nil, nil, err
		}
		if previous, seen := values[key]; seen && previous != value {
			invalid[key] = true
		}
		values[key] = value
	}
}

// nextElement returns the next start or end element, passing over comments, processing
// instructions and white space, which CoreFoundation passes over too (getContentObject and
// parseXMLPropertyList in CFPropertyList.c). White space is checked in the source text, because
// skipWhitespace passes over only a literal space, tab, CR or LF, never a character reference,
// so a reference, a CDATA section or other text between elements, after the plist element's end
// included, is not a property list. A DOCTYPE declaration is passed over before the plist element,
// where CoreFoundation's skipDTD reads one, when it has no "[" and its first ">" ends it, and
// after its end, and refused inside it, where CoreFoundation refuses one. skipDTD reads an
// internal subset from the first "[", even inside a quoted literal, so any "[" is refused. Inside
// the plist element a comment that starts "<!--->" is refused, because getContentObject looks for
// its "-->" from the opener's second dash and ends it there, where an XML decoder does not. A tag is refused unless CoreFoundation reads the same
// name from it: one with a prefix, such as <x:key>, which CoreFoundation does not know, and one
// with a ">" inside an attribute value, where CoreFoundation ends the tag.
func nextElement(decoder *plistDecoder, place int) (start xml.StartElement, isStart bool,
	err error) {
	for {
		token, err := decoder.token()
		if err != nil {
			return xml.StartElement{}, false, err
		}
		switch token := token.(type) {
		case xml.StartElement:
			if !sameTag(decoder.raw, "<", token.Name.Local) {
				return xml.StartElement{}, false, errPlistForm
			}
			return token, true, nil
		case xml.EndElement:
			if len(decoder.raw) > 0 && !sameTag(decoder.raw, "</", token.Name.Local) {
				return xml.StartElement{}, false, errPlistForm
			}
			return xml.StartElement{}, false, nil
		case xml.CharData:
			if len(bytes.Trim(decoder.raw, " \t\r\n")) > 0 {
				return xml.StartElement{}, false, errPlistForm
			}
		case xml.Comment:
			if place == inPlist && bytes.HasPrefix(decoder.raw, []byte("<!--->")) {
				return xml.StartElement{}, false, errPlistForm
			}
		case xml.Directive:
			if place == inPlist || place == beforePlist && (!bytes.HasPrefix(token, []byte("DOCTYPE")) ||
				bytes.IndexAny(decoder.raw, "[>") != len(decoder.raw)-1) {
				return xml.StartElement{}, false, errPlistForm
			}
		}
	}
}

// sameTag reports whether raw, the source text of a tag that starts with open, names local as
// CoreFoundation reads it: the name runs to the first white space, "/" or ">", and the tag ends
// at its first ">" (parseXMLElement and checkForCloseTag in CFPropertyList.c).
func sameTag(raw []byte, open, local string) bool {
	if !bytes.HasPrefix(raw, []byte(open)) || bytes.IndexByte(raw, '>') != len(raw)-1 {
		return false
	}
	name := raw[len(open):]
	if end := bytes.IndexAny(name, " \t\r\n/>"); end >= 0 {
		name = name[:end]
	}
	return string(name) == local
}

// skipValue checks the value element just started, named name, up to its end, and keeps nothing
// of it: a dictionary holds keys each followed by a value element, an array holds value elements,
// true and false are empty, and every other value element holds only text (PropertyList-1.0.dtd).
// A date, an integer or a real must also be text CoreFoundation reads as one, so a property list
// it refuses for one of them is refused here too.
func skipValue(decoder *plistDecoder, name string) error {
	// An element written as <name/>, which CoreFoundation refuses for data, date, real and integer.
	selfClosed := bytes.HasSuffix(decoder.raw, []byte("/>"))
	switch name {
	case "dict", "array":
		for {
			start, isStart, err := nextElement(decoder, inPlist)
			if err != nil || !isStart {
				return err
			}
			if name == "dict" {
				if start.Name.Local != "key" {
					return errPlistForm
				}
				if err := readText(decoder, nil); err != nil {
					return err
				}
				if start, isStart, err = nextElement(decoder, inPlist); err != nil || !isStart {
					return errPlistForm
				}
			}
			if !plistValues[start.Name.Local] {
				return errPlistForm
			}
			if err := skipValue(decoder, start.Name.Local); err != nil {
				return err
			}
		}
	case "true", "false":
		// CoreFoundation reads the end tag right after the start tag, with no white space.
		token, err := decoder.token()
		if err != nil {
			return err
		}
		if _, isEnd := token.(xml.EndElement); !isEnd ||
			len(decoder.raw) > 0 && !sameTag(decoder.raw, "</", name) {
			return errPlistForm
		}
		return nil
	case "string":
		return readText(decoder, nil)
	}
	if selfClosed {
		return errPlistForm
	}
	var text []byte
	for {
		token, err := decoder.token()
		if errors.Is(err, io.EOF) {
			return errPlistForm
		}
		if err != nil {
			return err
		}
		switch token.(type) {
		case xml.CharData:
			// CoreFoundation reads these elements' source text, so a CDATA section is refused.
			if bytes.HasPrefix(decoder.raw, []byte("<![CDATA[")) {
				return errPlistForm
			}
			text = append(text, decoder.raw...)
			continue
		case xml.EndElement:
			if !sameTag(decoder.raw, "</", name) {
				return errPlistForm
			}
		default:
			return errPlistForm
		}
		break
	}
	switch name {
	case "date":
		if !plistDate.Match(text) {
			return errPlistForm
		}
	case "integer":
		if !plistInteger.Match(text) {
			return errPlistForm
		}
	case "real":
		if !plistReal.Match(text) {
			return errPlistForm
		}
	}
	// CoreFoundation passes over every character of data that is not base64.
	return nil
}

// elementText returns the text of the element just started, up to its end, and an error for an
// element, a comment, a processing instruction or a directive inside it, which the text on either
// side would otherwise hide.
func elementText(decoder *plistDecoder) (string, error) {
	var text strings.Builder
	err := readText(decoder, &text)
	return text.String(), err
}

// readText reads the text of the element just started, up to its end, into text, or passes over
// it when text is nil, with elementText's errors. The element's source text must be text
// CoreFoundation's parseStringTag reads (cfText), and text that is kept, a key or a reported
// value, must be what an XML decoder reads too, so a reference CoreFoundation reads as another
// character or a carriage return, which an XML decoder turns into a line feed, is refused.
func readText(decoder *plistDecoder, text *strings.Builder) error {
	start := decoder.InputOffset()
	var decoded []byte
	for {
		end := decoder.InputOffset()
		token, err := decoder.token()
		if errors.Is(err, io.EOF) {
			return errPlistForm
		}
		if err != nil {
			return err
		}
		switch token := token.(type) {
		case xml.CharData:
			if text != nil {
				decoded = append(decoded, token...)
			}
		case xml.EndElement:
			if len(decoder.raw) > 0 && !sameTag(decoder.raw, "</", token.Name.Local) {
				return errPlistForm
			}
			read, ok := cfText(decoder.data[start:end], text != nil)
			if !ok || text != nil && !bytes.Equal(read, decoded) {
				return errPlistForm
			}
			if text != nil {
				text.Write(read)
			}
			return nil
		default:
			return errPlistForm
		}
	}
}

// cfText reads raw, the source text of a key or string element's content, as CoreFoundation's
// parseStringTag reads it: bytes as they are, a CDATA section's content up to its first "]]>",
// and a reference to lt, gt, amp, apos or quot, or a decimal or "x" hexadecimal number, which
// parseEntityReference_pl keeps in 16 bits and converts from UTF-16. It returns the text when keep
// is set, and whether CoreFoundation reads it. A reference to a surrogate, which CoreFoundation
// converts to nothing, is refused rather than modeled.
func cfText(raw []byte, keep bool) (read []byte, ok bool) {
	named := map[string]byte{"lt;": '<', "gt;": '>', "amp;": '&', "apos;": '\'', "quot;": '"'}
	for at := 0; at < len(raw); {
		switch raw[at] {
		case '<':
			const open, closing = "<![CDATA[", "]]>"
			end := bytes.Index(raw[at:], []byte(closing))
			if !bytes.HasPrefix(raw[at:], []byte(open)) || end < len(open) {
				return nil, false
			}
			if keep {
				read = append(read, raw[at+len(open):at+end]...)
			}
			at += end + len(closing)
		case '&':
			char, length := cfReference(raw[at+1:], named)
			if length == 0 {
				return nil, false
			}
			if keep {
				read = utf8.AppendRune(read, char)
			}
			at += 1 + length
		default:
			if keep {
				read = append(read, raw[at])
			}
			at++
		}
	}
	return read, true
}

// cfReference reads the reference after an "&" in raw as parseEntityReference_pl does, and returns
// its character and length, or a length of 0 when CoreFoundation refuses it or it is a surrogate.
func cfReference(raw []byte, named map[string]byte) (char rune, length int) {
	for name, value := range named {
		if bytes.HasPrefix(raw, []byte(name)) {
			return rune(value), len(name)
		}
	}
	if len(raw) == 0 || raw[0] != '#' {
		return 0, 0
	}
	at, base := 1, uint16(10)
	if at < len(raw) && raw[at] == 'x' {
		at, base = 2, 16
	}
	// CoreFoundation's num is a uint16, so the value wraps as it does here.
	var num uint16
	for ; at < len(raw); at++ {
		digit := raw[at]
		switch {
		case digit == ';':
			if num >= 0xD800 && num <= 0xDFFF {
				return 0, 0
			}
			return rune(num), at + 1
		case '0' <= digit && digit <= '9':
			num = num*base + uint16(digit-'0')
		case base == 16 && 'a' <= digit && digit <= 'f':
			num = num*base + uint16(digit-'a'+10)
		case base == 16 && 'A' <= digit && digit <= 'F':
			num = num*base + uint16(digit-'A'+10)
		default:
			return 0, 0
		}
	}
	return 0, 0
}
