package java_runtimes

import (
	"bytes"
	"errors"
	"regexp"
	"strings"
)

// plistFile is the macOS bundle's property list, beside its Contents/Home.
const plistFile = "Info.plist"

// maxPlistSize bounds the read of one bundle's Info.plist, a few kilobytes.
const maxPlistSize = 256 << 10

// maxPlistDepth bounds how deeply dictionaries and arrays nest, the top dictionary included. A
// JDK's Info.plist nests 3 deep, and CoreFoundation refuses more than 512 on macOS
// (_CFPropertyListMaxRecursionDepth in CFPropertyList_Internal.h in
// swiftlang/swift-corelibs-foundation), so a document inside this bound never reaches that one.
const maxPlistDepth = 32

// plistKeys maps each Info.plist key this table reports to the grammar its value must match.
var plistKeys = map[string]*regexp.Regexp{
	"CFBundleIdentifier": bundleIDGrammar,
	"CFBundleVersion":    bundleVersionGrammar,
}

// plistOutcome is what reading an Info.plist decided.
type plistOutcome int

const (
	// plistRead is a document in the form this table reads, whose two values are kept.
	plistRead plistOutcome = iota
	// plistMalformed is a document in that form up to a point where CoreFoundation certainly
	// refuses it too, such as its end before the plist element's end, or an end plistTag that does not
	// match the element it ends, so macOS reads no property list from it.
	plistMalformed
	// plistUnsupported is a document outside that form, which macOS can read, so neither value is
	// kept, and which values macOS reads from it is not established.
	plistUnsupported
)

// The ways a document leaves the form this table reads.
var (
	errPlistMalformed   = errors.New("not a property list CoreFoundation reads")
	errPlistUnsupported = errors.New("a form of property list this table does not read")
)

// The prolog JDK bundles and Apple's tools write, each part optional: the XML declaration and the
// DOCTYPE CoreFoundation's writer puts before the plist element (_CFGenerateXMLPropertyListToData
// in CFPropertyList.c) and the JDK build's Info.plist templates (make/data/bundle in openjdk/jdk)
// have.
const (
	plistBOM         = "\xef\xbb\xbf"
	plistDeclaration = `<?xml version="1.0" encoding="UTF-8"?>`
	plistDoctype     = `<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" ` +
		`"http://www.apple.com/DTDs/PropertyList-1.0.dtd">`
	plistStart = `<plist version="1.0">`
)

// plistElements are the elements read inside the plist element (PropertyList-1.0.dtd), each
// written with no attribute and no white space in its tag.
var plistElements = map[string]bool{"array": true, "data": true, "date": true, "dict": true,
	"false": true, "integer": true, "key": true, "real": true, "string": true, "true": true}

// The text of the scalar values this table reads, each a form CoreFoundation's parseIntegerTag,
// parseRealTag, parseDateTag and parseDataTag certainly read: a decimal integer that fits in 64
// bits, a decimal real, a date with a four-digit year, and base64 with white space.
var plistScalars = map[string]*regexp.Regexp{
	"integer": regexp.MustCompile(`^[+-]?[0-9]{1,18}$`),
	"real":    regexp.MustCompile(`^[+-]?[0-9]{1,20}(?:\.[0-9]{1,20})?$`),
	"date":    regexp.MustCompile(`^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z$`),
	"data":    regexp.MustCompile(`^[A-Za-z0-9+/= \t\r\n]*[A-Za-z0-9+/=][A-Za-z0-9+/= \t\r\n]*$`),
}

// plistEntities are the references read in a key or a string, the five XML names, which
// CoreFoundation's parseEntityReference_pl reads as XML does.
var plistEntities = map[string]byte{"lt;": '<', "gt;": '>', "amp;": '&', "apos;": '\'',
	"quot;": '"'}

// parsePlist reads a bundle's identifier and version into found from an Info.plist in the form
// JDK bundles and Apple's tools write, a narrow form of XML property list: an optional UTF-8 byte
// order mark, the optional XML declaration and DOCTYPE above, the plist element with version 1.0
// and one dictionary in it, ASCII text, literal space, tab, CR and LF between elements, comments
// only between elements inside the plist element, the five named references and no numeric one,
// no CDATA section, and value elements with no attribute and simple content. Inside that form this
// reader and CoreFoundation's XML parser (CFPropertyList.c in apple-oss-distributions/CF and
// swiftlang/swift-corelibs-foundation) read the same keys and text. A binary property list, or
// any other document outside the form, is plistUnsupported, and nothing of it is kept. Only the
// top dictionary's two reported keys are kept. A reported value that is not a string or fails its
// grammar, or a key that appears twice with different values, is counted in plistDropped.
func parsePlist(data []byte, found *release) plistOutcome {
	parser := plistParser{data: data}
	values, invalid, err := parser.document()
	switch {
	case errors.Is(err, errPlistMalformed):
		return plistMalformed
	case err != nil:
		return plistUnsupported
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
	return plistRead
}

// plistParser reads one document from its start, at is the offset of the next byte.
type plistParser struct {
	data []byte
	at   int
}

// plistTag is one tag inside the plist element: its name, whether it ends an element, and whether it
// is written <name/>.
type plistTag struct {
	name       string
	end, empty bool
}

// document reads the whole document and returns the top dictionary's reported string values, and
// the reported keys whose value is not a string or appears twice with different values.
//
// CoreFoundation decides how to read the bytes before it parses them (encodingForXMLData): a
// UTF-8 byte order mark is passed over, and a document with none that starts "<?xml" is read in
// the encoding its declaration names, which for this declaration is UTF-8. When its XML parser
// refuses a document, CoreFoundation tries the old-style property list parser, which reads "<" as
// the start of hexadecimal data and refuses every document that starts "<?", "<!" or "<p". So a
// document this reader takes to be malformed, which passed the byte order mark and starts with
// "<", is read as no property list by either parser.
func (ps *plistParser) document() (values map[string]string, invalid map[string]bool, err error) {
	if len(ps.data) == 0 {
		return nil, nil, errPlistMalformed
	}
	ps.data = bytes.TrimPrefix(ps.data, []byte(plistBOM))
	for _, char := range ps.data {
		if char >= 0x7f || char < ' ' && char != '\t' && char != '\n' && char != '\r' {
			return nil, nil, errPlistUnsupported
		}
	}
	if len(ps.data) == 0 || ps.data[0] != '<' {
		return nil, nil, errPlistUnsupported
	}
	for _, part := range []string{plistDeclaration, plistDoctype} {
		if err := ps.literal(part, true); err != nil {
			return nil, nil, err
		}
		ps.whiteSpace()
	}
	if err := ps.literal(plistStart, false); err != nil {
		return nil, nil, err
	}
	// CoreFoundation's parsePListTag reads one value, refuses a second one or none, and then the
	// plist element's end.
	top, err := ps.next()
	if err != nil {
		return nil, nil, err
	}
	switch {
	case top.end:
		return nil, nil, errPlistMalformed
	case top.name != "dict":
		// A key or another value at the top is a property list, but not a dictionary.
		return nil, nil, errPlistUnsupported
	}
	values, invalid = map[string]string{}, map[string]bool{}
	if err := ps.dictionary(top, 1, values, invalid); err != nil {
		return nil, nil, err
	}
	end, err := ps.next()
	if err != nil {
		return nil, nil, err
	}
	if !end.end || end.name != "plist" {
		return nil, nil, errPlistMalformed
	}
	// CoreFoundation reads nothing after the plist element's end, so anything there but white
	// space is a document it reads that this reader does not.
	ps.whiteSpace()
	if ps.at != len(ps.data) {
		return nil, nil, errPlistUnsupported
	}
	return values, invalid, nil
}

// literal reads text, one part of the prolog. A part that is not there is passed over when it is
// optional, a document that ends inside it is malformed, and any other text is unsupported.
func (ps *plistParser) literal(text string, optional bool) error {
	rest := ps.data[ps.at:]
	switch {
	case bytes.HasPrefix(rest, []byte(text)):
		ps.at += len(text)
		return nil
	case len(rest) < len(text) && strings.HasPrefix(text, string(rest)):
		return errPlistMalformed
	case optional:
		return nil
	}
	return errPlistUnsupported
}

// whiteSpace passes over the white space CoreFoundation's skipWhitespace does: space, tab, CR and
// LF.
func (ps *plistParser) whiteSpace() {
	for ps.at < len(ps.data) && strings.IndexByte(" \t\r\n", ps.data[ps.at]) >= 0 {
		ps.at++
	}
}

// next passes over white space and comments, as CoreFoundation's getContentObject does, and reads
// the tag after them. Text other than white space there is refused by getContentObject, and the
// end of the document by every caller, so both are malformed.
func (ps *plistParser) next() (plistTag, error) {
	for {
		ps.whiteSpace()
		if ps.at == len(ps.data) || ps.data[ps.at] != '<' {
			return plistTag{}, errPlistMalformed
		}
		if !bytes.HasPrefix(ps.data[ps.at:], []byte("<!--")) {
			return ps.tag()
		}
		if err := ps.comment(); err != nil {
			return plistTag{}, err
		}
	}
}

// comment reads a comment. CoreFoundation's getContentObject ends one at the first "-->" after
// "<!--", and the parser in apple-oss-distributions/CF at the first after "<!-", so a comment is
// read only when its text has no "--" and does not start with "-", which both end at its own
// end, the empty comment <!----> included. Any other text starting with "-" is outside the form,
// whether or not "--" follows, because the CF parser can end it at <!--->. A comment in the form
// with no end is refused by both, so it is malformed.
func (ps *plistParser) comment() error {
	start := ps.at + len("<!--")
	rest := ps.data[start:]
	switch {
	case bytes.HasPrefix(rest, []byte("-->")):
		ps.at = start + len("-->")
		return nil
	case len(rest) > 0 && rest[0] == '-':
		return errPlistUnsupported
	}
	dashes := bytes.Index(rest, []byte("--"))
	if dashes < 0 {
		return errPlistMalformed
	}
	if !bytes.HasPrefix(rest[dashes:], []byte("-->")) {
		return errPlistUnsupported
	}
	ps.at = start + dashes + len("-->")
	return nil
}

// tag reads the tag at the next byte, a "<": <name>, </name> or <name/>, with a name from
// plistElements, or </plist>. Any other tag, such as one with an attribute, white space, a
// prefix, a CDATA section or a processing instruction, is unsupported, and a document that ends
// inside the tag is malformed.
func (ps *plistParser) tag() (plistTag, error) {
	at := ps.at + 1
	var found plistTag
	if at < len(ps.data) && ps.data[at] == '/' {
		found.end = true
		at++
	}
	start := at
	for at < len(ps.data) && 'a' <= ps.data[at] && ps.data[at] <= 'z' {
		at++
	}
	found.name = string(ps.data[start:at])
	if !found.end && at < len(ps.data) && ps.data[at] == '/' {
		found.empty = true
		at++
	}
	switch {
	case at == len(ps.data):
		return plistTag{}, errPlistMalformed
	case ps.data[at] != '>':
		return plistTag{}, errPlistUnsupported
	case !plistElements[found.name] && (!found.end || found.name != "plist"):
		return plistTag{}, errPlistUnsupported
	}
	ps.at = at + 1
	return found, nil
}

// dictionary reads the dictionary just started, at depth, up to its end. With values, it keeps the
// string value of each reported key, as the top dictionary's. A dictionary's content is keys,
// each followed by a value: CoreFoundation's parseDictTag refuses another element where a key is
// expected and an end where a value is, so both are malformed. It reads a key where a value is
// expected as a string value, which this reader does not.
func (ps *plistParser) dictionary(start plistTag, depth int, values map[string]string,
	invalid map[string]bool) error {
	if start.empty {
		return nil
	}
	for {
		keyTag, err := ps.next()
		if err != nil {
			return err
		}
		if keyTag.end {
			return ps.ends(keyTag, "dict")
		}
		if keyTag.name != "key" {
			return errPlistMalformed
		}
		key, err := ps.text(keyTag)
		if err != nil {
			return err
		}
		// CoreFoundation reads a dictionary whose one key is CF$UID with a number value as a
		// keyed archiver UID, so a top dictionary with that key may not be a dictionary.
		if values != nil && key == "CF$UID" {
			return errPlistUnsupported
		}
		valueTag, err := ps.next()
		if err != nil {
			return err
		}
		switch {
		case valueTag.end:
			return errPlistMalformed
		case valueTag.name == "key":
			return errPlistUnsupported
		}
		_, reported := plistKeys[key]
		if values == nil || !reported || valueTag.name != "string" {
			if err := ps.value(valueTag, depth); err != nil {
				return err
			}
			if values != nil && reported {
				invalid[key] = true
			}
			continue
		}
		value, err := ps.text(valueTag)
		if err != nil {
			return err
		}
		if previous, seen := values[key]; seen && previous != value {
			invalid[key] = true
		}
		values[key] = value
	}
}

// ends checks that an end plistTag ends the element named name. CoreFoundation's checkForCloseTag
// refuses any other, so another is malformed.
func (ps *plistParser) ends(end plistTag, name string) error {
	if end.name != name {
		return errPlistMalformed
	}
	return nil
}

// value reads the value element just started, inside a container at depth, up to its end, and
// keeps nothing of it.
func (ps *plistParser) value(start plistTag, depth int) error {
	switch start.name {
	case "dict", "array":
		if depth+1 > maxPlistDepth {
			return errPlistUnsupported
		}
		if start.name == "dict" {
			return ps.dictionary(start, depth+1, nil, nil)
		}
		return ps.array(start, depth+1)
	case "true", "false":
		// Apple's tools write <true/> and <false/>.
		if !start.empty {
			return errPlistUnsupported
		}
		return nil
	case "string":
		_, err := ps.text(start)
		return err
	}
	// An integer, a real, a date or data, whose text CoreFoundation reads up to the first "<".
	if start.empty {
		return errPlistUnsupported
	}
	end := bytes.IndexByte(ps.data[ps.at:], '<')
	if end < 0 {
		return errPlistMalformed
	}
	if !plistScalars[start.name].Match(ps.data[ps.at : ps.at+end]) {
		return errPlistUnsupported
	}
	ps.at += end
	closing, err := ps.tag()
	if err != nil {
		return err
	}
	if !closing.end {
		return errPlistUnsupported
	}
	return ps.ends(closing, start.name)
}

// array reads the array just started, at depth, up to its end. CoreFoundation's parseArrayTag
// reads a key in an array as a string, which this reader does not.
func (ps *plistParser) array(start plistTag, depth int) error {
	if start.empty {
		return nil
	}
	for {
		item, err := ps.next()
		if err != nil {
			return err
		}
		if item.end {
			return ps.ends(item, "array")
		}
		if item.name == "key" {
			return errPlistUnsupported
		}
		if err := ps.value(item, depth); err != nil {
			return err
		}
	}
}

// text reads the text of the key or string just started, up to its end, as CoreFoundation's
// parseStringTag reads it: bytes as they are, and the five named references. A numeric reference,
// a CDATA section, or any element inside is unsupported. The end plistTag must end the same element,
// which checkForCloseTag requires.
func (ps *plistParser) text(start plistTag) (string, error) {
	if start.empty {
		return "", nil
	}
	var text strings.Builder
	for ps.at < len(ps.data) {
		switch char := ps.data[ps.at]; char {
		case '&':
			rest := ps.data[ps.at+1:]
			found := false
			for name, decoded := range plistEntities {
				if bytes.HasPrefix(rest, []byte(name)) {
					text.WriteByte(decoded)
					ps.at += 1 + len(name)
					found = true
					break
				}
			}
			if !found {
				return "", errPlistUnsupported
			}
		case '<':
			closing, err := ps.tag()
			if err != nil {
				return "", err
			}
			if !closing.end {
				return "", errPlistUnsupported
			}
			return text.String(), ps.ends(closing, start.name)
		default:
			text.WriteByte(char)
			ps.at++
		}
	}
	return "", errPlistMalformed
}
