// Package plistxml reads the top dictionary of an XML property list in the narrow form Apple's
// tools write, for the tables that read a property list without running anything: a bundle's
// Info.plist and an Xcode DerivedData directory's info.plist.
//
// Inside that form this reader and CoreFoundation's XML parser (CFPropertyList.c in
// apple-oss-distributions/CF and swiftlang/swift-corelibs-foundation) read the same keys and
// text. A binary property list, or any other document outside the form, is Unsupported, and
// nothing of it is kept. A document in the form up to a point where CoreFoundation certainly
// refuses it is Malformed. A caller names the top dictionary's keys it wants, and gets each one's
// element and text, and a count of the other keys.
package plistxml

import (
	"bytes"
	"errors"
	"regexp"
	"strings"
	"time"
)

// MaxDepth bounds how deeply dictionaries and arrays nest, the top dictionary included. A JDK's
// Info.plist nests 3 deep, and CoreFoundation refuses more than 512 on macOS
// (_CFPropertyListMaxRecursionDepth in CFPropertyList_Internal.h in
// swiftlang/swift-corelibs-foundation), so a document inside this bound never reaches that one.
const MaxDepth = 32

// Outcome is what reading a document decided.
type Outcome int

const (
	// Read is a document in the form this package reads, whose wanted values are kept.
	Read Outcome = iota
	// Malformed is a document in that form up to a point where CoreFoundation certainly refuses
	// it too, such as its end before the plist element's end, or an end tag that does not match
	// the element it ends, so macOS reads no property list from it.
	Malformed
	// Unsupported is a document outside that form, which macOS can read, so nothing of it is kept,
	// and which values macOS reads from it is not established.
	Unsupported
)

// The ways a document leaves the form this package reads.
var (
	errMalformed   = errors.New("not a property list CoreFoundation reads")
	errUnsupported = errors.New("a form of property list this package does not read")
)

// The prolog Apple's tools write, each part optional: the XML declaration and the DOCTYPE
// CoreFoundation's writer puts before the plist element (_CFGenerateXMLPropertyListToData in
// CFPropertyList.c), which the JDK build's Info.plist templates (make/data/bundle in openjdk/jdk)
// have too.
const (
	BOM         = "\xef\xbb\xbf"
	Declaration = `<?xml version="1.0" encoding="UTF-8"?>`
	Doctype     = `<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" ` +
		`"http://www.apple.com/DTDs/PropertyList-1.0.dtd">`
	Start = `<plist version="1.0">`
)

// elements are the elements read inside the plist element (PropertyList-1.0.dtd), each written
// with no attribute and no white space in its tag.
var elements = map[string]bool{"array": true, "data": true, "date": true, "dict": true,
	"false": true, "integer": true, "key": true, "real": true, "string": true, "true": true}

// The text of the scalar values this package reads, each a form CoreFoundation's parseIntegerTag,
// parseRealTag, parseDateTag and parseDataTag certainly read: a decimal integer of at most 18
// digits, a decimal real, a date with a four-digit year, and base64 with white space. The integer
// form is a subset: parseIntegerTag also reads hex, leading white space and decimals up to
// UINT64_MAX, which this package refuses as Unsupported rather than check against its overflow
// rules. Data may be
// white space alone, as CoreFoundation writes an empty value (<data>, a newline, the indentation
// and </data>, from _XMLPlistAppendDataUsingBase64 in CFPropertyList.c in swift-corelibs-foundation
// at swift-6.4.4-RELEASE), which parseDataTag reads as empty. <data/> stays refused, as
// parseXMLElement refuses it.
var scalars = map[string]*regexp.Regexp{
	"integer": regexp.MustCompile(`^[+-]?[0-9]{1,18}$`),
	"real":    regexp.MustCompile(`^[+-]?[0-9]{1,20}(?:\.[0-9]{1,20})?$`),
	"date":    regexp.MustCompile(`^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z$`),
	"data":    regexp.MustCompile(`^[A-Za-z0-9+/= \t\r\n]*$`),
}

// entities are the references read in a key or a string, the five XML names, which
// CoreFoundation's parseEntityReference_pl reads as XML does.
var entities = map[string]byte{"lt;": '<', "gt;": '>', "amp;": '&', "apos;": '\'',
	"quot;": '"'}

// Value is the value of one wanted key in the top dictionary.
type Value struct {
	// Kind is the value's element: string, date, integer, real, data, true, false, dict or array.
	Kind string
	// Text is the text of a string, as CoreFoundation reads it, or of a date, an integer, a real
	// or data, as written. It is empty for the other kinds.
	Text string
	// Conflicting is set when the key appears more than once and its values differ, or are
	// dictionaries or arrays, which this package does not compare.
	Conflicting bool
	// Repeated is set when the key appears more than once, with any values. CoreFoundation's
	// parseDictTag keeps the last value, so a caller that reads a form written with each key once
	// can refuse a repeat.
	Repeated bool
}

// Date returns a date value as a time in UTC. It reports false for a value of another kind, and
// for a date whose month, day, hour, minute or second is out of range, which CoreFoundation's
// parseDateTag reads without checking the range and so normalizes to another date.
func (value Value) Date() (time.Time, bool) {
	if value.Kind != "date" {
		return time.Time{}, false
	}
	parsed, err := time.Parse("2006-01-02T15:04:05Z", value.Text)
	if err != nil {
		return time.Time{}, false
	}
	return parsed, true
}

// Dictionary is what Parse read from the top dictionary.
type Dictionary struct {
	// Values has each wanted key the top dictionary has.
	Values map[string]Value
	// Other counts the top dictionary's keys that are not wanted, each occurrence once.
	Other int
}

// Parse reads the top dictionary's wanted keys from a property list in the form Apple's tools
// write, a narrow form of XML property list: an optional UTF-8 byte order mark, the optional XML
// declaration and DOCTYPE above, the plist element with version 1.0 and one dictionary in it,
// ASCII text, literal space, tab, CR and LF between elements, comments only between elements
// inside the plist element, the five named references and no numeric one, no CDATA section, and
// value elements with no attribute and simple content. Only the top dictionary's keys are read,
// and a key of the same name in a nested dictionary is not one of them.
func Parse(data []byte, wanted ...string) (Dictionary, Outcome) {
	parser := parser{data: data, wanted: make(map[string]bool, len(wanted))}
	for _, key := range wanted {
		parser.wanted[key] = true
	}
	found, err := parser.document()
	switch {
	case errors.Is(err, errMalformed):
		return Dictionary{}, Malformed
	case err != nil:
		return Dictionary{}, Unsupported
	}
	return found, Read
}

// parser reads one document from its start, at is the offset of the next byte.
type parser struct {
	data   []byte
	at     int
	wanted map[string]bool
}

// tag is one tag inside the plist element: its name, whether it ends an element, and whether it
// is written <name/>.
type tag struct {
	name       string
	end, empty bool
}

// document reads the whole document and returns what the top dictionary has.
//
// CoreFoundation decides how to read the bytes before it parses them (encodingForXMLData): a
// UTF-8 byte order mark is passed over, and a document with none that starts "<?xml" is read in
// the encoding its declaration names, which for this declaration is UTF-8. When its XML parser
// refuses a document, CoreFoundation tries the old-style property list parser, which reads "<" as
// the start of hexadecimal data and refuses every document that starts "<?", "<!" or "<p". So a
// document this reader takes to be malformed, which passed the byte order mark and starts with
// "<", is read as no property list by either parser.
func (ps *parser) document() (Dictionary, error) {
	if len(ps.data) == 0 {
		return Dictionary{}, errMalformed
	}
	ps.data = bytes.TrimPrefix(ps.data, []byte(BOM))
	for _, char := range ps.data {
		if char >= 0x7f || char < ' ' && char != '\t' && char != '\n' && char != '\r' {
			return Dictionary{}, errUnsupported
		}
	}
	if len(ps.data) == 0 || ps.data[0] != '<' {
		return Dictionary{}, errUnsupported
	}
	for _, part := range []string{Declaration, Doctype} {
		if err := ps.literal(part, true); err != nil {
			return Dictionary{}, err
		}
		ps.whiteSpace()
	}
	if err := ps.literal(Start, false); err != nil {
		return Dictionary{}, err
	}
	// CoreFoundation's parsePListTag reads one value, refuses a second one or none, and then the
	// plist element's end.
	top, err := ps.next()
	if err != nil {
		return Dictionary{}, err
	}
	switch {
	case top.end:
		return Dictionary{}, errMalformed
	case top.name != "dict":
		// A key or another value at the top is a property list, but not a dictionary.
		return Dictionary{}, errUnsupported
	}
	found := Dictionary{Values: map[string]Value{}}
	if err := ps.dictionary(top, 1, &found); err != nil {
		return Dictionary{}, err
	}
	end, err := ps.next()
	if err != nil {
		return Dictionary{}, err
	}
	if !end.end || end.name != "plist" {
		return Dictionary{}, errMalformed
	}
	// CoreFoundation reads nothing after the plist element's end, so anything there but white
	// space is a document it reads that this reader does not.
	ps.whiteSpace()
	if ps.at != len(ps.data) {
		return Dictionary{}, errUnsupported
	}
	return found, nil
}

// literal reads text, one part of the prolog. A part that is not there is passed over when it is
// optional, a document that ends inside it is malformed, and any other text is unsupported.
func (ps *parser) literal(text string, optional bool) error {
	rest := ps.data[ps.at:]
	switch {
	case bytes.HasPrefix(rest, []byte(text)):
		ps.at += len(text)
		return nil
	case len(rest) < len(text) && strings.HasPrefix(text, string(rest)):
		return errMalformed
	case optional:
		return nil
	}
	return errUnsupported
}

// whiteSpace passes over the white space CoreFoundation's skipWhitespace does: space, tab, CR and
// LF.
func (ps *parser) whiteSpace() {
	for ps.at < len(ps.data) && strings.IndexByte(" \t\r\n", ps.data[ps.at]) >= 0 {
		ps.at++
	}
}

// next passes over white space and comments, as CoreFoundation's getContentObject does, and reads
// the tag after them. Text other than white space there is refused by getContentObject, and the
// end of the document by every caller, so both are malformed.
func (ps *parser) next() (tag, error) {
	for {
		ps.whiteSpace()
		if ps.at == len(ps.data) || ps.data[ps.at] != '<' {
			return tag{}, errMalformed
		}
		if !bytes.HasPrefix(ps.data[ps.at:], []byte("<!--")) {
			return ps.tag()
		}
		if err := ps.comment(); err != nil {
			return tag{}, err
		}
	}
}

// comment reads a comment. CoreFoundation's getContentObject ends one at the first "-->" after
// "<!--", and the parser in apple-oss-distributions/CF at the first after "<!-", so a comment is
// read only when its text has no "--" and does not start with "-", which both end at its own
// end, the empty comment <!----> included. Any other text starting with "-" is outside the form,
// whether or not "--" follows, because the CF parser can end it at <!--->. A comment in the form
// with no end is refused by both, so it is malformed.
func (ps *parser) comment() error {
	start := ps.at + len("<!--")
	rest := ps.data[start:]
	switch {
	case bytes.HasPrefix(rest, []byte("-->")):
		ps.at = start + len("-->")
		return nil
	case len(rest) > 0 && rest[0] == '-':
		return errUnsupported
	}
	dashes := bytes.Index(rest, []byte("--"))
	if dashes < 0 {
		return errMalformed
	}
	if !bytes.HasPrefix(rest[dashes:], []byte("-->")) {
		return errUnsupported
	}
	ps.at = start + dashes + len("-->")
	return nil
}

// tag reads the tag at the next byte, a "<": <name>, </name> or <name/>, with a name from
// elements, or </plist>. Any other tag, such as one with an attribute, white space, a prefix, a
// CDATA section or a processing instruction, is unsupported, and a document that ends inside the
// tag is malformed.
func (ps *parser) tag() (tag, error) {
	at := ps.at + 1
	var found tag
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
		return tag{}, errMalformed
	case ps.data[at] != '>':
		return tag{}, errUnsupported
	case !elements[found.name] && (!found.end || found.name != "plist"):
		return tag{}, errUnsupported
	}
	ps.at = at + 1
	return found, nil
}

// dictionary reads the dictionary just started, at depth, up to its end. With found, it is the
// top dictionary, and the value of each wanted key is kept in it. A dictionary's content is keys,
// each followed by a value: CoreFoundation's parseDictTag refuses another element where a key is
// expected and an end where a value is, so both are malformed. It reads a key where a value is
// expected as a string value, which this reader does not.
func (ps *parser) dictionary(start tag, depth int, found *Dictionary) error {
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
			return errMalformed
		}
		key, err := ps.text(keyTag)
		if err != nil {
			return err
		}
		// CoreFoundation reads a dictionary whose one key is CF$UID with a number value as a
		// keyed archiver UID, so a top dictionary with that key may not be a dictionary.
		if found != nil && key == "CF$UID" {
			return errUnsupported
		}
		valueTag, err := ps.next()
		if err != nil {
			return err
		}
		switch {
		case valueTag.end:
			return errMalformed
		case valueTag.name == "key":
			return errUnsupported
		}
		if found == nil || !ps.wanted[key] {
			if found != nil {
				found.Other++
			}
			if _, err := ps.value(valueTag, depth, false); err != nil {
				return err
			}
			continue
		}
		text, err := ps.value(valueTag, depth, true)
		if err != nil {
			return err
		}
		value := Value{Kind: valueTag.name, Text: text}
		if previous, seen := found.Values[key]; seen {
			value.Conflicting = previous.Conflicting || previous.Kind != value.Kind ||
				previous.Text != value.Text || value.Kind == "dict" || value.Kind == "array"
			value.Repeated = true
		}
		found.Values[key] = value
	}
}

// ends checks that an end tag ends the element named name. CoreFoundation's checkForCloseTag
// refuses any other, so another is malformed.
func (ps *parser) ends(end tag, name string) error {
	if end.name != name {
		return errMalformed
	}
	return nil
}

// value reads the value element just started, inside a container at depth, up to its end. With
// keep, it returns the text of a string, a date, an integer, a real or data, and otherwise it
// keeps nothing of it.
func (ps *parser) value(start tag, depth int, keep bool) (string, error) {
	switch start.name {
	case "dict", "array":
		if depth+1 > MaxDepth {
			return "", errUnsupported
		}
		if start.name == "dict" {
			return "", ps.dictionary(start, depth+1, nil)
		}
		return "", ps.array(start, depth+1)
	case "true", "false":
		// Apple's tools write <true/> and <false/>.
		if !start.empty {
			return "", errUnsupported
		}
		return "", nil
	case "string":
		text, err := ps.text(start)
		if !keep {
			text = ""
		}
		return text, err
	}
	// An integer, a real, a date or data, whose text CoreFoundation reads up to the first "<".
	if start.empty {
		return "", errUnsupported
	}
	end := bytes.IndexByte(ps.data[ps.at:], '<')
	if end < 0 {
		return "", errMalformed
	}
	raw := ps.data[ps.at : ps.at+end]
	if !scalars[start.name].Match(raw) {
		return "", errUnsupported
	}
	ps.at += end
	closing, err := ps.tag()
	if err != nil {
		return "", err
	}
	if !closing.end {
		return "", errUnsupported
	}
	if err := ps.ends(closing, start.name); err != nil {
		return "", err
	}
	if !keep {
		return "", nil
	}
	return string(raw), nil
}

// array reads the array just started, at depth, up to its end. CoreFoundation's parseArrayTag
// reads a key in an array as a string, which this reader does not.
func (ps *parser) array(start tag, depth int) error {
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
			return errUnsupported
		}
		if _, err := ps.value(item, depth, false); err != nil {
			return err
		}
	}
}

// text reads the text of the key or string just started, up to its end, as CoreFoundation's
// parseStringTag reads it: bytes as they are, and the five named references. A numeric reference,
// a CDATA section, or any element inside is unsupported. The end tag must end the same element,
// which checkForCloseTag requires.
func (ps *parser) text(start tag) (string, error) {
	if start.empty {
		return "", nil
	}
	var text strings.Builder
	for ps.at < len(ps.data) {
		switch char := ps.data[ps.at]; char {
		case '&':
			rest := ps.data[ps.at+1:]
			found := false
			for name, decoded := range entities {
				if bytes.HasPrefix(rest, []byte(name)) {
					text.WriteByte(decoded)
					ps.at += 1 + len(name)
					found = true
					break
				}
			}
			if !found {
				return "", errUnsupported
			}
		case '<':
			closing, err := ps.tag()
			if err != nil {
				return "", err
			}
			if !closing.end {
				return "", errUnsupported
			}
			return text.String(), ps.ends(closing, start.name)
		default:
			text.WriteByte(char)
			ps.at++
		}
	}
	return "", errMalformed
}
