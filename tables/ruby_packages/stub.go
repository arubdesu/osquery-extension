package ruby_packages

import (
	"bytes"
	"strings"
	"unicode/utf8"
)

// RubyGems writes each installed gem's specification as Ruby code, in
// `<gem dir>/specifications/<full name>.gemspec`, and starts it with comment lines that name the
// gem, so that it can list installed gems without running the code (Gem::Specification#to_ruby
// and Gem::StubSpecification at v4.1.2). The file is never run here, and only those comment lines
// are read, as StubSpecification#data reads them:
//
//	# -*- encoding: utf-8 -*-
//	# stub: <name> <version> <platform or content address> <require paths joined by NUL>
//	# stub: <extensions joined by NUL>            (only when the gem has extensions)
//	# stub-target: platform=<platform>              (only for a content-addressed gem)
//
// The first line is skipped whatever it is. The second must start `# stub: `. A file without that
// line, or that ends before the line after it, or after the extensions line, is one RubyGems runs
// to read (it rescues EOFError and falls back to Gem::Specification.load), so this table refuses
// it.

// The prefixes of the stub lines, StubSpecification::PREFIX and TARGET_PREFIX.
const (
	stubPrefix   = "# stub: "
	targetPrefix = "# stub-target: "
	// platformCurrent is Gem::Platform::CURRENT, which Gem::Platform.new reads as the platform of
	// the Ruby running, so the stub does not say what it is.
	platformCurrent = "current"
)

// stubOutcome is what a gem specification's stub lines gave.
type stubOutcome int

const (
	// stubRead is a stub RubyGems reads without running the file.
	stubRead stubOutcome = iota
	// stubMissing is a file RubyGems runs to read, which this table does not.
	stubMissing
	// stubMalformed is a stub RubyGems raises an error reading: a byte sequence that is not UTF-8
	// in a line it splits, or a stub line with no name.
	stubMalformed
)

// stubLine is what StubSpecification::StubLine reads from the stub lines.
type stubLine struct {
	// name, version and suffix are the first three fields of the stub line, and hasVersion and
	// hasSuffix report whether each is there.
	name, version, suffix string
	hasVersion, hasSuffix bool
	// target is the stub-target line's platform, and hasTarget whether it has one with a value.
	// targetLine reports a stub-target line, with or without a platform value.
	target                string
	hasTarget, targetLine bool
	// extensions reports a stub line of extensions that names at least one.
	extensions bool
}

// readStub reads a gem specification's stub lines as StubSpecification#data does.
func readStub(data []byte) (stubLine, stubOutcome) {
	rest := data
	// readline returns the next line with its newline, and false at the end of the file.
	readline := func() (string, bool) {
		if len(rest) == 0 {
			return "", false
		}
		end := bytes.IndexByte(rest, '\n')
		if end < 0 {
			end = len(rest) - 1
		}
		line := string(rest[:end+1])
		rest = rest[end+1:]
		return line, true
	}
	var stub stubLine
	if _, ok := readline(); !ok {
		return stub, stubMissing
	}
	first, ok := readline()
	if !ok || !strings.HasPrefix(first, stubPrefix) {
		return stub, stubMissing
	}
	line, ok := readline()
	if !ok {
		return stub, stubMissing
	}
	if strings.HasPrefix(line, stubPrefix) {
		extensions := rubyChomp(line[len(stubPrefix):])
		if !utf8.ValidString(extensions) {
			return stub, stubMalformed
		}
		// `split("\0")` drops empty fields at the end, so it names an extension when anything
		// but NUL is on the line. It is not split, which would allocate a field per NUL.
		stub.extensions = strings.TrimRight(extensions, "\x00") != ""
		if line, ok = readline(); !ok {
			return stub, stubMissing
		}
	}
	if strings.HasPrefix(line, targetPrefix) {
		stub.targetLine = true
		target := rubyChomp(line[len(targetPrefix):])
		if !utf8.ValidString(target) {
			return stub, stubMalformed
		}
		// `split(",").to_h` of `key, value = pair.split("=", 2)`: the last platform key wins, and
		// one with no `=` has no value. An empty pair, which split drops at the end, is never a
		// platform key, so the pairs are walked in place rather than split into a slice.
		for rest, more := target, true; more; {
			var pair string
			pair, rest, more = strings.Cut(rest, ",")
			if key, value, hasValue := strings.Cut(pair, "="); key == "platform" {
				stub.target, stub.hasTarget = value, hasValue
			}
		}
	}
	payload := rubyChomp(first)[len(stubPrefix):]
	parts, valid := awkSplit(payload, 4)
	// awkSplit stops checking at the first character of the fourth field, the require paths,
	// which StubLine then splits on NUL unless it is `lib`, and String#split raises at a byte
	// sequence that is not UTF-8 anywhere in it.
	if !valid || !utf8.ValidString(payload) {
		return stub, stubMalformed
	}
	if len(parts) == 0 {
		// `-parts[0]` on nil raises NoMethodError.
		return stub, stubMalformed
	}
	stub.name = parts[0]
	if len(parts) > 1 {
		stub.version, stub.hasVersion = parts[1], true
	}
	if len(parts) > 2 {
		stub.suffix, stub.hasSuffix = parts[2], true
	}
	return stub, stubRead
}

// rubyChomp is String#chomp with the default separator: a trailing `\r\n`, `\n` or `\r` removed.
func rubyChomp(line string) string {
	if strings.HasSuffix(line, "\r\n") {
		return line[:len(line)-2]
	}
	if strings.HasSuffix(line, "\n") || strings.HasSuffix(line, "\r") {
		return line[:len(line)-1]
	}
	return line
}

// awkSplit is String#split(" ", limit) with a positive limit: fields separated by runs of ASCII
// whitespace, leading whitespace skipped, and the rest of the string from the limit-th field on,
// trailing whitespace included, as the last field. A non-empty string always gives a last field,
// empty when it ends in whitespace, and an empty string gives none. Ruby decodes each character
// it scans and raises ArgumentError at one that is not UTF-8, up to and including the first of
// the limit-th field, after which it stops scanning, and valid is false for such a string.
func awkSplit(text string, limit int) (fields []string, valid bool) {
	if text == "" {
		return nil, true
	}
	skip, begin, count := true, 0, 1
	for index := 0; index < len(text); {
		char, size := utf8.DecodeRuneInString(text[index:])
		if char == utf8.RuneError && size == 1 {
			return nil, false
		}
		space := size == 1 && awkSpace(text[index])
		switch {
		case skip && space:
			begin = index + 1
		case skip:
			skip = false
			if limit <= count {
				return append(fields, text[begin:]), true
			}
		case space:
			fields = append(fields, text[begin:index])
			skip, begin = true, index+1
			count++
		}
		index += size
	}
	return append(fields, text[begin:]), true
}

// awkSpace is the whitespace String#split(" ") splits on, which is ASCII only and not NUL.
func awkSpace(char byte) bool {
	return char == ' ' || (char >= '\t' && char <= '\r')
}

// contentAddressed is Gem::ContentAddress.content_addressed_row? with validate_ruby_abi false: a
// suffix of 8 to 64 lowercase hexadecimal digits with a stub-target platform other than ruby.
func contentAddressed(stub stubLine) bool {
	if !stub.hasSuffix || len(stub.suffix) < 8 || len(stub.suffix) > 64 ||
		strings.Trim(stub.suffix, "0123456789abcdef") != "" {
		return false
	}
	return stub.hasTarget && stub.target != "ruby"
}

// installedEntry checks a stub's name, version and platform as the lockfile's are checked, and
// returns the entry and the gem's full name, as RubyGems names its extension directory. dropped
// reports a stub with a value outside its grammar or in a form RubyGems never writes, a version
// RubyGems reads as 0 because the stub has none or one it refuses, or the current platform.
func installedEntry(stub stubLine) (entry lockEntry, fullName string, dropped bool) {
	if !stub.hasVersion || !versionCorrect(stub.version) ||
		gemVersionString(stub.version, true) != stub.version || !validName(stub.name) ||
		!validVersion(stub.version) {
		return lockEntry{}, "", true
	}
	// Gem::Platform.new(target_platform || suffix). RubyGems writes a stub-target line only for a
	// content-addressed gem, whose suffix is the address, and the suffix of any other is a path
	// component of its extension directory this table does not check, so such a gem is dropped,
	// as is one with a stub-target line that gives no platform value, which RubyGems never writes.
	text, present := stub.suffix, stub.hasSuffix
	if stub.targetLine {
		if !contentAddressed(stub) {
			return lockEntry{}, "", true
		}
		text, present = stub.target, true
	}
	if present && text == platformCurrent {
		return lockEntry{}, "", true
	}
	platformBuf, ruby := appendPlatform(nil, text, present)
	platform := string(platformBuf)
	if (present && text != platform) || !validPlatform(platform) {
		return lockEntry{}, "", true
	}
	fullName = stub.name + "-" + stub.version
	if contentAddressed(stub) || !ruby {
		fullName += "-" + stub.suffix
	}
	// The name and version are copied, as they are slices of the stub line, which can be as long
	// as the file, and a row keeps them.
	return lockEntry{Name: strings.Clone(stub.name), Version: strings.Clone(stub.version),
		Platform: platform, Installed: true}, fullName, false
}
