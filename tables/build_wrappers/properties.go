package build_wrappers

import (
	"bytes"
	"strings"
	"unicode/utf8"
)

// The Gradle wrapper and the Maven wrapper jar read their properties file with
// java.util.Properties.load(InputStream) (loadProperties in WrapperExecutor.java at Gradle v9.9.4
// and maven-wrapper-3.3.4), which decodes each byte as ISO-8859-1 and applies the rules of
// LineReader.readLine, load0 and loadConvert in java/util/Properties.java at jdk-21-ga. readProperties
// follows that code step by step:
//
//   - A natural line ends at \n, \r or \r\n. Spaces, tabs and form feeds at the start of a natural
//     line are skipped, and so are blank lines.
//   - A line whose first character, at the start of a logical line, is # or ! is a comment, and
//     a backslash at its end does not continue it.
//   - An odd number of backslashes at the end of a line joins the next natural line to it, without
//     that line's leading whitespace. At the end of the file a trailing backslash is dropped.
//     Java 8 to 12 drop a backslash with len -= 1, so when nothing is appended after it, it stays
//     in their line buffer right after the line.
//   - The key ends at the first unescaped =, :, space, tab or form feed. Whitespace after it, and
//     one = or : within that whitespace, are skipped, and the rest of the line is the value.
//   - In the key and the value, \uXXXX is the UTF-16 unit XXXX, \t, \r, \n and \f are those
//     characters, and a backslash before any other character is that character.
//   - A later key replaces an earlier one.
//
// Properties.load throws on \u followed by four characters that are not all hexadecimal, so the
// wrapper refuses that file. \u with fewer than four characters after it is refused as well when
// one of the characters that follow it on the logical line is not hexadecimal: Java 13 and later
// throw on any short escape, and the loadConvert of Java 8 to 12 reads the characters in order,
// so it throws at that character before it reaches the end of the line. A key's escape is
// followed by the separator, which is never hexadecimal. Some constructs are read differently by
// the Java releases a wrapper can run on (jdk8u, jdk-11+28 and jdk-21-ga), and make the file
// undecided:
//
//   - \u whose characters up to the end of the logical line are all hexadecimal and fewer than
//     four: Java 13 and later throw, and the loadConvert of Java 8 to 12 reads past the end of
//     the line into its reused line buffer, whose stale characters decide whether it throws.
//   - A comment, or a logical line that a continuation left empty, before a line whose reading
//     depends on which rule ends it. The LineReader of Java 8 to 12 keeps the backslash state of
//     a comment line, and decides a comment by "first character of the logical line" rather than
//     "nothing read yet", so `\` and a line break followed by `#x` is a comment from Java 13 and
//     a key from Java 8 to 12. Java 13 and later start each line with the state cleared. Java 8
//     flips the state at each backslash of a comment and clears it at any other character. Java
//     9 to 12 skip a comment's characters up to its first backslash without changing the state
//     and then read the rest as Java 8 does, and when the skip reaches the end of their
//     8192-byte read buffer they read the comment's # as an ordinary character, which clears the
//     state. The kept state changes how a line ends only when the line is nothing but
//     backslashes: the first other character clears it in all of them. A blank line after the
//     emptied continuation starts a new logical line in all of them, so a comment after it is a
//     comment in all of them. A `#` or `!` line right after the emptied continuation, with no
//     backslash on it, is decided: Java 8 to 12 read it as a key that starts with # or !, which
//     is no key this table reads, Java 13 and later as a comment, and all of them start the next
//     line with the state cleared. With a backslash on it, Java 8 to 12 can join the next line to
//     it or refuse an escape in it, so it stays undecided.

// javaReadBuffer is the size of the byte buffer LineReader reads the file into.
const javaReadBuffer = 8192

// propertiesStatus is how a properties file reads.
type propertiesStatus int

const (
	propertiesRead propertiesStatus = iota
	// propertiesRefused is a file Properties.load throws on in every Java release.
	propertiesRefused
	// propertiesUndecided is a file Java releases read differently.
	propertiesUndecided
)

// readProperties reads data as Properties.load does and returns the values of the keys in wanted,
// the last of each. Every other key is converted, so a malformed escape anywhere is found, and
// not kept. An escape Java releases read differently leaves the line boundaries as they are, so
// the lines after it are still converted and a later escape every release refuses refuses the
// file. A line Java releases split differently stops the read.
func readProperties(data []byte, wanted map[string]struct{}) (map[string]string, propertiesStatus) {
	values := make(map[string]string, len(wanted))
	// A logical line is never longer than the file, so the line buffer is allocated once.
	reader := lineReader{data: data, buffer: make([]byte, 0, len(data))}
	escapeUndecided := false
	for {
		line, ok := reader.next()
		if !ok {
			break
		}
		if reader.undecided {
			return nil, propertiesUndecided
		}
		keyEnd, valueStart := splitLogicalLine(line)
		// A backslash LineReader dropped with nothing appended after it is still in the line
		// buffer of Java 8 to 12 right after the line, where their loadConvert reads a short \u
		// escape on. It is in this buffer too.
		end := len(line)
		if reader.droppedBackslash {
			end++
		}
		key, keyStatus := loadConvert(line[:keyEnd], line[keyEnd:end], true)
		if keyStatus == propertiesRefused {
			return nil, keyStatus
		}
		_, keep := wanted[key]
		value, valueStatus := loadConvert(line[valueStart:], line[len(line):end], keep)
		if valueStatus == propertiesRefused {
			return nil, valueStatus
		}
		if keyStatus == propertiesUndecided || valueStatus == propertiesUndecided {
			escapeUndecided = true
			continue
		}
		if keep {
			values[key] = value
		}
	}
	if reader.undecided || escapeUndecided {
		return nil, propertiesUndecided
	}
	return values, propertiesRead
}

// lineReader is LineReader.readLine over the whole file. undecided is set when a line reads
// differently under the LineReader of Java 8 or of Java 9 to 12.
type lineReader struct {
	data      []byte
	offset    int
	buffer    []byte
	undecided bool
	// droppedBackslash is set when the line next returned ends with a backslash it dropped,
	// which stays in buffer right after the line: a trailing backslash at the end of the file,
	// or a continuation's backslash with nothing appended after it, as before a blank line or a
	// final line break. The LineReader of Java 8 to 12 drops it with len -= 1 and leaves it in
	// lineBuf the same way.
	droppedBackslash bool
}

// next returns the next logical line, its bytes as ISO-8859-1 characters, or false at the end.
func (reader *lineReader) next() ([]byte, bool) {
	line := reader.buffer[:0]
	reader.droppedBackslash = false
	skipWhiteSpace, appendedLineBegin, precedingBackslash := true, false, false
	// continued is set once a continuation has joined a line, which Java 8 tracks as "not a new
	// line" and Java 9 as the length read.
	continued := false
	// commentBackslash is the backslash state Java 8's LineReader has after the comments read in
	// this call: it appends a comment's characters, flipping the state at each backslash and
	// clearing it at any other character, and keeps the state for the next line. skipBackslash
	// is the state the LineReader of Java 9 to 12 has. carried is set when either state is set
	// as the line's first character is read, and onlyBackslashes whether every character of the
	// line so far is a backslash.
	commentBackslash, skipBackslash, carried, onlyBackslashes := false, false, false, true
	data := reader.data
	for {
		if reader.offset >= len(data) {
			reader.buffer = line
			if len(line) == 0 {
				return nil, false
			}
			reader.undecided = reader.undecided || (carried && onlyBackslashes)
			if precedingBackslash {
				line = line[:len(line)-1]
				reader.droppedBackslash = true
			}
			return line, true
		}
		char := data[reader.offset]
		reader.offset++
		if skipWhiteSpace {
			if char == ' ' || char == '\t' || char == '\f' {
				continue
			}
			if !appendedLineBegin && (char == '\r' || char == '\n') {
				continue
			}
			skipWhiteSpace, appendedLineBegin = false, false
		}
		if len(line) == 0 && (char == '#' || char == '!') {
			if continued {
				// Java 8 to 12 read a key line here, as the logical line has begun, and Java 13 and
				// later a comment. The key starts with # or !, so it is no key this table reads.
				// Without a backslash on the line, the key and value convert without an escape,
				// and every release ends the line at its line break and starts the next with
				// the state cleared, so they read the rest of the file the same way.
				rest := data[reader.offset:]
				if end := indexLineBreak(rest); end >= 0 {
					rest = rest[:end]
				}
				if bytes.IndexByte(rest, '\\') >= 0 {
					reader.undecided = true
				}
				continued = false
			}
			// The comment runs to the next line break. Java 9 to 12 skip up to its first
			// backslash, or to the end of their read buffer, where they read the # and clear the
			// state.
			boundary := reader.offset - reader.offset%javaReadBuffer + javaReadBuffer
			if reader.offset%javaReadBuffer == 0 {
				boundary = reader.offset
			}
			skipping := true
			for reader.offset < len(data) && data[reader.offset] != '\n' && data[reader.offset] != '\r' {
				char := data[reader.offset]
				if skipping && reader.offset >= boundary {
					skipping, skipBackslash = false, false
				}
				skipping = skipping && char != '\\'
				if !skipping {
					skipBackslash = char == '\\' && !skipBackslash
				}
				commentBackslash = char == '\\' && !commentBackslash
				reader.offset++
			}
			if skipping && reader.offset >= boundary {
				skipBackslash = false
			}
			if reader.offset >= len(data) {
				reader.buffer = line
				return nil, false
			}
			reader.offset++
			skipWhiteSpace = true
			continue
		}
		if char != '\n' && char != '\r' {
			if len(line) == 0 && !continued {
				// Java 8 to 12 start this line with the comment's backslash state.
				carried = commentBackslash || skipBackslash
			}
			onlyBackslashes = onlyBackslashes && char == '\\'
			line = append(line, char)
			reader.droppedBackslash = false
			precedingBackslash = char == '\\' && !precedingBackslash
			continue
		}
		// A line break.
		if len(line) == 0 {
			// Java 8 starts a new logical line here, as Java 9 does.
			skipWhiteSpace, continued = true, false
			continue
		}
		// Whether a line of backslashes ends here or continues depends on the kept state.
		reader.undecided = reader.undecided || (carried && onlyBackslashes)
		if reader.offset >= len(data) {
			reader.buffer = line
			if precedingBackslash {
				line = line[:len(line)-1]
				reader.droppedBackslash = true
			}
			return line, true
		}
		if !precedingBackslash {
			reader.buffer = line
			return line, true
		}
		line = line[:len(line)-1]
		reader.droppedBackslash = true
		skipWhiteSpace, appendedLineBegin, precedingBackslash, continued = true, true, false, true
		if char == '\r' && data[reader.offset] == '\n' {
			reader.offset++
		}
	}
}

// indexLineBreak is the index of the first \n or \r in data, or -1.
func indexLineBreak(data []byte) int {
	for index, char := range data {
		if char == '\n' || char == '\r' {
			return index
		}
	}
	return -1
}

// splitLogicalLine returns where the key ends and the value starts in a logical line, as load0
// splits it.
func splitLogicalLine(line []byte) (keyEnd, valueStart int) {
	valueStart = len(line)
	hasSeparator, precedingBackslash := false, false
	for keyEnd < len(line) {
		char := line[keyEnd]
		if (char == '=' || char == ':') && !precedingBackslash {
			valueStart, hasSeparator = keyEnd+1, true
			break
		}
		if (char == ' ' || char == '\t' || char == '\f') && !precedingBackslash {
			valueStart = keyEnd + 1
			break
		}
		precedingBackslash = char == '\\' && !precedingBackslash
		keyEnd++
	}
	for valueStart < len(line) {
		char := line[valueStart]
		if char != ' ' && char != '\t' && char != '\f' {
			if hasSeparator || (char != '=' && char != ':') {
				break
			}
			hasSeparator = true
		}
		valueStart++
	}
	return keyEnd, valueStart
}

// loadConvert applies loadConvert's escapes to text, whose bytes are ISO-8859-1 characters, and
// returns the result as UTF-8 when keep is set. following is the rest of the logical line after
// text, which Java 8 reads when a \u escape runs past the end of text. A UTF-16 surrogate from \uXXXX becomes U+FFFD,
// which no value this table reports contains.
func loadConvert(text, following []byte, keep bool) (string, propertiesStatus) {
	var out strings.Builder
	plain := true
	for _, char := range text {
		if char == '\\' || char >= utf8.RuneSelf {
			plain = false
			break
		}
	}
	if plain {
		if keep {
			return string(text), propertiesRead
		}
		return "", propertiesRead
	}
	if keep {
		out.Grow(len(text))
	}
	for index := 0; index < len(text); {
		char := text[index]
		index++
		if char != '\\' {
			if keep {
				out.WriteRune(rune(char))
			}
			continue
		}
		// LineReader leaves no unescaped backslash at the end of a line.
		escaped := text[index]
		index++
		if escaped != 'u' {
			switch escaped {
			case 't':
				escaped = '\t'
			case 'r':
				escaped = '\r'
			case 'n':
				escaped = '\n'
			case 'f':
				escaped = '\f'
			}
			if keep {
				out.WriteRune(rune(escaped))
			}
			continue
		}
		if index+4 > len(text) {
			return "", shortEscape(append(text[index:len(text):len(text)], following...))
		}
		value := rune(0)
		for _, digit := range text[index : index+4] {
			switch {
			case digit >= '0' && digit <= '9':
				value = value<<4 + rune(digit-'0')
			case digit >= 'a' && digit <= 'f':
				value = value<<4 + rune(digit-'a') + 10
			case digit >= 'A' && digit <= 'F':
				value = value<<4 + rune(digit-'A') + 10
			default:
				return "", propertiesRefused
			}
		}
		index += 4
		if keep {
			out.WriteRune(value)
		}
	}
	return out.String(), propertiesRead
}

// shortEscape is the status of a \u escape with fewer than four characters after it in its key
// or value, given the characters that follow it on the logical line. Java 9 and later throw.
// Java 8 reads the characters in order and throws at the first that is not hexadecimal, so the
// file is refused when one is, and undecided when Java 8 reaches the end of the line and reads
// its stale line buffer. rest includes a backslash LineReader dropped at the end of the file,
// which Java 8 reads there and refuses.
func shortEscape(rest []byte) propertiesStatus {
	for index := 0; index < len(rest) && index < 4; index++ {
		if !isHex(rest[index]) {
			return propertiesRefused
		}
	}
	return propertiesUndecided
}
