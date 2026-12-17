package precommit_hooks

import (
	"bytes"
	"strings"
)

// byteOrderMark is U+FEFF in UTF-8.
const byteOrderMark = "\xef\xbb\xbf"

// strayMarks counts the byte order marks in a file's text once a single leading one is dropped,
// and returns the line of the first, counted from 1, or 0 and 0 when there are none.
//
// cfgv reads the file as UTF-8 text, which keeps every mark, and libyaml 0.2.5, which PyYAML's
// CSafeLoader uses, drops one at the very start (yaml_parser_determine_encoding in reader.c), as
// devclients.StripBOM does. libyaml reads any other mark as a column it skips at the start of a
// line between tokens and as an ordinary character everywhere else, while yaml.v3 3.0.1's is_bom
// looks at the start of its read buffer and not at the character being read. Real configurations
// do not contain such a mark, so a file with one lists nothing and is reported with
// precommit_config_byte_order_mark, never as malformed. text has CR and CR LF already read as LF,
// and a NEL, LS or PS counts as a line break, as libyaml counts it. The scan is one pass over
// text.
func strayMarks(text []byte) (count, line int) {
	first := bytes.Index(text, []byte(byteOrderMark))
	if first < 0 {
		return 0, 0
	}
	count = bytes.Count(text[first:], []byte(byteOrderMark))
	line = 1
	for _, char := range string(text[:first]) {
		if strings.ContainsRune(lineBreaks, char) {
			line++
		}
	}
	return count, line
}
