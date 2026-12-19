package build_wrappers

import (
	"reflect"
	"strings"
	"testing"
)

// TestReadPropertiesAsJavaDoes: each case is a file and what Properties.load at jdk-21-ga gives
// for the keys asked for, worked out from LineReader.readLine, load0 and loadConvert.
func TestReadPropertiesAsJavaDoes(t *testing.T) {
	wanted := map[string]struct{}{"a": {}, "b": {}, "key with space": {}, "distributionUrl": {}}
	for name, testCase := range map[string]struct {
		data string
		want map[string]string
	}{
		"separators": {"a=1\nb:2\n", map[string]string{"a": "1", "b": "2"}},
		"whitespace separator and one = after it": {"a   = 1\nb  ==2\n",
			map[string]string{"a": "1", "b": "=2"}},
		"whitespace alone separates":                {"a 1 2\n", map[string]string{"a": "1 2"}},
		"leading whitespace skipped, trailing kept": {"  \t\fa=1  \n", map[string]string{"a": "1  "}},
		"comments with # and !":                     {"#a=1\n!b=2\n  # a=3\n", map[string]string{}},
		"a comment does not continue":               {"#a=1\\\nb=2\n", map[string]string{"b": "2"}},
		"continuation drops the next line's leading whitespace": {"a=1\\\n    2\n",
			map[string]string{"a": "12"}},
		"an even run of backslashes does not continue": {"a=1\\\\\nb=2\n",
			map[string]string{"a": `1\`, "b": "2"}},
		"CRLF and CR line ends": {"a=1\r\nb=2\rc=3", map[string]string{"a": "1", "b": "2"}},
		"CRLF continuation":     {"a=1\\\r\n 2\r\n", map[string]string{"a": "12"}},
		"trailing backslash at the end of the file is dropped": {"a=1\\", map[string]string{"a": "1"}},
		"escapes": {`a=\t\n\r\f\x\:\=\\` + "\n", map[string]string{"a": "\t\n\r\fx:=\\"}},
		"unicode escape": {"distributionUrl=https\\u003a//h/\n",
			map[string]string{"distributionUrl": "https://h/"}},
		"escaped colon": {"distributionUrl=https\\://services.gradle.org/x.zip\n",
			map[string]string{"distributionUrl": "https://services.gradle.org/x.zip"}},
		"escaped space in a key":          {"key\\ with\\ space=v\n", map[string]string{"key with space": "v"}},
		"last value wins":                 {"a=1\na=2\n", map[string]string{"a": "2"}},
		"ISO-8859-1":                      {"a=\xe9\n", map[string]string{"a": "é"}},
		"blank continuation line ends it": {"a=1\\\n\nb=2\n", map[string]string{"a": "1", "b": "2"}},
		"key with no value":               {"a\n", map[string]string{"a": ""}},
		"comment at the end of file":      {"a=1\n# no newline", map[string]string{"a": "1"}},
		// Java 8 starts the line with the comment's backslash state, which the d clears.
		"escaped key after a comment ending in a backslash": {"#x\\\n\\distributionUrl=https://h/a.zip\n",
			map[string]string{"distributionUrl": "https://h/a.zip"}},
		// The blank line starts a new logical line in Java 8 and Java 21.
		"comment after an emptied continuation and a blank line": {"\\\n\n#comment\ndistributionUrl=https://h/a.zip\n",
			map[string]string{"distributionUrl": "https://h/a.zip"}},
	} {
		got, status := readProperties([]byte(testCase.data), wanted)
		if status != propertiesRead || !reflect.DeepEqual(got, testCase.want) {
			t.Errorf("%s: got %q, %v, want %q", name, got, status, testCase.want)
		}
	}
}

// TestReadPropertiesRefusedAndUndecided: \u with four characters that are not all hexadecimal
// throws in every Java release, and so does a short \u followed on its line by a character that is
// not hexadecimal, which Java 8 reaches before the end of the line. The constructs Java 8 and
// Java 21 read differently, including a short \u whose characters to the end of the line are all
// hexadecimal, are undecided.
func TestReadPropertiesRefusedAndUndecided(t *testing.T) {
	wanted := map[string]struct{}{"a": {}}
	for name, testCase := range map[string]struct {
		data string
		want propertiesStatus
	}{
		"bad hex in a kept value":                         {"a=\\u00zz\n", propertiesRefused},
		"bad hex in another key":                          {"other=\\uXYZW\na=1\n", propertiesRefused},
		"bad hex in a key":                                {"\\u12g4=1\n", propertiesRefused},
		"truncated escape":                                {"a=\\u00\n", propertiesUndecided},
		"truncated escape at the end of a value":          {"a=\\u\n", propertiesUndecided},
		"truncated escape before a later bad escape":      {"o=\\u00\nl=\\uZZZZ\n", propertiesRefused},
		"truncated key escape before a later bad escape":  {"o\\u0\nl=\\uZZZZ\n", propertiesRefused},
		"truncated escape before a later good line":       {"o=\\u00\na=1\n", propertiesUndecided},
		"truncated escape with a non-hex character":       {"a=x\\uZZ\n", propertiesRefused},
		"truncated escape before a non-hex character":     {"a=\\u0G\n", propertiesRefused},
		"truncated escape in a key before its separator":  {"o\\u1=2\n", propertiesRefused},
		"truncated escape in a key that ends the line":    {"o\\u1\n", propertiesUndecided},
		"truncated escape before a dropped backslash":     {"a=\\u1\\", propertiesRefused},
		"truncated escape before a dropped backslash, LF": {"a=\\u1\\\n", propertiesRefused},
		"truncated escape in a key before a dropped one":  {"o\\u1\\", propertiesRefused},
		// A continuation's backslash with nothing appended after it stays in the line buffer of
		// Java 8 to 12, where loadConvert reads it.
		"truncated escape before a final CRLF continuation": {"a=\\u1\\\r\n", propertiesRefused},
		"truncated escape before a blank line":              {"a=\\u1\\\n\nb=1\n", propertiesRefused},
		"truncated escape before trailing white space":      {"a=\\u1\\\n \t", propertiesRefused},
		"truncated escape joined to hex digits":             {"a=\\u1\\\n2\n", propertiesUndecided},
		"comment after an emptied continuation":             {"\\\n#a=1\n", propertiesRead},
		"comment with a backslash after an emptied one":     {"\\\n#a=1\\\na=2\n", propertiesUndecided},
		"comment with an escape after an emptied one":       {"\\\n#\\uZZZZ\na=2\n", propertiesUndecided},
		"bang comment after an emptied continuation":        {"\\\n!a\na=2\n", propertiesRead},
		"backslash line after a comment ending in one":      {"#x\\\n\\\na=1\n", propertiesUndecided},
		"backslash line after a comment and a blank line":   {"#x\\\n\n\\\\\\\na=1\n", propertiesUndecided},
		"backslash line after a comment Java 9 to 12 skip":  {"# a\\\n#x\n\\\\\\\\\na=1\n", propertiesUndecided},
	} {
		if _, status := readProperties([]byte(testCase.data), wanted); status != testCase.want {
			t.Errorf("%s: status %v, want %v", name, status, testCase.want)
		}
	}
	// Java 9 to 12 read a comment's # as an ordinary character when their skip reaches the end of
	// their read buffer before a line break, which clears the state they would otherwise keep
	// across #x. With #x two bytes earlier, the line break is inside the buffer.
	padding := "p=" + strings.Repeat("a", javaReadBuffer-9) + "\n# a\\\n"
	if _, status := readProperties([]byte(padding+"#x\n\\\\\\\\\na=1\n"), wanted); status != propertiesRead {
		t.Errorf("a comment at the end of the read buffer: status %v, want read", status)
	}
	if _, status := readProperties([]byte(padding[2:]+"#x\n\\\\\\\\\na=1\n"), wanted); status != propertiesUndecided {
		t.Errorf("a comment before the end of the read buffer: status %v, want undecided", status)
	}
	// Java 8 to 12 read #x=1 after an emptied continuation as the key #x and Java 13 and later as
	// a comment, so both read the next line's a the same way.
	if values, status := readProperties([]byte("\\\n#x=1\na=2\n"), wanted); status != propertiesRead || values["a"] != "2" {
		t.Errorf("a key after a comment after an emptied continuation: %v %v, want read a=2", values, status)
	}
	if parsedFile := parseGradle([]byte("\\\n#x=1\ndistributionUrl=https://services.gradle.org/distributions/gradle-8.5-bin.zip\n")); parsedFile.Unusable ||
		parsedFile.Value.entry.Version != "8.5" || len(parsedFile.Findings) != hashFindings() {
		t.Errorf("gradle row after a comment after an emptied continuation: got %+v", parsedFile)
	}
	// A backslash line after a comment whose state Java 8 clears reads the same in both.
	if _, status := readProperties([]byte("#x\\y\n\\\na=1\n"), wanted); status != propertiesRead {
		t.Errorf("a comment ending without a backslash: status %v, want read", status)
	}
}
