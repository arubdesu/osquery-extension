package python_project_packages

import (
	"bytes"

	"github.com/macadmins/osquery-extension/pkg/tomlscan"
)

// tomlDatetimes reads a TOML document key by key and value by value, as tomlValueScan follows it,
// and returns the offset of the first bare date-time value whose offset the tools refuse
// (tomlOffsetRefused), or the first bare time or date-time whose hour, minute or second they
// refuse (tomlTimeRefused), or, when leapSeconds is not set, the first bare date or date-time in
// year 0000 (tomlYearZero), or -1, and, when leapSeconds is set, a copy of data in which each bare
// local time or date-time with seconds 60 has seconds 59 (tomlLeapSecond), or nil when there is
// none.
//
// The decoder, BurntSushi/toml v1.6.0, parses a date-time with Go's time package, which takes an
// offset hour up to 24 and a minute up to 60 and refuses a second of 60. Every tool this table
// reads TOML for refuses that offset: uv 0.13.14's toml_datetime 1.1.3 (`Datetime::from_str`),
// Poetry 2.5.3's tomllib or tomli (`RE_DATETIME`), and pipenv's vendored tomlkit 0.15.0
// (`RFC_3339_LOOSE`) and its tomllib fallback. A second of 60 is refused by tomllib, tomli and
// tomlkit, through Python's `datetime`, so the decoder already refuses it in poetry.lock and the
// Pipfile, but toml_datetime takes it as a leap second, so uv.lock is decoded from the copy. No
// column reports a date or time, so the copy decodes to the rows uv reads. Go's time package and
// toml_datetime take a year of 0000, but tomllib, tomli and tomlkit build a Python `date` or
// `datetime`, whose MINYEAR is 1, so a local or offset date or date-time in year 0000 is refused
// in poetry.lock and the Pipfile, where leapSeconds is not set.
//
// The decoder refuses an hour past 23, a minute past 59 and a second past 59 itself, but it stops
// at the first number past its range, which the tool may read, and never reaches a time after it.
// Such a time is recorded as refused, as an offset is, so that a file with one after such a number
// is reported as one the tool refuses: every tool refuses an hour past 23, a minute past 59 and a
// second past 60, and tomllib, tomli and tomlkit a second of 60 too.
//
// It runs after tomlscan.CheckLimits, reads the document once and copies it at most once. Only a value,
// never a string, comment, key or header, is read or changed. It stops at the first expression it
// cannot follow, which the decoder then refuses.
//
// In a document the decoder refuses it may read a value differently from tomlscan.CheckLimits, such as a
// number followed by three apostrophes, which it reads as a bare value and tomlscan.CheckLimits as the
// start of a multi-line literal string, so it applies tomlscan.MaxDepth to the arrays and inline
// tables it nests, and stops past it and returns it as passed, or 0, so its stack is bounded as
// tomlscan.CheckLimits bounds the decoder's.
func tomlDatetimes(data []byte, leapSeconds bool) (refused int, copied []byte, passed int) {
	scan := tomlValueScan{data: data, refused: -1, leapSeconds: leapSeconds && bytes.Contains(data, []byte(":60")),
		yearZero: !leapSeconds}
	for {
		scan.blank()
		if scan.pos >= len(data) {
			break
		}
		if data[scan.pos] == '[' {
			array := scan.pos+1 < len(data) && data[scan.pos+1] == '['
			scan.pos++
			if array {
				scan.pos++
			}
			if !scan.key() || !scan.expect(']') || array && !scan.expect(']') {
				break
			}
			continue
		}
		if !scan.key() || !scan.expect('=') || !scan.value() {
			break
		}
	}
	return scan.refused, scan.copied, scan.passed
}

// tomlValueScan is the state of one tomlDatetimes: the document, the offset read up to, the
// offset of the first refused date-time value, the nesting, the limit passed or 0, whether leap
// seconds are rewritten, the copy they are rewritten in, made at the first one, and whether a
// year of 0000 is refused.
type tomlValueScan struct {
	data          []byte
	pos           int
	refused       int
	depth, passed int
	leapSeconds   bool
	copied        []byte
	yearZero      bool
}

// enter counts one more array or inline table, nested one deeper, and reports false, with
// tomlscan.MaxDepth as the limit passed, past it.
func (scan *tomlValueScan) enter() bool {
	if scan.depth++; scan.depth > tomlscan.MaxDepth {
		scan.passed = tomlscan.MaxDepth
		return false
	}
	return true
}

// key skips a key or table header name: bare or quoted parts joined by dots, with spaces and tabs
// around each dot. A bare part runs to the next byte that cannot be in one, so every bare key the
// decoder takes is followed.
func (scan *tomlValueScan) key() bool {
	for {
		scan.space()
		if scan.pos >= len(scan.data) {
			return false
		}
		start := scan.pos
		if quote := scan.data[start]; quote == '"' || quote == '\'' {
			end := skipTOMLString(scan.data, start)
			if end >= len(scan.data) || end == start || scan.data[end] != quote {
				return false
			}
			scan.pos = end + 1
		} else {
			for scan.pos < len(scan.data) && bytes.IndexByte([]byte(" \t\r\n=.[]{}\"'#,"), scan.data[scan.pos]) < 0 {
				scan.pos++
			}
			if scan.pos == start {
				return false
			}
		}
		scan.space()
		if scan.pos >= len(scan.data) || scan.data[scan.pos] != '.' {
			return true
		}
		scan.pos++
	}
}

// value skips one value: a string, an array or inline table read element by element, or a bare
// number, boolean, date or time, which is checked by tomlOffsetRefused, tomlYearZero and
// tomlLeapSecond.
func (scan *tomlValueScan) value() bool {
	scan.space()
	start := scan.pos
	if start >= len(scan.data) {
		return false
	}
	switch scan.data[start] {
	case '"', '\'':
		scan.pos = skipTOMLString(scan.data, start) + 1
		return true
	case '[':
		scan.pos++
		if !scan.enter() {
			return false
		}
		defer func() { scan.depth-- }()
		for {
			scan.blank()
			if scan.pos >= len(scan.data) {
				return false
			}
			if scan.data[scan.pos] == ']' {
				scan.pos++
				return true
			}
			if !scan.value() {
				return false
			}
			scan.blank()
			if scan.pos < len(scan.data) && scan.data[scan.pos] == ',' {
				scan.pos++
			}
		}
	case '{':
		scan.pos++
		if !scan.enter() {
			return false
		}
		defer func() { scan.depth-- }()
		for {
			scan.blank()
			if scan.pos >= len(scan.data) {
				return false
			}
			if scan.data[scan.pos] == '}' {
				scan.pos++
				return true
			}
			if !scan.key() || !scan.expect('=') || !scan.value() {
				return false
			}
			scan.blank()
			if scan.pos < len(scan.data) && scan.data[scan.pos] == ',' {
				scan.pos++
			}
		}
	}
	// A bare value. A date or time runs on through spaces, as tomlscan.EstimateDecodeBytes reads one.
	end := start
	if tomlDatetime(scan.data[start:]) {
		for end < len(scan.data) && (scan.data[end] >= '0' && scan.data[end] <= '9' ||
			bytes.IndexByte([]byte("-:Tt .Zz+"), scan.data[end]) >= 0) {
			end++
		}
	}
	for end < len(scan.data) && bytes.IndexByte([]byte(" \t\r\n,]}#"), scan.data[end]) < 0 {
		end++
	}
	if end == start {
		return false
	}
	token := scan.data[start:end]
	// The tools that refuse a year of 0000 are the Python ones, which also refuse a leap second.
	if scan.refused < 0 && (tomlOffsetRefused(token) || tomlTimeRefused(token, !scan.yearZero) ||
		scan.yearZero && tomlYearZero(token)) {
		scan.refused = start
	}
	if scan.leapSeconds {
		if at := tomlLeapSecond(token); at >= 0 {
			if scan.copied == nil {
				scan.copied = bytes.Clone(scan.data)
			}
			scan.copied[start+at], scan.copied[start+at+1] = '5', '9'
		}
	}
	scan.pos = end
	return true
}

// expect skips spaces and tabs and then want, and reports whether it was there.
func (scan *tomlValueScan) expect(want byte) bool {
	scan.space()
	if scan.pos >= len(scan.data) || scan.data[scan.pos] != want {
		return false
	}
	scan.pos++
	return true
}

// space skips spaces and tabs, the white space inside a line.
func (scan *tomlValueScan) space() {
	for scan.pos < len(scan.data) && (scan.data[scan.pos] == ' ' || scan.data[scan.pos] == '\t') {
		scan.pos++
	}
}

// blank skips white space, line ends and comments, which may come between expressions, array
// elements and, in TOML 1.1, inline table entries.
func (scan *tomlValueScan) blank() {
	for scan.pos < len(scan.data) {
		switch scan.data[scan.pos] {
		case ' ', '\t', '\r', '\n':
			scan.pos++
		case '#':
			for scan.pos < len(scan.data) && scan.data[scan.pos] != '\n' {
				scan.pos++
			}
		default:
			return
		}
	}
}

// tomlOffsetRefused reports whether a bare date-time value has an offset hour past 23 or minute
// past 59, which toml_datetime, tomllib, tomli and tomlkit refuse and Go's time package takes.
func tomlOffsetRefused(token []byte) bool {
	token = bytes.TrimRight(token, " ")
	length := len(token)
	if !tomlDatetime(token) || length < 6 || (token[length-6] != '+' && token[length-6] != '-') ||
		token[length-3] != ':' {
		return false
	}
	hours, minutes := token[length-5:length-3], token[length-2:]
	return string(hours) > "23" || string(minutes) > "59"
}

// tomlYearZero reports whether a bare value is a date or date-time in year 0000, local or with an
// offset, which Python's `date` and `datetime` refuse (MINYEAR is 1).
func tomlYearZero(token []byte) bool {
	return tomlDatetime(token) && bytes.HasPrefix(token, []byte("0000-"))
}

// tomlLeapSecond returns the offset in token of the seconds of a bare local time or date-time
// whose seconds are 60 (tomlSeconds), or -1.
func tomlLeapSecond(token []byte) int {
	at := tomlSeconds(token)
	if at < 0 || string(token[at:at+2]) != "60" {
		return -1
	}
	return at
}

// tomlTimeRefused reports whether a bare local time or date-time (tomlSeconds) has an hour past
// 23, a minute past 59 or a second past 60, which toml_datetime 1.1.3 (`Datetime::from_str`),
// tomllib, tomli and tomlkit refuse, or, unless leapSecond is set, a second of 60, which the
// Python ones refuse too. A TOML 1.1 time with no seconds (tomlMinutes) is refused for an hour
// past 23 or a minute past 59: toml_datetime 1.1.3, tomlkit 0.15.0 and a TOML 1.1 tomllib or tomli
// check those ranges, and a TOML 1.0 tomllib or tomli refuses any time with no seconds.
func tomlTimeRefused(token []byte, leapSecond bool) bool {
	if at := tomlSeconds(token); at >= 0 {
		hours, minutes, seconds := string(token[at-6:at-4]), string(token[at-3:at-1]), string(token[at:at+2])
		return hours > "23" || minutes > "59" || seconds > "60" || seconds == "60" && !leapSecond
	}
	at := tomlMinutes(token)
	return at >= 0 && (string(token[at-3:at-1]) > "23" || string(token[at:at+2]) > "59")
}

// tomlClock returns the offset in token of the time of a bare local time or date-time: 0, or 11
// after `YYYY-MM-DD` and `T`, `t` or a space, or -1 when the date is not in that form. token has
// no trailing spaces.
func tomlClock(token []byte) int {
	if len(token) <= 10 || token[4] != '-' {
		return 0
	}
	if token[7] != '-' || bytes.IndexByte([]byte("Tt "), token[10]) < 0 ||
		!tomlDigits(token[:4]) || !tomlDigits(token[5:7]) || !tomlDigits(token[8:10]) {
		return -1
	}
	return 11
}

// tomlSeconds returns the offset in token of the seconds of a bare local time or date-time, or
// -1: `HH:MM:SS` or `YYYY-MM-DD` and `T`, `t` or a space and then `HH:MM:SS`, each followed by
// nothing, a fraction or an offset.
func tomlSeconds(token []byte) int {
	token = bytes.TrimRight(token, " ")
	clock := tomlClock(token)
	if clock < 0 {
		return -1
	}
	time := token[clock:]
	if len(time) < 8 || time[2] != ':' || time[5] != ':' || !tomlDigits(time[:2]) ||
		!tomlDigits(time[3:5]) || !tomlDigits(time[6:8]) ||
		len(time) > 8 && bytes.IndexByte([]byte(".Zz+-"), time[8]) < 0 {
		return -1
	}
	return clock + 6
}

// tomlMinutes returns the offset in token of the minutes of a bare local time or date-time with
// no seconds, a TOML 1.1 form, or -1: `HH:MM` or `YYYY-MM-DD` and `T`, `t` or a space and then
// `HH:MM`, each followed by nothing or an offset.
func tomlMinutes(token []byte) int {
	token = bytes.TrimRight(token, " ")
	clock := tomlClock(token)
	if clock < 0 {
		return -1
	}
	time := token[clock:]
	if len(time) < 5 || time[2] != ':' || !tomlDigits(time[:2]) || !tomlDigits(time[3:5]) ||
		len(time) > 5 && bytes.IndexByte([]byte("Zz+-"), time[5]) < 0 {
		return -1
	}
	return clock + 3
}

// tomlDigits reports whether every byte of field is an ASCII digit.
func tomlDigits(field []byte) bool {
	for _, char := range field {
		if char < '0' || char > '9' {
			return false
		}
	}
	return true
}
