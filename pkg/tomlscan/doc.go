// Package tomlscan decodes a TOML file read from a project with BurntSushi/toml v1.6.0 after
// checks that bound what the decode costs, so a crafted file is refused in linear passes that
// keep nothing instead of exhausting the stack or memory of the process that reads it.
//
// BurntSushi/toml builds the whole document in memory and recurses once per nesting level, with
// no limit of its own on either. Decode runs these checks first, in this order:
//
//   - The bytes are UTF-8. A file that is not, a UTF-16 byte order mark included, is malformed.
//   - A carriage return that is not part of CRLF makes the file malformed, as TOML ends a line
//     with LF or CRLF only and uv and Poetry refuse it, while the decoder ends a comment at one.
//     ErrorLine is 1 when it is on the first line and 0 otherwise, as a syntax error on an
//     earlier line would come first in the tools' report and is not looked for. With Options.UniversalNewlines it is read as a line feed instead, as
//     Python's text mode reads a file such as pipenv's Pipfile: the scans read it as a line end
//     in place, and only a file that passes them is copied with each written as a line feed into
//     the string the decoder reads, the one copy a file with no such carriage return also has, so
//     a file the limits refuse costs no copy and one that passes costs what EstimateDecodeBytes
//     charges.
//   - One leading UTF-8 byte order mark is skipped by the scans, as the decoder reads past it
//     (`parser.parse`), so a table header after the mark is at the start of a line. A caller
//     whose tool refuses the mark checks for it before calling Decode. A second mark is malformed
//     at line 1, as the decoder reads it as a key character it refuses, and the toml crate (uv,
//     Cargo) skips only one mark and refuses a second the same way.
//   - CheckLimits scans the file once, outside strings and comments, for three limits: arrays,
//     inline tables and table header brackets nested deeper than MaxDepth, a key or table header
//     with more dots than MaxKeyDots, and more keys, key parts, array separators, inline tables
//     and table headers than MaxValues. The same scan finds a key/value pair whose last key part
//     is an empty basic or literal string, in a dotted key, inside an inline table or after a
//     table header, which makes a document the decoder accepts Refusal.Misread, the first
//     multi-line basic string closed by six or more quotes, which makes the file malformed, and,
//     with Options.CRLFAsLF, a CRLF inside a multi-line string, which makes a document the
//     decoder accepts Refusal.Misread, as below.
//   - EstimateDecodeBytes scans the file once more and returns an upper bound on what the decode
//     allocates, which is refused above MaxDecodeBytes. The bound follows the decoder's parser
//     and the constants in estimate.go, measured against v1.6.0, and a randomized test checks it
//     against what the decoder allocates.
//   - With Options.StrictOffsets, Options.RefuseYearZero or Options.LeapSeconds, a scan reads the
//     file key by key and value by value, outside strings, comments, keys and headers, for the
//     date-time values the decoder reads differently from the tool that reads the file. Go's
//     time package, which the decoder parses a date-time with, takes an offset hour of 24 and a
//     minute of 60, which toml_datetime (uv, Cargo), tomllib, tomli and tomlkit refuse
//     (StrictOffsets), takes a year of 0000, which Python's `date` refuses (RefuseYearZero), and
//     refuses a second of 60, which toml_datetime takes as a leap second (LeapSeconds, read from
//     a copy with seconds 59, which is refused as past MaxDecodeBytes when the estimate plus the
//     file's length, or twice its length with a byte order mark, which is put back in front of
//     the copy in a second buffer, is past it). StrictOffsets also records a time whose hour,
//     minute or second is out of range, which the decoder refuses itself but never reaches after a
//     number past its range. A refused value makes the file malformed at its line, or at the
//     decoder's error line when that comes first, and replaces a NumberUnreadable refusal, with
//     no line when the value is on or after the number's line, as the decoder has not read the
//     text between them.
//   - With Options.RefuseRedefinitions, a scan reads the keys and headers for a key or table
//     defined twice that the decoder accepts and the toml crate (uv, Cargo), tomllib, tomli and
//     tomlkit refuse, such as `a.b = 1` and then `a = 2`, or `x = { a = 1 }` and then `x.b = 2`.
//     With Options.RefuseDottedArrayTables it also refuses a dotted key whose path goes through
//     an array of tables, `[[a.b]]`, `[a]` and then `b.c.d = 1`, which tomllib, tomli and tomlkit
//     refuse and the toml crate reads into the array's last table.
//     It keeps the keys of each table and only the last table of an array of tables, and runs
//     before the decoder, so what it keeps is garbage by the time the decoder allocates. A
//     document the decoder accepts is malformed at the line of that key or header, or of a
//     refused date-time value before it, and Refusal.Redefinition tells the first apart. A file
//     the decoder refuses on a line after the one that key's value or that header ends on is
//     malformed at the key or header's line too, as tomllib and tomli stop there first, and
//     Refusal.Redefinition is set when the decoder's error is a number past its range, which
//     those tools read. A file the decoder refuses on that line or an earlier one keeps the
//     decoder's refusal, as tomllib and tomli read a key's value before they check the key. A
//     point the scan cannot follow is a syntax error the decoder refuses itself, not a
//     redefinition. The toml crate checks the syntax of the whole file before it reads
//     definitions and date-time values (`parse_document` in toml's de/parser/mod.rs), so where
//     the decoder's later error is a syntax error the crate refuses too, the crate reports that
//     line instead of a redefinition's or a refused date-time value's, a line that differs from
//     Cargo's and uv's for a file every option set refuses.
//
// The date-time and definition scans may read a file the decoder refuses differently from
// CheckLimits, such as a number followed by three apostrophes, which they read as a bare value
// and CheckLimits as the start of a multi-line literal string, so each applies MaxDepth to the
// arrays and inline tables it nests, and the definition scan also MaxKeyDots to each key and
// MaxValues to the key parts and inline tables it keeps. A scan that passes one stops there. The
// file gets the decoder's refusal when the decoder refuses it, and is refused as past that limit
// when the decoder accepts it or when the stopped scan had begun a leap second copy.
//
// A file past a limit is reported as Refusal.Limit, never as malformed, because the tool that
// wrote it may read it. A file the decoder refuses is malformed, with the line of its first
// syntax error, except a number past int64 or float64, which is Refusal.NumberUnreadable, as the
// tools that read these files may accept it, and, with Options.InlineEqualsBreaks, a file withheld
// as Refusal.Misread, as below.
//
// A file the decoder refuses at the end of its input has the line of its last byte, as the decoder
// reports the line before it for an error such as an escape cut short.
//
// A file with a multi-line basic string closed by six or more quotes is malformed at the line of
// the sixth with any options, as TOML allows at most two quotes before the closing three, and
// toml_parser 1.1.3 and 1.1.5 (`lex_ml_basic_string` closes the string after at most five quotes),
// tomllib, tomli and tomlkit (`_parse_string`) refuse the file at that quote. The decoder refuses
// most such files itself, but reads six quotes after an escaped backslash, as in
// `a = """x\\""""""`, as a string ending in three quotes (`lexMultilineString` takes the backslash
// before the run as the escape of its first quote). The line is taken as a refused date-time value's is: the
// decoder's error line when that comes first, and no line when it is on or after the line of a
// number past the decoder's range.
//
// A document the decoder accepts, with no other refusal, that has a key/value pair whose last key
// part is an empty basic or literal string, in a dotted key, inside an inline table or after a
// table header (`[a]` or `[[a]]`), is Refusal.Misread. For such a key the decoder records the
// value's type on the table that contains the key (`setType` in parse.go), and that recorded type
// decides whether a later definition of the table replaces it. So with `alias.package = "real"`,
// `alias."" = []` and then `alias.version = "1.0"` it returns `alias = {version = "1.0"}`, with
// `x = [{"" = 1}, 2]` it returns `x = [{"" = 1}]`, and after `[a]` it returns `"" = [{x = 1}]` for
// `"" = [{x = 1}, 2]` and `"" = [{x = 1}, {y = 2}]` for `"" = [[{x = 1}], [{y = 2}]]`, while the
// toml crate (uv, Cargo), tomllib, tomli and tomlkit read every key and element. A caller reports
// such a file as withheld and counted, with scan_complete 0, neither as malformed, as the tools
// accept it, nor as past a limit. Only the key's position is checked, so a value the decoder reads
// right is withheld too, such as `a."" = 1`, or `"" = 1` after `[a]`. An empty key that is the only
// part of a key before the first table header, `"" = 1` at the top, and an empty part elsewhere in
// a key or header, as in `a."".b = 1` or `[a.""]`, are read as the tools read them.
//
// A document the decoder accepts, with no other refusal, that lacks a key the decoder read, as its
// metadata lists them (MetaData.Keys), is Refusal.Misread too, and reported the same way. The
// decoder records each value's type by its key path alone, with no index for the table of an
// array of tables it is in (`setType`), and replaces an implied table with an empty one when a key
// or header reaches it a second time and its path is recorded as an array (`setValue`). So with
// `source = []` in one `[[package]]` table, a later `[[package]]` table's `source.git = "..."` and
// `source.rev = "abc123"` decode as `source = {rev = "abc123"}`, while the toml crate (uv, Cargo),
// tomllib, tomli and tomlkit keep a table for each `[[package]]` and read both keys. Each key is
// looked up from the top of the document, in the table of an array of tables that its `[[...]]`
// header had most recently started when the decoder read the key, and not inside an array value,
// whose inline tables the decoder builds apart from its own tables and keeps whole. Each part of
// each key is looked up once, which costs less than the decode, as the decoder builds each key's
// path at least once, and the check allocates a map entry for each array of tables a key enters.
// It also finds the keys an empty last key part drops, but not an array that keeps only its inline
// tables, where every key the decoder read is still there, so the empty key check above stays.
//
// With Options.CRLFAsLF, a document the decoder accepts, with no other refusal, that has a CRLF
// inside a multi-line basic or literal string, after the one right after the opening quotes if
// there is one, is Refusal.Misread too, and reported the same way. tomllib and tomli 2.5.0 write
// each CRLF in the file as a line feed before they parse it, strings included (`loads` in
// _parser.py), and pipenv reads the Pipfile in Python's text mode, which does the same, while the
// decoder keeps a CRLF in a multi-line string, except one right after the opening quotes
// (`stripFirstNewline` in parse.go) or in the white space after a line-ending backslash
// (`stripEscapedNewlines`). So `x = """a`, CRLF, `b"""` is "a\r\nb" to the decoder and "a\nb" to
// Poetry and pipenv. The toml crate (uv, Cargo) keeps the CRLF as the decoder does
// (`decode_ml_basic_string` and `decode_ml_literal_string` in toml_parser's decoder/string.rs), so
// its options leave CRLFAsLF off. Only the string's bytes are checked, so a CRLF in the white space
// after a line-ending backslash is withheld as well, although the decoder drops it too. The limits
// scan finds each string's end already, reads each multi-line string once more until it finds a
// CRLF, and allocates nothing.
//
// With Options.InlineEqualsBreaks, a file the decoder refuses as malformed is Refusal.Misread
// instead when its first line end or comment inside an inline table between a key and `=` or
// between `=` and the value, as in `{ version =` and then `"1.0" }` on the next line, is on the
// decoder's error line or an earlier one, with no refused date-time value or, with
// Options.RefuseRedefinitions, redefinition on an earlier line or the same line. toml_parser 1.1.3
// (Cargo) and 1.1.5 (uv) read a newline, white space or comment token in every state of an inline
// table (`on_inline_table_open` in parser/document.rs), and
// the toml crate skips each (`on_inline_table`), while the decoder refuses a line end or comment
// after a key part (`lexKeyEnd`) or `=` (`lexValue`), and tomllib, tomli and tomlkit refuse it
// too, so a file with one may be one the toml crate reads. A line end or comment there counts
// only when the key's `=` or a value comes after it, and a line end or comment after a dot in a
// key, or before a dot, does not, as toml_parser refuses those too. Only the first is looked for,
// and the file is not read past the decoder's error, so a file the toml crate refuses later, such
// as for a second syntax error, is withheld too, not malformed.
//
// CheckLimits and EstimateDecodeBytes are exported for a caller that measures a file without
// decoding it. Each reads a carriage return that is not part of CRLF as a line end in place, with
// no copy of the input, and EstimateDecodeBytes skips one leading byte order mark, so each returns
// what Decode computes for the same file with Options.UniversalNewlines. Neither checks the
// encoding or refuses a carriage return, which only Decode does.
//
// Options sets each limit, and a zero field takes the package default. DecodeKeys also returns
// the decoder's metadata, whose key list is in document order. TableList reads a decoded array of
// tables in either of its TOML spellings.
//
// The options each tool's files take:
//
//   - uv.lock, Cargo.lock, Cargo.toml and .crates.toml, read with the toml crate and
//     toml_datetime: StrictOffsets, LeapSeconds, RefuseRedefinitions and InlineEqualsBreaks.
//   - poetry.lock, read with tomllib or tomli: StrictOffsets, RefuseYearZero, RefuseRedefinitions,
//     RefuseDottedArrayTables and CRLFAsLF, with a byte order mark refused by the caller first.
//   - The Pipfile, read with tomlkit or tomllib in text mode: those options and
//     UniversalNewlines.
//
// No table in this repository calls the package on the branch that adds it. The tables that read
// these files switch from their own copies of this code on their own branches.
package tomlscan
