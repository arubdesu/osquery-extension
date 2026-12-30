package java_packages

import (
	"math"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"
)

// header is the comment block Gradle 9.9.4 writes at the top of a lock file
// (LockFileReaderWriter.LOCKFILE_HEADER_LIST).
const header = "# This is a Gradle generated file for dependency locking.\n" +
	"# Manual edits can break the build and are not advised.\n" +
	"# This file is expected to be part of source control.\n"

// summary renders a parse's entries as "group:module:version=ids", with ids empty when they are
// not known.
func summary(result lockResult) []string {
	var out []string
	for _, entry := range result.Entries {
		ids := "?"
		if entry.ConfigurationsKnown {
			ids = strings.Join(entry.Configurations, ",")
		}
		out = append(out, entry.Group+":"+entry.Artifact+":"+entry.Version+"="+ids)
	}
	return out
}

// TestParseLockfileReadsWhatGradleReads: each line form is read as readUniqueLockFile and the
// notation converter at v9.9.4 read it, String.split's dropping of trailing empty parts included.
func TestParseLockfileReadsWhatGradleReads(t *testing.T) {
	for _, testCase := range []struct {
		name    string
		content string
		want    []string
	}{
		{"header, entries and empty=", header + "a.b:c:1.0=compileClasspath,runtimeClasspath\nempty=annotationProcessor\n",
			[]string{"a.b:c:1.0=compileClasspath,runtimeClasspath"}},
		{"lock IDs sorted and merged across lines", "g:m:1=z,a\ng:m:1=b,a\n", []string{"g:m:1=a,b,z"}},
		{"CR and CRLF end lines", "g:m:1=a\rh:n:2=b\r\ni:o:3=c", []string{"g:m:1=a", "h:n:2=b", "i:o:3=c"}},
		{"trailing = and : are dropped by split", "g:m:1:=a=\n", []string{"g:m:1=a"}},
		{"notations that split alike are one entry", "g:m:1:=a\ng:m:1=b\ng:m:1::=a\n", []string{"g:m:1=a,b"}},
		{"empty lock IDs are skipped", "g:m:1=,a,,b,\n", []string{"g:m:1=a,b"}},
		{"a line whose lock IDs are all empty is never converted", "not-a-notation=,,\n", nil},
		{"empty= at any position", "empty=\ng:m:1=a\nempty=x,y\n", []string{"g:m:1=a"}},
		{"no file", "", nil},
	} {
		t.Run(testCase.name, func(t *testing.T) {
			result := parseLockfile([]byte(testCase.content))
			if result.Malformed {
				t.Fatalf("malformed at line %d", result.ErrorLine)
			}
			if got := summary(result); !slices.Equal(got, testCase.want) {
				t.Errorf("entries = %q, want %q", got, testCase.want)
			}
		})
	}
}

// TestParseLockfileRefusesWhatGradleRefuses: a line String.split does not give two parts on =, a
// notation it does not give three parts on :, and bytes that are not UTF-8 make the file
// malformed at the line Gradle reads them on. Gradle reads every line before it converts a
// notation, so a later line without = is the one refused.
func TestParseLockfileRefusesWhatGradleRefuses(t *testing.T) {
	for _, testCase := range []struct {
		name    string
		content string
		line    int
	}{
		{"no =", header + "g:m:1\n", 4},
		{"two =", "g:m:1=a=b\n", 1},
		{"= alone", "g:m:1=a\n=\n", 2},
		{"nothing after =", "g:m:1==\n", 1},
		{"a space-only line, as nothing is trimmed", "g:m:1=a\n \n", 2},
		{"an indented comment", "  # comment\n", 1},
		{"two colons", "g:m=a\n", 1},
		{"four colons", "g:m:1:x=a\n", 1},
		{"empty notation", "=a\n", 1},
		{"a line without = after a short notation", "g:m=runtimeClasspath\nbroken\n", 2},
		{"a short notation after a good one", "g:m:1=a\ng:m=a\ng:m:2=a\n", 2},
		{"a byte order mark before the header", "\ufeff" + header, 1},
		{"invalid UTF-8 after a CR", "g:m:1=a\r\xff\n", 2},
	} {
		t.Run(testCase.name, func(t *testing.T) {
			result := parseLockfile([]byte(testCase.content))
			if !result.Malformed || result.ErrorLine != testCase.line {
				t.Errorf("malformed = %v at line %d, want line %d", result.Malformed, result.ErrorLine,
					testCase.line)
			}
			if len(result.Entries) != 0 {
				t.Errorf("a malformed file listed %v", summary(result))
			}
		})
	}
}

// TestParseLockfileKeepsDokkaLockIDs: the names of the Dokka plugin's internal configurations,
// which end with ~internal, are reported, as Gradle writes them for a build that locks every
// configuration.
func TestParseLockfileKeepsDokkaLockIDs(t *testing.T) {
	line := "org.freemarker:freemarker:2.3.32=dokkaHtmlGeneratorRuntimeResolver~internal," +
		"dokkaJavadocGeneratorRuntimeResolver~internal"
	result := parseLockfile([]byte(header + line + "\nempty=\n"))
	if got := summary(result); !slices.Equal(got, []string{line}) || result.DroppedValues != 0 {
		t.Errorf("entries = %q with %d values dropped, want %q", got, result.DroppedValues, line)
	}
}

// TestValidLockIDFollowsGradle: every printable ASCII character is allowed in a lock ID except a
// space, those NameValidator refuses in a configuration's name at v9.9.4, and the , and = a lock
// file splits on. The Asciidoctor plugin's configuration is one with a $.
func TestValidLockIDFollowsGradle(t *testing.T) {
	for char := range 128 {
		want := char > ' ' && char < 127 && !strings.ContainsRune(`/\:<>"?*|,=`, rune(char))
		if got := validLockID("a" + string(rune(char)) + "b"); got != want {
			t.Errorf("lock ID with %q: valid = %v, want %v", rune(char), got, want)
		}
	}
	if id := "__$$asciidoctorj$$___r"; !validLockID(id) {
		t.Errorf("lock ID %q refused", id)
	}
}

// TestParseLockfileDropsValuesOutsideTheGrammar: an entry with a group, module or version outside
// the grammar, or a known credential format, is dropped and counted, and lock IDs outside theirs,
// or past the cap, leave the entry listed without them.
func TestParseLockfileDropsValuesOutsideTheGrammar(t *testing.T) {
	ids := make([]string, maxLockIDs+1)
	for index := range ids {
		ids[index] = "c" + strconv.Itoa(index)
	}
	content := "g:m:1 =a\ng/x:m:1=a\ng::1=a\ng:m:ghp_" + strings.Repeat("A", 36) + "=a\n" +
		"ok:bad-ids:1=a,b c\nok:many:1=" + strings.Join(ids, ",") + "\nok:fine:1.0-SNAPSHOT=a\n"
	result := parseLockfile([]byte(content))
	if result.Dropped != 4 || result.DroppedValues != 2 {
		t.Errorf("dropped = %d, values dropped = %d, want 4 and 2", result.Dropped, result.DroppedValues)
	}
	want := []string{"ok:bad-ids:1=?", "ok:many:1=?", "ok:fine:1.0-SNAPSHOT=a"}
	if got := summary(result); !slices.Equal(got, want) {
		t.Errorf("entries = %q, want %q", got, want)
	}
}

// TestParseLockfileCapCountsDistinctLockIDs: a repeat of a kept lock ID after the cap's worth of
// distinct ones keeps them, on one line or across lines of an entry, and one more distinct ID is
// past the cap.
func TestParseLockfileCapCountsDistinctLockIDs(t *testing.T) {
	ids := make([]string, maxLockIDs)
	for index := range ids {
		ids[index] = "c" + strconv.Itoa(index)
	}
	sorted := slices.Sorted(slices.Values(ids))
	content := "g:repeat:1=" + strings.Join(ids, ",") + ",c0\ng:more:1=" + strings.Join(ids, ",") + ",c256\n" +
		"g:lines:1=" + strings.Join(ids[:200], ",") + "\ng:lines:1=" + strings.Join(ids[150:], ",") + "\n" +
		"g:split:1=" + strings.Join(ids[:200], ",") + "\ng:split:1=" + strings.Join(ids[100:], ",") + ",c256\n"
	result := parseLockfile([]byte(content))
	want := []string{"g:repeat:1=" + strings.Join(sorted, ","), "g:more:1=?",
		"g:lines:1=" + strings.Join(sorted, ","), "g:split:1=?"}
	if got := summary(result); !slices.Equal(got, want) || result.DroppedValues != 2 {
		t.Errorf("entries = %.80q, values dropped %d, want %.80q and 2", got, result.DroppedValues, want)
	}
}

// TestParseLockfileChecksEachLockIDOnce: a lock ID repeated on a line is checked against the
// grammar once, and one on many lines of an entry once for each line, so the checks are linear in
// the file's size.
func TestParseLockfileChecksEachLockIDOnce(t *testing.T) {
	checks := 0
	original := checkLockID
	checkLockID = func(value string) bool { checks++; return original(value) }
	t.Cleanup(func() { checkLockID = original })
	ids := make([]string, maxLockIDs-1)
	for index := range ids {
		ids[index] = "c" + strconv.Itoa(index)
	}
	line := strings.Join(ids, ",")
	content := "g:m:1=" + strings.Repeat(line+",", 100) + "\n" + strings.Repeat("g:m:1="+line+"\n", 100)
	result := parseLockfile([]byte(content))
	if len(result.Entries) != 1 || len(result.Entries[0].Configurations) != len(ids) {
		t.Fatalf("entries = %.80q", summary(result))
	}
	// One check for each distinct ID on each of the 101 lines.
	if want := 101 * len(ids); checks > want {
		t.Errorf("checked %d lock IDs, want at most %d", checks, want)
	}
}

// TestParseLockfileRepeatedEntryIsLinear: an entry with the cap's worth of lock IDs on its first
// line, repeated with one of them on every other line to the size cap, parses in about the time
// a file of the same size of short repeated lines does, not in time that grows with lines times
// lock IDs.
func TestParseLockfileRepeatedEntryIsLinear(t *testing.T) {
	if raceEnabled {
		t.Skip("the race detector slows each map operation")
	}
	ids := make([]string, maxLockIDs)
	for index := range ids {
		ids[index] = "c" + strconv.Itoa(index)
	}
	fill := func(prefix, unit string) []byte {
		var built strings.Builder
		built.WriteString(prefix)
		for built.Len()+len(unit) <= maxLockfileSize {
			built.WriteString(unit)
		}
		return []byte(built.String())
	}
	repeated := fill("g:m:1="+strings.Join(ids, ",")+"\n", "g:m:1=c0\n")
	plain := fill("", "g:m:1=c0\n")
	timed := func(data []byte) time.Duration {
		best := time.Duration(math.MaxInt64)
		for range 3 {
			start := time.Now()
			result := parseLockfile(data)
			best = min(best, time.Since(start))
			if len(result.Entries) != 1 {
				t.Fatalf("entries = %.80q", summary(result))
			}
		}
		return best
	}
	if repeatedTime, plainTime := timed(repeated), timed(plain); repeatedTime > 4*plainTime+50*time.Millisecond {
		t.Errorf("repeated entry with %d lock IDs: %v, short lines: %v", maxLockIDs, repeatedTime, plainTime)
	}
}

// TestParseLockfileTruncatesPastTheEntryCap: entries past the cap are not listed, and a malformed
// line after them still refuses the file.
func TestParseLockfileTruncatesPastTheEntryCap(t *testing.T) {
	var built strings.Builder
	for index := range maxEntriesPerFile + 1 {
		built.WriteString("g:m" + strconv.Itoa(index) + ":1=a\n")
	}
	result := parseLockfile([]byte(built.String()))
	if !result.Truncated || len(result.Entries) != maxEntriesPerFile {
		t.Errorf("truncated = %v with %d entries", result.Truncated, len(result.Entries))
	}
	built.WriteString("broken\n")
	if result := parseLockfile([]byte(built.String())); !result.Malformed {
		t.Error("a malformed line past the cap was not found")
	}
}

// TestParseLockfileIsBounded: a lock file at the size cap of one line with millions of lock IDs,
// of millions of short lines, or of distinct entries, allocates a bounded number of bytes.
func TestParseLockfileIsBounded(t *testing.T) {
	if raceEnabled {
		t.Skip("the race detector allocates for itself")
	}
	const budget = 64 << 20
	fill := func(prefix, unit string) []byte {
		var built strings.Builder
		built.WriteString(prefix)
		for built.Len()+len(unit) <= maxLockfileSize {
			built.WriteString(unit)
		}
		return []byte(built.String())
	}
	var distinct strings.Builder
	for index := 0; distinct.Len() < maxLockfileSize-64; index++ {
		distinct.WriteString("org.example:m" + strconv.Itoa(index) + ":1.0=compileClasspath\n")
	}
	for name, data := range map[string][]byte{
		"one line of lock IDs":  fill("g:m:1=", "a,"),
		"one line of empty IDs": fill("g:m:1=", ","),
		"repeated lines":        fill("", "g:m:1=a\n"),
		"comment lines":         fill("", "#\n"),
		"distinct entries":      []byte(distinct.String()),
	} {
		var before, after runtime.MemStats
		runtime.GC()
		runtime.ReadMemStats(&before)
		parseLockfile(data)
		runtime.ReadMemStats(&after)
		if allocated := after.TotalAlloc - before.TotalAlloc; allocated > budget {
			t.Errorf("%s: allocated %d bytes, over %d", name, allocated, budget)
		}
	}
}
