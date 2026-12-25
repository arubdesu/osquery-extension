package fsscan

import (
	"errors"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"testing"
)

// skipFirstOfEachRead makes every directory read leave out the first entries it reaches and
// return the rest with no error, as Go does on Linux when an entry whose type the filesystem left
// out vanishes before Go looks the type up. reads counts the calls.
func skipFirstOfEachRead(t *testing.T, skipped int) (reads *int) {
	t.Helper()
	reads = new(int)
	original := readDirEntries
	t.Cleanup(func() { readDirEntries = original })
	readDirEntries = func(dir *os.File, count int) ([]os.DirEntry, error) {
		*reads++
		entries, err := original(dir, count)
		if err != nil {
			return entries, err
		}
		entries = entries[min(skipped, len(entries)):]
		if len(entries) == 0 {
			return nil, io.EOF
		}
		return entries, nil
	}
	return reads
}

// TestListingsReadPastAShortRead: a read that returns fewer entries than it was asked for, with
// entries left, does not end a listing. The rest are listed, and a directory past the limit, or
// not read to its end within the bound on reads, is reported as truncated.
func TestListingsReadPastAShortRead(t *testing.T) {
	for _, testCase := range []struct {
		name                  string
		count, limit, skipped int
		listed                int
		truncated             bool
	}{
		{"one read and the end", 4, 4, 1, 3, false},
		{"entries within the limit after a short read", 6, 4, 1, 4, false},
		{"entries past the limit after a short read", 8, 4, 1, 4, true},
		{"empty", 0, 4, 1, 0, false},
		{"every read short", 200, 20, 20, maxListingReads, true},
	} {
		t.Run(testCase.name, func(t *testing.T) {
			base := t.TempDir()
			if err := os.Mkdir(filepath.Join(base, "d"), 0o755); err != nil {
				t.Fatal(err)
			}
			for index := range testCase.count {
				if err := os.Mkdir(filepath.Join(base, "d", strconv.Itoa(index)), 0o755); err != nil {
					t.Fatal(err)
				}
			}
			reads := skipFirstOfEachRead(t, testCase.skipped)
			check := func(function string, listed int, truncated bool, err error) {
				t.Helper()
				if err != nil || listed != testCase.listed || truncated != testCase.truncated {
					t.Errorf("%s: %d entries, truncated %v, error %v, want %d and %v", function,
						listed, truncated, err, testCase.listed, testCase.truncated)
				}
				if *reads > maxListingReads {
					t.Errorf("%s: %d reads, want at most %d", function, *reads, maxListingReads)
				}
				*reads = 0
			}
			names, truncated, err := ListDirNamesCapped(base, "d", testCase.limit)
			check("ListDirNamesCapped", len(names), truncated, err)
			names, _, truncated, err = ListSubdirNames(base, "d", testCase.limit)
			check("ListSubdirNames", len(names), truncated, err)
			names, _, _, truncated, err = ListRecentDirNames(base, "d", testCase.count, testCase.limit)
			check("ListRecentDirNames", len(names), truncated, err)
		})
	}
}

// TestListingReportsALaterReadFailure: a read that fails after one that returned entries fails the
// listing, rather than leaving the entries read before it to pass for the whole directory.
func TestListingReportsALaterReadFailure(t *testing.T) {
	base := t.TempDir()
	if err := os.MkdirAll(filepath.Join(base, "d", "child"), 0o755); err != nil {
		t.Fatal(err)
	}
	original := readDirEntries
	t.Cleanup(func() { readDirEntries = original })
	reads := 0
	readDirEntries = func(dir *os.File, count int) ([]os.DirEntry, error) {
		if reads++; reads > 1 {
			return nil, os.ErrPermission
		}
		return original(dir, count)
	}
	if names, _, err := ListDirNamesCapped(base, "d", 4); !errors.Is(err, os.ErrPermission) {
		t.Errorf("ListDirNamesCapped = %v, %v, want the read failure", names, err)
	}
	reads = 0
	if names, _, _, err := ListSubdirNames(base, "d", 4); !errors.Is(err, os.ErrPermission) {
		t.Errorf("ListSubdirNames = %v, %v, want the read failure", names, err)
	}
}
