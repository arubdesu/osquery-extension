//go:build unix

package home_toolchain_binaries

import (
	"bytes"
	"encoding/binary"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"testing"

	"github.com/macadmins/osquery-extension/pkg/fsscan"
	"github.com/macadmins/osquery-extension/pkg/projectscan"
	"github.com/macadmins/osquery-extension/pkg/testutil"
)

// goBlob is a Go 1.18+ build information blob of the toolchain version and the module information
// modules, framed as cmd/go frames it.
func goBlob(version, modules string) []byte {
	blob := make([]byte, 32)
	copy(blob, "\xff Go buildinf:")
	blob[14], blob[15] = 8, 2 // pointer size, inline strings
	for _, value := range []string{version, "0123456789abcdef" + modules + "fedcba9876543210"} {
		blob = append(binary.AppendUvarint(blob, uint64(len(value))), value...)
	}
	return blob
}

// craftedGoELF is an ELF file whose .go.buildinfo section holds a Go 1.18+ build information
// blob, the toolchain go1.27.5 and the module information modules, framed as cmd/go frames it.
func craftedGoELF(modules string) []byte {
	blob := goBlob("go1.27.5", modules)
	const headerSize, programSize, sectionSize, address = 64, 56, 64, 0x1000
	names := "\x00.go.buildinfo\x00.shstrtab\x00"
	namesAt := headerSize + programSize
	blobAt := (namesAt + len(names) + 15) &^ 15
	sectionsAt := (blobAt + len(blob) + 15) &^ 15
	image := make([]byte, sectionsAt+3*sectionSize)
	copy(image, "\x7fELF\x02\x01\x01")
	binary.LittleEndian.PutUint16(image[16:], 2)    // ET_EXEC
	binary.LittleEndian.PutUint16(image[18:], 0x3e) // EM_X86_64
	binary.LittleEndian.PutUint32(image[20:], 1)
	binary.LittleEndian.PutUint64(image[32:], headerSize)
	binary.LittleEndian.PutUint64(image[40:], uint64(sectionsAt))
	binary.LittleEndian.PutUint16(image[52:], headerSize)
	binary.LittleEndian.PutUint16(image[54:], programSize)
	binary.LittleEndian.PutUint16(image[56:], 1)
	binary.LittleEndian.PutUint16(image[58:], sectionSize)
	binary.LittleEndian.PutUint16(image[60:], 3)
	binary.LittleEndian.PutUint16(image[62:], 2) // e_shstrndx
	program := image[headerSize:]
	binary.LittleEndian.PutUint32(program[0:], 1) // PT_LOAD
	binary.LittleEndian.PutUint32(program[4:], 6) // PF_R|PF_W
	binary.LittleEndian.PutUint64(program[8:], uint64(blobAt))
	binary.LittleEndian.PutUint64(program[16:], address)
	binary.LittleEndian.PutUint64(program[32:], uint64(len(blob)))
	binary.LittleEndian.PutUint64(program[40:], uint64(len(blob)))
	copy(image[namesAt:], names)
	copy(image[blobAt:], blob)
	section := image[sectionsAt+sectionSize:]
	binary.LittleEndian.PutUint32(section[0:], 1) // .go.buildinfo
	binary.LittleEndian.PutUint32(section[4:], 1) // SHT_PROGBITS
	binary.LittleEndian.PutUint64(section[16:], address)
	binary.LittleEndian.PutUint64(section[24:], uint64(blobAt))
	binary.LittleEndian.PutUint64(section[32:], uint64(len(blob)))
	shstrtab := image[sectionsAt+2*sectionSize:]
	binary.LittleEndian.PutUint32(shstrtab[0:], 15) // .shstrtab
	binary.LittleEndian.PutUint32(shstrtab[4:], 3)  // SHT_STRTAB
	binary.LittleEndian.PutUint64(shstrtab[24:], uint64(namesAt))
	binary.LittleEndian.PutUint64(shstrtab[32:], uint64(len(names)))
	return image
}

// goodModules is the module information of a main module example.com/tool at v1.2.3.
const goodModules = "path\texample.com/tool\nmod\texample.com/tool\tv1.2.3\t\n"

// TestACraftedGoELFReportsItsVersion checks the fixture the next tests change: its build
// information is read, and its version reported.
func TestACraftedGoELFReportsItsVersion(t *testing.T) {
	image := craftedGoELF(goodModules)
	state := newQueryState(nil, testSeams(), "linux")
	found := inspection{format: formatELF, complete: true, cacheable: true}
	state.readVersion(bytes.NewReader(image), int64(len(image)), &found)
	if found.version.version != "v1.2.3" || found.version.modulePath != "example.com/tool" ||
		found.version.goVersion != "go1.27.5" || !found.finding.Empty() || !found.complete {
		t.Errorf("found %+v, want v1.2.3 of example.com/tool built with go1.27.5", found)
	}
}

// TestAModuleRecordOfTabsIsNotSplit: runtime/debug.ParseBuildInfo splits a module record into a
// string per tab before it checks the field count, 16 bytes for each tab, so a record of 1 MiB
// of tabs would allocate over 16 MiB. The module information is past maxModuleInfoBytes, so it is
// not read: the row is version_not_read with that limit and incomplete, and allocates little.
func TestAModuleRecordOfTabsIsNotSplit(t *testing.T) {
	if raceEnabled {
		t.Skip("the race detector inflates allocations")
	}
	image := craftedGoELF("mod\t" + strings.Repeat("\t", 1<<20) + "\n")
	state := newQueryState(nil, testSeams(), "linux")
	found := inspection{format: formatELF, complete: true, cacheable: true}
	allocated := allocatedBy(func() {
		state.readVersion(bytes.NewReader(image), int64(len(image)), &found)
	})
	if allocated > 4<<20 || found.finding.Code != warnVersionNotRead ||
		found.finding.Limit != maxModuleInfoBytes || found.complete || found.version.source != "" {
		t.Errorf("allocated %d bytes, found %+v, want at most 4 MiB and version_not_read", allocated,
			found)
	}
}

// failingReader serves data, failing the read at offset failAt once with EIO.
type failingReader struct {
	data   []byte
	failAt int64
	failed bool
}

func (reader *failingReader) ReadAt(buffer []byte, offset int64) (int, error) {
	if offset == reader.failAt && !reader.failed {
		reader.failed = true
		return 0, &os.PathError{Op: "read", Path: "tool", Err: syscall.EIO}
	}
	if offset >= int64(len(reader.data)) {
		return 0, io.EOF
	}
	count := copy(buffer, reader.data[offset:])
	if count < len(buffer) {
		return count, io.EOF
	}
	return count, nil
}

// TestAFailedVersionReadIsReportedAndNotCached: a read error while the ELF header is read, which
// pinELF and debug/buildinfo report as a file with no build information, gives version_not_read
// with its reason, leaves the inspection incomplete and uncached, and lets the hash be read.
func TestAFailedVersionReadIsReportedAndNotCached(t *testing.T) {
	image := craftedGoELF(goodModules)
	state := newQueryState(nil, testSeams(), "linux")
	found := inspection{format: formatELF, complete: true, cacheable: true}
	proceed := state.readVersion(&failingReader{data: image}, int64(len(image)), &found)
	if !proceed || found.finding.Code != warnVersionNotRead || found.finding.Class == fsscan.ClassNone ||
		found.complete || found.cacheable || found.version.source != "" {
		t.Errorf("proceed %v, found %+v, want version_not_read with a reason, incomplete and "+
			"uncached", proceed, found)
	}
}

// TestSectionNamesPastTheTableOrUnterminatedAreNotParsed: a section name offset past the name
// table, or a name with no NUL within the allowance left, which debug/elf refuses or which passes
// maxELFNameBytes, declines the parse as soon as it is met, so the check never searches past the
// allowance. A name table whose names fit is parsed.
func TestSectionNamesPastTheTableOrUnterminatedAreNotParsed(t *testing.T) {
	build := func(name uint32, table string) []byte {
		const sections = 3
		sectionsAt := 64
		namesAt := sectionsAt + sections*64
		image := make([]byte, namesAt+len(table))
		copy(image, "\x7fELF\x02\x01\x01")
		binary.LittleEndian.PutUint16(image[16:], 2)
		binary.LittleEndian.PutUint16(image[18:], 0x3e)
		binary.LittleEndian.PutUint32(image[20:], 1)
		binary.LittleEndian.PutUint64(image[40:], uint64(sectionsAt))
		binary.LittleEndian.PutUint16(image[52:], 64)
		binary.LittleEndian.PutUint16(image[58:], 64)
		binary.LittleEndian.PutUint16(image[60:], sections)
		binary.LittleEndian.PutUint16(image[62:], 1)
		names := image[sectionsAt+64:]
		binary.LittleEndian.PutUint32(names[4:], 3)
		binary.LittleEndian.PutUint64(names[24:], uint64(namesAt))
		binary.LittleEndian.PutUint64(names[32:], uint64(len(table)))
		binary.LittleEndian.PutUint32(image[sectionsAt+2*64:], name)
		copy(image[namesAt:], table)
		return image
	}
	long := "\x00" + strings.Repeat("A", maxELFNameBytes+1) + "\x00"
	for label, test := range map[string]struct {
		image []byte
		parse bool
	}{
		"names that fit":       {build(1, "\x00.text\x00"), true},
		"an offset past table": {build(64, "\x00.text\x00"), false},
		"no terminator":        {build(1, "\x00.text"), false},
		"past the allowance":   {build(1, long), false},
	} {
		_, parse, err := pinELF(bytes.NewReader(test.image), int64(len(test.image)))
		if err != nil || parse != test.parse {
			t.Errorf("%s: pinELF = %v %v, want %v", label, parse, err, test.parse)
		}
	}
}

// TestAFileOnANetworkMountIsNotCached: a file in a local home whose own filesystem is a network
// one, such as ~/go/bin mounted over NFS, is neither taken from the cache nor stored in it, so
// a remote rewrite that keeps its metadata is read again.
func TestAFileOnANetworkMountIsNotCached(t *testing.T) {
	home := filepath.Join(t.TempDir(), "alice")
	path := filepath.Join(home, "go", "bin", "tool")
	testutil.WriteFile(t, path, "#!/bin/sh\necho tool\n")
	makeExecutable(t, path)
	account := goAccount(home)
	network := func(*os.File) fsscan.ErrClass { return fsscan.ClassNetworkFilesystem }

	clearCache()
	listDir(settledState(runtime.GOOS), account, fsscan.ClassNone, "go/bin")
	state := settledState(runtime.GOOS)
	state.fileStorage = network
	if listDir(state, account, fsscan.ClassNone, "go/bin"); state.hashedBytes == 0 {
		t.Error("a file on a network mount came from the cache")
	}

	clearCache()
	state = settledState(runtime.GOOS)
	state.fileStorage = network
	listDir(state, account, fsscan.ClassNone, "go/bin")
	state = settledState(runtime.GOOS)
	if listDir(state, account, fsscan.ClassNone, "go/bin"); state.hashedBytes == 0 {
		t.Error("a file read on a network mount was stored in the cache")
	}
}

// TestALinkWrittenAsADirectoryIsNotFollowedToAFile: a link to "data/" or "data/." names a
// directory, and the kernel's lookup fails with ENOTDIR when data is a regular file, so the link
// is dangling with no file columns. A link to "sub/", a directory, is not followed.
func TestALinkWrittenAsADirectoryIsNotFollowedToAFile(t *testing.T) {
	home := filepath.Join(t.TempDir(), "alice")
	bin := filepath.Join(home, ".local", "bin")
	testutil.WriteFile(t, filepath.Join(bin, "data"), "#!/bin/sh\n")
	makeExecutable(t, filepath.Join(bin, "data"))
	if err := os.MkdirAll(filepath.Join(bin, "sub"), 0o755); err != nil {
		t.Fatal(err)
	}
	symlink(t, "data/", filepath.Join(bin, "slash"))
	symlink(t, "data/.", filepath.Join(bin, "dot"))
	symlink(t, "sub/", filepath.Join(bin, "directory"))
	named := byName(query(t, home, nil))
	for name, status := range map[string]string{"slash": linkDangling, "dot": linkDangling,
		"directory": linkNotFollowed} {
		published := named[".local/bin/"+name]
		if published == nil || published["link_status"] != status || published["sha256"] != "" ||
			published["size"] != "" || published["scan_complete"] != "1" {
			t.Errorf("%s = %v, want %s with no file columns", name, published, status)
		}
	}
}

// TestADataFileOfAnotherAccountGivesNoRow: a regular file with no execute bit is skipped from
// its listing before it is opened, so one another account owns gives no owner_mismatch row.
func TestADataFileOfAnotherAccountGivesNoRow(t *testing.T) {
	home := filepath.Join(t.TempDir(), "alice")
	path := filepath.Join(home, "go", "bin", "data")
	testutil.WriteFile(t, path, "data\n")
	if err := os.Chmod(path, 0o644); err != nil {
		t.Fatal(err)
	}
	if testutil.PrivilegedOwner(path) {
		t.Skip("a privileged account owns the fixture, and a privileged owner passes the check")
	}
	uid, _ := testutil.Account()
	rows, err := generate(t.Context(), emptyQuery(), roster(home, "1"+uid, ""), testSeams(), "")
	if err != nil {
		t.Fatal(err)
	}
	if published := byName(rows)["go/bin/data"]; published != nil {
		t.Errorf("row = %v, want none", published)
	}
}

// TestSharedUIDRowsAreBoundedBeforeTheCaps: with 64 accounts sharing a uid, 256 prefix entries
// and a row cap of one, the prefix builds the binary rows the caps can act on, two for the first
// account and one for each other, not 16,384, and keeps every account's first row in order.
func TestSharedUIDRowsAreBoundedBeforeTheCaps(t *testing.T) {
	uid, _ := testutil.Account()
	state := newQueryState(nil, testSeams(), "linux")
	state.prefix = t.TempDir()
	var entries []fsscan.ListedEntry
	for index := range 256 {
		name := "tool" + string(rune('a'+index/26)) + string(rune('a'+index%26))
		testutil.WriteFile(t, filepath.Join(state.prefix, "bin", name), "x")
		makeExecutable(t, filepath.Join(state.prefix, "bin", name))
		entries = append(entries, fsscan.ListedEntry{Name: name, Owner: uid, Perm: 0o755})
	}
	if testutil.PrivilegedOwner(filepath.Join(state.prefix, "bin", entries[0].Name)) {
		t.Skip("root owns the fixture, and root's entries are not attributed")
	}
	state.listPrefix = func(string, string, int) ([]fsscan.ListedEntry, bool, error) {
		return entries, false, nil
	}
	state.maxRows = 1
	var accounts []fsscan.UserHome
	for index := range 64 {
		name := "user" + string(rune('a'+index/26)) + string(rune('a'+index%26))
		accounts = append(accounts, fsscan.UserHome{Name: name, UID: uid, ID: uid})
	}
	rows := state.prefixRows(t.Context(), accounts, farDeadline())
	if len(rows) != 2+63 {
		t.Fatalf("%d rows, want 65", len(rows))
	}
	if rows[0].User != accounts[0].Name || rows[1].User != accounts[0].Name ||
		rows[0].Entry.Name != entries[0].Name || rows[1].Entry.Name != entries[1].Name {
		t.Errorf("first rows %+v %+v, want the first account's first two entries", rows[0], rows[1])
	}
	for index, account := range accounts[1:] {
		if got := rows[2+index]; got.User != account.Name || got.Entry.Name != entries[0].Name {
			t.Errorf("row %d = %s %s, want %s's first entry", 2+index, got.User, got.Entry.Name,
				account.Name)
		}
	}
}

// TestAnUnreadableHomeSaysOnlyItsOwnBinariesAreMissing: home_unreadable says the binaries in the
// home are not listed, since the same account's Homebrew prefix rows can still be listed.
func TestAnUnreadableHomeSaysOnlyItsOwnBinariesAreMissing(t *testing.T) {
	sentence := warnSentences[projectscan.WarnHomeUnreadable]
	if strings.Contains(sentence, "none of its binaries") || !strings.Contains(sentence, "in it") {
		t.Errorf("home_unreadable = %q, want it limited to the binaries in the home", sentence)
	}
}

// TestAFileReplacedWithAnotherOwnerIsReportedChanged: a regular file whose owner differs from
// the one its listing gave was replaced since the listing, such as a Homebrew prefix entry of
// alice's replaced by a root-owned file, which the owner check passes, so nothing read from it is
// reported under alice.
func TestAFileReplacedWithAnotherOwnerIsReportedChanged(t *testing.T) {
	home := filepath.Join(t.TempDir(), "alice")
	path := filepath.Join(home, "go", "bin", "tool")
	testutil.WriteFile(t, path, "#!/bin/sh\n")
	makeExecutable(t, path)
	uid, _ := testutil.Account()
	state := newQueryState(nil, testSeams(), "linux")
	result, listed := state.inspectEntry(goAccount(home), fsscan.ClassNone, "go/bin",
		fsscan.ListedEntry{Name: "tool", Owner: "1" + uid, Perm: 0o755})
	if !listed || result.Warning.Code != warnFileChanged || result.Entry.SHA256 != "" {
		t.Errorf("row %+v, want file_changed_during_read with nothing read", result)
	}
}

// TestADataFileWithAnUnlistableNameGivesNoRow: a regular file with no execute bit is skipped
// before its name is checked, in a home and in the Homebrew prefix, so a data file named outside
// the grammar gives no entries_dropped row.
func TestADataFileWithAnUnlistableNameGivesNoRow(t *testing.T) {
	home := filepath.Join(t.TempDir(), "alice")
	prefix := filepath.Join(t.TempDir(), "homebrew")
	for _, path := range []string{filepath.Join(home, "bin", "notes copy.txt"),
		filepath.Join(prefix, "bin", "notes copy.txt")} {
		testutil.WriteFile(t, path, "data\n")
		if err := os.Chmod(path, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	if testutil.PrivilegedOwner(filepath.Join(prefix, "bin", "notes copy.txt")) {
		t.Skip("root owns the fixture, and root's prefix entries are not attributed")
	}
	for _, published := range prefixQuery(t, home, "", prefix) {
		if published["warning"] != "" {
			t.Errorf("row = %v, want no diagnostic for a data file", published)
		}
	}
}

// TestALinkReplacedWithAnotherOwnerIsReportedChanged: a symbolic link whose owner differs from
// the one its listing gave was replaced since the listing, such as a Homebrew prefix link of
// alice's replaced by a root-owned link to a root-owned file, which the owner check on the
// target passes, so neither the link nor its target is reported under alice.
func TestALinkReplacedWithAnotherOwnerIsReportedChanged(t *testing.T) {
	home := filepath.Join(t.TempDir(), "alice")
	path := filepath.Join(home, "go", "bin", "real")
	testutil.WriteFile(t, path, "#!/bin/sh\n")
	makeExecutable(t, path)
	symlink(t, "real", filepath.Join(home, "go", "bin", "tool"))
	uid, _ := testutil.Account()
	state := newQueryState(nil, testSeams(), "linux")
	for owner, changed := range map[string]bool{uid: false, "1" + uid: true} {
		result, listed := state.inspectEntry(goAccount(home), fsscan.ClassNone, "go/bin",
			fsscan.ListedEntry{Name: "tool", Kind: os.ModeSymlink, Owner: owner})
		if changed && (!listed || result.Warning.Code != warnFileChanged ||
			result.Entry.SHA256 != "" || result.Entry.LinkTarget != "" || result.ScanComplete) {
			t.Errorf("listed owner %s: row %+v, want file_changed_during_read with nothing read",
				owner, result)
		}
		if !changed && (result.Entry.LinkStatus != linkFollowed || result.Entry.SHA256 == "") {
			t.Errorf("listed owner %s: row %+v, want the link followed", owner, result)
		}
	}
}

// overlappingGoELF is an ELF file whose .go.buildinfo section, at 0x1000, is mapped by its second
// program header to 16 zero bytes and the build information magic, while its first program
// header maps 0x1010, where the magic is, to a header without the magic, flags 2, followed by the
// toolchain go1.27.5 and the module information modules, framed as cmd/go frames it. debug/buildinfo in Go 1.27.5 finds the
// magic through the second program header and reads the header and strings through the first,
// since DataReader returns the first program header that maps an address.
func overlappingGoELF(modules string) []byte {
	var inline bytes.Buffer
	header := make([]byte, 32)
	header[14], header[15] = 8, 2 // pointer size, inline strings, no magic
	inline.Write(header)
	for _, value := range []string{"go1.27.5",
		"0123456789abcdef" + modules + "fedcba9876543210"} {
		inline.Write(binary.AppendUvarint(nil, uint64(len(value))))
		inline.WriteString(value)
	}
	found := make([]byte, 48)
	copy(found[16:], "\xff Go buildinf:")
	const headerSize, programSize, sectionSize, address = 64, 56, 64, 0x1000
	names := "\x00.go.buildinfo\x00.shstrtab\x00"
	namesAt := headerSize + 2*programSize
	foundAt := (namesAt + len(names) + 15) &^ 15
	inlineAt := foundAt + len(found)
	sectionsAt := (inlineAt + inline.Len() + 15) &^ 15
	image := make([]byte, sectionsAt+3*sectionSize)
	copy(image, "\x7fELF\x02\x01\x01")
	binary.LittleEndian.PutUint16(image[16:], 2)    // ET_EXEC
	binary.LittleEndian.PutUint16(image[18:], 0x3e) // EM_X86_64
	binary.LittleEndian.PutUint32(image[20:], 1)
	binary.LittleEndian.PutUint64(image[32:], headerSize)
	binary.LittleEndian.PutUint64(image[40:], uint64(sectionsAt))
	binary.LittleEndian.PutUint16(image[52:], headerSize)
	binary.LittleEndian.PutUint16(image[54:], programSize)
	binary.LittleEndian.PutUint16(image[56:], 2)
	binary.LittleEndian.PutUint16(image[58:], sectionSize)
	binary.LittleEndian.PutUint16(image[60:], 3)
	binary.LittleEndian.PutUint16(image[62:], 2) // e_shstrndx
	for index, mapping := range []struct{ offset, address, size int }{
		{inlineAt, address + 16, inline.Len()}, {foundAt, address, len(found)}} {
		program := image[headerSize+index*programSize:]
		binary.LittleEndian.PutUint32(program[0:], 1) // PT_LOAD
		binary.LittleEndian.PutUint32(program[4:], 6) // PF_R|PF_W
		binary.LittleEndian.PutUint64(program[8:], uint64(mapping.offset))
		binary.LittleEndian.PutUint64(program[16:], uint64(mapping.address))
		binary.LittleEndian.PutUint64(program[32:], uint64(mapping.size))
		binary.LittleEndian.PutUint64(program[40:], uint64(mapping.size))
	}
	copy(image[namesAt:], names)
	copy(image[foundAt:], found)
	copy(image[inlineAt:], inline.Bytes())
	section := image[sectionsAt+sectionSize:]
	binary.LittleEndian.PutUint32(section[0:], 1) // .go.buildinfo
	binary.LittleEndian.PutUint32(section[4:], 1) // SHT_PROGBITS
	binary.LittleEndian.PutUint64(section[16:], address)
	binary.LittleEndian.PutUint64(section[24:], uint64(foundAt))
	binary.LittleEndian.PutUint64(section[32:], uint64(len(found)))
	shstrtab := image[sectionsAt+2*sectionSize:]
	binary.LittleEndian.PutUint32(shstrtab[0:], 15) // .shstrtab
	binary.LittleEndian.PutUint32(shstrtab[4:], 3)  // SHT_STRTAB
	binary.LittleEndian.PutUint64(shstrtab[24:], uint64(namesAt))
	binary.LittleEndian.PutUint64(shstrtab[32:], uint64(len(names)))
	return image
}

// TestOverlappingSegmentsCannotHideTheMagic: where the read that finds the build information
// magic does not start with it, and the header read through another segment lacks it, the module
// information is still held to maxModuleInfoBytes. Its 4 MiB of tabs would otherwise be read and
// split, 75 MB allocated. internal/saferio allocates the 4 MiB buffer before the refused read, so
// the bound is 8 MiB. The row is version_not_read with that limit.
func TestOverlappingSegmentsCannotHideTheMagic(t *testing.T) {
	if raceEnabled {
		t.Skip("the race detector inflates allocations")
	}
	image := overlappingGoELF("mod\t" + strings.Repeat("\t", 4<<20) + "\n")
	state := newQueryState(nil, testSeams(), "linux")
	found := inspection{format: formatELF, complete: true, cacheable: true}
	allocated := allocatedBy(func() {
		state.readVersion(bytes.NewReader(image), int64(len(image)), &found)
	})
	if allocated > 8<<20 || found.finding.Code != warnVersionNotRead ||
		found.finding.Limit != maxModuleInfoBytes || found.complete || found.version.source != "" {
		t.Errorf("allocated %d bytes, found %+v, want at most 8 MiB and version_not_read", allocated,
			found)
	}
	runtime.KeepAlive(image)
}

// TestOverlappingSegmentsStillReportAGoodVersion: the same layout with ordinary module
// information is read, so the fixture above is stopped by the limit and not by its shape.
func TestOverlappingSegmentsStillReportAGoodVersion(t *testing.T) {
	image := overlappingGoELF(goodModules)
	state := newQueryState(nil, testSeams(), "linux")
	found := inspection{format: formatELF, complete: true, cacheable: true}
	state.readVersion(bytes.NewReader(image), int64(len(image)), &found)
	if found.version.version != "v1.2.3" || found.version.goVersion != "go1.27.5" ||
		!found.finding.Empty() {
		t.Errorf("found %+v, want v1.2.3 built with go1.27.5", found)
	}
}
