//go:build unix

package home_toolchain_binaries

import (
	"bytes"
	"encoding/binary"
	"os"
	"path/filepath"
	"testing"
)

// craftedPE is a PE file with its signature at signatureAt, no optional header and sections
// section headers, which end the file.
func craftedPE(signatureAt, sections int) []byte {
	image := make([]byte, signatureAt+peFileHeaderSize+sections*peSectionSize)
	copy(image, "MZ")
	binary.LittleEndian.PutUint32(image[peSignatureOffset:], uint32(signatureAt))
	header := image[signatureAt:]
	copy(header, "PE\x00\x00")
	binary.LittleEndian.PutUint16(header[4:], 0x8664) // IMAGE_FILE_MACHINE_AMD64
	binary.LittleEndian.PutUint16(header[6:], uint16(sections))
	return image
}

// withLongString appends a COFF symbol table of symbols symbols, each naming the string table's
// one string of nameLength bytes, and that string table, to image, a craftedPE.
func withLongString(image []byte, signatureAt, symbols, nameLength int) []byte {
	symbolsAt := len(image)
	image = append(image, make([]byte, symbols*18+4+nameLength+1)...)
	for index := range symbols {
		binary.LittleEndian.PutUint32(image[symbolsAt+index*18+4:], 4) // the string's offset
	}
	table := image[symbolsAt+symbols*18:]
	binary.LittleEndian.PutUint32(table, uint32(4+nameLength+1))
	copy(table[4:], bytes.Repeat([]byte("A"), nameLength))
	header := image[signatureAt:]
	binary.LittleEndian.PutUint32(header[12:], uint32(symbolsAt)) // PointerToSymbolTable
	binary.LittleEndian.PutUint32(header[16:], uint32(symbols))   // NumberOfSymbols
	return image
}

// readPE runs readVersion on image, a PE file, and reports the bytes it allocated.
func readPE(t *testing.T, image []byte) (uint64, inspection) {
	t.Helper()
	if raceEnabled {
		t.Skip("the race detector inflates allocations")
	}
	state := newQueryState(nil, testSeams(), "windows")
	found := inspection{format: formatPE, complete: true}
	allocated := allocatedBy(func() {
		if !state.readVersion(bytes.NewReader(image), int64(len(image)), &found) {
			t.Error("readVersion stopped at the budget")
		}
	})
	return allocated, found
}

// TestManyPESymbolsNamingOneLongNameAllocateLittle: a PE file whose 2,048 COFF symbols each name
// the same 64 KiB string, which debug/pe would copy into every symbol's name, 128 MiB from about
// 100 KB of file, allocates nothing like that, since its symbol table is not parsed.
func TestManyPESymbolsNamingOneLongNameAllocateLittle(t *testing.T) {
	image := withLongString(craftedPE(128, 1), 128, 2048, 64<<10)
	allocated, found := readPE(t, image)
	if allocated > 16<<20 || found.version.source != "" || !found.finding.Empty() {
		t.Errorf("allocated %d bytes, found %+v, want at most 16 MiB, no version, no finding",
			allocated, found)
	}
}

// TestManyLongPESectionNamesAreNotParsed: a PE file of 1,000 sections whose names are each a
// slash and the offset of the same 64 KiB string, which debug/pe would copy into every section's
// name, 64 MiB, is not parsed, since it has more sections than the Windows loader admits.
func TestManyLongPESectionNamesAreNotParsed(t *testing.T) {
	const sections = 1000
	image := craftedPE(128, sections)
	for index := range sections {
		copy(image[128+peFileHeaderSize+index*peSectionSize:], "/4")
	}
	image = withLongString(image, 128, 0, 64<<10)
	allocated, found := readPE(t, image)
	if allocated > 16<<20 || found.version.source != "" || !found.finding.Empty() {
		t.Errorf("allocated %d bytes, found %+v, want at most 16 MiB, no version, no finding",
			allocated, found)
	}
}

// TestPERelocationsInThePinnedHeadersAreNotParsed: a PE file of 96 sections that each claim
// 65,535 relocations at the file's start, inside the 700 KiB of headers pinPE serves from memory
// without charging them again, which debug/pe would read and allocate per section, about
// 140 MiB, allocates nothing like that, since the parser's copy has no relocations.
func TestPERelocationsInThePinnedHeadersAreNotParsed(t *testing.T) {
	const signatureAt = 700 << 10
	image := craftedPE(signatureAt, maxPESections)
	for index := range maxPESections {
		section := image[signatureAt+peFileHeaderSize+index*peSectionSize:]
		binary.LittleEndian.PutUint16(section[32:], 0xffff) // NumberOfRelocations
	}
	allocated, found := readPE(t, image)
	if allocated > 16<<20 || found.version.source != "" || !found.finding.Empty() {
		t.Errorf("allocated %d bytes, found %+v, want at most 16 MiB, no version, no finding",
			allocated, found)
	}
}

// TestAnUnparsedPEIsHashedWithoutAWarning: a PE file pinPE refuses, with more sections than
// maxPESections, has format pe, no version, a sha256 and no warning, as any file whose build
// information is not read.
func TestAnUnparsedPEIsHashedWithoutAWarning(t *testing.T) {
	image := craftedPE(128, maxPESections+1)
	path := filepath.Join(t.TempDir(), "tool.exe")
	if err := os.WriteFile(path, image, 0o755); err != nil {
		t.Fatal(err)
	}
	file, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = file.Close() }()
	info, err := file.Stat()
	if err != nil {
		t.Fatal(err)
	}
	found := newQueryState(nil, testSeams(), "windows").inspectOpen(file, info)
	if found.format != formatPE || found.version.source != "" || found.sha256 != sha256Of(string(image)) ||
		!found.finding.Empty() || !found.complete {
		t.Errorf("found %+v, want format pe, no version, the sha256 and no finding", found)
	}
}

// TestARealGoPEReportsItsVersion: a Go binary built for Windows, whose DWARF sections have long
// names in the string table and which has a COFF symbol table, still reports its build
// information from the parser's copy without either.
func TestARealGoPEReportsItsVersion(t *testing.T) {
	path := filepath.Join(t.TempDir(), "tool.exe")
	buildGo(t, "example.com/pe", "amd64", path, "GOOS=windows")
	built, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	state := newQueryState(nil, testSeams(), "windows")
	found := inspection{format: formatPE, complete: true}
	if !state.readVersion(bytes.NewReader(built), int64(len(built)), &found) ||
		found.version.modulePath != "example.com/pe" {
		t.Errorf("found %+v, want module path example.com/pe", found.version)
	}
}

// TestAFileRewrittenToPEAfterItsFormatIsNotParsedAsELF: a file classified as ELF from its first
// bytes and rewritten before its headers are read, into a PE file whose DOS header reads as an
// ELF header with no tables, would pass pinELF's checks, and debug/buildinfo, which chooses its
// parser by the magic it reads, would give the PE file to debug/pe unpinned, which copies its
// 2,048 symbols' 64 KiB name, 128 MiB. pinELF refuses bytes without the ELF magic, so it
// allocates nothing like that.
func TestAFileRewrittenToPEAfterItsFormatIsNotParsedAsELF(t *testing.T) {
	if raceEnabled {
		t.Skip("the race detector inflates allocations")
	}
	// e_lfanew's low 16 bits are e_shnum, so a signature at 64 KiB gives the ELF header no
	// sections.
	const signatureAt = 1 << 16
	image := withLongString(craftedPE(signatureAt, 1), signatureAt, 2048, 64<<10)
	image[4], image[5] = 2, 1 // ELFCLASS64, ELFDATA2LSB
	if _, parse, err := pinELF(bytes.NewReader(image), int64(len(image))); err != nil || parse {
		t.Errorf("pinELF = %v, %v, want no parse", parse, err)
	}
	state := newQueryState(nil, testSeams(), "linux")
	found := inspection{format: formatELF, complete: true}
	allocated := allocatedBy(func() {
		state.readVersion(bytes.NewReader(image), int64(len(image)), &found)
	})
	if allocated > 16<<20 || found.version.source != "" || !found.finding.Empty() {
		t.Errorf("allocated %d bytes, found %+v, want at most 16 MiB, no version, no finding",
			allocated, found)
	}
}

// TestAPEWithoutTheMZMagicIsNotParsed: pinPE refuses a file whose DOS header, or whose block read
// again from the file's start, does not start with "MZ", since debug/buildinfo would give bytes
// with another format's magic to that format's parser, unpinned.
func TestAPEWithoutTheMZMagicIsNotParsed(t *testing.T) {
	good := craftedPE(128, 1)
	elf := append([]byte(nil), good...)
	copy(elf, "\x7fELF")
	if _, parse, err := pinPE(bytes.NewReader(good), int64(len(good))); err != nil || !parse {
		t.Fatalf("pinPE of a PE file = %v, %v, want a parse", parse, err)
	}
	for name, stages := range map[string][][]byte{
		"DOS header": {elf},
		// The DOS header and the COFF file header are read before the block.
		"block read again": {good, good, elf},
	} {
		reader := &stagedReader{stages: stages}
		if _, parse, err := pinPE(reader, int64(len(good))); err != nil || parse {
			t.Errorf("%s without MZ: pinPE = %v, %v, want no parse", name, parse, err)
		}
	}
}
