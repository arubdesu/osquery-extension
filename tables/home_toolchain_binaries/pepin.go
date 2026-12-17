package home_toolchain_binaries

import (
	"encoding/binary"
	"io"
)

// debug/pe's pe.NewFile parses a PE file's COFF symbol table and string table before
// debug/buildinfo looks for build information. It copies each symbol's name, and each long
// section name, a name written as a slash and an offset, out of the string table, so many symbols
// or sections naming one long string multiply it: 2,048 symbols naming one 64 KiB string are
// 128 MiB from a file of about 100 KB. It also allocates each section's relocations from the
// count its header claims. The byte budget counts only the bytes read, so it bounds none of these.
// debug/buildinfo finds a PE file's build information from the optional header's image base and
// the sections' addresses, sizes and flags, never their names, the symbols or the relocations, so
// pinPE reads the headers once and gives debug/pe a copy with no symbol table, no relocations and
// no long section names.

// The PE layout pinPE reads.
const (
	// peDOSHeaderSize is the DOS header debug/pe reads first, whose e_lfanew field at
	// peSignatureOffset locates the PE signature.
	peDOSHeaderSize   = 96
	peSignatureOffset = 0x3c
	// peFileHeaderSize is the "PE\0\0" signature and the COFF file header after it.
	peFileHeaderSize = 4 + 20
	// peSectionSize is one section header.
	peSectionSize = 40
	// maxPESections is the Windows loader's limit on a PE file's sections. A Go binary has about
	// 16.
	maxPESections = 96
	// maxPEHeaderBytes bounds the bytes from the file's start to its last section header. Go's
	// linker writes them in the first 1 KiB.
	maxPEHeaderBytes = 1 << 20
)

// pinPE reads image's DOS header, PE signature, COFF file header, optional header and section
// headers, size bytes long, as one block from the file's start, and reports whether debug/pe may
// parse it: a block inside the file and inside maxPEHeaderBytes, starting with the "MZ" magic in
// both the DOS header and the block, with the PE signature where the DOS header says, and at
// most maxPESections sections. The reader it returns serves that block as read, except with the
// COFF symbol table's offset and count zeroed, so debug/pe reads neither symbols nor string
// table, and in each section header the relocations' offset and count zeroed, and a long name,
// one starting with a slash, zeroed, since without a string table debug/pe cannot look it up. A
// read error, such as the byte budget's refusal, is returned.
func pinPE(image io.ReaderAt, size int64) (io.ReaderAt, bool, error) {
	var dos [peDOSHeaderSize]byte
	if size < int64(len(dos)) {
		return nil, false, nil
	}
	if err := readAll(image, dos[:], 0); err != nil {
		return nil, false, err
	}
	// The format was decided from an earlier read, and debug/buildinfo chooses its parser by the
	// magic it reads, so a file rewritten since with another format's magic would reach that
	// format's parser unpinned.
	if string(dos[:2]) != "MZ" {
		return nil, false, nil
	}
	signature := int64(binary.LittleEndian.Uint32(dos[peSignatureOffset:]))
	if signature+peFileHeaderSize > min(size, maxPEHeaderBytes) {
		return nil, false, nil
	}
	var fileHeader [peFileHeaderSize]byte
	if err := readAll(image, fileHeader[:], signature); err != nil {
		return nil, false, err
	}
	end, ok := peHeadersEnd(fileHeader[:], signature)
	if !ok || end > min(size, maxPEHeaderBytes) {
		return nil, false, nil
	}
	block := make([]byte, max(end, peDOSHeaderSize))
	if err := readAll(image, block, 0); err != nil {
		return nil, false, err
	}
	// The block is read again from the file's start, so its own header must have the magic and
	// state the layout checked above.
	if string(block[:2]) != "MZ" ||
		int64(binary.LittleEndian.Uint32(block[peSignatureOffset:])) != signature {
		return nil, false, nil
	}
	header := block[signature : signature+peFileHeaderSize]
	if again, ok := peHeadersEnd(header, signature); !ok || again != end {
		return nil, false, nil
	}
	// PointerToSymbolTable and NumberOfSymbols.
	clear(header[4+8 : 4+16])
	sectionCount := int64(binary.LittleEndian.Uint16(header[4+2:]))
	optionalSize := int64(binary.LittleEndian.Uint16(header[4+16:]))
	sections := block[signature+peFileHeaderSize+optionalSize : end]
	for index := range sectionCount {
		section := sections[index*peSectionSize : (index+1)*peSectionSize]
		if section[0] == '/' {
			clear(section[0:8])
		}
		// PointerToRelocations, and NumberOfRelocations.
		clear(section[24:28])
		clear(section[32:34])
	}
	return pinnedReader{file: image, ranges: []pinnedRange{{0, block}}}, true, nil
}

// peHeadersEnd returns the offset just past the section headers of a PE file whose signature and
// COFF file header, header, are at signature, and false when the signature is not "PE\0\0" or the
// file has more than maxPESections sections.
func peHeadersEnd(header []byte, signature int64) (int64, bool) {
	if string(header[:4]) != "PE\x00\x00" {
		return 0, false
	}
	sectionCount := int64(binary.LittleEndian.Uint16(header[4+2:]))
	optionalSize := int64(binary.LittleEndian.Uint16(header[4+16:]))
	if sectionCount > maxPESections {
		return 0, false
	}
	return signature + peFileHeaderSize + optionalSize + sectionCount*peSectionSize, true
}
