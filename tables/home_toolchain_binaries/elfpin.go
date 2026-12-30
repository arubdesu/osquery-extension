package home_toolchain_binaries

import (
	"bytes"
	"encoding/binary"
	"io"
)

// debug/elf's elf.NewFile allocates from what an ELF file's headers claim before
// debug/buildinfo looks for build information: it expands a compressed section name table to the
// size its compression header claims, and copies each section's name out of the table, so many
// sections naming one long string multiply it. The byte budget counts only the bytes read, so
// neither is bounded by it. pinELF reads the headers and the name table once, checks them, and
// gives debug/elf a reader that serves those same bytes from memory, so a file rewritten after the
// check cannot give the parser other ones.

// The ELF metadata pinELF admits. A Go binary has a few dozen sections and a dozen program
// headers, and its section names are a few hundred bytes.
const (
	maxELFSections  = 1024
	maxELFPrograms  = 256
	maxELFNameTable = 1 << 20
	maxELFNameBytes = 64 << 10
)

// pinnedRange is bytes of a file read once and served from memory after.
type pinnedRange struct {
	offset int64
	data   []byte
}

// pinnedReader serves a read inside one pinned range from memory, and any other from file.
type pinnedReader struct {
	file   io.ReaderAt
	ranges []pinnedRange
}

func (reader pinnedReader) ReadAt(buffer []byte, offset int64) (int, error) {
	for _, pinned := range reader.ranges {
		if offset >= pinned.offset && offset+int64(len(buffer)) <= pinned.offset+int64(len(pinned.data)) {
			return copy(buffer, pinned.data[offset-pinned.offset:]), nil
		}
	}
	count, err := reader.file.ReadAt(buffer, offset)
	// A read that overlaps a pinned range part way gets the pinned bytes where they overlap.
	for _, pinned := range reader.ranges {
		start := max(offset, pinned.offset)
		end := min(offset+int64(count), pinned.offset+int64(len(pinned.data)))
		if start < end {
			copy(buffer[start-offset:end-offset], pinned.data[start-pinned.offset:])
		}
	}
	return count, err
}

// pinELF reads image's ELF header, program headers, section headers and section name table,
// each inside the image's size bytes, and reports whether debug/elf may parse it: a header
// starting with the ELF magic that debug/elf reads as this does, with no extended section,
// program header or name table counts, at most maxELFSections sections and maxELFPrograms
// program headers, each of the size its class defines, and an uncompressed name table of at most maxELFNameTable bytes whose names, as debug/elf copies them, total at most
// maxELFNameBytes, with no two of the header, the program headers, the section headers and the
// name table overlapping. The reader it returns serves those bytes as read here. A read error,
// such as the byte budget's refusal, is returned.
func pinELF(image io.ReaderAt, size int64) (io.ReaderAt, bool, error) {
	header := make([]byte, 64)
	if err := readAll(image, header[:52], 0); err != nil {
		return nil, false, err
	}
	// The format was decided from an earlier read, and debug/buildinfo chooses its parser by the
	// magic it reads from these bytes, so a file rewritten since with another format's magic would
	// reach that format's parser unpinned.
	if string(header[:4]) != "\x7fELF" {
		return nil, false, nil
	}
	var order binary.ByteOrder
	switch header[5] {
	case 1: // ELFDATA2LSB
		order = binary.LittleEndian
	case 2: // ELFDATA2MSB
		order = binary.BigEndian
	default:
		return nil, false, nil
	}
	// The Elf32_Ehdr and Elf64_Ehdr fields, and the sizes of a program and a section header.
	var programsAt, sectionsAt uint64
	var programSize, programCount, sectionSize, sectionCount, namesIndex uint64
	var wantProgram, wantSection uint64
	switch header[4] {
	case 1: // ELFCLASS32
		header = header[:52]
		programsAt, sectionsAt = uint64(order.Uint32(header[28:])), uint64(order.Uint32(header[32:]))
		programSize, programCount = uint64(order.Uint16(header[42:])), uint64(order.Uint16(header[44:]))
		sectionSize, sectionCount = uint64(order.Uint16(header[46:])), uint64(order.Uint16(header[48:]))
		namesIndex, wantProgram, wantSection = uint64(order.Uint16(header[50:])), 32, 40
	case 2: // ELFCLASS64
		if err := readAll(image, header[52:], 52); err != nil {
			return nil, false, err
		}
		programsAt, sectionsAt = order.Uint64(header[32:]), order.Uint64(header[40:])
		programSize, programCount = uint64(order.Uint16(header[54:])), uint64(order.Uint16(header[56:]))
		sectionSize, sectionCount = uint64(order.Uint16(header[58:])), uint64(order.Uint16(header[60:]))
		namesIndex, wantProgram, wantSection = uint64(order.Uint16(header[62:])), 56, 64
	default:
		return nil, false, nil
	}
	// 0xffff is PN_XNUM and SHN_XINDEX, and a section count of 0 with section headers is an
	// extended count in section 0: forms only a file with tens of thousands of sections uses. Each
	// entry must be the size Go's linker writes, so the tables are at most 64 KiB of section
	// headers and 14 KiB of program headers, where entries of 65,535 bytes, the field's largest,
	// would be 67 MB and 17 MB in a file large enough to hold them.
	if programCount == 0xffff || namesIndex == 0xffff || sectionCount == 0 && sectionsAt != 0 ||
		programCount > maxELFPrograms || sectionCount > maxELFSections ||
		programCount > 0 && programSize != wantProgram ||
		sectionCount > 0 && (sectionSize != wantSection || namesIndex >= sectionCount) {
		return nil, false, nil
	}
	// Each table must lie inside the file, so a header claiming more than the file has
	// allocates nothing for it.
	if !insideFile(programsAt, programCount*programSize, size) ||
		!insideFile(sectionsAt, sectionCount*sectionSize, size) {
		return nil, false, nil
	}
	pinned := pinnedReader{file: image, ranges: []pinnedRange{{0, header}}}
	programs := make([]byte, programCount*programSize)
	if err := readAll(image, programs, int64(programsAt)); err != nil {
		return nil, false, err
	}
	sections := make([]byte, sectionCount*sectionSize)
	if err := readAll(image, sections, int64(sectionsAt)); err != nil {
		return nil, false, err
	}
	pinned.ranges = append(pinned.ranges, pinnedRange{int64(programsAt), programs},
		pinnedRange{int64(sectionsAt), sections})
	if sectionCount == 0 || namesIndex == 0 {
		return pinned, !overlapping(pinned.ranges), nil
	}
	// sh_name, sh_type, sh_flags, sh_offset and sh_size.
	field := func(index uint64) (name, kind, flags, offset, length uint64) {
		entry := sections[index*sectionSize:]
		name, kind = uint64(order.Uint32(entry[0:])), uint64(order.Uint32(entry[4:]))
		if header[4] == 1 {
			return name, kind, uint64(order.Uint32(entry[8:])), uint64(order.Uint32(entry[16:])),
				uint64(order.Uint32(entry[20:]))
		}
		return name, kind, order.Uint64(entry[8:]), order.Uint64(entry[24:]), order.Uint64(entry[32:])
	}
	_, kind, flags, offset, length := field(namesIndex)
	// SHT_STRTAB, and SHF_COMPRESSED, which debug/elf would expand.
	if kind != 3 || flags&0x800 != 0 || length > maxELFNameTable || !insideFile(offset, length, size) {
		return nil, false, nil
	}
	names := make([]byte, length)
	if err := readAll(image, names, int64(offset)); err != nil {
		return nil, false, err
	}
	// Each name is searched for its NUL only as far as the allowance left, so many sections
	// naming one long string stop at the first that passes the total, and a name past the table
	// or with no NUL, which debug/elf refuses, stops the check too.
	total := uint64(0)
	for index := uint64(0); index < sectionCount; index++ {
		name, _, _, _, _ := field(index)
		if name >= length {
			return nil, false, nil
		}
		window := names[name:]
		if left := maxELFNameBytes - total; uint64(len(window)) > left+1 {
			window = window[:left+1]
		}
		end := bytes.IndexByte(window, 0)
		if end < 0 {
			return nil, false, nil
		}
		total += uint64(end)
	}
	pinned.ranges = append(pinned.ranges, pinnedRange{int64(offset), names})
	return pinned, !overlapping(pinned.ranges), nil
}

// insideFile reports whether length bytes at offset lie in a file of size bytes.
func insideFile(offset, length uint64, size int64) bool {
	return offset <= uint64(size) && length <= uint64(size)-offset
}

// overlapping reports whether two of ranges share a byte. Each range is read separately, so
// where two overlap a file rewritten between the reads gives them different bytes there, and the
// reader would serve debug/elf the first range's, not the ones checked. Go's linker lays the
// headers and the name table out apart.
func overlapping(ranges []pinnedRange) bool {
	for index, first := range ranges {
		for _, second := range ranges[index+1:] {
			if len(first.data) > 0 && len(second.data) > 0 &&
				first.offset < second.offset+int64(len(second.data)) &&
				second.offset < first.offset+int64(len(first.data)) {
				return true
			}
		}
	}
	return false
}

// readAll reads exactly len(buffer) bytes at offset.
func readAll(reader io.ReaderAt, buffer []byte, offset int64) error {
	if offset < 0 {
		return io.ErrUnexpectedEOF
	}
	count, err := reader.ReadAt(buffer, offset)
	if count == len(buffer) {
		return nil
	}
	if err == nil {
		err = io.ErrUnexpectedEOF
	}
	return err
}
