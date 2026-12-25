package home_toolchain_binaries

import (
	"bytes"
	"debug/macho"
	"encoding/binary"
	"io"
)

// debug/macho's macho.NewFile parses a Mach-O's symbol table before debug/buildinfo looks for
// build information, and copies each symbol's name out of the string table, so many symbols
// naming one long string multiply it: 16,384 symbols naming one 64 KiB string are 1 GiB from a
// file under 1 MiB. The byte budget counts only the bytes read, so it does not bound the copies.
// debug/macho also reads and allocates each section's relocations, from the count its header
// claims, at the offset it states, which can be inside the load commands pinMachO serves from
// memory, so 64 sections claiming 100,000 relocations each are 150 MiB. debug/buildinfo uses only
// a Mach-O's segments and the names, addresses and sizes of its sections, so pinMachO reads the
// header and load commands once and gives debug/macho a copy whose symbol table commands it does
// not parse and whose sections have no relocations.

// The Mach-O load commands debug/macho parses a symbol table from: LC_SYMTAB, and LC_DYSYMTAB,
// which it refuses without one.
const (
	machoSymtab   = 0x2
	machoDysymtab = 0xb
	// LC_SEGMENT and LC_SEGMENT_64, whose sections follow the segment command's fields.
	machoSegment   = 0x1
	machoSegment64 = 0x19
	// machoUnparsed is a command number no Mach-O load command has, which debug/macho keeps as
	// bytes.
	machoUnparsed = 0
	// maxMachOCommandBytes is machosig's bound on sizeofcmds: a larger table is HasSection's
	// ErrTooLarge.
	maxMachOCommandBytes = 1 << 20
	// maxMachOSegments bounds the segment commands of an image debug/buildinfo is given. Its
	// search reads at most one segment per step and zeroes a 1 MiB buffer each time, so 14,000
	// segments of one byte each at successive MiB addresses, which fit in maxMachOCommandBytes,
	// would zero 14 GB while reading 14 KB. Go's linker writes about 5.
	maxMachOSegments = 256
)

// pinMachO reads the thin little-endian Mach-O image's header and load commands, size bytes
// long, once, and returns a reader serving them as read, for machosig.HasSection, and one serving
// them with LC_SYMTAB and LC_DYSYMTAB renumbered so debug/macho does not parse them, and with
// every section's reloff and nreloc zeroed, for debug/buildinfo. An image whose header or load
// commands do not fit, or are over maxMachOCommandBytes, has no parsed reader, and checked is
// image itself, so HasSection still gives it its finding. An image with more than
// maxMachOSegments segment commands has no parsed reader either, and checked serves its pinned
// header and load commands. A read error, such as the byte budget's refusal, is returned.
func pinMachO(image io.ReaderAt, size int64) (checked, parsed io.ReaderAt, err error) {
	var probe [32]byte
	if size < int64(len(probe)) {
		return image, nil, nil
	}
	if err := readAll(image, probe[:], 0); err != nil {
		return nil, nil, err
	}
	headerSize := int64(32)
	switch binary.LittleEndian.Uint32(probe[0:]) {
	case 0xfeedfacf: // MH_MAGIC_64
	case 0xfeedface: // MH_MAGIC
		headerSize = 28
	default:
		return image, nil, nil
	}
	commandCount := binary.LittleEndian.Uint32(probe[16:])
	commandBytes := int64(binary.LittleEndian.Uint32(probe[20:]))
	if commandBytes > maxMachOCommandBytes || headerSize+commandBytes > size {
		return image, nil, nil
	}
	// The header is the probe's bytes, so the table's size is the one it states.
	block := make([]byte, headerSize+commandBytes)
	copy(block, probe[:headerSize])
	if err := readAll(image, block[headerSize:], headerSize); err != nil {
		return nil, nil, err
	}
	stripped := append([]byte(nil), block...)
	commands := stripped[headerSize : headerSize+commandBytes]
	offset, segments := int64(0), 0
	for index := uint32(0); index < commandCount && commandBytes-offset >= 8; index++ {
		command := binary.LittleEndian.Uint32(commands[offset:])
		commandSize := int64(binary.LittleEndian.Uint32(commands[offset+4:]))
		if commandSize < 8 || commandSize > commandBytes-offset {
			break // HasSection refuses the table
		}
		switch command {
		case machoSymtab, machoDysymtab:
			binary.LittleEndian.PutUint32(commands[offset:], machoUnparsed)
		case machoSegment, machoSegment64:
			segments++
			clearRelocations(commands[offset:offset+commandSize], command == machoSegment64)
		}
		offset += commandSize
	}
	checked = pinnedReader{file: image, ranges: []pinnedRange{{0, block}}}
	if segments > maxMachOSegments {
		return checked, nil, nil
	}
	parsed = pinnedReader{file: image, ranges: []pinnedRange{{0, stripped}}}
	return checked, parsed, nil
}

// clearRelocations zeroes reloff and nreloc in each section of the segment command that lies
// inside it. debug/macho parses each section that fits before it refuses one that does not, so a
// command claiming more sections than it has still has those that fit parsed.
func clearRelocations(command []byte, wide bool) {
	// The segment_command and section structures' sizes, nsects' offset in the first, and
	// reloff's in the second, which nreloc follows, from mach-o/loader.h.
	header, section, countAt, relocationsAt := 56, 68, 48, 48
	if wide {
		header, section, countAt, relocationsAt = 72, 80, 64, 56
	}
	if len(command) < header {
		return // debug/macho refuses the command
	}
	count := int64(binary.LittleEndian.Uint32(command[countAt:]))
	fit := int64((len(command) - header) / section)
	for index := range min(count, fit) {
		start := header + int(index)*section + relocationsAt
		clear(command[start : start+8])
	}
}

// goVersionUnread reports whether image, the parsed reader pinMachO returns, is a Go program although
// debug/buildinfo read nothing from it: its first __go_buildinfo section starts with the header of
// Go's build information, such as one that states a length it does not have, or has bytes and is not
// inside the file-backed part of the segment that has it. debug/buildinfo looks for the section's
// address in the segments, so it can find nothing there.
func goVersionUnread(image io.ReaderAt) bool {
	parsed, err := macho.NewFile(image)
	if err != nil {
		return false
	}
	sections := parsed.Sections // each segment's in turn, in the order of the segments
	for _, load := range parsed.Loads {
		segment, ok := load.(*macho.Segment)
		if !ok {
			continue
		}
		for _, section := range sections[:segment.Nsect] {
			if section.Name == goBuildInfoSection {
				start := section.Addr - segment.Addr
				if section.Size == 0 {
					return false
				}
				if section.Addr < segment.Addr || start > segment.Filesz ||
					section.Size > segment.Filesz-start {
					return true
				}
				// debug/buildinfo takes the header only at an address that is a multiple of 16.
				skipped := -section.Addr & 15
				if section.Size < skipped+uint64(len(buildInfoMagic)) {
					return false
				}
				head := make([]byte, len(buildInfoMagic))
				read, _ := segment.ReadAt(head, int64(start+skipped))
				return bytes.Equal(head[:read], buildInfoMagic)
			}
		}
		sections = sections[segment.Nsect:]
	}
	return false
}
