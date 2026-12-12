package home_toolchain_binaries

import (
	"encoding/binary"
	"io"
)

// debug/macho's macho.NewFile parses a Mach-O's symbol table before debug/buildinfo looks for
// build information, and copies each symbol's name out of the string table, so many symbols
// naming one long string multiply it: 16,384 symbols naming one 64 KiB string are 1 GiB from a
// file under 1 MiB. The byte budget counts only the bytes read, so it does not bound the copies.
// debug/buildinfo uses only a Mach-O's segments and sections, so pinMachO reads the header and
// load commands once and gives debug/macho a copy whose symbol table commands it does not parse.

// The Mach-O load commands debug/macho parses a symbol table from: LC_SYMTAB, and LC_DYSYMTAB,
// which it refuses without one.
const (
	machoSymtab   = 0x2
	machoDysymtab = 0xb
	// machoUnparsed is a command number no Mach-O load command has, which debug/macho keeps as
	// bytes.
	machoUnparsed = 0
	// maxMachOCommandBytes is machosig's bound on sizeofcmds: a larger table is HasSection's
	// ErrTooLarge.
	maxMachOCommandBytes = 1 << 20
)

// pinMachO reads the thin little-endian Mach-O image's header and load commands, size bytes
// long, once, and returns a reader serving them as read, for machosig.HasSection, and one serving
// them with LC_SYMTAB and LC_DYSYMTAB renumbered so debug/macho does not parse them, for
// debug/buildinfo. An image whose header or load commands do not fit, or are over
// maxMachOCommandBytes, has no parsed reader, and checked is image
// itself, so HasSection still gives it its finding. A read error, such as the byte budget's
// refusal, is returned.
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
	offset := int64(0)
	for index := uint32(0); index < commandCount && commandBytes-offset >= 8; index++ {
		command := binary.LittleEndian.Uint32(commands[offset:])
		commandSize := int64(binary.LittleEndian.Uint32(commands[offset+4:]))
		if commandSize < 8 || commandSize > commandBytes-offset {
			break // HasSection refuses the table
		}
		if command == machoSymtab || command == machoDysymtab {
			binary.LittleEndian.PutUint32(commands[offset:], machoUnparsed)
		}
		offset += commandSize
	}
	checked = pinnedReader{file: image, ranges: []pinnedRange{{0, block}}}
	parsed = pinnedReader{file: image, ranges: []pinnedRange{{0, stripped}}}
	return checked, parsed, nil
}
