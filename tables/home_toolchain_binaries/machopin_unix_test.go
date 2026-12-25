//go:build unix

package home_toolchain_binaries

import (
	"bytes"
	"encoding/binary"
	"io"
	"testing"
)

// thinMachO is a thin little-endian Mach-O of commands, 64-bit for arm64 when wide and 32-bit for
// i386 otherwise, padded with a command debug/macho keeps as bytes until the load commands are
// commandBytes long, and ending with them.
func thinMachO(wide bool, commandBytes int, commands ...[]byte) []byte {
	headerSize, magic, cpu := 28, uint32(0xfeedface), uint32(7) // CPU_TYPE_X86
	if wide {
		headerSize, magic, cpu = 32, 0xfeedfacf, 0x0100000c // CPU_TYPE_ARM64
	}
	used := 0
	for _, command := range commands {
		used += len(command)
	}
	if filler := commandBytes - used; filler >= 8 {
		padding := make([]byte, filler)
		binary.LittleEndian.PutUint32(padding[0:], 0x7fffffff) // no load command's number
		binary.LittleEndian.PutUint32(padding[4:], uint32(filler))
		commands = append(commands, padding)
	}
	image := make([]byte, headerSize)
	binary.LittleEndian.PutUint32(image[0:], magic)
	binary.LittleEndian.PutUint32(image[4:], cpu)
	binary.LittleEndian.PutUint32(image[12:], 2) // MH_EXECUTE
	binary.LittleEndian.PutUint32(image[16:], uint32(len(commands)))
	for _, command := range commands {
		image = append(image, command...)
	}
	binary.LittleEndian.PutUint32(image[20:], uint32(len(image)-headerSize))
	return image
}

// segmentCommand is an LC_SEGMENT_64, when wide, or LC_SEGMENT command mapping filesize bytes at
// fileoff to vmaddr, with sections section headers, the first named __go_buildinfo at vmaddr
// and sectionSize bytes long, and every one claiming relocations relocations at the file's start.
func segmentCommand(wide bool, vmaddr, fileoff, filesize uint64, sections int, sectionSize uint64,
	relocations uint32) []byte {
	header, section := 56, 68
	if wide {
		header, section = 72, 80
	}
	command := make([]byte, header+sections*section)
	order := binary.LittleEndian
	copy(command[8:], "__DATA")
	if wide {
		order.PutUint32(command[0:], machoSegment64)
		order.PutUint64(command[24:], vmaddr)
		order.PutUint64(command[32:], filesize) // vmsize
		order.PutUint64(command[40:], fileoff)
		order.PutUint64(command[48:], filesize)
		order.PutUint32(command[64:], uint32(sections))
	} else {
		order.PutUint32(command[0:], machoSegment)
		order.PutUint32(command[24:], uint32(vmaddr))
		order.PutUint32(command[28:], uint32(filesize)) // vmsize
		order.PutUint32(command[32:], uint32(fileoff))
		order.PutUint32(command[36:], uint32(filesize))
		order.PutUint32(command[48:], uint32(sections))
	}
	order.PutUint32(command[4:], uint32(len(command)))
	for index := range sections {
		entry := command[header+index*section:]
		copy(entry[16:], "__DATA")
		if index == 0 {
			copy(entry[0:], goBuildInfoSection)
		}
		if wide {
			order.PutUint64(entry[32:], vmaddr)
			order.PutUint64(entry[40:], sectionSize)
			order.PutUint32(entry[60:], relocations) // nreloc, reloff 0
		} else {
			order.PutUint32(entry[32:], uint32(vmaddr))
			order.PutUint32(entry[36:], uint32(sectionSize))
			order.PutUint32(entry[52:], relocations) // nreloc, reloff 0
		}
	}
	return command
}

// TestMachORelocationsInThePinnedCommandsAreNotParsed: a 64-bit and a 32-bit Mach-O whose 64
// sections each claim 100,000 relocations, 800 KB, at the file's start, inside the 900 KB of
// load commands pinMachO serves from memory without charging them again, which debug/macho would
// read and allocate per section, about 150 MiB, allocate nothing like that, since the parser's
// copy has no relocations.
func TestMachORelocationsInThePinnedCommandsAreNotParsed(t *testing.T) {
	if raceEnabled {
		t.Skip("the race detector inflates allocations")
	}
	for _, wide := range []bool{true, false} {
		image := thinMachO(wide, 900<<10, segmentCommand(wide, 0x10000, 0, 16, 64, 16, 100_000))
		state := newQueryState(nil, testSeams(), "darwin")
		found := inspection{format: formatMachO, complete: true}
		allocated := allocatedBy(func() {
			state.readVersion(bytes.NewReader(image), int64(len(image)), &found)
		})
		if allocated > 16<<20 || found.version.source != "" || !found.finding.Empty() {
			t.Errorf("64-bit %v: allocated %d bytes, found %+v, want at most 16 MiB, no version and "+
				"no finding", wide, allocated, found)
		}
	}
}

// TestManyMachOSegmentsOverThePinnedCommandsStopTheSearch: a Mach-O whose 200 segments, under
// maxMachOSegments, each map the file's first MiB, all inside the load commands pinMachO serves
// from memory, under a __go_buildinfo section spanning all of them, would have debug/buildinfo
// copy 200 MiB searching for the build information without reading the file. The bytes it is
// given stop at maxVersionBytes, and the row says the version was not read.
func TestManyMachOSegmentsOverThePinnedCommandsStopTheSearch(t *testing.T) {
	const segments, base = 200, uint64(1) << 32
	commands := [][]byte{segmentCommand(true, base, 0, 0, 1, segments<<20, 0)}
	for index := range segments {
		mapped := segmentCommand(true, base+uint64(index)<<20, 0, 1<<20, 0, 0, 0)
		copy(mapped[8:], "__SEG")
		commands = append(commands, mapped)
	}
	image := thinMachO(true, maxMachOCommandBytes, commands...)
	state := newQueryState(nil, testSeams(), "darwin")
	found := inspection{format: formatMachO, complete: true}
	state.readVersion(bytes.NewReader(image), int64(len(image)), &found)
	if found.finding.Code != warnVersionNotRead || found.version.source != "" ||
		state.hashedBytes > state.maxVersionBytes {
		t.Errorf("found %+v after reading %d bytes, want version_not_read within %d", found,
			state.hashedBytes, state.maxVersionBytes)
	}
}

// readCounter counts the reads made of a file.
type readCounter struct {
	file  io.ReaderAt
	reads int
}

func (reader *readCounter) ReadAt(buffer []byte, offset int64) (int, error) {
	reader.reads++
	return reader.file.ReadAt(buffer, offset)
}

// TestManyOneByteMachOSegmentsAreNotParsed: a Mach-O whose 14,000 segments each map one byte of
// the file at successive MiB addresses, under a __go_buildinfo section spanning all of them,
// would have debug/buildinfo's search read one byte and zero a 1 MiB buffer per segment, 14 GB
// zeroed for 14 KB read, which neither byte limit bounds. An image with more than
// maxMachOSegments segment commands is not parsed, so the file is read a few times, not once per
// segment, and the row has no version and version_not_read.
func TestManyOneByteMachOSegmentsAreNotParsed(t *testing.T) {
	const segments, base = 14_000, uint64(1) << 32
	dataAt := uint64(32 + maxMachOCommandBytes) // just past the load commands
	commands := [][]byte{segmentCommand(true, base, 0, 0, 1, segments<<20, 0)}
	for index := range segments {
		mapped := segmentCommand(true, base+uint64(index)<<20, dataAt, 1, 0, 0, 0)
		copy(mapped[8:], "__SEG")
		commands = append(commands, mapped)
	}
	image := append(thinMachO(true, maxMachOCommandBytes, commands...), make([]byte, 16)...)
	reader := &readCounter{file: bytes.NewReader(image)}
	state := newQueryState(nil, testSeams(), "darwin")
	found := inspection{format: formatMachO, complete: true}
	state.readVersion(reader, int64(len(image)), &found)
	if reader.reads > 100 || found.version.source != "" || found.finding.Code != warnVersionNotRead {
		t.Errorf("read the file %d times, found %+v, want at most 100 reads, no version and "+
			"version_not_read", reader.reads, found)
	}
}

// TestPinMachOCapsSegmentCommands: pinMachO gives debug/buildinfo an image of maxMachOSegments
// segment commands and none of one more, while HasSection still reads both.
func TestPinMachOCapsSegmentCommands(t *testing.T) {
	for _, wide := range []bool{true, false} {
		for _, count := range []int{maxMachOSegments, maxMachOSegments + 1} {
			var commands [][]byte
			for index := range count {
				commands = append(commands, segmentCommand(wide, uint64(index+1)<<20, 0, 0, 0, 0, 0))
			}
			image := thinMachO(wide, 64<<10, commands...)
			checked, parsed, err := pinMachO(bytes.NewReader(image), int64(len(image)))
			if err != nil || checked == nil || (parsed != nil) != (count <= maxMachOSegments) {
				t.Errorf("64-bit %v, %d segments: checked %v, parsed %v, err %v", wide, count,
					checked != nil, parsed != nil, err)
			}
		}
	}
}
