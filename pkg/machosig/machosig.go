// Package machosig reads the embedded code signature of a Mach-O executable from its bytes: the
// code directory hash (CDHash), the kind of signature, and the identifier and Team ID the code
// directory states. It never runs the file or codesign, and it reads the header, the load
// commands and the parts of the signature it reports, never the whole file into memory.
//
// It does not verify a signature. A CMS signature is detected, not checked against a certificate
// chain, and the code pages are not compared with the hashes the code directory lists. So the
// Team ID and identifier are what the code directory states: a file can state any. `codesign
// --verify` alone does not confirm them either: it checks that the signature is valid against
// the requirement the signature states for itself, which an ad hoc signer chooses. A caller that
// needs a publisher confirms it with a requirement naming that signer, passed by `-R`. The
// CDHash, which is a digest of the code directory itself, is what a CDHASH rule in Santa or a
// code requirement names.
//
// The layout and the checks follow the kernel's own reader in Apple's xnu, at tag
// xnu-12377.121.6: the structures and constants in osfmk/kern/cs_blobs.h, the slice table
// checks in fatfile_validate_fatarches in bsd/kern/mach_fat.c, the slice grades in
// ml_grade_binary in bsd/dev/arm/kern_machdep.c and bsd/dev/i386/kern_machdep.c, the load
// command checks in parse_machfile and load_code_signature in bsd/kern/mach_loader.c, and the
// superblob and code directory checks in cs_validate_csblob and cs_validate_codedirectory in
// bsd/kern/ubc_subr.c. A signature the kernel's checks would refuse is reported as malformed.
package machosig

import (
	"bytes"
	"crypto/sha1" // CS_HASHTYPE_SHA1 code directories are hashed as the kernel hashes them.
	"crypto/sha256"
	"crypto/sha512"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"hash"
	"io"
	"math"
)

// Status is the kind of signature a file has, from a closed set.
type Status string

const (
	// StatusUnsigned is a Mach-O with no LC_CODE_SIGNATURE load command.
	StatusUnsigned Status = "unsigned"
	// StatusAdhoc is a code directory with CS_ADHOC set: no certificate, no Team ID.
	StatusAdhoc Status = "adhoc"
	// StatusLinkerSigned is an ad hoc signature the linker wrote, with CS_ADHOC and
	// CS_LINKER_SIGNED set, as the Go and Rust toolchains write on arm64.
	StatusLinkerSigned Status = "linker_signed"
	// StatusCMS is a code directory without CS_ADHOC beside a CMS signature blob. The CMS
	// signature is not verified, and its certificates are not read.
	StatusCMS Status = "cms"
	// StatusMalformed is a signature the kernel's checks would refuse, a code directory that is
	// neither ad hoc nor accompanied by a CMS signature, or an LC_CODE_SIGNATURE past the load
	// commands the header counts, which codesign reads and the kernel does not.
	StatusMalformed Status = "malformed"
)

// Signature is what a file's embedded signature states.
type Signature struct {
	Status Status
	// CDHash is the first 20 bytes of the digest of the code directory the kernel would choose,
	// in lowercase hex. Empty when Status is unsigned or malformed.
	CDHash string
	// Identifier is the code directory's identifier, such as com.example.tool, and TeamID is its
	// Team ID, set only when Status is cms. Neither is checked against a grammar here.
	Identifier string
	TeamID     string
	// IdentifierTooLong and TeamIDTooLong report a string longer than this package reads, which
	// is then not returned.
	IdentifierTooLong bool
	TeamIDTooLong     bool
}

var (
	// ErrNotMachO is a file that does not start with a thin little-endian Mach-O header or a
	// universal header with a plausible number of slices.
	ErrNotMachO = errors.New("machosig: not a Mach-O file")
	// ErrNoSlice is a universal file with no slice the host runs.
	ErrNoSlice = errors.New("machosig: no slice for this architecture")
	// ErrUndecided is a signature whose verdict depends on whether the kernel treats the binary
	// as a platform binary, which a code signing policy decides from more than the file: a code
	// directory the kernel would rebuild for multilevel hashing whose checked bytes do not all lie
	// before its hashes.
	ErrUndecided = errors.New("machosig: the kernel's verdict depends on whether the binary " +
		"is a platform binary")
	// ErrTooLarge is a header, load command table or superblob index larger than this package
	// reads.
	ErrTooLarge = errors.New("machosig: signature structures exceed the limits this reader reads")
)

// The bounds on what one Read reads, each well above what real files have.
const (
	// maxSlices bounds the slices of a universal file read. Real ones have two or three.
	maxSlices = 16
	// javaClassVersion is the lowest Java class file major version. A Java class file shares a
	// universal file's magic number and has its version where a universal file has its slice
	// count, so a count this high or higher is a class file, as file(1) decides.
	javaClassVersion = 45
	// maxLoadCommandBytes bounds sizeofcmds. Real executables have a few KiB of load commands.
	maxLoadCommandBytes = 1 << 20
	// maxBlobs bounds the superblob's index. Real signatures have up to about ten blobs.
	maxBlobs = 64
	// maxStringBytes bounds the identifier and Team ID read from a code directory.
	maxStringBytes = 256
	// maxSignatureDirectoryBytes bounds the code directories of one signature together, each
	// read to check it, so index entries that name one large code directory many times cannot
	// multiply the reads. Two code directories at maxCodeDirectoryBytes fit, which is more than
	// the SHA-1 and SHA-256 code directories of a 4 GiB image.
	maxSignatureDirectoryBytes = 2 * maxCodeDirectoryBytes
	// maxCodeDirectoryBytes bounds a code directory's length, which is read in full to find
	// its strings' terminators and to compute the CDHash. It is the length of a code directory
	// that lists a SHA-256 hash for every 4 KiB page of a 4 GiB image, the largest an
	// LC_CODE_SIGNATURE's 32-bit size can describe. Real ones are a few MiB.
	maxCodeDirectoryBytes = 32 << 20
	// maxConstraintBytes bounds the launch and library constraint blobs of one signature
	// together, each hashed in full to check it. Real ones are a few hundred bytes of DER.
	maxConstraintBytes = 1 << 20
	// scanChunkBytes is the buffer a string's terminator is searched for in.
	scanChunkBytes = 4 << 10
)

// Magic numbers, load command and signature constants from osfmk/kern/cs_blobs.h and
// EXTERNAL_HEADERS/mach-o/loader.h.
const (
	magicFat        = 0xcafebabe // FAT_MAGIC, big-endian on disk
	magic32         = 0xfeedface // MH_MAGIC, read little-endian
	magic64         = 0xfeedfacf // MH_MAGIC_64
	loadCodeSig     = 0x1d       // LC_CODE_SIGNATURE
	linkeditCmdSize = 16         // sizeof(struct linkedit_data_command)

	csMagicEmbedded      = 0xfade0cc0 // CSMAGIC_EMBEDDED_SIGNATURE
	csMagicCodeDirectory = 0xfade0c02 // CSMAGIC_CODEDIRECTORY
	csMagicBlobWrapper   = 0xfade0b01 // CSMAGIC_BLOBWRAPPER
	slotCodeDirectory    = 0          // CSSLOT_CODEDIRECTORY
	slotAlternateFirst   = 0x1000     // CSSLOT_ALTERNATE_CODEDIRECTORIES
	slotAlternateLimit   = 0x1005     // CSSLOT_ALTERNATE_CODEDIRECTORY_LIMIT
	slotSignature        = 0x10000    // CSSLOT_SIGNATURESLOT
	supportsTeamID       = 0x20200    // CS_SUPPORTSTEAMID
	flagAdhoc            = 0x2        // CS_ADHOC
	flagLinkerSigned     = 0x20000    // CS_LINKER_SIGNED
	cdHashLength         = 20         // CS_CDHASH_LEN
	// codeDirectoryFields is every field through version 0x20600's linkage, and
	// codeDirectoryMinimum is sizeof(CS_CodeDirectory), those fields padded to the alignment of
	// its 64-bit fields, which cs_validate_codedirectory requires of every code directory.
	codeDirectoryFields  = 108
	codeDirectoryMinimum = 112
	// rebuiltFieldsEnd is the end of pageSize, the last of the fixed fields
	// ubc_cs_convert_to_multilevel_hash writes, after length and nCodeSlots.
	rebuiltFieldsEnd  = 40
	supportsScatter   = 0x20100 // CS_SUPPORTSSCATTER
	supportsLinkage   = 0x20600 // CS_SUPPORTSLINKAGE
	scatterEntryBytes = 24      // sizeof(SC_Scatter)

	// The CPU types and subtypes of osfmk/mach/machine.h. A subtype's top byte has feature
	// flags, which for arm64e include the pointer authentication ABI version.
	cpuTypeX86          = 7          // CPU_TYPE_X86, an Intel Mac's hw.cputype
	cpuTypeX86_64       = 0x01000007 // CPU_TYPE_X86_64
	cpuTypeARM64        = 0x0100000c // CPU_TYPE_ARM64
	cpuTypeARM64_32     = 0x0200000c // CPU_TYPE_ARM64_32
	cpuSubtypeMask      = 0x00ffffff // ~CPU_SUBTYPE_MASK
	cpuSubtypeARM64All  = 0          // CPU_SUBTYPE_ARM64_ALL
	cpuSubtypeARM64V8   = 1          // CPU_SUBTYPE_ARM64_V8
	cpuSubtypeARM64E    = 2          // CPU_SUBTYPE_ARM64E
	cpuSubtypeARM64EX1  = 12         // CPU_SUBTYPE_ARM64E_X1
	cpuSubtypeX86All    = 3          // CPU_SUBTYPE_X86_64_ALL
	cpuSubtypeX86Hasw   = 8          // CPU_SUBTYPE_X86_64_H
	ptrAuthVersionMask  = 0x0f000000 // CPU_SUBTYPE_ARM64_PTR_AUTH_MASK
	ptrAuthMaxPreferred = 1          // CPU_SUBTYPE_ARM64_PTR_AUTH_MAX_PREFERRED_VERSION on macOS
	pageShift4K         = 12         // PAGE_SHIFT_4K
	pageShiftARM64      = 14         // PAGE_SHIFT on Apple silicon, 16 KiB pages
)

// Host is the CPU a file would run on, as the kernel's hw.cputype and hw.cpusubtype report it.
// It decides which slice of a universal file is read and which code directory page sizes are
// accepted. CPA2 is hw.optional.arm.FEAT_CPA2, the checked pointer arithmetic an arm64e.x1 slice
// needs.
type Host struct {
	CPUType, CPUSubtype uint32
	CPA2                bool
}

// The hosts of Apple silicon Macs and of Intel Macs with and without the Haswell feature set.
var (
	HostAppleSilicon = Host{CPUType: cpuTypeARM64, CPUSubtype: cpuSubtypeARM64E}
	HostIntelHaswell = Host{CPUType: cpuTypeX86, CPUSubtype: cpuSubtypeX86Hasw}
	HostIntel        = Host{CPUType: cpuTypeX86, CPUSubtype: 4} // CPU_SUBTYPE_X86_ARCH1
)

// family is host's CPU type without the CPU_ARCH_MASK bits. An Intel Mac reports hw.cputype as
// CPU_TYPE_X86, which osfmk/i386/cpuid.c sets, and Apple silicon as CPU_TYPE_ARM64, which
// includes CPU_ARCH_ABI64, so the family is what tells them apart, as fatfile_getbestarch
// compares it.
func (host Host) family() uint32 { return host.CPUType & cpuSubtypeMask }

// Intel reports whether host is an Intel Mac.
func (host Host) Intel() bool { return host.family() == cpuTypeX86 }

// pageShift is the kernel's PAGE_SHIFT on host: 16 KiB pages for a 64-bit ARM CPU, arm64 or
// arm64_32, and 4 KiB for the rest, a 32-bit CPU_TYPE_ARM included, whose CPU type differs from
// arm64's only in the CPU_ARCH_ABI64 bit.
func (host Host) pageShift() uint8 {
	if host.CPUType == cpuTypeARM64 || host.CPUType == cpuTypeARM64_32 {
		return pageShiftARM64
	}
	return pageShift4K
}

// auxiliaryMagic is the magic number of each auxiliary slot cs_validate_csblob checks, each of
// which a superblob may have once: the entitlements, the DER entitlements, and the self, parent,
// responsible process and library launch constraints.
var auxiliaryMagic = map[uint32]uint32{
	5:  0xfade7171, // CSSLOT_ENTITLEMENTS, CSMAGIC_EMBEDDED_ENTITLEMENTS
	7:  0xfade7172, // CSSLOT_DER_ENTITLEMENTS, CSMAGIC_EMBEDDED_DER_ENTITLEMENTS
	8:  0xfade8181, // CSSLOT_LAUNCH_CONSTRAINT_SELF, CSMAGIC_EMBEDDED_LAUNCH_CONSTRAINT
	9:  0xfade8181, // CSSLOT_LAUNCH_CONSTRAINT_PARENT
	10: 0xfade8181, // CSSLOT_LAUNCH_CONSTRAINT_RESPONSIBLE
	11: 0xfade8181, // CSSLOT_LIBRARY_CONSTRAINT
}

// hashTypes are the code directory hash types the kernel accepts (cs_find_md), with the size of
// each hash, the digest that hashes a code directory, and the rank the kernel gives it when a
// signature has several code directories (hash_rank: a higher rank is chosen).
var hashTypes = map[uint8]struct {
	size int
	rank int
	new  func() hash.Hash
}{
	1: {20, 1, sha1.New},      // CS_HASHTYPE_SHA1
	3: {20, 2, sha256.New},    // CS_HASHTYPE_SHA256_TRUNCATED
	2: {32, 3, sha256.New},    // CS_HASHTYPE_SHA256
	4: {48, 4, sha512.New384}, // CS_HASHTYPE_SHA384
}

// IsMachO reports whether prefix, the first eight bytes of a file or as many as it has, starts
// as a file Read reads: a thin 32- or 64-bit little-endian Mach-O, or a universal file with a
// slice count below javaClassVersion, which tells it from a Java class file. A universal file
// with 64-bit offsets, FAT_MAGIC_64, is not one: exec_fat_imgact in bsd/kern/kern_exec.c,
// get_macho_vnode in bsd/kern/mach_loader.c and fatfile_validate_fatarches accept only
// FAT_MAGIC, so the kernel does not run it as a command.
func IsMachO(prefix []byte) bool {
	if len(prefix) < 4 {
		return false
	}
	switch binary.LittleEndian.Uint32(prefix) {
	case magic32, magic64:
		return true
	}
	if binary.BigEndian.Uint32(prefix) == magicFat {
		return len(prefix) < 8 || binary.BigEndian.Uint32(prefix[4:8]) < javaClassVersion
	}
	return false
}

// Read reads the embedded signature of the Mach-O in file, which is size bytes long, as host's
// kernel would check it. For a universal file it reads the slice the kernel's ml_grade_binary
// grades highest for host, and on Apple silicon an x86_64 slice, which Rosetta runs, when no
// arm64 slice is graded. A malformed signature is a Signature with StatusMalformed and no error.
// An error is a file IsMachO would refuse, a universal file with no slice host runs, a structure
// past this package's bounds, or a read failure. A file that starts as a Mach-O and is too
// short for its header is malformed.
func Read(file io.ReaderAt, size int64, host Host) (Signature, error) {
	var head [8]byte
	prefix := head[:min(max(size, 0), int64(len(head)))]
	if err := readFull(file, prefix, 0); err != nil {
		return Signature{}, err
	}
	if !IsMachO(prefix) {
		return Signature{}, ErrNotMachO
	}
	if binary.BigEndian.Uint32(head[:4]) == magicFat {
		if len(prefix) < 8 {
			return Signature{Status: StatusMalformed}, nil
		}
		offset, length, err := chooseSlice(file, size, head[:], host)
		if err != nil {
			return Signature{}, err
		}
		if length < 0 {
			return Signature{Status: StatusMalformed}, nil
		}
		return readThin(io.NewSectionReader(file, offset, length), length, host)
	}
	return readThin(file, size, host)
}

// Slice returns where the image Read reads for host starts in file, which is size bytes long,
// and its length: the whole of a thin Mach-O, or the slice of a universal file host runs. A
// universal file whose slice table fatfile_validate_fatarches refuses returns a negative length,
// and the errors are Read's for the slice table.
func Slice(file io.ReaderAt, size int64, host Host) (offset, length int64, err error) {
	var head [8]byte
	prefix := head[:min(max(size, 0), int64(len(head)))]
	if err := readFull(file, prefix, 0); err != nil {
		return 0, 0, err
	}
	if !IsMachO(prefix) {
		return 0, 0, ErrNotMachO
	}
	if binary.BigEndian.Uint32(head[:4]) != magicFat {
		return 0, size, nil
	}
	if len(prefix) < 8 {
		return 0, -1, nil
	}
	return chooseSlice(file, size, head[:], host)
}

// commandRefused reports whether parse_machfile in xnu-12377.121.6 bsd/kern/mach_loader.c
// refuses the load command of an image of size bytes, whatever else the image has: a segment
// command shorter than its structure, one of the other width than the image's CPU type, which
// LC_SEGMENT in a 64-bit image is, or, in load_segment, one whose file range ends past the image
// or whose sections do not fit it, and an LC_BUILD_VERSION or LC_VERSION_MIN command shorter
// than its structure. load_segment's checks of the segment's page alignment and memory range
// are not made, nor the size checks of the other commands, such as LC_UUID and LC_MAIN.
func commandRefused(command []byte, abi64 bool, size int64) bool {
	kind := binary.LittleEndian.Uint32(command[0:4])
	length := uint32(len(command))
	segmentSize, sectSize := uint32(segmentCmd64Size), uint32(section64Size)
	switch kind {
	case loadBuildVersion:
		return length < buildVersionCmdSize
	case loadVersionMinMacOS, loadVersionMinIPhoneOS, loadVersionMinTVOS, loadVersionMinWatchOS:
		return length < versionMinCmdSize
	case loadSegment:
		segmentSize, sectSize = segmentCmdSize, sectionSize
	case loadSegment64:
	default:
		return false
	}
	if length < segmentSize || (kind == loadSegment64) != abi64 {
		return true
	}
	// fileoff and filesize, 32-bit in a segment_command and 64-bit in a segment_command_64.
	fileOffset, fileSize := uint64(binary.LittleEndian.Uint32(command[32:])),
		uint64(binary.LittleEndian.Uint32(command[36:]))
	if kind == loadSegment64 {
		fileOffset, fileSize = binary.LittleEndian.Uint64(command[40:]),
			binary.LittleEndian.Uint64(command[48:])
	}
	if fileOffset+fileSize < fileOffset || fileOffset+fileSize > uint64(size) {
		return true
	}
	// nsects is the segment command's last field, and its sections follow it.
	sections := binary.LittleEndian.Uint32(command[segmentSize-8:])
	return uint64(sections)*uint64(sectSize) > uint64(length-segmentSize)
}

// signatureRefused reports whether load_code_signature in xnu-12377.121.6
// bsd/kern/mach_loader.c refuses the load command: an LC_CODE_SIGNATURE of any size but a
// linkedit_data_command's, when it is the first, signed being whether one came before. For a
// later one the kernel finds the signature the first added and returns before checking the size.
func signatureRefused(command, commandSize uint32, signed bool) bool {
	return command == loadCodeSig && !signed && commandSize != linkeditCmdSize
}

// signatureRangeRefused reports whether load_code_signature refuses the first LC_CODE_SIGNATURE,
// a linkedit_data_command signatureRefused has checked the size of, in an image of size bytes:
// a signature that ends past the image, or whose end overflows the uint32_t it is summed in,
// even in an image longer than 4 GiB.
func signatureRangeRefused(command []byte, size int64) bool {
	dataOffset := int64(binary.LittleEndian.Uint32(command[8:12]))
	dataSize := int64(binary.LittleEndian.Uint32(command[12:16]))
	return dataOffset+dataSize > math.MaxUint32 || dataOffset+dataSize > size
}

// uncountedSignature reports whether rest, what the load command table has after the commands the
// header counts, has an LC_CODE_SIGNATURE codesign would find. parse_machfile in xnu-12377.121.6
// bsd/kern/mach_loader.c stops at ncmds, while codesign on macOS 27.4 reads on to the end of
// sizeofcmds, one command after another, over one shorter than a command's own 8 bytes too, and
// stops at one of no bytes, such as zero padding, or one that ends past the table. Only an image with no counted LC_CODE_SIGNATURE is asked about: both use the first.
func uncountedSignature(rest []byte) bool {
	for len(rest) >= 8 {
		size := binary.LittleEndian.Uint32(rest[4:])
		if size == 0 || uint64(size) > uint64(len(rest)) {
			return false
		}
		if binary.LittleEndian.Uint32(rest) == loadCodeSig {
			// codesign takes the first, and refuses one too short to say where the signature is.
			return size >= linkeditCmdSize
		}
		rest = rest[size:]
	}
	return false
}

// versionCommand reports whether the load command is LC_BUILD_VERSION or an LC_VERSION_MIN
// command. parse_machfile in xnu-12377.121.6 bsd/kern/mach_loader.c refuses a second of these,
// counted together, whatever their sizes.
func versionCommand(command uint32) bool {
	switch command {
	case loadBuildVersion, loadVersionMinMacOS, loadVersionMinIPhoneOS, loadVersionMinTVOS,
		loadVersionMinWatchOS:
		return true
	}
	return false
}

// abi64 reports whether a thin Mach-O header's CPU type has CPU_ARCH_ABI64, which is how
// parse_machfile decides the width of the segment commands it accepts.
func abi64(header []byte) bool {
	return binary.LittleEndian.Uint32(header[4:8])&0x01000000 != 0
}

// The load commands HasSection reads, and the sizes of their structures in mach-o/loader.h.
const (
	loadSegment       = 0x1  // LC_SEGMENT
	loadSegment64     = 0x19 // LC_SEGMENT_64
	segmentCmdSize    = 56   // sizeof(struct segment_command)
	segmentCmd64Size  = 72   // sizeof(struct segment_command_64)
	sectionSize       = 68   // sizeof(struct section)
	section64Size     = 80   // sizeof(struct section_64)
	sectionNameLength = 16   // sectname

	loadBuildVersion       = 0x32 // LC_BUILD_VERSION
	loadVersionMinMacOS    = 0x24 // LC_VERSION_MIN_MACOSX
	loadVersionMinIPhoneOS = 0x25 // LC_VERSION_MIN_IPHONEOS
	loadVersionMinTVOS     = 0x2f // LC_VERSION_MIN_TVOS
	loadVersionMinWatchOS  = 0x30 // LC_VERSION_MIN_WATCHOS
	buildVersionCmdSize    = 24   // sizeof(struct build_version_command)
	versionMinCmdSize      = 16   // sizeof(struct version_min_command)
)

// HasSection reports whether the thin Mach-O image, size bytes long, has a section named name in
// one of its segments, from its header and load commands alone. An image that is not a thin
// Mach-O, whose load commands do not fit in it, or whose load commands Read refuses, the first
// LC_CODE_SIGNATURE's data range included, has none. A load command table larger than
// Read reads is ErrTooLarge.
func HasSection(image io.ReaderAt, size int64, name string) (bool, error) {
	var header [32]byte
	if size < int64(len(header)) {
		return false, nil
	}
	if err := readFull(image, header[:], 0); err != nil {
		return false, err
	}
	headerSize, segmentSize, sectSize := 32, uint32(segmentCmd64Size), uint32(section64Size)
	segmentCommand := uint32(loadSegment64)
	switch binary.LittleEndian.Uint32(header[0:4]) {
	case magic64:
	case magic32:
		headerSize, segmentSize, sectSize = 28, segmentCmdSize, sectionSize
		segmentCommand = loadSegment
	default:
		return false, nil
	}
	commandCount := binary.LittleEndian.Uint32(header[16:20])
	commandBytes := binary.LittleEndian.Uint32(header[20:24])
	if int64(headerSize)+int64(commandBytes) > size {
		return false, nil
	}
	if commandBytes > maxLoadCommandBytes {
		return false, ErrTooLarge
	}
	commands := make([]byte, commandBytes)
	if err := readFull(image, commands, int64(headerSize)); err != nil {
		return false, err
	}
	offset, found, signed, versioned := uint32(0), false, false, false
	for index := uint32(0); index < commandCount; index++ {
		if commandBytes-offset < 8 {
			return false, nil
		}
		command := binary.LittleEndian.Uint32(commands[offset:])
		commandSize := binary.LittleEndian.Uint32(commands[offset+4:])
		if commandSize < 8 || commandSize > commandBytes-offset {
			return false, nil
		}
		if commandRefused(commands[offset:offset+commandSize], abi64(header[:]), size) ||
			signatureRefused(command, commandSize, signed) || (versioned && versionCommand(command)) {
			return false, nil
		}
		if command == loadCodeSig && !signed &&
			signatureRangeRefused(commands[offset:offset+commandSize], size) {
			return false, nil
		}
		signed = signed || command == loadCodeSig
		versioned = versioned || versionCommand(command)
		if command == segmentCommand {
			// commandRefused has checked that the sections fit the command.
			sections := binary.LittleEndian.Uint32(commands[offset+segmentSize-8:])
			for section := uint32(0); section < sections; section++ {
				start := offset + segmentSize + section*sectSize
				sectname := commands[start : start+sectionNameLength]
				if end := bytes.IndexByte(sectname, 0); end >= 0 {
					sectname = sectname[:end]
				}
				// The rest of the load commands are still checked, so an image the kernel
				// would refuse has no section.
				if string(sectname) == name {
					found = true
				}
			}
		}
		offset += commandSize
	}
	if !signed && uncountedSignature(commands[offset:]) {
		return false, nil
	}
	return found, nil
}

// chooseSlice returns the offset and length of the slice host runs. A slice table
// fatfile_validate_fatarches in bsd/kern/mach_fat.c refuses returns a negative length, which
// Read reports as malformed: a slice that overlaps the header or another slice or ends past the
// file, or two slices of one CPU type and subtype.
func chooseSlice(file io.ReaderAt, size int64, head []byte, host Host) (int64, int64, error) {
	count := binary.BigEndian.Uint32(head[4:8])
	if count == 0 {
		return 0, -1, nil
	}
	const entrySize = 20 // struct fat_arch
	// fatfile_validate_fatarches refuses a table longer than the file before anything else, so a
	// short file is malformed whatever count it claims.
	if uint64(count) > uint64(size-8)/entrySize {
		return 0, -1, nil
	}
	if count > maxSlices {
		return 0, 0, ErrTooLarge
	}
	table := make([]byte, int(count)*entrySize)
	if err := readFull(file, table, 8); err != nil {
		return 0, 0, err
	}
	type slice struct {
		cpuType, subtype uint32
		offset, length   uint64
	}
	slices := make([]slice, count)
	headerEnd := uint64(8 + len(table))
	for index := range slices {
		entry := table[index*entrySize:]
		current := slice{cpuType: binary.BigEndian.Uint32(entry[0:4]),
			subtype: binary.BigEndian.Uint32(entry[4:8]),
			offset:  uint64(binary.BigEndian.Uint32(entry[8:12])),
			length:  uint64(binary.BigEndian.Uint32(entry[12:16]))}
		// fatfile_validate_fatarches computes the end in a uint32_t and refuses one that
		// overflows it, even in a file longer than 4 GiB.
		if current.offset < headerEnd || current.offset+current.length > math.MaxUint32 ||
			current.offset > uint64(size) || current.length > uint64(size)-current.offset {
			return 0, -1, nil
		}
		// The overlap test is fatfile_validate_fatarches' own, which is not symmetric: an earlier
		// slice starting where a later one starts overlaps it unless the earlier one is empty,
		// even when the later one is empty.
		for _, earlier := range slices[:index] {
			overlaps := current.offset < earlier.offset+earlier.length
			if earlier.offset > current.offset {
				overlaps = earlier.offset < current.offset+current.length
			}
			if earlier.cpuType == current.cpuType && earlier.subtype == current.subtype || overlaps {
				return 0, -1, nil
			}
		}
		slices[index] = current
	}
	best, bestRank := -1, 0
	for index, current := range slices {
		if rank := sliceRank(host, current.cpuType, current.subtype); rank > bestRank {
			best, bestRank = index, rank
		}
	}
	if best < 0 {
		return 0, 0, ErrNoSlice
	}
	chosen := slices[best]
	// exec_mach_imgact refuses a thin header whose CPU type or subtype, compared whole, is not
	// the fat entry's. A slice that is not a thin Mach-O is left to readThin.
	if chosen.length >= 12 {
		var header [12]byte
		if err := readFull(file, header[:], int64(chosen.offset)); err != nil {
			return 0, 0, err
		}
		magic := binary.LittleEndian.Uint32(header[0:4])
		if (magic == magic64 || magic == magic32) &&
			(binary.LittleEndian.Uint32(header[4:8]) != chosen.cpuType ||
				binary.LittleEndian.Uint32(header[8:12]) != chosen.subtype) {
			return 0, -1, nil
		}
	}
	return int64(chosen.offset), int64(chosen.length), nil
}

// sliceRank is the grade ml_grade_binary in bsd/dev/arm/kern_machdep.c and
// bsd/dev/i386/kern_machdep.c gives a slice on host, higher preferred and 0 for a slice it does
// not run. On Apple silicon an x86_64 slice, which the kernel does not grade, ranks below every
// graded slice, so it is read only when Rosetta would run it. Rosetta runs the generic x86_64
// slice and refuses an x86_64h one with "bad CPU type in executable", whatever their order,
// as measured on macOS 27.3, so x86_64h is not read there. An arm64e.x1 slice,
// CPU_SUBTYPE_ARM64E_X1 in the macOS 27 SDK's mach/machine.h, is graded 0, as xnu-12377.121.6
// grades it, unless the host reports that subtype or FEAT_CPA2, and then ranks above arm64e.
// macOS 27.3 on an M4 Pro, without FEAT_CPA2, refuses an arm64e.x1-only file with "bad CPU type
// in executable" and runs the arm64e slice of a universal file that also has arm64e.x1.
func sliceRank(host Host, cpuType, subtype uint32) int {
	features, subtype := subtype&^cpuSubtypeMask, subtype&cpuSubtypeMask
	hostSubtype := host.CPUSubtype & cpuSubtypeMask
	appleSilicon := host.family() == cpuTypeARM64&cpuSubtypeMask
	intel := host.family() == cpuTypeX86
	runsX1 := hostSubtype == cpuSubtypeARM64EX1 || host.CPA2
	runsARM64E := hostSubtype == cpuSubtypeARM64E || hostSubtype == cpuSubtypeARM64EX1
	switch {
	case appleSilicon && cpuType == cpuTypeARM64:
		switch {
		case subtype == cpuSubtypeARM64EX1 && runsX1:
			if (features&ptrAuthVersionMask)>>24 <= ptrAuthMaxPreferred {
				return 13
			}
			return 11
		case subtype == cpuSubtypeARM64E && runsARM64E:
			// grade_arm64e_binary: the preferred pointer authentication ABI versions first.
			if (features&ptrAuthVersionMask)>>24 <= ptrAuthMaxPreferred {
				return 12
			}
			return 11
		case subtype == cpuSubtypeARM64V8 && (hostSubtype == cpuSubtypeARM64V8 || runsARM64E):
			return 10
		case subtype == cpuSubtypeARM64All && (hostSubtype == cpuSubtypeARM64V8 || runsARM64E):
			return 9
		}
	case appleSilicon && cpuType == cpuTypeX86_64 && subtype == cpuSubtypeX86All:
		return 1
	case intel && cpuType == cpuTypeX86_64:
		switch {
		case subtype == cpuSubtypeX86Hasw && hostSubtype == cpuSubtypeX86Hasw:
			return 3
		case subtype == cpuSubtypeX86All:
			return 2
		}
	}
	return 0
}

// readThin reads the signature of one thin Mach-O image of size bytes. Its code directories'
// page sizes are checked against host's, or against the image's CPU type's when host cannot run
// it.
func readThin(image io.ReaderAt, size int64, host Host) (Signature, error) {
	var header [32]byte
	if size < 28 {
		return Signature{Status: StatusMalformed}, nil
	}
	headerSize := 28 // struct mach_header
	if size >= 32 {
		if err := readFull(image, header[:], 0); err != nil {
			return Signature{}, err
		}
	} else if err := readFull(image, header[:28], 0); err != nil {
		return Signature{}, err
	}
	switch binary.LittleEndian.Uint32(header[0:4]) {
	case magic64:
		headerSize = 32 // struct mach_header_64
	case magic32:
	default:
		// A universal file's slice that is not a thin Mach-O.
		return Signature{Status: StatusMalformed}, nil
	}
	commandCount := binary.LittleEndian.Uint32(header[16:20])
	commandBytes := binary.LittleEndian.Uint32(header[20:24])
	// parse_machfile refuses a load command table that does not fit in the file.
	if int64(headerSize)+int64(commandBytes) > size {
		return Signature{Status: StatusMalformed}, nil
	}
	if commandBytes > maxLoadCommandBytes {
		return Signature{}, ErrTooLarge
	}
	commands := make([]byte, commandBytes)
	if err := readFull(image, commands, int64(headerSize)); err != nil {
		return Signature{}, err
	}
	var signature []byte
	offset, versioned := uint32(0), false
	for index := uint32(0); index < commandCount; index++ {
		// parse_machfile: each command is at least a struct load_command and ends inside the
		// table.
		if commandBytes-offset < 8 {
			return Signature{Status: StatusMalformed}, nil
		}
		command := binary.LittleEndian.Uint32(commands[offset:])
		commandSize := binary.LittleEndian.Uint32(commands[offset+4:])
		if commandSize < 8 || commandSize > commandBytes-offset {
			return Signature{Status: StatusMalformed}, nil
		}
		if commandRefused(commands[offset:offset+commandSize], abi64(header[:]), size) {
			return Signature{Status: StatusMalformed}, nil
		}
		if signatureRefused(command, commandSize, signature != nil) ||
			(versioned && versionCommand(command)) {
			return Signature{Status: StatusMalformed}, nil
		}
		versioned = versioned || versionCommand(command)
		if command == loadCodeSig && signature == nil {
			signature = commands[offset : offset+commandSize]
		}
		offset += commandSize
	}
	if signature == nil && uncountedSignature(commands[offset:]) {
		return Signature{Status: StatusMalformed}, nil
	}
	if signature == nil {
		return Signature{Status: StatusUnsigned}, nil
	}
	if signatureRangeRefused(signature, size) {
		return Signature{Status: StatusMalformed}, nil
	}
	dataOffset := int64(binary.LittleEndian.Uint32(signature[8:12]))
	dataSize := int64(binary.LittleEndian.Uint32(signature[12:16]))
	// The kernel checks the signature of an image it runs, with its own page size. It never
	// checks a thin image of a CPU type it cannot run, such as arm64 on an Intel Mac, so that
	// image is read as the kernel of its own CPU type would read it, with that CPU's page size.
	pages := host
	if sliceRank(host, binary.LittleEndian.Uint32(header[4:8]),
		binary.LittleEndian.Uint32(header[8:12])) == 0 {
		pages = Host{CPUType: binary.LittleEndian.Uint32(header[4:8])}
	}
	return readSuperblob(io.NewSectionReader(image, dataOffset, dataSize), dataSize, pages)
}

// codeDirectory is what readSuperblob keeps of one code directory.
type codeDirectory struct {
	offset, length int64
	hashType       uint8
	rank           int
	flags          uint32
	version        uint32
	identOffset    uint32
	teamOffset     uint32
	// covers is whether the range the code directory signs, which ubc_cs_blob_add refuses
	// when empty, has any bytes.
	covers bool
	// undecided is a code directory whose verdict depends on whether the kernel rebuilds it
	// for multilevel hashing, which it does only for a platform binary, as a code signing
	// policy decides and the file does not say.
	undecided bool
	// constraintSlotsKept is whether that rebuild leaves the launch and library constraint
	// slots' hashes as they are, so their check has one outcome either way.
	constraintSlotsKept bool
	// fieldsScattered is a code directory that rebuild applies to whose scatter vector starts in
	// the fixed fields it writes, before byte 40, or has entries to scale and starts in the fixed
	// fields, before byte 112. The rebuild writes some of them before it walks the vector and
	// scales the entries there in place, so the rebuilt directory's fields, signed range and
	// special slot count are not known. A vector that is only its terminator, starting at or after
	// byte 40 and before hashOffset, scales nothing.
	fieldsScattered bool
	// rangeUnknown is a code directory that rebuild applies to whose rebuilt signed range is not
	// known, because a field it is measured from, the version, codeLimit, the scatter offset or
	// the first scatter entry's count and base, lies at or after hashOffset, where the rebuild
	// writes new hashes, or because fieldsScattered.
	rangeUnknown bool
	// rebuildRefused is a code directory that rebuild applies to whose rebuilt length,
	// hashOffset and the merged code slots' hashes, is under sizeof(CS_CodeDirectory), so
	// cs_validate_codedirectory refuses the rebuilt directory and ubc_cs_blob_add refuses the
	// signature with the rebuild.
	rebuildRefused bool
	// hashOffset, specialSlots and hashSize locate the special slots' hashes, which lie before
	// hashOffset, one hashSize apart.
	hashOffset, specialSlots int64
	hashSize                 int
}

// readSuperblob reads the signature of size bytes as cs_validate_csblob does. A code directory
// alone, with no superblob, is read as the one code directory. In a superblob the index must
// fit, every blob must fit what follows its offset, every code directory must pass
// cs_validate_codedirectory's checks, a primary code directory must exist, a code directory with
// the hash type of the strongest one before it is refused, and each auxiliary slot the kernel
// checks must have its blob's magic number and appear once.
func readSuperblob(blob io.ReaderAt, size int64, host Host) (Signature, error) {
	var header [12]byte
	if size < 8 {
		return Signature{Status: StatusMalformed}, nil
	}
	if err := readFull(blob, header[:8], 0); err != nil {
		return Signature{}, err
	}
	length := int64(binary.BigEndian.Uint32(header[4:8]))
	if binary.BigEndian.Uint32(header[0:4]) == csMagicCodeDirectory && length >= 8 && length <= size {
		directory, valid, err := readCodeDirectory(blob, 0, length, host)
		if err != nil {
			return Signature{}, err
		}
		if !valid {
			return Signature{Status: StatusMalformed}, nil
		}
		return describeChecked(blob, directory, false, nil)
	}
	if binary.BigEndian.Uint32(header[0:4]) != csMagicEmbedded || length < 12 || length > size {
		return Signature{Status: StatusMalformed}, nil
	}
	if err := readFull(blob, header[8:], 8); err != nil {
		return Signature{}, err
	}
	count := int64(binary.BigEndian.Uint32(header[8:12]))
	if (length-12)/8 < count {
		return Signature{Status: StatusMalformed}, nil
	}
	if count > maxBlobs {
		return Signature{}, ErrTooLarge
	}
	index := make([]byte, count*8)
	if err := readFull(blob, index, 12); err != nil {
		return Signature{}, err
	}
	var best *codeDirectory
	primary, cms, wrapperSeen := false, false, false
	directoryBytes, constraintBytes := int64(0), int64(0)
	seenAuxiliary := map[uint32]bool{}
	constraints := map[uint32]blobRange{}
	for entry := int64(0); entry < count; entry++ {
		slot := binary.BigEndian.Uint32(index[entry*8:])
		offset := int64(binary.BigEndian.Uint32(index[entry*8+4:]))
		if offset > length || length-offset < 8 {
			return Signature{Status: StatusMalformed}, nil
		}
		var blobHeader [8]byte
		if err := readFull(blob, blobHeader[:], offset); err != nil {
			return Signature{}, err
		}
		magic := binary.BigEndian.Uint32(blobHeader[0:4])
		blobLength := int64(binary.BigEndian.Uint32(blobHeader[4:8]))
		// cs_validate_blob: a blob fits what follows its offset, which must hold a blob header,
		// checked above. Its own length can be shorter than that header, and the kernel drops
		// such a blob in a slot it does not keep, such as the requirements, when it rebuilds the
		// superblob. A code directory, an auxiliary blob or a signature wrapper that short is
		// refused, though the kernel copies it into the rebuilt superblob and accepts it there
		// when 8 bytes still follow it, which depends on the rebuilt layout. Only the signature
		// slot's first entry with the wrapper's magic is copied, so a short entry there with
		// another magic, or after that one, is dropped as a requirements blob is.
		if blobLength > length-offset {
			return Signature{Status: StatusMalformed}, nil
		}
		if blobLength < 8 {
			if slot == slotCodeDirectory || (slot >= slotAlternateFirst && slot < slotAlternateLimit) ||
				auxiliaryMagic[slot] != 0 ||
				slot == slotSignature && magic == csMagicBlobWrapper && !wrapperSeen {
				return Signature{Status: StatusMalformed}, nil
			}
			continue
		}
		switch {
		case slot == slotCodeDirectory || (slot >= slotAlternateFirst && slot < slotAlternateLimit):
			if directoryBytes += blobLength; directoryBytes > maxSignatureDirectoryBytes {
				return Signature{}, ErrTooLarge
			}
			directory, valid, err := readCodeDirectory(blob, offset, blobLength, host)
			if err != nil {
				return Signature{}, err
			}
			if !valid || best != nil && directory.rank == best.rank {
				return Signature{Status: StatusMalformed}, nil
			}
			primary = primary || slot == slotCodeDirectory
			if best == nil || directory.rank > best.rank {
				best = &directory
			}
		case auxiliaryMagic[slot] != 0:
			if magic != auxiliaryMagic[slot] || seenAuxiliary[slot] {
				return Signature{Status: StatusMalformed}, nil
			}
			seenAuxiliary[slot] = true
			if constraintSlot(slot) {
				if constraintBytes += blobLength; constraintBytes > maxConstraintBytes {
					return Signature{}, ErrTooLarge
				}
				constraints[slot] = blobRange{offset, blobLength}
			}
		case slot == slotSignature && magic == csMagicBlobWrapper && !wrapperSeen:
			// csblob_find_blob_bytes in bsd/kern/ubc_subr.c returns the first entry of the slot
			// whose magic is the wrapper's, so a later one is not read. An ad hoc signature can
			// have an empty wrapper, which is its header alone.
			wrapperSeen = true
			cms = blobLength > 8
		}
	}
	if !primary || best == nil {
		return Signature{Status: StatusMalformed}, nil
	}
	return describeChecked(blob, *best, cms, constraints)
}

// blobRange is where one blob of a superblob lies in the signature.
type blobRange struct{ offset, length int64 }

// The launch and library constraint slots, CSSLOT_LAUNCH_CONSTRAINT_SELF through
// CSSLOT_LIBRARY_CONSTRAINT.
const (
	slotConstraintFirst = 8
	slotConstraintLast  = 11
)

// constraintSlot reports whether slot is a launch or library constraint's.
func constraintSlot(slot uint32) bool {
	return slot >= slotConstraintFirst && slot <= slotConstraintLast
}

// describeChecked is describe for the chosen code directory once the constraint blobs, at
// constraints by slot, pass validate_auxiliary_signed_blobs in xnu-12377.121.6
// bsd/kern/ubc_subr.c, which ubc_cs_blob_add calls after any multilevel rebuild: a constraint
// blob needs a special slot in the chosen code directory holding its hash, and a constraint's
// special slot with no blob must be zeros. A signature that fails is malformed. An undecided
// code directory is checked too when the rebuild leaves the constraint slots' hashes as they
// are, since the kernel then refuses it on both paths, and is not checked otherwise. A code
// directory whose rebuilt fields are not known is undecided before any check.
func describeChecked(blob io.ReaderAt, directory codeDirectory, cms bool,
	constraints map[uint32]blobRange) (Signature, error) {
	if directory.fieldsScattered {
		return Signature{}, ErrUndecided
	}
	if !directory.undecided || directory.constraintSlotsKept {
		for slot := int64(slotConstraintFirst); slot <= slotConstraintLast; slot++ {
			found, present := constraints[uint32(slot)]
			if slot > directory.specialSlots {
				if present {
					return Signature{Status: StatusMalformed}, nil
				}
				continue
			}
			embedded := make([]byte, directory.hashSize)
			if err := readFull(blob, embedded, directory.offset+directory.hashOffset-
				slot*int64(directory.hashSize)); err != nil {
				return Signature{}, err
			}
			if !present {
				if !bytes.Equal(embedded, make([]byte, len(embedded))) {
					return Signature{Status: StatusMalformed}, nil
				}
				continue
			}
			digest := hashTypes[directory.hashType].new()
			if _, err := io.CopyN(digest, io.NewSectionReader(blob, found.offset, found.length),
				found.length); err != nil {
				return Signature{}, err
			}
			if !bytes.Equal(digest.Sum(nil)[:directory.hashSize], embedded) {
				return Signature{Status: StatusMalformed}, nil
			}
		}
	}
	return describe(blob, directory, cms)
}

// readCodeDirectory reads and checks the code directory blob at offset, of length bytes, with
// cs_validate_codedirectory's checks: its length, its page size, which is 4 KiB or host's page
// size, its hash type and size, its hash slots, its scatter vector, its identifier and Team ID,
// each of which must end with a NUL inside the code directory, and its linkage range. The
// kernel makes these checks on every code directory, not only the one it chooses. A code
// directory longer than maxCodeDirectoryBytes is ErrTooLarge.
func readCodeDirectory(blob io.ReaderAt, offset, length int64, host Host) (codeDirectory, bool,
	error) {
	if length < codeDirectoryMinimum {
		return codeDirectory{}, false, nil
	}
	fields := make([]byte, codeDirectoryFields)
	if err := readFull(blob, fields, offset); err != nil {
		return codeDirectory{}, false, err
	}
	directory := codeDirectory{
		offset:      offset,
		length:      length,
		version:     binary.BigEndian.Uint32(fields[8:12]),
		flags:       binary.BigEndian.Uint32(fields[12:16]),
		identOffset: binary.BigEndian.Uint32(fields[20:24]),
		hashType:    fields[37],
	}
	if binary.BigEndian.Uint32(fields[0:4]) != csMagicCodeDirectory {
		return codeDirectory{}, false, nil
	}
	if pageSize := fields[39]; pageSize != pageShift4K && pageSize != host.pageShift() {
		return codeDirectory{}, false, nil
	}
	known, ok := hashTypes[directory.hashType]
	if !ok || int(fields[36]) != known.size {
		return codeDirectory{}, false, nil
	}
	directory.rank, directory.hashSize = known.rank, known.size
	hashOffset := int64(binary.BigEndian.Uint32(fields[16:20]))
	specialSlots := int64(binary.BigEndian.Uint32(fields[24:28]))
	directory.hashOffset, directory.specialSlots = hashOffset, specialSlots
	codeSlots := int64(binary.BigEndian.Uint32(fields[28:32]))
	if length < hashOffset || hashOffset/int64(known.size) < specialSlots ||
		(length-hashOffset)/int64(known.size) < codeSlots {
		return codeDirectory{}, false, nil
	}
	if length > maxCodeDirectoryBytes {
		return codeDirectory{}, false, ErrTooLarge
	}
	// ubc_cs_blob_add signs from the first scatter entry's page, or 0, to codeLimit rounded up
	// to a page. The multilevel hashing below, when the kernel applies it, measures from the
	// rebuilt directory's first scatter page to codeLimit, and it applies only when codeLimit and
	// every scatter entry before the terminator are whole host pages, where both measures are the
	// same range unless the vector is only its terminator, which is compared below.
	pageShift, hostShift := fields[39], host.pageShift()
	// Within a host page, in this code directory's pages, and within a host page, in bytes.
	slotMask, hostMask := uint32(0), uint32(1)<<hostShift-1
	if pageShift < hostShift {
		slotMask = uint32(1)<<(hostShift-pageShift) - 1
	}
	codeLimit := binary.BigEndian.Uint32(fields[32:36])
	// rebuiltStart is where the multilevel rebuild below would start the range: the first
	// scatter base divided into host pages, or a terminator's base unchanged, in host pages.
	start, rebuiltStart, aligned := uint64(0), uint64(0), true
	scatterOffset := int64(binary.BigEndian.Uint32(fields[44:48]))
	scattered := directory.version >= supportsScatter && scatterOffset != 0
	// terminatorOnly is a scatter vector that is only its terminator, whose count the rebuild
	// copies unchanged because it lies at or after byte 40 and before hashOffset, so the rebuild
	// scales nothing in it.
	terminatorOnly := false
	if scattered {
		var valid bool
		var err error
		var terminator int64
		valid, aligned, terminator, err = scatterWithin(blob, offset, length, scatterOffset, slotMask)
		if err != nil || !valid {
			return codeDirectory{}, false, err
		}
		terminatorOnly = terminator == scatterOffset && scatterOffset >= rebuiltFieldsEnd &&
			scatterOffset+4 <= hashOffset
		var first [8]byte // the first SC_Scatter's count and base
		if err := readFull(blob, first[:], offset+scatterOffset); err != nil {
			return codeDirectory{}, false, err
		}
		base := uint64(binary.BigEndian.Uint32(first[4:]))
		start, rebuiltStart = base<<pageShift, base<<hostShift
		if binary.BigEndian.Uint32(first[:4]) != 0 && pageShift < hostShift {
			rebuiltStart = base >> (hostShift - pageShift) << hostShift
		}
	}
	pageMask := uint64(1)<<pageShift - 1
	end := (uint64(codeLimit) + pageMask) &^ pageMask
	directory.covers = start < end
	// The linkage, from version 0x20600 with a linkage hash type, lies inside the code
	// directory.
	if directory.version >= supportsLinkage && fields[96] != 0 {
		linkageOffset := int64(binary.BigEndian.Uint32(fields[100:104]))
		if linkageOffset+int64(binary.BigEndian.Uint32(fields[104:108])) > length {
			return codeDirectory{}, false, nil
		}
	}
	if directory.identOffset == 0 || int64(directory.identOffset) >= length {
		return codeDirectory{}, false, nil
	}
	if directory.version >= supportsTeamID {
		directory.teamOffset = binary.BigEndian.Uint32(fields[48:52])
		if directory.teamOffset != 0 && int64(directory.teamOffset) >= length {
			return codeDirectory{}, false, nil
		}
	}
	for _, stringOffset := range []uint32{directory.identOffset, directory.teamOffset} {
		if stringOffset == 0 {
			continue
		}
		terminated, err := terminatedWithin(blob, offset+int64(stringOffset), length-int64(stringOffset))
		if err != nil || !terminated {
			return codeDirectory{}, false, err
		}
	}
	// ubc_cs_supports_multilevel_hash, for a platform binary with 4 KiB pages on a 16 KiB
	// kernel, asks for whole host pages of code slots, scatter entries and codeLimit, and
	// ubc_cs_convert_to_multilevel_hash then rebuilds the directory from its bytes before
	// hashOffset, followed by new hashes, and validates it again. When everything the checks
	// read lies before hashOffset, the rebuilt directory passes as this one did. Otherwise the
	// verdict depends on the rebuild, and so on whether the binary is a platform binary.
	if pageShift < hostShift && uint32(codeSlots)&slotMask == 0 && codeLimit&hostMask == 0 &&
		aligned {
		directory.fieldsScattered = scattered && (scatterOffset < rebuiltFieldsEnd ||
			!terminatorOnly && scatterOffset < codeDirectoryMinimum)
		kept, err := keptBeforeHashes(blob, directory, fields, hashOffset, scattered,
			scatterOffset)
		if err != nil {
			return codeDirectory{}, false, err
		}
		// The conversion leaves a terminator's base as it is, so a scatter vector that is only
		// a terminator can measure a different range once rebuilt, which ubc_cs_blob_add checks
		// after the conversion.
		rebuiltCovers := rebuiltStart < uint64(codeLimit)
		directory.undecided = !kept || rebuiltCovers != directory.covers
		// The rebuilt range is measured from the rebuilt directory's version, codeLimit, scatter
		// offset and first scatter entry, and the rebuild writes new hashes from hashOffset.
		const codeLimitEnd, scatterOffsetEnd = 36, 48 // the version ends at 12, before both
		directory.rangeUnknown = directory.fieldsScattered || hashOffset < codeLimitEnd ||
			directory.version >= supportsScatter && hashOffset < scatterOffsetEnd ||
			scattered && scatterOffset+8 > hashOffset
		// ubc_cs_convert_to_multilevel_hash sizes the rebuilt directory as hashOffset and one
		// hash for each host page of code slots.
		rebuiltLength := hashOffset + codeSlots>>(hostShift-pageShift)*int64(directory.hashSize)
		directory.rebuildRefused = rebuiltLength < codeDirectoryMinimum
		if directory.constraintSlotsKept, err = constraintSlotsKept(blob, directory, hashOffset,
			scattered, scatterOffset); err != nil {
			return codeDirectory{}, false, err
		}
	}
	return directory, true, nil
}

// keptBeforeHashes reports whether everything cs_validate_codedirectory reads in the code
// directory, its fixed fields, scatter vector, identifier, Team ID and linkage, lies before
// hashOffset, the bytes ubc_cs_convert_to_multilevel_hash copies into the rebuilt directory, that
// the scatter vector is not fieldsScattered, that the identifier and Team ID start after the
// fixed fields the rebuild writes, and that no scatter entry's count or base, which the rebuild
// scales, overlaps the special slots, the identifier, the Team ID or the linkage.
func keptBeforeHashes(blob io.ReaderAt, directory codeDirectory, fields []byte,
	hashOffset int64, scattered bool, scatterOffset int64) (bool, error) {
	if hashOffset < codeDirectoryMinimum || directory.fieldsScattered {
		return false, nil
	}
	// The rebuild scales each scatter entry's count and base in place in the copied bytes, after
	// it writes the length, the code slot count and the page size, so a count or base over the
	// fixed fields, the special slots' hashes, the identifier, the Team ID or the linkage changes
	// what the rebuilt directory is checked with. An entry's targetOffset and spare are left as
	// they are, and so is a vector that is only its terminator.
	terminator := scatterOffset
	if scattered {
		valid, _, end, err := scatterWithin(blob, directory.offset, hashOffset, scatterOffset, 0)
		if err != nil || !valid {
			return false, err
		}
		terminator = end
	}
	rewrites := func(start, end int64) bool {
		return scaledFieldsOverlap(scatterOffset, terminator, start, end)
	}
	if rewrites(hashOffset-directory.specialSlots*int64(directory.hashSize), hashOffset) {
		return false, nil
	}
	for _, stringOffset := range []uint32{directory.identOffset, directory.teamOffset} {
		if stringOffset == 0 {
			continue
		}
		// The rebuild writes the length, the code slot count and the page size, and
		// cs_validate_codedirectory accepts a string at any offset, so a string that starts
		// before the end of the page size can read differently once rebuilt.
		if int64(stringOffset) < rebuiltFieldsEnd || int64(stringOffset) >= hashOffset {
			return false, nil
		}
		terminator, err := nulWithin(blob, directory.offset+int64(stringOffset),
			hashOffset-int64(stringOffset))
		if err != nil || terminator < 0 {
			return false, err
		}
		if rewrites(int64(stringOffset), int64(stringOffset)+terminator+1) {
			return false, nil
		}
	}
	if directory.version >= supportsLinkage && fields[96] != 0 {
		linkageOffset := int64(binary.BigEndian.Uint32(fields[100:104]))
		linkageEnd := linkageOffset + int64(binary.BigEndian.Uint32(fields[104:108]))
		if linkageEnd > hashOffset || rewrites(linkageOffset, linkageEnd) {
			return false, nil
		}
	}
	return true, nil
}

// constraintSlotsKept reports whether ubc_cs_convert_to_multilevel_hash leaves the hashes in the
// code directory's launch and library constraint slots as they are: they lie after the fixed
// fields it writes, and outside the scatter entries' counts and bases it scales in place, which
// they are when they end before the vector starts, and which a fieldsScattered vector is not
// known to be.
func constraintSlotsKept(blob io.ReaderAt, directory codeDirectory, hashOffset int64,
	scattered bool, scatterOffset int64) (bool, error) {
	last := min(directory.specialSlots, slotConstraintLast)
	if last < slotConstraintFirst {
		return true, nil
	}
	start := hashOffset - last*int64(directory.hashSize)
	end := hashOffset - (slotConstraintFirst-1)*int64(directory.hashSize)
	if start < rebuiltFieldsEnd {
		return false, nil
	}
	if !scattered {
		return true, nil
	}
	if directory.fieldsScattered {
		return false, nil
	}
	// The rebuild walks the vector forward from scatterOffset, so it writes nothing before it,
	// wherever the vector ends, even past hashOffset.
	if end <= scatterOffset {
		return true, nil
	}
	valid, _, terminator, err := scatterWithin(blob, directory.offset, hashOffset, scatterOffset, 0)
	if err != nil || !valid {
		return false, err
	}
	return !scaledFieldsOverlap(scatterOffset, terminator, start, end), nil
}

// scaledFieldsOverlap reports whether ubc_cs_convert_to_multilevel_hash, scaling the count and
// base of each scatter entry from scatterOffset up to the terminator at terminator in place,
// writes any byte from start to end. Each entry is 24 bytes, of which the count and base are the
// first 8, and the rebuild leaves the targetOffset and spare after them as they are.
func scaledFieldsOverlap(scatterOffset, terminator, start, end int64) bool {
	const scaledBytes = 8
	if terminator <= scatterOffset || end <= start {
		return false
	}
	// The first entry whose count and base end after start.
	first := int64(0)
	if past := start - scatterOffset - scaledBytes; past >= 0 {
		first = past/scatterEntryBytes + 1
	}
	entry := scatterOffset + first*scatterEntryBytes
	return entry < terminator && entry < end
}

// scatterWithin reports whether the scatter vector at scatterOffset in the code directory at
// offset, of length bytes, ends with a zero-count entry inside it with no page count overflow,
// as cs_validate_codedirectory walks it, reading it through one fixed buffer, whether every
// entry before that one has a base and a count with none of mask's bits set, and where in the
// code directory that zero-count entry starts.
func scatterWithin(blob io.ReaderAt, offset, length, scatterOffset int64, mask uint32) (bool,
	bool, int64, error) {
	if length < scatterOffset {
		return false, false, 0, nil
	}
	aligned := true
	var chunk [scanChunkBytes / scatterEntryBytes * scatterEntryBytes]byte
	pages := uint32(0)
	for position := scatterOffset; length-position >= scatterEntryBytes; {
		whole := (length - position) / scatterEntryBytes * scatterEntryBytes
		window := chunk[:min(int64(len(chunk)), whole)]
		if err := readFull(blob, window, offset+position); err != nil {
			return false, false, 0, err
		}
		for entry := 0; entry < len(window); entry += scatterEntryBytes {
			count := binary.BigEndian.Uint32(window[entry:])
			if count == 0 {
				return true, aligned, position + int64(entry), nil
			}
			if pages+count < pages {
				return false, false, 0, nil
			}
			pages += count
			aligned = aligned && (count|binary.BigEndian.Uint32(window[entry+4:]))&mask == 0
		}
		position += int64(len(window))
	}
	return false, false, 0, nil
}

// terminatedWithin reports whether the available bytes at start contain a NUL, as the memchr in
// cs_validate_codedirectory asks.
func terminatedWithin(blob io.ReaderAt, start, available int64) (bool, error) {
	terminator, err := nulWithin(blob, start, available)
	return terminator >= 0, err
}

// nulWithin returns the position of the first NUL in the available bytes at start, or -1 when
// they have none, reading them through one fixed buffer.
func nulWithin(blob io.ReaderAt, start, available int64) (int64, error) {
	var chunk [scanChunkBytes]byte
	for done := int64(0); done < available; {
		window := chunk[:min(int64(len(chunk)), available-done)]
		if err := readFull(blob, window, start+done); err != nil {
			return -1, err
		}
		if end := bytes.IndexByte(window, 0); end >= 0 {
			return done + int64(end), nil
		}
		done += int64(len(window))
	}
	return -1, nil
}

// describe builds the Signature from the chosen code directory: the CDHash, the status from its
// flags and the CMS blob, and its strings.
func describe(blob io.ReaderAt, directory codeDirectory, cms bool) (Signature, error) {
	var signature Signature
	switch {
	case !directory.covers && directory.undecided && directory.rangeUnknown &&
		!directory.rebuildRefused:
		// ubc_cs_blob_add refuses the empty range without the rebuild, and checks the rebuilt
		// range, which is not known, with it. A rebuilt directory too short to pass is refused
		// with the rebuild too, so the signature is malformed either way.
		return Signature{}, ErrUndecided
	case !directory.covers:
		return Signature{Status: StatusMalformed}, nil
	case directory.flags&flagAdhoc != 0 && directory.flags&flagLinkerSigned != 0:
		signature.Status = StatusLinkerSigned
	case directory.flags&flagAdhoc != 0:
		signature.Status = StatusAdhoc
	case cms:
		signature.Status = StatusCMS
	default:
		return Signature{Status: StatusMalformed}, nil
	}
	if directory.undecided {
		return Signature{}, ErrUndecided
	}
	digest := hashTypes[directory.hashType].new()
	// CopyN, so a file that ends early is a read failure, not the CDHash of a prefix.
	if _, err := io.CopyN(digest, io.NewSectionReader(blob, directory.offset, directory.length),
		directory.length); err != nil {
		return Signature{}, err
	}
	signature.CDHash = hex.EncodeToString(digest.Sum(nil)[:cdHashLength])
	identifier, err := readString(blob, directory, directory.identOffset)
	if err != nil {
		return Signature{}, err
	}
	signature.Identifier, signature.IdentifierTooLong = clip(identifier)
	// A Team ID is reported for a CMS signature only, though every code directory's is
	// checked for its terminator.
	if signature.Status == StatusCMS && directory.teamOffset != 0 {
		team, err := readString(blob, directory, directory.teamOffset)
		if err != nil {
			return Signature{}, err
		}
		signature.TeamID, signature.TeamIDTooLong = clip(team)
	}
	return signature, nil
}

// readString reads the string at offset in the code directory, which readCodeDirectory found
// terminated, up to its NUL or maxStringBytes+1 bytes, whichever is first. A string past
// maxStringBytes is returned at that length, and clip reports it as too long.
func readString(blob io.ReaderAt, directory codeDirectory, offset uint32) ([]byte, error) {
	buffer := make([]byte, min(int64(maxStringBytes+1), directory.length-int64(offset)))
	if err := readFull(blob, buffer, directory.offset+int64(offset)); err != nil {
		return nil, err
	}
	if end := bytes.IndexByte(buffer, 0); end >= 0 {
		return buffer[:end], nil
	}
	return buffer, nil
}

// readFull reads len(buffer) bytes at offset. A read that fills the buffer, an empty one
// included, succeeds, though an io.ReaderAt may report io.EOF with the last bytes, and a short
// read is an error.
func readFull(reader io.ReaderAt, buffer []byte, offset int64) error {
	count, err := reader.ReadAt(buffer, offset)
	if count == len(buffer) {
		return nil
	}
	if err == nil {
		err = io.ErrUnexpectedEOF
	}
	return err
}

// clip returns value as a string, or "" and true when it is longer than maxStringBytes.
func clip(value []byte) (string, bool) {
	if len(value) > maxStringBytes {
		return "", true
	}
	return string(value), false
}
