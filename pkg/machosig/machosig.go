// Package machosig reads the embedded code signature of a Mach-O executable from its bytes: the
// code directory hash (CDHash), the kind of signature, and the identifier and Team ID the code
// directory states. It never runs the file or codesign, and it reads the header, the load
// commands and the parts of the signature it reports, never the whole file into memory.
//
// It does not verify a signature. A CMS signature is detected, not checked against a certificate
// chain, and the code pages are not compared with the hashes the code directory lists. So the
// Team ID and identifier are what the code directory states: a file can state any. `codesign
// --verify` confirms them, and the CDHash, which is a digest of the code directory itself, is
// what a CDHASH rule in Santa or a code requirement names.
//
// The layout and the checks follow the kernel's own reader in Apple's xnu, at tag
// xnu-12377.121.6: the structures and constants in osfmk/kern/cs_blobs.h, the load command
// checks in parse_machfile and load_code_signature in bsd/kern/mach_loader.c, and the superblob
// and code directory checks in cs_validate_csblob and cs_validate_codedirectory in
// bsd/kern/ubc_subr.c. A signature the kernel's checks would refuse is reported as malformed.
package machosig

import (
	"crypto/sha1" // CS_HASHTYPE_SHA1 code directories are hashed as the kernel hashes them.
	"crypto/sha256"
	"crypto/sha512"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"hash"
	"io"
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
	// StatusCertificate is a code directory without CS_ADHOC beside a CMS signature blob. The
	// CMS signature is not verified.
	StatusCertificate Status = "certificate"
	// StatusMalformed is a signature the kernel's checks would refuse, or a code directory that
	// is neither ad hoc nor accompanied by a CMS signature.
	StatusMalformed Status = "malformed"
)

// Signature is what a file's embedded signature states.
type Signature struct {
	Status Status
	// CDHash is the first 20 bytes of the digest of the code directory the kernel would choose,
	// in lowercase hex. Empty when Status is unsigned or malformed.
	CDHash string
	// Identifier is the code directory's identifier, such as com.example.tool, and TeamID is its
	// Team ID, set only when Status is certificate. Neither is checked against a grammar here.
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
	// ErrNoSlice is a universal file with no slice this computer's architecture runs.
	ErrNoSlice = errors.New("machosig: no slice for this architecture")
	// ErrTooLarge is a header, load command table or superblob index larger than this package
	// reads.
	ErrTooLarge = errors.New("machosig: signature structures exceed the limits this reader reads")
)

// The bounds on what one Read reads, each well above what real files have.
const (
	// maxSlices bounds the slices of a universal file. Real ones have two or three. It also
	// tells a universal header from a Java class file, which shares its magic number and has a
	// class file version of 45 or more where the slice count would be.
	maxSlices = 16
	// maxLoadCommandBytes bounds sizeofcmds. Real executables have a few KiB of load commands.
	maxLoadCommandBytes = 1 << 20
	// maxBlobs bounds the superblob's index. Real signatures have up to about ten blobs.
	maxBlobs = 64
	// maxStringBytes bounds the identifier and Team ID read from a code directory.
	maxStringBytes = 256
)

// Magic numbers, load command and signature constants from osfmk/kern/cs_blobs.h and
// EXTERNAL_HEADERS/mach-o/loader.h.
const (
	magicFat        = 0xcafebabe // FAT_MAGIC, big-endian on disk
	magicFat64      = 0xcafebabf // FAT_MAGIC_64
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
	// codeDirectoryFixed is the code directory's fields up to spare2, and codeDirectoryTeam
	// adds scatterOffset and teamOffset.
	codeDirectoryFixed = 44
	codeDirectoryTeam  = 52

	cpuTypeX86_64     = 0x01000007
	cpuTypeARM64      = 0x0100000c
	cpuSubtypeMask    = 0x00ffffff
	cpuSubtypeARM64E  = 2
	cpuSubtypeX86All  = 3
	cpuSubtypeX86Hasw = 8
)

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

// IsMachO reports whether prefix, the first four bytes of a file or more, is a magic number Read
// reads: a thin 32- or 64-bit little-endian Mach-O, or a universal file. A universal file's
// magic number is shared with Java class files, which Read tells apart.
func IsMachO(prefix []byte) bool {
	if len(prefix) < 4 {
		return false
	}
	switch binary.LittleEndian.Uint32(prefix) {
	case magic32, magic64:
		return true
	}
	switch binary.BigEndian.Uint32(prefix) {
	case magicFat, magicFat64:
		return true
	}
	return false
}

// Read reads the embedded signature of the Mach-O in file, which is size bytes long. For a
// universal file it reads the slice goarch, a Go architecture name, runs: arm64, then arm64e,
// then x86_64 under Rosetta on arm64, and x86_64 on amd64. A malformed signature is a Signature
// with StatusMalformed and no error. An error is a file that is not a Mach-O, a universal file
// with no slice for goarch, a structure past this package's bounds, or a read failure.
func Read(file io.ReaderAt, size int64, goarch string) (Signature, error) {
	var head [8]byte
	if size < int64(len(head)) {
		return Signature{}, ErrNotMachO
	}
	if _, err := file.ReadAt(head[:], 0); err != nil {
		return Signature{}, err
	}
	switch binary.BigEndian.Uint32(head[:4]) {
	case magicFat, magicFat64:
		offset, length, err := chooseSlice(file, size, head[:], goarch)
		if err != nil {
			return Signature{}, err
		}
		if length < 0 {
			return Signature{Status: StatusMalformed}, nil
		}
		return readThin(io.NewSectionReader(file, offset, length), length)
	}
	return readThin(file, size)
}

// chooseSlice returns the offset and length of the slice goarch runs. A slice outside the file
// returns a negative length, which Read reports as malformed.
func chooseSlice(file io.ReaderAt, size int64, head []byte, goarch string) (int64, int64, error) {
	count := binary.BigEndian.Uint32(head[4:8])
	if count == 0 || count > maxSlices {
		return 0, 0, ErrNotMachO
	}
	entrySize := 20 // struct fat_arch
	if binary.BigEndian.Uint32(head[:4]) == magicFat64 {
		entrySize = 32 // struct fat_arch_64
	}
	table := make([]byte, int(count)*entrySize)
	if int64(8+len(table)) > size {
		return 0, -1, nil
	}
	if _, err := file.ReadAt(table, 8); err != nil {
		return 0, 0, err
	}
	best, bestRank := -1, 0
	for index := 0; index < int(count); index++ {
		entry := table[index*entrySize:]
		rank := sliceRank(binary.BigEndian.Uint32(entry[0:4]),
			binary.BigEndian.Uint32(entry[4:8])&cpuSubtypeMask, goarch)
		if rank > bestRank {
			best, bestRank = index, rank
		}
	}
	if best < 0 {
		return 0, 0, ErrNoSlice
	}
	entry := table[best*entrySize:]
	var offset, length uint64
	if entrySize == 20 {
		offset = uint64(binary.BigEndian.Uint32(entry[8:12]))
		length = uint64(binary.BigEndian.Uint32(entry[12:16]))
	} else {
		offset = binary.BigEndian.Uint64(entry[8:16])
		length = binary.BigEndian.Uint64(entry[16:24])
	}
	if offset > uint64(size) || length > uint64(size)-offset {
		return 0, -1, nil
	}
	return int64(offset), int64(length), nil
}

// sliceRank orders the slices goarch can run, higher first, and is 0 for one it cannot.
func sliceRank(cpuType, subtype uint32, goarch string) int {
	switch {
	case goarch == "arm64" && cpuType == cpuTypeARM64 && subtype != cpuSubtypeARM64E:
		return 3
	case goarch == "arm64" && cpuType == cpuTypeARM64:
		return 2
	case goarch == "arm64" && cpuType == cpuTypeX86_64:
		return 1
	case goarch == "amd64" && cpuType == cpuTypeX86_64 &&
		(subtype == cpuSubtypeX86All || subtype == cpuSubtypeX86Hasw):
		return 3
	case goarch == "amd64" && cpuType == cpuTypeX86_64:
		return 2
	}
	return 0
}

// readThin reads the signature of one thin Mach-O image of size bytes.
func readThin(image io.ReaderAt, size int64) (Signature, error) {
	var header [32]byte
	if size < 28 {
		return Signature{}, ErrNotMachO
	}
	headerSize := 28 // struct mach_header
	if size >= 32 {
		if _, err := image.ReadAt(header[:], 0); err != nil {
			return Signature{}, err
		}
	} else if _, err := image.ReadAt(header[:28], 0); err != nil {
		return Signature{}, err
	}
	switch binary.LittleEndian.Uint32(header[0:4]) {
	case magic64:
		headerSize = 32 // struct mach_header_64
	case magic32:
	default:
		return Signature{}, ErrNotMachO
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
	if _, err := image.ReadAt(commands, int64(headerSize)); err != nil {
		return Signature{}, err
	}
	var signature []byte
	offset := uint32(0)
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
		if command == loadCodeSig {
			// load_code_signature refuses any size but a linkedit_data_command's. The kernel
			// reads the first LC_CODE_SIGNATURE, and so does this.
			if commandSize != linkeditCmdSize {
				return Signature{Status: StatusMalformed}, nil
			}
			if signature == nil {
				signature = commands[offset : offset+commandSize]
			}
		}
		offset += commandSize
	}
	if signature == nil {
		return Signature{Status: StatusUnsigned}, nil
	}
	dataOffset := int64(binary.LittleEndian.Uint32(signature[8:12]))
	dataSize := int64(binary.LittleEndian.Uint32(signature[12:16]))
	// load_code_signature refuses a signature that ends past the image.
	if dataOffset+dataSize > size {
		return Signature{Status: StatusMalformed}, nil
	}
	return readSuperblob(io.NewSectionReader(image, dataOffset, dataSize), dataSize)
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
}

// readSuperblob reads the embedded signature superblob of size bytes, as cs_validate_csblob
// does: the index must fit, every blob must fit what follows its offset, every code directory
// must pass cs_validate_codedirectory's checks, a primary code directory must exist, and no two
// code directories may have the same hash type.
func readSuperblob(blob io.ReaderAt, size int64) (Signature, error) {
	var header [12]byte
	if size < int64(len(header)) {
		return Signature{Status: StatusMalformed}, nil
	}
	if _, err := blob.ReadAt(header[:], 0); err != nil {
		return Signature{}, err
	}
	length := int64(binary.BigEndian.Uint32(header[4:8]))
	if binary.BigEndian.Uint32(header[0:4]) != csMagicEmbedded || length < 12 || length > size {
		return Signature{Status: StatusMalformed}, nil
	}
	count := int64(binary.BigEndian.Uint32(header[8:12]))
	if (length-12)/8 < count {
		return Signature{Status: StatusMalformed}, nil
	}
	if count > maxBlobs {
		return Signature{}, ErrTooLarge
	}
	index := make([]byte, count*8)
	if _, err := blob.ReadAt(index, 12); err != nil {
		return Signature{}, err
	}
	var best *codeDirectory
	primary, seenRanks, cms := false, map[int]bool{}, false
	for entry := int64(0); entry < count; entry++ {
		slot := binary.BigEndian.Uint32(index[entry*8:])
		offset := int64(binary.BigEndian.Uint32(index[entry*8+4:]))
		if offset > length || length-offset < 8 {
			return Signature{Status: StatusMalformed}, nil
		}
		var blobHeader [8]byte
		if _, err := blob.ReadAt(blobHeader[:], offset); err != nil {
			return Signature{}, err
		}
		magic := binary.BigEndian.Uint32(blobHeader[0:4])
		blobLength := int64(binary.BigEndian.Uint32(blobHeader[4:8]))
		// cs_validate_blob: a blob is at least its header and fits what follows its offset.
		if blobLength < 8 || blobLength > length-offset {
			return Signature{Status: StatusMalformed}, nil
		}
		switch {
		case slot == slotCodeDirectory || (slot >= slotAlternateFirst && slot < slotAlternateLimit):
			directory, valid, err := readCodeDirectory(blob, offset, blobLength)
			if err != nil {
				return Signature{}, err
			}
			if !valid || seenRanks[directory.rank] {
				return Signature{Status: StatusMalformed}, nil
			}
			seenRanks[directory.rank] = true
			primary = primary || slot == slotCodeDirectory
			if best == nil || directory.rank > best.rank {
				best = &directory
			}
		case slot == slotSignature:
			// An ad hoc signature can have an empty wrapper, which is its header alone.
			cms = magic == csMagicBlobWrapper && blobLength > 8
		}
	}
	if !primary || best == nil {
		return Signature{Status: StatusMalformed}, nil
	}
	return describe(blob, *best, cms)
}

// readCodeDirectory reads and checks the code directory blob at offset, of length bytes, with
// cs_validate_codedirectory's checks on its hash type and size, its hash slots, and its
// identifier and Team ID offsets. The page size and the scatter vector are not checked.
func readCodeDirectory(blob io.ReaderAt, offset, length int64) (codeDirectory, bool, error) {
	if length < codeDirectoryFixed {
		return codeDirectory{}, false, nil
	}
	fields := make([]byte, codeDirectoryTeam)
	readable := fields
	if length < codeDirectoryTeam {
		readable = fields[:codeDirectoryFixed]
	}
	if _, err := blob.ReadAt(readable, offset); err != nil {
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
	known, ok := hashTypes[directory.hashType]
	if !ok || int(fields[36]) != known.size {
		return codeDirectory{}, false, nil
	}
	directory.rank = known.rank
	hashOffset := int64(binary.BigEndian.Uint32(fields[16:20]))
	specialSlots := int64(binary.BigEndian.Uint32(fields[24:28]))
	codeSlots := int64(binary.BigEndian.Uint32(fields[28:32]))
	if length < hashOffset || hashOffset/int64(known.size) < specialSlots ||
		(length-hashOffset)/int64(known.size) < codeSlots {
		return codeDirectory{}, false, nil
	}
	if directory.identOffset == 0 || int64(directory.identOffset) >= length {
		return codeDirectory{}, false, nil
	}
	if directory.version >= supportsTeamID {
		if length < codeDirectoryTeam {
			return codeDirectory{}, false, nil
		}
		directory.teamOffset = binary.BigEndian.Uint32(fields[48:52])
		if directory.teamOffset != 0 && int64(directory.teamOffset) >= length {
			return codeDirectory{}, false, nil
		}
	}
	return directory, true, nil
}

// describe builds the Signature from the chosen code directory: the CDHash, the status from its
// flags and the CMS blob, and its strings.
func describe(blob io.ReaderAt, directory codeDirectory, cms bool) (Signature, error) {
	var signature Signature
	switch {
	case directory.flags&flagAdhoc != 0 && directory.flags&flagLinkerSigned != 0:
		signature.Status = StatusLinkerSigned
	case directory.flags&flagAdhoc != 0:
		signature.Status = StatusAdhoc
	case cms:
		signature.Status = StatusCertificate
	default:
		return Signature{Status: StatusMalformed}, nil
	}
	digest := hashTypes[directory.hashType].new()
	if _, err := io.Copy(digest, io.NewSectionReader(blob, directory.offset,
		directory.length)); err != nil {
		return Signature{}, err
	}
	signature.CDHash = hex.EncodeToString(digest.Sum(nil)[:cdHashLength])
	identifier, terminated, err := readString(blob, directory, directory.identOffset)
	if err != nil {
		return Signature{}, err
	}
	if !terminated {
		return Signature{Status: StatusMalformed}, nil
	}
	signature.Identifier, signature.IdentifierTooLong = clip(identifier)
	if signature.Status == StatusCertificate && directory.teamOffset != 0 {
		team, terminated, err := readString(blob, directory, directory.teamOffset)
		if err != nil {
			return Signature{}, err
		}
		if !terminated {
			return Signature{Status: StatusMalformed}, nil
		}
		signature.TeamID, signature.TeamIDTooLong = clip(team)
	}
	return signature, nil
}

// readString reads the NUL-terminated string at offset in the code directory, at most
// maxStringBytes+1 bytes of it. terminated is false when the code directory ends before a NUL,
// which cs_validate_codedirectory refuses. A string longer than the read is returned
// unterminated by the read but inside the code directory, and clip reports it as too long.
func readString(blob io.ReaderAt, directory codeDirectory, offset uint32) ([]byte, bool, error) {
	available := directory.length - int64(offset)
	want := int64(maxStringBytes + 1)
	if available < want {
		want = available
	}
	buffer := make([]byte, want)
	if _, err := blob.ReadAt(buffer, directory.offset+int64(offset)); err != nil {
		return nil, false, err
	}
	for index, char := range buffer {
		if char == 0 {
			return buffer[:index], true, nil
		}
	}
	// No NUL in what was read: refused when that was the rest of the code directory.
	return buffer, want < available, nil
}

// clip returns value as a string, or "" and true when it is longer than maxStringBytes.
func clip(value []byte) (string, bool) {
	if len(value) > maxStringBytes {
		return "", true
	}
	return string(value), false
}
