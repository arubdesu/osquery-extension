package machosig

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"io"
	"math"
	"runtime"
	"testing"
)

// codeDirectoryBlob builds a code directory of the given version, flags and hash type, with an
// identifier, an optional Team ID and two code slots.
func codeDirectoryBlob(version, flags uint32, hashType uint8, identifier, team string) []byte {
	size := hashTypes[hashType].size
	header := make([]byte, codeDirectoryMinimum)
	strings := []byte(identifier + "\x00")
	teamOffset := uint32(0)
	if team != "" {
		teamOffset = uint32(len(header) + len(strings))
		strings = append(strings, []byte(team+"\x00")...)
	}
	hashOffset := len(header) + len(strings)
	total := hashOffset + 2*size
	binary.BigEndian.PutUint32(header[0:], csMagicCodeDirectory)
	binary.BigEndian.PutUint32(header[4:], uint32(total))
	binary.BigEndian.PutUint32(header[8:], version)
	binary.BigEndian.PutUint32(header[12:], flags)
	binary.BigEndian.PutUint32(header[16:], uint32(hashOffset))
	binary.BigEndian.PutUint32(header[20:], uint32(len(header)))
	binary.BigEndian.PutUint32(header[28:], 2)
	binary.BigEndian.PutUint32(header[32:], 2<<12) // codeLimit, the two 4 KiB pages hashed
	header[36], header[37], header[39] = uint8(size), hashType, 12
	binary.BigEndian.PutUint32(header[48:], teamOffset)
	blob := append(header, strings...)
	return append(blob, make([]byte, 2*size)...)
}

// slotBlob is one blob of a superblob and its slot.
type slotBlob struct {
	slot uint32
	blob []byte
}

// superblob builds an embedded signature superblob from blobs.
func superblob(blobs ...slotBlob) []byte {
	header := make([]byte, 12+8*len(blobs))
	binary.BigEndian.PutUint32(header[0:], csMagicEmbedded)
	binary.BigEndian.PutUint32(header[8:], uint32(len(blobs)))
	body := []byte{}
	for index, entry := range blobs {
		binary.BigEndian.PutUint32(header[12+8*index:], entry.slot)
		binary.BigEndian.PutUint32(header[16+8*index:], uint32(len(header)+len(body)))
		body = append(body, entry.blob...)
	}
	out := append(header, body...)
	binary.BigEndian.PutUint32(out[4:], uint32(len(out)))
	return out
}

// cmsBlob is a blob wrapper with content, as a certificate signature has.
func cmsBlob(content int) []byte {
	blob := make([]byte, 8+content)
	binary.BigEndian.PutUint32(blob[0:], csMagicBlobWrapper)
	binary.BigEndian.PutUint32(blob[4:], uint32(len(blob)))
	return blob
}

// thinMachO builds a 64-bit little-endian Mach-O executable with an LC_CODE_SIGNATURE for
// signature, or none when signature is nil.
func thinMachO(cpuType uint32, signature []byte) []byte {
	header := make([]byte, 32)
	binary.LittleEndian.PutUint32(header[0:], magic64)
	binary.LittleEndian.PutUint32(header[4:], cpuType)
	binary.LittleEndian.PutUint32(header[12:], 2) // MH_EXECUTE
	if signature == nil {
		return append(header, make([]byte, 64)...)
	}
	binary.LittleEndian.PutUint32(header[16:], 1)
	binary.LittleEndian.PutUint32(header[20:], linkeditCmdSize)
	command := make([]byte, linkeditCmdSize)
	binary.LittleEndian.PutUint32(command[0:], loadCodeSig)
	binary.LittleEndian.PutUint32(command[4:], linkeditCmdSize)
	binary.LittleEndian.PutUint32(command[8:], 64)
	binary.LittleEndian.PutUint32(command[12:], uint32(len(signature)))
	image := append(header, command...)
	image = append(image, make([]byte, 64-len(image))...)
	return append(image, signature...)
}

// universal builds a universal file from slices, each a CPU type and subtype with an image.
func universal(slices ...struct {
	cpuType, subtype uint32
	image            []byte
}) []byte {
	header := make([]byte, 8+20*len(slices))
	binary.BigEndian.PutUint32(header[0:], magicFat)
	binary.BigEndian.PutUint32(header[4:], uint32(len(slices)))
	var body []byte
	for index, slice := range slices {
		entry := header[8+20*index:]
		binary.BigEndian.PutUint32(entry[0:], slice.cpuType)
		binary.BigEndian.PutUint32(entry[4:], slice.subtype)
		binary.BigEndian.PutUint32(entry[8:], uint32(len(header)+len(body)))
		binary.BigEndian.PutUint32(entry[12:], uint32(len(slice.image)))
		image := append([]byte(nil), slice.image...)
		// A thin image's header names the CPU type and subtype its entry does, as the kernel
		// requires.
		if len(image) >= 12 && binary.LittleEndian.Uint32(image) == magic64 {
			binary.LittleEndian.PutUint32(image[4:], slice.cpuType)
			binary.LittleEndian.PutUint32(image[8:], slice.subtype)
		}
		body = append(body, image...)
	}
	return append(header, body...)
}

func cdHashOf(directory []byte) string {
	sum := sha256.Sum256(directory)
	return hex.EncodeToString(sum[:cdHashLength])
}

func read(t *testing.T, data []byte, host Host) (Signature, error) {
	t.Helper()
	return Read(bytes.NewReader(data), int64(len(data)), host)
}

// TestReadStatuses reads each kind of signature from a thin Mach-O: no signature, ad hoc, linker
// signed, and cms with its Team ID, and reports a CDHash only for a signed file.
func TestReadStatuses(t *testing.T) {
	adhoc := codeDirectoryBlob(0x20400, flagAdhoc, 2, "tool-1234", "")
	linker := codeDirectoryBlob(0x20400, flagAdhoc|flagLinkerSigned, 2, "a.out", "")
	developer := codeDirectoryBlob(0x20500, 0x10000, 2, "com.example.tool", "ABCDE12345")
	for name, test := range map[string]struct {
		image []byte
		want  Signature
	}{
		"unsigned": {thinMachO(cpuTypeARM64, nil), Signature{Status: StatusUnsigned}},
		"adhoc": {thinMachO(cpuTypeARM64, superblob(slotBlob{slotCodeDirectory, adhoc})),
			Signature{Status: StatusAdhoc, CDHash: cdHashOf(adhoc), Identifier: "tool-1234"}},
		"adhoc with an empty wrapper": {thinMachO(cpuTypeARM64, superblob(
			slotBlob{slotCodeDirectory, adhoc}, slotBlob{slotSignature, cmsBlob(0)})),
			Signature{Status: StatusAdhoc, CDHash: cdHashOf(adhoc), Identifier: "tool-1234"}},
		"linker signed": {thinMachO(cpuTypeARM64, superblob(slotBlob{slotCodeDirectory, linker})),
			Signature{Status: StatusLinkerSigned, CDHash: cdHashOf(linker), Identifier: "a.out"}},
		"cms": {thinMachO(cpuTypeARM64, superblob(slotBlob{slotCodeDirectory, developer},
			slotBlob{slotSignature, cmsBlob(64)})), Signature{Status: StatusCMS,
			CDHash: cdHashOf(developer), Identifier: "com.example.tool", TeamID: "ABCDE12345"}},
		"no CMS and not ad hoc": {thinMachO(cpuTypeARM64, superblob(
			slotBlob{slotCodeDirectory, developer})), Signature{Status: StatusMalformed}},
		// The kernel reads the first signature slot whose magic is the wrapper's.
		"cms, then an empty wrapper": {thinMachO(cpuTypeARM64, superblob(
			slotBlob{slotCodeDirectory, developer}, slotBlob{slotSignature, cmsBlob(64)},
			slotBlob{slotSignature, cmsBlob(0)})), Signature{Status: StatusCMS,
			CDHash: cdHashOf(developer), Identifier: "com.example.tool", TeamID: "ABCDE12345"}},
		"another magic, then cms": {thinMachO(cpuTypeARM64, superblob(
			slotBlob{slotCodeDirectory, developer}, slotBlob{slotSignature, adhoc},
			slotBlob{slotSignature, cmsBlob(64)})), Signature{Status: StatusCMS,
			CDHash: cdHashOf(developer), Identifier: "com.example.tool", TeamID: "ABCDE12345"}},
		"an empty wrapper, then cms": {thinMachO(cpuTypeARM64, superblob(
			slotBlob{slotCodeDirectory, developer}, slotBlob{slotSignature, cmsBlob(0)},
			slotBlob{slotSignature, cmsBlob(64)})), Signature{Status: StatusMalformed}},
	} {
		got, err := read(t, test.image, HostAppleSilicon)
		if err != nil || got != test.want {
			t.Errorf("%s: Read = %+v %v, want %+v", name, got, err, test.want)
		}
	}
}

// TestReadChoosesTheStrongestCodeDirectory: with a SHA-1 primary and a SHA-256 alternate code
// directory, the CDHash is the SHA-256 one's, as the kernel's hash_rank chooses, and two code
// directories with one hash type are malformed.
func TestReadChoosesTheStrongestCodeDirectory(t *testing.T) {
	primary := codeDirectoryBlob(0x20400, flagAdhoc, 1, "tool", "")
	alternate := codeDirectoryBlob(0x20400, flagAdhoc, 2, "tool", "")
	got, err := read(t, thinMachO(cpuTypeARM64, superblob(slotBlob{slotCodeDirectory, primary},
		slotBlob{slotAlternateFirst, alternate})), HostAppleSilicon)
	if err != nil || got.CDHash != cdHashOf(alternate) {
		t.Errorf("Read = %+v %v, want the SHA-256 code directory's CDHash %s", got, err,
			cdHashOf(alternate))
	}
	got, err = read(t, thinMachO(cpuTypeARM64, superblob(slotBlob{slotCodeDirectory, alternate},
		slotBlob{slotAlternateFirst, alternate})), HostAppleSilicon)
	if err != nil || got.Status != StatusMalformed {
		t.Errorf("repeated hash type: Read = %+v %v, want malformed", got, err)
	}
	got, err = read(t, thinMachO(cpuTypeARM64, superblob(slotBlob{slotAlternateFirst, alternate})),
		HostAppleSilicon)
	if err != nil || got.Status != StatusMalformed {
		t.Errorf("no primary code directory: Read = %+v %v, want malformed", got, err)
	}
}

// TestReadChoosesTheSliceThisComputerRuns follows ml_grade_binary: on Apple silicon an arm64e
// slice of a preferred pointer authentication ABI, then any arm64e, then arm64, then x86_64 for
// Rosetta, on a Haswell Intel Mac x86_64h before x86_64, and on an older one x86_64 only. A
// universal file with no slice the host runs is ErrNoSlice.
func TestReadChoosesTheSliceThisComputerRuns(t *testing.T) {
	type slice = struct {
		cpuType, subtype uint32
		image            []byte
	}
	named := func(cpuType, subtype uint32, identifier string) slice {
		directory := codeDirectoryBlob(0x20400, flagAdhoc, 2, identifier, "")
		return slice{cpuType, subtype, thinMachO(cpuType, superblob(slotBlob{0, directory}))}
	}
	intel := named(cpuTypeX86_64, cpuSubtypeX86All, "intel")
	haswell := named(cpuTypeX86_64, cpuSubtypeX86Hasw, "haswell")
	arm := named(cpuTypeARM64, cpuSubtypeARM64All, "arm")
	armE := named(cpuTypeARM64, cpuSubtypeARM64E|0x80000000, "arm64e")
	armEFuture := named(cpuTypeARM64, cpuSubtypeARM64E|0x80000000|5<<24, "arm64e-v5")
	armEX1 := named(cpuTypeARM64, cpuSubtypeARM64EX1|0x80000000, "arm64e.x1")
	hostCPA2 := Host{CPUType: cpuTypeARM64, CPUSubtype: cpuSubtypeARM64E, CPA2: true}
	for name, test := range map[string]struct {
		host   Host
		slices []slice
		want   string
	}{
		"arm64e before arm64":       {HostAppleSilicon, []slice{intel, arm, armE}, "arm64e"},
		"arm64e before arm64e.x1":   {HostAppleSilicon, []slice{armEX1, armE}, "arm64e"},
		"arm64e.x1 first with CPA2": {hostCPA2, []slice{armE, armEX1}, "arm64e.x1"},
		"arm64e.x1 first on its subtype": {Host{CPUType: cpuTypeARM64, CPUSubtype: cpuSubtypeARM64EX1},
			[]slice{armE, armEX1}, "arm64e.x1"},
		"arm64e on an arm64e.x1 host": {Host{CPUType: cpuTypeARM64, CPUSubtype: cpuSubtypeARM64EX1},
			[]slice{arm, armE}, "arm64e"},
		"preferred arm64e ABI first":    {HostAppleSilicon, []slice{armEFuture, armE}, "arm64e"},
		"other arm64e ABI before arm64": {HostAppleSilicon, []slice{arm, armEFuture}, "arm64e-v5"},
		"arm64 before x86_64":           {HostAppleSilicon, []slice{intel, arm}, "arm"},
		"x86_64 under Rosetta":          {HostAppleSilicon, []slice{intel}, "intel"},
		"not x86_64h under Rosetta":     {HostAppleSilicon, []slice{haswell, intel}, "intel"},
		"x86_64h on Haswell":            {HostIntelHaswell, []slice{intel, haswell, armE}, "haswell"},
		"x86_64 before Haswell":         {HostIntel, []slice{haswell, intel}, "intel"},
		"x86_64 beside arm64 on Intel":  {HostIntel, []slice{armE, intel}, "intel"},
		"x86_64h beside arm64 on Haswell": {HostIntelHaswell, []slice{armE, intel, haswell},
			"haswell"},
		"hw.cputype with CPU_ARCH_ABI64": {Host{CPUType: cpuTypeX86_64, CPUSubtype: 4},
			[]slice{armE, intel}, "intel"},
	} {
		if got, err := read(t, universal(test.slices...), test.host); err != nil ||
			got.Identifier != test.want {
			t.Errorf("%s: Read = %+v %v, want the %s slice", name, got, err, test.want)
		}
	}
	for name, test := range map[string]struct {
		host   Host
		slices []slice
	}{
		"arm64 on Intel":                {HostIntelHaswell, []slice{arm, armE}},
		"x86_64h only on Apple silicon": {HostAppleSilicon, []slice{haswell}},
		"x86_64h on older":              {HostIntel, []slice{haswell}},
		"arm64e.x1 without CPA2":        {HostAppleSilicon, []slice{armEX1}},
	} {
		if _, err := read(t, universal(test.slices...), test.host); !errors.Is(err, ErrNoSlice) {
			t.Errorf("%s: err = %v, want ErrNoSlice", name, err)
		}
	}
}

// TestReadChecksTheSliceTable: a slice table fatfile_validate_fatarches refuses is malformed, a
// slice that is not a thin Mach-O is malformed, and more slices than this package reads is
// ErrTooLarge.
func TestReadChecksTheSliceTable(t *testing.T) {
	type slice = struct {
		cpuType, subtype uint32
		image            []byte
	}
	image := thinMachO(cpuTypeARM64, superblob(slotBlob{0, codeDirectoryBlob(0x20400, flagAdhoc, 2,
		"tool", "")}))
	arm := slice{cpuTypeARM64, cpuSubtypeARM64All, image}
	armE := slice{cpuTypeARM64, cpuSubtypeARM64E, image}
	edit := func(file []byte, offset int, value uint32) []byte {
		binary.BigEndian.PutUint32(file[offset:], value)
		return file
	}
	for name, file := range map[string][]byte{
		"duplicate CPU type and subtype": universal(arm, slice{cpuTypeARM64, cpuSubtypeARM64All,
			image}),
		"slice over the header": edit(universal(arm, armE), 8+8, 8),
		"slices overlap":        edit(universal(arm, armE), 8+20+8, 8+40+16),
		"slice past the file":   edit(universal(arm), 8+12, 1<<20),
		"empty slice where another starts": edit(edit(universal(armE, arm), 8+20+8, 8+40),
			8+20+12, 0),
		"slice table past the file": append(edit(universal(arm)[:8], 4, maxSlices+4),
			make([]byte, 8)...),
		"slice is not a Mach-O": universal(slice{cpuTypeARM64, cpuSubtypeARM64E, []byte("not a Mach-O file at all, for sure")}),
		"no slices":             edit(universal(arm), 4, 0),
		"universal header only": universal(arm)[:6],
	} {
		got, err := read(t, file, HostAppleSilicon)
		if err != nil || got != (Signature{Status: StatusMalformed}) {
			t.Errorf("%s: Read = %+v %v, want malformed", name, got, err)
		}
	}
	tooMany := universal(arm)
	binary.BigEndian.PutUint32(tooMany[4:], maxSlices+1)
	tooMany = append(tooMany, make([]byte, 20*maxSlices)...)
	if _, err := read(t, tooMany, HostAppleSilicon); !errors.Is(err, ErrTooLarge) {
		t.Errorf("%d slices: err = %v, want ErrTooLarge", maxSlices+1, err)
	}
}

// TestReadRefusesWhatIsNotMachO: a script, a Java class file, which shares the universal magic
// number, and a short file are not Mach-O.
func TestReadRefusesWhatIsNotMachO(t *testing.T) {
	javaClass := []byte{0xca, 0xfe, 0xba, 0xbe, 0x00, 0x00, 0x00, 0x41, 0, 0, 0, 0}
	for name, data := range map[string][]byte{
		"script": []byte("#!/bin/sh\nexec tool \"$@\"\n"), "java class": javaClass,
		"short": {0xcf, 0xfa},
	} {
		if _, err := read(t, data, HostAppleSilicon); !errors.Is(err, ErrNotMachO) {
			t.Errorf("%s: err = %v, want ErrNotMachO", name, err)
		}
	}
	// A one-slice FAT_MAGIC_64 file whose slice is an unsigned arm64 Mach-O, which the kernel does
	// not run, so it is not read as one.
	fat64 := make([]byte, 8+32)
	binary.BigEndian.PutUint32(fat64[0:], 0xcafebabf)
	binary.BigEndian.PutUint32(fat64[4:], 1)
	binary.BigEndian.PutUint32(fat64[8:], cpuTypeARM64)
	binary.BigEndian.PutUint64(fat64[16:], uint64(len(fat64)))
	binary.BigEndian.PutUint64(fat64[24:], uint64(len(thinMachO(cpuTypeARM64, nil))))
	fat64 = append(fat64, thinMachO(cpuTypeARM64, nil)...)
	if got, err := read(t, fat64, HostAppleSilicon); !errors.Is(err, ErrNotMachO) {
		t.Errorf("FAT_MAGIC_64: Read = %+v %v, want ErrNotMachO", got, err)
	}
	if !IsMachO(thinMachO(cpuTypeARM64, nil)) || IsMachO([]byte("#!/b")) || IsMachO(javaClass[:8]) ||
		IsMachO(fat64[:8]) {
		t.Error("IsMachO misclassified a Mach-O header, a script, a Java class file or FAT_MAGIC_64")
	}
}

// TestReadReportsMalformedSignatures: each check the kernel makes, broken once, reports
// malformed rather than an error or a value.
func TestReadReportsMalformedSignatures(t *testing.T) {
	valid := func() []byte { return codeDirectoryBlob(0x20400, flagAdhoc, 2, "tool", "") }
	breakAt := func(offset int, value uint32) []byte {
		directory := valid()
		binary.BigEndian.PutUint32(directory[offset:], value)
		return thinMachO(cpuTypeARM64, superblob(slotBlob{slotCodeDirectory, directory}))
	}
	unterminated := valid()
	identifier := bytes.IndexByte(unterminated[codeDirectoryMinimum:], 0)
	for index := codeDirectoryMinimum + identifier; index < len(unterminated); index++ {
		unterminated[index] = 'x'
	}
	// An identifier longer than the bytes Read returns, with no NUL before the code directory
	// ends.
	longUnterminated := codeDirectoryBlob(0x20400, flagAdhoc, 2,
		string(bytes.Repeat([]byte("a"), maxStringBytes+40)), "")
	for index := codeDirectoryMinimum; index < len(longUnterminated); index++ {
		longUnterminated[index] = 'a'
	}
	// An ad hoc code directory's Team ID is checked though it is not reported.
	unterminatedTeam := codeDirectoryBlob(0x20400, flagAdhoc, 2, "tool", "TEAM")
	for index := len(unterminatedTeam) - 2*32 - 1; index < len(unterminatedTeam); index++ {
		unterminatedTeam[index] = 'x'
	}
	pageSize := func(shift byte) []byte {
		directory := valid()
		directory[39] = shift
		return thinMachO(cpuTypeARM64, superblob(slotBlob{slotCodeDirectory, directory}))
	}
	// The kernel checks the primary code directory though it chooses the SHA-256 alternate.
	unterminatedPrimary := codeDirectoryBlob(0x20400, flagAdhoc, 1, "tool", "")
	for index := codeDirectoryMinimum; index < len(unterminatedPrimary); index++ {
		unterminatedPrimary[index] = 'x'
	}
	cases := map[string][]byte{
		"unterminated long identifier": thinMachO(cpuTypeARM64, superblob(slotBlob{0,
			longUnterminated})),
		"unterminated ad hoc Team ID": thinMachO(cpuTypeARM64, superblob(slotBlob{0,
			unterminatedTeam})),
		"unterminated primary beside a valid alternate": thinMachO(cpuTypeARM64, superblob(
			slotBlob{slotCodeDirectory, unterminatedPrimary}, slotBlob{slotAlternateFirst, valid()})),
		// 108 bytes is every field, and sizeof(CS_CodeDirectory) pads them to 112.
		"code directory of 108 bytes": func() []byte {
			directory := valid()[:108]
			binary.BigEndian.PutUint32(directory[4:], uint32(len(directory)))
			binary.BigEndian.PutUint32(directory[16:], uint32(len(directory)))
			binary.BigEndian.PutUint32(directory[20:], 60)
			binary.BigEndian.PutUint32(directory[28:], 0)
			return thinMachO(cpuTypeARM64, superblob(slotBlob{slotCodeDirectory, directory}))
		}(),
		"scatter vector past the end": breakAt(44, 1<<20),
		"scatter vector without a terminating entry": func() []byte {
			directory := valid()
			// The last 24 bytes, hash slots that are not zero, as the only scatter entry.
			for index := len(directory) - scatterEntryBytes; index < len(directory); index++ {
				directory[index] = 1
			}
			binary.BigEndian.PutUint32(directory[44:], uint32(len(directory)-scatterEntryBytes))
			return thinMachO(cpuTypeARM64, superblob(slotBlob{slotCodeDirectory, directory}))
		}(),
		"short thin file":         thinMachO(cpuTypeARM64, nil)[:20],
		"page size 0":             pageSize(0),
		"page size 13":            pageSize(13),
		"code directory magic":    breakAt(0, 0xfade0c03),
		"hash offset past end":    breakAt(16, 1<<20),
		"too many code slots":     breakAt(28, 1<<20),
		"too many special slots":  breakAt(24, 1<<20),
		"no identifier":           breakAt(20, 0),
		"identifier past end":     breakAt(20, 1<<20),
		"unterminated identifier": thinMachO(cpuTypeARM64, superblob(slotBlob{0, unterminated})),
		"superblob magic": func() []byte {
			blob := superblob(slotBlob{slotCodeDirectory, valid()})
			binary.BigEndian.PutUint32(blob[0:], 0xfade0cc1)
			return thinMachO(cpuTypeARM64, blob)
		}(),
		"blob past superblob": func() []byte {
			blob := superblob(slotBlob{slotCodeDirectory, valid()})
			binary.BigEndian.PutUint32(blob[16:], uint32(len(blob)))
			return thinMachO(cpuTypeARM64, blob)
		}(),
		"signature past the image": func() []byte {
			image := thinMachO(cpuTypeARM64, superblob(slotBlob{slotCodeDirectory, valid()}))
			binary.LittleEndian.PutUint32(image[32+12:], 1<<20)
			return image
		}(),
		"wrong command size": func() []byte {
			image := thinMachO(cpuTypeARM64, superblob(slotBlob{slotCodeDirectory, valid()}))
			binary.LittleEndian.PutUint32(image[32+4:], 8)
			return image
		}(),
		"load commands past the file": func() []byte {
			image := thinMachO(cpuTypeARM64, nil)
			binary.LittleEndian.PutUint32(image[16:], 1)
			binary.LittleEndian.PutUint32(image[20:], 1<<20)
			return image
		}(),
	}
	for name, image := range cases {
		got, err := read(t, image, HostAppleSilicon)
		if err != nil || got != (Signature{Status: StatusMalformed}) {
			t.Errorf("%s: Read = %+v %v, want malformed", name, got, err)
		}
	}
	// A scatter vector that ends inside the code directory is accepted, and so is a second code
	// directory of a weaker hash type than the strongest before it, which the kernel ignores.
	scattered := valid()
	binary.BigEndian.PutUint32(scattered[44:], uint32(len(scattered)-32))
	if got, err := read(t, thinMachO(cpuTypeARM64, superblob(slotBlob{slotCodeDirectory,
		scattered})), HostAppleSilicon); err != nil || got.Status != StatusAdhoc {
		t.Errorf("terminated scatter vector: Read = %+v %v, want adhoc", got, err)
	}
	sha1Directory := codeDirectoryBlob(0x20400, flagAdhoc, 1, "tool", "")
	if got, err := read(t, thinMachO(cpuTypeARM64, superblob(slotBlob{slotCodeDirectory, valid()},
		slotBlob{slotAlternateFirst, sha1Directory}, slotBlob{slotAlternateFirst + 1,
			sha1Directory})), HostAppleSilicon); err != nil || got.CDHash != cdHashOf(valid()) {
		t.Errorf("repeated weaker hash type: Read = %+v %v, want the SHA-256 CDHash", got, err)
	}
	// A 16 KiB page size is Apple silicon's, so its kernel accepts it in an arm64 image and in an
	// x86_64 image it runs with Rosetta. The kernel of an Intel Mac refuses it in an x86_64 image
	// it runs, and never checks an arm64 image it cannot run, which is read with arm64's pages.
	x86 := func(shift byte) []byte {
		directory := valid()
		directory[39] = shift
		image := thinMachO(cpuTypeX86_64, superblob(slotBlob{slotCodeDirectory, directory}))
		binary.LittleEndian.PutUint32(image[8:], cpuSubtypeX86All)
		return image
	}
	for _, test := range []struct {
		name  string
		image []byte
		host  Host
		want  Status
	}{
		{"16 KiB pages, arm64 on Apple silicon", pageSize(14), HostAppleSilicon, StatusAdhoc},
		{"16 KiB pages, arm64 on Intel", pageSize(14), HostIntel, StatusAdhoc},
		{"16 KiB pages, x86_64 on Apple silicon", x86(14), HostAppleSilicon, StatusAdhoc},
		{"16 KiB pages, x86_64 on Intel", x86(14), HostIntel, StatusMalformed},
		{"4 KiB pages, x86_64 on Intel", x86(12), HostIntel, StatusAdhoc},
	} {
		if got, err := read(t, test.image, test.host); err != nil || got.Status != test.want {
			t.Errorf("%s: Read = %+v %v, want %s", test.name, got, err, test.want)
		}
	}
}

// TestReadChecksWhatTheKernelChecksBesideTheCodeDirectory: a code directory alone in
// LC_CODE_SIGNATURE is read as the kernel reads it, an auxiliary slot with the wrong magic number
// or twice is malformed, a linkage range past the code directory is malformed, and an empty file
// or a reader that reports io.EOF with its last bytes is not a read failure.
func TestReadChecksWhatTheKernelChecksBesideTheCodeDirectory(t *testing.T) {
	adhoc := codeDirectoryBlob(0x20400, flagAdhoc, 2, "tool", "")
	got, err := read(t, thinMachO(cpuTypeARM64, adhoc), HostAppleSilicon)
	if err != nil || got.Status != StatusAdhoc || got.CDHash != cdHashOf(adhoc) {
		t.Errorf("raw code directory: Read = %+v %v, want adhoc with its CDHash", got, err)
	}
	developer := codeDirectoryBlob(0x20500, 0, 2, "tool", "ABCDE12345")
	if got, err := read(t, thinMachO(cpuTypeARM64, developer), HostAppleSilicon); err != nil ||
		got != (Signature{Status: StatusMalformed}) {
		t.Errorf("raw code directory, not ad hoc: Read = %+v %v, want malformed", got, err)
	}

	auxiliary := func(magic uint32) []byte {
		blob := make([]byte, 16)
		binary.BigEndian.PutUint32(blob[0:], magic)
		binary.BigEndian.PutUint32(blob[4:], uint32(len(blob)))
		return blob
	}
	constraint := auxiliary(0xfade8181)
	constraintHash := sha256.Sum256(constraint)
	if got, err := read(t, thinMachO(cpuTypeARM64, superblob(slotBlob{slotCodeDirectory,
		withSpecialSlots(adhoc, 8, 8, constraintHash[:])}, slotBlob{5, auxiliary(0xfade7171)},
		slotBlob{8, constraint})), HostAppleSilicon); err != nil || got.Status != StatusAdhoc {
		t.Errorf("valid auxiliary slots: Read = %+v %v, want adhoc", got, err)
	}
	linkage := func(offset, size uint32) []byte {
		directory := codeDirectoryBlob(0x20600, flagAdhoc, 2, "tool", "")
		directory[96] = 2
		binary.BigEndian.PutUint32(directory[100:], offset)
		binary.BigEndian.PutUint32(directory[104:], size)
		return thinMachO(cpuTypeARM64, superblob(slotBlob{slotCodeDirectory, directory}))
	}
	if got, err := read(t, linkage(codeDirectoryMinimum, 4), HostAppleSilicon); err != nil ||
		got.Status != StatusAdhoc {
		t.Errorf("linkage inside: Read = %+v %v, want adhoc", got, err)
	}
	for name, image := range map[string][]byte{
		"entitlements magic": thinMachO(cpuTypeARM64, superblob(slotBlob{slotCodeDirectory, adhoc},
			slotBlob{5, auxiliary(0xfade7172)})),
		"two launch constraints": thinMachO(cpuTypeARM64, superblob(slotBlob{slotCodeDirectory,
			adhoc}, slotBlob{9, auxiliary(0xfade8181)}, slotBlob{9, auxiliary(0xfade8181)})),
		"linkage past the end": linkage(0xfffffff0, 0x20),
	} {
		if got, err := read(t, image, HostAppleSilicon); err != nil ||
			got != (Signature{Status: StatusMalformed}) {
			t.Errorf("%s: Read = %+v %v, want malformed", name, got, err)
		}
	}

	if _, err := Read(bytes.NewReader(nil), 0, HostAppleSilicon); !errors.Is(err, ErrNotMachO) {
		t.Errorf("empty file: err = %v, want ErrNotMachO", err)
	}
	image := thinMachO(cpuTypeARM64, superblob(slotBlob{slotCodeDirectory, adhoc}))
	if got, err := Read(eofReader{image}, int64(len(image)), HostAppleSilicon); err != nil ||
		got.Status != StatusAdhoc {
		t.Errorf("io.EOF with the last bytes: Read = %+v %v, want adhoc", got, err)
	}
}

// withSpecialSlots returns a copy of directory, a codeDirectoryBlob, with slots special slots
// inserted before its code slots, all zeros but slot, which holds hash.
func withSpecialSlots(directory []byte, slots, slot int, hash []byte) []byte {
	hashOffset := int(binary.BigEndian.Uint32(directory[16:]))
	size := int(directory[36])
	special := make([]byte, slots*size)
	copy(special[(slots-slot)*size:], hash)
	out := append(append(append([]byte(nil), directory[:hashOffset]...), special...),
		directory[hashOffset:]...)
	binary.BigEndian.PutUint32(out[4:], uint32(len(out)))
	binary.BigEndian.PutUint32(out[16:], uint32(hashOffset+len(special)))
	binary.BigEndian.PutUint32(out[24:], uint32(slots))
	return out
}

// TestConstraintsNeedTheirSpecialSlots: validate_auxiliary_signed_blobs in xnu-12377.121.6
// bsd/kern/ubc_subr.c refuses a launch constraint blob the chosen code directory has no special
// slot for, or whose hash differs from that slot's, and a constraint slot with a hash and no
// blob, so each is malformed. A signature with no constraint needs no such slot.
func TestConstraintsNeedTheirSpecialSlots(t *testing.T) {
	adhoc := codeDirectoryBlob(0x20400, flagAdhoc, 2, "tool", "")
	constraint := make([]byte, 16)
	binary.BigEndian.PutUint32(constraint[0:], 0xfade8181)
	binary.BigEndian.PutUint32(constraint[4:], uint32(len(constraint)))
	hash := sha256.Sum256(constraint)
	wrong := sha256.Sum256([]byte("other"))
	for name, test := range map[string]struct {
		directory []byte
		blobs     []slotBlob
		want      Status
	}{
		"slot holding its hash":   {withSpecialSlots(adhoc, 9, 9, hash[:]), []slotBlob{{9, constraint}}, StatusAdhoc},
		"no special slots":        {adhoc, []slotBlob{{9, constraint}}, StatusMalformed},
		"too few special slots":   {withSpecialSlots(adhoc, 8, 8, hash[:]), []slotBlob{{9, constraint}}, StatusMalformed},
		"another hash":            {withSpecialSlots(adhoc, 9, 9, wrong[:]), []slotBlob{{9, constraint}}, StatusMalformed},
		"a hash and no blob":      {withSpecialSlots(adhoc, 9, 9, hash[:]), nil, StatusMalformed},
		"zeros and no blob":       {withSpecialSlots(adhoc, 11, 9, make([]byte, 32)), nil, StatusAdhoc},
		"no constraint, no slots": {adhoc, nil, StatusAdhoc},
	} {
		blobs := append([]slotBlob{{slotCodeDirectory, test.directory}}, test.blobs...)
		got, err := read(t, thinMachO(cpuTypeARM64, superblob(blobs...)), HostAppleSilicon)
		if err != nil || got.Status != test.want {
			t.Errorf("%s: Read = %+v %v, want %s", name, got, err, test.want)
		}
	}
	// A code directory alone, with no superblob, has no constraint blob.
	alone := withSpecialSlots(adhoc, 8, 8, hash[:])
	if got, err := read(t, thinMachO(cpuTypeARM64, alone), HostAppleSilicon); err != nil ||
		got.Status != StatusMalformed {
		t.Errorf("a code directory alone with a constraint hash: Read = %+v %v, want malformed",
			got, err)
	}
}

// eofReader reports io.EOF with every read that reaches the end of its data, as an io.ReaderAt
// may.
type eofReader struct{ data []byte }

func (reader eofReader) ReadAt(buffer []byte, offset int64) (int, error) {
	if offset >= int64(len(reader.data)) {
		return 0, io.EOF
	}
	count := copy(buffer, reader.data[offset:])
	if offset+int64(count) == int64(len(reader.data)) {
		return count, io.EOF
	}
	return count, nil
}

// truncatedReader is a file whose stat reported more bytes than a read finds, as when the file
// is truncated after it was opened.
type truncatedReader struct {
	data []byte
	end  int64
}

func (reader truncatedReader) ReadAt(buffer []byte, offset int64) (int, error) {
	if offset >= reader.end {
		return 0, io.EOF
	}
	count := copy(buffer, reader.data[offset:reader.end])
	if count < len(buffer) {
		return count, io.EOF
	}
	return count, nil
}

// TestReadFailsOnAFileThatEndsEarly: a file that ends inside the code directory's hash slots,
// after the fields and strings were read, is a read error, not the CDHash of the bytes that
// remain.
func TestReadFailsOnAFileThatEndsEarly(t *testing.T) {
	// Longer than the buffer the identifier's terminator is searched in, so only the CDHash
	// reads the end.
	directory := codeDirectoryBlob(0x20400, flagAdhoc, 2, "tool", "")
	directory = append(directory, make([]byte, 4*scanChunkBytes)...)
	binary.BigEndian.PutUint32(directory[4:], uint32(len(directory)))
	image := thinMachO(cpuTypeARM64, superblob(slotBlob{slotCodeDirectory, directory}))
	reader := truncatedReader{data: image, end: int64(len(image) - 4)}
	if got, err := Read(reader, int64(len(image)), HostAppleSilicon); err == nil {
		t.Errorf("Read = %+v, want a read error", got)
	}
}

// TestReadBoundsWhatItReads: a load command table, a superblob index or a string past the bounds
// is refused or not returned, and a crafted file at the bounds allocates no more than the bound.
func TestReadBoundsWhatItReads(t *testing.T) {
	long := string(bytes.Repeat([]byte("a"), maxStringBytes+1))
	got, err := read(t, thinMachO(cpuTypeARM64, superblob(slotBlob{slotCodeDirectory,
		codeDirectoryBlob(0x20400, flagAdhoc, 2, long, "")})), HostAppleSilicon)
	if err != nil || got.Identifier != "" || !got.IdentifierTooLong || got.CDHash == "" {
		t.Errorf("long identifier: Read = %+v %v, want no identifier and IdentifierTooLong", got, err)
	}

	blobs := make([]slotBlob, maxBlobs+1)
	for index := range blobs {
		blobs[index] = slotBlob{slotSignature, cmsBlob(0)}
	}
	if _, err := read(t, thinMachO(cpuTypeARM64, superblob(blobs...)), HostAppleSilicon); !errors.Is(err,
		ErrTooLarge) {
		t.Errorf("superblob index past the bound: err = %v, want ErrTooLarge", err)
	}

	// A code directory past maxCodeDirectoryBytes is not read, and one at it is read through
	// fixed buffers.
	directoryOf := func(length int) []byte {
		directory := codeDirectoryBlob(0x20400, flagAdhoc, 2, "tool", "")
		directory = append(directory, make([]byte, length-len(directory))...)
		binary.BigEndian.PutUint32(directory[4:], uint32(length))
		return thinMachO(cpuTypeARM64, superblob(slotBlob{slotCodeDirectory, directory}))
	}
	if _, err := read(t, directoryOf(maxCodeDirectoryBytes+1), HostAppleSilicon); !errors.Is(err,
		ErrTooLarge) {
		t.Errorf("code directory past the bound: err = %v, want ErrTooLarge", err)
	}
	largestDirectory := directoryOf(maxCodeDirectoryBytes)

	// Index entries that name one large code directory many times are refused once the code
	// directories they name add up past maxSignatureDirectoryBytes, before the reads multiply.
	large := codeDirectoryBlob(0x20400, flagAdhoc, 1, "tool", "")
	large = append(large, make([]byte, maxSignatureDirectoryBytes/3-len(large))...)
	binary.BigEndian.PutUint32(large[4:], uint32(len(large)))
	shared := superblob(slotBlob{slotCodeDirectory, codeDirectoryBlob(0x20400, flagAdhoc, 4,
		"tool", "")}, slotBlob{slotAlternateFirst, large})
	sharedOffset := binary.BigEndian.Uint32(shared[12+8+4:])
	header := make([]byte, 12+8*5)
	copy(header, shared[:12+16])
	binary.BigEndian.PutUint32(header[8:], 5)
	shift := uint32(len(header) - (12 + 16))
	binary.BigEndian.PutUint32(header[16:], binary.BigEndian.Uint32(shared[16:])+shift)
	for entry := 1; entry < 5; entry++ {
		binary.BigEndian.PutUint32(header[12+8*entry:], slotAlternateFirst)
		binary.BigEndian.PutUint32(header[16+8*entry:], sharedOffset+shift)
	}
	repeated := append(header, shared[12+16:]...)
	binary.BigEndian.PutUint32(repeated[4:], uint32(len(repeated)))
	if _, err := read(t, thinMachO(cpuTypeARM64, repeated), HostAppleSilicon); !errors.Is(err,
		ErrTooLarge) {
		t.Errorf("one code directory named four times: err = %v, want ErrTooLarge", err)
	}

	commands := thinMachO(cpuTypeARM64, nil)
	binary.LittleEndian.PutUint32(commands[20:], maxLoadCommandBytes+8)
	commands = append(commands, make([]byte, maxLoadCommandBytes+8)...)
	if _, err := read(t, commands, HostAppleSilicon); !errors.Is(err, ErrTooLarge) {
		t.Errorf("load commands past the bound: err = %v, want ErrTooLarge", err)
	}

	if raceEnabled {
		t.Skip("the race detector inflates allocations")
	}
	// The most a crafted file under the bounds makes Read allocate: the load command table at its
	// cap, plus the superblob index and a code directory's fields and strings.
	atBound := thinMachO(cpuTypeARM64, nil)
	binary.LittleEndian.PutUint32(atBound[16:], 0)
	binary.LittleEndian.PutUint32(atBound[20:], maxLoadCommandBytes)
	atBound = append(atBound, make([]byte, maxLoadCommandBytes)...)
	reader := bytes.NewReader(atBound)
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	for range 10 {
		if _, err := Read(reader, int64(len(atBound)), HostAppleSilicon); err != nil {
			t.Fatalf("Read at the bound: %v", err)
		}
	}
	runtime.ReadMemStats(&after)
	if perRead := (after.TotalAlloc - before.TotalAlloc) / 10; perRead > maxLoadCommandBytes+64<<10 {
		t.Errorf("Read allocated %d bytes, want at most %d", perRead, maxLoadCommandBytes+64<<10)
	}
	reader = bytes.NewReader(largestDirectory)
	runtime.ReadMemStats(&before)
	for range 3 {
		if got, err := Read(reader, int64(len(largestDirectory)), HostAppleSilicon); err != nil ||
			got.Status != StatusAdhoc {
			t.Fatalf("Read of the largest code directory = %+v %v", got, err)
		}
	}
	runtime.ReadMemStats(&after)
	if perRead := (after.TotalAlloc - before.TotalAlloc) / 3; perRead > 64<<10 {
		t.Errorf("Read of the largest code directory allocated %d bytes, want at most %d", perRead,
			64<<10)
	}
}

// TestSliceIsTheImageReadReads: a thin file is its whole length, a universal file is the slice
// host runs, a slice table with no slices is a negative length, and a file that is not a Mach-O
// is ErrNotMachO.
func TestSliceIsTheImageReadReads(t *testing.T) {
	directory := func(identifier string) []byte {
		return codeDirectoryBlob(0x20400, flagAdhoc, 2, identifier, "")
	}
	thin := thinMachO(cpuTypeARM64, superblob(slotBlob{0, directory("thin")}))
	if offset, length, err := Slice(bytes.NewReader(thin), int64(len(thin)),
		HostAppleSilicon); err != nil || offset != 0 || length != int64(len(thin)) {
		t.Errorf("thin: %d %d %v, want 0 %d", offset, length, err, len(thin))
	}
	type slice = struct {
		cpuType, subtype uint32
		image            []byte
	}
	intel := slice{cpuTypeX86_64, cpuSubtypeX86All,
		thinMachO(cpuTypeX86_64, superblob(slotBlob{0, directory("intel")}))}
	arm := slice{cpuTypeARM64, cpuSubtypeARM64E | 0x80000000,
		thinMachO(cpuTypeARM64, superblob(slotBlob{0, directory("arm")}))}
	binary.LittleEndian.PutUint32(arm.image[8:], arm.subtype) // as universal writes it
	fat := universal(intel, arm)
	offset, length, err := Slice(bytes.NewReader(fat), int64(len(fat)), HostAppleSilicon)
	if err != nil || length != int64(len(arm.image)) ||
		!bytes.Equal(fat[offset:offset+length], arm.image) {
		t.Errorf("universal: %d %d %v, want the arm64e slice", offset, length, err)
	}
	empty := universal()
	if _, length, err := Slice(bytes.NewReader(empty), int64(len(empty)),
		HostAppleSilicon); err != nil || length >= 0 {
		t.Errorf("no slices: length %d %v, want a negative length", length, err)
	}
	if _, _, err := Slice(bytes.NewReader([]byte("#!/bin/sh\n")), 10,
		HostAppleSilicon); !errors.Is(err, ErrNotMachO) {
		t.Errorf("script: err = %v, want ErrNotMachO", err)
	}
}

// segmentImage is a thin 64-bit Mach-O with one LC_SEGMENT_64 whose sections have names, and
// nsects as given.
func segmentImage(nsects uint32, names ...string) []byte {
	commandSize := segmentCmd64Size + section64Size*len(names)
	header := make([]byte, 32)
	binary.LittleEndian.PutUint32(header[0:], magic64)
	binary.LittleEndian.PutUint32(header[4:], cpuTypeARM64)
	binary.LittleEndian.PutUint32(header[16:], 1)
	binary.LittleEndian.PutUint32(header[20:], uint32(commandSize))
	command := make([]byte, commandSize)
	binary.LittleEndian.PutUint32(command[0:], loadSegment64)
	binary.LittleEndian.PutUint32(command[4:], uint32(commandSize))
	copy(command[8:], "__DATA")
	binary.LittleEndian.PutUint32(command[64:], nsects)
	for index, name := range names {
		copy(command[segmentCmd64Size+index*section64Size:], name)
	}
	return append(header, command...)
}

// TestHasSection finds a section by name among a segment's sections, a 16-byte name with no
// terminator included, and reports none for a section count past the command, a file that is
// not a thin Mach-O, and a load command table past the file.
func TestHasSection(t *testing.T) {
	for name, test := range map[string]struct {
		image []byte
		want  bool
	}{
		"second section":      {segmentImage(2, "__data", "__go_buildinfo"), true},
		"sixteen-byte name":   {segmentImage(1, "__go_buildinfo16"), false},
		"absent":              {segmentImage(2, "__data", "__bss"), false},
		"nsects past the end": {segmentImage(3, "__data", "__go_buildinfo"), false},
		"no segment":          {thinMachO(cpuTypeARM64, nil), false},
		"script":              {[]byte("#!/bin/sh\necho hello there, this is long enough\n"), false},
		"commands past file":  {segmentImage(1, "__go_buildinfo")[:40], false},
	} {
		got, err := HasSection(bytes.NewReader(test.image), int64(len(test.image)), "__go_buildinfo")
		if err != nil || got != test.want {
			t.Errorf("%s: HasSection = %v %v, want %v", name, got, err, test.want)
		}
	}
	if got, err := HasSection(bytes.NewReader(segmentImage(1, "__go_buildinfo16")),
		int64(len(segmentImage(1, "__go_buildinfo16"))), "__go_buildinfo16"); err != nil || !got {
		t.Errorf("a full 16-byte name: %v %v, want found", got, err)
	}
	huge := segmentImage(0)
	binary.LittleEndian.PutUint32(huge[20:], maxLoadCommandBytes+1)
	huge = append(huge, make([]byte, maxLoadCommandBytes+1)...)
	if _, err := HasSection(bytes.NewReader(huge), int64(len(huge)), "x"); !errors.Is(err,
		ErrTooLarge) {
		t.Errorf("a large load command table: err = %v, want ErrTooLarge", err)
	}
}

// sparseFile is a file of size bytes that is zero except for the regions it has, each at its
// offset, so a test can describe a file longer than 4 GiB without writing one.
type sparseFile struct {
	regions map[int64][]byte
	size    int64
}

func (file sparseFile) ReadAt(buffer []byte, offset int64) (int, error) {
	if offset >= file.size {
		return 0, io.EOF
	}
	count := len(buffer)
	if remaining := file.size - offset; int64(count) > remaining {
		count = int(remaining)
	}
	clear(buffer[:count])
	for start, region := range file.regions {
		for index := range region {
			if position := start + int64(index); position >= offset && position < offset+int64(count) {
				buffer[position-offset] = region[index]
			}
		}
	}
	if count < len(buffer) {
		return count, io.EOF
	}
	return count, nil
}

// TestEndsPastFourGiBAreRefused: in a file longer than 4 GiB, a slice or a code signature whose
// end is inside the file and past UINT32_MAX is refused, as fatfile_validate_fatarches and
// load_code_signature compute the end in a uint32_t. The same layout ending at 4 GiB is read.
func TestEndsPastFourGiBAreRefused(t *testing.T) {
	const size = 5 << 30
	directory := codeDirectoryBlob(0x20400, flagAdhoc, 2, "far", "")
	signature := superblob(slotBlob{0, directory})
	image := thinMachO(cpuTypeARM64, signature)
	for name, test := range map[string]struct {
		past int64
		want bool
	}{
		"ending at 4 GiB":   {0, true},
		"ending past 4 GiB": {16, false},
	} {
		sliceStart := math.MaxUint32 - int64(len(image)) + test.past
		// A universal file whose one slice starts at test.start.
		table := make([]byte, 8+20)
		binary.BigEndian.PutUint32(table[0:], magicFat)
		binary.BigEndian.PutUint32(table[4:], 1)
		binary.BigEndian.PutUint32(table[8:], cpuTypeARM64)
		binary.BigEndian.PutUint32(table[12:], cpuSubtypeARM64All)
		binary.BigEndian.PutUint32(table[16:], uint32(sliceStart))
		binary.BigEndian.PutUint32(table[20:], uint32(len(image)))
		fat := sparseFile{regions: map[int64][]byte{0: table, sliceStart: image}, size: size}
		_, length, err := Slice(fat, size, HostAppleSilicon)
		if err != nil || (length >= 0) != test.want {
			t.Errorf("slice %s: length %d %v, want read %v", name, length, err, test.want)
		}

		// A thin file whose LC_CODE_SIGNATURE names a signature that ends as the slice does.
		signatureStart := math.MaxUint32 - int64(len(signature)) + test.past
		header := thinMachO(cpuTypeARM64, signature)[:64]
		binary.LittleEndian.PutUint32(header[32+8:], uint32(signatureStart))
		thin := sparseFile{regions: map[int64][]byte{0: header, signatureStart: signature},
			size: size}
		got, err := Read(thin, size, HostAppleSilicon)
		want := StatusMalformed
		if test.want {
			want = StatusAdhoc
		}
		if err != nil || got.Status != want {
			t.Errorf("signature %s: Read = %+v %v, want read %v", name, got, err, test.want)
		}
	}
}

// TestHasSectionChecksEveryCommand: a match followed by a load command the kernel would refuse
// is no section.
func TestHasSectionChecksEveryCommand(t *testing.T) {
	image := segmentImage(1, "__go_buildinfo")
	// One more command than the table has room for.
	binary.LittleEndian.PutUint32(image[16:], 2)
	if got, err := HasSection(bytes.NewReader(image), int64(len(image)), "__go_buildinfo"); err != nil || got {
		t.Errorf("HasSection = %v %v, want no section", got, err)
	}
}

// TestHasSectionRefusesAShortSegment: a segment command shorter than its structure after the
// section is found is one parse_machfile in xnu-12377.121.6 bsd/kern/mach_loader.c refuses, for
// LC_SEGMENT as for LC_SEGMENT_64, so the image has no section.
func TestHasSectionRefusesAShortSegment(t *testing.T) {
	for _, command := range []uint32{loadSegment64, loadSegment} {
		image := segmentImage(1, "__go_buildinfo")
		short := make([]byte, 8)
		binary.LittleEndian.PutUint32(short[0:], command)
		binary.LittleEndian.PutUint32(short[4:], 8)
		image = append(image, short...)
		binary.LittleEndian.PutUint32(image[16:], 2)
		binary.LittleEndian.PutUint32(image[20:], binary.LittleEndian.Uint32(image[20:])+8)
		if got, err := HasSection(bytes.NewReader(image), int64(len(image)), "__go_buildinfo"); err != nil || got {
			t.Errorf("short command %#x: HasSection = %v %v, want no section", command, got, err)
		}
	}
}

// TestACodeDirectoryCoveringNothingIsMalformed: ubc_cs_blob_add in xnu-12377.121.6
// bsd/kern/ubc_subr.c refuses a signature whose code directory's range, from the scatter
// vector's first page, or 0, to codeLimit rounded up to a page, is empty, so a codeLimit of 0 is
// malformed, and a codeLimit of 1, which rounds up to a page, is not.
func TestACodeDirectoryCoveringNothingIsMalformed(t *testing.T) {
	for limit, want := range map[uint32]Status{0: StatusMalformed, 1: StatusAdhoc} {
		directory := codeDirectoryBlob(0x20400, flagAdhoc, 2, "tool", "")
		binary.BigEndian.PutUint32(directory[32:], limit)
		image := thinMachO(cpuTypeARM64, superblob(slotBlob{slotCodeDirectory, directory}))
		if got, err := read(t, image, HostAppleSilicon); err != nil || got.Status != want {
			t.Errorf("codeLimit %d: Read = %+v %v, want %s", limit, got, err, want)
		}
	}
}

// TestASliceWhoseHeaderDisagreesIsMalformed: exec_mach_imgact in xnu-12377.121.6
// bsd/kern/kern_exec.c refuses a slice whose thin header's CPU type and subtype are not its fat
// entry's, so Read reads it as malformed and Slice returns no image.
func TestASliceWhoseHeaderDisagreesIsMalformed(t *testing.T) {
	image := thinMachO(cpuTypeARM64, superblob(slotBlob{0, codeDirectoryBlob(0x20400, flagAdhoc, 2,
		"tool", "")}))
	file := universal(struct {
		cpuType, subtype uint32
		image            []byte
	}{cpuTypeARM64, cpuSubtypeARM64E, image})
	// The arm64e entry's image says arm64.
	binary.LittleEndian.PutUint32(file[8+20+8:], cpuSubtypeARM64All)
	if got, err := read(t, file, HostAppleSilicon); err != nil || got.Status != StatusMalformed {
		t.Errorf("Read = %+v %v, want malformed", got, err)
	}
	if _, length, err := Slice(bytes.NewReader(file), int64(len(file)), HostAppleSilicon); err != nil ||
		length >= 0 {
		t.Errorf("Slice length %d %v, want a negative length", length, err)
	}
}

// TestAMultilevelCodeDirectoryIsDecidedOnlyWhenTheRebuildCannotMatter: on a 16 KiB kernel, a
// code directory with 4 KiB pages, whole host pages of code slots and codeLimit, is one
// ubc_cs_convert_to_multilevel_hash in xnu-12377.121.6 bsd/kern/ubc_subr.c rebuilds for a
// platform binary from its bytes before hashOffset, and validates again. With its identifier
// after the hashes, the rebuilt directory has new hashes there instead, so the verdict depends on
// whether the binary is a platform binary, which the file does not say, and Read reports
// ErrUndecided. With the identifier before the hashes, or slots that are not whole host pages, or
// on Intel, whose kernel does not rebuild, the verdict is the same either way.
func TestAMultilevelCodeDirectoryIsDecidedOnlyWhenTheRebuildCannotMatter(t *testing.T) {
	build := func(slots uint32, identifierFirst bool) []byte {
		size := hashTypes[2].size
		header := make([]byte, codeDirectoryMinimum)
		identifier := []byte("tool\x00")
		hashOffset, identOffset := len(header), len(header)+int(slots)*size
		if identifierFirst {
			hashOffset, identOffset = len(header)+len(identifier), len(header)
		}
		total := len(header) + len(identifier) + int(slots)*size
		binary.BigEndian.PutUint32(header[0:], csMagicCodeDirectory)
		binary.BigEndian.PutUint32(header[4:], uint32(total))
		binary.BigEndian.PutUint32(header[8:], 0x20400)
		binary.BigEndian.PutUint32(header[12:], flagAdhoc)
		binary.BigEndian.PutUint32(header[16:], uint32(hashOffset))
		binary.BigEndian.PutUint32(header[20:], uint32(identOffset))
		binary.BigEndian.PutUint32(header[28:], slots)
		binary.BigEndian.PutUint32(header[32:], 1<<14) // codeLimit, one host page
		header[36], header[37], header[39] = uint8(size), 2, 12
		directory := make([]byte, total)
		copy(directory, header)
		copy(directory[identOffset:], identifier)
		return directory
	}
	for name, test := range map[string]struct {
		directory []byte
		host      Host
		undecided bool
	}{
		"identifier after the hashes":     {build(4, false), HostAppleSilicon, true},
		"identifier before the hashes":    {build(4, true), HostAppleSilicon, false},
		"slots not whole host pages":      {build(2, false), HostAppleSilicon, false},
		"Intel, whose kernel keeps 4 KiB": {build(4, false), HostIntel, false},
	} {
		image := thinMachO(cpuTypeARM64, superblob(slotBlob{slotCodeDirectory, test.directory}))
		if test.host == HostIntel {
			image = thinMachO(cpuTypeX86_64, superblob(slotBlob{slotCodeDirectory, test.directory}))
		}
		got, err := read(t, image, test.host)
		if test.undecided && (!errors.Is(err, ErrUndecided) || got != (Signature{})) {
			t.Errorf("%s: Read = %+v %v, want ErrUndecided", name, got, err)
		}
		if !test.undecided && (err != nil || got.Status != StatusAdhoc) {
			t.Errorf("%s: Read = %+v %v, want adhoc", name, got, err)
		}
	}
}

// TestSegmentsTheKernelRefusesAreRefused: parse_machfile in xnu-12377.121.6
// bsd/kern/mach_loader.c refuses a segment command of the other width than the image's CPU type,
// even at full size, and one shorter than its structure, so HasSection reports no section after
// such a command and Read reads an image with one as malformed, whatever its signature.
func TestSegmentsTheKernelRefusesAreRefused(t *testing.T) {
	segment := func(command uint32, size int) []byte {
		bytes := make([]byte, size)
		binary.LittleEndian.PutUint32(bytes[0:], command)
		binary.LittleEndian.PutUint32(bytes[4:], uint32(size))
		return bytes
	}
	refused := map[string][]byte{
		"LC_SEGMENT in a 64-bit image": segment(loadSegment, segmentCmdSize),
		"LC_SEGMENT_64 of eight bytes": segment(loadSegment64, 8),
	}
	for name, extra := range refused {
		image := segmentImage(1, "__go_buildinfo")
		image = append(image, extra...)
		binary.LittleEndian.PutUint32(image[16:], 2)
		binary.LittleEndian.PutUint32(image[20:], binary.LittleEndian.Uint32(image[20:])+
			uint32(len(extra)))
		if got, err := HasSection(bytes.NewReader(image), int64(len(image)), "__go_buildinfo"); err != nil || got {
			t.Errorf("%s: HasSection = %v %v, want no section", name, got, err)
		}
	}
	signature := superblob(slotBlob{slotCodeDirectory, codeDirectoryBlob(0x20400, flagAdhoc, 2,
		"tool", "")})
	for name, extra := range map[string][]byte{
		"LC_SEGMENT in a 64-bit image":      segment(loadSegment, segmentCmdSize),
		"LC_SEGMENT_64 of eight bytes":      segment(loadSegment64, 8),
		"a full LC_SEGMENT_64, which is ok": segment(loadSegment64, segmentCmd64Size),
	} {
		const dataOffset = 128
		header := make([]byte, 32)
		binary.LittleEndian.PutUint32(header[0:], magic64)
		binary.LittleEndian.PutUint32(header[4:], cpuTypeARM64)
		binary.LittleEndian.PutUint32(header[12:], 2) // MH_EXECUTE
		binary.LittleEndian.PutUint32(header[16:], 2)
		binary.LittleEndian.PutUint32(header[20:], uint32(linkeditCmdSize+len(extra)))
		command := make([]byte, linkeditCmdSize)
		binary.LittleEndian.PutUint32(command[0:], loadCodeSig)
		binary.LittleEndian.PutUint32(command[4:], linkeditCmdSize)
		binary.LittleEndian.PutUint32(command[8:], dataOffset)
		binary.LittleEndian.PutUint32(command[12:], uint32(len(signature)))
		image := append(append(header, command...), extra...)
		image = append(image, make([]byte, dataOffset-len(image))...)
		image = append(image, signature...)
		want := StatusMalformed
		if name == "a full LC_SEGMENT_64, which is ok" {
			want = StatusAdhoc
		}
		if got, err := read(t, image, HostAppleSilicon); err != nil || got.Status != want {
			t.Errorf("%s: Read = %+v %v, want %s", name, got, err, want)
		}
	}
}

// rangeRecorder records each range served through it.
type rangeRecorder struct {
	file   io.ReaderAt
	ranges [][2]int64
}

func (recorder *rangeRecorder) ReadAt(buffer []byte, offset int64) (int, error) {
	recorder.ranges = append(recorder.ranges, [2]int64{offset, offset + int64(len(buffer))})
	return recorder.file.ReadAt(buffer, offset)
}

// TestReadReadsOnlyTheHeadersAndTheSignature: in a 1 GiB thin file, sparse, whose signature lies
// 512 MiB in, past a gap standing for the code, Read requests only the header and load commands
// and the signature, and HasSection only the header and load commands.
func TestReadReadsOnlyTheHeadersAndTheSignature(t *testing.T) {
	const signatureAt, size = 512 << 20, 1 << 30
	signature := superblob(slotBlob{slotCodeDirectory, codeDirectoryBlob(0x20400, flagAdhoc, 2,
		"tool", "")})
	image := thinMachO(cpuTypeARM64, signature)[:64]
	binary.LittleEndian.PutUint32(image[32+8:], signatureAt)
	headers := [2]int64{0, 32 + linkeditCmdSize}
	recorder := &rangeRecorder{file: sparseFile{regions: map[int64][]byte{0: image,
		signatureAt: signature}, size: size}}
	got, err := Read(recorder, size, HostAppleSilicon)
	if err != nil || got.Status != StatusAdhoc {
		t.Fatalf("Read = %+v %v, want adhoc", got, err)
	}
	allowed := [][2]int64{headers, {signatureAt, signatureAt + int64(len(signature))}}
	inside := func(served [2]int64) bool {
		for _, region := range allowed {
			if served[0] >= region[0] && served[1] <= region[1] {
				return true
			}
		}
		return false
	}
	for _, served := range recorder.ranges {
		if !inside(served) {
			t.Errorf("Read requested %v, outside the headers and the signature", served)
		}
	}
	recorder.ranges = nil
	if _, err := HasSection(recorder, size, "__go_buildinfo"); err != nil {
		t.Fatal(err)
	}
	allowed = allowed[:1]
	for _, served := range recorder.ranges {
		if !inside(served) {
			t.Errorf("HasSection requested %v, outside the header and load commands", served)
		}
	}
}

// TestOnlyTheFirstSignatureCommandsSizeIsChecked: load_code_signature in xnu-12377.121.6
// bsd/kern/mach_loader.c refuses a first LC_CODE_SIGNATURE that is not a linkedit_data_command's
// size, so HasSection reports no section after an eight-byte one. For a later one it finds the
// signature the first added and returns before the size check, so Read reads an image with a
// short second one by its first.
func TestOnlyTheFirstSignatureCommandsSizeIsChecked(t *testing.T) {
	short := make([]byte, 8)
	binary.LittleEndian.PutUint32(short[0:], loadCodeSig)
	binary.LittleEndian.PutUint32(short[4:], 8)
	image := append(segmentImage(1, "__go_buildinfo"), short...)
	binary.LittleEndian.PutUint32(image[16:], 2)
	binary.LittleEndian.PutUint32(image[20:], binary.LittleEndian.Uint32(image[20:])+8)
	if got, err := HasSection(bytes.NewReader(image), int64(len(image)), "__go_buildinfo"); err != nil || got {
		t.Errorf("HasSection = %v %v, want no section", got, err)
	}

	const dataOffset = 128
	signature := superblob(slotBlob{slotCodeDirectory, codeDirectoryBlob(0x20400, flagAdhoc, 2,
		"tool", "")})
	header := make([]byte, 32)
	binary.LittleEndian.PutUint32(header[0:], magic64)
	binary.LittleEndian.PutUint32(header[4:], cpuTypeARM64)
	binary.LittleEndian.PutUint32(header[12:], 2) // MH_EXECUTE
	binary.LittleEndian.PutUint32(header[16:], 2)
	binary.LittleEndian.PutUint32(header[20:], uint32(linkeditCmdSize+len(short)))
	command := make([]byte, linkeditCmdSize)
	binary.LittleEndian.PutUint32(command[0:], loadCodeSig)
	binary.LittleEndian.PutUint32(command[4:], linkeditCmdSize)
	binary.LittleEndian.PutUint32(command[8:], dataOffset)
	binary.LittleEndian.PutUint32(command[12:], uint32(len(signature)))
	thin := append(append(header, command...), short...)
	thin = append(thin, make([]byte, dataOffset-len(thin))...)
	thin = append(thin, signature...)
	if got, err := read(t, thin, HostAppleSilicon); err != nil || got.Status != StatusAdhoc {
		t.Errorf("a short second LC_CODE_SIGNATURE: Read = %+v %v, want adhoc", got, err)
	}
}

// TestATerminatorOnlyScatterIsUndecidedWhenTheRebuildEmptiesIt: a scatter vector that is only
// its terminator, base 1, makes the signed range 4 KiB to 16 KiB, and the multilevel rebuild in
// xnu-12377.121.6 bsd/kern/ubc_subr.c leaves the terminator's base unscaled and measures it in
// 16 KiB pages, an empty range ubc_cs_blob_add refuses. Which the kernel does depends on whether
// the binary is a platform binary, so Read reports ErrUndecided. Base 0 measures the same both
// ways and reads adhoc.
func TestATerminatorOnlyScatterIsUndecidedWhenTheRebuildEmptiesIt(t *testing.T) {
	for base, undecided := range map[uint32]bool{1: true, 0: false} {
		size := hashTypes[2].size
		const scatterAt, identAt, hashOffset = codeDirectoryMinimum, codeDirectoryMinimum + 24,
			codeDirectoryMinimum + 24 + 5
		directory := make([]byte, hashOffset+4*size)
		binary.BigEndian.PutUint32(directory[0:], csMagicCodeDirectory)
		binary.BigEndian.PutUint32(directory[4:], uint32(len(directory)))
		binary.BigEndian.PutUint32(directory[8:], 0x20400)
		binary.BigEndian.PutUint32(directory[12:], flagAdhoc)
		binary.BigEndian.PutUint32(directory[16:], hashOffset)
		binary.BigEndian.PutUint32(directory[20:], identAt)
		binary.BigEndian.PutUint32(directory[28:], 4)
		binary.BigEndian.PutUint32(directory[32:], 1<<14) // codeLimit
		directory[36], directory[37], directory[39] = uint8(size), 2, 12
		binary.BigEndian.PutUint32(directory[44:], scatterAt)
		binary.BigEndian.PutUint32(directory[scatterAt+4:], base) // count 0, the terminator
		copy(directory[identAt:], "tool")
		image := thinMachO(cpuTypeARM64, superblob(slotBlob{slotCodeDirectory, directory}))
		got, err := read(t, image, HostAppleSilicon)
		if undecided && !errors.Is(err, ErrUndecided) {
			t.Errorf("base %d: Read = %+v %v, want ErrUndecided", base, got, err)
		}
		if !undecided && (err != nil || got.Status != StatusAdhoc) {
			t.Errorf("base %d: Read = %+v %v, want adhoc", base, got, err)
		}
	}
}

// TestAScatterVectorOverTheFixedFieldsIsUndecided: ubc_cs_convert_to_multilevel_hash in
// xnu-12377.121.6 bsd/kern/ubc_subr.c scales each scatter entry's count and base in place in the
// rebuilt code directory, so a vector at offset 36, whose first count is the hash size, hash
// type, platform and page size, changes the hash size from 32 to 8 when rebuilt. Whether the
// kernel rebuilds it depends on a platform binary decision the file does not settle, so the
// signature is undecided. The same vector after the fixed fields is decided.
func TestAScatterVectorOverTheFixedFieldsIsUndecided(t *testing.T) {
	build := func(scatterAt uint32) []byte {
		size := hashTypes[2].size
		identAt := uint32(codeDirectoryMinimum)
		if scatterAt >= codeDirectoryMinimum {
			identAt = scatterAt + 2*scatterEntryBytes
		}
		hashOffset := identAt + 5
		directory := make([]byte, int(hashOffset)+4*size)
		binary.BigEndian.PutUint32(directory[0:], csMagicCodeDirectory)
		binary.BigEndian.PutUint32(directory[4:], uint32(len(directory)))
		binary.BigEndian.PutUint32(directory[8:], 0x20400)
		binary.BigEndian.PutUint32(directory[12:], flagAdhoc)
		binary.BigEndian.PutUint32(directory[16:], hashOffset)
		binary.BigEndian.PutUint32(directory[20:], identAt)
		binary.BigEndian.PutUint32(directory[28:], 4)
		binary.BigEndian.PutUint32(directory[32:], 1<<14) // codeLimit, one host page
		directory[36], directory[37], directory[39] = uint8(size), 2, 12
		binary.BigEndian.PutUint32(directory[44:], scatterAt)
		if scatterAt >= codeDirectoryMinimum {
			// The same first count as the fields at 36 make, base 0, then the terminator.
			binary.BigEndian.PutUint32(directory[scatterAt:], binary.BigEndian.Uint32(directory[36:]))
		}
		copy(directory[identAt:], "tool")
		return directory
	}
	got, err := read(t, thinMachO(cpuTypeARM64, superblob(slotBlob{slotCodeDirectory, build(36)})),
		HostAppleSilicon)
	if !errors.Is(err, ErrUndecided) || got != (Signature{}) {
		t.Errorf("scatter at 36: Read = %+v %v, want ErrUndecided", got, err)
	}
	got, err = read(t, thinMachO(cpuTypeARM64, superblob(slotBlob{slotCodeDirectory,
		build(codeDirectoryMinimum)})), HostAppleSilicon)
	if err != nil || got.Status != StatusAdhoc {
		t.Errorf("scatter after the fixed fields: Read = %+v %v, want adhoc", got, err)
	}
}

// TestAStringInTheRewrittenFieldsIsUndecided: ubc_cs_convert_to_multilevel_hash in
// xnu-12377.121.6 bsd/kern/ubc_subr.c writes the rebuilt code directory's length, code slot count
// and page size, and cs_validate_codedirectory accepts an identifier or Team ID at any offset
// inside the code directory. An identifier at offset 7, the low byte of the length, names a
// different identifier once rebuilt, so on a platform binary the kernel reports another
// identifier, and Read reports ErrUndecided. The same holds for a Team ID there.
func TestAStringInTheRewrittenFieldsIsUndecided(t *testing.T) {
	build := func(identAt, teamAt uint32) []byte {
		size := hashTypes[2].size
		hashOffset := uint32(codeDirectoryMinimum + 5)
		directory := make([]byte, int(hashOffset)+4*size)
		binary.BigEndian.PutUint32(directory[0:], csMagicCodeDirectory)
		binary.BigEndian.PutUint32(directory[4:], uint32(len(directory)))
		binary.BigEndian.PutUint32(directory[8:], 0x20400)
		binary.BigEndian.PutUint32(directory[12:], flagAdhoc)
		binary.BigEndian.PutUint32(directory[16:], hashOffset)
		binary.BigEndian.PutUint32(directory[20:], identAt)
		binary.BigEndian.PutUint32(directory[28:], 4)
		binary.BigEndian.PutUint32(directory[32:], 1<<14) // codeLimit, one host page
		directory[36], directory[37], directory[39] = uint8(size), 2, 12
		binary.BigEndian.PutUint32(directory[48:], teamAt)
		copy(directory[codeDirectoryMinimum:], "tool")
		return directory
	}
	for name, directory := range map[string][]byte{
		"identifier at 7": build(7, 0),
		"Team ID at 7":    build(codeDirectoryMinimum, 7),
	} {
		got, err := read(t, thinMachO(cpuTypeARM64, superblob(slotBlob{slotCodeDirectory,
			directory})), HostAppleSilicon)
		if !errors.Is(err, ErrUndecided) || got != (Signature{}) {
			t.Errorf("%s: Read = %+v %v, want ErrUndecided", name, got, err)
		}
	}
	got, err := read(t, thinMachO(cpuTypeARM64, superblob(slotBlob{slotCodeDirectory,
		build(codeDirectoryMinimum, 0)})), HostAppleSilicon)
	if err != nil || got.Status != StatusAdhoc || got.Identifier != "tool" {
		t.Errorf("identifier after the fixed fields: Read = %+v %v, want adhoc tool", got, err)
	}
}

// signedWithCommand is an arm64 ad hoc signed image whose load commands are its LC_CODE_SIGNATURE
// and extra, with the signature after them.
func signedWithCommand(extra []byte) []byte {
	signature := superblob(slotBlob{slotCodeDirectory, codeDirectoryBlob(0x20400, flagAdhoc, 2,
		"tool", "")})
	const dataOffset = 256
	header := make([]byte, 32)
	binary.LittleEndian.PutUint32(header[0:], magic64)
	binary.LittleEndian.PutUint32(header[4:], cpuTypeARM64)
	binary.LittleEndian.PutUint32(header[12:], 2) // MH_EXECUTE
	binary.LittleEndian.PutUint32(header[16:], 2)
	binary.LittleEndian.PutUint32(header[20:], uint32(linkeditCmdSize+len(extra)))
	command := make([]byte, linkeditCmdSize)
	binary.LittleEndian.PutUint32(command[0:], loadCodeSig)
	binary.LittleEndian.PutUint32(command[4:], linkeditCmdSize)
	binary.LittleEndian.PutUint32(command[8:], dataOffset)
	binary.LittleEndian.PutUint32(command[12:], uint32(len(signature)))
	image := append(append(header, command...), extra...)
	image = append(image, make([]byte, dataOffset-len(image))...)
	return append(image, signature...)
}

// TestShortVersionCommandsAreRefused: parse_machfile in xnu-12377.121.6 bsd/kern/mach_loader.c
// refuses an LC_BUILD_VERSION shorter than a build_version_command's 24 bytes, and load_version
// an LC_VERSION_MIN_MACOSX shorter than a version_min_command's 16, so Read reports malformed
// and HasSection no section.
func TestShortVersionCommandsAreRefused(t *testing.T) {
	command := func(kind uint32, size int) []byte {
		out := make([]byte, size)
		binary.LittleEndian.PutUint32(out[0:], kind)
		binary.LittleEndian.PutUint32(out[4:], uint32(size))
		return out
	}
	for name, test := range map[string]struct {
		command []byte
		want    Status
	}{
		"LC_BUILD_VERSION of 8 bytes":       {command(loadBuildVersion, 8), StatusMalformed},
		"LC_BUILD_VERSION of 24 bytes":      {command(loadBuildVersion, 24), StatusAdhoc},
		"LC_VERSION_MIN_MACOSX of 8 bytes":  {command(loadVersionMinMacOS, 8), StatusMalformed},
		"LC_VERSION_MIN_MACOSX of 16 bytes": {command(loadVersionMinMacOS, 16), StatusAdhoc},
	} {
		if got, err := read(t, signedWithCommand(test.command), HostAppleSilicon); err != nil ||
			got.Status != test.want {
			t.Errorf("%s: Read = %+v %v, want %s", name, got, err, test.want)
		}
		image := segmentImage(1, "__go_buildinfo")
		image = append(image, test.command...)
		binary.LittleEndian.PutUint32(image[16:], 2)
		binary.LittleEndian.PutUint32(image[20:], binary.LittleEndian.Uint32(image[20:])+
			uint32(len(test.command)))
		found, err := HasSection(bytes.NewReader(image), int64(len(image)), "__go_buildinfo")
		if err != nil || found != (test.want == StatusAdhoc) {
			t.Errorf("%s: HasSection = %v %v", name, found, err)
		}
	}
}

// TestASecondVersionCommandIsRefused: parse_machfile and load_version in xnu-12377.121.6
// bsd/kern/mach_loader.c refuse a second LC_BUILD_VERSION or LC_VERSION_MIN command, counted
// together, even when both are full size, so Read reports malformed and HasSection no section,
// while one version command is accepted.
func TestASecondVersionCommandIsRefused(t *testing.T) {
	command := func(kind uint32, size int) []byte {
		out := make([]byte, size)
		binary.LittleEndian.PutUint32(out[0:], kind)
		binary.LittleEndian.PutUint32(out[4:], uint32(size))
		return out
	}
	build, minimum := command(loadBuildVersion, 24), command(loadVersionMinMacOS, 16)
	for name, test := range map[string]struct {
		commands [][]byte
		want     Status
	}{
		"LC_BUILD_VERSION alone":                     {[][]byte{build}, StatusAdhoc},
		"LC_BUILD_VERSION and LC_VERSION_MIN":        {[][]byte{build, minimum}, StatusMalformed},
		"two LC_VERSION_MIN_MACOSX":                  {[][]byte{minimum, minimum}, StatusMalformed},
		"LC_VERSION_MIN_MACOSX and LC_BUILD_VERSION": {[][]byte{minimum, build}, StatusMalformed},
	} {
		extra := bytes.Join(test.commands, nil)
		signed := signedWithCommand(extra)
		binary.LittleEndian.PutUint32(signed[16:], uint32(1+len(test.commands)))
		if got, err := read(t, signed, HostAppleSilicon); err != nil || got.Status != test.want {
			t.Errorf("%s: Read = %+v %v, want %s", name, got, err, test.want)
		}
		image := append(segmentImage(1, "__go_buildinfo"), extra...)
		binary.LittleEndian.PutUint32(image[16:], uint32(1+len(test.commands)))
		binary.LittleEndian.PutUint32(image[20:], binary.LittleEndian.Uint32(image[20:])+
			uint32(len(extra)))
		found, err := HasSection(bytes.NewReader(image), int64(len(image)), "__go_buildinfo")
		if err != nil || found != (test.want == StatusAdhoc) {
			t.Errorf("%s: HasSection = %v %v", name, found, err)
		}
	}
}

// TestASegmentPastTheImageIsRefused: load_segment in xnu-12377.121.6 bsd/kern/mach_loader.c
// refuses a segment whose file range ends past the image or overflows, so Read reports malformed
// and HasSection no section, while a segment inside the image, an empty one included, is kept.
func TestASegmentPastTheImageIsRefused(t *testing.T) {
	segment := func(fileOffset, fileSize uint64) []byte {
		out := make([]byte, segmentCmd64Size)
		binary.LittleEndian.PutUint32(out[0:], loadSegment64)
		binary.LittleEndian.PutUint32(out[4:], segmentCmd64Size)
		binary.LittleEndian.PutUint64(out[40:], fileOffset)
		binary.LittleEndian.PutUint64(out[48:], fileSize)
		return out
	}
	for name, test := range map[string]struct {
		segment []byte
		want    Status
	}{
		"inside the image": {segment(0, 256), StatusAdhoc},
		"empty":            {segment(256, 0), StatusAdhoc},
		"past the image":   {segment(0, 1<<20), StatusMalformed},
		"overflowing":      {segment(math.MaxUint64, 2), StatusMalformed},
	} {
		if got, err := read(t, signedWithCommand(test.segment), HostAppleSilicon); err != nil ||
			got.Status != test.want {
			t.Errorf("%s: Read = %+v %v, want %s", name, got, err, test.want)
		}
	}
	image := segmentImage(1, "__go_buildinfo")
	binary.LittleEndian.PutUint64(image[32+48:], uint64(len(image))+1) // filesize
	if found, err := HasSection(bytes.NewReader(image), int64(len(image)), "__go_buildinfo"); err != nil || found {
		t.Errorf("a segment past the image: HasSection = %v %v, want no section", found, err)
	}
}

// thinARM32 builds a 32-bit little-endian CPU_TYPE_ARM executable with an LC_CODE_SIGNATURE for
// signature.
func thinARM32(signature []byte) []byte {
	header := make([]byte, 28)
	binary.LittleEndian.PutUint32(header[0:], magic32)
	binary.LittleEndian.PutUint32(header[4:], 12) // CPU_TYPE_ARM
	binary.LittleEndian.PutUint32(header[8:], 9)  // CPU_SUBTYPE_ARM_V7
	binary.LittleEndian.PutUint32(header[12:], 2) // MH_EXECUTE
	binary.LittleEndian.PutUint32(header[16:], 1)
	binary.LittleEndian.PutUint32(header[20:], linkeditCmdSize)
	command := make([]byte, linkeditCmdSize)
	binary.LittleEndian.PutUint32(command[0:], loadCodeSig)
	binary.LittleEndian.PutUint32(command[4:], linkeditCmdSize)
	binary.LittleEndian.PutUint32(command[8:], 64)
	binary.LittleEndian.PutUint32(command[12:], uint32(len(signature)))
	image := append(header, command...)
	image = append(image, make([]byte, 64-len(image))...)
	return append(image, signature...)
}

// TestA32BitARMImageIsReadWith4KiBPages: a thin CPU_TYPE_ARM image, which neither Mac runs, is
// read as a 32-bit ARM kernel reads it, with 4 KiB pages, though its CPU type differs from
// arm64's only in the CPU_ARCH_ABI64 bit, so a code directory with 16 KiB pages is malformed and
// one with 4 KiB pages is ad hoc.
func TestA32BitARMImageIsReadWith4KiBPages(t *testing.T) {
	for _, host := range []Host{HostAppleSilicon, HostIntel} {
		sixteen := codeDirectoryBlob(0x20400, flagAdhoc, 2, "tool", "")
		sixteen[39] = pageShiftARM64
		binary.BigEndian.PutUint32(sixteen[32:], 2<<14)
		if got, err := read(t, thinARM32(superblob(slotBlob{slotCodeDirectory, sixteen})), host); err != nil ||
			got.Status != StatusMalformed {
			t.Errorf("host %+v, 16 KiB pages: Read = %+v %v, want malformed", host, got, err)
		}
		four := codeDirectoryBlob(0x20400, flagAdhoc, 2, "tool", "")
		if got, err := read(t, thinARM32(superblob(slotBlob{slotCodeDirectory, four})), host); err != nil ||
			got.Status != StatusAdhoc {
			t.Errorf("host %+v, 4 KiB pages: Read = %+v %v, want adhoc", host, got, err)
		}
	}
}

// TestAShortBlobInASlotTheKernelDropsIsAccepted: cs_validate_blob in xnu-12377.121.6
// bsd/kern/ubc_subr.c checks a blob's length against the bytes after its offset, not against
// its header's size, and the rebuilt superblob leaves out the requirements slot, so a
// requirements blob claiming 4 bytes, with 8 after its offset, leaves the signature ad hoc.
func TestAShortBlobInASlotTheKernelDropsIsAccepted(t *testing.T) {
	adhoc := codeDirectoryBlob(0x20400, flagAdhoc, 2, "tool", "")
	short := make([]byte, 8)
	binary.BigEndian.PutUint32(short[0:], 0xfade0c01) // CSMAGIC_REQUIREMENTS
	binary.BigEndian.PutUint32(short[4:], 4)
	got, err := read(t, thinMachO(cpuTypeARM64, superblob(slotBlob{slotCodeDirectory, adhoc},
		slotBlob{2, short})), HostAppleSilicon)
	if err != nil || got.Status != StatusAdhoc || got.CDHash != cdHashOf(adhoc) {
		t.Errorf("short requirements blob: Read = %+v %v, want adhoc with its CDHash", got, err)
	}
}

// TestAShortSignatureSlotEntryTheKernelDropsIsAccepted: csblob_find_blob_bytes in
// xnu-12377.121.6 bsd/kern/ubc_subr.c keeps only the signature slot's first entry with the
// wrapper's magic when the superblob is rebuilt, so a short entry there with another magic, or a
// short wrapper after that first one, leaves the signature ad hoc. A short first wrapper is
// still malformed.
func TestAShortSignatureSlotEntryTheKernelDropsIsAccepted(t *testing.T) {
	adhoc := codeDirectoryBlob(0x20400, flagAdhoc, 2, "tool", "")
	short := func(magic uint32) []byte {
		blob := make([]byte, 8)
		binary.BigEndian.PutUint32(blob[0:], magic)
		binary.BigEndian.PutUint32(blob[4:], 4)
		return blob
	}
	empty := make([]byte, 8)
	binary.BigEndian.PutUint32(empty[0:], csMagicBlobWrapper)
	binary.BigEndian.PutUint32(empty[4:], 8)
	for name, test := range map[string]struct {
		blobs []slotBlob
		want  Status
	}{
		"another magic":             {[]slotBlob{{slotSignature, short(0xfade0c01)}}, StatusAdhoc},
		"a wrapper after a wrapper": {[]slotBlob{{slotSignature, empty}, {slotSignature, short(csMagicBlobWrapper)}}, StatusAdhoc},
		"a short first wrapper":     {[]slotBlob{{slotSignature, short(csMagicBlobWrapper)}}, StatusMalformed},
	} {
		blobs := append([]slotBlob{{slotCodeDirectory, adhoc}}, test.blobs...)
		got, err := read(t, thinMachO(cpuTypeARM64, superblob(blobs...)), HostAppleSilicon)
		if err != nil || got.Status != test.want {
			t.Errorf("%s: Read = %+v %v, want %s", name, got, err, test.want)
		}
	}
}

// TestAConstraintFailureOnBothPathsIsMalformed: ubc_cs_convert_to_multilevel_hash in
// xnu-12377.121.6 bsd/kern/ubc_subr.c copies the bytes before hashOffset, the special slots
// included, and validate_auxiliary_signed_blobs runs after it, so a launch constraint whose hash
// differs from its slot's is refused whether or not the kernel rebuilds the code directory, and
// Read reports malformed rather than ErrUndecided. With the hash matching, the identifier after
// the hashes leaves the verdict undecided, and so does a scatter vector over the constraint slot,
// which the rebuild rewrites.
func TestAConstraintFailureOnBothPathsIsMalformed(t *testing.T) {
	constraint := make([]byte, 16)
	binary.BigEndian.PutUint32(constraint[0:], 0xfade8181)
	binary.BigEndian.PutUint32(constraint[4:], uint32(len(constraint)))
	build := func(slotHash []byte, scattered bool) []byte {
		const special, slots = 8, 4
		size := hashTypes[2].size
		hashOffset := codeDirectoryMinimum + special*size
		identOffset := hashOffset + slots*size
		directory := make([]byte, identOffset+len("tool\x00"))
		binary.BigEndian.PutUint32(directory[0:], csMagicCodeDirectory)
		binary.BigEndian.PutUint32(directory[4:], uint32(len(directory)))
		binary.BigEndian.PutUint32(directory[8:], 0x20400)
		binary.BigEndian.PutUint32(directory[12:], flagAdhoc)
		binary.BigEndian.PutUint32(directory[16:], uint32(hashOffset))
		binary.BigEndian.PutUint32(directory[20:], uint32(identOffset))
		binary.BigEndian.PutUint32(directory[24:], special)
		binary.BigEndian.PutUint32(directory[28:], slots)
		binary.BigEndian.PutUint32(directory[32:], 1<<14) // codeLimit, one host page
		directory[36], directory[37], directory[39] = uint8(size), 2, 12
		copy(directory[hashOffset-8*size:], slotHash) // slot 8, the first special slot
		if scattered {
			binary.BigEndian.PutUint32(directory[44:], uint32(hashOffset-8*size))
		}
		copy(directory[identOffset:], "tool\x00")
		return directory
	}
	right := sha256.Sum256(constraint)
	wrong := sha256.Sum256([]byte("other"))
	signed := func(slotHash []byte, scattered bool) []byte {
		return thinMachO(cpuTypeARM64, superblob(slotBlob{slotCodeDirectory,
			build(slotHash, scattered)}, slotBlob{8, constraint}))
	}
	if got, err := read(t, signed(wrong[:], false), HostAppleSilicon); err != nil ||
		got.Status != StatusMalformed {
		t.Errorf("another hash: Read = %+v %v, want malformed", got, err)
	}
	if got, err := read(t, signed(right[:], false), HostAppleSilicon); !errors.Is(err, ErrUndecided) {
		t.Errorf("its hash: Read = %+v %v, want ErrUndecided", got, err)
	}
	// One scatter entry of four pages from page 0, then the terminator, in the slot's bytes.
	scatter := make([]byte, 32)
	binary.BigEndian.PutUint32(scatter[0:], 4)
	if got, err := read(t, signed(scatter, true), HostAppleSilicon); !errors.Is(err, ErrUndecided) {
		t.Errorf("a scatter vector over the slot: Read = %+v %v, want ErrUndecided", got, err)
	}
}

// TestLargeConstraintsAreNotRead: the constraint blobs, each hashed in full, are bounded
// together by maxConstraintBytes, so one past it is ErrTooLarge before it is hashed.
func TestLargeConstraintsAreNotRead(t *testing.T) {
	constraint := make([]byte, maxConstraintBytes+8)
	binary.BigEndian.PutUint32(constraint[0:], 0xfade8181)
	binary.BigEndian.PutUint32(constraint[4:], uint32(len(constraint)))
	hash := sha256.Sum256(constraint)
	adhoc := withSpecialSlots(codeDirectoryBlob(0x20400, flagAdhoc, 2, "tool", ""), 8, 8, hash[:])
	got, err := read(t, thinMachO(cpuTypeARM64, superblob(slotBlob{slotCodeDirectory, adhoc},
		slotBlob{8, constraint})), HostAppleSilicon)
	if !errors.Is(err, ErrTooLarge) {
		t.Errorf("Read = %+v %v, want ErrTooLarge", got, err)
	}
}

// multilevelDirectory describes an ad hoc code directory with SHA-256 hashes, 4 KiB pages and
// codeLimit, which Read reads on the multilevel rebuild path of xnu-12377.121.6 on Apple silicon
// when its code slots and codeLimit are whole 16 KiB pages.
type multilevelDirectory struct {
	version, special, slots, codeLimit, scatterOffset uint32
	hashOffset, identOffset, teamOffset               int
	identifier, team                                  string
	bytes                                             map[int][]byte // more bytes, by offset
}

func (spec multilevelDirectory) build() []byte {
	size := hashTypes[2].size
	length := max(spec.hashOffset+int(spec.slots)*size, spec.identOffset+len(spec.identifier)+1,
		spec.teamOffset+len(spec.team)+1)
	directory := make([]byte, length)
	binary.BigEndian.PutUint32(directory[0:], csMagicCodeDirectory)
	binary.BigEndian.PutUint32(directory[4:], uint32(length))
	binary.BigEndian.PutUint32(directory[8:], spec.version)
	binary.BigEndian.PutUint32(directory[12:], flagAdhoc)
	binary.BigEndian.PutUint32(directory[16:], uint32(spec.hashOffset))
	binary.BigEndian.PutUint32(directory[20:], uint32(spec.identOffset))
	binary.BigEndian.PutUint32(directory[24:], spec.special)
	binary.BigEndian.PutUint32(directory[28:], spec.slots)
	binary.BigEndian.PutUint32(directory[32:], spec.codeLimit)
	directory[36], directory[37], directory[39] = uint8(size), 2, 12
	binary.BigEndian.PutUint32(directory[44:], spec.scatterOffset)
	binary.BigEndian.PutUint32(directory[48:], uint32(spec.teamOffset))
	copy(directory[spec.identOffset:], spec.identifier+"\x00")
	if spec.teamOffset != 0 {
		copy(directory[spec.teamOffset:], spec.team+"\x00")
	}
	for offset, content := range spec.bytes {
		copy(directory[offset:], content)
	}
	return directory
}

// TestTheMultilevelRebuildIsModeledByTheBytesItWrites: ubc_cs_convert_to_multilevel_hash in
// xnu-12377.121.6 bsd/kern/ubc_subr.c copies the code directory's bytes before hashOffset, writes
// length, nCodeSlots and pageSize, all before byte 40, and then scales each scatter entry before
// the terminator in place. cs_validate_codedirectory and validate_auxiliary_signed_blobs run on
// the result. So a string or constraint slot in the 4 bytes of padding at 108 reads the same
// either way, as does a scatter vector that is only its terminator, and Read decides them. A
// scatter vector at 24 has nSpecialSlots and nCodeSlots as its first count and base, which the
// rebuild scales, so the rebuilt directory checks other special slots and signs another range,
// and Read reports ErrUndecided where the original alone is malformed.
func TestTheMultilevelRebuildIsModeledByTheBytesItWrites(t *testing.T) {
	constraint := make([]byte, 16)
	binary.BigEndian.PutUint32(constraint[0:], 0xfade8181)
	binary.BigEndian.PutUint32(constraint[4:], uint32(len(constraint)))
	other := sha256.Sum256([]byte("other"))
	tests := map[string]struct {
		directory  multilevelDirectory
		constraint bool
		status     Status
		identifier string
		undecided  bool
	}{
		"identifier at 108": {directory: multilevelDirectory{version: 0x20400, slots: 4,
			codeLimit: 1 << 14, hashOffset: 116, identOffset: 108, identifier: "too"},
			status: StatusAdhoc, identifier: "too"},
		"Team ID at 108": {directory: multilevelDirectory{version: 0x20400, slots: 4,
			codeLimit: 1 << 14, hashOffset: 120, identOffset: 112, teamOffset: 108,
			identifier: "too", team: "abc"}, status: StatusAdhoc, identifier: "too"},
		// Slot 8 at 108 holds another hash, and the identifier after the hashes leaves the
		// rest undecided.
		"constraint slot at 108": {directory: multilevelDirectory{version: 0x20400, special: 8,
			slots: 4, codeLimit: 1 << 14, hashOffset: 108 + 8*32, identOffset: 108 + 12*32,
			identifier: "tool", bytes: map[int][]byte{108: other[:]}}, constraint: true,
			status: StatusMalformed},
		// The rebuild scales nSpecialSlots from 12 to 3, so slot 8, not zeros and with no blob,
		// is checked only without it.
		"scatter at 24 over the special slot count": {directory: multilevelDirectory{
			version: 0x20100, special: 12, slots: 4, codeLimit: 1 << 15, scatterOffset: 24,
			hashOffset: 512, identOffset: 112, identifier: "tool",
			bytes: map[int][]byte{512 - 8*32: {1}}}, undecided: true},
		// The range from page 4 to codeLimit is empty, and the rebuild scales the base, which
		// is nCodeSlots, twice, to 0.
		"scatter at 24 over the code slot count": {directory: multilevelDirectory{
			version: 0x20100, special: 4, slots: 4, codeLimit: 1 << 14, scatterOffset: 24,
			hashOffset: 256, identOffset: 112, identifier: "tool"}, undecided: true},
		// The terminator at 120 is inside the identifier, its NUL and the zeros after it.
		"terminator-only scatter inside the identifier": {directory: multilevelDirectory{
			version: 0x20400, slots: 4, codeLimit: 1 << 14, scatterOffset: 120, hashOffset: 160,
			identOffset: 112, identifier: "abcdefgh"}, status: StatusAdhoc, identifier: "abcdefgh"},
		// Slot 8, from 128 to 160, is not zeros and has no blob, and the terminator at 140 is
		// inside it.
		"terminator-only scatter inside a constraint slot": {directory: multilevelDirectory{
			version: 0x20400, special: 8, slots: 4, codeLimit: 1 << 14, scatterOffset: 140,
			hashOffset: 384, identOffset: 112, identifier: "abcdefgh",
			bytes: map[int][]byte{128: bytes.Repeat([]byte{0xaa}, 12)}}, status: StatusMalformed},
	}
	for name, test := range tests {
		blobs := []slotBlob{{slotCodeDirectory, test.directory.build()}}
		if test.constraint {
			blobs = append(blobs, slotBlob{8, constraint})
		}
		got, err := read(t, thinMachO(cpuTypeARM64, superblob(blobs...)), HostAppleSilicon)
		if test.undecided {
			if !errors.Is(err, ErrUndecided) || got != (Signature{}) {
				t.Errorf("%s: Read = %+v %v, want ErrUndecided", name, got, err)
			}
			continue
		}
		if err != nil || got.Status != test.status || got.Identifier != test.identifier {
			t.Errorf("%s: Read = %+v %v, want %s %q", name, got, err, test.status, test.identifier)
		}
	}
}

// TestAnEmptyRangeTheRebuildCouldFillIsUndecided: ubc_cs_blob_add in xnu-12377.121.6
// bsd/kern/ubc_subr.c checks the signed range after setup_multilevel_hashing, from the rebuilt
// directory's codeLimit and first scatter base, and ubc_cs_convert_to_multilevel_hash writes new
// hashes from hashOffset. Where codeLimit or the first scatter base lies at or after hashOffset,
// the rebuilt range is not known, so an original range that is empty is malformed only without
// the rebuild, and Read reports ErrUndecided. Where both lie before hashOffset, the rebuilt range
// is empty too and the signature is malformed. Where the rebuilt directory, hashOffset and one
// hash for each 16 KiB of code slots, is under 112 bytes, cs_validate_codedirectory refuses it,
// so the signature is malformed with the rebuild too.
func TestAnEmptyRangeTheRebuildCouldFillIsUndecided(t *testing.T) {
	base := []byte{0x00, 0x0f, 0xff, 0xff} // pages from 0xfffff000, past codeLimit
	tests := map[string]struct {
		directory multilevelDirectory
		undecided bool
	}{
		// codeLimit 0, at 32 to 36, is the first hash's bytes once rebuilt, in a rebuilt
		// directory of 32 + 4 * 32 = 160 bytes.
		"codeLimit after hashOffset": {directory: multilevelDirectory{version: 0x20400,
			slots: 16, hashOffset: 32, identOffset: 112, identifier: "tool"}, undecided: true},
		// The same with 4 code slots: the rebuilt directory is 32 + 1 * 32 = 64 bytes.
		"rebuilt directory too short": {directory: multilevelDirectory{version: 0x20400,
			slots: 4, hashOffset: 32, identOffset: 112, identifier: "tool"}},
		// The terminator's base, at 124 to 128, is the first hash's bytes once rebuilt.
		"scatter base after hashOffset": {directory: multilevelDirectory{version: 0x20400,
			slots: 4, codeLimit: 0xffffc000, scatterOffset: 120, hashOffset: 124,
			identOffset: 112, identifier: "tool", bytes: map[int][]byte{124: base}},
			undecided: true},
		// The same base before hashOffset: the rebuild keeps it, and its range is empty too.
		"scatter base before hashOffset": {directory: multilevelDirectory{version: 0x20400,
			slots: 4, codeLimit: 0xffffc000, scatterOffset: 120, hashOffset: 128,
			identOffset: 112, identifier: "tool", bytes: map[int][]byte{124: base}}},
	}
	for name, test := range tests {
		image := thinMachO(cpuTypeARM64, superblob(slotBlob{slotCodeDirectory,
			test.directory.build()}))
		got, err := read(t, image, HostAppleSilicon)
		if test.undecided && (!errors.Is(err, ErrUndecided) || got != (Signature{})) {
			t.Errorf("%s: Read = %+v %v, want ErrUndecided", name, got, err)
		}
		if !test.undecided && (err != nil || got.Status != StatusMalformed) {
			t.Errorf("%s: Read = %+v %v, want malformed", name, got, err)
		}
	}
}

// TestATerminatorOnlyScatterInTheFixedFieldsIsDecided: ubc_cs_convert_to_multilevel_hash in
// xnu-12377.121.6 bsd/kern/ubc_subr.c writes only bytes 4 to 7, 28 to 31 and 39 before it walks
// the scatter vector, and stops at a zero count, so a vector at 40 whose first count, spare2, is
// zero scales nothing and the rebuilt directory measures its base, the scatter offset 40, in
// 16 KiB pages. With codeLimit 16 KiB both ranges are empty and the signature is malformed, with
// 1 MiB both cover it and it is adhoc. A vector at 40 with a count to scale stays undecided.
func TestATerminatorOnlyScatterInTheFixedFieldsIsDecided(t *testing.T) {
	tests := map[string]struct {
		directory multilevelDirectory
		status    Status
		undecided bool
	}{
		"terminator only, empty both ways": {directory: multilevelDirectory{version: 0x20400,
			slots: 4, codeLimit: 1 << 14, scatterOffset: 40, hashOffset: 128, identOffset: 112,
			identifier: "a"}, status: StatusMalformed},
		"terminator only, covered both ways": {directory: multilevelDirectory{version: 0x20400,
			slots: 4, codeLimit: 1 << 20, scatterOffset: 40, hashOffset: 128, identOffset: 112,
			identifier: "a"}, status: StatusAdhoc},
		"a count to scale": {directory: multilevelDirectory{version: 0x20400, slots: 4,
			codeLimit: 1 << 20, scatterOffset: 40, hashOffset: 128, identOffset: 112,
			identifier: "a", bytes: map[int][]byte{40: {0, 0, 0, 4}}}, undecided: true},
	}
	for name, test := range tests {
		image := thinMachO(cpuTypeARM64, superblob(slotBlob{slotCodeDirectory,
			test.directory.build()}))
		got, err := read(t, image, HostAppleSilicon)
		if test.undecided {
			if !errors.Is(err, ErrUndecided) || got != (Signature{}) {
				t.Errorf("%s: Read = %+v %v, want ErrUndecided", name, got, err)
			}
			continue
		}
		if err != nil || got.Status != test.status {
			t.Errorf("%s: Read = %+v %v, want %s", name, got, err, test.status)
		}
		if test.status == StatusAdhoc && (got.Identifier != "a" || got.CDHash == "") {
			t.Errorf("%s: Read = %+v, want identifier a and a CDHash", name, got)
		}
	}
}

// TestHasSectionChecksTheFirstSignaturesRange: load_code_signature in xnu-12377.121.6
// bsd/kern/mach_loader.c refuses a first LC_CODE_SIGNATURE whose data ends past the image, as
// Read does, so HasSection reports no section in that image, and finds one when the range fits.
func TestHasSectionChecksTheFirstSignaturesRange(t *testing.T) {
	withSignature := func(dataOffset, dataSize uint32) []byte {
		command := make([]byte, linkeditCmdSize)
		binary.LittleEndian.PutUint32(command[0:], loadCodeSig)
		binary.LittleEndian.PutUint32(command[4:], linkeditCmdSize)
		binary.LittleEndian.PutUint32(command[8:], dataOffset)
		binary.LittleEndian.PutUint32(command[12:], dataSize)
		image := append(segmentImage(1, "__go_buildinfo"), command...)
		binary.LittleEndian.PutUint32(image[16:], 2)
		binary.LittleEndian.PutUint32(image[20:],
			binary.LittleEndian.Uint32(image[20:])+linkeditCmdSize)
		return image
	}
	for name, test := range map[string]struct {
		dataOffset, dataSize uint32
		want                 bool
	}{
		"inside the image":      {0, 16, true},
		"past the image":        {16, 1 << 20, false},
		"an end that overflows": {0xffffff00, 0x200, false},
	} {
		image := withSignature(test.dataOffset, test.dataSize)
		got, err := HasSection(bytes.NewReader(image), int64(len(image)), "__go_buildinfo")
		if err != nil || got != test.want {
			t.Errorf("%s: HasSection = %v %v, want %v", name, got, err, test.want)
		}
	}
}

// TestAConstraintSlotBeforeTheScatterVectorIsKept: ubc_cs_convert_to_multilevel_hash in
// xnu-12377.121.6 bsd/kern/ubc_subr.c walks the scatter vector forward from scatterOffset, so it
// writes nothing before it, even when the vector runs to or past hashOffset. A constraint slot
// before the vector that is not zeros and has no blob fails validate_auxiliary_signed_blobs on
// both paths, and Read reports malformed rather than ErrUndecided.
func TestAConstraintSlotBeforeTheScatterVectorIsKept(t *testing.T) {
	// Slot 8, from 144 to 176, with another hash and no blob, and the identifier before it.
	for name, scatterOffset := range map[string]uint32{
		"terminator crossing hashOffset": 390,
		"vector at hashOffset":           400,
	} {
		directory := multilevelDirectory{version: 0x20400, special: 8, slots: 4,
			codeLimit: 1 << 14, scatterOffset: scatterOffset, hashOffset: 400, identOffset: 112,
			identifier: "a", bytes: map[int][]byte{150: {0xaa}}}
		got, err := read(t, thinMachO(cpuTypeARM64, superblob(slotBlob{slotCodeDirectory,
			directory.build()})), HostAppleSilicon)
		if err != nil || got.Status != StatusMalformed {
			t.Errorf("%s: Read = %+v %v, want malformed", name, got, err)
		}
	}
}

// TestOnlyAScatterEntrysCountAndBaseAreRewritten: ubc_cs_convert_to_multilevel_hash in
// xnu-12377.121.6 bsd/kern/ubc_subr.c scales each scatter entry's count and base, its first 8
// bytes, and leaves its targetOffset and spare as they are. An identifier in an entry's
// targetOffset reads the same once rebuilt, so Read reports it. One that starts in the entry's
// base can change, so Read reports ErrUndecided.
func TestOnlyAScatterEntrysCountAndBaseAreRewritten(t *testing.T) {
	// One entry of four 4 KiB pages from page 0, at 120 to 144, then the terminator at 144.
	entry := map[int][]byte{120: {0, 0, 0, 4}}
	inTarget := multilevelDirectory{version: 0x20400, slots: 4, codeLimit: 1 << 14,
		scatterOffset: 120, hashOffset: 176, identOffset: 128, identifier: "abcdefg",
		bytes: entry}
	got, err := read(t, thinMachO(cpuTypeARM64, superblob(slotBlob{slotCodeDirectory,
		inTarget.build()})), HostAppleSilicon)
	if err != nil || got.Status != StatusAdhoc || got.Identifier != "abcdefg" {
		t.Errorf("identifier in targetOffset: Read = %+v %v, want adhoc abcdefg", got, err)
	}
	inBase := inTarget
	inBase.identOffset, inBase.identifier = 126, ""
	got, err = read(t, thinMachO(cpuTypeARM64, superblob(slotBlob{slotCodeDirectory,
		inBase.build()})), HostAppleSilicon)
	if !errors.Is(err, ErrUndecided) || got != (Signature{}) {
		t.Errorf("identifier in base: Read = %+v %v, want ErrUndecided", got, err)
	}
}

// TestASignatureCommandPastTheCountIsMalformed: the kernel reads as many load commands as the
// header counts, and codesign reads on to the end of the bytes the header gives them, so an
// LC_CODE_SIGNATURE there, behind any commands codesign can step over, is one codesign finds and
// the kernel does not. Read reads that image as malformed and HasSection finds no section in it.
// Bytes codesign cannot step over end its search, so the image has no signature for either.
func TestASignatureCommandPastTheCountIsMalformed(t *testing.T) {
	command := func(kind, size uint32) []byte {
		bytes := make([]byte, max(size, 8))
		binary.LittleEndian.PutUint32(bytes[0:], kind)
		binary.LittleEndian.PutUint32(bytes[4:], size)
		return bytes
	}
	signature := command(loadCodeSig, linkeditCmdSize)
	other := command(0x7f, 8)
	join := func(parts ...[]byte) []byte { return bytes.Join(parts, nil) }
	for name, test := range map[string]struct {
		rest []byte
		want Status
	}{
		"nothing":                            {nil, StatusUnsigned},
		"a signature":                        {signature, StatusMalformed},
		"a signature behind another":         {join(other, signature), StatusMalformed},
		"another command only":               {other, StatusUnsigned},
		"a signature behind a short command": {join([]byte{0, 0, 0, 0, 4, 0, 0, 0, 8, 0, 0, 0}, signature), StatusMalformed},
		"zero padding":                       {make([]byte, 64), StatusUnsigned},
		"a signature behind zeros":           {join(make([]byte, 8), signature), StatusUnsigned},
		"a command past the table":           {command(loadCodeSig, 64)[:16], StatusUnsigned},
		"fewer bytes than a command is":      {signature[:4], StatusUnsigned},
	} {
		image := append(segmentImage(1, "__go_buildinfo"), test.rest...)
		binary.LittleEndian.PutUint32(image[4:], cpuTypeARM64)
		binary.LittleEndian.PutUint32(image[20:], uint32(len(image)-32))
		if got, err := read(t, image, HostAppleSilicon); err != nil || got.Status != test.want {
			t.Errorf("%s: Read = %+v %v, want %s", name, got, err, test.want)
		}
		has, err := HasSection(bytes.NewReader(image), int64(len(image)), "__go_buildinfo")
		if err != nil || has != (test.want == StatusUnsigned) {
			t.Errorf("%s: HasSection = %v %v", name, has, err)
		}
	}
	// Bytes past the ones the header gives the commands are not commands to either.
	image := append(segmentImage(1, "__go_buildinfo"), signature...)
	binary.LittleEndian.PutUint32(image[4:], cpuTypeARM64)
	if got, err := read(t, image, HostAppleSilicon); err != nil || got.Status != StatusUnsigned {
		t.Errorf("past the load commands: Read = %+v %v, want unsigned", got, err)
	}
	// The kernel reads the signature the count includes, and so does codesign, which takes the first.
	signed := thinMachO(cpuTypeARM64, superblob(slotBlob{slotCodeDirectory,
		codeDirectoryBlob(0x20400, flagAdhoc, 2, "tool", "")}))
	copy(signed[48:], signature)
	binary.LittleEndian.PutUint32(signed[20:], 2*linkeditCmdSize)
	if got, err := read(t, signed, HostAppleSilicon); err != nil || got.Status != StatusAdhoc {
		t.Errorf("a second signature past the count: Read = %+v %v, want adhoc", got, err)
	}
}
