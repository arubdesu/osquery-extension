package machosig

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"runtime"
	"testing"
)

// codeDirectoryBlob builds a code directory of the given version, flags and hash type, with an
// identifier, an optional Team ID and two code slots.
func codeDirectoryBlob(version, flags uint32, hashType uint8, identifier, team string) []byte {
	size := hashTypes[hashType].size
	header := make([]byte, 88)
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
		body = append(body, slice.image...)
	}
	return append(header, body...)
}

func cdHashOf(directory []byte) string {
	sum := sha256.Sum256(directory)
	return hex.EncodeToString(sum[:cdHashLength])
}

func read(t *testing.T, data []byte, goarch string) (Signature, error) {
	t.Helper()
	return Read(bytes.NewReader(data), int64(len(data)), goarch)
}

// TestReadStatuses reads each kind of signature from a thin Mach-O: no signature, ad hoc, linker
// signed, and certificate with its Team ID, and reports a CDHash only for a signed file.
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
		"certificate": {thinMachO(cpuTypeARM64, superblob(slotBlob{slotCodeDirectory, developer},
			slotBlob{slotSignature, cmsBlob(64)})), Signature{Status: StatusCertificate,
			CDHash: cdHashOf(developer), Identifier: "com.example.tool", TeamID: "ABCDE12345"}},
		"no CMS and not ad hoc": {thinMachO(cpuTypeARM64, superblob(
			slotBlob{slotCodeDirectory, developer})), Signature{Status: StatusMalformed}},
	} {
		got, err := read(t, test.image, "arm64")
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
		slotBlob{slotAlternateFirst, alternate})), "arm64")
	if err != nil || got.CDHash != cdHashOf(alternate) {
		t.Errorf("Read = %+v %v, want the SHA-256 code directory's CDHash %s", got, err,
			cdHashOf(alternate))
	}
	got, err = read(t, thinMachO(cpuTypeARM64, superblob(slotBlob{slotCodeDirectory, alternate},
		slotBlob{slotAlternateFirst, alternate})), "arm64")
	if err != nil || got.Status != StatusMalformed {
		t.Errorf("repeated hash type: Read = %+v %v, want malformed", got, err)
	}
	got, err = read(t, thinMachO(cpuTypeARM64, superblob(slotBlob{slotAlternateFirst, alternate})),
		"arm64")
	if err != nil || got.Status != StatusMalformed {
		t.Errorf("no primary code directory: Read = %+v %v, want malformed", got, err)
	}
}

// TestReadChoosesTheSliceThisComputerRuns reads arm64 before arm64e and x86_64 on arm64, x86_64
// on amd64, and reports a universal file with no slice for the architecture.
func TestReadChoosesTheSliceThisComputerRuns(t *testing.T) {
	arm := codeDirectoryBlob(0x20400, flagAdhoc, 2, "arm", "")
	armE := codeDirectoryBlob(0x20400, flagAdhoc, 2, "arm64e", "")
	intel := codeDirectoryBlob(0x20400, flagAdhoc, 2, "intel", "")
	type slice = struct {
		cpuType, subtype uint32
		image            []byte
	}
	file := universal(
		slice{cpuTypeX86_64, cpuSubtypeX86All, thinMachO(cpuTypeX86_64, superblob(slotBlob{0, intel}))},
		slice{cpuTypeARM64, cpuSubtypeARM64E, thinMachO(cpuTypeARM64, superblob(slotBlob{0, armE}))},
		slice{cpuTypeARM64, 0, thinMachO(cpuTypeARM64, superblob(slotBlob{0, arm}))},
	)
	for goarch, want := range map[string]string{"arm64": "arm", "amd64": "intel"} {
		if got, err := read(t, file, goarch); err != nil || got.Identifier != want {
			t.Errorf("%s: Read = %+v %v, want the %s slice", goarch, got, err, want)
		}
	}
	intelOnly := universal(slice{cpuTypeX86_64, cpuSubtypeX86All,
		thinMachO(cpuTypeX86_64, superblob(slotBlob{0, intel}))})
	if got, err := read(t, intelOnly, "arm64"); err != nil || got.Identifier != "intel" {
		t.Errorf("x86_64 only on arm64: Read = %+v %v, want the x86_64 slice", got, err)
	}
	armOnly := universal(slice{cpuTypeARM64, 0, thinMachO(cpuTypeARM64, superblob(slotBlob{0, arm}))})
	if _, err := read(t, armOnly, "amd64"); !errors.Is(err, ErrNoSlice) {
		t.Errorf("arm64 only on amd64: err = %v, want ErrNoSlice", err)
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
		if _, err := read(t, data, "arm64"); !errors.Is(err, ErrNotMachO) {
			t.Errorf("%s: err = %v, want ErrNotMachO", name, err)
		}
	}
	if !IsMachO(thinMachO(cpuTypeARM64, nil)) || IsMachO([]byte("#!/b")) {
		t.Error("IsMachO misclassified a Mach-O header or a script")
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
	identifier := bytes.IndexByte(unterminated[88:], 0)
	for index := 88 + identifier; index < len(unterminated); index++ {
		unterminated[index] = 'x'
	}
	cases := map[string][]byte{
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
		got, err := read(t, image, "arm64")
		if err != nil || got != (Signature{Status: StatusMalformed}) {
			t.Errorf("%s: Read = %+v %v, want malformed", name, got, err)
		}
	}
}

// TestReadBoundsWhatItReads: a load command table, a superblob index or a string past the bounds
// is refused or not returned, and a crafted file at the bounds allocates no more than the bound.
func TestReadBoundsWhatItReads(t *testing.T) {
	long := string(bytes.Repeat([]byte("a"), maxStringBytes+1))
	got, err := read(t, thinMachO(cpuTypeARM64, superblob(slotBlob{slotCodeDirectory,
		codeDirectoryBlob(0x20400, flagAdhoc, 2, long, "")})), "arm64")
	if err != nil || got.Identifier != "" || !got.IdentifierTooLong || got.CDHash == "" {
		t.Errorf("long identifier: Read = %+v %v, want no identifier and IdentifierTooLong", got, err)
	}

	blobs := make([]slotBlob, maxBlobs+1)
	for index := range blobs {
		blobs[index] = slotBlob{slotSignature, cmsBlob(0)}
	}
	if _, err := read(t, thinMachO(cpuTypeARM64, superblob(blobs...)), "arm64"); !errors.Is(err,
		ErrTooLarge) {
		t.Errorf("superblob index past the bound: err = %v, want ErrTooLarge", err)
	}

	commands := thinMachO(cpuTypeARM64, nil)
	binary.LittleEndian.PutUint32(commands[20:], maxLoadCommandBytes+8)
	commands = append(commands, make([]byte, maxLoadCommandBytes+8)...)
	if _, err := read(t, commands, "arm64"); !errors.Is(err, ErrTooLarge) {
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
		if _, err := Read(reader, int64(len(atBound)), "arm64"); err != nil {
			t.Fatalf("Read at the bound: %v", err)
		}
	}
	runtime.ReadMemStats(&after)
	if perRead := (after.TotalAlloc - before.TotalAlloc) / 10; perRead > maxLoadCommandBytes+64<<10 {
		t.Errorf("Read allocated %d bytes, want at most %d", perRead, maxLoadCommandBytes+64<<10)
	}
}
