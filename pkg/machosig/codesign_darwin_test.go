//go:build darwin

package machosig

import (
	"bytes"
	"encoding/binary"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// codesignFields matches the lines of `codesign -dvvv` output this test compares.
var codesignFields = regexp.MustCompile(`(?m)^(CDHash|Identifier|TeamIdentifier)=(.+)$`)

// chosenArch is the codesign architecture name of the slice Read reads from the file at path on
// host, or the thin file's own architecture.
func chosenArch(t *testing.T, path string, host Host) string {
	t.Helper()
	file, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = file.Close() }()
	info, err := file.Stat()
	if err != nil {
		t.Fatal(err)
	}
	var head [12]byte
	if err := readFull(file, head[:], 0); err != nil {
		t.Fatal(err)
	}
	offset := int64(0)
	if binary.BigEndian.Uint32(head[:4]) == magicFat {
		if offset, _, err = chooseSlice(file, info.Size(), head[:8], host); err != nil {
			t.Fatal(err)
		}
		if err := readFull(file, head[:], offset); err != nil {
			t.Fatal(err)
		}
	}
	cpuType := binary.LittleEndian.Uint32(head[4:8])
	subtype := binary.LittleEndian.Uint32(head[8:12]) & cpuSubtypeMask
	names := map[[2]uint32]string{
		{cpuTypeARM64, cpuSubtypeARM64All}: "arm64",
		{cpuTypeARM64, cpuSubtypeARM64E}:   "arm64e",
		{cpuTypeARM64, cpuSubtypeARM64EX1}: "arm64e.x1",
		{cpuTypeX86_64, cpuSubtypeX86All}:  "x86_64",
		{cpuTypeX86_64, cpuSubtypeX86Hasw}: "x86_64h",
	}
	name, found := names[[2]uint32{cpuType, subtype}]
	if !found {
		t.Fatalf("%s: no codesign name for CPU type %#x subtype %d", path, cpuType, subtype)
	}
	return name
}

// readFile reads the signature of the file at path on host.
func readFile(t *testing.T, path string, host Host) Signature {
	t.Helper()
	file, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = file.Close() }()
	info, err := file.Stat()
	if err != nil {
		t.Fatal(err)
	}
	got, err := Read(file, info.Size(), host)
	if err != nil {
		t.Fatalf("Read %s: %v", path, err)
	}
	return got
}

// runsX1 reports whether host would run an arm64e.x1 slice.
func runsX1(host Host) bool {
	return host.CPUSubtype&cpuSubtypeMask == cpuSubtypeARM64EX1 || host.CPA2
}

// TestReadMatchesCodesign reads real signed files on this Mac, the test binary itself, which the
// Go linker signs, and Apple's /usr/bin/true, and compares the CDHash, identifier and Team ID
// with what codesign displays for the slice Read chose. codesign's own default slice is not
// always the one the kernel runs: on Apple silicon without FEAT_CPA2 it shows /usr/bin/true's
// arm64e.x1 slice, which that Mac refuses to run.
func TestReadMatchesCodesign(t *testing.T) {
	if _, err := os.Stat("/usr/bin/codesign"); err != nil {
		t.Skip("codesign is not available")
	}
	host, err := CurrentHost()
	if err != nil {
		t.Fatal(err)
	}
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{self, "/usr/bin/true"} {
		t.Run(path, func(t *testing.T) {
			arch := chosenArch(t, path, host)
			if path == "/usr/bin/true" && host.family() == cpuTypeARM64&cpuSubtypeMask &&
				!runsX1(host) && arch != "arm64e" {
				t.Errorf("/usr/bin/true: Read chose %s, want arm64e on a host without CPA2", arch)
			}
			output, err := exec.Command("/usr/bin/codesign", "-dvvv", "--arch", arch, path).CombinedOutput()
			// Go's linker signs the test binary only where the target needs it, so an unsigned
			// one has nothing to compare. /usr/bin/true is always signed, and a failure there
			// fails the test.
			if err != nil && path == self && strings.Contains(string(output), "not signed at all") {
				t.Skip("the test binary is not signed")
			}
			if err != nil {
				t.Fatalf("codesign %s: %v %s", path, err, output)
			}
			want := map[string]string{}
			for _, match := range codesignFields.FindAllStringSubmatch(string(output), -1) {
				want[match[1]] = match[2]
			}
			got := readFile(t, path, host)
			if want["CDHash"] == "" || got.CDHash != want["CDHash"] ||
				got.Identifier != want["Identifier"] {
				t.Errorf("%s: Read = %+v, codesign --arch %s shows %v", path, got, arch, want)
			}
			// codesign shows a signature with no Team ID as "not set", which Read reports as empty.
			team := want["TeamIdentifier"]
			if team == "not set" {
				team = ""
			}
			if team != got.TeamID {
				t.Errorf("%s: TeamID = %q, codesign shows %q", path, got.TeamID, team)
			}
			if path == self && got.Status != StatusLinkerSigned && got.Status != StatusAdhoc {
				t.Errorf("%s: Status = %s, want a linker or ad hoc signature", path, got.Status)
			}
		})
	}
}

// TestReadChoosesTheSliceThatRuns builds a universal arm64e and arm64e.x1 program with clang,
// each slice printing its own name, runs it, and checks that Read chose the slice that ran.
func TestReadChoosesTheSliceThatRuns(t *testing.T) {
	host, err := CurrentHost()
	if err != nil {
		t.Fatal(err)
	}
	if host.family() != cpuTypeARM64&cpuSubtypeMask {
		t.Skip("arm64e slices run on Apple silicon only")
	}
	// /usr/bin/clang offers to install the command line tools when no developer directory is
	// set, so the test checks for one first.
	if err := exec.Command("/usr/bin/xcode-select", "-p").Run(); err != nil {
		t.Skip("no developer directory for clang")
	}
	if _, err := exec.LookPath("clang"); err != nil {
		t.Skip("clang is not available")
	}
	directory := t.TempDir()
	source := filepath.Join(directory, "slice.c")
	program := `#include <stdio.h>
int main(void) { printf("%s", SLICE); return 0; }
`
	if err := os.WriteFile(source, []byte(program), 0o600); err != nil {
		t.Fatal(err)
	}
	var slices []string
	for _, arch := range []string{"arm64e", "arm64e.x1"} {
		output := filepath.Join(directory, arch)
		build := exec.Command("clang", "-arch", arch, `-DSLICE="`+arch+`"`, "-o", output, source)
		if message, err := build.CombinedOutput(); err != nil {
			t.Skipf("clang -arch %s: %v %s", arch, err, message)
		}
		slices = append(slices, output)
	}
	universalPath := filepath.Join(directory, "universal")
	lipoArgs := append([]string{"-create", "-output", universalPath}, slices...)
	if message, err := exec.Command("lipo", lipoArgs...).CombinedOutput(); err != nil {
		t.Fatalf("lipo: %v %s", err, message)
	}
	ran, err := exec.Command(universalPath).Output()
	if err != nil {
		t.Fatalf("running the universal program: %v", err)
	}
	if arch := chosenArch(t, universalPath, host); arch != string(ran) {
		t.Errorf("Read chose %s, the kernel ran %s", arch, ran)
	}
	if got := readFile(t, universalPath, host); got.Status != StatusLinkerSigned &&
		got.Status != StatusAdhoc {
		t.Errorf("Read = %+v, want the linker's ad hoc signature", got)
	}
}

// TestCodesignFindsASignaturePastTheCount: codesign shows the signature of this test binary when
// the header counts one command fewer, so that its LC_CODE_SIGNATURE, moved last, is past the
// count, and finds none when those bytes are zeros. Read reports the first as malformed and the
// second as unsigned.
func TestCodesignFindsASignaturePastTheCount(t *testing.T) {
	if _, err := os.Stat("/usr/bin/codesign"); err != nil {
		t.Skip("codesign is not available")
	}
	host, err := CurrentHost()
	if err != nil {
		t.Fatal(err)
	}
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	image, err := os.ReadFile(self)
	if err != nil {
		t.Fatal(err)
	}
	if binary.LittleEndian.Uint32(image) != magic64 || readFile(t, self, host).CDHash == "" {
		t.Skip("the test binary is not a signed thin Mach-O")
	}
	count := binary.LittleEndian.Uint32(image[16:])
	end := 32 + int(binary.LittleEndian.Uint32(image[20:]))
	var signature, others []byte
	for offset := 32; offset < end; {
		size := int(binary.LittleEndian.Uint32(image[offset+4:]))
		if command := image[offset : offset+size]; binary.LittleEndian.Uint32(command) == loadCodeSig {
			signature = append(signature, command...)
		} else {
			others = append(others, command...)
		}
		offset += size
	}
	binary.LittleEndian.PutUint32(image[16:], count-1)
	for name, test := range map[string]struct {
		rest  []byte
		shown bool
		want  Status
	}{
		"signature": {signature, true, StatusMalformed},
		"zeros":     {make([]byte, len(signature)), false, StatusUnsigned},
		"a signature command of 8 bytes": {append([]byte{loadCodeSig, 0, 0, 0, 8, 0, 0, 0}, make([]byte, len(signature)-8)...),
			false, StatusUnsigned},
		// The 4-byte command puts the next one at its size field, which with the 8 is a command of 8.
		"a short command, then the signature": {append([]byte{0, 0, 0, 0, 4, 0, 0, 0, 8, 0, 0, 0}, signature...),
			true, StatusMalformed},
	} {
		image := bytes.Clone(image)
		restEnd := 32 + len(others) + len(test.rest)
		if restEnd > end && !bytes.Equal(image[end:restEnd], make([]byte, restEnd-end)) {
			t.Logf("%s: no room after the load commands", name)
			continue
		}
		copy(image[32:end], others)
		copy(image[32+len(others):], test.rest)
		binary.LittleEndian.PutUint32(image[20:], uint32(restEnd-32))
		path := filepath.Join(t.TempDir(), "tool")
		if err := os.WriteFile(path, image, 0o600); err != nil {
			t.Fatal(err)
		}
		output, err := exec.Command("/usr/bin/codesign", "-dvvv", path).CombinedOutput()
		if shown := codesignFields.Match(output); shown != test.shown {
			t.Errorf("%s: codesign shows a signature: %v, want %v: %v %s", name, shown, test.shown, err,
				output)
		}
		if got := readFile(t, path, host); got.Status != test.want {
			t.Errorf("%s: Read = %+v, want %s", name, got, test.want)
		}
	}
}

// TestMacOSRunsSignaturesCodesignDoesNotFind: codesign finds no signature in copies of this test
// binary whose code directory has nothing around it, one hash too few, or a 64-bit code limit past
// the end of the file. macOS, which kills an unsigned program on Apple silicon, runs each, and Read
// reports each as signed.
func TestMacOSRunsSignaturesCodesignDoesNotFind(t *testing.T) {
	host, err := CurrentHost()
	if err != nil {
		t.Fatal(err)
	}
	if host.family() != cpuTypeARM64&cpuSubtypeMask {
		t.Skip("only Apple silicon needs a signature to run a program")
	}
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	original, err := os.ReadFile(self)
	if err != nil {
		t.Fatal(err)
	}
	if binary.LittleEndian.Uint32(original) != magic64 || readFile(t, self, host).Status != StatusLinkerSigned {
		t.Skip("the test binary is not a thin Mach-O the linker signed")
	}
	signatureAt := 0
	for offset, end := 32, 32+int(binary.LittleEndian.Uint32(original[20:])); offset < end; {
		if binary.LittleEndian.Uint32(original[offset:]) == loadCodeSig {
			signatureAt = int(binary.LittleEndian.Uint32(original[offset+8:]))
		}
		offset += int(binary.LittleEndian.Uint32(original[offset+4:]))
	}
	if binary.BigEndian.Uint32(original[signatureAt+8:]) != 1 {
		t.Skip("the signature has more than its code directory")
	}
	const codeSlotsAt, codeLimit64At = 28, 56
	directoryAt := signatureAt + int(binary.BigEndian.Uint32(original[signatureAt+16:]))
	for name, change := range map[string]func(image, directory []byte){
		"nothing around it": func(image, directory []byte) {
			copy(image[signatureAt:], bytes.Clone(directory))
		},
		"one hash too few": func(_, directory []byte) {
			slots := binary.BigEndian.Uint32(directory[codeSlotsAt:])
			binary.BigEndian.PutUint32(directory[codeSlotsAt:], slots-1)
		},
		"a code limit past the end": func(_, directory []byte) {
			binary.BigEndian.PutUint64(directory[codeLimit64At:], 1<<40)
		},
	} {
		image := bytes.Clone(original)
		length := int(binary.BigEndian.Uint32(image[directoryAt+4:]))
		change(image, image[directoryAt:directoryAt+length])
		path := filepath.Join(t.TempDir(), "tool")
		if err := os.WriteFile(path, image, 0o700); err != nil {
			t.Fatal(err)
		}
		if got := readFile(t, path, host); got.Status != StatusLinkerSigned || got.CDHash == "" {
			t.Errorf("%s: Read = %+v, want linker_signed with its CDHash", name, got)
		}
		if output, err := exec.Command(path, "-test.run=^$").CombinedOutput(); err != nil {
			t.Errorf("%s: macOS did not run it: %v %s", name, err, output)
		}
		output, err := exec.Command("/usr/bin/codesign", "-dvvv", path).CombinedOutput()
		if err == nil || !strings.Contains(string(output), "not signed at all") {
			t.Errorf("%s: codesign found a signature: %v %s", name, err, output)
		}
	}
}
