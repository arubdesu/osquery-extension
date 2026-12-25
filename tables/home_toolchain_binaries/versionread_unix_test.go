//go:build unix

package home_toolchain_binaries

import (
	"bytes"
	"encoding/binary"
	"io"
	"os"
	"testing"

	"github.com/macadmins/osquery-extension/pkg/fsscan"
	"github.com/macadmins/osquery-extension/pkg/projectscan"
)

// goDataAddress is where goMachO maps its build information.
const goDataAddress = 0x10000

// goMachO is a thin Mach-O whose one segment maps blob at goDataAddress and whose __go_buildinfo
// section claims size bytes at address.
func goMachO(wide bool, blob []byte, address, size uint64) []byte {
	const commandBytes = 1024
	headerSize, addressAt := 28, 28+56+32
	if wide {
		headerSize, addressAt = 32, 32+72+32
	}
	dataAt := uint64(headerSize + commandBytes)
	image := thinMachO(wide, commandBytes, segmentCommand(wide, goDataAddress, dataAt,
		uint64(len(blob)), 1, size, 0))
	if wide {
		binary.LittleEndian.PutUint64(image[addressAt:], address)
	} else {
		binary.LittleEndian.PutUint32(image[addressAt:], uint32(address))
	}
	return append(image, blob...)
}

// versionOf is what readVersion finds in image, a file of format.
func versionOf(image []byte, format string) inspection {
	state := newQueryState(nil, testSeams(), "darwin")
	found := inspection{format: format, complete: true, cacheable: true}
	state.readVersion(bytes.NewReader(image), int64(len(image)), &found)
	return found
}

// TestAGoSectionOutsideItsSegmentIsNotRead: a Mach-O whose __go_buildinfo section is not inside
// the segment that has it, so debug/buildinfo finds nothing at its address, gets
// version_not_read, and so does one that starts with Go's header and has a length that is not
// true. One inside its segment with no build information, or with no bytes, has no finding,
// and one debug/buildinfo reads all the same, because it claims more bytes than its segment has or
// starts in the 15 bytes the search skips to a multiple of 16, has its version reported.
func TestAGoSectionOutsideItsSegmentIsNotRead(t *testing.T) {
	blob := goBlob("go1.27.5", goodModules)
	size := uint64(len(blob))
	for name, test := range map[string]struct {
		blob          []byte
		address, size uint64
		version       string
		finding       warnCode
	}{
		"inside":                {blob, goDataAddress, size, "v1.2.3", ""},
		"longer":                {blob, goDataAddress, size + 1, "v1.2.3", ""},
		"before the segment":    {blob, 0, size, "", warnVersionNotRead},
		"one byte before":       {blob, goDataAddress - 1, size, "v1.2.3", ""},
		"behind the segment":    {blob, goDataAddress + 0x1000, size, "", warnVersionNotRead},
		"a length past the end": {append(bytes.Clone(blob[:32]), 0xff, 0xff, 0xff, 0x7f), goDataAddress, 36, "", warnVersionNotRead},
		"no length":             {append(bytes.Clone(blob[:32]), bytes.Repeat([]byte{0xff}, 16)...), goDataAddress, 48, "", warnVersionNotRead},
		"too short a section":   {blob, goDataAddress, 8, "", ""},
		"no build information":  {make([]byte, 64), goDataAddress, 64, "", ""},
		"no bytes":              {blob, 0, 0, "", ""},
	} {
		for _, wide := range []bool{true, false} {
			found := versionOf(goMachO(wide, test.blob, test.address, test.size), formatMachO)
			if found.version.version != test.version || found.finding.Code != test.finding ||
				found.complete != (test.finding == "") || !found.cacheable {
				t.Errorf("%s, 64-bit %v: found %+v, want version %q and finding %q", name, wide, found,
					test.version, test.finding)
			}
		}
	}
}

// olderGoBlob is a build information blob as Go before 1.18 writes it, mapped at goDataAddress: its
// header has the addresses of two string headers, each an address and a length.
func olderGoBlob(version, modules string) []byte {
	modules = "0123456789abcdef" + modules + "fedcba9876543210"
	const headers = 32
	blob := make([]byte, headers+32)
	copy(blob, "\xff Go buildinf:")
	blob[14] = 8 // pointer size, little-endian pointers
	text := uint64(goDataAddress + len(blob))
	for index, value := range []uint64{goDataAddress + headers, goDataAddress + headers + 16,
		text, uint64(len(version)), text + uint64(len(version)), uint64(len(modules))} {
		binary.LittleEndian.PutUint64(blob[16+8*index:], value)
	}
	return append(blob, version+modules...)
}

// TestABrokenLineAfterTheModuleKeepsTheVersion: runtime/debug.ParseBuildInfo refuses the whole
// module information for one broken line. The version is reported when the lines through the
// first mod line are sound, in both forms of the build information. When the broken line is that
// one or one before it, the row says the version was not read, which tells it from a binary that is
// not Go.
func TestABrokenLineAfterTheModuleKeepsTheVersion(t *testing.T) {
	const unread = ""
	for name, test := range map[string]struct{ modules, version string }{
		"a build line with no value":    {goodModules + "build\tGOOS\n", "v1.2.3"},
		"a build line with no key":      {goodModules + "build\t=darwin\nbuild\tGOOS=darwin\n", "v1.2.3"},
		"a dependency of one field":     {goodModules + "dep\texample.com/other\n", "v1.2.3"},
		"a replacement of one field":    {goodModules + "=>\texample.com/other\n", "v1.2.3"},
		"no path line":                  {"mod\texample.com/tool\tv1.2.3\nbuild\tGOOS\n", "v1.2.3"},
		"a mod line with no path":       {"path\texample.com/tool\nmod\t\tv1.2.3\t\nbuild\tGOOS\n", unread},
		"a broken mod line":             {"path\texample.com/tool\nmod\texample.com/tool\n", unread},
		"a broken line before the mod":  {"build\tGOOS\n" + goodModules, unread},
		"a broken line and no mod line": {"path\texample.com/tool\nbuild\tGOOS\n", unread},
	} {
		older := olderGoBlob("go1.27.5", test.modules)
		for form, found := range map[string]inspection{
			"ELF": versionOf(craftedGoELF(test.modules), formatELF),
			"Go before 1.18": versionOf(goMachO(true, older, goDataAddress, uint64(len(older))),
				formatMachO),
		} {
			want, finding := goVersion{}, warnVersionNotRead
			if test.version != unread {
				want, finding = goVersion{test.version, "example.com/tool", "go1.27.5", versionSourceGo}, ""
			}
			if found.version != want || found.finding.Code != finding || found.complete != (finding == "") {
				t.Errorf("%s, %s: found %+v, want %+v and finding %q", name, form, found, want, finding)
			}
		}
	}
}

// deniedPast is a file whose reads fail past the first bytes.
type deniedPast struct {
	io.ReaderAt
	limit int64
}

func (file deniedPast) ReadAt(buffer []byte, offset int64) (int, error) {
	if offset+int64(len(buffer)) > file.limit {
		return 0, os.ErrPermission
	}
	return file.ReaderAt.ReadAt(buffer, offset)
}

// TestAFailedReadKeepsItsReasonForAMisplacedSection: a read the file fails is reported with its
// reason, also when the section is not inside its segment.
func TestAFailedReadKeepsItsReasonForAMisplacedSection(t *testing.T) {
	blob := goBlob("go1.27.5", goodModules)
	image := goMachO(true, blob, goDataAddress, uint64(len(blob))+1)
	state := newQueryState(nil, testSeams(), "darwin")
	found := inspection{format: formatMachO, complete: true, cacheable: true}
	state.readVersion(deniedPast{bytes.NewReader(image), int64(len(image) - len(blob))}, int64(len(image)), &found)
	if found.finding.Code != warnVersionNotRead || found.finding.Class != fsscan.ClassDenied || found.cacheable {
		t.Errorf("found %+v, want version_not_read with reason denied, not cached", found)
	}
}

// TestAGoBinaryOfManySegmentsSaysItsVersionIsNotRead: a Mach-O with the Go section and more segments
// than are searched is not parsed, and its row says so. One without the section has nothing to say.
func TestAGoBinaryOfManySegmentsSaysItsVersionIsNotRead(t *testing.T) {
	segments := make([][]byte, maxMachOSegments+1)
	for index := range segments {
		segments[index] = segmentCommand(true, uint64(index)<<20, 0, 0, 0, 0, 0)
	}
	other := versionOf(thinMachO(true, 1<<16, segments...), formatMachO)
	if !other.finding.Empty() || !other.complete {
		t.Errorf("no Go section: found %+v, want no finding", other)
	}
	segments[0] = segmentCommand(true, goDataAddress, 0, 0, 1, 0, 0)
	found := versionOf(thinMachO(true, 1<<16, segments...), formatMachO)
	want := projectscan.Warning{Code: warnVersionNotRead, Limit: maxMachOSegments}
	if found.finding != want || found.complete || found.version != (goVersion{}) {
		t.Errorf("found %+v, want %+v and no version", found, want)
	}
}
