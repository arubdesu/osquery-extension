//go:build unix

package home_toolchain_binaries

import (
	"bytes"
	"compress/zlib"
	"debug/buildinfo"
	"encoding/binary"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/macadmins/osquery-extension/pkg/fsscan"
	"github.com/macadmins/osquery-extension/pkg/machosig"
	"github.com/macadmins/osquery-extension/pkg/testutil"
)

// buildGo builds a main package in module modulePath with the local toolchain into output, for
// goarch, with any extra environment, and returns the toolchain's version. It skips the test
// when no go command can build here.
func buildGo(t *testing.T, modulePath, goarch, output string, extra ...string) string {
	t.Helper()
	goCommand, err := exec.LookPath("go")
	if err != nil {
		t.Skip("no go command")
	}
	source := t.TempDir()
	testutil.WriteFile(t, filepath.Join(source, "go.mod"), "module "+modulePath+"\n\ngo 1.21\n")
	testutil.WriteFile(t, filepath.Join(source, "main.go"), "package main\n\nfunc main() {}\n")
	build := exec.Command(goCommand, "build", "-o", output, ".")
	build.Dir = source
	build.Env = append(os.Environ(), "CGO_ENABLED=0", "GOWORK=off", "GOTOOLCHAIN=local",
		"GOFLAGS=", "GOOS="+runtime.GOOS, "GOARCH="+goarch, "GOEXPERIMENT=")
	// GOEXPERIMENT is cleared, since the linker appends a non-default experiment to the
	// binary's toolchain version and go env GOVERSION does not, and extra can set it again.
	build.Env = append(build.Env, extra...)
	// Bazel runs a test with no HOME, so the go command has no build cache. Its test temporary
	// directory, which Bazel removes, stands in.
	if os.Getenv("HOME") == "" && os.Getenv("GOCACHE") == "" && os.Getenv("TEST_TMPDIR") != "" {
		build.Env = append(build.Env, "GOCACHE="+filepath.Join(os.Getenv("TEST_TMPDIR"), "gocache"))
	}
	if message, err := build.CombinedOutput(); err != nil {
		t.Skipf("go build: %v %s", err, message)
	}
	// The same environment and directory as the build, so a GOTOOLCHAIN the build sees selects
	// the same toolchain here.
	versionCommand := exec.Command(goCommand, "env", "GOVERSION")
	versionCommand.Dir, versionCommand.Env = build.Dir, build.Env
	version, err := versionCommand.Output()
	if err != nil {
		t.Fatalf("go env GOVERSION: %v", err)
	}
	return strings.TrimSpace(string(version))
}

// goAccount is alice at home, with the identity of the account running the test.
func goAccount(home string) fsscan.UserHome {
	uid, _ := testutil.Account()
	return fsscan.UserHome{Name: "alice", UID: uid, ID: uid, Path: home}
}

// TestAGoBinaryReportsItsBuildInformation: a Go binary built here reports its module path, the
// (devel) version a build outside a tagged checkout has, the toolchain and go_buildinfo, and a
// later query has them from the cache. A binary that is not Go, this computer's /usr/bin/true,
// and a script have empty columns and no warning.
func TestAGoBinaryReportsItsBuildInformation(t *testing.T) {
	home := filepath.Join(t.TempDir(), "alice")
	toolchain := buildGo(t, "example.com/tool", runtime.GOARCH,
		filepath.Join(home, "go", "bin", "tool"))
	names := []string{"script"}
	if content, err := os.ReadFile("/usr/bin/true"); err == nil {
		testutil.WriteFile(t, filepath.Join(home, "go", "bin", "true"), string(content))
		makeExecutable(t, filepath.Join(home, "go", "bin", "true"))
		names = append(names, "true")
	}
	testutil.WriteFile(t, filepath.Join(home, "go", "bin", "script"), "#!/bin/sh\n")
	makeExecutable(t, filepath.Join(home, "go", "bin", "script"))
	clearCache()
	named := byName(query(t, home, nil))
	tool := named["go/bin/tool"]
	if tool == nil || tool["version"] != "(devel)" || tool["module_path"] != "example.com/tool" ||
		tool["go_version"] != toolchain || tool["version_source"] != versionSourceGo ||
		tool["scan_complete"] != "1" || tool["warning"] != "" {
		t.Errorf("tool = %v, want (devel), example.com/tool, %s and go_buildinfo", tool,
			toolchain)
	}
	for _, name := range names {
		published := named["go/bin/"+name]
		if published == nil || published["version"] != "" || published["module_path"] != "" ||
			published["go_version"] != "" || published["version_source"] != "" ||
			published["warning"] != "" {
			t.Errorf("%s = %v, want no version columns and no warning", name, published)
		}
	}

	state := settledState(runtime.GOOS)
	listDir(state, goAccount(home), fsscan.ClassNone, "go/bin")
	state = settledState(runtime.GOOS)
	var cached *binaryEntry
	for _, listed := range listDir(state, goAccount(home), fsscan.ClassNone, "go/bin") {
		if listed.Entry.Name == "tool" {
			cached = &listed.Entry
		}
	}
	if cached == nil || cached.ModulePath != "example.com/tool" {
		t.Errorf("cached tool = %+v, want a row with its module path", cached)
	}
	if state.hashedBytes != 0 {
		t.Errorf("a later query read %d bytes, want everything from the cache", state.hashedBytes)
	}
}

// TestTheVersionReadIsBounded: a read past maxVersionBytes reports version_not_read, and one past
// the query's byte budget reports hash_budget_reached with nothing hashed after it. Both limits
// are set below the executable headers debug/buildinfo reads first, since a small binary's
// build information can be found in 4 KiB.
func TestTheVersionReadIsBounded(t *testing.T) {
	home := filepath.Join(t.TempDir(), "alice")
	buildGo(t, "example.com/tool", runtime.GOARCH, filepath.Join(home, "go", "bin", "tool"))
	clearCache()
	state := newQueryState(nil, testSeams(), runtime.GOOS)
	state.maxVersionBytes = 512
	rows := listDir(state, goAccount(home), fsscan.ClassNone, "go/bin")
	if len(rows) != 1 || rows[0].Warning.Code != warnVersionNotRead ||
		rows[0].Entry.VersionSource != "" || rows[0].Entry.SHA256 == "" || rows[0].ScanComplete {
		t.Errorf("rows = %+v, want version_not_read beside the sha256", rows)
	}
	// Room for the signature's reads on macOS, measured, and 512 bytes more.
	file, err := os.Open(filepath.Join(home, "go", "bin", "tool"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = file.Close() }()
	info, err := file.Stat()
	if err != nil {
		t.Fatal(err)
	}
	signatureBytes := int64(0)
	if runtime.GOOS == "darwin" {
		counted := &countingReader{file: file, limit: info.Size()}
		if _, err := machosig.Read(counted, info.Size(), currentHost()); err != nil {
			t.Fatal(err)
		}
		signatureBytes = counted.read
	}
	state = newQueryState(nil, testSeams(), runtime.GOOS)
	state.maxHashBytes = signatureBytes + 512
	rows = listDir(state, goAccount(home), fsscan.ClassNone, "go/bin")
	if len(rows) != 1 || rows[0].Warning.Code != warnHashBudgetReached ||
		rows[0].Entry.SHA256 != "" || rows[0].Entry.VersionSource != "" {
		t.Errorf("rows = %+v, want hash_budget_reached with no version and no sha256", rows)
	}
}

// TestTheVersionIsReadFromTheChosenSlice: in a universal file of an amd64 and an arm64 build of
// two modules, the version columns are the slice's this Mac runs, the one the signature is read
// from, not the first slice, which debug/buildinfo alone reads.
func TestTheVersionIsReadFromTheChosenSlice(t *testing.T) {
	if runtime.GOOS != "darwin" {
		t.Skip("universal files are a macOS format")
	}
	lipo, err := exec.LookPath("lipo")
	if err != nil {
		t.Skip("no lipo")
	}
	scratch := t.TempDir()
	buildGo(t, "example.com/intel", "amd64", filepath.Join(scratch, "intel"))
	buildGo(t, "example.com/arm", "arm64", filepath.Join(scratch, "arm"))
	home := filepath.Join(t.TempDir(), "alice")
	output := filepath.Join(home, "go", "bin", "tool")
	if err := os.MkdirAll(filepath.Dir(output), 0o755); err != nil {
		t.Fatal(err)
	}
	// lipo orders the slices by CPU type, x86_64 first.
	create := exec.Command(lipo, "-create", "-output", output, filepath.Join(scratch, "intel"),
		filepath.Join(scratch, "arm"))
	if message, err := create.CombinedOutput(); err != nil {
		t.Fatalf("lipo: %v %s", err, message)
	}
	want := "example.com/arm"
	if currentHost().Intel() {
		want = "example.com/intel"
	}
	clearCache()
	published := byName(query(t, home, nil))["go/bin/tool"]
	if published == nil || published["module_path"] != want {
		t.Errorf("tool = %v, want module_path %s", published, want)
	}
}

// TestGoValuesOutsideTheirGrammarAreDropped: a version, module path or toolchain outside its
// grammar, or with a credential format, is dropped and counted, and a module path that only
// shares a prefix with one is reported.
func TestGoValuesOutsideTheirGrammarAreDropped(t *testing.T) {
	entry := binaryEntry{Version: "1.2.3", ModulePath: "github.com/ghp_" + strings.Repeat("a1", 18),
		GoVersion: "devel go1.28-abcdef Mon Jan 1"}
	if dropped := checkValues(&entry); dropped != 3 || entry.Version != "" ||
		entry.ModulePath != "" || entry.GoVersion != "" {
		t.Errorf("dropped %d, entry = %+v, want all three dropped", dropped, entry)
	}
	// A version inside the grammar with an access key ID in its suffix.
	token := "v1.2.3-AKIA" + strings.Repeat("Q7", 8)
	entry = binaryEntry{Version: token, VersionSource: versionSourceGo}
	if dropped := checkValues(&entry); dropped != 1 || entry.Version != "" {
		t.Errorf("dropped %d, entry = %+v, want the version dropped", dropped, entry)
	}
	if published := publish(row{Entry: binaryEntry{Name: "tool", Version: token}}); published["version"] != "" {
		t.Errorf("publish reported version %q, want it dropped", published["version"])
	}
	// Versions inside the grammar that are not semantic versions, which the go command never
	// writes, are dropped. The ones it writes are kept, Go 1.24's +incompatible+dirty included.
	for version, want := range map[string]bool{"v01.2.3": false, "v1.2.3-01": false,
		"v1.2.3-a..b": false, "v1.2.3+dirty+dirty": false, "v1.2.3+incompatible.dirty": true,
		"v2.0.0+incompatible+dirty": true, "v1.2.3-rc.1+dirty": true, "(devel)": true,
		"v0.0.0-20260101000000-abcdef123456": true} {
		entry = binaryEntry{Version: version}
		kept := checkValues(&entry) == 0 && entry.Version == version
		if kept != want || (publish(row{Entry: binaryEntry{Name: "tool", Version: version}})["version"] == version) != want {
			t.Errorf("version %s kept = %v, want %v", version, kept, want)
		}
	}
	// A toolchain inside the grammar with an access key ID as its experiment, after either
	// separator.
	for _, toolchain := range []string{"go1.27.3-X:AKIA" + strings.Repeat("Q7", 8),
		"go1.27.3 X:AKIA" + strings.Repeat("Q7", 8)} {
		entry = binaryEntry{GoVersion: toolchain, VersionSource: versionSourceGo}
		if dropped := checkValues(&entry); dropped != 1 || entry.GoVersion != "" {
			t.Errorf("dropped %d, entry = %+v, want the toolchain dropped", dropped, entry)
		}
		if published := publish(row{Entry: binaryEntry{Name: "tool", GoVersion: toolchain}}); published["go_version"] != "" {
			t.Errorf("publish reported go_version %q, want it dropped", published["go_version"])
		}
	}
	entry = binaryEntry{Version: "v0.0.0-20260101000000-abcdef123456+dirty",
		ModulePath: "golang.org/x/tools/gopls", GoVersion: "go1.27.5-X:arenas,nogreenteagc"}
	if dropped := checkValues(&entry); dropped != 0 {
		t.Errorf("dropped %d of %+v, want none", dropped, entry)
	}
	// Paths inside the grammar that the go command refuses for a main module are dropped, and
	// a local module name without a domain, and the path of a build from files, are kept.
	for path, want := range map[string]bool{"example.com//tool": false, "example.com/tool.": false,
		"example.com/tool/": false, "tool": true, "command-line-arguments": true} {
		entry = binaryEntry{ModulePath: path}
		kept := checkValues(&entry) == 0 && entry.ModulePath == path
		if kept != want || (publish(row{Entry: binaryEntry{Name: "tool", ModulePath: path}})["module_path"] == path) != want {
			t.Errorf("module path %s kept = %v, want %v", path, kept, want)
		}
	}
	// Repository names that share a prefix with a credential format redact.String knows but
	// that ordinary identifiers also have.
	for _, path := range []string{"github.com/example/sk-payments-service-client",
		"gitlab.com/example/gitlab-ci-pipeline-exporter-tools"} {
		entry = binaryEntry{ModulePath: path}
		if dropped := checkValues(&entry); dropped != 0 || publish(row{Entry: binaryEntry{Name: "tool",
			ModulePath: path}})["module_path"] != path {
			t.Errorf("module path %s dropped, want it reported", path)
		}
	}
}

// craftedGoMachO is a small 64-bit Mach-O with the Go build information section, whose segment,
// section and symbol table claim sizes far past the file.
func craftedGoMachO() []byte {
	const (
		segmentSize = 72 + 80
		symtabSize  = 24
	)
	image := make([]byte, 4096)
	binary.LittleEndian.PutUint32(image[0:], 0xfeedfacf) // MH_MAGIC_64
	binary.LittleEndian.PutUint32(image[4:], 0x0100000c) // CPU_TYPE_ARM64
	binary.LittleEndian.PutUint32(image[12:], 2)         // MH_EXECUTE
	binary.LittleEndian.PutUint32(image[16:], 2)         // ncmds
	binary.LittleEndian.PutUint32(image[20:], segmentSize+symtabSize)
	segment := image[32:]
	binary.LittleEndian.PutUint32(segment[0:], 0x19) // LC_SEGMENT_64
	binary.LittleEndian.PutUint32(segment[4:], segmentSize)
	copy(segment[8:], "__DATA")
	binary.LittleEndian.PutUint64(segment[24:], 0x100000000) // vmaddr
	binary.LittleEndian.PutUint64(segment[32:], 1<<40)       // vmsize
	binary.LittleEndian.PutUint64(segment[40:], 1024)        // fileoff
	binary.LittleEndian.PutUint64(segment[48:], 1<<40)       // filesize
	binary.LittleEndian.PutUint32(segment[64:], 1)           // nsects
	section := segment[72:]
	copy(section[0:], "__go_buildinfo")
	copy(section[16:], "__DATA")
	binary.LittleEndian.PutUint64(section[32:], 0x100000000) // addr
	binary.LittleEndian.PutUint64(section[40:], 1<<40)       // size
	binary.LittleEndian.PutUint32(section[48:], 1024)        // offset
	symtab := segment[segmentSize:]
	binary.LittleEndian.PutUint32(symtab[0:], 0x2) // LC_SYMTAB
	binary.LittleEndian.PutUint32(symtab[4:], symtabSize)
	binary.LittleEndian.PutUint32(symtab[8:], 2048)       // symoff
	binary.LittleEndian.PutUint32(symtab[12:], 1<<28)     // nsyms
	binary.LittleEndian.PutUint32(symtab[16:], 2048)      // stroff
	binary.LittleEndian.PutUint32(symtab[20:], 0xfffffff) // strsize
	return image
}

// TestACraftedFileCannotGrowTheVersionRead: a Mach-O whose headers claim a terabyte of build
// information and 2^28 symbols allocates at most 16 MiB, reads within maxVersionBytes, and
// reports no version. debug/macho reads its symbol and string tables through internal/saferio,
// which allocates at most 10 MiB ahead of the bytes that arrive, and debug/buildinfo searches in
// 1 MiB chunks, so the claimed sizes do not reach an allocation.
func TestACraftedFileCannotGrowTheVersionRead(t *testing.T) {
	image := craftedGoMachO()
	state := newQueryState(nil, testSeams(), "darwin")
	var before, after runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&before)
	found := inspection{format: formatMachO, complete: true}
	if !state.readVersion(bytes.NewReader(image), int64(len(image)), &found) {
		t.Fatal("readVersion stopped at the budget")
	}
	runtime.ReadMemStats(&after)
	if allocated := after.TotalAlloc - before.TotalAlloc; allocated > 16<<20 {
		t.Errorf("allocated %d bytes, want at most 16 MiB", allocated)
	}
	if state.hashedBytes > state.maxVersionBytes || found.version.source != "" {
		t.Errorf("read %d bytes, version %+v, want at most %d and no version", state.hashedBytes,
			found.version, state.maxVersionBytes)
	}
}

// TestAMachOWithoutTheGoSectionIsNotParsed: a Mach-O without the Go build information section is
// read only as far as its load commands, so a large binary's symbol table is not.
func TestAMachOWithoutTheGoSectionIsNotParsed(t *testing.T) {
	image := craftedGoMachO()
	copy(image[32+72:], "__data\x00\x00\x00\x00\x00\x00\x00\x00")
	state := newQueryState(nil, testSeams(), "darwin")
	found := inspection{format: formatMachO, complete: true}
	state.readVersion(bytes.NewReader(image), int64(len(image)), &found)
	// The universal check's eight bytes, then the header and the load commands.
	if limit := int64(8 + 32 + 72 + 80 + 24); state.hashedBytes > limit {
		t.Errorf("read %d bytes, want at most %d", state.hashedBytes, limit)
	}
	if found.version.source != "" || !found.finding.Empty() {
		t.Errorf("found %+v, want no version and no finding", found)
	}
}

// TestAToolchainWithAnExperimentIsReported: a binary built with a non-default experiment
// records its toolchain as go1.27.5-X:arenas, with a hyphen when the version has none
// (cmd/link/internal/ld/main.go, go.dev/issue/75953), and that value is reported, complete.
func TestAToolchainWithAnExperimentIsReported(t *testing.T) {
	home := filepath.Join(t.TempDir(), "alice")
	path := filepath.Join(home, "go", "bin", "tool")
	buildGo(t, "example.com/tool", runtime.GOARCH, path, "GOEXPERIMENT=arenas")
	build, err := buildinfo.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(build.GoVersion, "-X:") {
		t.Skipf("the toolchain recorded %q, with no experiment suffix", build.GoVersion)
	}
	clearCache()
	tool := byName(query(t, home, nil))["go/bin/tool"]
	if tool == nil || tool["go_version"] != build.GoVersion || tool["scan_complete"] != "1" ||
		tool["warning"] != "" {
		t.Errorf("tool = %v, want go_version %s, complete", tool, build.GoVersion)
	}
}

// TestASmallELFDoesNotSpendTheBudget: an ELF file of a few hundred bytes whose program and section
// headers claim a gigabyte of build information is read only as far as its end, so 4 KiB left in
// the budget covers it. debug/buildinfo searches the claimed segment in chunks larger than the
// file, which a reader not clamped to the file's size charges in full.
func TestASmallELFDoesNotSpendTheBudget(t *testing.T) {
	image := smallELF()
	state := newQueryState(nil, testSeams(), "linux")
	state.hashedBytes = state.maxHashBytes - 4096
	found := inspection{format: formatELF, complete: true}
	if !state.readVersion(bytes.NewReader(image), int64(len(image)), &found) {
		t.Fatalf("readVersion stopped at the budget, warnings %+v", found.finding)
	}
	if found.version.source != "" || !found.finding.Empty() {
		t.Errorf("found %+v, want no version and no finding", found)
	}
}

// smallELF is an ELF file of a few hundred bytes whose program and section headers claim a
// gigabyte of build information. Its last 64 bytes are the section name table's header.
func smallELF() []byte {
	const headerSize, programSize, sectionSize = 64, 56, 64
	names := "\x00.go.buildinfo\x00.shstrtab\x00"
	sectionsAt := headerSize + programSize + len(names)
	image := make([]byte, sectionsAt+3*sectionSize)
	copy(image, "\x7fELF\x02\x01\x01")
	binary.LittleEndian.PutUint16(image[16:], 2)    // ET_EXEC
	binary.LittleEndian.PutUint16(image[18:], 0x3e) // EM_X86_64
	binary.LittleEndian.PutUint32(image[20:], 1)
	binary.LittleEndian.PutUint64(image[32:], headerSize)         // e_phoff
	binary.LittleEndian.PutUint64(image[40:], uint64(sectionsAt)) // e_shoff
	binary.LittleEndian.PutUint16(image[52:], headerSize)
	binary.LittleEndian.PutUint16(image[54:], programSize)
	binary.LittleEndian.PutUint16(image[56:], 1)
	binary.LittleEndian.PutUint16(image[58:], sectionSize)
	binary.LittleEndian.PutUint16(image[60:], 3)
	binary.LittleEndian.PutUint16(image[62:], 2) // e_shstrndx
	program := image[headerSize:]
	binary.LittleEndian.PutUint32(program[0:], 1)       // PT_LOAD
	binary.LittleEndian.PutUint64(program[16:], 0x1000) // p_vaddr
	binary.LittleEndian.PutUint64(program[32:], 1<<30)  // p_filesz
	binary.LittleEndian.PutUint64(program[40:], 1<<30)  // p_memsz
	copy(image[headerSize+programSize:], names)
	buildInfo := image[sectionsAt+sectionSize:]
	binary.LittleEndian.PutUint32(buildInfo[0:], 1)       // sh_name
	binary.LittleEndian.PutUint32(buildInfo[4:], 1)       // SHT_PROGBITS
	binary.LittleEndian.PutUint64(buildInfo[16:], 0x1000) // sh_addr
	binary.LittleEndian.PutUint64(buildInfo[32:], 1<<30)  // sh_size
	shstrtab := image[sectionsAt+2*sectionSize:]
	binary.LittleEndian.PutUint32(shstrtab[0:], 15) // sh_name
	binary.LittleEndian.PutUint32(shstrtab[4:], 3)  // SHT_STRTAB
	binary.LittleEndian.PutUint64(shstrtab[24:], headerSize+programSize)
	binary.LittleEndian.PutUint64(shstrtab[32:], uint64(len(names)))
	return image
}

// TestACompressedNameTableIsNotExpanded: an ELF file whose section name table is compressed,
// which debug/elf expands to the size the compression header claims before debug/buildinfo looks
// for build information, is not parsed, so 64 MiB of zeros compressed to a few kilobytes allocate
// nothing like 64 MiB. Go's linker never compresses that table.
func TestACompressedNameTableIsNotExpanded(t *testing.T) {
	var payload bytes.Buffer
	chdr := make([]byte, 24)                        // Elf64_Chdr
	binary.LittleEndian.PutUint32(chdr[0:], 1)      // ELFCOMPRESS_ZLIB
	binary.LittleEndian.PutUint64(chdr[8:], 64<<20) // ch_size
	payload.Write(chdr)
	writer := zlib.NewWriter(&payload)
	if _, err := writer.Write(make([]byte, 64<<20)); err != nil {
		t.Fatal(err)
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	image := smallELF()
	shstrtab := image[len(image)-64:]
	binary.LittleEndian.PutUint64(shstrtab[8:], 0x800) // SHF_COMPRESSED
	binary.LittleEndian.PutUint64(shstrtab[24:], uint64(len(image)))
	binary.LittleEndian.PutUint64(shstrtab[32:], uint64(payload.Len()))
	image = append(image, payload.Bytes()...)
	state := newQueryState(nil, testSeams(), "linux")
	var before, after runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&before)
	found := inspection{format: formatELF, complete: true}
	if !state.readVersion(bytes.NewReader(image), int64(len(image)), &found) {
		t.Fatal("readVersion stopped at the budget")
	}
	runtime.ReadMemStats(&after)
	if allocated := after.TotalAlloc - before.TotalAlloc; allocated > 16<<20 {
		t.Errorf("allocated %d bytes, want at most 16 MiB", allocated)
	}
	if found.version.source != "" || !found.finding.Empty() {
		t.Errorf("found %+v, want no version and no finding", found)
	}
	// A real Go ELF binary, whose name table is not compressed, still reports its version.
	path := filepath.Join(t.TempDir(), "tool")
	buildGo(t, "example.com/elf", "amd64", path, "GOOS=linux")
	built, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	found = inspection{format: formatELF, complete: true}
	state = newQueryState(nil, testSeams(), "linux")
	if !state.readVersion(bytes.NewReader(built), int64(len(built)), &found) ||
		found.version.modulePath != "example.com/elf" {
		t.Errorf("real ELF: found %+v, want module path example.com/elf", found.version)
	}
}

// TestACachedVersionKeepsOnlyItsOwnBytes: the build information string debug/buildinfo returns
// has every build setting, such as a long -ldflags, and the module path and version it parses are
// cut from it, so the values readVersion keeps, which the inspection cache retains, are copies.
// A binary with 120 KiB of -ldflags, under Linux's 128 KiB limit on one environment string,
// leaves well under that alive once read.
func TestACachedVersionKeepsOnlyItsOwnBytes(t *testing.T) {
	path := filepath.Join(t.TempDir(), "tool")
	padding := strings.Repeat("A", 120<<10)
	buildGo(t, "example.com/tool", runtime.GOARCH, path, "GOFLAGS=-ldflags=-X=main.pad="+padding)
	image, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	state := newQueryState(nil, testSeams(), runtime.GOOS)
	format := formatOf(image[:8])
	var before, after runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&before)
	found := inspection{format: format, complete: true}
	state.readVersion(bytes.NewReader(image), int64(len(image)), &found)
	runtime.GC()
	runtime.ReadMemStats(&after)
	if found.version.modulePath != "example.com/tool" {
		t.Fatalf("version = %+v, want module path example.com/tool", found.version)
	}
	if retained := int64(after.HeapAlloc) - int64(before.HeapAlloc); retained > 32<<10 {
		t.Errorf("%d bytes retained after the read, want under 32 KiB", retained)
	}
	runtime.KeepAlive(found)
	runtime.KeepAlive(image)
}

// allocatedBy reports the bytes the Go runtime allocated while read ran.
func allocatedBy(read func()) uint64 {
	var before, after runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&before)
	read()
	runtime.ReadMemStats(&after)
	return after.TotalAlloc - before.TotalAlloc
}

// TestManySectionsNamingOneLongNameAreNotParsed: an ELF file of 1,000 sections that each name
// the same 64 KiB string, which debug/elf would copy into every section's name, 64 MiB from
// 130 KB of file, is not parsed, and allocates nothing like that.
func TestManySectionsNamingOneLongNameAreNotParsed(t *testing.T) {
	const sections, nameLength = 1000, 64 << 10
	sectionsAt := 64
	namesAt := sectionsAt + sections*64
	image := make([]byte, namesAt+nameLength+2)
	copy(image, "\x7fELF\x02\x01\x01")
	binary.LittleEndian.PutUint16(image[16:], 2)
	binary.LittleEndian.PutUint16(image[18:], 0x3e)
	binary.LittleEndian.PutUint32(image[20:], 1)
	binary.LittleEndian.PutUint64(image[40:], uint64(sectionsAt))
	binary.LittleEndian.PutUint16(image[52:], 64)
	binary.LittleEndian.PutUint16(image[58:], 64)
	binary.LittleEndian.PutUint16(image[60:], sections)
	binary.LittleEndian.PutUint16(image[62:], 1) // e_shstrndx
	for index := range sections {
		entry := image[sectionsAt+index*64:]
		binary.LittleEndian.PutUint32(entry[0:], 1) // sh_name, the long string
		binary.LittleEndian.PutUint32(entry[4:], 1) // SHT_PROGBITS
	}
	names := image[sectionsAt+64:]
	binary.LittleEndian.PutUint32(names[4:], 3) // SHT_STRTAB
	binary.LittleEndian.PutUint64(names[24:], uint64(namesAt))
	binary.LittleEndian.PutUint64(names[32:], nameLength+2)
	copy(image[namesAt+1:], bytes.Repeat([]byte("A"), nameLength))
	state := newQueryState(nil, testSeams(), "linux")
	found := inspection{format: formatELF, complete: true}
	allocated := allocatedBy(func() {
		state.readVersion(bytes.NewReader(image), int64(len(image)), &found)
	})
	if allocated > 16<<20 || found.version.source != "" || !found.finding.Empty() {
		t.Errorf("allocated %d bytes, found %+v, want at most 16 MiB, no version, no finding",
			allocated, found)
	}
}

// changingReader serves before the first time a byte is read and after every later time, so
// what a check reads and what a parser reads again differ.
type changingReader struct {
	before, after []byte
	read          map[int64]bool
}

func (reader *changingReader) ReadAt(buffer []byte, offset int64) (int, error) {
	source := reader.before
	if reader.read[offset] {
		source = reader.after
	}
	reader.read[offset] = true
	if offset >= int64(len(source)) {
		return 0, io.EOF
	}
	count := copy(buffer, source[offset:])
	if count < len(buffer) {
		return count, io.EOF
	}
	return count, nil
}

// TestAnELFRewrittenAfterItsCheckIsParsedAsChecked: a file whose section name table is
// uncompressed when checked and compressed, claiming 64 MiB, when read again is parsed from the
// bytes that were checked, so it allocates nothing like 64 MiB.
func TestAnELFRewrittenAfterItsCheckIsParsedAsChecked(t *testing.T) {
	var payload bytes.Buffer
	chdr := make([]byte, 24)
	binary.LittleEndian.PutUint32(chdr[0:], 1)      // ELFCOMPRESS_ZLIB
	binary.LittleEndian.PutUint64(chdr[8:], 64<<20) // ch_size
	payload.Write(chdr)
	writer := zlib.NewWriter(&payload)
	if _, err := writer.Write(make([]byte, 64<<20)); err != nil {
		t.Fatal(err)
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	checked := append(smallELF(), payload.Bytes()...)
	rewritten := append([]byte(nil), checked...)
	shstrtab := rewritten[len(rewritten)-payload.Len()-64:]
	binary.LittleEndian.PutUint64(shstrtab[8:], 0x800) // SHF_COMPRESSED
	binary.LittleEndian.PutUint64(shstrtab[24:], uint64(len(checked)-payload.Len()))
	binary.LittleEndian.PutUint64(shstrtab[32:], uint64(payload.Len()))
	reader := &changingReader{before: checked, after: rewritten, read: map[int64]bool{}}
	state := newQueryState(nil, testSeams(), "linux")
	found := inspection{format: formatELF, complete: true}
	allocated := allocatedBy(func() {
		state.readVersion(reader, int64(len(checked)), &found)
	})
	if allocated > 16<<20 {
		t.Errorf("allocated %d bytes, want at most 16 MiB", allocated)
	}
}

// stagedReader serves stages[n] to the nth read and the last stage to every read after, so
// two reads of the same bytes can see a file before and after a rewrite.
type stagedReader struct {
	stages [][]byte
	reads  int
}

func (reader *stagedReader) ReadAt(buffer []byte, offset int64) (int, error) {
	source := reader.stages[min(reader.reads, len(reader.stages)-1)]
	reader.reads++
	if offset >= int64(len(source)) {
		return 0, io.EOF
	}
	count := copy(buffer, source[offset:])
	if count < len(buffer) {
		return count, io.EOF
	}
	return count, nil
}

// TestOverlappingELFHeadersAreNotParsed: program headers laid over the section headers are read
// before them, so a file whose name table is compressed, claiming 64 MiB, when the program
// headers are read, and uncompressed when the section headers are, would pass the check with the
// later bytes while debug/elf was served the earlier ones. The overlap is refused, so it
// allocates nothing like 64 MiB.
func TestOverlappingELFHeadersAreNotParsed(t *testing.T) {
	var payload bytes.Buffer
	chdr := make([]byte, 24)
	binary.LittleEndian.PutUint32(chdr[0:], 1)      // ELFCOMPRESS_ZLIB
	binary.LittleEndian.PutUint64(chdr[8:], 64<<20) // ch_size
	payload.Write(chdr)
	writer := zlib.NewWriter(&payload)
	if _, err := writer.Write(make([]byte, 64<<20)); err != nil {
		t.Fatal(err)
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	clean := append(smallELF(), payload.Bytes()...)
	sectionsAt := len(clean) - payload.Len() - 3*64
	binary.LittleEndian.PutUint64(clean[32:], uint64(sectionsAt)) // e_phoff, over the sections
	binary.LittleEndian.PutUint16(clean[56:], 4)                  // e_phnum, 224 bytes
	compressed := append([]byte(nil), clean...)
	shstrtab := compressed[sectionsAt+2*64:]
	binary.LittleEndian.PutUint64(shstrtab[8:], 0x800) // SHF_COMPRESSED
	binary.LittleEndian.PutUint64(shstrtab[24:], uint64(len(clean)-payload.Len()))
	binary.LittleEndian.PutUint64(shstrtab[32:], uint64(payload.Len()))
	// The header's two reads see the clean file, the program headers' read the compressed one,
	// and every read after the clean one.
	reader := &stagedReader{stages: [][]byte{clean, clean, compressed, clean}}
	state := newQueryState(nil, testSeams(), "linux")
	found := inspection{format: formatELF, complete: true}
	allocated := allocatedBy(func() {
		state.readVersion(reader, int64(len(clean)), &found)
	})
	if allocated > 16<<20 {
		t.Errorf("allocated %d bytes, want at most 16 MiB", allocated)
	}
}

// TestManySymbolsNamingOneLongNameAllocateLittle: a Mach-O with the Go build information section
// and 2,048 symbols that each name the same 64 KiB string, which debug/macho would copy into
// every symbol's name, 128 MiB from 100 KB of file, allocates nothing like that, since its
// symbol table is not parsed.
func TestManySymbolsNamingOneLongNameAllocateLittle(t *testing.T) {
	const symbols, nameLength = 2048, 64 << 10
	image := craftedGoMachO()
	symbolsAt := len(image)
	namesAt := symbolsAt + symbols*16
	image = append(image, make([]byte, symbols*16+nameLength+2)...)
	for index := range symbols {
		binary.LittleEndian.PutUint32(image[symbolsAt+index*16:], 1) // n_strx, the long string
	}
	copy(image[namesAt+1:], bytes.Repeat([]byte("A"), nameLength))
	symtab := image[32+72+80:]
	binary.LittleEndian.PutUint32(symtab[8:], uint32(symbolsAt)) // symoff
	binary.LittleEndian.PutUint32(symtab[12:], symbols)          // nsyms
	binary.LittleEndian.PutUint32(symtab[16:], uint32(namesAt))  // stroff
	binary.LittleEndian.PutUint32(symtab[20:], nameLength+2)     // strsize
	state := newQueryState(nil, testSeams(), "darwin")
	found := inspection{format: formatMachO, complete: true}
	allocated := allocatedBy(func() {
		state.readVersion(bytes.NewReader(image), int64(len(image)), &found)
	})
	if allocated > 16<<20 {
		t.Errorf("allocated %d bytes, want at most 16 MiB", allocated)
	}
}

// TestELFTablesPastTheFileAllocateNothing: a 64-byte ELF header claiming 1,024 sections and 256
// program headers of 65,535 bytes each, 84 MB of tables, allocates nothing like that, since
// neither entries of that size nor tables that do not fit in the file are read.
func TestELFTablesPastTheFileAllocateNothing(t *testing.T) {
	image := make([]byte, 64)
	copy(image, "\x7fELF\x02\x01\x01")
	binary.LittleEndian.PutUint16(image[16:], 2)
	binary.LittleEndian.PutUint16(image[18:], 0x3e)
	binary.LittleEndian.PutUint32(image[20:], 1)
	binary.LittleEndian.PutUint64(image[32:], 64) // e_phoff
	binary.LittleEndian.PutUint64(image[40:], 64) // e_shoff
	binary.LittleEndian.PutUint16(image[52:], 64)
	binary.LittleEndian.PutUint16(image[54:], 0xffff) // e_phentsize
	binary.LittleEndian.PutUint16(image[56:], maxELFPrograms)
	binary.LittleEndian.PutUint16(image[58:], 0xffff) // e_shentsize
	binary.LittleEndian.PutUint16(image[60:], maxELFSections)
	binary.LittleEndian.PutUint16(image[62:], 1)
	state := newQueryState(nil, testSeams(), "linux")
	found := inspection{format: formatELF, complete: true}
	allocated := allocatedBy(func() {
		state.readVersion(bytes.NewReader(image), int64(len(image)), &found)
	})
	if allocated > 1<<20 || found.version.source != "" {
		t.Errorf("allocated %d bytes, found %+v, want at most 1 MiB and no version", allocated,
			found)
	}
}

// zeroTail serves head and then zeros up to size bytes, a large file without its bytes in memory.
type zeroTail struct {
	head []byte
	size int64
}

func (reader zeroTail) ReadAt(buffer []byte, offset int64) (int, error) {
	if offset >= reader.size {
		return 0, io.EOF
	}
	count := int(min(int64(len(buffer)), reader.size-offset))
	clear(buffer[:count])
	if offset < int64(len(reader.head)) {
		copy(buffer[:count], reader.head[offset:])
	}
	if count < len(buffer) {
		return count, io.EOF
	}
	return count, nil
}

// TestOversizedELFEntriesAllocateNothing: a 100 MB ELF file whose header claims 1,024 sections
// and 256 program headers of 65,535 bytes each, 84 MB of tables that fit in the file, allocates
// nothing like that, since entries of any size but the one the class defines are not read.
func TestOversizedELFEntriesAllocateNothing(t *testing.T) {
	if raceEnabled {
		t.Skip("the race detector inflates allocations")
	}
	header := make([]byte, 64)
	copy(header, "\x7fELF\x02\x01\x01")
	binary.LittleEndian.PutUint16(header[16:], 2)
	binary.LittleEndian.PutUint16(header[18:], 0x3e)
	binary.LittleEndian.PutUint32(header[20:], 1)
	binary.LittleEndian.PutUint64(header[32:], 64)     // e_phoff
	binary.LittleEndian.PutUint64(header[40:], 20<<20) // e_shoff
	binary.LittleEndian.PutUint16(header[52:], 64)
	binary.LittleEndian.PutUint16(header[54:], 0xffff) // e_phentsize
	binary.LittleEndian.PutUint16(header[56:], maxELFPrograms)
	binary.LittleEndian.PutUint16(header[58:], 0xffff) // e_shentsize
	binary.LittleEndian.PutUint16(header[60:], maxELFSections)
	binary.LittleEndian.PutUint16(header[62:], 1)
	image := zeroTail{head: header, size: 100 << 20}
	state := newQueryState(nil, testSeams(), "linux")
	found := inspection{format: formatELF, complete: true}
	allocated := allocatedBy(func() {
		state.readVersion(image, image.size, &found)
	})
	if allocated > 1<<20 || found.version.source != "" || !found.finding.Empty() {
		t.Errorf("allocated %d bytes, found %+v, want at most 1 MiB, no version and no finding",
			allocated, found)
	}
}
