package home_toolchain_binaries

import (
	"crypto/sha256"
	"debug/buildinfo"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"io"
	"math"
	"os"
	"path"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"time"

	"github.com/macadmins/osquery-extension/pkg/fsscan"
	"github.com/macadmins/osquery-extension/pkg/machosig"
	"github.com/macadmins/osquery-extension/pkg/projectscan"
	"github.com/macadmins/osquery-extension/pkg/redact"
)

// Inspection reads a binary from one descriptor, opened with symbolic links refused at every
// component from the home: its first bytes for the format, its whole content for the SHA-256,
// and on macOS its embedded code signature. The descriptor is checked again after the reads, and
// a file whose identity, size or modification time changed meanwhile is reported without the
// values read from it. Nothing is executed: not the binary, and not codesign.

// maxHashSize bounds the file a SHA-256 is computed for. The largest binary measured in a home
// on the development Mac, a Claude Code release, is about 320 MB. A larger file is listed, with
// its signature on macOS, and without a sha256.
const maxHashSize = 512 << 20

// maxHashBytesPerQuery bounds the bytes one query reads for hashes and signatures that the cache
// did not already have, so a first query on a computer with many large binaries cannot take
// minutes. A file past it is listed without a sha256, and a later query, with the files before
// it cached, hashes it.
const maxHashBytesPerQuery = 4 << 30

// maxVersionBytes bounds the bytes read from one binary for its Go build information, which
// debug/buildinfo finds by parsing the executable's headers, and for a Mach-O its symbol table.
// The largest measured, a 24 MB Go binary, read 1.5 MB.
const maxVersionBytes = 32 << 20

// goBuildInfoSection is the section the Go linker writes its build information into in a
// Mach-O. A Mach-O without it is not parsed, so a large non-Go binary's symbol table is not read.
const goBuildInfoSection = "__go_buildinfo"

// versionSourceGo is the version_source of a binary whose Go build information was read.
const versionSourceGo = "go_buildinfo"

// settleWindow is how long before a query's read both of a file's times must be for its
// inspection to be cached: longer than the coarsest timestamp tick of the filesystems a home is
// on, two seconds on FAT, so a rewrite within one tick of the times the cache recorded cannot
// happen after the read.
const settleWindow = 3 * time.Second

// The values of the type and link_status columns, and the format column's.
const (
	typeFile    = "file"
	typeSymlink = "symlink"

	linkFollowed    = "followed"
	linkNotFollowed = "not_followed"
	linkDangling    = "dangling"

	formatMachO  = "mach_o"
	formatELF    = "elf"
	formatPE     = "pe"
	formatScript = "script"
	formatOther  = "other"
)

// queryState is what one query shares across homes: the names a `name =` constraint asks for,
// or nil, the seams, and the bytes hashed so far.
type queryState struct {
	names map[string]struct{}
	seams projectscan.Seams
	goos  string
	// host is the CPU whose kernel's checks a signature is read with.
	host        machosig.Host
	hashedBytes int64
	// now is the clock a file's times are compared with before its inspection is cached.
	now func() time.Time
	// maxHashSize, maxHashBytes and maxVersionBytes are the constants of the same names, lowered
	// by tests.
	maxHashSize     int64
	maxHashBytes    int64
	maxVersionBytes int64
	// prefix is the Homebrew prefix whose bin directory is listed, or "" for none.
	prefix string
	// listPrefix lists the prefix's bin directory, fsscan.ListEntriesUnder outside tests, which
	// give entries owners other than the account running them.
	listPrefix func(root, rel string, limit int) ([]fsscan.ListedEntry, bool, error)
}

// newQueryState returns the state for one query on goos.
func newQueryState(names map[string]struct{}, seams projectscan.Seams, goos string) *queryState {
	return &queryState{names: names, seams: seams, goos: goos, host: currentHost(), now: time.Now,
		maxHashSize: maxHashSize, maxHashBytes: maxHashBytesPerQuery, maxVersionBytes: maxVersionBytes,
		listPrefix: fsscan.ListEntriesUnder}
}

// currentHost is this Mac's CPU, or where macOS does not report it, the Mac the extension's own
// architecture implies.
func currentHost() machosig.Host {
	if host, err := machosig.CurrentHost(); err == nil {
		return host
	}
	if runtime.GOARCH == "amd64" {
		return machosig.HostIntel
	}
	return machosig.HostAppleSilicon
}

// inspectEntry describes one listed entry, a regular file or a symbolic link, and reports false
// for a regular file that is not executable, which is not listed.
func (query *queryState) inspectEntry(account fsscan.UserHome, homeStorage fsscan.ErrClass,
	dir string, entry fsscan.ListedEntry) (row, bool) {
	result := row{Entry: binaryEntry{Directory: dir, Name: entry.Name, Type: typeFile}}
	rel := path.Join(dir, entry.Name)
	if entry.Kind == os.ModeSymlink {
		result.Entry.Type = typeSymlink
		target, finding := query.followLink(account.Path, homeStorage, dir, entry.Name, &result.Entry)
		if finding.Code == warnLinkUnreadable && finding.Class == fsscan.ClassAbsent {
			return row{}, false // removed since the listing, as a file is
		}
		if !finding.Empty() || target == "" {
			result.Warning = finding
			result.ScanComplete = finding.Empty()
			return withValuesChecked(result), true
		}
		rel = target
	}
	result, listed := query.inspectFile(account, homeStorage, rel, result)
	return withValuesChecked(result), listed
}

// withValuesChecked drops the values of a row that fail their grammar, and marks the row
// incomplete with a count of them.
func withValuesChecked(result row) row {
	if dropped := checkValues(&result.Entry); dropped > 0 {
		// A row with another warning reports the count beside it.
		if result.Warning.Empty() {
			result.Warning = projectscan.Warning{Code: warnValuesDropped, Count: dropped}
		} else {
			result.Warning.Dropped = dropped
		}
		result.ScanComplete = false
	}
	return result
}

// followLink reads a link's text and decides, as fsscan.FollowLinkText does, whether to read the
// file it names: one hop, to a target inside the home, on storage like the home's. It returns
// the target's path relative to the home when it is followed, and sets the link columns.
func (query *queryState) followLink(home string, homeStorage fsscan.ErrClass, dir, name string,
	entry *binaryEntry) (string, projectscan.Warning) {
	if query.goos == "windows" {
		// pkg/fsscan has no link reader on Windows, so a link is listed and not followed.
		entry.LinkStatus = linkNotFollowed
		return "", projectscan.Warning{}
	}
	text, err := fsscan.ReadLinkBeneath(home, filepath.FromSlash(dir), name)
	if err != nil {
		entry.LinkStatus = linkNotFollowed
		return "", projectscan.Warning{Code: warnLinkUnreadable, Class: fsscan.ClassifyError(err)}
	}
	entry.LinkTarget = text
	target, result := fsscan.FollowLinkText(home, homeStorage, filepath.FromSlash(dir), text,
		query.seams.LinkChecks())
	switch result {
	case fsscan.LinkFollowed:
		entry.LinkStatus = linkFollowed
		return target, projectscan.Warning{}
	case fsscan.LinkAbsent:
		entry.LinkStatus = linkDangling
	default:
		entry.LinkStatus = linkNotFollowed
	}
	return "", projectscan.Warning{}
}

// inspectFile opens rel, relative to the home, and fills in the file columns of result. A
// regular file with no execute bit is not listed unless it is a link's target.
func (query *queryState) inspectFile(account fsscan.UserHome, homeStorage fsscan.ErrClass,
	rel string, result row) (row, bool) {
	opts := query.seams.ReadOpts(0, account.OwnerID())
	// Hard links are ordinary in a bin directory: rustup links cargo, rustc and the other proxies
	// to one file. The owner check still refuses a file another account owns, and only a file with
	// an execute bit is read, so a link to a root-owned file that is not executable is not.
	opts.RefuseHardLinks = false
	file, info, err := fsscan.OpenGuardedUnder(account.Path, filepath.FromSlash(rel), opts)
	if err != nil {
		class := fsscan.ClassifyError(err)
		if result.Entry.Type == typeSymlink {
			// A target that is itself a link, or not a regular file, is a link not followed.
			switch class {
			case fsscan.ClassRefusedPath, fsscan.ClassNotRegular:
				result.Entry.LinkStatus = linkNotFollowed
				result.ScanComplete = true
				return result, true
			case fsscan.ClassAbsent:
				result.Entry.LinkStatus = linkDangling
				result.ScanComplete = true
				return result, true
			}
		}
		if class == fsscan.ClassAbsent {
			return row{}, false // removed since the listing
		}
		result.Warning = projectscan.Warning{Code: warnFileUnreadable, Class: class}
		return result, true
	}
	defer func() { _ = file.Close() }()
	if query.goos != "windows" && info.Mode().Perm()&0o111 == 0 && result.Entry.Type == typeFile {
		return row{}, false
	}
	before, identified := fileIdentity(info)
	result.Entry.Size, result.Entry.Modified, result.Entry.Stat = info.Size(), info.ModTime().Unix(), true
	if cached, hit := lookup(before, identified); hit {
		result.Entry.applyInspection(cached)
		result.ScanComplete = cached.complete
		result.Warning = cached.finding
		return result, true
	}
	start := query.now()
	inspection := query.inspectOpen(file, info)
	after, err := file.Stat()
	if err != nil || after.Size() != info.Size() || !after.ModTime().Equal(info.ModTime()) {
		result.Entry.Size, result.Entry.Modified, result.Entry.Stat = 0, 0, false
		result.Warning = projectscan.Warning{Code: warnFileChanged}
		return result, true
	}
	if afterID, ok := fileIdentity(after); ok != identified || afterID != before {
		result.Entry.Size, result.Entry.Modified, result.Entry.Stat = 0, 0, false
		result.Warning = projectscan.Warning{Code: warnFileChanged}
		return result, true
	}
	// A home on a network or userspace filesystem reports times from another clock, so a
	// settled time there proves nothing about a later write, and nothing read there is cached.
	if inspection.cacheable && homeStorage == fsscan.ClassNone && before.settledBefore(start) {
		store(before, identified, inspection)
	}
	result.Entry.applyInspection(inspection)
	result.ScanComplete = inspection.complete
	result.Warning = inspection.finding
	return result, true
}

// inspection is what reading one file's content found.
type inspection struct {
	format    string
	sha256    string
	version   goVersion
	signature machosig.Signature
	signed    bool // signature was read
	finding   projectscan.Warning
	complete  bool
	cacheable bool
}

// note records a finding that leaves the row incomplete. A row has one warning, so the first
// finding is the one reported.
func (found *inspection) note(finding projectscan.Warning) {
	if found.finding.Empty() {
		found.finding = finding
	}
	found.complete = false
}

// applyInspection copies an inspection's values to the entry.
func (entry *binaryEntry) applyInspection(found inspection) {
	entry.Format, entry.SHA256 = found.format, found.sha256
	entry.Version, entry.ModulePath = found.version.version, found.version.modulePath
	entry.GoVersion, entry.VersionSource = found.version.goVersion, found.version.source
	if found.signed {
		entry.SigningStatus = string(found.signature.Status)
		entry.CDHash = found.signature.CDHash
		entry.SigningID = found.signature.Identifier
		entry.TeamID = found.signature.TeamID
		entry.SigningValuesTooLong = 0
		for _, tooLong := range []bool{found.signature.IdentifierTooLong,
			found.signature.TeamIDTooLong} {
			if tooLong {
				entry.SigningValuesTooLong++
			}
		}
	}
}

// inspectOpen reads the format, the SHA-256 and, on macOS, the signature of the open file.
func (query *queryState) inspectOpen(file *os.File, info os.FileInfo) inspection {
	found := inspection{format: formatOther, complete: true, cacheable: true}
	var prefix [8]byte
	count, err := file.ReadAt(prefix[:], 0)
	if err != nil && !errors.Is(err, io.EOF) {
		return inspection{finding: projectscan.Warning{Code: warnFileUnreadable,
			Class: fsscan.ClassifyError(err)}}
	}
	found.format = formatOf(prefix[:count])
	if query.goos == "darwin" && found.format == formatMachO {
		// The signature's reads count toward the query's byte budget, as the hash's do, and stop
		// at what the budget has left.
		counted := &countingReader{file: file, limit: query.maxHashBytes - query.hashedBytes}
		signature, err := machosig.Read(counted, info.Size(), query.host)
		query.hashedBytes += counted.read
		switch {
		case err == nil:
			found.signature, found.signed = signature, true
		case errors.Is(err, machosig.ErrNoSlice):
			found.note(projectscan.Warning{Code: warnSignatureNoSlice})
		case errors.Is(err, machosig.ErrNotMachO):
			// IsMachO and Read decide from the same bytes, so this is a file replaced since its
			// first bytes were read, which the check after the reads reports.
			found.format = formatOther
		case errors.Is(err, machosig.ErrTooLarge):
			found.note(projectscan.Warning{Code: warnSignatureNotRead})
		case errors.Is(err, machosig.ErrUndecided):
			found.note(projectscan.Warning{Code: warnSignatureUndecided})
		case errors.Is(err, errBudgetReached):
			found.note(projectscan.Warning{Code: warnHashBudgetReached, Limit: query.maxHashBytes})
			found.cacheable = false
			return found
		default:
			return inspection{format: found.format, finding: projectscan.Warning{
				Code: warnFileUnreadable, Class: fsscan.ClassifyError(err)}}
		}
	}
	switch found.format {
	case formatMachO, formatELF, formatPE:
		// A file too large to hash is not read for a version either, and its row says why.
		if info.Size() <= query.maxHashSize && !query.readVersion(file, info.Size(), &found) {
			return found
		}
	}
	switch {
	case info.Size() > query.maxHashSize:
		found.note(projectscan.Warning{Code: warnFileTooLargeToHash, Limit: query.maxHashSize})
		return found
	case query.hashedBytes+info.Size() > query.maxHashBytes:
		found.note(projectscan.Warning{Code: warnHashBudgetReached, Limit: query.maxHashBytes})
		found.cacheable = false
		return found
	}
	digest := sha256.New()
	copied, err := io.Copy(digest, io.NewSectionReader(file, 0, info.Size()))
	query.hashedBytes += copied
	if err != nil || copied != info.Size() {
		return inspection{format: found.format, finding: projectscan.Warning{Code: warnFileUnreadable,
			Class: fsscan.ClassifyError(err)}}
	}
	found.sha256 = hex.EncodeToString(digest.Sum(nil))
	return found
}

// goVersion is what a binary's Go build information states.
type goVersion struct {
	version, modulePath, goVersion, source string
}

// readVersion reads the Go build information of the open file, size bytes long, into found: for
// a Mach-O from the slice the signature is read from, and only when it has the Go linker's
// section. A binary with none, or that debug/buildinfo cannot parse, gets no version and no
// finding. The reads count toward the query's byte budget and stop at maxVersionBytes. It
// returns false when the budget stopped it, so the hash is not read either.
func (query *queryState) readVersion(file io.ReaderAt, size int64, found *inspection) bool {
	budget := query.maxHashBytes - query.hashedBytes
	counted := &countingReader{file: file, limit: min(query.maxVersionBytes, budget)}
	defer func() { query.hashedBytes += counted.read }()
	// The section reader ends every read at the file's end, so a header claiming more than the
	// file has is not charged for bytes that are not there.
	var image io.ReaderAt = io.NewSectionReader(counted, 0, size)
	if found.format == formatMachO {
		offset, length, err := machosig.Slice(counted, size, query.host)
		if err == nil && length < 0 {
			return true // a slice table the kernel refuses has no image to read
		}
		if err == nil {
			slice := io.NewSectionReader(counted, offset, length)
			var has bool
			if has, err = machosig.HasSection(slice, length, goBuildInfoSection); err == nil && !has {
				return true
			}
			image = slice
		}
		if err != nil && !counted.refused {
			return true
		}
	}
	if found.format == formatELF && elfNamesCompressed(image) {
		return true // no version, as for any file whose build information is not read
	}
	var build *buildinfo.BuildInfo
	err := errBudgetReached
	if !counted.refused {
		build, err = buildinfo.Read(image)
	}
	switch {
	case counted.refused && budget <= query.maxVersionBytes:
		found.note(projectscan.Warning{Code: warnHashBudgetReached, Limit: query.maxHashBytes})
		found.cacheable = false
		return false
	case counted.refused:
		found.note(projectscan.Warning{Code: warnVersionNotRead, Limit: query.maxVersionBytes})
	case err == nil:
		found.version = goVersion{version: detached(build.Main.Version),
			modulePath: detached(build.Main.Path), goVersion: detached(build.GoVersion),
			source: versionSourceGo}
	}
	return true
}

// maxCachedValue bounds a build information value kept, above the longest any column's grammar
// admits, 255 bytes for a module path, so a value cut to it still fails and is counted.
const maxCachedValue = 256

// detached copies at most maxCachedValue bytes of value. runtime/debug.ParseBuildInfo cuts the
// module path and version from the whole build information string, every build setting
// included, so keeping them as they are would keep that string alive in the inspection cache.
func detached(value string) string {
	return strings.Clone(value[:min(len(value), maxCachedValue)])
}

// elfNamesCompressed reports whether an ELF file's section name table is compressed. debug/elf
// expands that table in full, to whatever size its compression header claims, inside
// elf.NewFile and before debug/buildinfo looks for build information, and the byte budget counts
// only the compressed bytes. Go's linker compresses only debug sections, never this table. The
// index is found as debug/elf finds it, through section 0's sh_link for SHN_XINDEX. A header
// that cannot be read reports false, and debug/elf then refuses the file itself.
func elfNamesCompressed(image io.ReaderAt) bool {
	header := make([]byte, 64)
	if count, _ := image.ReadAt(header, 0); count < 52 {
		return false
	}
	var order binary.ByteOrder = binary.LittleEndian
	if header[5] == 2 { // ELFDATA2MSB
		order = binary.BigEndian
	}
	wide := header[4] == 2 // ELFCLASS64
	sectionsAt, entrySize := uint64(order.Uint32(header[32:])), uint64(order.Uint16(header[46:]))
	index := uint64(order.Uint16(header[50:]))
	flagsSize, linkAt := 4, uint64(24)
	if wide {
		sectionsAt, entrySize = order.Uint64(header[40:]), uint64(order.Uint16(header[58:]))
		index = uint64(order.Uint16(header[62:]))
		flagsSize, linkAt = 8, 40
	}
	field := make([]byte, 8)
	if index == 0xffff { // SHN_XINDEX
		if _, err := image.ReadAt(field[:4], int64(sectionsAt+linkAt)); err != nil {
			return false
		}
		index = uint64(order.Uint32(field))
	}
	if index == 0 || entrySize == 0 || index > (math.MaxInt64-sectionsAt-8)/entrySize {
		return false
	}
	if _, err := image.ReadAt(field[:flagsSize], int64(sectionsAt+index*entrySize+8)); err != nil {
		return false
	}
	flags := uint64(order.Uint32(field))
	if wide {
		flags = order.Uint64(field)
	}
	return flags&0x800 != 0 // SHF_COMPRESSED
}

// errBudgetReached is a read the query's byte budget, or a per-file limit, does not cover.
var errBudgetReached = errors.New("the query's byte budget is spent")

// countingReader counts the bytes read through it, and refuses a read past limit of them, which
// it records in refused, since a parser can report the refusal as a malformed file.
type countingReader struct {
	file        io.ReaderAt
	read, limit int64
	refused     bool
}

func (reader *countingReader) ReadAt(buffer []byte, offset int64) (int, error) {
	if int64(len(buffer)) > reader.limit-reader.read {
		reader.refused = true
		return 0, errBudgetReached
	}
	count, err := reader.file.ReadAt(buffer, offset)
	reader.read += int64(count)
	return count, err
}

// formatOf names a file's format from its first eight bytes, or as many as it has.
func formatOf(prefix []byte) string {
	switch {
	case machosig.IsMachO(prefix):
		return formatMachO
	case len(prefix) >= 4 && string(prefix[:4]) == "\x7fELF":
		return formatELF
	case len(prefix) >= 2 && string(prefix[:2]) == "MZ":
		return formatPE
	case len(prefix) >= 2 && string(prefix[:2]) == "#!":
		return formatScript
	}
	return formatOther
}

// The inspection cache, keyed by a file's identity: the device, inode, size and the
// modification and status change times. A rewrite or an atomic replacement changes at least one,
// so a file that self-updates is read again on the next query, and an unchanged one is not. A
// file is stored only when its times settled before the read, see settleWindow, and only from a
// home on a local filesystem. It is bounded, and emptied when full, so a home whose binaries are
// replaced constantly cannot grow it. Where a file has no identity, on Windows, nothing is
// cached.
const maxCachedInspections = 4096

var (
	cacheMutex sync.Mutex
	cache      = make(map[fileID]inspection)
)

func lookup(id fileID, identified bool) (inspection, bool) {
	if !identified {
		return inspection{}, false
	}
	cacheMutex.Lock()
	defer cacheMutex.Unlock()
	found, hit := cache[id]
	return found, hit
}

func store(id fileID, identified bool, found inspection) {
	if !identified {
		return
	}
	cacheMutex.Lock()
	defer cacheMutex.Unlock()
	if len(cache) >= maxCachedInspections {
		clear(cache)
	}
	cache[id] = found
}

// validLinkTarget reports whether a link's text can be reported: printable ASCII, a space
// included, at most maxLinkTargetLength bytes, with no known credential format and nothing
// redact.Secret would change.
func validLinkTarget(text string) bool {
	if text == "" || len(text) > maxLinkTargetLength {
		return false
	}
	for index := 0; index < len(text); index++ {
		if text[index] < 0x20 || text[index] > 0x7e {
			return false
		}
	}
	return !redact.ContainsDistinctiveToken(text) && redact.Secret(text) == text
}
