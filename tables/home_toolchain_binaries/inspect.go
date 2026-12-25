package home_toolchain_binaries

import (
	"bytes"
	"context"
	"crypto/sha256"
	"debug/buildinfo"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"path"
	"path/filepath"
	"runtime"
	"runtime/debug"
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

// maxHashBytesPerQuery bounds the bytes one scan reads for hashes and signatures that the cache
// did not already have, so a first query on a computer with many large binaries cannot take
// minutes. A file past it is listed without a sha256. Where the files before it are cached, a
// later query hashes it. Where nothing is cached, on Windows and on a network or userspace
// filesystem, the same files come first in every query, so only a query with a name constraint
// for fewer binaries hashes it.
const maxHashBytesPerQuery = 4 << 30

// maxVersionBytes bounds the bytes read from one binary for its Go build information, which
// debug/buildinfo finds by parsing the executable's headers, and for a Mach-O its symbol table.
// The largest measured, a 24 MB Go binary, read 1.5 MB.
const maxVersionBytes = 32 << 20

// maxModuleInfoBytes bounds each string debug/buildinfo reads from a binary's build information
// once it has found it: the toolchain version and the module information.
// runtime/debug.ParseBuildInfo splits the module information into a string for each line and
// each tab-separated field before it checks a line's field count, about 16 bytes of headers
// for each byte at worst, so 2 MiB of tabs in one module record allocates 37 MiB. The largest
// measured on the development Mac, of go-test-coverage, is under 3 KB.
const maxModuleInfoBytes = 256 << 10

// buildInfoMagic starts the build information blob debug/buildinfo reads.
var buildInfoMagic = []byte("\xff Go buildinf:")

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

// queryState is what one scan shares across homes: the names a `name =` constraint asks for,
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
	// users is the names a `user =` constraint asks for, or nil, and roster the rows the scan read
	// from osquery's users table.
	users  map[string]struct{}
	roster []map[string]string
	// listPrefix lists the prefix's bin directory, fsscan.ListEntriesUnder outside tests, which
	// give entries owners other than the account running them.
	listPrefix func(root, rel string, limit int) ([]fsscan.ListedEntry, bool, error)
	// fileStorage classifies the filesystem of an open file, fsscan.FileStorage outside tests,
	// which cannot mount a network filesystem.
	fileStorage func(*os.File) fsscan.ErrClass
	// maxRows and maxOutputBytes are the scan's caps, the constants of the same names outside tests.
	maxRows, maxOutputBytes int
	// maxModuleInfo is maxModuleInfoBytes, lowered by tests.
	maxModuleInfo int64
	// budgetRemains reports whether the time budget and the query's context allow another read of
	// the Homebrew prefix, the homes using projectscan.HomeScope.Continue instead,
	// fsscan.BudgetRemains outside tests, which spend the budget at a chosen step.
	budgetRemains func(ctx context.Context, deadline time.Time) bool
	// readLink reads a link's text, fsscan.ReadLinkBeneath outside tests, which replace the
	// link while it is read.
	readLink func(base, relDir, name string) (string, error)
}

// newQueryState returns the state for one scan on goos.
func newQueryState(names map[string]struct{}, seams projectscan.Seams, goos string) *queryState {
	return &queryState{names: names, seams: seams, goos: goos, host: currentHost(), now: time.Now,
		maxHashSize: maxHashSize, maxHashBytes: maxHashBytesPerQuery, maxVersionBytes: maxVersionBytes,
		listPrefix: fsscan.ListEntriesUnder, fileStorage: fsscan.FileStorage, maxRows: maxRows,
		maxOutputBytes: maxOutputBytes,
		maxModuleInfo:  maxModuleInfoBytes, readLink: fsscan.ReadLinkBeneath,
		budgetRemains: fsscan.BudgetRemains}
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
// for a regular file that is not executable, which is not listed. A regular file whose listing
// has no execute bit is skipped before it is opened, so a data file another account owns gives no
// owner_mismatch row, and the open file's own mode is checked again after the open.
func (query *queryState) inspectEntry(account fsscan.UserHome, homeStorage fsscan.ErrClass,
	dir string, entry fsscan.ListedEntry) (row, bool) {
	if query.notExecutable(entry) {
		return row{}, false
	}
	result := row{Entry: binaryEntry{Directory: dir, Name: entry.Name, Type: typeFile}}
	rel := path.Join(dir, entry.Name)
	if entry.Kind == os.ModeSymlink {
		result.Entry.Type = typeSymlink
		target, link, finding := query.followLink(account.Path, homeStorage, dir, entry.Name,
			entry.Owner, &result.Entry)
		if finding.Code == warnLinkUnreadable && finding.Class == fsscan.ClassAbsent {
			return row{}, false // removed since the listing, as a file is
		}
		if !finding.Empty() || target == "" {
			result.Warning = finding
			result.ScanComplete = finding.Empty()
			return withValuesChecked(result), true
		}
		// The target is opened by the path the link's text gave, so a link repointed after it
		// was read, and its old target rewritten, would pair the old text with new content.
		// The link is checked again once the target is read.
		inspected, listed := query.inspectFile(account, homeStorage, target, "", result)
		if listed && !query.linkUnchanged(account.Path, dir, entry.Name, link,
			result.Entry.LinkTarget) {
			inspected = row{Entry: binaryEntry{Directory: dir, Name: entry.Name, Type: typeSymlink},
				Warning: projectscan.Warning{Code: warnFileChanged}}
		}
		return withValuesChecked(inspected), listed
	}
	listedOwner := ""
	if entry.Kind == 0 {
		listedOwner = entry.Owner
	}
	result, listed := query.inspectFile(account, homeStorage, rel, listedOwner, result)
	return withValuesChecked(result), listed
}

// linkUnchanged reports whether the link name in dir still has the identity before and the text
// text, as followLink read them.
func (query *queryState) linkUnchanged(home, dir, name string, before linkID, text string) bool {
	after, err := linkIdentity(home, dir, name)
	if err != nil || after != before {
		return false
	}
	again, err := query.readLink(home, filepath.FromSlash(dir), name)
	return err == nil && again == text
}

// notExecutable reports whether a listed entry is a regular file whose listing has no execute
// bit, which gives no row and no diagnostic. Windows has no execute bit.
func (query *queryState) notExecutable(entry fsscan.ListedEntry) bool {
	return entry.Kind == 0 && query.goos != "windows" && entry.Perm&0o111 == 0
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
// the target's path relative to the home when it is followed, and sets the link columns. The
// link's identity is read before and after its text, and a link that is not the one read both
// times, or whose owner is not listedOwner, the owner its listing gave, was replaced since the
// listing: in the Homebrew prefix, where the listed owner decides whose row it is, a root-owned
// replacement would otherwise be reported under that owner. The owner is checked before the text is
// read, and a read that fails is checked against the identity again, so a link replaced while it
// is read is reported as changed rather than unreadable. Its row has no link columns. It also
// returns the link's identity, for linkUnchanged once a followed target is read.
func (query *queryState) followLink(home string, homeStorage fsscan.ErrClass, dir, name,
	listedOwner string, entry *binaryEntry) (string, linkID, projectscan.Warning) {
	if query.goos == "windows" {
		// pkg/fsscan has no link reader on Windows, so a link is listed and not followed.
		entry.LinkStatus = linkNotFollowed
		return "", linkID{}, projectscan.Warning{}
	}
	before, err := linkIdentity(home, dir, name)
	if err == nil && before.owner != "" && before.owner != listedOwner {
		return "", linkID{}, projectscan.Warning{Code: warnFileChanged}
	}
	var text string
	if err == nil {
		text, err = query.readLink(home, filepath.FromSlash(dir), name)
		// A link replaced by another file after its identity was read fails readlinkat with
		// EINVAL, so a failed read is checked against the identity again.
		if err != nil && fsscan.ClassifyError(err) != fsscan.ClassAbsent {
			if after, afterErr := linkIdentity(home, dir, name); afterErr != nil {
				err = afterErr
			} else if after != before {
				return "", linkID{}, projectscan.Warning{Code: warnFileChanged}
			}
		}
	}
	if errors.Is(err, errNotLink) {
		return "", linkID{}, projectscan.Warning{Code: warnFileChanged}
	}
	if err != nil {
		entry.LinkStatus = linkNotFollowed
		return "", linkID{}, projectscan.Warning{Code: warnLinkUnreadable, Class: fsscan.ClassifyError(err)}
	}
	if after, err := linkIdentity(home, dir, name); err != nil || after != before {
		return "", linkID{}, projectscan.Warning{Code: warnFileChanged}
	}
	entry.LinkTarget = text
	target, result := fsscan.FollowLinkText(home, homeStorage, filepath.FromSlash(dir), text,
		query.seams.LinkChecks())
	switch result {
	case fsscan.LinkFollowed:
		entry.LinkStatus = linkFollowed
		return target, before, projectscan.Warning{}
	case fsscan.LinkAbsent:
		entry.LinkStatus = linkDangling
	default:
		entry.LinkStatus = linkNotFollowed
	}
	return "", linkID{}, projectscan.Warning{}
}

// inspectFile opens rel, relative to the home, and fills in the file columns of result. A
// regular file with no execute bit is not listed unless it is a link's target. listedOwner is the
// owner the listing gave a regular file entry, or "": a file opened with another owner was
// replaced since the listing, and in the Homebrew prefix, where the listed owner decides whose
// row it is, a root-owned replacement passes the owner check, so it is reported as changed.
func (query *queryState) inspectFile(account fsscan.UserHome, homeStorage fsscan.ErrClass,
	rel, listedOwner string, result row) (row, bool) {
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
	if owner, known := fileOwner(info); listedOwner != "" && known && owner != listedOwner {
		result.Warning = projectscan.Warning{Code: warnFileChanged}
		return result, true
	}
	before, identified := fileIdentity(info)
	result.Entry.Size, result.Entry.Modified, result.Entry.Stat = info.Size(), info.ModTime().Unix(), true
	// A home on a network or userspace filesystem reports times from another clock, so a
	// settled time there proves nothing about a later write, and nothing read there is cached or
	// taken from the cache. The same holds for a file on such a filesystem mounted inside a
	// local home, where its directory is not, so the open file's own filesystem is asked too.
	cacheable := identified && homeStorage == fsscan.ClassNone &&
		query.fileStorage(file) == fsscan.ClassNone
	if cached, hit := lookup(before, cacheable); hit {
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
	if inspection.cacheable && before.settledBefore(start) {
		store(before, cacheable, inspection)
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

// noteBudget records that the scan's byte budget stopped the reads, leaving the row incomplete
// and uncached. It replaces an earlier finding, such as signature_no_matching_slice, which does
// not say why the hash is missing, while the budget's does and is the one a later query can
// clear.
func (found *inspection) noteBudget(limit int64) {
	found.finding = projectscan.Warning{Code: warnHashBudgetReached, Limit: limit}
	found.complete = false
	found.cacheable = false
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
		// The signature's reads count toward the scan's byte budget, as the hash's do, and stop
		// at what the budget has left.
		var failure error
		counted := &countingReader{file: file, limit: query.maxHashBytes - query.hashedBytes,
			failed: &failure}
		signature, err := machosig.Read(counted, info.Size(), query.host)
		query.hashedBytes += counted.read
		switch {
		case counted.refused:
			// The budget's refusal, which the parser can report as another failure.
			found.noteBudget(query.maxHashBytes)
			return found
		case failure != nil:
			// A read the file failed, which the parser can report as a malformed or undecided
			// signature, or not at all.
			return inspection{format: found.format, finding: projectscan.Warning{
				Code: warnFileUnreadable, Class: fsscan.ClassifyError(failure)}}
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
			found.noteBudget(query.maxHashBytes)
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
		found.noteBudget(query.maxHashBytes)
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
// section, and for an ELF or PE file only when pinELF or pinPE admits its headers. A binary with
// none, or that debug/buildinfo cannot parse, gets no version and no finding, with four exceptions.
// A Mach-O whose section is not inside its segment, or starts with Go's header, or that has the section and more than
// maxMachOSegments segments, gets version_not_read. So does module information with a broken line,
// unless it is sound through its mod line, when its version is reported. A read the file
// fails, which a parser can report as a file with no build information, gives version_not_read
// with its reason and leaves the inspection uncached, so the hash read after it is still
// reported. The reads count toward the scan's byte budget and stop at maxVersionBytes. The bytes debug/buildinfo is given,
// from the file or from the headers pinned in memory, stop at maxVersionBytes too, since a
// pinned header's bytes are not read from the file again, and many segments mapping them would
// otherwise let its search copy gigabytes without reading the file. It returns false when the
// budget stopped it, so the hash is not read either.
func (query *queryState) readVersion(file io.ReaderAt, size int64, found *inspection) bool {
	var failure error
	proceed := query.readVersionRecording(file, size, found, &failure)
	if failure != nil {
		found.version = goVersion{}
		found.note(projectscan.Warning{Code: warnVersionNotRead, Class: fsscan.ClassifyError(failure)})
		found.cacheable = false
	}
	return proceed
}

// readVersionRecording is readVersion, recording in failure the first read the file failed.
func (query *queryState) readVersionRecording(file io.ReaderAt, size int64, found *inspection,
	failure *error) bool {
	budget := query.maxHashBytes - query.hashedBytes
	counted := &countingReader{file: file, limit: min(query.maxVersionBytes, budget),
		failed: failure}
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
			var checked, parsed io.ReaderAt
			var has bool
			if checked, parsed, err = pinMachO(slice, length); err == nil {
				has, err = machosig.HasSection(checked, length, goBuildInfoSection)
			}
			// An image pinMachO could not pin is checked for HasSection's finding, never parsed.
			// One that passes that check and has no parsed reader has too many segments.
			if err == nil && (!has || parsed == nil) {
				if has {
					found.note(projectscan.Warning{Code: warnVersionNotRead, Limit: maxMachOSegments})
				}
				return true
			}
			image = parsed
		}
		if err != nil && !counted.refused {
			return true
		}
	}
	if (found.format == formatELF || found.format == formatPE) && !counted.refused {
		pin := pinELF
		if found.format == formatPE {
			pin = pinPE
		}
		pinned, parse, err := pin(image, size)
		switch {
		case counted.refused:
			// The budget's refusal is reported below.
		case err != nil || !parse:
			return true // no version, as for any file whose build information is not read
		default:
			image = pinned
		}
	}
	var build *buildinfo.BuildInfo
	err := errBudgetReached
	parsed := &countingReader{file: image, limit: query.maxVersionBytes, failed: failure}
	blob := &buildInfoReader{file: parsed, limit: query.maxModuleInfo}
	if !counted.refused {
		build, err = buildinfo.Read(blob)
	}
	switch {
	case counted.refused && budget <= query.maxVersionBytes:
		found.noteBudget(query.maxHashBytes)
		return false
	case counted.refused, parsed.refused:
		found.note(projectscan.Warning{Code: warnVersionNotRead, Limit: query.maxVersionBytes})
	case blob.refused:
		found.note(projectscan.Warning{Code: warnVersionNotRead, Limit: query.maxModuleInfo})
	case err != nil && *failure != nil:
		// readVersion reports the failed read with its reason.
	case err != nil:
		build, broken := blob.throughModule(err)
		if build != nil {
			found.version = versionFrom(build)
		} else if broken || found.format == formatMachO && goVersionUnread(image) {
			found.note(projectscan.Warning{Code: warnVersionNotRead})
		} else if counted.refused {
			// The look at the section took the last of the bytes, so what it has is not known.
			if budget <= query.maxVersionBytes {
				found.noteBudget(query.maxHashBytes)
				return false
			}
			found.note(projectscan.Warning{Code: warnVersionNotRead, Limit: query.maxVersionBytes})
		}
	default:
		found.version = versionFrom(build)
	}
	return true
}

// versionFrom is the goVersion of build.
func versionFrom(build *buildinfo.BuildInfo) goVersion {
	return goVersion{version: detached(build.Main.Version), modulePath: detached(build.Main.Path),
		goVersion: detached(build.GoVersion), source: versionSourceGo}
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

// errBudgetReached is a read the scan's byte budget, or a per-file limit, does not cover.
var errBudgetReached = errors.New("the query's byte budget is spent")

// countingReader counts the bytes read through it, and refuses a read past limit of them, which
// it records in refused, since a parser can report the refusal as a malformed file. For the same
// reason, when failed is set, it records there the first error a read returned other than the
// end of the file or a refusal.
type countingReader struct {
	file        io.ReaderAt
	read, limit int64
	refused     bool
	failed      *error
}

func (reader *countingReader) ReadAt(buffer []byte, offset int64) (int, error) {
	if int64(len(buffer)) > reader.limit-reader.read {
		reader.refused = true
		return 0, errBudgetReached
	}
	count, err := reader.file.ReadAt(buffer, offset)
	reader.read += int64(count)
	if err != nil && reader.failed != nil && *reader.failed == nil && !errors.Is(err, io.EOF) &&
		!errors.Is(err, errBudgetReached) {
		*reader.failed = err
	}
	return count, err
}

// buildInfoReader refuses, once a read has returned the build information magic anywhere in its
// bytes, any later read longer than limit, and records that in refused. debug/buildinfo reads the
// blob's header and then each of its strings in one read of the string's length, or in 10 MiB
// chunks for a longer one, so this bounds the module information runtime/debug.ParseBuildInfo
// splits before it is parsed. A read before the magic is seen, such as the search for it in
// 1 MiB chunks, is not limited. The magic is looked for anywhere in a read, not only at its
// start: debug/buildinfo's search finds it inside a chunk, and then reads the header without
// checking the magic again, through whichever segment or section maps that address first, so
// with overlapping segments neither read need start with it. The search only succeeds on bytes
// a read returned, so no blob is parsed before the limit applies. A file whose data holds the
// magic out of alignment before its real blob gets version_not_read when the search's next
// chunk is refused.
type buildInfoReader struct {
	file    io.ReaderAt
	limit   int64
	found   bool
	refused bool
	// last is what the last three reads after the magic returned, for throughModule.
	last [3][]byte
}

func (reader *buildInfoReader) ReadAt(buffer []byte, offset int64) (int, error) {
	if reader.found && int64(len(buffer)) > reader.limit {
		reader.refused = true
		return 0, errBudgetReached
	}
	count, err := reader.file.ReadAt(buffer, offset)
	if reader.found {
		reader.last = [3][]byte{reader.last[1], reader.last[2], bytes.Clone(buffer[:count])}
	}
	if bytes.Contains(buffer[:count], buildInfoMagic) {
		reader.found = true
	}
	return count, err
}

// throughModule parses the module information debug/buildinfo.Read refused with failure as far as
// its first mod line, or returns nil when that part is not sound or failure is about something
// else. broken reports that a line of the module information is what was refused.
// runtime/debug.ParseBuildInfo refuses all of it for one broken line, such as a build
// setting's, after the module's own. debug/buildinfo reads the module information last, after
// its length or address, and the toolchain version before that.
func (reader *buildInfoReader) throughModule(failure error) (build *buildinfo.BuildInfo, broken bool) {
	// The 16 bytes of framing at each end, as debug/buildinfo strips them.
	modules := string(reader.last[2])
	if len(modules) < 33 || modules[len(modules)-17] != '\n' {
		return nil, false
	}
	modules = modules[16 : len(modules)-16]
	// The same text gives the same error, which tells a broken line from any other failure.
	if _, err := debug.ParseBuildInfo(modules); err == nil || err.Error() != failure.Error() {
		return nil, false
	}
	end := 0
	for line := range strings.Lines(modules) {
		end += len(line)
		if strings.HasPrefix(line, "mod\t") {
			build, err := debug.ParseBuildInfo(modules[:end])
			if err != nil || !validModulePath(build.Main.Path) {
				return nil, true
			}
			build.GoVersion = string(reader.last[0])
			return build, true
		}
	}
	return nil, true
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
// file is stored only when its times settled before the read, see settleWindow, and only when
// the home and the file are on local filesystems. It is bounded: when full, one entry, chosen at
// random by Go's map iteration, makes room for each new one, so a home whose binaries are replaced
// constantly cannot grow it, and a query visiting more files than it holds still finds most of
// them on the next query. Where a file has no identity, on Windows, nothing is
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
	if _, present := cache[id]; !present && len(cache) >= maxCachedInspections {
		for evicted := range cache {
			delete(cache, evicted)
			break
		}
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
