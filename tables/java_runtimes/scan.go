package java_runtimes

import (
	"context"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strings"
	"time"

	"github.com/macadmins/osquery-extension/pkg/fsscan"
	"github.com/macadmins/osquery-extension/pkg/projectscan"
	"github.com/macadmins/osquery-extension/pkg/redact"
)

// maxEntries bounds the entries read in one folder, and maxNested those read in one runtime
// directory when its home is looked for one level below it.
const (
	maxEntries = 1000
	maxNested  = 16
)

// seams are the storage checks, replaced by tests.
var seams = projectscan.DefaultSeams()

// systemRoot is the folder the system locations are relative to. Tests replace it.
var systemRoot = defaultSystemRoot

// nameGrammar is the form of a directory name this table reports in java_home: the names
// vendors, installers and tools give runtime directories, such as zulu-21.jdk,
// temurin-21.0.2, eclipse_adoptium-17-aarch64-os_x.2, jdk-17.0.9+9, zulu@1.17.0 or
// "IntelliJ IDEA.app". A user can name a directory anything, and a name outside it is counted.
var nameGrammar = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9 ._+@-]{0,127}$`)

// validName reports whether a directory name is in nameGrammar and contains no known credential
// format.
func validName(name string) bool {
	return nameGrammar.MatchString(name) && redact.Secret(name) == name
}

// reader lists runtimes below one base: an account's home, whose files must be that account's
// and whose folders are checked for where they are stored, or the system root.
type reader struct {
	base, owner string
	home        bool
	storage     fsscan.ErrClass
	proceed     func() bool
}

// homeRows lists the runtimes in each of the account's home locations.
func homeRows(scope projectscan.HomeScope) []row {
	rd := reader{base: scope.Home, owner: scope.Owner, home: true, storage: scope.Storage,
		proceed: scope.Continue}
	var rows []row
	for _, loc := range homeLocations(runtime.GOOS) {
		if !scope.Wanted(filepath.Join(scope.Home, loc.folder)) {
			continue
		}
		found, stopped := rd.read(loc)
		rows = append(rows, found...)
		if stopped {
			break
		}
	}
	return rows
}

// systemRows lists the runtimes in each system location, within the time budget, and reports a
// stop for it or for a cancellation.
func systemRows(ctx context.Context, deadline time.Time) []row {
	root, ok := systemRoot()
	if !ok {
		return []row{{Warning: projectscan.Warning{Code: warnSystemRootUndetermined}}}
	}
	stopped := false
	rd := reader{base: root, proceed: func() bool {
		stopped = stopped || !fsscan.BudgetRemains(ctx, deadline)
		return !stopped
	}}
	var rows []row
	for _, loc := range systemLocations(runtime.GOOS) {
		found, halted := rd.read(loc)
		rows = append(rows, found...)
		if halted {
			break
		}
	}
	if stopped {
		code := warnSystemBudget
		if ctx.Err() != nil {
			code = warnSystemCancelled
		}
		rows = append(rows, row{Warning: projectscan.Warning{Code: code}})
	}
	return rows
}

// read lists the runtimes of one location: a listed row for each release file found, then a
// finding row for each problem. A finding about one runtime marks only its row incomplete, and
// one about the folder, such as a directory with no release file or a link not followed, marks
// every row of the folder incomplete. stopped reports that the budget ran out, which leaves the
// folder being read incomplete and the rest unread.
func (rd reader) read(loc location) (rows []row, stopped bool) {
	folderPath := filepath.Join(rd.base, loc.folder)
	note := func(w projectscan.Warning) row {
		return row{ProjectPath: folderPath, Entry: runtimeEntry{Location: loc.kind}, Warning: w}
	}
	if !rd.proceed() {
		return nil, true
	}
	// A home folder is probed as js_packages probes a Corepack folder, so one stored with a cloud
	// provider, or on a network or userspace filesystem the home is not on, is reported and not
	// listed. A missing folder is silent, and a link is left for the listing, which reports it.
	if rd.home {
		if finding, absent := rd.probe(loc.folder, true); absent {
			return nil, false
		} else if finding != nil {
			return []row{note(*finding)}, false
		}
	}
	names, links, truncated := loc.names, 0, false
	if names == nil {
		if !rd.proceed() {
			return nil, true
		}
		var err error
		names, links, truncated, err = fsscan.ListSubdirNames(rd.base, loc.folder, maxEntries)
		if err != nil {
			return []row{note(projectscan.Warning{Code: warnFolderUnreadable,
				Class: fsscan.ClassifyError(err)})}, false
		}
	}
	var listed, about []row
	var findings []projectscan.Warning
	if truncated {
		findings = append(findings, projectscan.Warning{Code: warnEntriesTruncated, Limit: maxEntries})
	}
	dropped, homeless, unfollowed := 0, 0, 0
	if links > 0 && !loc.quiet {
		unfollowed = links - rd.aliases(loc.folder, names)
	}
	for _, name := range names {
		if loc.suffix != "" && !strings.HasSuffix(name, loc.suffix) {
			continue
		}
		if !validName(name) {
			dropped++
			continue
		}
		if stopped = !rd.proceed(); stopped {
			break
		}
		entryRel := filepath.Join(loc.folder, name)
		// A fixed name the folder was not listed for is usually not there, which is silent.
		if loc.names != nil {
			if probe := seams.ProbeProject(rd.base, entryRel); fsscan.ClassifyError(probe) ==
				fsscan.ClassAbsent || fsscan.IsNotDirectory(probe) {
				continue
			}
		}
		if rd.home {
			if finding, absent := rd.probe(entryRel, false); absent {
				continue
			} else if finding != nil {
				findings = append(findings, *finding)
				continue
			}
		}
		found, entryFindings, sawLink, subDropped, halted := rd.entry(loc, entryRel)
		dropped += subDropped
		findings = append(findings, entryFindings...)
		for _, r := range found {
			if r.Entry.Found {
				listed = append(listed, r)
			} else {
				about = append(about, r)
			}
		}
		if halted {
			stopped = true
			break
		}
		switch {
		case len(found) > 0 || len(entryFindings) > 0 || loc.quiet:
		case sawLink:
			unfollowed++
		default:
			homeless++
		}
	}
	for _, count := range []struct {
		code  warnCode
		count int
	}{{warnEntriesDropped, dropped}, {warnHomeNotFound, homeless}, {warnLinksNotFollowed, unfollowed}} {
		if count.count > 0 {
			findings = append(findings, projectscan.Warning{Code: count.code, Count: count.count})
		}
	}
	// One finding of each kind per folder.
	seen := make(map[projectscan.Warning]bool, len(findings))
	// Keeps the first of each finding, in order.
	findings = slices.DeleteFunc(findings, func(finding projectscan.Warning) bool {
		repeated := seen[finding]
		seen[finding] = true
		return repeated
	})
	for _, r := range listed {
		r.ScanComplete = r.ScanComplete && len(findings) == 0 && !stopped
		rows = append(rows, r)
	}
	rows = append(rows, about...)
	for _, finding := range findings {
		rows = append(rows, note(finding))
	}
	return rows, stopped
}

// probe checks where a home folder or a runtime directory in it is stored before it is listed or
// read. absent reports one that is not there, or is not a directory. finding is one stored with a
// cloud provider, or on a network or userspace filesystem the home is not on, or that could not
// be opened, in which case its storage is undecided and it is not read either. A link is left for
// the listing or the read, which reports it. The cloud folder rule, a string comparison, is
// checked first for a folder, so nothing in a provider's folder is opened.
func (rd reader) probe(rel string, folder bool) (finding *projectscan.Warning, absent bool) {
	if folder && seams.UnderCloudStorage(rel) {
		return &projectscan.Warning{Code: warnFolderElsewhere, Class: fsscan.ClassCloudPlaceholder}, false
	}
	probe := seams.ProbeProject(rd.base, rel)
	switch storage := fsscan.ClassifyError(probe); {
	case storage == fsscan.ClassAbsent || fsscan.IsNotDirectory(probe):
		return nil, true
	case storage == fsscan.ClassNone, storage == fsscan.ClassRefusedPath, storage == rd.storage:
		return nil, false
	case storage == fsscan.ClassCloudPlaceholder, storage == fsscan.ClassNetworkFilesystem,
		storage == fsscan.ClassUserspaceFilesystem:
		return &projectscan.Warning{Code: warnFolderElsewhere, Class: storage}, false
	default:
		return &projectscan.Warning{Code: warnFolderUnreadable, Class: storage}, false
	}
}

// aliases counts the links in folder that name a directory beside them, such as mise's
// `17 -> ./17.0.2`, SDKMAN's `current -> 21.0.2-tem` or jabba's `default`, which names one by
// its absolute path. That directory is read in its own right, so the link is passed over. The
// link is read, never followed. Where a link cannot be read, as on Windows, it is not an alias.
func (rd reader) aliases(folder string, dirs []string) int {
	all, _, err := fsscan.ListDirNamesCapped(rd.base, folder, maxEntries)
	if err != nil {
		return 0
	}
	folderPath := filepath.Join(rd.base, folder)
	count := 0
	for _, name := range all {
		if slices.Contains(dirs, name) {
			continue
		}
		target, err := fsscan.ReadLinkBeneath(rd.base, folder, name)
		if err != nil {
			continue
		}
		named := filepath.Clean(target)
		if filepath.IsAbs(target) {
			if named, err = filepath.Rel(folderPath, named); err != nil {
				continue
			}
		}
		if slices.Contains(dirs, named) {
			count++
		}
	}
	return count
}

// entry looks for the runtime in one entry of a folder: at each of the location's homes, and,
// for a nested location with none, at each home of each subdirectory. sawLink reports a link
// refused on the way, dropped the subdirectories whose names are not reported, and stopped a stop
// for the budget.
func (rd reader) entry(loc location, entryRel string) (found []row, findings []projectscan.Warning,
	sawLink bool, dropped int, stopped bool) {
	for _, home := range loc.homes {
		rows, link, done := rd.runtime(loc, filepath.Join(entryRel, home))
		sawLink = sawLink || link
		if done {
			return rows, nil, sawLink, 0, false
		}
	}
	if !loc.nested {
		return nil, nil, sawLink, 0, false
	}
	if !rd.proceed() {
		return nil, nil, sawLink, 0, true
	}
	subdirs, links, truncated, err := fsscan.ListSubdirNames(rd.base, entryRel, maxNested)
	if err != nil {
		return nil, []projectscan.Warning{{Code: warnFolderUnreadable,
			Class: fsscan.ClassifyError(err)}}, sawLink, 0, false
	}
	if truncated {
		findings = append(findings, projectscan.Warning{Code: warnEntriesTruncated, Limit: maxNested})
	}
	sawLink = sawLink || links > 0
	for _, subdir := range subdirs {
		if !validName(subdir) {
			dropped++
			continue
		}
		if !rd.proceed() {
			return found, findings, sawLink, dropped, true
		}
		for _, home := range loc.homes {
			rows, link, done := rd.runtime(loc, filepath.Join(entryRel, subdir, home))
			sawLink = sawLink || link
			if done {
				found = append(found, rows...)
				break
			}
		}
	}
	return found, findings, sawLink, dropped, false
}

// runtime reads the release file in one candidate home and, for a bundle home, the Info.plist
// beside it. done reports a release file that is there, read or not, so no other home of the
// entry is tried, and rows are its listed row and the findings about it. link reports a release
// file, or a directory on the way to it, that is a link the read refused.
func (rd reader) runtime(loc location, homeRel string) (rows []row, link, done bool) {
	javaHome := filepath.Join(rd.base, homeRel)
	folderPath := filepath.Join(rd.base, loc.folder)
	about := func(file string, w projectscan.Warning) row {
		return row{ProjectPath: folderPath, SourceFile: file,
			Entry: runtimeEntry{Location: loc.kind, JavaHome: javaHome}, Warning: w}
	}
	data, err := fsscan.ReadProjectFile(rd.base, homeRel, releaseFile,
		seams.ReadOpts(maxReleaseSize, rd.owner))
	if err != nil {
		switch class := fsscan.ClassifyError(err); {
		case class == fsscan.ClassAbsent, fsscan.IsNotDirectory(err):
			return nil, false, false
		case class == fsscan.ClassRefusedPath:
			return nil, true, false
		}
		return []row{about(releaseFile, fileFailure(err, maxReleaseSize))}, false, true
	}
	parsed, ok := parseRelease(data)
	if !ok {
		return []row{about(releaseFile, projectscan.Warning{Code: warnReleaseMalformed})}, false, true
	}
	var findings []row
	if parsed.unread > 0 {
		findings = append(findings, about(releaseFile,
			projectscan.Warning{Code: warnReleaseLinesUnread, Count: parsed.unread}))
	}
	if parsed.noVersion {
		findings = append(findings, about(releaseFile, projectscan.Warning{Code: warnReleaseNoVersion}))
	}
	if parsed.legacy {
		findings = append(findings, about(releaseFile, projectscan.Warning{Code: warnReleaseLegacy}))
	}
	if parsed.dropped > 0 {
		findings = append(findings, about(releaseFile, projectscan.Warning{Code: warnValuesDropped,
			Count: parsed.dropped}))
	}
	// A bundle's Info.plist is beside its Contents/Home. One that is not there leaves the bundle
	// columns empty, which is what the bundle states.
	if filepath.Base(homeRel) == "Home" && filepath.Base(filepath.Dir(homeRel)) == "Contents" {
		plistData, err := fsscan.ReadProjectFile(rd.base, filepath.Dir(homeRel), plistFile,
			seams.ReadOpts(maxPlistSize, rd.owner))
		switch class := fsscan.ClassifyError(err); {
		case err == nil:
			if !parsePlist(plistData, &parsed) {
				findings = append(findings, about(plistFile, projectscan.Warning{Code: warnPlistMalformed}))
			}
		case class == fsscan.ClassAbsent, fsscan.IsNotDirectory(err):
		default:
			findings = append(findings, about(plistFile, fileFailure(err, maxPlistSize)))
		}
		if parsed.plistDropped > 0 {
			findings = append(findings, about(plistFile, projectscan.Warning{Code: warnValuesDropped,
				Count: parsed.plistDropped}))
		}
	}
	listed := row{ProjectPath: folderPath, SourceFile: releaseFile, ScanComplete: len(findings) == 0,
		Entry: runtimeEntry{Found: true, Location: loc.kind, JavaHome: javaHome,
			Vendor: parsed.vendor, VendorVersion: parsed.vendorVersion,
			JavaVersion: parsed.javaVersion, RuntimeVersion: parsed.runtimeVersion,
			OSName: parsed.osName, OSArch: parsed.osArch, BundleID: parsed.bundleID,
			BundleVersion: parsed.bundleVersion}}
	return append([]row{listed}, findings...), false, true
}

// fileFailure is the finding for a release file or Info.plist that is there and was not read: a
// link it does not follow, content a cloud storage provider stores, or another failure as a
// project's source file reports it.
func fileFailure(err error, maxSize int64) projectscan.Warning {
	switch fsscan.ClassifyError(err) {
	case fsscan.ClassRefusedPath:
		return projectscan.Warning{Code: projectscan.WarnSourceLinkRefused}
	case fsscan.ClassCloudPlaceholder:
		return projectscan.Warning{Code: projectscan.WarnSourceCloudPlaceholder}
	}
	if failure, report := projectscan.ReadFailure(err, maxSize); report {
		return failure
	}
	return projectscan.Warning{Code: projectscan.WarnSourceUnreadable}
}
