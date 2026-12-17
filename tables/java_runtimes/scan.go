package java_runtimes

import (
	"cmp"
	"context"
	"errors"
	"maps"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strings"
	"syscall"
	"time"
	"unicode/utf8"

	"github.com/macadmins/osquery-extension/pkg/fsscan"
	"github.com/macadmins/osquery-extension/pkg/projectscan"
	"github.com/macadmins/osquery-extension/pkg/redact"
)

// maxEntries bounds the entries read in one folder, and maxNested those read in one runtime
// directory when its home is looked for one level below it. Both count every entry, files and
// links included. A Zulu 8 macOS archive's top directory has 15 links beside its zulu-8.jdk
// bundle, asdf-java, mise and Gradle keep that directory whole, and mise adds a Contents link to
// it, so maxNested is several times that.
const (
	maxEntries = 1000
	maxNested  = 64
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
// stop for it or for a cancellation. The budget is checked before the system root is resolved, so
// a query already cancelled or out of time reports that, not a root that could not be resolved.
func systemRows(ctx context.Context, deadline time.Time) []row {
	stopped := false
	proceed := func() bool {
		stopped = stopped || !fsscan.BudgetRemains(ctx, deadline)
		return !stopped
	}
	var rows []row
	if proceed() {
		root, ok := systemRoot()
		if !ok {
			return []row{{Warning: projectscan.Warning{Code: warnSystemRootUndetermined}}}
		}
		rd := reader{base: root, proceed: proceed}
		for _, loc := range systemLocations(runtime.GOOS) {
			found, halted := rd.read(loc)
			rows = append(rows, found...)
			if halted {
				break
			}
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
	names, truncated := loc.names, false
	if names == nil {
		if !rd.proceed() {
			return nil, true
		}
		// One listing gives both the directories and the links, so the links compared with the
		// directories are the ones beside them in the same listing, truncated or not.
		var err error
		names, truncated, err = fsscan.ListDirNamesCapped(rd.base, loc.folder, maxEntries)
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
	dirs := make(map[string]bool, len(names))
	var links []string
	dropped, homeless, unfollowed := 0, 0, 0
	// The runtime directories that could not be opened, or are stored elsewhere, by the finding
	// and the reason, counted.
	unread := map[projectscan.Warning]int{}
	keep := func(found []projectscan.Warning) {
		for _, finding := range found {
			if finding.Code == warnFolderUnreadable || finding.Code == warnFolderElsewhere ||
				finding.Code == warnGradleHomeUndecided {
				unread[finding]++
			} else {
				findings = append(findings, finding)
			}
		}
	}
	for _, name := range names {
		if loc.suffix != "" && !strings.HasSuffix(name, loc.suffix) {
			continue
		}
		if stopped = !rd.proceed(); stopped {
			break
		}
		entryRel := filepath.Join(loc.folder, name)
		kind, finding := rd.classify(entryRel)
		switch kind {
		case entryOther:
			continue
		case entryLink:
			if !loc.quiet {
				links = append(links, name)
			}
			continue
		}
		dirs[name] = true
		if finding != nil {
			keep([]projectscan.Warning{*finding})
			continue
		}
		if !validName(name) {
			// A quiet folder is shared with other software, so only an entry with a runtime is
			// counted, and nothing of it is reported.
			if loc.quiet {
				found, _, _, _, _, halted := rd.entry(loc, entryRel)
				if stopped = halted; stopped {
					break
				}
				if len(found) == 0 {
					continue
				}
			}
			dropped++
			continue
		}
		found, entryFindings, ownRefused, refused, subDropped, halted := rd.entry(loc, entryRel)
		dropped += subDropped
		keep(entryFindings)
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
		// Every link the entry refused is counted, beside a runtime or another finding too, because
		// the runtime behind it is not read. An entry with nothing found and nothing refused has no
		// home.
		lost := refused + ownRefused
		switch {
		case loc.quiet:
		case lost > 0 || len(found) > 0 || len(entryFindings) > 0 || subDropped > 0:
			unfollowed += lost
		default:
			homeless++
		}
	}
	// A stop leaves some directories unclassified, so the links are not compared with them, and
	// the stop is the folder's finding.
	if !stopped && len(links) > 0 {
		aliased, halted := rd.aliases(loc.folder, dirs, links)
		if stopped = halted; !stopped {
			unfollowed += len(links) - aliased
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
	kinds := slices.SortedFunc(maps.Keys(unread), func(a, b projectscan.Warning) int {
		return cmp.Or(cmp.Compare(a.Code, b.Code), cmp.Compare(a.Class, b.Class))
	})
	for _, kind := range kinds {
		kind.Count = unread[kind]
		findings = append(findings, kind)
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

// entryKind is what one entry of a folder is.
type entryKind int

const (
	// entryOther is an entry that is not there, or is not a directory.
	entryOther entryKind = iota
	entryDir
	// entryLink is a symbolic link or, on Windows, a junction, which the probe refuses.
	entryLink
)

// classify probes one entry of a folder, opening it with links refused, so a link is one the
// probe refuses. finding is a directory that could not be opened, or, in a home, one stored with
// a cloud provider or on a network or userspace filesystem the home is not on, as probe decides.
// Neither is read. A system folder's directory is read wherever it is stored, as the folder is.
func (rd reader) classify(rel string) (kind entryKind, finding *projectscan.Warning) {
	probe := seams.ProbeProject(rd.base, rel)
	switch storage := fsscan.ClassifyError(probe); {
	case storage == fsscan.ClassAbsent || fsscan.IsNotDirectory(probe):
		return entryOther, nil
	// A socket cannot be opened, which macOS reports as EOPNOTSUPP and Linux as ENXIO, and
	// neither is an error opening a directory, so it is not a runtime directory.
	case errors.Is(probe, syscall.EOPNOTSUPP), errors.Is(probe, syscall.ENXIO):
		return entryOther, nil
	case storage == fsscan.ClassRefusedPath:
		return entryLink, nil
	case storage == fsscan.ClassNone, storage == rd.storage:
		return entryDir, nil
	case storage == fsscan.ClassCloudPlaceholder, storage == fsscan.ClassNetworkFilesystem,
		storage == fsscan.ClassUserspaceFilesystem:
		if !rd.home {
			return entryDir, nil
		}
		return entryDir, &projectscan.Warning{Code: warnFolderElsewhere, Class: storage}
	default:
		return entryDir, &projectscan.Warning{Code: warnFolderUnreadable, Class: storage}
	}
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

// maxLinkHops bounds the links read, one naming the next, from a link in a folder to the
// directory beside it that the last one names, such as Debian's default-java, which names
// java-1.21.0-openjdk-amd64, itself a link to java-21-openjdk-amd64.
const maxLinkHops = 4

// aliases counts the links in folder that name a directory beside them, directly or through
// other links beside them, such as mise's `17 -> ./17.0.2`, SDKMAN's `current -> 21.0.2-tem` or
// jabba's `default`, which names one by its absolute path. That directory is read in its own
// right, so the link is passed over. Each link's text is read, never followed, and names a
// directory only when it is one name after cleaning. A chain longer than maxLinkHops, or one
// that comes back to a link it passed, names none. Where a link cannot be read, as on Windows,
// it is not an alias. dirs are the directories and links the links of the same listing. stopped
// reports that the budget ran out before every link was read.
func (rd reader) aliases(folder string, dirs map[string]bool, links []string) (count int,
	stopped bool) {
	folderPath := filepath.Join(rd.base, folder)
	named := make(map[string]string, len(links))
	for _, name := range links {
		if !rd.proceed() {
			return 0, true
		}
		if target, err := fsscan.ReadLinkBeneath(rd.base, folder, name); err == nil {
			named[name] = besideName(folderPath, target)
		}
	}
	for _, name := range links {
		passed := map[string]bool{name: true}
		next := named[name]
		for hop := 0; hop < maxLinkHops && next != "" && !passed[next]; hop++ {
			if dirs[next] {
				count++
				break
			}
			passed[next] = true
			next = named[next]
		}
	}
	return count, false
}

// besideName is the entry of folderPath a link's text names, by a relative or an absolute path,
// and "" when the text names anything other than one entry beside the link. Text with a ".."
// element names none: the system resolves ".." from where the name before it leads, which can be
// a link elsewhere, and cleaning the text would remove both.
func besideName(folderPath, target string) string {
	if slices.Contains(strings.FieldsFunc(target, isSeparator), "..") {
		return ""
	}
	name := filepath.Clean(target)
	if filepath.IsAbs(name) {
		rel, err := filepath.Rel(folderPath, name)
		if err != nil {
			return ""
		}
		name = rel
	}
	if name == "." || name == ".." || filepath.Base(name) != name {
		return ""
	}
	return name
}

// isSeparator reports whether r separates the elements of a path on this system: "/", and on
// Windows "\" too.
func isSeparator(r rune) bool {
	return r < utf8.RuneSelf && os.IsPathSeparator(uint8(r))
}

// entry looks for the runtime in one entry of a folder: at each of the location's homes, and,
// for a nested location with none, at each home of each subdirectory. For a location with
// bundles, the entry and each subdirectory are read by gradle, which counts every refused link
// in refused, so ownRefused is 0.
// ownRefused counts the refused homes of the entry's own, each one link, that are not behind a
// link strayLinks counts, nor behind a link into a subdirectory that leads to a release file
// tried there. refused counts the refused homes of the subdirectories, each one link, and the
// links that strayLinks counts. dropped is the subdirectories and bundles whose names are not
// reported, and stopped a stop for the budget.
func (rd reader) entry(loc location, entryRel string) (found []row, findings []projectscan.Warning,
	ownRefused, refused, dropped int, stopped bool) {
	unreadable := func(err error) projectscan.Warning {
		return projectscan.Warning{Code: warnFolderUnreadable, Class: fsscan.ClassifyError(err)}
	}
	var subdirs []string
	links := 0
	if loc.bundles {
		dir, err, halted := rd.survey(entryRel)
		if halted {
			return nil, nil, 0, 0, 0, true
		} else if err != nil {
			return nil, []projectscan.Warning{unreadable(err)}, 0, 0, 0, false
		}
		var link, done bool
		found, findings, refused, dropped, link, done, stopped = rd.gradle(loc, entryRel, dir,
			loc.nested)
		// A bundled entry, or one with a home of its own, is one runtime directory, as Gradle
		// reads it.
		if stopped || done || link || dir.bundled || !loc.nested {
			return found, findings, 0, refused, dropped, stopped
		}
		subdirs = dir.subdirs
	}
	// The refused homes of the entry's own, and the release files tried in its subdirectories,
	// relative to the entry with "/" separators.
	var refusedAt []string
	inspected := map[string]bool{}
	if !loc.bundles {
		for _, home := range loc.homes {
			rows, link, done, halted := rd.runtime(loc, filepath.Join(entryRel, home))
			if link {
				refusedAt = append(refusedAt, home)
			}
			ownRefused = len(refusedAt)
			if done || halted {
				return rows, nil, ownRefused, 0, 0, halted
			}
		}
		if !loc.nested {
			return nil, nil, ownRefused, 0, 0, false
		}
		if !rd.proceed() {
			return nil, nil, ownRefused, 0, 0, true
		}
		var truncated bool
		var err error
		if subdirs, links, truncated, err = fsscan.ListSubdirNames(rd.base, entryRel,
			maxNested); err != nil {
			return nil, []projectscan.Warning{unreadable(err)}, ownRefused, 0, 0, false
		}
		if truncated {
			findings = append(findings, projectscan.Warning{Code: warnEntriesTruncated, Limit: maxNested})
		}
	}
	for _, subdir := range subdirs {
		if !validName(subdir) {
			dropped++
			continue
		}
		if !rd.proceed() {
			return found, findings, ownRefused, refused, dropped, true
		}
		subRel := filepath.Join(entryRel, subdir)
		// A subdirectory can be a mount point too, so it is probed as the entry was.
		if rd.home {
			if finding, absent := rd.probe(subRel, false); absent {
				continue
			} else if finding != nil {
				findings = append(findings, *finding)
				continue
			}
		}
		if loc.bundles {
			dir, err, halted := rd.survey(subRel)
			if halted {
				return found, findings, ownRefused, refused, dropped, true
			} else if err != nil {
				findings = append(findings, unreadable(err))
				continue
			}
			rows, subFindings, subRefused, subDropped, _, _, halted := rd.gradle(loc, subRel, dir,
				false)
			found = append(found, rows...)
			findings = append(findings, subFindings...)
			refused += subRefused
			dropped += subDropped
			if halted {
				return found, findings, ownRefused, refused, dropped, true
			}
			continue
		}
		// A refused home of the subdirectory stays counted when a deeper one has a runtime, because
		// the runtime behind it is not read.
		for _, home := range loc.homes {
			inspected[filepath.ToSlash(filepath.Join(subdir, home, releaseFile))] = true
			rows, link, done, halted := rd.runtime(loc, filepath.Join(subRel, home))
			refused += btoi(link)
			if done || halted {
				found = append(found, rows...)
			}
			if halted {
				return found, findings, ownRefused, refused, dropped, true
			}
			if done {
				break
			}
		}
	}
	if links > 0 {
		stray, outside, forwarding, halted := rd.strayLinks(entryRel, subdirs, links)
		refused += stray
		// A refused home behind an outside link is counted with it, and one behind a link into a
		// subdirectory is passed over only when the release file the link leads to is one tried in
		// that subdirectory, such as a Zulu archive's release -> zulu-17.jdk/Contents/Home/release,
		// or mise's Contents -> zulu-17.jdk/Contents. Any other, such as a Contents link to
		// <subdirectory>/deeper/Contents, names a home this scan does not read, and is counted.
		entryPath := filepath.Join(rd.base, entryRel)
		ownRefused = 0
		for _, home := range refusedAt {
			first := firstElement(home)
			if slices.Contains(outside, first) {
				continue
			}
			target, forwards := forwarding[first]
			ownRefused += btoi(!forwards || !inspected[linkedRelease(entryPath, home, target)])
		}
		if halted {
			return found, findings, ownRefused, refused, dropped, true
		}
	}
	return found, findings, ownRefused, refused, dropped, false
}

// isBundle reports whether a directory's name is a macOS JDK bundle's, *.jdk.
func isBundle(name string) bool {
	return strings.HasSuffix(name, ".jdk")
}

// firstElement is the first element of the path from a home to its release file, such as
// release for "." and Contents for Contents/Home.
func firstElement(home string) string {
	first, _, _ := strings.Cut(filepath.ToSlash(filepath.Join(home, releaseFile)), "/")
	return first
}

// btoi is 1 for true and 0 for false.
func btoi(b bool) int {
	if b {
		return 1
	}
	return 0
}

// gradleDir is one listing of a macOS Gradle directory, an entry or a directory one level below
// one, with each entry in it classified once: a subdirectory, a bundle among them, a link that
// names a path in a subdirectory, which is passed over, or an outside link, which is counted.
type gradleDir struct {
	subdirs   []string
	truncated bool
	// outside is the links strayLinks counts, and outsideNames those of them whose text was read.
	// forwarding is the links that name a path in a subdirectory, with their text.
	outside      int
	outsideNames []string
	forwarding   map[string]string
	// bundled reports a *.jdk directory, or an outside link named *.jdk, which Gradle takes for a
	// directory in it.
	bundled bool
}

// survey lists a macOS Gradle directory once and classifies what is in it. stopped reports that
// the budget ran out first.
func (rd reader) survey(dirRel string) (dir gradleDir, err error, stopped bool) {
	if !rd.proceed() {
		return dir, nil, true
	}
	subdirs, links, truncated, err := fsscan.ListSubdirNames(rd.base, dirRel, maxNested)
	if err != nil {
		return dir, err, false
	}
	dir = gradleDir{subdirs: subdirs, truncated: truncated}
	if links > 0 {
		dir.outside, dir.outsideNames, dir.forwarding, stopped = rd.strayLinks(dirRel, subdirs, links)
	}
	dir.bundled = slices.ContainsFunc(subdirs, isBundle) ||
		slices.ContainsFunc(dir.outsideNames, isBundle)
	return dir, nil, stopped
}

// gradle reads a macOS Gradle directory, an entry or a directory one level below one, from its
// survey, in the order of Gradle's getJavaHome (DefaultJdkCacheDirectory.java in gradle/gradle at
// v8.8.0 and v9.9.4): its own Contents/Home, then the Contents/Home of the first directory in it,
// in listing order, that has one, then the directory itself. Each directory in it whose
// Contents/Home has a release file is a runtime row, a *.jdk bundle or any other. The listing
// order is not established here, so when more than one directory in it has a Contents/Home,
// which one Gradle uses is undecided, and the directory is counted in
// java_gradle_home_undecided. An entry with no *.jdk directory is listed one level further when
// nothing else is found, because Gradle 8.8 and earlier keep the archive's top directory below
// it, so there each directory's Contents/Home is only looked for here, to count the directories
// that have one and to leave the entry's own release file unread, and is read when the entry is
// listed one level further, with the checks a Gradle directory's own home has.
// A refused home of the directory's own blocks the directory unless it is behind a link into a
// directory beside it that leads to that directory's Contents/Home, as passedOver decides, a Zulu
// archive's release link or a Contents link to <subdirectory>/Contents. A blocked directory is not
// read itself and an entry is not listed one level further, because Gradle would follow that
// link. The link is counted unless it is an outside link the survey already counted. The
// Contents/Home a passed over link leads to is Gradle's home for the directory, so the directory
// itself is not read either. A Contents/Home link whose text names the directory itself, as mise
// writes it, is the one link followed: the directory is its own home and is read as that home,
// with the name and storage checks it already passed, and with no release file there it is
// blocked the same way, but not counted. The directory itself is read only when no directory in
// it has a Contents/Home and nothing in it was passed over: no directory in it was dropped for its
// name with a Contents/Home, or a *.jdk name, was stored elsewhere or had its release file behind
// a link, and, beside a *.jdk, the listing was complete and no outside link was counted. refused
// is the outside links, counted whether or not a runtime is found, the directories whose release
// file is behind a link and the refused home.
// blocked reports the blocking refused home, done a release file at the directory's own home,
// read or not, and dropped the directories whose names are not reported.
// further reports an entry that is listed one level further when nothing blocks it.
func (rd reader) gradle(loc location, dirRel string, dir gradleDir, further bool) (found []row,
	findings []projectscan.Warning, refused, dropped int, blocked, done, stopped bool) {
	refused = dir.outside
	if dir.truncated {
		findings = append(findings, projectscan.Warning{Code: warnEntriesTruncated, Limit: maxNested})
	}
	// link reports a refused home that blocks the directory and is not already counted, forwarded
	// a link to a directory's Contents/Home beside it, which is Gradle's home for the directory, so
	// the directory itself is not read, and itself a Contents/Home link that names the directory.
	link, forwarded, itself := false, false, false
	// forwardedTo is the directory a passed over link leads to.
	forwardedTo := ""
	// passedOver reports a refused home behind a link into a directory beside it that leads to
	// <subdirectory>/Contents/Home/release, a Zulu archive's release link or a Contents link to
	// <subdirectory>/Contents, the home Gradle's getJavaHome takes through it. That home is read
	// once, by the loop over the directories below, or when an entry is listed one level further.
	// A link that leads anywhere else names a home this scan does not read, so it is not passed
	// over.
	passedOver := func(home string) bool {
		target, ok := dir.forwarding[firstElement(home)]
		if !ok {
			return false
		}
		sub, rest, _ := strings.Cut(linkedRelease(filepath.Join(rd.base, dirRel), home, target), "/")
		if rest != filepath.ToSlash(filepath.Join(bundleHome, releaseFile)) ||
			!slices.Contains(dir.subdirs, sub) || !validName(sub) {
			return false
		}
		forwarded, forwardedTo = true, sub
		return true
	}
	// own tries one home of the directory's own. With follow, a refused Contents/Home whose link
	// names the directory itself, as mise writes it, makes the directory its own home: the
	// directory is read as that home, and with no release file there it blocks the directory.
	var own func(home string, follow bool) (halted bool)
	own = func(home string, follow bool) (halted bool) {
		rows, refusedHome, homeDone, halted := rd.runtime(loc, filepath.Join(dirRel, home))
		if homeDone || halted {
			found, done = append(found, rows...), homeDone
		}
		if halted {
			return true
		}
		first := firstElement(home)
		skipped := refusedHome && passedOver(home)
		if refusedHome && follow && !skipped && !slices.Contains(dir.outsideNames, first) {
			if !rd.proceed() {
				return true
			}
			// An undecided link blocks the directory and is counted, as any other is. The
			// directory is its own home, so an entry is not listed one level further, and the
			// directories in it are read below.
			if itself, _ = rd.homeIsItself(dirRel); itself {
				further = false
				halted = own(".", false)
				blocked = blocked || !done
				return halted
			}
		}
		if refusedHome && !skipped {
			blocked = true
			link = link || !slices.Contains(dir.outsideNames, first)
		}
		return false
	}
	if stopped = own(bundleHome, true); stopped || done {
		return found, findings, refused + btoi(link), 0, blocked, done, stopped
	}
	// An entry with no *.jdk directory, where nothing blocks it, is listed one level further.
	deferred := further && !dir.bundled && !blocked
	// ownHome reports that the directory's own Contents/Home is there, as a link Gradle would
	// follow, a link to the directory itself, or a link passed over, so Gradle takes it and none
	// of the directories in it. Then only the *.jdk bundles, which are read as runtimes of their
	// own, and the directory a passed over link leads to are read, and the others are neither
	// probed nor read.
	ownHome := blocked || itself || forwarded
	// homes counts the directories with a Contents/Home, passed those whose release file is behind
	// a link, and unread those stored elsewhere.
	homes, passed, unread := 0, 0, 0
	halt := func() ([]row, []projectscan.Warning, int, int, bool, bool, bool) {
		return found, findings, refused + passed + btoi(link), dropped, blocked, false, true
	}
	for _, name := range dir.subdirs {
		if !rd.proceed() {
			return halt()
		}
		if ownHome && !isBundle(name) && name != forwardedTo {
			continue
		}
		subRel := filepath.Join(dirRel, name)
		if !validName(name) {
			// A *.jdk is counted whatever is in it, any other directory only when it has a
			// Contents/Home, which Gradle could take, and one listed one level further is
			// counted there.
			if !deferred && (isBundle(name) || rd.hasHome(subRel)) {
				dropped++
			}
			continue
		}
		// A directory can be a mount point too, so it is probed as the entry was.
		if rd.home {
			if finding, absent := rd.probe(subRel, false); absent {
				continue
			} else if finding != nil {
				if !deferred {
					findings = append(findings, *finding)
					unread++
				}
				continue
			}
		}
		if deferred {
			homes += btoi(rd.hasHome(subRel))
			continue
		}
		rows, refusedHome, subDone, halted := rd.runtime(loc, filepath.Join(subRel, bundleHome))
		passed += btoi(refusedHome)
		if subDone || halted {
			found = append(found, rows...)
		}
		if halted {
			return halt()
		}
		if subDone {
			homes++
		} else if !refusedHome {
			if !rd.proceed() {
				return halt()
			}
			homes += btoi(rd.hasHome(subRel))
		}
	}
	refused += passed
	if homes > 1 && !ownHome {
		findings = append(findings, projectscan.Warning{Code: warnGradleHomeUndecided})
	}
	if !blocked && !forwarded && homes == 0 && passed == 0 && dropped == 0 && unread == 0 &&
		(!dir.bundled || !dir.truncated && dir.outside == 0) {
		stopped = own(".", false)
	}
	return found, findings, refused + btoi(link), dropped, blocked, done, stopped
}

// hasHome reports whether a directory's Contents/Home may be there: it opens with links refused,
// as a directory or a file, which Gradle's File.exists() takes as there too, or the open fails
// for a reason other than its absence, such as a link on the way, which Gradle would follow.
func (rd reader) hasHome(dirRel string) bool {
	file, err := fsscan.OpenBeneath(rd.base, filepath.Join(dirRel, bundleHome))
	if err == nil {
		_ = file.Close()
		return true
	}
	return fsscan.ClassifyError(err) != fsscan.ClassAbsent && !fsscan.IsNotDirectory(err)
}

// linkedRelease is the release file, relative to dirPath with "/" separators, that a refused home
// of dirPath's own leads to when the first element of the path to its release file is a link in
// dirPath with the given text, relative or absolute: release -> a/release leads to a/release, and
// Contents -> a/Contents leads to a/Contents/Home/release. It is "" when the text has a ".."
// element, as for besideName, and starts with ".." when the text leaves dirPath.
func linkedRelease(dirPath, home, target string) string {
	if slices.Contains(strings.FieldsFunc(target, isSeparator), "..") {
		return ""
	}
	rel := filepath.Clean(target)
	if filepath.IsAbs(rel) {
		var err error
		if rel, err = filepath.Rel(dirPath, rel); err != nil {
			return ""
		}
	}
	_, rest, _ := strings.Cut(filepath.ToSlash(filepath.Join(home, releaseFile)), "/")
	return filepath.ToSlash(filepath.Join(rel, rest))
}

// homeIsItself reports whether the link at the directory's own Contents/Home names the directory
// itself, by its absolute path, as mise writes it (handle_macos_integration in java.rs in jdx/mise
// at v2026.12.9), or as "..", which climbs from Contents, a directory opened with links refused.
// Any other text does not, and neither does a Contents/Home that is not there or is not a link, a
// Contents that is a file or a link, as mise writes for Zulu, or a link whose text cannot be read
// on this system, as on Windows. Any other failure, such as a Contents that cannot be opened,
// leaves the answer undecided and is returned in err.
func (rd reader) homeIsItself(dirRel string) (itself bool, err error) {
	text, err := fsscan.ReadLinkBeneath(rd.base, filepath.Join(dirRel, "Contents"), "Home")
	switch class := fsscan.ClassifyError(err); {
	case err == nil:
		return namesItself(filepath.Join(rd.base, dirRel), text), nil
	case class == fsscan.ClassAbsent, class == fsscan.ClassRefusedPath,
		class == fsscan.ClassUnsupported, errors.Is(err, syscall.EINVAL):
		return false, nil
	}
	return false, err
}

// namesItself reports whether a link's text, for a link in a directory of dirPath, names dirPath:
// absolute text that is dirPath once "." elements are removed, or relative text that is ".." once
// they are. Absolute text with a ".." element does not, as for besideName, because the system
// resolves ".." from where the element before it leads, which can be a link elsewhere.
func namesItself(dirPath, text string) bool {
	elements := slices.DeleteFunc(strings.FieldsFunc(text, isSeparator),
		func(element string) bool { return element == "." })
	if filepath.IsAbs(text) {
		return !slices.Contains(elements, "..") && filepath.Clean(text) == dirPath
	}
	return slices.Equal(elements, []string{".."})
}

// strayLinks counts the links, of the given number, beside subdirs in entryRel that do not name a
// path in one of subdirs, and names those of them whose text was read, in outside, and the links
// that name a path in one of subdirs, with their text, in forwarding. A Zulu macOS archive's top
// directory has links into the bundle beside them, such as `bin -> zulu-8.jdk/Contents/Home/bin`,
// which are passed over as an alias is. Any other link names something this scan does not read.
// A link whose text cannot be read, as on Windows, is counted. stopped reports that the budget ran
// out first, and every link not read is counted.
func (rd reader) strayLinks(entryRel string, subdirs []string, links int) (count int,
	outside []string, forwarding map[string]string, stopped bool) {
	if !rd.proceed() {
		return links, nil, nil, true
	}
	listed, _, err := fsscan.ListDirNamesCapped(rd.base, entryRel, maxNested)
	if err != nil {
		return links, nil, nil, false
	}
	entryPath := filepath.Join(rd.base, entryRel)
	for _, name := range listed {
		if slices.Contains(subdirs, name) {
			continue
		}
		if !rd.proceed() {
			return links - len(forwarding), outside, forwarding, true
		}
		target, err := fsscan.ReadLinkBeneath(rd.base, entryRel, name)
		switch {
		case err != nil:
		case forwardsInto(entryPath, target, subdirs):
			if forwarding == nil {
				forwarding = map[string]string{}
			}
			forwarding[name] = target
		default:
			outside = append(outside, name)
		}
	}
	return max(links-len(forwarding), 0), outside, forwarding, false
}

// forwardsInto reports whether a link's text, relative or absolute, names a path in one of dirs,
// the directories beside the link in entryPath. Text with a ".." element names none, as for
// besideName.
func forwardsInto(entryPath, target string, dirs []string) bool {
	if slices.Contains(strings.FieldsFunc(target, isSeparator), "..") {
		return false
	}
	rel := filepath.Clean(target)
	if filepath.IsAbs(rel) {
		var err error
		if rel, err = filepath.Rel(entryPath, rel); err != nil {
			return false
		}
	}
	first, _, _ := strings.Cut(filepath.ToSlash(rel), "/")
	return slices.Contains(dirs, first)
}

// runtime reads the release file in one candidate home and, for a bundle home, the Info.plist
// beside it, or, for a directory whose Contents/Home link names the directory itself, the
// Info.plist in its Contents. done reports a release file that is there, read or not, so no other
// home of the entry is tried, and rows are its listed row and the findings about it. link reports
// a release file, or a directory on the way to it, that is a link the read refused. stopped
// reports that the budget ran out: before the release file was read, which gives no row, or
// before the Contents/Home link was looked up or the Info.plist read, which leaves the listed row
// incomplete.
func (rd reader) runtime(loc location, homeRel string) (rows []row, link, done, stopped bool) {
	javaHome := filepath.Join(rd.base, homeRel)
	folderPath := filepath.Join(rd.base, loc.folder)
	about := func(file string, w projectscan.Warning) row {
		return row{ProjectPath: folderPath, SourceFile: file,
			Entry: runtimeEntry{Location: loc.kind, JavaHome: javaHome}, Warning: w}
	}
	if !rd.proceed() {
		return nil, false, false, true
	}
	data, err := fsscan.ReadProjectFile(rd.base, homeRel, releaseFile,
		seams.ReadOpts(maxReleaseSize, rd.owner))
	if err != nil {
		switch class := fsscan.ClassifyError(err); {
		case class == fsscan.ClassAbsent, fsscan.IsNotDirectory(err):
			return nil, false, false, false
		case class == fsscan.ClassRefusedPath:
			return nil, true, false, false
		}
		return []row{about(releaseFile, fileFailure(err, maxReleaseSize))}, false, true, false
	}
	parsed, ok := parseRelease(data)
	if !ok {
		return []row{about(releaseFile, projectscan.Warning{Code: warnReleaseMalformed})}, false,
			true, false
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
	// A bundle's Info.plist is beside its Contents/Home. A directory whose Contents/Home link
	// names the directory itself, as mise writes it, is a bundle whose home is the directory, and
	// its Info.plist is in its Contents, read there without following the link. One that is not
	// there leaves the bundle columns empty, which is what the bundle states.
	// A Contents/Home link that could not be looked up, such as one in a Contents that cannot be
	// opened, leaves the Info.plist undecided, and is reported as an Info.plist not read.
	plistDir := ""
	if filepath.Base(homeRel) == "Home" && filepath.Base(filepath.Dir(homeRel)) == "Contents" {
		plistDir = filepath.Dir(homeRel)
	} else if stopped = !rd.proceed(); !stopped {
		if itself, err := rd.homeIsItself(homeRel); err != nil {
			findings = append(findings, about(plistFile, fileFailure(err, maxPlistSize)))
		} else if itself {
			plistDir = filepath.Join(homeRel, "Contents")
		}
	}
	if plistDir != "" {
		stopped = !rd.proceed()
	}
	if plistDir != "" && !stopped {
		plistData, err := fsscan.ReadProjectFile(rd.base, plistDir, plistFile,
			seams.ReadOpts(maxPlistSize, rd.owner))
		switch class := fsscan.ClassifyError(err); {
		case err == nil:
			switch parsePlist(plistData, &parsed) {
			case plistMalformed:
				findings = append(findings, about(plistFile, projectscan.Warning{Code: warnPlistMalformed}))
			case plistUnsupported:
				findings = append(findings, about(plistFile, projectscan.Warning{Code: warnPlistUnsupported}))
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
	listed := row{ProjectPath: folderPath, SourceFile: releaseFile,
		ScanComplete: len(findings) == 0 && !stopped,
		Entry: runtimeEntry{Found: true, Location: loc.kind, JavaHome: javaHome,
			Vendor: parsed.vendor, VendorVersion: parsed.vendorVersion,
			JavaVersion: parsed.javaVersion, RuntimeVersion: parsed.runtimeVersion,
			OSName: parsed.osName, OSArch: parsed.osArch, BundleID: parsed.bundleID,
			BundleVersion: parsed.bundleVersion}}
	return append([]row{listed}, findings...), false, true, stopped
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
