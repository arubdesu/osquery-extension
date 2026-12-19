package nix_packages

import (
	"errors"
	"path/filepath"
	"regexp"
	"strings"
	"syscall"

	"github.com/macadmins/osquery-extension/pkg/fsscan"
	"github.com/macadmins/osquery-extension/pkg/projectscan"
)

// Profiles follow src/libstore/profiles.cc at Nix 2.36.1 and the layout
// doc/manual/source/command-ref/files/profiles.md documents: a profile is a symbolic link named
// <profile> beside links named <profile>-<N>-link, it names the current one, written as that name
// alone by switchLink, and each <profile>-<N>-link names a store path. This table reads the two
// links and never follows them, then opens manifest.json inside the store path under the store
// directory with every symbolic link refused.

// storeDir is the store a generation link must name a path in, and nixStateDir the directory
// whose profiles directory holds the system profiles. nixParent is the directory /nix is in, and
// every read of the store or the state directory starts there with a symbolic link refused at
// each component, so a /nix that is a link is refused. LocalStore in src/libstore/local-store.cc
// refuses a store with a linked parent unless allow-symlinked-store is set. Tests replace all
// three.
var (
	storeDir    = "/nix/store"
	nixStateDir = "/nix/var/nix"
	nixParent   = "/"
)

// underNixParent is path, inside nixParent, written relative to it with the given components
// appended, for a read that starts at nixParent.
func underNixParent(path string, components ...string) string {
	rel, err := filepath.Rel(nixParent, path)
	if err != nil || rel == ".." || strings.HasPrefix(rel, "../") {
		// Not inside nixParent, which the fixed paths always are, so the read fails.
		rel = ".."
	}
	return filepath.Join(append([]string{rel}, components...)...)
}

// Paths relative to a home: the profiles directory profilesDir() returns for a regular user, and
// the two user profile links getDefaultProfile in profiles.cc creates, ~/.nix-profile, or, with
// use-xdg-base-directories, ~/.local/state/nix/profile. $XDG_STATE_HOME and $NIX_STATE_HOME are
// the environment of the user's own processes, which this table cannot see, so the defaults are
// read.
const (
	homeProfilesRel = ".local/state/nix/profiles"
	homeStateRel    = ".local/state/nix"
	userProfileLink = ".nix-profile"
	xdgProfileLink  = "profile"
)

// Paths relative to nixStateDir.
const (
	systemProfilesRel = "profiles"
	systemExtraRel    = "profiles/system-profiles"
	perUserRel        = "profiles/per-user"
)

// Bounds on one profiles directory.
const (
	// maxProfileEntries bounds the entries read in one profiles directory. Every generation is
	// an entry, and Nix keeps them until they are deleted, so a long-used profile can have
	// hundreds.
	maxProfileEntries = 4096
	// maxProfiles bounds the profiles read in one directory.
	maxProfiles = 64
	// maxManifestSize bounds the read of one manifest.json, which lists a few hundred bytes for
	// each element.
	maxManifestSize = 4 << 20
	// maxStoreNameLen is StorePath::MaxNameLen, and storeHashLen StorePath::HashLen.
	maxStoreNameLen = 211
	storeHashLen    = 32
)

var (
	// generationLinkRe is a generation link's name: parseName in profiles.cc reads the number
	// before `-link` with string2Int. A profile link is modeled only when it names a number with
	// no leading zero that fits integerRe, the form createGeneration writes.
	generationLinkRe = regexp.MustCompile(`^(.+)-([0-9]+)-link$`)
	// profileNameRe is the form of a profile name this table reports.
	profileNameRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._+-]{0,127}$`)
)

// checkName is checkName in src/libstore/path.cc: a store path name of 1 to 211 characters from
// letters, digits and `+-._?=`, whose first dash-separated component is neither `.` nor `..`.
func checkName(name string) bool {
	if name == "" || len(name) > maxStoreNameLen || name == "." || name == ".." ||
		strings.HasPrefix(name, ".-") || strings.HasPrefix(name, "..-") {
		return false
	}
	for _, char := range []byte(name) {
		switch {
		case char >= '0' && char <= '9', char >= 'a' && char <= 'z', char >= 'A' && char <= 'Z':
		case strings.IndexByte("+-._?=", char) >= 0:
		default:
			return false
		}
	}
	return true
}

// validStoreBase is the check StorePath's constructor makes on a store path's base name: a hash
// part of 32 characters from the store's base-32 alphabet, a `-`, and a name checkName accepts.
func validStoreBase(base string) bool {
	if len(base) < storeHashLen+1 || base[storeHashLen] != '-' {
		return false
	}
	for _, char := range []byte(base[:storeHashLen]) {
		if strings.IndexByte(nix32Alphabet, char) < 0 {
			return false
		}
	}
	return checkName(base[storeHashLen+1:])
}

// drvName splits a store path name as DrvName in src/libstore/names.cc does: the name ends at the
// first `-` not followed by a letter, and the version is what follows it.
func drvName(name string) (string, string) {
	for index := 0; index+1 < len(name); index++ {
		next := name[index+1]
		if name[index] == '-' && !(next >= 'a' && next <= 'z' || next >= 'A' && next <= 'Z') {
			return name[:index], name[index+1:]
		}
	}
	return name, ""
}

// packageName is the name and version Nix derives from a valid store path base name, and reports
// whether they can be reported.
func packageName(base string) (string, string, bool) {
	full := base[storeHashLen+1:]
	if !credentialFree(full) {
		return "", "", false
	}
	name, version := drvName(full)
	return name, version, name != ""
}

// profileReader lists the profiles in one directory.
type profileReader struct {
	// base is what rel is relative to, dir is base joined with rel, and every row's
	// project_path.
	base, rel, dir string
	// owner is the account whose manifests are read: a store file must be that account's or
	// root's. readManifests is false for the system profiles, whose generations are listed and
	// whose manifests are not read.
	owner         string
	readManifests bool
	// linkOwner, when set, is the uid every profile link must be owned by, and a profile whose
	// link another account owns is counted and not read. An account with no uid gives
	// fsscan.UserHome.OwnerID's value, which no link's owner matches, so its links are refused.
	linkOwner string
	// defaultTarget is what the account's user profile links establish, so the profile on its
	// PATH is marked. accountless is set for the system profiles, whose rows belong to no
	// account, so default_profile, which is about one account's links, is empty on them.
	defaultTarget defaultProfile
	accountless   bool
	proceed       func() bool
	// admit, when set, takes each profile's rows as they are read and returns those that fit the
	// output caps. account, when set, is the account every row belongs to.
	admit   func([]row) []row
	account *fsscan.UserHome
}

// profileTally counts what read leaves out of a directory.
type profileTally struct {
	dropped, unmodeledLinks, malformedLinks, storeElsewhere, unattributed, droppedValues int
	// entriesTruncated is set when the directory has more than maxProfileEntries entries, and
	// profilesTruncated when it has more than maxProfiles profiles.
	entriesTruncated, profilesTruncated bool
}

// read lists the generation of each profile in the directory and, with readManifests, the store
// paths its manifest.json lists. stopped reports that the time budget ran out, which leaves the
// directory's rows incomplete and the rest unread. unattributed counts the profiles linkOwner
// refused.
func (reader profileReader) read() (rows []row, stopped bool, unattributed int) {
	note := func(w projectscan.Warning, file string) {
		rows = append(rows, reader.stamp([]row{{ProjectPath: reader.dir, SourceFile: file, Warning: w}})...)
	}
	if !reader.proceed() {
		return nil, true, 0
	}
	names, truncated, err := fsscan.ListDirNamesCapped(reader.base, reader.rel, maxProfileEntries)
	if err != nil {
		note(projectscan.Warning{Code: warnProfileDirUnreadable, Class: fsscan.ClassifyError(err)}, "")
		return rows, false, 0
	}
	tally := profileTally{entriesTruncated: truncated}
	// makeName in profiles.cc appends `-<N>-link` to whatever the profile is named, so a profile
	// named like a generation link, such as `work-1-link`, has generations `work-1-link-2-link`.
	// A name in the generation link form is a generation unless another entry is a generation of
	// it.
	hasGenerations := map[string]bool{}
	for _, name := range names {
		if match := generationLinkRe.FindStringSubmatch(name); match != nil {
			hasGenerations[match[1]] = true
		}
	}
	profiles := 0
	// defaultUnmodeled is set when a user profile link names an entry whose link is not a
	// generation link, such as a link to another profile, so the profile on PATH is not
	// established.
	defaultUnmodeled := false
	for _, name := range names {
		if generationLinkRe.MatchString(name) && !hasGenerations[name] {
			continue
		}
		if !reader.proceed() {
			stopped = true
			break
		}
		target, refused, readErr := reader.readProfileLink(name)
		switch {
		case refused:
			tally.unattributed++
			continue
		case errors.Is(readErr, syscall.EINVAL), fsscan.ClassifyError(readErr) == fsscan.ClassAbsent:
			// Not a symbolic link, such as the profile's lock file or a directory, or removed
			// since the listing.
			continue
		case readErr != nil:
			note(projectscan.Warning{Code: warnProfileDirUnreadable, Class: fsscan.ClassifyError(readErr)}, "")
			continue
		}
		if profiles >= maxProfiles {
			tally.profilesTruncated = true
			break
		}
		profiles++
		unmodeledBefore := tally.unmodeledLinks
		found, halted := reader.profile(name, target, &tally)
		if tally.unmodeledLinks > unmodeledBefore && reader.namesDefault(name) {
			defaultUnmodeled = true
		}
		found = reader.stamp(found)
		if reader.admit != nil {
			found = reader.admit(found)
		}
		rows = append(rows, found...)
		if halted {
			stopped = true
			break
		}
	}
	if defaultUnmodeled {
		for index := range rows {
			if rows[index].Entry.Source == sourceGeneration && rows[index].Entry.DefaultProfile != "" {
				rows[index].Entry.DefaultProfile = ""
				rows[index].ScanComplete = false
				tally.droppedValues++
			}
		}
	}
	for _, finding := range []struct {
		code  warnCode
		count int
	}{
		{warnEntriesDropped, tally.dropped},
		{warnProfileLinkUnmodeled, tally.unmodeledLinks},
		{warnProfileLinkMalformed, tally.malformedLinks},
		{warnStoreDirUnmodeled, tally.storeElsewhere},
		{warnValuesDropped, tally.droppedValues},
	} {
		if finding.count > 0 {
			note(projectscan.Warning{Code: finding.code, Count: finding.count}, "")
		}
	}
	if tally.entriesTruncated {
		note(projectscan.Warning{Code: warnProfilesTruncated, Limit: maxProfileEntries}, "")
	}
	if tally.profilesTruncated {
		note(projectscan.Warning{Code: warnProfilesTruncated, Limit: maxProfiles}, "")
	}
	// A stop leaves the directory's rows incomplete. A finding about another profile leaves a
	// row alone, since each row describes its own links and manifest.
	for index := range rows {
		if stopped {
			rows[index].ScanComplete = false
		}
	}
	return rows, stopped, tally.unattributed
}

// namesDefault reports whether a user profile link names the entry name in this directory, in
// any case, since a volume that ignores case reaches it either way.
func (reader profileReader) namesDefault(name string) bool {
	if reader.accountless {
		return false
	}
	entry := filepath.Join(reader.dir, name)
	return reader.defaultTarget.target != "" && strings.EqualFold(reader.defaultTarget.target, entry) ||
		reader.defaultTarget.fallback != "" && strings.EqualFold(reader.defaultTarget.fallback, entry)
}

// linkStatHook runs in readOwnedLink between the first stat of a link and the read of its
// target, so a test can replace the link there.
var linkStatHook = func() {}

// stamp gives rows the reader's account, when it has one.
func (reader profileReader) stamp(rows []row) []row {
	if reader.account != nil {
		for index := range rows {
			rows[index].User, rows[index].UID, rows[index].UserID = reader.account.Name,
				reader.account.UID, reader.account.ID
		}
	}
	return rows
}

// readProfileLink reads one entry's link target. refused reports a profile whose link an account
// other than linkOwner owns.
func (reader profileReader) readProfileLink(name string) (string, bool, error) {
	if reader.linkOwner == "" {
		target, err := fsscan.ReadLinkBeneath(reader.base, reader.rel, name)
		return target, false, err
	}
	target, owner, err := readOwnedLink(reader.base, reader.rel, name)
	if err != nil {
		return "", false, err
	}
	return target, owner != reader.linkOwner, nil
}

// profile reads one profile whose link names target: its generation row, then its packages.
func (reader profileReader) profile(name, target string, tally *profileTally) ([]row, bool) {
	if !profileNameRe.MatchString(name) || !credentialFree(name) {
		tally.dropped++
		return nil, false
	}
	match := generationLinkRe.FindStringSubmatch(target)
	if match == nil || match[1] != name || !integerRe.MatchString(match[2]) {
		tally.unmodeledLinks++
		return nil, false
	}
	if !reader.proceed() {
		return nil, true
	}
	generationTarget, err := fsscan.ReadLinkBeneath(reader.base, reader.rel, target)
	if err != nil && !errors.Is(err, syscall.EINVAL) && fsscan.ClassifyError(err) != fsscan.ClassAbsent {
		return []row{{ProjectPath: reader.dir, Warning: projectscan.Warning{
			Code: warnProfileDirUnreadable, Class: fsscan.ClassifyError(err)}}}, false
	}
	storeBase := filepath.Base(generationTarget)
	switch {
	case err != nil, !filepath.IsAbs(generationTarget), filepath.Clean(generationTarget) != generationTarget,
		!validStoreBase(storeBase):
		tally.malformedLinks++
		return nil, false
	case filepath.Dir(generationTarget) != storeDir:
		tally.storeElsewhere++
		return nil, false
	case !credentialFree(storeBase):
		// A store path publish would empty is counted, not reported without it.
		tally.dropped++
		return nil, false
	}
	generation := row{ProjectPath: reader.dir, ScanComplete: true, Entry: nixEntry{
		Name: name, Profile: name, Source: sourceGeneration, StorePath: generationTarget,
		Generation: match[2], DefaultProfile: "0"}}
	// The row's name is the profile's, so the version is kept even when the store path's package
	// name is empty, as DrvName splits `-1.0` into an empty name and version 1.0. storeBase passed
	// the credential check above.
	_, generation.Entry.Version = drvName(storeBase[storeHashLen+1:])
	switch {
	case reader.accountless:
		generation.Entry.DefaultProfile = ""
	case reader.defaultTarget.undetermined:
		// Left out and counted, and the row is incomplete, since which profile is on PATH is
		// not established.
		generation.Entry.DefaultProfile = ""
		generation.ScanComplete = false
		tally.droppedValues++
	case reader.defaultTarget.target == filepath.Join(reader.dir, name) &&
		reader.defaultTarget.tested && !storePathExists(storeBase):
		// The scripts' `[ -e ]` on ~/.local/state/nix/profile follows the links to this store
		// path, so whether the profile is on PATH is not established when it cannot be opened.
		generation.Entry.DefaultProfile = ""
		generation.ScanComplete = false
		tally.droppedValues++
	case reader.defaultTarget.target == filepath.Join(reader.dir, name):
		generation.Entry.DefaultProfile = "1"
	case reader.defaultTarget.fallback == filepath.Join(reader.dir, name):
		// ~/.nix-profile names this profile and ~/.local/state/nix/profile another, so this one
		// is on PATH only when the other's store path is missing, which is not established here.
		generation.Entry.DefaultProfile = ""
		generation.ScanComplete = false
		tally.droppedValues++
	case strings.EqualFold(reader.defaultTarget.target, filepath.Join(reader.dir, name)),
		strings.EqualFold(reader.defaultTarget.fallback, filepath.Join(reader.dir, name)):
		// A link naming this profile with other case reaches it on a volume that ignores case, as
		// APFS does by default, and another profile or nothing on one that does not, so whether
		// it is on PATH is not established.
		generation.Entry.DefaultProfile = ""
		generation.ScanComplete = false
		tally.droppedValues++
	}
	rows := []row{generation}
	if !reader.readManifests {
		return rows, false
	}
	if !reader.proceed() {
		return rows, true
	}
	return append(rows, reader.manifestRows(name, storeBase)...), false
}

// manifestRows reads the manifest.json of one generation of profile. Store files are read with hard links
// allowed, since auto-optimise-store and `nix-store --optimise` hard-link identical files, and
// with the owner check, which a root-owned store of a multi-user install and a store the account
// owns in a single-user install both pass.
func (reader profileReader) manifestRows(profile, storeBase string) []row {
	note := func(w projectscan.Warning, file string) []row {
		return []row{{ProjectPath: reader.dir, SourceFile: file, Warning: w}}
	}
	opts := fsscan.ReadOpts{MaxSize: maxManifestSize, OwnerUID: reader.owner,
		CloudPlaceholder: seams.CloudPlaceholder}
	data, err := fsscan.ReadBoundedUnder(nixParent, underNixParent(storeDir, storeBase, manifestFile), opts)
	switch class := fsscan.ClassifyError(err); {
	case class == fsscan.ClassAbsent:
		// A generation nix-env manages has a manifest.nix, which is a Nix expression, and which
		// buildenv in src/libstore/builtins/buildenv.cc writes as a symbolic link to the
		// manifest's store path. Its presence is checked as a file or a link, never followed. A
		// store path with neither, such as a home-manager generation, is not a manifest's
		// profile. An open that fails other than for absence, such as a manifest.nix that cannot
		// be read, finds an entry there too, so it is reported the same way. std::filesystem::exists
		// in src/nix/profile.cc follows the link, so a link whose target resolves to an absent
		// path under the store is no manifest.nix. A link whose target the table does not
		// establish as absent is reported.
		file, openErr := fsscan.OpenBeneath(nixParent, underNixParent(storeDir, storeBase, manifestNixFile))
		if openErr == nil {
			_ = file.Close()
			return note(projectscan.Warning{Code: warnManifestNixUnmodeled}, manifestNixFile)
		}
		linkTarget, linkErr := fsscan.ReadLinkBeneath(nixParent, underNixParent(storeDir, storeBase), manifestNixFile)
		if linkErr == nil && manifestNixAbsent(storeBase, linkTarget) {
			return nil
		}
		if linkErr == nil || fsscan.ClassifyError(openErr) != fsscan.ClassAbsent {
			return note(projectscan.Warning{Code: warnManifestNixUnmodeled}, manifestNixFile)
		}
		return nil
	case fsscan.IsNotDirectory(err):
		// The store path is a file, so it has no manifest.json or manifest.nix, which
		// std::filesystem::exists in src/nix/profile.cc reports as absent.
		return nil
	case class == fsscan.ClassRefusedPath:
		return note(projectscan.Warning{Code: projectscan.WarnSourceLinkRefused}, manifestFile)
	case err != nil:
		if w, report := projectscan.ReadFailure(err, maxManifestSize); report {
			return note(w, manifestFile)
		}
		return nil
	}
	result := parseManifest(data, storeDir)
	var findings []projectscan.Warning
	switch {
	case result.Malformed:
		findings = append(findings, projectscan.Warning{Code: warnManifestMalformed, Line: result.ErrorLine})
	case result.Unsupported:
		findings = append(findings, projectscan.Warning{Code: warnManifestUnsupported})
	case result.VersionUnmodeled:
		findings = append(findings, projectscan.Warning{Code: warnManifestVersionUnmodeled})
	case result.Unmodeled:
		findings = append(findings, projectscan.Warning{Code: warnManifestUnmodeled})
	}
	if result.Unchecked > 0 {
		findings = append(findings, projectscan.Warning{Code: warnManifestSourceUnchecked, Count: result.Unchecked})
	}
	if result.Truncated {
		findings = append(findings, projectscan.Warning{Code: warnEntriesTruncated, Limit: maxEntriesPerFile})
	}
	if result.Dropped > 0 {
		findings = append(findings, projectscan.Warning{Code: warnEntriesDropped, Count: result.Dropped})
	}
	if result.DroppedValues > 0 {
		findings = append(findings, projectscan.Warning{Code: warnValuesDropped, Count: result.DroppedValues})
	}
	rows := make([]row, 0, len(result.Entries)+len(findings))
	for _, entry := range result.Entries {
		entry.Profile = profile
		rows = append(rows, row{ProjectPath: reader.dir, SourceFile: manifestFile, Entry: entry,
			ScanComplete: len(findings) == 0})
	}
	for _, finding := range findings {
		rows = append(rows, note(finding, manifestFile)...)
	}
	return rows
}

// defaultProfile is what an account's user profile links establish about the profile on its PATH.
type defaultProfile struct {
	// target is the absolute path of the profile the links name, or "" for none.
	target string
	// undetermined is set when the links do not establish which profile is on PATH: one could not
	// be read.
	undetermined bool
	// tested is set when target comes from ~/.local/state/nix/profile and ~/.nix-profile is absent
	// or names another profile, so the scripts put target on PATH only when `[ -e ]` finds the
	// generation's store path.
	tested bool
	// fallback is the absolute path of the other profile ~/.nix-profile names when both links are
	// present, which the scripts put on PATH only when `[ -e ]` does not find target's store path.
	fallback string
}

// storePathExists reports whether a generation's store path opens, as a directory or a file,
// with no symbolic link on the way.
func storePathExists(storeBase string) bool {
	file, err := fsscan.OpenBeneath(nixParent, underNixParent(storeDir, storeBase))
	if err != nil {
		return false
	}
	_ = file.Close()
	return true
}

// errLinkUnresolved marks a user profile link whose target the table does not resolve as the
// kernel does.
var errLinkUnresolved = errors.New("profile link target is resolved through a component the table does not open")

// linkTargetUnresolved reports whether the kernel resolves a link target with a check on a
// component that cleaning the path drops, so the cleaned path may name an entry the kernel does
// not reach. That is a `..` after a component that names an entry, such as
// `missing/../profiles/work`, which the kernel resolves through that component; a trailing `/` or
// `/.` after one, such as `profiles/work/`, which requires it to be a directory, so a regular
// store file at the end fails as not a directory; or, for a relative target, more leading `..`
// components than the depth components of the link's directory the table opened, which climbs
// into directories the table has not checked, such as a parent of the home that is a symbolic
// link. A `.` or empty component followed by a named one, and the leading `..` of an absolute
// target, which stays at `/`, resolve the same either way.
func linkTargetUnresolved(target string, depth int) bool {
	named, mustBeDirectory := false, false
	climbed := 0
	for _, component := range strings.Split(target, "/") {
		switch component {
		case "", ".":
			mustBeDirectory = named
		case "..":
			if named {
				return true
			}
			climbed++
		default:
			named, mustBeDirectory = true, false
		}
	}
	return mustBeDirectory || (!filepath.IsAbs(target) && climbed > depth)
}

// componentDepth is the number of components in rel, a path relative to a directory, with "." for
// none.
func componentDepth(rel string) int {
	rel = filepath.Clean(rel)
	if rel == "." {
		return 0
	}
	return len(strings.Split(rel, "/"))
}

// manifestNixAbsent reports whether a manifest.nix link target, resolved as the kernel resolves
// it, names a path under storeDir that is absent, which std::filesystem::exists reports as no
// manifest.nix. A relative target is resolved against the generation's store path, whose
// components the link read opened with symbolic links refused, and the path is cleaned. A target
// the cleaning may resolve differently from the kernel, a path outside the store, the store
// itself, and a path that opens or fails to open for another reason are not established as
// absent.
func manifestNixAbsent(storeBase, target string) bool {
	generation := filepath.Join(storeDir, storeBase)
	if linkTargetUnresolved(target, componentDepth(underNixParent(generation))) {
		return false
	}
	resolved := filepath.Clean(target)
	if !filepath.IsAbs(target) {
		resolved = filepath.Join(generation, target)
	}
	rel, err := filepath.Rel(storeDir, resolved)
	if err != nil || rel == "." || rel == ".." || strings.HasPrefix(rel, "../") {
		return false
	}
	file, err := fsscan.OpenBeneath(nixParent, underNixParent(resolved))
	if err == nil {
		_ = file.Close()
		return false
	}
	return fsscan.ClassifyError(err) == fsscan.ClassAbsent || fsscan.IsNotDirectory(err)
}

// defaultProfileTarget reads an account's user profile links: ~/.local/state/nix/profile, which
// scripts/nix-profile.sh.in and nix-profile-daemon.sh.in put on PATH when it exists, and
// ~/.nix-profile, which they put there otherwise. The links are read, not followed. The scripts
// test whether ~/.local/state/nix/profile's target exists, so the profile reader checks the
// generation's store path before marking it, unless ~/.nix-profile names the same profile. When
// both are present and name different profiles, the one ~/.nix-profile names is on PATH only when
// that test fails, which the reader does not establish. A relative target is resolved against the
// link's directory and the path cleaned, as getDefaultProfile in profiles.cc does with absPath,
// which canonPath cleans without reading links. A target the scripts' `[ -e ]` and PATH lookups
// resolve through a component the reader has not opened or with a check cleaning drops, a `..`
// after a named component, a trailing `/` or `/.`, or a leading `..` that climbs above the home,
// leaves the profile undetermined.
func defaultProfileTarget(home string) defaultProfile {
	read := func(linkDir, rel, name string) (string, bool, error) {
		target, err := fsscan.ReadLinkBeneath(home, rel, name)
		switch {
		// A directory on the way that is a file, such as a regular file ~/.local, means the link
		// does not exist, which is what the scripts' `[ -e ]` finds.
		case fsscan.ClassifyError(err) == fsscan.ClassAbsent, fsscan.IsNotDirectory(err):
			return "", false, nil
		case err != nil:
			return "", false, err
		case linkTargetUnresolved(target, componentDepth(rel)):
			// The kernel resolves `..` against the component before it, which may be missing or
			// a link, requires a directory before a trailing `/`, and climbs above the home
			// through its real parents, while cleaning drops all three, so the profile the
			// cleaned path names is not established as the one the link reaches.
			return "", false, errLinkUnresolved
		case !filepath.IsAbs(target):
			return filepath.Join(linkDir, target), true, nil
		}
		return filepath.Clean(target), true, nil
	}
	xdg, xdgPresent, xdgErr := read(filepath.Join(home, homeStateRel), homeStateRel, xdgProfileLink)
	legacy, legacyPresent, legacyErr := read(home, ".", userProfileLink)
	switch {
	case xdgErr != nil || legacyErr != nil:
		return defaultProfile{undetermined: true}
	case xdgPresent && legacyPresent && xdg != legacy:
		return defaultProfile{target: xdg, tested: true, fallback: legacy}
	case xdgPresent:
		return defaultProfile{target: xdg, tested: !legacyPresent}
	}
	return defaultProfile{target: legacy}
}
