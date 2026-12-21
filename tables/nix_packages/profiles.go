package nix_packages

import (
	"errors"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"syscall"

	"github.com/macadmins/osquery-extension/pkg/fsscan"
	"github.com/macadmins/osquery-extension/pkg/projectscan"
	"github.com/macadmins/osquery-extension/pkg/valuecheck"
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
	// before `-link` with string2Int<uint64_t>, whose boost::lexical_cast takes an optional
	// leading `+`. A profile link is modeled only when it names a number with no sign and no
	// leading zero that fits in 64 unsigned bits, the form makeName writes.
	generationLinkRe = regexp.MustCompile(`^(.+)-(\+?[0-9]+)-link$`)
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
		if name[index] == '-' && (next < 'a' || next > 'z') && (next < 'A' || next > 'Z') {
			return name[:index], name[index+1:]
		}
	}
	return name, ""
}

// packageName is the name and version Nix derives from a valid store path base name, and reports
// whether they can be reported.
func packageName(base string) (string, string, bool) {
	full := base[storeHashLen+1:]
	if !valuecheck.CredentialFree(full) {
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
	// home is the account's home, whose user profile links read reads once its first entry passes
	// proceed, so the profile on its PATH is marked. accountless is set for the system profiles,
	// whose rows belong to no account, so default_profile, which is about one account's links, is
	// empty on them.
	home        string
	accountless bool
	proceed     func() bool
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
	// A name in the generation link form is a generation unless another entry, a symbolic link
	// rather than a file of that name, is a generation of it.
	generationsOf := map[string][]string{}
	for _, name := range names {
		if match := generationLinkRe.FindStringSubmatch(name); match != nil && generationLinkRe.MatchString(match[1]) {
			generationsOf[match[1]] = append(generationsOf[match[1]], name)
		}
	}
	// hasGenerations checks the budget before each link it reads, and reports a stop.
	hasGenerations := func(name string) (found, halted bool) {
		for _, generation := range generationsOf[name] {
			if !reader.proceed() {
				return false, true
			}
			if _, err := fsscan.ReadLinkBeneath(reader.base, reader.rel, generation); err == nil {
				return true, false
			}
		}
		return false, false
	}
	profiles := 0
	// onPath is the entry the user profile link on PATH names, when it is in this directory, and
	// confirmed is set once that entry's own link is read as a generation link whose store path
	// opens, which is what the scripts' `[ -e ]` and PATH lookups follow.
	onPath := ""
	confirmed, linksRead := false, false
	for _, name := range names {
		if generationLinkRe.MatchString(name) {
			found, halted := hasGenerations(name)
			if halted {
				stopped = true
				break
			}
			if !found {
				continue
			}
		}
		if !reader.proceed() {
			stopped = true
			break
		}
		if !linksRead && !reader.accountless {
			// Read here, so a read the budget or an output cap stops never opens the links.
			linksRead = true
			target, halted := userProfileLinks(reader.home, reader.proceed)
			if halted {
				stopped = true
				break
			}
			if target.dir == reader.dir {
				onPath = target.name
			}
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
		found, halted := reader.profile(name, target, &tally)
		// The store path is opened only while the budget lasts. A stop leaves the profile not
		// confirmed, and the directory's rows incomplete.
		if !halted && onPath != "" && name == onPath && len(found) > 0 && found[0].Entry.Source == sourceGeneration {
			if !reader.proceed() {
				halted = true
			} else if storePathExists(filepath.Base(found[0].Entry.StorePath)) {
				confirmed = true
			}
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
	// default_profile is reported only when the entry the user profile link names is confirmed in
	// this directory: 1 on that profile and 0 on the others. In every other case, such as a link
	// to an entry in another directory, an entry whose link names another profile, an entry not
	// read, or a store path that does not open, it is left out and counted, and the row is
	// incomplete.
	if !reader.accountless {
		for index := range rows {
			if rows[index].Entry.Source != sourceGeneration {
				continue
			}
			switch {
			case confirmed && rows[index].Entry.Profile == onPath:
				rows[index].Entry.DefaultProfile = "1"
			case confirmed:
				rows[index].Entry.DefaultProfile = "0"
			default:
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

// generationNumber reports whether a generation link's number is one makeName in profiles.cc
// writes: a uint64 written with no leading zero.
func generationNumber(text string) bool {
	_, err := strconv.ParseUint(text, 10, 64)
	return err == nil && (text == "0" || text[0] != '0')
}

// profile reads one profile whose link names target: its generation row, then its packages.
func (reader profileReader) profile(name, target string, tally *profileTally) ([]row, bool) {
	if !profileNameRe.MatchString(name) || !valuecheck.CredentialFree(name) {
		tally.dropped++
		return nil, false
	}
	match := generationLinkRe.FindStringSubmatch(target)
	if match == nil || match[1] != name || !generationNumber(match[2]) {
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
	// addPermRoot in src/libstore/indirect-root-store.cc writes a generation link as the absolute
	// store path printStorePath gives. A generation link that does not exist leaves nothing for
	// Nix to read. An entry that is not a link, such as a directory, and a link written in another
	// form, such as a relative target, a doubled `/`, a path inside a store path or a link to
	// another link, can still reach a store path through the kernel's link resolution, which
	// ProfileManifest in src/nix/profile.cc and PATH lookups use, so they are unmodeled.
	switch {
	case err != nil && !errors.Is(err, syscall.EINVAL):
		tally.malformedLinks++
		return nil, false
	case err != nil, !filepath.IsAbs(generationTarget), filepath.Clean(generationTarget) != generationTarget,
		!validStoreBase(storeBase), strings.HasPrefix(filepath.Dir(generationTarget), storeDir+"/"):
		tally.unmodeledLinks++
		return nil, false
	case filepath.Dir(generationTarget) != storeDir:
		tally.storeElsewhere++
		return nil, false
	case !valuecheck.CredentialFree(storeBase):
		// A store path publish would empty is counted, not reported without it.
		tally.dropped++
		return nil, false
	}
	generation := row{ProjectPath: reader.dir, ScanComplete: true, Entry: nixEntry{
		Name: name, Profile: name, Source: sourceGeneration, StorePath: generationTarget,
		Generation: match[2], DefaultProfile: "0"}}
	// The generation column is a BIGINT, so a number past the largest int64, which Nix's uint64
	// generations can reach, is left out and counted, and the row is incomplete.
	if !generationFits(match[2]) {
		generation.Entry.Generation, generation.ScanComplete = "", false
		tally.droppedValues++
	}
	// The row's name is the profile's, so the version is kept even when the store path's package
	// name is empty, as DrvName splits `-1.0` into an empty name and version 1.0. storeBase passed
	// the credential check above.
	_, generation.Entry.Version = drvName(storeBase[storeHashLen+1:])
	// read sets default_profile once the directory's entries are read, so a system profile's row,
	// which belongs to no account, keeps it empty.
	if reader.accountless {
		generation.Entry.DefaultProfile = ""
	}
	rows := []row{generation}
	if !reader.readManifests {
		return rows, false
	}
	if !reader.proceed() {
		return rows, true
	}
	found, halted := reader.manifestRows(name, storeBase)
	return append(rows, found...), halted
}

// manifestRows reads the manifest.json of one generation of profile. Store files are read with hard links
// allowed, since auto-optimise-store and `nix-store --optimise` hard-link identical files, and
// with the owner check, which a root-owned store of a multi-user install and a store the account
// owns in a single-user install both pass. The budget is checked again before each read of the
// manifest.nix fallback, and halted reports a stop there, which leaves the directory's rows
// incomplete.
func (reader profileReader) manifestRows(profile, storeBase string) (rows []row, halted bool) {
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
		if !reader.proceed() {
			return nil, true
		}
		file, openErr := fsscan.OpenBeneath(nixParent, underNixParent(storeDir, storeBase, manifestNixFile))
		if openErr == nil {
			_ = file.Close()
			return note(projectscan.Warning{Code: warnManifestNixUnmodeled}, manifestNixFile), false
		}
		if !reader.proceed() {
			return nil, true
		}
		linkTarget, linkErr := fsscan.ReadLinkBeneath(nixParent, underNixParent(storeDir, storeBase), manifestNixFile)
		if linkErr == nil {
			if !reader.proceed() {
				return nil, true
			}
			if manifestNixAbsent(storeBase, linkTarget) {
				return nil, false
			}
		}
		if linkErr == nil || fsscan.ClassifyError(openErr) != fsscan.ClassAbsent {
			return note(projectscan.Warning{Code: warnManifestNixUnmodeled}, manifestNixFile), false
		}
		return nil, false
	case fsscan.IsNotDirectory(err):
		// The store path is a file, so it has no manifest.json or manifest.nix, which
		// std::filesystem::exists in src/nix/profile.cc reports as absent.
		return nil, false
	case class == fsscan.ClassRefusedPath:
		return note(projectscan.Warning{Code: projectscan.WarnSourceLinkRefused}, manifestFile), false
	case err != nil:
		if w, report := projectscan.ReadFailure(err, maxManifestSize); report {
			return note(w, manifestFile), false
		}
		return nil, false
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
	if result.NameUnchecked > 0 {
		findings = append(findings, projectscan.Warning{Code: warnManifestNameUnchecked, Count: result.NameUnchecked})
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
	rows = make([]row, 0, len(result.Entries)+len(findings))
	for _, entry := range result.Entries {
		entry.Profile = profile
		rows = append(rows, row{ProjectPath: reader.dir, SourceFile: manifestFile, Entry: entry,
			ScanComplete: len(findings) == 0})
	}
	for _, finding := range findings {
		rows = append(rows, note(finding, manifestFile)...)
	}
	return rows, false
}

// defaultProfile is the entry the user profile link on an account's PATH names: name in the
// profiles directory dir, or both empty when the links do not establish one.
type defaultProfile struct {
	dir, name string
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

// userProfileLinks is defaultProfileTarget, a variable so a test can see when the links are read.
var userProfileLinks = defaultProfileTarget

// defaultProfileTarget reads an account's user profile links, which scripts/nix-profile.sh.in and
// nix-profile-daemon.sh.in at Nix 2.36.1 choose between: ~/.local/state/nix/profile when `[ -e ]`
// finds it, and ~/.nix-profile otherwise. The links are read, not followed. When
// ~/.local/state/nix/profile is a link, it is the one taken, and the profile reader confirms that
// `[ -e ]` finds it by reading the profile and generation links and opening the store path, and
// leaves default_profile out when it cannot. ~/.nix-profile is taken only when
// ~/.local/state/nix/profile is absent, including when a directory on its path, such as ~/.local,
// is a file. A relative target is resolved against the link's directory. A target written in any
// form other than a clean absolute path or a clean relative path with no `.` or `..` component,
// an entry that is not a link, a link that cannot be read, and no link at all establish no entry.
// proceed is checked before ~/.nix-profile is read, and halted reports a stop there.
func defaultProfileTarget(home string, proceed func() bool) (target defaultProfile, halted bool) {
	read := func(linkDir, rel, name string) (string, bool) {
		target, err := fsscan.ReadLinkBeneath(home, rel, name)
		switch {
		case fsscan.ClassifyError(err) == fsscan.ClassAbsent, fsscan.IsNotDirectory(err):
			return "", false
		case err != nil, filepath.Clean(target) != target, target == ".", target == "..",
			strings.HasPrefix(target, "../"):
			return "", true
		case !filepath.IsAbs(target):
			return filepath.Join(linkDir, target), true
		}
		return target, true
	}
	resolved, present := read(filepath.Join(home, homeStateRel), homeStateRel, xdgProfileLink)
	if !present {
		if !proceed() {
			return defaultProfile{}, true
		}
		resolved, present = read(home, ".", userProfileLink)
	}
	if !present || resolved == "" {
		return defaultProfile{}, false
	}
	return defaultProfile{dir: filepath.Dir(resolved), name: filepath.Base(resolved)}, false
}
