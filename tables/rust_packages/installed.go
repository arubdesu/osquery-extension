package rust_packages

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/macadmins/osquery-extension/pkg/fsscan"
	"github.com/macadmins/osquery-extension/pkg/projectscan"
	"github.com/macadmins/osquery-extension/pkg/valuecheck"
)

// `cargo install` records what it installed in two files in the install root, `.crates.toml` and
// `.crates2.json` (InstallTracker in src/ops/common_for_install_and_uninstall.rs in Cargo
// 0.101.0). InstallTracker::load reads both, refuses to go on when either does not parse, and then
// makes the second match the first (sync_v1): an entry in .crates2.json that .crates.toml does not
// list is removed, and each entry's executables are replaced by the ones .crates.toml lists. So
// .crates.toml's `[v1]` table is the set of installed packages and their executables, and
// .crates2.json adds only how each was built: profile, target and features. An empty file reads
// as an empty record, and a missing one is created empty.
//
// The install root is `--root`, `CARGO_INSTALL_ROOT`, the `install.root` setting or `CARGO_HOME`,
// in that order, and otherwise `.cargo` in the home. Each of the first four is the account's own
// and is not visible here, so only `.cargo` in each home is read.

// The install root read in a home, relative to it, and the files Cargo records installs in.
const (
	cargoHomeDir       = ".cargo"
	installRecordFile  = ".crates.toml"
	installDetailsFile = ".crates2.json"
)

// maxInstallRecordSize bounds the read of each install record file. One package's record is a
// few hundred bytes, so this is far above any account's installs.
const maxInstallRecordSize = 4 << 20

// The caps on one installed package's executables and features. A list past its cap is not
// reported, and the value is counted as dropped.
const (
	maxBinaries     = 1024
	maxFeatures     = 1024
	maxBinaryLen    = 128
	maxFeatureLen   = 128
	maxProfileLen   = 64
	maxTargetLen    = 128
	maxDetailsDepth = 120
)

// The grammars of the install values reported. They are narrower than what Cargo writes where free
// text could reach a column, and a value outside one is dropped and counted.
var (
	// An executable's file name: a target name of ASCII letters, digits, `_` and `-`, with the
	// platform's suffix, such as `.exe`, which Cargo adds (exe_names).
	binaryRe = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9_.-]*$`)
	// A feature as `--features` names it (FeatureValue's Display): `name`, `dep:name`,
	// `package/name` or `package?/name`. `dep:` never combines with `/`.
	featureRe = regexp.MustCompile(`^(dep:[A-Za-z0-9_][A-Za-z0-9_+.-]*|[A-Za-z0-9_][A-Za-z0-9_+.-]*(\??/[A-Za-z0-9_][A-Za-z0-9_+.-]*)?)$`)
	// A profile name: `release`, `debug` or a custom profile's name.
	profileRe = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9_-]*$`)
	// A target triple. A path to a target specification file is outside it.
	targetRe = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9_.-]*$`)
)

// validBinary, validFeature, validProfile and validTarget report whether an install value can be
// reported. The length check runs first.
func validBinary(name string) bool {
	return len(name) <= maxBinaryLen && binaryRe.MatchString(name) && valuecheck.CredentialFree(name)
}

func validFeature(name string) bool {
	return len(name) <= maxFeatureLen && featureRe.MatchString(name) && valuecheck.CredentialFree(name)
}

func validProfile(name string) bool {
	return len(name) <= maxProfileLen && profileRe.MatchString(name) && valuecheck.CredentialFree(name)
}

func validTarget(name string) bool {
	return len(name) <= maxTargetLen && targetRe.MatchString(name) && valuecheck.CredentialFree(name)
}

// installedRows lists one installed row per package .crates.toml in the home's .cargo lists, with
// .cargo as project_path and .crates.toml as source_file, and how .crates2.json records it was
// built when that is established. A .crates.toml Cargo refuses is one rust_install_record_malformed
// row and lists nothing. A .crates2.json Cargo refuses, or may refuse, is one row about it, and the
// packages are listed without how they were built and marked incomplete, as Cargo would refuse to
// install or uninstall until it is fixed. Build details are attached only when .crates.toml, read
// again after .crates2.json, is unchanged, and a changed one is one rust_install_record_changed row
// with the packages incomplete. The folder is probed as a project's directory is, and one stored
// elsewhere is one row and is not read. The budget is checked before the probe and each read.
func installedRows(scope projectscan.HomeScope) []row {
	home, owner := scope.Home, scope.Owner
	path := filepath.Join(home, cargoHomeDir)
	if !scope.Wanted(path) || !scope.Continue() {
		return nil
	}
	note := func(file string, warning projectscan.Warning) []row {
		return []row{{ProjectPath: path, SourceFile: file, Warning: warning}}
	}
	cloud := seams.UnderCloudStorage(cargoHomeDir)
	var probe error
	if !cloud {
		probe = seams.ProbeProject(home, cargoHomeDir)
	}
	switch storage := fsscan.ClassifyError(probe); {
	case cloud, storage == fsscan.ClassCloudPlaceholder:
		return note(installRecordFile, projectscan.Warning{Code: warnCargoHomeElsewhere,
			Class: fsscan.ClassCloudPlaceholder})
	case storage == fsscan.ClassAbsent || fsscan.IsNotDirectory(probe):
		return nil
	case storage == fsscan.ClassNone, storage == fsscan.ClassRefusedPath, storage == scope.Storage:
	case storage == fsscan.ClassNetworkFilesystem, storage == fsscan.ClassUserspaceFilesystem:
		return note(installRecordFile, projectscan.Warning{Code: warnCargoHomeElsewhere, Class: storage})
	default:
		return note(installRecordFile, installFailure(probe))
	}
	if !scope.Continue() {
		return nil
	}
	recordData, err := fsscan.ReadProjectFile(home, cargoHomeDir, installRecordFile,
		seams.ReadOpts(maxInstallRecordSize, owner))
	if err != nil && fsscan.ClassifyError(err) != fsscan.ClassAbsent && !fsscan.IsNotDirectory(err) {
		return note(installRecordFile, installFailure(err))
	}
	recordRead := err == nil
	installs, record := parseInstallRecord(recordData)
	if refusal, refused := recordRefusal(record); refused {
		return note(installRecordFile, refusal)
	}
	findings := fileFindings(record)
	var detailFindings []projectscan.Warning
	stopped := !scope.Continue()
	if !stopped {
		detailsData, err := fsscan.ReadProjectFile(home, cargoHomeDir, installDetailsFile,
			seams.ReadOpts(maxInstallRecordSize, owner))
		detailsRead := err == nil
		switch {
		case err != nil && fsscan.ClassifyError(err) != fsscan.ClassAbsent && !fsscan.IsNotDirectory(err):
			detailFindings = append(detailFindings, installFailure(err))
		default:
			details := parseInstallDetails(detailsData)
			switch {
			case details.Malformed:
				detailFindings = append(detailFindings,
					projectscan.Warning{Code: warnInstallRecordMalformed})
			case details.Unchecked:
				detailFindings = append(detailFindings,
					projectscan.Warning{Code: warnInstallRecordUnchecked})
			default:
				// A record Cargo may refuse the whole file for leaves every package without build
				// details, as an unchecked file does.
				unmatched, dropped := uncheckedDetails(details.Records), 0
				if unmatched == 0 && len(installs) > 0 {
					// Cargo writes the two files one after the other, so each is read again, and the
					// details are attached only when both are the files the packages and the details
					// came from.
					switch {
					case !scope.Continue():
						stopped = true
					case !sameFile(installRecordFile, recordData, recordRead, home, owner):
						findings = append(findings, projectscan.Warning{Code: warnInstallRecordChanged})
					case !scope.Continue():
						stopped = true
					case !sameFile(installDetailsFile, detailsData, detailsRead, home, owner):
						detailFindings = append(detailFindings,
							projectscan.Warning{Code: warnInstallRecordChanged})
					default:
						unmatched, dropped = matchDetails(installs, details.Records)
					}
				}
				if unmatched > 0 {
					detailFindings = append(detailFindings,
						projectscan.Warning{Code: warnValuesUnchecked, Count: unmatched})
				}
				if dropped > 0 {
					detailFindings = append(detailFindings,
						projectscan.Warning{Code: warnValuesDropped, Count: dropped})
				}
			}
		}
	}
	// Cargo empties .crates.toml before it writes the new content (InstallTracker's save), so a
	// record read with no packages may be one Cargo was writing, and is read again too.
	if !stopped && recordRead && len(installs) == 0 {
		switch {
		case !scope.Continue():
			stopped = true
		case !sameFile(installRecordFile, recordData, recordRead, home, owner):
			findings = append(findings, projectscan.Warning{Code: warnInstallRecordChanged})
		}
	}
	complete := len(findings) == 0 && len(detailFindings) == 0 && !stopped
	var rows []row
	for _, install := range installs {
		rows = append(rows, row{Entry: install.entry, ProjectPath: path,
			SourceFile: installRecordFile, ScanComplete: complete})
	}
	for _, finding := range findings {
		rows = append(rows, note(installRecordFile, finding)...)
	}
	for _, finding := range detailFindings {
		rows = append(rows, note(installDetailsFile, finding)...)
	}
	return rows
}

// sameFile reports whether reading an install record again gives the bytes the first read did,
// data, when the first read succeeded, read, or finds the file absent again when it was absent.
// Any other failure on the second read, such as a link or a file past the size cap that appeared
// in between, is a change.
func sameFile(file string, data []byte, read bool, home, owner string) bool {
	again, err := fsscan.ReadProjectFile(home, cargoHomeDir, file,
		seams.ReadOpts(maxInstallRecordSize, owner))
	if !read {
		return err != nil && (fsscan.ClassifyError(err) == fsscan.ClassAbsent || fsscan.IsNotDirectory(err))
	}
	return err == nil && bytes.Equal(again, data)
}

// recordRefusal returns the finding for a .crates.toml that lists nothing, and whether it does.
func recordRefusal(record parseResult) (projectscan.Warning, bool) {
	switch {
	case record.Malformed:
		return projectscan.Warning{Code: warnInstallRecordMalformed, Line: record.ErrorLine}, true
	case record.NumberUnreadable:
		return projectscan.Warning{Code: warnLockfileNumberUnreadable, Line: record.ErrorLine}, true
	case record.Misread:
		return projectscan.Warning{Code: warnLockfileDecoderDiffers}, true
	case record.TooManyValues:
		return projectscan.Warning{Code: warnLockfileTooManyValues, Limit: int64(record.ValueLimit)}, true
	}
	return projectscan.Warning{}, false
}

// installFailure is the finding for the folder or a file the scan found and did not read.
func installFailure(err error) projectscan.Warning {
	switch fsscan.ClassifyError(err) {
	case fsscan.ClassRefusedPath:
		return projectscan.Warning{Code: projectscan.WarnSourceLinkRefused}
	case fsscan.ClassCloudPlaceholder:
		return projectscan.Warning{Code: projectscan.WarnSourceCloudPlaceholder}
	}
	if failure, report := projectscan.ReadFailure(err, maxInstallRecordSize); report {
		return failure
	}
	return projectscan.Warning{Code: projectscan.WarnSourceUnreadable}
}

// installed is one package .crates.toml lists, with its key as written and as Cargo reads it.
type installed struct {
	entry lockEntry
	key   string
	id    packageID
	// bins are every executable the key lists, deduplicated, those entry.Binaries drops included,
	// when the list is within its cap.
	bins []string
	// uncleanSource is set when part of a key's source was withheld, and droppedBins when an
	// executable was dropped or the list was past its cap. mergeInstalls carries uncleanSource
	// to the key it keeps, and sets doubtful when it withholds the executables, so each listed
	// package is counted once in values_dropped for its source and once for executables it
	// reports without some.
	uncleanSource, droppedBins, doubtful bool
}

// readInstallID reads a key as Cargo's PackageId deserializer does: a name up to the first space,
// a semantic version up to the next, and a source in parentheses, and reports false when Cargo
// refuses it.
func readInstallID(text string) (packageID, bool) {
	name, rest, found := strings.Cut(text, " ")
	if !found {
		return packageID{}, false
	}
	version, rest, found := strings.Cut(rest, " ")
	if !found || !semverVersion(version) {
		return packageID{}, false
	}
	inner, opened := strings.CutPrefix(rest, "(")
	inner, closed := strings.CutSuffix(inner, ")")
	if !opened || !closed {
		return packageID{}, false
	}
	read := readSource(inner)
	if read.Refused {
		return packageID{}, false
	}
	return packageID{name: name, version: version, hasVersion: true, hasSource: true, source: read}, true
}

// parseInstallRecord reads .crates.toml as CrateListingV1: a required `v1` table mapping each
// PackageId to an array of executable names. An empty file is an empty record. Keys Cargo reads
// as one PackageId are one package to Cargo, which keeps one of their lists, so they are listed
// once with their executables not reported, and keys that may be one are each listed without
// them. Both are counted in values_unchecked.
func parseInstallRecord(data []byte) ([]installed, parseResult) {
	var result parseResult
	if len(data) == 0 {
		return nil, result
	}
	if !utf8.Valid(data) {
		return nil, parseResult{Malformed: true}
	}
	document, refused, ok := decodeTOML(data)
	if !ok {
		return nil, refused
	}
	listing, isTable := document["v1"].(map[string]any)
	if !isTable {
		return nil, parseResult{Malformed: true}
	}
	keys := make([]string, 0, len(listing))
	for key := range listing {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	var installs []installed
	for _, key := range keys {
		id, ok := readInstallID(key)
		bins, isList := stringList(listing[key])
		if !ok || !isList {
			return nil, parseResult{Malformed: true}
		}
		if !validName(id.name) || !validVersion(id.version) {
			result.Dropped++
			continue
		}
		entry := lockEntry{Name: id.name, Version: id.version, Kind: id.source.Kind,
			Host: id.source.Host, ChecksumUnknown: true, Installed: true,
			SourceFile: installRecordFile, BinariesKnown: true}
		if id.source.Unchecked {
			result.Unchecked++
		}
		entry.Binaries, entry.BinariesKnown = installValues(bins, maxBinaries, validBinary)
		all := dedupe(bins)
		install := installed{entry: entry, key: key, id: id, uncleanSource: !id.source.Clean,
			droppedBins: !entry.BinariesKnown || len(entry.Binaries) < len(all)}
		if entry.BinariesKnown {
			install.bins = all
		}
		installs = append(installs, install)
	}
	installs = mergeInstalls(installs, &result)
	for _, install := range installs {
		if install.uncleanSource {
			result.DroppedValues++
		}
		if install.droppedBins && !install.doubtful {
			result.DroppedValues++
		}
	}
	if len(installs) > maxEntriesPerFile {
		installs = installs[:maxEntriesPerFile]
		result.Truncated = true
	}
	return installs, result
}

// mergeInstalls lists keys Cargo reads as one PackageId once, with no host when their hosts
// differ, and marks the executables of keys that may be one as not established. Keys are grouped
// by name and version, so the work is linear: within a group, equal canonical sources are one
// PackageId, and so are sources rust-url parses to one URL (urlIdentity), and a source this table
// does not canonicalize may equal any other. Both relations join keys into one set (a union-find
// over the group), so a key equal to one key by its canonical source and to another by its URL
// joins all three, and the first key of each set is the one listed.
func mergeInstalls(installs []installed, result *parseResult) []installed {
	groups := map[string][]int{}
	for index, install := range installs {
		identity := install.id.name + " " + install.id.version
		groups[identity] = append(groups[identity], index)
	}
	doubtful := make([]bool, len(installs))
	removed := make([]bool, len(installs))
	parent := make([]int, len(installs))
	for index := range parent {
		parent[index] = index
	}
	find := func(index int) int {
		for parent[index] != index {
			parent[index] = parent[parent[index]]
			index = parent[index]
		}
		return index
	}
	union := func(first, second int) {
		first, second = find(first), find(second)
		if second < first {
			first, second = second, first
		}
		parent[second] = first
	}
	for _, members := range groups {
		if len(members) < 2 {
			continue
		}
		// firstByKey maps each canonical source, and firstByURL each source as rust-url parses it
		// (urlIdentity), to the first key of the group with it.
		firstByKey, firstByURL := map[string]int{}, map[string]int{}
		unknown := false
		for _, index := range members {
			key := installs[index].id.source.Key
			parts := strings.SplitN(installs[index].key, " ", 3)
			parsed, decided := urlIdentity(strings.TrimSuffix(strings.TrimPrefix(parts[len(parts)-1], "("), ")"))
			unknown = unknown || key == ""
			if key != "" {
				if first, seen := firstByKey[key]; seen {
					union(first, index)
				} else {
					firstByKey[key] = index
				}
			}
			if decided {
				if first, seen := firstByURL[parsed]; seen {
					union(first, index)
				} else {
					firstByURL[parsed] = index
				}
			}
		}
		for _, index := range members {
			doubtful[index] = doubtful[index] || unknown
			// A key that may be one PackageId with another may have been written over by it, so
			// which host Cargo fetched from is not established.
			if unknown {
				installs[index].entry.Host = ""
			}
			root := find(index)
			if root == index {
				continue
			}
			removed[index], doubtful[root] = true, true
			installs[root].uncleanSource = installs[root].uncleanSource || installs[index].uncleanSource
			// Which key's host Cargo fetched from is not established.
			if installs[root].entry.Host != installs[index].entry.Host {
				installs[root].entry.Host = ""
			}
		}
	}
	merged := make([]installed, 0, len(installs))
	for index, install := range installs {
		if removed[index] {
			continue
		}
		if doubtful[index] {
			install.doubtful = true
			install.entry.Binaries, install.entry.BinariesKnown = nil, false
			result.Unchecked++
		}
		merged = append(merged, install)
	}
	return merged
}

// installValues returns the values that pass valid, deduplicated and sorted as Cargo's BTreeSet
// keeps them, and false when the list is past its cap, so it is not reported.
func installValues(values []string, limit int, valid func(string) bool) ([]string, bool) {
	unique := dedupe(values)
	if len(unique) > limit {
		return nil, false
	}
	kept := slices.DeleteFunc(unique, func(value string) bool { return !valid(value) })
	return kept, true
}

// dedupe returns the distinct values, sorted bytewise.
func dedupe(values []string) []string {
	unique := slices.Clone(values)
	slices.Sort(unique)
	return slices.Compact(unique)
}

// installDetails is what .crates2.json yielded.
type installDetails struct {
	Records map[string]detailRecord
	// Malformed is true when Cargo certainly refuses the file, and Unchecked when it may.
	Malformed, Unchecked bool
}

// detailRecord is one InstallInfo, keyed by its PackageId.
type detailRecord struct {
	id              packageID
	profile, target string
	// hasTarget is set when `target` is a string, the empty string included.
	hasTarget bool
	features  []string
	// bins are the executables the record lists, which sync_v1 replaces with .crates.toml's.
	bins                           []string
	allFeatures, noDefaultFeatures bool
	// featuresKnown is false for a feature list past its cap, and dropped is true when a value
	// failed its check.
	featuresKnown, dropped bool
	// recorded is set when the record has a value InstallInfo::from_v1 does not write: a
	// version_req, a feature, a feature flag, a profile other than release, a target, a rustc or
	// another key. A record without one is the one Cargo writes for a package .crates.toml lists
	// and .crates2.json did not, without knowing how it was built.
	recorded bool
}

// errDetailsUnchecked marks a value Cargo may refuse and this table does not check.
var errDetailsUnchecked = errors.New("value serde_json may refuse")

// parseInstallDetails reads .crates2.json as CrateListingV2: a JSON object with a required
// `installs` object mapping each PackageId to an InstallInfo object, whose `bins`, `features`
// (arrays of strings), `all_features`, `no_default_features` (booleans) and `profile` (a string)
// are required, `version_req`, `target` and `rustc` are a string or null, and other keys are kept
// as any JSON value. A named field written twice is refused, as serde's derived Deserialize
// refuses it, and a key written twice in `installs` keeps its last value, as serde_json does.
// Bytes that are not UTF-8 and content after the object are refused. An unpaired UTF-16
// surrogate escape, a number past float64's range and nesting near serde_json's depth limit of
// 128 are values Cargo may refuse, which this table does not decide.
func parseInstallDetails(data []byte) installDetails {
	if len(data) == 0 {
		return installDetails{}
	}
	if !utf8.Valid(data) {
		return installDetails{Malformed: true}
	}
	if unpairedSurrogate(data) {
		return installDetails{Unchecked: true}
	}
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.UseNumber()
	details := installDetails{Records: map[string]detailRecord{}}
	err := readObject(decoder, 1, func(key string) error {
		if key != "installs" {
			return skipValue(decoder, 2)
		}
		return readObject(decoder, 2, func(id string) error {
			record, err := readInstallInfo(decoder, id)
			if err == nil {
				details.Records[id] = record
			}
			return err
		}, nil, nil)
	}, []string{"installs"}, []string{"installs"})
	if err == nil {
		if _, err = decoder.Token(); err == io.EOF {
			err = nil
		} else if err == nil {
			err = errors.New("content after the object")
		}
	}
	switch {
	case errors.Is(err, errDetailsUnchecked):
		return installDetails{Unchecked: true}
	case err != nil:
		return installDetails{Malformed: true}
	}
	for id, record := range details.Records {
		dropped := false
		if !validProfile(record.profile) {
			record.profile, dropped = "", true
		}
		if record.hasTarget && !validTarget(record.target) {
			record.target, dropped = "", true
		}
		features, known := installValues(record.features, maxFeatures, validFeature)
		if !known || len(features) < len(dedupe(record.features)) {
			dropped = true
		}
		record.features, record.featuresKnown, record.dropped = features, known, dropped
		details.Records[id] = record
	}
	return details
}

// unpairedSurrogate reports whether a JSON text has a `\u` escape of a UTF-16 surrogate that is not
// a high surrogate followed at once by an escaped low one, which serde_json refuses and Go
// replaces. A pair is one character to both, and an escaped backslash before a `u` is no escape.
// A backslash outside a string is a syntax error the decoder reports.
func unpairedSurrogate(data []byte) bool {
	escaped := func(at int) (rune, bool) {
		if at+6 > len(data) || data[at] != '\\' || data[at+1] != 'u' {
			return 0, false
		}
		code, err := strconv.ParseUint(string(data[at+2:at+6]), 16, 16)
		return rune(code), err == nil
	}
	for index := 0; index < len(data); index++ {
		if data[index] != '\\' {
			continue
		}
		code, isUnicode := escaped(index)
		switch {
		case !isUnicode:
			index++
		case code >= 0xd800 && code <= 0xdbff:
			low, isLow := escaped(index + 6)
			if !isLow || low < 0xdc00 || low > 0xdfff {
				return true
			}
			index += 11
		case code >= 0xdc00 && code <= 0xdfff:
			return true
		default:
			index += 5
		}
	}
	return false
}

// readObject reads a JSON object at a nesting depth, calling member for each key with the decoder
// at its value. A key in named must be written at most once, and a key in required must be present.
func readObject(decoder *json.Decoder, depth int, member func(key string) error,
	named, required []string) error {
	if depth > maxDetailsDepth {
		return errDetailsUnchecked
	}
	token, err := decoder.Token()
	if err != nil {
		return err
	}
	if token != json.Delim('{') {
		return errors.New("not an object")
	}
	seen := map[string]bool{}
	for decoder.More() {
		token, err := decoder.Token()
		if err != nil {
			return err
		}
		key, _ := token.(string)
		if slices.Contains(named, key) {
			if seen[key] {
				return errors.New("duplicate field")
			}
			seen[key] = true
		}
		if err := member(key); err != nil {
			return err
		}
	}
	if _, err := decoder.Token(); err != nil {
		return err
	}
	for _, key := range required {
		if !seen[key] {
			return errors.New("missing field")
		}
	}
	return nil
}

// skipValue reads past one JSON value, checking its numbers and nesting.
func skipValue(decoder *json.Decoder, depth int) error {
	token, err := decoder.Token()
	if err != nil {
		return err
	}
	return skipFrom(decoder, token, depth)
}

func skipFrom(decoder *json.Decoder, token json.Token, depth int) error {
	switch typed := token.(type) {
	case json.Number:
		if _, err := strconv.ParseFloat(string(typed), 64); err != nil {
			return errDetailsUnchecked
		}
	case json.Delim:
		if depth > maxDetailsDepth {
			return errDetailsUnchecked
		}
		for decoder.More() {
			if typed == '{' {
				if _, err := decoder.Token(); err != nil {
					return err
				}
			}
			if err := skipValue(decoder, depth+1); err != nil {
				return err
			}
		}
		if _, err := decoder.Token(); err != nil {
			return err
		}
	}
	return nil
}

// The InstallInfo fields serde requires and the ones that are a string or null.
var (
	installInfoRequired = []string{"bins", "features", "all_features", "no_default_features", "profile"}
	installInfoOptional = []string{"version_req", "target", "rustc"}
)

// readInstallInfo reads one InstallInfo and its key as a PackageId.
func readInstallInfo(decoder *json.Decoder, key string) (detailRecord, error) {
	id, ok := readInstallID(key)
	if !ok {
		return detailRecord{}, errors.New("invalid PackageId")
	}
	record := detailRecord{id: id}
	fields := append(slices.Clone(installInfoRequired), installInfoOptional...)
	err := readObject(decoder, 3, func(field string) error {
		switch field {
		case "bins", "features":
			values, err := readStrings(decoder)
			if field == "features" {
				record.features = values
				record.recorded = record.recorded || len(values) > 0
			} else {
				record.bins = values
			}
			return err
		case "all_features", "no_default_features":
			token, err := decoder.Token()
			value, isBool := token.(bool)
			if err == nil && !isBool {
				err = errors.New("not a boolean")
			}
			if field == "all_features" {
				record.allFeatures = value
			} else {
				record.noDefaultFeatures = value
			}
			record.recorded = record.recorded || value
			return err
		case "profile", "version_req", "target", "rustc":
			token, err := decoder.Token()
			value, isString := token.(string)
			if err == nil && !isString && (field == "profile" || token != nil) {
				err = errors.New("not a string")
			}
			switch field {
			case "profile":
				record.profile = value
				record.recorded = record.recorded || value != "release"
			case "target":
				record.target, record.hasTarget = value, isString
			}
			if field != "profile" && token != nil {
				record.recorded = true
			}
			return err
		}
		record.recorded = true
		return skipValue(decoder, 4)
	}, fields, installInfoRequired)
	return record, err
}

// binsRecorded reports whether a .crates2.json record's bins, deduplicated, are the executables
// an installed package's key lists, one the binaries column drops included. A package whose
// executables are not known has none established.
func binsRecorded(install installed, bins []string) bool {
	return install.entry.BinariesKnown && slices.Equal(dedupe(bins), install.bins)
}

// readStrings reads a JSON array of strings.
func readStrings(decoder *json.Decoder) ([]string, error) {
	token, err := decoder.Token()
	if err != nil {
		return nil, err
	}
	if token != json.Delim('[') {
		return nil, errors.New("not an array")
	}
	var values []string
	for decoder.More() {
		token, err := decoder.Token()
		if err != nil {
			return nil, err
		}
		value, isString := token.(string)
		if !isString {
			return nil, errors.New("not a string")
		}
		values = append(values, value)
	}
	_, err = decoder.Token()
	return values, err
}

// uncheckedDetails counts the .crates2.json records with a source outside the URL allowlist.
// Cargo reads every key's source before sync_v1 removes the records .crates.toml does not list, so
// it may refuse the whole file for any one of them, whichever package it names.
func uncheckedDetails(records map[string]detailRecord) int {
	count := 0
	for _, record := range records {
		if record.id.source.Unchecked {
			count++
		}
	}
	return count
}

// gitCommit is the commit an install key's git source names, the text from its URL's `#`, or ""
// when it has none. The `#` is kept, as Cargo reads an empty fragment as a commit and no fragment
// as none (SourceId::from_url).
func gitCommit(key string) string {
	if at := strings.IndexByte(key, '#'); at >= 0 {
		return strings.TrimSuffix(key[at:], ")")
	}
	return ""
}

// matchDetails sets each installed package's build details from the .crates2.json record Cargo
// keeps for it: the one whose key is the same PackageId. A package with no such record has none,
// as Cargo then fills in defaults rather than reading them, and neither does one whose record has
// only those defaults, which Cargo writes for it when it next saves the file. A package with
// several such records, whose order decides the one Cargo keeps, a record that may be its
// PackageId, a record that lists other executables, or a git package whose record names another
// commit, gets none and is counted in unmatched. A matched record with a value that failed its
// check is counted in dropped.
// Records are grouped by name and version, so the work is linear.
func matchDetails(installs []installed, records map[string]detailRecord) (unmatched, dropped int) {
	type group struct {
		byKey   map[string][]string
		unknown []string
		total   int
	}
	groups := map[string]*group{}
	for key, record := range records {
		identity := record.id.name + " " + record.id.version
		found := groups[identity]
		if found == nil {
			found = &group{byKey: map[string][]string{}}
			groups[identity] = found
		}
		found.total++
		if record.id.source.Key == "" {
			found.unknown = append(found.unknown, key)
		} else {
			found.byKey[record.id.source.Key] = append(found.byKey[record.id.source.Key], key)
		}
	}
	for index := range installs {
		install := &installs[index]
		found := groups[install.id.name+" "+install.id.version]
		if found == nil {
			continue
		}
		record, exact := records[install.key]
		recordKey := install.key
		matches, doubt := 0, false
		if install.id.source.Key == "" {
			// Only the record with the same key as written is certainly this PackageId, and any
			// other with the same name and version may be.
			if exact {
				matches = 1
			}
			doubt = found.total > matches
		} else {
			keys := found.byKey[install.id.source.Key]
			matches, doubt = len(keys), len(found.unknown) > 0
			if matches == 1 {
				recordKey = keys[0]
				record = records[recordKey]
			}
		}
		switch {
		case doubt || matches > 1:
			unmatched++
		case matches == 1 && !record.recorded:
			// Cargo wrote this record without knowing how the package was built
			// (InstallInfo::from_v1), so its defaults are not the build settings.
		case matches == 1 && !binsRecorded(*install, record.bins):
			// .crates.toml and this record list different executables, as when a later install of
			// the package saved .crates.toml and not .crates2.json, or a Cargo before 1.41 wrote
			// only .crates.toml or removed an executable and reinstalled another. sync_v1 keeps
			// these details beside .crates.toml's executables, but they may describe an earlier
			// build.
			unmatched++
		case matches == 1 && install.id.source.Prefix == sourceGit &&
			gitCommit(install.key) != gitCommit(recordKey):
			// One PackageId to Cargo, as SourceId::cmp compares no commit, but built from another
			// commit, as when only .crates.toml was saved after a reinstall from git.
			unmatched++
		case matches == 1:
			install.entry.Details = true
			install.entry.Profile, install.entry.Target = record.profile, record.target
			install.entry.Features, install.entry.FeaturesKnown = record.features, record.featuresKnown
			install.entry.AllFeatures = record.allFeatures
			install.entry.NoDefaultFeatures = record.noDefaultFeatures
			if record.dropped {
				dropped++
			}
		}
	}
	return unmatched, dropped
}
