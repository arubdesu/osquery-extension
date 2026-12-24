package ruby_packages

import (
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strings"

	"github.com/macadmins/osquery-extension/pkg/fsscan"
	"github.com/macadmins/osquery-extension/pkg/projectscan"
)

// Installed gems are read from gem directories, each the GEM_HOME layout RubyGems installs into:
// `specifications/` with one gem specification per installed gem, `specifications/default/` with
// the default gems a Ruby ships, and `extensions/<platform>/<extension API version>/<full name>/`
// with the native extensions built for a gem (Gem::BasicSpecification#extensions_dir at v4.1.2).
// The gem directories are found at fixed paths, with a one-level listing where a path component
// is a version that varies, and never by walking a tree:
//
//   - in each home, the user installation directory, `~/.gem/<engine>/<Ruby ABI version>`
//     (Gem.user_dir), or `~/.local/share/gem/...` when `~/.gem` is absent, which is also where
//     chruby points GEM_HOME, with the full Ruby version (chruby.sh at v0.3.9), and the engine
//     folder itself, which is Gem.user_dir for the packaged Ruby of Fedora and CentOS Stream, as
//     they patch it to leave out the ABI version (ruby-2.3.0-ruby_version.patch)
//   - in each home, `~/.ruby-standalone/gems/<engine>/<ABI version>`, the user installation
//     directory of Debian's ruby-standalone (standaloneGemFolder)
//   - in each home, the Rubies a version manager installs, each the prefix of its own default
//     gem directory (Gem.default_dir), `<prefix>/lib/ruby/gems/<ABI version>` for MRI,
//     `<prefix>/lib/ruby/gems/shared` for JRuby and `<prefix>/lib/gems` for TruffleRuby: rbenv's
//     `~/.rbenv/versions/<version>` (libexec/rbenv and rbenv-prefix at v1.3.2), asdf's
//     `~/.asdf/installs/ruby/<version>` (internal/config and internal/installs at v0.20.2),
//     mise's `~/.local/share/mise/installs/ruby/<version>`, or on Windows
//     `~/AppData/Local/mise/installs/ruby/<version>` (crates/mise-util/src/env.rs at
//     v2026.12.9), ruby-install's `~/.rubies/<ruby>-<version>` (ruby-install.sh at v0.10.2),
//     which chruby reads too, and rvm's `~/.rvm/rubies/<ruby>` and gem homes
//     `~/.rvm/gems/<ruby>[@<gemset>]` (scripts/initialize at 1.29.12)
//   - in each recorded project, `vendor/bundle` and `.bundle`, and the BUNDLE_PATH a
//     .bundle/config names inside the project, each with `<engine>/<ABI version>` in it, the layout
//     Bundler installs into (Settings::Path#path and Bundler.ruby_scope at v4.1.2), or a gem
//     directory itself, as Bundler installs with path.system set
//
// A Ruby engine directory is read only for ruby, jruby or truffleruby, and an ABI version one only
// when it starts with three dot-separated numbers, so `~/.gem/specs`, RubyGems' cache of remote
// specifications, is not taken for a gem directory.

// The directories in a gem directory this table reads, which are also the source_file of an
// installed row.
const (
	specDir        = "specifications"
	defaultSpecDir = "specifications/default"
	extensionsDir  = "extensions"
	buildComplete  = "gem.build_complete"
)

// abiDirRe is the name of a Ruby ABI directory in specifications, Gem::ContentAddress's
// RUBY_ABI_PATTERN, where RubyGems 4.1.2 installs a content-addressed gem's specification
// (Gem::SpecificationRecord.specification_dir_for) and reads only the one of the Ruby running
// (SpecificationRecord.dirs_from), which this table cannot tell.
var abiDirRe = regexp.MustCompile(`^[0-9]+\.[0-9]+$`)

// The caps on what one gem directory, and one listing, are read for.
const (
	// maxGemspecs bounds the entries listed in one specifications directory. A Ruby with every
	// gem of a large application installed has a few hundred.
	maxGemspecs = maxEntriesPerFile
	// maxGemspecSize bounds the read of one gem specification. RubyGems writes the cached form,
	// without the file lists, a few kilobytes.
	maxGemspecSize = 1 << 20
	// maxGemDirEntries bounds the directories followed from one listing made to find gem
	// directories, such as a version manager's versions.
	maxGemDirEntries = 256
	// maxListedEntries bounds the entries read in such a listing, before their names are checked:
	// Homebrew's Cellar has a directory for every installed formula, and Ruby's are a few of them.
	maxListedEntries = 4096
	// maxExtensionDirs bounds the platform directories listed in extensions, the API version
	// directories listed in each, and the API version directories of a gem directory in all, so
	// a gem's build marker is looked for in at most that many places.
	maxExtensionDirs = 64
)

// step is one component of the path to gem directories: a fixed relative path, a level whose
// directories are listed and kept when keep accepts the name, or branches, each followed from the
// same directory, so a directory listed before them is listed once.
type step struct {
	fixed    string
	keep     func(name string) bool
	branches [][]step
}

// The listing levels' name rules.
var (
	anyName = func(string) bool { return true }
	// engineNames are the Ruby engines a gem directory is kept under, and engineName accepts one.
	engineNames = []string{"jruby", "ruby", "truffleruby"}
	engineName  = func(name string) bool { return slices.Contains(engineNames, name) }
	// abiVersionRe is a Ruby ABI or full version as a directory name, `3.4.0` or `3.4.5`, or the
	// name RHEL's versioned Ruby has in its place, `ruby4.0` (--with-ruby-version in ruby4.0.spec).
	abiVersionRe   = regexp.MustCompile(`^(?:[0-9]+\.[0-9]+\.[0-9]+[0-9A-Za-z.+_-]*|ruby[0-9]+\.[0-9]+)$`)
	abiVersionName = abiVersionRe.MatchString
	list           = func(keep func(string) bool) step { return step{keep: keep} }
	fixed          = func(path string) step { return step{fixed: filepath.FromSlash(path)} }
	// engineScope is `<engine>/<ABI version>`, Bundler.ruby_scope and Gem.user_dir's last two.
	engineScope = []step{list(engineName), list(abiVersionName)}
	// userScope is `<engine>` itself and `<engine>/<ABI version>`, the forms of Gem.user_dir.
	userScope = []step{list(engineName), {branches: [][]step{nil, {list(abiVersionName)}}}}
	// rubyPrefix is a Ruby's default gem directories below its prefix: MRI's `<ABI version>` and
	// JRuby's `shared` (Gem.default_dir in JRuby's rubygems/defaults/jruby.rb).
	rubyPrefix = []step{fixed("lib/ruby/gems"), list(anyName)}
	// truffleRubyPrefix is TruffleRuby's default gem directory below its prefix, which has no ABI
	// directory (Gem.default_dir in TruffleRuby's rubygems/defaults/truffleruby.rb at vm-25.0.0).
	truffleRubyPrefix = []step{fixed("lib/gems")}
	// managedPrefix is the default gem directories below a version manager's Ruby prefix, of
	// whichever engine it is.
	managedPrefix = step{branches: [][]step{rubyPrefix, truffleRubyPrefix}}
)

// hostOS is the platform whose home layout homeRoots follows, a variable so tests can follow
// another's.
var hostOS = runtime.GOOS

// userGemFolders are the folders in a home with the user installation directories.
var userGemFolders = []string{filepath.FromSlash(".gem"), filepath.FromSlash(".local/share/gem")}

// standaloneGemFolder is the folder in a home with the user installation directories of Debian's
// ruby-standalone, `<engine>/<ABI version>` alone (Gem.user_dir in debian_ruby_standalone.rb from
// 0.5+deb8u1, and in rubygems-integration's operating_system.rb from 1.17). Root's gems go to
// /var/lib/gems (Gem.default_dir there), a system directory.
var standaloneGemFolder = filepath.FromSlash(".ruby-standalone/gems")

// homeFolders are the fixed folders of a home that homeRoots list to find gem directories, relative
// to it: each root's first folder, and each engine's folder in userGemFolders and
// standaloneGemFolder. installedHomeRows alone reports the gems in an engine's folder and a finding
// about any of them, so none of them is read as a project. Any other gem directory, and a folder
// below a version directory, has a version in its path, so it is not fixed and not among them.
func homeFolders() []string {
	var folders []string
	for _, root := range homeRoots() {
		folders = append(folders, root[0].fixed)
	}
	for _, folder := range append(slices.Clone(userGemFolders), standaloneGemFolder) {
		for _, engine := range engineNames {
			folders = append(folders, filepath.Join(folder, engine))
		}
	}
	return folders
}

// homeRoots are the paths to gem directories in each home, each starting with a fixed folder.
func homeRoots() [][]step {
	under := func(steps ...[]step) []step {
		var out []step
		for _, part := range steps {
			out = append(out, part...)
		}
		return out
	}
	var roots [][]step
	for _, folder := range userGemFolders {
		roots = append(roots, under([]step{fixed(folder)}, userScope))
	}
	roots = append(roots, under([]step{fixed(standaloneGemFolder)}, engineScope))
	// The ruby snap sets GEM_HOME to ~/.gem, a gem directory itself (snapcraft.yaml in
	// ruby/snap.ruby).
	roots = append(roots, []step{fixed(".gem")})
	roots = append(roots, [][]step{
		{fixed(".rbenv/versions"), list(anyName), managedPrefix},
		{fixed(".asdf/installs/ruby"), list(anyName), managedPrefix},
		{fixed(".local/share/mise/installs/ruby"), list(anyName), managedPrefix},
		{fixed(".rubies"), list(anyName), managedPrefix},
		{fixed(".rvm/rubies"), list(anyName), managedPrefix},
		{fixed(".rvm/gems"), list(anyName)},
	}...)
	if hostOS == "windows" {
		// mise's data directory on Windows is in Local AppData (XDG_DATA_HOME in
		// crates/mise-util/src/env.rs at v2026.12.9), read at its place in the profile.
		roots = append(roots, []step{fixed("AppData/Local/mise/installs/ruby"), list(anyName), managedPrefix})
	}
	return roots
}

// gemReader reads below one base directory, a home or a system directory, as one owner.
type gemReader struct {
	base, owner string
	// read reads the file at rel below base.
	read func(rel string) ([]byte, error)
	// cont reports whether the budget allows another read.
	cont func() bool
	// reportLinks makes a symbolic link in a listed directory a finding. A system directory's,
	// such as Ruby.framework's Current, is the layout its vendor ships.
	reportLinks bool
	// extensionDirs are directories below base, outside the gem directory, that have a
	// `<full name>` directory for each gem with extensions built there, looked in as the gem
	// directory's own `extensions/<platform>/<API version>` directories are. Only a system
	// directory's reader has any.
	extensionDirs []string
	// storage, when set, is checked before each directory is listed or read as a gem directory:
	// read is false for one that is absent, or stored where this scan does not read, which
	// finding then reports.
	storage func(rel string) (read bool, finding *projectscan.Warning)
	// checked keeps the storage result of each directory probe checks, so a directory reached
	// twice is probed once and its refusal reported once. A gem directory's reader drops a
	// refusal of an extensions directory when no gem needs its build marker, so that refusal is
	// kept as not yet reported, and a later probe of the same directory, such as a BUNDLE_PATH
	// naming it, gives it again. A gem's own extension directory is not kept, as there is one for
	// each gem in each API version directory.
	checked map[string]*probeResult
}

// probeResult is the storage result of one directory, and whether its finding was reported.
type probeResult struct {
	read     bool
	finding  *projectscan.Warning
	reported bool
}

// storageCheck is a gemReader's storage for a home: gemDirStorage.
func storageCheck(home string, homeStorage fsscan.ErrClass) func(string) (bool,
	*projectscan.Warning) {
	return func(rel string) (bool, *projectscan.Warning) {
		return gemDirStorage(home, rel, homeStorage)
	}
}

// homeReader reads below a home with the scan's refusals.
func homeReader(home, owner string, cont func() bool) gemReader {
	return gemReader{base: home, owner: owner, cont: cont, reportLinks: true,
		checked: map[string]*probeResult{},
		read: func(rel string) ([]byte, error) {
			return fsscan.ReadProjectFile(home, filepath.Dir(rel), filepath.Base(rel),
				seams.ReadOpts(maxGemspecSize, owner))
		}}
}

// probe checks where a directory is stored before it is listed, when the reader checks storage,
// and then the budget again, whatever the check found, as the probe is a read of its own. read is
// false for a directory not to be listed, with finding set when it is not simply absent and was
// not reported before, and stopped reports that the budget ran out, with finding kept. The caller
// reports the finding, so it is marked reported.
func (reader gemReader) probe(dir string) (read bool, finding *projectscan.Warning, stopped bool) {
	reported := reader.reported(dir)
	read, finding, stopped = reader.probeKept(dir, true)
	if reported {
		finding = nil
	}
	reader.markReported(dir)
	return read, finding, stopped
}

// probeExtensions is probe for an extensions directory, whose finding the caller drops when no
// gem needs a build marker, so finding is given whether or not it was reported, as a refused
// directory is not an absent one, and it is marked reported only when the caller reports it.
func (reader gemReader) probeExtensions(dir string) (read bool, finding *projectscan.Warning,
	stopped bool) {
	return reader.probeKept(dir, true)
}

// probeUnkept is probe without the result kept, for a directory that is probed once for each
// gem, so what the reader keeps does not grow with the gems. Its finding is reported each time.
func (reader gemReader) probeUnkept(dir string) (read bool, finding *projectscan.Warning,
	stopped bool) {
	return reader.probeKept(dir, false)
}

// probeKept is the probe, with the result kept in checked when keep is set and the kept result
// given for a directory probed before.
func (reader gemReader) probeKept(dir string, keep bool) (read bool, finding *projectscan.Warning,
	stopped bool) {
	if reader.storage == nil {
		return true, nil, false
	}
	if kept := reader.checked[dir]; keep && kept != nil {
		read, finding = kept.read, kept.finding
	} else {
		read, finding = reader.storage(dir)
		if keep && reader.checked != nil {
			reader.checked[dir] = &probeResult{read: read, finding: finding}
		}
	}
	if !reader.cont() {
		return false, finding, true
	}
	return read, finding, false
}

// reported reports whether the finding of a kept directory was reported.
func (reader gemReader) reported(dir string) bool {
	kept := reader.checked[dir]
	return kept != nil && kept.reported
}

// markReported records that the finding of a kept directory was reported, so a later probe of it
// does not report it again.
func (reader gemReader) markReported(dir string) {
	if kept := reader.checked[dir]; kept != nil {
		kept.reported = true
	}
}

// dirFinding is a finding about a directory listed to find gem directories, relative to the base.
type dirFinding struct {
	rel     string
	warning projectscan.Warning
}

// gemDirs follows steps from rel and returns the gem directories it reaches, relative to the base,
// and the findings about the directories it listed. stopped reports that the budget ran out.
func gemDirs(reader gemReader, rel string, steps []step) (dirs []string, findings []dirFinding,
	stopped bool) {
	if len(steps) == 0 {
		return []string{rel}, nil, false
	}
	if steps[0].branches != nil {
		for _, branch := range steps[0].branches {
			found, more, halted := gemDirs(reader, rel, append(slices.Clip(branch), steps[1:]...))
			dirs, findings = append(dirs, found...), append(findings, more...)
			if halted {
				return dirs, findings, true
			}
		}
		return dirs, findings, false
	}
	if steps[0].keep == nil {
		return gemDirs(reader, filepath.Join(rel, steps[0].fixed), steps[1:])
	}
	if !reader.cont() {
		return nil, nil, true
	}
	read, finding, halted := reader.probe(rel)
	if finding != nil {
		findings = append(findings, dirFinding{rel, *finding})
	}
	if halted || !read {
		return nil, findings, halted
	}
	names, linkNames, truncated, err := listEntries(reader.base, rel, maxListedEntries)
	if err != nil {
		if fsscan.ClassifyError(err) == fsscan.ClassNotRegular {
			// A regular file where a directory is looked for holds no gem directory.
			return nil, findings, false
		}
		return nil, append(findings, dirFinding{rel, dirFailure(err)}), false
	}
	// A link counts only when a directory with its name would be read, so a .bundle/config link,
	// which readBundleConfig follows, is not counted when .bundle is listed for `<engine>`.
	links := 0
	for _, name := range linkNames {
		if steps[0].keep(name) {
			links++
		}
	}
	if links > 0 && reader.reportLinks {
		findings = append(findings, dirFinding{rel, projectscan.Warning{Code: warnGemDirLinkRefused,
			Count: links}})
	}
	names = slices.DeleteFunc(names, func(name string) bool { return !steps[0].keep(name) })
	// One listing can reach both caps, and each is a finding with its own limit.
	if truncated {
		findings = append(findings, dirFinding{rel, projectscan.Warning{Code: warnEntriesTruncated,
			Limit: maxListedEntries}})
	}
	if len(names) > maxGemDirEntries {
		names = names[:maxGemDirEntries]
		findings = append(findings, dirFinding{rel, projectscan.Warning{Code: warnEntriesTruncated,
			Limit: maxGemDirEntries}})
	}
	for _, name := range names {
		found, more, halted := gemDirs(reader, filepath.Join(rel, name), steps[1:])
		dirs, findings = append(dirs, found...), append(findings, more...)
		if halted {
			return dirs, findings, true
		}
	}
	return dirs, findings, false
}

// gemItem is one row read from a gem directory: an installed gem or a finding, with the
// directory below the gem directory it is about as source.
type gemItem struct {
	source   string
	entry    lockEntry
	warning  projectscan.Warning
	complete bool
}

// readGemDir lists the gems the stub lines of a gem directory's specifications and default
// specifications give, rel being relative to the reader's base. A gem specification RubyGems
// would run, or raises an error reading, is counted, and one with a value this table does not
// report is counted in entries_dropped. Each source's gems are complete when it has no finding
// and the budget did not stop the directory: a stop leaves the directory partly read, so none of
// its gems is complete.
func readGemDir(reader gemReader, rel string) (items []gemItem, stopped bool) {
	extensionDirs, extensionsFinding, extensionsRefused, halted := builtExtensionDirs(reader, rel)
	// A refusal of an extensions directory another path reached and reported is not reported
	// again, and the gems whose extension_built it leaves NULL are still incomplete.
	extensionsReported := extensionsRefused != "" && reader.reported(extensionsRefused)
	if halted {
		if extensionsFinding != nil && !extensionsReported {
			// A refusal the stop came with is reported once, about specifications, whose gems'
			// extension_built it is about.
			reader.markReported(extensionsRefused)
			return []gemItem{{source: specDir, warning: *extensionsFinding}}, true
		}
		return nil, true
	}
	// built keeps each full name's extension_built, so gem specifications sharing a full name,
	// which share its extension directories, read the same value, and a refusal there is
	// reported once.
	built := map[string]string{}
	for _, source := range []string{specDir, defaultSpecDir} {
		if !reader.cont() {
			return incomplete(items), true
		}
		dir := filepath.Join(rel, filepath.FromSlash(source))
		var findings []projectscan.Warning
		listed, finding, halted := reader.probe(dir)
		if halted {
			if finding != nil {
				items = append(items, gemItem{source: source, warning: *finding})
			}
			return incomplete(items), true
		}
		if !listed && source == specDir {
			// specifications/default is inside specifications, so when specifications is not
			// listed, as absent, or refused whether or not its refusal was reported before,
			// specifications/default is not probed, which would open a path in the refused
			// directory, and the finding about specifications covers it.
			if finding != nil {
				items = append(items, gemItem{source: source, warning: *finding})
			}
			return items, false
		}
		if finding != nil {
			findings = append(findings, *finding)
		}
		var names []string
		var truncated bool
		var err error
		if listed {
			names, truncated, err = listNames(reader.base, dir, maxGemspecs)
			if fsscan.ClassifyError(err) == fsscan.ClassNotRegular {
				// A regular file where the directory is looked for holds no gem specification,
				// as Dir.glob finds none below it. A home's or project's probe already skips one,
				// and a system gem directory's reader has none.
				err = nil
			}
		}
		if err != nil {
			if source == specDir {
				// specifications/default is inside the directory that could not be listed, so it
				// is not opened, and the finding about specifications covers it.
				return append(items, gemItem{source: source, warning: dirFailure(err)}), false
			}
			findings = append(findings, dirFailure(err))
		}
		if truncated {
			findings = append(findings, projectscan.Warning{Code: warnEntriesTruncated,
				Limit: maxGemspecs})
		}
		var entries []lockEntry
		missing, malformed, dropped, abiScoped := 0, 0, 0, 0
		// withheld is set when a gem's extension_built is not reported because the extensions
		// directory was not listed in full.
		withheld := false
		var abiNames []string
		for _, name := range names {
			if source == specDir && abiDirRe.MatchString(name) {
				abiNames = append(abiNames, name)
				continue
			}
			// Gem::Util.glob_files_in_dir("*.gemspec"), which matches no name starting with a dot.
			if !strings.HasSuffix(name, ".gemspec") || strings.HasPrefix(name, ".") {
				continue
			}
			if !reader.cont() {
				stopped = true
				break
			}
			data, err := reader.read(filepath.Join(dir, name))
			if err != nil {
				if fsscan.ClassifyError(err) != fsscan.ClassAbsent {
					findings = append(findings, fileFailure(err))
				}
				continue
			}
			stub, outcome := readStub(data)
			switch outcome {
			case stubMissing:
				missing++
				continue
			case stubMalformed:
				malformed++
				continue
			}
			entry, fullName, drop := installedEntry(stub)
			if drop {
				dropped++
				continue
			}
			// Gem::StubSpecification#extensions is the stub line of extensions split at NUL.
			entry.HasExtensions = checksumNo
			if stub.extensions {
				entry.HasExtensions = checksumYes
			}
			// RubyGems checks a default gem's extensions as built with its Ruby
			// (BasicSpecification#missing_extensions? returns false for one).
			if source == specDir && stub.extensions {
				if extensionsFinding != nil {
					withheld = true
				} else if value, done := built[fullName]; done {
					entry.ExtensionBuilt = value
				} else {
					var more []projectscan.Warning
					entry.ExtensionBuilt, more, stopped = extensionBuilt(reader, extensionDirs,
						fullName)
					findings = append(findings, more...)
					if !stopped {
						built[fullName] = entry.ExtensionBuilt
					}
				}
			}
			entries = append(entries, entry)
			if stopped {
				break
			}
		}
		if withheld && !extensionsReported {
			findings = append(findings, *extensionsFinding)
			reader.markReported(extensionsRefused)
		}
		if len(abiNames) > 0 && !stopped {
			abiScoped, stopped = abiDirCount(reader, dir, abiNames)
		} else {
			abiScoped = len(abiNames)
		}
		for _, counted := range []struct {
			code  warnCode
			count int
		}{{warnGemspecStubMissing, missing}, {warnGemspecStubMalformed, malformed},
			{warnEntriesDropped, dropped}, {warnGemABISpecsUnread, abiScoped}} {
			if counted.count > 0 {
				findings = append(findings, projectscan.Warning{Code: counted.code, Count: counted.count})
			}
		}
		findings = mergeFindings(findings)
		for _, entry := range entries {
			items = append(items, gemItem{source: source, entry: entry,
				complete: len(findings) == 0 && !stopped && !withheld})
		}
		for _, finding := range findings {
			items = append(items, gemItem{source: source, warning: finding})
		}
		if stopped {
			return incomplete(items), true
		}
	}
	return items, false
}

// abiDirCount counts the Ruby ABI directories in specifications, dir, once its first listing
// found names, names, that may be one: a directory, or a symbolic link, which is not followed
// and may stand for one. A regular file with such a name holds no gem specification, as Dir.glob
// finds none below it. specifications is listed again, with the budget checked first, for the
// name and type of each entry together, and every directory or link in that listing named like a
// Ruby ABI directory is counted, whether or not the first listing had it, so one renamed between
// the listings is still counted and a name gone since the first is not. When the listing fails or
// is past its cap, every name is counted. stopped reports that the budget ran out.
func abiDirCount(reader gemReader, dir string, names []string) (count int, stopped bool) {
	if !reader.cont() {
		return len(names), true
	}
	dirs, links, truncated, err := listEntries(reader.base, dir, maxGemspecs)
	if err != nil || truncated {
		return len(names), false
	}
	for _, name := range append(dirs, links...) {
		if abiDirRe.MatchString(name) {
			count++
		}
	}
	return count, false
}

// incomplete marks the items of a gem directory incomplete.
func incomplete(items []gemItem) []gemItem {
	for index := range items {
		items[index].complete = false
	}
	return items
}

// builtExtensionDirs lists a gem directory's `extensions/<platform>/<API version>` directories,
// relative to the base, at most maxExtensionDirs in all, and then those of the reader's
// extensionDirs that are there, with the budget checked before each listing or open. finding is set when a listing failed, held a symbolic link, which is not followed, or
// was past a cap, so a gem's build marker cannot be looked for in every one, with refused the
// directory when finding is its storage result. stopped reports that the budget ran out. The
// caller drops finding when no gem needs a build marker, so it marks refused reported only when it
// reports finding, and a later probe of the same directory, such as a BUNDLE_PATH naming it,
// reports the refusal otherwise.
func builtExtensionDirs(reader gemReader, rel string) (dirs []string, finding *projectscan.Warning,
	refused string, stopped bool) {
	root := filepath.Join(rel, extensionsDir)
	// list lists one level, and returns false with finding set when it is not listed in full.
	list := func(dir string) ([]string, bool) {
		read, storage, halted := reader.probeExtensions(dir)
		if storage != nil {
			refused = dir
		}
		if halted {
			stopped, finding = true, storage
			return nil, false
		}
		if storage != nil {
			finding = storage
			return nil, false
		}
		if !read {
			// An absent directory holds no build marker.
			return nil, true
		}
		names, links, truncated, err := listEntries(reader.base, dir, maxExtensionDirs)
		switch {
		case fsscan.ClassifyError(err) == fsscan.ClassNotRegular:
			// A regular file where the directory is looked for holds no build marker, as
			// File.exist? finds none below it. A home's or project's probe already skips one,
			// and a system gem directory's reader has none.
			return nil, true
		case err != nil:
			failure := dirFailure(err)
			finding = &failure
		case len(links) > 0:
			finding = &projectscan.Warning{Code: warnGemDirLinkRefused, Count: len(links)}
		case truncated:
			finding = &projectscan.Warning{Code: warnEntriesTruncated, Limit: maxExtensionDirs}
		}
		return names, finding == nil
	}
	if !reader.cont() {
		return nil, nil, "", true
	}
	// A gem directory no extension was ever built in has no extensions directory, which
	// ListSubdirNames lists as empty.
	platforms, ok := list(root)
	if stopped {
		return nil, finding, refused, true
	}
	if !ok {
		return nil, finding, refused, false
	}
	for _, platform := range platforms {
		if !reader.cont() {
			return nil, nil, "", true
		}
		versions, ok := list(filepath.Join(root, platform))
		if stopped {
			return nil, finding, refused, true
		}
		if !ok {
			return nil, finding, refused, false
		}
		for _, version := range versions {
			if len(dirs) == maxExtensionDirs {
				return nil, &projectscan.Warning{Code: warnEntriesTruncated, Limit: maxExtensionDirs}, "", false
			}
			if !reader.cont() {
				return nil, nil, "", true
			}
			// Each API version directory is probed too, as build markers are opened inside it.
			dir := filepath.Join(root, platform, version)
			read, storage, halted := reader.probeExtensions(dir)
			if storage != nil {
				refused = dir
			}
			if halted {
				return nil, storage, refused, true
			}
			if storage != nil {
				return nil, storage, refused, false
			}
			if read {
				dirs = append(dirs, dir)
			}
		}
	}
	for _, dir := range reader.extensionDirs {
		if !reader.cont() {
			return nil, nil, "", true
		}
		info, err := dirIdentity(reader.base, dir)
		switch {
		case err == nil && info.IsDir():
			another, failure, halted := builtForAnother(reader, rel, dir)
			if halted {
				return nil, nil, "", true
			}
			if failure != nil {
				return nil, failure, "", false
			}
			if !another {
				dirs = append(dirs, dir)
			}
		case err == nil, fsscan.ClassifyError(err) == fsscan.ClassAbsent, fsscan.IsNotDirectory(err):
		default:
			failure := dirFailure(err)
			return nil, &failure, "", false
		}
	}
	return dirs, nil, "", false
}

// builtForAnother reports whether an extension directory outside the gem directory rel has the
// extensions of another gem directory: one of extensionDirOwners is there and rel is none of them.
// finding is the first failure to look for one, set when no other is there, so which gems dir is
// for is not known, and stopped reports that the budget ran out.
func builtForAnother(reader gemReader, rel, dir string) (another bool, finding *projectscan.Warning,
	stopped bool) {
	owners := extensionDirOwners[filepath.ToSlash(dir)]
	if slices.Contains(owners, filepath.ToSlash(rel)) {
		return false, nil, false
	}
	for _, owner := range owners {
		if !reader.cont() {
			return false, nil, true
		}
		info, err := dirIdentity(reader.base, filepath.FromSlash(owner))
		switch {
		case err == nil && info.IsDir():
			return true, nil, false
		case err == nil, fsscan.ClassifyError(err) == fsscan.ClassAbsent, fsscan.IsNotDirectory(err):
		default:
			if finding == nil {
				failure := dirFailure(err)
				finding = &failure
			}
		}
	}
	return false, finding, false
}

// extensionBuilt looks for a gem's build marker in each extension directory, with the budget
// checked before each look. The gem's own directory there, `<full name>`, is probed for where it
// is stored before the marker in it is opened, as every other directory the scan reads in is, so
// an open never waits on a mount there, and one refused is a look that could not be made. That
// probe is not kept, and the caller keeps each full name's result instead. RubyGems looks only in
// the directory of the platform and API version of the Ruby running, which this table does not
// pick, so the value is reported only where every directory agrees. It is checksumYes when each
// `<full name>` directory there has the marker, and checksumNo when none has it, or there is no
// `<full name>` directory. It is empty, with a values_dropped finding, when some have it and some
// do not. It is empty, with that finding, when one could not be looked for, as a directory stored
// where this scan does not read, a symbolic link this scan does not follow, which RubyGems'
// File.exist? follows, or an entry that could not be opened, whether or not another has the
// marker, and empty with stopped set when the budget ran out before every one was looked in, with
// the values_dropped finding kept when the directories looked in already disagree, also beside a
// refusal found by the probe the budget ran out at, which is then the first of two findings.
func extensionBuilt(reader gemReader, dirs []string, fullName string) (built string,
	findings []projectscan.Warning, stopped bool) {
	marked, unmarked := false, false
	disagreement := func() []projectscan.Warning {
		if marked && unmarked {
			return []projectscan.Warning{{Code: warnValuesDropped, Count: 1}}
		}
		return nil
	}
	for _, dir := range dirs {
		if !reader.cont() {
			return "", disagreement(), true
		}
		gemExtensionDir := filepath.Join(dir, fullName)
		read, refused, halted := fullNameDir(reader, gemExtensionDir)
		if refused != nil && halted {
			return "", append([]projectscan.Warning{*refused}, disagreement()...), true
		}
		if refused != nil {
			return "", []projectscan.Warning{*refused}, false
		}
		if halted {
			return "", disagreement(), true
		}
		if !read {
			// The gem was not built for this platform and API version.
			continue
		}
		there, err := entryAt(reader.base, filepath.Join(gemExtensionDir, buildComplete))
		if err != nil {
			return "", []projectscan.Warning{fileFailure(err)}, false
		}
		if there {
			marked = true
		} else {
			unmarked = true
		}
	}
	switch {
	case marked && unmarked:
		return "", disagreement(), false
	case marked:
		return checksumYes, nil, false
	}
	return checksumNo, nil, false
}

// fullNameDir is the probe of a gem's `<full name>` directory below an extension directory, with
// read false when it is absent or not a directory, as the gem was not built there. A reader that
// checks storage probes it, and a system reader, which checks none, opens it with the scan's
// refusal of symbolic links, so an absent one is not taken for one without the marker, and one
// that is a symbolic link is a finding, as a refused directory is. The budget is checked after
// the open, as after a probe.
func fullNameDir(reader gemReader, rel string) (read bool, finding *projectscan.Warning,
	stopped bool) {
	if reader.storage != nil {
		return reader.probeUnkept(rel)
	}
	info, err := dirIdentity(reader.base, rel)
	switch {
	case err == nil:
		read = info.IsDir()
	case fsscan.ClassifyError(err) == fsscan.ClassAbsent, fsscan.IsNotDirectory(err):
	default:
		failure := dirFailure(err)
		finding = &failure
	}
	if !reader.cont() {
		return false, finding, true
	}
	return read, finding, false
}

// entryAt reports whether rel below base is there, opened with the scan's refusal of symbolic
// links, as File.exist? reports it for any entry. err is set when whether it is there is not
// known: a symbolic link on the way, which is not followed, or an open or stat that failed for
// another reason than absence.
func entryAt(base, rel string) (there bool, err error) {
	file, err := fsscan.OpenBeneath(base, rel)
	if err != nil {
		if fsscan.ClassifyError(err) == fsscan.ClassAbsent || fsscan.IsNotDirectory(err) {
			return false, nil
		}
		return false, err
	}
	defer func() { _ = file.Close() }()
	if _, err := file.Stat(); err != nil {
		return false, err
	}
	return true, nil
}

// dirIdentity returns what os.SameFile compares for the directory at rel below base, opened with
// the scan's refusal of symbolic links. err is set when it could not be opened, and readGemDir
// then reports why. A variable so tests can see what is opened.
var dirIdentity = func(base, rel string) (os.FileInfo, error) {
	dir, err := fsscan.OpenBeneath(base, rel)
	if err != nil {
		return nil, err
	}
	defer func() { _ = dir.Close() }()
	return dir.Stat()
}

// dirFailure is the finding for a directory the scan could not list: a symbolic link it does not
// follow, one a cloud provider stores, or a failure as a source file reports it.
func dirFailure(err error) projectscan.Warning {
	switch fsscan.ClassifyError(err) {
	case fsscan.ClassRefusedPath:
		return projectscan.Warning{Code: warnGemDirLinkRefused, Count: 1}
	case fsscan.ClassCloudPlaceholder:
		return projectscan.Warning{Code: projectscan.WarnSourceCloudPlaceholder}
	}
	if failure, report := projectscan.ReadFailure(err, 0); report {
		return failure
	}
	return projectscan.Warning{Code: projectscan.WarnSourceUnreadable}
}

// fileFailure is the finding for a gem specification the scan could not read.
func fileFailure(err error) projectscan.Warning {
	switch fsscan.ClassifyError(err) {
	case fsscan.ClassRefusedPath:
		return projectscan.Warning{Code: projectscan.WarnSourceLinkRefused}
	case fsscan.ClassCloudPlaceholder:
		return projectscan.Warning{Code: projectscan.WarnSourceCloudPlaceholder}
	}
	if failure, report := projectscan.ReadFailure(err, maxGemspecSize); report {
		return failure
	}
	return projectscan.Warning{Code: projectscan.WarnSourceUnreadable}
}

// mergeFindings keeps one of each finding, in order, with Count the number of times it occurred
// when it has no count of its own.
func mergeFindings(findings []projectscan.Warning) []projectscan.Warning {
	var merged []projectscan.Warning
	seen := make(map[projectscan.Warning]int, len(findings))
	for _, finding := range findings {
		if index, repeated := seen[finding]; repeated {
			if merged[index].Count == 0 {
				merged[index].Count = 1
			}
			merged[index].Count++
			continue
		}
		seen[finding] = len(merged)
		merged = append(merged, finding)
	}
	return merged
}

// gemDirStorage reports whether a gem directory in a home can be read: one stored where the home
// is, or on this disk. A missing one is skipped, and one stored elsewhere, a symbolic link or one
// that cannot be opened is a finding.
func gemDirStorage(home, rel string, homeStorage fsscan.ErrClass) (read bool,
	finding *projectscan.Warning) {
	if seams.UnderCloudStorage(rel) {
		return false, &projectscan.Warning{Code: projectscan.WarnSourceCloudPlaceholder}
	}
	probe := seams.ProbeProject(home, rel)
	switch storage := fsscan.ClassifyError(probe); {
	case storage == fsscan.ClassNone, storage == homeStorage:
		return true, nil
	case storage == fsscan.ClassAbsent, fsscan.IsNotDirectory(probe):
		return false, nil
	default:
		failure := dirFailure(probe)
		return false, &failure
	}
}

// installedHomeRows lists the installed gems of the gem directories in a home, with the gem
// directory as project_path, which a project_path constraint can name. A directory listed to
// find gem directories that has a finding is a row with that directory as project_path.
func installedHomeRows(scope projectscan.HomeScope) []row {
	reader := homeReader(scope.Home, scope.Owner, scope.Continue)
	reader.storage = storageCheck(scope.Home, scope.Storage)
	var rows []row
	var count collected
	seen := map[string]bool{}
	for _, root := range homeRoots() {
		dirs, findings, stopped := gemDirs(reader, ".", root)
		for _, finding := range findings {
			if abs := filepath.Join(scope.Home, finding.rel); scope.Wanted(abs) {
				rows = append(rows, row{ProjectPath: abs, Entry: lockEntry{GemDir: abs, Installed: true},
					Warning: finding.warning})
			}
		}
		for _, dir := range dirs {
			abs := filepath.Join(scope.Home, dir)
			if seen[dir] || !scope.Wanted(abs) {
				continue
			}
			seen[dir] = true
			if count.full() || !scope.Continue() {
				return rows
			}
			read, finding, halted := reader.probe(dir)
			if finding != nil {
				rows = append(rows, row{ProjectPath: abs, Entry: lockEntry{GemDir: abs, Installed: true},
					Warning: *finding})
			}
			if halted {
				return rows
			}
			if !read {
				continue
			}
			items, halted := readGemDir(reader, dir)
			gems := gemRows(items, abs, abs)
			count.add(gems)
			rows = append(rows, gems...)
			// Past a cap, no other gem directory is read, so no other root or base is probed or
			// listed to find one.
			if halted || count.full() {
				return rows
			}
		}
		if stopped {
			return rows
		}
	}
	return rows
}

// collectCaps are the listed rows, and their bytes, past which a home's or a project's gem
// directories are no longer read: the query's caps, which the scan applies only after HomeRows or
// ProjectRows returns. Rows past them are never reported, so reading no further bounds what the
// read keeps, and the scan still finds the cap reached and reports it. A variable so tests can
// lower it.
var collectCaps = projectscan.Limits{Rows: maxRows, Bytes: maxOutputBytes}

// rowFloor is the fewest bytes a published row takes before its values (projectscan.RowBytes):
// two braces, a comma between columns, and each column's quoted name, colon and quotes.
var rowFloor = func() int {
	columns := RubyPackagesColumns()
	total := 2 + len(columns) - 1
	for _, column := range columns {
		total += len(column.Name) + 5
	}
	return total
}()

// collected counts the listed rows read so far and a lower bound on the bytes they publish as.
type collected struct{ rows, bytes int }

// add counts the listed rows of rows. The name, version and platform are counted, as they are
// published unchanged, and the paths are not, as publishing can shorten them.
func (count *collected) add(rows []row) {
	for _, r := range rows {
		if r.Entry.Listed() {
			count.rows++
			count.bytes += rowFloor + len(r.Entry.Name) + len(r.Entry.Version) + len(r.Entry.Platform)
		}
	}
}

// full reports whether the rows read are past either cap, so no more need be read.
func (count collected) full() bool {
	return count.rows > collectCaps.Rows || count.bytes > collectCaps.Bytes
}

// gemRows turns a gem directory's items into rows with the given project_path.
func gemRows(items []gemItem, projectPath, gemDir string) []row {
	rows := make([]row, 0, len(items))
	for _, item := range items {
		entry := item.entry
		entry.GemDir, entry.Installed, entry.SourceFile = gemDir, true, item.source
		rows = append(rows, row{ProjectPath: projectPath, SourceFile: item.source, Entry: entry,
			Warning: item.warning, ScanComplete: item.complete})
	}
	return rows
}

// projectBases are the directories below a project root Bundler installs into by default:
// vendor/bundle, the deployment path, and .bundle, the path Bundler 5 defaults to.
var projectBases = []string{filepath.FromSlash("vendor/bundle"), ".bundle"}

// installedProjectRows lists the installed gems of the gem directories in a recorded project:
// in each of projectBases and the BUNDLE_PATH its .bundle/config names, the directory itself when
// it is a gem directory and each `<engine>/<ABI version>` in it. A BUNDLE_PATH outside the project
// is not read, and a ruby_bundle_path_outside_project row about .bundle/config reports it, as a
// ruby_bundle_config_unread row reports a .bundle/config not in the forms this table reads, and a
// finding about the file one that is there and not read.
func installedProjectRows(scope projectscan.ProjectScope) []row {
	project := scope.Project
	reader := homeReader(scope.Home, scope.Owner, scope.Continue)
	reader.storage = storageCheck(scope.Home, scope.Storage)
	var rows []row
	bases := append([]string(nil), projectBases...)
	// .bundle/config is read only once its directory is known to be stored where the project
	// is, so a read never waits on a refused mount, and the budget is checked before the probe
	// and before the read, as before every other read. A refusal is reported here, once, as for
	// any directory this scan does not read, and the base loop below finds it already probed.
	if !scope.Continue() {
		return rows
	}
	configDir := filepath.Join(project.Rel, filepath.Dir(filepath.FromSlash(bundleConfigFile)))
	read, finding, halted := reader.probe(configDir)
	if finding != nil {
		rows = append(rows, row{Entry: lockEntry{GemDir: filepath.Join(scope.Home, configDir),
			Installed: true}, Warning: *finding})
	}
	if halted {
		return rows
	}
	var bundlePath string
	if read {
		if !scope.Continue() {
			return rows
		}
		data, present, failure, halted := readBundleConfig(scope)
		if halted {
			return rows
		}
		if failure != nil {
			rows = append(rows, row{SourceFile: bundleConfigFile, Warning: *failure})
		}
		if present {
			var unread bool
			if bundlePath, unread = parseBundleConfig(data); unread {
				rows = append(rows, row{SourceFile: bundleConfigFile,
					Warning: projectscan.Warning{Code: warnBundleConfigUnread}})
			}
		}
	}
	if bundlePath != "" {
		if rel, inside := bundlePathIn(project.Abs, expandHome(bundlePath, scope.Home)); inside {
			if !slices.Contains(bases, rel) {
				bases = append(bases, rel)
			}
		} else {
			rows = append(rows, row{SourceFile: bundleConfigFile,
				Warning: projectscan.Warning{Code: warnBundlePathOutside}})
		}
	}
	var count collected
	seen := map[string]bool{}
	// opened are the gem directories read, by identity, so one named twice in different
	// spellings, such as Vendor/Bundle and vendor/bundle on a volume that ignores case, is read
	// once. listed are the bases listed, by identity, kept apart from the gem directories, so a
	// base that is a gem directory another base's listing read, such as a BUNDLE_PATH of
	// vendor/bundle/ruby/3.4.0, is still listed for the `<engine>/<ABI version>` Bundler installs
	// into below it.
	var opened, listed []os.FileInfo
	listedRel := map[string]bool{}
	for _, base := range bases {
		baseRel := filepath.Join(project.Rel, base)
		if listedRel[baseRel] {
			continue
		}
		listedRel[baseRel] = true
		var dirs []string
		var findings []dirFinding
		var stopped bool
		if baseRel != "." {
			// A base already listed, named in another spelling, is skipped before it is listed
			// again, so its listings and their findings are not repeated.
			if !scope.Continue() {
				return rows
			}
			read, finding, halted := reader.probe(baseRel)
			if finding != nil {
				rows = append(rows, row{Entry: lockEntry{GemDir: filepath.Join(scope.Home, baseRel),
					Installed: true}, Warning: *finding})
			}
			if halted {
				return rows
			}
			if !read {
				continue
			}
			if info, err := dirIdentity(scope.Home, baseRel); err == nil {
				if slices.ContainsFunc(listed, func(other os.FileInfo) bool { return os.SameFile(info, other) }) {
					continue
				}
				listed = append(listed, info)
			}
			dirs, findings, stopped = gemDirs(reader, baseRel, engineScope)
		} else {
			// The home itself, recorded as a project with a BUNDLE_PATH of its root, which
			// OpenBeneath does not list, so the engine directories are looked for by name.
			for _, engine := range engineNames {
				found, more, halted := gemDirs(reader, engine, engineScope[1:])
				dirs, findings = append(dirs, found...), append(findings, more...)
				if stopped = halted; stopped {
					break
				}
			}
		}
		for _, finding := range findings {
			abs := filepath.Join(scope.Home, finding.rel)
			rows = append(rows, row{Entry: lockEntry{GemDir: abs, Installed: true},
				Warning: finding.warning})
		}
		for _, dir := range append([]string{baseRel}, dirs...) {
			if seen[dir] {
				continue
			}
			seen[dir] = true
			if count.full() || !scope.Continue() {
				return rows
			}
			abs := filepath.Join(scope.Home, dir)
			read, finding, halted := reader.probe(dir)
			if finding != nil {
				rows = append(rows, row{Entry: lockEntry{GemDir: abs, Installed: true}, Warning: *finding})
			}
			if halted {
				return rows
			}
			if !read {
				continue
			}
			sameAs := func(info os.FileInfo) func(os.FileInfo) bool {
				return func(other os.FileInfo) bool { return os.SameFile(info, other) }
			}
			if info, err := dirIdentity(scope.Home, dir); err == nil {
				if slices.ContainsFunc(opened, sameAs(info)) {
					continue
				}
				opened = append(opened, info)
			}
			items, halted := readGemDir(reader, dir)
			gems := gemRows(items, "", abs)
			count.add(gems)
			rows = append(rows, gems...)
			// Past a cap, no other gem directory is read, so no other root or base is probed or
			// listed to find one. After a stop, nothing is opened.
			if halted || count.full() || !scope.Continue() {
				return rows
			}
			// readGemDir opens the directory by name, so a directory put in its place between the
			// look above and the read is the one read, and it is kept too, so another spelling of
			// it is not read again.
			if info, err := dirIdentity(scope.Home, dir); err == nil && !slices.ContainsFunc(opened, sameAs(info)) {
				opened = append(opened, info)
			}
		}
		if stopped {
			return rows
		}
	}
	return rows
}

// readBundleConfig reads a project's .bundle/config as the scan reads a file Files names: every
// component opened with symbolic links refused, a link in the last one followed one hop when
// fsscan.ReadLinkTarget accepts its target, and at most maxLockfileSize bytes. present is false
// for a file that is absent or not read, and failure is set when it is there and not read. The
// budget is checked again before a link is followed, and halted reports that it ran out there.
func readBundleConfig(scope projectscan.ProjectScope) (data []byte, present bool,
	failure *projectscan.Warning, halted bool) {
	opts := seams.ReadOpts(maxLockfileSize, scope.Owner)
	data, err := fsscan.ReadProjectFile(scope.Home, scope.Project.Rel, bundleConfigFile, opts)
	// A component on the way that is a regular file, such as a file named .bundle, means the path
	// cannot exist, so the file is absent.
	if fsscan.IsNotDirectory(err) {
		return nil, false, nil, false
	}
	if fsscan.ClassifyError(err) == fsscan.ClassRefusedPath {
		if !scope.Continue() {
			return nil, false, nil, true
		}
		linkDir := filepath.Join(scope.Project.Rel, filepath.Dir(filepath.FromSlash(bundleConfigFile)))
		data, err = fsscan.ReadLinkTarget(scope.Home, scope.Storage, linkDir,
			filepath.Base(bundleConfigFile), opts, seams.LinkChecks(), err)
	}
	if err == nil {
		return data, true, nil, false
	}
	switch fsscan.ClassifyError(err) {
	case fsscan.ClassCloudPlaceholder:
		return nil, false, &projectscan.Warning{Code: projectscan.WarnSourceCloudPlaceholder}, false
	case fsscan.ClassRefusedPath:
		return nil, false, &projectscan.Warning{Code: projectscan.WarnSourceLinkRefused}, false
	}
	if warning, report := projectscan.ReadFailure(err, maxLockfileSize); report {
		return nil, false, &warning, false
	}
	return nil, false, nil, false
}

// expandHome expands a BUNDLE_PATH of `~` alone or starting with `~/`, or `~\` on Windows, against
// the account's home, as Pathname#expand_path expands it against the home of the account running
// Bundler, here the one whose project it is. `~` and an account name are left as they are.
func expandHome(bundlePath, home string) string {
	if bundlePath == "~" {
		return home
	}
	if len(bundlePath) > 1 && bundlePath[0] == '~' && os.IsPathSeparator(bundlePath[1]) {
		return filepath.Join(home, filepath.FromSlash(bundlePath[2:]))
	}
	return bundlePath
}

// bundlePathIn resolves a BUNDLE_PATH as Bundler does, `Pathname#expand_path` against the project
// root, and returns it relative to the root when it is inside it. A path still starting with `~`
// after expandHome, which expand_path takes to another account's home, is outside. On Windows
// expand_path resolves a path rooted at the current drive, `\gems`, against the root's drive or
// UNC share, and one relative to a drive's own directory, `C:gems`, against the root when the
// root is on that drive, and otherwise against that drive's current directory, a setting of the
// process running Bundler, so such a path on another drive is outside. A path starting with two
// separators is a UNC root to expand_path, which ignores the root then, so one with a `..` in its
// server or share, which Go's filepath does not read as a volume, is outside too
// (rb_file_expand_path_internal in Ruby's win32/file.c).
func bundlePathIn(root, bundlePath string) (rel string, inside bool) {
	if strings.HasPrefix(bundlePath, "~") {
		return "", false
	}
	path := filepath.FromSlash(bundlePath)
	if !filepath.IsAbs(path) {
		volume := filepath.VolumeName(path)
		switch {
		case volume != "":
			// A drive alone is outside, as Bundler joins `<engine>/<ABI version>` to it before
			// expand_path, and File.join writes `C:/ruby/3.4.0`, rooted at that drive.
			if len(volume) != 2 || len(path) == len(volume) ||
				!strings.EqualFold(volume, filepath.VolumeName(root)) {
				return "", false
			}
			path = filepath.Join(root, path[len(volume):])
		case len(path) > 1 && os.IsPathSeparator(path[0]) && os.IsPathSeparator(path[1]):
			// Two separators that Go does not take for a volume, as with a `..` in the
			// server or share, such as `\\host\..\gems`, are still a UNC root to expand_path.
			return "", false
		case path != "" && os.IsPathSeparator(path[0]):
			path = filepath.Join(filepath.VolumeName(root), path)
		default:
			path = filepath.Join(root, path)
		}
	}
	path = filepath.Clean(path)
	rel, err := filepath.Rel(root, path)
	if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return "", false
	}
	// Windows' filepath.Rel compares names in any letter case, and a directory there can be case
	// sensitive, so a path whose project prefix differs from the root only in case may name
	// another directory. It is outside, as it is on macOS and Linux, where Rel compares bytes,
	// and the drive letter, which is never case sensitive, is not compared.
	joined := filepath.Join(root, rel)
	if joined[len(filepath.VolumeName(joined)):] != path[len(filepath.VolumeName(path)):] {
		return "", false
	}
	return rel, true
}
