package build_wrappers

import (
	"archive/zip"
	"bytes"
	"encoding/binary"
	"errors"
	"io"
	"path/filepath"
	"regexp"
	"strings"
	"unicode/utf8"

	"github.com/macadmins/osquery-extension/pkg/fsscan"
)

// A distribution's own files state its version, whatever the wrapper named it:
//
//   - Gradle writes a build receipt, org/gradle/build-receipt.properties with versionNumber and
//     baseVersion, into the base-services jar (createBuildReceipt in
//     platforms/core-runtime/base-services/build.gradle.kts at v9.9.4), and reads the running
//     version from it (DefaultGradleVersion). Gradle's own cleanup of old wrapper distributions
//     reads a distribution's version the same way: in its lib directory, the one jar named
//     gradle-base-services-<digit>...jar, else gradle-version-info-..., else gradle-core-...,
//     the first whose receipt it finds (WrapperDistributionCleanupAction). The jar's own name has
//     the base version (archiveVersion in gradlebuild.module-identity.gradle.kts), and the
//     archive's top directory, gradle-<version>, the full one.
//   - Maven reports the version in org/apache/maven/messages/build.properties, key version, in
//     lib/maven-core-<version>.jar (CLIReportingUtils.getBuildProperties at maven-3.9.11), and
//     its archive's top directory is apache-maven-<version>.
//
// The receipt is read with archive/zip from the jar's central directory, never extracted, and
// its version is reported only when every marker that is there agrees with it.

// The caps on what reading a distribution's version takes: entries in its lib directory, the jar
// read, and the receipt in it.
const (
	maxLibEntries   = 4000
	maxJarSize      = 16 << 20
	maxReceiptBytes = 64 << 10
)

// gradleReceiptEntry and mavenBuildEntry are the version files inside the jars, and
// versionedPrefix starts the copies a multi-release jar has for later Java releases.
const (
	gradleReceiptEntry = "org/gradle/build-receipt.properties"
	mavenBuildEntry    = "org/apache/maven/messages/build.properties"
	versionedPrefix    = "META-INF/versions/"
	metaInfPrefix      = "META-INF/"
)

var (
	// launcherJarRe is the name BootstrapMainStarter.findLauncherJar matches in lib at v9.9.4,
	// `gradle-launcher-.*\.jar`, where Java's . matches any character but a line terminator.
	launcherJarRe = regexp.MustCompile(`^gradle-launcher-[^\n\r\x{85}\x{2028}\x{2029}]*\.jar$`)
	// gradleJarVersionRe is a jar whose name states the distribution's base version: the
	// launcher and the receipt jars.
	gradleJarVersionRe = regexp.MustCompile(`^gradle-(?:launcher|base-services|version-info|core)-(\d.*)\.jar$`)
	// receiptJars are WrapperDistributionCleanupAction's prefixes, in its order, each with its
	// pattern, `-\d.+.jar$` after the prefix, matched over the whole name (RegexFileFilter), where
	// Java's . matches any character but a line terminator, including the one before jar.
	receiptJars = []receiptJar{receiptJarFor("gradle-base-services"), receiptJarFor("gradle-version-info"),
		receiptJarFor("gradle-core")}
	// mavenCoreJarRe is a maven-core jar of any name, a line feed and an empty text after the
	// prefix included. Maven loads every lib/*.jar, matched by prefix and suffix (m2.conf at
	// maven-3.9.11, ConfigurationParser.loadGlob at plexus-classworlds-2.9.0), so a second such jar
	// is on the class path whatever it contains.
	mavenCoreJarRe = regexp.MustCompile(`(?s)^maven-core-(.*)\.jar$`)
	// distributionNameRe is the form of a distribution name this table reports.
	distributionNameRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._+-]{0,127}$`)
	// jwtHeadRe is a JWT's header and payload, which a name is when removing the extension cut
	// off the signature.
	jwtHeadRe = regexp.MustCompile(`eyJ[A-Za-z0-9_-]*\.eyJ`)
)

// receiptJar is a prefix of a jar that may hold Gradle's build receipt, and the names it matches.
type receiptJar struct {
	prefix  string
	pattern *regexp.Regexp
}

func receiptJarFor(prefix string) receiptJar {
	return receiptJar{prefix, regexp.MustCompile(`^` + regexp.QuoteMeta(prefix) +
		`-[0-9][^\n\r\x{85}\x{2028}\x{2029}]+[^\n\r\x{85}\x{2028}\x{2029}]jar$`)}
}

// distributionContent is what a distribution's files say: whether Gradle finds its launcher jar,
// and the version they state.
type distributionContent struct {
	launcher, launcherUndecided bool
	// version is the version the files state. A Gradle receipt's is kept when another candidate
	// leaves the result undecided or differing, for the comparison with the names, and is
	// reported only when neither is set.
	version string
	// differs is set when two markers state different versions, and undecided when a marker
	// could not be read or is not in the version grammar.
	differs, undecided bool
	// inner is the version the top directory's name states, and jars the versions the names of
	// the jars that name one state, each only when it is in the tool's version grammar, so a
	// custom name such as gradle-internal states none. They are compared with the name's version
	// whether or not a receipt is read.
	inner string
	jars  []string
	// mavenFiles is set when the top directory's name starts with apache-maven- or lib has a
	// maven-core jar, whatever version either name states, which an mvnd distribution does not.
	mavenFiles bool
}

// validDistributionName reports whether a distribution's name, the last segment of a URL's path
// without its extension, can be reported: letters, digits, `.`, `_`, `+` and `-`, at most 128
// bytes, no known credential format or JWT header and payload, and no credential word, since it
// comes from a URL.
func validDistributionName(name string) bool {
	if !distributionNameRe.MatchString(name) || credentialLike(name+"=") || jwtHeadRe.MatchString(name) {
		return false
	}
	lower := strings.ToLower(name)
	for _, word := range credentialWords {
		if strings.Contains(lower, word) {
			return false
		}
	}
	return true
}

// gradleContent reads the lib directory of the one directory in a Gradle URL directory.
func (scan *folderScan) gradleContent(distRel, inner string) distributionContent {
	var content distributionContent
	// The top directory's name is known before lib is listed, so it is compared even when the
	// listing fails.
	if stated, named := strings.CutPrefix(inner, "gradle-"); named && gradleVersionRe.MatchString(stated) {
		content.inner = stated
	}
	names, ok := scan.libNames(distRel)
	if !ok {
		content.launcherUndecided, content.undecided = true, true
		return content
	}
	launchers := 0
	for _, name := range names {
		if launcherJarRe.MatchString(name) {
			launchers++
		}
		if match := gradleJarVersionRe.FindStringSubmatch(name); match != nil &&
			gradleVersionRe.MatchString(match[1]) {
			content.jars = append(content.jars, match[1])
		}
	}
	content.launcher = launchers == 1
	// The first jar whose receipt is found sets the version, as Gradle's cleanup reads it. Gradle
	// itself loads the receipt as a class path resource (DefaultGradleVersion), so with receipts
	// in two jars the class path order decides, and every receipt must pass the same checks and
	// state the same versionNumber. A candidate that cannot be read leaves the version undecided
	// and the others are still read, so a receipt that disagrees counts whatever the jars' order.
	// version keeps the first receipt's versionNumber even then, for inspect to compare with the
	// names.
	found, first := false, ""
	for _, candidate := range receiptJars {
		prefix := candidate.prefix
		var jars []string
		for _, name := range names {
			if candidate.pattern.MatchString(name) {
				jars = append(jars, name)
			}
		}
		if len(jars) == 0 {
			continue
		}
		if len(jars) > 1 {
			content.undecided = true
			continue
		}
		receipt, receiptFound, read := scan.jarEntry(filepath.Join(distRel, "lib"), jars[0], gradleReceiptEntry)
		if scan.stopped {
			return content
		}
		if !read {
			content.undecided = true
			continue
		}
		if !receiptFound {
			continue
		}
		values, status := readProperties(receipt, map[string]struct{}{"versionNumber": {}, "baseVersion": {}})
		version := values["versionNumber"]
		if status != propertiesRead || !gradleVersionRe.MatchString(version) {
			content.undecided = true
			continue
		}
		// Each receipt is checked against its own jar's name. Gradle's baseVersion is
		// versionNumber without the text from its first hyphen, such as 8.6 for 8.6-rc-1, and the
		// jar's name has the base version. A receipt without baseVersion is checked against the
		// jar's name, which may have either.
		jarVersion := strings.TrimSuffix(strings.TrimPrefix(jars[0], prefix+"-"), ".jar")
		versionBase, _, _ := strings.Cut(version, "-")
		if base, set := values["baseVersion"]; set {
			if base != jarVersion || base != versionBase {
				content.differs = true
			}
		} else if jarVersion != versionBase && jarVersion != version {
			content.differs = true
		}
		if found && version != first {
			content.differs = true
		}
		if !found {
			found, first = true, version
		}
	}
	if found {
		content.version = first
	}
	return content
}

// mavenContent reads the lib directory of a Maven distribution. inner is the archive's top
// directory, or empty when only a script can run or the URL directory is a root, as the URL
// directory is then the distribution.
// The jar runs the one directory whatever its name, so a top directory named maven-mvnd-* is read
// too. The callers skip a distribution the URL directory's name makes mvnd, whose embedded Maven
// is not the version that runs.
func (scan *folderScan) mavenContent(distRel, inner string) distributionContent {
	var content distributionContent
	if stated, named := strings.CutPrefix(inner, "apache-maven-"); named {
		content.mavenFiles = true
		if mavenVersionRe.MatchString(stated) {
			content.inner = stated
		}
	}
	names, ok := scan.libNames(distRel)
	if !ok {
		content.undecided = true
		return content
	}
	var jars []string
	for _, name := range names {
		if match := mavenCoreJarRe.FindStringSubmatch(name); match != nil {
			jars = append(jars, name)
			content.mavenFiles = true
			if mavenVersionRe.MatchString(match[1]) {
				content.jars = append(content.jars, match[1])
			}
		}
	}
	switch {
	case len(jars) == 0:
		if !scan.mavenStatesNoVersion(distRel) {
			content.undecided = true
		}
		return content
	case len(jars) > 1:
		content.undecided = true
		return content
	}
	// The maven-core jar, its build.properties and its manifest are taken from the distribution's
	// read budget, maxClassPathBytes, before the rest of the class path is read.
	archive, size, opened := scan.openJar(filepath.Join(distRel, "lib"), jars[0], min(maxJarSize, maxClassPathBytes))
	if !opened {
		content.undecided = true
		return content
	}
	build, found, read := jarEntryIn(archive, mavenBuildEntry)
	if !read || !found {
		content.undecided = true
		return content
	}
	values, status := readProperties(build, map[string]struct{}{"version": {}})
	version := values["version"]
	if status != propertiesRead || !mavenVersionRe.MatchString(version) {
		content.undecided = true
		return content
	}
	// The jar's name must state the version, as a name outside the version grammar is not in
	// content.jars, or the same snapshot as versionsAgree reads it, so a jar named by its
	// timestamped build agrees with a -SNAPSHOT receipt. The top directory's name and the jar's
	// are compared with it by inspect.
	if named := strings.TrimSuffix(strings.TrimPrefix(jars[0], "maven-core-"), ".jar"); named != version &&
		(!mavenVersionRe.MatchString(named) || !versionsAgree(toolMaven, []string{named, version}, nil)) {
		content.differs = true
		return content
	}
	// The maven-core jar passes the manifest checks the other class path jars pass. URLClassPath
	// parses the manifest of a jar whose manifest mentions Class-Path, and the main section of one
	// with Multi-Release: true, and skips the jar when what it parses is malformed (getLoader and
	// JarLoader.getClassPath at jdk-21-ga), and Maven then has neither this build.properties nor
	// maven-core's classes, without which MavenCli stops before it reports a version (CliRequest at
	// maven-3.9.11).
	budget := maxClassPathBytes - size - int64(len(build))
	if jarChangesClassPath(archive, &budget) || !scan.mavenClassPathClear(distRel, names, jars[0], budget) {
		content.undecided = true
		return content
	}
	content.version = version
	return content
}

// mavenExtDirs are the directories m2.conf at maven-3.9.11 loads every *.jar of, other than
// lib, relative to the Maven home: `optionally ${maven.home}/lib/ext/redisson/*.jar`,
// `lib/ext/hazelcast/*.jar` and `lib/ext/*.jar`. A stock 3.9 distribution has only a README.txt
// in each.
var mavenExtDirs = []string{filepath.Join("lib", "ext", "redisson"), filepath.Join("lib", "ext", "hazelcast"),
	filepath.Join("lib", "ext")}

// maxClassPathBytes caps what is read for one Maven distribution's version: the maven-core jar and
// its build.properties, then bin/m2.conf and the class path jars and manifests mavenClassPathClear
// reads, about six times the lib of a stock Maven 3.9 distribution. A variable so tests can lower
// it.
var maxClassPathBytes int64 = 64 << 20

// mavenLauncherPrefix starts the name of the launcher jar in boot that each Maven runner puts on
// the class path: mvn the shell glob boot/plexus-classworlds-*.jar (apache-maven/src/bin/mvn at
// maven-3.9.11), mvn.cmd the last match of boot\plexus-classworlds-*, whatever follows, in any
// case (mvn.cmd), and the wrapper jar the first plexus-classworlds-*.jar in the directory's order
// (BootstrapMainStarter.findLauncherJar at maven-wrapper-3.3.4).
const mavenLauncherPrefix = "plexus-classworlds-"

// mavenStockConf is what ConfigurationParser reads from bin/m2.conf at maven-3.9.0 to
// maven-3.9.16, which every one of those tags has with the same bytes: its lines other than
// blank and comment lines, each trimmed. The distribution's file has CRLF line ends (the dos
// lineEnding of *.conf in apache-maven/src/main/assembly/component.xml).
var mavenStockConf = []string{
	"main is org.apache.maven.cli.MavenCli from plexus.core",
	"set maven.conf default ${maven.home}/conf",
	"[plexus.core]",
	"load       ${maven.conf}/logging",
	"optionally ${maven.home}/lib/ext/redisson/*.jar",
	"optionally ${maven.home}/lib/ext/hazelcast/*.jar",
	"optionally ${maven.home}/lib/ext/*.jar",
	"load       ${maven.home}/lib/*.jar",
}

// mavenConfStock reports whether distRel/bin/m2.conf, the configuration every Maven runner
// passes to the launcher as classworlds.conf (BootstrapMainStarter at maven-wrapper-3.3.4, mvn
// and mvn.cmd at maven-3.9.11), states the stock 3.9 class path, mavenStockConf, which
// mavenClassPathClear checks. A file of at most maxReceiptBytes and what is left of budget is
// read, and its bytes are taken from budget. A file that is absent, cannot be read, is larger, or
// has any other line, such as another load line, a Maven 4 configuration with
// ${user.home}/.m2/ext/*.jar, or the 3.0 to 3.8 one, leaves the version undecided, and so does a
// stop.
func (scan *folderScan) mavenConfStock(distRel string, budget *int64) bool {
	if scan.stopped = !scan.scope.Continue(); scan.stopped {
		return false
	}
	raw, err := fsscan.ReadProjectFile(scan.scope.Home, filepath.Join(distRel, "bin"), "m2.conf",
		seams.ReadOpts(min(maxReceiptBytes, *budget), scan.scope.Owner))
	if err != nil {
		return false
	}
	*budget -= int64(len(raw))
	return classworldsLinesAre(raw, mavenStockConf)
}

// mavenStatesNoVersion reports whether a Maven distribution whose lib has no maven-core jar states
// no version. Maven loads every lib/*.jar whatever its name, so a jar such as maven-core.jar or
// Maven-Core-3.9.6.jar can hold the build.properties Maven reports. With no bin/m2.conf, no runner
// starts Maven, as Launcher.mainWithExitCode at plexus-classworlds-2.9.0 opens the file with
// Files.newInputStream, and otherwise no entry of Maven's class path may hold build.properties
// (mavenClassPathClear). libNames lists an absent lib, and one that is not a directory, as empty,
// so lib is listed again as a directory m2.conf requires.
func (scan *folderScan) mavenStatesNoVersion(distRel string) bool {
	_, found, unsure := scan.probeEntry(filepath.Join(distRel, "bin", "m2.conf"))
	if scan.stopped || unsure {
		return false
	}
	if !found {
		return true
	}
	libNames, ok := scan.classPathNames(filepath.Join(distRel, "lib"), true)
	return ok && scan.mavenClassPathClear(distRel, libNames, "", maxClassPathBytes)
}

// classworldsLinesAre reports whether the lines ConfigurationParser.parse at
// plexus-classworlds-2.9.0, as at 2.6.0, which Maven 3.9.0 ships, acts on in a configuration are
// want, in order: each line BufferedReader.readLine returns, ended by CR, LF or CRLF, with
// String.trim removing every character up to U+0020 at both ends, other than an empty line and
// one that starts with #. The bytes are compared undecoded: each byte up to 0x20 is one such
// character in UTF-8, and Java's decoder reads no CR or LF as part of another character, so a
// line has the same text either way, and one with a byte outside ASCII matches no line of want.
func classworldsLinesAre(raw []byte, want []string) bool {
	matched := 0
	for len(raw) > 0 {
		end := bytes.IndexAny(raw, "\r\n")
		if end < 0 {
			end = len(raw)
		}
		line := bytes.TrimFunc(raw[:end], func(char rune) bool { return char <= ' ' })
		raw = raw[min(end+1, len(raw)):]
		if len(line) == 0 || line[0] == '#' {
			continue
		}
		if matched == len(want) || string(line) != want[matched] {
			return false
		}
		matched++
	}
	return matched == len(want)
}

// mavenClassPathClear reports whether no entry of Maven's class path other than core, the one
// maven-core jar in lib, or empty when lib has none, can hold build.properties. bin/m2.conf must
// be the stock 3.9 one (mavenConfStock). The launcher jar in boot is on the class path of the class loader that is the
// parent of the plexus.core realm (Launcher.mainWithExitCode and Configurator at
// plexus-classworlds-2.9.0), and ClassRealm.getResource asks that parent first. m2.conf at
// maven-3.9.11 then loads ${maven.home}/conf/logging, lib/ext/redisson/*.jar,
// lib/ext/hazelcast/*.jar, lib/ext/*.jar and lib/*.jar into the realm, the globs matched by
// suffix only (ConfigurationParser.loadGlob at plexus-classworlds-2.9.0), and
// CLIReportingUtils.getBuildProperties reads the first copy of
// org/apache/maven/messages/build.properties on that class path, so a copy in any other entry can
// state the version Maven reports. boot and conf/logging must each be a directory in its own
// right, listed in full, and so must lib, which libNames lists: with no boot, or no launcher in
// it, mvn passes its unexpanded glob as the class path, mvn.cmd keeps CLASSWORLDS_JAR from the
// environment, and the wrapper jar throws (findLauncherJar at maven-wrapper-3.3.4), and with no
// conf/logging or lib, ConfigurationParser at plexus-classworlds-2.9.0 throws, so Maven either
// does not start or runs a launcher from outside the distribution. A lib/ext directory that is
// absent adds nothing, as `optionally` skips it, and one that is there must be listed in full. At
// least one boot entry must start with mavenLauncherPrefix in any case, and every such entry must
// be a jar jarEntry reads whose central directory has no such entry and that neither adds class
// path entries nor may be left off the class path (jarChangesClassPath). conf/logging, which Maven loads as a jar when it is a regular file,
// must have no such file, compared in any case, as a case-insensitive filesystem finds the file in
// any case. Every other *.jar must be such a jar as well. A listing
// that fails or is cut short, a jar it cannot read, and reading more than budget, what is left of
// maxClassPathBytes, of m2.conf, jars and manifests leave the version undecided, and so does a
// stop, which the query is checked for before each listing.
func (scan *folderScan) mavenClassPathClear(distRel string, libNames []string, core string, budget int64) bool {
	if !scan.mavenConfStock(distRel, &budget) {
		return false
	}
	boot := filepath.Join(distRel, "boot")
	bootNames, ok := scan.classPathNames(boot, true)
	if !ok {
		return false
	}
	var launchers []string
	for _, name := range bootNames {
		if hasPrefixFold(name, mavenLauncherPrefix) {
			launchers = append(launchers, name)
		}
	}
	if len(launchers) == 0 || !scan.classPathJarsClear(boot, launchers, &budget) {
		return false
	}
	logging := filepath.Join(distRel, "conf", "logging")
	if _, ok := scan.classPathNames(logging, true); !ok {
		return false
	}
	messages, ok := scan.classPathNames(filepath.Join(logging, "org", "apache", "maven", "messages"), false)
	if !ok {
		return false
	}
	for _, name := range messages {
		if strings.EqualFold(name, "build.properties") {
			return false
		}
	}
	for _, dir := range mavenExtDirs {
		names, ok := scan.classPathNames(filepath.Join(distRel, dir), false)
		if !ok || !scan.jarsClear(filepath.Join(distRel, dir), names, "", &budget) {
			return false
		}
	}
	return scan.jarsClear(filepath.Join(distRel, "lib"), libNames, core, &budget)
}

// classPathNames lists a directory on Maven's class path. ok is false when the query stopped
// before the listing, the listing failed or was cut short, or required is set and dirRel is
// absent, a symbolic link, or not a directory, which listDirNames lists as empty when a directory
// above it is a file. An absent directory that is not required lists nothing.
func (scan *folderScan) classPathNames(dirRel string, required bool) (names []string, ok bool) {
	if required {
		if mode, found, unsure := scan.probeEntry(dirRel); scan.stopped || unsure || !found || !mode.IsDir() {
			return nil, false
		}
	}
	if scan.stopped = !scan.scope.Continue(); scan.stopped {
		return nil, false
	}
	names, truncated, err := listDirNames(scan.scope.Home, dirRel, maxLibEntries)
	return names, err == nil && !truncated
}

// jarsClear reports whether every *.jar in dirRel other than skip is one classPathJarsClear
// accepts.
func (scan *folderScan) jarsClear(dirRel string, names []string, skip string, budget *int64) bool {
	var jars []string
	for _, name := range names {
		if name != skip && strings.HasSuffix(name, ".jar") {
			jars = append(jars, name)
		}
	}
	return scan.classPathJarsClear(dirRel, jars, budget)
}

// classPathJarsClear reports whether each of names in dirRel is a jar with no build.properties
// that does not change the class path (jarChangesClassPath), each read in full, and its manifest
// read, from what is left of budget.
func (scan *folderScan) classPathJarsClear(dirRel string, names []string, budget *int64) bool {
	for _, name := range names {
		archive, size, opened := scan.openJar(dirRel, name, min(maxJarSize, *budget))
		*budget -= size
		if !opened {
			return false
		}
		if _, found, read := jarEntryIn(archive, mavenBuildEntry); !read || found ||
			jarChangesClassPath(archive, budget) {
			return false
		}
	}
	return true
}

// jarChangesClassPath reports whether an opened jar on Maven's class path may add other entries to
// it, which the class loader searches before the jars after it, so a copy of build.properties
// there can come before maven-core's, or Java 21 may leave the jar off it. URLClassPath opens the jars a manifest's Class-Path
// attribute names (JarLoader.getClassPath at jdk-21-ga), and Java 8 also searches the jars a
// META-INF/INDEX.LIST names (JarLoader.getResource in jdk8u). JarFile takes as the manifest
// META-INF/MANIFEST.MF, else the first name that starts with META-INF/ in ASCII in any case and
// upper-cases to that name (getManEntry), so a manifest is any such name in ASCII in any case,
// with or without a / after it, which ZipFile.getEntry also returns. Such a manifest that
// mentions class-path in ASCII in any case, or that is larger than maxReceiptBytes or than what
// is left of budget, an INDEX.LIST in any case, and a name in META-INF/ with a byte outside ASCII
// and no other /, which toUpperCase can make MANIFEST.MF, add entries. A manifest that mentions
// multi-release in ASCII in any case and whose main section manifestMainRead does not read may
// leave the jar off the class path under Java 21 and not under Java 8. The manifest bytes read
// are taken from budget.
func jarChangesClassPath(archive *zip.Reader, budget *int64) bool {
	for _, file := range archive.File {
		// No character outside ASCII folds to a letter of META-INF/, so EqualFold compares it in
		// ASCII, and INDEX.LIST and MANIFEST.MF are compared once the rest is known to be ASCII.
		if len(file.Name) <= len(metaInfPrefix) || !strings.EqualFold(file.Name[:len(metaInfPrefix)], metaInfPrefix) {
			continue
		}
		name := strings.TrimSuffix(file.Name[len(metaInfPrefix):], "/")
		if strings.Contains(name, "/") {
			continue
		}
		if strings.IndexFunc(name, func(char rune) bool { return char >= utf8.RuneSelf }) >= 0 ||
			strings.EqualFold(name, "INDEX.LIST") {
			return true
		}
		if strings.EqualFold(name, "MANIFEST.MF") {
			manifest, read := readEntry(file, min(maxReceiptBytes, *budget))
			*budget -= int64(len(manifest))
			if !read || containsFold(manifest, "class-path") ||
				containsFold(manifest, "multi-release") && !manifestMainRead(manifest) {
				return true
			}
		}
	}
	return false
}

// containsFold reports whether text contains word, an ASCII word, with its letters in any case.
func containsFold(text []byte, word string) bool {
	for start := 0; start+len(word) <= len(text); start++ {
		if asciiEqualFold(text[start:start+len(word)], word) {
			return true
		}
	}
	return false
}

// hasPrefixFold reports whether text starts with prefix under Unicode simple case folding, rune
// by rune, so U+017F, whose uppercase is S, matches s, as a case-insensitive file name match may
// read it.
func hasPrefixFold(text, prefix string) bool {
	for _, want := range prefix {
		got, size := utf8.DecodeRuneInString(text)
		if size == 0 || !strings.EqualFold(string(got), string(want)) {
			return false
		}
		text = text[size:]
	}
	return true
}

// libNames lists distRel/lib. ok is false when the listing was refused, failed or cut short, or
// the query stopped. An absent lib, and a lib that is not a directory, which Gradle's
// File.isDirectory and listFiles read as having no launcher, list nothing.
func (scan *folderScan) libNames(distRel string) ([]string, bool) {
	if scan.stopped = !scan.scope.Continue(); scan.stopped {
		return nil, false
	}
	names, truncated, err := listDirNames(scan.scope.Home, filepath.Join(distRel, "lib"), maxLibEntries)
	if errors.Is(err, fsscan.ErrNotRegular) {
		return nil, true
	}
	return names, err == nil && !truncated
}

// jarEntry reads one entry of a jar in dirRel, at most maxReceiptBytes, from its central
// directory. found is false when the jar has no such entry, and read is false when the jar could
// not be read, is not a zip, names the entry more than once, has a copy of it under
// META-INF/versions/, or the entry is too large. Gradle and Maven load the entry as a class path
// resource, and from Java 9 JarFile.getEntry returns the copy for the highest release up to the
// running one in a multi-release jar (getVersionedEntry at jdk-21-ga). Which copy a Java release
// loads is not modeled, so the jar is not read. ZipFile collects the releases from names with
// META-INF/ and versions/ in any case, so a copy counts with either in any case. ZipFile.getEntry
// also returns the entry named with a / after the name when the jar has no entry of the exact
// name, and reads its data (getEntryPos and getZipEntry at jdk-21-ga), so such an entry, at the
// base or under META-INF/versions/, leaves the jar unread as well. So does any entry whose
// metadata javaRefusesEntry reports, as Java checks every entry when it opens the jar.
func (scan *folderScan) jarEntry(dirRel, jar, entryName string) (data []byte, found, read bool) {
	archive, _, opened := scan.openJar(dirRel, jar, maxJarSize)
	if !opened {
		return nil, false, false
	}
	return jarEntryIn(archive, entryName)
}

// openJar reads a jar in dirRel of at most maxSize bytes in full and opens it as a zip. size is
// the bytes read, and opened is false when the query stopped, the jar could not be read or is not
// a zip, or an entry has metadata javaRefusesEntry reports.
func (scan *folderScan) openJar(dirRel, jar string, maxSize int64) (archive *zip.Reader, size int64, opened bool) {
	if scan.stopped = !scan.scope.Continue(); scan.stopped {
		return nil, 0, false
	}
	raw, err := fsscan.ReadProjectFile(scan.scope.Home, dirRel, jar, seams.ReadOpts(maxSize, scan.scope.Owner))
	if err != nil {
		return nil, 0, false
	}
	size = int64(len(raw))
	archive, err = zip.NewReader(bytes.NewReader(raw), size)
	if err != nil && !errors.Is(err, zip.ErrInsecurePath) {
		return nil, size, false
	}
	for _, file := range archive.File {
		if javaRefusesEntry(file) {
			return nil, size, false
		}
	}
	return archive, size, true
}

// jarEntryIn reads one entry of an opened jar as jarEntry describes.
func jarEntryIn(archive *zip.Reader, entryName string) (data []byte, found, read bool) {
	var entry *zip.File
	for _, file := range archive.File {
		name := strings.TrimSuffix(file.Name, "/")
		if len(name) > len(versionedPrefix) && strings.EqualFold(name[:len(versionedPrefix)], versionedPrefix) &&
			strings.HasSuffix(name, "/"+entryName) || file.Name == entryName+"/" {
			return nil, false, false
		}
		if file.Name != entryName {
			continue
		}
		if entry != nil {
			return nil, false, false
		}
		entry = file
	}
	if entry == nil {
		return nil, false, true
	}
	data, read = readEntry(entry, maxReceiptBytes)
	return data, read, read
}

// readEntry reads a zip entry of at most limit bytes. read is false when it is larger or cannot
// be read.
func readEntry(entry *zip.File, limit int64) (data []byte, read bool) {
	if entry.UncompressedSize64 > uint64(limit) {
		return nil, false
	}
	reader, err := entry.Open()
	if err != nil {
		return nil, false
	}
	defer func() { _ = reader.Close() }()
	data, err = io.ReadAll(io.LimitReader(reader, limit+1))
	if err != nil || int64(len(data)) > limit {
		return nil, false
	}
	return data, true
}

// javaRefusesEntry reports whether Java refuses a jar for the metadata of file, one entry of its
// central directory. ZipFile checks every entry when it opens a jar, whichever entry the class
// path then reads, so a refused entry beside the version file means the jar is not on the class
// path. Java 8 and Java 21 refuse an entry with the encryption flag set or a compression method
// other than stored or deflated (readCEN in zip_util.c in jdk8u, checkAndAddEntry at jdk-21-ga).
// Java 21 also refuses a name or comment that is not UTF-8, decoded with the UTF-8 coder a
// JarFile uses, and an extra field that javaRefusesExtra reports, which Java 8 reads, so the two
// releases read such a jar differently.
func javaRefusesEntry(file *zip.File) bool {
	return file.Flags&1 != 0 || file.Method != zip.Store && file.Method != zip.Deflate ||
		!utf8.ValidString(file.Name) || !utf8.ValidString(file.Comment) || javaRefusesExtra(file.Extra)
}

// javaRefusesExtra reports whether an extra field is outside the form this table reads as one
// Java 21 accepts (checkExtraFields and checkZip64ExtraFieldValues at jdk-21-ga): whole blocks,
// each a 2-byte tag, a 2-byte size and that many bytes, where a Zip64 block, tag 1, has 8, 16, 24
// or 28 bytes and its first two 8-byte values, the sizes, are not negative. Java accepts a last
// block that ends up to 2 bytes past the field, and reads a size only when the central directory
// field for it is 0xFFFFFFFF, so this is stricter than Java, which a crafted field can make a
// false undecided.
func javaRefusesExtra(extra []byte) bool {
	for len(extra) > 0 {
		if len(extra) < 4 {
			return true
		}
		tag, size := binary.LittleEndian.Uint16(extra), int(binary.LittleEndian.Uint16(extra[2:]))
		block := extra[4:]
		if size > len(block) {
			return true
		}
		if tag == 1 && (size != 8 && size != 16 && size != 24 && size != 28 ||
			block[7]&0x80 != 0 || size >= 16 && block[15]&0x80 != 0) {
			return true
		}
		extra = block[size:]
	}
	return false
}
