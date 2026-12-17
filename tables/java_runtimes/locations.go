package java_runtimes

import "path/filepath"

// The location column's values: where a runtime was found, which says what put it there.
const (
	locationSystem   = "system"
	locationBundled  = "app_bundled"
	locationIntelliJ = "intellij"
	locationGradle   = "gradle"
	locationSDKMAN   = "sdkman"
	locationAsdf     = "asdf"
	locationMise     = "mise"
	locationJabba    = "jabba"
)

// location is one folder this table lists. Each entry in it is a runtime's directory, or, for
// an app folder, an app, and the runtime's home is one of homes below the entry, tried shallowest
// first, the first with a release file winning. With nested, an entry with none of them is
// listed one level further, and each subdirectory is tried the same way, because an archive's
// own top directory can be kept below the entry. With names, only those entries are read and the
// folder is not listed. With suffix, only entries with that name suffix are read. A quiet folder
// is shared with other software, so an entry with no release file, and a link, is passed over.
// With bundles, homes is not used: an entry or a subdirectory is read in Gradle's order, its own
// Contents/Home, then each Contents/Home of a directory in it, then the directory itself only
// when no directory in it has a Contents/Home, and more than one such directory leaves which one
// Gradle uses undecided. A Contents/Home link whose text names the directory itself, as mise
// writes it, makes the directory its own home. The directory itself is not read when its own
// Contents/Home is behind any other link, nor when a directory in it was passed over, and beside
// a *.jdk only when no link in it is counted.
type location struct {
	kind    string
	folder  string
	homes   []string
	nested  bool
	names   []string
	suffix  string
	quiet   bool
	bundles bool
}

// bundleHome is the home below a macOS bundle, beside the bundle's Contents/Info.plist.
var bundleHome = filepath.Join("Contents", "Home")

// toolHomes are the homes below a tool's runtime directory: the directory itself, where the tool
// moved a macOS archive's Contents/Home up or the archive has none, and the bundle home, where it
// kept the bundle.
var toolHomes = []string{".", bundleHome}

// systemLocations returns the folders read outside any home on goos, relative to the system
// root: the filesystem root on macOS and Linux, and Program Files on Windows.
//
// macOS installers put each JDK bundle in /Library/Java/JavaVirtualMachines, and Oracle's JRE 8
// installs the Java Internet plug-in, whose bundle is a runtime. JetBrains IDEs, Android Studio
// among them, bundle the JetBrains Runtime at Contents/jbr in the app. Linux packages install in
// /usr/lib/jvm, with links for their alternative names. On Windows each vendor's installer makes
// a folder in Program Files, with one directory per runtime. Microsoft's folder is shared with
// its other software, so it is quiet.
func systemLocations(goos string) []location {
	switch goos {
	case "darwin":
		return []location{
			{kind: locationSystem, folder: filepath.Join("Library", "Java", "JavaVirtualMachines"),
				homes: []string{bundleHome}},
			{kind: locationSystem, folder: filepath.Join("Library", "Internet Plug-Ins"),
				homes: []string{bundleHome}, names: []string{"JavaAppletPlugin.plugin"}},
			{kind: locationBundled, folder: "Applications", suffix: ".app", quiet: true,
				homes: []string{filepath.Join("Contents", "jbr", bundleHome)}},
		}
	case "linux":
		return []location{
			{kind: locationSystem, folder: filepath.Join("usr", "lib", "jvm"), homes: []string{"."}},
		}
	case "windows":
		var locations []location
		for _, vendor := range []string{"Java", "Eclipse Adoptium", "Zulu", "Amazon Corretto",
			"BellSoft"} {
			locations = append(locations, location{kind: locationSystem, folder: vendor,
				homes: []string{"."}})
		}
		return append(locations, location{kind: locationSystem, folder: "Microsoft",
			homes: []string{"."}, quiet: true})
	}
	return nil
}

// homeLocations returns the folders read in each account's home on goos, relative to it.
//
// IntelliJ IDEA downloads JDKs to ~/Library/Java/JavaVirtualMachines on macOS and ~/.jdks
// elsewhere, keeping Contents/Home for most macOS archives (JdkInstaller.kt in
// JetBrains/intellij-community at idea/2026.3.1). Gradle's toolchain provisioning installs in
// ~/.gradle/jdks, with the archive's top directory one level below in Gradle 8.8 and earlier and,
// on macOS, in later versions too (DefaultJdkCacheDirectory.java in gradle/gradle at v9.9.4).
// SDKMAN moves a macOS archive's Contents/Home up (java_post_osx_tarball in sdkman/sdkman-hooks),
// and so do asdf-java and mise, except for Zulu and Liberica, which asdf-java keeps whole, and
// Zulu, whose top directory mise keeps below its own links (bin/functions in halcyon/asdf-java,
// java.rs in jdx/mise at v2026.12.9). jabba always keeps Contents/Home on macOS (install.go in
// shyiko/jabba at 0.11.2). JetBrains Toolbox and a user's own copies put apps in ~/Applications.
// Each tool's data folder can be moved by an environment variable, which is the account's own and
// not visible here, so only the default is read. jenv is not read: its versions are links to
// runtimes installed elsewhere.
func homeLocations(goos string) []location {
	gradle := location{kind: locationGradle, folder: filepath.Join(".gradle", "jdks"),
		homes: toolHomes, nested: true}
	jabba := location{kind: locationJabba, folder: filepath.Join(".jabba", "jdk"), homes: toolHomes}
	switch goos {
	case "darwin":
		// Gradle 8.8 and earlier keep a Zulu archive's top directory below the entry, and later
		// versions make it the entry. It holds the zulu-<major>.jdk bundle beside links into the
		// bundle, release among them, and a link written as an empty file reads as a release file
		// with no version. Gradle finds the home at <top>/Contents/Home, then at
		// <top>/<directory>/Contents/Home, then at <top>, so every directory is read in that order.
		macGradle := gradle
		macGradle.bundles = true
		return []location{
			{kind: locationIntelliJ, folder: filepath.Join("Library", "Java", "JavaVirtualMachines"),
				homes: toolHomes},
			macGradle,
			{kind: locationSDKMAN, folder: filepath.Join(".sdkman", "candidates", "java"),
				homes: toolHomes, nested: true},
			{kind: locationAsdf, folder: filepath.Join(".asdf", "installs", "java"),
				homes: toolHomes, nested: true},
			{kind: locationMise, folder: filepath.Join(".local", "share", "mise", "installs", "java"),
				homes: toolHomes, nested: true},
			jabba,
			{kind: locationBundled, folder: "Applications", suffix: ".app", quiet: true,
				homes: []string{filepath.Join("Contents", "jbr", bundleHome)}},
		}
	case "linux":
		return []location{
			{kind: locationIntelliJ, folder: ".jdks", homes: toolHomes},
			gradle,
			{kind: locationSDKMAN, folder: filepath.Join(".sdkman", "candidates", "java"),
				homes: toolHomes},
			{kind: locationAsdf, folder: filepath.Join(".asdf", "installs", "java"), homes: toolHomes},
			{kind: locationMise, folder: filepath.Join(".local", "share", "mise", "installs", "java"),
				homes: toolHomes},
			jabba,
		}
	case "windows":
		return []location{
			{kind: locationIntelliJ, folder: ".jdks", homes: toolHomes},
			gradle,
			{kind: locationMise, folder: filepath.Join("AppData", "Local", "mise", "installs", "java"),
				homes: toolHomes},
			jabba,
		}
	}
	return nil
}
