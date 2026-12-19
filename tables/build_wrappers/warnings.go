package build_wrappers

import "github.com/macadmins/osquery-extension/pkg/projectscan"

// warnCode is the scan's finding code, which this table extends with its own.
type warnCode = projectscan.Code

// The warning column contains a sentence chosen from a closed catalog plus integers and values
// from closed sets, and nothing else. pkg/projectscan owns the codes for the account roster, the
// project lists, storage and the output caps, and this file adds the ones for what the wrapper
// files and the distribution folders hold. The codes for conditions other tables report too,
// such as a dropped value, keep their names.
const (
	warnPropertiesRefused   warnCode = "wrapper_properties_refused"
	warnPropertiesUndecided warnCode = "wrapper_properties_undecided"
	warnReadersDiffer       warnCode = "maven_wrapper_readers_differ"
	warnValuesDropped       warnCode = "values_dropped"
	warnEntriesTruncated    warnCode = "entries_truncated"
	warnInstallUndecided    warnCode = "distribution_install_undecided"
	warnVersionDiffers      warnCode = "distribution_version_differs"
	warnDistsElsewhere      warnCode = "wrapper_dists_stored_elsewhere"
	warnHashUnavailable     warnCode = "distribution_hash_unavailable"
	// The Bazelisk codes.
	warnBazelReadersDiffer    warnCode = "bazel_version_readers_differ"
	warnBazeliskrcNotModeled  warnCode = "bazeliskrc_setting_not_modeled"
	warnBazeliskrcUnread      warnCode = "bazeliskrc_unread"
	warnBazelWrapperUndecided warnCode = "bazel_wrapper_undecided"
	warnBazeliskLegacy        warnCode = "bazelisk_legacy_downloads"
	// warnBazeliskLegacyTruncated is descriptive, as the count it cuts short is.
	warnBazeliskLegacyTruncated warnCode = "bazelisk_legacy_downloads_truncated"
)

// warnSentences has the one sentence each code renders as: the scan's, worded for wrappers, and
// this table's own.
var warnSentences = projectscan.Catalogue(projectscan.Vocabulary{
	Row:   "wrapper row",
	Rows:  "wrapper rows",
	Items: "wrappers and distributions",
	File:  "wrapper file",
	Files: "wrapper files",
	Sources: "gradle/wrapper/gradle-wrapper.properties, .mvn/wrapper/maven-wrapper.properties or " +
		".bazelversion",
	Unread: "its wrapper files were not read",
}, map[warnCode]string{
	warnPropertiesRefused: "the wrapper refuses this properties file, because Java cannot load " +
		"it, it sets no distributionUrl, it sets a distributionBase or zipStoreBase other than " +
		"the wrapper's user home or PROJECT, or it sets a distributionPath or zipStorePath with a " +
		"NUL character, so its URL and checksum values are not reported, and " +
		"it is listed only when it is a Maven file in which an mvnw script still finds a " +
		"distributionUrl, with distribution_url_credential read from the scripts' URLs",
	warnPropertiesUndecided: "the Java releases a wrapper can run on read this properties file " +
		"differently, or it sets a Gradle networkTimeout, retries or retryBackOffMs that is not a " +
		"number, which later Gradle wrappers refuse and earlier ones ignore, or it is a Gradle file " +
		"with no distributionUrl that sets the urlRoot, distributionName, distributionVersion and " +
		"distributionClassifier only wrappers before Gradle 3.0 read, or it sets a " +
		"distributionPath or zipStorePath with a character other than the ASCII letters, digits, " +
		"spaces, dots, underscores, hyphens and slashes that every system accepts, so its URL and " +
		"checksum values are not reported, and it is listed only when it is a Maven file in which " +
		"an mvnw script still finds a distributionUrl, with distribution_url_credential 1 when a " +
		"script's URL, or the jar's when every Java release reads the file one way, has a " +
		"credential, 0 when none has and every Java release reads the file one way, and NULL " +
		"otherwise",
	warnReadersDiffer: "the wrapper jar, the mvnw script and mvnw.cmd read some of the values " +
		"this table reports from this file differently, so those values are not reported",
	warnValuesDropped: "values in this file, or names on disk, are not in a form this table " +
		"reads exactly or contain a known credential format, so they are not reported, and the " +
		"row is listed without them",
	warnEntriesTruncated: "this folder, or a distribution directory in it, has more entries than " +
		"this scan reads, so distributions or files past the limit are not read, and the rows " +
		"they could change are incomplete",
	warnInstallUndecided: "a distribution directory in this folder has a marker, directory or " +
		"jar that is a symbolic link or could not be read, or files that do not settle the " +
		"answer, such as markers for only some of its locks, two jars of one kind, a jar that is " +
		"not a zip, or a jar with a copy of its version file for later Java releases, so whether " +
		"the wrapper reuses it, or the version its files state, is not reported",
	warnVersionDiffers: "a distribution in this folder has names or files that state different " +
		"versions, so the versions that disagree are not reported",
	warnHashUnavailable: "this process cannot compute MD5, as under GODEBUG=fips140=only, so " +
		"distribution_hash, the directory name the Gradle wrapper derives from the URL, is not " +
		"reported, and the row does not join its home row, whatever the URL is",
	warnBazelReadersDiffer: "Bazelisk and Bazel's packaged bazel launcher read the first line of " +
		"this .bazelversion differently, because it has leading or trailing spaces or tabs, a " +
		"carriage return or a NUL byte, so the version it selects is not reported",
	warnBazeliskrcNotModeled: "the .bazeliskrc settings this project's Bazelisk reads set " +
		"BAZELISK_HOME, BAZELISK_HOME_<OS>, BAZELISK_WRAPPER_DIRECTORY or BAZELISK_SKIP_WRAPPER, " +
		"which this table does not follow, so the home rows describe the default cache, and the " +
		"wrapper is not reported when BAZELISK_WRAPPER_DIRECTORY or BAZELISK_SKIP_WRAPPER is set",
	warnBazeliskrcUnread: "the nearest .bazeliskrc or ~/.bazeliskrc, which Bazelisk reads for " +
		"this project, was not read, so the values it can set are not reported",
	warnBazelWrapperUndecided: "which tools/bazel wrapper Bazelisk runs for this project is not " +
		"decided, because the project root has no MODULE.bazel, REPO.bazel, WORKSPACE.bazel or " +
		"WORKSPACE, a wrapper Bazelisk tries first is there, or tools/bazel was not read, so " +
		"wrapper_file_sha256 is not reported",
	warnBazeliskLegacy: "recorded project directories for Bazel binaries that Bazelisk 1.17.0 " +
		"and earlier downloaded are beside this folder, in a layout later releases neither read " +
		"nor run, so they are counted, whether or not each still holds its binary, and not listed",
	warnBazeliskLegacyTruncated: "recorded project directories for Bazel binaries that Bazelisk " +
		"1.17.0 and earlier downloaded beside this folder are more than this scan lists, so the " +
		"bazelisk_legacy_downloads count stops at the limit, and the rows of this folder stay complete",
	warnDistsElsewhere: "recorded project distributions in this folder are stored with a cloud " +
		"storage provider, or on a network or userspace filesystem unlike this account's home, and " +
		"were not read, so they are not listed",
})
