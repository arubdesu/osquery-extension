package php_packages

import "github.com/macadmins/osquery-extension/pkg/projectscan"

// warnCode is the scan's finding code, which this table extends with its own.
type warnCode = projectscan.Code

// The warning column contains a sentence chosen from a closed catalog plus integers and values
// from closed sets, and nothing else. pkg/projectscan owns the codes for the account roster, the
// project lists, storage and the output caps, and this file adds the ones for what the Composer
// readers find. The codes other lockfile tables report too keep their names.
const (
	warnLockfileMalformed       warnCode = "php_lockfile_malformed"
	warnLockfileUnsupported     warnCode = "php_lockfile_unsupported"
	warnInstalledMalformed      warnCode = "php_installed_malformed"
	warnLockfileNotSelected     warnCode = "php_lockfile_not_selected"
	warnLockfileDisabled        warnCode = "php_lockfile_disabled"
	warnLockfileNoDevList       warnCode = "php_lockfile_no_dev_list"
	warnLockfileRecordUnchecked warnCode = "php_lockfile_install_record_unchecked"
	warnSettingsUnusable        warnCode = "php_settings_unusable"
	warnSettingsChanged         warnCode = "php_settings_changed"
	warnVendorDirUnread         warnCode = "php_vendor_dir_unread"
	warnHomeUndecided           warnCode = "php_composer_home_undecided"
	warnHomeUnread              warnCode = "php_composer_home_unread"
	warnHomeUndetermined        warnCode = "php_composer_home_undetermined"
	warnHomeAuthUnread          warnCode = "php_composer_auth_unread"
	warnProjectAuthUnread       warnCode = "php_project_auth_unread"
	warnEntriesDropped          warnCode = "entries_dropped"
	warnValuesDropped           warnCode = "values_dropped"
	warnEntriesTruncated        warnCode = "entries_truncated"
	// warnSourceDirElsewhere is about an install record below a directory in the project or Composer
	// home that is a mount on a network or userspace filesystem the account's home is not on.
	// Nothing below that directory is opened, so whether the record is there is not known.
	warnSourceDirElsewhere warnCode = "source_directory_stored_elsewhere"
)

// warnSentences has the one sentence each code renders as: the scan's, worded for packages,
// and this table's own.
var warnSentences = projectscan.Catalogue(projectscan.Vocabulary{
	Row:     "package row",
	Rows:    "package rows",
	Items:   "packages",
	File:    "Composer file",
	Files:   "Composer files",
	Sources: "composer.lock, install record or composer.phar",
	Unread:  "its Composer files list no packages or were not read",
}, map[warnCode]string{
	warnLockfileMalformed: "Composer 2.11.4 refuses this composer.lock or does not read it as a " +
		"lock file, so none of its packages are listed",
	warnLockfileUnsupported: "this composer.lock lists its packages or aliases in a form Composer " +
		"may read and this table does not, so none of its packages are listed",
	warnInstalledMalformed: "Composer 2.11.4 refuses this install record, so none of its " +
		"packages are listed",
	warnLockfileNotSelected: "this composer.lock has no composer.json beside it, so Composer " +
		"run in this directory does not read it; its packages are listed as incomplete",
	warnLockfileDisabled: "the Composer settings set the lock option to false, so Composer " +
		"ignores this composer.lock, and its packages are listed as incomplete",
	warnLockfileNoDevList: "this composer.lock has no packages-dev list, so Composer refuses it " +
		"for an install with dev requirements, the default, and reads it only with --no-dev; its " +
		"packages are listed as incomplete",
	warnLockfileRecordUnchecked: "an install record Composer loads before this composer.lock, " +
		"the project's or the Composer home's global one, was not fully read, or lists a plugin, or " +
		"a package whose type is not reported, that no allow-plugins value or rule allows or " +
		"denies, a plugin without the extra.class or, for a composer-plugin, the " +
		"composer-plugin-api requirement Composer needs to load it, or a package with a " +
		"version that is not a string, a target-dir with a NUL character or a dependency " +
		"constraint in a form this table does not check, or, beside a plugin not refused, a " +
		"package or this project's composer.json with an autoload in a form this table does not check, where Composer may ask " +
		"an interactive user or stop before it reads this composer.lock; its packages are " +
		"listed as incomplete",
	warnSettingsUnusable: "this Composer settings file, the project's composer.json, the Composer " +
		"home's composer.json or the Composer home's config.json, could not be parsed, sets " +
		"vendor-dir, allow-plugins or lock in a form this table does not read, or is a " +
		"composer.json with a member of a type Composer's schema refuses or a config member " +
		"Composer may stop on, or a config.json with a form Composer may stop on, so a value that depends on it, a " +
		"plugin_allowed, a vendor-dir, whether Composer reads composer.lock, or the location " +
		"preferred-install decides, is not reported",
	warnSettingsChanged: "this Composer home's composer.json changed between the two reads this " +
		"scan made of it, for the home's settings and for the home as a project, so a global " +
		"plugin's plugin_allowed is not reported",
	warnVendorDirUnread: "the vendor-dir Composer uses here is outside the relative paths this " +
		"table reads, or depends on a Composer file that could not be read or parsed, so the " +
		"install record is not read and none of its packages are listed",
	warnHomeUndecided: "this account has both .composer and .config/composer, or only " +
		".config/composer, and which one Composer uses depends on XDG_ variables in its " +
		"environment or on a .config/composer this scan could not open, so each of the two " +
		"that is there is listed, no plugin_allowed is reported " +
		"and the packages are listed as incomplete",
	warnHomeUnread: "this Composer home could not be opened, is a symbolic link this scan does " +
		"not follow, or is stored with a cloud storage provider or on a network or userspace " +
		"filesystem unlike this account's home, so its global packages are not listed and its " +
		"settings are not known",
	warnHomeUndetermined: "the roaming application data folder, where Composer keeps its home on " +
		"Windows, could not be determined or is not the conventional one in the profile, so the " +
		"global packages are not listed and the Composer home's settings are not known",
	warnHomeAuthUnread: "this Composer home has an auth.json, which Composer merges into its " +
		"settings and which can set vendor-dir, allow-plugins, lock and preferred-install or stop " +
		"Composer, or a composer.json that is a symbolic link, beside whose target Composer reads " +
		"an auth.json that can stop it, and this table never reads an auth.json because it " +
		"contains credentials, so no plugin_allowed is reported and the packages are listed as " +
		"incomplete",
	warnProjectAuthUnread: "this project has an auth.json beside its composer.json, or may have " +
		"one, which Composer reads before composer.lock and any plugin and stops on when it " +
		"cannot read or decode it, and this table never reads it because it contains " +
		"credentials, so the lock file's packages are listed as incomplete and a plugin_allowed " +
		"is not reported",
	warnEntriesDropped: "entries in this Composer file have a name or version outside the " +
		"forms this table reports, longer than it reports, or containing a known credential " +
		"format, and are not listed",
	warnValuesDropped: "values in this Composer file, a package's version, type, location, reference, " +
		"checksum, dependency type or plugin_allowed, the plugin API version or vendor-dir, are " +
		"outside their grammar, longer than this table reports, in a form it does not model, " +
		"such as an hg, svn, fossil or perforce source, contain a known credential format, or " +
		"depend on a Composer setting this table does not know or model, such as a " +
		"preferred-install other than dist, which may make Composer take a source over a dist, an " +
		"empty allow-plugins, where Composer asks or stops, or a Composer home whose settings " +
		"this table could not fully check, so they are not reported and the packages are listed " +
		"without them",
	warnEntriesTruncated: "this Composer file lists more packages than this scan reads, so " +
		"packages past the limit are not listed",
	warnSourceDirElsewhere: "the directory of this Composer file is on a network or userspace " +
		"filesystem, unlike this account's home, and was not read, so whether the file is there is " +
		"not known, and anything it records is missing from this project's rows",
})
