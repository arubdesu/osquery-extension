package php_packages

import (
	"regexp"

	"github.com/macadmins/osquery-extension/pkg/jsonscan"
)

// RootPackageLoader::load creates the root package's repositories from the merged settings
// before Factory::createComposer loads any plugin (Factory.php:401,457 and
// RootPackageLoader.php:201 at 2.11.4). Config::merge drops a `repositories` entry that disables
// a repository by name and stores every other one, and no file that sets `repositories` is merged
// after a composer.json (Config.php:305-345). RepositoryFactory::createRepos throws for a stored
// entry that is not an array or has no `type`, and passes the `type` to
// RepositoryManager::createRepository, which takes a string under strict_types, so another type
// is a TypeError, and throws for a type RepositoryFactory::manager does not register, matched as
// an exact array key, so with its case and white space (RepositoryFactory.php:105-171 and
// RepositoryManager.php:129-149). The repository's constructor then runs, and FilterRepository's
// when the entry sets `only`, `exclude` or `canonical`. This file does not model which entries
// those throw on. It takes a small set of forms it checked against them as ones Composer does not
// stop on, and any other entry as one it may stop on.

// vcsRepositoryTypes are the types RepositoryFactory::manager registers for VcsRepository at
// 2.11.4 (RepositoryFactory.php:117-128). `forgejo`, which composer-schema.json lists and
// VcsRepository has a driver for, is not one, so createRepository throws for it. The
// VcsRepository constructor picks no driver: it reads `url`, `type`, `only-branches` and
// `exclude-branches` (VcsRepository.php:87-117).
var vcsRepositoryTypes = map[string]bool{"vcs": true, "git": true, "bitbucket": true,
	"git-bitbucket": true, "github": true, "gitlab": true, "svn": true, "fossil": true,
	"perforce": true, "hg": true}

// composerRepositoryURL is the form of a `composer` repository `url` taken as one the
// ComposerRepository constructor does not throw on (ComposerRepository.php:181-201 at 2.11.4): an
// http or https scheme, so the constructor does not resolve it with realpath against the working
// directory, then a host of ASCII letters, digits, `.`, `_`, `~` and `-` alone, so rtrim leaves
// it non-empty and parse_url, which fails on an empty host or a port it cannot read, finds the
// scheme, then nothing, or a `/`, `?` or `#` and characters other than a line feed.
var composerRepositoryURL = regexp.MustCompile(`^https?://[A-Za-z0-9._~-]+(?:[/?#].*)?$`)

// repositoriesMayStop reports whether Composer may stop on a composer.json's `repositories`, the
// last of a repeated key, when it creates the root package's repositories, as the comment at the
// top of this file describes: an entry repositoryChecked does not take, or an object
// `repositories` with more keys of such an entry than phpValuesAll tracks. A `repositories` that
// is not a PHP array is left to checkManifestSchema.
func repositoriesMayStop(top []byte) bool {
	repositories := jsonscan.Member(top, "repositories")
	if !phpArray(repositories) {
		return false
	}
	all, decided := phpValuesAll(repositories, repositoryChecked)
	return !all || !decided
}

// disablesRepository reports whether value, one `repositories` value as json_decode stores it, is
// one Config::merge takes as disabling a repository by name and does not store: `false`, or an
// object with one member, the last of a repeated key, whose value is `false`
// (Config.php:311-320 at 2.11.4).
func disablesRepository(value []byte) bool {
	if string(value) == "false" {
		return true
	}
	members, exceeded, ok := orderedMembers(value, 1)
	return ok && !exceeded && len(members) == 1 && string(members[0].value) == "false"
}

// repositoryChecked reports whether entry, one `repositories` value as json_decode stores it, is
// in a form this file checked as one Composer does not stop on before it loads any plugin: one
// disablesRepository takes, or an object whose only members are `type`, `canonical`, `only`,
// `exclude` and the members its type names below, each checked on the last of a repeated key:
//   - `type` the string `composer`, `path`, `package` or one of vcsRepositoryTypes, as decoded;
//   - `canonical`, when present, a boolean, and at most one of `only` and `exclude`, a list of
//     strings, which FilterRepository's constructor and BasePackage::packageNamesToRegexp take
//     (FilterRepository.php:41-59 and BasePackage.php:268-290);
//   - for `composer`, a `url` composerRepositoryURL matches;
//   - for `path` and each of vcsRepositoryTypes, a string `url` that does not start with `~`, as
//     Platform::expandPath replaces a leading `~/` with the user's directory and throws when it
//     finds none (VcsRepository.php:104, PathRepository.php:112-125 and Platform.php:292-339),
//     and for `path`, an `options`, when present, that is an object, on which the constructor
//     sets `relative`;
//   - for `package`, a `package` that is an object or a list, the PHP array key() takes
//     (PackageRepository.php:46-49).
//
// So `pear`, whose constructor always throws, `artifact`, whose constructor throws when PHP has no
// zip extension, which the table cannot see, `forgejo` and every other type are not taken
// (PearRepository.php:28-30 and ArtifactRepository.php:45-47), and neither are members such as
// `only-branches` and `exclude-branches`, which the VcsRepository constructor refuses outside a
// list of strings, `filter`, which the ComposerRepository one refuses outside its forms
// (VcsRepository.php:544-559 and ComposerRepository.php:234,241-272), and `name`.
func repositoryChecked(entry []byte) bool {
	if disablesRepository(entry) {
		return true
	}
	if len(entry) == 0 || entry[0] != '{' {
		return false
	}
	typeText, _ := jsonText(jsonscan.Member(entry, "type"))
	repositoryType := string(typeText)
	isPath, isPackage := repositoryType == "path", repositoryType == "package"
	if !isPath && !isPackage && repositoryType != "composer" && !vcsRepositoryTypes[repositoryType] {
		return false
	}
	known := true
	read := jsonscan.Members(entry, func(key string, _ []byte) bool {
		switch key {
		case "type", "canonical", "only", "exclude":
		case "url":
			known = !isPackage
		case "package":
			known = isPackage
		case "options":
			known = isPath
		default:
			known = false
		}
		return known
	})
	if !read || !known {
		return false
	}
	if canonical := jsonscan.Member(entry, "canonical"); canonical != nil &&
		string(canonical) != "true" && string(canonical) != "false" {
		return false
	}
	only, exclude := jsonscan.Member(entry, "only"), jsonscan.Member(entry, "exclude")
	if only != nil && exclude != nil {
		return false
	}
	for _, filter := range [][]byte{only, exclude} {
		if filter != nil && (filter[0] != '[' || stringValues(filter) != schemaPassed) {
			return false
		}
	}
	if isPackage {
		return phpArray(jsonscan.Member(entry, "package"))
	}
	url, isString := jsonText(jsonscan.Member(entry, "url"))
	if !isString {
		return false
	}
	if repositoryType == "composer" {
		return composerRepositoryURL.Match(url)
	}
	options := jsonscan.Member(entry, "options")
	return (len(url) == 0 || url[0] != '~') && (options == nil || options[0] == '{')
}
