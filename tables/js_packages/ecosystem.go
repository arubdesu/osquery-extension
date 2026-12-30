package js_packages

import (
	"regexp"
	"strings"
)

// The values of the ecosystem column: which registry or tool catalog a package's name belongs to.
// npm is a name of the npm registry's namespace, wherever the package is fetched from: npm's
// registry, another registry, git, a URL or a local path. jsr is a name of the JSR registry's, in a
// deno.lock. The others are the tools pnpm installs from outside npm, each spelled as the version in its lockfile key starts, where the name is one
// the project chose, or for runtime the name of a program pnpm downloads from its own releases.
const (
	ecosystemNPM           = "npm"
	ecosystemJSR           = "jsr"
	ecosystemRuntime       = "runtime"
	ecosystemAqua          = "aqua"
	ecosystemGitHubRelease = "gh-release"
	ecosystemCrate         = "crate"
)

// allowedEcosystems is the closed set publish checks the ecosystem column against. A format whose
// packages have names of another namespace adds its value here and sets candidate.ecosystem.
var allowedEcosystems = map[string]struct{}{ecosystemNPM: {}, ecosystemJSR: {},
	ecosystemRuntime: {}, ecosystemAqua: {}, ecosystemGitHubRelease: {}, ecosystemCrate: {}}

// pnpmToolSchemes are the schemes pnpm writes before the version of a package from outside npm
// (Prefix in crates/lockfile/src/pkg_ver_peer.rs at v12.30.1 and v13.0.0-alpha.0). tool is another
// spelling pnpm reads as runtime (crates/tool-protocol/src/lib.rs at v13.0.0-alpha.0).
var pnpmToolSchemes = map[string]string{"runtime": ecosystemRuntime, "tool": ecosystemRuntime,
	"aqua": ecosystemAqua, "gh-release": ecosystemGitHubRelease, "crate": ecosystemCrate}

// pnpmUnlistedSchemes are the other schemes that pnpm reserves, so that no named registry has one
// as its name (RESERVED_VERSION_PREFIXES in crates/deps-path/src/registry_qualified.rs at
// v13.0.0-alpha.0), and that name no source this table reads.
var pnpmUnlistedSchemes = map[string]bool{"catalog": true, "custom": true, "jsr": true, "pkg": true}

// pnpmSchemeRe matches what stands before the first colon of a key's version when it is a scheme,
// which the `git@github.com` of an ssh location is not.
var pnpmSchemeRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9+._-]*$`)

// pnpmEcosystem returns the ecosystem of a `packages:` key in the layout of 9.0, and false for a
// key whose version starts with a scheme that is none of a tool's, a source's or a named
// registry's, so the namespace of its name is not known. A named registry serves npm packages, and
// a git repository, a URL or a path has one.
func pnpmEcosystem(key string) (string, bool) {
	_, version := splitLockKey(pnpmWithoutSuffix(key))
	scheme, _, found := strings.Cut(version, ":")
	if !found || !pnpmSchemeRe.MatchString(scheme) {
		return ecosystemNPM, true
	}
	if ecosystem, tool := pnpmToolSchemes[scheme]; tool {
		return ecosystem, true
	}
	if pnpmSourceProtocols[scheme] || scheme == "ssh" || strings.HasPrefix(scheme, "git+") {
		return ecosystemNPM, true
	}
	if pnpmUnlistedSchemes[scheme] {
		return "", false
	}
	_, qualified := pnpmRegistryQualified(version)
	return ecosystemNPM, qualified
}
