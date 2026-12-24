package rust_packages

import (
	"fmt"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/macadmins/osquery-extension/pkg/tomlscan"
)

// parseText parses a Cargo.lock given as text.
func parseText(text string) parseResult { return parseCargo([]byte(text)) }

// entryNamed returns the listed entry with a name, and reports whether there is one.
func entryNamed(result parseResult, name string) (lockEntry, bool) {
	for _, entry := range result.Entries {
		if entry.Name == name {
			return entry, true
		}
	}
	return lockEntry{}, false
}

// TestFormatVersions: version 3 and 4 are read as declared, any other number Cargo 0.101.0 does
// not read on its stable channel is unsupported, and a value Cargo cannot deserialize as an
// unsigned 32-bit number is malformed.
func TestFormatVersions(t *testing.T) {
	body := registryPackage("idna", "1.0.3")
	for declared, want := range map[string]string{
		"3": "read", "4": "read", "0x4": "read", "1": "unsupported", "2": "unsupported",
		"5": "unsupported", "7": "unsupported", "4294967295": "unsupported", "-1": "malformed",
		"4294967296": "malformed", "4.0": "malformed", `"4"`: "malformed", "true": "malformed",
	} {
		result := parseText("version = " + declared + "\n\n" + body)
		got := "read"
		switch {
		case result.Malformed:
			got = "malformed"
		case result.Unsupported:
			got = "unsupported"
		}
		if got != want {
			t.Errorf("version = %s: %s, want %s", declared, got, want)
		}
		if got == "read" {
			entry, _ := entryNamed(result, "idna")
			if want := map[string]string{"3": "3", "4": "4", "0x4": "4"}[declared]; entry.LockfileVersion != want {
				t.Errorf("version = %s: lockfile_version %q, want %q", declared, entry.LockfileVersion, want)
			}
		}
	}
}

// TestSources: each source kind Cargo writes is read as a kind and a host, and a package with no
// source is local.
func TestSources(t *testing.T) {
	commit := strings.Repeat("c", 40)
	for source, want := range map[string][2]string{
		cratesIO:                          {kindRemote, "github.com"},
		"sparse+https://index.crates.io/": {kindRemote, "index.crates.io"},
		"sparse+https://crates.corp.example.com:8443/api/":     {kindRemote, "crates.corp.example.com:8443"},
		"git+https://github.com/o/r#" + commit:                 {kindGit, "github.com"},
		"git+https://github.com/o/r?branch=main#" + commit:     {kindGit, "github.com"},
		"git+https://github.com/o/r?tag=v1.0.0#" + commit:      {kindGit, "github.com"},
		"git+https://github.com/o/r?rev=abc123#" + commit:      {kindGit, "github.com"},
		"git+ssh://git@git.corp.example.com/o/r.git#" + commit: {kindGit, "git.corp.example.com"},
		"git+file:///srv/repos/r#" + commit:                    {kindGit, ""},
		"registry+file:///srv/index":                           {kindLocal, ""},
		"path+file:///home/alice/crates/demo":                  {kindLocal, ""},
	} {
		result := parseText(cargoLock("[[package]]\nname = \"demo\"\nversion = \"1.0.0\"\nsource = " +
			strconv.Quote(source) + "\n"))
		entry, found := entryNamed(result, "demo")
		if !found || entry.Kind != want[0] || entry.Host != want[1] || result.DroppedValues != 0 ||
			result.Unchecked != 0 {
			t.Errorf("%s: %+v, want %v", source, result, want)
		}
	}
	result := parseText(cargoLock(appPackage, registryPackage("idna", "1.0.3")))
	if entry, _ := entryNamed(result, "app"); entry.Kind != kindLocal || entry.Host != "" {
		t.Errorf("a package with no source = %+v, want local", entry)
	}
}

// TestRecordsWithNULInTheirNameOrVersionAreDistinct: Cargo compares a record's name, version and
// source as separate fields, so two records whose parts would join to one text are not a repeat.
func TestRecordsWithNULInTheirNameOrVersionAreDistinct(t *testing.T) {
	result := parseText(cargoLock(registryPackage("idna", "1.0.3"),
		"[[package]]\nname = \"ghost\"\nversion = \"bad\\u0000x\"\n\n",
		"[[package]]\nname = \"ghost\\u0000bad\"\nversion = \"x\"\n\n"))
	if _, found := entryNamed(result, "idna"); result.Malformed || !found {
		t.Errorf("result = %+v, want idna listed and the file not malformed", result)
	}
}

// TestSourcesCargoRefuses: a source with no `+`, a kind Cargo does not read, no URL scheme where
// rust-url needs one, or an https URL with an empty host makes the file malformed, as does such a source in a dependency edge,
// a `[replace]` target or a `[metadata]` key, and an edge whose third part is not in parentheses.
func TestSourcesCargoRefuses(t *testing.T) {
	for _, source := range []string{"https://github.com/o/r", "hg+https://example.com/r",
		"registry+github.com/rust-lang/crates.io-index", "registry+", "sparse+index", "",
		"registry+https://:::/bad", "git+https://@/o/r", "registry+https://\\:443/index"} {
		result := parseText(cargoLock("[[package]]\nname = \"demo\"\nversion = \"1.0.0\"\nsource = " +
			strconv.Quote(source) + "\n"))
		if !result.Malformed {
			t.Errorf("%q: %+v, want malformed", source, result)
		}
	}
	for name, edge := range map[string]string{
		"a bare third part": "demo 1.0.0 registry+https://x/", "an unclosed source": "demo 1.0.0 (registry+https://x/",
		"a refused source": "demo 1.0.0 (nope)", "empty parentheses": "demo 1.0.0 ()",
	} {
		result := parseText(cargoLock(registryPackage("demo", "1.0.0"),
			"[[package]]\nname = \"app\"\nversion = \"0.1.0\"\ndependencies = ["+strconv.Quote(edge)+"]\n"))
		if !result.Malformed {
			t.Errorf("%s: %+v, want malformed", name, result)
		}
	}
	result := parseText("[metadata]\n\"checksum demo 1.0.0 (nope)\" = \"x\"\n\n" + registryPackage("demo", "1.0.0"))
	if !result.Malformed {
		t.Errorf("a refused metadata key: %+v, want malformed", result)
	}
}

// TestAPathSourceWithAnEmptyHostIsRefused: Cargo parses a path source's URL with Url::parse, which
// refuses an https URL with an empty host, so the file is malformed, while a file URL is read.
func TestAPathSourceWithAnEmptyHostIsRefused(t *testing.T) {
	for source, malformed := range map[string]bool{"path+https://:443/index": true, "path+https://alice@/x": true,
		"path+file:///srv/crate": false} {
		result := parseText(cargoLock("[[package]]\nname = \"demo\"\nversion = \"1.0.0\"\nsource = " +
			strconv.Quote(source) + "\n"))
		if result.Malformed != malformed {
			t.Errorf("%q: %+v, want malformed %v", source, result, malformed)
		}
	}
}

// TestASourceWithNoSchemeAfterItsSpacesIsRefused: rust-url removes only leading and trailing
// spaces and C0 controls, tabs and newlines before it reads the scheme, so a URL with a space
// inside and no scheme is a relative URL Cargo refuses, while a scheme after a removable space is
// read.
func TestASourceWithNoSchemeAfterItsSpacesIsRefused(t *testing.T) {
	for source, malformed := range map[string]bool{"registry+relative index": true, "git+a b/c": true,
		"registry+ https://example.com/index": false, "registry+\thttps://example.com/index": false} {
		result := parseText(cargoLock("[[package]]\nname = \"demo\"\nversion = \"1.0.0\"\nsource = " +
			strconv.Quote(source) + "\n"))
		if result.Malformed != malformed {
			t.Errorf("%q: %+v, want malformed %v", source, result, malformed)
		}
	}
}

// TestSourceChecks: a password, a user other than git, a credential or an unexplained query is a
// dropped value with the host still reported, and a URL outside the allowlist is listed with no
// host and counted as unchecked.
func TestSourceChecks(t *testing.T) {
	commit := strings.Repeat("c", 40)
	for source, want := range map[string]struct {
		host               string
		dropped, unchecked int
	}{
		"git+https://user:secret@git.corp.example.com/o/r#" + commit:    {"git.corp.example.com", 1, 0},
		"git+https://alice@git.corp.example.com/o/r#" + commit:          {"git.corp.example.com", 1, 0},
		"git+https://git.corp.example.com/o/r?token=x#" + commit:        {"git.corp.example.com", 1, 0},
		"git+https://git.corp.example.com/o/r?branch=a&lfs=x#" + commit: {"git.corp.example.com", 1, 0},
		"registry+https://GitHub.com/rust-lang/crates.io-index":         {"", 0, 1},
		"registry+https://example.com/index?token=x":                    {"", 0, 1},
		"git+https://example.com:443/o/r#" + commit:                     {"", 0, 1},
		"git+https://xn--bcher-kva.example/o/r#" + commit:               {"", 0, 1},
		"git+git://example.com/o/r#" + commit:                           {"", 0, 1},
		"registry+https://example.com/a/../index":                       {"", 0, 1},
		"path+https://example.com/x":                                    {"", 0, 1},
	} {
		result := parseText(cargoLock("[[package]]\nname = \"demo\"\nversion = \"1.0.0\"\nsource = " +
			strconv.Quote(source) + "\n"))
		entry, found := entryNamed(result, "demo")
		if !found || entry.Host != want.host || result.DroppedValues != want.dropped ||
			result.Unchecked != want.unchecked {
			t.Errorf("%s: %+v, want host %q, %d dropped, %d unchecked", source, result, want.host,
				want.dropped, want.unchecked)
		}
	}
}

// TestRecordsCargoRefuses: a structure, a duplicate or a version Cargo refuses makes the file
// malformed, and a package with no source and a version Cargo refuses is dropped, as Cargo skips
// it when the workspace no longer has it and refuses the file otherwise.
func TestRecordsCargoRefuses(t *testing.T) {
	demo := "[[package]]\nname = \"demo\"\nversion = \"1.0.0\"\n"
	for name, text := range map[string]string{
		"no name":                          cargoLock("[[package]]\nversion = \"1.0.0\"\n"),
		"no version":                       cargoLock("[[package]]\nname = \"demo\"\n"),
		"a numeric name":                   cargoLock("[[package]]\nname = 1\nversion = \"1.0.0\"\n"),
		"a numeric checksum":               cargoLock(demo + "checksum = 1\n"),
		"dependencies of numbers":          cargoLock(demo + "dependencies = [1]\n"),
		"a dependency string":              cargoLock(demo + "dependencies = \"idna\"\n"),
		"package as a table":               "version = 4\n[package]\nname = \"demo\"\nversion = \"1.0.0\"\n",
		"root as a string":                 "root = \"demo\"\n",
		"a duplicate":                      cargoLock(registryPackage("idna", "1.0.3"), registryPackage("idna", "1.0.3")),
		"a duplicate path package":         cargoLock(demo, "\n"+demo),
		"a registry version Cargo refuses": cargoLock(registryPackage("idna", "1.0")),
		"a leading zero":                   cargoLock(registryPackage("idna", "01.0.0")),
		"a number past 64 bits":            cargoLock(registryPackage("idna", "18446744073709551616.0.0")),
		"a replaced package with dependencies": cargoLock(strings.Replace(registryPackage("idna", "1.0.3"),
			"\n\n", "\nreplace = \"other\"\ndependencies = []\n\n", 1)),
		"metadata of a number":      "[metadata]\nx = 1\n\n" + demo,
		"metadata as a string":      "metadata = \"x\"\n\n" + demo,
		"a patch with no unused":    cargoLock(demo) + "\n[patch]\n",
		"an unused patch version":   cargoLock(demo) + "\n[[patch.unused]]\nname = \"p\"\nversion = \"1\"\nsource = \"" + cratesIO + "\"\n",
		"an unused patch structure": cargoLock(demo) + "\n[[patch.unused]]\nname = \"p\"\n",
		"not UTF-8":                 cargoLock(demo) + "# \xff\n",
	} {
		if result := parseText(text); !result.Malformed {
			t.Errorf("%s: %+v, want malformed", name, result)
		}
	}
	result := parseText(cargoLock(registryPackage("idna", "1.0.3"),
		"[[package]]\nname = \"demo\"\nversion = \"1.0\"\n\n",
		cargoLock()[0:0]+"[[patch.unused]]\nname = \"p\"\nversion = \"1\"\n"))
	if result.Malformed || result.Dropped != 1 || len(result.Entries) != 1 {
		t.Errorf("a path package with a version Cargo refuses: %+v, want it dropped", result)
	}
	result = parseText(cargoLock(registryPackage("idna", "1.0.3"), registryPackage("idna", "1.0.3+build"),
		strings.Replace(registryPackage("idna", "1.0.3"), cratesIO, "sparse+https://index.crates.io/", 1),
		"[[package]]\nname = \"extra\"\nversion = \"1.0.0\"\nfuture = \"a key Cargo ignores\"\n"))
	if result.Malformed || len(result.Entries) != 4 {
		t.Errorf("records that differ by version or source: %+v, want four entries", result)
	}
}

// TestReplacedPackagesAreDropped: a package a `[replace]` table replaces is not listed and is
// counted, and its replacement is listed as a package of its own.
func TestReplacedPackagesAreDropped(t *testing.T) {
	result := parseText(cargoLock(strings.Replace(registryPackage("idna", "1.0.3"), "checksum = \""+
		testChecksum+"\"\n", "replace = \"idna 1.0.3 (git+https://github.com/o/idna#"+strings.Repeat("a", 40)+")\"\n", 1),
		"[[package]]\nname = \"idna\"\nversion = \"1.0.3\"\nsource = \"git+https://github.com/o/idna#"+
			strings.Repeat("a", 40)+"\"\n"))
	if result.Malformed || result.Dropped != 1 || len(result.Entries) != 1 || result.Entries[0].Kind != kindGit {
		t.Errorf("result = %+v, want the git replacement listed and the replaced package dropped", result)
	}
	// Cargo applies a replacement only when it finds the target, so a package whose target the
	// file does not have is built, and listed.
	result = parseText(cargoLock(strings.Replace(registryPackage("demo", "1.0.0"), "checksum = \""+
		testChecksum+"\"\n", "replace = \"demo 2.0.0\"\n", 1)))
	if entry, found := entryNamed(result, "demo"); result.Malformed || result.Dropped != 0 || !found || entry.Kind != kindRemote {
		t.Errorf("result = %+v, want a package whose replacement is absent listed", result)
	}
}

// TestAReplacementWithNoVersionAndTwoVersionsIsAbsent: lookup_id finds no package for an ID with
// no version when its name has two versions, so Cargo builds the package itself. A version with
// only a record with no source, which Cargo may skip, leaves the replacement possible.
func TestAReplacementWithNoVersionAndTwoVersionsIsAbsent(t *testing.T) {
	replacing := strings.Replace(registryPackage("idna", "1.0.3"), "checksum = \""+testChecksum+"\"\n",
		"replace = \"dep\"\n", 1)
	sourceless := "[[package]]\nname = \"dep\"\nversion = \"2.0.0\"\n\n"
	for name, test := range map[string]struct {
		packages []string
		listed   bool
	}{
		"two versions with sources": {[]string{replacing, registryPackage("dep", "1.0.0"), registryPackage("dep", "2.0.0")}, true},
		"one version":               {[]string{replacing, registryPackage("dep", "1.0.0")}, false},
		"a version with no source":  {[]string{replacing, registryPackage("dep", "1.0.0"), sourceless}, false},
	} {
		result := parseText(cargoLock(test.packages...))
		if _, found := entryNamed(result, "idna"); result.Malformed || found != test.listed {
			t.Errorf("%s: result = %+v, want idna listed %v", name, result, test.listed)
		}
	}
}

// TestAReplacementWithNoSourceAndTwoSourcesIsAbsent: lookup_id finds no package for an ID with no
// source when its name and version have two path packages, or no path package and two packages
// from a registry or git, so Cargo builds the package itself. A record with no source, which Cargo
// may keep as a path package, or a source with no key, which may be the other source, leaves the
// replacement possible.
func TestAReplacementWithNoSourceAndTwoSourcesIsAbsent(t *testing.T) {
	replacing := func(target string) string {
		return strings.Replace(registryPackage("idna", "1.0.3"), "checksum = \""+testChecksum+"\"\n",
			"replace = \""+target+"\"\n", 1)
	}
	withSource := func(version, source string) string {
		return "[[package]]\nname = \"dep\"\nversion = \"" + version + "\"\nsource = \"" + source + "\"\n\n"
	}
	git := withSource("1.0.0", "git+https://example.com/dep#"+strings.Repeat("a", 40))
	registry, pathA, pathB := registryPackage("dep", "1.0.0"), withSource("1.0.0", "path+file:///a"),
		withSource("1.0.0", "path+file:///b")
	unkeyed := withSource("1.0.0", "git+https://code.example/r?branch=%ff")
	sourceless := func(version string) string {
		return "[[package]]\nname = \"dep\"\nversion = \"" + version + "\"\n\n"
	}
	for name, test := range map[string]struct {
		packages []string
		listed   bool
	}{
		"a registry and a git source":           {[]string{replacing("dep 1.0.0"), registry, git}, true},
		"no version, two sources":               {[]string{replacing("dep"), registry, git}, true},
		"two path sources":                      {[]string{replacing("dep 1.0.0"), pathA, pathB}, true},
		"no version, another version unsourced": {[]string{replacing("dep"), registry, git, sourceless("2.0.0")}, true},
		"a path and a registry source":          {[]string{replacing("dep 1.0.0"), registry, pathA}, false},
		"two sources and one unsourced":         {[]string{replacing("dep 1.0.0"), registry, git, sourceless("1.0.0")}, false},
		"a git and an unkeyed git source":       {[]string{replacing("dep 1.0.0"), git, unkeyed}, false},
	} {
		result := parseText(cargoLock(test.packages...))
		if _, found := entryNamed(result, "idna"); result.Malformed || found != test.listed {
			t.Errorf("%s: result = %+v, want idna listed %v", name, result, test.listed)
		}
	}
}

// TestNamesWithNULAreKeptApart: a TOML string may hold NUL, and Cargo reads a record's name and an
// ID's version as any string (PackageId::try_new, TomlLockfilePackageId::from_str), so the edge
// `a b\x001.0.0` names name a and version b\x001.0.0, not the record a\x00b 1.0.0. It neither
// makes a format 1 file format 2 nor is a replacement's target.
func TestNamesWithNULAreKeptApart(t *testing.T) {
	nulRecord := "[[package]]\nname = \"a\\u0000b\"\nversion = \"1.0.0\"\nsource = \"" + cratesIO + "\"\n\n"
	plain := strings.Replace(registryPackage("idna", "1.0.3"), "checksum = \""+testChecksum+"\"\n", "", 1)
	edged := strings.Replace(plain, "\n\n", "\ndependencies = [\"a b\\u00001.0.0\"]\n\n", 1)
	result := parseText(edged + nulRecord + "[metadata]\n\"checksum idna 1.0.3 (" + cratesIO + ")\" = \"" +
		testChecksum + "\"\n\n")
	if entry, found := entryNamed(result, "idna"); result.Malformed || !found || entry.LockfileVersion != "1" ||
		!entry.ChecksumRecorded || entry.Checksum != testChecksum {
		t.Errorf("format 1 file: result = %+v, want idna in format 1 with its [metadata] checksum", result)
	}
	replacing := strings.Replace(plain, "\n\n", "\nreplace = \"a b\\u00001.0.0\"\n\n", 1)
	result = parseText(cargoLock(replacing, registryPackage("a", "2.0.0"), nulRecord))
	if _, found := entryNamed(result, "idna"); result.Malformed || !found || result.Dropped != 1 {
		t.Errorf("replacement: result = %+v, want idna listed and only a\\x00b dropped", result)
	}
}

// TestUndeclaredFormats: a file with no version is format 2 when a package with a source has a
// checksum, a dependency edge with no version names a package Cargo keeps, or an edge with a
// version and no source names exactly one package from a registry or git, format 1 when nothing
// does, and neither when only a reading of the packages with no source decides it.
func TestUndeclaredFormats(t *testing.T) {
	plain := strings.Replace(registryPackage("idna", "1.0.3"), "checksum = \""+testChecksum+"\"\n", "", 1)
	six := strings.Replace(registryPackage("six", "1.16.0"), "checksum = \""+testChecksum+"\"\n", "", 1)
	app := func(edges ...string) string {
		quoted := make([]string, 0, len(edges))
		for _, edge := range edges {
			quoted = append(quoted, strconv.Quote(edge))
		}
		return "[[package]]\nname = \"app\"\nversion = \"0.1.0\"\ndependencies = [" +
			strings.Join(quoted, ", ") + "]\n\n"
	}
	sixWithEdge := func(edge string) string {
		return strings.Replace(six, "\n\n", "\ndependencies = ["+strconv.Quote(edge)+"]\n\n", 1)
	}
	for name, testCase := range map[string]struct {
		text, want string
	}{
		"a format 1 file":                {plain + six + app("idna 1.0.3 ("+cratesIO+")") + "\n", "1"},
		"a registry checksum":            {registryPackage("idna", "1.0.3") + six + "\n", "2"},
		"a path package's checksum only": {plain + six + "[[package]]\nname = \"app\"\nversion = \"0.1.0\"\nchecksum = \"x\"\n\n", ""},
		"a short edge from a registry package to a registry package": {plain + sixWithEdge("idna") + "\n", "2"},
		"a short edge from a path package":                           {plain + six + app("idna") + "\n", ""},
		"a versioned edge from a registry package":                   {plain + sixWithEdge("idna 1.0.3") + "\n", "2"},
		// SourceId compares the kind first, so the git package, whose uppercase host leaves its
		// source with no key, is never the registry one, and the edge names two packages.
		"a versioned edge to a registry and a git package of one version": {plain +
			strings.Replace(plain, "source = \""+cratesIO+"\"", "source = \"git+https://EXAMPLE.com/o/r#"+
				strings.Repeat("a", 40)+"\"", 1) + sixWithEdge("idna 1.0.3") + "\n", "1"},
		"a versioned edge to a path package": {plain + strings.Replace(six, "\n\n",
			"\ndependencies = [\"app 0.1.0\"]\n\n", 1) + app() + "\n", "1"},
		// Cargo 1.40 and earlier wrote this for a package both on this disk and from a registry.
		// The edge, or the `replace` a `[replace]` with a path leaves, names the one on this disk, or
		// the registry one once the workspace has no idna.
		"a versioned edge to a path and a registry package of one version": {plain +
			"[[package]]\nname = \"idna\"\nversion = \"1.0.3\"\n\n" + app("idna 1.0.3") + "\n", ""},
		"a replace of a registry package by a path one": {strings.Replace(plain, "\n\n", "\nreplace = \"idna 1.0.3\"\n\n", 1) +
			"[[package]]\nname = \"idna\"\nversion = \"1.0.3\"\n\n" + six + "\n", ""},
		"a short edge to a path package only": {plain + strings.Replace(six, "\n\n",
			"\ndependencies = [\"app\"]\n\n", 1) + app() + "\n", ""},
		"one registry package and one newline":  {strings.TrimSuffix(plain, "\n"), "2"},
		"one registry package and two newlines": {plain + "\n", "1"},
		"one path package and one newline":      {strings.TrimSuffix(app(), "\n"), ""},
		"two registry packages and one newline": {plain + strings.TrimSuffix(six, "\n"), "1"},
		// Cargo keeps app's checksum, which makes the file format 2, or skips app and keeps one
		// package, which the newline rule makes format 2.
		"a path package's checksum, one registry package and one newline": {plain +
			"[[package]]\nname = \"app\"\nversion = \"0.1.0\"\nchecksum = \"x\"\n", "2"},
		"a path package's checksum, one registry package and two newlines": {plain +
			"[[package]]\nname = \"app\"\nversion = \"0.1.0\"\nchecksum = \"x\"\n\n", ""},
		"a path package's checksum, another without and one newline": {plain + app() +
			"[[package]]\nname = \"lib\"\nversion = \"0.1.0\"\nchecksum = \"x\"\n", ""},
		"a path package's checksum, two registry packages and one newline": {plain + six +
			"[[package]]\nname = \"app\"\nversion = \"0.1.0\"\nchecksum = \"x\"\n", ""},
	} {
		result := parseText(testCase.text)
		if result.Malformed || len(result.Entries) == 0 {
			t.Errorf("%s: %+v", name, result)
			continue
		}
		if got := result.Entries[0].LockfileVersion; got != testCase.want {
			t.Errorf("%s: lockfile_version %q, want %q", name, got, testCase.want)
		}
	}
}

// TestMetadataChecksums: a format 1 file keeps the `[metadata]` checksum of the key that names
// each package, `<none>` is no checksum, and a file with checksums there that Cargo reads as
// format 2 or later keeps none, while one whose format depends on the workspace reports no
// checksum and NULL for whether it has one.
func TestMetadataChecksums(t *testing.T) {
	plain := func(name, version string) string {
		return strings.Replace(registryPackage(name, version), "checksum = \""+testChecksum+"\"\n", "", 1)
	}
	other := strings.Repeat("b", 64)
	metadata := "[metadata]\n\"checksum idna 1.0.3 (" + cratesIO + ")\" = \"" + testChecksum + "\"\n" +
		"\"checksum six 1.16.0 (registry+https://github.com/rust-lang/crates.io-index/)\" = \"<none>\"\n" +
		"\"checksum gone 1.0.0 (" + cratesIO + ")\" = \"" + other + "\"\n" +
		"\"other\" = \"preserved\"\n"
	result := parseText(plain("idna", "1.0.3") + plain("six", "1.16.0") + metadata)
	idna, _ := entryNamed(result, "idna")
	six, _ := entryNamed(result, "six")
	if result.ChecksumsIgnored || idna.LockfileVersion != "1" || !idna.ChecksumRecorded ||
		idna.Checksum != testChecksum || six.ChecksumRecorded || six.ChecksumUnknown {
		t.Errorf("format 1: %+v", result)
	}

	result = parseText(registryPackage("idna", "1.0.3") + plain("six", "1.16.0") + metadata)
	idna, _ = entryNamed(result, "idna")
	if !result.ChecksumsIgnored || idna.LockfileVersion != "2" || idna.ChecksumRecorded || idna.ChecksumUnknown {
		t.Errorf("format 2 with metadata: %+v, want every checksum discarded", result)
	}
	result = parseText("version = 3\n" + metadata + "\n" + registryPackage("idna", "1.0.3"))
	if idna, _ = entryNamed(result, "idna"); !result.ChecksumsIgnored || idna.ChecksumRecorded || idna.ChecksumUnknown {
		t.Errorf("format 3 with metadata: %+v, want every checksum discarded", result)
	}
	result = parseText(plain("idna", "1.0.3") + plain("six", "1.16.0") +
		"[[package]]\nname = \"app\"\nversion = \"0.1.0\"\ndependencies = [\"idna\"]\n\n" + metadata)
	if idna, _ = entryNamed(result, "idna"); !result.ChecksumsIgnored || !idna.ChecksumUnknown || idna.LockfileVersion != "" {
		t.Errorf("a format that depends on the workspace: %+v, want checksums unknown", result)
	}
	// Cargo 1.40 and earlier wrote this for a package both on this disk and from a registry. Which
	// one app's edge names, and so whether Cargo keeps the checksums, depends on the workspace.
	result = parseText(plain("idna", "1.0.3") + "[[package]]\nname = \"idna\"\nversion = \"1.0.3\"\n\n" +
		plain("six", "1.16.0") + "[[package]]\nname = \"app\"\nversion = \"0.1.0\"\ndependencies = [\"idna 1.0.3\"]\n\n" + metadata)
	if six, _ = entryNamed(result, "six"); !result.ChecksumsIgnored || !six.ChecksumUnknown || six.LockfileVersion != "" ||
		len(result.Entries) != 4 {
		t.Errorf("a package on this disk and in a registry: %+v, want four packages and checksums unknown", result)
	}
	// Cargo keeps ghost's checksum, which makes the file format 2 before the [metadata] keys are
	// read, so it discards them, or skips ghost, keeps idna's [metadata] checksum and then applies
	// the newline rule. The file is format 2 either way and idna's checksum is unknown.
	result = parseText(plain("idna", "1.0.3") + "\n[metadata]\n\"checksum idna 1.0.3 (" + cratesIO + ")\" = \"" +
		testChecksum + "\"\n[[package]]\nname = \"ghost\"\nversion = \"9.9.9\"\nchecksum = \"x\"\n")
	if idna, _ = entryNamed(result, "idna"); !result.ChecksumsIgnored || !idna.ChecksumUnknown ||
		idna.ChecksumRecorded || idna.LockfileVersion != "2" {
		t.Errorf("a path package's checksum and the newline rule: %+v, want format 2 and idna's checksum unknown", result)
	}
	// A key with no source names a path package when the workspace has it, and nothing otherwise.
	result = parseText(plain("idna", "1.0.3") + "[[package]]\nname = \"app\"\nversion = \"0.1.0\"\n\n" +
		"[metadata]\n\"checksum app 0.1.0\" = \"" + testChecksum + "\"\n\n")
	if idna, _ = entryNamed(result, "idna"); !result.ChecksumsIgnored || idna.ChecksumUnknown || idna.LockfileVersion != "1" {
		t.Errorf("a key with no source: %+v, want app's checksum unknown and idna's known", result)
	}
	// A key lookup_id matches by rules that depend on the workspace leaves only the records it
	// may name unknown, and another key still assigns its checksum, in either key order.
	for _, ambiguous := range []string{"app 0.1.0", "app 0.1.0 (path+file:///srv/app)"} {
		result = parseText(plain("idna", "1.0.3") + "[[package]]\nname = \"app\"\nversion = \"0.1.0\"\n\n" +
			"[metadata]\n\"checksum " + ambiguous + "\" = \"" + other + "\"\n\"checksum idna 1.0.3 (" + cratesIO + ")\" = \"" + testChecksum + "\"\n\n")
		idna, _ = entryNamed(result, "idna")
		app, _ := entryNamed(result, "app")
		if !result.ChecksumsIgnored || idna.ChecksumUnknown || !idna.ChecksumRecorded || idna.Checksum != testChecksum ||
			!app.ChecksumUnknown || app.Checksum != "" {
			t.Errorf("a key for %s: %+v, want idna's checksum and app's unknown", ambiguous, result)
		}
	}
	// SourceId::cmp compares the source kind first, so a key whose source is a path, or a git or
	// registry source outside the allowlist, cannot name a record of another kind, and Cargo skips
	// it when no record of its kind has its name and version.
	for _, stale := range []string{"idna 1.0.3 (path+file:///srv/idna)", "idna 1.0.3 (git+https://github.com/o/r?branch=main&x=%zz)",
		"app 0.1.0 (git+https://github.com/o/r?branch=main&x=%zz)",
		"app 0.1.0 (registry+https://github.com/rust-lang/crates.io-index?x)"} {
		result = parseText(plain("idna", "1.0.3") + "[[package]]\nname = \"app\"\nversion = \"0.1.0\"\n\n" +
			"[metadata]\n\"checksum " + stale + "\" = \"" + other + "\"\n\"checksum idna 1.0.3 (" + cratesIO + ")\" = \"" + testChecksum + "\"\n\n")
		idna, _ = entryNamed(result, "idna")
		app, _ := entryNamed(result, "app")
		if idna.ChecksumUnknown || !idna.ChecksumRecorded || idna.Checksum != testChecksum ||
			app.ChecksumUnknown || app.ChecksumRecorded {
			t.Errorf("a key for %s: %+v, want idna's checksum and app with none", stale, result)
		}
	}
	// A registry key outside the allowlist may name a registry record of its name and version.
	result = parseText(plain("idna", "1.0.3") + "[metadata]\n\"checksum idna 1.0.3 (registry+https://github.com/rust-lang/crates.io-index?x)\" = \"" +
		other + "\"\n\"checksum idna 1.0.3 (" + cratesIO + ")\" = \"" + testChecksum + "\"\n\n")
	if idna, _ = entryNamed(result, "idna"); !idna.ChecksumUnknown || idna.Checksum != "" {
		t.Errorf("an unchecked registry key: %+v, want idna's checksum unknown", result)
	}
	// Two records of one package whose sources CanonicalUrl::new makes equal leave which one a key
	// names to a hash map, which leaves another package's checksum decided.
	result = parseText(plain("idna", "1.0.3") + "[[package]]\nname = \"foo\"\nversion = \"1.0.0\"\nsource = \"" + cratesIO + "\"\n\n" +
		"[[package]]\nname = \"foo\"\nversion = \"1.0.0\"\nsource = \"" + cratesIO + "/\"\n\n" +
		"[metadata]\n\"checksum foo 1.0.0 (" + cratesIO + ")\" = \"" + other + "\"\n\"checksum idna 1.0.3 (" + cratesIO + ")\" = \"" + testChecksum + "\"\n\n")
	if idna, _ = entryNamed(result, "idna"); idna.ChecksumUnknown || idna.Checksum != testChecksum {
		t.Errorf("a key for two records of one package: %+v, want idna's checksum", result)
	}
	if foo, _ := entryNamed(result, "foo"); !foo.ChecksumUnknown || foo.Checksum != "" {
		t.Errorf("a key for two records of one package: %+v, want foo's checksum unknown", result)
	}
	// A key with no source that may name a registry record leaves it unknown even when another
	// key names it.
	result = parseText(plain("idna", "1.0.3") + "[[package]]\nname = \"idna\"\nversion = \"1.0.3\"\n\n" +
		"[metadata]\n\"checksum idna 1.0.3 (" + cratesIO + ")\" = \"" + testChecksum + "\"\n\"checksum idna 1.0.3\" = \"" + other + "\"\n\n")
	for _, entry := range result.Entries {
		if entry.Name == "idna" && !entry.ChecksumUnknown {
			t.Errorf("two keys that may name idna: %+v, want its checksum unknown", result)
		}
	}
	// lookup_id finds nothing for a key whose name and version no record has, so Cargo skips it,
	// whatever its source, and the other keys still assign their checksums.
	for _, stale := range []string{"gone 1.0.0", "gone", "gone 1.0.0 (path+file:///srv/gone)", "idna 9.9.9"} {
		result = parseText(plain("idna", "1.0.3") + plain("six", "1.16.0") + "[metadata]\n\"checksum idna 1.0.3 (" + cratesIO + ")\" = \"" +
			testChecksum + "\"\n\"checksum " + stale + "\" = \"" + other + "\"\n")
		if idna, _ = entryNamed(result, "idna"); result.ChecksumsIgnored || idna.ChecksumUnknown ||
			idna.Checksum != testChecksum || idna.LockfileVersion != "1" {
			t.Errorf("a key for %s, which no record has: %+v, want idna's checksum", stale, result)
		}
	}
	// A key with a version and no source that names one registry package makes the file format 2.
	result = parseText(plain("idna", "1.0.3") + "[metadata]\n\"checksum idna 1.0.3\" = \"" + testChecksum + "\"\n")
	if idna, _ = entryNamed(result, "idna"); !result.ChecksumsIgnored || idna.ChecksumUnknown || idna.LockfileVersion != "2" {
		t.Errorf("a short key: %+v, want every checksum discarded", result)
	}
}

// TestAmbiguousMetadataKeysAreLinear: keys lookup_id matches by rules that depend on the
// workspace, three unchecked registry keys for each of many registry packages, leave every package's checksum
// unknown, and assigning checksums visits each key and each record at most once, rather than every
// record for each key.
func TestAmbiguousMetadataKeysAreLinear(t *testing.T) {
	const packages = 300
	var lock, metadata strings.Builder
	for index := range packages {
		name := fmt.Sprintf("p%05d", index)
		lock.WriteString(strings.Replace(registryPackage(name, "1.0.0"), "checksum = \""+testChecksum+"\"\n", "", 1))
		for path := range 3 {
			fmt.Fprintf(&metadata, "\"checksum %s 1.0.0 (registry+https://example.com/x%d?q)\" = \"%s\"\n", name, path, testChecksum)
		}
	}
	result := parseText(lock.String() + "[metadata]\n" + metadata.String())
	if len(result.Entries) != packages || !result.ChecksumsIgnored {
		t.Fatalf("entries = %d, ignored = %v, want %d and checksums ignored", len(result.Entries),
			result.ChecksumsIgnored, packages)
	}
	for _, entry := range result.Entries {
		if !entry.ChecksumUnknown || entry.ChecksumRecorded {
			t.Fatalf("%s: %+v, want its checksum unknown", entry.Name, entry)
		}
	}
	if keys := 3 * packages; result.checksumWork > keys+packages {
		t.Errorf("checksum work = %d, want at most %d for %d keys and %d records", result.checksumWork,
			keys+packages, keys, packages)
	}
}

// TestKeysNamingOneMergedPackageAreLinear: many `[metadata]` keys naming one package whose records
// Cargo treats as one source mark those records once, so the work grows with the keys plus the
// records, not their product.
func TestKeysNamingOneMergedPackageAreLinear(t *testing.T) {
	const records = 300
	var lock, metadata strings.Builder
	for index := range records {
		fmt.Fprintf(&lock, "[[package]]\nname = \"dep\"\nversion = \"1.0.0\"\nsource = \"git+https://example.com/dep#%d\"\n\n", index)
		fmt.Fprintf(&metadata, "\"checksum dep 1.0.0 (git+https://example.com/dep#k%d)\" = \"%s\"\n", index, testChecksum)
	}
	result := parseText(lock.String() + "[metadata]\n" + metadata.String())
	entry, found := entryNamed(result, "dep")
	if !found || len(result.Entries) != 1 || !entry.ChecksumUnknown || entry.ChecksumRecorded || !result.ChecksumsIgnored {
		t.Fatalf("result = %+v, want one dep row with its checksum unknown", result)
	}
	if limit := records + 2*records; result.checksumWork > limit {
		t.Errorf("checksum work = %d, want at most %d for %d keys and %d records", result.checksumWork,
			limit, records, records)
	}
}

// TestChecksumChecks: a checksum that is not a lowercase SHA-256 digest is a dropped value, with
// checksum_recorded still set.
func TestChecksumChecks(t *testing.T) {
	for _, checksum := range []string{strings.ToUpper(testChecksum), "abc", "", testChecksum + "0"} {
		result := parseText(cargoLock(strings.Replace(registryPackage("idna", "1.0.3"), testChecksum, checksum, 1)))
		entry, _ := entryNamed(result, "idna")
		if result.DroppedValues != 1 || !entry.ChecksumRecorded || entry.Checksum != "" {
			t.Errorf("%q: %+v, want a dropped checksum", checksum, result)
		}
	}
}

// TestRootTable: the `[root]` table of the earliest format 1 files is a package.
func TestRootTable(t *testing.T) {
	result := parseText("[root]\nname = \"app\"\nversion = \"0.1.0\"\ndependencies = [\n \"idna 1.0.3 (" +
		cratesIO + ")\",\n]\n\n" + strings.Replace(registryPackage("idna", "1.0.3"), "checksum = \""+testChecksum+"\"\n", "", 1))
	if _, found := entryNamed(result, "app"); !found || len(result.Entries) != 2 || result.Entries[0].LockfileVersion != "1" {
		t.Errorf("result = %+v, want the root and idna in format 1", result)
	}
}

// TestRecordAndEntryCaps: past the record cap nothing more is read, and past the entry cap
// nothing more is listed, and both are reported as truncated.
func TestRecordAndEntryCaps(t *testing.T) {
	var built strings.Builder
	built.WriteString("version = 4\n")
	for index := range maxEntriesPerFile + 5 {
		built.WriteString(registryPackage("p"+strconv.Itoa(index), "1.0.0"))
	}
	result := parseText(built.String())
	if !result.Truncated || result.RecordCapReached || len(result.Entries) != maxEntriesPerFile {
		t.Errorf("entry cap: %d entries, truncated %v", len(result.Entries), result.Truncated)
	}
	built.Reset()
	built.WriteString("version = 4\n")
	for index := range maxRecordsPerFile + 1 {
		built.WriteString("[[package]]\nname = \"p" + strconv.Itoa(index) + "\"\nversion = \"x\"\n")
	}
	result = parseText(built.String())
	if !result.Truncated || !result.RecordCapReached || result.Dropped != maxRecordsPerFile {
		t.Errorf("record cap: dropped %d, truncated %v, record cap %v", result.Dropped,
			result.Truncated, result.RecordCapReached)
	}
}

// TestTOMLRefusals: a file that is not TOML is malformed with its line, a number past the
// decoder's range is unreadable, and a file past a pre-scan limit is past the limit, never
// malformed.
func TestTOMLRefusals(t *testing.T) {
	if result := parseText("version = 4\n\n[[package]\n"); !result.Malformed || result.ErrorLine < 3 {
		t.Errorf("not TOML: %+v", result)
	}
	if result := parseText("version = 4\nx = 99999999999999999999\n"); !result.NumberUnreadable {
		t.Errorf("a number past int64: %+v", result)
	}
	for name, testCase := range map[string]struct {
		text  string
		limit int
	}{
		"deep":     {"x = " + strings.Repeat("[", tomlscan.MaxDepth+1) + strings.Repeat("]", tomlscan.MaxDepth+1), tomlscan.MaxDepth},
		"dotted":   {"a" + strings.Repeat(".a", tomlscan.MaxKeyDots+1) + " = 1\n", tomlscan.MaxKeyDots},
		"too many": {"x = [" + strings.Repeat("1,", tomlscan.MaxValues) + "1]\n", tomlscan.MaxValues},
	} {
		result := parseText("version = 4\n" + testCase.text)
		if !result.TooManyValues || result.ValueLimit != testCase.limit || result.Malformed {
			t.Errorf("%s: %+v, want the limit %d", name, result, testCase.limit)
		}
	}
	if result := parseText("\xEF\xBB\xBF[[package]]\nname = \"demo\"\nversion = \"1.0.0\"\n"); result.Malformed ||
		len(result.Entries) != 1 {
		t.Errorf("a byte order mark: %+v, want it read past", result)
	}
	// Cargo skips one mark and refuses a second as a bare key, which the decoder would skip.
	if result := parseText("\xEF\xBB\xBF\xEF\xBB\xBFversion = 4\n[[package]]\nname = \"demo\"\nversion = \"1.0.0\"\n"); !result.Malformed ||
		len(result.Entries) != 0 {
		t.Errorf("two byte order marks: %+v, want malformed", result)
	}
	// A bare CR ends a comment for Cargo and for the decoder, and both refuse it, so what follows
	// it, which the pre-scans read as comment, is never decoded or listed.
	for name, text := range map[string]string{
		"deep":    "# c\rx = " + strings.Repeat("[", tomlscan.MaxDepth+1) + strings.Repeat("]", tomlscan.MaxDepth+1) + "\n",
		"defined": "[[package]]\nname = \"demo\"\nversion = \"1.0.0\"\n# c\rname = \"other\"\n",
		"header":  "# c\r[[package]]\nname = \"demo\"\nversion = \"1.0.0\"\n",
	} {
		if result := parseText("version = 4\n" + text); !result.Malformed || result.TooManyValues ||
			len(result.Entries) != 0 {
			t.Errorf("a bare CR in a comment, %s: %+v, want malformed", name, result)
		}
	}
}

// TestGitReferences: a git source's reference is the last branch, ref, rev or tag pair in the
// order written, each name and value decoded as form_urlencoded decodes them, and two sources Cargo
// compares as one have one key, which keeps the path's escapes as written.
func TestGitReferences(t *testing.T) {
	for query, want := range map[string]string{
		"": "", "branch=a": `branch "a"`, "ref=a": `branch "a"`, "tag=v1&branch=b": `branch "b"`,
		"branch=b&tag=v1": `tag "v1"`, "rev=x&other=y": `rev "x"`, "branch=a%2Fb": `branch "a/b"`,
		"%62ranch=main": `branch "main"`, "branch=a+b": `branch "a b"`, "&&branch=a&": `branch "a"`,
		"branch": `branch ""`,
	} {
		if got, ok := gitReference(query); !ok || got != want {
			t.Errorf("%q: %q, want %q", query, got, want)
		}
	}
	if _, ok := gitReference("branch=%ff"); ok {
		t.Error("a reference that is not UTF-8 is decided")
	}
	commit := strings.Repeat("c", 40)
	same := [][2]string{
		{"git+https://github.com/O/R.git?branch=a#1", "git+https://github.com/o/r/?branch=a#2"},
		{"registry+https://example.com/index/", "registry+https://example.com/index"},
		{"git+https://github.com/o/r?%62ranch=main", "git+https://github.com/o/r?branch=main"},
		{"git+http://github.com:8080/Org/Repo", "git+https://github.com:8080/org/repo"},
		{"git+http://github.com:443/o/r", "git+https://github.com/o/r"},
		{"git+ssh://git@github.com/O/R.git", "git+https://git@github.com/o/r"},
		{"git+https://github.com/o/r%2Fx", "git+https://github.com/o/r%2fx"},
		{"git+https://code.example/r#" + commit, "git+https://code.example/r.git#" + strings.Repeat("d", 40)},
	}
	for _, pair := range same {
		if first, second := readSource(pair[0]), readSource(pair[1]); first.Key == "" || first.Key != second.Key {
			t.Errorf("%q and %q: keys %q and %q, want one", pair[0], pair[1], first.Key, second.Key)
		}
	}
	apart := [][2]string{
		{"git+https://github.com/o/r?branch=a", "git+https://github.com/o/r?tag=a"},
		{"sparse+https://example.com/index/", "registry+https://example.com/index/"},
		{"git+https://code.example/r%2Fx", "git+https://code.example/r/x"},
		{"git+https://code.example/a%61", "git+https://code.example/aa"},
		{"git+https://code.example/r%2Fx", "git+https://code.example/r%2fx"},
		{"git+https://code.example/r?%62ranch=dev", "git+https://code.example/r"},
		{"git+https://github.com/o/r?branc%68=main", "git+https://github.com/o/r"},
		{"git+https://code.example/O/R", "git+https://code.example/o/r"},
		{"sparse+https://example.com/index.git", "sparse+https://example.com/index"},
		{"git+https://git@github.com/o/r", "git+https://github.com/o/r"},
	}
	for _, pair := range apart {
		if first, second := readSource(pair[0]), readSource(pair[1]); first.Key == "" || second.Key == "" ||
			first.Key == second.Key {
			t.Errorf("%q and %q: keys %q and %q, want two", pair[0], pair[1], first.Key, second.Key)
		}
	}
	// A key this table does not decide withholds the host and is counted.
	for _, undecided := range []string{"git+https://code.example/o/.git", "git+https://code.example/o/..git",
		"git+https://code.example/o/%2e.git", "git+https://code.example/r?branch=%ff"} {
		if read := readSource(undecided); read.Key != "" || !read.Unchecked || read.Host != "" {
			t.Errorf("%q: %+v, want an unchecked source", undecided, read)
		}
	}
}

// maxTestTime bounds how long one parse in these tests may take, so a quadratic case fails here
// rather than on a host.
const maxTestTime = time.Minute

// allocatedBy reports the bytes a parse allocates.
func allocatedBy(data []byte) (parseResult, uint64) {
	runtime.GC()
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	result := parseCargo(data)
	runtime.ReadMemStats(&after)
	return result, after.TotalAlloc - before.TotalAlloc
}

// TestTOMLDecodeIsBounded: a lock file just under the value cap and the decode estimate, made of
// the values and paths that cost the decoder most, allocates at most the estimate's cap, and the
// record and entry caps bound what is listed from it. pkg/tomlscan tests the estimate itself
// against random documents.
func TestTOMLDecodeIsBounded(t *testing.T) {
	if raceEnabled {
		t.Skip("the race detector allocates for itself")
	}
	number := strconv.Itoa
	header := "version = 4\n"
	// fit returns the largest count of repeated parts, each adding perValues to the value count,
	// that both the value cap and the decode estimate allow.
	fit := func(document func(int) string, perValues int) string {
		low, high := 1, tomlscan.MaxValues/perValues-4
		for low < high {
			middle := (low + high + 1) / 2
			if tomlscan.EstimateDecodeBytes([]byte(document(middle)), tomlscan.MaxDecodeBytes) <= tomlscan.MaxDecodeBytes {
				low = middle
			} else {
				high = middle - 1
			}
		}
		return document(low)
	}
	repeated := func(above string, item func(int) string, after string, perValues int) func() string {
		return func() string {
			return fit(func(count int) string {
				var built strings.Builder
				built.WriteString(header + above)
				for index := range count {
					built.WriteString(item(index))
				}
				return built.String() + after
			}, perValues)
		}
	}
	path := strings.Repeat(".a", tomlscan.MaxKeyDots)
	for name, build := range map[string]func() string{
		"distinct keys": repeated("", func(index int) string { return "k" + number(index) + " = 1\n" }, "", 2),
		"dotted keys": repeated("", func(index int) string { return "k" + number(index) + path + " = 1\n" },
			"", tomlscan.MaxKeyDots+1),
		"dotted headers": repeated("", func(index int) string { return "[k" + number(index) + path + "]\n" },
			"", tomlscan.MaxKeyDots+1),
		"keys under a long table name": repeated("["+strings.Repeat("a", 1<<18)+"]\n",
			func(index int) string { return "k" + number(index) + " = 1\n" }, "", 2),
		"floats in an array": repeated("x = [", func(int) string { return "-1.5e-300, " }, "]\n", 2),
		"package records": repeated("", func(index int) string {
			return "[[package]]\nname = \"p" + number(index) + "\"\nversion = \"1.0.0\"\nsource = \"" + cratesIO +
				"\"\ndependencies = [\"a\", \"b\"]\n"
		}, "", 8),
	} {
		data := []byte(build())
		start := time.Now()
		result, allocated := allocatedBy(data)
		t.Logf("%s: %d bytes, %.1f MiB allocated, %v", name, len(data), float64(allocated)/(1<<20),
			time.Since(start))
		if result.TooManyValues || result.Malformed || result.Unsupported {
			t.Errorf("%s: %+v, want it decoded just under the cap", name, result)
		}
		if allocated > tomlscan.MaxDecodeBytes {
			t.Errorf("%s: allocated %d bytes, want at most %d", name, allocated, tomlscan.MaxDecodeBytes)
		}
		if elapsed := time.Since(start); elapsed > maxTestTime {
			t.Errorf("%s: took %v, want at most %v", name, elapsed, maxTestTime)
		}
		if name == "package records" && (!result.Truncated || len(result.Entries) != maxEntriesPerFile) {
			t.Errorf("package records: %d entries, truncated %v, want the entry cap", len(result.Entries),
				result.Truncated)
		}
	}
}

// TestRecordsCargoReadsAsOnePackage: records whose sources Cargo's SourceId compares as one, such
// as one registry with and without a trailing `/` or one git repository at two commits, are one
// package, listed once with no checksum and counted, and are counted as one when the format is
// decided. A record with a source outside the allowlist may be one with another.
func TestRecordsCargoReadsAsOnePackage(t *testing.T) {
	plain := func(name, version, source string) string {
		return "[[package]]\nname = \"" + name + "\"\nversion = \"" + version + "\"\nsource = \"" + source + "\"\n\n"
	}
	for name, test := range map[string]struct {
		sources [2]string
		host    string
	}{
		"a trailing slash": {[2]string{cratesIO, cratesIO + "/"}, "github.com"},
		"a .git suffix": {[2]string{"registry+https://registry.example/index",
			"registry+https://registry.example/index.git"}, "registry.example"},
		"two commits": {[2]string{"git+https://github.com/o/r?branch=main#" + strings.Repeat("1", 40),
			"git+https://github.com/o/r?branch=main#" + strings.Repeat("2", 40)}, "github.com"},
		"case on github.com": {[2]string{"git+https://github.com/org/repo", "git+https://github.com/Org/Repo"}, "github.com"},
		"http on github.com": {[2]string{"git+http://github.com/org/repo", "git+https://github.com/org/repo"}, "github.com"},
		// CanonicalUrl lowercases a github.com path before it looks for `.git`, so escapes that
		// differ only in case are one source, and `%2e` is not a `.`.
		"escape case on github.com": {[2]string{"git+https://github.com/foo/bar%2Egit",
			"git+https://github.com/foo/bar%2egit"}, "github.com"},
	} {
		sources := test.sources
		first := strings.Replace(plain("idna", "1.0.3", sources[0]), "\n\n", "\nchecksum = \""+testChecksum+"\"\n\n", 1)
		second := strings.Replace(plain("idna", "1.0.3", sources[1]), "\n\n", "\nchecksum = \""+strings.Repeat("b", 64)+"\"\n\n", 1)
		result := parseText(cargoLock(first, second))
		idna, _ := entryNamed(result, "idna")
		if result.Malformed || len(result.Entries) != 1 || result.Unchecked != 1 || idna.ChecksumRecorded ||
			idna.Checksum != "" || !idna.ChecksumUnknown || idna.Host != test.host {
			t.Errorf("%s: %+v, want one row from %s with no checksum and one unchecked value", name, result, test.host)
		}
	}
	// Two commits of one repository and branch are one package, so an edge with no source names it
	// and makes the file format 2, which discards the [metadata] checksums.
	commit := func(digit string) string {
		return plain("foo", "1.0.0", "git+https://github.com/o/r?branch=main#"+strings.Repeat(digit, 40))
	}
	bar := strings.Replace(plain("bar", "1.0.0", cratesIO), "\n\n", "\ndependencies = [\"foo 1.0.0\"]\n\n", 1)
	metadata := "[metadata]\n\"checksum bar 1.0.0 (" + cratesIO + ")\" = \"" + testChecksum + "\"\n"
	result := parseText(commit("1") + commit("2") + bar + metadata)
	if entry, _ := entryNamed(result, "bar"); entry.LockfileVersion != "2" || entry.ChecksumRecorded ||
		entry.ChecksumUnknown || !result.ChecksumsIgnored {
		t.Errorf("two commits and a short edge: %+v, want format 2 with checksums discarded", result)
	}
	// A record outside the allowlist may be the same package, so the format is not decided.
	result = parseText(commit("1") + plain("foo", "1.0.0", "git+https://github.com/o/r?branch=main&x=%zz") + bar + metadata)
	if entry, _ := entryNamed(result, "bar"); entry.LockfileVersion != "" || !entry.ChecksumUnknown ||
		!result.ChecksumsIgnored {
		t.Errorf("a record that may be one with another: %+v, want the format and checksums undecided", result)
	}
	// Cargo applies the one-newline rule after it reads the [metadata] checksums, so it keeps them.
	result = parseText("[metadata]\n\"checksum idna 1.0.3 (" + cratesIO + ")\" = \"" + testChecksum + "\"\n" +
		strings.TrimSuffix(plain("idna", "1.0.3", cratesIO), "\n"))
	if entry, _ := entryNamed(result, "idna"); entry.LockfileVersion != "2" || !entry.ChecksumRecorded ||
		entry.Checksum != testChecksum || result.ChecksumsIgnored {
		t.Errorf("one package and one newline: %+v, want format 2 and the [metadata] checksum", result)
	}
	// Two sources that are one package count as one for the one-newline rule.
	result = parseText(plain("idna", "1.0.3", cratesIO) + strings.TrimSuffix(plain("idna", "1.0.3", cratesIO+"/"), "\n"))
	if entry, _ := entryNamed(result, "idna"); entry.LockfileVersion != "2" {
		t.Errorf("one package in two records and one newline: %+v, want format 2", result)
	}
}

// TestUncheckedSourcesCargoReads: every source Cargo reads is checked, an unused patch's edges and
// replacement included, and a format 1 record outside the allowlist that a [metadata] key with its
// name and version may name has its checksum undecided.
func TestUncheckedSourcesCargoReads(t *testing.T) {
	for name, patch := range map[string]string{
		"an edge":       "dependencies = [\"bad 0.1.0 (registry+http://bad host/)\"]\n",
		"a replacement": "replace = \"bad 0.1.0 (registry+http://bad host/)\"\n",
	} {
		result := parseText(cargoLock(registryPackage("demo", "0.1.0"),
			"[[patch.unused]]\nname = \"unused-pkg\"\nversion = \"0.1.0\"\n"+patch))
		if result.Malformed || result.Unchecked != 1 {
			t.Errorf("%s of an unused patch: %+v, want one unchecked value", name, result)
		}
	}
	result := parseText("[[package]]\nname = \"idna\"\nversion = \"1.0.3\"\nsource = \"registry+https://EXAMPLE.com/index\"\n\n" +
		"[metadata]\n\"checksum idna 1.0.3 (registry+https://example.com/index)\" = \"" + testChecksum + "\"\n\n")
	if entry, _ := entryNamed(result, "idna"); entry.ChecksumRecorded || !entry.ChecksumUnknown ||
		!result.ChecksumsIgnored || entry.LockfileVersion != "1" {
		t.Errorf("an unchecked record a key may name: %+v, want its checksum undecided", result)
	}
	// A registry on this disk is local, a Windows drive letter included, and so is one whose URL
	// rust-url reads after stripping leading spaces and controls and removing tabs and newlines.
	for _, source := range []string{"registry+file:///C:/cargo/index", "registry+FILE:///srv/index",
		"registry+ file:///srv/index", "registry+ fi\tle:///srv/index"} {
		result = parseText(cargoLock("[[package]]\nname = \"demo\"\nversion = \"1.0.0\"\nsource = " +
			strconv.Quote(source) + "\n"))
		if entry, _ := entryNamed(result, "demo"); entry.Kind != kindLocal || entry.Host != "" {
			t.Errorf("%s: %+v, want a local package", source, result)
		}
	}
	if result = parseText(cargoLock("[[package]]\nname = \"demo\"\nversion = \"1.0.0\"\nsource = \"registry+file:///C:/cargo/index\"\n")); result.Unchecked != 0 {
		t.Errorf("a Windows file registry: %+v, want it in the allowlist", result)
	}
}

// TestRecordsOfOneIdentityAreTreatedAlike: Cargo reads records with one canonical PackageId as
// one package, so a replacement or a withheld source on any of them applies to all, whatever their
// order, and a record past the entry cap is still merged with a listed one.
func TestRecordsOfOneIdentityAreTreatedAlike(t *testing.T) {
	plain := func(name, version, source, extra string) string {
		return "[[package]]\nname = \"" + name + "\"\nversion = \"" + version + "\"\nsource = \"" + source +
			"\"\n" + extra + "\n"
	}
	other := strings.Repeat("0", 63) + "2"
	foo := plain("foo", "1.0.0", "registry+https://example.com/index", "checksum = \""+testChecksum+"\"\n")
	replacedFoo := plain("foo", "1.0.0", "registry+https://example.com/index/",
		"replace = \"bar 1.0.0 (registry+https://example.com/index)\"\n")
	bar := plain("bar", "1.0.0", "registry+https://example.com/index", "checksum = \""+other+"\"\n")
	for name, order := range map[string][]string{
		"replaced second": {foo, replacedFoo, bar},
		"replaced first":  {replacedFoo, foo, bar},
	} {
		result := parseText("version = 3\n" + strings.Join(order, ""))
		if _, listed := entryNamed(result, "foo"); listed || len(result.Entries) != 1 || result.Dropped != 2 {
			t.Errorf("%s: %+v, want foo dropped as replaced and only bar listed", name, result)
		}
	}

	clean := plain("foo", "1.0.0", "git+https://github.com/o/r", "")
	withheld := plain("foo", "1.0.0", "git+https://github.com/o/r?x=1", "")
	for name, order := range map[string][]string{
		"withheld second": {clean, withheld},
		"withheld first":  {withheld, clean},
	} {
		result := parseText("version = 4\n" + strings.Join(order, ""))
		if len(result.Entries) != 1 || result.DroppedValues != 1 || result.Unchecked != 1 {
			t.Errorf("%s: %+v, want one row, one dropped source and one unchecked value", name, result)
		}
	}

	var built strings.Builder
	built.WriteString("version = 4\n")
	for index := range maxEntriesPerFile {
		built.WriteString(registryPackage("p"+strconv.Itoa(index), "1.0.0"))
	}
	built.WriteString(registryPackage("past", "1.0.0"))
	built.WriteString(plain("p0", "1.0.0", cratesIO+"/", "checksum = \""+other+"\"\n"))
	result := parseText(built.String())
	if entry, _ := entryNamed(result, "p0"); !result.Truncated || len(result.Entries) != maxEntriesPerFile ||
		entry.ChecksumRecorded || entry.Checksum != "" || !entry.ChecksumUnknown {
		t.Errorf("a duplicate past the cap: truncated %v, %d entries, p0 = %+v, want p0 with no checksum",
			result.Truncated, len(result.Entries), entry)
	}
}

// TestRowOrderDoesNotDependOnRecordOrder: two registries on one host can list one name and
// version with different checksums, and their rows are ordered by source, whatever the order of
// the records.
func TestRowOrderDoesNotDependOnRecordOrder(t *testing.T) {
	record := func(source, checksum string) string {
		return "[[package]]\nname = \"foo\"\nversion = \"1.0.0\"\nsource = \"" + source +
			"\"\nchecksum = \"" + checksum + "\"\n\n"
	}
	first := record("registry+https://example.com/a", strings.Repeat("0", 63)+"1")
	second := record("registry+https://example.com/b", strings.Repeat("0", 63)+"2")
	checksums := func(result parseResult) []string {
		var got []string
		for _, entry := range result.Entries {
			got = append(got, entry.Checksum)
		}
		return got
	}
	forward := checksums(parseText("version = 4\n" + first + second))
	reversed := checksums(parseText("version = 4\n" + second + first))
	if len(forward) != 2 || !slices.Equal(forward, reversed) {
		t.Errorf("checksums by record order: %v and %v, want two in one order", forward, reversed)
	}
}

// TestAGitSuffixBesideAnEscape: Cargo removes `.git` by pushing the last segment back, which
// encodes its `%` as `%25`, so a chopped segment with `%` is not compared here.
func TestAGitSuffixBesideAnEscape(t *testing.T) {
	if _, decided := sourceKey(sourceGit, "https://example.com/org/my%20repo.git"); decided {
		t.Errorf("a chopped segment with %%: decided, want it unchecked")
	}
	if _, decided := sourceKey(sourceGit, "https://example.com/org/repo.git"); !decided {
		t.Errorf("a chopped segment with no %%: undecided, want it compared")
	}
	result := parseText("version = 4\n" +
		"[[package]]\nname = \"foo\"\nversion = \"1.0.0\"\nsource = \"git+https://example.com/org/my%20repo.git\"\n\n" +
		"[[package]]\nname = \"foo\"\nversion = \"1.0.0\"\nsource = \"git+https://example.com/org/my%20repo\"\n")
	if len(result.Entries) != 2 || result.Unchecked == 0 {
		t.Errorf("%%20 with and without .git: %+v, want two rows and a value counted", result)
	}
}

// TestSourcesRustURLReadsAsOne: two records of one name and version whose sources rust-url parses
// to one URL, by a default port, the case of the scheme or host, a dot segment, an empty path or
// stripped white space, are one package ID to Cargo, which refuses the file. Sources it parses to
// different URLs, or that this table does not decide, are not refused.
func TestSourcesRustURLReadsAsOne(t *testing.T) {
	record := func(source string) string {
		return "[[package]]\nname = \"foo\"\nversion = \"1.0.0\"\nsource = " + strconv.Quote(source) + "\n\n"
	}
	const index = "registry+https://example.com/index"
	for name, pair := range map[string][2]string{
		"a default https port":              {"registry+https://example.com:443/index", index},
		"a default http port":               {"registry+http://example.com:80/index", "registry+http://example.com/index"},
		"a dot segment":                     {"registry+https://example.com/a/../index", index},
		"a single dot segment":              {"registry+https://example.com/./index", index},
		"an encoded single dot in the path": {"registry+https://example.com/a/%2E/index", "registry+https://example.com/a/index"},
		"an encoded dot segment":            {"registry+https://example.com/a/%2e%2e/index", index},
		"a mixed encoded dot segment":       {"registry+https://example.com/a/.%2E/index", index},
		"an encoded single dot segment":     {"registry+https://example.com/%2E/index", index},
		"an encoded trailing dot segment":   {"registry+https://example.com/index/%2e", "registry+https://example.com/index/"},
		"the scheme's case":                 {"registry+HTTPS://example.com/index", index},
		"the host's case":                   {"registry+https://EXAMPLE.com/index", index},
		"a trailing space":                  {index + " ", index},
		"a tab":                             {"registry+https://exam\tple.com/index", index},
		"an empty path":                     {"registry+https://example.com", "registry+https://example.com/"},
		"a git port and commit":             {"git+https://example.com:443/o/r?branch=main#abc", "git+https://example.com/o/r?branch=main#abc"},
		"an empty port":                     {"registry+https://example.com:/index", index},
		"a default port with leading zeros": {"registry+https://example.com:0443/index", index},
		"another port with leading zeros":   {"registry+https://example.com:08443/index", "registry+https://example.com:8443/index"},
	} {
		if result := parseText(cargoLock(record(pair[0]), record(pair[1]))); !result.Malformed {
			t.Errorf("%s: %+v, want malformed", name, result)
		}
	}
	for name, pair := range map[string][2]string{
		"a sparse port, which is not special": {"sparse+https://example.com:443/index/", "sparse+https://example.com/index/"},
		"an ssh host's case":                  {"git+ssh://git@EXAMPLE.com/o/r", "git+ssh://git@example.com/o/r"},
		"an encoded dot in a segment":         {"registry+https://example.com/a%2eb/index", "registry+https://example.com/a.b/index"},
		"an encoded dot's case":               {"registry+https://example.com/a%2eb/index", "registry+https://example.com/a%2Eb/index"},
		"another port":                        {"registry+https://example.com:8443/index", index},
		"another commit":                      {"git+https://example.com:443/o/r#abc", "git+https://example.com/o/r#def"},
	} {
		if result := parseText(cargoLock(record(pair[0]), record(pair[1]))); result.Malformed || len(result.Entries) != 2 {
			t.Errorf("%s: %+v, want two listed rows", name, result)
		}
	}
}

// TestRound4LockFileValues: an unused patch with no source and a version the semver crate
// refuses is counted, as Cargo refuses the file when the workspace has its name, the count of
// dropped checksums does not depend on which record of one package comes first, and a file past
// the record cap reports no checksum.
func TestRound4LockFileValues(t *testing.T) {
	result := parseText(cargoLock(registryPackage("demo", "0.1.0"), "[[patch.unused]]\nname = \"app\"\nversion = \"not-semver\"\n"))
	if result.Malformed || result.Unchecked != 1 {
		t.Errorf("an unused patch with no source and a bad version: %+v, want one unchecked value", result)
	}
	withChecksum := func(source, checksum string) string {
		return "[[package]]\nname = \"idna\"\nversion = \"1.0.3\"\nsource = \"" + source + "\"\nchecksum = \"" + checksum + "\"\n\n"
	}
	good, bad := withChecksum(cratesIO, testChecksum), withChecksum(cratesIO+"/", "abc")
	first, second := parseText(cargoLock(good, bad)), parseText(cargoLock(bad, good))
	if len(first.Entries) != 1 || len(second.Entries) != 1 {
		t.Fatalf("rows by order: %d and %d, want one each", len(first.Entries), len(second.Entries))
	}
	if first.DroppedValues != second.DroppedValues || first.DroppedValues != 0 ||
		!first.Entries[0].ChecksumUnknown || !second.Entries[0].ChecksumUnknown {
		t.Errorf("dropped checksums by order: %d and %d, want 0 for both with the checksum unknown",
			first.DroppedValues, second.DroppedValues)
	}
	var built strings.Builder
	built.WriteString("version = 4\n" + registryPackage("idna", "1.0.3"))
	for index := range maxRecordsPerFile {
		built.WriteString("[[package]]\nname = \"p" + strconv.Itoa(index) + "\"\nversion = \"x\"\n")
	}
	result = parseText(built.String())
	if idna, found := entryNamed(result, "idna"); !result.RecordCapReached || !found || !idna.ChecksumUnknown ||
		idna.ChecksumRecorded || idna.Checksum != "" {
		t.Errorf("a file past the record cap: %+v, want idna's checksum unknown", idna)
	}
}

// TestAGitHubHostPastTheRecordCap: `git+http://github.com:443/o/r` and `git+https://github.com/o/r`
// are one source with different hosts, so in a file past the record cap a github.com host, which
// a record that was not read may change, is withheld, and another host is kept. Below the cap
// both are kept.
func TestAGitHubHostPastTheRecordCap(t *testing.T) {
	head := "version = 4\n" + lockPackage("gh", "1.0.0", "git+https://github.com/o/r#abc") +
		lockPackage("ghport", "1.0.0", "git+http://github.com:443/o/r#abc") +
		lockPackage("other", "1.0.0", "registry+https://example.com/index") +
		lockPackage("sparse", "1.0.0", "sparse+https://github.com/index/")
	hosts := func(result parseResult) string {
		var got []string
		for _, entry := range result.Entries {
			got = append(got, entry.Name+"="+entry.Host)
		}
		return strings.Join(got, " ")
	}
	if got := hosts(parseText(head)); got != "gh=github.com ghport=github.com:443 other=example.com sparse=github.com" {
		t.Errorf("below the cap: %s, want every host", got)
	}
	var built strings.Builder
	built.WriteString(head)
	for index := range maxRecordsPerFile {
		built.WriteString("[[package]]\nname = \"p" + strconv.Itoa(index) + "\"\nversion = \"x\"\n")
	}
	result := parseText(built.String())
	if got := hosts(result); !result.RecordCapReached || got != "gh= ghport= other=example.com sparse=github.com" {
		t.Errorf("past the cap: %s, want the github.com git hosts withheld", got)
	}
}

// TestAReplaceTargetPastTheRecordCap: the records past the cap are not read, so a record whose
// `replace` target is among them may be replaced, and it is dropped and counted rather than
// listed as built.
func TestAReplaceTargetPastTheRecordCap(t *testing.T) {
	commit := strings.Repeat("a", 40)
	var built strings.Builder
	built.WriteString("version = 4\n")
	built.WriteString("[[package]]\nname = \"idna\"\nversion = \"1.0.3\"\nsource = \"" + cratesIO + "\"\n" +
		"replace = \"idna 1.0.3 (git+https://code.example/idna#" + commit + ")\"\n\n")
	for index := range maxRecordsPerFile {
		built.WriteString("[[package]]\nname = \"p" + strconv.Itoa(index) + "\"\nversion = \"x\"\n")
	}
	built.WriteString(lockPackage("idna", "1.0.3", "git+https://code.example/idna#"+commit))
	result := parseText(built.String())
	if _, listed := entryNamed(result, "idna"); listed || !result.RecordCapReached || result.Dropped != maxRecordsPerFile {
		t.Errorf("a replace target past the cap: idna listed %v, dropped %d, record cap %v, want idna dropped",
			listed, result.Dropped, result.RecordCapReached)
	}
}

// TestUndecidedSourcesBesideAnother: two records of one name, version and kind, one with a source
// outside the allowlist, such as a backslash, an uppercase host with a trailing
// `/` or an empty user, may be one package ID, which Cargo refuses or reads as one package with
// the last record's checksum, whether or not urlIdentity decides the pair, so neither row has a
// host or a checksum and both are counted. A record beside one of another kind keeps the other's
// host, and two allowlisted sources with different keys keep both hosts and checksums.
func TestUndecidedSourcesBesideAnother(t *testing.T) {
	record := func(name, source, checksum string) string {
		return "[[package]]\nname = \"" + name + "\"\nversion = \"1.0.0\"\nsource = " + strconv.Quote(source) +
			"\nchecksum = \"" + checksum + "\"\n\n"
	}
	other := strings.Repeat("b", 64)
	for name, undecided := range map[string]string{
		"a backslash":         `registry+https://example.com/a\b`,
		"a backslash and a /": `registry+https://example.com/a\b/`,
		"an uppercase host":   "registry+https://EXAMPLE.com/a/b/",
		"an empty user":       "registry+https://@example.com/a/b",
	} {
		result := parseText(cargoLock(record("foo", undecided, testChecksum),
			record("foo", "registry+https://example.com/a/b", other)))
		if result.Malformed || len(result.Entries) != 2 || result.Unchecked != 2 {
			t.Errorf("%s: %+v, want two rows, both counted", name, result)
			continue
		}
		for _, entry := range result.Entries {
			if entry.Host != "" || entry.ChecksumRecorded || entry.Checksum != "" || !entry.ChecksumUnknown {
				t.Errorf("%s: %+v, want no host and an unknown checksum on either row", name, entry)
			}
		}
	}
	result := parseText(cargoLock(record("foo", "registry+https://example.com/a/c", testChecksum),
		record("foo", "registry+https://example.com/a/b", other)))
	if result.Malformed || result.Unchecked != 0 || len(result.Entries) != 2 ||
		slices.ContainsFunc(result.Entries, func(entry lockEntry) bool {
			return entry.Host != "example.com" || !entry.ChecksumRecorded || entry.Checksum == ""
		}) {
		t.Errorf("two allowlisted sources: %+v, want both hosts and checksums and nothing counted", result)
	}
	result = parseText(cargoLock(record("foo", `registry+https://example.com/a\b`, testChecksum),
		record("foo", "git+https://example.com/a/b", other)))
	if result.Unchecked != 1 || len(result.Entries) != 2 ||
		!slices.ContainsFunc(result.Entries, func(entry lockEntry) bool { return entry.Host == "example.com" }) {
		t.Errorf("another kind: %+v, want the git row's host and one value counted", result)
	}
}

// TestLockStructsWrittenAsArrays: the toml crate hands an array where Cargo deserializes a
// derived struct to the struct's visit_seq, which reads the fields by position, so `patch`, an
// unused patch, `root` and a package record written as an array are undecided: the file is not
// malformed, the array is counted in values_unchecked, and the packages read are listed. A package
// record that is not read may be any package, so the format, checksums, replacements and
// relationships are decided as for a file past the record cap.
func TestLockStructsWrittenAsArrays(t *testing.T) {
	const header = "version = 4\n"
	const packages = "\n[[package]]\nname = \"app\"\nversion = \"0.1.0\"\ndependencies = [\"dep\"]\n\n" +
		"[[package]]\nname = \"dep\"\nversion = \"1.0.0\"\n"
	positional := "[\"u\", \"1.0.0\", \"" + cratesIO + "\", \"" + testChecksum + "\", [], \"none 0.0.0\"]"
	for name, patch := range map[string]string{
		"an empty unused list":        "patch = [[]]\n",
		"an unused patch":             "patch = [[{ name = \"p\", version = \"1.0.0\", source = \"" + cratesIO + "\" }]]\n",
		"a first element of numbers":  "patch = [[1]]\n",
		"an unused patch as an array": "patch = { unused = [" + positional + "] }\n",
	} {
		result := parseText(header + patch + packages)
		if result.Malformed || len(result.Entries) != 2 || result.Unchecked != 1 {
			t.Errorf("%s: %+v, want both packages listed and one value counted", name, result)
		}
	}
	if result := parseText(header + "patch = { unused = [] }\n" + packages); result.Malformed || result.Unchecked != 0 {
		t.Errorf("the table form, empty: %+v, want nothing counted", result)
	}
	for name, patch := range map[string]string{
		"a patch of another type": "patch = 1\n",
		"an unused table":         "patch = { unused = {} }\n",
		"an unused string":        "patch = { unused = [\"x\"] }\n",
		"a version Cargo refuses": "patch = { unused = [{ name = \"p\", version = \"1\", source = \"" + cratesIO + "\" }] }\n",
	} {
		if result := parseText(header + patch + packages); !result.Malformed {
			t.Errorf("%s: %+v, want malformed", name, result)
		}
	}

	record := "{ name = \"app\", version = \"0.1.0\", dependencies = [\"serde\"] }"
	for name, text := range map[string]string{
		"a package record":        header + "package = [" + record + ", " + positional + "]\n",
		"a [root] record":         header + "root = " + positional + "\npackage = [" + record + "]\n",
		"a record and no version": "package = [" + record + ", " + positional + "]\n",
	} {
		result := parseText(text)
		if result.Malformed || len(result.Entries) != 1 || result.Unchecked != 1 {
			t.Errorf("%s: %+v, want app listed and one value counted", name, result)
		}
	}
	if result := parseText("package = [" + record + ", " + positional + "]\n"); len(result.Entries) != 1 || result.Entries[0].LockfileVersion != "" {
		t.Errorf("no version: %+v, want no format version", result.Entries)
	}
	replacedText := header + "package = [{ name = \"a\", version = \"1.0.0\", source = \"" + cratesIO +
		"\", replace = \"b 1.0.0\" }, " + positional + "]\n"
	if result := parseText(replacedText); len(result.Entries) != 0 || result.Dropped != 1 {
		t.Errorf("a replacement: %+v, want the replaced package dropped", result)
	}
	if result := parseText(header + "package = [" + record + ", \"serde\"]\n"); !result.Malformed {
		t.Errorf("a record of another type: %+v, want malformed", result)
	}
	lock, got := related(t, header+"package = ["+record+", "+positional+"]\n", memoryReader(map[string]string{
		cargoManifestFile: "[package]\nname = \"app\"\nversion = \"0.1.0\"\n"}, nil, 100))
	if lock.related || got["app@0.1.0"] != "/" {
		t.Errorf("relationships: rows = %v, findings = %v, want none", got, lock.manifestFindings)
	}
}

// TestShortPositionalRecordsAreMalformed: serde's derived visit_seq needs an element for every
// field with no default, so Cargo refuses a package record written as an array of fewer than six
// elements, as `root`, in `package` or as an unused patch, and a `patch` array with no element 0
// or one that is not a list, `[[patch]]` sections included. A six-element record and `patch =
// [[]]` stay undecided and counted.
func TestShortPositionalRecordsAreMalformed(t *testing.T) {
	const header = "version = 4\n"
	const packages = "\n[[package]]\nname = \"app\"\nversion = \"0.1.0\"\n"
	short := "[\"u\", \"1.0.0\", \"" + cratesIO + "\", \"" + testChecksum + "\", []]"
	for name, text := range map[string]string{
		"an empty root":                 header + "root = []\n" + packages,
		"a five-element root":           header + "root = " + short + "\n" + packages,
		"an empty package record":       header + "package = [[], { name = \"app\", version = \"0.1.0\" }]\n",
		"a five-element package record": header + "package = [" + short + ", { name = \"app\", version = \"0.1.0\" }]\n",
		"an empty unused patch":         header + "patch = { unused = [[]] }\n" + packages,
		"an empty patch":                header + "patch = []\n" + packages,
		"a patch of a table":            header + "patch = [{ unused = [] }]\n" + packages,
		"a patch of a string":           header + "patch = [\"x\"]\n" + packages,
		"[[patch]] sections":            header + packages + "\n[[patch]]\nunused = []\n",
	} {
		if result := parseText(text); !result.Malformed || len(result.Entries) != 0 {
			t.Errorf("%s: %+v, want malformed", name, result)
		}
	}
	six := "[\"u\", \"1.0.0\", \"" + cratesIO + "\", \"" + testChecksum + "\", [], \"none 0.0.0\"]"
	for name, text := range map[string]string{
		"a six-element root": header + "root = " + six + "\n" + packages,
		"patch = [[]]":       header + "patch = [[]]\n" + packages,
	} {
		if result := parseText(text); result.Malformed || len(result.Entries) != 1 || result.Unchecked != 1 {
			t.Errorf("%s: %+v, want app listed and one value counted", name, result)
		}
	}
}

// TestAChecksumOnAPackageWithNoSource: Cargo skips a record with no source, and its checksum, when
// the workspace has no path package of its name (get_source_id in into_resolve), so the checksum
// is withheld and counted, and a registry package keeps its own.
func TestAChecksumOnAPackageWithNoSource(t *testing.T) {
	result := parseText(cargoLock("[[package]]\nname = \"app\"\nversion = \"0.1.0\"\nchecksum = \""+testChecksum+"\"\n\n",
		registryPackage("serde", "1.0.200")))
	app, _ := entryNamed(result, "app")
	serde, _ := entryNamed(result, "serde")
	if result.Malformed || result.Unchecked != 1 || !app.ChecksumUnknown || app.ChecksumRecorded || app.Checksum != "" ||
		serde.ChecksumUnknown || !serde.ChecksumRecorded || serde.Checksum != testChecksum {
		t.Errorf("%+v, want the checksum of app withheld and counted, and serde's kept", result)
	}
}

// TestADatetimeInPlaceOfTheMetadataTable: the toml crate hands a date or time to Cargo's
// BTreeMap<String, String> as one entry whose key does not start with `checksum `, so Cargo reads
// the file and the metadata has no checksum.
func TestADatetimeInPlaceOfTheMetadataTable(t *testing.T) {
	for _, value := range []string{"1979-05-27T07:32:00Z", "1979-05-27", "07:32:00", "1979-05-27T07:32:00",
		"1979-05-27T07:32:00+23:59", "1979-05-27 07:32:00.5-23:59  # a comment", "1979-05-27T07:32-00:00"} {
		result := parseText("version = 4\nmetadata = " + value + "\n\n" + registryPackage("idna", "1.0.3"))
		idna, listed := entryNamed(result, "idna")
		if result.Malformed || !listed || result.ChecksumsIgnored || idna.Checksum != testChecksum {
			t.Errorf("metadata = %s: %+v, want idna listed with its checksum", value, result)
		}
	}
	if result := parseText("version = 4\n[metadata]\nother = 1979-05-27\n\n" + registryPackage("idna", "1.0.3")); !result.Malformed {
		t.Errorf("a date as a metadata value: %+v, want malformed", result)
	}
	// toml_datetime refuses an offset hour past 23 or minute past 59, which Go's time package
	// takes, so Cargo refuses the file.
	for _, value := range []string{"1979-05-27T07:32:00+24:00", "1979-05-27T07:32:00-24:00",
		"1979-05-27 07:32:00.5+23:60 ", "1979-05-27T07:32+00:60"} {
		result := parseText("version = 4\nmetadata = " + value + "\n\n" + registryPackage("idna", "1.0.3"))
		if !result.Malformed || result.ErrorLine != 2 || len(result.Entries) != 0 {
			t.Errorf("metadata = %s: %+v, want malformed at line 2", value, result)
		}
	}
}
