package build_wrappers

import (
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/osquery/osquery-go/plugin/table"
)

// TestMavenInstalledTable: each Maven URL directory below is one row of the decision table in the
// README. The comment above each case names the wrappers that can run against it and what each
// does at maven-wrapper-3.3.4: only-mvnw.cmd (64 hex digits) and the only-script mvnw reuse any
// directory that exists, and the jar reuses its one directory when its archive exists. installed
// is 1 or 0 only when every wrapper that can run agrees.
func TestMavenInstalledTable(t *testing.T) {
	long := strings.Repeat("a", 64)
	cases := []struct {
		about  string
		files  []string // relative to the URL directory, a trailing / for a directory
		name   string
		hash   string // only whether it is 64 digits matters, as each case gets its own
		want   string
		listed bool // the row stays complete, which a custom name such as corp-maven never does
	}{
		// only-mvnw.cmd alone: Test-Path -PathType Container, whatever the directory holds.
		{"64 digits, bin/mvn.cmd", []string{"bin/mvn.cmd"}, "apache-maven-3.9.6", long, "1", true},
		{"64 digits, bin/mvn only", []string{"bin/mvn"}, "apache-maven-3.9.6", long, "1", true},
		{"64 digits, no bin", []string{"lib/"}, "apache-maven-3.9.6", long, "1", true},
		{"64 digits, jar's files", []string{"apache-maven-3.9.6-bin.zip", "apache-maven-3.9.6/"},
			"apache-maven-3.9.6-bin", long, "1", true},
		// A distribution's root: only-mvnw reuses it ([ -d "$MAVEN_HOME" ]), and the jar, which
		// unpacks an archive with no top directory into the URL directory and keeps the archive
		// in another zipStorePath, fails on more than one directory (Installer.createDist).
		{"bin/mvn", []string{"bin/mvn", "lib/"}, "apache-maven-3.9.9", "7f8e9d0c", "", false},
		{"bin without the command", []string{"bin/", "lib/"}, "apache-maven-3.9.6", "2b2b2b2b", "", false},
		// A bin directory alone can also be the jar's one directory, unpacked from an archive
		// whose top directory is bin, with the archive in another zipStorePath, which the jar
		// downloads again when it is gone (Installer.createDist).
		{"bin/mvn.cmd at 8 digits, bin alone", []string{"bin/mvn.cmd"}, "apache-maven-3.9.6", "1a1a1a1a", "", false},
		{"bin alone", []string{"bin/mvn"}, "apache-maven-3.9.6", "1a1a1a1a", "", false},
		// The jar alone, as its archive is beside its one directory: Files.notExists(localZipFile).
		{"archive and one directory", []string{"apache-maven-3.9.6-bin.zip", "apache-maven-3.9.6/"},
			"apache-maven-3.9.6-bin", "1a2b3c4d", "1", true},
		// A file the jar writes beside any other set of directories can also be part of a root
		// an interrupted move of only-mvnw left, which it reuses, while the jar unpacks again,
		// fails or downloads.
		{"archive and no directory", []string{"apache-maven-3.9.6-bin.zip"}, "apache-maven-3.9.6-bin",
			"1a2b3c4d", "", false},
		{"archive and two directories", []string{"apache-maven-3.9.6-bin.zip", "a/", "b/"},
			"apache-maven-3.9.6-bin", "1a2b3c4d", "", false},
		{"a root's file at the archive's name with lib and licenses", []string{"corp-maven-bin.txt", "lib/",
			"licenses/"}, "corp-maven-bin", "1a2b3c4d", "", false},
		{"unfinished download beside the old directory", []string{"apache-maven-3.9.6-bin.zip.part",
			"apache-maven-3.9.6/"}, "apache-maven-3.9.6-bin", "1a2b3c4d", "", false},
		{"two archives", []string{"corp-maven.zip", "corp-maven.7z", "corp-maven-3.9.6/"},
			"corp-maven", "1a2b3c4d", "", false},
		{"a download of another archive", []string{"corp-maven.zip", "corp-maven.7z.part",
			"corp-maven-3.9.6/"}, "corp-maven", "1a2b3c4d", "", false},
		{"archive beside its finished download", []string{"corp-maven.zip", "corp-maven.zip.part",
			"corp-maven-3.9.6/"}, "corp-maven", "1a2b3c4d", "1", false},
		// <name>.part is the archive of a URL ending in .part or the download of the
		// extensionless URL <name>, which only a name with no dot can be.
		{"<name>.part, name without a dot", []string{"corp-maven.part", "corp-maven-3.9.6/"},
			"corp-maven", "1a2b3c4d", "", false},
		{"<name>.part, name with a dot", []string{"apache-maven-3.9.6-bin.part", "apache-maven-3.9.6/"},
			"apache-maven-3.9.6-bin", "fec4c4d9", "1", true},
		{"a directory at <name>.part", []string{"corp-maven.zip", "corp-maven.part/"}, "corp-maven",
			"1a2b3c4d", "1", false},
		// The jar and only-mvnw: nothing in the directory is the jar's, and nothing is a bin
		// directory. The jar's archive can be in another zipStorePath, and only-mvnw can have
		// moved part of a distribution, so they disagree or the jar is not known.
		{"one directory, no archive", []string{"apache-maven-3.9.6/"}, "apache-maven-3.9.6-bin",
			"3c3c3c3c", "", false},
		{"only lib", []string{"lib/"}, "apache-maven-3.9.9", "7f8e9d0c", "", false},
		{"empty", nil, "apache-maven-3.9.6", "1a1a1a1a", "", false},
		{"a directory at the archive's name", []string{"corp-maven.zip/lib/"}, "corp-maven", "1a1a1a1a",
			"", false},
		// Both, as a bin directory and a file of the jar's are there: they agree only when the
		// jar's one directory is bin.
		{"bin is the jar's one directory", []string{"apache-maven-3.9.6-bin.zip", "bin/lib/"},
			"apache-maven-3.9.6-bin", "1a1a1a1a", "1", true},
		{"bin beside the jar's directory", []string{"apache-maven-3.9.6-bin.zip", "bin/",
			"apache-maven-3.9.6/"}, "apache-maven-3.9.6-bin", "1a1a1a1a", "", false},
	}
	home := filepath.Join(t.TempDir(), "alice")
	layout := map[string]string{}
	want := map[string]string{}
	for index, test := range cases {
		// Each case gets its own URL directory: 64 digits for only-mvnw.cmd, 8 otherwise.
		hash := fmt.Sprintf("%08x", 0x10000000+index)
		if test.hash == long {
			hash = fmt.Sprintf("%064x", index+1)
		}
		dir := ".m2/wrapper/dists/" + test.name + "/" + hash + "/"
		layout[dir] = "/"
		for _, file := range test.files {
			if strings.HasSuffix(file, "/") {
				layout[dir+strings.TrimSuffix(file, "/")] = "/"
			} else {
				layout[dir+file] = "content"
			}
		}
		complete := "0"
		if test.listed {
			complete = "1"
		}
		want[hash] = test.want + " " + complete
	}
	homeLayout(t, home, layout)
	rows := run(t, roster(map[string]string{"alice": home}), table.QueryContext{})
	got := map[string]string{}
	for _, r := range listed(rows) {
		hash := r["distribution_hash"]
		if _, seen := got[hash]; seen {
			t.Errorf("distribution_hash %q listed twice", hash)
		}
		if _, expected := want[hash]; !expected {
			t.Errorf("unexpected row with distribution_hash %q", hash)
		}
		got[hash] = r["installed"] + " " + r["scan_complete"]
	}
	for index, test := range cases {
		hash := fmt.Sprintf("%08x", 0x10000000+index)
		if test.hash == long {
			hash = fmt.Sprintf("%064x", index+1)
		}
		if got[hash] != want[hash] {
			t.Errorf("%s: installed and scan_complete %q, want %q", test.about, got[hash], want[hash])
		}
	}
}

// TestMavenHashNotHex: only-mvnw.cmd names a directory with the SHA-256 as 64 lowercase hex
// digits, so 64 other characters are no wrapper's name: installed is NULL, and the version is
// read from the one directory, where a jar that states another version is found.
func TestMavenHashNotHex(t *testing.T) {
	home := filepath.Join(t.TempDir(), "alice")
	zs, ys := strings.Repeat("z", 64), strings.Repeat("y", 64)
	homeLayout(t, home, map[string]string{
		".m2/wrapper/dists/apache-maven-3.9.6-bin/" + zs + "/apache-maven-3.9.6-bin.zip": "zip",
		".m2/wrapper/dists/apache-maven-3.9.9-bin/" + ys + "/apache-maven-3.9.9-bin.zip": "zip",
		".m2/wrapper/dists/apache-maven-3.9.9-bin/" + ys + "/apache-maven-3.9.9/lib/maven-core-3.8.1.jar": jarWith(t,
			mavenBuildEntry, "version=3.8.1\n"),
	})
	got, found := homeRowsIn(t, home, "version", "distribution_version", "installed", "scan_complete")
	if strings.Join(got, ",") != "   0,3.9.6   0" || !strings.Contains(found, warnSentences[warnInstallUndecided]) ||
		!strings.Contains(found, warnSentences[warnVersionDiffers]) {
		t.Errorf("rows = %q, warnings = %s", got, found)
	}
}

// TestMavenShortHashWithALeadingZero: the jar's Integer.toHexString and only-mvnw's printf %x
// write the 32-bit hash with no leading zero, so 00 and 0123 are no wrapper's name: the hash is
// withheld, counted in values_dropped, and installed is NULL. 0 alone is the hash 0, and a
// 64-digit name may start with 0, as mvnw.cmd writes two digits per byte.
func TestMavenShortHashWithALeadingZero(t *testing.T) {
	m := ".m2/wrapper/dists/apache-maven-3.9.6/"
	sha := "0" + strings.Repeat("a", 63)
	got, found := homeRows(t, map[string]string{
		m + "00/bin/mvn":   "#!/bin/sh",
		m + "00/lib":       "/",
		m + "0123/bin/mvn": "#!/bin/sh",
		m + "0123/lib":     "/",
		m + "0/bin/mvn":    "#!/bin/sh",
		m + "0/lib":        "/",
		m + sha + "/bin":   "/",
	}, "distribution_hash", "installed", "scan_complete")
	if strings.Join(got, ",") != "  0,  0,0  0,"+sha+" 1 1" ||
		!strings.Contains(found, warnSentences[warnValuesDropped]+" [count=2]") ||
		!strings.Contains(found, warnSentences[warnInstallUndecided]+" [count=3]") {
		t.Errorf("rows = %q, warnings = %s", got, found)
	}
}

// TestMavenCustomNameUnderAHashNoWrapperWrites: a custom Maven name is never reported, as
// only-mvnw takes it from the URL's query as well and can write the jar's layout, and a hash
// directory no wrapper writes drops its hash too.
func TestMavenCustomNameUnderAHashNoWrapperWrites(t *testing.T) {
	home := filepath.Join(t.TempDir(), "alice")
	homeLayout(t, home, map[string]string{
		".m2/wrapper/dists/corp-maven/notahash/apache-maven-3.9.6": "/",
		".m2/wrapper/dists/corp-maven/notahash/corp-maven.zip":     "zip",
		".m2/wrapper/dists/corp-maven/1a1a1a1a/apache-maven-3.9.6": "/",
		".m2/wrapper/dists/corp-maven/1a1a1a1a/corp-maven.zip":     "zip",
	})
	got, found := homeRowsIn(t, home, "distribution_name", "distribution_hash", "installed", "scan_complete")
	if strings.Join(got, ",") != "   0, 1a1a1a1a 1 0" ||
		!strings.Contains(found, warnSentences[warnValuesDropped]+" [count=3]") {
		t.Errorf("rows = %q, warnings = %s", got, found)
	}
}

// TestMavenWhoRuns: only-mvnw.cmd alone names a directory with 64 hex digits, the jar can run
// against any other, and only the jar's layout, its archive beside one directory, excludes
// only-mvnw.
func TestMavenWhoRuns(t *testing.T) {
	for _, test := range []struct {
		windows, jarLayout bool
		jar, script        bool
	}{
		{windows: true, script: true},
		{windows: true, jarLayout: true, script: true},
		{jarLayout: true, jar: true},
		{jar: true, script: true},
	} {
		jar, script := mavenWhoRuns(test.windows, test.jarLayout)
		if jar != test.jar || script != test.script {
			t.Errorf("%+v: jar %v script %v", test, jar, script)
		}
	}
}

// TestMavenInstalledAgreement: installed is a reading every wrapper that runs shares.
func TestMavenInstalledAgreement(t *testing.T) {
	for _, test := range []struct {
		readings []mavenReading
		want     mavenReading
	}{
		{[]mavenReading{readingReuses}, readingReuses},
		{[]mavenReading{readingDownloads}, readingDownloads},
		{[]mavenReading{readingReuses, readingReuses}, readingReuses},
		{[]mavenReading{readingReuses, readingDownloads}, readingUnknown},
		{[]mavenReading{readingReuses, readingUnknown}, readingUnknown},
		{[]mavenReading{readingUnknown}, readingUnknown},
	} {
		if got := mavenInstalled(test.readings); got != test.want {
			t.Errorf("%v: %v, want %v", test.readings, got, test.want)
		}
	}
}

// TestMavenListingCutShortWithADecidedInstall: a 64-digit directory is only-mvnw.cmd's, which
// reuses it whatever it holds, so installed is 1, but the directory was not listed in full, so the
// row is incomplete and the refused link is a warning, not an undecided install.
func TestMavenListingCutShortWithADecidedInstall(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("creating a symbolic link needs a privilege the test account may not have")
	}
	home := filepath.Join(t.TempDir(), "alice")
	long := strings.Repeat("a", 64)
	m := ".m2/wrapper/dists/apache-maven-3.9.6/" + long + "/"
	homeLayout(t, home, withMavenClassPath(t, map[string]string{m + "bin/mvn.cmd": "@echo off",
		m + "bin/m2.conf": stockM2Conf, m + "lib/maven-core-3.9.6.jar": jarWith(t, mavenBuildEntry, "version=3.9.6\n"),
		"elsewhere": ""}))
	if err := os.Symlink(filepath.Join(home, "elsewhere"), filepath.Join(home, filepath.FromSlash(m+"NOTICE"))); err != nil {
		t.Fatal(err)
	}
	got, found := homeRowsIn(t, home, "distribution_hash", "distribution_version", "installed", "scan_complete")
	if strings.Join(got, ",") != long+" 3.9.6 1 0" || strings.Contains(found, warnSentences[warnInstallUndecided]) ||
		!strings.Contains(found, "symbolic link") {
		t.Errorf("rows = %v, warnings = %s", got, found)
	}
}

// TestMavenRootBesideAnArchive: only-mvnw runs bin/mvn from a root whatever files the jar writes
// are beside it, so the root's maven-core version is read with an archive or a download there.
func TestMavenRootBesideAnArchive(t *testing.T) {
	m := ".m2/wrapper/dists/apache-maven-3.9.6-bin/"
	core := jarWith(t, mavenBuildEntry, "version=3.9.6\n")
	got, _ := homeRows(t, withMavenClassPath(t, map[string]string{
		m + "1a1a1a1a/apache-maven-3.9.6-bin.zip":      "zip",
		m + "1a1a1a1a/bin/mvn":                         "#!/bin/sh",
		m + "1a1a1a1a/bin/m2.conf":                     stockM2Conf,
		m + "1a1a1a1a/lib/maven-core-3.9.6.jar":        core,
		m + "2b2b2b2b/apache-maven-3.9.6-bin.zip.part": "zip",
		m + "2b2b2b2b/bin/mvn":                         "#!/bin/sh",
		m + "2b2b2b2b/bin/m2.conf":                     stockM2Conf,
		m + "2b2b2b2b/lib/maven-core-3.9.6.jar":        core,
	}), "distribution_hash", "distribution_version", "installed")
	want := []string{"1a1a1a1a 3.9.6 ", "2b2b2b2b 3.9.6 "}
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Errorf("rows:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
}

// TestMavenRootBesideALinkedArchive: a root, bin beside another directory, is read as a root when
// a file the jar writes beside it is a symbolic link as well, so a maven-core version or an mvnd
// name that disagrees with Maven's files counts in distribution_version_differs.
func TestMavenRootBesideALinkedArchive(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("creating a symbolic link needs a privilege the test account may not have")
	}
	home := filepath.Join(t.TempDir(), "alice")
	m := ".m2/wrapper/dists/"
	maven, mvnd := "apache-maven-3.9.6", "maven-mvnd-1.0.2-darwin-aarch64"
	core := func(version string) string { return jarWith(t, mavenBuildEntry, "version="+version+"\n") }
	homeLayout(t, home, withMavenClassPath(t, map[string]string{
		m + maven + "/1a1a1a1a/bin/mvn":                  "#!/bin/sh",
		m + maven + "/1a1a1a1a/lib/maven-core-3.8.1.jar": core("3.8.1"),
		m + maven + "/2b2b2b2b/bin/mvn":                  "#!/bin/sh",
		m + maven + "/2b2b2b2b/bin/m2.conf":              stockM2Conf,
		m + maven + "/2b2b2b2b/lib/maven-core-3.9.6.jar": core("3.9.6"),
		m + mvnd + "/3c3c3c3c/bin/mvnd":                  "#!/bin/sh",
		m + mvnd + "/3c3c3c3c/lib/maven-core-3.9.6.jar":  core("3.9.6"),
		"elsewhere": "",
	}))
	for _, rel := range []string{maven + "/1a1a1a1a/" + maven + ".zip", maven + "/2b2b2b2b/" + maven + ".zip",
		mvnd + "/3c3c3c3c/" + mvnd + ".zip"} {
		if err := os.Symlink(filepath.Join(home, "elsewhere"), filepath.Join(home, filepath.FromSlash(m+rel))); err != nil {
			t.Fatal(err)
		}
	}
	got, found := homeRowsIn(t, home, "distribution_hash", "tool", "version", "distribution_version", "installed",
		"scan_complete")
	want := []string{"1a1a1a1a maven    0", "2b2b2b2b maven 3.9.6 3.9.6  0", "3c3c3c3c     0"}
	if strings.Join(got, "\n") != strings.Join(want, "\n") ||
		!strings.Contains(found, warnSentences[warnVersionDiffers]+" [count=2]") ||
		!strings.Contains(found, warnSentences[warnInstallUndecided]+" [count=3]") {
		t.Errorf("rows:\n%s\nwant:\n%s\nwarnings: %s", strings.Join(got, "\n"), strings.Join(want, "\n"), found)
	}
}

// TestMavenBinBesideALinkIsUndecided: a link the scan refuses is not an observed directory, so a
// bin directory beside it alone can still be the jar's one directory, and installed is NULL.
func TestMavenBinBesideALinkIsUndecided(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("creating a symbolic link needs a privilege the test account may not have")
	}
	home := filepath.Join(t.TempDir(), "alice")
	m := ".m2/wrapper/dists/apache-maven-3.9.6/1a1a1a1a/"
	homeLayout(t, home, map[string]string{m + "bin/mvn": "#!/bin/sh", "elsewhere": ""})
	if err := os.Symlink(filepath.Join(home, "elsewhere"), filepath.Join(home, filepath.FromSlash(m+"notes"))); err != nil {
		t.Fatal(err)
	}
	got, found := homeRowsIn(t, home, "distribution_hash", "installed", "scan_complete")
	if strings.Join(got, ",") != "1a1a1a1a  0" || !strings.Contains(found, warnSentences[warnInstallUndecided]) {
		t.Errorf("rows = %v, warnings = %s", got, found)
	}
}

// TestMavenPartFileCase: on a case-sensitive filesystem the jar's download is <name>.part in that
// case, so <NAME>.part beside the archive and <name>.PART alone are not one. On a filesystem that
// matches names in any case they are, and the row is undecided. corp-maven is not an official
// name, so it is withheld and the row is incomplete on either filesystem.
func TestMavenPartFileCase(t *testing.T) {
	home := filepath.Join(t.TempDir(), "alice")
	m := ".m2/wrapper/dists/corp-maven/"
	homeLayout(t, home, map[string]string{
		m + "1a1a1a1a/corp-maven-3.9.6": "/", m + "1a1a1a1a/corp-maven.zip": "zip",
		m + "1a1a1a1a/CORP-MAVEN.part":  "partial",
		m + "2b2b2b2b/corp-maven-3.9.6": "/", m + "2b2b2b2b/corp-maven.PART": "archive",
	})
	want := "1a1a1a1a 1 0,2b2b2b2b 1 0"
	if caseInsensitive(t, home) {
		want = "1a1a1a1a  0,2b2b2b2b  0"
	}
	got, _ := homeRowsIn(t, home, "distribution_hash", "installed", "scan_complete")
	if strings.Join(got, ",") != want {
		t.Errorf("rows = %v, want %s", got, want)
	}
}

// TestMavenDecidedListingTruncatedAndLink: a 64-digit directory is installed whatever it holds,
// so a listing past its cap that also refused a link leaves the row incomplete with both
// findings, and the truncation sentence names the directory, not only the folder. The listing is
// stubbed, as which entries fall within the cap depends on the filesystem's order.
func TestMavenDecidedListingTruncatedAndLink(t *testing.T) {
	home := filepath.Join(t.TempDir(), "alice")
	dir := ".m2/wrapper/dists/apache-maven-3.9.6/" + strings.Repeat("a", 64)
	homeLayout(t, home, map[string]string{dir + "/bin/mvn.cmd": "@echo off",
		".m2/wrapper/dists/apache-maven-3.9.9/7f8e9d0c/bin/mvn": "#!/bin/sh",
		".m2/wrapper/dists/apache-maven-3.9.9/7f8e9d0c/lib":     "/"})
	saved := listSubdirNames
	t.Cleanup(func() { listSubdirNames = saved })
	listSubdirNames = func(base, rel string, limit int) ([]string, int, bool, error) {
		names, links, truncated, err := saved(base, rel, limit)
		if filepath.ToSlash(rel) == dir {
			return names, links + 1, true, err
		}
		return names, links, truncated, err
	}
	got, found := homeRowsIn(t, home, "version", "installed", "scan_complete")
	if strings.Join(got, ",") != "3.9.6 1 0,3.9.9  0" || !strings.Contains(found, "symbolic link") ||
		!strings.Contains(found, warnSentences[warnEntriesTruncated]) ||
		!strings.Contains(warnSentences[warnEntriesTruncated], "distribution directory") {
		t.Errorf("rows = %v, warnings = %s", got, found)
	}
}
