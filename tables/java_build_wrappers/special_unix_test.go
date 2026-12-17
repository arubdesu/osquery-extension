//go:build unix

package java_build_wrappers

import (
	"net"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
)

// TestMavenArchiveOfAnyType: the jar checks only Files.notExists for its archive, so a FIFO at
// the archive's name beside one directory is reused, installed 1, and a socket, which open
// refuses, leaves installed NULL. A FIFO at a Gradle marker's name is not markerFile.isFile(), so
// Gradle downloads again, installed 0.
func TestMavenArchiveOfAnyType(t *testing.T) {
	home := filepath.Join(t.TempDir(), "alice")
	m := ".m2/wrapper/dists/corp-maven/"
	g := ".gradle/wrapper/dists/gradle-8.5-bin/aaa111/"
	layout := map[string]string{
		m + "1a1a1a1a/corp-maven-3.9.6": "/",
		m + "2b2b2b2b/corp-maven-3.9.6": "/",
	}
	for rel, content := range gradleLib(t, g+"gradle-8.5", "8.5", "8.5") {
		layout[rel] = content
	}
	homeLayout(t, home, layout)
	for _, rel := range []string{m + "1a1a1a1a/corp-maven.zip", g + "gradle-8.5-bin.zip.ok"} {
		if err := syscall.Mkfifo(filepath.Join(home, filepath.FromSlash(rel)), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	// A temporary directory's path can be longer than a socket address allows, so the socket is
	// bound by its name from inside its directory.
	t.Chdir(filepath.Join(home, filepath.FromSlash(m+"2b2b2b2b")))
	listener, err := net.Listen("unix", "corp-maven.zip")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = listener.Close() }()
	want := "1a1a1a1a 1 1,2b2b2b2b  0,aaa111 0 1"
	got, found := homeRowsIn(t, home, "distribution_hash", "installed", "scan_complete")
	if strings.Join(got, ",") != want || strings.Count(found, warnSentences[warnInstallUndecided]) != 1 {
		t.Errorf("rows = %v, warnings = %s", got, found)
	}
}
