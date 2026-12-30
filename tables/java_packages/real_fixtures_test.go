package java_packages

import (
	"os"
	"path/filepath"
	"slices"
	"testing"
)

// realFixture is one unmodified lock file under testdata/real and what it must list. Each count is
// the file's entry lines, as every one is listed.
type realFixture struct {
	path    string
	entries int
	// markers are the plugin marker modules the file locks.
	markers int
	spots   []string
}

// realLockfiles are the lock files of testdata/real.
var realLockfiles = []realFixture{
	{path: "gradle-9.9.3/reflection-util/gradle.lockfile", entries: 67,
		spots: []string{"com.h2database:h2:2.5.252=testRuntimeClasspath"}},
	{path: "gradle-9.9.3/reflection-util/buildscript-gradle.lockfile", entries: 27, markers: 2,
		spots: []string{"com.diffplug.spotless:com.diffplug.spotless.gradle.plugin:8.12.0=classpath"}},
	{path: "gradle-9.9.3/reflection-util/settings-gradle.lockfile", entries: 5, markers: 1,
		spots: []string{"com.gradleup.nmcp:nmcp:1.6.2=classpath"}},
	{path: "gradle-9.4.1/nomulus/gradle.lockfile", entries: 41,
		spots: []string{"com.google.guava:listenablefuture:9999.0-empty-to-avoid-conflict-with-guava=checkstyle"}},
	{path: "gradle-9.4.1/nomulus/buildscript-gradle.lockfile", entries: 50, markers: 5,
		spots: []string{"com.gradleup.shadow:shadow-gradle-plugin:9.4.0=classpath"}},
}

// TestRealLockfiles: each real lock file is read in full, every entry listed with its lock IDs,
// and nothing dropped.
func TestRealLockfiles(t *testing.T) {
	for _, fixture := range realLockfiles {
		t.Run(fixture.path, func(t *testing.T) {
			data, err := os.ReadFile(filepath.Join("testdata", "real", filepath.FromSlash(fixture.path)))
			if err != nil {
				t.Fatal(err)
			}
			result := parseLockfile(data)
			if result.Malformed || result.Truncated || result.Dropped != 0 || result.DroppedValues != 0 {
				t.Fatalf("result = %+v", result)
			}
			got := summary(result)
			if len(got) != fixture.entries {
				t.Errorf("%d entries, want %d", len(got), fixture.entries)
			}
			markers := 0
			for _, entry := range result.Entries {
				if entry.Artifact == entry.Group+pluginMarkerSuffix {
					markers++
				}
			}
			if markers != fixture.markers {
				t.Errorf("%d plugin markers, want %d", markers, fixture.markers)
			}
			for _, spot := range fixture.spots {
				if !slices.Contains(got, spot) {
					t.Errorf("no entry %s", spot)
				}
			}
		})
	}
}
