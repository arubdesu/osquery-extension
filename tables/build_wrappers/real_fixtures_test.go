package build_wrappers

import (
	"os"
	"path/filepath"
	"testing"
)

// TestRealWrapperProperties reads each unmodified file under testdata/real and checks what it
// lists against the file.
func TestRealWrapperProperties(t *testing.T) {
	skipWithoutMD5(t)
	for _, fixture := range []struct {
		dir, source string
		want        wrapperEntry
		differ      bool
	}{
		{"gradle-bin-sha256/okhttp", gradlePropertiesFile, wrapperEntry{Tool: toolGradle, Version: "9.9.3",
			DistributionName: "gradle-9.9.3-bin",
			DistributionType: typeBin, Host: "services.gradle.org",
			Hash:                       gradleURLHash("https://services.gradle.org/distributions/gradle-9.9.3-bin.zip"),
			DistributionSHA256Recorded: "1",
			DistributionSHA256:         "4f2135b741f272acc88c168a52202a0a63fceee0cd61ee753da79694cd2b1e4b",
			ValidateURL:                "1"}, false},
		{"gradle-all/picasso", gradlePropertiesFile, wrapperEntry{Tool: toolGradle, Version: "8.10.2",
			DistributionName: "gradle-8.10.2-all",
			DistributionType: typeAll, Host: "services.gradle.org",
			Hash:                       gradleURLHash("https://services.gradle.org/distributions/gradle-8.10.2-all.zip"),
			DistributionSHA256Recorded: "0", ValidateURL: "1"}, false},
		{"gradle-4.10/butterknife", gradlePropertiesFile, wrapperEntry{Tool: toolGradle, Version: "4.10.3",
			DistributionName: "gradle-4.10.3-bin",
			DistributionType: typeBin, Host: "services.gradle.org",
			Hash:                       gradleURLHash("https://services.gradle.org/distributions/gradle-4.10.3-bin.zip"),
			DistributionSHA256Recorded: "0"}, false},
		{"maven-only-script-sha256/quarkus", mavenPropertiesFile, wrapperEntry{Tool: toolMaven,
			Version: "3.10.3", DistributionType: typeBin,
			DistributionName: "apache-maven-3.10.3-bin", Host: "repo.maven.apache.org",
			DistributionSHA256Recorded: "1",
			DistributionSHA256:         "2de8fb0ea3128cf57d070602a2aa05821647943e1e09bd36f29eb1f7b2bd935d",
			WrapperSHA256Recorded:      "0", WrapperVersion: "3.3.4"}, false},
		// The file ends with no line feed, so only-mvnw would stop, and the jar reads the URL.
		{"maven-unterminated/takari-maven-wrapper", mavenPropertiesFile, wrapperEntry{Tool: toolMaven,
			Version: "3.3.1", DistributionType: typeBin, DistributionName: "apache-maven-3.3.1-bin",
			Host: "repo1.maven.org", DistributionSHA256Recorded: "0", WrapperSHA256Recorded: "0"}, false},
		// The jar reads https:// and the scripts' loop https\://, so the URL's values are not
		// reported.
		{"maven-escaped-colon/spring-data-commons", mavenPropertiesFile, wrapperEntry{Tool: toolMaven,
			DistributionSHA256Recorded: "0", WrapperSHA256Recorded: "0"}, true},
	} {
		data, err := os.ReadFile(filepath.Join("testdata", "real", fixture.dir, filepath.Base(fixture.source)))
		if err != nil {
			t.Fatal(err)
		}
		parsedFile := parseFile(fixture.source, data)
		want := fixture.want
		want.Source, want.SourceFile = sourceProject, fixture.source
		if parsedFile.Unusable || parsedFile.Value.entry != want {
			t.Errorf("%s: got %+v, want %+v", fixture.dir, parsedFile.Value.entry, want)
		}
		differ := len(parsedFile.Findings) == 1 && parsedFile.Findings[0].Code == warnReadersDiffer
		if differ != fixture.differ || (!fixture.differ && len(parsedFile.Findings) != 0) {
			t.Errorf("%s: findings %v", fixture.dir, parsedFile.Findings)
		}
	}
}
