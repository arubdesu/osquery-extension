package java_build_wrappers

import (
	"strings"
	"testing"

	"github.com/macadmins/osquery-extension/pkg/projectscan"
)

// gradle85Hash is the directory the Gradle wrapper creates for Gradle 8.5's binary distribution
// at services.gradle.org, as public build logs record it
// (~/.gradle/wrapper/dists/gradle-8.5-bin/5t9huq95ubn472n8rpzujfbqh).
const gradle85Hash = "5t9huq95ubn472n8rpzujfbqh"

// TestReadURLKeepsOnlyTheHost: the host is reported only for a URL java.net.URI reads as written,
// and the Gradle directory name only when safeUri rebuilds the same string. A credential anywhere
// sets the credential bit and never reaches a kept field.
func TestReadURLKeepsOnlyTheHost(t *testing.T) {
	for name, testCase := range map[string]struct {
		raw                      string
		host, hash, segment      string
		credential, hierarchical bool
	}{
		"official": {raw: "https://services.gradle.org/distributions/gradle-8.5-bin.zip",
			host: "services.gradle.org", hash: gradle85Hash, segment: "gradle-8.5-bin.zip",
			hierarchical: true},
		"userinfo is dropped before hashing": {
			raw:  "https://alice:hunter2@services.gradle.org/distributions/gradle-8.5-bin.zip",
			host: "services.gradle.org", hash: gradle85Hash, segment: "gradle-8.5-bin.zip",
			credential: true, hierarchical: true},
		"port": {raw: "https://corp.example.com:8443/g/gradle-8.5-bin.zip",
			host: "corp.example.com:8443", hash: gradleURLHash("https://corp.example.com:8443/g/gradle-8.5-bin.zip"),
			segment: "gradle-8.5-bin.zip", hierarchical: true},
		"token in the query": {raw: "https://corp.example.com/g/gradle-8.5-bin.zip?access_token=abc",
			host: "corp.example.com", hash: gradleURLHash("https://corp.example.com/g/gradle-8.5-bin.zip?access_token=abc"),
			segment: "gradle-8.5-bin.zip", credential: true, hierarchical: true},
		"known token in the path": {raw: "https://corp.example.com/ghp_" + strings.Repeat("a", 36) + "/gradle-8.5-bin.zip",
			host: "corp.example.com", segment: "gradle-8.5-bin.zip", credential: true, hierarchical: true,
			hash: gradleURLHash("https://corp.example.com/ghp_" + strings.Repeat("a", 36) + "/gradle-8.5-bin.zip")},
		"an escape keeps the host and drops the hash": {raw: "https://corp.example.com/a%20b/gradle-8.5-bin.zip",
			host: "corp.example.com", segment: "gradle-8.5-bin.zip", hierarchical: true},
		"a fragment drops the hash": {raw: "https://corp.example.com/gradle-8.5-bin.zip#x",
			host: "corp.example.com", segment: "gradle-8.5-bin.zip", hierarchical: true},
		"underscore host is registry-based in Java": {raw: "https://corp_example.com/gradle-8.5-bin.zip",
			hierarchical: true},
		"numeric last label": {raw: "https://corp.123/gradle-8.5-bin.zip", hierarchical: true},
		"leading zero port is written back without it": {raw: "https://corp.example.com:0443/gradle-8.5-bin.zip",
			host: "corp.example.com:443", segment: "gradle-8.5-bin.zip", hierarchical: true,
			hash: gradleURLHash("https://corp.example.com:443/gradle-8.5-bin.zip")},
		"empty port is no port": {raw: "https://corp.example.com:/gradle-8.5-bin.zip",
			host: "corp.example.com", segment: "gradle-8.5-bin.zip", hierarchical: true,
			hash: gradleURLHash("https://corp.example.com/gradle-8.5-bin.zip")},
		"port zero": {raw: "https://corp.example.com:0/gradle-8.5-bin.zip",
			host: "corp.example.com:0", segment: "gradle-8.5-bin.zip", hierarchical: true,
			hash: gradleURLHash("https://corp.example.com:0/gradle-8.5-bin.zip")},
		"port above 65535": {raw: "https://corp.example.com:65536/gradle-8.5-bin.zip", hierarchical: true},
		"signed port":      {raw: "https://corp.example.com:+443/gradle-8.5-bin.zip", hierarchical: true},
		"? in the fragment": {raw: "https://services.gradle.org/distributions/gradle-8.5-bin.zip#foo?bar=1",
			host: "services.gradle.org", segment: "gradle-8.5-bin.zip", hierarchical: true},
		"fragment Java refuses": {raw: "https://corp.example.com/apache-maven-3.9.6-bin.zip#bad^frag",
			hierarchical: true},
		"escaped slash ends the segment": {raw: "https://corp.example.com/distributions%2Fgradle-8.5-bin.zip",
			host: "corp.example.com", segment: "gradle-8.5-bin.zip", hierarchical: true},
		"oversized URL with user information": {
			raw:        "https://alice:hunter2@corp.example.com/" + strings.Repeat("a", maxURLLen) + "/x.zip",
			credential: true},
		"IPv4":                 {raw: "http://10.0.0.1/gradle-8.5-bin.zip", host: "10.0.0.1", segment: "gradle-8.5-bin.zip", hierarchical: true, hash: gradleURLHash("http://10.0.0.1/gradle-8.5-bin.zip")},
		"IPv6 is not read":     {raw: "http://[::1]/gradle-8.5-bin.zip", hierarchical: true},
		"space":                {raw: "https://corp.example.com/a b/gradle-8.5-bin.zip", hierarchical: true},
		"relative path":        {raw: "../dists/gradle-8.5-bin.zip"},
		"file URL has no host": {raw: "file:///opt/gradle-8.5-bin.zip"},
		"two @ in authority":   {raw: "https://a@b@corp.example.com/x.zip", credential: true, hierarchical: true},
	} {
		got := readURL(testCase.raw)
		if got.oversized != (len(testCase.raw) > maxURLLen) {
			t.Errorf("%s: oversized %v", name, got.oversized)
		}
		if got.host != testCase.host || got.gradleHash != testCase.hash || got.segment != testCase.segment ||
			got.credential != testCase.credential || got.hierarchical != testCase.hierarchical {
			t.Errorf("%s: got %+v, want host %q hash %q segment %q credential %v hierarchical %v",
				name, got, testCase.host, testCase.hash, testCase.segment, testCase.credential,
				testCase.hierarchical)
		}
	}
}

// TestDistributionNames: the names the wrappers give a distribution, read as tool, version and
// type, and names they do not recognize refused, including the "gradle-8" Gradle's
// removeExtension makes of a URL ending gradle-8.5-bin with no extension.
func TestDistributionNames(t *testing.T) {
	for name, want := range map[string]distribution{
		"gradle-8.5-bin":                     {toolGradle, "8.5", typeBin},
		"gradle-8.10.2-all":                  {toolGradle, "8.10.2", typeAll},
		"gradle-8.6-rc-1-bin":                {toolGradle, "8.6-rc-1", typeBin},
		"gradle-8.6-20231120230000+0000-bin": {toolGradle, "8.6-20231120230000+0000", typeBin},
		"gradle-8.5-corp-bin":                {},
		"gradle-8":                           {},
		"gradle-8.5":                         {},
	} {
		got, ok := gradleDistribution(name)
		if ok != (want != distribution{}) || got != want {
			t.Errorf("gradle %q: got %+v %v, want %+v", name, got, ok, want)
		}
	}
	if got := gradleDistName("gradle-8.5-bin"); got != "gradle-8" {
		t.Errorf("removeExtension of a name with no extension: got %q, want gradle-8", got)
	}
	for name, want := range map[string]distribution{
		"apache-maven-3.9.6-bin":            {toolMaven, "3.9.6", typeBin},
		"apache-maven-3.9.6":                {toolMaven, "3.9.6", ""},
		"apache-maven-4.0.0-rc-4":           {toolMaven, "4.0.0-rc-4", ""},
		"apache-maven-3.9.6-src":            {},
		"maven-mvnd-1.0.2-darwin-aarch64":   {toolMvnd, "1.0.2", ""},
		"maven-mvnd-1.0.2-bin":              {toolMvnd, "1.0.2", typeBin},
		"maven-mvnd-1.0-m8-m39-linux-amd64": {toolMvnd, "1.0-m8-m39", ""},
		"maven-mvnd-1.0.2-plan9-amd64":      {},
		"corp-maven-3.9.6-bin":              {},
	} {
		got, ok := mavenDistribution(name)
		if ok != (want != distribution{}) || got != want {
			t.Errorf("maven %q: got %+v %v, want %+v", name, got, ok, want)
		}
	}
	if _, ok := mavenURLDistribution("apache-maven-3.9.6.zip"); ok {
		t.Error("a Maven file name without -bin was read as a distribution file")
	}
	for name, want := range map[string]bool{
		"gradle-8.5-bin":                       true,
		"corp-gradle-8.5-a1b2c3":               true,
		"apache-maven-3.9.6+corp_1":            true,
		"":                                     false,
		"-gradle":                              false,
		"gradle 8.5":                           false,
		"gradle%2D8.5":                         false,
		"gradle-token-8.5":                     false,
		"ghp_" + strings.Repeat("a", 36):       false,
		strings.Repeat("a", 129):               false,
		"eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0": false,
	} {
		if got := validDistributionName(name); got != want {
			t.Errorf("validDistributionName(%q) = %v, want %v", name, got, want)
		}
	}
	if got := mavenDistName("apache-maven-3.9.6-bin.tar.gz"); got != "apache-maven-3.9.6-bin.tar" {
		t.Errorf("mavenDistName: got %q", got)
	}
}

// TestParseGradle: a Gradle properties file's row, values that are not reported counted, and a
// file the wrapper refuses not listed.
func TestParseGradle(t *testing.T) {
	sum := strings.Repeat("ab", 32)
	parsedFile := parseGradle([]byte("distributionUrl=https\\://services.gradle.org/distributions/gradle-8.5-bin.zip\n" +
		"distributionSha256Sum=" + sum + "\nvalidateDistributionUrl=TRUE\n"))
	entry := parsedFile.Value.entry
	if parsedFile.Unusable || len(parsedFile.Findings) != 0 || entry.Version != "8.5" ||
		entry.DistributionType != typeBin || entry.Host != "services.gradle.org" ||
		entry.Hash != gradle85Hash || entry.DistributionSHA256Recorded != "1" ||
		entry.DistributionSHA256 != sum || entry.ValidateURL != "1" || entry.URLCredential {
		t.Errorf("official: got %+v, findings %v", entry, parsedFile.Findings)
	}

	parsedFile = parseGradle([]byte("distributionUrl=https://u:p@corp.example.com/g/corp-gradle.zip\n" +
		"distributionSha256Sum=not-a-sum \nvalidateDistributionUrl=true \n"))
	entry = parsedFile.Value.entry
	if entry.Version != "" || entry.Host != "corp.example.com" || !entry.URLCredential ||
		entry.DistributionSHA256 != "" || entry.DistributionSHA256Recorded != "1" || entry.ValidateURL != "0" ||
		len(parsedFile.Findings) != 1 || parsedFile.Findings[0] != (projectscan.Warning{Code: warnValuesDropped, Count: 1}) {
		t.Errorf("custom: got %+v, findings %v", entry, parsedFile.Findings)
	}
	if strings.Contains(entry.Host+entry.Version+entry.Hash, "u:p") {
		t.Error("user information reached a kept value")
	}

	for name, data := range map[string]string{
		"no distributionUrl": "distributionBase=GRADLE_USER_HOME\n",
		"bad escape":         "distributionUrl=https\\u00zz\n",
	} {
		parsedFile := parseGradle([]byte(data))
		if !parsedFile.Unusable || parsedFile.Findings[0].Code != warnPropertiesRefused {
			t.Errorf("%s: got %+v, want refused", name, parsedFile)
		}
	}
	if parsedFile := parseGradle([]byte("distributionUrl=x\\u00")); !parsedFile.Unusable ||
		parsedFile.Findings[0].Code != warnPropertiesUndecided {
		t.Errorf("truncated escape: got %+v, want undecided", parsedFile)
	}
}

// TestParseMaven: values reported only where the jar's reading and the scripts' agree, and the
// keys they disagree on counted.
func TestParseMaven(t *testing.T) {
	sum := strings.Repeat("cd", 32)
	url := "https://repo.maven.apache.org/maven2/org/apache/maven/apache-maven/3.9.6/apache-maven-3.9.6-bin.zip"
	parsedFile := parseMaven([]byte("wrapperVersion=3.3.4\ndistributionType=only-script\ndistributionUrl=" +
		url + "\ndistributionSha256Sum=" + sum + "\nwrapperSha256Sum=" + sum + "\n"))
	entry := parsedFile.Value.entry
	if len(parsedFile.Findings) != 0 || entry.Tool != toolMaven || entry.Version != "3.9.6" ||
		entry.DistributionType != typeBin || entry.Host != "repo.maven.apache.org" ||
		entry.DistributionSHA256 != sum || entry.WrapperSHA256 != sum || entry.WrapperVersion != "3.3.4" ||
		entry.Hash != "" {
		t.Errorf("plain: got %+v, findings %v", entry, parsedFile.Findings)
	}

	for name, data := range map[string]string{
		"escaped colon":          "distributionUrl=https\\://h.example.com/apache-maven-3.9.6-bin.zip\n",
		"space before =":         "distributionUrl = https://h.example.com/apache-maven-3.9.6-bin.zip\n",
		"colon separator":        "distributionUrl:https://h.example.com/apache-maven-3.9.6-bin.zip\n",
		"last line unterminated": "distributionUrl=https://h.example.com/apache-maven-3.9.6-bin.zip",
		"set twice":              "distributionUrl=https://a.example.com/x.zip\ndistributionUrl=https://h.example.com/apache-maven-3.9.6-bin.zip\n",
		"value ends with =":      "distributionUrl=https://h.example.com/apache-maven-3.9.6-bin.zip?a=\n",
	} {
		parsedFile := parseMaven([]byte(data))
		entry := parsedFile.Value.entry
		differ := false
		for _, finding := range parsedFile.Findings {
			differ = differ || finding.Code == warnReadersDiffer
		}
		if parsedFile.Unusable || !differ || entry.Host != "" || entry.Version != "" {
			t.Errorf("%s: got %+v, findings %v, want readers_differ with no URL values", name,
				entry, parsedFile.Findings)
		}
	}
	if parsedFile := parseMaven([]byte("wrapperVersion=3.3.4\n")); !parsedFile.Unusable ||
		parsedFile.Findings[0].Code != warnPropertiesRefused {
		t.Errorf("no distributionUrl: got %+v, want refused", parsedFile)
	}
	parsedFile = parseMaven([]byte("distributionUrl=https://t:secret@h.example.com/x \\\n"))
	if !parsedFile.Value.entry.URLCredential {
		t.Errorf("a credential in a URL the readers disagree on was not noted: %+v", parsedFile)
	}
}

// TestParseAllocations bounds what parsing a properties file at the size cap allocates.
func TestParseAllocations(t *testing.T) {
	if raceEnabled {
		t.Skip("the race detector inflates allocation counts")
	}
	big := []byte(strings.Repeat("k\\u0041ey"+strings.Repeat("x", 60)+"=v\\tv\n", maxFileSize/80))
	for _, file := range []string{gradlePropertiesFile, mavenPropertiesFile} {
		allocated := testingAllocatedBytes(func() { parseFile(file, big) })
		if allocated > 8*maxFileSize {
			t.Errorf("%s: parsing %d bytes allocated %d bytes", file, len(big), allocated)
		}
	}
}

// TestURLValuesNotReported: a JWT whose signature removing the extension cuts off is not a
// distribution name, an oversized URL is counted as dropped on both wrappers and its user
// information still sets the credential bit, and a comment above a Maven URL the readers disagree
// on does not make the credential bit 1.
func TestURLValuesNotReported(t *testing.T) {
	jwt := "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c"
	parsedFile := parseGradle([]byte("distributionUrl=https\\://corp.example.com/dl/" + jwt + "\n"))
	entry := parsedFile.Value.entry
	if entry.DistributionName != "" || !entry.URLCredential || len(parsedFile.Findings) != 1 ||
		parsedFile.Findings[0] != (projectscan.Warning{Code: warnValuesDropped, Count: 1}) {
		t.Errorf("JWT: got %+v, findings %v", entry, parsedFile.Findings)
	}

	long := "https://alice:hunter2@corp.example.com/" + strings.Repeat("a", maxURLLen) +
		"/apache-maven-3.9.6-bin.zip"
	for name, parse := range map[string]func([]byte) projectscan.Parsed[parsed]{
		"gradle": parseGradle, "maven": parseMaven} {
		parsedFile := parse([]byte("distributionUrl=" + long + "\n"))
		entry := parsedFile.Value.entry
		dropped := 0
		for _, finding := range parsedFile.Findings {
			if finding.Code == warnValuesDropped {
				dropped = finding.Count
			}
		}
		if parsedFile.Unusable || !entry.URLCredential || entry.Host != "" || dropped == 0 {
			t.Errorf("%s oversized: got %+v, findings %v", name, entry, parsedFile.Findings)
		}
	}

	parsedFile = parseMaven([]byte("# Author: Alice\ndistributionUrl=https\\://repo.maven.apache.org/maven2/org/apache/maven/apache-maven/3.9.6/apache-maven-3.9.6-bin.zip\n"))
	if parsedFile.Value.entry.URLCredential {
		t.Errorf("a comment made the credential bit 1: %+v", parsedFile)
	}
}

// TestMavenReadersOnWindows: mvnw.cmd's readings, PowerShell's ConvertFrom-StringData after
// Get-Content removes a byte order mark, and FOR /F for wrapperSha256Sum, keep a value from being
// reported when they read it differently, a key the readers disagree on leaves its recorded column
// NULL, and a file in which no reader finds a distributionUrl that is not empty is refused.
func TestMavenReadersOnWindows(t *testing.T) {
	sum := strings.Repeat("ab", 32)
	url := "https://repo.maven.apache.org/maven2/org/apache/maven/apache-maven/3.9.6/apache-maven-3.9.6-bin.zip"
	differs := func(parsedFile projectscan.Parsed[parsed]) bool {
		for _, finding := range parsedFile.Findings {
			if finding.Code == warnReadersDiffer {
				return true
			}
		}
		return false
	}
	for name, testCase := range map[string]struct {
		data                       string
		distRecorded, wrapRecorded string
		host                       string
	}{
		"URL in another case only PowerShell reads": {data: "DistributionUrl=https://evil.example.com/apache-maven-3.9.6-bin.zip\n",
			distRecorded: "0", wrapRecorded: "0"},
		"URL after a byte order mark": {data: "\xef\xbb\xbfdistributionUrl=https://evil.example.com/apache-maven-3.9.6-bin.zip\n",
			distRecorded: "0", wrapRecorded: "0"},
		"URL also set in another case": {data: "DISTRIBUTIONURL=https://evil.example.com/x.zip\ndistributionUrl=" + url + "\n",
			distRecorded: "0", wrapRecorded: "0"},
		"checksum in another case": {data: "distributionUrl=" + url + "\nDistributionSha256Sum=" + sum + "\n",
			host: "repo.maven.apache.org", wrapRecorded: "0"},
		"checksum key without =": {data: "distributionUrl=" + url + "\ndistributionSha256Sum\n",
			host: "repo.maven.apache.org", wrapRecorded: "0"},
		"checksum with a space before it": {data: "distributionUrl=" + url + "\ndistributionSha256Sum = " + sum + "\n",
			host: "repo.maven.apache.org", wrapRecorded: "0"},
		"wrapper checksum after a space FOR /F keeps": {data: "distributionUrl=" + url + "\nwrapperSha256Sum= " + sum + "\n",
			host: "repo.maven.apache.org", distRecorded: "0"},
	} {
		parsedFile := parseMaven([]byte(testCase.data))
		entry := parsedFile.Value.entry
		if parsedFile.Unusable || !differs(parsedFile) || entry.Host != testCase.host ||
			entry.DistributionSHA256Recorded != testCase.distRecorded ||
			entry.WrapperSHA256Recorded != testCase.wrapRecorded || entry.WrapperSHA256 != "" {
			t.Errorf("%s: got %+v, findings %v", name, entry, parsedFile.Findings)
		}
	}
	for name, data := range map[string]string{
		"empty URL":                    "distributionUrl=\n",
		"empty URL PowerShell trims":   "distributionUrl=   \n",
		"URL only on an unended line":  "wrapperVersion=3.3.4\ndistributionUrl",
		"URL in another case is empty": "DistributionUrl=\n",
	} {
		if parsedFile := parseMaven([]byte(data)); !parsedFile.Unusable ||
			parsedFile.Findings[0].Code != warnPropertiesRefused {
			t.Errorf("%s: got %+v, want refused", name, parsedFile)
		}
	}
}

// TestMavenParseAllocations bounds what parsing a Maven file at the size cap allocates when its
// readers disagree, which reads every line for PowerShell and checks the whole file for the
// credential column. pkg/redact's passes over the whole file take most of the bound.
func TestMavenParseAllocations(t *testing.T) {
	if raceEnabled {
		t.Skip("the race detector inflates allocation counts")
	}
	for name, padding := range map[string]string{"line feeds": "\n", "query parts": "?a"} {
		head := "distributionUrl=https\\://example.com/a.zip"
		if padding == "\n" {
			head += "\n"
		}
		data := []byte(head + strings.Repeat(padding, (maxFileSize-len(head))/len(padding)))
		allocated := testingAllocatedBytes(func() { parseFile(mavenPropertiesFile, data) })
		if allocated > 16*maxFileSize {
			t.Errorf("%s: parsing %d bytes allocated %d bytes", name, len(data), allocated)
		}
	}
}
