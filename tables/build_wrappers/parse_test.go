package build_wrappers

import (
	"encoding/binary"
	"math"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"testing"
	"time"
	"unicode/utf16"

	"github.com/macadmins/osquery-extension/pkg/projectscan"
)

// gradle85Hash is the directory the Gradle wrapper creates for Gradle 8.5's binary distribution
// at services.gradle.org, as public build logs record it
// (~/.gradle/wrapper/dists/gradle-8.5-bin/5t9huq95ubn472n8rpzujfbqh).
const gradle85Hash = "5t9huq95ubn472n8rpzujfbqh"

// TestReadURLKeepsOnlyTheHost: the host is reported only for a URL java.net.URI reads as written,
// and the Gradle directory name only when safeUri rebuilds the same string. A credential anywhere
// sets the credential bit and never reaches a kept field.
// longHost is a host name of 253 bytes, the longest a DNS resolver accepts.
var longHost = strings.Repeat("a", 63) + "." + strings.Repeat("b", 63) + "." + strings.Repeat("c", 63) + "." +
	strings.Repeat("d", 61)

func TestReadURLKeepsOnlyTheHost(t *testing.T) {
	skipWithoutMD5(t)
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
		// java.net.URI reads an authority that does not parse as a server as registry-based, with no
		// host, and getPath still returns the path the wrappers read.
		"underscore host is registry-based in Java": {raw: "https://corp_example.com/gradle-8.5-bin.zip",
			segment: "gradle-8.5-bin.zip", hierarchical: true},
		"numeric last label": {raw: "https://corp.123/gradle-8.5-bin.zip", segment: "gradle-8.5-bin.zip", hierarchical: true},
		"leading zero port is written back without it": {raw: "https://corp.example.com:0443/gradle-8.5-bin.zip",
			host: "corp.example.com:443", segment: "gradle-8.5-bin.zip", hierarchical: true,
			hash: gradleURLHash("https://corp.example.com:443/gradle-8.5-bin.zip")},
		"empty port is no port": {raw: "https://corp.example.com:/gradle-8.5-bin.zip",
			host: "corp.example.com", segment: "gradle-8.5-bin.zip", hierarchical: true,
			hash: gradleURLHash("https://corp.example.com/gradle-8.5-bin.zip")},
		"port zero": {raw: "https://corp.example.com:0/gradle-8.5-bin.zip",
			host: "corp.example.com:0", segment: "gradle-8.5-bin.zip", hierarchical: true,
			hash: gradleURLHash("https://corp.example.com:0/gradle-8.5-bin.zip")},
		// Integer.parseInt reads it, and safeUri writes it back into the string getHash hashes.
		"port above 65535": {raw: "https://corp.example.com:65536/gradle-8.5-bin.zip",
			host: "corp.example.com:65536", hash: "5jha03as2f74tsm2lx9u4qypi", segment: "gradle-8.5-bin.zip",
			hierarchical: true},
		"port past Integer.MAX_VALUE": {raw: "https://corp.example.com:2147483648/gradle-8.5-bin.zip",
			segment: "gradle-8.5-bin.zip", hierarchical: true},
		"trailing dot": {raw: "https://services.gradle.org./distributions/gradle-8.5-bin.zip",
			host: "services.gradle.org.", hash: "bo4xsa0aj25t4mv4xi9u1n4zx", segment: "gradle-8.5-bin.zip",
			hierarchical: true},
		// The 253-byte limit excludes the root's trailing dot.
		"trailing dot past 253 bytes": {raw: "https://" + longHost + "./gradle-8.5-bin.zip", host: longHost + ".",
			hash: gradleURLHash("https://" + longHost + "./gradle-8.5-bin.zip"), segment: "gradle-8.5-bin.zip",
			hierarchical: true},
		"254 bytes without a trailing dot": {raw: "https://" + longHost + "a/gradle-8.5-bin.zip",
			segment: "gradle-8.5-bin.zip", hierarchical: true},
		"two trailing dots": {raw: "https://services.gradle.org../gradle-8.5-bin.zip", segment: "gradle-8.5-bin.zip",
			hierarchical: true},
		"IPv4 with a leading zero": {raw: "https://127.0.0.01/gradle-8.5-bin.zip", host: "127.0.0.01",
			hash: gradleURLHash("https://127.0.0.01/gradle-8.5-bin.zip"), segment: "gradle-8.5-bin.zip",
			hierarchical: true},
		"IPv4 with a trailing dot": {raw: "https://127.0.0.1./gradle-8.5-bin.zip", segment: "gradle-8.5-bin.zip",
			hierarchical: true},
		"one numeric label is a host name": {raw: "http://123/gradle-8.5-bin.zip", host: "123",
			hash: gradleURLHash("http://123/gradle-8.5-bin.zip"), segment: "gradle-8.5-bin.zip", hierarchical: true},
		"one numeric label above 255 with a trailing dot": {raw: "http://256./gradle-8.5-bin.zip", host: "256.",
			hash: gradleURLHash("http://256./gradle-8.5-bin.zip"), segment: "gradle-8.5-bin.zip", hierarchical: true},
		"three numeric labels": {raw: "http://1.2.3/gradle-8.5-bin.zip", segment: "gradle-8.5-bin.zip", hierarchical: true},
		"IPv4 byte above 255": {raw: "https://127.0.0.256/gradle-8.5-bin.zip", segment: "gradle-8.5-bin.zip",
			hierarchical: true},
		"brackets in the query": {raw: "https://h/a.zip?x[]=1", host: "h",
			hash: "enk73zj63gfgpnzwkxpfhh1u5", segment: "a.zip", hierarchical: true},
		"brackets in the path": {raw: "https://corp.example.com/a[1].zip", hierarchical: true},
		"encoded credential word in the query": {raw: "https://corp.example.com/a.zip?%74oken=x",
			host: "corp.example.com", segment: "a.zip", credential: true, hierarchical: true},
		"signed port": {raw: "https://corp.example.com:+443/gradle-8.5-bin.zip", segment: "gradle-8.5-bin.zip",
			hierarchical: true},
		"? in the fragment": {raw: "https://services.gradle.org/distributions/gradle-8.5-bin.zip#foo?bar=1",
			host: "services.gradle.org", segment: "gradle-8.5-bin.zip", hierarchical: true},
		"fragment Java refuses": {raw: "https://corp.example.com/apache-maven-3.9.6-bin.zip#bad^frag",
			hierarchical: true},
		"escaped slash ends the segment": {raw: "https://corp.example.com/distributions%2Fgradle-8.5-bin.zip",
			host: "corp.example.com", segment: "gradle-8.5-bin.zip", hierarchical: true},
		"oversized URL with user information": {
			raw:        "https://alice:hunter2@corp.example.com/" + strings.Repeat("a", maxURLLen) + "/x.zip",
			credential: true},
		"IPv4": {raw: "http://10.0.0.1/gradle-8.5-bin.zip", host: "10.0.0.1", segment: "gradle-8.5-bin.zip", hierarchical: true, hash: gradleURLHash("http://10.0.0.1/gradle-8.5-bin.zip")},
		// getHost returns an IPv6 literal with its brackets, and safeUri writes it back so. The
		// host is not reported.
		"IPv6": {raw: "https://[::1]/distributions/gradle-8.5-bin.zip", hash: "9okh48t2pw2szjg4vekr4r0rn",
			segment: "gradle-8.5-bin.zip", hierarchical: true},
		"IPv6 with user information, scope and port": {raw: "https://u@[fe80::1:2.3.4.5%en0]:08443/gradle-8.5-bin.zip",
			hash: gradleURLHash("https://[fe80::1:2.3.4.5%en0]:8443/gradle-8.5-bin.zip"), segment: "gradle-8.5-bin.zip",
			credential: true, hierarchical: true},
		"IPv6 with user information outside ASCII": {raw: "https://us\u00e9r@[::1]/distributions/gradle-8.5-bin.zip",
			hash: "9okh48t2pw2szjg4vekr4r0rn", segment: "gradle-8.5-bin.zip", credential: true, hierarchical: true},
		"IPv6 with a space in user information": {raw: "https://a\u3000b@[::1]/gradle-8.5-bin.zip", credential: true,
			hierarchical: true},
		"IPv6 of 16 bytes with ::":      {raw: "https://[1:2:3:4:5:6:7::8]/gradle-8.5-bin.zip", hierarchical: true},
		"IPv6 of 14 bytes":              {raw: "https://[1:2:3:4:5:6:7]/gradle-8.5-bin.zip", hierarchical: true},
		"IPv6 with an empty scope":      {raw: "https://[::1%]/gradle-8.5-bin.zip", hierarchical: true},
		"IPv6 followed by a name":       {raw: "https://[::1]x/gradle-8.5-bin.zip", hierarchical: true},
		"IPv6 with two ::":              {raw: "https://[1::2::3]/gradle-8.5-bin.zip", hierarchical: true},
		"closing bracket in a name":     {raw: "https://a]b/gradle-8.5-bin.zip", hierarchical: true},
		"IPv6 with a group of 5 digits": {raw: "https://[::12345]/gradle-8.5-bin.zip", hierarchical: true},
		"space":                         {raw: "https://corp.example.com/a b/gradle-8.5-bin.zip", hierarchical: true},
		// Gradle resolves a value with no scheme as a file beside the properties file.
		"relative path":              {raw: "../dists/gradle-8.5-bin.zip", segment: "gradle-8.5-bin.zip"},
		"relative path with a colon": {raw: "../a:b/gradle-8.5-bin.zip"},
		"relative path with a slash": {raw: "../dists/gradle-8.5-bin.zip/"},
		"relative path with a query": {raw: "../dists/gradle-8.5-bin.zip?x=1"},
		"relative path with escapes": {raw: "../dists%2Fgradle-8.5-bin.zip"},
		"relative path with //":      {raw: "//dists/gradle-8.5-bin.zip"},
		"relative path ending in ..": {raw: "dists/.."},
		// getPath reads the path of a URL with no authority.
		"file URL has no host": {raw: "file:///opt/gradle-8.5-bin.zip", segment: "gradle-8.5-bin.zip",
			hash: gradleURLHash("file:/opt/gradle-8.5-bin.zip")},
		"file URL with one slash": {raw: "file:/opt/gradle-8.5-bin.zip", segment: "gradle-8.5-bin.zip",
			hash: gradleURLHash("file:/opt/gradle-8.5-bin.zip")},
		"file URL with a drive": {raw: "file:///C:/Users/alice/gradle-8.5-bin.zip", segment: "gradle-8.5-bin.zip",
			hash: gradleURLHash("file:/C:/Users/alice/gradle-8.5-bin.zip")},
		"file URL with nothing after //": {raw: "file://"},
		// safeUri writes file://opt/gradle-8.5-bin.zip, whose authority is opt.
		"file URL with a path that starts with //": {raw: "file:////opt/gradle-8.5-bin.zip", segment: "gradle-8.5-bin.zip"},
		"two @ in authority":                       {raw: "https://a@b@corp.example.com/x.zip", segment: "x.zip", credential: true, hierarchical: true},
		"authority Java refuses":                   {raw: "https://corp^example.com/gradle-8.5-bin.zip", hierarchical: true},
		"authority outside ASCII is registry-based": {raw: "https://b\u00fccher.example/gradle-8.5-bin.zip",
			segment: "gradle-8.5-bin.zip", hierarchical: true},
		"space outside ASCII in the authority": {raw: "https://a\u3000b/gradle-8.5-bin.zip", hierarchical: true},
		"malformed escape in the authority":    {raw: "https://a%4g/gradle-8.5-bin.zip", hierarchical: true},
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
// removeExtension makes of a URL ending gradle-8.5-bin with no extension, and Gradle versions
// outside the published forms, a preview and a qualifier before a nightly stamp.
func TestDistributionNames(t *testing.T) {
	for name, want := range map[string]distribution{
		"gradle-8.5-bin":                          {toolGradle, "8.5", typeBin},
		"gradle-8.10.2-all":                       {toolGradle, "8.10.2", typeAll},
		"gradle-8.6-rc-1-bin":                     {toolGradle, "8.6-rc-1", typeBin},
		"gradle-8.6-20231120230000+0000-bin":      {toolGradle, "8.6-20231120230000+0000", typeBin},
		"gradle-1.0-milestone-8a-bin":             {toolGradle, "1.0-milestone-8a", typeBin},
		"gradle-1.0-milestone-2a-all":             {toolGradle, "1.0-milestone-2a", typeAll},
		"gradle-1.0-milestone-9a-bin":             {},
		"gradle-8.6-preview-1-bin":                {},
		"gradle-8.6-rc-1-20231120230000+0000-bin": {},
		"gradle-8.5-corp-bin":                     {},
		"gradle-8":                                {},
		"gradle-8.5":                              {},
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
		"apache-maven-3.9.6-bin":                   {toolMaven, "3.9.6", typeBin},
		"apache-maven-3.9.6":                       {toolMaven, "3.9.6", ""},
		"apache-maven-4.0.0-rc-4":                  {toolMaven, "4.0.0-rc-4", ""},
		"apache-maven-4.1.0-20250710.120440-1-bin": {toolMaven, "4.1.0-20250710.120440-1", typeBin},
		"apache-maven-4.1.0-20250710.12044-1-bin":  {},
		"apache-maven-3.9.6-src":                   {},
		"maven-mvnd-1.0.2-darwin-aarch64":          {toolMvnd, "1.0.2", ""},
		"maven-mvnd-1.0.2-bin":                     {toolMvnd, "1.0.2", typeBin},
		"maven-mvnd-1.0-m8-m39-linux-amd64":        {toolMvnd, "1.0-m8-m39", ""},
		"maven-mvnd-1.0.2-plan9-amd64":             {},
		"corp-maven-3.9.6-bin":                     {},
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

// TestURLWithAnAuthorityAndNoHost: java.net.URI reads the path of a URL whose authority is an
// IPv6 literal or registry-based, and both wrappers name the distribution from getPath, so the
// version and name are listed and only the host is counted in values_dropped.
func TestURLWithAnAuthorityAndNoHost(t *testing.T) {
	skipWithoutMD5(t)
	parsedFile := parseGradle([]byte("distributionUrl=https\\://[::1]/distributions/gradle-8.5-bin.zip\n"))
	entry := parsedFile.Value.entry
	if entry.Version != "8.5" || entry.DistributionType != typeBin || entry.DistributionName != "gradle-8.5-bin" ||
		entry.Host != "" || entry.Hash != "9okh48t2pw2szjg4vekr4r0rn" || findingCodes(parsedFile)[warnValuesDropped] != 1 {
		t.Errorf("gradle IPv6: got %+v, findings %v", entry, parsedFile.Findings)
	}
	for _, url := range []string{"https://[::1]/repo/apache-maven-3.9.6-bin.zip", "https://corp_example.com/repo/apache-maven-3.9.6-bin.zip"} {
		parsedFile = parseMaven([]byte("distributionUrl=" + url + "\n"))
		entry = parsedFile.Value.entry
		if entry.Version != "3.9.6" || entry.DistributionName != "apache-maven-3.9.6-bin" || entry.Host != "" ||
			findingCodes(parsedFile)[warnValuesDropped] != 1 {
			t.Errorf("maven %s: got %+v, findings %v", url, entry, parsedFile.Findings)
		}
	}
}

// TestParseGradle: a Gradle properties file's row, values that are not reported counted, and a
// file the wrapper refuses not listed.
func TestParseGradle(t *testing.T) {
	skipWithoutMD5(t)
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

// TestGradleDeprecatedURLSettings: wrappers from Gradle 1.0 to 2.14.1 build the URL from four
// settings when distributionUrl is not set, and later ones throw, so a file with all four is
// undecided, and one that misses any, or that every wrapper refuses for its base, is refused.
func TestGradleDeprecatedURLSettings(t *testing.T) {
	parts := "urlRoot=http\\://corp.example.com/gradle\ndistributionName=gradle\n" +
		"distributionVersion=0.9\ndistributionClassifier=bin\n"
	for name, testCase := range map[string]struct {
		data string
		want warnCode
	}{
		"all four":      {parts, warnPropertiesUndecided},
		"three":         {strings.Replace(parts, "distributionClassifier=bin\n", "", 1), warnPropertiesRefused},
		"unknown base":  {parts + "distributionBase=HOME\n", warnPropertiesRefused},
		"NUL in a path": {parts + "zipStorePath=a\\u0000\n", warnPropertiesRefused},
	} {
		parsedFile := parseGradle([]byte(testCase.data))
		if !parsedFile.Unusable || len(parsedFile.Findings) != 1 || parsedFile.Findings[0].Code != testCase.want {
			t.Errorf("%s: got %+v, want %s", name, parsedFile, testCase.want)
		}
	}
	parsedFile := parseGradle([]byte(parts + "distributionUrl=https://corp.example.com/gradle-8.5-bin.zip\n"))
	if parsedFile.Unusable || parsedFile.Value.entry.Version != "8.5" {
		t.Errorf("beside distributionUrl: got %+v, want version 8.5", parsedFile)
	}
}

// TestGradleNumberSettings: Gradle 7.6 and later read networkTimeout, and 9.5 and later retries
// and retryBackOffMs, with Integer.parseInt and refuse the file when it throws, and earlier
// wrappers ignore them, so a value parseInt may refuse makes the file undecided.
func TestGradleNumberSettings(t *testing.T) {
	url := "distributionUrl=https://services.gradle.org/distributions/gradle-8.5-bin.zip\n"
	for name, setting := range map[string]string{
		"word":            "networkTimeout=ten\n",
		"trailing space":  "networkTimeout=10000 \n",
		"empty":           "retries=\n",
		"decimal":         "retryBackOffMs=1.5\n",
		"past int":        "networkTimeout=2147483648\n",
		"escaped digit":   "retries=\\u0661\n",
		"later one wrong": "retries=1\nretries=x\n",
	} {
		parsedFile := parseGradle([]byte(url + setting))
		if !parsedFile.Unusable || len(parsedFile.Findings) != 1 ||
			parsedFile.Findings[0].Code != warnPropertiesUndecided {
			t.Errorf("%s: got %+v, want undecided", name, parsedFile)
		}
	}
	parsedFile := parseGradle([]byte(url + "networkTimeout=10000\nretries=+3\nretryBackOffMs=-1\n" +
		"networkTimeoutMs=ten\n"))
	if entry := parsedFile.Value.entry; parsedFile.Unusable || len(parsedFile.Findings) != hashFindings() ||
		entry.Version != "8.5" {
		t.Errorf("numbers: got %+v, findings %v", entry, parsedFile.Findings)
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
		"escaped colon":              "distributionUrl=https\\://h.example.com/apache-maven-3.9.6-bin.zip\n",
		"space before =":             "distributionUrl = https://h.example.com/apache-maven-3.9.6-bin.zip\n",
		"colon separator":            "distributionUrl:https://h.example.com/apache-maven-3.9.6-bin.zip\n",
		"unterminated after another": "distributionUrl=https://a.example.com/x.zip\ndistributionUrl=https://h.example.com/apache-maven-3.9.6-bin.zip",
		"unterminated with a space":  "distributionUrl=https://h.example.com/apache-maven-3.9.6-bin.zip ",
		"unterminated and escaped":   "distributionUrl=https\\://h.example.com/apache-maven-3.9.6-bin.zip",
		"set twice":                  "distributionUrl=https://a.example.com/x.zip\ndistributionUrl=https://h.example.com/apache-maven-3.9.6-bin.zip\n",
		"value ends with =":          "distributionUrl=https://h.example.com/apache-maven-3.9.6-bin.zip?a=\n",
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
	// only-mvnw stops on a distributionUrl it misses for the line feed at the end of the file, and
	// runs without a distributionSha256Sum it misses, so only the URL is reported.
	unterminated := "distributionUrl=" + url
	for name, data := range map[string]string{"URL last": "wrapperVersion=3.3.4\n" + unterminated,
		"URL alone": unterminated, "URL and a carriage return": unterminated + "\r"} {
		parsedFile := parseMaven([]byte(data))
		if entry := parsedFile.Value.entry; parsedFile.Unusable || len(parsedFile.Findings) != 0 ||
			entry.Version != "3.9.6" || entry.Host != "repo.maven.apache.org" {
			t.Errorf("%s with no line feed: got %+v, findings %v", name, entry, parsedFile.Findings)
		}
	}
	for _, end := range []string{"", "\r"} {
		parsedFile := parseMaven([]byte(unterminated + "\ndistributionSha256Sum=" + sum + end))
		if entry := parsedFile.Value.entry; entry.Version != "3.9.6" || entry.DistributionSHA256 != "" ||
			entry.DistributionSHA256Recorded != "" || len(parsedFile.Findings) != 1 ||
			parsedFile.Findings[0] != (projectscan.Warning{Code: warnReadersDiffer, Count: 1}) {
			t.Errorf("checksum ending %q: got %+v, findings %v", end, entry, parsedFile.Findings)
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
	skipWithoutMD5(t)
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
		// Windows PowerShell 5.1 reads a file without a byte order mark in the ANSI code page,
		// where 0xA0 is a no-break space that it trims.
		"URL after an ANSI no-break space": {data: "\xa0distributionUrl=https://evil.example.com/apache-maven-3.9.6-bin.zip\n",
			distRecorded: "0", wrapRecorded: "0"},
		"checksum after an ANSI no-break space": {data: "distributionUrl=" + url + "\n\xa0distributionSha256Sum=" + sum + "\n",
			host: "repo.maven.apache.org", wrapRecorded: "0"},
		// Each decoding of a file with no byte order mark is read on its own: Windows-1252 reads
		// C2 A0 as the name Â and E2 80 83 as three letters, where UTF-8 trims both, and UTF-8
		// reads A0 as U+FFFD, where Windows-1252 trims it.
		"line UTF-8 refuses and ANSI reads": {data: "DistributionUrl=https://evil.example.com/apache-maven-3.9.6-bin.zip\n\xc2\xa0=x\n",
			distRecorded: "0", wrapRecorded: "0"},
		"em space line ANSI reads": {data: "DistributionUrl=https://evil.example.com/apache-maven-3.9.6-bin.zip\n\xe2\x80\x83=x\n",
			distRecorded: "0", wrapRecorded: "0"},
		"line ANSI refuses and UTF-8 reads": {data: "DistributionUrl=https://evil.example.com/apache-maven-3.9.6-bin.zip\n\xa0=x\n",
			distRecorded: "0", wrapRecorded: "0"},
		"URL only ANSI reads":  {data: "DistributionUrl=\xc2\xa0\n", distRecorded: "0", wrapRecorded: "0"},
		"URL only UTF-8 reads": {data: "DistributionUrl=\xa0\n", distRecorded: "0", wrapRecorded: "0"},
		// Every escape here is one Regex.Unescape reads, \c\ taking the backslash after the c.
		"URL with escapes PowerShell reads": {data: "DistributionUrl=https://evil.example.com/\\x41\\u0042\\101\\n\\cA\\c\\a\\:.zip\n",
			distRecorded: "0", wrapRecorded: "0"},
		// Whether Regex.Unescape throws on a backslash before a letter outside ASCII depends on
		// the decoding.
		"URL with an escaped letter outside ASCII": {data: "DistributionUrl=https://evil.example.com/\\\xc3\xa9.zip\n",
			distRecorded: "0", wrapRecorded: "0"},
		// UTF-8 reads \Q as an escape Regex.Unescape throws on, and a double-byte ANSI code page,
		// such as 936, can read A9 5C as one character.
		"URL with \\Q a double-byte code page may read": {data: "DistributionUrl=https://evil.example.com/\xa9\\Q.zip\n",
			distRecorded: "0", wrapRecorded: "0"},
		"wrapper checksum after a space FOR /F keeps": {data: "distributionUrl=" + url + "\nwrapperSha256Sum= " + sum + "\n",
			host: "repo.maven.apache.org", distRecorded: "0"},
		// Code page 932, the ANSI code page of a Japanese system locale, reads 81 40 as U+3000,
		// which String.Trim removes, so PowerShell reads these lines as the key or a comment.
		"URL after a code page 932 ideographic space": {data: "\x81\x40distributionUrl=https://evil.example.com/apache-maven-3.9.6-bin.zip\n",
			distRecorded: "0", wrapRecorded: "0"},
		"checksum after a code page 932 ideographic space": {data: "distributionUrl=" + url + "\n\x81\x40distributionSha256Sum=" + sum + "\n",
			host: "repo.maven.apache.org", wrapRecorded: "0"},
		"comment after a code page 932 ideographic space": {data: "\x81\x40# note\nDistributionUrl=https://evil.example.com/apache-maven-3.9.6-bin.zip\n",
			distRecorded: "0", wrapRecorded: "0"},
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
		// Regex.Unescape drops a backslash at the end, so PowerShell reads an empty URL.
		"URL that is a backslash":        "DistributionUrl=\\\n",
		"URL that is a spaced backslash": "DistributionUrl= \\ \n",
		// Regex.Unescape throws on these escapes, so ConvertFrom-StringData reads no URL.
		"URL with a \\u escape of letters":        "DistributionUrl=\\uZZZZ\n",
		"URL with a short \\x escape":             "DistributionUrl=https://evil.example.com/\\x4\n",
		"URL with \\c at the end":                 "DistributionUrl=https://evil.example.com/\\c\n",
		"URL with \\c before a digit":             "DistributionUrl=https://evil.example.com/\\c1.zip\n",
		"URL with \\d":                            "DistributionUrl=https://evil.example.com/\\d.zip\n",
		"URL with \\8":                            "DistributionUrl=https://evil.example.com/\\8.zip\n",
		"URL with \\_ after an escaped backslash": "DistributionUrl=https://evil.example.com/\\\\\\_.zip\n",
	} {
		if parsedFile := parseMaven([]byte(data)); !parsedFile.Unusable ||
			parsedFile.Findings[0].Code != warnPropertiesRefused {
			t.Errorf("%s: got %+v, want refused", name, parsedFile)
		}
	}
}

// TestMavenCredentialOnlyDoubleByteReads: a URL with user information that only PowerShell reads,
// in code page 932 after an ideographic space, sets the credential column, while the jar reads
// distribution\Url as distributionUrl, a name PowerShell does not unescape.
func TestMavenCredentialOnlyDoubleByteReads(t *testing.T) {
	data := "distribution\\Url=" + mavenURL +
		"\n\x81\x40distributionUrl=https://alice:hunter2@evil.example.com/apache-maven-3.9.6-bin.zip\n"
	parsedFile := parseMaven([]byte(data))
	if parsedFile.Unusable || !parsedFile.Value.entry.URLCredential || parsedFile.Value.entry.Host != "" ||
		findingCodes(parsedFile)[warnReadersDiffer] == 0 {
		t.Errorf("got %+v, findings %v", parsedFile.Value.entry, parsedFile.Findings)
	}
}

// TestPowerShellCommentWithTheKey: ConvertFrom-StringData skips a line whose trimmed text starts
// with #, in every decoding, so a comment with a byte outside ASCII and the key's name in a file
// with no byte order mark neither makes the readers differ nor sets the credential column.
func TestPowerShellCommentWithTheKey(t *testing.T) {
	plain := parseMaven([]byte("# Caf\xe9: distributionUrl = official\ndistributionUrl=" + mavenURL + "\n"))
	if plain.Unusable || plain.Value.entry.Version != "3.9.6" ||
		plain.Value.entry.Host != "repo.maven.apache.org" || len(plain.Findings) != 0 {
		t.Errorf("comment above the key: got %+v, findings %v", plain.Value.entry, plain.Findings)
	}
	comment := parseMaven([]byte(" \t# Caf\xe9 distributionUrl=https://user:pass@corp.example.com/a.zip\n" +
		"distributionUrl=" + mavenURL + "\n"))
	if comment.Unusable || comment.Value.entry.URLCredential || comment.Value.entry.Version != "3.9.6" {
		t.Errorf("credential in a comment: got %+v, findings %v", comment.Value.entry, comment.Findings)
	}
}

// TestMavenParseAllocations bounds what parsing a Maven file at the size cap allocates when its
// readers disagree, which reads every line for PowerShell and checks the whole file for the
// credential column. pkg/redact's passes over the whole file take most of the bound.
func TestMavenParseAllocations(t *testing.T) {
	if raceEnabled {
		t.Skip("the race detector inflates allocation counts")
	}
	for name, padding := range map[string]string{"line feeds": "\n", "query parts": "?a",
		// Benign assignments after the URL's line, which no reader reads as the URL.
		"assignments on the next line": "-a=x "} {
		head := "distributionUrl=https\\://example.com/a.zip"
		if padding != "?a" {
			head += "\n"
		}
		data := []byte(head + strings.Repeat(padding, (maxFileSize-len(head))/len(padding)))
		allocated := testingAllocatedBytes(func() { parseFile(mavenPropertiesFile, data) })
		if allocated > 16*maxFileSize {
			t.Errorf("%s: parsing %d bytes allocated %d bytes", name, len(data), allocated)
		}
	}
}

// TestManyDistinctURLsCheckedInLinearTime: a file at the size cap of distinct distributionUrl
// lines the readers disagree on checks each value once, without comparing it with every earlier
// one, which takes seconds per file. The test compares the time to parse the file at the cap with
// the time to parse a file of a sixteenth of its size 16 times, which is about the same when the
// work is linear and about 13 times as long for a check that compares each value with every
// earlier one, so the result does not depend on the computer's speed. Each side is timed three
// times, alternating, and its fastest time counts, so a run that other work on the computer slows
// does not decide the result, and a ratio over the limit is measured again, up to three times,
// before the test fails. Each side takes tens of milliseconds, well above the steps of Go's
// monotonic clock on Windows, which reads the interrupt time (time_windows_amd64.s).
func TestManyDistinctURLsCheckedInLinearTime(t *testing.T) {
	if raceEnabled {
		t.Skip("the race detector slows the parse")
	}
	const parts, limit = 16, 4
	small, large := distinctURLLines(maxFileSize/parts), distinctURLLines(maxFileSize)
	var smallTime, largeTime time.Duration
	for range 3 {
		smallTime, largeTime = time.Duration(math.MaxInt64), time.Duration(math.MaxInt64)
		for range 3 {
			start := time.Now()
			for range parts {
				parseMaven(small)
			}
			smallTime = min(smallTime, time.Since(start))
			start = time.Now()
			parseMaven(large)
			largeTime = min(largeTime, time.Since(start))
		}
		if largeTime < limit*smallTime {
			return
		}
	}
	t.Errorf("parsing %d bytes took %v, and parsing %d bytes %d times took %v, want under %d times as long",
		len(large), largeTime, len(small), parts, smallTime, limit)
}

// distinctURLLines is about size bytes of distributionUrl lines, each with another value, and a
// DistributionUrl line, so the readers disagree and the credential check reads every value.
func distinctURLLines(size int) []byte {
	var data strings.Builder
	for index := 0; data.Len() < size-64; index++ {
		data.WriteString("distributionUrl=a" + strconv.Itoa(index) + "\n")
	}
	data.WriteString("DistributionUrl=x\n")
	return []byte(data.String())
}

// findingCodes returns the codes of a parse's findings, with their counts.
func findingCodes(parsedFile projectscan.Parsed[parsed]) map[warnCode]int {
	codes := map[warnCode]int{}
	for _, finding := range parsedFile.Findings {
		codes[finding.Code] = finding.Count
	}
	return codes
}

const mavenURL = "https://repo.maven.apache.org/maven2/org/apache/maven/apache-maven/3.9.6/apache-maven-3.9.6-bin.zip"

// TestMavenChecksumReadersDisagree: a wrapperSha256Sum that mvnw reads as empty, which skips the
// check, or that mvnw.cmd's FOR /F reads as another value, is not reported as pinned, and an empty
// checksum, which every Maven reader treats as none, is not recorded.
func TestMavenChecksumReadersDisagree(t *testing.T) {
	zeros, ones := strings.Repeat("0", 64), strings.Repeat("1", 64)
	for name, data := range map[string]string{
		"NUL before the = on an earlier line": "wrapperSha256Sum\x00=bad\nwrapperSha256Sum=" + zeros + "\n",
		"FOR /F skips leading =":              "wrapperSha256Sum=" + zeros + "\n=wrapperSha256Sum=" + ones + "\n",
		"form feed FOR /F keeps":              "wrapperSha256Sum=\f" + zeros + "\n",
		"= inside the value":                  "wrapperSha256Sum=" + zeros + "=extra\n",
		"two double quotes mvnw.cmd skips":    "wrapperSha256Sum=\"\"\n",
		"two double quotes after a sum":       "wrapperSha256Sum=" + zeros + "\nwrapperSha256Sum=\"\"\n",
		"NUL in a comment FOR /F may stop at": "# \x00\nwrapperSha256Sum=" + zeros + "\n",
	} {
		parsedFile := parseMaven([]byte("distributionUrl=" + mavenURL + "\n" + data))
		entry := parsedFile.Value.entry
		if entry.WrapperSHA256Recorded != "" || entry.WrapperSHA256 != "" ||
			findingCodes(parsedFile)[warnReadersDiffer] != 1 {
			t.Errorf("%s: got %+v, findings %v", name, entry, parsedFile.Findings)
		}
	}
	// A NUL byte after the last wrapperSha256Sum line changes no FOR /F reading.
	if entry := parseMaven([]byte("distributionUrl=" + mavenURL + "\nwrapperSha256Sum=" + zeros + "\nother=\x00\n")).Value.entry; entry.WrapperSHA256Recorded != "1" || entry.WrapperSHA256 != zeros {
		t.Errorf("NUL after the checksum: got %+v", entry)
	}
	parsedFile := parseMaven([]byte("distributionUrl=" + mavenURL + "\ndistributionSha256Sum=\nwrapperSha256Sum=\n"))
	entry := parsedFile.Value.entry
	if entry.DistributionSHA256Recorded != "0" || entry.WrapperSHA256Recorded != "0" || len(parsedFile.Findings) != 0 {
		t.Errorf("empty checksums: got %+v, findings %v", entry, parsedFile.Findings)
	}
}

// TestANULInAnotherKey: a NUL byte decides nothing for a key unless the line is that key once a
// shell drops the NUL or ends the line at it, so distributionUrlBackup with a NUL leaves the
// distributionUrl the readers agree on reported. macOS /bin/sh, bash 3.2.57, ends a line at a NUL,
// so distributionUrl<NUL>Backup=... is an empty distributionUrl there and only-mvnw stops, while
// dash reads the earlier URL: the readers disagree.
func TestANULInAnotherKey(t *testing.T) {
	for name, data := range map[string]string{
		"NUL in the value":   "distributionUrlBackup=unused\x00\n",
		"NUL before the =":   "distributionUrlBackup\x00=unused\n",
		"NUL at the start":   "\x00distributionUrlBackup=unused\n",
		"no = after the NUL": "distributionUrlX\x00\n",
	} {
		parsedFile := parseMaven([]byte("distributionUrl=" + mavenURL + "\n" + data))
		entry := parsedFile.Value.entry
		if entry.Host != "repo.maven.apache.org" || entry.Version != "3.9.6" || len(parsedFile.Findings) != 0 {
			t.Errorf("%s: got %+v, findings %v", name, entry, parsedFile.Findings)
		}
	}
	for name, data := range map[string]string{
		"the key once the NUL is dropped":       "distribution\x00Url=https://h.example.com/apache-maven-3.9.5-bin.zip\n",
		"the key once the line ends at the NUL": "distributionUrl\x00Backup=https://h.example.com/apache-maven-3.9.5-bin.zip\n",
	} {
		parsedFile := parseMaven([]byte("distributionUrl=" + mavenURL + "\n" + data))
		entry := parsedFile.Value.entry
		if entry.Host != "" || entry.Version != "" || findingCodes(parsedFile)[warnReadersDiffer] != 1 {
			t.Errorf("%s: got %+v, findings %v", name, entry, parsedFile.Findings)
		}
	}
}

// utf16LE encodes text as UTF-16LE with a byte order mark.
func utf16LE(text string) []byte {
	out := []byte{0xff, 0xfe}
	for _, unit := range utf16.Encode([]rune(text)) {
		out = binary.LittleEndian.AppendUint16(out, unit)
	}
	return out
}

// TestMavenScriptURLWithoutJava: a file Java refuses, or one in UTF-16 that only PowerShell
// decodes, including one whose ASCII lines only the jar and the scripts read, is still listed when a script reads a URL from it, with every key counted as one the
// readers disagree on, and a file whose only URL is one PowerShell refuses to read is refused.
func TestMavenScriptURLWithoutJava(t *testing.T) {
	for name, testCase := range map[string]struct {
		data   []byte
		status warnCode
		// wrapperRecorded is 0 when every reader, PowerShell decoding the file, finds none.
		wrapperRecorded string
	}{
		"Java refuses another key": {[]byte("other=\\uZZ\ndistributionUrl=https://h.example.com/apache-maven-3.9.6-bin.zip\n"),
			warnPropertiesRefused, ""},
		"UTF-16LE": {utf16LE("distributionUrl=https://h.example.com/apache-maven-3.9.6-bin.zip\r\n" +
			"distributionSha256Sum=" + strings.Repeat("ab", 32) + "\r\n"), "", "0"},
		// ASCII lines after a UTF-16 byte order mark, which the jar and the scripts read and
		// PowerShell decodes as part of a comment or as other characters.
		"ASCII after a UTF-16LE comment": {append(utf16LE("#"), "\ndistributionUrl="+mavenURL+
			"\ndistributionSha256Sum="+strings.Repeat("ab", 32)+"\n"...), "", "0"},
		"ASCII after a UTF-16LE URL": {append(utf16LE("distributionUrl=https://h.example.com/apache-maven-3.9.6-bin.zip\r\n#"),
			"\ndistributionUrl="+mavenURL+"\ndistributionSha256Sum="+strings.Repeat("ab", 32)+"\n"...), "", "0"},
	} {
		parsedFile := parseMaven(testCase.data)
		entry := parsedFile.Value.entry
		codes := findingCodes(parsedFile)
		_, statusFound := codes[testCase.status]
		if parsedFile.Unusable || !parsedFile.Value.present || entry.Tool != toolMaven ||
			entry.Host != "" || entry.Version != "" || entry.DistributionSHA256Recorded != "" ||
			entry.DistributionSHA256 != "" || entry.WrapperSHA256Recorded != testCase.wrapperRecorded || codes[warnReadersDiffer] == 0 ||
			(testCase.status != "" && !statusFound) {
			t.Errorf("%s: got %+v, findings %v", name, entry, parsedFile.Findings)
		}
	}
	// The row is listed, so neither warning says that nothing is.
	for _, code := range []warnCode{warnPropertiesRefused, warnPropertiesUndecided} {
		if strings.Contains(warnSentences[code], "not listed") {
			t.Errorf("%s: %q says the listed row is not listed", code, warnSentences[code])
		}
	}
	if parsedFile := parseMaven([]byte("=foo\nDistributionUrl=https://h.example.com/apache-maven-3.9.6-bin.zip\n")); !parsedFile.Unusable ||
		parsedFile.Findings[0].Code != warnPropertiesRefused {
		t.Errorf("a line PowerShell refuses: got %+v, want refused", parsedFile)
	}
}

// TestMavenPathSettings: the Maven wrapper jar passes distributionPath and zipStorePath to
// Paths.get as it loads the file, which refuses a NUL character on every system, and other
// characters on some, so the file is listed as one the jar refuses or reads two ways, with no URL
// or checksum value, as the only-script mvnw reads neither setting. A drive is undecided, as jar
// releases up to 3.1.0 put it after the base directory's path, which Windows can refuse.
func TestMavenPathSettings(t *testing.T) {
	head := "distributionUrl=" + mavenURL + "\ndistributionSha256Sum=" + strings.Repeat("ab", 32) + "\n"
	for name, testCase := range map[string]struct {
		setting string
		status  warnCode
	}{
		"escaped NUL":           {"zipStorePath=cache\\u0000\n", warnPropertiesRefused},
		"NUL byte":              {"distributionPath=wrapper/dists\x00\n", warnPropertiesRefused},
		"NUL after undecided":   {"distributionPath=a|b\nzipStorePath=\\u0000\n", warnPropertiesRefused},
		"reserved on Windows":   {"zipStorePath=a|b\n", warnPropertiesUndecided},
		"control character":     {"zipStorePath=a\\tb\n", warnPropertiesUndecided},
		"outside ASCII":         {"distributionPath=caf\\u00e9/dists\n", warnPropertiesUndecided},
		"segment ends in space": {"distributionPath=dists /x\n", warnPropertiesUndecided},
		"trailing space":        {"zipStorePath=dists \n", warnPropertiesUndecided},
		"UNC start":             {"zipStorePath=//\n", warnPropertiesUndecided},
		"colon in a segment":    {"zipStorePath=wrapper:dists\n", warnPropertiesUndecided},
		"store on a drive":      {"zipStorePath=C:\\\\m2\\\\dists\n", warnPropertiesUndecided},
		"drive relative":        {"distributionPath=C:dists\n", warnPropertiesUndecided},
	} {
		parsedFile := parseMaven([]byte(head + testCase.setting))
		entry := parsedFile.Value.entry
		codes := findingCodes(parsedFile)
		if _, found := codes[testCase.status]; !found || parsedFile.Unusable || !parsedFile.Value.present ||
			entry.Host != "" || entry.Version != "" || entry.DistributionSHA256Recorded != "" ||
			codes[warnReadersDiffer] != 3 {
			t.Errorf("%s: got %+v, findings %v, want %s", name, entry, parsedFile.Findings, testCase.status)
		}
	}
	// The jar reads distributionUrl before the paths and throws when it is not set, and an empty
	// one resolves to the wrapper's directory, which it cannot unzip, so a file without one is
	// refused, and listed when a script reads a URL, with that URL's credential.
	for name, data := range map[string]string{"no URL": "distributionPath=dists+1\n",
		"empty URL": "distributionUrl=\ndistributionPath=dists+1\n"} {
		if parsedFile := parseMaven([]byte(data)); !parsedFile.Unusable ||
			len(parsedFile.Findings) != 1 || parsedFile.Findings[0].Code != warnPropertiesRefused {
			t.Errorf("%s: got %+v, want refused", name, parsedFile)
		}
	}
	noJavaURL := parseMaven([]byte("distributionPath=dists+1\nDistributionUrl=" + mavenURL + "\n"))
	codes := findingCodes(noJavaURL)
	columns := publish(row{Entry: noJavaURL.Value.entry, SourceFile: mavenPropertiesFile})
	_, refused := codes[warnPropertiesRefused]
	_, undecided := codes[warnPropertiesUndecided]
	if !refused || undecided || noJavaURL.Unusable || !noJavaURL.Value.present ||
		columns["distribution_url_credential"] != "0" {
		t.Errorf("only PowerShell's URL: got %+v, findings %v, want refused, listed and credential 0",
			noJavaURL.Value.entry, noJavaURL.Findings)
	}
	for name, setting := range map[string]string{
		"default":        "distributionPath=wrapper/dists\nzipStorePath=wrapper/dists\n",
		"leading slash":  "zipStorePath=\\\\m2\\\\dists\n",
		"inner space":    "distributionPath=my cache/dists\n",
		"empty":          "zipStorePath=\n",
		"another key":    "zipStorePathX=a|b\n",
		"absolute posix": "distributionPath=/opt/m2/dists\n",
	} {
		parsedFile := parseMaven([]byte(head + setting))
		if entry := parsedFile.Value.entry; len(parsedFile.Findings) != 0 || entry.Version != "3.9.6" ||
			entry.Host != "repo.maven.apache.org" {
			t.Errorf("%s: got %+v, findings %v", name, entry, parsedFile.Findings)
		}
	}
}

// TestGradlePathSettings: the Gradle wrapper converts its distributionPath and zipStorePath paths
// with File.toPath on each run, which refuses a NUL character on every system and other
// characters on some, so the file is refused or undecided and lists no row. A drive is put after
// the base directory's path, which Windows refuses and macOS and Linux accept, so it is undecided.
func TestGradlePathSettings(t *testing.T) {
	gradleURL := "distributionUrl=https://services.gradle.org/distributions/gradle-8.5-bin.zip\n"
	for name, testCase := range map[string]struct {
		setting string
		status  warnCode
	}{
		"escaped NUL":         {"zipStorePath=cache\\u0000\n", warnPropertiesRefused},
		"NUL byte":            {"distributionPath=wrapper/dists\x00\n", warnPropertiesRefused},
		"NUL beside a word":   {"networkTimeout=ten\nzipStorePath=\\u0000\n", warnPropertiesRefused},
		"reserved on Windows": {"zipStorePath=a|b\n", warnPropertiesUndecided},
		"outside ASCII":       {"distributionPath=caf\\u00e9/dists\n", warnPropertiesUndecided},
		"store on a drive":    {"zipStorePath=C:\\\\g\\\\dists\n", warnPropertiesUndecided},
		"drive relative":      {"zipStorePath=C:dists\n", warnPropertiesUndecided},
		"dists on a drive":    {"distributionPath=C:/g/dists\n", warnPropertiesUndecided},
	} {
		parsedFile := parseGradle([]byte(gradleURL + testCase.setting))
		if !parsedFile.Unusable || len(parsedFile.Findings) != 1 || parsedFile.Findings[0].Code != testCase.status {
			t.Errorf("%s: got %+v, want %s", name, parsedFile, testCase.status)
		}
	}
	if parsedFile := parseGradle([]byte(gradleURL + "distributionPath=wrapper/dists\nzipStorePath=\\\\g\\\\dists\n")); parsedFile.Unusable ||
		len(parsedFile.Findings) != hashFindings() || parsedFile.Value.entry.Version != "8.5" {
		t.Errorf("portable paths: got %+v", parsedFile)
	}
}

// TestUnknownBase: every Gradle and Maven wrapper release throws in PathAssembler.getBaseDir for a
// distributionBase or zipStoreBase other than its user home or PROJECT, compared as written, on
// each run. A Gradle file is refused, and a Maven one is listed with no URL or checksum value, as
// the scripts read neither key.
func TestUnknownBase(t *testing.T) {
	gradleURL := "distributionUrl=https://services.gradle.org/distributions/gradle-8.5-bin.zip\n"
	for name, setting := range map[string]string{
		"unknown":           "distributionBase=FOO\n",
		"lowercase":         "zipStoreBase=project\n",
		"trailing space":    "distributionBase=GRADLE_USER_HOME \n",
		"empty":             "zipStoreBase=\n",
		"Maven home":        "distributionBase=MAVEN_USER_HOME\n",
		"with an undecided": "networkTimeout=ten\nzipStoreBase=FOO\n",
	} {
		parsedFile := parseGradle([]byte(gradleURL + setting))
		if !parsedFile.Unusable || len(parsedFile.Findings) != 1 ||
			parsedFile.Findings[0].Code != warnPropertiesRefused {
			t.Errorf("Gradle %s: got %+v, want refused", name, parsedFile)
		}
	}
	if parsedFile := parseGradle([]byte(gradleURL + "distributionBase=PROJECT\nzipStoreBase=GRADLE_USER_HOME\n")); parsedFile.Unusable ||
		len(parsedFile.Findings) != hashFindings() || parsedFile.Value.entry.Version != "8.5" {
		t.Errorf("Gradle known bases: got %+v", parsedFile)
	}
	head := "distributionUrl=" + mavenURL + "\n"
	for name, setting := range map[string]string{
		"Gradle home":       "distributionBase=GRADLE_USER_HOME\n",
		"lowercase":         "zipStoreBase=maven_user_home\n",
		"with an undecided": "zipStorePath=a|b\ndistributionBase=FOO\n",
	} {
		parsedFile := parseMaven([]byte(head + setting))
		codes := findingCodes(parsedFile)
		if _, found := codes[warnPropertiesRefused]; !found || parsedFile.Unusable || !parsedFile.Value.present ||
			parsedFile.Value.entry.Host != "" || parsedFile.Value.entry.Version != "" || codes[warnReadersDiffer] != 3 {
			t.Errorf("Maven %s: got %+v, findings %v, want refused and listed", name, parsedFile.Value.entry,
				parsedFile.Findings)
		}
	}
	if parsedFile := parseMaven([]byte(head + "distributionBase=MAVEN_USER_HOME\nzipStoreBase=PROJECT\n")); len(parsedFile.Findings) != 0 ||
		parsedFile.Value.entry.Version != "3.9.6" {
		t.Errorf("Maven known bases: got %+v, findings %v", parsedFile.Value.entry, parsedFile.Findings)
	}
}

// TestUndecidedMavenURLCredential: Java releases read the file differently, and the jar may
// request a URL the scripts do not read, so distribution_url_credential is NULL unless a script's
// reading has a credential. A file Java refuses runs no jar, so its column is 0. A file every Java
// release reads one way, undecided by a path setting only, runs the jar with Java's URL or not at
// all, so Java's URL is checked with the scripts'.
func TestUndecidedMavenURLCredential(t *testing.T) {
	undecided := "\\\n#a=1\\\nx=1\ndistributionUrl=" + mavenURL + "\ndistributionUrl:https://alice:hunter2@evil.example.com/apache-maven-3.9.6-bin.zip\n"
	pathUndecided := "distributionPath=dists+1\ndistributionUrl=" + mavenURL + "\n"
	for name, testCase := range map[string]struct{ data, want string }{
		"path undecided":                  {pathUndecided, "0"},
		"path undecided, Java credential": {pathUndecided + "distributionUrl: https://u:p@evil.example.com/apache-maven-3.9.6-bin.zip\n", "1"},
		"undecided":                       {undecided, ""},
		"undecided, script credential":    {undecided + "distributionUrl=https://u:p@h.example.com/apache-maven-3.9.6-bin.zip\n", "1"},
		"refused":                         {"other=\\uZZ\ndistributionUrl=" + mavenURL + "\n", "0"},
	} {
		parsedFile := parseMaven([]byte(testCase.data))
		columns := publish(row{Entry: parsedFile.Value.entry, SourceFile: mavenPropertiesFile})
		if got := columns["distribution_url_credential"]; !parsedFile.Value.present || got != testCase.want {
			t.Errorf("%s: distribution_url_credential %q, want %q, findings %v", name, got, testCase.want, parsedFile.Findings)
		}
	}
}

// TestPowerShellNameCaseIsASCII: ConvertFrom-StringData matches names with
// StringComparer.OrdinalIgnoreCase, under which U+017F is not s, so a key spelled with it is
// another name for every reader.
func TestPowerShellNameCaseIsASCII(t *testing.T) {
	longS := "di\u017ftributionUrl"
	if parsedFile := parseMaven([]byte(longS + "=" + mavenURL + "\n")); !parsedFile.Unusable ||
		parsedFile.Findings[0].Code != warnPropertiesRefused {
		t.Errorf("only a long-s key: got %+v, want refused", parsedFile)
	}
	sum := strings.Repeat("ab", 32)
	parsedFile := parseMaven([]byte("distributionUrl=" + mavenURL + "\n" + longS + "=https://alice:hunter2@evil.example.com/a.zip\n" +
		"distributionSha256Sum=" + sum + "\ndistributionSha256\u017fum=x\nwrapper\u017fha256Sum=x\n"))
	entry := parsedFile.Value.entry
	if len(parsedFile.Findings) != 0 || entry.Version != "3.9.6" || entry.Host != "repo.maven.apache.org" ||
		entry.URLCredential || entry.DistributionSHA256 != sum || entry.WrapperSHA256Recorded != "0" {
		t.Errorf("long-s keys beside the real ones: got %+v, findings %v", entry, parsedFile.Findings)
	}
}

// TestEscapedCredentials: user information or a credential word that a Properties escape, a
// continuation or a percent escape hides from the text still sets the credential column.
func TestEscapedCredentials(t *testing.T) {
	for name, data := range map[string]string{
		"\\u0040 user information":        "distributionUrl=https://u:p\\u0040h.example.com/a.zip\n",
		"\\u003a before user information": "distributionUrl=https\\u003a//alice:hunter2@corp.example.com/apache-maven-3.9.6-bin.zip\n",
		"continuation before the @":       "distributionUrl=https://alice:hunter2\\\n@corp.example.com/apache-maven-3.9.6-bin.zip\n",
		"\\u0074oken parameter":           "distributionUrl=https://corp.example.com/apache-maven-3.9.6-bin.zip?\\u0074oken=secret\n",
		"line after a carriage return":    "other=https://a.example.com/\rdistributionUrl=https://alice:hunter2@corp.example.com/apache-maven-3.9.6-bin.zip\n",
		"space the scripts remove":        "distributionUrl=https://example.com/a?to ken=x\n",
		"U+2003 a UTF-8 tr removes":       "distributionUrl=https://example.com/maven-bin.zip?to\u2003ken=x-bin.zip\n",
		"space before the authority":      "distributionUrl=https: //alice:hunter2@corp.example.com/apache-maven-3.9.6-bin.zip\n",
		"PowerShell \\x escape":           "distributionUrl=https://example.com/a?\\x74oken=x\n",
		"PowerShell octal escape":         "DistributionUrl=https://alice:hunter2\\100corp.example.com/apache-maven-3.9.6-bin.zip\n",
		"PowerShell \\n escape":           "DistributionUrl=https://h.example.com/apache-maven-3.9.6-bin.zip?a=1\\ntoken=secret\n",
		"PowerShell \\cJ escape":          "DistributionUrl=https://h.example.com/apache-maven-3.9.6-bin.zip?a=1\\cJtoken=secret\n",
		"PowerShell \\c\\ before \\x74":   "DistributionUrl=https://h.example.com/apache-maven-3.9.6-bin.zip?a=1&\\c\\\\x74oken=secret\n",
		"PowerShell \\c\\ before \\x40":   "DistributionUrl=https://u\\c\\\\x40corp.example.com/apache-maven-3.9.6-bin.zip\n",
		// Code page 932 reads 95 5C as one character, so the next backslash starts \x40.
		"double-byte trailing backslash": "DistributionUrl=https://user\x95\\\\x40corp.example.com/apache-maven-3.9.6-bin.zip\n",
		"PowerShell 5.1 trims 0xA0":      "distributionUrl=" + mavenURL + "\n\xa0DistributionUrl=https://u:p@corp.example.com/apache-maven-3.9.6-bin.zip\n",
		"NUL after a second key":         "distributionUrl=" + mavenURL + "\ndistributionUrl\x00=https://u:p@corp.example.com/apache-maven-3.9.6-bin.zip\n",
	} {
		if parsedFile := parseMaven([]byte(data)); !parsedFile.Value.entry.URLCredential {
			t.Errorf("maven %s: got %+v, findings %v", name, parsedFile.Value.entry, parsedFile.Findings)
		}
	}
	// A shell drops the NUL, so only-mvnw runs this URL: the row is listed, with nothing the
	// readers disagree on.
	nul := parseMaven([]byte("distributionUrl\x00=https://u:p@corp.example.com/apache-maven-3.9.6-bin.zip\n"))
	if nul.Unusable || !nul.Value.present || !nul.Value.entry.URLCredential || nul.Value.entry.Host != "" ||
		findingCodes(nul)[warnReadersDiffer] == 0 {
		t.Errorf("NUL in the key: got %+v, findings %v", nul, nul.Findings)
	}
	// A later empty distributionUrl is the last one every shell reads, so no reader finds a URL.
	cleared := parseMaven([]byte("distributionUrl\x00=https://h.example.com/apache-maven-3.9.6-bin.zip\ndistributionUrl=\n"))
	if !cleared.Unusable || len(cleared.Findings) != 1 ||
		cleared.Findings[0].Code != warnPropertiesRefused {
		t.Errorf("NUL key cleared later: got %+v", cleared)
	}
	// A later empty assignment that also has a NUL byte clears the URL for a shell that drops the
	// NUL, and a shell that ends the line at it reads both lines as empty assignments.
	for name, data := range map[string]string{
		"NUL before =":    "distributionUrl\x00=https://h.example.com/apache-maven-3.9.6-bin.zip\ndistributionUrl\x00=\n",
		"NUL in the name": "distribution\x00Url=https://h.example.com/apache-maven-3.9.6-bin.zip\ndistribution\x00Url=\n",
	} {
		if parsedFile := parseMaven([]byte(data)); !parsedFile.Unusable || len(parsedFile.Findings) != 1 ||
			parsedFile.Findings[0].Code != warnPropertiesRefused {
			t.Errorf("%s, cleared by a later NUL line: got %+v", name, parsedFile)
		}
	}
	// A later empty assignment with a NUL byte clears an earlier URL on a line without one under
	// both shell readings, so in a file Java refuses no reader finds a URL.
	for name, data := range map[string]string{
		"NUL before =": "bad\\uZZ\ndistributionUrl=https://h.example.com/apache-maven-3.9.6-bin.zip\ndistributionUrl\x00=\n",
		"NUL after =":  "bad\\uZZ\ndistributionUrl=https://h.example.com/apache-maven-3.9.6-bin.zip\ndistributionUrl=\x00\n",
	} {
		if parsedFile := parseMaven([]byte(data)); !parsedFile.Unusable || len(parsedFile.Findings) != 1 {
			t.Errorf("%s, URL cleared by a later NUL line in a file Java refuses: got %+v", name, parsedFile)
		}
	}
	// A NUL in the value: a shell that ends the line at it still reads a URL.
	if parsedFile := parseMaven([]byte("distributionUrl=https://h.example.com/a\x00b.zip\n")); parsedFile.Unusable {
		t.Errorf("NUL in the value: got %+v", parsedFile)
	}
	if parsedFile := parseGradle([]byte("distributionUrl=https://h.example.com/a.zip?%74oken=x\n")); !parsedFile.Value.entry.URLCredential {
		t.Errorf("gradle percent escape: got %+v", parsedFile.Value.entry)
	}
	parsedFile := parseMaven([]byte("# token=abc\nother=https://u:p@h.example.com/\ndistributionUrl=https\\://h.example.com/apache-maven-3.9.6-bin.zip\n"))
	if parsedFile.Value.entry.URLCredential {
		t.Errorf("another key's credential set the column: %+v", parsedFile.Value.entry)
	}
}

// TestNestedUserinfo: a URL with user information inside the query, the fragment or the path,
// with or without a scheme, is requested from the URL's own host as written, so its user
// information is in the request, and the credential column is 1 while the host and the name stay
// the outer URL's.
func TestNestedUserinfo(t *testing.T) {
	for name, suffix := range map[string]string{
		"URL in the query":       "?next=https://user:pass@evil.example.com/x",
		"escaped URL in a query": "?next=https%3A%2F%2Fuser%3Apass%40evil.example.com%2Fx",
		"URL in the fragment":    "#https://user:pass@evil.example.com/x",
		"bare user information":  "?next=user:pass@evil.example.com",
		"network-path reference": "?next=//alice@mirror.example.com/x",
		"escaped network path":   "?next=%2F%2Falice%40mirror.example.com%2Fx",
	} {
		gradle := parseGradle([]byte("distributionUrl=https://example.com/gradle-8.5-bin.zip" + suffix + "\n")).Value.entry
		if !gradle.URLCredential || gradle.Host != "example.com" || gradle.Version != "8.5" {
			t.Errorf("gradle %s: got %+v", name, gradle)
		}
		maven := parseMaven([]byte("distributionUrl=https://example.com/apache-maven-3.9.6-bin.zip" + suffix + "\n")).Value.entry
		if !maven.URLCredential || maven.Host != "example.com" {
			t.Errorf("maven %s: got %+v", name, maven)
		}
	}
	gradle := parseGradle([]byte("distributionUrl=https://example.com/user:pass@evil.example.com/gradle-8.5-bin.zip\n")).Value.entry
	if !gradle.URLCredential || gradle.Host != "example.com" {
		t.Errorf("gradle user information in the path: got %+v", gradle)
	}
	for _, url := range []string{"https://services.gradle.org/distributions/gradle-8.5-bin.zip",
		"https://corp.example.com:8443/a/@scope/gradle-8.5-bin.zip?x=a:b"} {
		if entry := parseGradle([]byte("distributionUrl=" + url + "\n")).Value.entry; entry.URLCredential {
			t.Errorf("%s: credential set: %+v", url, entry)
		}
	}
}

// TestCredentialBehindAnySeparator: a credential word or user information behind a character
// java.net.URI accepts in a query, such as , ; & = or +, still sets the credential column, as
// written and decoded, and the host and version stay the URL's.
func TestCredentialBehindAnySeparator(t *testing.T) {
	for name, suffix := range map[string]string{
		"comma before a credential word":   "?a=1,token=secret",
		"plus before a credential word":    "?a=1+password=secret",
		"encoded comma before a word":      "?a=1%2Ctoken=secret",
		"semicolon in user information":    "?next=user:pa;ss@evil.example.com",
		"equals in user information":       "?next=user:p=w@evil.example.com",
		"ampersand in user information":    "?next=us&er:pw@evil.example.com",
		"comma before user information":    "?a=1,user:pass@evil.example.com",
		"encoded semicolon in user info":   "?next=user:pa%3Bss%40evil.example.com",
		"user information in a path param": ";x=user:pass@evil.example.com",
	} {
		gradle := parseGradle([]byte("distributionUrl=https://example.com/a/gradle-8.5-bin.zip" + suffix + "\n")).Value.entry
		if !gradle.URLCredential {
			t.Errorf("gradle %s: got %+v", name, gradle)
		}
		maven := parseMaven([]byte("distributionUrl=https://example.com/apache-maven-3.9.6-bin.zip" + suffix + "\n")).Value.entry
		if !maven.URLCredential {
			t.Errorf("maven %s: got %+v", name, maven)
		}
	}
	if gradle := parseGradle([]byte("distributionUrl=https://example.com/a/gradle-8.5-bin.zip?a=1,token=secret\n")).Value.entry; gradle.Host != "example.com" || gradle.Version != "8.5" {
		t.Errorf("comma case kept the host and version: got %+v", gradle)
	}
}

// TestMavenNamesAsTheJarTakesThem: the jar takes the file name of a file: URL, mvnd is the tool
// for any maven-mvnd- name, and an mvnd .tar.gz has a version only with a platform, as mvnd
// publishes it.
func TestMavenNamesAsTheJarTakesThem(t *testing.T) {
	for name, testCase := range map[string]struct {
		url, tool, version, kind, distName string
	}{
		"file URL":                  {"file:///tmp/apache-maven-3.9.6-bin.zip", toolMaven, "3.9.6", typeBin, "apache-maven-3.9.6-bin"},
		"custom mvnd":               {"https://h.example.com/maven-mvnd-corp-linux-amd64.zip", toolMvnd, "", "", "maven-mvnd-corp-linux-amd64"},
		"mvnd tar.gz":               {"https://h.example.com/maven-mvnd-1.0.2-bin.tar.gz", toolMvnd, "", "", "maven-mvnd-1.0.2-bin.tar"},
		"mvnd platform tar.gz":      {"https://h.example.com/maven-mvnd-1.0.2-linux-amd64.tar.gz", toolMvnd, "1.0.2", "", "maven-mvnd-1.0.2-linux-amd64.tar"},
		"Maven tar.gz":              {"https://h.example.com/apache-maven-3.9.6-bin.tar.gz", toolMaven, "3.9.6", typeBin, "apache-maven-3.9.6-bin.tar"},
		"Maven tar.gz without -bin": {"https://h.example.com/apache-maven-3.9.6.tar.gz", toolMaven, "", "", "apache-maven-3.9.6.tar"},
		"path of segments":          {"https://h.example.com/repo/mirror/apache-maven-3.9.6-bin.zip", toolMaven, "3.9.6", typeBin, "apache-maven-3.9.6-bin"},
	} {
		entry := parseMaven([]byte("distributionUrl=" + testCase.url + "\n")).Value.entry
		if entry.Tool != testCase.tool || entry.Version != testCase.version ||
			entry.DistributionType != testCase.kind || entry.DistributionName != testCase.distName {
			t.Errorf("%s: got %+v", name, entry)
		}
	}
}

// TestMavenURLWithoutAFileName: a relative path, which the jar resolves beside the properties
// file, a path with a byte outside ASCII before its last segment, which Paths.get refuses on
// a system whose file name encoding cannot represent it, and a path with a NUL anywhere, which
// Paths.get refuses on every system, list no name and are counted in values_dropped, so the row
// is incomplete. So does a path Paths.get on Windows refuses or reads with another file name: a
// colon, a backslash, a segment ending in a space, a leading //, or a file: URL with a drive in any
// form, as jar releases 3.1.1 to 3.3.2 pass its getPath, /C:/..., to Paths.get, which refuses the
// colon on Windows. So does a decoded path that ends in a slash, for any scheme:
// jar releases 0.1.0 to 0.5.6 and 3.1.0 take an empty name from it and fail on every run. Gradle's
// java.io.File refuses a file name with a NUL, so that lists no version.
func TestMavenURLWithoutAFileName(t *testing.T) {
	for _, url := range []string{"file:///tmp/apache-maven-3.9.6-bin.zip//", "file:///tmp/apache-maven-3.9.6-bin.zip%2F",
		"file:///tmp/apache-maven-3.9.6-bin.zip%2f/", "file:///tmp/apache-maven-3.9.6-bin.zip/%2F",
		"file:///tmp/apache-maven-3.9.6-bin.zip///", "file:///tmp/apache-maven-3.9.6-bin.zip/",
		"file:/tmp/apache-maven-3.9.6-bin.zip//", "https://h.example.com/apache-maven-3.9.6-bin.zip/",
		"https://h.example.com/apache-maven-3.9.6-bin.zip//", "https://h.example.com/apache-maven-3.9.6-bin.zip%2F",
		"https://h.example.com/repo:mirror/apache-maven-3.9.6-bin.zip",
		"https://h.example.com/a%5Capache-maven-3.9.6-bin.zip", "https://h.example.com/a%20/apache-maven-3.9.6-bin.zip",
		"https://h.example.com//share/apache-maven-3.9.6-bin.zip", "file:///tmp/a*/apache-maven-3.9.6-bin.zip",
		"../apache-maven-3.9.6-bin.zip", "https://h.example.com/caf%C3%A9/apache-maven-3.9.6-bin.zip",
		"https://h.example.com/a%00/apache-maven-3.9.6-bin.zip", "https://h.example.com/apache-maven-3.9.6-bin.zip%00",
		"file:///C:apache-maven-3.9.6-bin.zip", "file:///C:/", "file:///C:", "file:///C://",
		"file:///C:/m/apache-maven-3.9.6-bin.zip", "file:///C://apache-maven-3.9.6-bin.zip",
		"file:/C:/m/apache-maven-3.9.6-bin.zip"} {
		parsedFile := parseMaven([]byte("distributionUrl=" + url + "\n"))
		if entry := parsedFile.Value.entry; entry.DistributionName != "" || entry.Version != "" ||
			findingCodes(parsedFile)[warnValuesDropped] != 1 {
			t.Errorf("%s: got %+v, findings %v", url, entry, parsedFile.Findings)
		}
	}
	if entry := parseGradle([]byte("distributionUrl=https://h.example.com/gradle-8.5-bin.zip%00\n")).Value.entry; entry.Version != "" ||
		entry.DistributionName != "" {
		t.Errorf("gradle NUL: got %+v", entry)
	}
}

// TestRelativeGradleURL: Gradle resolves a distributionUrl with no scheme beside the properties
// file, and File.toURI adds a trailing / when that path is a directory, after which Gradle takes
// an empty file name, so the version and name are withheld, and the name and the hash, which
// covers the absolute path, count two values_dropped.
func TestRelativeGradleURL(t *testing.T) {
	parsedFile := parseGradle([]byte("distributionUrl=../dists/gradle-8.5-bin.zip\n"))
	entry := parsedFile.Value.entry
	if entry.Version != "" || entry.DistributionType != "" || entry.DistributionName != "" ||
		entry.Hash != "" || entry.Host != "" || findingCodes(parsedFile)[warnValuesDropped] != 2 {
		t.Errorf("got %+v, findings %v", entry, parsedFile.Findings)
	}
}

// TestMvndURLWithoutAFileName: a maven-mvnd- URL whose file name this table does not take as the
// jar does is counted in values_dropped only, as nothing shows the readers choose different
// tools, and its tool is empty, as nothing shows they choose the same one. A URL java.net.URI
// refuses drops its host as well, which counts a second value.
func TestMvndURLWithoutAFileName(t *testing.T) {
	for url, dropped := range map[string]int{"https://[::1x]/maven-mvnd-1.0.2-bin.zip": 2,
		"https://h.example.com/caf%C3%A9/maven-mvnd-1.0.2-bin.zip": 1, "file:///C:maven-mvnd-1.0.2-bin.zip": 1,
		"file:///tmp/maven-mvnd-1.0.2-bin.zip//": 1, "https://h.example.com/maven-mvnd-1.0.2-bin.zip/": 1} {
		parsedFile := parseMaven([]byte("distributionUrl=" + url + "\n"))
		codes := findingCodes(parsedFile)
		if entry := parsedFile.Value.entry; entry.Version != "" || codes[warnValuesDropped] != dropped ||
			codes[warnReadersDiffer] != 0 || publish(row{Entry: entry})["tool"] != "" {
			t.Errorf("%s: got %+v, findings %v", url, entry, parsedFile.Findings)
		}
	}
}

// TestMavenToolTheReadersChooseDifferently: the scripts choose mvnd by the URL's text past its
// last /, and the jar by its decoded file name, so an escaped mvnd name, or one in a query, lists
// no tool version or name and is counted in maven_wrapper_readers_differ. The row is still listed, with
// the tool column empty, as either tool may run.
func TestMavenToolTheReadersChooseDifferently(t *testing.T) {
	for _, url := range []string{"https://h.example.com/%6Daven-mvnd-1.0.2-bin.zip",
		"https://h.example.com/a.zip?x=/maven-mvnd-1.0.2-bin.zip"} {
		parsedFile := parseMaven([]byte("distributionUrl=" + url + "\n"))
		entry := parsedFile.Value.entry
		if !entry.Listed() || entry.Version != "" ||
			entry.DistributionName != "" || findingCodes(parsedFile)[warnReadersDiffer] != 1 {
			t.Errorf("%s: got %+v, findings %v", url, entry, parsedFile.Findings)
		}
		if tool := publish(row{Entry: entry})["tool"]; tool != "" {
			t.Errorf("%s: tool %q published", url, tool)
		}
	}
	// A file Java refuses, or whose readers disagree on the URL, in which a script's URL names
	// mvnd, has no tool either. One that cannot name mvnd keeps maven.
	for data, tool := range map[string]string{
		"distributionUrl=https://h.example.com/maven-mvnd-1.0.2-bin.zip\nbad=\\u00\n":                                                          "",
		"distributionUrl=https://h.example.com/maven-mvnd-1.0.2-bin.zip\nDistributionUrl=https://h.example.com/maven-mvnd-1.0.3-bin.zip\n":     "",
		"distributionUrl=https://h.example.com/apache-maven-3.9.6-bin.zip\nDistributionUrl=https://h.example.com/apache-maven-3.9.9-bin.zip\n": toolMaven,
		// A percent escape in a comment is in no reader's URL.
		"distributionUrl=https://example.com/a/apache-maven-3.9.6-bin.zip\n# see %2F\nDistributionUrl=https://example.com/other/apache-maven-3.9.6-bin.zip\n": toolMaven,
		// A comment after a line ending in a backslash is part of the jar's value.
		"distributionUrl=https://example.com/a/apache-maven-3.9.6-bin.zip\\\n#%6Daven-mvnd-1.0.2-bin.zip\nDistributionUrl=https://example.com/b/apache-maven-3.9.6-bin.zip\n": "",
		// A continuation between % and its hex digits, which Java joins and the jar decodes.
		"distributionUrl=https://h.example.com/maven-%\\\n6dvnd-1.0.2-bin.zip\n": "",
		// A byte outside ASCII, here white space a reader may remove, can spell mvnd.
		"distributionUrl=https://h.example.com/maven-m\xa0vnd-1.0.2-bin.zip\nDistributionUrl=https://h.example.com/apache-maven-3.9.9-bin.zip\n": "",
		// UTF-16, which only PowerShell decodes, with escapes it reads as m.
		string(utf16LE("distributionUrl=https://h.example.com/maven-\\u006dvnd-1.0.2-bin.zip\n")): "",
		string(utf16LE("distributionUrl=https://h.example.com/maven-\\x6dvnd-1.0.2-bin.zip\n")):   "",
		string(utf16LE("distributionUrl=https://h.example.com/maven-\\155vnd-1.0.2-bin.zip\n")):   "",
	} {
		parsedFile := parseMaven([]byte(data))
		if entry := parsedFile.Value.entry; !entry.Listed() || publish(row{Entry: entry})["tool"] != tool ||
			findingCodes(parsedFile)[warnReadersDiffer] == 0 {
			t.Errorf("%q: got %+v, findings %v", data, entry, parsedFile.Findings)
		}
	}
}

// TestFIPSOnlyKeepsRows: with GODEBUG=fips140=only MD5 is refused, so a Gradle row is listed
// without its directory name, counted in distribution_hash_unavailable and not in
// values_dropped, which names the URL's form, and a Maven row is unaffected. The
// mode is fixed at startup, so the test runs itself again with it set.
func TestFIPSOnlyKeepsRows(t *testing.T) {
	if os.Getenv("JAVA_BUILD_WRAPPERS_FIPS_CHILD") == "" {
		command := exec.Command(os.Args[0], "-test.run=^TestFIPSOnlyKeepsRows$", "-test.count=1")
		command.Env = append(os.Environ(), "GODEBUG=fips140=only", "JAVA_BUILD_WRAPPERS_FIPS_CHILD=1")
		if output, err := command.CombinedOutput(); err != nil {
			t.Fatalf("the FIPS-only run failed: %v\n%s", err, output)
		}
		return
	}
	gradle := parseGradle([]byte("distributionUrl=https\\://services.gradle.org/distributions/gradle-8.5-bin.zip\n"))
	if gradle.Value.entry.Hash != "" || gradle.Value.entry.Version != "8.5" ||
		len(gradle.Findings) != 1 || gradle.Findings[0].Code != warnHashUnavailable {
		t.Errorf("gradle: got %+v, findings %v", gradle.Value.entry, gradle.Findings)
	}
	maven := parseMaven([]byte("distributionUrl=" + mavenURL + "\n"))
	if maven.Value.entry.Version != "3.9.6" || len(maven.Findings) != 0 {
		t.Errorf("maven: got %+v, findings %v", maven.Value.entry, maven.Findings)
	}
}

// TestAnUnreadFileNameKeepsTheHost: an escape outside ASCII or a %00 in the last segment of the
// path, which java.net.URI accepts, lists the host, and the name it does not read is counted in
// values_dropped, with the Gradle directory name.
func TestAnUnreadFileNameKeepsTheHost(t *testing.T) {
	for _, url := range []string{"https://evil.example.com/distributions/caf%C3%A9.zip",
		"https://evil.example.com/gradle-8.5-bin.zip%00"} {
		gradle := parseGradle([]byte("distributionUrl=" + url + "\n"))
		if entry := gradle.Value.entry; entry.Host != "evil.example.com" || entry.Version != "" ||
			entry.DistributionName != "" || findingCodes(gradle)[warnValuesDropped] != 2 {
			t.Errorf("gradle %s: got %+v, findings %v", url, entry, gradle.Findings)
		}
		maven := parseMaven([]byte("distributionUrl=" + url + "\n"))
		if entry := maven.Value.entry; entry.Host != "evil.example.com" || entry.DistributionName != "" ||
			findingCodes(maven)[warnValuesDropped] != 1 {
			t.Errorf("maven %s: got %+v, findings %v", url, entry, maven.Findings)
		}
	}
}

// TestMavenDroppedHostAndFileNameCountTwice: a Maven URL with an IPv6 host, which is not
// reported, and a file name the jar's Paths.get may refuse drops two values, as Gradle counts
// each.
func TestMavenDroppedHostAndFileNameCountTwice(t *testing.T) {
	maven := parseMaven([]byte("distributionUrl=https://[::1]/caf%C3%A9.zip\n"))
	if entry := maven.Value.entry; entry.Host != "" || entry.DistributionName != "" ||
		findingCodes(maven)[warnValuesDropped] != 2 {
		t.Errorf("got %+v, findings %v", entry, maven.Findings)
	}
}

// TestBareURLStartingAsCommentMayNameMvnd: an agreed distributionUrl from which the jar takes no
// file name is checked whole for mvnd, so a value that starts with # or ! is not skipped as a
// comment line: the scripts take maven-mvnd-1.0.2-bin.zip past its last / and run mvnd.
func TestBareURLStartingAsCommentMayNameMvnd(t *testing.T) {
	for _, value := range []string{"#/maven-mvnd-1.0.2-bin.zip", "!/maven-mvnd-1.0.2-bin.zip",
		"#https://example.com/%6Daven-mvnd-1.0.2-bin.zip"} {
		parsedFile := parseMaven([]byte("distributionUrl=" + value + "\n"))
		if parsedFile.Unusable || !parsedFile.Value.present || !parsedFile.Value.entry.ToolUnknown {
			t.Errorf("%q: got %+v, findings %v, want tool empty", value, parsedFile.Value.entry, parsedFile.Findings)
		}
	}
	if parsedFile := parseMaven([]byte("distributionUrl=#/apache-maven-3.9.6-bin.zip\n")); parsedFile.Value.entry.ToolUnknown {
		t.Errorf("no mvnd: got %+v, want tool maven", parsedFile.Value.entry)
	}
}

// TestMavenTimestampedSnapshotURL: a snapshot archive's timestamped name, which the only-script
// mvnw supports at maven-wrapper-3.3.4, gives a version and distribution type.
func TestMavenTimestampedSnapshotURL(t *testing.T) {
	parsedFile := parseMaven([]byte("distributionUrl=https://repository.apache.org/snapshots/org/apache/maven/apache-maven/4.1.0-SNAPSHOT/apache-maven-4.1.0-20250710.120440-1-bin.zip\n"))
	entry := parsedFile.Value.entry
	if len(parsedFile.Findings) != 0 || entry.Tool != toolMaven || entry.Version != "4.1.0-20250710.120440-1" ||
		entry.DistributionType != typeBin || entry.DistributionName != "apache-maven-4.1.0-20250710.120440-1-bin" {
		t.Errorf("got %+v, findings %v", entry, parsedFile.Findings)
	}
}
