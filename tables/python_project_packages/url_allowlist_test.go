package python_project_packages

import (
	"encoding/json"
	"os"
	"strings"
	"testing"
)

// urlCrossCheck is testdata/url_crosscheck/cases.json: how poetry-core 2.5.0's `ParsedUrl.parse`
// reads each input (matched, resource, port, user and the URL it writes), and how rust-url reads
// each input of the WHATWG URL tests it passes (href, host, username and password, or null for a
// failure).
type urlCrossCheck struct {
	Poetry  [][]any `json:"poetry"`
	RustURL [][]any `json:"rust_url"`
}

func loadURLCrossCheck(t *testing.T) urlCrossCheck {
	t.Helper()
	data, err := os.ReadFile("testdata/url_crosscheck/cases.json")
	if err != nil {
		t.Fatal(err)
	}
	var cases urlCrossCheck
	if err := json.Unmarshal(data, &cases); err != nil {
		t.Fatal(err)
	}
	return cases
}

// TestPlainURLAgainstRustURL: every URL the allowlist accepts for uv, rust-url reads with the same
// host and user and writes back unchanged, which uv's comparisons rely on.
func TestPlainURLAgainstRustURL(t *testing.T) {
	accepted := 0
	for _, testCase := range loadURLCrossCheck(t).RustURL {
		input := testCase[0].(string)
		_, host, ok := plainURL(input, true)
		if !ok {
			continue
		}
		accepted++
		href, read := testCase[1].(string)
		if !read {
			t.Errorf("%q: allowlist accepts it, rust-url refuses it", input)
			continue
		}
		wantHost, _ := testCase[2].(string)
		username, _ := testCase[3].(string)
		password, _ := testCase[4].(string)
		user, pass := plainUserinfo(input)
		if href != input || host != wantHost || username != user || password != pass {
			t.Errorf("%q: allowlist host %q, rust-url %v", input, host, testCase[1:])
		}
	}
	t.Logf("%d inputs accepted", accepted)
	if accepted < 20 {
		t.Errorf("%d inputs accepted, want at least 20 checked", accepted)
	}
}

// TestURLCrossCheckLeavesOutRustURLFailures: the inputs rust-url's expected_failures.txt lists
// with their base, which rust-url reads otherwise than the WHATWG tests expect, are not cases.
func TestURLCrossCheckLeavesOutRustURLFailures(t *testing.T) {
	for _, testCase := range loadURLCrossCheck(t).RustURL {
		if input := testCase[0].(string); input == "file:////one/two" || input == "file:///.//" {
			t.Errorf("%q is in rust-url's expected failures", input)
		}
	}
}

// TestPlainURLAgainstPoetry: every git URL the allowlist accepts for Poetry, `ParsedUrl.parse`
// reads, with its `resource`, port and user as the host, port and user this table reads.
func TestPlainURLAgainstPoetry(t *testing.T) {
	accepted := 0
	for _, testCase := range loadURLCrossCheck(t).Poetry {
		input := testCase[0].(string)
		host, ok := poetryPlainGit(input)
		if !ok {
			continue
		}
		accepted++
		matched := testCase[1].(bool)
		resource, _ := testCase[2].(string)
		port, _ := testCase[3].(string)
		user, _ := testCase[4].(string)
		wantHost := resource
		if port != "" {
			wantHost += ":" + port
		}
		wantUser, pass := plainUserinfo(input)
		if pass != "" {
			wantUser += ":" + pass
		}
		if !matched || host != wantHost || user != wantUser {
			t.Errorf("%q: allowlist host %q, Poetry %v", input, host, testCase[1:])
		}
	}
	t.Logf("%d inputs accepted", accepted)
	if accepted < 100 {
		t.Errorf("%d inputs accepted, want at least 100 checked", accepted)
	}
}

// TestPoetryGitURLAgainstPoetry: two git URLs the allowlist accepts for Poetry have one
// poetryGitURL exactly when `ParsedUrl.url`, which `PackageSpecification` keeps and compares,
// writes them alike, and a scp-like URL's is the `ssh://` URL Poetry writes it as. A `file:///`
// URL, which Poetry writes as `file://None/`, is kept as written, as no other URL in the
// allowlist is written that way.
func TestPoetryGitURLAgainstPoetry(t *testing.T) {
	scpLike := 0
	identityOf, writtenOf := map[string]string{}, map[string]string{}
	for _, testCase := range loadURLCrossCheck(t).Poetry {
		input := testCase[0].(string)
		if _, ok := poetryPlainGit(input); !ok {
			continue
		}
		written, _ := testCase[5].(string)
		identity := poetryGitURL(input)
		if earlier, seen := identityOf[written]; seen && earlier != identity {
			t.Errorf("%q: poetryGitURL %q, another URL Poetry writes as %q has %q", input,
				identity, written, earlier)
		}
		if earlier, seen := writtenOf[identity]; seen && earlier != written {
			t.Errorf("%q: Poetry writes %q, another URL with poetryGitURL %q is %q", input,
				written, identity, earlier)
		}
		identityOf[written], writtenOf[identity] = identity, written
		if !strings.Contains(input, "://") {
			scpLike++
			if identity != written {
				t.Errorf("%q: poetryGitURL %q, ParsedUrl.url %q", input, identity, written)
			}
		}
	}
	if scpLike < 10 {
		t.Errorf("%d scp-like inputs accepted, want at least 10 checked", scpLike)
	}
}

// plainUserinfo returns the user and password before the `@` of a URL in the allowlist.
func plainUserinfo(location string) (user, password string) {
	if _, rest, found := strings.Cut(location, "://"); found {
		location = rest
	}
	authority, _, _ := strings.Cut(location, "/")
	userinfo, _, found := strings.Cut(authority, "@")
	if !found {
		return "", ""
	}
	user, password, _ = strings.Cut(userinfo, ":")
	return user, password
}

// TestURLAllowlist: a host is reported only for a URL in the allowlist, and any other URL is
// counted in values_unchecked with its host withheld, in uv and Poetry alike.
func TestURLAllowlist(t *testing.T) {
	uvSource := func(source string) string {
		return uvLock("[[package]]\nname = \"foo\"\nversion = \"1.0\"\nsource = " + source + "\n\n")
	}
	poetryGit := func(location string) string {
		return poetryLock("2.0", poetryPackage("foo", "1.0", "files = []", "[package.source]\n"+
			"type = \"git\"\nurl = \""+location+"\"\nresolved_reference = \""+uvCommit40+"\""))
	}
	poetryLegacy := func(location string) string {
		return poetryLock("2.0", poetryPackage("foo", "1.0", poetryFiles, "[package.source]\n"+
			"type = \"legacy\"\nurl = \""+location+"\"\nreference = \"corp\""))
	}
	for name, testCase := range map[string]struct {
		parse func([]byte) parseResult
		lock  string
		host  string
	}{
		"uv git":                 {parseUV, uvSource(`{ git = "https://github.com/o/r.git?rev=main#` + uvCommit40 + `" }`), "github.com"},
		"uv git uppercase host":  {parseUV, uvSource(`{ git = "https://GitHub.com/o/r.git#` + uvCommit40 + `" }`), ""},
		"uv git default port":    {parseUV, uvSource(`{ git = "https://github.com:443/o/r.git#` + uvCommit40 + `" }`), ""},
		"uv git ssh":             {parseUV, uvSource(`{ git = "ssh://git@github.com:22/o/r.git#` + uvCommit40 + `" }`), "github.com:22"},
		"uv git dot segment":     {parseUV, uvSource(`{ git = "https://github.com/o/../r.git#` + uvCommit40 + `" }`), ""},
		"uv registry":            {parseUV, uvSource(`{ registry = "https://pypi.org/simple" }`), "pypi.org"},
		"uv registry IPv4":       {parseUV, uvSource(`{ registry = "https://10.0.0.1/simple" }`), ""},
		"uv url":                 {parseUV, uvSource(`{ url = "https://files.example.com/foo-1.0.whl" }`), "files.example.com"},
		"uv url double slash":    {parseUV, uvSource(`{ url = "https://files.example.com//foo-1.0.whl" }`), ""},
		"Poetry git":             {parsePoetry, poetryGit("https://github.com/o/r.git"), "github.com"},
		"Poetry git scp":         {parsePoetry, poetryGit("git@github.com:o/r.git"), "github.com"},
		"Poetry git uppercase":   {parsePoetry, poetryGit("https://GitHub.com/o/r.git"), ""},
		"Poetry git percent":     {parsePoetry, poetryGit("https://github.com/o/r%41.git"), "github.com"},
		"Poetry git name plus":   {parsePoetry, poetryGit("https://git@example.com/owner/repo+"), ""},
		"Poetry git port plus":   {parsePoetry, poetryGit("https://example.com:8443/foo+bar"), ""},
		"Poetry git middle plus": {parsePoetry, poetryGit("https://example.com:8443/a+b/repo.git"), "example.com:8443"},
		"Poetry legacy":          {parsePoetry, poetryLegacy("https://pypi.corp.example.com/simple"), "pypi.corp.example.com"},
		"Poetry legacy port":     {parsePoetry, poetryLegacy("https://pypi.corp.example.com:0443/simple"), ""},
	} {
		result := testCase.parse([]byte(testCase.lock))
		wantUnchecked := 0
		if testCase.host == "" {
			wantUnchecked = 1
		}
		if result.Malformed || len(result.Entries) != 1 || result.Entries[0].Host != testCase.host ||
			result.Unchecked != wantUnchecked {
			t.Errorf("%s: %+v, want host %q and %d unchecked", name, result, testCase.host,
				wantUnchecked)
		}
	}
}

// TestPlainURLLongHostAllocatesLittle: a host of many labels, too long to be valid, is refused
// without a slice of its labels.
func TestPlainURLLongHostAllocatesLittle(t *testing.T) {
	if raceEnabled {
		t.Skip("the race detector allocates for itself")
	}
	location := "https://" + strings.Repeat("a.", 1<<16) + "com/x"
	_, allocated := allocatedBy(func(data []byte) parseResult {
		if _, _, ok := plainURL(location, true); ok {
			t.Error("long host accepted")
		}
		return parseResult{}
	}, nil)
	if allocated > 64<<10 {
		t.Errorf("%d bytes allocated, want at most %d", allocated, 64<<10)
	}
}
