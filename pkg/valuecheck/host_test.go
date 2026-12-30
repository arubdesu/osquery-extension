package valuecheck

import (
	"strings"
	"testing"
)

// TestValidHostURLRules: a host's labels are 1 to 63 characters with a letter or digit at both
// ends, and a port is 1 to 65535. With URL rules a host whose last label is a number passes in
// its dotted-decimal form only, and a label starting `xn--` does not.
func TestValidHostURLRules(t *testing.T) {
	for host, want := range map[string]bool{
		"registry.npmjs.org": true, "example.com:8080": true, "example.com:1": true,
		"example.com:65535": true, "10.0.0.1": true, "10.0.0.1:4873": true, "a-b.example.com": true,
		strings.Repeat("a", 63) + ".com": true,
		"example.com:0":                  false, "example.com:99999": false, "example.com:65536": false,
		"example-.com": false, "a-.b": false, "a.-b": false, "a..b": false,
		strings.Repeat("a", 64) + ".com": false,
		// A label an IDNA implementation checks, and an IPv4 address in a form URL parsers rewrite.
		"xn--nxasmq6b.example": false, "registry.xn--p1ai": false, "127.1": false,
		"0x7f.0.0.1": false, "1.2.3.04": false, "1.2.3.4.5": false, "256.1.1.1": false, "0x": false,
		"127.0.0.1:8080": true, "xn.example.com": true, "1.2.3.example": true, "a.0x7g": true,
		// The last label decides, so a number before a name is part of a name.
		"build.0xabc": false, "0x7f.example": true,
		// Uppercase, an IPv6 literal, an empty port and a host past MaxHostLen are not reported.
		"Example.com": false, "[::1]": false, "example.com:": false,
		strings.Repeat("a.", 127) + "aa": false,
	} {
		if got := ValidHost(host, HostRules{URL: true}); got != want {
			t.Errorf("ValidHost(%q, URL) = %v, want %v", host, got, want)
		}
	}
}

// TestValidHostResolverRules: without URL rules, as git, ssh and curl read a host through
// getaddrinfo, a host is an address only when every label is a number.
func TestValidHostResolverRules(t *testing.T) {
	for host, want := range map[string]bool{
		"build.0xabc": true, "1.2.3.example": true, "127.1": false, "0x7f.0.0.1": false,
		"10.0.0.1": true, "10.0.0.010": false, "0x": false, "registry.xn--p1ai": false,
		"github.com:22": true, "a.0x7g": true,
	} {
		if got := ValidHost(host, HostRules{}); got != want {
			t.Errorf("ValidHost(%q) = %v, want %v", host, got, want)
		}
	}
}

// TestValidHostPunycode: with Punycode a label starting `xn--` is reported as written, under
// either rule, and every other check still applies.
func TestValidHostPunycode(t *testing.T) {
	for host, want := range map[string]bool{
		"xn--nxasmq6b.example": true, "registry.xn--p1ai": true, "xn--p1ai:8443": true,
		"xn--.example": false, "127.1": false,
	} {
		for _, rules := range []HostRules{{Punycode: true}, {URL: true, Punycode: true}} {
			if got := ValidHost(host, rules); got != want {
				t.Errorf("ValidHost(%q, %+v) = %v, want %v", host, rules, got, want)
			}
		}
	}
}

// TestValidHostZeroLedPort: with RefuseZeroLedPort a port written with a leading zero is refused
// under either rule, and without it the port is read as its number.
func TestValidHostZeroLedPort(t *testing.T) {
	for host, want := range map[string][2]bool{
		"example.com:080": {true, false}, "example.com:80": {true, true}, "10.0.0.1:08080": {true, false},
		"example.com:00": {false, false}, "example.com:0": {false, false},
	} {
		for _, url := range []bool{false, true} {
			plain := ValidHost(host, HostRules{URL: url})
			refusing := ValidHost(host, HostRules{URL: url, RefuseZeroLedPort: true})
			if plain != want[0] || refusing != want[1] {
				t.Errorf("ValidHost(%q, URL %v) = %v, refusing a leading zero %v, want %v", host, url,
					plain, refusing, want)
			}
		}
	}
}

// TestValidHostCredential: a host that contains a known credential format is not reported, though
// it is in hostRe's form.
func TestValidHostCredential(t *testing.T) {
	host := "ghp_" + strings.Repeat("a", 36) + ".example.com"
	if ValidHost(host, HostRules{}) || ValidHost(host, HostRules{URL: true}) {
		t.Errorf("ValidHost(%q) = true, want false", host)
	}
}

// TestLocate: a valid host is returned with clean as given, and an invalid one is empty and not
// clean.
func TestLocate(t *testing.T) {
	for _, testCase := range []struct {
		host      string
		clean     bool
		rules     HostRules
		wantHost  string
		wantClean bool
	}{
		{"github.com", true, HostRules{}, "github.com", true},
		{"github.com", false, HostRules{}, "github.com", false},
		{"build.0xabc", true, HostRules{}, "build.0xabc", true},
		{"build.0xabc", true, HostRules{URL: true}, "", false},
		{"GitHub.com", true, HostRules{}, "", false},
		{"registry.xn--p1ai", true, HostRules{Punycode: true}, "registry.xn--p1ai", true},
	} {
		host, clean := Locate(testCase.host, testCase.clean, testCase.rules)
		if host != testCase.wantHost || clean != testCase.wantClean {
			t.Errorf("Locate(%q, %v, %+v) = %q, %v, want %q, %v", testCase.host, testCase.clean,
				testCase.rules, host, clean, testCase.wantHost, testCase.wantClean)
		}
	}
}

// TestCredentialFree: every value is checked, and an ordinary name passes.
func TestCredentialFree(t *testing.T) {
	token := "ghp_" + strings.Repeat("a", 36)
	switch {
	case !CredentialFree():
		t.Error("no values: false, want true")
	case !CredentialFree("left-pad", "1.3.0", "sk-design-system"):
		t.Error("ordinary names: false, want true")
	case CredentialFree("left-pad", token):
		t.Error("a token in the second value: true, want false")
	}
}
