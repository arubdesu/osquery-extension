package ruby_packages

import (
	"reflect"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"
)

// The checksums the test lockfiles record.
const (
	rackSum  = "sha256=a3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
	rakeSum  = "sha256=b3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
	nokoSum  = "sha256=c3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
	otherSum = "sha256=d3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
)

// gemSection is a GEM section on rubygems.org with the given spec lines.
func gemSection(specs ...string) string {
	return "GEM\n  remote: https://rubygems.org/\n  specs:\n" + strings.Join(specs, "\n") + "\n\n"
}

// brief renders an entry as `name@version-platform relationship kind host checksum_recorded`, with
// `-` for an empty value, and the checksum's first characters.
func brief(entry lockEntry) string {
	dash := func(value string) string {
		if value == "" {
			return "-"
		}
		return value
	}
	checksum := dash(entry.Checksum)
	if len(checksum) > 12 {
		checksum = checksum[:12]
	}
	return entry.Name + "@" + entry.Version + "-" + entry.Platform + " " + dash(entry.Relationship) +
		" " + dash(entry.Kind) + " " + dash(entry.Host) + " " + dash(entry.ChecksumRecorded) + " " +
		checksum
}

func briefs(result parseResult) []string {
	out := make([]string, 0, len(result.Entries))
	for _, entry := range result.Entries {
		out = append(out, brief(entry))
	}
	return out
}

// clean fails the test when a parse has any finding.
func clean(t *testing.T, result parseResult) {
	t.Helper()
	if result.Malformed || result.LayoutUnread || result.Unsupported || result.Truncated ||
		result.Dropped > 0 || result.DroppedValues > 0 || result.Unchecked > 0 || result.UnreadLines > 0 ||
		result.UndecidedRemotes > 0 {
		t.Errorf("findings: %+v", result)
	}
}

// TestParsesEverySection: specs from GEM, GIT, PATH and PLUGIN SOURCE sections, one row per
// platform variant, relationships from DEPENDENCIES and a PATH gem's dependency lines, checksums,
// and BUNDLED WITH. Sections Bundler reads and this table lists nothing from are read past.
func TestParsesEverySection(t *testing.T) {
	data := "GIT\n  remote: https://github.com/rails/rails.git\n  revision: 0123456789abcdef0123456789abcdef01234567\n" +
		"  branch: main\n  glob: *.gemspec\n  submodules: true\n  specs:\n    railties (8.0.0)\n      rake (>= 12.2)\n\n" +
		"PATH\n  remote: .\n  specs:\n    app (0.1.0)\n      rack (~> 3.0)\n\n" +
		"PLUGIN SOURCE\n  remote: https://example.com/plugin\n  type: custom\n  specs:\n    custom-gem (1.0)\n\n" +
		gemSection("    nokogiri (1.16.0)", "      racc (~> 1.4)", "    nokogiri (1.16.0-arm64-darwin)",
			"      racc (~> 1.4)", "    rack (3.1.8)", "    racc (1.8.1)", "    rake (13.2.1)") +
		"PLATFORMS\n  arm64-darwin\n  ruby\n\nDEPENDENCIES\n  app!\n  nokogiri\n  railties!\n\n" +
		"CHECKSUMS\n  app (0.1.0)\n  nokogiri (1.16.0) " + nokoSum + "\n  nokogiri (1.16.0-arm64-darwin) " + otherSum +
		"\n  rack (3.1.8) " + rackSum + "\n  rake (13.2.1) " + rakeSum + "\n  bundler (2.6.2) " + otherSum + "\n\n" +
		"OVERRIDES\n  \"rack\", version: \">= 3.0\"\n\nRUBY VERSION\n   ruby 3.4.1p0\n\nBUNDLED WITH\n   2.6.2\n"
	result := parseLockfile([]byte(data))
	clean(t, result)
	want := []string{
		"app@0.1.0-ruby direct_root local - 0 -",
		"custom-gem@1.0-ruby indirect plugin - 0 -",
		"nokogiri@1.16.0-arm64-darwin direct_root remote rubygems.org 1 sha256=d3b0c",
		"nokogiri@1.16.0-ruby direct_root remote rubygems.org 1 sha256=c3b0c",
		"racc@1.8.1-ruby indirect remote rubygems.org 0 -",
		"rack@3.1.8-ruby direct_workspace remote rubygems.org 1 sha256=a3b0c",
		"railties@8.0.0-ruby direct_root git github.com 0 -",
		"rake@13.2.1-ruby indirect remote rubygems.org 1 sha256=b3b0c",
	}
	if got := briefs(result); !reflect.DeepEqual(got, want) {
		t.Errorf("entries:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
	for _, entry := range result.Entries {
		if entry.BundlerVersion != "2.6.2" {
			t.Errorf("%s: bundler version %q", entry.Name, entry.BundlerVersion)
		}
	}
}

// TestRelationshipNeedsDependencies: a file with no DEPENDENCIES section cannot say whether the
// Gemfile declares a gem, and a file without CHECKSUMS records no checksum state.
func TestRelationshipNeedsDependencies(t *testing.T) {
	result := parseLockfile([]byte(gemSection("    rack (3.1.8)")))
	clean(t, result)
	if got := briefs(result); !reflect.DeepEqual(got, []string{"rack@3.1.8-ruby - remote rubygems.org - -"}) {
		t.Errorf("entries = %q", got)
	}
}

// TestALaterSpecReplacesAnEarlierOne: @specs is keyed by full name, so a second spec line with the
// same name, version and platform replaces the first, in its own section, and a spec line with no
// platform and one with `ruby` are one spec.
func TestALaterSpecReplacesAnEarlierOne(t *testing.T) {
	data := gemSection("    rack (3.1.8)") + "GIT\n  remote: https://github.com/rack/rack.git\n" +
		"  revision: 0123456789abcdef0123456789abcdef01234567\n  specs:\n    rack (3.1.8-ruby)\n\n"
	result := parseLockfile([]byte(data))
	clean(t, result)
	if got := briefs(result); !reflect.DeepEqual(got, []string{"rack@3.1.8-ruby - git github.com - -"}) {
		t.Errorf("entries = %q", got)
	}
}

// TestChecksumsFollowTheSpecTheyName: a CHECKSUMS line counts only for a spec read before it, in
// that spec's source's store, and a spec that replaces it in another source has none.
func TestChecksumsFollowTheSpecTheyName(t *testing.T) {
	data := gemSection("    rack (3.1.8)") + "CHECKSUMS\n  rack (3.1.8) " + rackSum + "\n  rake (13.2.1) " +
		rakeSum + "\n\n" + gemSection("    rake (13.2.1)")
	result := parseLockfile([]byte(data))
	clean(t, result)
	want := []string{"rack@3.1.8-ruby - remote rubygems.org 1 sha256=a3b0c",
		"rake@13.2.1-ruby - remote rubygems.org 0 -"}
	if got := briefs(result); !reflect.DeepEqual(got, want) {
		t.Errorf("entries = %q", got)
	}
}

// TestChecksumForms: only `sha256=` and 64 lowercase hexadecimal digits is reported. Uppercase
// hexadecimal, base64 and another algorithm are recorded, not reported, and counted.
func TestChecksumForms(t *testing.T) {
	upper := "sha256=" + strings.ToUpper(rackSum[len("sha256="):])
	base64Form := "sha256=o7DEQpj8HBSa+0/E5km5PJQnrkHkZJs0yKWVmR+3uFU="
	// rackBase64 is rackSum's digest in base64.
	rackBase64 := "sha256=o7DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU="
	for name, testCase := range map[string]struct {
		checksums     string
		recorded, sum string
		droppedValues int
	}{
		"lowercase hexadecimal":   {rackSum, checksumYes, rackSum, 0},
		"uppercase hexadecimal":   {upper, checksumYes, "", 1},
		"base64":                  {base64Form, checksumYes, "", 1},
		"sha512 beside sha256":    {rackSum + ",sha512=abc", checksumYes, rackSum, 1},
		"another algorithm only":  {"md5=abc", checksumYes, "", 1},
		"base64 then hexadecimal": {rackBase64 + "," + rackSum, checksumYes, rackSum, 1},
		"hexadecimal then base64": {rackSum + "," + rackBase64, checksumYes, rackSum, 1},
		"none":                    {"", checksumNo, "", 0},
	} {
		line := "  rack (3.1.8)"
		if testCase.checksums != "" {
			line += " " + testCase.checksums
		}
		result := parseLockfile([]byte(gemSection("    rack (3.1.8)") + "CHECKSUMS\n" + line + "\n"))
		if len(result.Entries) != 1 || result.Malformed {
			t.Fatalf("%s: %+v", name, result)
		}
		entry := result.Entries[0]
		if entry.ChecksumRecorded != testCase.recorded || entry.Checksum != testCase.sum ||
			result.DroppedValues != testCase.droppedValues {
			t.Errorf("%s: recorded %q checksum %q dropped values %d", name, entry.ChecksumRecorded,
				entry.Checksum, result.DroppedValues)
		}
	}
}

// TestMalformedFiles: each is a file Bundler 4.1.2 raises an error for, so nothing is listed.
func TestMalformedFiles(t *testing.T) {
	spec := gemSection("    rack (3.1.8)")
	for name, testCase := range map[string]struct {
		data string
		line int
	}{
		"not UTF-8":                       {spec + "\xff\n", 0},
		"a merge conflict marker":         {spec + "<<<<<<< HEAD\n", 0},
		"a marker inside a line":          {gemSection("    rack (3.1.8) =======x"), 0},
		"a spec version outside grammar":  {gemSection("    rack (3.1.x!)"), 4},
		"a spec version with a space":     {gemSection("    rack (3. 1)"), 4},
		"a dependency requirement":        {spec + "DEPENDENCIES\n  rack (>> 3)\n", 7},
		"an empty requirement field":      {spec + "DEPENDENCIES\n  rack (, 3)\n", 7},
		"a blank requirement":             {spec + "DEPENDENCIES\n  rack ( )\n", 7},
		"a spec dependency requirement":   {gemSection("    rack (3.1.8)", "      rake (bad)"), 5},
		"a dependency before any spec":    {"GEM\n  remote: https://rubygems.org/\n  specs:\n      rake (>= 1)\n", 4},
		"a checksum version":              {spec + "CHECKSUMS\n  rack (3..1) " + rackSum + "\n", 7},
		"a sha256 with no digest":         {spec + "CHECKSUMS\n  rack (3.1.8) sha256\n", 7},
		"a sha256 digest too short":       {spec + "CHECKSUMS\n  rack (3.1.8) sha256=abc\n", 7},
		"base64 with bad padding bits":    {spec + "CHECKSUMS\n  rack (3.1.8) sha256=" + strings.Repeat("A", 42) + "B=\n", 7},
		"two different checksums":         {spec + "CHECKSUMS\n  rack (3.1.8) " + rackSum + "\n  rack (3.1.8) " + rakeSum + "\n", 8},
		"hex case that differs":           {spec + "CHECKSUMS\n  rack (3.1.8) " + rackSum + ",sha256=" + strings.ToUpper(rackSum[len("sha256="):]) + "\n", 7},
		"a checksum of Bundler":           {spec + "CHECKSUMS\n  bundler (2.6.2) sha256=zz\n", 7},
		"a GEM remote with no scheme":     {"GEM\n  remote: rubygems.org\n  specs:\n    rack (3.1.8)\n", 3},
		"a GEM remote of true":            {"GEM\n  remote: true\n  specs:\n    rack (3.1.8)\n", 3},
		"an https remote with no host":    {"GEM\n  remote: https:rubygems.org/\n  specs:\n    rack (3.1.8)\n", 3},
		"a GEM remote not ASCII":          {"GEM\n  remote: https://gems.example/\u00e9/\n  specs:\n    rack (3.1.8)\n", 3},
		"a GEM query escape of %ZZ":       {"GEM\n  remote: https://gems.example/?%ZZ\n  specs:\n    rack (3.1.8)\n", 3},
		"a GEM query escape before /":     {"GEM\n  remote: https://gems.example/?%Z\n  specs:\n    rack (3.1.8)\n", 3},
		"a GEM query % before &x":         {"GEM\n  remote: https://gems.example?a=100%&x=2\n  specs:\n    rack (3.1.8)\n", 3},
		"a GEM query escape with no gem":  {"GEM\n  remote: https://gems.example/?%%%\n  specs:\n\n" + spec, 3},
		"an override Bundler refuses":     {spec + "OVERRIDES\n  rack, version: \">= 3\"\n", 7},
		"an override requirement":         {spec + "OVERRIDES\n  \"rack\", version: \"bad\"\n", 7},
		"an override indented three":      {spec + "OVERRIDES\n   \"rack\", version: \">= 3\"\n", 7},
		"a content address version":       {spec + "CONTENT ADDRESSES\n  rack (3..1-arm64-darwin) deadbeef\n", 7},
		"a sparse checkout of true":       {gitSparse("true"), 4},
		"a sparse checkout that is empty": {gitSparse(""), 4},
		"a sparse checkout then true":     {gitSparse("lib", "true"), 5},
		"a sparse checkout then false":    {gitSparse("lib", "false"), 5},
		"a path remote with a NUL":        {"PATH\n  remote: vendor\x00x\n  specs:\n    x (1.0)\n", 3},
		"a git remote with a NUL":         {"GIT\n  remote: foo\x00bar\n  specs:\n    x (1.0)\n", 3},
		"a git URL with a NUL":            {"GIT\n  remote: https://github.com/rack/rack\x00.git\n  specs:\n    x (1.0)\n", 3},
		"a root_path of true":             {"PATH\n  remote: vendor/rack\n  root_path: true\n  specs:\n    x (1.0)\n", 4},
		"a root_path with a NUL":          {"PATH\n  remote: /srv/rack\n  root_path: /srv\x00x\n  specs:\n    x (1.0)\n", 4},
		"two root_path values":            {"PATH\n  remote: vendor/rack\n  root_path: /srv\n  root_path: /opt\n  specs:\n    x (1.0)\n", 5},
		"a root_path then false":          {"PATH\n  remote: vendor/rack\n  root_path: /srv\n  root_path: false\n  specs:\n    x (1.0)\n", 5},
	} {
		result := parseLockfile([]byte(testCase.data))
		if !result.Malformed || len(result.Entries) != 0 || result.ErrorLine != testCase.line {
			t.Errorf("%s: malformed %v at line %d with %d entries, want malformed at line %d",
				name, result.Malformed, result.ErrorLine, len(result.Entries), testCase.line)
		}
	}
}

// TestLinesBundlerReadsPast: lines Bundler skips without raising do not make a file malformed.
func TestLinesBundlerReadsPast(t *testing.T) {
	for name, data := range map[string]string{
		"a checksum line for no spec":           gemSection("    rack (3.1.8)") + "CHECKSUMS\n  rake (13.0) sha256=zz\n",
		"a content address for no spec":         gemSection("    rack (3.1.8)") + "CONTENT ADDRESSES\n  rake (13.0-arm64-darwin) deadbeef sha256=zz\n",
		"a dependency indented four":            gemSection("    rack (3.1.8)") + "DEPENDENCIES\n    rack (bad)\n",
		"a spec line indented three":            gemSection("    rack (3.1.8)", "   rake (bad)"),
		"a PLATFORMS line":                      gemSection("    rack (3.1.8)") + "PLATFORMS\n  anything at all\n",
		"a BUNDLED WITH line Bundler ignores":   gemSection("    rack (3.1.8)") + "BUNDLED WITH\n   not a version\n",
		"an option after specs":                 "GEM\n  remote: https://rubygems.org/\n  specs:\n  remote: ftp://x\n    rack (3.1.8)\n",
		"a trailing comma in a requirement":     gemSection("    rack (3.1.8)") + "DEPENDENCIES\n  rack (>= 3,)\n",
		"a sha512 with no digest":               gemSection("    rack (3.1.8)") + "CHECKSUMS\n  rack (3.1.8) sha512\n",
		"an empty checksum between two":         gemSection("    rack (3.1.8)") + "CHECKSUMS\n  rack (3.1.8) " + rackSum + ",," + rackSum + "\n",
		"a valid override":                      gemSection("    rack (3.1.8)") + "OVERRIDES\n  :all, required_ruby_version: nil\n  \"rack\", with: \"rack-next\", in: \"rails\", version: \"~> 3.0\"\n",
		"a valid content address with checksum": gemSection("    rack (3.1.8-arm64-darwin)") + "CONTENT ADDRESSES\n  rack (3.1.8-arm64-darwin) deadbeef abi=3.4 " + rackSum + "\n",
		"a sparse checkout directory":           strings.Replace(gitSparse("lib", "ext"), "x (1.0)", "rack (3.1.8)", 1),
		"a sparse checkout of false":            strings.Replace(gitSparse("false"), "x (1.0)", "rack (3.1.8)", 1),
		"a false sparse checkout replaced":      strings.Replace(gitSparse("false", "lib"), "x (1.0)", "rack (3.1.8)", 1),
		"a root_path of false":                  "PATH\n  remote: vendor/rack\n  root_path: false\n  specs:\n    rack (3.1.8)\n",
		"a root_path in a git section":          "GIT\n  remote: https://github.com/rack/rack.git\n  root_path: true\n  specs:\n    rack (3.1.8)\n",
		"a path remote in the home":             "PATH\n  remote: ~/gems/rack\n  specs:\n    rack (3.1.8)\n",
		"a path remote of the home":             "PATH\n  remote: ~\n  specs:\n    rack (3.1.8)\n",
	} {
		result := parseLockfile([]byte(data))
		if result.Malformed || result.LayoutUnread || len(result.Entries) != 1 {
			t.Errorf("%s: %+v, want one entry", name, result)
		}
	}
}

// TestLayoutsNotRead: lines Bundler never writes whose effect is not modeled list nothing.
func TestLayoutsNotRead(t *testing.T) {
	for name, testCase := range map[string]struct {
		data string
		line int
	}{
		"a spec before specs":        {"GEM\n  remote: https://rubygems.org/\n    rack (3.1.8)\n", 3},
		"a git section with two":     {"GIT\n  remote: https://a.example/x.git\n  remote: https://b.example/y.git\n  specs:\n    x (1.0)\n", 4},
		"a path section with none":   {"PATH\n  specs:\n    x (1.0)\n", 2},
		"a path remote of true":      {"PATH\n  remote: true\n  specs:\n    x (1.0)\n", 3},
		"a root_path":                {"PATH\n  remote: vendor/rack\n  root_path: /srv\n  specs:\n    x (1.0)\n", 4},
		"a false root_path replaced": {"PATH\n  remote: vendor/rack\n  root_path: false\n  root_path: /srv\n  specs:\n    x (1.0)\n", 5},
		"an account's home":          {"PATH\n  remote: ~nobody/gems\n  specs:\n    x (1.0)\n", 3},
		"the current platform":       {gemSection("    rack (3.1.8-current)"), 4},
		"a checksum of the current":  {gemSection("    rack (3.1.8)") + "CHECKSUMS\n  rack (3.1.8-current) " + rackSum + "\n", 7},
	} {
		result := parseLockfile([]byte(testCase.data))
		if !result.LayoutUnread || len(result.Entries) != 0 || result.ErrorLine != testCase.line {
			t.Errorf("%s: layout unread %v at %d, %+v", name, result.LayoutUnread, result.ErrorLine, result)
		}
	}
}

// TestRemotesUndecided: a GEM or GIT remote outside the forms this table reads, for which
// Gem::URI may raise or read another host, is counted, and the file's gems are still listed.
func TestRemotesUndecided(t *testing.T) {
	for name, data := range map[string]string{
		"a GEM IP literal undecided":          "GEM\n  remote: https://[fe80::1%25en0]/\n  specs:\n\nGEM\n  remote: https://rubygems.org/\n  specs:\n    rack (1.0)\n",
		"a GEM remote with a space":           "GEM\n  remote: https://gems.example/te am\n  specs:\n\nGEM\n  remote: https://rubygems.org/\n  specs:\n    rack (1.0)\n",
		"a GEM remote with a bad escape":      "GEM\n  remote: https://gems.example/%zz/\n  specs:\n\nGEM\n  remote: https://rubygems.org/\n  specs:\n    rack (1.0)\n",
		"a GEM fragment with a space":         "GEM\n  remote: https://gems.example/#a b\n  specs:\n\nGEM\n  remote: https://rubygems.org/\n  specs:\n    rack (1.0)\n",
		"a GEM port that is not digits":       "GEM\n  remote: https://gems.example:nope/\n  specs:\n\nGEM\n  remote: https://rubygems.org/\n  specs:\n    rack (1.0)\n",
		"a GEM path with brackets":            "GEM\n  remote: https://gems.example/a[b]/\n  specs:\n\nGEM\n  remote: https://rubygems.org/\n  specs:\n    rack (1.0)\n",
		"a GEM user with a bad escape":        "GEM\n  remote: https://u%zz@gems.example/\n  specs:\n\nGEM\n  remote: https://rubygems.org/\n  specs:\n    rack (1.0)\n",
		"a GEM user with a bracket":           "GEM\n  remote: https://u[1]@gems.example/\n  specs:\n\nGEM\n  remote: https://rubygems.org/\n  specs:\n    rack (1.0)\n",
		"a GEM remote with two users":         "GEM\n  remote: https://a@b@gems.example/\n  specs:\n\nGEM\n  remote: https://rubygems.org/\n  specs:\n    rack (1.0)\n",
		"a GEM host with a bracket":           "GEM\n  remote: https://gems]example/\n  specs:\n\nGEM\n  remote: https://rubygems.org/\n  specs:\n    rack (1.0)\n",
		"a GEM IP literal left open":          "GEM\n  remote: https://[::1/\n  specs:\n\nGEM\n  remote: https://rubygems.org/\n  specs:\n    rack (1.0)\n",
		"a GEM IP literal then a name":        "GEM\n  remote: https://[::1]x/\n  specs:\n\nGEM\n  remote: https://rubygems.org/\n  specs:\n    rack (1.0)\n",
		"a GEM IPv6 literal Gem::URI refuses": "GEM\n  remote: https://[::1:2:3:4:5:6]/\n  specs:\n\nGEM\n  remote: https://rubygems.org/\n  specs:\n    rack (1.0)\n",
		"a GEM IPv4 address in brackets":      "GEM\n  remote: https://[192.0.2.1]/\n  specs:\n\nGEM\n  remote: https://rubygems.org/\n  specs:\n    rack (1.0)\n",
		"a GEM IPv6 literal, empty port":      "GEM\n  remote: https://[::1]:/\n  specs:\n\nGEM\n  remote: https://rubygems.org/\n  specs:\n    rack (1.0)\n",
		"a GEM IPv6 literal, two colons":      "GEM\n  remote: https://[1::2::3]/\n  specs:\n\nGEM\n  remote: https://rubygems.org/\n  specs:\n    rack (1.0)\n",
		"a GEM IPvFuture literal":             "GEM\n  remote: https://[v1.x]/\n  specs:\n\nGEM\n  remote: https://rubygems.org/\n  specs:\n    rack (1.0)\n",
		"a GEM remote with an empty port":     "GEM\n  remote: https://gems.example:/\n  specs:\n\nGEM\n  remote: https://rubygems.org/\n  specs:\n    rack (1.0)\n",
		"a GEM remote of another scheme":      "GEM\n  remote: s3://bucket/gems/\n  specs:\n\nGEM\n  remote: https://rubygems.org/\n  specs:\n    rack (1.0)\n",
		"a GEM rootless path with brackets":   "GEM\n  remote: file:/gems[1]/\n  specs:\n\nGEM\n  remote: https://rubygems.org/\n  specs:\n    rack (1.0)\n",
		"a GEM mailto remote":                 "GEM\n  remote: mailto:not-an-email\n  specs:\n\nGEM\n  remote: https://rubygems.org/\n  specs:\n    rack (1.0)\n",
		"a GEM ftp remote with no path":       "GEM\n  remote: ftp:gems\n  specs:\n\nGEM\n  remote: https://rubygems.org/\n  specs:\n    rack (1.0)\n",
		"a GEM ldap remote with a fragment":   "GEM\n  remote: ldap://ldap.example/dc=example#frag\n  specs:\n\nGEM\n  remote: https://rubygems.org/\n  specs:\n    rack (1.0)\n",
		"a GEM uppercase scheme":              "GEM\n  remote: HTTPS://gems.example/\n  specs:\n\nGEM\n  remote: https://rubygems.org/\n  specs:\n    rack (1.0)\n",
		"a GEM file remote with a host":       "GEM\n  remote: file://host/gems/\n  specs:\n\nGEM\n  remote: https://rubygems.org/\n  specs:\n    rack (1.0)\n",
		"a GEM query with a fragment":         "GEM\n  remote: https://gems.example/?a#b\n  specs:\n\nGEM\n  remote: https://rubygems.org/\n  specs:\n    rack (1.0)\n",
		"a GEM file remote with a query":      "GEM\n  remote: file:///gems/?a\n  specs:\n\nGEM\n  remote: https://rubygems.org/\n  specs:\n    rack (1.0)\n",
		"a GIT mailto remote":                 "GIT\n  remote: mailto:not-an-email\n  specs:\n\n" + gemSection("    rack (1.0)"),
		"a GIT ftp host":                      "GIT\n  remote: ftp:repo.git\n  specs:\n    x (1.0)\n",
		"a GIT Mailto host":                   "GIT\n  remote: Mailto:repo.git\n  specs:\n    x (1.0)\n",
	} {
		result := parseLockfile([]byte(data))
		if result.Malformed || result.LayoutUnread || len(result.Entries) != 1 ||
			result.UndecidedRemotes != 1 || result.Unchecked != 0 {
			t.Errorf("%s: %+v, want one entry and one undecided remote", name, result)
		}
	}
}

// TestUndecidedRemoteWithholdsItsHost: Bundler 4.1.2 reads `git+ssh://` through Gem::URI::Generic,
// an uppercase GEM scheme as its lowercase class (Gem::URI.for) and an empty port as the default
// (Gem::URI::Generic#set_port), so their gems are listed with no host, and a later section's gems
// keep theirs.
func TestUndecidedRemoteWithholdsItsHost(t *testing.T) {
	for name, testCase := range map[string]struct {
		data string
		want []string
	}{
		"git+ssh": {"GIT\n  remote: git+ssh://git@github.com/rack/rack.git\n  revision: abc\n  specs:\n    rack (1.0.0)\n\n" +
			gemSection("    nokogiri (1.16.0)"), []string{"nokogiri remote rubygems.org", "rack git "}},
		"an uppercase GEM scheme": {"GEM\n  remote: HTTPS://gems.example/\n  specs:\n    internal (1.0)\n\n" +
			gemSection("    rack (1.0)"), []string{"internal remote ", "rack remote rubygems.org"}},
		"an empty GEM port": {"GEM\n  remote: https://gems.example:/\n  specs:\n    internal (1.0)\n\n" +
			gemSection("    rack (1.0)"), []string{"internal remote ", "rack remote rubygems.org"}},
	} {
		result := parseLockfile([]byte(testCase.data))
		var got []string
		for _, entry := range result.Entries {
			got = append(got, entry.Name+" "+entry.Kind+" "+entry.Host)
		}
		if result.Malformed || result.LayoutUnread || !reflect.DeepEqual(got, testCase.want) ||
			result.UndecidedRemotes != 1 || result.Unchecked != 0 {
			t.Errorf("%s: entries %q, result %+v, want %q and one undecided remote", name, got,
				result, testCase.want)
		}
	}
}

// TestBundledWith: the last line Gem::Version.correct? accepts is the version, a major release
// after 4 is unsupported even when the file is otherwise malformed, and a version in a form
// Bundler never writes is counted and not reported.
func TestBundledWith(t *testing.T) {
	spec := gemSection("    rack (3.1.8)")
	result := parseLockfile([]byte(spec + "BUNDLED WITH\n   2.4.0\n   junk here\n   2.5.1\n"))
	clean(t, result)
	if got := result.Entries[0].BundlerVersion; got != "2.5.1" {
		t.Errorf("bundler version %q", got)
	}
	for name, data := range map[string]string{
		"5.0.0":           spec + "BUNDLED WITH\n   5.0.0\n",
		"a malformed 5.x": gemSection("    rack (bad!)") + "BUNDLED WITH\n   5.1.0\n",
		"a huge major":    spec + "BUNDLED WITH\n   99999999999999999999.0\n",
	} {
		if result := parseLockfile([]byte(data)); !result.Unsupported || len(result.Entries) != 0 {
			t.Errorf("%s: %+v, want unsupported", name, result)
		}
	}
	result = parseLockfile([]byte(spec + "BUNDLED WITH\n   2.5.0-beta\n"))
	if result.DroppedValues != 1 || result.Entries[0].BundlerVersion != "" {
		t.Errorf("a pre-release with a dash: %+v", result)
	}
}

// TestLineEndings: chomp("\n") removes one line feed, carriage return and line feed, or carriage
// return, so CRLF files read as LF files, and a second carriage return stays.
func TestLineEndings(t *testing.T) {
	lf := gemSection("    rack (3.1.8)") + "DEPENDENCIES\n  rack\n"
	crlf := strings.ReplaceAll(lf, "\n", "\r\n")
	for name, data := range map[string]string{"LF": lf, "CRLF": crlf,
		"CR at the end": strings.TrimSuffix(lf, "\n") + "\r"} {
		result := parseLockfile([]byte(data))
		clean(t, result)
		if got := briefs(result); !reflect.DeepEqual(got, []string{"rack@3.1.8-ruby direct_root remote rubygems.org - -"}) {
			t.Errorf("%s: entries = %q", name, got)
		}
	}
	// "GEM\r\r\n" leaves "GEM\r", which is no section name, so the GEM section is skipped.
	result := parseLockfile([]byte(strings.Replace(crlf, "GEM\r\n", "GEM\r\r\n", 1)))
	if len(result.Entries) != 0 || result.UnreadLines != 1 {
		t.Errorf("a double carriage return: %+v", result)
	}
}

// TestUnreadTopLevelLines: a top-level line that is no section Bundler reads, such as a later
// Bundler's section or one after a byte order mark, which Bundler does not skip, ends the section,
// and the lines below it are not read, which the result counts.
func TestUnreadTopLevelLines(t *testing.T) {
	result := parseLockfile([]byte("\uFEFF" + gemSection("    rack (3.1.8)") + gemSection("    rake (13.2.1)") +
		"FUTURE SECTION\n  something\n"))
	if result.UnreadLines != 2 || len(result.Entries) != 1 || result.Entries[0].Name != "rake" {
		t.Errorf("%+v, want rake and two unread lines", result)
	}
}

// TestEntriesDropped: a spec whose name, version or platform this table does not report is counted.
func TestEntriesDropped(t *testing.T) {
	result := parseLockfile([]byte(gemSection("    rack", "    _rack (1.0)", "    rack ( 1.0)",
		"    rack (1.0-x86_64-linux )", "    rack (1.0-i686-linux)", "    123 (1.0)", "    ok (1.0.a)")))
	if result.Dropped != 6 || len(result.Entries) != 1 || result.Entries[0].Name != "ok" {
		t.Errorf("%+v, want ok listed and six dropped", result)
	}
}

// TestRemoteLocations: hosts in the URL allowlist are reported, user information and queries are
// counted as dropped values, other remotes are unchecked, and a local repository has no host.
func TestRemoteLocations(t *testing.T) {
	gem := func(remotes ...string) string {
		var out strings.Builder
		out.WriteString("GEM\n")
		for _, remote := range remotes {
			out.WriteString("  remote: " + remote + "\n")
		}
		out.WriteString("  specs:\n    rack (3.1.8)\n")
		return out.String()
	}
	git := func(remote string) string {
		return "GIT\n  remote: " + remote + "\n  revision: 0123456789abcdef0123456789abcdef01234567\n" +
			"  specs:\n    rack (3.1.8)\n"
	}
	for name, testCase := range map[string]struct {
		data               string
		kind, host         string
		dropped, unchecked int
	}{
		"rubygems.org":                 {gem("https://rubygems.org/"), kindRemote, "rubygems.org", 0, 0},
		"a token as the user":          {gem("https://TOKEN123@gems.example.com/"), kindRemote, "gems.example.com", 1, 0},
		"a user and password":          {gem("https://user:pass@gems.example.com/"), kindRemote, "gems.example.com", 1, 0},
		"a port":                       {gem("https://gems.example.com:8443/"), kindRemote, "gems.example.com:8443", 0, 0},
		"the default port":             {gem("https://gems.example.com:443/"), kindRemote, "", 0, 1},
		"an uppercase host":            {gem("https://Gems.Example.com/"), kindRemote, "", 0, 1},
		"a port with a leading zero":   {gem("https://gems.example.com:08443/"), kindRemote, "", 0, 1},
		"a user with no name":          {gem("https://:token@gems.example.com/"), kindRemote, "", 1, 1},
		"a path with a double slash":   {gem("https://gems.example.com//team/"), kindRemote, "", 0, 1},
		"an IP address":                {gem("http://10.0.0.1/"), kindRemote, "", 0, 1},
		"a file server":                {gem("file:///srv/gems/"), kindLocal, "", 0, 0},
		"two servers":                  {gem("https://rubygems.org/", "https://gems.example.com/"), kindRemote, "", 0, 0},
		"no server":                    {"GEM\n  specs:\n    rack (3.1.8)\n", "", "", 0, 0},
		"a git https URL":              {git("https://github.com/rack/rack.git"), kindGit, "github.com", 0, 0},
		"a git URL with a token":       {git("https://x-access-token:ghp_abcdefghijklmnopqrstuvwxyz0123456789@github.com/o/r.git"), kindGit, "github.com", 1, 0},
		"git scp-like":                 {git("git@github.com:rack/rack.git"), kindGit, "github.com", 0, 0},
		"scp-like with another user":   {git("deploy@github.com:rack/rack.git"), kindGit, "github.com", 1, 0},
		"git ssh URL":                  {git("ssh://git@github.com/rack/rack.git"), kindGit, "github.com", 0, 0},
		"git protocol":                 {git("git://github.com/rack/rack.git"), kindGit, "github.com", 0, 0},
		"a local repository":           {git("/Users/alice/src/rack"), kindGit, "", 0, 0},
		"a relative repository":        {git("../rack"), kindGit, "", 0, 0},
		"a file URL repository":        {git("file:///Users/alice/src/rack"), kindGit, "", 0, 0},
		"a file URL with a password":   {git("file://alice:secret@evil.example/repo.git"), kindGit, "", 1, 1},
		"a file URL with a host":       {git("file://evil.example/repo.git"), kindGit, "", 0, 1},
		"a file URL with dot segments": {git("file:///repo/../outside"), kindGit, "", 0, 1},
		"the ssh default port":         {git("ssh://git@github.com:22/rack/rack.git"), kindGit, "", 0, 1},
		"the git default port":         {git("git://github.com:9418/rack/rack.git"), kindGit, "", 0, 1},
		"scp-like absolute path":       {git("git@git.example.org:/srv/rack.git"), kindGit, "git.example.org", 0, 0},
		"scp-like double slash":        {git("git@git.example.org://srv/rack.git"), kindGit, "", 0, 1},
		"a Windows path":               {git(`C:\src\rack`), kindGit, "", 0, 1},
		"a Windows path with slashes":  {git("c:/src/rack"), kindGit, "", 0, 1},
		"one server twice":             {gem("https://example.org/", "https://example.org/"), kindRemote, "example.org", 0, 0},
		"one server with and without a slash": {gem("https://gems.example/team", "https://gems.example/team/"),
			kindRemote, "gems.example", 0, 0},
		"a server with no slash":             {gem("https://gems.example"), kindRemote, "gems.example", 0, 0},
		"git protocol with a user":           {git("git://git@example.com/repo.git"), kindGit, "", 0, 1},
		"scp-like with no user":              {git("github.com:rack/rack.git"), kindGit, "", 0, 1},
		"scp-like with no user and no dot":   {git("gitserver:/srv/rack.git"), kindGit, "", 0, 1},
		"a URL in an scp-like path":          {git("alice@github.com:http://repo.git"), kindGit, "", 1, 1},
		"scp-like then a double slash":       {git("alice@github.com://repo.git"), kindGit, "", 1, 1},
		"a user in a URL with a host name":   {git("source.example://alice:pw@github.com/repo.git"), kindGit, "", 1, 1},
		"an ssh host":                        {git("ssh:rack.git"), kindGit, "", 0, 1},
		"a GEM path with escapes":            {gem("https://gems.example/team%20ruby/"), kindRemote, "gems.example", 0, 0},
		"a local repository with a colon":    {git("/srv/repos/gems:archive"), kindGit, "", 0, 0},
		"a relative repository with a colon": {git("../gems:archive"), kindGit, "", 0, 0},
		"an uppercase ssh scheme":            {git("SSH://git.example.com/rack/rack.git"), kindGit, "", 0, 1},
		"an uppercase https scheme":          {git("HTTPS://github.com/rack/rack.git"), kindGit, "", 0, 1},
		"a mixed-case http scheme":           {git("Http://git.example.com/rack.git"), kindGit, "", 0, 1},
		"an uppercase file scheme":           {git("FILE:///Users/alice/src/rack"), kindGit, "", 0, 1},
		"an uppercase https URL with a user": {git("HTTPS://alice:pw@github.com/rack/rack.git"), kindGit, "", 1, 1},
		"an IPv6 address":                    {gem("https://[2001:db8::1]/"), kindRemote, "", 0, 1},
		"an IPv6 address with a port":        {gem("https://[::1]:8443/"), kindRemote, "", 0, 1},
		"an IPv6 address with a user":        {gem("https://alice:pw@[::ffff:192.0.2.1]/gems/"), kindRemote, "", 1, 1},
	} {
		result := parseLockfile([]byte(testCase.data))
		if len(result.Entries) != 1 {
			t.Errorf("%s: %+v", name, result)
			continue
		}
		entry := result.Entries[0]
		if entry.Kind != testCase.kind || entry.Host != testCase.host ||
			result.DroppedValues != testCase.dropped || result.Unchecked != testCase.unchecked {
			t.Errorf("%s: kind %q host %q dropped %d unchecked %d", name, entry.Kind, entry.Host,
				result.DroppedValues, result.Unchecked)
		}
	}
}

// TestAnAtSignInAGemRemotesPath: an `@` that starts a path segment, as in gem.coop's
// `https://gem.coop/@team/`, leaves the host reported, as Gem::URI::RFC3986_Parser ends the user
// information and the host at the first `/`. Near it, an `@` in the authority is the user
// information's, so the host is the one after it, a remote that may be a password with a `/` in it
// has its host withheld, as has one with an `@` elsewhere in its path, and a remote Gem::URI may
// refuse stays undecided. A GIT remote's path has no `@` in the allowlist.
func TestAnAtSignInAGemRemotesPath(t *testing.T) {
	gem := func(remote string) string {
		return "GEM\n  remote: " + remote + "\n  specs:\n    rack (3.1.8)\n"
	}
	git := func(remote string) string {
		return "GIT\n  remote: " + remote + "\n  revision: 0123456789abcdef0123456789abcdef01234567\n" +
			"  specs:\n    rack (3.1.8)\n"
	}
	for data, want := range map[string]struct {
		host                          string
		dropped, unchecked, undecided int
	}{
		gem("https://gem.coop/@jgarber/"):                       {host: "gem.coop"},
		gem("https://gem.coop/@jgarber"):                        {host: "gem.coop"},
		gem("https://gem.coop/teams/@one/@two/"):                {host: "gem.coop"},
		gem("https://gem.coop/@evil.example/"):                  {host: "gem.coop"},
		gem("https://alice:pw@gem.coop/@evil.example/"):         {host: "gem.coop", dropped: 1},
		gem("https://gem.coop@evil.example/"):                   {host: "evil.example", dropped: 1},
		gem("https://gem.coop@evil.example/@jgarber/"):          {host: "evil.example", dropped: 1},
		gem("https://gem.coop:443@evil.example/@jgarber/"):      {host: "evil.example", dropped: 1},
		gem("https://alice:1234/@evil.example/"):                {unchecked: 1},
		gem("https://alice.smith:1234/@evil.example/"):          {unchecked: 1},
		gem("https://s3cret/@evil.example/"):                    {unchecked: 1},
		gem("https://gem.coop:8443/@jgarber/"):                  {unchecked: 1},
		gem("https://gem.coop/team@evil.example/"):              {unchecked: 1},
		gem("https://gem.coop/alice:pw@evil.example/"):          {unchecked: 1},
		gem("https://gem.coop/@@evil.example/"):                 {unchecked: 1},
		gem("https://gem.coop/@/"):                              {unchecked: 1},
		gem("https://gem.coop/@"):                               {unchecked: 1},
		gem("https://gem.coop//@evil.example/"):                 {unchecked: 1},
		gem("https://gem.coop/@../"):                            {unchecked: 1},
		gem("https://gem.coop/%40evil.example/"):                {host: "gem.coop"},
		gem("https://gem.coop?@evil.example/"):                  {unchecked: 1},
		gem("https://gem.coop?/@evil.example/"):                 {unchecked: 1},
		gem("https://gem.coop/@jgarber/?channel=stable"):        {unchecked: 1},
		gem("https://Gem.Coop/@jgarber/"):                       {unchecked: 1},
		gem("https://a@b@evil.example/@jgarber/"):               {dropped: 1, undecided: 1},
		gem(`https://gem.coop\@evil.example/`):                  {dropped: 1, undecided: 1},
		gem(`https://gem.coop/\@evil.example/`):                 {undecided: 1},
		gem("https://gem.coop#@evil.example/"):                  {undecided: 1},
		gem("https://alice:p#w/@evil.example/"):                 {undecided: 1},
		gem("https://alice:pw/@evil.example/"):                  {undecided: 1},
		git("https://git.example.com/@team/rack.git"):           {unchecked: 1},
		git("git@git.example.com:@team/rack.git"):               {unchecked: 1},
		git("ssh://git@git.example.com/@evil.example/rack.git"): {unchecked: 1},
	} {
		result := parseLockfile([]byte(data))
		if len(result.Entries) != 1 {
			t.Errorf("%q: %+v", data, result)
			continue
		}
		if got := result.Entries[0].Host; got != want.host || result.DroppedValues != want.dropped ||
			result.Unchecked != want.unchecked || result.UndecidedRemotes != want.undecided {
			t.Errorf("%q: host %q dropped %d unchecked %d undecided %d, want %+v", data, got,
				result.DroppedValues, result.Unchecked, result.UndecidedRemotes, want)
		}
	}
}

// TestMatchNameVersion: NAME_VERSION as Ruby's matcher reads each line. The expected captures
// were produced by Ruby 3.4.5 with the pattern of lockfile_parser.rb at v4.1.2.
func TestMatchNameVersion(t *testing.T) {
	for line, want := range map[string]struct {
		spaces int
		read   nameVersion
	}{
		"    rake (13.0.6)":                     {4, nameVersion{name: "rake", version: "13.0.6", hasVersion: true}},
		"    nokogiri (1.16.0-arm64-darwin)":    {4, nameVersion{name: "nokogiri", version: "1.16.0", hasVersion: true, platform: "arm64-darwin", hasPlatform: true}},
		"  rails!":                              {2, nameVersion{name: "rails", pinned: true}},
		"  avo-advanced (~> 3.33)!":             {2, nameVersion{name: "avo-advanced", version: "~> 3.33", hasVersion: true, pinned: true}},
		"  rack (3.1.8) sha256=ab":              {2, nameVersion{name: "rack", version: "3.1.8", hasVersion: true, checksum: "sha256=ab", hasChecksum: true}},
		"  foo (1.0-x86-linux) sha256=ab!":      {2, nameVersion{name: "foo", version: "1.0", hasVersion: true, platform: "x86-linux", hasPlatform: true, checksum: "sha256=ab!", hasChecksum: true}},
		"  foo x(1.0)":                          {2, nameVersion{name: "foo", checksum: "x(1.0)", hasChecksum: true}},
		"  foo bar (1.0)":                       {2, nameVersion{name: "foo bar", version: "1.0", hasVersion: true}},
		"  a (1) (2)":                           {2, nameVersion{name: "a", version: "1) (2", hasVersion: true}},
		"  a (1-b) c) d":                        {2, nameVersion{name: "a", version: "1", hasVersion: true, platform: "b) c", hasPlatform: true, checksum: "d", hasChecksum: true}},
		"      nokogiri (>= 1.15.7, != 1.16.7)": {6, nameVersion{name: "nokogiri", version: ">= 1.15.7, != 1.16.7", hasVersion: true}},
		"     five":                             {0, nameVersion{}},
	} {
		spaces, read := matchNameVersion(line)
		if spaces != want.spaces || read != want.read {
			t.Errorf("%q: %d %+v, want %d %+v", line, spaces, read, want.spaces, want.read)
		}
	}
}

// TestPlatformString: Gem::Platform.new(text).to_s at RubyGems 4.1.2, checked against the Ruby code.
func TestPlatformString(t *testing.T) {
	for text, want := range map[string]string{
		"arm64-darwin": "arm64-darwin", "x86_64-linux-gnu": "x86_64-linux-gnu",
		"x64-mingw-ucrt": "x64-mingw-ucrt", "x86-mingw32": "x86-mingw32", "java": "java",
		"universal-darwin-9": "universal-darwin-9", "i686-linux": "x86-linux", "mswin32": "x86-mswin32",
		"x86-mswin32_60": "x86-mswin32-60", "x86_64-darwin19": "x86_64-darwin-19", "jruby": "java",
		"x86_64-openbsd6.2": "x86_64-openbsd-6.2", "arm-linux-": "arm-linux", "foo": "unknown",
		"a-b_platform-7": "a-b_platform-7", "---": "unknown", "-linux": "-linux",
		"dalvik-": "dalvik", "x-dalvikx": "x-unknown", "java-1.8": "java-unknown", "java1.8": "java1.8",
	} {
		got, ruby := appendPlatform(nil, text, true)
		if string(got) != want || ruby {
			t.Errorf("%q: %q (ruby %v), want %q", text, got, ruby, want)
		}
	}
	for _, text := range []string{"ruby", ""} {
		if got, ruby := appendPlatform(nil, text, true); string(got) != "ruby" || !ruby {
			t.Errorf("%q: %q %v", text, got, ruby)
		}
	}
}

// TestPlatformsWithADot: a platform Gem::Platform#to_s writes with a dot in its cpu, as macOS's own
// Ruby's universal builds are, or with no cpu and a version, is listed.
func TestPlatformsWithADot(t *testing.T) {
	result := parseLockfile([]byte(gemSection("    libv8 (3.16.14.19-universal.x86_64-darwin-16)",
		"    jruby-openssl (0.9.21-java1.8)")))
	clean(t, result)
	want := []string{"jruby-openssl@0.9.21-java1.8 - remote rubygems.org - -",
		"libv8@3.16.14.19-universal.x86_64-darwin-16 - remote rubygems.org - -"}
	if got := briefs(result); !reflect.DeepEqual(got, want) {
		t.Errorf("entries = %q", got)
	}
	for _, platform := range []string{".x86_64-darwin", "universal.-darwin", "universal..x-darwin"} {
		if validPlatform(platform) {
			t.Errorf("%q is valid", platform)
		}
	}
}

// TestCaps: a file past the spec cap lists the cap's worth and reports truncation, and a file past
// the name cap leaves relationships that depend on the unread names empty.
func TestCaps(t *testing.T) {
	var specs []string
	for index := range maxEntriesPerFile + 1 {
		specs = append(specs, "    g"+strconv.Itoa(index)+" (1.0)")
	}
	result := parseLockfile([]byte(gemSection(specs...) + "DEPENDENCIES\n  g0\n"))
	if !result.Truncated || result.RecordCapReached || len(result.Entries) != maxEntriesPerFile {
		t.Fatalf("truncated %v at the record cap %v with %d entries", result.Truncated,
			result.RecordCapReached, len(result.Entries))
	}
	for _, entry := range result.Entries {
		if (entry.Name == "g0") != (entry.Relationship == relationshipDirectRoot) ||
			(entry.Name != "g0" && entry.Relationship != "") {
			t.Fatalf("%s: relationship %q", entry.Name, entry.Relationship)
		}
	}
	var names strings.Builder
	names.WriteString(gemSection("    rack (3.1.8)") + "DEPENDENCIES\n")
	for index := range maxRecordsPerFile + 1 {
		names.WriteString("  d" + strconv.Itoa(index) + "\n")
	}
	result = parseLockfile([]byte(names.String()))
	if !result.Truncated || !result.RecordCapReached || result.Entries[0].Relationship != "" {
		t.Errorf("names past the cap: %+v", result.Entries)
	}
}

// TestAChecksumPastTheCapIsUnknown: a gem whose checksum the checksum cap left unkept has
// checksum_recorded unknown, not 0, which says the file records none.
func TestAChecksumPastTheCapIsUnknown(t *testing.T) {
	algorithms := make([]string, maxRecordsPerFile+1)
	for index := range algorithms {
		algorithms[index] = "a" + strconv.Itoa(index) + "=x"
	}
	data := gemSection("    g (1)", "    h (1)", "    i (1)") + "CHECKSUMS\n  g (1) " +
		strings.Join(algorithms, ",") + "\n  h (1) " + rackSum + "\n"
	result := parseLockfile([]byte(data))
	want := []string{"g@1-ruby - remote rubygems.org 1 -", "h@1-ruby - remote rubygems.org - -",
		"i@1-ruby - remote rubygems.org - -"}
	if got := briefs(result); !result.RecordCapReached || !reflect.DeepEqual(got, want) {
		t.Errorf("at the record cap %v, entries = %q", result.RecordCapReached, got)
	}
}

// maxParseAllocation bounds what one parse of a file at the size cap allocates.
const maxParseAllocation = 64 << 20

// TestAChecksumOfASpecPastTheCapIsChecked: Bundler keeps every spec, raises for a checksum
// Checksum.from_lock refuses on any of them and for two of one algorithm that differ, and skips a
// line naming no spec (parse_checksum and parse_content_address return before Checksum.from_lock).
// A spec the cap left unkept has its checksums checked as a kept spec's are, and a line naming a
// spec the file never has leaves the truncated rows, on a CHECKSUMS line and on a CONTENT
// ADDRESSES line.
func TestAChecksumOfASpecPastTheCapIsChecked(t *testing.T) {
	specs := make([]string, maxEntriesPerFile+1)
	for index := range specs {
		specs[index] = "    g" + strconv.Itoa(index) + " (1.0-x86_64-linux)"
	}
	last := "g" + strconv.Itoa(maxEntriesPerFile) + " (1.0-x86_64-linux)"
	for name, testCase := range map[string]struct {
		tail      string
		malformed bool
	}{
		"a refused CHECKSUMS line":              {"CHECKSUMS\n  " + last + " sha256=abc\n", true},
		"a refused content address":             {"CONTENT ADDRESSES\n  " + last + " deadbeef abi=3.4 sha256=abc\n", true},
		"differing CHECKSUMS lines":             {"CHECKSUMS\n  " + last + " " + rackSum + "\n  " + last + " " + otherSum + "\n", true},
		"differing content addresses":           {"CONTENT ADDRESSES\n  " + last + " deadbeef abi=3.4 " + rackSum + "\n  " + last + " deadbeef abi=3.4 " + otherSum + "\n", true},
		"an accepted CHECKSUMS line":            {"CHECKSUMS\n  " + last + " " + rackSum + "\n", false},
		"an accepted content address":           {"CONTENT ADDRESSES\n  " + last + " deadbeef abi=3.4 " + rackSum + "\n", false},
		"a content address with no digest":      {"CONTENT ADDRESSES\n  " + last + " deadbeef abi=3.4\n", false},
		"a refused CHECKSUMS line for no spec":  {"CHECKSUMS\n  nosuch (1.0) sha256=abc\n", false},
		"a refused content address for no spec": {"CONTENT ADDRESSES\n  nosuch (1.0-x86_64-linux) deadbeef abi=3.4 sha256=abc\n", false},
		"differing CHECKSUMS lines for no spec": {"CHECKSUMS\n  nosuch (1.0) " + rackSum + "\n  nosuch (1.0) " + otherSum + "\n", false},
	} {
		result := parseLockfile([]byte(gemSection(specs...) + testCase.tail))
		if result.Malformed != testCase.malformed || result.LayoutUnread ||
			(!testCase.malformed && (!result.Truncated || len(result.Entries) != maxEntriesPerFile)) {
			t.Errorf("%s: malformed %v, layout unread %v, truncated %v, %d entries, want malformed %v",
				name, result.Malformed, result.LayoutUnread, result.Truncated, len(result.Entries),
				testCase.malformed)
		}
	}
	// With every spec kept, a refused checksum naming no spec is one Bundler skips.
	if result := parseLockfile([]byte(gemSection("    rack (3.1.8)") +
		"CHECKSUMS\n  rake (13.0) sha256=abc\n")); result.LayoutUnread || result.Malformed {
		t.Errorf("a checksum for no spec: layout unread %v, malformed %v", result.LayoutUnread,
			result.Malformed)
	}
}

// TestAChecksumPastTheUnkeptNamesIsUnread: past the names of unkept specs the parser keeps, a
// line naming no spec it knows may name one Bundler keeps, so a checksum Bundler refuses there
// makes the file layout_unread, and one it accepts leaves the truncated rows.
func TestAChecksumPastTheUnkeptNamesIsUnread(t *testing.T) {
	specs := make([]string, 2*maxEntriesPerFile+1)
	for index := range specs {
		specs[index] = "    g" + strconv.Itoa(index) + " (1.0)"
	}
	last := "g" + strconv.Itoa(2*maxEntriesPerFile) + " (1.0)"
	if result := parseLockfile([]byte(gemSection(specs...) + "CHECKSUMS\n  " + last +
		" sha256=abc\n")); !result.LayoutUnread || result.Malformed {
		t.Errorf("refused: layout unread %v, malformed %v, want unread", result.LayoutUnread,
			result.Malformed)
	}
	if result := parseLockfile([]byte(gemSection(specs...) + "CHECKSUMS\n  " + last + " " +
		rackSum + "\n")); result.LayoutUnread || result.Malformed || !result.Truncated ||
		len(result.Entries) != maxEntriesPerFile {
		t.Errorf("accepted: layout unread %v, malformed %v, truncated %v, %d entries",
			result.LayoutUnread, result.Malformed, result.Truncated, len(result.Entries))
	}
}

// TestAnUnkeptAddressChecksumIsCounted: with no CHECKSUMS section, a content address the address
// cap left unkept still has its checksum counted in values_dropped, and a checksum-free address
// adds nothing.
func TestAnUnkeptAddressChecksumIsCounted(t *testing.T) {
	var data strings.Builder
	data.WriteString(gemSection("    rack (3.1.0-x86_64-linux)", "    nokogiri (1.16.0-x86_64-linux)"))
	data.WriteString("CONTENT ADDRESSES\n")
	for index := range maxRecordsPerFile {
		data.WriteString("  nokogiri (1.16.0-x86_64-linux) " +
			strconv.FormatInt(int64(index)+0x10000000, 16) + "\n")
	}
	data.WriteString("  rack (3.1.0-x86_64-linux) deadbeef abi=3.4 " + rackSum + "\n")
	result := parseLockfile([]byte(data.String()))
	if !result.Truncated || result.DroppedValues != 1 {
		t.Errorf("truncated %v, %d dropped, want truncated, 1", result.Truncated, result.DroppedValues)
	}
}

// TestAKeptAddressChecksumPastTheChecksumCapIsCounted: with no CHECKSUMS section, a kept content
// address whose checksum the checksum cap left unkept still has it counted in values_dropped, and
// an unkept address listing only commas, which Bundler splits into no checksum, adds nothing.
func TestAKeptAddressChecksumPastTheChecksumCapIsCounted(t *testing.T) {
	algorithms := make([]string, maxRecordsPerFile)
	for index := range algorithms {
		algorithms[index] = "a" + strconv.Itoa(index) + "=1"
	}
	data := gemSection("    g0 (1.0-x86_64-linux)", "    rack (3.1.0-x86_64-linux)") +
		"CONTENT ADDRESSES\n  g0 (1.0-x86_64-linux) cafebabe " + strings.Join(algorithms, ",") +
		"\n  rack (3.1.0-x86_64-linux) deadbeef abi=3.4 " + rackSum + "\n"
	if result := parseLockfile([]byte(data)); result.Malformed || !result.Truncated ||
		result.DroppedValues != 2 {
		t.Errorf("checksum cap: malformed %v, truncated %v, %d dropped, want 2", result.Malformed,
			result.Truncated, result.DroppedValues)
	}
	var built strings.Builder
	built.WriteString(gemSection("    nokogiri (1.16.0-x86_64-linux)", "    rack (3.1.0-x86_64-linux)"))
	built.WriteString("CONTENT ADDRESSES\n")
	for index := range maxRecordsPerFile {
		built.WriteString("  nokogiri (1.16.0-x86_64-linux) " +
			strconv.FormatInt(int64(index)+0x10000000, 16) + "\n")
	}
	built.WriteString("  rack (3.1.0-x86_64-linux) deadbeef abi=3.4 ,,,\n")
	if result := parseLockfile([]byte(built.String())); result.Malformed || !result.Truncated ||
		result.DroppedValues != 0 {
		t.Errorf("commas alone: malformed %v, truncated %v, %d dropped, want 0", result.Malformed,
			result.Truncated, result.DroppedValues)
	}
}

// lockfileAtTheCap builds a file just under maxLockfileSize from a prefix and as many lines as fit.
func lockfileAtTheCap(prefix string, line func(index int) string) []byte {
	var built strings.Builder
	built.Grow(maxLockfileSize)
	built.WriteString(prefix)
	for index := 0; ; index++ {
		next := line(index) + "\n"
		if built.Len()+len(next) > maxLockfileSize {
			break
		}
		built.WriteString(next)
	}
	return []byte(built.String())
}

// allocatedBy returns what parseLockfile yields for data and the bytes it allocated doing so.
func allocatedBy(data []byte) (parseResult, uint64) {
	runtime.GC()
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	result := parseLockfile(data)
	runtime.ReadMemStats(&after)
	return result, after.TotalAlloc - before.TotalAlloc
}

// TestParseBoundsMemoryAndTimeAtTheSizeCap: a file at the size cap of the smallest lines each
// section reads allocates less than maxParseAllocation, and a single line at the cap is read in
// linear time.
func TestParseBoundsMemoryAndTimeAtTheSizeCap(t *testing.T) {
	if raceEnabled {
		t.Skip("the race detector inflates allocation, so the run without it checks these")
	}
	header := "GEM\n  remote: https://rubygems.org/\n  specs:\n"
	number := strconv.Itoa
	long := strings.Repeat(" (", maxLockfileSize/8) + strings.Repeat("-)", maxLockfileSize/8)
	for name, data := range map[string][]byte{
		"distinct specs":    lockfileAtTheCap(header, func(index int) string { return "    g" + number(index) + " (1)" }),
		"one spec repeated": lockfileAtTheCap(header, func(int) string { return "    g (1)" }),
		"platform variants": lockfileAtTheCap(header, func(index int) string { return "    g (1-x" + number(index) + "-linux)" }),
		"spec dependencies": lockfileAtTheCap("PATH\n  remote: .\n  specs:\n    app (1)\n", func(index int) string { return "      d" + number(index) }),
		"dependencies":      lockfileAtTheCap("DEPENDENCIES\n", func(index int) string { return "  d" + number(index) }),
		"checksums":         lockfileAtTheCap(header+"    g (1)\nCHECKSUMS\n", func(index int) string { return "  g (1) a" + number(index) + "=x" }),
		"content addresses": lockfileAtTheCap(header+"    g (1-a-b)\nCONTENT ADDRESSES\n", func(index int) string {
			return "  g (1-a-b) " + strconv.FormatInt(int64(index)+0x10000000, 16) + " a=" + number(index)
		}),
		"overrides":                lockfileAtTheCap("OVERRIDES\n", func(int) string { return `  "rack", version: ">= 1"` }),
		"sections":                 lockfileAtTheCap("", func(int) string { return "PLUGIN SOURCE" }),
		"unread lines":             lockfileAtTheCap("", func(int) string { return "X" }),
		"one long spec line":       []byte(header + "    " + long + "\n"),
		"one long dependency":      []byte("DEPENDENCIES\n  " + long + "\n"),
		"one long checksum":        []byte(header + "    g (1)\nCHECKSUMS\n  g (1) " + strings.Repeat("a=b,", maxLockfileSize/5) + "\n"),
		"one long override":        []byte("OVERRIDES\n  \"rack\"" + strings.Repeat(", a: nil", maxLockfileSize/9) + "\n"),
		"one long content address": []byte(header + "CONTENT ADDRESSES\n  " + long + " deadbeef\n"),
		"a long name's checksums":  longNameChecksums(),
		"one long remote": []byte("GEM\n  remote: https://" + strings.Repeat(".", maxLockfileSize-64) +
			"a/\n  specs:\n    g (1)\n"),
		"one long remote with at signs": []byte("GEM\n  remote: https://gems.example" +
			strings.Repeat("/@a", (maxLockfileSize-64)/3) + "\n  specs:\n    g (1)\n"),
		"one long git remote": []byte("GIT\n  remote: " + strings.Repeat(".", maxLockfileSize-64) +
			"a:x\n  specs:\n    g (1)\n"),
		"many sections with many remotes": []byte(strings.Repeat("GEM\n"+
			strings.Repeat("  remote: https://gems.example/\n", 64)+"  specs:\n", 128)),
	} {
		start := time.Now()
		result, allocated := allocatedBy(data)
		elapsed := time.Since(start)
		t.Logf("%s: %d bytes, %d entries, %.1f MiB allocated, %v", name, len(data),
			len(result.Entries), float64(allocated)/(1<<20), elapsed)
		if allocated > maxParseAllocation {
			t.Errorf("%s: allocated %d bytes, want at most %d", name, allocated, maxParseAllocation)
		}
		if elapsed > 20*time.Second {
			t.Errorf("%s: took %v", name, elapsed)
		}
	}
}

// longNameChecksums is a spec with a 64 KiB name and one checksum line for it with 4,000
// algorithms, each kept once, so a store key that repeated the name for each algorithm would
// keep 250 MiB.
func longNameChecksums() []byte {
	name := strings.Repeat("g", 64<<10)
	algorithms := make([]string, 4000)
	for index := range algorithms {
		algorithms[index] = "a" + strconv.Itoa(index) + "=x"
	}
	return []byte("GEM\n  remote: https://rubygems.org/\n  specs:\n    " + name + " (1)\nCHECKSUMS\n  " +
		name + " (1) " + strings.Join(algorithms, ",") + "\n")
}

// TestAContentAddressedGemHasItsAddressesChecksums: Bundler 4.1.2 writes a content-addressed
// gem's checksums on its CONTENT ADDRESSES lines and leaves it out of CHECKSUMS when it has no
// other, so its checksum is reported only when every address has the same sha256 in the form this
// table reports, and agrees with the gem's CHECKSUMS line when it has one. In every other case
// checksum_recorded is NULL, the checksum is empty and the value is counted.
func TestAContentAddressedGemHasItsAddressesChecksums(t *testing.T) {
	spec := gemSection("    nokogiri (1.16.0-x86_64-linux)", "    rack (3.1.8)")
	tail := "CHECKSUMS\n  rack (3.1.8) " + rackSum + "\n\nRUBY ABIS\n  3.4\n\nBUNDLED WITH\n   4.1.2\n"
	for name, testCase := range map[string]struct {
		addresses string
		want      string
		dropped   int
	}{
		"one address": {"  nokogiri (1.16.0-x86_64-linux) a1b2c3d4 abi=3.4 " + nokoSum + "\n",
			"nokogiri@1.16.0-x86_64-linux - remote rubygems.org 1 sha256=c3b0c", 0},
		"two addresses that agree": {"  nokogiri (1.16.0-x86_64-linux) a1b2c3d4 abi=3.4 " + nokoSum +
			"\n  nokogiri (1.16.0-x86_64-linux) b1b2c3d4 abi=3.3 " + nokoSum + "\n",
			"nokogiri@1.16.0-x86_64-linux - remote rubygems.org 1 sha256=c3b0c", 0},
		"two addresses that differ": {"  nokogiri (1.16.0-x86_64-linux) a1b2c3d4 abi=3.4 " + nokoSum +
			"\n  nokogiri (1.16.0-x86_64-linux) b1b2c3d4 abi=3.3 " + otherSum + "\n",
			"nokogiri@1.16.0-x86_64-linux - remote rubygems.org - -", 1},
		"an address in uppercase beside one that differs": {"  nokogiri (1.16.0-x86_64-linux) a1b2c3d4 abi=3.3 sha256=" +
			strings.ToUpper(otherSum[len("sha256="):]) + "\n  nokogiri (1.16.0-x86_64-linux) b1b2c3d4 abi=3.4 " +
			nokoSum + "\n", "nokogiri@1.16.0-x86_64-linux - remote rubygems.org - -", 1},
		"an address with another algorithm only": {"  nokogiri (1.16.0-x86_64-linux) a1b2c3d4 abi=3.3 sha512=" +
			strings.Repeat("ab", 64) + "\n  nokogiri (1.16.0-x86_64-linux) b1b2c3d4 abi=3.4 " + nokoSum + "\n",
			"nokogiri@1.16.0-x86_64-linux - remote rubygems.org - -", 1},
		"addresses that agree with another algorithm beside": {"  nokogiri (1.16.0-x86_64-linux) a1b2c3d4 abi=3.4 " +
			nokoSum + ",sha512=" + strings.Repeat("ab", 64) + "\n",
			"nokogiri@1.16.0-x86_64-linux - remote rubygems.org 1 sha256=c3b0c", 1},
		"only one of two addresses with one": {"  nokogiri (1.16.0-x86_64-linux) a1b2c3d4 abi=3.4 " + nokoSum +
			"\n  nokogiri (1.16.0-x86_64-linux) b1b2c3d4 abi=3.3\n",
			"nokogiri@1.16.0-x86_64-linux - remote rubygems.org - -", 1},
		"an address with none": {"  nokogiri (1.16.0-x86_64-linux) a1b2c3d4 abi=3.4\n",
			"nokogiri@1.16.0-x86_64-linux - remote rubygems.org 0 -", 0},
	} {
		result := parseLockfile([]byte(spec + "CONTENT ADDRESSES\n" + testCase.addresses + "\n" + tail))
		want := []string{testCase.want, "rack@3.1.8-ruby - remote rubygems.org 1 sha256=a3b0c"}
		if got := briefs(result); !reflect.DeepEqual(got, want) || result.DroppedValues != testCase.dropped {
			t.Errorf("%s: entries = %q, %d dropped, want %q, %d", name, got, result.DroppedValues, want,
				testCase.dropped)
		}
	}
}

// TestAContentAddressedChecksumWithNoChecksumsSectionIsCounted: Bundler 4.1.2 registers a
// CONTENT ADDRESSES line's checksum in the source's checksum store in a file with no CHECKSUMS
// section too, and the table gives every gem of such a file checksum_recorded NULL, so the
// checksum is withheld and counted rather than lost silently. An address with no checksum is not
// counted.
func TestAContentAddressedChecksumWithNoChecksumsSectionIsCounted(t *testing.T) {
	spec := gemSection("    nokogiri (1.16.0-x86_64-linux)", "    rack (3.1.8)")
	for name, testCase := range map[string]struct {
		addresses string
		dropped   int
	}{
		"an address with a checksum": {"  nokogiri (1.16.0-x86_64-linux) a1b2c3d4 abi=3.4 " + nokoSum + "\n", 1},
		"two addresses with one each": {"  nokogiri (1.16.0-x86_64-linux) a1b2c3d4 abi=3.4 " + nokoSum +
			"\n  nokogiri (1.16.0-x86_64-linux) b1b2c3d4 abi=3.3 " + nokoSum + "\n", 1},
		"an address with none": {"  nokogiri (1.16.0-x86_64-linux) a1b2c3d4 abi=3.4\n", 0},
	} {
		result := parseLockfile([]byte(spec + "CONTENT ADDRESSES\n" + testCase.addresses +
			"\nRUBY ABIS\n  3.4\n\nBUNDLED WITH\n   4.1.2\n"))
		want := []string{"nokogiri@1.16.0-x86_64-linux - remote rubygems.org - -",
			"rack@3.1.8-ruby - remote rubygems.org - -"}
		if got := briefs(result); result.Malformed || result.LayoutUnread || !reflect.DeepEqual(got, want) ||
			result.DroppedValues != testCase.dropped {
			t.Errorf("%s: entries = %q, %d dropped, result %+v, want %q, %d dropped", name, got,
				result.DroppedValues, result, want, testCase.dropped)
		}
	}
}

// TestAReplacingSpecsContentAddressIsKeptForIt: a spec that replaces another starts with no
// content addresses, as Bundler's new LazySpecification does, so an address the replaced spec also
// had is kept for it, and its checksum in a file with no CHECKSUMS section is counted.
func TestAReplacingSpecsContentAddressIsKeptForIt(t *testing.T) {
	data := gemSection("    nokogiri (1.16.0-x86_64-linux)") +
		"CONTENT ADDRESSES\n  nokogiri (1.16.0-x86_64-linux) a1b2c3d4 abi=3.4\n" +
		"\nGEM\n  remote: https://mirror.example.com/\n  specs:\n    nokogiri (1.16.0-x86_64-linux)\n\n" +
		"CONTENT ADDRESSES\n  nokogiri (1.16.0-x86_64-linux) a1b2c3d4 abi=3.4 " + nokoSum + "\n" +
		"\nRUBY ABIS\n  3.4\n\nBUNDLED WITH\n   4.1.2\n"
	result := parseLockfile([]byte(data))
	want := []string{"nokogiri@1.16.0-x86_64-linux - remote mirror.example.com - -"}
	if got := briefs(result); result.Malformed || result.LayoutUnread || !reflect.DeepEqual(got, want) ||
		result.DroppedValues != 1 {
		t.Errorf("entries = %q, %d dropped, result %+v, want %q, 1 dropped", got,
			result.DroppedValues, result, want)
	}
}

// TestAContentAddressedChecksumOutsideThePlainCaseIsWithheld: a content-addressed gem's checksum
// is withheld and counted when a later spec of the same full name replaced the one an address
// named, when its CHECKSUMS line has a different sha256 from its addresses', and when the content
// address cap left one of its addresses unkept, which may have a different checksum or none.
func TestAContentAddressedChecksumOutsideThePlainCaseIsWithheld(t *testing.T) {
	address := func(name, address, checksum string) string {
		return "  " + name + " (1.16.0-x86_64-linux) " + address + " abi=3.4 " + checksum + "\n"
	}
	tail := "\nCHECKSUMS\n  bundler (4.1.2)\n"
	for name, testCase := range map[string]struct {
		data string
		want string
	}{
		"a spec replaced after its address": {gemSection("    nokogiri (1.16.0-x86_64-linux)") +
			"CONTENT ADDRESSES\n" + address("nokogiri", "12345678", nokoSum) +
			"\nGEM\n  remote: https://mirror.example.com/\n  specs:\n    nokogiri (1.16.0-x86_64-linux)\n\n" +
			"CONTENT ADDRESSES\n" + address("nokogiri", "12345678", otherSum) + tail,
			"nokogiri@1.16.0-x86_64-linux - remote mirror.example.com - -"},
		"a CHECKSUMS line that differs": {gemSection("    nokogiri (1.16.0-x86_64-linux)") +
			"CONTENT ADDRESSES\n" + address("nokogiri", "12345678", nokoSum) +
			"\nCHECKSUMS\n  nokogiri (1.16.0-x86_64-linux) " + otherSum + "\n",
			"nokogiri@1.16.0-x86_64-linux - remote rubygems.org - -"},
		"a CHECKSUMS line beside an address with none": {gemSection("    nokogiri (1.16.0-x86_64-linux)") +
			"CONTENT ADDRESSES\n  nokogiri (1.16.0-x86_64-linux) 12345678 abi=3.4\n" +
			"\nCHECKSUMS\n  nokogiri (1.16.0-x86_64-linux) " + nokoSum + "\n",
			"nokogiri@1.16.0-x86_64-linux - remote rubygems.org - -"},
	} {
		result := parseLockfile([]byte(testCase.data))
		if got := briefs(result); !reflect.DeepEqual(got, []string{testCase.want}) || result.DroppedValues != 1 {
			t.Errorf("%s: entries = %q, %d dropped, want %q, 1", name, got, result.DroppedValues, testCase.want)
		}
	}
	agree := gemSection("    nokogiri (1.16.0-x86_64-linux)") + "CONTENT ADDRESSES\n" +
		address("nokogiri", "12345678", nokoSum) + "\nCHECKSUMS\n  nokogiri (1.16.0-x86_64-linux) " + nokoSum + "\n"
	result := parseLockfile([]byte(agree))
	clean(t, result)
	if got := briefs(result); !reflect.DeepEqual(got,
		[]string{"nokogiri@1.16.0-x86_64-linux - remote rubygems.org 1 sha256=c3b0c"}) {
		t.Errorf("a CHECKSUMS line that agrees: entries = %q", got)
	}
	atTheCap := func(last string) string {
		var data strings.Builder
		data.WriteString(gemSection("    rack (3.1.0-x86_64-linux)", "    nokogiri (1.16.0-x86_64-linux)"))
		data.WriteString("CONTENT ADDRESSES\n  rack (3.1.0-x86_64-linux) a0000000 abi=3.4 " + rackSum + "\n")
		for index := range maxRecordsPerFile - 1 {
			data.WriteString("  nokogiri (1.16.0-x86_64-linux) " + strconv.FormatInt(int64(index)+0x10000000, 16) + "\n")
		}
		data.WriteString("  rack (3.1.0-x86_64-linux) " + last + tail)
		return data.String()
	}
	result = parseLockfile([]byte(atTheCap("deadbeef abi=3.3")))
	want := []string{"nokogiri@1.16.0-x86_64-linux - remote rubygems.org 0 -",
		"rack@3.1.0-x86_64-linux - remote rubygems.org - -"}
	if got := briefs(result); !reflect.DeepEqual(got, want) || !result.Truncated || result.DroppedValues != 1 {
		t.Errorf("an address past the cap: entries = %q, truncated %v, %d dropped, want %q, truncated, 1",
			got, result.Truncated, result.DroppedValues, want)
	}
	if result := parseLockfile([]byte(atTheCap("deadbeef abi=3.3 sha256=notvalid"))); !result.Malformed {
		t.Errorf("a checksum Bundler refuses past the cap: malformed %v, want malformed", result.Malformed)
	}
	// An address's checksum past the checksum cap may differ from the gem's CHECKSUMS line.
	fillers := make([]string, maxRecordsPerFile-1)
	for index := range fillers {
		fillers[index] = "a" + strconv.Itoa(index) + "=x"
	}
	pastTheCap := gemSection("    filler (1.0.0)", "    nokogiri (1.16.0-x86_64-linux)") +
		"CHECKSUMS\n  nokogiri (1.16.0-x86_64-linux) " + nokoSum + "\n  filler (1.0.0) " +
		strings.Join(fillers, ",") + "\n\nCONTENT ADDRESSES\n" + address("nokogiri", "12345678", otherSum)
	result = parseLockfile([]byte(pastTheCap))
	want = []string{"filler@1.0.0-ruby - remote rubygems.org 1 -",
		"nokogiri@1.16.0-x86_64-linux - remote rubygems.org - -"}
	if got := briefs(result); !reflect.DeepEqual(got, want) || !result.RecordCapReached || result.DroppedValues != 2 {
		t.Errorf("an address checksum past the cap: entries = %q, cap %v, %d dropped, want %q, cap, 2",
			got, result.RecordCapReached, result.DroppedValues, want)
	}
}

// gitSparse is a GIT section with a sparse_checkout line for each value, given after its remote.
func gitSparse(values ...string) string {
	var out strings.Builder
	out.WriteString("GIT\n  remote: https://github.com/rack/rack.git\n")
	for _, value := range values {
		out.WriteString("  sparse_checkout: " + value + "\n")
	}
	out.WriteString("  specs:\n    x (1.0)\n")
	return out.String()
}

// TestASecondSpecsLineBuildsAnotherSource: from_lock deletes the remote from the section's
// options, so a second specs line in one section builds a source from the remotes given after the
// first, none in Bundler's example, and both sources' specs are listed.
func TestASecondSpecsLineBuildsAnotherSource(t *testing.T) {
	for name, testCase := range map[string]struct {
		data string
		want []string
	}{
		"no remote after the first": {gemSection("    rake (13.2.1)", "  specs:", "    evil (9.9.9)"),
			[]string{"evil@9.9.9-ruby - - - - -", "rake@13.2.1-ruby - remote rubygems.org - -"}},
		"a remote after the first": {gemSection("    rake (13.2.1)", "  remote: https://gems.example.com/",
			"  specs:", "    evil (9.9.9)"), []string{"evil@9.9.9-ruby - remote gems.example.com - -",
			"rake@13.2.1-ruby - remote rubygems.org - -"}},
	} {
		result := parseLockfile([]byte(testCase.data))
		clean(t, result)
		if got := briefs(result); !reflect.DeepEqual(got, testCase.want) {
			t.Errorf("%s: entries = %q, want %q", name, got, testCase.want)
		}
	}
}

// TestAnUnkeptDeclarationLeavesAWorkspaceRelationshipEmpty: a DEPENDENCIES name past the name cap
// may be the gem a PATH gem declares, which would make it direct_root, so its relationship is
// empty rather than direct_workspace.
func TestAnUnkeptDeclarationLeavesAWorkspaceRelationshipEmpty(t *testing.T) {
	var data strings.Builder
	data.WriteString("PATH\n  remote: .\n  specs:\n    app (1.0.0)\n      rack\n\n")
	data.WriteString(gemSection("    rack (3.1.8)"))
	data.WriteString("DEPENDENCIES\n")
	for index := range maxRecordsPerFile {
		data.WriteString("  d" + strconv.Itoa(index) + "\n")
	}
	data.WriteString("  rack\n")
	result := parseLockfile([]byte(data.String()))
	for _, entry := range result.Entries {
		if entry.Name == "rack" && entry.Relationship != "" {
			t.Errorf("rack: relationship %q, want empty", entry.Relationship)
		}
	}
	if !result.Truncated || len(result.Entries) != 2 {
		t.Errorf("truncated %v, %d entries, want truncated with 2", result.Truncated, len(result.Entries))
	}
}

// TestAChecksumPastTheCapIsStillCompared: once the checksum cap is reached, the rest of a line is
// still read, so a sha256 after an algorithm past the cap that differs from the one kept makes the
// file malformed, as Bundler refuses it.
func TestAChecksumPastTheCapIsStillCompared(t *testing.T) {
	var data strings.Builder
	data.WriteString("GEM\n  remote: https://rubygems.org/\n  specs:\n    rack (1)\n")
	for index := range maxEntriesPerFile - 1 {
		data.WriteString("    g" + strconv.Itoa(index) + " (1)\n")
	}
	data.WriteString("CHECKSUMS\n  rack (1) " + rackSum + "\n  rack (1) a=1,b=1,c=1\n")
	for index := range maxEntriesPerFile - 1 {
		data.WriteString("  g" + strconv.Itoa(index) + " (1) a=1,b=1,c=1,d=1\n")
	}
	data.WriteString("  rack (1) d=1," + rakeSum + "\n")
	if result := parseLockfile([]byte(data.String())); !result.Malformed {
		t.Errorf("malformed %v, truncated %v, want malformed", result.Malformed, result.Truncated)
	}
}

// TestASharedContentAddressIsReadOnce: platform variants of one gem that share a content address
// share its checksums, as the address's full name has no platform, and a line of many algorithms
// for it is not read again for each variant, so the parse stays linear.
func TestASharedContentAddressIsReadOnce(t *testing.T) {
	const variants, algorithms = maxEntriesPerFile, maxRecordsPerFile - 1
	var out strings.Builder
	out.WriteString("GEM\n  remote: https://rubygems.org/\n  specs:\n")
	for index := range variants {
		out.WriteString("    g (1-x" + strconv.Itoa(index) + "-linux)\n")
	}
	out.WriteString("\nCONTENT ADDRESSES\n  g (1-x0-linux) deadbeef " + rackSum)
	for index := range algorithms {
		out.WriteString(",a" + strconv.Itoa(index) + "=x")
	}
	out.WriteString("\n")
	for index := 1; index < variants; index++ {
		out.WriteString("  g (1-x" + strconv.Itoa(index) + "-linux) deadbeef\n")
	}
	out.WriteString("\nCHECKSUMS\n\n")
	// The digests read are counted rather than the parse timed, so a slow runner does not decide
	// it. Reading the shared line again for each variant reads variants times algorithms digests.
	result := parseLockfile([]byte(out.String()))
	if len(result.Entries) != variants || result.Entries[0].Checksum != rackSum ||
		result.DroppedValues != variants {
		t.Fatalf("%d entries, first %+v, %d dropped", len(result.Entries), result.Entries[0],
			result.DroppedValues)
	}
	if result.digestReads > variants {
		t.Errorf("read %d digests for %d variants", result.digestReads, variants)
	}
}

// TestAnIPv6GemRemoteIsRead: a GEM remote with a plain IPv6 address in brackets, which
// Gem::URI's RFC3986 parser reads and normalize_uri accepts, is listed with its host withheld and
// counted, and the file's other sections are listed beside it.
func TestAnIPv6GemRemoteIsRead(t *testing.T) {
	result := parseLockfile([]byte("GEM\n  remote: https://[::1]:8443/\n  specs:\n    internal (1.0)\n\n" +
		"GEM\n  remote: https://rubygems.org/\n  specs:\n    rack (1.0)\n"))
	var got []string
	for _, entry := range result.Entries {
		got = append(got, entry.Name+" "+entry.Kind+" "+entry.Host)
	}
	want := []string{"internal remote ", "rack remote rubygems.org"}
	if result.Malformed || result.LayoutUnread || !reflect.DeepEqual(got, want) || result.Unchecked != 1 {
		t.Errorf("entries %q, unchecked %d, result %+v, want %q and one unchecked", got,
			result.Unchecked, result, want)
	}
}

// TestGemRemotesWithRFC3986PathAndUserCharactersAreRead: Gem::URI's RFC3986 parser reads every
// character of SEG in a path, including `@`, `:` and the sub-delimiters, and a `%HH` escape in user
// information, every character of HOST's reg-name in a host, such as `_`, and a query of any
// characters up to a `#` with no `%` before two characters that are not hexadecimal digits, with or
// without a path before it, so normalize_uri accepts these remotes. `%2Z` and a `%` before only the
// `/` normalize_suffix appends are accepted. Each is listed with its host withheld and counted, a
// credential is counted as dropped, and the file's other sections are listed beside it.
func TestGemRemotesWithRFC3986PathAndUserCharactersAreRead(t *testing.T) {
	for remote, wantDropped := range map[string]int{
		"https://gems.example/team@ruby/":             0,
		"https://gems.example/a:b;c=d,e!$&'()*+~/":    0,
		"https://build:p%40ss@gems.example/":          1,
		"https://to%6Ben!$&'()*+,;=:x@gems.example/":  1,
		"https://build:s3cr%2Ft@gems.example:8443/a/": 1,
		"https://gems.example.com/?token=x":           0,
		"https://gems.example/team/?channel=stable":   0,
		"https://gems.example/?a b":                   0,
		"https://gems.example/?%2Z":                   0,
		"https://gems_internal.example/":              0,
		"https://a~!$&'()*+,;=%41.example:8443/":      0,
		"https://build@gems_internal.example/":        1,
		"https://gems.example/?100%":                  0,
		"https://gems.example?channel=stable":         0,
	} {
		result := parseLockfile([]byte("GEM\n  remote: " + remote + "\n  specs:\n    internal (1.0)\n\n" +
			"GEM\n  remote: https://rubygems.org/\n  specs:\n    rack (1.0)\n"))
		var got []string
		for _, entry := range result.Entries {
			got = append(got, entry.Name+" "+entry.Kind+" "+entry.Host)
		}
		want := []string{"internal remote ", "rack remote rubygems.org"}
		if result.Malformed || result.LayoutUnread || !reflect.DeepEqual(got, want) ||
			result.Unchecked != 1 || result.DroppedValues != wantDropped {
			t.Errorf("%s: entries %q, unchecked %d, dropped %d, want %q, 1 unchecked, %d dropped",
				remote, got, result.Unchecked, result.DroppedValues, want, wantDropped)
		}
	}
}

// TestIPv6LiteralsAsGemURIReadsThem: the bracketed hosts Gem::URI::RFC3986_Parser::HOST at
// RubyGems 4.1.2 matches as an IPv6address, checked against that expression in Ruby.
func TestIPv6LiteralsAsGemURIReadsThem(t *testing.T) {
	for host, want := range map[string]bool{
		"[::1]": true, "[::]": true, "[1::]": true, "[FE80::1]": true,
		"[2001:db8::8a2e:370:7334]": true, "[1:2:3:4:5:6:7:8]": true, "[::ffff:192.0.2.1]": true,
		"[1:2:3:4:5:6:1.2.3.4]": true, "[1::2:3:4:5:6:7]": true, "[1:2:3:4:5:6:7::]": true,
		"[::1:2:3:4:5:6:7]": true, "[1:2:3:4:5::1.2.3.4]": true, "[::1.2.3.4]": true,
		"[0000:0:0:0:0:0:0:1]": true, "[1:2::3:4:5:6]": true, "[1::2:3:4:5:6]": true,
		"[1:2:3:4:5:6::]": true, "[1:2:3:4::5:6:7]": true,
		"[::1:2:3:4:5:6]": false, "[1::2::3]": false, "[12345::]": false, "[:::1]": false,
		"[::1%25en0]": false, "[1.2.3.4]": false, "[v1.x]": false, "[::ffff:192.0.2.01]": false,
		"[::ffff:256.0.0.1]": false, "[1:2:3:4:5:6:7:8:9]": false, "[1:2:3:4:5:6:7]": false,
		"[g::1]": false, "[]": false, "[1:2:3:4:5:6:7::8]": false,
	} {
		if got := ipv6Literal(host); got != want {
			t.Errorf("%s: %v, want %v", host, got, want)
		}
	}
}
