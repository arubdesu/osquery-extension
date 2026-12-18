package ruby_packages

import (
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"testing"

	"github.com/macadmins/osquery-extension/pkg/testutil"
)

// generated is a gem specification as Gem::Specification#to_ruby writes it, with the stub lines
// given and Ruby code below them.
func generated(stubLines string) string {
	return "# -*- encoding: utf-8 -*-\n" + stubLines +
		"\nGem::Specification.new do |s|\n  s.name = \"other\".freeze\nend\n"
}

// TestReadStub: each case is read as StubSpecification#data reads it at RubyGems 4.1.2.
func TestReadStub(t *testing.T) {
	for name, testCase := range map[string]struct {
		data    string
		want    stubLine
		outcome stubOutcome
	}{
		"a gem": {generated("# stub: rack 3.0.8 ruby lib\n"),
			stubLine{name: "rack", version: "3.0.8", suffix: "ruby", hasVersion: true, hasSuffix: true}, stubRead},
		"extensions": {generated("# stub: nokogiri 1.16.0 arm64-darwin lib\n# stub: ext/nokogiri/extconf.rb\n"),
			stubLine{name: "nokogiri", version: "1.16.0", suffix: "arm64-darwin", hasVersion: true,
				hasSuffix: true, extensions: true}, stubRead},
		"an empty extensions line": {generated("# stub: a 1.0 ruby lib\n# stub: \x00\n"),
			stubLine{name: "a", version: "1.0", suffix: "ruby", hasVersion: true, hasSuffix: true}, stubRead},
		"content addressed": {generated("# stub: a 1.0 deadbeef lib\n# stub-target: platform=arm64-darwin\n"),
			stubLine{name: "a", version: "1.0", suffix: "deadbeef", hasVersion: true, hasSuffix: true,
				target: "arm64-darwin", hasTarget: true}, stubRead},
		"the last platform key, with no value": {generated("# stub: a 1.0 java lib\n# stub-target: platform=x,platform\n"),
			stubLine{name: "a", version: "1.0", suffix: "java", hasVersion: true, hasSuffix: true}, stubRead},
		"Windows line endings": {"# -*- encoding: utf-8 -*-\r\n# stub: a 1.0 ruby lib\r\n\r\n",
			stubLine{name: "a", version: "1.0", suffix: "ruby", hasVersion: true, hasSuffix: true}, stubRead},
		"any first line": {"Gem::Specification.new\n# stub: a 1.0 ruby lib\n\n",
			stubLine{name: "a", version: "1.0", suffix: "ruby", hasVersion: true, hasSuffix: true}, stubRead},
		"only a name": {generated("# stub: a\n"), stubLine{name: "a"}, stubRead},
		// String#split(" ", 4) of only whitespace is [""].
		"blank fields":                        {generated("# stub:    \n"), stubLine{}, stubRead},
		"no stub line":                        {"# -*- encoding: utf-8 -*-\nGem::Specification.new do |s|\nend\n", stubLine{}, stubMissing},
		"a stub line on line one":             {"# stub: a 1.0 ruby lib\n\n\n", stubLine{}, stubMissing},
		"an indented stub line":               {generated(" # stub: a 1.0 ruby lib\n"), stubLine{}, stubMissing},
		"the end after the stub":              {"# -*- encoding: utf-8 -*-\n# stub: a 1.0 ruby lib\n", stubLine{}, stubMissing},
		"the end after extensions":            {"# -*- encoding: utf-8 -*-\n# stub: a 1.0 ruby lib\n# stub: x\n", stubLine{}, stubMissing},
		"an empty file":                       {"", stubLine{}, stubMissing},
		"no name":                             {generated("# stub: \n"), stubLine{}, stubMalformed},
		"not UTF-8 in a field":                {generated("# stub: a\xff 1.0 ruby lib\n"), stubLine{}, stubMalformed},
		"not UTF-8 starting the fourth field": {generated("# stub: a 1.0 ruby \xff\n"), stubLine{}, stubMalformed},
		"not UTF-8 later in the fourth field": {generated("# stub: a 1.0 ruby l\xff\n"), stubLine{}, stubMalformed},
		"not UTF-8 after lib":                 {generated("# stub: native 1 ruby lib\xff\n"), stubLine{}, stubMalformed},
		"not UTF-8 after a NUL":               {generated("# stub: a 1.0 ruby lib\x00\xfe\n"), stubLine{}, stubMalformed},
		"not UTF-8 in extensions":             {generated("# stub: a 1.0 ruby lib\n# stub: \xff\n"), stubLine{}, stubMalformed},
		"not UTF-8 in the target":             {generated("# stub: a 1.0 ruby lib\n# stub-target: platform=\xff\n"), stubLine{}, stubMalformed},
	} {
		got, outcome := readStub([]byte(testCase.data))
		if outcome != testCase.outcome || (outcome == stubRead && !reflect.DeepEqual(got, testCase.want)) {
			t.Errorf("%s: %+v %d, want %+v %d", name, got, outcome, testCase.want, testCase.outcome)
		}
	}
}

// TestAwkSplit: String#split(" ", 4), checked against Ruby 3.4.5.
func TestAwkSplit(t *testing.T) {
	for text, want := range map[string][]string{
		"":                    {},
		"   ":                 {""},
		"a":                   {"a"},
		"a b ":                {"a", "b", ""},
		" \t a  b\vc\fd\re f": {"a", "b", "c", "d\re f"},
		"a b c d ":            {"a", "b", "c", "d "},
		"a\x00b c":            {"a\x00b", "c"},
		"a b":                 {"a b"},
	} {
		got, valid := awkSplit(text, 4)
		if !valid || len(got) != len(want) || (len(want) > 0 && !reflect.DeepEqual(got, want)) {
			t.Errorf("%q: %q %v, want %q", text, got, valid, want)
		}
	}
}

// TestInstalledEntry: a stub's values are reported only in the form RubyGems writes them.
func TestInstalledEntry(t *testing.T) {
	stub := func(fields ...string) stubLine {
		line := stubLine{name: fields[0]}
		if len(fields) > 1 {
			line.version, line.hasVersion = fields[1], true
		}
		if len(fields) > 2 {
			line.suffix, line.hasSuffix = fields[2], true
		}
		return line
	}
	targeted := stub("a", "1.0", "deadbeef")
	targeted.target, targeted.hasTarget = "arm64-darwin", true
	escaping := stub("a", "1.0", "/../../../outside")
	escaping.target, escaping.hasTarget = "arm64-darwin", true
	for name, testCase := range map[string]struct {
		stub               stubLine
		platform, fullName string
		dropped            bool
	}{
		"ruby":                      {stub("rack", "3.0.8", "ruby"), "ruby", "rack-3.0.8", false},
		"no platform":               {stub("rack", "3.0.8"), "ruby", "rack-3.0.8", false},
		"a platform":                {stub("a", "1.0", "x86_64-linux-gnu"), "x86_64-linux-gnu", "a-1.0-x86_64-linux-gnu", false},
		"content addressed":         {targeted, "arm64-darwin", "a-1.0-deadbeef", false},
		"a target with no address":  {escaping, "", "", true},
		"no version":                {stub("a"), "", "", true},
		"a refused version":         {stub("a", "1..0", "ruby"), "", "", true},
		"a version not as written":  {stub("a", "1.0-rc1", "ruby"), "", "", true},
		"an empty name":             {stub("", "1.0", "ruby"), "", "", true},
		"the current platform":      {stub("a", "1.0", "current"), "", "", true},
		"a platform not as written": {stub("a", "1.0", "i686-linux"), "", "", true},
		"an empty platform":         {stub("a", "1.0", ""), "", "", true},
	} {
		entry, fullName, dropped := installedEntry(testCase.stub)
		if dropped != testCase.dropped || (!dropped && (entry.Platform != testCase.platform ||
			fullName != testCase.fullName || !entry.Installed)) {
			t.Errorf("%s: %+v %q %v", name, entry, fullName, dropped)
		}
	}
}

// TestParseBundleConfig: BUNDLE_PATH is read from the form Bundler writes, and any other form
// leaves the file unread.
func TestParseBundleConfig(t *testing.T) {
	for name, testCase := range map[string]struct {
		data, path string
		unread     bool
	}{
		"plain":                             {"---\nBUNDLE_PATH: vendor/gems\n", "vendor/gems", false},
		"double quoted":                     {"---\nBUNDLE_JOBS: \"4\"\nBUNDLE_PATH: \"vendor/gems\"\n", "vendor/gems", false},
		"single quoted":                     {"BUNDLE_PATH: 'vendor/gems'\n", "vendor/gems", false},
		"credentials kept out":              {"---\nBUNDLE_GEMS__EXAMPLE__COM: \"user:token\"\nBUNDLE_PATH: \".gems\"\n", ".gems", false},
		"comments":                          {"---\n# local\nBUNDLE_PATH: \"g\"\n\n", "g", false},
		"none":                              {"---\nBUNDLE_DEPLOYMENT: \"true\"\n", "", false},
		"the last wins":                     {"BUNDLE_PATH: a\nBUNDLE_PATH: b\n", "b", false},
		"an escape":                         {"BUNDLE_PATH: \"a\\tb\"\n", "", true},
		"a null":                            {"BUNDLE_PATH: ~\n", "", true},
		"an integer":                        {"BUNDLE_PATH: 12\n", "", true},
		"empty":                             {"BUNDLE_PATH: \"\"\n", "", true},
		"a block scalar":                    {"BUNDLE_PATH: |\n  vendor\n", "", true},
		"a nested mapping":                  {"BUNDLE_PATH:\n  a: b\n", "", true},
		"Windows line endings":              {"---\r\nBUNDLE_PATH: g\r\n", "g", false},
		"a space inside":                    {"---\nBUNDLE_WITHOUT: development test\nBUNDLE_PATH: vendor/my gems\n", "vendor/my gems", false},
		"a tab after the colon":             {"BUNDLE_PATH:\tvendor/bundle\n", "vendor/bundle", false},
		"two spaces":                        {"BUNDLE_PATH:  vendor/bundle\n", "vendor/bundle", false},
		"every setting unset":               {"--- {}\n", "", false},
		"settings after {}":                 {"--- {}\nBUNDLE_PATH: g\n", "", true},
		"escaped backslashes":               {"BUNDLE_PATH: \"C:\\\\gems\\\\x\"\n", `C:\gems\x`, false},
		"an escaped quote":                  {"BUNDLE_PATH: \"a\\\"b\"\n", `a"b`, false},
		"a plain integer key":               {"BUNDLE_JOBS: 4\nBUNDLE_PATH: g\n", "g", false},
		"trailing space":                    {"BUNDLE_PATH: g \n", "", true},
		"a plain colon":                     {"BUNDLE_PATH: a:b\n", "a:b", false},
		"a comment after":                   {"BUNDLE_PATH: g # local\n", "", true},
		"a date":                            {"BUNDLE_PATH: 2024-01-01\n", "", true},
		"a date and time":                   {"BUNDLE_PATH: 2024-01-01 10:00:00\n", "", true},
		"a date and a zone":                 {"BUNDLE_PATH: 2024-01-01-05:00\n", "", true},
		"a date and Z":                      {"BUNDLE_PATH: 2024-01-01Z\n", "", true},
		"a date-prefixed name":              {"BUNDLE_PATH: 2026-12-18-gems\n", "2026-12-18-gems", false},
		"a date-prefixed path":              {"BUNDLE_PATH: 2026-12-18_gems/x\n", "2026-12-18_gems/x", false},
		"a quoted false":                    {"BUNDLE_PATH: \"false\"\n", "", false},
		"false then a path":                 {"BUNDLE_PATH: 'false'\nBUNDLE_PATH: g\n", "g", false},
		"an anchor":                         {"BUNDLE_PATH: &a g\n", "", true},
		"a date, T and an hour":             {"BUNDLE_PATH: 2024-01-01T12-build/gems\n", "2024-01-01T12-build/gems", false},
		"a date, T and a time":              {"BUNDLE_PATH: 2024-01-01T12:00:00\n", "", true},
		"a date, a space and a name":        {"BUNDLE_PATH: 2024-01-01 build\n", "2024-01-01 build", false},
		"a date, a space and a zone":        {"BUNDLE_PATH: 2024-01-01 UTC\n", "", true},
		"an escaped tab elsewhere":          {"---\nBUNDLE_BUILD__X: \"--a\\tb\\x01\"\nBUNDLE_PATH: gems\n", "gems", false},
		"an unknown escape elsewhere":       {"BUNDLE_BUILD__X: \"a\\qb\"\nBUNDLE_PATH: gems\n", "", true},
		"a block scalar elsewhere":          {"---\nBUNDLE_BUILD__X: |-\n  --a\n\n  --b\nBUNDLE_PATH: gems\n", "gems", false},
		"a kept block scalar":               {"---\nBUNDLE_BUILD__X: |+\n  a\n\n\nBUNDLE_PATH: gems\n...\n", "gems", false},
		"an indented block scalar":          {"BUNDLE_BUILD__X: |2\n   a\n  b\nBUNDLE_PATH: gems\n", "gems", false},
		"a block scalar line indented once": {"BUNDLE_BUILD__X: |\n x\nBUNDLE_PATH: gems\n", "", true},
		"a block scalar path":               {"BUNDLE_BUILD__X: |\n  x\nBUNDLE_PATH: |-\n  gems\n", "", true},
		"lines after a document end":        {"BUNDLE_PATH: a\n...\nBUNDLE_PATH: b\n", "a", false},
		"invalid UTF-8":                     {"---\nBUNDLE_PATH: vendor/\xff\n", "", true},
		"a date and a one-digit offset":     {"BUNDLE_PATH: 2026-12-18-2/gems\n", "2026-12-18-2/gems", false},
		"a date and a compact offset":       {"BUNDLE_PATH: 2024-01-01+0500\n", "", true},
		"a date and an offset with seconds": {"BUNDLE_PATH: 2024-01-01-05:00:30\n", "", true},
		"a mirror key with a plus":          {"---\nBUNDLE_MIRROR__HTTPS://GEMS__EXAMPLE__ORG/TEAM+PROD/: \"https://mirror.example.org/\"\nBUNDLE_PATH: vendor/gems\n", "vendor/gems", false},
		"a key starting with a plus":        {"+X: a\nBUNDLE_PATH: g\n", "", true},
	} {
		path, unread := parseBundleConfig([]byte(testCase.data))
		if path != testCase.path || unread != testCase.unread {
			t.Errorf("%s: %q %v, want %q %v", name, path, unread, testCase.path, testCase.unread)
		}
	}
}

// TestBundlePathIn: a BUNDLE_PATH is resolved against the project root and read only inside it.
func TestBundlePathIn(t *testing.T) {
	root := testutil.AbsPath("work", "web")
	cases := map[string]string{
		"vendor/gems":                         "vendor/gems",
		".":                                   ".",
		"vendor/../gems":                      "gems",
		testutil.AbsPath("work", "web", "g"):  "g",
		"../shared":                           "",
		"~/gems":                              "",
		testutil.AbsPath("work", "elsewhere"): "",
	}
	if runtime.GOOS == "windows" {
		// Rooted at the current drive, or relative to a drive's own directory, neither of which
		// expand_path resolves against the project root.
		cases[`\gems`], cases["/gems"], cases["C:gems"] = "", "", ""
	}
	for value, want := range cases {
		rel, inside := bundlePathIn(root, value)
		if (want == "") == inside || (inside && rel != filepath.FromSlash(want)) {
			t.Errorf("%q: %q %v, want %q", value, rel, inside, want)
		}
	}
}

// TestParseBundleConfigBoundsMemory: a .bundle/config at the size cap of blank lines allocates at
// most twice its size.
func TestParseBundleConfigBoundsMemory(t *testing.T) {
	if raceEnabled {
		t.Skip("the race detector inflates allocation, so the run without it checks this")
	}
	data := []byte(strings.Repeat("\n", maxLockfileSize))
	runtime.GC()
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	parseBundleConfig(data)
	runtime.ReadMemStats(&after)
	if allocated := after.TotalAlloc - before.TotalAlloc; allocated > 2*maxLockfileSize {
		t.Errorf("allocated %d bytes for %d", allocated, len(data))
	}
}
