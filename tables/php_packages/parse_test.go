package php_packages

import (
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strconv"
	"strings"
	"testing"
)

// TestPHPJSONValidity: json_decode refuses invalid UTF-8, an unpaired surrogate escape and 512 or
// more nested arrays and objects, all of which Go's json.Valid accepts or does not check.
func TestPHPJSONValidity(t *testing.T) {
	for document, want := range map[string]bool{
		`{"a":"b"}`:        true,
		`{"a":"😀"}`:        true,
		`{"a":"é"}`:        true,
		`{"a":"\ud83d"}`:   false,
		`{"a":"\ude00"}`:   false,
		`{"a":"\ud83dA"}`:  false,
		"{\"a\":\"\xff\"}": false,
		"\xef\xbb\xbf{}":   false,
		``:                 false,
		strings.Repeat("[", 511) + strings.Repeat("]", 511): true,
		strings.Repeat("[", 512) + strings.Repeat("]", 512): false,
		`{"a":"\\ud83d"}`: true,
	} {
		if got := phpJSONValid([]byte(document)); got != want {
			t.Errorf("phpJSONValid(%.40q) = %v, want %v", document, got, want)
		}
	}
}

// TestOrderedMembersPastTheLimit: a kept key repeated after the limit is reached takes its last
// value, as json_decode keeps the last of a repeated key.
func TestOrderedMembersPastTheLimit(t *testing.T) {
	members, exceeded, ok := orderedMembers([]byte(`{"a":1,"b":2,"c":3,"a":4}`), 2)
	want := []member{{"a", []byte("4")}, {"b", []byte("2")}}
	if !ok || !exceeded || !reflect.DeepEqual(members, want) {
		t.Errorf("orderedMembers = %q, %v, %v, want %q, true, true", members, exceeded, ok, want)
	}
}

// TestACutDevNameListWithholdsProd: past the limit of dev-package-names read, a package the names
// read do not match is not reported as prod, and is counted. A matched one is still dev.
func TestACutDevNameListWithholdsProd(t *testing.T) {
	names := make([]string, 0, maxEntriesPerFile+2)
	names = append(names, `"b/b"`)
	for index := 0; index < maxEntriesPerFile; index++ {
		names = append(names, strconv.Quote("p/"+strconv.Itoa(index)))
	}
	names = append(names, `"a/a"`)
	data := `{"packages":[{"name":"a/a","version":"1.0.0"},{"name":"b/b","version":"1.0.0"}],` +
		`"dev-package-names":[` + strings.Join(names, ",") + `]}`
	result := parseInstalled([]byte(data), installedDefaultFile)
	if len(result.Entries) != 2 || result.Entries[0].DependencyType != "" ||
		result.Entries[1].DependencyType != dependencyDev || result.DroppedValues != 1 {
		t.Errorf("result = %+v", result)
	}
}

// TestAnEmptyDistIsNoDist: Package::setDistType stores an empty type as null, so the source
// decides, and an empty URL is not modeled.
func TestAnEmptyDistIsNoDist(t *testing.T) {
	source := `"source":{"type":"git","url":"https://github.com/a/b.git","reference":"` + strings.Repeat("a", 40) + `"}`
	for name, testCase := range map[string]struct {
		entry, kind, host string
		dropped           int
	}{
		"an empty dist":       {`{"name":"a/b","version":"1.0.0",` + source + `,"dist":{"type":"","url":""}}`, kindGit, "github.com", 0},
		"an empty dist url":   {`{"name":"a/b","version":"1.0.0",` + source + `,"dist":{"type":"zip","url":""}}`, "", "", 1},
		"an empty source url": {`{"name":"a/b","version":"1.0.0","source":{"type":"git","url":"","reference":"x"}}`, "", "", 2},
		"an empty dist alone": {`{"name":"a/b","version":"1.0.0","dist":{"type":"","url":"x"}}`, "", "", 0},
	} {
		got := parseLock([]byte(`{"packages":[` + testCase.entry + `]}`))
		if len(got.Entries) != 1 || got.Entries[0].Kind != testCase.kind ||
			got.Entries[0].Host != testCase.host || got.DroppedValues != testCase.dropped {
			t.Errorf("%s: %+v", name, got)
		}
	}
}

// TestAnInstallFromSourceReportsTheSource: an install record's installation-source decides the
// location, and a lock file's entry keeps the dist.
func TestAnInstallFromSourceReportsTheSource(t *testing.T) {
	location := `"source":{"type":"git","url":"https://git.corp.example.com/a/b.git","reference":"` + refA + `"},` +
		`"dist":{"type":"zip","url":"https://dist.example.com/a.zip"}`
	for name, testCase := range map[string]struct {
		from, kind, host string
		dropped          int
	}{
		"source": {`"source"`, kindGit, "git.corp.example.com", 0},
		"dist":   {`"dist"`, kindRemote, "dist.example.com", 0},
		"absent": {`null`, kindRemote, "dist.example.com", 0},
		"other":  {`"path"`, "", "", 1},
	} {
		entry := `{"name":"a/b","version":"1.0.0","installation-source":` + testCase.from + `,` + location + `}`
		if name == "dist" {
			untyped := `{"name":"a/b","version":"1.0.0","installation-source":"dist",` +
				`"dist":{"type":"","url":"https://dist.example.com/a.zip"}}`
			got := parseInstalled([]byte(`{"packages":[`+untyped+`]}`), installedDefaultFile)
			if len(got.Entries) != 1 || got.Entries[0].Kind != "" || got.DroppedValues != 1 {
				t.Errorf("dist with an empty type: %+v", got)
			}
		}
		got := parseInstalled([]byte(`{"packages":[`+entry+`]}`), installedDefaultFile)
		if len(got.Entries) != 1 || got.Entries[0].Kind != testCase.kind ||
			got.Entries[0].Host != testCase.host || got.DroppedValues != testCase.dropped {
			t.Errorf("%s: %+v", name, got)
		}
		locked := parseLock([]byte(`{"packages":[` + entry + `]}`))
		if len(locked.Entries) != 1 || locked.Entries[0].Host != "dist.example.com" {
			t.Errorf("%s in a lock file: %+v", name, locked)
		}
	}
}

// TestGlobMatch: a pattern matches the whole name, ASCII case ignored, with `*` as any run.
func TestGlobMatch(t *testing.T) {
	for _, testCase := range []struct {
		pattern, name string
		want          bool
	}{
		{"composer/installers", "composer/installers", true},
		{"composer/installers", "composer/installers-x", false},
		{"composer/*", "composer/installers", true},
		{"*", "a/b", true},
		{"*/*-plugin", "corp/build-plugin", true},
		{"*/*-plugin", "corp/build-plugins", false},
		{"a*b*c", "abbc", true},
		{"a*b*c", "acb", false},
		{"COMPOSER/*", "composer/x", true},
		{"composer.installers", "composerXinstallers", false},
	} {
		if got := globMatch(testCase.pattern, testCase.name); got != testCase.want {
			t.Errorf("globMatch(%q, %q) = %v", testCase.pattern, testCase.name, got)
		}
	}
}

// TestReadSettings: the two values are read with exact keys, and a form outside the schema is
// unknown.
func TestReadSettings(t *testing.T) {
	stopping := settingsLayer{vendor: vendorLayer{state: layerUnknown}, allow: allowLayer{state: layerUnknown},
		lock: lockLayer{state: layerUnknown}, prefer: preferLayer{state: layerUnknown}, opaque: true}
	stoppingVendorUnset := stopping
	stoppingVendorUnset.vendor = vendorLayer{}
	for document, want := range map[string]settingsLayer{
		`{}`:                                      {},
		`{"config":{}}`:                           {},
		`{"config":[]}`:                           {},
		`{"config":null}`:                         {},
		`{"Config":{"vendor-dir":"x"}}`:           {},
		`{"config":{"Vendor-Dir":"x"}}`:           stoppingVendorUnset,
		`{"config":{"vendor-dir":"x"}}`:           {vendor: vendorLayer{state: layerSet, value: "x"}},
		`{"config":{"vendor-dir":5}}`:             stopping,
		`{"config":{"vendor-dir":null}}`:          stopping,
		`{"config":{"allow-plugins":true}}`:       {allow: allowLayer{state: layerSet, isBoolean: true, boolean: true}},
		`{"config":{"allow-plugins":[]}}`:         {allow: allowLayer{state: layerSet}},
		`{"config":{"allow-plugins":{"0":true}}}`: {allow: allowLayer{state: layerUnknown, integerKey: true}},
		`{"config":{"allow-plugins":{"-9223372036854775808":true}}}`: {allow: allowLayer{state: layerUnknown, integerKey: true}},
		`{"config":{"allow-plugins":{"9223372036854775808":false,"acme/*":true}}}`: {allow: allowLayer{
			state: layerSet, rules: []allowRule{{"9223372036854775808", false}, {"acme/*", true}}}},
		`{"config":{"preferred-install":{"9223372036854775808":"dist"}}}`: {prefer: preferLayer{
			state: layerSet, value: "dist", patterns: true}},
		`{"config":{"preferred-install":{"9223372036854775807":"dist"}}}`: stoppingVendorUnset,
		`{"config":{"allow-plugins":{"a/b":1}}}`:                          {allow: allowLayer{state: layerUnknown}},
		`{"\u0000x":1,"config":{"allow-plugins":true}}`:                   {allow: allowLayer{state: layerSet, isBoolean: true, boolean: true}},
		`{"config":{"allow-plugins":{"a/b":true,"c/*":false,"a/b":false}}}`: {allow: allowLayer{
			state: layerSet, rules: []allowRule{{"a/b", false}, {"c/*", false}}}},
		`{"config":"x"}`:                  {},
		`{"config":1}`:                    {},
		`{"config":true}`:                 {},
		`{"config":false}`:                {},
		`{"config":"0"}`:                  {},
		`{"config":[{"vendor-dir":"x"}]}`: stoppingVendorUnset,
	} {
		if got := readSettings([]byte(document), false); !reflect.DeepEqual(got, want) {
			t.Errorf("readSettings(%s) = %+v, want %+v", document, got, want)
		}
	}
	for _, list := range []string{`[]`, `[{"config":{"lock":false}}]`} {
		if got := readSettings([]byte(list), false); !reflect.DeepEqual(got, settingsLayer{}) {
			t.Errorf("a config.json list %s is %+v, want no settings", list, got)
		}
		if got := readSettings([]byte(list), true); !got.unparsed {
			t.Errorf("a composer.json list %s is %+v, want unparsed", list, got)
		}
	}
	refused := settingsLayer{allow: allowLayer{state: layerUnknown}, lock: lockLayer{state: layerUnknown},
		prefer: preferLayer{state: layerUnknown}, refused: true}
	refusedWithVendor := refused
	refusedWithVendor.vendor = vendorLayer{state: layerSet, value: "deps"}
	for document, want := range map[string]settingsLayer{
		`{}`:                              {},
		`{"config":{}}`:                   {},
		`{"config":null}`:                 refused,
		`{"config":[]}`:                   refused,
		`{"config":{"allow-plugins":[]}}`: refused,
		`{"config":{"vendor-dir":"deps","lock":1}}`:                                                          refusedWithVendor,
		`{"config":{"allow-plugins":{"0":true}}}`:                                                            refused,
		`{"config":{"0":"x","allow-plugins":true}}`:                                                          refused,
		`{"config":{"unknown-key":1,"allow-plugins":true}}`:                                                  {allow: allowLayer{state: layerSet, isBoolean: true, boolean: true}},
		`{"config":{"fxp-asset":{"enabled":false,"0":"x"},"allow-plugins":true}}`:                            {allow: allowLayer{state: layerSet, isBoolean: true, boolean: true}},
		`{"config":{"cache-dir:":"{$cache-dir}","":null,"00":1,"-0":1,"Vendor-Dir":5,"allow-plugins":true}}`: {allow: allowLayer{state: layerSet, isBoolean: true, boolean: true}},
		`{"config":{"9223372036854775808":1,"allow-plugins":true}}`:                                          {allow: allowLayer{state: layerSet, isBoolean: true, boolean: true}},
		`{"config":{"9223372036854775807":1,"allow-plugins":true}}`:                                          refused,
		`{"config":{"allow-plugins":true,"generate-salts":true,"-1":1}}`:                                     refused,
		`{"config":{"generate-salts":true,"allow-plugins":true,"lock":1}}`:                                   refused,
		`{"config":{"bin-dir":"{$bin-dir}","allow-plugins":true}}`:                                           refused,
		`{"config":{"cafile":"/etc/ssl/missing.pem","allow-plugins":true}}`:                                  refused,
		`{"config":{"cache-files-maxsize":"x","allow-plugins":true}}`:                                        refused,
		`{"config":{"cafile":"/etc/ssl/missing.pem","cafile":"","allow-plugins":true}}`:                      {allow: allowLayer{state: layerSet, isBoolean: true, boolean: true}},
		`{"config":{"home":null,"allow-plugins":true}}`:                                                      refused,
		`{"config":{"cache-files-maxsize":-1,"allow-plugins":true}}`:                                         refused,
		`{"config":{"cache-files-maxsize":-1.0,"allow-plugins":true}}`:                                       refused,
		`{"config":{"cache-files-maxsize":1.0,"allow-plugins":true}}`:                                        refused,
		`{"config":{"cache-files-maxsize":1e14,"allow-plugins":true}}`:                                       refused,
		`{"config":{"cache-files-ttl":0,"cache-files-maxsize":1e14,"allow-plugins":true}}`:                   {allow: allowLayer{state: layerSet, isBoolean: true, boolean: true}},
		`{"config":{"cache-files-ttl":0,"cache-files-maxsize":"-1","allow-plugins":true}}`:                   {allow: allowLayer{state: layerSet, isBoolean: true, boolean: true}},
		`{"config":{"cache-files-maxsize":-1,"cache-files-ttl":-5,"allow-plugins":true}}`:                    {allow: allowLayer{state: layerSet, isBoolean: true, boolean: true}},
		`{"config":{"cache-files-ttl":1,"cache-files-maxsize":"-1","allow-plugins":true}}`:                   refused,
		`{"config":{"cache-files-ttl":0.0,"cache-files-maxsize":"-1","allow-plugins":true}}`:                 {allow: allowLayer{state: layerSet, isBoolean: true, boolean: true}},
		`{"config":{"cache-files-ttl":1.0,"cache-files-maxsize":"-1","allow-plugins":true}}`:                 refused,
		`{"config":{"home":null,"home":1,"allow-plugins":true}}`:                                             {allow: allowLayer{state: layerSet, isBoolean: true, boolean: true}},
		`{"config":{"home":"/srv/composer","cafile":"","allow-plugins":true}}`:                               {allow: allowLayer{state: layerSet, isBoolean: true, boolean: true}},
		`{"config":{"bearer":{"0":"x"},"allow-plugins":true}}`:                                               refused,
		`{"config":{"http-basic":{"corp.example.com":{},"-1":{}},"allow-plugins":true}}`:                     refused,
		`{"config":{"custom-headers":{"0":null,"0":["X-A: b"]},"allow-plugins":true}}`:                       refused,
		`{"config":{"github-oauth":{"00":"x","-0":"x"},"allow-plugins":true}}`:                               {allow: allowLayer{state: layerSet, isBoolean: true, boolean: true}},
		`{"config":{"bearer":{"0":"x"},"bearer":{},"allow-plugins":true}}`:                                   {allow: allowLayer{state: layerSet, isBoolean: true, boolean: true}},
		`{"config":{"allow-plugins":{}}}`:                                                                    {allow: allowLayer{state: layerSet}},
		`{"config":{"allow-plugins":true}}`:                                                                  {allow: allowLayer{state: layerSet, isBoolean: true, boolean: true}},
		`{"\u0000x":1,"config":{"allow-plugins":true}}`:                                                      refused,
		`{"extra":{"n":1e400},"config":{"allow-plugins":true}}`:                                              refused,
		`{"extra":{"n":[-1E+400]},"config":{"allow-plugins":true}}`:                                          refused,
		`{"extra":{"n":1e308,"m":"1e400"},"config":{"allow-plugins":true}}`:                                  {allow: allowLayer{state: layerSet, isBoolean: true, boolean: true}},
		`{"extra":{"n":1e-400},"config":{"allow-plugins":true}}`:                                             {allow: allowLayer{state: layerSet, isBoolean: true, boolean: true}},
		`{"extra":{"n":1e400},"extra":{},"config":{"allow-plugins":true}}`:                                   {allow: allowLayer{state: layerSet, isBoolean: true, boolean: true}},
		`{"extra":{"n":1e400,"n":1},"config":{"allow-plugins":true}}`:                                        {allow: allowLayer{state: layerSet, isBoolean: true, boolean: true}},
		`{"extra":{},"extra":{"a":[1,{"n":1e400}]},"config":{"allow-plugins":true}}`:                         refused,
		`{"extra":{"a":[{"\u0000" : 1}]},"config":{"allow-plugins":true}}`:                                   refused,
		`{"x\u0000":1,"y":"\u0000","config":{"allow-plugins":true}}`:                                         {allow: allowLayer{state: layerSet, isBoolean: true, boolean: true}},
	} {
		if got := readSettings([]byte(document), true); !reflect.DeepEqual(got, want) {
			t.Errorf("readSettings(%s) as a composer.json = %+v, want %+v", document, got, want)
		}
	}
}

// TestAHomeConfigMemberComposerMayStopOn: a home config.json is opaque unless every `config`
// member is a key the schema lists with a value in a form homeConfigMayStop checked, and
// `repositories` only disables repositories. A `lock` or `allow-plugins` of another type is
// unknown on its own.
func TestAHomeConfigMemberComposerMayStopOn(t *testing.T) {
	for document, stops := range map[string]bool{
		`{"config":{"github-oauth":"not-an-array"}}`:                        true,
		`{"config":{"http-basic":false}}`:                                   true,
		`{"config":{"github-domains":"github.com"}}`:                        true,
		`{"config":{"audit":false}}`:                                        true,
		`{"config":{"audit":null}}`:                                         true,
		`{"config":{"home":123}}`:                                           true,
		`{"config":{"home":"/srv/composer"}}`:                               true,
		`{"config":{"cache-dir":[]}}`:                                       true,
		`{"config":{"vendor-dir":[]}}`:                                      true,
		`{"config":{"preferred-install":123}}`:                              true,
		`{"config":{"process-timeout":"bad"}}`:                              true,
		`{"config":{"process-timeout":300.0}}`:                              true,
		`{"config":{"process-timeout":-300.0}}`:                             false,
		`{"config":{"cafile":{}}}`:                                          true,
		`{"config":{"github-oauth":{},"github-oauth":1}}`:                   true,
		`{"config":{"vendor-dir":"deps","bin-compat":"x"}}`:                 true,
		`{"config":{"bin-compat":null}}`:                                    true,
		`{"config":{"gitlab-protocol":"ssh"}}`:                              true,
		`{"config":["x"]}`:                                                  true,
		`{"config":"x"}`:                                                    false,
		`{"config":{"0":"x"}}`:                                              true,
		`{"config":{"-1":"x"}}`:                                             true,
		`{"config":{"unknown-key":"x"}}`:                                    true,
		`{"config":{"audit":{"ignore":"x"}}}`:                               true,
		`{"config":{"github-oauth":{"github.com":123}}}`:                    true,
		`{"config":{"platform":{"php":"8.3"}}}`:                             true,
		`{"config":{"github-domains":[["x"]]}}`:                             true,
		`{"config":{"cache-dir":"{$cache-dir}"}}`:                           true,
		`{"config":{"cafile":"/etc/ssl/missing.pem"}}`:                      true,
		`{"config":{"capath":"/etc/ssl/missing"}}`:                          true,
		`{"config":{"cache-files-maxsize":"x"}}`:                            true,
		`{"config":{"cache-files-maxsize":-1}}`:                             true,
		`{"config":{"cache-files-maxsize":"300MiB"}}`:                       false,
		`{"config":{"cache-files-maxsize":" 1.5 gb\n"}}`:                    false,
		`{"config":{"cache-files-maxsize":"300\u212a"}}`:                    true,
		`{"config":{"cache-files-maxsize":"-1"}}`:                           true,
		`{"config":{"cache-files-maxsize":"1 TB"}}`:                         true,
		`{"config":{"cache-files-maxsize":-1.0}}`:                           true,
		`{"config":{"cache-files-maxsize":-0.0}}`:                           true,
		`{"config":{"cache-files-maxsize":-0}}`:                             false,
		`{"config":{"cache-files-maxsize":1.0}}`:                            true,
		`{"config":{"cache-files-maxsize":1e14}}`:                           true,
		`{"config":{"cache-ttl":-1}}`:                                       false,
		`{"repositories":[{"url":"https://example.com"}]}`:                  true,
		`{"repositories":{"packagist.org":false,"private":{"type":"vcs"}}}`: true,
		`{"repositories":"x"}`:                                              true,
		`{"config":{"github-oauth":1,"github-oauth":{}}}`:                   false,
		`{"config":{"github-oauth":[]}}`:                                    false,
		`{"config":{"github-domains":{"a":"github.com"}}}`:                  false,
		`{"config":{"github-protocols":["https","ssh"]}}`:                   false,
		`{"config":{"process-timeout":300}}`:                                false,
		`{"config":{"cache-ttl":1e3}}`:                                      false,
		`{"config":{"cache-files-maxsize":1000000}}`:                        false,
		`{"config":{"cafile":""}}`:                                          false,
		`{"config":{"bin-compat":"proxy","gitlab-protocol":"https"}}`:       false,
		`{"config":{"lock":"yes"}}`:                                         false,
		`{"config":{"allow-plugins":null}}`:                                 false,
		`{"config":{"preferred-install":{"*":"dist"}}}`:                     false,
		`{"config":{"sort-packages":true,"cache-dir":"/srv/cache"}}`:        false,
		`{"config":[]}`:                                                     false,
		`{"config":null}`:                                                   false,
		`{"home":1,"name":[]}`:                                              false,
		`{"repositories":{"packagist.org":false}}`:                          false,
		`{"repositories":[{"packagist.org":false},false]}`:                  false,
		`{"repositories":[]}`:                                               false,
	} {
		if got := readSettings([]byte(document), false); got.opaque != stops ||
			stops && (got.allow.state != layerUnknown || got.lock.state != layerUnknown ||
				got.prefer.state != layerUnknown) {
			t.Errorf("readSettings(%s) = %+v, want opaque %v", document, got, stops)
		}
	}
}

// TestCheckManifestSchema: the type of each top-level and config member the schema lists is
// checked on its last value, and deeper rules are not.
func TestCheckManifestSchema(t *testing.T) {
	for document, want := range map[string]schemaResult{
		`{}`: schemaPassed,
		`{"name":"a/b","require":{"php":">=8.1"},"extra":[],"autoload":{"psr-4":5},"unknown":null}`: schemaPassed,
		`{"name":5,"name":"a/b"}`: schemaPassed,
		`{"config":{"process-timeout":0,"cache-files-maxsize":"1MiB","gitlab-protocol":"https"}}`: schemaPassed,
		`{"config":{"allow-plugins":{"a/b":1,"a/b":true},"preferred-install":{"*":"dist"}}}`:      schemaPassed,
		`{"config":{"other":[],"Vendor-Dir":5}}`:                                                  schemaPassed,
		`{"name":"a/b","name":5}`:                                                                 schemaRefused,
		`{"require-dev":[]}`:                                                                      schemaRefused,
		`{"config":{"process-timeout":1e3}}`:                                                      schemaRefused,
		`{"config":{"process-timeout":-300.0}}`:                                                   schemaPassed,
		`{"config":{"process-timeout":0.0}}`:                                                      schemaPassed,
		`{"config":{"process-timeout":-0.5}}`:                                                     schemaRefused,
		`{"config":{"cache-ttl":300.0,"cache-files-ttl":1e3,"cache-files-maxsize":1E6}}`:          schemaPassed,
		`{"config":{"cache-ttl":300.5}}`:                                                          schemaRefused,
		`{"config":{"cache-ttl":1e14}}`:                                                           schemaPassed,
		`{"config":{"cache-ttl":-9.9e16}}`:                                                        schemaPassed,
		`{"config":{"cache-ttl":1e17}}`:                                                           schemaRefused,
		`{"config":{"cache-ttl":-0.0,"cache-files-ttl":-0e0}}`:                                    schemaPassed,
		`{"config":{"cache-ttl":1e400}}`:                                                          schemaRefused,
		`{"cache-ttl":1}`:                                                                         schemaPassed,
		`{"config":{"cache-ttl":9223372036854775808}}`:                                            schemaRefused,
		`{"config":{"gitlab-protocol":"ssh"}}`:                                                    schemaRefused,
		`{"config":{"preferred-install":{"a/*":"dist","*":null}}}`:                                schemaRefused,
		`{"config":{"cafile":null}}`:                                                              schemaRefused,
	} {
		if got := checkManifestSchema([]byte(document)); got != want {
			t.Errorf("checkManifestSchema(%s) = %d, want %d", document, got, want)
		}
	}
	var many strings.Builder
	many.WriteString(`{"config":{"allow-plugins":{`)
	for index := 0; index <= maxFailingKeys; index++ {
		fmt.Fprintf(&many, `"k%d":1,`, index)
	}
	many.WriteString(`"z":true}}}`)
	if got := checkManifestSchema([]byte(many.String())); got != schemaUndecided {
		t.Errorf("past the tracked keys = %d, want undecided", got)
	}
}

// TestMergeSettings: array_merge(project, home, project) keeps the project's order and values and
// appends the home's other patterns.
func TestMergeSettings(t *testing.T) {
	home := readSettings([]byte(`{"config":{"allow-plugins":{"b/*":true,"a/a":true},"vendor-dir":"h"}}`), false)
	project := readSettings([]byte(`{"config":{"allow-plugins":{"a/a":false,"c/c":true}}}`), false)
	got := mergeSettings(home, homeConfigFile, project, manifestFile)
	want := []allowRule{{"a/a", false}, {"c/c", true}, {"b/*", true}}
	if !reflect.DeepEqual(got.allow.rules, want) || got.vendor.value != "h" || got.vendorSetBy != homeConfigFile {
		t.Errorf("merged = %+v", got)
	}
	decided := readSettings([]byte(`{"config":{"allow-plugins":true,"lock":true,"vendor-dir":"p"}}`), false)
	for _, opaque := range []settingsLayer{readSettings([]byte(`{`), false), readSettings([]byte(`"x"`), false)} {
		got = mergeSettings(opaque, homeConfigFile, decided, manifestFile)
		if got.allow.state != layerUnknown || got.allowFrom != homeConfigFile || got.vendor.value != "p" {
			t.Errorf("over an opaque home: %+v", got)
		}
	}
	// A home allow-plugins that is unknown leaves the home unsure, so the project's patterns are
	// not merged over it and decide nothing.
	patterns := readSettings([]byte(`{"config":{"allow-plugins":{"a/a":true}}}`), true)
	for _, document := range []string{
		`{"config":{"allow-plugins":["other/pkg"]}}`,
		`{"config":{"allow-plugins":{"0":true}}}`,
		`{"config":{"allow-plugins":{"b/b":"yes","1":true}}}`,
		`{"config":{"allow-plugins":{"b/b":"yes"}}}`,
		`{"config":{"allow-plugins":null}}`,
	} {
		got = mergeSettings(readSettings([]byte(document), false), homeConfigFile, patterns, manifestFile)
		if value, unknown := newAllowMatcher(got.allow).pluginAllowed("a/a"); value != "" || !unknown {
			t.Errorf("over %s: %q, unknown %v", document, value, unknown)
		}
	}
}

// TestJSONInfiniteBoundsTheWalk: an infinite number deep in nested lists is past the walk's byte
// budget, so it is taken as kept rather than walked again at each depth.
func TestJSONInfiniteBoundsTheWalk(t *testing.T) {
	deep := strings.Repeat("[", 400) + "1e400" + strings.Repeat("]", 400)
	if !jsonInfinite([]byte(deep)) {
		t.Error("a deep infinite number is not taken as kept")
	}
	if jsonInfinite([]byte(strings.Repeat("[", 400) + "1" + strings.Repeat("]", 400))) {
		t.Error("a deep finite number is taken as infinite")
	}
}

// TestVendorDirRel: only a relative path of plain components is followed.
func TestVendorDirRel(t *testing.T) {
	for value, want := range map[string]string{
		"vendor": "vendor", "vendor/": "vendor", "lib/deps": "lib/deps", "bundled-libs": "bundled-libs",
		"/abs": "", "../up": "", "a/../b": "", "./vendor": "", "~/v": "", "$HOME/v": "", "%APPDATA%": "",
		"{$home}/v": "", "": "", "/": "", "a//b": "", `a\b`: "",
	} {
		got, ok := vendorDirRel(value)
		if got != want || ok != (want != "") {
			t.Errorf("vendorDirRel(%q) = %q, %v", value, got, ok)
		}
	}
}

// TestVersionGrammar: the reported forms are ones composer/semver normalizes.
func TestVersionGrammar(t *testing.T) {
	for _, version := range []string{"1.0.0", "v6.4.3", "1.2", "1.0.0-beta1", "2.0.0-RC2",
		"1.2.3-p1", "1.0.0.0", "2.x-dev", "1.0.x-dev", "dev-main", "dev-full/stable", "1.0.0-dev",
		"1.2.3+build.7", "V1.0.0", "1.0.0-BETA1", "1.0.0-stable", "1.0.0_RC1", "1.0.0-beta.1.2",
		"1.0.0dev", "20240115", "2024-01-15", "2024.01.15.12.30", "2.x-DEV", "2.xdev", "DEV-main",
		"master"} {
		if !validVersion(version) {
			t.Errorf("%q is not reported", version)
		}
	}
	for _, version := range []string{"", "latest", "1.0.0 as 2.0.0", "dev-", "1.0.0+",
		"1.0.0+a b", "1.2.3.4.5", "1.0.0@dev", " 1.0.0", "Master", "1.0.0-gamma",
		"1.0.0-\u017ftable", "1.2.3+\u212a"} {
		if validVersion(version) {
			t.Errorf("%q is reported", version)
		}
	}
}

// TestParseLockRefusesWhatComposerRefuses: each refusal cites the 2.11.4 reader, and a file
// Composer reads in a form this table does not model is unsupported.
func TestParseLockRefusesWhatComposerRefuses(t *testing.T) {
	entry := `{"name":"a/b","version":"1.0.0"}`
	// replaced is an object of 65 keys with a number each, then each key again with a string,
	// whose last values json_decode keeps are all strings.
	var replaced strings.Builder
	replaced.WriteString(`{`)
	for index := 0; index <= 64; index++ {
		fmt.Fprintf(&replaced, `"k%d":1,`, index)
	}
	for index := 0; index <= 64; index++ {
		fmt.Fprintf(&replaced, `"k%d":"x",`, index)
	}
	replaced.WriteString(`"z":"x"}`)
	for name, testCase := range map[string]struct {
		document               string
		malformed, unsupported bool
		entries                int
	}{
		"valid":                              {`{"packages":[` + entry + `]}`, false, false, 1},
		"no packages":                        {`{"packages-dev":[]}`, true, false, 0},
		"null packages":                      {`{"packages":null}`, true, false, 0},
		"a list at the top":                  {`[` + entry + `]`, true, false, 0},
		"no name":                            {`{"packages":[{"version":"1.0.0"}]}`, true, false, 0},
		"no version":                         {`{"packages":[{"name":"a/b"}]}`, true, false, 0},
		"an array version":                   {`{"packages":[{"name":"a/b","version":[]}]}`, true, false, 0},
		"a source without url":               {`{"packages":[{"name":"a/b","version":"1","source":{"type":"git","reference":"x"}}]}`, true, false, 0},
		"a dist without type":                {`{"packages":[{"name":"a/b","version":"1","dist":{"url":"x"}}]}`, true, false, 0},
		"a string source":                    {`{"packages":[{"name":"a/b","version":"1","source":"x"}]}`, true, false, 0},
		"a null source":                      {`{"packages":[{"name":"a/b","version":"1","source":null}]}`, false, false, 1},
		"an entry that is a list":            {`{"packages":[["a/b"]]}`, true, false, 0},
		"a keyed object":                     {`{"packages":{"x":` + entry + `}}`, false, true, 0},
		"a one-keyed object":                 {`{"packages":{"1":` + entry + `},"packages-dev":[]}`, false, true, 0},
		"zero as a float":                    {`{"packages":0.0}`, false, true, 0},
		"negative zero":                      {`{"packages":-0}`, false, true, 0},
		"zero with an exponent":              {`{"packages":0e0}`, false, true, 0},
		"an underflowing number":             {`{"packages":1e-400}`, false, true, 0},
		"an escaped zero string":             {`{"packages":"\u0030"}`, false, true, 0},
		"an empty string":                    {`{"packages":""}`, false, true, 0},
		"a nonzero number":                   {`{"packages":1}`, true, false, 0},
		"true packages":                      {`{"packages":true}`, true, false, 0},
		"a nonzero string":                   {`{"packages":"00"}`, true, false, 0},
		"a zero-keyed object":                {`{"packages":{"0":` + entry + `}}`, false, true, 0},
		"false packages":                     {`{"packages":false}`, false, true, 0},
		"an object packages-dev":             {`{"packages":[],"packages-dev":{"x":1}}`, false, true, 0},
		"an empty object":                    {`{"packages":{}}`, false, false, 0},
		"a numeric version":                  {`{"packages":[{"name":"a/b","version":1}]}`, false, false, 1},
		"a float version":                    {`{"packages":[{"name":"a/b","version":1.5}]}`, false, false, 1},
		"a true version":                     {`{"packages":[{"name":"a/b","version":true}]}`, false, false, 1},
		"a false version":                    {`{"packages":[{"name":"a/b","version":false}]}`, false, false, 1},
		"a numeric source type":              {`{"packages":[{"name":"a/b","version":"1","source":{"type":1,"url":"u","reference":"r"},"dist":{"type":"zip","url":"https://h.example.com/a.zip"}}]}`, true, false, 0},
		"a numeric source url":               {`{"packages":[{"name":"a/b","version":"1","source":{"type":"git","url":1,"reference":"r"}}]}`, true, false, 0},
		"an array reference":                 {`{"packages":[{"name":"a/b","version":"1","source":{"type":"git","url":"u","reference":[]}}]}`, true, false, 0},
		"a numeric reference":                {`{"packages":[{"name":"a/b","version":"1","source":{"type":"git","url":"u","reference":1}}]}`, false, false, 1},
		"a numeric dist type":                {`{"packages":[{"name":"a/b","version":"1","dist":{"type":1,"url":"u"}}]}`, true, false, 0},
		"an object dist url":                 {`{"packages":[{"name":"a/b","version":"1","dist":{"type":"zip","url":{}}}]}`, true, false, 0},
		"an array dist reference":            {`{"packages":[{"name":"a/b","version":"1","dist":{"type":"zip","url":"u","reference":{}}}]}`, true, false, 0},
		"a numeric shasum":                   {`{"packages":[{"name":"a/b","version":"1","dist":{"type":"zip","url":"u","shasum":1}}]}`, true, false, 0},
		"a null shasum":                      {`{"packages":[{"name":"a/b","version":"1","dist":{"type":"zip","url":"u","shasum":null}}]}`, false, false, 1},
		"a numeric name":                     {`{"packages":[` + entry + `,{"name":123,"version":"1.0.0"}]}`, true, false, 0},
		"a boolean name":                     {`{"packages":[{"name":true,"version":"1.0.0"}]}`, true, false, 0},
		"an object name":                     {`{"packages":[{"name":{},"version":"1.0.0"}]}`, true, false, 0},
		"a numeric type":                     {`{"packages":[{"name":"a/b","version":"1","type":123}]}`, true, false, 0},
		"a list type":                        {`{"packages":[{"name":"a/b","version":"1","type":[]}]}`, true, false, 0},
		"a null type":                        {`{"packages":[{"name":"a/b","version":"1","type":null}]}`, false, false, 1},
		"a numeric install source":           {`{"packages":[{"name":"a/b","version":"1","installation-source":1}]}`, true, false, 0},
		"not JSON":                           {`{"packages":[`, true, false, 0},
		"a string autoload":                  {`{"packages":[` + entry + `,{"name":"c/d","version":"1","autoload":"invalid"}]}`, true, false, 0},
		"a string autoload-dev":              {`{"packages":[{"name":"a/b","version":"1","autoload-dev":"x"}]}`, true, false, 0},
		"a string include-path":              {`{"packages":[{"name":"a/b","version":"1","include-path":"x"}]}`, true, false, 0},
		"a list include-path":                {`{"packages":[{"name":"a/b","version":"1","include-path":["x"],"autoload":{},"autoload-dev":null}]}`, false, false, 1},
		"a numeric php-ext":                  {`{"packages":[{"name":"a/b","version":"1","php-ext":1}]}`, true, false, 0},
		"a list target-dir":                  {`{"packages":[{"name":"a/b","version":"1","target-dir":[]}]}`, true, false, 0},
		"a numeric bin":                      {`{"packages":[{"name":"a/b","version":"1","bin":5}]}`, true, false, 0},
		"a bin of a number":                  {`{"packages":[{"name":"a/b","version":"1","bin":["x",5]}]}`, true, false, 0},
		"a string bin":                       {`{"packages":[{"name":"a/b","version":"1","bin":"x","suggest":{"c/d":"y"}}]}`, false, false, 1},
		"a numeric notification":             {`{"packages":[{"name":"a/b","version":"1","notification-url":5}]}`, true, false, 0},
		"an empty notification":              {`{"packages":[{"name":"a/b","version":"1","notification-url":0}]}`, false, false, 1},
		"a numeric archive name":             {`{"packages":[{"name":"a/b","version":"1","archive":{"name":5}}]}`, true, false, 0},
		"a string archive exclude":           {`{"packages":[{"name":"a/b","version":"1","archive":{"exclude":"x"}}]}`, true, false, 0},
		"a numeric suggestion":               {`{"packages":[{"name":"a/b","version":"1","suggest":{"c/d":1}}]}`, true, false, 0},
		"a suggestion repeated":              {`{"packages":[{"name":"a/b","version":"1","suggest":{"c/d":1,"c/d":"y"}}]}`, false, false, 1},
		"a string suggest":                   {`{"packages":[{"name":"a/b","version":"1","suggest":"x"}]}`, false, false, 1},
		"string dist mirrors":                {`{"packages":[{"name":"a/b","version":"1","dist":{"type":"zip","url":"u","mirrors":"x"}}]}`, true, false, 0},
		"a bin past the tracked keys":        {`{"packages":[` + entry + `,{"name":"c/d","version":"1","bin":` + replaced.String() + `}]}`, false, false, 1},
		"a suggest past the tracked keys":    {`{"packages":[` + entry + `,{"name":"c/d","version":"1","suggest":` + replaced.String() + `}]}`, false, false, 1},
		"past the tracked keys and refused":  {`{"packages":[{"name":"c/d","version":"1","bin":` + replaced.String() + `,"target-dir":5}]}`, true, false, 0},
		"a keyword that is a list":           {`{"packages":[` + entry + `,{"name":"c/d","version":"1","keywords":[["bad"]]}]}`, true, false, 0},
		"a keyword that is an object":        {`{"packages":[{"name":"c/d","version":"1","keywords":{"a":{}}}]}`, true, false, 0},
		"scalar keywords":                    {`{"packages":[{"name":"c/d","version":"1","keywords":["a",1,null,true],"license":5}]}`, false, false, 1},
		"a keyword replaced":                 {`{"packages":[{"name":"c/d","version":"1","keywords":{"a":[],"a":"x"}}]}`, false, false, 1},
		"scalar aliases":                     {`{"packages":[` + entry + `],"aliases":"bad"}`, true, false, 0},
		"scalar aliases beside dev packages": {`{"packages":[],"packages-dev":[` + entry + `],"aliases":1}`, true, false, 0},
		"scalar aliases and no packages":     {`{"packages":[],"aliases":"bad"}`, false, false, 0},
		"null aliases":                       {`{"packages":[` + entry + `],"aliases":null}`, false, false, 1},
		"modeled aliases":                    {`{"packages":[` + entry + `],"aliases":[{"package":"a/b","version":"1.0.0","alias":"1.1","alias_normalized":"1.1.0.0"},{"package":null}]}`, false, false, 1},
		"a string alias":                     {`{"packages":[` + entry + `],"aliases":["x"]}`, true, false, 0},
		"a numeric alias":                    {`{"packages":[` + entry + `],"aliases":[1]}`, true, false, 0},
		"a null alias":                       {`{"packages":[` + entry + `],"aliases":[null]}`, true, false, 0},
		"a list alias":                       {`{"packages":[` + entry + `],"aliases":[[1]]}`, true, false, 0},
		"an alias without a package":         {`{"packages":[` + entry + `],"aliases":[{"alias":"1.1"}]}`, true, false, 0},
		"an alias with a list package":       {`{"packages":[` + entry + `],"aliases":{"x":{"package":[],"alias":"1.1","alias_normalized":"1.1.0.0"}}}`, true, false, 0},
		"a string alias and no packages":     {`{"packages":[],"aliases":["x"]}`, false, false, 0},
		"string source mirrors":              {`{"packages":[{"name":"a/b","version":"1","source":{"type":"git","url":"u","reference":"r","mirrors":"x"}}]}`, true, false, 0},
	} {
		got := parseLock([]byte(testCase.document))
		if got.Malformed != testCase.malformed || got.Unsupported != testCase.unsupported ||
			len(got.Entries) != testCase.entries {
			t.Errorf("%s: %+v", name, got)
		}
	}
}

// TestANonStringVersionIsWithheld: ArrayLoader::createObject casts a version that is a number or
// true to a string, which the table does not model, so the entry is listed with the version
// withheld and counted, and a version of false, which casts to "", is dropped.
func TestANonStringVersionIsWithheld(t *testing.T) {
	for raw, want := range map[string]struct{ listed, dropped, droppedValues int }{
		`1`: {1, 0, 1}, `1.0`: {1, 0, 1}, `true`: {1, 0, 1}, `false`: {1, 0, 1}, `"1.0.0"`: {1, 0, 0},
	} {
		got := parseLock([]byte(`{"packages":[{"name":"a/b","version":` + raw + `}],"packages-dev":[]}`))
		if got.Malformed || len(got.Entries) != want.listed || got.Dropped != want.dropped ||
			got.DroppedValues != want.droppedValues {
			t.Errorf("%s: %+v", raw, got)
			continue
		}
		if want.droppedValues > 0 && (got.Entries[0].Name != "a/b" || got.Entries[0].Version != "") {
			t.Errorf("%s: entry %+v", raw, got.Entries[0])
		}
	}
}

// TestAnUnmodeledAliasIsCounted: an alias whose package is not a string, with a string alias and
// alias_normalized, is counted, and the packages are still listed. An alias naming a loaded
// package, in any ASCII letter case of the package's name, with an alias or alias_normalized
// CompleteAliasPackage refuses or none, refuses the file, and one naming no loaded package is
// never read. One whose package is neither a string nor null, with such an alias, is unsupported,
// unless a later alias refuses the file.
func TestAnUnmodeledAliasIsCounted(t *testing.T) {
	entry := `{"name":"A/b","version":"1.0.0"}`
	type outcome struct {
		malformed, unsupported bool
		dropped                int
	}
	for aliases, want := range map[string]outcome{
		`[{"package":"a/b","alias":"1.1","alias_normalized":"1.1.0.0"}]`:     {},
		`{"x":{"package":"a/b","alias":"1.1","alias_normalized":"1.1.0.0"}}`: {},
		`[{"package":"a/b","alias":1,"alias_normalized":"1.1.0.0"}]`:         {malformed: true},
		`[{"package":"a/b","alias":"1.1"}]`:                                  {malformed: true},
		`[{"package":"a/b","alias":"1.1","alias_normalized":null}]`:          {malformed: true},
		`[{"package":"c/d","alias":1,"alias_normalized":"1.1.0.0"}]`:         {},
		`[{"package":"A/b","alias":1,"alias_normalized":"1.1.0.0"}]`:         {},
		`[{"package":"c/d"},{"package":"a/b","alias":[]}]`:                   {malformed: true},
		`[{"package":1,"alias":"1.1","alias_normalized":"1.1.0.0"}]`:         {dropped: 1},
		`[{"package":1,"alias":1,"alias_normalized":"1.1.0.0"}]`:             {unsupported: true},
		`[{"package":true}]`:                                                                 {unsupported: true},
		`[{"package":123,"alias":1},"not-an-object"]`:                                        {malformed: true},
		`[{"package":123,"alias":1},{"package":"a/b","alias":1}]`:                            {malformed: true},
		`[{"package":123,"alias":1},{"package":1,"alias":"1","alias_normalized":"1.0.0.0"}]`: {unsupported: true},
	} {
		got := parseLock([]byte(`{"packages":[` + entry + `],"aliases":` + aliases + `}`))
		listed := 1
		if want.malformed || want.unsupported {
			listed = 0
		}
		if got.Malformed != want.malformed || got.Unsupported != want.unsupported ||
			len(got.Entries) != listed || got.DroppedValues != want.dropped {
			t.Errorf("%s: %+v, want %+v", aliases, got, want)
		}
	}
	dev := parseLock([]byte(`{"packages":[],"packages-dev":[` + entry + `],"aliases":[{"package":"a/b"}]}`))
	if !dev.Malformed {
		t.Errorf("an alias naming a dev package: %+v, want malformed", dev)
	}
}

// TestARefusedEntryDecidesBeforeUndecidedAliases: Locker loads every entry of packages and
// packages-dev before it reads aliases, so an entry ArrayLoader refuses makes the file malformed
// beside aliases whose outcome is not modeled, and those aliases make it unsupported otherwise.
func TestARefusedEntryDecidesBeforeUndecidedAliases(t *testing.T) {
	const undecided = `[{"package":1,"alias":1}]`
	for lists, want := range map[string]string{
		`"packages":[{"version":"1.0.0"}],"packages-dev":[]`:                                         "malformed",
		`"packages":[{"name":"a/b","version":"1.0.0"},{"name":"c/d"}],"packages-dev":[]`:             "malformed",
		`"packages":[{"name":"a/b","version":"1.0.0"}],"packages-dev":[{"name":"c/d","version":[]}]`: "malformed",
		`"packages":[{"name":"a/b","version":"1.0.0"}],"packages-dev":[]`:                            "unsupported",
		`"packages":[{"name":"Not A Name","version":"1.0.0"}],"packages-dev":[]`:                     "unsupported",
	} {
		got := parseLock([]byte(`{` + lists + `,"aliases":` + undecided + `}`))
		outcome := fmt.Sprintf("%+v", got)
		switch {
		case got.Malformed && !got.Unsupported && len(got.Entries) == 0:
			outcome = "malformed"
		case got.Unsupported && !got.Malformed && len(got.Entries) == 0:
			outcome = "unsupported"
		}
		if outcome != want {
			t.Errorf("%s: %s, want %s", lists, outcome, want)
		}
	}
}

// TestParseLockReadsAContentHashConflict: the one merge conflict parseJson resolves is read.
func TestParseLockReadsAContentHashConflict(t *testing.T) {
	document := "{\n<<<<<<< HEAD\n    \"content-hash\": \"aa\",\n=======\n    \"content-hash\": \"bb\",\n" +
		">>>>>>> branch\n    \"packages\": [{\"name\":\"a/b\",\"version\":\"1.0.0\"}]\n}\n"
	if got := parseLock([]byte(document)); got.Malformed || len(got.Entries) != 1 {
		t.Errorf("conflict = %+v", got)
	}
	other := strings.Replace(document, `"content-hash": "bb"`, `"packages-dev": []`, 1)
	if got := parseLock([]byte(other)); !got.Malformed {
		t.Errorf("a conflict on another line = %+v, want malformed", got)
	}
}

// TestParseInstalledForms: Composer 2's object, Composer 1's list and an object of packages are
// read, and dev-package-names gives dependency_type.
func TestParseInstalledForms(t *testing.T) {
	entry := `{"name":"A/B","version":"1.0.0"}`
	for name, testCase := range map[string]struct {
		document  string
		malformed bool
		depType   string
	}{
		"composer 2":                 {`{"packages":[` + entry + `],"dev-package-names":["a/b"]}`, false, "dev"},
		"an uppercase dev name":      {`{"packages":[` + entry + `],"dev-package-names":["A/B"]}`, false, "prod"},
		"composer 2 prod":            {`{"packages":[` + entry + `],"dev-package-names":[]}`, false, "prod"},
		"composer 1":                 {`[` + entry + `]`, false, ""},
		"keyed packages":             {`{"packages":{"x":` + entry + `}}`, false, ""},
		"an object without packages": {`{"x":` + entry + `}`, false, ""},
		"a scalar member":            {`{"dev":true}`, true, ""},
		"string packages":            {`{"packages":"x"}`, true, ""},
		"string dev names":           {`{"packages":[],"dev-package-names":"x"}`, true, ""},
		"a scalar":                   {`5`, true, ""},
		"a numeric name":             {`{"packages":[` + entry + `,{"name":1,"version":"1.0.0"}]}`, true, ""},
		"a boolean type":             {`{"packages":[{"name":"a/b","version":"1.0.0","type":false}]}`, true, ""},
	} {
		got := parseInstalled([]byte(testCase.document), installedDefaultFile)
		if got.Malformed != testCase.malformed {
			t.Errorf("%s: %+v", name, got)
			continue
		}
		if got.Malformed {
			continue
		}
		if len(got.Entries) != 1 {
			t.Errorf("%s: %d entries, want 1", name, len(got.Entries))
			continue
		}
		if got.Entries[0].DependencyType != testCase.depType {
			t.Errorf("%s: dependency type %q", name, got.Entries[0].DependencyType)
		}
	}
}

// TestLocate: kinds and hosts for each location form.
func TestLocate(t *testing.T) {
	for name, testCase := range map[string]struct {
		entry      string
		kind, host string
		clean      bool
	}{
		"a dist url":                         {`"dist":{"type":"zip","url":"https://api.github.com/x.zip"}`, "remote", "api.github.com", true},
		"a path dist":                        {`"dist":{"type":"path","url":"../pkg"}`, "local", "", true},
		"a path credential":                  {`"dist":{"type":"path","url":"../ghp_` + strings.Repeat("a", 36) + `"}`, "local", "", false},
		"a drive artifact":                   {`"dist":{"type":"zip","url":"C:/artifacts/x.zip"}`, "local", "", true},
		"a drive and colon":                  {`"dist":{"type":"zip","url":"C:/artifacts/x:y.zip"}`, "", "", false},
		"an artifact":                        {`"dist":{"type":"zip","url":"artifacts/x.zip"}`, "local", "", true},
		"a git source":                       {`"source":{"type":"git","url":"git@github.com:a/b.git","reference":"` + refA + `"}`, "git", "github.com", true},
		"an absolute scp":                    {`"source":{"type":"git","url":"git@git.corp.example.com:/srv/pkg.git","reference":"` + refA + `"}`, "git", "git.corp.example.com", true},
		"an ssh source":                      {`"source":{"type":"git","url":"ssh://git@git.corp.example.com:2222/a.git","reference":"` + refA + `"}`, "git", "git.corp.example.com:2222", true},
		"an svn source":                      {`"source":{"type":"svn","url":"https://svn.example.com/r","reference":"1"}`, "", "", false},
		"an ftp dist":                        {`"dist":{"type":"zip","url":"ftp://h.example.com/x.zip"}`, "", "", false},
		"no location":                        {`"type":"metapackage"`, "", "", true},
		"an IP host":                         {`"dist":{"type":"zip","url":"http://10.0.0.1:8080/x.zip"}`, "remote", "10.0.0.1:8080", true},
		"a short IP":                         {`"dist":{"type":"zip","url":"http://10.1/x.zip"}`, "remote", "", false},
		"a hex IP":                           {`"dist":{"type":"zip","url":"http://0x7f000001/x.zip"}`, "remote", "", false},
		"a hex label":                        {`"dist":{"type":"zip","url":"http://127.0.0.0x1/x.zip"}`, "remote", "", false},
		"a path named http":                  {`"dist":{"type":"zip","url":"http"}`, "", "", false},
		"a path named git":                   {`"source":{"type":"git","url":"git","reference":"` + refA + `"}`, "", "", false},
		"a bare dist file":                   {`"dist":{"type":"zip","url":"pkg.zip"}`, "", "", false},
		"a bare git path":                    {`"source":{"type":"git","url":"repo.git","reference":"` + refA + `"}`, "", "", false},
		"a ./ dist":                          {`"dist":{"type":"zip","url":"./pkg.zip"}`, "local", "", true},
		"a root dist":                        {`"dist":{"type":"zip","url":"/srv/pkg.zip"}`, "local", "", true},
		"a UNC-like dist":                    {`"dist":{"type":"zip","url":"//srv/pkg.zip"}`, "", "", false},
		"a local git path":                   {`"source":{"type":"git","url":"../repo.git","reference":"` + refA + `"}`, "git", "", true},
		"an uppercase path dist":             {`"dist":{"type":"PATH","url":"https://example.com/pkg"}`, "", "", false},
		"an uppercase zip dist":              {`"dist":{"type":"Zip","url":"https://example.com/x.zip"}`, "", "", false},
		"a file UNC dist":                    {`"dist":{"type":"zip","url":"file:////srv/share/pkg.zip"}`, "", "", false},
		"a file UNC git":                     {`"source":{"type":"git","url":"file:////srv/share/repo.git","reference":"` + refA + `"}`, "", "", false},
		"a file dist":                        {`"dist":{"type":"zip","url":"file:///srv/pkg.zip"}`, "local", "", true},
		"a long s artifact":                  {`"dist":{"type":"zip","url":"\u017frc/pkg.zip"}`, "", "", false},
		"a Kelvin git path":                  {`"source":{"type":"git","url":"\u212a/repo.git","reference":"` + refA + `"}`, "", "", false},
		"a colon artifact":                   {`"dist":{"type":"zip","url":"artifacts/x:y.zip"}`, "", "", false},
		"a backslash drive":                  {`"dist":{"type":"zip","url":"C:\\artifacts\\pkg.zip"}`, "", "", false},
		"a falsy dist beside git":            {`"dist":{"type":"0","url":"https://h.example.com/x.zip"},"source":{"type":"git","url":"git@github.com:a/b.git","reference":"` + refA + `"}`, "git", "github.com", true},
		"a falsy dist alone":                 {`"dist":{"type":"0","url":"https://h.example.com/x.zip"}`, "", "", false},
		"a falsy dist beside a falsy source": {`"dist":{"type":"0","url":"https://h.example.com/x.zip"},"source":{"type":"0","url":"u","reference":"r"}`, "", "", false},
		"a git drive path":                   {`"source":{"type":"git","url":"C:/repos/pkg.git","reference":"` + refA + `"}`, "", "", false},
		"a falsy dist type":                  {`"dist":{"type":"0","url":"https://dist.example.com/a.zip"}`, "", "", false},
		"a source type as dist":              {`"dist":{"type":"git","url":"https://dist.example.com/c.zip"}`, "", "", false},
		"a plugin dist type":                 {`"dist":{"type":"s3","url":"https://dist.example.com/c.zip"}`, "", "", false},
		"a tar dist":                         {`"dist":{"type":"tar","url":"https://dist.example.com/c.tar"}`, "remote", "dist.example.com", true},
		"a 0x name":                          {`"dist":{"type":"zip","url":"http://0xcafe.example.com/x.zip"}`, "remote", "0xcafe.example.com", true},
	} {
		var result parseResult
		entry, listed, malformed := readEntry([]byte(`{"name":"a/b","version":"1.0.0",`+testCase.entry+`}`), false, &result)
		if !listed || malformed || entry.Kind != testCase.kind || entry.Host != testCase.host ||
			(result.DroppedValues == 0) != testCase.clean {
			t.Errorf("%s: %+v, dropped %d", name, entry, result.DroppedValues)
		}
	}
}

// TestLocateRewrittenDistHost: a dist URL with a reference on github.com, www.github.com,
// www.bitbucket.org or www.gitlab.com, which Url::updateDistReference may rewrite to another host,
// is remote with its host withheld and counted. Without a reference, or on a host it keeps, the
// host is reported.
func TestLocateRewrittenDistHost(t *testing.T) {
	reference := `,"reference":"` + refA + `"`
	for name, testCase := range map[string]struct {
		url, reference, host string
	}{
		"a github archive":        {"https://github.com/acme/pkg/archive/v1.0.0.zip", reference, ""},
		"a github zipball":        {"https://www.github.com/acme/pkg/zipball/v1.0.0", reference, ""},
		"a github port":           {"https://github.com:443/acme/pkg/zipball/v1.0.0", reference, ""},
		"a bitbucket archive":     {"https://www.bitbucket.org/acme/pkg/get/v1.0.0.zip", reference, ""},
		"a gitlab archive":        {"https://www.gitlab.com/api/v4/projects/1/repository/archive.zip?sha=v1", reference, ""},
		"an empty reference":      {"https://github.com/acme/pkg/archive/v1.0.0.zip", `,"reference":""`, ""},
		"no reference":            {"https://github.com/acme/pkg/archive/v1.0.0.zip", "", "github.com"},
		"a null reference":        {"https://github.com/acme/pkg/archive/v1.0.0.zip", `,"reference":null`, "github.com"},
		"the api host":            {"https://api.github.com/repos/acme/pkg/zipball/" + refA, reference, "api.github.com"},
		"the bitbucket host kept": {"https://bitbucket.org/acme/pkg/get/v1.0.0.zip", reference, "bitbucket.org"},
	} {
		var result parseResult
		entry, listed, malformed := readEntry([]byte(`{"name":"a/b","version":"1.0.0","dist":{"type":"zip","url":"`+
			testCase.url+`"`+testCase.reference+`}}`), false, &result)
		dropped := 0
		if testCase.host == "" {
			dropped = 1
		}
		if !listed || malformed || entry.Kind != kindRemote || entry.Host != testCase.host ||
			result.DroppedValues != dropped {
			t.Errorf("%s: %+v, dropped %d, want host %q, dropped %d", name, entry, result.DroppedValues,
				testCase.host, dropped)
		}
	}
}

// TestLocateDistPlaceholders: ComposerMirror::processUrl replaces placeholders in a dist URL with
// a `%`, so a file URL or local path with one is withheld and counted, while a `path` dist, read
// as written, and a remote URL whose host the replacement does not touch are reported.
func TestLocateDistPlaceholders(t *testing.T) {
	for name, testCase := range map[string]struct {
		dist, kind, host string
		clean            bool
	}{
		"a file URL":      {`{"type":"zip","url":"file://%reference%//srv/share/pkg.zip"}`, "", "", false},
		"a root path":     {`{"type":"zip","url":"/%reference%/srv/share/pkg.zip"}`, "", "", false},
		"an artifact":     {`{"type":"zip","url":"artifacts/%package%.zip"}`, "", "", false},
		"an escaped path": {`{"type":"zip","url":"/srv/my%20pkg.zip"}`, "", "", false},
		"a path dist":     {`{"type":"path","url":"../%reference%/pkg"}`, "local", "", true},
		"a remote query":  {`{"type":"zip","url":"https://dist.example.com/x.zip?v=%version%"}`, "remote", "dist.example.com", true},
		"a remote path":   {`{"type":"zip","url":"https://dist.example.com/%package%/x.zip"}`, "remote", "", false},
		"no placeholder":  {`{"type":"zip","url":"file:///srv/pkg.zip"}`, "local", "", true},
	} {
		var result parseResult
		entry, listed, malformed := readEntry([]byte(`{"name":"a/b","version":"1.0.0","dist":`+testCase.dist+`}`),
			false, &result)
		if !listed || malformed || entry.Kind != testCase.kind || entry.Host != testCase.host ||
			(result.DroppedValues == 0) != testCase.clean {
			t.Errorf("%s: %+v, dropped %d", name, entry, result.DroppedValues)
		}
	}
}

// TestLocateGitLocalPaths: VcsDownloader::prepareUrls strips only a lowercase file:// and
// rawurldecodes a local git URL with a `%`, so a git file URL in another case and a git file URL or
// local path with a `%` are withheld and counted, while a remote git URL with a `%` is reported.
func TestLocateGitLocalPaths(t *testing.T) {
	for name, testCase := range map[string]struct {
		url, kind, host string
		clean           bool
	}{
		"an encoded file URL":   {"file://%2f%2fsrv/share/repo.git", "", "", false},
		"an encoded root path":  {"/%2fsrv/share/repo.git", "", "", false},
		"an encoded relative":   {"../my%20repo.git", "", "", false},
		"an uppercase file URL": {"FILE:///srv/repo.git", "", "", false},
		"a file URL":            {"file:///srv/repo.git", "git", "", true},
		"a remote URL":          {"https://git.example.com/a%20b.git", "git", "git.example.com", true},
	} {
		var result parseResult
		entry, listed, malformed := readEntry([]byte(`{"name":"a/b","version":"1.0.0","source":{"type":"git","url":"`+
			testCase.url+`","reference":"`+refA+`"}}`), false, &result)
		if !listed || malformed || entry.Kind != testCase.kind || entry.Host != testCase.host ||
			(result.DroppedValues == 0) != testCase.clean {
			t.Errorf("%s: %+v, dropped %d", name, entry, result.DroppedValues)
		}
	}
}

// TestLocatePathDist: PathDownloader passes a path dist's URL to realpath, so one starting with
// two separators, a network share on Windows, or with a scheme is withheld and counted, while a
// local path is local.
func TestLocatePathDist(t *testing.T) {
	for name, testCase := range map[string]struct {
		url, kind string
		clean     bool
	}{
		"a slash share":     {`//srv/share/pkg`, "", false},
		"a backslash share": {`\\\\srv\\share\\pkg`, "", false},
		"a mixed share":     {`/\\srv\\share\\pkg`, "", false},
		"an https URL":      {`https://example.com/pkg`, "", false},
		"a file URL":        {`file:///srv/pkg`, "", false},
		"a relative path":   {`../pkg`, "local", true},
		"a root path":       {`/srv/pkg`, "local", true},
	} {
		var result parseResult
		entry, listed, malformed := readEntry([]byte(`{"name":"a/b","version":"1.0.0","dist":{"type":"path","url":"`+
			testCase.url+`"}}`), false, &result)
		if !listed || malformed || entry.Kind != testCase.kind || entry.Host != "" ||
			(result.DroppedValues == 0) != testCase.clean {
			t.Errorf("%s: %+v, dropped %d", name, entry, result.DroppedValues)
		}
	}
}

// TestLocateBackslashNetworkShares: Windows reads a path starting with two separators, `/` or `\`
// in any order, as a network share, which file_get_contents opens for a dist and realpath for a
// git source, and PHP's file wrapper opens `file:///\srv\share` as `/\srv\share`, so each such
// local path or file URL is withheld and counted, as is any dist file URL other than `file:///`
// and a path, while a local path or `file:///` URL with one leading `/` is reported.
func TestLocateBackslashNetworkShares(t *testing.T) {
	for name, testCase := range map[string]struct {
		location, kind string
		dist, clean    bool
	}{
		"a mixed dist path":        {`/\srv\share\pkg.zip`, "", true, false},
		"a UNC dist path":          {`\\?\UNC\srv\share\pkg.zip`, "", true, false},
		"a mixed dist file URL":    {`file:///\srv\share\pkg.zip`, "", true, false},
		"a localhost mixed dist":   {`file://localhost/\srv\share\pkg.zip`, "", true, false},
		"a backslash dist file":    {`file://\\srv\share\pkg.zip`, "", true, false},
		"a backslash slash dist":   {`file://\/srv/share/pkg.zip`, "", true, false},
		"a localhost dist":         {`file://localhost/srv/pkg.zip`, "", true, false},
		"a host dist file URL":     {`file://files.example.com/srv/pkg.zip`, "", true, false},
		"an empty dist file path":  {`file:///`, "", true, false},
		"a dist file URL":          {`file:///srv/pkg.zip`, "local", true, true},
		"a drive dist file URL":    {`file:///C:/artifacts/pkg.zip`, "local", true, true},
		"a relative dist path":     {`..\artifacts\pkg.zip`, "local", true, true},
		"a mixed git path":         {`/\srv\share\repo.git`, "", false, false},
		"a backslash git file URL": {`file://\\srv\share\repo.git`, "", false, false},
		"a mixed git file URL":     {`file:///\srv\share\repo.git`, "", false, false},
		"a backslash slash git":    {`file://\/srv/share/repo.git`, "", false, false},
		"a UNC git file URL":       {`file://\\?\UNC\srv\share\repo.git`, "", false, false},
		"a git file URL":           {`file:///srv/repo.git`, "git", false, true},
		"a root git path":          {`/srv/repo.git`, "git", false, true},
	} {
		location := strings.ReplaceAll(testCase.location, `\`, `\\`)
		member := `"source":{"type":"git","url":"` + location + `","reference":"` + refA + `"}`
		if testCase.dist {
			member = `"dist":{"type":"zip","url":"` + location + `"}`
		}
		var result parseResult
		entry, listed, malformed := readEntry([]byte(`{"name":"a/b","version":"1.0.0",`+member+`}`), false, &result)
		if !listed || malformed || entry.Kind != testCase.kind || entry.Host != "" ||
			(result.DroppedValues == 0) != testCase.clean {
			t.Errorf("%s: %+v, dropped %d", name, entry, result.DroppedValues)
		}
	}
}

// TestLocateZeroLedPort: a port written with a leading zero withholds the host and counts it in
// values_dropped, as curl and PHP's parse_url read `:080` as port 80, so the host as written is not
// the one Composer connects to. The same port without the zero is reported.
func TestLocateZeroLedPort(t *testing.T) {
	for name, location := range map[string]string{
		"a dist":        `"dist":{"type":"zip","url":"https://dist.corp.example.com:080/x.zip"}`,
		"an IP dist":    `"dist":{"type":"zip","url":"http://10.0.0.1:08080/x.zip"}`,
		"a git source":  `"source":{"type":"git","url":"https://git.corp.example.com:0443/a.git","reference":"` + refA + `"}`,
		"an ssh source": `"source":{"type":"git","url":"ssh://git@git.corp.example.com:02222/a.git","reference":"` + refA + `"}`,
	} {
		var result parseResult
		entry, listed, malformed := readEntry([]byte(`{"name":"a/b","version":"1.0.0",`+location+`}`), false, &result)
		if !listed || malformed || entry.Kind == "" || entry.Host != "" || result.DroppedValues != 1 {
			t.Errorf("%s: %+v, dropped %d, want the kind with no host, dropped 1", name, entry, result.DroppedValues)
		}
	}
	var result parseResult
	entry, _, _ := readEntry([]byte(`{"name":"a/b","version":"1.0.0","dist":{"type":"zip","url":"https://dist.corp.example.com:80/x.zip"}}`), false, &result)
	if entry.Host != "dist.corp.example.com:80" || result.DroppedValues != 0 {
		t.Errorf("port 80: %+v, dropped %d", entry, result.DroppedValues)
	}
	for host, want := range map[string]string{
		"dist.corp.example.com:080": "",
		"dist.corp.example.com:80":  "dist.corp.example.com:80",
	} {
		published := publish(row{Entry: phpEntry{Name: "a/b", Version: "1.0.0", Kind: kindRemote, Host: host}})
		if published["resolved_host"] != want {
			t.Errorf("publish(%q) resolved_host = %q, want %q", host, published["resolved_host"], want)
		}
	}
}

// TestParseBoundsAllocations: a lock file at the size cap of tiny entries is read within the
// entry cap and its allocations stay in proportion to the file.
func TestParseBoundsAllocations(t *testing.T) {
	if raceEnabled {
		t.Skip("the race detector inflates allocations")
	}
	entry := `{"name":"a/b","version":"1.0.0"},`
	count := maxLockfileSize / len(entry)
	document := []byte(`{"packages":[` + strings.TrimSuffix(strings.Repeat(entry, count), ",") + `]}`)
	var result parseResult
	allocated := testing.AllocsPerRun(1, func() { result = parseLock(document) })
	if !result.Truncated || len(result.Entries) != maxEntriesPerFile {
		t.Errorf("entries = %d, truncated %v", len(result.Entries), result.Truncated)
	}
	if allocated > 10*maxEntriesPerFile {
		t.Errorf("allocations = %.0f", allocated)
	}
	var patterns strings.Builder
	for index := range 100000 {
		patterns.WriteString(`"a/` + strconv.Itoa(index) + `":true,`)
	}
	settings := []byte(`{"config":{"allow-plugins":{` + patterns.String() + `"b":true}}}`)
	if got := readSettings(settings, false); got.allow.state != layerUnknown {
		t.Errorf("a file past the pattern cap = %+v", got.allow)
	}
}

// TestJSONInfiniteBoundsStorage: a replaced infinite number beside a long list or a large object
// is decided with storage that does not grow with the elements or members, and a kept one past
// them is still found.
func TestJSONInfiniteBoundsStorage(t *testing.T) {
	if raceEnabled {
		t.Skip("the race detector inflates allocations")
	}
	const count = 500000
	list := `{"extra":[` + strings.Repeat("0,", count-1) + `0],"x":1e400,"x":0}`
	var keys strings.Builder
	for index := range count {
		if index > 0 {
			keys.WriteByte(',')
		}
		keys.WriteString(`"k` + strconv.Itoa(index) + `":0`)
	}
	object := `{"extra":{` + keys.String() + `},"x":1e400,"x":0}`
	for name, document := range map[string]string{"list": list, "object": object} {
		data := []byte(document)
		var before, after runtime.MemStats
		runtime.GC()
		runtime.ReadMemStats(&before)
		infinite := jsonInfinite(data)
		runtime.ReadMemStats(&after)
		if infinite {
			t.Errorf("%s: a replaced infinite number is taken as kept", name)
		}
		if allocated := after.TotalAlloc - before.TotalAlloc; allocated > uint64(len(document)/4) {
			t.Errorf("%s: allocated %d bytes for a %d-byte document", name, allocated, len(document))
		}
		kept := strings.Replace(document, `"x":0}`, `"y":0}`, 1)
		if !jsonInfinite([]byte(kept)) {
			t.Errorf("%s: a kept infinite number is not found", name)
		}
	}
}

// TestAllowPluginsPastTheCapIsNotARefusal: an allow-plugins object of more than maxAllowRules
// string patterns leaves plugin_allowed unknown, but Composer reads it without stopping, so the
// composer.json is not refused and its lock is still used, while a key PHP stores as an integer
// past the cap still refuses it.
func TestAllowPluginsPastTheCapIsNotARefusal(t *testing.T) {
	patterns := make([]string, 0, maxAllowRules+1)
	for index := range maxAllowRules + 1 {
		patterns = append(patterns, `"vendor`+strconv.Itoa(index)+`/*":true`)
	}
	document := func(extra string) []byte {
		return []byte(`{"config":{"lock":false,"allow-plugins":{` + strings.Join(patterns, ",") +
			extra + `}}}`)
	}
	got := readSettings(document(""), true)
	want := settingsLayer{allow: allowLayer{state: layerUnknown},
		lock: lockLayer{state: layerSet, value: false}}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("string patterns past the cap = %+v, want %+v", got, want)
	}
	if got := readSettings(document(`,"0":true`), true); !got.refused {
		t.Errorf("an integer key past the cap = %+v, want refused", got)
	}
}

// TestPluginAllowedBoundsAllocations: deciding plugin_allowed for every plugin row of a file
// against the most patterns two files can merge allocates in proportion to the patterns, not to
// rows times patterns.
func TestPluginAllowedBoundsAllocations(t *testing.T) {
	if raceEnabled {
		t.Skip("the race detector inflates allocations")
	}
	var rules []allowRule
	for index := range 2 * maxAllowRules {
		rules = append(rules, allowRule{pattern: "Vendor" + strconv.Itoa(index) + "/*" +
			strings.Repeat("a*", 100) + "z", allow: true})
	}
	settings := merged{allow: allowLayer{state: layerSet, rules: rules}}
	result := parseResult{}
	for index := range 2000 {
		result.Entries = append(result.Entries, phpEntry{Name: "corp/p" + strconv.Itoa(index),
			Version: "1.0.0", Type: "composer-plugin"})
	}
	allocated := testing.AllocsPerRun(1, func() {
		report := newReporter("")
		report.entries(result, lockFile, settings, false)
	})
	if allocated > 2000 {
		t.Errorf("allocations = %.0f", allocated)
	}
}

// TestRealFixtures: each fixture from a public repository is read as Composer reads it.
func TestRealFixtures(t *testing.T) {
	read := func(path string) []byte {
		data, err := os.ReadFile(filepath.Join("testdata", "real", filepath.FromSlash(path)))
		if err != nil {
			t.Fatal(err)
		}
		return data
	}
	for path, testCase := range map[string]struct {
		prod, dev int
		api       string
		plugins   []string
	}{
		"composer-2.9/symfony-demo/composer.lock": {101, 53, "2.9.0", []string{"symfony/flex", "symfony/runtime"}},
		"composer-2.11/composer/composer.lock":    {30, 6, "2.11.0", nil},
		"composer-1.10/composer/composer.lock":    {15, 8, "1.1.0", nil},
		"composer-2.6/serendipity/composer.lock":  {11, 0, "2.6.0", nil},
	} {
		result := parseLock(read(path))
		prod, dev := 0, 0
		var plugins []string
		for _, entry := range result.Entries {
			if entry.DependencyType == dependencyDev {
				dev++
			} else {
				prod++
			}
			if entry.PluginAPIVersion != testCase.api || entry.Reference == "" || entry.Kind == "" {
				t.Errorf("%s: %+v", path, entry)
			}
			if entry.plugin() == "1" {
				plugins = append(plugins, entry.Name)
			}
		}
		if result.Malformed || result.Dropped+result.DroppedValues > 0 || prod != testCase.prod ||
			dev != testCase.dev || !reflect.DeepEqual(plugins, testCase.plugins) {
			t.Errorf("%s: prod %d dev %d plugins %v, result %+v", path, prod, dev, plugins,
				result.Malformed || result.Dropped+result.DroppedValues > 0)
		}
	}
	installed := parseInstalled(read("composer-2.6/serendipity/bundled-libs/composer/installed.json"),
		installedOtherFile)
	if installed.Malformed || len(installed.Entries) != 11 || installed.Entries[0].DependencyType != "prod" {
		t.Errorf("serendipity install record: %d entries, %+v", len(installed.Entries), installed.Malformed)
	}
	legacy := parseInstalled(read("composer-1/serendipity-htmlarea/installed.json"), installedDefaultFile)
	if legacy.Malformed || len(legacy.Entries) != 1 || legacy.Entries[0].Version != "dev-full/stable" ||
		legacy.Entries[0].DependencyType != "" {
		t.Errorf("composer 1 install record: %+v", legacy)
	}
	for _, path := range []string{"composer-2.9/symfony-demo/composer.json",
		"composer-2.6/serendipity/composer.json"} {
		if layer := readSettings(read(path), true); layer.allow.state != layerSet || len(layer.allow.rules) == 0 {
			t.Errorf("%s: %+v", path, layer)
		}
	}
}

// TestAnEntryWithMirrorsWithholdsItsLocation: a source or dist that lists mirrors, which
// Package::getUrls may put before the recorded URL, withholds the location, counted once, and an
// empty mirrors list, or one whose every mirror has a string url and preferred false, does not.
func TestAnEntryWithMirrorsWithholdsItsLocation(t *testing.T) {
	dist := `"dist":{"type":"zip","url":"https://origin.example/a.zip"%s}`
	source := `"source":{"type":"git","url":"https://origin.example/a.git","reference":"` + refA + `"%s}`
	preferred := `,"mirrors":[{"url":"https://mirror.example/a.zip","preferred":true}]`
	for name, testCase := range map[string]struct {
		members  string
		wantHost string
		dropped  int
	}{
		"dist mirrors":                 {fmt.Sprintf(dist, preferred), "", 1},
		"source mirrors":               {fmt.Sprintf(source, preferred), "", 1},
		"dist mirrors object":          {fmt.Sprintf(dist, `,"mirrors":{"x":{"url":"https://mirror.example/a.zip","preferred":true}}`), "", 1},
		"empty mirrors":                {fmt.Sprintf(dist, `,"mirrors":[]`), "origin.example", 0},
		"an unpreferred dist mirror":   {fmt.Sprintf(dist, `,"mirrors":[{"url":"https://mirror.example/a.zip","preferred":false}]`), "origin.example", 0},
		"an unpreferred source mirror": {fmt.Sprintf(source, `,"mirrors":[{"url":"https://mirror.example/a.git","preferred":false}]`), "origin.example", 0},
		"a mirror with no preferred":   {fmt.Sprintf(dist, `,"mirrors":[{"url":"https://mirror.example/a.zip"}]`), "", 1},
		"one preferred of two mirrors": {fmt.Sprintf(dist, `,"mirrors":[{"url":"https://m.example/a.zip","preferred":false},{"url":"https://n.example/a.zip","preferred":true}]`), "", 1},
		"a repeated preferred key":     {fmt.Sprintf(dist, `,"mirrors":[{"url":"https://m.example/a.zip","preferred":false,"preferred":true}]`), "", 1},
		"no mirrors":                   {fmt.Sprintf(dist, ""), "origin.example", 0},
		"source mirrors beside a dist": {fmt.Sprintf(dist, "") + "," + fmt.Sprintf(source, preferred), "origin.example", 0},
		"dist mirrors beside a source": {fmt.Sprintf(dist, preferred) + "," + fmt.Sprintf(source, ""), "", 1},
		"withheld host mirror":         {`"dist":{"type":"zip","url":"https://0x7f000001/a.zip","mirrors":[{"url":"https://m.example/a.zip","preferred":true}]}`, "", 1},
	} {
		got := parseLock([]byte(`{"packages":[{"name":"a/b","version":"1.0.0",` + testCase.members +
			`}],"packages-dev":[]}`))
		if got.Malformed || len(got.Entries) != 1 {
			t.Errorf("%s: %+v", name, got)
			continue
		}
		entry := got.Entries[0]
		if entry.Host != testCase.wantHost || got.DroppedValues != testCase.dropped ||
			testCase.wantHost == "" && entry.Kind != "" {
			t.Errorf("%s: kind %q host %q dropped %d", name, entry.Kind, entry.Host, got.DroppedValues)
		}
	}
	// An install record's installation-source picks one location, and only its mirrors count.
	for from, members := range map[string]string{
		"source": fmt.Sprintf(dist, preferred) + "," + fmt.Sprintf(source, ""),
		"dist":   fmt.Sprintf(dist, "") + "," + fmt.Sprintf(source, preferred),
	} {
		got := parseInstalled([]byte(`{"packages":[{"name":"a/b","version":"1.0.0",`+members+
			`,"installation-source":"`+from+`"}]}`), installedDefaultFile)
		if got.Malformed || len(got.Entries) != 1 || got.Entries[0].Host != "origin.example" ||
			got.DroppedValues != 0 {
			t.Errorf("installation-source %s: %+v", from, got)
		}
	}
}

// TestAConfigStringWithNULMayStopComposer: a config string with a NUL byte, which PHP's
// filesystem functions refuse, makes a home config.json opaque and a composer.json refused.
func TestAConfigStringWithNULMayStopComposer(t *testing.T) {
	for _, document := range []string{`{"config":{"cache-dir":"\u0000"}}`,
		`{"config":{"data-dir":"/srv/a\u0000b"}}`} {
		if got := readSettings([]byte(document), false); !got.opaque {
			t.Errorf("home %s: not opaque", document)
		}
		if got := readSettings([]byte(document), true); !got.refused {
			t.Errorf("manifest %s: not refused", document)
		}
	}
	if got := readSettings([]byte(`{"config":{"cache-dir":"/srv/cache"}}`), false); got.opaque {
		t.Error("a plain cache-dir is opaque")
	}
}

// TestAPreferredInstallOutsideTheCheckedFormsMayStopComposer: a preferred-install array with an
// integer key, a list with elements, or in a config.json a value that is not a string, makes a
// home config.json opaque and a composer.json refused, and the checked forms do not.
func TestAPreferredInstallOutsideTheCheckedFormsMayStopComposer(t *testing.T) {
	for document, want := range map[string]struct{ homeStops, manifestRefused bool }{
		`{"config":{"preferred-install":{"0":"dist","*":"dist"}}}`: {true, true},
		`{"config":{"preferred-install":{"-5":"source"}}}`:         {true, true},
		`{"config":{"preferred-install":["dist"]}}`:                {true, true},
		`{"config":{"preferred-install":{"*":1}}}`:                 {true, true},
		`{"config":{"preferred-install":{"*":1,"*":"dist"}}}`:      {false, false},
		`{"config":{"preferred-install":{"*":"dist","*":1}}}`:      {true, true},
		`{"config":{"preferred-install":{"*":"dist"}}}`:            {false, false},
		`{"config":{"preferred-install":{"a/*":"source"}}}`:        {false, false},
		`{"config":{"preferred-install":{}}}`:                      {false, false},
		`{"config":{"preferred-install":"auto"}}`:                  {false, false},
	} {
		if got := readSettings([]byte(document), false); got.opaque != want.homeStops {
			t.Errorf("home %s: opaque %v, want %v", document, got.opaque, want.homeStops)
		}
		if got := readSettings([]byte(document), true); got.refused != want.manifestRefused {
			t.Errorf("manifest %s: refused %v, want %v", document, got.refused, want.manifestRefused)
		}
	}
}

// TestARepositoryOutsideTheCheckedFormsMayStopComposer: a composer.json is refused unless every
// `repositories` entry disables a repository or is an object of a type RepositoryFactory::manager
// registers with only the members the table checked for it, each in a form the constructors take,
// on the last of a repeated key. The type matches exactly, as createRepository looks it up, so
// case and white space count and a JSON escape does not.
func TestARepositoryOutsideTheCheckedFormsMayStopComposer(t *testing.T) {
	const git = `"url":"https://git.corp.example.com/a.git"`
	for repositories, refused := range map[string]bool{
		`[{"type":"forgejo","url":"https://codeberg.org/vendor/pkg"}]`:                  true,
		`{"private":{"type":"forgejo",` + git + `}}`:                                    true,
		`[{"type":"vcs",` + git + `,"type":"forgejo"}]`:                                 true,
		`[{"type":"pear","url":"https://pear.corp.example.com"}]`:                       true,
		`[{"type":"artifact","url":"./zips"}]`:                                          true,
		`[{"type":"filesystem",` + git + `}]`:                                           true,
		`[{"type":"VCS",` + git + `}]`:                                                  true,
		`[{"type":" vcs",` + git + `}]`:                                                 true,
		`[{"type":"vcs\n",` + git + `}]`:                                                true,
		`[{"type":1,` + git + `}]`:                                                      true,
		`[{"type":null,` + git + `}]`:                                                   true,
		`[{` + git + `}]`:                                                               true,
		`["https://git.corp.example.com/a.git"]`:                                        true,
		`[null]`:                                                                        true,
		`[true]`:                                                                        true,
		`[1]`:                                                                           true,
		`[[]]`:                                                                          true,
		`[{"packagist.org":false,"wpackagist":false}]`:                                  true,
		`[{"type":"vcs",` + git + `},{"type":"hg"}]`:                                    true,
		`[{"type":"vcs"}]`:                                                              true,
		`[{"type":"vcs","url":1}]`:                                                      true,
		`[{"type":"git","url":"~/src/a"}]`:                                              true,
		`[{"type":"vcs",` + git + `,"only-branches":["main"]}]`:                         true,
		`[{"type":"vcs",` + git + `,"exclude-branches":"main"}]`:                        true,
		`[{"type":"github",` + git + `,"no-api":true}]`:                                 true,
		`[{"type":"vcs",` + git + `,"name":"corp"}]`:                                    true,
		`[{"type":"vcs",` + git + `,"packagist":false}]`:                                true,
		`[{"type":"vcs",` + git + `,"only":["corp/*"],"exclude":[]}]`:                   true,
		`[{"type":"vcs",` + git + `,"only":"corp/*"}]`:                                  true,
		`[{"type":"vcs",` + git + `,"only":[1]}]`:                                       true,
		`[{"type":"vcs",` + git + `,"exclude":{"a":"corp/old"}}]`:                       true,
		`[{"type":"vcs",` + git + `,"canonical":"yes"}]`:                                true,
		`[{"type":"vcs",` + git + `,"canonical":null}]`:                                 true,
		`[{"type":"composer","url":"packagist.corp.example.com"}]`:                      true,
		`[{"type":"composer","url":"https://"}]`:                                        true,
		`[{"type":"composer","url":"https:///packages.json"}]`:                          true,
		`[{"type":"composer","url":"https://packagist.corp.example.com:8443"}]`:         true,
		`[{"type":"composer","url":"https://user@packagist.corp.example.com"}]`:         true,
		`[{"type":"composer","url":"HTTPS://packagist.corp.example.com"}]`:              true,
		`[{"type":"composer","url":"https://packagist.corp.example.com","filter":"x"}]`: true,
		`[{"type":"composer","url":"https://packagist.corp.example.com","options":{}}]`: true,
		`[{"type":"path"}]`:                                                             true,
		`[{"type":"path","url":"../lib","options":"x"}]`:                                true,
		`[{"type":"path","url":"../lib","options":[]}]`:                                 true,
		`[{"type":"package"}]`:                                                          true,
		`[{"type":"package","package":"corp/a"}]`:                                       true,
		`[{"type":"package","package":{},"url":"https://corp.example.com"}]`:            true,
		`[]`:                        false,
		`{}`:                        false,
		`[{"packagist.org":false}]`: false,
		`{"packagist.org":false,"0":{"wpackagist":false}}`:                                    false,
		`[{"type":"vcs",` + git + `}]`:                                                        false,
		`[{"type":"git",` + git + `},{"type":"github",` + git + `}]`:                          false,
		`[{"type":"gitlab",` + git + `},{"type":"bitbucket",` + git + `}]`:                    false,
		`[{"type":"git-bitbucket",` + git + `},{"type":"hg",` + git + `}]`:                    false,
		`[{"type":"svn",` + git + `},{"type":"fossil",` + git + `}]`:                          false,
		`[{"type":"perforce","url":"perforce.corp.example.com:1666"}]`:                        false,
		`[{"type":"v\u0063s",` + git + `}]`:                                                   false,
		`[{"type":"forgejo",` + git + `,"type":"vcs"}]`:                                       false,
		`[{"type":"vcs","url":1,` + git + `}]`:                                                false,
		`{"a":{"type":"forgejo",` + git + `},"a":{"type":"vcs",` + git + `}}`:                 false,
		`[{"type":"vcs",` + git + `,"canonical":false,"exclude":["corp/old"]}]`:               false,
		`[{"type":"composer","url":"https://packagist.corp.example.com/"}]`:                   false,
		`[{"type":"composer","url":"http://packagist.corp.example.com/p?x#y"}]`:               false,
		`[{"type":"composer","url":"https://wpackagist.org","only":["wpackagist-plugin/*"]}]`: false,
		`[{"type":"path","url":"packages/*","options":{"symlink":true}}]`:                     false,
		`[{"type":"path","url":""}]`:                                                          false,
		`[{"type":"package","package":{"name":"corp/a","version":"1.0.0"}}]`:                  false,
		`[{"type":"package","package":[]}]`:                                                   false,
	} {
		if got := readSettings([]byte(`{"repositories":`+repositories+`}`), true); got.refused != refused {
			t.Errorf("%s: refused %v, want %v", repositories, got.refused, refused)
		}
	}
}

// TestReferenceForms: a commit ID, and a tag or Subversion path in the form packages.drupal.org and
// wpackagist.org write, are references. A branch name, a number, an abbreviated or longer commit
// ID, a path outside the forms and a value with a secret's form are not.
func TestReferenceForms(t *testing.T) {
	for reference, want := range map[string]bool{
		refA: true, strings.Repeat("a", 64): true, "5.1.1": true, "v3.7.1": true, "8.x-1.5": true,
		"7.x-3.0-beta1": true, "8.x-1.x-dev": true, "tags/1.16.1": true, "tags/2": true, "trunk": true,
		"branches/1.2": true, "branches/4.x": true, "1.0.0-RC.1": true, "v2": true, "1.0.0-alpha1-dev": true,
		"2024.01.15": true,
		"":           false, "main": false, "master": false, "HEAD": false, "1234567": false, "12": false,
		refA[:12]: false, refA + "0": false, strings.ToUpper(refA): false, "1a2345": false,
		"trunk/@1234": false, "/trunk/": false, "trunk/x": false, "tags/": false, "tags/../1.0": false,
		"tags/1.0/x": false, "tags/main": false, "TAGS/1.0": false, "1.0.0\n": false, "1.0.0 ": false,
		"1.0.0-\u017ftable": false, "1.0.0+build": false, "1.0.0-secret": false, "123456789.0": false,
		"ghp_" + strings.Repeat("a", 36): false, "v1.0.0-ghp_" + strings.Repeat("a", 36): false,
		"tags/" + strings.Repeat("0123abcd", 5): false, "1.2.3.4.5.6": false,
	} {
		var result parseResult
		entry, listed, refused := readEntry([]byte(`{"name":"a/b","version":"1.0.0","dist":{"type":"zip",`+
			`"url":"https://h.example.com/x.zip","reference":`+strconv.Quote(reference)+`}}`), false, &result)
		wantDropped := 1
		if want || reference == "" {
			wantDropped = 0
		}
		if !listed || refused || (entry.Reference == reference) != (want || reference == "") ||
			result.DroppedValues != wantDropped {
			t.Errorf("%q: reference %q, %d dropped", reference, entry.Reference, result.DroppedValues)
		}
	}
}

// TestATagReferenceStillWithholdsARewrittenHost: a dist on a host Url::updateDistReference rewrites
// keeps its host withheld when its reference is a tag, as FileDownloader passes any reference.
func TestATagReferenceStillWithholdsARewrittenHost(t *testing.T) {
	var result parseResult
	entry, _, _ := readEntry([]byte(`{"name":"a/b","version":"1.0.0","dist":{"type":"zip",`+
		`"url":"https://github.com/a/b/archive/v3.7.1.zip","reference":"v3.7.1"}}`), false, &result)
	if entry.Reference != "v3.7.1" || entry.Kind != kindRemote || entry.Host != "" || result.DroppedValues != 1 {
		t.Errorf("entry %+v, %d dropped", entry, result.DroppedValues)
	}
}

// TestLinkConstraintForms: an install record's entry is confirmed only when every string link
// constraint has a form VersionParser::parseConstraints accepts, as the real fixtures write them,
// and any other form, refused or not modeled, leaves it unconfirmed.
func TestLinkConstraintForms(t *testing.T) {
	for constraint, want := range map[string]bool{
		"*": true, "^1.0": true, "~1.2.3.4": true, ">=7.2.5": true, "<2.5": true, "!=1.0": true,
		"=1.0": true, "1.0.0": true, "2.*": true, "1.0.*": true, "^1|^2|^3": true,
		"^7.2.5 || ^8.0": true, "^7.5.20 | ^8.5.22": true, "~2.2.20||~2.15.1": true,
		">=2.0,<3.0": true, ">=2.0, <3.0": true, ">=2.0 <3.0": true, "<5.2|>=7": true,
		"^1.4@stable": true, "~1.0@dev": true, "@stable": true, "*@dev": true,
		"1.0.0-RC1": true, "^2.0-beta1": true, "^1.0-dev": true, "dev-main": true,
		"dev-master#e9e2b905821ba0a5b59dab1a8eaf40634ce9cd49": true, "1.0.x-dev": true,
		"dev-feature/a.b@dev": true, "^1.0 || dev-main": true, "self.version": true,
		"": false, "not a constraint": false, "~>1.0": false, "^": false,
		" ^1.0": false,
		"^1.0 ": false, "123456": false, "^1.0,,^2.0": false, "dev-atlas ^1.0": false,
		"^1.0 || ": false, "@foo": false,
		// A `v` prefix, an `x` wildcard and spaces after a comparison operator.
		"v1.0": true, "^v9.0": true, "~v1.2": true, ">=v1.0,<v2.0": true, "v2.*": true,
		"v1.0.x-dev": true, "4.x": true, "4.X": true, "1.2.3.x": true, "4.x@dev": true,
		"4.x|5.x": true, ">= 1.0": true, ">=  1.0": true, "< 2.0": true, "!= 1.0": true, "= 1.0": true,
		">= 1.0 < 2.0": true, ">= 1.0, < 2.0": true, ">= 5.3 || < 4.0": true, ">= 1.0@dev": true,
		">= v1.0":   true,
		"8.0 - 8.4": true, "v1.0 - v2.0": true, "^4.8.35 || ^5.7 || 6.5 - 8": true,
		"1.0-beta1 - 2.0-dev": true,
		// Spaces beside a `|`, a trailing `.`, `-DEV`, a `.` before a modifier's number, and the
		// forms next to them.
		"^2.5.7 || ^3.1.5 ||  ^4.0": true, "^10.5.5  || ^11.0.0": true, "^1  |  ^2": true, "^1.0.": true,
		"1.": true, "^1.0.@dev": true, ">=5.3,<8.0-DEV": true, "1.x-DEV": true, "1.0.0-alpha.2 | ^1.0": true,
		"^1.0-RC.1-dev": true, "^1.10.0alpha2": true, "2.0.*@ALPHA": true, "== 2.4.7.0": true, "==1.0": true,
		"^3.0|^4.x-dev": true, "~5.0.x-dev": true,
		// An alias, whose left side alone decides.
		"dev-master as 1.x-dev": true, "dev-master#2c025848417c1135031fdf9c728ee53d0a7ceaee as 3.0.999": true,
		"^1.0 as 2.0": true, "1.0@dev as 2.0": true, ">= 1.0 as 2.0": true, "dev-a as dev-b || ^1.0": true,
		"~>1.0 as 2.0": false, "main as 1.0": false, "4.xx as 1.0": false, "123456 as 1.0": false,
		"1.0 as": false, "as 1.0": false, "1.0 as ": false, "1.0 as 2.0 as 3.0": false, "1.0as 2.0": false,
		"1.0 as 2.0 ^3.0": false, "1.0 - 2.0 as 3.0": false, "^ 1.0 as 2.0": false, "1.0 AS 2.0": false,
		"^1.0 ||| ^2.0": false, "^1.0 | | ^2.0": false, "|| ^1.0": false, "1..0": false, "1.0..": false,
		"^.": false, "1.0.-": false, "1.0-alpha.": false, "1.0-alpha..2": false, "1.0-gamma.2": false,
		"1.0-.2": false, "1.0-DEVX": false, "^1.0 -DEV": false, "=== 1.0": false, "=> 1.0": false,
		"^4.x-devel": false, "^x-dev": false, "^1.2.3.4.x-dev": false, "1.0@BOGUS": false, "@\u017ftable": false,
		// The near forms parseConstraints refuses, and hyphen ranges it reads that are not checked.
		"8.0 -8.4": false, "8.0- 8.4": false, "8.0 - ": false, " - 8.4": false, "8.0 - 8.*": false,
		"8.x - 9.0": false, "^8.0 - 8.4": false, ">=8.0 - 8.4": false, "8.0 - 8.4@dev": false,
		"8.0 - 8.4 - 8.5": false, "8.0 - dev-main": false, "123456 - 200000": false,
		"8.0  -  8.4": false, "8.0 - 8.4 !=8.2": false,
		"vv1.0": false, "v": false, "v 1.0": false, "V4.x": false, "x4": false, "4.xx": false,
		"4x": false, "4.x.1": false, ">=4.x": false, ">= 4.x": false, "^4.x": false, "~4.x": false,
		"1.2.3.4.x": false, ">= *": false, ">=": false, ">= ": false, "^ 1.0": false, "~ 1.0": false,
		"> = 1.0": false, ">= ^1.0": false, ">= >= 1.0": false, ">= , 1.0": false,
	} {
		raw := []byte(strconv.Quote(constraint))
		if got := linkConstraintOK(raw, []byte(`"3.9.0"`)); got != want {
			t.Errorf("%q: confirmed %v, want %v", constraint, got, want)
		}
	}
	if linkConstraintOK([]byte(`"self.version"`), []byte(`"~>1.0"`)) ||
		linkConstraintOK([]byte(`"self.version"`), []byte(`1`)) {
		t.Error("self.version confirmed for a version outside the forms")
	}
	if !linkConstraintOK([]byte(`"self.version"`), []byte(`"v9.45.0"`)) {
		t.Error("self.version not confirmed for a version with a v prefix")
	}
	if !linkConstraintOK([]byte(`"dev-a\/b"`), nil) {
		t.Error("an escaped slash is not decoded")
	}
	for document, want := range map[string]bool{
		`{"require":{"a/b":"^1.0","c/d":1},"conflict":["<2.0"]}`: true,
		`{"require-dev":{"a/b":"nope"}}`:                         false,
		`{"provide":["nope"]}`:                                   false,
		`{"replace":{"a/b":"^1.0","a/b":"nope"}}`:                false,
		`{"require":"nope"}`:                                     true,
	} {
		members, _ := readMembers([]byte(document))
		if got := linksConfirmed(members, []byte(`"1.0.0"`)); got != want {
			t.Errorf("%s: confirmed %v, want %v", document, got, want)
		}
	}
}

// TestLinksConfirmedReadsTheLastOfARepeatedKey: json_decode keeps the last value of a repeated
// link key, which is the one ArrayLoader::parseLinks passes to createLink, so a refused earlier
// value does not leave the entry unconfirmed in any of the five link fields, a refused last value
// does, and an object with more failing keys than phpValuesAll tracks is unconfirmed.
func TestLinksConfirmedReadsTheLastOfARepeatedKey(t *testing.T) {
	for _, field := range []string{"require", "require-dev", "conflict", "provide", "replace"} {
		for links, want := range map[string]bool{
			`{"c/d":"nope","c/d":"^1.0"}`: true,
			`{"c/d":"^1.0","c/d":"nope"}`: false,
			`{"c/d":"nope","c/d":1}`:      true,
			`{"c/d":"nope","C/D":"^1.0"}`: false,
		} {
			document := `{"` + field + `":` + links + `}`
			members, _ := readMembers([]byte(document))
			if got := linksConfirmed(members, []byte(`"1.0.0"`)); got != want {
				t.Errorf("%s: confirmed %v, want %v", document, got, want)
			}
		}
	}
	var many strings.Builder
	for index := 0; index <= maxFailingKeys; index++ {
		fmt.Fprintf(&many, `"c/d%d":"nope",`, index)
	}
	for index := 0; index <= maxFailingKeys; index++ {
		fmt.Fprintf(&many, `"c/d%d":"^1.0",`, index)
	}
	members, _ := readMembers([]byte(`{"require":{` + strings.TrimSuffix(many.String(), ",") + `}}`))
	if linksConfirmed(members, []byte(`"1.0.0"`)) {
		t.Error("an object past the failing key limit is confirmed")
	}
}

// TestInstalledScalarVersionLeavesTheRecordUnconfirmed: an install record's entry whose version
// is not a string leaves the record unconfirmed, as createObject may fail to normalize the cast
// version and Composer then stops before it reads composer.lock; a lock file's entry is still
// listed with the version withheld.
func TestInstalledScalarVersionLeavesTheRecordUnconfirmed(t *testing.T) {
	for _, version := range []string{`false`, `-1`, `true`, `1`} {
		document := `{"packages":[{"name":"a/b","version":` + version + `}],"dev":true,"dev-package-names":[]}`
		result := parseInstalled([]byte(document), installedDefaultFile)
		if len(result.Entries) != 1 || !result.Entries[0].RecordUnconfirmed {
			t.Errorf("version %s: entries %+v", version, result.Entries)
		}
	}
	result := parseInstalled([]byte(`{"packages":[{"name":"a/b","version":"1.0.0"}],"dev":true,"dev-package-names":[]}`),
		installedDefaultFile)
	if len(result.Entries) != 1 || result.Entries[0].RecordUnconfirmed {
		t.Errorf("string version: entries %+v", result.Entries)
	}
}

// TestAutoloadForms: each autoload form registerPackage reads at 2.11.4 is confirmed only in the
// forms autoloadConfirmed lists, so one Composer may stop on, such as a path that is an array, a
// PSR-4 prefix without a trailing backslash or a namespace key PHP stores as an integer, is not,
// and a member parseAutoloadsType skips is. Only an install record's entry is marked.
func TestAutoloadForms(t *testing.T) {
	for autoload, want := range map[string]bool{
		`null`:     true,
		`[]`:       true,
		`["src/"]`: true,
		`{}`:       true,
		`{"psr-4":{"A\\B\\":"src/","\\":["a",""]}}`:                           true,
		`{"psr-4":{"\\A\\":"src/"}}`:                                          true,
		`{"psr-4":{"A\\":"x"},"psr-4":"skipped"}`:                             true,
		`{"psr-4":{"A\\":[["src/"]]}}`:                                        false,
		`{"psr-4":{"A":"src/"}}`:                                              false,
		`{"psr-4":{"A\\":1}}`:                                                 false,
		`{"psr-4":{"A\\":{"x":"src/"}}}`:                                      false,
		`{"psr-4":["src/"]}`:                                                  false,
		`{"psr-4":{"A\\":[["x"]],"A\\":"src/"}}`:                              true,
		`{"psr-4":{"A\\":"src/","A\\":[["x"]]}}`:                              false,
		`{"psr-4":{"A\\":"a\u0000b"}}`:                                        false,
		`{"psr-0":{"Twig_":"lib/","":"x","Foo":["a"]}}`:                       true,
		`{"psr-0":{"5":"lib/"}}`:                                              false,
		`{"psr-0":{"\\5":"lib/"}}`:                                            false,
		`{"psr-0":{"-1":"lib/"}}`:                                             false,
		`{"classmap":["src/",""],"exclude-from-classmap":["/Tests/","**/x"]}`: true,
		`{"classmap":["src/*/"]}`:                                             false,
		`{"classmap":["src/\u002a"]}`:                                         false,
		`{"classmap":[["src/"]]}`:                                             false,
		`{"classmap":{"a":"src/"}}`:                                           false,
		`{"files":["a.php"]}`:                                                 true,
		`{"files":[""]}`:                                                      false,
		`{"files":[1]}`:                                                       false,
		`{"exclude-from-classmap":[1]}`:                                       false,
		`{"files":"a.php","classmap":5,"psr-0":true,"psr-4":null,"exclude-from-classmap":{}}`: true,
		`{"psr-5":[[1]],"other":{"a":[[1]]}}`:                                                 true,
	} {
		if got := autoloadConfirmed([]byte(autoload), nil); got != want {
			t.Errorf("%s: confirmed %v, want %v", autoload, got, want)
		}
	}
	entry := `{"name":"a/b","version":"1.0.0","autoload":{"psr-4":{"A\\":[["src/"]]}}}`
	installed := parseInstalled([]byte(`{"packages":[`+entry+`],"dev":true,"dev-package-names":[]}`),
		installedDefaultFile)
	lock := parseLock([]byte(`{"packages":[` + entry + `],"packages-dev":[]}`))
	if len(installed.Entries) != 1 || !installed.Entries[0].AutoloadUnconfirmed ||
		len(lock.Entries) != 1 || lock.Entries[0].AutoloadUnconfirmed {
		t.Errorf("install record %+v, lock file %+v", installed.Entries, lock.Entries)
	}
}

// TestAutoloadTargetDir: parseAutoloadsType puts a package's target-dir before a files, classmap or
// exclude-from-classmap path it cannot read below the install path, so a target-dir with `*`
// before a classmap path, or with a NUL character before a classmap or files path, leaves the
// install record entry's autoload unconfirmed, and a target-dir with neither, a null one, or one
// before a PSR-4 or exclude-from-classmap path or an empty list does not.
func TestAutoloadTargetDir(t *testing.T) {
	for members, unconfirmed := range map[string]bool{
		`"target-dir":"a*b","autoload":{"classmap":["src"]}`:                      true,
		`"target-dir":"a\u002ab","autoload":{"classmap":["src"]}`:                 true,
		`"target-dir":"a\u0000b","autoload":{"classmap":["src"]}`:                 true,
		`"target-dir":"a\u0000b","autoload":{"files":["a.php"]}`:                  true,
		`"target-dir":"x","target-dir":"a*b","autoload":{"classmap":["src"]}`:     true,
		`"target-dir":"a*b","target-dir":"x","autoload":{"classmap":["src"]}`:     false,
		`"target-dir":"Symfony/Component/Yaml","autoload":{"classmap":["src"]}`:   false,
		`"target-dir":"a*b","autoload":{"files":["a.php"]}`:                       false,
		`"target-dir":"a*b","autoload":{"psr-4":{"A\\":"src/"}}`:                  false,
		`"target-dir":"a\u0000b","autoload":{"exclude-from-classmap":["Tests/"]}`: false,
		`"target-dir":"a*b","autoload":{"classmap":[]}`:                           false,
		`"target-dir":null,"autoload":{"classmap":["src"],"files":["a.php"]}`:     false,
	} {
		entry := `{"name":"a/b","version":"1.0.0",` + members + `}`
		got := parseInstalled([]byte(`{"packages":[`+entry+`],"dev":true,"dev-package-names":[]}`),
			installedDefaultFile)
		if len(got.Entries) != 1 || got.Entries[0].AutoloadUnconfirmed != unconfirmed {
			t.Errorf("%s: %+v, want unconfirmed %v", members, got, unconfirmed)
		}
	}
}

// TestPluginAPIRequirementInAnyCase: parseLinks lowercases each string-valued link target, so a
// composer-plugin's composer-plugin-api requirement in another ASCII letter case is confirmed, and
// one whose only value is not a string, or whose key folds only outside ASCII, is not.
func TestPluginAPIRequirementInAnyCase(t *testing.T) {
	for require, want := range map[string]bool{
		`{"composer-plugin-api":"^2.0"}`:                         true,
		`{"COMPOSER-PLUGIN-API":"^2.0"}`:                         true,
		`{"Composer-Plugin-Api":"^2.0","composer-plugin-api":1}`: true,
		`{"COMPOSER-PLUGIN-API":1}`:                              false,
		`{"composer-plugin-api":"^2.0","composer-plugin-api":1}`: false,
		`{"composer-plug\u0130n-api":"^2.0"}`:                    false,
		`["composer-plugin-api"]`:                                false,
	} {
		members, _ := readMembers([]byte(`{"type":"composer-plugin","require":` + require + `}`))
		if api, _ := pluginRegistrable(members); api != want {
			t.Errorf("%s: confirmed %v, want %v", require, api, want)
		}
	}
}

// TestEveryArrayLoaderFieldType: each member ArrayLoader::load reads from a lock file's or an
// install record's package entry at 2.11.4, in each JSON type. A type Composer refuses, with a
// TypeError, a thrown warning or notice, or an UnexpectedValueException, refuses the file, one it
// guards, casts or skips is listed, and one whose refusal depends on what the table does not
// model drops the entry, counted.
func TestEveryArrayLoaderFieldType(t *testing.T) {
	const (
		listed  = "listed"
		refused = "refused"
		dropped = "dropped"
	)
	with := func(member string) string { return `"name":"a/b","version":"1.0.0",` + member }
	dev := func(member string) string { return `"name":"a/b","version":"dev-main",` + member }
	cases := map[string]struct{ members, want string }{
		"name string":                 {`"name":"a/b","version":"1.0.0"`, listed},
		"name number":                 {`"name":1,"version":"1.0.0"`, refused},
		"name true":                   {`"name":true,"version":"1.0.0"`, refused},
		"name object":                 {`"name":{},"version":"1.0.0"`, refused},
		"name list":                   {`"name":[],"version":"1.0.0"`, refused},
		"name null":                   {`"name":null,"version":"1.0.0"`, refused},
		"version number":              {`"name":"a/b","version":1`, listed},
		"version float":               {`"name":"a/b","version":1.5`, listed},
		"version true":                {`"name":"a/b","version":true`, listed},
		"version false":               {`"name":"a/b","version":false`, listed},
		"version list":                {`"name":"a/b","version":[]`, refused},
		"version object":              {`"name":"a/b","version":{}`, refused},
		"version null":                {`"name":"a/b","version":null`, refused},
		"version_normalized number":   {with(`"version_normalized":1`), listed},
		"version_normalized list":     {with(`"version_normalized":[]`), listed},
		"type string":                 {with(`"type":"library"`), listed},
		"type null":                   {with(`"type":null`), listed},
		"type number":                 {with(`"type":1`), refused},
		"type true":                   {with(`"type":true`), refused},
		"type list":                   {with(`"type":[]`), refused},
		"type object":                 {with(`"type":{}`), refused},
		"target-dir string":           {with(`"target-dir":"x"`), listed},
		"target-dir number":           {with(`"target-dir":1`), refused},
		"target-dir false":            {with(`"target-dir":false`), refused},
		"target-dir list":             {with(`"target-dir":[]`), refused},
		"extra list":                  {with(`"extra":[]`), listed},
		"extra string":                {with(`"extra":"x"`), listed},
		"extra number":                {with(`"extra":1`), listed},
		"bin string":                  {with(`"bin":"x"`), listed},
		"bin list of strings":         {with(`"bin":["x"]`), listed},
		"bin object of strings":       {with(`"bin":{"a":"x"}`), listed},
		"bin number":                  {with(`"bin":1`), refused},
		"bin false":                   {with(`"bin":false`), refused},
		"bin list with a number":      {with(`"bin":["x",1]`), refused},
		"bin object with a list":      {with(`"bin":{"a":[]}`), refused},
		"installation-source string":  {with(`"installation-source":"dist"`), listed},
		"installation-source number":  {with(`"installation-source":1`), refused},
		"installation-source list":    {with(`"installation-source":[]`), refused},
		"default-branch number":       {with(`"default-branch":1`), listed},
		"default-branch list":         {with(`"default-branch":[]`), listed},
		"default-branch true":         {dev(`"default-branch":true`), listed},
		"source object":               {with(`"source":{"type":"git","url":"u","reference":"r"}`), listed},
		"source string":               {with(`"source":"x"`), refused},
		"source number":               {with(`"source":1`), refused},
		"source list":                 {with(`"source":["git","u","r"]`), refused},
		"source type number":          {with(`"source":{"type":1,"url":"u","reference":"r"}`), refused},
		"source url list":             {with(`"source":{"type":"git","url":[],"reference":"r"}`), refused},
		"source reference number":     {with(`"source":{"type":"git","url":"u","reference":1}`), listed},
		"source reference list":       {with(`"source":{"type":"git","url":"u","reference":[]}`), refused},
		"source mirrors list":         {with(`"source":{"type":"git","url":"u","reference":"r","mirrors":[]}`), listed},
		"source mirrors string":       {with(`"source":{"type":"git","url":"u","reference":"r","mirrors":"x"}`), refused},
		"dist object":                 {with(`"dist":{"type":"zip","url":"u"}`), listed},
		"dist string":                 {with(`"dist":"x"`), refused},
		"dist type number":            {with(`"dist":{"type":1,"url":"u"}`), refused},
		"dist url object":             {with(`"dist":{"type":"zip","url":{}}`), refused},
		"dist reference number":       {with(`"dist":{"type":"zip","url":"u","reference":1}`), listed},
		"dist reference object":       {with(`"dist":{"type":"zip","url":"u","reference":{}}`), refused},
		"dist shasum null":            {with(`"dist":{"type":"zip","url":"u","shasum":null}`), listed},
		"dist shasum number":          {with(`"dist":{"type":"zip","url":"u","shasum":1}`), refused},
		"dist mirrors string":         {with(`"dist":{"type":"zip","url":"u","mirrors":"x"}`), refused},
		"suggest object of strings":   {with(`"suggest":{"c/d":"x"}`), listed},
		"suggest string":              {with(`"suggest":"x"`), listed},
		"suggest number":              {with(`"suggest":1`), listed},
		"suggest object with number":  {with(`"suggest":{"c/d":1}`), refused},
		"suggest object with null":    {with(`"suggest":{"c/d":null}`), refused},
		"suggest list with number":    {with(`"suggest":["x",1]`), refused},
		"autoload object":             {with(`"autoload":{}`), listed},
		"autoload string":             {with(`"autoload":"x"`), refused},
		"autoload-dev list":           {with(`"autoload-dev":[]`), listed},
		"autoload-dev number":         {with(`"autoload-dev":1`), refused},
		"include-path list":           {with(`"include-path":["x"]`), listed},
		"include-path true":           {with(`"include-path":true`), refused},
		"php-ext object":              {with(`"php-ext":{}`), listed},
		"php-ext string":              {with(`"php-ext":"x"`), refused},
		"time number":                 {with(`"time":1`), listed},
		"time list":                   {with(`"time":[]`), listed},
		"published-time true":         {with(`"published-time":true`), listed},
		"notification-url string":     {with(`"notification-url":"u"`), listed},
		"notification-url zero":       {with(`"notification-url":0`), listed},
		"notification-url empty list": {with(`"notification-url":[]`), listed},
		"notification-url number":     {with(`"notification-url":1`), refused},
		"notification-url true":       {with(`"notification-url":true`), refused},
		"notification-url list":       {with(`"notification-url":["u"]`), refused},
		"archive object":              {with(`"archive":{"name":"x","exclude":["y"]}`), listed},
		"archive string":              {with(`"archive":"x"`), listed},
		"archive name zero":           {with(`"archive":{"name":0}`), listed},
		"archive name number":         {with(`"archive":{"name":1}`), refused},
		"archive name list":           {with(`"archive":{"name":["x"]}`), refused},
		"archive exclude string":      {with(`"archive":{"exclude":"x"}`), refused},
		"scripts reserved name":       {with(`"scripts":{"composer":"x","a":1}`), listed},
		"scripts string":              {with(`"scripts":"x"`), listed},
		"description number":          {with(`"description":1`), listed},
		"homepage list":               {with(`"homepage":[]`), listed},
		"keywords scalars":            {with(`"keywords":["a",1,null,true]`), listed},
		"keywords string":             {with(`"keywords":"x"`), listed},
		"keywords list in a list":     {with(`"keywords":[["x"]]`), refused},
		"keywords object in object":   {with(`"keywords":{"a":{}}`), refused},
		"license number":              {with(`"license":5`), listed},
		"license list":                {with(`"license":[]`), listed},
		"authors string":              {with(`"authors":"x"`), listed},
		"support number":              {with(`"support":1`), listed},
		"funding string":              {with(`"funding":"x"`), listed},
		"abandoned list":              {with(`"abandoned":[]`), listed},
		"transport-options string":    {with(`"transport-options":"x"`), listed},
		"branch-alias string target":  {dev(`"extra":{"branch-alias":{"dev-main":"1.0.x-dev"}}`), listed},
		"branch-alias true target":    {dev(`"extra":{"branch-alias":{"dev-main":true}}`), refused},
		"branch-alias null target":    {dev(`"extra":{"branch-alias":{"dev-main":null}}`), refused},
		"branch-alias float target":   {dev(`"extra":{"branch-alias":{"dev-main":1.5}}`), refused},
		"branch-alias object target":  {dev(`"extra":{"branch-alias":{"dev-main":{}}}`), refused},
		"branch-alias list of lists":  {dev(`"extra":{"branch-alias":[["1.0.x-dev"]]}`), refused},
		"branch-alias replaced first": {dev(`"extra":{"branch-alias":{"dev-main":true,"dev-main":"1.0.x-dev"}}`), listed},
		"branch-alias later target":   {dev(`"extra":{"branch-alias":{"dev-main":"1.0.x-dev","x":true}}`), dropped},
		"branch-alias -dev version":   {`"name":"a/b","version":"1.0.x-dev","extra":{"branch-alias":{"a":true}}`, refused},
		"branch-alias stable version": {with(`"extra":{"branch-alias":{"a":true}}`), listed},
		"branch-alias DEV- version":   {`"name":"a/b","version":"DEV-main","extra":{"branch-alias":{"a":true}}`, listed},
		"branch-alias number version": {`"name":"a/b","version":1,"extra":{"branch-alias":{"a":true}}`, listed},
		"branch-alias string":         {dev(`"extra":{"branch-alias":"x"}`), listed},
		"branch-alias empty":          {dev(`"extra":{"branch-alias":{}}`), listed},
		"branch-alias in a list":      {dev(`"extra":[{"branch-alias":{"a":true}}]`), listed},
	}
	for _, link := range []string{"require", "require-dev", "conflict", "provide", "replace"} {
		for name, testCase := range map[string]struct{ value, want string }{
			"object":                  {`{"c/d":"^1.0"}`, listed},
			"object with a number":    {`{"c/d":1}`, listed},
			"string":                  {`"x"`, listed},
			"number":                  {`1`, listed},
			"list after a number":     {`[1,"^1.0"]`, listed},
			"key 0 number":            {`{"0":1}`, listed},
			"key 0 replaced":          {`{"0":"^1.0","0":1}`, listed},
			"list of a string":        {`["^1.0"]`, refused},
			"key 0 string":            {`{"0":"^1.0"}`, refused},
			"key 0 replaced string":   {`{"0":1,"0":"^1.0"}`, refused},
			"escaped key 0 string":    {`{"0":"^1.0"}`, refused},
			"key 00 string":           {`{"00":"^1.0"}`, listed},
			"key 0 after other names": {`{"c/d":"^1.0","0":"^2.0"}`, refused},
		} {
			cases[link+" "+name] = struct{ members, want string }{with(`"` + link + `":` + testCase.value), testCase.want}
		}
	}
	for name, testCase := range cases {
		entry := `{` + testCase.members + `}`
		for format, got := range map[string]parseResult{
			"lock":    parseLock([]byte(`{"packages":[` + entry + `],"packages-dev":[]}`)),
			"install": parseInstalled([]byte(`{"packages":[`+entry+`]}`), "vendor/composer/installed.json"),
		} {
			outcome := listed
			switch {
			case got.Malformed:
				outcome = refused
			case len(got.Entries) == 0 && got.Dropped == 1:
				outcome = dropped
			case len(got.Entries) != 1 || got.Dropped != 0 || got.Unsupported:
				outcome = fmt.Sprintf("%+v", got)
			}
			if outcome != testCase.want {
				t.Errorf("%s in an %s entry: %s, want %s", name, format, outcome, testCase.want)
			}
		}
	}
}

// TestRootAutoloadForms: a composer.json's autoload has the forms an install record entry's has,
// except that `files`, which registerPackage empties, and `target-dir`, which it puts before no path
// of the root package, do not count.
func TestRootAutoloadForms(t *testing.T) {
	for manifest, want := range map[string]bool{
		`{}`: true,
		`{"autoload":{"psr-4":{"App\\":"src/"},"classmap":["database/"],"files":["a.php"]}}`: true,
		`{"autoload":{"files":[""]},"target-dir":"a*"}`:                                      true,
		`{"autoload":{"files":[1]}}`:                                                         true,
		`{"autoload":{"classmap":["src/"]},"target-dir":"a*"}`:                               true,
		`{"autoload-dev":{"classmap":["missing*/"]}}`:                                        true,
		` {"autoload":{"classmap":["src/"]},"autoload":{"psr-4":{"App\\":"src/"}}}`:          true,
		`{"autoload":{"classmap":["missing*/"]}}`:                                            false,
		`{"autoload":{"psr-4":{"App":"src/"}}}`:                                              false,
		`{"autoload":{"psr-0":{"0":"src/"}}}`:                                                false,
		`{"autoload":{"psr-4":{"App\\":[["src/"]]}}}`:                                        false,
		`{"autoload":{"exclude-from-classmap":[1]}}`:                                         false,
		` {"autoload":{"psr-4":{}},"autoload":{"classmap":["missing*/"]}}`:                   false,
	} {
		result := parseFile(manifestFile, []byte(manifest)).Value
		if result.AutoloadUnconfirmed == want {
			t.Errorf("%s: confirmed %v, want %v", manifest, !result.AutoloadUnconfirmed, want)
		}
	}
	if parseFile(manifestFile, []byte(`[`)).Value.AutoloadUnconfirmed {
		t.Error("a composer.json that is not JSON has its autoload checked")
	}
}
