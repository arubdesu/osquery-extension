package nix_packages

import (
	"strings"
	"testing"
)

const (
	testStore      = "/nix/store"
	ripgrepPath    = testStore + "/0c7rhnxzkq9rsy6ig4g0dkawp5kz8b2f-ripgrep-15.1.0"
	ripgrepManPath = testStore + "/1c7rhnxzkq9rsy6ig4g0dkawp5kz8b2f-ripgrep-15.1.0-man"
	lockedRipgrep  = "github:NixOS/nixpkgs/" + revA + "?narHash=sha256-V1h85lUaJBQoHFrB2vpXZOE0Ju1MYSnIpsehoVZYlDo%3D"
)

// element builds one manifest element.
func element(paths []string, extra string) string {
	quoted := make([]string, 0, len(paths))
	for _, path := range paths {
		quoted = append(quoted, `"`+path+`"`)
	}
	return `{"active":true,"priority":5,"storePaths":[` + strings.Join(quoted, ",") + `]` + extra + `}`
}

// sourced is the source members `nix profile` writes for an element from nixpkgs.
func sourced(locked, original string) string {
	return `,"attrPath":"legacyPackages.aarch64-darwin.ripgrep","originalUrl":"` + original +
		`","url":"` + locked + `","outputs":null`
}

// TestParseManifestVersion3: a version 3 manifest lists each store path of each element under the
// element's name, with the package name and version from the store path's name and the source of
// its locked flake reference.
func TestParseManifestVersion3(t *testing.T) {
	data := `{"version":3,"elements":{"ripgrep":` +
		element([]string{ripgrepPath, ripgrepManPath}, sourced(lockedRipgrep, "flake:nixpkgs")) + `}}`
	result := parseManifest([]byte(data), testStore)
	if len(result.Entries) != 2 || result.Unchecked+result.Dropped+result.DroppedValues != 0 {
		t.Fatalf("%+v", result)
	}
	first, second := result.Entries[0], result.Entries[1]
	if first.Name != "ripgrep" || first.Version != "15.1.0" || first.ElementName != "ripgrep" ||
		first.AttrPath != "legacyPackages.aarch64-darwin.ripgrep" || first.StorePath != ripgrepPath ||
		first.Active != "1" || first.Priority != "5" || first.InputType != typeGitHub ||
		first.SourceHost != "github.com" || first.Repo != "NixOS/nixpkgs" || first.Rev != revA ||
		first.NarHash != narHashA || first.FormatVersion != "3" || first.Source != sourceProfile {
		t.Errorf("first = %+v", first)
	}
	if second.Name != "ripgrep" || second.Version != "15.1.0-man" {
		t.Errorf("second = %+v", second)
	}
}

// TestParseManifestEmptyElementKey: a version 3 element whose key is empty, which Nix uses as its
// name, is listed with the name left out and counted, while an array element, which has no name,
// counts nothing.
func TestParseManifestEmptyElementKey(t *testing.T) {
	result := parseManifest([]byte(`{"version":3,"elements":{"":`+element([]string{ripgrepPath}, "")+`}}`), testStore)
	if len(result.Entries) != 1 || result.Entries[0].ElementName != "" || result.DroppedValues != 1 {
		t.Errorf("keyed: %+v", result)
	}
	result = parseManifest([]byte(`{"version":2,"elements":[`+element([]string{ripgrepPath}, "")+`]}`), testStore)
	if len(result.Entries) != 1 || result.DroppedValues != 0 {
		t.Errorf("array: %+v", result)
	}
}

// TestParseManifestVersions1And2: version 1 names the locked reference uri, and 2 url, both in an
// array with no element names.
func TestParseManifestVersions1And2(t *testing.T) {
	v1 := `{"version":1,"elements":[{"active":false,"storePaths":["` + ripgrepPath + `"],"uri":"` +
		lockedRipgrep + `","originalUri":"nixpkgs","attrPath":"legacyPackages.x86_64-linux.ripgrep"}]}`
	v2 := `{"version":2,"elements":[` + element([]string{ripgrepPath}, sourced(lockedRipgrep, "nixpkgs/nixos-26.11")) + `]}`
	for name, data := range map[string]string{"1": v1, "2": v2} {
		result := parseManifest([]byte(data), testStore)
		if len(result.Entries) != 1 || result.Unchecked != 0 {
			t.Errorf("version %s: %+v", name, result)
			continue
		}
		entry := result.Entries[0]
		if entry.ElementName != "" || entry.Repo != "NixOS/nixpkgs" || entry.FormatVersion != name {
			t.Errorf("version %s: %+v", name, entry)
		}
		if name == "1" && (entry.Active != "0" || entry.Priority != "5") {
			t.Errorf("v1 active and priority = %q %q", entry.Active, entry.Priority)
		}
	}
}

// TestParseManifestFractionalVersion: json.value("version", 0) converts a double with get<int>,
// which truncates it toward zero, so 2.0, 2.9, 20e-1 and the long forms strtod reads as 2 are
// read as version 2.
func TestParseManifestFractionalVersion(t *testing.T) {
	for _, version := range []string{"2.0", "2.9", "20e-1", "0." + strings.Repeat("0", 99999) + "2e100000",
		"2" + strings.Repeat("0", 100000) + "e-100000"} {
		data := `{"version":` + version + `,"elements":[` + element([]string{ripgrepPath}, "") + `]}`
		result := parseManifest([]byte(data), testStore)
		if len(result.Entries) != 1 || result.VersionUnmodeled || result.Entries[0].FormatVersion != "2" {
			t.Errorf("version %.60s: %+v", version, result)
		}
	}
}

// TestParseManifestRefusals: each manifest the ProfileManifest constructor refuses lists nothing.
func TestParseManifestRefusals(t *testing.T) {
	good := element([]string{ripgrepPath}, "")
	for name, test := range map[string]struct{ data, want string }{
		"version 4":                  {`{"version":4,"elements":[]}`, "unsupported"},
		"no version":                 {`{"elements":[]}`, "unsupported"},
		"version string":             {`{"version":"3"}`, "malformed"},
		"version float past 32 bits": {`{"version":3e10}`, "version_unmodeled"},
		"version float 0.9":          {`{"version":0.9}`, "unsupported"},
		"version long exponent":      {`{"version":3` + strings.Repeat("0", 10000) + `e-100000,"elements":[]}`, "unsupported"},
		"not json":                   {`{"version":3`, "malformed"},
		"element not object":         {`{"version":3,"elements":{"a":1}}`, "malformed"},
		"no active":                  {`{"version":3,"elements":{"a":{"storePaths":[]}}}`, "malformed"},
		"active a number":            {`{"version":3,"elements":{"a":{"active":1,"storePaths":[]}}}`, "malformed"},
		"priority a string":          {`{"version":3,"elements":{"a":{"active":true,"priority":"5"}}}`, "malformed"},
		"version past 32 bits":       {`{"version":4294967299,"elements":[]}`, "version_unmodeled"},
		"store path invalid":         {`{"version":3,"elements":{"a":` + element([]string{testStore + "/e-x"}, "") + `}}`, "malformed"},
		"store path not text":        {`{"version":3,"elements":{"a":{"active":true,"storePaths":[1]}}}`, "malformed"},
		"other store":                {`{"version":3,"elements":{"a":` + element([]string{"/opt/store/0c7rhnxzkq9rsy6ig4g0dkawp5kz8b2f-x"}, "") + `}}`, "unmodeled"},
		// parseStorePath refuses a path whose canonical form's last component is not a store path
		// name, and an empty or relative one, whatever the store directory.
		"store directory":            {`{"version":3,"elements":{"a":` + element([]string{ripgrepPath, testStore + "/"}, "") + `}}`, "malformed"},
		"file in a store path":       {`{"version":3,"elements":{"a":` + element([]string{ripgrepPath, ripgrepPath + "/bin/rg"}, "") + `}}`, "malformed"},
		"out of the store":           {`{"version":3,"elements":{"a":` + element([]string{ripgrepPath, testStore + "/../../etc/passwd"}, "") + `}}`, "malformed"},
		"dot and invalid name":       {`{"version":3,"elements":{"a":` + element([]string{ripgrepPath, testStore + "/./not-a-store-path"}, "") + `}}`, "malformed"},
		"empty store path":           {`{"version":3,"elements":{"a":` + element([]string{ripgrepPath, ""}, "") + `}}`, "malformed"},
		"relative store path":        {`{"version":3,"elements":{"a":` + element([]string{ripgrepPath, "0c7rhnxzkq9rsy6ig4g0dkawp5kz8b2f-x"}, "") + `}}`, "malformed"},
		"store path in a store path": {`{"version":3,"elements":{"a":` + element([]string{ripgrepPath, ripgrepPath + "/1c7rhnxzkq9rsy6ig4g0dkawp5kz8b2f-x"}, "") + `}}`, "malformed"},
		"url not a string":           {`{"version":3,"elements":{"a":` + strings.TrimSuffix(good, "}") + `,"url":1}}}`, "malformed"},
		"no originalUrl":             {`{"version":3,"elements":{"a":` + strings.TrimSuffix(good, "}") + `,"url":"x","attrPath":"a"}}}`, "malformed"},
		// items() and a range-for loop yield a value that is not an array, an object or null once,
		// so Nix reads a string or number element, which is not an object, and a relative or
		// numeric store path, and refuses each.
		"elements a string":       {`{"version":3,"elements":"x"}`, "malformed"},
		"elements a number":       {`{"version":3,"elements":1}`, "malformed"},
		"store paths a string":    {`{"version":3,"elements":{"a":{"active":true,"storePaths":"x"}}}`, "malformed"},
		"store paths a number":    {`{"version":3,"elements":{"a":{"active":true,"storePaths":1}}}`, "malformed"},
		"store path member false": {`{"version":3,"elements":{"a":{"active":true,"storePaths":{"x":false}}}}`, "malformed"},
		// get<StringSet> refuses a member that is not a string.
		"outputs null member": {`{"version":3,"elements":{"a":` + strings.TrimSuffix(good, "}") +
			`,"url":"` + lockedRipgrep + `","originalUrl":"nixpkgs","attrPath":"a","outputs":[null]}}}`, "malformed"},
		// get<StringSet> refuses a value that is not an array.
		"outputs a string": {`{"version":3,"elements":{"a":` + strings.TrimSuffix(good, "}") +
			`,"url":"` + lockedRipgrep + `","originalUrl":"nixpkgs","attrPath":"a","outputs":"out"}}}`, "malformed"},
		"outputs an object": {`{"version":3,"elements":{"a":` + strings.TrimSuffix(good, "}") +
			`,"url":"` + lockedRipgrep + `","originalUrl":"nixpkgs","attrPath":"a","outputs":{}}}}`, "malformed"},
		"outputs number member": {`{"version":3,"elements":{"a":` + strings.TrimSuffix(good, "}") +
			`,"url":"` + lockedRipgrep + `","originalUrl":"nixpkgs","attrPath":"a","outputs":["out",1]}}}`, "malformed"},
	} {
		result := parseManifest([]byte(test.data), testStore)
		got := "ok"
		switch {
		case result.Malformed:
			got = "malformed"
		case result.Unsupported:
			got = "unsupported"
		case result.VersionUnmodeled:
			got = "version_unmodeled"
		case result.Unmodeled:
			got = "unmodeled"
		}
		if got != test.want || len(result.Entries) != 0 {
			t.Errorf("%s: %s with %d entries, want %s", name, got, len(result.Entries), test.want)
		}
	}
}

// TestParseManifestStorePathsIteration: Nix iterates `storePaths` with a range-for loop, which
// yields an object's values in key order and a string once, so each lists its store paths, and an
// empty object lists none.
func TestParseManifestStorePathsIteration(t *testing.T) {
	for name, test := range map[string]struct {
		storePaths string
		want       int
	}{
		"object":       {`{"x":"` + ripgrepPath + `"}`, 1},
		"string":       {`"` + ripgrepPath + `"`, 1},
		"empty object": {`{}`, 0},
	} {
		data := `{"version":3,"elements":{"ripgrep":{"active":true,"storePaths":` + test.storePaths + `}}}`
		result := parseManifest([]byte(data), testStore)
		if result.Malformed || result.Unmodeled || len(result.Entries) != test.want ||
			(test.want == 1 && result.Entries[0].Version != "15.1.0") {
			t.Errorf("%s: %+v, want %d listed", name, result, test.want)
		}
	}
}

// TestParseManifestEmpty: no elements, null elements, and an element with no store paths list
// nothing and are complete.
func TestParseManifestEmpty(t *testing.T) {
	for _, data := range []string{`{"version":3}`, `{"version":3,"elements":null}`,
		`{"version":3,"elements":{}}`, `{"version":3,"elements":{"a":{"active":true}}}`} {
		result := parseManifest([]byte(data), testStore)
		if result.Malformed || result.Unmodeled || result.Unsupported || len(result.Entries) != 0 {
			t.Errorf("%s: %+v", data, result)
		}
	}
}

// TestParseFlakeURLForms: the flake references each modeled form is read from, and forms outside
// them are unchecked: the store paths are listed without a source.
func TestParseFlakeURLForms(t *testing.T) {
	pathLocked := "path:/nix/store/0c7rhnxzkq9rsy6ig4g0dkawp5kz8b2f-source?lastModified=1&narHash=sha256-V1h85lUaJBQoHFrB2vpXZOE0Ju1MYSnIpsehoVZYlDo%3D"
	gitLocked := "git+https://git.corp.example.com/team/flake?ref=main&rev=" + revA + "&submodules=1"
	for name, test := range map[string]struct {
		locked, original, kind, host string
		unchecked                    bool
	}{
		"github":            {lockedRipgrep, "github:NixOS/nixpkgs/nixos-26.11", typeGitHub, "github.com", false},
		"github host":       {"github:o/r/" + revA + "?host=git.corp.example.com&narHash=sha256-V1h85lUaJBQoHFrB2vpXZOE0Ju1MYSnIpsehoVZYlDo%3D", "github:o/r?host=git.corp.example.com", typeGitHub, "git.corp.example.com", false},
		"path":              {pathLocked, "path:/srv/flake", typePath, "", false},
		"git":               {gitLocked, "git+https://git.corp.example.com/team/flake?ref=main", typeGit, "git.corp.example.com", false},
		"git no rev":        {"git+file:///srv/flake", "git+file:///srv/flake", typeGit, "", false},
		"git file relative": {"git+file:./sub", "git+file:./sub", typeGit, "", false},
		// parseUrlScheme splits a scheme at its first `+`, so Nix drops one `git+` of two.
		"git twice":          {"git+git+https://git.corp.example.com/r?rev=" + revA, "nixpkgs", "", "", true},
		"git twice relative": {"git+git+file:./sub", "git+git+file:./sub", "", "", true},
		"flake id":           {lockedRipgrep, "nixpkgs", typeGitHub, "github.com", false},
		"github no hash":     {"github:NixOS/nixpkgs/" + revA, "flake:nixpkgs", typeGitHub, "github.com", false},
		"tarball":            {"https://corp.example.com/x.tar.gz?narHash=sha256-V1h85lUaJBQoHFrB2vpXZOE0Ju1MYSnIpsehoVZYlDo%3D", "https://corp.example.com/x.tar.gz", "", "", true},
		"unknown param":      {lockedRipgrep + "&x=1", "nixpkgs", "", "", true},
		"repeated param":     {lockedRipgrep + "&narHash=x", "nixpkgs", "", "", true},
		"fragment":           {lockedRipgrep, "nixpkgs#ripgrep", "", "", true},
		"relative path":      {"path:./x?narHash=sha256-V1h85lUaJBQoHFrB2vpXZOE0Ju1MYSnIpsehoVZYlDo%3D", "path:./x", "", "", true},
		"locked indirect":    {"flake:nixpkgs", "nixpkgs", "", "", true},
		"git bool unknown":   {gitLocked + "&lfs=true", "nixpkgs", "", "", true},
		// GitInputScheme::inputFromURL leaves these on the remote URL, not in the attributes.
		"git narHash query":      {gitLocked + "&narHash=sha256-V1h85lUaJBQoHFrB2vpXZOE0Ju1MYSnIpsehoVZYlDo%3D", "nixpkgs", "", "", true},
		"git lastModified query": {gitLocked + "&lastModified=1", "nixpkgs", "", "", true},
		"git revCount query":     {gitLocked + "&revCount=1", "nixpkgs", "", "", true},
		// IndirectInputScheme::inputFromURL refuses a third segment that is not a revision.
		"flake id three segments": {lockedRipgrep, "flake:nixpkgs/a/b", "", "", true},
		"bare id four segments":   {lockedRipgrep, "nixpkgs/a/b/c", "", "", true},
		"flake id empty ref":      {lockedRipgrep, "nixpkgs/", "", "", true},
		// revRegex accepts either case, so Nix reads these as revisions, not refs.
		"flake id upper rev": {lockedRipgrep, "nixpkgs/" + strings.ToUpper(revA), "", "", true},
		"github upper rev":   {lockedRipgrep, "github:NixOS/nixpkgs/" + strings.ToUpper(revA), "", "", true},
		"flake id rev":       {lockedRipgrep, "nixpkgs/" + revA, typeGitHub, "github.com", false},
		"github brackets":    {lockedRipgrep, "github:o/r[1]", "", "", true},
		"path brackets":      {"path:/srv/a[b]?narHash=sha256-V1h85lUaJBQoHFrB2vpXZOE0Ju1MYSnIpsehoVZYlDo%3D", "path:/srv/a[b]", "", "", true},
		"git scheme":         {"git://git.corp.example.com/team/flake?ref=main&rev=" + revA, "git://git.corp.example.com/team/flake?ref=main", typeGit, "git.corp.example.com", false},
		"git port zero":      {"git+https://corp.example.com:0/repo?rev=" + revA, "nixpkgs", "", "", true},
		"git bad escape":     {"git+https://corp.example.com/a%zz?rev=" + revA, "nixpkgs", "", "", true},
	} {
		data := `{"version":3,"elements":{"x":` + element([]string{ripgrepPath}, sourced(test.locked, test.original)) + `}}`
		result := parseManifest([]byte(data), testStore)
		if len(result.Entries) != 1 {
			t.Errorf("%s: %+v", name, result)
			continue
		}
		entry := result.Entries[0]
		if (result.Unchecked == 1) != test.unchecked || entry.InputType != test.kind || entry.SourceHost != test.host {
			t.Errorf("%s: unchecked %d type %q host %q, want %v %q %q", name, result.Unchecked,
				entry.InputType, entry.SourceHost, test.unchecked, test.kind, test.host)
		}
	}
}

// TestParseManifestDropped: a store path whose name contains a credential format is not listed,
// and an element name outside its form is left out of the row.
func TestParseManifestDropped(t *testing.T) {
	secret := testStore + "/0c7rhnxzkq9rsy6ig4g0dkawp5kz8b2f-ghp_" + strings.Repeat("A", 36)
	data := `{"version":3,"elements":{"a b":` + element([]string{ripgrepPath, secret}, "") + `}}`
	result := parseManifest([]byte(data), testStore)
	if result.Dropped != 1 || result.DroppedValues != 1 || len(result.Entries) != 1 ||
		result.Entries[0].ElementName != "" {
		t.Errorf("%+v", result)
	}
}

// TestDrvName: the name ends at the first dash not followed by a letter.
func TestDrvName(t *testing.T) {
	for input, want := range map[string]string{
		"apache-httpd-2.0.48":         "apache-httpd|2.0.48",
		"ripgrep-15.1.0":              "ripgrep|15.1.0",
		"darwin-system-26.11.4748a9b": "darwin-system|26.11.4748a9b",
		"hello":                       "hello|",
		"user-environment":            "user-environment|",
		"foo-":                        "foo-|",
	} {
		name, version := drvName(input)
		if got := name + "|" + version; got != want {
			t.Errorf("drvName(%q) = %q, want %q", input, got, want)
		}
	}
}

// TestValidStoreBase: StorePath's checks on a base name.
func TestValidStoreBase(t *testing.T) {
	hash := "0c7rhnxzkq9rsy6ig4g0dkawp5kz8b2f"
	for base, want := range map[string]bool{
		hash + "-ripgrep-15.1.0": true, hash + "-a?b=c": true, hash + "-.x": true,
		hash + "-.": false, hash + "-..": false, hash + "-.-x": false, hash + "-..-x": false,
		hash + "-": false, hash + "-a b": false, hash + "-" + strings.Repeat("a", 212): false,
		strings.Replace(hash, "0", "e", 1) + "-x": false, hash[:31] + "-x": false, hash + "x": false,
	} {
		if got := validStoreBase(base); got != want {
			t.Errorf("validStoreBase(%q) = %v, want %v", base, got, want)
		}
	}
}

// TestParseManifestAllocationAtTheCap: a manifest at the size cap of the smallest elements is
// parsed within maxParseAllocation, as are ones of empty elements and of one element whose
// storePaths are numbers, which Nix refuses.
func TestParseManifestAllocationAtTheCap(t *testing.T) {
	var built strings.Builder
	built.WriteString(`{"version":2,"elements":[`)
	for index := 0; built.Len() < maxManifestSize-64; index++ {
		if index > 0 {
			built.WriteString(",")
		}
		built.WriteString(`{"active":true}`)
	}
	built.WriteString(`]}`)
	parse := func(data []byte) manifestResult { return parseManifest(data, testStore) }
	result, allocated := allocatedBy(parse, []byte(built.String()))
	if result.Malformed || result.Unmodeled || result.Unsupported || result.VersionUnmodeled ||
		len(result.Entries) != 0 {
		t.Errorf("%+v", result)
	}
	if !raceEnabled && allocated > maxParseAllocation {
		t.Errorf("allocated %d bytes, want at most %d", allocated, maxParseAllocation)
	}
	refused := func(open, member, close string) []byte {
		var built strings.Builder
		built.WriteString(open)
		for index := 0; built.Len() < maxManifestSize-64; index++ {
			if index > 0 {
				built.WriteString(",")
			}
			built.WriteString(member)
		}
		built.WriteString(close)
		return []byte(built.String())
	}
	for name, data := range map[string][]byte{
		"empty elements":     refused(`{"version":2,"elements":[`, `{}`, `]}`),
		"numeric storePaths": refused(`{"version":2,"elements":[{"storePaths":[`, `1`, `]}]}`),
	} {
		result, allocated := allocatedBy(parse, data)
		if !result.Malformed {
			t.Errorf("%s: %+v", name, result)
		}
		if !raceEnabled && allocated > maxParseAllocation {
			t.Errorf("%s: allocated %d bytes, want at most %d", name, allocated, maxParseAllocation)
		}
	}
}

// TestParseManifestOneElementAllocation: a manifest at the size cap made of one element with as
// many distinct store paths as fit is parsed within maxParseAllocation, since rows past the cap
// are not built.
func TestParseManifestOneElementAllocation(t *testing.T) {
	const alphabet = "0123456789abcdfghijklmnpqrsvwxyz"
	var built strings.Builder
	built.WriteString(`{"version":2,"elements":[{"active":true,"storePaths":[`)
	for index := 0; built.Len() < maxManifestSize-128; index++ {
		if index > 0 {
			built.WriteString(",")
		}
		hash := []byte(strings.Repeat("0", storeHashLen))
		for position, value := storeHashLen-1, index; value > 0; position, value = position-1, value/32 {
			hash[position] = alphabet[value%32]
		}
		built.WriteString(`"` + testStore + `/` + string(hash) + `-a"`)
	}
	built.WriteString(`]}]}`)
	parse := func(data []byte) manifestResult { return parseManifest(data, testStore) }
	result, allocated := allocatedBy(parse, []byte(built.String()))
	if result.Malformed || result.Unmodeled || len(result.Entries) != maxEntriesPerFile || !result.Truncated {
		t.Errorf("entries %d truncated %v, want %d and truncated", len(result.Entries), result.Truncated,
			maxEntriesPerFile)
	}
	if !raceEnabled && allocated > maxParseAllocation {
		t.Errorf("allocated %d bytes, want at most %d", allocated, maxParseAllocation)
	}
}

// TestParseManifestManyOutputsAllocation: an array element with many outputs is named in time
// and memory linear in its size, so its name is checked within maxParseAllocation.
func TestParseManifestManyOutputsAllocation(t *testing.T) {
	outputs := strings.TrimSuffix(strings.Repeat(`"a",`, 40000), ",")
	data := `{"version":2,"elements":[` + element([]string{ripgrepPath}, `,"attrPath":"legacyPackages.x86_64-linux.ripgrep",`+
		`"originalUrl":"flake:nixpkgs","url":"`+lockedRipgrep+`","outputs":[`+outputs+`]`) + `]}`
	parse := func(data []byte) manifestResult { return parseManifest(data, testStore) }
	result, allocated := allocatedBy(parse, []byte(data))
	if result.Malformed || result.Unmodeled || len(result.Entries) != 1 || result.NameUnchecked != 0 {
		t.Errorf("%+v, want one listed row", result)
	}
	if !raceEnabled && allocated > maxParseAllocation {
		t.Errorf("allocated %d bytes, want at most %d", allocated, maxParseAllocation)
	}
}

// TestParseManifestLongReferenceAllocation: a manifest at the size cap whose one element has a
// forge reference of many path segments, or of many empty query parameters, in its locked or
// original reference is parsed within maxParseAllocation. The element is listed, without a source
// when the reference is not modeled. Nix skips an empty path segment and an empty query parameter,
// so `github:a/b///...` and `github:a/b?&&...` are the modeled `github:a/b`.
func TestParseManifestLongReferenceAllocation(t *testing.T) {
	build := func(locked, original string) []byte {
		return []byte(`{"version":3,"elements":{"x":` + element([]string{ripgrepPath}, sourced(locked, original)) + `}}`)
	}
	fill := func(prefix, unit string) string {
		room := maxManifestSize - len(build(lockedRipgrep, "flake:nixpkgs")) - len(prefix) - 8
		return prefix + strings.Repeat(unit, room/len(unit))
	}
	parse := func(data []byte) manifestResult { return parseManifest(data, testStore) }
	for name, test := range map[string]struct {
		data      []byte
		unchecked int
	}{
		"locked segments":     {build(fill("github:a/b/", "a/"), "flake:nixpkgs"), 1},
		"locked empty":        {build(fill("github:a/b/", "/"), "flake:nixpkgs"), 0},
		"locked parameters":   {build(fill("github:a/b?", "&"), "flake:nixpkgs"), 0},
		"original segments":   {build(lockedRipgrep, fill("github:a/b/", "a/")), 1},
		"original parameters": {build(lockedRipgrep, fill("github:a/b?", "&")), 0},
	} {
		result, allocated := allocatedBy(parse, test.data)
		if result.Malformed || result.Unmodeled || len(result.Entries) != 1 || result.Unchecked != test.unchecked {
			t.Errorf("%s: %+v, want one row and unchecked %d", name, result, test.unchecked)
		}
		if !raceEnabled && allocated > maxParseAllocation {
			t.Errorf("%s: allocated %d bytes, want at most %d", name, allocated, maxParseAllocation)
		}
	}
}

// TestForgePath: a forge reference's path skips empty segments, joins the segments after the
// repository into the ref, and stops at a ref longer than refForm accepts.
func TestForgePath(t *testing.T) {
	longest := strings.Repeat("a", maxRefLen-2) + "/b"
	for path, want := range map[string]struct {
		owner, repo, ref string
		segments         int
		fits             bool
	}{
		"":                      {"", "", "", 0, true},
		"o":                     {"o", "", "", 1, true},
		"o//r/":                 {"o", "r", "", 2, true},
		"o/r//v1///x/":          {"o", "r", "v1/x", 4, true},
		"o/r/" + longest:        {"o", "r", longest, 4, true},
		"o/r/" + longest + "c":  {"", "", "", 4, false},
		"o/r/" + longest + "/c": {"", "", "", 5, false},
	} {
		owner, repo, ref, segments, fits := forgePath(path)
		if owner != want.owner || repo != want.repo || ref != want.ref || segments != want.segments ||
			fits != want.fits {
			t.Errorf("forgePath(%.40q) = %q %q %.40q %d %v, want %+v", path, owner, repo, ref, segments, fits,
				want)
		}
	}
}

// TestParseManifestRefAndLastModified: a profile row reports the locked reference's lastModified,
// and the original's ref when the locked reference has none, as the README says.
func TestParseManifestRefAndLastModified(t *testing.T) {
	pathLocked := "path:/nix/store/0c7rhnxzkq9rsy6ig4g0dkawp5kz8b2f-source?lastModified=1796878850&narHash=sha256-V1h85lUaJBQoHFrB2vpXZOE0Ju1MYSnIpsehoVZYlDo%3D"
	for name, test := range map[string]struct{ locked, original, ref, lastModified string }{
		"path last modified":  {pathLocked, "path:/srv/flake", "", "1796878850"},
		"github original ref": {lockedRipgrep, "github:NixOS/nixpkgs/nixos-26.11", "nixos-26.11", ""},
		"flake id ref":        {lockedRipgrep, "flake:nixpkgs/nixos-26.11", "nixos-26.11", ""},
	} {
		data := `{"version":3,"elements":{"x":` + element([]string{ripgrepPath}, sourced(test.locked, test.original)) + `}}`
		result := parseManifest([]byte(data), testStore)
		if len(result.Entries) != 1 || result.Unchecked != 0 {
			t.Errorf("%s: %+v", name, result)
			continue
		}
		if entry := result.Entries[0]; entry.Ref != test.ref || entry.LastModified != test.lastModified {
			t.Errorf("%s: ref %q last_modified %q, want %q %q", name, entry.Ref, entry.LastModified,
				test.ref, test.lastModified)
		}
	}
}

// TestParseManifestStorePathWrittenAnotherWay: a store path with a `.`, a `..` or a doubled
// separator, before or after the store directory, which parseStorePath canonicalizes to a path in
// the store, is counted, and the manifest's other store paths are listed.
func TestParseManifestStorePathWrittenAnotherWay(t *testing.T) {
	base := strings.TrimPrefix(ripgrepManPath, testStore+"/")
	for _, path := range []string{testStore + "/./" + base, testStore + "//" + base,
		testStore + "/foo/../" + base, "/nix//store/" + base, "/./nix/store/" + base,
		testStore + "/" + base + "/"} {
		data := `{"version":3,"elements":{"x":` + element([]string{ripgrepPath, path}, "") + `}}`
		result := parseManifest([]byte(data), testStore)
		if result.Unmodeled || result.Malformed || len(result.Entries) != 1 || result.Dropped != 1 {
			t.Errorf("%s: %+v", path, result)
		}
	}
}

// TestParseManifestDuplicateStorePath: a store path an element lists twice is one row, as
// ProfileElement::storePaths is a set.
func TestParseManifestDuplicateStorePath(t *testing.T) {
	data := `{"version":3,"elements":{"x":` + element([]string{ripgrepPath, ripgrepManPath, ripgrepPath}, "") + `}}`
	if result := parseManifest([]byte(data), testStore); len(result.Entries) != 2 {
		t.Errorf("%d entries, want 2", len(result.Entries))
	}
}

// TestParseFlakeURLPlus: decodeQuery keeps a `+` in a query as `+`, so a ref or a NAR hash with
// one is read as written, not as a space.
func TestParseFlakeURLPlus(t *testing.T) {
	const plusHash = "sha256-+/v7+/v7+/v7+/v7+/v7+/v7+/v7+/v7+/v7+/v7+/s="
	locked := "github:NixOS/nixpkgs/" + revA + "?narHash=" + strings.TrimSuffix(plusHash, "=") + "%3D"
	data := `{"version":3,"elements":{"x":` + element([]string{ripgrepPath},
		sourced(locked, "github:NixOS/nixpkgs?ref=v1+2")) + `}}`
	result := parseManifest([]byte(data), testStore)
	if len(result.Entries) != 1 || result.Unchecked != 0 {
		t.Fatalf("%+v", result)
	}
	if entry := result.Entries[0]; entry.NarHash != plusHash || entry.Ref != "v1+2" {
		t.Errorf("nar_hash %q ref %q", entry.NarHash, entry.Ref)
	}
	missingEquals := "github:NixOS/nixpkgs/" + revA + "?narHash=sha256-V1h85lUaJBQoHFrB2vpXZOE0Ju1MYSnIpsehoVZYlDo%3D&dir"
	data = `{"version":3,"elements":{"x":` + element([]string{ripgrepPath}, sourced(missingEquals, "nixpkgs")) + `}}`
	if result := parseManifest([]byte(data), testStore); result.Unchecked != 1 {
		t.Errorf("parameter with no '=': %+v", result)
	}
}

// TestParseManifestArrayElementName: an element of an `elements` array is named by parsing
// `<original>#<attrPath>^<outputs>` as a URL. A name with a character boost::urls refuses in a
// fragment and the lenient parse does not encode, such as a control character or a byte outside
// ASCII, makes the manifest malformed wherever a `?` is. A name with a character the table has not established
// either way, such as a `?` in an output, lists the element and counts it in NameUnchecked. A
// keyed element is not named that way.
func TestParseManifestArrayElementName(t *testing.T) {
	withOutputs := func(attrPath, outputs string) string {
		return `,"attrPath":"` + attrPath + `","originalUrl":"flake:nixpkgs","url":"` + lockedRipgrep +
			`","outputs":` + outputs
	}
	for name, extra := range map[string]string{
		"output brackets":               withOutputs("legacyPackages.x86_64-linux.ripgrep", `["out[0]"]`),
		"output escape":                 withOutputs("legacyPackages.x86_64-linux.ripgrep", `["%zz"]`),
		"attrPath brace":                withOutputs("legacyPackages.{x}", `null`),
		"attrPath pipe":                 withOutputs("legacyPackages.a|b", `["out"]`),
		"non-ASCII":                     withOutputs("legacyPackages.caf\u00e9", `null`),
		"control character":             withOutputs(`legacyPackages.a\u0001b`, `["out"]`),
		"output tab":                    withOutputs("legacyPackages.x86_64-linux.ripgrep", `["o\tut"]`),
		"non-ASCII after question mark": withOutputs("legacyPackages.rip?caf\u00e9", `null`),
		"brace after question mark":     withOutputs("legacyPackages.rip?{x}", `["out"]`),
	} {
		data := `{"version":2,"elements":[` + element([]string{ripgrepPath}, extra) + `]}`
		if result := parseManifest([]byte(data), testStore); !result.Malformed || len(result.Entries) != 0 {
			t.Errorf("%s: %+v, want malformed", name, result)
		}
		keyed := `{"version":3,"elements":{"ripgrep":` + element([]string{ripgrepPath}, extra) + `}}`
		if result := parseManifest([]byte(keyed), testStore); result.Unmodeled || len(result.Entries) != 1 ||
			result.NameUnchecked != 0 {
			t.Errorf("%s keyed: %+v, want listed", name, result)
		}
	}
	// Whether Nix accepts these depends on whether the original as Nix writes it again has a
	// query, or on a character no rule here covers, so the element is listed and counted.
	for name, extra := range map[string]string{
		"output question mark":       withOutputs("legacyPackages.x86_64-linux.ripgrep", `["out?x"]`),
		"attrPath question mark":     withOutputs("legacyPackages.x86_64-linux.rip?grep", `["out"]`),
		"space before question mark": withOutputs(`legacyPackages.my tool?x`, `null`),
		"caret after question mark":  withOutputs(`legacyPackages.rip?grep^x`, `null`),
		"hash after question mark":   withOutputs(`legacyPackages.rip?grep#x`, `null`),
	} {
		data := `{"version":2,"elements":[` + element([]string{ripgrepPath}, extra) + `]}`
		if result := parseManifest([]byte(data), testStore); result.Unmodeled || result.Malformed ||
			len(result.Entries) != 1 || result.NameUnchecked != 1 {
			t.Errorf("%s: %+v, want listed and counted", name, result)
		}
	}
	lenient := `{"version":2,"elements":[` + element([]string{ripgrepPath},
		withOutputs(`packages.x86_64-linux.\"my tool\"`, `["bin"]`)) + `]}`
	if result := parseManifest([]byte(lenient), testStore); result.Unmodeled || len(result.Entries) != 1 ||
		result.DroppedValues != 1 || result.NameUnchecked != 0 {
		t.Errorf("attrPath with a space and quotes: %+v, want listed with the attrPath dropped", result)
	}
	// With no `?` in the string, the parse finds the `#` and encodes a space, `"` and `^` in the
	// fragment, and boost::urls allows a `#` there, so the name is accepted whether the outputs are
	// null or a list. With null or absent outputs no `^` follows a `?`, so Nix accepts the name
	// whether or not the original has a query.
	for name, extra := range map[string]string{
		"caret, null outputs":          withOutputs("legacyPackages.foo^bar", `null`),
		"space, outputs":               withOutputs("legacyPackages.foo bar", `["out"]`),
		"hash, null outputs":           withOutputs("legacyPackages.foo#bar", `null`),
		"output hash":                  withOutputs("legacyPackages.x86_64-linux.ripgrep", `["out#x"]`),
		"question mark, null outputs":  withOutputs("legacyPackages.x86_64-linux.rip?grep", `null`),
		"question mark, no outputs":    strings.TrimSuffix(withOutputs("legacyPackages.x86_64-linux.rip?grep", ``), `,"outputs":`),
		"question mark, quoted suffix": withOutputs(`legacyPackages.rip?my \"tool\"`, `null`),
	} {
		data := `{"version":2,"elements":[` + element([]string{ripgrepPath}, extra) + `]}`
		if result := parseManifest([]byte(data), testStore); result.Unmodeled || result.Malformed ||
			len(result.Entries) != 1 || result.Entries[0].Name != "ripgrep" || result.NameUnchecked != 0 {
			t.Errorf("%s: %+v, want listed", name, result)
		}
	}
	data := `{"version":2,"elements":[` + element([]string{ripgrepPath},
		withOutputs("legacyPackages.x86_64-linux.ripgrep", `["bin","out"]`)) + `]}`
	if result := parseManifest([]byte(data), testStore); len(result.Entries) != 1 || result.Unchecked != 0 ||
		result.NameUnchecked != 0 {
		t.Errorf("plain outputs: %+v", result)
	}
}

// TestParseManifestPriorityWithheld: Nix converts any number or boolean priority to an int, so
// the element is listed, and a priority that is not the value Nix keeps is left out and counted.
func TestParseManifestPriorityWithheld(t *testing.T) {
	for _, priority := range []string{"1.5", "1.0", "true", "5000000000", "-2147483649", "-0", "1e2"} {
		data := `{"version":3,"elements":{"a":{"active":true,"priority":` + priority + `,"storePaths":["` +
			ripgrepPath + `"]}}}`
		result := parseManifest([]byte(data), testStore)
		if result.Unmodeled || result.Malformed || len(result.Entries) != 1 || result.DroppedValues != 1 ||
			result.Entries[0].Priority != "" {
			t.Errorf("priority %s: %+v, want listed with the priority dropped", priority, result)
		}
	}
	data := `{"version":3,"elements":{"a":{"active":true,"priority":-7,"storePaths":["` + ripgrepPath + `"]}}}`
	if result := parseManifest([]byte(data), testStore); len(result.Entries) != 1 ||
		result.Entries[0].Priority != "-7" || result.DroppedValues != 0 {
		t.Errorf("priority -7: %+v", result)
	}
}
