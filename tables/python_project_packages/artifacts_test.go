package python_project_packages

import (
	"strings"
	"testing"
)

// artifactCase is one package's expected artifact kinds, and whether they are withheld and
// counted as the package's only dropped value.
type artifactCase struct {
	want     artifactKinds
	withheld bool
}

// checkArtifactCase parses one lock file and checks its one package's kinds and dropped values.
func checkArtifactCase(t *testing.T, name string, result parseResult, key string, testCase artifactCase) {
	t.Helper()
	wantDropped := 0
	if testCase.withheld {
		wantDropped = 1
	}
	entry, listed := byName(result)[key]
	if !listed || entry.ArtifactKinds != testCase.want || result.DroppedValues != wantDropped {
		t.Errorf("%s: kinds %q (listed %v), %d dropped, want %q and %d dropped: %+v", name,
			entry.ArtifactKinds, listed, result.DroppedValues, testCase.want, wantDropped, result)
	}
}

// TestUVArtifactKinds: a registry package's kinds are its sdist entry and wheels when uv reads a
// file name of the right kind from each, at an absolute URL, and extracts the sdist, and a
// registry entry uv cannot build or install from is withheld and counted. A package from any
// other source has none and is not counted, as the column covers registry packages only (Grok,
// Gemini, Sol, CodeRabbit).
func TestUVArtifactKinds(t *testing.T) {
	commit := strings.Repeat("a", 40)
	registry := `{ registry = "https://pypi.org/simple" }`
	sdist := func(fields string) string { return `sdist = { ` + fields + `hash = "` + sdistHash + `" }` }
	wheel := func(fields string) string { return `wheels = [{ ` + fields + `hash = "` + wheelHash + `" }]` }
	pypiSdist := sdist(`url = "https://files.pythonhosted.org/x-1.0.tar.gz", `)
	pypiWheel := wheel(`url = "https://files.pythonhosted.org/x-1.0-py3-none-any.whl", `)
	for name, testCase := range map[string]struct {
		source string
		extra  []string
		artifactCase
	}{
		"registry both":    {registry, []string{pypiSdist, pypiWheel}, artifactCase{artifactBoth, false}},
		"registry sdist":   {registry, []string{pypiSdist}, artifactCase{artifactSdist, false}},
		"registry wheel":   {registry, []string{pypiWheel}, artifactCase{artifactWheel, false}},
		"registry neither": {registry, nil, artifactCase{0, false}},
		// uv extracts only .zip, .tar, .tgz, .tar.gz and .tar.zst, and fails on the other source
		// archive extensions it reads (Gemini).
		"registry tar.bz2": {registry, []string{sdist(`url = "https://files.pythonhosted.org/x-1.0.tar.bz2", `)}, artifactCase{0, true}},
		"registry tar.xz":  {registry, []string{sdist(`url = "https://files.pythonhosted.org/x-1.0.tar.xz", `), pypiWheel}, artifactCase{0, true}},
		"registry tbz":     {registry, []string{sdist(`url = "https://files.pythonhosted.org/x-1.0.tbz", `)}, artifactCase{0, true}},
		"registry tlz":     {registry, []string{sdist(`url = "https://files.pythonhosted.org/x-1.0.tlz", `)}, artifactCase{0, true}},
		"registry tar.lzma": {registry, []string{sdist(`url = "https://files.pythonhosted.org/x-1.0.tar.lzma", `)},
			artifactCase{0, true}},
		"registry zip":        {registry, []string{sdist(`url = "https://files.pythonhosted.org/x-1.0.zip", `)}, artifactCase{artifactSdist, false}},
		"registry tar":        {registry, []string{sdist(`url = "https://files.pythonhosted.org/x-1.0.tar", `)}, artifactCase{artifactSdist, false}},
		"registry tgz":        {registry, []string{sdist(`url = "https://files.pythonhosted.org/x-1.0.tgz", `)}, artifactCase{artifactSdist, false}},
		"registry TAR.zst":    {registry, []string{sdist(`url = "https://files.pythonhosted.org/x-1.0.TAR.zst", `)}, artifactCase{artifactSdist, false}},
		"local index tar.bz2": {`{ registry = "../index" }`, []string{sdist(`path = "x-1.0.tar.bz2", `)}, artifactCase{0, true}},
		// uv fails on a `url` that is not an absolute URL when it fetches the file (Gemini).
		"registry sdist relative": {registry, []string{sdist(`url = "not-a-url/x-1.0.tar.gz", `), pypiWheel}, artifactCase{0, true}},
		"registry sdist bracket":  {registry, []string{sdist(`url = "https://[::1/x-1.0.tar.gz", `)}, artifactCase{0, true}},
		"registry sdist user": {registry, []string{sdist(`url = "https://user@files.pythonhosted.org/x-1.0.tar.gz", `)},
			artifactCase{0, true}},
		"registry sdist ftp": {registry, []string{sdist(`url = "ftp://files.pythonhosted.org/x-1.0.tar.gz", `)}, artifactCase{0, true}},
		"registry wheel relative": {registry, []string{pypiSdist, wheel(`url = "not-a-url/x-1.0-py3-none-any.whl", `)},
			artifactCase{0, true}},
		"registry wheel no host": {registry, []string{wheel(`url = "https:///x-1.0-py3-none-any.whl", `)}, artifactCase{0, true}},
		"local index wheel relative url": {`{ registry = "../index" }`,
			[]string{wheel(`url = "x-1.0-py3-none-any.whl", path = "x-1.0-py3-none-any.whl", `)}, artifactCase{0, true}},
		// An epoch's `!` is part of the name uv reads the extension from, and no other `!` is read.
		"registry sdist epoch": {registry, []string{sdist(`url = "https://files.pythonhosted.org/x-4!10.0.tar.gz", `)},
			artifactCase{artifactSdist, false}},
		"registry sdist epoch both": {registry, []string{sdist(`url = "https://files.pythonhosted.org/winrt_x-4!10.0.0b1.tar.gz", `), pypiWheel},
			artifactCase{artifactBoth, false}},
		"local index sdist epoch":   {`{ registry = "../index" }`, []string{sdist(`path = "x-4!10.0.zip", `)}, artifactCase{artifactSdist, false}},
		"registry sdist epoch xz":   {registry, []string{sdist(`url = "https://files.pythonhosted.org/x-4!10.0.tar.xz", `)}, artifactCase{0, true}},
		"registry sdist epoch text": {registry, []string{sdist(`url = "https://files.pythonhosted.org/x-4!10.0.txt", `)}, artifactCase{0, true}},
		"registry sdist epoch escape": {registry, []string{sdist(`url = "https://files.pythonhosted.org/x-4%2110.0.tar.gz", `)},
			artifactCase{0, true}},
		"registry sdist bang":     {registry, []string{sdist(`url = "https://files.pythonhosted.org/x!-1.0.tar.gz", `)}, artifactCase{0, true}},
		"registry sdist two bang": {registry, []string{sdist(`url = "https://files.pythonhosted.org/x-4!1!0.tar.gz", `)}, artifactCase{0, true}},
		"registry sdist hash":     {registry, []string{sdist("")}, artifactCase{0, true}},
		"registry sdist path":     {registry, []string{sdist(`path = "x-1.0.tar.gz", `)}, artifactCase{0, true}},
		"registry sdist wheel":    {registry, []string{sdist(`url = "https://files.pythonhosted.org/x-1.0-py3-none-any.whl", `)}, artifactCase{0, true}},
		"registry sdist text":     {registry, []string{sdist(`url = "https://files.pythonhosted.org/x-1.0.txt", `)}, artifactCase{0, true}},
		"registry sdist slash":    {registry, []string{sdist(`url = "https://files.pythonhosted.org/packages/", `)}, artifactCase{0, true}},
		"registry sdist escape": {registry, []string{sdist(`url = "https://files.pythonhosted.org/x-1.0.tar%2Egz", `)},
			artifactCase{0, true}},
		"registry wheel path":    {registry, []string{wheel(`path = "x-1.0-py3-none-any.whl", `)}, artifactCase{0, true}},
		"local index sdist path": {`{ registry = "../index" }`, []string{sdist(`path = "x-1.0.tar.gz", `)}, artifactCase{artifactSdist, false}},
		"local index sdist hash": {`{ registry = "../index" }`, []string{sdist("")}, artifactCase{0, true}},
		// uv names a path's file as Rust's `Path::file_name` does, skipping a final `.` (CodeRabbit).
		"local index sdist path dot":    {`{ registry = "../index" }`, []string{sdist(`path = "dist/x-1.0.tar.gz/.", `)}, artifactCase{artifactSdist, false}},
		"local index sdist path dotdot": {`{ registry = "../index" }`, []string{sdist(`path = "dist/x-1.0.tar.gz/..", `)}, artifactCase{0, true}},
		"local index wheel path":        {`{ registry = "../index" }`, []string{wheel(`path = "x-1.0-py3-none-any.whl", `)}, artifactCase{artifactWheel, false}},
		"local index wheel named":       {`{ registry = "../index" }`, []string{wheel(`filename = "x-1.0-py3-none-any.whl", `)}, artifactCase{0, true}},
		// Only `http://` or `https://` in lowercase is a URL index, and only a value with no
		// scheme is an index on the disk. uv reads `HTTPS` and a drive letter as paths and `file`
		// as a URL, which this table does not model, so each is withheld and counted (Grok).
		"registry HTTPS":       {`{ registry = "HTTPS://pypi.org/simple" }`, []string{wheel(`path = "x-1.0-py3-none-any.whl", `)}, artifactCase{0, true}},
		"registry drive":       {`{ registry = "C:/index" }`, []string{wheel(`path = "x-1.0-py3-none-any.whl", `)}, artifactCase{0, true}},
		"registry file scheme": {`{ registry = "file:///srv/index" }`, []string{wheel(`path = "x-1.0-py3-none-any.whl", `)}, artifactCase{0, true}},
		"registry git scheme": {`{ registry = "git+https://pypi.org/simple" }`,
			[]string{pypiWheel}, artifactCase{0, true}},
		"registry leading space": {`{ registry = " ../index" }`, []string{wheel(`path = "x-1.0-py3-none-any.whl", `)}, artifactCase{0, true}},
		"registry http":          {`{ registry = "http://pypi.corp.example.com/simple" }`, []string{pypiWheel}, artifactCase{artifactWheel, false}},
		// uv parses a URL index when it reads a wheel or the sdist and fails on one it cannot
		// parse, so a URL index is decided only in the form a file URL is (Sol, Gemini).
		"registry ambiguous credential": {`{ registry = "https://pypi.org/a:b@c" }`, []string{pypiWheel},
			artifactCase{0, true}},
		"registry port": {`{ registry = "https://pypi.corp.example.com:8443/simple" }`, []string{pypiSdist},
			artifactCase{artifactSdist, false}},
		// uv fails on a package with neither before it reads the registry source.
		"registry HTTPS neither": {`{ registry = "HTTPS://pypi.org/simple" }`, nil, artifactCase{0, false}},
		// A file URL is read only in its simple form: lowercase `http` or `https`, a valid host,
		// no user information, and no `:` or `@` after the host, which covers uv's ambiguous
		// credential check (Gemini, Sol).
		"registry sdist ambiguous credential": {registry, []string{sdist(`url = "https://files.pythonhosted.org/a:b@c/x-1.0.tar.gz", `)},
			artifactCase{0, true}},
		"registry wheel ambiguous credential": {registry, []string{wheel(`url = "https://files.pythonhosted.org/a:b@c/x-1.0-py3-none-any.whl", `)},
			artifactCase{0, true}},
		"registry wheel fragment credential": {registry, []string{wheel(`url = "https://files.pythonhosted.org/x-1.0-py3-none-any.whl#a:b@c", `)},
			artifactCase{0, true}},
		"registry wheel colon": {registry, []string{wheel(`url = "https://files.pythonhosted.org/a:b/x-1.0-py3-none-any.whl", `)},
			artifactCase{0, true}},
		"registry wheel HTTPS": {registry, []string{wheel(`url = "HTTPS://files.pythonhosted.org/x-1.0-py3-none-any.whl", `)},
			artifactCase{0, true}},
		"registry wheel port": {registry, []string{wheel(`url = "https://files.example.com:8443/x-1.0-py3-none-any.whl", `)},
			artifactCase{artifactWheel, false}},
		// A package that is not from a registry has no kinds, and none is counted.
		"url sdist": {`{ url = "https://files.example.com/x-1.0.tar.gz" }`, []string{sdist("")}, artifactCase{0, false}},
		"url wheel": {`{ url = "https://files.example.com/x-1.0-py3-none-any.whl" }`,
			[]string{wheel(`url = "https://files.example.com/x-1.0-py3-none-any.whl", `)}, artifactCase{0, false}},
		"path sdist": {`{ path = "../dist/x-1.0.tar.gz" }`, nil, artifactCase{0, false}},
		"path wheel": {`{ path = "../dist/x-1.0-py3-none-any.whl" }`,
			[]string{wheel(`path = "x-1.0-py3-none-any.whl", `)}, artifactCase{0, false}},
		"git archive": {`{ git = "https://github.com/o/r.git?path=dist%2Fx-1.0.tar.gz#` + commit + `" }`, nil, artifactCase{0, false}},
		"git tree":    {`{ git = "https://github.com/o/r.git?rev=main#` + commit + `" }`, nil, artifactCase{0, false}},
		"directory":   {`{ directory = "../other" }`, nil, artifactCase{0, false}},
		"editable":    {`{ editable = "../other" }`, nil, artifactCase{0, false}},
		"virtual":     {`{ virtual = "../other" }`, nil, artifactCase{0, false}},
		"directory with a wheel": {`{ directory = "../other" }`, []string{`wheels = [{ filename = "x-1.0-py3-none-any.whl" }]`},
			artifactCase{0, false}},
	} {
		result := parseUV([]byte(uvLock("[[package]]\nname = \"x\"\nversion = \"1.0\"\nsource = " +
			testCase.source + "\n" + strings.Join(testCase.extra, "\n") + "\n\n")))
		checkArtifactCase(t, name, result, "x@1.0", testCase.artifactCase)
	}
	// A URL index uv cannot parse withholds the location and the kinds, each counted (Sol).
	unparsed := parseUV([]byte(uvLock("[[package]]\nname = \"x\"\nversion = \"1.0\"\n" +
		"source = { registry = \"https://[\" }\n" + pypiSdist + "\n\n")))
	if entry, listed := byName(unparsed)["x@1.0"]; !listed || entry.ArtifactKinds != 0 ||
		unparsed.DroppedValues != 2 {
		t.Errorf("registry https://[: kinds %q (listed %v), %d dropped, want listed, none and 2 dropped",
			entry.ArtifactKinds, listed, unparsed.DroppedValues)
	}
}

// TestPoetryArtifactKinds: an index package's kinds are its files' names when each is a wheel or
// a .tar.gz, .tar.bz2 or .zip source archive of the package's name and version with a hash Poetry
// matches, and an empty list records none. Any other name, and a list Poetry fails on, is withheld
// and counted. A git, directory, file or url source has none and is not counted, as the column
// covers registry packages only (Grok, Gemini, Sol, CodeRabbit).
func TestPoetryArtifactKinds(t *testing.T) {
	file := func(names ...string) string {
		var items []string
		for index, name := range names {
			digest := strings.Repeat(string(rune('a'+index)), 64)
			items = append(items, `{file = "`+name+`", hash = "sha256:`+digest+`"}`)
		}
		return "files = [" + strings.Join(items, ", ") + "]"
	}
	source := func(kind, url string, extra ...string) string {
		return "[package.source]\ntype = \"" + kind + "\"\nurl = \"" + url + "\"\n" +
			strings.Join(extra, "\n")
	}
	for name, testCase := range map[string]struct {
		extra []string
		artifactCase
	}{
		"both":         {[]string{file("x-1.0.tar.gz", "x-1.0-py3-none-any.whl")}, artifactCase{artifactBoth, false}},
		"zip":          {[]string{file("x-1.0.zip")}, artifactCase{artifactSdist, false}},
		"tar.bz2":      {[]string{file("X-1.0.tar.bz2")}, artifactCase{artifactSdist, false}},
		"wheel":        {[]string{file("x-1.0-cp312-cp312-manylinux_2_17_x86_64.whl")}, artifactCase{artifactWheel, false}},
		"legacy index": {[]string{file("x-1.0.tar.gz"), source("legacy", "https://pypi.corp.example.com/simple", `reference = "corp"`)}, artifactCase{artifactSdist, false}},
		// Poetry looks up a legacy source by its `reference` and fails without a string one
		// (Gemini).
		"legacy no reference":       {[]string{file("x-1.0.tar.gz"), source("legacy", "https://pypi.corp.example.com/simple")}, artifactCase{0, true}},
		"legacy number reference":   {[]string{file("x-1.0.tar.gz"), source("legacy", "https://pypi.corp.example.com/simple", `reference = 123`)}, artifactCase{0, true}},
		"legacy empty reference":    {[]string{file("x-1.0.tar.gz"), source("legacy", "https://pypi.corp.example.com/simple", `reference = ""`)}, artifactCase{0, true}},
		"legacy resolved reference": {[]string{file("x-1.0.tar.gz"), source("legacy", "https://pypi.corp.example.com/simple", `resolved_reference = "corp"`)}, artifactCase{0, true}},
		"empty":                     {[]string{"files = []"}, artifactCase{0, false}},
		"egg":                       {[]string{file("x-1.0.egg", "x-1.0.tar.gz")}, artifactCase{0, true}},
		"tar.xz":                    {[]string{file("x-1.0.tar.xz")}, artifactCase{0, true}},
		"tar":                       {[]string{file("x-1.0.tar")}, artifactCase{0, true}},
		"tar.Z":                     {[]string{file("x-1.0.tar.Z")}, artifactCase{0, true}},
		"readme":                    {[]string{file("README.md")}, artifactCase{0, true}},
		"no extension":              {[]string{file("x-1.0")}, artifactCase{0, true}},
		"bare wheel":                {[]string{file(".whl")}, artifactCase{0, true}},
		"separator":                 {[]string{file("a/.whl")}, artifactCase{0, true}},
		"uppercase":                 {[]string{file("x-1.0-py3-none-any.WHL")}, artifactCase{0, true}},
		"tar.whl":                   {[]string{file("x-1.0.tar.whl")}, artifactCase{0, true}},
		"other name":                {[]string{file("y-1.0.tar.gz")}, artifactCase{0, true}},
		"other version":             {[]string{file("x-2.0-py3-none-any.whl")}, artifactCase{0, true}},
		"unnamed":                   {[]string{`files = [{hash = "` + sdistHash + `"}]`}, artifactCase{0, true}},
		// A source that is not an index has no kinds, and none is counted, whatever it names.
		"url wheel":  {[]string{file("x-1.0-py3-none-any.whl"), source("url", "https://files.example.com/x-1.0-py3-none-any.whl")}, artifactCase{0, false}},
		"file wheel": {[]string{"files = []", source("file", "dist/x-1.0-py3-none-any.whl")}, artifactCase{0, false}},
		"git": {[]string{"files = []", source("git", "https://github.com/o/r.git", `reference = "main"`,
			`resolved_reference = "`+strings.Repeat("c", 40)+`"`)}, artifactCase{0, false}},
		"directory":       {[]string{"files = []", source("directory", "../x")}, artifactCase{0, false}},
		"directory wheel": {[]string{"files = []", source("directory", "../dist/x-1.0-py3-none-any.whl/.")}, artifactCase{0, false}},
		"directory files": {[]string{file("x-1.0.tar.gz"), source("directory", "../x")}, artifactCase{0, false}},
		"git subdirectory": {[]string{"files = []", source("git", "https://github.com/o/r.git", `reference = "main"`,
			`resolved_reference = "`+strings.Repeat("c", 40)+`"`, `subdirectory = "x-1.0-py3-none-any.whl"`)}, artifactCase{0, false}},
		// poetry-core's splitext takes a `.tar` before the last extension into it, so the index
		// readers do not offer these names (Gemini).
		"tar stem wheel": {[]string{file("x-1.0-py3-none-any.tar.whl", "x-1.0.tar.gz")}, artifactCase{0, true}},
		"TAR stem wheel": {[]string{file("x-1.0-py3-none-any.TAR.whl")}, artifactCase{0, true}},
		// Poetry reads every element's hash and compares it with a lowercase hexadecimal digest it
		// computes, so it fails on a missing hash or never matches one in another form (Gemini).
		"uppercase hash": {[]string{`files = [{file = "x-1.0-py3-none-any.whl", hash = "sha256:` + strings.Repeat("A", 64) +
			`"}, {file = "x-1.0.tar.gz", hash = "` + sdistHash + `"}]`}, artifactCase{0, true}},
		"missing hash": {[]string{`files = [{file = "x-1.0-py3-none-any.whl"}]`}, artifactCase{0, true}},
		"blake2b hash": {[]string{`files = [{file = "x-1.0.tar.gz", hash = "blake2b:` + strings.Repeat("a", 64) + `"}]`}, artifactCase{0, true}},
		// Poetry matches a hash of another algorithm than sha256 only on an index that
		// advertises it, which PyPI does not (CodeRabbit).
		"md5 hash":    {[]string{`files = [{file = "x-1.0.tar.gz", hash = "md5:` + strings.Repeat("a", 32) + `"}]`}, artifactCase{0, true}},
		"sha512 hash": {[]string{`files = [{file = "x-1.0.tar.gz", hash = "sha512:` + strings.Repeat("a", 128) + `"}]`}, artifactCase{0, true}},
		// Poetry's chooser reads a build tag's leading digits with int(), which may refuse more
		// than 640 digits, the lowest digit limit Python takes (Gemini, CodeRabbit).
		"long build tag": {[]string{file("x-1.0-" + strings.Repeat("9", 641) + "a-py3-none-any.whl")}, artifactCase{0, true}},
		"build tag 640":  {[]string{file("x-1.0-" + strings.Repeat("9", 640) + "-py3-none-any.whl")}, artifactCase{artifactWheel, false}},
	} {
		result := parsePoetry([]byte(poetryLock("2.1", poetryPackage("x", "1.0",
			append([]string{`groups = ["main"]`}, testCase.extra...)...))))
		checkArtifactCase(t, name, result, "x@1.0", testCase.artifactCase)
	}
	// A `.tar` before `.zip` makes the extension `.tar.zip`, which the index readers do not offer,
	// in any case (Gemini).
	for _, version := range []string{"1.0+a.tar", "1.0+a.TAR"} {
		result := parsePoetry([]byte(poetryLock("2.1", poetryPackage("x", version, `groups = ["main"]`,
			`files = [{file = "x-`+version+`.zip", hash = "`+sdistHash+`"}]`))))
		checkArtifactCase(t, version, result, "x@"+version, artifactCase{0, true})
	}
	// A hash this table does not report is dropped too, and each is counted (Gemini).
	for name, hash := range map[string]string{"number": "123", "bad": `"bad"`,
		"short": `"sha256:` + strings.Repeat("a", 63) + `"`} {
		result := parsePoetry([]byte(poetryLock("2.1", poetryPackage("x", "1.0", `groups = ["main"]`,
			`files = [{file = "x-1.0.tar.gz", hash = `+hash+`}]`))))
		// The row is required, so a missing row's zero kinds cannot pass (CodeRabbit).
		entry, listed := byName(result)["x@1.0"]
		if !listed || entry.ArtifactKinds != 0 || result.DroppedValues != 2 {
			t.Errorf("%s hash: kinds %q (listed %v), %d dropped, want listed, none and 2 dropped",
				name, entry.ArtifactKinds, listed, result.DroppedValues)
		}
	}
	// A list Poetry fails on drops its hashes and its kinds, each counted.
	notList := parsePoetry([]byte(poetryLock("2.1", poetryPackage("x", "1.0", `groups = ["main"]`,
		`files = "x"`))))
	// The package stays listed with no kinds (CodeRabbit).
	if entry, listed := byName(notList)["x@1.0"]; !listed || entry.ArtifactKinds != 0 ||
		notList.DroppedValues != 2 {
		t.Errorf("files not a list: kinds %q (listed %v), %d dropped values, want listed, none and 2",
			entry.ArtifactKinds, listed, notList.DroppedValues)
	}
	// A lock-version 1.1 file source with `..` drops its hashes, as Poetry resolves the path on
	// the disk, counted, and has no kinds to count (Gemini).
	parent := parsePoetry([]byte(poetryLock("1.1", poetryPackage("x", "1.0", `category = "main"`,
		source("file", "dist/../x-1.0.tar.gz"))) + "\n[metadata.files]\n" +
		`x = [{file = "x-1.0.tar.gz", hash = "` + sdistHash + `"}]` + "\n"))
	if entry, listed := byName(parent)["x@1.0"]; !listed || entry.ArtifactKinds != 0 ||
		parent.DroppedValues != 1 {
		t.Errorf("file source with ..: listed %v, %d dropped values, want listed, no kinds and 1: %+v",
			listed, parent.DroppedValues, parent)
	}
}

// TestPoetrySharedFileArtifacts: lock-version 1.1 gives a package the kinds of its name's
// [metadata.files] list only when one record has that name, as the list holds every version's
// files.
func TestPoetrySharedFileArtifacts(t *testing.T) {
	result := parsePoetry([]byte(poetryLock("1.1",
		poetryPackage("single", "1.0", `category = "main"`),
		poetryPackage("twice", "1.0", `category = "main"`),
		poetryPackage("twice", "2.0", `category = "main"`, `markers = "python_version >= \"3.12\""`)) +
		"\n[metadata.files]\n" +
		`single = [{file = "single-1.0.tar.gz", hash = "` + sdistHash + `"}]` + "\n" +
		`twice = [{file = "twice-1.0.tar.gz", hash = "` + sdistHash + `"}, ` +
		`{file = "twice-2.0-py3-none-any.whl", hash = "` + wheelHash + `"}]` + "\n"))
	if result.Malformed || result.Unsupported {
		t.Fatalf("result: %+v", result)
	}
	entries := byName(result)
	for key, want := range map[string]artifactKinds{
		"single@1.0": artifactSdist, "twice@1.0": 0, "twice@2.0": 0,
	} {
		entry, listed := entries[key]
		if !listed || entry.ArtifactKinds != want {
			t.Errorf("%s artifact kinds = %q (listed %v), want %q", key, entry.ArtifactKinds, listed,
				want)
		}
	}
	if result.DroppedValues != 0 {
		t.Errorf("dropped values = %d, want 0", result.DroppedValues)
	}
}

// TestPipenvArtifactKinds: a Pipfile.lock records hashes without saying which file each is for,
// so no package has kinds, and none is counted, an index, a file and a version control package
// alike, whatever its URL or subdirectory names (Grok, Sol).
func TestPipenvArtifactKinds(t *testing.T) {
	commit := strings.Repeat("c", 40)
	for name, entries := range map[string]string{
		"index": `"x": {"version": "==1.0", "index": "pypi"}`,
		"git":   `"x": {"git": "https://github.com/o/r.git", "ref": "` + commit + `", "version": "==1.0"}`,
		"git subdirectory wheel": `"x": {"git": "https://github.com/o/r.git", "ref": "` + commit +
			`", "subdirectory": "pkg.whl", "version": "==1.0"}`,
		"git wheel URL": `"x": {"git": "https://example.com/repo.whl", "version": "==1.0"}`,
		"prefixed file": `"x": {"file": "git+https://github.com/o/p.git", "version": "==1.0"}`,
		"wheel file":    `"x": {"file": "https://files.example.com/x-1.0.whl", "version": "==1.0"}`,
		"git pip_args":  `"x": {"git": "https://github.com/o/r.git", "ref": "` + commit + `", "version": "==1.0", "pip_args": ["--only-binary=:all:"]}`,
	} {
		result := parsePipenv([]byte(pipfileLock(`"pipfile-spec": 6, `, `, "default": {`+entries+`}`)))
		entry, listed := byName(result)["x@1.0"]
		if !listed || entry.ArtifactKinds != 0 || result.DroppedValues != 0 {
			t.Errorf("%s: kinds %q (listed %v), %d dropped, want none and 0: %+v", name,
				entry.ArtifactKinds, listed, result.DroppedValues, result)
		}
	}
}

// TestArtifactKindsMerge: two records of one artifact with the same kinds keep them, and with
// different kinds, or one withheld, the entry's are withheld, counted once.
func TestArtifactKindsMerge(t *testing.T) {
	record := func(kinds artifactKinds, withheld bool) candidate {
		return candidate{name: "demo", version: "1.0", location: resolution{Kind: kindRemote},
			locationOK: true, artifactKinds: kinds, artifactsWithheld: withheld}
	}
	hashDropped := record(0, true)
	hashDropped.hashes.dropped = true
	for name, testCase := range map[string]struct {
		records []candidate
		want    artifactKinds
		dropped int
	}{
		"same":           {[]candidate{record(artifactSdist, false), record(artifactSdist, false)}, artifactSdist, 0},
		"different":      {[]candidate{record(artifactSdist, false), record(artifactWheel, false)}, 0, 1},
		"withheld first": {[]candidate{record(0, true), record(artifactWheel, false)}, 0, 1},
		"withheld later": {[]candidate{record(artifactWheel, false), record(0, true), record(artifactWheel, false)}, 0, 1},
		// A withheld kind from a list that also dropped a hash counts both, in either order
		// (CodeRabbit, Gemini).
		"decided then withheld with a hash": {[]candidate{record(artifactWheel, false), hashDropped}, 0, 2},
		"withheld with a hash then decided": {[]candidate{hashDropped, record(artifactWheel, false)}, 0, 2},
	} {
		gathered := newCollector("1")
		for _, found := range testCase.records {
			gathered.add(found)
		}
		result := gathered.finish()
		if len(result.Entries) != 1 || result.Entries[0].ArtifactKinds != testCase.want ||
			result.DroppedValues != testCase.dropped {
			t.Errorf("%s: %+v, want one entry with %q and %d dropped", name, result, testCase.want,
				testCase.dropped)
		}
	}
}

// TestArtifactKindsPublished: each kind is reported as its closed-set name, and none, or a bit no
// kind uses, as empty.
func TestArtifactKindsPublished(t *testing.T) {
	for kinds, want := range map[artifactKinds]string{
		artifactWheel: "wheel", artifactSdist: "sdist", artifactBoth: "sdist,wheel",
		0: "", 4: "",
	} {
		published := publish(row{Entry: lockEntry{Name: "demo", Version: "1.0",
			SourceFile: uvLockFile, ArtifactKinds: kinds}})
		if got := published["artifact_kinds"]; got != want {
			t.Errorf("%d published as %q, want %q", kinds, got, want)
		}
	}
}

// TestPoetryArtifactsOfAnUnreportableName: a package whose name the table cannot report is
// dropped without its files list being classified, so a long name with many files costs about
// what decoding the file costs, rather than a normalization of the name for each file (Sol).
func TestPoetryArtifactsOfAnUnreportableName(t *testing.T) {
	if raceEnabled {
		t.Skip("the race detector inflates allocation, so the run without it checks this")
	}
	name := "x" + strings.Repeat("-", 256<<10) + "y"
	var files strings.Builder
	files.WriteString("files = [")
	for index := range 1000 {
		if index > 0 {
			files.WriteString(", ")
		}
		files.WriteString(`{file = "x_y-1.0.zip", hash = "` + sdistHash + `"}`)
	}
	files.WriteString("]")
	data := []byte(poetryLock("2.1", poetryPackage(name, "1.0", `groups = ["main"]`, files.String())))
	result, allocated := allocatedBy(parsePoetry, data)
	if result.Malformed || len(result.Entries) != 0 || result.Dropped != 1 {
		t.Fatalf("result: %+v, want the one package dropped", result)
	}
	if limit := uint64(16 << 20); allocated > limit {
		t.Errorf("allocated %d MiB for a %d KiB file, want at most %d MiB", allocated>>20,
			len(data)>>10, limit>>20)
	}
	t.Logf("allocated %d KiB for a %d KiB file", allocated>>10, len(data)>>10)
}

// TestUVDiskIndexWindowsPrefixedPath: on Windows a disk index's wheel or sdist `path` with a drive
// prefix replaces the index's folder when uv joins them, and a drive-relative one is not absolute,
// so uv fails to make it a file URL, and its kinds are not decided (CodeRabbit). Elsewhere the
// wheel path is an ordinary relative path.
func TestUVDiskIndexWindowsPrefixedPath(t *testing.T) {
	saved := backslashSeparates
	t.Cleanup(func() { backslashSeparates = saved })
	wheels := []map[string]any{{"path": "C:demo-1.0-py3-none-any.whl"}}
	backslashSeparates = false
	if kinds, decided := uvRegistryArtifacts("vendor/index", nil, wheels); !decided || kinds != artifactWheel {
		t.Errorf("wheel off Windows: kinds %v decided %v, want wheel", kinds, decided)
	}
	backslashSeparates = true
	for name, sdist := range map[string]map[string]any{"wheel": nil,
		"sdist": {"path": "C:demo-1.0.tar.gz"}} {
		var listed []map[string]any
		if sdist == nil {
			listed = wheels
		}
		if kinds, decided := uvRegistryArtifacts("vendor/index", sdist, listed); decided {
			t.Errorf("%s on Windows: kinds %v decided, want not decided", name, kinds)
		}
	}
}

// TestUVDiskRegistryWindowsPrefix: uv converts a disk index's `registry` value with
// `VerbatimUrl::from_absolute_path(root.join(path))` too, even beside a wheel `url`, so on Windows
// one with a `:` or two leading separators, such as `\\?\bad` or `//bad host/share`, leaves the
// kinds not decided, as the wheel and sdist paths do (Gemini). Elsewhere the value is a path.
func TestUVDiskRegistryWindowsPrefix(t *testing.T) {
	saved := backslashSeparates
	t.Cleanup(func() { backslashSeparates = saved })
	pathWheel := []map[string]any{{"path": "demo-1.0-py3-none-any.whl"}}
	urlWheel := []map[string]any{{"url": "https://files.example.com/demo-1.0-py3-none-any.whl"}}
	for _, registry := range []string{`\\?\bad`, "//bad host/share", `\\.\device`, "vendor/a:b"} {
		for _, wheels := range [][]map[string]any{pathWheel, urlWheel} {
			backslashSeparates = false
			if kinds, decided := uvRegistryArtifacts(registry, nil, wheels); !decided ||
				kinds != artifactWheel {
				t.Errorf("%q off Windows: kinds %v decided %v, want wheel", registry, kinds, decided)
			}
			backslashSeparates = true
			if kinds, decided := uvRegistryArtifacts(registry, nil, wheels); decided {
				t.Errorf("%q on Windows: kinds %v decided, want not decided", registry, kinds)
			}
		}
	}
}
