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
// file name of the right kind from each, at an absolute URL, and extracts the sdist, a git source with no path, a directory and an editable
// without wheels are source trees, and every other source, a url, a path, a git archive, a
// source tree with wheels and a registry entry uv cannot build or install from, is withheld and
// counted (Grok, Gemini, CodeRabbit).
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
		"registry sdist hash":  {registry, []string{sdist("")}, artifactCase{0, true}},
		"registry sdist path":  {registry, []string{sdist(`path = "x-1.0.tar.gz", `)}, artifactCase{0, true}},
		"registry sdist wheel": {registry, []string{sdist(`url = "https://files.pythonhosted.org/x-1.0-py3-none-any.whl", `)}, artifactCase{0, true}},
		"registry sdist text":  {registry, []string{sdist(`url = "https://files.pythonhosted.org/x-1.0.txt", `)}, artifactCase{0, true}},
		"registry sdist slash": {registry, []string{sdist(`url = "https://files.pythonhosted.org/packages/", `)}, artifactCase{0, true}},
		"registry sdist escape": {registry, []string{sdist(`url = "https://files.pythonhosted.org/x-1.0.tar%2Egz", `)},
			artifactCase{0, true}},
		"registry wheel path":     {registry, []string{wheel(`path = "x-1.0-py3-none-any.whl", `)}, artifactCase{0, true}},
		"local index sdist path":  {`{ registry = "../index" }`, []string{sdist(`path = "x-1.0.tar.gz", `)}, artifactCase{artifactSdist, false}},
		"local index sdist hash":  {`{ registry = "../index" }`, []string{sdist("")}, artifactCase{0, true}},
		"local index wheel path":  {`{ registry = "../index" }`, []string{wheel(`path = "x-1.0-py3-none-any.whl", `)}, artifactCase{artifactWheel, false}},
		"local index wheel named": {`{ registry = "../index" }`, []string{wheel(`filename = "x-1.0-py3-none-any.whl", `)}, artifactCase{0, true}},
		"url sdist":               {`{ url = "https://files.example.com/x-1.0.tar.gz" }`, []string{sdist("")}, artifactCase{0, true}},
		"url tar.bz2 and wheel": {`{ url = "https://files.example.com/x-1.0.tar.bz2" }`,
			[]string{wheel(`url = "https://files.example.com/x-1.0-py3-none-any.whl", `)}, artifactCase{0, true}},
		"url wheel": {`{ url = "https://files.example.com/x-1.0-py3-none-any.whl" }`,
			[]string{wheel(`url = "https://files.example.com/x-1.0-py3-none-any.whl", `)}, artifactCase{0, true}},
		"url zip host": {`{ url = "https://example.zip/" }`, nil, artifactCase{0, true}},
		"path sdist":   {`{ path = "../dist/x-1.0.tar.gz" }`, nil, artifactCase{0, true}},
		"path tar.bz2": {`{ path = "../dist/x-1.0.tar.bz2" }`, nil, artifactCase{0, true}},
		"path wheel": {`{ path = "../dist/x-1.0-py3-none-any.whl" }`,
			[]string{wheel(`path = "x-1.0-py3-none-any.whl", `)}, artifactCase{0, true}},
		"git archive": {`{ git = "https://github.com/o/r.git?path=dist%2Fx-1.0.tar.gz#` + commit + `" }`, nil, artifactCase{0, true}},
		"git wheel":   {`{ git = "https://github.com/o/r.git?path=dist%2Fx-1.0-py3-none-any.whl#` + commit + `" }`, nil, artifactCase{0, true}},
		"git tree":    {`{ git = "https://github.com/o/r.git?rev=main#` + commit + `" }`, nil, artifactCase{artifactSourceTree, false}},
		"directory":   {`{ directory = "../other" }`, nil, artifactCase{artifactSourceTree, false}},
		"editable":    {`{ editable = "../other" }`, nil, artifactCase{artifactSourceTree, false}},
		"virtual":     {`{ virtual = "../other" }`, nil, artifactCase{0, false}},
		"directory with a wheel": {`{ directory = "../other" }`, []string{`wheels = [{ filename = "x-1.0-py3-none-any.whl" }]`},
			artifactCase{0, true}},
	} {
		result := parseUV([]byte(uvLock("[[package]]\nname = \"x\"\nversion = \"1.0\"\nsource = " +
			testCase.source + "\n" + strings.Join(testCase.extra, "\n") + "\n\n")))
		checkArtifactCase(t, name, result, "x@1.0", testCase.artifactCase)
	}
}

// TestPoetryArtifactKinds: an index package's kinds are its files' names when each is a wheel or
// a .tar.gz, .tar.bz2 or .zip source archive of the package's name and version with a hash Poetry
// matches, a git or directory source without a subdirectory is a source tree, and an empty list
// records none. Any other name, a url or
// file source, and a list Poetry fails on, is withheld and counted (Grok, Gemini, CodeRabbit).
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
		"both":          {[]string{file("x-1.0.tar.gz", "x-1.0-py3-none-any.whl")}, artifactCase{artifactBoth, false}},
		"zip":           {[]string{file("x-1.0.zip")}, artifactCase{artifactSdist, false}},
		"tar.bz2":       {[]string{file("X-1.0.tar.bz2")}, artifactCase{artifactSdist, false}},
		"wheel":         {[]string{file("x-1.0-cp312-cp312-manylinux_2_17_x86_64.whl")}, artifactCase{artifactWheel, false}},
		"legacy index":  {[]string{file("x-1.0.tar.gz"), source("legacy", "https://pypi.corp.example.com/simple")}, artifactCase{artifactSdist, false}},
		"empty":         {[]string{"files = []"}, artifactCase{0, false}},
		"egg":           {[]string{file("x-1.0.egg", "x-1.0.tar.gz")}, artifactCase{0, true}},
		"tar.xz":        {[]string{file("x-1.0.tar.xz")}, artifactCase{0, true}},
		"tar":           {[]string{file("x-1.0.tar")}, artifactCase{0, true}},
		"tar.Z":         {[]string{file("x-1.0.tar.Z")}, artifactCase{0, true}},
		"readme":        {[]string{file("README.md")}, artifactCase{0, true}},
		"no extension":  {[]string{file("x-1.0")}, artifactCase{0, true}},
		"bare wheel":    {[]string{file(".whl")}, artifactCase{0, true}},
		"separator":     {[]string{file("a/.whl")}, artifactCase{0, true}},
		"uppercase":     {[]string{file("x-1.0-py3-none-any.WHL")}, artifactCase{0, true}},
		"tar.whl":       {[]string{file("x-1.0.tar.whl")}, artifactCase{0, true}},
		"other name":    {[]string{file("y-1.0.tar.gz")}, artifactCase{0, true}},
		"other version": {[]string{file("x-2.0-py3-none-any.whl")}, artifactCase{0, true}},
		"unnamed":       {[]string{`files = [{hash = "` + sdistHash + `"}]`}, artifactCase{0, true}},
		"url tar.gz": {[]string{file("x-1.0.tar.gz", "x-1.0-py3-none-any.whl"),
			source("url", "https://files.example.com/x-1.0.tar.gz")}, artifactCase{0, true}},
		"url wheel":    {[]string{file("x-1.0-py3-none-any.whl"), source("url", "https://files.example.com/x-1.0-py3-none-any.whl")}, artifactCase{0, true}},
		"url egg":      {[]string{file("x-1.0.egg"), source("url", "https://files.example.com/x-1.0.egg")}, artifactCase{0, true}},
		"url no files": {[]string{source("url", "https://files.example.com/x-1.0.tar.gz")}, artifactCase{0, true}},
		"file wheel":   {[]string{"files = []", source("file", "dist/x-1.0-py3-none-any.whl")}, artifactCase{0, true}},
		"file sdist":   {[]string{"files = []", source("file", "dist/x-1.0.tar.gz")}, artifactCase{0, true}},
		"git": {[]string{"files = []", source("git", "https://github.com/o/r.git", `reference = "main"`,
			`resolved_reference = "`+strings.Repeat("c", 40)+`"`)}, artifactCase{artifactSourceTree, false}},
		"directory":        {[]string{"files = []", source("directory", "../x")}, artifactCase{artifactSourceTree, false}},
		"directory parent": {[]string{"files = []", source("directory", "..")}, artifactCase{artifactSourceTree, false}},
		"directory slash":  {[]string{"files = []", source("directory", "../x/")}, artifactCase{artifactSourceTree, false}},
		"directory hidden": {[]string{"files = []", source("directory", "../.x")}, artifactCase{artifactSourceTree, false}},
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
		"md5 hash":     {[]string{`files = [{file = "x-1.0.tar.gz", hash = "md5:` + strings.Repeat("a", 32) + `"}]`}, artifactCase{artifactSdist, false}},
		// Poetry appends a subdirectory to the source's path and installs a wheel it names without a
		// build (Sol).
		"directory subdirectory": {[]string{"files = []", source("directory", "../x", `subdirectory = "x-1.0-py3-none-any.whl"`)},
			artifactCase{0, true}},
		"git subdirectory": {[]string{"files = []", source("git", "https://github.com/o/r.git", `reference = "main"`,
			`resolved_reference = "`+strings.Repeat("c", 40)+`"`, `subdirectory = "pkg"`)}, artifactCase{0, true}},
		"directory number subdirectory": {[]string{"files = []", source("directory", "../x", `subdirectory = 1`)},
			artifactCase{0, true}},
		"directory empty subdirectory": {[]string{"files = []", source("directory", "../x", `subdirectory = ""`)},
			artifactCase{artifactSourceTree, false}},
		// A directory url may name a wheel or an archive, which Poetry installs or builds as one.
		"directory wheel": {[]string{"files = []", source("directory", "../dist/x-1.0-py3-none-any.whl")}, artifactCase{0, true}},
		"directory sdist": {[]string{"files = []", source("directory", "../dist/x-1.0.tar.gz")}, artifactCase{0, true}},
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
		if entry := byName(result)["x@1.0"]; entry.ArtifactKinds != 0 || result.DroppedValues != 2 {
			t.Errorf("%s hash: kinds %q, %d dropped, want none and 2 dropped", name,
				entry.ArtifactKinds, result.DroppedValues)
		}
	}
	// A list Poetry fails on drops its hashes and its kinds, each counted.
	notList := parsePoetry([]byte(poetryLock("2.1", poetryPackage("x", "1.0", `groups = ["main"]`,
		`files = "x"`))))
	if notList.DroppedValues != 2 {
		t.Errorf("files not a list: %d dropped values, want 2", notList.DroppedValues)
	}
	// A lock-version 1.1 file source with `..` drops its hashes, as Poetry resolves the path on
	// the disk, and its kinds, each counted (Gemini).
	parent := parsePoetry([]byte(poetryLock("1.1", poetryPackage("x", "1.0", `category = "main"`,
		source("file", "dist/../x-1.0.tar.gz"))) + "\n[metadata.files]\n" +
		`x = [{file = "x-1.0.tar.gz", hash = "` + sdistHash + `"}]` + "\n"))
	if parent.DroppedValues != 2 {
		t.Errorf("file source with ..: %d dropped values, want 2: %+v", parent.DroppedValues, parent)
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
// so an index or file package has no kinds, and a version control package, which pip builds from
// its checkout, is a source tree only when pip clones its URL as written and its line is pip's
// own. One whose URL pipenv passes without the `git+` prefix, one whose line another line may
// change, and a `file` with a `git+` prefix this table does not read have none, with the location
// counted, and one that may take `pip_args` has its kinds withheld and counted (Gemini).
func TestPipenvArtifactKinds(t *testing.T) {
	commit := strings.Repeat("c", 40)
	for name, testCase := range map[string]struct {
		entries string
		want    artifactKinds
		dropped int
	}{
		"index": {`"x": {"version": "==1.0", "index": "pypi"}`, 0, 0},
		"git":   {`"x": {"git": "https://github.com/o/r.git", "ref": "` + commit + `", "version": "==1.0"}`, artifactSourceTree, 0},
		"prefixed file": {`"x": {"file": "git+https://github.com/o/p.git", "version": "==1.0"}`,
			artifactSourceTree, 0},
		"wheel file": {`"x": {"file": "https://files.example.com/x-1.0.whl", "version": "==1.0"}`, 0, 0},
		"git+ in the path": {`"x": {"git": "https://files.example.com/git+pkg/x-1.0-py3-none-any.whl", "version": "==1.0"}`,
			0, 1},
		"prefixed file not read": {`"x": {"file": "git+foo:bar.whl", "version": "==1.0"}`, 0, 1},
		"line changed by another": {`"x": {"git": "https://github.com/o/r.git", "ref": "` + commit + `", "version": "==1.0"}, ` +
			`"y": {"version": "==2.0", "markers": "python_version >= '3.9' # x"}`, 0, 2},
		"pip_args": {`"x": {"git": "https://github.com/o/r.git", "ref": "` + commit + `", "version": "==1.0", ` +
			`"pip_args": ["--only-binary=:all:"]}`, 0, 1},
	} {
		result := parsePipenv([]byte(pipfileLock(`"pipfile-spec": 6, `, `, "default": {`+testCase.entries+`}`)))
		entry, listed := byName(result)["x@1.0"]
		if !listed || entry.ArtifactKinds != testCase.want || result.DroppedValues != testCase.dropped {
			t.Errorf("%s: kinds %q (listed %v), %d dropped, want %q and %d: %+v", name,
				entry.ArtifactKinds, listed, result.DroppedValues, testCase.want, testCase.dropped, result)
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

// TestArtifactKindsPublished: each kind is reported as its closed-set name, and none, or a
// combination no format gives, as empty.
func TestArtifactKindsPublished(t *testing.T) {
	for kinds, want := range map[artifactKinds]string{
		artifactWheel: "wheel", artifactSdist: "sdist", artifactBoth: "sdist,wheel",
		artifactSourceTree: "source_tree", 0: "", artifactSourceTree | artifactWheel: "",
	} {
		published := publish(row{Entry: lockEntry{Name: "demo", Version: "1.0",
			SourceFile: uvLockFile, ArtifactKinds: kinds}})
		if got := published["artifact_kinds"]; got != want {
			t.Errorf("%d published as %q, want %q", kinds, got, want)
		}
	}
}
