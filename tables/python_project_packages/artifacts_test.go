package python_project_packages

import (
	"strings"
	"testing"
)

// TestUVArtifactKinds: a registry package's kinds are its sdist entry and wheels, a url, path or
// git archive source's are the extension of the archive it names and its wheels, a git source with
// no path, a directory and an editable are source trees, and a url outside the allowlist is
// withheld and counted.
func TestUVArtifactKinds(t *testing.T) {
	commit := strings.Repeat("a", 40)
	pkg := func(name, source string, extra ...string) string {
		return "[[package]]\nname = \"" + name + "\"\nversion = \"1.0\"\nsource = " + source + "\n" +
			strings.Join(extra, "\n") + "\n\n"
	}
	registry := `{ registry = "https://pypi.org/simple" }`
	sdist := `sdist = { url = "https://files.pythonhosted.org/x-1.0.tar.gz", hash = "` + sdistHash + `" }`
	wheels := `wheels = [{ url = "https://files.pythonhosted.org/x-1.0-py3-none-any.whl", hash = "` +
		wheelHash + `" }]`
	result := parseUV([]byte(uvLock(
		pkg("both", registry, sdist, wheels),
		pkg("sdistonly", registry, sdist),
		pkg("wheelonly", registry, wheels),
		pkg("neither", registry),
		pkg("urlsdist", `{ url = "https://files.example.com/urlsdist-1.0.tar.gz" }`,
			`sdist = { hash = "`+sdistHash+`" }`),
		pkg("urlwheel", `{ url = "https://files.example.com/urlwheel-1.0-py3-none-any.whl" }`,
			`wheels = [{ url = "https://files.example.com/urlwheel-1.0-py3-none-any.whl", hash = "`+
				wheelHash+`" }]`),
		pkg("urlunsure", `{ url = "ftp://files.example.com/urlunsure-1.0.tar.gz" }`),
		pkg("pathsdist", `{ path = "../dist/pathsdist-1.0.tar.gz" }`),
		pkg("pathwheel", `{ path = "../dist/pathwheel-1.0-py3-none-any.whl" }`,
			`wheels = [{ path = "pathwheel-1.0-py3-none-any.whl", hash = "`+wheelHash+`" }]`),
		pkg("gittree", `{ git = "https://github.com/o/r.git?rev=main#`+commit+`" }`),
		pkg("gitarchive", `{ git = "https://github.com/o/r.git?path=dist%2Fa-1.0.tar.gz#`+commit+`" }`),
		pkg("directory", `{ directory = "../other" }`),
		pkg("editable", `{ editable = "../other-editable" }`))))
	entries := byName(result)
	for key, want := range map[string]artifactKinds{
		"both@1.0": artifactBoth, "sdistonly@1.0": artifactSdist, "wheelonly@1.0": artifactWheel,
		"neither@1.0": 0, "urlsdist@1.0": artifactSdist, "urlwheel@1.0": artifactWheel,
		"urlunsure@1.0": 0, "pathsdist@1.0": artifactSdist, "pathwheel@1.0": artifactWheel,
		"gittree@1.0": artifactSourceTree, "gitarchive@1.0": artifactSdist,
		"directory@1.0": artifactSourceTree, "editable@1.0": artifactSourceTree,
	} {
		entry, listed := entries[key]
		if !listed || entry.ArtifactKinds != want {
			t.Errorf("%s artifact kinds = %q (listed %v), want %q", key, entry.ArtifactKinds, listed,
				want)
		}
	}
	// The ftp url's kinds are withheld and counted, and its host, outside the allowlist, makes
	// the file unchecked.
	if result.DroppedValues != 1 {
		t.Errorf("dropped values = %d, want 1", result.DroppedValues)
	}
}

// TestPoetryArtifactKinds: an index package's kinds are its files' names, skipping the extensions
// Poetry's chooser passes over, a url package's are its files', a file source's is its path's, a git
// or directory source is a source tree, an empty list records none, and a list Poetry fails on or
// a file path this table does not decide is withheld and counted.
func TestPoetryArtifactKinds(t *testing.T) {
	file := func(names ...string) string {
		var items []string
		for index, name := range names {
			digest := strings.Repeat(string(rune('a'+index)), 64)
			items = append(items, `{file = "`+name+`", hash = "sha256:`+digest+`"}`)
		}
		return "files = [" + strings.Join(items, ", ") + "]"
	}
	groups := `groups = ["main"]`
	source := func(kind, url string, extra ...string) string {
		return "[package.source]\ntype = \"" + kind + "\"\nurl = \"" + url + "\"\n" +
			strings.Join(extra, "\n")
	}
	result := parsePoetry([]byte(poetryLock("2.1",
		poetryPackage("both", "1.0", groups, file("both-1.0.tar.gz", "both-1.0-py3-none-any.whl")),
		poetryPackage("sdistonly", "1.0", groups, file("sdistonly-1.0.zip")),
		poetryPackage("wheelonly", "1.0", groups, file("wheelonly-1.0-py3-none-any.whl")),
		poetryPackage("egg", "1.0", groups, file("egg-1.0.egg", "egg-1.0.tar.gz")),
		poetryPackage("other", "1.0", groups, file("other-1.0.tar.xz")),
		poetryPackage("empty", "1.0", groups, "files = []"),
		poetryPackage("tarwhl", "1.0", groups, file("tarwhl-1.0.tar.whl")),
		poetryPackage("unnamed", "1.0", groups, `files = [{hash = "`+sdistHash+`"}]`),
		poetryPackage("notalist", "1.0", groups, `files = "x"`),
		poetryPackage("viaurl", "1.0", groups, file("viaurl-1.0-py3-none-any.whl"),
			source("url", "https://files.example.com/viaurl-1.0-py3-none-any.whl")),
		poetryPackage("urlegg", "1.0", groups, file("urlegg-1.0.egg"),
			source("url", "https://files.example.com/urlegg-1.0.egg")),
		poetryPackage("filewheel", "1.0", groups, "files = []",
			source("file", "dist/filewheel-1.0-py3-none-any.whl")),
		poetryPackage("filesdist", "1.0", groups, "files = []", source("file", "dist/filesdist-1.0.tar.gz")),
		poetryPackage("fileup", "1.0", groups, "files = []", source("file", "dist/x.whl/../fileup.tar.gz")),
		poetryPackage("filesub", "1.0", groups, "files = []",
			source("file", "dist/filesub-1.0.tar.gz", `subdirectory = "pkg"`)),
		poetryPackage("viagit", "1.0", groups, "files = []",
			source("git", "https://github.com/o/r.git", `reference = "main"`,
				`resolved_reference = "`+strings.Repeat("c", 40)+`"`)),
		poetryPackage("viadir", "1.0", groups, "files = []", source("directory", "../viadir")))))
	if result.Malformed || result.Unsupported {
		t.Fatalf("result: %+v", result)
	}
	entries := byName(result)
	for key, want := range map[string]artifactKinds{
		"both@1.0": artifactBoth, "sdistonly@1.0": artifactSdist, "wheelonly@1.0": artifactWheel,
		"egg@1.0": artifactSdist, "other@1.0": artifactSdist, "empty@1.0": 0, "tarwhl@1.0": 0,
		"unnamed@1.0": 0, "notalist@1.0": 0, "viaurl@1.0": artifactWheel, "urlegg@1.0": artifactSdist,
		"filewheel@1.0": artifactWheel, "filesdist@1.0": artifactSdist, "fileup@1.0": 0,
		"filesub@1.0": 0, "viagit@1.0": artifactSourceTree, "viadir@1.0": artifactSourceTree,
	} {
		entry, listed := entries[key]
		if !listed || entry.ArtifactKinds != want {
			t.Errorf("%s artifact kinds = %q (listed %v), want %q", key, entry.ArtifactKinds, listed,
				want)
		}
	}
	// tarwhl, unnamed, fileup and filesub withhold their kinds, and notalist its hashes, with
	// its kinds counted once with them.
	if result.DroppedValues != 5 {
		t.Errorf("dropped values = %d, want 5", result.DroppedValues)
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
// its checkout, is a source tree.
func TestPipenvArtifactKinds(t *testing.T) {
	commit := strings.Repeat("c", 40)
	result := parsePipenv([]byte(pipfileLock(`"pipfile-spec": 6, `,
		`, "default": {"requests": {"version": "==2.32.3", "index": "pypi", "hashes": ["`+sdistHash+`", "`+wheelHash+`"]},`+
			` "viagit": {"git": "https://github.com/o/r.git", "ref": "`+commit+`", "version": "==1.0"},`+
			` "prefixed": {"file": "git+https://github.com/o/p.git", "version": "==1.0"},`+
			` "wheel": {"file": "https://files.example.com/wheel-1.0.whl", "version": "==1.0"}}`)))
	entries := byName(result)
	for key, want := range map[string]artifactKinds{
		"requests@2.32.3": 0, "viagit@1.0": artifactSourceTree, "prefixed@1.0": artifactSourceTree,
		"wheel@1.0": 0,
	} {
		entry, listed := entries[key]
		if !listed || entry.ArtifactKinds != want {
			t.Errorf("%s artifact kinds = %q (listed %v), want %q", key, entry.ArtifactKinds, listed,
				want)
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
	for name, testCase := range map[string]struct {
		records []candidate
		want    artifactKinds
		dropped int
	}{
		"same":           {[]candidate{record(artifactSdist, false), record(artifactSdist, false)}, artifactSdist, 0},
		"different":      {[]candidate{record(artifactSdist, false), record(artifactWheel, false)}, 0, 1},
		"withheld first": {[]candidate{record(0, true), record(artifactWheel, false)}, 0, 1},
		"withheld later": {[]candidate{record(artifactWheel, false), record(0, true), record(artifactWheel, false)}, 0, 1},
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
