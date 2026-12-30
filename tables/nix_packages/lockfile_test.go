package nix_packages

import (
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"testing"
)

const (
	revA     = "d33083e70a19ddc785e800fe616d5458c4651efb"
	revB     = "ea2630b7470978622c7689a1ff75d2b389175399"
	narHashA = "sha256-V1h85lUaJBQoHFrB2vpXZOE0Ju1MYSnIpsehoVZYlDo="
)

// githubNode is a locked GitHub node with the given extra locked and original attributes.
func githubNode(owner, repo, lockedExtra, originalExtra string) string {
	return `{"locked":{"lastModified":1796020869,"narHash":"` + narHashA + `","owner":"` + owner +
		`","repo":"` + repo + `","rev":"` + revA + `","type":"github"` + lockedExtra + `},` +
		`"original":{"owner":"` + owner + `","repo":"` + repo + `","type":"github"` + originalExtra + `}}`
}

// lockWith builds a version 7 lock file whose root has the given inputs and whose nodes are the
// given members.
func lockWith(rootInputs string, nodes ...string) string {
	members := append([]string{`"root":{"inputs":{` + rootInputs + `}}`}, nodes...)
	return `{"nodes":{` + strings.Join(members, ",") + `},"root":"root","version":7}`
}

func names(entries []nixEntry) []string {
	var out []string
	for _, entry := range entries {
		out = append(out, entry.Name+"|"+entry.AttrPath+"|"+entry.Relationship)
	}
	return out
}

// TestParseLockRealFixtures: each real lock file lists every input the root reaches, with the
// columns its locked attributes give, and no finding.
func TestParseLockRealFixtures(t *testing.T) {
	for name, want := range map[string][]string{
		"home-manager": {"nixpkgs|nixpkgs|direct"},
		"flake-parts":  {"nixpkgs-lib|nixpkgs-lib|direct"},
		"nixvim":       {"flake-parts|flake-parts|direct", "nixpkgs|nixpkgs|direct", "systems|systems|direct"},
	} {
		t.Run(name, func(t *testing.T) {
			data, err := os.ReadFile(filepath.Join("testdata", "real", "flake-lock-7", name, "flake.lock"))
			if err != nil {
				t.Fatal(err)
			}
			result := parseLock(data)
			if got := names(result.Entries); strings.Join(got, ",") != strings.Join(want, ",") {
				t.Errorf("entries = %v, want %v", got, want)
			}
			if result.Unchecked+result.Dropped+result.DroppedValues != 0 || result.Truncated {
				t.Errorf("findings in %+v", result)
			}
		})
	}
	data, err := os.ReadFile(filepath.Join("testdata", "real", "flake-lock-7", "home-manager", "flake.lock"))
	if err != nil {
		t.Fatal(err)
	}
	entries := parseLock(data).Entries
	if len(entries) == 0 {
		t.Fatal("home-manager lists no entries")
	}
	entry := entries[0]
	if entry.InputType != typeTarball || entry.SourceHost != "releases.nixos.org" ||
		entry.Rev != "aa994752b26810444f71141fd14eb427c0748824" || entry.Repo != "" ||
		entry.IsFlake != "1" || entry.FormatVersion != "7" || entry.LastModified != "1796878850" {
		t.Errorf("tarball entry = %+v", entry)
	}
	data, err = os.ReadFile(filepath.Join("testdata", "real", "flake-lock-7", "nixvim", "flake.lock"))
	if err != nil {
		t.Fatal(err)
	}
	for _, entry := range parseLock(data).Entries {
		switch entry.Name {
		case "systems":
			if entry.IsFlake != "0" || entry.Ref != "future-26.11" || entry.Repo != "nix-systems/default" ||
				entry.SourceHost != "github.com" {
				t.Errorf("systems = %+v", entry)
			}
		case "nixpkgs":
			if entry.Ref != "nixpkgs-unstable" || entry.Repo != "NixOS/nixpkgs" {
				t.Errorf("nixpkgs = %+v", entry)
			}
		}
	}
}

// TestParseLockVersions: version 7 is read, 5 and 6 and a non-integer number or boolean are
// unmodeled, any other integer or a missing version is unsupported, and a string, null, array or
// object is malformed, as json.value("version", 0) throws on one. A version read lists the one
// input, and any other lists nothing.
func TestParseLockVersions(t *testing.T) {
	body := `"nodes":{"root":{"inputs":{"a":"a"}},"a":` + githubNode("NixOS", "nixpkgs", "", "") + `},"root":"root"`
	for version, want := range map[string]string{
		`7`: "ok", `5`: "unmodeled", `6`: "unmodeled", `true`: "unmodeled",
		// get<int> truncates a double toward zero, so these read as 7, 10, 6, 5 or 0.
		`7.0`: "ok", `7.9`: "ok", `0.7e1`: "ok", `70e-1`: "ok", `7E0`: "ok", `1e1`: "unsupported",
		`6.9`: "unmodeled", `5.1`: "unmodeled", `-0.5`: "unsupported", `1e-400`: "unsupported",
		// static_cast<int> of a double whose truncation is outside 32 bits is undefined.
		`2147483648.0`: "unmodeled", `-2147483649.5`: "unmodeled", `1e10`: "unmodeled",
		`2147483647.9`: "unsupported", `8`: "unsupported", `4`: "unsupported", `-7`: "unsupported", ``: "unsupported",
		`"7"`: "malformed", `null`: "malformed", `[7]`: "malformed", `{}`: "malformed",
		// get<int> wraps an integer outside 32 bits, so 2^32+7 and -(2^32)+7 read as 7.
		`4294967303`: "unmodeled", `-4294967289`: "unmodeled", `2147483647`: "unsupported",
		`-2147483648`: "unsupported",
		// strtod reads every digit and exponent digit, so these are 0, 7, 7 and 7.
		`7` + strings.Repeat("0", 10000) + `e-100000`: "unsupported", `0.` + strings.Repeat("0", 99999) + `7e100000`: "ok",
		`7` + strings.Repeat("0", 100000) + `e-100000`: "ok", `0.` + strings.Repeat("0", 1000) + `7e1001`: "ok",
		`0.99999999999999999e1`: "unsupported", `6.99999999999999999`: "ok", `7e-0000000000000000000000000001`: "unsupported",
	} {
		document := `{` + body + `}`
		if version != "" {
			document = `{` + body + `,"version":` + version + `}`
		}
		result := parseLock([]byte(document))
		got := "ok"
		switch {
		case result.Malformed:
			got = "malformed"
		case result.Unsupported:
			got = "unsupported"
		case result.VersionUnmodeled:
			got = "unmodeled"
		case result.Unmodeled:
			got = "json unmodeled"
		}
		wantEntries := 0
		if want == "ok" {
			wantEntries = 1
		}
		if got != want || len(result.Entries) != wantEntries {
			t.Errorf("version %.60q: got %s with %d entries, want %s with %d", version, got, len(result.Entries), want, wantEntries)
		}
	}
}

// TestParseLockMalformed: each file LockFile::LockFile refuses lists nothing and is malformed.
func TestParseLockMalformed(t *testing.T) {
	node := githubNode("NixOS", "nixpkgs", "", "")
	for name, document := range map[string]string{
		"not json":            `{"version":7,`,
		"invalid utf-8":       "{\"version\":7,\"root\":\"r\xff\"}",
		"not an object":       `[7]`,
		"no root":             `{"version":7,"nodes":{}}`,
		"root not a string":   `{"version":7,"root":1,"nodes":{}}`,
		"nodes a string":      `{"version":7,"root":"root","nodes":"x"}`,
		"missing node":        lockWith(`"a":"a"`),
		"cycle to root":       lockWith(`"a":"root"`),
		"input a number":      lockWith(`"a":1`),
		"follows not strings": lockWith(`"a":[1]`),
		"node not an object":  lockWith(`"a":"a"`, `"a":"x"`),
		"no locked":           lockWith(`"a":"a"`, `"a":{"original":{"type":"github","owner":"o","repo":"r"}}`),
		"no original":         lockWith(`"a":"a"`, `"a":{"locked":{"type":"github"}}`),
		"no type":             lockWith(`"a":"a"`, `"a":{"locked":{"owner":"o"},"original":{"type":"indirect","id":"a"}}`),
		"attribute an object": lockWith(`"a":"a"`, `"a":{"locked":{"type":"github","x":{}},"original":{"type":"indirect","id":"a"}}`),
		"flake not a boolean": lockWith(`"a":"a"`, `"a":`+strings.TrimSuffix(node, "}")+`,"flake":"no"}`),
		"parent not a list":   lockWith(`"a":"a"`, `"a":`+strings.TrimSuffix(node, "}")+`,"parent":"x"}`),
		"deep missing node":   lockWith(`"a":"a"`, `"a":`+strings.TrimSuffix(node, "}")+`,"inputs":{"b":"b"}}`),
		// GitArchiveInputScheme::inputFromAttrs requires `owner` and `repo` in both attribute sets.
		"forge locked without owner": lockWith(`"a":"a","b":"b"`, `"a":`+node,
			`"b":{"locked":{"narHash":"`+narHashA+`","repo":"r","rev":"`+revA+`","type":"github"},"original":{"owner":"o","repo":"r","type":"github"}}`),
		"forge original without repo": lockWith(`"a":"a","b":"b"`, `"a":`+node,
			`"b":{"locked":{"narHash":"`+narHashA+`","owner":"o","repo":"r","rev":"`+revA+`","type":"gitlab"},"original":{"owner":"o","type":"gitlab"}}`),
	} {
		if result := parseLock([]byte(document)); !result.Malformed || len(result.Entries) != 0 {
			t.Errorf("%s: %+v, want malformed", name, result)
		}
	}
}

// TestParseLockEmptyForms: a lock file with no nodes, a root node that is absent or not an
// object, or a root with no inputs locks nothing, which Nix reads as an empty lock.
func TestParseLockEmptyForms(t *testing.T) {
	for name, document := range map[string]string{
		"no nodes":        `{"version":7,"root":"root"}`,
		"null nodes":      `{"version":7,"root":"root","nodes":null}`,
		"no root node":    `{"version":7,"root":"root","nodes":{}}`,
		"root a string":   `{"version":7,"root":"root","nodes":{"root":"x"}}`,
		"null inputs":     `{"version":7,"root":"root","nodes":{"root":{"inputs":null}}}`,
		"unreached node":  `{"version":7,"root":"root","nodes":{"root":{},"x":"anything"}}`,
		"follows to none": lockWith(`"a":["b","c"]`),
	} {
		result := parseLock([]byte(document))
		if result.Malformed || result.Unmodeled || result.Unsupported || len(result.Entries) != 0 {
			t.Errorf("%s: %+v, want an empty lock", name, result)
		}
	}
}

// TestParseLockUnmodeledFiles: deep nesting leaves the whole file unread.
func TestParseLockUnmodeledFiles(t *testing.T) {
	document := `{"version":7,"root":"root","nodes":{},"x":` + strings.Repeat("[", maxJSONDepth) + strings.Repeat("]", maxJSONDepth) + `}`
	if result := parseLock([]byte(document)); !result.Unmodeled || len(result.Entries) != 0 {
		t.Errorf("deep: %+v, want unmodeled", result)
	}
}

// TestParseLockScalarInputs: Nix iterates `inputs` with items(), which yields a value that is not
// an object, an array or null once, under an empty name. A string names a node, which is read and
// whose edge, named outside the flake input form, is counted. A number or a boolean is refused.
func TestParseLockScalarInputs(t *testing.T) {
	path := func(dir string) string {
		return `{"locked":{"type":"path","path":"` + dir + `"},"original":{"type":"path","path":"` + dir + `"}}`
	}
	nodeA := path("./sub")
	document := lockWith(`"a":"a"`, `"a":`+nodeA[:len(nodeA)-1]+`,"inputs":"b"}`, `"b":`+path("./sub2"))
	result := parseLock([]byte(document))
	if result.Unmodeled || result.Malformed || strings.Join(names(result.Entries), ",") != "a|a|direct" ||
		result.Dropped != 1 {
		t.Errorf("inputs a string: %+v", result)
	}
	for _, inputs := range []string{`"missing"`, `"root"`, `1`, `true`} {
		document := `{"version":7,"root":"root","nodes":{"root":{"inputs":` + inputs + `}}}`
		if result := parseLock([]byte(document)); !result.Malformed || len(result.Entries) != 0 {
			t.Errorf("inputs %s: %+v, want malformed", inputs, result)
		}
	}
}

// TestParseLockTraversal: inputs are listed breadth first under the shortest path, a node two
// inputs name is listed under each, direct only for the root's own inputs, and a follows input
// lists nothing of its own.
func TestParseLockTraversal(t *testing.T) {
	document := lockWith(`"app":"app","nixpkgs":"nixpkgs"`,
		`"app":`+strings.TrimSuffix(githubNode("corp", "app", "", ""), "}")+
			`,"inputs":{"nixpkgs":["nixpkgs"],"utils":"utils","shared":"nixpkgs"}}`,
		`"nixpkgs":`+githubNode("NixOS", "nixpkgs", "", `,"ref":"nixos-26.11"`),
		`"utils":`+githubNode("numtide", "flake-utils", "", ""))
	result := parseLock([]byte(document))
	want := "app|app|direct,nixpkgs|nixpkgs|direct,shared|app/shared|indirect,utils|app/utils|indirect"
	if got := strings.Join(names(result.Entries), ","); got != want {
		t.Fatalf("entries = %s, want %s", got, want)
	}
	if result.Entries[1].Ref != "nixos-26.11" {
		t.Errorf("the original's ref is not reported: %+v", result.Entries[1])
	}
}

// TestParseLockInputTypes: each modeled fetcher type gives its type and host, a forge with no host
// gets the default one, and a relative path input needs no NAR hash.
func TestParseLockInputTypes(t *testing.T) {
	cases := map[string]struct{ node, kind, host, repo string }{
		"gitlab": {`{"locked":{"type":"gitlab","owner":"o","repo":"r","rev":"` + revA + `","narHash":"` + narHashA +
			`"},"original":{"type":"gitlab","owner":"o","repo":"r"}}`, typeGitLab, "gitlab.com", "o/r"},
		"sourcehut": {`{"locked":{"type":"sourcehut","owner":"~o","repo":"r","rev":"` + revA + `","narHash":"` + narHashA +
			`"},"original":{"type":"sourcehut","owner":"~o","repo":"r"}}`, typeSourcehut, "git.sr.ht", "~o/r"},
		"github enterprise": {`{"locked":{"type":"github","host":"git.corp.example.com","owner":"o","repo":"r","rev":"` + revA +
			`","narHash":"` + narHashA + `"},"original":{"type":"github","host":"git.corp.example.com","owner":"o","repo":"r"}}`,
			typeGitHub, "git.corp.example.com", "o/r"},
		"github without hash": {`{"locked":{"type":"github","owner":"o","repo":"r","rev":"` + revA + `","treeHash":"` + revB +
			`","lastModified":1},"original":{"type":"github","owner":"o","repo":"r"}}`, typeGitHub, "github.com", "o/r"},
		"git https": {`{"locked":{"type":"git","url":"https://git.corp.example.com/team/repo","ref":"main","rev":"` + revA +
			`","narHash":"` + narHashA + `","lastModified":1,"revCount":5,"submodules":true},"original":{"type":"git","url":"https://git.corp.example.com/team/repo","ref":"main"}}`,
			typeGit, "git.corp.example.com", ""},
		"git ssh with user": {`{"locked":{"type":"git","url":"ssh://git@git.corp.example.com:2222/team/repo","rev":"` + revA +
			`"},"original":{"type":"git","url":"ssh://git@git.corp.example.com:2222/team/repo"}}`,
			typeGit, "git.corp.example.com:2222", ""},
		"git file": {`{"locked":{"type":"git","url":"file:///srv/repo","rev":"` + revA +
			`"},"original":{"type":"git","url":"file:///srv/repo"}}`, typeGit, "", ""},
		"git+ssh url": {`{"locked":{"type":"git","url":"git+ssh://git@git.corp.example.com/team/repo","ref":"main","rev":"` + revA +
			`","narHash":"` + narHashA + `"},"original":{"type":"git","url":"git+ssh://git@git.corp.example.com/team/repo","ref":"main"}}`,
			typeGit, "git.corp.example.com", ""},
		"git+https url": {`{"locked":{"type":"git","url":"git+https://git.corp.example.com/team/repo","rev":"` + revA +
			`"},"original":{"type":"git","url":"git+https://git.corp.example.com/team/repo"}}`, typeGit, "git.corp.example.com", ""},
		"git relative file": {`{"locked":{"type":"git","url":"file:./sub","ref":"refs/heads/main","rev":"` + revA +
			`","narHash":"` + narHashA + `"},"original":{"type":"git","url":"file:./sub"}}`, typeGit, "", ""},
		"hg": {`{"locked":{"type":"hg","url":"https://hg.corp.example.com/repo","rev":"` + revA +
			`"},"original":{"type":"hg","url":"https://hg.corp.example.com/repo","ref":"default"}}`, typeHg, "hg.corp.example.com", ""},
		"file": {`{"locked":{"type":"file","url":"https://corp.example.com/x.nix","narHash":"` + narHashA +
			`"},"original":{"type":"file","url":"https://corp.example.com/x.nix"}}`, typeFile, "corp.example.com", ""},
		"relative path": {`{"locked":{"type":"path","path":"./sub"},"original":{"type":"path","path":"./sub"},"parent":[]}`,
			typePath, "", ""},
		"absolute path": {`{"locked":{"type":"path","path":"/srv/flake","narHash":"` + narHashA + `","lastModified":1},` +
			`"original":{"type":"path","path":"/srv/flake"}}`, typePath, "", ""},
		"indirect original": {`{"locked":{"type":"github","owner":"NixOS","repo":"nixpkgs","rev":"` + revA + `","narHash":"` +
			narHashA + `"},"original":{"type":"indirect","id":"nixpkgs","ref":"nixos-26.11"}}`, typeGitHub, "github.com", "NixOS/nixpkgs"},
	}
	for name, test := range cases {
		result := parseLock([]byte(lockWith(`"a":"a"`, `"a":`+test.node)))
		if len(result.Entries) != 1 || result.Unchecked != 0 || result.DroppedValues != 0 {
			t.Errorf("%s: %+v, want one entry", name, result)
			continue
		}
		entry := result.Entries[0]
		if entry.InputType != test.kind || entry.SourceHost != test.host || entry.Repo != test.repo {
			t.Errorf("%s: type %q host %q repo %q, want %q %q %q", name, entry.InputType,
				entry.SourceHost, entry.Repo, test.kind, test.host, test.repo)
		}
	}
}

// TestParseLockMistypedCommonAttrs: Nix reads `type`, `ref` and `dir` as strings and `revCount`
// and `lastModified` as integers in every input, so a reachable node with one of another JSON type,
// in `original` or in `locked` with `info` laid over it, refuses the file, even when another input
// is valid. A string `type` in `info` over a mistyped one in `locked` is read.
func TestParseLockMistypedCommonAttrs(t *testing.T) {
	good := `"good":` + githubNode("NixOS", "nixpkgs", "", "")
	for name, node := range map[string]string{
		"locked type a number":       `{"locked":{"type":123},"original":{"type":"indirect","id":"a"}}`,
		"original type a boolean":    `{"locked":{"type":"svn","url":"x"},"original":{"type":true}}`,
		"info type a number":         `{"locked":{"type":"github","owner":"o","repo":"r"},"info":{"type":123},"original":{"type":"indirect","id":"a"}}`,
		"original ref a number":      githubNode("o", "r", "", `,"ref":1`),
		"locked dir a boolean":       githubNode("o", "r", `,"dir":false`, ""),
		"original lastModified text": githubNode("o", "r", "", `,"lastModified":"1"`),
		"locked revCount a boolean":  `{"locked":{"type":"svn","url":"x","revCount":true},"original":{"type":"svn","url":"x"}}`,
		"info lastModified a string": `{"locked":{"type":"github","owner":"o","repo":"r","rev":"` + revA + `","narHash":"` + narHashA +
			`"},"info":{"lastModified":"1"},"original":{"type":"indirect","id":"a"}}`,
	} {
		result := parseLock([]byte(lockWith(`"a":"a","good":"good"`, `"a":`+node, good)))
		if !result.Malformed || len(result.Entries) != 0 {
			t.Errorf("%s: %+v, want malformed", name, result)
		}
	}
	overridden := `{"locked":{"type":1,"url":"x"},"info":{"type":"svn"},"original":{"type":"svn","url":"x"}}`
	result := parseLock([]byte(lockWith(`"a":"a","good":"good"`, `"a":`+overridden, good)))
	if result.Malformed || len(result.Entries) != 1 || result.Unchecked != 1 {
		t.Errorf("string type in info: %+v, want one listed and one unchecked", result)
	}
}

// TestParseLockMistypedNarHash: a `narHash` that is not a string refuses the file where
// LockedNode::LockedNode reads it through isLocked or getNarHash, in `locked` or in `info`, and an
// input whose `rev` locks it without reading `narHash` stays withheld and counted.
func TestParseLockMistypedNarHash(t *testing.T) {
	good := `"good":` + githubNode("NixOS", "nixpkgs", "", "")
	zeros := strings.Repeat("0", 40)
	for name, node := range map[string]string{
		"path":              `{"locked":{"type":"path","path":"/srv/a","narHash":true},"original":{"type":"path","path":"/srv/a"}}`,
		"relative path":     `{"locked":{"type":"path","path":"./a","narHash":1},"original":{"type":"path","path":"./a"}}`,
		"tarball":           `{"locked":{"type":"tarball","url":"https://corp.example.com/x.tar.gz","narHash":1},"original":{"type":"tarball","url":"https://corp.example.com/x.tar.gz"}}`,
		"file":              `{"locked":{"type":"file","url":"https://corp.example.com/x","narHash":false},"original":{"type":"file","url":"https://corp.example.com/x"}}`,
		"git without rev":   `{"locked":{"type":"git","url":"https://corp.example.com/r","narHash":1},"original":{"type":"git","url":"https://corp.example.com/r"}}`,
		"git null rev":      `{"locked":{"type":"git","url":"https://corp.example.com/r","rev":"` + zeros + `","narHash":1},"original":{"type":"git","url":"https://corp.example.com/r"}}`,
		"forge without rev": `{"locked":{"type":"github","owner":"o","repo":"r","narHash":1},"original":{"type":"github","owner":"o","repo":"r"}}`,
		"path in info":      `{"locked":{"type":"path","path":"/srv/a","narHash":"` + narHashA + `"},"info":{"narHash":true},"original":{"type":"path","path":"/srv/a"}}`,
	} {
		result := parseLock([]byte(lockWith(`"a":"a","good":"good"`, `"a":`+node, good)))
		if !result.Malformed || len(result.Entries) != 0 {
			t.Errorf("%s: %+v, want malformed", name, result)
		}
	}
	for name, node := range map[string]string{
		"git with rev":   `{"locked":{"type":"git","url":"https://corp.example.com/r","rev":"` + revA + `","narHash":1},"original":{"type":"git","url":"https://corp.example.com/r"}}`,
		"hg with rev":    `{"locked":{"type":"hg","url":"https://corp.example.com/r","rev":"` + revA + `","narHash":1},"original":{"type":"hg","url":"https://corp.example.com/r"}}`,
		"forge with rev": strings.Replace(githubNode("o", "r", "", ""), `"`+narHashA+`"`, "1", 1),
	} {
		result := parseLock([]byte(lockWith(`"a":"a","good":"good"`, `"a":`+node, good)))
		if result.Malformed || result.Unchecked != 1 || len(result.Entries) != 1 {
			t.Errorf("%s: %+v, want one listed and one unchecked", name, result)
		}
	}
}

// TestParseLockUncheckedInputs: an input outside the modeled subset is counted and not listed,
// the others are listed, and a node it names is still read.
func TestParseLockUncheckedInputs(t *testing.T) {
	good := githubNode("NixOS", "nixpkgs", "", "")
	for name, node := range map[string]string{
		"unknown type":      `{"locked":{"type":"svn","url":"x"},"original":{"type":"svn","url":"x"}}`,
		"forge without rev": strings.Replace(good, `"rev":"`+revA+`",`, "", 1),
		"bad nar hash":      strings.Replace(good, narHashA, "sha256-x", 1),
		// A 32-character revision is a length parseAny reads as nix32, and __final an attribute
		// every input allows, so neither is taken as refused.
		"nix32-length rev":     strings.Replace(good, revA, strings.Repeat("0", 32), 1),
		"final attribute":      githubNode("o", "r", `,"__final":true`, ""),
		"indirect locked":      `{"locked":{"type":"indirect","id":"nixpkgs","narHash":"` + narHashA + `"},"original":{"type":"indirect","id":"nixpkgs"}}`,
		"scp git url":          `{"locked":{"type":"git","url":"git@corp.example.com:r","rev":"` + revA + `"},"original":{"type":"git","url":"git@corp.example.com:r"}}`,
		"hg with git+":         `{"locked":{"type":"hg","url":"git+https://corp.example.com/r","rev":"` + revA + `"},"original":{"type":"hg","url":"git+https://corp.example.com/r"}}`,
		"git file with space":  `{"locked":{"type":"git","url":"file:./a b","rev":"` + revA + `"},"original":{"type":"git","url":"file:./a b"}}`,
		"hg relative file":     `{"locked":{"type":"hg","url":"file:./r","rev":"` + revA + `"},"original":{"type":"hg","url":"file:./r"}}`,
		"null rev":             `{"locked":{"type":"git","url":"https://corp.example.com/r","rev":"` + strings.Repeat("0", 40) + `"},"original":{"type":"git","url":"https://corp.example.com/r"}}`,
		"float lastModified":   githubNode("o", "r", "", "") + "",
		"ref with two dots":    githubNode("o", "r", "", `,"ref":"a..b"`),
		"tarball without hash": `{"locked":{"type":"tarball","url":"https://corp.example.com/x.tar.gz"},"original":{"type":"tarball","url":"https://corp.example.com/x.tar.gz"}}`,
		// parseURL refuses a space in a URL's path and ParsedURL::Authority::parse port 0.
		"url with a space":    `{"locked":{"type":"git","url":"https://corp.example.com/a b","rev":"` + revA + `"},"original":{"type":"git","url":"https://corp.example.com/a b"}}`,
		"original port zero":  `{"locked":{"type":"git","url":"https://corp.example.com/r","rev":"` + revA + `"},"original":{"type":"git","url":"https://corp.example.com:0/r"}}`,
		"locked port too big": `{"locked":{"type":"hg","url":"https://corp.example.com:70000/r","rev":"` + revA + `"},"original":{"type":"hg","url":"https://corp.example.com/r"}}`,
	} {
		if name == "float lastModified" {
			node = strings.Replace(node, `"lastModified":1796020869`, `"lastModified":1.5`, 1)
		}
		node = strings.TrimSuffix(node, "}") + `,"inputs":{"n":"n"}}`
		result := parseLock([]byte(lockWith(`"a":"a","b":"b"`, `"a":`+node, `"b":`+good, `"n":`+good)))
		if result.Malformed || result.Unchecked != 1 || strings.Join(names(result.Entries), ",") !=
			"b|b|direct,n|a/n|indirect" {
			t.Errorf("%s: %+v", name, result)
		}
	}
}

// TestParseLockForgeRefused: a forge input Nix refuses, in `original`, in `locked`, or in `locked`
// with `info` laid over it, refuses the file, even when another input is valid.
func TestParseLockForgeRefused(t *testing.T) {
	good := `"good":` + githubNode("NixOS", "nixpkgs", "", "")
	infoNode := func(info string) string {
		return `{"locked":{"type":"github","owner":"o","repo":"r","rev":"` + revA + `","narHash":"` + narHashA +
			`"},"info":` + info + `,"original":{"type":"indirect","id":"a"}}`
	}
	for name, node := range map[string]string{
		"locked unknown attribute":   githubNode("o", "r", `,"extra":"x"`, ""),
		"original unknown attribute": githubNode("o", "r", "", `,"url":"x"`),
		"locked ref and rev":         githubNode("o", "r", `,"ref":"main"`, ""),
		"original ref and rev":       githubNode("o", "r", "", `,"ref":"main","rev":"`+revA+`"`),
		"locked host refused":        githubNode("o", "r", `,"host":"a_b"`, ""),
		"gitlab original host":       strings.ReplaceAll(githubNode("o", "r", "", `,"host":"a b"`), `"github"`, `"gitlab"`),
		"host a number":              githubNode("o", "r", `,"host":1`, ""),
		"rev a number":               githubNode("o", "r", "", `,"rev":1`),
		"short rev":                  strings.Replace(githubNode("o", "r", "", ""), revA, "abc", 1),
		"info unknown attribute":     infoNode(`{"extra":"x"}`),
		"info ref over rev":          infoNode(`{"ref":"main"}`),
		"info array":                 infoNode(`["x"]`),
		"info string":                infoNode(`"x"`),
		"info sets forge type":       `{"locked":{"type":"git","url":"https://corp.example.com/r"},"info":{"type":"github","owner":"o","repo":"r"},"original":{"type":"indirect","id":"a"}}`,
	} {
		result := parseLock([]byte(lockWith(`"a":"a","good":"good"`, `"a":`+node, good)))
		if !result.Malformed || len(result.Entries) != 0 {
			t.Errorf("%s: %+v, want malformed", name, result)
		}
	}
	result := parseLock([]byte(lockWith(`"a":"a","good":"good"`, `"a":`+infoNode(`{"lastModified":1}`), good)))
	if result.Malformed || len(result.Entries) != 1 || result.Unchecked != 1 {
		t.Errorf("forge info Nix reads: %+v, want one listed and one unchecked", result)
	}
}

// TestParseLockForgeRevParseAny: a forge `rev` is refused exactly when Hash::parseAny(rev, SHA1)
// throws, and one it reads in a form other than 40 lowercase hexadecimal digits is withheld and
// counted with the other input listed.
func TestParseLockForgeRevParseAny(t *testing.T) {
	good := `"good":` + githubNode("NixOS", "nixpkgs", "", "")
	base64Digits := strings.Repeat("A", 27)
	for rev, refused := range map[string]bool{
		"sha1:abcd":                              true,
		"md5:" + revA:                            true,
		"SHA1:" + revA:                           true,
		"sha256-" + base64Digits + "=":           true,
		"sha1:" + revA + "-x":                    true,
		strings.Repeat("g", 40):                  true,
		strings.Repeat("e", 32):                  true,
		strings.Repeat("A", 28):                  true,
		"sha1-" + strings.Repeat("A", 26) + "==": true,
		"sha1-" + base64Digits + "!":             true,
		"sha1:" + revA:                           false,
		"sha1:" + strings.ToUpper(revA):          false,
		strings.ToUpper(revA):                    false,
		strings.Repeat("z", 32):                  false,
		"sha1:" + strings.Repeat("0", 32):        false,
		base64Digits + "=":                       false,
		"sha1-" + base64Digits + "=":             false,
		"sha1-" + base64Digits:                   false,
		"sha1-" + base64Digits + "=junk":         false,
	} {
		node := githubNode("o", "r", "", `,"rev":"`+rev+`"`)
		result := parseLock([]byte(lockWith(`"a":"a","good":"good"`, `"a":`+node, good)))
		switch {
		case refused && (!result.Malformed || len(result.Entries) != 0):
			t.Errorf("rev %q: %+v, want malformed", rev, result)
		case !refused && (result.Malformed || len(result.Entries) != 1 || result.Unchecked != 1):
			t.Errorf("rev %q: %+v, want one listed and one unchecked", rev, result)
		}
	}
}

// TestParseLockHgNullRevision: a locked hg input with the 40-zero revision is listed, as
// MercurialInputScheme::isLocked needs only a revision, while git refuses it.
func TestParseLockHgNullRevision(t *testing.T) {
	nullRev := strings.Repeat("0", 40)
	node := `{"locked":{"type":"hg","url":"https://corp.example.com/r","rev":"` + nullRev +
		`"},"original":{"type":"hg","url":"https://corp.example.com/r"}}`
	result := parseLock([]byte(lockWith(`"a":"a"`, `"a":`+node)))
	if result.Malformed || result.Unchecked != 0 || len(result.Entries) != 1 ||
		result.Entries[0].Rev != nullRev || result.Entries[0].InputType != "hg" {
		t.Errorf("%+v", result)
	}
}

// TestParseLockDroppedValues: a name outside the flake id form drops the input, and a host or
// repository outside its form leaves the input listed without it.
func TestParseLockDroppedValues(t *testing.T) {
	result := parseLock([]byte(lockWith(`"a b":"a","upper":"b","ok":"c"`,
		`"a":`+githubNode("o", "r", "", ""),
		`"b":`+githubNode("o", "r", `,"host":"GIT.corp.example.com"`, `,"host":"GIT.corp.example.com"`),
		`"c":`+githubNode("o", "r r", "", ""))))
	if result.Dropped != 1 || result.DroppedValues != 2 || len(result.Entries) != 2 {
		t.Fatalf("%+v", result)
	}
	for _, entry := range result.Entries {
		if entry.Name == "upper" && (entry.SourceHost != "" || entry.Repo != "o/r") {
			t.Errorf("upper = %+v", entry)
		}
		if entry.Name == "ok" && (entry.Repo != "" || entry.SourceHost != "github.com") {
			t.Errorf("ok = %+v", entry)
		}
	}
}

// TestParseLockTruncated: inputs past maxEntriesPerFile are not listed and the file says so.
func TestParseLockTruncated(t *testing.T) {
	var rootInputs, nodes []string
	for index := range maxEntriesPerFile + 3 {
		name := "i" + strings.Repeat("x", index%5) + string(rune('a'+index%26)) + itoa(index)
		rootInputs = append(rootInputs, `"`+name+`":"`+name+`"`)
		nodes = append(nodes, `"`+name+`":`+githubNode("o", "r", "", ""))
	}
	result := parseLock([]byte(lockWith(strings.Join(rootInputs, ","), nodes...)))
	if !result.Truncated || len(result.Entries) != maxEntriesPerFile {
		t.Errorf("truncated %v with %d entries", result.Truncated, len(result.Entries))
	}
}

// TestParseLockMalformedPastTheCap: a node past maxEntriesPerFile that Nix refuses still refuses
// the file, since Nix reads every node the root reaches.
func TestParseLockMalformedPastTheCap(t *testing.T) {
	var rootInputs, nodes []string
	for index := range maxEntriesPerFile + 1 {
		name := "i" + strings.Repeat("0", 5-len(itoa(index))) + itoa(index)
		rootInputs = append(rootInputs, `"`+name+`":"`+name+`"`)
		node := githubNode("o", "r", "", "")
		if index == maxEntriesPerFile {
			node = `{"locked":{"type":"github","owner":"o","repo":"r"}}`
		}
		nodes = append(nodes, `"`+name+`":`+node)
	}
	if result := parseLock([]byte(lockWith(strings.Join(rootInputs, ","), nodes...))); !result.Malformed ||
		len(result.Entries) != 0 {
		t.Errorf("malformed %v with %d entries", result.Malformed, len(result.Entries))
	}
}

func itoa(number int) string {
	if number == 0 {
		return "0"
	}
	var digits []byte
	for ; number > 0; number /= 10 {
		digits = append([]byte{byte('0' + number%10)}, digits...)
	}
	return string(digits)
}

// maxParseAllocation bounds the bytes one parse of a file at the size cap may allocate.
const maxParseAllocation = 96 << 20

// allocatedBy runs parse on data and reports the bytes it allocated.
func allocatedBy[R any](parse func([]byte) R, data []byte) (R, uint64) {
	runtime.GC()
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	result := parse(data)
	runtime.ReadMemStats(&after)
	return result, after.TotalAlloc - before.TotalAlloc
}

// TestParseLockAllocationAtTheCap: a lock file at the size cap made of the smallest nodes, one made
// of one long string, and wide graphs of nodes that exist, are parsed within maxParseAllocation.
func TestParseLockAllocationAtTheCap(t *testing.T) {
	var built strings.Builder
	built.WriteString(`{"version":7,"root":"root","nodes":{"root":{"inputs":{`)
	for index := 0; built.Len() < maxLockFileSize-64; index++ {
		if index > 0 {
			built.WriteString(",")
		}
		built.WriteString(`"a` + itoa(index) + `":"a` + itoa(index) + `"`)
	}
	built.WriteString(`}}}}`)
	result, allocated := allocatedBy(parseLock, []byte(built.String()))
	if !result.Malformed {
		t.Errorf("a lock naming missing nodes is not malformed")
	}
	if !raceEnabled && allocated > maxParseAllocation {
		t.Errorf("allocated %d bytes, want at most %d", allocated, maxParseAllocation)
	}
	long := `{"version":7,"root":"` + strings.Repeat("a", maxLockFileSize-40) + `","nodes":{}}`
	if _, allocated := allocatedBy(parseLock, []byte(long)); !raceEnabled && allocated > maxParseAllocation {
		t.Errorf("long string: allocated %d bytes, want at most %d", allocated, maxParseAllocation)
	}
	wide := func(open, member, close string) []byte {
		var built strings.Builder
		built.WriteString(open)
		for index := 0; built.Len() < maxLockFileSize-64; index++ {
			if index > 0 {
				built.WriteString(",")
			}
			built.WriteString(strings.ReplaceAll(member, "N", itoa(index)))
		}
		built.WriteString(close)
		return []byte(built.String())
	}
	node := githubNode("o", "r", "", "")
	for name, data := range map[string][]byte{
		"edges in an array":  wide(`{"version":7,"root":"root","nodes":{"a":`+node+`,"root":{"inputs":[`, `"a"`, `]}}}`),
		"edges in an object": wide(`{"version":7,"root":"root","nodes":{"a":`+node+`,"root":{"inputs":{`, `"N":"a"`, `}}}}`),
	} {
		result, allocated := allocatedBy(parseLock, data)
		if result.Malformed || !result.Truncated {
			t.Errorf("%s: %+v", name, result)
		}
		if !raceEnabled && allocated > maxParseAllocation {
			t.Errorf("%s: allocated %d bytes, want at most %d", name, allocated, maxParseAllocation)
		}
	}
	var inputs, nodes strings.Builder
	for index := 0; inputs.Len()+nodes.Len() < maxLockFileSize-64; index++ {
		if index > 0 {
			inputs.WriteString(",")
		}
		name := "a" + itoa(index)
		inputs.WriteString(`"` + name + `":"` + name + `"`)
		nodes.WriteString(`,"` + name + `":{"locked":{"type":"x"},"original":{"type":"x"}}`)
	}
	distinct := `{"version":7,"root":"root","nodes":{"root":{"inputs":{` + inputs.String() + `}}` + nodes.String() + `}}`
	result, allocated = allocatedBy(parseLock, []byte(distinct))
	if result.Malformed || !result.Truncated || result.Unchecked != maxEntriesPerFile {
		t.Errorf("distinct nodes: %+v", result)
	}
	if !raceEnabled && allocated > maxParseAllocation {
		t.Errorf("distinct nodes: allocated %d bytes, want at most %d", allocated, maxParseAllocation)
	}
}

// TestParseLockLongChainAllocation: a lock file under the size cap whose inputs form one chain of
// maxEntriesPerFile nodes with long names is parsed within maxParseAllocation, and an input whose
// path is longer than maxAttrPathLen is listed without it and counted.
func TestParseLockLongChainAllocation(t *testing.T) {
	nodeName := func(index int) string { return "n" + strings.Repeat("x", 110) + itoa(index) }
	nodes := make([]string, 0, maxEntriesPerFile)
	for index := range maxEntriesPerFile {
		inputs := ""
		if index+1 < maxEntriesPerFile {
			inputs = `"inputs":{"` + nodeName(index+1) + `":"` + nodeName(index+1) + `"},`
		}
		node := githubNode("o", "r", "", "")
		nodes = append(nodes, `"`+nodeName(index)+`":{`+inputs+node[1:])
	}
	data := []byte(lockWith(`"`+nodeName(0)+`":"`+nodeName(0)+`"`, nodes...))
	if len(data) >= maxLockFileSize {
		t.Fatalf("lock file of %d bytes is not under the cap", len(data))
	}
	result, allocated := allocatedBy(parseLock, data)
	if len(result.Entries) != maxEntriesPerFile || result.Truncated {
		t.Fatalf("%d entries, truncated %v", len(result.Entries), result.Truncated)
	}
	if !raceEnabled && allocated > maxParseAllocation {
		t.Errorf("allocated %d bytes, want at most %d", allocated, maxParseAllocation)
	}
	if first, fifth := result.Entries[0], result.Entries[4]; first.AttrPath != nodeName(0) || fifth.AttrPath != "" {
		t.Errorf("attr paths %q and %q", first.AttrPath, fifth.AttrPath)
	}
	if result.DroppedValues != maxEntriesPerFile-4 {
		t.Errorf("dropped values = %d, want %d", result.DroppedValues, maxEntriesPerFile-4)
	}
}

// TestParseLockManyNodesAllocation: a lock file at the size cap whose inputs name the smallest
// distinct nodes, which are read past maxEntriesPerFile, is parsed within maxParseAllocation, as is
// one whose rows end a chain of one-letter names, so each has a path that fits, with such nodes
// after them.
func TestParseLockManyNodesAllocation(t *testing.T) {
	const pathNode = `"locked":{"type":"path","path":"./x"},"original":{"type":"path","path":"./x"}}`
	// smallest names distinct smallest nodes from an inputs array until the file reaches the cap.
	smallest := func(head, rest string) []byte {
		var inputs, nodes strings.Builder
		for index := 0; len(head)+len(rest)+inputs.Len()+nodes.Len() < maxLockFileSize-64; index++ {
			if index > 0 {
				inputs.WriteString(",")
			}
			name := "z" + shortKey(index)
			inputs.WriteString(`"` + name + `"`)
			nodes.WriteString(`,"` + name + `":{"locked":{"type":""},"original":{"type":""}}`)
		}
		return []byte(head + `"inputs":[` + inputs.String() + `]` + rest + nodes.String() + `}}`)
	}
	const depth = 250
	var chain strings.Builder
	for index := range depth - 1 {
		chain.WriteString(`,"c` + itoa(index) + `":{"inputs":{"a":"c` + itoa(index+1) + `"},` + pathNode)
	}
	leaves := []string{`"h":"hub"`}
	for index := range maxEntriesPerFile - depth - 1 {
		leaves = append(leaves, `"l`+shortKey(index)+`":"p"`)
	}
	chain.WriteString(`,"c` + itoa(depth-1) + `":{"inputs":{` + strings.Join(leaves, ",") + `},` + pathNode)
	chain.WriteString(`,"p":{` + pathNode)
	for name, test := range map[string]struct {
		data      []byte
		entries   int
		unchecked int
	}{
		"distinct smallest nodes": {smallest(`{"version":7,"root":"root","nodes":{"root":{`, `}`), 0, maxEntriesPerFile},
		"chain then distinct smallest nodes": {smallest(`{"version":7,"root":"root","nodes":{"root":{"inputs":{"a":"c0"}}`+
			chain.String()+`,"hub":{`, `,`+pathNode[:len(pathNode)-1]+`}`), maxEntriesPerFile, 0},
	} {
		if len(test.data) > maxLockFileSize || len(test.data) < maxLockFileSize-256 {
			t.Fatalf("%s: %d bytes, want just under %d", name, len(test.data), maxLockFileSize)
		}
		result, allocated := allocatedBy(parseLock, test.data)
		t.Logf("%s: allocated %d bytes", name, allocated)
		if result.Malformed || !result.Truncated || len(result.Entries) != test.entries || result.Unchecked != test.unchecked {
			t.Errorf("%s: %d entries, unchecked %d, truncated %v, malformed %v", name, len(result.Entries),
				result.Unchecked, result.Truncated, result.Malformed)
		}
		if !raceEnabled && allocated > maxParseAllocation {
			t.Errorf("%s: allocated %d bytes, want at most %d", name, allocated, maxParseAllocation)
		}
	}
}

// TestInputAttrsDropsOversizedScratch: a scratch map made for more than scratchMapLimit members,
// which repeated keys leave with two, is not reused for the next node, and a small one is.
func TestInputAttrsDropsOversizedScratch(t *testing.T) {
	address := func(attrs map[string]json.RawMessage) uintptr { return reflect.ValueOf(attrs).Pointer() }
	small := json.RawMessage(`{"type":"path","path":"./x"}`)
	var scratch map[string]json.RawMessage
	repeated := json.RawMessage(`{"type":"path"` + strings.Repeat(`,"path":"./x"`, 1000) + `}`)
	big, form := inputAttrs(repeated, &scratch)
	if form != formModeled || len(big) != 2 {
		t.Fatalf("repeated keys: form %v, %d members", form, len(big))
	}
	next, form := inputAttrs(small, &scratch)
	if form != formModeled || address(next) == address(big) {
		t.Errorf("the map made for 1,001 members was reused for the next node")
	}
	if again, _ := inputAttrs(small, &scratch); address(again) != address(next) {
		t.Errorf("a small scratch map was not reused")
	}
}

// TestParseLockInfo: getFlakeRef lays a node's `info` over `locked` for every version, so a node
// with one is withheld and counted rather than listed with the revision `info` replaces, and an
// `info` value jsonToAttrs refuses makes the file malformed.
func TestParseLockInfo(t *testing.T) {
	withInfo := func(info string) []byte {
		node := githubNode("NixOS", "nixpkgs", "", "")
		other := githubNode("o", "r", "", "")
		return []byte(lockWith(`"a":"a","b":"b"`, `"a":`+node[:len(node)-1]+`,"info":`+info+`}`,
			`"b":`+other))
	}
	override := parseLock(withInfo(`{"rev":"` + revB + `"}`))
	if override.Malformed || override.Unchecked != 1 || len(override.Entries) != 1 ||
		override.Entries[0].Name != "b" {
		t.Errorf("info override: %+v", override)
	}
	for _, info := range []string{`{"bad":[]}`, `{"bad":{}}`, `{"bad":null}`, `[null]`, `[{}]`, `[[]]`} {
		if result := parseLock(withInfo(info)); !result.Malformed || len(result.Entries) != 0 {
			t.Errorf("info %s: %+v", info, result)
		}
	}
	// items() gives a number, string or boolean `info` as one attribute with an empty name, which
	// no forge allows, so Input::fromAttrs refuses a forge node with one, and any other node with
	// one is withheld, with the other input listed.
	git := `{"locked":{"type":"git","url":"https://corp.example.com/r","rev":"` + revA + `"},"original":{"type":"git","url":"https://corp.example.com/r"}`
	unknown := `{"locked":{"type":"svn","url":"x","narHash":"` + narHashA + `"},"original":{"type":"svn","url":"x"}`
	for _, info := range []string{`1`, `-1`, `1.5`, `"x"`, `true`, `false`} {
		if result := parseLock(withInfo(info)); !result.Malformed || len(result.Entries) != 0 {
			t.Errorf("forge info %s: %+v, want malformed", info, result)
		}
		for _, node := range []string{git, unknown} {
			result := parseLock([]byte(lockWith(`"a":"a","b":"b"`, `"a":`+node+`,"info":`+info+`}`,
				`"b":`+githubNode("o", "r", "", ""))))
			if result.Malformed || result.Unchecked != 1 || len(result.Entries) != 1 {
				t.Errorf("info %s on %.40s: %+v, want one withheld and one listed", info, node, result)
			}
		}
	}
	// jsonToAttrs iterates items(), which gives nothing for null, an empty object or an empty
	// array, so such an `info` lays nothing over `locked`, and both inputs are listed.
	for _, info := range []string{`null`, `{}`, `[]`, ` [ ] `, `{ }`} {
		if result := parseLock(withInfo(info)); result.Malformed || result.Unchecked != 0 || len(result.Entries) != 2 {
			t.Errorf("info %s: %+v", info, result)
		}
	}
}

// TestNumberOverflowIsMalformed: nlohmann::json refuses a document with a number that overflows a
// double anywhere in it, a member the reader skips included, so the lock file and the manifest
// are malformed. A large finite number, and a tiny one, are not.
func TestNumberOverflowIsMalformed(t *testing.T) {
	lock := lockWith(`"a":"a"`, `"a":`+githubNode("o", "r", "", ""))
	manifest := `{"version":3,"elements":{"x":` + element([]string{ripgrepPath}, "") + `}}`
	for _, number := range []string{"1e309", "-1e400", "0.0001e400", "1" + strings.Repeat("0", 400), "1E+999999999999",
		"0." + strings.Repeat("0", 10000) + "1e100000", "1.8e308", "17976931348623159" + strings.Repeat("0", 292)} {
		withExtra := func(document string) []byte { return []byte(`{"extra":` + number + `,` + document[1:]) }
		if result := parseLock(withExtra(lock)); !result.Malformed || len(result.Entries) != 0 {
			t.Errorf("lock with %s: %+v", number, result)
		}
		if result := parseManifest(withExtra(manifest), testStore); !result.Malformed || len(result.Entries) != 0 {
			t.Errorf("manifest with %s: %+v", number, result)
		}
	}
	for _, number := range []string{"1e308", "1.7e308", "1e-400", "1" + strings.Repeat("0", 300) + "e-100", `"1e999"`,
		"1.7976931348623157e308", "0." + strings.Repeat("0", 10000) + "1e10308", "0e99999", "-0.000e999"} {
		if result := parseLock([]byte(`{"extra":` + number + `,` + lock[1:])); result.Malformed || len(result.Entries) != 1 {
			t.Errorf("lock with %s: %+v", number, result)
		}
	}
}

// TestParseLockNullParent: a null `parent` is a file Nix refuses. lockfile.cc casts it to
// std::optional<InputAttrPath>, and with no optional serializer in that file the cast constructs
// the list from the value, which throws on null.
func TestParseLockNullParent(t *testing.T) {
	node := githubNode("NixOS", "nixpkgs", "", "")
	result := parseLock([]byte(lockWith(`"nixpkgs":"a"`, `"a":`+strings.TrimSuffix(node, "}")+`,"parent":null}`)))
	if !result.Malformed || len(result.Entries) != 0 {
		t.Errorf("%+v, want a malformed file", result)
	}
}

// TestParseLocationTwoAts: a URL whose authority has more than one `@`, which boost::urls refuses,
// is outside the modeled forms, in a lock file and in a manifest's git reference.
func TestParseLocationTwoAts(t *testing.T) {
	good := githubNode("NixOS", "nixpkgs", "", "")
	for name, node := range map[string]string{
		"git https": `{"locked":{"type":"git","url":"https://a@b@corp.example.com/r","rev":"` + revA + `"},"original":{"type":"git","url":"https://a@b@corp.example.com/r"}}`,
		"git ssh":   `{"locked":{"type":"git","url":"ssh://a@b@corp.example.com/r","rev":"` + revA + `"},"original":{"type":"git","url":"ssh://a@b@corp.example.com/r"}}`,
		"hg file":   `{"locked":{"type":"hg","url":"file://a@b@/srv/r","rev":"` + revA + `"},"original":{"type":"hg","url":"file://a@b@/srv/r"}}`,
	} {
		result := parseLock([]byte(lockWith(`"a":"a","b":"b"`, `"a":`+node, `"b":`+good)))
		if result.Unchecked != 1 || strings.Join(names(result.Entries), ",") != "b|b|direct" {
			t.Errorf("%s: %+v", name, result)
		}
	}
	if _, ok := parseFlakeURL("git+https://a@b@corp.example.com/r?rev="+revA, true); ok {
		t.Error("manifest git reference with two @ is modeled")
	}
	if location, ok := parseLocation("https://a@corp.example.com/r@x", typeGit); !ok || location.host != "corp.example.com" {
		t.Errorf("one @ in the authority: %+v %v", location, ok)
	}
}

// TestParseLocationColonsInHost: a host with more than one `:` after the user information, which
// net/url accepts in an ssh or git URL and RFC 3986 does not, is outside the modeled forms, as an
// original or a locked input in a lock file and in a manifest's git reference, while a `:` in the
// user information is not counted.
func TestParseLocationColonsInHost(t *testing.T) {
	good := githubNode("NixOS", "nixpkgs", "", "")
	for name, node := range map[string]string{
		"original": `{"locked":{"type":"git","url":"ssh://corp.example.com/r","rev":"` + revA + `"},"original":{"type":"git","url":"ssh://a:b:22/r"}}`,
		"locked":   `{"locked":{"type":"git","url":"git://a:b:9418/r","rev":"` + revA + `"},"original":{"type":"git","url":"git://corp.example.com/r"}}`,
		"empty":    `{"locked":{"type":"hg","url":"ssh://corp.example.com/r","rev":"` + revA + `"},"original":{"type":"hg","url":"ssh://a:b:/r"}}`,
	} {
		result := parseLock([]byte(lockWith(`"a":"a","b":"b"`, `"a":`+node, `"b":`+good)))
		if result.Unchecked != 1 || result.DroppedValues != 0 || strings.Join(names(result.Entries), ",") != "b|b|direct" {
			t.Errorf("%s: %+v", name, result)
		}
	}
	if _, ok := parseFlakeURL("git+ssh://a:b:22/r", false); ok {
		t.Error("manifest git reference with two : in the host is modeled")
	}
	if location, ok := parseLocation("ssh://git:x@corp.example.com:22/r", typeGit); !ok || location.host != "corp.example.com:22" {
		t.Errorf("one : in the user information and one before the port: %+v %v", location, ok)
	}
}

// TestParseLocationLeadingZeroPort: a port written with a leading zero, which Nix reads as a
// number and writes without the zero, is outside the modeled forms.
func TestParseLocationLeadingZeroPort(t *testing.T) {
	for _, raw := range []string{"https://corp.example.com:080/r", "file://:00/r", "ssh://corp.example.com:022/r"} {
		if location, ok := parseLocation(raw, typeGit); ok {
			t.Errorf("%s: modeled as %+v", raw, location)
		}
	}
	if _, ok := parseFlakeURL("git+https://corp.example.com:080/r?rev="+revA, true); ok {
		t.Error("manifest git reference with port 080 is modeled")
	}
	if location, ok := parseLocation("https://corp.example.com:8080/r", typeTarball); !ok || location.host != "corp.example.com:8080" {
		t.Errorf("port 8080: %+v %v", location, ok)
	}
}

// TestParseLockEmptyForgeOwnerRepo: a forge input with an empty owner and repository, which Nix
// accepts, is listed without a repository and the value is counted.
func TestParseLockEmptyForgeOwnerRepo(t *testing.T) {
	result := parseLock([]byte(lockWith(`"a":"a"`, `"a":`+githubNode("", "", "", ""))))
	if len(result.Entries) != 1 || result.DroppedValues != 1 || result.Entries[0].Repo != "" ||
		result.Entries[0].SourceHost != "github.com" {
		t.Errorf("%+v", result)
	}
}

// TestParseLockInfoSuppliesType: getFlakeRef lays `info` over `locked` before FlakeRef::fromAttrs
// looks for `type`, so a `locked` with no type, or one that is null or an array, is withheld and
// counted when `info` has the type, and the file's other inputs are listed. With no type in
// either, or a `locked` member jsonToAttrs refuses, the file is malformed.
func TestParseLockInfoSuppliesType(t *testing.T) {
	other := githubNode("o", "r", "", "")
	withNode := func(locked, info string) []byte {
		return []byte(lockWith(`"a":"a","b":"b"`, `"a":{"locked":`+locked+`,"info":`+info+
			`,"original":{"owner":"NixOS","repo":"nixpkgs","type":"github"}}`, `"b":`+other))
	}
	typed := `{"type":"github","rev":"` + revA + `","narHash":"` + narHashA + `"}`
	typedNamed := `{"type":"github","owner":"NixOS","repo":"nixpkgs","rev":"` + revA + `","narHash":"` + narHashA + `"}`
	for locked, info := range map[string]string{`{"owner":"NixOS","repo":"nixpkgs"}`: typed,
		`null`: typedNamed, `[]`: typedNamed} {
		result := parseLock(withNode(locked, info))
		if result.Malformed || result.Unchecked != 1 || len(result.Entries) != 1 || result.Entries[0].Name != "b" {
			t.Errorf("locked %s: %+v", locked, result)
		}
	}
	for _, node := range [][2]string{
		{`{"owner":"NixOS","repo":"nixpkgs"}`, `{"rev":"` + revA + `"}`},
		{`{"owner":"NixOS","repo":[]}`, typed},
		{`[{}]`, typed},
		// GitArchiveInputScheme::inputFromAttrs reads owner and repo from the attributes with
		// `info` laid over `locked`, as strings.
		{`null`, typed},
		{`[]`, typed},
		{`{"owner":"NixOS","repo":1}`, typed},
	} {
		if result := parseLock(withNode(node[0], node[1])); !result.Malformed || len(result.Entries) != 0 {
			t.Errorf("locked %s, info %s: %+v", node[0], node[1], result)
		}
	}
}

// TestParseLockForgeOwnerNotString: getStrAttr refuses an owner or repo that is not a string, so
// Nix refuses the file and none of its inputs are listed.
func TestParseLockForgeOwnerNotString(t *testing.T) {
	node := `{"locked":{"type":"github","owner":1,"repo":"r","rev":"` + revA + `","narHash":"` + narHashA +
		`"},"original":{"type":"github","owner":"o","repo":"r"}}`
	result := parseLock([]byte(lockWith(`"a":"a","b":"b"`, `"a":`+node, `"b":`+githubNode("o", "r", "", ""))))
	if !result.Malformed || len(result.Entries) != 0 {
		t.Errorf("%+v", result)
	}
}

// TestParseLockIndirectRefAndRev: an indirect original with both a ref and a revision, which
// IndirectInputScheme accepts and writes as flake:<id>/<ref>/<rev>, is listed.
func TestParseLockIndirectRefAndRev(t *testing.T) {
	node := githubNode("NixOS", "nixpkgs", "", "")
	cut := strings.Index(node, `"original":`)
	node = node[:cut] + `"original":{"id":"nixpkgs","ref":"nixos-unstable","rev":"` + revA + `","type":"indirect"}}`
	result := parseLock([]byte(lockWith(`"nixpkgs":"a"`, `"a":`+node)))
	if result.Malformed || result.Unchecked != 0 || len(result.Entries) != 1 ||
		result.Entries[0].Ref != "nixos-unstable" || result.Entries[0].Rev != revA {
		t.Errorf("%+v, want one listed input", result)
	}
}

// TestParseLockLoneSurrogate: nlohmann::json refuses an unpaired surrogate escape, so the file is
// malformed, and a paired one, which encoding/json and nlohmann::json decode to the same code
// point, is read.
func TestParseLockLoneSurrogate(t *testing.T) {
	lock := lockWith(`"a":"a"`, `"a":`+githubNode("o", "r", "", ""))
	for _, escape := range []string{`\ud800`, `\udc00`, `\ud800\u0041`, `\uDBFFx`, `\ude00\ud83d`} {
		if result := parseLock([]byte(`{"extra":"` + escape + `",` + lock[1:])); !result.Malformed || result.Unmodeled {
			t.Errorf("%s: %+v, want malformed", escape, result)
		}
	}
	for _, paired := range []string{`\ud83d\ude00`, `\uD800\uDC00`, `\\\ud83d\ude00`} {
		if result := parseLock([]byte(`{"extra":"` + paired + `",` + lock[1:])); result.Malformed ||
			result.Unmodeled || len(result.Entries) != 1 {
			t.Errorf("paired %s: %+v, want one listed input", paired, result)
		}
	}
}

// TestParseLockArrayInputs: Nix reads an `inputs` array as inputs named by index, so a node whose
// `inputs` is an array of follows paths is listed, a member naming a node gives an input named
// `0`, and a member that is neither a string nor an array of strings is refused.
func TestParseLockArrayInputs(t *testing.T) {
	node := githubNode("NixOS", "nixpkgs", "", "")
	follows := lockWith(`"nixpkgs":"nixpkgs"`, `"nixpkgs":`+node[:len(node)-1]+`,"inputs":[["other"]]}`)
	result := parseLock([]byte(follows))
	if result.Unmodeled || result.Malformed || strings.Join(names(result.Entries), ",") != "nixpkgs|nixpkgs|direct" ||
		result.Unchecked+result.Dropped+result.DroppedValues != 0 {
		t.Errorf("follows array: %+v", result)
	}
	indexed := `{"nodes":{"root":{"inputs":["nixpkgs"]},"nixpkgs":` + node + `},"root":"root","version":7}`
	if result := parseLock([]byte(indexed)); result.Unmodeled || result.Malformed || result.Dropped != 0 ||
		strings.Join(names(result.Entries), ",") != "0|0|direct" {
		t.Errorf("node named by index: %+v", result)
	}
	for _, inputs := range []string{`[1]`, `[[1]]`, `["missing"]`} {
		document := `{"nodes":{"root":{"inputs":` + inputs + `}},"root":"root","version":7}`
		if result := parseLock([]byte(document)); !result.Malformed {
			t.Errorf("inputs %s: %+v, want malformed", inputs, result)
		}
	}
}

// TestParseLockDirtyGit: a git input Nix locked from a working tree with uncommitted changes has a
// NAR hash and no `rev`, and may name the commit it started from in `dirtyRev`. Nix reads it with a
// warning, so it is listed with no revision.
func TestParseLockDirtyGit(t *testing.T) {
	for name, dirty := range map[string]string{
		"no commit named": "",
		"dirtyRev":        `"dirtyRev":"` + revA + `-dirty","dirtyShortRev":"` + revA[:7] + `-dirty",`,
	} {
		node := `{"locked":{` + dirty + `"lastModified":1796020869,"narHash":"` + narHashA +
			`","type":"git","url":"file:///srv/app?dir=cli","dir":"cli"},"original":{"type":"git","url":"file:///srv/app?dir=cli","dir":"cli"}}`
		result := parseLock([]byte(lockWith(`"app":"a"`, `"a":`+node)))
		if len(result.Entries) != 1 || result.Unchecked != 0 || result.Entries[0].Rev != "" ||
			result.Entries[0].NarHash != narHashA || result.Entries[0].InputType != typeGit {
			t.Errorf("%s: %+v, want one git input with no revision", name, result)
		}
	}
}

// TestParseLockInputNames: Nix checks no input name it reads from flake.nix or flake.lock, so a
// name with a dot or a leading digit, as haskell.nix's `hls-2.0` and arkenfox-nixos's `100.0`, is
// listed, and so is the path of an input under it.
func TestParseLockInputNames(t *testing.T) {
	leaf := githubNode("o", "r", "", "")
	result := parseLock([]byte(lockWith(`"hls-2.0":"a","100.0":"b","_x":"b"`,
		`"a":`+strings.TrimSuffix(leaf, "}")+`,"inputs":{"nixpkgs-23.05":"b"}}`, `"b":`+leaf)))
	want := "100.0|100.0|direct,_x|_x|direct,hls-2.0|hls-2.0|direct,nixpkgs-23.05|hls-2.0/nixpkgs-23.05|indirect"
	if got := strings.Join(names(result.Entries), ","); got != want || result.Dropped+result.DroppedValues != 0 {
		t.Errorf("entries = %s, dropped %d and %d values, want %s", got, result.Dropped, result.DroppedValues, want)
	}
	for _, entry := range result.Entries {
		published := publish(row{Entry: entry})
		if published["name"] != entry.Name || published["attr_path"] != entry.AttrPath {
			t.Errorf("reported name %q and path %q, want %q and %q", published["name"], published["attr_path"],
				entry.Name, entry.AttrPath)
		}
	}
}

// TestParseLockSharedNode: Node::inputs has an edge for each input, so a node two root inputs name
// is listed under each name, with the node's locked values, and a name outside the input
// form drops only its own row. The node's own inputs are followed once, from the first edge.
func TestParseLockSharedNode(t *testing.T) {
	node := githubNode("NixOS", "nixpkgs", "", "")
	shared := `"nodeB":` + node[:len(node)-1] + `,"inputs":{"utils":"utils"}}`
	utils := `"utils":` + githubNode("numtide", "flake-utils", "", "")
	result := parseLock([]byte(lockWith(`"aaa":"nodeB","zzz":"nodeB"`, shared, utils)))
	want := "aaa|aaa|direct,zzz|zzz|direct,utils|aaa/utils|indirect"
	if got := strings.Join(names(result.Entries), ","); got != want ||
		result.Unchecked+result.Dropped+result.DroppedValues != 0 {
		t.Errorf("entries = %s, want %s: %+v", got, want, result)
	}
	if len(result.Entries) == 3 && result.Entries[1].Rev != revA {
		t.Errorf("second edge: %+v", result.Entries[1])
	}
	badFirst := parseLock([]byte(lockWith(`"bad name":"nodeB","zzz":"nodeB"`, shared, utils)))
	// utils is followed from bad name, the first edge, so its path is left out and counted.
	if got := strings.Join(names(badFirst.Entries), ","); got != "zzz|zzz|direct,utils||indirect" ||
		badFirst.Dropped != 1 || badFirst.DroppedValues != 1 {
		t.Errorf("first name dropped: %s, %+v", got, badFirst)
	}
}

// TestParseLockCredentialRef: a ref that contains a credential format is a name Nix reads, so the
// input is listed with the ref left out and counted. A valid locked ref is reported over an
// original one with a credential, and a locked one that is left out is not replaced by the
// original's.
func TestParseLockCredentialRef(t *testing.T) {
	secret := "ghp_" + strings.Repeat("A", 36)
	for name, testCase := range map[string]struct {
		lockedExtra, originalExtra, wantRef string
		wantDropped                         int
	}{
		"original":     {"", `,"ref":"` + secret + `"`, "", 1},
		"locked":       {`,"ref":"` + secret + `"`, `,"ref":"main"`, "", 1},
		"locked valid": {`,"ref":"main"`, `,"ref":"` + secret + `"`, "main", 0},
	} {
		node := githubNode("o", "r", testCase.lockedExtra, testCase.originalExtra)
		if testCase.lockedExtra != "" {
			// A forge input with both a ref and a revision is outside the modeled form, so the
			// locked ref is written on a git input.
			node = `{"locked":{"narHash":"` + narHashA + `","rev":"` + revA + `","type":"git","url":"https://git.corp.example.com/r"` +
				testCase.lockedExtra + `},"original":{"type":"git","url":"https://git.corp.example.com/r"` + testCase.originalExtra + `}}`
		}
		result := parseLock([]byte(lockWith(`"a":"a"`, `"a":`+node)))
		if result.Malformed || result.Unchecked != 0 || len(result.Entries) != 1 ||
			result.Entries[0].Ref != testCase.wantRef || result.DroppedValues != testCase.wantDropped {
			t.Errorf("%s: %+v", name, result)
		}
	}
}

// TestParseByteOrderMark: nlohmann::json skips one leading UTF-8 byte order mark, so a flake.lock
// or manifest.json that starts with one lists what the file without it lists, and a second mark is
// malformed.
func TestParseByteOrderMark(t *testing.T) {
	const mark = "\xef\xbb\xbf"
	lock := lockWith(`"nixpkgs":"nixpkgs"`, `"nixpkgs":`+githubNode("NixOS", "nixpkgs", "", ""))
	plain, marked := parseLock([]byte(lock)), parseLock([]byte(mark+lock))
	if marked.Unmodeled || marked.Malformed || len(marked.Entries) != 1 ||
		!reflect.DeepEqual(plain.Entries, marked.Entries) {
		t.Errorf("flake.lock with a mark: %+v, want %+v", marked, plain)
	}
	if result := parseLock([]byte(mark + mark + lock)); !result.Malformed {
		t.Errorf("flake.lock with two marks: %+v, want malformed", result)
	}
	manifest := `{"version":3,"elements":{"ripgrep":` + element([]string{ripgrepPath}, "") + `}}`
	if result := parseManifest([]byte(mark+manifest), testStore); result.Unmodeled || result.Malformed ||
		len(result.Entries) != 1 || result.Entries[0].Name != "ripgrep" {
		t.Errorf("manifest.json with a mark: %+v, want one ripgrep row", result)
	}
}

// TestParseLockCredentialNarHash: a NAR hash in the SRI form whose base64 payload spells a
// credential format is left out and counted, and the input is listed.
func TestParseLockCredentialNarHash(t *testing.T) {
	secretHash := "sha256-AKIAABCDEFGHIJKLMNOP" + strings.Repeat("A", 23) + "="
	if !validNarHash(secretHash) {
		t.Fatalf("%s is not a valid NAR hash", secretHash)
	}
	node := strings.Replace(githubNode("o", "r", "", ""), narHashA, secretHash, 1)
	result := parseLock([]byte(lockWith(`"a":"a"`, `"a":`+node)))
	if result.Malformed || result.Unchecked != 0 || len(result.Entries) != 1 ||
		result.Entries[0].NarHash != "" || result.DroppedValues != 1 {
		t.Errorf("%+v, want listed with nar_hash dropped", result)
	}
}

// TestParseTrailingNUL: nlohmann::json ends its input at a NUL byte, so a flake.lock or
// manifest.json that is complete before one lists what the file without it lists, whatever
// follows, and one whose NUL comes before the document is complete is malformed.
func TestParseTrailingNUL(t *testing.T) {
	lock := lockWith(`"nixpkgs":"nixpkgs"`, `"nixpkgs":`+githubNode("NixOS", "nixpkgs", "", ""))
	plain := parseLock([]byte(lock))
	for name, data := range map[string]string{"NUL": lock + "\x00", "NUL and text": lock + " \x00garbage"} {
		if result := parseLock([]byte(data)); result.Unmodeled || result.Malformed || len(result.Entries) != 1 ||
			!reflect.DeepEqual(plain.Entries, result.Entries) {
			t.Errorf("flake.lock with %s: %+v, want %+v", name, result, plain)
		}
	}
	if result := parseLock([]byte(lock[:len(lock)-1] + "\x00}")); !result.Malformed {
		t.Errorf("flake.lock with a NUL before its end: %+v, want malformed", result)
	}
	manifest := `{"version":3,"elements":{"ripgrep":` + element([]string{ripgrepPath}, "") + `}}`
	if result := parseManifest([]byte(manifest+"\x00"), testStore); result.Unmodeled || result.Malformed ||
		len(result.Entries) != 1 || result.Entries[0].Name != "ripgrep" {
		t.Errorf("manifest.json with a NUL: %+v, want one ripgrep row", result)
	}
	if result := parseManifest([]byte(`{"version":3,"elements":{"rip`+"\x00"+`grep":{}}}`), testStore); !result.Malformed {
		t.Errorf("manifest.json with a NUL in a string: %+v, want malformed", result)
	}
}

// TestPublishCredentialNarHash: publish checks a NAR hash against the credential check again, as
// it checks every other value, so one that spells a credential format is not reported.
func TestPublishCredentialNarHash(t *testing.T) {
	secretHash := "sha256-AKIAABCDEFGHIJKLMNOP" + strings.Repeat("A", 23) + "="
	published := publish(row{Entry: nixEntry{Source: sourceLockfile, Name: "a", NarHash: secretHash}})
	if published["nar_hash"] != "" {
		t.Errorf("nar_hash = %q, want empty", published["nar_hash"])
	}
	if published := publish(row{Entry: nixEntry{Source: sourceLockfile, Name: "a", NarHash: narHashA}}); published["nar_hash"] != narHashA {
		t.Errorf("nar_hash = %q, want %q", published["nar_hash"], narHashA)
	}
}

// TestSyntaxErrorLineAllocation: a valid document classifyJSON refuses, such as a large array
// with a lone surrogate escape, is not decoded into values to look for a syntax error, and a real
// syntax error keeps its line.
func TestSyntaxErrorLineAllocation(t *testing.T) {
	data := []byte("[" + strings.Repeat("0,", 50000) + `"\ud800"]`)
	if allocs := testing.AllocsPerRun(3, func() { syntaxErrorLine(data) }); allocs > 10 {
		t.Errorf("allocations = %v", allocs)
	}
	if line := syntaxErrorLine([]byte("{\n\n,}")); line != 3 {
		t.Errorf("line = %d, want 3", line)
	}
}

// TestSyntaxErrorLinePastScannerDepth: a malformed document nested deeper than encoding/json's
// scanner reads reports no line in either reader, since the scanner stops at its depth limit and
// not at the lone surrogate on a later line that makes the document malformed.
func TestSyntaxErrorLinePastScannerDepth(t *testing.T) {
	deep := strings.Repeat("[", jsonScannerDepth+1) + strings.Repeat("]", jsonScannerDepth+1)
	tail := ",\n\"y\":\"\\ud800\"}"
	lock := parseLock([]byte(`{"version":7,"root":"root","nodes":{"root":{}},"x":` + deep + tail))
	manifest := parseManifest([]byte(`{"version":2,"elements":[],"x":`+deep+tail), testStore)
	if !lock.Malformed || lock.ErrorLine != 0 || !manifest.Malformed || manifest.ErrorLine != 0 {
		t.Errorf("flake.lock malformed %v line %d, manifest.json malformed %v line %d, want malformed with no line",
			lock.Malformed, lock.ErrorLine, manifest.Malformed, manifest.ErrorLine)
	}
}

// TestJSONItemCount: whitespace the JSON grammar allows around `:` and `,` does not count a
// member twice, so the slices and maps sized by the count stay the size of the document.
func TestJSONItemCount(t *testing.T) {
	for raw, want := range map[string]int{
		`{"a":1,"b":2}`:                   2,
		`{"a" : 1, "b" : 2}`:              2,
		"{\"a\"\t:\n1 ,\r\"b\"  :2 }":     2,
		`[ 1 , [2, 3] , {"a" : [4]} ]`:    3,
		`{ }`:                             0,
		`[ ]`:                             0,
		`"x"`:                             1,
		`{"a" :{"b" : 1} , "c" :[1 , 2]}`: 2,
	} {
		if got := jsonItemCount(json.RawMessage(raw)); got != want {
			t.Errorf("jsonItemCount(%q) = %d, want %d", raw, got, want)
		}
	}
}

// filledTo builds open, members made by member and separated by commas, and close, with as many
// members as keep it under size bytes.
func filledTo(size int, open string, member func(index int) string, close string) []byte {
	var built strings.Builder
	built.WriteString(open)
	for index := 0; built.Len()+len(close)+32 < size; index++ {
		if index > 0 {
			built.WriteString(",")
		}
		built.WriteString(member(index))
	}
	built.WriteString(close)
	return []byte(built.String())
}

// shortKey is the index written in base 62, the shortest distinct object keys for a filled value.
func shortKey(index int) string {
	const digits = "0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ"
	key := []byte{digits[index%62]}
	for index /= 62; index > 0; index /= 62 {
		key = append([]byte{digits[index%62]}, key...)
	}
	return string(key)
}

// TestParseAllocationEachField: for each array and object a flake.lock or manifest.json reader
// decodes, a file at the size cap made of that value's smallest members is parsed within
// maxParseAllocation, so a reader that copies a value instead of walking it in place fails here.
func TestParseAllocationEachField(t *testing.T) {
	number := func(int) string { return `1` }
	text := func(int) string { return `"a"` }
	numberMember := func(index int) string { return `"` + shortKey(index) + `":1` }
	// A repeated key keeps the map small, so the members written, which size it, are what cost.
	spacedMember := func(index int) string { return `"` + shortKey(62*62+index%(62*62*61)) + `" :0` }
	edge := func(index int) string { return `"` + itoa(index) + `":"a"` }
	good := githubNode("o", "r", "", "")
	goodLocked := good[len(`{"locked":`):strings.Index(good, `,"original":`)]
	goodOriginal := good[strings.Index(good, `"original":`)+len(`"original":`) : len(good)-1]
	// lock wraps the node "a", which the root names, between open and close.
	lock := func(open string, member func(int) string, close string) []byte {
		return filledTo(maxLockFileSize, `{"version":7,"root":"root","nodes":{"root":{"inputs":{"a":"a"}},"a":`+open,
			member, close+`}}`)
	}
	lockCases := map[string][]byte{
		"top-level members": filledTo(maxLockFileSize, `{"version":7,"root":"root","nodes":{"root":{}},`, numberMember, `}`),
		"nodes members":     filledTo(maxLockFileSize, `{"version":7,"root":"root","nodes":{`, numberMember, `}}`),
		"nodes members with a space before the colon": filledTo(maxLockFileSize, `{"version":7,"root":"root","nodes":{`,
			spacedMember, `}}`),
		"root inputs object": filledTo(maxLockFileSize, `{"version":7,"root":"root","nodes":{"a":`+good+`,"root":{"inputs":{`,
			edge, `}}}}`),
		"root inputs array": filledTo(maxLockFileSize, `{"version":7,"root":"root","nodes":{"a":`+good+`,"root":{"inputs":[`,
			text, `]}}}`),
		"follows path":            filledTo(maxLockFileSize, `{"version":7,"root":"root","nodes":{"root":{"inputs":{"a":[`, text, `]}}}}`),
		"node members":            lock(`{"locked":`+goodLocked+`,"original":`+goodOriginal+`,`, numberMember, `}`),
		"node inputs object":      lock(`{"locked":`+goodLocked+`,"original":`+goodOriginal+`,"inputs":{`, numberMember, `}}`),
		"locked members":          lock(`{"original":`+goodOriginal+`,"locked":{"type":"github",`, numberMember, `}}`),
		"original members":        lock(`{"locked":`+goodLocked+`,"original":{"type":"github",`, numberMember, `}}`),
		"info object":             lock(`{"locked":`+goodLocked+`,"original":`+goodOriginal+`,"info":{`, numberMember, `}}`),
		"info array":              lock(`{"locked":`+goodLocked+`,"original":`+goodOriginal+`,"info":[`, number, `]}`),
		"locked object with info": lock(`{"original":`+goodOriginal+`,"info":{"type":"x"},"locked":{`, numberMember, `}}`),
		"locked array with info":  lock(`{"original":`+goodOriginal+`,"info":{"type":"x"},"locked":[`, number, `]}`),
		"parent numbers":          lock(`{"locked":`+goodLocked+`,"original":`+goodOriginal+`,"parent":[`, number, `]}`),
		"parent strings":          lock(`{"locked":`+goodLocked+`,"original":`+goodOriginal+`,"parent":[`, text, `]}`),
	}
	for name, data := range lockCases {
		if len(data) > maxLockFileSize || len(data) < maxLockFileSize-128 {
			t.Fatalf("%s: %d bytes, want just under %d", name, len(data), maxLockFileSize)
		}
		result, allocated := allocatedBy(parseLock, data)
		t.Logf("flake.lock %s: allocated %d bytes", name, allocated)
		if !raceEnabled && allocated > maxParseAllocation {
			t.Errorf("flake.lock %s: allocated %d bytes, want at most %d (%d entries, malformed %v)", name,
				allocated, maxParseAllocation, len(result.Entries), result.Malformed)
		}
	}
	sourcedElement := `{"active":true,"storePaths":[],"attrPath":"a","originalUrl":"flake:nixpkgs","url":"` + lockedRipgrep + `",`
	manifestCases := map[string][]byte{
		"top-level members": filledTo(maxManifestSize, `{"version":2,"elements":[],`, numberMember, `}`),
		"elements array":    filledTo(maxManifestSize, `{"version":2,"elements":[`, func(int) string { return `{"active":true}` }, `]}`),
		"elements object":   filledTo(maxManifestSize, `{"version":3,"elements":{`, numberMember, `}}`),
		"element members":   filledTo(maxManifestSize, `{"version":2,"elements":[{"active":true,`, numberMember, `}]}`),
		"storePaths array":  filledTo(maxManifestSize, `{"version":2,"elements":[{"active":true,"storePaths":[`, number, `]}]}`),
		"storePaths object": filledTo(maxManifestSize, `{"version":2,"elements":[{"active":true,"storePaths":{`, numberMember, `}}]}`),
		"outputs strings":   filledTo(maxManifestSize, `{"version":2,"elements":[`+sourcedElement+`"outputs":[`, text, `]}]}`),
		"outputs numbers":   filledTo(maxManifestSize, `{"version":2,"elements":[`+sourcedElement+`"outputs":[`, number, `]}]}`),
	}
	parse := func(data []byte) manifestResult { return parseManifest(data, testStore) }
	for name, data := range manifestCases {
		if len(data) > maxManifestSize || len(data) < maxManifestSize-128 {
			t.Fatalf("%s: %d bytes, want just under %d", name, len(data), maxManifestSize)
		}
		result, allocated := allocatedBy(parse, data)
		t.Logf("manifest.json %s: allocated %d bytes", name, allocated)
		if !raceEnabled && allocated > maxParseAllocation {
			t.Errorf("manifest.json %s: allocated %d bytes, want at most %d (%d entries, malformed %v)", name,
				allocated, maxParseAllocation, len(result.Entries), result.Malformed)
		}
	}
}

// TestParseDeepMalformed: a document nested past maxJSONDepth that nlohmann::json refuses for its
// syntax or for a number that overflows a double is malformed in both readers, not unmodeled. Past
// the 10,000 levels encoding/json's scanner reads, invalid syntax is not established, so the
// document stays unmodeled.
func TestParseDeepMalformed(t *testing.T) {
	deep := strings.Repeat("[", maxJSONDepth+1)
	closed := deep + strings.Repeat("]", maxJSONDepth+1)
	for name, test := range map[string]struct {
		extra string
		want  string
	}{
		"unclosed":                {deep, "malformed"},
		"overflowing number":      {closed + `,"z":1e400`, "malformed"},
		"overflow inside":         {strings.Repeat("[", maxJSONDepth+1) + "1e400" + strings.Repeat("]", maxJSONDepth+1), "malformed"},
		"valid":                   {closed, "unmodeled"},
		"unclosed past scanner":   {strings.Repeat("[", jsonScannerDepth+1), "unmodeled"},
		"valid past scanner":      {strings.Repeat("[", jsonScannerDepth+1) + strings.Repeat("]", jsonScannerDepth+1), "unmodeled"},
		"unclosed at the scanner": {strings.Repeat("[", jsonScannerDepth-1), "malformed"},
	} {
		lock := parseLock([]byte(`{"version":7,"root":"root","nodes":{"root":{}},"x":` + test.extra + `}`))
		manifest := parseManifest([]byte(`{"version":2,"elements":[],"x":`+test.extra+`}`), testStore)
		for reader, got := range map[string][2]bool{"flake.lock": {lock.Malformed, lock.Unmodeled},
			"manifest.json": {manifest.Malformed, manifest.Unmodeled}} {
			if (test.want == "malformed") != got[0] || (test.want == "unmodeled") != got[1] {
				t.Errorf("%s %s: malformed %v, unmodeled %v, want %s", reader, name, got[0], got[1], test.want)
			}
		}
	}
}

// TestParseDeepInvalidUTF8: a document nested past maxJSONDepth that also has invalid UTF-8 is one
// nlohmann::json refuses whatever the depth, so both readers report it malformed, not unmodeled.
func TestParseDeepInvalidUTF8(t *testing.T) {
	deep := strings.Repeat("[", maxJSONDepth+2) + strings.Repeat("]", maxJSONDepth+2)
	lock := []byte(`{"version":7,"root":"root","nodes":{"root":{}},"x":` + deep + `,"y":"` + "\xff" + `"}`)
	if result := parseLock(lock); !result.Malformed || result.Unmodeled {
		t.Errorf("flake.lock: %+v, want malformed", result)
	}
	manifest := []byte(`{"version":2,"elements":[],"x":` + deep + `,"y":"` + "\xff" + `"}`)
	if result := parseManifest(manifest, testStore); !result.Malformed || result.Unmodeled {
		t.Errorf("manifest.json: %+v, want malformed", result)
	}
	valid := []byte(`{"version":7,"root":"root","nodes":{"root":{}},"x":` + deep + `}`)
	if result := parseLock(valid); !result.Unmodeled {
		t.Errorf("valid deep flake.lock: %+v, want unmodeled", result)
	}
}
