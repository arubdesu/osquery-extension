package python_project_packages

import (
	"strings"
	"testing"
)

// uvCollisionLock is a uv.lock with registry packages a and b, unless a is left out, and a
// virtual root whose table, named by section, has the given lines.
func uvCollisionLock(withA bool, section string, lines ...string) []byte {
	var built strings.Builder
	built.WriteString("version = 1\nrevision = 3\nrequires-python = \">=3.9\"\n\n")
	names := []string{"b"}
	if withA {
		names = []string{"a", "b"}
	}
	for _, name := range names {
		built.WriteString("[[package]]\nname = \"" + name + "\"\nversion = \"1.0\"\n" +
			"source = { registry = \"https://pypi.org/simple\" }\n\n")
	}
	built.WriteString("[[package]]\nname = \"root\"\nversion = \"0\"\nsource = { virtual = \".\" }\n\n" +
		"[package." + section + "]\n" + strings.Join(lines, "\n") + "\n")
	return []byte(built.String())
}

// TestUVGroupKeysThatNormalizeAlike: uv reads a package's groups and extras into maps keyed by
// the normalized name, in document order, so of two keys that normalize to one name the later
// one is the one uv keeps (checked with uv 0.13.14's `uv tree --frozen`). Only its dependencies
// are direct, and a lock that lacks the package only the earlier key names is still read.
func TestUVGroupKeysThatNormalizeAlike(t *testing.T) {
	for _, test := range []struct {
		name     string
		withA    bool
		section  string
		lines    []string
		direct   string
		indirect string
	}{
		{"Dev then dev", true, "dev-dependencies", []string{`Dev = [{ name = "a" }]`, `dev = [{ name = "b" }]`}, "b", "a"},
		{"dev then Dev", true, "dev-dependencies", []string{`dev = [{ name = "b" }]`, `Dev = [{ name = "a" }]`}, "a", "b"},
		{"alias", true, "dependency-groups", []string{`dev = [{ name = "b" }]`, `D_E-V = [{ name = "a" }]`}, "", ""},
		{"loser not locked", false, "dev-dependencies", []string{`Dev = [{ name = "a" }]`, `dev = [{ name = "b" }]`}, "b", ""},
		{"extras", true, "optional-dependencies", []string{`Test = [{ name = "a" }]`, `test = [{ name = "b" }]`}, "b", "a"},
	} {
		result := parseUV(uvCollisionLock(test.withA, test.section, test.lines...))
		if test.name == "alias" {
			// D_E-V normalizes to d-e-v, another group, so both are kept.
			entries := byName(result)
			if entries["a@1.0"].Relationship != relationshipDirectRoot ||
				entries["b@1.0"].Relationship != relationshipDirectRoot {
				t.Errorf("%s: %+v, want both direct", test.name, result)
			}
			continue
		}
		entries := byName(result)
		if result.Malformed || result.Unchecked != 0 ||
			entries[test.direct+"@1.0"].Relationship != relationshipDirectRoot {
			t.Errorf("%s: %+v, want %s direct and the file read", test.name, result, test.direct)
			continue
		}
		if test.indirect != "" && entries[test.indirect+"@1.0"].Relationship != relationshipIndirect {
			t.Errorf("%s: %s is %q, want indirect", test.name, test.indirect,
				entries[test.indirect+"@1.0"].Relationship)
		}
	}
}

// TestUVManifestGroupKeysThatNormalizeAlike: the manifest's dependency groups are a map keyed by
// the normalized name too, so the later key's requirements are the root's.
func TestUVManifestGroupKeysThatNormalizeAlike(t *testing.T) {
	data := []byte("version = 1\nrevision = 3\nrequires-python = \">=3.9\"\n\n[manifest]\n\n" +
		"[manifest.dependency-groups]\nDev = [{ name = \"a\" }]\ndev = [{ name = \"b\" }]\n\n" +
		"[[package]]\nname = \"a\"\nversion = \"1.0\"\nsource = { registry = \"https://pypi.org/simple\" }\n\n" +
		"[[package]]\nname = \"b\"\nversion = \"1.0\"\nsource = { registry = \"https://pypi.org/simple\" }\n")
	entries := byName(parseUV(data))
	if entries["b@1.0"].Relationship != relationshipDirectRoot ||
		entries["a@1.0"].Relationship != relationshipIndirect {
		t.Errorf("a %q, b %q, want b direct and a indirect", entries["a@1.0"].Relationship,
			entries["b@1.0"].Relationship)
	}
}

// TestUVManifestGroupKeysWithInlinePackages: the manifest's keys are found in the decoder's key list
// whatever form the packages take, so with packages written as an inline array the later of two
// manifest group keys that normalize alike is still the root's.
func TestUVManifestGroupKeysWithInlinePackages(t *testing.T) {
	data := []byte("version = 1\nrevision = 3\nrequires-python = \">=3.9\"\npackage = [" +
		`{ name = "a", version = "1.0", source = { registry = "https://pypi.org/simple" } }, ` +
		`{ name = "b", version = "1.0", source = { registry = "https://pypi.org/simple" } }]` + "\n\n" +
		"[manifest.dependency-groups]\nDev = [{ name = \"a\" }]\ndev = [{ name = \"b\" }]\n")
	result := parseUV(data)
	entries := byName(result)
	if result.Malformed || result.Unchecked != 0 ||
		entries["b@1.0"].Relationship != relationshipDirectRoot ||
		entries["a@1.0"].Relationship != relationshipIndirect {
		t.Errorf("%+v, want b direct, a indirect and the file read", result)
	}
}

// TestUVGroupKeysOrderUnknown: packages written as an inline array have no `[[package]]` headers
// to tell them apart in the decoder's key list, so which of two keys that normalize to one name uv
// keeps is not known. Both lists are kept as ones that may declare nothing: the file is unchecked
// and not malformed when the package only one names is missing, and neither package's
// relationship is reported.
func TestUVGroupKeysOrderUnknown(t *testing.T) {
	for _, withA := range []bool{true, false} {
		packages := `{ name = "b", version = "1.0", source = { registry = "https://pypi.org/simple" } }, `
		if withA {
			packages += `{ name = "a", version = "1.0", source = { registry = "https://pypi.org/simple" } }, `
		}
		data := []byte("version = 1\nrevision = 3\nrequires-python = \">=3.9\"\npackage = [" + packages +
			`{ name = "root", version = "0", source = { virtual = "." }, ` +
			`dev-dependencies = { Dev = [{ name = "a" }], dev = [{ name = "b" }] } }]` + "\n")
		result := parseUV(data)
		entries := byName(result)
		// Exactly b, and a when locked, are listed, so an extra row such as root@0 fails
		// (CodeRabbit).
		listed := 1
		if withA {
			listed = 2
		}
		if result.Malformed || result.Unchecked == 0 || len(result.Entries) != listed ||
			len(entries) != listed || entries["b@1.0"].Name == "" ||
			(entries["a@1.0"].Name != "") != withA {
			t.Errorf("a locked %v: %+v, want only b listed, and a only when locked, and the file "+
				"unchecked", withA, result)
		}
		// Whether each is declared is not known, so its relationship is withheld, not indirect.
		if entries["b@1.0"].Relationship != "" || (withA && entries["a@1.0"].Relationship != "") {
			t.Errorf("a locked %v: %+v, want the relationships withheld", withA, result)
		}
	}
}

// TestUVReplacedGroupKeepsUncheckedCount: uv reads a replaced key's list before dropping it, so
// a value there that uv may refuse, such as a git URL outside the allowlist, still makes the file
// unchecked, while the list's declarations are not kept.
func TestUVReplacedGroupKeepsUncheckedCount(t *testing.T) {
	result := parseUV(uvCollisionLock(true, "dev-dependencies",
		`Dev = [{ name = "unused", source = { git = "https://[bad/repo#0123456789012345678901234567890123456789" } }]`,
		`dev = [{ name = "a" }]`))
	entries := byName(result)
	if result.Malformed || result.Unchecked == 0 ||
		entries["a@1.0"].Relationship != relationshipDirectRoot || entries["unused@"].Name != "" {
		t.Errorf("%+v, want a direct and the file unchecked", result)
	}
}

// TestUVGroupKeysOrderUnknownBothRefused: when neither of two group keys that normalize alike
// names a locked package, uv refuses the file whichever it keeps, so the file is malformed.
func TestUVGroupKeysOrderUnknownBothRefused(t *testing.T) {
	data := []byte("version = 1\nrevision = 3\nrequires-python = \">=3.9\"\npackage = [" +
		`{ name = "c", version = "1.0", source = { registry = "https://pypi.org/simple" } }, ` +
		`{ name = "root", version = "0", source = { virtual = "." }, ` +
		`dev-dependencies = { Dev = [{ name = "a" }], dev = [{ name = "b" }] } }]` + "\n")
	if result := parseUV(data); !result.Malformed {
		t.Errorf("%+v, want the file malformed", result)
	}
}
