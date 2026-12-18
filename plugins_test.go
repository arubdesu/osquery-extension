package main

import (
	"regexp"
	"slices"
	"sort"
	"strings"
	"testing"
)

// sqlWords are the SQL keywords the example queries use. Every other word in an example, once
// string literals and numbers are removed, must be the table's name or one of its columns.
var sqlWords = map[string]bool{
	"select": true, "from": true, "where": true, "and": true, "or": true, "not": true,
	"like": true, "in": true, "distinct": true,
}

var (
	stringLiteral = regexp.MustCompile(`'[^']*'`)
	sqlWord       = regexp.MustCompile(`[A-Za-z_][A-Za-z0-9_]*`)
)

// TestTablePluginsSpec checks that every table registered on each platform sets a description,
// at least one example that names only its own columns, and platforms that match the platforms
// tablePlugins registers it on. table.NewPlugin defaults the platforms to runtime.GOOS, so a table
// registered on several platforms without WithPlatforms fails the cross-check below.
func TestTablePluginsSpec(t *testing.T) {
	goosList := []string{"darwin", "linux", "windows"}
	registeredOn := map[string][]string{}
	specPlatforms := map[string][]string{}

	for _, goos := range goosList {
		for _, plugin := range tablePlugins(goos, "", nil) {
			spec := plugin.Spec()
			registeredOn[spec.Name] = append(registeredOn[spec.Name], goos)

			var platforms []string
			for _, platform := range spec.Platforms {
				platforms = append(platforms, string(platform))
			}
			sort.Strings(platforms)
			if previous, seen := specPlatforms[spec.Name]; seen && !slices.Equal(previous, platforms) {
				t.Errorf("%s: platforms differ between registrations: %v and %v", spec.Name, previous, platforms)
			}
			specPlatforms[spec.Name] = platforms

			if spec.Description == "" {
				t.Errorf("%s: no description", spec.Name)
			}
			if strings.ContainsAny(spec.Description, "`[]\n") || !strings.HasSuffix(spec.Description, ".") {
				t.Errorf("%s: description %q is not one plain-text sentence", spec.Name, spec.Description)
			}
			if len(spec.Examples) == 0 {
				t.Errorf("%s: no example", spec.Name)
			}

			columns := map[string]bool{}
			for _, column := range spec.Columns {
				columns[column.Name] = true
			}
			for _, example := range spec.Examples {
				if !strings.HasPrefix(example, "SELECT ") || !strings.Contains(example, " FROM "+spec.Name) || !strings.HasSuffix(example, ";") {
					t.Errorf("%s: example %q is not a SELECT from the table ending in a semicolon", spec.Name, example)
				}
				withoutLiterals := stringLiteral.ReplaceAllString(example, "''")
				for _, word := range sqlWord.FindAllString(withoutLiterals, -1) {
					if word == spec.Name || columns[word] || sqlWords[strings.ToLower(word)] {
						continue
					}
					t.Errorf("%s: example %q names %q, which is not a column", spec.Name, example, word)
				}
			}
		}
	}

	if len(registeredOn) == 0 {
		t.Fatal("no tables registered")
	}
	for name, goosRegistered := range registeredOn {
		sort.Strings(goosRegistered)
		if !slices.Equal(goosRegistered, specPlatforms[name]) {
			t.Errorf("%s: registered on %v but its spec lists %v", name, goosRegistered, specPlatforms[name])
		}
	}
}
