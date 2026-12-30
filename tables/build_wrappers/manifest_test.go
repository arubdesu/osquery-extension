package build_wrappers

import (
	"strings"
	"testing"
)

// TestManifestMainSection: the main sections Attributes.read reads at jdk-21-ga are read, and a
// line it throws on, or a line this table does not model, is not.
func TestManifestMainSection(t *testing.T) {
	for name, testCase := range map[string]struct {
		manifest string
		read     bool
	}{
		"empty":                            {"", true},
		"CRLF lines":                       {"Manifest-Version: 1.0\r\nMulti-Release: true\r\n", true},
		"LF and CR lines":                  {"Manifest-Version: 1.0\nMulti-Release: true\rCreated-By: x\n", true},
		"continuation":                     {"Manifest-Version: 1.0\r\nMulti-Release: tr\r\n ue\r\n", true},
		"empty value and continuation":     {"Multi-Release: \r\n \r\n", true},
		"later section not read":           {"Multi-Release: true\r\n\r\nName: a\r\nbroken\r\n", true},
		"blank CR line ends the section":   {"Multi-Release: true\r\r\nbroken\r\n", true},
		"70-character name":                {strings.Repeat("N", 70) + ": x\r\nMulti-Release: true\r\n", true},
		"line of 512 bytes":                {"Multi-Release: true\r\nX: " + strings.Repeat("v", 507) + "\r\n", true},
		"line without : followed by space": {"Multi-Release: true\r\nBrokenHeader\r\n", false},
		"no space after the first colon":   {"Multi-Release:true\r\n", false},
		"colon in the name":                {"Multi-Release: true\r\nA:b: c\r\n", false},
		"space in the name":                {"Multi Release: true\r\n", false},
		"empty name":                       {": x\r\nMulti-Release: true\r\n", false},
		"71-character name":                {strings.Repeat("N", 71) + ": x\r\nMulti-Release: true\r\n", false},
		"byte order mark":                  {"\xef\xbb\xbfMulti-Release: true\r\n", false},
		"continuation first":               {" x\r\nMulti-Release: true\r\n", false},
		"line of 513 bytes":                {"Multi-Release: true\r\nX: " + strings.Repeat("v", 508) + "\r\n", false},
		"last line without a line break":   {"Manifest-Version: 1.0\r\nMulti-Release: true", false},
	} {
		if got := manifestMainRead([]byte(testCase.manifest)); got != testCase.read {
			t.Errorf("%s: manifestMainRead = %v, want %v", name, got, testCase.read)
		}
	}
}
