//go:build darwin

package machosig

import (
	"os"
	"os/exec"
	"regexp"
	"testing"
)

// codesignFields matches the lines of `codesign -dvvv` output this test compares.
var codesignFields = regexp.MustCompile(`(?m)^(CDHash|Identifier|TeamIdentifier)=(.+)$`)

// TestReadMatchesCodesign reads real signed files on this Mac, the test binary itself, which the
// Go linker signs, and Apple's /usr/bin/true, and compares the CDHash, identifier and Team ID
// with what codesign displays for the same file.
func TestReadMatchesCodesign(t *testing.T) {
	if _, err := os.Stat("/usr/bin/codesign"); err != nil {
		t.Skip("codesign is not available")
	}
	host, err := CurrentHost()
	if err != nil {
		t.Fatal(err)
	}
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{self, "/usr/bin/true"} {
		output, err := exec.Command("/usr/bin/codesign", "-dvvv", path).CombinedOutput()
		if err != nil {
			t.Logf("codesign %s: %v %s", path, err, output)
			continue
		}
		want := map[string]string{}
		for _, match := range codesignFields.FindAllStringSubmatch(string(output), -1) {
			want[match[1]] = match[2]
		}
		file, err := os.Open(path)
		if err != nil {
			t.Fatal(err)
		}
		info, err := file.Stat()
		if err != nil {
			t.Fatal(err)
		}
		got, err := Read(file, info.Size(), host)
		_ = file.Close()
		if err != nil {
			t.Fatalf("Read %s: %v", path, err)
		}
		if got.CDHash != want["CDHash"] || got.Identifier != want["Identifier"] {
			t.Errorf("%s: Read = %+v, codesign shows %v", path, got, want)
		}
		if team := want["TeamIdentifier"]; team != "not set" && team != got.TeamID {
			t.Errorf("%s: TeamID = %q, codesign shows %q", path, got.TeamID, team)
		}
		if path == self && got.Status != StatusLinkerSigned && got.Status != StatusAdhoc {
			t.Errorf("%s: Status = %s, want a linker or ad hoc signature", path, got.Status)
		}
	}
}
