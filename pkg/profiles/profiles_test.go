package profiles

import (
	"os/exec"
	"runtime"
	"strings"
	"testing"
)

func TestRunXMLArguments(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("the fake command is a POSIX shell")
	}
	var gotName string
	var gotArgs []string
	original := execCommand
	execCommand = func(name string, args ...string) *exec.Cmd {
		gotName, gotArgs = name, args
		return exec.Command("/bin/sh", "-c", "printf output")
	}
	t.Cleanup(func() { execCommand = original })

	out, err := RunXML("-L")
	if err != nil || string(out) != "output" {
		t.Fatalf("RunXML = %q, %v; want the command's output", out, err)
	}
	if gotName != "/usr/bin/profiles" || strings.Join(gotArgs, " ") != "-L -o stdout-xml" {
		t.Errorf("ran %s %v, want /usr/bin/profiles -L -o stdout-xml", gotName, gotArgs)
	}
}

func TestDecodeXML(t *testing.T) {
	var decoded struct {
		ComputerLevel []struct{ ProfileIdentifier string } `plist:"_computerlevel"`
	}
	data := `<?xml version="1.0" encoding="UTF-8"?><plist version="1.0"><dict>` +
		`<key>_computerlevel</key><array><dict><key>ProfileIdentifier</key>` +
		`<string>com.example.profile</string></dict></array></dict></plist>`
	if err := DecodeXML([]byte(data), &decoded); err != nil {
		t.Fatalf("DecodeXML: %v", err)
	}
	if len(decoded.ComputerLevel) != 1 || decoded.ComputerLevel[0].ProfileIdentifier != "com.example.profile" {
		t.Errorf("decoded %+v", decoded)
	}
	err := DecodeXML([]byte("not plist"), &decoded)
	if err == nil || !strings.HasPrefix(err.Error(), "unmarshal profiles output: ") {
		t.Errorf("DecodeXML error = %v, want the unmarshal profiles output prefix", err)
	}
}
